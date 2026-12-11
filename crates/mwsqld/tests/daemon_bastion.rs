//! Daemon end-to-end with bastion tunneling.
//!
//! Spins up an in-process russh server, configures one env to route through
//! it, then connects via mysql_async to the proxy and asserts SELECT 1.
//! Gated on MYSQL_TEST_URL — the in-process sshd needs a real MySQL to
//! direct-tcpip into.

use std::collections::BTreeMap;
use std::time::Duration;

use mysql_async::{prelude::Queryable, Conn, OptsBuilder};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

use mw_core::config::*;
use mw_core::keyring::{FileStore, MasterKeyStore};
use mw_core::seal::{seal, MasterKey, Passphrase};
use mw_core::secret::SecretStr;
use mw_core::token::double_sha1;
use mwsqld::{Daemon, KeystoreChoice, CONFIG_FILE_NAME};

mod sshd;
use sshd::{spawn_sshd, SSH_PASSWORD, SSH_USER};

const TOKEN: &str = "daemon-bastion-token-c7e1b2";
async fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

#[tokio::test]
async fn select_one_through_bastion() {
    let Some(url) = std::env::var("MYSQL_TEST_URL").ok() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let opts = mysql_async::Opts::from_url(&url).expect("MYSQL_TEST_URL");
    let backend_host = opts.ip_or_hostname().to_string();
    let backend_port = opts.tcp_port();
    let backend_user = opts.user().unwrap_or("").to_string();
    let backend_pw = opts.pass().unwrap_or("").to_string();
    let backend_db = opts.db_name().map(|s| s.to_string());

    let (sshd_port, fp) = spawn_sshd().await;
    let tmp = TempDir::new().unwrap();
    let listen_port = pick_free_port().await;

    // Seal config with one bastion + one env that uses it.
    let mk = MasterKey::generate();
    let ks = KeystoreChoice::default_file(tmp.path());
    if let KeystoreChoice::File { path } = &ks {
        FileStore::new(path).store(&mk).unwrap();
    }
    let mut bastions = BTreeMap::new();
    bastions.insert(
        "jump".to_string(),
        Bastion {
            host: "127.0.0.1".into(),
            port: sshd_port,
            ssh_user: SSH_USER.into(),
            auth: BastionAuth::Password {
                password: SecretStr::new(SSH_PASSWORD),
            },
            pinned_host_keys: vec![fp],
        },
    );
    let mut credentials = BTreeMap::new();
    credentials.insert(
        "c".to_string(),
        Credential {
            backend_user,
            backend_password: SecretStr::new(backend_pw),
        },
    );
    let mut envs = BTreeMap::new();
    envs.insert(
        "stage_w9".to_string(),
        Env {
            backend_host,
            backend_port,
            default_database: backend_db,
            bastion: Some("jump".into()),
            credential: "c".into(),
            policy: Policy::ReadOnly,
            client_auth: ClientAuth::NativePassword {
                double_sha1: double_sha1(TOKEN.as_bytes()),
            },
            listen_port,
            pool: PoolSettings::default(),
            engine: mw_core::config::EngineKind::MySql,
            client_auths: Default::default(),
        },
    );
    let cfg = Config {
        schema_version: CURRENT_SCHEMA_VERSION,
        bastions,
        credentials,
        envs,
    };
    let blob = seal(&cfg, &mk, &Passphrase::default()).unwrap();
    std::fs::write(tmp.path().join(CONFIG_FILE_NAME), blob).unwrap();

    let cfg_loaded = mwsqld::load_config(tmp.path(), &ks).unwrap();
    let daemon = Daemon::bind(
        tmp.path().to_path_buf(),
        &cfg_loaded,
        "127.0.0.1",
        false,
        ks,
    )
    .await
    .unwrap();
    let (tx, rx) = broadcast::channel(1);
    let h = tokio::spawn(std::sync::Arc::new(daemon).run(rx));

    tokio::time::sleep(Duration::from_millis(100)).await;

    let client_opts: mysql_async::Opts = OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(listen_port)
        .user(Some("stage_w9"))
        .pass(Some(TOKEN))
        .stmt_cache_size(0)
        .into();
    let mut conn = Conn::new(client_opts)
        .await
        .expect("connect via daemon → bastion");
    let v: i64 = conn.query_first("SELECT 1").await.unwrap().unwrap();
    assert_eq!(v, 1);
    drop(conn);

    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), h)
        .await
        .expect("shutdown timed out")
        .unwrap()
        .unwrap();
}

/// One env's failure never stops the others: an env behind an unreachable
/// bastion still binds (its slot redials on the first connection), and an env
/// whose port is taken is skipped while the rest serve.
#[tokio::test]
async fn bastion_unreachable_at_start_still_binds_the_env() {
    let tmp = TempDir::new().unwrap();
    let mk = MasterKey::generate();
    let ks = KeystoreChoice::default_file(tmp.path());
    if let KeystoreChoice::File { path } = &ks {
        FileStore::new(path).store(&mk).unwrap();
    }

    let mut bastions = BTreeMap::new();
    bastions.insert(
        "ghost".to_string(),
        Bastion {
            host: "127.0.0.1".into(),
            port: 1, // closed
            ssh_user: "x".into(),
            auth: BastionAuth::Password {
                password: SecretStr::new("x"),
            },
            pinned_host_keys: vec![],
        },
    );
    let mut credentials = BTreeMap::new();
    credentials.insert(
        "c".to_string(),
        Credential {
            backend_user: "u".into(),
            backend_password: SecretStr::new("p"),
        },
    );
    let listen_port = pick_free_port().await;
    let mut envs = BTreeMap::new();
    envs.insert(
        "e".to_string(),
        Env {
            backend_host: "127.0.0.1".into(),
            backend_port: 3306,
            default_database: None,
            bastion: Some("ghost".into()),
            credential: "c".into(),
            policy: Policy::ReadOnly,
            client_auth: ClientAuth::NativePassword {
                double_sha1: double_sha1(b"x"),
            },
            listen_port,
            pool: PoolSettings::default(),
            engine: mw_core::config::EngineKind::MySql,
            client_auths: Default::default(),
        },
    );
    let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut blocked = envs["e"].clone();
    blocked.bastion = None;
    blocked.listen_port = taken.local_addr().unwrap().port();
    envs.insert("blocked".to_string(), blocked);
    let cfg = Config {
        schema_version: CURRENT_SCHEMA_VERSION,
        bastions,
        credentials,
        envs,
    };
    let blob = seal(&cfg, &mk, &Passphrase::default()).unwrap();
    std::fs::write(tmp.path().join(CONFIG_FILE_NAME), blob).unwrap();

    let cfg_loaded = mwsqld::load_config(tmp.path(), &ks).unwrap();
    let res = Daemon::bind(
        tmp.path().to_path_buf(),
        &cfg_loaded,
        "127.0.0.1",
        false,
        ks,
    )
    .await
    .expect("one env's failure must not fail the daemon");
    assert_eq!(
        res.env_count().await,
        1,
        "only the env with a free port serves"
    );
    TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .expect("the env behind the dead bastion is listening");
}

//! End-to-end Postgres engine test. Gated on PG_TEST_URL
//! (postgres://user:pass@host:port/db). Without it, only the no-backend
//! bind/shutdown path runs.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;

use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use mw_core::config::*;
use mw_core::keyring::{FileStore, MasterKeyStore};
use mw_core::seal::{seal, MasterKey, Passphrase};
use mw_core::secret::SecretStr;
use mw_core::token::sha256;
use mwsqld::{Daemon, KeystoreChoice, CONFIG_FILE_NAME};

const TOKEN: &str = "pg-daemon-test-token-3f9a2c";

async fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn build_pg_state(
    state_dir: &std::path::Path,
    env_name: &str,
    port: u16,
    backend_url: Option<&str>,
    tweak: fn(&mut Env),
) -> KeystoreChoice {
    std::fs::create_dir_all(state_dir).unwrap();
    let mk = MasterKey::generate();
    let ks = KeystoreChoice::default_file(state_dir);
    if let KeystoreChoice::File { path } = &ks {
        FileStore::new(path).store(&mk).unwrap();
    }

    let (host, bport, user, pw, db) = match backend_url {
        Some(url) => {
            let c = tokio_postgres::Config::from_str(url).expect("valid PG_TEST_URL");
            let host = match c.get_hosts().first().expect("host") {
                tokio_postgres::config::Host::Tcp(h) => h.clone(),
                #[allow(unreachable_patterns)]
                _ => "127.0.0.1".to_string(),
            };
            let bport = *c.get_ports().first().unwrap_or(&5432);
            (
                host,
                bport,
                c.get_user().unwrap_or("").to_string(),
                String::from_utf8_lossy(c.get_password().unwrap_or(b"")).into_owned(),
                c.get_dbname().map(|s| s.to_string()),
            )
        }
        None => ("127.0.0.1".into(), 5432, "noop".into(), "noop".into(), None),
    };

    let mut credentials = BTreeMap::new();
    credentials.insert(
        "only".to_string(),
        Credential {
            backend_user: user,
            backend_password: SecretStr::new(pw),
        },
    );
    let mut env = Env {
        backend_host: host,
        backend_port: bport,
        default_database: db,
        bastion: None,
        credential: "only".into(),
        policy: Policy::ReadOnly,
        client_auth: ClientAuth::PgCleartext {
            sha256: sha256(TOKEN.as_bytes()),
        },
        listen_port: port,
        pool: PoolSettings::default(),
        engine: EngineKind::Postgres,
    };
    tweak(&mut env);
    let mut envs = BTreeMap::new();
    envs.insert(env_name.to_string(), env);
    let cfg = Config {
        schema_version: CURRENT_SCHEMA_VERSION,
        bastions: BTreeMap::new(),
        credentials,
        envs,
    };
    let blob = seal(&cfg, &mk, &Passphrase::default()).unwrap();
    std::fs::write(state_dir.join(CONFIG_FILE_NAME), blob).unwrap();
    ks
}

async fn show_timeout(c: &tokio_postgres::Client) -> String {
    c.simple_query("SHOW statement_timeout")
        .await
        .unwrap()
        .into_iter()
        .find_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => r.get(0).map(str::to_string),
            _ => None,
        })
        .unwrap()
}

#[tokio::test]
async fn pg_bind_shutdown_no_backend() {
    let tmp = TempDir::new().unwrap();
    let port = pick_free_port().await;
    let ks = build_pg_state(tmp.path(), "pg_env", port, None, |_| {});

    let cfg = mwsqld::load_config(tmp.path(), &ks).unwrap();
    let daemon = Daemon::bind(tmp.path().to_path_buf(), &cfg, "127.0.0.1", false, ks)
        .await
        .unwrap();
    assert_eq!(daemon.env_count().await, 1);

    let (tx, rx) = broadcast::channel(1);
    let h = tokio::spawn(std::sync::Arc::new(daemon).run(rx));
    tokio::time::sleep(Duration::from_millis(100)).await;
    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), h)
        .await
        .expect("shutdown timed out")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn pg_end_to_end_through_real_backend() {
    let Some(url) = std::env::var("PG_TEST_URL").ok() else {
        eprintln!("skipping: PG_TEST_URL not set");
        return;
    };
    let tmp = TempDir::new().unwrap();
    let port = pick_free_port().await;
    let ks = build_pg_state(tmp.path(), "pg_env", port, Some(&url), |_| {});
    let cfg = mwsqld::load_config(tmp.path(), &ks).unwrap();
    let daemon = Daemon::bind(tmp.path().to_path_buf(), &cfg, "127.0.0.1", false, ks)
        .await
        .unwrap();
    let (tx, rx) = broadcast::channel(1);
    let h = tokio::spawn(std::sync::Arc::new(daemon).run(rx));
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Happy path: connect with the env name as user and the token as
    // password; an allowed SELECT returns a row.
    let conn_str =
        format!("host=127.0.0.1 port={port} user=pg_env password={TOKEN} dbname=postgres");
    let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("connect through proxy");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let rows = client
        .simple_query("SELECT 1 AS one")
        .await
        .expect("select");
    let got = rows.iter().any(|m| {
        matches!(
            m, tokio_postgres::SimpleQueryMessage::Row(r) if r.get(0) == Some("1")
        )
    });
    assert!(got, "expected SELECT 1 to return 1 through the proxy");

    // Firewall: a write under ReadOnly must be rejected by the proxy.
    let err = client.simple_query("DROP TABLE IF EXISTS x").await;
    assert!(err.is_err(), "DROP must be denied by the firewall");

    // A write hidden in a CTE is still a write.
    assert!(
        client
            .simple_query("WITH x AS (UPDATE pg_class SET relname = relname WHERE false RETURNING 1) SELECT * FROM x")
            .await
            .is_err(),
        "DML inside a CTE must be denied under ReadOnly"
    );

    // Session state sticks within a session and never reaches another one.
    client
        .simple_query("SET statement_timeout = '4321ms'")
        .await
        .unwrap();
    assert_eq!(show_timeout(&client).await, "4321ms");
    drop(client);
    let (other, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("second session");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    assert_ne!(
        show_timeout(&other).await,
        "4321ms",
        "first session's SET leaked into the second"
    );

    // A zero-row SELECT still describes its columns.
    let msgs = other
        .simple_query("SELECT 1 AS a, 2 AS b WHERE false")
        .await
        .expect("empty select");
    let cols = msgs.iter().find_map(|m| match m {
        tokio_postgres::SimpleQueryMessage::RowDescription(c) => {
            Some(c.iter().map(|c| c.name().to_string()).collect::<Vec<_>>())
        }
        _ => None,
    });
    assert_eq!(cols, Some(vec!["a".to_string(), "b".to_string()]));

    // The server's SQLSTATE reaches the client, its message doesn't: simple
    // query and Parse both.
    for (err, want) in [
        (other.simple_query("SELECT 1/0").await.unwrap_err(), "22012"),
        (
            other.prepare("SELECT * FROM mw_missing").await.unwrap_err(),
            "42P01",
        ),
    ] {
        let db = err.as_db_error().expect("a server error");
        assert_eq!(db.code().code(), want);
        assert!(!db.message().contains("mw_missing") && !db.message().contains("division"));
    }

    // Extended query protocol (Parse/Bind/Describe/Execute) with a bound
    // scalar parameter — the path DBeaver/pgjdbc use.
    let row = other
        .query_one("SELECT ($1::int + 1) AS v", &[&41i32])
        .await
        .expect("extended scalar param");
    let v: i32 = row.get("v");
    assert_eq!(v, 42, "extended-protocol scalar param failed");

    // Binary array bind parameter via `= ANY($1)` (catalog-introspection
    // pattern). Exercises decode_bin_array end-to-end against real PG.
    let arr: Vec<i32> = vec![1, 3];
    let rows = other
        .query(
            "SELECT x FROM (VALUES (1),(2),(3)) t(x) WHERE x = ANY($1) ORDER BY x",
            &[&arr],
        )
        .await
        .expect("extended array param");
    let got: Vec<i32> = rows.iter().map(|r| r.get::<_, i32>("x")).collect();
    assert_eq!(got, vec![1, 3], "array ANY param failed");

    // Firewall still applies on the extended path.
    assert!(
        other
            .execute("CREATE TABLE evil(x int)", &[])
            .await
            .is_err(),
        "DDL must be denied on the extended path too"
    );

    // Wrong token must fail authentication.
    let bad = format!("host=127.0.0.1 port={port} user=pg_env password=wrong dbname=postgres");
    assert!(
        tokio_postgres::connect(&bad, tokio_postgres::NoTls)
            .await
            .is_err(),
        "wrong token must be rejected"
    );

    tx.send(()).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
}

async fn pg_connect(port: u16) -> tokio_postgres::Client {
    let conn_str =
        format!("host=127.0.0.1 port={port} user=pg_env password={TOKEN} dbname=postgres");
    let (client, connection) = tokio_postgres::connect(&conn_str, tokio_postgres::NoTls)
        .await
        .expect("connect through proxy");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

async fn pg_one(c: &tokio_postgres::Client, sql: &str) -> String {
    c.simple_query(sql)
        .await
        .unwrap()
        .into_iter()
        .find_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => Some(r.get(0).unwrap_or("").to_string()),
            _ => None,
        })
        .unwrap()
}

/// A cleanly ended session's backend connection is reset and reused: same
/// backend pid, none of the previous session's state, the firewall's
/// standard_conforming_strings pinned again, and a describe of an enum column
/// still works (DEALLOCATE ALL would drop tokio-postgres's type lookups).
#[tokio::test]
async fn pg_ended_session_conn_is_reset_and_reused() {
    let Some(url) = std::env::var("PG_TEST_URL").ok() else {
        eprintln!("skipping: PG_TEST_URL not set");
        return;
    };
    let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let db = tokio_postgres::Config::from_str(&url)
        .unwrap()
        .get_dbname()
        .unwrap()
        .to_string();
    admin
        .batch_execute(&format!(
            "DROP TABLE IF EXISTS mw_moods; DROP TYPE IF EXISTS mw_mood; \
             CREATE TYPE mw_mood AS ENUM ('ok', 'meh'); \
             CREATE TABLE mw_moods (m mw_mood); INSERT INTO mw_moods VALUES ('ok'); \
             ALTER DATABASE \"{db}\" SET standard_conforming_strings = off"
        ))
        .await
        .unwrap();

    let tmp = TempDir::new().unwrap();
    let port = pick_free_port().await;
    let ks = build_pg_state(tmp.path(), "pg_env", port, Some(&url), |e| {
        e.pool.max_size = 1;
        e.policy = Policy::Custom {
            allow_dml: true,
            allow_ddl: true,
            allow_admin: false,
        };
    });
    let cfg = mwsqld::load_config(tmp.path(), &ks).unwrap();
    let daemon = Daemon::bind(tmp.path().to_path_buf(), &cfg, "127.0.0.1", false, ks)
        .await
        .unwrap();
    let (tx, rx) = broadcast::channel(1);
    let h = tokio::spawn(std::sync::Arc::new(daemon).run(rx));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let observed = async {
        let a = pg_connect(port).await;
        let a_pid = pg_one(&a, "SELECT pg_backend_pid()").await;
        for sql in [
            "SET statement_timeout = '4321ms'",
            "CREATE TEMP TABLE mw_tmp (x int)",
            "SELECT pg_advisory_lock(4242)",
        ] {
            a.simple_query(sql).await.unwrap();
        }
        // Prepare = Parse + Describe: the proxy looks up the enum type.
        let moods = a.prepare("SELECT m FROM mw_moods").await.unwrap();
        assert_eq!(moods.columns().len(), 1);
        drop(a);
        tokio::time::sleep(Duration::from_millis(200)).await;

        let b = pg_connect(port).await;
        let got = [
            pg_one(&b, "SELECT pg_backend_pid()").await,
            pg_one(&b, "SHOW statement_timeout").await,
            pg_one(&b, "SELECT count(*) FROM pg_tables WHERE tablename = 'mw_tmp'").await,
            pg_one(
                &b,
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()",
            )
            .await,
            pg_one(&b, "SHOW standard_conforming_strings").await,
        ];
        let described = b
            .prepare("SELECT m FROM mw_moods")
            .await
            .map(|s| s.columns().len());
        (a_pid, got, described)
    }
    .await;
    admin
        .batch_execute(&format!(
            "ALTER DATABASE \"{db}\" RESET standard_conforming_strings"
        ))
        .await
        .unwrap();
    tx.send(()).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), h).await;

    let (a_pid, got, described) = observed;
    assert_eq!(got[0], a_pid, "the next session reuses the connection");
    assert_ne!(got[1], "4321ms", "SET leaked");
    assert_eq!(got[2], "0", "temp table leaked");
    assert_eq!(got[3], "0", "advisory lock leaked");
    assert_eq!(got[4], "on", "standard_conforming_strings not pinned again");
    assert_eq!(described.unwrap(), 1, "describe after DISCARD ALL");
}

/// A statement past the env's query timeout is cancelled on the backend and
/// the client gets 57014; the session stays usable.
#[tokio::test]
async fn pg_query_timeout_cancels_and_keeps_the_session() {
    let Some(url) = std::env::var("PG_TEST_URL").ok() else {
        eprintln!("skipping: PG_TEST_URL not set");
        return;
    };
    let tmp = TempDir::new().unwrap();
    let port = pick_free_port().await;
    let ks = build_pg_state(tmp.path(), "pg_env", port, Some(&url), |e| {
        e.pool.query_timeout_secs = 1;
    });
    let cfg = mwsqld::load_config(tmp.path(), &ks).unwrap();
    let daemon = Daemon::bind(tmp.path().to_path_buf(), &cfg, "127.0.0.1", false, ks)
        .await
        .unwrap();
    let (tx, rx) = broadcast::channel(1);
    let h = tokio::spawn(std::sync::Arc::new(daemon).run(rx));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let c = pg_connect(port).await;
    let started = std::time::Instant::now();
    let err = c.simple_query("SELECT pg_sleep(5)").await.unwrap_err();
    let elapsed = started.elapsed();
    let code = err.as_db_error().map(|d| d.code().code().to_string());
    let after = c.simple_query("SELECT 1").await.map(|_| ());
    // Inside a transaction: 57014 aborts it, as a direct cancel would; the
    // client rolls back and carries on.
    c.simple_query("BEGIN").await.unwrap();
    let in_txn = c
        .simple_query("SELECT pg_sleep(5)")
        .await
        .unwrap_err()
        .as_db_error()
        .map(|d| d.code().code().to_string());
    let aborted = c
        .simple_query("SELECT 1")
        .await
        .unwrap_err()
        .as_db_error()
        .map(|d| d.code().code().to_string());
    c.simple_query("ROLLBACK").await.unwrap();
    let recovered = c.simple_query("SELECT 1").await.map(|_| ());
    tx.send(()).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), h).await;

    assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
    assert_eq!(code.as_deref(), Some("57014"));
    after.expect("the session survives the timeout");
    assert_eq!(in_txn.as_deref(), Some("57014"));
    assert_eq!(
        aborted.as_deref(),
        Some("25P02"),
        "the transaction is aborted"
    );
    recovered.expect("usable after ROLLBACK");
}

/// A failed prepare leaves tokio-postgres's named statement on the server, so
/// that connection is never handed to another session.
#[tokio::test]
async fn pg_conn_after_a_failed_prepare_is_not_reused() {
    let Some(url) = std::env::var("PG_TEST_URL").ok() else {
        eprintln!("skipping: PG_TEST_URL not set");
        return;
    };
    let tmp = TempDir::new().unwrap();
    let port = pick_free_port().await;
    let ks = build_pg_state(tmp.path(), "pg_env", port, Some(&url), |e| {
        e.pool.max_size = 1;
    });
    let cfg = mwsqld::load_config(tmp.path(), &ks).unwrap();
    let daemon = Daemon::bind(tmp.path().to_path_buf(), &cfg, "127.0.0.1", false, ks)
        .await
        .unwrap();
    let (tx, rx) = broadcast::channel(1);
    let h = tokio::spawn(std::sync::Arc::new(daemon).run(rx));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let a = pg_connect(port).await;
    let a_pid = pg_one(&a, "SELECT pg_backend_pid()").await;
    let failed = a.prepare("SELECT * FROM mw_no_such_table").await;
    drop(a);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let b = pg_connect(port).await;
    let b_pid = pg_one(&b, "SELECT pg_backend_pid()").await;
    tx.send(()).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), h).await;

    assert!(failed.is_err());
    assert_ne!(
        a_pid, b_pid,
        "the connection was reused after a failed prepare"
    );
}

/// A callable function can PREPARE through SQL, keeping the client's
/// literals in pg_prepared_statements; that connection is closed, not reused.
#[tokio::test]
async fn pg_conn_with_a_sql_prepared_statement_is_not_reused() {
    let Some(url) = std::env::var("PG_TEST_URL").ok() else {
        eprintln!("skipping: PG_TEST_URL not set");
        return;
    };
    let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    admin
        .batch_execute(
            "CREATE OR REPLACE FUNCTION mw_prep(t text) RETURNS int LANGUAGE plpgsql AS $$ \
             BEGIN EXECUTE format('PREPARE mw_p AS SELECT %L', t); RETURN 1; END $$",
        )
        .await
        .unwrap();

    let tmp = TempDir::new().unwrap();
    let port = pick_free_port().await;
    let ks = build_pg_state(tmp.path(), "pg_env", port, Some(&url), |e| {
        e.pool.max_size = 1;
    });
    let cfg = mwsqld::load_config(tmp.path(), &ks).unwrap();
    let daemon = Daemon::bind(tmp.path().to_path_buf(), &cfg, "127.0.0.1", false, ks)
        .await
        .unwrap();
    let (tx, rx) = broadcast::channel(1);
    let h = tokio::spawn(std::sync::Arc::new(daemon).run(rx));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let a = pg_connect(port).await;
    let a_pid = pg_one(&a, "SELECT pg_backend_pid()").await;
    let called = pg_one(&a, "SELECT mw_prep('a secret')").await;
    drop(a);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let b = pg_connect(port).await;
    let b_pid = pg_one(&b, "SELECT pg_backend_pid()").await;
    let leaked = pg_one(
        &b,
        "SELECT count(*) FROM pg_prepared_statements WHERE from_sql",
    )
    .await;
    tx.send(()).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), h).await;

    assert_eq!(called, "1");
    assert_ne!(a_pid, b_pid, "the connection was reused");
    assert_eq!(leaked, "0", "the next session sees the prepared statement");
}

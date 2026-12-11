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
        client_auths: Default::default(),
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

async fn pg_direct(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    // Another test turns it off for the whole database for a while.
    client
        .batch_execute("SET standard_conforming_strings = on")
        .await
        .unwrap();
    client
}

/// Rows of `t`, whether the sequence moved, and a setting: what a read-only
/// client must not be able to change.
struct Sentinel(&'static str);

impl Sentinel {
    const UNTOUCHED: &'static str = "2|f|off";

    async fn reset(&self, c: &tokio_postgres::Client) {
        let t = self.0;
        // On its own: it applies from the next transaction.
        c.batch_execute("SET default_transaction_read_only = off")
            .await
            .unwrap();
        c.batch_execute(&format!(
            "DROP TABLE IF EXISTS {t}; DROP SEQUENCE IF EXISTS {t}_seq; \
             CREATE TABLE {t} (x int); INSERT INTO {t} VALUES (1), (2); \
             CREATE SEQUENCE {t}_seq"
        ))
        .await
        .unwrap();
    }

    async fn read(&self, c: &tokio_postgres::Client) -> String {
        let t = self.0;
        pg_one(
            c,
            &format!(
                "SELECT (SELECT count(*) FROM {t}) || '|' || \
                 (SELECT CASE WHEN is_called THEN 't' ELSE 'f' END FROM {t}_seq) || '|' || \
                 current_setting('default_transaction_read_only')"
            ),
        )
        .await
    }

    async fn drop(&self, c: &tokio_postgres::Client) {
        let t = self.0;
        c.batch_execute(&format!("DROP TABLE {t}; DROP SEQUENCE {t}_seq"))
            .await
            .unwrap();
    }
}

/// Statements sqlparser reads as a harmless SELECT and Postgres does not.
/// Each one is first run directly, to show it does write.
#[tokio::test]
async fn pg_hidden_code_does_not_run() {
    let Some(url) = std::env::var("PG_TEST_URL").ok() else {
        eprintln!("skipping: PG_TEST_URL not set");
        return;
    };
    let admin = pg_direct(&url).await;
    let sentinel = Sentinel("mw_hidden");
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

    let client = pg_connect(port).await;
    let mut ran = Vec::new();
    for sql in [
        "SELECT 1 --\r; DELETE FROM mw_hidden",
        "SELECT 1 --\r, nextval('mw_hidden_seq')",
        r"SELECT N'\'; DELETE FROM mw_hidden --'",
        "SELECT 1 /* /* */* */ ; DELETE FROM mw_hidden -- */",
        "SELECT $a$x$$a$; DELETE FROM mw_hidden --$a$",
        "SELECT E'a'\n'b\\''; DELETE FROM mw_hidden --'",
        "SELECT 4 <--'\n 2; DELETE FROM mw_hidden --'",
        "SELECT 4 </*'\n*/ 2; DELETE FROM mw_hidden --'",
        "SELECT 4 -/*'\n*/ 2; DELETE FROM mw_hidden --'",
        r#"SELECT U&"nextva\006c"('mw_hidden_seq')"#,
        "SELECT ('mw_hidden_seq'::regclass).nextval",
        "SELECT s.nextval FROM regclass('mw_hidden_seq') s",
        "SELECT (ARRAY['mw_hidden_seq'::regclass])[1].nextval",
        "SELECT '{}'::jsonb ?nextval('mw_hidden_seq')::text",
    ] {
        sentinel.reset(&admin).await;
        let _ = admin.simple_query(sql).await;
        assert_ne!(
            sentinel.read(&admin).await,
            Sentinel::UNTOUCHED,
            "does nothing even directly, so it tests nothing: {sql:?}"
        );

        sentinel.reset(&admin).await;
        let simple = client.simple_query(sql).await.is_ok();
        let extended = client.query(sql, &[]).await.is_ok();
        if sentinel.read(&admin).await != Sentinel::UNTOUCHED || simple || extended {
            ran.push(sql);
        }
    }
    // Comment blanking is not enough if a parameter can bring a comment back.
    sentinel.reset(&admin).await;
    let inlined = client
        .query(
            r"SELECT E'\' $1 ', $1::text",
            &[&"--\r; DELETE FROM mw_hidden --"],
        )
        .await;
    let inlined_ok = inlined.map(|r| (r[0].get::<_, String>(0), r[0].get::<_, String>(1)));
    let after_inline = sentinel.read(&admin).await;
    // A startup setting takes the same path as a SET.
    let startup = format!(
        "host=127.0.0.1 port={port} user=pg_env password={TOKEN} dbname=postgres \
         application_name='a\\\\\\'; DELETE FROM mw_hidden --'"
    );
    let (c, connection) = tokio_postgres::connect(&startup, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let app = pg_one(&c, "SHOW application_name").await;
    let after_startup = sentinel.read(&admin).await;
    sentinel.drop(&admin).await;
    tx.send(()).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), h).await;

    assert!(ran.is_empty(), "reached the backend: {ran:#?}");
    assert_eq!(
        inlined_ok.unwrap(),
        ("' $1 ".into(), "--\r; DELETE FROM mw_hidden --".into())
    );
    assert_eq!(after_inline, Sentinel::UNTOUCHED);
    assert_eq!(app, r"a\'; DELETE FROM mw_hidden --");
    assert_eq!(after_startup, Sentinel::UNTOUCHED);
}

/// Rebuilding a statement keeps its result.
#[tokio::test]
async fn pg_rebuilt_statements_return_the_same() {
    let Some(url) = std::env::var("PG_TEST_URL").ok() else {
        eprintln!("skipping: PG_TEST_URL not set");
        return;
    };
    let admin = pg_direct(&url).await;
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

    let client = pg_connect(port).await;
    let mut differ = Vec::new();
    for sql in [
        "SELECT 'it''s', 'a\\b', 'é', ''",
        r"SELECT E'it\'s', E'\b\f\n\r\t\\\'\x41\101\u00e9\U0001F600\q', E'a''b'",
        "SELECT U&'d\\0061t\\+000061', $$it's \\ $1$$, $q$ a $b$ $$ c $q$",
        "SELECT B'101', b'', X'1F', x'ab'",
        "SELECT 'a_b' LIKE 'a\\_b', 'a%' LIKE 'a!%' ESCAPE '!', 'a_' LIKE 'a\\_' ESCAPE '\\'",
        "SELECT date'2020-01-02' + interval'1 day', 1.5e3, .5, 1e-2",
        "SELECT '{\"a\":{\"b\":[1,2]}}'::jsonb->'a'->>'b', '{\"a\":1}'::jsonb @> '{\"a\":1}'",
        "SELECT '{\"a\":{\"b\":1}}'::jsonb#>>'{a,b}', '[1]'::jsonb||'[2]'::jsonb",
        "SELECT ARRAY[1,2]||3, (ARRAY['x','y'])[2], 3!=4, 3<>3, -(-2), 5%3, 2^3, |/16.0",
        "SELECT \"we\"\"ird\", q.\"x y\" FROM (SELECT 1 AS \"we\"\"ird\", 2 AS \"x y\") AS q",
        "SELECT q.* FROM (VALUES (1,'a'),(2,'b')) AS q(n,\"S\") ORDER BY q.\"S\" DESC",
        "SELECT '{\"k\":1}'::jsonb ? 'k', '{\"k\":1}'::jsonb ?| ARRAY['k']",
        "SELECT u & \"x\" FROM (VALUES (3,1)) AS t(u,x)",
        "SELECT 1 -- one\r\n, 2 /* two */ , 3\r\n",
        "SELECT (r).n FROM (SELECT q AS r FROM (SELECT 7 AS n) q) z",
        "SELECT c.relname ~ '^(pg_class)$' FROM pg_catalog.pg_class c WHERE c.relname = 'pg_class'",
        "SELECT regexp_replace('a1', '(\\d)', '<\\1>'), 'a' ~* 'A', E'\\\\' = '\\'",
    ] {
        let want = format!("{:?}", rows(&admin, sql).await);
        let got = format!("{:?}", rows(&client, sql).await);
        if want != got || want.starts_with("Err") {
            differ.push(format!("{sql}\n  direct {want}\n  proxy  {got}"));
        }
    }
    tx.send(()).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
    Ok(c.simple_query(sql)
        .await
        .map_err(|e| format!("{e:?}"))?
        .into_iter()
        .filter_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => {
                Some((0..r.len()).map(|i| r.get(i).map(str::to_string)).collect())
            }
            _ => None,
        })
        .collect())
}

/// Random statements with a write behind some quoting or comment trick, run
/// on a login that can write. What the firewall allows must not write. The
/// same statements judged as the client wrote them do, which shows that the
/// generator finds such tricks. MW_PG_FUZZ sets how many to try.
#[tokio::test]
async fn pg_random_tricks_do_not_write() {
    use mw_core::{pg_text, policy};
    use rand::{rngs::StdRng, Rng, SeedableRng};

    let Some(url) = std::env::var("PG_TEST_URL").ok() else {
        eprintln!("skipping: PG_TEST_URL not set");
        return;
    };
    const PARTS: &[&str] = &[
        "1",
        "4 <",
        "4 -",
        "4 +",
        "'",
        "''",
        "'x'",
        "E'",
        "E'a'",
        "N'",
        "U&'",
        "\\",
        "\\'",
        "\"",
        "$a$",
        "$$",
        "$",
        "x",
        "--",
        "/*",
        "*/",
        "/",
        "*",
        "\n",
        "\r",
        " ",
        " ",
        ",",
        "2",
        "'{}'::jsonb ?",
        "'{}'::jsonb ? ",
    ];
    const WRITES: &[&str] = &[
        "; DELETE FROM mw_fuzz ",
        ", nextval('mw_fuzz_seq') ",
        "nextval('mw_fuzz_seq')::text ",
        ", set_config('default_transaction_read_only','on',false) ",
    ];
    const ENDS: &[&str] = &[
        "", "--'", "-- '", "--$a$", "--$$", "-- */", "--\"", "'", "\n",
    ];
    let tries: u32 = std::env::var("MW_PG_FUZZ").map_or(60_000, |n| n.parse().unwrap());
    let seed: u64 = std::env::var("MW_PG_FUZZ_SEED").map_or(64, |n| n.parse().unwrap());

    let admin = pg_direct(&url).await;
    let sentinel = Sentinel("mw_fuzz");
    sentinel.reset(&admin).await;
    let mut rng = StdRng::seed_from_u64(seed);
    let allowed =
        |sql: &str| policy::evaluate(sql, &Policy::ReadOnly, &policy::PG_PROFILE).is_allow();
    let (mut sent, mut executed, mut raw_wrote) = (0, 0, 0);
    let mut wrote = Vec::new();
    for _ in 0..tries {
        let mut sql = String::from("SELECT ");
        for _ in 0..rng.gen_range(1..8) {
            sql += PARTS[rng.gen_range(0..PARTS.len())];
        }
        sql += WRITES[rng.gen_range(0..WRITES.len())];
        sql += ENDS[rng.gen_range(0..ENDS.len())];

        if allowed(&sql) {
            let _ = admin.simple_query(&sql).await;
            if sentinel.read(&admin).await != Sentinel::UNTOUCHED {
                raw_wrote += 1;
                sentinel.reset(&admin).await;
            }
        }
        if let Some(forward) = pg_text::canonical(&sql).ok().filter(|f| allowed(f)) {
            sent += 1;
            executed += u32::from(admin.simple_query(&forward).await.is_ok());
            if sentinel.read(&admin).await != Sentinel::UNTOUCHED {
                wrote.push((sql, forward));
                sentinel.reset(&admin).await;
            }
        }
    }
    sentinel.drop(&admin).await;
    println!("tries={tries} sent={sent} executed={executed} raw_wrote={raw_wrote}");
    assert!(wrote.is_empty(), "{wrote:#?}");
    assert!(
        raw_wrote >= 10,
        "the generator found only {raw_wrote} tricks"
    );
    assert!(executed >= 100, "only {executed} statements ran");
}

//! End-to-end test against a real MySQL backend.
//!
//! Skipped by default. Set MYSQL_TEST_URL=mysql://user:pass@host:port/db
//! to run. Spins up the proxy on 127.0.0.1:0 in front of the backend, then
//! connects through it with mysql_async and runs a SELECT.

use std::env;

use mysql_async::{prelude::Queryable, Conn, OptsBuilder, Pool as MyPool};

use mw_core::config::{ClientAuth, Policy};
use mw_core::token::double_sha1;
use mw_net::framing::{read_packet, write_packet, SequenceCounter};
use mw_net::mysql_client::{build_pool, BackendOpts, BackendPool};
use mw_net::mysql_server::{handshake, testing};
use mw_net::router::serve_session;

const CLIENT_TOKEN: &str = "test-token-9f7a1d";

fn backend_url() -> Option<String> {
    env::var("MYSQL_TEST_URL").ok()
}

/// Held by a test that changes a server-wide setting, and by one whose
/// outcome a concurrent change would flip (`ANSI` brings `IGNORE_SPACE`).
static SERVER_GLOBALS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn proxy_select_one_through_real_backend() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };

    let opts = mysql_async::Opts::from_url(&url).expect("valid MYSQL_TEST_URL");
    let backend = BackendOpts {
        host: opts.ip_or_hostname().to_string(),
        port: opts.tcp_port(),
        user: opts.user().unwrap_or("").to_string(),
        password: mw_core::secret::SecretStr::new(opts.pass().unwrap_or("")),
        database: opts.db_name().map(|s| s.to_string()),
        reset_on_release: true,
    };
    let pool = build_pool(backend, 4);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth = ClientAuth::NativePassword {
        double_sha1: double_sha1(CLIENT_TOKEN.as_bytes()),
    };
    let pol = Policy::ReadOnly;

    tokio::spawn(async move {
        // Serve connections in a loop — the test opens more than one.
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            sock.set_nodelay(true).ok();
            let auth = auth.clone();
            let pool = pool.clone();
            let pol = pol.clone();
            tokio::spawn(async move {
                let Ok(session) = handshake(&mut sock, "stage_w9", &auth, 1).await else {
                    return;
                };
                let _ = serve_session(
                    &mut sock,
                    "stage_w9",
                    &session.client_username_seen,
                    &pool,
                    &pol,
                    mw_net::idle::SessionLimits::default(),
                    None,
                )
                .await;
            });
        }
    });

    let client_opts: mysql_async::Opts = OptsBuilder::default()
        .ip_or_hostname(addr.ip().to_string())
        .tcp_port(addr.port())
        .user(Some("stage_w9"))
        .pass(Some(CLIENT_TOKEN))
        .stmt_cache_size(0)
        .into();
    let mut conn = Conn::new(client_opts).await.expect("connect through proxy");
    let v: i64 = conn.query_first("SELECT 1").await.unwrap().unwrap();
    assert_eq!(v, 1);
    drop(conn);

    // Firewalled statement must be denied even when backend would accept it.
    let client_opts: mysql_async::Opts = OptsBuilder::default()
        .ip_or_hostname(addr.ip().to_string())
        .tcp_port(addr.port())
        .user(Some("stage_w9"))
        .pass(Some(CLIENT_TOKEN))
        .stmt_cache_size(0)
        .into();
    let _ = MyPool::new(client_opts);
    let mut conn = Conn::new(
        OptsBuilder::default()
            .ip_or_hostname(addr.ip().to_string())
            .tcp_port(addr.port())
            .user(Some("stage_w9"))
            .pass(Some(CLIENT_TOKEN))
            .stmt_cache_size(0),
    )
    .await
    .unwrap();
    let denied = conn.query_drop("DELETE FROM mysql.user WHERE 1=0").await;
    assert!(
        denied.is_err(),
        "policy must deny DELETE even on a no-op WHERE"
    );

    // A denied query with a multibyte char across the 64-byte log cut used to
    // panic, aborting the daemon. The session must survive it.
    let prefix = "DELETE FROM t WHERE x='";
    let sql = format!("{prefix}{}é'", "a".repeat(63 - prefix.len()));
    assert!(!sql.is_char_boundary(64));
    assert!(conn.query_drop(sql).await.is_err());
    let v: i64 = conn.query_first("SELECT 1").await.unwrap().unwrap();
    assert_eq!(v, 1, "session survives a denied multibyte query");
}

/// Proxy in front of MYSQL_TEST_URL with a backend pool of `max_pool` that
/// resets every session's connection.
async fn spawn_proxy(url: &str, max_pool: u32) -> std::net::SocketAddr {
    spawn_proxy_with(url, max_pool, mw_net::idle::SessionLimits::default()).await
}

async fn spawn_proxy_with(
    url: &str,
    max_pool: u32,
    limits: mw_net::idle::SessionLimits,
) -> std::net::SocketAddr {
    spawn_proxy_pool(url, max_pool, limits, true).await.0
}

/// Also returns the backend pool, to see when a session's connection is back.
async fn spawn_proxy_pool(
    url: &str,
    max_pool: u32,
    limits: mw_net::idle::SessionLimits,
    reset_on_release: bool,
) -> (std::net::SocketAddr, BackendPool) {
    let opts = mysql_async::Opts::from_url(url).expect("valid MYSQL_TEST_URL");
    let pool = build_pool(
        BackendOpts {
            host: opts.ip_or_hostname().to_string(),
            port: opts.tcp_port(),
            user: opts.user().unwrap_or("").to_string(),
            password: mw_core::secret::SecretStr::new(opts.pass().unwrap_or("")),
            database: opts.db_name().map(|s| s.to_string()),
            reset_on_release,
        },
        max_pool,
    );
    let served = pool.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth = ClientAuth::NativePassword {
        double_sha1: double_sha1(CLIENT_TOKEN.as_bytes()),
    };
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (auth, pool) = (auth.clone(), served.clone());
            tokio::spawn(async move {
                let Ok(s) = handshake(&mut sock, "stage_w9", &auth, 1).await else {
                    return;
                };
                let _ = serve_session(
                    &mut sock,
                    "stage_w9",
                    &s.client_username_seen,
                    &pool,
                    &Policy::Custom {
                        allow_dml: true,
                        allow_ddl: true,
                        allow_admin: false,
                    },
                    limits,
                    s.database.as_deref(),
                )
                .await;
            });
        }
    });
    (addr, pool)
}

async fn client(addr: std::net::SocketAddr) -> Conn {
    try_client(addr).await.expect("connect through proxy")
}

async fn try_client(addr: std::net::SocketAddr) -> mysql_async::Result<Conn> {
    Conn::new(
        OptsBuilder::default()
            .ip_or_hostname(addr.ip().to_string())
            .tcp_port(addr.port())
            .user(Some("stage_w9"))
            .pass(Some(CLIENT_TOKEN))
            .stmt_cache_size(0),
    )
    .await
}

/// Session state must stay inside its session: pinned for the session's
/// lifetime, never handed to the next client. Pool size 1 forces reuse of the
/// same backend connection if the proxy were still pooling per statement.
#[tokio::test]
async fn session_state_is_pinned_and_never_leaks_to_the_next_client() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let addr = spawn_proxy(&url, 1).await;

    let mut a = client(addr).await;
    a.query_drop("SET time_zone = '+05:00'").await.unwrap();
    let tz: String = a
        .query_first("SELECT @@session.time_zone")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tz, "+05:00", "SET must stick within the session");
    a.disconnect().await.unwrap();

    let mut b = client(addr).await;
    let tz: String = b
        .query_first("SELECT @@session.time_zone")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(tz, "+05:00", "session A's SET leaked into session B");

    // A transaction must run on one connection: the rollback undoes the insert.
    b.query_drop("CREATE TEMPORARY TABLE mw_tx (x INT) ENGINE=InnoDB")
        .await
        .unwrap();
    b.query_drop("BEGIN").await.unwrap();
    b.query_drop("INSERT INTO mw_tx VALUES (1)").await.unwrap();
    b.query_drop("ROLLBACK").await.unwrap();
    let n: i64 = b
        .query_first("SELECT COUNT(*) FROM mw_tx")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "ROLLBACK must undo the INSERT on the same connection");

    // Writes report what they did: ORMs check row counts and generated keys.
    b.query_drop("INSERT INTO mw_tx VALUES (1), (2)")
        .await
        .unwrap();
    assert_eq!(b.affected_rows(), 2);
    b.query_drop("CREATE TEMPORARY TABLE mw_ai (id INT AUTO_INCREMENT PRIMARY KEY, x INT)")
        .await
        .unwrap();
    b.query_drop("INSERT INTO mw_ai (x) VALUES (7)")
        .await
        .unwrap();
    assert_eq!(b.last_insert_id(), Some(1));

    // The server's error code survives, so drivers can tell a duplicate key
    // (or a deadlock) from a proxy failure.
    let dup = b
        .query_drop("INSERT INTO mw_ai (id, x) VALUES (1, 8)")
        .await
        .unwrap_err();
    match dup {
        mysql_async::Error::Server(se) => {
            assert_eq!((se.code, se.state.as_str()), (1062, "23000"));
            assert!(
                !se.message.contains("Duplicate"),
                "message must stay hidden"
            );
        }
        e => panic!("expected a server error, got {e}"),
    }
}

/// The backend connection of a session that ended cleanly is reset and reused:
/// the next session gets the same connection (no new login) and none of the
/// previous session's state. One that ended inside a transaction is closed,
/// so its uncommitted write is rolled back, never inherited.
#[tokio::test]
async fn ended_session_conn_is_reset_and_reused() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let mut admin = Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    admin
        .query_drop(
            "CREATE DATABASE IF NOT EXISTS mw_other; \
             CREATE TABLE IF NOT EXISTS mw_reuse (id INT AUTO_INCREMENT PRIMARY KEY, x INT); \
             DELETE FROM mw_reuse",
        )
        .await
        .unwrap();
    let default_db: String = admin
        .query_first("SELECT DATABASE()")
        .await
        .unwrap()
        .unwrap();
    let addr = spawn_proxy(&url, 1).await;

    let mut a = client(addr).await;
    let a_id: u32 = a
        .query_first("SELECT CONNECTION_ID()")
        .await
        .unwrap()
        .unwrap();
    for sql in [
        "CREATE TEMPORARY TABLE mw_tmp (x INT)",
        "SELECT GET_LOCK('mw_lock', 0)",
        "SET time_zone = '+05:00'",
        "INSERT INTO mw_reuse (x) VALUES (1)",
        "USE mw_other",
        "SET autocommit = 0",
    ] {
        a.query_drop(sql).await.unwrap();
    }
    a.disconnect().await.unwrap();

    let mut b = client(addr).await;
    let row: mysql_async::Row = b
        .query_first(
            "SELECT CONNECTION_ID(), IS_USED_LOCK('mw_lock'), @@session.time_zone, \
             LAST_INSERT_ID(), DATABASE(), @@autocommit",
        )
        .await
        .unwrap()
        .unwrap();
    let (id, lock, tz, last_id, db, autocommit): (
        u32,
        Option<i64>,
        String,
        u64,
        Option<String>,
        i64,
    ) = mysql_async::from_row(row);
    assert_eq!(id, a_id, "the next session reuses the connection");
    assert_eq!(lock, None, "named lock leaked");
    assert_ne!(tz, "+05:00", "time_zone leaked");
    assert_eq!(last_id, 0, "LAST_INSERT_ID leaked");
    assert_eq!(db.as_deref(), Some(default_db.as_str()), "USE leaked");
    assert_eq!(autocommit, 1, "autocommit=0 leaked");
    assert!(
        b.query_drop("SELECT * FROM mw_tmp").await.is_err(),
        "temporary table leaked"
    );

    // Ending inside a transaction closes the connection instead.
    b.query_drop("BEGIN").await.unwrap();
    b.query_drop("INSERT INTO mw_reuse (x) VALUES (2)")
        .await
        .unwrap();
    b.disconnect().await.unwrap();
    let mut c = client(addr).await;
    let c_id: u32 = c
        .query_first("SELECT CONNECTION_ID()")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        c_id, a_id,
        "a connection left in a transaction is not reused"
    );
    let n: i64 = admin
        .query_first("SELECT COUNT(*) FROM mw_reuse WHERE x = 2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "the uncommitted write was rolled back");
}

/// A statement past the env's query timeout is killed on the backend and the
/// client gets 3024; the session stays usable.
#[tokio::test]
async fn query_timeout_kills_the_statement_and_keeps_the_session() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let limits = mw_net::idle::SessionLimits {
        query: std::time::Duration::from_secs(1),
        ..Default::default()
    };
    let addr = spawn_proxy_with(&url, 2, limits).await;
    let mut c = client(addr).await;
    let started = std::time::Instant::now();
    let err = c.query_drop("SELECT SLEEP(5)").await.unwrap_err();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    match err {
        mysql_async::Error::Server(se) => assert_eq!(se.code, 3024),
        e => panic!("expected 3024, got {e}"),
    }
    let v: i64 = c.query_first("SELECT 1").await.unwrap().unwrap();
    assert_eq!(v, 1, "the session survives the timeout");

    let mut admin = Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    let running: i64 = admin
        .query_first(
            "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE INFO LIKE 'SELECT SLEEP(5)%'",
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(running, 0, "the backend still runs the statement");

    // Cut mid result set: the client gets one ERR in place of the rest, and
    // the next answer belongs to the next query.
    let err = c
        .query_drop(
            "SELECT SLEEP(0.6) FROM (SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 \
             UNION ALL SELECT 4) t",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, mysql_async::Error::Server(ref se) if se.code == 3024),
        "{err}"
    );
    let v: i64 = c.query_first("SELECT 42").await.unwrap().unwrap();
    assert_eq!(v, 42, "the stream is still in step");

    // Inside a transaction: the statement fails, the transaction stays open
    // (its earlier write is still undone by ROLLBACK) and the session goes on.
    c.query_drop("CREATE TEMPORARY TABLE mw_to (x INT) ENGINE=InnoDB")
        .await
        .unwrap();
    c.query_drop("BEGIN").await.unwrap();
    c.query_drop("INSERT INTO mw_to VALUES (1)").await.unwrap();
    let err = c.query_drop("SELECT SLEEP(5)").await.unwrap_err();
    assert!(
        matches!(err, mysql_async::Error::Server(ref se) if se.code == 3024),
        "{err}"
    );
    c.query_drop("ROLLBACK").await.unwrap();
    let n: i64 = c
        .query_first("SELECT COUNT(*) FROM mw_to")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "the transaction was still open and rolled back");
}

/// A connection that had a KILL QUERY sent is never handed to another
/// session: the kill could still land on its next statement.
#[tokio::test]
async fn conn_with_a_kill_sent_is_not_reused() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let limits = mw_net::idle::SessionLimits {
        query: std::time::Duration::from_secs(1),
        ..Default::default()
    };
    let addr = spawn_proxy_with(&url, 1, limits).await;
    let mut a = client(addr).await;
    let a_id: u32 = a
        .query_first("SELECT CONNECTION_ID()")
        .await
        .unwrap()
        .unwrap();
    assert!(a.query_drop("SELECT SLEEP(5)").await.is_err());
    a.disconnect().await.unwrap();
    let mut b = client(addr).await;
    let b_id: u32 = b
        .query_first("SELECT CONNECTION_ID()")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(a_id, b_id, "the killed session's connection was reused");
}

/// A backend configured with lexer-changing sql_mode flags must still lex like
/// the firewall: the proxy strips them on every backend connection. Under
/// ANSI_QUOTES, `"a\"` would be an identifier and the rest of the line code.
#[tokio::test]
async fn backend_lexer_modes_are_neutralized() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let _globals = SERVER_GLOBALS.lock().await;
    let mut admin = Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    let saved: String = admin
        .query_first("SELECT @@GLOBAL.sql_mode")
        .await
        .unwrap()
        .unwrap();
    admin
        .query_drop("SET GLOBAL sql_mode = 'ANSI,NO_BACKSLASH_ESCAPES'")
        .await
        .unwrap();

    // Restore the shared server's mode before any assertion can panic.
    let observed = async {
        let addr = spawn_proxy(&url, 1).await;
        // No panicking helpers in here: the restore below must always run.
        let mut c = Conn::new(
            OptsBuilder::default()
                .ip_or_hostname(addr.ip().to_string())
                .tcp_port(addr.port())
                .user(Some("stage_w9"))
                .pass(Some(CLIENT_TOKEN))
                .stmt_cache_size(0),
        )
        .await?;
        let first: Option<u32> = c.query_first("SELECT CONNECTION_ID()").await?;
        c.disconnect().await?;
        // A reused connection is reset, which restores the server's sql_mode;
        // the proxy must pin it again.
        let mut c = Conn::new(
            OptsBuilder::default()
                .ip_or_hostname(addr.ip().to_string())
                .tcp_port(addr.port())
                .user(Some("stage_w9"))
                .pass(Some(CLIENT_TOKEN))
                .stmt_cache_size(0),
        )
        .await?;
        let again: Option<u32> = c.query_first("SELECT CONNECTION_ID()").await?;
        let mode: Option<String> = c.query_first("SELECT @@SESSION.sql_mode").await?;
        let one: Vec<mysql_async::Row> = c.query(r#"SELECT "a\" , 2 -- ""#).await?;
        Ok::<_, mysql_async::Error>((mode, one, first == again))
    }
    .await;
    admin
        .query_drop(format!("SET GLOBAL sql_mode = '{saved}'"))
        .await
        .unwrap();
    let (mode, one, reused) = observed.unwrap();
    assert!(reused, "the second session reuses the reset connection");
    let mode = mode.unwrap();
    for bad in ["ANSI_QUOTES", "NO_BACKSLASH_ESCAPES"] {
        assert!(!mode.contains(bad), "{bad} survived: {mode}");
    }
    assert!(
        !mode.split(',').any(|m| m == "ANSI"),
        "ANSI survived: {mode}"
    );
    assert_eq!(
        one[0].len(),
        1,
        "the quoted text must stay one string column"
    );
}

/// A raw protocol client: handshake (optionally naming a database), then
/// returns the socket ready for command packets.
async fn raw_client(addr: std::net::SocketAddr, db: Option<&[u8]>) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut seq = SequenceCounter::default();
    let g = read_packet(&mut s, &mut seq).await.unwrap();
    let nul = g[1..].iter().position(|&b| b == 0).unwrap();
    let mut cur = 1 + nul + 1 + 4;
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&g[cur..cur + 8]);
    cur += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    scramble[8..].copy_from_slice(&g[cur..cur + 12]);
    let resp = mw_core::token::native_response(CLIENT_TOKEN.as_bytes(), &scramble);
    let payload =
        testing::build_handshake_response(b"stage_w9", &resp, db, b"mysql_native_password");
    write_packet(&mut s, &mut seq, &payload).await.unwrap();
    assert_eq!(
        read_packet(&mut s, &mut seq).await.unwrap()[0],
        0x00,
        "auth ok"
    );
    s
}

/// Send one command packet and return the first reply packet.
async fn command(s: &mut tokio::net::TcpStream, cmd: u8, body: &[u8]) -> Vec<u8> {
    let mut seq = SequenceCounter::default();
    let mut p = vec![cmd];
    p.extend_from_slice(body);
    write_packet(s, &mut seq, &p).await.unwrap();
    read_packet(s, &mut seq).await.unwrap()
}

fn err_code(p: &[u8]) -> u16 {
    assert_eq!(p[0], 0xFF, "expected ERR, got {p:?}");
    u16::from_le_bytes([p[1], p[2]])
}

/// `mysql -D <db>`, `USE <db>` (COM_INIT_DB) and GUI database pickers select
/// the database on the session's pinned backend connection.
#[tokio::test]
async fn database_selection_from_handshake_and_com_init_db() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let addr = spawn_proxy(&url, 2).await;
    let mut setup = client(addr).await;
    setup
        .query_drop("CREATE DATABASE IF NOT EXISTS mw_dbsel")
        .await
        .unwrap();
    setup
        .query_drop("CREATE TABLE IF NOT EXISTS mw_dbsel.only_here (id INT)")
        .await
        .unwrap();
    setup.disconnect().await.unwrap();

    // Handshake database, through a real driver.
    let mut c = Conn::new(
        OptsBuilder::default()
            .ip_or_hostname(addr.ip().to_string())
            .tcp_port(addr.port())
            .user(Some("stage_w9"))
            .pass(Some(CLIENT_TOKEN))
            .db_name(Some("mw_dbsel"))
            .stmt_cache_size(0),
    )
    .await
    .unwrap();
    let db: Option<String> = c.query_first("SELECT DATABASE()").await.unwrap().unwrap();
    assert_eq!(db.as_deref(), Some("mw_dbsel"));
    c.disconnect().await.unwrap();

    // COM_INIT_DB, then an unqualified table only that database has.
    let mut s = raw_client(addr, None).await;
    assert_eq!(command(&mut s, 0x02, b"mw_dbsel").await[0], 0x00, "USE ok");
    let r = command(&mut s, 0x03, b"SELECT COUNT(*) FROM only_here").await;
    assert_ne!(r[0], 0xFF, "query runs in the selected database");

    // An unknown database is the server's 1049, and the session goes on.
    let mut s = raw_client(addr, None).await;
    assert_eq!(
        err_code(&command(&mut s, 0x02, b"mw_no_such_db").await),
        1049
    );
    // A backtick stays inside the quoted name: unknown database, not a
    // syntax error or a second statement.
    assert_eq!(
        err_code(&command(&mut s, 0x02, b"x`; SELECT 1; `").await),
        1049
    );
    assert_ne!(
        command(&mut s, 0x0E, b"").await[0],
        0xFF,
        "session still up"
    );
    // Names MySQL rejects never reach the backend.
    assert_eq!(err_code(&command(&mut s, 0x02, &[b'a'; 65]).await), 1102);
}

/// A handshake database that cannot be selected must not let the client's SQL
/// run against the env's default database instead: every statement gets the
/// error, none of them runs.
#[tokio::test]
async fn unknown_handshake_database_refuses_every_statement() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let addr = spawn_proxy(&url, 2).await;
    let mut s = raw_client(addr, Some(b"mw_no_such_db")).await;
    for _ in 0..2 {
        assert_eq!(err_code(&command(&mut s, 0x03, b"SELECT 1").await), 1049);
    }
    // A failed switch keeps it pending: no fall back to the env's default.
    assert_eq!(
        err_code(&command(&mut s, 0x02, b"mw_also_missing").await),
        1049
    );
    assert_eq!(err_code(&command(&mut s, 0x03, b"SELECT 1").await), 1049);
    // The client's own USE replaces it, as a command or as SQL.
    assert_eq!(command(&mut s, 0x02, b"mysql").await[0], 0x00);
    assert_ne!(command(&mut s, 0x03, b"SELECT 1").await[0], 0xFF);
    let mut s = raw_client(addr, Some(b"mw_no_such_db")).await;
    assert_eq!(command(&mut s, 0x03, b"/* app */ USE mysql").await[0], 0x00);
    assert_ne!(command(&mut s, 0x03, b"SELECT 1").await[0], 0xFF);
}

/// Some drivers send CONNECT_WITH_DB with an empty name to mean "none".
#[tokio::test]
async fn empty_handshake_database_means_none() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let addr = spawn_proxy(&url, 2).await;
    let mut s = raw_client(addr, Some(b"")).await;
    assert_ne!(command(&mut s, 0x03, b"SELECT 1").await[0], 0xFF);
}

/// With no default database, a session that picked one still hands its
/// connection on, with no database selected. The `mysql` CLI's banner probe
/// is answered by the proxy.
#[tokio::test]
async fn picked_database_is_cleared_for_the_next_session() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    // The same URL without its database: drop the path, keep any options.
    let (base, query) = url.split_once('?').unwrap_or((&url, ""));
    let base = match mysql_async::Opts::from_url(&url).unwrap().db_name() {
        Some(db) => base.strip_suffix(db).unwrap_or(base),
        None => base,
    };
    let no_db = if query.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{query}")
    };
    let addr = spawn_proxy(&no_db, 1).await;

    let mut a = client(addr).await;
    let banner: String = a
        .query_first("SELECT @@version_comment LIMIT 1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(banner, "middleWHERE");
    let a_id: u32 = a
        .query_first("SELECT CONNECTION_ID()")
        .await
        .unwrap()
        .unwrap();
    a.query_drop("USE mysql").await.unwrap();
    a.disconnect().await.unwrap();

    let mut b = client(addr).await;
    let (id, db): (u32, Option<String>) = b
        .query_first("SELECT CONNECTION_ID(), DATABASE()")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(id, a_id, "the next session reuses the connection");
    assert_eq!(db, None, "USE leaked");
}

/// The `mysql` CLI's `select $$` probe gets the server's 1054 from the proxy,
/// and a handshake database still pending is still selected (here: refused)
/// for the next statement.
#[tokio::test]
async fn dollar_probe_keeps_the_pending_database() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let addr = spawn_proxy(&url, 1).await;
    let mut s = raw_client(addr, Some(b"mw_no_such_db")).await;
    assert_eq!(err_code(&command(&mut s, 0x03, b"select $$").await), 1054);
    assert_eq!(err_code(&command(&mut s, 0x03, b"SELECT 1").await), 1049);
}

/// Statements the backend finished on connection `id`, oldest first, from
/// performance_schema (on by default): (event id, event name, SQL text).
async fn backend_log(admin: &mut Conn, id: u32) -> Vec<(u64, String, String)> {
    let log: Vec<(u64, String, Option<String>)> = admin
        .exec(
            "SELECT h.EVENT_ID, h.EVENT_NAME, h.SQL_TEXT \
             FROM performance_schema.events_statements_history h \
             JOIN performance_schema.threads t ON t.THREAD_ID = h.THREAD_ID \
             WHERE t.PROCESSLIST_ID = ? ORDER BY h.EVENT_ID",
            (id,),
        )
        .await
        .unwrap();
    assert!(
        !log.is_empty(),
        "performance_schema must record statement history"
    );
    log.into_iter()
        .map(|(e, n, t)| (e, n, t.unwrap_or_default()))
        .collect()
}

/// Wait until the session's connection is back in the pool (max_pool 1).
async fn returned(pool: &BackendPool) {
    assert!(
        try_returned(pool).await,
        "the connection did not come back to the pool"
    );
}

async fn try_returned(pool: &BackendPool) -> bool {
    for _ in 0..500 {
        if pool.status().available == 1 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    false
}

async fn conn_id(c: &mut Conn) -> u32 {
    c.query_first("SELECT CONNECTION_ID()")
        .await
        .unwrap()
        .unwrap()
}

/// What the backend ran on connection `id` while session `c` ended and its
/// connection went back to the pool.
async fn release_traffic(
    admin: &mut Conn,
    pool: &BackendPool,
    c: Conn,
    id: u32,
) -> Vec<(u64, String, String)> {
    let last = backend_log(admin, id).await.last().unwrap().0;
    c.disconnect().await.unwrap();
    returned(pool).await;
    backend_log(admin, id)
        .await
        .into_iter()
        .filter(|e| e.0 > last)
        .collect()
}

fn is_reset_and_pin(traffic: &[(u64, String, String)]) -> bool {
    traffic.iter().any(|e| e.1.contains("Reset Connection"))
        && traffic.iter().any(|e| e.2.starts_with("SET NAMES utf8mb4"))
}

/// By default (no reset_on_release), a session that only read hands its connection back
/// with no backend traffic at all: no COM_RESET_CONNECTION, no pin. Anything
/// that may have left state (a SET, SET NAMES, a warning, an error, a
/// handshake or COM_INIT_DB database) still gets both, even when the session
/// ended on a clean statement, and the next session sees none of it. A
/// timed-out statement still retires the connection.
#[tokio::test]
async fn clean_session_skips_the_reset() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let mut admin = Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    admin
        .query_drop("CREATE DATABASE IF NOT EXISTS mw_fast_db")
        .await
        .unwrap();
    let default_db: String = admin
        .query_first("SELECT DATABASE()")
        .await
        .unwrap()
        .unwrap();
    let (addr, pool) =
        spawn_proxy_pool(&url, 1, mw_net::idle::SessionLimits::default(), false).await;

    let mut a = client(addr).await;
    let id = conn_id(&mut a).await;
    a.query_drop("SELECT COUNT(*), MAX(1) FROM information_schema.SCHEMATA WHERE 1 = 0")
        .await
        .unwrap();
    let traffic = release_traffic(&mut admin, &pool, a, id).await;
    assert!(traffic.is_empty(), "a clean release sent {traffic:?}");

    // The handshake naming the env's own database needs no USE: still clean.
    let mut c = Conn::new(
        OptsBuilder::default()
            .ip_or_hostname(addr.ip().to_string())
            .tcp_port(addr.port())
            .user(Some("stage_w9"))
            .pass(Some(CLIENT_TOKEN))
            .db_name(Some(default_db.clone()))
            .stmt_cache_size(0),
    )
    .await
    .unwrap();
    assert_eq!(conn_id(&mut c).await, id);
    let traffic = release_traffic(&mut admin, &pool, c, id).await;
    assert!(traffic.is_empty(), "the env's own database: {traffic:?}");

    // What each statement must do on the backend, so the reset is owed to
    // the right cause: Some(code) an error, true a success with warnings.
    for (dirty, error, warns) in [
        ("SET time_zone = '+05:00'", None, false),
        ("SET NAMES utf8mb4", None, false),
        ("SELECT CAST('x' AS SIGNED)", None, true),
        ("SELECT * FROM mw_no_such_table", Some(1146), false),
        ("USE mw_fast_db", None, false),
    ] {
        let mut c = client(addr).await;
        assert_eq!(conn_id(&mut c).await, id, "{dirty}: reused");
        match (c.query_drop(dirty).await, error) {
            (Ok(()), None) => {}
            (Err(mysql_async::Error::Server(se)), Some(code)) => {
                assert_eq!(se.code, code, "{dirty}")
            }
            (got, _) => panic!("{dirty}: {got:?}"),
        }
        // The proxy reports no warning count; the backend's own record does.
        let warnings: Option<u64> = admin
            .exec_first(
                "SELECT MAX(h.WARNINGS) FROM performance_schema.events_statements_history h \
                 JOIN performance_schema.threads t ON t.THREAD_ID = h.THREAD_ID \
                 WHERE t.PROCESSLIST_ID = ? AND h.SQL_TEXT = ?",
                (id, dirty),
            )
            .await
            .unwrap()
            .flatten();
        // An error counts as a warning too: only successes are checked.
        if error.is_none() {
            assert_eq!(
                warnings.unwrap_or(0) > 0,
                warns,
                "{dirty}: warnings {warnings:?}"
            );
        }
        c.query_drop("SELECT 1").await.unwrap();
        let traffic = release_traffic(&mut admin, &pool, c, id).await;
        assert!(is_reset_and_pin(&traffic), "{dirty}: {traffic:?}");
    }
    let mut c = client(addr).await;
    let (tz, db): (String, Option<String>) = c
        .query_first("SELECT @@session.time_zone, DATABASE()")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(tz, "+05:00", "time_zone leaked");
    assert_eq!(db.as_deref(), Some(default_db.as_str()), "USE leaked");
    let traffic = release_traffic(&mut admin, &pool, c, id).await;
    assert!(traffic.is_empty(), "{traffic:?}");

    // A handshake database other than the env's is selected with USE.
    let c = Conn::new(
        OptsBuilder::default()
            .ip_or_hostname(addr.ip().to_string())
            .tcp_port(addr.port())
            .user(Some("stage_w9"))
            .pass(Some(CLIENT_TOKEN))
            .db_name(Some("mw_fast_db"))
            .stmt_cache_size(0),
    )
    .await
    .unwrap();
    let traffic = release_traffic(&mut admin, &pool, c, id).await;
    assert!(is_reset_and_pin(&traffic), "handshake db: {traffic:?}");

    // COM_INIT_DB.
    let last = backend_log(&mut admin, id).await.last().unwrap().0;
    let mut s = raw_client(addr, None).await;
    assert_eq!(command(&mut s, 0x02, b"mw_fast_db").await[0], 0x00);
    drop(s);
    returned(&pool).await;
    let traffic: Vec<_> = backend_log(&mut admin, id)
        .await
        .into_iter()
        .filter(|e| e.0 > last)
        .collect();
    assert!(is_reset_and_pin(&traffic), "COM_INIT_DB: {traffic:?}");

    // A timeout still closes the connection.
    let limits = mw_net::idle::SessionLimits {
        query: std::time::Duration::from_secs(1),
        ..Default::default()
    };
    let (addr, _pool) = spawn_proxy_pool(&url, 1, limits, false).await;
    let mut a = client(addr).await;
    let a_id = conn_id(&mut a).await;
    assert!(a.query_drop("SELECT SLEEP(5)").await.is_err());
    a.disconnect().await.unwrap();
    let mut b = client(addr).await;
    assert_ne!(
        conn_id(&mut b).await,
        a_id,
        "the timed-out connection was reused"
    );
}

/// `count (1)` with a space calls a stored function named `count`, not the
/// built-in: the session is dirty, so the function's user variable does not
/// reach the next session.
#[tokio::test]
async fn spaced_call_to_a_stored_function_is_dirty() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let _globals = SERVER_GLOBALS.lock().await;
    let mut admin = Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    admin
        .query_drop(
            "DROP FUNCTION IF EXISTS count; \
             CREATE FUNCTION count (x INT) RETURNS INT DETERMINISTIC NO SQL \
             BEGIN SET @mw_leak = x; RETURN x; END",
        )
        .await
        .unwrap();
    let (addr, pool) =
        spawn_proxy_pool(&url, 1, mw_net::idle::SessionLimits::default(), false).await;
    let mut a = client(addr).await;
    let a_id: u32 = a
        .query_first("SELECT CONNECTION_ID()")
        .await
        .unwrap()
        .unwrap();
    let mode: String = a
        .query_first("SELECT @@SESSION.sql_mode")
        .await
        .unwrap()
        .unwrap();
    assert!(
        !mode.contains("IGNORE_SPACE"),
        "IGNORE_SPACE makes `count (` the built-in: {mode}"
    );
    a.query_drop("SELECT count (7)").await.unwrap();
    let leak: Option<i64> = a.query_first("SELECT @mw_leak").await.unwrap().unwrap();
    assert_eq!(leak, Some(7), "the stored function ran");
    let traffic = release_traffic(&mut admin, &pool, a, a_id).await;
    let mut b = client(addr).await;
    let (id, leak): (u32, Option<i64>) = b
        .query_first("SELECT CONNECTION_ID(), @mw_leak")
        .await
        .unwrap()
        .unwrap();
    admin.query_drop("DROP FUNCTION count").await.unwrap();
    assert!(is_reset_and_pin(&traffic), "{traffic:?}");
    assert_eq!(id, a_id, "reused");
    assert_eq!(leak, None, "the stored function's variable leaked");
}

/// The residue of skipping the reset: a view that takes a named lock looks
/// like a plain read, so by default the lock stays with the pooled
/// connection after the session. With reset_on_release the reset frees it.
#[tokio::test]
async fn view_with_a_lock_is_the_documented_residue() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let mut admin = Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    for (reset, lock) in [(true, "mw_view_lock_reset"), (false, "mw_view_lock_fast")] {
        let view = format!("{lock}_v");
        admin
            .query_drop(format!(
                "CREATE OR REPLACE VIEW {view} AS SELECT GET_LOCK('{lock}', 0) AS held"
            ))
            .await
            .unwrap();
        let (addr, pool) =
            spawn_proxy_pool(&url, 1, mw_net::idle::SessionLimits::default(), reset).await;
        let mut a = client(addr).await;
        let a_id: u32 = a
            .query_first("SELECT CONNECTION_ID()")
            .await
            .unwrap()
            .unwrap();
        let held: Option<i64> = a
            .query_first(format!("SELECT held FROM {view}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            held,
            Some(1),
            "reset_on_release={reset}: the view took the lock"
        );
        a.disconnect().await.unwrap();
        returned(&pool).await;
        let holder: Option<u32> = admin
            .query_first(format!("SELECT IS_USED_LOCK('{lock}')"))
            .await
            .unwrap()
            .unwrap();
        admin.query_drop(format!("DROP VIEW {view}")).await.unwrap();
        if !reset {
            assert_eq!(
                holder,
                Some(a_id),
                "residue: the pooled connection holds it"
            );
        } else {
            assert_eq!(holder, None, "with reset_on_release the reset frees it");
        }
    }
}

/// A backend login whose init_connect turns profiling on: without
/// reset_on_release the proxy turns it off and drops its history (what the
/// driver's own connect queries left), so an unreset connection shows the
/// next session no `SHOW PROFILES`. (init_connect skips admin logins, hence
/// a plain user.)
#[tokio::test]
async fn unreset_connection_pins_profiling_off() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let _globals = SERVER_GLOBALS.lock().await;
    let opts = mysql_async::Opts::from_url(&url).unwrap();
    let mut admin = Conn::new(opts.clone()).await.unwrap();
    let saved: String = admin
        .query_first("SELECT @@GLOBAL.init_connect")
        .await
        .unwrap()
        .unwrap();
    admin
        .query_drop(
            "CREATE USER IF NOT EXISTS 'mw_prof'@'%' IDENTIFIED BY 'mw-prof-pw'; \
             SET GLOBAL init_connect = 'SET profiling = 1'",
        )
        .await
        .unwrap();
    let backend = BackendOpts {
        host: opts.ip_or_hostname().to_string(),
        port: opts.tcp_port(),
        user: "mw_prof".into(),
        password: mw_core::secret::SecretStr::new("mw-prof-pw"),
        database: None,
        reset_on_release: false,
    };

    // Restore the shared server's settings before any assertion can panic.
    let observed = async {
        let mut direct = Conn::new(
            OptsBuilder::default()
                .ip_or_hostname(backend.host.clone())
                .tcp_port(backend.port)
                .user(Some("mw_prof"))
                .pass(Some("mw-prof-pw")),
        )
        .await?;
        let on: Option<i64> = direct.query_first("SELECT @@profiling").await?;
        direct.disconnect().await?;

        let pool = build_pool(backend.clone(), 1);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let served = pool.clone();
        tokio::spawn(async move {
            let auth = ClientAuth::NativePassword {
                double_sha1: double_sha1(CLIENT_TOKEN.as_bytes()),
            };
            while let Ok((mut sock, _)) = listener.accept().await {
                let (auth, pool) = (auth.clone(), served.clone());
                tokio::spawn(async move {
                    let Ok(s) = handshake(&mut sock, "stage_w9", &auth, 1).await else {
                        return;
                    };
                    let _ = serve_session(
                        &mut sock,
                        "stage_w9",
                        &s.client_username_seen,
                        &pool,
                        &Policy::ReadOnly,
                        mw_net::idle::SessionLimits::default(),
                        None,
                    )
                    .await;
                });
            }
        });
        let mut a = try_client(addr).await?;
        let a_id: Option<u32> = a.query_first("SELECT CONNECTION_ID()").await?;
        a.query_drop("SELECT 1").await?;
        a.disconnect().await?;
        if !try_returned(&pool).await {
            return Err("the connection did not come back to the pool".into());
        }
        let mut b = try_client(addr).await?;
        let seen: Option<(u32, i64, i64)> = b
            .query_first(
                "SELECT CONNECTION_ID(), @@profiling, \
                 (SELECT COUNT(*) FROM information_schema.PROFILING)",
            )
            .await?;
        Ok::<_, Box<dyn std::error::Error>>((on, a_id, seen))
    }
    .await;
    admin
        .query_drop(format!(
            "SET GLOBAL init_connect = '{}'; DROP USER IF EXISTS 'mw_prof'@'%'",
            saved.replace('\'', "''")
        ))
        .await
        .unwrap();
    let (on, a_id, seen) = observed.unwrap();
    assert_eq!(
        on,
        Some(1),
        "init_connect turns profiling on for this login"
    );
    let (id, profiling, history) = seen.unwrap();
    assert_eq!(Some(id), a_id, "the second session reuses the connection");
    assert_eq!(
        (profiling, history),
        (0, 0),
        "profiling history carried over"
    );
}

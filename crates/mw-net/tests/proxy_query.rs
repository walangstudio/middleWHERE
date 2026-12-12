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
use mw_net::mysql_client::BackendOpts;
use mw_net::mysql_pool::{build_pool, BackendPool};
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
        read_only: false,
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
                let Ok(session) = handshake(&mut sock, "stage_w9", &(&auth).into(), 1).await else {
                    return;
                };
                let _ = serve_session(
                    &mut sock,
                    "stage_w9",
                    &session.client_username_seen.as_str().into(),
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
    let opts = BackendOpts {
        reset_on_release,
        ..backend_opts(url)
    };
    spawn_proxy_opts(opts, max_pool, limits).await
}

fn backend_opts(url: &str) -> BackendOpts {
    let opts = mysql_async::Opts::from_url(url).expect("valid MYSQL_TEST_URL");
    BackendOpts {
        host: opts.ip_or_hostname().to_string(),
        port: opts.tcp_port(),
        user: opts.user().unwrap_or("").to_string(),
        password: mw_core::secret::SecretStr::new(opts.pass().unwrap_or("")),
        database: opts.db_name().map(|s| s.to_string()),
        reset_on_release: false,
        read_only: false,
    }
}

async fn spawn_proxy_opts(
    opts: BackendOpts,
    max_pool: u32,
    limits: mw_net::idle::SessionLimits,
) -> (std::net::SocketAddr, BackendPool) {
    let pool = build_pool(opts, max_pool);
    let served = pool.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth = ClientAuth::NativePassword {
        double_sha1: double_sha1(CLIENT_TOKEN.as_bytes()),
    };
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (auth, pool) = (auth.clone(), served.clone());
            let limits = limits.clone();
            tokio::spawn(async move {
                let Ok(s) = handshake(&mut sock, "stage_w9", &(&auth).into(), 1).await else {
                    return;
                };
                let _ = serve_session(
                    &mut sock,
                    "stage_w9",
                    &s.client_username_seen.as_str().into(),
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
    // Named: other tests sleep too.
    let err = c.query_drop("SELECT SLEEP(5), 'mw_to'").await.unwrap_err();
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
            "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE INFO LIKE 'SELECT SLEEP(5), _mw!_to_' ESCAPE '!'",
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

/// The same URL without its database: drop the path, keep any options.
fn without_db(url: &str) -> String {
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let base = match mysql_async::Opts::from_url(url).unwrap().db_name() {
        Some(db) => base.strip_suffix(db).unwrap_or(base),
        None => base,
    };
    if query.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{query}")
    }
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
    let addr = spawn_proxy(&without_db(&url), 1).await;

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

/// Whether the server keeps statement history in performance_schema, which
/// [`backend_log`] reads. MySQL does by default. MariaDB has performance_schema
/// off unless started with it, and then records statements only with the
/// consumers turned on here. Tests that need it skip without it.
async fn records_statements(admin: &mut Conn) -> bool {
    let on: Option<i64> = admin
        .query_first("SELECT @@performance_schema")
        .await
        .unwrap();
    if on != Some(1) {
        eprintln!("skipping: the server runs without performance_schema");
        return false;
    }
    admin
        .query_drop(
            "UPDATE performance_schema.setup_consumers SET ENABLED = 'YES' \
             WHERE NAME IN ('events_statements_current', 'events_statements_history')",
        )
        .await
        .unwrap();
    true
}

/// Statements the backend finished on connection `id`, oldest first, from
/// performance_schema: (event id, event name, SQL text).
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
    traffic
        .iter()
        .any(|e| e.1.eq_ignore_ascii_case("statement/com/Reset Connection"))
        && traffic.iter().any(|e| e.2.starts_with("SET NAMES utf8mb4"))
}

/// By default (no reset_on_release), a session that only read or picked a
/// database hands its connection back with no backend traffic at all: no
/// COM_RESET_CONNECTION, no pin. Anything that may have left other state (a
/// SET, SET NAMES, a warning, an error) still gets both, even when the session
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
    if !records_statements(&mut admin).await {
        return;
    }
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
    assert!(traffic.is_empty(), "handshake db: {traffic:?}");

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
    assert!(
        traffic.len() == 1 && traffic[0].2 == "USE `mw_fast_db`",
        "COM_INIT_DB: {traffic:?}"
    );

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
    if !records_statements(&mut admin).await {
        return;
    }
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
        read_only: false,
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
                    let Ok(s) = handshake(&mut sock, "stage_w9", &(&auth).into(), 1).await else {
                        return;
                    };
                    let _ = serve_session(
                        &mut sock,
                        "stage_w9",
                        &s.client_username_seen.as_str().into(),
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

/// Run a one-column, one-row query on a raw client. None is SQL NULL.
async fn raw_value(s: &mut tokio::net::TcpStream, sql: &str) -> Option<String> {
    let mut seq = SequenceCounter::default();
    write_packet(s, &mut seq, &[b"\x03", sql.as_bytes()].concat())
        .await
        .unwrap();
    let first = read_packet(s, &mut seq).await.unwrap();
    assert_eq!(first, [1], "{sql}: expected one column");
    // Column definition, EOF, the row, EOF.
    let mut p = Vec::new();
    for _ in 0..4 {
        p.push(read_packet(s, &mut seq).await.unwrap());
    }
    let row = &p[2];
    (row[0] != 0xFB).then(|| String::from_utf8(row[1..].to_vec()).unwrap())
}

/// One session of a raw client, so that the test picks its first command (a
/// driver sends its own): `cmds` as (command byte, body, expected ERR code or
/// 0 for OK), then its DATABASE() and CONNECTION_ID(). Returns them once the
/// connection is back in the pool (max_pool 1).
async fn raw_session(
    addr: std::net::SocketAddr,
    pool: &BackendPool,
    db: Option<&str>,
    cmds: &[(u8, &str, u16)],
) -> (Option<String>, u32) {
    let mut s = raw_client(addr, db.map(str::as_bytes)).await;
    for (cmd, body, err) in cmds {
        let reply = command(&mut s, *cmd, body.as_bytes()).await;
        match err {
            0 => assert_eq!(reply[0], 0x00, "{body}: {reply:?}"),
            code => assert_eq!(err_code(&reply), *code, "{body}"),
        }
    }
    let on = raw_value(&mut s, "SELECT DATABASE()").await;
    let id = raw_value(&mut s, "SELECT CONNECTION_ID()").await.unwrap();
    drop(s);
    returned(pool).await;
    (on, id.parse().unwrap())
}

/// [`raw_session`] on connection `id`, and how many `USE`s and how many pins
/// (one per reset or COM_CHANGE_USER) the backend ran for it, release included.
async fn counted_session(
    admin: &mut Conn,
    addr: std::net::SocketAddr,
    pool: &BackendPool,
    id: u32,
    db: Option<&str>,
    cmds: &[(u8, &str, u16)],
) -> (Option<String>, usize, usize) {
    let last = backend_log(admin, id).await.last().unwrap().0;
    let (on, got) = raw_session(addr, pool, db, cmds).await;
    assert_eq!(got, id, "{db:?} {cmds:?}: the connection is reused");
    let log = backend_log(admin, id).await;
    let count = |what: &str| {
        log.iter()
            .filter(|e| e.0 > last && e.2.starts_with(what))
            .count()
    };
    (on, count("USE "), count("SET NAMES utf8mb4"))
}

/// Make the pooled connection's last `USE` too old to skip the next one.
async fn age_database(pool: &BackendPool) {
    let mut c = pool.checkout(None).await.unwrap();
    c.db_checked = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(61))
        .expect("the machine has been up for a minute");
    c.give_back();
}

/// When the server last checked the pooled connection's database.
async fn db_checked(pool: &BackendPool, db: Option<&str>) -> std::time::Instant {
    let c = pool.checkout(db).await.unwrap();
    let at = c.db_checked;
    c.give_back();
    at
}

const TRACK_DBS: &str = "CREATE DATABASE IF NOT EXISTS mw_td_a; \
    CREATE DATABASE IF NOT EXISTS mw_td_b; \
    CREATE DATABASE IF NOT EXISTS `mw_td``q`";

/// A session that only picked a database leaves the connection on it, with no
/// traffic. The next one is moved only if it wants another database, and never
/// runs anything on the one it found.
#[tokio::test]
async fn picked_database_stays_until_a_session_wants_another() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let mut admin = Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    if !records_statements(&mut admin).await {
        return;
    }
    admin.query_drop(TRACK_DBS).await.unwrap();
    let limits = mw_net::idle::SessionLimits::default();
    let (a, b, q) = (Some("mw_td_a"), Some("mw_td_b"), Some("mw_td`q"));

    let (addr, pool) = spawn_proxy_pool(&without_db(&url), 1, limits.clone(), false).await;
    let (on, id) = raw_session(addr, &pool, None, &[]).await;
    assert_eq!(on, None);
    let use_b = [(0x03, "USE mw_td_b", 0)];
    let use_q = [(0x03, "USE `mw_td``q`", 0)];
    let init_a = [(0x02, "mw_td_a", 0)];
    for (db, cmds, want, uses, pins) in [
        (a, &[][..], a, 1, 0),
        (a, &[], a, 0, 0),
        (b, &[], b, 1, 0),
        // Only COM_CHANGE_USER leaves a database for none.
        (None, &[], None, 0, 1),
        (None, &[], None, 0, 0),
        (None, &init_a, a, 1, 0),
        (a, &[], a, 0, 0),
        (None, &use_b, b, 1, 0),
        (b, &[], b, 0, 0),
        (None, &use_q, q, 1, 0),
        (q, &[], q, 0, 0),
    ] {
        let got = counted_session(&mut admin, addr, &pool, id, db, cmds).await;
        assert_eq!(
            (got.0.as_deref(), got.1, got.2),
            (want, uses, pins),
            "{db:?} {cmds:?}"
        );
    }
    // A failed first USE does not leave the session on the database it found,
    // and a session that also left other state is still reset. Not counted:
    // performance_schema keeps 10 statements per connection.
    for (cmds, want) in [
        (&[(0x02, "mw_no_such_db", 1049)][..], None),
        (
            &[
                (0x03, "BEGIN", 0),
                (0x03, "USE mw_td_b", 0),
                (0x03, "ROLLBACK", 0),
            ],
            b,
        ),
        (
            &[
                (0x03, "USE mw_td_a", 0),
                (0x03, "SET time_zone = '+05:00'", 0),
            ],
            a,
        ),
        // The USE does not hide the SET before it.
        (
            &[
                (0x03, "SET time_zone = '+05:00'", 0),
                (0x03, "USE mw_td_a", 0),
            ],
            a,
        ),
    ] {
        raw_session(addr, &pool, a, &[]).await;
        let got = raw_session(addr, &pool, None, cmds).await;
        assert_eq!((got.0.as_deref(), got.1), (want, id), "{cmds:?}");
        let mut s = raw_client(addr, None).await;
        let tz = raw_value(&mut s, "SELECT @@session.time_zone").await;
        assert_ne!(tz.as_deref(), Some("+05:00"), "time_zone leaked");
        assert_eq!(raw_value(&mut s, "SELECT DATABASE()").await, None);
        drop(s);
        returned(&pool).await;
    }

    // With a default database, a session that names none is on it.
    let default_db: String = admin
        .query_first("SELECT DATABASE()")
        .await
        .unwrap()
        .unwrap();
    let default = Some(default_db.as_str());
    let (addr, pool) = spawn_proxy_pool(&url, 1, limits.clone(), false).await;
    let (on, id) = raw_session(addr, &pool, None, &[]).await;
    assert_eq!(on.as_deref(), default);
    for (db, want, uses) in [
        (a, a, 1),
        (None, default, 1),
        (None, default, 0),
        (b, b, 1),
        (default, default, 1),
    ] {
        let got = counted_session(&mut admin, addr, &pool, id, db, &[]).await;
        assert_eq!((got.0.as_deref(), got.1, got.2), (want, uses, 0), "{db:?}");
    }
    raw_session(addr, &pool, a, &[]).await;
    let got = raw_session(addr, &pool, None, &[(0x02, "mw_no_such_db", 1049)]).await;
    assert_eq!((got.0.as_deref(), got.1), (default, id), "failed first USE");

    // reset_on_release: reset and back on the default after every session.
    let (addr, pool) = spawn_proxy_pool(&url, 1, limits.clone(), true).await;
    let (_, id) = raw_session(addr, &pool, None, &[]).await;
    let got = counted_session(&mut admin, addr, &pool, id, a, &[]).await;
    assert_eq!((got.0.as_deref(), got.1, got.2), (a, 2, 1));
    let got = counted_session(&mut admin, addr, &pool, id, None, &[]).await;
    assert_eq!((got.0.as_deref(), got.1, got.2), (default, 0, 1));
}

/// On a connection left on another session's database: an unknown handshake
/// database runs nothing there, an open transaction across a USE still closes
/// the connection, and one that died is replaced.
#[tokio::test]
async fn connection_left_on_a_database_is_not_trusted() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let mut admin = Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    admin.query_drop(TRACK_DBS).await.unwrap();
    admin
        .query_drop(
            "DROP TABLE IF EXISTS mw_td_a.leaked; \
             CREATE TABLE IF NOT EXISTS mw_td_a.tx (x INT) ENGINE=InnoDB; \
             DELETE FROM mw_td_a.tx",
        )
        .await
        .unwrap();
    let limits = mw_net::idle::SessionLimits::default();
    let (addr, pool) = spawn_proxy_pool(&without_db(&url), 1, limits.clone(), false).await;
    let a = Some("mw_td_a");
    let (_, id) = raw_session(addr, &pool, a, &[]).await;

    let mut s = raw_client(addr, Some(b"mw_no_such_db")).await;
    let create = b"CREATE TABLE leaked (x INT)";
    assert_eq!(err_code(&command(&mut s, 0x03, create).await), 1049);
    assert_eq!(
        err_code(&command(&mut s, 0x02, b"mw_also_missing").await),
        1049
    );
    assert_eq!(err_code(&command(&mut s, 0x03, create).await), 1049);
    drop(s);
    returned(&pool).await;
    let leaked: Option<String> = admin
        .query_first(
            "SELECT TABLE_NAME FROM information_schema.TABLES \
             WHERE TABLE_SCHEMA = 'mw_td_a' AND TABLE_NAME = 'leaked'",
        )
        .await
        .unwrap();
    assert_eq!(leaked, None, "a refused statement ran");

    assert_eq!(raw_session(addr, &pool, a, &[]).await.1, id);
    let mut s = raw_client(addr, None).await;
    for (cmd, body) in [
        (0x03, "SET autocommit = 0"),
        (0x03, "INSERT INTO mw_td_a.tx VALUES (1)"),
        (0x02, "mw_td_b"),
    ] {
        let reply = command(&mut s, cmd, body.as_bytes()).await;
        assert_eq!(reply[0], 0x00, "{body}: {reply:?}");
    }
    drop(s);
    let (on, second) = raw_session(addr, &pool, None, &[]).await;
    assert_ne!(second, id, "a connection in a transaction was reused");
    assert_eq!(on, None);
    let n: i64 = admin
        .query_first("SELECT COUNT(*) FROM mw_td_a.tx")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "the uncommitted write was kept");

    assert_eq!(raw_session(addr, &pool, a, &[]).await.1, second);
    admin.query_drop(format!("KILL {second}")).await.unwrap();
    let (on, third) = raw_session(addr, &pool, None, &[]).await;
    assert_ne!(third, second);
    assert_eq!(on, None);
}

/// A backend login that `init_connect` moves to a database: the proxy goes by
/// the database it reads back, not the configured one. (init_connect skips
/// admin logins, hence a plain user.)
#[tokio::test]
async fn init_connect_database_is_tracked() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let _globals = SERVER_GLOBALS.lock().await;
    let opts = mysql_async::Opts::from_url(&url).unwrap();
    let mut admin = Conn::new(opts.clone()).await.unwrap();
    admin.query_drop(TRACK_DBS).await.unwrap();
    let saved: String = admin
        .query_first("SELECT @@GLOBAL.init_connect")
        .await
        .unwrap()
        .unwrap();
    admin
        .query_drop(
            "CREATE DATABASE IF NOT EXISTS mw_td_d; \
             CREATE USER IF NOT EXISTS 'mw_ic'@'%' IDENTIFIED BY 'mw-ic-pw'; \
             GRANT SELECT ON mw_td_a.* TO 'mw_ic'@'%'; \
             GRANT SELECT ON mw_td_b.* TO 'mw_ic'@'%'; \
             GRANT SELECT ON mw_td_d.* TO 'mw_ic'@'%'; \
             SET GLOBAL init_connect = 'USE mw_td_a'",
        )
        .await
        .unwrap();

    // A task of its own: a failed assertion must not skip the restore below.
    let login = format!(
        "mysql://mw_ic:mw-ic-pw@{}:{}",
        opts.ip_or_hostname(),
        opts.tcp_port()
    );
    let checks = tokio::spawn(async move {
        let limits = mw_net::idle::SessionLimits::default();
        let (a, b, d) = (Some("mw_td_a"), Some("mw_td_b"), Some("mw_td_d"));

        let (addr, pool) =
            spawn_proxy_pool(&format!("{login}/mw_td_d"), 1, limits.clone(), false).await;
        for (db, want) in [(None, d), (None, d), (b, b), (None, d), (a, a), (None, d)] {
            let (on, _) = raw_session(addr, &pool, db, &[]).await;
            assert_eq!(on.as_deref(), want, "default mw_td_d, session {db:?}");
        }

        let (addr, pool) = spawn_proxy_pool(&format!("{login}/"), 1, limits.clone(), false).await;
        for (db, want) in [(None, a), (None, a), (b, b)] {
            let (on, _) = raw_session(addr, &pool, db, &[]).await;
            assert_eq!(on.as_deref(), want, "no default, session {db:?}");
            age_database(&pool).await;
        }
        // MySQL does not run init_connect again on COM_CHANGE_USER: none,
        // where a new login would be on mw_td_a. Never mw_td_b.
        for _ in 0..2 {
            let (on, _) = raw_session(addr, &pool, None, &[]).await;
            assert_eq!(on, None, "no default, after a session on mw_td_b");
        }
    })
    .await;
    admin
        .query_drop(format!(
            "SET GLOBAL init_connect = '{}'; DROP USER IF EXISTS 'mw_ic'@'%'",
            saved.replace('\'', "''")
        ))
        .await
        .unwrap();
    checks.unwrap();
}

/// MySQL checks a login's privileges on its database at `USE` only. A session
/// on a connection whose `USE` is over a minute old sends it again, so a
/// REVOKE reaches pooled connections.
#[tokio::test]
async fn stale_database_privileges_are_refreshed() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    // Another test's init_connect would run for this non-admin login too.
    let _globals = SERVER_GLOBALS.lock().await;
    let opts = mysql_async::Opts::from_url(&url).unwrap();
    let mut admin = Conn::new(opts.clone()).await.unwrap();
    if !records_statements(&mut admin).await {
        return;
    }
    admin
        .query_drop(
            "CREATE DATABASE IF NOT EXISTS mw_rv; \
             CREATE TABLE IF NOT EXISTS mw_rv.t (x INT); \
             DROP USER IF EXISTS 'mw_rv'@'%'; \
             CREATE USER 'mw_rv'@'%' IDENTIFIED BY 'mw-rv-pw'; \
             GRANT SELECT, INSERT ON mw_rv.* TO 'mw_rv'@'%'",
        )
        .await
        .unwrap();
    let login = format!(
        "mysql://mw_rv:mw-rv-pw@{}:{}/",
        opts.ip_or_hostname(),
        opts.tcp_port()
    );
    let limits = mw_net::idle::SessionLimits::default();
    let (addr, pool) = spawn_proxy_pool(&login, 1, limits.clone(), false).await;
    let db = Some("mw_rv");
    let insert = "INSERT INTO t VALUES (1)";
    raw_session(addr, &pool, db, &[(0x03, insert, 0)]).await;
    let (_, id) = raw_session(addr, &pool, db, &[]).await;

    admin
        .query_drop("REVOKE INSERT ON mw_rv.* FROM 'mw_rv'@'%'")
        .await
        .unwrap();
    let got = counted_session(&mut admin, addr, &pool, id, db, &[]).await;
    assert_eq!((got.0.as_deref(), got.1, got.2), (db, 0, 0), "fresh");
    age_database(&pool).await;
    let got = counted_session(&mut admin, addr, &pool, id, db, &[]).await;
    assert_eq!((got.0.as_deref(), got.1, got.2), (db, 1, 0), "stale");
    raw_session(addr, &pool, db, &[(0x03, insert, 1142)]).await;

    raw_session(addr, &pool, db, &[]).await;
    admin
        .query_drop("REVOKE SELECT ON mw_rv.* FROM 'mw_rv'@'%'")
        .await
        .unwrap();
    age_database(&pool).await;
    let mut s = raw_client(addr, Some(b"mw_rv")).await;
    for _ in 0..2 {
        let reply = command(&mut s, 0x03, b"SELECT 1").await;
        assert_eq!(err_code(&reply), 1044, "no access left, nothing runs");
    }
    drop(s);
    returned(&pool).await;
    admin.query_drop("DROP USER 'mw_rv'@'%'").await.unwrap();
}

/// Only the server limits a packet: a row above the driver's default of 4 MiB
/// arrives, and a statement above the server's limit ends the session, whose
/// connection the server has closed.
#[tokio::test]
async fn packets_are_limited_by_the_server_only() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let _globals = SERVER_GLOBALS.lock().await;
    let mut admin = Conn::new(mysql_async::Opts::from_url(&url).unwrap())
        .await
        .unwrap();
    let saved: u64 = admin
        .query_first("SELECT @@GLOBAL.max_allowed_packet")
        .await
        .unwrap()
        .unwrap();
    let set = |n: u64| format!("SET GLOBAL max_allowed_packet = {n}");
    admin.query_drop(set(8 << 20)).await.unwrap();
    // A connection keeps the limit it logged in with. Spawned, so that a
    // panic in it still lets the global be restored below.
    let limits = mw_net::idle::SessionLimits::default();
    let (addr, pool) = spawn_proxy_pool(&url, 1, limits, false).await;
    let watched = pool.clone();
    let observed = tokio::spawn(async move {
        let mut c = client(addr).await;
        let len = 6 << 20;
        let row: mysql_async::Result<Option<String>> =
            c.query_first(format!("SELECT REPEAT('x', {len})")).await;
        let first = conn_id(&mut c).await;
        drop(c);
        returned(&watched).await;
        // Raw: the driver has a limit of its own.
        let mut s = raw_client(addr, None).await;
        let same = raw_value(&mut s, "SELECT CONNECTION_ID()").await;
        let long = format!("SELECT LENGTH('{}')", "x".repeat(9 << 20));
        let refused = command(&mut s, 0x03, long.as_bytes()).await;
        let mut seq = SequenceCounter::default();
        let _ = write_packet(&mut s, &mut seq, b"\x03SELECT 1").await;
        let next = read_packet(&mut s, &mut seq).await;
        let mut c = client(addr).await;
        let second = conn_id(&mut c).await;
        (len, row, first, same, refused, next, second, c)
    })
    .await;
    admin.query_drop(set(saved)).await.unwrap();
    let (len, row, first, same, refused, next, second, c) = observed.unwrap();

    assert_eq!(row.unwrap().map(|r| r.len()), Some(len));
    assert_eq!(same, Some(first.to_string()));
    assert_eq!(refused[0], 0xFF, "above the server's limit");
    assert!(next.is_err(), "the session is over: {next:?}");
    assert_ne!(first, second, "its connection is not reused");
    drop(c);
    returned(&pool).await;
}

/// What [`FakeBackend`] does with a `USE`.
enum Trouble {
    Refuse,
    /// Refuse after 4 seconds, just inside the limit for one move.
    RefuseLate,
    Hang,
    HangUp,
}

/// How the statements of the proxy's first batch start, in order, but for the
/// `USE` at the end.
const PIN: &str = "SET NAMES";
const READ_ONLY: &str = "SET SESSION TRANSACTION READ ONLY";
const READ_BACK: &str = "SELECT @@SESSION.sql_mode";
const TAIL: &str = "SET profiling";
const PROBE: &str = "SELECT @@GLOBAL.innodb_rollback_on_timeout";

/// What [`FakeBackend`] does with a statement, every time.
#[derive(Clone, Copy, Debug)]
enum Fault {
    Refuse(u16),
    HangUp,
    /// End the batch before it, without an error. Alone it works.
    End,
}

/// A backend that fails on cue, and needs no MYSQL_TEST_URL. Knows databases
/// `a`, `b` and `def`, and like MySQL runs its init_connect at login only.
#[derive(Default)]
struct FakeBackend {
    init_connect_db: Option<&'static str>,
    /// COM_CHANGE_USER leaves the database selected.
    keeps_db: bool,
    /// What `@@socket` answers.
    socket: Option<String>,
    /// Of the proxy in front.
    read_only: bool,
    reset_on_release: bool,
    /// For statements that start with this.
    fault: Option<(&'static str, Fault)>,
    /// Refuses a batch with the probe in it.
    short_batches: bool,
    /// The client charset, whatever `SET NAMES` says.
    charset: Option<&'static str>,
    /// The answer to [`PROBE`].
    probe: std::sync::Mutex<Option<&'static str>>,
    use_warnings: u8,
    /// Every COM_QUERY since the last look.
    seen: std::sync::Mutex<Vec<String>>,
    /// Accept the connections from this one on, but never greet them.
    mute_from: Option<u32>,
    /// For the next `USE`s of a known database, in order; then they work.
    trouble: std::sync::Mutex<std::collections::VecDeque<Trouble>>,
    /// Logins, closes, resets, and every statement but the proxy's and
    /// [`raw_session`]'s reads.
    log: std::sync::Mutex<Vec<String>>,
}

impl FakeBackend {
    async fn spawn(
        self,
        default_db: &str,
        max_pool: u32,
    ) -> (
        std::sync::Arc<FakeBackend>,
        std::net::SocketAddr,
        BackendPool,
    ) {
        let fake = std::sync::Arc::new(self);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = fake.clone();
        tokio::spawn(async move {
            let mut id = 0;
            while let Ok((sock, _)) = listener.accept().await {
                id += 1;
                let fake = served.clone();
                tokio::spawn(async move {
                    fake.serve(sock, id).await;
                    fake.log("closed");
                });
            }
        });
        let url = format!("mysql://fake:{CLIENT_TOKEN}@127.0.0.1:{port}/{default_db}");
        let limits = mw_net::idle::SessionLimits::default();
        let opts = BackendOpts {
            read_only: fake.read_only,
            reset_on_release: fake.reset_on_release,
            ..backend_opts(&url)
        };
        let (addr, pool) = spawn_proxy_opts(opts, max_pool, limits).await;
        (fake, addr, pool)
    }

    fn log(&self, what: &str) {
        self.log.lock().unwrap().push(what.to_string());
    }

    fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut self.log.lock().unwrap())
    }

    async fn serve(&self, mut s: tokio::net::TcpStream, id: u32) -> Option<()> {
        let auth = ClientAuth::NativePassword {
            double_sha1: double_sha1(CLIENT_TOKEN.as_bytes()),
        };
        if self.mute_from.is_some_and(|n| id >= n) {
            std::future::pending::<()>().await;
        }
        let login = handshake(&mut s, "fake", &(&auth).into(), id).await.ok()?;
        self.log("login");
        let login_db = login.database.filter(|d| !d.is_empty());
        let mut db = self
            .init_connect_db
            .map(str::to_string)
            .or_else(|| login_db.clone());
        let ok = || vec![0, 0, 0, 2, 0, 0, 0];
        loop {
            let mut seq = SequenceCounter::default();
            let pkt = read_packet(&mut s, &mut seq).await.ok()?;
            match pkt[0] {
                0x01 => return None,
                0x11 => {
                    self.log("change user");
                    if !self.keeps_db {
                        db = login_db.clone();
                    }
                    write_packet(&mut s, &mut seq, &ok()).await.ok()?;
                    continue;
                }
                0x1F => {
                    self.log("reset");
                    write_packet(&mut s, &mut seq, &ok()).await.ok()?;
                    continue;
                }
                _ => {}
            }
            let sql = String::from_utf8_lossy(&pkt[1..]).to_string();
            self.seen.lock().unwrap().push(sql.clone());
            // Only the proxy sends batches.
            let batch: Vec<&str> = match sql.starts_with("SET NAMES") {
                true => sql.split("; ").collect(),
                false => vec![&sql],
            };
            if self.short_batches && batch.iter().any(|s| s.starts_with(PROBE)) && batch.len() > 1 {
                write_packet(&mut s, &mut seq, &fake_err(1064)).await.ok()?;
                continue;
            }
            for (i, stmt) in batch.iter().enumerate() {
                let next = batch.get(i + 1);
                let ends =
                    |n: &&&str| matches!(self.fault, Some((at, Fault::End)) if n.starts_with(at));
                let more = next.is_some() && next.filter(ends).is_none();
                let reply = self.run(stmt, &mut db, id, more).await?;
                for p in &reply {
                    write_packet(&mut s, &mut seq, p).await.ok()?;
                }
                if !more || reply.last().is_none_or(|p| p[0] == 0xFF) {
                    break;
                }
            }
        }
    }

    /// The reply to one statement, empty for none. `None` hangs up.
    async fn run(
        &self,
        sql: &str,
        db: &mut Option<String>,
        id: u32,
        more: bool,
    ) -> Option<Vec<Vec<u8>>> {
        let more = if more { 0x0008 } else { 0 };
        let ok = |warnings: u8| vec![vec![0, 0, 0, 2 | more as u8, 0, warnings, 0]];
        match self.fault {
            Some((at, Fault::Refuse(code))) if sql.starts_with(at) => {
                return Some(vec![fake_err(code)])
            }
            Some((at, Fault::HangUp)) if sql.starts_with(at) => return None,
            _ => {}
        }
        Some(match sql {
            _ if sql.starts_with("SET NAMES") || sql.starts_with(TAIL) || sql == READ_ONLY => ok(0),
            _ if sql.starts_with(READ_BACK) => {
                let charset = self.charset.unwrap_or("utf8mb4").to_string();
                fake_rows(&[Some(String::new()), Some(charset), db.clone()], more)
            }
            _ if sql.starts_with(PROBE) => {
                fake_rows(&[self.probe.lock().unwrap().map(str::to_string)], more)
            }
            _ if sql.starts_with("SELECT @@") => {
                let row: Vec<_> = sql
                    .split(',')
                    .map(|v| match v.contains("socket") {
                        true => self.socket.clone(),
                        false => Some("1048576".to_string()),
                    })
                    .collect();
                fake_rows(&row, more)
            }
            "SELECT DATABASE()" => fake_rows(std::slice::from_ref(db), more),
            "SELECT CONNECTION_ID()" => fake_rows(&[Some(id.to_string())], more),
            _ => {
                self.log(sql);
                match sql.strip_prefix("USE ").map(|d| d.trim_matches('`')) {
                    Some(d @ ("a" | "b" | "def")) => {
                        let trouble = self.trouble.lock().unwrap().pop_front();
                        if matches!(trouble, Some(Trouble::RefuseLate)) {
                            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                        }
                        match trouble {
                            Some(Trouble::Hang) => vec![],
                            Some(Trouble::HangUp) => return None,
                            Some(Trouble::Refuse | Trouble::RefuseLate) => vec![fake_err(1044)],
                            None => {
                                *db = Some(d.to_string());
                                ok(self.use_warnings)
                            }
                        }
                    }
                    Some(_) => vec![fake_err(1049)],
                    None => ok(0),
                }
            }
        })
    }
}

fn fake_err(code: u16) -> Vec<u8> {
    [&[0xFF][..], &code.to_le_bytes(), b"#42000no"].concat()
}

/// A one-row text result set; `more` is added to its final status.
fn fake_rows(row: &[Option<String>], more: u16) -> Vec<Vec<u8>> {
    use mw_net::wire;
    let col = mysql_async::Column::new(mysql_async::consts::ColumnType::MYSQL_TYPE_VAR_STRING)
        .with_name(b"v")
        .with_character_set(255);
    let mut p = vec![wire::column_count_packet(row.len() as u64)];
    p.extend(row.iter().map(|_| wire::column_def_packet(&col)));
    p.push(wire::eof_packet(2));
    p.push(
        row.iter()
            .flat_map(|v| match v {
                None => vec![0xFB],
                Some(v) => [&[v.len() as u8], v.as_bytes()].concat(),
            })
            .collect(),
    );
    p.push(wire::eof_packet(2 | more));
    p
}

/// What a first session on `db` with one query sent, with each batch of the
/// proxy's reduced to its statement count, and the query's error, 0 for none.
async fn first_session(fake: FakeBackend, db: &str) -> (Vec<String>, u16, Vec<String>) {
    let (fake, addr, _pool) = fake.spawn("", 1).await;
    let mut s = raw_client(addr, Some(db.as_bytes())).await;
    let reply = command(&mut s, 0x03, WRITE.as_bytes()).await;
    let code = if reply[0] == 0xFF {
        err_code(&reply)
    } else {
        0
    };
    let seen = std::mem::take(&mut *fake.seen.lock().unwrap());
    let short = seen
        .iter()
        .map(|sql| match sql.starts_with(PIN) {
            true => format!("batch of {}", sql.split("; ").count()),
            false => sql.clone(),
        })
        .collect();
    (short, code, seen)
}

/// A new connection is set up and on its database after one round trip. What
/// the server does not run of that batch is sent on its own, and nothing of
/// the client's runs on a connection that is not pinned.
#[tokio::test]
async fn new_connection_takes_one_batch() {
    const UNAVAILABLE: u16 = 1815;
    let alone = "USE `a`";
    for (read_only, reset_on_release) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let pins = 2 + usize::from(read_only) + 2 * usize::from(!reset_on_release);
        let (short, long) = (format!("batch of {pins}"), format!("batch of {}", pins + 2));
        let (short, long) = (&*short, &*long);
        let env = || FakeBackend {
            read_only,
            reset_on_release,
            ..Default::default()
        };
        for (at, fault, want, code) in [
            ("none", Fault::HangUp, &[long, WRITE][..], 0),
            (PIN, Fault::HangUp, &[long], UNAVAILABLE),
            (READ_ONLY, Fault::HangUp, &[long], UNAVAILABLE),
            (READ_BACK, Fault::HangUp, &[long], UNAVAILABLE),
            (TAIL, Fault::HangUp, &[long], UNAVAILABLE),
            (PROBE, Fault::HangUp, &[long], UNAVAILABLE),
            ("USE", Fault::HangUp, &[long], UNAVAILABLE),
            // The server says it hangs up.
            (PIN, Fault::Refuse(1053), &[long], UNAVAILABLE),
            (PROBE, Fault::Refuse(1053), &[long], UNAVAILABLE),
            ("USE", Fault::Refuse(1053), &[long], UNAVAILABLE),
            // Not pinned. A refusal of the first may be one of the whole batch.
            (PIN, Fault::Refuse(1227), &[long, short], UNAVAILABLE),
            (READ_ONLY, Fault::Refuse(1193), &[long], UNAVAILABLE),
            (READ_BACK, Fault::Refuse(1193), &[long], UNAVAILABLE),
            (TAIL, Fault::Refuse(1227), &[long], UNAVAILABLE),
            (READ_ONLY, Fault::End, &[long], UNAVAILABLE),
            (READ_BACK, Fault::End, &[long], UNAVAILABLE),
            (TAIL, Fault::End, &[long], UNAVAILABLE),
            // No profiling there.
            (TAIL, Fault::Refuse(1193), &[long, PROBE, alone, WRITE], 0),
            (PROBE, Fault::Refuse(1227), &[long, alone, WRITE], 0),
            (PROBE, Fault::Refuse(1193), &[long, alone, WRITE], 0),
            (PROBE, Fault::End, &[long, PROBE, alone, WRITE], 0),
            ("USE", Fault::End, &[long, alone, WRITE], 0),
            ("USE", Fault::Refuse(1044), &[long, alone], 1044),
        ] {
            if (at == READ_ONLY && !read_only) || (at == TAIL && reset_on_release) {
                continue;
            }
            let fake = FakeBackend {
                fault: Some((at, fault)),
                ..env()
            };
            let (seen, got, _) = first_session(fake, "a").await;
            assert_eq!(seen, want, "{at}: {fault:?}, {long}");
            assert_eq!(got, code, "{at}: {fault:?}, {long}");
        }
        let fake = FakeBackend {
            short_batches: true,
            ..env()
        };
        let (seen, got, _) = first_session(fake, "a").await;
        assert_eq!(seen, [long, short, PROBE, alone, WRITE]);
        assert_eq!(got, 0);
    }
}

/// In gbk the last byte of some characters is a backtick's partner: the
/// doubled one no longer closes what it should. So a name that is not ASCII
/// waits until the server has shown its charset.
#[tokio::test]
async fn database_name_is_not_sent_before_the_charset_is_known() {
    let name = "\u{4e2d}`; DROP TABLE t -- ";
    for (charset, sent, code) in [(Some("gbk"), false, 1815), (None, true, 1049)] {
        let fake = FakeBackend {
            charset,
            ..Default::default()
        };
        let (_, got, seen) = first_session(fake, name).await;
        assert!(seen[0].is_ascii() && !seen[0].contains("USE"), "{seen:?}");
        let was_sent = seen.iter().any(|s| s.contains("DROP"));
        assert_eq!((was_sent, got), (sent, code), "{charset:?}: {seen:?}");
    }
}

/// The probe's answers, and the warnings of a `USE` sent with the batch, which
/// the next session must not see.
#[tokio::test]
async fn first_batch_reports_what_it_found() {
    for (read_only, reset_on_release) in [(false, false), (true, true)] {
        let fake = FakeBackend {
            read_only,
            reset_on_release,
            ..Default::default()
        };
        let (fake, _addr, pool) = fake.spawn("", 1).await;
        // NULL keeps what an earlier connection saw.
        for (probe, want) in [
            (None, false),
            (Some("1"), true),
            (None, true),
            (Some("0"), false),
            (Some("ON"), true),
            (Some("OFF"), false),
        ] {
            *fake.probe.lock().unwrap() = probe;
            // Dropped, so each one is a new connection.
            drop(pool.checkout(None).await.unwrap());
            let on = &pool.manager().rollback_on_timeout;
            let on = on.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(on, want, "{probe:?}");
        }
    }
    for (use_warnings, reset) in [(0, 0), (1, 1)] {
        let fake = FakeBackend {
            use_warnings,
            ..Default::default()
        };
        let (fake, addr, pool) = fake.spawn("", 1).await;
        raw_session(addr, &pool, Some("a"), &[]).await;
        let log = fake.take_log();
        assert_eq!(count(&log, "USE `a`"), 1, "{log:?}");
        assert_eq!(count(&log, "reset"), reset, "{log:?}");
    }
}

/// [`picked_database_stays_until_a_session_wants_another`] without a server.
#[tokio::test]
async fn session_is_moved_only_to_another_database() {
    let (fake, addr, pool) = FakeBackend::default().spawn("", 1).await;
    let (a, b) = (Some("a"), Some("b"));
    let dirty = [(0x03, "USE a", 0), (0x03, "SET time_zone = '+05:00'", 0)];
    for (db, cmds, want, log) in [
        (None, &[][..], None, &["login"][..]),
        (a, &[], a, &["USE `a`"]),
        (a, &[], a, &[]),
        (b, &[], b, &["USE `b`"]),
        (None, &[], None, &["change user"]),
        (None, &[], None, &[]),
        (None, &[(0x02, "a", 0)], a, &["USE `a`"]),
        (a, &[], a, &[]),
        (None, &[(0x03, "USE b", 0)], b, &["USE b"]),
        (b, &[], b, &[]),
        // The failed USE is an error, hence the reset.
        (
            None,
            &[(0x02, "nope", 1049)],
            None,
            &["USE `nope`", "change user", "reset"],
        ),
        (
            None,
            &dirty,
            a,
            &["USE a", "SET time_zone = '+05:00'", "reset", "change user"],
        ),
        (
            None,
            &[dirty[1], dirty[0]],
            a,
            &["SET time_zone = '+05:00'", "USE a", "reset", "change user"],
        ),
        (None, &[], None, &[]),
    ] {
        let (on, _) = raw_session(addr, &pool, db, cmds).await;
        assert_eq!(on.as_deref(), want, "{db:?} {cmds:?}");
        assert_eq!(fake.take_log(), log, "{db:?} {cmds:?}");
    }

    // An unknown handshake database, on a connection left on `a`.
    raw_session(addr, &pool, a, &[]).await;
    fake.take_log();
    let mut s = raw_client(addr, Some(b"nope")).await;
    for _ in 0..2 {
        let reply = command(&mut s, 0x03, b"CREATE TABLE t (x INT)").await;
        assert_eq!(err_code(&reply), 1049);
    }
    assert_eq!(fake.take_log(), ["USE `nope`", "USE `nope`"]);

    // init_connect moved the login off the configured default.
    let moved = FakeBackend {
        init_connect_db: Some("b"),
        ..Default::default()
    };
    let (fake, addr, pool) = moved.spawn("def", 1).await;
    let def = Some("def");
    for (db, want, log) in [
        (None, def, &["login", "USE `def`"][..]),
        (None, def, &[]),
        (def, def, &[]),
        (a, a, &["USE `a`"]),
        (None, def, &["USE `def`"]),
    ] {
        let (on, _) = raw_session(addr, &pool, db, &[]).await;
        assert_eq!(on.as_deref(), want, "default, {db:?}");
        assert_eq!(fake.take_log(), log, "default, {db:?}");
    }

    // No default: what init_connect picked is where a session starts.
    let moved = FakeBackend {
        init_connect_db: Some("b"),
        ..Default::default()
    };
    let (fake, addr, pool) = moved.spawn("", 1).await;
    for (db, want, log) in [
        (None, b, &["login"][..]),
        (None, b, &[]),
        (a, a, &["USE `a`"]),
        (None, None, &["change user"]),
        (None, None, &[]),
    ] {
        let (on, _) = raw_session(addr, &pool, db, &[]).await;
        assert_eq!(on.as_deref(), want, "init_connect, {db:?}");
        assert_eq!(fake.take_log(), log, "init_connect, {db:?}");
    }
}

/// With room for more than one connection, sessions with and without a
/// database each keep finding their own, and nothing is moved back and forth.
#[tokio::test]
async fn sessions_find_a_connection_on_their_database() {
    let (fake, addr, pool) = FakeBackend::default().spawn("", 2).await;
    let (a, b) = (Some("a"), Some("b"));
    // raw_session waits for a pool of one.
    let session = |db: Option<&'static str>, cmds: &'static [(u8, &'static str)], idle: usize| {
        let (fake, pool) = (fake.clone(), pool.clone());
        async move {
            let mut s = raw_client(addr, db.map(str::as_bytes)).await;
            let first = match cmds {
                [] => raw_value(&mut s, "SELECT CONNECTION_ID()").await,
                _ => {
                    assert_eq!(raw_value(&mut s, "SELECT DATABASE()").await, None);
                    for (cmd, body) in cmds {
                        assert_eq!(command(&mut s, *cmd, body.as_bytes()).await[0], 0);
                    }
                    raw_value(&mut s, "SELECT CONNECTION_ID()").await
                }
            };
            let on = raw_value(&mut s, "SELECT DATABASE()").await;
            drop(s);
            for _ in 0..500 {
                if pool.status().available == idle {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(pool.status().available, idle);
            (on, first.unwrap(), fake.take_log())
        }
    };
    let want = |db: Option<&str>, id: &str, log: &[&str]| {
        (
            db.map(str::to_string),
            id.to_string(),
            log.iter().map(|l| l.to_string()).collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        session(a, &[], 1).await,
        want(a, "1", &["login", "USE `a`"])
    );
    // None does not take the one on `a`: it opens its own.
    assert_eq!(session(None, &[], 2).await, want(None, "2", &["login"]));
    for _ in 0..2 {
        assert_eq!(session(a, &[], 2).await, want(a, "1", &[]));
        assert_eq!(session(None, &[], 2).await, want(None, "2", &[]));
    }
    // `USE a` as the mysql CLI does it: its DATABASE() costs nothing, and the
    // USE gets the connection that is on `a`, not the one on none.
    let cli = &[(0x02, "a")];
    assert_eq!(session(None, cli, 2).await, want(a, "1", &["USE `a`"]));
    assert_eq!(session(None, &[], 2).await, want(None, "2", &[]));
    // Another database moves the one that is not on none.
    assert_eq!(session(b, &[], 2).await, want(b, "1", &["USE `b`"]));
    assert_eq!(session(None, &[], 2).await, want(None, "2", &[]));
}

/// `SELECT DATABASE()` is only answered without a backend when the answer is
/// known to be NULL.
#[tokio::test]
async fn database_probe_is_forwarded_unless_the_answer_is_known() {
    let (_fake, addr, pool) = FakeBackend::default().spawn("", 1).await;
    for (sql, checked_out) in [
        // No login yet: a server may put it on a database.
        ("SELECT DATABASE()", 1),
        ("SELECT DATABASE()", 0),
    ] {
        let mut s = raw_client(addr, None).await;
        assert_eq!(raw_value(&mut s, sql).await, None);
        let st = pool.status();
        assert_eq!(st.size - st.available, checked_out);
        drop(s);
        returned(&pool).await;
    }
    // A handshake database is asked for, not assumed.
    let mut s = raw_client(addr, Some(b"nope")).await;
    let reply = command(&mut s, 0x03, b"SELECT DATABASE()").await;
    assert_eq!(err_code(&reply), 1049);
    drop(s);
    for (default_db, init_connect_db, want) in [("def", None, "def"), ("", Some("b"), "b")] {
        let fake = FakeBackend {
            init_connect_db,
            ..Default::default()
        };
        let (_fake, addr, _pool) = fake.spawn(default_db, 1).await;
        for _ in 0..2 {
            let mut s = raw_client(addr, None).await;
            let on = raw_value(&mut s, "SELECT DATABASE()").await;
            assert_eq!(on.as_deref(), Some(want));
        }
    }
}

/// The server's `@@socket` is a path on its machine. On ours, whoever made it
/// could ask for the password.
#[cfg(unix)]
#[tokio::test]
async fn the_servers_socket_path_is_never_connected_to() {
    let dir = std::env::temp_dir().join(format!("mw-sock-{}", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    let trap = tokio::net::UnixListener::bind(&dir).unwrap();
    let fake = FakeBackend {
        socket: Some(dir.to_str().unwrap().into()),
        ..Default::default()
    };
    let (_fake, addr, pool) = fake.spawn("", 1).await;
    raw_session(addr, &pool, Some("a"), &[]).await;
    let caught = tokio::time::timeout(std::time::Duration::from_millis(300), trap.accept()).await;
    std::fs::remove_file(&dir).unwrap();
    assert!(caught.is_err(), "connected to the path the server reported");
}

/// The local answer to `SELECT DATABASE()` looks like the server's.
#[tokio::test]
async fn local_database_answer_matches_the_server() {
    let Some(url) = backend_url() else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return;
    };
    let limits = mw_net::idle::SessionLimits::default();
    let (addr, pool) = spawn_proxy_pool(&without_db(&url), 1, limits, false).await;
    raw_session(addr, &pool, None, &[]).await;
    let mut s = raw_client(addr, None).await;
    let mut answers = Vec::new();
    for local in [true, false] {
        let st = pool.status();
        assert_eq!(st.size - st.available, usize::from(!local));
        let mut seq = SequenceCounter::default();
        write_packet(&mut s, &mut seq, b"\x03select Database();")
            .await
            .unwrap();
        let mut p = Vec::new();
        for _ in 0..5 {
            p.push(read_packet(&mut s, &mut seq).await.unwrap());
        }
        answers.push(p);
        // Checks a connection out: from now on it is forwarded.
        raw_value(&mut s, "SELECT CONNECTION_ID()").await;
    }
    assert_eq!(answers[0], answers[1], "local, then the server's");
}

/// A checkout that is given up, waiting or in the middle of a login, leaves
/// the pool whole, and it never holds more connections than it may.
#[tokio::test]
async fn abandoned_checkouts_leave_the_pool_whole() {
    let limit = std::time::Duration::from_millis(200);
    let mute = FakeBackend {
        mute_from: Some(3),
        ..Default::default()
    };
    let (_fake, _addr, pool) = mute.spawn("", 2).await;
    let one = pool.checkout(Some("a")).await.unwrap();
    let two = pool.checkout(Some("a")).await.unwrap();
    let size = || {
        let s = pool.status();
        (s.size, s.available)
    };
    let waits = tokio::time::timeout(limit, pool.checkout(None)).await;
    assert!(waits.is_err(), "both are in use");
    drop(one);
    assert_eq!(size(), (1, 0), "closed, not kept");
    let dials = tokio::time::timeout(limit, pool.checkout(None)).await;
    assert!(dials.is_err(), "the third login never answers");
    assert_eq!(size(), (1, 0));
    two.give_back();
    assert_eq!(size(), (1, 1));
    pool.checkout(None).await.unwrap().give_back();
    assert_eq!(size(), (1, 1));
    let last = pool.checkout(None).await.unwrap();
    pool.retire();
    last.give_back();
    assert_eq!(size(), (0, 0), "a retired pool keeps nothing");
}

/// Many sessions, with and without a database, on a few connections: each one
/// is where it asked to be, and the pool never holds more than it may.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn mixed_sessions_on_a_small_pool_stay_apart() {
    let (fake, addr, _pool) = FakeBackend::default().spawn("", 3).await;
    let sessions: Vec<_> = (0..150)
        .map(|i| {
            tokio::spawn(async move {
                let db = [None, Some("a"), Some("b")][i % 3];
                let mut s = raw_client(addr, db.map(str::as_bytes)).await;
                let mut want = db;
                if i % 5 == 0 {
                    assert_eq!(command(&mut s, 0x02, b"b").await[0], 0);
                    want = Some("b");
                }
                for _ in 0..3 {
                    raw_value(&mut s, "SELECT CONNECTION_ID()").await.unwrap();
                    let on = raw_value(&mut s, "SELECT DATABASE()").await;
                    assert_eq!(on.as_deref(), want, "session {i}");
                }
            })
        })
        .collect();
    for s in sessions {
        s.await.unwrap();
    }
    // None was closed, so this is how many were ever open.
    let log = fake.take_log();
    assert_eq!((count(&log, "login"), count(&log, "closed")), (3, 0));
}

/// The `USE` of a database the connection is on already is skipped for a
/// minute after the last one that ran; skipping does not extend that. No
/// database at all needs no refresh.
#[tokio::test]
async fn stale_database_is_selected_again() {
    let (a, b, def) = (Some("a"), Some("b"), Some("def"));
    let (fake, addr, pool) = FakeBackend::default().spawn("", 1).await;
    raw_session(addr, &pool, None, &[]).await;
    age_database(&pool).await;
    fake.take_log();
    raw_session(addr, &pool, None, &[]).await;
    assert!(fake.take_log().is_empty(), "no database");

    for (default_db, init_connect_db, db, want) in [
        ("", None, a, a),
        ("def", None, None, def),
        ("def", None, def, def),
        ("", b, None, b),
    ] {
        let fake = FakeBackend {
            init_connect_db,
            ..Default::default()
        };
        let (fake, addr, pool) = fake.spawn(default_db, 1).await;
        raw_session(addr, &pool, db, &[]).await;
        let checked = db_checked(&pool, db).await;
        fake.take_log();
        raw_session(addr, &pool, db, &[]).await;
        assert!(fake.take_log().is_empty(), "{want:?}: fresh");
        assert_eq!(db_checked(&pool, db).await, checked, "skipped");
        age_database(&pool).await;
        let refresh = format!("USE `{}`", want.unwrap());
        for log in [vec![refresh], vec![]] {
            let (on, _) = raw_session(addr, &pool, db, &[]).await;
            assert_eq!(on.as_deref(), want);
            assert_eq!(fake.take_log(), log, "{want:?}: stale, then fresh");
        }
        // The client's own USE counts.
        age_database(&pool).await;
        raw_session(addr, &pool, None, &[(0x03, "USE a", 0)]).await;
        fake.take_log();
        raw_session(addr, &pool, a, &[]).await;
        assert!(fake.take_log().is_empty(), "after the client's own USE");
    }
}

/// A tracing writer into a shared buffer.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The audit log has one `USE` per session with a handshake database, whether
/// the backend needed none, one, or a second connection.
#[tokio::test]
async fn handshake_database_is_audited_once() {
    let logs = Captured::default();
    let sink = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink.clone())
        .with_ansi(false)
        .finish();
    // A current-thread runtime: the spawned sessions log on this thread.
    let _guard = tracing::subscriber::set_default(subscriber);

    let (fake, addr, pool) = FakeBackend::default().spawn("", 1).await;
    // Another test's thread, with no subscriber, may have been the first to
    // audit: tracing then caches that nobody listens.
    raw_session(addr, &pool, None, &[]).await;
    tracing::callsite::rebuild_interest_cache();
    for (trouble, uses) in [(None, 1), (None, 0), (Some(Trouble::HangUp), 2)] {
        if trouble.is_some() {
            age_database(&pool).await;
        }
        fake.trouble.lock().unwrap().extend(trouble);
        fake.take_log();
        logs.0.lock().unwrap().clear();
        raw_session(addr, &pool, Some("a"), &[]).await;
        let ran = fake.take_log();
        assert_eq!(ran.iter().filter(|l| *l == "USE `a`").count(), uses);
        let log = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let audited: Vec<_> = log.lines().filter(|l| l.contains("USE `a`")).collect();
        assert_eq!(audited.len(), 1, "{uses} on the backend: {log}");
        assert!(audited[0].contains(r#""decision":"allow""#), "{log}");
    }
}

const WRITE: &str = "CREATE TABLE t (x INT)";

fn count(log: &[String], what: &str) -> usize {
    log.iter().filter(|l| *l == what).count()
}

/// Send [`WRITE`], expecting "backend unavailable" and that it did not run.
/// Returns the backend's log and how long the answer took.
async fn unavailable(
    fake: &FakeBackend,
    s: &mut tokio::net::TcpStream,
) -> (Vec<String>, std::time::Duration) {
    let started = std::time::Instant::now();
    let reply = command(s, 0x03, WRITE.as_bytes()).await;
    let took = started.elapsed();
    assert_eq!(err_code(&reply), 1815);
    assert!(reply.ends_with(b"backend unavailable"));
    let log = fake.take_log();
    assert_eq!(count(&log, WRITE), 0, "{log:?}");
    (log, took)
}

/// Send [`WRITE`], expecting one reply and one execution, on `db`.
async fn runs_once(fake: &FakeBackend, s: &mut tokio::net::TcpStream, db: &str) {
    assert_eq!(command(s, 0x03, WRITE.as_bytes()).await[0], 0x00);
    // A second reply to the write would be read as this one's.
    assert_eq!(raw_value(s, "SELECT DATABASE()").await.unwrap(), db);
    let log = fake.log.lock().unwrap().clone();
    assert_eq!(count(&log, WRITE), 1, "{log:?}");
}

/// Not on `def` after a login, so that every session there needs a `USE`.
fn troubled(trouble: impl IntoIterator<Item = Trouble>) -> FakeBackend {
    FakeBackend {
        init_connect_db: Some("b"),
        trouble: std::sync::Mutex::new(trouble.into_iter().collect()),
        ..Default::default()
    }
}

/// A connection that cannot be moved to the session's database is closed and
/// replaced, up to max_pool + 1 times. The client's statement never runs on
/// one that was not moved.
#[tokio::test]
async fn connection_that_cannot_be_moved_is_replaced() {
    // The hang is the real 5s reset timeout.
    let (fake, addr, _pool) = troubled([Trouble::Refuse, Trouble::Hang])
        .spawn("def", 2)
        .await;
    let mut s = raw_client(addr, None).await;
    runs_once(&fake, &mut s, "def").await;
    let id = raw_value(&mut s, "SELECT CONNECTION_ID()").await;
    assert_eq!(id.as_deref(), Some("3"));
    for _ in 0..500 {
        if count(&fake.log.lock().unwrap(), "closed") == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let log = fake.take_log();
    assert_eq!(count(&log, "closed"), 2, "{log:?}");

    // No connection can be moved.
    let (fake, addr, pool) = troubled([Trouble::Refuse, Trouble::Refuse, Trouble::Refuse])
        .spawn("def", 2)
        .await;
    let mut s = raw_client(addr, None).await;
    let (log, _) = unavailable(&fake, &mut s).await;
    assert_eq!(count(&log, "login"), 3, "{log:?}");
    assert_eq!(count(&log, "USE `def`"), 3, "{log:?}");
    let (_, why) = pool.manager().last_error.get().unwrap();
    assert!(why.contains("1044"), "`mwsqlctl status` shows {why}");
    // The session goes on, still owed its database.
    runs_once(&fake, &mut s, "def").await;

    // COM_CHANGE_USER did not leave the last session's database.
    let keeps = FakeBackend {
        keeps_db: true,
        ..Default::default()
    };
    let (_fake, addr, pool) = keeps.spawn("", 1).await;
    assert_eq!(raw_session(addr, &pool, Some("a"), &[]).await.1, 1);
    assert_eq!(raw_session(addr, &pool, None, &[]).await, (None, 2));
}

/// The same for a handshake database when the connection is lost: nothing has
/// run for the session, so another connection takes over. A refusal by the
/// server is the client's to see, and is not retried.
#[tokio::test]
async fn lost_connection_is_replaced_for_a_handshake_database() {
    let (fake, addr, pool) = FakeBackend::default().spawn("", 1).await;
    raw_session(addr, &pool, Some("a"), &[]).await;
    fake.trouble.lock().unwrap().push_back(Trouble::HangUp);
    let mut s = raw_client(addr, Some(b"b")).await;
    runs_once(&fake, &mut s, "b").await;
    let id = raw_value(&mut s, "SELECT CONNECTION_ID()").await;
    assert_eq!(id.as_deref(), Some("2"));

    // The replacement is lost too. Being new, it was lost while connecting,
    // and that is not retried.
    let (fake, addr, pool) = FakeBackend::default().spawn("", 1).await;
    raw_session(addr, &pool, Some("b"), &[]).await;
    fake.take_log();
    fake.trouble.lock().unwrap().extend([
        Trouble::HangUp,
        Trouble::HangUp,
        Trouble::Refuse,
        Trouble::Refuse,
    ]);
    let mut s = raw_client(addr, Some(b"a")).await;
    let (log, _) = unavailable(&fake, &mut s).await;
    assert_eq!(count(&log, "login"), 1, "{log:?}");
    // Refused with the batch, then alone, whose error the client gets.
    let reply = command(&mut s, 0x03, WRITE.as_bytes()).await;
    assert_eq!(err_code(&reply), 1044);
    let log = fake.take_log();
    assert_eq!(count(&log, "USE `a`"), 2, "{log:?}");
    assert_eq!(count(&log, WRITE), 0, "{log:?}");
    runs_once(&fake, &mut s, "a").await;
}

/// All moves and replacement checkouts of a session share one 10s deadline,
/// however each one is slow. (Without it: 20s, 16s and the pool's 15s.)
#[tokio::test]
async fn moving_a_session_has_one_deadline() {
    use Trouble::{Hang, Refuse, RefuseLate};
    let stalls = |fake: FakeBackend, logins| async move {
        let (fake, addr, _pool) = fake.spawn("def", 3).await;
        let mut s = raw_client(addr, None).await;
        let (log, took) = unavailable(&fake, &mut s).await;
        assert_eq!(count(&log, "login"), logins, "{log:?}");
        assert!((9..14).contains(&took.as_secs()), "{took:?}: {log:?}");
    };
    let mute = FakeBackend {
        mute_from: Some(2),
        ..troubled([Refuse])
    };
    tokio::join!(
        stalls(troubled([Hang, Hang, Hang, Hang]), 2),
        stalls(
            troubled([RefuseLate, RefuseLate, RefuseLate, RefuseLate]),
            3
        ),
        stalls(mute, 1),
    );
}

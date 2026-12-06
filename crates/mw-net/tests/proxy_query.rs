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
use mw_net::mysql_client::{build_pool, BackendOpts};
use mw_net::mysql_server::{handshake, testing};
use mw_net::router::serve_session;

const CLIENT_TOKEN: &str = "test-token-9f7a1d";

fn backend_url() -> Option<String> {
    env::var("MYSQL_TEST_URL").ok()
}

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

/// Proxy in front of MYSQL_TEST_URL with a backend pool of `max_pool`.
async fn spawn_proxy(url: &str, max_pool: u32) -> std::net::SocketAddr {
    spawn_proxy_with(url, max_pool, mw_net::idle::SessionLimits::default()).await
}

async fn spawn_proxy_with(
    url: &str,
    max_pool: u32,
    limits: mw_net::idle::SessionLimits,
) -> std::net::SocketAddr {
    let opts = mysql_async::Opts::from_url(url).expect("valid MYSQL_TEST_URL");
    let pool = build_pool(
        BackendOpts {
            host: opts.ip_or_hostname().to_string(),
            port: opts.tcp_port(),
            user: opts.user().unwrap_or("").to_string(),
            password: mw_core::secret::SecretStr::new(opts.pass().unwrap_or("")),
            database: opts.db_name().map(|s| s.to_string()),
        },
        max_pool,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth = ClientAuth::NativePassword {
        double_sha1: double_sha1(CLIENT_TOKEN.as_bytes()),
    };
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (auth, pool) = (auth.clone(), pool.clone());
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
    addr
}

async fn client(addr: std::net::SocketAddr) -> Conn {
    Conn::new(
        OptsBuilder::default()
            .ip_or_hostname(addr.ip().to_string())
            .tcp_port(addr.port())
            .user(Some("stage_w9"))
            .pass(Some(CLIENT_TOKEN))
            .stmt_cache_size(0),
    )
    .await
    .expect("connect through proxy")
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

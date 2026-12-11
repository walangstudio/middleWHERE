//! A read-only env against a real server: it must refuse writes by itself, and
//! a tightened policy must end what the old one allowed. Needs MYSQL_TEST_URL /
//! PG_TEST_URL with an account that may create tables and routines.

use std::sync::Arc;
use std::time::{Duration, Instant};

use mw_core::config::{Config, EngineKind, Policy};
use mw_core::control::{BastionInputDto, CredInputDto, EnvInputDto, Request, Response};
use mw_core::mutate::{BastionAuthInput, PolicyTarget};
use mw_core::secret::SecretStr;
use mw_core::state::{init, KeystoreChoice};
use mw_net::engine::postgres::PgBackend;
use mw_net::engine::{engine_for, BackendOpts};
use mysql_async::prelude::Queryable;

use super::handlers::dispatch;
use super::peercred::PeerIdentity;
use crate::Daemon;

#[path = "../../tests/sshd/mod.rs"]
mod sshd;

/// The statements below sleep for 30s. Changing a policy takes 7s even with no
/// session open: unoptimized, sealing the config is slow.
const NOT_WAITED_FOR: Duration = Duration::from_secs(22);

struct Server {
    engine: EngineKind,
    opts: BackendOpts,
}

fn mysql_server() -> Option<Server> {
    let Ok(url) = std::env::var("MYSQL_TEST_URL") else {
        eprintln!("skipping: MYSQL_TEST_URL not set");
        return None;
    };
    let o = mysql_async::Opts::from_url(&url).unwrap();
    Some(Server {
        engine: EngineKind::MySql,
        opts: BackendOpts {
            host: o.ip_or_hostname().into(),
            port: o.tcp_port(),
            user: o.user().unwrap_or("").into(),
            password: SecretStr::new(o.pass().unwrap_or("")),
            database: o.db_name().map(str::to_string),
            reset_on_release: false,
            read_only: true,
        },
    })
}

fn pg_server() -> Option<Server> {
    let Ok(url) = std::env::var("PG_TEST_URL") else {
        eprintln!("skipping: PG_TEST_URL not set");
        return None;
    };
    let c: tokio_postgres::Config = url.parse().unwrap();
    let host = match &c.get_hosts()[0] {
        tokio_postgres::config::Host::Tcp(h) => h.clone(),
        #[allow(unreachable_patterns)]
        other => panic!("{other:?}"),
    };
    Some(Server {
        engine: EngineKind::Postgres,
        opts: BackendOpts {
            host,
            port: c.get_ports().first().copied().unwrap_or(5432),
            user: c.get_user().unwrap().into(),
            password: SecretStr::new(std::str::from_utf8(c.get_password().unwrap()).unwrap()),
            database: c.get_dbname().map(str::to_string),
            reset_on_release: false,
            read_only: true,
        },
    })
}

struct Proxy {
    daemon: Arc<Daemon>,
    token: String,
    port: u16,
    _state: tempfile::TempDir,
}

impl Proxy {
    async fn start(server: &Server, max_pool: u32) -> Self {
        Self::start_behind(server, max_pool, false).await
    }

    async fn start_behind(server: &Server, max_pool: u32, bastion: bool) -> Self {
        let state = tempfile::tempdir().unwrap();
        let ks = KeystoreChoice::default_file(state.path());
        init(state.path(), &ks).unwrap();
        let dir = state.path().to_path_buf();
        let daemon = Daemon::bind(dir, &Config::default(), "127.0.0.1", false, ks)
            .await
            .unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let mut proxy = Proxy {
            daemon: Arc::new(daemon),
            token: String::new(),
            port,
            _state: state,
        };
        let cred = Request::AddCred(CredInputDto {
            name: "c".into(),
            backend_user: server.opts.user.clone(),
            password: SecretStr::new(server.opts.password.expose()),
        });
        assert!(matches!(proxy.send(cred).await, Response::Ok));
        if bastion {
            let (ssh_port, key) = sshd::spawn_sshd().await;
            let bastion = Request::AddBastion(BastionInputDto {
                name: "b".into(),
                host: "127.0.0.1".into(),
                port: ssh_port,
                ssh_user: sshd::SSH_USER.into(),
                auth: BastionAuthInput::Password(SecretStr::new(sshd::SSH_PASSWORD)),
                fingerprints: vec![key],
            });
            assert!(matches!(proxy.send(bastion).await, Response::Ok));
        }
        let env = Request::AddEnv(EnvInputDto {
            name: "e".into(),
            backend_host: server.opts.host.clone(),
            backend_port: Some(server.opts.port),
            engine: server.engine,
            database: server.opts.database.clone(),
            bastion: bastion.then(|| "b".into()),
            credential: "c".into(),
            policy: Policy::ReadOnly,
            listen_port: Some(port),
            max_pool: Some(max_pool),
            reset_on_release: false,
        });
        match proxy.send(env).await {
            Response::Token(t) => proxy.token = t.token.expose().to_string(),
            other => panic!("{other:?}"),
        }
        proxy
    }

    async fn send(&self, req: Request) -> Response {
        dispatch(&self.daemon, &PeerIdentity::default(), req).await
    }

    async fn try_policy(&self, target: PolicyTarget) -> Response {
        self.send(Request::SetPolicy {
            env: "e".into(),
            target,
            confirm_unsafe: true,
        })
        .await
    }

    async fn set_policy(&self, target: PolicyTarget) {
        let r = self.try_policy(target).await;
        assert!(matches!(r, Response::Ok), "{r:?}");
    }

    /// To the same password: new sessions get a new pool, open ones keep the
    /// old one.
    async fn rotate(&self, server: &Server) {
        let r = self
            .send(Request::RotateCred {
                name: "c".into(),
                password: SecretStr::new(server.opts.password.expose()),
            })
            .await;
        assert!(matches!(r, Response::Ok), "{r:?}");
    }

    async fn mysql(&self) -> mysql_async::Conn {
        self.mysql_as(&self.token, self.port).await.unwrap()
    }

    async fn mysql_as(&self, token: &str, port: u16) -> mysql_async::Result<mysql_async::Conn> {
        let o = mysql_async::OptsBuilder::default()
            .ip_or_hostname("127.0.0.1")
            .tcp_port(port)
            .user(Some("e"))
            .pass(Some(token.to_string()))
            .prefer_socket(false)
            // Otherwise asked for on connect, which takes a backend connection.
            .max_allowed_packet(Some(1 << 24))
            .wait_timeout(Some(600))
            .stmt_cache_size(0);
        mysql_async::Conn::new(o).await
    }

    async fn grant(&self, label: &str) -> String {
        let r = self
            .send(Request::Grant {
                env: "e".into(),
                label: Some(label.into()),
            })
            .await;
        match r {
            Response::Token(t) => t.token.expose().to_string(),
            other => panic!("{other:?}"),
        }
    }

    async fn revoke(&self, label: &str) {
        let r = self
            .send(Request::Revoke {
                env: "e".into(),
                label: label.into(),
            })
            .await;
        assert!(matches!(r, Response::Ok), "{r:?}");
    }

    async fn pg(&self) -> tokio_postgres::Client {
        pg_connect("127.0.0.1", self.port, "e", &self.token, None).await
    }
}

async fn pg_connect(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    db: Option<&str>,
) -> tokio_postgres::Client {
    let mut c = tokio_postgres::Config::new();
    c.host(host).port(port).user(user).password(password);
    if let Some(db) = db {
        c.dbname(db);
    }
    let (client, conn) = c.connect(tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(conn);
    client
}

async fn mysql_direct(s: &Server) -> mysql_async::Conn {
    let o = mysql_async::OptsBuilder::default()
        .ip_or_hostname(s.opts.host.clone())
        .tcp_port(s.opts.port)
        .user(Some(s.opts.user.clone()))
        .pass(Some(s.opts.password.expose().to_string()))
        .db_name(s.opts.database.clone())
        .prefer_socket(false);
    mysql_async::Conn::new(o).await.unwrap()
}

/// Table, writing function and writing procedure, named after the test.
async fn mysql_setup(c: &mut mysql_async::Conn, t: &str) {
    // The container's binlog otherwise refuses the function.
    let _ = c
        .query_drop("SET GLOBAL log_bin_trust_function_creators = 1")
        .await;
    for q in [
        format!("DROP TABLE IF EXISTS {t}"),
        format!("DROP FUNCTION IF EXISTS {t}_f"),
        format!("DROP PROCEDURE IF EXISTS {t}_p"),
        format!("CREATE TABLE {t} (x int) ENGINE=InnoDB"),
        format!(
            "CREATE FUNCTION {t}_f() RETURNS int MODIFIES SQL DATA \
             BEGIN INSERT INTO {t} VALUES (1); RETURN 1; END"
        ),
        format!("CREATE PROCEDURE {t}_p() INSERT INTO {t} VALUES (1)"),
    ] {
        c.query_drop(&q)
            .await
            .unwrap_or_else(|e| panic!("{q}: {e}"));
    }
}

async fn mysql_teardown(c: &mut mysql_async::Conn, t: &str) {
    for q in [
        format!("DROP TABLE {t}"),
        format!("DROP FUNCTION {t}_f"),
        format!("DROP PROCEDURE {t}_p"),
    ] {
        c.query_drop(q).await.unwrap();
    }
}

async fn mysql_rows(c: &mut mysql_async::Conn, t: &str) -> i64 {
    c.query_first(format!("SELECT COUNT(*) FROM {t}"))
        .await
        .unwrap()
        .unwrap()
}

/// What the server itself refuses, with no firewall in between, on a fresh
/// connection and after each way a connection is made ready for reuse.
#[tokio::test]
async fn mysql_server_refuses_writes_alone() {
    let Some(s) = mysql_server() else { return };
    let mut admin = mysql_direct(&s).await;
    mysql_setup(&mut admin, "mw_ro_alone").await;
    let mut opts = s.opts.clone();
    let db = opts.database.take().unwrap();
    let pool = mw_net::mysql_pool::build_pool(opts, 1);
    let mut c = pool.checkout(None).await.unwrap();
    for step in ["fresh", "reset", "change user"] {
        match step {
            "reset" => pool.manager().reset_for_reuse(&mut c).await.unwrap(),
            "change user" => {
                c.start_on(&db).await.unwrap();
                pool.manager().start_on_default(&mut c).await.unwrap();
            }
            _ => {}
        }
        for q in [
            format!("DELETE FROM {db}.mw_ro_alone"),
            format!("INSERT INTO {db}.mw_ro_alone VALUES (1)"),
            format!("CREATE TABLE {db}.mw_ro_new (x int)"),
            format!("DROP TABLE {db}.mw_ro_alone"),
            format!("CALL {db}.mw_ro_alone_p()"),
            format!("SELECT {db}.mw_ro_alone_f()"),
        ] {
            match c.query_drop(&q).await {
                Err(mysql_async::Error::Server(e)) if e.code == 1792 => {}
                other => panic!("{step}: {q}: {other:?}"),
            }
        }
    }
    assert_eq!(mysql_rows(&mut admin, "mw_ro_alone").await, 0);
    mysql_teardown(&mut admin, "mw_ro_alone").await;
}

#[tokio::test]
async fn mysql_policy_changes_reach_the_server_and_open_sessions() {
    mysql_flip("mw_ro_flip", false).await;
}

#[tokio::test]
async fn mysql_policy_changes_reach_the_server_through_a_bastion() {
    mysql_flip("mw_ro_flip_b", true).await;
}

async fn mysql_flip(t: &'static str, bastion: bool) {
    let Some(s) = mysql_server() else { return };
    let mut admin = mysql_direct(&s).await;
    mysql_setup(&mut admin, t).await;
    let p = Proxy::start_behind(&s, 5, bastion).await;
    let call = format!("SELECT {t}_f()");

    // Twice: the second session reuses the first one's connection.
    let mut ids: Vec<Option<u32>> = Vec::new();
    for _ in 0..2 {
        let mut c = p.mysql().await;
        assert!(c.query_drop(&call).await.is_err());
        ids.push(c.query_first("SELECT CONNECTION_ID()").await.unwrap());
        c.disconnect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(ids[0], ids[1], "not reused");
    assert_eq!(mysql_rows(&mut admin, t).await, 0);

    p.set_policy(PolicyTarget::ReadWrite).await;
    let mut writer = p.mysql().await;
    writer.query_drop(&call).await.unwrap();
    assert_eq!(mysql_rows(&mut admin, t).await, 1);

    // Open transaction, a running statement, and one waiting for a lock.
    writer.query_drop("BEGIN").await.unwrap();
    writer
        .query_drop(format!("UPDATE {t} SET x = 2"))
        .await
        .unwrap();
    p.rotate(&s).await;
    let mut blocked = p.mysql().await;
    let blocked =
        tokio::spawn(async move { blocked.query_drop(format!("UPDATE {t} SET x = 3")).await });
    let mut sleeper = p.mysql().await;
    let sleeper = tokio::spawn(async move {
        sleeper
            .query_drop(format!("INSERT INTO {t} SELECT SLEEP(30)"))
            .await
    });
    // Cancelled, MySQL's SLEEP returns a row like any other.
    let mut reader = p.mysql().await;
    let reader = tokio::spawn(async move { reader.query_drop("SELECT SLEEP(30)").await });
    let mut idle = p.mysql().await;
    idle.ping().await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;

    let started = Instant::now();
    p.set_policy(PolicyTarget::ReadOnly).await;
    assert!(
        started.elapsed() < NOT_WAITED_FOR,
        "{:?}",
        started.elapsed()
    );
    assert!(blocked.await.unwrap().is_err());
    assert!(sleeper.await.unwrap().is_err());
    let cut = reader
        .await
        .unwrap()
        .expect_err("a cut SELECT looked whole");
    assert!(cut.to_string().contains("policy"), "{cut}");
    assert!(writer.query_drop("COMMIT").await.is_err());
    assert!(idle.ping().await.is_err());

    // Their transactions are gone on the server, not only their sessions.
    tokio::time::timeout(Duration::from_secs(5), async {
        while admin
            .query_drop(format!("SELECT * FROM {t} FOR UPDATE NOWAIT"))
            .await
            .is_err()
        {
            // MySQL 5.7 has no NOWAIT.
            if admin
                .query_drop("SET innodb_lock_wait_timeout = 1")
                .await
                .is_ok()
                && admin
                    .query_drop(format!("SELECT * FROM {t} FOR UPDATE"))
                    .await
                    .is_ok()
            {
                break;
            }
        }
    })
    .await
    .expect("locks still held");
    let x: Vec<i32> = admin.query(format!("SELECT x FROM {t}")).await.unwrap();
    assert_eq!(x, [1]);

    let mut c = p.mysql().await;
    assert!(c.query_drop(&call).await.is_err());
    assert_eq!(mysql_rows(&mut admin, t).await, 1);
    mysql_teardown(&mut admin, t).await;
}

/// A session waiting for a connection when the policy is tightened gets one
/// once the others end, and must not send its statement on it.
#[tokio::test]
async fn mysql_tightening_stops_a_session_waiting_for_a_connection() {
    let Some(s) = mysql_server() else { return };
    const T: &str = "mw_ro_wait";
    let mut admin = mysql_direct(&s).await;
    mysql_setup(&mut admin, T).await;
    let p = Proxy::start(&s, 1).await;
    p.set_policy(PolicyTarget::ReadWrite).await;
    let mut holder = p.mysql().await;
    holder.query_drop("BEGIN").await.unwrap();
    holder
        .query_drop(format!("INSERT INTO {T} VALUES (7)"))
        .await
        .unwrap();
    let mut waiter = p.mysql().await;
    let waiter = tokio::spawn(async move {
        waiter
            .query_drop(format!("INSERT INTO {T} VALUES (8)"))
            .await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    p.set_policy(PolicyTarget::ReadOnly).await;
    assert!(waiter.await.unwrap().is_err());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(mysql_rows(&mut admin, T).await, 0);
    mysql_teardown(&mut admin, T).await;
}

async fn pg_direct(s: &Server) -> tokio_postgres::Client {
    let o = &s.opts;
    pg_connect(
        &o.host,
        o.port,
        &o.user,
        o.password.expose(),
        o.database.as_deref(),
    )
    .await
}

async fn pg_setup(c: &tokio_postgres::Client, t: &str) {
    c.batch_execute(&format!(
        "DROP TABLE IF EXISTS {t}; CREATE TABLE {t} (x int);
         CREATE OR REPLACE FUNCTION {t}_f() RETURNS int LANGUAGE sql VOLATILE
           AS 'INSERT INTO {t} VALUES (1) RETURNING x';
         CREATE OR REPLACE PROCEDURE {t}_p() LANGUAGE sql AS 'INSERT INTO {t} VALUES (1)'"
    ))
    .await
    .unwrap();
}

async fn pg_teardown(c: &tokio_postgres::Client, t: &str) {
    c.batch_execute(&format!(
        "DROP FUNCTION {t}_f(); DROP PROCEDURE {t}_p(); DROP TABLE {t}"
    ))
    .await
    .unwrap();
}

async fn pg_values(c: &tokio_postgres::Client, t: &str) -> Vec<i32> {
    let rows = c.query(&format!("SELECT x FROM {t}"), &[]).await.unwrap();
    rows.iter().map(|r| r.get(0)).collect()
}

#[tokio::test]
async fn pg_server_refuses_writes_alone() {
    let Some(s) = pg_server() else { return };
    let admin = pg_direct(&s).await;
    pg_setup(&admin, "mw_ro_alone").await;
    let backend = engine_for(s.engine)
        .build_backend(s.opts.clone(), 1)
        .await
        .unwrap();
    let pool = &backend.as_any().downcast_ref::<PgBackend>().unwrap().0;
    let c = pool.get().await.unwrap();
    for step in ["fresh", "reset"] {
        if step == "reset" {
            pool.manager().reset_for_reuse(&c).await.unwrap();
        }
        for q in [
            "DELETE FROM mw_ro_alone",
            "INSERT INTO mw_ro_alone VALUES (1)",
            "CREATE TABLE mw_ro_new (x int)",
            "DROP TABLE mw_ro_alone",
            "CALL mw_ro_alone_p()",
            "SELECT mw_ro_alone_f()",
        ] {
            let e = c.batch_execute(q).await.expect_err(q);
            assert_eq!(
                e.code().map(|c| c.code()),
                Some("25006"),
                "{step}: {q}: {e}"
            );
        }
    }
    assert!(pg_values(&admin, "mw_ro_alone").await.is_empty());
    pg_teardown(&admin, "mw_ro_alone").await;
}

#[tokio::test]
async fn pg_policy_changes_reach_the_server_and_open_sessions() {
    pg_flip("mw_ro_flip", false).await;
}

#[tokio::test]
async fn pg_policy_changes_reach_the_server_through_a_bastion() {
    pg_flip("mw_ro_flip_b", true).await;
}

async fn pg_flip(t: &'static str, bastion: bool) {
    let Some(s) = pg_server() else { return };
    let admin = pg_direct(&s).await;
    pg_setup(&admin, t).await;
    let p = Proxy::start_behind(&s, 5, bastion).await;
    let call = format!("SELECT {t}_f()");
    let mut pids: Vec<Option<String>> = Vec::new();
    for _ in 0..2 {
        let c = p.pg().await;
        assert!(c.simple_query(&call).await.is_err());
        let rows = c.simple_query("SELECT pg_backend_pid()").await.unwrap();
        pids.push(rows.iter().find_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => r.get(0).map(str::to_string),
            _ => None,
        }));
        drop(c);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(pids[0].is_some());
    assert_eq!(pids[0], pids[1], "not reused");
    assert!(pg_values(&admin, t).await.is_empty());

    // Both, or a batch is refused.
    p.set_policy(PolicyTarget::Custom {
        allow_dml: true,
        allow_ddl: true,
        allow_admin: false,
    })
    .await;
    let writer = p.pg().await;
    writer.simple_query(&call).await.unwrap();
    assert_eq!(pg_values(&admin, t).await, [1]);

    writer.simple_query("BEGIN").await.unwrap();
    writer
        .simple_query(&format!("UPDATE {t} SET x = 2"))
        .await
        .unwrap();
    p.rotate(&s).await;
    let blocked = p.pg().await;
    let blocked =
        tokio::spawn(async move { blocked.simple_query(&format!("UPDATE {t} SET x = 3")).await });
    let sleeper = p.pg().await;
    let sleeper = tokio::spawn(async move {
        sleeper
            .simple_query(&format!("INSERT INTO {t} SELECT 4 FROM pg_sleep(30)"))
            .await
    });
    // One transaction, as it cannot contain a COMMIT: nothing of it stays.
    let batch = p.pg().await;
    let batch = tokio::spawn(async move {
        batch
            .simple_query(&format!(
                "INSERT INTO {t} VALUES (5); \
                 INSERT INTO {t} SELECT 6 FROM pg_sleep(30)"
            ))
            .await
    });
    let idle = p.pg().await;
    idle.simple_query("SELECT 1").await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;

    let started = Instant::now();
    p.set_policy(PolicyTarget::ReadOnly).await;
    assert!(
        started.elapsed() < NOT_WAITED_FOR,
        "{:?}",
        started.elapsed()
    );
    assert!(blocked.await.unwrap().is_err());
    assert!(sleeper.await.unwrap().is_err());
    let cut = batch.await.unwrap().expect_err("the batch finished");
    assert_eq!(cut.code().map(|c| c.code()), Some("57014"), "{cut:?}");
    assert!(writer.simple_query("COMMIT").await.is_err());
    assert!(idle.simple_query("SELECT 1").await.is_err());

    admin
        .batch_execute("SET lock_timeout = '5s'")
        .await
        .unwrap();
    admin
        .batch_execute(&format!(
            "BEGIN; LOCK TABLE {t} IN ACCESS EXCLUSIVE MODE; COMMIT"
        ))
        .await
        .expect("locks still held");
    assert_eq!(pg_values(&admin, t).await, [1]);
    assert!(p.pg().await.simple_query(&call).await.is_err());
    assert_eq!(pg_values(&admin, t).await, [1]);
    pg_teardown(&admin, t).await;
}

/// A client that stops reading holds up nothing else on its bastion: the
/// change cancels the writer behind the same bastion at once, and no write is
/// left running. In 0.6.5 the cancel waited behind the stalled client. The
/// stalled client's own query may still count as not ended cleanly: MySQL
/// does not stop a statement blocked in a send at once.
#[tokio::test]
async fn mysql_tightening_with_a_stalled_client_on_the_bastion() {
    let Some(s) = mysql_server() else { return };
    const T: &str = "mw_ro_stall";
    let mut admin = mysql_direct(&s).await;
    mysql_setup(&mut admin, T).await;
    let p = Proxy::start_behind(&s, 4, true).await;
    p.set_policy(PolicyTarget::ReadWrite).await;
    let mut writer = p.mysql().await;
    let writer = tokio::spawn(async move {
        writer
            .query_drop(format!("INSERT INTO {T} SELECT SLEEP(40)"))
            .await
    });
    tokio::time::sleep(Duration::from_millis(700)).await;
    let mut stalled = p.mysql().await;
    let unread = stalled
        .query_iter(
            "SELECT REPEAT('x', 100000) FROM information_schema.COLUMNS a, \
             information_schema.COLUMNS b LIMIT 3000",
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let started = Instant::now();
    let r = p.try_policy(PolicyTarget::ReadOnly).await;
    assert!(
        started.elapsed() < NOT_WAITED_FOR,
        "{:?}",
        started.elapsed()
    );
    assert!(
        matches!(&r, Response::Ok)
            || matches!(&r, Response::Error(m) if m.contains("1 session(s) did not end cleanly")),
        "{r:?}"
    );
    // Cancelled, MySQL ends SLEEP and still inserts; MariaDB fails it.
    let _ = writer.await.unwrap();
    let running: Vec<u64> = admin
        .query(format!(
            "SELECT ID FROM information_schema.PROCESSLIST WHERE INFO LIKE 'INSERT INTO {T}%'"
        ))
        .await
        .unwrap();
    assert!(running.is_empty(), "write left running: {running:?}");
    drop(unread);
    let mut c = p.mysql().await;
    assert!(c
        .query_drop(format!("INSERT INTO {T} VALUES (1)"))
        .await
        .is_err());
    mysql_teardown(&mut admin, T).await;
}

/// No server needed: sessions waiting for a database that does not answer have
/// nothing running, so they neither hold up a change nor count as left.
#[tokio::test]
async fn sessions_waiting_for_a_dead_database_end_at_once() {
    for engine in [EngineKind::MySql, EngineKind::Postgres] {
        // Connects, but never says anything.
        let mute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = Server {
            engine,
            opts: BackendOpts {
                host: "127.0.0.1".into(),
                port: mute.local_addr().unwrap().port(),
                user: "u".into(),
                password: SecretStr::new("p"),
                database: Some("d".into()),
                reset_on_release: false,
                read_only: false,
            },
        };
        let p = Proxy::start(&s, 2).await;
        let cfg = mw_core::state::load_config(&p.daemon.state_dir, &p.daemon.ks).unwrap();
        let mut env = cfg.envs["e"].clone();
        env.policy = Policy::ReadWrite;
        p.daemon.apply_policy(&cfg, &env, "e").await.unwrap();
        let (port, token) = (p.port, p.token.clone());
        let client = if engine == EngineKind::MySql {
            let mut c = p.mysql().await;
            tokio::spawn(async move { c.query_drop("SELECT 1").await.is_err() })
        } else {
            tokio::spawn(async move {
                let mut c = tokio_postgres::Config::new();
                c.host("127.0.0.1").port(port).user("e").password(token);
                match c.connect(tokio_postgres::NoTls).await {
                    Ok((client, conn)) => {
                        tokio::spawn(conn);
                        client.simple_query("SELECT 1").await.is_err()
                    }
                    Err(_) => true,
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!client.is_finished(), "{engine:?}: not waiting");

        // Meanwhile nobody else can take the port.
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let taker = std::thread::spawn({
            let done = done.clone();
            move || {
                let mut tries = 0;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_err());
                    tries += 1;
                }
                tries
            }
        });
        env.policy = Policy::ReadOnly;
        let started = Instant::now();
        let left = p.daemon.apply_policy(&cfg, &env, "e").await.unwrap();
        assert_eq!(left, 0, "{engine:?}");
        assert!(started.elapsed() < Duration::from_secs(3), "{engine:?}");
        assert!(client.await.unwrap());
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(taker.join().unwrap() > 0);
    }
}

/// No server needed: a new policy that cannot be brought up takes the env
/// offline if it is stricter, and changes nothing if it is not.
#[tokio::test]
async fn a_failed_tightening_takes_the_env_offline() {
    let s = Server {
        engine: EngineKind::MySql,
        opts: BackendOpts {
            host: "127.0.0.1".into(),
            port: 1,
            user: "u".into(),
            password: SecretStr::new("p"),
            database: None,
            reset_on_release: false,
            read_only: false,
        },
    };
    let p = Proxy::start(&s, 1).await;
    let mut cfg = mw_core::state::load_config(&p.daemon.state_dir, &p.daemon.ks).unwrap();
    let mut env = cfg.envs["e"].clone();
    let creds = std::mem::take(&mut cfg.credentials);

    env.policy = Policy::ReadWrite;
    assert!(p.daemon.apply_policy(&cfg, &env, "e").await.is_err());
    assert!(p.daemon.has_env("e").await, "still read-only");

    cfg.credentials = creds;
    assert_eq!(p.daemon.apply_policy(&cfg, &env, "e").await.unwrap(), 0);
    // A client that never finishes its handshake does not hold it up.
    let _silent = tokio::net::TcpStream::connect(("127.0.0.1", p.port))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    env.policy = Policy::ReadOnly;
    let started = Instant::now();
    assert_eq!(p.daemon.apply_policy(&cfg, &env, "e").await.unwrap(), 0);
    assert!(started.elapsed() < Duration::from_secs(2));

    env.policy = Policy::ReadWrite;
    p.daemon.apply_policy(&cfg, &env, "e").await.unwrap();
    cfg.credentials.clear();
    env.policy = Policy::ReadOnly;
    assert!(p.daemon.apply_policy(&cfg, &env, "e").await.is_err());
    assert!(!p.daemon.has_env("e").await);
    // Windows takes 2s to refuse a connection.
    tokio::time::timeout(Duration::from_secs(10), async {
        while tokio::net::TcpStream::connect(("127.0.0.1", p.port))
            .await
            .is_ok()
        {}
    })
    .await
    .expect("still listening");
}

/// Revoking a client ends its sessions, also one opened before a backend
/// rebuild and one running a statement, and no other client's.
#[tokio::test(flavor = "multi_thread")]
async fn mysql_revoke_ends_only_that_clients_sessions() {
    let Some(s) = mysql_server() else { return };
    let p = Proxy::start(&s, 5).await;
    let (ci, dev) = (p.grant("ci").await, p.grant("dev").await);
    let mut before_rebuild = p.mysql_as(&ci, p.port).await.unwrap();
    before_rebuild.ping().await.unwrap();
    p.rotate(&s).await;
    let mut sleeper = p.mysql_as(&ci, p.port).await.unwrap();
    let sleeper = tokio::spawn(async move {
        let started = Instant::now();
        let _ = sleeper.query_drop("SELECT SLEEP(30)").await;
        // Cancelled, SLEEP returns early; the session is then closed.
        (started.elapsed(), sleeper.ping().await.is_err())
    });
    let mut other = p.mysql_as(&dev, p.port).await.unwrap();
    let mut unnamed = p.mysql().await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    let started = Instant::now();
    p.revoke("ci").await;
    assert!(
        started.elapsed() < NOT_WAITED_FOR,
        "{:?}",
        started.elapsed()
    );
    let (took, closed) = sleeper.await.unwrap();
    assert!(took < NOT_WAITED_FOR && closed, "{took:?} {closed}");
    assert!(before_rebuild.ping().await.is_err());
    other.ping().await.unwrap();
    unnamed.ping().await.unwrap();
    assert!(p.mysql_as(&ci, p.port).await.is_err());
    p.mysql_as(&dev, p.port).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_revoke_cancels_that_clients_statement() {
    let Some(s) = pg_server() else { return };
    let p = Proxy::start(&s, 5).await;
    let (ci, dev) = (p.grant("ci").await, p.grant("dev").await);
    let sleeper = pg_connect("127.0.0.1", p.port, "e", &ci, None).await;
    let sleeper = tokio::spawn(async move {
        let started = Instant::now();
        let r = sleeper.simple_query("SELECT pg_sleep(30)").await;
        (started.elapsed(), r.is_err())
    });
    let other = pg_connect("127.0.0.1", p.port, "e", &dev, None).await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    p.revoke("ci").await;
    let (took, failed) = sleeper.await.unwrap();
    assert!(took < NOT_WAITED_FOR && failed, "{took:?} {failed}");
    other.simple_query("SELECT 1").await.unwrap();
    let mut c = tokio_postgres::Config::new();
    c.host("127.0.0.1")
        .port(p.port)
        .user("e")
        .password(ci.as_str());
    assert!(c.connect(tokio_postgres::NoTls).await.is_err());
}

/// A handshake that began before a revoke and re-grant of its client, with the
/// old token, is refused: it was accepted against the snapshot taken at
/// connect, so the session checks the token is still current.
#[tokio::test(flavor = "multi_thread")]
async fn mysql_delayed_handshake_across_revoke_and_regrant() {
    let Some(s) = mysql_server() else { return };
    let p = Proxy::start(&s, 5).await;
    let old = p.grant("ci").await;
    // Connects to the proxy at once, then holds the bytes back.
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay.local_addr().unwrap().port();
    let (go, gate) = tokio::sync::oneshot::channel::<()>();
    let proxy_port = p.port;
    tokio::spawn(async move {
        let (mut client, _) = relay.accept().await.unwrap();
        let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        let _ = gate.await;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });
    let late = {
        let p_token = old.clone();
        let o = mysql_async::OptsBuilder::default()
            .ip_or_hostname("127.0.0.1")
            .tcp_port(relay_port)
            .user(Some("e"))
            .pass(Some(p_token))
            .prefer_socket(false)
            .max_allowed_packet(Some(1 << 24))
            .wait_timeout(Some(600))
            .stmt_cache_size(0);
        tokio::spawn(async move {
            let mut c = mysql_async::Conn::new(o).await?;
            c.query_drop("SELECT 1").await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    p.revoke("ci").await;
    let new = p.grant("ci").await;
    go.send(()).unwrap();
    assert!(late.await.unwrap().is_err(), "old token served");
    p.mysql_as(&new, p.port)
        .await
        .unwrap()
        .ping()
        .await
        .unwrap();
}

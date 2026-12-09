//! Backend MySQL client: how an env's connections are opened, pinned and
//! moved. [`crate::mysql_pool`] keeps them.

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

use mysql_async::{prelude::Queryable, Column, Conn, OptsBuilder, Row};

use mw_core::config::{Credential, Env};
use mw_core::secret::SecretStr;

#[derive(Clone, Debug)]
pub struct BackendOpts {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: SecretStr,
    pub database: Option<String>,
    /// MySQL: reset every session's connection, not only one that may have
    /// left state behind.
    pub reset_on_release: bool,
    /// The env's policy allows no write: its sessions are read-only on the
    /// server too, should something pass the firewall.
    pub read_only: bool,
}

impl BackendOpts {
    pub fn from_env_credential(env: &Env, cred: &Credential) -> Self {
        Self {
            host: env.backend_host.clone(),
            port: env.backend_port,
            user: cred.backend_user.clone(),
            password: cred.backend_password.clone(),
            database: env.default_database.clone(),
            reset_on_release: env.pool.reset_on_release,
            read_only: env.policy.is_read_only(),
        }
    }

    /// See [`pin_session`].
    fn tail(&self) -> &'static [&'static str] {
        // In this order, as two statements: MariaDB drops the history only at
        // the end of a statement that profiling still records.
        const TAIL: &[&str] = &["SET profiling_history_size = 0", "SET profiling = 0"];
        if self.reset_on_release {
            &[]
        } else {
            TAIL
        }
    }

    fn to_opts(&self) -> mysql_async::Opts {
        let mut b = OptsBuilder::default()
            .ip_or_hostname(self.host.clone())
            .tcp_port(self.port)
            .user(Some(self.user.clone()))
            .pass(Some(self.password.expose().to_string()))
            // The default logs in again at the path the server reports as its
            // socket, on this host: whoever listens there gets the password.
            .prefer_socket(false)
            // Without these two the driver asks the server for them, a round
            // trip. The first also limits what we receive: the protocol's
            // maximum, so that only the server's own limit counts. The second
            // is for the driver's pool, which we do not use.
            .max_allowed_packet(Some(1 << 30))
            .wait_timeout(Some(0))
            .stmt_cache_size(0);
        if let Some(db) = &self.database {
            b = b.db_name(Some(db.clone()));
        }
        b.into()
    }
}

/// A pooled connection and the database it is on, which a session may leave
/// changed: the next one moves it only if it wants another, or if its
/// privileges there may be out of date.
pub struct BackendConn {
    conn: Conn,
    db: Option<String>,
    /// When the server last checked `db`: at a login or a `USE` that worked.
    pub db_checked: Instant,
    /// Where the last login left it: normally none, or what `init_connect`
    /// picked.
    login_db: Option<String>,
    /// The `USE` sent while connecting left warnings, which
    /// [`Self::start_on`] has not reported yet.
    use_warned: bool,
}

/// The server checks the database and the login's privileges on it at `USE`
/// only. A session starting on one checked longer ago sends it again.
const DB_FRESH: Duration = Duration::from_secs(60);

impl BackendConn {
    /// On `want`; or, for a session that wants none, where a login lands.
    pub fn is_on(&self, want: Option<&str>) -> bool {
        match want {
            Some(db) => self.db.as_deref() == Some(db),
            None => self.db == self.login_db,
        }
    }

    /// A `USE db` just worked.
    pub fn picked(&mut self, db: String) {
        self.db = Some(db);
        self.db_checked = Instant::now();
    }

    async fn use_db(&mut self, db: &str) -> Result<(), BackendError> {
        let sql = crate::router::use_statement(db)
            .ok_or_else(|| BackendError::Setup(format!("bad database {db:?}")))?;
        self.query_drop(sql).await?;
        self.picked(db.to_string());
        Ok(())
    }

    /// Start a session on `db`. No traffic if the connection is on it and
    /// [`DB_FRESH`]. Returns whether the `USE` left warnings.
    pub async fn start_on(&mut self, db: &str) -> Result<bool, BackendError> {
        if self.db.as_deref() == Some(db) && self.db_checked.elapsed() < DB_FRESH {
            return Ok(std::mem::take(&mut self.use_warned));
        }
        self.use_db(db).await?;
        Ok(self.get_warnings() > 0)
    }
}

impl std::ops::Deref for BackendConn {
    type Target = Conn;
    fn deref(&self) -> &Conn {
        &self.conn
    }
}

impl std::ops::DerefMut for BackendConn {
    fn deref_mut(&mut self) -> &mut Conn {
        &mut self.conn
    }
}

pub struct BackendManager {
    opts: BackendOpts,
    /// The server's `innodb_rollback_on_timeout` (global, read-only), seen at
    /// connect. When on, a lock wait timeout rolls back the whole transaction.
    pub rollback_on_timeout: AtomicBool,
    /// How the server describes `DATABASE()`, if the last new connection landed
    /// on none, `init_connect` included.
    login_on_none: std::sync::Mutex<Option<Column>>,
    pub last_error: crate::engine::LastError,
    /// Set when the env's pool is replaced; see [`crate::engine::Backend::retire`].
    pub retired: AtomicBool,
}

impl BackendManager {
    pub fn new(mut opts: BackendOpts) -> Self {
        // Envs added before 0.5.0 may store "" for none.
        opts.database = opts.database.filter(|d| !d.is_empty());
        Self {
            opts,
            rollback_on_timeout: Default::default(),
            login_on_none: Default::default(),
            last_error: Default::default(),
            retired: Default::default(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("mysql backend: {0}")]
    Mysql(#[from] mysql_async::Error),
    #[error("mysql backend session setup: {0}")]
    Setup(String),
    /// A batch with more than the pins, refused at its first statement.
    #[error("mysql backend: {0}")]
    BatchRefused(mysql_async::Error),
}

/// sql_mode flags that change how MySQL lexes SQL away from what the firewall
/// (sqlparser's MySQL dialect) parses: backslash escapes in strings, and
/// double quotes as identifiers. `ANSI` is the combination mode that implies
/// `ANSI_QUOTES`.
const LEXER_MODES: &[&str] = &["NO_BACKSLASH_ESCAPES", "ANSI_QUOTES", "ANSI"];

/// The server's `innodb_rollback_on_timeout`.
const PROBE: &str = "SELECT @@GLOBAL.innodb_rollback_on_timeout";

/// The selected database, and the column the server described it with.
type Selected = (Option<String>, Option<Column>);

/// What a statement of a batch did: its rows and warning count, or the
/// server's refusal, after which the connection is still good.
type Ran = Result<(Vec<Row>, u16), mysql_async::Error>;

/// Make the backend lex like the firewall: utf8mb4 client charset, and none of
/// [`LEXER_MODES`], whatever the server or `init_connect` configured. One
/// round trip: the server drops the modes itself, and the same batch reads
/// the result back. Refuses the connection if it didn't take. Clients can't
/// change these back: `sql_mode` and the charset variables are off the SET
/// allowlist. Returns the selected database.
///
/// Without `reset_on_release`, profiling is turned off and its history
/// dropped too: a connection returned unreset would otherwise show its
/// `SHOW PROFILES` to the next session. `profiling = 0` alone keeps the
/// history. That runs last, in the same round trip, so a server without
/// profiling (unknown variable) still gets the pins above.
///
/// [`BackendOpts::read_only`] makes the session's transactions read-only, on
/// every pin: a reset undoes it. A server that refuses fails the pin.
async fn pin_session(conn: &mut Conn, opts: &BackendOpts) -> Result<Selected, BackendError> {
    Ok(pin_session_then(conn, opts.read_only, opts.tail(), &[])
        .await?
        .0)
}

/// [`pin_session`], with `tail` and then `after` run last in the same batch. A
/// `tail` statement naming a variable the server lacks (1193) ends the batch,
/// which is no error; any other error fails, as does a `tail` statement that
/// did not run otherwise. Returns what each of `after` did, up to the first
/// refusal: after a skipped `tail` there may be fewer, or none.
///
/// The whole batch is sent before the pins are read back, so `after` must not
/// depend on them.
async fn pin_session_then(
    conn: &mut Conn,
    read_only: bool,
    tail: &[&str],
    after: &[&str],
) -> Result<(Selected, Vec<Ran>), BackendError> {
    // autocommit too: the proxy reports the session's transaction state from
    // a known start, whatever init_connect or the server default says.
    const PIN: &str = "SET NAMES utf8mb4, autocommit = 1, \
        sql_mode = TRIM(BOTH ',' FROM \
        REPLACE(REPLACE(REPLACE(CONCAT(',', UPPER(@@SESSION.sql_mode), ','), \
        ',NO_BACKSLASH_ESCAPES,', ','), ',ANSI_QUOTES,', ','), ',ANSI,', ','))";
    const READ_ONLY: &str = "SET SESSION TRANSACTION READ ONLY";
    const READ_BACK: &str = "SELECT @@SESSION.sql_mode, @@SESSION.character_set_client, DATABASE()";
    let sql = [Some(PIN), read_only.then_some(READ_ONLY), Some(READ_BACK)]
        .into_iter()
        .flatten()
        .chain(tail.iter().copied())
        .chain(after.iter().copied())
        .collect::<Vec<_>>()
        .join("; ");
    let mut batch = conn.query_iter(sql).await.map_err(|e| {
        if refused(&e) && !after.is_empty() {
            BackendError::BatchRefused(e)
        } else {
            e.into()
        }
    })?;
    // An error is queued when the result before it ends, and returned by the
    // next collect: READ_ONLY's by its own.
    batch.collect::<mysql_async::Row>().await?;
    if read_only {
        batch.collect::<mysql_async::Row>().await.map_err(|e| {
            BackendError::Setup(format!(
                "the server refuses a read-only session, which this env's policy needs: {e}"
            ))
        })?;
    }
    let column = batch.columns().and_then(|c| c.last().cloned());
    let read: Vec<(Option<String>, Option<String>, Option<String>)> = batch.collect().await?;
    // The tail's error is queued when the SELECT ends and returned here; the
    // server sends nothing after it, so the connection is in sync either way.
    // `columns` tells a statement that ran from one that is not there because
    // the batch ended early. `collect` returns no rows for both.
    let mut skipped = false;
    for _ in tail {
        let there = batch.columns().is_some();
        match batch.collect::<Row>().await {
            Ok(_) if there => {}
            Ok(_) => return Err(BackendError::Setup("the batch ended early".into())),
            Err(e) if unknown_variable(&e) => {
                skipped = true;
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let mut ran = Vec::new();
    for _ in after.iter().filter(|_| !skipped) {
        let there = batch.columns().is_some();
        let warnings = batch.warnings();
        match batch.collect::<Row>().await {
            Ok(rows) if there => ran.push(Ok((rows, warnings))),
            Ok(_) => break,
            Err(e) if refused(&e) => {
                ran.push(Err(e));
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }
    batch.drop_result().await?;
    let Some((mode, charset, db)) = read.into_iter().next() else {
        return Err(BackendError::Setup("session settings not read back".into()));
    };
    let (mode, charset) = (mode.unwrap_or_default(), charset.unwrap_or_default());
    let upper = mode.to_ascii_uppercase();
    if upper.split(',').any(|m| LEXER_MODES.contains(&m)) || charset != "utf8mb4" {
        return Err(BackendError::Setup(format!(
            "backend kept sql_mode {mode:?} / charset {charset:?}"
        )));
    }
    Ok(((db, column), ran))
}

/// Server errors sent right before the server closes the connection:
/// shutdown, statement over its `max_allowed_packet`, killed connection
/// (MariaDB) or session, offline mode, idle timeout.
pub fn hangs_up(e: &mysql_async::Error) -> bool {
    matches!(e, mysql_async::Error::Server(se) if matches!(se.code, 1053 | 1153 | 1927 | 3032 | 3169 | 4031))
}

/// The server said no and the connection is still good.
pub fn refused(e: &mysql_async::Error) -> bool {
    matches!(e, mysql_async::Error::Server(_)) && !hangs_up(e)
}

/// ER_UNKNOWN_SYSTEM_VARIABLE: the server has no such variable to pin.
fn unknown_variable(e: &mysql_async::Error) -> bool {
    matches!(e, mysql_async::Error::Server(se) if se.code == 1193)
}

impl BackendManager {
    /// A new connection, if possible on `start`: see [`Self::connect`].
    pub(crate) async fn create(&self, start: Option<&str>) -> Result<BackendConn, BackendError> {
        let conn = self.connect(start).await;
        if let Err(e) = &conn {
            self.last_error.record(e);
        }
        conn
    }

    pub(crate) fn default_database(&self) -> Option<&str> {
        self.opts.database.as_deref()
    }

    /// If a session that names no database is known to start on none: the
    /// column the server would send for `DATABASE()`.
    pub(crate) fn starts_on_none(&self) -> Option<Column> {
        if self.opts.database.is_some() {
            return None;
        }
        self.login_on_none
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Make a session's connection fit for the next session: reset it, pin
    /// the lexer settings again (the reset restores the server's), and select
    /// the env's database (the reset keeps the session's). Two round trips.
    /// With no default database, a session that picked one costs a third:
    /// only COM_CHANGE_USER clears it.
    pub async fn reset_for_reuse(&self, conn: &mut BackendConn) -> Result<(), BackendError> {
        if !conn.reset().await? {
            return Err(BackendError::Setup(
                "server has no COM_RESET_CONNECTION".into(),
            ));
        }
        (conn.db, _) = pin_session(conn, &self.opts).await?;
        if let Some(want) = &self.opts.database {
            if conn.db.as_ref() != Some(want) {
                conn.use_db(want).await?;
            }
        } else if conn.db.is_some() {
            self.change_user(conn).await?;
            if conn.db.is_some() {
                return Err(BackendError::Setup("session kept a database".into()));
            }
        }
        Ok(())
    }

    /// [`BackendConn::start_on`] for a session that names no database: the
    /// env's, else the one a login lands on, if any. After an error the
    /// connection must be closed.
    pub async fn start_on_default(&self, conn: &mut BackendConn) -> Result<bool, BackendError> {
        if let Some(want) = &self.opts.database {
            return conn.start_on(want).await;
        }
        if conn.db != conn.login_db {
            let left = conn.db.clone();
            self.change_user(conn).await?;
            if conn.db.is_some() && conn.db == left {
                return Err(BackendError::Setup("session kept a database".into()));
            }
            return Ok(false);
        }
        match conn.login_db.clone() {
            Some(db) => conn.start_on(&db).await,
            None => Ok(false),
        }
    }

    /// Log in again on the same connection: the only way to leave a database
    /// for none. MySQL does not run `init_connect` again here, so `login_db`
    /// is read back too.
    async fn change_user(&self, conn: &mut BackendConn) -> Result<(), BackendError> {
        conn.conn.change_user(Default::default()).await?;
        (conn.db, _) = pin_session(conn, &self.opts).await?;
        conn.login_db = conn.db.clone();
        conn.db_checked = Instant::now();
        Ok(())
    }

    /// Whether every session runs [`Self::reset_for_reuse`], not only one
    /// that may have left state behind.
    pub fn reset_on_release(&self) -> bool {
        self.opts.reset_on_release
    }

    /// Stop the statement running on backend connection `id`, from a second
    /// login: MySQL has no out-of-band cancel.
    pub async fn kill_query(&self, id: u32) -> Result<(), BackendError> {
        let mut side = Conn::new(self.opts.to_opts()).await?;
        let killed = side.query_drop(format!("KILL QUERY {id}")).await;
        let _ = side.disconnect().await;
        Ok(killed?)
    }

    /// Log in, then pin, probe and select `start` in one round trip. If the
    /// `USE` is refused or did not run, the connection is where the login
    /// left it, and the caller's [`BackendConn::start_on`] sends it again.
    ///
    /// `USE` is last: the client chooses the name, and a refusal ends the
    /// batch, which must not skip the profiling pin. It is also sent before
    /// the charset is read back, so only an ASCII name goes along: in gbk and
    /// the like, a multi-byte character can swallow one of two backticks, and
    /// the rest of the name would run as SQL.
    async fn connect(&self, start: Option<&str>) -> Result<BackendConn, BackendError> {
        let mut conn = Conn::new(self.opts.to_opts()).await?;
        let start = start.filter(|db| db.is_ascii() && Some(*db) != self.default_database());
        let use_start = start.and_then(crate::router::use_statement);
        let after: Vec<&str> = [Some(PROBE), use_start.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        let pinned = pin_session_then(&mut conn, self.opts.read_only, self.opts.tail(), &after);
        let ((login_db, column), ran) = match pinned.await {
            // Perhaps a proxy that refuses the whole batch for one of `after`.
            Err(BackendError::BatchRefused(_)) => {
                (pin_session(&mut conn, &self.opts).await?, Vec::new())
            }
            pinned => pinned?,
        };
        let mut ran = ran.into_iter();
        let probed = match ran.next() {
            Some(probed) => probed.map(|(rows, _)| rows),
            None => conn.query(PROBE).await,
        };
        match probed {
            // A proxy may answer NULL, "ON" or nothing.
            Ok(rows) => {
                let v = rows.first().and_then(|r| r.get_opt::<String, _>(0)?.ok());
                if let Some(v) = v {
                    self.rollback_on_timeout
                        .store(v == "1" || v.eq_ignore_ascii_case("on"), Relaxed);
                }
            }
            // A server, or a proxy in front of one, that refuses the probe
            // keeps what an earlier connection saw. Only tunes rollback tracking.
            Err(e) if refused(&e) => {}
            // Anything else may have left the connection broken.
            Err(e) => return Err(e.into()),
        }
        *self
            .login_on_none
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            column.filter(|_| login_db.is_none());
        let mut conn = BackendConn {
            conn,
            db: login_db.clone(),
            login_db,
            db_checked: Instant::now(),
            use_warned: false,
        };
        if let (Some(db), Some(Ok((_, warnings)))) = (start, ran.next()) {
            conn.picked(db.to_string());
            conn.use_warned = warnings > 0;
        }
        Ok(conn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_default_database_is_none() {
        for (stored, want) in [(Some(""), None), (Some("app"), Some("app")), (None, None)] {
            let m = BackendManager::new(BackendOpts {
                host: "h".into(),
                port: 1,
                user: "u".into(),
                password: SecretStr::new("p"),
                database: stored.map(str::to_string),
                reset_on_release: false,
                read_only: false,
            });
            assert_eq!(m.opts.database.as_deref(), want);
            assert!(!m.opts.to_opts().prefer_socket(), "see to_opts");
        }
    }

    #[test]
    fn hang_up_codes_end_the_session() {
        let server = |code| {
            mysql_async::Error::Server(mysql_async::ServerError {
                code,
                message: String::new(),
                state: "HY000".into(),
            })
        };
        for code in [1053, 1153, 1927, 3032, 3169, 4031] {
            assert!(hangs_up(&server(code)), "{code}");
        }
        // Deadlock, duplicate key: the connection is still good.
        for code in [1213, 1062] {
            assert!(!hangs_up(&server(code)), "{code}");
        }
    }

    /// Real server: a tail naming no such variable is skipped and leaves the
    /// connection usable; a tail failing otherwise fails the pin.
    #[tokio::test]
    async fn pin_tail_skips_only_an_unknown_variable() {
        let Ok(url) = std::env::var("MYSQL_TEST_URL") else {
            eprintln!("skipping: MYSQL_TEST_URL not set");
            return;
        };
        let opts = mysql_async::Opts::from_url(&url).expect("valid MYSQL_TEST_URL");
        let want_db = opts.db_name().map(str::to_owned);
        let mut conn = Conn::new(opts).await.unwrap();

        let skipped = &["SET mw_no_such_variable = 0", "SET profiling = 0"];
        let ((db, _), ran) = pin_session_then(&mut conn, false, skipped, &["SELECT 1"])
            .await
            .unwrap();
        assert_eq!(db, want_db);
        assert!(ran.is_empty(), "the skipped tail ends the batch: {ran:?}");
        let charset: Option<String> = conn
            .query_first("SELECT @@SESSION.character_set_client")
            .await
            .unwrap();
        assert_eq!(charset.as_deref(), Some("utf8mb4"));

        let bad = &["SET SESSION autocommit = 'bogus'"];
        let err = pin_session_then(&mut conn, false, bad, &[])
            .await
            .unwrap_err();
        assert!(
            matches!(&err, BackendError::Mysql(mysql_async::Error::Server(se)) if se.code == 1231),
            "{err:?}"
        );
        let one: Option<i64> = conn.query_first("SELECT 1").await.unwrap();
        assert_eq!(one, Some(1));
    }

    #[test]
    fn only_an_unknown_variable_skips_the_profiling_pin() {
        let server = |code| {
            mysql_async::Error::Server(mysql_async::ServerError {
                code,
                message: String::new(),
                state: "HY000".into(),
            })
        };
        assert!(unknown_variable(&server(1193)));
        // Access denied, read-only variable, wrong value: still a failed pin.
        for code in [1227, 1238, 1231] {
            assert!(!unknown_variable(&server(code)), "{code}");
        }
    }
}

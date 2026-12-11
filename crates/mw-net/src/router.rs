//! Per-session router. After handshake completes successfully, this loops
//! over command packets: COM_QUIT closes, COM_PING replies OK, COM_QUERY is
//! firewalled by [`mw_core::policy`] and then forwarded to the backend
//! pool, and COM_INIT_DB runs as a `USE` through the same path. Anything else
//! gets a polite ERR.

use std::time::{Duration, Instant};

use mysql_async::prelude::Queryable;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info, warn};

use mw_core::audit::{AuditEvent, Client, Decision as AuditDecision};
use mw_core::config::Policy;
use mw_core::policy::{self, Leaves, TxnState};

use crate::framing::{read_packet, write_lenenc_int, write_packet, FramingError, SequenceCounter};
use crate::idle::{next_wait, with_deadline, within_idle, SessionLimits, Stop, CANCEL_GRACE};
use crate::mysql_client::{refused, BackendError};
use crate::mysql_pool::{BackendPool, SessionLease};
use crate::wire;

#[derive(Debug, thiserror::Error)]
pub enum RouterError {
    #[error(transparent)]
    Framing(#[from] FramingError),
    #[error("backend pool: {0}")]
    Pool(String),
    #[error("backend query: {0}")]
    Backend(#[from] mysql_async::Error),
    #[error("query timeout: the backend did not stop the statement")]
    Timeout,
}

const SERVER_STATUS_IN_TRANS: u16 = 0x0001;
const SERVER_STATUS_AUTOCOMMIT: u16 = 0x0002;
const ER_PARSE_ERROR: u16 = 1064;
const ER_NOT_ALLOWED_COMMAND: u16 = 1148;
const ER_INTERNAL: u16 = 1815;
const ER_LOCK_WAIT_TIMEOUT: u16 = 1205;
const ER_LOCK_DEADLOCK: u16 = 1213;
const ER_WRONG_DB_NAME: u16 = 1102;
const ER_BAD_DB: u16 = 1049;
const ER_QUERY_TIMEOUT: u16 = 3024;
const ER_QUERY_INTERRUPTED: u16 = 1317;
const ER_BAD_FIELD: u16 = 1054;

/// `USE` for `db`, or None if MySQL would reject the name anyway: empty,
/// over 64 characters, or containing NUL. A backtick is doubled, which keeps
/// the whole name one quoted identifier.
pub fn use_statement(db: &str) -> Option<String> {
    if db.is_empty() || db.chars().count() > 64 || db.contains('\0') {
        return None;
    }
    Some(format!("USE `{}`", db.replace('`', "``")))
}

/// How long a finished session's connection may take to reset before it is
/// closed instead.
pub(crate) const RESET_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn serve_session<S>(
    stream: &mut S,
    env_name: &str,
    client_user: &Client,
    pool: &BackendPool,
    pol: &Policy,
    limits: SessionLimits,
    initial_db: Option<&str>,
) -> Result<(), RouterError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut backend = Pinned {
        conn: SessionLease::new(pool),
        txn: TxnState::default(),
        last_statement: Instant::now(),
        // Some drivers send CONNECT_WITH_DB with an empty name for "none".
        pending_db: Some(match initial_db.filter(|d| !d.is_empty()) {
            Some(db) => StartDb::Handshake(db.to_string()),
            None => StartDb::Default,
        }),
        query_timeout: limits.query,
        stop: limits.stop,
        reusable: true,
        // Every session is reset, as if each one left state behind.
        dirty: pool.manager().reset_on_release(),
    };
    let result = session_loop(
        stream,
        env_name,
        client_user,
        pol,
        limits.idle,
        &mut backend,
    )
    .await;
    // An error may have left the connection mid-result; in a transaction the
    // reset would roll back what the client did not end. Both close it.
    if !backend.reusable {
        backend.conn.retire();
    }
    let manager = pool.manager();
    if result.is_ok()
        && backend.reusable
        && !backend.txn.in_txn
        && !manager.retired.load(std::sync::atomic::Ordering::Relaxed)
    {
        let dirty = backend.dirty;
        if let Some(conn) = backend.conn.current() {
            // A clean session's connection goes back with no traffic: over a
            // bastion, a reset delays the next session sharing the link. It
            // stays on the database the session picked: the next one moves it.
            // ponytail: what a view or stored function a clean-looking SELECT
            // reaches leaves behind, the session status counters, FOUND_ROWS()
            // and ROW_COUNT() carry over. `reset_on_release` opts an env out;
            // track the server's session state changes to close it.
            let reset = async {
                if dirty {
                    manager.reset_for_reuse(conn).await
                } else {
                    Ok(())
                }
            };
            match tokio::time::timeout(RESET_TIMEOUT, reset).await {
                Ok(Ok(())) => backend.conn.give_back(),
                Ok(Err(e)) => debug!(env = env_name, err = %e, "backend conn not reusable"),
                Err(_) => debug!(env = env_name, "backend conn reset timed out"),
            }
        }
    }
    result
}

async fn session_loop<S>(
    stream: &mut S,
    env_name: &str,
    client_user: &Client,
    pol: &Policy,
    idle_timeout: Duration,
    backend: &mut Pinned<'_>,
) -> Result<(), RouterError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut seq = SequenceCounter::default();
    loop {
        seq.reset();
        let wait = next_wait(idle_timeout, backend.txn.in_txn, backend.last_statement);
        let Some(pkt) = within_idle(wait, &backend.stop, read_packet(stream, &mut seq)).await
        else {
            debug!(
                env = env_name,
                "closing session: idle, or its env's policy was tightened"
            );
            return Ok(());
        };
        let pkt = match pkt {
            Ok(p) => p,
            Err(FramingError::UnexpectedEof { .. }) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let Some(cmd) = pkt.first().copied() else {
            return Err(FramingError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "empty command packet",
            ))
            .into());
        };
        let local = match cmd {
            0x03 => local_answer(backend, &pkt[1..]),
            _ => None,
        };
        match cmd {
            0x01 => {
                debug!(env = env_name, "COM_QUIT");
                return Ok(());
            }
            0x0E => {
                write_packet(
                    stream,
                    &mut seq,
                    &ok_packet(0, 0, status_flags(&backend.txn)),
                )
                .await?;
            }
            0x03 if local.is_some() => {
                let started = Instant::now();
                for p in local.iter().flatten() {
                    write_packet(stream, &mut seq, p).await?;
                }
                AuditEvent::new(
                    env_name,
                    client_user,
                    &String::from_utf8_lossy(&pkt[1..]),
                    AuditDecision::Allow,
                    None,
                    Some(1),
                    started.elapsed(),
                )
                .emit();
            }
            0x03 if pkt[1..].eq_ignore_ascii_case(DOLLAR_PROBE) => {
                let started = Instant::now();
                write_packet(
                    stream,
                    &mut seq,
                    &err_packet(ER_BAD_FIELD, b"42S22", DOLLAR_PROBE_ERR),
                )
                .await?;
                AuditEvent::new(
                    env_name,
                    client_user,
                    &String::from_utf8_lossy(&pkt[1..]),
                    AuditDecision::Error,
                    Some(DOLLAR_PROBE_ERR.into()),
                    None,
                    started.elapsed(),
                )
                .emit();
            }
            0x03 => {
                let sql_bytes = &pkt[1..];
                let sql = String::from_utf8_lossy(sql_bytes);
                handle_com_query(stream, &mut seq, env_name, client_user, &sql, backend, pol)
                    .await?;
            }
            0x02 => {
                let db = String::from_utf8_lossy(&pkt[1..]);
                let Some(sql) = use_statement(&db) else {
                    write_packet(
                        stream,
                        &mut seq,
                        &err_packet(ER_WRONG_DB_NAME, b"42000", "incorrect database name"),
                    )
                    .await?;
                    continue;
                };
                handle_com_query(stream, &mut seq, env_name, client_user, &sql, backend, pol)
                    .await?;
            }
            other => {
                warn!(
                    env = env_name,
                    cmd = format!("0x{other:02x}"),
                    "rejecting unsupported command"
                );
                write_packet(
                    stream,
                    &mut seq,
                    &err_packet(
                        ER_NOT_ALLOWED_COMMAND,
                        b"42000",
                        &format!("command 0x{other:02x} not supported"),
                    ),
                )
                .await?;
            }
        }
    }
}

/// The database a session starts on.
enum StartDb {
    /// Named in the handshake.
    Handshake(String),
    /// See [`crate::mysql_client::BackendManager::start_on_default`].
    Default,
}

/// The session's backend connection and the transaction state it is in.
struct Pinned<'a> {
    conn: SessionLease<'a>,
    txn: TxnState,
    /// When the backend last ran a statement; bounds idle-in-transaction.
    last_statement: Instant,
    /// Set until the backend connection is known to be on the session's own
    /// database: the last session may have left it on another. No statement
    /// but the client's own USE runs before that, so while this is set the
    /// session has no state on the connection.
    pending_db: Option<StartDb>,
    /// Cancel a statement after this long; zero never does.
    query_timeout: Duration,
    stop: Stop,
    /// Cleared once a KILL QUERY was sent: if it reached the connection after
    /// the statement ended, the next session must not inherit it.
    reusable: bool,
    /// The connection needs a reset before the next session: a statement
    /// may have changed session state (see [`policy::check`]),
    /// failed or warned (`SHOW WARNINGS` would show it). Always set with
    /// reset_on_release.
    dirty: bool,
}

async fn handle_com_query<S>(
    stream: &mut S,
    seq: &mut SequenceCounter,
    env_name: &str,
    client_user: &Client,
    sql: &str,
    backend: &mut Pinned<'_>,
    pol: &Policy,
) -> Result<(), RouterError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let (decision, effects, leaves) = policy::check(sql, pol, &policy::MYSQL_PROFILE);
    if let Some(reason) = decision.reason() {
        // Back off to a char boundary: slicing inside a multibyte char
        // panics, and a panic aborts the daemon.
        let mut cut = sql.len().min(64);
        while !sql.is_char_boundary(cut) {
            cut -= 1;
        }
        info!(
            env = env_name,
            reason = reason,
            sql_first = &sql[..cut],
            "policy DENY"
        );
        AuditEvent::new(
            env_name,
            client_user,
            sql,
            AuditDecision::Deny,
            Some(reason.to_string()),
            None,
            started.elapsed(),
        )
        .emit();
        write_packet(stream, seq, &err_packet(ER_PARSE_ERROR, b"42000", reason)).await?;
        return Ok(());
    }

    let Pinned {
        conn,
        txn,
        last_statement,
        pending_db,
        query_timeout,
        stop,
        reusable,
        dirty,
    } = backend;
    // Read at error time: the first connect is what records the setting.
    let manager = conn.pool().manager();
    // The client's own USE replaces a database still pending, which is
    // cleared only once that USE succeeds: a failed one must not leave later
    // statements on whatever database the connection is on.
    let replaces_pending = pending_db.is_some() && matches!(leaves, Leaves::Database(_));
    let mut ready = Ok(());
    if let Some(start) = pending_db.as_ref().filter(|_| !replaces_pending) {
        let moved = stop.unless_set(select_start_db(conn, start, env_name));
        let moved = match moved.await {
            Some(moved) => moved,
            None => {
                // It may have been in the middle of a move.
                conn.discard();
                Err(NotSelected::Unavailable(stop.cut_reason(*query_timeout)))
            }
        };
        match moved {
            Ok(warned) => {
                if let StartDb::Handshake(db) = start {
                    audit_handshake_use(env_name, client_user, db, None, started);
                }
                *dirty |= warned;
                *pending_db = None;
            }
            Err(NotSelected::Refused(db, e)) => {
                *dirty = true;
                return refuse_statement(stream, seq, env_name, client_user, db, e, sql, started)
                    .await;
            }
            Err(NotSelected::Unavailable(why)) => ready = Err(why),
        }
    }
    let checked_out = match ready {
        // Not the first checkout, unless the statement is the client's USE.
        Ok(()) => {
            let want = match &leaves {
                Leaves::Database(db) => Some(db.as_str()),
                _ => None,
            };
            match stop.unless_set(conn.get(want)).await {
                Some(got) => got.map_err(|e| e.to_string()),
                None => Err(stop.cut_reason(*query_timeout)),
            }
        }
        Err(why) => Err(why),
    };
    let conn = match checked_out {
        Ok(c) => c,
        Err(e) => {
            if !stop.is_set() {
                warn!(env = env_name, err = %e, "pool exhausted / unreachable");
            }
            AuditEvent::new(
                env_name,
                client_user,
                sql,
                AuditDecision::Error,
                Some(format!("pool: {e}")),
                None,
                started.elapsed(),
            )
            .emit();
            // Generic message to the client: the detail (host, schema,
            // mysql_async error) is in the audit log + warn! above, not on
            // the wire where the client could fingerprint the backend.
            let reply = if stop.is_set() {
                cut_err_packet(stop)
            } else {
                err_packet(ER_INTERNAL, b"HY000", "backend unavailable")
            };
            write_packet(stream, seq, &reply).await?;
            return Ok(());
        }
    };

    // The OK/EOF that ends a successful result must already carry the state
    // this statement leaves behind (e.g. IN_TRANS after BEGIN).
    let mut on_success = *txn;
    on_success.apply(&effects, true, &policy::MYSQL_PROFILE);
    // Stays set on every way out but a clean success, below.
    let was_dirty = std::mem::replace(dirty, true);
    let id = conn.id();
    let expired = std::sync::atomic::AtomicBool::new(false);
    let ran = with_deadline(
        forward(stream, seq, conn, sql, status_flags(&on_success), &expired),
        *query_timeout,
        stop,
        &expired,
        || async {
            let killed = tokio::time::timeout(CANCEL_GRACE, manager.kill_query(id)).await;
            if let Some(why) = match killed {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e.to_string()),
                Err(_) => Some("timed out".into()),
            } {
                // In `mwsqlctl status`: at a backend login cap this fails.
                warn!(env = env_name, err = %why, "KILL QUERY failed");
                manager
                    .last_error
                    .record(&format!("query timeout: KILL QUERY failed: {why}"));
            }
        },
    )
    .await;
    *last_statement = Instant::now();
    if expired.load(std::sync::atomic::Ordering::Relaxed) {
        *reusable = false;
    }
    let timeout_reason = || stop.cut_reason(*query_timeout);
    let Some(outcome) = ran else {
        if !expired.load(std::sync::atomic::Ordering::Relaxed) {
            AuditEvent::new(
                env_name,
                client_user,
                sql,
                AuditDecision::Error,
                Some(format!("not sent: {}", timeout_reason())),
                None,
                started.elapsed(),
            )
            .emit();
            write_packet(stream, seq, &cut_err_packet(stop)).await?;
            return Ok(());
        }
        // Still running after the kill: drop the connection, end the session.
        // No ERR: the dropped relay may have left a partial frame behind.
        let reason = format!("{}; still running on backend", timeout_reason());
        warn!(env = env_name, "{reason}");
        AuditEvent::new(
            env_name,
            client_user,
            sql,
            AuditDecision::Error,
            Some(reason),
            None,
            started.elapsed(),
        )
        .emit();
        return Err(RouterError::Timeout);
    };
    let outcome = outcome?;
    // `forward` cut a query's result set at the deadline (a killed SLEEP
    // returns a row, not an error), or the kill interrupted the statement. A
    // result that was already complete, a write that finished, or any other
    // server error (a deadlock keeps its retry code) keeps its real outcome.
    let timed_out = match &outcome {
        Ok(rows) => rows.is_none(),
        Err(mysql_async::Error::Server(se)) => {
            expired.load(std::sync::atomic::Ordering::Relaxed) && se.code == ER_QUERY_INTERRUPTED
        }
        Err(_) => false,
    };
    // The server rolled the whole transaction back: always on a deadlock,
    // and on a lock wait timeout when it's configured to. Tracked whatever
    // the client is told.
    let rolled_back = match &outcome {
        Err(mysql_async::Error::Server(se)) => {
            se.code == ER_LOCK_DEADLOCK
                || (se.code == ER_LOCK_WAIT_TIMEOUT
                    && manager
                        .rollback_on_timeout
                        .load(std::sync::atomic::Ordering::Relaxed))
        }
        _ => false,
    };
    if timed_out {
        txn.apply(&effects, false, &policy::MYSQL_PROFILE);
        if rolled_back {
            txn.rolled_back();
        }
        warn!(env = env_name, "{}", timeout_reason());
        AuditEvent::new(
            env_name,
            client_user,
            sql,
            AuditDecision::Error,
            Some(timeout_reason()),
            None,
            started.elapsed(),
        )
        .emit();
        write_packet(stream, seq, &cut_err_packet(stop)).await?;
        return Ok(());
    }
    match outcome {
        Ok(rows) => {
            let row_count = rows.unwrap_or(0);
            *txn = on_success;
            *dirty = was_dirty || conn.get_warnings() > 0 || leaves == Leaves::MaybeState;
            // Picking a database is tracked, not reset.
            if let Leaves::Database(db) = leaves {
                conn.picked(db);
            }
            if replaces_pending {
                *pending_db = None;
            }
            debug!(env = env_name, rows = row_count, "query ok");
            AuditEvent::new(
                env_name,
                client_user,
                sql,
                AuditDecision::Allow,
                None,
                Some(row_count),
                started.elapsed(),
            )
            .emit();
            Ok(())
        }
        Err(e) => {
            txn.apply(&effects, false, &policy::MYSQL_PROFILE);
            if rolled_back {
                txn.rolled_back();
            }
            warn!(env = env_name, err = %e, "backend rejected query");
            AuditEvent::new(
                env_name,
                client_user,
                sql,
                AuditDecision::Error,
                Some(format!("backend: {e}")),
                None,
                started.elapsed(),
            )
            .emit();
            // Valid at any point, including mid result set: ERR ends it.
            write_packet(stream, seq, &backend_err_packet(&e)).await?;
            // A server-side SQL error leaves the pinned connection usable.
            // Anything else means it (and any transaction on it) is gone, or
            // left unread packets behind; end the session rather than
            // continue on a desynced or fresh connection.
            // Except the ones the server sends right before it hangs up.
            if loses_conn(&e) {
                Err(e.into())
            } else {
                Ok(())
            }
        }
    }
}

/// Why a session is not on the database it starts on.
enum NotSelected<'a> {
    /// The server, or with no error the proxy, refuses the handshake database.
    Refused(&'a str, Option<mysql_async::Error>),
    /// No connection could be moved. For the log, not the client.
    Unavailable(String),
}

/// Check out a connection and put it on the database the session starts on.
/// A new connection selects it during its setup, and one that dies there ends
/// the session as unavailable. A pooled one that cannot be moved is closed and
/// another tried, which is safe because nothing has run on it for this
/// session: at most one more than the pool holds, all within twice
/// RESET_TIMEOUT of the first move. Talks to the
/// backend only: the caller sends the one reply. Returns whether the
/// selection left warnings.
async fn select_start_db<'a>(
    conn: &mut SessionLease<'_>,
    start: &'a StartDb,
    env_name: &str,
) -> Result<bool, NotSelected<'a>> {
    use tokio::time::{timeout_at, Instant};
    if let StartDb::Handshake(db) = start {
        if use_statement(db).is_none() {
            return Err(NotSelected::Refused(db, None));
        }
    }
    let manager = conn.pool().manager();
    // The first checkout has the pool's own timeouts, replacements share ours.
    let unavailable = |e: &dyn std::fmt::Display| NotSelected::Unavailable(e.to_string());
    let want = match start {
        StartDb::Handshake(db) => Some(db.as_str()),
        StartDb::Default => None,
    };
    conn.get_on(want).await.map_err(|e| unavailable(&e))?;
    let deadline = Instant::now() + 2 * RESET_TIMEOUT;
    let mut why = String::new();
    for _ in 0..=conn.pool().max_size() {
        if Instant::now() >= deadline {
            break;
        }
        let c = match timeout_at(deadline, conn.get_on(want)).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return Err(unavailable(&format!("{why}; then {e}"))),
            Err(_) => return Err(unavailable(&format!("{why}; then no connection in time"))),
        };
        let moved = async {
            match start {
                StartDb::Handshake(db) => c.start_on(db).await,
                StartDb::Default => manager.start_on_default(c).await,
            }
        };
        let cause = match timeout_at(deadline.min(Instant::now() + RESET_TIMEOUT), moved).await {
            Ok(Ok(warned)) => return Ok(warned),
            Ok(Err(BackendError::Mysql(e))) if !loses_conn(&e) => match start {
                StartDb::Handshake(db) => return Err(NotSelected::Refused(db, Some(e))),
                StartDb::Default => e.to_string(),
            },
            Ok(Err(e)) => e.to_string(),
            Err(_) => "timed out".into(),
        };
        why = format!("database not selected: {cause}");
        debug!(env = env_name, "{why}");
        manager.last_error.record(&why);
        conn.discard();
    }
    Err(NotSelected::Unavailable(why))
}

/// Whether the connection is gone or out of step after `e`, unlike after a
/// server-side refusal.
fn loses_conn(e: &mysql_async::Error) -> bool {
    !refused(e)
}

fn audit_handshake_use(
    env_name: &str,
    client_user: &Client,
    db: &str,
    error: Option<&mysql_async::Error>,
    started: Instant,
) {
    AuditEvent::new(
        env_name,
        client_user,
        &use_statement(db).unwrap_or_default(),
        match error {
            None => AuditDecision::Allow,
            Some(_) => AuditDecision::Error,
        },
        error.map(|e| format!("backend: {e}")),
        None,
        started.elapsed(),
    )
    .emit();
}

/// Answer a statement whose handshake database was refused: running it anyway
/// would hit a database the client did not ask for. The selection stays
/// pending, so every later statement gets the same error. Ending the session
/// instead would hide the error: `mysql -D` swallows the one on its startup
/// probe and then reports a lost connection.
#[allow(clippy::too_many_arguments)]
async fn refuse_statement<S>(
    stream: &mut S,
    seq: &mut SequenceCounter,
    env_name: &str,
    client_user: &Client,
    db: &str,
    error: Option<mysql_async::Error>,
    client_sql: &str,
    started: Instant,
) -> Result<(), RouterError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let reply = match &error {
        Some(e) => {
            warn!(env = env_name, err = %e, "handshake database not selected");
            audit_handshake_use(env_name, client_user, db, error.as_ref(), started);
            backend_err_packet(e)
        }
        None => err_packet(ER_WRONG_DB_NAME, b"42000", "incorrect database name"),
    };
    // The client's statement is refused unrun; audit it too.
    AuditEvent::new(
        env_name,
        client_user,
        client_sql,
        AuditDecision::Error,
        Some("handshake database not selected".into()),
        None,
        started.elapsed(),
    )
    .emit();
    write_packet(stream, seq, &reply).await?;
    Ok(())
}

fn cut_err_packet(stop: &Stop) -> Vec<u8> {
    if stop.is_set() {
        return err_packet(
            ER_QUERY_INTERRUPTED,
            b"70100",
            "query interrupted: the policy of this env was changed",
        );
    }
    err_packet(
        ER_QUERY_TIMEOUT,
        b"HY000",
        "query execution was interrupted, maximum statement execution time exceeded",
    )
}

/// The client's view of a backend error: the server's code and SQLSTATE, so
/// retries on deadlock and lock-wait still work, but never its message.
fn backend_err_packet(e: &mysql_async::Error) -> Vec<u8> {
    match e {
        mysql_async::Error::Server(se) => {
            let state = se.state.as_bytes().try_into().unwrap_or(b"HY000");
            // Fixed text, so it leaks nothing about the backend.
            let msg = match (se.code, state) {
                (_, b"3D000") => "no database selected",
                (ER_BAD_DB, _) => "unknown database",
                _ => "query execution failed",
            };
            err_packet(se.code, state, msg)
        }
        _ => err_packet(ER_INTERNAL, b"HY000", "query execution failed"),
    }
}

/// Run `sql` on the backend and relay its result. The outer error is the
/// client socket; the inner one is the backend's, for the caller to report.
/// Ok(Some(rows)): the result is relayed, its EOF/OK written. Ok(None): the
/// deadline passed mid result set of a query (`cut`); the rest was drained,
/// not relayed, and the caller ends it with the timeout ERR. A write's result
/// is always relayed: it completed, and a timeout would invite a retry.
async fn forward<S>(
    stream: &mut S,
    seq: &mut SequenceCounter,
    conn: &mut mysql_async::Conn,
    sql: &str,
    status: u16,
    expired: &std::sync::atomic::AtomicBool,
) -> Result<Result<Option<u64>, mysql_async::Error>, RouterError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut qr = match conn.query_iter(sql.to_string()).await {
        Ok(qr) => qr,
        Err(e) => return Ok(Err(e)),
    };
    let columns = qr.columns().map(|arc| arc.to_vec());
    match columns {
        Some(cols) if !cols.is_empty() => {
            write_packet(stream, seq, &wire::column_count_packet(cols.len() as u64)).await?;
            for c in &cols {
                write_packet(stream, seq, &wire::column_def_packet(c)).await?;
            }
            write_packet(stream, seq, &wire::eof_packet(status)).await?;
            let mut n: u64 = 0;
            // A write that returns rows has run: its result is relayed whole.
            let mut query = None;
            let mut cut = || {
                expired.load(std::sync::atomic::Ordering::Relaxed)
                    && *query.get_or_insert_with(|| policy::is_query(sql, &policy::MYSQL_PROFILE))
            };
            loop {
                match qr.next().await {
                    Ok(Some(_)) if cut() => {}
                    Ok(Some(row)) => {
                        write_packet(stream, seq, &wire::row_text_packet(&row)).await?;
                        n += 1;
                    }
                    Ok(None) => break,
                    Err(e) => return Ok(Err(e)),
                }
            }
            if cut() {
                return Ok(Ok(None));
            }
            write_packet(stream, seq, &wire::eof_packet(status)).await?;
            Ok(Ok(Some(n)))
        }
        _ => {
            // DML under a writable policy: ORMs check the row count
            // (optimistic locking) and read the generated key.
            let affected = qr.affected_rows();
            let last_id = qr.last_insert_id().unwrap_or(0);
            if let Err(e) = qr.drop_result().await {
                return Ok(Err(e));
            }
            write_packet(stream, seq, &ok_packet(affected, last_id, status)).await?;
            Ok(Ok(Some(0)))
        }
    }
}

/// Sent by the `mysql` CLI on every connect, before the user's statement.
/// Answered here: a round trip to the backend for a banner it shouldn't see.
const VERSION_COMMENT_PROBE: &[u8] = b"select @@version_comment limit 1";

/// Also sent by the `mysql` CLI on every connect, to learn whether `$$`
/// quotes strings. The server's answer, which tells it they don't.
const DOLLAR_PROBE: &[u8] = b"select $$";
const DOLLAR_PROBE_ERR: &str = "Unknown column '$$' in 'field list'";

/// If `sql` is exactly `SELECT DATABASE()`, the column name it gets: the
/// expression as written.
fn database_probe(sql: &[u8]) -> Option<&[u8]> {
    let sql = sql.trim_ascii();
    let sql = sql.strip_suffix(b";").unwrap_or(sql);
    sql.eq_ignore_ascii_case(b"SELECT DATABASE()")
        .then(|| &sql[b"SELECT ".len()..])
}

/// The result of a query answered without the backend.
fn local_answer(backend: &Pinned<'_>, sql: &[u8]) -> Option<[Vec<u8>; 5]> {
    let status = status_flags(&backend.txn);
    if sql.eq_ignore_ascii_case(VERSION_COMMENT_PROBE) {
        let col = mysql_async::Column::new(mysql_async::consts::ColumnType::MYSQL_TYPE_VAR_STRING)
            .with_name(b"@@version_comment")
            .with_character_set(255)
            .with_column_length(44);
        let mut row = Vec::new();
        write_lenenc_int(&mut row, b"middleWHERE".len() as u64);
        row.extend_from_slice(b"middleWHERE");
        return Some(one_value_result(&col, row, status));
    }
    // The `mysql` CLI asks this before its own USE. Forwarding it would take a
    // connection that is on none, for the USE to move right after.
    let name = database_probe(sql)?;
    if !matches!(backend.pending_db, Some(StartDb::Default)) {
        return None;
    }
    let col = backend.conn.pool().manager().starts_on_none()?;
    // 0xFB: NULL.
    Some(one_value_result(&col.with_name(name), vec![0xFB], status))
}

fn one_value_result(col: &mysql_async::Column, row: Vec<u8>, status: u16) -> [Vec<u8>; 5] {
    [
        wire::column_count_packet(1),
        wire::column_def_packet(col),
        wire::eof_packet(status),
        row,
        wire::eof_packet(status),
    ]
}

fn status_flags(t: &TxnState) -> u16 {
    let mut f = 0;
    if t.autocommit {
        f |= SERVER_STATUS_AUTOCOMMIT;
    }
    if t.in_txn {
        f |= SERVER_STATUS_IN_TRANS;
    }
    f
}

fn ok_packet(affected_rows: u64, last_insert_id: u64, status: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(23);
    p.push(0x00);
    write_lenenc_int(&mut p, affected_rows);
    write_lenenc_int(&mut p, last_insert_id);
    p.extend_from_slice(&status.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes());
    p
}

fn err_packet(code: u16, sqlstate: &[u8; 5], msg: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(9 + msg.len());
    p.push(0xFF);
    p.extend_from_slice(&code.to_le_bytes());
    p.push(b'#');
    p.extend_from_slice(sqlstate);
    p.extend_from_slice(msg.as_bytes());
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_database_probe_is_answered_here() {
        for (sql, name) in [
            ("SELECT DATABASE()", "DATABASE()"),
            (" select database() ;", "database() "),
            ("SELECT DATABASE();\n", "DATABASE()"),
        ] {
            let got = database_probe(sql.as_bytes());
            assert_eq!(got.is_some(), !name.ends_with(' '), "{sql:?}");
            if let Some(got) = got {
                assert_eq!(got, name.as_bytes());
            }
        }
        for sql in [
            "SELECT DATABASE() d",
            "SELECT  DATABASE()",
            "SELECT DATABASE();;",
            "SELECT DATABASE(), 1",
            "SELECT SCHEMA()",
            "",
        ] {
            assert_eq!(database_probe(sql.as_bytes()), None, "{sql:?}");
        }
    }

    #[test]
    fn use_statement_quotes_and_validates() {
        assert_eq!(use_statement("a`b").as_deref(), Some("USE `a``b`"));
        assert!(use_statement("").is_none());
        assert!(use_statement("a\0b").is_none());
        assert!(use_statement(&"x".repeat(65)).is_none());
        assert!(
            use_statement(&"é".repeat(64)).is_some(),
            "64 characters, not bytes"
        );
    }
}

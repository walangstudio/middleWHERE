//! Idle timeouts, for both halves of a backend connection's life.
//!
//! A client session pins its backend connection (see `session_conn`) and is
//! closed by [`within_idle`] when it sends nothing for the idle timeout.
//!
//! The pool holds the connections no session is using: reset ones that
//! finished sessions returned, and the ones the env probe opens. The daemon
//! sweeps each env's pool and closes those once idle past the timeout.
//! `Pool::retain` only inspects connections sitting in the pool, so active
//! proxying is never interrupted.

use std::future::Future;
use std::time::Duration;

/// How long one write to a client may take. A client that stops reading
/// would otherwise block the session, its pinned connection and any locks
/// forever; the idle timeout only covers reads.
// ponytail: fixed bound per frame, make it configurable if slow links need more.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(300);

/// Tells the sessions of an env to end now, because its policy was tightened:
/// once it is set, nothing more is sent to the backend for them. One per accept
/// loop, shared by its sessions.
#[derive(Debug, Clone)]
pub struct Stop {
    set: std::sync::Arc<tokio::sync::watch::Sender<bool>>,
    /// A second trigger: the client's token was revoked.
    revoked: Option<std::sync::Arc<tokio::sync::watch::Sender<bool>>>,
    /// Held for reading by every running statement.
    running: std::sync::Arc<tokio::sync::RwLock<()>>,
    /// Held too by the statements of one client, so its revoke waits for
    /// them alone.
    client_running: Option<std::sync::Arc<tokio::sync::RwLock<()>>>,
}

impl Default for Stop {
    fn default() -> Self {
        Self {
            set: std::sync::Arc::new(tokio::sync::watch::channel(false).0),
            revoked: None,
            running: Default::default(),
            client_running: None,
        }
    }
}

impl Stop {
    pub fn set(&self) {
        self.set.send_replace(true);
    }

    pub fn is_set(&self) -> bool {
        *self.set.borrow() || self.is_revoked()
    }

    fn is_revoked(&self) -> bool {
        self.revoked.as_ref().is_some_and(|r| *r.borrow())
    }

    pub async fn wait(&self) {
        // Never closed: `self` holds the senders.
        let set = async {
            let _ = self.set.subscribe().wait_for(|set| *set).await;
        };
        match &self.revoked {
            None => set.await,
            Some(r) => tokio::select! {
                _ = set => {}
                _ = async { let _ = r.subscribe().wait_for(|set| *set).await; } => {}
            },
        }
    }

    /// This stop, also set by `revoked`'s [`Stop::set`]. Its statements count
    /// as running for both, so either waits for them, and a revoke for no
    /// other client's.
    pub fn or_revoked(&self, revoked: &Stop) -> Stop {
        Stop {
            set: self.set.clone(),
            revoked: Some(revoked.set.clone()),
            running: self.running.clone(),
            client_running: Some(revoked.running.clone()),
        }
    }

    /// `fut`, or `None` as soon as this is set. `fut` is dropped, so only for
    /// what leaves nothing running: a session waiting for its connection.
    pub async fn unless_set<T>(&self, fut: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            _ = self.wait() => None,
            out = fut => Some(out),
        }
    }

    /// Wait until the running statements have been cancelled. A session that
    /// ends sooner frees its locks, and a write waiting for them completes
    /// before its cancel arrives.
    async fn others_cancelled(&self) {
        let lock = match &self.client_running {
            Some(c) if !*self.set.borrow() => c,
            _ => &self.running,
        };
        let _ = tokio::time::timeout(CANCEL_GRACE, lock.write()).await;
    }

    /// Why a statement was cut, for the audit log.
    pub fn cut_reason(&self, limit: Duration) -> String {
        if self.is_revoked() {
            "the client's token was revoked".into()
        } else if self.is_set() {
            "the env's policy was tightened".into()
        } else {
            format!("query timeout after {}s", limit.as_secs())
        }
    }
}

/// What limits a session; zero disables each time.
#[derive(Debug, Clone, Default)]
pub struct SessionLimits {
    /// Close the session after this long without a command.
    pub idle: Duration,
    /// Cancel a statement on the backend after this long.
    pub query: Duration,
    pub stop: Stop,
}

/// How long a statement may keep running after its cancel was sent.
pub const CANCEL_GRACE: Duration = Duration::from_secs(5);

/// Run a backend statement under `limit` and `stop`. On either, set `expired`,
/// run `cancel`, then keep polling the SAME future for [`CANCEL_GRACE`]:
/// dropping it mid-exchange would leave the backend connection unusable.
/// `None` means the statement was still running after that, or, with
/// `expired` unset, that `stop` came first and nothing was sent.
pub async fn with_deadline<F, C>(
    fut: F,
    limit: Duration,
    stop: &Stop,
    expired: &std::sync::atomic::AtomicBool,
    cancel: impl FnOnce() -> C,
) -> Option<F::Output>
where
    F: Future,
    C: Future<Output = ()>,
{
    let mut fut = std::pin::pin!(fut);
    let _running = stop.running.read().await;
    let _client_running = match &stop.client_running {
        Some(c) => Some(c.read().await),
        None => None,
    };
    if stop.is_set() {
        return None;
    }
    tokio::select! {
        // The statement first: what is cancelled below has been sent.
        biased;
        out = &mut fut => return Some(out),
        _ = stop.wait() => {}
        _ = tokio::time::sleep(limit), if !limit.is_zero() => {}
    }
    expired.store(true, std::sync::atomic::Ordering::Relaxed);
    // Keep polling while the cancel is sent: the grace starts now, not after.
    let (_, out) = tokio::join!(cancel(), tokio::time::timeout(CANCEL_GRACE, fut));
    out.ok()
}

/// Run a client write under [`WRITE_TIMEOUT`].
pub async fn bounded_write<F: Future<Output = std::io::Result<()>>>(
    write: F,
) -> std::io::Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, write)
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

/// Whether a pooled connection whose last use was `last_used` ago should be
/// kept. A zero `idle_timeout` disables reaping (keep everything). This is the
/// exact predicate handed to `Pool::retain`.
pub fn should_retain(last_used: Duration, idle_timeout: Duration) -> bool {
    idle_timeout.is_zero() || last_used < idle_timeout
}

/// Sweep cadence for the reaper given the smallest non-zero idle timeout across
/// envs. Sweeping about twice per window closes a stale connection within
/// ~1.5x its timeout; clamped so we neither busy-loop nor lag on large windows.
pub fn reaper_interval(min_idle_timeout: Duration) -> Duration {
    (min_idle_timeout / 2).clamp(Duration::from_secs(1), Duration::from_secs(60))
}

/// Await `fut`, or give up after `idle` (zero waits forever) or on `stop`,
/// which wins over a command that has already arrived. Wraps the read
/// of a client's next command: an idle session would otherwise hold its pinned
/// backend connection, one of max_pool, indefinitely.
pub async fn within_idle<T>(
    idle: Duration,
    stop: &Stop,
    fut: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = stop.wait() => {
            stop.others_cancelled().await;
            None
        }
        out = fut => Some(out),
        _ = tokio::time::sleep(idle), if !idle.is_zero() => None,
    }
}

/// How long to wait for a client's next command. Inside a transaction the
/// window runs from the last statement the backend ran, not the last message:
/// pings must not keep a transaction's locks held forever.
pub fn next_wait(idle: Duration, in_txn: bool, last_statement: std::time::Instant) -> Duration {
    if idle.is_zero() || !in_txn {
        return idle;
    }
    // Never zero: within_idle reads zero as "wait forever".
    idle.saturating_sub(last_statement.elapsed())
        .max(Duration::from_millis(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A revoke waits for its client's statements, not another client's.
    #[tokio::test(start_paused = true)]
    async fn a_revoke_does_not_wait_for_other_clients() {
        let env = Stop::default();
        let (a, b) = (Stop::default(), Stop::default());
        let (sa, sb) = (env.or_revoked(&a), env.or_revoked(&b));
        let _b_running = sb.client_running.as_ref().unwrap().read().await;
        let _env_running = sb.running.read().await;
        a.set();
        let started = tokio::time::Instant::now();
        assert!(
            within_idle(Duration::ZERO, &sa, std::future::pending::<()>())
                .await
                .is_none()
        );
        assert!(started.elapsed() < CANCEL_GRACE);
    }

    #[tokio::test]
    async fn a_revoked_stop_fires_on_either_and_only_its_own() {
        let env = Stop::default();
        let (a, b) = (Stop::default(), Stop::default());
        let (sa, sb) = (env.or_revoked(&a), env.or_revoked(&b));
        a.set();
        assert!(sa.is_set() && !sb.is_set() && !env.is_set());
        sa.wait().await;
        assert!(sa.cut_reason(Duration::ZERO).contains("revoked"));
        env.set();
        assert!(sb.is_set());
        sb.wait().await;
    }

    /// The future is polled to completion after the cancel, not dropped.
    #[tokio::test(start_paused = true)]
    async fn deadline_cancels_then_keeps_polling() {
        let stop = Stop::default();
        let expired = std::sync::atomic::AtomicBool::new(false);
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let slow = async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            7
        };
        let out = with_deadline(slow, Duration::from_secs(1), &stop, &expired, || async {
            cancelled.store(true, std::sync::atomic::Ordering::Relaxed)
        })
        .await;
        assert_eq!(out, Some(7));
        assert!(
            expired.load(std::sync::atomic::Ordering::Relaxed)
                && cancelled.load(std::sync::atomic::Ordering::Relaxed)
        );

        let expired = std::sync::atomic::AtomicBool::new(false);
        let stuck = std::future::pending::<()>();
        let out = with_deadline(stuck, Duration::from_secs(1), &stop, &expired, || async {}).await;
        assert!(out.is_none(), "still running after the grace");

        let expired = std::sync::atomic::AtomicBool::new(false);
        let out = with_deadline(async { 1 }, Duration::ZERO, &stop, &expired, || async {}).await;
        assert_eq!(out, Some(1));
        assert!(!expired.load(std::sync::atomic::Ordering::Relaxed));
    }

    /// Once set, a command that has already arrived is not read and a
    /// statement is never polled, so nothing is sent. A running one is
    /// cancelled, with no query timeout too.
    #[tokio::test(start_paused = true)]
    async fn stop_sends_nothing_and_cancels_what_runs() {
        use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
        let stop = Stop::default();
        let expired = AtomicBool::new(false);
        let cancelled = AtomicBool::new(false);
        let run = with_deadline(
            std::future::pending::<()>(),
            Duration::ZERO,
            &stop,
            &expired,
            || async { cancelled.store(true, Relaxed) },
        );
        // The idle session waits for the running one's cancel.
        let idle = async {
            stop.set();
            let next = within_idle(Duration::ZERO, &stop, async { 1 }).await;
            assert!(next.is_none() && cancelled.load(Relaxed));
        };
        let (out, _) = tokio::join!(run, idle);
        assert!(out.is_none() && expired.load(Relaxed) && cancelled.load(Relaxed));

        for limit in [Duration::ZERO, Duration::from_secs(9)] {
            let expired = AtomicBool::new(false);
            let sent = AtomicBool::new(false);
            let send = async { sent.store(true, Relaxed) };
            let out = with_deadline(send, limit, &stop, &expired, || async {}).await;
            assert!(out.is_none() && !sent.load(Relaxed) && !expired.load(Relaxed));
            assert!(within_idle(limit, &stop, async { 1 }).await.is_none());
        }
    }

    /// A client that never drains its socket can't hold the session forever.
    #[tokio::test(start_paused = true)]
    async fn write_to_a_stalled_client_times_out() {
        use tokio::io::AsyncWriteExt;
        let (mut ours, _theirs) = tokio::io::duplex(16);
        let err = bounded_write(ours.write_all(&[0; 64])).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn idle_in_transaction_window_runs_from_the_last_statement() {
        let idle = Duration::from_secs(10);
        let long_ago = std::time::Instant::now() - Duration::from_secs(60);
        assert_eq!(
            next_wait(idle, false, long_ago),
            idle,
            "outside a txn: full window"
        );
        assert_eq!(
            next_wait(idle, true, long_ago),
            Duration::from_millis(1),
            "pings since the last statement don't extend it"
        );
        assert!(next_wait(idle, true, std::time::Instant::now()) > Duration::from_secs(9));
        assert_eq!(next_wait(Duration::ZERO, true, long_ago), Duration::ZERO);
    }

    #[test]
    fn recently_used_connection_is_retained() {
        // A connection used within the window survives: activity resets the
        // timer, so a busy backend is never disconnected.
        assert!(should_retain(
            Duration::from_secs(5),
            Duration::from_secs(300)
        ));
    }

    #[test]
    fn connection_idle_past_timeout_is_reaped() {
        assert!(!should_retain(
            Duration::from_secs(301),
            Duration::from_secs(300)
        ));
        // At exactly the timeout the connection is already reaped.
        assert!(!should_retain(
            Duration::from_secs(300),
            Duration::from_secs(300)
        ));
    }

    #[test]
    fn zero_timeout_never_reaps() {
        assert!(should_retain(Duration::from_secs(10_000), Duration::ZERO));
    }

    #[test]
    fn interval_is_clamped_to_sane_bounds() {
        assert_eq!(
            reaper_interval(Duration::from_secs(300)),
            Duration::from_secs(60)
        );
        assert_eq!(
            reaper_interval(Duration::from_secs(2)),
            Duration::from_secs(1)
        );
        assert_eq!(
            reaper_interval(Duration::from_secs(20)),
            Duration::from_secs(10)
        );
    }
}

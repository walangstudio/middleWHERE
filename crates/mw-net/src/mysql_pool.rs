//! The env's MySQL connections. A pool of our own, because which connection a
//! session gets matters: over a distant link, moving one to another database
//! costs a round trip, and moving it back to none costs a whole login. So a
//! session gets one that is already where it wants to be, if there is one.
//!
//! A [`Lease`] closes its connection when dropped, also in the middle of a
//! checkout. Only [`Lease::give_back`] keeps it for the next session.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use mysql_async::prelude::Queryable;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::mysql_client::{BackendConn, BackendError, BackendManager, BackendOpts};

const WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const CREATE_TIMEOUT: Duration = Duration::from_secs(15);
const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// A connection checked out this recently skips the liveness ping. Its last
/// session ended with it working: reset on return, or a clean session's last
/// statement succeeded on it.
const RECENTLY_USED: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum PoolError {
    #[error("all connections of this env are in use")]
    Exhausted,
    #[error("no connection in {}s", CREATE_TIMEOUT.as_secs())]
    ConnectTimeout,
    #[error(transparent)]
    Backend(#[from] BackendError),
}

#[derive(Clone)]
pub struct BackendPool(Arc<Inner>);

struct Inner {
    manager: BackendManager,
    max_size: usize,
    /// One permit per [`Lease`], held from before its connection exists until
    /// after it is closed or idle. Served in order.
    permits: Arc<Semaphore>,
    /// Ordered by return: the last one was used most recently.
    idle: Mutex<Vec<Idle>>,
}

struct Idle {
    conn: BackendConn,
    /// When it was last checked out, not returned: a session may have kept it
    /// unused for long.
    used: Instant,
}

pub struct Status {
    pub max_size: usize,
    /// Idle, in use or being opened.
    pub size: usize,
    pub available: usize,
}

pub fn build_pool(opts: BackendOpts, max_size: u32) -> BackendPool {
    let max_size = max_size as usize;
    BackendPool(Arc::new(Inner {
        manager: BackendManager::new(opts),
        max_size,
        permits: Arc::new(Semaphore::new(max_size)),
        idle: Mutex::default(),
    }))
}

/// What a checkout does. The index is into the idle connections, oldest first.
#[derive(Debug, PartialEq)]
enum Choice {
    /// Use or move this one.
    Take(usize),
    Open,
}

/// Where an idle connection is, as far as a checkout cares.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// On the database the session wants.
    Wanted,
    /// Where a login lands, which is dear to get back to.
    Login,
    Elsewhere,
}

/// Wants none: a move costs as much as a login, so keep the connection for the
/// database it is on and open another while there is room. Wants a database:
/// a move is one round trip, so never open one while another is idle.
fn choose(idle: &[Place], wants_none: bool, room: bool) -> Choice {
    if let Some(i) = idle.iter().rposition(|p| *p == Place::Wanted) {
        return Choice::Take(i);
    }
    if idle.is_empty() || (wants_none && room) {
        return Choice::Open;
    }
    let elsewhere = idle.iter().position(|p| *p == Place::Elsewhere);
    Choice::Take(elsewhere.unwrap_or(0))
}

impl BackendPool {
    pub fn manager(&self) -> &BackendManager {
        &self.0.manager
    }

    pub fn max_size(&self) -> usize {
        self.0.max_size
    }

    pub fn status(&self) -> Status {
        let available = self.0.idle().len();
        Status {
            max_size: self.0.max_size,
            // A checkout holds its permit before it takes one of the idle ones.
            size: (available + self.0.leased()).min(self.0.max_size),
            available,
        }
    }

    /// Close the idle connections not used for `idle_timeout`; see
    /// [`crate::idle::should_retain`].
    pub fn reap_idle(&self, idle_timeout: Duration) -> usize {
        let mut idle = self.0.idle();
        let before = idle.len();
        idle.retain(|i| crate::idle::should_retain(i.used.elapsed(), idle_timeout));
        before - idle.len()
    }

    /// The env's pool was replaced: close what is idle, and what comes back.
    pub fn retire(&self) {
        self.0.manager.retired.store(true, Ordering::Relaxed);
        self.0.idle().clear();
    }

    /// A live connection for a session that starts on `want`, else on the env's
    /// database, else on none. It may still be on another: the caller moves it
    /// ([`BackendConn::start_on`], [`BackendManager::start_on_default`]).
    pub async fn checkout(&self, want: Option<&str>) -> Result<Lease, PoolError> {
        self.lease(want, None).await
    }

    /// `select`: what a new connection selects while it is being opened.
    async fn lease(&self, want: Option<&str>, select: Option<&str>) -> Result<Lease, PoolError> {
        let want = want.or(self.0.manager.default_database());
        let permit = timeout(WAIT_TIMEOUT, self.0.permits.clone().acquire_owned())
            .await
            .map_err(|_| PoolError::Exhausted)?
            .expect("the semaphore is never closed");
        let mut lease = Lease {
            conn: None,
            used: Instant::now(),
            pool: self.0.clone(),
            _permit: permit,
        };
        while let Some(idle) = self.0.take(want) {
            lease.conn = Some(idle.conn);
            if idle.used.elapsed() < RECENTLY_USED {
                // ponytail: one that died since (backend restart, KILL) fails
                // the session's first statement instead of being replaced here.
                return Ok(lease);
            }
            let conn = lease.conn.as_mut().expect("just set");
            if matches!(
                timeout(PING_TIMEOUT, conn.query_drop("SELECT 1")).await,
                Ok(Ok(()))
            ) {
                return Ok(lease);
            }
            lease.conn = None;
        }
        lease.conn = Some(
            timeout(CREATE_TIMEOUT, self.0.manager.create(select))
                .await
                .map_err(|_| PoolError::ConnectTimeout)??,
        );
        Ok(lease)
    }
}

impl Inner {
    fn idle(&self) -> MutexGuard<'_, Vec<Idle>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn leased(&self) -> usize {
        self.max_size - self.permits.available_permits()
    }

    /// The idle connection to use, or None to open one. The caller holds a
    /// permit, which [`Self::leased`] counts. So there is room if idle and
    /// leased ones fit, and if they do not, there is an idle one to take: the
    /// connections never exceed `max_size`.
    fn take(&self, want: Option<&str>) -> Option<Idle> {
        let mut idle = self.idle();
        let room = idle.len() + self.leased() <= self.max_size;
        let places: Vec<Place> = idle
            .iter()
            .map(|i| {
                if i.conn.is_on(want) {
                    Place::Wanted
                } else if i.conn.is_on(None) {
                    Place::Login
                } else {
                    Place::Elsewhere
                }
            })
            .collect();
        match choose(&places, want.is_none(), room) {
            Choice::Take(i) => Some(idle.remove(i)),
            Choice::Open => None,
        }
    }
}

/// A connection in use. Dropping it closes the connection.
pub struct Lease {
    // First: closed before the permit is released.
    conn: Option<BackendConn>,
    used: Instant,
    pool: Arc<Inner>,
    _permit: OwnedSemaphorePermit,
}

impl Lease {
    /// Keep the connection for another session. Only for one that was reset or
    /// found clean. A retired pool closes it.
    pub fn give_back(mut self) {
        let Some(conn) = self.conn.take() else { return };
        let pool = self.pool.clone();
        let mut idle = pool.idle();
        // Under the lock, as `retire` empties the list after setting this.
        if !pool.manager.retired.load(Ordering::Relaxed) {
            idle.push(Idle {
                conn,
                used: self.used,
            });
        }
        // Also under it, so that nobody counts this connection twice.
        drop(self);
    }
}

impl Deref for Lease {
    type Target = BackendConn;
    fn deref(&self) -> &BackendConn {
        self.conn.as_ref().expect("a lease handed out has one")
    }
}

impl DerefMut for Lease {
    fn deref_mut(&mut self) -> &mut BackendConn {
        self.conn.as_mut().expect("a lease handed out has one")
    }
}

/// The one connection of a client session, checked out on first use; see
/// [`crate::session_conn`], which is the same for Postgres.
pub struct SessionLease<'a> {
    pool: &'a BackendPool,
    lease: Option<Lease>,
    retired: bool,
}

impl<'a> SessionLease<'a> {
    pub fn new(pool: &'a BackendPool) -> Self {
        Self {
            pool,
            lease: None,
            retired: false,
        }
    }

    /// `want` chooses the connection at the first call only.
    pub async fn get(&mut self, want: Option<&str>) -> Result<&mut BackendConn, PoolError> {
        self.get_or_open(want, None).await
    }

    /// [`Self::get`] for a caller that then sends `USE start`: a new connection
    /// selects it with its first round trip. Not for the client's own `USE`,
    /// which would run twice.
    pub async fn get_on(&mut self, start: Option<&str>) -> Result<&mut BackendConn, PoolError> {
        self.get_or_open(start, start).await
    }

    async fn get_or_open(
        &mut self,
        want: Option<&str>,
        select: Option<&str>,
    ) -> Result<&mut BackendConn, PoolError> {
        if self.lease.is_none() {
            self.lease = Some(self.pool.lease(want, select).await?);
        }
        Ok(self.lease.as_mut().expect("just set"))
    }

    pub fn pool(&self) -> &'a BackendPool {
        self.pool
    }

    pub fn current(&mut self) -> Option<&mut BackendConn> {
        self.lease.as_deref_mut()
    }

    /// Close the connection; the next [`Self::get`] checks out another. Only
    /// while the session has no state on it.
    pub fn discard(&mut self) {
        self.lease = None;
    }

    /// Never hand this connection to another session: a cancel in flight may
    /// still reach it.
    pub fn retire(&mut self) {
        self.retired = true;
    }

    /// [`Lease::give_back`], unless retired.
    pub fn give_back(self) {
        if let Some(lease) = self.lease.filter(|_| !self.retired) {
            lease.give_back();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Place::{Elsewhere as E, Login as L, Wanted as W};

    #[test]
    fn a_session_gets_the_cheapest_connection() {
        for (none, room) in [(true, true), (true, false), (false, true), (false, false)] {
            assert_eq!(choose(&[], none, room), Choice::Open);
            // On it already: the most recently used one.
            assert_eq!(choose(&[W, E, W, E], none, room), Choice::Take(2));
        }
        // A database: move the least recently used, one that is on none last.
        for room in [true, false] {
            assert_eq!(choose(&[L, E, E], false, room), Choice::Take(1));
            assert_eq!(choose(&[L, L], false, room), Choice::Take(0));
        }
        // None: open another while there is room.
        assert_eq!(choose(&[E, E], true, true), Choice::Open);
        assert_eq!(choose(&[E, E], true, false), Choice::Take(0));
    }
}

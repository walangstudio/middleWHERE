//! One backend connection per client session, for Postgres. MySQL's is
//! [`crate::mysql_pool::SessionLease`], with the same rules.
//!
//! A client's `USE`, `SET`, `BEGIN`, temp tables and locks live on the backend
//! connection. Sharing pooled connections per statement leaked that state to
//! other clients and split transactions across connections. So a session pins
//! the connection it first checks out. A session that ends cleanly outside a
//! transaction has the engine reset the connection (COM_RESET_CONNECTION /
//! the parts of DISCARD ALL, then the lexer pins again) and hands it back with
//! [`SessionConn::return_to_pool`]; MySQL skips the reset when the session
//! left nothing to clear. Every other end, including a task aborted
//! mid-reset, drops it: detached from the pool and closed, never reused.

use deadpool::managed::{Manager, Object, Pool, PoolError};

pub struct SessionConn<'a, M: Manager> {
    pool: &'a Pool<M>,
    conn: Option<Object<M>>,
    retired: bool,
}

impl<'a, M: Manager> SessionConn<'a, M> {
    pub fn new(pool: &'a Pool<M>) -> Self {
        Self {
            pool,
            conn: None,
            retired: false,
        }
    }

    /// The session's connection, checked out from the pool on first use.
    pub async fn get(&mut self) -> Result<&mut M::Type, PoolError<M::Error>> {
        if self.conn.is_none() {
            self.conn = Some(self.pool.get().await?);
        }
        Ok(self.conn.as_mut().expect("just set"))
    }

    pub fn manager(&self) -> &'a M {
        self.pool.manager()
    }

    /// The connection, if the session has checked one out yet.
    pub fn current(&mut self) -> Option<&mut M::Type> {
        self.conn.as_deref_mut()
    }

    /// Close the connection; the next [`Self::get`] checks out another. Only
    /// while the session has no state on it.
    pub fn discard(&mut self) {
        if let Some(obj) = self.conn.take() {
            drop(Object::take(obj));
        }
    }

    pub fn max_size(&self) -> usize {
        self.pool.status().max_size
    }

    /// Never hand this connection to another session: something may still
    /// reach it that a reset cannot undo (a cancel in flight, a statement
    /// left prepared on the server).
    pub fn retire(&mut self) {
        self.retired = true;
    }

    /// Hand the connection to the next session. Only for one the engine has
    /// reset or found clean: until this runs, dropping the session closes it. A
    /// retired connection is closed instead. `pool_retired` is asked once the
    /// connection is back: a pool retired meanwhile (on another thread) drops
    /// its idle connections, this one included.
    pub fn return_to_pool(mut self, pool_retired: impl Fn() -> bool) {
        if !self.retired {
            drop(self.conn.take());
            if pool_retired() {
                self.pool.retain(|_, _| false);
            }
        }
    }
}

impl<M: Manager> Drop for SessionConn<'_, M> {
    fn drop(&mut self) {
        self.discard();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadpool::managed::{Metrics, RecycleResult};
    use std::sync::atomic::{AtomicU32, Ordering};

    struct Counter(AtomicU32);

    impl Manager for Counter {
        type Type = u32;
        type Error = std::convert::Infallible;
        async fn create(&self) -> Result<u32, Self::Error> {
            Ok(self.0.fetch_add(1, Ordering::SeqCst))
        }
        async fn recycle(&self, _: &mut u32, _: &Metrics) -> RecycleResult<Self::Error> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn session_reuses_its_conn_and_never_returns_it_to_the_pool() {
        let pool = Pool::builder(Counter(AtomicU32::new(0)))
            .max_size(1)
            .build()
            .unwrap();
        {
            let mut a = SessionConn::new(&pool);
            assert_eq!(*a.get().await.unwrap(), 0);
            assert_eq!(*a.get().await.unwrap(), 0, "same conn within a session");
        }
        // The slot is free again (max_size 1), and the next session gets a
        // brand-new connection, not session A's.
        let mut b = SessionConn::new(&pool);
        assert_eq!(*b.get().await.unwrap(), 1);
        assert_eq!(pool.status().size, 1);
        b.return_to_pool(|| false);
        let mut c = SessionConn::new(&pool);
        assert_eq!(*c.get().await.unwrap(), 1, "a returned conn is reused");
        c.retire();
        c.return_to_pool(|| false);
        let mut d = SessionConn::new(&pool);
        assert_eq!(*d.get().await.unwrap(), 2, "a retired conn is closed");
        d.return_to_pool(|| true);
        assert_eq!(
            pool.status().size,
            0,
            "a pool retired meanwhile keeps nothing"
        );
    }
}

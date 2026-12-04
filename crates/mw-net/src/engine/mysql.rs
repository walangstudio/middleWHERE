//! MySQL engine: thin adapter over the existing, unchanged protocol modules.
//!
//! Behavior is byte-identical to the pre-seam daemon — `accept` calls the
//! same [`crate::mysql_server::handshake`], `serve` the same
//! [`crate::router::serve_session`] with its concrete `mysql_async` row path.
//! The trait only relocates the *call sites*, never the protocol logic.

use tokio::net::TcpStream;

use mw_core::config::{ClientAuth, EngineKind, Policy};

use crate::engine::{Backend, BackendOpts, Engine, EngineError, Session};
use crate::mysql_client::{build_pool, BackendPool};
use crate::mysql_server::handshake;
use crate::router::serve_session;

pub struct MySqlEngine;

impl MySqlEngine {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MySqlEngine {
    fn default() -> Self {
        Self::new()
    }
}

pub struct MySqlBackend(pub BackendPool);

impl Backend for MySqlBackend {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn reap_idle(&self, idle_timeout: std::time::Duration) -> usize {
        self.0
            .retain(|_, m| crate::idle::should_retain(m.last_used(), idle_timeout))
            .removed
            .len()
    }

    fn status(&self) -> crate::engine::PoolStatus {
        let s = self.0.status();
        crate::engine::PoolStatus {
            max: s.max_size,
            open: s.size,
            idle: s.available,
            last_error: self.0.manager().last_error.get(),
        }
    }

    fn retire(&self) {
        self.0
            .manager()
            .retired
            .store(true, std::sync::atomic::Ordering::Relaxed);
        // The ones idle in it now would hold their logins until the reaper,
        // which no longer sees this pool.
        self.0.retain(|_, _| false);
    }
}

#[async_trait::async_trait]
impl Engine for MySqlEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::MySql
    }

    async fn accept(
        &self,
        stream: &mut TcpStream,
        env_name: &str,
        auth: &ClientAuth,
        conn_id: u32,
    ) -> Result<Session, EngineError> {
        match handshake(stream, env_name, auth, conn_id).await {
            Ok(s) => Ok(Session {
                env_name: s.env_name,
                client_username_seen: s.client_username_seen,
                database: s.database,
                settings: Vec::new(),
            }),
            // handshake already wrote the ERR packet; mirror the old daemon's
            // swallow-and-close behavior.
            Err(_) => Err(EngineError::Auth),
        }
    }

    async fn build_backend(
        &self,
        opts: BackendOpts,
        max_size: u32,
    ) -> Result<Box<dyn Backend>, EngineError> {
        Ok(Box::new(MySqlBackend(build_pool(opts, max_size))))
    }

    async fn probe(&self, backend: &dyn Backend) -> Result<(), EngineError> {
        let be = backend
            .as_any()
            .downcast_ref::<MySqlBackend>()
            .ok_or(EngineError::Unsupported)?;
        // Checking out one connection forces `BackendManager::create`, i.e. a
        // real `mysql_async` dial + auth. Dropped immediately on success.
        let _conn =
            be.0.get()
                .await
                .map_err(|e| EngineError::Backend(crate::engine::root_cause(&e)))?;
        Ok(())
    }

    async fn serve(
        &self,
        stream: &mut TcpStream,
        session: &Session,
        backend: &dyn Backend,
        policy: &Policy,
        limits: crate::idle::SessionLimits,
    ) -> Result<(), EngineError> {
        let be = backend
            .as_any()
            .downcast_ref::<MySqlBackend>()
            .ok_or(EngineError::Unsupported)?;
        serve_session(
            stream,
            &session.env_name,
            &session.client_username_seen,
            &be.0,
            policy,
            limits,
            session.database.as_deref(),
        )
        .await
        .map_err(|e| EngineError::Other(e.to_string()))
    }
}

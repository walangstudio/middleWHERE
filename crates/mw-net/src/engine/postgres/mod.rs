//! PostgreSQL engine: v3 wire protocol front, tokio-postgres backend.

mod binary;
mod client;
mod proto;
mod server;

use tokio::net::TcpStream;

use mw_core::config::{AuthSet, EngineKind, Policy};

use crate::engine::{Backend, BackendOpts, Engine, EngineError, Session};
use client::{build_pg_pool, PgPool};

pub struct PgEngine;

impl PgEngine {
    pub fn new() -> Self {
        Self
    }
}

impl Default for PgEngine {
    fn default() -> Self {
        Self::new()
    }
}

pub struct PgBackend(pub PgPool);

impl Backend for PgBackend {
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
impl Engine for PgEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::Postgres
    }

    async fn accept(
        &self,
        stream: &mut TcpStream,
        env_name: &str,
        auth: &AuthSet,
        _conn_id: u32,
    ) -> Result<Session, EngineError> {
        let s = server::handshake(stream, env_name, auth).await?;
        Ok(Session {
            env_name: env_name.to_string(),
            client_username_seen: s.user_seen,
            database: s.database,
            settings: s.settings,
            client: s.client,
            matched: s.matched,
        })
    }

    async fn build_backend(
        &self,
        opts: BackendOpts,
        max_size: u32,
    ) -> Result<Box<dyn Backend>, EngineError> {
        Ok(Box::new(PgBackend(build_pg_pool(opts, max_size))))
    }

    async fn probe(&self, backend: &dyn Backend) -> Result<(), EngineError> {
        let be = backend
            .as_any()
            .downcast_ref::<PgBackend>()
            .ok_or(EngineError::Unsupported)?;
        // Forces `PgManager::create` (a real tokio-postgres startup + auth).
        // The pooled `Client` and its spawned connection task drop on return.
        let _client =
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
            .downcast_ref::<PgBackend>()
            .ok_or(EngineError::Unsupported)?;
        server::serve(
            stream,
            &session.env_name,
            &session.audit_client(),
            &session.settings,
            &be.0,
            policy,
            limits,
        )
        .await
    }
}

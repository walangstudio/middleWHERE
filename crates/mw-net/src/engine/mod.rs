//! Engine abstraction seam.
//!
//! One `&'static dyn Engine` per backend kind, selected per env by
//! [`EngineKind`]. The daemon names no concrete engine type: it looks one up
//! via [`engine_for`] and drives `accept` -> `serve` against it. MySQL wraps
//! the existing concrete protocol code unchanged (byte-identical); other
//! engines bring their own server/client modules.

use std::any::Any;
use std::time::Duration;

use tokio::net::TcpStream;

use mw_core::config::{AuthSet, ClientAuth, EngineKind, Policy};

pub use crate::mysql_client::BackendOpts;

pub mod mssql;
pub mod mysql;
pub mod postgres;

/// Post-auth connection metadata, engine-neutral.
#[derive(Debug, Clone)]
pub struct Session {
    pub env_name: String,
    pub client_username_seen: String,
    pub database: Option<String>,
    /// Session settings the client asked for at startup (Postgres
    /// `TimeZone`, `DateStyle`, ...), applied through the SET firewall.
    pub settings: Vec<(String, String)>,
    /// The `grant --to` label of the token used; `None` for the unnamed one.
    pub client: Option<String>,
    /// That token's verification material, to recheck it is still current.
    pub matched: ClientAuth,
}

impl Session {
    /// Who the audit log names.
    pub fn audit_client(&self) -> mw_core::audit::Client {
        mw_core::audit::Client {
            user: self.client_username_seen.clone(),
            label: self.client.clone(),
        }
    }
}

/// The innermost cause of an error. For a failed backend login that's the
/// server's own words ("password authentication failed for user ..."), not
/// the pool's "error occurred while creating a new object".
pub(crate) fn root_cause(e: &dyn std::error::Error) -> String {
    let mut e = e;
    while let Some(next) = e.source() {
        e = next;
    }
    e.to_string()
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// Handshake/auth failed. The engine has already written its protocol's
    /// native error frame; the caller just drops the socket.
    #[error("authentication failed")]
    Auth,
    #[error("engine not supported in this build")]
    Unsupported,
    #[error("backend: {0}")]
    Backend(String),
    /// Ended by [`crate::idle::Stop`], with nothing left running.
    #[error("the env's policy was tightened")]
    Stopped,
    #[error("{0}")]
    Other(String),
}

/// A snapshot of an env's backend pool for `mwsqlctl status`.
#[derive(Debug, Default)]
pub struct PoolStatus {
    pub max: usize,
    pub open: usize,
    pub idle: usize,
    /// The last failed backend connect: when, and why.
    pub last_error: Option<(std::time::SystemTime, String)>,
}

/// The last failed backend connect, kept by a pool manager for status.
#[derive(Debug, Default)]
pub struct LastError(std::sync::Mutex<Option<(std::time::SystemTime, String)>>);

impl LastError {
    pub fn record(&self, e: &dyn std::fmt::Display) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((std::time::SystemTime::now(), e.to_string()));
    }
    pub fn get(&self) -> Option<(std::time::SystemTime, String)> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

/// Per-env backend connection source. Concrete pools stay engine-typed inside
/// the impl; only `&dyn Backend` crosses into the daemon. Engines recover
/// their concrete type via `as_any` so MySQL keeps its zero-recode fast path.
pub trait Backend: Send + Sync {
    fn as_any(&self) -> &dyn Any;

    /// Close pooled backend connections idle longer than `idle_timeout`,
    /// returning how many were closed and released back to the server. Only
    /// touches connections currently sitting idle in the pool, so an in-flight
    /// query is never interrupted. Engines without a poolable backend (or with
    /// a zero timeout) return 0.
    fn reap_idle(&self, _idle_timeout: Duration) -> usize {
        0
    }

    fn status(&self) -> PoolStatus {
        PoolStatus::default()
    }

    /// This pool was replaced (new settings, password or pin): sessions still
    /// on it close their connections instead of returning them to it.
    fn retire(&self) {}
}

#[async_trait::async_trait]
pub trait Engine: Send + Sync + 'static {
    fn kind(&self) -> EngineKind;

    /// Front-side handshake + auth termination. On failure the engine has
    /// already emitted its native error frame and returns [`EngineError`].
    async fn accept(
        &self,
        stream: &mut TcpStream,
        env_name: &str,
        auth: &AuthSet,
        conn_id: u32,
    ) -> Result<Session, EngineError>;

    /// Build the per-env backend pool. Off the hot path (once per env).
    async fn build_backend(
        &self,
        opts: BackendOpts,
        max_size: u32,
    ) -> Result<Box<dyn Backend>, EngineError>;

    /// Force one real connect+auth handshake against the backend, then release
    /// it. The pool is lazy — `build_backend` opens nothing — so this is what
    /// actually proves the credential / host / bastion path works. Off the hot
    /// path; used only by `mwsqld test`. The error's `Display` carries the
    /// underlying reason (auth denied, connection refused, timeout).
    async fn probe(&self, backend: &dyn Backend) -> Result<(), EngineError>;

    /// Post-auth command loop in this engine's wire protocol. Firewalls each
    /// statement, forwards allowed ones, streams results back. Returns when
    /// the client disconnects.
    async fn serve(
        &self,
        stream: &mut TcpStream,
        session: &Session,
        backend: &dyn Backend,
        policy: &Policy,
        limits: crate::idle::SessionLimits,
    ) -> Result<(), EngineError>;
}

/// Process-wide registry. Engines are zero-sized; one instance each.
pub fn engine_for(kind: EngineKind) -> &'static dyn Engine {
    use std::sync::OnceLock;
    static MYSQL: OnceLock<mysql::MySqlEngine> = OnceLock::new();
    static PG: OnceLock<postgres::PgEngine> = OnceLock::new();
    static MSSQL: OnceLock<mssql::MsSqlEngine> = OnceLock::new();
    match kind {
        EngineKind::MySql => MYSQL.get_or_init(mysql::MySqlEngine::new),
        EngineKind::Postgres => PG.get_or_init(postgres::PgEngine::new),
        EngineKind::MsSql => MSSQL.get_or_init(mssql::MsSqlEngine::new),
    }
}

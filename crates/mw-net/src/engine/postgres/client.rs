//! Backend Postgres client: deadpool-managed `tokio_postgres::Client` per env.
//! Mirrors `mysql_client` 1:1; the one structural difference is that
//! tokio-postgres yields a separate connection task we must spawn to drive
//! the protocol.

use std::time::Duration;

use deadpool::managed::{Manager, Metrics, Pool, RecycleError, RecycleResult};
use tokio_postgres::{Client, NoTls};

use crate::engine::BackendOpts;

#[derive(Debug, thiserror::Error)]
pub enum PgBackendError {
    #[error("postgres backend: {0}")]
    Pg(#[from] tokio_postgres::Error),
    #[error("postgres backend not reusable: {0}")]
    NotReusable(&'static str),
}

pub struct PgManager {
    opts: BackendOpts,
    pub last_error: crate::engine::LastError,
    /// Set when the env's pool is replaced; see [`crate::engine::Backend::retire`].
    pub retired: std::sync::atomic::AtomicBool,
}

impl PgManager {
    pub fn new(opts: BackendOpts) -> Self {
        Self {
            opts,
            last_error: Default::default(),
            retired: Default::default(),
        }
    }

    fn config(&self) -> tokio_postgres::Config {
        let mut c = tokio_postgres::Config::new();
        c.host(&self.opts.host)
            .port(self.opts.port)
            .user(&self.opts.user)
            .password(self.opts.password.expose());
        if let Some(db) = &self.opts.database {
            c.dbname(db);
        }
        c
    }
}

impl Manager for PgManager {
    type Type = Client;
    type Error = PgBackendError;

    async fn create(&self) -> Result<Client, PgBackendError> {
        let client = self.connect().await;
        if let Err(e) = &client {
            self.last_error.record(e);
        }
        client
    }

    async fn recycle(&self, client: &mut Client, _: &Metrics) -> RecycleResult<PgBackendError> {
        client
            .simple_query("SELECT 1")
            .await
            .map(|_| ())
            .map_err(|e| RecycleError::Backend(PgBackendError::Pg(e)))
    }
}

impl PgManager {
    async fn connect(&self) -> Result<Client, PgBackendError> {
        let (client, conn) = self.config().connect(NoTls).await?;
        // The connection object owns the socket; it must be polled for the
        // client to make progress. Drop = disconnect, which is what we want
        // when the pooled Client is evicted.
        tokio::spawn(async move {
            let _ = conn.await;
        });
        // The firewall parses string literals the standard way; a backend with
        // backslash escapes in plain strings would see different statement
        // boundaries. A SET, not the `options` startup parameter, so it also
        // works behind poolers that reject `options`. Clients can't SET it
        // back: it's off the allowlist. (tokio-postgres already pins
        // client_encoding to UTF8 at startup.)
        // DateStyle too: the greeting advertises ISO, and binary results are
        // encoded from ISO text. Clients may still SET it for their session.
        self.pin_session(&client).await?;
        Ok(client)
    }

    /// [`BackendOpts::read_only`] makes the session's transactions read-only,
    /// should a write pass the firewall.
    async fn pin_session(&self, client: &Client) -> Result<(), tokio_postgres::Error> {
        let mut pin =
            "SET standard_conforming_strings = on; SET DateStyle = 'ISO, MDY'".to_string();
        if self.opts.read_only {
            pin += "; SET default_transaction_read_only = on";
        }
        client.batch_execute(&pin).await
    }

    /// Make a session's connection fit for the next session (outside a
    /// transaction only): DISCARD ALL without its DEALLOCATE ALL, which would
    /// also drop tokio-postgres's cached type-lookup statements and fail the
    /// next describe of a custom type. Clients cannot PREPARE (the firewall
    /// denies it); the proxy's own statements are closed when dropped. Then
    /// pin the lexer settings again: RESET ALL restored the server's.
    pub async fn reset_for_reuse(&self, client: &Client) -> Result<(), PgBackendError> {
        // Its own round trip, first: a transaction the proxy failed to track
        // must not reach the next session.
        client.batch_execute("ROLLBACK").await?;
        client
            .batch_execute(
                "CLOSE ALL; SET SESSION AUTHORIZATION DEFAULT; RESET ALL; UNLISTEN *; \
                 SELECT pg_advisory_unlock_all(); DISCARD PLANS; DISCARD TEMP; DISCARD SEQUENCES",
            )
            .await?;
        // A function the client may call can PREPARE through SQL (say, a
        // helper with dynamic SQL), and the statement keeps the client's
        // literals. DEALLOCATE ALL would also drop the driver's own type
        // lookups, so such a connection is closed instead.
        let rows = client
            .simple_query("SELECT 1 FROM pg_prepared_statements WHERE from_sql LIMIT 1")
            .await?;
        if rows
            .iter()
            .any(|m| matches!(m, tokio_postgres::SimpleQueryMessage::Row(_)))
        {
            return Err(PgBackendError::NotReusable(
                "a statement was prepared through SQL",
            ));
        }
        self.pin_session(client).await?;
        Ok(())
    }

    /// Cancel the statement running on `token`'s connection and wait until
    /// the server has acted on it: it closes the cancel connection after
    /// signalling the backend. tokio-postgres's own cancel returns once the
    /// request is sent, and one still in flight could cancel a later
    /// statement instead. It uses no backend session slot.
    pub async fn cancel(&self, token: &tokio_postgres::CancelToken) -> std::io::Result<()> {
        // A host that is a directory is a unix socket, as for the connection.
        #[cfg(unix)]
        if self.opts.host.starts_with('/') {
            let path = format!("{}/.s.PGSQL.{}", self.opts.host, self.opts.port);
            return send_cancel(tokio::net::UnixStream::connect(path).await?, token).await;
        }
        let s = tokio::net::TcpStream::connect((self.opts.host.as_str(), self.opts.port)).await?;
        send_cancel(s, token).await
    }
}

/// Send the CancelRequest, then wait for the server to close the stream: it
/// has acted on the cancel by then.
async fn send_cancel<S>(mut s: S, token: &tokio_postgres::CancelToken) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    token
        .cancel_query_raw(&mut s, NoTls)
        .await
        .map_err(std::io::Error::other)?;
    let mut eof = [0u8; 1];
    let _ = s.read(&mut eof).await;
    Ok(())
}

pub type PgPool = Pool<PgManager>;

pub fn build_pg_pool(opts: BackendOpts, max_size: u32) -> PgPool {
    Pool::builder(PgManager::new(opts))
        .max_size(max_size as usize)
        .runtime(deadpool::Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(30)))
        .create_timeout(Some(Duration::from_secs(15)))
        .recycle_timeout(Some(Duration::from_secs(5)))
        .build()
        .expect("pool build only fails on bad config")
}

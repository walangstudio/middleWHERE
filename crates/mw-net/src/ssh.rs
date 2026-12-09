//! Bastion SSH tunneling via russh.
//!
//! Architecture: one persistent `russh::client::Handle` per distinct
//! [`Bastion.name`] kept in a [`BastionRegistry`]. To reach a backend through
//! a bastion we don't try to inject an `AsyncRead+AsyncWrite` into
//! `mysql_async` (it doesn't expose one) — instead we run a tiny
//! local-port forwarder per (env, backend) tuple. The forwarder accepts on
//! `127.0.0.1:0`, opens a `direct-tcpip` channel through the russh session,
//! and `copy_bidirectional`-s bytes. The pool's `BackendOpts` is rewritten to
//! point at `127.0.0.1:<local_port>` so mysql_async is none the wiser.
//!
//! Host keys are pinned in the sealed config; an unpinned bastion is refused
//! unless the daemon runs with `--allow-tofu`. [`fetch_host_key`] reads a
//! server's key without logging in, so `mwsqlctl` can show it and pin it.
//!
//! Each bastion has one [`BastionSlot`]. A keepalive detects a silent drop
//! (sleep, VPN flap, NAT timeout) in about a minute. When the next tunneled
//! connection finds the session dead, the slot redials once, re-checking the
//! host key, while concurrent connections wait for that one dial. Failed dials
//! back off from 1s to 30s. A host key that is not pinned stops redialing
//! until the bastion is changed; rejected credentials retry after 5 minutes,
//! so repeated failures cannot lock a shared account.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::Engine;
use russh::client::{self, Handle};
use russh::keys::PublicKeyOrCertificate;
use sha2::{Digest, Sha256};
use tokio::io::copy_bidirectional;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use mw_core::config::{Bastion, BastionAuth, HostKeyFingerprint};

/// russh client Handler that enforces the env's pinned host-key list.
pub struct ClientHandler {
    pinned: Vec<HostKeyFingerprint>,
    /// When the pin list is empty: accept the key on first use (logged) only
    /// if true; otherwise refuse. Default posture is refuse — an unpinned
    /// bastion is a MitM path to the real DB password.
    allow_tofu: bool,
    /// Filled with the server's actual key after `check_server_key`.
    /// Useful for TOFU capture from `mwsqlctl bastion add --tofu`.
    pub captured: Arc<RwLock<Option<HostKeyFingerprint>>>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        presented: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Pins are raw host-key fingerprints; a host certificate is refused.
        let PublicKeyOrCertificate::PublicKey { key, .. } = presented else {
            warn!("bastion presented a host certificate; only pinned host keys are accepted");
            return Ok(false);
        };
        let blob = key.to_bytes().map_err(|_| russh::Error::Inconsistent)?;
        let digest = Sha256::digest(&blob);
        let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
        let algo = key.algorithm().to_string();
        let observed = HostKeyFingerprint {
            algo: algo.clone(),
            sha256_b64: b64.clone(),
        };
        *self.captured.write().await = Some(observed);

        if self.pinned.is_empty() {
            if self.allow_tofu {
                warn!(algo = %algo, sha256 = %b64,
                    "no pinned host keys — accepting on first use (--allow-tofu). \
                     Pin this fingerprint and drop the flag.");
                return Ok(true);
            }
            warn!(algo = %algo, sha256 = %b64,
                "no pinned host keys — REFUSING. Pin this fingerprint in the \
                 bastion config, or start the daemon with --allow-tofu to accept \
                 first-use (insecure).");
            return Ok(false);
        }
        // The hash covers the whole key blob, algorithm name included, so it
        // alone identifies the key; `algo` is a label (a pin pasted from
        // `ssh-keygen -l` may not name it). Padding varies by tool.
        let ok = self
            .pinned
            .iter()
            .any(|p| p.sha256_b64.trim_end_matches('=') == b64);
        if !ok {
            warn!(algo = %algo, sha256 = %b64,
                "host key did NOT match any pinned fingerprint — refusing");
        }
        Ok(ok)
    }
}

fn read_private_key(pem: &str, passphrase: Option<&str>) -> Result<russh::keys::PrivateKey> {
    russh::keys::decode_secret_key(pem, passphrase).map_err(|e| match (&e, passphrase) {
        (russh::keys::Error::KeyIsEncrypted, None) => {
            anyhow!("the private key is encrypted: give its passphrase")
        }
        _ => anyhow!(
            "not a usable private key, or the passphrase is wrong ({e}). Use an OpenSSH or PEM private key, not the .pub file"
        ),
    })
}

/// Check that a private key reads with this passphrase, without connecting.
pub fn check_private_key(pem: &str, passphrase: Option<&str>) -> Result<()> {
    read_private_key(pem, passphrase).map(|_| ())
}

/// The SSH server's host key fingerprint, read during key exchange without
/// authenticating, so an operator can check it and pin it (trust on first
/// use). The connection is refused right after the key is seen.
pub async fn fetch_host_key(host: &str, port: u16) -> Result<HostKeyFingerprint> {
    let captured = Arc::new(RwLock::new(None));
    let handler = ClientHandler {
        pinned: Vec::new(),
        allow_tofu: false,
        captured: captured.clone(),
    };
    let connect = client::connect(Arc::new(client::Config::default()), (host, port), handler);
    // Refusing the key ends the handshake with an error; that is expected.
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(15), connect).await;
    let seen = captured.read().await.clone();
    match (seen, outcome) {
        (Some(fp), _) => Ok(fp),
        (None, Err(_)) => Err(anyhow!("no SSH answer from {host}:{port} within 15s")),
        (None, Ok(Err(e))) => Err(anyhow!(e).context(format!("ssh connect {host}:{port}"))),
        (None, Ok(Ok(_))) => Err(anyhow!("{host}:{port} sent no host key")),
    }
}

/// One authenticated SSH session.
pub struct BastionSession {
    handle: Handle<ClientHandler>,
    pub captured_fingerprint: Option<HostKeyFingerprint>,
}

impl BastionSession {
    /// `first_key` pins an unpinned bastion to the key its first session
    /// presented, so a redial never re-trusts whatever answers.
    pub async fn open(
        b: &Bastion,
        allow_tofu: bool,
        first_key: Option<&HostKeyFingerprint>,
    ) -> Result<Self> {
        let config = Arc::new(client::Config {
            keepalive_interval: Some(KEEPALIVE_INTERVAL),
            keepalive_max: KEEPALIVE_MAX,
            // Every channel shares this socket: Nagle delays one session's
            // small packets behind another's.
            nodelay: true,
            // At most this much per round trip. russh's 2 MiB halves the speed
            // of a large result at 280 ms. It buffers 100 packets either way.
            window_size: 8 * 1024 * 1024,
            ..Default::default()
        });
        let captured = Arc::new(RwLock::new(None));
        let pinned = match (b.pinned_host_keys.is_empty(), first_key) {
            (true, Some(k)) => vec![k.clone()],
            _ => b.pinned_host_keys.clone(),
        };
        let handler = ClientHandler {
            pinned,
            allow_tofu,
            captured: captured.clone(),
        };

        let dial = async {
            let mut handle = match client::connect(config, (b.host.as_str(), b.port), handler).await
            {
                Err(russh::Error::UnknownKey) => {
                    return Err(anyhow!(Rejected {
                        msg: format!(
                            "bastion {}:{} presented a host key that is not pinned",
                            b.host, b.port
                        ),
                        latch: true,
                    }))
                }
                r => r.with_context(|| format!("ssh connect {}:{}", b.host, b.port))?,
            };
            let authed = match &b.auth {
                BastionAuth::Password { password } => {
                    handle
                        .authenticate_password(b.ssh_user.clone(), password.expose())
                        .await?
                }
                BastionAuth::Key {
                    private_key_pem,
                    passphrase,
                } => {
                    let pem = std::str::from_utf8(private_key_pem.expose())
                        .context("the bastion private key is not PEM/OpenSSH text")?;
                    let key = read_private_key(pem, passphrase.as_ref().map(|p| p.expose()))?;
                    // RSA keys sign with the strongest hash the server
                    // accepts; other key types ignore it.
                    let hash = handle.best_supported_rsa_hash().await?.flatten();
                    handle
                        .authenticate_publickey(
                            b.ssh_user.clone(),
                            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                        )
                        .await?
                }
            };
            if !authed.success() {
                return Err(anyhow!(Rejected {
                    msg: format!("ssh auth failed for {}@{}", b.ssh_user, b.host),
                    latch: false,
                }));
            }
            Ok(handle)
        };
        // One bound for connect, key exchange and auth: the slot's lock is
        // held for the whole dial.
        let handle = tokio::time::timeout(DIAL_TIMEOUT, dial)
            .await
            .map_err(|_| anyhow!("ssh dial to {}:{} timed out", b.host, b.port))??;
        info!(host = %b.host, port = b.port, user = %b.ssh_user, "bastion session open");

        let fp = captured.read().await.clone();
        Ok(Self {
            handle,
            captured_fingerprint: fp,
        })
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    pub async fn open_direct_tcpip(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<russh::Channel<client::Msg>> {
        let ch = self
            .handle
            .channel_open_direct_tcpip(target_host, target_port as u32, "127.0.0.1", 0)
            .await
            .with_context(|| format!("direct-tcpip {}:{}", target_host, target_port))?;
        Ok(ch)
    }
}

/// Keepalive after this much silence; the session is dropped once
/// [`KEEPALIVE_MAX`] go unanswered, so a dead link is noticed in about 60s.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEPALIVE_MAX: usize = 3;
/// Bounds a TCP connect + key exchange + auth, and a channel open: until the
/// keepalive notices, a dead link otherwise hangs each one indefinitely.
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Retry after rejected credentials: rare enough not to lock a shared
/// account, soon enough that a passing LDAP/PAM outage heals on its own.
const AUTH_RETRY: Duration = Duration::from_secs(300);

/// A dial the bastion refused. A host key that is not pinned latches (no
/// redial until the bastion is changed: retrying cannot make the key right,
/// and it may be an attacker); rejected credentials retry after
/// [`AUTH_RETRY`].
#[derive(Debug)]
struct Rejected {
    msg: String,
    latch: bool,
}

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Rejected {}

/// Whether a dial failed because the bastion's host key is not pinned. Unlike
/// a bastion that is down, that does not heal by itself: the env stops.
pub fn is_host_key_rejection(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Rejected>().is_some_and(|r| r.latch)
}

/// No dial: the slot is waiting out a backoff after a failed one.
#[derive(Debug)]
struct BackingOff;

impl std::fmt::Display for BackingOff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("backing off after a failed dial")
    }
}

impl std::error::Error for BackingOff {}

/// One bastion's shared SSH session, redialed in place when it dies.
pub struct BastionSlot {
    bastion: Bastion,
    allow_tofu: bool,
    /// Set by [`BastionRegistry::evict`]: the bastion was removed or re-pinned,
    /// so forwards built from the old config must never redial with it.
    /// Outside the lock so evict never waits on a dial.
    retired: AtomicBool,
    dials: AtomicUsize,
    state: RwLock<SlotState>,
}

#[derive(Default)]
struct SlotState {
    session: Option<Arc<BastionSession>>,
    /// The host key the first session presented, required on every redial
    /// of an unpinned bastion.
    first_key: Option<HostKeyFingerprint>,
    /// No dial before this instant (backoff after a failed one).
    not_before: Option<Instant>,
    delay: Duration,
    /// Set after a latching [`Rejected`] dial: no redial until the bastion
    /// changes.
    rejected: Option<String>,
    /// Why the last dial failed, for status; cleared by a successful one.
    last_error: Option<String>,
}

impl BastionSlot {
    fn new(bastion: Bastion, allow_tofu: bool) -> Self {
        Self {
            bastion,
            allow_tofu,
            retired: AtomicBool::new(false),
            dials: AtomicUsize::new(0),
            state: RwLock::new(SlotState::default()),
        }
    }

    /// One line for `mwsqlctl status`. Never waits: a slot locked by a dial
    /// in progress reports "dialing".
    pub fn status(&self) -> String {
        if self.retired.load(Ordering::Acquire) {
            return "retired (configuration changed)".into();
        }
        let Ok(st) = self.state.try_read() else {
            return "dialing".into();
        };
        let dials = self.dials();
        if let Some(why) = &st.rejected {
            return format!("refused: {why}; not retrying until the bastion is changed");
        }
        if st.session.as_ref().is_some_and(|s| !s.is_closed()) {
            return format!("up (dials: {dials})");
        }
        let why = st.last_error.as_deref().unwrap_or("no error recorded");
        match st.not_before {
            Some(t) if t > Instant::now() => format!(
                "down, next dial in {}s: {why}",
                (t - Instant::now()).as_secs().max(1)
            ),
            _ if dials == 0 => "not dialed yet".into(),
            _ => format!("down, dials on the next connection: {why}"),
        }
    }

    /// How many SSH dials this slot has attempted.
    pub fn dials(&self) -> usize {
        self.dials.load(Ordering::Relaxed)
    }

    /// The live session, redialing once if it is gone. Concurrent callers wait
    /// for a single dial and share its result.
    pub async fn session(&self) -> Result<Arc<BastionSession>> {
        // A retired slot opens nothing new, not even over a session that is
        // still up: the operator re-pinned or removed this bastion. Channels
        // already open stay up until their connections end.
        if self.retired.load(Ordering::Acquire) {
            return Err(anyhow!(
                "bastion configuration changed; this tunnel is retired"
            ));
        }
        if let Some(s) = self.state.read().await.session.as_ref() {
            if !s.is_closed() {
                return Ok(s.clone());
            }
        }
        let mut st = self.state.write().await;
        if let Some(s) = st.session.as_ref() {
            if !s.is_closed() {
                return Ok(s.clone());
            }
        }
        if self.retired.load(Ordering::Acquire) {
            return Err(anyhow!(
                "bastion configuration changed; this tunnel is retired"
            ));
        }
        if let Some(why) = &st.rejected {
            return Err(anyhow!(Rejected {
                msg: format!("{why}; not retrying until the bastion is changed"),
                latch: true,
            }));
        }
        if let Some(t) = st.not_before {
            let now = Instant::now();
            if now < t {
                return Err(anyhow!(BackingOff)).context(anyhow!(
                    "bastion {}:{} unavailable after a failed dial; next attempt in {}s",
                    self.bastion.host,
                    self.bastion.port,
                    (t - now).as_secs().max(1)
                ));
            }
        }
        self.dials.fetch_add(1, Ordering::Relaxed);
        let opened =
            BastionSession::open(&self.bastion, self.allow_tofu, st.first_key.as_ref()).await;
        match opened {
            Ok(s) => {
                // An evict that landed mid-dial wins: drop the new session.
                if self.retired.load(Ordering::Acquire) {
                    return Err(anyhow!(
                        "bastion configuration changed; this tunnel is retired"
                    ));
                }
                if st.first_key.is_none() {
                    st.first_key = s.captured_fingerprint.clone();
                }
                st.not_before = None;
                st.delay = Duration::ZERO;
                st.last_error = None;
                let s = Arc::new(s);
                st.session = Some(s.clone());
                Ok(s)
            }
            Err(e) => {
                st.session = None;
                st.last_error = Some(format!("{e:#}"));
                match e.downcast_ref::<Rejected>() {
                    Some(r) if r.latch => st.rejected = Some(r.msg.clone()),
                    Some(_) => st.not_before = Some(Instant::now() + AUTH_RETRY),
                    None => {
                        st.delay = (st.delay * 2).clamp(BACKOFF_START, BACKOFF_MAX);
                        st.not_before = Some(Instant::now() + st.delay);
                    }
                }
                Err(e)
            }
        }
    }

    /// Drop `dead` so the next [`Self::session`] redials, unless another
    /// caller already replaced it.
    async fn discard(&self, dead: &Arc<BastionSession>) {
        let mut st = self.state.write().await;
        if st.session.as_ref().is_some_and(|s| Arc::ptr_eq(s, dead)) {
            st.session = None;
        }
    }

    /// Open a `direct-tcpip` channel, redialing the bastion once if its
    /// session is dead. A channel the bastion refuses (backend down) is the
    /// backend's failure, not the session's: no redial, so one env's dead
    /// backend never makes every connect redial the shared bastion.
    pub async fn open_channel(&self, host: &str, port: u16) -> Result<russh::Channel<client::Msg>> {
        let mut redialed = false;
        loop {
            let session = self.session().await?;
            match tokio::time::timeout(CHANNEL_OPEN_TIMEOUT, session.open_direct_tcpip(host, port))
                .await
            {
                Ok(Ok(ch)) => return Ok(ch),
                // A failure on a live session is this channel's, not the
                // session's: a refused or never-answered channel is the
                // backend's, and dropping the session would cut every tunnel
                // on it. Only a closed session is redialed.
                outcome if !session.is_closed() => {
                    return Err(match outcome {
                        Ok(Err(e)) => e,
                        _ => anyhow!("channel to {host}:{port} timed out"),
                    })
                }
                outcome => {
                    let why = match outcome {
                        Ok(Err(e)) => e.to_string(),
                        _ => "channel open timed out".to_string(),
                    };
                    warn!(host = %self.bastion.host, err = %why, "bastion session dead");
                    self.discard(&session).await;
                    if redialed {
                        return Err(anyhow!(why));
                    }
                    redialed = true;
                }
            }
        }
    }
}

/// Registry of bastion slots keyed by `Bastion.name`. Sessions are opened
/// lazily on first need and shared across envs that reference the same
/// bastion.
#[derive(Default, Clone)]
pub struct BastionRegistry {
    inner: Arc<RwLock<HashMap<String, Arc<BastionSlot>>>>,
}

impl BastionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// The bastion's slot, with a live session dialed now if needed. A slot
    /// waiting out a backoff is returned without one: it redials on the next
    /// tunneled connection, so a sibling env's failed dial a moment ago must
    /// not fail this one's setup. Any other dial failure is returned.
    pub async fn get_or_open(
        &self,
        name: &str,
        bastion: &Bastion,
        allow_tofu: bool,
    ) -> Result<Arc<BastionSlot>> {
        let slot = self.slot(name, bastion, allow_tofu).await;
        match slot.session().await {
            Err(e) if !e.is::<BackingOff>() => Err(e),
            _ => Ok(slot),
        }
    }

    /// The status line of `name`'s slot, if one exists.
    pub async fn status(&self, name: &str) -> Option<String> {
        self.inner.read().await.get(name).map(|s| s.status())
    }

    /// The bastion's slot without dialing: its first tunneled connection
    /// dials. An env whose bastion is down still serves, and heals when the
    /// bastion comes back.
    pub async fn slot(&self, name: &str, bastion: &Bastion, allow_tofu: bool) -> Arc<BastionSlot> {
        self.inner
            .write()
            .await
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(BastionSlot::new(bastion.clone(), allow_tofu)))
            .clone()
    }

    /// Forget the slot for `name` so the next [`Self::get_or_open`] starts a
    /// fresh one, re-authenticating and re-checking the host-key pin. Called
    /// on bastion removal and fingerprint re-pin. The old slot is marked
    /// retired so forwards still holding it can never redial under the old
    /// config. Its live session is left alone: in-flight connections finish on
    /// it, new ones get the re-checked tunnel. Never waits on a dial or a
    /// tunneled connection. Returns whether a slot was cached.
    pub async fn evict(&self, name: &str) -> bool {
        match self.inner.write().await.remove(name) {
            Some(slot) => {
                slot.retired.store(true, Ordering::Release);
                true
            }
            None => false,
        }
    }
}

/// One local-port forwarder. `local_port` is the address the backend pool
/// should connect to; the task copies bytes between that local socket and
/// a freshly-opened `direct-tcpip` channel for each accepted connection.
///
/// Dropping a `LocalForward` ABORTS its accept task (see the `Drop` impl): a bare
/// `JoinHandle` only detaches on drop, which would leave the 127.0.0.1 listener
/// (and, via the captured bastion slot, the SSH tunnel) running forever
/// after a live `env rm` / credential-or-bastion rotate / probe teardown.
pub struct LocalForward {
    pub local_port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for LocalForward {
    fn drop(&mut self) {
        // Stop the accept loop so the local listener is released and no new
        // tunnels are opened through the bastion once this forward is discarded.
        self.task.abort();
    }
}

/// Bind a local listener on 127.0.0.1:0 and start forwarding accepted conns
/// through `slot`'s SSH session to `(target_host, target_port)`. Only this
/// daemon's own: see [`crate::local_peer`].
pub async fn start_local_forward(
    slot: Arc<BastionSlot>,
    target_host: String,
    target_port: u16,
) -> Result<LocalForward> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        loop {
            let (mut client_sock, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    warn!(err = %e, "forwarder accept failed; exiting loop");
                    return;
                }
            };
            match crate::local_peer::is_ours(&client_sock) {
                Ok(true) => {}
                Ok(false) => {
                    warn!(%peer, "refused a connection to the tunnel: not this daemon's");
                    continue;
                }
                Err(e) => {
                    warn!(%peer, err = %e, "refused a connection to the tunnel: owner unknown");
                    continue;
                }
            }
            let slot = slot.clone();
            let target_host = target_host.clone();
            tokio::spawn(async move {
                let ch = match slot.open_channel(&target_host, target_port).await {
                    Ok(c) => c,
                    Err(e) => {
                        warn!(err = %e, "direct-tcpip open failed");
                        return;
                    }
                };
                let mut server_stream = ch.into_stream();
                if let Err(e) = copy_bidirectional(&mut client_sock, &mut server_stream).await {
                    debug!(err = %e, "tunnel closed");
                }
            });
        }
    });
    Ok(LocalForward { local_port, task })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::secret::SecretStr;

    fn unreachable_bastion() -> Bastion {
        Bastion {
            host: "127.0.0.1".into(),
            // Port 1: nothing listens there; connect fails fast.
            port: 1,
            ssh_user: "u".into(),
            auth: BastionAuth::Password {
                password: SecretStr::new("p"),
            },
            pinned_host_keys: Vec::new(),
        }
    }

    #[tokio::test]
    async fn evict_removes_slot_and_retires_it() {
        let reg = BastionRegistry::new();
        assert!(!reg.evict("nope").await, "unknown name is a no-op");

        assert!(reg
            .get_or_open("b", &unreachable_bastion(), false)
            .await
            .is_err());
        let slot = reg.inner.read().await.get("b").cloned().unwrap();
        assert!(reg.evict("b").await);
        assert!(!reg.inner.read().await.contains_key("b"));
        assert!(slot.retired.load(Ordering::Acquire));
        let before = slot.dials();
        assert!(slot.session().await.is_err());
        assert_eq!(slot.dials(), before, "a retired slot never redials");
    }

    /// Evicting must not wait on a dial in progress: the caller holds the
    /// config-write lock, so a hung dial would otherwise wedge every admin
    /// command until it finished.
    #[tokio::test]
    async fn evict_does_not_wait_on_the_slot_lock() {
        let reg = BastionRegistry::new();
        let slot = Arc::new(BastionSlot::new(unreachable_bastion(), false));
        reg.inner.write().await.insert("b".into(), slot.clone());

        let held = slot.state.write().await;
        let evicted = tokio::time::timeout(Duration::from_secs(5), reg.evict("b"))
            .await
            .expect("evict blocked on the slot lock");
        drop(held);
        assert!(evicted);
    }

    /// A failed dial backs off: connects inside the window fail fast without
    /// dialing again.
    #[tokio::test]
    async fn failed_dial_backs_off() {
        let slot = BastionSlot::new(unreachable_bastion(), false);
        assert!(slot.session().await.is_err());
        assert!(slot.session().await.is_err());
        assert_eq!(slot.dials(), 1, "second attempt is inside the backoff");
    }
}

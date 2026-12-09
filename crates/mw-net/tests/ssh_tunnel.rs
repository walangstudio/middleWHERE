//! Bastion tunneling end-to-end test against an in-process russh server.
//!
//! Topology:
//!     tokio TCP client
//!         └── 127.0.0.1:<local_fwd_port>     <-- LocalForward (our code)
//!              └── russh client session       <-- BastionSession (our code)
//!                   └── in-process russh server (this file)
//!                        └── direct-tcpip to 127.0.0.1:<echo_port>
//!                             └── echo TcpListener (this file)
//!
//! Asserts a write/read round-trip through the full chain, plus that a
//! mismatched pinned fingerprint refuses to connect.

use std::sync::Arc;

use russh::keys::PrivateKey;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use mw_core::config::{Bastion, BastionAuth, HostKeyFingerprint};
use mw_core::secret::SecretStr;
use mw_net::ssh::{start_local_forward, BastionRegistry, LocalForward};

const SSH_USER: &str = "tester";
const SSH_PASSWORD: &str = "tunnel-pw-9f7a1d";

/// Fixed Ed25519 OpenSSH-format key generated with `ssh-keygen -t ed25519`.
/// Test-only — never used outside this file.
const TEST_HOST_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBjYB3+5hdIxwZUQWix9vH/LSQ2C+nvZaftFvADx4FEMgAAAJDWMN3Q1jDd
0AAAAAtzc2gtZWQyNTUxOQAAACBjYB3+5hdIxwZUQWix9vH/LSQ2C+nvZaftFvADx4FEMg
AAAEBc1+jlhd4Rab8V08LKYQ66QNsuuZIn9lArqKEKd08EUGNgHf7mF0jHBlRBaLH28f8t
JDYL6e9lp+0W8APHgUQyAAAACXRlc3Qtb25seQECAwQ=
-----END OPENSSH PRIVATE KEY-----
";

/// Run a tiny TCP echo server on 127.0.0.1:0 in a background task. Returns
/// the port it bound to.
async fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

#[derive(Clone)]
struct TestSshServer;

impl server::Server for TestSshServer {
    type Handler = TestSshHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> TestSshHandler {
        TestSshHandler::default()
    }
}

#[derive(Default)]
struct TestSshHandler {}

impl server::Handler for TestSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == SSH_USER && password == SSH_PASSWORD {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Like OpenSSH: reach the target first, refuse the channel if it is down.
        let Ok(upstream) = TcpStream::connect((host_to_connect, port_to_connect as u16)).await
        else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        // Like OpenSSH: EOF half-closes the target, CLOSE drops it.
        tokio::spawn(async move {
            let (mut rx, tx) = channel.split();
            let (mut up_r, mut up_w) = upstream.into_split();
            let mut w = tx.make_writer();
            let down = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut up_r, &mut w).await;
                let _ = w.shutdown().await;
            });
            while let Some(msg) = rx.wait().await {
                match msg {
                    russh::ChannelMsg::Data { data } if up_w.write_all(&data).await.is_err() => {
                        break
                    }
                    russh::ChannelMsg::Eof => {
                        let _ = up_w.shutdown().await;
                    }
                    russh::ChannelMsg::Close => break,
                    _ => {}
                }
            }
            down.abort();
        });
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// A second host key, for a bastion whose key changes under it.
const OTHER_HOST_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCX9p+UsAr7jZ7WpdCISrPkZIaabHPYAeAyDQ86cS5WvQAAAJBBVjCCQVYw
ggAAAAtzc2gtZWQyNTUxOQAAACCX9p+UsAr7jZ7WpdCISrPkZIaabHPYAeAyDQ86cS5WvQ
AAAEDkPeyPnFYo8LnLdza5yNR8a8BsNHQIW3gBuxT6qHv5VJf2n5SwCvuNntal0IhKs+Rk
hppsc9gB4DINDzpxLla9AAAAC3Rlc3Qtb25seS0yAQI=
-----END OPENSSH PRIVATE KEY-----
";

/// sshd with the given host key; returns its port.
async fn sshd_with_key(key: &str) -> u16 {
    let config = Arc::new(server::Config {
        inactivity_timeout: Some(std::time::Duration::from_secs(30)),
        auth_rejection_time: std::time::Duration::from_millis(10),
        keys: vec![PrivateKey::from_openssh(key).unwrap()],
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let handler = TestSshServer.new_client(Some(peer));
            let cfg = config.clone();
            tokio::spawn(async move {
                let _ = russh::server::run_stream(cfg, sock, handler).await;
            });
        }
    });
    port
}

/// The network link to the bastion: a TCP relay that can be cut (every
/// connection dropped, like a sleep, VPN flap or bastion restart) and brought
/// back on the same port, as `socat` in the field repro.
struct Link {
    port: u16,
    tasks: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Link {
    async fn up(port: u16, sshd_port: u16) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let tasks = Arc::new(std::sync::Mutex::new(Vec::new()));
        let t = tasks.clone();
        let accept = tokio::spawn(async move {
            while let Ok((mut c, _)) = listener.accept().await {
                let h = tokio::spawn(async move {
                    let mut up = TcpStream::connect(("127.0.0.1", sshd_port)).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                });
                t.lock().unwrap().push(h.abort_handle());
            }
        });
        tasks.lock().unwrap().push(accept.abort_handle());
        Self { port, tasks }
    }

    async fn cut(self) {
        for t in self.tasks.lock().unwrap().drain(..) {
            t.abort();
        }
        // Let the aborted tasks drop their sockets.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

fn fingerprint_of(key: &str) -> HostKeyFingerprint {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let public = PrivateKey::from_openssh(key).unwrap().public_key().clone();
    HostKeyFingerprint {
        algo: public.algorithm().to_string(),
        sha256_b64: base64::engine::general_purpose::STANDARD_NO_PAD
            .encode(Sha256::digest(public.to_bytes().unwrap())),
    }
}

async fn echo_round_trip(local_port: u16, msg: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut c = TcpStream::connect(("127.0.0.1", local_port)).await?;
    c.write_all(msg).await?;
    let mut buf = vec![0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(20), c.read(&mut buf))
        .await
        .map_err(|_| std::io::Error::other("timed out"))??;
    buf.truncate(n);
    Ok(buf)
}

/// Spawn the russh server. Returns (port, host_key_fingerprint).
async fn spawn_sshd() -> (u16, HostKeyFingerprint) {
    let host_key = PrivateKey::from_openssh(TEST_HOST_KEY).unwrap();
    let public = host_key.public_key().clone();

    // Compute the same fingerprint our client handler produces.
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let blob = public.to_bytes().unwrap();
    let digest = Sha256::digest(&blob);
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    let fp = HostKeyFingerprint {
        algo: public.algorithm().to_string(),
        sha256_b64: b64,
    };

    let config = Arc::new(server::Config {
        inactivity_timeout: Some(std::time::Duration::from_secs(30)),
        auth_rejection_time: std::time::Duration::from_millis(10),
        keys: vec![host_key],
        ..Default::default()
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        let mut server = TestSshServer;
        loop {
            let (sock, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let handler = server.new_client(Some(peer));
            let cfg = config.clone();
            tokio::spawn(async move {
                let _ = russh::server::run_stream(cfg, sock, handler).await;
            });
        }
    });

    (port, fp)
}

async fn build_bastion(host_port: u16, pinned: Vec<HostKeyFingerprint>) -> Bastion {
    Bastion {
        host: "127.0.0.1".into(),
        port: host_port,
        ssh_user: SSH_USER.into(),
        auth: BastionAuth::Password {
            password: SecretStr::new(SSH_PASSWORD),
        },
        pinned_host_keys: pinned,
    }
}

#[tokio::test]
async fn round_trip_through_tunnel() {
    let echo_port = spawn_echo_server().await;
    let (sshd_port, real_fp) = spawn_sshd().await;

    let bastion = build_bastion(sshd_port, vec![real_fp.clone()]).await;
    let registry = BastionRegistry::new();
    let slot = registry.get_or_open("test", &bastion, false).await.unwrap();

    let fwd = start_local_forward(slot, "127.0.0.1".to_string(), echo_port)
        .await
        .unwrap();

    let mut client = TcpStream::connect(("127.0.0.1", fwd.local_port))
        .await
        .unwrap();
    client.write_all(b"hello-through-bastion").await.unwrap();
    let mut buf = [0u8; 32];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello-through-bastion");
}

#[tokio::test]
async fn fingerprint_mismatch_refuses_connection() {
    let (sshd_port, _real_fp) = spawn_sshd().await;
    let bogus = HostKeyFingerprint {
        algo: "ssh-ed25519".into(),
        sha256_b64: "not-the-right-fingerprint".into(),
    };
    let bastion = build_bastion(sshd_port, vec![bogus]).await;
    let registry = BastionRegistry::new();
    let res = registry.get_or_open("test", &bastion, false).await;
    let Err(err) = res else {
        panic!("expected refusal on fingerprint mismatch");
    };
    let msg = format!("{err:#}");
    // russh surfaces this as either an auth/disconnect error.
    assert!(
        msg.to_lowercase().contains("key")
            || msg.to_lowercase().contains("disconnect")
            || msg.to_lowercase().contains("refuse")
            || msg.to_lowercase().contains("auth"),
        "unexpected error: {msg}",
    );
}

#[tokio::test]
async fn wrong_password_refuses_auth() {
    let (sshd_port, real_fp) = spawn_sshd().await;
    let mut b = build_bastion(sshd_port, vec![real_fp]).await;
    b.auth = BastionAuth::Password {
        password: SecretStr::new("wrong"),
    };
    let registry = BastionRegistry::new();
    let res = registry.get_or_open("test", &b, false).await;
    let Err(err) = res else {
        panic!("expected refusal on wrong password");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.to_lowercase().contains("auth"),
        "unexpected error: {msg}"
    );
}

#[tokio::test]
async fn empty_pin_list_refused_by_default() {
    let (sshd_port, _fp) = spawn_sshd().await;
    let bastion = build_bastion(sshd_port, vec![]).await; // no pinned keys
    let registry = BastionRegistry::new();
    let res = registry.get_or_open("test", &bastion, false).await;
    assert!(
        res.is_err(),
        "unpinned bastion must be refused without --allow-tofu"
    );
}

#[tokio::test]
async fn empty_pin_list_accepted_with_allow_tofu() {
    let echo_port = spawn_echo_server().await;
    let (sshd_port, _fp) = spawn_sshd().await;
    let bastion = build_bastion(sshd_port, vec![]).await; // no pinned keys
    let registry = BastionRegistry::new();
    let slot = registry
        .get_or_open("test", &bastion, true)
        .await
        .expect("allow_tofu must accept first-use");
    let fwd = start_local_forward(slot, "127.0.0.1".to_string(), echo_port)
        .await
        .unwrap();
    let mut client = TcpStream::connect(("127.0.0.1", fwd.local_port))
        .await
        .unwrap();
    client.write_all(b"tofu-ok").await.unwrap();
    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"tofu-ok");
}

/// A bastion that drops every session (restart, dead link) is redialed on the
/// next connection, with no daemon restart, even while another tunneled
/// connection is still open on the dead session.
#[tokio::test]
async fn reconnects_after_the_bastion_drops() {
    let echo_port = spawn_echo_server().await;
    let sshd = sshd_with_key(TEST_HOST_KEY).await;
    let link = Link::up(0, sshd).await;
    let port = link.port;
    let bastion = build_bastion(port, vec![fingerprint_of(TEST_HOST_KEY)]).await;
    let slot = BastionRegistry::new()
        .get_or_open("test", &bastion, false)
        .await
        .unwrap();
    let fwd = start_local_forward(slot.clone(), "127.0.0.1".into(), echo_port)
        .await
        .unwrap();
    assert_eq!(
        echo_round_trip(fwd.local_port, b"before").await.unwrap(),
        b"before"
    );
    // An idle tunneled connection stays open across the drop.
    let _idle = TcpStream::connect(("127.0.0.1", fwd.local_port))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    link.cut().await;
    let _link = Link::up(port, sshd).await;

    assert_eq!(
        echo_round_trip(fwd.local_port, b"after").await.unwrap(),
        b"after"
    );
    assert_eq!(slot.dials(), 2, "exactly one redial");
}

/// A backend that refuses the channel is the backend's failure: the healthy
/// shared session is kept and the bastion is not redialed.
#[tokio::test]
async fn refused_channel_does_not_redial_the_bastion() {
    // Bound but not listening: connects are refused, and a parallel test's
    // echo server cannot be handed the same port.
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    let sshd = sshd_with_key(TEST_HOST_KEY).await;
    let bastion = build_bastion(sshd, vec![fingerprint_of(TEST_HOST_KEY)]).await;
    let slot = BastionRegistry::new()
        .get_or_open("test", &bastion, false)
        .await
        .unwrap();
    let fwd = start_local_forward(slot.clone(), "127.0.0.1".into(), closed_port)
        .await
        .unwrap();
    for _ in 0..3 {
        let r = echo_round_trip(fwd.local_port, b"x").await;
        assert!(
            r.map(|b| b.is_empty()).unwrap_or(true),
            "no data from a refused channel"
        );
    }
    assert_eq!(slot.dials(), 1, "refused channels never redial");
}

/// An unpinned bastion accepted on first use (--allow-tofu) is held to that
/// first key on every redial: a different key answering later is refused and
/// not retried, so a reset connection cannot be used to swap in a new host.
#[tokio::test]
async fn tofu_redial_requires_the_first_key() {
    let echo_port = spawn_echo_server().await;
    let link = Link::up(0, sshd_with_key(TEST_HOST_KEY).await).await;
    let port = link.port;
    let bastion = build_bastion(port, vec![]).await;
    let slot = BastionRegistry::new()
        .get_or_open("test", &bastion, true)
        .await
        .unwrap();
    let fwd = start_local_forward(slot.clone(), "127.0.0.1".into(), echo_port)
        .await
        .unwrap();
    assert_eq!(
        echo_round_trip(fwd.local_port, b"one").await.unwrap(),
        b"one"
    );

    link.cut().await;
    let _imposter = Link::up(port, sshd_with_key(OTHER_HOST_KEY).await).await;

    let r = echo_round_trip(fwd.local_port, b"two").await;
    assert!(
        r.map(|b| b.is_empty()).unwrap_or(true),
        "imposter must not carry data"
    );
    assert_eq!(slot.dials(), 2);
    let err = slot
        .session()
        .await
        .err()
        .expect("still refused")
        .to_string();
    assert!(err.contains("not retrying"), "{err}");
    assert_eq!(slot.dials(), 2, "a refused host key is not retried");
}

/// An evict that lands while a dial is in flight wins: the new session is
/// dropped, never used under the old config.
#[tokio::test]
async fn evict_during_a_dial_discards_the_new_session() {
    let sshd_port = sshd_with_key(TEST_HOST_KEY).await;
    // A gate in front of sshd that holds connections until released.
    let gate = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gate_port = gate.local_addr().unwrap().port();
    let release = Arc::new(tokio::sync::Notify::new());
    let r = release.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = gate.accept().await {
            let r = r.clone();
            tokio::spawn(async move {
                r.notified().await;
                let mut up = TcpStream::connect(("127.0.0.1", sshd_port)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });
    let bastion = build_bastion(gate_port, vec![fingerprint_of(TEST_HOST_KEY)]).await;
    let reg = BastionRegistry::new();
    let dial = {
        let reg = reg.clone();
        tokio::spawn(async move { reg.get_or_open("test", &bastion, false).await.err() })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(reg.evict("test").await, "slot exists while dialing");
    release.notify_waiters();
    let err = dial.await.unwrap().expect("dial must fail after evict");
    assert!(err.to_string().contains("retired"), "{err}");
}

/// Rejected credentials back off instead of retrying on every connect, which
/// could lock a shared bastion account, but are not latched for good.
#[tokio::test]
async fn rejected_password_backs_off() {
    let sshd = sshd_with_key(TEST_HOST_KEY).await;
    let mut b = build_bastion(sshd, vec![fingerprint_of(TEST_HOST_KEY)]).await;
    b.auth = BastionAuth::Password {
        password: SecretStr::new("wrong"),
    };
    let reg = BastionRegistry::new();
    assert!(reg.get_or_open("test", &b, false).await.is_err());
    // A sibling env set up during the backoff still gets its slot, but no
    // dial happens until the backoff ends.
    let slot = reg.get_or_open("test", &b, false).await.unwrap();
    let err = slot
        .open_channel("127.0.0.1", 1)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("next attempt"), "{err}");
    assert_eq!(slot.dials(), 1);
}

/// A backend that silently drops packets times the channel open out on a
/// healthy session: that is the backend's failure, so the shared session is
/// kept and the bastion is not redialed.
#[tokio::test]
async fn blackholed_backend_does_not_redial_the_bastion() {
    let sshd = sshd_with_key(TEST_HOST_KEY).await;
    let bastion = build_bastion(sshd, vec![fingerprint_of(TEST_HOST_KEY)]).await;
    let slot = BastionRegistry::new()
        .get_or_open("test", &bastion, false)
        .await
        .unwrap();
    // Non-routable: the bastion's own connect hangs (or fails fast).
    assert!(slot.open_channel("10.255.255.1", 3306).await.is_err());
    assert_eq!(slot.dials(), 1, "the healthy session is kept");
}

/// A bastion presents one key per algorithm, so any pinned key is accepted.
#[tokio::test]
async fn any_of_several_pins_is_accepted() {
    let sshd = sshd_with_key(TEST_HOST_KEY).await;
    let pins = vec![
        fingerprint_of(OTHER_HOST_KEY),
        fingerprint_of(TEST_HOST_KEY),
    ];
    let bastion = build_bastion(sshd, pins).await;
    let slot = BastionRegistry::new()
        .get_or_open("test", &bastion, false)
        .await
        .expect("the second pin matches");
    assert_eq!(slot.dials(), 1);
}

/// A server that sends `len` bytes (byte i is `i % 251`) to each connection,
/// then closes it. Returns its port, the bytes it has sent so far, and
/// whether each connection took all.
async fn spawn_flood_server(
    len: usize,
) -> (
    u16,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::sync::mpsc::UnboundedReceiver<bool>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let counter = sent.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (tx, counter) = (tx.clone(), counter.clone());
            tokio::spawn(async move {
                let mut at = 0;
                while at < len {
                    let n = (len - at).min(64 * 1024);
                    let chunk: Vec<u8> = (at..at + n).map(|i| (i % 251) as u8).collect();
                    if sock.write_all(&chunk).await.is_err() {
                        let _ = tx.send(false);
                        return;
                    }
                    at += n;
                    counter.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                }
                let _ = tx.send(true);
            });
        }
    });
    (port, sent, rx)
}

/// Reads a length (8 bytes LE) and that many bytes, then answers whether
/// they are the flood pattern.
async fn spawn_sink_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut len = [0u8; 8];
                if sock.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut got = vec![0u8; u64::from_le_bytes(len) as usize];
                if sock.read_exact(&mut got).await.is_ok() {
                    let _ = sock.write_all(&[u8::from(is_flood(&got))]).await;
                }
            });
        }
    });
    port
}

fn is_flood(got: &[u8]) -> bool {
    got.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8)
}

const FLOOD: usize = 32 * 1024 * 1024;

/// One tunnel to a flood server and one to an echo server, both on one
/// bastion session: (flood port, echo port, what the flood server saw, and
/// what keeps them up).
async fn flood_and_echo(
    bastion_port: Option<u16>,
) -> (u16, u16, Flood, (LocalForward, LocalForward)) {
    flood_and(bastion_port, FLOOD, spawn_echo_server().await).await
}

type Flood = (
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::sync::mpsc::UnboundedReceiver<bool>,
);

async fn flood_and(
    bastion_port: Option<u16>,
    len: usize,
    echo_port: u16,
) -> (u16, u16, Flood, (LocalForward, LocalForward)) {
    let (flood_port, sent, took) = spawn_flood_server(len).await;
    let (sshd_port, fp) = spawn_sshd().await;
    let bastion = build_bastion(bastion_port.unwrap_or(sshd_port), vec![fp]).await;
    let slot = BastionRegistry::new()
        .get_or_open("test", &bastion, false)
        .await
        .unwrap();
    let flood = start_local_forward(slot.clone(), "127.0.0.1".into(), flood_port)
        .await
        .unwrap();
    let echo = start_local_forward(slot, "127.0.0.1".into(), echo_port)
        .await
        .unwrap();
    (
        flood.local_port,
        echo.local_port,
        (sent, took),
        (flood, echo),
    )
}

/// A tunnel whose client stops reading holds up no other tunnel on the same
/// bastion, and its client later gets every byte, then EOF. russh 0.65.4
/// stopped the whole session once 100 packets waited for that client.
#[tokio::test]
async fn stalled_client_holds_up_no_other_tunnel() {
    let (flood, echo, (sent, _), _up) = flood_and_echo(None).await;
    let mut stalled = TcpStream::connect(("127.0.0.1", flood)).await.unwrap();
    // Long enough for a stock client to fill its queue and stop.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let early = sent.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!("sent before the client read: {early}");
    assert!(early < FLOOD, "buffered without bound: {early}");
    for i in 0..3 {
        let msg = format!("ping-{i}");
        let got = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            echo_round_trip(echo, msg.as_bytes()),
        )
        .await
        .expect("the other tunnel answers while one client stalls")
        .unwrap();
        assert_eq!(got, msg.as_bytes());
    }

    let mut got = Vec::with_capacity(FLOOD);
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stalled.read_to_end(&mut got),
    )
    .await
    .expect("the stalled client reads on")
    .unwrap();
    assert_eq!(got.len(), FLOOD);
    assert!(is_flood(&got));
}

/// A stalled client that leaves closes its channel, so the backend sees its
/// connection end, and the session goes on.
#[tokio::test]
async fn stalled_client_that_leaves_closes_its_channel() {
    // Sends until the connection ends.
    let (flood, echo, (_, mut took), _up) =
        flood_and(None, usize::MAX, spawn_echo_server().await).await;
    let stalled = TcpStream::connect(("127.0.0.1", flood)).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    drop(stalled);
    let took = tokio::time::timeout(std::time::Duration::from_secs(10), took.recv())
        .await
        .expect("the backend connection ends");
    assert_eq!(took, Some(false), "the backend did not get to send it all");
    assert_eq!(echo_round_trip(echo, b"after").await.unwrap(), b"after");
}

/// When the bastion goes, a stalled client still reads what was buffered
/// for it, then the end, in bounded time.
#[tokio::test]
async fn stalled_client_gets_its_bytes_then_the_end_when_the_bastion_drops() {
    let sshd = {
        let (port, _) = spawn_sshd().await;
        port
    };
    let link = Link::up(0, sshd).await;
    let (flood, _, _, _up) = flood_and_echo(Some(link.port)).await;
    let mut stalled = TcpStream::connect(("127.0.0.1", flood)).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    link.cut().await;
    let mut got = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stalled.read_to_end(&mut got),
    )
    .await
    .expect("the stalled client sees the end");
    assert!(!got.is_empty() && got.len() < FLOOD, "{}", got.len());
    assert!(is_flood(&got));
}

/// A large upload, then the answer.
#[tokio::test]
async fn large_upload_through_one_tunnel() {
    const LEN: usize = 16 * 1024 * 1024;
    let (_, sink, _, _up) = flood_and(None, 0, spawn_sink_server().await).await;
    let mut c = TcpStream::connect(("127.0.0.1", sink)).await.unwrap();
    let sent: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
    let mut answer = [0u8; 1];
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        c.write_all(&(LEN as u64).to_le_bytes()).await?;
        c.write_all(&sent).await?;
        c.read_exact(&mut answer).await
    })
    .await
    .expect("the upload is answered")
    .unwrap();
    assert_eq!(answer, [1], "the sink got every byte in order");
}

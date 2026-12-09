//! An SSH server in this process that forwards to any host, as a bastion does.

use std::sync::Arc;
use std::time::Duration;

use mw_core::config::HostKeyFingerprint;
use russh::keys::PrivateKey;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use tokio::net::{TcpListener, TcpStream};

pub const SSH_USER: &str = "tester";
pub const SSH_PASSWORD: &str = "tunnel-pw-9f7a1d";

const TEST_HOST_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBjYB3+5hdIxwZUQWix9vH/LSQ2C+nvZaftFvADx4FEMgAAAJDWMN3Q1jDd
0AAAAAtzc2gtZWQyNTUxOQAAACBjYB3+5hdIxwZUQWix9vH/LSQ2C+nvZaftFvADx4FEMg
AAAEBc1+jlhd4Rab8V08LKYQ66QNsuuZIn9lArqKEKd08EUGNgHf7mF0jHBlRBaLH28f8t
JDYL6e9lp+0W8APHgUQyAAAACXRlc3Qtb25seQECAwQ=
-----END OPENSSH PRIVATE KEY-----
";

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
        reply.accept().await;
        let host = host_to_connect.to_string();
        let port = port_to_connect as u16;
        tokio::spawn(async move {
            let mut upstream = match TcpStream::connect((host.as_str(), port)).await {
                Ok(s) => s,
                Err(_) => return,
            };
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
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

pub async fn spawn_sshd() -> (u16, HostKeyFingerprint) {
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let host_key = PrivateKey::from_openssh(TEST_HOST_KEY).unwrap();
    let public = host_key.public_key().clone();
    let blob = public.to_bytes().unwrap();
    let digest = Sha256::digest(&blob);
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    let fp = HostKeyFingerprint {
        algo: public.algorithm().to_string(),
        sha256_b64: b64,
    };

    let config = Arc::new(server::Config {
        inactivity_timeout: Some(Duration::from_secs(30)),
        auth_rejection_time: Duration::from_millis(10),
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

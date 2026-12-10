//! Who is at the other end of a loopback connection. A bastion forward listens
//! on a port any account can reach, and leads to the database with neither
//! token nor firewall, so it serves only this daemon's own connections.
//!
//! This narrows who can connect; it is no authentication. On Linux a process
//! under the same account passes. On other systems (macOS) nothing is checked.

use std::io;
use std::net::SocketAddrV4;

use tokio::net::TcpStream;

/// Whether the peer of `accepted` belongs to this process (Windows) or to its
/// account (Linux). The caller holds `accepted`, so the pair of addresses
/// cannot be taken by another connection meanwhile. A peer that is gone is not
/// ours.
pub fn is_ours(accepted: &TcpStream) -> io::Result<bool> {
    use std::net::SocketAddr::V4;
    match (accepted.peer_addr()?, accepted.local_addr()?) {
        (V4(peer), V4(here)) => peer_is_ours(peer, here),
        _ => Ok(false),
    }
}

#[cfg(target_os = "linux")]
fn peer_is_ours(peer: SocketAddrV4, here: SocketAddrV4) -> io::Result<bool> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let table = std::fs::read_to_string("/proc/net/tcp")?;
    Ok(owner(&table, peer, here) == Some(uid))
}

/// The account that owns the established connection `from` -> `to` in a
/// `/proc/net/tcp` table. The table is read in pieces: while other sockets come
/// and go, the kernel can list this one several times.
#[cfg(target_os = "linux")]
fn owner(table: &str, from: SocketAddrV4, to: SocketAddrV4) -> Option<u32> {
    // The address is printed as the number it is in memory.
    let hex = |a: SocketAddrV4| {
        let ip = u32::from_ne_bytes(a.ip().octets());
        format!("{ip:08X}:{:04X}", a.port())
    };
    let (from, to) = (hex(from), hex(to));
    let mut uids = table.lines().skip(1).filter_map(|line| {
        let f: Vec<&str> = line.split_ascii_whitespace().collect();
        (f.len() > 7 && f[1] == from && f[2] == to && f[3] == "01").then(|| f[7].parse().ok())
    });
    let uid = uids.next()??;
    uids.all(|u| u == Some(uid)).then_some(uid)
}

#[cfg(windows)]
fn peer_is_ours(peer: SocketAddrV4, here: SocketAddrV4) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB,
        TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    // u32s, as every field of the table is one: a count, then the rows.
    let mut buf: Vec<u32> = vec![0; 4096];
    loop {
        let mut size = (buf.len() * 4) as u32;
        // SAFETY: `buf` is valid for `size` bytes and aligned for the table.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        match rc {
            NO_ERROR => break,
            // It can grow again until the next call.
            ERROR_INSUFFICIENT_BUFFER => buf.resize(size as usize / 4 + 1024, 0),
            e => return Err(io::Error::from_raw_os_error(e as i32)),
        }
    }
    const ROW: usize = std::mem::size_of::<MIB_TCPROW_OWNER_PID>() / 4;
    let ip = |a: SocketAddrV4| u32::from_ne_bytes(a.ip().octets());
    // Network byte order in the low half; the high half may hold anything.
    let port = |v: u32| u16::from_be(v as u16);
    let mut pids = buf[1..]
        .chunks_exact(ROW)
        .take(buf[0] as usize)
        // State, local address and port, remote address and port, pid.
        .filter(|r| {
            r[0] == MIB_TCP_STATE_ESTAB as u32
                && (r[1], port(r[2])) == (ip(peer), peer.port())
                && (r[3], port(r[4])) == (ip(here), here.port())
        })
        .map(|r| r[5]);
    Ok(pids.next() == Some(std::process::id()) && pids.next().is_none())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn peer_is_ours(_: SocketAddrV4, _: SocketAddrV4) -> io::Result<bool> {
    Ok(true)
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn our_own_connection_passes_and_a_closed_one_does_not() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (mut accepted, _) = l.accept().await.unwrap();
        assert!(is_ours(&accepted).unwrap());
        drop(client);
        // The end of the stream, not `readable()`, which can wake early.
        use tokio::io::AsyncReadExt;
        assert_eq!(accepted.read(&mut [0]).await.unwrap(), 0);
        assert!(!is_ours(&accepted).unwrap());
    }

    /// Run by the test below, in a process of its own.
    #[test]
    #[ignore]
    fn connect_from_another_process() {
        use std::io::Read;
        let Ok(port) = std::env::var("MW_PEER_PORT") else {
            return;
        };
        let port: u16 = port.parse().unwrap();
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = c.read(&mut [0]);
    }

    /// Another process on Windows, another account on Linux, which only root
    /// can start one under.
    #[tokio::test]
    async fn someone_elses_connection_is_refused() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--ignored", "connect_from_another_process"])
            .env("MW_PEER_PORT", l.local_addr().unwrap().port().to_string())
            .stdout(Stdio::null());
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: geteuid has no preconditions and cannot fail.
            if unsafe { libc::geteuid() } != 0 {
                eprintln!("skipping: needs root");
                return;
            }
            cmd.uid(65534);
        }
        let mut child = cmd.spawn().unwrap();
        let accepted = tokio::time::timeout(std::time::Duration::from_secs(20), l.accept()).await;
        let ours = accepted.map(|a| is_ours(&a.unwrap().0));
        child.kill().ok();
        child.wait().unwrap();
        assert!(!ours.expect("no connection").unwrap());
    }

    #[cfg(all(target_os = "linux", target_endian = "little"))]
    #[test]
    fn proc_table_needs_an_exact_established_match() {
        let row = |l: &str, r: &str, st: &str| {
            format!("   0: {l} {r} {st} 00000000:00000000 00:00000000 00000000     7        0 1\n")
        };
        let find = |rows: String| {
            let (from, to) = ("127.0.0.1:4096", "127.0.0.1:3306");
            owner(
                &format!("  sl  local_address ...\n{rows}"),
                from.parse().unwrap(),
                to.parse().unwrap(),
            )
        };
        let (a, b) = ("0100007F:1000", "0100007F:0CEA");
        let hit = row(a, b, "01");
        assert_eq!(find(hit.clone()), Some(7));
        assert_eq!(find(hit.clone() + &hit), Some(7), "listed twice");
        let other = hit.replace("     7 ", "     8 ");
        assert_eq!(find(other.clone()), Some(8));
        assert_eq!(find(hit + &other), None);
        // The accepting end, another state, nothing.
        assert_eq!(find(row(b, a, "01")), None);
        assert_eq!(find(row(a, b, "06")), None);
        assert_eq!(find(String::new()), None);
    }
}

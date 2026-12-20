//! Published container ports on Windows (`#640`, `#218`).
//!
//! WSL 2's built-in `localhostForwarding` (`wslrelay.exe`) only forwards TCP on
//! Windows loopback (`127.0.0.1:<port>/tcp` and `[::1]:<port>/tcp`):
//! - It never forwards UDP at all (`#640`).
//! - It never binds non-loopback Windows host interface addresses (`<WinLANIP>`)
//!   for `-p 0.0.0.0:port:cport` or `-p <WinLANIP>:port:cport` (`#218`).
//!
//! This module pushes the Windows host's interface IPs to the WSL daemon via
//! `POST /kiri/win-ports` (so `-p <WinLANIP>:port:cport` binds WSL's internal
//! `eth0` IP without leaking `127.0.0.1:port` on Windows, while bogus IPs still
//! fail with `Address not available (os error 99)`), and maintains Windows-side
//! UDP and non-loopback TCP forwarders to `<wsl_eth0_ip>:<port>`.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// WinSock `WSAEACCES` (`os error 10013`), returned on unprivileged ports when
/// Windows / Hyper-V `winnat` reserves an excluded port range.
const WSAEACCES_CODE: i32 = 10013;
/// WinSock `WSAEADDRINUSE` (`os error 10048`).
const WSAEADDRINUSE_CODE: i32 = 10048;
/// Retry interval for excluded-port (`WSAEACCES`) bind failures.
const BACKOFF_EXCLUDED_PORT: Duration = Duration::from_secs(60);
/// Retry interval for transient or in-use (`WSAEADDRINUSE`) bind failures.
const BACKOFF_ADDR_IN_USE: Duration = Duration::from_secs(15);

/// Idle timeout for a per-client UDP forwarding session, matching conntrack.
const UDP_IDLE: Duration = Duration::from_secs(60);
/// Read timeout on UDP sockets so the loop can check `stop` and reap idle sessions.
const UDP_POLL: Duration = Duration::from_millis(250);
/// Poll interval on non-blocking `TcpListener::accept` so `stop()` joins within ~100ms
/// without needing a self-connect that could hang if the bound IP disappeared.
const TCP_ACCEPT_POLL: Duration = Duration::from_millis(100);
/// Maximum concurrent UDP client sessions per published UDP port.
const MAX_UDP_SESSIONS: usize = 1024;
/// Maximum concurrent forwarded TCP connections per published TCP listener.
const MAX_TCP_CONNS: usize = 1024;
/// Connect timeout when dialing the WSL 2 `eth0` target for a forwarded TCP connection.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublishedPort {
    pub proto: String,
    pub host_ip: String,
    pub host_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ForwardSpec {
    pub proto: Proto,
    pub bind_addr: SocketAddr,
    pub target_addr: SocketAddr,
}

/// Parses a bare or bracketed IPv4/IPv6 address, stripping any `%scope` suffix.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    let bare = s.trim().strip_prefix('[').and_then(|i| i.strip_suffix(']')).unwrap_or(s.trim());
    let bare = bare.split('%').next().unwrap_or(bare);
    bare.parse::<IpAddr>().ok().map(|a| a.to_canonical())
}

/// Computes the Windows-side TCP and UDP listeners needed for `published`,
/// forwarding to `wsl_ip:<host_port>`:
/// - UDP: every published UDP port (`0.0.0.0:port`, `[::]:port`, `127.0.0.1:port`,
///   `[::1]:port`, or `<host_ip>:port`), since `wslrelay.exe` never forwards UDP.
/// - TCP:
///   - `127.0.0.1` and `::1` are left to `wslrelay.exe`.
///   - `0.0.0.0` (or `""`) expands to every non-loopback Windows IPv4 interface
///     address in `win_ipv4` so `-p 0.0.0.0:port:cport` answers on both
///     `127.0.0.1:port` (via `wslrelay.exe`) and `<WinLANIP>:port`.
///   - `::` expands to every non-loopback global Windows IPv6 interface address
///     in `win_ipv6`.
///   - A specific non-loopback `<WinLANIP>` binds `<WinLANIP>:port` alone.
pub fn plan_forwards(
    wsl_ip: Ipv4Addr,
    published: &[PublishedPort],
    win_ipv4: &[Ipv4Addr],
    win_ipv6: &[Ipv6Addr],
) -> Vec<ForwardSpec> {
    // In WSL 2 mirrored or bridged networking mode, `wsl_ip` is itself one of
    // the Windows host's interface addresses; skip Windows-side forwarding so
    // we never create a self-forwarding loop.
    if wsl_ip.is_loopback() || wsl_ip.is_unspecified() || win_ipv4.contains(&wsl_ip) {
        return Vec::new();
    }
    let mut specs = BTreeSet::new();
    for p in published {
        if p.host_port == 0 {
            continue;
        }
        let target_addr = SocketAddr::V4(SocketAddrV4::new(wsl_ip, p.host_port));
        let host_ip = p.host_ip.trim();
        let proto = p.proto.to_ascii_lowercase();
        match proto.as_str() {
            "udp" => {
                if host_ip.is_empty() || host_ip == "0.0.0.0" {
                    specs.insert(ForwardSpec {
                        proto: Proto::Udp,
                        bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, p.host_port)),
                        target_addr,
                    });
                } else if host_ip == "::" || host_ip == "[::]" {
                    specs.insert(ForwardSpec {
                        proto: Proto::Udp,
                        bind_addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, p.host_port, 0, 0)),
                        target_addr,
                    });
                } else if let Some(ip) = parse_ip(host_ip)
                    && ip != IpAddr::V4(wsl_ip)
                {
                    specs.insert(ForwardSpec {
                        proto: Proto::Udp,
                        bind_addr: SocketAddr::new(ip, p.host_port),
                        target_addr,
                    });
                }
            }
            "tcp" => {
                if host_ip.is_empty() || host_ip == "0.0.0.0" {
                    for &ip4 in win_ipv4 {
                        if !ip4.is_loopback()
                            && !ip4.is_unspecified()
                            && !ip4.is_multicast()
                            && !(ip4.octets()[0] == 169 && ip4.octets()[1] == 254)
                            && ip4 != wsl_ip
                        {
                            specs.insert(ForwardSpec {
                                proto: Proto::Tcp,
                                bind_addr: SocketAddr::V4(SocketAddrV4::new(ip4, p.host_port)),
                                target_addr,
                            });
                        }
                    }
                } else if host_ip == "::" || host_ip == "[::]" {
                    for &ip6 in win_ipv6 {
                        if !ip6.is_loopback()
                            && !ip6.is_unspecified()
                            && !ip6.is_multicast()
                            && (ip6.segments()[0] & 0xffc0) != 0xfe80
                        {
                            specs.insert(ForwardSpec {
                                proto: Proto::Tcp,
                                bind_addr: SocketAddr::V6(SocketAddrV6::new(ip6, p.host_port, 0, 0)),
                                target_addr,
                            });
                        }
                    }
                } else if let Some(ip) = parse_ip(host_ip)
                    && !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && ip != IpAddr::V4(wsl_ip)
                {
                    specs.insert(ForwardSpec {
                        proto: Proto::Tcp,
                        bind_addr: SocketAddr::new(ip, p.host_port),
                        target_addr,
                    });
                }
            }
            _ => {}
        }
    }
    specs.into_iter().collect()
}

/// Whether the initial bytes of an HTTP request on Kiri's pipe represent a
/// container or engine lifecycle mutation that can create, start, stop, or
/// update published ports.
pub fn is_port_affecting_request(head: &[u8]) -> bool {
    let line_end = head.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(head.len().min(256));
    let Ok(line) = std::str::from_utf8(&head[..line_end]) else {
        return false;
    };
    let mut parts = line.split_whitespace();
    let Some(method) = parts.next() else {
        return false;
    };
    let Some(path) = parts.next() else {
        return false;
    };
    if !matches!(method, "POST" | "DELETE") {
        return false;
    }
    let path = path.split('?').next().unwrap_or(path);
    path.contains("/containers")
        || (method == "POST"
            && path.contains("/networks/")
            && (path.ends_with("/connect") || path.ends_with("/disconnect")))
        || matches!(path, "/kiri/stop" | "/kiri/sleep" | "/kiri/wake")
}

fn wake_connect_addr(bound: SocketAddr) -> SocketAddr {
    match bound {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, v4.port())),
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, v6.port(), 0, 0)),
        other => other,
    }
}

/// Each connection's two sockets: shared, never `try_clone`d, because on Windows `shutdown` on a
/// duplicate of a socket from `connect_timeout` can fail with `WSAENOTCONN`, losing the end of stream.
type TcpConnMap = Mutex<HashMap<u64, (Arc<TcpStream>, Option<Arc<TcpStream>>)>>;

pub struct TcpForwarder {
    #[cfg_attr(not(test), allow(dead_code))]
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    conns: Arc<TcpConnMap>,
    thread: Option<JoinHandle<()>>,
}

impl TcpForwarder {
    pub fn start(bind_addr: SocketAddr, target_addr: SocketAddr) -> io::Result<Self> {
        Self::start_with_limit(bind_addr, target_addr, MAX_TCP_CONNS)
    }

    pub fn start_with_limit(bind_addr: SocketAddr, target_addr: SocketAddr, max_conns: usize) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let conns: Arc<TcpConnMap> = Arc::new(Mutex::new(HashMap::new()));
        let stop_loop = stop.clone();
        let conns_loop = conns.clone();
        let thread = std::thread::Builder::new()
            .name(format!("kiri-win-tcp-{}", local_addr.port()))
            .spawn(move || tcp_accept_loop(listener, target_addr, stop_loop, conns_loop, max_conns))?;
        Ok(TcpForwarder {
            local_addr,
            stop,
            conns,
            thread: Some(thread),
        })
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let active: Vec<(Arc<TcpStream>, Option<Arc<TcpStream>>)> = self
            .conns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, pair)| pair)
            .collect();
        for (client, backend) in active {
            let _ = client.shutdown(Shutdown::Both);
            if let Some(b) = backend {
                let _ = b.shutdown(Shutdown::Both);
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for TcpForwarder {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

struct TcpConnGuard {
    id: u64,
    conns: Arc<TcpConnMap>,
}

impl Drop for TcpConnGuard {
    fn drop(&mut self) {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.id);
    }
}

fn enable_tcp_keepalive(sock: &TcpStream) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{setsockopt, WSAIoctl, SOCKET, SOL_SOCKET, SO_KEEPALIVE};
        #[repr(C)]
        struct TcpKeepalive {
            onoff: u32,
            keepalivetime: u32,
            keepaliveinterval: u32,
        }
        const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;
        let raw = sock.as_raw_socket() as SOCKET;
        let on: i32 = 1;
        let vals = TcpKeepalive {
            onoff: 1,
            keepalivetime: 60_000,
            keepaliveinterval: 10_000,
        };
        let mut returned: u32 = 0;
        // SAFETY: valid TCP socket handle and POD option structs.
        unsafe {
            let _ = setsockopt(raw, SOL_SOCKET, SO_KEEPALIVE, (&on as *const i32).cast(), std::mem::size_of::<i32>() as i32);
            let _ = WSAIoctl(
                raw,
                SIO_KEEPALIVE_VALS,
                (&vals as *const TcpKeepalive).cast(),
                std::mem::size_of::<TcpKeepalive>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
                None,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = sock;
    }
}

fn tcp_accept_loop(
    listener: TcpListener,
    target_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    conns: Arc<TcpConnMap>,
    max_conns: usize,
) {
    static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
    while !stop.load(Ordering::SeqCst) {
        let (client, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(TCP_ACCEPT_POLL);
                continue;
            }
            Err(_) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(TCP_ACCEPT_POLL);
                continue;
            }
        };
        if stop.load(Ordering::SeqCst) {
            let _ = client.shutdown(Shutdown::Both);
            break;
        }
        let _ = client.set_nonblocking(false);
        enable_tcp_keepalive(&client);
        let client = Arc::new(client);
        let id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut active = conns.lock().unwrap_or_else(PoisonError::into_inner);
            if stop.load(Ordering::SeqCst) || active.len() >= max_conns {
                let _ = client.shutdown(Shutdown::Both);
                continue;
            }
            active.insert(id, (client.clone(), None));
        }
        let guard = TcpConnGuard { id, conns: conns.clone() };
        let stop_conn = stop.clone();
        let conns_conn = conns.clone();
        if std::thread::Builder::new()
            .name("kiri-win-tcp-conn".into())
            .spawn(move || {
                let _guard = guard;
                let _ = relay_tcp_conn(client, target_addr, id, &stop_conn, &conns_conn);
            })
            .is_err()
        {
            conns.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        }
    }
}

fn relay_tcp_conn(
    client: Arc<TcpStream>,
    target_addr: SocketAddr,
    id: u64,
    stop: &AtomicBool,
    conns: &TcpConnMap,
) -> io::Result<()> {
    let backend = match kiri_common::dial::connect_timeout(&target_addr, TCP_CONNECT_TIMEOUT) {
        Ok(b) => Arc::new(b),
        Err(e) => {
            let _ = client.shutdown(Shutdown::Both);
            return Err(e);
        }
    };
    enable_tcp_keepalive(&backend);
    let _ = client.set_nodelay(true);
    let _ = backend.set_nodelay(true);
    {
        let mut active = conns.lock().unwrap_or_else(PoisonError::into_inner);
        if stop.load(Ordering::SeqCst) {
            let _ = client.shutdown(Shutdown::Both);
            let _ = backend.shutdown(Shutdown::Both);
            return Ok(());
        }
        if let Some(entry) = active.get_mut(&id) {
            entry.1 = Some(backend.clone());
        } else {
            let _ = client.shutdown(Shutdown::Both);
            let _ = backend.shutdown(Shutdown::Both);
            return Ok(());
        }
    }
    let (client_read, backend_write) = (client.clone(), backend.clone());
    let up = std::thread::Builder::new().name("kiri-win-tcp-up".into()).spawn(move || {
        let how = if copy_stream(&client_read, &backend_write).is_ok() {
            Shutdown::Write
        } else {
            Shutdown::Both
        };
        let _ = backend_write.shutdown(how);
    })?;
    let how = if copy_stream(&backend, &client).is_ok() {
        Shutdown::Write
    } else {
        Shutdown::Both
    };
    let _ = client.shutdown(how);
    let _ = up.join();
    Ok(())
}

fn copy_stream(mut from: &TcpStream, mut to: &TcpStream) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        to.write_all(&buf[..n])?;
    }
}

struct UdpClientSession {
    backend: UdpSocket,
    target_addr: SocketAddr,
    last: Arc<Mutex<Instant>>,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl UdpClientSession {
    fn open(listener: &UdpSocket, target_addr: SocketAddr, client_addr: SocketAddr) -> io::Result<Self> {
        let bind_any = if target_addr.is_ipv6() {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
        } else {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        };
        let backend = UdpSocket::bind(bind_any)?;
        disable_udp_connreset(&backend);
        let backend_read = backend.try_clone()?;
        backend_read.set_read_timeout(Some(UDP_POLL))?;
        let reply_sock = listener.try_clone()?;
        let last = Arc::new(Mutex::new(Instant::now()));
        let last_r = last.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_r = stop.clone();
        let reader = std::thread::Builder::new().name("kiri-win-udp-reply".into()).spawn(move || {
            let mut rbuf = vec![0u8; 65_536];
            while !stop_r.load(Ordering::SeqCst) {
                match backend_read.recv_from(&mut rbuf) {
                    Ok((n, from)) => {
                        if stop_r.load(Ordering::SeqCst) {
                            break;
                        }
                        if from == target_addr {
                            *last_r.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
                            let _ = reply_sock.send_to(&rbuf[..n], client_addr);
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                        ) =>
                    {
                        if last_r.lock().unwrap_or_else(PoisonError::into_inner).elapsed() >= UDP_IDLE {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        })?;
        Ok(UdpClientSession { backend, target_addr, last, stop, reader: Some(reader) })
    }

    fn send(&self, payload: &[u8]) -> io::Result<usize> {
        self.backend.send_to(payload, self.target_addr)
    }

    fn is_finished(&self) -> bool {
        self.reader.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn last_active(&self) -> Instant {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn touch(&self) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(r) = self.reader.take() {
            if !r.is_finished()
                && let Ok(local) = self.backend.local_addr()
            {
                let wake_target = wake_connect_addr(local);
                let bind_any = if wake_target.is_ipv6() {
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
                } else {
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                };
                if let Ok(waker) = UdpSocket::bind(bind_any) {
                    let _ = waker.send_to(&[], wake_target);
                }
            }
            let _ = r.join();
        }
    }

    fn close(mut self) {
        self.stop_inner();
    }
}

impl Drop for UdpClientSession {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

pub struct UdpForwarder {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl UdpForwarder {
    pub fn start(bind_addr: SocketAddr, target_addr: SocketAddr) -> io::Result<Self> {
        let listener = UdpSocket::bind(bind_addr)?;
        disable_udp_connreset(&listener);
        listener.set_read_timeout(Some(UDP_POLL))?;
        let local_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_loop = stop.clone();
        let thread = std::thread::Builder::new()
            .name(format!("kiri-win-udp-{}", local_addr.port()))
            .spawn(move || udp_forward_loop(listener, target_addr, stop_loop))?;
        Ok(UdpForwarder {
            local_addr,
            stop,
            thread: Some(thread),
        })
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let wake_target = wake_connect_addr(self.local_addr);
        let bind_any = if wake_target.is_ipv6() {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
        } else {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        };
        if let Ok(waker) = UdpSocket::bind(bind_any) {
            let _ = waker.send_to(&[], wake_target);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for UdpForwarder {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn udp_forward_loop(listener: UdpSocket, target_addr: SocketAddr, stop: Arc<AtomicBool>) {
    let mut sessions: HashMap<SocketAddr, UdpClientSession> = HashMap::new();
    let mut buf = vec![0u8; 65_536];
    let mut last_reap = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        match listener.recv_from(&mut buf) {
            Ok((len, peer)) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let stale = sessions.get(&peer).is_some_and(UdpClientSession::is_finished);
                if stale && let Some(old) = sessions.remove(&peer) {
                    old.close();
                }
                if !sessions.contains_key(&peer) {
                    if sessions.len() >= MAX_UDP_SESSIONS
                        && let Some(oldest) = sessions.iter().min_by_key(|(_, s)| s.last_active()).map(|(k, _)| *k)
                        && let Some(old) = sessions.remove(&oldest)
                    {
                        old.close();
                    }
                    match UdpClientSession::open(&listener, target_addr, peer) {
                        Ok(s) => {
                            sessions.insert(peer, s);
                        }
                        Err(_) => continue,
                    }
                }
                if let Some(s) = sessions.get(&peer) {
                    s.touch();
                    if s.send(&buf[..len]).is_err()
                        && let Some(dead) = sessions.remove(&peer)
                    {
                        dead.close();
                    }
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) => {}
            Err(_) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
            }
        }
        if last_reap.elapsed() >= Duration::from_secs(1) {
            last_reap = Instant::now();
            let expired: Vec<SocketAddr> = sessions.iter().filter(|(_, s)| s.last_active().elapsed() >= UDP_IDLE || s.is_finished()).map(|(k, _)| *k).collect();
            for k in expired {
                if let Some(s) = sessions.remove(&k) {
                    s.close();
                }
            }
        }
    }
    for (_, s) in sessions.drain() {
        s.close();
    }
}

/// Disables WinSock's `SIO_UDP_CONNRESET` on `sock` so an ICMP Port Unreachable
/// from one closed client does not make the next `recv_from` return `WSAECONNRESET`.
#[cfg(windows)]
fn disable_udp_connreset(sock: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{WSAIoctl, SOCKET};
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    let enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    // SAFETY: valid socket handle and 4-byte boolean buffer for SIO_UDP_CONNRESET.
    unsafe {
        let _ = WSAIoctl(
            sock.as_raw_socket() as SOCKET,
            SIO_UDP_CONNRESET,
            (&enable as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        );
    }
}

#[cfg(not(windows))]
fn disable_udp_connreset(_sock: &UdpSocket) {}

#[derive(Debug, Clone)]
pub(crate) struct FailedBind {
    pub raw_os_error: Option<i32>,
    pub retry_after: Instant,
    pub logged: bool,
}

pub(crate) fn bind_backoff(raw_os_error: Option<i32>) -> Duration {
    match raw_os_error {
        Some(WSAEACCES_CODE) => BACKOFF_EXCLUDED_PORT,
        Some(WSAEADDRINUSE_CODE) => BACKOFF_ADDR_IN_USE,
        _ => BACKOFF_ADDR_IN_USE,
    }
}

fn excluded_port_hint(proto: Proto, is_ipv6: bool, port: u16) -> String {
    let ip_ver = if is_ipv6 { "ipv6" } else { "ipv4" };
    let netsh_proto = match proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    };
    format!(
        "; Windows / Hyper-V (winnat) has reserved or excluded port {port} (run `netsh interface {ip_ver} show excludedportrange protocol={netsh_proto}` and pick another host port)"
    )
}

/// Formats a Windows port-forwarder bind error, adding an actionable `netsh`
/// excluded-port hint when WinSock refuses an unprivileged port with
/// `WSAEACCES` (`os error 10013`).
pub fn format_bind_error(proto: Proto, bind_addr: SocketAddr, target_addr: SocketAddr, err: &io::Error) -> String {
    let port = bind_addr.port();
    if err.raw_os_error() == Some(WSAEACCES_CODE) && port >= 1024 {
        format!(
            "ports: could not bind {proto:?} {bind_addr} -> {target_addr}: {err}{}",
            excluded_port_hint(proto, bind_addr.is_ipv6(), port)
        )
    } else {
        format!("ports: could not bind {proto:?} {bind_addr} -> {target_addr}: {err}")
    }
}

/// Formats newly observed bind failures from a sync pass, collapsing multi-IP
/// `WSAEACCES` (`10013`) exclusions for the same `(proto, family, port, target)`
/// into a single log line instead of repeating one warning per interface.
pub(crate) fn format_cycle_bind_errors(failures: &[(ForwardSpec, io::Error)]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut group_indices: HashMap<(Proto, bool, u16, SocketAddr), usize> = HashMap::new();
    let mut groups: Vec<(Proto, bool, u16, SocketAddr, Vec<SocketAddr>, String)> = Vec::new();

    for (spec, err) in failures {
        let port = spec.bind_addr.port();
        if err.raw_os_error() == Some(WSAEACCES_CODE) && port >= 1024 {
            let key = (spec.proto, spec.bind_addr.is_ipv6(), port, spec.target_addr);
            if let Some(&idx) = group_indices.get(&key) {
                groups[idx].4.push(spec.bind_addr);
            } else {
                let idx = groups.len();
                group_indices.insert(key, idx);
                groups.push((
                    spec.proto,
                    spec.bind_addr.is_ipv6(),
                    port,
                    spec.target_addr,
                    vec![spec.bind_addr],
                    err.to_string(),
                ));
                lines.push(String::new());
                // Record placeholder slot in `lines` by storing `lines.len() - 1` via negative-free mapping:
            }
        } else {
            lines.push(format_bind_error(spec.proto, spec.bind_addr, spec.target_addr, err));
        }
    }

    let mut group_iter = groups.into_iter();
    for slot in &mut lines {
        if slot.is_empty()
            && let Some((proto, is_ipv6, port, target_addr, addrs, err_text)) = group_iter.next()
        {
            let hint = excluded_port_hint(proto, is_ipv6, port);
            *slot = if addrs.len() == 1 {
                format!("ports: could not bind {proto:?} {} -> {target_addr}: {err_text}{hint}", addrs[0])
            } else {
                let ips = addrs.iter().map(|a| a.ip().to_string()).collect::<Vec<_>>().join(", ");
                format!("ports: could not bind {proto:?} port {port} on {ips} -> {target_addr}: {err_text}{hint}")
            };
        }
    }
    lines
}

pub(crate) fn prune_failed_binds(failed: &mut HashMap<ForwardSpec, FailedBind>, want_set: &HashSet<ForwardSpec>) {
    failed.retain(|spec, _| want_set.contains(spec));
}

pub(crate) fn should_attempt_bind(
    failed: &HashMap<ForwardSpec, FailedBind>,
    spec: &ForwardSpec,
    now: Instant,
    force_retry: bool,
) -> bool {
    force_retry || failed.get(spec).is_none_or(|entry| now >= entry.retry_after)
}

pub(crate) fn record_bind_success(failed: &mut HashMap<ForwardSpec, FailedBind>, spec: &ForwardSpec) -> Option<String> {
    failed
        .remove(spec)
        .filter(|prev| prev.logged)
        .map(|_| format!("ports: bound {:?} {} -> {}", spec.proto, spec.bind_addr, spec.target_addr))
}

pub(crate) fn record_bind_failure(
    failed: &mut HashMap<ForwardSpec, FailedBind>,
    spec: ForwardSpec,
    err: &io::Error,
    now: Instant,
) -> bool {
    let raw = err.raw_os_error();
    let should_log = failed.get(&spec).is_none_or(|prev| !prev.logged || prev.raw_os_error != raw);
    let retry_after = now + bind_backoff(raw);
    failed.insert(
        spec,
        FailedBind {
            raw_os_error: raw,
            retry_after,
            logged: true,
        },
    );
    should_log
}

#[cfg(windows)]
mod runtime {
    use super::*;
    use std::os::windows::io::AsRawSocket;
    use std::sync::Condvar;
    use serde_json::json;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, SIO_ADDRESS_LIST_QUERY, SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ADDRESS_LIST, WSAIoctl,
    };

    const RESYNC_INTERVAL: Duration = Duration::from_secs(3);

    enum ActiveForwarder {
        Tcp(TcpForwarder),
        Udp(UdpForwarder),
    }

    impl ActiveForwarder {
        fn stop(self) {
            match self {
                ActiveForwarder::Tcp(f) => f.stop(),
                ActiveForwarder::Udp(f) => f.stop(),
            }
        }
    }

    static ACTIVE: AtomicBool = AtomicBool::new(false);
    static WAKE: std::sync::LazyLock<(Mutex<bool>, Condvar)> = std::sync::LazyLock::new(|| (Mutex::new(false), Condvar::new()));
    static SYNC_LOCK: Mutex<()> = Mutex::new(());
    static FORWARDERS: std::sync::LazyLock<Mutex<HashMap<ForwardSpec, ActiveForwarder>>> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
    static FAILED_BINDS: std::sync::LazyLock<Mutex<HashMap<ForwardSpec, FailedBind>>> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
    static LAST_WANT: std::sync::LazyLock<Mutex<HashSet<ForwardSpec>>> = std::sync::LazyLock::new(|| Mutex::new(HashSet::new()));

    /// Queries WinSock `SIO_ADDRESS_LIST_QUERY` for all active local IPv4 and
    /// IPv6 interface addresses on the Windows host.
    pub fn query_windows_host_ips() -> (Vec<String>, Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
        let mut all = BTreeSet::from(["127.0.0.1".to_owned(), "::1".to_owned()]);
        let mut v4_set = BTreeSet::new();
        let mut v6_set = BTreeSet::new();

        if let Ok(sock4) = UdpSocket::bind("127.0.0.1:0") {
            let mut buf = vec![0usize; 2048];
            let cap = (buf.len() * std::mem::size_of::<usize>()) as u32;
            let mut returned = 0u32;
            // SAFETY: `buf` is usize-aligned and sized to `cap` bytes for SOCKET_ADDRESS_LIST.
            let rc = unsafe {
                WSAIoctl(
                    sock4.as_raw_socket() as SOCKET,
                    SIO_ADDRESS_LIST_QUERY,
                    std::ptr::null(),
                    0,
                    buf.as_mut_ptr().cast(),
                    cap,
                    &mut returned,
                    std::ptr::null_mut(),
                    None,
                )
            };
            if rc == 0 && (returned as usize) >= std::mem::size_of::<SOCKET_ADDRESS_LIST>() {
                // SAFETY: WSAIoctl succeeded and filled ` SOCKET_ADDRESS_LIST` inside `buf`.
                unsafe {
                    let list = &*(buf.as_ptr() as *const SOCKET_ADDRESS_LIST);
                    let count = (list.iAddressCount.max(0) as usize).min(256);
                    let addrs = std::slice::from_raw_parts(list.Address.as_ptr(), count);
                    for entry in addrs {
                        if !entry.lpSockaddr.is_null()
                            && (entry.iSockaddrLength as usize) >= std::mem::size_of::<SOCKADDR_IN>()
                            && (*entry.lpSockaddr).sa_family == AF_INET
                        {
                            let sin = &*(entry.lpSockaddr as *const SOCKADDR_IN);
                            let ip = Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes());
                            if !ip.is_unspecified() && !ip.is_multicast() {
                                all.insert(ip.to_string());
                                if !ip.is_loopback() && !(ip.octets()[0] == 169 && ip.octets()[1] == 254) {
                                    v4_set.insert(ip);
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Ok(sock6) = UdpSocket::bind("[::1]:0") {
            let mut buf = vec![0usize; 2048];
            let cap = (buf.len() * std::mem::size_of::<usize>()) as u32;
            let mut returned = 0u32;
            // SAFETY: `buf` is usize-aligned and sized to `cap` bytes for SOCKET_ADDRESS_LIST.
            let rc = unsafe {
                WSAIoctl(
                    sock6.as_raw_socket() as SOCKET,
                    SIO_ADDRESS_LIST_QUERY,
                    std::ptr::null(),
                    0,
                    buf.as_mut_ptr().cast(),
                    cap,
                    &mut returned,
                    std::ptr::null_mut(),
                    None,
                )
            };
            if rc == 0 && (returned as usize) >= std::mem::size_of::<SOCKET_ADDRESS_LIST>() {
                // SAFETY: WSAIoctl succeeded and filled `SOCKET_ADDRESS_LIST` inside `buf`.
                unsafe {
                    let list = &*(buf.as_ptr() as *const SOCKET_ADDRESS_LIST);
                    let count = (list.iAddressCount.max(0) as usize).min(256);
                    let addrs = std::slice::from_raw_parts(list.Address.as_ptr(), count);
                    for entry in addrs {
                        if !entry.lpSockaddr.is_null()
                            && (entry.iSockaddrLength as usize) >= std::mem::size_of::<SOCKADDR_IN6>()
                            && (*entry.lpSockaddr).sa_family == AF_INET6
                        {
                            let sin6 = &*(entry.lpSockaddr as *const SOCKADDR_IN6);
                            let ip = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                            if !ip.is_unspecified() && !ip.is_multicast() {
                                all.insert(ip.to_string());
                                if !ip.is_loopback() && (ip.segments()[0] & 0xffc0) != 0xfe80 {
                                    v6_set.insert(ip);
                                }
                            }
                        }
                    }
                }
            }
        }

        (
            all.into_iter().collect(),
            v4_set.into_iter().collect(),
            v6_set.into_iter().collect(),
        )
    }

    fn clear_all_forwarders() {
        let old: Vec<ActiveForwarder> = FORWARDERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, f)| f)
            .collect();
        FAILED_BINDS.lock().unwrap_or_else(PoisonError::into_inner).clear();
        LAST_WANT.lock().unwrap_or_else(PoisonError::into_inner).clear();
        for f in old {
            f.stop();
        }
    }

    /// Synchronises Windows host interface IPs and published container port
    /// forwarders with the WSL daemon right now.
    pub fn sync_now() {
        sync_inner(false);
    }

    fn sync_inner(force_retry: bool) {
        if !ACTIVE.load(Ordering::Relaxed) {
            return;
        }
        let _guard = SYNC_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        if crate::serve::is_stopped() {
            clear_all_forwarders();
            return;
        }
        let (all_ips, win_v4, win_v6) = query_windows_host_ips();
        let body = json!({ "host_ips": all_ips });
        let resp = match crate::client::request_within("POST", "/kiri/win-ports", Some(&body), true, Some(Duration::from_secs(3))) {
            Ok(r) => r,
            // Do not tear down active port forwarders on a transient HTTP
            // read timeout when WSL is still running and busy.
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => return,
            Err(_) => {
                clear_all_forwarders();
                return;
            }
        };
        if !resp.ok() {
            if resp.status == 503 || resp.error().contains("stopped") || resp.error().contains("did not start") {
                clear_all_forwarders();
            }
            return;
        }
        let payload = resp.json();
        let Some(wsl_ip) = payload["wsl_ip"].as_str().and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
            clear_all_forwarders();
            return;
        };
        let mut published = Vec::new();
        for item in payload["ports"].as_array().into_iter().flatten() {
            let Some(proto) = item["proto"].as_str() else { continue };
            let host_ip = item["host_ip"].as_str().unwrap_or("").to_owned();
            let Some(host_port) = item["host_port"].as_u64().and_then(|p| u16::try_from(p).ok()) else { continue };
            published.push(PublishedPort {
                proto: proto.to_owned(),
                host_ip,
                host_port,
            });
        }
        let want = plan_forwards(wsl_ip, &published, &win_v4, &win_v6);
        let want_set: HashSet<ForwardSpec> = want.iter().cloned().collect();
        let want_changed = {
            let mut prev = LAST_WANT.lock().unwrap_or_else(PoisonError::into_inner);
            if *prev != want_set {
                *prev = want_set.clone();
                true
            } else {
                false
            }
        };
        let retry_failed = force_retry || want_changed;

        let to_stop: Vec<ActiveForwarder> = {
            let mut active = FORWARDERS.lock().unwrap_or_else(PoisonError::into_inner);
            let remove_keys: Vec<ForwardSpec> = active.keys().filter(|k| !want_set.contains(*k)).cloned().collect();
            remove_keys.into_iter().filter_map(|k| active.remove(&k)).collect()
        };
        for f in to_stop {
            f.stop();
        }

        let mut recovered_logs = Vec::new();
        let mut to_log = Vec::new();
        {
            let mut active = FORWARDERS.lock().unwrap_or_else(PoisonError::into_inner);
            let mut failed = FAILED_BINDS.lock().unwrap_or_else(PoisonError::into_inner);
            prune_failed_binds(&mut failed, &want_set);
            let now = Instant::now();
            for spec in want {
                if active.contains_key(&spec) {
                    failed.remove(&spec);
                    continue;
                }
                if !should_attempt_bind(&failed, &spec, now, retry_failed) {
                    continue;
                }
                let started = match spec.proto {
                    Proto::Tcp => TcpForwarder::start(spec.bind_addr, spec.target_addr).map(ActiveForwarder::Tcp),
                    Proto::Udp => UdpForwarder::start(spec.bind_addr, spec.target_addr).map(ActiveForwarder::Udp),
                };
                match started {
                    Ok(fwd) => {
                        if let Some(msg) = record_bind_success(&mut failed, &spec) {
                            recovered_logs.push(msg);
                        }
                        active.insert(spec, fwd);
                    }
                    Err(e) => {
                        if record_bind_failure(&mut failed, spec.clone(), &e, Instant::now()) {
                            to_log.push((spec, e));
                        }
                    }
                }
            }
        }
        for msg in recovered_logs {
            crate::serve::log(&msg);
        }
        for msg in format_cycle_bind_errors(&to_log) {
            crate::serve::log(&msg);
        }
    }

    /// Ensures the WSL daemon has received the Windows host's current interface
    /// IPs right before a container create/start request is processed, without
    /// a staleness window that could miss a recent Wi-Fi or DHCP change.
    pub fn before_container_op() {
        if !ACTIVE.load(Ordering::Relaxed) {
            return;
        }
        sync_inner(false);
    }

    /// Synchronises Windows TCP and UDP port forwarders immediately after a
    /// container start/stop/remove/ports request completes, before the HTTP
    /// response returns to the Docker client.
    pub fn after_container_op() {
        if !ACTIVE.load(Ordering::Relaxed) {
            return;
        }
        sync_inner(true);
    }

    /// Wakes the background port forwarder thread to synchronise with WSL.
    pub fn notify() {
        if !ACTIVE.load(Ordering::Relaxed) {
            return;
        }
        let (m, cv) = &*WAKE;
        *m.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cv.notify_all();
    }

    /// Starts the background Windows port forwarder synchronisation loop.
    pub fn start() {
        if ACTIVE.swap(true, Ordering::SeqCst) {
            return;
        }
        if !crate::win::spawn_logged("kiri-win-ports", || {
            loop {
                sync_inner(false);
                let (m, cv) = &*WAKE;
                let mut signaled = m.lock().unwrap_or_else(PoisonError::into_inner);
                if !*signaled {
                    let (g, _) = cv.wait_timeout(signaled, RESYNC_INTERVAL).unwrap_or_else(PoisonError::into_inner);
                    signaled = g;
                }
                *signaled = false;
            }
        }) {
            ACTIVE.store(false, Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    pub fn set_active_for_test(active: bool) -> bool {
        ACTIVE.swap(active, Ordering::SeqCst)
    }
}

#[cfg(windows)]
pub use runtime::{after_container_op, before_container_op, notify, start, sync_now};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_udp_and_non_loopback_tcp_forwards() {
        let wsl_ip = Ipv4Addr::new(198, 51, 100, 107);
        let win_v4 = vec![
            Ipv4Addr::new(192, 0, 2, 50),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(169, 254, 10, 20), // link-local APIPA ignored for 0.0.0.0 expansion
        ];
        let win_v6 = vec![
            "2001:db8::42".parse::<Ipv6Addr>().unwrap(),
            "fe80::1".parse::<Ipv6Addr>().unwrap(), // link-local ignored for :: expansion
        ];
        let published = vec![
            // -p 18120:18120/udp (produces 0.0.0.0 and :: in daemon)
            PublishedPort { proto: "udp".into(), host_ip: "0.0.0.0".into(), host_port: 18120 },
            PublishedPort { proto: "udp".into(), host_ip: "::".into(), host_port: 18120 },
            // -p 127.0.0.1:18121:18121/udp
            PublishedPort { proto: "udp".into(), host_ip: "127.0.0.1".into(), host_port: 18121 },
            // -p 192.0.2.50:18122:18122/udp
            PublishedPort { proto: "udp".into(), host_ip: "192.0.2.50".into(), host_port: 18122 },
            // -p 127.0.0.1:18079:8080/tcp (left to wslrelay.exe)
            PublishedPort { proto: "tcp".into(), host_ip: "127.0.0.1".into(), host_port: 18079 },
            PublishedPort { proto: "tcp".into(), host_ip: "::1".into(), host_port: 18079 },
            // -p 192.0.2.50:18080:8080/tcp (specific Windows host IP only)
            PublishedPort { proto: "tcp".into(), host_ip: "192.0.2.50".into(), host_port: 18080 },
            // -p 0.0.0.0:18082:8080/tcp (expands to non-loopback Windows IPv4 interfaces)
            PublishedPort { proto: "tcp".into(), host_ip: "0.0.0.0".into(), host_port: 18082 },
            PublishedPort { proto: "tcp".into(), host_ip: "::".into(), host_port: 18082 },
        ];
        let specs = plan_forwards(wsl_ip, &published, &win_v4, &win_v6);
        let expected = vec![
            ForwardSpec {
                proto: Proto::Tcp,
                bind_addr: "192.0.2.50:18080".parse().unwrap(),
                target_addr: "198.51.100.107:18080".parse().unwrap(),
            },
            ForwardSpec {
                proto: Proto::Tcp,
                bind_addr: "192.0.2.50:18082".parse().unwrap(),
                target_addr: "198.51.100.107:18082".parse().unwrap(),
            },
            ForwardSpec {
                proto: Proto::Tcp,
                bind_addr: "198.51.100.1:18082".parse().unwrap(),
                target_addr: "198.51.100.107:18082".parse().unwrap(),
            },
            ForwardSpec {
                proto: Proto::Tcp,
                bind_addr: "[2001:db8::42]:18082".parse().unwrap(),
                target_addr: "198.51.100.107:18082".parse().unwrap(),
            },
            ForwardSpec {
                proto: Proto::Udp,
                bind_addr: "0.0.0.0:18120".parse().unwrap(),
                target_addr: "198.51.100.107:18120".parse().unwrap(),
            },
            ForwardSpec {
                proto: Proto::Udp,
                bind_addr: "127.0.0.1:18121".parse().unwrap(),
                target_addr: "198.51.100.107:18121".parse().unwrap(),
            },
            ForwardSpec {
                proto: Proto::Udp,
                bind_addr: "192.0.2.50:18122".parse().unwrap(),
                target_addr: "198.51.100.107:18122".parse().unwrap(),
            },
            ForwardSpec {
                proto: Proto::Udp,
                bind_addr: "[::]:18120".parse().unwrap(),
                target_addr: "198.51.100.107:18120".parse().unwrap(),
            },
        ];
        assert_eq!(specs, expected);
    }

    #[test]
    fn skips_self_forwarding_in_mirrored_or_bridged_wsl_mode() {
        let mirrored_ip = Ipv4Addr::new(192, 0, 2, 50);
        let win_v4 = vec![mirrored_ip, Ipv4Addr::new(203, 0, 113, 10)];
        let win_v6 = vec!["2001:db8::42".parse::<Ipv6Addr>().unwrap()];
        let published = vec![
            PublishedPort { proto: "udp".into(), host_ip: "0.0.0.0".into(), host_port: 18120 },
            PublishedPort { proto: "udp".into(), host_ip: "127.0.0.1".into(), host_port: 18121 },
            PublishedPort { proto: "tcp".into(), host_ip: "0.0.0.0".into(), host_port: 18082 },
            PublishedPort { proto: "tcp".into(), host_ip: "192.0.2.50".into(), host_port: 18080 },
        ];
        assert!(plan_forwards(mirrored_ip, &published, &win_v4, &win_v6).is_empty());
    }

    #[test]
    fn detects_port_affecting_http_requests() {
        assert!(is_port_affecting_request(b"POST /v1.47/containers/create HTTP/1.1\r\nHost: kiri\r\n\r\n"));
        assert!(is_port_affecting_request(b"POST /containers/abc123/start HTTP/1.1\r\n"));
        assert!(is_port_affecting_request(b"POST /containers/abc123/stop?t=10 HTTP/1.1\r\n"));
        assert!(is_port_affecting_request(b"DELETE /v1.47/containers/abc123?force=1 HTTP/1.1\r\n"));
        assert!(is_port_affecting_request(b"POST /kiri/containers/abc123/ports HTTP/1.1\r\n"));
        assert!(is_port_affecting_request(b"POST /v1.47/networks/open/connect HTTP/1.1\r\n"));
        assert!(is_port_affecting_request(b"POST /networks/open/disconnect?force=1 HTTP/1.1\r\n"));
        assert!(is_port_affecting_request(b"POST /kiri/stop HTTP/1.1\r\n"));
        assert!(!is_port_affecting_request(b"POST /v1.47/networks/create HTTP/1.1\r\n"));
        assert!(!is_port_affecting_request(b"GET /containers/json?all=1 HTTP/1.1\r\n"));
        assert!(!is_port_affecting_request(b"GET /_ping HTTP/1.1\r\n"));
        assert!(!is_port_affecting_request(b"POST /kiri/win-ports HTTP/1.1\r\n"));
    }

    #[test]
    fn udp_forwarder_relays_datagrams_and_replies_per_client_session() {
        // Stand-in for the container's UDP echo service reachable on WSL's eth0 IP.
        let backend = UdpSocket::bind("127.0.0.1:0").unwrap();
        backend.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let echo_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let mut seen_peers = Vec::new();
            for _ in 0..2 {
                let (n, peer) = backend.recv_from(&mut buf).unwrap();
                seen_peers.push(peer);
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                backend.send_to(&reply, peer).unwrap();
            }
            seen_peers
        });

        let fwd = UdpForwarder::start("127.0.0.1:0".parse().unwrap(), backend_addr).unwrap();
        let fwd_addr = fwd.local_addr();

        let client1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        client1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let client2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        client2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        client1.send_to(b"one", fwd_addr).unwrap();
        client2.send_to(b"two", fwd_addr).unwrap();

        let mut r1 = [0u8; 64];
        let (n1, from1) = client1.recv_from(&mut r1).unwrap();
        assert_eq!(&r1[..n1], b"echo:one");
        assert_eq!(from1, fwd_addr);

        let mut r2 = [0u8; 64];
        let (n2, from2) = client2.recv_from(&mut r2).unwrap();
        assert_eq!(&r2[..n2], b"echo:two");
        assert_eq!(from2, fwd_addr);

        // Two distinct clients get distinct backend session sockets.
        let peers = echo_thread.join().unwrap();
        assert_ne!(peers[0], peers[1]);
        fwd.stop();
    }

    #[test]
    fn tcp_forwarder_relays_streams_and_releases_port_on_stop() {
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = backend.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(20)));
            let mut req = Vec::new();
            s.read_to_end(&mut req).unwrap();
            s.write_all(b"reply:").unwrap();
            s.write_all(&req).unwrap();
            let _ = s.shutdown(Shutdown::Write);
        });

        let fwd = (37100..37900)
            .find_map(|port| TcpForwarder::start(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)), backend_addr).ok())
            .expect("free loopback TCP port in 37100..37900");
        let fwd_addr = fwd.local_addr();

        let mut client = {
            let mut last_err = None;
            let mut connected = None;
            for _ in 0..5 {
                match TcpStream::connect_timeout(&fwd_addr, Duration::from_secs(5)) {
                    Ok(s) => {
                        connected = Some(s);
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
            connected.unwrap_or_else(|| panic!("connect to {fwd_addr} failed: {:?}", last_err))
        };
        client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        client.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        client.write_all(b"hello-win-tcp").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).unwrap();
        assert_eq!(resp, b"reply:hello-win-tcp");

        server.join().unwrap();
        fwd.stop();
        // Port is immediately free to bind again after stop().
        let rebound = TcpListener::bind(fwd_addr);
        assert!(rebound.is_ok(), "port should be released after TcpForwarder::stop()");
    }

    #[test]
    fn tcp_forwarder_passes_on_every_end_of_stream() {
        const CONNS: usize = 8;
        const ROUNDS: usize = 40;
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_addr = backend.local_addr().unwrap();
        // Echoes as it reads, and closes only when the client's end of stream arrives.
        std::thread::spawn(move || {
            for s in backend.incoming() {
                let Ok(s) = s else { break };
                std::thread::spawn(move || {
                    let _ = copy_stream(&s, &s);
                });
            }
        });
        let fwd = TcpForwarder::start("127.0.0.1:0".parse().unwrap(), backend_addr).unwrap();
        let fwd_addr = fwd.local_addr();
        let sent = vec![7u8; 100 * 1024];
        for round in 0..ROUNDS {
            std::thread::scope(|s| {
                for _ in 0..CONNS {
                    s.spawn(|| {
                        let mut client = TcpStream::connect(fwd_addr).unwrap();
                        client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                        client.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
                        client.write_all(&sent).unwrap();
                        client.shutdown(Shutdown::Write).unwrap();
                        let mut got = Vec::new();
                        let end = client.read_to_end(&mut got);
                        assert!(end.is_ok(), "round {round}: no end of stream after {} bytes: {end:?}", got.len());
                        assert_eq!(got, sent);
                    });
                }
            });
        }
        fwd.stop();
    }

    #[test]
    fn udp_forwarder_releases_bound_port_on_stop_and_plans_uppercase_protos() {
        for explicit_stop in [true, false] {
            let backend = UdpSocket::bind("127.0.0.1:0").unwrap();
            backend.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let backend_addr = backend.local_addr().unwrap();
            let spoofer = UdpSocket::bind("127.0.0.1:0").unwrap();
            let echo = std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                let (n, peer) = backend.recv_from(&mut buf).unwrap();
                spoofer.send_to(b"spoofed", peer).unwrap();
                backend.send_to(&buf[..n], peer).unwrap();
            });

            // Pick a port outside the OS ephemeral range (49152..65535) so a concurrent
            // `:0` bind in another parallel test thread never steals `fwd_addr` right
            // after `fwd.stop()` releases it.
            let fwd = (38100..38900)
                .find_map(|port| UdpForwarder::start(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)), backend_addr).ok())
                .expect("free loopback UDP port in 38100..38900");
            let fwd_addr = fwd.local_addr();
            let client = UdpSocket::bind("127.0.0.1:0").unwrap();
            client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            client.send_to(b"ping", fwd_addr).unwrap();
            let mut rbuf = [0u8; 64];
            let (n, from) = client.recv_from(&mut rbuf).unwrap();
            assert_eq!(&rbuf[..n], b"ping");
            assert_eq!(from, fwd_addr);
            echo.join().unwrap();

            if explicit_stop {
                fwd.stop();
            } else {
                drop(fwd);
            }
            // Allow brief retries in case a concurrent test's `Command::spawn` on Unix
            // is mid-fork/exec when the socket fd closes.
            let mut rebound = UdpSocket::bind(fwd_addr);
            for _ in 0..50 {
                if rebound.is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
                rebound = UdpSocket::bind(fwd_addr);
            }
            assert!(rebound.is_ok(), "port should be released after UdpForwarder shutdown: {:?}", rebound.err());
        }

        let upper = vec![
            PublishedPort { proto: "UDP".into(), host_ip: "127.0.0.1".into(), host_port: 19123 },
            PublishedPort { proto: "TCP".into(), host_ip: "192.0.2.50".into(), host_port: 19124 },
        ];
        let specs = plan_forwards(Ipv4Addr::new(198, 51, 100, 107), &upper, &[Ipv4Addr::new(192, 0, 2, 50)], &[]);
        assert_eq!(specs.len(), 2);
    }

    #[test]
    fn tcp_forwarder_stops_active_connections_and_enforces_max_conns() {
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let held_sockets = Arc::new(Mutex::new(Vec::new()));
        let held_c = held_sockets.clone();
        let accept_stop = Arc::new(AtomicBool::new(false));
        let accept_stop_c = accept_stop.clone();
        backend.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            while !accept_stop_c.load(Ordering::SeqCst) {
                match backend.accept() {
                    Ok((s, _)) => held_c.lock().unwrap().push(s),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(10)),
                    Err(_) => break,
                }
            }
        });

        let fwd = TcpForwarder::start_with_limit("127.0.0.1:0".parse().unwrap(), backend_addr, 2).unwrap();
        let fwd_addr = fwd.local_addr();

        let mut c1 = TcpStream::connect(fwd_addr).unwrap();
        let mut c2 = TcpStream::connect(fwd_addr).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c1.write_all(b"ping1").unwrap();
        c2.write_all(b"ping2").unwrap();

        let wait = Instant::now();
        while held_sockets.lock().unwrap().len() < 2 {
            assert!(wait.elapsed() < Duration::from_secs(3), "backend did not receive 2 connections");
            std::thread::sleep(Duration::from_millis(10));
        }

        // 3rd simultaneous connection exceeds max_conns=2 and is closed immediately.
        let mut c3 = TcpStream::connect(fwd_addr).unwrap();
        c3.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf3 = [0u8; 16];
        let res3 = c3.read(&mut buf3);
        assert!(matches!(res3, Ok(0) | Err(_)), "3rd connection past max_conns must close immediately");

        // Stopping the forwarder shuts down active sockets so idle readers unblock at once.
        let stop_began = Instant::now();
        fwd.stop();
        assert!(stop_began.elapsed() < Duration::from_secs(2), "TcpForwarder::stop() hung: {:?}", stop_began.elapsed());

        let mut buf1 = [0u8; 16];
        let mut buf2 = [0u8; 16];
        assert!(matches!(c1.read(&mut buf1), Ok(0) | Err(_)));
        assert!(matches!(c2.read(&mut buf2), Ok(0) | Err(_)));

        accept_stop.store(true, Ordering::SeqCst);
        let _ = server.join();
    }

    #[test]
    fn excluded_port_errors_explain_winnat_and_collapse_interfaces() {
        let target: SocketAddr = "172.19.245.10:3002".parse().unwrap();
        let wsaeacces = || io::Error::from_raw_os_error(WSAEACCES_CODE);
        let wsaeaddrinuse = || io::Error::from_raw_os_error(WSAEADDRINUSE_CODE);

        let tcp_v4 = format_bind_error(Proto::Tcp, "10.0.0.123:3002".parse().unwrap(), target, &wsaeacces());
        assert!(tcp_v4.contains("Windows / Hyper-V (winnat) has reserved or excluded port 3002"), "{tcp_v4}");
        assert!(tcp_v4.contains("netsh interface ipv4 show excludedportrange protocol=tcp"), "{tcp_v4}");
        assert!(tcp_v4.contains("pick another host port"), "{tcp_v4}");

        let udp_v6 = format_bind_error(Proto::Udp, "[2001:db8::42]:5353".parse().unwrap(), target, &wsaeacces());
        assert!(udp_v6.contains("netsh interface ipv6 show excludedportrange protocol=udp"), "{udp_v6}");

        // Privileged ports (< 1024) or non-10013 errors do not claim winnat exclusion.
        let low_port = format_bind_error(Proto::Tcp, "10.0.0.123:80".parse().unwrap(), "172.19.245.10:80".parse().unwrap(), &wsaeacces());
        assert!(!low_port.contains("excludedportrange"), "{low_port}");
        let in_use = format_bind_error(Proto::Tcp, "10.0.0.123:3002".parse().unwrap(), target, &wsaeaddrinuse());
        assert!(!in_use.contains("excludedportrange"), "{in_use}");

        // Four host interfaces failing on two excluded ports collapse to two lines instead of eight.
        let ips = ["10.0.0.123", "10.14.0.2", "172.19.240.1", "192.168.0.123"];
        let mut cycle = Vec::new();
        for port in [3002u16, 3003] {
            let tgt: SocketAddr = format!("172.19.245.10:{port}").parse().unwrap();
            for ip in ips {
                cycle.push((
                    ForwardSpec {
                        proto: Proto::Tcp,
                        bind_addr: format!("{ip}:{port}").parse().unwrap(),
                        target_addr: tgt,
                    },
                    wsaeacces(),
                ));
            }
        }
        let lines = format_cycle_bind_errors(&cycle);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].contains("ports: could not bind Tcp port 3002 on 10.0.0.123, 10.14.0.2, 172.19.240.1, 192.168.0.123 -> 172.19.245.10:3002:"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("excludedportrange protocol=tcp"), "{}", lines[0]);
        assert!(
            lines[1].contains("ports: could not bind Tcp port 3003 on 10.0.0.123, 10.14.0.2, 172.19.240.1, 192.168.0.123 -> 172.19.245.10:3003:"),
            "{}",
            lines[1]
        );
    }

    #[test]
    fn failed_binds_back_off_deduplicate_logs_prune_and_log_recovery() {
        let mut failed: HashMap<ForwardSpec, FailedBind> = HashMap::new();
        let spec_excl = ForwardSpec {
            proto: Proto::Tcp,
            bind_addr: "10.0.0.123:3002".parse().unwrap(),
            target_addr: "172.19.245.10:3002".parse().unwrap(),
        };
        let spec_busy = ForwardSpec {
            proto: Proto::Tcp,
            bind_addr: "10.0.0.123:8080".parse().unwrap(),
            target_addr: "172.19.245.10:8080".parse().unwrap(),
        };
        let t0 = Instant::now();

        assert_eq!(bind_backoff(Some(WSAEACCES_CODE)), Duration::from_secs(60));
        assert_eq!(bind_backoff(Some(WSAEADDRINUSE_CODE)), Duration::from_secs(15));

        assert!(should_attempt_bind(&failed, &spec_excl, t0, false));
        assert!(record_bind_failure(&mut failed, spec_excl.clone(), &io::Error::from_raw_os_error(WSAEACCES_CODE), t0));
        assert!(record_bind_failure(&mut failed, spec_busy.clone(), &io::Error::from_raw_os_error(WSAEADDRINUSE_CODE), t0));

        // 3 s poll ticks do not retry before retry_after unless forced.
        assert!(!should_attempt_bind(&failed, &spec_excl, t0 + Duration::from_secs(3), false));
        assert!(!should_attempt_bind(&failed, &spec_excl, t0 + Duration::from_secs(59), false));
        assert!(should_attempt_bind(&failed, &spec_excl, t0 + Duration::from_secs(60), false));
        assert!(should_attempt_bind(&failed, &spec_excl, t0 + Duration::from_secs(3), true));

        assert!(!should_attempt_bind(&failed, &spec_busy, t0 + Duration::from_secs(14), false));
        assert!(should_attempt_bind(&failed, &spec_busy, t0 + Duration::from_secs(15), false));

        // Repeated failure with the same raw_os_error stays silent; a changed error logs once.
        let t1 = t0 + Duration::from_secs(60);
        assert!(!record_bind_failure(&mut failed, spec_excl.clone(), &io::Error::from_raw_os_error(WSAEACCES_CODE), t1));
        assert!(record_bind_failure(&mut failed, spec_excl.clone(), &io::Error::from_raw_os_error(WSAEADDRINUSE_CODE), t1));
        assert!(!record_bind_failure(&mut failed, spec_excl.clone(), &io::Error::from_raw_os_error(WSAEADDRINUSE_CODE), t1));

        // Recovery after a logged failure clears the entry and emits a single bound notice.
        assert_eq!(
            record_bind_success(&mut failed, &spec_excl).as_deref(),
            Some("ports: bound Tcp 10.0.0.123:3002 -> 172.19.245.10:3002")
        );
        assert_eq!(record_bind_success(&mut failed, &spec_excl), None);

        // Pruning drops specs no longer wanted by any running container.
        let want_none: HashSet<ForwardSpec> = HashSet::new();
        prune_failed_binds(&mut failed, &want_none);
        assert!(failed.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn before_container_op_syncs_immediately_without_two_second_skip() {
        let prev_active = runtime::set_active_for_test(true);
        if crate::serve::is_stopped() {
            crate::serve::set_stopped(false);
        }

        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 35\r\n\r\n{\"wsl_ip\":\"172.24.0.2\",\"ports\":[]}";
        let wire1 = crate::client::mock_reply(reply);
        let wire2 = crate::client::mock_reply(reply);

        // Two back-to-back calls within milliseconds must both push `host_ips`
        // so a Wi-Fi/DHCP change right after a background sync is never missed.
        before_container_op();
        before_container_op();

        runtime::set_active_for_test(prev_active);

        let req1 = String::from_utf8_lossy(&wire1.lock().unwrap()).into_owned();
        let req2 = String::from_utf8_lossy(&wire2.lock().unwrap()).into_owned();
        assert!(req1.starts_with("POST /kiri/win-ports ") && req1.contains("\"host_ips\""), "{req1}");
        assert!(req2.starts_with("POST /kiri/win-ports ") && req2.contains("\"host_ips\""), "{req2}");
    }
}

//! `kiri hostrelay`: lets Kiri's engine and containers in WSL2 reach services
//! on Windows' own loopback (`127.0.0.1` / `[::1]`): both Windows loopback
//! proxies (`127.0.0.1:7892`, where most Windows proxy apps listen) and
//! `host.docker.internal` / `host.kiri.internal` (`192.168.65.254`). In
//! WSL's default NAT networking the distro's 127.0.0.1 is its own, and
//! Windows' firewall keeps the WSL network away from Windows' ports, so a
//! service or proxy on Windows' loopback was unreachable from WSL and
//! containers.
//!
//! The connections take the way kiri-win already talks to WSL: a wsl.exe
//! process's stdin and stdout. kiri-win (crates/kiri-win/src/relay.rs)
//! starts this and asks it to LISTEN for static proxy ports (on the distro's
//! 127.0.0.1) and LISTEN_HOST for the dynamic `192.168.65.254` catch-all
//! host-gateway listener (using `SO_ORIGINAL_DST` with nftables DNAT on
//! `iifname "kiri*"` and local `OUTPUT` for TCP ports != 53). Each connection
//! goes back as frames, and kiri-win dials Windows' loopback (`127.0.0.1`,
//! and `[::1]` where that doesn't answer at once).
//!
//! Both ends share this file. Frames are the bridge's (crates/kiri/src/bridge.rs):
//! kind, connection id (u32 BE), length (u32 BE), then the data.

// Each build uses one end: the WSL end in Linux's kiri, the Windows end in
// kiri-win. The tests run both.
#![allow(dead_code)]

use kiri_common::frame::{header, read_frame};
#[cfg(target_os = "linux")]
use kiri_common::{
    held::{self, Holds},
    netlink::Queue,
};
use std::collections::HashMap;
use std::io::{self, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

/// WSL → Windows: a connection to the proxy or host-gateway on the port in the data (u16 BE);
/// then 1 to be told with OPENED when it is made.
pub const OPEN: u8 = 1;
pub const DATA: u8 = 2;
/// No more data from this side (a half-close).
pub const EOF: u8 = 3;
/// The connection is gone, both ways.
pub const CLOSE: u8 = 4;
/// Windows → WSL: listen for this Windows port (u16 BE).
pub const LISTEN: u8 = 6;
/// WSL → Windows: the Windows port, then the distro's port that leads to
/// it (both u16 BE); 0 when it could not listen.
pub const LISTENING: u8 = 7;
/// Windows → WSL: start the dynamic `192.168.65.254` catch-all host-gateway
/// listener (empty data, or a 4-byte IPv4 override; then 1 when this end
/// knows OPENED).
pub const LISTEN_HOST: u8 = 8;
/// WSL → Windows: the distro's catch-all host-gateway port (u16 BE), or 0
/// when it could not listen or configure nftables.
pub const LISTENING_HOST: u8 = 9;
/// Windows → WSL: the connection asked for with OPEN is made (#1357).
pub const OPENED: u8 = 10;

/// What `host.docker.internal`, `host.kiri.internal`, and `host-gateway`
/// resolve to inside WSL 2 containers when the Windows host relay is active,
/// matching Docker Desktop.
pub const WSL_HOST_ADDR: [u8; 4] = [192, 168, 65, 254];
pub const WSL_HOST_ADDR_STR: &str = "192.168.65.254";

/// LISTEN_HOST's data from this version: `dial_side` knows OPENED.
pub fn listen_host() -> [u8; 5] {
    let [a, b, c, d] = WSL_HOST_ADDR;
    [a, b, c, d, 1]
}

/// True when running under Microsoft's WSL 2 kernel.
pub fn is_wsl() -> bool {
    #[cfg(target_os = "linux")]
    {
        static WSL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *WSL.get_or_init(|| {
            std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .is_ok_and(|r| r.to_ascii_lowercase().contains("microsoft"))
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(unix)]
const HOST_LOCK_FILE: &str = "/run/kiri-hostrelay.lock";
#[cfg(unix)]
const HOST_PID_FILE: &str = "/run/kiri-hostrelay.pid";

/// Checks whether a Linux `/proc/<pid>/cmdline` (NUL-separated argv) belongs
/// to `kiri hostrelay` (empty cmdline also excludes unreaped zombies).
fn is_hostrelay_cmdline(cmdline: &[u8]) -> bool {
    let mut args = cmdline.split(|&b| b == 0);
    let Some(argv0) = args.next() else { return false };
    let Some(argv1) = args.next() else { return false };
    !argv0.is_empty() && argv1 == b"hostrelay"
}

#[cfg(unix)]
fn read_pid_file(path: &std::path::Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse::<u32>().ok().filter(|&p| p > 0)
}

#[cfg(unix)]
fn write_pid_file(path: &std::path::Path, pid: u32) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{pid}.tmp"));
    let tmp = std::path::PathBuf::from(tmp);
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(&tmp)?;
    if let Err(e) = file.write_all(format!("{pid}\n").as_bytes()).and_then(|()| file.flush()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(unix)]
fn pid_is_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 checks process existence without sending a signal.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(unix)]
fn pid_file_alive(path: &std::path::Path, verify: impl FnOnce(u32) -> bool) -> bool {
    read_pid_file(path).is_some_and(|pid| pid_is_alive(pid) && verify(pid))
}

#[cfg(target_os = "linux")]
fn hostrelay_pid_matches(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| is_hostrelay_cmdline(&c))
}

/// True when running on WSL 2 with a live `kiri hostrelay` process owning
/// `192.168.65.254` (verified via `/run/kiri-hostrelay.pid`, `kill(pid, 0)`,
/// and `/proc/<pid>/cmdline`, catching unclean exits without `getifaddrs()`).
pub fn wsl_host_active() -> bool {
    #[cfg(target_os = "linux")]
    {
        is_wsl() && pid_file_alive(std::path::Path::new(HOST_PID_FILE), hostrelay_pid_matches)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Neither end sends more data than this in a frame.
const CHUNK: usize = 64 * 1024;
/// Frames waiting for one connection's writer. When it is full the reader
/// waits, which slows the other connections too; a proxy relay has a few
/// connections that all keep reading, and nothing grows without bound.
const QUEUE: usize = 64;

pub type Out = Arc<Mutex<dyn Write + Send>>;

pub fn send(out: &Out, kind: u8, id: u32, data: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(9 + data.len());
    frame.extend_from_slice(&header(kind, id, data.len()));
    frame.extend_from_slice(data);
    let mut w = out.lock().unwrap_or_else(PoisonError::into_inner);
    w.write_all(&frame)?;
    w.flush()
}

fn port_of(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

enum Op {
    Data(Vec<u8>),
    Eof,
}

struct Entry {
    tx: SyncSender<Op>,
    /// Set once the connection is made; a CLOSE before then just forgets it.
    stream: Option<Arc<TcpStream>>,
}

#[derive(Default)]
struct State {
    closed: bool,
    entries: HashMap<u32, Entry>,
}

/// The connections open through one relay, by id.
#[derive(Default)]
pub struct Conns(Mutex<State>);

struct CloseAll(Arc<Conns>);

impl Drop for CloseAll {
    fn drop(&mut self) {
        self.0.close_all();
    }
}

impl Conns {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new connection: what arrives for it waits here until it is made.
    fn open(&self, id: u32) -> Option<Receiver<Op>> {
        let (tx, rx) = sync_channel(QUEUE);
        let prev = {
            let mut s = self.state();
            if s.closed {
                return None;
            }
            s.entries.insert(id, Entry { tx, stream: None })
        };
        if let Some(prev) = prev
            && let Some(stream) = prev.stream
        {
            let _ = stream.shutdown(Shutdown::Both);
        }
        Some(rx)
    }

    fn close(&self, id: u32) -> bool {
        let Some(e) = self.state().entries.remove(&id) else { return false };
        if let Some(s) = e.stream {
            let _ = s.shutdown(Shutdown::Both);
        }
        true
    }

    fn close_all(&self) {
        let entries = {
            let mut s = self.state();
            s.closed = true;
            std::mem::take(&mut s.entries)
        };
        for (_, e) in entries {
            if let Some(s) = e.stream {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }

    /// A frame for one of the connections.
    fn dispatch(&self, kind: u8, id: u32, data: Vec<u8>) {
        let op = match kind {
            DATA => Op::Data(data),
            EOF => Op::Eof,
            CLOSE => {
                self.close(id);
                return;
            }
            _ => return,
        };
        // Sent outside the lock: a full queue waits for its own writer only.
        let tx = self.state().entries.get(&id).map(|e| e.tx.clone());
        if let Some(tx) = tx {
            let _ = tx.send(op);
        }
    }
}

/// Joins `stream` to connection `id`: what it reads goes to the other end
/// as DATA, then EOF; what arrives for it (`rx`) is written to it.
fn attach(conns: &Arc<Conns>, out: &Out, id: u32, rx: Receiver<Op>, stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    // Shared, not `try_clone`d: on Windows `shutdown` on a duplicate of a socket from
    // `connect_timeout` can fail with `WSAENOTCONN`, losing the end of stream.
    let stream = Arc::new(stream);
    let (reader, writer) = (stream.clone(), stream.clone());
    let (attached, to_shutdown) = {
        let mut s = conns.state();
        match s.entries.get_mut(&id) {
            Some(e) => (true, e.stream.replace(stream)),
            // Closed while it was being made.
            None => (false, Some(stream)),
        }
    };
    if let Some(s) = to_shutdown {
        let _ = s.shutdown(Shutdown::Both);
    }
    if !attached {
        return;
    }
    // Each half that ends counts; the second one forgets the connection.
    let halves = Arc::new(AtomicU8::new(0));
    let done = {
        let conns = conns.clone();
        let halves = halves.clone();
        move || {
            if halves.fetch_add(1, Ordering::SeqCst) == 1 {
                conns.close(id);
            }
        }
    };
    let done2 = done.clone();
    let (c, o) = (conns.clone(), out.clone());
    // Not `thread::spawn`, which panics when out of threads and so ends the
    // relay: only this connection closes, and the other end is told.
    let wrote = std::thread::Builder::new().spawn(move || {
        let mut writer = &*writer;
        for op in rx {
            match op {
                Op::Data(d) => {
                    if writer.write_all(&d).is_err() {
                        let _ = writer.shutdown(Shutdown::Both);
                        c.close(id);
                        let _ = send(&o, CLOSE, id, &[]);
                        return;
                    }
                }
                Op::Eof => {
                    let _ = writer.shutdown(Shutdown::Write);
                    break;
                }
            }
        }
        done2();
    });
    let o = out.clone();
    let c = conns.clone();
    let read = std::thread::Builder::new().spawn(move || {
        let mut reader = &*reader;
        let mut buf = vec![0u8; CHUNK];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    if send(&o, EOF, id, &[]).is_err() {
                        c.close(id);
                    }
                    break;
                }
                Ok(n) => {
                    if send(&o, DATA, id, &buf[..n]).is_err() {
                        c.close(id);
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    // Gone while the other end may still be sending: say so.
                    if c.close(id) {
                        let _ = send(&o, CLOSE, id, &[]);
                    }
                    break;
                }
            }
        }
        done();
    });
    if (wrote.is_err() || read.is_err()) && conns.close(id) {
        let _ = send(out, CLOSE, id, &[]);
    }
}

/// The WSL end (`kiri hostrelay`): listens as kiri-win asks and sends each
/// connection over `out`, until kiri-win goes, and the listeners with it.
pub fn listen_side(input: impl Read, out: &Out) -> io::Result<()> {
    // Declared before `_close` so open connections drop (freeing FDs) before
    // `HostGateway::drop` acquires the teardown lock.
    #[cfg(target_os = "linux")]
    let mut host_gateway: Option<HostGateway> = None;
    let conns = Arc::new(Conns::default());
    let _close = CloseAll(conns.clone());
    let next = Arc::new(AtomicU32::new(1));
    let mut listening: HashMap<u16, u16> = HashMap::new();
    let mut r = BufReader::with_capacity(CHUNK, input);
    while let Some((kind, id, data)) = read_frame(&mut r)? {
        match kind {
            LISTEN => {
                let Some(target) = port_of(&data, 0) else { continue };
                let local = match listening.get(&target) {
                    Some(&p) => p,
                    None => {
                        let p = listen(target, &conns, out, &next).unwrap_or(0);
                        if p != 0 {
                            listening.insert(target, p);
                        }
                        p
                    }
                };
                let mut reply = target.to_be_bytes().to_vec();
                reply.extend_from_slice(&local.to_be_bytes());
                send(out, LISTENING, 0, &reply)?;
            }
            LISTEN_HOST => {
                #[cfg(target_os = "linux")]
                let port = match &host_gateway {
                    Some(hg) => hg.port,
                    None => {
                        let addr: [u8; 4] = data.get(..4).and_then(|b| b.try_into().ok()).unwrap_or(WSL_HOST_ADDR);
                        match start_host_gateway(addr, data.get(4) == Some(&1), &conns, out, &next) {
                            Ok(hg) => {
                                let p = hg.port;
                                host_gateway = Some(hg);
                                p
                            }
                            Err(_) => 0,
                        }
                    }
                };
                #[cfg(not(target_os = "linux"))]
                let port: u16 = 0;
                send(out, LISTENING_HOST, 0, &port.to_be_bytes())?;
            }
            _ => {
                #[cfg(target_os = "linux")]
                if let (OPENED | CLOSE, Some(g)) = (kind, host_gateway.as_ref().and_then(|g| g.gate.as_ref())) {
                    g.answer(id, kind == OPENED);
                }
                conns.dispatch(kind, id, data);
            }
        }
    }
    Ok(())
}

/// Backoff on transient `accept()` errors (such as `EMFILE` / `ENFILE`) so
/// listener threads never busy-spin.
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);

/// Listens on the distro's loopback for `target`; its port.
fn listen(target: u16, conns: &Arc<Conns>, out: &Out, next: &Arc<AtomicU32>) -> io::Result<u16> {
    let l = TcpListener::bind(("127.0.0.1", 0))?;
    let port = l.local_addr()?.port();
    let (conns, out, next) = (conns.clone(), out.clone(), next.clone());
    std::thread::Builder::new().spawn(move || {
        for s in l.incoming() {
            let s = match s {
                Ok(s) => s,
                Err(e) => {
                    if e.kind() != io::ErrorKind::Interrupted {
                        std::thread::sleep(ACCEPT_ERR_BACKOFF);
                    }
                    continue;
                }
            };
            let id = next.fetch_add(1, Ordering::SeqCst);
            let Some(rx) = conns.open(id) else {
                let _ = s.shutdown(Shutdown::Both);
                return;
            };
            if send(&out, OPEN, id, &target.to_be_bytes()).is_err() {
                conns.close(id);
                let _ = s.shutdown(Shutdown::Both);
                return;
            }
            attach(&conns, &out, id, rx, s);
        }
    })?;
    Ok(port)
}

/// Acquires an exclusive `flock` on `lock_path` (never unlinked so concurrent
/// setup and teardown always synchronize on the same inode).
#[cfg(unix)]
fn lock_host_gateway(lock_path: &std::path::Path) -> io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(lock_path)?;
    loop {
        // SAFETY: `file` owns a valid open descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Serializes host-gateway setup under `lock_path`, publishing `pid` to
/// `pid_path` only after `setup` succeeds and rolling back if publishing fails.
#[cfg(unix)]
fn acquire_host_gateway<T>(
    lock_path: &std::path::Path,
    pid_path: &std::path::Path,
    pid: u32,
    setup: impl FnOnce() -> io::Result<T>,
    rollback: impl FnOnce(T),
) -> io::Result<T> {
    let _lock = lock_host_gateway(lock_path)?;
    let val = setup()?;
    if let Err(e) = write_pid_file(pid_path, pid) {
        if read_pid_file(pid_path) == Some(pid) {
            let _ = std::fs::remove_file(pid_path);
        }
        rollback(val);
        return Err(e);
    }
    Ok(val)
}

/// Serializes host-gateway teardown under `lock_path`, removing `pid_path` and
/// running `teardown` only after verifying `pid` is still the active owner.
#[cfg(unix)]
fn release_host_gateway(lock_path: &std::path::Path, pid_path: &std::path::Path, pid: u32, teardown: impl FnOnce()) {
    let Ok(_lock) = lock_host_gateway(lock_path) else { return };
    if read_pid_file(pid_path) == Some(pid) {
        let _ = std::fs::remove_file(pid_path);
        teardown();
    }
}

/// Active catch-all host-gateway state on Linux (WSL 2): keeps `192.168.65.254/32`
/// on `lo` and `table ip kiri_host` alive until `listen_side` ends, then cleans
/// them up if no newer `kiri hostrelay` has taken ownership.
#[cfg(target_os = "linux")]
struct HostGateway {
    addr: [u8; 4],
    port: u16,
    pid: u32,
    gate: Option<Arc<Gate>>,
}

#[cfg(target_os = "linux")]
impl Drop for HostGateway {
    fn drop(&mut self) {
        // Serialize with any concurrent `start_host_gateway` so an exiting
        // relay can never tear down a newer relay's `lo` address or nftables.
        release_host_gateway(
            std::path::Path::new(HOST_LOCK_FILE),
            std::path::Path::new(HOST_PID_FILE),
            self.pid,
            || {
                let _ = host_net::remove_nft();
                let _ = host_net::del_lo_addr(self.addr);
            },
        );
    }
}

/// Checks whether `SO_ORIGINAL_DST` returned a valid host-gateway target port
/// destined to `host_addr` (non-zero and not TCP port 53).
fn host_gateway_target(dst_ip: [u8; 4], dst_port: u16, host_addr: [u8; 4]) -> Option<u16> {
    (dst_ip == host_addr && dst_port != 0 && dst_port != 53).then_some(dst_port)
}

#[cfg(target_os = "linux")]
fn original_dst_port(fd: std::os::fd::RawFd, host_addr: [u8; 4]) -> Option<u16> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    // SAFETY: `SO_ORIGINAL_DST` fills `sockaddr_in` with the pre-DNAT destination.
    unsafe {
        let mut dst: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if libc::getsockopt(fd, libc::SOL_IP, SO_ORIGINAL_DST, (&mut dst as *mut libc::sockaddr_in).cast(), &mut len) != 0 {
            return None;
        }
        host_gateway_target(dst.sin_addr.s_addr.to_ne_bytes(), u16::from_be(dst.sin_port), host_addr)
    }
}

/// Connections to the host gateway wait here for Windows' answer, so a port
/// nobody listens on there is refused (see `kiri_common::held`).
#[cfg(target_os = "linux")]
struct Gate {
    queue: Queue,
    /// By the client's connection: the relay's, and what came for it already.
    holds: Mutex<Holds<(u32, Receiver<Op>)>>,
}

#[cfg(target_os = "linux")]
impl Gate {
    fn new() -> io::Result<Gate> {
        use std::os::fd::AsRawFd;
        let mut last = io::Error::from(io::ErrorKind::AddrInUse);
        for num in held::QUEUES {
            let sock = host_net::socket(libc::NETLINK_NETFILTER)?;
            let on: libc::c_int = 1;
            // A burst that overflows the socket is not an error to stop for.
            // SAFETY: an int option of a socket this function owns.
            unsafe { libc::setsockopt(sock.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_NO_ENOBUFS, (&raw const on).cast(), 4) };
            match Queue::bind(sock, num, held::COPY_RANGE) {
                Ok(queue) => return Ok(Gate { queue, holds: Mutex::default() }),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn holds(&self) -> std::sync::MutexGuard<'_, Holds<(u32, Receiver<Op>)>> {
        self.holds.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Windows said whether connection `id` is made.
    fn answer(&self, id: u32, open: bool) {
        let mut holds = self.holds();
        let key = holds.waiting().find(|(_, c)| c.0 == id).map(|(k, _)| k);
        if let Some(key) = key
            && let Some(packet) = holds.answer(key, open, Instant::now())
        {
            held::release(&self.queue, packet, open);
        }
    }

    /// Asks Windows for a connection for each first packet, until the relay ends.
    fn run(&self, conns: &Arc<Conns>, out: &Out, next: &AtomicU32) {
        loop {
            let packets = match self.queue.packets() {
                Ok(p) => p,
                // The read's timeout: a moment to look at what waited too long.
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => Vec::new(),
                Err(_) => {
                    std::thread::sleep(ACCEPT_ERR_BACKOFF);
                    Vec::new()
                }
            };
            if conns.state().closed {
                return;
            }
            let (late, gone) = self.holds().expire(Instant::now());
            for packet in late {
                held::release(&self.queue, packet, false);
            }
            // Their receivers go first: one that is full stops the frames' reader.
            let gone: Vec<u32> = gone.into_iter().map(|(id, _)| id).collect();
            for id in gone {
                conns.close(id);
                let _ = send(out, CLOSE, id, &[]);
            }
            for p in packets {
                let mut ask = None;
                held::take(&mut self.holds(), &self.queue, &p, Instant::now(), |port| {
                    let id = next.fetch_add(1, Ordering::SeqCst);
                    ask = Some((id, port));
                    conns.open(id).map(|rx| (id, rx))
                });
                // Without the lock: `out` may wait, and `answer` needs it.
                if let Some((id, port)) = ask {
                    let [hi, lo] = port.to_be_bytes();
                    if send(out, OPEN, id, &[hi, lo, 1]).is_err() {
                        self.answer(id, false);
                        conns.close(id);
                    }
                }
            }
        }
    }

    /// The relay's connection already made for the client at `peer`.
    fn claim(&self, peer: std::net::SocketAddr, port: u16) -> Option<(u32, Receiver<Op>)> {
        let std::net::SocketAddr::V4(peer) = peer else { return None };
        self.holds().claim((peer.ip().octets(), peer.port()), port, Instant::now())
    }
}

/// Binds the catch-all listener on `addr` and installs its nftables. With
/// `answers`, connections wait for Windows' answer where the kernel can.
#[cfg(target_os = "linux")]
fn open_host_gateway(addr: [u8; 4], answers: bool) -> io::Result<(TcpListener, u16, Option<Arc<Gate>>)> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::from(addr), 0))?;
    let port = listener.local_addr()?.port();
    if answers
        && let Ok(gate) = Gate::new()
        && host_net::install_nft(addr, port, Some(gate.queue.num())).is_ok()
    {
        return Ok((listener, port, Some(Arc::new(gate))));
    }
    host_net::install_nft(addr, port, None)?;
    Ok((listener, port, None))
}

/// Takes the gateway's connections, in threads that end with the relay.
#[cfg(target_os = "linux")]
fn serve_host_gateway(
    listener: TcpListener,
    addr: [u8; 4],
    gate: Option<Arc<Gate>>,
    conns: &Arc<Conns>,
    out: &Out,
    next: &Arc<AtomicU32>,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    if let Some(gate) = gate.clone() {
        let (conns, out, next) = (conns.clone(), out.clone(), next.clone());
        std::thread::Builder::new().name("kiri-hostrelay-hold".into()).spawn(move || gate.run(&conns, &out, &next))?;
    }
    let (conns, out, next) = (conns.clone(), out.clone(), next.clone());
    std::thread::Builder::new().name("kiri-hostrelay-gw".into()).spawn(move || {
        loop {
            // With its address: one that was reset already can't give it.
            let (s, peer) = match listener.accept() {
                Ok(s) => s,
                Err(e) => {
                    if e.kind() != io::ErrorKind::Interrupted {
                        std::thread::sleep(ACCEPT_ERR_BACKOFF);
                    }
                    continue;
                }
            };
            let Some(target) = original_dst_port(s.as_raw_fd(), addr) else {
                let _ = s.shutdown(Shutdown::Both);
                continue;
            };
            if let Some((id, rx)) = gate.as_ref().and_then(|g| g.claim(peer, target)) {
                attach(&conns, &out, id, rx, s);
                continue;
            }
            let id = next.fetch_add(1, Ordering::SeqCst);
            let Some(rx) = conns.open(id) else {
                let _ = s.shutdown(Shutdown::Both);
                return;
            };
            if send(&out, OPEN, id, &target.to_be_bytes()).is_err() {
                conns.close(id);
                let _ = s.shutdown(Shutdown::Both);
                return;
            }
            attach(&conns, &out, id, rx, s);
        }
    })?;
    Ok(())
}

/// Assigns `addr/32` to `lo`, binds a catch-all TCP listener on `addr:0`,
/// installs `table ip kiri_host` nftables DNAT + input guard rules, and spawns
/// the accept loop that extracts each connection's target port via
/// `SO_ORIGINAL_DST`.
#[cfg(target_os = "linux")]
fn start_host_gateway(
    addr: [u8; 4],
    answers: bool,
    conns: &Arc<Conns>,
    out: &Out,
    next: &Arc<AtomicU32>,
) -> io::Result<HostGateway> {
    let pid = std::process::id();
    let (listener, port, gate, added) = acquire_host_gateway(
        std::path::Path::new(HOST_LOCK_FILE),
        std::path::Path::new(HOST_PID_FILE),
        pid,
        || {
            let added = host_net::add_lo_addr(addr)?;
            match open_host_gateway(addr, answers) {
                Ok((listener, port, gate)) => Ok((listener, port, gate, added)),
                Err(e) => {
                    if added {
                        let _ = host_net::del_lo_addr(addr);
                    }
                    Err(e)
                }
            }
        },
        |(_, _, _, added)| {
            let _ = host_net::remove_nft();
            if added {
                let _ = host_net::del_lo_addr(addr);
            }
        },
    )?;
    if let Err(e) = serve_host_gateway(listener, addr, gate.clone(), conns, out, next) {
        release_host_gateway(
            std::path::Path::new(HOST_LOCK_FILE),
            std::path::Path::new(HOST_PID_FILE),
            pid,
            || {
                let _ = host_net::remove_nft();
                if added {
                    let _ = host_net::del_lo_addr(addr);
                }
            },
        );
        return Err(e);
    }
    Ok(HostGateway { addr, port, pid, gate })
}

/// Minimal rtnetlink and nf_tables netlink helpers for WSL 2's catch-all
/// `192.168.65.254` host-gateway listener (`kiri hostrelay` runs in minimal
/// WSL distros with neither `ip` nor `nft` binaries).
#[cfg(target_os = "linux")]
mod host_net {
    use kiri_common::held;
    use kiri_common::netlink::{Msg, nfgen};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_ACK: u16 = 0x4;
    const NLM_F_EXCL: u16 = 0x200;
    const NLM_F_CREATE: u16 = 0x400;
    const NLM_F_APPEND: u16 = 0x800;

    const RTM_NEWADDR: u16 = 20;
    const RTM_DELADDR: u16 = 21;
    const IFA_ADDRESS: u16 = 1;
    const IFA_LOCAL: u16 = 2;

    const NFNL_SUBSYS_NFTABLES: u16 = 10;
    const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
    const NFNL_MSG_BATCH_END: u16 = 0x11;
    const NFT_MSG_NEWTABLE: u16 = 0;
    const NFT_MSG_DELTABLE: u16 = 2;
    const NFT_MSG_NEWCHAIN: u16 = 3;
    const NFT_MSG_NEWRULE: u16 = 6;

    pub const TABLE: &str = "kiri_host";
    const BRIDGE_PREFIX: &[u8] = b"kiri";
    const META_IIFNAME: u32 = 6;
    const META_L4PROTO: u32 = 16;
    /// Runs after conntrack (-200) and before `table ip kiri` (-100) so
    /// host-gateway traffic is never caught by published-port DNAT rules.
    const NAT_PRIORITY: i32 = -110;

    pub fn socket(protocol: i32) -> io::Result<OwnedFd> {
        // SAFETY: plain socket creation; owned immediately.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor owned only here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    struct Netlink {
        fd: OwnedFd,
        seq: u32,
        buf: Vec<u8>,
    }

    impl Netlink {
        fn open(protocol: i32) -> io::Result<Self> {
            Ok(Self { fd: socket(protocol)?, seq: 1, buf: vec![0u8; 16 * 1024] })
        }

        fn request(&mut self, msgs: &mut [Msg]) -> io::Result<()> {
            let mut out = Vec::new();
            let first = self.seq;
            for m in msgs.iter_mut() {
                out.extend_from_slice(m.finish(self.seq));
                self.seq += 1;
            }
            // SAFETY: sending our own buffer on our own socket.
            if unsafe { libc::send(self.fd.as_raw_fd(), out.as_ptr().cast(), out.len(), 0) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut acked = 0;
            let want = msgs.iter().filter(|m| u16::from_ne_bytes([m.buf[6], m.buf[7]]) & NLM_F_ACK != 0).count();
            while acked < want {
                // SAFETY: receiving into our own buffer on our own socket.
                let n = unsafe { libc::recv(self.fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                let n = n as usize;
                let mut off = 0;
                while off + 16 <= n {
                    let len = u32::from_ne_bytes(self.buf[off..off + 4].try_into().expect("4")) as usize;
                    let ty = u16::from_ne_bytes(self.buf[off + 4..off + 6].try_into().expect("2"));
                    let seq = u32::from_ne_bytes(self.buf[off + 8..off + 12].try_into().expect("4"));
                    if len < 16 || off + len > n {
                        break;
                    }
                    if ty == NLMSG_ERROR && seq >= first && seq < self.seq {
                        let code = i32::from_ne_bytes(self.buf[off + 16..off + 20].try_into().expect("4"));
                        acked += 1;
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                    } else if ty == NLMSG_DONE {
                        acked = want;
                    }
                    off += (len + 3) & !3;
                }
            }
            Ok(())
        }
    }

    fn lo_index() -> io::Result<u32> {
        // SAFETY: valid NUL-terminated static C string.
        let i = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        if i == 0 {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no lo interface"));
        }
        Ok(i)
    }

    fn lo_addr_msg(ty: u16, flags: u16, index: u32, addr: [u8; 4]) -> Msg {
        let mut m = Msg::new(ty, flags);
        let mut ifa = [0u8; 8];
        ifa[0] = libc::AF_INET as u8;
        ifa[1] = 32;
        ifa[3] = libc::RT_SCOPE_HOST;
        ifa[4..8].copy_from_slice(&index.to_ne_bytes());
        m.raw(&ifa).attr(IFA_LOCAL, &addr).attr(IFA_ADDRESS, &addr);
        m
    }

    /// Adds `addr/32` to `lo`. Returns `Ok(true)` if added, `Ok(false)` if already present.
    pub fn add_lo_addr(addr: [u8; 4]) -> io::Result<bool> {
        let index = lo_index()?;
        let mut nl = Netlink::open(libc::NETLINK_ROUTE)?;
        let msg = lo_addr_msg(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, index, addr);
        match nl.request(&mut [msg]) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Removes `addr/32` from `lo`; already absent is fine.
    pub fn del_lo_addr(addr: [u8; 4]) -> io::Result<()> {
        let index = lo_index()?;
        let mut nl = Netlink::open(libc::NETLINK_ROUTE)?;
        let msg = lo_addr_msg(RTM_DELADDR, NLM_F_ACK, index, addr);
        match nl.request(&mut [msg]) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn nft(msg: u16, flags: u16) -> Msg {
        let mut m = Msg::new((NFNL_SUBSYS_NFTABLES << 8) | msg, flags);
        m.raw(&nfgen(libc::NFPROTO_IPV4 as u8, 0));
        m
    }

    /// Linux 3.13+ compatible table clear: add (no-op if present), then delete.
    fn clear_table() -> [Msg; 2] {
        let mut add = nft(NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
        add.attr_str(1, TABLE);
        let mut delete = nft(NFT_MSG_DELTABLE, NLM_F_ACK);
        delete.attr_str(1, TABLE);
        [add, delete]
    }

    fn chain(name: &str, hook: u32, priority: i32, kind: &str) -> Msg {
        let mut c = nft(NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
        c.attr_str(1, TABLE).attr_str(3, name);
        c.nest(4).attr_be32(1, hook).attr_be32(2, priority as u32).end();
        c.attr_be32(5, libc::NF_ACCEPT as u32).attr_str(7, kind);
        c
    }

    /// `[iifname "kiri*"] ip daddr <addr> tcp dport != 53 dnat to <addr>:<port>`.
    pub fn dnat_rule(chain: &str, addr: [u8; 4], port: u16, from_bridges: bool) -> Msg {
        let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND);
        rule.attr_str(1, TABLE).attr_str(2, chain);
        rule.nest(4);
        if from_bridges {
            rule.nft_meta(META_IIFNAME).nft_cmp(0, BRIDGE_PREFIX);
        }
        rule.nft_payload(1, 16, 4).nft_cmp(0, &addr); // ip daddr
        rule.nft_meta(META_L4PROTO).nft_cmp(0, &[libc::IPPROTO_TCP as u8]);
        rule.nft_payload(2, 2, 2).nft_cmp(1, &53u16.to_be_bytes()); // dport
        // immediate reg 1 = addr, reg 2 = port; nat dnat ip addr reg 1 proto reg 2
        rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 1).nest(2).attr(1, &addr).end().end().end();
        rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 2).nest(2).attr(1, &port.to_be_bytes()).end().end().end();
        rule.nest(1).attr_str(1, "nat").nest(2).attr_be32(1, 1).attr_be32(2, libc::AF_INET as u32).attr_be32(3, 1).attr_be32(5, 2).attr_be32(7, 2).end().end();
        rule.end();
        rule
    }

    /// `ip daddr <addr> iifname != "kiri*" iifname != "lo" drop`: keeps
    /// external LAN / non-container interfaces off the host-gateway relay.
    pub fn input_guard_rule(addr: [u8; 4]) -> Msg {
        let mut lo_full = [0u8; 16];
        lo_full[..2].copy_from_slice(b"lo");
        let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND);
        rule.attr_str(1, TABLE).attr_str(2, "input");
        rule.nest(4);
        rule.nft_payload(1, 16, 4).nft_cmp(0, &addr); // ip daddr
        rule.nft_meta(META_IIFNAME).nft_cmp(1, BRIDGE_PREFIX);
        rule.nft_meta(META_IIFNAME).nft_cmp(1, &lo_full); // exactly "lo"
        // verdict DROP
        rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
        rule.end();
        rule
    }

    /// With `queue`, first packets wait there before they reach the listener.
    pub fn install_batch(addr: [u8; 4], port: u16, queue: Option<u16>) -> Vec<Msg> {
        let mut begin = Msg::new(NFNL_MSG_BATCH_BEGIN, 0);
        begin.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
        let [add, delete] = clear_table();
        let mut table = nft(NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
        table.attr_str(1, TABLE);
        let pre = chain("prerouting", 0, NAT_PRIORITY, "nat");
        let out = chain("output", 3, NAT_PRIORITY, "nat");
        let input = chain("input", 1, 0, "filter");
        let mut end = Msg::new(NFNL_MSG_BATCH_END, 0);
        end.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
        let mut batch = vec![
            begin,
            add,
            delete,
            table,
            pre,
            out,
            input,
            dnat_rule("prerouting", addr, port, true),
            dnat_rule("output", addr, port, false),
            input_guard_rule(addr),
        ];
        if let Some(queue) = queue {
            batch.extend([
                chain("hold", 1, held::HOLD_PRIORITY, "filter"),
                chain("refuse", 1, held::REFUSE_PRIORITY, "filter"),
                held::hold_rule(TABLE, "hold", addr, port, queue),
                held::refuse_rule(TABLE, "refuse"),
            ]);
        }
        batch.push(end);
        batch
    }

    pub fn install_nft(addr: [u8; 4], port: u16, queue: Option<u16>) -> io::Result<()> {
        let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
        nl.request(&mut install_batch(addr, port, queue))
    }

    pub fn remove_nft() -> io::Result<()> {
        let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
        let mut begin = Msg::new(NFNL_MSG_BATCH_BEGIN, 0);
        begin.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
        let [add, delete] = clear_table();
        let mut end = Msg::new(NFNL_MSG_BATCH_END, 0);
        end.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
        nl.request(&mut [begin, add, delete, end])
    }
}

/// The Windows end: dials the proxy for each connection the WSL end sends,
/// on the ports `allowed` names, and hands LISTENING replies to `listening`.
pub fn dial_side(input: impl Read, out: &Out, allowed: impl Fn(u16) -> bool, listening: impl Fn(u16, u16)) -> io::Result<()> {
    dial_side_with_host(input, out, allowed, listening, |_| {})
}

/// Like [`dial_side`], also delivering `LISTENING_HOST` replies (the WSL
/// catch-all host-gateway relay port, or 0 on failure) to `listening_host`.
pub fn dial_side_with_host(
    input: impl Read,
    out: &Out,
    allowed: impl Fn(u16) -> bool,
    listening: impl Fn(u16, u16),
    listening_host: impl Fn(u16),
) -> io::Result<()> {
    let conns = Arc::new(Conns::default());
    let _close = CloseAll(conns.clone());
    let mut r = BufReader::with_capacity(CHUNK, input);
    while let Some((kind, id, data)) = read_frame(&mut r)? {
        match kind {
            OPEN => {
                let target = port_of(&data, 0).filter(|&p| p != 0 && allowed(p));
                let Some(target) = target else {
                    send(out, CLOSE, id, &[])?;
                    continue;
                };
                let answer = data.get(2) == Some(&1);
                // Data that arrives while it dials waits in the queue.
                let Some(rx) = conns.open(id) else { continue };
                let (c, o) = (conns.clone(), out.clone());
                let dialling = std::thread::Builder::new().spawn(move || match dial(target) {
                    Ok(s) => {
                        // First: the WSL end lets the client in on this.
                        if answer {
                            let _ = send(&o, OPENED, id, &[]);
                        }
                        attach(&c, &o, id, rx, s);
                    }
                    Err(_) => {
                        c.close(id);
                        let _ = send(&o, CLOSE, id, &[]);
                    }
                });
                if dialling.is_err() {
                    conns.close(id);
                    send(out, CLOSE, id, &[])?;
                }
            }
            LISTENING => {
                if let (Some(target), Some(local)) = (port_of(&data, 0), port_of(&data, 2)) {
                    listening(target, local);
                }
            }
            LISTENING_HOST => {
                if let Some(local) = port_of(&data, 0) {
                    listening_host(local);
                }
            }
            _ => conns.dispatch(kind, id, data),
        }
    }
    Ok(())
}

/// How long `127.0.0.1` has before `[::1]` is tried too.
const V4_FIRST: Duration = Duration::from_millis(200);

/// This machine's loopback at `port`: `127.0.0.1`, and `[::1]` for IPv6-only
/// localhost servers such as Node/Vite on Windows. Not one after the other:
/// Windows takes 2 s to say a port is closed, and the client waits for this.
fn dial(port: u16) -> io::Result<TcpStream> {
    let wait = Duration::from_secs(5);
    let (tx, v4) = std::sync::mpsc::channel();
    std::thread::Builder::new().spawn(move || {
        let _ = tx.send(kiri_common::dial::connect_timeout(&([127, 0, 0, 1], port).into(), wait));
    })?;
    let first = v4.recv_timeout(V4_FIRST);
    if let Ok(Ok(s)) = first {
        return Ok(s);
    }
    match kiri_common::dial::connect_timeout(&(std::net::Ipv6Addr::LOCALHOST, port).into(), wait) {
        // 127.0.0.1 may have answered meanwhile: it goes first.
        Ok(s) => Ok(v4.try_recv().ok().and_then(Result::ok).unwrap_or(s)),
        // What 127.0.0.1 said, or will say.
        Err(e) => first.ok().or_else(|| v4.recv().ok()).unwrap_or(Err(e)),
    }
}

/// Where in a proxy address its host and port are, when the host is this
/// machine's loopback: `http://user:pw@127.0.0.1:7892/` → (7892, the span of
/// `127.0.0.1:7892`). Without a port there is nothing to relay.
pub fn loopback(url: &str) -> Option<(u16, std::ops::Range<usize>)> {
    let start = url.find("://").map_or(0, |i| i + 3);
    let rest = &url[start..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let at = rest[..end].rfind('@').map_or(0, |i| i + 1);
    let hostport = &rest[at..end];
    let (host, port) = hostport.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|&p| p != 0)?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    let is_loopback = host == "localhost"
        || host == "::1"
        || host.parse::<std::net::Ipv4Addr>().is_ok_and(|a| a.is_loopback())
        || host
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|a| a.is_loopback() || a.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
    is_loopback.then_some((port, start + at..start + end))
}

/// The distro's own address for a Windows loopback proxy, through the relay.
pub fn relayed(url: &str, map: &HashMap<u16, u16>) -> Option<String> {
    let (port, span) = loopback(url)?;
    let local = map.get(&port)?;
    Some(format!("{}127.0.0.1:{local}{}", &url[..span.start], &url[span.end..]))
}

pub fn run() -> io::Result<()> {
    #[cfg(unix)]
    crate::daemon::raise_open_files();
    let out: Out = Arc::new(Mutex::new(io::stdout()));
    listen_side(io::stdin(), &out)
}

#[cfg(test)]
mod dialling {
    use super::*;

    /// #1357: the client waits for this, so one address must not wait for the
    /// other's refusal, which takes Windows 2 s.
    #[test]
    fn neither_loopback_waits_for_the_other() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let t = std::time::Instant::now();
        assert_eq!(dial(closed).unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        assert!(t.elapsed() < Duration::from_millis(3500), "closed: {:?}", t.elapsed());
        let Ok(v6) = TcpListener::bind("[::1]:0") else { return };
        let t = std::time::Instant::now();
        dial(v6.local_addr().unwrap().port()).unwrap();
        assert!(t.elapsed() < Duration::from_millis(1500), "IPv6 only: {:?}", t.elapsed());
    }
}

#[cfg(test)]
mod end_of_stream {
    use super::*;

    /// Not in `tests`, which is Unix's: Windows is where a duplicated socket could lose its `shutdown`.
    #[test]
    fn every_end_of_stream_reaches_the_host() {
        const CONNS: u32 = 8;
        const ROUNDS: u32 = 40;
        // Echoes as it reads, and closes only when the other end's end of stream arrives.
        let host = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = host.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in host.incoming() {
                let Ok(s) = s else { break };
                std::thread::spawn(move || io::copy(&mut &s, &mut &s));
            }
        });
        let (from_wsl, to_host) = io::pipe().unwrap();
        let (mut replies, from_host) = io::pipe().unwrap();
        let out: Out = Arc::new(Mutex::new(from_host));
        std::thread::spawn(move || dial_side(from_wsl, &out, |_| true, |_, _| {}));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while let Ok(Some(f)) = read_frame(&mut replies) {
                if tx.send(f).is_err() {
                    break;
                }
            }
        });
        let to_host: Out = Arc::new(Mutex::new(to_host));
        let sent = vec![7u8; CHUNK];
        for round in 0..ROUNDS {
            let mut open = HashMap::new();
            for id in round * CONNS..(round + 1) * CONNS {
                send(&to_host, OPEN, id, &port.to_be_bytes()).unwrap();
                send(&to_host, DATA, id, &sent).unwrap();
                send(&to_host, EOF, id, &[]).unwrap();
                open.insert(id, 0);
            }
            while !open.is_empty() {
                let Ok((kind, id, data)) = rx.recv_timeout(Duration::from_secs(20)) else {
                    panic!("round {round}: no end of stream, bytes back by connection: {open:?}");
                };
                match kind {
                    DATA => *open.get_mut(&id).unwrap() += data.len(),
                    EOF => assert_eq!(open.remove(&id), Some(sent.len())),
                    _ => panic!("round {round}: frame {kind} for connection {id}"),
                }
            }
        }
    }
}

// Over unix socket pairs: these run with kiri's tests, not kiri-win's.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn proxy_addresses_on_loopback() {
        assert_eq!(loopback("127.0.0.1:7892").map(|l| l.0), Some(7892));
        let url = "http://user:p@ss@localhost:8080/";
        let (port, span) = loopback(url).unwrap();
        assert_eq!((port, &url[span]), (8080, "localhost:8080"));
        assert_eq!(loopback("http://[::1]:3128").map(|l| l.0), Some(3128));
        assert_eq!(loopback("socks5://127.0.0.2:1080").map(|l| l.0), Some(1080));
        assert_eq!(loopback("socks5h://localhost:10808").map(|l| l.0), Some(10808));
        assert_eq!(loopback("socks5h://[0:0:0:0:0:0:0:1]:1080").map(|l| l.0), Some(1080));
        for none in ["http://10.0.0.1:3128", "http://proxy.corp:8080", "http://127.0.0.1", "http://127.0.0.1:0", "", "http://127.0.0.1:x"] {
            assert_eq!(loopback(none), None, "{none}");
        }
        let map = HashMap::from([(7892, 41234), (10808, 41235)]);
        assert_eq!(relayed("http://u:p@127.0.0.1:7892/x", &map).as_deref(), Some("http://u:p@127.0.0.1:41234/x"));
        assert_eq!(relayed("socks5://127.0.0.1:10808", &map).as_deref(), Some("socks5://127.0.0.1:41235"));
        assert_eq!(relayed("socks5h://u:p@localhost:10808", &map).as_deref(), Some("socks5h://u:p@127.0.0.1:41235"));
        assert_eq!(relayed("socks5h://[::1]:10808", &map).as_deref(), Some("socks5h://127.0.0.1:41235"));
        assert_eq!(relayed("127.0.0.1:7892", &map).as_deref(), Some("127.0.0.1:41234"));
        assert_eq!(relayed("http://127.0.0.1:9999", &map), None);
        assert_eq!(relayed("http://proxy.corp:7892", &map), None);
    }

    /// Both ends over a pair of sockets, as wsl.exe's stdin and stdout carry
    /// them: a "proxy" on this machine's loopback, reached through the relay.
    fn relay(allowed: u16) -> (Arc<Mutex<HashMap<u16, u16>>>, Out) {
        let (wsl, win) = UnixStream::pair().unwrap();
        let wsl_out: Out = Arc::new(Mutex::new(wsl.try_clone().unwrap()));
        let win_out: Out = Arc::new(Mutex::new(win.try_clone().unwrap()));
        std::thread::spawn(move || listen_side(wsl, &wsl_out));
        let ports = Arc::new(Mutex::new(HashMap::new()));
        let p = ports.clone();
        let o = win_out.clone();
        std::thread::spawn(move || dial_side(win, &o, move |t| t == allowed, move |t, l| { p.lock().unwrap().insert(t, l); }));
        (ports, win_out)
    }

    fn listen_for(ports: &Arc<Mutex<HashMap<u16, u16>>>, out: &Out, target: u16) -> u16 {
        send(out, LISTEN, 0, &target.to_be_bytes()).unwrap();
        for _ in 0..200 {
            if let Some(&l) = ports.lock().unwrap().get(&target) {
                return l;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("no LISTENING for {target}");
    }

    #[test]
    fn connections_reach_the_proxy_and_back() {
        // The proxy: echoes each connection, upper-cased, until its half-close.
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = proxy.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in proxy.incoming() {
                let mut s = s.unwrap();
                std::thread::spawn(move || {
                    let mut all = Vec::new();
                    s.read_to_end(&mut all).unwrap();
                    s.write_all(&all.to_ascii_uppercase()).unwrap();
                });
            }
        });
        let (ports, out) = relay(target);
        let local = listen_for(&ports, &out, target);
        assert_ne!(local, 0);
        assert_eq!(listen_for(&ports, &out, target), local, "asking again keeps the port");
        // Several at once, one bigger than many frames and the queue.
        let big: Vec<u8> = (0..3_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
        let handles: Vec<_> = (0..6)
            .map(|i| {
                let body = if i == 0 { big.clone() } else { format!("hello {i}").into_bytes() };
                std::thread::spawn(move || {
                    let mut c = TcpStream::connect(("127.0.0.1", local)).unwrap();
                    let mut w = c.try_clone().unwrap();
                    let b = body.clone();
                    let t = std::thread::spawn(move || {
                        w.write_all(&b).unwrap();
                        w.shutdown(Shutdown::Write).unwrap();
                    });
                    let mut got = Vec::new();
                    c.read_to_end(&mut got).unwrap();
                    t.join().unwrap();
                    assert_eq!(got, body.to_ascii_uppercase());
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn only_the_ports_asked_for_are_dialled() {
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = other.local_addr().unwrap().port();
        // kiri-win allows some other port; the WSL end listens for this one anyway.
        let (ports, out) = relay(1);
        let local = listen_for(&ports, &out, target);
        let mut c = TcpStream::connect(("127.0.0.1", local)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 1];
        assert!(matches!(c.read(&mut buf), Ok(0) | Err(_)), "closed without reaching the port");
        other.set_nonblocking(true).unwrap();
        assert!(other.accept().is_err(), "nothing dialled the port");
    }

    #[test]
    fn a_proxy_that_is_not_running_closes_the_connection() {
        let gone = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = gone.local_addr().unwrap().port();
        drop(gone);
        let (ports, out) = relay(target);
        let local = listen_for(&ports, &out, target);
        let mut c = TcpStream::connect(("127.0.0.1", local)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut buf = [0u8; 1];
        assert!(matches!(c.read(&mut buf), Ok(0) | Err(_)));
    }

    fn assert_closed(conn: &mut TcpStream) {
        conn.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut buf = [0u8; 1];
        let res = conn.read(&mut buf);
        assert!(
            matches!(res, Ok(0))
                || matches!(res, Err(ref e) if !matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)),
            "expected closed socket, got {res:?}"
        );
    }

    #[test]
    fn ending_the_relay_closes_its_open_connections() {
        // dial_side: open proxy socket closes when the frame stream hits EOF.
        let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = proxy.local_addr().unwrap().port();
        let (in_rx, in_tx) = io::pipe().unwrap();
        let (mut out_rx, out_tx) = io::pipe().unwrap();
        let in_out: Out = Arc::new(Mutex::new(in_tx));
        let dial_out: Out = Arc::new(Mutex::new(out_tx));
        let o = dial_out.clone();
        let h = std::thread::spawn(move || dial_side(in_rx, &o, move |p| p == port, |_, _| {}));

        send(&in_out, OPEN, 1, &port.to_be_bytes()).unwrap();
        let (mut conn, _) = proxy.accept().unwrap();
        conn.write_all(b"x").unwrap();
        assert_eq!(read_frame(&mut out_rx).unwrap(), Some((DATA, 1, b"x".to_vec())));

        drop(in_out);
        h.join().unwrap().unwrap();
        drop(dial_out);
        assert_closed(&mut conn);

        // listen_side: open client socket closes when the frame stream hits EOF.
        let (in_rx, in_tx) = io::pipe().unwrap();
        let (mut out_rx, out_tx) = io::pipe().unwrap();
        let in_out: Out = Arc::new(Mutex::new(in_tx));
        let listen_out: Out = Arc::new(Mutex::new(out_tx));
        let o = listen_out.clone();
        let h = std::thread::spawn(move || listen_side(in_rx, &o));

        send(&in_out, LISTEN, 0, &port.to_be_bytes()).unwrap();
        let Some((LISTENING, 0, reply)) = read_frame(&mut out_rx).unwrap() else { panic!("expected LISTENING") };
        let local = port_of(&reply, 2).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", local)).unwrap();
        assert_eq!(read_frame(&mut out_rx).unwrap(), Some((OPEN, 1, port.to_be_bytes().to_vec())));
        client.write_all(b"y").unwrap();
        assert_eq!(read_frame(&mut out_rx).unwrap(), Some((DATA, 1, b"y".to_vec())));

        drop(in_out);
        h.join().unwrap().unwrap();
        drop(listen_out);
        assert_closed(&mut client);
    }

    #[test]
    fn ending_the_relay_with_a_full_queue_tears_down_without_deadlocking() {
        let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = proxy.local_addr().unwrap().port();
        let (in_rx, in_tx) = io::pipe().unwrap();
        let (mut out_rx, out_tx) = io::pipe().unwrap();
        let in_out: Out = Arc::new(Mutex::new(in_tx));
        let dial_out: Out = Arc::new(Mutex::new(out_tx));
        let o = dial_out.clone();
        let h = std::thread::spawn(move || dial_side(in_rx, &o, move |p| p == port, |_, _| {}));

        send(&in_out, OPEN, 1, &port.to_be_bytes()).unwrap();
        let (mut conn, _) = proxy.accept().unwrap();
        // Now: a Mac refuses it once the other end has closed.
        conn.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        conn.write_all(b"x").unwrap();
        assert_eq!(read_frame(&mut out_rx).unwrap(), Some((DATA, 1, b"x".to_vec())));

        // Fill the socket send buffer and the sync_channel(QUEUE) buffer without reading from conn.
        let chunk = vec![b'a'; CHUNK * 4];
        for _ in 0..QUEUE {
            send(&in_out, DATA, 1, &chunk).unwrap();
        }

        drop(in_out);
        h.join().unwrap().unwrap();
        drop(dial_out);
        // Drain any kernel-buffered bytes and confirm the socket was shut down.
        let mut buf = vec![0u8; CHUNK * 4];
        loop {
            match conn.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) => {
                    assert!(
                        !matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock),
                        "expected closed socket after full queue EOF, got {e:?}"
                    );
                    break;
                }
            }
        }

        // Also verify teardown when all QUEUE slots of sync_channel(QUEUE) are 100% full (TrySendError::Full).
        let conns = Arc::new(Conns::default());
        let (_out_rx, out_tx) = io::pipe().unwrap();
        let out: Out = Arc::new(Mutex::new(out_tx));
        let rx = conns.open(1).unwrap();
        let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut peer, _) = proxy.accept().unwrap();
        attach(&conns, &out, 1, rx, client);
        let tx = conns.state().entries.get(&1).unwrap().tx.clone();
        while tx.try_send(Op::Data(chunk.clone())).is_ok() {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(tx.try_send(Op::Data(vec![b'z'])), Err(std::sync::mpsc::TrySendError::Full(_))));
        drop(tx);
        conns.close_all();
        assert!(conns.state().entries.is_empty());
        assert!(conns.open(2).is_none());
        peer.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        loop {
            match peer.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) => {
                    assert!(!matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock));
                    break;
                }
            }
        }
    }

    /// Runs again in a process of its own whose threads ask for a stack no
    /// machine has, so every one fails to start, as when out of threads.
    #[test]
    fn out_of_threads_closes_only_that_connection() {
        if std::env::var_os("KIRI_TEST_NO_THREADS").is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "hostrelay::tests::out_of_threads_closes_only_that_connection", "--test-threads=1"])
                .env("KIRI_TEST_NO_THREADS", "1")
                .env("RUST_MIN_STACK", (1u64 << 60).to_string())
                .output()
                .unwrap();
            assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"), "the test did not run again");
            return;
        }
        assert!(std::thread::Builder::new().spawn(|| ()).is_err(), "threads still start");
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut peer, _) = l.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let conns = Arc::new(Conns::default());
        let (mut frames, out_tx) = io::pipe().unwrap();
        let out: Out = Arc::new(Mutex::new(out_tx));
        let rx = conns.open(7).unwrap();
        attach(&conns, &out, 7, rx, client);
        assert!(conns.state().entries.is_empty());
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the connection is closed");
        let (kind, id, _) = read_frame(&mut frames).unwrap().unwrap();
        assert_eq!((kind, id), (CLOSE, 7), "the other end is told");
        assert!(listen(80, &conns, &out, &Arc::new(AtomicU32::new(1))).is_err(), "a listener that can't start is refused");
    }

    #[test]
    fn broken_frame_output_pipe_cleans_up_the_connection() {
        let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = proxy.local_addr().unwrap().port();
        let (in_rx, in_tx) = io::pipe().unwrap();
        let (mut out_rx, out_tx) = io::pipe().unwrap();
        let in_out: Out = Arc::new(Mutex::new(in_tx));
        let dial_out: Out = Arc::new(Mutex::new(out_tx));
        let o = dial_out.clone();
        let h = std::thread::spawn(move || dial_side(in_rx, &o, move |p| p == port, |_, _| {}));

        send(&in_out, OPEN, 1, &port.to_be_bytes()).unwrap();
        let (mut conn, _) = proxy.accept().unwrap();
        conn.write_all(b"x").unwrap();
        assert_eq!(read_frame(&mut out_rx).unwrap(), Some((DATA, 1, b"x".to_vec())));

        // Break the output pipe while the input stream stays open.
        drop(out_rx);
        let _ = conn.write_all(b"y");
        assert_closed(&mut conn);

        drop(in_out);
        h.join().unwrap().unwrap();

        // Direct Conns check: a broken output pipe removes the entry from Conns.
        let conns = Arc::new(Conns::default());
        let (out_rx, out_tx) = io::pipe().unwrap();
        drop(out_rx);
        let out: Out = Arc::new(Mutex::new(out_tx));
        let rx = conns.open(1).unwrap();
        let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut peer, _) = proxy.accept().unwrap();
        attach(&conns, &out, 1, rx, client);
        assert!(conns.state().entries.contains_key(&1));
        peer.write_all(b"z").unwrap();
        assert_closed(&mut peer);
        assert!(conns.state().entries.is_empty());
    }

    #[test]
    fn connections_attaching_or_arriving_after_close_all_are_shut_down() {
        let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = proxy.local_addr().unwrap().port();
        let (_out_rx, out_tx) = io::pipe().unwrap();
        let out: Out = Arc::new(Mutex::new(out_tx));

        // 1. An in-flight connection opened before close_all() that reaches attach() after close_all().
        let conns = Arc::new(Conns::default());
        let rx = conns.open(1).unwrap();
        conns.close_all();
        let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut peer, _) = proxy.accept().unwrap();
        attach(&conns, &out, 1, rx, client);
        assert_closed(&mut peer);
        assert!(conns.state().entries.is_empty());

        // 2. A new TCP connection arriving at listen_side's listener after listen_side has torn down.
        let (in_rx, in_tx) = io::pipe().unwrap();
        let (mut out_rx, out_tx) = io::pipe().unwrap();
        let in_out: Out = Arc::new(Mutex::new(in_tx));
        let listen_out: Out = Arc::new(Mutex::new(out_tx));
        let o = listen_out.clone();
        let h = std::thread::spawn(move || listen_side(in_rx, &o));

        send(&in_out, LISTEN, 0, &port.to_be_bytes()).unwrap();
        let Some((LISTENING, 0, reply)) = read_frame(&mut out_rx).unwrap() else { panic!("expected LISTENING") };
        let local = port_of(&reply, 2).unwrap();

        drop(in_out);
        h.join().unwrap().unwrap();
        drop(listen_out);

        if let Ok(mut late) = TcpStream::connect(("127.0.0.1", local)) {
            assert_closed(&mut late);
        }
        assert!(read_frame(&mut out_rx).unwrap().is_none(), "no OPEN frame emitted after teardown");
    }

    #[test]
    fn host_gateway_target_validates_ip_and_port() {
        assert_eq!(host_gateway_target(WSL_HOST_ADDR, 17433, WSL_HOST_ADDR), Some(17433));
        assert_eq!(host_gateway_target(WSL_HOST_ADDR, 80, WSL_HOST_ADDR), Some(80));
        assert_eq!(host_gateway_target(WSL_HOST_ADDR, 0, WSL_HOST_ADDR), None, "port 0 rejected");
        assert_eq!(host_gateway_target(WSL_HOST_ADDR, 53, WSL_HOST_ADDR), None, "DNS port 53 excluded");
        assert_eq!(host_gateway_target([172, 17, 0, 1], 17433, WSL_HOST_ADDR), None, "wrong IP rejected");
        assert_eq!(host_gateway_target([127, 0, 0, 1], 17433, WSL_HOST_ADDR), None, "loopback rejected");
    }

    #[test]
    fn dial_side_with_host_allows_dynamic_ipv4_and_ipv6_ports_and_rejects_port_zero() {
        let srv4 = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port4 = srv4.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = srv4.accept() {
                let _ = s.write_all(b"v4-ok");
            }
        });
        let srv6 = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).ok();
        let port6 = srv6.as_ref().map(|l| l.local_addr().unwrap().port());
        if let Some(l) = srv6 {
            std::thread::spawn(move || {
                if let Ok((mut s, _)) = l.accept() {
                    let _ = s.write_all(b"v6-ok");
                }
            });
        }
        let (in_rx, in_tx) = io::pipe().unwrap();
        let (mut out_rx, out_tx) = io::pipe().unwrap();
        let in_out: Out = Arc::new(Mutex::new(in_tx));
        let dial_out: Out = Arc::new(Mutex::new(out_tx));
        let o = dial_out.clone();
        let got_host = Arc::new(std::sync::atomic::AtomicU16::new(0));
        let gh = got_host.clone();
        let h = std::thread::spawn(move || {
            dial_side_with_host(in_rx, &o, |_| true, |_, _| {}, move |p| gh.store(p, Ordering::SeqCst))
        });

        // LISTENING_HOST delivers the reported relay port.
        send(&in_out, LISTENING_HOST, 0, &41234u16.to_be_bytes()).unwrap();
        // Port 0 is always refused even when `allowed` returns true.
        send(&in_out, OPEN, 1, &0u16.to_be_bytes()).unwrap();
        assert_eq!(read_frame(&mut out_rx).unwrap(), Some((CLOSE, 1, vec![])));
        assert_eq!(got_host.load(Ordering::SeqCst), 41234);

        // IPv4 loopback server reachable dynamically without prior LISTEN.
        send(&in_out, OPEN, 2, &port4.to_be_bytes()).unwrap();
        assert_eq!(read_frame(&mut out_rx).unwrap(), Some((DATA, 2, b"v4-ok".to_vec())));
        assert_eq!(read_frame(&mut out_rx).unwrap(), Some((EOF, 2, vec![])));

        // IPv6-only loopback server reachable via ConnectionRefused fallback.
        if let Some(p6) = port6 {
            send(&in_out, OPEN, 3, &p6.to_be_bytes()).unwrap();
            assert_eq!(read_frame(&mut out_rx).unwrap(), Some((DATA, 3, b"v6-ok".to_vec())));
            assert_eq!(read_frame(&mut out_rx).unwrap(), Some((EOF, 3, vec![])));
        }

        drop(in_out);
        h.join().unwrap().unwrap();
    }

    #[test]
    fn host_gateway_lock_serializes_setup_and_teardown_and_checks_owner_pid() {
        let dir = std::env::temp_dir().join(format!("kiri-hostrelay-lock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("kiri-hostrelay.lock");
        let pid_path = dir.join("kiri-hostrelay.pid");

        // 1. Failed setup never creates a stale pidfile.
        let err = acquire_host_gateway(&lock, &pid_path, 111, || Err::<(), _>(io::Error::other("boom")), |_| panic!("rollback on setup err"));
        assert!(err.is_err());
        assert!(!pid_path.exists(), "failed setup must not leave a pidfile");

        // 2. Relay 1 acquires; a concurrent failed start of relay 2 must not clobber relay 1's pidfile.
        acquire_host_gateway(&lock, &pid_path, 111, || Ok(()), |_| {}).unwrap();
        assert_eq!(read_pid_file(&pid_path), Some(111));
        assert!(acquire_host_gateway(&lock, &pid_path, 222, || Err::<(), _>(io::Error::other("bind failed")), |_| {}).is_err());
        assert_eq!(read_pid_file(&pid_path), Some(111));

        // 3. Rollback fires if writing the pidfile fails (e.g., pid_path is a directory).
        let bad_pid = dir.join("pid-dir");
        std::fs::create_dir_all(&bad_pid).unwrap();
        let rolled_back = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rb = rolled_back.clone();
        assert!(acquire_host_gateway(&lock, &bad_pid, 333, || Ok(42u32), move |v| {
            assert_eq!(v, 42);
            rb.store(true, Ordering::SeqCst);
        })
        .is_err());
        assert!(rolled_back.load(Ordering::SeqCst));

        // 4. Simulate the Drop race: relay 2 holds the flock while taking over;
        //    relay 1's Drop waits on the flock, then sees relay 2's PID and does NOT tear down.
        let guard = lock_host_gateway(&lock).unwrap();
        let lock2 = lock.clone();
        let pid2 = pid_path.clone();
        let old_tore_down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let otd = old_tore_down.clone();
        let drop_thread = std::thread::spawn(move || {
            release_host_gateway(&lock2, &pid2, 111, move || otd.store(true, Ordering::SeqCst));
        });
        std::thread::sleep(Duration::from_millis(30));
        assert!(!old_tore_down.load(Ordering::SeqCst), "old Drop must wait for the flock");
        write_pid_file(&pid_path, 222).unwrap();
        drop(guard);
        drop_thread.join().unwrap();
        assert!(!old_tore_down.load(Ordering::SeqCst), "old Drop must not tear down newer relay");
        assert_eq!(read_pid_file(&pid_path), Some(222), "newer relay's pidfile preserved");

        // 5. When relay 2 itself drops, it is the active owner so it removes the pidfile and tears down.
        let new_tore_down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ntd = new_tore_down.clone();
        release_host_gateway(&lock, &pid_path, 222, move || ntd.store(true, Ordering::SeqCst));
        assert!(new_tore_down.load(Ordering::SeqCst));
        assert!(!pid_path.exists());

        // 6. A missing pidfile must NEVER trigger teardown for a stale Drop.
        let ghost_tore_down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gtd = ghost_tore_down.clone();
        release_host_gateway(&lock, &pid_path, 111, move || gtd.store(true, Ordering::SeqCst));
        assert!(!ghost_tore_down.load(Ordering::SeqCst));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_gateway_liveness_detects_live_and_dead_pids_and_cmdline() {
        let dir = std::env::temp_dir().join(format!("kiri-hostrelay-live-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_path = dir.join("kiri-hostrelay.pid");

        // Missing or invalid pidfile -> inactive.
        assert!(!pid_file_alive(&pid_path, |_| true));
        std::fs::write(&pid_path, "not-a-pid\n").unwrap();
        assert!(!pid_file_alive(&pid_path, |_| true));
        std::fs::write(&pid_path, "0\n").unwrap();
        assert!(!pid_file_alive(&pid_path, |_| true));

        // Live PID (current test process) -> active iff cmdline verifier passes.
        write_pid_file(&pid_path, std::process::id()).unwrap();
        assert!(pid_file_alive(&pid_path, |_| true));
        assert!(!pid_file_alive(&pid_path, |_| false));

        // Dead PID (exited & reaped child, simulating kill -9 leaving stale pidfile) -> inactive.
        let mut child = std::process::Command::new("/bin/sh").args(["-c", "exit 0"]).spawn().unwrap();
        let dead_pid = child.id();
        let _ = child.wait().unwrap();
        write_pid_file(&pid_path, dead_pid).unwrap();
        assert!(!pid_file_alive(&pid_path, |_| true), "dead PID must be treated as inactive");

        // Cmdline matching: accepts `kiri hostrelay`, rejects zombies and reused PIDs.
        assert!(is_hostrelay_cmdline(b"/usr/local/bin/kiri\0hostrelay\0"));
        assert!(is_hostrelay_cmdline(b"kiri\0hostrelay"));
        assert!(!is_hostrelay_cmdline(b"/usr/local/bin/kiri\0daemon\0"));
        assert!(!is_hostrelay_cmdline(b"/bin/sh\0-c\0hostrelay\0"));
        assert!(!is_hostrelay_cmdline(b""));
        assert!(!is_hostrelay_cmdline(b"\0hostrelay\0"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_gateway_nft_batch_matches_bridges_output_and_guards_input() {
        let batch = host_net::install_batch(WSL_HOST_ADDR, 45678, None);
        assert_eq!(batch.len(), 11);
        assert_eq!(host_net::install_batch(WSL_HOST_ADDR, 45678, Some(1)).len(), 15, "the chains and rules that hold");
        let has = |m: &kiri_common::netlink::Msg, needle: &[u8]| m.buf.windows(needle.len()).any(|w| w == needle);
        let pre = &batch[7];
        let out = &batch[8];
        let guard = &batch[9];
        // prerouting DNAT matches iifname "kiri*", daddr 192.168.65.254, tcp dport != 53 -> :45678
        assert!(has(pre, b"kiri_host\0") && has(pre, b"prerouting\0"));
        assert!(has(pre, b"kiri") && has(pre, &WSL_HOST_ADDR) && has(pre, &53u16.to_be_bytes()) && has(pre, &45678u16.to_be_bytes()));
        // output DNAT has no bridge iifname match, still skips port 53
        assert!(has(out, b"output\0") && has(out, &WSL_HOST_ADDR) && has(out, &53u16.to_be_bytes()) && has(out, &45678u16.to_be_bytes()));
        // input guard drops non-kiri*, non-lo traffic to 192.168.65.254
        let mut lo_full = [0u8; 16];
        lo_full[..2].copy_from_slice(b"lo");
        assert!(has(guard, b"input\0") && has(guard, &WSL_HOST_ADDR) && has(guard, &lo_full));
    }

    /// What the system here can't do. CI sets the variable, so that there the
    /// test fails instead of passing without having run.
    #[cfg(target_os = "linux")]
    fn skip(why: &str) {
        assert!(std::env::var_os("KIRI_TEST_NETWORK_REQUIRED").is_none(), "{why}");
        eprintln!("skipped: {why}");
    }

    /// Runs the calling test again in a network and a /run of its own; true
    /// in that run. Where the system doesn't allow one, the test ends there.
    #[cfg(target_os = "linux")]
    fn in_own_network(test: &str) -> bool {
        use std::os::unix::process::CommandExt;
        const VAR: &str = "KIRI_TEST_OWN_NETWORK";
        if std::env::var_os(VAR).is_some() {
            // SAFETY: this process's own mounts and its own loopback.
            unsafe {
                assert_eq!(libc::mount(c"tmpfs".as_ptr(), c"/run".as_ptr(), c"tmpfs".as_ptr(), 0, std::ptr::null()), 0, "{}", io::Error::last_os_error());
                let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
                let mut ifr: libc::ifreq = std::mem::zeroed();
                ifr.ifr_name[0] = b'l' as _;
                ifr.ifr_name[1] = b'o' as _;
                ifr.ifr_ifru.ifru_flags = libc::IFF_UP as _;
                assert_eq!(libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr), 0, "{}", io::Error::last_os_error());
                libc::close(fd);
            }
            return true;
        }
        // SAFETY: neither call has preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let maps = [("uid_map", format!("0 {uid} 1")), ("setgroups", "deny".into()), ("gid_map", format!("0 {gid} 1"))];
        let mut again = std::process::Command::new(std::env::current_exe().unwrap());
        again.args(["--exact", test, "--nocapture"]).env(VAR, "1");
        // SAFETY: the child only makes system calls and small allocations, which glibc allows after a fork.
        unsafe {
            again.pre_exec(move || {
                if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS) != 0 {
                    return Err(io::Error::last_os_error());
                }
                for (file, text) in &maps {
                    std::fs::write(format!("/proc/self/{file}"), text)?;
                }
                Ok(())
            });
        }
        again.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        match again.spawn() {
            Ok(child) => {
                let (pid, (done, ended)) = (child.id(), std::sync::mpsc::channel());
                std::thread::spawn(move || done.send(child.wait_with_output()));
                let o = ended.recv_timeout(Duration::from_secs(180)).unwrap_or_else(|_| {
                    // SAFETY: our own child, which nobody has waited for yet.
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                    ended.recv().unwrap()
                });
                let o = o.unwrap();
                let said = String::from_utf8_lossy(&o.stdout);
                assert!(o.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&o.stderr));
            }
            Err(e) => skip(&format!("no network of its own here: {e}")),
        }
        false
    }

    /// Both ends with the host gateway up; `data` is LISTEN_HOST's.
    #[cfg(target_os = "linux")]
    fn gateway(data: &[u8]) -> Out {
        gateway_after(data, Duration::ZERO)
    }

    /// The same, with all that Windows says arriving `late`.
    #[cfg(target_os = "linux")]
    fn gateway_after(data: &[u8], late: Duration) -> Out {
        let (wsl, mut from_win) = UnixStream::pair().unwrap();
        let (mut to_wsl, win) = UnixStream::pair().unwrap();
        {
            let (mut up, mut down) = (from_win.try_clone().unwrap(), to_wsl.try_clone().unwrap());
            std::thread::spawn(move || (io::copy(&mut up, &mut down), down.shutdown(Shutdown::Write)));
            let (said, hears) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
            std::thread::spawn(move || {
                let mut buf = [0u8; 65536];
                while let Ok(n @ 1..) = to_wsl.read(&mut buf) {
                    said.send((Instant::now() + late, buf[..n].to_vec())).unwrap();
                }
            });
            std::thread::spawn(move || {
                for (at, data) in hears {
                    std::thread::sleep(at.saturating_duration_since(Instant::now()));
                    from_win.write_all(&data).unwrap();
                }
                from_win.shutdown(Shutdown::Write)
            });
        }
        let wsl_out: Out = Arc::new(Mutex::new(wsl.try_clone().unwrap()));
        let win_out: Out = Arc::new(Mutex::new(win.try_clone().unwrap()));
        std::thread::spawn(move || listen_side(wsl, &wsl_out));
        let (o, (up, is_up)) = (win_out.clone(), std::sync::mpsc::channel());
        std::thread::spawn(move || dial_side_with_host(win, &o, |_| true, |_, _| {}, move |p| up.send(p).unwrap()));
        send(&win_out, LISTEN_HOST, 0, data).unwrap();
        assert_ne!(is_up.recv_timeout(Duration::from_secs(10)).unwrap(), 0, "no gateway");
        if data.len() > WSL_HOST_ADDR.len() {
            let ours = |l: &str| l.split_whitespace().next().and_then(|n| n.parse().ok()).is_some_and(|n| held::QUEUES.contains(&n));
            match std::fs::read_to_string("/proc/net/netfilter/nfnetlink_queue") {
                Ok(queues) => assert!(queues.lines().any(ours), "connections are not held: {queues}"),
                // Only the system's root may read it; the closed ports say it too.
                Err(e) => skip(&format!("the queues in use: {e}")),
            }
        }
        win_out
    }

    /// `s` sends `text`, and gets it back from [`echo`].
    #[cfg(target_os = "linux")]
    fn talk(mut s: TcpStream, text: &str) {
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(text.as_bytes()).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut got = String::new();
        s.read_to_string(&mut got).unwrap();
        assert_eq!(got, format!("hi {text}"));
    }

    /// The host takes longer than the client waits to send its packet again
    /// (1 s, then 2 more): the copies take each other's place, and neither
    /// makes a second connection nor resets the first.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_slow_answer_makes_one_connection_for_each_client() {
        if !in_own_network("hostrelay::tests::a_slow_answer_makes_one_connection_for_each_client") {
            return;
        }
        let connect = |port: u16| TcpStream::connect_timeout(&(WSL_HOST_ADDR, port).into(), Duration::from_secs(20));
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = server.local_addr().unwrap().port();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let taken = echo(server);
        // Just before a client's second packet, just after it, and after the third.
        for (n, late) in [950, 1050, 3300].into_iter().enumerate() {
            let _out = gateway_after(&listen_host(), Duration::from_millis(late));
            let clients: Vec<_> = (0..20u32)
                .map(|i| {
                    std::thread::spawn(move || {
                        let began = Instant::now();
                        if i % 2 == 0 {
                            talk(connect(open).unwrap(), &i.to_string());
                        } else {
                            let e = connect(closed).expect_err("a closed port looked open");
                            assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused, "{e}");
                        }
                        assert!(began.elapsed() >= Duration::from_millis(late), "it didn't wait for the answer");
                    })
                })
                .collect();
            for c in clients {
                c.join().unwrap();
            }
            assert_eq!(taken.load(Ordering::SeqCst), 10 * (n as u32 + 1), "after {late} ms: one connection for each client");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_port_closed_on_windows_is_refused_through_the_gateway() {
        if !in_own_network("hostrelay::tests::a_port_closed_on_windows_is_refused_through_the_gateway") {
            return;
        }
        let connect = |port: u16| TcpStream::connect_timeout(&(WSL_HOST_ADDR, port).into(), Duration::from_secs(8));
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = server.local_addr().unwrap().port();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let taken = echo(server);

        let out = gateway(&listen_host());
        let clients: Vec<_> = (0..40u32)
            .map(|i| {
                std::thread::spawn(move || {
                    let e = connect(closed).expect_err("a closed port looked open");
                    assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused, "{e}");
                    talk(connect(open).unwrap(), &i.to_string());
                })
            })
            .collect();
        for c in clients {
            c.join().unwrap();
        }
        assert_eq!(taken.load(Ordering::SeqCst), 40, "one connection to the service for each client");
        drop(out);

        // With the first still there, as while one relay replaces another.
        // A Windows end from before this one doesn't answer: taken at once, as then.
        let _old = gateway(&WSL_HOST_ADDR);
        connect(closed).expect("without answers every port is let in");
    }

    /// A service that speaks first, as SSH or MySQL do (it can arrive before
    /// the client is let in), then sends back what it gets; how many it took.
    #[cfg(target_os = "linux")]
    fn echo(server: TcpListener) -> Arc<AtomicU32> {
        let taken = Arc::new(AtomicU32::new(0));
        let t = taken.clone();
        std::thread::spawn(move || {
            for s in server.incoming() {
                t.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut s = s.ok()?;
                    s.write_all(b"hi ").ok()?;
                    let mut got = Vec::new();
                    s.read_to_end(&mut got).ok()?;
                    s.write_all(&got).ok()
                });
            }
        });
        taken
    }

    /// A connection to the gateway from one source port of the client's.
    #[cfg(target_os = "linux")]
    fn connect_from(source: u16, port: u16) -> io::Result<TcpStream> {
        use std::os::fd::{AsRawFd, FromRawFd};
        // SAFETY: a socket of its own, with valid addresses and options.
        unsafe {
            let s = TcpStream::from_raw_fd(libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0));
            let one: libc::c_int = 1;
            libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, (&raw const one).cast(), 4);
            // Also how long `connect` waits.
            s.set_write_timeout(Some(Duration::from_secs(8)))?;
            let call = |f: unsafe extern "C" fn(libc::c_int, *const libc::sockaddr, libc::socklen_t) -> libc::c_int, ip: [u8; 4], port: u16| {
                let mut a: libc::sockaddr_in = std::mem::zeroed();
                a.sin_family = libc::AF_INET as _;
                a.sin_port = port.to_be();
                a.sin_addr.s_addr = u32::from_ne_bytes(ip);
                if f(s.as_raw_fd(), (&raw const a).cast(), 16) == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
            };
            call(libc::bind, [0; 4], source)?;
            call(libc::connect, WSL_HOST_ADDR, port)?;
            Ok(s)
        }
    }

    /// The relay pairs each client with the connection made for it: also two
    /// from one source port, which conntrack gives another, and one that
    /// resets before it is accepted. A miss makes a second connection.
    #[test]
    #[cfg(target_os = "linux")]
    fn each_gateway_client_makes_one_connection() {
        use std::os::fd::AsRawFd;
        if !in_own_network("hostrelay::tests::each_gateway_client_makes_one_connection") {
            return;
        }
        let servers = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
        let ports = servers.each_ref().map(|s| s.local_addr().unwrap().port());
        let taken = servers.map(echo);
        // All of them, however long that takes, and then none too many.
        let settles_at = |want: u32, what: &str| {
            let count = || taken.iter().map(|t| t.load(Ordering::SeqCst)).sum::<u32>();
            let end = Instant::now() + Duration::from_secs(20);
            while count() < want && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(10));
            }
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(count(), want, "{what}");
        };
        let _out = gateway(&listen_host());

        let pairs: Vec<_> = (0..5).map(|i| ports.map(|p| connect_from(20_000 + i, p).unwrap())).collect();
        settles_at(10, "two from one source port");
        drop(pairs);

        for i in 0..40 {
            let s = connect_from(21_000 + i, ports[0]).unwrap();
            let l = libc::linger { l_onoff: 1, l_linger: 0 };
            // SAFETY: a valid option on an open socket; its close then resets.
            unsafe { libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, (&raw const l).cast(), std::mem::size_of_val(&l) as _) };
        }
        settles_at(50, "reset at once");
    }

    /// From a container's network, over a bridge: the refusal has to come from
    /// the port asked for, also with br_netfilter, where it isn't translated back.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_closed_port_is_refused_to_a_bridged_container() {
        if !in_own_network("hostrelay::tests::a_closed_port_is_refused_to_a_bridged_container") {
            return;
        }
        let ip = |args: &str| assert!(std::process::Command::new("ip").args(args.split(' ')).status().is_ok_and(|s| s.success()), "ip {args}");
        if std::process::Command::new("ip").arg("-V").output().is_err() {
            return skip("no ip command here");
        }
        let servers = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
        let [busy, open] = servers.each_ref().map(|s| s.local_addr().unwrap().port());
        let [_, taken] = servers.map(echo);
        // Late enough for each client to send its first packet twice.
        let _out = gateway_after(&listen_host(), Duration::from_millis(1300));
        ip("link add kiri0 type bridge");
        ip("addr add 172.30.0.1/24 dev kiri0");
        ip("link set kiri0 up");
        for (n, filtered) in ["1", "0"].into_iter().enumerate() {
            // Not there without the module: the plain way is tried all the same.
            if let Err(e) = std::fs::write("/proc/sys/net/bridge/bridge-nf-call-iptables", filtered) {
                skip(&format!("bridge-nf-call-iptables={filtered}: {e}"));
            }
            let (tid, (go, ready)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
            let container = std::thread::spawn(move || {
                // SAFETY: this thread's own network, and its own id.
                tid.0.send(unsafe { assert_eq!(libc::unshare(libc::CLONE_NEWNET), 0); libc::gettid() }).unwrap();
                ready.recv().unwrap();
                ip(&format!("addr add 172.30.0.1{n}/24 dev c{n}"));
                ip(&format!("link set c{n} up"));
                ip("route add default via 172.30.0.1");
                // A busy machine can take seconds to bring a new link up: until
                // the bridge itself, without the gateway, refuses a closed port.
                let made = Instant::now();
                while TcpStream::connect_timeout(&([172, 30, 0, 1], 1).into(), Duration::from_millis(500)).is_err_and(|e| e.kind() != io::ErrorKind::ConnectionRefused) {
                    assert!(made.elapsed() < Duration::from_secs(60), "the bridge never came up");
                }
                let connect = |port: u16| TcpStream::connect_timeout(&(WSL_HOST_ADDR, port).into(), Duration::from_secs(5));
                connect(open).unwrap();
                let e = connect(1).expect_err("a closed port looked open");
                assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused, "bridge-nf-call-iptables={filtered}: {e}");
                // Its source port in use with the gateway, conntrack gives it another:
                // the refusal has to go to the client's own.
                // And each copy of a first packet another: still one client.
                let clients: Vec<_> = (22_000..22_010)
                    .map(|source| {
                        std::thread::spawn(move || {
                            let _busy = connect_from(source, busy).unwrap();
                            let e = connect_from(source, 1).expect_err("a closed port looked open");
                            assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused, "bridge-nf-call-iptables={filtered}, from a port in use: {e}");
                            talk(connect_from(source, open).unwrap(), &source.to_string());
                        })
                    })
                    .collect();
                for c in clients {
                    c.join().unwrap();
                }
            });
            let peer = tid.1.recv().unwrap();
            ip(&format!("link add v{n} type veth peer name c{n} netns {peer}"));
            ip(&format!("link set v{n} master kiri0"));
            ip(&format!("link set v{n} up"));
            go.send(()).unwrap();
            container.join().unwrap();
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(taken.load(Ordering::SeqCst), 11 * (n as u32 + 1), "one connection to the service for each client");
        }
    }
}

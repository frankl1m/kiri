//! Guest-side ICMP echo relay for macOS host egress (#1413).
//!
//! When host egress is active (VPN tunnel routes, macOS network extensions, or
//! `KIRI_SHARED_NAT=0`), TCP goes through `EGRESS_TCP_PORT` and DNS through
//! `DNS_RELAY_PORT`. This module carries IPv4 ICMP Echo Requests queued by
//! `nft` (`icmp_egress_pre` / `icmp_egress_out`) to the host over
//! `kiri_proto::EGRESS_ICMP_PORT` and injects replies back into the guest
//! network stack via a marked raw IPv4 socket (`IP_HDRINCL` + `SO_MARK`).
//!
//! Bridged container source identity is authenticated by an unforgeable kernel
//! mark (`skb->mark = meta iif`, stamped by `table bridge kiri` on the ingress
//! host-side veth) checked against the trusted `veth_ifindex -> (bridge_ifindex,
//! assigned_ip)` registry maintained by PID 1 in `/run/kiri-icmp-peers` (0600).

use std::collections::HashMap;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;

use kiri_common::netlink::{NF_ACCEPT, NF_DROP, Queue};
use kiri_proto::{decode_icmp_frame, encode_icmp_frame};

use super::sys;

/// Netfilter queue number used by `icmp_egress_pre` / `icmp_egress_out`.
pub const ICMP_NFQUEUE_NUM: u16 = 1413;
/// Packet mark set on injected ICMP replies so `icmp_egress_out` skips them.
pub const ICMP_REPLY_MARK: u32 = 0x4b49_1413;
/// Host vsock port carrying framed ICMP echo requests and replies.
pub const EGRESS_ICMP_PORT: u32 = kiri_proto::EGRESS_ICMP_PORT;

const PEERS_PATH: &str = "/run/kiri-icmp-peers";

const NETLINK_NETFILTER: libc::c_int = 12;
const SOL_NETLINK: libc::c_int = 270;
const NETLINK_NO_ENOBUFS: libc::c_int = 5;

const COPY_RANGE: u32 = 2048;
const MAX_OUT_BUF: usize = 256 * 1024;
const MAX_IN_BUF: usize = 64 * 1024;
/// Cap NFQUEUE reads per poll tick so ICMP bursts cannot starve TCP relays.
const MAX_NFQ_PER_TICK: usize = 32;
/// Backoff after a failed vsock dial or disconnect (1 second).
const REDIAL_BACKOFF_NS: u64 = 1_000_000_000;
/// Cache lifetime for local VM IP lookups (5 seconds).
const LOCAL_IPS_CACHE_NS: u64 = 5_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedPeer {
    pub bridge_ifindex: u32,
    pub ip: [u8; 4],
}

/// PID 1's authoritative registry of attached non-internal container veths
/// (`host_ifname -> (veth_ifindex, bridge_ifindex, assigned_ip)`), persisted
/// atomically to `/run/kiri-icmp-peers` (root-only 0600) so the forked
/// `kiri-relay` worker validates every bridged packet without trusting mutable
/// container-reachable state like `/proc/net/arp`.
static PEERS: Mutex<Option<HashMap<String, (u32, TrustedPeer)>>> = Mutex::new(None);

/// Records an attached container veth's kernel ifindex, bridge ifindex, and
/// assigned IPv4 address.
pub fn register_peer(host_ifname: &str, veth_ifindex: u32, bridge_ifindex: u32, ip: [u8; 4]) {
    let mut guard = PEERS.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    map.insert(host_ifname.to_owned(), (veth_ifindex, TrustedPeer { bridge_ifindex, ip }));
    let _ = write_peers_file(Path::new(PEERS_PATH), map);
}

/// Removes a retired or detached container veth from the trusted peer registry.
pub fn unregister_peer(host_ifname: &str) {
    let mut guard = PEERS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(map) = guard.as_mut() else { return };
    if map.remove(host_ifname).is_some() {
        let _ = write_peers_file(Path::new(PEERS_PATH), map);
    }
}

fn write_peers_file(path: &Path, map: &HashMap<String, (u32, TrustedPeer)>) -> io::Result<()> {
    let mut text = String::new();
    for &(veth_idx, peer) in map.values() {
        text.push_str(&format!(
            "{} {} {}.{}.{}.{}\n",
            veth_idx, peer.bridge_ifindex, peer.ip[0], peer.ip[1], peer.ip[2], peer.ip[3]
        ));
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    if let Err(e) = f.write_all(text.as_bytes()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Parses trusted peer lines (`<veth_ifindex> <bridge_ifindex> <a.b.c.d>`)
/// into a lookup map keyed by `veth_ifindex`.
pub fn parse_peers_text(text: &str) -> HashMap<u32, TrustedPeer> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(v), Some(b), Some(ip_s)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(veth_idx), Ok(bridge_idx), Ok(ip)) =
            (v.parse::<u32>(), b.parse::<u32>(), ip_s.parse::<std::net::Ipv4Addr>())
        else {
            continue;
        };
        if veth_idx != 0 && bridge_idx != 0 {
            out.insert(veth_idx, TrustedPeer { bridge_ifindex: bridge_idx, ip: ip.octets() });
        }
    }
    out
}

/// Authoritative check for a bridged container packet: requires a non-zero
/// kernel-stamped ingress veth `mark` (not `ICMP_REPLY_MARK`) that maps in
/// `peers` to the exact `(indev, src)` pair. Missing or mismatched identity
/// evidence is always rejected.
pub fn trusted_peer_matches(
    peers: &HashMap<u32, TrustedPeer>,
    mark: u32,
    indev: u32,
    src: [u8; 4],
    host_addr: [u8; 4],
) -> bool {
    if indev == 0 || mark == 0 || mark == ICMP_REPLY_MARK {
        return false;
    }
    if src[0] == 0
        || src[0] == 127
        || (src[0] == 169 && src[1] == 254)
        || src[0] >= 224
        || src == host_addr
    {
        return false;
    }
    peers.get(&mark).is_some_and(|p| p.bridge_ifindex == indev && p.ip == src)
}

/// Extracts `(src_ip, dst_ip, ttl, icmp_slice)` from a non-fragmented IPv4
/// ICMP Echo Request (`type == 8`, `code == 0`) packet.
pub fn parse_ipv4_icmp_echo(pkt: &[u8]) -> Option<([u8; 4], [u8; 4], u8, &[u8])> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let tot_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if tot_len < ihl + 8 || tot_len > pkt.len() {
        return None;
    }
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if (frag & 0x3fff) != 0 {
        return None;
    }
    if pkt[9] != libc::IPPROTO_ICMP as u8 {
        return None;
    }
    let icmp = &pkt[ihl..tot_len];
    if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
        return None;
    }
    let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
    let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
    let ttl = pkt[8];
    Some((src, dst, ttl, icmp))
}

/// Destination check matching `relay::egress_dst_allowed`: never relay
/// unspecified, loopback, link-local, multicast/reserved, or `host_addr`.
pub fn icmp_egress_dst_allowed(dst: [u8; 4], host_addr: [u8; 4]) -> bool {
    dst[0] != 0
        && dst[0] != 127
        && !(dst[0] == 169 && dst[1] == 254)
        && dst[0] < 224
        && dst != host_addr
}

fn ipv4_header_checksum(hdr: &[u8; 20]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in hdr.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an IPv4 + ICMP packet for injection over an `IP_HDRINCL` raw socket.
pub fn build_ipv4_icmp_packet(src_ip: [u8; 4], dst_ip: [u8; 4], ttl: u8, icmp: &[u8]) -> Option<Vec<u8>> {
    if icmp.len() < 8 || 20 + icmp.len() > u16::MAX as usize {
        return None;
    }
    // Never inject replies targeting unspecified or multicast/broadcast addresses.
    if dst_ip[0] == 0 || dst_ip[0] >= 224 {
        return None;
    }
    let tot_len = (20 + icmp.len()) as u16;
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45;
    hdr[2..4].copy_from_slice(&tot_len.to_be_bytes());
    hdr[8] = ttl.max(1);
    hdr[9] = libc::IPPROTO_ICMP as u8;
    hdr[12..16].copy_from_slice(&src_ip);
    hdr[16..20].copy_from_slice(&dst_ip);
    let csum = ipv4_header_checksum(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    let mut pkt = Vec::with_capacity(tot_len as usize);
    pkt.extend_from_slice(&hdr);
    pkt.extend_from_slice(icmp);
    Some(pkt)
}

/// Cached view of PID 1's trusted `/run/kiri-icmp-peers` registry (reloaded on
/// inode/mtime change) and the VM's own local IPv4 addresses (for `OUTPUT`).
#[derive(Default)]
struct SourceValidator {
    peers: HashMap<u32, TrustedPeer>,
    peers_stamp: Option<(u64, i64, i64)>,
    local_ips: Vec<[u8; 4]>,
    local_refreshed_ns: u64,
}

impl SourceValidator {
    fn refresh_peers(&mut self) {
        let Ok(meta) = std::fs::metadata(PEERS_PATH) else {
            self.peers.clear();
            self.peers_stamp = None;
            return;
        };
        let stamp = (meta.ino(), meta.mtime(), meta.mtime_nsec());
        if self.peers_stamp == Some(stamp) {
            return;
        }
        match std::fs::read_to_string(PEERS_PATH) {
            Ok(text) => {
                self.peers = parse_peers_text(&text);
                self.peers_stamp = Some(stamp);
            }
            Err(_) => {
                self.peers.clear();
                self.peers_stamp = None;
            }
        }
    }

    fn refresh_local_ips(&mut self, now_ns: u64) {
        self.local_ips = super::netlink::list_local_ipv4s().unwrap_or_default();
        self.local_refreshed_ns = now_ns;
    }

    fn source_valid(
        &mut self,
        now_ns: u64,
        indev: u32,
        mark: u32,
        src: [u8; 4],
        host_addr: [u8; 4],
    ) -> bool {
        if indev == 0 {
            if src[0] == 0 || src[0] >= 224 || src == host_addr {
                return false;
            }
            if self.local_refreshed_ns == 0
                || now_ns.saturating_sub(self.local_refreshed_ns) >= LOCAL_IPS_CACHE_NS
                || !self.local_ips.contains(&src)
            {
                self.refresh_local_ips(now_ns);
            }
            return self.local_ips.contains(&src);
        }
        self.refresh_peers();
        trusted_peer_matches(&self.peers, mark, indev, src, host_addr)
    }
}

/// Guest-side non-blocking NFQUEUE + vsock + raw-injection ICMP echo relay.
pub struct IcmpRelay {
    nfq: Queue,
    raw: OwnedFd,
    vsock: Option<OwnedFd>,
    connecting: bool,
    next_dial_ns: u64,
    out_buf: Vec<u8>,
    in_buf: Vec<u8>,
    host_addr: [u8; 4],
    validator: SourceValidator,
}

impl IcmpRelay {
    /// Opens the NFQUEUE socket (bound to [`ICMP_NFQUEUE_NUM`]) and the marked
    /// `IP_HDRINCL` raw injection socket.
    pub fn open(host_addr: [u8; 4]) -> io::Result<Self> {
        let nfq = open_nfqueue(ICMP_NFQUEUE_NUM, COPY_RANGE)?;
        let raw = open_raw_injector(ICMP_REPLY_MARK)?;
        Ok(Self {
            nfq,
            raw,
            vsock: None,
            connecting: false,
            next_dial_ns: 0,
            out_buf: Vec::new(),
            in_buf: Vec::new(),
            host_addr,
            validator: SourceValidator::default(),
        })
    }

    pub fn interest(&self, fds: &mut Vec<libc::pollfd>) {
        fds.push(libc::pollfd {
            fd: self.nfq.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        if let Some(v) = &self.vsock {
            let mut ev = if self.connecting { libc::POLLOUT } else { libc::POLLIN };
            if !self.out_buf.is_empty() {
                ev |= libc::POLLOUT;
            }
            fds.push(libc::pollfd { fd: v.as_raw_fd(), events: ev, revents: 0 });
        }
    }

    pub fn step(
        &mut self,
        fd: RawFd,
        revents: libc::c_short,
        dial: &mut impl FnMut() -> io::Result<(OwnedFd, bool)>,
    ) {
        if fd == self.nfq.as_raw_fd() {
            if revents & libc::POLLIN != 0 {
                self.drain_nfqueue(dial);
            }
            return;
        }
        if self.vsock.as_ref().is_some_and(|v| v.as_raw_fd() == fd) {
            if revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                self.reset_vsock(sys::boottime_ns());
                return;
            }
            if self.connecting && revents & libc::POLLOUT != 0 {
                let mut err: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: querying SO_ERROR on our owned non-blocking vsock fd.
                let rc = unsafe {
                    libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut len)
                };
                if rc < 0 || err != 0 {
                    self.reset_vsock(sys::boottime_ns());
                    return;
                }
                self.connecting = false;
            }
            if !self.connecting {
                if revents & libc::POLLOUT != 0 {
                    self.flush_vsock();
                }
                if revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                    self.read_vsock();
                }
            }
        }
    }

    fn reset_vsock(&mut self, now_ns: u64) {
        self.vsock = None;
        self.connecting = false;
        self.next_dial_ns = now_ns.saturating_add(REDIAL_BACKOFF_NS);
        self.out_buf.clear();
        self.in_buf.clear();
    }

    fn ensure_vsock(&mut self, now_ns: u64, dial: &mut impl FnMut() -> io::Result<(OwnedFd, bool)>) -> bool {
        if self.vsock.is_some() {
            return true;
        }
        if now_ns < self.next_dial_ns {
            return false;
        }
        match dial() {
            Ok((fd, connecting)) => {
                self.vsock = Some(fd);
                self.connecting = connecting;
                true
            }
            Err(_) => {
                self.next_dial_ns = now_ns.saturating_add(REDIAL_BACKOFF_NS);
                false
            }
        }
    }

    fn drain_nfqueue(&mut self, dial: &mut impl FnMut() -> io::Result<(OwnedFd, bool)>) {
        let now_ns = sys::boottime_ns();
        for _ in 0..MAX_NFQ_PER_TICK {
            let Ok(packets) = self.nfq.packets() else { break };
            for pkt in packets {
                let fail_closed = if pkt.indev != 0 { NF_DROP } else { NF_ACCEPT };
                let Some((src, dst, ttl, icmp)) = parse_ipv4_icmp_echo(&pkt.payload) else {
                    self.nfq.verdict(pkt.id, fail_closed, None);
                    continue;
                };
                if !self.validator.source_valid(now_ns, pkt.indev, pkt.mark, src, self.host_addr) {
                    self.nfq.verdict(pkt.id, fail_closed, None);
                    continue;
                }
                if !icmp_egress_dst_allowed(dst, self.host_addr) {
                    self.nfq.verdict(pkt.id, fail_closed, None);
                    continue;
                }
                let Some(frame) = encode_icmp_frame(src, dst, ttl, icmp) else {
                    self.nfq.verdict(pkt.id, fail_closed, None);
                    continue;
                };
                let verdict = if self.ensure_vsock(now_ns, dial) {
                    if self.out_buf.len() + frame.len() <= MAX_OUT_BUF {
                        self.out_buf.extend_from_slice(&frame);
                    }
                    NF_DROP
                } else {
                    NF_ACCEPT
                };
                self.nfq.verdict(pkt.id, verdict, None);
            }
        }
        if !self.connecting && !self.out_buf.is_empty() {
            self.flush_vsock();
        }
    }

    fn flush_vsock(&mut self) {
        let Some(v) = &self.vsock else { return };
        while !self.out_buf.is_empty() {
            // SAFETY: non-blocking write on our owned vsock fd.
            let n = unsafe { libc::send(v.as_raw_fd(), self.out_buf.as_ptr().cast(), self.out_buf.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
            if n > 0 {
                self.out_buf.drain(..n as usize);
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                    return;
                }
                self.reset_vsock(sys::boottime_ns());
                return;
            }
        }
    }

    fn read_vsock(&mut self) {
        let Some(fd) = self.vsock.as_ref().map(AsRawFd::as_raw_fd) else { return };
        let mut tmp = [0u8; 4096];
        for _ in 0..MAX_NFQ_PER_TICK {
            // SAFETY: non-blocking read on our owned vsock fd.
            let n = unsafe { libc::recv(fd, tmp.as_mut_ptr().cast(), tmp.len(), libc::MSG_DONTWAIT) };
            if n > 0 {
                if self.in_buf.len() + (n as usize) > MAX_IN_BUF {
                    self.reset_vsock(sys::boottime_ns());
                    return;
                }
                self.in_buf.extend_from_slice(&tmp[..n as usize]);
                if !self.process_in_buf() {
                    self.reset_vsock(sys::boottime_ns());
                    return;
                }
            } else if n == 0 {
                self.reset_vsock(sys::boottime_ns());
                return;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                    return;
                }
                self.reset_vsock(sys::boottime_ns());
                return;
            }
        }
    }

    fn process_in_buf(&mut self) -> bool {
        loop {
            if self.in_buf.len() < 2 {
                return true;
            }
            let frame_len = u16::from_be_bytes([self.in_buf[0], self.in_buf[1]]) as usize;
            if !(kiri_proto::EGRESS_ICMP_MIN_FRAME..=kiri_proto::EGRESS_ICMP_MAX_FRAME).contains(&frame_len) {
                return false;
            }
            if self.in_buf.len() < 2 + frame_len {
                return true;
            }
            if let Some((src, dst, ttl, icmp)) = decode_icmp_frame(&self.in_buf[2..2 + frame_len])
                && let Some(pkt) = build_ipv4_icmp_packet(src, dst, ttl, icmp)
            {
                self.inject_reply(dst, &pkt);
            }
            self.in_buf.drain(..2 + frame_len);
        }
    }

    fn inject_reply(&self, dst_ip: [u8; 4], pkt: &[u8]) {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(dst_ip) };
        // SAFETY: sending a validated IPv4 packet on our owned IP_HDRINCL raw socket.
        let _ = unsafe {
            libc::sendto(
                self.raw.as_raw_fd(),
                pkt.as_ptr().cast(),
                pkt.len(),
                libc::MSG_DONTWAIT,
                (&sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
    }
}

/// A non-blocking queue, `copy_range` bytes of each packet.
pub fn open_nfqueue(queue_num: u16, copy_range: u32) -> io::Result<Queue> {
    // SAFETY: creating and configuring an owned AF_NETLINK NFQUEUE socket.
    unsafe {
        let fd = sys::check(
            libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_NETFILTER) as _,
            "nfqueue socket",
        )?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(sock.as_raw_fd(), SOL_NETLINK, NETLINK_NO_ENOBUFS, (&one as *const libc::c_int).cast(), 4);
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        sys::check(
            libc::bind(sock.as_raw_fd(), (&sa as *const libc::sockaddr_nl).cast(), std::mem::size_of::<libc::sockaddr_nl>() as u32) as _,
            "nfqueue bind",
        )?;
        let queue = Queue::bind(sock, queue_num, copy_range)?;
        queue.set_nonblocking(true)?;
        Ok(queue)
    }
}

fn open_raw_injector(mark: u32) -> io::Result<OwnedFd> {
    // SAFETY: creating an owned IP_HDRINCL raw socket with SO_MARK.
    unsafe {
        let fd = sys::check(
            libc::socket(libc::AF_INET, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, libc::IPPROTO_RAW) as _,
            "raw icmp socket",
        )?;
        let sock = OwnedFd::from_raw_fd(fd as RawFd);
        let one: libc::c_int = 1;
        sys::check(
            libc::setsockopt(sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_HDRINCL, (&one as *const libc::c_int).cast(), 4) as _,
            "IP_HDRINCL",
        )?;
        sys::check(
            libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, (&mark as *const u32).cast(), 4) as _,
            "SO_MARK",
        )?;
        Ok(sock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_icmp_echo_and_rejects_non_echo_or_fragments() {
        let icmp = [8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'h', b'i'];
        let pkt = build_ipv4_icmp_packet([172, 18, 0, 2], [1, 1, 1, 1], 64, &icmp).unwrap();
        let (src, dst, ttl, parsed) = parse_ipv4_icmp_echo(&pkt).unwrap();
        assert_eq!(src, [172, 18, 0, 2]);
        assert_eq!(dst, [1, 1, 1, 1]);
        assert_eq!(ttl, 64);
        assert_eq!(parsed, &icmp);

        // Echo Reply (type 0) is rejected as an outbound request.
        let mut reply = pkt.clone();
        reply[20] = 0;
        assert!(parse_ipv4_icmp_echo(&reply).is_none());

        // Fragmented IPv4 packet is rejected.
        let mut frag = pkt.clone();
        frag[6] = 0x20; // MF bit
        assert!(parse_ipv4_icmp_echo(&frag).is_none());
    }

    #[test]
    fn encodes_and_decodes_icmp_relay_frame() {
        let icmp = [8u8, 0, 0xf7, 0xff, 0x12, 0x34, 0x00, 0x01];
        let frame = encode_icmp_frame([172, 18, 0, 2], [1, 1, 1, 1], 64, &icmp).unwrap();
        let body_len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
        assert_eq!(body_len, frame.len() - 2);
        let (src, dst, ttl, decoded) = decode_icmp_frame(&frame[2..]).unwrap();
        assert_eq!((src, dst, ttl), ([172, 18, 0, 2], [1, 1, 1, 1], 64));
        assert_eq!(decoded, &icmp);
    }

    #[test]
    fn icmp_egress_dst_policy_blocks_local_and_host_addr() {
        let host = [198, 19, 248, 254];
        assert!(icmp_egress_dst_allowed([1, 1, 1, 1], host));
        assert!(icmp_egress_dst_allowed([10, 0, 0, 1], host));
        assert!(!icmp_egress_dst_allowed([0, 0, 0, 0], host));
        assert!(!icmp_egress_dst_allowed([127, 0, 0, 1], host));
        assert!(!icmp_egress_dst_allowed([169, 254, 169, 254], host));
        assert!(!icmp_egress_dst_allowed([224, 0, 0, 1], host));
        assert!(!icmp_egress_dst_allowed(host, host));
    }

    #[test]
    fn bridge_source_validation_rejects_spoofed_ips_and_mismatched_macs() {
        let host = [198, 19, 248, 254];
        let peers = parse_peers_text("19 7 172.18.0.2\n20 7 172.18.0.3\n21 8 172.19.0.2\n");
        // Exact veth mark + bridge indev + assigned IP passes.
        assert!(trusted_peer_matches(&peers, 19, 7, [172, 18, 0, 2], host));
        assert!(trusted_peer_matches(&peers, 20, 7, [172, 18, 0, 3], host));
        // Missing identity evidence (mark == 0) is strictly rejected!
        assert!(!trusted_peer_matches(&peers, 0, 7, [172, 18, 0, 2], host), "missing veth mark must be rejected");
        assert!(!trusted_peer_matches(&peers, ICMP_REPLY_MARK, 7, [172, 18, 0, 2], host), "reply mark must be rejected");
        // Container on veth 19 spoofing neighbor container on veth 20 (same bridge!) is rejected!
        assert!(!trusted_peer_matches(&peers, 19, 7, [172, 18, 0, 3], host), "same-bridge IP spoofing must be rejected");
        // Container spoofing bridge gateway, loopback, host_addr, or wrong bridge is rejected!
        assert!(!trusted_peer_matches(&peers, 19, 7, [172, 18, 0, 1], host));
        assert!(!trusted_peer_matches(&peers, 19, 7, [127, 0, 0, 1], host));
        assert!(!trusted_peer_matches(&peers, 19, 7, host, host));
        assert!(!trusted_peer_matches(&peers, 19, 8, [172, 18, 0, 2], host), "wrong bridge indev rejected");
        // Unknown veth mark is rejected!
        assert!(!trusted_peer_matches(&peers, 99, 7, [172, 18, 0, 2], host));
    }
}

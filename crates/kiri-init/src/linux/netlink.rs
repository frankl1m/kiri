//! Just enough rtnetlink and nf_tables netlink to build Docker-style
//! networking without `ip` or `nft` binaries: bridges, veth pairs, addresses,
//! routes and one masquerade rule.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::sys;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const NLM_F_REPLACE: u16 = 0x100;
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_INFO_SLAVE_KIND: u16 = 4;
const IFLA_INFO_SLAVE_DATA: u16 = 5;
const IFLA_BRPORT_MODE: u16 = 4;
const IFLA_BRPORT_ISOLATED: u16 = 33;
const VETH_INFO_PEER: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_GATEWAY: u16 = 5;
const RTA_OIF: u16 = 4;
const RTA_PREFSRC: u16 = 7;

/// One netlink message under construction.
pub struct Msg {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

fn pad(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

impl Msg {
    pub fn new(ty: u16, flags: u16) -> Msg {
        let mut buf = vec![0u8; 16];
        buf[4..6].copy_from_slice(&ty.to_ne_bytes());
        buf[6..8].copy_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        Msg { buf, nests: Vec::new() }
    }

    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        pad(&mut self.buf);
        self
    }

    pub fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        pad(&mut self.buf);
        self
    }

    pub fn attr_str(&mut self, ty: u16, s: &str) -> &mut Self {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.attr(ty, &v)
    }

    pub fn attr_u32(&mut self, ty: u16, v: u32) -> &mut Self {
        self.attr(ty, &v.to_ne_bytes())
    }

    /// nf_tables attributes are big-endian.
    pub fn attr_be32(&mut self, ty: u16, v: u32) -> &mut Self {
        self.attr(ty, &v.to_be_bytes())
    }

    pub fn nest(&mut self, ty: u16) -> &mut Self {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&[0, 0]);
        self.buf.extend_from_slice(&(ty | 0x8000).to_ne_bytes()); // NLA_F_NESTED
        self
    }

    pub fn end(&mut self) -> &mut Self {
        let start = self.nests.pop().expect("nest() before end()");
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        self
    }

    fn finish(&mut self, seq: u32) -> &[u8] {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        &self.buf
    }
}

const SOL_NETLINK: libc::c_int = 270;
const NETLINK_CAP_ACK: libc::c_int = 10;
const DEFAULT_NETLINK_RCVBUF: libc::c_int = 8 * 1024 * 1024;
const RETRY_NETLINK_RCVBUF: libc::c_int = 16 * 1024 * 1024;

fn set_rcvbuf(fd: libc::c_int, bytes: libc::c_int) {
    let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is a valid socket descriptor and `bytes` is a valid `c_int`.
    unsafe {
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, (&bytes as *const libc::c_int).cast(), len) != 0 {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, (&bytes as *const libc::c_int).cast(), len);
        }
    }
}

fn set_sndbuf(fd: libc::c_int, bytes: libc::c_int) {
    let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is a valid socket descriptor and `bytes` is a valid `c_int`.
    unsafe {
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, (&bytes as *const libc::c_int).cast(), len) != 0 {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&bytes as *const libc::c_int).cast(), len);
        }
    }
}

fn send_dgram(fd: libc::c_int, out: &[u8]) -> io::Result<()> {
    loop {
        // SAFETY: sending a buffer we own on a socket we own (to the kernel).
        let ret = unsafe { libc::send(fd, out.as_ptr().cast(), out.len(), 0) };
        if ret >= 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(io::Error::new(e.kind(), format!("netlink send: {e}")));
    }
}

fn recv_dgram(fd: libc::c_int, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: receiving into a buffer we own on a socket we own.
        let ret = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if ret >= 0 {
            return Ok(ret as usize);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(e);
    }
}

fn enable_cap_ack(fd: libc::c_int) {
    let one: libc::c_int = 1;
    let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is a valid netlink socket descriptor and `one` is a valid `c_int`.
    unsafe {
        libc::setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, (&one as *const libc::c_int).cast(), len);
    }
}

fn drain_nonblocking(fd: libc::c_int, buf: &mut [u8]) {
    loop {
        // SAFETY: draining pending datagrams with MSG_DONTWAIT into an owned buffer.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n > 0 {
            continue;
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EINTR | libc::ENOBUFS)) {
                continue;
            }
        }
        break;
    }
}

fn dump_with(
    next_seq: &mut u32,
    msg: &mut Msg,
    mut send_fn: impl FnMut(&[u8]) -> io::Result<()>,
    mut recv_fn: impl FnMut(&mut [u8]) -> io::Result<usize>,
    mut on_enobufs_retry: impl FnMut(&mut [u8]),
    mut each: impl FnMut(&[u8]),
) -> io::Result<()> {
    // A dump's parts can be larger than an acknowledgement buffer.
    let mut buf = vec![0u8; 64 * 1024];
    let mut payloads: Vec<Vec<u8>> = Vec::new();
    for attempt in 0..2 {
        payloads.clear();
        let seq = *next_seq;
        *next_seq = next_seq.wrapping_add(1);
        let out = msg.finish(seq);
        send_fn(out)?;
        let done = loop {
            let n = match recv_fn(&mut buf) {
                Ok(n) => n,
                Err(e) if attempt == 0 && e.raw_os_error() == Some(libc::ENOBUFS) => {
                    on_enobufs_retry(&mut buf);
                    break false;
                }
                Err(e) => return Err(io::Error::new(e.kind(), format!("netlink recv: {e}"))),
            };
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "netlink recv: unexpected EOF"));
            }
            let mut off = 0;
            let mut finished = false;
            while off + 16 <= n {
                let len = u32::from_ne_bytes(buf[off..off + 4].try_into().expect("4")) as usize;
                let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().expect("2"));
                let got = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().expect("4"));
                if len < 16 || off + len > n {
                    break;
                }
                if got == seq {
                    match ty {
                        NLMSG_DONE => {
                            finished = true;
                            break;
                        }
                        NLMSG_ERROR => {
                            let code = if len >= 20 {
                                i32::from_ne_bytes(buf[off + 16..off + 20].try_into().expect("4"))
                            } else {
                                -libc::EPROTO
                            };
                            if code == 0 {
                                finished = true;
                                break;
                            }
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        _ => payloads.push(buf[off + 16..off + len].to_vec()),
                    }
                }
                off += (len + 3) & !3;
            }
            if finished {
                break true;
            }
        };
        if done {
            for p in &payloads {
                each(p);
            }
            return Ok(());
        }
    }
    unreachable!("second attempt either returns Ok or returns Err directly")
}

fn request_with(
    next_seq: &mut u32,
    buf: &mut [u8],
    msgs: &mut [Msg],
    mut send_fn: impl FnMut(&[u8]) -> io::Result<()>,
    mut recv_fn: impl FnMut(&mut [u8]) -> io::Result<usize>,
    mut on_error_drain: impl FnMut(&mut [u8]),
) -> io::Result<()> {
    let mut out = Vec::new();
    let first = *next_seq;
    for m in msgs.iter_mut() {
        out.extend_from_slice(m.finish(*next_seq));
        *next_seq = next_seq.wrapping_add(1);
    }
    let end_seq = *next_seq;
    send_fn(&out)?;
    let mut acked = 0;
    let want = msgs.iter().filter(|m| u16::from_ne_bytes([m.buf[6], m.buf[7]]) & NLM_F_ACK != 0).count();
    while acked < want {
        let n = match recv_fn(buf) {
            Ok(n) => n,
            Err(e) => {
                on_error_drain(buf);
                return Err(io::Error::new(e.kind(), format!("netlink recv: {e}")));
            }
        };
        if n == 0 {
            on_error_drain(buf);
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "netlink recv: unexpected EOF"));
        }
        let mut off = 0;
        while off + 16 <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().expect("4")) as usize;
            let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().expect("2"));
            let seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().expect("4"));
            if len < 16 || off + len > n {
                break;
            }
            let in_batch = if first <= end_seq {
                seq >= first && seq < end_seq
            } else {
                seq >= first || seq < end_seq
            };
            if ty == NLMSG_ERROR && len >= 20 && in_batch {
                let code = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().expect("4"));
                acked += 1;
                if code != 0 {
                    on_error_drain(buf);
                    return Err(io::Error::from_raw_os_error(-code));
                }
            } else if ty == NLMSG_DONE && in_batch {
                acked = want;
            }
            off += (len + 3) & !3;
        }
    }
    Ok(())
}

pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
    buf: Vec<u8>,
}

impl Netlink {
    /// A socket in the calling thread's current network namespace.
    pub fn open(protocol: i32) -> io::Result<Netlink> {
        // SAFETY: plain socket creation; owned immediately.
        let fd = sys::check(unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) } as _, "netlink")?;
        // SAFETY: `fd` is a fresh descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        set_rcvbuf(fd.as_raw_fd(), DEFAULT_NETLINK_RCVBUF);
        set_sndbuf(fd.as_raw_fd(), DEFAULT_NETLINK_RCVBUF);
        enable_cap_ack(fd.as_raw_fd());
        Ok(Netlink { fd, seq: 1, buf: vec![0u8; 16 * 1024] })
    }

    /// A route socket inside another network namespace: entered just long
    /// enough to create the socket, which stays bound to that namespace.
    pub fn open_in(netns: &std::fs::File) -> io::Result<Netlink> {
        in_netns(netns, || Netlink::open(libc::NETLINK_ROUTE))
    }

    /// Sends messages (one batch) and waits for every acknowledgement.
    pub fn request(&mut self, msgs: &mut [Msg]) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        request_with(
            &mut self.seq,
            &mut self.buf,
            msgs,
            |out| send_dgram(fd, out),
            |buf| recv_dgram(fd, buf),
            |buf| drain_nonblocking(fd, buf),
        )
    }

    /// Sends one dump request and hands each answer's payload (after the
    /// netlink header) to `each`, until the kernel says it is done.
    pub fn dump(&mut self, msg: &mut Msg, each: impl FnMut(&[u8])) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        let seq = &mut self.seq;
        dump_with(
            seq,
            msg,
            |out| send_dgram(fd, out),
            |buf| recv_dgram(fd, buf),
            |buf| {
                drain_nonblocking(fd, buf);
                set_rcvbuf(fd, RETRY_NETLINK_RCVBUF);
            },
            each,
        )
    }
}

/// The attributes in `b`, as (type without its flag bits, payload).
fn attrs(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if b.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            return None;
        }
        let data = &b[4..len];
        b = &b[((len + 3) & !3).min(b.len())..];
        Some((ty, data))
    })
}

/// A NUL-terminated netlink string.
fn nl_str(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or_default()).into_owned()
}

fn be32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(..4)?.try_into().ok()?))
}

/// `struct ifinfomsg`.
fn ifinfo(index: i32, flags: u32, change: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = libc::AF_UNSPEC as u8;
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b[12..16].copy_from_slice(&change.to_ne_bytes());
    b
}

/// Creates bridge `name` with a MAC address of its own. Without one a Linux
/// bridge takes the lowest address among its ports, so the gateway's MAC
/// changed whenever a container joined or left: every other container's ARP
/// entry for it went stale, and their connections stalled, were reset or
/// broke mid-TLS until it was asked again. Docker gives its bridges an
/// address for the same reason. A bridge left by an earlier run without
/// one (a Linux host) gets one too.
/// Returns `Ok(true)` when a new bridge was created, or `Ok(false)` when an
/// interface named `name` already existed.
pub fn create_bridge(nl: &mut Netlink, name: &str) -> io::Result<bool> {
    match nl.request(&mut [new_bridge(name, bridge_mac(random_bytes()))]) {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            // NET_ADDR_SET (3): someone set it, so it no longer follows the ports.
            let kind = std::fs::read_to_string(format!("/sys/class/net/{name}/addr_assign_type")).unwrap_or_default();
            if kind.trim() == "3" {
                return Ok(false);
            }
            let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK);
            m.raw(&ifinfo(index_of(name)?, 0, 0)).attr(IFLA_ADDRESS, &bridge_mac(random_bytes()));
            nl.request(&mut [m])?;
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

fn new_bridge(name: &str, mac: [u8; 6]) -> Msg {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    m.raw(&ifinfo(0, 0, 0)).attr_str(IFLA_IFNAME, name).attr(IFLA_ADDRESS, &mac);
    m.nest(IFLA_LINKINFO).attr_str(IFLA_INFO_KIND, "bridge").end();
    m
}

/// `b` as a locally administered unicast MAC address.
fn bridge_mac(mut b: [u8; 6]) -> [u8; 6] {
    b[0] = (b[0] & 0xfc) | 0x02;
    b
}

fn random_bytes() -> [u8; 6] {
    let mut b = [0u8; 6];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b));
    b
}

/// Creates a veth pair: `host` stays here, attached to `bridge` and up; its
/// peer is created straight inside `netns` as `peer`. The kernel picks the
/// peer's interface index: a new namespace is not always only lo (with ipip
/// or gre loaded it has tunl0, gre0 … too), so it is looked up by name.
/// With `isolated` the host side becomes an isolated bridge port in the same
/// request, before the container runs.
#[allow(clippy::too_many_arguments)]
pub fn create_veth(nl: &mut Netlink, host: &str, bridge_index: i32, netns: &std::fs::File, mtu: u32, peer: &str, peer_mac: Option<[u8; 6]>, isolated: bool) -> io::Result<()> {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    m.raw(&ifinfo(0, libc::IFF_UP as u32, libc::IFF_UP as u32)).attr_str(IFLA_IFNAME, host).attr_u32(IFLA_MASTER, bridge_index as u32);
    m.attr_u32(IFLA_MTU, mtu);
    m.nest(IFLA_LINKINFO).attr_str(IFLA_INFO_KIND, "veth");
    m.nest(IFLA_INFO_DATA).nest(VETH_INFO_PEER);
    m.raw(&ifinfo(0, 0, 0)).attr_str(IFLA_IFNAME, peer).attr_u32(IFLA_NET_NS_FD, netns.as_raw_fd() as u32).attr_u32(IFLA_MTU, mtu);
    if let Some(mac) = peer_mac {
        m.attr(IFLA_ADDRESS, &mac);
    }
    m.end().end().end();
    if isolated {
        nl.request(&mut [m, hairpin_port_msg(host), isolate_port_msg(host)])
    } else {
        nl.request(&mut [m, hairpin_port_msg(host)])
    }
}

#[cfg(test)]
pub fn create_veth_pair(nl: &mut Netlink, host: &str, netns: &std::fs::File, peer: &str) -> io::Result<()> {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    m.raw(&ifinfo(0, libc::IFF_UP as u32, libc::IFF_UP as u32)).attr_str(IFLA_IFNAME, host);
    m.nest(IFLA_LINKINFO).attr_str(IFLA_INFO_KIND, "veth");
    m.nest(IFLA_INFO_DATA).nest(VETH_INFO_PEER);
    m.raw(&ifinfo(0, 0, 0)).attr_str(IFLA_IFNAME, peer).attr_u32(IFLA_NET_NS_FD, netns.as_raw_fd() as u32);
    m.end().end().end();
    nl.request(&mut [m])
}

#[cfg(test)]
pub fn install_test_docker_filter(with_docker_user: bool, input_drop: bool, with_ip_nat: bool) -> io::Result<()> {
    let v4 = libc::NFPROTO_IPV4 as u8;
    let mut begin = Msg::new(NFNL_MSG_BATCH_BEGIN, 0);
    begin.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    let mut add_flt = nft_in(v4, NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
    add_flt.attr_str(1, "filter");
    let mut del_flt = nft_in(v4, NFT_MSG_DELTABLE, NLM_F_ACK);
    del_flt.attr_str(1, "filter");
    let mut new_flt = nft_in(v4, NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
    new_flt.attr_str(1, "filter");

    let mut input = nft_in(v4, NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
    input.attr_str(1, "filter").attr_str(3, "INPUT");
    input.nest(4).attr_be32(1, 1).attr_be32(2, 0).end();
    input.attr_be32(5, if input_drop { libc::NF_DROP as u32 } else { libc::NF_ACCEPT as u32 }).attr_str(7, "filter");

    let mut input_est = nft_in(v4, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    input_est.attr_str(1, "filter").attr_str(2, "INPUT");
    input_est.nest(4);
    let mask = CT_ESTABLISHED | CT_RELATED;
    input_est.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, 0).end().end();
    input_est.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
    input_est.nest(4).attr(1, &mask.to_ne_bytes()).end().nest(5).attr(1, &0u32.to_ne_bytes()).end().end().end();
    input_est.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &0u32.to_ne_bytes()).end().end().end();
    input_est.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_ACCEPT as u32).end().end().end().end();
    input_est.end();

    let mut fwd = nft_in(v4, NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
    fwd.attr_str(1, "filter").attr_str(3, "FORWARD");
    fwd.nest(4).attr_be32(1, 2).attr_be32(2, 0).end();
    fwd.attr_be32(5, libc::NF_DROP as u32).attr_str(7, "filter");

    let mut msgs = vec![begin, add_flt, del_flt, new_flt, input, input_est, fwd];
    if with_docker_user {
        let mut du = nft_in(v4, NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
        du.attr_str(1, "filter").attr_str(3, "DOCKER-USER");
        let mut du_ret = nft_in(v4, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
        du_ret.attr_str(1, "filter").attr_str(2, "DOCKER-USER");
        du_ret.nest(4);
        du_ret.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, -5i32 as u32).end().end().end().end();
        du_ret.end();
        let mut jump = nft_in(v4, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
        jump.attr_str(1, "filter").attr_str(2, "FORWARD");
        jump.nest(4);
        jump.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, -3i32 as u32).attr_str(2, "DOCKER-USER").end().end().end().end();
        jump.end();
        msgs.extend([du, du_ret, jump]);
    }
    let mut fwd_drop = nft_in(v4, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    fwd_drop.attr_str(1, "filter").attr_str(2, "FORWARD");
    fwd_drop.nest(4);
    fwd_drop.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
    fwd_drop.end();
    msgs.push(fwd_drop);

    if with_ip_nat {
        let mut nat_tbl = nft_in(v4, NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
        nat_tbl.attr_str(1, "nat");
        let mut nat_post = nft_in(v4, NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
        nat_post.attr_str(1, "nat").attr_str(3, "POSTROUTING");
        nat_post.nest(4).attr_be32(1, 4).attr_be32(2, 100).end();
        nat_post.attr_be32(5, libc::NF_ACCEPT as u32).attr_str(7, "nat");
        msgs.extend([nat_tbl, nat_post]);
    }

    let mut end = Msg::new(NFNL_MSG_BATCH_END, 0);
    end.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    msgs.push(end);
    let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
    nl.request(&mut msgs)
}

/// `ip link set dev <name> type bridge_slave hairpin on`: allows packets
/// DNATed back to the originating container via its bridge gateway to leave
/// through the same bridge port (#1352).
fn hairpin_port_msg(name: &str) -> Msg {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK);
    m.raw(&ifinfo(0, 0, 0)).attr_str(IFLA_IFNAME, name);
    m.nest(IFLA_LINKINFO).attr_str(IFLA_INFO_SLAVE_KIND, "bridge");
    m.nest(IFLA_INFO_SLAVE_DATA).attr(IFLA_BRPORT_MODE, &[1]);
    m.end().end();
    m
}

/// `ip link set dev <name> type bridge_slave isolated on`: the bridge port
/// forwards nothing to another isolated port, so containers on the same
/// network cannot reach each other (Docker's `enable_icc=false`), while the
/// bridge itself (the gateway, DNS, published ports, egress) still can.
fn isolate_port_msg(name: &str) -> Msg {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK);
    m.raw(&ifinfo(0, 0, 0)).attr_str(IFLA_IFNAME, name);
    m.nest(IFLA_LINKINFO).attr_str(IFLA_INFO_SLAVE_KIND, "bridge");
    m.nest(IFLA_INFO_SLAVE_DATA).attr(IFLA_BRPORT_ISOLATED, &[1]);
    m.end().end();
    m
}

pub fn delete_link(nl: &mut Netlink, name: &str) -> io::Result<()> {
    let mut m = Msg::new(RTM_DELLINK, NLM_F_ACK);
    m.raw(&ifinfo(0, 0, 0)).attr_str(IFLA_IFNAME, name);
    nl.request(&mut [m])
}

pub fn set_up_msg(index: i32) -> Msg {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK);
    m.raw(&ifinfo(index, libc::IFF_UP as u32, libc::IFF_UP as u32));
    m
}

pub fn set_up(nl: &mut Netlink, index: i32) -> io::Result<()> {
    nl.request(&mut [set_up_msg(index)])
}

pub fn add_address_msg(index: i32, addr: [u8; 4], prefix: u8) -> Msg {
    let mut m = Msg::new(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    // struct ifaddrmsg: family, prefixlen, flags, scope, index.
    let mut ifa = [0u8; 8];
    ifa[0] = libc::AF_INET as u8;
    ifa[1] = prefix;
    ifa[4..8].copy_from_slice(&(index as u32).to_ne_bytes());
    m.raw(&ifa).attr(IFA_LOCAL, &addr).attr(IFA_ADDRESS, &addr);
    m
}

pub fn add_address(nl: &mut Netlink, index: i32, addr: [u8; 4], prefix: u8) -> io::Result<()> {
    match nl.request(&mut [add_address_msg(index, addr, prefix)]) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        r => r,
    }
}

/// An IPv6 address, usable at once: no duplicate address detection, which
/// would leave it tentative (not usable as a source) for about a second.
/// Kiri hands out every address on its networks, so none can be taken.
pub fn add_address6_msg(index: i32, addr: [u8; 16], prefix: u8) -> Msg {
    const IFA_F_NODAD: u8 = 0x02;
    let mut m = Msg::new(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    let mut ifa = [0u8; 8];
    ifa[0] = libc::AF_INET6 as u8;
    ifa[1] = prefix;
    ifa[2] = IFA_F_NODAD;
    ifa[4..8].copy_from_slice(&(index as u32).to_ne_bytes());
    m.raw(&ifa).attr(IFA_LOCAL, &addr).attr(IFA_ADDRESS, &addr);
    m
}

pub fn add_address6(nl: &mut Netlink, index: i32, addr: [u8; 16], prefix: u8) -> io::Result<()> {
    match nl.request(&mut [add_address6_msg(index, addr, prefix)]) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        r => r,
    }
}

/// The IPv6 default route through `gateway` on `index`. The first network
/// with IPv6 a container joins keeps it: a second one is EEXIST, left be.
pub fn add_default_route6(nl: &mut Netlink, index: i32, gateway: [u8; 16]) -> io::Result<()> {
    default_route(nl, libc::AF_INET6, &gateway, index, NLM_F_EXCL)
}

/// The IPv4 default route through `gateway` on `index`. As with IPv6 the
/// first non-internal network keeps it: without EXCL Linux would take a
/// second default of the same metric, and send through either.
pub fn add_default_route(nl: &mut Netlink, index: i32, gateway: [u8; 4]) -> io::Result<()> {
    default_route(nl, libc::AF_INET, &gateway, index, NLM_F_EXCL)
}

/// Moves the IPv4 default route to `gateway` on `index`, or adds it.
pub fn replace_default_route(nl: &mut Netlink, index: i32, gateway: [u8; 4]) -> io::Result<()> {
    default_route(nl, libc::AF_INET, &gateway, index, NLM_F_REPLACE)
}

/// Moves the IPv6 default route to `gateway` on `index`, or adds it.
pub fn replace_default_route6(nl: &mut Netlink, index: i32, gateway: [u8; 16]) -> io::Result<()> {
    default_route(nl, libc::AF_INET6, &gateway, index, NLM_F_REPLACE)
}

fn default_route(nl: &mut Netlink, family: i32, gateway: &[u8], index: i32, flags: u16) -> io::Result<()> {
    let mut m = Msg::new(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | flags);
    // struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
    let mut rt = [0u8; 12];
    rt[0] = family as u8;
    rt[4] = libc::RT_TABLE_MAIN;
    rt[5] = libc::RTPROT_BOOT;
    rt[6] = libc::RT_SCOPE_UNIVERSE;
    rt[7] = libc::RTN_UNICAST;
    m.raw(&rt).attr(RTA_GATEWAY, gateway).attr_u32(RTA_OIF, index as u32);
    match nl.request(&mut [m]) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        r => r,
    }
}

/// Adds an IPv4 default route on device `index` with no gateway (`default dev
/// <iface> scope link [src <prefsrc>]`). Used in a VM booted without an `eth0`
/// NIC (shared NAT disabled) so locally originated connections (`--network host`
/// containers) succeed route lookup and reach nftables `output` redirect rules
/// instead of failing immediately with `ENETUNREACH`.
pub fn add_device_default_route(nl: &mut Netlink, index: i32, prefsrc: Option<[u8; 4]>) -> io::Result<()> {
    let m = device_default_route_msg(index, prefsrc);
    match nl.request(&mut [m]) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        r => r,
    }
}

fn device_default_route_msg(index: i32, prefsrc: Option<[u8; 4]>) -> Msg {
    let mut m = Msg::new(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    let mut rt = [0u8; 12];
    rt[0] = libc::AF_INET as u8;
    rt[4] = libc::RT_TABLE_MAIN;
    rt[5] = libc::RTPROT_BOOT;
    rt[6] = libc::RT_SCOPE_LINK;
    rt[7] = libc::RTN_UNICAST;
    m.raw(&rt).attr_u32(RTA_OIF, index as u32);
    if let Some(src) = prefsrc {
        m.attr(RTA_PREFSRC, &src);
    }
    m
}

/// Adds (or replaces) the route `dst/prefix via gateway`, or removes it.
/// Removing one that isn't there is fine.
pub fn set_route(nl: &mut Netlink, dst: [u8; 4], prefix: u8, gateway: [u8; 4], add: bool) -> io::Result<()> {
    let mut m = if add { Msg::new(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE) } else { Msg::new(RTM_DELROUTE, NLM_F_ACK) };
    let mut rt = [0u8; 12];
    rt[0] = libc::AF_INET as u8;
    rt[1] = prefix;
    rt[4] = libc::RT_TABLE_MAIN;
    rt[5] = libc::RTPROT_BOOT;
    rt[6] = libc::RT_SCOPE_UNIVERSE;
    rt[7] = libc::RTN_UNICAST;
    m.raw(&rt).attr(RTA_DST, &dst);
    if add {
        m.attr(RTA_GATEWAY, &gateway);
    }
    match nl.request(&mut [m]) {
        Err(e) if !add && e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        r => r,
    }
}

/// `index_of` inside another network namespace.
pub fn index_in(netns: &std::fs::File, name: &str) -> io::Result<i32> {
    in_netns(netns, || index_of(name))
}

thread_local! {
    static OWN_NETNS: std::cell::RefCell<Option<std::fs::File>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub fn reset_own_netns_cache() {
    OWN_NETNS.with(|slot| *slot.borrow_mut() = None);
}

fn own_netns_fd() -> io::Result<i32> {
    OWN_NETNS.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(f) = slot.as_ref() {
            return Ok(f.as_raw_fd());
        }
        let f = std::fs::File::open("/proc/self/ns/net")?;
        let raw = f.as_raw_fd();
        *slot = Some(f);
        Ok(raw)
    })
}

/// Runs `f` with this thread in `netns`, then back in its own.
pub fn in_netns<T>(netns: &std::fs::File, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let own = own_netns_fd()?;
    sys::setns(netns.as_raw_fd(), libc::CLONE_NEWNET)?;
    let r = f();
    if let Err(e) = sys::setns(own, libc::CLONE_NEWNET) {
        eprintln!("kiri-init: cannot return to own network namespace: {e}");
        std::process::abort();
    }
    r
}

pub fn index_of(name: &str) -> io::Result<i32> {
    let c = std::ffi::CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: valid NUL-terminated name.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if i == 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no interface {name}")));
    }
    Ok(i as i32)
}

/// Resolves an interface index back to its kernel device name.
pub fn name_of(index: i32) -> Option<String> {
    if index <= 0 {
        return None;
    }
    let mut buf = [0u8; libc::IFNAMSIZ];
    // SAFETY: `buf` is `IFNAMSIZ` writable bytes; returns null on unknown index.
    let p = unsafe { libc::if_indextoname(index as libc::c_uint, buf.as_mut_ptr().cast()) };
    (!p.is_null()).then(|| nl_str(&buf))
}

/// Parses one `RTM_NEWROUTE` netlink payload (`rtmsg` + attributes) and returns
/// any output interface indices for a IPv4/IPv6 unicast default route (`dst_len == 0`)
/// across all routing tables (including policy-routed VPNs and secondary NICs).
fn parse_default_route_ifindices(p: &[u8]) -> Vec<i32> {
    const RTA_MULTIPATH: u16 = 9;
    let Some(rt) = p.get(..12) else { return Vec::new() };
    let (family, dst_len, ty) = (rt[0], rt[1], rt[7]);
    if dst_len != 0 || ty != libc::RTN_UNICAST || (family != libc::AF_INET as u8 && family != libc::AF_INET6 as u8) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (attr_ty, data) in attrs(&p[12..]) {
        if attr_ty == RTA_OIF
            && let Some(idx) = data.get(..4).and_then(|b| b.try_into().ok()).map(i32::from_ne_bytes)
        {
            out.push(idx);
        } else if attr_ty == RTA_MULTIPATH {
            // Sequence of `struct rtnexthop` (8-byte header: u16 len, u8 flags, u8 hops, i32 ifindex).
            let mut off = 0;
            while off + 8 <= data.len() {
                let len = u16::from_ne_bytes([data[off], data[off + 1]]) as usize;
                let idx = i32::from_ne_bytes(data[off + 4..off + 8].try_into().expect("4"));
                if len < 8 || off + len > data.len() {
                    break;
                }
                out.push(idx);
                off += (len + 3) & !3;
            }
        }
    }
    out
}

/// Interface indices holding an IPv4 or IPv6 unicast default route in any
/// routing table (`RT_TABLE_MAIN`, policy tables such as Tailscale `52`, etc.).
pub fn default_route_ifindices() -> io::Result<Vec<i32>> {
    let mut nl = Netlink::open(libc::NETLINK_ROUTE)?;
    let mut req = Msg::new(libc::RTM_GETROUTE, 0x300); // NLM_F_DUMP (includes NLM_F_REQUEST)
    let mut rt = [0u8; 12];
    rt[0] = libc::AF_UNSPEC as u8;
    req.raw(&rt);
    let mut out = Vec::new();
    nl.dump(&mut req, |p| out.extend(parse_default_route_ifindices(p)))?;
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

// nf_tables, through NETLINK_NETFILTER.
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_DELRULE: u16 = 8;

/// The start of a batch that replaces Kiri's table of `family`: add it
/// (nothing happens when it is there already), then delete it, so the rest
/// of the batch makes it again from nothing. One batch keeps the old table
/// if anything in it is refused. DESTROYTABLE would do it in one message,
/// but only from Linux 6.3, and older kernels (WSL 2's 5.15, Ubuntu 22.04)
/// refuse a whole batch with a message they don't know.
fn clear_table(family: u8) -> [Msg; 2] {
    let mut add = nft_in(family, NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
    add.attr_str(1, "kiri");
    let mut delete = nft_in(family, NFT_MSG_DELTABLE, NLM_F_ACK);
    delete.attr_str(1, "kiri");
    [add, delete]
}

fn nfgen(family: u8, res_id: u16) -> [u8; 4] {
    let mut b = [0u8; 4];
    b[0] = family;
    b[2..4].copy_from_slice(&res_id.to_be_bytes());
    b
}

fn nft(msg: u16, flags: u16) -> Msg {
    nft_in(libc::NFPROTO_IPV4 as u8, msg, flags)
}

/// An nf_tables message for a table of `family` (NFPROTO_IPV4 or _IPV6).
fn nft_in(family: u8, msg: u16, flags: u16) -> Msg {
    let mut m = Msg::new((NFNL_SUBSYS_NFTABLES << 8) | msg, flags);
    m.raw(&nfgen(family, 0));
    m
}

/// A nat chain on `hook` (NF_INET_*) at `priority`.
fn nat_chain(name: &str, hook: u32, priority: i32) -> Msg {
    let mut chain = nft(NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
    chain.attr_str(1, "kiri").attr_str(3, name);
    chain.nest(4).attr_be32(1, hook).attr_be32(2, priority as u32).end();
    chain.attr_be32(5, 1).attr_str(7, "nat");
    chain
}

/// A filter chain on `hook` (NF_INET_*) at `priority` with policy ACCEPT.
fn filter_chain(name: &str, hook: u32, priority: i32) -> Msg {
    let mut chain = nft(NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
    chain.attr_str(1, "kiri").attr_str(3, name);
    chain.nest(4).attr_be32(1, hook).attr_be32(2, priority as u32).end();
    chain.attr_be32(5, libc::NF_ACCEPT as u32).attr_str(7, "filter");
    chain
}

/// Kiri's container bridges are kiri0, kiri1, … (the daemon names them).
const BRIDGE_PREFIX: &[u8] = b"kiri";

/// Netmask bytes for an IPv4 CIDR prefix length (`0..=32`).
pub fn ipv4_mask(prefix: u8) -> [u8; 4] {
    let p = prefix.min(32);
    if p == 0 { [0; 4] } else { (u32::MAX << (32 - p)).to_be_bytes() }
}

/// Masks `ip` to its `prefix`-bit network address.
pub fn mask_ipv4(ip: [u8; 4], prefix: u8) -> [u8; 4] {
    let m = ipv4_mask(prefix);
    [ip[0] & m[0], ip[1] & m[1], ip[2] & m[2], ip[3] & m[3]]
}

/// Matches an IPv4 header address (`offset` = 12 for saddr, 16 for daddr) against
/// `addr/prefix`. A `/0` prefix matches everything and emits no expressions.
fn match_ipv4_addr_prefix(rule: &mut Msg, offset: u32, addr: [u8; 4], prefix: u8) {
    let p = prefix.min(32);
    if p == 0 {
        return;
    }
    // payload network header + offset, 4 bytes => reg 1
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, offset).attr_be32(4, 4).end().end();
    if p < 32 {
        let mask = ipv4_mask(p);
        let net = mask_ipv4(addr, p);
        rule.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
        rule.nest(4).attr(1, &mask).end().nest(5).attr(1, &[0; 4]).end().end().end();
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &net).end().end().end();
    } else {
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &addr).end().end().end();
    }
}

fn match_daddr_prefix(rule: &mut Msg, addr: [u8; 4], prefix: u8) {
    match_ipv4_addr_prefix(rule, 16, addr, prefix);
}

/// `meta l4proto => reg 1; cmp eq <proto>`.
fn match_protocol(rule: &mut Msg, proto: u8) {
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 16).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[proto]).end().end().end();
}

/// `iifname "kiri*"`: meta iifname => reg 1 (NFT_META_IIFNAME is 6); cmp eq on
/// its first bytes only, a prefix match as nft compiles `iifname "kiri*"`.
fn match_from_bridges(rule: &mut Msg) {
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
}

/// `payload <base> header + <offset>, <len> bytes => reg 1; cmp <op> <data>`
/// (`op` 0 is eq, 1 is neq).
fn match_payload(rule: &mut Msg, base: u32, offset: u32, len: u32, op: u32, data: &[u8]) {
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, base).attr_be32(3, offset).attr_be32(4, len).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, op).nest(3).attr(1, data).end().end().end();
}

/// Ends the rule with `accept`.
fn accept_verdict(rule: &mut Msg) {
    // immediate verdict: dreg 0 (NFT_REG_VERDICT), NFTA_DATA_VERDICT { code }
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_ACCEPT as u32).end().end().end().end();
}

/// `ip daddr <addr>/<prefix> tcp redirect to :<port>`: connections to
/// `addr/prefix` (any port) go to a local listener, which can read the
/// original destination and port back via `SO_ORIGINAL_DST`.
fn redirect_prefix_rule(chain: &str, addr: [u8; 4], prefix: u8, port: u16, from_bridges: bool) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, chain);
    rule.nest(4);
    if from_bridges {
        match_from_bridges(&mut rule);
    }
    match_protocol(&mut rule, libc::IPPROTO_TCP as u8);
    match_daddr_prefix(&mut rule, addr, prefix);
    // immediate reg 1 = port; redir to it
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 1).nest(2).attr(1, &port.to_be_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "redir").nest(2).attr_be32(1, 1).end().end();
    rule.end();
    rule
}

/// `ip daddr <addr>/<prefix> tcp accept`: exempts local, bridge and uplink
/// subnets from subsequent broader egress redirect rules (such as `0.0.0.0/0`).
fn accept_prefix_rule(chain: &str, addr: [u8; 4], prefix: u8, from_bridges: bool) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, chain);
    rule.nest(4);
    if from_bridges {
        match_from_bridges(&mut rule);
    }
    match_protocol(&mut rule, libc::IPPROTO_TCP as u8);
    match_daddr_prefix(&mut rule, addr, prefix);
    accept_verdict(&mut rule);
    rule.end();
    rule
}

/// `meta mark <mark> accept`: skips our own injected ICMP replies.
fn icmp_mark_accept_rule(chain: &str, mark: u32) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, chain);
    rule.nest(4);
    // meta mark (NFT_META_MARK is 3) => reg 1; cmp eq mark (host byte order)
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 3).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &mark.to_ne_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_ACCEPT as u32).end().end().end().end();
    rule.end();
    rule
}

/// `iifname <iface> accept`: exempts an `--internal` bridge from ICMP egress queueing.
fn icmp_internal_accept_rule(chain: &str, iface: &str) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, chain);
    rule.nest(4);
    let ib = ifname_full(iface);
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &ib).end().end().end();
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_ACCEPT as u32).end().end().end().end();
    rule.end();
    rule
}

/// `[iifname "kiri*"] meta l4proto icmp ip daddr <addr>/<prefix> accept`.
fn icmp_accept_prefix_rule(chain: &str, addr: [u8; 4], prefix: u8, from_bridges: bool) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, chain);
    rule.nest(4);
    if from_bridges {
        rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    }
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 16).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[libc::IPPROTO_ICMP as u8]).end().end().end();
    match_daddr_prefix(&mut rule, addr, prefix);
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_ACCEPT as u32).end().end().end().end();
    rule.end();
    rule
}

/// `[iifname "kiri*"] meta l4proto icmp icmp type 8 icmp code 0 ip daddr <addr>/<prefix> queue num <queue_num> bypass`.
fn icmp_queue_prefix_rule(chain: &str, addr: [u8; 4], prefix: u8, queue_num: u16, from_bridges: bool) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, chain);
    rule.nest(4);
    if from_bridges {
        rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    }
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 16).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[libc::IPPROTO_ICMP as u8]).end().end().end();
    // payload transport header + 0, 2 bytes => reg 1; cmp eq [8, 0] (Echo Request, code 0)
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 2).attr_be32(3, 0).attr_be32(4, 2).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[8u8, 0u8]).end().end().end();
    match_daddr_prefix(&mut rule, addr, prefix);
    // queue num <queue_num> total 1 flags bypass (NFT_QUEUE_FLAG_BYPASS = 1)
    rule.nest(1)
        .attr_str(1, "queue")
        .nest(2)
        .attr(1, &queue_num.to_be_bytes())
        .attr(2, &1u16.to_be_bytes())
        .attr(3, &1u16.to_be_bytes())
        .end()
        .end();
    rule.end();
    rule
}

/// `ip daddr <addr> tcp redirect to :<port>`: connections to `addr` (any
/// port) go to a local listener, which can read the original port back.
/// With `from_bridges`, only packets arriving on a Kiri bridge match
/// (`iifname "kiri*"`): the redirect leads to the host's loopback, which
/// nothing on the uplink (the LAN, on a Linux host) may reach.
fn redirect_rule(chain: &str, addr: [u8; 4], port: u16, from_bridges: bool) -> Msg {
    redirect_prefix_rule(chain, addr, 32, port, from_bridges)
}

/// `iifname "kiri*" ip daddr <addr> udp dport 53 redirect to :53`: DNS
/// sent to the host's address goes to the embedded DNS on the receiving
/// bridge's gateway. A kind node rewrites its resolv.conf from 127.0.0.11 to
/// host.docker.internal's address for its pods, expecting the engine's DNS
/// there, as Docker Desktop has it.
fn dns_redirect_rule(addr: [u8; 4]) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "prerouting");
    rule.nest(4);
    match_from_bridges(&mut rule);
    match_protocol(&mut rule, libc::IPPROTO_UDP as u8);
    match_payload(&mut rule, 1, 16, 4, 0, &addr);
    // transport header + 2 (dport), 2 bytes; cmp eq 53
    match_payload(&mut rule, 2, 2, 2, 0, &53u16.to_be_bytes());
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 1).nest(2).attr(1, &53u16.to_be_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "redir").nest(2).attr_be32(1, 1).end().end();
    rule.end();
    rule
}

/// The chain UDP for the host address is taken in: a filter chain on
/// prerouting at mangle priority, which runs before nat's prerouting (-100),
/// so a datagram the agent takes is neither rewritten by the embedded DNS's
/// redirect nor by a published port's DNAT.
const HOST_UDP_CHAIN: &str = "host_udp";
const MANGLE_PRIORITY: i32 = -150;

/// `udp ip daddr <addr> udp dport != 53`: a datagram for the host's address
/// but the embedded DNS's. Mangle runs before nat: without the `dport` guard
/// this would take the DNS queries `dns_redirect_rule` sends to the embedded
/// DNS.
fn match_host_udp(rule: &mut Msg, addr: [u8; 4]) {
    match_protocol(rule, libc::IPPROTO_UDP as u8);
    match_daddr_prefix(rule, addr, 32);
    match_payload(rule, 2, 2, 2, 1, &53u16.to_be_bytes());
}

// uapi/linux/netfilter/nf_tables.h: `meta`'s attributes, and its key.
const NFTA_META_KEY: u16 = 2;
const NFTA_META_SREG: u16 = 3;
/// `nft_meta_keys`: the packet mark.
const NFT_META_MARK: u32 = 3;

/// `iifname "kiri*" ip daddr <addr> udp dport != 53 tproxy to :<port> meta mark set
/// <TPROXY_MARK> accept`, in `chain host_udp`: UDP a container sends to the
/// host address is handed to the agent's transparent listener on `port`
/// (`relay::listen_host_udp`) with its destination unchanged, and the agent
/// answers from the host address itself, as the host would. The mark sends
/// the datagram to `TPROXY_TABLE`'s local route (`install_tproxy_routing`):
/// a tproxy'd packet still goes through the routing decision, and the host
/// address is otherwise routed to the uplink.
fn udp_tproxy_rule(addr: [u8; 4], port: u16) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, HOST_UDP_CHAIN);
    rule.nest(4);
    match_from_bridges(&mut rule);
    match_host_udp(&mut rule, addr);
    // The mark first, as `nft` lays the same rule out. immediate reg 1 = mark
    // (a register's own value, host byte order); meta mark set from reg 1:
    // NFTA_META_SREG (3) is a write. NFTA_META_DREG would only read the mark
    // into a register, and the datagram would go unmarked; an attribute other
    // than these three makes the kernel refuse the expression (EINVAL).
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 1).nest(2).attr(1, &TPROXY_MARK.to_ne_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(NFTA_META_KEY, NFT_META_MARK).attr_be32(NFTA_META_SREG, 1).end().end();
    // immediate reg 1 = port (2 bytes, network order); tproxy with that register
    // as its port and no address register (NFTA_TPROXY_FAMILY, _REG_PORT).
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 1).nest(2).attr(1, &port.to_be_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "tproxy").nest(2).attr_be32(1, libc::NFPROTO_IPV4 as u32).attr_be32(3, 1).end().end();
    accept_verdict(&mut rule);
    rule.end();
    rule
}

/// `ip daddr <addr> udp dport != 53 redirect to :<port>`, in `chain output`:
/// the VM's own datagrams (a `--network host` container's) for the host
/// address go to the same listener; tproxy is not supported in the output
/// chain, and conntrack keeps the port each was sent to, which the agent
/// reads back (`redirected_port`).
fn udp_redirect_rule(chain: &str, addr: [u8; 4], port: u16) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, chain);
    rule.nest(4);
    match_host_udp(&mut rule, addr);
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 1).nest(2).attr(1, &port.to_be_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "redir").nest(2).attr_be32(1, 1).end().end();
    rule.end();
    rule
}

/// A published port forwarded in the kernel. `host_ip` 0.0.0.0 means any
/// address of this machine but loopback (`fib daddr type local`, as Docker
/// matches it, and `ip daddr != 127.0.0.0/8`): the host's own loopback
/// connections are relayed by the daemon, which reaches the container
/// itself, so no bridge needs `route_localnet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dnat {
    pub udp: bool,
    pub host_ip: [u8; 4],
    pub host_port: u16,
    pub to_ip: [u8; 4],
    pub to_port: u16,
}

/// Input-interface restriction for a prerouting DNAT rule.
#[derive(Clone, Copy)]
enum DnatFrom {
    /// Only packets arriving on `iif` with source `saddr` (VM uplink from Mac).
    Uplink(i32, [u8; 4]),
    /// Only packets arriving on a Kiri container bridge (`iifname "kiri*"`).
    Bridges,
}

/// `[ip daddr <host_ip> | fib daddr type local [ip daddr != <exclude_ip>] ip daddr != 127.0.0.0/8]
/// <tcp|udp> dport <host_port> dnat to <to_ip>:<to_port>`.
fn dnat_rule(chain: &str, d: &Dnat, exclude_ip: Option<[u8; 4]>) -> Msg {
    dnat_rule_from(chain, d, None, exclude_ip)
}

/// `dnat_rule`, optionally restricted to packets matching `from`.
fn dnat_rule_from(chain: &str, d: &Dnat, from: Option<DnatFrom>, exclude_ip: Option<[u8; 4]>) -> Msg {
    dnat_rule_in("kiri", chain, d, from, exclude_ip)
}

/// `dnat_rule_from` in table `table`.
fn dnat_rule_in(table: &str, chain: &str, d: &Dnat, from: Option<DnatFrom>, exclude_ip: Option<[u8; 4]>) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, table).attr_str(2, chain);
    rule.nest(4);
    match from {
        Some(DnatFrom::Uplink(iif, saddr)) => {
            // meta iif (NFT_META_IIF is 4) => reg 1; cmp eq the interface index
            rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 4).end().end();
            rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &(iif as u32).to_ne_bytes()).end().end().end();
            // payload network header + 12 (saddr), 4 bytes => reg 1; cmp eq saddr
            rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 12).attr_be32(4, 4).end().end();
            rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &saddr).end().end().end();
        }
        Some(DnatFrom::Bridges) => {
            // meta iifname (NFT_META_IIFNAME is 6) => reg 1; cmp eq "kiri" prefix
            rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
            rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
        }
        None => {}
    }
    if d.host_ip == [0; 4] {
        // fib daddr type => reg 1 (NFTA_FIB_DREG, RESULT = ADDRTYPE 3, FLAGS = DADDR 2); cmp eq RTN_LOCAL
        rule.nest(1).attr_str(1, "fib").nest(2).attr_be32(1, 1).attr_be32(2, 3).attr_be32(3, 2).end().end();
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &2u32.to_ne_bytes()).end().end().end();
        // payload daddr => reg 1; optional cmp neq exclude_ip (WSL host-gateway
        // 192.168.65.254 on `lo`); then reg 1 &= 255.0.0.0; cmp neq 127.0.0.0.
        // Without the loopback guard a packet for 127.0.0.1 is rewritten before
        // routing: one arriving from the LAN would reach the container instead of being dropped.
        rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 16).attr_be32(4, 4).end().end();
        if let Some(skip) = exclude_ip {
            rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &skip).end().end().end();
        }
        rule.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
        rule.nest(4).attr(1, &[255, 0, 0, 0]).end().nest(5).attr(1, &[0; 4]).end().end().end();
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &[127, 0, 0, 0]).end().end().end();
    } else {
        rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 16).attr_be32(4, 4).end().end();
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &d.host_ip).end().end().end();
    }
    let proto = if d.udp { libc::IPPROTO_UDP } else { libc::IPPROTO_TCP } as u8;
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 16).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[proto]).end().end().end();
    // payload transport header + 2 (dport), 2 bytes => reg 1; cmp eq host_port
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 2).attr_be32(3, 2).attr_be32(4, 2).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &d.host_port.to_be_bytes()).end().end().end();
    // immediate reg 1 = to_ip, reg 2 = to_port; nat dnat ip addr reg 1 proto reg 2
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 1).nest(2).attr(1, &d.to_ip).end().end().end();
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 2).nest(2).attr(1, &d.to_port.to_be_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "nat").nest(2).attr_be32(1, 1).attr_be32(2, libc::AF_INET as u32).attr_be32(3, 1).attr_be32(5, 2).attr_be32(7, 2).end().end();
    rule.end();
    rule
}

/// `oifname "kiri*" ct status & dnat != 0 masquerade random-fully`:
/// in the VM, masquerades DNATed packets entering a container bridge (both
/// from the Mac via `eth0` and from another container dialing a bridge gateway,
/// #1352) so replies return through the bridge gateway and conntrack un-DNATs
/// them cleanly instead of asymmetric L2 routing.
fn bridge_dnat_masq_rule() -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "postrouting");
    rule.nest(4);
    // meta oifname (7) => reg 1; cmp eq "kiri" prefix
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    // ct status (2) => reg 1; reg 1 &= CT_STATUS_DNAT; cmp neq 0
    rule.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, 2).end().end();
    rule.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
    rule.nest(4).attr(1, &CT_STATUS_DNAT.to_ne_bytes()).end().nest(5).attr(1, &0u32.to_ne_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &0u32.to_ne_bytes()).end().end().end();
    // masq, NFTA_MASQ_FLAGS = NF_NAT_RANGE_PROTO_RANDOM_FULLY (16)
    rule.nest(1).attr_str(1, "masq").nest(2).attr_be32(1, 16).end().end();
    rule.end();
    rule
}

/// `ip saddr <subnet>/<prefix> oifname "kiri*" ct status & dnat != 0 masquerade`:
/// Linux-host hairpin masquerade for containers dialing a bridge gateway on a
/// published port, without masking real LAN client source IPs (#1352).
fn hairpin_masq4_rule(subnet: [u8; 4], prefix: u8) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "postrouting");
    rule.nest(4);
    match_ipv4_addr_prefix(&mut rule, 12, subnet, prefix);
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    rule.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, 2).end().end();
    rule.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
    rule.nest(4).attr(1, &CT_STATUS_DNAT.to_ne_bytes()).end().nest(5).attr(1, &0u32.to_ne_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &0u32.to_ne_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "masq").end();
    rule.end();
    rule
}

/// `iif <uplink> ip saddr <gateway> oifname "kiri*" masquerade random-fully`:
/// in the VM, the Mac's connections to published ports reach the container
/// from the bridge's own address on a fresh port: the container sees the
/// bridge gateway, as it did when the agent relayed and as Docker's proxy
/// shows, and a Mac source port reused within the container's 60 s
/// TIME_WAIT never meets the old socket.
fn published_masq_rule(uplink_index: i32, gateway: [u8; 4]) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "postrouting");
    rule.nest(4);
    // meta iif (NFT_META_IIF is 4) => reg 1; cmp eq the uplink
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 4).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &(uplink_index as u32).to_ne_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 12).attr_be32(4, 4).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &gateway).end().end().end();
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    // masq, NFTA_MASQ_FLAGS = NF_NAT_RANGE_PROTO_RANDOM_FULLY (16)
    rule.nest(1).attr_str(1, "masq").nest(2).attr_be32(1, 16).end().end();
    rule.end();
    rule
}

/// Bits of `ct state` (NF_CT_STATE_BIT) and `ct status` (IPS_DST_NAT).
const CT_ESTABLISHED: u32 = 1 << 1;
const CT_RELATED: u32 = 1 << 2;
const CT_STATUS_DNAT: u32 = 1 << 5;

/// The forward filter, so nothing but the containers' own traffic, replies
/// and published ports reaches a container through the kernel:
///
/// ```text
/// chain forward { type filter hook forward priority 0; policy accept;
///   oifname != "kiri*" accept            # not to a container: not ours
///   ct state established,related accept
///   ct status dnat accept                # a published port
///   iifname "kiri1" oifname "kiri1" accept   # same network, one per bridge
///   drop
/// }
/// ```
///
/// Without it, anything that can route to the engine (another VM on the
/// NAT network, a LAN neighbour of a Linux host) reached every container
/// port, published or not, with ip_forward on. Only traffic headed into a
/// Kiri bridge is judged: a Linux host's other forwarding stays as it was.
///
/// Containers on different networks do not reach each other, as Docker's
/// DOCKER-ISOLATION chains keep them apart: a packet from one bridge is
/// let through only when it leaves by that same bridge. nf_tables cannot
/// compare `iifname` with `oifname` directly, so there is one rule per
/// bridge and the table is rebuilt when a bridge comes or goes. (It used
/// `fib daddr . iif oif`, which needs nft_fib_ipv4/nft_fib_ipv6: WSL2's
/// kernel has no nft_fib_ipv6, and the IPv6 table was refused there.)
/// Traffic within a bridge is switched and never reaches this hook unless
/// br_netfilter is loaded, in which case iif and oif are both that bridge
/// and it passes. A container on two networks talks to each over its own
/// interface there; a published port on another network is still reached
/// through the host's address (ct status dnat), as with Docker.
/// Exact NUL-padded `IFNAMSIZ` name buffer for whole-interface nftables matches.
fn ifname_full(name: &str) -> [u8; 16] {
    let mut full = [0u8; 16];
    let n = name.len().min(15);
    full[..n].copy_from_slice(&name.as_bytes()[..n]);
    full
}

/// `ip saddr <subnet>/<prefix> oifname != "kiri*" oifname != "lo" masquerade`
/// for a Linux host, so container egress works across primary NICs, failover
/// NICs, policy-routed VPNs (`tailscale0`, `wg0`), and secondary interfaces
/// without sending bridge-to-bridge or loopback traffic through MASQUERADE.
fn masq4_rule(subnet: [u8; 4], prefix: u8) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "postrouting");
    rule.nest(4);
    match_ipv4_addr_prefix(&mut rule, 12, subnet, prefix);
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    let lo = ifname_full("lo");
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &lo).end().end().end();
    rule.nest(1).attr_str(1, "masq").end();
    rule.end();
    rule
}

/// An `--internal` bridge and the host gateway addresses (if any) its
/// containers may reach on `chain input`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalBridge {
    pub name: String,
    pub gw4: Option<[u8; 4]>,
    pub gw6: Option<[u8; 16]>,
}

#[cfg(test)]
fn forward_filter(bridges: &[String], foreign: &[String]) -> Vec<Msg> {
    forward_filter_in(libc::NFPROTO_IPV4 as u8, bridges, &[], foreign, false)
}

fn forward_filter_v4(bridges: &[String], internal: &[String], foreign: &[String], drop_lo: bool) -> Vec<Msg> {
    forward_filter_in(libc::NFPROTO_IPV4 as u8, bridges, internal, foreign, drop_lo)
}

/// Non-Kiri local bridges on a Linux host (e.g. `docker0`, `br-*`, `virbr*`,
/// excluding default-route bridges such as `vmbr0`) that containers on `kiri*`
/// must not initiate new connections into. Empty in the VM.
pub static FOREIGN_BRIDGES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn foreign_bridges() -> Vec<String> {
    FOREIGN_BRIDGES.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `tcp flags syn tcp option maxseg size set rt mtu`: clamps the TCP MSS on
/// forwarded SYN packets to the route's path MTU.
fn tcp_mss_clamp_rule(family: u8) -> Msg {
    let mut rule = nft_in(family, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "forward");
    rule.nest(4);
    // meta l4proto => reg 1; cmp eq tcp
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 16).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[libc::IPPROTO_TCP as u8]).end().end().end();
    // payload transport header + 13 (tcp flags), 1 byte => reg 1; (reg 1 & 0x02) != 0 (SYN)
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 2).attr_be32(3, 13).attr_be32(4, 1).end().end();
    rule.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 1);
    rule.nest(4).attr(1, &[0x02]).end().nest(5).attr(1, &[0x00]).end().end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &[0x00]).end().end().end();
    // rt load tcpmss (NFT_RT_TCPMSS = 3) => reg 1
    rule.nest(1).attr_str(1, "rt").nest(2).attr_be32(1, 1).attr_be32(2, 3).end().end();
    // byteorder reg 1 = hton(reg 1, 2, 2) (NFT_BYTEORDER_HTON = 1)
    rule.nest(1).attr_str(1, "byteorder").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 1).attr_be32(4, 2).attr_be32(5, 2).end().end();
    // exthdr write tcpopt reg 1 => 2b @ 2 + 2 (type 2 = TCPOPT_MAXSEG, op 1 = NFT_EXTHDR_OP_TCPOPT)
    rule.nest(1).attr_str(1, "exthdr").nest(2).attr_be32(7, 1).attr(2, &[2]).attr_be32(3, 2).attr_be32(4, 2).attr_be32(6, 1).end().end();
    rule.end();
    rule
}

/// `forward_filter` for a table of `family`: the same rules hold for IPv6.
/// `internal`: `--internal` bridges whose packets may never enter from or leave
/// to any other interface (`iifname == b && oifname != b -> drop` and
/// `oifname == b && iifname != b -> drop` at the very top of `chain forward`).
/// `foreign`: non-Kiri local bridges on a Linux host whose bridges `kiri*`
/// containers must not initiate new connections into.
/// `drop_lo`: drop forwarded packets routed out `lo` (when a VM has no `eth0`
/// and installs a fallback `default dev lo` route for host-network egress).
fn forward_filter_in(family: u8, bridges: &[String], internal: &[String], foreign: &[String], drop_lo: bool) -> Vec<Msg> {
    let nft = |msg, flags| nft_in(family, msg, flags);
    let mut chain = nft(NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
    chain.attr_str(1, "kiri").attr_str(3, "forward");
    chain.nest(4).attr_be32(1, 2).attr_be32(2, 0).end(); // NF_INET_FORWARD, priority 0
    chain.attr_be32(5, 1).attr_str(7, "filter");
    let rule = |build: &dyn Fn(&mut Msg), verdict: u32| {
        let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
        rule.attr_str(1, "kiri").attr_str(2, "forward");
        rule.nest(4);
        build(&mut rule);
        // immediate verdict: dreg 0 (NFT_REG_VERDICT), NFTA_DATA_VERDICT { code }
        rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, verdict).end().end().end().end();
        rule.end();
        rule
    };
    // meta iifname/oifname (6/7) => reg 1; cmp `op` on the "kiri" prefix
    let ifname = |key: u32, op: u32| {
        move |r: &mut Msg| {
            r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, key).end().end();
            r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, op).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
        }
    };
    // ct <key> => reg 1; reg 1 &= mask; cmp `op` 0
    let ct_mask = |r: &mut Msg, key: u32, mask: u32, op: u32| {
        r.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, key).end().end();
        r.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
        r.nest(4).attr(1, &mask.to_ne_bytes()).end().nest(5).attr(1, &0u32.to_ne_bytes()).end().end().end();
        r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, op).nest(3).attr(1, &0u32.to_ne_bytes()).end().end().end();
    };
    // meta iifname, oifname => reg 1; cmp eq the whole name (IFNAMSIZ, NUL-padded)
    let same_bridge = |name: &str| {
        let full = ifname_full(name);
        move |r: &mut Msg| {
            for key in [6, 7] {
                r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, key).end().end();
                r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &full).end().end().end();
            }
        }
    };
    let (accept, drop) = (libc::NF_ACCEPT as u32, libc::NF_DROP as u32);
    let mut msgs = vec![chain];
    // `--internal` bridges: isolate both outbound (`iifname == b && oifname != b`)
    // and inbound (`oifname == b && iifname != b`) ahead of every accept rule,
    // while leaving intra-bridge (`iifname == b && oifname == b`) traffic to pass.
    for b in internal {
        let full = ifname_full(b);
        for (eq_key, neq_key) in [(6u32, 7u32), (7u32, 6u32)] {
            msgs.push(rule(
                &|r| {
                    r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, eq_key).end().end();
                    r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &full).end().end().end();
                    r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, neq_key).end().end();
                    r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &full).end().end().end();
                },
                drop,
            ));
        }
    }
    if family == libc::NFPROTO_IPV4 as u8 {
        // Block container forwarding to link-local / cloud IMDS (169.254.0.0/16)
        // ahead of oifname != "kiri*" accept while leaving 100.64.0.0/10 untouched.
        msgs.push(rule(
            &|r| {
                ifname(6, 0)(r);
                match_ipv4_addr_prefix(r, 16, [169, 254, 0, 0], 16);
            },
            drop,
        ));
    }
    // Accept same-bridge traffic ahead of MSS clamping and conntrack checks so
    // intra-bridge packets never undergo route-MTU SYN rewriting (#509).
    msgs.extend(bridges.iter().map(|b| rule(&same_bridge(b), accept)));
    for fb in foreign {
        let full = ifname_full(fb);
        msgs.push(rule(
            &|r| {
                ifname(6, 0)(r);
                r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
                r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &full).end().end().end();
                ct_mask(r, 0, CT_ESTABLISHED | CT_RELATED, 0);
                ct_mask(r, 2, CT_STATUS_DNAT, 0);
            },
            drop,
        ));
    }
    msgs.push(tcp_mss_clamp_rule(family));
    if drop_lo {
        let lo = ifname_full("lo");
        msgs.push(rule(
            &|r| {
                r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
                r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &lo).end().end().end();
            },
            drop,
        ));
    }
    msgs.extend([
        rule(&ifname(7, 1), accept),                                          // NFT_CMP_NEQ
        rule(&|r| ct_mask(r, 0, CT_ESTABLISHED | CT_RELATED, 1), accept),     // NFT_CT_STATE
        rule(&|r| ct_mask(r, 2, CT_STATUS_DNAT, 1), accept),                  // NFT_CT_STATUS
    ]);
    msgs.push(rule(&|_| {}, drop));
    msgs
}

/// The input filter rule blocking containers from reaching `addr/prefix`
/// unless it is a reply or DNATed connection:
///
/// ```text
/// iifname "kiri*" ip daddr <addr>/<prefix> ct state & (established|related) == 0
///   ct status & dnat == 0 drop
/// ```
fn localnet_guard_rule(addr: [u8; 4], prefix: u8) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "input");
    rule.nest(4);
    // meta iifname => reg 1; cmp eq "kiri" prefix
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    match_ipv4_addr_prefix(&mut rule, 16, addr, prefix);
    // ct state & (established|related) == 0; ct status & dnat == 0
    for (key, mask) in [(0, CT_ESTABLISHED | CT_RELATED), (2, CT_STATUS_DNAT)] {
        rule.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, key).end().end();
        rule.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
        rule.nest(4).attr(1, &mask.to_ne_bytes()).end().nest(5).attr(1, &0u32.to_ne_bytes()).end().end().end();
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &0u32.to_ne_bytes()).end().end().end();
    }
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
    rule.end();
    rule
}

/// `iifname <bridge> accept` at the very top of `chain prerouting`, before
/// `HOST_ADDR`, `WSL_HOST_ADDR`, published-port `dnat`, and `EGRESS_ROUTES`
/// `redirect` rules so a container on an `--internal` network (even with
/// `CAP_NET_ADMIN` adding its own default route) can never hit a prerouting
/// redirect into `chain input` and bypass `chain forward`.
fn prerouting_internal_accept(bridge: &str) -> Msg {
    internal_accept("prerouting", bridge)
}

/// `iifname <bridge> accept` at the top of `chain`: a rule of a given chain
/// does not apply to a container on that `--internal` bridge.
fn internal_accept(chain: &str, bridge: &str) -> Msg {
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, chain);
    rule.nest(4);
    // The whole interface name, NUL-padded, not the "kiri" prefix.
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &ifname_full(bridge)).end().end().end();
    accept_verdict(&mut rule);
    rule.end();
    rule
}

/// Keeps containers on `--internal` bridge `bridge` from reaching other host
/// or VM IPv4 addresses (`WSL_HOST_ADDR`, `HOST_ADDR`, `kiri0`, LAN/uplink
/// addresses) on `chain input`:
/// - With `gw4 = Some(gw)` (plain `--internal`): drops new connections to
///   `ip daddr != gw`, leaving `gw` itself reachable as Docker does.
/// - With `gw4 = None` (`gateway_mode_ipv4=isolated` or IPv6-only): drops all
///   IPv4 `input` traffic arriving on `bridge`.
fn internal_input_guard4(bridge: &str, gw4: Option<[u8; 4]>) -> Msg {
    let full = ifname_full(bridge);
    let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "input");
    rule.nest(4);
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &full).end().end().end();
    if let Some(gw) = gw4 {
        rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 16).attr_be32(4, 4).end().end();
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &gw).end().end().end();
        let mask = CT_ESTABLISHED | CT_RELATED;
        rule.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, 0).end().end();
        rule.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
        rule.nest(4).attr(1, &mask.to_ne_bytes()).end().nest(5).attr(1, &0u32.to_ne_bytes()).end().end().end();
        rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &0u32.to_ne_bytes()).end().end().end();
    }
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
    rule.end();
    rule
}

/// IPv6 counterpart of `internal_input_guard4` in `table ip6 kiri`:
/// - With `gw6 = Some(gw6)`: accepts ICMPv6 NDP types 133..=136 so neighbor
///   discovery for `gw6` works, then drops new packets to `ip6 daddr != gw6`.
/// - With `gw6 = None` (IPv4-only internal network): drops all IPv6 `input`
///   packets arriving on `bridge`.
fn internal_input_rules6(bridge: &str, gw6: Option<[u8; 16]>) -> Vec<Msg> {
    let v6 = libc::NFPROTO_IPV6 as u8;
    let full = ifname_full(bridge);
    let mut out = Vec::new();
    if let Some(gw) = gw6 {
        let mut ndp = nft_in(v6, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
        ndp.attr_str(1, "kiri").attr_str(2, "input");
        ndp.nest(4);
        ndp.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
        ndp.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &full).end().end().end();
        ndp.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 16).end().end();
        ndp.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[libc::IPPROTO_ICMPV6 as u8]).end().end().end();
        // payload transport header + 0 (icmp6_type), 1 byte => reg 1; 133 <= reg 1 <= 136
        ndp.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 2).attr_be32(3, 0).attr_be32(4, 1).end().end();
        ndp.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 5).nest(3).attr(1, &[133u8]).end().end().end();
        ndp.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 3).nest(3).attr(1, &[136u8]).end().end().end();
        ndp.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_ACCEPT as u32).end().end().end().end();
        ndp.end();
        out.push(ndp);

        let mut drop_other = nft_in(v6, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
        drop_other.attr_str(1, "kiri").attr_str(2, "input");
        drop_other.nest(4);
        drop_other.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
        drop_other.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &full).end().end().end();
        drop_other.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 24).attr_be32(4, 16).end().end();
        drop_other.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &gw).end().end().end();
        let mask = CT_ESTABLISHED | CT_RELATED;
        drop_other.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, 0).end().end();
        drop_other.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
        drop_other.nest(4).attr(1, &mask.to_ne_bytes()).end().nest(5).attr(1, &0u32.to_ne_bytes()).end().end().end();
        drop_other.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &0u32.to_ne_bytes()).end().end().end();
        drop_other.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
        drop_other.end();
        out.push(drop_other);
    } else {
        let mut drop_all = nft_in(v6, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
        drop_all.attr_str(1, "kiri").attr_str(2, "input");
        drop_all.nest(4);
        drop_all.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
        drop_all.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &full).end().end().end();
        drop_all.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
        drop_all.end();
        out.push(drop_all);
    }
    out
}

/// The input filter that keeps containers off the host's loopback (`127.0.0.0/8`,
/// CVE-2020-8558), link-local / cloud metadata (`169.254.0.0/16`), and (from
/// `--internal` bridges) any host address other than that bridge's own gateway.
fn localnet_guard(internal: &[InternalBridge]) -> Vec<Msg> {
    let mut chain = nft(NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
    chain.attr_str(1, "kiri").attr_str(3, "input");
    chain.nest(4).attr_be32(1, 1).attr_be32(2, 0).end(); // NF_INET_LOCAL_IN, priority 0
    chain.attr_be32(5, 1).attr_str(7, "filter");
    let mut msgs = vec![chain, localnet_guard_rule([127, 0, 0, 0], 8), localnet_guard_rule([169, 254, 0, 0], 16)];
    msgs.extend(internal.iter().map(|ib| internal_input_guard4(&ib.name, ib.gw4)));
    msgs
}

/// In the VM, the host.docker.internal listener (`port`, on 0.0.0.0) takes
/// only connections the prerouting/output redirect sent it:
///
/// ```text
/// chain input { …
///   tcp dport <port> ct status & dnat == 0 drop
/// }
/// ```
///
/// It must listen on every address, since `redirect` delivers to the
/// receiving bridge's own address (or 127.0.0.1 from the VM itself). The
/// agent already closes a connection whose SO_ORIGINAL_DST is not the host
/// address, so a direct one (another VM on the NAT network dialling the
/// VM's address, a container dialling its gateway) never reached the Mac;
/// now it is not even accepted. Redirected connections are DNATed and pass.
fn host_relay_guard(port: u16) -> Msg {
    host_relay_guard_in(libc::NFPROTO_IPV4 as u8, port)
}

fn host_relay_guard6(port: u16) -> Msg {
    host_relay_guard_in(libc::NFPROTO_IPV6 as u8, port)
}

fn host_relay_guard_in(family: u8, port: u16) -> Msg {
    let mut rule = nft_in(family, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "input");
    rule.nest(4);
    // meta l4proto => reg 1; cmp eq tcp
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 16).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[libc::IPPROTO_TCP as u8]).end().end().end();
    // payload transport header + 2 (dport), 2 bytes => reg 1; cmp eq port
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 2).attr_be32(3, 2).attr_be32(4, 2).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &port.to_be_bytes()).end().end().end();
    // ct status & dnat == 0
    rule.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, 2).end().end();
    rule.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
    rule.nest(4).attr(1, &CT_STATUS_DNAT.to_ne_bytes()).end().nest(5).attr(1, &0u32.to_ne_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &0u32.to_ne_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
    rule.end();
    rule
}

/// A published port's DNAT rules: one, or with `local` (a kernel without
/// nft_fib_ipv4, so no `fib daddr type local`) one per address of this
/// machine for a port published on every address.
fn dnat_rules(chain: &str, d: &Dnat, local: Option<&[[u8; 4]]>, exclude_ip: Option<[u8; 4]>) -> Vec<Msg> {
    match local {
        Some(addrs) if d.host_ip == [0; 4] => addrs.iter().map(|a| dnat_rule(chain, &Dnat { host_ip: *a, ..*d }, None)).collect(),
        _ => vec![dnat_rule(chain, d, exclude_ip)],
    }
}

/// In the VM: prerouting DNAT rules for a wildcard published port (`0.0.0.0`)
/// reached from Kiri bridges (`iifname "kiri*"`) on any local non-loopback
/// non-`host_addr` address, such as a bridge gateway (#1352).
fn bridge_dnat_rules(d: &Dnat, local: Option<&[[u8; 4]]>, host_addr: [u8; 4]) -> Vec<Msg> {
    match local {
        Some(addrs) if d.host_ip == [0; 4] => addrs
            .iter()
            .filter(|a| a[0] != 127 && **a != host_addr)
            .map(|a| dnat_rule_from("prerouting", &Dnat { host_ip: *a, ..*d }, Some(DnatFrom::Bridges), None))
            .collect(),
        _ => vec![dnat_rule_from("prerouting", d, Some(DnatFrom::Bridges), Some(host_addr))],
    }
}

/// `ip6 saddr <subnet>/<prefix> oifname != "kiri*" masquerade`: an IPv6
/// network's traffic leaving the bridges gets the outgoing interface's
/// address, as Docker's MASQUERADE rule per network does (NAT66). Matched by
/// source, as Docker does: an input interface is not known in postrouting.
fn masq6_rule(subnet: [u8; 16], prefix: u8) -> Msg {
    let mut rule = nft_in(libc::NFPROTO_IPV6 as u8, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "postrouting");
    rule.nest(4);
    let mut mask = [0u8; 16];
    for (i, b) in mask.iter_mut().enumerate() {
        let bits = (prefix as usize).saturating_sub(i * 8).min(8);
        *b = if bits == 0 { 0 } else { 0xffu8 << (8 - bits) };
    }
    // payload network header + 8 (saddr), 16 bytes => reg 1; reg 1 &= mask; cmp eq subnet
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 8).attr_be32(4, 16).end().end();
    rule.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 16);
    rule.nest(4).attr(1, &mask).end().nest(5).attr(1, &[0; 16]).end().end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &subnet).end().end().end();
    // meta oifname => reg 1; cmp neq the "kiri" prefix
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    rule.nest(1).attr_str(1, "masq").end();
    rule.end();
    rule
}

/// Kiri's IPv6 table, for the IPv6 networks `subnets` and (in the VM, when
/// `redirect` is true) the `::1` loopback redirect for published ports and
/// the input guard on `host_port`, rebuilt whole:
///
/// ```text
/// table ip6 kiri {
///   chain postrouting { type nat hook postrouting priority 100;
///     ip6 saddr <subnet> oifname != "kiri*" masquerade   # one per network
///   }
///   chain forward { … }   (the IPv4 table's `forward_filter`)
///   chain input   { type filter hook input priority 0;
///     tcp dport <host_port> ct status & dnat == 0 drop
///   }
///   chain output  { type nat hook output priority -100;
///     ip6 daddr ::1 tcp dport <port> redirect to :<host_port>
///   }
/// }
/// ```
pub fn install_nat6(subnets: &[([u8; 16], u8)], bridges: &[String], internal: &[InternalBridge], host_port: u16, redirect: bool, dnat: &[Dnat]) -> io::Result<()> {
    let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
    let mut msgs = build_nat6_batch(subnets, bridges, internal, host_port, redirect, dnat);
    nl.request(&mut msgs)
}

fn build_nat6_batch(subnets: &[([u8; 16], u8)], bridges: &[String], internal: &[InternalBridge], host_port: u16, redirect: bool, dnat: &[Dnat]) -> Vec<Msg> {
    let v6 = libc::NFPROTO_IPV6 as u8;
    let mut begin = Msg::new(NFNL_MSG_BATCH_BEGIN, 0);
    begin.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    let [add, delete] = clear_table(v6);
    let mut end = Msg::new(NFNL_MSG_BATCH_END, 0);
    end.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    let mut msgs = vec![begin, add, delete];
    let has_forward = !subnets.is_empty() || !bridges.is_empty() || !internal.is_empty();
    let has_input = redirect || !internal.is_empty();
    if has_forward || has_input {
        let mut table = nft_in(v6, NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
        table.attr_str(1, "kiri");
        msgs.push(table);
    }
    if !subnets.is_empty() {
        let mut chain = nft_in(v6, NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
        chain.attr_str(1, "kiri").attr_str(3, "postrouting");
        chain.nest(4).attr_be32(1, 4).attr_be32(2, 100).end();
        chain.attr_be32(5, 1).attr_str(7, "nat");
        msgs.push(chain);
        msgs.extend(subnets.iter().map(|(s, p)| masq6_rule(*s, *p)));
    }
    if has_forward {
        let internal_names: Vec<String> = internal.iter().map(|ib| ib.name.clone()).collect();
        msgs.extend(forward_filter_in(v6, bridges, &internal_names, &foreign_bridges(), false));
    }
    if has_input {
        let mut input = nft_in(v6, NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
        input.attr_str(1, "kiri").attr_str(3, "input");
        input.nest(4).attr_be32(1, 1).attr_be32(2, 0).end(); // NF_INET_LOCAL_IN, priority 0
        input.attr_be32(5, 1).attr_str(7, "filter");
        msgs.push(input);
        for ib in internal {
            msgs.extend(internal_input_rules6(&ib.name, ib.gw6));
        }
        if redirect {
            msgs.push(host_relay_guard6(host_port));
        }
    }
    if redirect {
        let mut output = nft_in(v6, NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
        output.attr_str(1, "kiri").attr_str(3, "output");
        output.nest(4).attr_be32(1, 3).attr_be32(2, -100i32 as u32).end(); // NF_INET_LOCAL_OUT, priority -100
        output.attr_be32(5, 1).attr_str(7, "nat");
        msgs.push(output);
        for d in dnat.iter().filter(|d| !d.udp && (d.host_ip == LOOPBACK || d.host_ip == [0; 4]) && d.host_port != host_port) {
            msgs.push(loopback_published_rule6(d.host_port, host_port));
        }
    }
    msgs.push(end);
    msgs
}

/// The table, in a container's own network namespace, that sends its DNS
/// for 127.0.0.11:53 to the embedded DNS's socket there. Not `kiri`: an
/// engine inside the container (Kiri on a "Linux host" in a privileged
/// container) replaces its own `kiri` table.
const EMBEDDED_DNS_TABLE: &str = "kiri_dns";

/// In the calling thread's network namespace (a container's), as Docker's
/// embedded DNS sets it up:
///
/// ```text
/// table ip kiri_dns {
///   chain output { type nat hook output priority -100;
///     ip daddr 127.0.0.11 udp dport 53 dnat to 127.0.0.11:<udp_port>
///     ip daddr 127.0.0.11 tcp dport 53 dnat to 127.0.0.11:<tcp_port> }
/// }
/// ```
///
/// The embedded DNS listens on 127.0.0.11's free high ports, so port 53 (UDP
/// and TCP) stays free for a DNS server of the container's own (dnsmasq,
/// Pi-hole, CoreDNS bind 0.0.0.0:53), while the container's lookups at
/// 127.0.0.11:53 still reach Kiri's. Replies are mapped back to port 53 by
/// conntrack.
pub fn redirect_embedded_dns(addr: [u8; 4], udp_port: u16, tcp_port: Option<u16>) -> io::Result<()> {
    let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
    nl.request(&mut embedded_dns_batch(addr, udp_port, tcp_port))
}

fn embedded_dns_batch(addr: [u8; 4], udp_port: u16, tcp_port: Option<u16>) -> Vec<Msg> {
    let mut begin = Msg::new(NFNL_MSG_BATCH_BEGIN, 0);
    begin.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    let mut table = nft(NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
    table.attr_str(1, EMBEDDED_DNS_TABLE);
    let mut chain = nft(NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
    chain.attr_str(1, EMBEDDED_DNS_TABLE).attr_str(3, "output");
    chain.nest(4).attr_be32(1, 3).attr_be32(2, -100i32 as u32).end(); // NF_INET_LOCAL_OUT
    chain.attr_be32(5, 1).attr_str(7, "nat");
    // The chain's rules go first (a rule without a handle deletes them
    // all): a server made again in the same namespace has another port.
    // Not the table deleted and made again, as clear_table does: deleting
    // it unregisters its hook, which waits for an RCU grace period, and
    // that took 15-30 ms of every container start.
    let mut flush = nft(NFT_MSG_DELRULE, NLM_F_ACK);
    flush.attr_str(1, EMBEDDED_DNS_TABLE).attr_str(2, "output");
    let udp_rule = dnat_rule_in(EMBEDDED_DNS_TABLE, "output", &Dnat { udp: true, host_ip: addr, host_port: 53, to_ip: addr, to_port: udp_port }, None, None);
    let mut out = vec![begin, table, chain, flush, udp_rule];
    if let Some(tp) = tcp_port {
        out.push(dnat_rule_in(EMBEDDED_DNS_TABLE, "output", &Dnat { udp: false, host_ip: addr, host_port: 53, to_ip: addr, to_port: tp }, None, None));
    }
    let mut end = Msg::new(NFNL_MSG_BATCH_END, 0);
    end.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    out.push(end);
    out
}

const NLM_F_DUMP: u16 = 0x300;

/// One nf_tables chain of any table, as `chains` lists it: iptables-nft's
/// (`ip filter FORWARD`), firewalld's, an nftables.conf's, Kiri's own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chain {
    /// NFPROTO_INET, _IPV4, _IPV6, …
    pub family: u8,
    pub table: String,
    pub name: String,
    pub handle: u64,
    /// A base chain's hook (NF_INET_FORWARD is 2); None for a chain only
    /// jumped to.
    pub hook: Option<u32>,
    /// A base chain's policy (NF_DROP is 0, NF_ACCEPT 1).
    pub policy: Option<u32>,
}

/// Every chain of every nf_tables table, in one dump. A host without a
/// firewall answers with Kiri's own few.
pub fn chains() -> io::Result<Vec<Chain>> {
    const NFT_MSG_GETCHAIN: u16 = 4;
    let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
    let mut get = nft_in(libc::AF_UNSPEC as u8, NFT_MSG_GETCHAIN, NLM_F_DUMP);
    let mut out = Vec::new();
    nl.dump(&mut get, |p| out.extend(parse_chain(p)))?;
    Ok(out)
}

/// A NEWCHAIN message's payload: nfgenmsg, then NFTA_CHAIN_* attributes.
fn parse_chain(p: &[u8]) -> Option<Chain> {
    let mut c = Chain { family: *p.first()?, ..Chain::default() };
    for (ty, data) in attrs(p.get(4..)?) {
        match ty {
            1 => c.table = nl_str(data),
            2 => c.handle = u64::from_be_bytes(data.get(..8)?.try_into().ok()?),
            3 => c.name = nl_str(data),
            4 => c.hook = attrs(data).find(|(t, _)| *t == 1).and_then(|(_, d)| be32(d)), // NFTA_HOOK_HOOKNUM
            5 => c.policy = be32(data),
            _ => {}
        }
    }
    Some(c)
}

/// Dumps every rule in `chain` of `table` in `family` (`ENOENT` ignored).
fn dump_chain_rules(family: u8, table: &str, chain: &str, mut each: impl FnMut(&[u8])) -> io::Result<()> {
    const NFT_MSG_GETRULE: u16 = 7;
    let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
    let mut get = nft_in(family, NFT_MSG_GETRULE, NLM_F_DUMP);
    get.attr_str(1, table).attr_str(2, chain); // NFTA_RULE_TABLE, NFTA_RULE_CHAIN: the kernel dumps only those
    let r = nl.dump(&mut get, |p| {
        // Checked here too, for a kernel that dumps every rule.
        let mut ours = (false, false);
        for (ty, data) in attrs(p.get(4..).unwrap_or_default()) {
            match ty {
                1 => ours.0 = nl_str(data) == table,
                2 => ours.1 = nl_str(data) == chain,
                _ => {}
            }
        }
        if ours == (true, true) {
            each(p);
        }
    });
    match r {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        r => r,
    }
}

/// How many rules of `chain` in `table` of `family` carry `needle`
/// somewhere in their encoding (an interface name, a comment). A chain
/// that is not there has none.
pub fn rules_with(family: u8, table: &str, chain: &str, needle: &[u8]) -> io::Result<usize> {
    let mut n = 0;
    dump_chain_rules(family, table, chain, |p| {
        if p.windows(needle.len()).any(|w| w == needle) {
            n += 1;
        }
    })?;
    Ok(n)
}

/// Whether `p` (a `NFT_MSG_NEWRULE` netlink payload after its 16-byte header)
/// represents an unconditional `DROP` or `REJECT` rule in `iptables-nft` (for
/// example, a trailing `-A FORWARD -j DROP` or `-A FORWARD -j REJECT` when the
/// `FORWARD` policy itself is `ACCEPT`), ignoring any rule tagged with `"kiri"`.
fn is_unconditional_drop_rule(p: &[u8]) -> bool {
    let mut exprs_data: Option<&[u8]> = None;
    for (ty, data) in attrs(p.get(4..).unwrap_or_default()) {
        match ty {
            4 => exprs_data = Some(data),
            7 if data.windows(BRIDGE_PREFIX.len()).any(|w| w == BRIDGE_PREFIX) => return false,
            _ => {}
        }
    }
    let Some(exprs) = exprs_data else { return false };
    let mut drops = false;
    for (_, elem) in attrs(exprs) {
        let mut name = None;
        let mut data = &[][..];
        for (t, d) in attrs(elem) {
            match t {
                1 => name = Some(nl_str(d)),
                2 => data = d,
                _ => {}
            }
        }
        match name.as_deref() {
            Some("counter") => {}
            Some("reject") => drops = true,
            Some("immediate") => {
                let dreg = attrs(data).find(|(t, _)| *t == 1).and_then(|(_, d)| be32(d));
                let code = attrs(data)
                    .find(|(t, _)| *t == 2)
                    .and_then(|(_, d)| attrs(d).find(|(t, _)| *t == 2))
                    .and_then(|(_, d)| attrs(d).find(|(t, _)| *t == 1))
                    .and_then(|(_, d)| be32(d));
                if dreg == Some(0) && code == Some(libc::NF_DROP as u32) {
                    drops = true;
                } else {
                    return false;
                }
            }
            Some("target") => {
                let target = attrs(data).find(|(t, _)| *t == 1).map(|(_, d)| nl_str(d));
                if matches!(target.as_deref(), Some("DROP" | "REJECT")) {
                    drops = true;
                } else {
                    return false;
                }
            }
            _ => return false,
        }
    }
    drops
}

/// Whether `iptables-nft`'s `filter FORWARD` chain for `family` contains an
/// unconditional `DROP` or `REJECT` rule (such as a trailing `-j REJECT` when
/// the `FORWARD` policy itself is `ACCEPT`).
pub fn has_unconditional_forward_drop(family: u8) -> io::Result<bool> {
    let mut found = false;
    dump_chain_rules(family, "filter", "FORWARD", |p| {
        if is_unconditional_drop_rule(p) {
            found = true;
        }
    })?;
    Ok(found)
}

/// Whether `iptables-nft`'s `filter INPUT` chain for `family` contains an
/// unconditional `DROP` or `REJECT` rule (such as a trailing `-j REJECT` when
/// the `INPUT` policy itself is `ACCEPT`).
pub fn has_unconditional_input_drop(family: u8) -> io::Result<bool> {
    let mut found = false;
    dump_chain_rules(family, "filter", "INPUT", |p| {
        if is_unconditional_drop_rule(p) {
            found = true;
        }
    })?;
    Ok(found)
}

/// `NFTA_RULE_USERDATA` TLV for `comment "kiri"` (`NFTNL_UDATA_RULE_COMMENT = 0`,
/// length 5, `"kiri\0"`), understood by both `nft` and `iptables-nft`.
pub const KIRI_RULE_COMMENT: &[u8] = &[0, 5, b'k', b'i', b'r', b'i', 0];

fn udata_has_kiri_comment(mut b: &[u8]) -> bool {
    while b.len() >= 2 {
        let (ty, len) = (b[0], b[1] as usize);
        let Some(val) = b.get(2..2 + len) else { break };
        if ty == 0 && (val == b"kiri\0" || val == b"kiri") {
            return true;
        }
        b = &b[2 + len..];
    }
    false
}

fn exprs_have_kiri_comment(exprs: &[u8]) -> bool {
    attrs(exprs).any(|(_, elem)| {
        let mut name = None;
        let mut data = &[][..];
        for (t, d) in attrs(elem) {
            match t {
                1 => name = Some(nl_str(d)),
                2 => data = d,
                _ => {}
            }
        }
        if name.as_deref() != Some("match") {
            return false;
        }
        let mut match_name = None;
        let mut info = &[][..];
        for (t, d) in attrs(data) {
            match t {
                1 => match_name = Some(nl_str(d)),
                3 => info = d,
                _ => {}
            }
        }
        match_name.as_deref() == Some("comment") && info.starts_with(b"kiri\0")
    })
}

/// Extracts `NFTA_RULE_HANDLE` from a `NFT_MSG_NEWRULE` payload (after the
/// 16-byte `nlmsghdr`) when the rule carries Kiri's exact `"kiri"` comment in
/// either `NFTA_RULE_USERDATA` or an `xt_comment` match expression.
fn kiri_rule_handle(p: &[u8]) -> Option<u64> {
    let mut handle = None;
    let mut ours = false;
    for (ty, data) in attrs(p.get(4..)?) {
        match ty {
            3 => handle = data.get(..8).and_then(|b| b.try_into().ok()).map(u64::from_be_bytes),
            4 if exprs_have_kiri_comment(data) => ours = true,
            7 if udata_has_kiri_comment(data) => ours = true,
            _ => {}
        }
    }
    ours.then_some(handle).flatten()
}

/// Builds an `NF_ACCEPT` rule inserted at the head of `chain` in `filter` of
/// `family` (no `NLM_F_APPEND`, so `nf_tables` prepends at index 0), tagged
/// with [`KIRI_RULE_COMMENT`].
fn filter_accept_rule_head(family: u8, chain: &str, build: impl FnOnce(&mut Msg)) -> Msg {
    let mut r = nft_in(family, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE);
    r.attr_str(1, "filter").attr_str(2, chain);
    r.nest(4);
    build(&mut r);
    r.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_ACCEPT as u32).end().end().end().end();
    r.end();
    r.attr(7, KIRI_RULE_COMMENT);
    r
}

/// Kiri's three forward rules for `DOCKER-USER` or `FORWARD` in `filter` of
/// `family`, ordered last-to-first so prepending each at the head leaves:
/// 1. `iifname "kiri*" oifname != "kiri*" accept`
/// 2. `iifname "kiri*" ct state established,related accept`
/// 3. `oifname "kiri*" accept`
fn filter_forward_rules_head(family: u8, chain: &str) -> [Msg; 3] {
    let into = filter_accept_rule_head(family, chain, |r| {
        r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
        r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    });
    let replies = filter_accept_rule_head(family, chain, |r| {
        r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
        r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
        let mask = CT_ESTABLISHED | CT_RELATED;
        r.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, 0).end().end();
        r.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 4);
        r.nest(4).attr(1, &mask.to_ne_bytes()).end().nest(5).attr(1, &0u32.to_ne_bytes()).end().end().end();
        r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, &0u32.to_ne_bytes()).end().end().end();
    });
    let out = filter_accept_rule_head(family, chain, |r| {
        r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
        r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
        r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
        r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 1).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
    });
    [into, replies, out]
}

/// Kiri's `INPUT` rules (`iifname "kiri*" meta l4proto { udp, tcp } th dport 53 accept`,
/// plus `iifname "kiri*" meta l4proto tcp th dport <mirror_port> accept` on IPv4),
/// ordered last-to-first so prepending each at the head leaves
/// `[udp 53, tcp 53, tcp <mirror_port>]`.
fn filter_input_rules_head(family: u8, mirror_port: Option<u16>) -> Vec<Msg> {
    let port_rule = |proto: u8, dport: u16| {
        filter_accept_rule_head(family, "INPUT", |r| {
            r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 6).end().end();
            r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, BRIDGE_PREFIX).end().end().end();
            r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 16).end().end();
            r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[proto]).end().end().end();
            r.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 2).attr_be32(3, 2).attr_be32(4, 2).end().end();
            r.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &dport.to_be_bytes()).end().end().end();
        })
    };
    let mut rules = Vec::with_capacity(3);
    if let Some(port) = mirror_port {
        rules.push(port_rule(libc::IPPROTO_TCP as u8, port));
    }
    rules.push(port_rule(libc::IPPROTO_TCP as u8, 53));
    rules.push(port_rule(libc::IPPROTO_UDP as u8, 53));
    rules
}

fn del_filter_rule_handle(family: u8, chain: &str, handle: u64) -> Msg {
    let mut m = nft_in(family, NFT_MSG_DELRULE, NLM_F_ACK);
    m.attr_str(1, "filter").attr_str(2, chain).attr(3, &handle.to_be_bytes());
    m
}

fn build_filter_sync_batch(family: u8, existing: &[(&str, u64)], target: Option<&str>, allow_dns_input: bool, mirror_port: Option<u16>) -> Vec<Msg> {
    if existing.is_empty() && target.is_none() && !allow_dns_input {
        return Vec::new();
    }
    let mut begin = Msg::new(NFNL_MSG_BATCH_BEGIN, 0);
    begin.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    let mut msgs = vec![begin];
    for &(chain, handle) in existing {
        msgs.push(del_filter_rule_handle(family, chain, handle));
    }
    if let Some(chain) = target {
        msgs.extend(filter_forward_rules_head(family, chain));
    }
    if allow_dns_input {
        msgs.extend(filter_input_rules_head(family, mirror_port));
    }
    let mut end = Msg::new(NFNL_MSG_BATCH_END, 0);
    end.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    msgs.push(end);
    msgs
}

/// Atomically brings Kiri's rules in `iptables-nft`'s `filter` table of `family`
/// (`DOCKER-USER`, `FORWARD`, and `INPUT`) in line via `NETLINK_NETFILTER`,
/// without requiring an `iptables` or `ip6tables` binary in user space.
pub fn sync_filter_rules(family: u8, target: Option<&str>, allow_dns_input: bool, mirror_port: Option<u16>) -> io::Result<()> {
    const MANAGED_CHAINS: [&str; 3] = ["DOCKER-USER", "FORWARD", "INPUT"];
    for attempt in 0..2 {
        let mut existing: Vec<(&'static str, u64)> = Vec::new();
        for chain in MANAGED_CHAINS {
            dump_chain_rules(family, "filter", chain, |p| {
                if let Some(h) = kiri_rule_handle(p) {
                    existing.push((chain, h));
                }
            })?;
        }
        let mut batch = build_filter_sync_batch(family, &existing, target, allow_dns_input, mirror_port);
        if batch.is_empty() {
            return Ok(());
        }
        let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
        match nl.request(&mut batch) {
            Err(e) if attempt == 0 && e.raw_os_error() == Some(libc::ENOENT) => continue,
            r => return r,
        }
    }
    Ok(())
}

/// Opens a non-blocking, close-on-exec netlink multicast socket joined to `groups`.
fn netlink_events(protocol: libc::c_int, groups: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain socket creation; owned immediately.
    let fd = sys::check(unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, protocol) } as _, "netlink")?;
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    // Bound (the kernel picks the port id) and in the group: an unbound
    // socket hears nothing.
    // SAFETY: a zeroed sockaddr_nl is valid; the fields set are plain integers.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = groups;
    // SAFETY: binding our socket to an address that outlives the call.
    sys::check(
        unsafe { libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_nl).cast(), std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t) } as _,
        "netlink bind",
    )?;
    Ok(fd)
}

/// A socket in nf_tables' multicast group (NFNLGRP_NFTABLES), readable
/// after any change to any table; `drain` empties it.
pub fn nftables_events() -> io::Result<OwnedFd> {
    const NFNLGRP_NFTABLES: u32 = 7;
    netlink_events(libc::NETLINK_NETFILTER, 1 << (NFNLGRP_NFTABLES - 1))
}

/// A socket in RTNetlink's link and route multicast groups, readable when an
/// interface (such as a foreign bridge or VPN) or a default route appears or goes.
pub fn link_route_events() -> io::Result<OwnedFd> {
    netlink_events(libc::NETLINK_ROUTE, (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_ROUTE) as u32)
}

/// A socket in the kernel's kobject uevent multicast group (1), readable when
/// block devices such as loop partitions (`loopNpM`) appear, change or go (#977).
pub fn uevent_events() -> io::Result<OwnedFd> {
    const UDEV_MONITOR_KERNEL: u32 = 1;
    netlink_events(libc::NETLINK_KOBJECT_UEVENT, UDEV_MONITOR_KERNEL)
}

/// Reads and drops everything waiting on a `nftables_events` socket.
pub fn drain(fd: &OwnedFd) {
    let mut buf = [0u8; 8192];
    loop {
        // SAFETY: receiving into a buffer we own, without blocking.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        // ENOBUFS: events were lost while nobody read; the next recv goes on.
        if n == 0 || (n < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ENOBUFS)) {
            return;
        }
    }
}

/// Lists all IPv4 addresses currently assigned to interfaces in the calling
/// network namespace via `RTM_GETADDR`.
pub fn list_local_ipv4s() -> io::Result<Vec<[u8; 4]>> {
    let mut nl = Netlink::open(libc::NETLINK_ROUTE)?;
    let mut req = Msg::new(RTM_GETADDR, NLM_F_DUMP);
    let mut ifa = [0u8; 8];
    ifa[0] = libc::AF_INET as u8;
    req.raw(&ifa);
    let mut out = Vec::new();
    nl.dump(&mut req, |m| {
        if m.len() < 8 || m[0] != libc::AF_INET as u8 {
            return;
        }
        let mut local: Option<[u8; 4]> = None;
        let mut addr: Option<[u8; 4]> = None;
        for (ty, data) in attrs(&m[8..]) {
            if data.len() == 4 {
                let ip = [data[0], data[1], data[2], data[3]];
                if ty == IFA_LOCAL {
                    local = Some(ip);
                } else if ty == IFA_ADDRESS {
                    addr = Some(ip);
                }
            }
        }
        if let Some(ip) = local.or(addr)
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    })?;
    Ok(out)
}

/// Removes Kiri's table (a Linux host's engine stopping), if there is one.
pub fn remove_nat() -> io::Result<()> {
    let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
    let mut begin = Msg::new(NFNL_MSG_BATCH_BEGIN, 0);
    begin.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    let [add, delete] = clear_table(libc::NFPROTO_IPV4 as u8);
    let mut end = Msg::new(NFNL_MSG_BATCH_END, 0);
    end.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    nl.request(&mut [begin, add, delete, end])
}

/// The mark `udp_tproxy_rule` puts on a datagram for the host address, and
/// the routing table the policy rule for that mark points at: a local `/32`
/// route for the host address, so the kernel delivers the datagram to the
/// agent's transparent listener where the routing decision would forward it to
/// the uplink. Bit 31 is set (`0x8000_4b49`) so it can never collide with a
/// positive Linux interface index stamped by `table bridge kiri` (`#1413`);
/// the table id is one no `ip route` has a name for.
pub const TPROXY_MARK: u32 = 0x8000_4b49;
pub const TPROXY_TABLE: u32 = 1049;
const TPROXY_RULE_PREF: u32 = 100;

/// The kernel has no `nft_tproxy`: `tproxy to :port` is refused, and with
/// it the whole table. Kiri's table is then built without UDP for the host
/// address (which goes unanswered, as before) while everything else in it
/// is installed.
static NO_TPROXY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Notes that the kernel refused `tproxy`, so the table is built without it.
pub fn disable_tproxy() {
    NO_TPROXY.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the table takes UDP for the host address: this kernel has tproxy.
pub fn host_udp_taken() -> bool {
    !NO_TPROXY.load(std::sync::atomic::Ordering::Relaxed)
}

// uapi/linux/fib_rules.h. libc's FRA_* values are not the kernel's.
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_IP_PROTO: u16 = 22;
const RTA_TABLE: u16 = 15;
/// fib_rule_hdr.action: look the destination up in the rule's table.
const FR_ACT_TO_TBL: u8 = 1;

/// `ip rule add pref 100 ipproto udp fwmark <TPROXY_MARK>/0xffffffff lookup <TPROXY_TABLE>`
/// and `ip route add local <host_addr>/32 dev lo table <TPROXY_TABLE>`: what
/// `udp_tproxy_rule` needs next to it, as any tproxy setup does. A datagram
/// the rule marks still goes through the routing decision, and the host
/// address is routed to the uplink. Both stay as they are once made (the
/// rule, there already, answers EEXIST; the route is replaced), so Kiri's
/// table can be rebuilt freely next to them.
pub fn install_tproxy_routing(host_addr: [u8; 4]) -> io::Result<()> {
    let mut nl = Netlink::open(libc::NETLINK_ROUTE)?;
    match nl.request(&mut [tproxy_rule_msg()]) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
        r => r?,
    }
    nl.request(&mut [tproxy_route_msg(index_of("lo")?, host_addr)])
}

/// RT_TABLE_COMPAT (252): the real table ID (> 255) comes in `FRA_TABLE`.
const RT_TABLE_COMPAT: u8 = 252;

/// `struct fib_rule_hdr` as the VM's kernel reads it: family, dst_len,
/// src_len, tos, table, res1, res2, action, then 4 bytes of flags.
fn fib_rule_hdr() -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0] = libc::AF_INET as u8;
    b[4] = RT_TABLE_COMPAT;
    b[7] = FR_ACT_TO_TBL;
    b
}

/// The rule matches UDP datagrams by their whole mark, and sends them to
/// `TPROXY_TABLE`. `EXCL`: a rule is never replaced here (that makes a second
/// one), so the caller can tell that it is there.
fn tproxy_rule_msg() -> Msg {
    let mut m = Msg::new(libc::RTM_NEWRULE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    m.raw(&fib_rule_hdr());
    m.attr_u32(FRA_FWMASK, u32::MAX)
        .attr_u32(FRA_PRIORITY, TPROXY_RULE_PREF)
        .attr_u32(FRA_FWMARK, TPROXY_MARK)
        .attr_u32(FRA_TABLE, TPROXY_TABLE)
        .attr(FRA_IP_PROTO, &[libc::IPPROTO_UDP as u8]);
    m
}

/// `local <host_addr>/32 dev lo table <TPROXY_TABLE>`: only marked UDP
/// datagrams to `host_addr` are routed locally to `HostUdp`'s transparent
/// socket, never unrelated destinations.
fn tproxy_route_msg(lo: i32, host_addr: [u8; 4]) -> Msg {
    let mut m = Msg::new(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE);
    let mut rt = [0u8; 12];
    rt[0] = libc::AF_INET as u8;
    rt[1] = 32;
    rt[5] = libc::RTPROT_BOOT;
    rt[6] = libc::RT_SCOPE_HOST;
    rt[7] = libc::RTN_LOCAL;
    m.raw(&rt).attr(RTA_DST, &host_addr).attr_u32(RTA_TABLE, TPROXY_TABLE).attr_u32(RTA_OIF, lo as u32);
    m
}

/// Where a datagram was sent before the output chain's `redir` rewrote it:
/// the original destination of the conntrack entry whose reply tuple is
/// `rewritten -> client`, what `SO_ORIGINAL_DST` reads a connection back
/// with. `None` when there is no such entry: a datagram sent straight to
/// the listener's own port, not through the redirect.
pub fn redirected_dst(rewritten: ([u8; 4], u16), client: ([u8; 4], u16)) -> io::Result<Option<([u8; 4], u16)>> {
    let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
    let mut req = redirect_request(rewritten, client);
    let mut found = None;
    // The entry, then the acknowledgement that ends `dump`; no such entry is
    // ENOENT: a datagram sent straight to the listener, not redirected.
    match nl.dump(&mut req, |entry| found = ct_orig_dst(entry)) {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        r => r.map(|()| found),
    }
}

// uapi/linux/netfilter/nfnetlink_conntrack.h: ctnetlink's message types and
// the attributes of a conntrack entry's tuples. None of it is in libc.
const IPCTNL_MSG_CT_GET: u16 = 1; // 0 is CT_NEW, which makes an entry
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

/// The conntrack entry whose reply tuple is `rewritten -> client`: asked
/// for by that tuple, with its acknowledgement (`NLM_F_ACK`, not a dump: a
/// dump's tuple filter is not one this kernel honours, and answers with every
/// entry). `IPCTNL_MSG_CT_GET` is 1; 0 would create an entry.
fn redirect_request(rewritten: ([u8; 4], u16), client: ([u8; 4], u16)) -> Msg {
    let mut req = Msg::new((libc::NFNL_SUBSYS_CTNETLINK as u16) << 8 | IPCTNL_MSG_CT_GET, NLM_F_ACK);
    req.raw(&nfgen(libc::NFPROTO_IPV4 as u8, 0));
    req.nest(CTA_TUPLE_REPLY);
    req.nest(CTA_TUPLE_IP).attr(CTA_IP_V4_SRC, &rewritten.0).attr(CTA_IP_V4_DST, &client.0).end();
    req.nest(CTA_TUPLE_PROTO)
        .attr(CTA_PROTO_NUM, &[libc::IPPROTO_UDP as u8])
        .attr(CTA_PROTO_SRC_PORT, &rewritten.1.to_be_bytes())
        .attr(CTA_PROTO_DST_PORT, &client.1.to_be_bytes())
        .end();
    req.end();
    req
}

/// The value of attribute `ty` among `data`'s, if it is there.
fn attribute(data: &[u8], ty: u16) -> Option<&[u8]> {
    attrs(data).find(|(t, _)| *t == ty).map(|(_, d)| d)
}

/// The original tuple's destination in one entry of `redirected_dst`'s dump
/// (nfgenmsg, then the entry's attributes).
fn ct_orig_dst(entry: &[u8]) -> Option<([u8; 4], u16)> {
    for (ty, tuple) in attrs(&entry[4..]) {
        if ty != CTA_TUPLE_ORIG {
            continue;
        }
        let ip = attribute(tuple, CTA_TUPLE_IP).and_then(|d| attribute(d, CTA_IP_V4_DST)).and_then(|d| <[u8; 4]>::try_from(d).ok());
        let port = attribute(tuple, CTA_TUPLE_PROTO).and_then(|d| attribute(d, CTA_PROTO_DST_PORT)).and_then(|d| <[u8; 2]>::try_from(d).ok());
        return match (ip, port) {
            (Some(ip), Some(port)) => Some((ip, u16::from_be_bytes(port))),
            _ => None,
        };
    }
    None
}

/// Kiri's NAT table:
///
/// ```text
/// table ip kiri {
///   chain postrouting { type nat hook postrouting priority 100; oif <uplink> masquerade }
///   chain prerouting  { type nat hook prerouting priority -100; ip daddr <host> tcp redirect to :<port> }
///   chain output      { type nat hook output priority -100;     ip daddr <host> tcp redirect to :<port> }
///   chain host_udp    { type filter hook prerouting priority -150; … udp dport != 53 tproxy to :<port> }   (in the VM)
///   chain forward     { … }   (see `forward_filter`)
///   chain input       { … }   (see `localnet_guard`)
/// }
/// ```
///
/// Everything leaving through the uplink is source-NATed to the VM's
/// address; connections, and in the VM datagrams too, to the reserved host
/// address go to the agent, which relays them to the Mac.
///
/// Built by `net::install_nat`. In the VM (`redirect`), `dnat` are published ports the
/// Mac reaches over the NAT network, so they match only connections from
/// the uplink's gateway `gateway` (the Mac itself): other VMs on the NAT
/// network, or the LAN routed through the Mac, never reach a container.
/// One host-egress rule in `prerouting` and `output`, ordered longest-prefix
/// first: `bypass = true` emits `accept` (exempting a narrower non-tunnel LAN
/// route inside a broader VPN prefix, #1085); `bypass = false` emits
/// `redirect to :<egress_port>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressRule {
    pub net: [u8; 4],
    pub prefix: u8,
    pub bypass: bool,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn install_nat_with_egress(
    uplink_index: i32,
    host_addr: [u8; 4],
    host_port: u16,
    redirect: bool,
    dnat: &[Dnat],
    gateway: [u8; 4],
    bridges: &[String],
    local: Option<&[[u8; 4]]>,
    egress_port: u16,
    egress_routes: &[([u8; 4], u8)],
    egress_skip: &[([u8; 4], u8)],
) -> io::Result<()> {
    let rules: Vec<EgressRule> = egress_routes
        .iter()
        .map(|&(net, prefix)| EgressRule { net, prefix, bypass: false })
        .collect();
    install_nat_full(uplink_index, host_addr, host_port, redirect, dnat, gateway, bridges, &[], local, egress_port, &rules, egress_skip, None, &[], true)
}

const NFPROTO_BRIDGE: u8 = 7;

/// In `table bridge kiri`, stamps `skb->mark = meta iif` (the unforgeable
/// kernel ifindex of the container's host-side veth) on every bridged IPv4
/// ICMP frame entering `PREROUTING`, so the guest ICMP egress relay can verify
/// that the packet's IPv4 source matches the IP assigned to that exact veth.
fn bridge_icmp_mark_iif_rule() -> Msg {
    let mut rule = nft_in(NFPROTO_BRIDGE, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "icmp_ingress");
    rule.nest(4);
    // payload ll header + 12 (ethertype), 2 bytes => reg 1; cmp eq 0x0800 (IPv4)
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 0).attr_be32(3, 12).attr_be32(4, 2).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[0x08, 0x00]).end().end().end();
    // payload network header + 9 (ip proto), 1 byte => reg 1; cmp eq IPPROTO_ICMP (1)
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, 9).attr_be32(4, 1).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[libc::IPPROTO_ICMP as u8]).end().end().end();
    // meta load iif (NFT_META_IIF = 4) => reg 1 (NFTA_META_DREG = 1)
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 4).end().end();
    // meta set mark (NFT_META_MARK = 3) <= reg 1 (NFTA_META_SREG = 3)
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(2, 3).attr_be32(3, 1).end().end();
    rule.end();
    rule
}

fn build_icmp_bridge_mark_batch(enable: bool) -> Vec<Msg> {
    let mut begin = Msg::new(NFNL_MSG_BATCH_BEGIN, 0);
    begin.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    let [add, delete] = clear_table(NFPROTO_BRIDGE);
    let mut msgs = vec![begin, add, delete];
    if enable {
        let mut table = nft_in(NFPROTO_BRIDGE, NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
        table.attr_str(1, "kiri");
        let mut chain = nft_in(NFPROTO_BRIDGE, NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
        chain.attr_str(1, "kiri").attr_str(3, "icmp_ingress");
        // NF_BR_PRE_ROUTING = 0, priority -300
        chain.nest(4).attr_be32(1, 0).attr_be32(2, (-300i32) as u32).end();
        chain.attr_be32(5, libc::NF_ACCEPT as u32).attr_str(7, "filter");
        msgs.push(table);
        msgs.push(chain);
        msgs.push(bridge_icmp_mark_iif_rule());
    }
    let mut end = Msg::new(NFNL_MSG_BATCH_END, 0);
    end.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    msgs.push(end);
    msgs
}

/// Installs (or clears) `table bridge kiri` for unforgeable ingress-veth mark
/// stamping on bridged IPv4 ICMP packets (#1413).
pub fn install_icmp_bridge_mark(enable: bool) -> io::Result<()> {
    let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
    let mut msgs = build_icmp_bridge_mark_batch(enable);
    nl.request(&mut msgs)
}

#[allow(clippy::too_many_arguments)]
pub fn install_nat_full(
    uplink_index: i32,
    host_addr: [u8; 4],
    host_port: u16,
    redirect: bool,
    dnat: &[Dnat],
    gateway: [u8; 4],
    bridges: &[String],
    internal: &[InternalBridge],
    local: Option<&[[u8; 4]]>,
    egress_port: u16,
    egress_routes: &[EgressRule],
    egress_skip: &[([u8; 4], u8)],
    wsl_host: Option<[u8; 4]>,
    bridge_subnets: &[([u8; 4], u8)],
    allow_prerouting_dnat: bool,
) -> io::Result<()> {
    let mut nl = Netlink::open(libc::NETLINK_NETFILTER)?;
    let mut msgs = build_nat_batch(
        uplink_index,
        host_addr,
        host_port,
        redirect,
        dnat,
        gateway,
        bridges,
        internal,
        local,
        egress_port,
        egress_routes,
        egress_skip,
        wsl_host,
        bridge_subnets,
        allow_prerouting_dnat,
    );
    nl.request(&mut msgs)
}

/// The table as this kernel makes it: with UDP for the host address when
/// the kernel has `tproxy` (`NO_TPROXY`).
#[allow(clippy::too_many_arguments)]
fn build_nat_batch(
    uplink_index: i32,
    host_addr: [u8; 4],
    host_port: u16,
    redirect: bool,
    dnat: &[Dnat],
    gateway: [u8; 4],
    bridges: &[String],
    internal: &[InternalBridge],
    local: Option<&[[u8; 4]]>,
    egress_port: u16,
    egress_routes: &[EgressRule],
    egress_skip: &[([u8; 4], u8)],
    wsl_host: Option<[u8; 4]>,
    bridge_subnets: &[([u8; 4], u8)],
    allow_prerouting_dnat: bool,
) -> Vec<Msg> {
    let host_udp = host_udp_taken();
    build_nat_batch_with(
        uplink_index,
        host_addr,
        host_port,
        redirect,
        dnat,
        gateway,
        bridges,
        internal,
        local,
        egress_port,
        egress_routes,
        egress_skip,
        wsl_host,
        bridge_subnets,
        allow_prerouting_dnat,
        host_udp,
    )
}

/// `build_nat_batch`, with `host_udp` saying whether UDP for the host address
/// is taken at all.
#[allow(clippy::too_many_arguments)]
fn build_nat_batch_with(
    uplink_index: i32,
    host_addr: [u8; 4],
    host_port: u16,
    redirect: bool,
    dnat: &[Dnat],
    gateway: [u8; 4],
    bridges: &[String],
    internal: &[InternalBridge],
    local: Option<&[[u8; 4]]>,
    egress_port: u16,
    egress_routes: &[EgressRule],
    egress_skip: &[([u8; 4], u8)],
    wsl_host: Option<[u8; 4]>,
    bridge_subnets: &[([u8; 4], u8)],
    allow_prerouting_dnat: bool,
    host_udp: bool,
) -> Vec<Msg> {
    // The table is replaced, not appended to (on a Linux host it outlives
    // the agent and changes with every published port), in one batch:
    // see clear_table.
    let mut begin = Msg::new(NFNL_MSG_BATCH_BEGIN, 0);
    begin.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    let [add, delete] = clear_table(libc::NFPROTO_IPV4 as u8);

    let mut table = nft(NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE);
    table.attr_str(1, "kiri"); // NFTA_TABLE_NAME

    let has_uplink = uplink_index > 0;
    let has_bridge_dnat = redirect && dnat.iter().any(|d| !d.udp && d.host_ip == [0; 4] && d.host_port != 53);
    let internal_names: Vec<String> = internal.iter().map(|ib| ib.name.clone()).collect();
    let mut msgs = vec![begin, add, delete, table];
    if !redirect {
        // Linux host: masquerade each Kiri bridge subnet regardless of which
        // non-Kiri, non-loopback interface handles the route (Tailscale/VPNs,
        // policy routing tables, or secondary NICs), matching `masq6_rule`,
        // plus hairpin masquerade for container-to-gateway published ports (#1352).
        let mut chain = nft(NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
        chain.attr_str(1, "kiri").attr_str(3, "postrouting");
        chain.nest(4).attr_be32(1, 4).attr_be32(2, 100).end();
        chain.attr_be32(5, 1).attr_str(7, "nat");
        msgs.push(chain);
        msgs.extend(bridge_subnets.iter().map(|&(s, p)| masq4_rule(s, p)));
        if allow_prerouting_dnat && !dnat.is_empty() {
            msgs.extend(bridge_subnets.iter().map(|&(s, p)| hairpin_masq4_rule(s, p)));
        }
    } else if has_uplink || has_bridge_dnat {
        let mut chain = nft(NFT_MSG_NEWCHAIN, NLM_F_ACK | NLM_F_CREATE);
        chain.attr_str(1, "kiri").attr_str(3, "postrouting"); // NFTA_CHAIN_TABLE, NFTA_CHAIN_NAME
        chain.nest(4).attr_be32(1, 4).attr_be32(2, 100).end(); // NFTA_CHAIN_HOOK: hooknum POSTROUTING, priority
        chain.attr_be32(5, 1).attr_str(7, "nat"); // NFTA_CHAIN_POLICY accept, NFTA_CHAIN_TYPE
        msgs.push(chain);

        if has_uplink {
            let mut rule = nft(NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800); // NLM_F_APPEND
            rule.attr_str(1, "kiri").attr_str(2, "postrouting"); // NFTA_RULE_TABLE, NFTA_RULE_CHAIN
            rule.nest(4); // NFTA_RULE_EXPRESSIONS
            // meta load oif => reg 1 (NFTA_META_DREG, NFTA_META_KEY = NFT_META_OIF, which is 5)
            rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 5).end().end();
            // cmp eq reg 1, uplink index
            rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0);
            rule.nest(3).attr(1, &(uplink_index as u32).to_ne_bytes()).end().end().end();
            // masquerade
            rule.nest(1).attr_str(1, "masq").end();
            rule.end();
            msgs.push(rule);
        }
    }

    let mut end = Msg::new(NFNL_MSG_BATCH_END, 0);
    end.raw(&nfgen(libc::AF_UNSPEC as u8, NFNL_SUBSYS_NFTABLES));
    let have_egress = egress_port != 0 && egress_routes.iter().any(|r| !r.bypass);
    if !redirect {
        // A Linux host: no host.docker.internal redirect, but its published
        // ports are DNATed here (prerouting for the LAN when kernel forwarding
        // allows it, output for the host itself), rebuilt atomically.
        msgs.extend(forward_filter_v4(bridges, &internal_names, &foreign_bridges(), false));
        msgs.extend(localnet_guard(internal));
        if have_egress {
            msgs.push(host_relay_guard(egress_port));
        }
        msgs.push(nat_chain("prerouting", 0, -100));
        msgs.push(nat_chain("output", 3, -100));
        for ib in internal {
            msgs.push(prerouting_internal_accept(&ib.name));
        }
        if let Some(wsl_addr) = wsl_host {
            // UDP 53 sent to 192.168.65.254 from container bridges goes to
            // the embedded DNS on the receiving bridge's gateway.
            msgs.push(dns_redirect_rule(wsl_addr));
        }
        for d in dnat {
            if allow_prerouting_dnat {
                msgs.extend(dnat_rules("prerouting", d, local, wsl_host));
            }
            msgs.extend(dnat_rules("output", d, local, wsl_host));
        }
        if have_egress {
            for &(subnet, prefix) in egress_skip {
                msgs.push(accept_prefix_rule("prerouting", subnet, prefix, true));
            }
            for r in egress_routes {
                if r.bypass {
                    msgs.push(accept_prefix_rule("prerouting", r.net, r.prefix, true));
                } else {
                    msgs.push(redirect_prefix_rule("prerouting", r.net, r.prefix, egress_port, true));
                }
            }
        }
        msgs.push(end);
        return msgs;
    }
    let pre = nat_chain("prerouting", 0, -100); // NF_INET_PRE_ROUTING
    let out = nat_chain("output", 3, -100); // NF_INET_LOCAL_OUT
    msgs.extend([pre, out]);
    if host_udp {
        // UDP for the host address, as the TCP redirect next to it: taken
        // from the bridges in mangle prerouting, and from the VM itself by
        // the output chain, then answered from the host address itself.
        msgs.push(filter_chain(HOST_UDP_CHAIN, libc::NF_INET_PRE_ROUTING as u32, MANGLE_PRIORITY));
        for ib in internal {
            msgs.push(internal_accept(HOST_UDP_CHAIN, &ib.name));
        }
        msgs.push(udp_tproxy_rule(host_addr, host_port));
        msgs.push(udp_redirect_rule("output", host_addr, host_port));
    }
    for ib in internal {
        msgs.push(prerouting_internal_accept(&ib.name));
    }
    // Only from Kiri's own bridges: the LAN must not reach the loopback relay.
    let pre_rule = redirect_rule("prerouting", host_addr, host_port, true);
    // The host's own connections (and `--network host` containers).
    let out_rule = redirect_rule("output", host_addr, host_port, false);
    msgs.extend([dns_redirect_rule(host_addr), pre_rule, out_rule]);
    msgs.extend(forward_filter_v4(bridges, &internal_names, &foreign_bridges(), !has_uplink));
    msgs.extend(localnet_guard(internal));
    msgs.push(host_relay_guard(host_port));
    if have_egress {
        msgs.push(host_relay_guard(egress_port));
    }
    for d in dnat.iter().filter(|d| !d.udp) {
        if d.host_ip == LOOPBACK {
            // A port the Mac has on its loopback only, for the VM's own
            // connections (`--network host` containers) to 127.0.0.1.
            // Skip `host_port` itself: redirecting to the same port does not
            // mark `ct status dnat`, so `host_relay_guard` and `redirected_from`
            // reject direct connections to the relay listener.
            if d.host_port != host_port {
                msgs.push(loopback_published_rule(d.host_port, host_port));
            }
        } else if d.host_ip == [0; 4] {
            // A wildcard published port (`0.0.0.0`): reachable from `--network host`
            // via 127.0.0.1 / ::1 AND from bridged containers via any bridge gateway
            // (`<gateway>:<host_port>`, #1352). Placed ahead of `egress_routes` so
            // full host egress (0.0.0.0/0) never hijacks local bridge-gateway ports.
            // Skip port 53 in bridge prerouting so Kiri's embedded TCP/UDP DNS
            // resolver on each bridge gateway is never intercepted by a published
            // TCP/53 container (which remains reachable on host.docker.internal:53
            // and 127.0.0.1:53).
            if d.host_port != host_port {
                msgs.push(loopback_published_rule(d.host_port, host_port));
            }
            if d.host_port != 53 {
                msgs.extend(bridge_dnat_rules(d, local, host_addr));
            }
        } else if has_uplink {
            msgs.push(dnat_rule_from("prerouting", d, Some(DnatFrom::Uplink(uplink_index, gateway)), None));
        }
    }
    if have_egress {
        for &(subnet, prefix) in egress_skip {
            msgs.push(accept_prefix_rule("prerouting", subnet, prefix, true));
            msgs.push(accept_prefix_rule("output", subnet, prefix, false));
        }
        for r in egress_routes {
            if r.bypass {
                msgs.push(accept_prefix_rule("prerouting", r.net, r.prefix, true));
                msgs.push(accept_prefix_rule("output", r.net, r.prefix, false));
            } else {
                msgs.push(redirect_prefix_rule("prerouting", r.net, r.prefix, egress_port, true));
                msgs.push(redirect_prefix_rule("output", r.net, r.prefix, egress_port, false));
            }
        }
        // ICMP echo relay (#1413): filter chains at priority -150 (mangle) so
        // every echo request (not only the first packet of a flow) reaches
        // NFQUEUE, while local/bridge/bypass destinations and injected replies
        // (marked ICMP_REPLY_MARK) are accepted untouched.
        msgs.push(filter_chain("icmp_egress_pre", 0, -150));
        msgs.push(filter_chain("icmp_egress_out", 3, -150));
        msgs.push(icmp_mark_accept_rule("icmp_egress_pre", super::icmp_relay::ICMP_REPLY_MARK));
        msgs.push(icmp_mark_accept_rule("icmp_egress_out", super::icmp_relay::ICMP_REPLY_MARK));
        for ib in internal {
            msgs.push(icmp_internal_accept_rule("icmp_egress_pre", &ib.name));
        }
        let local_skips: &[([u8; 4], u8)] = &[
            (host_addr, 32),
            ([0, 0, 0, 0], 8),
            ([127, 0, 0, 0], 8),
            ([169, 254, 0, 0], 16),
            ([224, 0, 0, 0], 4),
            ([240, 0, 0, 0], 4),
        ];
        for &(subnet, prefix) in local_skips.iter().chain(egress_skip.iter()) {
            msgs.push(icmp_accept_prefix_rule("icmp_egress_pre", subnet, prefix, true));
            msgs.push(icmp_accept_prefix_rule("icmp_egress_out", subnet, prefix, false));
        }
        for r in egress_routes {
            if r.bypass {
                msgs.push(icmp_accept_prefix_rule("icmp_egress_pre", r.net, r.prefix, true));
                msgs.push(icmp_accept_prefix_rule("icmp_egress_out", r.net, r.prefix, false));
            } else {
                msgs.push(icmp_queue_prefix_rule("icmp_egress_pre", r.net, r.prefix, super::icmp_relay::ICMP_NFQUEUE_NUM, true));
                msgs.push(icmp_queue_prefix_rule("icmp_egress_out", r.net, r.prefix, super::icmp_relay::ICMP_NFQUEUE_NUM, false));
            }
        }
    }
    if has_bridge_dnat {
        msgs.push(bridge_dnat_masq_rule());
    }
    if has_uplink && dnat.iter().any(|d| !d.udp && d.host_ip != LOOPBACK && d.host_ip != [0; 4]) {
        msgs.push(published_masq_rule(uplink_index, gateway));
    }
    msgs.push(end);
    msgs
}

/// A published port's `host_ip` in the VM that means "the Mac's loopback":
/// the VM's own connections to 127.0.0.1 or ::1 on it reach the Mac's 127.0.0.1.
pub const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
pub const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// `ip daddr 127.0.0.1 tcp dport <port> redirect to :<relay>`, in output:
/// in the VM, a connection the VM itself makes (a `--network host`
/// container) to a port published on the Mac's loopback goes to the host
/// relay, which dials the Mac's 127.0.0.1 on that port, where Kiri's own
/// listener forwards it to the container. As on Docker, where the
/// published port is bound in the host's own network namespace. The
/// redirect stays on the loopback, so `route_localnet` stays off.
fn loopback_published_rule(port: u16, relay: u16) -> Msg {
    loopback_published_rule_in(libc::NFPROTO_IPV4 as u8, 16, &LOOPBACK, port, relay)
}

/// `ip6 daddr ::1 tcp dport <port> redirect to :<relay>`, in output of
/// `table ip6 kiri`: the IPv6 counterpart of `loopback_published_rule`, so
/// clients in a `--network host` container that resolve `localhost` to `::1`
/// first (musl's `getaddrinfo`) and do not fall back to `127.0.0.1` reach
/// the Mac's loopback-published port too.
fn loopback_published_rule6(port: u16, relay: u16) -> Msg {
    loopback_published_rule_in(libc::NFPROTO_IPV6 as u8, 24, &LOOPBACK6, port, relay)
}

fn loopback_published_rule_in(family: u8, daddr_offset: u32, loopback: &[u8], port: u16, relay: u16) -> Msg {
    let mut rule = nft_in(family, NFT_MSG_NEWRULE, NLM_F_ACK | NLM_F_CREATE | 0x800);
    rule.attr_str(1, "kiri").attr_str(2, "output");
    rule.nest(4);
    // meta l4proto => reg 1; cmp eq tcp
    rule.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 16).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &[libc::IPPROTO_TCP as u8]).end().end().end();
    // payload daddr => reg 1; cmp eq loopback (127.0.0.1 or ::1)
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, daddr_offset).attr_be32(4, loopback.len() as u32).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, loopback).end().end().end();
    // payload transport header + 2 (dport) => reg 1; cmp eq port
    rule.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, 2).attr_be32(3, 2).attr_be32(4, 2).end().end();
    rule.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, 0).nest(3).attr(1, &port.to_be_bytes()).end().end().end();
    // immediate reg 1 = relay; redir to it
    rule.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 1).nest(2).attr(1, &relay.to_be_bytes()).end().end().end();
    rule.nest(1).attr_str(1, "redir").nest(2).attr_be32(1, 1).end().end();
    rule.end();
    rule
}

/// What the kernel answers to conntrack requests in this namespace.
#[cfg(test)]
mod tests {
    use super::*;

    /// The attributes in `buf`: (type without NLA_F_NESTED, payload).
    fn attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        while buf.len() >= 4 {
            let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
            let ty = u16::from_ne_bytes([buf[2], buf[3]]) & 0x7fff;
            out.push((ty, &buf[4..len]));
            buf = &buf[(len + 3) & !3..];
        }
        out
    }

    fn get<'a>(a: &[(u16, &'a [u8])], ty: u16) -> &'a [u8] {
        a.iter().find(|(t, _)| *t == ty).map(|(_, d)| *d).expect("attribute")
    }

    /// A truncated or over-long attribute ends the walk instead of reading
    /// past the buffer. The payloads come from the kernel, but a short read
    /// must stop the parser rather than index out of bounds.
    #[test]
    fn malformed_attributes_end_the_walk() {
        // One good attribute: length 8, type 1, four bytes of payload.
        let good: &[u8] = &[8, 0, 1, 0, 0xaa, 0xbb, 0xcc, 0xdd];
        let got: Vec<(u16, &[u8])> = super::attrs(good).collect();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], (1, &[0xaa, 0xbb, 0xcc, 0xdd][..]));
        assert_eq!(super::attrs(&[9, 0, 1, 0, 0]).count(), 0, "a length past the buffer");
        assert_eq!(super::attrs(&[3, 0, 1, 0]).count(), 0, "a length shorter than its own header");
        assert_eq!(super::attrs(&[8, 0]).count(), 0, "not even a header");
    }

    fn be32(d: &[u8]) -> u32 {
        u32::from_be_bytes(d.try_into().unwrap())
    }

    /// The embedded DNS's redirect in a container's namespace: its own
    /// table (an engine inside the container replaces `kiri`), one output
    /// nat chain emptied first, and UDP/TCP rules that send 127.0.0.11:53 to
    /// the server's ports.
    #[test]
    fn the_embedded_dns_redirect_is_one_rule_in_a_table_of_its_own() {
        let mut msgs = embedded_dns_batch([127, 0, 0, 11], 40123, Some(40124));
        let types: Vec<u16> = msgs.iter().map(|m| u16::from_ne_bytes([m.buf[4], m.buf[5]])).collect();
        let t = |m: u16| (NFNL_SUBSYS_NFTABLES << 8) | m;
        // No DELTABLE: unregistering a hook waits for an RCU grace period.
        assert_eq!(types, [NFNL_MSG_BATCH_BEGIN, t(NFT_MSG_NEWTABLE), t(NFT_MSG_NEWCHAIN), t(NFT_MSG_DELRULE), t(NFT_MSG_NEWRULE), t(NFT_MSG_NEWRULE), NFNL_MSG_BATCH_END]);
        for m in &msgs[1..6] {
            assert_eq!(get(&attrs(&m.buf[20..]), 1), b"kiri_dns\0");
        }
        assert_eq!(get(&attrs(&msgs[3].buf[20..]), 2), b"output\0", "the chain's rules, no handle: all of them");
        let chain = attrs(&msgs[2].buf[20..]);
        let hook = attrs(get(&chain, 4));
        assert_eq!((be32(get(&hook, 1)), be32(get(&hook, 2)) as i32), (3, -100), "the output hook, at nat priority");
        assert_eq!(get(&chain, 7), b"nat\0");
        let udp_rule = msgs[4].finish(1).to_vec();
        let tcp_rule = msgs[5].finish(1).to_vec();
        let has = |rule: &[u8], needle: &[u8]| rule.windows(needle.len()).any(|w| w == needle);
        assert!(has(&udp_rule, &[127, 0, 0, 11]) && has(&udp_rule, &53u16.to_be_bytes()) && has(&udp_rule, &40123u16.to_be_bytes()) && has(&udp_rule, b"nat\0"));
        assert!(has(&tcp_rule, &[127, 0, 0, 11]) && has(&tcp_rule, &53u16.to_be_bytes()) && has(&tcp_rule, &40124u16.to_be_bytes()) && has(&tcp_rule, b"nat\0"));
        let udp_only = embedded_dns_batch([127, 0, 0, 11], 40123, None);
        assert_eq!(udp_only.len(), 6, "UDP redirect proceeds alone when TCP bind fails");
    }

    /// The table is replaced with messages every kernel since 3.13 knows:
    /// add (no error when it is there), then delete, in the batch that
    /// makes it again. Linux 6.3's DESTROYTABLE (26) made older kernels
    /// refuse the whole batch, so containers had no NAT and no firewall.
    #[test]
    fn the_table_is_replaced_with_messages_older_kernels_know() {
        for family in [libc::NFPROTO_IPV4 as u8, libc::NFPROTO_IPV6 as u8] {
            let [add, delete] = clear_table(family);
            let ty = |m: &Msg| u16::from_ne_bytes([m.buf[4], m.buf[5]]);
            let flags = |m: &Msg| u16::from_ne_bytes([m.buf[6], m.buf[7]]);
            assert_eq!(ty(&add), (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE);
            assert_eq!(flags(&add) & (NLM_F_CREATE | NLM_F_EXCL), NLM_F_CREATE, "adding must not fail when the table exists");
            assert_eq!(ty(&delete), (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELTABLE);
            for m in [&add, &delete] {
                assert_eq!(m.buf[16], family);
                assert_eq!(get(&attrs(&m.buf[20..]), 1), b"kiri\0");
                assert_ne!(ty(m) & 0xff, 26, "DESTROYTABLE needs Linux 6.3");
            }
        }
    }

    #[test]
    fn a_bridge_is_made_with_a_mac_address_of_its_own() {
        let m = new_bridge("kiri0", bridge_mac([0xff; 6]));
        let a = attrs(&m.buf[32..]); // nlmsghdr, ifinfomsg
        assert_eq!(get(&a, IFLA_ADDRESS), &[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(get(&a, IFLA_IFNAME), b"kiri0\0");
        // Locally administered, never multicast.
        for b in [[0u8; 6], [0x01; 6], [0xff; 6]] {
            assert_eq!(bridge_mac(b)[0] & 0x03, 0x02);
        }
    }

    /// `meta`'s load register: a read, which the mark of `udp_tproxy_rule` must not use.
    const NFTA_META_DREG: u16 = 1;

    /// A rule's expressions: (name, its NFTA_EXPR_DATA attributes).
    fn exprs(m: &Msg) -> Vec<(String, Vec<(u16, &[u8])>)> {
        let top = attrs(&m.buf[20..]); // nlmsghdr, nfgenmsg
        assert_eq!(get(&top, 1), b"kiri\0");
        attrs(get(&top, 4))
            .into_iter()
            .map(|(_, e)| {
                let e = attrs(e);
                let name = String::from_utf8(get(&e, 1).split(|b| *b == 0).next().unwrap().to_vec()).unwrap();
                (name, e.iter().find(|(t, _)| *t == 2).map_or(Vec::new(), |(_, d)| attrs(d)))
            })
            .collect()
    }

    fn names(m: &Msg) -> Vec<String> {
        exprs(m).into_iter().map(|(n, _)| n).collect()
    }

    /// The verdict of a rule ending in `immediate`.
    fn verdict(m: &Msg) -> u32 {
        let e = exprs(m);
        let (name, data) = e.last().unwrap();
        assert_eq!(name, "immediate");
        be32(get(&attrs(get(&attrs(get(data, 2)), 2)), 1))
    }

    #[test]
    fn forward_keeps_networks_apart() {
        let msgs = forward_filter(&["kiri1".to_owned(), "kiri22".to_owned()], &[]);
        assert_eq!(msgs.len(), 9);
        // Rule 1: IPv4 link-local / cloud IMDS (169.254.0.0/16) is blocked ahead of everything else.
        let imds = &msgs[1];
        assert_eq!(names(imds), ["meta", "cmp", "payload", "bitwise", "cmp", "immediate"]);
        let ie = exprs(imds);
        assert_eq!((be32(get(&ie[0].1, 2)), get(&attrs(get(&ie[1].1, 3)), 1)), (6, &b"kiri"[..]));
        assert_eq!(get(&attrs(get(&ie[3].1, 4)), 1), &[255, 255, 0, 0]);
        assert_eq!(get(&attrs(get(&ie[4].1, 3)), 1), &[169, 254, 0, 0]);
        assert_eq!(verdict(imds), libc::NF_DROP as u32);
        // Same-bridge fast-path rules run BEFORE SYN MSS clamping so L2 bridge traffic skips it (#509).
        for (same, name) in msgs[2..4].iter().zip([&b"kiri1"[..], b"kiri22"]) {
            assert_eq!(names(same), ["meta", "cmp", "meta", "cmp", "immediate"]);
            let e = exprs(same);
            let full = ifname_full(std::str::from_utf8(name).unwrap());
            assert_eq!(be32(get(&e[0].1, 2)), 6, "meta iifname");
            assert_eq!(be32(get(&e[2].1, 2)), 7, "meta oifname");
            for c in [&e[1].1, &e[3].1] {
                assert_eq!(be32(get(c, 2)), 0, "cmp eq");
                assert_eq!(get(&attrs(get(c, 3)), 1), &full);
            }
            assert_eq!(verdict(same), libc::NF_ACCEPT as u32);
        }
        assert_eq!(names(&msgs[4]), ["meta", "cmp", "payload", "bitwise", "cmp", "rt", "byteorder", "exthdr"], "SYN MSS clamping to route MTU");
        let rules = &msgs[5..];
        // Nothing from a bridge is accepted on the interface name alone: that
        // let any network reach any other.
        for r in &msgs[2..] {
            let e = exprs(r);
            let iifname_only = names(r) == ["meta", "cmp", "immediate"] && be32(get(&e[0].1, 2)) == 6;
            assert!(!iifname_only, "a bridge-to-any-bridge accept");
        }
        // Not into a bridge, replies, published ports, and everything else dropped.
        assert_eq!(verdict(&rules[0]), libc::NF_ACCEPT as u32);
        assert_eq!(be32(get(&exprs(&rules[0])[0].1, 2)), 7, "meta oifname");
        assert_eq!(be32(get(&exprs(&rules[1])[0].1, 2)), 0, "ct state");
        assert_eq!(be32(get(&exprs(&rules[2])[0].1, 2)), 2, "ct status");
        assert_eq!(names(&rules[3]), ["immediate"]);
        assert_eq!(verdict(&rules[3]), libc::NF_DROP as u32);
    }

    #[test]
    fn egress_prefix_redirect_and_accept_rules_match_cidr() {
        let r24 = redirect_prefix_rule("prerouting", [10, 0, 5, 10], 24, 1038, true);
        assert_eq!(names(&r24), ["meta", "cmp", "meta", "cmp", "payload", "bitwise", "cmp", "immediate", "redir"]);
        let e = exprs(&r24);
        assert_eq!(get(&attrs(get(&e[5].1, 4)), 1), &[255, 255, 255, 0]);
        assert_eq!(get(&attrs(get(&e[6].1, 3)), 1), &[10, 0, 5, 0]);

        let r0 = redirect_prefix_rule("output", [0, 0, 0, 0], 0, 1038, false);
        assert_eq!(names(&r0), ["meta", "cmp", "immediate", "redir"], "0.0.0.0/0 needs no payload daddr match");

        let skip = accept_prefix_rule("prerouting", [172, 17, 0, 1], 16, true);
        assert_eq!(names(&skip), ["meta", "cmp", "meta", "cmp", "payload", "bitwise", "cmp", "immediate"]);
        assert_eq!(verdict(&skip), libc::NF_ACCEPT as u32);

        let iq = icmp_queue_prefix_rule("icmp_egress_pre", [10, 0, 0, 0], 8, 1413, true);
        assert_eq!(names(&iq), ["meta", "cmp", "meta", "cmp", "payload", "cmp", "payload", "bitwise", "cmp", "queue"]);
        let ie = exprs(&iq);
        assert_eq!(get(&attrs(get(&ie[3].1, 3)), 1), &[libc::IPPROTO_ICMP as u8]);
        assert_eq!(get(&attrs(get(&ie[5].1, 3)), 1), &[8u8, 0u8], "ICMP Echo Request type=8 code=0");
        assert_eq!(get(&ie[9].1, 1), &1413u16.to_be_bytes(), "queue num");
        assert_eq!(get(&ie[9].1, 3), &1u16.to_be_bytes(), "queue bypass flag");

        let iq0 = icmp_queue_prefix_rule("icmp_egress_out", [0, 0, 0, 0], 0, 1413, false);
        assert_eq!(names(&iq0), ["meta", "cmp", "payload", "cmp", "queue"]);

        let mark = icmp_mark_accept_rule("icmp_egress_out", super::super::icmp_relay::ICMP_REPLY_MARK);
        assert_eq!(names(&mark), ["meta", "cmp", "immediate"]);
        let me = exprs(&mark);
        assert_eq!(be32(get(&me[0].1, 2)), 3, "NFT_META_MARK");
        assert_eq!(get(&attrs(get(&me[1].1, 3)), 1), &super::super::icmp_relay::ICMP_REPLY_MARK.to_ne_bytes());
        assert_eq!(verdict(&mark), libc::NF_ACCEPT as u32);

        let br = build_icmp_bridge_mark_batch(true);
        let br_rule = &br[br.len() - 2];
        assert_eq!(br_rule.buf[16], NFPROTO_BRIDGE);
        assert_eq!(names(br_rule), ["payload", "cmp", "payload", "cmp", "meta", "meta"]);
        let bre = exprs(br_rule);
        assert_eq!(get(&attrs(get(&bre[1].1, 3)), 1), &[0x08, 0x00], "IPv4 ethertype");
        assert_eq!(get(&attrs(get(&bre[3].1, 3)), 1), &[libc::IPPROTO_ICMP as u8], "IPv4 ICMP proto");
        assert_eq!((be32(get(&bre[4].1, 1)), be32(get(&bre[4].1, 2))), (1, 4), "meta load iif => reg 1");
        assert_eq!((be32(get(&bre[5].1, 2)), be32(get(&bre[5].1, 3))), (3, 1), "meta set mark <= reg 1");
    }

    #[test]
    fn foreign_bridges_are_isolated_while_non_bridge_uplinks_pass() {
        let bridges = ["kiri0".to_owned()];
        let foreign = ["docker0".to_owned(), "br-abc".to_owned()];
        for family in [libc::NFPROTO_IPV4 as u8, libc::NFPROTO_IPV6 as u8] {
            let plain = forward_filter_in(family, &bridges, &[], &[], false);
            let guarded = forward_filter_in(family, &bridges, &[], &foreign, false);
            assert_eq!(guarded.len(), plain.len() + foreign.len());
            let start = if family == libc::NFPROTO_IPV4 as u8 { 3 } else { 2 };
            for (g, name) in guarded[start..start + foreign.len()].iter().zip(&foreign) {
                assert_eq!(names(g), ["meta", "cmp", "meta", "cmp", "ct", "bitwise", "cmp", "ct", "bitwise", "cmp", "immediate"]);
                let e = exprs(g);
                assert_eq!(be32(get(&e[0].1, 2)), 6, "iifname");
                assert_eq!((be32(get(&e[1].1, 2)), get(&attrs(get(&e[1].1, 3)), 1)), (0, &b"kiri"[..]));
                assert_eq!(be32(get(&e[2].1, 2)), 7, "oifname");
                let fb = ifname_full(name);
                assert_eq!((be32(get(&e[3].1, 2)), get(&attrs(get(&e[3].1, 3)), 1)), (0, &fb[..]));
                assert_eq!(be32(get(&e[4].1, 2)), 0, "ct state");
                assert_eq!(be32(get(&e[7].1, 2)), 2, "ct status");
                assert_eq!(verdict(g), libc::NF_DROP as u32);
            }
        }
    }

    #[test]
    fn ipv6_masquerade_matches_the_network_by_source() {
        let subnet = [0xfd, 0, 0, 1, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0];
        let r = masq6_rule(subnet, 64);
        assert_eq!(r.buf[16], libc::NFPROTO_IPV6 as u8, "an ip6 table");
        assert_eq!(names(&r), ["payload", "bitwise", "cmp", "meta", "cmp", "masq"]);
        let e = exprs(&r);
        // network header + 8, 16 bytes: ip6 saddr
        assert_eq!((be32(get(&e[0].1, 2)), be32(get(&e[0].1, 3)), be32(get(&e[0].1, 4))), (1, 8, 16));
        let mask = get(&attrs(get(&e[1].1, 4)), 1);
        assert_eq!(mask, &[255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(get(&attrs(get(&e[2].1, 3)), 1), &subnet);
        assert_eq!(be32(get(&e[3].1, 2)), 7, "meta oifname");
        assert_eq!(be32(get(&e[4].1, 2)), 1, "cmp neq");
        let odd = masq6_rule(subnet, 61);
        let e = exprs(&odd);
        assert_eq!(get(&attrs(get(&e[1].1, 4)), 1)[..8], [255, 255, 255, 255, 255, 255, 255, 0xf8]);
        // the IPv6 forward filter is the IPv4 one without the IPv4-only IMDS rule.
        let bridges = ["kiri3".to_owned()];
        let f = forward_filter_in(libc::NFPROTO_IPV6 as u8, &bridges, &[], &[], false);
        assert_eq!(f.len() + 1, forward_filter(&bridges, &[]).len());
        assert!(f[1..].iter().all(|m| !names(m).contains(&"fib".to_owned())), "no nft_fib_ipv6 needed");
        assert!(f.iter().all(|m| m.buf[16] == libc::NFPROTO_IPV6 as u8));
    }

    /// In the VM, a port published on the Mac's loopback: the VM's own TCP
    /// connections to 127.0.0.1 or ::1 on it, in output, go to the host relay.
    #[test]
    fn a_loopback_published_port_redirects_the_vms_own_connections_to_the_relay() {
        let r = loopback_published_rule(5999, 1026);
        assert_eq!(r.buf[16], libc::NFPROTO_IPV4 as u8);
        let top = attrs(&r.buf[20..]);
        assert_eq!(get(&top, 2), b"output\0", "the VM's own connections only, not the bridges'");
        assert_eq!(names(&r), ["meta", "cmp", "payload", "cmp", "payload", "cmp", "immediate", "redir"]);
        let e = exprs(&r);
        assert_eq!(get(&attrs(get(&e[1].1, 3)), 1), &[libc::IPPROTO_TCP as u8]);
        // network header + 16, 4 bytes: daddr, which must be 127.0.0.1
        assert_eq!((be32(get(&e[2].1, 2)), be32(get(&e[2].1, 3)), be32(get(&e[2].1, 4))), (1, 16, 4));
        assert_eq!(get(&attrs(get(&e[3].1, 3)), 1), &LOOPBACK);
        // transport header + 2, 2 bytes: dport
        assert_eq!((be32(get(&e[4].1, 2)), be32(get(&e[4].1, 3)), be32(get(&e[4].1, 4))), (2, 2, 2));
        assert_eq!(get(&attrs(get(&e[5].1, 3)), 1), &5999u16.to_be_bytes());
        assert_eq!(get(&attrs(get(&e[6].1, 2)), 1), &1026u16.to_be_bytes(), "redirected to the relay's port");

        let r6 = loopback_published_rule6(5999, 1026);
        assert_eq!(r6.buf[16], libc::NFPROTO_IPV6 as u8);
        let top6 = attrs(&r6.buf[20..]);
        assert_eq!(get(&top6, 2), b"output\0");
        assert_eq!(names(&r6), ["meta", "cmp", "payload", "cmp", "payload", "cmp", "immediate", "redir"]);
        let e6 = exprs(&r6);
        assert_eq!(get(&attrs(get(&e6[1].1, 3)), 1), &[libc::IPPROTO_TCP as u8]);
        // network header + 24, 16 bytes: ip6 daddr, which must be ::1
        assert_eq!((be32(get(&e6[2].1, 2)), be32(get(&e6[2].1, 3)), be32(get(&e6[2].1, 4))), (1, 24, 16));
        assert_eq!(get(&attrs(get(&e6[3].1, 3)), 1), &LOOPBACK6);
        assert_eq!((be32(get(&e6[4].1, 2)), be32(get(&e6[4].1, 3)), be32(get(&e6[4].1, 4))), (2, 2, 2));
        assert_eq!(get(&attrs(get(&e6[5].1, 3)), 1), &5999u16.to_be_bytes());
        assert_eq!(get(&attrs(get(&e6[6].1, 2)), 1), &1026u16.to_be_bytes());
    }

    #[test]
    fn host_relay_takes_only_redirected_connections() {
        for (r, family) in [(host_relay_guard(1026), libc::NFPROTO_IPV4 as u8), (host_relay_guard6(1026), libc::NFPROTO_IPV6 as u8)] {
            assert_eq!(r.buf[16], family);
            let top = attrs(&r.buf[20..]);
            assert_eq!(get(&top, 2), b"input\0", "guards every incoming interface, loopback included");
            assert_eq!(names(&r), ["meta", "cmp", "payload", "cmp", "ct", "bitwise", "cmp", "immediate"]);
            let e = exprs(&r);
            assert_eq!(get(&attrs(get(&e[1].1, 3)), 1), &[libc::IPPROTO_TCP as u8]);
            // transport header + 2, 2 bytes: dport
            assert_eq!((be32(get(&e[2].1, 2)), be32(get(&e[2].1, 3)), be32(get(&e[2].1, 4))), (2, 2, 2));
            assert_eq!(get(&attrs(get(&e[3].1, 3)), 1), &1026u16.to_be_bytes());
            assert_eq!(be32(get(&e[4].1, 2)), 2, "ct status");
            assert_eq!(get(&attrs(get(&e[5].1, 4)), 1), &CT_STATUS_DNAT.to_ne_bytes());
            assert_eq!(be32(get(&e[6].1, 2)), 0, "== 0");
            assert_eq!(verdict(&r), libc::NF_DROP as u32);
        }
    }

    /// UDP for the host address: a tproxy rule in its own chain on prerouting
    /// at mangle priority (before nat's) takes datagrams from Kiri's bridges
    /// to the host address on any port but DNS's, marks them for the local
    /// route, and accepts; the output redirect takes the VM's own, as the
    /// TCP redirect does.
    #[test]
    fn udp_rules_take_the_host_address_but_dns() {
        let host = [198, 19, 248, 254];
        let r = udp_tproxy_rule(host, 1026);
        assert_eq!(r.buf[16], libc::NFPROTO_IPV4 as u8);
        let top = attrs(&r.buf[20..]);
        assert_eq!(get(&top, 1), b"kiri\0");
        assert_eq!(get(&top, 2), b"host_udp\0");
        assert_eq!(names(&r), ["meta", "cmp", "meta", "cmp", "payload", "cmp", "payload", "cmp", "immediate", "meta", "immediate", "tproxy", "immediate"]);
        let e = exprs(&r);
        // iifname "kiri*", udp, the host address, dport != 53
        assert_eq!(be32(get(&e[0].1, 2)), 6, "meta iifname");
        assert_eq!(get(&attrs(get(&e[1].1, 3)), 1), BRIDGE_PREFIX);
        assert_eq!(get(&attrs(get(&e[3].1, 3)), 1), &[libc::IPPROTO_UDP as u8]);
        assert_eq!(get(&attrs(get(&e[5].1, 3)), 1), &host);
        assert_eq!(be32(get(&e[7].1, 2)), 1, "cmp neq");
        assert_eq!(get(&attrs(get(&e[7].1, 3)), 1), &53u16.to_be_bytes());
        // the mark for the local route: `meta mark set reg 1`, a store into the mark, no load register
        assert_eq!(get(&attrs(get(&e[8].1, 2)), 1), &TPROXY_MARK.to_ne_bytes());
        assert_eq!(be32(get(&e[9].1, NFTA_META_KEY)), NFT_META_MARK);
        assert_eq!(be32(get(&e[9].1, NFTA_META_SREG)), 1, "the register written to the mark");
        assert!(e[9].1.iter().all(|(t, _)| *t != NFTA_META_DREG), "a read of the mark would leave the datagram unmarked");
        // tproxy with the listener's port
        assert_eq!(get(&attrs(get(&e[10].1, 2)), 1), &1026u16.to_be_bytes());
        assert_eq!(be32(get(&e[11].1, 1)), libc::NFPROTO_IPV4 as u32);
        assert_eq!(be32(get(&e[11].1, 3)), 1, "the port register, no address register");
        assert_eq!(verdict(&r), libc::NF_ACCEPT as u32);

        let o = udp_redirect_rule("output", host, 1026);
        assert_eq!(get(&attrs(&o.buf[20..]), 2), b"output\0");
        assert_eq!(names(&o), ["meta", "cmp", "payload", "cmp", "payload", "cmp", "immediate", "redir"]);
        let e = exprs(&o);
        assert_eq!(get(&attrs(get(&e[1].1, 3)), 1), &[libc::IPPROTO_UDP as u8]);
        assert_eq!(get(&attrs(get(&e[5].1, 3)), 1), &53u16.to_be_bytes());
        assert_eq!(be32(get(&e[5].1, 2)), 1, "cmp neq");
        assert_eq!(get(&attrs(get(&e[6].1, 2)), 1), &1026u16.to_be_bytes());
    }

    /// In the VM's table, the chain of the tproxy rule comes before nat's
    /// chains, with an `--internal` bridge exempted at its head as in
    /// `prerouting`; without `tproxy` in the kernel, or on a Linux host,
    /// nothing of UDP for the host address is in the table.
    #[test]
    fn the_vm_table_takes_udp_for_the_host_address_ahead_of_nat() {
        let internal = [InternalBridge { name: "kiri1".into(), gw4: None, gw6: None }];
        for (redirect, host_udp) in [(true, true), (true, false), (false, true)] {
            let batch = build_nat_batch_with(0, [198, 19, 248, 254], 1026, redirect, &[], [0; 4], &["kiri0".to_owned()], &internal, None, 0, &[], &[], None, &[], true, host_udp);
            let msg_ty = |m: &Msg| u16::from_ne_bytes([m.buf[4], m.buf[5]]);
            // A chain names itself, a rule names its chain.
            let chain_of = |m: &Msg| attrs(&m.buf[20..]).into_iter().find(|(t, _)| *t == 2 || *t == 3).map(|(_, d)| nl_str(d));
            let newchain = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN;
            let newrule = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
            let chain = batch.iter().find(|m| msg_ty(m) == newchain && chain_of(m).as_deref() == Some("host_udp"));
            let rules: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == newrule && chain_of(m).as_deref() == Some("host_udp")).collect();
            let tproxied = batch.iter().any(|m| msg_ty(m) == newrule && names(m).contains(&"tproxy".to_owned()));
            assert_eq!(redirect && host_udp, chain.is_some(), "redirect={redirect} host_udp={host_udp}");
            assert_eq!(chain.is_some(), tproxied);
            if let Some(chain) = chain {
                let hook = attrs(get(&attrs(&chain.buf[20..]), 4));
                assert_eq!(be32(get(&hook, 1)), libc::NF_INET_PRE_ROUTING as u32);
                assert_eq!(be32(get(&hook, 2)) as i32, MANGLE_PRIORITY, "before nat's prerouting at -100");
                assert_eq!(get(&attrs(&chain.buf[20..]), 7), b"filter\0");
                assert_eq!(names(rules[0]), ["meta", "cmp", "immediate"], "the internal bridge is exempted first");
                assert_eq!(get(&attrs(get(&exprs(rules[0])[1].1, 3)), 1), &ifname_full("kiri1"));
                assert_eq!(names(rules[1]), ["meta", "cmp", "meta", "cmp", "payload", "cmp", "payload", "cmp", "immediate", "meta", "immediate", "tproxy", "immediate"]);
                assert!(batch.iter().any(|m| msg_ty(m) == newrule && chain_of(m).as_deref() == Some("output") && names(m) == ["meta", "cmp", "payload", "cmp", "payload", "cmp", "immediate", "redir"]));
            }
        }
    }

    /// The policy rule matches UDP datagrams by their whole mark and sends
    /// them to `TPROXY_TABLE`; the route of that table is `local <host>/32` on
    /// `lo`, so unrelated destinations and non-UDP traffic are never steered.
    #[test]
    fn tproxy_routing_is_a_mark_rule_and_a_local_route() {
        assert_ne!(TPROXY_MARK & 0x8000_0000, 0, "high bit avoids colliding with positive Linux ifindex marks");
        let r = tproxy_rule_msg();
        assert_eq!(u16::from_ne_bytes([r.buf[4], r.buf[5]]), libc::RTM_NEWRULE);
        assert_eq!(u16::from_ne_bytes([r.buf[6], r.buf[7]]) & (NLM_F_CREATE | NLM_F_EXCL), NLM_F_CREATE | NLM_F_EXCL, "EXCL: EEXIST tells that the rule is there; a replaced rule becomes a second one");
        let hdr = &r.buf[16..28];
        assert_eq!(hdr[0], libc::AF_INET as u8);
        assert_eq!(hdr[4], RT_TABLE_COMPAT);
        assert_eq!(hdr[7], FR_ACT_TO_TBL);
        let a = attrs(&r.buf[28..]);
        assert_eq!(get(&a, FRA_PRIORITY), &TPROXY_RULE_PREF.to_ne_bytes());
        assert_eq!(get(&a, FRA_FWMARK), &TPROXY_MARK.to_ne_bytes());
        assert_eq!(get(&a, FRA_TABLE), &TPROXY_TABLE.to_ne_bytes());
        assert_eq!(get(&a, FRA_FWMASK), &u32::MAX.to_ne_bytes());
        assert_eq!(FRA_FWMASK, 16, "uapi FRA_FWMASK is 16 (14 is FRA_SUPPRESS_PREFIXLEN)");
        assert_eq!(FRA_IP_PROTO, 22, "uapi FRA_IP_PROTO is 22 (23 is FRA_SPORT_RANGE)");
        assert_eq!(get(&a, FRA_IP_PROTO), &[libc::IPPROTO_UDP as u8]);

        let host = [198, 19, 248, 254];
        let m = tproxy_route_msg(7, host);
        assert_eq!(u16::from_ne_bytes([m.buf[4], m.buf[5]]), RTM_NEWROUTE);
        // family, /32 host route, host scope, local
        assert_eq!((m.buf[16], m.buf[17], m.buf[22], m.buf[23]), (libc::AF_INET as u8, 32, libc::RT_SCOPE_HOST, libc::RTN_LOCAL));
        let a = attrs(&m.buf[28..]);
        assert_eq!(get(&a, RTA_DST), &host);
        assert_eq!(get(&a, RTA_TABLE), &TPROXY_TABLE.to_ne_bytes());
        assert_eq!(get(&a, RTA_OIF), &7u32.to_ne_bytes());
    }

    /// One conntrack entry is asked for by its reply tuple, and its
    /// original destination is read from the kernel's answer.
    #[test]
    fn a_redirected_datagram_is_looked_up_by_its_reply_tuple() {
        let rewritten = ([127, 0, 0, 1], 1026);
        let client = ([172, 18, 0, 2], 40000);
        let req = redirect_request(rewritten, client);
        assert_eq!(u16::from_ne_bytes([req.buf[4], req.buf[5]]), (libc::NFNL_SUBSYS_CTNETLINK as u16) << 8 | IPCTNL_MSG_CT_GET);
        // Msg::new adds NLM_F_REQUEST to any flag set.
        // An exact lookup with its acknowledgement: a dump's tuple filter is not honoured, so a dump answers with every entry.
        assert_eq!((req.buf[16], u16::from_ne_bytes([req.buf[6], req.buf[7]])), (libc::NFPROTO_IPV4 as u8, NLM_F_ACK | NLM_F_REQUEST));
        assert_eq!(u16::from_ne_bytes([req.buf[6], req.buf[7]]) & NLM_F_DUMP, 0);
        let list = |d: &[u8]| attrs(d).into_iter().map(|(t, v)| (t, v.to_vec())).collect::<Vec<_>>();
        let tuple = get(&attrs(&req.buf[20..]), CTA_TUPLE_REPLY);
        assert_eq!(list(attribute(&tuple, CTA_TUPLE_IP).unwrap()), vec![(CTA_IP_V4_SRC, rewritten.0.to_vec()), (CTA_IP_V4_DST, client.0.to_vec())]);
        assert_eq!(list(attribute(&tuple, CTA_TUPLE_PROTO).unwrap()), vec![(CTA_PROTO_NUM, vec![libc::IPPROTO_UDP as u8]), (CTA_PROTO_SRC_PORT, 1026u16.to_be_bytes().to_vec()), (CTA_PROTO_DST_PORT, 40000u16.to_be_bytes().to_vec())]);

        let entry = |orig: Option<([u8; 4], u16)>| {
            let mut m = Msg::new(0, 0);
            m.raw(&nfgen(libc::NFPROTO_IPV4 as u8, 0));
            if let Some((ip, port)) = orig {
                m.nest(CTA_TUPLE_ORIG);
                m.nest(CTA_TUPLE_IP).attr(CTA_IP_V4_DST, &ip).end();
                m.nest(CTA_TUPLE_PROTO).attr(CTA_PROTO_DST_PORT, &port.to_be_bytes()).end();
                m.end();
            }
            // an entry carries more than its tuples (its status among them)
            m.attr_u32(3, 0);
            // As `Netlink::dump` hands it over: after the netlink header.
            m.buf[16..].to_vec()
        };
        assert_eq!(ct_orig_dst(&entry(Some(([198, 19, 248, 254], 2521)))), Some(([198, 19, 248, 254], 2521)));
        assert_eq!(ct_orig_dst(&entry(Some(([127, 0, 0, 1], 53)))), Some(([127, 0, 0, 1], 53)));
        assert_eq!(ct_orig_dst(&entry(None)), None, "no original tuple: not a redirected datagram");
    }

    #[test]
    fn published_dnat_excludes_wsl_host_gateway_when_set() {
        let d = Dnat { udp: false, host_ip: [0; 4], host_port: 8080, to_ip: [172, 17, 0, 2], to_port: 80 };
        let plain = dnat_rule("prerouting", &d, None);
        let wsl = dnat_rule("prerouting", &d, Some([192, 168, 65, 254]));
        assert_eq!(names(&plain), ["fib", "cmp", "payload", "bitwise", "cmp", "meta", "cmp", "payload", "cmp", "immediate", "immediate", "nat"]);
        assert_eq!(names(&wsl), ["fib", "cmp", "payload", "cmp", "bitwise", "cmp", "meta", "cmp", "payload", "cmp", "immediate", "immediate", "nat"]);
        let e = exprs(&wsl);
        assert_eq!(be32(get(&e[3].1, 2)), 1, "cmp neq");
        assert_eq!(get(&attrs(get(&e[3].1, 3)), 1), &[192, 168, 65, 254]);
    }

    #[test]
    fn device_default_route_and_no_uplink_nat_batch() {
        // Fallback default route on lo (`default dev lo scope link src 127.0.0.1`).
        let m = device_default_route_msg(1, Some(LOOPBACK));
        assert_eq!(u16::from_ne_bytes([m.buf[4], m.buf[5]]), RTM_NEWROUTE);
        assert_eq!(m.buf[16], libc::AF_INET as u8);
        assert_eq!(m.buf[17], 0, "dst_len 0 (default route)");
        assert_eq!(m.buf[20], libc::RT_TABLE_MAIN);
        assert_eq!(m.buf[22], libc::RT_SCOPE_LINK);
        assert_eq!(m.buf[23], libc::RTN_UNICAST);
        let a = attrs(&m.buf[28..]); // nlmsghdr (16) + rtmsg (12)
        assert_eq!(get(&a, RTA_OIF), &1u32.to_ne_bytes());
        assert_eq!(get(&a, RTA_PREFSRC), &LOOPBACK);

        // VM NAT table with uplink_index == 0 (no eth0): no postrouting chain/masq,
        // forward drops oifname "lo", egress 0.0.0.0/0 redirects in prerouting+output,
        // loopback published port rule still installed in output.
        let lb = Dnat { udp: false, host_ip: LOOPBACK, host_port: 8080, to_ip: [172, 17, 0, 2], to_port: 80 };
        let batch = build_nat_batch(
            0,
            [198, 19, 248, 254],
            1026,
            true,
            &[lb],
            [0; 4],
            &["kiri0".to_owned()],
            &[],
            None,
            1038,
            &[EgressRule { net: [0, 0, 0, 0], prefix: 0, bypass: false }],
            &[([127, 0, 0, 0], 8)],
            None,
            &[],
            true,
        );
        let msg_ty = |m: &Msg| u16::from_ne_bytes([m.buf[4], m.buf[5]]);
        let newchain = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN;
        let newrule = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
        let chains: Vec<&[u8]> = batch.iter().filter(|m| msg_ty(m) == newchain).map(|m| get(&attrs(&m.buf[20..]), 3)).collect();
        assert!(!chains.contains(&&b"postrouting\0"[..]), "no postrouting chain when uplink_index == 0");
        assert!(chains.contains(&&b"prerouting\0"[..]) && chains.contains(&&b"output\0"[..]) && chains.contains(&&b"forward\0"[..]) && chains.contains(&&b"input\0"[..]));

        let rules: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == newrule).collect();
        assert!(rules.iter().all(|r| !names(r).contains(&"masq".to_owned())), "no masquerade rule without eth0");

        let mut lo_full = [0u8; 16];
        lo_full[..2].copy_from_slice(b"lo");
        let has_lo_drop = rules.iter().any(|r| {
            get(&attrs(&r.buf[20..]), 2) == b"forward\0"
                && names(r) == ["meta", "cmp", "immediate"]
                && be32(get(&exprs(r)[0].1, 2)) == 7
                && get(&attrs(get(&exprs(r)[1].1, 3)), 1) == &lo_full
                && verdict(r) == libc::NF_DROP as u32
        });
        assert!(has_lo_drop, "forward chain must drop packets routed out lo when uplink_index == 0");

        let has_egress_out = rules.iter().any(|r| {
            get(&attrs(&r.buf[20..]), 2) == b"output\0"
                && names(r) == ["meta", "cmp", "immediate", "redir"]
                && get(&attrs(get(&exprs(r)[2].1, 2)), 1) == &1038u16.to_be_bytes()
        });
        assert!(has_egress_out, "output chain must redirect 0.0.0.0/0 TCP to egress port 1038");

        let has_lb_rule = rules.iter().any(|r| {
            get(&attrs(&r.buf[20..]), 2) == b"output\0"
                && names(r) == ["meta", "cmp", "payload", "cmp", "payload", "cmp", "immediate", "redir"]
                && get(&attrs(get(&exprs(r)[5].1, 3)), 1) == &8080u16.to_be_bytes()
        });
        assert!(has_lb_rule, "loopback published port rule must still be installed without eth0");
    }

    #[test]
    fn linux_host_masq_uses_bridge_subnets_and_skips_prerouting_when_forwarding_blocked() {
        let host_addr = crate::linux::net::HOST_ADDR;
        let d = Dnat { udp: false, host_ip: [0; 4], host_port: 8080, to_ip: [172, 17, 0, 2], to_port: 80 };
        let open = build_nat_batch(0, host_addr, 1026, false, &[d], [0; 4], &["kiri0".to_owned()], &[], None, 0, &[], &[], None, &[([172, 17, 0, 0], 16)], true);
        let blocked = build_nat_batch(0, host_addr, 1026, false, &[d], [0; 4], &["kiri0".to_owned()], &[], None, 0, &[], &[], None, &[([172, 17, 0, 0], 16)], false);
        let msg_ty = |m: &Msg| u16::from_ne_bytes([m.buf[4], m.buf[5]]);
        let newrule = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
        let chain_of = |r: &Msg| nl_str(get(&attrs(&r.buf[20..]), 2));

        // Even with uplink_index == 0 (no main-table default route at boot), postrouting
        // masquerades 172.17.0.0/16 outbound and hairpin-masquerades container DNAT (#1352).
        let masqs: Vec<&Msg> = open.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "postrouting").collect();
        assert_eq!(masqs.len(), 2);
        assert_eq!(names(masqs[0]), ["payload", "bitwise", "cmp", "meta", "cmp", "meta", "cmp", "masq"]);
        assert_eq!(names(masqs[1]), ["payload", "bitwise", "cmp", "meta", "cmp", "ct", "bitwise", "cmp", "masq"]);
        let blocked_masqs: Vec<&Msg> = blocked.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "postrouting").collect();
        assert_eq!(blocked_masqs.len(), 1, "no hairpin masq when prerouting DNAT is skipped");
        let e = exprs(masqs[0]);
        assert_eq!((be32(get(&e[0].1, 2)), be32(get(&e[0].1, 3)), be32(get(&e[0].1, 4))), (1, 12, 4));
        assert_eq!(get(&attrs(get(&e[1].1, 4)), 1), &[255, 255, 0, 0]);
        assert_eq!(get(&attrs(get(&e[2].1, 3)), 1), &[172, 17, 0, 0]);
        assert_eq!((be32(get(&e[3].1, 2)), be32(get(&e[4].1, 2)), get(&attrs(get(&e[4].1, 3)), 1)), (7, 1, &b"kiri"[..]));
        let lo = ifname_full("lo");
        assert_eq!((be32(get(&e[5].1, 2)), be32(get(&e[6].1, 2)), get(&attrs(get(&e[6].1, 3)), 1)), (7, 1, &lo[..]));

        // When forwarding is open, prerouting and output both carry DNAT; when blocked, prerouting is skipped.
        assert!(open.iter().any(|m| msg_ty(m) == newrule && chain_of(m) == "prerouting" && names(m).contains(&"nat".to_owned())));
        assert!(!blocked.iter().any(|m| msg_ty(m) == newrule && chain_of(m) == "prerouting" && names(m).contains(&"nat".to_owned())));
        assert!(blocked.iter().any(|m| msg_ty(m) == newrule && chain_of(m) == "output" && names(m).contains(&"nat".to_owned())));

        // input chain blocks both 127.0.0.0/8 (CVE-2020-8558) and 169.254.0.0/16 (IMDS).
        let inputs: Vec<&Msg> = open.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "input").collect();
        assert_eq!(inputs.len(), 2);
        assert_eq!(get(&attrs(get(&exprs(inputs[0])[4].1, 3)), 1), &[127, 0, 0, 0]);
        assert_eq!(get(&attrs(get(&exprs(inputs[1])[4].1, 3)), 1), &[169, 254, 0, 0]);
    }

    #[test]
    fn unconditional_forward_drop_and_default_route_parsers() {
        let make_rule = |userdata: Option<&[u8]>, build_exprs: &dyn Fn(&mut Msg)| -> Vec<u8> {
            let mut m = nft(NFT_MSG_NEWRULE, 0);
            m.attr_str(1, "filter").attr_str(2, "FORWARD");
            m.nest(4);
            build_exprs(&mut m);
            m.end();
            if let Some(ud) = userdata {
                m.attr(7, ud);
            }
            m.buf[16..].to_vec()
        };
        let drop_bare = make_rule(None, &|r| {
            r.nest(1).attr_str(1, "counter").end();
            r.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
        });
        let reject_bare = make_rule(None, &|r| {
            r.nest(1).attr_str(1, "counter").end();
            r.nest(1).attr_str(1, "reject").end();
        });
        let accept_bare = make_rule(None, &|r| {
            r.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_ACCEPT as u32).end().end().end().end();
        });
        let conditional_drop = make_rule(None, &|r| {
            r.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, 7).end().end();
            r.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
        });
        let kiri_tagged = make_rule(Some(b"kiri"), &|r| {
            r.nest(1).attr_str(1, "immediate").nest(2).attr_be32(1, 0).nest(2).nest(2).attr_be32(1, libc::NF_DROP as u32).end().end().end().end();
        });
        assert!(is_unconditional_drop_rule(&drop_bare));
        assert!(is_unconditional_drop_rule(&reject_bare));
        assert!(!is_unconditional_drop_rule(&accept_bare));
        assert!(!is_unconditional_drop_rule(&conditional_drop));
        assert!(!is_unconditional_drop_rule(&kiri_tagged));

        // Default routes across RT_TABLE_MAIN (v4), policy table 52 (Tailscale), AF_INET6, non-default /24, and RTA_MULTIPATH.
        let mut policy_v4 = Msg::new(0, 0);
        let mut rt = [0u8; 12];
        rt[0] = libc::AF_INET as u8;
        rt[4] = 52;
        rt[7] = libc::RTN_UNICAST;
        policy_v4.raw(&rt).attr_u32(RTA_OIF, 17);
        assert_eq!(parse_default_route_ifindices(&policy_v4.buf[16..]), vec![17]);

        let mut v6 = Msg::new(0, 0);
        rt[0] = libc::AF_INET6 as u8;
        rt[4] = libc::RT_TABLE_MAIN;
        v6.raw(&rt).attr_u32(RTA_OIF, 9);
        assert_eq!(parse_default_route_ifindices(&v6.buf[16..]), vec![9]);

        let mut non_default = Msg::new(0, 0);
        rt[0] = libc::AF_INET as u8;
        rt[1] = 24;
        non_default.raw(&rt).attr_u32(RTA_OIF, 5);
        assert!(parse_default_route_ifindices(&non_default.buf[16..]).is_empty());

        let mut mp = Msg::new(0, 0);
        rt[1] = 0;
        mp.raw(&rt);
        let mut mp_buf = Vec::new();
        for idx in [3i32, 4i32] {
            mp_buf.extend_from_slice(&8u16.to_ne_bytes());
            mp_buf.extend_from_slice(&[0, 0]);
            mp_buf.extend_from_slice(&idx.to_ne_bytes());
        }
        mp.attr(9, &mp_buf);
        assert_eq!(parse_default_route_ifindices(&mp.buf[16..]), vec![3, 4]);
    }

    /// `enable_icc=false` (#213): the host-side veth, found by name, gets
    /// the bridge's port attribute `isolated` set, as
    /// `ip link set dev kv1 type bridge_slave isolated on` sends it.
    #[test]
    fn isolate_port_marks_the_veth_an_isolated_bridge_port() {
        let m = isolate_port_msg("kv1");
        assert_eq!(u16::from_ne_bytes([m.buf[4], m.buf[5]]), RTM_NEWLINK);
        let top = attrs(&m.buf[32..]);
        assert_eq!(get(&top, IFLA_IFNAME), b"kv1\0");
        let info = attrs(get(&top, IFLA_LINKINFO));
        assert_eq!(get(&info, IFLA_INFO_SLAVE_KIND), b"bridge\0");
        assert_eq!(attrs(get(&info, IFLA_INFO_SLAVE_DATA)), vec![(IFLA_BRPORT_ISOLATED, &[1u8][..])]);
    }

    /// `--internal` networks (#1010, #1013):
    /// 1. `prerouting` accepts `iifname == b` ahead of `HOST_ADDR`, `WSL_HOST_ADDR`,
    ///    `dnat`, and `EGRESS_ROUTES` redirects in both VM and Linux-host modes.
    /// 2. `forward` drops `iifname == b && oifname != b` and `oifname == b && iifname != b`
    ///    at the very top for IPv4 and IPv6 (even when non-internal `subnets` is empty).
    /// 3. `input` allows `gw4` on plain internal (`ip daddr != gw4 -> drop`), drops all
    ///    IPv4 on `gateway_mode_ipv4=isolated` (`gw4 = None`), and for IPv6 allows NDP
    ///    (133..=136) + `gw6` while dropping all IPv6 when `gw6 = None`.
    #[test]
    fn internal_bridges_are_isolated_in_prerouting_forward_and_input_for_ipv4_and_ipv6() {
        let gw4 = [172, 18, 0, 1];
        let gw6 = [0xfd, 0, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let internal = vec![
            InternalBridge { name: "kiri1".into(), gw4: Some(gw4), gw6: Some(gw6) },
            InternalBridge { name: "kiri2".into(), gw4: None, gw6: None },
        ];
        let bridges = vec!["kiri0".into(), "kiri1".into(), "kiri2".into()];
        let d = Dnat { udp: false, host_ip: [0; 4], host_port: 8080, to_ip: [172, 17, 0, 2], to_port: 80 };
        let msg_ty = |m: &Msg| u16::from_ne_bytes([m.buf[4], m.buf[5]]);
        let newrule = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
        let chain_of = |r: &Msg| nl_str(get(&attrs(&r.buf[20..]), 2));

        for redirect in [false, true] {
            let batch = build_nat_batch(
                2,
                [198, 19, 248, 254],
                1026,
                redirect,
                &[d],
                [192, 168, 64, 1],
                &bridges,
                &internal,
                None,
                1038,
                &[EgressRule { net: [0, 0, 0, 0], prefix: 0, bypass: false }],
                &[([127, 0, 0, 0], 8)],
                (!redirect).then_some([192, 168, 65, 254]),
                &[([172, 17, 0, 0], 16)],
                true,
            );
            let pre_rules: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "prerouting").collect();
            assert!(pre_rules.len() >= 4, "redirect={redirect}");
            for (rule, name) in pre_rules[..2].iter().zip(["kiri1", "kiri2"]) {
                assert_eq!(names(rule), ["meta", "cmp", "immediate"], "redirect={redirect} {name}");
                let e = exprs(rule);
                assert_eq!(be32(get(&e[0].1, 2)), 6, "meta iifname");
                assert_eq!((be32(get(&e[1].1, 2)), get(&attrs(get(&e[1].1, 3)), 1)), (0, &ifname_full(name)[..]));
                assert_eq!(verdict(rule), libc::NF_ACCEPT as u32);
            }
            assert!(pre_rules[2..].iter().any(|r| names(r).contains(&"redir".to_owned())), "redirects come strictly after internal early accepts");

            let fwd_rules: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "forward").collect();
            for (idx, name) in [(0usize, "kiri1"), (2usize, "kiri2")] {
                let full = ifname_full(name);
                let out_drop = exprs(fwd_rules[idx]);
                assert_eq!((be32(get(&out_drop[0].1, 2)), be32(get(&out_drop[1].1, 2)), get(&attrs(get(&out_drop[1].1, 3)), 1)), (6, 0, &full[..]));
                assert_eq!((be32(get(&out_drop[2].1, 2)), be32(get(&out_drop[3].1, 2)), get(&attrs(get(&out_drop[3].1, 3)), 1)), (7, 1, &full[..]));
                assert_eq!(verdict(fwd_rules[idx]), libc::NF_DROP as u32);

                let in_drop = exprs(fwd_rules[idx + 1]);
                assert_eq!((be32(get(&in_drop[0].1, 2)), be32(get(&in_drop[1].1, 2)), get(&attrs(get(&in_drop[1].1, 3)), 1)), (7, 0, &full[..]));
                assert_eq!((be32(get(&in_drop[2].1, 2)), be32(get(&in_drop[3].1, 2)), get(&attrs(get(&in_drop[3].1, 3)), 1)), (6, 1, &full[..]));
                assert_eq!(verdict(fwd_rules[idx + 1]), libc::NF_DROP as u32);
            }

            let in_rules: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "input").collect();
            let plain_in = in_rules[2];
            assert_eq!(names(plain_in), ["meta", "cmp", "payload", "cmp", "ct", "bitwise", "cmp", "immediate"]);
            let pe = exprs(plain_in);
            assert_eq!(get(&attrs(get(&pe[1].1, 3)), 1), &ifname_full("kiri1"));
            assert_eq!((be32(get(&pe[3].1, 2)), get(&attrs(get(&pe[3].1, 3)), 1)), (1, &gw4[..]), "ip daddr != gw4");
            assert_eq!(verdict(plain_in), libc::NF_DROP as u32);

            let iso_in = in_rules[3];
            assert_eq!(names(iso_in), ["meta", "cmp", "immediate"], "no_gateway4 drops all IPv4 input from kiri2");
            assert_eq!(get(&attrs(get(&exprs(iso_in)[1].1, 3)), 1), &ifname_full("kiri2"));
            assert_eq!(verdict(iso_in), libc::NF_DROP as u32);
        }

        let v6_batch = build_nat6_batch(&[], &["kiri1".into()], &internal, 1026, false, &[]);
        let newchain = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN;
        let v6_chains: Vec<&[u8]> = v6_batch.iter().filter(|m| msg_ty(m) == newchain).map(|m| get(&attrs(&m.buf[20..]), 3)).collect();
        assert!(!v6_chains.contains(&&b"postrouting\0"[..]), "internal IPv6 subnets are never masqueraded");
        assert!(v6_chains.contains(&&b"forward\0"[..]) && v6_chains.contains(&&b"input\0"[..]));

        let v6_fwd: Vec<&Msg> = v6_batch.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "forward").collect();
        assert!(v6_fwd.len() >= 4);
        assert_eq!(verdict(v6_fwd[0]), libc::NF_DROP as u32);
        assert_eq!(verdict(v6_fwd[1]), libc::NF_DROP as u32);

        let v6_in: Vec<&Msg> = v6_batch.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "input").collect();
        assert_eq!(v6_in.len(), 3, "kiri1: NDP accept + ip6 daddr != gw6 drop; kiri2: unconditional drop");
        assert_eq!(verdict(v6_in[0]), libc::NF_ACCEPT as u32, "NDP 133..=136 accepted on kiri1");
        let ndp_e = exprs(v6_in[0]);
        assert_eq!(get(&attrs(get(&ndp_e[3].1, 3)), 1), &[libc::IPPROTO_ICMPV6 as u8]);
        assert_eq!((be32(get(&ndp_e[5].1, 2)), get(&attrs(get(&ndp_e[5].1, 3)), 1)), (5, &[133u8][..]));
        assert_eq!((be32(get(&ndp_e[6].1, 2)), get(&attrs(get(&ndp_e[6].1, 3)), 1)), (3, &[136u8][..]));

        let gw6_e = exprs(v6_in[1]);
        assert_eq!((be32(get(&gw6_e[3].1, 2)), get(&attrs(get(&gw6_e[3].1, 3)), 1)), (1, &gw6[..]), "ip6 daddr != gw6");
        assert_eq!(verdict(v6_in[1]), libc::NF_DROP as u32);

        assert_eq!(names(v6_in[2]), ["meta", "cmp", "immediate"], "v4-only internal bridge drops all IPv6 input");
        assert_eq!(verdict(v6_in[2]), libc::NF_DROP as u32);
    }

    /// Native `nf_tables` `filter` sync (#761, #1100):
    /// 1. Encodes `KIRI_RULE_COMMENT` as `NFTNL_UDATA_RULE_COMMENT = 0, len = 5, "kiri\0"`.
    /// 2. Extracts `NFTA_RULE_HANDLE` from both `NFTA_RULE_USERDATA` and legacy `xt_comment`
    ///    matches while ignoring rules commented with `"kiri-other"` or uncommented rules.
    /// 3. Deletes stale handles across `FORWARD`, `DOCKER-USER`, and `INPUT`, and prepends
    ///    new rules without `NLM_F_APPEND` in reverse order so `[out, replies, into]` and
    ///    `[udp 53, tcp 53]` sit at the head of their chains for IPv4 and IPv6.
    #[test]
    fn filter_sync_batch_encodes_udata_comment_deletes_handles_and_prepends_in_order() {
        assert_eq!(KIRI_RULE_COMMENT, &[0, 5, b'k', b'i', b'r', b'i', 0]);
        assert!(udata_has_kiri_comment(KIRI_RULE_COMMENT));
        assert!(!udata_has_kiri_comment(&[0, 10, b'k', b'i', b'r', b'i', b'-', b'u', b's', b'e', b'r', 0]));

        let mut udata_rule = nft(NFT_MSG_NEWRULE, 0);
        udata_rule.attr_str(1, "filter").attr_str(2, "DOCKER-USER").attr(3, &42u64.to_be_bytes());
        udata_rule.nest(4).nest(1).attr_str(1, "counter").end().end();
        udata_rule.attr(7, KIRI_RULE_COMMENT);
        assert_eq!(kiri_rule_handle(&udata_rule.buf[16..]), Some(42));

        let mut xt_info = [0u8; 32];
        xt_info[..5].copy_from_slice(b"kiri\0");
        let mut xt_rule = nft(NFT_MSG_NEWRULE, 0);
        xt_rule.attr_str(1, "filter").attr_str(2, "FORWARD").attr(3, &99u64.to_be_bytes());
        xt_rule.nest(4).nest(1).attr_str(1, "match").nest(2).attr_str(1, "comment").attr_be32(2, 0).attr(3, &xt_info).end().end().end();
        assert_eq!(kiri_rule_handle(&xt_rule.buf[16..]), Some(99));

        let mut foreign_rule = nft(NFT_MSG_NEWRULE, 0);
        foreign_rule.attr_str(1, "filter").attr_str(2, "DOCKER-USER").attr(3, &7u64.to_be_bytes());
        foreign_rule.nest(4).nest(1).attr_str(1, "counter").end().end();
        foreign_rule.attr(7, &[0, 11, b'k', b'i', b'r', b'i', b'-', b'o', b't', b'h', b'e', b'r', 0]);
        assert_eq!(kiri_rule_handle(&foreign_rule.buf[16..]), None);

        assert!(build_filter_sync_batch(libc::NFPROTO_IPV4 as u8, &[], None, false, None).is_empty());

        for (family, mirror_port, want_adds) in [(libc::NFPROTO_IPV4 as u8, Some(47_391u16), 6usize), (libc::NFPROTO_IPV6 as u8, None, 5usize)] {
            let existing = [("FORWARD", 11u64), ("INPUT", 22u64)];
            let batch = build_filter_sync_batch(family, &existing, Some("DOCKER-USER"), true, mirror_port);
            let msg_ty = |m: &Msg| u16::from_ne_bytes([m.buf[4], m.buf[5]]);
            let msg_flags = |m: &Msg| u16::from_ne_bytes([m.buf[6], m.buf[7]]);
            let delrule = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELRULE;
            let newrule = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;

            assert_eq!(msg_ty(&batch[0]), NFNL_MSG_BATCH_BEGIN);
            assert_eq!(msg_ty(batch.last().unwrap()), NFNL_MSG_BATCH_END);

            let dels: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == delrule).collect();
            assert_eq!(dels.len(), 2);
            assert_eq!(get(&attrs(&dels[0].buf[20..]), 2), b"FORWARD\0");
            assert_eq!(get(&attrs(&dels[0].buf[20..]), 3), &11u64.to_be_bytes());
            assert_eq!(get(&attrs(&dels[1].buf[20..]), 2), b"INPUT\0");
            assert_eq!(get(&attrs(&dels[1].buf[20..]), 3), &22u64.to_be_bytes());

            let adds: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == newrule).collect();
            assert_eq!(adds.len(), want_adds);
            for r in &adds {
                assert_eq!(r.buf[16], family);
                assert_eq!(msg_flags(r) & 0x800, 0, "must omit NLM_F_APPEND so rules insert at the head of the chain");
                let top = attrs(&r.buf[20..]);
                assert_eq!(get(&top, 1), b"filter\0");
                assert_eq!(get(&top, 7), KIRI_RULE_COMMENT);
            }
            // Forward rules are emitted [into, replies, out] so head-insertion leaves [out, replies, into].
            assert_eq!(get(&attrs(&adds[0].buf[20..]), 2), b"DOCKER-USER\0");
            assert_eq!(get(&attrs(&adds[1].buf[20..]), 2), b"DOCKER-USER\0");
            assert_eq!(get(&attrs(&adds[2].buf[20..]), 2), b"DOCKER-USER\0");
            // INPUT rules are emitted [tcp mirror_port?, tcp 53, udp 53] so head-insertion leaves [udp 53, tcp 53, tcp mirror_port?].
            for r in &adds[3..] {
                assert_eq!(get(&attrs(&r.buf[20..]), 2), b"INPUT\0");
            }
            if let Some(port) = mirror_port {
                assert!(adds[3].buf.windows(2).any(|w| w == port.to_be_bytes()), "IPv4 INPUT rule must encode mirror port {port}");
            }
        }
    }

    #[test]
    fn egress_bypass_rules_emit_accept_before_broader_redirects_in_prerouting_and_output() {
        let egress = [
            EgressRule { net: [10, 0, 1, 200], prefix: 32, bypass: false },
            EgressRule { net: [10, 0, 1, 0], prefix: 24, bypass: true },
            EgressRule { net: [10, 0, 0, 0], prefix: 12, bypass: false },
        ];
        let batch = build_nat_batch(
            2,
            [198, 19, 248, 254],
            1026,
            true,
            &[],
            [192, 168, 64, 1],
            &["kiri0".into()],
            &[],
            None,
            1038,
            &egress,
            &[([127, 0, 0, 0], 8)],
            None,
            &[],
            true,
        );
        let msg_ty = |m: &Msg| u16::from_ne_bytes([m.buf[4], m.buf[5]]);
        let newrule = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
        let chain_of = |r: &Msg| nl_str(get(&attrs(&r.buf[20..]), 2));
        for chain in ["prerouting", "output"] {
            let tail: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == chain).collect();
            let last3 = &tail[tail.len() - 3..];
            assert!(names(last3[0]).contains(&"redir".to_owned()), "{chain}: /32 tunnel route redirects first");
            assert_eq!(verdict(last3[1]), libc::NF_ACCEPT as u32, "{chain}: /24 LAN bypass accepts second");
            assert!(names(last3[2]).contains(&"redir".to_owned()), "{chain}: /12 tunnel route redirects third");
        }
        for chain in ["icmp_egress_pre", "icmp_egress_out"] {
            let tail: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == chain).collect();
            let last3 = &tail[tail.len() - 3..];
            assert!(names(last3[0]).contains(&"queue".to_owned()), "{chain}: /32 tunnel route queues first");
            assert_eq!(verdict(last3[1]), libc::NF_ACCEPT as u32, "{chain}: /24 LAN bypass accepts second");
            assert!(names(last3[2]).contains(&"queue".to_owned()), "{chain}: /12 tunnel route queues third");
        }
    }

    #[test]
    fn netlink_open_enlarges_rcvbuf_enables_cap_ack_and_retries_enobufs_dump() {
        // 1. Live netlink socket sets enlarged SO_RCVBUF and NETLINK_CAP_ACK = 1.
        let nl = Netlink::open(libc::NETLINK_ROUTE).expect("open NETLINK_ROUTE");
        let mut rcvbuf: libc::c_int = 0;
        let mut optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: reading integer socket options from our own netlink descriptor.
        let rc_buf = unsafe {
            libc::getsockopt(nl.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, (&mut rcvbuf as *mut libc::c_int).cast(), &mut optlen)
        };
        assert_eq!(rc_buf, 0);
        assert!(rcvbuf > 0, "expected positive SO_RCVBUF, got {rcvbuf}");
        // SAFETY: geteuid cannot fail; as root (`CAP_NET_ADMIN`) `SO_RCVBUFFORCE` sets >= 8 MiB.
        if unsafe { libc::geteuid() } == 0 {
            assert!(rcvbuf >= DEFAULT_NETLINK_RCVBUF, "expected SO_RCVBUF >= {DEFAULT_NETLINK_RCVBUF}, got {rcvbuf}");
        }

        let mut cap_ack: libc::c_int = 0;
        optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: reading NETLINK_CAP_ACK from our own netlink descriptor.
        let rc_ack = unsafe {
            libc::getsockopt(nl.fd.as_raw_fd(), SOL_NETLINK, NETLINK_CAP_ACK, (&mut cap_ack as *mut libc::c_int).cast(), &mut optlen)
        };
        assert_eq!(rc_ack, 0);
        assert_eq!(cap_ack, 1, "NETLINK_CAP_ACK must be enabled");

        // 2. `drain_nonblocking` drains queued datagrams without blocking when empty.
        let mut pair = [0; 2];
        // SAFETY: creating a local AF_UNIX datagram socketpair for non-blocking drain verification.
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors are freshly created and owned here.
        let (rx_sock, tx_sock) = unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };
        for pkt in [b"stale-1".as_slice(), b"stale-2".as_slice()] {
            // SAFETY: sending owned slice on our datagram socketpair.
            assert_eq!(unsafe { libc::send(tx_sock.as_raw_fd(), pkt.as_ptr().cast(), pkt.len(), 0) }, pkt.len() as isize);
        }
        let mut scratch = [0u8; 64];
        drain_nonblocking(rx_sock.as_raw_fd(), &mut scratch);
        // SAFETY: non-blocking check that queue is now empty.
        assert_eq!(unsafe { libc::recv(rx_sock.as_raw_fd(), scratch.as_mut_ptr().cast(), scratch.len(), libc::MSG_DONTWAIT) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EAGAIN));

        // 3. `dump_with` retries once on ENOBUFS with a fresh sequence number and never
        // delivers partial items from the aborted first attempt to `each`.
        let nlmsg = |ty: u16, seq: u32, payload: &[u8]| -> Vec<u8> {
            let len = 16 + payload.len();
            let mut m = Vec::with_capacity((len + 3) & !3);
            m.extend_from_slice(&(len as u32).to_ne_bytes());
            m.extend_from_slice(&ty.to_ne_bytes());
            m.extend_from_slice(&0u16.to_ne_bytes());
            m.extend_from_slice(&seq.to_ne_bytes());
            m.extend_from_slice(&0u32.to_ne_bytes());
            m.extend_from_slice(payload);
            pad(&mut m);
            m
        };

        let mut next_seq = 1u32;
        let mut req = Msg::new(libc::RTM_GETROUTE, 0x300);
        req.raw(&[0u8; 12]);
        let mut sent_seqs = Vec::new();
        let mut retries = 0usize;
        let mut step = 0usize;
        let mut seen: Vec<Vec<u8>> = Vec::new();

        dump_with(
            &mut next_seq,
            &mut req,
            |out| {
                sent_seqs.push(u32::from_ne_bytes(out[8..12].try_into().unwrap()));
                Ok(())
            },
            |buf| {
                let cur = step;
                step += 1;
                let frame = match cur {
                    // Attempt 0 (seq 1): yields a partial item, then overflows with ENOBUFS.
                    0 => nlmsg(24, 1, b"partial-from-seq1"),
                    1 => return Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
                    // Attempt 1 (seq 2): stray seq 1 frame is ignored; seq 2 items + NLMSG_DONE succeed.
                    2 => {
                        let mut batch = nlmsg(24, 1, b"stale-seq1");
                        batch.extend_from_slice(&nlmsg(24, 2, b"item-a"));
                        batch.extend_from_slice(&nlmsg(24, 2, b"item-b"));
                        batch
                    }
                    3 => nlmsg(NLMSG_DONE, 2, &[0, 0, 0, 0]),
                    _ => unreachable!(),
                };
                buf[..frame.len()].copy_from_slice(&frame);
                Ok(frame.len())
            },
            |_| retries += 1,
            |p| seen.push(p.to_vec()),
        )
        .expect("dump succeeds after single ENOBUFS retry");

        assert_eq!(sent_seqs, vec![1, 2], "retry must re-send dump with a fresh sequence number");
        assert_eq!(next_seq, 3);
        assert_eq!(retries, 1);
        assert_eq!(
            seen,
            vec![b"item-a".to_vec(), b"item-b".to_vec()],
            "`each` must receive only complete retry items and never partial attempt-0 items"
        );

        // 4. Persistent ENOBUFS on the retry surfaces a clear `netlink recv:` error.
        let mut next_seq = 10u32;
        let err = dump_with(
            &mut next_seq,
            &mut req,
            |_| Ok(()),
            |_| Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
            |_| {},
            |_| panic!("each must not be called when dump fails"),
        )
        .unwrap_err();
        assert!(err.to_string().starts_with("netlink recv:"), "got {err}");
    }

    #[test]
    fn netlink_sndbuf_and_large_egress_batch_and_error_drain() {
        // 1. Live netlink socket sets enlarged SO_SNDBUF (>= 8 MiB under root via SO_SNDBUFFORCE).
        let nl = Netlink::open(libc::NETLINK_ROUTE).expect("open NETLINK_ROUTE");
        let mut sndbuf: libc::c_int = 0;
        let mut optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: reading integer socket options from our own netlink descriptor.
        let rc = unsafe {
            libc::getsockopt(nl.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, (&mut sndbuf as *mut libc::c_int).cast(), &mut optlen)
        };
        assert_eq!(rc, 0);
        assert!(sndbuf > 0, "expected positive SO_SNDBUF, got {sndbuf}");
        if unsafe { libc::geteuid() } == 0 {
            assert!(sndbuf >= DEFAULT_NETLINK_RCVBUF, "expected SO_SNDBUF >= {DEFAULT_NETLINK_RCVBUF}, got {sndbuf}");
        }

        // 2. `request_with` drains unread trailing ACKs when an earlier message returns non-zero
        // NLMSG_ERROR or when `recv` errors, so persistent Netlink sockets stay synchronised.
        let nlerr = |seq: u32, code: i32| -> Vec<u8> {
            let mut m = Vec::with_capacity(20);
            m.extend_from_slice(&20u32.to_ne_bytes());
            m.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
            m.extend_from_slice(&0u16.to_ne_bytes());
            m.extend_from_slice(&seq.to_ne_bytes());
            m.extend_from_slice(&0u32.to_ne_bytes());
            m.extend_from_slice(&code.to_ne_bytes());
            m
        };

        let mut pair = [0; 2];
        // SAFETY: creating a local AF_UNIX datagram socketpair to verify error-path queue draining.
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors are freshly created and owned here.
        let (rx_sock, tx_sock) = unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };
        for frame in [nlerr(1, -libc::ENOENT), nlerr(2, 0), nlerr(3, 0)] {
            // SAFETY: sending owned slice on our datagram socketpair.
            assert_eq!(unsafe { libc::send(tx_sock.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) }, frame.len() as isize);
        }
        let mut seq = 1u32;
        let mut buf = vec![0u8; 4096];
        let m1 = Msg::new(RTM_NEWLINK, NLM_F_ACK);
        let m2 = Msg::new(RTM_NEWLINK, NLM_F_ACK);
        let m3 = Msg::new(RTM_NEWLINK, NLM_F_ACK);
        let err = request_with(
            &mut seq,
            &mut buf,
            &mut [m1, m2, m3],
            |_| Ok(()),
            |b| recv_dgram(rx_sock.as_raw_fd(), b),
            |b| drain_nonblocking(rx_sock.as_raw_fd(), b),
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        assert_eq!(seq, 4);
        // Trailing seq 2 and seq 3 ACKs were drained, so the next request (seq 4) reads its own ACK.
        let ack4 = nlerr(4, 0);
        // SAFETY: sending owned slice on our datagram socketpair.
        assert_eq!(unsafe { libc::send(tx_sock.as_raw_fd(), ack4.as_ptr().cast(), ack4.len(), 0) }, ack4.len() as isize);
        let m4 = Msg::new(RTM_NEWLINK, NLM_F_ACK);
        request_with(
            &mut seq,
            &mut buf,
            &mut [m4],
            |_| Ok(()),
            |b| recv_dgram(rx_sock.as_raw_fd(), b),
            |b| drain_nonblocking(rx_sock.as_raw_fd(), b),
        )
        .expect("next request on persistent socket must succeed cleanly after drain");

        // 3. Root kernel verification (#1158): 600 IPv4 egress CIDRs (> 390 KiB batch, exceeding
        // default wmem_default = 212,992 bytes) succeed atomically in an isolated netns.
        if unsafe { libc::geteuid() } == 0 {
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                unsafe {
                    if libc::unshare(libc::CLONE_NEWNET) != 0 {
                        libc::_exit(2);
                    }
                }
                let routes: Vec<EgressRule> = (0..600u16)
                    .map(|i| EgressRule {
                        net: [10, (i >> 8) as u8, (i & 0xff) as u8, 0],
                        prefix: 24,
                        bypass: i % 10 == 0,
                    })
                    .collect();
                let batch = build_nat_batch(
                    1,
                    [198, 19, 248, 254],
                    1026,
                    true,
                    &[],
                    [192, 168, 64, 1],
                    &["kiri0".to_owned()],
                    &[],
                    None,
                    1038,
                    &routes,
                    &[([127, 0, 0, 0], 8), ([172, 17, 0, 0], 16)],
                    None,
                    &[],
                    true,
                );
                let total_bytes: usize = batch.iter().map(|m| m.buf.len()).sum();
                assert!(total_bytes > 350_000, "600-CIDR batch must exceed 212 KiB wmem_default, got {total_bytes}");
                if let Err(e) = install_nat_full(
                    1,
                    [198, 19, 248, 254],
                    1026,
                    true,
                    &[],
                    [192, 168, 64, 1],
                    &["kiri0".to_owned()],
                    &[],
                    None,
                    1038,
                    &routes,
                    &[([127, 0, 0, 0], 8), ([172, 17, 0, 0], 16)],
                    None,
                    &[],
                    true,
                ) {
                    eprintln!("600-CIDR install_nat_full failed: {e}");
                    unsafe { libc::_exit(3) };
                }
                unsafe { libc::_exit(0) };
            }
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "600-CIDR child failed: {status:#x}");
        }
    }

    #[test]
    fn vm_wildcard_published_port_installs_bridge_dnat_and_hairpin_masq_while_loopback_stays_output_only() {
        let host_addr = [198, 19, 248, 254];
        let wild = Dnat { udp: false, host_ip: [0; 4], host_port: 18080, to_ip: [172, 18, 0, 2], to_port: 8080 };
        let lb = Dnat { udp: false, host_ip: LOOPBACK, host_port: 18081, to_ip: [172, 18, 0, 2], to_port: 8080 };

        // Even with uplink_index == 0 (shared NAT off), wildcard published ports
        // get prerouting bridge DNAT + postrouting DNAT masquerade + output
        // loopback redirect (IPv4 and IPv6), while loopback-only ports stay
        // output-only (#1352).
        let batch = build_nat_batch(
            0,
            host_addr,
            1026,
            true,
            &[wild, lb],
            [0; 4],
            &["kiri0".to_owned()],
            &[],
            None,
            1038,
            &[EgressRule { net: [0, 0, 0, 0], prefix: 0, bypass: false }],
            &[([127, 0, 0, 0], 8)],
            None,
            &[],
            true,
        );
        let msg_ty = |m: &Msg| u16::from_ne_bytes([m.buf[4], m.buf[5]]);
        let newrule = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE;
        let chain_of = |r: &Msg| nl_str(get(&attrs(&r.buf[20..]), 2));
        let rules: Vec<&Msg> = batch.iter().filter(|m| msg_ty(m) == newrule).collect();

        let pre_dnats: Vec<&Msg> = rules
            .iter()
            .copied()
            .filter(|r| chain_of(r) == "prerouting" && names(r).contains(&"nat".to_owned()))
            .collect();
        assert_eq!(pre_dnats.len(), 1, "only wildcard port gets prerouting bridge DNAT");
        let pre_exprs = exprs(pre_dnats[0]);
        assert_eq!(names(pre_dnats[0]), ["meta", "cmp", "fib", "cmp", "payload", "cmp", "bitwise", "cmp", "meta", "cmp", "payload", "cmp", "immediate", "immediate", "nat"]);
        assert_eq!((be32(get(&pre_exprs[0].1, 2)), get(&attrs(get(&pre_exprs[1].1, 3)), 1)), (6, &b"kiri"[..]), "restricted to iifname kiri*");
        assert_eq!(get(&attrs(get(&pre_exprs[5].1, 3)), 1), &host_addr, "excludes host.docker.internal");
        assert_eq!(get(&attrs(get(&pre_exprs[11].1, 3)), 1), &18080u16.to_be_bytes());

        // Wildcard prerouting DNAT must precede the 0.0.0.0/0 egress redirect.
        let pre_all: Vec<&Msg> = rules.iter().copied().filter(|r| chain_of(r) == "prerouting").collect();
        let dnat_pos = pre_all.iter().position(|r| names(r).contains(&"nat".to_owned())).unwrap();
        let egress_pos = pre_all.iter().position(|r| names(r).contains(&"redir".to_owned()) && r.buf.windows(2).any(|w| w == 1038u16.to_be_bytes())).unwrap();
        assert!(dnat_pos < egress_pos, "bridge DNAT must run before egress redirect");

        // Postrouting has bridge_dnat_masq_rule (`oifname "kiri*" ct status & dnat != 0 masq`).
        let post_masqs: Vec<&Msg> = rules.iter().copied().filter(|r| chain_of(r) == "postrouting").collect();
        assert_eq!(post_masqs.len(), 1);
        assert_eq!(names(post_masqs[0]), ["meta", "cmp", "ct", "bitwise", "cmp", "masq"]);

        // Both wildcard and loopback-only get IPv4 and IPv6 output loopback redirects.
        let out_ports: Vec<u16> = rules
            .iter()
            .filter(|r| {
                chain_of(r) == "output"
                    && names(r) == ["meta", "cmp", "payload", "cmp", "payload", "cmp", "immediate", "redir"]
                    && get(&attrs(get(&exprs(r)[3].1, 3)), 1) == [127, 0, 0, 1]
            })
            .map(|r| u16::from_be_bytes(get(&attrs(get(&exprs(r)[5].1, 3)), 1).try_into().unwrap()))
            .collect();
        assert_eq!(out_ports, vec![18080, 18081]);

        let batch6 = build_nat6_batch(&[], &["kiri0".to_owned()], &[], 1026, true, &[wild, lb]);
        let out6_ports: Vec<u16> = batch6
            .iter()
            .filter(|m| msg_ty(m) == newrule && chain_of(m) == "output")
            .map(|r| u16::from_be_bytes(get(&attrs(get(&exprs(r)[5].1, 3)), 1).try_into().unwrap()))
            .collect();
        assert_eq!(out6_ports, vec![18080, 18081], "IPv6 ::1 loopback redirect covers both wildcard and 127.0.0.1");

        // Hairpin bridge port message sets IFLA_BRPORT_MODE = 1.
        let hp = hairpin_port_msg("kv1");
        let top = attrs(&hp.buf[32..]);
        let info = attrs(get(&top, IFLA_LINKINFO));
        assert_eq!(attrs(get(&info, IFLA_INFO_SLAVE_DATA)), vec![(IFLA_BRPORT_MODE, &[1u8][..])]);

        // Wildcard TCP/53 must NOT install prerouting bridge DNAT so Kiri's
        // embedded TCP/UDP DNS on bridge gateways is never intercepted (#1352),
        // while still keeping the output loopback redirect for `--network host`.
        let dns53 = Dnat { udp: false, host_ip: [0; 4], host_port: 53, to_ip: [172, 18, 0, 2], to_port: 53 };
        let b53 = build_nat_batch(0, host_addr, 1026, true, &[dns53], [0; 4], &["kiri0".into()], &[], None, 1038, &[], &[], None, &[], true);
        assert!(
            !b53.iter().any(|m| msg_ty(m) == newrule && chain_of(m) == "prerouting" && names(m).contains(&"nat".to_owned())),
            "wildcard TCP/53 must never install bridge prerouting DNAT"
        );
        assert!(
            b53.iter().any(|m| msg_ty(m) == newrule && chain_of(m) == "output" && m.buf.windows(2).any(|w| w == 53u16.to_be_bytes())),
            "wildcard TCP/53 still keeps output loopback redirect"
        );

        // Collision with relay ports 1026 and 1038: 1026 skips output loopback
        // redirect (to avoid colliding with HOST_RELAY_PORT) while both 1026 and
        // 1038 still get prerouting bridge DNAT.
        let p1026 = Dnat { udp: false, host_ip: [0; 4], host_port: 1026, to_ip: [172, 18, 0, 2], to_port: 80 };
        let p1038 = Dnat { udp: false, host_ip: [0; 4], host_port: 1038, to_ip: [172, 18, 0, 2], to_port: 81 };
        let bcol = build_nat_batch(0, host_addr, 1026, true, &[p1026, p1038], [0; 4], &["kiri0".into()], &[], None, 1038, &[], &[], None, &[], true);
        let col_pre: Vec<&Msg> = bcol.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "prerouting" && names(m).contains(&"nat".to_owned())).collect();
        assert_eq!(col_pre.len(), 2, "ports 1026 and 1038 both get prerouting bridge DNAT");
        let col_out: Vec<u16> = bcol
            .iter()
            .filter(|m| {
                msg_ty(m) == newrule
                    && chain_of(m) == "output"
                    && names(m) == ["meta", "cmp", "payload", "cmp", "payload", "cmp", "immediate", "redir"]
                    && get(&attrs(get(&exprs(m)[3].1, 3)), 1) == [127, 0, 0, 1]
            })
            .map(|r| u16::from_be_bytes(get(&attrs(get(&exprs(r)[5].1, 3)), 1).try_into().unwrap()))
            .collect();
        assert_eq!(col_out, vec![1038], "output loopback skips host_port 1026 but keeps 1038");

        // NO_FIB4 fallback (`local = Some(addrs)`): emits per-address bridge DNAT
        // excluding loopback and `host_addr`.
        let addrs = [[127, 0, 0, 1], host_addr, [172, 18, 0, 1], [172, 19, 0, 1]];
        let b_nofib = build_nat_batch(0, host_addr, 1026, true, &[wild], [0; 4], &["kiri0".into()], &[], Some(&addrs), 1038, &[], &[], None, &[], true);
        let nofib_pre: Vec<&Msg> = b_nofib.iter().filter(|m| msg_ty(m) == newrule && chain_of(m) == "prerouting" && names(m).contains(&"nat".to_owned())).collect();
        assert_eq!(nofib_pre.len(), 2, "NO_FIB4 emits one bridge DNAT rule per non-loopback non-host_addr local IP");
    }

    #[test]
    fn list_local_ipv4s_includes_loopback() {
        let ips = list_local_ipv4s().expect("RTM_GETADDR dump");
        assert!(ips.contains(&[127, 0, 0, 1]), "expected 127.0.0.1 in {ips:?}");
    }
}

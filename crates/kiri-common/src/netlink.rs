//! Netlink messages, and the packets nftables hands to a program (NFQUEUE).

/// Linux's, as all here: the Mac only compiles it.
const AF_INET: u8 = 2;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;

/// One netlink message under construction.
#[derive(Debug)]
pub struct Msg {
    pub buf: Vec<u8>,
    nests: Vec<usize>,
}

fn pad(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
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

    /// nft: loads `meta key` into register 1.
    pub fn nft_meta(&mut self, key: u32) -> &mut Self {
        self.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, key).end().end()
    }

    /// nft: loads `len` bytes at `offset` of header `base` (1 network, 2
    /// transport) into register 1.
    pub fn nft_payload(&mut self, base: u32, offset: u32, len: u32) -> &mut Self {
        self.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, base).attr_be32(3, offset).attr_be32(4, len).end().end()
    }

    /// nft: goes on if register 1 is `data` (`op` 0), or isn't (1).
    pub fn nft_cmp(&mut self, op: u32, data: &[u8]) -> &mut Self {
        self.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, op).nest(3).attr(1, data).end().end().end()
    }

    /// nft: register 1 = (register 1 & mask) ^ xor.
    pub fn nft_bitwise(&mut self, mask: &[u8], xor: &[u8]) -> &mut Self {
        self.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, mask.len() as u32);
        self.nest(4).attr(1, mask).end().nest(5).attr(1, xor).end().end().end()
    }

    pub fn finish(&mut self, seq: u32) -> &[u8] {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        &self.buf
    }
}

/// `nfgenmsg`, the header after `nlmsghdr` in every netfilter message.
pub fn nfgen(family: u8, res_id: u16) -> [u8; 4] {
    let mut b = [0u8; 4];
    b[0] = family;
    b[2..4].copy_from_slice(&res_id.to_be_bytes());
    b
}

const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_MARK: u16 = 3;
const NFQA_IFINDEX_INDEV: u16 = 5;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_COPY_PACKET: u8 = 2;
const NFQA_CFG_F_FAIL_OPEN: u32 = 1;

pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;

fn queue_msg(ty: u16, flags: u16, queue: u16) -> Msg {
    let mut m = Msg::new((NFNL_SUBSYS_QUEUE << 8) | ty, flags);
    m.raw(&nfgen(AF_INET, queue));
    m
}

fn queue_bind(queue: u16) -> Msg {
    let mut m = queue_msg(NFQNL_MSG_CONFIG, NLM_F_ACK, queue);
    // struct nfqnl_msg_config_cmd { u8 command; u8 _pad; __be16 pf; }
    m.attr(NFQA_CFG_CMD, &[NFQNL_CFG_CMD_BIND, 0, 0, AF_INET]);
    m
}

/// `copy_range` bytes of each packet; with the queue full, packets pass.
fn queue_params(queue: u16, copy_range: u32) -> Msg {
    let mut m = queue_msg(NFQNL_MSG_CONFIG, NLM_F_ACK, queue);
    // struct nfqnl_msg_config_params { __be32 copy_range; u8 copy_mode; }
    let [a, b, c, d] = copy_range.to_be_bytes();
    m.attr(NFQA_CFG_PARAMS, &[a, b, c, d, NFQNL_COPY_PACKET]);
    m.attr_be32(NFQA_CFG_MASK, NFQA_CFG_F_FAIL_OPEN).attr_be32(NFQA_CFG_FLAGS, NFQA_CFG_F_FAIL_OPEN);
    m
}

/// What to do with queued packet `id`; with `mark`, its mark from there on.
fn queue_verdict(queue: u16, id: u32, verdict: u32, mark: Option<u32>) -> Msg {
    let mut m = queue_msg(NFQNL_MSG_VERDICT, 0, queue);
    // struct nfqnl_msg_verdict_hdr { __be32 verdict; __be32 id; }
    let mut hdr = [0u8; 8];
    hdr[..4].copy_from_slice(&verdict.to_be_bytes());
    hdr[4..].copy_from_slice(&id.to_be_bytes());
    m.attr(NFQA_VERDICT_HDR, &hdr);
    if let Some(mark) = mark {
        m.attr_be32(NFQA_MARK, mark);
    }
    m
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedPacket {
    pub id: u32,
    pub mark: u32,
    pub indev: u32,
    pub payload: Vec<u8>,
}

/// The packets in what was read from a queue's socket.
pub fn queued_packets(buf: &[u8]) -> Vec<QueuedPacket> {
    let align4 = |n: usize| (n + 3) & !3;
    let u16_at = |b: &[u8], at: usize| u16::from_ne_bytes([b[at], b[at + 1]]);
    let be32 = |v: &[u8]| v.get(..4).map(|b| u32::from_be_bytes(b.try_into().expect("4")));
    let mut out = Vec::new();
    let mut off = 0;
    while off + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().expect("4")) as usize;
        if len < 16 || len > buf.len() - off {
            break;
        }
        let msg = &buf[off..off + len];
        if u16_at(msg, 4) == (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET {
            let (mut id, mut payload) = (None, None);
            let (mut mark, mut indev) = (0, 0);
            let mut at = 20;
            while at + 4 <= msg.len() {
                let alen = u16_at(msg, at) as usize;
                if alen < 4 || at + alen > msg.len() {
                    break;
                }
                let val = &msg[at + 4..at + alen];
                match u16_at(msg, at + 2) & 0x3fff {
                    NFQA_PACKET_HDR => id = be32(val),
                    NFQA_MARK => mark = be32(val).unwrap_or(0),
                    NFQA_IFINDEX_INDEV => indev = be32(val).unwrap_or(0),
                    NFQA_PAYLOAD => payload = Some(val),
                    _ => {}
                }
                at += align4(alen);
            }
            if let (Some(id), Some(data)) = (id, payload) {
                out.push(QueuedPacket { id, mark, indev, payload: data.to_vec() });
            }
        }
        off += align4(len);
    }
    out
}

pub use queue::Queue;

mod queue {
    use super::{Msg, NF_ACCEPT, QueuedPacket, queue_bind, queue_params, queue_verdict, queued_packets};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    const NLMSG_ERROR: u16 = 2;

    /// A netfilter queue this process answers.
    #[derive(Debug)]
    pub struct Queue {
        /// A netlink socket: std has no type for one, and what this one does
        /// (send, recv, a read timeout) is the same on any socket.
        sock: UnixStream,
        num: u16,
    }

    impl Queue {
        /// Takes over queue `num` on `sock`, a blocking `NETLINK_NETFILTER` socket.
        pub fn bind(sock: OwnedFd, num: u16, copy_range: u32) -> io::Result<Queue> {
            let q = Queue { sock: UnixStream::from(sock), num };
            q.sock.set_read_timeout(Some(Duration::from_secs(1)))?;
            q.configure(queue_bind(num), 1)?;
            q.configure(queue_params(num, copy_range), 2)?;
            Ok(q)
        }

        fn configure(&self, mut msg: Msg, seq: u32) -> io::Result<()> {
            (&self.sock).write_all(msg.finish(seq))?;
            // A packet can come before the ack: it goes on, and the ack is next.
            let mut buf = [0u8; 8192];
            loop {
                let n = (&self.sock).read(&mut buf)?;
                for p in queued_packets(&buf[..n]) {
                    self.verdict(p.id, NF_ACCEPT, None);
                }
                if n < 20 {
                    return Err(io::Error::other("short netlink ack"));
                }
                let word = |at: usize| u32::from_ne_bytes(buf[at..at + 4].try_into().expect("4"));
                if u16::from_ne_bytes([buf[4], buf[5]]) == NLMSG_ERROR && word(8) == seq {
                    return match word(16) as i32 {
                        0 => Ok(()),
                        e => Err(io::Error::from_raw_os_error(-e)),
                    };
                }
            }
        }

        pub fn num(&self) -> u16 {
            self.num
        }

        pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
            self.sock.set_nonblocking(on)
        }

        /// The next packets.
        pub fn packets(&self) -> io::Result<Vec<QueuedPacket>> {
            let mut buf = [0u8; 8192];
            let n = (&self.sock).read(&mut buf)?;
            Ok(queued_packets(&buf[..n]))
        }

        pub fn verdict(&self, id: u32, verdict: u32, mark: Option<u32>) {
            let _ = (&self.sock).write_all(queue_verdict(self.num, id, verdict, mark).finish(0));
        }
    }

    impl AsRawFd for Queue {
        fn as_raw_fd(&self) -> RawFd {
            self.sock.as_raw_fd()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_queued_packet_is_read_and_answered() {
        let mut m = queue_msg(NFQNL_MSG_PACKET, 0, 7);
        m.attr(NFQA_PACKET_HDR, &[0, 0, 0, 42, 8, 0, 1]);
        m.attr_be32(NFQA_MARK, 19).attr_be32(NFQA_IFINDEX_INDEV, 3).attr(NFQA_PAYLOAD, b"packet");
        let one = m.finish(0).to_vec();
        let want = QueuedPacket { id: 42, mark: 19, indev: 3, payload: b"packet".to_vec() };
        assert_eq!(queued_packets(&one), std::slice::from_ref(&want));
        assert_eq!(queued_packets(&[one.clone(), one.clone()].concat()), [want.clone(), want]);
        assert!(queued_packets(&one[..one.len() - 8]).is_empty(), "cut short");

        let mut v = queue_verdict(7, 42, NF_DROP, None);
        let v = v.finish(0);
        assert_eq!(u16::from_ne_bytes([v[4], v[5]]), (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT);
        assert_eq!(v[18..20], [0, 7]);
        assert_eq!(v[24..], [0, 0, 0, 0, 0, 0, 0, 42]);
        let marked = queue_verdict(7, 42, NF_ACCEPT, Some(0x0102_0304)).buf;
        assert_eq!(marked[marked.len() - 4..], [1, 2, 3, 4]);
    }

    /// The kernel may hand over a packet before it acknowledges the second
    /// request: it goes on, and the queue is made all the same.
    #[test]
    fn a_packet_that_comes_before_the_ack_goes_on() {
        use std::os::unix::net::UnixDatagram;
        let (ours, kernel) = UnixDatagram::pair().unwrap();
        kernel.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let ack = |seq: u32, errno: i32| {
            let mut m = Msg::new(2, 0); // NLMSG_ERROR
            m.raw(&(-errno).to_ne_bytes());
            m.finish(seq).to_vec()
        };
        let mut packet = queue_msg(NFQNL_MSG_PACKET, 0, 7);
        packet.attr(NFQA_PACKET_HDR, &[0, 0, 0, 42, 8, 0, 1]).attr(NFQA_PAYLOAD, b"packet");
        for m in [ack(1, 0), packet.finish(0).to_vec(), ack(2, 0)] {
            kernel.send(&m).unwrap();
        }
        Queue::bind(ours.into(), 7, 120).unwrap();
        let mut buf = [0u8; 256];
        let mut said = || kernel.recv(&mut buf).map(|n| buf[..n].to_vec()).unwrap();
        (said(), said()); // The two requests.
        assert_eq!(said(), queue_verdict(7, 42, NF_ACCEPT, None).finish(0));

        let (ours, kernel) = UnixDatagram::pair().unwrap();
        kernel.send(&ack(1, 1)).unwrap();
        assert_eq!(Queue::bind(ours.into(), 7, 120).unwrap_err().raw_os_error(), Some(1), "somebody else's queue");
    }
}

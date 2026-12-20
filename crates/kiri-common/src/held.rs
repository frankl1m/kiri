//! Connections to `host.docker.internal` wait for the host's answer (#1357).
//!
//! A relay takes them in the guest (the Mac's VM, or WSL) and connects to the
//! host's loopback for each. Taken at once, a port nobody listens on looked
//! open. So nftables holds the first packet (SYN) in a queue while the relay
//! connects; then the packet goes on, and the relay pairs the connection it
//! becomes with the one it made, or the client gets a reset, as from a closed
//! port.
//!
//! ```text
//! prerouting, output: ip daddr <host> tcp dport != 53  mark = the port asked for
//! (nat sends it to the relay; input's filters drop what may not reach it)
//! input: tcp dport <relay>, SYN, with that mark        queue
//! input, next: mark == REFUSED                         reject with tcp reset
//! ```
//!
//! It is held after input's filters, not before: the relay must not connect
//! to the host for a container those filters keep away from it.

use crate::netlink::{Msg, QueuedPacket, nfgen};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The queues the first packets may wait in: more than one, as a relay that
/// is being replaced can still have its own.
pub const QUEUES: std::ops::Range<u16> = 13570..13574;
/// What the relay needs of a packet: the IP header and the TCP one.
pub const COPY_RANGE: u32 = 120;
/// The mark of a held packet: this, and the port asked for in its low half.
const HELD: u32 = 0x4b49_0000;
/// The mark of one whose connection the host refused. Above any `HELD` one.
pub const REFUSED: u32 = 0x4b4a_0000;
const _: () = assert!(REFUSED > HELD | 0xffff);

/// Priorities in the hooks: marked before nat (-100) changes the port, held
/// after the filters (0) and refused after that.
pub const MARK_PRIORITY: i32 = -150;
pub const HOLD_PRIORITY: i32 = 10;
pub const REFUSE_PRIORITY: i32 = 11;

/// At most this many at once; more are taken as if nothing held them.
const MAX: usize = 256;
/// The host's own limit for a connection is 10 s, for each of IPv4 and IPv6.
const ANSWER_WAIT: Duration = Duration::from_secs(21);
/// From the packet going on to its connection being accepted.
const CLAIM_WAIT: Duration = Duration::from_secs(10);

const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
const NEWRULE: u16 = (10 << 8) | 6; // NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE
const NFPROTO_IPV4: u8 = 2;
const META_MARK: u32 = 3;
const META_IIFNAME: u32 = 6;
const META_L4PROTO: u32 = 16;
const TCP: u8 = 6;
const EQ: u32 = 0;
const NEQ: u32 = 1;

fn rule(table: &str, chain: &str) -> Msg {
    let mut m = Msg::new(NEWRULE, NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND);
    m.raw(&nfgen(NFPROTO_IPV4, 0)).attr_str(1, table).attr_str(2, chain).nest(4);
    m
}

/// Loads `meta key` into register 1.
fn meta(m: &mut Msg, key: u32) {
    m.nest(1).attr_str(1, "meta").nest(2).attr_be32(1, 1).attr_be32(2, key).end().end();
}

/// Loads `len` bytes at `offset` of header `base` (1 network, 2 transport).
fn payload(m: &mut Msg, base: u32, offset: u32, len: u32) {
    m.nest(1).attr_str(1, "payload").nest(2).attr_be32(1, 1).attr_be32(2, base).attr_be32(3, offset).attr_be32(4, len).end().end();
}

fn cmp(m: &mut Msg, op: u32, data: &[u8]) {
    m.nest(1).attr_str(1, "cmp").nest(2).attr_be32(1, 1).attr_be32(2, op).nest(3).attr(1, data).end().end().end();
}

/// Register 1 = (register 1 & mask) ^ xor.
fn bitwise(m: &mut Msg, mask: &[u8], xor: &[u8]) {
    m.nest(1).attr_str(1, "bitwise").nest(2).attr_be32(1, 1).attr_be32(2, 1).attr_be32(3, mask.len() as u32);
    m.nest(4).attr(1, mask).end().nest(5).attr(1, xor).end().end().end();
}

/// `[iifname "kiri*"] ip daddr <host> tcp dport != 53 meta mark set <HELD, dport>`.
pub fn mark_rule(table: &str, chain: &str, host: [u8; 4], from_bridges: bool) -> Msg {
    let mut m = rule(table, chain);
    if from_bridges {
        meta(&mut m, META_IIFNAME);
        cmp(&mut m, EQ, b"kiri");
    }
    payload(&mut m, 1, 16, 4);
    cmp(&mut m, EQ, &host);
    meta(&mut m, META_L4PROTO);
    cmp(&mut m, EQ, &[TCP]);
    payload(&mut m, 2, 2, 2);
    cmp(&mut m, NEQ, &53u16.to_be_bytes());
    // The port is the register's first two bytes, as on the wire.
    bitwise(&mut m, &[0xff, 0xff, 0, 0], &HELD.to_le_bytes());
    m.nest(1).attr_str(1, "meta").nest(2).attr_be32(2, META_MARK).attr_be32(3, 1).end().end();
    m.end();
    m
}

/// `tcp dport <relay> tcp flags & (syn|ack) == syn meta mark & 0xffff0000 == HELD
/// queue num <queue> bypass`: with nobody on the queue, packets pass.
pub fn hold_rule(table: &str, chain: &str, relay: u16, queue: u16) -> Msg {
    let mut m = rule(table, chain);
    meta(&mut m, META_L4PROTO);
    cmp(&mut m, EQ, &[TCP]);
    payload(&mut m, 2, 2, 2);
    cmp(&mut m, EQ, &relay.to_be_bytes());
    payload(&mut m, 2, 13, 1);
    bitwise(&mut m, &[0x12], &[0]);
    cmp(&mut m, EQ, &[0x02]);
    meta(&mut m, META_MARK);
    bitwise(&mut m, &[0, 0, 0xff, 0xff], &[0; 4]);
    cmp(&mut m, EQ, &HELD.to_le_bytes());
    m.nest(1).attr_str(1, "queue").nest(2).attr(1, &queue.to_be_bytes()).attr(2, &1u16.to_be_bytes()).attr(3, &1u16.to_be_bytes()).end().end();
    m.end();
    m
}

/// `meta mark REFUSED meta l4proto tcp reject with tcp reset`.
pub fn refuse_rule(table: &str, chain: &str) -> Msg {
    let mut m = rule(table, chain);
    meta(&mut m, META_MARK);
    cmp(&mut m, EQ, &REFUSED.to_le_bytes());
    meta(&mut m, META_L4PROTO);
    cmp(&mut m, EQ, &[TCP]);
    m.nest(1).attr_str(1, "reject").nest(2).attr_be32(1, 1).attr(2, &[0]).end().end();
    m.end();
    m
}

/// One connection: the client's address and port, and the host's port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    pub client: ([u8; 4], u16),
    pub port: u16,
}

/// Whose first packet `p` is.
pub fn key(p: &QueuedPacket) -> Option<Key> {
    let b = &p.payload;
    let ihl = usize::from(b.first()? & 0xf) * 4;
    if b[0] >> 4 != 4 || ihl < 20 || p.mark & 0xffff_0000 != HELD {
        return None;
    }
    let sport = b.get(ihl..ihl + 2)?;
    let [hi, lo, ..] = p.mark.to_le_bytes();
    Some(Key { client: (b[12..16].try_into().ok()?, u16::from_be_bytes([sport[0], sport[1]])), port: u16::from_be_bytes([hi, lo]) })
}

#[derive(Debug)]
struct Held<C> {
    /// The queued packets: the first, and the client's retries.
    packets: Vec<u32>,
    conn: C,
    since: Instant,
    open: bool,
}

/// The connections being made to the host (`C`), by the client's.
#[derive(Debug)]
pub struct Holds<C>(HashMap<Key, Held<C>>);

impl<C> Default for Holds<C> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<C> Holds<C> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Packet `id` of `key`. `None`: it is held, or goes on now if so said;
    /// else the caller connects to the host and calls `hold`.
    pub fn seen(&mut self, key: Key, id: u32) -> Option<bool> {
        match self.0.get_mut(&key) {
            Some(h) if h.open => Some(true),
            Some(h) => {
                h.packets.push(id);
                Some(false)
            }
            None => (self.0.len() >= MAX).then_some(true),
        }
    }

    pub fn hold(&mut self, key: Key, id: u32, conn: C, now: Instant) {
        self.0.insert(key, Held { packets: vec![id], conn, since: now, open: false });
    }

    /// Those still waiting for the host.
    pub fn waiting(&self) -> impl Iterator<Item = (Key, &C)> {
        self.0.iter().filter(|(_, h)| !h.open).map(|(k, h)| (*k, &h.conn))
    }

    /// The host answered for `key`: the packets to let go on, or to refuse.
    /// Refused, its connection is forgotten.
    pub fn answer(&mut self, key: Key, open: bool, now: Instant) -> Vec<u32> {
        let Some(h) = self.0.get_mut(&key).filter(|h| !h.open) else { return Vec::new() };
        let packets = std::mem::take(&mut h.packets);
        if open {
            (h.open, h.since) = (true, now);
        } else {
            self.0.remove(&key);
        }
        packets
    }

    /// The connection made for `key`, which was accepted now.
    pub fn claim(&mut self, key: Key) -> Option<C> {
        if !self.0.get(&key)?.open {
            return None;
        }
        self.0.remove(&key).map(|h| h.conn)
    }

    /// Forgets what waited too long: the packets to refuse, and the connections.
    pub fn expire(&mut self, now: Instant) -> (Vec<u32>, Vec<C>) {
        let late = |h: &mut Held<C>| now.saturating_duration_since(h.since) >= if h.open { CLAIM_WAIT } else { ANSWER_WAIT };
        let (mut packets, mut conns) = (Vec::new(), Vec::new());
        for (_, h) in self.0.extract_if(|_, h| late(h)) {
            packets.extend(h.packets);
            conns.push(h.conn);
        }
        (packets, conns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: Key = Key { client: ([172, 18, 0, 2], 40_000), port: 8080 };

    #[test]
    fn the_key_comes_from_the_packet_and_its_mark() {
        let mut payload = vec![0u8; 40];
        payload[0] = 0x45;
        payload[12..16].copy_from_slice(&K.client.0);
        payload[20..22].copy_from_slice(&K.client.1.to_be_bytes());
        let [hi, lo] = K.port.to_be_bytes();
        let mark = u32::from_le_bytes([hi, lo, 0x49, 0x4b]);
        let p = QueuedPacket { id: 1, mark, indev: 0, payload };
        assert_eq!(key(&p), Some(K));
        assert_eq!(key(&QueuedPacket { mark: 8080, ..p.clone() }), None, "not our mark");
        assert_eq!(key(&QueuedPacket { payload: p.payload[..21].to_vec(), ..p.clone() }), None, "cut short");
        assert_eq!(key(&QueuedPacket { payload: Vec::new(), ..p }), None);
    }

    #[test]
    fn a_connection_waits_for_the_host_and_is_claimed_once() {
        let now = Instant::now();
        let mut h = Holds::default();
        assert_eq!(h.seen(K, 1), None, "new");
        h.hold(K, 1, "conn", now);
        assert_eq!(h.seen(K, 2), Some(false), "a retry waits with it");
        assert_eq!(h.claim(K), None, "not before the answer");
        assert_eq!(h.answer(K, true, now), [1, 2]);
        assert!(h.answer(K, false, now).is_empty(), "answered already");
        assert_eq!(h.seen(K, 3), Some(true), "a late retry goes on");
        assert_eq!(h.claim(Key { port: 81, ..K }), None);
        assert_eq!(h.claim(K), Some("conn"));
        assert!(h.is_empty());

        h.hold(K, 4, "refused", now);
        assert_eq!(h.answer(K, false, now), [4]);
        assert!(h.is_empty());
    }

    #[test]
    fn what_waits_too_long_is_let_go_and_there_is_a_limit() {
        let now = Instant::now();
        let mut h = Holds::default();
        h.hold(K, 1, 'a', now);
        let open = Key { port: 81, ..K };
        h.hold(open, 2, 'b', now);
        h.answer(open, true, now);
        assert_eq!(h.expire(now + CLAIM_WAIT), (vec![], vec!['b']), "never accepted");
        assert_eq!(h.expire(now + ANSWER_WAIT), (vec![1], vec!['a']), "never answered");
        for port in 0..MAX as u16 {
            h.hold(Key { port, ..K }, 1, 'c', now);
        }
        assert_eq!(h.seen(Key { port: 9999, ..K }, 1), Some(true), "full: taken as before");
    }
}

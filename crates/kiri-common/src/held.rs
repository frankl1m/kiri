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
//! input: tcp dport <relay>, SYN, ct original ip daddr <host>
//!                           mark = the port asked for, queue
//! input, next: mark = refused, and that port
//!                           tcp dport set <port> reject with tcp reset
//! ```
//!
//! It is held last in input, after the filters: the relay must not connect
//! to the host for a container those keep away from it. The refusal puts back
//! the port nat changed: with br_netfilter a reset to a bridge leaves past
//! nat, and from another port the client would ignore it.

use crate::netlink::{Msg, NF_ACCEPT, NF_DROP, Queue, QueuedPacket, nfgen};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The queues the first packets may wait in: more than one, as a relay that
/// is being replaced can still have its own.
pub const QUEUES: std::ops::Range<u16> = 13570..13574;
/// What the relay needs of a packet: the IP header and the TCP one.
pub const COPY_RANGE: u32 = 120;
/// The marks of a packet held and of one refused: these, and the port asked
/// for in the low half, as on the wire.
const HELD: u32 = 0x4b49_0000;
const REFUSED: u32 = 0x4b4a_0000;

/// Priorities in input: after the filters (0; firewalld's 10) and after nat
/// (100) may have given the client another port, which is the relay's view.
pub const HOLD_PRIORITY: i32 = 120;
pub const REFUSE_PRIORITY: i32 = 121;

/// At most this many at once; more are taken as if nothing held them.
const MAX: usize = 256;
/// And this many of one client, so that it can't use up the others'.
const MAX_EACH: usize = 64;
/// The host's own limit for a connection is 10 s, for each of IPv4 and IPv6.
const ANSWER_WAIT: Duration = Duration::from_secs(21);
/// From the packet going on to its connection being accepted: all in here.
const CLAIM_WAIT: Duration = Duration::from_secs(2);
/// Held this long, the client may have sent its packet again (it does after
/// 1 s), and that one may be read once the connection was accepted.
const RETRIED: Duration = Duration::from_millis(500);

const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
const NEWRULE: u16 = (10 << 8) | 6; // NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE
const NFPROTO_IPV4: u8 = 2;
const META_MARK: u32 = 3;
const META_L4PROTO: u32 = 16;
const TCP: u8 = 6;
const EQ: u32 = 0;

fn rule(table: &str, chain: &str) -> Msg {
    let mut m = Msg::new(NEWRULE, NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND);
    m.raw(&nfgen(NFPROTO_IPV4, 0)).attr_str(1, table).attr_str(2, chain).nest(4);
    m
}

/// Loads the connection's `key` as the client sent it, before nat.
fn ct_original(m: &mut Msg, key: u32) {
    m.nest(1).attr_str(1, "ct").nest(2).attr_be32(1, 1).attr_be32(2, key).attr(3, &[0]).end().end();
}

/// `tcp dport <relay> tcp flags & (syn|ack) == syn ct original ip daddr <host>
/// meta mark set <HELD, ct original proto-dst> queue num <queue> bypass`:
/// with nobody on the queue, packets pass.
pub fn hold_rule(table: &str, chain: &str, host: [u8; 4], relay: u16, queue: u16) -> Msg {
    const CT_DST: u32 = 9;
    const CT_PROTO_DST: u32 = 12;
    let mut m = rule(table, chain);
    m.nft_meta(META_L4PROTO).nft_cmp(EQ, &[TCP]);
    m.nft_payload(2, 2, 2).nft_cmp(EQ, &relay.to_be_bytes());
    m.nft_payload(2, 13, 1).nft_bitwise(&[0x12], &[0]).nft_cmp(EQ, &[0x02]);
    ct_original(&mut m, CT_DST);
    m.nft_cmp(EQ, &host);
    ct_original(&mut m, CT_PROTO_DST);
    // The port is the register's first two bytes, as on the wire.
    m.nft_bitwise(&[0xff, 0xff, 0, 0], &HELD.to_le_bytes());
    m.nest(1).attr_str(1, "meta").nest(2).attr_be32(2, META_MARK).attr_be32(3, 1).end().end();
    m.nest(1).attr_str(1, "queue").nest(2).attr(1, &queue.to_be_bytes()).attr(2, &1u16.to_be_bytes()).attr(3, &1u16.to_be_bytes()).end().end();
    m.end();
    m
}

/// `meta l4proto tcp meta mark & 0xffff0000 == REFUSED tcp dport set <the
/// mark's port> reject with tcp reset`.
pub fn refuse_rule(table: &str, chain: &str) -> Msg {
    let mut m = rule(table, chain);
    m.nft_meta(META_L4PROTO).nft_cmp(EQ, &[TCP]);
    m.nft_meta(META_MARK).nft_bitwise(&[0, 0, 0xff, 0xff], &[0; 4]).nft_cmp(EQ, &REFUSED.to_le_bytes());
    m.nft_meta(META_MARK);
    // Register 1's first two bytes to the transport header's 2, with its checksum at 16.
    m.nest(1).attr_str(1, "payload").nest(2).attr_be32(2, 2).attr_be32(3, 2).attr_be32(4, 2).attr_be32(5, 1).attr_be32(6, 1).attr_be32(7, 16).end().end();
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
    /// The queued packet's id: the client's last.
    packet: u32,
    /// `None` once claimed: kept a while for the client's late retries.
    conn: Option<C>,
    since: Instant,
    open: bool,
    retried: bool,
}

/// What to do with a first packet.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    /// The caller connects to the host and calls `hold`.
    New,
    /// It waits in the place of this one, which is dropped: one for each
    /// connection, so that no client can fill the queue.
    Instead(u32),
    /// It goes on.
    On,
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

    /// Packet `id` of `key`.
    pub fn seen(&mut self, key: Key, id: u32) -> Seen {
        match self.0.get_mut(&key) {
            Some(h) if h.open => Seen::On,
            Some(h) => Seen::Instead(std::mem::replace(&mut h.packet, id)),
            None => {
                let its = self.0.keys().filter(|k| k.client.0 == key.client.0).count();
                if self.0.len() >= MAX || its >= MAX_EACH { Seen::On } else { Seen::New }
            }
        }
    }

    pub fn hold(&mut self, key: Key, id: u32, conn: C, now: Instant) {
        self.0.insert(key, Held { packet: id, conn: Some(conn), since: now, open: false, retried: false });
    }

    /// Those still waiting for the host.
    pub fn waiting(&self) -> impl Iterator<Item = (Key, &C)> {
        self.0.iter().filter(|(_, h)| !h.open).filter_map(|(k, h)| Some((*k, h.conn.as_ref()?)))
    }

    /// The host answered for `key`: the packet to let go on, or to refuse.
    /// Refused, its connection is forgotten.
    pub fn answer(&mut self, key: Key, open: bool, now: Instant) -> Option<u32> {
        let h = self.0.get_mut(&key).filter(|h| !h.open)?;
        let packet = h.packet;
        if open {
            h.retried = now.saturating_duration_since(h.since) >= RETRIED;
            (h.open, h.since) = (true, now);
        } else {
            self.0.remove(&key);
        }
        Some(packet)
    }

    /// The connection made for `key`, which was accepted now.
    pub fn claim(&mut self, key: Key) -> Option<C> {
        let h = self.0.get_mut(&key).filter(|h| h.open)?;
        if h.retried { h.conn.take() } else { self.0.remove(&key)?.conn }
    }

    /// Forgets what waited too long: the packets to refuse, and the connections.
    pub fn expire(&mut self, now: Instant) -> (Vec<(Key, u32)>, Vec<C>) {
        let late = |h: &mut Held<C>| now.saturating_duration_since(h.since) >= if h.open { CLAIM_WAIT } else { ANSWER_WAIT };
        let (mut packets, mut conns) = (Vec::new(), Vec::new());
        for (key, h) in self.0.extract_if(|_, h| late(h)) {
            if !h.open {
                packets.push((key, h.packet));
            }
            conns.extend(h.conn);
        }
        (packets, conns)
    }
}

/// Lets `packet` of `key` go on, or has the client's connection refused.
pub fn release(queue: &Queue, key: Key, packet: u32, open: bool) {
    let [hi, lo] = key.port.to_be_bytes();
    let refused = REFUSED | u32::from_le_bytes([hi, lo, 0, 0]);
    queue.verdict(packet, NF_ACCEPT, (!open).then_some(refused));
}

/// A packet from the queue: a new connection waits for the one `connect`
/// makes to the host's port; with `None` it goes on unheld.
pub fn take<C>(holds: &mut Holds<C>, queue: &Queue, p: &QueuedPacket, now: Instant, connect: impl FnOnce(Key) -> Option<C>) {
    if let Some(key) = key(p) {
        match holds.seen(key, p.id) {
            Seen::On => {}
            Seen::Instead(old) => return queue.verdict(old, NF_DROP, None),
            Seen::New => {
                if let Some(conn) = connect(key) {
                    return holds.hold(key, p.id, conn, now);
                }
            }
        }
    }
    queue.verdict(p.id, NF_ACCEPT, None);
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
        assert_eq!(h.seen(K, 1), Seen::New);
        h.hold(K, 1, "conn", now);
        assert_eq!(h.seen(K, 2), Seen::Instead(1), "a retry waits in its place");
        assert_eq!(h.claim(K), None, "not before the answer");
        assert_eq!(h.answer(K, true, now), Some(2));
        assert_eq!(h.answer(K, false, now), None, "answered already");
        assert_eq!(h.seen(K, 3), Seen::On, "a late retry goes on");
        assert_eq!(h.claim(Key { port: 81, ..K }), None);
        assert_eq!(h.claim(K), Some("conn"));
        assert!(h.is_empty());

        h.hold(K, 4, "refused", now);
        assert_eq!(h.answer(K, false, now), Some(4));
        assert!(h.is_empty());
    }

    /// Refused as a new client's, it would reset the connection just made.
    #[test]
    fn a_retry_read_after_the_accept_is_not_a_new_client() {
        let now = Instant::now();
        let mut h = Holds::default();
        h.hold(K, 1, "conn", now);
        let now = now + Duration::from_millis(1100);
        assert_eq!(h.answer(K, true, now), Some(1));
        assert_eq!(h.claim(K), Some("conn"));
        assert_eq!(h.seen(K, 2), Seen::On);
        assert_eq!(h.claim(K), None, "claimed once");
        assert_eq!(h.waiting().count(), 0);
        assert_eq!(h.expire(now + CLAIM_WAIT), (vec![], vec![]));
        assert_eq!(h.seen(K, 3), Seen::New, "its port may be used again");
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
        assert_eq!(h.expire(now + ANSWER_WAIT), (vec![(K, 1)], vec!['a']), "never answered");
        let from = |client: u8, port: u16| Key { client: ([172, 18, 0, client], port), port: 80 };
        for port in 0..MAX_EACH as u16 {
            assert_eq!(h.seen(from(1, port), 1), Seen::New);
            h.hold(from(1, port), 1, 'c', now);
        }
        assert_eq!(h.seen(from(1, 999), 1), Seen::On, "one client's limit: taken as before");
        assert_eq!(h.seen(from(2, 999), 1), Seen::New, "not the next one's");
        for n in MAX_EACH..MAX {
            h.hold(from(3 + (n / MAX_EACH) as u8, n as u16), 1, 'c', now);
        }
        assert_eq!(h.seen(from(2, 999), 1), Seen::On, "full");
    }
}

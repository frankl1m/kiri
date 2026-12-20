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
//!                           both ports back as the client sent them, reject with tcp reset
//! ```
//!
//! It is held last in input, after the filters: the relay must not connect
//! to the host for a container those keep away from it. The refusal puts back
//! the ports nat changed: with br_netfilter a reset to a bridge leaves past
//! nat, and with other ports the client would ignore it. The client's own
//! changes too, when it has it in use with another port of the host.

use crate::netlink::{Msg, NF_ACCEPT, NF_DROP, Queue, QueuedPacket, nfgen};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// The queues the first packets may wait in: more than one, as a relay that
/// is being replaced can still have its own.
pub const QUEUES: std::ops::Range<u16> = 13570..13574;
/// What the relay needs of a packet: the IP header and the TCP one.
pub const COPY_RANGE: u32 = 120;
/// The marks of a packet held, with the port asked for in the low half, as on
/// the wire, and of one refused.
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
/// The client sends its packet again after 1 s, and that one may be read
/// once the connection was accepted: for this long it is known as a copy.
/// Nobody waits for it. More than a busy relay falls behind, and no longer:
/// each connection of these seconds is kept in memory.
const RETRY_WAIT: Duration = Duration::from_secs(5);

const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
const NEWRULE: u16 = (10 << 8) | 6; // NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE
const NFPROTO_IPV4: u8 = 2;
const META_MARK: u32 = 3;
const META_L4PROTO: u32 = 16;
const TCP: u8 = 6;
const EQ: u32 = 0;
const CT_PROTO_SRC: u32 = 11;
const CT_PROTO_DST: u32 = 12;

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

/// `meta l4proto tcp meta mark REFUSED tcp sport set ct original proto-src
/// tcp dport set ct original proto-dst reject with tcp reset`.
pub fn refuse_rule(table: &str, chain: &str) -> Msg {
    let mut m = rule(table, chain);
    m.nft_meta(META_L4PROTO).nft_cmp(EQ, &[TCP]);
    m.nft_meta(META_MARK).nft_cmp(EQ, &REFUSED.to_le_bytes());
    for (port, at) in [(CT_PROTO_SRC, 0), (CT_PROTO_DST, 2)] {
        ct_original(&mut m, port);
        // Register 1's first two bytes to the transport header's `at`, with its checksum at 16.
        m.nest(1).attr_str(1, "payload").nest(2).attr_be32(2, 2).attr_be32(3, at).attr_be32(4, 2).attr_be32(5, 1).attr_be32(6, 1).attr_be32(7, 16).end().end();
    }
    m.nest(1).attr_str(1, "reject").nest(2).attr_be32(1, 1).attr(2, &[0]).end().end();
    m.end();
    m
}

/// One connection: the client's address, the host's port, and the sequence
/// number the client starts with. Each copy of its first packet has the same,
/// its next connection another. Not so its port: conntrack gives a client
/// whose port is in use another, and each copy another again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    client: [u8; 4],
    port: u16,
    seq: u32,
}

/// Whose first packet `p` is, and the port it comes from.
pub fn key(p: &QueuedPacket) -> Option<(Key, u16)> {
    let b = &p.payload;
    let ihl = usize::from(b.first()? & 0xf) * 4;
    if b[0] >> 4 != 4 || ihl < 20 || p.mark & 0xffff_0000 != HELD {
        return None;
    }
    let sport = b.get(ihl..ihl + 2)?;
    let seq = u32::from_be_bytes(b.get(ihl + 4..ihl + 8)?.try_into().ok()?);
    let [hi, lo, ..] = p.mark.to_le_bytes();
    Some((Key { client: b[12..16].try_into().ok()?, port: u16::from_be_bytes([hi, lo]), seq }, u16::from_be_bytes([sport[0], sport[1]])))
}

#[derive(Debug)]
struct Held<C> {
    /// The client's last packet.
    packet: u32,
    /// The port it comes from; once it went on, also that of the last copy
    /// since. Either can be the one accepted: the copy if the first packet
    /// met what an old connection left, the first if the copy came too late.
    from: [u16; 2],
    conn: C,
    since: Instant,
    open: bool,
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
pub struct Holds<C> {
    held: HashMap<Key, Held<C>>,
    /// The last ones that went on and when, also in order. How long a client
    /// waited doesn't say whether it has sent its packet again: on a busy
    /// machine the first one was read late too.
    claimed: HashMap<Key, Instant>,
    oldest: VecDeque<(Instant, Key)>,
}

impl<C> Default for Holds<C> {
    fn default() -> Self {
        Self { held: HashMap::new(), claimed: HashMap::new(), oldest: VecDeque::new() }
    }
}

impl<C> Holds<C> {
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Packet `id` of `key`, which comes from port `from`.
    pub fn seen(&mut self, key: Key, from: u16, id: u32) -> Seen {
        match self.held.get_mut(&key) {
            Some(h) => {
                h.from[1] = from;
                if h.open {
                    return Seen::On;
                }
                h.from[0] = from;
                Seen::Instead(std::mem::replace(&mut h.packet, id))
            }
            None if self.claimed.contains_key(&key) => Seen::On,
            None => {
                let its = self.held.keys().filter(|k| k.client == key.client).count();
                if self.held.len() >= MAX || its >= MAX_EACH { Seen::On } else { Seen::New }
            }
        }
    }

    pub fn hold(&mut self, key: Key, from: u16, id: u32, conn: C, now: Instant) {
        self.held.insert(key, Held { packet: id, from: [from; 2], conn, since: now, open: false });
    }

    /// Those still waiting for the host.
    pub fn waiting(&self) -> impl Iterator<Item = (Key, &C)> {
        self.held.iter().filter(|(_, h)| !h.open).map(|(k, h)| (*k, &h.conn))
    }

    /// The host answered for `key`: the packet to let go on, or to refuse.
    /// Refused, its connection is forgotten.
    pub fn answer(&mut self, key: Key, open: bool, now: Instant) -> Option<u32> {
        let h = self.held.get_mut(&key).filter(|h| !h.open)?;
        let packet = h.packet;
        if open {
            (h.open, h.since) = (true, now);
        } else {
            self.held.remove(&key);
        }
        Some(packet)
    }

    /// The connection made for `client`, accepted now, to the host's `port`.
    pub fn claim(&mut self, client: ([u8; 4], u16), port: u16, now: Instant) -> Option<C> {
        let its = |k: &Key, h: &Held<C>| h.open && (k.client, k.port) == (client.0, port) && h.from.contains(&client.1);
        // The last, if one before it from that port was never accepted.
        let key = self.held.iter().filter(|(k, h)| its(k, h)).max_by_key(|(_, h)| h.since).map(|(k, _)| *k)?;
        self.remember(key, now);
        self.held.remove(&key).map(|h| h.conn)
    }

    /// `key` went on: a copy of its packet read later is no new client.
    fn remember(&mut self, key: Key, now: Instant) {
        while let Some((at, old)) = self.oldest.front().copied().filter(|(at, _)| now.saturating_duration_since(*at) >= RETRY_WAIT) {
            self.oldest.pop_front();
            // Not if it was claimed again since.
            if self.claimed.get(&old) == Some(&at) {
                self.claimed.remove(&old);
            }
        }
        self.claimed.insert(key, now);
        self.oldest.push_back((now, key));
    }

    /// Forgets what waited too long: the packets to refuse, and the connections.
    pub fn expire(&mut self, now: Instant) -> (Vec<u32>, Vec<C>) {
        let late = |h: &mut Held<C>| now.saturating_duration_since(h.since) >= if h.open { CLAIM_WAIT } else { ANSWER_WAIT };
        let (mut packets, mut conns) = (Vec::new(), Vec::new());
        for (_, h) in self.held.extract_if(|_, h| late(h)) {
            if !h.open {
                packets.push(h.packet);
            }
            conns.push(h.conn);
        }
        (packets, conns)
    }
}

/// Lets `packet` go on, or has the client's connection refused.
pub fn release(queue: &Queue, packet: u32, open: bool) {
    queue.verdict(packet, NF_ACCEPT, (!open).then_some(REFUSED));
}

/// A packet from the queue: a new connection waits for the one `connect`
/// makes to the host's port; with `None` it goes on unheld.
pub fn take<C>(holds: &mut Holds<C>, queue: &Queue, p: &QueuedPacket, now: Instant, connect: impl FnOnce(u16) -> Option<C>) {
    if let Some((key, from)) = key(p) {
        match holds.seen(key, from, p.id) {
            Seen::On => {}
            Seen::Instead(old) => return queue.verdict(old, NF_DROP, None),
            Seen::New => {
                if let Some(conn) = connect(key.port) {
                    return holds.hold(key, from, p.id, conn, now);
                }
            }
        }
        if !holds.held.contains_key(&key) {
            holds.remember(key, now);
        }
    }
    queue.verdict(p.id, NF_ACCEPT, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: Key = Key { client: [172, 18, 0, 2], port: 8080, seq: 7 };
    const FROM: u16 = 40_000;
    const CLIENT: ([u8; 4], u16) = (K.client, FROM);

    #[test]
    fn the_key_comes_from_the_packet_and_its_mark() {
        let mut payload = vec![0u8; 40];
        payload[0] = 0x45;
        payload[12..16].copy_from_slice(&K.client);
        payload[20..22].copy_from_slice(&FROM.to_be_bytes());
        payload[24..28].copy_from_slice(&K.seq.to_be_bytes());
        let [hi, lo] = K.port.to_be_bytes();
        let mark = u32::from_le_bytes([hi, lo, 0x49, 0x4b]);
        let p = QueuedPacket { id: 1, mark, indev: 0, payload };
        assert_eq!(key(&p), Some((K, FROM)));
        assert_eq!(key(&QueuedPacket { mark: 8080, ..p.clone() }), None, "not our mark");
        assert_eq!(key(&QueuedPacket { payload: p.payload[..27].to_vec(), ..p.clone() }), None, "cut short");
        assert_eq!(key(&QueuedPacket { payload: Vec::new(), ..p }), None);
    }

    #[test]
    fn a_connection_waits_for_the_host_and_is_claimed_once() {
        let now = Instant::now();
        let mut h = Holds::default();
        assert_eq!(h.seen(K, FROM, 1), Seen::New);
        h.hold(K, FROM, 1, "conn", now);
        assert_eq!(h.seen(K, FROM, 2), Seen::Instead(1), "a retry waits in its place");
        assert_eq!(h.claim(CLIENT, K.port, now), None, "not before the answer");
        assert_eq!(h.answer(K, true, now), Some(2));
        assert_eq!(h.answer(K, false, now), None, "answered already");
        assert_eq!(h.seen(K, FROM, 3), Seen::On, "a late retry goes on");
        assert_eq!(h.claim(CLIENT, 81, now), None);
        assert_eq!(h.claim(CLIENT, K.port, now), Some("conn"));
        assert!(h.is_empty());

        h.hold(K, FROM, 4, "refused", now);
        assert_eq!(h.answer(K, false, now), Some(4));
        assert!(h.is_empty());
    }

    /// With its port in use conntrack gives each copy another, while it waits
    /// and after that.
    #[test]
    fn a_client_is_the_same_from_whichever_port_its_retry_comes() {
        let now = Instant::now();
        let mut h = Holds::default();
        h.hold(K, 1001, 1, "conn", now);
        assert_eq!(h.seen(K, 1002, 2), Seen::Instead(1));
        assert_eq!(h.answer(K, true, now), Some(2));
        assert_eq!(h.claim((K.client, 1001), K.port, now), None, "that one was dropped");
        assert_eq!(h.seen(K, 1003, 3), Seen::On);
        assert_eq!(h.claim((K.client, 1003), K.port, now), Some("conn"));
        assert_eq!(h.seen(K, 1004, 4), Seen::On);

        // Read just after the answer, the copy doesn't take the first one's place.
        let first = Key { seq: 6, ..K };
        h.hold(first, 1001, 1, "conn", now);
        assert_eq!(h.answer(first, true, now), Some(1));
        assert_eq!(h.seen(first, 1002, 2), Seen::On);
        assert_eq!(h.claim((K.client, 1001), K.port, now), Some("conn"));

        // Let in without waiting, as when there are too many.
        let unheld = Key { seq: 5, ..K };
        h.remember(unheld, now);
        assert_eq!(h.seen(unheld, 1002, 3), Seen::On);

        // From one port, the one before never accepted: the last.
        h.hold(Key { seq: 8, ..K }, FROM, 5, "first", now);
        h.answer(Key { seq: 8, ..K }, true, now);
        h.hold(Key { seq: 9, ..K }, FROM, 6, "second", now);
        h.answer(Key { seq: 9, ..K }, true, now + CLAIM_WAIT / 2);
        assert_eq!(h.claim(CLIENT, K.port, now), Some("second"));
    }

    /// Refused as a new client's, it would reset the connection just made.
    /// However short the wait was: the first one may have been read late.
    #[test]
    fn a_retry_read_after_the_accept_is_not_a_new_client() {
        let now = Instant::now();
        let mut h = Holds::default();
        let claim = |h: &mut Holds<_>, key: Key, now| {
            h.hold(key, FROM, 1, "conn", now);
            assert_eq!(h.answer(key, true, now), Some(1));
            assert_eq!(h.claim(CLIENT, key.port, now), Some("conn"));
        };
        claim(&mut h, K, now);
        assert_eq!(h.seen(K, FROM, 2), Seen::On);
        assert_eq!(h.claim(CLIENT, K.port, now), None, "claimed once");
        assert!(h.is_empty(), "it takes nobody's place");
        assert_eq!(h.seen(Key { seq: 8, ..K }, FROM, 3), Seen::New, "its port used again, however soon: the host may have closed it");

        // Claimed again, it is remembered from then; the rest is forgotten.
        claim(&mut h, K, now + RETRY_WAIT / 2);
        claim(&mut h, Key { seq: 9, ..K }, now + RETRY_WAIT);
        assert_eq!((h.seen(K, FROM, 4), h.claimed.len(), h.oldest.len()), (Seen::On, 2, 2));
        claim(&mut h, Key { seq: 10, ..K }, now + RETRY_WAIT * 2);
        assert_eq!((h.seen(K, FROM, 4), h.claimed.len(), h.oldest.len()), (Seen::New, 1, 1));
    }

    #[test]
    fn what_waits_too_long_is_let_go_and_there_is_a_limit() {
        let now = Instant::now();
        let mut h = Holds::default();
        h.hold(K, FROM, 1, 'a', now);
        let open = Key { port: 81, ..K };
        h.hold(open, FROM, 2, 'b', now);
        h.answer(open, true, now);
        assert_eq!(h.expire(now + CLAIM_WAIT), (vec![], vec!['b']), "never accepted");
        assert_eq!(h.expire(now + ANSWER_WAIT), (vec![1], vec!['a']), "never answered");
        let from = |client: u8, seq: u32| Key { client: [172, 18, 0, client], port: 80, seq };
        for seq in 0..MAX_EACH as u32 {
            assert_eq!(h.seen(from(1, seq), FROM, 1), Seen::New);
            h.hold(from(1, seq), FROM, 1, 'c', now);
        }
        assert_eq!(h.seen(from(1, 999), FROM, 1), Seen::On, "one client's limit: taken as before");
        assert_eq!(h.seen(from(2, 999), FROM, 1), Seen::New, "not the next one's");
        for n in MAX_EACH..MAX {
            h.hold(from(3 + (n / MAX_EACH) as u8, n as u32), FROM, 1, 'c', now);
        }
        assert_eq!(h.seen(from(2, 999), FROM, 1), Seen::On, "full");
    }
}

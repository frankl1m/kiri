//! The parts of HPACK (RFC 7541) that the BuildKit gRPC proxy and the
//! `:authority` sanitizer both need: integers and the Huffman code.

use std::io;
use std::sync::OnceLock;

/// The most one header block, or one Huffman string in it, may decode to.
pub(super) const MAX_DECODED_HEADERS: usize = 2 << 20;

/// Encodes an HPACK integer (RFC 7541 §5.1) with a `prefix_bits`-bit prefix
/// and `first_mask` as the bits above it.
pub(super) fn encode_int(out: &mut Vec<u8>, prefix_bits: u8, first_mask: u8, value: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(first_mask | (value as u8));
        return;
    }
    out.push(first_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 128 {
        out.push(((rem & 0x7f) as u8) | 0x80);
        rem >>= 7;
    }
    out.push(rem as u8);
}

/// RFC 7541 Appendix B Huffman code table: `(code, bit_length)` for bytes 0..=255.
const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
    (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
    (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
    (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
    (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
    (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
    (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
    (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
    (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
    (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23),
    (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22),
    (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
    (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22),
    (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19),
    (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
    (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25),
    (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26),
    (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
];

#[derive(Clone, Copy)]
struct TrieNode {
    child: [u16; 2],
    sym: Option<u8>,
}

fn huffman_trie() -> &'static [TrieNode] {
    static TRIE: OnceLock<Vec<TrieNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![TrieNode { child: [0, 0], sym: None }];
        for (sym, &(code, len)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut cur = 0usize;
            for shift in (0..len).rev() {
                let bit = ((code >> shift) & 1) as usize;
                let next = nodes[cur].child[bit] as usize;
                if next == 0 {
                    let id = nodes.len() as u16;
                    nodes.push(TrieNode { child: [0, 0], sym: None });
                    nodes[cur].child[bit] = id;
                    cur = id as usize;
                } else {
                    cur = next;
                }
            }
            nodes[cur].sym = Some(sym as u8);
        }
        nodes
    })
}

/// Decodes an RFC 7541 Huffman-encoded byte string of at most
/// [`MAX_DECODED_HEADERS`] bytes, validating its padding.
pub(super) fn huffman_decode(src: &[u8]) -> io::Result<Vec<u8>> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(src.len().min(64 << 10));
    let mut cur = 0usize;
    let mut pending_bits = 0u8;
    let mut all_ones = true;
    for &byte in src {
        for bit_i in (0..8).rev() {
            let bit = ((byte >> bit_i) & 1) as usize;
            let next = trie[cur].child[bit] as usize;
            if next == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HPACK Huffman code"));
            }
            cur = next;
            pending_bits += 1;
            all_ones &= bit == 1;
            if let Some(sym) = trie[cur].sym {
                if out.len() >= MAX_DECODED_HEADERS {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "HPACK Huffman string too large"));
                }
                out.push(sym);
                cur = 0;
                pending_bits = 0;
                all_ones = true;
            }
        }
    }
    if cur != 0 && (pending_bits > 7 || !all_ones) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HPACK Huffman padding"));
    }
    Ok(out)
}

/// Encodes `src` using the RFC 7541 Appendix B Huffman code with EOS 1-padding.
pub(super) fn huffman_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut acc = 0u64;
    let mut bits = 0u8;
    for &b in src {
        let (code, len) = HUFFMAN_TABLE[b as usize];
        acc = (acc << len) | (code as u64);
        bits += len;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 {
        let pad = 8 - bits;
        let last = ((acc << pad) | ((1u64 << pad) - 1)) & 0xff;
        out.push(last as u8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_table_satisfies_exact_kraft_equality_and_prefix_freedom() {
        // Every 30-bit prefix is covered by exactly one of the 256 symbols or
        // the 30-bit EOS code (0x3fffffff).
        let mut sum: u64 = 1; // 2^(30 - 30) for EOS
        for &(code, len) in &HUFFMAN_TABLE {
            assert!((5..=30).contains(&len));
            assert!(code < (1u32 << len));
            sum += 1u64 << (30 - len);
        }
        assert_eq!(sum, 1u64 << 30, "RFC 7541 Huffman table must be a complete prefix code");

        // All 256 byte values round-trip cleanly.
        let all: Vec<u8> = (0u8..=255).collect();
        let enc = huffman_encode(&all);
        assert_eq!(huffman_decode(&enc).unwrap(), all);
    }

    /// A zero byte holds the shortest code, so this is the most an input can
    /// grow: a whole 64 KiB frame decodes, and a longer string stops at the limit.
    #[test]
    fn a_huffman_string_decodes_to_a_limited_size() {
        assert_eq!(huffman_decode(&[0; 65535]).unwrap().len(), 65535 * 8 / 5);
        assert!(huffman_decode(&vec![0; MAX_DECODED_HEADERS * 5 / 8 + 5]).is_err());
    }

    #[test]
    fn huffman_matches_rfc7541_appendix_c4_vectors() {
        assert_eq!(huffman_encode(b"www.example.com"), [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]);
        assert_eq!(huffman_encode(b"no-cache"), [0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]);
        assert_eq!(huffman_encode(b"custom-key"), [0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f]);
        assert_eq!(huffman_encode(b"custom-value"), [0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf]);
        assert_eq!(huffman_decode(&[0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]).unwrap(), b"www.example.com");
    }
}

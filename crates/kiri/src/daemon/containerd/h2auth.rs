//! HTTP/2 `:authority` sanitizer for Unix-socket gRPC clients (`grpc-go` 1.70+).
//!
//! Modern `grpc-go` (shipped in Kubernetes 1.34+ `kubelet` and `k3s` v1.37+)
//! dials Unix domain sockets with a percent-encoded socket path in the HTTP/2
//! `:authority` pseudo-header (e.g. `%2Frun%2Fkiri%2Fcri.sock`). `h2` validates
//! `:authority` via `http::uri::Authority`, which rejects `%` in hostnames with
//! `RST_STREAM(PROTOCOL_ERROR)` before `tonic` ever sees the request.
//!
//! [`H2AuthStream`] wraps an admitted stream and inspects incoming HTTP/2
//! `HEADERS` frames. Only when a literal `:authority` value fails
//! `http::uri::Authority` parsing is it rewritten in place to a valid ASCII
//! hostname of the **exact same uncompressed byte length**, updating only the
//! 24-bit frame length. Because HPACK dynamic table entry size
//! (`name.len() + value.len() + 32`) depends solely on uncompressed byte
//! lengths and the HPACK indexing representation is unchanged, dynamic table
//! indices, sizes, evictions, and subsequent indexed references remain
//! bit-for-bit identical for the lifetime of the connection. Non-`HEADERS`
//! frames (`DATA`, `SETTINGS`, `PING`, `WINDOW_UPDATE`, …) stream without
//! buffering.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::daemon::hpack::{encode_int, huffman_decode, huffman_encode};

/// HTTP/2 client connection preface (RFC 9113 §3.5).
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// HTTP/2 frame header size in bytes.
const FRAME_HEADER_LEN: usize = 9;
/// HTTP/2 `HEADERS` frame type (RFC 9113 §6.2).
const FRAME_TYPE_HEADERS: u8 = 0x01;
/// `HEADERS` frame flags.
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

/// Maximum `HEADERS` payload buffered for inspection. Well above `MAX_HEADER_LIST`
/// (16 KiB); anything larger streams untouched so `h2` enforces its own limits.
const MAX_SANITIZE_FRAME: usize = 64 << 10;
/// Default RFC 9113 `SETTINGS_MAX_FRAME_SIZE`: a rewritten frame never crosses
/// this boundary (falls back to Huffman encoding if plain encoding would).
const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;

/// Wrapper around a server-side transport stream that sanitizes invalid
/// percent-encoded `:authority` pseudo-headers on incoming HTTP/2 `HEADERS`
/// frames before `h2` parses them.
#[derive(Debug)]
pub(super) struct H2AuthStream<S> {
    inner: S,
    state: State,
    /// Bytes ready to hand to the caller (`out_pos..out.len()`).
    out: Vec<u8>,
    out_pos: usize,
    /// Raw bytes read from `inner` not yet consumed by the frame state machine.
    in_buf: Vec<u8>,
    eof: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Preface,
    FrameHeader,
    BufferHeaders { total: usize },
    ForwardPayload { remaining: usize },
    Passthrough,
}

impl<S> H2AuthStream<S> {
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner,
            state: State::Preface,
            out: Vec::new(),
            out_pos: 0,
            in_buf: Vec::new(),
            eof: false,
        }
    }

    /// Advances the framing state machine using bytes already in `self.in_buf`.
    fn process_in_buf(&mut self) {
        loop {
            match self.state {
                State::Preface => {
                    let check = self.in_buf.len().min(H2_PREFACE.len());
                    if self.in_buf[..check] != H2_PREFACE[..check] {
                        self.state = State::Passthrough;
                        self.out.extend_from_slice(&self.in_buf);
                        self.in_buf.clear();
                        return;
                    }
                    if self.in_buf.len() < H2_PREFACE.len() {
                        return;
                    }
                    self.out.extend_from_slice(&self.in_buf[..H2_PREFACE.len()]);
                    self.in_buf.drain(..H2_PREFACE.len());
                    self.state = State::FrameHeader;
                }
                State::FrameHeader => {
                    if self.in_buf.len() < FRAME_HEADER_LEN {
                        return;
                    }
                    let len = ((self.in_buf[0] as usize) << 16)
                        | ((self.in_buf[1] as usize) << 8)
                        | (self.in_buf[2] as usize);
                    let ftype = self.in_buf[3];
                    if ftype == FRAME_TYPE_HEADERS && len <= MAX_SANITIZE_FRAME {
                        self.state = State::BufferHeaders { total: FRAME_HEADER_LEN + len };
                    } else {
                        self.out.extend_from_slice(&self.in_buf[..FRAME_HEADER_LEN]);
                        self.in_buf.drain(..FRAME_HEADER_LEN);
                        self.state = if len == 0 {
                            State::FrameHeader
                        } else {
                            State::ForwardPayload { remaining: len }
                        };
                    }
                }
                State::BufferHeaders { total } => {
                    if self.in_buf.len() < total {
                        return;
                    }
                    let mut frame: Vec<u8> = self.in_buf.drain(..total).collect();
                    rewrite_headers_frame(&mut frame);
                    self.out.extend_from_slice(&frame);
                    self.state = State::FrameHeader;
                }
                State::ForwardPayload { remaining } => {
                    if remaining == 0 {
                        self.state = State::FrameHeader;
                        continue;
                    }
                    if self.in_buf.is_empty() {
                        return;
                    }
                    let take = remaining.min(self.in_buf.len());
                    self.out.extend_from_slice(&self.in_buf[..take]);
                    self.in_buf.drain(..take);
                    let left = remaining - take;
                    self.state = if left == 0 {
                        State::FrameHeader
                    } else {
                        State::ForwardPayload { remaining: left }
                    };
                }
                State::Passthrough => {
                    if !self.in_buf.is_empty() {
                        self.out.extend_from_slice(&self.in_buf);
                        self.in_buf.clear();
                    }
                    return;
                }
            }
        }
    }

    fn drain_out(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let avail = self.out.len() - self.out_pos;
        if avail == 0 {
            return false;
        }
        let n = avail.min(buf.remaining());
        buf.put_slice(&self.out[self.out_pos..self.out_pos + n]);
        self.out_pos += n;
        if self.out_pos == self.out.len() {
            self.out.clear();
            self.out_pos = 0;
        }
        true
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for H2AuthStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if this.drain_out(buf) {
                return Poll::Ready(Ok(()));
            }
            this.process_in_buf();
            if this.drain_out(buf) {
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            // Direct zero-copy fast paths when no framed bytes are buffered.
            match this.state {
                State::Passthrough if this.in_buf.is_empty() => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                State::ForwardPayload { remaining } if this.in_buf.is_empty() && remaining > 0 => {
                    let cap = buf.remaining().min(remaining);
                    let mut sub = buf.take(cap);
                    return match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            // SAFETY: `sub` wrote `n` initialized bytes into `buf`'s unfilled region.
                            unsafe { buf.assume_init(n) };
                            buf.advance(n);
                            if n == 0 {
                                this.eof = true;
                            } else if n >= remaining {
                                this.state = State::FrameHeader;
                            } else {
                                this.state = State::ForwardPayload { remaining: remaining - n };
                            }
                            Poll::Ready(Ok(()))
                        }
                    };
                }
                _ => {}
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                        if !this.in_buf.is_empty() {
                            this.out.extend_from_slice(&this.in_buf);
                            this.in_buf.clear();
                        }
                        if this.drain_out(buf) {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.in_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for H2AuthStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Rewrites any invalid literal `:authority` value in an HTTP/2 `HEADERS`
/// frame to a valid `http::uri::Authority` of identical uncompressed length.
/// Malformed or valid frames are left byte-for-byte untouched so `h2` handles
/// them directly.
fn rewrite_headers_frame(frame: &mut Vec<u8>) {
    if frame.len() < FRAME_HEADER_LEN || frame[3] != FRAME_TYPE_HEADERS {
        return;
    }
    let payload_len = ((frame[0] as usize) << 16) | ((frame[1] as usize) << 8) | (frame[2] as usize);
    if FRAME_HEADER_LEN + payload_len != frame.len() {
        return;
    }
    let flags = frame[4];
    let mut hdr_start = FRAME_HEADER_LEN;
    let mut hdr_end = frame.len();
    if flags & FLAG_PADDED != 0 {
        if hdr_start >= hdr_end {
            return;
        }
        let pad_len = frame[hdr_start] as usize;
        hdr_start += 1;
        if pad_len > hdr_end - hdr_start {
            return;
        }
        hdr_end -= pad_len;
    }
    if flags & FLAG_PRIORITY != 0 {
        if hdr_end - hdr_start < 5 {
            return;
        }
        hdr_start += 5;
    }

    let block = &frame[hdr_start..hdr_end];
    let mut edits: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;
    while pos < block.len() {
        let b = block[pos];
        if b & 0x80 != 0 {
            // Indexed Header Field (RFC 7541 §6.1)
            let Some((_, n)) = decode_int(&block[pos..], 7) else { return };
            pos += n;
        } else if b & 0xe0 == 0x20 {
            // Dynamic Table Size Update (RFC 7541 §6.3)
            let Some((_, n)) = decode_int(&block[pos..], 5) else { return };
            pos += n;
        } else {
            // Literal Header Field (RFC 7541 §6.2)
            let prefix = if b & 0xc0 == 0x40 { 6 } else { 4 };
            let Some((name_idx, n)) = decode_int(&block[pos..], prefix) else { return };
            pos += n;
            let is_authority = if name_idx == 1 {
                // Static table index 1 is `:authority`.
                true
            } else if name_idx == 0 {
                let Some((name_h, name_bytes, consumed)) = parse_hpack_str(&block[pos..]) else { return };
                pos += consumed;
                if name_h {
                    huffman_decode(name_bytes).is_ok_and(|n| n == b":authority")
                } else {
                    name_bytes == b":authority"
                }
            } else {
                false
            };

            let val_field_start = pos;
            let Some((val_h, val_bytes, consumed)) = parse_hpack_str(&block[pos..]) else { return };
            pos += consumed;
            let val_field_end = pos;

            if is_authority {
                let decoded_owned;
                let raw: &[u8] = if val_h {
                    let Ok(d) = huffman_decode(val_bytes) else { return };
                    decoded_owned = d;
                    &decoded_owned
                } else {
                    val_bytes
                };
                if !raw.is_empty() && !is_valid_authority(raw) {
                    let clean = sanitize_authority(raw);
                    let old_span = val_field_end - val_field_start;
                    let mut encoded = encode_hpack_str(&clean, false);
                    let projected = payload_len.saturating_sub(old_span).saturating_add(encoded.len());
                    if projected > DEFAULT_MAX_FRAME_SIZE && payload_len <= DEFAULT_MAX_FRAME_SIZE {
                        // Prefer Huffman so we never push a valid frame across
                        // the default 16 KiB SETTINGS_MAX_FRAME_SIZE limit.
                        encoded = encode_hpack_str(&clean, true);
                        if payload_len.saturating_sub(old_span).saturating_add(encoded.len()) > DEFAULT_MAX_FRAME_SIZE {
                            // `'a'` has the shortest RFC 7541 Huffman code (5 bits),
                            // so encoding all `'a'` is always <= the original wire length.
                            let min_clean = vec![b'a'; raw.len()];
                            encoded = encode_hpack_str(&min_clean, true);
                        }
                    }
                    edits.push((hdr_start + val_field_start, hdr_start + val_field_end, encoded));
                }
            }
        }
    }

    if edits.is_empty() {
        return;
    }

    let mut new_frame = Vec::with_capacity(frame.len() + 32);
    let mut cursor = 0usize;
    for (start, end, replacement) in edits {
        new_frame.extend_from_slice(&frame[cursor..start]);
        new_frame.extend_from_slice(&replacement);
        cursor = end;
    }
    new_frame.extend_from_slice(&frame[cursor..]);

    let new_payload_len = new_frame.len() - FRAME_HEADER_LEN;
    if new_payload_len > 0x00ff_ffff {
        return;
    }
    new_frame[0] = ((new_payload_len >> 16) & 0xff) as u8;
    new_frame[1] = ((new_payload_len >> 8) & 0xff) as u8;
    new_frame[2] = (new_payload_len & 0xff) as u8;
    *frame = new_frame;
}

fn is_valid_authority(raw: &[u8]) -> bool {
    tonic::codegen::http::uri::Authority::try_from(raw).is_ok()
}

/// Produces a valid `http::uri::Authority` with the exact same byte length as
/// `raw` (requires `!raw.is_empty()`). Keeps ASCII alphanumerics and safe
/// interior dots, replacing percent-escapes/slashes/etc. with `-` (or `x` at
/// boundaries).
fn sanitize_authority(raw: &[u8]) -> Vec<u8> {
    let n = raw.len();
    let mut out = Vec::with_capacity(n);
    for (i, &b) in raw.iter().enumerate() {
        let edge = i == 0 || i + 1 == n;
        let c = if b.is_ascii_alphanumeric() {
            b.to_ascii_lowercase()
        } else if !edge && b == b'.' && out.last().copied() != Some(b'.') {
            b'.'
        } else if !edge {
            b'-'
        } else {
            b'x'
        };
        out.push(c);
    }
    if is_valid_authority(&out) {
        out
    } else {
        vec![b'x'; n]
    }
}

/// Decodes an HPACK integer with an `N`-bit prefix (RFC 7541 §5.1).
fn decode_int(buf: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (first & mask) as usize;
    if val < mask as usize {
        return Some((val, 1));
    }
    let mut shift = 0u32;
    let mut idx = 1usize;
    loop {
        let b = *buf.get(idx)?;
        idx += 1;
        if shift >= 28 {
            return None;
        }
        val = val.checked_add(((b & 0x7f) as usize) << shift)?;
        shift += 7;
        if b & 0x80 == 0 {
            return Some((val, idx));
        }
    }
}

/// Parses an HPACK string literal (RFC 7541 §5.2), returning
/// `(is_huffman, raw_payload_bytes, total_bytes_consumed)`.
fn parse_hpack_str(buf: &[u8]) -> Option<(bool, &[u8], usize)> {
    let first = *buf.first()?;
    let h = (first & 0x80) != 0;
    let (len, header_len) = decode_int(buf, 7)?;
    let end = header_len.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((h, &buf[header_len..end], end))
}

fn encode_hpack_str(raw: &[u8], huffman: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if huffman {
        let encoded = huffman_encode(raw);
        encode_int(&mut out, 7, 0x80, encoded.len());
        out.extend_from_slice(&encoded);
    } else {
        encode_int(&mut out, 7, 0x00, raw.len());
        out.extend_from_slice(raw);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_headers_frame(stream_id: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut f = Vec::with_capacity(FRAME_HEADER_LEN + len);
        f.push(((len >> 16) & 0xff) as u8);
        f.push(((len >> 8) & 0xff) as u8);
        f.push((len & 0xff) as u8);
        f.push(FRAME_TYPE_HEADERS);
        f.push(flags);
        f.extend_from_slice(&stream_id.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn rewrites_grpc_go_percent_encoded_unix_authority_preserving_uncompressed_length() {
        let orig_auth = b"%2Frun%2Fkiri%2Fcri.sock";
        assert!(!is_valid_authority(orig_auth));

        // Realistic grpc-go 1.83 HEADERS block:
        // :method POST (0x83), :scheme http (0x86),
        // :path /runtime.v1.RuntimeService/Version (0x44 + literal),
        // :authority %2Frun%2Fkiri%2Fcri.sock (0x41 + Huffman literal, indexed!),
        // content-type application/grpc (0x5f + literal).
        let mut block = Vec::new();
        block.push(0x83); // :method POST
        block.push(0x86); // :scheme http
        block.push(0x44); // :path (indexed)
        block.extend_from_slice(&encode_hpack_str(b"/runtime.v1.RuntimeService/Version", true));
        block.push(0x41); // :authority (incremental indexing!)
        block.extend_from_slice(&encode_hpack_str(orig_auth, true));
        block.push(0x5f); // content-type (static index 31)
        block.extend_from_slice(&encode_hpack_str(b"application/grpc", true));

        let mut frame = make_headers_frame(1, 0x04, &block);
        rewrite_headers_frame(&mut frame);

        // Parse back the rewritten frame length and extract the rewritten :authority.
        let new_len = ((frame[0] as usize) << 16) | ((frame[1] as usize) << 8) | (frame[2] as usize);
        assert_eq!(new_len + FRAME_HEADER_LEN, frame.len());

        // Find the 0x41 (:authority) entry in the rewritten block.
        let rblock = &frame[FRAME_HEADER_LEN..];
        let mut pos = 2; // skip 0x83, 0x86
        assert_eq!(rblock[pos], 0x44);
        pos += 1;
        let (_, _, c) = parse_hpack_str(&rblock[pos..]).unwrap();
        pos += c;
        assert_eq!(rblock[pos], 0x41, "HPACK indexing bit must stay identical");
        pos += 1;
        let (h, val, c) = parse_hpack_str(&rblock[pos..]).unwrap();
        pos += c;
        let decoded = if h { huffman_decode(val).unwrap() } else { val.to_vec() };
        assert_eq!(decoded.len(), orig_auth.len(), "uncompressed byte length must match for HPACK dynamic table accounting");
        assert!(is_valid_authority(&decoded), "rewritten authority {:?} must be valid", String::from_utf8_lossy(&decoded));
        // Following header (content-type) must remain intact.
        assert_eq!(rblock[pos], 0x5f);
    }

    #[test]
    fn leaves_valid_authority_and_padded_priority_frames_intact() {
        let mut block = Vec::new();
        block.push(0x83);
        block.push(0x41);
        block.extend_from_slice(&encode_hpack_str(b"localhost", true));
        let original = make_headers_frame(1, 0x04, &block);
        let mut copy = original.clone();
        rewrite_headers_frame(&mut copy);
        assert_eq!(copy, original, "valid authority must not be modified");

        // PADDED + PRIORITY frame with invalid authority.
        let mut payload = Vec::new();
        payload.push(3); // pad_len = 3
        payload.extend_from_slice(&[0, 0, 0, 0, 15]); // 5-byte PRIORITY
        payload.push(0x01); // :authority without indexing
        payload.extend_from_slice(&encode_hpack_str(b"%2Ftmp%2Fs.sock", false));
        payload.extend_from_slice(&[0, 0, 0]); // 3 bytes padding
        let mut padded = make_headers_frame(3, 0x04 | FLAG_PADDED | FLAG_PRIORITY, &payload);
        rewrite_headers_frame(&mut padded);
        // Trailing 3 zero pad bytes preserved, authority fixed in-place.
        assert_eq!(&padded[padded.len() - 3..], &[0, 0, 0]);
        let (h, val, _) = parse_hpack_str(&padded[FRAME_HEADER_LEN + 1 + 5 + 1..]).unwrap();
        assert!(!h);
        assert_eq!(val.len(), b"%2Ftmp%2Fs.sock".len());
        assert!(is_valid_authority(val));
    }

    #[test]
    fn stream_handles_one_byte_reads_data_frames_and_passthrough() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            // 1. HTTP/2 stream with preface + SETTINGS + HEADERS (bad :authority) + DATA, read 1 byte at a time.
            let (mut client, server) = tokio::io::duplex(4096);
            let mut wrapped = H2AuthStream::new(server);

            let mut wire = Vec::new();
            wire.extend_from_slice(H2_PREFACE);
            // Empty SETTINGS frame (type 0x04)
            wire.extend_from_slice(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]);
            // HEADERS frame with percent-encoded :authority
            let mut hblock = vec![0x41];
            hblock.extend_from_slice(&encode_hpack_str(b"%2Frun%2Fkiri%2Fcri.sock", true));
            wire.extend_from_slice(&make_headers_frame(1, 0x04, &hblock));
            // DATA frame (type 0x00, 5 bytes)
            wire.extend_from_slice(&[0, 0, 5, 0x00, 0x01, 0, 0, 0, 1]);
            wire.extend_from_slice(b"hello");

            let writer = tokio::spawn(async move {
                client.write_all(&wire).await.unwrap();
                client.shutdown().await.unwrap();
            });

            let mut out = Vec::new();
            let mut one = [0u8; 1];
            while wrapped.read(&mut one).await.unwrap() == 1 {
                out.push(one[0]);
            }
            writer.await.unwrap();

            assert!(out.starts_with(H2_PREFACE));
            assert!(out.ends_with(b"hello"));
            // Verify the HEADERS frame inside `out` has been rewritten.
            let hdr_off = H2_PREFACE.len() + FRAME_HEADER_LEN; // after SETTINGS
            assert_eq!(out[hdr_off + 3], FRAME_TYPE_HEADERS);
            let hlen = ((out[hdr_off] as usize) << 16) | ((out[hdr_off + 1] as usize) << 8) | (out[hdr_off + 2] as usize);
            let (h, val, _) = parse_hpack_str(&out[hdr_off + FRAME_HEADER_LEN + 1..hdr_off + FRAME_HEADER_LEN + hlen]).unwrap();
            let decoded = if h { huffman_decode(val).unwrap() } else { val.to_vec() };
            assert!(is_valid_authority(&decoded));
            assert_eq!(decoded.len(), b"%2Frun%2Fkiri%2Fcri.sock".len());

            // 2. Non-HTTP/2 traffic passes through verbatim.
            let (mut client2, server2) = tokio::io::duplex(256);
            let mut wrapped2 = H2AuthStream::new(server2);
            client2.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            client2.shutdown().await.unwrap();
            let mut plain = Vec::new();
            wrapped2.read_to_end(&mut plain).await.unwrap();
            assert_eq!(plain, b"GET / HTTP/1.1\r\n\r\n");
        });
    }
}

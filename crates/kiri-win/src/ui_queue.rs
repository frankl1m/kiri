//! Bounded, coalescing script delivery queues and Docker multiplex frame
//! decoding for `kiri-win`.
//!
//! Kept platform-independent (`#[cfg(any(windows, test))]`) so deterministic
//! memory-cap, coalescing, and frame-decoding regression tests run on every
//! host as well as native Windows.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::{BTreeMap, VecDeque};

/// Maximum queued streaming (non-replaceable) scripts waiting for the UI thread.
pub const MAX_STREAM_ITEMS: usize = 512;
/// Maximum total UTF-8 bytes of streaming scripts waiting for the UI thread (8 MiB).
pub const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;
/// Safety ceiling on a single replaceable state payload (16 MiB).
pub const MAX_COALESCED_SLOT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum streaming scripts delivered per `WM_RUN` pump so Win32 input,
/// mouse, and paint messages always run between log bursts (#1317).
pub const MAX_DRAIN_STREAM_ITEMS: usize = 8;
/// Maximum streaming UTF-8 bytes delivered per `WM_RUN` pump (256 KiB).
pub const MAX_DRAIN_STREAM_BYTES: usize = 256 * 1024;

/// Maximum scripts held in `Ui::pending` while WebView2 is navigating (`!loaded`).
pub const MAX_PENDING_ITEMS: usize = 64;
/// Maximum total UTF-8 bytes held in `Ui::pending` while navigating (4 MiB).
pub const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;

/// Maximum Docker multiplexed log frame payload accepted before falling back to
/// raw text (16 MiB), preventing a corrupt/non-mux header from buffering up to 4 GiB.
pub const MAX_MUX_FRAME: usize = 16 * 1024 * 1024;

/// Extracts a static coalescing slot key from a serialized JSON event payload
/// (`{"type":"lists",...}`) when the event represents replaceable latest-state
/// data. Streaming/incremental events (`logs`, `term`, `notice`, `pull`, etc.)
/// return `None` so they preserve arrival order in the bounded ring buffer.
pub fn coalesce_key_for_json(json: &str) -> Option<&'static str> {
    let ty = extract_json_type(json.as_bytes())?;
    coalesce_key_for_type(ty)
}

pub fn coalesce_key_for_type(ty: &str) -> Option<&'static str> {
    match ty {
        "lists" => Some("lists"),
        "vm" => Some("vm"),
        "state" => Some("state"),
        "status" => Some("status"),
        "dockersock" => Some("dockersock"),
        "docker_state" => Some("docker_state"),
        "usage" => Some("usage"),
        "storage" => Some("storage"),
        "domains" => Some("domains"),
        "prefs" => Some("prefs"),
        "k8s" => Some("k8s"),
        "builds" => Some("builds"),
        "volumesizes" => Some("volumesizes"),
        "diskusage" => Some("diskusage"),
        "updatestate" => Some("updatestate"),
        _ => None,
    }
}

/// Scans `bytes` for a top-level `"type":"<value>"` or `"type": "<value>"` field.
/// Note: `serde_json::json!` sorts object keys alphabetically (`BTreeMap`), so
/// `"type"` may appear near the end of a large `lists` payload rather than byte 0.
fn extract_json_type(bytes: &[u8]) -> Option<&str> {
    const NEEDLE: &[u8] = b"\"type\"";
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                esc = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
            }
            b'"' if depth == 1 && bytes[i..].starts_with(NEEDLE) => {
                let mut j = i + NEEDLE.len();
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'"' {
                        let start = j + 1;
                        let mut end = start;
                        while end < bytes.len() && bytes[end] != b'"' && bytes[end] != b'\\' {
                            end += 1;
                        }
                        if end < bytes.len() && bytes[end] == b'"' {
                            return std::str::from_utf8(&bytes[start..end]).ok();
                        }
                    }
                }
                in_str = true;
                i += 1;
            }
            b'"' => {
                in_str = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

/// Cross-thread script delivery queue for `app::Handle`.
///
/// Replaceable state snapshots (`lists`, `vm`, `state`, `usage`, `storage`, …)
/// overwrite their slot in `O(1)` so at most one copy of each exists in memory
/// regardless of how long the Win32 UI thread stalls. Streaming/incremental
/// scripts (`logs`, `term`, …) sit in a FIFO `VecDeque` capped by both count
/// (`MAX_STREAM_ITEMS`) and bytes (`MAX_STREAM_BYTES`).
#[derive(Debug, Default)]
pub struct EvalQueue {
    coalesced_order: VecDeque<&'static str>,
    coalesced: BTreeMap<&'static str, String>,
    coalesced_bytes: usize,
    stream: VecDeque<String>,
    stream_bytes: usize,
    wake_posted: bool,
}

impl EvalQueue {
    pub const fn new() -> Self {
        Self {
            coalesced_order: VecDeque::new(),
            coalesced: BTreeMap::new(),
            coalesced_bytes: 0,
            stream: VecDeque::new(),
            stream_bytes: 0,
            wake_posted: false,
        }
    }

    /// Enqueues `js` (coalescing in-place when `key` is `Some`) and returns
    /// `true` iff the caller should post `WM_RUN` to wake the Win32 UI thread.
    pub fn push(&mut self, key: Option<&'static str>, js: String) -> bool {
        if let Some(k) = key {
            if js.len() > MAX_COALESCED_SLOT_BYTES {
                return false;
            }
            let new_len = js.len();
            if let Some(prev) = self.coalesced.insert(k, js) {
                self.coalesced_bytes = self.coalesced_bytes.saturating_sub(prev.len()) + new_len;
            } else {
                self.coalesced_order.push_back(k);
                self.coalesced_bytes += new_len;
            }
        } else {
            if js.len() > MAX_STREAM_BYTES {
                return false;
            }
            while !self.stream.is_empty()
                && (self.stream.len() >= MAX_STREAM_ITEMS || self.stream_bytes + js.len() > MAX_STREAM_BYTES)
            {
                if let Some(old) = self.stream.pop_front() {
                    self.stream_bytes = self.stream_bytes.saturating_sub(old.len());
                }
            }
            self.stream_bytes += js.len();
            self.stream.push_back(js);
        }
        if self.wake_posted {
            false
        } else {
            self.wake_posted = true;
            true
        }
    }

    /// Marks `wake_posted = true` if not already set, returning `true` when a
    /// `PostMessageW(WM_RUN)` is needed (shared with control `JOBS`/`BARE`).
    pub fn request_wake(&mut self) -> bool {
        if self.wake_posted {
            false
        } else {
            self.wake_posted = true;
            true
        }
    }

    /// Resets `wake_posted` when `PostMessageW` fails (e.g. Win32 message queue
    /// temporarily full) so a subsequent enqueue will retry waking the window.
    pub fn wake_failed(&mut self) {
        self.wake_posted = false;
    }

    /// Clears `wake_posted` at the start of `run_jobs()` before draining work.
    pub fn ack_wake(&mut self) {
        self.wake_posted = false;
    }

    /// Drains all coalesced snapshots (in first-seen key order) plus up to
    /// `max_items` streaming scripts / `max_bytes` UTF-8 bytes (always making
    /// forward progress on at least one queued streaming script). Returns `true`
    /// when more streaming scripts remain and the caller should post another
    /// `WM_RUN` wakeup after yielding to the Win32 message loop.
    pub fn drain_budget(
        &mut self,
        out: &mut Vec<(Option<&'static str>, String)>,
        max_items: usize,
        max_bytes: usize,
    ) -> bool {
        while let Some(k) = self.coalesced_order.pop_front() {
            if let Some(js) = self.coalesced.remove(k) {
                out.push((Some(k), js));
            }
        }
        self.coalesced_bytes = 0;

        let mut taken_items = 0usize;
        let mut taken_bytes = 0usize;
        while let Some(front) = self.stream.front() {
            if taken_items > 0 && (taken_items >= max_items || taken_bytes + front.len() > max_bytes) {
                break;
            }
            let js = self.stream.pop_front().unwrap();
            let len = js.len();
            self.stream_bytes = self.stream_bytes.saturating_sub(len);
            taken_items += 1;
            taken_bytes += len;
            out.push((None, js));
        }

        if self.stream.is_empty() {
            self.wake_posted = false;
            if self.stream.capacity() > 64 {
                self.stream.shrink_to(32);
            }
            if self.coalesced_order.capacity() > 32 {
                self.coalesced_order.shrink_to(16);
            }
            false
        } else {
            self.wake_posted = true;
            true
        }
    }

    /// Drains all coalesced snapshots (in first-seen key order) followed by
    /// streaming scripts (FIFO) into `out`.
    pub fn drain_into(&mut self, out: &mut Vec<(Option<&'static str>, String)>) {
        self.wake_posted = false;
        while let Some(k) = self.coalesced_order.pop_front() {
            if let Some(js) = self.coalesced.remove(k) {
                out.push((Some(k), js));
            }
        }
        self.coalesced_bytes = 0;
        while let Some(js) = self.stream.pop_front() {
            out.push((None, js));
        }
        self.stream_bytes = 0;
        if self.stream.capacity() > 64 {
            self.stream.shrink_to(32);
        }
        if self.coalesced_order.capacity() > 32 {
            self.coalesced_order.shrink_to(16);
        }
    }

    /// Drops streaming scripts (e.g. when hiding the window) while optionally
    /// keeping or clearing everything.
    pub fn clear(&mut self) {
        self.coalesced_order.clear();
        self.coalesced.clear();
        self.coalesced_bytes = 0;
        self.stream.clear();
        self.stream_bytes = 0;
        self.wake_posted = false;
        if self.stream.capacity() > 64 {
            self.stream.shrink_to(16);
        }
        if self.coalesced_order.capacity() > 32 {
            self.coalesced_order.shrink_to(16);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.coalesced.len() + self.stream.len()
    }

    #[cfg(test)]
    pub fn total_bytes(&self) -> usize {
        self.coalesced_bytes + self.stream_bytes
    }
}

/// Strictly bounded buffer for scripts arriving during the brief window between
/// `Ui::show()` requesting WebView2 and `NavigationCompleted` marking it loaded.
#[derive(Debug, Default)]
pub struct PendingScripts {
    items: VecDeque<(Option<&'static str>, String)>,
    bytes: usize,
}

impl PendingScripts {
    pub const fn new() -> Self {
        Self { items: VecDeque::new(), bytes: 0 }
    }

    pub fn push(&mut self, key: Option<&'static str>, js: String) {
        if js.len() > MAX_PENDING_BYTES {
            return;
        }
        if let Some(k) = key
            && let Some(slot) = self.items.iter_mut().find(|(ek, _)| *ek == Some(k))
        {
            let prev_len = slot.1.len();
            let next_total = self.bytes.saturating_sub(prev_len) + js.len();
            slot.1 = js;
            self.bytes = next_total;
            self.enforce_caps(Some(k));
            return;
        }
        while !self.items.is_empty()
            && (self.items.len() >= MAX_PENDING_ITEMS || self.bytes + js.len() > MAX_PENDING_BYTES)
        {
            if let Some((_, old)) = self.items.pop_front() {
                self.bytes = self.bytes.saturating_sub(old.len());
            }
        }
        self.bytes += js.len();
        self.items.push_back((key, js));
    }

    fn enforce_caps(&mut self, keep_key: Option<&'static str>) {
        while self.bytes > MAX_PENDING_BYTES && self.items.len() > 1 {
            if let Some(idx) = self.items.iter().position(|(k, _)| *k != keep_key)
                && let Some((_, old)) = self.items.remove(idx)
            {
                self.bytes = self.bytes.saturating_sub(old.len());
            } else {
                break;
            }
        }
    }

    pub fn drain(&mut self) -> Vec<String> {
        self.bytes = 0;
        let out: Vec<String> = self.items.drain(..).map(|(_, js)| js).collect();
        if self.items.capacity() > MAX_PENDING_ITEMS {
            self.items.shrink_to(16);
        }
        out
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.bytes = 0;
        if self.items.capacity() > 16 {
            self.items.shrink_to(0);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[cfg(test)]
    pub fn total_bytes(&self) -> usize {
        self.bytes
    }
}

/// Incremental decoder for Docker's 8-byte multiplexed log stream format
/// (`[stream_type, 0, 0, 0, len_be_u32]`), capping frame length at
/// `MAX_MUX_FRAME` and shrinking internal buffer capacity once drained.
#[derive(Debug, Default)]
pub struct MuxDecoder {
    pending: Vec<u8>,
}

impl MuxDecoder {
    pub const fn new() -> Self {
        Self { pending: Vec::new() }
    }

    pub fn push(&mut self, chunk: &[u8], mut on_frame: impl FnMut(bool, Vec<u8>)) {
        if chunk.is_empty() {
            return;
        }
        self.pending.extend_from_slice(chunk);
        while self.pending.len() >= 8 {
            let stream_type = self.pending[0];
            let valid_header = stream_type <= 2 && self.pending[1] == 0 && self.pending[2] == 0 && self.pending[3] == 0;
            let len = u32::from_be_bytes([self.pending[4], self.pending[5], self.pending[6], self.pending[7]]) as usize;
            if !valid_header || len > MAX_MUX_FRAME {
                let raw = std::mem::take(&mut self.pending);
                on_frame(false, raw);
                break;
            }
            if self.pending.len() < 8 + len {
                break;
            }
            let is_stderr = stream_type == 2;
            let payload = self.pending[8..8 + len].to_vec();
            self.pending.drain(..8 + len);
            on_frame(is_stderr, payload);
        }
        if self.pending.is_empty() && self.pending.capacity() > 64 * 1024 {
            self.pending.shrink_to(16 * 1024);
        }
    }

    #[cfg(test)]
    pub fn pending_capacity(&self) -> usize {
        self.pending.capacity()
    }

    #[cfg(test)]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesce_key_extracted_regardless_of_json_field_order() {
        // serde_json::json! sorts keys alphabetically (`containers` before `type`).
        let big_containers = "x".repeat(200 * 1024);
        let payload = serde_json::json!({
            "type": "lists",
            "containers": [big_containers],
            "images": [],
            "volumes": [],
            "networks": [],
        })
        .to_string();
        assert_eq!(coalesce_key_for_json(&payload), Some("lists"));

        // Nested `"type"` inside a container label must NOT be confused with top-level `"type"`.
        let log_payload = serde_json::json!({
            "id": "abc",
            "meta": {"type": "lists"},
            "parts": [{"e": false, "t": "hello"}],
            "type": "logs",
        })
        .to_string();
        assert_eq!(coalesce_key_for_json(&log_payload), None);

        assert_eq!(coalesce_key_for_json(r#"{"awake":true,"type":"vm","used_mib":512}"#), Some("vm"));
        assert_eq!(coalesce_key_for_json(r#"{"state":"running","type":"state"}"#), Some("state"));
        assert_eq!(coalesce_key_for_json(r#"{"kind":"ok","text":"hi","type":"notice"}"#), None);
    }

    #[test]
    fn eval_queue_coalesces_100k_emits_under_1_mib_and_coalesces_wakeups() {
        let mut q = EvalQueue::new();
        let lists_template = "c".repeat(300 * 1024); // ~300 KiB per lists emit (~30 GiB over 100k emits if unbounded!)
        let vm_template = r#"window.kiri && kiri.on({"type":"vm","awake":true,"used_mib":1024})"#.to_owned();
        let state_template = r#"window.kiri && kiri.on({"type":"state","state":"running"})"#.to_owned();

        let mut wakes = 0usize;
        for i in 0..100_000 {
            let lists_js = format!("window.kiri && kiri.on({{\"seq\":{i},\"data\":\"{lists_template}\",\"type\":\"lists\"}})");
            if q.push(Some("lists"), lists_js) {
                wakes += 1;
            }
            if q.push(Some("vm"), vm_template.clone()) {
                wakes += 1;
            }
            if q.push(Some("state"), state_template.clone()) {
                wakes += 1;
            }
        }

        // Only the very first push transitioned wake_posted false -> true!
        assert_eq!(wakes, 1, "expected exactly 1 PostMessageW wakeup while UI stalled");
        assert_eq!(q.len(), 3, "only 1 slot per replaceable state key may exist");
        assert!(
            q.total_bytes() < 512 * 1024,
            "100,000 emits (~30 GiB cumulative) must stay < 512 KiB in memory, got {} bytes",
            q.total_bytes()
        );

        let mut drained = Vec::new();
        q.drain_into(&mut drained);
        assert_eq!(drained.len(), 3);
        assert!(drained[0].1.contains("\"seq\":99999"), "latest lists snapshot must win");
        assert_eq!(q.total_bytes(), 0);
        // After draining, the next push triggers a fresh wakeup.
        assert!(q.push(Some("vm"), vm_template));
    }

    #[test]
    fn eval_queue_caps_streaming_items_and_bytes_strictly() {
        let mut q = EvalQueue::new();
        // Item-count cap (MAX_STREAM_ITEMS = 512)
        for i in 0..5_000 {
            q.push(None, format!("log-{i}"));
        }
        assert_eq!(q.len(), MAX_STREAM_ITEMS);

        let mut out = Vec::new();
        q.drain_into(&mut out);
        assert_eq!(out[0].1, format!("log-{}", 5_000 - MAX_STREAM_ITEMS));
        assert_eq!(out.last().unwrap().1, "log-4999");

        // Byte-size cap (MAX_STREAM_BYTES = 8 MiB)
        let chunk_64k = "x".repeat(64 * 1024);
        for _ in 0..1_000 {
            q.push(None, chunk_64k.clone());
            assert!(q.total_bytes() <= MAX_STREAM_BYTES);
        }
        assert!(q.total_bytes() <= MAX_STREAM_BYTES);
    }

    #[test]
    fn pending_scripts_coalesces_and_enforces_4mib_and_64_item_caps() {
        let mut p = PendingScripts::new();
        let big = "a".repeat(250 * 1024);
        for i in 0..10_000 {
            p.push(Some("lists"), format!("{i}:{big}"));
            p.push(None, format!("ev-{i}"));
            assert!(p.len() <= MAX_PENDING_ITEMS);
            assert!(p.total_bytes() <= MAX_PENDING_BYTES);
        }
        let drained = p.drain();
        assert!(drained.len() <= MAX_PENDING_ITEMS);
        assert!(drained.iter().any(|s| s.starts_with("9999:")));
        assert_eq!(p.total_bytes(), 0);

        // Byte cap with large unkeyed scripts
        let s200k = "b".repeat(200 * 1024);
        for _ in 0..100 {
            p.push(None, s200k.clone());
            assert!(p.total_bytes() <= MAX_PENDING_BYTES);
        }
        p.clear();
        assert_eq!(p.len(), 0);
        assert_eq!(p.total_bytes(), 0);
    }

    #[test]
    fn mux_decoder_caps_oversized_or_invalid_frames_and_shrinks_buffer() {
        let mut dec = MuxDecoder::new();
        let mut out = Vec::new();

        // Valid stdout (1) + stderr (2) frames split across chunks.
        let mut wire = Vec::new();
        wire.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 5]);
        wire.extend_from_slice(b"hello");
        wire.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 3]);
        wire.extend_from_slice(b"err");
        dec.push(&wire[..6], |e, b| out.push((e, b)));
        assert!(out.is_empty());
        dec.push(&wire[6..], |e, b| out.push((e, b)));
        assert_eq!(out, vec![(false, b"hello".to_vec()), (true, b"err".to_vec())]);

        // Corrupt/unframed header claiming ~4 GiB (`u32::MAX`) falls back immediately
        // as raw text instead of buffering 4 GiB in RAM.
        out.clear();
        let mut bogus = vec![1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        bogus.extend_from_slice(b"raw text payload");
        dec.push(&bogus, |e, b| out.push((e, b)));
        assert_eq!(out.len(), 1);
        assert!(!out[0].0);
        assert_eq!(out[0].1, bogus);
        assert_eq!(dec.pending_len(), 0);

        // Invalid stream type / non-zero padding also flushes immediately as raw text.
        out.clear();
        dec.push(b"plain unmuxed log line\n", |e, b| out.push((e, b)));
        assert_eq!(out, vec![(false, b"plain unmuxed log line\n".to_vec())]);

        // Transient large frame (>64 KiB) shrinks capacity back down once drained.
        out.clear();
        let payload = vec![b'z'; 256 * 1024];
        let mut big_frame = vec![1, 0, 0, 0];
        big_frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        big_frame.extend_from_slice(&payload[..128 * 1024]);
        dec.push(&big_frame, |e, b| out.push((e, b)));
        assert!(dec.pending_capacity() >= 128 * 1024);
        dec.push(&payload[128 * 1024..], |e, b| out.push((e, b)));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1.len(), 256 * 1024);
        assert!(dec.pending_capacity() <= 64 * 1024, "capacity did not shrink: {}", dec.pending_capacity());
    }

    #[test]
    fn drain_budget_yields_between_streaming_slices_and_rearms_wake() {
        let mut q = EvalQueue::new();
        assert!(q.push(Some("lists"), "lists()".into()));
        for i in 0..20 {
            assert!(!q.push(None, format!("log({i:02}, '{}')", "x".repeat(40 * 1024))));
        }

        // First slice drains all coalesced snapshots plus at most 256 KiB of streaming logs.
        let mut batch1 = Vec::new();
        let more1 = q.drain_budget(&mut batch1, MAX_DRAIN_STREAM_ITEMS, MAX_DRAIN_STREAM_BYTES);
        assert!(more1, "expected remaining stream items after first budgeted drain");
        assert_eq!(batch1[0].0, Some("lists"));
        let stream_in_b1 = batch1.iter().filter(|(k, _)| k.is_none()).count();
        assert!((1..=MAX_DRAIN_STREAM_ITEMS).contains(&stream_in_b1), "stream_in_b1={stream_in_b1}");
        // While more items remain, wake_posted stays armed so background threads do not spam WM_RUN.
        assert!(!q.push(None, "tail()".into()));

        // Drain the rest across subsequent slices until empty.
        let mut total_stream = stream_in_b1;
        let mut slices = 1usize;
        loop {
            let mut slice = Vec::new();
            let more = q.drain_budget(&mut slice, MAX_DRAIN_STREAM_ITEMS, MAX_DRAIN_STREAM_BYTES);
            total_stream += slice.len();
            slices += 1;
            if !more {
                break;
            }
        }
        assert_eq!(total_stream, 21);
        assert!(slices >= 3, "expected multiple yielding slices, got {slices}");
        assert_eq!(q.len(), 0);
        assert_eq!(q.total_bytes(), 0);
        // Once empty, the next push rearms WM_RUN wakeup.
        assert!(q.push(None, "fresh()".into()));
    }
}

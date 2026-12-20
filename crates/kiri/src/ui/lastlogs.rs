//! A stopped container's last log lines, for the page to say why it
//! stopped: the Mac's window and Windows' (crates/kiri-win, by #[path])
//! answer `lastlogs` with them. The page reads the reason from the lines.
//!
//! Also holds the paced, byte-bounded live log batcher (`LogBatcher` and
//! `run_paced_loop`) shared by container and Kubernetes log streams on macOS,
//! Linux, and Windows so high-volume 5,000-line bursts never flood WebView2 /
//! WebKit or stall the desktop compositor (#1317).

use std::collections::VecDeque;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// How many lines the page gets: enough for an image's whole start-up error.
pub const KEEP: usize = 60;

/// How far back the Logs tab starts: the page keeps this many lines
/// (`LOG_MAX` in index.html), and a log on disk can be far longer.
pub const LIVE_TAIL: usize = 5000;

/// Minimum interval between consecutive UI log flushes (~20 fps max) so a
/// container flooding stdout/stderr cannot saturate WebView2/WebKit or DWM.
pub const FLUSH_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum UTF-8 bytes sent to the page in a single log batch (128 KiB).
pub const MAX_BATCH_BYTES: usize = 128 * 1024;

/// Maximum queued bytes held inside `LogBatcher` before dropping the oldest
/// excess bytes (512 KiB). Fits a full 5,000-line tail of typical logs while
/// preventing unbounded memory growth under runaway 100 MB/s floods.
pub const MAX_PENDING_BYTES: usize = 512 * 1024;

/// Bounded capacity between a live log reader thread and its paced emitter.
pub const LIVE_CHAN_CAP: usize = 512;

/// Coalesces live log bytes by stream (`stdout`/`stderr`), bounds buffered
/// bytes to `MAX_PENDING_BYTES`, and emits chunks of at most `MAX_BATCH_BYTES`.
pub struct LogBatcher {
    parts: VecDeque<(bool, Vec<u8>)>,
    pending_bytes: usize,
    dropped_bytes: usize,
    max_batch_bytes: usize,
    max_pending_bytes: usize,
}

impl LogBatcher {
    pub fn new() -> Self {
        Self::with_limits(MAX_BATCH_BYTES, MAX_PENDING_BYTES)
    }

    pub fn with_limits(max_batch_bytes: usize, max_pending_bytes: usize) -> Self {
        Self {
            parts: VecDeque::new(),
            pending_bytes: 0,
            dropped_bytes: 0,
            max_batch_bytes: max_batch_bytes.max(1024),
            max_pending_bytes: max_pending_bytes.max(max_batch_bytes.max(1024)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.parts.is_empty() && self.dropped_bytes == 0
    }

    pub fn push(&mut self, is_err: bool, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some((last_err, last_buf)) = self.parts.back_mut()
            && *last_err == is_err
            && last_buf.len() + bytes.len() <= self.max_batch_bytes
        {
            last_buf.extend_from_slice(bytes);
        } else {
            self.parts.push_back((is_err, bytes.to_vec()));
        }
        self.pending_bytes += bytes.len();
        self.enforce_pending_cap();
    }

    fn enforce_pending_cap(&mut self) {
        while self.pending_bytes > self.max_pending_bytes {
            let excess = self.pending_bytes - self.max_pending_bytes;
            let parts_len = self.parts.len();
            let Some(front) = self.parts.front_mut() else {
                self.pending_bytes = 0;
                break;
            };
            if front.1.len() <= excess && parts_len > 1 {
                let (_, dropped) = self.parts.pop_front().unwrap();
                self.pending_bytes = self.pending_bytes.saturating_sub(dropped.len());
                self.dropped_bytes += dropped.len();
            } else {
                // Trim from the front of the single oversized chunk up to the
                // next newline (if one exists soon after `excess`) so we stay
                // aligned to line and UTF-8 boundaries.
                let mut cut = excess.min(front.1.len());
                if let Some(nl) = front.1[cut..].iter().position(|&b| b == b'\n')
                    && nl < 4096
                {
                    cut += nl + 1;
                } else {
                    while cut < front.1.len() && (front.1[cut] & 0b1100_0000) == 0b1000_0000 {
                        cut += 1;
                    }
                }
                if cut == 0 {
                    break;
                }
                front.1.drain(..cut);
                self.pending_bytes = self.pending_bytes.saturating_sub(cut);
                self.dropped_bytes += cut;
                if front.1.is_empty() {
                    self.parts.pop_front();
                }
                break;
            }
        }
    }

    /// How long to wait before the next flush. Returns `Duration::ZERO` when
    /// data is ready and `FLUSH_INTERVAL` has elapsed (or on the very first
    /// flush, so opening the Logs tab has zero artificial delay).
    pub fn next_timeout(&self, last_flush: Option<Instant>, now: Instant, interval: Duration) -> Duration {
        if self.is_empty() {
            return interval;
        }
        match last_flush {
            None => Duration::ZERO,
            Some(at) => interval.saturating_sub(now.saturating_duration_since(at)),
        }
    }

    /// Takes up to `max_batch_bytes` as coalesced `{"e": bool, "t": String}`
    /// parts ready for `kiri.on({ type: "logs" | "k8slogs", parts })`.
    pub fn take_batch(&mut self) -> Vec<Value> {
        let mut out: Vec<(bool, String)> = Vec::new();
        if self.dropped_bytes > 0 {
            let kb = (self.dropped_bytes + 1023) / 1024;
            out.push((false, format!("... skipped {kb} KB of logs (high output rate) ...\n")));
            self.dropped_bytes = 0;
        }
        let mut taken = 0usize;
        while taken < self.max_batch_bytes {
            let Some((is_err, mut buf)) = self.parts.pop_front() else {
                break;
            };
            let budget = self.max_batch_bytes - taken;
            let chunk = if buf.len() <= budget {
                self.pending_bytes = self.pending_bytes.saturating_sub(buf.len());
                buf
            } else {
                let mut split = budget;
                // Prefer splitting at the last newline within budget so lines stay intact.
                if let Some(nl) = buf[..split].iter().rposition(|&b| b == b'\n')
                    && nl > 0
                {
                    split = nl + 1;
                } else {
                    while split > 0 && (buf[split] & 0b1100_0000) == 0b1000_0000 {
                        split -= 1;
                    }
                    if split == 0 {
                        split = budget;
                    }
                }
                let rest = buf.split_off(split);
                self.pending_bytes = self.pending_bytes.saturating_sub(buf.len());
                self.parts.push_front((is_err, rest));
                buf
            };
            taken += chunk.len();
            let text = String::from_utf8_lossy(&chunk).replace("\r\n", "\n");
            if let Some((prev_err, prev_text)) = out.last_mut()
                && *prev_err == is_err
                && !prev_text.starts_with("... skipped ")
            {
                prev_text.push_str(&text);
            } else {
                out.push((is_err, text));
            }
            if taken >= self.max_batch_bytes {
                break;
            }
        }
        if self.parts.is_empty() && self.parts.capacity() > 64 {
            self.parts.shrink_to(16);
        }
        out.into_iter().map(|(e, t)| json!({"e": e, "t": t})).collect()
    }
}

/// Drains `rx` into a [`LogBatcher`] and invokes `on_batch` at most once per
/// `FLUSH_INTERVAL` (never exceeding `MAX_BATCH_BYTES` per call). Calls `on_end`
/// once the stream closes and all buffered chunks have been delivered.
pub fn run_paced_loop(
    rx: mpsc::Receiver<(bool, Vec<u8>)>,
    alive: impl Fn() -> bool,
    mut on_batch: impl FnMut(Vec<Value>),
    mut on_end: impl FnMut(),
) {
    let mut batcher = LogBatcher::new();
    let mut last_flush: Option<Instant> = None;
    loop {
        if !alive() {
            return;
        }
        let wait = batcher.next_timeout(last_flush, Instant::now(), FLUSH_INTERVAL);
        if wait.is_zero() && !batcher.is_empty() {
            // Pull any immediately ready chunks before flushing so adjacent
            // mux frames coalesce into a single JSON string.
            let mut disconnected = false;
            for _ in 0..128 {
                match rx.try_recv() {
                    Ok((e, bytes)) => batcher.push(e, &bytes),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
            if !alive() {
                return;
            }
            let parts = batcher.take_batch();
            if !parts.is_empty() {
                on_batch(parts);
                last_flush = Some(Instant::now());
            }
            if disconnected && batcher.is_empty() {
                if alive() {
                    on_end();
                }
                return;
            }
            continue;
        }
        match rx.recv_timeout(wait) {
            Ok((e, bytes)) => {
                batcher.push(e, &bytes);
                for _ in 0..64 {
                    match rx.try_recv() {
                        Ok((e2, b2)) => batcher.push(e2, &b2),
                        Err(_) => break,
                    }
                }
                if batcher.next_timeout(last_flush, Instant::now(), FLUSH_INTERVAL).is_zero() && !batcher.is_empty() {
                    if !alive() {
                        return;
                    }
                    let parts = batcher.take_batch();
                    if !parts.is_empty() {
                        on_batch(parts);
                        last_flush = Some(Instant::now());
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !batcher.is_empty() && alive() {
                    let parts = batcher.take_batch();
                    if !parts.is_empty() {
                        on_batch(parts);
                        last_flush = Some(Instant::now());
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                while !batcher.is_empty() && alive() {
                    let wait = batcher.next_timeout(last_flush, Instant::now(), FLUSH_INTERVAL);
                    if !wait.is_zero() {
                        std::thread::sleep(wait);
                        if !alive() {
                            return;
                        }
                    }
                    let parts = batcher.take_batch();
                    if !parts.is_empty() {
                        on_batch(parts);
                        last_flush = Some(Instant::now());
                    }
                }
                if alive() {
                    on_end();
                }
                return;
            }
        }
    }
}

/// The text of a `/containers/{id}/logs` answer, without Docker's 8-byte
/// frame headers unless the container has a TTY, as its last `keep` lines.
pub fn lines(body: &[u8], tty: bool, keep: usize) -> Vec<String> {
    let mut text = Vec::with_capacity(body.len());
    if tty {
        text.extend_from_slice(body);
    } else {
        // [stream, 0, 0, 0, length u32 BE] then the data.
        let mut rest = body;
        while rest.len() >= 8 {
            let len = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
            let end = (8 + len).min(rest.len());
            text.extend_from_slice(&rest[8..end]);
            rest = &rest[end..];
        }
    }
    let text = String::from_utf8_lossy(&text);
    let all: Vec<String> = text.split('\n').map(|l| l.trim_end_matches('\r').to_owned()).filter(|l| !l.trim().is_empty()).collect();
    all[all.len().saturating_sub(keep)..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(stream: u8, s: &str) -> Vec<u8> {
        let mut f = vec![stream, 0, 0, 0];
        f.extend_from_slice(&(s.len() as u32).to_be_bytes());
        f.extend_from_slice(s.as_bytes());
        f
    }

    #[test]
    fn reads_framed_and_tty_logs() {
        let mut body = frame(1, "starting\n");
        body.extend(frame(2, "Error: You must specify POSTGRES_PASSWORD\n\n"));
        assert_eq!(lines(&body, false, 60), ["starting", "Error: You must specify POSTGRES_PASSWORD"]);
        assert_eq!(lines(b"a\r\nb\r\nc\r\n", true, 2), ["b", "c"]);
        assert!(lines(b"", false, 60).is_empty());
    }

    #[test]
    fn log_batcher_coalesces_caps_bytes_and_paces_5000_line_bursts() {
        // 1. Coalesces 500 consecutive stdout frames into a single JSON object.
        let mut b = LogBatcher::with_limits(4096, 16 * 1024);
        for i in 0..50 {
            b.push(false, format!("line {i}\n").as_bytes());
        }
        b.push(true, b"err line\n");
        let batch = b.take_batch();
        assert_eq!(batch.len(), 2, "expected 1 merged stdout + 1 stderr part: {batch:?}");
        assert_eq!(batch[0]["e"], false);
        assert!(batch[0]["t"].as_str().unwrap().contains("line 0\n") && batch[0]["t"].as_str().unwrap().contains("line 49\n"));
        assert_eq!(batch[1]["e"], true);
        assert_eq!(batch[1]["t"], "err line\n");
        assert!(b.is_empty());

        // 2. Caps a large 5,000-line burst to <= max_batch_bytes per flush and
        // drops oldest excess bytes cleanly when exceeding max_pending_bytes.
        let mut flood = LogBatcher::with_limits(2048, 8192);
        for i in 0..5000 {
            flood.push(false, format!("2026-12-12T10:00:00Z INFO req={i:05} payload=abcdef0123456789\n").as_bytes());
        }
        let mut total_batches = 0usize;
        let mut saw_skip_notice = false;
        let mut last_text = String::new();
        while !flood.is_empty() {
            let parts = flood.take_batch();
            total_batches += 1;
            let batch_bytes: usize = parts.iter().map(|p| p["t"].as_str().unwrap().len()).sum();
            assert!(batch_bytes <= 2048 + 128, "batch exceeded cap: {batch_bytes} bytes");
            for p in &parts {
                let t = p["t"].as_str().unwrap();
                if t.contains("skipped") {
                    saw_skip_notice = true;
                }
                last_text = t.to_owned();
            }
        }
        assert!(saw_skip_notice, "expected overflow skip notice for runaway flood");
        assert!(total_batches <= 6, "expected bounded batches after tail cap, got {total_batches}");
        assert!(last_text.contains("req=04999"), "newest tail line must be preserved: {last_text}");

        // 3. Pacing timer returns 0 on first flush, then waits FLUSH_INTERVAL.
        let mut paced = LogBatcher::new();
        paced.push(false, b"hello\n");
        let t0 = Instant::now();
        assert_eq!(paced.next_timeout(None, t0, FLUSH_INTERVAL), Duration::ZERO);
        let t1 = t0 + Duration::from_millis(10);
        assert_eq!(paced.next_timeout(Some(t0), t1, FLUSH_INTERVAL), Duration::from_millis(40));
        let t2 = t0 + FLUSH_INTERVAL;
        assert_eq!(paced.next_timeout(Some(t0), t2, FLUSH_INTERVAL), Duration::ZERO);
    }
}

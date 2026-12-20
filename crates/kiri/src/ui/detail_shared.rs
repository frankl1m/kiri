//! What a container's page does the same on every system: the Mac and Linux
//! window (detail.rs) and the Windows app (crates/kiri-win, by `#[path]`)
//! include this file. The streams that stay open, the terminal and the files
//! are each one's own; `spawn`, `emit` and `notice` are the including file's.

use serde_json::{Value, json};

use super::{emit, lastlogs, notice, spawn};
use crate::client;

pub fn inspect(id: String) {
    spawn("kiri-inspect", move || match client::get(&format!("/containers/{id}/json")) {
        Ok(info) => emit(json!({"type": "inspect", "id": id, "info": info}).to_string()),
        Err(e) => emit(notice("error", &e.to_string())),
    });
}

/// A stopped container's last lines (lastlogs.rs):
/// `{type: "lastlogs", id, lines}`; no lines if the log can't be read.
pub fn last_logs(id: String) {
    spawn("kiri-lastlogs", move || {
        let tty = client::get(&format!("/containers/{id}/json")).is_ok_and(|v| v["Config"]["Tty"] == true);
        let lines = client::request("GET", &format!("/containers/{id}/logs?stdout=1&stderr=1&tail={}", lastlogs::KEEP), None)
            .map(|r| lastlogs::lines(&r.body, tty, lastlogs::KEEP))
            .unwrap_or_default();
        emit(json!({"type": "lastlogs", "id": id, "lines": lines}).to_string());
    });
}

/// One line of Docker's stats stream, as the Overview tab shows it.
pub fn sample(id: &str, s: &Value) -> Value {
    let n = |v: &Value| v.as_f64().unwrap_or(0.0);
    let cpu_delta = n(&s["cpu_stats"]["cpu_usage"]["total_usage"]) - n(&s["precpu_stats"]["cpu_usage"]["total_usage"]);
    let sys_delta = n(&s["cpu_stats"]["system_cpu_usage"]) - n(&s["precpu_stats"]["system_cpu_usage"]);
    let cpus = n(&s["cpu_stats"]["online_cpus"]).max(1.0);
    let has_pre = s["precpu_stats"]["system_cpu_usage"].is_number();
    // A share of all the CPUs the container can use (100% = every one busy),
    // not docker's per-core figure, which reads 250% on a busy four-CPU engine.
    let cpu = if has_pre && sys_delta > 0.0 && cpu_delta >= 0.0 { (cpu_delta / sys_delta * 100.0).min(100.0) } else { 0.0 };
    let mem = n(&s["memory_stats"]["usage"]) - n(&s["memory_stats"]["stats"]["inactive_file"]);
    let io = |op: &str| {
        s["blkio_stats"]["io_service_bytes_recursive"].as_array().into_iter().flatten().filter(|e| e["op"] == op).map(|e| n(&e["value"])).sum::<f64>()
    };
    json!({
        "type": "stats", "id": id, "first": !has_pre,
        "cpu": (cpu * 1000.0).round() / 1000.0, "cpus": cpus,
        "mem": mem.max(0.0), "limit": n(&s["memory_stats"]["limit"]),
        "rx": n(&s["networks"]["eth0"]["rx_bytes"]), "tx": n(&s["networks"]["eth0"]["tx_bytes"]),
        "read": io("read"), "write": io("write"),
        "pids": n(&s["pids_stats"]["current"]),
    })
}

/// Drains valid UTF-8 from `buf`, leaving any incomplete trailing multi-byte
/// sequence (1–3 bytes) in `buf` for the next streamed chunk.
fn drain_utf8_chunk(buf: &mut Vec<u8>) -> String {
    let valid = match std::str::from_utf8(buf) {
        Ok(_) => buf.len(),
        Err(e) if e.error_len().is_none() => e.valid_up_to(),
        Err(_) => buf.len(),
    };
    let text = String::from_utf8_lossy(&buf[..valid]).replace("\r\n", "\n");
    buf.drain(..valid);
    text
}

/// One command, as `sh -c`, streaming partial output for longer-running
/// commands and finishing with its full output and exit code.
pub fn exec(id: String, cmd: String) {
    spawn("kiri-exec", move || {
        let mut pending = Vec::new();
        let mut last = std::time::Instant::now();
        let res = client::exec_stream(&id, &["sh", "-c", &cmd], |chunk| {
            pending.extend_from_slice(chunk);
            if pending.len() >= 32 * 1024 || last.elapsed() >= std::time::Duration::from_millis(12) {
                let text = drain_utf8_chunk(&mut pending);
                if !text.is_empty() {
                    emit(json!({"type": "exec-out", "id": id, "cmd": cmd, "chunk": text}).to_string());
                }
                last = std::time::Instant::now();
            }
        });
        let event = match res {
            Ok((code, output)) => json!({"type": "exec", "id": id, "cmd": cmd, "code": code, "output": output}),
            Err(e) => json!({"type": "exec", "id": id, "cmd": cmd, "code": -1, "output": e.to_string()}),
        };
        emit(event.to_string());
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn drain_utf8_chunk_preserves_split_multibyte_sequences_and_normalizes_crlf() {
        // "─" is U+2500 (0xE2 0x94 0x80). Split after 2 of its 3 bytes.
        let mut buf = b"hello\r\n\xe2\x94".to_vec();
        assert_eq!(super::drain_utf8_chunk(&mut buf), "hello\n");
        assert_eq!(buf, b"\xe2\x94");
        buf.extend_from_slice(b"\x80world\r\n");
        assert_eq!(super::drain_utf8_chunk(&mut buf), "─world\n");
        assert!(buf.is_empty());
    }

    /// The page says "of all N CPUs": four busy CPUs of four are 100%, not 400%.
    #[test]
    fn cpu_is_a_share_of_every_cpu() {
        let s = serde_json::json!({
            "cpu_stats": {"cpu_usage": {"total_usage": 3_000}, "system_cpu_usage": 4_000, "online_cpus": 4},
            "precpu_stats": {"cpu_usage": {"total_usage": 1_000}, "system_cpu_usage": 2_000},
        });
        assert_eq!(super::sample("c1", &s)["cpu"], 100.0);
        // A nearly idle container isn't rounded to nothing.
        let mut idle = s.clone();
        idle["cpu_stats"]["cpu_usage"]["total_usage"] = 1_001.into();
        idle["cpu_stats"]["system_cpu_usage"] = 10_000.into();
        assert_eq!(super::sample("c1", &idle)["cpu"], 0.013);
    }
}

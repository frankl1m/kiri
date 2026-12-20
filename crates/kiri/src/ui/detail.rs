//! A container's own page: its details, live logs, a command line and its
//! files. Each runs on its own thread, so a slow container never stalls the
//! window or the engine thread.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::UNIX_EPOCH;

use serde_json::{Value, json};

use super::{emit, notice};
use crate::client;

/// The one log stream the page shows, so opening another ends it. Each
/// stream has a generation: one that has been replaced sends nothing more,
/// even what it had already read.
static LOGS: Mutex<Option<UnixStream>> = Mutex::new(None);
static LOGS_GEN: AtomicU64 = AtomicU64::new(0);
/// The same for the live stats on the Overview tab.
static STATS: Mutex<Option<UnixStream>> = Mutex::new(None);
static STATS_GEN: AtomicU64 = AtomicU64::new(0);

/// A file preview's limit; larger files open in Finder (on Linux, Save to
/// Downloads) instead.
const PREVIEW_MAX: u64 = 256 * 1024;

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new().name(name.into()).spawn(f);
}

pub fn inspect(id: String) {
    spawn("kiri-inspect", move || match client::get(&format!("/containers/{id}/json")) {
        Ok(info) => emit(json!({"type": "inspect", "id": id, "info": info}).to_string()),
        Err(e) => emit(notice("error", &e.to_string())),
    });
}

/// Streams the container's output, the past first, then as it happens.
/// Batches of a few milliseconds keep a chatty container from flooding the page.
pub fn logs(id: String) {
    stop_logs();
    let generation = LOGS_GEN.load(Ordering::SeqCst);
    spawn("kiri-logs", move || {
        let tty = client::get(&format!("/containers/{id}/json")).is_ok_and(|v| v["Config"]["Tty"] == true);
        let mut stream = match client::Stream::open(&format!("/containers/{id}/logs?follow=1&stdout=1&stderr=1&tail={}", super::lastlogs::LIVE_TAIL)) {
            Ok(s) => s,
            Err(e) => return emit(notice("error", &super::trf("Logs: {error}", &[("error", &e)]))),
        };
        if let Ok(closer) = stream.closer() {
            *LOGS.lock().unwrap_or_else(|e| e.into_inner()) = Some(closer);
        }
        let (tx, rx) = mpsc::sync_channel::<(bool, Vec<u8>)>(super::lastlogs::LIVE_CHAN_CAP);
        let flush_id = id.clone();
        spawn("kiri-logs-emit", move || {
            super::lastlogs::run_paced_loop(
                rx,
                || LOGS_GEN.load(Ordering::SeqCst) == generation,
                |parts| emit(json!({"type": "logs", "id": flush_id, "parts": parts}).to_string()),
                || emit(json!({"type": "logs-end", "id": flush_id}).to_string()),
            );
        });
        let mut pending = Vec::new();
        while let Some(c) = stream.next() {
            if LOGS_GEN.load(Ordering::SeqCst) != generation {
                break;
            }
            if tty {
                if tx.send((false, c)).is_err() {
                    break;
                }
                continue;
            }
            // Docker's 8-byte frame headers: stream, 3 zero bytes, big-endian length.
            pending.extend_from_slice(&c);
            let mut off = 0usize;
            let mut disconnected = false;
            while pending.len() - off >= 8 {
                let len = u32::from_be_bytes([pending[off + 4], pending[off + 5], pending[off + 6], pending[off + 7]]) as usize;
                if pending.len() - off < 8 + len {
                    break;
                }
                let err = pending[off] == 2;
                let data = pending[off + 8..off + 8 + len].to_vec();
                off += 8 + len;
                if LOGS_GEN.load(Ordering::SeqCst) != generation || tx.send((err, data)).is_err() {
                    disconnected = true;
                    break;
                }
            }
            if off > 0 {
                pending.drain(..off);
            }
            if disconnected {
                break;
            }
        }
    });
}

/// A stopped container's last lines (crates/kiri/src/ui/lastlogs.rs):
/// `{type: "lastlogs", id, lines}`; no lines if the log can't be read.
pub fn last_logs(id: String) {
    spawn("kiri-lastlogs", move || {
        let tty = client::get(&format!("/containers/{id}/json")).is_ok_and(|v| v["Config"]["Tty"] == true);
        let lines = client::request("GET", &format!("/containers/{id}/logs?stdout=1&stderr=1&tail={}", super::lastlogs::KEEP), None)
            .map(|r| super::lastlogs::lines(&r.body, tty, super::lastlogs::KEEP))
            .unwrap_or_default();
        emit(json!({"type": "lastlogs", "id": id, "lines": lines}).to_string());
    });
}

pub fn stop_logs() {
    LOGS_GEN.fetch_add(1, Ordering::SeqCst);
    if let Some(s) = LOGS.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
}

/// Live figures for the Overview tab, once a second, as Docker's stats
/// stream gives them: CPU % across the VM's CPUs, memory (page cache left
/// out, as `docker stats` does), network and disk totals, processes.
pub fn stats(id: String) {
    stop_stats();
    let generation = STATS_GEN.load(Ordering::SeqCst);
    spawn("kiri-stats", move || {
        let Ok(mut stream) = client::Stream::open(&format!("/containers/{id}/stats?stream=1")) else { return };
        if let Ok(closer) = stream.closer() {
            *STATS.lock().unwrap_or_else(|e| e.into_inner()) = Some(closer);
        }
        let mut pending = Vec::new();
        while let Some(c) = stream.next() {
            if STATS_GEN.load(Ordering::SeqCst) != generation {
                return;
            }
            pending.extend_from_slice(&c);
            while let Some(i) = pending.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = pending.drain(..=i).collect();
                if let Ok(s) = serde_json::from_slice::<Value>(&line) {
                    emit(sample(&id, &s).to_string());
                }
            }
        }
        if STATS_GEN.load(Ordering::SeqCst) == generation {
            emit(json!({"type": "stats-end", "id": id}).to_string());
        }
    });
}

fn sample(id: &str, s: &Value) -> Value {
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

pub fn stop_stats() {
    STATS_GEN.fetch_add(1, Ordering::SeqCst);
    if let Some(s) = STATS.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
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

/// A full interactive shell in a terminal window (Terminal.app on the Mac), through the docker CLI.
pub fn terminal(name: &str) -> io::Result<()> {
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) {
        return Err(io::Error::other("not a container name"));
    }
    let docker = client::docker_cli().ok_or_else(|| io::Error::other("no docker CLI found"))?;
    let line = format!("'{}' --context kiri exec -it {name} sh -c 'exec $(command -v bash || command -v sh)'", docker.display());
    // A .command file Terminal opens, rather than scripting Terminal, which
    // would make macOS ask for permission to control it. It removes itself.
    let dir = super::state_dir().ok_or_else(|| io::Error::other("HOME is not set"))?.join("run");
    std::fs::create_dir_all(&dir)?;
    let file = dir.join(format!("shell-{name}.command"));
    std::fs::write(&file, format!("#!/bin/sh\nrm -f \"$0\"\nexec {line}\n"))?;
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    #[cfg(target_os = "macos")]
    std::process::Command::new("/usr/bin/open").args(["-a", "Terminal"]).arg(&file).spawn()?;
    #[cfg(target_os = "linux")]
    linux_terminal(&file)?;
    Ok(())
}

/// The first terminal app found runs the script: Debian's chosen one, then
/// GNOME's (Ptyxis, then the older GNOME Terminal), KDE's and xterm.
#[cfg(target_os = "linux")]
fn linux_terminal(file: &std::path::Path) -> io::Result<()> {
    let tries: [(&str, &[&str]); 5] = [("x-terminal-emulator", &["-e"]), ("ptyxis", &["--new-window", "--"]), ("gnome-terminal", &["--"]), ("konsole", &["-e"]), ("xterm", &["-e"])];
    for (app, args) in tries {
        let mut cmd = std::process::Command::new(app);
        cmd.args(args).arg(file);
        crate::fontconfig::restore_user_env(&mut cmd);
        match cmd.spawn() {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    let _ = std::fs::remove_file(file);
    Err(io::Error::other("no terminal app found"))
}

/// The container's root on the Mac (the Finder view), and `path` inside it.
/// Only plain components are allowed, so nothing outside the container is read.
/// `host_path`, once the engine's files are really at `~/Kiri`. On the Mac
/// they are there only while the engine's Finder mount is: it is skipped
/// when the folder already holds the person's own files, and those must
/// never be listed as the container's.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn shown_path(name: &str, path: &str) -> io::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    if !crate::daemon::nfs::is_mounted() {
        let dir = crate::daemon::nfs::mount_point().map_or_else(|_| "~/Kiri".into(), |d| d.display().to_string());
        return Err(io::Error::other(format!("Container files show through {dir}, and the engine has nothing mounted there now. If {dir} has your own files in it, Kiri leaves them alone: move them and restart the engine.")));
    }
    host_path(name, path)
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn host_path(name: &str, path: &str) -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| io::Error::other("HOME is not set"))?;
    let root = home.join(crate::flavor::APP.get()).join(name);
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        return Err(io::Error::other("not a container name"));
    }
    let rel = Path::new(path.trim_start_matches('/'));
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(io::Error::other("not a path in the container"));
    }
    Ok(root.join(rel))
}

pub fn files(name: String, path: String) {
    spawn("kiri-files", move || {
        let event = match list(&name, &path) {
            Ok(entries) => json!({"type": "files", "name": name, "path": path, "entries": entries}),
            Err(e) => json!({"type": "files", "name": name, "path": path, "entries": [], "error": e.to_string()}),
        };
        emit(event.to_string());
    });
}

/// The folder's entries. On a Linux host a container's files are not under
/// `~/Kiri` (that is the Mac's Finder mount): the engine is asked (#1346).
fn list(name: &str, path: &str) -> io::Result<Vec<Value>> {
    #[cfg(target_os = "linux")]
    return super::containerfiles::list(name, path);
    #[cfg(not(target_os = "linux"))]
    list_shown(name, path)
}

#[cfg(not(target_os = "linux"))]
fn list_shown(name: &str, path: &str) -> io::Result<Vec<Value>> {
    let dir = shown_path(name, path)?;
    let mut entries: Vec<Value> = Vec::new();
    for e in std::fs::read_dir(&dir)?.flatten() {
        let link = e.file_type().is_ok_and(|t| t.is_symlink());
        let meta = std::fs::metadata(e.path()).or_else(|_| e.metadata());
        let (is_dir, size, mtime) = meta.map_or((false, 0, 0), |m| {
            (m.is_dir(), m.len(), m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs()))
        });
        entries.push(json!({"name": e.file_name().to_string_lossy(), "dir": is_dir, "size": size, "mtime": mtime, "link": link}));
    }
    entries.sort_by(|a, b| (b["dir"].as_bool(), a["name"].as_str()).cmp(&(a["dir"].as_bool(), b["name"].as_str())));
    Ok(entries)
}

pub fn preview(name: String, path: String) {
    spawn("kiri-preview", move || {
        let event = match read_text(&name, &path) {
            Ok(Some(text)) => json!({"type": "preview", "name": name, "path": path, "text": text}),
            Ok(None) => json!({"type": "preview", "name": name, "path": path, "binary": true}),
            Err(e) => json!({"type": "preview", "name": name, "path": path, "error": e.to_string()}),
        };
        emit(event.to_string());
    });
}

/// The file's text, or `None` when it is binary or too large to show.
fn read_text(name: &str, path: &str) -> io::Result<Option<String>> {
    #[cfg(target_os = "linux")]
    return super::containerfiles::read_text(name, path, PREVIEW_MAX);
    #[cfg(not(target_os = "linux"))]
    read_shown(name, path)
}

#[cfg(not(target_os = "linux"))]
fn read_shown(name: &str, path: &str) -> io::Result<Option<String>> {
    let file = shown_path(name, path)?;
    if std::fs::metadata(&file)?.len() > PREVIEW_MAX {
        return Ok(None);
    }
    let bytes = std::fs::read(&file)?;
    Ok(String::from_utf8(bytes).ok().filter(|t| !t.contains('\0')))
}

/// Copies a file out of the container into ~/Downloads (keeping one already
/// there: `name 2.ext`), then shows it.
pub fn download(name: &str, path: &str) -> io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| io::Error::other("HOME is not set"))?;
        super::containerfiles::download(name, path, &home.join("Downloads"))
    }
    #[cfg(not(target_os = "linux"))]
    download_shown(name, path)
}

#[cfg(not(target_os = "linux"))]
fn download_shown(name: &str, path: &str) -> io::Result<PathBuf> {
    let from = shown_path(name, path)?;
    let file = from.file_name().ok_or_else(|| io::Error::other("not a file"))?.to_owned();
    let downloads = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| io::Error::other("HOME is not set"))?.join("Downloads");
    let mut to = downloads.join(&file);
    let (stem, ext) = (Path::new(&file).file_stem().unwrap_or_default().to_string_lossy().into_owned(), Path::new(&file).extension().map(|e| format!(".{}", e.to_string_lossy())));
    let mut n = 2;
    while to.exists() {
        to = downloads.join(format!("{stem} {n}{}", ext.as_deref().unwrap_or("")));
        n += 1;
    }
    std::fs::copy(&from, &to)?;
    Ok(to)
}

/// Shows the file or folder in Finder.
pub fn reveal(name: &str, path: &str) -> io::Result<()> {
    // No folder on a Linux host holds them; the page offers Save to Downloads.
    #[cfg(target_os = "linux")]
    {
        let _ = (name, path);
        Err(io::Error::other("a container's files are not in a folder on this computer: use Save to Downloads"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let p = shown_path(name, path)?;
        super::reveal(&p);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// Against a running daemon with a running `myapp` nginx container:
    /// `KIRI_LIVE=1 cargo test -p kiri live_container_page -- --nocapture`.
    #[test]
    fn live_container_page() {
        if std::env::var_os("KIRI_LIVE").is_none() {
            return;
        }
        let mut s = crate::client::Stream::open("/containers/myapp/logs?follow=1&stdout=1&stderr=1").unwrap();
        let first = s.next().unwrap();
        assert!(first.len() > 8 && (first[0] == 1 || first[0] == 2), "framed output: {first:?}");
        s.closer().unwrap().shutdown(std::net::Shutdown::Both).unwrap();
        // What was already buffered may still come out, then it ends.
        assert!((0..10_000).any(|_| s.next().is_none()), "closer ends the stream");
        let etc = super::list("myapp", "/etc").unwrap();
        assert!(etc.iter().any(|e| e["name"] == "nginx" && e["dir"] == true), "{etc:?}");
        let conf = super::read_text("myapp", "/etc/nginx/nginx.conf").unwrap().unwrap();
        assert!(conf.contains("worker_processes"));
        assert_eq!(super::read_text("myapp", "/bin/busybox").unwrap(), None, "binary is not previewed");
        let (code, out) = crate::client::exec("myapp", &["sh", "-c", "nginx -v 2>&1; exit 3"]).unwrap();
        assert_eq!((code, out.contains("nginx version")), (3, true), "{out}");
        // Two stats samples: the second has a CPU figure and sane memory.
        let mut st = crate::client::Stream::open("/containers/myapp/stats?stream=1").unwrap();
        let mut lines = Vec::new();
        let mut buf = Vec::new();
        while lines.len() < 2 {
            buf.extend_from_slice(&st.next().unwrap());
            while let Some(i) = buf.iter().position(|&b| b == b'\n') {
                lines.push(super::sample("myapp", &serde_json::from_slice(&buf.drain(..=i).collect::<Vec<_>>()).unwrap()));
            }
        }
        let (a, b) = (&lines[0], &lines[1]);
        assert_eq!((a["first"].as_bool(), b["first"].as_bool()), (Some(true), Some(false)));
        let (cpu, mem, limit, pids) = (b["cpu"].as_f64().unwrap(), b["mem"].as_f64().unwrap(), b["limit"].as_f64().unwrap(), b["pids"].as_f64().unwrap());
        assert!((0.0..=400.0).contains(&cpu), "cpu {cpu}");
        assert!(mem > 1e6 && mem < limit, "mem {mem} of {limit}");
        assert!(pids >= 2.0, "nginx has a master and workers: {pids}");
        eprintln!("stats: cpu {cpu}% mem {mem} of {limit}, pids {pids}");
    }

    /// The Files tab on a Linux host (#1346), against an engine with a
    /// running `lf-run` and a stopped `lf-stopped` alpine container that
    /// `tests/linux-files.sh` makes: `KIRI_LIVE_FILES=1`, with `HOME` a
    /// folder of the test's own (Downloads goes there).
    #[cfg(target_os = "linux")]
    #[test]
    fn live_linux_files_tab() {
        if std::env::var_os("KIRI_LIVE_FILES").is_none() {
            return;
        }
        let names = |v: &[serde_json::Value]| v.iter().map(|e| e["name"].as_str().unwrap_or_default().to_owned()).collect::<Vec<_>>();
        let root = super::list("lf-run", "/").unwrap();
        assert!(root.iter().any(|e| e["name"] == "etc" && e["dir"] == true), "{:?}", names(&root));
        let data = super::list("lf-run", "/data").unwrap();
        let entry = |n: &str| data.iter().find(|e| e["name"] == n).unwrap_or_else(|| panic!("{n} in {:?}", names(&data))).clone();
        assert_eq!((entry("hello.txt")["size"].as_u64(), entry("hello.txt")["dir"].as_bool()), (Some(3), Some(false)));
        assert_eq!(entry("big.bin")["size"].as_u64(), Some(1 << 20));
        assert_eq!((entry("sub")["dir"].as_bool(), entry("link")["link"].as_bool(), entry("link")["dir"].as_bool()), (Some(true), Some(true), Some(false)));
        assert_eq!((entry("with space|bar")["size"].as_u64(), entry(".hidden")["size"].as_u64()), (Some(2), Some(2)));
        assert!(entry("hello.txt")["mtime"].as_u64().unwrap() > 1_600_000_000);
        // Folders first, then names.
        assert_eq!(names(&data).first().map(String::as_str), Some("sub"));

        assert_eq!(super::read_text("lf-run", "/data/hello.txt").unwrap().as_deref(), Some("hi\n"));
        assert_eq!(super::read_text("lf-run", "/data/link").unwrap().as_deref(), Some("hi\n"), "a link previews what it names");
        assert_eq!(super::read_text("lf-run", "/data/sub/up").unwrap().as_deref(), Some("hi\n"), "a relative link with ..");
        let long = format!("/data/{}.txt", "l".repeat(150));
        assert_eq!(super::read_text("lf-run", &long).unwrap().as_deref(), Some("long\n"), "a name past tar's 100 bytes");
        assert_eq!(super::read_text("lf-run", "/data/big.bin").unwrap(), None, "too large to preview");
        assert_eq!(super::read_text("lf-run", "/bin/busybox").unwrap(), None, "binary is not previewed");
        assert!(super::read_text("lf-run", "/data/sub").is_err(), "a folder is no file");
        assert!(super::read_text("lf-run", "/data/missing").is_err());
        assert!(super::read_text("lf-run", "/data/../etc/hostname").is_err(), "no `..`");
        assert!(super::list("lf-run", "/data/../..").is_err(), "no `..`");

        let first = super::download("lf-run", "/data/hello.txt").unwrap();
        let second = super::download("lf-run", "/data/hello.txt").unwrap();
        let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
        assert_eq!((first.clone(), second.clone()), (home.join("Downloads/hello.txt"), home.join("Downloads/hello 2.txt")));
        assert_eq!((std::fs::read(&first).unwrap(), std::fs::read(&second).unwrap()), (b"hi\n".to_vec(), b"hi\n".to_vec()));
        let big = super::download("lf-run", "/data/big.bin").unwrap();
        assert_eq!(std::fs::metadata(&big).unwrap().len(), 1 << 20);
        assert_eq!(std::fs::read(super::download("lf-run", "/data/link").unwrap()).unwrap(), b"hi\n", "a link saves the file it names");

        // A stopped container: its files are read as `docker cp` reads them,
        // while listing a folder needs it running.
        assert!(super::read_text("lf-stopped", "/etc/alpine-release").unwrap().unwrap().starts_with('3'));
        let e = super::list("lf-stopped", "/").unwrap_err().to_string();
        assert!(e.contains("while it runs"), "{e}");
        eprintln!("linux files tab: {} entries in /data, downloads {} and {}", data.len(), first.display(), second.display());
    }

    #[test]
    fn keeps_paths_inside_the_container() {
        assert!(super::host_path("web", "/etc/nginx/nginx.conf").unwrap().ends_with("Kiri/web/etc/nginx/nginx.conf"));
        assert!(super::host_path("web", "").unwrap().ends_with("Kiri/web"));
        assert!(super::host_path("web", "/etc/../../other").is_err());
        assert!(super::host_path("../web", "/").is_err());
        assert!(super::host_path("", "/").is_err());
    }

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
}

//! A container's own page: its details, live logs, a command line and its
//! files. Each runs on its own thread, so a slow container never stalls the
//! window or the engine thread.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc;
use std::time::UNIX_EPOCH;

use serde_json::{Value, json};

use super::live::Live;
use super::{emit, lastlogs, notice};
use crate::client;

#[path = "detail_shared.rs"]
mod shared;
use shared::sample;
pub use shared::{exec, inspect, last_logs};

/// The log stream and the live stats on the Overview tab.
static LOGS: Live<UnixStream> = Live::new(close);
static STATS: Live<UnixStream> = Live::new(close);

fn close(s: UnixStream) {
    let _ = s.shutdown(std::net::Shutdown::Both);
}

/// A file preview's limit; larger files open in Finder (on Linux, Save to
/// Downloads) instead.
const PREVIEW_MAX: u64 = 256 * 1024;

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new().name(name.into()).spawn(f);
}

/// Streams the container's output, the past first, then as it happens.
/// Batches of a few milliseconds keep a chatty container from flooding the page.
pub fn logs(id: String) {
    let generation = LOGS.stop();
    spawn("kiri-logs", move || {
        let tty = client::get(&format!("/containers/{id}/json")).is_ok_and(|v| v["Config"]["Tty"] == true);
        let mut stream = match client::Stream::open(&format!("/containers/{id}/logs?follow=1&stdout=1&stderr=1&tail={}", lastlogs::LIVE_TAIL)) {
            Ok(s) => s,
            Err(e) => {
                if LOGS.is(generation) {
                    emit(notice("error", &super::trf("Logs: {error}", &[("error", &e)])));
                }
                return;
            }
        };
        if stream.closer().is_ok_and(|c| !LOGS.keep(generation, c)) {
            return;
        }
        let (tx, rx) = mpsc::sync_channel::<(bool, Vec<u8>)>(lastlogs::LIVE_CHAN_CAP);
        let flush_id = id.clone();
        spawn("kiri-logs-emit", move || {
            lastlogs::run_paced_loop(
                rx,
                || LOGS.is(generation),
                |parts| emit(json!({"type": "logs", "id": flush_id, "parts": parts}).to_string()),
                || emit(json!({"type": "logs-end", "id": flush_id}).to_string()),
            );
        });
        let mut pending = Vec::new();
        while let Some(c) = stream.next() {
            if !LOGS.is(generation) {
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
                if !LOGS.is(generation) || tx.send((err, data)).is_err() {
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

pub fn stop_logs() {
    LOGS.stop();
}

/// Live figures for the Overview tab, once a second, as Docker's stats
/// stream gives them: CPU % across the VM's CPUs, memory (page cache left
/// out, as `docker stats` does), network and disk totals, processes.
pub fn stats(id: String) {
    let generation = STATS.stop();
    spawn("kiri-stats", move || {
        let Ok(mut stream) = client::Stream::open(&format!("/containers/{id}/stats?stream=1")) else { return };
        if stream.closer().is_ok_and(|c| !STATS.keep(generation, c)) {
            return;
        }
        let mut pending = Vec::new();
        while let Some(c) = stream.next() {
            if !STATS.is(generation) {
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
        if STATS.is(generation) {
            emit(json!({"type": "stats-end", "id": id}).to_string());
        }
    });
}

pub fn stop_stats() {
    STATS.stop();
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
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;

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

    /// Runs `test` again in a process of its own, with the engine this gives there.
    fn engine(test: &str) -> Option<UnixListener> {
        if std::env::var_os("KIRI_TEST_SWITCH").is_some() {
            return Some(UnixListener::bind(std::env::var_os("KIRI_SOCKET").unwrap()).unwrap());
        }
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let sock = std::env::temp_dir().join(format!("kiri-switch-{}-{n}.sock", std::process::id()));
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture", test.strip_prefix("kiri::").unwrap_or(test)])
            .env("KIRI_TEST_SWITCH", "1")
            .env("KIRI_SOCKET", &sock)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&sock);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&out.stderr));
        None
    }

    /// The next request that starts with `what`; a container's details are
    /// answered on the way.
    fn next(engine: &UnixListener, what: &str) -> UnixStream {
        use std::io::{Read, Write};
        loop {
            let (mut c, _) = engine.accept().unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                c.read_exact(&mut b).unwrap();
                req.push(b[0]);
            }
            if String::from_utf8_lossy(&req).starts_with(what) {
                return c;
            }
            c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        }
    }

    /// A container or a pod whose log can't open says so on its own page only.
    #[test]
    fn the_error_of_a_log_that_was_left_is_not_shown() {
        use std::io::Write;
        use super::super::{EMITTED, k8s};
        let Some(engine) = engine(concat!(module_path!(), "::the_error_of_a_log_that_was_left_is_not_shown")) else { return };
        let pod = || k8s::handle("logs", &serde_json::json!({"ns": "default", "pod": "web-0", "container": "nginx"}));
        let pages: [(&str, &dyn Fn(), &dyn Fn()); 2] = [
            ("GET /containers/a/logs", &|| super::logs("a".into()), &super::stop_logs),
            ("POST /containers/kiri-k8s/exec", &pod, &|| k8s::handle("logsstop", &serde_json::Value::Null)),
        ];
        for (what, start, stop) in pages {
            for left in [false, true] {
                EMITTED.lock().unwrap().clear();
                start();
                let mut c = next(&engine, what);
                if left {
                    stop();
                }
                c.write_all(b"HTTP/1.1 500 no\r\nContent-Length: 18\r\n\r\n{\"message\":\"gone\"}").unwrap();
                drop(c);
                let shown = || EMITTED.lock().unwrap().iter().any(|e| e.contains(r#""kind":"error""#));
                let until = std::time::Instant::now() + Duration::from_secs(if left { 1 } else { 20 });
                while !shown() && std::time::Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(20));
                }
                assert_eq!(shown(), !left, "{what}, left: {left}");
            }
        }
    }

    /// Switching from one container to another while the first one's stream
    /// is still opening: the first is closed, and leaving the page closes the
    /// second. In a process of its own, for its engine's socket.
    #[test]
    fn switching_fast_leaves_no_stream_open() {
        use std::io::{Read, Write};
        let Some(engine) = engine(concat!(module_path!(), "::switching_fast_leaves_no_stream_open")) else { return };
        let next = |what: &str| next(&engine, &format!("GET /containers/{what}"));
        let open = |c: &mut UnixStream| c.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        let closed = |c: &mut UnixStream| matches!(c.read(&mut [0u8; 1]), Ok(0));
        for (what, start, stop) in [("logs", super::logs as fn(String), super::stop_logs as fn()), ("stats", super::stats, super::stop_stats)] {
            start("a".into());
            let mut a = next(&format!("a/{what}"));
            start("b".into());
            let mut b = next(&format!("b/{what}"));
            open(&mut b);
            std::thread::sleep(Duration::from_millis(200));
            open(&mut a);
            assert!(closed(&mut a), "the {what} of the container that was left are closed");
            stop();
            assert!(closed(&mut b), "the {what} on the page are closed with it");
        }
    }

    #[test]
    fn keeps_paths_inside_the_container() {
        assert!(super::host_path("web", "/etc/nginx/nginx.conf").unwrap().ends_with("Kiri/web/etc/nginx/nginx.conf"));
        assert!(super::host_path("web", "").unwrap().ends_with("Kiri/web"));
        assert!(super::host_path("web", "/etc/../../other").is_err());
        assert!(super::host_path("../web", "/").is_err());
        assert!(super::host_path("", "/").is_err());
    }
}

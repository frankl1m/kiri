//! The window and `kiri` subcommands talk to `kiri daemon` the way the docker CLI does: HTTP over
//! the daemon's unix socket (or `\\.\pipe\kiri` on Windows). One short connection per request,
//! and one long-lived one for `/events`.

// Parts of this serve only the Mac (the window, boot timings).
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

#[cfg(any(unix, test))]
use std::ffi::OsStr;
#[cfg(unix)]
use std::io::{BufRead, BufReader};
#[cfg(windows)]
use std::io::Read;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(any(unix, test))]
use std::path::Component;
use std::path::PathBuf;
#[cfg(any(unix, test))]
use std::path::Path;
use std::time::Duration;

use serde_json::Value;

mod http;
pub use http::{Response, kiri_version};
#[cfg(unix)]
use http::chunk;
use http::{line_safe, refused};
#[cfg(unix)]
pub(crate) use http::head;
pub(crate) use http::{answer, stream_body};

/// What an answer that isn't HTTP is called.
const NO_STATUS: &str = "bad status line";

#[cfg(windows)]
pub const DEFAULT_PIPE: &str = r"\\.\pipe\kiri";

/// The Windows named pipe `kiri-win` serves the Docker API on.
#[cfg(windows)]
pub fn pipe() -> String {
    std::env::var("KIRI_PIPE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PIPE.to_owned())
}

#[cfg(unix)]
pub fn socket() -> io::Result<PathBuf> {
    let kiri_socket = std::env::var_os("KIRI_SOCKET");
    let home = std::env::var_os("HOME");
    #[cfg(target_os = "linux")]
    {
        let wsl_distro = std::env::var_os("WSL_DISTRO_NAME");
        let wsl_sockets_dir = PathBuf::from(crate::daemon::binds::wsl_kiri_dir()).join("sockets");
        socket_for(
            kiri_socket.as_deref(),
            Some(Path::new(SERVICE_SOCKET)),
            wsl_distro.as_deref(),
            Some(wsl_sockets_dir.as_path()),
            &[Path::new("/var/run/docker.sock"), Path::new("/run/docker.sock")],
            home.as_deref(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        socket_for(kiri_socket.as_deref(), None, None, None, &[], home.as_deref())
    }
}

#[cfg(any(unix, test))]
fn safe_wsl_distro(name: &str) -> bool {
    #[cfg(unix)]
    {
        crate::daemon::binds::valid_distro_name(name) && !name.contains("..")
    }
    #[cfg(not(unix))]
    {
        !name.is_empty()
            && !name.contains("..")
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }
}

#[cfg(any(unix, test))]
fn is_wsl_socket_path(target: &Path, wsl_sockets_dir: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(wsl_sockets_dir) else {
        return false;
    };
    let mut comps = rel.components();
    match (comps.next(), comps.next(), comps.next()) {
        (Some(Component::Normal(distro)), Some(Component::Normal(file)), None) => {
            distro.to_str().is_some_and(safe_wsl_distro) && file == "docker.sock"
        }
        _ => false,
    }
}

/// Whether a socket path is present on disk, treating `EACCES` on a parent
/// directory (such as a `0750` WSL integration socket directory) as present so
/// `check_alive` surfaces a clear permission-denied error instead of falling
/// back to a missing home socket.
#[cfg(any(unix, test))]
fn socket_present(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(_) => true,
        Err(e) => e.kind() == io::ErrorKind::PermissionDenied,
    }
}

#[cfg(any(unix, test))]
fn socket_for(
    kiri_socket: Option<&OsStr>,
    service_socket: Option<&Path>,
    wsl_distro: Option<&OsStr>,
    wsl_sockets_dir: Option<&Path>,
    docker_sock_links: &[&Path],
    home: Option<&OsStr>,
) -> io::Result<PathBuf> {
    if let Some(s) = kiri_socket {
        return Ok(PathBuf::from(s));
    }
    // Linux: the engine is the `kiri` system service (contrib/linux/kiri.service)
    // or a root-run `sudo kiri daemon` at `/run/kiri/docker.sock`.
    if let Some(service) = service_socket
        && socket_present(service)
    {
        return Ok(service.to_path_buf());
    }
    // WSL 2 integration: Kiri for Windows exposes per-distro sockets under
    // `/mnt/wsl/kiri/sockets/<distro>/docker.sock` and symlinks
    // `/var/run/docker.sock` to them.
    if let Some(wsl_dir) = wsl_sockets_dir {
        if let Some(distro) = wsl_distro.and_then(|d| d.to_str()).filter(|d| safe_wsl_distro(d)) {
            let candidate = wsl_dir.join(distro).join("docker.sock");
            if socket_present(&candidate) {
                return Ok(candidate);
            }
        }
        for link in docker_sock_links {
            if let Ok(target) = std::fs::read_link(link)
                && is_wsl_socket_path(&target, wsl_dir)
                && socket_present(&target)
            {
                return Ok(target);
            }
        }
    }
    let home = home.map(PathBuf::from).ok_or_else(|| io::Error::other("HOME is not set"))?;
    Ok(home.join(crate::flavor::STATE.get()).join("run/docker.sock"))
}

/// Where the Linux service's engine listens, for members of the `kiri` group.
#[cfg(target_os = "linux")]
pub const SERVICE_SOCKET: &str = "/run/kiri/docker.sock";

#[cfg(unix)]
fn op_header() -> String {
    crate::diag::op_header()
}

#[cfg(windows)]
fn op_header() -> String {
    String::new()
}

#[cfg(unix)]
fn connect_to(sock: &Path, timeout: Option<Duration>) -> io::Result<UnixStream> {
    let s = UnixStream::connect(sock)?;
    s.set_read_timeout(timeout)?;
    Ok(s)
}

#[cfg(unix)]
fn connect(timeout: Option<Duration>) -> io::Result<UnixStream> {
    connect_to(&socket()?, timeout)
}

#[cfg(windows)]
struct WinPipe(std::fs::File);

#[cfg(windows)]
impl WinPipe {
    fn open(name: &str) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        const ERROR_PIPE_BUSY: i32 = 231;
        const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
        const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
        unsafe extern "system" {
            fn SetNamedPipeHandleState(
                hNamedPipe: *mut core::ffi::c_void,
                lpMode: *const u32,
                lpMaxCollectionCount: *const u32,
                lpCollectDataTimeout: *const u32,
            ) -> i32;
        }
        for _ in 0..20 {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(name)
            {
                Ok(file) => {
                    // `kiri-win` serves `\\.\pipe\kiri` in message mode and ends
                    // unframed HTTP responses with a 0-byte message.
                    let mode = PIPE_READMODE_MESSAGE;
                    // SAFETY: `file` owns a valid handle for the duration of the call.
                    unsafe {
                        SetNamedPipeHandleState(
                            file.as_raw_handle(),
                            &mode,
                            std::ptr::null(),
                            std::ptr::null(),
                        );
                    }
                    return Ok(Self(file));
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("pipe {name} stayed busy")))
    }
}

#[cfg(windows)]
impl Read for WinPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        const ERROR_BROKEN_PIPE: i32 = 109;
        const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
        const ERROR_MORE_DATA: i32 = 234;
        match self.0.read(buf) {
            Ok(n) => Ok(n),
            Err(e) if e.raw_os_error() == Some(ERROR_MORE_DATA) => Ok(buf.len()),
            Err(e) if matches!(e.raw_os_error(), Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)) => Ok(0),
            Err(e) => Err(e),
        }
    }
}

#[cfg(windows)]
impl Write for WinPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// One request; the whole body is read, chunked or not.
pub fn request(method: &str, path: &str, body: Option<&Value>) -> io::Result<Response> {
    send(method, path, body, "")
}

/// A GET the window makes on its own (status, lists): it doesn't count as
/// use, so it never keeps an idle VM awake.
pub fn get_background(path: &str) -> io::Result<Value> {
    let r = request_background("GET", path, None)?;
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    Ok(r.json())
}

/// A request the window makes on its own: doesn't count as use or keep an idle VM awake.
pub fn request_background(method: &str, path: &str, body: Option<&Value>) -> io::Result<Response> {
    send(method, path, body, "X-Kiri-Background: 1\r\n")
}

#[cfg(unix)]
fn send(method: &str, path: &str, body: Option<&Value>, extra: &str) -> io::Result<Response> {
    send_to(&socket()?, method, path, body, extra)
}

#[cfg(unix)]
pub(crate) fn request_to(sock: &Path, method: &str, path: &str, body: Option<&Value>) -> io::Result<Response> {
    send_to(sock, method, path, body, "")
}

#[cfg(unix)]
fn send_to(sock: &Path, method: &str, path: &str, body: Option<&Value>, extra: &str) -> io::Result<Response> {
    line_safe(path)?;
    let mut s = connect_to(sock, Some(Duration::from_secs(120)))?;
    let payload = body.map(Value::to_string).unwrap_or_default();
    // The window's action this is part of, for the engine's log lines.
    let op = op_header();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n{extra}{op}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    s.write_all(req.as_bytes())?;
    answer(s)
}

#[cfg(windows)]
fn send(method: &str, path: &str, body: Option<&Value>, extra: &str) -> io::Result<Response> {
    send_to_pipe(&pipe(), method, path, body, extra)
}

#[cfg(windows)]
fn send_to_pipe(name: &str, method: &str, path: &str, body: Option<&Value>, extra: &str) -> io::Result<Response> {
    line_safe(path)?;
    let mut s = WinPipe::open(name)?;
    let payload = body.map(Value::to_string).unwrap_or_default();
    let op = op_header();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n{extra}{op}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    s.write_all(req.as_bytes())?;
    s.flush()?;
    answer(s)
}

/// A POST whose body `write` streams, chunked, so its length need not be
/// known first: `kiri import`'s copy of a container's writable layer. A
/// body `write` gives up on is never ended, so the daemon sees it cut
/// short, not as a whole one; if the daemon stopped reading first (it
/// refused the request), its answer is returned, which says why.
#[cfg(unix)]
pub fn post_stream(path: &str, content_type: &str, write: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<Response> {
    line_safe(path)?;
    line_safe(content_type)?;
    let s = connect(Some(Duration::from_secs(300)))?;
    let op = op_header();
    (&s).write_all(format!("POST {path} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n{op}Content-Type: {content_type}\r\nTransfer-Encoding: chunked\r\n\r\n").as_bytes())?;
    match stream_body(&s, write) {
        Ok(()) => answer(&s),
        Err(e) if refused(&e) => match answer(&s) {
            Ok(r) if !r.ok() => Ok(r),
            _ => Err(e),
        },
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
pub fn post_stream(path: &str, content_type: &str, write: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<Response> {
    line_safe(path)?;
    line_safe(content_type)?;
    let mut s = WinPipe::open(&pipe())?;
    let op = op_header();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n{op}Content-Type: {content_type}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    s.write_all(req.as_bytes())?;
    match stream_body(&mut s, write) {
        Ok(()) => answer(s),
        Err(e) if refused(&e) => match answer(s) {
            Ok(r) if !r.ok() => Ok(r),
            _ => Err(e),
        },
        Err(e) => Err(e),
    }
}

pub fn get(path: &str) -> io::Result<Value> {
    let r = request("GET", path, None)?;
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    Ok(r.json())
}

/// Whether the daemon answers at all.
pub fn alive() -> bool {
    send("GET", "/_ping", None, "X-Kiri-Background: 1\r\n").is_ok_and(|r| r.ok())
}

#[cfg(any(target_os = "linux", test))]
fn is_wsl_env(wsl_distro: Option<&OsStr>, wsl_interop_paths: &[&Path]) -> bool {
    wsl_distro.is_some_and(|s| !s.is_empty()) || wsl_interop_paths.iter().any(|p| p.exists())
}

fn not_running_message_for(is_linux: bool, is_wsl: bool) -> &'static str {
    if !is_linux {
        "Kiri isn't running. Open Kiri, or start it with `kiri daemon`"
    } else if is_wsl {
        "Kiri isn't running. Open Kiri on Windows (and enable this distro in Settings -> Resources -> WSL integration), or run `sudo kiri host-access $USER`"
    } else {
        "Kiri isn't running. Open Kiri, or run `sudo kiri host-access $USER` (or `sudo kiri daemon`)"
    }
}

/// Actionable OS-specific error text when the engine is not running.
pub fn not_running_message() -> &'static str {
    #[cfg(windows)]
    {
        "Kiri isn't running. Open Kiri, or start it with `kiri start`"
    }
    #[cfg(not(windows))]
    {
        #[cfg(target_os = "linux")]
        let wsl = is_wsl_env(
            std::env::var_os("WSL_DISTRO_NAME").as_deref(),
            &[Path::new("/proc/sys/fs/binfmt_misc/WSLInterop"), Path::new("/proc/sys/fs/binfmt_misc/WSLInterop-late")],
        );
        #[cfg(not(target_os = "linux"))]
        let wsl = false;
        not_running_message_for(cfg!(target_os = "linux"), wsl)
    }
}

#[cfg(any(unix, test))]
fn permission_denied_error(sock: &Path, is_linux: bool) -> io::Error {
    let msg = if is_linux {
        format!(
            "cannot connect to Kiri's socket ({}): permission denied. Run `sudo kiri host-access $USER` (or open Kiri) to grant access",
            sock.display()
        )
    } else {
        format!("cannot connect to Kiri's socket ({}): permission denied", sock.display())
    };
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

#[cfg(unix)]
fn check_alive_at(sock: &Path, not_running: &str) -> io::Result<()> {
    match send_to(sock, "GET", "/_ping", None, "X-Kiri-Background: 1\r\n") {
        Ok(r) if r.ok() => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(permission_denied_error(sock, cfg!(target_os = "linux"))),
        _ => Err(io::Error::new(io::ErrorKind::NotConnected, not_running)),
    }
}

#[cfg(unix)]
pub(crate) fn probe_socket(sock: &Path) -> io::Result<()> {
    check_alive_at(sock, not_running_message())
}

#[cfg(unix)]
pub(crate) fn get_background_at(sock: &Path, path: &str) -> io::Result<Value> {
    let r = send_to(sock, "GET", path, None, "X-Kiri-Background: 1\r\n")?;
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    Ok(r.json())
}

/// Probes the engine socket, distinguishing `PermissionDenied` (`EACCES`) from
/// the daemon not running and formatting OS-appropriate guidance.
pub fn check_alive() -> io::Result<()> {
    check_alive_with(not_running_message())
}

/// Like [`check_alive`], using `not_running` when the daemon is not running.
#[cfg(unix)]
pub fn check_alive_with(not_running: &str) -> io::Result<()> {
    let sock = socket()?;
    check_alive_at(&sock, not_running)
}

#[cfg(windows)]
pub fn check_alive_with(not_running: &str) -> io::Result<()> {
    let p = pipe();
    match send_to_pipe(&p, "GET", "/_ping", None, "X-Kiri-Background: 1\r\n") {
        Ok(r) if r.ok() => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("cannot connect to Kiri's pipe ({p}): permission denied"),
        )),
        _ => Err(io::Error::new(io::ErrorKind::NotConnected, not_running)),
    }
}

/// A POST whose answer is JSON lines arriving over time (a pull's
/// progress): `on_line` sees each as it comes. Returns the HTTP status.
/// `auth` is a registry sign-in for a pull (`X-Registry-Auth`, base64url).
/// `opened` gets the connection once it is made, so another thread can
/// shut it down to stop the request (Cancel on a pull).
#[cfg(unix)]
pub fn post_lines_closable(path: &str, auth: Option<&str>, opened: impl FnOnce(&UnixStream), on_line: impl FnMut(Value)) -> io::Result<u16> {
    post_lines_inner(path, auth, Some(Duration::from_secs(120)), opened, on_line)
}

/// Like `post_lines_closable` without a read timeout, for long-running
/// streamed operations such as `/kiri/images/scan` (first-time DB download).
#[cfg(unix)]
pub fn post_lines_unbounded(path: &str, on_line: impl FnMut(Value)) -> io::Result<u16> {
    post_lines_inner(path, None, None, |_| {}, on_line)
}

#[cfg(unix)]
fn post_lines_inner(path: &str, auth: Option<&str>, timeout: Option<Duration>, opened: impl FnOnce(&UnixStream), on_line: impl FnMut(Value)) -> io::Result<u16> {
    line_safe(path)?;
    if let Some(a) = auth {
        line_safe(a)?;
    }
    let auth = auth.map(|a| format!("X-Registry-Auth: {a}\r\n")).unwrap_or_default();
    let mut s = connect(timeout)?;
    opened(&s);
    let req = format!("POST {path} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n{auth}{}Content-Type: application/json\r\nContent-Length: 0\r\n\r\n", op_header());
    s.write_all(req.as_bytes())?;
    http::lines(s, on_line)
}

/// A POST of a JSON body whose answer is JSON lines arriving over time,
/// with no read timeout: a build can be quiet for as long as a step is.
/// Returns the HTTP status; a body that is not lines (an error) comes to
/// `on_line` as one value if it is JSON.
#[cfg(unix)]
pub fn post_json_lines(path: &str, body: &Value, on_line: impl FnMut(Value)) -> io::Result<u16> {
    line_safe(path)?;
    let mut s = connect(None)?;
    let payload = body.to_string();
    write!(s, "POST {path} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}", payload.len())?;
    http::lines(s, on_line)
}

/// Calls `on_event` for each event until the connection ends or it returns false.
#[cfg(unix)]
pub fn events(on_event: impl FnMut(Value) -> bool) -> io::Result<()> {
    stream_json_lines("/events", on_event)
}

/// Streams newline-delimited JSON objects from a chunked GET route on Kiri's socket.
#[cfg(unix)]
pub fn stream_json_lines(path: &str, on_event: impl FnMut(Value) -> bool) -> io::Result<()> {
    line_safe(path)?;
    let mut s = connect(None)?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: kiri\r\nX-Kiri-Background: 1\r\n\r\n").as_bytes())?;
    let mut r = BufReader::new(s);
    let (status, _, chunked) = head(&mut r)?;
    if status != 200 || !chunked {
        return Err(io::Error::other(format!("{path}: HTTP {status}")));
    }
    http::events(|| chunk(&mut r), on_event)
}

/// A long-lived streamed response, such as `logs?follow=1`, read chunk by
/// chunk. `closer` ends it from another thread.
#[cfg(unix)]
pub struct Stream {
    reader: BufReader<UnixStream>,
}

#[cfg(unix)]
impl Stream {
    pub fn open(path: &str) -> io::Result<Stream> {
        line_safe(path)?;
        let mut s = connect(None)?;
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: kiri\r\n\r\n").as_bytes())?;
        let mut reader = BufReader::new(s);
        let (status, _, chunked) = head(&mut reader)?;
        if status != 200 || !chunked {
            return Err(io::Error::other(format!("{path}: HTTP {status}")));
        }
        Ok(Stream { reader })
    }

    /// A handle whose `shutdown` makes `next` return `None`.
    pub fn closer(&self) -> io::Result<UnixStream> {
        self.reader.get_ref().try_clone()
    }

    pub fn next(&mut self) -> Option<Vec<u8>> {
        chunk(&mut self.reader).ok().flatten()
    }
}

/// Runs `cmd` in a running container and returns (exit code, output),
/// through the exec API with a terminal, so output arrives unframed.
#[cfg(unix)]
pub fn exec(container: &str, cmd: &[&str]) -> io::Result<(i64, String)> {
    exec_stream(container, cmd, |_| {})
}

/// Like [`exec`], calling `on_chunk` with raw bytes as they stream out of the
/// container before the command finishes.
#[cfg(unix)]
pub fn exec_stream(container: &str, cmd: &[&str], on_chunk: impl FnMut(&[u8])) -> io::Result<(i64, String)> {
    exec_stream_at(&socket()?, container, cmd, on_chunk)
}

#[cfg(unix)]
fn exec_stream_at(sock: &Path, container: &str, cmd: &[&str], mut on_chunk: impl FnMut(&[u8])) -> io::Result<(i64, String)> {
    let created = send_to(
        sock,
        "POST",
        &format!("/containers/{container}/exec"),
        Some(&serde_json::json!({"Cmd": cmd, "AttachStdout": true, "AttachStderr": true, "Tty": true})),
        "",
    )?;
    if !created.ok() {
        return Err(io::Error::other(created.error()));
    }
    let id = created.json()["Id"].as_str().unwrap_or_default().to_owned();
    let mut out = Vec::new();
    {
        let mut s = connect_to(sock, Some(Duration::from_secs(120)))?;
        let body = r#"{"Detach":false,"Tty":true}"#;
        let req = format!(
            "POST /exec/{id}/start HTTP/1.1\r\nHost: kiri\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes())?;
        let mut r = BufReader::new(s);
        let (status, _, _) = head(&mut r)?;
        if status != 101 && status != 200 {
            return Err(io::Error::other(format!("exec: HTTP {status}")));
        }
        loop {
            let buf = r.fill_buf()?;
            if buf.is_empty() {
                break;
            }
            on_chunk(buf);
            out.extend_from_slice(buf);
            let n = buf.len();
            r.consume(n);
        }
    }
    let inspected = send_to(sock, "GET", &format!("/exec/{id}/json"), None, "")?;
    if !inspected.ok() {
        return Err(io::Error::other(inspected.error()));
    }
    let code = inspected.json()["ExitCode"].as_i64().unwrap_or(-1);
    Ok((code, String::from_utf8_lossy(&out).replace("\r\n", "\n")))
}

/// A docker CLI: on PATH, else the one bundled in Kiri.app or `libexec/kiri/bin` (or Kiri's bin folder on Windows).
#[cfg(unix)]
pub fn docker_cli() -> Option<PathBuf> {
    let on_path = std::env::var_os("PATH")
        .and_then(|p| std::env::split_paths(&p).map(|d| d.join("docker")).find(|d| crate::tools::is_usable_docker_cli(d)));
    on_path
        .or_else(|| {
            let exe = std::env::current_exe().ok().map(|e| e.canonicalize().unwrap_or(e))?;
            let dir = exe.parent()?;
            [
                dir.join("../Resources/bin/docker"),
                dir.join("../libexec/kiri/bin/docker"),
                dir.join("docker"),
            ]
            .into_iter()
            .find(|d| d.is_file())
        })
        .or_else(lite_cli)
}

#[cfg(windows)]
pub fn docker_cli() -> Option<PathBuf> {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join("docker.exe")))
        .filter(|d| d.is_file());
    let local = || {
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
        [
            base.join("Kiri").join("bin").join("docker.exe"),
            base.join("Programs").join("Kiri").join("bin").join("docker.exe"),
            base.join("Programs").join("Kiri").join("docker.exe"),
        ]
        .into_iter()
        .find(|d| d.is_file())
    };
    let on_path = || {
        std::env::var_os("PATH")
            .and_then(|p| std::env::split_paths(&p).map(|d| d.join("docker.exe")).find(|d| d.is_file()))
    };
    beside.or_else(local).or_else(on_path)
}

/// Kiri Lite's downloaded CLI.
#[cfg(target_os = "macos")]
fn lite_cli() -> Option<PathBuf> {
    crate::tools::dir().ok().map(|d| d.join("docker")).filter(|d| d.is_file())
}

#[cfg(target_os = "linux")]
fn lite_cli() -> Option<PathBuf> {
    ["/usr/local/lib/kiri/cli/bin/docker", "/usr/libexec/kiri/bin/docker"]
        .into_iter()
        .map(PathBuf::from)
        .find(|d| crate::tools::is_usable_docker_cli(d))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn lite_cli() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::ffi::OsStr;
    use std::io;
    #[cfg(unix)]
    use std::io::{Read, Write};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;
    #[cfg(unix)]
    use std::path::{Path, PathBuf};
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(unix)]
    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("kiri-client-{tag}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A path with a line break could carry headers of its own, or a second
    /// request: it is refused before anything is sent, as on Windows.
    #[test]
    fn a_line_break_in_a_path_is_refused() {
        let bad = "/containers/a\r\nX-Evil: 1/json";
        let refused = |e: io::Error| assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        refused(super::request("GET", bad, None).err().unwrap());
        refused(super::post_stream(bad, "application/x-tar", |_| Ok(())).err().unwrap());
        refused(super::post_stream("/x", "text/plain\nX-Evil: 1", |_| Ok(())).err().unwrap());
        #[cfg(unix)]
        {
            refused(super::post_lines_unbounded(bad, |_| {}).err().unwrap());
            refused(super::post_json_lines(bad, &serde_json::json!({}), |_| {}).err().unwrap());
            refused(super::stream_json_lines(bad, |_| false).err().unwrap());
            refused(super::Stream::open(bad).err().unwrap());
            refused(super::exec("a\nb", &["true"]).err().unwrap());
        }
    }

    #[cfg(unix)]
    #[test]
    fn socket_for_discovers_wsl_integration_sockets_and_symlinks() {
        let root = temp_dir("wsl-sock");
        let home = root.join("home/alice");
        let service = root.join("run/kiri/docker.sock");
        let wsl_sockets = root.join("mnt/wsl/kiri/sockets");
        let ubuntu_sock = wsl_sockets.join("Ubuntu/docker.sock");
        let var_run_link = root.join("var/run/docker.sock");
        let run_link = root.join("run/docker.sock");
        for d in [home.as_path(), service.parent().unwrap(), ubuntu_sock.parent().unwrap(), var_run_link.parent().unwrap(), run_link.parent().unwrap()] {
            std::fs::create_dir_all(d).unwrap();
        }
        let home_sock = home.join(crate::flavor::STATE.get()).join("run/docker.sock");

        // 1. Nothing exists yet: falls back to HOME socket.
        assert_eq!(
            super::socket_for(None, Some(&service), Some(OsStr::new("Ubuntu")), Some(&wsl_sockets), &[&var_run_link, &run_link], Some(home.as_os_str())).unwrap(),
            home_sock
        );

        // 2. WSL integration socket for WSL_DISTRO_NAME exists: discovered cleanly.
        std::fs::write(&ubuntu_sock, "").unwrap();
        assert_eq!(
            super::socket_for(None, Some(&service), Some(OsStr::new("Ubuntu")), Some(&wsl_sockets), &[&var_run_link, &run_link], Some(home.as_os_str())).unwrap(),
            ubuntu_sock
        );

        // 3. Unsafe WSL_DISTRO_NAME values are ignored (never traverse outside wsl_sockets).
        for bad in ["", ".", "..", "../Ubuntu", "Ubuntu/..", "a/b", r"a\b", "foo..bar", "Ubuntu\n"] {
            assert_eq!(
                super::socket_for(None, Some(&service), Some(OsStr::new(bad)), Some(&wsl_sockets), &[&var_run_link, &run_link], Some(home.as_os_str())).unwrap(),
                home_sock,
                "unsafe distro name must be ignored: {bad:?}"
            );
        }

        // 4. When WSL_DISTRO_NAME is stripped (sudo/ssh/cron), /var/run/docker.sock -> /mnt/wsl/kiri/sockets/<distro>/docker.sock resolves.
        std::os::unix::fs::symlink(&ubuntu_sock, &var_run_link).unwrap();
        assert_eq!(
            super::socket_for(None, Some(&service), None, Some(&wsl_sockets), &[&var_run_link, &run_link], Some(home.as_os_str())).unwrap(),
            ubuntu_sock
        );
        // Same through /run/docker.sock when /var/run/docker.sock is absent.
        std::fs::remove_file(&var_run_link).unwrap();
        std::os::unix::fs::symlink(&ubuntu_sock, &run_link).unwrap();
        assert_eq!(
            super::socket_for(None, Some(&service), None, Some(&wsl_sockets), &[&var_run_link, &run_link], Some(home.as_os_str())).unwrap(),
            ubuntu_sock
        );

        // 5. Symlinks outside wsl_sockets or with traversal are ignored.
        std::fs::remove_file(&run_link).unwrap();
        let other_sock = root.join("other.sock");
        std::fs::write(&other_sock, "").unwrap();
        std::os::unix::fs::symlink(&other_sock, &var_run_link).unwrap();
        let traversal = wsl_sockets.join("../other/docker.sock");
        std::os::unix::fs::symlink(&traversal, &run_link).unwrap();
        assert_eq!(
            super::socket_for(None, Some(&service), None, Some(&wsl_sockets), &[&var_run_link, &run_link], Some(home.as_os_str())).unwrap(),
            home_sock
        );

        // 6. Service socket (/run/kiri/docker.sock) takes precedence over WSL sockets.
        std::fs::write(&service, "").unwrap();
        assert_eq!(
            super::socket_for(None, Some(&service), Some(OsStr::new("Ubuntu")), Some(&wsl_sockets), &[&var_run_link, &run_link], Some(home.as_os_str())).unwrap(),
            service
        );

        // 7. Explicit KIRI_SOCKET takes precedence over everything.
        assert_eq!(
            super::socket_for(Some(OsStr::new("/custom/kiri.sock")), Some(&service), Some(OsStr::new("Ubuntu")), Some(&wsl_sockets), &[&var_run_link, &run_link], Some(home.as_os_str())).unwrap(),
            PathBuf::from("/custom/kiri.sock")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn check_alive_distinguishes_alive_not_running_and_permission_denied() {
        let dir = temp_dir("alive");
        let missing = dir.join("missing.sock");
        let err = super::check_alive_at(&missing, "not running msg").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert_eq!(err.to_string(), "not running msg");

        // Live server responding 200 OK to /_ping succeeds.
        let live = dir.join("live.sock");
        let listener = UnixListener::bind(&live).unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 256];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").unwrap();
            let _ = conn.flush();
            let _ = conn.shutdown(std::net::Shutdown::Write);
        });
        super::check_alive_at(&live, "not running msg").unwrap();
        server.join().unwrap();

        // Linux permission-denied message guides user to host-access.
        let linux_perm = super::permission_denied_error(Path::new("/run/kiri/docker.sock"), true);
        assert_eq!(linux_perm.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            linux_perm.to_string(),
            "cannot connect to Kiri's socket (/run/kiri/docker.sock): permission denied. Run `sudo kiri host-access $USER` (or open Kiri) to grant access"
        );

        // Unprivileged connect to a 0000 socket surfaces PermissionDenied directly.
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            let locked = dir.join("locked.sock");
            let _listener = UnixListener::bind(&locked).unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            let err = super::check_alive_at(&locked, "not running msg").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(err.to_string().contains("permission denied"), "got: {err}");
            assert!(err.to_string().contains(&locked.display().to_string()), "got: {err}");
        }

        // OS- and WSL-specific not-running messages.
        assert_eq!(
            super::not_running_message_for(false, false),
            "Kiri isn't running. Open Kiri, or start it with `kiri daemon`"
        );
        assert_eq!(
            super::not_running_message_for(true, true),
            "Kiri isn't running. Open Kiri on Windows (and enable this distro in Settings -> Resources -> WSL integration), or run `sudo kiri host-access $USER`"
        );
        assert_eq!(
            super::not_running_message_for(true, false),
            "Kiri isn't running. Open Kiri, or run `sudo kiri host-access $USER` (or `sudo kiri daemon`)"
        );

        // WSL detection via WSL_DISTRO_NAME or binfmt_misc interop file.
        let interop = dir.join("WSLInterop");
        assert!(!super::is_wsl_env(None, &[&interop]));
        assert!(!super::is_wsl_env(Some(OsStr::new("")), &[&interop]));
        assert!(super::is_wsl_env(Some(OsStr::new("Ubuntu")), &[&interop]));
        std::fs::write(&interop, "enabled\n").unwrap();
        assert!(super::is_wsl_env(None, &[&interop]));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn exec_stream_delivers_chunks_live_before_eof() {
        let dir = temp_dir("exec-stream");
        let sock = dir.join("docker.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let (first_seen_tx, first_seen_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let server = std::thread::spawn(move || {
            let read_http = |conn: &mut std::os::unix::net::UnixStream| {
                let mut req = Vec::new();
                let mut buf = [0u8; 512];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = conn.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                req
            };
            // 1. POST /containers/c1/exec
            let (mut c1, _) = listener.accept().unwrap();
            let req1 = String::from_utf8(read_http(&mut c1)).unwrap();
            assert!(req1.starts_with("POST /containers/c1/exec HTTP/1.1\r\n"), "{req1}");
            c1.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 13\r\n\r\n{\"Id\":\"ex42\"}").unwrap();
            drop(c1);

            // 2. POST /exec/ex42/start (upgraded raw TTY stream)
            let (mut c2, _) = listener.accept().unwrap();
            let req2 = String::from_utf8(read_http(&mut c2)).unwrap();
            assert!(req2.starts_with("POST /exec/ex42/start HTTP/1.1\r\n"), "{req2}");
            c2.write_all(b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nline1\r\n").unwrap();
            c2.flush().unwrap();
            // Wait until client confirms it received `line1\r\n` BEFORE sending `line2\r\n` and closing!
            release_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            c2.write_all(b"line2\r\n").unwrap();
            drop(c2);

            // 3. GET /exec/ex42/json
            let (mut c3, _) = listener.accept().unwrap();
            let req3 = String::from_utf8(read_http(&mut c3)).unwrap();
            assert!(req3.starts_with("GET /exec/ex42/json HTTP/1.1\r\n"), "{req3}");
            c3.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"ExitCode\":0}").unwrap();
        });

        let mut chunks = Vec::new();
        let (code, full) = super::exec_stream_at(&sock, "c1", &["sh", "-c", "ls"], |chunk| {
            chunks.push(String::from_utf8_lossy(chunk).into_owned());
            if chunks.len() == 1 {
                first_seen_tx.send(()).unwrap();
                release_tx.send(()).unwrap();
            }
        })
        .unwrap();
        first_seen_rx.try_recv().unwrap();
        server.join().unwrap();
        assert_eq!(code, 0);
        assert_eq!(full, "line1\nline2\n");
        assert!(chunks.len() >= 2, "expected incremental chunks, got {chunks:?}");
        assert_eq!(chunks[0], "line1\r\n");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

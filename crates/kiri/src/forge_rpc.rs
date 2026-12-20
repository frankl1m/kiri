//! Framed JSON + `SCM_RIGHTS` RPC wire protocol for the standalone `kiri-forge`
//! worker process, together with the pure client/daemon build helpers Kiri
//! shares with `kiri-forge` without depending on it as a Rust crate.
//!
//! Notice: `Ulimit::parse` and `ram_in_bytes` follow `docker/go-units`
//! (Apache-2.0, Copyright 2015 Docker, Inc.); `parse_git_ref` and
//! `warnings_summary` follow BuildKit v0.33.1 (Apache-2.0, Copyright The
//! BuildKit Authors); `validate_tag_ref` follows `distribution/reference` and
//! `opencontainers/go-digest` (Apache-2.0); `go_quote` follows Go's
//! `strconv.Quote` rules. Upstream notices are in `NOTICE`, section "Code
//! ported into Kiri".

use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, OnceLock};

use regex_lite::Regex;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// Wire protocol version reported by `kiri-forge version --json` and `ping`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Largest JSON frame accepted on the RPC socket (64 MiB).
pub const MAX_FRAME: usize = 64 << 20;

/// Maximum `SCM_RIGHTS` file descriptors carried by a single frame.
pub const MAX_FDS: usize = 16;

/// Largest Dockerfile read by the client or engine (16 MiB).
pub const MAX_DOCKERFILE: usize = 16 << 20;

/// BuildKit's cancellation message string.
pub const CANCELED: &str = "context canceled";

/// Standard RFC 4648 Base64 encoder and decoder matching `kiri-forge::rpc::b64`.
pub mod b64 {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode(data: &[u8]) -> String {
        let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(TABLE[(b0 >> 2) as usize]);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize]);
            } else {
                out.push(b'=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize]);
            } else {
                out.push(b'=');
            }
        }
        String::from_utf8(out).unwrap_or_default()
    }

    pub fn decode(s: &str) -> Option<Vec<u8>> {
        let val = |c: u8| -> Option<u8> {
            match c {
                b'A'..=b'Z' => Some(c - b'A'),
                b'a'..=b'z' => Some(c - b'a' + 26),
                b'0'..=b'9' => Some(c - b'0' + 52),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        };
        let clean: Vec<u8> = s.bytes().filter(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t')).collect();
        if !clean.len().is_multiple_of(4) {
            return None;
        }
        let mut out = Vec::with_capacity(clean.len() / 4 * 3);
        for chunk in clean.as_chunks::<4>().0 {
            let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
            if pad > 2 || chunk[..4 - pad].contains(&b'=') {
                return None;
            }
            let a = val(chunk[0])?;
            let b = val(chunk[1])?;
            let c = if pad >= 2 { 0 } else { val(chunk[2])? };
            let d = if pad >= 1 { 0 } else { val(chunk[3])? };
            out.push((a << 2) | (b >> 4));
            if pad < 2 {
                out.push((b << 4) | (c >> 2));
            }
            if pad < 1 {
                out.push((c << 6) | d);
            }
        }
        Some(out)
    }
}

/// Who asked for the build: the user at the other end of the engine's socket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// A content digest, always `sha256:` and 64 lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(String);

impl Digest {
    pub fn parse(s: &str) -> Result<Digest, Error> {
        let hex = s.strip_prefix("sha256:").unwrap_or("");
        if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(Digest(s.to_owned()))
        } else {
            Err(Error::Refused(format!("not a sha256 digest: {s:?}")))
        }
    }

    pub fn of(bytes: &[u8]) -> Digest {
        Digest::from_hash(Sha256::digest(bytes).as_slice())
    }

    pub fn from_hash(hash: &[u8]) -> Digest {
        Digest(format!("sha256:{}", kiri_image::hex(hash)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[allow(dead_code)]
    pub fn hex(&self) -> &str {
        &self.0["sha256:".len()..]
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Errors returned by Kiri's build ports over RPC.
#[derive(Debug)]
pub enum Error {
    NotFound(String),
    Refused(String),
    Mismatch(String),
    Unsupported(String),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::Refused(m) => write!(f, "refused: {m}"),
            Error::Mismatch(m) => write!(f, "content mismatch: {m}"),
            Error::Unsupported(m) => write!(f, "not supported: {m}"),
            Error::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// Encodes [`Error`] as `{"kind": ..., "message": ...}`.
pub fn error_to_json(e: &Error) -> Value {
    let (kind, message) = match e {
        Error::NotFound(m) => ("not_found", m.clone()),
        Error::Refused(m) => ("refused", m.clone()),
        Error::Mismatch(m) => ("mismatch", m.clone()),
        Error::Unsupported(m) => ("unsupported", m.clone()),
        Error::Io(err) => ("io", kiri_proto::fmt_err_chain(err)),
    };
    json!({ "kind": kind, "message": message })
}

/// Decodes [`Error`] from `{"kind": ..., "message": ...}`.
#[allow(dead_code)]
pub fn error_from_json(v: &Value) -> Error {
    let msg = v["message"].as_str().unwrap_or("rpc error").to_owned();
    match v["kind"].as_str() {
        Some("not_found") => Error::NotFound(msg),
        Some("refused") => Error::Refused(msg),
        Some("mismatch") => Error::Mismatch(msg),
        Some("unsupported") => Error::Unsupported(msg),
        _ => Error::Io(io::Error::other(msg)),
    }
}

/// Cooperative cancellation token for a build or step.
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<CancelState>);

#[derive(Debug, Default)]
struct CancelState {
    set: std::sync::atomic::AtomicBool,
    parent: Option<Cancel>,
}

impl Cancel {
    pub fn cancel(&self) {
        self.0.set.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.set.load(std::sync::atomic::Ordering::SeqCst)
            || self.0.parent.as_ref().is_some_and(Cancel::is_cancelled)
    }

    #[allow(dead_code)]
    pub fn child(&self) -> Cancel {
        Cancel(Arc::new(CancelState { set: Default::default(), parent: Some(self.clone()) }))
    }
}

impl PartialEq for Cancel {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Cancel {}

/// HTTP GET metadata returned alongside a downloaded body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpReply {
    pub status: u16,
    pub last_modified: Option<String>,
}

/// One `--ulimit name=soft[:hard]` setting, parsed with `go-units` rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ulimit {
    pub name: String,
    pub soft: i64,
    pub hard: i64,
}

impl Ulimit {
    pub fn parse(spec: &str) -> Result<Ulimit, String> {
        const NAMES: [&str; 15] = [
            "core", "cpu", "data", "fsize", "locks", "memlock", "msgqueue", "nice", "nofile",
            "nproc", "rss", "rtprio", "rttime", "sigpending", "stack",
        ];
        let (name, values) = spec.split_once('=').ok_or_else(|| format!("invalid ulimit argument: {spec}"))?;
        if !NAMES.contains(&name) {
            return Err(format!("invalid ulimit type: {name}"));
        }
        let num = |v: &str| {
            v.parse::<i64>().map_err(|_| format!("strconv.ParseInt: parsing {}: invalid syntax", go_quote(v)))
        };
        let (soft, hard) = match values.split(':').collect::<Vec<_>>().as_slice() {
            [soft] => (num(soft)?, num(soft)?),
            [soft, hard] => (num(soft)?, num(hard)?),
            _ => {
                return Err(format!(
                    "too many limit value arguments - {values}, can only have up to two, `soft[:hard]`"
                ));
            }
        };
        if hard != -1 {
            if soft == -1 {
                return Err(format!(
                    "ulimit soft limit must be less than or equal to hard limit: soft: -1 (unlimited), hard: {hard}"
                ));
            }
            if soft > hard {
                return Err(format!(
                    "ulimit soft limit must be less than or equal to hard limit: {soft} > {hard}"
                ));
            }
        }
        Ok(Ulimit { name: name.to_owned(), soft, hard })
    }
}

/// Sends one JSON frame on `sock`, optionally carrying `fds` via `SCM_RIGHTS`.
pub fn send_frame(sock: &UnixStream, value: &Value, fds: &[RawFd]) -> io::Result<()> {
    if fds.len() > MAX_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("too many SCM_RIGHTS descriptors: {} > {MAX_FDS}", fds.len()),
        ));
    }
    let body = serde_json::to_vec(value).map_err(io::Error::other)?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame too large: {} > {MAX_FRAME}", body.len()),
        ));
    }
    let mut wire = Vec::with_capacity(4 + body.len());
    wire.extend_from_slice(&(body.len() as u32).to_le_bytes());
    wire.extend_from_slice(&body);

    if fds.is_empty() {
        let mut s = sock;
        s.write_all(&wire)?;
        return s.flush();
    }

    let payload_bytes = std::mem::size_of_val(fds);
    // SAFETY: CMSG_SPACE is a pure size calculation.
    let space = unsafe { libc::CMSG_SPACE(payload_bytes as u32) } as usize;
    let mut control = vec![0u8; space];
    let sent = loop {
        let mut iov = libc::iovec {
            iov_base: wire.as_ptr() as *mut libc::c_void,
            iov_len: wire.len(),
        };
        // SAFETY: `iov` and `control` outlive `sendmsg`, and `control` was sized
        // with `CMSG_SPACE` for `fds.len()` descriptors.
        let n = unsafe {
            control.fill(0);
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(payload_bytes as u32) as _;
            let dst = libc::CMSG_DATA(c).cast::<RawFd>();
            for (i, &fd) in fds.iter().enumerate() {
                std::ptr::write_unaligned(dst.add(i), fd);
            }
            #[cfg(target_os = "linux")]
            let flags = libc::MSG_NOSIGNAL;
            #[cfg(not(target_os = "linux"))]
            let flags = 0;
            libc::sendmsg(sock.as_raw_fd(), &msg, flags)
        };
        if n >= 0 {
            break n as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    };
    if sent < wire.len() {
        let mut s = sock;
        s.write_all(&wire[sent..])?;
        s.flush()?;
    }
    Ok(())
}

/// Receives one JSON frame and any `SCM_RIGHTS` descriptors attached to it.
/// Returns `Ok(None)` at clean end-of-stream before a frame begins.
pub fn recv_frame(sock: &UnixStream) -> io::Result<Option<(Value, Vec<OwnedFd>)>> {
    let mut head = [0u8; 4];
    let mut got = 0usize;
    let mut fds: Vec<OwnedFd> = Vec::new();
    // SAFETY: CMSG_SPACE is a pure size calculation.
    let space = unsafe { libc::CMSG_SPACE((MAX_FDS * std::mem::size_of::<RawFd>()) as u32) } as usize;
    let mut control = vec![0u8; space];

    while got < 4 {
        let mut iov = libc::iovec {
            iov_base: head[got..].as_mut_ptr().cast(),
            iov_len: 4 - got,
        };
        control.fill(0);
        // SAFETY: `iov` and `control` are valid mutable buffers we own; every
        // received descriptor is immediately wrapped in `OwnedFd` with `FD_CLOEXEC`.
        let (n, ctrunc) = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            #[cfg(target_os = "linux")]
            let flags = libc::MSG_CMSG_CLOEXEC;
            #[cfg(not(target_os = "linux"))]
            let flags = 0;
            let n = libc::recvmsg(sock.as_raw_fd(), &mut msg, flags);
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let base_len = libc::CMSG_LEN(0) as usize;
                    let data_len = ((*c).cmsg_len as usize).saturating_sub(base_len);
                    let count = data_len / std::mem::size_of::<RawFd>();
                    let src = libc::CMSG_DATA(c).cast::<RawFd>();
                    for i in 0..count {
                        let raw = std::ptr::read_unaligned(src.add(i));
                        #[cfg(not(target_os = "linux"))]
                        libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                        fds.push(OwnedFd::from_raw_fd(raw));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            (n as usize, (msg.msg_flags & libc::MSG_CTRUNC) != 0)
        };
        if ctrunc {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "SCM_RIGHTS control message truncated"));
        }
        if n == 0 {
            if got == 0 && fds.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF inside frame header"));
        }
        got += n;
    }

    let len = u32::from_le_bytes(head) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame length {len} exceeds {MAX_FRAME}")));
    }
    let mut body = vec![0u8; len];
    let mut s = sock;
    s.read_exact(&mut body)?;
    let value: Value = serde_json::from_slice(&body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid JSON frame: {e}")))?;
    Ok(Some((value, fds)))
}

/// `units.RAMInBytes`: a number with an optional binary suffix (`k`, `m`, `g`, `t`, `p`; optional `b` or `ib`).
pub fn ram_in_bytes(s: &str) -> Option<i64> {
    let sep = s.rfind(|c: char| c.is_ascii_digit() || c == '.' || c == ' ')?;
    let (num, sfx) = if s.as_bytes()[sep] != b' ' { (&s[..=sep], &s[sep + 1..]) } else { (&s[..sep], &s[sep + 1..]) };
    let size: f64 = num.parse().ok()?;
    if size < 0.0 {
        return None;
    }
    if sfx.is_empty() {
        return Some(size as i64);
    }
    if sfx.len() > 3 {
        return None;
    }
    let sfx = sfx.to_lowercase();
    let b = sfx.as_bytes();
    if b[0] == b'b' {
        return (b.len() == 1).then_some(size as i64);
    }
    let mul: i64 = match b[0] {
        b'k' => 1 << 10,
        b'm' => 1 << 20,
        b'g' => 1 << 30,
        b't' => 1 << 40,
        b'p' => 1 << 50,
        _ => return None,
    };
    if (b.len() == 2 && b[1] != b'b') || (b.len() == 3 && &sfx[1..] != "ib") {
        return None;
    }
    Some((size * mul as f64) as i64)
}

/// What buildx prints after a build that raised lint warnings.
pub fn warnings_summary(warnings: &[String]) -> String {
    if warnings.is_empty() {
        return String::new();
    }
    let n = if warnings.len() == 1 { "1 warning found".to_owned() } else { format!("{} warnings found", warnings.len()) };
    let mut s = format!("\n {n} (use docker --debug to expand):\n");
    for w in warnings {
        s.push_str(&format!(" - {w}\n"));
    }
    s
}

/// Quotes `s` as Go's `strconv.Quote` does.
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if is_go_print(c) => out.push(c),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

fn is_go_print(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    if c.is_control() || c.is_whitespace() {
        return false;
    }
    let u = c as u32;
    !matches!(
        u,
        0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x890..=0x891 | 0x8E2 | 0x180E
            | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB
            | 0xE000..=0xF8FF | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F | 0xF0000..=0x10FFFF
            | 0xFFFE | 0xFFFF
    )
}

fn go_clean_subpath(sub: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for part in sub.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            p => stack.push(p),
        }
    }
    stack.join("/")
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GitRef {
    pub remote: String,
    pub reference: String,
    pub checksum: String,
    pub subdir: String,
    pub indistinguishable_from_local: bool,
    pub keep_git_dir: Option<bool>,
    pub submodules: Option<bool>,
    pub mtime: String,
    pub fetch_by_commit: bool,
    pub scheme: String,
}

struct GitUrl {
    scheme: String,
    path: String,
    query: Vec<(String, String)>,
    fragment: String,
    remote: String,
}

fn scp_regex() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^([a-zA-Z0-9-_]+)@([a-zA-Z0-9-.]+):(.*?)(?:\?(.*?))?(?:#(.*))?$").expect("scp pattern"))
}

fn parse_git_url(remote: &str) -> Result<Option<GitUrl>, String> {
    let proto_end = remote.find("://").filter(|&i| i > 0 && remote[..i].bytes().all(|b| b.is_ascii_alphanumeric()));
    if let Some(i) = proto_end {
        let proto = remote[..i].to_lowercase();
        if !matches!(proto.as_str(), "http" | "https" | "ssh" | "git") {
            return Err(format!("{proto}: invalid protocol"));
        }
        return Ok(Some(from_git_url(&proto, &remote[i + 3..])));
    }
    if let Some(m) = scp_regex().captures(remote) {
        let g = |i| m.get(i).map_or("", |x| x.as_str()).to_string();
        let (user, host, path, query, fragment) = (g(1), g(2), g(3), g(4), g(5));
        return Ok(Some(GitUrl {
            scheme: "ssh".into(),
            remote: format!("{user}@{host}:{path}"),
            path,
            query: parse_git_query(&query),
            fragment,
        }));
    }
    Ok(None)
}

fn from_git_url(scheme: &str, rest: &str) -> GitUrl {
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let path = match rest.find('/') {
        Some(i) => &rest[i..],
        None => "",
    };
    GitUrl {
        scheme: scheme.into(),
        path: path.into(),
        query: parse_git_query(query),
        fragment: fragment.into(),
        remote: format!("{scheme}://{rest}"),
    }
}

fn parse_git_query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').map_or((p.to_string(), String::new()), |(k, v)| (k.into(), v.into())))
        .collect()
}

fn parse_git_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// `ParseGitRef`: `Ok(None)` when `src` is not a Git reference; `Ok(Some(_))` or `Err(_)` when BuildKit treats it as Git.
pub fn parse_git_ref(src: &str) -> Result<Option<GitRef>, String> {
    if src.starts_with("./") || src.starts_with("../") {
        return Ok(None);
    }
    let mut res = GitRef::default();
    let url = if let Some(rest) = src.strip_prefix("github.com/") {
        res.indistinguishable_from_local = true;
        from_git_url("https", &format!("github.com/{rest}"))
    } else {
        let Some(u) = parse_git_url(src).ok().flatten() else { return Ok(None) };
        if matches!(u.scheme.as_str(), "http" | "https") && !u.path.ends_with(".git") {
            return Ok(None);
        }
        u
    };
    res.remote = url.remote.clone();
    if res.indistinguishable_from_local {
        res.remote = res.remote.split_once("://").map_or(res.remote.clone(), |(_, r)| r.to_string());
    }
    if !url.fragment.is_empty() {
        let (r, sub) = url.fragment.split_once(':').unwrap_or((&url.fragment, ""));
        res.reference = r.into();
        res.subdir = go_clean_subpath(sub);
    }
    res.scheme = url.scheme.clone();
    load_git_query(&mut res, &url.query)?;
    Ok(Some(res))
}

fn load_git_query(gf: &mut GitRef, query: &[(String, String)]) -> Result<(), String> {
    let (mut tag, mut branch) = (String::new(), String::new());
    for (i, (k, v)) in query.iter().enumerate() {
        if query[..i].iter().any(|(k2, _)| k2 == k) {
            return Err(format!("query {} has multiple values", go_quote(k)));
        }
        let flag = |name: &str| -> Result<bool, String> {
            if v.is_empty() {
                return Ok(true);
            }
            parse_git_bool(v).ok_or_else(|| format!("invalid {name} value: {}", go_quote(v)))
        };
        if v.is_empty() && !matches!(k.as_str(), "submodules" | "keep-git-dir" | "fetch-by-commit") {
            return Err(format!("query {} has no value", go_quote(k)));
        }
        match k.as_str() {
            "ref" => {
                if !gf.reference.is_empty() && gf.reference != *v {
                    return Err(format!("ref conflicts: {} vs {}", go_quote(&gf.reference), go_quote(v)));
                }
                gf.reference = v.clone();
            }
            "tag" => tag = v.clone(),
            "branch" => branch = v.clone(),
            "subdir" => {
                if !gf.subdir.is_empty() && gf.subdir != *v {
                    return Err(format!("subdir conflicts: {} vs {}", go_quote(&gf.subdir), go_quote(v)));
                }
                gf.subdir = v.clone();
            }
            "checksum" | "commit" => gf.checksum = v.clone(),
            "keep-git-dir" => gf.keep_git_dir = Some(flag("keep-git-dir")?),
            "submodules" => gf.submodules = Some(flag("submodules")?),
            "mtime" => match v.as_str() {
                "checkout" | "commit" => gf.mtime = v.clone(),
                _ => return Err(format!("invalid mtime value: {} (must be \"checkout\" or \"commit\")", go_quote(v))),
            },
            "fetch-by-commit" => gf.fetch_by_commit = flag("fetch-by-commit")?,
            _ => return Err(format!("unexpected query {}", go_quote(k))),
        }
    }
    if !tag.is_empty() {
        if !tag.starts_with("refs/tags/") {
            tag = format!("refs/tags/{tag}");
        }
        if !gf.reference.is_empty() && gf.reference != tag {
            return Err(format!("ref conflicts: {} vs {}", go_quote(&gf.reference), go_quote(&tag)));
        }
        gf.reference = tag.clone();
    }
    if !branch.is_empty() {
        if !tag.is_empty() {
            return Err("branch conflicts with tag".into());
        }
        if !branch.starts_with("refs/heads/") {
            branch = format!("refs/heads/{branch}");
        }
        if !gf.reference.is_empty() && gf.reference != branch {
            return Err(format!("ref conflicts: {} vs {}", go_quote(&gf.reference), go_quote(&branch)));
        }
        gf.reference = branch;
    }
    Ok(())
}

pub fn is_git_source(src: &str) -> bool {
    matches!(parse_git_ref(src), Ok(Some(_)))
}

pub fn is_http_source(src: &str) -> bool {
    (src.starts_with("http://") || src.starts_with("https://")) && !is_git_source(src)
}

struct RefRegexes {
    reference: Regex,
    name: Regex,
    digest: Regex,
}

fn ref_regexes() -> &'static RefRegexes {
    static R: OnceLock<RefRegexes> = OnceLock::new();
    R.get_or_init(|| {
        let alphanumeric = "[a-z0-9]+";
        let separator = "(?:[._]|__|[-]+)";
        let domain_component = "(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])";
        let optional_port = "(?::[0-9]+)?";
        let tag = r"[\w][\w.-]{0,127}";
        let digest = "[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*[:][[:xdigit:]]{32,}";
        let ipv6 = r"\[(?:[a-fA-F0-9:]+)\]";
        let domain_name = format!(r"{domain_component}(?:\.{domain_component})*");
        let host = format!("(?:{domain_name}|{ipv6})");
        let domain_and_port = format!("{host}{optional_port}");
        let path_component = format!("{alphanumeric}(?:{separator}{alphanumeric})*");
        let remote_name = format!("{path_component}(?:/{path_component})*");
        let name_pat = format!("(?:{domain_and_port}/)?{remote_name}");
        let re = |s: String| Regex::new(&s).expect("reference pattern");
        RefRegexes {
            reference: re(format!("^({name_pat})(?::({tag}))?(?:@({digest}))?$")),
            name: re(format!("^(?:({domain_and_port})/)?({remote_name})$")),
            digest: re(format!("^{digest}$")),
        }
    })
}

/// Validates a tag/reference string with `distribution/reference`'s `Parse` rules and exact error text.
pub fn validate_tag_ref(s: &str) -> Result<(), String> {
    const NAME_TOTAL_LENGTH_MAX: usize = 255;
    let r = ref_regexes();
    let Some(m) = r.reference.captures(s) else {
        if s.is_empty() {
            return Err("repository name must have at least one component".into());
        }
        if r.reference.is_match(&s.to_lowercase()) {
            return Err("repository name must be lowercase".into());
        }
        return Err("invalid reference format".into());
    };
    let full = m.get(1).map_or("", |x| x.as_str());
    let path = match r.name.captures(full) {
        Some(n) => n.get(2).map_or("", |x| x.as_str()),
        None => full,
    };
    if path.len() > NAME_TOTAL_LENGTH_MAX {
        return Err(format!("repository name must not be more than {NAME_TOTAL_LENGTH_MAX} characters"));
    }
    let digest = m.get(3).map_or("", |x| x.as_str());
    if !digest.is_empty() {
        validate_ref_digest(digest)?;
    }
    Ok(())
}

fn validate_ref_digest(d: &str) -> Result<(), String> {
    let Some(i) = d.find(':').filter(|&i| i > 0 && i + 1 != d.len()) else {
        return Err("invalid checksum digest format".into());
    };
    let (alg, enc) = (&d[..i], &d[i + 1..]);
    let size = match alg {
        "sha256" => 32,
        "sha384" => 48,
        "sha512" => 64,
        _ => {
            let anchored = ref_regexes().digest.is_match(d);
            return Err(if anchored { "unsupported digest algorithm" } else { "invalid checksum digest format" }.into());
        }
    };
    if enc.len() != size * 2 {
        return Err("invalid checksum digest length".into());
    }
    if !enc.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("invalid checksum digest format".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_and_scm_rights_round_trip() {
        let (a, b) = UnixStream::pair().unwrap();
        let (p1, p2) = UnixStream::pair().unwrap();
        send_frame(&a, &json!({"hello": "forge", "n": 42}), &[p1.as_raw_fd()]).unwrap();
        drop(p1);
        let (val, mut fds) = recv_frame(&b).unwrap().unwrap();
        assert_eq!(val, json!({"hello": "forge", "n": 42}));
        assert_eq!(fds.len(), 1);
        let received = UnixStream::from(fds.pop().unwrap());
        let mut p2 = p2;
        p2.write_all(b"ping").unwrap();
        drop(p2);
        let mut got = Vec::new();
        (&received).read_to_end(&mut got).unwrap();
        assert_eq!(got, b"ping");
        drop(a);
        assert!(recv_frame(&b).unwrap().is_none());
    }

    #[test]
    fn ulimits_and_ram_match_go_units() {
        assert_eq!(Ulimit::parse("nofile=1062:1062"), Ok(Ulimit { name: "nofile".into(), soft: 1062, hard: 1062 }));
        assert_eq!(Ulimit::parse("nproc=10"), Ok(Ulimit { name: "nproc".into(), soft: 10, hard: 10 }));
        assert_eq!(Ulimit::parse("memlock=-1:-1"), Ok(Ulimit { name: "memlock".into(), soft: -1, hard: -1 }));
        assert_eq!(Ulimit::parse("nofile=2:1"), Err("ulimit soft limit must be less than or equal to hard limit: 2 > 1".into()));
        assert_eq!(ram_in_bytes("128m"), Some(134_217_728));
        assert_eq!(ram_in_bytes("2gib"), Some(2 << 30));
        assert_eq!(ram_in_bytes("lots"), None);
    }

    #[test]
    fn git_and_tag_helpers_match_buildkit() {
        assert!(parse_git_ref("https://github.com/moby/buildkit.git#v0.10.1").unwrap().is_some());
        assert!(parse_git_ref("git@github.com:moby/buildkit.git").unwrap().is_some());
        assert!(parse_git_ref("https://example.com/file.txt").unwrap().is_none());
        assert!(is_http_source("https://example.com/f2"));
        assert!(!is_http_source("https://github.com/moby/buildkit.git"));
        assert_eq!(parse_git_ref("https://x.io/r.git?foo=1").unwrap_err(), "unexpected query \"foo\"");
        assert!(validate_tag_ref("ok:2").is_ok());
        assert_eq!(validate_tag_ref("Bad:Tag").unwrap_err(), "repository name must be lowercase");
        assert_eq!(validate_tag_ref("x:Bad Tag").unwrap_err(), "invalid reference format");
    }
}

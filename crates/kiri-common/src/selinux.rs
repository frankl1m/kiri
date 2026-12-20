//! SELinux label syntax, and the paths `:z` / `:Z` must never relabel: one
//! set of rules for the engine, which refuses early, and the guest agent,
//! which checks again before it writes a label.

use std::path::{Path, PathBuf};

/// Number of MCS categories (`c0`..`c1023`), matching `go-selinux`.
pub const MCS_CATEGORIES: u16 = 1024;

/// System paths that `:z` and `:Z` must never relabel when SELinux is active,
/// matching `opencontainers/selinux` (`excludePaths` in `selinux_linux.go`)
/// while allowing subdirectories such as `/home/alice/data`, `/tmp/work`, or
/// `/var/tmp/build`.
const FORBIDDEN_RELABEL_PATHS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/etc/passwd",
    "/etc/pki",
    "/etc/shadow",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/media",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/usr/bin",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libx32",
    "/usr/sbin",
    "/var",
    "/var/lib",
    "/var/lib/kiri",
    "/var/log",
    "/var/run",
];

fn valid_cat(tok: &str) -> bool {
    let parse_one = |s: &str| -> Option<u16> {
        let digits = s.strip_prefix('c')?;
        if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u16 = digits.parse().ok()?;
        (n < MCS_CATEGORIES).then_some(n)
    };
    match tok.split_once('.') {
        None => parse_one(tok).is_some(),
        Some((a, b)) => match (parse_one(a), parse_one(b)) {
            (Some(lo), Some(hi)) => lo <= hi,
            _ => false,
        },
    }
}

fn valid_mls_half(half: &str) -> bool {
    let (sens, cats) = match half.split_once(':') {
        Some((s, c)) => (s, Some(c)),
        None => (half, None),
    };
    let Some(s_digits) = sens.strip_prefix('s') else { return false };
    if s_digits.is_empty() || s_digits.len() > 5 || !s_digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match cats {
        None => true,
        Some(c) if c.is_empty() => false,
        Some(c) => c.split(',').all(valid_cat),
    }
}

/// Normalizes `path` lexically by collapsing `//`, `.`, and `..`.
pub fn lexical_clean(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<Component<'_>> = Vec::new();
    let mut is_abs = false;
    for c in path.components() {
        match c {
            Component::RootDir => {
                is_abs = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                } else if !is_abs {
                    parts.push(c);
                }
            }
            Component::Normal(_) | Component::Prefix(_) => parts.push(c),
        }
    }
    let mut out = PathBuf::new();
    if is_abs {
        out.push("/");
    }
    for p in parts {
        out.push(p.as_os_str());
    }
    out
}

pub fn resolve_deepest(path: &Path) -> PathBuf {
    let cur = lexical_clean(path);
    let mut prefix = cur.clone();
    let mut tail = Vec::new();
    while prefix != Path::new("/") {
        if std::fs::symlink_metadata(&prefix).is_ok() {
            break;
        }
        let Some(name) = prefix.file_name().map(std::ffi::OsStr::to_os_string) else {
            break;
        };
        tail.push(name);
        if !prefix.pop() {
            break;
        }
    }
    match std::fs::canonicalize(&prefix) {
        Ok(mut real) => {
            for comp in tail.into_iter().rev() {
                real.push(comp);
            }
            real
        }
        Err(_) => cur,
    }
}

pub fn valid_ident(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 128
        && val.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn valid_level(val: &str) -> bool {
    if val.is_empty() || val.len() > 128 {
        return false;
    }
    match val.split_once('-') {
        None => valid_mls_half(val),
        Some((lo, hi)) => !hi.contains('-') && valid_mls_half(lo) && valid_mls_half(hi),
    }
}

/// Validates a full four-field SELinux context (`user:role:type:level`) before
/// writing it to procfs or embedding it inside `context="<label>"`.
/// Quotes, `=`, whitespace, slashes, and NUL/control bytes are strictly rejected.
pub fn valid_context(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 255 {
        return false;
    }
    let mut parts = raw.splitn(4, ':');
    let (Some(user), Some(role), Some(kind), Some(level)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    valid_ident(user) && valid_ident(role) && valid_ident(kind) && valid_level(level)
}

pub fn is_forbidden_relabel(p: &Path) -> bool {
    p.to_str().is_some_and(|s| FORBIDDEN_RELABEL_PATHS.contains(&s))
}

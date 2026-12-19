//! Linux user fontconfig cache resilience (#1078).
//!
//! A stale or corrupt file in `$XDG_CACHE_HOME/fontconfig` (by default
//! `~/.cache/fontconfig/*.cache-*`) can trap WebKit2GTK's `WebKitWebProcess`
//! in a 100% CPU userspace loop before the local HTML page ever finishes
//! loading, leaving `kiri ui` blank with nothing logged.
//!
//! Two complementary defences keep `kiri ui` working without deleting or
//! modifying the user's own `~/.cache/fontconfig` files:
//! - In `kiri-window` (`ui/gtk.rs`), a 5-second startup watchdog checks
//!   whether the in-memory page reached `LoadEvent::Finished` or sent its
//!   initial bridge message. When a populated user fontconfig cache is present
//!   and `WebKitWebProcess` stalls past 5 seconds, Kiri records a fingerprint
//!   stamp at `~/.kiri/cache/fontconfig-bypass` and restarts the window once
//!   with `XDG_CACHE_HOME` isolated to `~/.kiri/cache/ui`. Subsequent launches
//!   spot the matching stamp up front and open immediately without waiting,
//!   while rebuilding or removing `~/.cache/fontconfig` (`fc-cache -rf`)
//!   changes its fingerprint and automatically retires the bypass.
//! - `kiri doctor` reports an active bypass or any unreadable/truncated
//!   `.cache-*` file under `ui` (`warn`) with `fc-cache -rf`.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ISOLATED_ENV: &str = "KIRI_FONTCONFIG_ISOLATED";
pub const ORIG_XDG_SET_ENV: &str = "KIRI_ORIG_XDG_CACHE_SET";
pub const ORIG_XDG_VAL_ENV: &str = "KIRI_ORIG_XDG_CACHE_HOME";

const BYPASS_STAMP: &str = "cache/fontconfig-bypass";
const ISOLATED_CACHE: &str = "cache/ui";

/// Minimum size of a valid `FcCache` header on 32-bit and 64-bit targets.
const MIN_FC_CACHE_LEN: u64 = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheScan {
    pub dir: PathBuf,
    pub cache_files: usize,
    pub fingerprint: String,
    pub broken_file: Option<String>,
}

/// Resolves the user fontconfig cache directory per XDG Base Directory rules:
/// `$XDG_CACHE_HOME/fontconfig` when `XDG_CACHE_HOME` is a non-empty absolute
/// path, otherwise `$HOME/.cache/fontconfig`.
pub fn user_cache_dir(xdg_cache_home: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_cache_home.filter(|p| !p.as_os_str().is_empty() && p.is_absolute()) {
        return Some(xdg.join("fontconfig"));
    }
    home.filter(|h| !h.as_os_str().is_empty()).map(|h| h.join(".cache/fontconfig"))
}

pub fn user_cache_dir_env() -> Option<PathBuf> {
    let xdg = if std::env::var_os(ISOLATED_ENV).is_some() {
        if std::env::var_os(ORIG_XDG_SET_ENV).as_deref() == Some(OsStr::new("1")) {
            std::env::var_os(ORIG_XDG_VAL_ENV).map(PathBuf::from)
        } else {
            None
        }
    } else {
        std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from)
    };
    let home = std::env::var_os("HOME").map(PathBuf::from);
    user_cache_dir(xdg.as_deref(), home.as_deref())
}

pub fn is_cache_file_name(name: &str) -> bool {
    name.contains(".cache-")
}

/// Checks whether a single `.cache-*` file is readable and starts with a
/// valid fontconfig `FcCache` magic word (`0xFC02FC04` or `0xFC02FC05` in
/// either endianness).
pub fn verify_cache_file(path: &Path) -> Result<(), &'static str> {
    let mut f = std::fs::File::open(path).map_err(|_| "unreadable")?;
    let len = f.metadata().map_err(|_| "unreadable")?.len();
    if len < MIN_FC_CACHE_LEN {
        return Err("truncated");
    }
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).map_err(|_| "truncated")?;
    let word = u32::from_ne_bytes(magic);
    if !matches!(word, 0xFC02_FC04 | 0xFC02_FC05 | 0x04FC_02FC | 0x05FC_02FC) {
        return Err("invalid magic");
    }
    Ok(())
}

/// Scans `dir` for fontconfig `.cache-*` files and computes a fast fingerprint
/// over directory mtime, file count, and newest `.cache-*` mtime. Returns
/// `None` if `dir` does not exist or contains zero `.cache-*` files.
pub fn scan_dir(dir: &Path) -> Option<CacheScan> {
    let dir_meta = std::fs::metadata(dir).ok()?;
    if !dir_meta.is_dir() {
        return None;
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let mut cache_files = 0usize;
    let mut max_mtime = (i64::MIN, i64::MIN);
    let mut broken_file = None;
    for entry in entries.flatten() {
        let raw_name = entry.file_name();
        let name = raw_name.to_string_lossy();
        if !is_cache_file_name(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            cache_files += 1;
            if broken_file.is_none() {
                broken_file = Some(name.into_owned());
            }
            continue;
        };
        if ft.is_dir() {
            continue;
        }
        cache_files += 1;
        match std::fs::metadata(&path) {
            Ok(meta) => {
                let mt = (meta.mtime(), meta.mtime_nsec());
                if mt > max_mtime {
                    max_mtime = mt;
                }
                if broken_file.is_none() && verify_cache_file(&path).is_err() {
                    broken_file = Some(name.into_owned());
                }
            }
            Err(_) => {
                if broken_file.is_none() {
                    broken_file = Some(name.into_owned());
                }
            }
        }
    }
    if cache_files == 0 {
        return None;
    }
    let fingerprint = format!(
        "{}.{}:{}:{}.{}",
        dir_meta.mtime(),
        dir_meta.mtime_nsec(),
        cache_files,
        max_mtime.0,
        max_mtime.1
    );
    Some(CacheScan {
        dir: dir.to_path_buf(),
        cache_files,
        fingerprint,
        broken_file,
    })
}

pub fn stamp_path(state_dir: &Path) -> PathBuf {
    state_dir.join(BYPASS_STAMP)
}

pub fn isolated_xdg_cache_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(ISOLATED_CACHE)
}

/// Records the bypass stamp for `scan` and ensures `~/.kiri/cache/ui` exists.
#[cfg_attr(not(any(all(target_os = "linux", feature = "window"), test)), allow(dead_code))]
pub fn record_bypass(state_dir: &Path, scan: &CacheScan) -> io::Result<PathBuf> {
    let isolated = isolated_xdg_cache_dir(state_dir);
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&isolated)?;
    let stamp = stamp_path(state_dir);
    if let Some(parent) = stamp.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    }
    let tmp = stamp.with_extension(format!("tmp.{}", std::process::id()));
    let body = format!("{}\n{}\n", scan.fingerprint, scan.dir.display());
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(body.as_bytes())?;
    }
    if let Err(e) = std::fs::rename(&tmp, &stamp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(isolated)
}

/// Returns `Some(scan)` when a recorded bypass stamp exists in `state_dir` and
/// still matches `user_fc_dir`'s current fingerprint. Automatically deletes
/// the stamp once `user_fc_dir` is rebuilt or removed.
pub fn bypass_active(state_dir: &Path, user_fc_dir: &Path) -> Option<CacheScan> {
    let stamp = stamp_path(state_dir);
    let raw = std::fs::read_to_string(&stamp).ok()?;
    let saved_fp = raw.lines().next().unwrap_or("").trim();
    if saved_fp.is_empty() {
        let _ = std::fs::remove_file(&stamp);
        return None;
    }
    match scan_dir(user_fc_dir) {
        Some(scan) if scan.fingerprint == saved_fp => Some(scan),
        _ => {
            let _ = std::fs::remove_file(&stamp);
            None
        }
    }
}

/// Diagnostic note for `kiri doctor` on Linux (`None` when healthy).
pub fn doctor_detail(state_dir: Option<&Path>, xdg_cache_home: Option<&Path>, home: Option<&Path>) -> Option<String> {
    let fc_dir = user_cache_dir(xdg_cache_home, home)?;
    if let Some(sd) = state_dir
        && let Some(scan) = bypass_active(sd, &fc_dir)
    {
        return Some(format!(
            "window bypassed a stalled user fontconfig cache ({}): fc-cache -rf rebuilds it",
            scan.dir.display()
        ));
    }
    if let Some(scan) = scan_dir(&fc_dir)
        && let Some(bad) = scan.broken_file
    {
        return Some(format!(
            "corrupt or unreadable user fontconfig cache ({bad} in {}): fc-cache -rf rebuilds it",
            scan.dir.display()
        ));
    }
    None
}

pub fn doctor_detail_env() -> Option<String> {
    let sd = crate::diag::state_dir();
    let xdg = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    doctor_detail(sd.as_deref(), xdg.as_deref(), home.as_deref())
}

/// Configures `cmd` to run with Kiri's isolated `XDG_CACHE_HOME`, preserving
/// the user's original `XDG_CACHE_HOME` for child shells/browsers.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn configure_isolated_command(cmd: &mut Command, isolated_dir: &Path, orig_xdg: Option<&OsStr>) {
    cmd.env(ISOLATED_ENV, "1");
    match orig_xdg {
        Some(val) => {
            cmd.env(ORIG_XDG_SET_ENV, "1").env(ORIG_XDG_VAL_ENV, val);
        }
        None => {
            cmd.env(ORIG_XDG_SET_ENV, "0").env_remove(ORIG_XDG_VAL_ENV);
        }
    }
    cmd.env("XDG_CACHE_HOME", isolated_dir);
}

/// Restores the user's original `XDG_CACHE_HOME` on external commands spawned
/// from an isolated `kiri-window` (such as user terminals or `xdg-open`).
#[cfg_attr(not(any(all(target_os = "linux", feature = "window"), test)), allow(dead_code))]
pub fn restore_user_env_with(
    cmd: &mut Command,
    isolated: bool,
    orig_set: bool,
    orig_val: Option<&OsStr>,
) {
    if !isolated {
        return;
    }
    cmd.env_remove(ISOLATED_ENV)
        .env_remove(ORIG_XDG_SET_ENV)
        .env_remove(ORIG_XDG_VAL_ENV);
    if orig_set {
        if let Some(val) = orig_val {
            cmd.env("XDG_CACHE_HOME", val);
        } else {
            cmd.env_remove("XDG_CACHE_HOME");
        }
    } else {
        cmd.env_remove("XDG_CACHE_HOME");
    }
}

#[cfg_attr(not(all(target_os = "linux", feature = "window")), allow(dead_code))]
pub fn restore_user_env(cmd: &mut Command) {
    let isolated = std::env::var_os(ISOLATED_ENV).is_some();
    let orig_set = std::env::var_os(ORIG_XDG_SET_ENV).as_deref() == Some(OsStr::new("1"));
    let orig_val = std::env::var_os(ORIG_XDG_VAL_ENV);
    restore_user_env_with(cmd, isolated, orig_set, orig_val.as_deref());
}

/// Applies the isolated `XDG_CACHE_HOME` to `cmd` when a valid bypass stamp is
/// already present (used when `kiri ui` execs `/usr/lib/kiri/kiri-window`).
#[cfg_attr(not(all(target_os = "linux", not(feature = "window"))), allow(dead_code))]
pub fn apply_if_bypassed(cmd: &mut Command) {
    if std::env::var_os(ISOLATED_ENV).is_some() {
        return;
    }
    let (Some(sd), Some(fc_dir)) = (crate::diag::state_dir(), user_cache_dir_env()) else {
        return;
    };
    if bypass_active(&sd, &fc_dir).is_some() {
        let isolated = isolated_xdg_cache_dir(&sd);
        if std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&isolated).is_ok() {
            let orig = std::env::var_os("XDG_CACHE_HOME");
            configure_isolated_command(cmd, &isolated, orig.as_deref());
        }
    }
}

/// If `/usr/lib/kiri/kiri-window` was launched directly (for example from a
/// desktop launcher) and a valid bypass stamp exists, re-execs immediately
/// before threads or stderr capture start.
#[cfg(all(target_os = "linux", feature = "window"))]
pub fn reexec_if_bypassed(raw_args: &[String]) {
    use std::os::unix::process::CommandExt;
    if std::env::var_os(ISOLATED_ENV).is_some() {
        return;
    }
    let (Some(sd), Some(fc_dir)) = (crate::diag::state_dir(), user_cache_dir_env()) else {
        return;
    };
    if bypass_active(&sd, &fc_dir).is_none() {
        return;
    }
    let isolated = isolated_xdg_cache_dir(&sd);
    if std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&isolated).is_err() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let orig = std::env::var_os("XDG_CACHE_HOME");
    let mut cmd = Command::new(exe);
    cmd.args(raw_args.get(1..).unwrap_or(&[]));
    configure_isolated_command(&mut cmd, &isolated, orig.as_deref());
    let _ = cmd.exec();
}

/// Returns `Some(scan)` when the current `kiri-window` process is NOT yet
/// isolated and the user has `.cache-*` files that could stall `WebKitWebProcess`.
#[cfg(all(target_os = "linux", feature = "window"))]
pub fn watchdog_target_env() -> Option<CacheScan> {
    if std::env::var_os(ISOLATED_ENV).is_some() {
        return None;
    }
    let fc_dir = user_cache_dir_env()?;
    scan_dir(&fc_dir)
}

/// Records the bypass stamp and spawns a replacement `kiri-window` running
/// with an isolated `XDG_CACHE_HOME` and the original stderr descriptor.
/// `extra` follows the original arguments (launches handed over meanwhile).
#[cfg(all(target_os = "linux", feature = "window"))]
pub fn record_bypass_and_spawn(scan: &CacheScan, extra: &[std::ffi::OsString]) -> io::Result<()> {
    use std::process::Stdio;
    let sd = crate::diag::state_dir().ok_or_else(|| io::Error::other("HOME is not set"))?;
    let isolated = record_bypass(&sd, scan)?;
    crate::diag::warn!(
        "WebKitWebProcess stalled loading the window; restarting with an isolated fontconfig cache (#1078)",
        fontconfig_cache = scan.dir.display(),
        cache_files = scan.cache_files,
        isolated_cache = isolated.display(),
        fix = "fc-cache -rf",
    );
    let exe = std::env::current_exe()?;
    let orig = std::env::var_os("XDG_CACHE_HOME");
    let mut cmd = Command::new(exe);
    cmd.args(std::env::args_os().skip(1)).args(extra).stdin(Stdio::null());
    if let Some(stderr) = crate::diag::dup_original_stderr() {
        cmd.stderr(Stdio::from(stderr));
    }
    configure_isolated_command(&mut cmd, &isolated, orig.as_deref());
    cmd.spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("kiri-fc-test-{}-{tag}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_valid_cache_file(path: &Path) {
        let mut buf = vec![0u8; 48];
        buf[..4].copy_from_slice(&0xFC02_FC04_u32.to_ne_bytes());
        std::fs::write(path, buf).unwrap();
    }

    #[test]
    fn user_cache_dir_follows_xdg_absolute_path_rule() {
        let home = Path::new("/home/alice");
        assert_eq!(
            user_cache_dir(None, Some(home)),
            Some(PathBuf::from("/home/alice/.cache/fontconfig"))
        );
        assert_eq!(
            user_cache_dir(Some(Path::new("")), Some(home)),
            Some(PathBuf::from("/home/alice/.cache/fontconfig"))
        );
        // Relative XDG_CACHE_HOME must be ignored per XDG Base Directory spec.
        assert_eq!(
            user_cache_dir(Some(Path::new("relative/cache")), Some(home)),
            Some(PathBuf::from("/home/alice/.cache/fontconfig"))
        );
        assert_eq!(
            user_cache_dir(Some(Path::new("/tmp/xdg-cache")), Some(home)),
            Some(PathBuf::from("/tmp/xdg-cache/fontconfig"))
        );
        assert_eq!(user_cache_dir(None, None), None);
    }

    #[test]
    fn scan_dir_ignores_empty_or_tag_only_dirs_and_detects_corrupt_headers() {
        let tmp = TempDir::new("scan");
        let fc = tmp.path().join("fontconfig");
        assert!(scan_dir(&fc).is_none());

        std::fs::create_dir_all(&fc).unwrap();
        std::fs::write(fc.join("CACHEDIR.TAG"), "Signature: 8a477f597d28d172789f06886806bc55\n").unwrap();
        assert!(scan_dir(&fc).is_none(), "CACHEDIR.TAG alone is not a fontconfig cache file");

        let good = fc.join("abcd1234-le64.cache-9");
        write_valid_cache_file(&good);
        let s1 = scan_dir(&fc).expect("one valid cache file");
        assert_eq!(s1.cache_files, 1);
        assert_eq!(s1.broken_file, None);

        // Truncated .cache-* file is flagged as broken.
        std::fs::write(fc.join("short-le64.cache-9"), b"tiny").unwrap();
        let s2 = scan_dir(&fc).expect("two cache files");
        assert_eq!(s2.cache_files, 2);
        assert_eq!(s2.broken_file.as_deref(), Some("short-le64.cache-9"));
        assert_ne!(s1.fingerprint, s2.fingerprint);
    }

    #[test]
    fn bypass_stamp_persists_while_unchanged_and_retires_when_rebuilt_or_removed() {
        let tmp = TempDir::new("bypass");
        let home = tmp.path().join("home");
        let state = home.join(".kiri");
        let fc = home.join(".cache/fontconfig");
        std::fs::create_dir_all(&fc).unwrap();
        let f1 = fc.join("roboto-le64.cache-9");
        write_valid_cache_file(&f1);

        let scan = scan_dir(&fc).unwrap();
        assert!(bypass_active(&state, &fc).is_none());
        assert!(doctor_detail(Some(&state), None, Some(&home)).is_none());

        let isolated = record_bypass(&state, &scan).unwrap();
        assert!(isolated.is_dir());
        assert_eq!(bypass_active(&state, &fc), Some(scan.clone()));

        let note = doctor_detail(Some(&state), None, Some(&home)).expect("doctor warns while bypass is active");
        assert!(note.contains("fc-cache -rf"), "{note}");

        // Simulate `fc-cache -rf` adding or replacing a cache file so fingerprint changes.
        write_valid_cache_file(&fc.join("dejavu-le64.cache-9"));
        assert!(bypass_active(&state, &fc).is_none(), "changed cache invalidates bypass");
        assert!(!stamp_path(&state).exists(), "stale stamp file is cleaned up");
        assert!(doctor_detail(Some(&state), None, Some(&home)).is_none());

        // Simulate `mv ~/.cache/fontconfig ~/.cache/fontconfig.bak`.
        let scan2 = scan_dir(&fc).unwrap();
        record_bypass(&state, &scan2).unwrap();
        assert!(bypass_active(&state, &fc).is_some());
        std::fs::remove_dir_all(&fc).unwrap();
        assert!(bypass_active(&state, &fc).is_none());
        assert!(!stamp_path(&state).exists());
    }

    #[test]
    fn doctor_warns_on_corrupt_cache_file_even_without_bypass_stamp() {
        let tmp = TempDir::new("doctor-corrupt");
        let home = tmp.path().join("home");
        let state = home.join(".kiri");
        let fc = home.join(".cache/fontconfig");
        std::fs::create_dir_all(&fc).unwrap();
        std::fs::write(fc.join("bad-le64.cache-9"), [0u8; 48]).unwrap();

        let note = doctor_detail(Some(&state), None, Some(&home)).expect("corrupt magic should warn");
        assert!(note.contains("bad-le64.cache-9") && note.contains("fc-cache -rf"), "{note}");
    }

    #[test]
    fn configure_and_restore_env_round_trip_original_xdg_cache_home() {
        let mut isolated = Command::new("sh");
        configure_isolated_command(&mut isolated, Path::new("/home/u/.kiri/cache/ui"), Some(OsStr::new("/custom/cache")));
        let envs: Vec<_> = isolated.get_envs().map(|(k, v)| (k.to_os_string(), v.map(|x| x.to_os_string()))).collect();
        assert!(envs.contains(&(ISOLATED_ENV.into(), Some("1".into()))));
        assert!(envs.contains(&(ORIG_XDG_SET_ENV.into(), Some("1".into()))));
        assert!(envs.contains(&(ORIG_XDG_VAL_ENV.into(), Some("/custom/cache".into()))));
        assert!(envs.contains(&("XDG_CACHE_HOME".into(), Some("/home/u/.kiri/cache/ui".into()))));

        let mut child = Command::new("sh");
        restore_user_env_with(&mut child, true, true, Some(OsStr::new("/custom/cache")));
        let restored: Vec<_> = child.get_envs().map(|(k, v)| (k.to_os_string(), v.map(|x| x.to_os_string()))).collect();
        assert!(restored.contains(&("XDG_CACHE_HOME".into(), Some("/custom/cache".into()))));
        assert!(restored.contains(&(ISOLATED_ENV.into(), None)));

        let mut unset_child = Command::new("sh");
        restore_user_env_with(&mut unset_child, true, false, None);
        let unset_envs: Vec<_> = unset_child.get_envs().map(|(k, v)| (k.to_os_string(), v.map(|x| x.to_os_string()))).collect();
        assert!(unset_envs.contains(&("XDG_CACHE_HOME".into(), None)));
    }
}

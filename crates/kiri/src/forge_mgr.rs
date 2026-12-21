//! Standalone `kiri-forge` executable discovery, persistent worker lifecycle
//! (Unix-socket + `SCM_RIGHTS`), hot-swap upgrades, and independent verified
//! release updates.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ring::rand::SecureRandom as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256, Sha512};

use crate::forge_rpc::{self, PROTOCOL_VERSION, b64};

#[cfg(all(target_os = "macos", not(target_arch = "x86_64")))]
const DEFAULT_FEED: &str = "https://download.runkiri.com/latest-forge-darwin-arm64.json";
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const DEFAULT_FEED: &str = "https://download.runkiri.com/latest-forge-darwin-x86_64.json";
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const DEFAULT_FEED: &str = "https://download.runkiri.com/latest-forge-linux-x86_64.json";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const DEFAULT_FEED: &str = "https://download.runkiri.com/latest-forge-linux-aarch64.json";

/// Largest `kiri-forge` release archive accepted (256 MiB).
const MAX_FORGE_DOWNLOAD: u64 = 256 << 20;

/// Metadata returned by `<kiri-forge> version --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeBinary {
    pub path: PathBuf,
    pub version: String,
    pub protocol: u32,
}

/// Release feed document at `latest-forge-<os>-<arch>.json`.
#[derive(serde::Deserialize, serde::Serialize, Clone, Debug)]
pub struct ForgeRelease {
    pub version: String,
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub notes_url: String,
    #[serde(default)]
    pub size: u64,
}

/// Summary returned by `GET /kiri/builder/check` and CLI `kiri builder check`.
#[derive(Debug, Clone)]
pub struct UpdateCheck {
    pub installed: bool,
    pub current: Option<String>,
    pub latest: String,
    pub update_available: bool,
    pub notes: String,
    pub notes_url: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
struct CachedUpdate {
    version: String,
    notes: String,
    notes_url: String,
    size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProbeKey {
    path: PathBuf,
    mtime_sec: i64,
    mtime_nsec: i64,
    size: u64,
}

static PROBE_CACHE: Mutex<Option<HashMap<ProbeKey, Option<ForgeBinary>>>> = Mutex::new(None);
static CACHED_UPDATE: Mutex<Option<CachedUpdate>> = Mutex::new(None);

struct ManagedWorker {
    socket: PathBuf,
    version: String,
    child: Child,
}

static WORKER: Mutex<Option<ManagedWorker>> = Mutex::new(None);
static INSTALL_LOCK: Mutex<()> = Mutex::new(());

/// Whether automatic first-build installation of `kiri-forge` is enabled.
pub fn auto_install_enabled() -> bool {
    !env_truthy("KIRI_FORGE_NO_AUTO_INSTALL")
}

/// Ensures `kiri-forge` is installed (unless `KIRI_FORGE_BIN` overrides it),
/// serializing concurrent auto-install attempts.
pub fn ensure_installed() -> io::Result<ForgeBinary> {
    if let Some(bin) = best_binary() {
        return Ok(bin);
    }
    if let Some(explicit) = env_nonempty("KIRI_FORGE_BIN") {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("KIRI_FORGE_BIN ({explicit}) is missing or invalid"),
        ));
    }
    let _g = INSTALL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(bin) = best_binary() {
        return Ok(bin);
    }
    install_latest()
}

#[derive(Debug)]
pub enum ConnectError {
    NotInstalled,
    Io(io::Error),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::NotInstalled => write!(f, "kiri-forge is not installed"),
            ConnectError::Io(e) => e.fmt(f),
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn env_truthy(name: &str) -> bool {
    matches!(env_nonempty(name).as_deref(), Some("1" | "true" | "TRUE" | "yes" | "on"))
}

fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes];
    ring::rand::SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| io::Error::other("no random source"))?;
    Ok(kiri_image::hex(&buf))
}

/// Managed directory where `kiri builder update` installs `bin/kiri-forge`.
pub fn forge_install_dir() -> io::Result<PathBuf> {
    if let Some(override_dir) = env_nonempty("KIRI_FORGE_DIR") {
        return Ok(PathBuf::from(override_dir));
    }
    #[cfg(target_os = "linux")]
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(PathBuf::from("/var/lib/kiri/forge"));
    }
    Ok(crate::daemon::state_dir()?.join("forge"))
}

/// Whether `path` resolves to the `kiri` multicall binary itself rather than
/// a standalone `kiri-forge` executable.
fn is_kiri_multicall(path: &Path) -> bool {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if let Ok(exe) = std::env::current_exe() {
        let exe_canon = exe.canonicalize().unwrap_or(exe);
        if canon == exe_canon {
            return true;
        }
        if let (Ok(cm), Ok(em)) = (fs::metadata(&canon), fs::metadata(&exe_canon))
            && cm.dev() == em.dev()
            && cm.ino() == em.ino()
        {
            return true;
        }
    }
    canon
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "kiri" || n == "kiri.exe" || n == crate::flavor::CONTEXT.1)
}

/// Verifies ownership and permissions before executing a standalone user/brew
/// `kiri-forge` binary (important when the daemon runs as root on Linux).
fn trusted_standalone_binary(path: &Path, allow_root: bool) -> bool {
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let Ok(lmeta) = fs::symlink_metadata(path) else {
        return false;
    };
    if lmeta.file_type().is_symlink()
        && lmeta.uid() != euid
        && !(allow_root && lmeta.uid() == 0)
    {
        return false;
    }
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file()
        && (meta.mode() & 0o111) != 0
        && (meta.mode() & 0o022) == 0
        && (meta.uid() == euid || (allow_root && meta.uid() == 0))
}

fn bundled_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let push_unique = |out: &mut Vec<PathBuf>, p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Ok(exe) = std::env::current_exe() {
        let real_exe = exe.canonicalize().unwrap_or_else(|_| exe.clone());
        #[cfg(target_os = "macos")]
        if let Some(contents) = real_exe.parent().and_then(Path::parent)
            && contents.join("Info.plist").is_file()
        {
            push_unique(&mut out, contents.join("Resources/bin/kiri-forge"));
        }
        if let Some(dir) = real_exe.parent() {
            push_unique(&mut out, dir.join("kiri-forge"));
        }
        if let Some(dir) = exe.parent() {
            push_unique(&mut out, dir.join("kiri-forge"));
        }
    }
    if let Ok(state) = crate::daemon::state_dir() {
        push_unique(&mut out, state.join("bin/kiri-forge"));
    }
    #[cfg(target_os = "linux")]
    for sys in [
        "/var/lib/kiri/forge/bin/kiri-forge",
        "/usr/libexec/kiri/kiri-forge",
        "/usr/lib/kiri/kiri-forge",
        "/run/current-system/sw/bin/kiri-forge",
        "/usr/local/bin/kiri-forge",
        "/usr/bin/kiri-forge",
    ] {
        let p = PathBuf::from(sys);
        if trusted_standalone_binary(&p, true) {
            push_unique(&mut out, p);
        }
    }
    #[cfg(target_os = "macos")]
    for mac in ["/opt/homebrew/bin/kiri-forge", "/usr/local/bin/kiri-forge"] {
        let p = PathBuf::from(mac);
        if trusted_standalone_binary(&p, true) {
            push_unique(&mut out, p);
        }
    }
    if let Some(home) = env_nonempty("HOME") {
        let local = PathBuf::from(home).join(".local/bin/kiri-forge");
        if trusted_standalone_binary(&local, false) {
            push_unique(&mut out, local);
        }
    }
    out
}

fn probe_binary(path: &Path) -> Option<ForgeBinary> {
    if is_kiri_multicall(path) {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return None;
    }
    let key = ProbeKey {
        path: path.to_path_buf(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        size: meta.len(),
    };
    {
        let cache = PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(map) = cache.as_ref()
            && let Some(cached) = map.get(&key)
        {
            return cached.clone();
        }
    }
    let probed = probe_binary_uncached(path);
    let mut cache = PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.get_or_insert_with(HashMap::new).insert(key, probed.clone());
    probed
}

fn probe_binary_uncached(path: &Path) -> Option<ForgeBinary> {
    if is_kiri_multicall(path) {
        return None;
    }
    let mut cmd = Command::new(path);
    cmd.args(["version", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::fdclean::close_extra_fds(&mut cmd);
    let out = crate::tools::once_written(|| cmd.output()).ok()?;
    if !out.status.success() {
        return None;
    }
    let v: Value = serde_json::from_slice(&out.stdout).ok()?;
    if v["name"].as_str() != Some("kiri-forge") {
        return None;
    }
    let protocol = v["protocol"].as_u64()? as u32;
    if protocol != PROTOCOL_VERSION {
        return None;
    }
    let version = v["version"].as_str()?.trim().trim_start_matches('v').to_owned();
    if version.is_empty() {
        return None;
    }
    Some(ForgeBinary {
        path: path.to_path_buf(),
        version,
        protocol,
    })
}

fn invalidate_probe_cache() {
    if let Some(map) = PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        map.clear();
    }
}

fn pick_highest(candidates: impl IntoIterator<Item = ForgeBinary>) -> Option<ForgeBinary> {
    let mut best: Option<ForgeBinary> = None;
    for cand in candidates {
        let replace = match &best {
            None => true,
            Some(cur) => crate::update::newer(&cand.version, &cur.version),
        };
        if replace {
            best = Some(cand);
        }
    }
    best
}

/// Resolves `(active_binary, bundled_version)`.
pub fn resolve_binaries() -> (Option<ForgeBinary>, Option<String>) {
    if let Some(explicit) = env_nonempty("KIRI_FORGE_BIN") {
        let b = probe_binary(Path::new(&explicit));
        let bv = b.as_ref().map(|x| x.version.clone());
        return (b, bv);
    }
    let bundled: Vec<ForgeBinary> = bundled_candidates()
        .into_iter()
        .filter_map(|p| probe_binary(&p))
        .collect();
    let bundled_version = pick_highest(bundled.iter().cloned()).map(|b| b.version);

    let mut all = Vec::new();
    if let Ok(install_dir) = forge_install_dir()
        && let Some(updated) = probe_binary(&install_dir.join("bin/kiri-forge"))
    {
        all.push(updated);
    }
    // Put updated binary first so equal versions prefer the managed install dir,
    // while a strictly newer bundled binary still wins via `crate::update::newer`.
    all.extend(bundled);
    (pick_highest(all), bundled_version)
}

/// Highest-version valid `kiri-forge` binary available on this host.
pub fn best_binary() -> Option<ForgeBinary> {
    resolve_binaries().0
}

/// Computes the worker Unix domain socket path for `state_dir`, falling back to
/// a short `0700` directory in `/private/tmp` or `/tmp` when `state_dir` would
/// overflow `sun_path`.
pub fn socket_path(state_dir: &Path) -> io::Result<PathBuf> {
    let direct = state_dir.join("build/forge.sock");
    if direct.as_os_str().len() <= 96 {
        return Ok(direct);
    }
    let canon = state_dir.canonicalize().unwrap_or_else(|_| state_dir.to_path_buf());
    let digest = Sha256::digest(canon.as_os_str().as_encoded_bytes());
    let short_hash: String = kiri_image::hex(&digest[..8]);
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let base = if cfg!(target_os = "macos") { Path::new("/private/tmp") } else { Path::new("/tmp") };
    let dir = base.join(format!("kiri-fk-{uid}-{short_hash}"));
    ensure_private_owner_dir(&dir)?;
    Ok(dir.join("forge.sock"))
}

fn ensure_private_owner_dir(dir: &Path) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            if !meta.is_dir() || meta.uid() != uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is not a private directory owned by uid {uid}", dir.display()),
                ));
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        }
        Err(e) => Err(e),
    }
}

fn ping_stream(sock: &UnixStream, timeout: Option<Duration>) -> io::Result<Value> {
    if let Some(t) = timeout {
        let _ = sock.set_read_timeout(Some(t));
        let _ = sock.set_write_timeout(Some(t));
    }
    forge_rpc::send_frame(sock, &json!({"op": "ping"}), &[])?;
    let (reply, _) = forge_rpc::recv_frame(sock)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "worker closed ping connection"))?;
    if timeout.is_some() {
        let _ = sock.set_read_timeout(None);
        let _ = sock.set_write_timeout(None);
    }
    if reply["ok"].as_bool() != Some(true) {
        return Err(io::Error::other("worker ping returned non-ok"));
    }
    Ok(reply)
}

/// Non-spawning check of whether the persistent `kiri-forge` worker is alive.
pub fn worker_running(state_dir: &Path) -> bool {
    let Ok(sock_path) = socket_path(state_dir) else { return false };
    if fs::symlink_metadata(&sock_path).is_err() {
        return false;
    }
    let Ok(sock) = UnixStream::connect(&sock_path) else { return false };
    ping_stream(&sock, Some(Duration::from_millis(500))).is_ok()
}

/// Connects to the persistent `kiri-forge worker` for `state_dir`, spawning it
/// on demand or hot-swapping an older worker if the active binary changed.
pub fn connect_worker(state_dir: &Path) -> Result<UnixStream, ConnectError> {
    let bin = best_binary().ok_or(ConnectError::NotInstalled)?;
    connect_worker_with(&bin, state_dir).map_err(ConnectError::Io)
}

fn connect_worker_with(bin: &ForgeBinary, state_dir: &Path) -> io::Result<UnixStream> {
    let sock_path = socket_path(state_dir)?;
    let build_state = state_dir.join("build");

    // Fast path without holding the spawn lock when the current worker already matches.
    if let Ok(sock) = UnixStream::connect(&sock_path)
        && let Ok(pong) = ping_stream(&sock, Some(Duration::from_secs(2)))
        && pong["protocol"].as_u64() == Some(u64::from(PROTOCOL_VERSION))
        && pong["version"].as_str() == Some(bin.version.as_str())
    {
        return Ok(sock);
    }

    let mut guard = WORKER.lock().unwrap_or_else(|e| e.into_inner());

    // Re-check under `WORKER` lock; if an older version answers, request graceful shutdown.
    if let Ok(sock) = UnixStream::connect(&sock_path)
        && let Ok(pong) = ping_stream(&sock, Some(Duration::from_secs(2)))
    {
        if pong["protocol"].as_u64() == Some(u64::from(PROTOCOL_VERSION))
            && pong["version"].as_str() == Some(bin.version.as_str())
        {
            return Ok(sock);
        }
        crate::diag::info!(
            "hot-swapping kiri-forge worker",
            from = pong["version"].as_str().unwrap_or("?"),
            to = bin.version
        );
        let _ = forge_rpc::send_frame(&sock, &json!({"op": "shutdown"}), &[]);
        drop(sock);
        wait_socket_gone_or_replaced(&sock_path, Duration::from_millis(500));
    }

    if let Some(mut old) = guard.take() {
        reap_child_bounded(&mut old.child, Duration::from_millis(200));
    }

    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(&build_state)?;

    let mut cmd = Command::new(&bin.path);
    cmd.arg("worker")
        .arg("--socket")
        .arg(&sock_path)
        .arg("--state")
        .arg(&build_state)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::fdclean::close_extra_fds(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("spawn {}: {e}", bin.path.display())))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(sock) = UnixStream::connect(&sock_path)
            && let Ok(pong) = ping_stream(&sock, Some(Duration::from_secs(2)))
            && pong["protocol"].as_u64() == Some(u64::from(PROTOCOL_VERSION))
            && pong["version"].as_str() == Some(bin.version.as_str())
        {
            *guard = Some(ManagedWorker {
                socket: sock_path,
                version: bin.version.clone(),
                child,
            });
            return Ok(sock);
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(io::Error::other(format!(
                "kiri-forge worker ({}) exited before becoming ready: {status}",
                bin.path.display()
            )));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for kiri-forge worker on {}", sock_path.display()),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_socket_gone_or_replaced(sock_path: &Path, limit: Duration) {
    let start = Instant::now();
    while start.elapsed() < limit {
        if UnixStream::connect(sock_path).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn reap_child_bounded(child: &mut Child, wait_limit: Duration) {
    let start = Instant::now();
    while start.elapsed() < wait_limit {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Gracefully shuts down any `kiri-forge worker` started in `state_dir`.
pub fn shutdown_worker_in(state_dir: &Path) {
    if let Ok(sock_path) = socket_path(state_dir)
        && let Ok(sock) = UnixStream::connect(&sock_path)
    {
        let _ = sock.set_write_timeout(Some(Duration::from_secs(1)));
        let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = forge_rpc::send_frame(&sock, &json!({"op": "shutdown"}), &[]);
        let _ = forge_rpc::recv_frame(&sock);
    }
    let mut guard = WORKER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut w) = guard.take() {
        reap_child_bounded(&mut w.child, Duration::from_secs(2));
        let _ = w.socket;
        let _ = w.version;
    }
}

/// Gracefully shuts down the daemon's managed `kiri-forge worker` if one was started.
pub fn shutdown_worker() {
    let sock_from_slot = WORKER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|w| w.socket.clone());
    if let Some(sock_path) = sock_from_slot {
        if let Ok(sock) = UnixStream::connect(&sock_path) {
            let _ = sock.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = forge_rpc::send_frame(&sock, &json!({"op": "shutdown"}), &[]);
            let _ = forge_rpc::recv_frame(&sock);
        }
        let mut guard = WORKER.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut w) = guard.take() {
            reap_child_bounded(&mut w.child, Duration::from_secs(2));
        }
    } else if let Ok(state) = crate::daemon::state_dir()
        && worker_running(&state)
    {
        shutdown_worker_in(&state);
    }
}

/// Queries step-cache records and retired layer digests from the worker.
/// Avoids spawning a worker if none is running and `<state_dir>/build/steps` does not exist.
pub fn cache_records(state_dir: &Path) -> io::Result<(Vec<Value>, Vec<String>)> {
    if !state_dir.join("build/steps").exists() && !worker_running(state_dir) {
        return Ok((Vec::new(), Vec::new()));
    }
    let sock = match connect_worker(state_dir) {
        Ok(s) => s,
        Err(ConnectError::NotInstalled) => return Ok((Vec::new(), Vec::new())),
        Err(ConnectError::Io(e)) => return Err(e),
    };
    forge_rpc::send_frame(&sock, &json!({"op": "cache_records"}), &[])?;
    let (reply, _) = forge_rpc::recv_frame(&sock)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "worker closed cache_records"))?;
    if reply["ok"].as_bool() != Some(true) {
        return Err(io::Error::other(
            reply["err"]["message"].as_str().unwrap_or("cache_records failed"),
        ));
    }
    let entries = reply["entries"].as_array().cloned().unwrap_or_default();
    let retired = reply["retired"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    Ok((entries, retired))
}

/// Prunes step-cache keys and/or forgets retired layer digests via the worker.
pub fn cache_prune(
    state_dir: &Path,
    remove_keys: &[String],
    forget_retired: &[String],
) -> io::Result<Vec<String>> {
    if remove_keys.is_empty() && forget_retired.is_empty() {
        return Ok(Vec::new());
    }
    let sock = match connect_worker(state_dir) {
        Ok(s) => s,
        Err(ConnectError::NotInstalled) => return Ok(Vec::new()),
        Err(ConnectError::Io(e)) => return Err(e),
    };
    forge_rpc::send_frame(
        &sock,
        &json!({
            "op": "cache_prune",
            "remove_keys": remove_keys,
            "forget_retired": forget_retired,
        }),
        &[],
    )?;
    let (reply, _) = forge_rpc::recv_frame(&sock)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "worker closed cache_prune"))?;
    if reply["ok"].as_bool() != Some(true) {
        return Err(io::Error::other(
            reply["err"]["message"].as_str().unwrap_or("cache_prune failed"),
        ));
    }
    Ok(reply["removed"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect())
}

/// JSON `"forge"` status object embedded in `GET /kiri/builder`.
pub fn status_json(state_dir: Option<&Path>) -> Value {
    let (active, bundled_version) = resolve_binaries();
    let running = state_dir.is_some_and(worker_running);
    let update = cached_update_for(active.as_ref().map(|b| b.version.as_str()));
    json!({
        "installed": active.is_some(),
        "version": active.as_ref().map(|b| b.version.clone()),
        "bundled_version": bundled_version,
        "path": active.as_ref().map(|b| b.path.display().to_string()),
        "worker_running": running,
        "update": update.map(|u| json!({
            "version": u.version,
            "notes": u.notes,
            "notes_url": u.notes_url,
            "size": u.size,
        })),
    })
}

fn cached_update_for(current: Option<&str>) -> Option<CachedUpdate> {
    let guard = CACHED_UPDATE.lock().unwrap_or_else(|e| e.into_inner());
    let u = guard.as_ref()?;
    let still_newer = match current {
        Some(cur) => crate::update::newer(&u.version, cur),
        None => true,
    };
    still_newer.then(|| u.clone())
}

pub fn clear_cached_update() {
    *CACHED_UPDATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

// ---- Independent Release Feed & Verified Atomic Installer ----

fn http_agent_for(url: &str) -> ureq::Agent {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .user_agent(concat!("kiri/", env!("CARGO_PKG_VERSION")))
        .tls_config(kiri_image::tls_config(&kiri_image::roots::trusted()));
    if let Some(p) = crate::daemon::proxy::ureq_for_url(url) {
        cfg = cfg.proxy(p);
    }
    kiri_image::agent_from_config(cfg.build())
}

fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else { return false };
    let authority = rest.split('/').next().unwrap_or(rest);
    authority == "127.0.0.1"
        || authority.starts_with("127.0.0.1:")
        || authority == "[::1]"
        || authority.starts_with("[::1]:")
}

fn configured_public_key_raw() -> Option<String> {
    env_nonempty("KIRI_FORGE_PUBLIC_KEY")
        .or_else(|| option_env!("KIRI_FORGE_PUBLIC_KEY").map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned))
}

fn parse_ed25519_public_key(raw: &str) -> io::Result<[u8; 32]> {
    let s = raw.trim();
    let bytes = if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        decode_hex(s)?
    } else {
        b64::decode(s).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "KIRI_FORGE_PUBLIC_KEY must be 64 hex digits or 32-byte standard Base64",
            )
        })?
    };
    bytes.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "KIRI_FORGE_PUBLIC_KEY must decode to 32 Ed25519 bytes",
        )
    })
}

fn decode_signature(raw: &str) -> io::Result<[u8; 64]> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "release feed is missing its Ed25519 signature",
        ));
    }
    let bytes = if s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        decode_hex(s)?
    } else {
        b64::decode(s).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "release signature is not valid hex or Base64")
        })?
    };
    bytes.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "release Ed25519 signature must be 64 bytes",
        )
    })
}

fn decode_hex(s: &str) -> io::Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "odd hex length"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hex digit"))
        })
        .collect()
}

fn is_valid_version(v: &str) -> bool {
    let s = v.strip_prefix('v').unwrap_or(v);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let numeric = |seg: &str| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit());
    let ident = |id: &str| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    !s.is_empty() && core.split('.').all(numeric) && pre.is_none_or(|p| p.split('.').all(ident))
}

fn validate_feed_or_download_url(url: &str, feed_override: Option<&str>) -> io::Result<()> {
    if url.starts_with("https://") {
        return Ok(());
    }
    let loopback_allowed = feed_override.is_some_and(is_loopback_http)
        && (configured_public_key_raw().is_some() || env_truthy("KIRI_FORGE_ALLOW_LOOPBACK_HTTP"));
    if loopback_allowed && is_loopback_http(url) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refusing non-HTTPS update URL: {url}"),
    ))
}

/// Fetches and validates the `ForgeRelease` manifest from `KIRI_FORGE_UPDATE_URL` or the OS/arch feed.
pub fn fetch_latest_release() -> io::Result<ForgeRelease> {
    let override_url = env_nonempty("KIRI_FORGE_UPDATE_URL");
    let feed_url = override_url.as_deref().unwrap_or(DEFAULT_FEED);
    validate_feed_or_download_url(feed_url, override_url.as_deref())?;
    let mut resp = http_agent_for(feed_url)
        .get(feed_url)
        .call()
        .map_err(|e| crate::update::format_ureq_call_error(feed_url, e))?;
    let body = resp
        .body_mut()
        .with_config()
        .limit(64 << 10)
        .read_to_vec()
        .map_err(|e| crate::update::format_ureq_body_error(feed_url, e))?;
    let mut rel: ForgeRelease = serde_json::from_slice(&body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{feed_url}: {e}")))?;
    rel.version = rel.version.trim().trim_start_matches('v').to_owned();
    if !is_valid_version(&rel.version) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid kiri-forge release version {:?}", rel.version),
        ));
    }
    let sha = rel.sha256.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid kiri-forge release sha256 {:?}", rel.sha256),
        ));
    }
    rel.sha256 = sha;
    validate_feed_or_download_url(&rel.url, override_url.as_deref())?;
    Ok(rel)
}

/// Checks the remote release feed and caches any available update for `GET /kiri/builder`.
pub fn check_update() -> io::Result<UpdateCheck> {
    let rel = fetch_latest_release()?;
    let active = best_binary();
    let current = active.as_ref().map(|b| b.version.clone());
    let update_available = match current.as_deref() {
        Some(cur) => crate::update::newer(&rel.version, cur),
        None => true,
    };
    {
        let mut cached = CACHED_UPDATE.lock().unwrap_or_else(|e| e.into_inner());
        *cached = if update_available {
            Some(CachedUpdate {
                version: rel.version.clone(),
                notes: rel.notes.clone(),
                notes_url: rel.notes_url.clone(),
                size: rel.size,
            })
        } else {
            None
        };
    }
    Ok(UpdateCheck {
        installed: active.is_some(),
        current,
        latest: rel.version,
        update_available,
        notes: rel.notes,
        notes_url: rel.notes_url,
        size: rel.size,
    })
}

struct StagingCleanup(PathBuf);

impl Drop for StagingCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "macos")]
fn macos_app_signing_requirement() -> Option<String> {
    let app = crate::update::app().ok()?;
    let out = Command::new("/usr/bin/codesign")
        .args(["-d", "-r", "-"])
        .arg(&app)
        .output()
        .ok()?;
    let req = String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("designated => ").map(str::trim))
        .filter(|r| !r.is_empty())?
        .to_owned();
    // Ad-hoc signatures report `cdhash H"..."` without an Apple/Developer ID certificate anchor.
    if !req.contains("anchor ") {
        return None;
    }
    // Helper executable `kiri-forge` shares the Developer ID team anchor of `Kiri.app`
    // while carrying its own binary identifier (`kiri-forge` vs `dev.kiri.app`).
    if let Some((_, anchor_part)) = req.split_once(" and anchor ") {
        Some(format!("anchor {anchor_part}"))
    } else {
        Some(req)
    }
}

#[cfg(not(target_os = "macos"))]
fn macos_app_signing_requirement() -> Option<String> {
    None
}

/// Kiri Releases OpenPGP public key (`kiri-archive-key.asc`), fingerprint
/// `900CB63F75328B627AF5549353263AE758141A6B`.
const KIRI_ARCHIVE_KEY_ASC: &str = "\
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBGrpb/UBEACY+nuXU5qBW4RnK/4rxcmSLq6NUnliE4lAOMZ3fYCW/heBwEmB
ZKInlcsXEaQSC7zFQBoC4qDEmKleUg3oTHWlXIWKwm8XtymVQ1QBG7/+/Xw/NHCf
5jsb6p3aXl3wVjUzW86owvPYZgDGCQsWHiD5udKRTmHFyhNudOXhS6N1D+N9DNUC
Ot2iOqOlj2NFoX6F7R75JjxSyUmWz2Wxpt5fd2mF8dHGFrEy1O86UlhMn8zINiO7
RZqlXa4R015fPKDzd1hIxiSsI4T2Wym+6kc+LRoQdua3xmhsdiheSvw7Gt1nerWf
bRpp8TIrJQvwCbYb/AJ03TMnpgW1E0BthYJ4kOIwanld2U5EfQ0RoTL5vOQwz7KV
1dfCuxgZ0psVXje5d7QnLQjAz/PxYuDur/7SrDk+ehoczV0IF9IDzcan+mDt1BHr
1OfIzMWhxPNaOpywdKVqrRVZk/OM36OEEJux9aPhOBx9YOsZ7DACIpati/jpt2Mu
akRMy9kYcYyL+gMe9QHWLQKXkyDh2KwSph6KCcwp4Cc4rVKcMMKlweOtlTJ4//Z6
mm/tlwPcW9TtMKzv0DhfLYy3xTcSrVJxvrAL5ozW+siALWePVBr5oExwQMLhLKrq
qygXlDHqdk15SCPgNT69ehTnWuAQNLPxyt/oYybKvUxqEE+tl0lOa9MA2wARAQAB
tDRLaXJpIFJlbGVhc2VzIChMaW51eCBwYWNrYWdlcywgZG93bmxvYWQucnVua2ly
aS5jb20piQJzBBMBCABdFiEEkAy2P3Uyi2J69VSTUyY651gUGmsFAmrpb/UbFIAA
AAAABAAObWFudTIsMi41KzEuMTIsMCwzAhsDBQkJZgGABQsJCAcCAiICBhUKCQgL
AgQWAgMBAh4HAheAAAoJEFMmOudYFBpr5YoP/2Nh02Gg2Syo1S0CBKzTZf137xRJ
iZ0whg49fEQYVp26gV9rIhrGjUmdsdaZWWOz7+HxSWDKufQaDcoorw4sj++3EEE4
n1pZGKPH5sRzaFWL9Z0cvammptM0U+nsWRjke3QdxgyJpS2/+Tr1QvkgjtZ9lTXz
CZRTLxF2wq5MzWPM4CT8I3i5FvCl447qR677/zW0Nx0ZMs4+KCV2dJ7p9qHykvdc
j8SNobE0bZefXOdVuIOaFRaICDXSPUrNjmJdpSJE9yhChN8Hg/YNc3+BzF6yDT59
Rdkgik6B9YWx2ele/xVVSARlFaG3YEO1or1kcqpbalACLN/u4Hm9DwAok2xzC3yx
qhC+BPLrsuiFqaa2aahEFg+x4DquZXM0ILwHU1h79EmseHRqwJ9De6dlm7vsc8tk
qszQLqy2/CDlj+H8hhHqApbb5sHv/dWCtUqeg0gYt7ju6ORzJH6wjGieGwmFZLC7
Jts1m3zVMwElrZ2bNd0nwJnMHmQ8ehAS7N62D3I/RrKjkjGLu/9S2xBen4NnjeFk
4c4kAUXC8aq83xSqv6d4T+uNKUq89J+EC3yKhzAdONRnjEY/7/ApaQe/6Bxr58O7
MciHs1dWfFcEQwNF3e+mmk+iUCqm1UhXdT9fgkkawn9eh7s7k5o5lYBkYj8nM2rD
RlUNm5ltpA1k26SK
=mxGY
-----END PGP PUBLIC KEY BLOCK-----
";

const KIRI_ARCHIVE_KEY_FP: [u8; 20] = [
    0x90, 0x0c, 0xb6, 0x3f, 0x75, 0x32, 0x8b, 0x62, 0x7a, 0xf5,
    0x54, 0x93, 0x53, 0x26, 0x3a, 0xe7, 0x58, 0x14, 0x1a, 0x6b,
];

const MAX_SUMS_BYTES: usize = 64 << 10;

enum VerificationPolicy {
    Ed25519([u8; 32]),
    MacCodesign(#[cfg_attr(not(target_os = "macos"), allow(dead_code))] String),
    ReleaseGpgSums,
    AllowUnsigned,
}

fn is_official_download_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority.split(':').next().unwrap_or(authority);
    host.eq_ignore_ascii_case("download.runkiri.com")
}

fn determine_verification_policy(rel_url: &str) -> io::Result<VerificationPolicy> {
    if let Some(raw_pk) = configured_public_key_raw() {
        return Ok(VerificationPolicy::Ed25519(parse_ed25519_public_key(&raw_pk)?));
    }
    if let Some(req) = macos_app_signing_requirement() {
        return Ok(VerificationPolicy::MacCodesign(req));
    }
    if rel_url.starts_with("https://")
        && (!env_truthy("KIRI_FORGE_ALLOW_UNSIGNED") || is_official_download_url(rel_url))
    {
        return Ok(VerificationPolicy::ReleaseGpgSums);
    }
    if env_truthy("KIRI_FORGE_ALLOW_UNSIGNED") {
        return Ok(VerificationPolicy::AllowUnsigned);
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "refusing unverified kiri-forge download: no KIRI_FORGE_PUBLIC_KEY or signed app identity is configured",
    ))
}

fn crc24_openpgp(data: &[u8]) -> u32 {
    let mut crc = 0x00B7_04CEu32;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4CFBu32;
            }
        }
    }
    crc & 0x00FF_FFFF
}

fn parse_pgp_armor(text: &str, block_kind: &str) -> io::Result<Vec<u8>> {
    let begin = format!("-----BEGIN PGP {block_kind}-----");
    let end = format!("-----END PGP {block_kind}-----");
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    let Some(_) = lines.find(|l| l.trim() == begin) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("missing OpenPGP armor header ({begin})"),
        ));
    };
    let mut in_headers = true;
    let mut b64_buf = String::new();
    let mut crc_b64: Option<String> = None;
    let mut saw_end = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed == end {
            saw_end = true;
            break;
        }
        if in_headers {
            if trimmed.is_empty() {
                in_headers = false;
                continue;
            }
            if trimmed.contains(':') {
                continue;
            }
            in_headers = false;
        }
        if let Some(crc) = trimmed.strip_prefix('=') {
            crc_b64 = Some(crc.trim().to_owned());
            continue;
        }
        if !trimmed.is_empty() {
            b64_buf.push_str(trimmed);
        }
    }
    if !saw_end || b64_buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("truncated OpenPGP {block_kind} block"),
        ));
    }
    let decoded = b64::decode(&b64_buf).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("invalid Base64 in OpenPGP {block_kind} block"),
        )
    })?;
    if let Some(crc_str) = crc_b64 {
        let crc_bytes = b64::decode(&crc_str).filter(|b| b.len() == 3).ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "invalid OpenPGP CRC24 armor checksum")
        })?;
        let want_crc = (u32::from(crc_bytes[0]) << 16)
            | (u32::from(crc_bytes[1]) << 8)
            | u32::from(crc_bytes[2]);
        if crc24_openpgp(&decoded) != want_crc {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "OpenPGP CRC24 armor checksum mismatch",
            ));
        }
    }
    Ok(decoded)
}

fn parse_pgp_packet(bytes: &[u8]) -> io::Result<(u8, &[u8], &[u8])> {
    let &b0 = bytes
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "empty OpenPGP packet"))?;
    if (b0 & 0x80) == 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "invalid OpenPGP packet tag"));
    }
    let (tag, plen, hdr) = if (b0 & 0x40) != 0 {
        let tag = b0 & 0x3f;
        let &l0 = bytes.get(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "truncated OpenPGP packet header")
        })?;
        if l0 < 192 {
            (tag, usize::from(l0), 2usize)
        } else if l0 < 224 {
            let &l1 = bytes.get(2).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "truncated OpenPGP packet length")
            })?;
            (tag, ((usize::from(l0) - 192) << 8) + usize::from(l1) + 192, 3usize)
        } else if l0 == 255 {
            let len_bytes: [u8; 4] = bytes
                .get(2..6)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "truncated OpenPGP 4-byte length")
                })?;
            (tag, u32::from_be_bytes(len_bytes) as usize, 6usize)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsupported OpenPGP partial packet length",
            ));
        }
    } else {
        let tag = (b0 >> 2) & 0x0f;
        match b0 & 0x03 {
            0 => {
                let &l = bytes.get(1).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "truncated OpenPGP old packet")
                })?;
                (tag, usize::from(l), 2usize)
            }
            1 => {
                let lb: [u8; 2] = bytes
                    .get(1..3)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::PermissionDenied, "truncated OpenPGP old packet")
                    })?;
                (tag, usize::from(u16::from_be_bytes(lb)), 3usize)
            }
            2 => {
                let lb: [u8; 4] = bytes
                    .get(1..5)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::PermissionDenied, "truncated OpenPGP old packet")
                    })?;
                (tag, u32::from_be_bytes(lb) as usize, 5usize)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unsupported OpenPGP indeterminate packet length",
                ))
            }
        }
    };
    let end = hdr.checked_add(plen).ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "OpenPGP packet length overflow")
    })?;
    if end > bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OpenPGP packet extends past armor payload",
        ));
    }
    Ok((tag, &bytes[hdr..end], &bytes[end..]))
}

fn parse_mpi(bytes: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let bits_be: [u8; 2] = bytes
        .get(..2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "truncated OpenPGP MPI"))?;
    let bits = usize::from(u16::from_be_bytes(bits_be));
    let byte_len = bits.div_ceil(8);
    let end = 2usize.checked_add(byte_len).ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "OpenPGP MPI length overflow")
    })?;
    let val = bytes
        .get(2..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "truncated OpenPGP MPI body"))?;
    Ok((val, &bytes[end..]))
}

/// Minimal SHA-1 (RFC 3174) exclusively for computing OpenPGP v4 public-key
/// fingerprints (`0x99 || u16be(len) || pubkey_packet`), never used for file
/// integrity or signatures.
fn sha1_openpgp_v4_fingerprint(pubkey_body: &[u8]) -> io::Result<[u8; 20]> {
    let mut msg = Vec::with_capacity(3 + pubkey_body.len());
    msg.push(0x99);
    let plen = u16::try_from(pubkey_body.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::PermissionDenied, "OpenPGP public key packet too large")
    })?;
    msg.extend_from_slice(&plen.to_be_bytes());
    msg.extend_from_slice(pubkey_body);

    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    Ok(out)
}

fn pinned_archive_rsa_key() -> io::Result<(Vec<u8>, Vec<u8>)> {
    let raw = parse_pgp_armor(KIRI_ARCHIVE_KEY_ASC, "PUBLIC KEY BLOCK")?;
    let (tag, body, _) = parse_pgp_packet(&raw)?;
    if tag != 6 || body.len() < 6 || body[0] != 4 || body[5] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pinned archive key is not an OpenPGP v4 RSA public key",
        ));
    }
    let fp = sha1_openpgp_v4_fingerprint(body)?;
    if fp != KIRI_ARCHIVE_KEY_FP {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pinned archive key fingerprint mismatch",
        ));
    }
    let (n, rest) = parse_mpi(&body[6..])?;
    let (e, rem) = parse_mpi(rest)?;
    if !rem.is_empty() || n.len() != 512 || e.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pinned archive key is not RSA-4096",
        ));
    }
    Ok((n.to_vec(), e.to_vec()))
}

fn check_signature_subpackets(hashed: &[u8]) -> io::Result<()> {
    let mut cur = hashed;
    while !cur.is_empty() {
        let &b0 = cur.first().ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "truncated signature subpacket")
        })?;
        let (slen, hdr) = if b0 < 192 {
            (usize::from(b0), 1usize)
        } else if b0 < 255 {
            let &b1 = cur.get(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "truncated signature subpacket")
            })?;
            (((usize::from(b0) - 192) << 8) + usize::from(b1) + 192, 2usize)
        } else {
            let lb: [u8; 4] = cur
                .get(1..5)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "truncated signature subpacket")
                })?;
            (u32::from_be_bytes(lb) as usize, 5usize)
        };
        if slen == 0 || hdr + slen > cur.len() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid OpenPGP signature subpacket length",
            ));
        }
        let sub_type = cur[hdr] & 0x7f;
        let sub_body = &cur[hdr + 1..hdr + slen];
        // Subpacket 33 (Issuer Fingerprint): if present, must match pinned v4 fingerprint.
        if sub_type == 33 && (sub_body.len() != 21 || sub_body[0] != 4 || sub_body[1..] != KIRI_ARCHIVE_KEY_FP) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SHA256SUMS.asc issuer fingerprint does not match Kiri release key",
            ));
        }
        // Subpacket 16 (Issuer Key ID): if present, must match low 8 bytes of fingerprint.
        if sub_type == 16 && sub_body != &KIRI_ARCHIVE_KEY_FP[12..20] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SHA256SUMS.asc issuer key id does not match Kiri release key",
            ));
        }
        cur = &cur[hdr + slen..];
    }
    Ok(())
}

/// Verifies an armored OpenPGP v4 detached RSA-PKCS#1v1.5 SHA-512 signature
/// (`SHA256SUMS.asc`) over `sums` (`SHA256SUMS`) against Kiri's pinned
/// RSA-4096 release key (`kiri-archive-key.asc`).
fn verify_release_gpg_signature(sums: &[u8], sig_asc: &str) -> io::Result<()> {
    let raw = parse_pgp_armor(sig_asc, "SIGNATURE")?;
    let (tag, body, rem) = parse_pgp_packet(&raw)?;
    if tag != 2 || !rem.is_empty() || body.len() < 8 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SHA256SUMS.asc does not contain a valid detached OpenPGP signature packet",
        ));
    }
    // RFC 4880 v4 binary document signature (0x00), RSA (1), SHA-512 (10).
    if body[0] != 4 || body[1] != 0x00 || body[2] != 1 || body[3] != 10 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "unsupported SHA256SUMS.asc OpenPGP signature parameters (v={}, type={}, pub={}, hash={})",
                body[0], body[1], body[2], body[3]
            ),
        ));
    }
    let hashed_len = usize::from(u16::from_be_bytes([body[4], body[5]]));
    let hashed_end = 6 + hashed_len;
    if hashed_end + 2 > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "truncated hashed subpackets in SHA256SUMS.asc",
        ));
    }
    check_signature_subpackets(&body[6..hashed_end])?;
    let unhashed_len = usize::from(u16::from_be_bytes([body[hashed_end], body[hashed_end + 1]]));
    let unhashed_end = hashed_end + 2 + unhashed_len;
    if unhashed_end + 4 > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "truncated unhashed subpackets in SHA256SUMS.asc",
        ));
    }
    let left16 = &body[unhashed_end..unhashed_end + 2];
    let (sig_mpi, trailing) = parse_mpi(&body[unhashed_end + 2..])?;
    if !trailing.is_empty() || sig_mpi.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "malformed RSA signature MPI in SHA256SUMS.asc",
        ));
    }

    let (n, e) = pinned_archive_rsa_key()?;
    if sig_mpi.len() > n.len() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SHA256SUMS.asc RSA signature exceeds key modulus size",
        ));
    }
    let mut sig_padded = vec![0u8; n.len()];
    let pad = n.len() - sig_mpi.len();
    sig_padded[pad..].copy_from_slice(sig_mpi);

    // OpenPGP v4 signature hash input: data || header[..hashed_end] || 0x04 || 0xff || len_be32
    let hashed_header = &body[..hashed_end];
    let header_len = u32::try_from(hashed_header.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::PermissionDenied, "OpenPGP signature header overflow")
    })?;
    let mut signed_msg = Vec::with_capacity(sums.len() + hashed_header.len() + 6);
    signed_msg.extend_from_slice(sums);
    signed_msg.extend_from_slice(hashed_header);
    signed_msg.push(0x04);
    signed_msg.push(0xff);
    signed_msg.extend_from_slice(&header_len.to_be_bytes());

    let digest = Sha512::digest(&signed_msg);
    if &digest[..2] != left16 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SHA256SUMS.asc OpenPGP signature check failed (hash prefix mismatch)",
        ));
    }

    ring::signature::RsaPublicKeyComponents {
        n: n.as_slice(),
        e: e.as_slice(),
    }
    .verify(
        &ring::signature::RSA_PKCS1_2048_8192_SHA512,
        &signed_msg,
        &sig_padded,
    )
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SHA256SUMS.asc RSA-4096 OpenPGP signature verification failed",
        )
    })
}

fn verify_sha256sums_entry(sums: &[u8], filename: &str, expected_sha256: &str) -> io::Result<()> {
    let text = std::str::from_utf8(sums).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "SHA256SUMS is not valid UTF-8")
    })?;
    let mut matched_digest: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if line.len() < 66 {
            continue;
        }
        let (hex, rest) = line.split_at(64);
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Some(name_part) = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))
            .or_else(|| rest.strip_prefix('\t').map(|r| r.trim_start()))
        else {
            continue;
        };
        let entry_name = name_part.strip_prefix("./").unwrap_or(name_part);
        if entry_name == filename {
            let lower = hex.to_ascii_lowercase();
            if let Some(prev) = &matched_digest
                && prev != &lower
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("conflicting SHA256SUMS entries for {filename}"),
                ));
            }
            matched_digest = Some(lower);
        }
    }
    let Some(got) = matched_digest else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SHA256SUMS does not list {filename}"),
        ));
    };
    if !got.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SHA256SUMS digest mismatch for {filename}: expected {expected_sha256}, got {got}"),
        ));
    }
    Ok(())
}

fn release_base_and_filename(rel_url: &str) -> io::Result<(&str, &str)> {
    let Some(rest) = rel_url.strip_prefix("https://") else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-HTTPS kiri-forge download URL for OpenPGP verification: {rel_url}"),
        ));
    };
    if rest.contains(['?', '#', '\\']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected query or fragment in release URL: {rel_url}"),
        ));
    }
    let Some((authority, path)) = rest.split_once('/') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("release URL has no archive filename: {rel_url}"),
        ));
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("invalid authority in release URL: {rel_url}"),
        ));
    }
    let Some((dir_part, filename)) = path.rsplit_once('/') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("release URL missing release folder prefix: {rel_url}"),
        ));
    };
    if dir_part.is_empty()
        || filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid release archive path in URL: {rel_url}"),
        ));
    }
    let base_len = "https://".len() + authority.len() + 1 + dir_part.len();
    Ok((&rel_url[..base_len], filename))
}

fn fetch_bounded_https(url: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
    if !url.starts_with("https://") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-HTTPS release checksum URL: {url}"),
        ));
    }
    let mut resp = http_agent_for(url)
        .get(url)
        .call()
        .map_err(|e| crate::update::format_ureq_call_error(url, e))?;
    let bytes = resp
        .body_mut()
        .with_config()
        .limit((max_bytes as u64) + 1)
        .read_to_vec()
        .map_err(|e| crate::update::format_ureq_body_error(url, e))?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{url} exceeds {max_bytes} bytes"),
        ));
    }
    Ok(bytes)
}

fn verify_release_gpg_sums(rel: &ForgeRelease) -> io::Result<()> {
    let (base, filename) = release_base_and_filename(&rel.url)?;
    let sums_url = format!("{base}/SHA256SUMS");
    let asc_url = format!("{base}/SHA256SUMS.asc");
    let sums = fetch_bounded_https(&sums_url, MAX_SUMS_BYTES)?;
    let asc_bytes = fetch_bounded_https(&asc_url, MAX_SUMS_BYTES)?;
    let asc_text = std::str::from_utf8(&asc_bytes).map_err(|_| {
        io::Error::new(io::ErrorKind::PermissionDenied, "SHA256SUMS.asc is not valid UTF-8")
    })?;
    verify_release_gpg_signature(&sums, asc_text)?;
    verify_sha256sums_entry(&sums, filename, &rel.sha256)
}

/// Downloads, cryptographically verifies, stages, probes, and atomically
/// installs the latest `kiri-forge` release, hot-swapping any live worker.
pub fn install_latest() -> io::Result<ForgeBinary> {
    let rel = fetch_latest_release()?;
    install_release(&rel)
}

pub fn install_release(rel: &ForgeRelease) -> io::Result<ForgeBinary> {
    let policy = determine_verification_policy(&rel.url)?;
    if matches!(policy, VerificationPolicy::ReleaseGpgSums) {
        verify_release_gpg_sums(rel)?;
    }
    let forge_dir = forge_install_dir()?;
    fs::create_dir_all(&forge_dir)?;
    let staging = forge_dir.join(format!(".staging-{}", random_hex(12)?));
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let _cleanup = StagingCleanup(staging.clone());

    let archive_path = staging.join("download.bin");
    let mut resp = http_agent_for(&rel.url)
        .get(&rel.url)
        .call()
        .map_err(|e| crate::update::format_ureq_call_error(&rel.url, e))?;
    let mut reader = resp.body_mut().with_config().limit(MAX_FORGE_DOWNLOAD + 1).reader();
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&archive_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 << 10];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| crate::update_err::format_io_error(&rel.url, e, false))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_FORGE_DOWNLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("kiri-forge download exceeds {MAX_FORGE_DOWNLOAD} bytes"),
            ));
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    drop(out);

    let got_sha: String = kiri_image::hex(&hasher.finalize());
    if !got_sha.eq_ignore_ascii_case(rel.sha256.trim()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("kiri-forge download SHA-256 mismatch: expected {}, got {got_sha}", rel.sha256),
        ));
    }

    if let VerificationPolicy::Ed25519(pk) = &policy {
        let sig = decode_signature(&rel.signature)?;
        let bytes = fs::read(&archive_path)?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pk)
            .verify(&bytes, &sig)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "kiri-forge download failed Ed25519 signature verification",
                )
            })?;
    }

    let staged_bin = staging.join("kiri-forge");
    extract_forge_binary(&archive_path, &staged_bin)?;
    let _ = fs::remove_file(&archive_path);
    fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755))?;

    #[cfg(target_os = "macos")]
    if let VerificationPolicy::MacCodesign(req) = &policy {
        let ok = Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(format!("-R={req}"))
            .arg(&staged_bin)
            .status()?
            .success();
        if !ok {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kiri-forge update is not signed by Kiri's Developer ID",
            ));
        }
    }

    let probed = probe_binary_uncached(&staged_bin).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "downloaded kiri-forge failed `version --json` or protocol check",
        )
    })?;
    let want_version = rel.version.trim().trim_start_matches('v');
    if probed.version != want_version {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("downloaded kiri-forge reported version {}, expected {want_version}", probed.version),
        ));
    }

    let bin_dir = forge_dir.join("bin");
    fs::create_dir_all(&bin_dir)?;
    let final_bin = bin_dir.join("kiri-forge");
    let tmp_bin = bin_dir.join(format!(".kiri-forge.new-{}", random_hex(8)?));
    fs::copy(&staged_bin, &tmp_bin)?;
    fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))?;
    File::open(&tmp_bin)?.sync_all()?;
    fs::rename(&tmp_bin, &final_bin)?;
    let _ = File::open(&bin_dir).and_then(|d| d.sync_all());

    let ver_tmp = forge_dir.join(format!(".version.new-{}", random_hex(8)?));
    fs::write(&ver_tmp, format!("{}\n", probed.version))?;
    let _ = fs::rename(&ver_tmp, forge_dir.join("version"));

    #[cfg(all(target_os = "macos", not(test)))]
    update_macos_cli_symlink(&final_bin);

    invalidate_probe_cache();
    clear_cached_update();

    #[cfg(not(test))]
    if let Ok(state) = crate::daemon::state_dir()
        && worker_running(&state)
    {
        shutdown_worker_in(&state);
        // Immediately warm the hot-swapped worker so live status shows the new version running.
        let installed_meta = ForgeBinary {
            path: final_bin.clone(),
            version: probed.version.clone(),
            protocol: probed.protocol,
        };
        let _ = connect_worker_with(&installed_meta, &state);
    }

    Ok(ForgeBinary {
        path: final_bin,
        version: probed.version,
        protocol: probed.protocol,
    })
}

#[cfg(all(target_os = "macos", not(test)))]
fn update_macos_cli_symlink(target: &Path) {
    let Ok(state) = crate::daemon::state_dir() else { return };
    if !target.starts_with(&state) {
        return;
    }
    let cli_bin = state.join("bin");
    if !cli_bin.is_dir() {
        return;
    }
    for name in ["kiri-forge", "kfg"] {
        let link = cli_bin.join(name);
        if let Ok(meta) = fs::symlink_metadata(&link) {
            if !meta.file_type().is_symlink() {
                continue;
            }
            if let Ok(existing) = fs::read_link(&link) {
                let s = existing.to_string_lossy();
                // Keep `~/.kiri/bin/{kiri-forge,kfg} -> Kiri.app/Contents/MacOS/kiri` (multicall)
                // and any external standalone binary untouched.
                if s.ends_with("/MacOS/kiri")
                    || (!existing.starts_with(&state) && !s.contains("Kiri.app"))
                {
                    continue;
                }
            }
        }
        let Ok(rnd) = random_hex(6) else { return };
        let tmp_link = cli_bin.join(format!(".{name}.lnk-{rnd}"));
        if std::os::unix::fs::symlink(target, &tmp_link).is_ok()
            && fs::rename(&tmp_link, &link).is_err()
        {
            let _ = fs::remove_file(&tmp_link);
        }
    }
}

fn extract_forge_binary(archive_path: &Path, dest: &Path) -> io::Result<()> {
    let mut head = [0u8; 4];
    let n = File::open(archive_path)?.read(&mut head)?;
    let is_gzip = n >= 2 && head[0] == 0x1f && head[1] == 0x8b;
    if !is_gzip {
        fs::copy(archive_path, dest)?;
        return Ok(());
    }
    let file = BufReader::with_capacity(256 << 10, File::open(archive_path)?);
    let mut gz = kiri_zstd::CheckedGz::new(file);
    let mut found = false;
    {
        let mut archive = tar::Archive::new(&mut gz);
        for entry in archive.entries()? {
            let mut entry = entry?;
            if entry.header().entry_type() != tar::EntryType::Regular {
                continue;
            }
            let raw_path = entry.path()?;
            let clean = raw_path.to_str().unwrap_or_default().trim_start_matches("./");
            if matches!(clean, "kiri-forge" | "bin/kiri-forge") {
                let mut out = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o755)
                    .open(dest)?;
                let copied = io::copy(&mut (&mut entry).take(MAX_FORGE_DOWNLOAD + 1), &mut out)?;
                if copied > MAX_FORGE_DOWNLOAD {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "extracted kiri-forge binary exceeds size cap",
                    ));
                }
                out.sync_all()?;
                found = true;
                break;
            }
        }
    }
    // Drain the remainder of the gzip stream so CheckedGz verifies CRC32 + ISIZE
    // and rejects trailing non-gzip bytes.
    io::copy(&mut gz, &mut io::sink())?;
    if !found {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kiri-forge archive contained no regular `kiri-forge` or `bin/kiri-forge` entry",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use std::net::TcpListener;

    fn write_mock_forge(dir: &Path, name: &str, version: &str) -> PathBuf {
        let p = dir.join(name);
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"version\" ] && [ \"$2\" = \"--json\" ]; then\n  printf '{{\"name\":\"kiri-forge\",\"version\":\"{version}\",\"protocol\":1}}\\n'\n  exit 0\nfi\nexit 1\n"
        );
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn make_tgz(entry_name: &str, contents: &[u8]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_buf);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_mode(0o755);
            h.set_size(contents.len() as u64);
            h.set_cksum();
            b.append_data(&mut h, entry_name, contents).unwrap();
            b.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar_buf).unwrap();
        gz.finish().unwrap()
    }

    fn serve_feed_and_archive(feed_body: String, archive: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut req = [0u8; 2048];
                let n = stream.read(&mut req).unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..n]);
                if head.starts_with("GET /feed.json") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        feed_body.len(),
                        feed_body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if head.starts_with("GET /kiri-forge.tar.gz") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        archive.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&archive);
                } else {
                    let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
                let _ = stream.flush();
            }
        });
        format!("http://{addr}")
    }

    /// Any child started while the binary is written has it open for a moment.
    #[test]
    fn a_forge_just_written_is_found_though_its_file_is_busy() {
        let tmp = std::env::temp_dir().join(format!("kiri-forge-busy-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        let bin = write_mock_forge(&tmp, "f", "0.2.0");
        let open = fs::OpenOptions::new().append(true).open(&bin).unwrap();
        let child = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(open);
        });
        assert_eq!(probe_binary_uncached(&bin).map(|b| b.version).as_deref(), Some("0.2.0"));
        child.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn picks_highest_version_and_verifies_ed25519_signed_update_while_refusing_unsigned() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("kiri-forge-mgr-{}", random_hex(6).unwrap()));
        fs::create_dir_all(&tmp).unwrap();

        let b1 = probe_binary_uncached(&write_mock_forge(&tmp, "f1", "0.1.1")).unwrap();
        let b2 = probe_binary_uncached(&write_mock_forge(&tmp, "f2", "0.2.0")).unwrap();
        let b3 = probe_binary_uncached(&write_mock_forge(&tmp, "f3", "0.1.9")).unwrap();
        assert_eq!(pick_highest([b1, b2, b3]).unwrap().version, "0.2.0");

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let other_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let other_kp = Ed25519KeyPair::from_pkcs8(other_pkcs8.as_ref()).unwrap();

        let script = b"#!/bin/sh\nif [ \"$1\" = \"version\" ] && [ \"$2\" = \"--json\" ]; then\n  printf '{\"name\":\"kiri-forge\",\"version\":\"0.3.2\",\"protocol\":1}\\n'\n  exit 0\nfi\nexit 1\n";
        let archive = make_tgz("bin/kiri-forge", script);
        let sha256: String = kiri_image::hex(&Sha256::digest(&archive));
        let good_sig = b64::encode(kp.sign(&archive).as_ref());
        let bad_sig = b64::encode(other_kp.sign(&archive).as_ref());
        let pub_hex: String = kiri_image::hex(kp.public_key().as_ref());

        // Placeholder port patched via two-step listener or relative URL — let's bind feed server with exact port:
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        // Use serve_feed_and_archive with placeholder replacement:
        let archive_clone = archive.clone();
        let sha_clone = sha256.clone();
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l2.local_addr().unwrap());
        let feed_good = json!({
            "version": "0.3.2",
            "url": format!("{base}/kiri-forge.tar.gz"),
            "sha256": sha_clone,
            "signature": good_sig,
            "notes": "Faster builds",
        })
        .to_string();
        let feed_bad_sig = json!({
            "version": "0.3.2",
            "url": format!("{base}/kiri-forge.tar.gz"),
            "sha256": sha256,
            "signature": bad_sig,
        })
        .to_string();
        let feed_unsigned = json!({
            "version": "0.3.2",
            "url": format!("{base}/kiri-forge.tar.gz"),
            "sha256": sha256,
        })
        .to_string();
        let mode = std::sync::Arc::new(Mutex::new(feed_unsigned));
        let mode_srv = std::sync::Arc::clone(&mode);
        std::thread::spawn(move || {
            for stream in l2.incoming().flatten() {
                let mut stream = stream;
                let mut req = [0u8; 2048];
                let n = stream.read(&mut req).unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..n]);
                if head.starts_with("GET /feed.json") {
                    let body = mode_srv.lock().unwrap().clone();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        archive_clone.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&archive_clone);
                }
                let _ = stream.flush();
            }
        });
        let _ = addr;

        let install_dir = tmp.join("forge-install");
        // SAFETY: serialized under ENV_LOCK in unit tests.
        unsafe {
            std::env::set_var("KIRI_FORGE_DIR", &install_dir);
            std::env::set_var("KIRI_FORGE_UPDATE_URL", format!("{base}/feed.json"));
            std::env::set_var("KIRI_FORGE_ALLOW_LOOPBACK_HTTP", "1");
            std::env::remove_var("KIRI_FORGE_PUBLIC_KEY");
            std::env::remove_var("KIRI_FORGE_ALLOW_UNSIGNED");
        }

        // 1. Unsigned remote install without KIRI_FORGE_PUBLIC_KEY or Developer ID must be refused!
        let err = install_latest().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "expected refusal: {err}");

        // 2. Wrong Ed25519 signature must be refused!
        *mode.lock().unwrap() = feed_bad_sig;
        unsafe {
            std::env::set_var("KIRI_FORGE_PUBLIC_KEY", &pub_hex);
            std::env::remove_var("KIRI_FORGE_ALLOW_LOOPBACK_HTTP");
        }
        let err = install_latest().unwrap_err();
        assert!(err.to_string().contains("Ed25519") || err.kind() == io::ErrorKind::PermissionDenied, "{err}");
        assert!(!install_dir.join("bin/kiri-forge").exists());

        // 3. Valid Ed25519 signature installs atomically and verifies `version --json`!
        *mode.lock().unwrap() = feed_good;
        let installed = install_latest().unwrap();
        assert_eq!(installed.version, "0.3.2");
        assert_eq!(installed.path, install_dir.join("bin/kiri-forge"));
        assert_eq!(fs::read_to_string(install_dir.join("version")).unwrap().trim(), "0.3.2");

        unsafe {
            std::env::remove_var("KIRI_FORGE_PUBLIC_KEY");
            std::env::remove_var("KIRI_FORGE_UPDATE_URL");
            std::env::remove_var("KIRI_FORGE_DIR");
        }
        let _ = serve_feed_and_archive;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn live_worker_ping_cache_and_hot_swap() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_bin = std::env::var_os("KIRI_FORGE_BIN");
        let default_bin = Path::new("/private/tmp/kiri-target-forge-bin/release/kiri-forge");
        let forge_bin = env_nonempty("KIRI_FORGE_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| default_bin.to_path_buf());
        if !forge_bin.is_file() {
            eprintln!("skipped: no prebuilt kiri-forge at {}", forge_bin.display());
            return;
        }
        let probed = probe_binary_uncached(&forge_bin).expect("valid kiri-forge binary");
        // Exercise the >96 byte socket_path fallback as well!
        let deep_state = std::env::temp_dir()
            .join(format!("kiri-forge-live-worker-{}-{}", "very-long-segment-".repeat(5), random_hex(4).unwrap()));
        fs::create_dir_all(&deep_state).unwrap();
        let sock_path = socket_path(&deep_state).unwrap();
        assert!(sock_path.as_os_str().len() <= 96, "short fallback socket: {}", sock_path.display());

        let sock = connect_worker_with(&probed, &deep_state).unwrap();
        let pong = ping_stream(&sock, Some(Duration::from_secs(2))).unwrap();
        assert_eq!(pong["version"].as_str(), Some(probed.version.as_str()));
        assert_eq!(pong["protocol"].as_u64(), Some(1));
        drop(sock);
        assert!(worker_running(&deep_state));

        unsafe {
            std::env::set_var("KIRI_FORGE_BIN", &forge_bin);
        }
        let (entries, retired) = cache_records(&deep_state).unwrap();
        assert!(entries.is_empty() && retired.is_empty());

        shutdown_worker_in(&deep_state);
        assert!(!worker_running(&deep_state));
        unsafe {
            match prev_bin {
                Some(v) => std::env::set_var("KIRI_FORGE_BIN", v),
                None => std::env::remove_var("KIRI_FORGE_BIN"),
            }
        }
        if let Some(parent) = sock_path.parent()
            && parent != deep_state.join("build")
        {
            let _ = fs::remove_dir_all(parent);
        }
        let _ = fs::remove_dir_all(&deep_state);
    }

    #[test]
    fn verifies_real_release_gpg_sums_and_rejects_tampered_sums() {
        const REAL_SHA256SUMS: &[u8] = b"\
0eaa8d5fdbb5bdc96875d7fb7dbd6733383f2fb16a24be97c17c7a0664795e75  kiri-forge-0.1.0-darwin-arm64.tar.gz\n\
42ff4b670ab44a621d1721e2125020f7f1dea1730e9f31d599f35d1bd8e55e93  kiri-forge-0.1.0-darwin-x86_64.tar.gz\n\
6ab28316c681e6692876de09eab246b9e5cd2371d9ac9fab95de0d154cb1d776  kiri-forge-0.1.0-linux-aarch64.tar.gz\n\
3bb5051a9bddf91fc516876fdb2a083214b3e2b6f5f914ef2fe71161bedb5ae3  kiri-forge-0.1.0-linux-x86_64.tar.gz\n";
        const REAL_SHA256SUMS_ASC: &str = "\
-----BEGIN PGP SIGNATURE-----

iQJPBAABCgA5FiEEkAy2P3Uyi2J69VSTUyY651gUGmsFAmsL6b8bFIAAAAAABAAO
bWFudTIsMi41KzEuMTIsMCwzAAoJEFMmOudYFBprIBwP/2oc48tsfdzDUe1oN7cI
yJPNleCbIqAIlFURmnnmimQuy4h/vmYYrqTlFZ2xxJLdaWQvRSqMSzniyxll+/+l
XJrBlfHQ7DRAyLFTYihL9U8cFYhtZ04u+qgprnMZYHMtxys0K+59YOebcS359zc3
Kyimfdspj5sMTpGvHyGLBfg+CeFNSoTlBivvwkWPg6RSEVXmRWrgOA62iWd/a5g7
TH4+dav7PkR9VDjJ/GEu6ZP178nAiUkmRcGEuuylGRLidRQYQIakPll/HyyWP2oH
3y8RqNDXT3PZsaFhRWGkfBRVDoh5Ur5QhtA14fprz0hvCHKGM+2ISWVyg76WgR3Y
b8dctw/3Tplng70BVaE886F5Zuc5l6O7/gYe17ZDjOMt77HIqRXLiJergDJ1KIGw
yBGHJExmQ5ofjtF8MbRn5Q1vR/QpOpaGleIxV8AiAApXXZUZwrBxf7ozranRd+hV
zkPDMaOLCMXV0R9f7/GNQ0iZSWTcu808I+ReTzFV0YZCodhHJu4BuIcN/iyMj5Vz
XhcqmrHCE9mPDQXYSYi3vq5WaRlhTi4Oin7EKbV+04teAyWzCFRVpIIsJXj4AvBV
bndxjROVZVw5WH1Ik2PlNiI1LJhD91mH1vqHcAqdgtLCLIDdh4Brt5BsjWvzkL2O
aZpjwjTqlQim0SoR4FehVGlZ
=HpTS
-----END PGP SIGNATURE-----
";

        verify_release_gpg_signature(REAL_SHA256SUMS, REAL_SHA256SUMS_ASC).unwrap();
        verify_sha256sums_entry(
            REAL_SHA256SUMS,
            "kiri-forge-0.1.0-linux-x86_64.tar.gz",
            "3bb5051a9bddf91fc516876fdb2a083214b3e2b6f5f914ef2fe71161bedb5ae3",
        )
        .unwrap();
        verify_sha256sums_entry(
            REAL_SHA256SUMS,
            "kiri-forge-0.1.0-linux-aarch64.tar.gz",
            "6ab28316c681e6692876de09eab246b9e5cd2371d9ac9fab95de0d154cb1d776",
        )
        .unwrap();

        // Wrong digest in feed must fail.
        assert!(verify_sha256sums_entry(
            REAL_SHA256SUMS,
            "kiri-forge-0.1.0-linux-x86_64.tar.gz",
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .is_err());

        // Missing file entry must fail.
        assert!(verify_sha256sums_entry(
            REAL_SHA256SUMS,
            "kiri-forge-0.1.0-windows-x86_64.tar.gz",
            "3bb5051a9bddf91fc516876fdb2a083214b3e2b6f5f914ef2fe71161bedb5ae3",
        )
        .is_err());

        // Tampered SHA256SUMS must fail OpenPGP signature verification.
        let mut tampered = REAL_SHA256SUMS.to_vec();
        tampered[0] = b'f';
        let err = verify_release_gpg_signature(&tampered, REAL_SHA256SUMS_ASC).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");

        // Tampered signature byte must fail (either CRC24 or signature verification).
        let tampered_asc = REAL_SHA256SUMS_ASC.replace("iQJPBAAB", "iQJPBAAC");
        assert_eq!(
            verify_release_gpg_signature(REAL_SHA256SUMS, &tampered_asc)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        // Release folder base extraction and HTTPS enforcement.
        assert_eq!(
            release_base_and_filename("https://download.runkiri.com/forge/0.1.0/kiri-forge-0.1.0-linux-x86_64.tar.gz").unwrap(),
            (
                "https://download.runkiri.com/forge/0.1.0",
                "kiri-forge-0.1.0-linux-x86_64.tar.gz"
            )
        );
        assert_eq!(
            release_base_and_filename("http://download.runkiri.com/forge/0.1.0/kiri-forge.tar.gz")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn standalone_binary_trust_and_multicall_skip_guards() {
        let tmp = std::env::temp_dir().join(format!("kiri-forge-trust-{}", random_hex(6).unwrap()));
        fs::create_dir_all(&tmp).unwrap();

        let good = write_mock_forge(&tmp, "kiri-forge", "0.2.0");
        assert!(trusted_standalone_binary(&good, false));

        // Group/world-writable binary must never be executed.
        fs::set_permissions(&good, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!trusted_standalone_binary(&good, false));
        fs::set_permissions(&good, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!trusted_standalone_binary(&good, true));
        fs::set_permissions(&good, fs::Permissions::from_mode(0o755)).unwrap();

        // Symlink to `kiri` multicall binary must not be probed as standalone kiri-forge.
        let fake_kiri = tmp.join("kiri");
        fs::write(&fake_kiri, b"#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&fake_kiri, fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.join("kiri-forge-link");
        std::os::unix::fs::symlink(&fake_kiri, &link).unwrap();
        assert!(is_kiri_multicall(&link));
        assert!(probe_binary(&link).is_none());

        let _ = fs::remove_dir_all(&tmp);
    }

    fn spawn_connect_proxy() -> (u16, std::sync::Arc<Mutex<Vec<String>>>) {
        use std::io::BufRead as _;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen_srv = std::sync::Arc::clone(&seen);
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let seen_conn = std::sync::Arc::clone(&seen_srv);
                std::thread::spawn(move || {
                    let Ok(mut client_write) = client.try_clone() else { return };
                    let mut reader = BufReader::new(client);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                    }
                    let mut parts = req_line.split_whitespace();
                    if parts.next() != Some("CONNECT") {
                        let _ = client_write.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n");
                        return;
                    }
                    let Some(target) = parts.next().map(str::to_owned) else { return };
                    seen_conn.lock().unwrap().push(target.clone());
                    let Ok(mut upstream) = std::net::TcpStream::connect(&target) else {
                        let _ = client_write.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                        return;
                    };
                    if client_write.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
                        return;
                    }
                    let buffered = reader.buffer().to_vec();
                    if !buffered.is_empty() && upstream.write_all(&buffered).is_err() {
                        return;
                    }
                    let mut client_read = reader.into_inner();
                    let Ok(mut upstream_read) = upstream.try_clone() else { return };
                    let t = std::thread::spawn(move || {
                        let _ = io::copy(&mut upstream_read, &mut client_write);
                        let _ = client_write.shutdown(std::net::Shutdown::Write);
                    });
                    let _ = io::copy(&mut client_read, &mut upstream);
                    let _ = upstream.shutdown(std::net::Shutdown::Write);
                    let _ = t.join();
                });
            }
        });
        (port, seen)
    }

    #[test]
    fn honours_relayed_daemon_proxy_custom_settings_no_proxy_and_cli_env() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::daemon::proxy::reset_for_test();
        let tmp = std::env::temp_dir().join(format!("kiri-forge-proxy-{}", random_hex(6).unwrap()));
        fs::create_dir_all(&tmp).unwrap();

        let prev_vars: Vec<(&str, Option<std::ffi::OsString>)> = [
            "KIRI_FORGE_DIR",
            "KIRI_FORGE_BIN",
            "KIRI_FORGE_UPDATE_URL",
            "KIRI_FORGE_PUBLIC_KEY",
            "KIRI_FORGE_ALLOW_LOOPBACK_HTTP",
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "NO_PROXY",
            "no_proxy",
        ]
        .into_iter()
        .map(|k| (k, std::env::var_os(k)))
        .collect();

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex: String = kiri_image::hex(kp.public_key().as_ref());

        let script = b"#!/bin/sh\nif [ \"$1\" = \"version\" ] && [ \"$2\" = \"--json\" ]; then\n  printf '{\"name\":\"kiri-forge\",\"version\":\"0.4.1\",\"protocol\":1}\\n'\n  exit 0\nfi\nexit 1\n";
        let archive = make_tgz("bin/kiri-forge", script);
        let sha256: String = kiri_image::hex(&Sha256::digest(&archive));
        let sig = b64::encode(kp.sign(&archive).as_ref());

        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_port = origin_addr.port();
        let base = format!("http://{origin_addr}");
        let feed_body = json!({
            "version": "0.4.1",
            "url": format!("{base}/kiri-forge.tar.gz"),
            "sha256": sha256,
            "signature": sig,
            "notes": "Proxy support",
        })
        .to_string();
        let archive_srv = archive.clone();
        std::thread::spawn(move || {
            for mut stream in origin.incoming().flatten() {
                let mut req = [0u8; 2048];
                let n = stream.read(&mut req).unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..n]);
                if head.starts_with("GET /feed.json") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{feed_body}",
                        feed_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if head.starts_with("GET /kiri-forge.tar.gz") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        archive_srv.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&archive_srv);
                } else {
                    let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
                let _ = stream.flush();
            }
        });

        // Reserve a guaranteed-closed port to stand in for Windows' unreachable 127.0.0.1:7890 inside WSL2.
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let (relay_port, relay_seen) = spawn_connect_proxy();
        let (custom_port, custom_seen) = spawn_connect_proxy();
        let (env_port, env_seen) = spawn_connect_proxy();

        let install_dir = tmp.join("forge-install");
        // SAFETY: serialized under `TEST_ENV_LOCK` in unit tests.
        unsafe {
            for k in ["ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "KIRI_FORGE_BIN"] {
                std::env::remove_var(k);
            }
            std::env::set_var("KIRI_FORGE_DIR", &install_dir);
            std::env::set_var("KIRI_FORGE_UPDATE_URL", format!("{base}/feed.json"));
            std::env::set_var("KIRI_FORGE_PUBLIC_KEY", &pub_hex);
        }

        // 1. Relayed Windows/daemon proxy (`set_host` + `set_relay`) with env vars unset:
        //    routes feed check, archive install, and `tools::download` through `relay_port`.
        crate::daemon::proxy::set_host(crate::daemon::proxy::Effective {
            http: Some(format!("http://127.0.0.1:{dead_port}")),
            https: Some(format!("http://127.0.0.1:{dead_port}")),
            no_proxy: vec![],
            pac: false,
        });
        crate::daemon::proxy::set_relay(HashMap::from([(dead_port, relay_port)]));
        assert_eq!(
            crate::daemon::proxy::effective_dialled().https.as_deref(),
            Some(format!("http://127.0.0.1:{relay_port}").as_str())
        );

        let chk = check_update().unwrap();
        assert_eq!(chk.latest, "0.4.1");
        let installed = install_latest().unwrap();
        assert_eq!(installed.version, "0.4.1");
        let tool_dest = tmp.join("tool.tgz");
        crate::tools::download(&crate::tools::agent(), &format!("{base}/kiri-forge.tar.gz"), &tool_dest, &mut |_| {}).unwrap();
        assert_eq!(fs::read(&tool_dest).unwrap(), archive);
        let relayed = relay_seen.lock().unwrap().clone();
        assert_eq!(
            relayed,
            vec![origin_addr.to_string(), origin_addr.to_string(), origin_addr.to_string(), origin_addr.to_string()],
            "check_update, install_latest (feed + archive), and tools::download must all tunnel through the WSL relay: {relayed:?}"
        );

        // 2. Custom proxy in Settings -> Network routes feed check and archive install through `custom_port`.
        crate::daemon::proxy::reset_for_test();
        let proxy_json = tmp.join("proxy.json");
        crate::daemon::proxy::set_test_path(Some(proxy_json.clone()));
        crate::daemon::proxy::save(&json!({
            "mode": "custom",
            "http": format!("127.0.0.1:{custom_port}"),
            "https": format!("http://127.0.0.1:{custom_port}"),
            "no_proxy": "",
            "containers": false,
        }))
        .unwrap();
        let _ = fs::remove_dir_all(&install_dir);
        invalidate_probe_cache();
        assert_eq!(check_update().unwrap().latest, "0.4.1");
        assert_eq!(install_latest().unwrap().version, "0.4.1");
        assert_eq!(custom_seen.lock().unwrap().len(), 3, "feed check + install feed + archive through custom proxy");

        // 3. `no_proxy` matching target host (both `host:port` and bare host) bypasses a dead proxy.
        for rule in [format!("127.0.0.1:{origin_port}"), "127.0.0.1".to_owned()] {
            crate::daemon::proxy::save(&json!({
                "mode": "custom",
                "http": format!("http://127.0.0.1:{dead_port}"),
                "https": format!("http://127.0.0.1:{dead_port}"),
                "no_proxy": format!("example.corp, {rule}"),
                "containers": false,
            }))
            .unwrap();
            assert_eq!(check_update().unwrap().latest, "0.4.1", "no_proxy rule {rule} must bypass dead proxy");
        }
        // Non-matching port in `no_proxy` must NOT bypass the proxy (so dead_port fails).
        crate::daemon::proxy::save(&json!({
            "mode": "custom",
            "http": format!("http://127.0.0.1:{dead_port}"),
            "https": format!("http://127.0.0.1:{dead_port}"),
            "no_proxy": format!("127.0.0.1:{}", origin_port.wrapping_add(1)),
            "containers": false,
        }))
        .unwrap();
        assert!(check_update().is_err(), "non-matching host:port in no_proxy must still use proxy");

        // 4. Settings -> Network `"mode": "none"` overrides `HTTPS_PROXY` from the environment.
        unsafe {
            std::env::set_var("HTTPS_PROXY", format!("http://127.0.0.1:{dead_port}"));
            std::env::set_var("HTTP_PROXY", format!("http://127.0.0.1:{dead_port}"));
        }
        crate::daemon::proxy::save(&json!({
            "mode": "none",
            "http": "",
            "https": "",
            "no_proxy": "",
            "containers": false,
        }))
        .unwrap();
        assert_eq!(check_update().unwrap().latest, "0.4.1", "mode=none must disable env proxy");

        // 5. Standalone CLI path (no daemon proxy state) honours `HTTPS_PROXY` and `NO_PROXY` from env.
        crate::daemon::proxy::reset_for_test();
        unsafe {
            std::env::set_var("HTTPS_PROXY", format!("http://127.0.0.1:{env_port}"));
            std::env::set_var("HTTP_PROXY", format!("http://127.0.0.1:{env_port}"));
            std::env::remove_var("NO_PROXY");
        }
        let _ = fs::remove_dir_all(&install_dir);
        invalidate_probe_cache();
        assert_eq!(check_update().unwrap().latest, "0.4.1");
        assert_eq!(install_latest().unwrap().version, "0.4.1");
        assert_eq!(env_seen.lock().unwrap().len(), 3, "standalone CLI must honour HTTPS_PROXY/HTTP_PROXY");

        unsafe {
            std::env::set_var("HTTPS_PROXY", format!("http://127.0.0.1:{dead_port}"));
            std::env::set_var("HTTP_PROXY", format!("http://127.0.0.1:{dead_port}"));
            std::env::set_var("NO_PROXY", format!("localhost,127.0.0.1:{origin_port}"));
        }
        assert_eq!(check_update().unwrap().latest, "0.4.1", "standalone CLI must honour NO_PROXY");

        crate::daemon::proxy::reset_for_test();
        unsafe {
            for (k, v) in prev_vars {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn worker_does_not_inherit_listening_sockets() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::fs::PermissionsExt;

        // Run in an isolated subprocess so stripping FD_CLOEXEC from `raw_listener`
        // cannot race with unrelated tests spawning subprocesses on parallel threads.
        const CHILD: &str = "KIRI_TEST_FORGE_FD_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "forge_mgr::tests::worker_does_not_inherit_listening_sockets",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("kiri-forge-fd-{}", random_hex(6).unwrap()));
        fs::create_dir_all(&tmp).unwrap();

        let mock_bin = tmp.join("mock-kiri-forge");
        let worker_py = r#"#!/usr/bin/env python3
import json, os, socket, struct, sys
args = sys.argv[1:]
if args == ["version", "--json"]:
    print(json.dumps({"name": "kiri-forge", "version": "0.9.9", "protocol": 1}))
    sys.exit(0)
sock_path = args[args.index("--socket") + 1]
try:
    os.unlink(sock_path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(8)
running = True
while running:
    conn, _ = srv.accept()
    with conn:
        while True:
            hdr = conn.recv(4)
            if len(hdr) < 4:
                break
            (n,) = struct.unpack("<I", hdr)
            buf = b""
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    break
                buf += chunk
            msg = json.loads(buf.decode())
            op = msg.get("op")
            if op == "ping":
                rep = json.dumps({"ok": True, "protocol": 1, "version": "0.9.9"}).encode()
                conn.sendall(struct.pack("<I", len(rep)) + rep)
            elif op == "shutdown":
                rep = json.dumps({"ok": True}).encode()
                conn.sendall(struct.pack("<I", len(rep)) + rep)
                running = False
                break
"#;
        fs::write(&mock_bin, worker_py).unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

        // Create a raw TCP listener deliberately stripped of FD_CLOEXEC.
        let (raw_listener, port) = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert!(fd >= 0);
            let owned = OwnedFd::from_raw_fd(fd);
            let one: libc::c_int = 1;
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let mut sin: libc::sockaddr_in = std::mem::zeroed();
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            #[cfg(target_os = "macos")]
            {
                sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            }
            assert_eq!(
                libc::bind(
                    owned.as_raw_fd(),
                    (&sin as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ),
                0
            );
            assert_eq!(libc::listen(owned.as_raw_fd(), 8), 0);
            assert_eq!(libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, 0), 0);
            let mut bound: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            assert_eq!(
                libc::getsockname(owned.as_raw_fd(), (&mut bound as *mut libc::sockaddr_in).cast(), &mut len),
                0
            );
            (owned, u16::from_be(bound.sin_port))
        };

        let bin = probe_binary_uncached(&mock_bin).expect("probe mock kiri-forge");
        let state_dir = tmp.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let rpc_sock = connect_worker_with(&bin, &state_dir).expect("spawn mock kiri-forge worker");
        drop(rpc_sock);

        // Drop the parent's listener while the spawned kiri-forge worker stays alive (#1089).
        drop(raw_listener);
        assert!(worker_running(&state_dir), "kiri-forge worker must still be running");

        let rebound = TcpListener::bind(("127.0.0.1", port))
            .expect("published port must rebind cleanly while kiri-forge worker stays alive");
        drop(rebound);

        shutdown_worker_in(&state_dir);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn fetch_latest_release_formats_blocked_tls_handshake_and_preserves_http_500() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_url = std::env::var_os("KIRI_FORGE_UPDATE_URL");
        let prev_allow = std::env::var_os("KIRI_FORGE_ALLOW_LOOPBACK_HTTP");

        // 1. Corrupted TLS handshake (0xff bytes injected before ServerHello).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&[0xffu8; 256]);
                let _ = stream.flush();
            }
        });
        unsafe {
            std::env::set_var("KIRI_FORGE_UPDATE_URL", format!("https://{addr}/latest-forge.json"));
        }
        let err = fetch_latest_release().unwrap_err();
        assert_eq!(
            err.to_string(),
            "Couldn't reach 127.0.0.1: the connection was interrupted before a secure session started. A firewall, VPN or web filter may be blocking it."
        );

        // 2. HTTP 500 stays a distinct HTTP status error.
        let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = http_listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = stream.flush();
            }
        });
        unsafe {
            std::env::set_var("KIRI_FORGE_UPDATE_URL", format!("http://{http_addr}/latest-forge.json"));
            std::env::set_var("KIRI_FORGE_ALLOW_LOOPBACK_HTTP", "1");
        }
        let http_err = fetch_latest_release().unwrap_err();
        assert!(http_err.to_string().contains("500"), "expected HTTP 500, got {http_err}");

        unsafe {
            match prev_url {
                Some(v) => std::env::set_var("KIRI_FORGE_UPDATE_URL", v),
                None => std::env::remove_var("KIRI_FORGE_UPDATE_URL"),
            }
            match prev_allow {
                Some(v) => std::env::set_var("KIRI_FORGE_ALLOW_LOOPBACK_HTTP", v),
                None => std::env::remove_var("KIRI_FORGE_ALLOW_LOOPBACK_HTTP"),
            }
        }
    }
}

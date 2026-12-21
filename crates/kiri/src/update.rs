//! Updates: the newest release, downloaded, checked and installed.
//!
//! The release feed is one small JSON file, `{"version", "url", "sha256"}`
//! (and optionally `notes`, Markdown for the window's What's new, and
//! `notes_url`, a runkiri.com page on it), at
//! `KIRI_UPDATE_URL` (default: `download.runkiri.com/latest-mac-arm64.json`,
//! and `latest-mac-x86_64.json` for the Intel build: each Mac has its own app). The
//! download is checked against the SHA-256, the installed app's own signing
//! identity, notarization and the version the feed promised before it is
//! staged beside the app in `.kiri-update/`. Installing swaps the staged app
//! in (checking it again first) and keeps the old one until the new one is
//! in place.
//!
//! The window (ui) downloads in the background, then installs on Restart
//! now, or when it quits after Later (or at its next launch, if that quit
//! never happened). `kiri update` does it all at once; `--check` only
//! reports.

use std::io::{self, Write};
#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(any(unix, windows, test))]
use std::path::Path;
#[cfg(any(target_os = "macos", windows, test))]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::Command;
#[cfg_attr(not(any(target_os = "macos", unix, test)), allow(unused_imports))]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "macos")]
use sha2::{Digest, Sha256};

/// Each Mac reads its own feed, so a release for one never reaches the other
/// (and check() refuses an app without code for this CPU anyway).
#[cfg(all(target_os = "macos", not(target_arch = "x86_64")))]
const FEED: &str = "https://download.runkiri.com/latest-mac-arm64.json";
/// Intel Macs get the Intel app (`cargo xtask release --arch x86_64`).
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const FEED: &str = "https://download.runkiri.com/latest-mac-x86_64.json";
/// Linux reads its architecture's release feed to report updates (packages
/// update through apt/dnf, AppImage through zsync).
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const FEED: &str = "https://download.runkiri.com/latest-linux-x86_64.json";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const FEED: &str = "https://download.runkiri.com/latest-linux-aarch64.json";
/// Windows CLI checks the architecture's Windows release feed (`kiri-win`
/// performs background MSI updates from the window).
#[cfg(all(windows, not(target_arch = "aarch64")))]
const FEED: &str = "https://download.runkiri.com/latest-windows-x86_64.json";
#[cfg(all(windows, target_arch = "aarch64"))]
const FEED: &str = "https://download.runkiri.com/latest-windows-arm64.json";
/// The biggest download accepted (the app is about 60 MB packed).
#[cfg(target_os = "macos")]
const MAX_DOWNLOAD: u64 = 2 << 30;

#[derive(serde::Deserialize, serde::Serialize, Clone, Debug)]
pub struct Release {
    pub version: String,
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub notes_url: String,
    /// A big release's announcement, drawn by the window (ui/announce.rs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announce: Option<serde_json::Value>,
}

#[allow(dead_code)]
pub fn is_test_build(v: &str) -> bool {
    crate::version::is_test_build(v)
}

/// `1.2.10` > `1.2.9`; a missing part counts as 0. Pre-releases (`0.3.1-rc.42`,
/// scripts/ci/test-version.sh) sort after `0.3.0` and before `0.3.1`, while
/// legacy `-dev` builds (`0.1.8-dev.42`) sort above their release. A string
/// that isn't a version is never newer, and nothing is newer than one.
pub fn newer(candidate: &str, current: &str) -> bool {
    crate::version::newer(candidate, current)
}

/// The same guard the registry client (`kiri-image/src/connect.rs`) uses: a
/// read that sits silent this long fails, so a stalled server cannot hang
/// `kiri update`'s feed check or download forever.
const STALL: std::time::Duration = std::time::Duration::from_secs(60);

/// Identifies which component initiated an update feed request.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateClient {
    Ui,
    Daemon,
    Cli,
}

pub(crate) fn user_agent_for(role: UpdateClient) -> &'static str {
    match role {
        UpdateClient::Ui => concat!("kiri/", env!("CARGO_PKG_VERSION"), " (ui)"),
        UpdateClient::Daemon => concat!("kiri/", env!("CARGO_PKG_VERSION"), " (daemon)"),
        UpdateClient::Cli => concat!("kiri/", env!("CARGO_PKG_VERSION"), " (cli)"),
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn no_update_check_env() -> bool {
    std::env::var("KIRI_NO_UPDATE_CHECK")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
const UPDATE_AUTO_PREF_FILE: &str = "update-auto.json";

#[cfg(unix)]
pub(crate) fn write_update_auto_pref(enabled: bool) -> io::Result<()> {
    let dir = crate::daemon::state_dir()?;
    write_update_auto_pref_in(&dir, enabled)
}

#[cfg(any(unix, test))]
fn write_update_auto_pref_in(dir: &Path, enabled: bool) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::fs::create_dir_all(dir)?;
    let path = dir.join(UPDATE_AUTO_PREF_FILE);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("{UPDATE_AUTO_PREF_FILE}.{}.{seq}.tmp", std::process::id()));
    let body = serde_json::json!({"updateAuto": enabled}).to_string();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = opts.open(&tmp).and_then(|mut f| {
        f.write_all(body.as_bytes())?;
        f.sync_all()
    });
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(unix)]
fn prefs_update_auto_disabled() -> bool {
    let Ok(dir) = crate::daemon::state_dir() else {
        return false;
    };
    prefs_update_auto_disabled_in(&dir)
}

#[cfg(any(unix, test))]
fn prefs_update_auto_disabled_in(dir: &Path) -> bool {
    if let Ok(bytes) = std::fs::read(dir.join(UPDATE_AUTO_PREF_FILE))
        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Some(enabled) = v["updateAuto"].as_bool()
    {
        return !enabled;
    }
    let Ok(bytes) = std::fs::read(dir.join("ui.json")) else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .is_some_and(|v| v["updateAuto"] == false)
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn daemon_auto_check_allowed(
    version: &str,
    dev_flavor: bool,
    in_wsl: bool,
    has_override_url: bool,
    no_update_check: bool,
    update_auto_disabled: bool,
) -> bool {
    if in_wsl || no_update_check || update_auto_disabled {
        return false;
    }
    if !has_override_url && (dev_flavor || version == "0.0.0" || is_test_build(version)) {
        return false;
    }
    true
}

/// Checks the release feed periodically from the core daemon (30s after startup,
/// then every 6 hours by wall clock). Never auto-installs or restarts containers.
#[cfg(unix)]
pub(crate) fn spawn_daemon_recheck() {
    #[cfg(target_os = "linux")]
    let in_wsl = crate::daemon::rofs::is_wsl();
    #[cfg(not(target_os = "linux"))]
    let in_wsl = false;
    let has_override = std::env::var_os("KIRI_UPDATE_URL").is_some_and(|v| !v.is_empty());
    // Only skip starting the loop on static build/environment conditions so
    // re-enabling automatic checks in Settings takes effect without restarting
    // the daemon.
    if !daemon_auto_check_allowed(
        env!("CARGO_PKG_VERSION"),
        crate::flavor::dev(),
        in_wsl,
        has_override,
        no_update_check_env(),
        false,
    ) {
        return;
    }
    let _ = std::thread::Builder::new().name("kiri-update-check".into()).spawn(move || {
        const EVERY: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);
        const TICK: std::time::Duration = std::time::Duration::from_secs(10 * 60);
        std::thread::sleep(std::time::Duration::from_secs(30));
        let mut last: Option<std::time::SystemTime> = None;
        loop {
            let now = std::time::SystemTime::now();
            let due = match last {
                None => true,
                Some(l) => now.duration_since(l).map_or(true, |d| d >= EVERY),
            };
            let has_override = std::env::var_os("KIRI_UPDATE_URL").is_some_and(|v| !v.is_empty());
            if due
                && daemon_auto_check_allowed(
                    env!("CARGO_PKG_VERSION"),
                    crate::flavor::dev(),
                    in_wsl,
                    has_override,
                    no_update_check_env(),
                    prefs_update_auto_disabled(),
                )
            {
                last = Some(now);
                if let Ok(r) = latest_with_role(UpdateClient::Daemon)
                    && newer(&r.version, env!("CARGO_PKG_VERSION"))
                {
                    crate::diag::info!(
                        "daemon update available",
                        latest = r.version,
                        current = env!("CARGO_PKG_VERSION")
                    );
                }
            }
            std::thread::sleep(TICK);
        }
    });
}

#[cfg_attr(not(test), allow(dead_code))]
fn agent() -> ureq::Agent {
    agent_for(FEED, UpdateClient::Cli)
}

fn agent_for(url: &str, role: UpdateClient) -> ureq::Agent {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut cfg = ureq::Agent::config_builder()
        .timeout_connect(Some(std::time::Duration::from_secs(10)))
        .timeout_per_read(Some(STALL))
        .user_agent(user_agent_for(role))
        // The system's roots merged with webpki's, like the registry client
        // (#303); the feed often sits behind a corporate proxy's CA.
        .tls_config(kiri_image::tls_config(&kiri_image::roots::trusted()));
    #[cfg(unix)]
    if let Some(p) = crate::daemon::proxy::ureq_for_url(url) {
        cfg = cfg.proxy(p);
    }
    #[cfg(not(unix))]
    let _ = url;
    kiri_image::agent_from_config(cfg.build())
}

pub(crate) fn format_ureq_call_error(url: &str, err: ureq::Error) -> io::Error {
    format_ureq_error(url, err, true)
}

pub(crate) fn format_ureq_body_error(url: &str, err: ureq::Error) -> io::Error {
    format_ureq_error(url, err, false)
}

fn format_ureq_error(url: &str, err: ureq::Error, before_headers: bool) -> io::Error {
    let is_tls = match &err {
        ureq::Error::Tls(_) | ureq::Error::TlsRequired => true,
        ureq::Error::Rustls(r) => !matches!(
            r,
            rustls::Error::InvalidCertificate(_) | rustls::Error::InvalidCertRevocationList(_)
        ),
        ureq::Error::Io(io_err) => {
            if let Some(r) = io_err.get_ref().and_then(|src| src.downcast_ref::<rustls::Error>()) {
                !matches!(
                    r,
                    rustls::Error::InvalidCertificate(_) | rustls::Error::InvalidCertRevocationList(_)
                )
            } else {
                crate::update_err::is_tls_handshake_io_error(url, io_err, before_headers)
            }
        }
        _ => false,
    };
    if is_tls {
        #[cfg(unix)]
        crate::diag::warn!(
            "update TLS handshake interrupted",
            host = crate::update_err::extract_host(url).unwrap_or("unknown"),
            raw = err
        );
        return io::Error::other(crate::update_err::blocked_tls_message(url));
    }
    io::Error::other(err)
}

fn feed_url(env_override: Option<&str>) -> &str {
    env_override.map(str::trim).filter(|u| !u.is_empty()).unwrap_or(FEED)
}

pub fn latest() -> io::Result<Release> {
    latest_with_role(UpdateClient::Cli)
}

pub fn latest_with_role(role: UpdateClient) -> io::Result<Release> {
    let env_val = std::env::var("KIRI_UPDATE_URL").ok();
    latest_from_with_role(feed_url(env_val.as_deref()), role)
}

#[cfg_attr(not(test), allow(dead_code))]
fn latest_from(url: &str) -> io::Result<Release> {
    latest_from_with_role(url, UpdateClient::Cli)
}

fn latest_from_with_role(url: &str, role: UpdateClient) -> io::Result<Release> {
    let release = (|| -> io::Result<Release> {
        let mut resp = agent_for(url, role).get(url).call().map_err(|e| format_ureq_call_error(url, e))?;
        let body = resp
            .body_mut()
            .with_config()
            .limit(64 << 10)
            .read_to_vec()
            .map_err(|e| format_ureq_body_error(url, e))?;
        serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{url}: {e}")))
    })();
    #[cfg(unix)]
    match &release {
        Ok(r) => crate::diag::info!("update check", latest = r.version, current = env!("CARGO_PKG_VERSION")),
        Err(e) => crate::diag::warn!("update check failed", error = e),
    }
    release
}

#[cfg(any(target_os = "macos", test))]
pub const HOMEBREW_UPDATE_MESSAGE: &str = "Kiri was installed with Homebrew; update it with brew upgrade kiri";

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HomebrewFormulaLayout {
    pub prefix: PathBuf,
    pub opt_bundle: PathBuf,
    pub opt_equivalent: PathBuf,
    pub from_cellar: bool,
}

#[cfg(any(target_os = "macos", test))]
fn is_kiri_formula_name(s: &str) -> bool {
    s == "kiri" || s.starts_with("kiri@")
}

/// Lexically normalizes a path (collapsing `.` and `..`, dropping trailing
/// slashes) without touching the filesystem, so dangling symlinks resolve too.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Parses a Homebrew formula `Kiri.app` path under either
/// `<prefix>/Cellar/kiri/<version>/libexec/Kiri.app[/...]` or
/// `<prefix>/opt/kiri/libexec/Kiri.app[/...]`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn homebrew_formula_layout(path: &Path) -> Option<HomebrewFormulaLayout> {
    use std::path::Component::Normal;
    let norm = lexical_normalize(path);
    let comps: Vec<_> = norm.components().collect();
    for i in 0..comps.len() {
        if comps[i] == Normal(std::ffi::OsStr::new("Cellar"))
            && let Some(Normal(formula)) = comps.get(i + 1).copied()
            && let Some(formula_s) = formula.to_str()
            && is_kiri_formula_name(formula_s)
            && let Some(Normal(ver)) = comps.get(i + 2).copied()
            && !ver.is_empty()
            && comps.get(i + 3) == Some(&Normal(std::ffi::OsStr::new("libexec")))
            && let Some(Normal(bundle)) = comps.get(i + 4).copied()
            && bundle.to_str().is_some_and(|b| b.eq_ignore_ascii_case("Kiri.app"))
        {
            let prefix: PathBuf = comps[..i].iter().map(|c| c.as_os_str()).collect();
            if prefix.as_os_str().is_empty() {
                continue;
            }
            let opt_bundle = prefix.join("opt").join(formula).join("libexec").join(bundle);
            let tail: PathBuf = comps[i + 5..].iter().map(|c| c.as_os_str()).collect();
            let opt_equivalent = if tail.as_os_str().is_empty() {
                opt_bundle.clone()
            } else {
                opt_bundle.join(tail)
            };
            return Some(HomebrewFormulaLayout {
                prefix,
                opt_bundle,
                opt_equivalent,
                from_cellar: true,
            });
        }
        if comps[i] == Normal(std::ffi::OsStr::new("opt"))
            && let Some(Normal(formula)) = comps.get(i + 1).copied()
            && let Some(formula_s) = formula.to_str()
            && is_kiri_formula_name(formula_s)
            && comps.get(i + 2) == Some(&Normal(std::ffi::OsStr::new("libexec")))
            && let Some(Normal(bundle)) = comps.get(i + 3).copied()
            && bundle.to_str().is_some_and(|b| b.eq_ignore_ascii_case("Kiri.app"))
        {
            let prefix: PathBuf = comps[..i].iter().map(|c| c.as_os_str()).collect();
            if prefix.as_os_str().is_empty() {
                continue;
            }
            let opt_bundle = prefix.join("opt").join(formula).join("libexec").join(bundle);
            return Some(HomebrewFormulaLayout {
                prefix,
                opt_bundle,
                opt_equivalent: norm,
                from_cellar: false,
            });
        }
    }
    None
}

/// Whether `app_path` (a `Kiri.app` bundle or a path inside one) belongs to a
/// Homebrew formula installation (`Cellar/kiri/<version>/libexec/Kiri.app` or
/// `opt/kiri/libexec/Kiri.app`). Homebrew cask installs live in `/Applications`
/// and return `false`.
#[cfg(any(target_os = "macos", test))]
pub fn is_homebrew_formula_bundle(app_path: &Path) -> bool {
    if homebrew_formula_layout(app_path).is_some() {
        return true;
    }
    std::fs::canonicalize(app_path)
        .ok()
        .is_some_and(|canon| homebrew_formula_layout(&canon).is_some())
}

/// Rewrites a versioned Homebrew Cellar bundle path
/// (`<prefix>/Cellar/kiri/<version>/libexec/Kiri.app/...`) to its stable
/// `<prefix>/opt/kiri/libexec/Kiri.app/...` counterpart whenever that `opt`
/// bundle exists on disk, so `brew upgrade kiri` never leaves stale Cellar
/// version directories in persisted user configuration.
#[cfg(any(target_os = "macos", test))]
pub fn normalize_homebrew_cellar_path(path: &Path) -> PathBuf {
    if let Some(layout) = homebrew_formula_layout(path)
        && layout.from_cellar
        && layout.opt_bundle.exists()
    {
        return layout.opt_equivalent;
    }
    path.to_path_buf()
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn ensure_self_updatable(app_path: &Path) -> io::Result<()> {
    if is_homebrew_formula_bundle(app_path) {
        return Err(io::Error::other(HOMEBREW_UPDATE_MESSAGE));
    }
    Ok(())
}

/// Whether the running macOS binary comes from a Homebrew formula bundle.
#[cfg(target_os = "macos")]
pub fn managed_by_homebrew_formula() -> bool {
    app().is_ok_and(|a| is_homebrew_formula_bundle(&a))
}

/// The running Kiri.app.
#[cfg(target_os = "macos")]
pub fn app() -> io::Result<PathBuf> {
    let exe = std::env::current_exe().map(|e| e.canonicalize().unwrap_or(e))?;
    let app = exe.ancestors().find(|p| p.extension().is_some_and(|e| e == "app")).map(Path::to_path_buf);
    app.ok_or_else(|| io::Error::other("Kiri updates replace Kiri.app; this binary is not running from one"))
}

/// `.kiri-update/` beside the app: on the same volume, so installing is a
/// rename.
#[cfg(target_os = "macos")]
fn stage_dir(app: &Path) -> io::Result<PathBuf> {
    Ok(app.parent().ok_or_else(|| io::Error::other("Kiri.app has no parent directory"))?.join(".kiri-update"))
}

/// RAII single-flight guard backed by an [`AtomicBool`], ensuring overlapping
/// background update checks, downloads, staged installs, or engine restarts
/// never run concurrently.
#[cfg_attr(not(any(target_os = "macos", unix, test)), allow(dead_code))]
pub(crate) struct SingleFlightGuard<'a>(&'a AtomicBool);

impl Drop for SingleFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg_attr(not(any(target_os = "macos", unix, test)), allow(dead_code))]
pub(crate) fn try_enter_single_flight(flag: &AtomicBool) -> Option<SingleFlightGuard<'_>> {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| SingleFlightGuard(flag))
}

#[cfg(target_os = "macos")]
static STAGE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Downloads `release`, checks it and stages it for `install_staged`.
/// `progress` gets the bytes so far and the total when the server says;
/// setting `cancel` stops the download.
#[cfg(target_os = "macos")]
pub fn download(release: &Release, progress: &mut dyn FnMut(u64, Option<u64>), cancel: &AtomicBool) -> io::Result<()> {
    let Some(_stage_guard) = try_enter_single_flight(&STAGE_IN_FLIGHT) else {
        return Err(io::Error::new(io::ErrorKind::WouldBlock, "an update download or install is already in progress"));
    };
    let app = app()?;
    ensure_self_updatable(&app)?;
    if !newer(&release.version, env!("CARGO_PKG_VERSION")) {
        return Err(io::Error::other(format!("Kiri {} is not newer than this {}", release.version, env!("CARGO_PKG_VERSION"))));
    }
    let dir = stage_dir(&app)?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    crate::diag::info!("update download started", version = release.version);
    let result = fetch_and_check(release, &app, &dir, progress, cancel);
    match &result {
        Ok(()) => crate::diag::info!("update downloaded and checked", version = release.version),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => crate::diag::info!("update download cancelled", version = release.version),
        Err(e) => crate::diag::warn!("update download failed", version = release.version, error = e),
    }
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    result
}

#[cfg(target_os = "macos")]
fn fetch_and_check(release: &Release, app: &Path, dir: &Path, progress: &mut dyn FnMut(u64, Option<u64>), cancel: &AtomicBool) -> io::Result<()> {
    // Download, hashing as it streams to disk.
    let tgz = dir.join("Kiri.tar.gz");
    let mut resp = agent_for(&release.url, UpdateClient::Ui).get(&release.url).call().map_err(|e| format_ureq_call_error(&release.url, e))?;
    let total = resp.headers().get("content-length").and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    let mut body = resp.body_mut().with_config().limit(MAX_DOWNLOAD).reader();
    let mut out = std::fs::File::create(&tgz)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut got = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let n = body.read(&mut buf).map_err(|e| crate::update_err::format_io_error(&release.url, e, false))?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        got += n as u64;
        progress(got, total);
    }
    out.sync_all()?;
    let sum: String = kiri_image::hex(&hash.finalize());
    if !sum.eq_ignore_ascii_case(release.sha256.trim()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("download does not match its SHA-256 (got {sum})")));
    }
    let unpacked = dir.join("unpacked");
    std::fs::create_dir_all(&unpacked)?;
    // A sparse-aware tar: the VM's disk template inside is mostly holes.
    if !Command::new("/usr/bin/tar").args(["-xzf"]).arg(&tgz).arg("-C").arg(&unpacked).status()?.success() {
        return Err(io::Error::other("could not unpack the update"));
    }
    let _ = std::fs::remove_file(&tgz);
    let new_app = unpacked.join("Kiri.app");
    check(&new_app, app, &release.version)?;
    std::fs::rename(&new_app, dir.join("Kiri.app"))?;
    let _ = std::fs::remove_dir_all(&unpacked);
    std::fs::write(dir.join("version"), &release.version)?;
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn staged_in(dir: &Path, current: &str) -> Option<String> {
    let version = std::fs::read_to_string(dir.join("version")).ok()?.trim().to_owned();
    (dir.join("Kiri.app").is_dir() && newer(&version, current)).then_some(version)
}

#[cfg(any(target_os = "macos", test))]
fn ignorable_clean_error(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem)
}

#[cfg(any(target_os = "macos", test))]
fn clean_stale_at(dir: &Path, current: &str) {
    let Ok(meta) = std::fs::symlink_metadata(dir) else { return };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    if staged_in(dir, current).is_none() {
        if let Err(e) = std::fs::remove_dir_all(dir)
            && !ignorable_clean_error(&e)
        {
            #[cfg(unix)]
            crate::diag::warn!("stale update cleanup failed", path = dir.display(), error = e);
            #[cfg(not(unix))]
            let _ = e;
        }
        return;
    }
    for name in ["Kiri.old.app", "Kiri.tar.gz", "unpacked"] {
        let p = dir.join(name);
        if let Ok(m) = std::fs::symlink_metadata(&p) {
            let res = if m.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
            if let Err(e) = res
                && !ignorable_clean_error(&e)
            {
                #[cfg(unix)]
                crate::diag::warn!("stale update remnant cleanup failed", path = p.display(), error = e);
                #[cfg(not(unix))]
                let _ = e;
            }
        }
    }
}

/// Removes `<app.parent()>/.kiri-update` when staged data is no longer newer
/// than this build or holds partial remnants (`Kiri.old.app`, `.tar.gz`,
/// `unpacked/`) without a valid newer staged app. Silently ignores permission
/// and read-only filesystem errors. Never touches `~/Downloads`.
#[cfg(target_os = "macos")]
pub fn clean_stale() {
    let Some(_stage_guard) = try_enter_single_flight(&STAGE_IN_FLIGHT) else { return };
    let Ok(app) = app() else { return };
    if is_homebrew_formula_bundle(&app) {
        return;
    }
    let Ok(dir) = stage_dir(&app) else { return };
    clean_stale_at(&dir, env!("CARGO_PKG_VERSION"));
}

/// The staged update's version, when there is one newer than this build.
#[cfg(target_os = "macos")]
pub fn staged() -> Option<String> {
    let app = app().ok()?;
    if is_homebrew_formula_bundle(&app) {
        return None;
    }
    let dir = stage_dir(&app).ok()?;
    staged_in(&dir, env!("CARGO_PKG_VERSION"))
}

/// Swaps the staged app in for the running one, checking it again first:
/// the folder sat on disk since the download. Returns its version.
#[cfg(target_os = "macos")]
pub fn install_staged() -> io::Result<String> {
    let Some(_stage_guard) = try_enter_single_flight(&STAGE_IN_FLIGHT) else {
        return Err(io::Error::new(io::ErrorKind::WouldBlock, "an update download or install is already in progress"));
    };
    let app = app()?;
    ensure_self_updatable(&app)?;
    let dir = stage_dir(&app)?;
    let Some(version) = staged() else {
        return Err(io::Error::other("no update is staged"));
    };
    let new_app = dir.join("Kiri.app");
    check(&new_app, &app, &version).inspect_err(|e| crate::diag::error!("staged update failed its checks", version = version, error = e))?;
    // The old app moves aside, the new one takes its place, and the old one
    // is only deleted once the new one is there.
    let old = dir.join("Kiri.old.app");
    let _ = std::fs::remove_dir_all(&old);
    std::fs::rename(&app, &old)?;
    if let Err(e) = std::fs::rename(&new_app, &app) {
        let _ = std::fs::rename(&old, &app);
        crate::diag::error!("update install failed; the old app is back", version = version, error = e);
        return Err(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
    crate::diag::info!("update installed", version = version, from = env!("CARGO_PKG_VERSION"));
    Ok(version)
}

/// Restarts the engine on the app's current binary and waits until it
/// answers as `expect` (the version now installed), which it returns.
/// Running containers stop; those with a restart policy start again.
///
/// The running engine is stopped whoever started it: the LaunchAgent, the
/// window (ensure_daemon, when it got there first) or a terminal. Asking
/// launchd alone (`kickstart -k`) missed the last two: the job it restarted
/// found the old engine still on the socket and exited, and the old one kept
/// running while the window said it had restarted.
#[cfg(target_os = "macos")]
pub fn restart_engine(expect: &str) -> io::Result<String> {
    crate::diag::info!("restarting the engine", version = expect);
    stop_engine()?;
    start_engine()?;
    let found = wait_for_version(expect, std::time::Duration::from_secs(60));
    match found {
        Some(v) if v == expect => {
            crate::diag::info!("engine restarted", version = v);
            Ok(v)
        }
        Some(v) => Err(io::Error::other(format!("the engine came back on {v}, not {expect}"))),
        None => Err(io::Error::other(format!("the engine did not come back; see {}", log_path().display()))),
    }
}

/// Starts the engine if it is not running: through the LaunchAgent when it
/// starts this copy of Kiri, so launchd owns the one engine there is, falling
/// back to spawning the daemon directly when `launchctl kickstart` exits 0
/// without bringing the engine up (#602). Returns once it answers.
#[cfg(target_os = "macos")]
pub fn start_engine() -> io::Result<()> {
    static START_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _serial = START_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    start_engine_with(
        crate::client::alive,
        || crate::client::socket().ok().is_some_and(|s| crate::daemon::is_daemon_locked(&s)),
        crate::setup::start_agent,
        spawn_daemon,
        std::thread::sleep,
        || log_path().display().to_string(),
    )
}

#[cfg(any(target_os = "macos", test))]
const AGENT_START_POLLS: usize = 600;
#[cfg(any(target_os = "macos", test))]
const DIRECT_SPAWN_POLLS: usize = 200;
#[cfg(any(target_os = "macos", test))]
const LOCKED_DAEMON_EXTRA_POLLS: usize = 600;
#[cfg(any(target_os = "macos", test))]
const ENGINE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

#[cfg(any(target_os = "macos", test))]
fn start_engine_with(
    mut alive: impl FnMut() -> bool,
    mut daemon_locked: impl FnMut() -> bool,
    start_agent: impl FnOnce() -> io::Result<bool>,
    spawn_daemon: impl FnOnce() -> io::Result<()>,
    mut sleep: impl FnMut(std::time::Duration),
    log_display: impl FnOnce() -> String,
) -> io::Result<()> {
    if alive() {
        return Ok(());
    }
    if daemon_locked() {
        for _ in 0..AGENT_START_POLLS + LOCKED_DAEMON_EXTRA_POLLS {
            if alive() {
                return Ok(());
            }
            if !daemon_locked() {
                break;
            }
            sleep(ENGINE_POLL_INTERVAL);
        }
        if alive() {
            return Ok(());
        }
        if daemon_locked() {
            return Err(io::Error::other(format!("kiri daemon did not start; see {}", log_display())));
        }
    }
    #[cfg(unix)]
    crate::diag::info!("starting the engine");
    if start_agent().unwrap_or(false) {
        for _ in 0..AGENT_START_POLLS {
            if alive() {
                return Ok(());
            }
            sleep(ENGINE_POLL_INTERVAL);
        }
        if alive() {
            return Ok(());
        }
        // If `daemon.lock` is held, the LaunchAgent daemon is actively booting
        // (for example restoring many containers): keep waiting for `alive()`
        // instead of spawning a competing second daemon.
        if daemon_locked() {
            for _ in 0..LOCKED_DAEMON_EXTRA_POLLS {
                sleep(ENGINE_POLL_INTERVAL);
                if alive() {
                    return Ok(());
                }
                if !daemon_locked() {
                    break;
                }
            }
            if alive() {
                return Ok(());
            }
            if daemon_locked() {
                return Err(io::Error::other(format!("kiri daemon did not start; see {}", log_display())));
            }
        }
        #[cfg(unix)]
        crate::diag::warn!("LaunchAgent kickstart did not bring up engine; starting daemon directly");
    }
    if !daemon_locked() {
        spawn_daemon()?;
    }
    for _ in 0..DIRECT_SPAWN_POLLS {
        if alive() {
            return Ok(());
        }
        sleep(ENGINE_POLL_INTERVAL);
    }
    if daemon_locked() {
        for _ in 0..LOCKED_DAEMON_EXTRA_POLLS {
            if alive() {
                return Ok(());
            }
            if !daemon_locked() {
                break;
            }
            sleep(ENGINE_POLL_INTERVAL);
        }
    }
    if alive() {
        return Ok(());
    }
    Err(io::Error::other(format!("kiri daemon did not start; see {}", log_display())))
}

#[cfg(target_os = "macos")]
fn log_path() -> PathBuf {
    crate::client::socket().ok().and_then(|s| Some(s.parent()?.parent()?.join("daemon.log"))).unwrap_or_else(|| PathBuf::from("daemon.log"))
}

/// `kiri daemon` in its own session, so quitting the window does not take
/// it down; its output goes to daemon.log.
#[cfg(target_os = "macos")]
fn spawn_daemon() -> io::Result<()> {
    let log_file = log_path();
    if let Some(dir) = log_file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let log = std::fs::OpenOptions::new().create(true).append(true).open(&log_file)?;
    let exe = std::env::current_exe().map(|e| normalize_homebrew_cellar_path(&e.canonicalize().unwrap_or(e)))?;
    let mut cmd = Command::new(exe);
    cmd.arg("daemon").stdin(std::process::Stdio::null()).stdout(log.try_clone()?).stderr(log);
    // SAFETY: setsid is async-signal-safe and runs in the child before exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn()?;
    Ok(())
}

/// Stops the engine on the socket, if one answers: SIGTERM (it powers the
/// VM off and removes the socket), then SIGKILL if it is still there after
/// 30 seconds.
#[cfg(target_os = "macos")]
pub fn stop_engine() -> io::Result<()> {
    let Some(pid) = engine_pid() else { return Ok(()) };
    crate::diag::info!("stopping the engine", pid = pid);
    stop_process(pid, [(libc::SIGTERM, std::time::Duration::from_secs(30)), (libc::SIGKILL, std::time::Duration::from_secs(5))])
}

/// Sends each signal in turn and waits up to its time for `pid` to be gone.
#[cfg(target_os = "macos")]
fn stop_process(pid: libc::pid_t, steps: [(libc::c_int, std::time::Duration); 2]) -> io::Result<()> {
    for (sig, wait) in steps {
        // SAFETY: kill on a pid we just read from the socket's peer.
        unsafe { libc::kill(pid, sig) };
        let began = std::time::Instant::now();
        while began.elapsed() < wait {
            if process_gone(pid) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    Err(io::Error::other(format!("the engine (process {pid}) did not stop")))
}

/// Whether `pid` has exited. An engine the window started itself
/// (spawn_daemon) is the window's child: once it exits it stays a zombie,
/// which `kill(pid, 0)` still finds, until it is reaped here.
#[cfg(target_os = "macos")]
fn process_gone(pid: libc::pid_t) -> bool {
    // SAFETY: WNOHANG never blocks; for a process that is not our child it
    // fails with ECHILD and reaps nothing.
    if unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) } == pid {
        return true;
    }
    // SAFETY: signal 0 only asks whether the process is there.
    unsafe { libc::kill(pid, 0) != 0 }
}

/// The process answering on the engine's socket (macOS's LOCAL_PEERPID):
/// the engine itself, however it was started.
#[cfg(target_os = "macos")]
fn engine_pid() -> Option<libc::pid_t> {
    use std::os::fd::AsRawFd;
    let conn = std::os::unix::net::UnixStream::connect(crate::client::socket().ok()?).ok()?;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: a valid socket, and a pid_t-sized buffer with its length.
    let r = unsafe { libc::getsockopt(conn.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&mut pid as *mut libc::pid_t).cast(), &mut len) };
    (r == 0 && pid > 0).then_some(pid)
}

/// The engine's version once it answers as `expect`, or the last other
/// version it gave when `limit` runs out (None if it never answered).
#[cfg(target_os = "macos")]
pub fn wait_for_version(expect: &str, limit: std::time::Duration) -> Option<String> {
    let began = std::time::Instant::now();
    let mut last = None;
    while began.elapsed() < limit {
        if let Some(v) = crate::client::request("GET", "/version", None).ok().filter(|r| r.ok()).and_then(|r| crate::client::kiri_version(&r.json()).map(str::to_owned)) {
            if v == expect {
                return Some(v);
            }
            last = Some(v);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

/// Whether `new_app` is a genuine Kiri `promised`, newer than this build.
#[cfg(target_os = "macos")]
fn check(new_app: &Path, app: &Path, promised: &str) -> io::Result<()> {
    // A valid signature is not enough: `--verify` alone passes for any
    // self-consistent signature, including an attacker's own Developer ID or
    // an ad-hoc one. Pin the update to the SAME signing identity as the app
    // already installed (its designated requirement), so only a genuine Kiri
    // release is accepted, and require Gatekeeper/notarization acceptance.
    let dr = Command::new("/usr/bin/codesign").args(["-d", "-r", "-"]).arg(app).output()?;
    let requirement = String::from_utf8_lossy(&dr.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("designated => ").map(str::to_owned))
        .filter(|r| !r.trim().is_empty());
    let Some(requirement) = requirement else {
        return Err(io::Error::other("cannot read the installed app's signing identity to check the update against"));
    };
    let mut verify = Command::new("/usr/bin/codesign");
    verify.args(["--verify", "--deep", "--strict"]).arg(format!("-R={requirement}"));
    if !verify.arg(new_app).status()?.success() {
        return Err(io::Error::other("the update is not signed by Kiri's own signing identity"));
    }
    if !Command::new("/usr/sbin/spctl").args(["-a", "-t", "exec"]).arg(new_app).status()?.success() {
        return Err(io::Error::other("the update is not notarized"));
    }
    // A replaced feed could point at an older, genuinely signed release and
    // its known bugs: the bundle must be the version the feed promised, and
    // that must be newer than this one. Read after the signature checks, so
    // only a verified file is parsed.
    // A feed for the other kind of Mac would install an app that does not
    // open here.
    let mut head = vec![0u8; 4096];
    let n = std::fs::File::open(new_app.join("Contents/MacOS/kiri"))?.read(&mut head)?;
    if !runs_here(&head[..n]) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("the update is not built for this Mac ({})", std::env::consts::ARCH)));
    }
    let plist = std::fs::read_to_string(new_app.join("Contents/Info.plist"))?;
    let Some(version) = bundle_version(&plist) else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the update's Info.plist has no CFBundleShortVersionString"));
    };
    let promised = promised.trim_start_matches('v');
    if version != promised {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("the update is Kiri {version}, but the feed promised {promised}")));
    }
    if !newer(&version, env!("CARGO_PKG_VERSION")) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("the update is Kiri {version}, which is not newer than this {}", env!("CARGO_PKG_VERSION"))));
    }
    Ok(())
}

/// Whether a Mach-O executable (its first bytes) has code for this CPU:
/// a thin binary of this architecture, or a universal one with a slice of it.
#[cfg(any(target_os = "macos", test))]
fn runs_here(head: &[u8]) -> bool {
    const ARM64: u32 = 0x0100_000c;
    const X86_64: u32 = 0x0100_0007;
    let want = if cfg!(target_arch = "x86_64") { X86_64 } else { ARM64 };
    has_cpu(head, want)
}

#[cfg(any(target_os = "macos", test))]
fn has_cpu(head: &[u8], want: u32) -> bool {
    let word = |at: usize, be: bool| -> Option<u32> {
        let b: [u8; 4] = head.get(at..at + 4)?.try_into().ok()?;
        Some(if be { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    };
    match word(0, true) {
        // MH_MAGIC_64, little-endian on disk: cputype follows.
        Some(0xcffa_edfe) => word(4, false) == Some(want),
        // FAT_MAGIC / FAT_MAGIC_64: big-endian, nfat_arch, then fat_arch
        // entries (20 or 32 bytes) that start with the cputype.
        Some(magic @ (0xcafe_babe | 0xcafe_babf)) => {
            let step = if magic == 0xcafe_babe { 20 } else { 32 };
            let count = word(4, true).unwrap_or(0).min(64) as usize;
            (0..count).any(|i| word(8 + i * step, true) == Some(want))
        }
        _ => false,
    }
}

#[cfg(target_os = "macos")]
const USAGE: &str = "usage: kiri update [--check] [--forge [-y|--yes]] | --when-away [on|off]";
#[cfg(windows)]
const USAGE: &str = "usage: kiri update --check | --forge [-y|--yes] | --when-away [on|off]";
#[cfg(target_os = "linux")]
const USAGE: &str = "usage: kiri update --check | --forge [-y|--yes]";

#[derive(Clone, Debug, PartialEq, Eq)]
struct ForgeStatus {
    update_available: bool,
    current: Option<String>,
    latest: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CliFlags {
    help: bool,
    check: bool,
    forge: bool,
    yes: bool,
    when_away: Option<WhenAway>,
}

/// `--when-away`: alone it says the setting; `on` or `off` sets it. On
/// Linux every form says why there is no such setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(target_os = "linux", allow(dead_code))]
enum WhenAway {
    Show,
    Set(bool),
    /// Followed by a word that is neither.
    Bad,
}

fn parse_cli_flags(args: &[String]) -> CliFlags {
    let mut f = CliFlags::default();
    let mut args = args.iter().map(String::as_str).peekable();
    while let Some(a) = args.next() {
        match a {
            "-h" | "--help" => f.help = true,
            "--check" => f.check = true,
            "--forge" => f.forge = true,
            "-y" | "--yes" => f.yes = true,
            "--when-away" => {
                f.when_away = Some(match args.next_if(|v| !v.starts_with('-')) {
                    None => WhenAway::Show,
                    Some(v) => when_away_value(v),
                });
            }
            _ => {
                if let Some(v) = a.strip_prefix("--when-away=") {
                    f.when_away = Some(when_away_value(v));
                }
            }
        }
    }
    f
}

fn when_away_value(v: &str) -> WhenAway {
    match v {
        "on" => WhenAway::Set(true),
        "off" => WhenAway::Set(false),
        _ => WhenAway::Bad,
    }
}

trait ForgeUpdater {
    fn check(&self) -> io::Result<Option<ForgeStatus>>;
    fn run(&self, check_only: bool, yes: bool) -> io::Result<()>;
}

struct LiveForgeUpdater;

impl ForgeUpdater for LiveForgeUpdater {
    fn check(&self) -> io::Result<Option<ForgeStatus>> {
        #[cfg(unix)]
        {
            let (current, latest, update_available, _) = crate::builderswitch::check_info()?;
            Ok(Some(ForgeStatus {
                update_available,
                current,
                latest: (!latest.is_empty()).then_some(latest),
            }))
        }
        #[cfg(windows)]
        {
            let Some(v) = crate::wsl::get_json_via_pipe("/kiri/builder/check") else {
                return Ok(None);
            };
            Ok(Some(ForgeStatus {
                update_available: v["update_available"].as_bool().unwrap_or(false),
                current: v["current"].as_str().map(str::to_owned),
                latest: v["latest"].as_str().filter(|s| !s.is_empty()).map(str::to_owned),
            }))
        }
    }

    fn run(&self, check_only: bool, yes: bool) -> io::Result<()> {
        #[cfg(unix)]
        {
            if check_only {
                crate::builderswitch::run_check()
            } else {
                crate::builderswitch::run_update(yes)
            }
        }
        #[cfg(windows)]
        {
            let args: Vec<String> = if check_only {
                vec!["check".to_owned()]
            } else if yes {
                vec!["update".to_owned(), "-y".to_owned()]
            } else {
                vec!["update".to_owned()]
            };
            crate::builderswitch::run_windows(&args)
        }
    }
}

pub fn run(args: &[String]) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let homebrew_formula = managed_by_homebrew_formula();
    #[cfg(not(target_os = "macos"))]
    let homebrew_formula = false;
    run_with_all_hooks(
        args,
        crate::flavor::dev(),
        homebrew_formula,
        env!("CARGO_PKG_VERSION"),
        &mut io::stdout(),
        latest,
        Some(&LiveForgeUpdater),
    )
}

#[cfg(test)]
fn run_with_lookup(args: &[String], dev: bool, current: &str, out: &mut dyn Write, lookup: impl FnOnce() -> io::Result<Release>) -> io::Result<()> {
    run_with_hooks(args, dev, current, out, lookup, None)
}

#[cfg(test)]
fn run_with_hooks(
    args: &[String],
    dev: bool,
    current: &str,
    out: &mut dyn Write,
    lookup: impl FnOnce() -> io::Result<Release>,
    forge: Option<&dyn ForgeUpdater>,
) -> io::Result<()> {
    run_with_all_hooks(args, dev, false, current, out, lookup, forge)
}

fn format_forge_available(status: &ForgeStatus) -> Option<String> {
    let latest = status.latest.as_deref()?;
    Some(match status.current.as_deref() {
        Some(cur) => format!("Forge (kiri-forge) {latest} is available (installed: {cur}). Run `kiri update --forge` to install it."),
        None => format!("Forge (kiri-forge) {latest} is available (not installed). Run `kiri update --forge` to install it."),
    })
}

fn run_with_all_hooks(
    args: &[String],
    dev: bool,
    homebrew_formula: bool,
    current: &str,
    out: &mut dyn Write,
    lookup: impl FnOnce() -> io::Result<Release>,
    forge: Option<&dyn ForgeUpdater>,
) -> io::Result<()> {
    let flags = parse_cli_flags(args);
    if flags.help {
        return writeln!(out, "{USAGE}");
    }
    if let Some(w) = flags.when_away {
        return when_away(w, out);
    }
    if flags.forge {
        if let Some(f) = forge {
            return f.run(flags.check, flags.yes);
        }
        return Ok(());
    }
    if dev {
        return Err(io::Error::other(format!("{} doesn't update itself: rebuild it with `cargo xtask app-dev`", crate::flavor::APP)));
    }
    let release = lookup()?;
    run_release(flags, homebrew_formula, &release, current, out, forge)
}

/// What `kiri update --when-away on|off` says it now does.
#[cfg(any(target_os = "macos", windows, test))]
const WHEN_AWAY_ON: &str = "Update first after two weeks away is on: when Kiri hasn't been opened for 14 days, it downloads the newest version as it opens, and still asks before it restarts.";
#[cfg(any(target_os = "macos", windows, test))]
const WHEN_AWAY_OFF: &str = "Update first after two weeks away is off: Kiri offers the update on its card and waits for you to download it.";

/// `kiri update --when-away [on|off]`: whether the window downloads the
/// newest Kiri by itself when it opens after two weeks away (`updateAway` in
/// the window's ui.json, as Settings → About saves it; ui/away.rs).
fn when_away(w: WhenAway, out: &mut dyn Write) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = (w, out);
        Err(io::Error::other("Kiri on Linux is updated by the system's package manager, so it never downloads an update itself"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let path = ui_json().ok_or_else(|| io::Error::other("can't find the folder Kiri keeps its window's settings in"))?;
        when_away_at(&path, w, out)
    }
}

/// The window's settings: in Kiri's folder in the home directory on the Mac
/// (as the window's own prefs_path), in %LOCALAPPDATA%\Kiri on Windows (as
/// kiri-win's).
#[cfg(target_os = "macos")]
fn ui_json() -> Option<PathBuf> {
    crate::ui::state_dir().map(|d| d.join("ui.json"))
}
#[cfg(windows)]
fn ui_json() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Kiri").join("ui.json"))
}

/// Says or sets `updateAway` in the ui.json at `path`, keeping every other
/// setting in it as it is. A ui.json made here holds that setting alone,
/// which both windows still take as a first start (ui/away.rs, untouched),
/// so the window opening for the first time afterwards still asks for the
/// language.
#[cfg(any(target_os = "macos", windows, test))]
fn when_away_at(path: &Path, w: WhenAway, out: &mut dyn Write) -> io::Result<()> {
    let on = match w {
        WhenAway::Bad => return Err(io::Error::new(io::ErrorKind::InvalidInput, "--when-away takes on or off")),
        WhenAway::Show => {
            let off = read_ui_json(path)?.get("updateAway") == Some(&serde_json::Value::Bool(false));
            return writeln!(out, "{}", if off { "off" } else { "on" });
        }
        WhenAway::Set(on) => on,
    };
    #[cfg(any(target_os = "macos", windows))]
    let (_held, _) = crate::star::settings_lock_or_here(path);
    let mut saved = read_ui_json(path)?;
    saved.insert("updateAway".to_owned(), on.into());
    #[cfg(any(target_os = "macos", windows))]
    crate::star::write(path, &serde_json::Value::Object(saved))?;
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::Value::Object(saved).to_string()).and_then(|()| std::fs::rename(&tmp, path))?;
    }
    writeln!(out, "{}", if on { WHEN_AWAY_ON } else { WHEN_AWAY_OFF })
}

/// ui.json's settings, none when the window has never saved any. A file that
/// isn't settings is left alone rather than written over.
#[cfg(any(target_os = "macos", windows, test))]
fn read_ui_json(path: &Path) -> io::Result<serde_json::Map<String, serde_json::Value>> {
    match std::fs::read(path) {
        Ok(b) => match serde_json::from_slice(&b) {
            Ok(serde_json::Value::Object(m)) => Ok(m),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} isn't a settings file Kiri can read; change it in Settings → About instead", path.display()))),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(serde_json::Map::new()),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

fn report_forge_status(out: &mut dyn Write, status: &ForgeStatus) -> io::Result<()> {
    if !status.update_available
        && let Some(cur) = status.current.as_deref()
    {
        writeln!(out, "Forge (kiri-forge) {cur} is up to date")?;
    } else if let Some(msg) = format_forge_available(status) {
        writeln!(out, "{msg}")?;
    }
    Ok(())
}

fn run_release(
    flags: CliFlags,
    homebrew_formula: bool,
    release: &Release,
    current: &str,
    out: &mut dyn Write,
    forge: Option<&dyn ForgeUpdater>,
) -> io::Result<()> {
    #[cfg(not(any(target_os = "macos", test)))]
    let _ = homebrew_formula;
    if !newer(&release.version, current) {
        writeln!(out, "Kiri {current} is up to date")?;
        if let Some(f) = forge
            && let Ok(Some(status)) = f.check()
        {
            if !flags.check && status.update_available {
                return f.run(false, flags.yes);
            }
            report_forge_status(out, &status)?;
        }
        return Ok(());
    }
    writeln!(out, "Kiri {} is available (this is {current}){}", release.version, if release.notes.is_empty() { String::new() } else { format!(": {}", release.notes) })?;
    #[cfg(any(target_os = "macos", test))]
    if homebrew_formula {
        if !flags.check {
            return Err(io::Error::other(HOMEBREW_UPDATE_MESSAGE));
        }
        writeln!(out, "{HOMEBREW_UPDATE_MESSAGE}")?;
        if let Some(f) = forge
            && let Ok(Some(status)) = f.check()
            && status.update_available
        {
            report_forge_status(out, &status)?;
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    writeln!(out, "download the new .deb or .rpm from https://runkiri.com/releases/ and install it as before")?;
    #[cfg(windows)]
    writeln!(out, "update from Kiri's window, or download the new installer from https://runkiri.com/releases/")?;
    #[cfg(target_os = "macos")]
    {
        if !flags.check {
            download(release, &mut |_, _| {}, &AtomicBool::new(false))?;
            let version = install_staged()?;
            // The daemon runs from the app: restart it on the new binary.
            restart_engine(&version)?;
            writeln!(out, "updated to Kiri {version}, and the engine runs it")?;
        }
    }
    if let Some(f) = forge
        && let Ok(Some(status)) = f.check()
        && status.update_available
    {
        report_forge_status(out, &status)?;
    }
    Ok(())
}

/// `CFBundleShortVersionString` from an Info.plist: the key, then the next
/// `<string>`. The file is our own (xtask writes it as XML), so a scan does.
#[cfg(any(target_os = "macos", test))]
fn bundle_version(plist: &str) -> Option<String> {
    const KEY: &str = "<key>CFBundleShortVersionString</key>";
    let after = &plist[plist.find(KEY)? + KEY.len()..];
    let start = after.find("<string>")? + "<string>".len();
    let end = start + after[start..].find("</string>")?;
    Some(after[start..end].trim().to_owned()).filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};
    use std::net::TcpListener;

    use super::{Release, USAGE, bundle_version, has_cpu, latest_from, newer, run_with_lookup, runs_here};

    fn run_with(args: &[String], url: &str, current: &str, out: &mut dyn Write) -> io::Result<()> {
        run_with_lookup(args, false, current, out, || latest_from(url))
    }

    fn serve_feed(status: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req = [0u8; 1024];
                let _ = stream.read(&mut req);
                let resp = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{addr}/latest.json")
    }

    #[test]
    fn help_skips_release_lookup() {
        #[cfg(target_os = "macos")]
        assert_eq!(USAGE, "usage: kiri update [--check] [--forge [-y|--yes]] | --when-away [on|off]");
        #[cfg(windows)]
        assert_eq!(USAGE, "usage: kiri update --check | --forge [-y|--yes] | --when-away [on|off]");
        #[cfg(target_os = "linux")]
        assert_eq!(USAGE, "usage: kiri update --check | --forge [-y|--yes]");

        for dev in [false, true] {
            for (args, help) in [
                (&["--help"][..], true),
                (&["-h"], true),
                (&["--check", "--help"], true),
                (&["--forge", "--help"], true),
                (&["--when-away", "off", "--help"], true),
                (&[], false),
                (&["--check"], false),
            ] {
                let args = args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
                let mut out = Vec::new();
                let mut looked_up = false;
                let result = run_with_lookup(&args, dev, "0.2.0", &mut out, || {
                    looked_up = true;
                    Err(io::Error::other("feed unavailable"))
                });
                if help {
                    assert!(!looked_up, "help must not look up release for {args:?} (dev={dev})");
                    result.unwrap();
                    assert_eq!(String::from_utf8(out).unwrap(), format!("{USAGE}\n"));
                } else if dev {
                    assert!(!looked_up, "dev guard must not look up release for {args:?}");
                    assert!(result.unwrap_err().to_string().contains("doesn't update itself"));
                } else {
                    assert!(looked_up, "expected release lookup for {args:?}");
                    assert_eq!(result.unwrap_err().to_string(), "feed unavailable");
                }
            }
        }
    }

    /// The update agent verifies against the merged roots, every one of
    /// them and in order, not the bundled set only (#303).
    #[test]
    fn the_update_agent_trusts_the_merged_roots() {
        let agent = super::agent();
        let ureq::tls::RootCerts::Specific(certs) = agent.config().tls_config().root_certs() else {
            panic!("the update agent must trust a list of roots of its own");
        };
        let roots = kiri_image::roots::trusted();
        assert_eq!(certs.len(), roots.len());
        assert!(certs.iter().zip(roots.iter()).all(|(a, b)| a.der() == b.as_ref()));
    }

    #[test]
    fn compares_versions() {
        assert!(newer("0.2.0", "0.1.9"));
        assert!(newer("1.2.10", "1.2.9"));
        assert!(newer("v1.0.1", "1.0"));
        assert!(!newer("1.0.0", "1.0"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.1.0", "0.2.0"));
        // Legacy -dev test builds sort above their release; -rc builds sort between X.Y.Z-1 and X.Y.Z.
        assert!(newer("0.1.8-dev.42", "0.1.8"));
        assert!(!newer("0.1.8", "0.1.8-dev.42"));
        assert!(newer("0.1.8-dev.43", "0.1.8-dev.42"));
        assert!(newer("0.3.1-rc.1028", "0.3.0"));
        assert!(!newer("0.3.0", "0.3.1-rc.1028"));
        assert!(newer("0.3.1", "0.3.1-rc.1028"));
        assert!(!newer("0.3.1-rc.1028", "0.3.1"));
        assert!(newer("0.3.1-rc.1029", "0.3.1-rc.1028"));
        for bad in ["", "vv1.0.0", "1.+2.0", "1.2.", "1.2.0-", "1.2.0-rc..1", "99.0.0/../../evil", "99.0.0\\evil"] {
            assert!(!newer(bad, "0.2.0"), "accepted invalid candidate {bad:?}");
            assert!(!newer("99.0.0", bad), "accepted invalid current {bad:?}");
        }
    }

    #[test]
    fn reads_the_bundle_version() {
        let plist = "<plist><dict>\n  <key>CFBundleVersion</key><string>7</string>\n  <key>CFBundleShortVersionString</key>\n  <string> 0.3.1 </string>\n</dict></plist>";
        assert_eq!(bundle_version(plist).as_deref(), Some("0.3.1"));
        assert_eq!(bundle_version("<plist><dict><key>CFBundleVersion</key><string>7</string></dict></plist>"), None);
        assert_eq!(bundle_version("<key>CFBundleShortVersionString</key><string></string>"), None);
    }

    #[test]
    fn checks_the_update_is_for_this_mac() {
        let thin = |cpu: u32| [0xcfu8, 0xfa, 0xed, 0xfe].into_iter().chain(cpu.to_le_bytes()).chain([0; 8]).collect::<Vec<u8>>();
        assert!(has_cpu(&thin(0x0100_000c), 0x0100_000c));
        assert!(!has_cpu(&thin(0x0100_0007), 0x0100_000c));
        // Universal: x86_64 then arm64.
        let mut fat = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2];
        for cpu in [0x0100_0007u32, 0x0100_000c] {
            fat.extend(cpu.to_be_bytes());
            fat.extend([0; 16]);
        }
        assert!(has_cpu(&fat, 0x0100_000c) && has_cpu(&fat, 0x0100_0007));
        assert!(!has_cpu(&fat[..12], 0x0100_000c));
        assert!(!has_cpu(b"#!/bin/sh\n", 0x0100_000c));
        // This test binary itself.
        let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert!(cfg!(not(target_os = "macos")) || runs_here(&me[..4096]));
    }

    #[test]
    fn reads_feeds_with_and_without_notes_url() {
        let r: Release = serde_json::from_str(r#"{"version":"0.1.1","url":"https://x/K.tar.gz","sha256":"ab"}"#).unwrap();
        assert_eq!(r.notes_url, "");
        let r: Release = serde_json::from_str(r#"{"version":"0.1.1","url":"u","sha256":"ab","notes_url":"https://runkiri.com/"}"#).unwrap();
        assert_eq!(r.notes_url, "https://runkiri.com/");
        let r: Release = serde_json::from_str(r###"{"version":"0.1.5","url":"u","sha256":"ab","notes":"## New\n- a line"}"###).unwrap();
        assert_eq!(r.notes, "## New\n- a line");
    }

    #[test]
    fn reports_up_to_date_when_feed_is_not_newer() {
        let url = serve_feed("200 OK", r#"{"version":"0.0.1","url":"https://runkiri.com/download","sha256":""}"#);
        let mut out = Vec::new();
        run_with(&["--check".into()], &url, "0.2.0", &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "Kiri 0.2.0 is up to date\n");

        let url = serve_feed("200 OK", r#"{"version":"0.0.0","url":"https://runkiri.com/download","sha256":""}"#);
        let mut out = Vec::new();
        run_with(&["--check".into()], &url, env!("CARGO_PKG_VERSION"), &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), format!("Kiri {} is up to date\n", env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn reports_newer_version_from_feed() {
        let url = serve_feed("200 OK", r#"{"version":"99.0.0","url":"https://runkiri.com/download","sha256":""}"#);
        let mut out = Vec::new();
        run_with(&["--check".into()], &url, env!("CARGO_PKG_VERSION"), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(&format!("Kiri 99.0.0 is available (this is {})\n", env!("CARGO_PKG_VERSION"))), "got {text:?}");
        if cfg!(target_os = "linux") {
            assert!(text.contains("download the new .deb or .rpm from https://runkiri.com/releases/ and install it as before\n"), "got {text:?}");
            let url = serve_feed("200 OK", r#"{"version":"99.0.0","url":"https://runkiri.com/download","sha256":""}"#);
            let mut bare_out = Vec::new();
            run_with(&[], &url, env!("CARGO_PKG_VERSION"), &mut bare_out).unwrap();
            assert_eq!(String::from_utf8(bare_out).unwrap(), text);
        }
        if cfg!(windows) {
            assert!(text.contains("update from Kiri's window, or download the new installer from https://runkiri.com/releases/\n"), "got {text:?}");
            let url = serve_feed("200 OK", r#"{"version":"99.0.0","url":"https://runkiri.com/download","sha256":""}"#);
            let mut bare_out = Vec::new();
            run_with(&[], &url, env!("CARGO_PKG_VERSION"), &mut bare_out).unwrap();
            assert_eq!(String::from_utf8(bare_out).unwrap(), text);
        }
    }

    #[test]
    fn rejects_malformed_json_and_http_500() {
        assert_eq!(super::feed_url(None), super::FEED);
        assert_eq!(super::feed_url(Some("")), super::FEED);
        assert_eq!(super::feed_url(Some("   ")), super::FEED);
        assert_eq!(super::feed_url(Some("https://example.com/feed.json")), "https://example.com/feed.json");

        let bad_json = serve_feed("200 OK", "{not json");
        let err = latest_from(&bad_json).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let err_500 = serve_feed("500 Internal Server Error", r#"{"error":"boom"}"#);
        assert!(latest_from(&err_500).is_err());
    }

    #[test]
    fn routes_container_update_to_docker_and_self_update_to_kiri() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(crate::docker::is_container_update(&a(&["--memory", "128m", "c1"])));
        assert!(crate::docker::is_container_update(&a(&["--cpus", "2", "my-ctr"])));
        assert!(!crate::docker::is_container_update(&a(&["--check"])));
        assert!(!crate::docker::is_container_update(&a(&["--forge"])));
        assert!(!crate::docker::is_container_update(&a(&["--forge", "-y"])));
        assert!(!crate::docker::is_container_update(&a(&["--help"])));
        assert!(!crate::docker::is_container_update(&a(&["-h"])));
        assert!(!crate::docker::is_container_update(&a(&[])));
    }

    #[test]
    fn independent_forge_update_and_check_hooks() {
        use std::cell::RefCell;

        struct StubForge {
            status: Option<super::ForgeStatus>,
            calls: RefCell<Vec<(bool, bool)>>,
        }
        impl super::ForgeUpdater for StubForge {
            fn check(&self) -> io::Result<Option<super::ForgeStatus>> {
                Ok(self.status.clone())
            }
            fn run(&self, check_only: bool, yes: bool) -> io::Result<()> {
                self.calls.borrow_mut().push((check_only, yes));
                Ok(())
            }
        }

        let rel_same = || Ok(Release { version: "0.3.0".into(), url: String::new(), sha256: String::new(), notes: String::new(), notes_url: String::new(), announce: None });
        let stub = StubForge {
            status: Some(super::ForgeStatus { update_available: true, current: Some("0.1.0".into()), latest: Some("0.2.0".into()) }),
            calls: RefCell::new(Vec::new()),
        };

        // `--forge` skips Kiri's dev guard and calls Forge directly.
        let mut out = Vec::new();
        super::run_with_hooks(&["--forge".into(), "-y".into()], true, "0.3.0", &mut out, || unreachable!(), Some(&stub)).unwrap();
        super::run_with_hooks(&["--forge".into(), "--check".into()], false, "0.3.0", &mut out, || unreachable!(), Some(&stub)).unwrap();
        assert_eq!(*stub.calls.borrow(), vec![(false, true), (true, false)]);
        stub.calls.borrow_mut().clear();

        // `kiri update --check` when Kiri is up to date also reports Forge availability.
        let mut out = Vec::new();
        super::run_with_hooks(&["--check".into()], false, "0.3.0", &mut out, rel_same, Some(&stub)).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Kiri 0.3.0 is up to date"), "{text}");
        assert!(text.contains("Forge (kiri-forge) 0.2.0 is available (installed: 0.1.0)"), "{text}");
        assert!(stub.calls.borrow().is_empty());

        // `kiri update` when Kiri is up to date and Forge has an update upgrades Forge directly.
        let mut out = Vec::new();
        super::run_with_hooks(&["-y".into()], false, "0.3.0", &mut out, rel_same, Some(&stub)).unwrap();
        assert_eq!(*stub.calls.borrow(), vec![(false, true)]);
    }

    /// Regression test for #602: when `launchctl kickstart` exits 0 without
    /// actually starting the daemon (`daemon_locked` stays false), `start_engine`
    /// waits 30s (`600 * 50ms`), then spawns the daemon directly and polls for
    /// up to 10s (`200 * 50ms`).
    #[test]
    fn start_engine_falls_back_to_direct_spawn_when_kickstart_leaves_daemon_down() {
        use std::cell::Cell;
        use std::time::Duration;

        let polls = Cell::new(0usize);
        let spawned = Cell::new(false);
        let sleeps = Cell::new(0usize);
        super::start_engine_with(
            || {
                let n = polls.get() + 1;
                polls.set(n);
                n >= 4
            },
            || false,
            || Ok(true),
            || {
                spawned.set(true);
                Ok(())
            },
            |_| sleeps.set(sleeps.get() + 1),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(!spawned.get(), "healthy LaunchAgent must not spawn a second daemon");
        assert_eq!(sleeps.get(), 2);

        let polls = Cell::new(0usize);
        let spawned = Cell::new(false);
        let total_ms = Cell::new(0u64);
        super::start_engine_with(
            || {
                let n = polls.get() + 1;
                polls.set(n);
                spawned.get() && n >= 606
            },
            || false,
            || Ok(true),
            || {
                assert_eq!(total_ms.get(), 30_000, "fallback runs after 600 * 50ms");
                spawned.set(true);
                Ok(())
            },
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(spawned.get());

        let total_ms = Cell::new(0u64);
        let err = super::start_engine_with(
            || false,
            || false,
            || Ok(true),
            || Ok(()),
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/custom/daemon.log".into(),
        )
        .unwrap_err();
        assert_eq!(total_ms.get(), 40_000);
        assert!(err.to_string().contains("/custom/daemon.log"), "{err}");
    }

    #[test]
    fn start_engine_waits_for_slow_launch_agent_and_held_daemon_lock() {
        use std::cell::Cell;
        use std::time::Duration;

        // 1. LaunchAgent takes ~7.5s (`150 * 50ms`, > old 2.5s cap) to bring up engine:
        // must never spawn a second daemon.
        let total_ms = Cell::new(0u64);
        let spawned = Cell::new(false);
        super::start_engine_with(
            || total_ms.get() >= 7_500,
            || total_ms.get() < 7_500,
            || Ok(true),
            || {
                spawned.set(true);
                Ok(())
            },
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(!spawned.get(), "slow LaunchAgent startup must never spawn a second daemon");
        assert_eq!(total_ms.get(), 7_500);

        // 2. Even past 30s (`42s`), if `daemon.lock` is held by the starting LaunchAgent
        // daemon, `start_engine` keeps waiting for `alive()` instead of calling `spawn_daemon`.
        let total_ms = Cell::new(0u64);
        let spawned = Cell::new(false);
        super::start_engine_with(
            || total_ms.get() >= 42_000,
            || true,
            || Ok(true),
            || {
                spawned.set(true);
                Ok(())
            },
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(!spawned.get(), "must never call spawn_daemon while daemon.lock is held");
        assert_eq!(total_ms.get(), 42_000);

        // 3. If `daemon.lock` is already held before `start_engine` begins, neither
        // `start_agent` nor `spawn_daemon` runs while waiting for the starting daemon.
        let total_ms = Cell::new(0u64);
        let kicked = Cell::new(false);
        let spawned = Cell::new(false);
        super::start_engine_with(
            || total_ms.get() >= 5_000,
            || true,
            || {
                kicked.set(true);
                Ok(true)
            },
            || {
                spawned.set(true);
                Ok(())
            },
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(!kicked.get() && !spawned.get());
        assert_eq!(total_ms.get(), 5_000);
    }

    #[test]
    fn single_flight_guard_blocks_overlapping_update_and_releases_on_drop() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let flag = AtomicBool::new(false);
        let first = super::try_enter_single_flight(&flag).expect("first caller acquires guard");
        assert!(flag.load(Ordering::Acquire));
        assert!(super::try_enter_single_flight(&flag).is_none(), "concurrent caller must be rejected");
        drop(first);
        assert!(!flag.load(Ordering::Acquire));
        let second = super::try_enter_single_flight(&flag).expect("subsequent caller acquires guard after drop");
        drop(second);
    }

    #[test]
    fn homebrew_formula_bundle_detection_normalization_and_self_update_guard() {
        use std::path::Path;
        use super::{
            HOMEBREW_UPDATE_MESSAGE, ensure_self_updatable, is_homebrew_formula_bundle,
            normalize_homebrew_cellar_path, run_with_all_hooks,
        };

        for formula_path in [
            "/opt/homebrew/Cellar/kiri/0.3.0/libexec/Kiri.app",
            "/opt/homebrew/Cellar/kiri/0.3.0/libexec/Kiri.app/Contents/MacOS/kiri",
            "/usr/local/Cellar/kiri/0.3.0/libexec/Kiri.app/Contents/Resources/bin/docker",
            "/opt/homebrew/opt/kiri/libexec/Kiri.app",
            "/opt/homebrew/opt/kiri/libexec/Kiri.app/Contents/Info.plist",
        ] {
            let p = Path::new(formula_path);
            assert!(is_homebrew_formula_bundle(p), "expected Homebrew formula bundle: {formula_path}");
            let err = ensure_self_updatable(p).unwrap_err();
            assert_eq!(err.to_string(), HOMEBREW_UPDATE_MESSAGE);
        }

        for non_formula in [
            "/Applications/Kiri.app",
            "/Applications/Kiri.app/Contents/MacOS/kiri",
            "/opt/homebrew/Caskroom/kiri/0.3.0/Kiri.app",
            "/Applications/Kiri Dev.app",
            "/usr/bin/kiri",
        ] {
            let p = Path::new(non_formula);
            assert!(!is_homebrew_formula_bundle(p), "must not treat {non_formula} as Homebrew formula bundle");
            ensure_self_updatable(p).unwrap();
        }

        // Filesystem Cellar -> opt normalization when opt/kiri/libexec/Kiri.app exists.
        let root = std::env::temp_dir().join(format!("kiri-brew-norm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cellar_v1 = root.join("Cellar/kiri/0.3.0");
        let app_v1 = cellar_v1.join("libexec/Kiri.app/Contents/Resources/bin/cli-plugins");
        std::fs::create_dir_all(&app_v1).unwrap();
        std::fs::create_dir_all(root.join("opt")).unwrap();

        // Without opt/kiri present yet, path stays on Cellar so it never points at a missing opt link.
        let cellar_contents = cellar_v1.join("libexec/Kiri.app/Contents");
        assert_eq!(normalize_homebrew_cellar_path(&cellar_contents), cellar_contents);

        // Once opt/kiri points at Cellar/kiri/0.3.0, persisted paths normalize to opt/kiri.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&cellar_v1, root.join("opt/kiri")).unwrap();
            assert_eq!(
                normalize_homebrew_cellar_path(&cellar_contents),
                root.join("opt/kiri/libexec/Kiri.app/Contents"),
            );
            assert_eq!(
                normalize_homebrew_cellar_path(&app_v1.join("docker-compose")),
                root.join("opt/kiri/libexec/Kiri.app/Contents/Resources/bin/cli-plugins/docker-compose"),
            );
        }
        let _ = std::fs::remove_dir_all(&root);

        // CLI update guard: `--check` advises `brew upgrade kiri` and succeeds;
        // `kiri update` refuses to overwrite Homebrew's Cellar with the exact message.
        let rel = || {
            Ok(Release {
                version: "0.3.1".into(),
                url: "https://example.invalid/Kiri-0.3.1-arm64.tar.gz".into(),
                sha256: "0".repeat(64),
                notes: String::new(),
                notes_url: String::new(),
                announce: None,
            })
        };
        let mut check_out = Vec::new();
        run_with_all_hooks(&["--check".into()], false, true, "0.3.0", &mut check_out, rel, None).unwrap();
        let check_txt = String::from_utf8(check_out).unwrap();
        assert!(check_txt.contains("Kiri 0.3.1 is available"), "{check_txt}");
        assert!(check_txt.contains(HOMEBREW_UPDATE_MESSAGE), "{check_txt}");

        let mut apply_out = Vec::new();
        let err = run_with_all_hooks(&[], false, true, "0.3.0", &mut apply_out, rel, None).unwrap_err();
        assert_eq!(err.to_string(), HOMEBREW_UPDATE_MESSAGE);
    }

    #[test]
    fn when_away_takes_on_or_off_and_keeps_the_other_flags() {
        use super::{CliFlags, WhenAway, parse_cli_flags};
        let p = |v: &[&str]| parse_cli_flags(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(p(&["--when-away"]).when_away, Some(WhenAway::Show));
        assert_eq!(p(&["--when-away", "on"]).when_away, Some(WhenAway::Set(true)));
        assert_eq!(p(&["--when-away", "off"]).when_away, Some(WhenAway::Set(false)));
        assert_eq!(p(&["--when-away=off"]).when_away, Some(WhenAway::Set(false)));
        assert_eq!(p(&["--when-away", "maybe"]).when_away, Some(WhenAway::Bad));
        assert_eq!(p(&["--when-away="]).when_away, Some(WhenAway::Bad));
        // A flag after it is a flag, not its value.
        let f = p(&["--when-away", "--help"]);
        assert_eq!((f.when_away, f.help), (Some(WhenAway::Show), true));
        assert_eq!(p(&["--check", "--forge", "-y"]), CliFlags { check: true, forge: true, yes: true, ..CliFlags::default() });
        assert_eq!(p(&[]).when_away, None);
    }

    /// The setting goes into the window's own ui.json: read, one key
    /// changed, the rest kept, written through a temporary file.
    #[test]
    fn when_away_reads_and_changes_one_key_of_ui_json() {
        use super::{WHEN_AWAY_OFF, WHEN_AWAY_ON, WhenAway, when_away_at};
        let dir = std::env::temp_dir().join(format!("kiri-when-away-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("Kiri").join("ui.json");
        let run = |w| {
            let mut out = Vec::new();
            when_away_at(&path, w, &mut out).map(|()| String::from_utf8(out).unwrap())
        };
        let read = || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap();

        // Before the window ever saved a setting: on, and nothing written.
        assert_eq!(run(WhenAway::Show).unwrap(), "on\n");
        assert!(!path.exists(), "saying the setting writes nothing");
        // Turned off then: a ui.json with that setting alone, which the
        // window still takes as its first start (the language step).
        assert_eq!(run(WhenAway::Set(false)).unwrap(), format!("{WHEN_AWAY_OFF}\n"));
        assert_eq!(read(), serde_json::json!({"updateAway": false}));
        #[cfg(target_os = "macos")]
        assert!(crate::ui::away::untouched(&std::fs::read(&path).unwrap()), "the window must still see a first start");
        assert_eq!(run(WhenAway::Show).unwrap(), "off\n");

        // The window's settings stay as they are.
        std::fs::write(&path, r#"{"theme":"light","lang":"de","lastSeen":1700000000000,"updateAway":false,"columnWidths":{"c":[1,2]}}"#).unwrap();
        assert_eq!(run(WhenAway::Set(true)).unwrap(), format!("{WHEN_AWAY_ON}\n"));
        assert_eq!(read(), serde_json::json!({"theme": "light", "lang": "de", "lastSeen": 1700000000000u64, "updateAway": true, "columnWidths": {"c": [1, 2]}}));
        assert_eq!(run(WhenAway::Show).unwrap(), "on\n");
        assert!(!path.with_extension("json.tmp").exists(), "the temporary file is renamed into place");

        // Neither on nor off: refused, the file untouched.
        let before = std::fs::read(&path).unwrap();
        assert_eq!(run(WhenAway::Bad).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // A file that isn't settings is left alone, not written over.
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(run(WhenAway::Set(false)).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(run(WhenAway::Show).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&path).unwrap(), b"not json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Linux's kiri comes from a package: there is no such setting there.
    #[cfg(target_os = "linux")]
    #[test]
    fn when_away_on_linux_says_the_package_manager_updates_kiri() {
        for args in [&["--when-away"][..], &["--when-away", "off"]] {
            let args = args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
            let mut out = Vec::new();
            let err = run_with_lookup(&args, false, "0.3.0", &mut out, || panic!("no feed lookup")).unwrap_err();
            assert!(err.to_string().contains("package manager"), "{err}");
            assert!(out.is_empty());
        }
    }

    /// #1201: an engine the window started itself is its child, never waited
    /// for. Once SIGTERM ends it, it is a zombie that `kill(pid, 0)` still
    /// finds, so Quit waited out SIGTERM's 30 s and SIGKILL's 5 s and then
    /// said the engine did not stop.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_engine_the_window_started_counts_as_stopped_once_it_exits() {
        use std::time::{Duration, Instant};
        let child = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        // As spawn_daemon does: the handle is dropped, nothing waits.
        drop(child);
        let began = Instant::now();
        let stopped = super::stop_process(pid, [(libc::SIGTERM, Duration::from_secs(5)), (libc::SIGKILL, Duration::from_secs(1))]);
        let took = began.elapsed();
        assert!(stopped.is_ok(), "{stopped:?}");
        assert!(took < Duration::from_secs(2), "stopping took {took:?}");
        // SAFETY: signal 0 only asks whether the process is there.
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "the exited engine was left a zombie");
    }

    #[test]
    fn clean_stale_removes_old_or_partial_stages_and_keeps_valid_newer_and_downloads() {
        let root = std::env::temp_dir().join(format!("kiri-update-clean-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let stage = root.join(".kiri-update");
        let downloads = root.join("Downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        let keep_dl = downloads.join("Kiri-0.1.0.dmg");
        std::fs::write(&keep_dl, b"user file").unwrap();

        // 1. Staged version equal or older than current is removed.
        std::fs::create_dir_all(stage.join("Kiri.app")).unwrap();
        std::fs::write(stage.join("version"), "0.2.0\n").unwrap();
        super::clean_stale_at(&stage, "0.2.0");
        assert!(!stage.exists(), "equal version stage must be removed");
        assert!(keep_dl.is_file(), "Downloads must never be touched");

        // 2. Partial .tar.gz / unpacked / Kiri.old.app without a valid newer staged dir is removed.
        std::fs::create_dir_all(stage.join("unpacked")).unwrap();
        std::fs::create_dir_all(stage.join("Kiri.old.app")).unwrap();
        std::fs::write(stage.join("Kiri.tar.gz"), b"partial").unwrap();
        super::clean_stale_at(&stage, "0.2.0");
        assert!(!stage.exists(), "partial remnants without valid staged dir must be removed");

        // 3. Valid newer staged update is preserved, while leftover Kiri.old.app / .tar.gz / unpacked are removed.
        std::fs::create_dir_all(stage.join("Kiri.app")).unwrap();
        std::fs::write(stage.join("version"), "0.3.0").unwrap();
        std::fs::create_dir_all(stage.join("Kiri.old.app")).unwrap();
        std::fs::write(stage.join("Kiri.tar.gz"), b"old tgz").unwrap();
        super::clean_stale_at(&stage, "0.2.0");
        assert!(stage.join("Kiri.app").is_dir(), "newer staged app must stay");
        assert!(stage.join("version").is_file(), "newer version marker must stay");
        assert!(!stage.join("Kiri.old.app").exists(), "old backup alongside valid stage removed");
        assert!(!stage.join("Kiri.tar.gz").exists(), "leftover tgz alongside valid stage removed");

        // 4. Unwritable stage directory ignores PermissionDenied silently (except root).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_parent = root.join("ro");
            let ro_stage = ro_parent.join(".kiri-update");
            std::fs::create_dir_all(ro_stage.join("Kiri.old.app")).unwrap();
            std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o555)).unwrap();
            super::clean_stale_at(&ro_stage, "0.2.0");
            std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tls_handshake_errors_name_host_while_non_tls_errors_pass_through() {
        use crate::update_err::{blocked_tls_message, extract_host, format_io_error};
        use super::{format_ureq_body_error, format_ureq_call_error};

        let feed = "https://download.runkiri.com/latest-mac-arm64.json";
        let expected = "Couldn't reach download.runkiri.com: the connection was interrupted before a secure session started. A firewall, VPN or web filter may be blocking it.";

        // Host extraction across standard, port, userinfo, IPv6, and non-network URLs.
        assert_eq!(extract_host(feed), Some("download.runkiri.com"));
        assert_eq!(extract_host("https://user@download.runkiri.com:8443/feed.json?v=1"), Some("download.runkiri.com"));
        assert_eq!(extract_host("https://127.0.0.1:1234/latest.json"), Some("127.0.0.1"));
        assert_eq!(extract_host("https://[::1]:8443/latest.json"), Some("::1"));
        assert_eq!(extract_host("file:///tmp/latest.json"), None);
        assert_eq!(extract_host(""), None);
        assert_eq!(blocked_tls_message(feed), expected);
        assert_eq!(
            blocked_tls_message("file:///tmp/latest.json"),
            "Couldn't reach the update server: the connection was interrupted before a secure session started. A firewall, VPN or web filter may be blocking it."
        );

        // TLS handshake errors translate to the plain-language host message.
        for raw in [
            io::Error::new(io::ErrorKind::InvalidData, "received corrupt message of type InvalidContentType"),
            io::Error::other("io: received corrupt message of type InvalidContentType"),
            io::Error::other("received corrupt message"),
            io::Error::other("tls: handshake failed"),
            io::Error::other("io: tls handshake eof"),
            io::Error::new(io::ErrorKind::UnexpectedEof, "UnexpectedEof"),
            io::Error::from(io::ErrorKind::UnexpectedEof),
        ] {
            let formatted = format_io_error(feed, raw, true);
            assert_eq!(formatted.to_string(), expected);
        }

        // Direct rustls::Error::InvalidMessage(InvalidContentType) wrapped inside ureq::Error::Io.
        let rustls_io = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType),
        );
        assert_eq!(format_ureq_call_error(feed, ureq::Error::Io(rustls_io)).to_string(), expected);
        assert_eq!(format_ureq_call_error(feed, ureq::Error::Tls("handshake failed")).to_string(), expected);

        // Normal non-TLS errors (HTTP 404/500, DNS, refused, timeout, cert trust, plain HTTP EOF, /utils/ path) stay distinct.
        assert_eq!(format_ureq_call_error(feed, ureq::Error::StatusCode(404)).to_string(), "http status: 404");
        assert_eq!(format_ureq_call_error(feed, ureq::Error::StatusCode(500)).to_string(), "http status: 500");
        assert_eq!(format_ureq_call_error(feed, ureq::Error::HostNotFound).to_string(), "host not found");
        assert_eq!(
            format_io_error(feed, io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused"), true).to_string(),
            "connection refused"
        );
        assert_eq!(
            format_io_error("https://download.runkiri.com/utils/latest.json", io::Error::other("404 not found"), true).to_string(),
            "404 not found"
        );
        assert_eq!(
            format_io_error("http://127.0.0.1:8080/latest.json", io::Error::from(io::ErrorKind::UnexpectedEof), true).to_string(),
            io::Error::from(io::ErrorKind::UnexpectedEof).to_string()
        );
        // Post-header body UnexpectedEof and InvalidCertificate stay distinct too.
        assert_eq!(
            format_ureq_body_error(feed, ureq::Error::Io(io::Error::from(io::ErrorKind::UnexpectedEof))).to_string(),
            format!("io: {}", io::Error::from(io::ErrorKind::UnexpectedEof))
        );
        let cert_err = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        assert!(format_ureq_call_error(feed, ureq::Error::Rustls(cert_err)).to_string().contains("invalid peer certificate"));

        // Live TLS socket test: injecting 0xff bytes (exact #1278 repro) and immediate EOF.
        for reply in [&[0xffu8; 256][..], &[][..]] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let payload = reply.to_vec();
            std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    if !payload.is_empty() {
                        let _ = stream.write_all(&payload);
                        let _ = stream.flush();
                    }
                }
            });
            let url = format!("https://{addr}/latest.json");
            let err = latest_from(&url).unwrap_err();
            assert_eq!(
                err.to_string(),
                "Couldn't reach 127.0.0.1: the connection was interrupted before a secure session started. A firewall, VPN or web filter may be blocking it.",
                "live TLS failure for payload len {} gave {err}",
                reply.len()
            );
        }
    }

    #[test]
    fn feed_and_user_agent_match_platform_and_role() {
        let v = env!("CARGO_PKG_VERSION");
        assert_eq!(super::user_agent_for(super::UpdateClient::Ui), format!("kiri/{v} (ui)"));
        assert_eq!(super::user_agent_for(super::UpdateClient::Daemon), format!("kiri/{v} (daemon)"));
        assert_eq!(super::user_agent_for(super::UpdateClient::Cli), format!("kiri/{v} (cli)"));
        #[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
        assert_eq!(super::FEED, "https://download.runkiri.com/latest-linux-x86_64.json");
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        assert_eq!(super::FEED, "https://download.runkiri.com/latest-linux-aarch64.json");
        #[cfg(all(target_os = "macos", not(target_arch = "x86_64")))]
        assert_eq!(super::FEED, "https://download.runkiri.com/latest-mac-arm64.json");
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        assert_eq!(super::FEED, "https://download.runkiri.com/latest-mac-x86_64.json");
    }

    #[test]
    fn daemon_auto_check_gate() {
        use super::daemon_auto_check_allowed;
        assert!(daemon_auto_check_allowed("0.3.3", false, false, false, false, false));
        assert!(!daemon_auto_check_allowed("0.3.3", false, true, false, false, false));
        assert!(!daemon_auto_check_allowed("0.3.3", false, false, false, true, false));
        assert!(!daemon_auto_check_allowed("0.3.3", false, false, false, false, true));
        assert!(!daemon_auto_check_allowed("0.3.3", true, false, false, false, false));
        assert!(!daemon_auto_check_allowed("0.0.0", false, false, false, false, false));
        assert!(!daemon_auto_check_allowed("0.3.4-rc.1", false, false, false, false, false));
        assert!(!daemon_auto_check_allowed("0.3.4-dev.1", false, false, false, false, false));
        assert!(daemon_auto_check_allowed("0.0.0", true, false, true, false, false));
        assert!(daemon_auto_check_allowed("0.3.4-rc.1", false, false, true, false, false));
        assert!(!daemon_auto_check_allowed("0.3.3", false, true, true, false, false));
    }

    #[test]
    fn latest_from_with_role_sends_distinct_user_agent() {
        for (role, want_ua) in [
            (super::UpdateClient::Ui, super::user_agent_for(super::UpdateClient::Ui)),
            (super::UpdateClient::Daemon, super::user_agent_for(super::UpdateClient::Daemon)),
            (super::UpdateClient::Cli, super::user_agent_for(super::UpdateClient::Cli)),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let req = String::from_utf8_lossy(&raw).to_string();
                let body = r#"{"version":"0.3.3","url":"https://download.runkiri.com/test","sha256":"abc"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
                req
            });
            let url = format!("http://{addr}/latest-linux-x86_64.json");
            let rel = super::latest_from_with_role(&url, role).unwrap();
            assert_eq!(rel.version, "0.3.3");
            let req = handle.join().unwrap();
            let got_ua = req
                .lines()
                .find_map(|l| l.strip_prefix("user-agent:").or_else(|| l.strip_prefix("User-Agent:")))
                .map(str::trim)
                .unwrap_or("");
            assert_eq!(got_ua, want_ua, "role={role:?} req={req}");
        }
    }

    #[test]
    fn update_auto_pref_override_respects_user_toggle() {
        let dir = std::env::temp_dir().join(format!("kiri-update-auto-pref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!super::prefs_update_auto_disabled_in(&dir));
        std::fs::write(dir.join("ui.json"), r#"{"updateAuto":false}"#).unwrap();
        assert!(super::prefs_update_auto_disabled_in(&dir));
        // Daemon override written via PUT /kiri/update-auto takes precedence over ui.json
        // (essential on Linux where the systemd daemon's HOME differs from the desktop user's).
        super::write_update_auto_pref_in(&dir, true).unwrap();
        assert!(!super::prefs_update_auto_disabled_in(&dir));
        super::write_update_auto_pref_in(&dir, false).unwrap();
        assert!(super::prefs_update_auto_disabled_in(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

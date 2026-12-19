//! `POST /kiri/build`: `kiri build` on the standalone `kiri-forge worker`
//! daemon over Unix sockets + `SCM_RIGHTS` (`crate::forge_mgr`, `crate::forge_rpc`).
//!
//! The answer is JSON lines: `{"stream": text}` for progress, then
//! `{"aux": {"ID": id}}` or `{"error": text, "source": text}`. When the native
//! builder does not cover the build, is not installed, or is switched off, the
//! first and only line says so (`{"fallback": reason}`, `{"native": "off"}`)
//! and nothing has been done: the CLI then runs the build Kiri has always run.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, BufReader};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Instant, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::forge_mgr::{self, ConnectError};
use crate::forge_rpc::{self, Caller, Cancel, Ulimit};

use super::api::{self, Next};
use super::buildports::{Network, Platform, Ports, extra_platforms};
use super::engine::{Engine, Error};
use super::http::{self, Request};

/// Named `--build-context` validated before dispatching to `kiri-forge worker`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NamedContext {
    Image(String),
    Local(PathBuf),
    Url(String),
}

/// Validated `kiri build` request metadata on Kiri's side.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Default)]
struct Ask {
    raw: Value,
    context: PathBuf,
    dockerfile: String,
    dockerfile_name: String,
    dockerfile_text: Option<String>,
    context_url: Option<String>,
    target: String,
    build_args: BTreeMap<String, String>,
    labels: BTreeMap<String, String>,
    tags: Vec<String>,
    no_cache: bool,
    no_cache_filter: Vec<String>,
    platform: Option<String>,
    secrets: BTreeMap<String, Vec<u8>>,
    named_contexts: BTreeMap<String, NamedContext>,
    rewrite_timestamp: bool,
    exporter_epoch: Option<String>,
    verify_layers: bool,
    network: Network,
    entitlements: BTreeSet<String>,
    shm_size: i64,
    ulimits: Vec<Ulimit>,
    copy_context_binds: bool,
    timing: bool,
    ssh_session: Option<String>,
}

fn parse(body: &[u8]) -> Result<Ask, Error> {
    let v: Value = serde_json::from_slice(body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let context = v["context"]
        .as_str()
        .filter(|c| c.starts_with('/'))
        .ok_or_else(|| Error::BadRequest("context must be an absolute path".into()))?;
    let pairs = |k: &str| -> BTreeMap<String, String> {
        v[k].as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
            .collect()
    };
    let strings = |k: &str| -> Vec<String> {
        v[k].as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect()
    };
    let dockerfile = v["dockerfile"]
        .as_str()
        .filter(|d| !d.is_empty())
        .unwrap_or("Dockerfile")
        .to_owned();
    let mut tags = Vec::new();
    for t in strings("tags") {
        let r = kiri_image::Reference::parse(&t).map_err(|_| Error::BadRequest(format!("invalid reference format: {t}")))?;
        if r.is_digest() {
            return Err(Error::BadRequest("build tag cannot contain a digest".into()));
        }
        tags.push(format!("{}/{}:{}", r.registry, r.repository, r.reference));
    }
    let name = Path::new(&dockerfile)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Dockerfile")
        .to_owned();
    let entitlements = granted(&strings("allow"), &engine_entitlements())?;
    let network = match v["network"].as_str().unwrap_or_default() {
        "" | "default" | "sandbox" => Network::Default,
        "none" => Network::None,
        "host" => Network::Host,
        n => return Err(Error::BadRequest(format!("invalid netmode {n}"))),
    };
    let secrets = secrets(&v)?;
    let named_contexts = named_contexts(&v)?;
    let ulimits = ulimits(&v)?;
    let dockerfile_name = if v["dockerfile_text"].is_string() { "Dockerfile".into() } else { name };
    Ok(Ask {
        raw: v.clone(),
        context: PathBuf::from(context),
        dockerfile_text: v["dockerfile_text"].as_str().map(str::to_owned),
        context_url: v["context_url"]
            .as_str()
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .map(str::to_owned),
        target: v["target"].as_str().unwrap_or_default().to_owned(),
        build_args: pairs("build_args"),
        labels: pairs("labels"),
        tags,
        no_cache: v["no_cache"].as_bool().unwrap_or(false),
        no_cache_filter: strings("no_cache_filter"),
        platform: v["platform"].as_str().filter(|p| !p.is_empty()).map(str::to_owned),
        dockerfile_name,
        secrets,
        named_contexts,
        rewrite_timestamp: v["rewrite_timestamp"].as_bool().unwrap_or(false),
        exporter_epoch: v["exporter_epoch"].as_str().map(str::to_owned),
        verify_layers: matches!(std::env::var("KIRI_BUILD_VERIFY").as_deref(), Ok("1" | "true")),
        network,
        entitlements,
        shm_size: v["shm_size"].as_i64().unwrap_or(0),
        ulimits,
        copy_context_binds: !hard_links_protected(std::fs::read_to_string("/proc/sys/fs/protected_hardlinks").ok().as_deref()),
        timing: v["timing"].as_bool().unwrap_or(false),
        ssh_session: v["ssh"]["session"].as_str().map(str::to_owned),
        dockerfile,
    })
}

fn hard_links_protected(sysctl: Option<&str>) -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    sysctl.map(str::trim) == Some("1")
}

fn engine_entitlements() -> Vec<String> {
    let mut out = vec!["network.host".to_owned()];
    match std::env::var("KIRI_BUILD_ENTITLEMENTS") {
        Ok(v) => out.extend(v.split(',').map(str::trim).filter(|e| !e.is_empty()).map(str::to_owned)),
        Err(_) => out.extend(super::builder::entitlements_setting()),
    }
    out
}

fn granted(asked: &[String], allowed: &[String]) -> Result<BTreeSet<String>, Error> {
    let mut out = BTreeSet::new();
    for e in asked {
        if !matches!(e.as_str(), "network.host" | "security.insecure") {
            return Err(Error::BadRequest(format!("invalid entitlement: {e}")));
        }
        if !allowed.contains(e) {
            return Err(Error::BadRequest(format!("granting entitlement {e} is not allowed by build daemon configuration")));
        }
        out.insert(e.clone());
    }
    Ok(out)
}

fn secrets(v: &Value) -> Result<BTreeMap<String, Vec<u8>>, Error> {
    let mut out = BTreeMap::new();
    for (id, data) in v["secrets"].as_object().into_iter().flatten() {
        let bytes = data
            .as_str()
            .and_then(kiri_image::b64::decode)
            .ok_or_else(|| Error::BadRequest(format!("secret {id}: not base64")))?;
        if bytes.len() > 256 << 10 {
            return Err(Error::BadRequest(format!("secret {id}: larger than 256 KiB")));
        }
        out.insert(id.clone(), bytes);
    }
    Ok(out)
}

fn ulimits(v: &Value) -> Result<Vec<Ulimit>, Error> {
    let mut out = Vec::new();
    for u in v["ulimits"].as_array().into_iter().flatten() {
        match (u["name"].as_str(), u["soft"].as_i64(), u["hard"].as_i64()) {
            (Some(name), Some(soft), Some(hard)) => out.push(Ulimit { name: name.to_owned(), soft, hard }),
            _ => return Err(Error::BadRequest(format!("invalid ulimit {u}"))),
        }
    }
    Ok(out)
}

fn named_contexts(v: &Value) -> Result<BTreeMap<String, NamedContext>, Error> {
    let mut out = BTreeMap::new();
    for (name, c) in v["build_contexts"].as_object().into_iter().flatten() {
        let nc = match (c["image"].as_str(), c["local"].as_str(), c["url"].as_str()) {
            (Some(r), None, None) => NamedContext::Image(r.to_owned()),
            (None, Some(p), None) if p.starts_with('/') => NamedContext::Local(PathBuf::from(p)),
            (None, None, Some(u)) if forge_rpc::is_http_source(u) && matches!(forge_rpc::parse_git_ref(u), Ok(None)) => {
                NamedContext::Url(u.to_owned())
            }
            _ => return Err(Error::BadRequest(format!("build context {name}: an image, a URL or an absolute path"))),
        };
        out.insert(name.clone(), nc);
    }
    Ok(out)
}

fn host_platform() -> Platform {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    Platform {
        os: "linux".into(),
        architecture: arch.into(),
        variant: if arch == "arm64" { "v8".into() } else { String::new() },
    }
}

/// Checks whether `root` resolves to `/proc`, `/dev`, `/sys`, or any folder
/// holding or inside `refused` before streaming begins.
fn check_context_root(root: &Path, refused: &[PathBuf]) -> Option<PathBuf> {
    let real = std::fs::canonicalize(root).ok()?;
    let always = ["/proc", "/dev", "/sys"].map(PathBuf::from);
    let hit = always.iter().chain(refused).any(|r| {
        let r = std::fs::canonicalize(r).unwrap_or_else(|_| r.clone());
        real.starts_with(&r) || r.starts_with(&real)
    });
    hit.then_some(real)
}

/// Whether the native builder takes a build.
pub fn enabled(asked: Option<bool>) -> bool {
    choose(asked, std::env::var("KIRI_NATIVE_BUILD").ok().as_deref(), super::builder::native_setting)
}

fn choose(asked: Option<bool>, env: Option<&str>, setting: impl FnOnce() -> bool) -> bool {
    match (asked, env) {
        (Some(a), _) => a,
        (None, Some("0" | "false" | "off")) => false,
        (None, Some(_)) => true,
        (None, None) => setting(),
    }
}

fn asked(body: &[u8]) -> Option<bool> {
    let v: Value = serde_json::from_slice(body).ok()?;
    match v["builder"].as_str()? {
        "kiri" | "forge" => Some(true),
        "buildkit" => Some(false),
        _ => None,
    }
}

fn build_dir() -> io::Result<PathBuf> {
    Ok(super::state_dir()?.join("build"))
}

fn git_fallback(body: &[u8]) -> Option<&'static str> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let git = |u: &str| !matches!(forge_rpc::parse_git_ref(u), Ok(None));
    if v["context_url"].as_str().is_some_and(git) {
        return Some("a remote context");
    }
    v["build_contexts"]
        .as_object()
        .into_iter()
        .flatten()
        .any(|(_, c)| c["url"].as_str().is_some_and(git))
        .then_some("--build-context")
}

/// `POST /kiri/build`.
pub fn build(
    req: &Request,
    engine: &Arc<Engine>,
    caller: &super::caller::Caller,
    w: &mut UnixStream,
    _r: &mut BufReader<UnixStream>,
) -> io::Result<Next> {
    if caller.wsl_distro().is_some() {
        return api::reply(w, Ok(json!({"fallback": "integrated WSL distro"})), 200);
    }
    let body = &req.body;
    let ran = std::thread::scope(|s| {
        std::thread::Builder::new()
            .name("kiri-build".into())
            .stack_size(BUILD_STACK)
            .spawn_scoped(s, || build_on_thread(body, engine, w))
            .map(|t| t.join())
    });
    match ran {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => Err(io::Error::other("the build stopped on an internal error")),
        Err(e) => api::reply(w, Err(Error::Io(e)), 200),
    }
}

const BUILD_STACK: usize = 64 << 20;

fn build_on_thread(body: &[u8], engine: &Arc<Engine>, w: &mut UnixStream) -> io::Result<Next> {
    let state = super::state_dir()?;
    build_on_thread_in(body, &state, engine, w)
}

fn build_on_thread_in(body: &[u8], state: &Path, engine: &Arc<Engine>, w: &mut UnixStream) -> io::Result<Next> {
    let _awake = engine.hold_awake();
    let client_asked = asked(body);
    if !enabled(client_asked) {
        return api::reply(w, Ok(json!({"native": "off"})), 200);
    }
    if let Some(reason) = git_fallback(body) {
        return api::reply(w, Ok(json!({"fallback": reason})), 200);
    }
    let ask = match parse(body) {
        Ok(a) => a,
        Err(e) => return api::reply(w, Err(e), 200),
    };
    sweep_once();
    build_in(&ask, client_asked, state, engine, w)
}

#[cfg(test)]
fn private_dir(base: &Path, prefix: &str) -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::create_dir_all(base)?;
    let dir = base.join(format!("{prefix}-{}", super::engine::random_hex(8)));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

pub(super) fn sweep_at_start() {
    let _ = std::thread::Builder::new().name("kiri-build-sweep".into()).spawn(sweep_once);
}

fn sweep_once() {
    static SWEPT: std::sync::Once = std::sync::Once::new();
    SWEPT.call_once(|| {
        if let Ok(d) = build_dir() {
            sweep_build_folders(&d);
        }
    });
}

fn sweep_build_folders(build: &Path) {
    use std::os::unix::fs::MetadataExt as _;
    for sub in ["tmp", "ephemeral"] {
        let dir = build.join(sub);
        if let (Ok(top), Ok(rd)) = (std::fs::symlink_metadata(&dir), std::fs::read_dir(&dir)) {
            for e in rd.flatten() {
                let p = e.path();
                let Ok(m) = p.symlink_metadata() else { continue };
                if m.is_dir() && m.dev() != top.dev() {
                    detach(&p);
                    if p.symlink_metadata().is_ok_and(|n| n.dev() != top.dev()) {
                        continue;
                    }
                }
                let _ = if m.is_dir() { remove_tree_on(&p, top.dev()) } else { std::fs::remove_file(&p) };
            }
        }
    }
    let binds = build.join("binds");
    if let Ok(rd) = std::fs::read_dir(&binds) {
        for e in rd.flatten() {
            let p = e.path();
            if !e.file_name().to_string_lossy().starts_with("bind-") {
                continue;
            }
            detach(&p);
            let _ = std::fs::remove_dir(&p).or_else(|_| match p.symlink_metadata() {
                Ok(m) if !m.is_dir() => std::fs::remove_file(&p),
                _ => Ok(()),
            });
        }
    }
}

fn detach(p: &Path) {
    #[cfg(target_os = "linux")]
    if let Ok(c) = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str())) {
        // SAFETY: `c` is a NUL-terminated path; return value is only checked for 0.
        while unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } == 0 {}
    }
    #[cfg(not(target_os = "linux"))]
    let _ = p;
}

fn remove_tree_on(dir: &Path, dev: u64) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let mut todo = vec![(dir.to_path_buf(), false)];
    while let Some((d, listed)) = todo.pop() {
        if listed {
            let _ = std::fs::remove_dir(&d);
            continue;
        }
        todo.push((d.clone(), true));
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            match p.symlink_metadata() {
                Ok(m) if m.is_dir() && m.dev() == dev => todo.push((p, false)),
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    let _ = std::fs::remove_file(&p);
                }
                Err(_) => {}
            }
        }
    }
    if dir.exists() { Err(io::Error::other("not all removed")) } else { Ok(()) }
}

fn connect_or_auto_install(state: &Path, client_asked: Option<bool>) -> Result<UnixStream, Result<Value, Error>> {
    match forge_mgr::connect_worker(state) {
        Ok(s) => Ok(s),
        Err(ConnectError::NotInstalled) => {
            if forge_mgr::auto_install_enabled()
                && std::env::var_os("KIRI_FORGE_BIN").is_none_or(|v| v.is_empty())
            {
                match forge_mgr::ensure_installed() {
                    Ok(bin) => {
                        crate::diag::info!(
                            "auto-installed kiri-forge",
                            version = bin.version,
                            path = bin.path.display()
                        );
                        return match forge_mgr::connect_worker(state) {
                            Ok(s) => Ok(s),
                            Err(ConnectError::NotInstalled) => {
                                Err(Ok(json!({"fallback": "kiri-forge is not installed"})))
                            }
                            Err(ConnectError::Io(e)) => Err(Err(Error::Io(e))),
                        };
                    }
                    Err(e) => {
                        crate::diag::warn!("kiri-forge auto-install failed", error = e);
                        let reason = if client_asked == Some(true) {
                            format!(
                                "kiri-forge is not installed and automatic download failed ({e}; run `kiri builder update`)"
                            )
                        } else {
                            format!("kiri-forge is not installed ({e})")
                        };
                        return Err(Ok(json!({"fallback": reason})));
                    }
                }
            }
            let reason = if client_asked == Some(true) {
                "kiri-forge is not installed (run `kiri builder update` to download it)"
            } else {
                "kiri-forge is not installed"
            };
            Err(Ok(json!({"fallback": reason})))
        }
        Err(ConnectError::Io(e)) => Err(Err(Error::Io(e))),
    }
}

fn build_in(ask: &Ask, client_asked: Option<bool>, state: &Path, engine: &Arc<Engine>, w: &mut UnixStream) -> io::Result<Next> {
    let state_buf = state.to_path_buf();
    if ask.context_url.is_none()
        && let Some(p) = check_context_root(&ask.context, std::slice::from_ref(&state_buf))
    {
        return api::reply(w, Err(Error::BadRequest(format!("{} cannot be a build context", p.display()))), 200);
    }
    let caller = match known_caller(peer_cred(w)) {
        Ok(c) => c,
        Err(e) => return api::reply(w, Err(e), 200),
    };
    let ssh_ids = match &ask.ssh_session {
        Some(session) => match super::buildssh::session_ids(session, caller.as_ref().map(|c| c.uid)) {
            Ok(ids) => Some(ids),
            Err(m) => return api::reply(w, Err(Error::BadRequest(m)), 200),
        },
        None => None,
    };

    let worker_sock = match connect_or_auto_install(state, client_asked) {
        Ok(s) => s,
        Err(reply) => return api::reply(w, reply, 200),
    };

    let (cancel_r, cancel_w) = UnixStream::pair()?;
    http::begin_stream(w, 200, "application/json")?;

    let mut ports = Ports::new(Arc::clone(engine));
    ports.ssh_session = ask.ssh_session.clone();
    ports.state_dir = Some(state_buf);

    let _watch = ClientWatch::start(w, ports.cancel.clone(), Some(cancel_w));
    let mut out = Lines { w, broken: false };
    match run_on_worker(ask, state, caller, ssh_ids, &ports, worker_sock, cancel_r, &mut out) {
        Ok(Done::Built(id)) => out.line(json!({"aux": {"ID": id}})),
        Ok(Done::Fallback(reason)) => {
            crate::diag::info!("build handed to BuildKit", reason = reason);
            out.line(json!({"fallback": reason}));
        }
        Err(Failed { message, source }) => {
            crate::diag::warn!("native build failed", error = message);
            out.line(json!({"error": message, "source": source}));
        }
    }
    if !out.broken {
        http::end(out.w)?;
    }
    Ok(Next::KeepAlive)
}

#[allow(clippy::too_many_arguments)]
fn run_on_worker(
    ask: &Ask,
    state: &Path,
    caller: Option<Caller>,
    ssh_ids: Option<Vec<String>>,
    ports: &Ports,
    worker_sock: UnixStream,
    cancel_r: UnixStream,
    out: &mut Lines<'_>,
) -> Result<Done, Failed> {
    let began = Instant::now();
    let host = host_platform();
    let extra: Vec<Value> = extra_platforms()
        .into_iter()
        .map(|p| json!({"os": p.os, "architecture": p.architecture, "variant": p.variant}))
        .collect();
    let caller_json = match caller {
        Some(c) => json!({"uid": c.uid, "gid": c.gid, "groups": c.groups}),
        None => Value::Null,
    };
    let op_req = json!({
        "op": "build",
        "ask": ask.raw,
        "caller": caller_json,
        "refused": [state.to_string_lossy()],
        "allowed_entitlements": engine_entitlements(),
        "ssh_ids": ssh_ids,
        "host": {
            "os": host.os,
            "architecture": host.architecture,
            "variant": host.variant,
        },
        "extra_platforms": extra,
        "copy_context_binds": ask.copy_context_binds,
        "verify_layers": ask.verify_layers,
        "ephemeral_layer_files": true,
    });
    forge_rpc::send_frame(&worker_sock, &op_req, &[cancel_r.as_raw_fd()])
        .map_err(|e| Failed::from(format!("could not send build to kiri-forge worker: {e}")))?;
    drop(cancel_r);

    let tracker = ActiveBuild::start(ask, state.join("build"));
    let streamed = ports.serve_stream(worker_sock, &mut |ev| match ev["event"].as_str() {
        Some("stream") => {
            if let Some(text) = ev["text"].as_str().filter(|t| !t.is_empty()) {
                tracker.feed_stream(text);
                out.line(json!({"stream": text}));
            }
        }
        Some("warnings") => {
            if let Some(arr) = ev["warnings"].as_array() {
                tracker.feed_warnings(arr);
                out.line(json!({"warnings": arr}));
            }
        }
        _ => {}
    });
    let done = match streamed {
        Ok(d) => d,
        Err(e) => {
            tracker.finish_failed(&e, "");
            return Err(Failed::from(e));
        }
    };

    match done["done"].as_str() {
        Some("built") => {
            let id = done["id"].as_str().unwrap_or_default().to_owned();
            tracker.finish_built(&id);
            let _ = record_path_in(&state.join("build"), &id, "native");
            crate::diag::info!(
                "image built natively",
                tags = ask.tags.join(","),
                ms = began.elapsed().as_millis()
            );
            Ok(Done::Built(id))
        }
        Some("fallback") => {
            tracker.discard();
            Ok(Done::Fallback(
                done["reason"].as_str().unwrap_or("unsupported").to_owned(),
            ))
        }
        Some("error") => {
            let message = done["message"].as_str().unwrap_or("build failed").to_owned();
            let source = done["source"].as_str().unwrap_or_default().to_owned();
            tracker.finish_failed(&message, &source);
            Err(Failed { message, source })
        }
        other => {
            let msg = format!("unexpected worker completion {other:?}");
            tracker.finish_failed(&msg, "");
            Err(Failed::from(msg))
        }
    }
}

struct Failed {
    message: String,
    source: String,
}

impl From<String> for Failed {
    fn from(message: String) -> Failed {
        Failed { message, source: String::new() }
    }
}

enum Done {
    Built(String),
    Fallback(String),
}

/// Watches the client's end of a build's stream and cancels both Kiri's `Ports`
/// and `kiri-forge worker`'s `cancel_fd` when the client hangs up.
struct ClientWatch {
    done: Arc<std::sync::atomic::AtomicBool>,
    cancel_pipe: Arc<Mutex<Option<UnixStream>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ClientWatch {
    fn start(w: &UnixStream, cancel: Cancel, cancel_pipe: Option<UnixStream>) -> Option<ClientWatch> {
        let sock = w.try_clone().ok()?;
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::clone(&done);
        let pipe = Arc::new(Mutex::new(cancel_pipe));
        let pipe_w = Arc::clone(&pipe);
        let thread = std::thread::Builder::new()
            .name("build-client-watch".into())
            .spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let mut p = libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                    // SAFETY: one valid pollfd for a descriptor this thread holds.
                    let n = unsafe { libc::poll(&mut p, 1, 200) };
                    if n <= 0 {
                        continue;
                    }
                    let mut b = 0u8;
                    // SAFETY: peeks at most one byte into a local.
                    let got = unsafe { libc::recv(sock.as_raw_fd(), (&raw mut b).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
                    if got == 0 || p.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                        crate::diag::info!("build client went away: cancelling the build");
                        cancel.cancel();
                        let _ = pipe_w.lock().unwrap_or_else(|e| e.into_inner()).take();
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            })
            .ok()?;
        Some(ClientWatch { done, cancel_pipe: pipe, thread: Some(thread) })
    }
}

impl Drop for ClientWatch {
    fn drop(&mut self) {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = self.cancel_pipe.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

struct Lines<'a> {
    w: &'a mut UnixStream,
    broken: bool,
}

impl Lines<'_> {
    fn line(&mut self, v: Value) {
        if !self.broken && http::chunk(self.w, format!("{v}\n").as_bytes()).is_err() {
            self.broken = true;
        }
    }
}

// --- Build-path records ---------------------------------------------------

fn record_file_in(build_dir: &Path, id: &str) -> io::Result<PathBuf> {
    let hex = id
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| io::Error::other(format!("not an image id: {id}")))?;
    Ok(build_dir.join("paths").join(hex))
}

fn record_path_in(build_dir: &Path, id: &str, path: &str) -> io::Result<()> {
    let f = record_file_in(build_dir, id)?;
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = f.with_extension("tmp");
    std::fs::write(&tmp, format!("{path}\n"))?;
    std::fs::rename(&tmp, &f)
}

pub fn record_path(id: &str, path: &str) -> io::Result<()> {
    record_path_in(&build_dir()?, id, path)
}

pub fn get_path(req: &Request, engine: &Engine, w: &mut UnixStream) -> io::Result<Next> {
    get_path_in(req, engine, &build_dir()?, w)
}

fn get_path_in(req: &Request, engine: &Engine, bdir: &Path, w: &mut UnixStream) -> io::Result<Next> {
    let asked = req.query("image").unwrap_or_default();
    let images = engine.store.images().unwrap_or_default();
    let ids: Vec<&str> = images.iter().map(|i| i.config_digest.as_str()).collect();
    let by_name = engine.store.find(asked).ok().flatten().map(|i| i.config_digest);
    match resolve_id(asked, &ids, by_name.as_deref()).and_then(|id| record_file_in(bdir, &id).and_then(std::fs::read_to_string).ok()) {
        Some(text) => http::respond(w, 200, "text/plain; charset=utf-8", text.as_bytes())?,
        None => api::error(w, Error::NotFound(format!("no build-path record for {asked}")))?,
    }
    Ok(Next::KeepAlive)
}

fn resolve_id(asked: &str, ids: &[&str], by_name: Option<&str>) -> Option<String> {
    let hex = asked.strip_prefix("sha256:").unwrap_or(asked);
    if !hex.is_empty() && hex.len() <= 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        let found: Vec<&&str> = ids.iter().filter(|i| i.strip_prefix("sha256:").is_some_and(|h| h.starts_with(hex))).collect();
        if let [one] = found.as_slice() {
            return Some((**one).to_owned());
        }
    }
    by_name.filter(|id| ids.contains(id)).map(str::to_owned)
}

pub fn post_path(req: &Request) -> Result<Value, Error> {
    let v: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let (Some(id), Some(path)) = (v["image"].as_str(), v["path"].as_str()) else {
        return Err(Error::BadRequest("image and path are required".into()));
    };
    if !path.starts_with("fallback ") || path.contains('\n') {
        return Err(Error::BadRequest("path must be one line starting with \"fallback \"".into()));
    }
    record_path(id, path).map_err(Error::Io)?;
    Ok(Value::Null)
}

// --- Forge build history & live progress ----------------------------------

const MAX_HISTORY: usize = 200;
const MAX_STEP_LOG: usize = 256 * 1024;
const MAX_BUILD_LOG: usize = 4 * 1024 * 1024;
const MAX_BUILD_STEPS: usize = 1024;
const MAX_BUILD_WARNINGS: usize = 256;

#[derive(Default)]
struct TrackerState {
    active: HashMap<String, ForgeBuild>,
    /// Terminal records currently being flushed to disk so readers see no gap while the lock is dropped.
    persisting: HashMap<String, ForgeBuild>,
    /// Bounded terminal records kept in memory if saving history to disk fails.
    fallback: Vec<ForgeBuild>,
}

static BUILD_TRACKER: LazyLock<Mutex<TrackerState>> = LazyLock::new(Default::default);
static HISTORY_IO_LOCK: LazyLock<Mutex<()>> = LazyLock::new(Default::default);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ForgeStep {
    #[serde(skip)]
    vertex: usize,
    #[serde(skip)]
    saw_timed_log: bool,
    #[serde(skip)]
    terminal_raw: Option<String>,
    name: String,
    started: Option<String>,
    completed: Option<String>,
    cached: bool,
    error: Option<String>,
    log: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ForgeError {
    message: String,
    step: Option<String>,
    source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ForgeWarning {
    text: String,
    detail: String,
    url: Option<String>,
    line: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ForgeSummary {
    id: String,
    name: String,
    status: String,
    started: String,
    completed: Option<String>,
    steps: usize,
    done: usize,
    cached: usize,
    #[serde(default)]
    image_id: Option<String>,
}

impl ForgeSummary {
    fn from_build(rec: &ForgeBuild) -> Self {
        let (steps, done, cached) = rec.counts();
        Self {
            id: rec.id.clone(),
            name: rec.name.clone(),
            status: rec.status.clone(),
            started: rec.started.clone(),
            completed: rec.completed.clone(),
            steps,
            done,
            cached,
            image_id: rec.image_id.clone(),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "builder": crate::builds::FORGE_BUILDER,
            "source": crate::builds::FORGE_SOURCE,
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "started": self.started,
            "completed": self.completed,
            "steps": self.steps,
            "done": self.done,
            "cached": self.cached,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ForgeBuild {
    id: String,
    name: String,
    status: String,
    started: String,
    completed: Option<String>,
    context: String,
    dockerfile: String,
    image_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    waiting: Option<String>,
    error: Option<ForgeError>,
    steps: Vec<ForgeStep>,
    warnings: Vec<ForgeWarning>,
    #[serde(skip)]
    partial: String,
    #[serde(skip)]
    total_log_bytes: usize,
}

impl ForgeBuild {
    fn new(id: String, ask: &Ask, started: String) -> Self {
        Self {
            id,
            name: build_name(ask),
            status: "Running".to_owned(),
            started,
            completed: None,
            context: ask.context_url.clone().unwrap_or_else(|| ask.context.to_string_lossy().into_owned()),
            dockerfile: ask.dockerfile_name.clone(),
            image_id: None,
            waiting: None,
            error: None,
            steps: Vec::new(),
            warnings: Vec::new(),
            partial: String::new(),
            total_log_bytes: 0,
        }
    }

    fn append_step_log(step: &mut ForgeStep, total_log_bytes: &mut usize, text: &str) {
        let step_rem = MAX_STEP_LOG.saturating_sub(step.log.len());
        let build_rem = MAX_BUILD_LOG.saturating_sub(*total_log_bytes);
        let limit = step.log.len() + step_rem.min(build_rem);
        let before = step.log.len();
        append_log_line(&mut step.log, text, limit);
        *total_log_bytes += step.log.len() - before;
    }

    fn counts(&self) -> (usize, usize, usize) {
        let total = self.steps.len();
        let done = self.steps.iter().filter(|s| s.completed.is_some() || s.cached).count();
        let cached = self.steps.iter().filter(|s| s.cached).count();
        (total, done, cached)
    }

    fn detail_json(&self) -> Value {
        let (total, done, cached) = self.counts();
        json!({
            "builder": crate::builds::FORGE_BUILDER,
            "source": crate::builds::FORGE_SOURCE,
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "started": self.started,
            "completed": self.completed,
            "context": self.context,
            "dockerfile": self.dockerfile,
            "waiting": self.waiting,
            "total": total,
            "done": done,
            "cached": cached,
            "error": self.error,
            "steps": self.steps,
            "warnings": self.warnings,
        })
    }

    fn feed_stream(&mut self, chunk: &str, now: &str) {
        const MAX_PARTIAL: usize = MAX_STEP_LOG + 1024;
        for piece in chunk.split_inclusive('\n') {
            if self.partial.is_empty() && piece.ends_with('\n') {
                self.feed_line(piece, now);
                continue;
            }
            if self.partial.len() < MAX_PARTIAL {
                let rem = MAX_PARTIAL - self.partial.len();
                let take = floor_char_boundary(piece, rem);
                self.partial.push_str(&piece[..take]);
            }
            if piece.ends_with('\n') {
                let line = std::mem::take(&mut self.partial);
                self.feed_line(&line, now);
            }
        }
    }

    fn flush_partial(&mut self, now: &str) {
        if !self.partial.is_empty() {
            let tail = std::mem::take(&mut self.partial);
            self.feed_line(&tail, now);
        }
    }

    fn feed_line(&mut self, raw_line: &str, now: &str) {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let Some(after_hash) = line.strip_prefix('#') else {
            if line.starts_with("waiting for a build slot") {
                self.waiting = Some(line.to_owned());
            }
            return;
        };
        let Some((num_str, rest)) = after_hash.split_once(' ') else {
            return;
        };
        let Ok(vertex) = num_str.parse::<usize>() else {
            return;
        };
        self.waiting = None;
        if let Some(step) = self.steps.iter_mut().find(|s| s.vertex == vertex) {
            if rest == "CACHED" {
                // `Plain::flush` in kiri-forge emits `#{n} CACHED` for an unterminated
                // `printf CACHED` line right before `DONE`/`ERROR:`. If timed logs already
                // ran for this vertex, treat it as stdout; otherwise tentatively mark cached
                // and revert if a terminal or timed event follows on the same vertex.
                if step.saw_timed_log {
                    Self::append_step_log(step, &mut self.total_log_bytes, rest);
                } else {
                    step.cached = true;
                    if step.completed.is_none() {
                        step.completed = Some(now.to_owned());
                    }
                }
            } else if rest.strip_prefix("DONE ").is_some_and(|t| t.ends_with('s')) {
                if step.cached {
                    step.cached = false;
                    Self::append_step_log(step, &mut self.total_log_bytes, "CACHED");
                }
                if let Some(prev) = step.terminal_raw.take() {
                    step.error = None;
                    Self::append_step_log(step, &mut self.total_log_bytes, &prev);
                }
                step.terminal_raw = Some(rest.to_owned());
                step.completed = Some(now.to_owned());
            } else if let Some(msg) = rest.strip_prefix("ERROR: ") {
                if step.cached {
                    step.cached = false;
                    Self::append_step_log(step, &mut self.total_log_bytes, "CACHED");
                }
                if let Some(prev) = step.terminal_raw.take() {
                    Self::append_step_log(step, &mut self.total_log_bytes, &prev);
                }
                step.terminal_raw = Some(rest.to_owned());
                step.error = Some(msg.to_owned());
                step.completed = Some(now.to_owned());
            } else {
                if step.cached {
                    step.cached = false;
                    Self::append_step_log(step, &mut self.total_log_bytes, "CACHED");
                }
                if let Some(prev) = step.terminal_raw.take() {
                    step.error = None;
                    step.completed = None;
                    Self::append_step_log(step, &mut self.total_log_bytes, &prev);
                }
                let (text, timed) = strip_log_time(rest);
                if timed {
                    step.saw_timed_log = true;
                }
                Self::append_step_log(step, &mut self.total_log_bytes, text);
            }
            return;
        }
        if rest == "CACHED" || rest.starts_with("DONE ") || rest.starts_with("ERROR:") {
            return;
        }
        if self.steps.len() >= MAX_BUILD_STEPS {
            return;
        }
        self.steps.push(ForgeStep {
            vertex,
            saw_timed_log: false,
            terminal_raw: None,
            name: rest.to_owned(),
            started: Some(now.to_owned()),
            completed: None,
            cached: false,
            error: None,
            log: String::new(),
        });
    }

    fn feed_warnings(&mut self, arr: &[Value]) {
        for item in arr {
            if self.warnings.len() >= MAX_BUILD_WARNINGS {
                break;
            }
            let Some(raw) = item.as_str() else { continue };
            let (text, line) = parse_warning_line(raw);
            self.warnings.push(ForgeWarning {
                text: text.to_owned(),
                detail: String::new(),
                url: None,
                line,
            });
        }
    }
}

fn floor_char_boundary(s: &str, max: usize) -> usize {
    if max >= s.len() {
        return s.len();
    }
    let mut idx = max;
    while !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn append_log_line(log: &mut String, text: &str, max_bytes: usize) {
    if log.len() >= max_bytes {
        return;
    }
    let rem = max_bytes - log.len();
    let take = floor_char_boundary(text, rem);
    if take == 0 && !text.is_empty() {
        return;
    }
    log.push_str(&text[..take]);
    if log.len() < max_bytes {
        log.push('\n');
    }
}

fn build_name(ask: &Ask) -> String {
    if let Some(tag) = ask.raw["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str()).find(|s| !s.is_empty()) {
        return tag.to_owned();
    }
    if let Some(tag) = ask.tags.first().filter(|s| !s.is_empty()) {
        return tag.to_owned();
    }
    ask.context
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("forge")
        .to_owned()
}

fn strip_log_time(rest: &str) -> (&str, bool) {
    if let Some((first, tail)) = rest.split_once(' ')
        && first.contains('.')
        && !first.is_empty()
        && first.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return (tail, true);
    }
    (rest, false)
}

fn parse_warning_line(raw: &str) -> (&str, Option<u64>) {
    if let Some((head, tail)) = raw.rsplit_once(" (line ")
        && let Some(num) = tail.strip_suffix(')')
        && let Ok(line) = num.parse::<u64>()
    {
        return (head, Some(line));
    }
    (raw, None)
}

struct ActiveBuild {
    id: String,
    build_dir: PathBuf,
    finished: bool,
}

impl ActiveBuild {
    fn start(ask: &Ask, build_dir: PathBuf) -> Self {
        let id = format!("f{}", super::engine::random_hex(12));
        let started = super::time::rfc3339(SystemTime::now());
        let rec = ForgeBuild::new(id.clone(), ask, started);
        BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner()).active.insert(id.clone(), rec);
        Self { id, build_dir, finished: false }
    }

    fn feed_stream(&self, chunk: &str) {
        let now = super::time::rfc3339(SystemTime::now());
        if let Some(rec) = BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner()).active.get_mut(&self.id) {
            rec.feed_stream(chunk, &now);
        }
    }

    fn feed_warnings(&self, arr: &[Value]) {
        if let Some(rec) = BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner()).active.get_mut(&self.id) {
            rec.feed_warnings(arr);
        }
    }

    fn finish_built(self, image_id: &str) {
        let _ = self.finish_built_result(image_id);
    }

    fn finish_built_result(mut self, image_id: &str) -> io::Result<()> {
        self.finished = true;
        finish_terminal(&self.build_dir, &self.id, |rec, now| {
            for step in &mut rec.steps {
                if step.started.is_some() && step.completed.is_none() && step.error.is_none() {
                    step.completed = Some(now.to_owned());
                }
            }
            rec.status = "Completed".to_owned();
            rec.completed = Some(now.to_owned());
            rec.image_id = (!image_id.is_empty()).then(|| image_id.to_owned());
        })
    }

    fn finish_failed(self, message: &str, source: &str) {
        let _ = self.finish_failed_result(message, source);
    }

    fn finish_failed_result(mut self, message: &str, source: &str) -> io::Result<()> {
        self.finished = true;
        finish_terminal(&self.build_dir, &self.id, |rec, now| {
            rec.status = "Failed".to_owned();
            rec.completed = Some(now.to_owned());
            rec.error = Some(ForgeError {
                message: message.to_owned(),
                step: rec.steps.iter().rev().find(|s| s.error.is_some()).map(|s| s.name.clone()),
                source: source.to_owned(),
            });
        })
    }

    fn discard(mut self) {
        self.finished = true;
        BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner()).active.remove(&self.id);
    }
}

impl Drop for ActiveBuild {
    fn drop(&mut self) {
        if !self.finished {
            let _ = finish_terminal(&self.build_dir, &self.id, |rec, now| {
                rec.status = "Failed".to_owned();
                rec.completed = Some(now.to_owned());
                rec.error = Some(ForgeError {
                    message: "build interrupted".to_owned(),
                    step: rec.steps.iter().rev().find(|s| s.error.is_some()).map(|s| s.name.clone()),
                    source: String::new(),
                });
            });
        }
    }
}

fn finish_terminal(
    build_dir: &Path,
    id: &str,
    finalize: impl FnOnce(&mut ForgeBuild, &str),
) -> io::Result<()> {
    let now = super::time::rfc3339(SystemTime::now());
    let rec = {
        let mut st = BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut rec) = st.active.remove(id) else {
            return Ok(());
        };
        rec.flush_partial(&now);
        rec.waiting = None;
        finalize(&mut rec, &now);
        st.persisting.insert(id.to_owned(), rec.clone());
        rec
    };

    let res = save_history(build_dir, &rec);

    let mut st = BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
    st.persisting.remove(id);
    if let Err(ref e) = res {
        crate::diag::warn!("failed to persist Forge build history", id = id, error = e);
        st.fallback.retain(|f| f.id != id);
        st.fallback.push(rec);
        st.fallback.sort_by(|a, b| b.started.cmp(&a.started).then_with(|| b.id.cmp(&a.id)));
        st.fallback.truncate(MAX_HISTORY);
    }
    res
}

fn history_dir(build_dir: &Path) -> PathBuf {
    build_dir.join("history")
}

fn history_file(build_dir: &Path, id: &str) -> io::Result<PathBuf> {
    if !valid_build_id(id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid build id"));
    }
    Ok(history_dir(build_dir).join(format!("{id}.json")))
}

fn history_index_file(build_dir: &Path) -> PathBuf {
    history_dir(build_dir).join("_index.json")
}

fn sort_summaries(items: &mut [ForgeSummary]) {
    items.sort_by(|a, b| b.started.cmp(&a.started).then_with(|| b.id.cmp(&a.id)));
}

fn write_index(build_dir: &Path, entries: &[ForgeSummary]) -> io::Result<()> {
    let path = history_index_file(build_dir);
    let tmp = history_dir(build_dir).join("_index.json.tmp");
    let data = serde_json::to_vec(entries).map_err(io::Error::other)?;
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, &path)
}

fn save_history(build_dir: &Path, rec: &ForgeBuild) -> io::Result<()> {
    let path = history_file(build_dir, &rec.id)?;
    let _io_guard = HISTORY_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec(rec).map_err(io::Error::other)?;
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, &path)?;

    let mut entries = load_or_scan_index(build_dir);
    entries.retain(|s| s.id != rec.id);
    entries.push(ForgeSummary::from_build(rec));
    sort_summaries(&mut entries);
    for old in entries.drain(entries.len().min(MAX_HISTORY)..) {
        if let Ok(p) = history_file(build_dir, &old.id) {
            let _ = std::fs::remove_file(p);
        }
    }
    write_index(build_dir, &entries)
}

fn load_or_scan_index(build_dir: &Path) -> Vec<ForgeSummary> {
    let index_path = history_index_file(build_dir);
    if let Ok(bytes) = std::fs::read(&index_path)
        && let Ok(entries) = serde_json::from_slice::<Vec<ForgeSummary>>(&bytes)
    {
        return entries;
    }
    scan_history_summaries(build_dir)
}

fn scan_history_summaries(build_dir: &Path) -> Vec<ForgeSummary> {
    let dir = history_dir(build_dir);
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !valid_build_id(stem) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&p)
            && let Ok(rec) = serde_json::from_slice::<ForgeBuild>(&bytes)
        {
            out.push(ForgeSummary::from_build(&rec));
        }
    }
    sort_summaries(&mut out);
    out
}

fn read_history_summaries(build_dir: &Path) -> Vec<ForgeSummary> {
    let index_path = history_index_file(build_dir);
    if let Ok(bytes) = std::fs::read(&index_path)
        && let Ok(entries) = serde_json::from_slice::<Vec<ForgeSummary>>(&bytes)
    {
        return entries;
    }
    // One-time migration when `<id>.json` files predate `_index.json`; empty/non-existent dirs do nothing.
    let dir = history_dir(build_dir);
    if !dir.is_dir() {
        return Vec::new();
    }
    let _io_guard = HISTORY_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(bytes) = std::fs::read(&index_path)
        && let Ok(entries) = serde_json::from_slice::<Vec<ForgeSummary>>(&bytes)
    {
        return entries;
    }
    let mut entries = scan_history_summaries(build_dir);
    for old in entries.drain(entries.len().min(MAX_HISTORY)..) {
        if let Ok(p) = history_file(build_dir, &old.id) {
            let _ = std::fs::remove_file(p);
        }
    }
    let _ = write_index(build_dir, &entries);
    entries
}

fn find_build(build_dir: &Path, id: &str) -> Result<Option<ForgeBuild>, Error> {
    if !valid_build_id(id) {
        return Err(Error::BadRequest(format!("invalid build id {id}")));
    }
    {
        let st = BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = st.active.get(id).or_else(|| st.persisting.get(id)) {
            return Ok(Some(rec.clone()));
        }
        if let Some(rec) = st.fallback.iter().find(|r| r.id == id) {
            return Ok(Some(rec.clone()));
        }
    }
    let path = history_file(build_dir, id).map_err(Error::Io)?;
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<ForgeBuild>(&bytes).map(Some).map_err(|e| Error::Io(io::Error::other(e))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Io(e)),
    }
}

pub fn valid_build_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn list_builds() -> Result<Value, Error> {
    Ok(Value::Array(list_builds_in(&build_dir().map_err(Error::Io)?)))
}

fn list_builds_in(build_dir: &Path) -> Vec<Value> {
    list_builds_with_before_disk_hook(build_dir, || {})
}

fn list_builds_with_before_disk_hook(build_dir: &Path, before_disk: impl FnOnce()) -> Vec<Value> {
    // Snapshot in-memory tracker first, then read disk index: if a build transitions
    // from `active` to `persisting`/disk between those two reads, the terminal entry on
    // disk (or in `persisting`/`fallback`) preserves it with zero missing window.
    let (active, persisting, fallback) = {
        let st = BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
        let active: Vec<ForgeSummary> = st.active.values().map(ForgeSummary::from_build).collect();
        let persisting: Vec<ForgeSummary> = st.persisting.values().map(ForgeSummary::from_build).collect();
        let fallback: Vec<ForgeSummary> = st.fallback.iter().map(ForgeSummary::from_build).collect();
        (active, persisting, fallback)
    };

    before_disk();

    let mut by_id: HashMap<String, ForgeSummary> = HashMap::new();
    for s in active {
        by_id.insert(s.id.clone(), s);
    }
    for s in fallback {
        by_id.insert(s.id.clone(), s);
    }
    for s in read_history_summaries(build_dir) {
        by_id.insert(s.id.clone(), s);
    }
    for s in persisting {
        by_id.insert(s.id.clone(), s);
    }

    let (mut running, mut finished): (Vec<ForgeSummary>, Vec<ForgeSummary>) =
        by_id.into_values().partition(|s| s.status.eq_ignore_ascii_case("running"));
    sort_summaries(&mut finished);
    finished.truncate(MAX_HISTORY);
    running.extend(finished);
    sort_summaries(&mut running);
    running.into_iter().map(|s| s.to_json()).collect()
}

pub fn build_detail(id: &str) -> Result<Value, Error> {
    build_detail_in(&build_dir().map_err(Error::Io)?, id)
}

fn build_detail_in(build_dir: &Path, id: &str) -> Result<Value, Error> {
    let rec = find_build(build_dir, id)?.ok_or_else(|| Error::NotFound(format!("no build {id}")))?;
    Ok(rec.detail_json())
}

pub fn build_layers(engine: &Engine, id: &str) -> Result<Value, Error> {
    build_layers_in(&build_dir().map_err(Error::Io)?, engine, id)
}

fn build_layers_in(build_dir: &Path, engine: &Engine, id: &str) -> Result<Value, Error> {
    let rec = find_build(build_dir, id)?.ok_or_else(|| Error::NotFound(format!("no build {id}")))?;
    let mut images = Vec::new();
    let mut unavailable = None;
    if let Some(ref image_id) = rec.image_id {
        match crate::builds::stored(&engine.store, image_id) {
            Ok((img, manifest, config)) => {
                images.push(crate::builds::image(&manifest, &config, Some(&img.platform)));
            }
            Err(_) => {
                unavailable = Some(format!("Image {image_id} is no longer in Kiri's local store."));
            }
        }
    }
    Ok(json!({
        "builder": crate::builds::FORGE_BUILDER,
        "source": crate::builds::FORGE_SOURCE,
        "id": id,
        "status": rec.status,
        "image_id": rec.image_id,
        "unavailable": unavailable,
        "images": images,
        "materials": [],
    }))
}

pub fn remove_build(id: &str) -> Result<Value, Error> {
    remove_build_in(&build_dir().map_err(Error::Io)?, id)
}

fn remove_build_in(build_dir: &Path, id: &str) -> Result<Value, Error> {
    if !valid_build_id(id) {
        return Err(Error::BadRequest(format!("invalid build id {id}")));
    }
    let mut removed = false;
    {
        let mut st = BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
        if st.active.contains_key(id) || st.persisting.contains_key(id) {
            return Err(Error::Conflict(format!("build {id} is still running")));
        }
        let before = st.fallback.len();
        st.fallback.retain(|r| r.id != id);
        if st.fallback.len() != before {
            removed = true;
        }
    }
    let path = history_file(build_dir, id).map_err(Error::Io)?;
    let _io_guard = HISTORY_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    match std::fs::remove_file(path) {
        Ok(()) => removed = true,
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {}
        Err(e) => return Err(Error::Io(e)),
    }
    let index_path = history_index_file(build_dir);
    if let Ok(bytes) = std::fs::read(&index_path)
        && let Ok(mut entries) = serde_json::from_slice::<Vec<ForgeSummary>>(&bytes)
    {
        let before = entries.len();
        entries.retain(|s| s.id != id);
        if entries.len() != before {
            removed = true;
            write_index(build_dir, &entries).map_err(Error::Io)?;
        }
    }
    if !removed {
        return Err(Error::NotFound(format!("no build {id}")));
    }
    Ok(Value::Null)
}

// --- Peer credentials ------------------------------------------------------

#[cfg(target_os = "linux")]
pub(super) fn peer_cred(conn: &UnixStream) -> Option<Caller> {
    // SAFETY: zeroed storage for the credentials of a connected socket.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the pointers are valid and the buffer is the stated size.
    let r = unsafe { libc::getsockopt(conn.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) };
    if r != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return None;
    }
    let groups = peer_groups(conn).or_else(|| proc_groups(cred.pid, cred.uid, cred.gid)).unwrap_or_default();
    Some(Caller { uid: cred.uid, gid: cred.gid, groups })
}

fn known_caller(cred: Option<Caller>) -> Result<Option<Caller>, Error> {
    if cfg!(target_os = "linux") && cred.is_none() {
        return Err(Error::Unauthorized("the engine cannot tell which user asked for this build".into()));
    }
    Ok(cred)
}

#[cfg(target_os = "linux")]
fn peer_groups(conn: &UnixStream) -> Option<Vec<u32>> {
    const SO_PEERGROUPS: libc::c_int = 59;
    let mut g: Vec<libc::gid_t> = vec![0; 64];
    loop {
        let mut len = (g.len() * std::mem::size_of::<libc::gid_t>()) as libc::socklen_t;
        // SAFETY: g is valid for len bytes; the kernel writes at most that.
        let r = unsafe { libc::getsockopt(conn.as_raw_fd(), libc::SOL_SOCKET, SO_PEERGROUPS, g.as_mut_ptr().cast(), &mut len) };
        let n = len as usize / std::mem::size_of::<libc::gid_t>();
        if r == 0 {
            g.truncate(n);
            return Some(g);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) || n <= g.len() {
            return None;
        }
        g.resize(n, 0);
    }
}

#[cfg(target_os = "linux")]
fn proc_groups(pid: libc::pid_t, uid: u32, gid: u32) -> Option<Vec<u32>> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .map(|v| v.split_whitespace().filter_map(|n| n.parse::<u32>().ok()).collect::<Vec<_>>())
    };
    if field("Uid:")?.get(1) != Some(&uid) || field("Gid:")?.get(1) != Some(&gid) {
        return None;
    }
    field("Groups:")
}

#[cfg(not(target_os = "linux"))]
pub(super) fn peer_cred(_conn: &UnixStream) -> Option<Caller> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_caller_is_refused_on_linux() {
        let c = Caller { uid: 1000, gid: 1000, groups: vec![] };
        assert_eq!(known_caller(Some(c)).unwrap().map(|c| c.uid), Some(1000));
        assert_eq!(known_caller(None).is_err(), cfg!(target_os = "linux"));
    }

    #[test]
    fn a_client_that_goes_away_cancels_its_build() {
        let (server, client) = UnixStream::pair().unwrap();
        let (cancel_r, cancel_w) = UnixStream::pair().unwrap();
        let cancel = Cancel::default();
        let watch = ClientWatch::start(&server, cancel.clone(), Some(cancel_w)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!cancel.is_cancelled());
        drop(client);
        let t = Instant::now();
        while !cancel.is_cancelled() && t.elapsed() < std::time::Duration::from_secs(2) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(cancel.is_cancelled(), "not cancelled after the client went");
        // The worker's cancel_r must also see EOF immediately.
        let mut buf = [0u8; 1];
        assert_eq!(io::Read::read(&mut &cancel_r, &mut buf).unwrap(), 0);
        drop(watch);
    }

    #[test]
    fn a_client_that_goes_away_closes_its_builds_context_fetch() {
        use super::super::buildfetch::hostile::{self, Stall};
        for stall in [Stall::Body, Stall::Trickle] {
            let s = hostile::serve(stall, 0);
            let (server, client) = UnixStream::pair().unwrap();
            let cancel = Cancel::default();
            let watch = ClientWatch::start(&server, cancel.clone(), None).unwrap();
            let outer = private_dir(&std::env::temp_dir(), "kiri-linger-context").unwrap();
            let url = format!("http://127.0.0.1:{}/r/ctx.tar", s.port);
            let c2 = cancel.clone();
            let fetch = std::thread::spawn(move || {
                let mut sink = Vec::new();
                super::super::buildfetch::get_bounded(
                    &url,
                    &mut sink,
                    64 << 20,
                    std::time::Duration::from_secs(30),
                    std::time::Duration::from_secs(10),
                    &c2,
                )
            });
            s.stalling();
            let gone = Instant::now();
            drop(client);
            let what = format!("URL context stalled at {stall:?}");
            let end = s.ended().unwrap_or_else(|| panic!("{what}: the fetch's connection was still open after the client went"));
            let after = end.at.saturating_duration_since(gone);
            assert!(end.reset, "{what}: the engine's end of the connection was left half open");
            assert!(after < std::time::Duration::from_secs(1), "{what}: closed {after:?} after the client went");
            let r = fetch.join().unwrap();
            assert!(r.as_ref().is_err_and(|e| e.to_string().ends_with("context canceled")), "{what}: {r:?}");
            drop(watch);
            let _ = std::fs::remove_dir_all(&outer);
        }
    }

    #[test]
    fn a_tag_with_a_digest_is_refused_as_moby_does() {
        let body = format!(r#"{{"context":"/","tags":["x@sha256:{}"]}}"#, "0".repeat(64));
        match parse(body.as_bytes()) {
            Err(Error::BadRequest(m)) => assert_eq!(m, "build tag cannot contain a digest"),
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("taken"),
        }
    }

    #[test]
    fn an_entitlement_is_granted_only_when_the_engine_allows_it() {
        let asked = |e: &[&str]| e.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let engine = asked(&["network.host"]);
        assert_eq!(granted(&asked(&["network.host"]), &engine).unwrap().len(), 1);
        let e = granted(&asked(&["security.insecure"]), &engine).unwrap_err();
        assert!(format!("{e:?}").contains("granting entitlement security.insecure is not allowed by build daemon configuration"), "{e:?}");
        let engine = asked(&["network.host", "security.insecure"]);
        assert!(granted(&asked(&["security.insecure"]), &engine).unwrap().contains("security.insecure"));
        assert!(granted(&[], &engine).unwrap().is_empty());
    }

    #[test]
    fn context_binds_are_live_only_where_hard_links_are_protected() {
        assert!(hard_links_protected(Some("1\n")));
        if cfg!(target_os = "linux") {
            assert!(!hard_links_protected(Some("0\n")));
            assert!(!hard_links_protected(None), "not known: the safe side");
        }
    }

    #[test]
    fn an_image_is_found_by_id_short_id_or_name() {
        let a = format!("sha256:{}", "a".repeat(64));
        let b = format!("sha256:5ecd{}", "b".repeat(60));
        let ids = [a.as_str(), b.as_str()];
        assert_eq!(resolve_id(&b, &ids, None).as_deref(), Some(b.as_str()));
        assert_eq!(resolve_id("5ecd", &ids, None).as_deref(), Some(b.as_str()));
        assert_eq!(resolve_id("sha256:aaaa", &ids, None).as_deref(), Some(a.as_str()));
        assert_eq!(resolve_id("hello:native", &ids, Some(&b)).as_deref(), Some(b.as_str()));
        assert_eq!(resolve_id("gone:1", &ids, None), None);
        assert_eq!(resolve_id("hello:native", &ids, Some("sha256:other")), None);
    }

    #[test]
    fn the_builder_is_chosen_by_flag_then_environment_then_setting() {
        let unused = || panic!("the setting is not read when something else decided");
        assert!(choose(Some(true), Some("0"), unused));
        assert!(!choose(Some(false), Some("1"), unused));
        assert!(!choose(Some(false), None, unused));
        assert!(!choose(None, Some("0"), unused));
        assert!(!choose(None, Some("off"), unused));
        assert!(choose(None, Some("1"), unused));
        assert!(choose(None, None, || true));
        assert!(!choose(None, None, || false));
        assert_eq!(asked(br#"{"context":"/w","builder":"kiri"}"#), Some(true));
        assert_eq!(asked(br#"{"context":"/w","builder":"forge"}"#), Some(true));
        assert_eq!(asked(br#"{"context":"/w","builder":"buildkit"}"#), Some(false));
        assert_eq!(asked(br#"{"context":"/w"}"#), None, "an older kiri build asks nothing");
        assert_eq!(asked(br#"{"context":"/w","builder":"other"}"#), None);
        assert_eq!(asked(b"not json"), None);
    }

    #[test]
    fn reads_the_ask() {
        let a = parse(br#"{"context":"/w/app","dockerfile":"sub/Dockerfile.dev","tags":["app"],"build_args":{"A":"1"},"labels":{"l":"v"},"target":"t","no_cache":true}"#).unwrap();
        assert_eq!(a.context, PathBuf::from("/w/app"));
        assert_eq!(a.dockerfile_name, "Dockerfile.dev");
        assert_eq!(a.tags, ["docker.io/library/app:latest"]);
        assert_eq!(a.build_args["A"], "1");
        assert_eq!(a.labels["l"], "v");
        assert_eq!(a.target, "t");
        assert!(a.no_cache);
        let f = parse(br#"{"context":"/w","no_cache_filter":["a","B"]}"#).unwrap();
        assert_eq!(f.no_cache_filter, ["a", "B"]);
        assert!(parse(br#"{"context":"rel"}"#).is_err());
        let _ = (&a.dockerfile, &a.dockerfile_text, &a.platform, a.rewrite_timestamp, &a.exporter_epoch, a.timing, &a.secrets);
    }

    #[test]
    fn reads_the_build_wide_run_options() {
        let a = parse(br#"{"context":"/w","network":"host","allow":["network.host"],"shm_size":134217728,"ulimits":[{"name":"nofile","soft":1062,"hard":-1}]}"#).unwrap();
        assert_eq!(a.network, Network::Host);
        assert!(a.entitlements.contains("network.host"));
        assert_eq!(a.shm_size, 134_217_728);
        assert_eq!(a.ulimits, [Ulimit { name: "nofile".into(), soft: 1062, hard: -1 }]);
        assert_eq!(parse(br#"{"context":"/w","network":"none"}"#).unwrap().network, Network::None);
        assert_eq!(parse(br#"{"context":"/w"}"#).unwrap().network, Network::Default);
        assert!(parse(br#"{"context":"/w","network":"bridge"}"#).is_err());
        assert!(parse(br#"{"context":"/w","ulimits":[{"name":"nofile"}]}"#).is_err());
        let a = parse(br#"{"context":"/w","build_contexts":{"s":{"url":"http://h/s.tar"}}}"#).unwrap();
        assert_eq!(a.named_contexts["s"], NamedContext::Url("http://h/s.tar".into()));
        assert!(parse(br#"{"context":"/w","build_contexts":{"s":{"url":"file:///etc"}}}"#).is_err());
    }

    #[test]
    fn a_git_address_as_a_context_goes_to_buildkit() {
        let gits = [
            "https://example.invalid/o/r.git",
            "http://example.invalid/o/r.git#main",
            "https://example.invalid/o/r.git#v1.0:sub/dir",
            "https://example.invalid/o/r.git?ref=main&subdir=sub",
            "http://h:8999/repo.git?tag=v0.0.2#refs/tags/v0.0.2",
            "http://h/repo.git?invalid=1",
            "git@example.invalid:o/r.git",
            "ssh://git@example.invalid/o/r.git",
            "git://example.invalid/o/r.git",
            "github.com/o/r",
        ];
        for u in gits {
            for args in [json!({}), json!({"SOURCE_DATE_EPOCH": "context"})] {
                let body = json!({"context": "/", "context_url": u, "build_args": args}).to_string();
                assert_eq!(git_fallback(body.as_bytes()), Some("a remote context"), "{u}");
            }
            let body = json!({"context": "/w", "build_contexts": {"n": {"url": u}}}).to_string();
            assert_eq!(git_fallback(body.as_bytes()), Some("--build-context"), "{u}");
            assert!(parse(body.as_bytes()).is_err(), "never a URL to download: {u}");
        }
        for u in ["http://h/ctx.tar", "https://h/Dockerfile"] {
            let body = json!({"context": "/", "context_url": u, "build_contexts": {"n": {"url": u}}}).to_string();
            assert_eq!(git_fallback(body.as_bytes()), None, "{u}");
        }
    }

    #[test]
    fn the_sweep_removes_everything_a_killed_build_left() {
        let base = std::env::temp_dir().join(format!("kiri-sweep-all-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (mine, other, outside) = (base.join("a/build"), base.join("b/build"), base.join("outside"));
        for d in [mine.join("tmp"), mine.join("ephemeral"), mine.join("binds"), other.join("tmp"), outside.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(outside.join("keep"), b"x").unwrap();
        let eph_left = private_dir(&mine.join("ephemeral"), "eph").unwrap();
        std::fs::write(eph_left.join("deadbeef.tar"), b"tar").unwrap();
        let bodies = private_dir(&mine.join("tmp"), "kiri-build-bodies").unwrap();
        let mut deep = bodies.clone();
        for _ in 0..50 {
            deep = deep.join("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("body"), b"b").unwrap();
        std::fs::write(mine.join("tmp/kiri-epoch-download-0123"), vec![0u8; 4096]).unwrap();
        std::fs::write(mine.join("tmp/kiri-layer-spool-77"), b"spool").unwrap();
        std::os::unix::fs::symlink(&outside, mine.join("tmp/kiri-link")).unwrap();
        std::os::unix::fs::symlink(&outside, bodies.join("link")).unwrap();
        let url = private_dir(&mine.join("tmp"), "kiri-url-context").unwrap();
        std::fs::write(url.join("Dockerfile"), b"FROM scratch\n").unwrap();
        let bind = mine.join("binds/bind-00aa11bb22cc");
        std::fs::create_dir(&bind).unwrap();
        std::fs::write(mine.join("binds/bind-file0011"), b"").unwrap();
        #[cfg(target_os = "linux")]
        // SAFETY: plain calls with NUL-terminated paths.
        let mounted = unsafe { libc::geteuid() } == 0 && {
            let (from, to) = (std::ffi::CString::new(outside.to_str().unwrap()).unwrap(), std::ffi::CString::new(bind.to_str().unwrap()).unwrap());
            unsafe { libc::mount(from.as_ptr(), to.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()) == 0 }
        };
        #[cfg(not(target_os = "linux"))]
        let mounted = false;
        let theirs = private_dir(&other.join("tmp"), "kiri-build-bodies").unwrap();
        sweep_build_folders(&mine);
        let left: Vec<_> = std::fs::read_dir(mine.join("tmp"))
            .unwrap()
            .chain(std::fs::read_dir(mine.join("ephemeral")).unwrap())
            .chain(std::fs::read_dir(mine.join("binds")).unwrap())
            .flatten()
            .map(|e| e.path())
            .collect();
        assert!(left.is_empty(), "left behind: {left:?} (bind mounted: {mounted})");
        assert_eq!(std::fs::read(outside.join("keep")).unwrap(), b"x", "a link or a bind was followed");
        assert!(theirs.exists(), "another engine's folder was swept");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn url_contexts_live_in_the_engines_folder_and_the_sweep_touches_no_other() {
        let base = std::env::temp_dir().join(format!("kiri-sweep-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (mine, other) = (base.join("engine-a/tmp"), base.join("engine-b/tmp"));
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let live = private_dir(&other, "kiri-url-context").unwrap();
        let left = private_dir(&mine, "kiri-url-context").unwrap();
        assert!(left.starts_with(&mine), "{}", left.display());
        sweep_build_folders(mine.parent().unwrap());
        assert!(!left.exists(), "this engine's leftover is swept");
        assert!(live.exists(), "another engine's live context was removed");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn live_worker_builds_from_scratch_caches_and_prunes() {
        use std::io::Read as _;
        let _env_guard = crate::forge_mgr::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fallback_bin = Path::new("/private/tmp/kiri-target-forge-bin/release/kiri-forge");
        let forge_bin = match std::env::var("KIRI_FORGE_BIN").ok().filter(|s| !s.is_empty()) {
            Some(p) if Path::new(&p).is_file() => PathBuf::from(p),
            _ if fallback_bin.is_file() => fallback_bin.to_path_buf(),
            _ => return,
        };
        let base = std::env::temp_dir().canonicalize().unwrap_or_else(|_| std::env::temp_dir()).join(format!(
            "kiri-live-forge-e2e-{}",
            super::super::engine::random_hex(8)
        ));
        let state_dir = base.join("state");
        let engine_root = base.join("engine");
        let ctx = base.join("ctx");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&ctx).unwrap();
        std::fs::write(ctx.join("stage.txt"), b"intermediate stage bytes\n").unwrap();
        std::fs::write(ctx.join("hello.txt"), b"hello from standalone kiri-forge!\n").unwrap();
        std::fs::write(
            ctx.join("Dockerfile"),
            b"FROM scratch AS stage1\nCOPY stage.txt /stage.txt\nFROM scratch\nCOPY --from=stage1 /stage.txt /from_stage1.txt\nCOPY hello.txt /hello.txt\nLABEL org.example.test=ok\n",
        )
        .unwrap();

        let prev_bin = std::env::var_os("KIRI_FORGE_BIN");
        // SAFETY: serialized under TEST_ENV_LOCK without touching HOME.
        unsafe {
            std::env::set_var("KIRI_FORGE_BIN", &forge_bin);
        }

        let engine = super::super::engine::boot_without_vm(&engine_root);

        let do_build = || -> String {
            let body = serde_json::to_vec(&json!({
                "context": ctx,
                "builder": "forge",
                "tags": ["forge-e2e:1"],
            }))
            .unwrap();
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let eng = Arc::clone(&engine);
            let st = state_dir.clone();
            let t = std::thread::spawn(move || {
                build_on_thread_in(&body, &st, &eng, &mut server).unwrap();
            });
            let mut raw = String::new();
            client.read_to_string(&mut raw).unwrap();
            t.join().unwrap();
            raw
        };

        let first = do_build();
        assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
        assert!(first.contains("\"aux\":{\"ID\":\"sha256:"), "{first}");
        let second = do_build();
        assert!(second.contains("CACHED"), "{second}");

        let img = engine.store.find("forge-e2e:1").unwrap().expect("built image recorded in store");
        assert_eq!(img.layers.len(), 2);
        let layer_path = engine.store.blob_path(&img.layers[1].digest).unwrap();
        let mut archive = tar::Archive::new(std::fs::File::open(layer_path).unwrap());
        let mut saw_hello = false;
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.path_bytes().as_ref() == b"hello.txt" {
                let mut content = Vec::new();
                entry.read_to_end(&mut content).unwrap();
                assert_eq!(content, b"hello from standalone kiri-forge!\n");
                saw_hello = true;
            }
        }
        assert!(saw_hello, "hello.txt missing from COPY layer tar");

        // Verify GET /kiri/build-path?image=forge-e2e:1 reports `native\n`.
        let (mut pc, mut ps) = UnixStream::pair().unwrap();
        let path_req = Request::internal("GET", "/kiri/build-path", &[("image", "forge-e2e:1")], Vec::new());
        get_path_in(&path_req, &engine, &state_dir.join("build"), &mut ps).unwrap();
        drop(ps);
        let mut path_resp = String::new();
        pc.read_to_string(&mut path_resp).unwrap();
        assert!(path_resp.ends_with("\r\n\r\nnative\n"), "{path_resp}");

        // Verify step-cache records & prune over RPC (`buildcache::WorkerSteps`).
        // Stage 1's COPY layer is not in `forge-e2e:1`'s final manifest, so it is
        // unshared (`Shared == false`) and pruning reclaims its blob bytes!
        let steps = super::super::buildcache::WorkerSteps { state_dir: state_dir.clone() };
        let caches = super::super::buildcache::Caches { steps: &steps, store: &engine.store, mounts: None };
        let rows = super::super::buildcache::rows(&caches);
        assert_eq!(rows.len(), 3, "expected 3 cached COPY steps: {rows:?}");
        assert!(rows.iter().any(|r| r["Shared"] == false && r["Size"].as_u64().unwrap_or(0) > 0), "{rows:?}");
        let (deleted, reclaimed) = super::super::buildcache::prune(
            &caches,
            &super::super::buildcache::Selection { all: true, ..Default::default() },
        );
        assert_eq!(deleted.len(), 3, "expected cache prune to delete all 3 step records");
        assert!(reclaimed > 0, "expected cache prune to reclaim unshared stage1 layer bytes");

        // Real-worker check for `RUN printf CACHED` (#5): connect to the live kiri-forge worker
        // and answer its `run_step` RPC with unterminated `CACHED` stdout ("Q0FDSEVE") so the
        // real worker binary runs Plain::flush and emits `#N CACHED` right before `#N DONE ...`.
        std::fs::write(
            ctx.join("Dockerfile.cached_stdout"),
            b"FROM scratch\nCOPY hello.txt /hello.txt\nRUN printf CACHED\n",
        )
        .unwrap();
        let real_worker = forge_mgr::connect_worker(&state_dir).unwrap();
        let (kiri_sock, proxy_kiri_sock) = UnixStream::pair().unwrap();
        let worker_tx = Arc::new(Mutex::new(real_worker.try_clone().unwrap()));
        let proxy_kiri_r = proxy_kiri_sock.try_clone().unwrap();
        let worker_tx_fwd = Arc::clone(&worker_tx);
        let fwd_to_worker = std::thread::spawn(move || {
            while let Ok(Some((frame, fds))) = forge_rpc::recv_frame(&proxy_kiri_r) {
                let raw: Vec<_> = fds.iter().map(|f| f.as_raw_fd()).collect();
                let g = worker_tx_fwd.lock().unwrap_or_else(|e| e.into_inner());
                let _ = forge_rpc::send_frame(&g, &frame, &raw);
            }
        });
        let fwd_to_kiri = std::thread::spawn(move || {
            while let Ok(Some((frame, fds))) = forge_rpc::recv_frame(&real_worker) {
                if frame.get("run_step").is_some()
                    && let Some(req_id) = frame["id"].as_u64()
                {
                    let g = worker_tx.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = forge_rpc::send_frame(
                        &g,
                        &json!({"step_output": req_id, "stream": "stdout", "data_b64": "Q0FDSEVE"}),
                        &[],
                    );
                    let _ = forge_rpc::send_frame(
                        &g,
                        &json!({"id": req_id, "ok": {"exit_code": 0, "changes": "kiri-step:proxy", "failure": Value::Null}}),
                        &[],
                    );
                    continue;
                }
                if let Some(take) = frame.get("take_step_layer")
                    && let Some(req_id) = frame["id"].as_u64()
                {
                    let layer = take["lower"].as_array().and_then(|a| a.last()).cloned().unwrap_or(Value::Null);
                    let g = worker_tx.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = forge_rpc::send_frame(
                        &g,
                        &json!({"id": req_id, "ok": {"layer": layer, "folder_times": []}}),
                        &[],
                    );
                    continue;
                }
                let raw: Vec<_> = fds.iter().map(|f| f.as_raw_fd()).collect();
                let _ = forge_rpc::send_frame(&proxy_kiri_sock, &frame, &raw);
            }
        });

        let cached_out_ask = parse(
            &serde_json::to_vec(&json!({
                "context": ctx,
                "dockerfile": "Dockerfile.cached_stdout",
                "tags": ["forge-cached-stdout:1"],
            }))
            .unwrap(),
        )
        .unwrap();
        let mut ports = Ports::new(Arc::clone(&engine));
        ports.state_dir = Some(state_dir.clone());
        let (cr, _cw) = UnixStream::pair().unwrap();
        let (mut hw, _hr) = UnixStream::pair().unwrap();
        let mut hout = Lines { w: &mut hw, broken: true };
        match run_on_worker(&cached_out_ask, &state_dir, None, None, &ports, kiri_sock, cr, &mut hout) {
            Ok(Done::Built(_)) => {}
            other => panic!("expected Built from live worker printf CACHED run, got {}", match other {
                Ok(Done::Fallback(r)) => format!("Fallback({r})"),
                Err(f) => format!("Err({})", f.message),
                _ => unreachable!(),
            }),
        }
        fwd_to_kiri.join().unwrap();
        fwd_to_worker.join().unwrap();

        let build_hist = state_dir.join("build");
        let rec = list_builds_in(&build_hist)
            .into_iter()
            .find(|b| b["name"] == "forge-cached-stdout:1")
            .expect("persisted forge-cached-stdout build");
        assert_eq!(rec["cached"], 0, "unterminated stdout 'CACHED' counted as cached: {rec:?}");
        let rec_id = rec["id"].as_str().unwrap();
        let detail = build_detail_in(&build_hist, rec_id).unwrap();
        let run_step = detail["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"].as_str().is_some_and(|n| n.contains("printf CACHED")))
            .unwrap_or_else(|| panic!("missing RUN printf CACHED step in {detail:?}"));
        assert_eq!(run_step["cached"], false, "{run_step:?}");
        assert_eq!(run_step["log"], "CACHED\n", "{run_step:?}");
        let _ = remove_build_in(&build_hist, rec_id);

        forge_mgr::shutdown_worker_in(&state_dir);
        drop(engine);
        // SAFETY: restoring test env var under TEST_ENV_LOCK.
        unsafe {
            match prev_bin {
                Some(v) => std::env::set_var("KIRI_FORGE_BIN", v),
                None => std::env::remove_var("KIRI_FORGE_BIN"),
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn not_installed_respects_no_auto_install_and_returns_fallback() {
        let _env_guard = crate::forge_mgr::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_bin = std::env::var_os("KIRI_FORGE_BIN");
        let prev_no = std::env::var_os("KIRI_FORGE_NO_AUTO_INSTALL");
        let base = std::env::temp_dir().join(format!(
            "kiri-no-autoinstall-{}",
            super::super::engine::random_hex(6)
        ));
        std::fs::create_dir_all(&base).unwrap();
        // SAFETY: serialized under TEST_ENV_LOCK.
        unsafe {
            std::env::set_var("KIRI_FORGE_BIN", base.join("missing-kiri-forge"));
            std::env::set_var("KIRI_FORGE_NO_AUTO_INSTALL", "1");
        }
        let Err(Ok(v)) = connect_or_auto_install(&base, Some(true)) else {
            panic!("expected fallback JSON when kiri-forge is missing and auto-install disabled");
        };
        assert_eq!(
            v["fallback"].as_str(),
            Some("kiri-forge is not installed (run `kiri builder update` to download it)")
        );
        unsafe {
            match prev_bin {
                Some(v) => std::env::set_var("KIRI_FORGE_BIN", v),
                None => std::env::remove_var("KIRI_FORGE_BIN"),
            }
            match prev_no {
                Some(v) => std::env::set_var("KIRI_FORGE_NO_AUTO_INSTALL", v),
                None => std::env::remove_var("KIRI_FORGE_NO_AUTO_INSTALL"),
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn worker_build_request_advertises_ephemeral_layer_files() {
        let base = std::env::temp_dir().join(format!(
            "kiri-op-req-{}",
            super::super::engine::random_hex(6)
        ));
        let state_dir = base.join("state");
        let engine_root = base.join("engine");
        std::fs::create_dir_all(&state_dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&engine_root);
        let mut ports = Ports::new(engine);
        ports.state_dir = Some(state_dir.clone());

        let ask = parse(br#"{"context":"/w"}"#).unwrap();
        let (worker_client, worker_server) = UnixStream::pair().unwrap();
        let (cancel_r, _cancel_w) = UnixStream::pair().unwrap();
        let (mut http_w, _http_r) = UnixStream::pair().unwrap();
        let mut out = Lines { w: &mut http_w, broken: true };
        let want_id = format!("sha256:{}", "cd".repeat(32));
        let reply_id = want_id.clone();

        let peer = std::thread::spawn(move || {
            let (frame, fds) = forge_rpc::recv_frame(&worker_server).unwrap().unwrap();
            assert_eq!(fds.len(), 1);
            assert_eq!(frame["op"].as_str(), Some("build"));
            assert_eq!(frame["ephemeral_layer_files"].as_bool(), Some(true));
            forge_rpc::send_frame(&worker_server, &json!({"done": "built", "id": reply_id}), &[]).unwrap();
        });

        let done = run_on_worker(&ask, &state_dir, None, None, &ports, worker_client, cancel_r, &mut out)
            .unwrap_or_else(|e| panic!("run_on_worker failed: {}", e.message));
        peer.join().unwrap();
        match done {
            Done::Built(id) => assert_eq!(id, want_id),
            Done::Fallback(r) => panic!("unexpected fallback {r}"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forge_build_tracks_live_progress_steps_logs_warnings_and_persists_history() {
        use std::io::Write as _;

        let base = std::env::temp_dir().join(format!(
            "kiri-forge-history-{}",
            super::super::engine::random_hex(6)
        ));
        let state_dir = base.join("state");
        let build_dir = state_dir.join("build");
        let engine_root = base.join("engine");
        std::fs::create_dir_all(&state_dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&engine_root);

        let mut w = engine.store.ingest().unwrap();
        w.write_all(b"\x1f\x8bnot really gzip").unwrap();
        let (layer_digest, layer_size) = w.finish().unwrap();
        let cfg = json!({
            "os": "linux",
            "architecture": "amd64",
            "config": {"Cmd": ["/bin/sh"]},
            "history": [{"created": "2026-12-01T00:00:00Z", "created_by": "RUN echo hi"}],
        });
        let mut cw = engine.store.ingest().unwrap();
        cw.write_all(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (cfg_digest, _) = cw.finish().unwrap();
        let image = kiri_image::archive::from_config(
            "forge-live:1".into(),
            &cfg_digest,
            &cfg,
            vec![kiri_image::Layer::new(
                layer_digest,
                layer_size,
                "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            )],
        );
        engine.store.put_image(image).unwrap();

        let mut ports = Ports::new(Arc::clone(&engine));
        ports.state_dir = Some(state_dir.clone());
        let ask = parse(br#"{"context":"/tmp/forge-live","tags":["forge-live:1"]}"#).unwrap();

        let (worker_client, worker_server) = UnixStream::pair().unwrap();
        let (cancel_r, _cancel_w) = UnixStream::pair().unwrap();
        let (wait_tx, wait_rx) = std::sync::mpsc::channel();
        let (wait_go_tx, wait_go_rx) = std::sync::mpsc::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let img_id = cfg_digest.clone();

        let peer = std::thread::spawn(move || {
            let (_frame, _fds) = forge_rpc::recv_frame(&worker_server).unwrap().unwrap();
            forge_rpc::send_frame(
                &worker_server,
                &json!({
                    "event": "stream",
                    "text": "waiting for a build slot: 4 builds running\n",
                }),
                &[],
            )
            .unwrap();
            let _ = wait_tx.send(());
            let _ = wait_go_rx.recv();
            forge_rpc::send_frame(
                &worker_server,
                &json!({
                    "event": "stream",
                    "text": "#1 [internal] load build definition from Dockerfile\n#2 [1/2] FROM alpine:latest\n#2 CACHED\n#3 [2/2] RUN echo hi\n#3 0.012 hi\n",
                }),
                &[],
            )
            .unwrap();
            let _ = ready_tx.send(());
            let _ = go_rx.recv();
            forge_rpc::send_frame(
                &worker_server,
                &json!({"event": "stream", "text": "#1 DONE 0.0s\n#3 DONE 0.1s\n"}),
                &[],
            )
            .unwrap();
            forge_rpc::send_frame(
                &worker_server,
                &json!({"event": "warnings", "warnings": ["FromAsCasing: use uppercase AS (line 2)"]}),
                &[],
            )
            .unwrap();
            forge_rpc::send_frame(&worker_server, &json!({"done": "built", "id": img_id}), &[]).unwrap();
        });

        let eng_clone = Arc::clone(&engine);
        let st_clone = state_dir.clone();
        let worker_handle = std::thread::spawn(move || {
            let mut ports = ports;
            ports.state_dir = Some(st_clone.clone());
            let (mut http_w, _http_r) = UnixStream::pair().unwrap();
            let mut out = Lines { w: &mut http_w, broken: true };
            run_on_worker(&ask, &st_clone, None, None, &ports, worker_client, cancel_r, &mut out)
                .unwrap_or_else(|e| panic!("run_on_worker failed: {}", e.message))
        });

        wait_rx.recv().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let live_id = loop {
            let last = list_builds_in(&build_dir);
            if let Some(found) = last.iter().find(|b| b["name"] == "forge-live:1" && b["status"] == "Running") {
                let candidate = found["id"].as_str().unwrap().to_owned();
                if let Ok(d) = build_detail_in(&build_dir, &candidate)
                    && d["waiting"] == "waiting for a build slot: 4 builds running"
                {
                    break candidate;
                }
            }
            assert!(Instant::now() < deadline, "timed out waiting for queued forge build; last list={last:?}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        wait_go_tx.send(()).unwrap();

        ready_rx.recv().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let last = list_builds_in(&build_dir);
            if let Some(found) = last.iter().find(|b| b["id"] == live_id)
                && found["steps"].as_u64() == Some(3)
                && found["status"] == "Running"
            {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for 3 live steps; last list={last:?}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        let live = build_detail_in(&build_dir, &live_id).unwrap();
        assert_eq!(live["status"], "Running");
        assert_eq!(live["builder"], crate::builds::FORGE_BUILDER);
        assert_eq!(live["source"], crate::builds::FORGE_SOURCE);
        assert!(live["waiting"].is_null(), "waiting banner should clear once step 1 begins: {live:?}");
        assert_eq!(live["done"], 1);
        assert_eq!(live["cached"], 1);
        assert_eq!(live["steps"][2]["log"], "hi\n");
        assert!(matches!(remove_build_in(&build_dir, &live_id), Err(Error::Conflict(_))));

        go_tx.send(()).unwrap();
        peer.join().unwrap();
        match worker_handle.join().unwrap() {
            Done::Built(id) => assert_eq!(id, cfg_digest),
            Done::Fallback(r) => panic!("unexpected fallback {r}"),
        }

        let after = list_builds_in(&build_dir);
        let item = after.iter().find(|b| b["id"] == live_id).expect("persisted forge build");
        assert_eq!(item["source"], crate::builds::FORGE_SOURCE);
        assert_eq!(item["status"], "Completed");
        assert_eq!(item["steps"], 3);
        assert_eq!(item["done"], 3);
        assert_eq!(item["cached"], 1);

        let detail = build_detail_in(&build_dir, &live_id).unwrap();
        assert_eq!(detail["source"], crate::builds::FORGE_SOURCE);
        assert_eq!(detail["warnings"][0]["text"], "FromAsCasing: use uppercase AS");
        assert_eq!(detail["warnings"][0]["line"], 2);

        let layers = build_layers_in(&build_dir, &eng_clone, &live_id).unwrap();
        assert_eq!(layers["source"], crate::builds::FORGE_SOURCE);
        assert_eq!(layers["status"], "Completed");
        assert_eq!(layers["image_id"], cfg_digest);
        assert!(layers["unavailable"].is_null());
        assert_eq!(layers["images"].as_array().map(Vec::len), Some(1));
        assert_eq!(layers["images"][0]["config_digest"], cfg_digest);

        remove_build_in(&build_dir, &live_id).unwrap();
        assert!(matches!(build_detail_in(&build_dir, &live_id), Err(Error::NotFound(_))));

        // Fallback builds must not leave Forge history records behind, while errors persist Failed.
        let mut fb_ports = Ports::new(Arc::clone(&eng_clone));
        fb_ports.state_dir = Some(state_dir.clone());
        let fb_ask = parse(br#"{"context":"/tmp/forge-fb","tags":["forge-fb:1"]}"#).unwrap();
        let (wc, ws) = UnixStream::pair().unwrap();
        let (cr, _cw) = UnixStream::pair().unwrap();
        let (mut hw, _hr) = UnixStream::pair().unwrap();
        let mut hout = Lines { w: &mut hw, broken: true };
        let fb_peer = std::thread::spawn(move || {
            let _ = forge_rpc::recv_frame(&ws).unwrap();
            forge_rpc::send_frame(&ws, &json!({"done": "fallback", "reason": "--add-host"}), &[]).unwrap();
        });
        assert!(matches!(run_on_worker(&fb_ask, &state_dir, None, None, &fb_ports, wc, cr, &mut hout), Ok(Done::Fallback(_))));
        fb_peer.join().unwrap();
        assert!(!list_builds_in(&build_dir).iter().any(|b| b["name"] == "forge-fb:1"));

        let err_ask = parse(br#"{"context":"/tmp/forge-err","tags":["forge-err:1"]}"#).unwrap();
        let (wc2, ws2) = UnixStream::pair().unwrap();
        let (cr2, _cw2) = UnixStream::pair().unwrap();
        let (mut hw2, _hr2) = UnixStream::pair().unwrap();
        let mut hout2 = Lines { w: &mut hw2, broken: true };
        let err_peer = std::thread::spawn(move || {
            let _ = forge_rpc::recv_frame(&ws2).unwrap();
            forge_rpc::send_frame(&ws2, &json!({"event": "stream", "text": "#1 [1/1] RUN false\n#1 ERROR: exit code 1\n"}), &[]).unwrap();
            forge_rpc::send_frame(&ws2, &json!({"done": "error", "message": "exit code 1", "source": "Dockerfile:2\n"}), &[]).unwrap();
        });
        assert!(run_on_worker(&err_ask, &state_dir, None, None, &fb_ports, wc2, cr2, &mut hout2).is_err());
        err_peer.join().unwrap();
        let err_item = list_builds_in(&build_dir).into_iter().find(|b| b["name"] == "forge-err:1").unwrap();
        assert_eq!(err_item["status"], "Failed");
        let err_detail = build_detail_in(&build_dir, err_item["id"].as_str().unwrap()).unwrap();
        assert_eq!(err_detail["error"]["step"], "[1/1] RUN false");
        assert_eq!(err_detail["error"]["source"], "Dockerfile:2\n");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forge_step_log_budget_truncates_at_utf8_boundary_live_and_persisted() {
        let base = std::env::temp_dir().join(format!(
            "kiri-forge-logcap-{}",
            super::super::engine::random_hex(6)
        ));
        let build_dir = base.join("build");
        let ask = parse(br#"{"context":"/tmp/logcap","tags":["logcap:1"]}"#).unwrap();
        let b = ActiveBuild::start(&ask, build_dir.clone());
        let id = b.id.clone();

        // Near-limit prefix (250 KiB) followed by a 16 KiB line containing 4-byte UTF-8 chars,
        // plus a second step receiving one single >256 KiB line on the first append.
        b.feed_stream("#1 [1/2] RUN chunked\n#2 [2/2] RUN huge\n");
        let chunk_250k = "a".repeat(250 * 1024);
        b.feed_stream(&format!("#1 0.001 {chunk_250k}\n"));
        let mut crossing = "b".repeat(6 * 1024 - 2);
        crossing.push('🦀');
        crossing.push_str(&"c".repeat(10 * 1024));
        b.feed_stream(&format!("#1 0.002 {crossing}\n"));

        let huge_single = format!("{}{}", "x".repeat(MAX_STEP_LOG - 1), "🦀tail");
        b.feed_stream(&format!("#2 0.001 {huge_single}\n"));

        let live = build_detail_in(&build_dir, &id).unwrap();
        let live_l1 = live["steps"][0]["log"].as_str().unwrap();
        let live_l2 = live["steps"][1]["log"].as_str().unwrap();
        assert!(live_l1.len() <= MAX_STEP_LOG, "live step 1 exceeded cap: {}", live_l1.len());
        assert!(live_l2.len() <= MAX_STEP_LOG, "live step 2 exceeded cap: {}", live_l2.len());
        assert!(!live_l1.contains('🦀') && !live_l2.contains('🦀'));
        assert!(live_l1.trim_end_matches('\n').ends_with(&"b".repeat(10)));
        assert!(live_l2.trim_end_matches('\n').ends_with(&"x".repeat(10)));

        b.finish_built("");
        let persisted = build_detail_in(&build_dir, &id).unwrap();
        assert_eq!(persisted["steps"][0]["log"].as_str().unwrap().len(), live_l1.len());
        assert_eq!(persisted["steps"][1]["log"].as_str().unwrap().len(), live_l2.len());
        let _ = std::fs::remove_dir_all(&base);

        // Newline-less huge stream keeps `partial` bounded and still parses subsequent `\n` lines,
        // and multi-byte chars past `rem` do not emit spurious trailing blank newlines.
        let mut rec = ForgeBuild::new("fpart01".into(), &ask, "2026-12-03T00:00:00Z".into());
        rec.feed_stream("#1 [1/2] RUN blob\n", "2026-12-03T00:00:00Z");
        rec.feed_stream(&"z".repeat(MAX_STEP_LOG * 2), "2026-12-03T00:00:00Z");
        assert!(rec.partial.len() <= MAX_STEP_LOG + 1024);
        rec.feed_stream("tail\n#2 [2/2] RUN ok\n#2 0.001 after\n", "2026-12-03T00:00:01Z");
        assert_eq!(rec.steps.len(), 2);
        assert!(rec.steps[0].log.len() <= MAX_STEP_LOG);
        assert_eq!(rec.steps[1].log, "after\n");

        let mut capped = "a".repeat(MAX_STEP_LOG - 2);
        append_log_line(&mut capped, "🦀", MAX_STEP_LOG);
        assert_eq!(capped.len(), MAX_STEP_LOG - 2);
    }

    #[test]
    fn forge_unterminated_printf_cached_is_not_counted_as_cache_hit() {
        let ask = parse(br#"{"context":"/tmp/cached-out","tags":["cached-out:1"]}"#).unwrap();
        let mut rec = ForgeBuild::new("ftest01".into(), &ask, "2026-12-03T00:00:00Z".into());
        rec.feed_stream(
            concat!(
                "#1 [1/6] RUN printf CACHED\n",
                "#1 CACHED\n",
                "#1 DONE 0.1s\n",
                "#2 [2/6] RUN sh -c 'echo hi; printf CACHED'\n",
                "#2 0.010 hi\n",
                "#2 CACHED\n",
                "#2 DONE 0.1s\n",
                "#3 [3/6] FROM alpine:latest\n",
                "#3 CACHED\n",
                "#4 [4/6] RUN sh -c 'printf CACHED; exit 1'\n",
                "#4 CACHED\n",
                "#4 ERROR: exit code 1\n",
                "#5 [5/6] RUN printf 'ERROR: nope'\n",
                "#5 ERROR: nope\n",
                "#5 DONE 0.1s\n",
                "#6 [6/6] RUN sh -c 'printf \"DONE 0.0s\"; exit 1'\n",
                "#6 DONE 0.0s\n",
                "#6 ERROR: exit code 1\n",
            ),
            "2026-12-03T00:00:01Z",
        );

        assert_eq!(rec.counts(), (6, 6, 1));
        assert!(!rec.steps[0].cached);
        assert_eq!(rec.steps[0].log, "CACHED\n");
        assert!(!rec.steps[1].cached);
        assert_eq!(rec.steps[1].log, "hi\nCACHED\n");
        assert!(rec.steps[2].cached);
        assert_eq!(rec.steps[2].log, "");
        assert!(!rec.steps[3].cached);
        assert_eq!(rec.steps[3].log, "CACHED\n");
        assert_eq!(rec.steps[3].error.as_deref(), Some("exit code 1"));
        assert_eq!(rec.steps[4].error, None);
        assert_eq!(rec.steps[4].log, "ERROR: nope\n");
        assert_eq!(rec.steps[5].error.as_deref(), Some("exit code 1"));
        assert_eq!(rec.steps[5].log, "DONE 0.0s\n");
    }

    #[test]
    fn forge_history_index_reads_summaries_without_step_logs_and_keeps_running_builds() {
        let base = std::env::temp_dir().join(format!(
            "kiri-forge-index-{}",
            super::super::engine::random_hex(6)
        ));
        let build_dir = base.join("build");
        let ask = parse(br#"{"context":"/tmp/hist","tags":["hist:1"]}"#).unwrap();

        let mut latest_id = String::new();
        for i in 0..=MAX_HISTORY + 4 {
            let id = format!("fhist{i:04}");
            let mut rec = ForgeBuild::new(id.clone(), &ask, format!("2026-12-03T00:{:02}:{:02}Z", i / 60, i % 60));
            rec.name = format!("hist-{i:04}");
            rec.status = "Completed".to_owned();
            rec.completed = Some(rec.started.clone());
            rec.steps.push(ForgeStep {
                vertex: 1,
                saw_timed_log: false,
                terminal_raw: None,
                name: "RUN big".into(),
                started: Some(rec.started.clone()),
                completed: Some(rec.started.clone()),
                cached: false,
                error: None,
                log: "big log line\n".into(),
            });
            save_history(&build_dir, &rec).unwrap();
            latest_id = id;
        }

        // Corrupt the full per-build JSON for the newest entry after _index.json was updated:
        // list_builds_in must read _index.json cleanly without reading any `<id>.json` step logs.
        std::fs::write(history_file(&build_dir, &latest_id).unwrap(), b"{not json").unwrap();
        assert!(build_detail_in(&build_dir, &latest_id).is_err());

        // Start a running build whose `started` is older than all 200 completed records.
        let running = ActiveBuild::start(&ask, build_dir.clone());
        let running_id = running.id.clone();
        {
            let mut st = BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(r) = st.active.get_mut(&running_id) {
                r.started = "2020-01-01T00:00:00Z".to_owned();
            }
        }

        let listed = list_builds_in(&build_dir);
        assert!(listed.iter().any(|b| b["id"] == latest_id));
        assert!(
            listed.iter().any(|b| b["id"] == running_id && b["status"] == "Running"),
            "older running build dropped by MAX_HISTORY truncation"
        );
        // Whichever they are: a build another test ends just now is listed too, in one's place.
        assert_eq!(listed.iter().filter(|b| b["status"] != "Running").count(), MAX_HISTORY);

        running.discard();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forge_list_snapshot_keeps_build_completing_between_active_and_disk_reads() {
        let base = std::env::temp_dir().join(format!(
            "kiri-forge-snap-{}",
            super::super::engine::random_hex(6)
        ));
        let build_dir = base.join("build");
        let ask = parse(br#"{"context":"/tmp/snap","tags":["snap:1"]}"#).unwrap();

        let b = ActiveBuild::start(&ask, build_dir.clone());
        let id = b.id.clone();
        b.feed_stream("#1 [1/1] FROM scratch\n");

        let mut b_opt = Some(b);
        let listed = list_builds_with_before_disk_hook(&build_dir, || {
            b_opt.take().unwrap().finish_built("");
        });
        let found = listed.iter().find(|x| x["id"] == id).expect("build missing across completion snapshot");
        assert_eq!(found["status"], "Completed");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forge_active_lock_is_released_before_history_disk_io() {
        let base = std::env::temp_dir().join(format!(
            "kiri-forge-lock-{}",
            super::super::engine::random_hex(6)
        ));
        let build_dir = base.join("build");
        let ask1 = parse(br#"{"context":"/tmp/l1","tags":["lock1:1"]}"#).unwrap();
        let ask2 = parse(br#"{"context":"/tmp/l2","tags":["lock2:1"]}"#).unwrap();

        let b_fin = ActiveBuild::start(&ask1, build_dir.clone());
        let b_fin_id = b_fin.id.clone();
        let b_live = ActiveBuild::start(&ask2, build_dir.clone());
        let b_live_id = b_live.id.clone();

        // Hold HISTORY_IO_LOCK on this thread so `save_history` waits for us after releasing BUILD_TRACKER.
        let io_guard = HISTORY_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let finisher = std::thread::spawn(move || {
            b_fin.finish_built("");
        });

        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let in_persisting = {
                let st = BUILD_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
                !st.active.contains_key(&b_fin_id) && st.persisting.contains_key(&b_fin_id)
            };
            if in_persisting {
                break;
            }
            assert!(Instant::now() < deadline, "finisher never released BUILD_TRACKER before disk I/O");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        // Concurrent stream feed, detail lookup, and listing must not block while `b_fin` waits on disk I/O.
        b_live.feed_stream("#1 [1/1] RUN echo fast\n#1 0.001 fast\n");
        let d_live = build_detail_in(&build_dir, &b_live_id).unwrap();
        assert_eq!(d_live["steps"][0]["log"], "fast\n");
        let d_fin = build_detail_in(&build_dir, &b_fin_id).unwrap();
        assert_eq!(d_fin["status"], "Completed");
        assert!(list_builds_in(&build_dir).iter().any(|b| b["id"] == b_fin_id));

        drop(io_guard);
        finisher.join().unwrap();
        b_live.discard();
        assert_eq!(build_detail_in(&build_dir, &b_fin_id).unwrap()["status"], "Completed");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forge_persistence_failure_logs_retains_fallback_and_reports_unavailable_image() {
        let base = std::env::temp_dir().join(format!(
            "kiri-forge-failio-{}",
            super::super::engine::random_hex(6)
        ));
        let build_dir = base.join("build");
        let engine_root = base.join("engine");
        std::fs::create_dir_all(&build_dir).unwrap();
        // Blocking `build/history` with a regular file makes persistence fail deterministically on any uid.
        std::fs::write(build_dir.join("history"), b"not a directory").unwrap();
        let engine = super::super::engine::boot_without_vm(&engine_root);

        let ask_ok = parse(br#"{"context":"/tmp/fok","tags":["failio-ok:1"]}"#).unwrap();
        let b_ok = ActiveBuild::start(&ask_ok, build_dir.clone());
        let id_ok = b_ok.id.clone();
        let missing_img = format!("sha256:{}", "ab".repeat(32));
        assert!(b_ok.finish_built_result(&missing_img).is_err());

        let ask_err = parse(br#"{"context":"/tmp/ferr","tags":["failio-err:1"]}"#).unwrap();
        let b_err = ActiveBuild::start(&ask_err, build_dir.clone());
        let id_err = b_err.id.clone();
        assert!(b_err.finish_failed_result("boom", "Dockerfile:1").is_err());

        let listed = list_builds_in(&build_dir);
        assert!(listed.iter().any(|b| b["id"] == id_ok && b["status"] == "Completed"));
        assert!(listed.iter().any(|b| b["id"] == id_err && b["status"] == "Failed"));
        assert_eq!(build_detail_in(&build_dir, &id_err).unwrap()["error"]["message"], "boom");

        let layers = build_layers_in(&build_dir, &engine, &id_ok).unwrap();
        assert_eq!(layers["status"], "Completed");
        assert_eq!(layers["image_id"], missing_img);
        assert_eq!(layers["images"].as_array().map(Vec::len), Some(0));
        assert!(
            layers["unavailable"]
                .as_str()
                .is_some_and(|s| s.contains("no longer in Kiri's local store")),
            "{layers:?}"
        );

        remove_build_in(&build_dir, &id_ok).unwrap();
        remove_build_in(&build_dir, &id_err).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forge_history_index_file_cannot_collide_with_build_id_endpoints() {
        let base = std::env::temp_dir().join(format!(
            "kiri-forge-idxcol-{}",
            super::super::engine::random_hex(6)
        ));
        let build_dir = base.join("build");
        let engine_root = base.join("engine");
        let engine = super::super::engine::boot_without_vm(&engine_root);
        let ask = parse(br#"{"context":"/tmp/idxcol","tags":["idxcol:1"]}"#).unwrap();

        let b = ActiveBuild::start(&ask, build_dir.clone());
        let id = b.id.clone();
        b.feed_stream("#1 [1/1] FROM scratch\n#1 DONE 0.1s\n");
        b.finish_built("");

        let hdir = history_dir(&build_dir);
        let idx_path = hdir.join("_index.json");
        assert!(idx_path.is_file(), "_index.json should exist");
        assert!(!hdir.join("index.json").exists(), "legacy index.json must not be created");
        assert!(!valid_build_id("_index"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&hdir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "history dir should be 0o700, got {mode:o}");
        }

        // Write a stray non-build-id JSON file; scan_history_summaries must skip both it and _index.json.
        std::fs::write(hdir.join("not_a_build.json"), b"{\"corrupt\":true}").unwrap();
        let scanned = scan_history_summaries(&build_dir);
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].id, id);

        let before_index = std::fs::read(&idx_path).unwrap();

        assert!(matches!(build_detail_in(&build_dir, "index"), Err(Error::NotFound(_))));
        assert!(matches!(build_layers_in(&build_dir, &engine, "index"), Err(Error::NotFound(_))));
        assert!(matches!(remove_build_in(&build_dir, "index"), Err(Error::NotFound(_))));

        let after_index = std::fs::read(&idx_path).unwrap();
        assert_eq!(before_index, after_index, "_index.json must not be deleted or modified");
        assert!(list_builds_in(&build_dir).iter().any(|x| x["id"] == id));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forge_build_caps_total_logs_steps_and_warnings() {
        let ask = parse(br#"{"context":"/tmp/caps","tags":["caps:1"]}"#).unwrap();

        // Step cap and warning cap.
        let mut rec = ForgeBuild::new("fcaps01".into(), &ask, "2026-12-03T00:00:00Z".into());
        for i in 1..=(MAX_BUILD_STEPS + 50) {
            rec.feed_stream(&format!("#{i} [{i}/{}] RUN step\n", MAX_BUILD_STEPS + 50), "2026-12-03T00:00:01Z");
        }
        assert_eq!(rec.steps.len(), MAX_BUILD_STEPS);

        let many_warnings: Vec<Value> = (0..(MAX_BUILD_WARNINGS + 40))
            .map(|i| json!(format!("warning {i} (line {i})")))
            .collect();
        rec.feed_warnings(&many_warnings);
        assert_eq!(rec.warnings.len(), MAX_BUILD_WARNINGS);

        // Total per-build log cap across many noisy steps (20 x 256 KiB = 5 MiB > 4 MiB).
        let mut noisy = ForgeBuild::new("fcaps02".into(), &ask, "2026-12-03T00:00:00Z".into());
        let big_line = "x".repeat(64 * 1024);
        for s in 1..=20 {
            noisy.feed_stream(&format!("#{s} [{s}/20] RUN loud\n"), "2026-12-03T00:00:01Z");
            for _ in 0..5 {
                noisy.feed_stream(&format!("#{s} 0.001 {big_line}\n"), "2026-12-03T00:00:01Z");
            }
        }
        let total: usize = noisy.steps.iter().map(|s| s.log.len()).sum();
        assert_eq!(total, MAX_BUILD_LOG);
        assert!(noisy.steps.iter().all(|s| s.log.len() <= MAX_STEP_LOG));
        // Later steps past the 4 MiB budget receive empty logs rather than growing unboundedly.
        assert!(noisy.steps.last().unwrap().log.is_empty());
    }
}

//! Builds: BuildKit's history of `docker build`s on Kiri, for the window's
//! Builds view, read through `docker buildx history` (ls, inspect, logs).
//!
//! Only builders whose BuildKit container already exists on Kiri's engine
//! are asked: asking any other would make buildx create one (and pull
//! moby/buildkit). Asking a stopped one starts it, which wakes the VM, so
//! the window asks only while the Builds view is open.

use std::collections::{HashMap, HashSet};
use std::io;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::flavor::{CONTEXT, Name};

#[path = "singleflight.rs"]
pub(crate) mod singleflight;

/// Kiri's BuildKit builder, a docker-container one on Kiri's context.
pub const BUILDER: Name = Name("kiri-build", "kiri-dev-build");

/// Kiri's native builder (`kiri build` / Forge), tracked by the daemon.
pub const FORGE_BUILDER: &str = "forge";
pub const FORGE_SOURCE: &str = "forge";
pub const BUILDKIT_SOURCE: &str = "buildx";

const LIST_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(30);

type ListCache = std::sync::Mutex<Option<(std::time::Instant, String, Vec<Value>)>>;

static FORGE_LIST_CACHE: ListCache = std::sync::Mutex::new(None);
static BUILDKIT_LIST_CACHE: ListCache = std::sync::Mutex::new(None);

/// Time limit for polled `docker buildx` list queries so a hung subprocess
/// cannot wedge the Builds view (#1016).
const BUILDX_POLL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Time limit for `docker buildx ls` when buildx is older than 0.32.0 and runs
/// without `--timeout`: buildx waits its own 20 s for an unresponsive builder
/// before returning the rest of the list (#1016).
const BUILDX_LS_FALLBACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(25);

/// Time limit for one-shot `docker buildx` reads (`history logs` and
/// `history inspect attachment`), which can stream larger payloads (#1016).
const BUILDX_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Arguments to `docker buildx ls`: `--timeout 5s` bounds unreachable remote
/// builders well under [`BUILDX_POLL_TIMEOUT`] (buildx's default is 20 s) (#1016).
const BUILDX_LS_ARGS: &[&str] = &["ls", "--timeout", "5s", "--format", "json"];

/// Fallback arguments when the host's buildx plugin is older than 0.32.0 and
/// does not recognize `--timeout` (#1016).
const BUILDX_LS_ARGS_NO_TIMEOUT: &[&str] = &["ls", "--format", "json"];

/// Remembered for the life of the process once `buildx ls` rejects `--timeout`
/// so later polls do not pay for a failing attempt (#1016).
static BUILDX_LS_NO_TIMEOUT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// How long a `docker buildx version` check is reused instead of spawning on
/// every poll (#1016).
const BUILDX_VERSION_TTL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

static BUILDX_VERSION: std::sync::Mutex<Option<(std::time::Instant, bool)>> =
    std::sync::Mutex::new(None);

#[cfg(unix)]
fn kiri_host() -> io::Result<String> {
    Ok(format!("unix://{}", crate::client::socket()?.display()))
}

#[cfg(windows)]
fn kiri_host() -> io::Result<String> {
    Ok(format!("npipe://{}", crate::client::pipe().replace('\\', "/")))
}

fn buildx_command(args: &[&str]) -> io::Result<Command> {
    let docker = crate::client::docker_cli().ok_or_else(|| io::Error::other("no docker CLI found (Kiri.app bundles one)"))?;
    let host = kiri_host()?;
    let mut cmd = Command::new(docker);
    // No console window flashing up from Kiri's window on Windows.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    // Clear DOCKER_CONTEXT and point DOCKER_HOST at Kiri's socket/pipe so the
    // implicit "default" builder (used by `docker compose build`) resolves to
    // Kiri's engine while named builders on Kiri's context still work.
    cmd.env_remove("DOCKER_CONTEXT").env("DOCKER_HOST", host).arg("buildx").args(args).stdin(Stdio::null());
    Ok(cmd)
}

fn buildx(args: &[&str]) -> io::Result<(String, String)> {
    run_with_timeout(buildx_command(args)?, BUILDX_POLL_TIMEOUT)
}

fn buildx_read(args: &[&str]) -> io::Result<(String, String)> {
    run_with_timeout(buildx_command(args)?, BUILDX_READ_TIMEOUT)
}

fn buildx_ls() -> io::Result<(String, String)> {
    buildx_ls_run(&BUILDX_LS_NO_TIMEOUT, |args, limit| {
        let (status, stdout, stderr) = run_with_timeout_output(buildx_command(args)?, limit)?;
        Ok((status.success(), stdout, stderr))
    })
}

fn is_unknown_timeout_flag(stderr: &str) -> bool {
    stderr.contains("unknown flag: --timeout")
}

fn buildx_error_message(stderr: &str) -> String {
    stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("buildx failed")
        .trim_start_matches("ERROR: ")
        .to_owned()
}

fn buildx_ls_run(
    no_timeout: &std::sync::atomic::AtomicBool,
    mut run: impl FnMut(&[&str], std::time::Duration) -> io::Result<(bool, String, String)>,
) -> io::Result<(String, String)> {
    let finish = |ok: bool, stdout: String, stderr: String| {
        if ok {
            Ok((stdout, stderr))
        } else {
            Err(io::Error::other(buildx_error_message(&stderr)))
        }
    };
    if no_timeout.load(std::sync::atomic::Ordering::Acquire) {
        let (ok, stdout, stderr) = run(BUILDX_LS_ARGS_NO_TIMEOUT, BUILDX_LS_FALLBACK_TIMEOUT)?;
        return finish(ok, stdout, stderr);
    }
    let (ok, stdout, stderr) = run(BUILDX_LS_ARGS, BUILDX_POLL_TIMEOUT)?;
    if ok {
        return Ok((stdout, stderr));
    }
    if is_unknown_timeout_flag(&stderr) {
        no_timeout.store(true, std::sync::atomic::Ordering::Release);
        let (ok, stdout, stderr) = run(BUILDX_LS_ARGS_NO_TIMEOUT, BUILDX_LS_FALLBACK_TIMEOUT)?;
        return finish(ok, stdout, stderr);
    }
    Err(io::Error::other(buildx_error_message(&stderr)))
}

fn run_with_timeout(cmd: Command, limit: std::time::Duration) -> io::Result<(String, String)> {
    let (status, stdout, stderr) = run_with_timeout_output(cmd, limit)?;
    if !status.success() {
        return Err(io::Error::other(buildx_error_message(&stderr)));
    }
    Ok((stdout, stderr))
}

fn run_with_timeout_output(
    mut cmd: Command,
    limit: std::time::Duration,
) -> io::Result<(std::process::ExitStatus, String, String)> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd.spawn()?;
    let read_pipe = |pipe: Option<Box<dyn io::Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(mut r) = pipe {
                let _ = r.read_to_end(&mut b);
            }
            let _ = tx.send(b);
        });
        rx
    };
    let out_rx = read_pipe(
        child
            .stdout
            .take()
            .map(|o| Box::new(o) as Box<dyn io::Read + Send>),
    );
    let err_rx = read_pipe(
        child
            .stderr
            .take()
            .map(|e| Box::new(e) as Box<dyn io::Read + Send>),
    );
    let until = std::time::Instant::now() + limit;
    let status = loop {
        match child.try_wait()? {
            Some(s) => break Some(s),
            None if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            None => {
                kill_tree(&mut child);
                break None;
            }
        }
    };
    let Some(status) = status else {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "buildx timed out"));
    };
    let grace = std::time::Duration::from_secs(5);
    let stdout =
        String::from_utf8_lossy(&out_rx.recv_timeout(grace).unwrap_or_default()).into_owned();
    let stderr =
        String::from_utf8_lossy(&err_rx.recv_timeout(grace).unwrap_or_default()).into_owned();
    Ok((status, stdout, stderr))
}

/// What `buildx` prints to stderr within `limit`, then the command and the
/// plugin it started are stopped. `history logs` on a running build follows
/// it until it ends: waiting for that left the steps unshown and, with the
/// window asking again every 2 s, a reader piling up per ask (#923).
fn buildx_stderr_for(args: &[&str], limit: std::time::Duration) -> io::Result<String> {
    stderr_for(buildx_command(args)?, limit)
}

fn stderr_for(mut cmd: Command, limit: std::time::Duration) -> io::Result<String> {
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd.spawn()?;
    let mut err = child.stderr.take().ok_or_else(|| io::Error::other("no stderr"))?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = io::Read::read_to_end(&mut err, &mut b);
        let _ = tx.send(b);
    });
    let until = std::time::Instant::now() + limit;
    while child.try_wait()?.is_none() {
        if std::time::Instant::now() >= until {
            kill_tree(&mut child);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // The tree is gone, so the pipe closes; the wait only covers a straggler.
    let b = rx.recv_timeout(std::time::Duration::from_secs(1)).unwrap_or_default();
    Ok(String::from_utf8_lossy(&b).into_owned())
}

/// Kills `child` and every process it started (its own process group; on
/// Windows, its tree): docker runs buildx as a child of its own.
pub(crate) fn kill_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pid) = i32::try_from(child.id()) {
        // SAFETY: a plain signal to the group this child leads (`process_group(0)`).
        unsafe {
            libc::killpg(pid, libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        let _ = Command::new("taskkill").args(["/F", "/T", "/PID", &child.id().to_string()]).creation_flags(0x0800_0000).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    let _ = child.kill();
}

/// [`kill_group`], then waits for `child`.
pub(crate) fn kill_tree(child: &mut std::process::Child) {
    kill_group(child);
    let _ = child.wait();
}

/// Every JSON value in `s`, whether one per line or run together.
fn values(s: &str) -> Vec<Value> {
    serde_json::Deserializer::from_str(s).into_iter::<Value>().map_while(Result::ok).collect()
}

fn endpoint_is_kiri(endpoint: Option<&str>, kiri_context: &str, kiri_host: &str) -> bool {
    let Some(ep) = endpoint.filter(|s| !s.is_empty()) else { return false };
    if ep == kiri_context || ep == "default" || ep == kiri_host {
        return true;
    }
    if kiri_host.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("npipe://")) && ep.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("npipe://")) {
        return ep.replace('\\', "/").eq_ignore_ascii_case(&kiri_host.replace('\\', "/"));
    }
    false
}

fn builders_from(
    buildx_ls: &[Value],
    containers: &Value,
    kiri_context: &str,
    kiri_host: &str,
    primary: &str,
) -> Vec<String> {
    let have: HashSet<String> = containers
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|c| {
            c["Names"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(|n| n.trim_start_matches('/').to_owned()))
        })
        .collect();
    let mut candidates: Vec<(String, bool, Vec<String>)> = Vec::new();
    for b in buildx_ls {
        if b["Driver"] != "docker-container" {
            continue;
        }
        let Some(name) = b["Name"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        let nodes: Vec<String> = b["Nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|n| endpoint_is_kiri(n["Endpoint"].as_str(), kiri_context, kiri_host))
            .filter_map(|n| n["Name"].as_str().filter(|s| !s.is_empty()))
            .filter(|node| have.contains(&format!("buildx_buildkit_{node}")))
            .map(str::to_owned)
            .collect();
        if !nodes.is_empty() {
            candidates.push((name.to_owned(), b["Current"] == true, nodes));
        }
    }
    // Prefer the primary builder, then Current, then first-seen order, so
    // aliases sharing a BuildKit node container are queried only once (#1016).
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_by_key(|&i| {
        let (ref name, current, _) = candidates[i];
        if name == primary {
            0u8
        } else if current {
            1u8
        } else {
            2u8
        }
    });
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut seen_nodes: HashSet<String> = HashSet::new();
    let mut found = Vec::new();
    for i in order {
        let (ref name, _, ref nodes) = candidates[i];
        if seen_names.contains(name) || nodes.iter().all(|n| seen_nodes.contains(n)) {
            continue;
        }
        seen_names.insert(name.clone());
        seen_nodes.extend(nodes.iter().cloned());
        found.push(name.clone());
    }
    found
}

fn buildx_version_cached(
    cache: &std::sync::Mutex<Option<(std::time::Instant, bool)>>,
    now: std::time::Instant,
    ttl: std::time::Duration,
    probe: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, available)) = *guard
            && now.saturating_duration_since(at) < ttl
        {
            return Ok(available);
        }
    }
    match probe() {
        Ok(()) => {
            *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((now, true));
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::TimedOut => Err(e),
        Err(_) => {
            *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((now, false));
            Ok(false)
        }
    }
}

/// The docker-container builders on Kiri's engine whose BuildKit container exists.
/// No buildx plugin (a distribution's plain docker CLI) means no builds yet, not an error.
fn builders() -> io::Result<Vec<String>> {
    // Without the plugin, docker reads `buildx` as an unknown command or flag.
    // Check at most once every 5 minutes instead of spawning on every poll (#1016).
    if !buildx_version_cached(
        &BUILDX_VERSION,
        std::time::Instant::now(),
        BUILDX_VERSION_TTL,
        || buildx(&["version"]).map(|_| ()),
    )? {
        return Ok(Vec::new());
    }
    let (out, _) = buildx_ls()?;
    let containers = crate::client::get_background("/containers/json?all=1")?;
    Ok(builders_from(
        &values(&out),
        &containers,
        CONTEXT.get(),
        &kiri_host()?,
        BUILDER.get(),
    ))
}

fn list_from(builders: Vec<String>, primary: &str, mut history: impl FnMut(&str) -> Option<String>) -> Vec<Value> {
    let mut ordered = Vec::with_capacity(builders.len());
    if builders.iter().any(|b| b == primary) {
        ordered.push(primary.to_owned());
    }
    for b in builders {
        if !ordered.contains(&b) {
            ordered.push(b);
        }
    }
    let mut seen = HashSet::new();
    let mut all = Vec::new();
    for b in ordered {
        let Some(out) = history(&b) else { continue };
        for r in values(&out) {
            let id = r["ref"].as_str().unwrap_or_default().rsplit('/').next().unwrap_or_default().to_owned();
            if id.is_empty() || !seen.insert(id.clone()) {
                continue;
            }
            all.push(json!({
                "builder": b, "source": BUILDKIT_SOURCE, "id": id, "name": r["name"], "status": r["status"],
                "started": r["created_at"], "completed": r["completed_at"],
                "steps": r["total_steps"], "done": r["completed_steps"], "cached": r["cached_steps"],
            }));
        }
    }
    all.sort_by(|a, b| b["started"].as_str().cmp(&a["started"].as_str()));
    all.truncate(300);
    all
}

fn merge_lists(forge: Vec<Value>, buildkit: Vec<Value>) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut running = Vec::new();
    let mut finished = Vec::new();
    for item in forge.into_iter().chain(buildkit) {
        let src = item["source"].as_str().unwrap_or(BUILDKIT_SOURCE);
        let id = item["id"].as_str().unwrap_or_default();
        if id.is_empty() || !seen.insert(format!("{src}\0{id}")) {
            continue;
        }
        if is_running_status(item["status"].as_str()) {
            running.push(item);
        } else {
            finished.push(item);
        }
    }
    running.sort_by(|a, b| b["started"].as_str().cmp(&a["started"].as_str()));
    finished.sort_by(|a, b| b["started"].as_str().cmp(&a["started"].as_str()));
    finished.truncate(300usize.saturating_sub(running.len()));
    running.extend(finished);
    running.sort_by(|a, b| b["started"].as_str().cmp(&a["started"].as_str()));
    running
}

fn valid_cached_rows(
    slot: &mut Option<(std::time::Instant, String, Vec<Value>)>,
    now: std::time::Instant,
    ttl: std::time::Duration,
    ctx: &str,
) -> Option<Vec<Value>> {
    match slot.as_ref() {
        Some((at, cached_ctx, rows)) if cached_ctx == ctx && now.saturating_duration_since(*at) <= ttl => {
            Some(rows.clone())
        }
        Some(_) => {
            *slot = None;
            None
        }
        None => None,
    }
}

fn list_with_caches_at(
    forge_cache: &ListCache,
    buildkit_cache: &ListCache,
    now: std::time::Instant,
    ttl: std::time::Duration,
    ctx: &str,
    fetch_forge: impl FnOnce() -> io::Result<Vec<Value>>,
    fetch_buildkit: impl FnOnce() -> io::Result<Vec<Value>>,
) -> io::Result<Vec<Value>> {
    let forge_res = fetch_forge();
    let buildkit_res = fetch_buildkit();
    let mut fc = forge_cache.lock().unwrap_or_else(|e| e.into_inner());
    let mut bc = buildkit_cache.lock().unwrap_or_else(|e| e.into_inner());
    match (forge_res, buildkit_res) {
        (Ok(f), Ok(b)) => {
            *fc = Some((now, ctx.to_owned(), f.clone()));
            *bc = Some((now, ctx.to_owned(), b.clone()));
            Ok(merge_lists(f, b))
        }
        (Ok(f), Err(e)) => {
            *fc = Some((now, ctx.to_owned(), f.clone()));
            if let Some(b) = valid_cached_rows(&mut bc, now, ttl, ctx) {
                return Ok(merge_lists(f, b));
            }
            if !f.is_empty() {
                return Ok(merge_lists(f, Vec::new()));
            }
            Err(e)
        }
        (Err(e), Ok(b)) => {
            *bc = Some((now, ctx.to_owned(), b.clone()));
            if let Some(f) = valid_cached_rows(&mut fc, now, ttl, ctx) {
                return Ok(merge_lists(f, b));
            }
            if !b.is_empty() {
                return Ok(merge_lists(Vec::new(), b));
            }
            Err(e)
        }
        (Err(_), Err(e)) => Err(e),
    }
}

fn normalize_forge_list(v: Value) -> Vec<Value> {
    let mut arr = v.as_array().cloned().unwrap_or_default();
    for item in &mut arr {
        if item.get("source").and_then(Value::as_str).is_none() {
            item["source"] = json!(FORGE_SOURCE);
        }
    }
    arr
}

/// The newest builds first, from Forge and every BuildKit builder:
/// {builder, source, id, name, status, started, completed, steps, done, cached}.
/// Multiple builder aliases sharing one BuildKit container are deduplicated by
/// build `id`, preferring `BUILDER`.
pub fn list() -> io::Result<Vec<Value>> {
    list_with_caches_at(
        &FORGE_LIST_CACHE,
        &BUILDKIT_LIST_CACHE,
        std::time::Instant::now(),
        LIST_CACHE_TTL,
        CONTEXT.get(),
        || crate::client::get_background("/kiri/builds").map(normalize_forge_list),
        || {
            let found = builders()?;
            Ok(list_from(found, BUILDER.get(), |b| {
                buildx(&["history", "ls", "--builder", b, "--format", "json"]).ok().map(|(out, _)| out)
            }))
        },
    )
}

fn valid_build_ref(builder: &str, id: &str) -> bool {
    !builder.is_empty() && !builder.starts_with('-') && !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_running_status(status: Option<&str>) -> bool {
    status.is_some_and(|s| s.eq_ignore_ascii_case("running"))
}

fn is_forge_source(source: &str) -> bool {
    source == FORGE_SOURCE
}

/// One build: the record, its steps in the order they ran (each with its
/// start, end, cached, error and output) and its warnings.
#[cfg(test)]
pub fn detail(builder: &str, id: &str) -> io::Result<Value> {
    detail_for(BUILDKIT_SOURCE, builder, id)
}

pub fn detail_for(source: &str, builder: &str, id: &str) -> io::Result<Value> {
    if !valid_build_ref(builder, id) {
        return Err(io::Error::other("not a build"));
    }
    if is_forge_source(source) {
        return crate::client::get_background(&format!("/kiri/builds/{id}"));
    }
    let (info, _) = buildx(&["history", "inspect", "--builder", builder, id, "--format", "json"])?;
    let info: Value = serde_json::from_str(&info).map_err(io::Error::other)?;
    // The raw progress stream goes to stderr. A running build's is what it
    // has printed so far: the window asks again for the rest.
    let logs_args = ["history", "logs", "--builder", builder, "--progress", "rawjson", id];
    detail_from(
        builder,
        id,
        &info,
        || buildx_stderr_for(&logs_args, std::time::Duration::from_secs(2)).unwrap_or_default(),
        || buildx_read(&logs_args).map(|(_, e)| e).unwrap_or_default(),
    )
}

fn detail_from(builder: &str, id: &str, info: &Value, running_logs: impl FnOnce() -> String, completed_logs: impl FnOnce() -> String) -> io::Result<Value> {
    let raw = if is_running_status(info["Status"].as_str()) {
        running_logs()
    } else {
        completed_logs()
    };

    let mut order: Vec<String> = Vec::new();
    let mut steps: HashMap<String, Value> = HashMap::new();
    let mut logs: HashMap<String, String> = HashMap::new();
    let mut warnings = Vec::new();
    for ev in values(&raw) {
        for v in ev["vertexes"].as_array().into_iter().flatten() {
            let Some(d) = v["digest"].as_str() else { continue };
            let s = steps.entry(d.to_owned()).or_insert_with(|| json!({"name": v["name"], "started": null, "completed": null, "cached": false, "error": null}));
            if let Some(t) = v["started"].as_str()
                && (s["started"].is_null() || s["started"].as_str() > Some(t))
            {
                s["started"] = t.into();
                if !order.iter().any(|o| o == d) {
                    order.push(d.to_owned());
                }
            }
            if let Some(t) = v["completed"].as_str()
                && s["completed"].as_str() < Some(t)
            {
                s["completed"] = t.into();
            }
            if v["cached"] == true {
                s["cached"] = true.into();
            }
            if let Some(e) = v["error"].as_str() {
                s["error"] = e.into();
            }
        }
        for l in ev["logs"].as_array().into_iter().flatten() {
            if let (Some(d), Some(data)) = (l["vertex"].as_str(), l["data"].as_str()) {
                let text = logs.entry(d.to_owned()).or_default();
                if text.len() < 256 * 1024 {
                    text.push_str(&String::from_utf8_lossy(&unbase64(data)));
                }
            }
        }
        for w in ev["warnings"].as_array().into_iter().flatten() {
            let text = |v: &Value| String::from_utf8_lossy(&unbase64(v.as_str().unwrap_or_default())).into_owned();
            warnings.push(json!({
                "text": text(&w["short"]),
                "detail": w["detail"].as_array().into_iter().flatten().map(text).collect::<Vec<_>>().join(" "),
                "url": w["url"],
                "line": w["range"][0]["start"]["line"],
            }));
        }
    }
    // Steps that never started (skipped after an error) go last, in the definition's order.
    for d in steps.keys().cloned().collect::<Vec<_>>() {
        if !order.contains(&d) {
            order.push(d);
        }
    }
    let steps: Vec<Value> = order
        .iter()
        .filter_map(|d| {
            let mut s = steps.remove(d)?;
            s["log"] = logs.remove(d).unwrap_or_default().into();
            Some(s)
        })
        .collect();
    let error = &info["Error"];
    Ok(json!({
        "builder": builder, "source": BUILDKIT_SOURCE, "id": id,
        "name": info["Name"], "status": info["Status"], "started": info["StartedAt"], "completed": info["CompletedAt"],
        "context": info["Context"], "dockerfile": info["Dockerfile"],
        "total": info["NumTotalSteps"], "done": info["NumCompletedSteps"], "cached": info["NumCachedSteps"],
        "error": if error.is_null() { Value::Null } else {
            json!({"message": error["Message"], "step": error["Name"], "source": String::from_utf8_lossy(&unbase64(error["Sources"].as_str().unwrap_or_default()))})
        },
        "steps": steps, "warnings": warnings,
    }))
}

/// The image a build made, per platform: its layers (compressed size, the
/// instruction that made each, whether it came from the base image) and its
/// config, read from the manifest and config BuildKit keeps with the record.
/// Builds that made no image (cache only, or failed) have none.
#[cfg(test)]
pub fn layers(builder: &str, id: &str) -> io::Result<Value> {
    layers_for(BUILDKIT_SOURCE, builder, id)
}

pub fn layers_for(source: &str, builder: &str, id: &str) -> io::Result<Value> {
    if !valid_build_ref(builder, id) {
        return Err(io::Error::other("not a build"));
    }
    if is_forge_source(source) {
        return crate::client::get_background(&format!("/kiri/builds/{id}/layers"));
    }
    let (info, _) = buildx(&["history", "inspect", "--builder", builder, id, "--format", "json"])?;
    let info: Value = serde_json::from_str(&info).map_err(io::Error::other)?;
    let attachment = |digest: &str| -> io::Result<Value> {
        let ok = digest.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        if !ok {
            return Err(io::Error::other("not a digest"));
        }
        let (out, _) = buildx_read(&[
            "history",
            "inspect",
            "attachment",
            "--builder",
            builder,
            id,
            digest,
        ])?;
        serde_json::from_str(&out).map_err(io::Error::other)
    };
    Ok(layers_from(builder, id, &info, attachment))
}

fn layers_from(
    builder: &str,
    id: &str,
    info: &Value,
    mut attachment: impl FnMut(&str) -> io::Result<Value>,
) -> Value {
    let mut images = Vec::new();
    for a in info["Attachments"].as_array().into_iter().flatten() {
        if a["Type"] != "application/vnd.oci.image.manifest.v1+json" && a["Type"] != "application/vnd.docker.distribution.manifest.v2+json" {
            continue;
        }
        let Some(digest) = a["Digest"].as_str() else { continue };
        let Ok(manifest) = attachment(digest) else { continue };
        let config = manifest["config"]["digest"].as_str().and_then(|d| attachment(d).ok()).unwrap_or(Value::Null);
        images.push(image(&manifest, &config, a["Platform"].as_str()));
    }
    json!({
        "builder": builder,
        "source": BUILDKIT_SOURCE,
        "id": id,
        "status": info["Status"],
        "images": images,
        "materials": info["Materials"],
    })
}

/// An image in Kiri's store, pulled or built, the same way: read from the
/// store's files, so the engine isn't asked and the VM isn't woken. Not on
/// Windows, whose store is inside WSL.
#[cfg(not(windows))]
pub fn image_layers(name: &str) -> io::Result<Value> {
    let store = kiri_image::Store::open(kiri_image::Store::default_root()?)?;
    let (i, manifest, config) = stored(&store, name)?;
    Ok(json!({"name": name, "images": [image(&manifest, &config, Some(&i.platform))], "materials": []}))
}

/// An image in the store by name or ID, with a manifest made from its layers
/// and its config.
#[cfg(not(windows))]
pub(crate) fn stored(store: &kiri_image::Store, name: &str) -> io::Result<(kiri_image::Image, Value, Value)> {
    let (i, manifest, config, _pins) = stored_pinned(store, name)?;
    Ok((i, manifest, config))
}

/// As [`stored`], keeping every blob the image references pinned until the
/// returned pins are dropped.
#[cfg(not(windows))]
pub(crate) fn stored_pinned(store: &kiri_image::Store, name: &str) -> io::Result<(kiri_image::Image, Value, Value, Vec<kiri_image::store::Pin>)> {
    let (i, manifest, config, pins, _) = stored_pinned_with(store, name, None)?;
    Ok((i, manifest, config, pins))
}

/// As [`stored_pinned`], invoking `on_found(&image)` while `INDEX_LOCK` is held
/// so daemon callers can acquire guest layer pins atomically against `docker rmi`.
#[cfg(not(windows))]
pub(crate) fn stored_pinned_with(
    store: &kiri_image::Store,
    name: &str,
    on_found: Option<&dyn Fn(&kiri_image::Image) -> Box<dyn std::any::Any>>,
) -> io::Result<(
    kiri_image::Image,
    Value,
    Value,
    Vec<kiri_image::store::Pin>,
    Option<Box<dyn std::any::Any>>,
)> {
    let r = kiri_image::Reference::parse(name).ok();
    let id = name.trim_start_matches("sha256:");
    let (i, pins, extra) = store
        .with_images(|images| {
            let found = images
                .iter()
                .find(|i| i.name == name || i.digest == name || r.as_ref().is_some_and(|r| i.matches(r)))
                // An untagged image goes by its ID, whole or the window's short form.
                .or_else(|| images.iter().find(|i| !id.is_empty() && i.config_digest.trim_start_matches("sha256:").starts_with(id)))
                .cloned()?;
            let pins = store.hold_image(&found);
            let extra = on_found.map(|f| f(&found));
            Some((found, pins, extra))
        })?
        .ok_or_else(|| io::Error::other(format!("no image {name} in Kiri")))?;
    let manifest = json!({"config": {"digest": i.config_digest}, "layers": i.layers.iter().map(|l| json!({"size": l.size, "digest": l.digest})).collect::<Vec<_>>()});
    let config: Value = serde_json::from_slice(&store.read_config(&i.config_digest)?).map_err(io::Error::other)?;
    Ok((i, manifest, config, pins, extra))
}

/// One platform's image: the config's history lines paired with the
/// manifest's layers (lines marked `empty_layer` add none).
pub(crate) fn image(manifest: &Value, config: &Value, platform: Option<&str>) -> Value {
    // BuildKit dates every history line a build writes with the image's own
    // time (cached steps too), the classic builder with each step's: a line
    // dated well before the image (an hour) came with the base image. The base's
    // lines come first, so the first newer line ends them: a COPY whose cache
    // dates from an older build is still this image's own.
    let made = crate::daemon::time::parse_unix(config["created"].as_str().unwrap_or_default());
    let mut sizes = manifest["layers"].as_array().into_iter().flatten().map(|l| (l["size"].as_u64().unwrap_or(0), l["digest"].clone()));
    let mut rows = Vec::new();
    let mut in_base = made > 0;
    for h in config["history"].as_array().into_iter().flatten() {
        let empty = h["empty_layer"] == true;
        let (size, digest) = if empty { (0, Value::Null) } else { sizes.next().unwrap_or((0, Value::Null)) };
        let created = h["created"].as_str().unwrap_or_default();
        in_base = in_base && crate::daemon::time::parse_unix(created) < made - 3600;
        rows.push(json!({
            "by": h["created_by"].as_str().unwrap_or_default().trim_end_matches(" # buildkit"),
            "size": size, "digest": digest, "empty": empty, "created": created,
            "base": in_base,
        }));
    }
    // Layers the history doesn't describe (a config without history).
    for (size, digest) in sizes {
        rows.push(json!({"by": "", "size": size, "digest": digest, "empty": false, "created": "", "base": false}));
    }
    let c = &config["config"];
    json!({
        "platform": platform.map(str::to_owned).unwrap_or_else(|| format!("{}/{}", config["os"].as_str().unwrap_or("linux"), config["architecture"].as_str().unwrap_or("?"))),
        "size": manifest["layers"].as_array().into_iter().flatten().filter_map(|l| l["size"].as_u64()).sum::<u64>(),
        // The image's ID, to find it among Kiri's images.
        "config_digest": manifest["config"]["digest"],
        "layers": rows,
        "config": {
            "cmd": c["Cmd"], "entrypoint": c["Entrypoint"], "workdir": c["WorkingDir"], "user": c["User"],
            "env": c["Env"], "ports": c["ExposedPorts"].as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()),
            "labels": c["Labels"], "volumes": c["Volumes"].as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()),
            "healthcheck": c["Healthcheck"]["Test"], "stopsignal": c["StopSignal"],
        },
    })
}

fn evict_from_list_cache(cache: &ListCache, id: &str) {
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, _, rows)) = guard.as_mut() {
        rows.retain(|r| r["id"].as_str() != Some(id));
    }
}

/// Removes a build from the history.
#[cfg(test)]
pub fn remove(builder: &str, id: &str) -> io::Result<()> {
    remove_for(BUILDKIT_SOURCE, builder, id)
}

pub fn remove_for(source: &str, builder: &str, id: &str) -> io::Result<()> {
    if !valid_build_ref(builder, id) {
        return Err(io::Error::other("not a build"));
    }
    if is_forge_source(source) {
        let r = crate::client::request("DELETE", &format!("/kiri/builds/{id}"), None)?;
        if r.ok() || r.status == 404 {
            evict_from_list_cache(&FORGE_LIST_CACHE, id);
            return Ok(());
        }
        return Err(io::Error::other(r.error()));
    }
    let res = already_gone(buildx(&["history", "rm", "--builder", builder, id]).map(|_| ()), id, || listed(builder, id));
    if res.is_ok() {
        evict_from_list_cache(&BUILDKIT_LIST_CACHE, id);
    }
    res
}

/// A build another removal got to first (a second click, or several removed
/// at once) is removed. BuildKit then answers `lease "ref_<id>": not found`,
/// which showed as "Couldn't remove the build". It answers the same for a
/// build still running, which stays: so only a build `builder`'s history no
/// longer lists counts as removed, and a listing that fails keeps the error.
fn already_gone(result: io::Result<()>, id: &str, listed: impl FnOnce() -> io::Result<bool>) -> io::Result<()> {
    match result {
        Err(e) if e.to_string().contains(&format!("lease \"ref_{id}\": not found")) && matches!(listed(), Ok(false)) => Ok(()),
        r => r,
    }
}

/// Whether `builder`'s history still has build `id` (its refs end in the id).
fn listed(builder: &str, id: &str) -> io::Result<bool> {
    let (out, _) = buildx(&["history", "ls", "--builder", builder, "--format", "json"])?;
    Ok(values(&out).iter().any(|r| r["ref"].as_str().and_then(|r| r.rsplit('/').next()) == Some(id)))
}

/// Standard base64, padding optional; anything else is skipped.
fn unbase64(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0);
    for v in s.bytes().filter_map(val) {
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// buildx's docker-container builder `kiri-build` on the Kiri context,
/// loading every build into Kiri. Its BuildKit is the daemon's managed
/// builder (daemon/builder.rs): the daemon makes that container when buildx
/// first looks for it, starts it on demand and stops it when idle, so this
/// only registers the name with buildx and makes it the builder docker uses
/// for Kiri. Without buildx there is nothing to do: `docker build` sends
/// the classic POST /build, which the daemon runs in the same BuildKit.
/// The window calls this once the daemon answers: the builder setup skips
/// when the daemon is not up yet.
pub fn ensure_builder() {
    let _ = builder();
}

pub fn builder() -> io::Result<bool> {
    let Some(docker) = crate::client::docker_cli() else { return Ok(false) };
    // buildx talks to the daemon, and can wait on it for good: give the
    // daemon (just started by the LaunchAgent or systemd) a few seconds, else skip.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !crate::client::alive() {
        if std::time::Instant::now() > deadline {
            return Err(io::Error::other("the Kiri daemon isn't answering yet"));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let quiet = || std::process::Stdio::null();
    let new_docker = || {
        #[allow(unused_mut)]
        let mut cmd = Command::new(&docker);
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
        cmd
    };
    if !new_docker().args(["buildx", "version"]).stdout(quiet()).stderr(quiet()).status()?.success() {
        println!("docker build: no buildx plugin here, so docker builds with Kiri's classic builder API (the same BuildKit, run by the daemon)");
        return Ok(false);
    }
    let inspect = new_docker().args(["buildx", "inspect", BUILDER.get()]).stderr(quiet()).output()?;
    let mut exists = inspect.status.success();
    // Without default-load a docker-container builder keeps what it builds
    // to itself: `docker build -t x .` builds and `docker run x` finds
    // nothing. One made without it is made again; --keep-state keeps its
    // cache volume, which the daemon's builder container reuses.
    if exists && !String::from_utf8_lossy(&inspect.stdout).contains("default-load") {
        exists = !new_docker().args(["buildx", "rm", "--keep-state", BUILDER.get()]).stdout(quiet()).stderr(quiet()).status()?.success();
    }
    if !exists {
        // buildx create takes the Kiri context's name; without that context
        // (Linux makes it only in the optional "docker uses Kiri" step) buildx
        // reads the name as a host and fails on tcp://kiri:2375.
        ensure_context(&docker)?;
        let made = new_docker()
            .args(["buildx", "create", "--name", BUILDER.get(), "--driver", "docker-container", "--driver-opt", "default-load=true", CONTEXT.get()])
            .stdout(quiet())
            .output()?;
        if !made.status.success() {
            return Err(io::Error::other(failure("docker buildx create failed", &made.stderr)));
        }
    }
    // Which builder plain `docker build` uses, Docker's or Kiri's, as
    // chosen (crate::buildwith): it needs this builder to exist.
    if let Err(e) = crate::buildwith::apply() {
        println!("docker build: could not set which builder it uses ({e})");
    }
    Ok(true)
}

/// The docker context named CONTEXT, pointing at Kiri's socket or Windows
/// named pipe, made when missing. It is only made, never made current: which
/// engine plain docker uses stays the user's choice.
#[cfg(windows)]
fn ensure_context(docker: impl AsRef<std::ffi::OsStr>) -> io::Result<()> {
    let docker = docker.as_ref();
    let quiet = || std::process::Stdio::null();
    let new_cmd = || {
        let mut cmd = Command::new(docker);
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
        cmd
    };
    if new_cmd().args(["context", "inspect", CONTEXT.get()]).stdout(quiet()).stderr(quiet()).status()?.success() {
        return Ok(());
    }
    let host = format!("host=npipe://{}", crate::client::pipe().replace('\\', "/"));
    let out = new_cmd().args(["context", "create", CONTEXT.get(), "--description", "Kiri (WSL2)", "--docker", &host]).stdout(quiet()).output()?;
    if out.status.success() { Ok(()) } else { Err(io::Error::other(failure("docker context create failed", &out.stderr))) }
}

#[cfg(unix)]
fn ensure_context(docker: impl AsRef<std::ffi::OsStr>) -> io::Result<()> {
    let docker = docker.as_ref();
    let quiet = || std::process::Stdio::null();
    if Command::new(docker).args(["context", "inspect", CONTEXT.get()]).stdout(quiet()).stderr(quiet()).status()?.success() {
        return Ok(());
    }
    let host = format!("host=unix://{}", crate::client::socket()?.display());
    let out = Command::new(docker).args(["context", "create", CONTEXT.get(), "--description", "Kiri", "--docker", &host]).stdout(quiet()).output()?;
    if out.status.success() { Ok(()) } else { Err(io::Error::other(failure("docker context create failed", &out.stderr))) }
}

/// What failed, with the tool's own last error line when it gave one.
fn failure(what: &str, stderr: &[u8]) -> String {
    let err = String::from_utf8_lossy(stderr);
    match err.lines().map(str::trim).rfind(|l| !l.is_empty()) {
        Some(line) => format!("{what}: {}", line.trim_start_matches("ERROR: ")),
        None => what.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A follower that never exits (a running build's `history logs`, its
    /// plugin a child of docker) gives what it printed and is gone (#923).
    #[cfg(unix)]
    #[test]
    fn a_follower_gives_what_it_printed_and_is_stopped_with_its_children() {
        let marker = format!("kiri-builds-follow-{}", std::process::id());
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &format!("echo '{{\"a\":1}}' >&2; sh -c 'exec sleep 30 {marker}' 2>/dev/null & sleep 30; wait")]);
        let started = std::time::Instant::now();
        let out = stderr_for(cmd, std::time::Duration::from_millis(500)).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(3), "{:?}", started.elapsed());
        assert_eq!(values(&out), vec![json!({"a": 1})]);
        let left = Command::new("pgrep").args(["-f", &marker]).output().unwrap();
        assert!(left.stdout.is_empty(), "left running: {}", String::from_utf8_lossy(&left.stdout));
    }

    /// A build already removed (a second click, or several removed at once)
    /// is removed: BuildKit's "lease not found" isn't an error to show. But
    /// BuildKit says the same for a build still running, which stays listed:
    /// that one, or one Kiri can't list, still says so.
    #[test]
    fn removing_a_build_already_gone_is_done() {
        let lost = r#"lease "ref_b1d0ne": not found"#;
        let answer = |e: &str| Err(io::Error::other(e.to_owned()));
        let gone = || Ok(false);
        assert!(already_gone(answer(lost), "b1d0ne", gone).is_ok(), "removed by the other click");
        assert!(already_gone(Ok(()), "b1d0ne", || -> io::Result<bool> { panic!("no listing when rm worked") }).is_ok());
        assert_eq!(already_gone(answer(lost), "b1d0ne", || Ok(true)).unwrap_err().to_string(), lost, "still running, still there");
        assert_eq!(already_gone(answer(lost), "b1d0ne", || Err(io::Error::other("no builder"))).unwrap_err().to_string(), lost);
        // Another build's lease, or any other failure, still says so.
        assert!(already_gone(answer(r#"lease "ref_0ther1": not found"#), "b1d0ne", gone).is_err());
        let ro = "write /var/lib/buildkit/runc-overlayfs/containerdmeta.db: read-only file system";
        assert_eq!(already_gone(answer(ro), "b1d0ne", gone).unwrap_err().to_string(), ro);
    }

    #[test]
    fn a_failure_carries_the_tools_last_error_line() {
        assert_eq!(failure("docker buildx create failed", b""), "docker buildx create failed");
        assert_eq!(
            failure("docker buildx create failed", b"Warning: x\nERROR: failed to initialize builder kiri-build (kiri-build0): permission denied\n\n"),
            "docker buildx create failed: failed to initialize builder kiri-build (kiri-build0): permission denied"
        );
    }

    #[test]
    fn pairs_history_with_layers() {
        let manifest = json!({"layers": [{"size": 4000, "digest": "sha256:a"}, {"size": 100, "digest": "sha256:b"}, {"size": 7, "digest": "sha256:c"}]});
        let config = json!({"architecture": "arm64", "os": "linux", "created": "2026-10-28T02:40:31+01:00", "config": {"Cmd": ["sh"]}, "history": [
            {"created": "2026-04-16T23:53:24Z", "created_by": "ADD rootfs.tar.gz / # buildkit"},
            {"created": "2026-04-16T23:53:24Z", "created_by": "CMD [\"/bin/sh\"]", "empty_layer": true},
            {"created": "2026-10-28T01:40:31Z", "created_by": "COPY /app /app # buildkit"},
            {"created": "2026-04-16T23:53:24Z", "created_by": "COPY old.sh / # buildkit"},
        ]});
        let i = image(&manifest, &config, None);
        assert_eq!(i["platform"], "linux/arm64");
        assert_eq!(i["size"], 4107);
        let l = i["layers"].as_array().unwrap();
        assert_eq!((l[0]["size"].as_u64(), l[0]["base"].as_bool(), l[0]["by"].as_str()), (Some(4000), Some(true), Some("ADD rootfs.tar.gz /")));
        assert_eq!((l[1]["empty"].as_bool(), l[1]["size"].as_u64()), (Some(true), Some(0)));
        assert_eq!((l[2]["size"].as_u64(), l[2]["base"].as_bool()), (Some(100), Some(false)));
        // Old, but after this image's own lines: still its own.
        assert_eq!(l[3]["base"].as_bool(), Some(false));
    }

    #[test]
    fn decodes_base64() {
        assert_eq!(unbase64("YnVpbGRpbmcK"), b"building\n");
        assert_eq!(unbase64("YQ=="), b"a");
        assert_eq!(unbase64("YWI="), b"ab");
    }

    #[test]
    fn reads_values_run_together_or_by_line() {
        assert_eq!(values("{\"a\":1}\n{\"a\":2}").len(), 2);
        assert_eq!(values("{\"a\":1}{\"a\":2}").len(), 2);
    }

    #[test]
    fn discovers_every_buildkit_builder_on_kiris_engine() {
        let host = "unix:///Users/alice/.kiri/run/docker.sock";
        let buildx_ls = vec![
            json!({"Name": "kiri-build", "Driver": "docker-container", "Nodes": [{"Name": "kiri-build0", "Endpoint": "kiri"}]}),
            json!({"Name": "default", "Driver": "docker-container", "Nodes": [{"Name": "default", "Endpoint": "default"}]}),
            json!({"Name": "compose-url", "Driver": "docker-container", "Nodes": [{"Name": "compose-url0", "Endpoint": host}]}),
            json!({"Name": "custom-kiri", "Driver": "docker-container", "Nodes": [{"Name": "custom-kiri0", "Endpoint": "kiri"}]}),
            // Duplicate name must appear only once, keeping first-seen order.
            json!({"Name": "kiri-build", "Driver": "docker-container", "Nodes": [{"Name": "kiri-build0", "Endpoint": "kiri"}]}),
            // Builder on Kiri without an existing BuildKit container must be skipped (never wake/create).
            json!({"Name": "not-started", "Driver": "docker-container", "Nodes": [{"Name": "not-started0", "Endpoint": "kiri"}]}),
            json!({"Name": "default-missing", "Driver": "docker-container", "Nodes": [{"Name": "default-missing0", "Endpoint": "default"}]}),
            // Non-docker-container driver must be skipped.
            json!({"Name": "plain-docker", "Driver": "docker", "Nodes": [{"Name": "default", "Endpoint": "default"}]}),
            // Foreign contexts / sockets must be rejected even if a container of that name exists.
            json!({"Name": "desktop-builder", "Driver": "docker-container", "Nodes": [{"Name": "desktop-builder0", "Endpoint": "desktop-linux"}]}),
            json!({"Name": "orb-builder", "Driver": "docker-container", "Nodes": [{"Name": "orb-builder0", "Endpoint": "orbstack"}]}),
            json!({"Name": "other-sock", "Driver": "docker-container", "Nodes": [{"Name": "other-sock0", "Endpoint": "unix:///var/run/other.sock"}]}),
        ];
        let containers = json!([
            {"Names": ["/buildx_buildkit_kiri-build0"], "Image": "moby/buildkit:buildx-stable-1"},
            {"Names": ["/buildx_buildkit_default"], "Image": "moby/buildkit:buildx-stable-1"},
            {"Names": ["/buildx_buildkit_compose-url0"], "Image": "moby/buildkit:buildx-stable-1"},
            {"Names": ["/buildx_buildkit_custom-kiri0"], "Image": "moby/buildkit:buildx-stable-1"},
            {"Names": ["/buildx_buildkit_desktop-builder0"], "Image": "moby/buildkit:buildx-stable-1"},
            {"Names": ["/buildx_buildkit_orb-builder0"], "Image": "moby/buildkit:buildx-stable-1"},
            {"Names": ["/buildx_buildkit_other-sock0"], "Image": "moby/buildkit:buildx-stable-1"},
        ]);
        let found = builders_from(&buildx_ls, &containers, "kiri", host, "kiri-build");
        assert_eq!(found, vec!["kiri-build", "default", "compose-url", "custom-kiri"]);
    }

    #[test]
    fn matches_windows_npipe_endpoints_case_and_slash_insensitively() {
        let host = "npipe:////./pipe/kiri";
        let buildx_ls = vec![
            json!({"Name": "default", "Driver": "docker-container", "Nodes": [{"Name": "default", "Endpoint": r"NPIPE://\\.\pipe\KIRI"}]}),
            json!({"Name": "other-pipe", "Driver": "docker-container", "Nodes": [{"Name": "other-pipe0", "Endpoint": "npipe:////./pipe/docker_engine"}]}),
        ];
        let containers = json!([
            {"Names": ["/buildx_buildkit_default"]},
            {"Names": ["/buildx_buildkit_other-pipe0"]},
        ]);
        assert_eq!(builders_from(&buildx_ls, &containers, "kiri", host, "kiri-build"), vec!["default"]);
    }

    #[test]
    fn rejects_empty_or_flag_like_builder_in_detail_layers_and_remove() {
        for (builder, id) in [("", "abc123"), ("-bad", "abc123"), ("--builder", "abc123"), ("kiri-build", ""), ("kiri-build", "bad/id")] {
            assert_eq!(detail(builder, id).unwrap_err().to_string(), "not a build", "detail({builder:?}, {id:?})");
            assert_eq!(layers(builder, id).unwrap_err().to_string(), "not a build", "layers({builder:?}, {id:?})");
            assert_eq!(remove(builder, id).unwrap_err().to_string(), "not a build", "remove({builder:?}, {id:?})");
        }
    }

    #[test]
    fn deduplicates_builds_across_builder_aliases_preferring_primary_and_sorts_newest_first() {
        let builders = vec!["default".to_owned(), "kiri".to_owned(), "kiri-build".to_owned(), "compose-url".to_owned()];
        let mut queried = Vec::new();
        let got = list_from(builders, "kiri-build", |b| {
            queried.push(b.to_owned());
            match b {
                "kiri-build" => Some(
                    [
                        json!({"ref": "kiri-build/kiri-build0/b1", "name": "portal", "status": "Completed", "created_at": "2026-11-28T10:00:00Z", "completed_at": "2026-11-28T10:01:00Z", "total_steps": 8, "completed_steps": 8, "cached_steps": 2}).to_string(),
                        json!({"ref": "kiri-build/kiri-build0/b3", "name": "worker", "status": "Running", "created_at": "2026-11-28T12:00:00Z", "completed_at": null, "total_steps": 5, "completed_steps": 2, "cached_steps": 1}).to_string(),
                    ]
                    .join("\n"),
                ),
                "default" => Some(
                    [
                        // Duplicate of b1 reported under another builder alias: must be dropped in favor of kiri-build.
                        json!({"ref": "default/default/b1", "name": "portal", "status": "Completed", "created_at": "2026-11-28T10:00:00Z", "completed_at": "2026-11-28T10:01:00Z", "total_steps": 8, "completed_steps": 8, "cached_steps": 2}).to_string(),
                        // Unique build on default builder: must be kept and sorted by started timestamp.
                        json!({"ref": "default/default/b2", "name": "api", "status": "Completed", "created_at": "2026-11-28T11:00:00Z", "completed_at": "2026-11-28T11:00:30Z", "total_steps": 4, "completed_steps": 4, "cached_steps": 0}).to_string(),
                    ]
                    .join("\n"),
                ),
                "kiri" => Some(
                    json!({"ref": "kiri/kiri0/b3", "name": "worker", "status": "Running", "created_at": "2026-11-28T12:00:00Z", "completed_at": null, "total_steps": 5, "completed_steps": 2, "cached_steps": 1}).to_string(),
                ),
                _ => None,
            }
        });
        assert_eq!(queried, vec!["kiri-build", "default", "kiri", "compose-url"]);
        let summary: Vec<(&str, &str)> = got.iter().map(|v| (v["id"].as_str().unwrap(), v["builder"].as_str().unwrap())).collect();
        assert_eq!(summary, vec![("b3", "kiri-build"), ("b2", "default"), ("b1", "kiri-build")]);
    }

    /// `buildx history inspect --format json` reports `"Status": "running"` in
    /// lowercase while `history ls` capitalizes `"Running"`: both must take the
    /// bounded reader rather than waiting for the build to finish.
    #[test]
    fn running_build_detail_uses_bounded_reader_case_insensitively() {
        let raw_event = json!({
            "vertexes": [{
                "digest": "sha256:step1",
                "name": "[1/3] RUN echo step-1",
                "started": "2026-11-29T00:00:01Z",
                "completed": "2026-11-29T00:00:02Z",
                "cached": false
            }],
            "logs": [{
                "vertex": "sha256:step1",
                "data": "c3RlcC0xCg=="
            }]
        })
        .to_string();

        for status in ["running", "Running", "RUNNING"] {
            let info = json!({
                "Name": "worker",
                "Status": status,
                "StartedAt": "2026-11-29T00:00:00Z",
                "CompletedAt": null,
                "NumTotalSteps": 3,
                "NumCompletedSteps": 1,
                "NumCachedSteps": 0,
            });
            let d = detail_from("kiri-build", "b1", &info, || raw_event.clone(), || panic!("unbounded reader called for {status}")).unwrap();
            assert_eq!(d["status"], status);
            assert_eq!(d["steps"].as_array().unwrap().len(), 1);
            assert_eq!(d["steps"][0]["name"], "[1/3] RUN echo step-1");
            assert_eq!(d["steps"][0]["log"], "step-1\n");
        }

        let done_info = json!({
            "Name": "worker",
            "Status": "completed",
            "StartedAt": "2026-11-29T00:00:00Z",
            "CompletedAt": "2026-11-29T00:00:05Z",
            "NumTotalSteps": 3,
            "NumCompletedSteps": 3,
            "NumCachedSteps": 0,
        });
        let d = detail_from("kiri-build", "b1", &done_info, || panic!("bounded reader called for completed"), || raw_event).unwrap();
        assert_eq!(d["status"], "completed");
        assert_eq!(d["steps"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn aliases_of_one_node_give_one_history_query() {
        let host = "unix:///Users/alice/.kiri/run/docker.sock";
        let buildx_ls = vec![
            json!({"Current": false, "Name": "kiri", "Driver": "docker-container", "Nodes": [{"Name": "kiri-build0", "Endpoint": "kiri"}]}),
            json!({"Current": true, "Name": "kiri-build", "Driver": "docker-container", "Nodes": [{"Name": "kiri-build0", "Endpoint": "kiri"}]}),
            json!({"Current": false, "Name": "default", "Driver": "docker-container", "Nodes": [{"Name": "default", "Endpoint": "default"}]}),
            json!({"Current": false, "Name": "alias-a", "Driver": "docker-container", "Nodes": [{"Name": "shared0", "Endpoint": "kiri"}]}),
            json!({"Current": false, "Name": "alias-b", "Driver": "docker-container", "Nodes": [{"Name": "shared0", "Endpoint": "kiri"}]}),
        ];
        let containers = json!([
            {"Names": ["/buildx_buildkit_kiri-build0"]},
            {"Names": ["/buildx_buildkit_default"]},
            {"Names": ["/buildx_buildkit_shared0"]},
        ]);
        let found = builders_from(&buildx_ls, &containers, "kiri", host, "kiri-build");
        let mut queried = Vec::new();
        let _ = list_from(found, "kiri-build", |b| {
            queried.push(b.to_owned());
            Some(String::new())
        });
        assert_eq!(queried, vec!["kiri-build", "default", "alias-a"]);
    }

    #[test]
    fn buildx_ls_args_carry_five_second_timeout_and_named_limits() {
        assert_eq!(BUILDX_LS_ARGS.first().copied(), Some("ls"));
        assert!(
            BUILDX_LS_ARGS.windows(2).any(|w| w == ["--timeout", "5s"]),
            "buildx ls must pass --timeout 5s: {BUILDX_LS_ARGS:?}"
        );
        assert!(
            BUILDX_LS_ARGS.windows(2).any(|w| w == ["--format", "json"]),
            "buildx ls must request json output: {BUILDX_LS_ARGS:?}"
        );
        assert_eq!(BUILDX_POLL_TIMEOUT, std::time::Duration::from_secs(15));
        assert_eq!(
            BUILDX_LS_FALLBACK_TIMEOUT,
            std::time::Duration::from_secs(25)
        );
        assert_eq!(BUILDX_READ_TIMEOUT, std::time::Duration::from_secs(120));
    }

    #[test]
    fn buildx_ls_uses_15s_with_timeout_flag_and_25s_without() {
        let to_strings = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        // Modern buildx (>= 0.32.0): runs with --timeout 5s under the 15 s poll limit.
        let modern = std::sync::atomic::AtomicBool::new(false);
        let mut modern_calls = Vec::new();
        let (out, _) = buildx_ls_run(&modern, |args, limit| {
            modern_calls.push((to_strings(args), limit));
            Ok((true, "{}".to_owned(), String::new()))
        })
        .unwrap();
        assert_eq!(out, "{}");
        assert!(!modern.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(
            modern_calls,
            vec![(
                to_strings(BUILDX_LS_ARGS),
                std::time::Duration::from_secs(15),
            )]
        );

        // Older buildx (< 0.32.0): first attempt uses 15 s with --timeout 5s,
        // then the retry and later polls without --timeout use 25 s.
        let legacy = std::sync::atomic::AtomicBool::new(false);
        let mut legacy_calls = Vec::new();
        let mut run_legacy = |args: &[&str], limit: std::time::Duration| {
            legacy_calls.push((to_strings(args), limit));
            if args.contains(&"--timeout") {
                Ok((false, String::new(), "unknown flag: --timeout\n".to_owned()))
            } else {
                Ok((true, "{}".to_owned(), String::new()))
            }
        };
        buildx_ls_run(&legacy, &mut run_legacy).unwrap();
        buildx_ls_run(&legacy, &mut run_legacy).unwrap();
        assert!(legacy.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(
            legacy_calls,
            vec![
                (
                    to_strings(BUILDX_LS_ARGS),
                    std::time::Duration::from_secs(15),
                ),
                (
                    to_strings(BUILDX_LS_ARGS_NO_TIMEOUT),
                    std::time::Duration::from_secs(25),
                ),
                (
                    to_strings(BUILDX_LS_ARGS_NO_TIMEOUT),
                    std::time::Duration::from_secs(25),
                ),
            ]
        );
    }

    #[test]
    fn timed_out_buildx_kills_child_returns_error_and_clears_guard() {
        const ROLE_ENV: &str = "KIRI_TEST_BUILDX_SLEEP_ROLE";
        const ADDR_ENV: &str = "KIRI_TEST_BUILDX_SLEEP_ADDR";
        const TEST_NAME: &str =
            "builds::tests::timed_out_buildx_kills_child_returns_error_and_clears_guard";

        // Child / grandchild mode: connect to the parent test's listener so
        // the parent can prove both processes started and were killed when the
        // timeout fires (closing their TCP sockets).
        if let Ok(role) = std::env::var(ROLE_ENV) {
            let addr = std::env::var(ADDR_ENV).expect("ping addr");
            let mut grandchild = if role == "child" {
                let exe = std::env::current_exe().expect("current_exe");
                Some(
                    Command::new(exe)
                        .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
                        .env(ROLE_ENV, "grandchild")
                        .env(ADDR_ENV, &addr)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .expect("spawn grandchild"),
                )
            } else {
                None
            };
            let mut stream = std::net::TcpStream::connect(&addr).expect("connect parent");
            let tag = if role == "child" { b'c' } else { b'g' };
            let _ = io::Write::write_all(&mut stream, &[tag]);
            std::thread::sleep(std::time::Duration::from_secs(30));
            drop(stream);
            if let Some(ref mut g) = grandchild {
                let _ = g.kill();
                let _ = g.wait();
            }
            std::process::exit(0);
        }

        static FLIGHT: singleflight::SingleFlight = singleflight::SingleFlight::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr = listener.local_addr().expect("local_addr").to_string();
        listener.set_nonblocking(true).expect("nonblocking");

        let accept_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accept_done_t = std::sync::Arc::clone(&accept_done);
        let acceptor = std::thread::spawn(move || {
            let mut conns = Vec::new();
            while !accept_done_t.load(std::sync::atomic::Ordering::Acquire) || conns.len() < 2 {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut tag = [0u8; 1];
                        if io::Read::read_exact(&mut s, &mut tag).is_ok() {
                            conns.push((tag[0], s));
                            if conns.len() == 2 {
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if accept_done_t.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            conns
        });

        let (res_tx, res_rx) = std::sync::mpsc::channel();
        let started = std::time::Instant::now();
        let addr_child = addr.clone();
        assert!(FLIGHT.spawn(move || {
            let exe = std::env::current_exe().expect("current_exe");
            let mut cmd = Command::new(exe);
            cmd.args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
                .env(ROLE_ENV, "child")
                .env(ADDR_ENV, &addr_child)
                .stdin(Stdio::null());
            let res = run_with_timeout(cmd, std::time::Duration::from_secs(2));
            let _ = res_tx.send(res);
        }));

        let res = res_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("timed-out job returned");
        accept_done.store(true, std::sync::atomic::Ordering::Release);
        let conns = acceptor.join().expect("acceptor joined");

        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "timeout took too long: {:?}",
            started.elapsed()
        );
        let err = res.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        assert!(
            conns.iter().any(|(t, _)| *t == b'c'),
            "child process did not connect before timeout"
        );
        assert!(
            conns.iter().any(|(t, _)| *t == b'g'),
            "grandchild process did not connect before timeout"
        );
        for (tag, mut stream) in conns {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut buf = [0u8; 1];
            match io::Read::read(&mut stream, &mut buf) {
                Ok(0) => {}
                Err(e)
                    if e.kind() != io::ErrorKind::WouldBlock
                        && e.kind() != io::ErrorKind::TimedOut => {}
                other => panic!("process {} survived kill_tree: {:?}", tag as char, other),
            }
        }

        // Guard clears after timeout so a follow-up spawn runs immediately.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while FLIGHT.is_busy() {
            assert!(
                std::time::Instant::now() < deadline,
                "guard stayed busy after timeout"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let (after_tx, after_rx) = std::sync::mpsc::channel();
        assert!(FLIGHT.spawn(move || {
            let _ = after_tx.send(());
        }));
        after_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("follow-up spawn ran");
    }

    #[test]
    fn buildx_version_is_cached_for_five_minutes() {
        let cache = std::sync::Mutex::new(None);
        let t0 = std::time::Instant::now();
        let ttl = BUILDX_VERSION_TTL;
        let mut calls = 0usize;

        let ok1 = buildx_version_cached(&cache, t0, ttl, || {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert!(ok1);
        assert_eq!(calls, 1);

        // Within 5 minutes: cached, no extra probe.
        let ok2 = buildx_version_cached(
            &cache,
            t0 + std::time::Duration::from_secs(299),
            ttl,
            || {
                calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert!(ok2);
        assert_eq!(calls, 1);

        // At 5 minutes: expires and probes again.
        let ok3 = buildx_version_cached(
            &cache,
            t0 + std::time::Duration::from_secs(300),
            ttl,
            || {
                calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert!(ok3);
        assert_eq!(calls, 2);

        // A timeout returns an error and does not poison the cache.
        let fresh_cache = std::sync::Mutex::new(None);
        let err = buildx_version_cached(&fresh_cache, t0, ttl, || {
            Err(io::Error::new(io::ErrorKind::TimedOut, "buildx timed out"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let after_timeout = buildx_version_cached(
            &fresh_cache,
            t0 + std::time::Duration::from_secs(1),
            ttl,
            || Ok(()),
        )
        .unwrap();
        assert!(after_timeout);

        // Missing plugin (non-timeout error) caches `false` for 5 minutes.
        let missing_cache = std::sync::Mutex::new(None);
        let mut missing_calls = 0usize;
        let m1 = buildx_version_cached(&missing_cache, t0, ttl, || {
            missing_calls += 1;
            Err(io::Error::other("unknown command"))
        })
        .unwrap();
        assert!(!m1);
        let m2 = buildx_version_cached(
            &missing_cache,
            t0 + std::time::Duration::from_secs(60),
            ttl,
            || {
                missing_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert!(!m2);
        assert_eq!(missing_calls, 1);
    }

    #[test]
    fn buildx_ls_retries_without_timeout_flag_and_remembers() {
        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir =
            TempDir(std::env::temp_dir().join(format!("kiri-fake-docker-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        let log_path = dir.0.join("calls.log");

        #[cfg(unix)]
        let fake_docker = {
            use std::os::unix::fs::PermissionsExt as _;
            let p = dir.0.join("docker");
            std::fs::write(
                &p,
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"$KIRI_FAKE_DOCKER_LOG\"\n\
                 if [ \"$KIRI_FAKE_DOCKER_FAIL\" = \"1\" ]; then\n\
                   printf 'ERROR: cannot connect to the Docker daemon\\n' >&2\n\
                   exit 1\n\
                 fi\n\
                 for arg in \"$@\"; do\n\
                   if [ \"$arg\" = \"--timeout\" ]; then\n\
                     printf 'unknown flag: --timeout\\n\\nUsage:  docker buildx ls\\n\\nRun '\''docker buildx ls --help'\'' for more information\\n' >&2\n\
                     exit 125\n\
                   fi\n\
                 done\n\
                 if [ \"$KIRI_FAKE_DOCKER_SLEEP\" = \"1\" ]; then\n\
                   sleep 30\n\
                 fi\n\
                 printf '{\"Name\":\"kiri-build\",\"Driver\":\"docker-container\",\"Nodes\":[{\"Name\":\"kiri-build0\",\"Endpoint\":\"kiri\"}]}\\n'\n\
                 exit 0\n",
            )
            .unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        #[cfg(windows)]
        let fake_docker = {
            let p = dir.0.join("docker.cmd");
            std::fs::write(
                &p,
                "@echo off\r\n\
                 echo %*>> \"%KIRI_FAKE_DOCKER_LOG%\"\r\n\
                 if \"%KIRI_FAKE_DOCKER_FAIL%\"==\"1\" (\r\n\
                   >&2 echo ERROR: cannot connect to the Docker daemon\r\n\
                   exit /b 1\r\n\
                 )\r\n\
                 :argloop\r\n\
                 if \"%~1\"==\"\" goto doneargs\r\n\
                 if \"%~1\"==\"--timeout\" (\r\n\
                   >&2 echo unknown flag: --timeout\r\n\
                   >&2 echo.\r\n\
                   >&2 echo Usage:  docker buildx ls\r\n\
                   >&2 echo.\r\n\
                   >&2 echo Run 'docker buildx ls --help' for more information\r\n\
                   exit /b 125\r\n\
                 )\r\n\
                 shift\r\n\
                 goto argloop\r\n\
                 :doneargs\r\n\
                 if \"%KIRI_FAKE_DOCKER_SLEEP%\"==\"1\" (\r\n\
                   ping -n 31 127.0.0.1 >nul\r\n\
                 )\r\n\
                 echo {\"Name\":\"kiri-build\",\"Driver\":\"docker-container\",\"Nodes\":[{\"Name\":\"kiri-build0\",\"Endpoint\":\"kiri\"}]}\r\n\
                 exit /b 0\r\n",
            )
            .unwrap();
            p
        };

        let make_cmd = |extra_env: Option<(&'static str, &'static str)>| {
            let docker = fake_docker.clone();
            let log = log_path.clone();
            move |args: &[&str]| -> io::Result<Command> {
                let mut cmd = Command::new(&docker);
                #[cfg(windows)]
                std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
                cmd.arg("buildx")
                    .args(args)
                    .stdin(Stdio::null())
                    .env("KIRI_FAKE_DOCKER_LOG", &log);
                if let Some((k, v)) = extra_env {
                    cmd.env(k, v);
                }
                Ok(cmd)
            }
        };

        let read_calls = || -> Vec<String> {
            std::fs::read_to_string(&log_path)
                .unwrap_or_default()
                .lines()
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty())
                .collect()
        };

        let run_fake = |extra_env: Option<(&'static str, &'static str)>,
                        cap: Option<std::time::Duration>| {
            let make = make_cmd(extra_env);
            move |args: &[&str], limit: std::time::Duration| -> io::Result<(bool, String, String)> {
                let (status, stdout, stderr) =
                    run_with_timeout_output(make(args)?, cap.unwrap_or(limit))?;
                Ok((status.success(), stdout, stderr))
            }
        };

        let no_timeout = std::sync::atomic::AtomicBool::new(false);

        // First poll: tries --timeout 5s, gets exit 125 "unknown flag: --timeout",
        // retries without --timeout, succeeds, and remembers for later polls.
        let (out1, _) = buildx_ls_run(&no_timeout, run_fake(None, None)).unwrap();
        assert_eq!(values(&out1)[0]["Name"], "kiri-build");
        assert!(no_timeout.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(
            read_calls(),
            vec![
                "buildx ls --timeout 5s --format json",
                "buildx ls --format json",
            ]
        );

        // Second poll: goes straight to `ls --format json` without paying twice.
        let (out2, _) = buildx_ls_run(&no_timeout, run_fake(None, None)).unwrap();
        assert_eq!(values(&out2)[0]["Name"], "kiri-build");
        assert_eq!(
            read_calls(),
            vec![
                "buildx ls --timeout 5s --format json",
                "buildx ls --format json",
                "buildx ls --format json",
            ]
        );

        // With the flag absent, the timeout limit still kills a hung command.
        let started = std::time::Instant::now();
        let err = buildx_ls_run(
            &no_timeout,
            run_fake(
                Some(("KIRI_FAKE_DOCKER_SLEEP", "1")),
                Some(std::time::Duration::from_millis(500)),
            ),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));

        // An unrelated buildx error does not retry or set the fallback flag.
        let fresh_flag = std::sync::atomic::AtomicBool::new(false);
        let calls_before = read_calls().len();
        let err = buildx_ls_run(
            &fresh_flag,
            run_fake(Some(("KIRI_FAKE_DOCKER_FAIL", "1")), None),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "cannot connect to the Docker daemon");
        assert!(!fresh_flag.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(read_calls().len(), calls_before + 1);
    }

    #[test]
    fn forge_and_buildkit_lists_merge_newest_first_and_validate_ids() {
        let forge = vec![json!({
            "builder": FORGE_BUILDER,
            "id": "f0123abcd",
            "name": "app:dev",
            "status": "Running",
            "started": "2026-12-03T00:05:00Z",
            "completed": null,
            "steps": 3,
            "done": 1,
            "cached": 0,
        })];
        let buildkit = vec![
            json!({
                "builder": "kiri-build",
                "id": "bk1",
                "name": "web:1",
                "status": "Completed",
                "started": "2026-12-03T00:06:00Z",
            }),
            json!({
                "builder": "kiri-build",
                "id": "f0123abcd",
                "name": "dup",
                "status": "Completed",
                "started": "2026-12-03T00:01:00Z",
            }),
        ];
        let merged = merge_lists(forge, buildkit);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0]["id"], "bk1");
        assert_eq!(merged[1]["id"], "f0123abcd");
        assert_eq!(merged[1]["builder"], FORGE_BUILDER);
        assert!(valid_build_ref(FORGE_BUILDER, "f0123abcd"));
    }

    #[test]
    fn merge_keeps_buildx_builder_named_forge_separate_and_preserves_running_over_limit() {
        let forge = vec![json!({
            "builder": FORGE_BUILDER,
            "source": FORGE_SOURCE,
            "id": "sharedid1",
            "name": "forge-app:1",
            "status": "Completed",
            "started": "2026-12-03T00:05:00Z",
        })];
        let buildkit_named_forge = vec![json!({
            "builder": FORGE_BUILDER,
            "source": BUILDKIT_SOURCE,
            "id": "sharedid1",
            "name": "buildx-forge-app:1",
            "status": "Completed",
            "started": "2026-12-03T00:04:00Z",
        })];
        let merged = merge_lists(forge, buildkit_named_forge);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0]["source"], FORGE_SOURCE);
        assert_eq!(merged[1]["source"], BUILDKIT_SOURCE);
        assert!(is_forge_source(FORGE_SOURCE));
        assert!(!is_forge_source(BUILDKIT_SOURCE));
        assert!(!is_forge_source(""));

        // Over 300 newer finished builds must not drop an older running build.
        let mut many_finished = Vec::new();
        for i in 0..305 {
            many_finished.push(json!({
                "builder": "kiri-build",
                "source": BUILDKIT_SOURCE,
                "id": format!("bkfin{i:03}"),
                "name": format!("fin-{i}"),
                "status": "Completed",
                "started": format!("2026-12-03T{:02}:{:02}:00Z", i / 60, i % 60),
            }));
        }
        let running = vec![json!({
            "builder": FORGE_BUILDER,
            "source": FORGE_SOURCE,
            "id": "frunold1",
            "name": "long-job:1",
            "status": "Running",
            "started": "2020-01-01T00:00:00Z",
        })];
        let capped = merge_lists(running, many_finished);
        assert_eq!(capped.len(), 300);
        assert!(capped.iter().any(|b| b["id"] == "frunold1" && b["status"] == "Running"));
    }

    #[test]
    fn list_with_caches_preserves_cached_rows_and_expires_on_ttl_or_context_switch() {
        let fc = std::sync::Mutex::new(None);
        let bc = std::sync::Mutex::new(None);
        let t0 = std::time::Instant::now();
        let f1 = vec![json!({"builder": FORGE_BUILDER, "source": FORGE_SOURCE, "id": "f1", "status": "Completed", "started": "2026-12-03T00:01:00Z"})];
        let b1 = vec![json!({"builder": "kiri-build", "source": BUILDKIT_SOURCE, "id": "b1", "status": "Running", "started": "2026-12-03T00:02:00Z"})];

        let initial = list_with_caches_at(&fc, &bc, t0, LIST_CACHE_TTL, "kiri", || Ok(f1), || Ok(b1)).unwrap();
        assert_eq!(initial.len(), 2);

        // Within TTL on the same context: cached BuildKit rows stay visible even if Forge returns empty.
        let preserved_bk = list_with_caches_at(
            &fc,
            &bc,
            t0 + std::time::Duration::from_secs(10),
            LIST_CACHE_TTL,
            "kiri",
            || Ok(Vec::new()),
            || Err(io::Error::other("buildx timeout")),
        )
        .unwrap();
        assert_eq!(preserved_bk.len(), 1);
        assert_eq!(preserved_bk[0]["id"], "b1");

        // Context switch invalidates the old context's stale Running BuildKit rows immediately.
        let err_ctx = list_with_caches_at(
            &fc,
            &bc,
            t0 + std::time::Duration::from_secs(11),
            LIST_CACHE_TTL,
            "default",
            || Ok(Vec::new()),
            || Err(io::Error::other("cannot connect")),
        )
        .unwrap_err();
        assert_eq!(err_ctx.to_string(), "cannot connect");

        // Beyond TTL: stale cached BuildKit rows expire cleanly.
        let fresh_f = vec![json!({"builder": FORGE_BUILDER, "source": FORGE_SOURCE, "id": "f2", "status": "Completed", "started": "2026-12-03T00:03:00Z"})];
        let _ = list_with_caches_at(&fc, &bc, t0, LIST_CACHE_TTL, "kiri", || Ok(fresh_f), || Ok(vec![json!({"builder": "kiri-build", "source": BUILDKIT_SOURCE, "id": "b2", "status": "Running", "started": "2026-12-03T00:04:00Z"})])).unwrap();
        let after_ttl = list_with_caches_at(
            &fc,
            &bc,
            t0 + LIST_CACHE_TTL + std::time::Duration::from_secs(1),
            LIST_CACHE_TTL,
            "kiri",
            || Ok(Vec::new()),
            || Err(io::Error::other("engine stopped")),
        );
        assert!(after_ttl.is_err());

        // Older daemon responses missing `source` normalize to FORGE_SOURCE.
        let legacy = normalize_forge_list(json!([{"builder": FORGE_BUILDER, "id": "flegacy1"}]));
        assert_eq!(legacy[0]["source"], FORGE_SOURCE);
    }

    #[test]
    fn buildkit_detail_and_layers_emit_source_and_status_and_evict_cache() {
        let info = json!({
            "Name": "web:1",
            "Status": "Completed",
            "StartedAt": "2026-12-03T00:01:00Z",
            "CompletedAt": "2026-12-03T00:01:05Z",
            "Context": ".",
            "Dockerfile": "Dockerfile",
            "NumTotalSteps": 1,
            "NumCompletedSteps": 1,
            "NumCachedSteps": 0,
            "Error": null,
            "Attachments": [],
            "Materials": [],
        });
        let detail = detail_from("kiri-build", "bk1", &info, String::new, String::new).unwrap();
        assert_eq!(detail["source"], BUILDKIT_SOURCE);
        assert_eq!(detail["builder"], "kiri-build");
        assert_eq!(detail["id"], "bk1");

        let layers = layers_from("kiri-build", "bk1", &info, |_| Err(io::Error::other("unused")));
        assert_eq!(layers["source"], BUILDKIT_SOURCE);
        assert_eq!(layers["status"], "Completed");
        assert_eq!(layers["builder"], "kiri-build");
        assert_eq!(layers["id"], "bk1");

        let cache: ListCache = std::sync::Mutex::new(Some((
            std::time::Instant::now(),
            "kiri".to_owned(),
            vec![
                json!({"builder": "kiri-build", "source": BUILDKIT_SOURCE, "id": "bk1"}),
                json!({"builder": "kiri-build", "source": BUILDKIT_SOURCE, "id": "bk2"}),
            ],
        )));
        evict_from_list_cache(&cache, "bk1");
        let guard = cache.lock().unwrap();
        let rows = &guard.as_ref().unwrap().2;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], "bk2");
    }
}

/// An image in a real store:
/// `KIRI_LIVE_IMAGE=name KIRI_DATA_DIR=... cargo test -p kiri image_layers_live -- --ignored --nocapture`.
/// Not on Windows, where kiri-win includes this file without `image_layers`.
#[cfg(not(windows))]
#[test]
#[ignore]
fn image_layers_live() {
    let name = std::env::var("KIRI_LIVE_IMAGE").unwrap();
    println!("{}", serde_json::to_string_pretty(&image_layers(&name).unwrap()).unwrap());
}

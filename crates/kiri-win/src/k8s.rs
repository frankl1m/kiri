//! The window's Kubernetes section on Windows: Pods and Services of the
//! `kiri-k8s` cluster, a pod's logs, Delete, and Start, Stop, the network
//! settings and Delete cluster, as crates/kiri/src/ui/k8s.rs and `kiri k8s`
//! (crates/kiri/src/k8s.rs) are on the Mac.
//!
//! Everything goes through the engine's API on the pipe. `kubectl` runs
//! inside the node container by the exec API, so Windows needs no kubectl
//! and no kubeconfig; the lists are read only while the node runs, with
//! requests marked as the window's own, which don't count as use. The
//! cluster is started, stopped and recreated with the containers API, as
//! `kiri k8s` does on the Mac (there is no `kiri k8s` on Windows): its
//! settings are in %LOCALAPPDATA%\Kiri\k8s.json and its kubeconfig beside
//! them; its `kiri` context is put into %USERPROFILE%\.kube\config at each
//! start and whenever the window finds the engine with the node running.

use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::client::{self, Closer};
use crate::detail::live;
use crate::engine::{brand, brands, emit, ensure_daemon, notice, tr, trf};

// The lists as the page shows them, and the names it may send: the Mac's.
#[path = "../../kiri/src/ui/k8s_items.rs"]
mod items;
use items::valid;
// The lists, Delete and the commands one at a time.
#[path = "../../kiri/src/ui/k8s_lists.rs"]
mod lists;
#[path = "../../kiri/src/ui/podlog.rs"]
mod podlog;
use podlog::PodLog;
use lists::{delete, list, now, op};
// kubectl's own file, as the Mac's `kiri k8s` writes it.
#[path = "../../kiri/src/kubeconfig.rs"]
mod kubeconfig;
// The node's settings, ports, image and removal, as `kiri k8s` has them.
#[path = "../../kiri/src/k8s/node.rs"]
mod node;
use node::*;
pub(crate) use node::NAME;

/// The one pod log stream the page shows, as detail.rs keeps the container's.
static LOGS: PodLog<Closer> = PodLog::new(|c| c.close(), kill);
static ACTIVE_LOGS: Mutex<Option<(String, String, String)>> = Mutex::new(None);
static PAUSED_LOGS: Mutex<Option<(String, String, String, u64)>> = Mutex::new(None);

const K8S_LOG_CHAN_CAP: usize = 512;
/// How long a pod log may take to say its first line, as on the other systems.
const OPEN_WAIT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new().name(name.into()).spawn(f);
}

fn context() -> &'static str {
    crate::flavor::CONTEXT.get()
}

/// A command has no id in the Windows log, which gets its failure alone.
fn logged(_: &str, f: impl FnOnce()) {
    f();
}

fn log_failed(name: &str, e: &io::Error) -> Option<String> {
    crate::serve::log(&format!("k8s {name}: {e}"));
    None
}

/// A command from the page: `{"cmd":"k8s","action":…,"value":{ns,pod,container}}`.
pub fn handle(action: &str, value: &Value) {
    let arg = |k: &str| value[k].as_str().unwrap_or_default().to_owned();
    match action {
        "list" => list(),
        "start" => op("start", |say| start(say)),
        "stop" => op("stop", |say| stop(say)),
        "deletecluster" => op("deletecluster", |say| delete_cluster(say)),
        // Settings → Kubernetes: saved, and the node recreated with them.
        "set" => {
            let sans: Vec<String> = value["tls_san"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect();
            let lan = value["lan"] == true;
            let port = value["port"].as_u64().and_then(|p| u16::try_from(p).ok());
            let version = value.get("version").map(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default"))
                    .map(str::to_owned)
            });
            let k3s_args = value.get("k3s_args").and_then(Value::as_array).map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            });
            op("set", move |say| set(lan, sans, port, version, k3s_args, say));
        }
        "manifests" => {
            if let Ok(dir) = manifests_dir() {
                let _ = std::fs::create_dir_all(&dir);
                let mut cmd = crate::win::tool("explorer.exe");
                let _ = cmd.arg(dir).spawn();
            }
        }
        "delete" => delete(arg("ns"), arg("pod")),
        "logs" => logs(arg("ns"), arg("pod"), arg("container"), value["previous"] == true),
        "logsstop" => stop_logs(),
        "copy" => copy(value["text"].as_str().unwrap_or("")),
        _ => {}
    }
}

/// Settings' Copy buttons (the API server's address, a kubectl command).
fn copy(text: &str) {
    let text = text.to_owned();
    spawn("kiri-k8s-copy", move || match crate::engine::clipboard(&text) {
        Ok(()) => emit(notice("ok", &trf("Copied {text}", &[("text", &text)]))),
        Err(_) => emit(notice("error", &tr("Couldn't copy to the clipboard"))),
    });
}

// --- the cluster's settings ---------------------------------------------------------

/// %LOCALAPPDATA%\Kiri, where the window keeps its settings.
fn state_dir() -> io::Result<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Kiri")).ok_or_else(|| io::Error::other("LOCALAPPDATA is not set"))
}

fn config_path() -> io::Result<PathBuf> {
    Ok(state_dir()?.join("k8s.json"))
}

fn manifests_dir() -> io::Result<PathBuf> {
    Ok(state_dir()?.join("k8s-manifests"))
}

fn config() -> Config {
    config_path().map(|p| load_config_from(&p)).unwrap_or_default()
}

/// What of the settings a node is made with, as its label keeps them. The
/// drives' folder is in it too, so a node made before it had it is made
/// again at its next start.
fn made_with(cfg: &Config) -> String {
    if cfg.version.is_none() && cfg.k3s_args.is_empty() {
        serde_json::to_string(&(cfg.lan, &cfg.tls_san, cfg.api_port(), drives())).unwrap_or_default()
    } else {
        serde_json::to_string(&(cfg.lan, &cfg.tls_san, cfg.api_port(), drives(), cfg.version_tag(), &cfg.k3s_args)).unwrap_or_default()
    }
}

/// Where WSL puts this PC's drives (`/mnt`, unless `[automount] root` in
/// the engine distro's wsl.conf moves it), found once. The node sees it at
/// the same path, so a pod's `hostPath: /mnt/d/...` is drive D, as it is
/// with k3s in WSL itself (Rancher Desktop). The bind is recursive: every
/// drive WSL has mounted when the node starts comes with it.
fn drives() -> Option<String> {
    static ROOT: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let mut wsl = crate::win::tool("wsl.exe");
        std::os::windows::process::CommandExt::creation_flags(&mut wsl, 0x0800_0000); // CREATE_NO_WINDOW
        if let Some(d) = crate::engine::distro() {
            wsl.args(["-d", &d]);
        }
        let out = wsl.args(["--", "wslpath", "-a", "C:/"]).stdin(std::process::Stdio::null()).output().ok()?;
        drives_root(&String::from_utf8_lossy(&out.stdout))
    })
    .clone()
}

/// The drives' folder from `wslpath -a C:/` (`/mnt/c/` → `/mnt`); none
/// when drives sit at the top (`/c/`), which isn't a folder to bind.
fn drives_root(c: &str) -> Option<String> {
    let c = c.trim().trim_end_matches('/');
    let (root, letter) = c.rsplit_once('/')?;
    (letter.eq_ignore_ascii_case("c") && root.starts_with('/') && root.len() > 1 && !root.contains(['\\', ':'])).then(|| root.to_owned())
}

/// The node's binds: its state, then the drives' folder.
fn binds() -> Vec<String> {
    std::iter::once(format!("{VOLUME}:/var/lib/rancher/k3s")).chain(drives().map(|d| format!("{d}:{d}"))).collect()
}

/// `node::pick_port`, with what to do when every port is taken.
fn pick_port(want: u16, lan: bool) -> io::Result<u16> {
    node::pick_port(want, lan).map_err(|last| {
        io::Error::other(format!(
            "ports {want}–{last} are all in use on this PC, so the cluster's API server has none to take. Choose another in Settings → Kubernetes, or stop what holds them, such as another Kubernetes"
        ))
    })
}

// --- the engine, as the window's background requests ---------------------------------

/// One request marked as the window's own, so refreshing the lists never
/// counts as use of the engine: its status and JSON.
fn request(method: &str, path: &str, body: Option<&Value>) -> io::Result<(u16, Value)> {
    let r = client::request_with(method, path, body, true)?;
    Ok((r.status, r.json()))
}

/// `kubectl …` in the node: its exit code and output. A starved API server
/// can leave kubectl waiting for good, `--request-timeout` or not, so the
/// node kills it after 30 s and the window stops reading soon after: none
/// pile up, and the page hears it isn't answering.
fn kubectl(args: &[&str]) -> io::Result<(i64, String)> {
    let cmd: Vec<&str> = ["timeout", "-s", "KILL", "30", "kubectl"].into_iter().chain(args.iter().copied()).collect();
    let mut e = client::exec_start(NAME, &cmd, true)?;
    // The pipe has no read timeout: a watchdog ends the read instead.
    let done = std::sync::Arc::new(AtomicBool::new(false));
    let fired = std::sync::Arc::new(AtomicBool::new(false));
    let (closer, done2, fired2) = (e.closer(), done.clone(), fired.clone());
    spawn("kiri-k8s-kubectl-watch", move || {
        for _ in 0..350 {
            std::thread::sleep(Duration::from_millis(100));
            if done2.load(Ordering::SeqCst) {
                return;
            }
        }
        fired2.store(true, Ordering::SeqCst);
        closer.close();
    });
    let mut out = Vec::new();
    let read = e.read_to_end(&mut out);
    done.store(true, Ordering::SeqCst);
    if fired.load(Ordering::SeqCst) {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "kubectl got no answer in 35 s"));
    }
    read?;
    let code = request("GET", &format!("/exec/{}/json", e.id), None)?.1["ExitCode"].as_i64().unwrap_or(-1);
    Ok((code, String::from_utf8_lossy(&out).replace("\r\n", "\n")))
}

// --- actions --------------------------------------------------------------------------

/// `kiri k8s start`: the node container, made if need be, started and
/// waited for; then the kubeconfig.
fn start(say: &dyn Fn(&str)) -> io::Result<()> {
    let t0 = Instant::now();
    // Not the defaults when it can't be read: the node would be made again with them.
    let cfg = load_config_for_edit(&config_path()?)?;
    let want = cfg.api_port();
    // A stopped node keeps its port unless something else has taken it since;
    // then it is made again (its state is in the volume) on a free one.
    let mut moved_to = None;
    if exists()? {
        let info = client::get(&format!("/containers/{NAME}/json"))?;
        let image = cfg.image();
        if image == DEFAULT_IMAGE && !is_pinned_config(info["Image"].as_str()) {
            say(&format!("recreating the node from the verified {DEFAULT_IMAGE} image…"));
            ok(client::request("DELETE", DELETE_NODE_PATH, None))?;
        } else if info["State"]["Running"] != true {
            // Settings changed while it was stopped (a node from before the label: its port).
            let stale = match info["Config"]["Labels"][CONFIG_LABEL].as_str() {
                Some(made) => made != made_with(&cfg),
                None => bound_port(&info) != Some(want),
            };
            if stale {
                say("applying the changed settings (the cluster's state is kept)…");
                ok(client::request("DELETE", DELETE_NODE_PATH, None))?;
            } else if let Some(held) = bound_port(&info).filter(|&p| !port_free(p, cfg.lan)) {
                let port = pick_port(want, cfg.lan)?;
                say(&format!("port {held} is in use now; moving the API server to {port}…"));
                ok(client::request("DELETE", DELETE_NODE_PATH, None))?;
                moved_to = Some(port);
            }
        }
    }
    if !exists()? {
        let port = match moved_to {
            Some(p) => p,
            None => pick_port(want, cfg.lan)?,
        };
        if port != want {
            say(&format!("port {want} is in use; the API server takes {port}"));
        }
        ensure_k3s_image(&cfg.image(), say, &pull)?;
        let cmd = server_cmd_for(&cfg, false);
        create_node(&cfg, port, &cmd, &binds(), &made_with(&cfg))?;
    }
    let started = client::request("POST", &format!("/containers/{NAME}/start"), None)?;
    if !started.ok() && started.status != 304 {
        return Err(io::Error::other(started.error()));
    }
    say("waiting for the node…");
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if let Ok((0, out)) = client::exec(NAME, &["timeout", "-s", "KILL", "20", "kubectl", "get", "nodes", "--no-headers"])
            && out.split_whitespace().nth(1) == Some("Ready")
        {
            break;
        }
        if Instant::now() > deadline {
            return Err(io::Error::other(format!("the node was not ready after 3 minutes; see `docker --context {} logs {NAME}`", context())));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let port = bound_port(&client::get(&format!("/containers/{NAME}/json"))?).unwrap_or(API_PORT);
    kubeconfig(port, say)?;
    let moved = if port != want { format!(" ({want} was in use)") } else { String::new() };
    say(&format!("Kubernetes is ready in {:.0} s, API on 127.0.0.1:{port}{moved}: kubectl --context {} get nodes", t0.elapsed().as_secs_f64(), context()));
    Ok(())
}

/// Pulls the node's image through the engine, waiting for the whole of it.
fn pull(path: &str) -> io::Result<()> {
    let mut error = None;
    let status = client::post_lines(path, |v| {
        if let Some(e) = v["error"].as_str().or(v["message"].as_str()) {
            error = Some(e.to_owned());
        }
    })?;
    match error {
        Some(e) => Err(io::Error::other(e)),
        None if (200..300).contains(&status) => Ok(()),
        None => Err(io::Error::other(format!("pull failed (HTTP {status})"))),
    }
}

/// `kiri k8s stop`: the node stops; its state is kept.
fn stop(say: &dyn Fn(&str)) -> io::Result<()> {
    // Stopped already: Docker's 304, with no body, is done (as Start's is).
    let stopped = client::request("POST", &format!("/containers/{NAME}/stop"), None)?;
    if !stopped.ok() && stopped.status != 304 {
        return Err(io::Error::other(stopped.error()));
    }
    say("Kubernetes stopped (its state is kept; Start resumes it)");
    Ok(())
}

/// `kiri k8s delete`: the node, its volume, the kubeconfig and the context.
fn delete_cluster(say: &dyn Fn(&str)) -> io::Result<()> {
    delete_engine_state_with(|method, path| client::request(method, path, None))?;
    let _ = std::fs::remove_file(state_dir()?.join("kubeconfig"));
    if let Err(e) = forget() {
        say(&format!("could not remove kubectl context `{}` ({e})", context()));
    }
    say("Kubernetes deleted, with its state");
    Ok(())
}

/// `kiri k8s set`: saves the settings and, if the cluster exists and they
/// changed, recreates its node with them.
fn set(
    lan: bool,
    sans: Vec<String>,
    port: Option<u16>,
    version: Option<Option<String>>,
    k3s_args: Option<Vec<String>>,
    say: &dyn Fn(&str),
) -> io::Result<()> {
    let path = config_path()?;
    let mut cfg = load_config_for_edit(&path)?;
    let before = cfg.clone();
    cfg.lan = lan;
    let list: Vec<String> = sans.iter().map(|n| n.trim().to_owned()).filter(|n| !n.is_empty()).collect();
    if let Some(bad) = list.iter().find(|n| !valid_san(n)) {
        return Err(io::Error::other(format!("not an IP address or domain name: {bad}")));
    }
    cfg.tls_san = list;
    if let Some(p) = port {
        if p < 1024 {
            return Err(io::Error::other(format!("the API server port must be a number from 1024 to 65535, not `{p}`")));
        }
        cfg.port = (p != API_PORT).then_some(p);
    }
    if let Some(ver) = version {
        match ver {
            None => cfg.version = None,
            Some(tag) if valid_version(&tag) => cfg.version = Some(tag),
            Some(tag) => return Err(io::Error::other(format!("invalid k3s version tag `{tag}`"))),
        }
    }
    if let Some(args) = k3s_args {
        if args.len() > MAX_K3S_ARGS {
            return Err(io::Error::other(format!("too many --k3s-arg values (at most {MAX_K3S_ARGS})")));
        }
        if let Some(bad) = args.iter().find(|a| !valid_k3s_arg(a)) {
            return Err(io::Error::other(format!("invalid --k3s-arg `{bad}`")));
        }
        cfg.k3s_args = args;
    }
    let node = if exists()? { Some(client::get(&format!("/containers/{NAME}/json"))?) } else { None };
    // A port asked for that the node doesn't already hold must be free now.
    let port = cfg.api_port();
    if port != before.api_port() && node.as_ref().and_then(bound_port) != Some(port) && !port_free(port, cfg.lan) {
        return Err(io::Error::other(format!("port {port} is in use on this PC; choose another")));
    }
    save_config_to(&path, &cfg)?;
    say(&format!(
        "API server on {}:{port}; extra certificate names: {}",
        if cfg.lan { "every interface" } else { "127.0.0.1" },
        if cfg.tls_san.is_empty() { "none".to_owned() } else { cfg.tls_san.join(", ") }
    ));
    let Some(node) = node else { return Ok(()) };
    if cfg == before {
        return Ok(());
    }
    if node["State"]["Running"] != true {
        // A stopped node is made again with them at its next start.
        say("they apply when the cluster next starts");
        return Ok(());
    }
    say("recreating the node with them (the cluster's state is kept)…");
    ok(client::request("DELETE", DELETE_NODE_PATH, None))?;
    start(say)
}

/// k3s' own kubeconfig, from the node.
fn k3s_yaml() -> io::Result<String> {
    let (code, raw) = client::exec(NAME, &["cat", "/etc/rancher/k3s/k3s.yaml"])?;
    if code != 0 || !raw.contains("server:") {
        return Err(io::Error::other("could not read the cluster's kubeconfig"));
    }
    Ok(raw)
}

/// The cluster's kubeconfig, renamed to `kiri`, at %LOCALAPPDATA%\Kiri\kubeconfig,
/// and its cluster, user and context put into %USERPROFILE%\.kube\config
/// (or the first of %KUBECONFIG%) by the Mac's own crates/kiri/src/kubeconfig.rs,
/// with no kubectl.exe needed. Its server is 127.0.0.1 and the port: WSL
/// relays the engine's published ports to Windows' localhost, and the
/// node's certificate names 127.0.0.1. Whether kubectl's file changed.
fn kubeconfig(port: u16, say: &dyn Fn(&str)) -> io::Result<bool> {
    let ctx = context();
    let raw = k3s_yaml()?;
    let ours = if ctx == "kiri" {
        kubeconfig::from_k3s(&raw, port)
    } else {
        kubeconfig::from_k3s_named(&raw, ctx, port)
    }
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("refused unsafe k3s kubeconfig: {e}")))?;
    let own = state_dir()?.join("kubeconfig");
    std::fs::create_dir_all(own.parent().expect("has a parent"))?;
    std::fs::write(&own, &ours)?;
    let Some(kube) = kubeconfig::path() else {
        say(&format!("kubeconfig: {} (USERPROFILE is not set, so not in ~\\.kube\\config)", own.display()));
        return Ok(false);
    };
    let changed = kubeconfig::install(&kube, &ours, ctx, false)?;
    if changed {
        say(&format!("kubectl context `{ctx}` written to {}", kube.display()));
    }
    Ok(changed)
}

/// A sync running, so reconnects don't start a second.
static SYNCING: AtomicBool = AtomicBool::new(false);

/// The context of a cluster that is already running, each time the window
/// finds the engine (WSL restarted the node, or an older Kiri never wrote
/// it): in the background, once k3s has its kubeconfig, and rewritten if
/// its port or certificate changed. Nothing when no node runs.
pub(crate) fn sync_soon() {
    if SYNCING.swap(true, Ordering::SeqCst) {
        return;
    }
    spawn("kiri-k8s-context", || {
        let result = (|| -> io::Result<bool> {
            let deadline = Instant::now() + Duration::from_secs(180);
            loop {
                if crate::serve::is_stopped() {
                    return Ok(false);
                }
                let (status, info) = request("GET", &format!("/containers/{NAME}/json"), None)?;
                if status == 404 || info["State"]["Running"] != true {
                    return Ok(false);
                }
                if k3s_yaml().is_ok() {
                    return kubeconfig(bound_port(&info).unwrap_or(API_PORT), &|_| {});
                }
                if Instant::now() > deadline {
                    return Err(io::Error::other("the cluster's kubeconfig was not there in time"));
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        })();
        SYNCING.store(false, Ordering::SeqCst);
        match result {
            Ok(true) => crate::serve::log(&format!("k8s: kubectl context `{}` written", context())),
            Ok(false) => {}
            Err(e) => crate::serve::log(&format!("k8s: kubectl context not written: {e}")),
        }
    });
}

/// Takes the cluster's cluster, context and user out of kubectl's file:
/// Delete cluster, and uninstalling (contrib/windows/kiri.ps1).
pub(crate) fn forget() -> io::Result<()> {
    let Some(kube) = kubeconfig::path() else { return Ok(()) };
    kubeconfig::uninstall(&kube, context()).map(|_| ())
}

// --- a pod's logs ---------------------------------------------------------------------

/// Follows a pod container's log: the last lines, then as they come, in
/// batches of a few milliseconds as the container page's logs. `previous`
/// shows the run before the last restart instead (a crash loop's reason).
fn logs(ns: String, pod: String, container: String, previous: bool) {
    logs_inner(ns, pod, container, previous, None);
}

fn logs_inner(ns: String, pod: String, container: String, previous: bool, since_secs: Option<u64>) {
    let generation = stop_logs_inner(true);
    if !valid(&ns) || !valid(&pod) || !valid(&container) {
        return;
    }
    if !previous {
        *ACTIVE_LOGS.lock().unwrap_or_else(|e| e.into_inner()) = Some((ns.clone(), pod.clone(), container.clone()));
    }
    let key = format!("{ns}/{pod}/{container}{}", if previous { "/previous" } else { "" });
    spawn("kiri-k8s-logs", move || {
        if !LOGS.is(generation) {
            return;
        }
        let which = if previous { "--previous" } else { "-f" };
        let tail_or_since = match since_secs {
            Some(paused_at) => {
                let elapsed = now().saturating_sub(paused_at).max(1);
                format!("--since={elapsed}s")
            }
            None => "--tail=2000".to_owned(),
        };
        // The shell says its pid first, then becomes kubectl.
        let mut r = match client::exec_start(
            NAME,
            &["sh", "-c", "echo $$; exec kubectl logs \"$@\"", "logs", which, &tail_or_since, "-n", &ns, &pod, "-c", &container],
            true,
        ) {
            Ok(s) => s,
            Err(e) => {
                if LOGS.is(generation) {
                    emit(notice("error", &trf("Logs: {error}", &[("error", &e)])));
                }
                return;
            }
        };
        // The pipe has no read timeout: a node that froze would keep this
        // thread, and one more for each log opened since.
        let (opening, opened) = mpsc::channel::<()>();
        let late = r.closer();
        spawn("kiri-k8s-logs-wait", move || {
            if opened.recv_timeout(OPEN_WAIT) == Err(mpsc::RecvTimeoutError::Timeout) {
                late.close();
            }
        });
        let closer = r.closer();
        let kept = LOGS.opened(generation, &mut r, Some(closer));
        drop(opening);
        if !kept {
            return;
        }
        let (tx, rx) = mpsc::sync_channel::<(bool, Vec<u8>)>(K8S_LOG_CHAN_CAP);
        let flush_key = key.clone();
        spawn("kiri-k8s-logs-emit", move || {
            crate::detail::lastlogs::run_paced_loop(
                rx,
                || LOGS.is(generation),
                |parts| emit(json!({"type": "k8slogs", "key": flush_key, "parts": parts}).to_string()),
                || emit(json!({"type": "k8slogs-end", "key": flush_key}).to_string()),
            );
        });
        let mut buf = [0u8; 16 * 1024];
        loop {
            if !LOGS.is(generation) {
                break;
            }
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !LOGS.is(generation) || tx.send((false, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
        LOGS.ended(generation);
    });
}

fn kill(pid: u32) {
    spawn("kiri-k8s-logs-kill", move || {
        if let Ok(mut r) = client::exec_start(NAME, &["kill", &pid.to_string()], true) {
            let _ = r.read_to_end(&mut Vec::new());
        }
    });
}

pub(crate) fn stop_logs() {
    stop_logs_inner(true);
}

/// The generation of the next stream.
fn stop_logs_inner(clear_paused: bool) -> u64 {
    *ACTIVE_LOGS.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if clear_paused {
        *PAUSED_LOGS.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    LOGS.stop()
}

pub(crate) fn pause_logs() {
    let active_logs = ACTIVE_LOGS.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some((ns, pod, container)) = active_logs {
        *PAUSED_LOGS.lock().unwrap_or_else(|e| e.into_inner()) = Some((ns, pod, container, now()));
        stop_logs_inner(false);
    }
}

pub(crate) fn resume_logs() {
    let paused = PAUSED_LOGS.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some((ns, pod, container, paused_at)) = paused {
        logs_inner(ns, pod, container, false, Some(paused_at));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_drives_folder_comes_from_wslpath() {
        assert_eq!(super::drives_root("/mnt/c/\n").as_deref(), Some("/mnt"));
        assert_eq!(super::drives_root("/windir/c/").as_deref(), Some("/windir"));
        for none in ["/c/", "", "C:/", "wslpath: error", "/mnt/d/"] {
            assert_eq!(super::drives_root(none), None, "{none}");
        }
    }

    #[test]
    fn the_node_sees_the_drives_at_their_own_paths() {
        let b = super::binds();
        assert_eq!(b[0], "kiri-k8s:/var/lib/rancher/k3s");
        if let Some(d) = super::drives() {
            assert!(b.contains(&format!("{d}:{d}")), "{b:?}");
        }
    }

    #[test]
    fn custom_k3s_version_and_args_are_validated_and_applied() {
        assert!(super::valid_version("v1.31.4-k3s1"));
        assert!(!super::valid_version("default"));
        assert!(!super::valid_version("rancher/k3s:v1.31.4-k3s1"));
        assert!(super::valid_k3s_arg("--flannel-backend=none"));
        assert!(!super::valid_k3s_arg(""));
        assert!(!super::valid_k3s_arg("--bad\0arg"));

        let cfg = super::Config {
            lan: false,
            tls_san: vec!["my-pc.local".into()],
            port: None,
            version: Some("v1.31.4-k3s1".into()),
            k3s_args: vec!["--flannel-backend=none".into(), "--disable-network-policy".into()],
        };
        assert_eq!(cfg.version_tag(), "v1.31.4-k3s1");
        assert_eq!(
            super::server_cmd_for(&cfg, false),
            vec![
                "server",
                "--disable",
                "traefik",
                "--tls-san",
                "127.0.0.1",
                "--tls-san",
                "localhost",
                "--write-kubeconfig-mode",
                "644",
                "--tls-san",
                "my-pc.local",
                "--flannel-backend=none",
                "--disable-network-policy",
            ]
        );
        assert_ne!(super::made_with(&cfg), super::made_with(&super::Config::default()));
        for d in super::PINNED_CONFIGS {
            assert!(super::is_pinned_config(Some(d)), "{d}");
        }
        assert!(!super::is_pinned_config(Some("sha256:bad")));
    }

    /// In a process of its own, for its settings folder; the engine is a mock
    /// that has no node.
    #[test]
    fn settings_that_cannot_be_read_are_kept_not_replaced() {
        let set = |lan| super::set(lan, Vec::new(), None, None, None, &|_| {});
        if std::env::var_os("KIRI_TEST_K8S_SET").is_none() {
            let dir = std::env::temp_dir().join(format!("kiri-k8s-set-{}", std::process::id()));
            let path = dir.join("Kiri").join("k8s.json");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let bad = br#"{"lan":true,"port":6445,"tls_san":["#;
            std::fs::write(&path, bad).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture", "k8s::tests::settings_that_cannot_be_read_are_kept_not_replaced"])
                .env("KIRI_TEST_K8S_SET", "1")
                .env("LOCALAPPDATA", &dir)
                .output()
                .unwrap();
            let kept = std::fs::read(&path).unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(String::from_utf8_lossy(&kept), String::from_utf8_lossy(bad));
            return;
        }
        crate::client::set_pipe(r"\\.\pipe\kiri-test-no-engine");
        let path = super::config_path().unwrap();
        let no_node = b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}";
        crate::client::mock_reply(no_node);
        let e = set(false).expect_err("settings that can't be read were replaced").to_string();
        assert!(e.contains(&path.display().to_string()), "{e}");

        // With no file yet, the first change saves.
        let bad = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        crate::client::mock_reply(no_node);
        set(true).unwrap();
        assert!(super::config().lan);
        std::fs::write(&path, bad).unwrap();
    }

    /// Runs `test` again in a process of its own, with a pipe no engine has and
    /// `dir` for its settings; true in that process.
    fn alone(test: &str, dir: &std::path::Path) -> bool {
        if std::env::var_os("KIRI_TEST_ALONE").is_some() {
            return true;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture", &format!("k8s::tests::{test}")])
            .env("KIRI_TEST_ALONE", "1")
            .env("LOCALAPPDATA", dir)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&out.stderr));
        false
    }

    #[test]
    fn a_start_with_settings_that_cannot_be_read_leaves_the_node() {
        let dir = std::env::temp_dir().join(format!("kiri-k8s-start-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("Kiri")).unwrap();
        std::fs::write(dir.join("Kiri").join("k8s.json"), br#"{"lan":true,"port":6445,"tls_san":["#).unwrap();
        if !alone("a_start_with_settings_that_cannot_be_read_leaves_the_node", &dir) {
            std::fs::remove_dir_all(&dir).unwrap();
            return;
        }
        let _ = std::fs::remove_dir_all(&dir);
        crate::client::set_pipe(r"\\.\pipe\kiri-test-no-engine");
        let node = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n{\"Image\":\"made\"}";
        crate::client::mock_reply(node);
        crate::client::mock_reply(node);
        let delete = crate::client::mock_reply(b"HTTP/1.1 500 no\r\nContent-Length: 2\r\n\r\n{}");
        let e = super::start(&|_| {}).unwrap_err().to_string();
        assert_eq!(String::from_utf8_lossy(&delete.lock().unwrap()), "", "the node is not made again");
        assert!(e.contains(&super::config_path().unwrap().display().to_string()), "{e}");
    }

    /// An engine on a pipe of this process: each request with its connection.
    #[cfg(windows)]
    fn engine() -> std::sync::mpsc::Receiver<(String, crate::pipe::Pipe)> {
        use crate::pipe::Pipe;
        let name = format!(r"\\.\pipe\kiri-test-k8s-{}", std::process::id());
        crate::client::set_pipe(&name);
        let mut next = Pipe::create(&name, true).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || loop {
            next.connect().unwrap();
            let c = std::mem::replace(&mut next, Pipe::create(&name, false).unwrap());
            let (mut req, mut b) = (Vec::new(), [0u8; 4096]);
            loop {
                let n = c.read(&mut b).unwrap();
                req.extend_from_slice(&b[..n]);
                let text = String::from_utf8_lossy(&req).into_owned();
                let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                let len = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map_or(0, |l| l.parse().unwrap());
                if body.len() >= len {
                    let _ = tx.send((text, c));
                    break;
                }
            }
        });
        rx
    }

    /// Asks for a pod's log and answers up to the start of its exec.
    #[cfg(windows)]
    fn opening(engine: &std::sync::mpsc::Receiver<(String, crate::pipe::Pipe)>) -> crate::pipe::Pipe {
        let wait = std::time::Duration::from_secs(10);
        super::logs("default".into(), "web-0".into(), "nginx".into(), false);
        let (req, c) = engine.recv_timeout(wait).unwrap();
        assert!(req.starts_with("POST /containers/kiri-k8s/exec ") && req.contains("kubectl logs"), "{req}");
        c.write(b"HTTP/1.1 201 Created\r\nContent-Length: 10\r\n\r\n{\"Id\":\"x\"}").unwrap();
        let (req, c) = engine.recv_timeout(wait).unwrap();
        assert!(req.starts_with("POST /exec/x/start "), "{req}");
        c
    }

    /// Closing the connection doesn't end an exec, so kubectl is killed however
    /// early the page moves on.
    #[cfg(windows)]
    #[test]
    fn leaving_a_pod_log_while_it_opens_ends_its_kubectl() {
        if !alone("leaving_a_pod_log_while_it_opens_ends_its_kubectl", &std::env::temp_dir()) {
            return;
        }
        let engine = engine();
        let killed = |pid: &str| {
            let (req, _) = engine.recv_timeout(std::time::Duration::from_secs(5)).unwrap_or_else(|_| panic!("kubectl {pid} goes on"));
            assert!(req.contains(r#""kill""#) && req.contains(&format!("\"{pid}\"")), "{req}");
        };
        let head = b"HTTP/1.1 101 UPGRADED\r\n\r\n";
        // Before the exec has answered.
        let c = opening(&engine);
        super::stop_logs();
        c.write(head).unwrap();
        let _ = c.write(b"41\r\n");
        killed("41");
        // After, but before the shell has said its pid.
        let c = opening(&engine);
        c.write(head).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        super::stop_logs();
        let _ = c.write(b"42\r\n");
        killed("42");
    }

    /// A node that froze after it took the exec never says the first line: the
    /// log that was left ends all the same.
    #[cfg(windows)]
    #[test]
    fn a_pod_log_whose_node_froze_is_let_go() {
        if !alone("a_pod_log_whose_node_froze_is_let_go", &std::env::temp_dir()) {
            return;
        }
        let engine = engine();
        let c = opening(&engine);
        c.write(b"HTTP/1.1 101 UPGRADED\r\n\r\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        super::stop_logs();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(c.read(&mut [0u8; 16]).unwrap_or(0)));
        assert_eq!(rx.recv_timeout(super::OPEN_WAIT * 4), Ok(0), "its connection stays open");
    }

    #[cfg(windows)]
    #[test]
    fn a_pod_log_that_ended_leaves_the_next_ones_process() {
        if !alone("a_pod_log_that_ended_leaves_the_next_ones_process", &std::env::temp_dir()) {
            return;
        }
        let pause = || std::thread::sleep(std::time::Duration::from_millis(300));
        let engine = engine();
        let c = opening(&engine);
        c.write(b"HTTP/1.1 101 UPGRADED\r\n\r\n43\r\n").unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while super::LOGS.pid.lock().unwrap().is_none() && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let mut pid = super::LOGS.pid.lock().unwrap();
        assert_eq!(*pid, Some(43));
        // It ends while the next log is taking its place.
        c.flush();
        drop(c);
        pause();
        super::LOGS.live.stop();
        *pid = Some(44);
        drop(pid);
        pause();
        assert_eq!(*super::LOGS.pid.lock().unwrap(), Some(44));
    }

    #[test]
    fn pause_logs_with_active_pod_log_does_not_deadlock() {
        use std::sync::mpsc;
        use std::time::Duration;

        *super::PAUSED_LOGS.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *super::ACTIVE_LOGS.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(("default".into(), "web-0".into(), "nginx".into()));

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            super::pause_logs();
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(2))
            .expect("k8s::pause_logs deadlocked on ACTIVE_LOGS mutex");

        assert!(super::ACTIVE_LOGS.lock().unwrap_or_else(|e| e.into_inner()).is_none());
        let paused = super::PAUSED_LOGS.lock().unwrap_or_else(|e| e.into_inner()).take();
        assert_eq!(
            paused.map(|(ns, pod, c, _)| (ns, pod, c)),
            Some(("default".into(), "web-0".into(), "nginx".into()))
        );
    }
}

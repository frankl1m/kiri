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

use std::io::{self, BufRead, Read};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::client::{self, Closer};
use crate::engine::{brand, brands, emit, notice, tr, trf};

// The lists as the page shows them, and the names it may send: the Mac's.
#[path = "../../kiri/src/ui/k8s_items.rs"]
mod items;
use items::{summarize, valid};
// kubectl's own file, as the Mac's `kiri k8s` writes it.
#[path = "../../kiri/src/kubeconfig.rs"]
mod kubeconfig;

const IMAGE: (&str, &str) = ("rancher/k3s", "v1.37.1-k3s1");
const DEFAULT_IMAGE: &str = "rancher/k3s:v1.37.1-k3s1";
const PINNED_IMAGE: &str = "rancher/k3s@sha256:ca7f37d993d82ef0dcdcfecb2e0e2618ea541dbaffc620c8cedebe01a82acd0d";
const PINNED_CONFIGS: [&str; 2] = [
    "sha256:3a6621a59ca96f00a38c2455cd3f2635585e06c2891b4800b4b38fcfd657e5a0",
    "sha256:9ef91591ba2b1a07146f334abcfbb1fd6f77bb75bdfc375561e158cdf2ab97aa",
];
/// The node container; the window reads the cluster through it.
pub(crate) const NAME: &str = "kiri-k8s";
const VOLUME: &str = "kiri-k8s";
/// Removes `kiri-k8s` along with the three anonymous volumes `rancher/k3s`
/// declares (`/var/lib/cni`, `/var/lib/kubelet`, `/var/log`), while leaving the
/// named `kiri-k8s` state volume intact (#1103).
const DELETE_NODE_PATH: &str = "/containers/kiri-k8s?force=1&v=1";
const DELETE_VOLUME_PATH: &str = "/volumes/kiri-k8s?force=1";
/// The API server's port in the node, and the port it is published on by default.
const API_PORT: u16 = 6443;
/// How many ports after the asked-for one a start tries before giving up.
const PORT_TRIES: u16 = 20;
/// The label that keeps the port a node was made with, for while it's stopped.
const PORT_LABEL: &str = "dev.kiri.k8s.port";
/// The label that keeps the settings a node was made with.
const CONFIG_LABEL: &str = "dev.kiri.k8s.config";

/// A list is being read: the page asks every few seconds, and a slow
/// answer must not pile up more.
static LISTING: AtomicBool = AtomicBool::new(false);
/// After a list that got no answer, the next waits this long (unix seconds):
/// asking a node that is struggling every few seconds would only pile more
/// kubectl processes onto it.
static QUIET_UNTIL: AtomicU64 = AtomicU64::new(0);
/// The command running for the window ("start", "stop", "set",
/// "deletecluster"), one at a time.
static OP: Mutex<Option<&'static str>> = Mutex::new(None);
/// The one pod log stream the page shows, as detail.rs keeps the container's.
static LOGS: Mutex<Option<Closer>> = Mutex::new(None);
static LOGS_GEN: AtomicU64 = AtomicU64::new(0);
/// The node's process for the stream: closing the connection doesn't end an
/// exec, so a stop kills it.
static LOGS_PID: Mutex<Option<u32>> = Mutex::new(None);
static ACTIVE_LOGS: Mutex<Option<(String, String, String)>> = Mutex::new(None);
static PAUSED_LOGS: Mutex<Option<(String, String, String, u64)>> = Mutex::new(None);

const K8S_LOG_CHAN_CAP: usize = 512;

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new().name(name.into()).spawn(f);
}

fn context() -> &'static str {
    crate::flavor::CONTEXT.get()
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

/// The cluster's settings, in %LOCALAPPDATA%\Kiri\k8s.json: whether its API
/// server (and, through the engine, its LoadBalancer services) answers on
/// every interface rather than 127.0.0.1, extra names for its certificate,
/// and the port asked for. They are applied when the node container is
/// created, so a change recreates it; the cluster's state is in the volume
/// and stays.
#[derive(Clone, Default, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Config {
    #[serde(default)]
    lan: bool,
    #[serde(default)]
    tls_san: Vec<String>,
    /// The port asked for the API server (6443 when unset). When it is taken
    /// the node takes the next free one; `port` in its container says which.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    /// Custom k3s image tag (`rancher/k3s:<version>`), or `None` for `IMAGE.1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    /// Extra arguments appended to `k3s server`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    k3s_args: Vec<String>,
}

/// Maximum byte length of a single custom `--k3s-arg` value.
const MAX_K3S_ARG_LEN: usize = 512;

impl Config {
    fn api_port(&self) -> u16 {
        self.port.unwrap_or(API_PORT)
    }

    fn version_tag(&self) -> &str {
        self.version.as_deref().filter(|v| valid_version(v)).unwrap_or(IMAGE.1)
    }
}

fn valid_version(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && !tag.eq_ignore_ascii_case("default")
        && !tag.contains("..")
        && tag.as_bytes()[0].is_ascii_alphanumeric()
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_k3s_arg(arg: &str) -> bool {
    !arg.trim().is_empty()
        && arg.len() <= MAX_K3S_ARG_LEN
        && !arg.bytes().any(|b| b < 0x20 || b == 0x7f)
        && !arg.chars().any(char::is_control)
}

fn server_cmd(cfg: &Config) -> Vec<String> {
    let mut cmd: Vec<String> = [
        "server",
        "--disable",
        "traefik",
        "--tls-san",
        "127.0.0.1",
        "--tls-san",
        "localhost",
        "--write-kubeconfig-mode",
        "644",
    ]
    .map(String::from)
    .to_vec();
    for name in cfg.tls_san.iter().filter(|n| valid_san(n)) {
        cmd.extend(["--tls-san".to_owned(), name.clone()]);
    }
    for arg in cfg.k3s_args.iter().filter(|a| valid_k3s_arg(a)) {
        cmd.push(arg.clone());
    }
    cmd
}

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
    config_path().ok().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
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

/// The port a node container publishes its API server on: its live binding
/// while it runs, else the one it was made with.
fn bound_port(info: &Value) -> Option<u16> {
    let live = &info["NetworkSettings"]["Ports"][format!("{API_PORT}/tcp")][0]["HostPort"];
    let made = &info["Config"]["Labels"][PORT_LABEL];
    live.as_str().or(made.as_str()).and_then(|p| p.parse().ok())
}

/// A port no program on this PC holds (another Kiri's cluster, Docker
/// Desktop's, a tunnel): nothing answers on it and it can be bound. WSL
/// relays the engine's published ports to Windows' localhost, so a port
/// held in WSL answers here too.
fn port_free(port: u16, lan: bool) -> bool {
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    if std::net::TcpStream::connect_timeout(&local, Duration::from_millis(300)).is_ok() {
        return false;
    }
    let ip = if lan { [0, 0, 0, 0] } else { [127, 0, 0, 1] };
    std::net::TcpListener::bind(std::net::SocketAddr::from((ip, port))).is_ok()
}

/// The asked-for port, or the first free one of the next few.
fn pick_port(want: u16, lan: bool) -> io::Result<u16> {
    let last = want.saturating_add(PORT_TRIES);
    (want..=last).find(|&p| port_free(p, lan)).ok_or_else(|| {
        io::Error::other(format!(
            "ports {want}–{last} are all in use on this PC, so the cluster's API server has none to take. Choose another in Settings → Kubernetes, or stop what holds them, such as another Kubernetes"
        ))
    })
}

/// An extra certificate name: an IP address or a DNS name (`*.` allowed).
fn valid_san(name: &str) -> bool {
    name.parse::<std::net::IpAddr>().is_ok()
        || (!name.is_empty()
            && name.len() <= 253
            && name.trim_start_matches("*.").split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')))
}

// --- the engine, as the window's background requests ---------------------------------

/// One request marked as the window's own, so refreshing the lists never
/// counts as use of the engine: its status and JSON.
fn request(method: &str, path: &str, body: Option<&Value>) -> io::Result<(u16, Value)> {
    let r = client::request_with(method, path, body, true)?;
    Ok((r.status, r.json()))
}

/// A request of the cluster's own (start, stop): checked.
fn ok(r: io::Result<client::Response>) -> io::Result<client::Response> {
    let r = r?;
    if r.ok() { Ok(r) } else { Err(io::Error::other(r.error())) }
}

/// The node's state ("running", "exited", …, or "absent"), and the port its
/// API server is published on.
fn node_state() -> io::Result<(String, Option<u16>)> {
    let (status, info) = request("GET", &format!("/containers/{NAME}/json"), None)?;
    if status == 404 {
        return Ok(("absent".into(), None));
    }
    Ok((info["State"]["Status"].as_str().unwrap_or("unknown").to_owned(), bound_port(&info)))
}

fn exists() -> io::Result<bool> {
    Ok(client::request("GET", &format!("/containers/{NAME}/json"), None)?.ok())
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

// --- the lists ------------------------------------------------------------------------

/// Pods and Services, or why there are none: `{"type":"k8s","state":…}`.
fn list() {
    if LISTING.swap(true, Ordering::SeqCst) {
        return;
    }
    spawn("kiri-k8s-list", || {
        let event = read_lists();
        LISTING.store(false, Ordering::SeqCst);
        emit(event.to_string());
    });
}

fn current_op() -> Option<&'static str> {
    *OP.lock().unwrap_or_else(|e| e.into_inner())
}

fn read_lists() -> Value {
    let mut v = read_state();
    v["want_port"] = json!(config().api_port());
    // What Settings → Kubernetes shows: the context, the network settings, a command running.
    v["op"] = json!(current_op());
    v["context"] = json!(context());
    v["config"] = json!(config());
    v["default_version"] = json!(IMAGE.1);
    if let Ok(dir) = manifests_dir() {
        v["manifests_dir"] = json!(dir);
    }
    v
}

fn read_state() -> Value {
    let starting = current_op() == Some("start");
    let (state, port) = match node_state() {
        Ok(s) => s,
        Err(e) => return json!({"type": "k8s", "state": "unreachable", "starting": starting, "error": e.to_string()}),
    };
    // The port in the node's real binding, so the page shows the one in use.
    let mut v = read_running(&state, starting);
    v["port"] = json!(port);
    v
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn read_running(state: &str, starting: bool) -> Value {
    if state != "running" {
        return json!({"type": "k8s", "state": state, "starting": starting});
    }
    let now = now();
    if now < QUIET_UNTIL.load(Ordering::SeqCst) {
        return json!({"type": "k8s", "state": "running", "ready": false, "starting": starting, "error": "the API server didn't answer; asking again shortly"});
    }
    // Warnings go to stderr, which the terminal mixes in: the JSON starts at
    // the first line that opens an object.
    let parsed = kubectl(&["get", "pods,services", "--all-namespaces", "-o", "json", "--request-timeout=20s"]).and_then(|(code, out)| {
        let at = out.find("\n{").map(|i| i + 1).or_else(|| out.starts_with('{').then_some(0));
        match at.and_then(|i| serde_json::from_str::<Value>(&out[i..]).ok()) {
            Some(v) if code == 0 => Ok(v),
            // Killed by `timeout`: the API server never answered.
            _ if code == 137 => Err(io::Error::new(io::ErrorKind::TimedOut, "kubectl got no answer in 30 s")),
            _ => Err(io::Error::other(out.trim().lines().last().unwrap_or("kubectl failed").to_owned())),
        }
    });
    match parsed {
        Ok(v) => summarize(&v, starting),
        // Up, but the API server isn't answering yet (it takes a few seconds after a start).
        Err(e) => {
            // A timeout (the node itself not answering) waits 30 s; a quick refusal, while the API starts, doesn't.
            let timed_out = matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut);
            if timed_out {
                QUIET_UNTIL.store(now + 30, Ordering::SeqCst);
            }
            let error = if timed_out { "the node didn't answer in 30 s".to_owned() } else { e.to_string() };
            json!({"type": "k8s", "state": "running", "ready": false, "starting": starting, "error": error})
        }
    }
}

// --- actions --------------------------------------------------------------------------

/// Deletes a pod without waiting for it to go; the next list shows it terminating.
fn delete(ns: String, pod: String) {
    if !valid(&ns) || !valid(&pod) {
        return;
    }
    spawn("kiri-k8s-delete", move || {
        match kubectl(&["delete", "pod", "-n", &ns, &pod, "--wait=false"]) {
            Ok((0, _)) => emit(notice("ok", &format!("Deleting pod {pod}"))),
            Ok((_, out)) => emit(notice("error", out.trim().lines().last().unwrap_or("kubectl delete failed"))),
            Err(e) => emit(notice("error", &e.to_string())),
        }
        list();
    });
}

/// A command on the cluster, on its own thread, as `kiri k8s` runs on the
/// Mac: each line it says is the page's progress, and its error the toast.
fn op(name: &'static str, run: impl FnOnce(&dyn Fn(&str)) -> io::Result<()> + Send + 'static) {
    {
        let mut running = OP.lock().unwrap_or_else(|e| e.into_inner());
        if running.is_some() {
            return emit(notice("error", &tr("Kubernetes is busy with another change; try again in a moment")));
        }
        *running = Some(name);
    }
    spawn("kiri-k8s-op", move || {
        let say = |line: &str| emit(json!({"type": "k8sop", "op": name, "state": "progress", "line": line.trim_end_matches('…')}).to_string());
        // Make sure the engine is up; the cluster's own requests then wake it.
        let result = crate::engine::ensure_daemon().and_then(|()| run(&say));
        *OP.lock().unwrap_or_else(|e| e.into_inner()) = None;
        // A new or restarted node answers at once: no waiting out an earlier timeout.
        QUIET_UNTIL.store(0, Ordering::SeqCst);
        match result {
            Ok(()) => {
                // The port the node really got, for the notice.
                let port = node_state().ok().filter(|(state, _)| state == "running").and_then(|(_, p)| p);
                emit(json!({"type": "k8sop", "op": name, "state": "done", "context": context(), "port": port, "want_port": config().api_port()}).to_string());
            }
            Err(e) => {
                crate::serve::log(&format!("k8s {name}: {e}"));
                emit(json!({"type": "k8sop", "op": name, "state": "error", "error": e.to_string()}).to_string());
            }
        }
        list();
    });
}

/// `kiri k8s start`: the node container, made if need be, started and
/// waited for; then the kubeconfig.
fn start(say: &dyn Fn(&str)) -> io::Result<()> {
    let t0 = Instant::now();
    let cfg = config();
    let want = cfg.api_port();
    // A stopped node keeps its port unless something else has taken it since;
    // then it is made again (its state is in the volume) on a free one.
    let mut moved_to = None;
    if exists()? {
        let info = client::get(&format!("/containers/{NAME}/json"))?;
        let image = format!("{}:{}", IMAGE.0, cfg.version_tag());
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
        let repo = IMAGE.0;
        let tag = cfg.version_tag();
        let image = format!("{repo}:{tag}");
        ensure_k3s_image(repo, tag, &image, say)?;
        let cmd = server_cmd(&cfg);
        let body = json!({
            "Image": image,
            "Cmd": cmd,
            "Hostname": "kiri",
            "Labels": {"dev.kiri.k8s": "1", PORT_LABEL: port.to_string(), CONFIG_LABEL: made_with(&cfg)},
            "ExposedPorts": {"6443/tcp": {}},
            "HostConfig": {
                "Privileged": true,
                "Tmpfs": {"/run": "", "/var/run": ""},
                "Binds": binds(),
                "PortBindings": {"6443/tcp": [{"HostIp": if cfg.lan { "0.0.0.0" } else { "127.0.0.1" }, "HostPort": port.to_string()}]},
                "RestartPolicy": {"Name": "unless-stopped"},
            },
        });
        ok(client::request("POST", &format!("/containers/create?name={NAME}"), Some(&body)))?;
        if image == DEFAULT_IMAGE {
            let created = client::get(&format!("/containers/{NAME}/json"))?;
            if !is_pinned_config(created["Image"].as_str()) {
                let _ = client::request("DELETE", DELETE_NODE_PATH, None);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("refusing to start privileged {NAME}: container image digest {:?} does not match pinned {DEFAULT_IMAGE}", created["Image"].as_str()),
                ));
            }
        }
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

fn is_pinned_config(id: Option<&str>) -> bool {
    id.is_some_and(|d| PINNED_CONFIGS.contains(&d))
}

fn local_default_k3s_verified() -> io::Result<bool> {
    let r = client::request("GET", &format!("/images/{DEFAULT_IMAGE}/json"), None)?;
    if r.status == 404 {
        return Ok(false);
    }
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    Ok(is_pinned_config(r.json()["Id"].as_str()))
}

fn ensure_k3s_image(repo: &str, tag: &str, image: &str, say: &dyn Fn(&str)) -> io::Result<()> {
    if image == DEFAULT_IMAGE {
        if local_default_k3s_verified()? {
            return Ok(());
        }
        say(&format!("pulling {DEFAULT_IMAGE} (pinned digest)…"));
        pull_path(&format!("/images/create?fromImage={}", crate::engine::path_escape(PINNED_IMAGE)))?;
        ok(client::request("POST", &format!("/images/{PINNED_IMAGE}/tag?repo={}&tag={}", crate::engine::path_escape(repo), crate::engine::path_escape(tag)), None))?;
        if !local_default_k3s_verified()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("pulled {DEFAULT_IMAGE} does not match pinned config digest"),
            ));
        }
        return Ok(());
    }
    say(&format!("pulling {repo}:{tag}…"));
    pull(repo, tag)
}

/// Pulls the node's image through the engine, waiting for the whole of it.
fn pull(repo: &str, tag: &str) -> io::Result<()> {
    pull_path(&format!("/images/create?fromImage={}&tag={}", crate::engine::path_escape(repo), crate::engine::path_escape(tag)))
}

fn pull_path(path: &str) -> io::Result<()> {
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

fn delete_engine_state_with(
    mut request: impl FnMut(&str, &str) -> io::Result<client::Response>,
) -> io::Result<()> {
    let _ = request("DELETE", DELETE_NODE_PATH)?;
    // An explicit delete: forced, so a damaged container list (which makes
    // the engine refuse removals it can't vouch for) doesn't keep it; any
    // other refusal is said, not reported as deleted.
    let r = request("DELETE", DELETE_VOLUME_PATH)?;
    if !r.ok() && r.status != 404 {
        return Err(io::Error::other(format!("Kubernetes' state (volume {VOLUME}) was not deleted: {}", r.error())));
    }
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
    let mut cfg = config();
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
        if args.len() > 64 {
            return Err(io::Error::other("too many --k3s-arg values (at most 64)"));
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
    let path = config_path()?;
    std::fs::create_dir_all(path.parent().expect("has a parent"))?;
    std::fs::write(&path, serde_json::to_vec(&cfg).map_err(io::Error::other)?)?;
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
    stop_logs_inner(true);
    if !valid(&ns) || !valid(&pod) || !valid(&container) {
        return;
    }
    if !previous {
        *ACTIVE_LOGS.lock().unwrap_or_else(|e| e.into_inner()) = Some((ns.clone(), pod.clone(), container.clone()));
    }
    let generation = LOGS_GEN.load(Ordering::SeqCst);
    let key = format!("{ns}/{pod}/{container}{}", if previous { "/previous" } else { "" });
    spawn("kiri-k8s-logs", move || {
        if LOGS_GEN.load(Ordering::SeqCst) != generation {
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
                if LOGS_GEN.load(Ordering::SeqCst) == generation {
                    emit(notice("error", &trf("Logs: {error}", &[("error", &e)])));
                }
                return;
            }
        };
        let closer = r.closer();
        {
            let mut slot = LOGS.lock().unwrap_or_else(|e| e.into_inner());
            if LOGS_GEN.load(Ordering::SeqCst) != generation {
                closer.close();
                return;
            }
            if let Some(prev) = slot.replace(closer) {
                prev.close();
            }
        }
        let mut first = String::new();
        let _ = r.read_line(&mut first);
        if let Ok(pid) = first.trim().parse::<u32>() {
            let mut pid_slot = LOGS_PID.lock().unwrap_or_else(|e| e.into_inner());
            if LOGS_GEN.load(Ordering::SeqCst) != generation {
                r.closer().close();
                return kill(pid);
            }
            if let Some(prev_pid) = pid_slot.replace(pid) {
                kill(prev_pid);
            }
        }
        let (tx, rx) = mpsc::sync_channel::<(bool, Vec<u8>)>(K8S_LOG_CHAN_CAP);
        let flush_key = key.clone();
        spawn("kiri-k8s-logs-emit", move || {
            crate::detail::lastlogs::run_paced_loop(
                rx,
                || LOGS_GEN.load(Ordering::SeqCst) == generation,
                |parts| emit(json!({"type": "k8slogs", "key": flush_key, "parts": parts}).to_string()),
                || emit(json!({"type": "k8slogs-end", "key": flush_key}).to_string()),
            );
        });
        let mut buf = [0u8; 16 * 1024];
        loop {
            if LOGS_GEN.load(Ordering::SeqCst) != generation {
                break;
            }
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if LOGS_GEN.load(Ordering::SeqCst) != generation || tx.send((false, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
        // Ended by itself: its pid may be another process's soon.
        if LOGS_GEN.load(Ordering::SeqCst) == generation {
            LOGS_PID.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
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

fn stop_logs_inner(clear_paused: bool) {
    *ACTIVE_LOGS.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if clear_paused {
        *PAUSED_LOGS.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    let prev = {
        let mut slot = LOGS.lock().unwrap_or_else(|e| e.into_inner());
        LOGS_GEN.fetch_add(1, Ordering::SeqCst);
        slot.take()
    };
    if let Some(pid) = LOGS_PID.lock().unwrap_or_else(|e| e.into_inner()).take() {
        kill(pid);
    }
    if let Some(c) = prev {
        c.close();
    }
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
    fn the_port_comes_from_the_binding_then_the_label() {
        let running = serde_json::json!({"NetworkSettings": {"Ports": {"6443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "6444"}]}}, "Config": {"Labels": {"dev.kiri.k8s.port": "6450"}}});
        assert_eq!(super::bound_port(&running), Some(6444));
        let stopped = serde_json::json!({"NetworkSettings": {"Ports": {}}, "Config": {"Labels": {"dev.kiri.k8s.port": "6450"}}});
        assert_eq!(super::bound_port(&stopped), Some(6450));
        assert_eq!(super::bound_port(&serde_json::json!({})), None);
    }

    #[test]
    fn a_busy_port_moves_the_api_to_the_next_free_one() {
        // Below the ports the system hands out: `port_free` connects to the next ones,
        // which could be other tests' listeners, and near 65535 there are none.
        let held = (28100..28900).find_map(|p| std::net::TcpListener::bind(("127.0.0.1", p)).ok()).unwrap();
        let port = held.local_addr().unwrap().port();
        assert!(!super::port_free(port, false));
        let got = super::pick_port(port, false).unwrap();
        assert!(got > port && got <= port + super::PORT_TRIES, "{got}");
    }

    #[test]
    fn certificate_names_are_addresses_or_domains() {
        for ok in ["192.168.1.20", "::1", "my-pc.local", "*.example.com", "k8s"] {
            assert!(super::valid_san(ok), "{ok}");
        }
        for bad in ["", "a b", "-x.com", "a..b", "x/y", "--flag"] {
            assert!(!super::valid_san(bad), "{bad}");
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
            super::server_cmd(&cfg),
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

    #[test]
    fn delete_cluster_removes_node_with_anonymous_volumes_then_named_volume() {
        assert_eq!(super::DELETE_NODE_PATH, format!("/containers/{}?force=1&v=1", super::NAME));
        assert_eq!(super::DELETE_VOLUME_PATH, format!("/volumes/{}?force=1", super::VOLUME));

        let mut calls = Vec::new();
        super::delete_engine_state_with(|method, path| {
            calls.push((method.to_owned(), path.to_owned()));
            Ok(crate::client::Response { status: 204, body: Vec::new() })
        })
        .unwrap();
        assert_eq!(
            calls,
            vec![
                ("DELETE".into(), "/containers/kiri-k8s?force=1&v=1".into()),
                ("DELETE".into(), "/volumes/kiri-k8s?force=1".into()),
            ]
        );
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

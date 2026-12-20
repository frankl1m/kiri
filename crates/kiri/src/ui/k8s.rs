//! The window's Kubernetes section: Pods and Services of the `kiri k8s`
//! cluster, a pod's logs, Delete, and Start when it is off.
//!
//! Everything goes through `kubectl` inside the `kiri-k8s` container, by the
//! engine's exec API, so the Mac needs no kubectl and no kubeconfig. Nothing
//! here starts the cluster or wakes the VM on its own: the lists are read
//! only while the node container runs (and so the VM is awake), with
//! requests marked as the window's own, which don't count as use.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::Duration;

use serde_json::{Value, json};

use super::live::Live;
use super::{brand, brands, emit, ensure_daemon, notice, tr};
use crate::client;
use crate::k8s::{DEFAULT_VERSION, NAME, bound_port, config, manifests_dir};

// The lists as the page shows them, and the names it may send: shared with the Windows window,
// which includes the file too; `brand` and `brands` above are for it.
#[path = "k8s_items.rs"]
mod items;
use items::valid;
// The lists, Delete and the commands one at a time.
#[path = "k8s_lists.rs"]
mod lists;
use lists::{delete, list, op};

/// The one pod log stream the page shows, as detail.rs keeps the container's.
static LOGS: Live<UnixStream> = Live::new(|s| {
    let _ = s.shutdown(std::net::Shutdown::Both);
});
/// The node's process for the stream: closing the connection doesn't end an
/// exec, so a stop kills it.
static LOGS_PID: Mutex<Option<u32>> = Mutex::new(None);

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new().name(name.into()).spawn(f);
}

/// A command from the page: `{"cmd":"k8s","action":…,"value":{ns,pod,container}}`.
pub fn handle(action: &str, value: &Value) {
    let arg = |k: &str| value[k].as_str().unwrap_or_default().to_owned();
    match action {
        "list" => list(),
        "start" => op("start", run(vec!["start".into()])),
        "stop" => op("stop", run(vec!["stop".into()])),
        "deletecluster" => op("deletecluster", run(vec!["delete".into()])),
        // Settings → Kubernetes: saved, and the node recreated with them.
        "set" => {
            let sans: Vec<&str> = value["tls_san"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            let lan = if value["lan"] == true { "on" } else { "off" };
            let mut args: Vec<String> = vec!["set".into(), "--lan".into(), lan.into(), "--tls-san".into(), sans.join(",")];
            if let Some(port) = value["port"].as_u64() {
                args.extend(["--port".into(), port.to_string()]);
            }
            if let Some(ver) = value.get("version") {
                let raw = ver.as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("default");
                args.extend(["--version".into(), raw.to_owned()]);
            }
            if let Some(kargs) = value.get("k3s_args").and_then(Value::as_array) {
                let list: Vec<String> = kargs.iter().filter_map(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
                if list.is_empty() {
                    args.push("--clear-k3s-args".into());
                } else {
                    for a in list {
                        args.extend(["--k3s-arg".into(), a]);
                    }
                }
            }
            op("set", run(args));
        }
        "manifests" => {
            if let Ok(dir) = manifests_dir() {
                let _ = std::fs::create_dir_all(&dir);
                super::open(&dir);
            }
        }
        "delete" => delete(arg("ns"), arg("pod")),
        "logs" => logs(arg("ns"), arg("pod"), arg("container"), value["previous"] == true),
        "logsstop" => {
            stop_logs();
        }
        "copy" => copy(value["text"].as_str().unwrap_or("")),
        _ => {}
    }
}

/// Settings' Copy buttons (the API server's address, a kubectl command):
/// the page's own clipboard needs a gesture WebKit doesn't always see.
#[cfg(target_os = "linux")]
fn copy(text: &str) {
    super::window::copy(text);
    emit(notice("ok", &super::trf("Copied {text}", &[("text", &text)])));
}

#[cfg(not(target_os = "linux"))]
fn copy(text: &str) {
    use std::io::Write;
    let done = std::process::Command::new("/usr/bin/pbcopy").stdin(std::process::Stdio::piped()).spawn().and_then(|mut c| {
        c.stdin.take().expect("piped").write_all(text.as_bytes())?;
        c.wait()
    });
    match done {
        Ok(s) if s.success() => emit(notice("ok", &super::trf("Copied {text}", &[("text", &text)]))),
        _ => emit(notice("error", &super::tr("Couldn't copy to the clipboard"))),
    }
}

// --- the engine, as the window's background requests ---------------------------------

fn connect() -> io::Result<UnixStream> {
    let s = UnixStream::connect(client::socket()?)?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    Ok(s)
}

/// Writes one request marked as the window's own (`X-Kiri-Background`), so
/// refreshing the lists never counts as use of the VM.
fn write_request(s: &mut UnixStream, method: &str, path: &str, body: Option<&Value>, extra: &str) -> io::Result<()> {
    let payload = body.map(Value::to_string).unwrap_or_default();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: kiri\r\nX-Kiri-Background: 1\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    )
}

fn request(method: &str, path: &str, body: Option<&Value>) -> io::Result<(u16, Value)> {
    let mut s = connect()?;
    write_request(&mut s, method, path, body, "Connection: close\r\n")?;
    let r = client::answer(s)?;
    Ok((r.status, r.json()))
}

/// Starts `cmd` in the node container and returns the connection its
/// output arrives on (unframed: the exec has a terminal) and the exec's id.
fn exec_start(cmd: &[&str]) -> io::Result<(BufReader<UnixStream>, String)> {
    let body = json!({"Cmd": cmd, "AttachStdout": true, "AttachStderr": true, "Tty": true});
    let (status, created) = request("POST", &format!("/containers/{NAME}/exec"), Some(&body))?;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(created["message"].as_str().unwrap_or("exec failed").to_owned()));
    }
    let id = created["Id"].as_str().unwrap_or_default().to_owned();
    let mut s = connect()?;
    write_request(&mut s, "POST", &format!("/exec/{id}/start"), Some(&json!({"Detach": false, "Tty": true})), "Connection: Upgrade\r\nUpgrade: tcp\r\n")?;
    let mut r = BufReader::new(s);
    let (status, _, _) = client::head(&mut r)?;
    if status != 101 && status != 200 {
        return Err(io::Error::other(format!("exec: HTTP {status}")));
    }
    Ok((r, id))
}

/// `kubectl …` in the node: its exit code and output. A starved API server
/// can leave kubectl waiting for good, `--request-timeout` or not, so the
/// node kills it after 30 s and the window stops reading soon after: none
/// pile up, and the page hears it isn't answering.
fn kubectl(args: &[&str]) -> io::Result<(i64, String)> {
    let cmd: Vec<&str> = ["timeout", "-s", "KILL", "30", "kubectl"].into_iter().chain(args.iter().copied()).collect();
    let (mut r, id) = exec_start(&cmd)?;
    r.get_ref().set_read_timeout(Some(std::time::Duration::from_secs(35)))?;
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    let code = request("GET", &format!("/exec/{id}/json"), None)?.1["ExitCode"].as_i64().unwrap_or(-1);
    Ok((code, String::from_utf8_lossy(&out).replace("\r\n", "\n")))
}

// --- actions --------------------------------------------------------------------------

/// `kiri k8s …`, as its own process, as the command line runs it: each line
/// it prints is the page's progress, and its last error line the toast.
fn run(args: Vec<String>) -> impl FnOnce(&dyn Fn(&str)) -> io::Result<()> + Send + 'static {
    move |say| {
        let exe = std::env::current_exe()?;
        let mut child = std::process::Command::new(exe)
            .arg("k8s")
            .args(&args)
            // Its lines (and its requests to the engine) under this op.
            .env("KIRI_OP", crate::diag::op().unwrap_or_default())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        let stderr = child.stderr.take();
        let err = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(mut e) = stderr {
                let _ = e.read_to_string(&mut s);
            }
            s
        });
        if let Some(out) = child.stdout.take() {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                say(&line);
            }
        }
        let status = child.wait()?;
        let err = err.join().unwrap_or_default();
        if status.success() {
            return Ok(());
        }
        let why = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("kiri k8s failed").trim();
        Err(io::Error::other(why.strip_prefix("kiri: ").unwrap_or(why).to_owned()))
    }
}

/// The command's lines in the log go under one op, which the page's error
/// shows.
fn logged(name: &str, f: impl FnOnce()) {
    let _op = crate::diag::enter_op(crate::diag::new_op(&format!("k8s{name}")));
    crate::diag::info!("action started", action = format!("k8s {name}"));
    f();
}

fn log_failed(name: &str, e: &io::Error) -> Option<String> {
    crate::diag::warn!("action failed", action = format!("k8s {name}"), error = e);
    crate::diag::op()
}

fn context() -> &'static str {
    crate::flavor::CONTEXT.get()
}

/// Follows a pod container's log: the last lines, then as they come, in
/// batches of a few milliseconds as the container page's logs. `previous`
/// shows the run before the last restart instead (a crash loop's reason).
fn logs(ns: String, pod: String, container: String, previous: bool) {
    let generation = stop_logs();
    if !valid(&ns) || !valid(&pod) || !valid(&container) {
        return;
    }
    let key = format!("{ns}/{pod}/{container}{}", if previous { "/previous" } else { "" });
    spawn("kiri-k8s-logs", move || {
        let which = if previous { "--previous" } else { "-f" };
        // The shell says its pid first, then becomes kubectl.
        let (mut r, _) = match exec_start(&["sh", "-c", "echo $$; exec kubectl logs \"$@\"", "logs", which, "--tail=2000", "-n", &ns, &pod, "-c", &container]) {
            Ok(s) => s,
            Err(e) => {
                if LOGS.is(generation) {
                    emit(notice("error", &super::trf("Logs: {error}", &[("error", &e)])));
                }
                return;
            }
        };
        let mut first = String::new();
        let _ = r.read_line(&mut first);
        if let Ok(pid) = first.trim().parse::<u32>() {
            let mut slot = LOGS_PID.lock().unwrap_or_else(|e| e.into_inner());
            if !LOGS.is(generation) {
                drop(slot);
                return kill(pid);
            }
            *slot = Some(pid);
        }
        // Left meanwhile: stop_logs has the pid, and ends the process.
        if r.get_ref().try_clone().is_ok_and(|c| !LOGS.keep(generation, c)) {
            return;
        }
        // No read timeout: a quiet pod can say nothing for minutes.
        let _ = r.get_ref().set_read_timeout(None);
        let (tx, rx) = mpsc::sync_channel::<(bool, Vec<u8>)>(super::lastlogs::LIVE_CHAN_CAP);
        let flush_key = key.clone();
        spawn("kiri-k8s-logs-emit", move || {
            super::lastlogs::run_paced_loop(
                rx,
                || LOGS.is(generation),
                |parts| emit(json!({"type": "k8slogs", "key": flush_key, "parts": parts}).to_string()),
                || emit(json!({"type": "k8slogs-end", "key": flush_key}).to_string()),
            );
        });
        let mut buf = [0u8; 16 * 1024];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !LOGS.is(generation) || tx.send((false, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
        // Ended by itself: its pid may be another process's soon.
        let mut slot = LOGS_PID.lock().unwrap_or_else(|e| e.into_inner());
        if LOGS.is(generation) {
            slot.take();
        }
    });
}

fn kill(pid: u32) {
    spawn("kiri-k8s-logs-kill", move || {
        if let Ok((mut r, _)) = exec_start(&["kill", &pid.to_string()]) {
            let _ = r.read_to_end(&mut Vec::new());
        }
    });
}

/// Ends the pod log on the page; the generation of the next.
pub(super) fn stop_logs() -> u64 {
    let next = LOGS.stop();
    if let Some(pid) = LOGS_PID.lock().unwrap_or_else(|e| e.into_inner()).take() {
        kill(pid);
    }
    next
}

#[cfg(test)]
mod tests {
    /// Against a running cluster (`kiri k8s start`), read-only:
    /// `KIRI_LIVE_K8S=1 KIRI_SOCKET=~/.kiri-dev/run/docker.sock cargo test -p kiri live_k8s_lists -- --nocapture`.
    #[test]
    fn live_k8s_lists() {
        if std::env::var_os("KIRI_LIVE_K8S").is_none() {
            return;
        }
        let v = super::lists::read_lists();
        assert_eq!((v["state"].as_str(), v["ready"].as_bool()), (Some("running"), Some(true)), "{v}");
        let pods = v["pods"].as_array().unwrap();
        assert!(pods.iter().any(|p| p["ns"] == "kube-system" && p["name"].as_str().unwrap().starts_with("coredns")), "{pods:?}");
        assert!(v["services"].as_array().unwrap().iter().any(|s| s["name"] == "kubernetes" && s["ns"] == "default"));
        for p in pods {
            eprintln!("{:<12} {:<44} {:<18} {:<5} {}", p["ns"].as_str().unwrap(), p["name"].as_str().unwrap(), p["status"].as_str().unwrap(), p["ready"].as_str().unwrap(), p["restarts"]);
        }
        let (code, out) = super::kubectl(&["version", "--client"]).unwrap();
        assert!(code == 0 && out.contains("Client Version"), "{out}");
    }
}

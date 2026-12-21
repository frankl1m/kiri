//! The Kubernetes section's lists, Delete, and the commands it runs one at a
//! time: the same on every system. What includes this file has the way to the
//! node (`request`, `kubectl`), the cluster's settings, and the log: `logged`
//! runs a command under it, and `log_failed` gives its id there if it has one.

use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde_json::{Value, json};

use super::items::{summarize, valid};
use super::{DEFAULT_VERSION, NAME, bound_port, config, context, emit, ensure_daemon, kubectl, log_failed, logged, manifests_dir, notice, request, spawn, tr};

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

/// The node's state ("running", "exited", …, or "absent"), and the port its
/// API server is published on.
fn node_state() -> io::Result<(String, Option<u16>)> {
    let (status, info) = request("GET", &format!("/containers/{NAME}/json"), None)?;
    if status == 404 {
        return Ok(("absent".into(), None));
    }
    Ok((info["State"]["Status"].as_str().unwrap_or("unknown").to_owned(), bound_port(&info)))
}

/// Pods and Services, or why there are none: `{"type":"k8s","state":…}`.
pub(super) fn list() {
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

pub(super) fn read_lists() -> Value {
    let mut v = read_state();
    v["want_port"] = json!(config().api_port());
    // What Settings → Kubernetes shows: the context, the network settings, a command running.
    v["op"] = json!(current_op());
    v["context"] = json!(context());
    v["config"] = json!(config());
    v["default_version"] = json!(DEFAULT_VERSION);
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

pub(super) fn now() -> u64 {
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

/// Deletes a pod without waiting for it to go; the next list shows it terminating.
pub(super) fn delete(ns: String, pod: String) {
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

/// A command on the cluster, on its own thread: each line it says is the
/// page's progress, and its error the toast.
pub(super) fn op(name: &'static str, run: impl FnOnce(&dyn Fn(&str)) -> io::Result<()> + Send + 'static) {
    {
        let mut running = OP.lock().unwrap_or_else(|e| e.into_inner());
        if running.is_some() {
            return emit(notice("error", &tr("Kubernetes is busy with another change; try again in a moment")));
        }
        *running = Some(name);
    }
    spawn("kiri-k8s-op", move || {
        logged(name, || {
            let say = |line: &str| emit(json!({"type": "k8sop", "op": name, "state": "progress", "line": line.trim_end_matches('…')}).to_string());
            // Make sure the engine is up; the cluster's own requests then wake it.
            let result = ensure_daemon().and_then(|()| run(&say));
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
                    let mut v = json!({"type": "k8sop", "op": name, "state": "error", "error": e.to_string()});
                    if let Some(id) = log_failed(name, &e) {
                        v["logop"] = json!(id);
                    }
                    emit(v.to_string());
                }
            }
            list();
        });
    });
}

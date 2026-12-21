//! Commands of the page that are one request to the engine and its answer,
//! and the small things the lists need, the same on every system: the Mac and
//! Linux window's (ui/mod.rs) and Windows' (kiri-win's engine.rs, which
//! includes this file). `asking_starts_it` is whether a request would start
//! an engine the person stopped, and `NO_ENV` what to do about an engine too old
//! to change a container's environment.

use std::io;

use serde_json::{Value, json};

use super::{NO_ENV, brands, emit, asking_starts_it, notice, prefs, spawn_logged, tr, trf};
use crate::client;

/// Whether an engine `/events` line can alter container, image, volume or
/// network state shown in the window (`exec_*` lifecycle events never do).
pub(crate) fn event_changes_state(ev: &Value) -> bool {
    !ev["Action"].as_str().is_some_and(|a| a.starts_with("exec_"))
}

pub(crate) fn expect_ok(r: io::Result<client::Response>) -> io::Result<()> {
    let r = r?;
    if r.ok() { Ok(()) } else { Err(io::Error::other(r.error())) }
}

/// For a URL's path or a value of its query; `/`, `:` and `@` stay as they
/// are, so an image name reads the same in the request as in the window.
pub(crate) fn path_escape(s: &str) -> String {
    kiri_common::url::escape(s, b"-._~:/@")
}

/// Looks up the brand logo for an image name like `bitnami/redis:7`: first by
/// the whole repository path, then by its last component.
pub(crate) fn brand(name: &str) -> Option<[&'static str; 2]> {
    let name = name.split_once('@').map_or(name, |(n, _)| n);
    let repo = match name.rfind(':') {
        Some(i) if !name[i..].contains('/') => &name[..i],
        _ => name,
    };
    let last = repo.rsplit('/').next().unwrap_or(repo);
    let slug = [repo, last].into_iter().find_map(|key| brands::IMAGES.binary_search_by_key(&key, |(k, _)| k).ok().map(|i| brands::IMAGES[i].1))?;
    let i = brands::BRANDS.binary_search_by_key(&slug, |(s, _, _)| s).ok()?;
    let (_, hex, path) = brands::BRANDS[i];
    Some([hex, path])
}

/// Where a published port answers: `localhost:<port>`, the handy URL, noting
/// that the bind is every interface (the default, as Docker's), or else the
/// address it was bound to (`-p 127.0.0.1:8080:80`).
pub(crate) fn published(b: &Value) -> Option<String> {
    let p = b["HostPort"].as_str()?;
    Some(match b["HostIp"].as_str().unwrap_or("") {
        "" | "0.0.0.0" | "::" => format!("localhost:{p} (all interfaces)"),
        ip => format!("{ip}:{p}"),
    })
}

/// A container's new environment. The engine keeps the container, files and
/// all, and restarts it if it was running.
pub(crate) fn set_env(id: &str, env: Vec<String>) -> io::Result<()> {
    let r = client::request("POST", &format!("/kiri/containers/{id}/env"), Some(&json!({"env": env})))?;
    if r.status == 404 && !r.error().contains("No such container") {
        return Err(io::Error::other(NO_ENV));
    }
    expect_ok(Ok(r))?;
    let info = client::get(&format!("/containers/{id}/json"))?;
    let name = info["Name"].as_str().unwrap_or_default().trim_start_matches('/');
    let text = if info["State"]["Running"].as_bool() == Some(true) { trf("{name} restarted with the new environment", &[("name", &name)]) } else { trf("{name} has the new environment", &[("name", &name)]) };
    emit(notice("ok", &text));
    emit(json!({"type": "inspect", "id": id, "info": info}).to_string());
    Ok(())
}

pub(crate) fn builder_settings(save: Option<Value>) {
    if let Some(body) = save {
        match client::request("POST", "/kiri/builder", Some(&body)) {
            Ok(r) if r.ok() => {
                let mut v = r.json();
                v["type"] = json!("buildersettings");
                emit(v.to_string());
                emit(notice("ok", &tr("Builder settings saved")));
                return;
            }
            Ok(r) => emit(notice("error", &trf("Could not save builder settings: {error}", &[("error", &r.error())]))),
            Err(e) => emit(notice("error", &trf("Could not save builder settings: {error}", &[("error", &e)]))),
        }
    }
    let mut ev = client::get_background("/kiri/builder").unwrap_or_else(|e| json!({"error": e.to_string()}));
    ev["type"] = json!("buildersettings");
    emit(ev.to_string());
}

pub(crate) fn forge_check() {
    match client::request("GET", "/kiri/builder/check", None) {
        Ok(r) if r.ok() => {
            let mut v = r.json();
            let has_upd = v["update_available"].as_bool() == Some(true);
            v["type"] = json!("forgecheck");
            v["manual"] = json!(true);
            emit(v.to_string());
            if has_upd {
                native_build(None);
            }
        }
        Ok(r) => emit(json!({"type": "forgecheck", "manual": true, "error": r.error()}).to_string()),
        Err(e) => emit(json!({"type": "forgecheck", "manual": true, "error": e.to_string()}).to_string()),
    }
}

/// Settings → Builds: whether `kiri build` uses Forge, Kiri's own build engine (the
/// engine's setting, as `kiri builder use` sets it); with a value, switches
/// it first.
pub(crate) fn native_build(set: Option<bool>) {
    if let Some(on) = set
        && let Err(e) = expect_ok(client::request("POST", "/kiri/builder", Some(&json!({"native": on}))))
    {
        emit(notice("error", &trf("Couldn't change the builder kiri build uses: {error}", &[("error", &e)])));
    }
    let mut v = client::get("/kiri/builder").unwrap_or_else(|e| json!({"error": e.to_string()}));
    v["type"] = json!("nativebuild");
    emit(v.to_string());
}

/// Checks for a standalone `kiri-forge` update in the background without waking
/// a stopped engine or an idle VM, or showing transient errors at startup.
pub(crate) fn forge_check_bg(manual: bool) {
    if !manual && (prefs()["updateAuto"] == false || crate::version::no_update_check_env() || asking_starts_it()) {
        return;
    }
    if let Ok(mut v) = client::get_background("/kiri/builder/check") {
        let has_upd = v["update_available"].as_bool() == Some(true);
        v["type"] = json!("forgecheck");
        v["manual"] = json!(manual);
        emit(v.to_string());
        if has_upd && let Ok(mut nv) = client::get_background("/kiri/builder") {
            nv["type"] = json!("nativebuild");
            emit(nv.to_string());
        }
    }
}

pub(crate) fn forge_update() {
    let began = std::time::Instant::now();
    match client::request("POST", "/kiri/builder/update", None) {
        Ok(r) if r.ok() => {
            let mut v = r.json();
            let ver = v["updated_to"].as_str().or_else(|| v["forge"]["version"].as_str()).unwrap_or_default().to_owned();
            v["type"] = json!("nativebuild");
            emit(v.to_string());
            emit(json!({"type": "forgeupdated", "updated_to": ver, "ms": began.elapsed().as_millis() as u64}).to_string());
            emit(notice("ok", &format!("Forge {ver} · {}", tr("Installed"))));
        }
        Ok(r) => {
            let err = r.error();
            emit(json!({"type": "forgeupdated", "error": err}).to_string());
            emit(notice("error", &trf("Couldn't download it: {error}", &[("error", &err)])));
        }
        Err(e) => {
            let err = e.to_string();
            emit(json!({"type": "forgeupdated", "error": err}).to_string());
            emit(notice("error", &trf("Couldn't download it: {error}", &[("error", &err)])));
        }
    }
}

/// Volumes view: reads each volume's disk usage asynchronously without waking
/// a sleeping VM or blocking `refresh()`. Single-flight with coalesced re-run
/// so repeated UI messages never accumulate background threads.
pub(crate) fn spawn_volume_sizes() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static BUSY: AtomicBool = AtomicBool::new(false);
    static RERUN: AtomicBool = AtomicBool::new(false);

    if BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        RERUN.store(true, Ordering::Release);
        return;
    }
    if !spawn_logged("kiri-vol-sizes", || {
        struct Guard<'a>(&'a AtomicBool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = Guard(&BUSY);
        loop {
            RERUN.store(false, Ordering::Release);
            let sizes = if asking_starts_it() {
                json!({})
            } else {
                client::get_background("/kiri/volumes/sizes")
                    .ok()
                    .and_then(|v| v.get("sizes").filter(|s| s.is_object()).cloned())
                    .unwrap_or_else(|| json!({}))
            };
            emit(json!({"type": "volumesizes", "sizes": sizes}).to_string());
            if !RERUN.swap(false, Ordering::AcqRel) {
                break;
            }
        }
    }) {
        BUSY.store(false, Ordering::Release);
    }
}

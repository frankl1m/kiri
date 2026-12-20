//! Daemon HTTP routes (`/kiri/plugins/*`) and `EngineBridge` for `Engine`
//! (api/plugins.md §4).

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;

use serde_json::{Value, json};

use crate::daemon::engine::{Engine, Status};
use crate::daemon::http::{self, Request};

use super::{EngineBridge, SettingsError};

/// Connects `Plugins` host calls (`containers.list`, `containers.act`,
/// `images.list`) to the live Kiri `Engine`. Weak: the engine owns `Plugins`,
/// so an `Arc` here would keep it, and its threads, forever.
pub struct DaemonBridge(pub Weak<Engine>);

impl DaemonBridge {
    fn engine(&self) -> Result<Arc<Engine>, String> {
        self.0.upgrade().ok_or_else(|| "engine unavailable".into())
    }
}

impl EngineBridge for DaemonBridge {
    fn list_containers(&self) -> Vec<Value> {
        let Ok(engine) = self.engine() else { return Vec::new() };
        engine.each_with_networks(|c, _nets| {
            let state = match c.status {
                Status::Created => "created",
                Status::Running => "running",
                Status::Exited => "exited",
            };
            let labels = if c.spec.labels.is_object() { c.spec.labels.clone() } else { json!({}) };
            let project = labels.get("com.docker.compose.project").and_then(Value::as_str).unwrap_or("");
            let ports: Vec<Value> = c
                .forwards
                .as_ref()
                .map(|fw| {
                    fw.bound
                        .iter()
                        .map(|(b, ip, port)| json!({"ip": ip, "public": port, "private": b.container_port, "type": b.proto}))
                        .collect()
                })
                .unwrap_or_default();
            Some(json!({
                "kind": "container",
                "id": c.id,
                "name": c.name,
                "image": c.spec.image,
                "state": state,
                "labels": labels,
                "ports": ports,
                "project": project,
            }))
        })
    }

    fn act_container(&self, id: &str, action: &str) -> Result<(), String> {
        let engine = self.engine()?;
        let (is_internal, img) = engine
            .with(id, |c| {
                let internal = c.name.starts_with("kiri-")
                    || c.spec.labels.get("kiri.plugin").is_some()
                    || super::runtime::is_plugin_container(&c.name);
                (internal, c.spec.image.clone())
            })
            .map_err(|e| format!("container `{id}` unavailable: {e:?}"))?;
        if is_internal {
            return Err("cannot act on internal Kiri or plugin containers".into());
        }
        if matches!(action, "start" | "restart") && !img.is_empty() {
            let checks = engine.plugins.run_checks("before-run", &img);
            if let Some(b) = checks.iter().find(|c| c.answer == "block") {
                return Err(format!("{} blocked starting {}: {}", b.plugin_name, img, b.reason));
            }
        }
        match action {
            "start" => engine.start(id).map_err(|e| format!("{e:?}")),
            "stop" => engine.stop(id, Duration::from_secs(10)).map(|_| ()).map_err(|e| format!("{e:?}")),
            "restart" => {
                let _ = engine.stop(id, Duration::from_secs(10));
                engine.start(id).map_err(|e| format!("{e:?}"))
            }
            _ => Err(format!("unsupported container action `{action}`")),
        }
    }

    fn list_images(&self) -> Vec<Value> {
        let Ok(engine) = self.engine() else { return Vec::new() };
        let Ok(imgs) = engine.store.images() else { return Vec::new() };
        imgs.into_iter()
            .map(|i| {
                let id = if i.config_digest.is_empty() { i.digest.clone() } else { i.config_digest.clone() };
                json!({
                    "kind": "image",
                    "id": id,
                    "ref": i.name,
                    "size": i.size,
                })
            })
            .collect()
    }

    fn list_volumes(&self) -> Vec<Value> {
        let Ok(engine) = self.engine() else { return Vec::new() };
        engine
            .volume_list()
            .into_iter()
            .map(|v| {
                json!({
                    "kind": "volume",
                    "name": v.name,
                    "created_ns": v.created_ns,
                    "labels": v.labels,
                    "anonymous": v.anonymous,
                })
            })
            .collect()
    }

    fn list_networks(&self) -> Vec<Value> {
        let Ok(engine) = self.engine() else { return Vec::new() };
        engine
            .lock_net()
            .all()
            .iter()
            .map(|n| {
                json!({
                    "kind": "network",
                    "id": n.id,
                    "name": n.name,
                    "driver": n.driver,
                    "subnet": format!("{}.{}.{}.{}", n.subnet[0], n.subnet[1], n.subnet[2], n.subnet[3]),
                })
            })
            .collect()
    }

    fn resolve_container_port(&self, container: &str, port: u16) -> Result<u16, String> {
        let engine = self.engine()?;
        if container.is_empty() {
            return Err("container identifier is required".into());
        }
        let cid = engine.resolve(container).map_err(|_| format!("container `{container}` not found"))?;
        engine
            .with(&cid, |c| {
                if c.name.starts_with("kiri-")
                    || c.spec.labels.get("kiri.plugin").is_some()
                    || super::runtime::is_plugin_container(&c.name)
                {
                    return Err("cannot connect to internal Kiri or plugin containers".into());
                }
                if !matches!(c.status, Status::Running) {
                    return Err(format!("container `{}` is not running", c.name));
                }
                let Some(fw) = &c.forwards else {
                    return Err(format!("container `{}` has no published ports", c.name));
                };
                for (b, ip, host_port) in &fw.bound {
                    if !b.proto.eq_ignore_ascii_case("tcp") {
                        continue;
                    }
                    if !matches!(ip.as_str(), "" | "0.0.0.0" | "127.0.0.1") {
                        continue;
                    }
                    if (*host_port == port || b.container_port == port) && *host_port > 0 {
                        return Ok(*host_port);
                    }
                }
                Err(format!("container `{}` has no published loopback TCP port {port}", c.name))
            })
            .map_err(|_| format!("container `{container}` not found"))?
    }

    fn inspect_image(&self, reference: &str) -> Result<Value, String> {
        let engine = self.engine()?;
        let imgs = engine.store.images().map_err(|e| format!("{e:?}"))?;
        let img = imgs
            .into_iter()
            .find(|i| i.name == reference || i.digest == reference || i.config_digest == reference)
            .ok_or_else(|| format!("image `{reference}` not found"))?;
        Ok(json!({
            "kind": "image",
            "id": if img.config_digest.is_empty() { &img.digest } else { &img.config_digest },
            "ref": img.name,
            "digest": img.digest,
            "size": img.size,
        }))
    }

    fn inspect_volume(&self, name: &str) -> Result<Value, String> {
        let engine = self.engine()?;
        let v = engine
            .volume_list()
            .into_iter()
            .find(|v| v.name == name)
            .ok_or_else(|| format!("volume `{name}` not found"))?;
        Ok(json!({
            "kind": "volume",
            "name": v.name,
            "created_ns": v.created_ns,
            "labels": v.labels,
            "anonymous": v.anonymous,
        }))
    }
}

/// Handle `/kiri/plugins` and `/kiri/plugins/*`.
/// Returns `None` for any other path; returns `Some(Ok(keep_alive))` when handled.
pub fn route(req: &Request, engine: &Arc<Engine>, w: &mut UnixStream) -> Option<io::Result<bool>> {
    let p = req.path.as_str();
    if p != "/kiri/plugins" && !p.starts_with("/kiri/plugins/") {
        return None;
    }
    let m = req.method.as_str();
    let plugins = &engine.plugins;

    let res = match (m, p) {
        ("GET", "/kiri/plugins") => {
            let body = json!({ "plugins": plugins.list() }).to_string();
            http::json(w, 200, &body).map(|()| true)
        }
        ("GET", "/kiri/plugins/events") => stream_events(plugins, w).map(|()| false),
        ("GET", "/kiri/plugins/activity") => {
            let offset = req.query("offset").and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
            let limit = req.query("limit").and_then(|s| s.parse::<usize>().ok());
            let (lines, total, has_more) = plugins.activity_page(req.query("id"), req.query("filter"), offset, limit);
            let body = json!({ "lines": lines, "total": total, "offset": offset, "has_more": has_more, "counts": plugins.activity_counts() }).to_string();
            http::json(w, 200, &body).map(|()| true)
        }
        ("GET", "/kiri/plugins/directory") => match super::bundle::fetch_verified_directory() {
            Ok((directory, verified_by)) => {
                let body = json!({ "ok": true, "verified_by": verified_by, "directory": directory }).to_string();
                http::json(w, 200, &body).map(|()| true)
            }
            Err(msg) => http::error(w, 502, &msg).map(|()| true),
        },
        ("GET", "/kiri/plugins/catalog") => {
            let mut items = Vec::new();
            let mut seen = std::collections::HashSet::new();
            if let Ok(dir) = std::env::var("KIRI_PLUGIN_CATALOG") {
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    let mut paths: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
                    paths.sort();
                    for path in paths {
                        if let Ok(mut p) = plugins.prompt(&path) {
                            if let Some(id) = p["id"].as_str() {
                                seen.insert(id.to_owned());
                            }
                            if let Some(obj) = p.as_object_mut() {
                                obj.insert("path".into(), json!(path.to_string_lossy()));
                            }
                            items.push(p);
                        }
                    }
                }
            }
            let mut verified_by = String::new();
            if let Ok((dir_json, root_pk)) = super::bundle::fetch_verified_directory() {
                verified_by = root_pk;
                if let Some(arr) = dir_json["plugins"].as_array() {
                    for entry in arr {
                        let Some(id) = entry["id"].as_str() else { continue };
                        if !seen.insert(id.to_owned()) {
                            continue;
                        }
                        items.push(directory_item(&dir_json, entry, id));
                    }
                }
            }
            let body = json!({ "plugins": items, "verified_by": verified_by }).to_string();
            http::json(w, 200, &body).map(|()| true)
        }
        ("POST", "/kiri/plugins/prompt") => {
            let Ok(v) = serde_json::from_slice::<Value>(&req.body) else {
                return Some(http::error(w, 400, "invalid JSON body").map(|()| true));
            };
            if let Some(path) = v["path"].as_str().filter(|s| !s.is_empty()) {
                match plugins.prompt(Path::new(path)) {
                    Ok(plugin) => http::json(w, 200, &json!({ "plugin": plugin }).to_string()).map(|()| true),
                    Err(msg) => http::error(w, 400, &msg).map(|()| true),
                }
            } else if let Some(id) = v["id"].as_str().filter(|s| !s.is_empty()) {
                match plugins.prompt_directory(id) {
                    Ok(plugin) => http::json(w, 200, &json!({ "plugin": plugin, "id": id }).to_string()).map(|()| true),
                    Err(msg) => http::error(w, 400, &msg).map(|()| true),
                }
            } else {
                http::error(w, 400, "missing path or id").map(|()| true)
            }
        }
        ("POST", "/kiri/plugins/install") => {
            let Ok(v) = serde_json::from_slice::<Value>(&req.body) else {
                return Some(http::error(w, 400, "invalid JSON body").map(|()| true));
            };
            let Some(sha) = v["sha256"].as_str().filter(|s| !s.trim().is_empty()) else {
                return Some(http::error(w, 400, "missing sha256 digest (run prompt first)").map(|()| true));
            };
            if let Some(path) = v["path"].as_str().filter(|s| !s.is_empty()) {
                match plugins.install_verified(Path::new(path), Some(sha)) {
                    Ok(plugin) => http::json(w, 200, &json!({ "plugin": plugin }).to_string()).map(|()| true),
                    Err(msg) => http::error(w, 400, &msg).map(|()| true),
                }
            } else if let Some(id) = v["id"].as_str().filter(|s| !s.is_empty()) {
                match plugins.install_directory(id, sha) {
                    Ok(plugin) => http::json(w, 200, &json!({ "plugin": plugin }).to_string()).map(|()| true),
                    Err(msg) => http::error(w, 400, &msg).map(|()| true),
                }
            } else {
                http::error(w, 400, "missing path or id").map(|()| true)
            }
        }
        _ => {
            let rest = p.strip_prefix("/kiri/plugins/").unwrap_or("");
            fn id_of(s: &str) -> Option<&str> {
                super::manifest::valid_id(s).then_some(s)
            }
            if let Some(id) = rest.strip_suffix("/on").and_then(id_of) {
                if m == "POST" {
                    return Some(match plugins.set_on(id, true) {
                        Ok(plugin) => http::json(w, 200, &json!({ "plugin": plugin }).to_string()).map(|()| true),
                        Err(msg) => http::error(w, 404, &msg).map(|()| true),
                    });
                }
            } else if let Some(id) = rest.strip_suffix("/off").and_then(id_of) {
                if m == "POST" {
                    return Some(match plugins.set_on(id, false) {
                        Ok(plugin) => http::json(w, 200, &json!({ "plugin": plugin }).to_string()).map(|()| true),
                        Err(msg) => http::error(w, 404, &msg).map(|()| true),
                    });
                }
            } else if let Some(id) = rest.strip_suffix("/settings").and_then(id_of) {
                if m == "PUT" {
                    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&req.body) else {
                        return Some(http::error(w, 400, "settings body must be a JSON object").map(|()| true));
                    };
                    return Some(match plugins.set_settings(id, &map) {
                        Ok(plugin) => http::json(w, 200, &json!({ "plugin": plugin }).to_string()).map(|()| true),
                        Err(SettingsError::Fields(errors)) => http::json(w, 400, &json!({ "errors": errors }).to_string()).map(|()| true),
                        Err(SettingsError::Message(msg)) => http::error(w, 400, &msg).map(|()| true),
                    });
                }
            } else if let Some(id) = rest.strip_suffix("/job").and_then(id_of) {
                if m == "POST" {
                    let Ok(job) = serde_json::from_slice::<Value>(&req.body) else {
                        return Some(http::error(w, 400, "invalid JSON job body").map(|()| true));
                    };
                    if matches!(job["kind"].as_str(), Some("hello" | "event")) {
                        return Some(http::error(w, 400, "internal job kind not allowed").map(|()| true));
                    }
                    return Some(match plugins.run_job(id, job) {
                        Ok(result) => http::json(w, 200, &json!({ "result": result }).to_string()).map(|()| true),
                        Err(error) => http::json(w, 200, &json!({ "error": error }).to_string()).map(|()| true),
                    });
                }
            } else if m == "DELETE" && super::manifest::valid_id(rest) {
                return Some(match plugins.remove(rest) {
                    Ok(()) => http::json(w, 200, "{}").map(|()| true),
                    Err(msg) => http::error(w, 404, &msg).map(|()| true),
                });
            }
            http::error(w, 404, "unknown plugin route").map(|()| true)
        }
    };
    Some(res)
}

fn stream_events(plugins: &super::Plugins, w: &mut UnixStream) -> io::Result<()> {
    let rx = plugins.subscribe();
    http::begin_stream(w, 200, "application/x-ndjson")?;
    while let Ok(ev) = rx.recv() {
        let mut line = ev.to_string();
        line.push('\n');
        if http::chunk(w, line.as_bytes()).is_err() {
            break;
        }
    }
    let _ = http::end(w);
    Ok(())
}

/// The catalogue's row for `entry` of the root-signed directory `index`.
fn directory_item(index: &Value, entry: &Value, id: &str) -> Value {
    // M3: sanitize directory mark fields (never pass raw SVG/HTML through to the window).
    let letters: String = entry["mark"]["letters"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(2)
        .collect();
    let colour = entry["mark"]["colour"]
        .as_str()
        .filter(|c| c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or("#64748B");
    json!({
        "id": id,
        "name": entry["title"].as_str().unwrap_or(id),
        "publisher": entry["publisher"].as_str().unwrap_or("kiri"),
        "verified": entry["verified"].as_bool().unwrap_or(false),
        // Lets the window tell an installed plugin signed by this publisher
        // from one signed with any other key.
        "pubkey": super::bundle::publisher_key(index, entry["publisher"].as_str().unwrap_or("")).to_ascii_lowercase(),
        "status": entry["status"].as_str().unwrap_or("available"),
        "category": entry["category"].as_str().unwrap_or(""),
        // Which images the plugin is for ("*cp-kafka*"). The window matches
        // it against the containers on this computer; nothing is sent.
        "suggest": entry["suggest"]["image"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 100 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"*-_./:".contains(&b)))
            .unwrap_or(""),
        "version": entry["version"].as_str().unwrap_or("0.1.0"),
        "description": entry["description"].as_str().unwrap_or(""),
        "runs": entry["runtime"].as_str().unwrap_or("wasm"),
        "mark": { "letters": letters, "colour": colour, "svg": "" },
        "perms": entry["perms"],
        "sites": entry["sites"],
        "bundle": entry["bundle"],
        "cliSlot": entry["cliSlot"],
        "homepage": entry["docsUrl"].as_str().unwrap_or("https://runkiri.com/plugins/"),
        "source": "directory",
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn a_directory_row_carries_its_verified_publishers_key() {
        let index = json!({ "publishers": { "acme": { "verified": true, "pubkey": "ed25519:AA" }, "new": { "pubkey": "ed25519:bb" } } });
        let key = |publisher: &str| super::directory_item(&index, &json!({ "publisher": publisher }), "x")["pubkey"].clone();
        assert_eq!(key("acme"), "ed25519:aa");
        assert_eq!(key("new"), "");
    }
}

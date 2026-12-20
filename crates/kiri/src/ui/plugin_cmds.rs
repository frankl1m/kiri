//! The page's `plugin` commands, the same on every system: the Mac and Linux
//! window's (ui/mod.rs) and Windows' (kiri-win's engine.rs, which includes
//! this file). `open_link` opens an address a plugin may open, and no other.

use kiri_common::host::valid_plugin_id;
use serde_json::{Value, json};

use super::{emit, open_link, pick_folder, spawn_logged, toast, tr};
use crate::client;

pub(super) fn handle_plugin_cmd(action: String, id: String, value: Value) {
    if action == "pick" {
        pick_folder(&tr("Choose a plugin folder"), |path| {
            if let Some(p) = path {
                let p_str = p.to_string_lossy().into_owned();
                spawn_logged("kiri-plugin-prompt", move || {
                    let body = json!({ "path": p_str });
                    let ev = match client::request("POST", "/kiri/plugins/prompt", Some(&body)) {
                        Ok(r) if r.ok() => json!({ "type": "plugin-prompt", "plugin": r.json()["plugin"], "path": p_str }),
                        Ok(r) => json!({ "type": "plugin-prompt", "error": r.error() }),
                        Err(e) => json!({ "type": "plugin-prompt", "error": e.to_string() }),
                    };
                    emit(ev.to_string());
                });
            }
        });
        return;
    }
    spawn_logged("kiri-plugin-cmd", move || match action.as_str() {
        "list" => {
            if let Ok(r) = client::request("GET", "/kiri/plugins", None) && r.ok() {
                emit(json!({ "type": "plugins", "plugins": r.json()["plugins"] }).to_string());
            }
        }
        "job" => {
            let req = value["req"].as_str().unwrap_or("").to_owned();
            if !valid_plugin_id(&id) {
                emit(json!({ "type": "plugin-result", "req": req, "ok": false, "error": "invalid plugin id" }).to_string());
                return;
            }
            let ev = match client::request("POST", &format!("/kiri/plugins/{id}/job"), Some(&value)) {
                Ok(r) if r.ok() => {
                    let v = r.json();
                    if let Some(err) = v.get("error").and_then(Value::as_str) {
                        json!({ "type": "plugin-result", "req": req, "ok": false, "error": err })
                    } else {
                        json!({ "type": "plugin-result", "req": req, "ok": true, "result": v["result"] })
                    }
                }
                Ok(r) => json!({ "type": "plugin-result", "req": req, "ok": false, "error": r.error() }),
                Err(e) => json!({ "type": "plugin-result", "req": req, "ok": false, "error": e.to_string() }),
            };
            emit(ev.to_string());
        }
        "on" | "off" => {
            if valid_plugin_id(&id) {
                let _ = client::request("POST", &format!("/kiri/plugins/{id}/{action}"), None);
            }
        }
        "remove" => {
            if valid_plugin_id(&id) {
                let _ = client::request("DELETE", &format!("/kiri/plugins/{id}"), None);
            }
        }
        "set" => {
            // The window waits for one of the two answers before it lets go
            // of what was typed, so every outcome sends one.
            if !valid_plugin_id(&id) {
                emit(json!({ "type": "plugin-settings-error", "id": id, "errors": {} }).to_string());
                return;
            }
            match client::request("PUT", &format!("/kiri/plugins/{id}/settings"), Some(&value)) {
                Ok(r) if r.ok() => emit(json!({ "type": "plugin-settings-saved", "id": id }).to_string()),
                Ok(r) => {
                    let v = r.json();
                    if let Some(errs) = v.get("errors").filter(|e| e.is_object()) {
                        emit(json!({ "type": "plugin-settings-error", "id": id, "errors": errs }).to_string());
                    } else {
                        emit(json!({ "type": "plugin-settings-error", "id": id, "errors": {} }).to_string());
                        emit(toast("error", &r.error()));
                    }
                }
                Err(e) => {
                    emit(json!({ "type": "plugin-settings-error", "id": id, "errors": {} }).to_string());
                    emit(toast("error", &e.to_string()));
                }
            }
        }
        "prompt" => {
            let req = value["req"].as_str().unwrap_or("").to_owned();
            let path = value["path"].as_str().unwrap_or("").to_owned();
            let dir_id = if path.is_empty() {
                value["id"].as_str().filter(|s| !s.is_empty()).unwrap_or(&id).to_owned()
            } else {
                String::new()
            };
            if path.is_empty() && !valid_plugin_id(&dir_id) {
                emit(json!({ "type": "plugin-prompt", "req": req, "error": "invalid plugin id" }).to_string());
                return;
            }
            let mut body = value.clone();
            if path.is_empty() {
                body["id"] = json!(dir_id);
            }
            let ev = match client::request("POST", "/kiri/plugins/prompt", Some(&body)) {
                Ok(r) if r.ok() => json!({ "type": "plugin-prompt", "req": req, "plugin": r.json()["plugin"], "path": path, "id": dir_id }),
                Ok(r) => json!({ "type": "plugin-prompt", "req": req, "error": r.error() }),
                Err(e) => json!({ "type": "plugin-prompt", "req": req, "error": e.to_string() }),
            };
            emit(ev.to_string());
        }
        "install" => {
            let mut body = value;
            let path = body["path"].as_str().unwrap_or("");
            if path.is_empty() {
                let dir_id = body["id"].as_str().filter(|s| !s.is_empty()).unwrap_or(&id).to_owned();
                if !valid_plugin_id(&dir_id) {
                    emit(toast("error", "invalid plugin id"));
                    return;
                }
                body["id"] = json!(dir_id);
            }
            match client::request("POST", "/kiri/plugins/install", Some(&body)) {
                Ok(r) if r.ok() => {}
                Ok(r) => emit(toast("error", &r.error())),
                Err(e) => emit(toast("error", &e.to_string())),
            }
        }
        "open" => {
            let url = value["url"].as_str().unwrap_or("");
            open_link(&id, url);
        }
        "activity" => {
            let mut qs: Vec<String> = Vec::new();
            if !id.is_empty() {
                if !valid_plugin_id(&id) {
                    return;
                }
                qs.push(format!("id={id}"));
            }
            let filter = value.get("filter").and_then(serde_json::Value::as_str).filter(|s| matches!(*s, "all" | "http" | "problems"));
            if let Some(f) = filter {
                qs.push(format!("filter={f}"));
            }
            let offset = value.get("offset").and_then(serde_json::Value::as_u64).map(|n| n as usize);
            if let Some(o) = offset {
                qs.push(format!("offset={o}"));
            }
            let limit = value.get("limit").and_then(serde_json::Value::as_u64).map(|n| n as usize);
            if let Some(l) = limit {
                qs.push(format!("limit={l}"));
            }
            // Echoed back, so the window can tell which of its requests a reply answers.
            let seq = value.get("seq").and_then(serde_json::Value::as_u64);
            let path = if qs.is_empty() {
                "/kiri/plugins/activity".to_owned()
            } else {
                format!("/kiri/plugins/activity?{}", qs.join("&"))
            };
            if let Ok(r) = client::request("GET", &path, None) && r.ok() {
                let j = r.json();
                emit(json!({
                    "type": "plugin-activity",
                    "id": id,
                    "filter": filter.unwrap_or("all"),
                    "offset": j["offset"].as_u64().unwrap_or(0),
                    "total": j["total"].as_u64(),
                    "seq": seq,
                    "counts": j["counts"],
                    "lines": j["lines"],
                }).to_string());
            }
        }
        "catalog" => {
            if let Ok(r) = client::request("GET", "/kiri/plugins/catalog", None) && r.ok() {
                emit(json!({ "type": "plugin-catalog", "plugins": r.json()["plugins"] }).to_string());
            }
        }
        _ => {}
    });
}

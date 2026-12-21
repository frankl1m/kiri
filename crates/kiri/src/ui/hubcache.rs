//! What the suggestions of Pull image keep and how they answer the page,
//! the same on every system: the Mac and Linux window (hub.rs) and the
//! Windows app (crates/kiri-win, by `#[path]`) include this file. How Docker
//! Hub is asked is each one's own: `fetch`. So are, from the including file,
//! `path` (the cache's file), `KEEP` (entries kept per kind; the oldest go
//! first), `MAX_AGE` (seconds an entry is kept, or no limit) and `brand`.

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use super::{KEEP, MAX_AGE, brand, fetch, hubrows, path};

/// How long an answer is used without asking Docker Hub again.
const FRESH: Duration = Duration::from_secs(24 * 60 * 60);

/// One writer at a time for the cache file.
static CACHE: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy)]
pub enum Kind {
    Search,
    Tags,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Kind::Search => "search",
            Kind::Tags => "tags",
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn load() -> Value {
    path().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(|| json!({}))
}

fn cached(kind: Kind, key: &str) -> Option<(u64, Value)> {
    let _guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let entry = load()[kind.key()][key].clone();
    // The file is anyone's to edit: read back as Docker Hub's answer is.
    let items = match kind {
        Kind::Search => hubrows::search_rows(&entry["items"], brand),
        Kind::Tags => hubrows::tags(&entry["items"]),
    };
    Some((entry["at"].as_u64()?, items))
}

/// Drops the entries older than `max_age` seconds, if there is such an age,
/// then the oldest over `keep`.
fn prune(entries: &mut Map<String, Value>, now_secs: u64, keep: usize, max_age: Option<u64>) {
    if let Some(max_age) = max_age {
        entries.retain(|_, v| v["at"].as_u64().is_some_and(|at| now_secs.saturating_sub(at) <= max_age));
    }
    if entries.len() > keep {
        let mut ages: Vec<(u64, String)> = entries.iter().map(|(k, v)| (v["at"].as_u64().unwrap_or(0), k.clone())).collect();
        ages.sort();
        for (_, k) in ages.into_iter().take(entries.len() - keep) {
            entries.remove(&k);
        }
    }
}

fn store(kind: Kind, key: &str, items: &Value) {
    let Some(path) = path() else { return };
    let _guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load();
    let now_secs = now();
    for section in ["search", "tags"] {
        if let Some(entries) = all[section].as_object_mut() {
            prune(entries, now_secs, KEEP, MAX_AGE);
        }
    }
    if !all[kind.key()].is_object() {
        all[kind.key()] = Value::Object(Map::new());
    }
    let Some(entries) = all[kind.key()].as_object_mut() else { return };
    entries.insert(key.to_owned(), json!({"at": now_secs, "items": items}));
    prune(entries, now_secs, KEEP, MAX_AGE);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // Written aside and renamed, so a reader never sees half a file.
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, all.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

/// Whether `name` starts with a registry's host, as `ghcr.io/o/r` does,
/// rather than naming a Docker Hub repository.
pub fn on_registry(name: &str) -> bool {
    name.split_once('/').is_some_and(|(first, _)| first.contains('.') || first.contains(':') || first == "localhost")
}

/// `latest` first, then the newest tags, with pre-releases (`19rc1`,
/// `unstable`, `nightly`) last: Hub lists them by push date, so those lead.
pub fn order_tags(mut tags: Vec<String>) -> Vec<String> {
    let rank = |t: &str| {
        let pre = ["rc", "beta", "alpha", "unstable", "nightly", "dev", "edge", "preview"].iter().any(|p| t.contains(p));
        if t == "latest" { 0 } else if pre { 2 } else { 1 }
    };
    // Stable, so each group keeps Hub's newest-first order.
    tags.sort_by_key(|t| rank(t));
    tags
}

/// Docker Hub's search results as the page gets them. Hub's own order puts
/// empty namesakes first: official images lead, then the most starred.
pub fn ranked(mut rows: Vec<Value>) -> Value {
    rows.sort_by_key(|r| (!r["is_official"].as_bool().unwrap_or(false), std::cmp::Reverse(r["star_count"].as_u64().unwrap_or(0))));
    hubrows::search_rows(&Value::Array(rows), brand)
}

/// Answers the page with the cached answer, if any, then with a fresh one
/// when the cached one is missing or stale. Called on a thread of its own.
pub fn answer(kind: Kind, key: &str, emit: fn(String)) {
    let reply = |items: &Value, error: Option<&str>| json!({"type": "hub", "kind": kind.key(), "key": key, "items": items, "error": error}).to_string();
    let old = cached(kind, key);
    if let Some((_, items)) = &old {
        emit(reply(items, None));
    }
    if old.as_ref().is_some_and(|(at, _)| now().saturating_sub(*at) < FRESH.as_secs()) {
        return;
    }
    match fetch(kind, key) {
        Ok(items) => {
            store(kind, key, &items);
            emit(reply(&items, None));
        }
        // Offline with an old answer: keep showing that one.
        Err(_) if old.is_some() => {}
        Err(e) => emit(reply(&json!([]), Some(&e))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_with_a_host_is_asked_of_that_registry() {
        assert!(on_registry("ghcr.io/home-assistant/home-assistant"));
        assert!(on_registry("public.ecr.aws/nginx/nginx"));
        assert!(on_registry("localhost:5000/app"));
        assert!(!on_registry("bitnami/nginx"));
        assert!(!on_registry("nginx"));
    }

    #[test]
    fn latest_first_prereleases_last() {
        let tags = ["19rc1", "17-alpine", "unstable", "latest", "16"].map(String::from).to_vec();
        assert_eq!(order_tags(tags), ["latest", "17-alpine", "16", "19rc1", "unstable"]);
    }

    #[test]
    fn the_cache_drops_expired_entries_and_then_the_oldest() {
        const WEEK: u64 = 7 * 24 * 60 * 60;
        let now_secs = 10_000_000u64;
        let filled = || {
            let mut entries = Map::new();
            for i in 0..50 {
                entries.insert(format!("old-{i}"), json!({"at": now_secs - WEEK - 10, "items": []}));
            }
            for i in 0..300 {
                entries.insert(format!("fresh-{i:03}"), json!({"at": now_secs - 300 + i, "items": []}));
            }
            entries
        };
        let mut entries = filled();
        prune(&mut entries, now_secs, 256, Some(WEEK));
        assert_eq!(entries.len(), 256);
        assert!(!entries.contains_key("old-0") && !entries.contains_key("fresh-000") && entries.contains_key("fresh-299"));
        // With no age limit an old answer stays while there is room.
        let mut entries = filled();
        prune(&mut entries, now_secs, 320, None);
        assert_eq!(entries.len(), 320);
        assert!(entries.keys().any(|k| k.starts_with("old-")) && entries.contains_key("fresh-000"));
    }
}

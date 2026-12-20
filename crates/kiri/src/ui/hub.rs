//! Pull image's suggestions: Docker Hub's search and each image's tags.
//! Answers are kept in ~/Library/Caches/Kiri/hub.json, so a search seen
//! before shows at once, offline too; one older than a day is shown and
//! then fetched again, and the page swaps in the fresh answer.

use std::path::PathBuf;

use serde_json::{Value, json};

use super::brand;

// The rows as the page gets them, typed: shared with kiri-win.
#[path = "hubrows.rs"]
mod hubrows;
// The cache and the answers: kiri-win's too.
#[path = "hubcache.rs"]
mod cache;
use cache::{on_registry, order_tags};
pub use cache::Kind;

/// Entries kept per kind; the oldest go first.
const KEEP: usize = 300;
/// An old answer is kept until newer ones push it out.
const MAX_AGE: Option<u64> = None;

fn path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join("Library/Caches/Kiri/hub.json"))
}

fn fetch(kind: Kind, key: &str) -> Result<Value, String> {
    let client = kiri_image::Client::new();
    match kind {
        Kind::Search => {
            Ok(cache::ranked(client.search(key, 50).map_err(|e| e.to_string())?))
        }
        // A name with a registry in front (`ghcr.io/o/r`, `public.ecr.aws/o/r`)
        // is asked of that registry; a plain one of Docker Hub.
        Kind::Tags if on_registry(key) => {
            let r = kiri_image::Reference::parse(key).map_err(|e| e.to_string())?;
            let mut tags = order_tags(client.tags(&r, 2000).map_err(|e| e.to_string())?);
            tags.truncate(100);
            Ok(json!(tags))
        }
        Kind::Tags => client.hub_tags(key, 100).map(|t| json!(order_tags(t))).map_err(|e| e.to_string()),
    }
}

/// Answers the page, on a thread of its own.
pub fn ask(kind: Kind, key: String, emit: fn(String)) {
    std::thread::spawn(move || cache::answer(kind, &key, emit));
}

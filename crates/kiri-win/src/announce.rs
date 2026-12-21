//! A release's announcement, as crates/kiri/src/ui/announce.rs shows it on
//! the Mac and Linux; its rules are the same file. The fetch is Windows'.

// Off Windows only the rules are compiled, for their tests.
#![cfg_attr(not(windows), allow(dead_code, unused_imports))]

use crate::termwire::b64;
#[cfg(windows)]
use crate::update::Release;

#[path = "../../kiri/src/ui/announce_rules.rs"]
mod rules;

/// Fetches and checks the pictures of `release`'s announcement. Windows
/// fetches over HTTPS only (curl's `--proto`), so a local test feed's
/// pictures are not taken here: no feed is passed to the rules.
#[cfg(windows)]
pub fn prepare(release: &mut Release) {
    // Best effort, as the rest of the announcement.
    let _ = rules::prepare_with(release, None, &crate::update::fetch_small);
}

/// Once per version, after an update: the announcement the feed carries for
/// the Kiri now running.
#[cfg(windows)]
pub fn after_update(mut r: Release) {
    let current = env!("CARGO_PKG_VERSION");
    if crate::engine::prefs()["announceSeen"].as_str() == Some(current) || r.version != current || r.announce.is_none() {
        return;
    }
    prepare(&mut r);
    crate::engine::emit(serde_json::json!({"type": "announce", "release": r}).to_string());
}

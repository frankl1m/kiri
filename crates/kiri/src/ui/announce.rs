//! A release's announcement: the feed's `announce` object, a short list of
//! parts (image, title, text, figures, command, list, note, button) that the
//! window draws itself. No page is loaded. What its pictures may be is in
//! announce_rules.rs, shared with the Windows app; fetching one is here.

use std::io;
use std::time::Duration;

use super::termwire::b64;
use crate::update::Release;

#[path = "announce_rules.rs"]
mod rules;

/// An agent of its own, for `rules::Fetch`'s limits.
fn fetch(url: &str, max: u64) -> io::Result<Vec<u8>> {
    let mut cfg = ureq::Agent::config_builder()
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(20)))
        .user_agent(concat!("kiri/", env!("CARGO_PKG_VERSION")))
        .tls_config(kiri_image::tls_config(&kiri_image::roots::trusted()));
    if let Some(p) = crate::daemon::proxy::ureq_for_url(url) {
        cfg = cfg.proxy(p);
    }
    let agent = kiri_image::agent_from_config(cfg.build());
    agent.get(url).call().map_err(io::Error::other)?.body_mut().with_config().limit(max).read_to_vec().map_err(io::Error::other)
}

/// Fetches and checks the pictures of `release`'s announcement.
pub(crate) fn prepare(release: &mut Release) {
    let feed = std::env::var("KIRI_UPDATE_URL").ok();
    if let Some(src) = rules::prepare_with(release, feed.as_deref(), &fetch) {
        crate::diag::warn!("an announcement picture was left out", src = src);
    }
}

/// Once per version, after an update: the announcement the feed carries for
/// the Kiri now running. `release` is the feed's answer when the caller has
/// it already.
pub(crate) fn after_update(release: Option<Release>) {
    let current = env!("CARGO_PKG_VERSION");
    if super::prefs()["announceSeen"].as_str() == Some(current) {
        return;
    }
    let Some(mut r) = release.or_else(|| crate::update::latest_with_role(crate::update::UpdateClient::Ui).ok()) else {
        return;
    };
    if r.version != current || r.announce.is_none() {
        return;
    }
    prepare(&mut r);
    super::emit(serde_json::json!({"type": "announce", "release": r}).to_string());
}

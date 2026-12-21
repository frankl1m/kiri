//! Version parsing, comparison, and test-build classification, and whether
//! checks for a newer one are turned off. Shared by
//! `crates/kiri` and `crates/kiri-win` (via `#[path]`).

#![allow(dead_code)]

use std::cmp::Ordering;

/// Whether `v` reads as a version: `[v]N(.N)*`, optionally `-` and
/// dot-separated alphanumeric identifiers (`0.3.1-rc.42`, `0.1.8-dev.42`).
pub fn is_version(v: &str) -> bool {
    let s = v.strip_prefix('v').unwrap_or(v);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let numeric = |seg: &str| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit());
    let ident = |id: &str| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    core.split('.').all(numeric) && pre.is_none_or(|p| p.split('.').all(ident))
}

fn has_pre_prefix(pre: &str, tag: &str) -> bool {
    pre.strip_prefix(tag).is_some_and(|rest| {
        rest.is_empty() || rest.starts_with('.') || rest.starts_with(|c: char| c.is_ascii_digit())
    })
}

/// Whether `version` is a non-release CI/RC test build (`-rc.*` or `-dev.*`).
pub fn is_test_build(version: &str) -> bool {
    let s = version.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    let Some((_, pre)) = s.split_once('-') else {
        return false;
    };
    let pre = pre.split('+').next().unwrap_or(pre);
    has_pre_prefix(pre, "dev") || has_pre_prefix(pre, "rc")
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PreTier {
    Pre,
    Release,
    Dev,
}

fn parse_version(v: &str) -> (Vec<u64>, PreTier, Vec<&str>) {
    let s = v.strip_prefix('v').unwrap_or(v);
    let (core_str, pre_str) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let mut core: Vec<u64> = core_str.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    while core.last() == Some(&0) {
        core.pop();
    }
    let (tier, pre) = match pre_str {
        None => (PreTier::Release, Vec::new()),
        Some(p) => {
            let tier = if has_pre_prefix(p, "dev") { PreTier::Dev } else { PreTier::Pre };
            (tier, p.split('.').collect())
        }
    };
    (core, tier, pre)
}

fn cmp_pre_segment(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(x), Ok(y)) => x.cmp(&y),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

/// `1.2.10` > `1.2.9`; a missing part counts as 0. Pre-releases (`0.3.1-rc.42`,
/// scripts/ci/test-version.sh) sort after `0.3.0` and before `0.3.1`, while
/// legacy `-dev` builds (`0.1.8-dev.42`) sort above their release. A string
/// that isn't a version is never newer, and nothing is newer than one.
pub fn newer(candidate: &str, current: &str) -> bool {
    if !is_version(candidate) || !is_version(current) {
        return false;
    }
    let (ca, ta, pa) = parse_version(candidate);
    let (cb, tb, pb) = parse_version(current);
    if ca != cb {
        return ca > cb;
    }
    if ta != tb {
        return ta > tb;
    }
    for (sa, sb) in pa.iter().zip(pb.iter()) {
        let ord = cmp_pre_segment(sa, sb);
        if ord != Ordering::Equal {
            return ord == Ordering::Greater;
        }
    }
    pa.len() > pb.len()
}

/// Whether `KIRI_NO_UPDATE_CHECK` turns off the checks nobody asked for.
pub fn no_update_check_env() -> bool {
    std::env::var("KIRI_NO_UPDATE_CHECK")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

#[cfg(test)]
mod tests {
    use super::{is_test_build, is_version, newer};

    #[test]
    fn classifies_test_and_rc_builds() {
        for test in ["0.3.1-rc.1028", "0.0.1-rc.0", "0.3.1-rc1", "0.3.1-rc", "0.1.8-dev.42", "0.0.0-dev", "v0.3.1-rc.42"] {
            assert!(is_test_build(test), "expected test build: {test}");
        }
        for rel in ["0.0.0", "0.3.0", "0.3.1", "v0.3.1", "0.3.1-alpha.1", "0.3.1-rcfeature"] {
            assert!(!is_test_build(rel), "must not treat {rel} as test build");
        }
    }

    #[test]
    fn compares_rc_dev_and_release_versions() {
        assert!(newer("0.3.1-rc.1028", "0.3.0"));
        assert!(!newer("0.3.0", "0.3.1-rc.1028"));
        assert!(newer("0.3.1-rc.1029", "0.3.1-rc.1028"));
        assert!(!newer("0.3.1-rc.1028", "0.3.1-rc.1029"));
        assert!(!newer("0.3.1-rc.1028", "0.3.1-rc.1028"));
        assert!(newer("0.3.1-rc.10", "0.3.1-rc.2"));
        assert!(newer("0.3.1", "0.3.1-rc.1028"));
        assert!(!newer("0.3.1-rc.1028", "0.3.1"));
        assert!(newer("0.3.2", "0.3.1-rc.1028"));
        assert!(newer("0.3.1-rc.1028", "0.3.0-dev.1028"));
        assert!(!newer("0.3.0-dev.1028", "0.3.1-rc.1028"));
        assert!(newer("0.0.1-rc.0", "0.0.0"));
        assert!(!newer("0.0.0", "0.0.1-rc.0"));
        // Legacy -dev builds still sort above their base release.
        assert!(newer("0.1.8-dev.42", "0.1.8"));
        assert!(!newer("0.1.8", "0.1.8-dev.42"));
        assert!(newer("0.1.8-dev.43", "0.1.8-dev.42"));
        assert!(is_version("0.3.1-rc.1028"));
        assert!(!is_version("0.3.1-rc..1028"));
    }
}

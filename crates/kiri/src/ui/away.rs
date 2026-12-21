//! Opening the window after two weeks away. Someone who hasn't had Kiri's
//! window on screen for 14 days or more is on an old version, and tends to
//! pass over the corner card that offers a newer one. For them the
//! automatic check says how many days they were away (`"away"` on its
//! update event), and the page downloads the release by itself and opens
//! on an "update first" screen; the restart still waits for a press. The
//! Mac (ui/mod.rs) and Windows (kiri-win's update.rs, which includes this
//! file) use it the same way. Linux's window comes from a package and never
//! updates itself, so it never asks.
//!
//! `lastSeen` in ui.json is when the window was last on screen, in
//! milliseconds since the epoch, written by the app (never by the page)
//! when the window comes on screen and at each automatic check while it
//! is. Coming on screen writes over the value the check that follows needs,
//! so the value from before is kept here for that check ([`shown`], [`since`]).

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, Once, PoisonError};
use std::time::Duration;

/// How long without the window on screen counts as away.
pub const AFTER: Duration = Duration::from_secs(14 * 24 * 60 * 60);
/// How long after the window came on screen the check that follows still
/// counts from the `lastSeen` before it: more than the page takes to load
/// and ask, and than the re-check takes to notice a wake (recheck.rs).
const GRACE: Duration = Duration::from_secs(15 * 60);
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The `lastSeen` saved before the window last came on screen, and when it did.
static SHOWN: Mutex<Option<(Option<u64>, u64)>> = Mutex::new(None);

/// Whole days away, when that is [`AFTER`] or more. `None` when there is
/// no record, when the clock went backwards, or when it is sooner.
pub fn days(last_seen_ms: Option<u64>, now_ms: u64) -> Option<u64> {
    let away = now_ms.checked_sub(last_seen_ms?)?;
    (away >= AFTER.as_millis() as u64).then_some(away / DAY_MS)
}

/// The window came on screen at `now_ms`, and `before` is the `lastSeen`
/// about to be written over: kept for the check that follows. Whether the
/// person was away.
pub fn shown(before: Option<u64>, now_ms: u64) -> bool {
    *SHOWN.lock().unwrap_or_else(PoisonError::into_inner) = Some((before, now_ms));
    days(before, now_ms).is_some()
}

/// The `lastSeen` an automatic check counts from: the one saved, unless the
/// window came on screen just before it, which wrote over it; then the one
/// from before that. A showing counts for one check.
pub fn since(saved: Option<u64>, now_ms: u64) -> Option<u64> {
    let shown = SHOWN.lock().unwrap_or_else(PoisonError::into_inner).take();
    pick(saved, shown, now_ms)
}

fn pick(saved: Option<u64>, shown: Option<(Option<u64>, u64)>, now_ms: u64) -> Option<u64> {
    match shown {
        Some((before, at)) if now_ms.checked_sub(at).is_some_and(|d| d <= GRACE.as_millis() as u64) => before,
        _ => saved,
    }
}

/// `lastSeen` in memory, so the window's thread never reads `ui.json` nor
/// takes the file lock when the window comes on screen.
pub struct LastSeen {
    seeded: Once,
    now: Mutex<Option<Option<u64>>>,
    pending: Mutex<Option<u64>>,
    saving: AtomicBool,
}

impl LastSeen {
    pub const fn new() -> LastSeen {
        LastSeen { seeded: Once::new(), now: Mutex::new(None), pending: Mutex::new(None), saving: AtomicBool::new(false) }
    }

    /// Takes the saved value from `read`, the first time only.
    pub fn seed(&self, read: impl FnOnce() -> Option<u64>) -> &LastSeen {
        self.seeded.call_once(|| {
            let saved = read();
            self.now.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert(saved);
        });
        self
    }

    pub fn get(&self) -> Option<u64> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner).flatten()
    }

    /// Notes the window on screen at `now`; says when it was before.
    pub fn swap(&self, now: u64) -> Option<u64> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner).replace(Some(now)).flatten()
    }

    /// Saves `now` with `save` on a thread that `spawn` starts (false if it
    /// could not), one at a time, so the window's thread never waits and an
    /// earlier time never overwrites a later one.
    pub fn save_soon(&'static self, now: u64, save: fn(u64), spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> bool) {
        *self.pending.lock().unwrap_or_else(PoisonError::into_inner) = Some(now);
        if self.saving.swap(true, Ordering::AcqRel) {
            return;
        }
        let worker = move || loop {
            let next = self.pending.lock().unwrap_or_else(PoisonError::into_inner).take();
            let Some(ts) = next else {
                self.saving.store(false, Ordering::Release);
                if self.pending.lock().unwrap_or_else(PoisonError::into_inner).is_some() && !self.saving.swap(true, Ordering::AcqRel) {
                    continue;
                }
                return;
            };
            save(ts);
        };
        if !spawn(Box::new(worker)) {
            self.saving.store(false, Ordering::Release);
        }
    }
}

/// Writes `lastSeen` at `path` only when `ui.json` is missing (`NotFound`) or a
/// valid JSON object; leaves corrupted, unreadable, or non-object files
/// untouched. What went wrong is told to `warn`, never to the person.
pub fn save_at(path: &Path, now: u64, warn: impl Fn(&str)) {
    let (_held, unlocked) = crate::star::settings_lock_or_here(path);
    if let Some(e) = unlocked {
        warn(&format!("lastSeen: saved without the file lock: {e}"));
    }
    let mut all = match crate::star::read(path) {
        Ok(v) => v,
        Err(e) => return warn(&format!("lastSeen: not saved so {} stays untouched: {e}", path.display())),
    };
    all["lastSeen"] = now.into();
    if let Err(e) = crate::star::write(path, &all) {
        warn(&format!("lastSeen: could not write {}: {e}", path.display()));
    }
}

/// Whether ui.json holds nothing the person saved in the window: only
/// `lastSeen`, which the app writes each time the window comes on screen,
/// and `updateAway`, which `kiri update --when-away` can save before the
/// window ever opened. Until something else is saved, the next start is
/// still the first one (the language step), as it was when no file existed.
pub fn untouched(saved: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(saved).ok().and_then(|v| v.as_object().map(|o| o.keys().all(|k| k == "updateAway" || k == "lastSeen"))).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000_000;

    #[test]
    fn away_from_fourteen_days_in_whole_days() {
        let fortnight = AFTER.as_millis() as u64;
        assert_eq!(days(Some(T), T + fortnight), Some(14), "exactly 14 days");
        assert_eq!(days(Some(T), T + fortnight - 1), None, "a millisecond short of 14 days");
        assert_eq!(days(Some(T), T + 13 * DAY_MS), None, "13 days is not away");
        assert_eq!(days(Some(T), T + 7 * DAY_MS), None, "7 days is not away");
        assert_eq!(days(Some(T), T + fortnight + DAY_MS - 1), Some(14));
        assert_eq!(days(Some(T), T + 30 * DAY_MS + 5), Some(30));
        assert_eq!(days(Some(T), T + 2 * DAY_MS), None, "two days is not away");
        assert_eq!(days(Some(T), T), None);
    }

    #[test]
    fn no_record_or_a_clock_set_back_is_not_away() {
        assert_eq!(days(None, T), None, "never seen: a first start, or a Kiri from before lastSeen");
        assert_eq!(days(Some(T + 60_000), T), None, "the clock went back");
        assert_eq!(days(Some(T + 30 * DAY_MS), T), None);
    }

    #[test]
    fn the_check_after_a_showing_counts_from_before_it() {
        let old = Some(T - 16 * DAY_MS);
        // The window came on screen and wrote lastSeen = T; the page's
        // check a moment later still sees the sixteen days.
        assert_eq!(pick(Some(T), Some((old, T)), T + 2_000), old);
        assert_eq!(days(pick(Some(T), Some((old, T)), T + 2_000), T + 2_000), Some(16));
        // Up to GRACE after it, not later: a re-check hours later counts from the save.
        let grace = GRACE.as_millis() as u64;
        assert_eq!(pick(Some(T), Some((old, T)), T + grace), old);
        assert_eq!(pick(Some(T), Some((old, T)), T + grace + 1), Some(T));
        // A clock set back since the showing: the save.
        assert_eq!(pick(Some(T), Some((old, T)), T - 1), Some(T));
        // Never seen before that showing: not away.
        assert_eq!(pick(Some(T), Some((None, T)), T + 1), None);
        // No showing: the save.
        assert_eq!(pick(Some(T), None, T + 1), Some(T));
        assert_eq!(pick(None, None, T), None);
    }

    #[test]
    fn a_showing_counts_for_one_check() {
        // The only test that touches SHOWN.
        assert!(shown(Some(T - 15 * DAY_MS), T), "fifteen days away");
        assert_eq!(since(Some(T), T + 1_000), Some(T - 15 * DAY_MS));
        assert_eq!(since(Some(T), T + 2_000), Some(T), "taken by the first check");
        assert!(!shown(Some(T - 13 * DAY_MS), T), "thirteen days away");
        assert!(!shown(Some(T - DAY_MS), T), "a day away");
        assert!(!shown(None, T), "never seen");
        let _ = since(None, T);
    }

    #[test]
    fn the_last_time_seen_is_kept_and_the_latest_is_saved_last() {
        static SEEN: LastSeen = LastSeen::new();
        static SAVED: Mutex<Vec<u64>> = Mutex::new(Vec::new());
        assert_eq!(SEEN.seed(|| Some(1)).get(), Some(1));
        assert_eq!(SEEN.seed(|| panic!("read twice")).swap(2), Some(1));
        assert_eq!(SEEN.get(), Some(2));
        let save = |t: u64| {
            // Seen again while the first save is still being written.
            if t == 2 {
                SEEN.save_soon(3, |_| panic!("a second worker"), |_| panic!("a second worker"));
                SEEN.save_soon(4, |_| panic!("a second worker"), |_| panic!("a second worker"));
            }
            SAVED.lock().unwrap().push(t);
        };
        SEEN.save_soon(1, save, |_| false);
        SEEN.save_soon(2, save, |worker| {
            worker();
            true
        });
        assert_eq!(*SAVED.lock().unwrap(), [2, 4], "after a thread that did not start, too");
    }

    #[test]
    fn a_file_with_nothing_the_person_saved_is_still_a_first_start() {
        assert!(untouched(br#"{"updateAway":false}"#), "kiri update --when-away, before the window ever opened");
        assert!(untouched(br#"{"updateAway":true}"#));
        assert!(untouched(b"{}"));
        // The window came on screen and was quit before anything was picked:
        // the language step still comes back, as when no file was written.
        assert!(untouched(br#"{"lastSeen":1800000000000}"#));
        assert!(untouched(br#"{"updateAway":false,"lastSeen":1}"#));
        assert!(!untouched(br#"{"lastSeen":1,"langAsked":true}"#), "the language step was answered");
        assert!(!untouched(br#"{"theme":"dark","stopOnQuit":false}"#), "the window saved a setting");
        assert!(!untouched(b"not json"), "unreadable: as before, a file that exists is not a first start");
        assert!(!untouched(b"[]"));
    }
}

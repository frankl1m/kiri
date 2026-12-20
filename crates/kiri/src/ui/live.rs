//! The one stream of a kind the page shows (a container's logs, its stats, a
//! pod's logs), so opening another ends it. Each has a generation: one that
//! was replaced says nothing more, even what it had already read, and one
//! that was replaced while it opened is closed, never kept in place of the
//! newer one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

/// `C` is what ends the stream from another thread; `close` uses it.
pub struct Live<C> {
    closer: Mutex<Option<C>>,
    generation: AtomicU64,
    close: fn(C),
}

impl<C> Live<C> {
    pub const fn new(close: fn(C)) -> Self {
        Live { closer: Mutex::new(None), generation: AtomicU64::new(0), close }
    }

    /// Ends the stream; the generation of the one to open next.
    pub fn stop(&self) -> u64 {
        let (old, next) = {
            let mut closer = self.closer.lock().unwrap_or_else(PoisonError::into_inner);
            (closer.take(), self.generation.fetch_add(1, Ordering::SeqCst) + 1)
        };
        if let Some(c) = old {
            (self.close)(c);
        }
        next
    }

    /// Whether the stream of `generation` is still the page's.
    pub fn is(&self, generation: u64) -> bool {
        self.generation.load(Ordering::SeqCst) == generation
    }

    /// Keeps `c` for `stop`. False, with `c` closed, when the stream was
    /// replaced while it opened.
    pub fn keep(&self, generation: u64, c: C) -> bool {
        let old = {
            let mut closer = self.closer.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is(generation) { closer.replace(c) } else { Some(c) }
        };
        let kept = self.is(generation);
        if let Some(c) = old {
            (self.close)(c);
        }
        kept
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_replaced_while_it_opened_never_takes_the_place_of_the_new_one() {
        static CLOSED: Mutex<Vec<&str>> = Mutex::new(Vec::new());
        let live = Live::new(|c: &'static str| CLOSED.lock().unwrap().push(c));
        let a = live.stop();
        let b = live.stop();
        assert!(live.keep(b, "b"));
        assert!(!live.keep(a, "a"), "opened too late");
        assert_eq!(*CLOSED.lock().unwrap(), ["a"]);
        assert!(live.is(b) && !live.is(a));
        live.stop();
        assert_eq!(*CLOSED.lock().unwrap(), ["a", "b"]);
        assert!(!live.is(b));
    }
}

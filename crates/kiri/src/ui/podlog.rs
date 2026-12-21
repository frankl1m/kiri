//! The one pod log the page shows, the same on every system. Closing the
//! connection doesn't end an exec, so a log that was left has its process
//! killed in the node, however early the page moved on.

use std::io::BufRead;
use std::sync::{Mutex, PoisonError};

use super::live::Live;

pub struct PodLog<C> {
    pub(super) live: Live<C>,
    pub(super) pid: Mutex<Option<u32>>,
    kill: fn(u32),
}

impl<C> PodLog<C> {
    /// `close` ends the connection, and `kill` the process in the node.
    pub const fn new(close: fn(C), kill: fn(u32)) -> Self {
        PodLog { live: Live::new(close), pid: Mutex::new(None), kill }
    }

    /// Ends the log; the generation of the one to open next.
    pub fn stop(&self) -> u64 {
        let next = self.live.stop();
        let pid = self.pid.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(pid) = pid {
            (self.kill)(pid);
        }
        next
    }

    /// Whether the log of `generation` is still the page's.
    pub fn is(&self, generation: u64) -> bool {
        self.live.is(generation)
    }

    /// Reads the process's id, the first line of `r`, and only then keeps
    /// `closer` for `stop`: closed sooner, the line would never come and the
    /// process would go on. False, with both ended, when the log was left.
    pub fn opened(&self, generation: u64, r: &mut impl BufRead, closer: Option<C>) -> bool {
        let mut first = String::new();
        let _ = r.read_line(&mut first);
        if let Ok(pid) = first.trim().parse::<u32>() {
            let mut slot = self.pid.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is(generation) {
                *slot = Some(pid);
            } else {
                drop(slot);
                (self.kill)(pid);
            }
        }
        match closer {
            Some(c) => self.live.keep(generation, c),
            None => self.is(generation),
        }
    }

    /// The log ended by itself: its process's id may be another's soon.
    pub fn ended(&self, generation: u64) {
        let mut pid = self.pid.lock().unwrap_or_else(PoisonError::into_inner);
        if self.is(generation) {
            pid.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_that_was_left_has_its_process_killed_once() {
        static DONE: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let log = PodLog::new(|c: &str| DONE.lock().unwrap().push(format!("close {c}")), |pid| DONE.lock().unwrap().push(format!("kill {pid}")));
        let done = || std::mem::take(&mut *DONE.lock().unwrap());
        let a = log.stop();
        let b = log.stop();
        assert!(log.opened(b, &mut &b"2\r\nhello"[..], Some("b")));
        assert!(!log.opened(a, &mut &b"1\r\n"[..], Some("a")), "left while it opened");
        assert_eq!(done(), ["kill 1", "close a"]);
        // One that was left doesn't forget the process of the page's.
        log.ended(a);
        let c = log.stop();
        assert_eq!(done(), ["close b", "kill 2"]);
        // One that ended has no process to kill.
        assert!(log.opened(c, &mut &b"3\r\n"[..], Some("c")));
        log.ended(c);
        log.stop();
        assert_eq!(done(), ["close c"]);
    }
}

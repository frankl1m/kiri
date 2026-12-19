//! Single-flight guard with one coalesced re-run (#1016).
//!
//! At most one query runs at a time. Any number of requests that arrive while
//! it is in flight coalesce into one follow-up run after the current one ends,
//! and releasing the guard (normally, on error/timeout, or on early drop)
//! always clears it so future requests are never blocked.

use std::sync::atomic::{AtomicU8, Ordering};

const IDLE: u8 = 0;
const RUNNING: u8 = 1;
const RERUN: u8 = 2;

#[derive(Debug)]
pub struct SingleFlight {
    state: AtomicU8,
}

#[derive(Debug)]
pub struct FlightGuard<'a> {
    flight: &'a SingleFlight,
    active: bool,
}

impl Default for SingleFlight {
    fn default() -> Self {
        Self::new()
    }
}

impl SingleFlight {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(IDLE),
        }
    }

    #[cfg(test)]
    pub fn is_busy(&self) -> bool {
        self.state.load(Ordering::Acquire) != IDLE
    }

    /// Acquires the single flight, or records that one more run is needed if
    /// another query is already running.
    pub fn try_enter(&self) -> Option<FlightGuard<'_>> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            match cur {
                IDLE => match self.state.compare_exchange_weak(
                    IDLE,
                    RUNNING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        return Some(FlightGuard {
                            flight: self,
                            active: true,
                        });
                    }
                    Err(next) => cur = next,
                },
                RUNNING => match self.state.compare_exchange_weak(
                    RUNNING,
                    RERUN,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return None,
                    Err(next) => cur = next,
                },
                _ => return None,
            }
        }
    }

    /// Spawns a background thread running `work` if idle, or marks one re-run
    /// if a query is already in flight. False when it was, or when no thread
    /// could be started; a later call then tries again.
    pub fn spawn(&'static self, mut work: impl FnMut() + Send + 'static) -> bool {
        let Some(mut guard) = self.try_enter() else {
            return false;
        };
        std::thread::Builder::new()
            .spawn(move || {
                loop {
                    work();
                    if !guard.rerun_or_finish() {
                        break;
                    }
                }
            })
            .is_ok()
    }
}

impl FlightGuard<'_> {
    /// Atomically consumes a queued re-run (returning `true`) or clears the
    /// guard back to idle (returning `false`).
    pub fn rerun_or_finish(&mut self) -> bool {
        let mut cur = self.flight.state.load(Ordering::Acquire);
        loop {
            match cur {
                RERUN => match self.flight.state.compare_exchange_weak(
                    RERUN,
                    RUNNING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return true,
                    Err(next) => cur = next,
                },
                RUNNING => match self.flight.state.compare_exchange_weak(
                    RUNNING,
                    IDLE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        self.active = false;
                        return false;
                    }
                    Err(next) => cur = next,
                },
                _ => {
                    self.active = false;
                    return false;
                }
            }
        }
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.flight.state.store(IDLE, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    fn wait_idle(flight: &SingleFlight) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while flight.is_busy() {
            assert!(Instant::now() < deadline, "single-flight guard stayed busy");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn two_requests_during_one_query_give_exactly_one_more_query() {
        static FLIGHT: SingleFlight = SingleFlight::new();
        let runs = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();

        let runs_w = Arc::clone(&runs);
        let active_w = Arc::clone(&active);
        let max_active_w = Arc::clone(&max_active);
        assert!(FLIGHT.spawn(move || {
            let now = active_w.fetch_add(1, Ordering::AcqRel) + 1;
            max_active_w.fetch_max(now, Ordering::AcqRel);
            let n = runs_w.fetch_add(1, Ordering::AcqRel) + 1;
            if n == 1 {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            active_w.fetch_sub(1, Ordering::AcqRel);
            done_tx.send(n).unwrap();
        }));

        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(FLIGHT.is_busy());
        assert!(!FLIGHT.spawn(|| panic!("must not run concurrently (request 1)")));
        assert!(!FLIGHT.spawn(|| panic!("must not run concurrently (request 2)")));
        release_tx.send(()).unwrap();

        assert_eq!(done_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
        assert_eq!(done_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 2);
        wait_idle(&FLIGHT);
        assert_eq!(runs.load(Ordering::Acquire), 2);
        assert_eq!(max_active.load(Ordering::Acquire), 1);
        assert!(!FLIGHT.is_busy());
    }

    #[test]
    fn spawn_error_and_timeout_clear_guard_and_coalesce_rerun() {
        static ERR_FLIGHT: SingleFlight = SingleFlight::new();
        static TIMEOUT_FLIGHT: SingleFlight = SingleFlight::new();

        // 1. An erroring spawned job runs one coalesced re-run and clears the guard.
        let (err_entered_tx, err_entered_rx) = mpsc::channel();
        let (err_release_tx, err_release_rx) = mpsc::channel();
        let (err_res_tx, err_res_rx) = mpsc::channel::<io::Result<usize>>();
        let mut err_attempt = 0usize;
        assert!(ERR_FLIGHT.spawn(move || {
            err_attempt += 1;
            if err_attempt == 1 {
                err_entered_tx.send(()).unwrap();
                err_release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                err_res_tx
                    .send(Err(io::Error::other("buildx failed")))
                    .unwrap();
            } else {
                err_res_tx.send(Ok(err_attempt)).unwrap();
            }
        }));
        err_entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!ERR_FLIGHT.spawn(|| panic!("must coalesce during erroring job (1)")));
        assert!(!ERR_FLIGHT.spawn(|| panic!("must coalesce during erroring job (2)")));
        err_release_tx.send(()).unwrap();

        let first = err_res_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(first.is_err());
        let second = err_res_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(second.unwrap(), 2);
        assert!(err_res_rx.recv_timeout(Duration::from_millis(50)).is_err());
        wait_idle(&ERR_FLIGHT);

        let (after_err_tx, after_err_rx) = mpsc::channel();
        assert!(ERR_FLIGHT.spawn(move || after_err_tx.send(()).unwrap()));
        after_err_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        wait_idle(&ERR_FLIGHT);

        // 2. A timed-out spawned job runs one coalesced re-run and clears the guard.
        let (to_entered_tx, to_entered_rx) = mpsc::channel();
        let (_never_tx, never_rx) = mpsc::channel::<()>();
        let (to_res_tx, to_res_rx) = mpsc::channel::<io::Result<usize>>();
        let mut to_attempt = 0usize;
        assert!(TIMEOUT_FLIGHT.spawn(move || {
            to_attempt += 1;
            if to_attempt == 1 {
                to_entered_tx.send(()).unwrap();
                let res = match never_rx.recv_timeout(Duration::from_millis(80)) {
                    Ok(()) => Ok(to_attempt),
                    Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "buildx timed out")),
                };
                to_res_tx.send(res).unwrap();
            } else {
                to_res_tx.send(Ok(to_attempt)).unwrap();
            }
        }));
        to_entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!TIMEOUT_FLIGHT.spawn(|| panic!("must coalesce during timed-out job (1)")));
        assert!(!TIMEOUT_FLIGHT.spawn(|| panic!("must coalesce during timed-out job (2)")));

        let first_to = to_res_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(first_to.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let second_to = to_res_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(second_to.unwrap(), 2);
        assert!(to_res_rx.recv_timeout(Duration::from_millis(50)).is_err());
        wait_idle(&TIMEOUT_FLIGHT);

        let (after_to_tx, after_to_rx) = mpsc::channel();
        assert!(TIMEOUT_FLIGHT.spawn(move || after_to_tx.send(()).unwrap()));
        after_to_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        wait_idle(&TIMEOUT_FLIGHT);

        // 3. Early drop of a guard also clears the flight.
        {
            let guard = TIMEOUT_FLIGHT.try_enter().expect("guard acquired");
            assert!(TIMEOUT_FLIGHT.is_busy());
            drop(guard);
        }
        assert!(!TIMEOUT_FLIGHT.is_busy());
    }
}

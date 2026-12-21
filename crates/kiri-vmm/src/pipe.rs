use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// A pipe, read end first. Both ends are close-on-exec: a child started
/// later (on a Linux host, the agent) would otherwise hold a copy of the
/// write end, and whoever waits for the pipe to close would wait forever.
pub fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors pipe2/pipe writes.
    #[cfg(target_os = "linux")]
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe succeeded, so both are fresh and ours.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    #[cfg(not(target_os = "linux"))]
    for fd in [&r, &w] {
        // SAFETY: F_SETFD on a descriptor we own.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((r, w))
}

/// A [`pipe`] whose ends never block: a byte written to it wakes a thread
/// that polls the read end, and a full pipe means it is already awake.
pub fn wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let (r, w) = pipe()?;
    for fd in [&r, &w] {
        // SAFETY: F_GETFL and F_SETFL on a descriptor we own.
        unsafe {
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok((r, w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_ends_close_on_exec_and_only_a_wake_pipe_never_blocks() {
        for (ends, nonblocking) in [(pipe().unwrap(), false), (wake_pipe().unwrap(), true)] {
            for fd in [&ends.0, &ends.1] {
                // SAFETY: reading the flags of a descriptor we own.
                let (fd_flags, flags) = unsafe { (libc::fcntl(fd.as_raw_fd(), libc::F_GETFD), libc::fcntl(fd.as_raw_fd(), libc::F_GETFL)) };
                assert_ne!(fd_flags & libc::FD_CLOEXEC, 0);
                assert_eq!(flags & libc::O_NONBLOCK != 0, nonblocking);
            }
        }
    }
}

//! AppArmor: the profile a container's process runs under. The engine sends
//! it, on a Linux host with AppArmor enabled only, as the `apparmor` line of
//! the host options (see `hostopts`); with no line the process keeps the
//! agent's own (unconfined), as everywhere else.
//!
//! The kernel takes the request through the process's own attribute files:
//! `exec <profile>` in `attr/apparmor/exec` switches at the next `execve`,
//! `changeprofile <profile>` in `attr/apparmor/current` switches at once.
//! Kernels before 5.8 have only the older `attr/exec` and `attr/current`.

use std::io::{self, Write};

/// Whether `profile` should switch immediately via `changeprofile` while the
/// container init process is still root instead of deferring to `execve`.
/// For Kiri's built-in `kiri-default` with a non-root user, switching before
/// `setuid` avoids kernels with `kernel.apparmor_restrict_unprivileged_unconfined=1`
/// (Ubuntu 24.04+/26.04) converting the deferred `exec` transition into the
/// stacked label `kiri-default//&unconfined` (#1410). Custom user profiles stay
/// deferred (`exec`) so restrictive profiles that deny `setuid`/`setgid` still
/// initialize cleanly.
pub fn apply_immediately(profile: &str, uid: libc::uid_t) -> bool {
    profile == "kiri-default" && uid != 0
}

/// The request for `profile`: which attribute file, and what to write.
/// `now`: switch at once (for the agent's own init, which never calls
/// `execve`); otherwise at the next `execve`.
pub fn request(profile: &str, now: bool) -> (&'static str, String) {
    if now { ("current", format!("changeprofile {profile}")) } else { ("exec", format!("exec {profile}")) }
}

/// Asks the kernel to put this thread under `profile` (see [`request`]).
pub fn apply(profile: &str, now: bool) -> io::Result<()> {
    let (file, text) = request(profile, now);
    let mut f = super::sys::open_thread_attr("AppArmor", file)?;
    // One write: the kernel reads the whole request from it.
    f.write_all(text.as_bytes()).map_err(|e| match e.raw_os_error() {
        Some(libc::ENOENT) => io::Error::new(e.kind(), format!("AppArmor profile {profile:?} is not loaded")),
        _ => e,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_switches_at_exec_and_the_init_at_once() {
        assert_eq!(request("kiri-default", false), ("exec", "exec kiri-default".to_owned()));
        assert_eq!(request("kiri-default", true), ("current", "changeprofile kiri-default".to_owned()));
    }

    #[test]
    fn non_root_kiri_default_switches_before_setuid_while_custom_profiles_stay_deferred() {
        assert!(!apply_immediately("kiri-default", 0));
        assert!(apply_immediately("kiri-default", 1000));
        assert!(!apply_immediately("custom-profile", 0));
        assert!(!apply_immediately("custom-profile", 1000));
    }
}

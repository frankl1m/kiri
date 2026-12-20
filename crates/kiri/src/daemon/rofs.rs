//! Detection and actionable diagnostics when Kiri's Linux or WSL 2 storage
//! filesystem is mounted read-only (`ST_RDONLY`, `ro`, or ext4 `emergency_ro`
//! after an unclean shutdown or journal abort, #768).

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::Path;

#[cfg(target_os = "linux")]
pub use kiri_common::mounts::is_wsl;
#[cfg(target_os = "linux")]
use kiri_common::mounts::{ReadOnlyKind, ZFS_SUPER_MAGIC, format_readonly_storage_error, is_zfs_mountinfo, mountinfo_readonly, proc_mounts_readonly};

#[cfg(target_os = "linux")]
fn is_statvfs_readonly(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    // SAFETY: `st` is plain zero-initialized data; `c` is a valid C string.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: statvfs writes into `st`.
    unsafe { libc::statvfs(c.as_ptr(), &mut st) == 0 && (st.f_flag as u64) & (libc::ST_RDONLY as u64) != 0 }
}

#[cfg(target_os = "linux")]
pub fn detect_path_readonly(path: &Path) -> Option<ReadOnlyKind> {
    let existing = path.ancestors().find(|p| !p.as_os_str().is_empty() && p.exists())?;
    let stat_ro = is_statvfs_readonly(existing);
    let canon = existing.canonicalize().ok();
    let targets = [canon.as_deref(), Some(existing)];
    let mut found: Option<ReadOnlyKind> = stat_ro.then_some(ReadOnlyKind::ReadOnly);
    if let Ok(mi) = std::fs::read_to_string("/proc/self/mountinfo") {
        for t in targets.into_iter().flatten() {
            if let Some(k) = mountinfo_readonly(&mi, t) {
                found = Some(found.map_or(k, |prev| prev.merge(k)));
            }
        }
    }
    if let Ok(pm) = std::fs::read_to_string("/proc/mounts") {
        for t in targets.into_iter().flatten() {
            if let Some(k) = proc_mounts_readonly(&pm, t) {
                found = Some(found.map_or(k, |prev| prev.merge(k)));
            }
        }
    }
    found
}

#[cfg(target_os = "linux")]
fn is_statfs_zfs(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    // SAFETY: `st` is plain zero-initialized data; `c` is a valid C string.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: statfs writes into `st`.
    unsafe { libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_type as i64 == ZFS_SUPER_MAGIC }
}

#[cfg(target_os = "linux")]
pub fn detect_path_zfs(path: &Path) -> bool {
    let Some(existing) = path.ancestors().find(|p| !p.as_os_str().is_empty() && p.exists()) else {
        return false;
    };
    if is_statfs_zfs(existing) {
        return true;
    }
    let Ok(mi) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let canon = existing.canonicalize().ok();
    is_zfs_mountinfo(&mi, canon.as_deref().unwrap_or(existing))
}

#[cfg(target_os = "linux")]
fn resolve_agent_path(store_root: Option<&Path>) -> std::path::PathBuf {
    let default_root = kiri_image::Store::os_default_root().ok();
    let owned_root;
    let root = match store_root {
        Some(r) => Some(r),
        None => {
            owned_root = kiri_image::Store::default_root().ok();
            owned_root.as_deref()
        }
    };
    match (root, default_root.as_deref()) {
        (Some(r), Some(def)) => super::storage::agent_dir(r, def).unwrap_or_else(|| std::path::PathBuf::from("/var/lib/kiri")),
        _ => std::path::PathBuf::from("/var/lib/kiri"),
    }
}

#[cfg(target_os = "linux")]
pub fn is_daemon_storage_zfs(store_root: Option<&Path>) -> bool {
    let volumes = resolve_agent_path(store_root).join("volumes");
    detect_path_zfs(&volumes)
}

#[cfg(not(target_os = "linux"))]
pub fn is_daemon_storage_zfs(_store_root: Option<&Path>) -> bool {
    false
}

#[cfg(target_os = "linux")]
pub fn check_daemon_storage(store_root: Option<&Path>) -> Option<String> {
    let owned_root;
    let root = match store_root {
        Some(r) => Some(r),
        None => {
            owned_root = kiri_image::Store::default_root().ok();
            owned_root.as_deref()
        }
    };
    let agent_path = resolve_agent_path(root);
    let state = super::state_dir().ok();
    let mut kind: Option<ReadOnlyKind> = None;
    for p in [Some(agent_path.as_path()), root, state.as_deref()].into_iter().flatten() {
        if let Some(k) = detect_path_readonly(p) {
            kind = Some(kind.map_or(k, |prev| prev.merge(k)));
        }
    }
    kind.map(|k| format_readonly_storage_error(k, is_wsl(), true))
}

/// Threshold below which macOS host disk space is reported as the root cause
/// of sparse `vm/data.img` write errors remounting `/var/lib/kiri` read-only.
pub const MACOS_LOW_DISK_BYTES: u64 = 1024 * 1024 * 1024;

/// Actionable macOS diagnostic message when the VM's `/var/lib/kiri` storage
/// goes read-only (`EROFS` / `emergency_ro`), distinguishing host APFS
/// low-disk exhaustion (`< 1 GiB` free) from other VM disk write errors.
pub fn macos_readonly_message(_data_dir: &Path, free_bytes: Option<u64>) -> String {
    match free_bytes {
        Some(free) if free < MACOS_LOW_DISK_BYTES => {
            let mib = free / (1024 * 1024);
            format!(
                "Kiri's VM storage went read-only because your Mac is low on free disk space ({mib} MiB free). \
                 Free disk space on your Mac, then restart Kiri's engine (kiri engine restart) so Kiri can repair and remount the VM disk automatically."
            )
        }
        _ => "Kiri's VM storage (/var/lib/kiri) went read-only after a disk write error. \
              Restart Kiri's engine (kiri engine restart) to check and remount the VM disk automatically; \
              if the VM disk itself is full, prune unused images or volumes with docker system prune."
            .to_owned(),
    }
}

/// Whether `msg` is a guest `/var/lib/kiri` storage read-only error rather than
/// a container's own `--read-only` rootfs or `:ro` mount refusal.
pub fn is_guest_storage_readonly_error(msg: &str, layer_store_op: bool) -> bool {
    msg.contains("/var/lib/kiri) is mounted read-only")
        || msg.contains("/var/lib/kiri) was remounted read-only")
        || msg.contains("syncfs: Read-only file system")
        || (msg.contains("unpack ") && msg.contains("Read-only file system"))
        || (msg.contains("/var/lib/kiri/") && msg.contains("Read-only file system"))
        || (layer_store_op && msg.contains("Read-only file system"))
}

/// Pure helper rewriting guest storage read-only errors on macOS using the
/// supplied `free_bytes` reading.
pub fn rewrite_macos_readonly_error_with(
    data_dir: &Path,
    free_bytes: Option<u64>,
    msg: &str,
    layer_store_op: bool,
) -> Option<String> {
    is_guest_storage_readonly_error(msg, layer_store_op).then(|| macos_readonly_message(data_dir, free_bytes))
}

/// Whether `msg` is a guest `/var/lib/kiri` storage disk-full (`ENOSPC`) error
/// rather than a container's own `--tmpfs` or tmpfs-volume exhaustion (#1143).
pub fn is_guest_storage_nospace_error(msg: &str, layer_store_op: bool) -> bool {
    msg.contains("No space left on device")
        && (layer_store_op
            || msg.contains("unpack ")
            || msg.contains("/var/lib/kiri/")
            || msg.contains("syncfs:"))
}

/// Appends concise macOS recovery guidance to `msg` when guest `/var/lib/kiri`
/// runs out of disk space (`ENOSPC`), preserving `"No space left on device"` so
/// Docker CLI and caller checks continue matching (#1143).
pub fn macos_nospace_message(msg: &str, free_bytes: Option<u64>) -> String {
    if msg.contains("docker system prune") {
        return msg.to_owned();
    }
    match free_bytes {
        Some(free) if free < MACOS_LOW_DISK_BYTES => {
            let mib = free / (1024 * 1024);
            format!(
                "{msg} (your Mac is low on free disk space ({mib} MiB free); \
                 free disk space on your Mac or prune unused images, containers, and build cache with `docker system prune`)"
            )
        }
        _ => format!(
            "{msg} (Kiri's VM disk is full: prune unused images, containers, and build cache with `docker system prune`, \
             or raise the VM disk limit in Settings -> Resources)"
        ),
    }
}

/// Appends concise WSL 2 recovery guidance to `msg` when Kiri's `ext4.vhdx`
/// storage runs out of space (`ENOSPC`), preserving `"No space left on device"` (#1143).
pub fn wsl_nospace_message(msg: &str) -> String {
    if msg.contains("docker system prune") {
        return msg.to_owned();
    }
    format!(
        "{msg} (Kiri's WSL2 disk is full: prune unused images, containers, and build cache with `docker system prune`, \
         or reclaim/move storage in Settings -> Storage)"
    )
}

/// Pure helper rewriting guest storage disk-full (`ENOSPC`) errors on macOS.
pub fn rewrite_macos_nospace_error_with(
    free_bytes: Option<u64>,
    msg: &str,
    layer_store_op: bool,
) -> Option<String> {
    is_guest_storage_nospace_error(msg, layer_store_op).then(|| macos_nospace_message(msg, free_bytes))
}

/// Unprivileged free bytes (`f_bavail * f_frsize`) on the Mac filesystem
/// holding `path` (or its nearest existing ancestor).
#[cfg(target_os = "macos")]
pub fn host_free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let existing = path.ancestors().find(|p| !p.as_os_str().is_empty() && p.exists())?;
    let c = std::ffi::CString::new(existing.as_os_str().as_bytes()).ok()?;
    // SAFETY: `st` is plain zero-initialised data; `c` is a valid C string.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let unit = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
    Some((st.f_bavail as u64).saturating_mul(unit))
}

/// Rewrites `err` to actionable macOS guidance when it indicates the VM's
/// `/var/lib/kiri` storage went read-only or ran out of disk space; returns
/// `(err, storage_became_readonly)`.
#[cfg(target_os = "macos")]
pub fn rewrite_macos_guest_error(data_dir: &Path, err: std::io::Error, layer_store_op: bool) -> (std::io::Error, bool) {
    let text = kiri_proto::fmt_err_chain(&err);
    if is_guest_storage_readonly_error(&text, layer_store_op) {
        let msg = macos_readonly_message(data_dir, host_free_bytes(data_dir));
        (std::io::Error::new(err.kind(), msg), true)
    } else if is_guest_storage_nospace_error(&text, layer_store_op) {
        let msg = macos_nospace_message(&text, host_free_bytes(data_dir));
        (std::io::Error::new(err.kind(), msg), false)
    } else {
        (err, false)
    }
}

/// Appends actionable WSL 2 disk-full guidance on Linux when running in WSL 2.
#[cfg(target_os = "linux")]
pub fn rewrite_linux_guest_error(err: std::io::Error, layer_store_op: bool) -> std::io::Error {
    let text = kiri_proto::fmt_err_chain(&err);
    if is_wsl() && is_guest_storage_nospace_error(&text, layer_store_op) {
        std::io::Error::new(err.kind(), wsl_nospace_message(&text))
    } else {
        err
    }
}

#[cfg(not(target_os = "linux"))]
pub fn check_daemon_storage(_store_root: Option<&Path>) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_readonly_message_distinguishes_host_low_disk_and_ignores_container_ro_rootfs() {
        let data_dir = Path::new("/Users/alice/Library/Application Support/Kiri");

        // 1. Low Mac host disk (< 1 GiB): names exact MiB free and omits Linux `dmesg`/`fsck` advice.
        let low = macos_readonly_message(data_dir, Some(312 * 1024 * 1024));
        assert!(low.contains("low on free disk space (312 MiB free)"), "{low}");
        assert!(low.contains("kiri engine restart"), "{low}");
        assert!(!low.contains("dmesg") && !low.contains("run `fsck`"), "{low}");

        // Zero bytes free also formats 0 MiB cleanly.
        let zero = macos_readonly_message(data_dir, Some(0));
        assert!(zero.contains("(0 MiB free)"), "{zero}");

        // 2. Host has >= 1 GiB free (or unknown): points to `kiri engine restart` and `docker system prune`.
        for plenty in [Some(MACOS_LOW_DISK_BYTES), Some(40 * MACOS_LOW_DISK_BYTES), None] {
            let msg = macos_readonly_message(data_dir, plenty);
            assert!(msg.contains("Kiri's VM storage (/var/lib/kiri) went read-only after a disk write error."), "{msg}");
            assert!(msg.contains("kiri engine restart") && msg.contains("docker system prune"), "{msg}");
            assert!(!msg.contains("dmesg") && !msg.contains("run `fsck`"), "{msg}");
        }

        // 3. Rewrites guest storage EROFS messages across run/start/unpack/syncfs.
        for guest_err in [
            "run c1: Kiri's container storage filesystem (/var/lib/kiri) is mounted read-only: check `dmesg`, restart Kiri, or run `fsck` on the VM data disk.",
            "run c1: Kiri's container storage filesystem (/var/lib/kiri) was remounted read-only by Linux (emergency_ro) after a filesystem error: check `dmesg`, restart Kiri, or run `fsck` on the VM data disk.",
            "unpack sha256:abcd: Read-only file system (os error 30)",
            "syncfs: Read-only file system (os error 30)",
            "mkdir /var/lib/kiri/volumes/db/_data: Read-only file system (os error 30)",
        ] {
            let rewritten = rewrite_macos_readonly_error_with(data_dir, Some(128 * 1024 * 1024), guest_err, false)
                .unwrap_or_else(|| panic!("expected rewrite for {guest_err:?}"));
            assert!(rewritten.contains("(128 MiB free)"), "{rewritten}");
        }
        assert!(
            rewrite_macos_readonly_error_with(data_dir, Some(2 * MACOS_LOW_DISK_BYTES), "Read-only file system (os error 30)", true)
                .is_some(),
            "layer store COPY_PORT EROFS must be rewritten"
        );

        // 4. Never rewrites container `--read-only` rootfs or `:ro` volume errors.
        for container_ro in [
            "forbidden: container rootfs is marked read-only",
            "forbidden: mounted volume is marked read-only",
            "run c1: kiri: cannot start container: workdir /ro/sub: Read-only file system (os error 30)",
            "rm: can't remove '/etc/hosts': Read-only file system",
        ] {
            assert_eq!(
                rewrite_macos_readonly_error_with(data_dir, Some(0), container_ro, false),
                None,
                "must not rewrite container-scoped error: {container_ro:?}"
            );
        }

        #[cfg(target_os = "macos")]
        assert!(host_free_bytes(std::env::temp_dir().as_path()).is_some());
    }

    #[test]
    fn nospace_guidance_preserves_os_error_and_ignores_container_tmpfs() {
        let unpack_msg = "unpack sha256:abcd: failed to unpack `/var/lib/kiri/layers/.tmp-abcd/usr/local/lib/node_modules/npm/index.js`: No space left on device (os error 28)";

        // 1. macOS VM disk full (host SSD has plenty of room): keeps OS error + points to prune & Settings -> Resources.
        let vm_full = rewrite_macos_nospace_error_with(Some(40 * MACOS_LOW_DISK_BYTES), unpack_msg, false)
            .expect("unpack ENOSPC must append guidance");
        assert!(vm_full.starts_with(unpack_msg), "{vm_full}");
        assert!(vm_full.contains("No space left on device (os error 28)"), "{vm_full}");
        assert!(vm_full.contains("docker system prune") && vm_full.contains("Settings -> Resources"), "{vm_full}");
        // Idempotent when called twice.
        assert_eq!(macos_nospace_message(&vm_full, Some(40 * MACOS_LOW_DISK_BYTES)), vm_full);

        // 2. macOS host SSD low (< 1 GiB): names exact MiB free on Mac + keeps OS error.
        let host_low = rewrite_macos_nospace_error_with(Some(256 * 1024 * 1024), unpack_msg, true)
            .expect("host low disk ENOSPC must append guidance");
        assert!(host_low.starts_with(unpack_msg), "{host_low}");
        assert!(host_low.contains("(256 MiB free)") && host_low.contains("docker system prune"), "{host_low}");

        // 3. WSL 2 disk full guidance preserves OS error + points to prune & Settings -> Storage.
        let wsl_full = wsl_nospace_message(unpack_msg);
        assert!(wsl_full.starts_with(unpack_msg), "{wsl_full}");
        assert!(wsl_full.contains("docker system prune") && wsl_full.contains("Settings -> Storage"), "{wsl_full}");
        assert_eq!(wsl_nospace_message(&wsl_full), wsl_full);

        // 4. Container-scoped tmpfs / volume ENOSPC (`start-stall.sh` `mount /payload: No space left on device`) is left untouched.
        for container_enospc in [
            "run c1: mount /payload: No space left on device (os error 28)",
            "write /tmp/scratch: No space left on device (os error 28)",
        ] {
            assert_eq!(
                rewrite_macos_nospace_error_with(Some(0), container_enospc, false),
                None,
                "must not rewrite container-scoped ENOSPC: {container_enospc:?}"
            );
        }
    }
}

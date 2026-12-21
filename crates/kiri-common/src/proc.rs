//! Processes, as `/proc` and their own files under `/run` tell of them.

use std::path::Path;

/// Checks whether a Linux `/proc/<pid>/cmdline` (NUL-separated argv) belongs
/// to `kiri hostrelay` (empty cmdline also excludes unreaped zombies).
pub fn is_hostrelay_cmdline(cmdline: &[u8]) -> bool {
    let mut args = cmdline.split(|&b| b == 0);
    let Some(argv0) = args.next() else { return false };
    let Some(argv1) = args.next() else { return false };
    !argv0.is_empty() && argv1 == b"hostrelay"
}

/// The process ID in the file at `path`.
pub fn read_pid_file(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse::<u32>().ok().filter(|&p| p > 0)
}

/// Field 22 (`starttime`) of `/proc/<pid>/stat`, returning `None` if the
/// process does not exist or is a zombie/dead (`Z`/`X`).
pub fn starttime(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    parse_stat_starttime(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn parse_stat_starttime(stat: &str) -> Option<u64> {
    // Format: `<pid> (<comm>) <state> <ppid> ... <starttime=field 22>`.
    // Split on the LAST `)` because `comm` may contain spaces and `)`.
    let tail = stat.rsplit_once(')')?.1;
    let mut fields = tail.split_whitespace();
    let state = fields.next()?;
    if matches!(state, "Z" | "X" | "x") {
        return None;
    }
    // `state` was field 3 (consumed); field 22 is 18 fields later.
    fields.nth(18)?.parse().ok()
}

/// Ensures `root` (normally `/run/kiri-keeper`) exists as a 0700 directory
/// owned by `euid`, this process's effective uid, refusing symlinks or
/// foreign-owned entries.
#[cfg(unix)]
pub fn ensure_private_dir(root: &Path, euid: u32) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(root) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let md = std::fs::symlink_metadata(root)?;
    if !md.file_type().is_dir() {
        return Err(Error::new(ErrorKind::InvalidInput, format!("{}: not a directory", root.display())));
    }
    if md.uid() != euid {
        return Err(Error::new(ErrorKind::PermissionDenied, format!("{}: owned by uid {}, expected {euid}", root.display(), md.uid())));
    }
    if md.mode() & 0o077 != 0 {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_host_relay_is_taken_for_it() {
        for yes in [&b"/usr/local/bin/kiri\0hostrelay\0"[..], b"kiri\0hostrelay"] {
            assert!(is_hostrelay_cmdline(yes));
        }
        for no in [&b"/usr/local/bin/kiri\0daemon\0"[..], b"/bin/sh\0-c\0hostrelay\0", b"", b"\0hostrelay\0"] {
            assert!(!is_hostrelay_cmdline(no));
        }
    }

    #[test]
    fn starttime_is_read_past_any_name_and_not_of_a_dead_process() {
        let stat = |state: &str| format!("7 (a) b) {state} 1 {} 4242 9", "0 ".repeat(17).trim_end());
        assert_eq!(parse_stat_starttime(&stat("S")), Some(4242));
        assert_eq!(parse_stat_starttime(&stat("Z")), None);
        assert_eq!(parse_stat_starttime("7 (a) S 1"), None);
        assert_eq!(starttime(0), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_private_dir_is_closed_to_others_and_never_a_link_or_anothers() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!("kiri-privdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let me = std::fs::metadata(&base).unwrap().uid();
        let dir = base.join("d");
        ensure_private_dir(&dir, me).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&dir, me).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(ensure_private_dir(&dir, me + 1).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        symlink(&dir, base.join("l")).unwrap();
        assert_eq!(ensure_private_dir(&base.join("l"), me).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        std::fs::remove_dir_all(&base).unwrap();
    }
}

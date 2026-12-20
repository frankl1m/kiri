//! Keeps `/dev/loopN` and `/dev/loopNpM` block device nodes in step with
//! `/sys/class/block` inside running privileged Kiri machines (`#977`).
//!
//! Regular containers (including `--privileged` Docker containers) keep `#28`'s
//! one-time `/dev` snapshot at start. Privileged machines (`dev.kiri.machine`,
//! `devsync\tloop`) run distro workflows like `pmbootstrap install` and image
//! builders that call `losetup -f --show -P` and wait for `/dev/loopNp1` to
//! appear or update its minor number across repartitioning.
//!
//! Safety invariants preserving `#26` and `#28`:
//! - Never mounts `devtmpfs` in the machine. Writes only into the machine's
//!   own `/dev` `tmpfs` opened through `/proc/<pid>/root` + `openat("dev",
//!   O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
//! - Verifies `fstatfs` `TMPFS_MAGIC`, `st_dev != host_dev_st_dev`, and that
//!   `st_dev` stays identical to the `/dev` `tmpfs` recorded when the machine's
//!   root was put in place. If anything else is mounted on `/dev` or `/dev` is
//!   replaced by a symlink, syncing for that machine stops and logs once.
//! - Syncs only `^loop[0-9]+(p[0-9]+)?$` block nodes (`S_IFBLK`), replacing
//!   nodes atomically via `mknodat` + `fchownat(AT_SYMLINK_NOFOLLOW)` +
//!   `renameat` and unlinking vanished nodes only when `fstatat` confirms
//!   `S_IFBLK`.

use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::sys;

const TMPFS_MAGIC: u64 = 0x0102_1994;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Matches `^loop[0-9]+(p[0-9]+)?$` (bounded to 32 bytes, no slashes or NULs).
pub fn is_loop_block_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("loop") else {
        return false;
    };
    if rest.is_empty() || name.len() > 32 {
        return false;
    }
    match rest.split_once('p') {
        None => rest.bytes().all(|b| b.is_ascii_digit()),
        Some((disk, part)) => {
            !disk.is_empty()
                && !part.is_empty()
                && disk.bytes().all(|b| b.is_ascii_digit())
                && part.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

/// Parses `major:minor` from `/sys/class/block/<name>/dev`.
pub fn parse_major_minor(text: &str) -> Option<(u32, u32)> {
    let (maj, min) = text.trim().split_once(':')?;
    Some((maj.parse().ok()?, min.parse().ok()?))
}

/// True when a NUL-separated kernel `NETLINK_KOBJECT_UEVENT` datagram reports a
/// `SUBSYSTEM=block` event for a `loopN` or `loopNpM` device.
pub fn is_loop_block_uevent(packet: &[u8]) -> bool {
    let mut is_block = false;
    let mut is_loop = false;
    for field in packet.split(|&b| b == 0) {
        if field == b"SUBSYSTEM=block" {
            is_block = true;
        } else if let Some(devname) = field.strip_prefix(b"DEVNAME=")
            && let Ok(s) = std::str::from_utf8(devname)
            && is_loop_block_name(s)
        {
            is_loop = true;
        }
    }
    is_block && is_loop
}

/// Reads all current `loopN` and `loopNpM` `(major, minor)` pairs from `sys_block_dir`
/// (`/sys/class/block`).
pub fn read_sysfs_loops(sys_block_dir: &Path) -> BTreeMap<String, (u32, u32)> {
    let mut out = BTreeMap::new();
    let Ok(entries) = fs::read_dir(sys_block_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str().filter(|s| is_loop_block_name(s)) else {
            continue;
        };
        if let Ok(dev_text) = fs::read_to_string(entry.path().join("dev"))
            && let Some((maj, min)) = parse_major_minor(&dev_text)
        {
            out.insert(name.to_owned(), (maj, min));
        }
    }
    out
}

fn node_attrs_for(host_dev: &Path, name: &str) -> (libc::mode_t, libc::uid_t, libc::gid_t) {
    for candidate in [host_dev.join(name), host_dev.join("loop0")] {
        if let Ok(meta) = fs::symlink_metadata(candidate)
            && meta.file_type().is_block_device()
        {
            return ((meta.mode() & 0o777) as libc::mode_t, meta.uid(), meta.gid());
        }
    }
    (0o660, 0, 6)
}

#[derive(Debug, PartialEq, Eq)]
pub enum OpenDevError {
    /// The container process has already exited (`/proc/<pid>/root` is gone).
    Gone,
    /// `/dev` is a symlink, not a directory, not `tmpfs`, shares `st_dev` with
    /// the host `/dev`, or had another filesystem mounted over it.
    Unsafe(String),
}

/// Opens `<root_path>/dev` without following symlinks on `dev`, verifying that
/// it is a `tmpfs` distinct from `host_dev_st_dev` and matching `expected_st_dev`
/// when previously recorded.
pub fn open_verified_dev(
    root_path: &Path,
    host_dev_st_dev: u64,
    expected_st_dev: Option<u64>,
) -> Result<(OwnedFd, u64), OpenDevError> {
    let root_c = sys::cstr(root_path).map_err(|e| OpenDevError::Unsafe(e.to_string()))?;
    // SAFETY: `root_c` is a valid NUL-terminated path; owned immediately on success.
    let root_raw = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        let e = io::Error::last_os_error();
        if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) {
            return Err(OpenDevError::Gone);
        }
        return Err(OpenDevError::Unsafe(format!("open root: {e}")));
    }
    // SAFETY: `root_raw` is a fresh descriptor owned only here.
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    // SAFETY: `root_fd` is valid and `c"dev"` is NUL-terminated; `O_NOFOLLOW`
    // refuses any symlink at `/dev`.
    let dev_raw = unsafe {
        libc::openat(
            root_fd.as_raw_fd(),
            c"dev".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dev_raw < 0 {
        let e = io::Error::last_os_error();
        return Err(OpenDevError::Unsafe(format!("open /dev: {e}")));
    }
    // SAFETY: `dev_raw` is a fresh descriptor owned only here.
    let dev_fd = unsafe { OwnedFd::from_raw_fd(dev_raw) };

    // SAFETY: zeroed `stat` is valid writable storage for `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dev_fd.as_raw_fd(), &mut st) } != 0 {
        return Err(OpenDevError::Unsafe(format!(
            "fstat /dev: {}",
            io::Error::last_os_error()
        )));
    }
    let st_dev = st.st_dev as u64;
    if st_dev == host_dev_st_dev {
        return Err(OpenDevError::Unsafe(
            "/dev shares st_dev with host /dev".into(),
        ));
    }
    if let Some(want) = expected_st_dev
        && st_dev != want
    {
        return Err(OpenDevError::Unsafe(format!(
            "/dev mount changed (st_dev {want} -> {st_dev})"
        )));
    }

    // SAFETY: zeroed `statfs` is valid writable storage for `fstatfs`.
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(dev_fd.as_raw_fd(), &mut sfs) } != 0 {
        return Err(OpenDevError::Unsafe(format!(
            "fstatfs /dev: {}",
            io::Error::last_os_error()
        )));
    }
    if (sfs.f_type as u64) != TMPFS_MAGIC {
        return Err(OpenDevError::Unsafe(format!(
            "/dev is not tmpfs (f_type={:#x})",
            sfs.f_type as u64
        )));
    }

    Ok((dev_fd, st_dev))
}

fn fstat_at_nofollow(dir: BorrowedFd<'_>, name: &CString) -> io::Result<Option<libc::stat>> {
    // SAFETY: valid directory descriptor, NUL-terminated single-component name,
    // and valid writable `stat` buffer.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return Ok(Some(st));
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::ENOENT) {
        Ok(None)
    } else {
        Err(e)
    }
}

/// Synchronises `loopN` and `loopNpM` block device nodes inside `dev_dir` to
/// match `desired` (`name -> (major, minor)`).
pub fn sync_dev_dir(
    dev_dir: BorrowedFd<'_>,
    desired: &BTreeMap<String, (u32, u32)>,
    host_dev: &Path,
) -> io::Result<()> {
    let entries = fs::read_dir(format!("/proc/self/fd/{}", dev_dir.as_raw_fd()))?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str().filter(|s| is_loop_block_name(s)) else {
            continue;
        };
        if desired.contains_key(name) {
            continue;
        }
        let Ok(name_c) = CString::new(name) else {
            continue;
        };
        if let Some(st) = fstat_at_nofollow(dev_dir, &name_c)?
            && (st.st_mode & libc::S_IFMT) == libc::S_IFBLK
        {
            // SAFETY: valid directory descriptor and single-component NUL-terminated name.
            unsafe { libc::unlinkat(dev_dir.as_raw_fd(), name_c.as_ptr(), 0) };
        }
    }

    for (name, &(maj, min)) in desired {
        if !is_loop_block_name(name) {
            continue;
        }
        let Ok(name_c) = CString::new(name.as_str()) else {
            continue;
        };
        let rdev = libc::makedev(maj, min);
        if let Some(st) = fstat_at_nofollow(dev_dir, &name_c)? {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFBLK {
                // Never overwrite a non-block entry placed in /dev.
                continue;
            }
            if st.st_rdev == rdev {
                // Keep existing block nodes whose major:minor has not changed so
                // owner and mode set by udev or chown/chmod inside the machine
                // survive unrelated loop events (#1102).
                continue;
            }
        }
        let (mode, uid, gid) = node_attrs_for(host_dev, name);

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = CString::new(format!(".kiri-devsync-{name}.{seq}")).expect("no NUL");
        // SAFETY: valid directory descriptor and single-component NUL-terminated name.
        unsafe { libc::unlinkat(dev_dir.as_raw_fd(), tmp_name.as_ptr(), 0) };

        // `kiri-init` is single-threaded: clearing umask around `mknodat` sets
        // the exact permission bits atomically at inode creation.
        // SAFETY: `umask` and `mknodat` with valid directory fd and NUL-terminated name.
        let mknod_rc = unsafe {
            let old = libc::umask(0);
            let rc = libc::mknodat(
                dev_dir.as_raw_fd(),
                tmp_name.as_ptr(),
                libc::S_IFBLK | mode,
                rdev,
            );
            libc::umask(old);
            rc
        };
        if mknod_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: valid directory fd and NUL-terminated name; `AT_SYMLINK_NOFOLLOW`
        // prevents following symlinks.
        let chown_rc = unsafe {
            libc::fchownat(
                dev_dir.as_raw_fd(),
                tmp_name.as_ptr(),
                uid,
                gid,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if chown_rc != 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::unlinkat(dev_dir.as_raw_fd(), tmp_name.as_ptr(), 0) };
            return Err(e);
        }

        // SAFETY: valid directory fd and single-component NUL-terminated names.
        let rename_rc = unsafe {
            libc::renameat(
                dev_dir.as_raw_fd(),
                tmp_name.as_ptr(),
                dev_dir.as_raw_fd(),
                name_c.as_ptr(),
            )
        };
        if rename_rc != 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::unlinkat(dev_dir.as_raw_fd(), tmp_name.as_ptr(), 0) };
            return Err(e);
        }
    }
    Ok(())
}

struct TrackedMachine {
    id: String,
    dev_st_dev: Option<u64>,
    warned: bool,
}

#[derive(Default)]
pub struct DevSync {
    uevent_fd: Option<OwnedFd>,
    disabled: bool,
    host_dev_st_dev: Option<u64>,
    machines: HashMap<libc::pid_t, TrackedMachine>,
}

impl DevSync {
    pub fn fd(&self) -> RawFd {
        self.uevent_fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    /// Opens or closes the uevent socket as `devsync_loop` machines start and
    /// stop, and performs the initial `/sys/class/block` sync as soon as each
    /// machine's root is in place (`entered == true`).
    pub fn reconcile<'a>(&mut self, targets: impl Iterator<Item = (libc::pid_t, &'a str, bool)>) {
        let live: Vec<(libc::pid_t, &str, bool)> = targets.collect();
        self.machines.retain(|pid, _| live.iter().any(|(p, _, _)| p == pid));
        if live.is_empty() {
            self.uevent_fd = None;
            return;
        }
        if self.disabled {
            return;
        }
        if self.uevent_fd.is_none() {
            if sys::in_user_namespace() {
                eprintln!("kiri-init: devsync: disabled in non-initial user namespace");
                self.disabled = true;
                return;
            }
            match super::netlink::uevent_events() {
                Ok(fd) => self.uevent_fd = Some(fd),
                Err(e) => {
                    eprintln!("kiri-init: devsync: cannot listen for uevents: {e}");
                    self.disabled = true;
                    return;
                }
            }
        }
        let host_dev = match self.host_dev_st_dev {
            Some(d) => d,
            None => match fs::metadata("/dev") {
                Ok(m) => {
                    self.host_dev_st_dev = Some(m.dev());
                    m.dev()
                }
                Err(e) => {
                    eprintln!("kiri-init: devsync: stat /dev: {e}");
                    self.disabled = true;
                    self.uevent_fd = None;
                    return;
                }
            },
        };
        let needs_initial = live
            .iter()
            .any(|(pid, _, entered)| *entered && !self.machines.contains_key(pid));
        if !needs_initial {
            return;
        }
        let desired = read_sysfs_loops(Path::new("/sys/class/block"));
        for (pid, id, entered) in live {
            if !entered || self.machines.contains_key(&pid) {
                continue;
            }
            let mut tracked = TrackedMachine {
                id: id.to_owned(),
                dev_st_dev: None,
                warned: false,
            };
            sync_one_machine(pid, &mut tracked, host_dev, &desired);
            self.machines.insert(pid, tracked);
        }
    }

    /// Drains readable kernel uevents and resynchronises tracked machines when
    /// a `loop` block event (or `ENOBUFS` overflow) arrived.
    pub fn on_readable(&mut self) {
        let Some(fd) = &self.uevent_fd else {
            return;
        };
        let mut buf = [0u8; 8192];
        let mut need_sync = false;
        loop {
            // SAFETY: receiving into owned stack buffers on a non-blocking socket.
            let mut src: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut src_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    (&mut src as *mut libc::sockaddr_nl).cast(),
                    &mut src_len,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENOBUFS) => {
                        need_sync = true;
                        continue;
                    }
                    Some(libc::EINTR) => continue,
                    _ => break,
                }
            }
            if n == 0 {
                break;
            }
            if src.nl_pid == 0 && is_loop_block_uevent(&buf[..n as usize]) {
                need_sync = true;
            }
        }
        if !need_sync || self.machines.is_empty() {
            return;
        }
        let Some(host_dev) = self.host_dev_st_dev else {
            return;
        };
        let desired = read_sysfs_loops(Path::new("/sys/class/block"));
        for (&pid, tracked) in &mut self.machines {
            if tracked.warned {
                continue;
            }
            sync_one_machine(pid, tracked, host_dev, &desired);
        }
    }
}

fn sync_one_machine(
    pid: libc::pid_t,
    tracked: &mut TrackedMachine,
    host_dev_st_dev: u64,
    desired: &BTreeMap<String, (u32, u32)>,
) {
    let root = PathBuf::from(format!("/proc/{pid}/root"));
    match open_verified_dev(&root, host_dev_st_dev, tracked.dev_st_dev) {
        Ok((dev_fd, st_dev)) => {
            tracked.dev_st_dev = Some(st_dev);
            if let Err(e) = sync_dev_dir(dev_fd.as_fd(), desired, Path::new("/dev"))
                && !tracked.warned
            {
                tracked.warned = true;
                eprintln!("kiri-init: devsync: {}: {e}", tracked.id);
            }
        }
        Err(OpenDevError::Gone) => {}
        Err(OpenDevError::Unsafe(why)) => {
            if !tracked.warned {
                tracked.warned = true;
                eprintln!("kiri-init: devsync: skipping {}: {why}", tracked.id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_block_name_filter_accepts_only_loop_and_partitions() {
        for ok in ["loop0", "loop1", "loop12", "loop0p1", "loop0p2", "loop15p12"] {
            assert!(is_loop_block_name(ok), "{ok}");
        }
        for bad in [
            "",
            "loop",
            "loop-control",
            "loop0p",
            "loopp1",
            "loop0p1p2",
            "loopx",
            "loop0px",
            "sda",
            "sda1",
            "vda",
            "dm-0",
            "../loop0",
            "loop0/p1",
            &format!("loop{}", "9".repeat(40)),
        ] {
            assert!(!is_loop_block_name(bad), "{bad}");
        }
    }

    #[test]
    fn parses_sysfs_major_minor_and_uevents() {
        assert_eq!(parse_major_minor("7:0\n"), Some((7, 0)));
        assert_eq!(parse_major_minor("259:12"), Some((259, 12)));
        assert_eq!(parse_major_minor("bad"), None);
        assert_eq!(parse_major_minor("7:"), None);
        assert_eq!(parse_major_minor(":0"), None);

        let loop_ev = b"add@/devices/virtual/block/loop0/loop0p1\0ACTION=add\0SUBSYSTEM=block\0DEVNAME=loop0p1\0";
        assert!(is_loop_block_uevent(loop_ev));

        let non_loop_ev = b"add@/devices/virtual/block/dm-0\0ACTION=add\0SUBSYSTEM=block\0DEVNAME=dm-0\0";
        assert!(!is_loop_block_uevent(non_loop_ev));

        let non_block_ev = b"add@/devices/virtual/net/loop0\0ACTION=add\0SUBSYSTEM=net\0DEVNAME=loop0\0";
        assert!(!is_loop_block_uevent(non_block_ev));

        assert!(!sys::uid_map_in_user_namespace("         0          0 4294967295"));
        assert!(sys::uid_map_in_user_namespace("         0       1000      65536"));
        assert!(sys::uid_map_in_user_namespace(""));
    }

    #[test]
    fn reads_mock_sysfs_block_directory() {
        let base = std::env::temp_dir().join(format!("kiri-devsync-sysfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        for (name, dev) in [
            ("loop0", "7:0\n"),
            ("loop0p1", "259:0\n"),
            ("loop0p2", "259:8\n"),
            ("sda", "8:0\n"),
            ("dm-0", "253:0\n"),
        ] {
            fs::create_dir_all(base.join(name)).unwrap();
            fs::write(base.join(name).join("dev"), dev).unwrap();
        }
        let got = read_sysfs_loops(&base);
        assert_eq!(
            got,
            BTreeMap::from([
                ("loop0".to_owned(), (7, 0)),
                ("loop0p1".to_owned(), (259, 0)),
                ("loop0p2".to_owned(), (259, 8)),
            ])
        );
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn sync_adds_updates_removes_and_enforces_tmpfs_st_dev_and_symlink_guards() {
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } != 0 || sys::in_user_namespace() {
            return;
        }
        let base = std::env::temp_dir().join(format!("kiri-devsync-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("rootfs");
        let dev = root.join("dev");
        let host_dev = base.join("hostdev");
        let sys_block = base.join("sysblock");
        fs::create_dir_all(&dev).unwrap();
        fs::create_dir_all(&host_dev).unwrap();
        fs::create_dir_all(&sys_block).unwrap();

        let dev_c = sys::cstr(&dev).unwrap();
        sys::mount(c"tmpfs", &dev_c, c"tmpfs", libc::MS_NOSUID, Some(c"mode=755,size=4096k")).unwrap();

        // Host /dev/loop0 template with 0660 root:disk (0:6).
        let host_loop0 = sys::cstr(&host_dev.join("loop0")).unwrap();
        unsafe {
            let old = libc::umask(0);
            assert_eq!(libc::mknod(host_loop0.as_ptr(), libc::S_IFBLK | 0o660, libc::makedev(7, 0)), 0);
            libc::umask(old);
            assert_eq!(libc::chown(host_loop0.as_ptr(), 0, 6), 0);
        }
        let fake_host_st_dev = fs::metadata(&host_dev).unwrap().dev();

        // Non-block file named like a loop device is never clobbered or unlinked.
        fs::write(dev.join("loop99"), b"keep").unwrap();
        // Unrelated node in /dev stays untouched.
        let null_c = sys::cstr(&dev.join("null")).unwrap();
        unsafe { assert_eq!(libc::mknod(null_c.as_ptr(), libc::S_IFCHR | 0o666, libc::makedev(1, 3)), 0) };

        // 1. Initial sync creates loop0, loop0p1 (259:0), loop0p2 (259:8).
        for (n, d) in [("loop0", "7:0\n"), ("loop0p1", "259:0\n"), ("loop0p2", "259:8\n")] {
            fs::create_dir_all(sys_block.join(n)).unwrap();
            fs::write(sys_block.join(n).join("dev"), d).unwrap();
        }
        let (dev_fd, recorded_st_dev) = open_verified_dev(&root, fake_host_st_dev, None).unwrap();
        sync_dev_dir(dev_fd.as_fd(), &read_sysfs_loops(&sys_block), &host_dev).unwrap();
        drop(dev_fd);

        let m_p2 = fs::symlink_metadata(dev.join("loop0p2")).unwrap();
        assert!(m_p2.file_type().is_block_device());
        assert_eq!(m_p2.rdev(), libc::makedev(259, 8));
        assert_eq!(m_p2.mode() & 0o777, 0o660);
        assert_eq!((m_p2.uid(), m_p2.gid()), (0, 6));
        assert_eq!(fs::read(dev.join("loop99")).unwrap(), b"keep");

        // 1b. Modifying owner/mode on an existing partition node (e.g. udev or
        // chown/chmod on macOS where host /dev/loop0 is 0600 root:root) keeps
        // its owner, mode and inode across unrelated loop events (#1102).
        unsafe { assert_eq!(libc::chown(host_loop0.as_ptr(), 0, 0), 0) };
        unsafe { assert_eq!(libc::chmod(host_loop0.as_ptr(), 0o600), 0) };
        let p1_c = sys::cstr(&dev.join("loop0p1")).unwrap();
        unsafe {
            assert_eq!(libc::chown(p1_c.as_ptr(), 1000, 6), 0);
            assert_eq!(libc::chmod(p1_c.as_ptr(), 0o660), 0);
        }
        let p1_before = fs::symlink_metadata(dev.join("loop0p1")).unwrap();
        fs::create_dir_all(sys_block.join("loop1")).unwrap();
        fs::write(sys_block.join("loop1/dev"), "7:1\n").unwrap();
        let (dev_fd, _) = open_verified_dev(&root, fake_host_st_dev, Some(recorded_st_dev)).unwrap();
        sync_dev_dir(dev_fd.as_fd(), &read_sysfs_loops(&sys_block), &host_dev).unwrap();
        drop(dev_fd);
        let p1_after_unrelated = fs::symlink_metadata(dev.join("loop0p1")).unwrap();
        assert_eq!(p1_after_unrelated.ino(), p1_before.ino(), "unchanged rdev must keep inode");
        assert_eq!(p1_after_unrelated.mode() & 0o777, 0o660, "unchanged rdev must keep mode");
        assert_eq!((p1_after_unrelated.uid(), p1_after_unrelated.gid()), (1000, 6), "unchanged rdev must keep uid:gid");
        let m_loop1 = fs::symlink_metadata(dev.join("loop1")).unwrap();
        assert_eq!((m_loop1.mode() & 0o777, m_loop1.uid(), m_loop1.gid()), (0o600, 0, 0));
        fs::remove_dir_all(sys_block.join("loop1")).unwrap();

        // 2. Repartitioning updates loop0p2 major:minor (259:8 -> 259:1) and detaching loop0p1 removes it.
        fs::remove_dir_all(sys_block.join("loop0p1")).unwrap();
        fs::write(sys_block.join("loop0p2/dev"), "259:1\n").unwrap();
        let (dev_fd, _) = open_verified_dev(&root, fake_host_st_dev, Some(recorded_st_dev)).unwrap();
        sync_dev_dir(dev_fd.as_fd(), &read_sysfs_loops(&sys_block), &host_dev).unwrap();
        drop(dev_fd);

        assert!(!dev.join("loop0p1").exists());
        let m_p2_after = fs::symlink_metadata(dev.join("loop0p2")).unwrap();
        assert_eq!(m_p2_after.rdev(), libc::makedev(259, 1));
        assert_eq!(fs::read(dev.join("loop99")).unwrap(), b"keep");
        assert!(fs::symlink_metadata(dev.join("null")).unwrap().file_type().is_char_device());

        // 3. Same st_dev as host /dev is refused.
        assert!(matches!(
            open_verified_dev(&root, recorded_st_dev, Some(recorded_st_dev)),
            Err(OpenDevError::Unsafe(_))
        ));

        // 4. Mounting another tmpfs over /dev changes st_dev and is refused.
        sys::mount(c"tmpfs", &dev_c, c"tmpfs", libc::MS_NOSUID, Some(c"mode=755,size=1024k")).unwrap();
        assert!(matches!(
            open_verified_dev(&root, fake_host_st_dev, Some(recorded_st_dev)),
            Err(OpenDevError::Unsafe(_))
        ));
        unsafe { libc::umount2(dev_c.as_ptr(), libc::MNT_DETACH) };
        unsafe { libc::umount2(dev_c.as_ptr(), libc::MNT_DETACH) };

        // 5. Symlink at /dev is refused by O_NOFOLLOW.
        fs::remove_dir_all(&dev).unwrap();
        std::os::unix::fs::symlink("/dev", &dev).unwrap();
        assert!(matches!(
            open_verified_dev(&root, fake_host_st_dev, None),
            Err(OpenDevError::Unsafe(_))
        ));

        let _ = fs::remove_dir_all(&base);
    }
}

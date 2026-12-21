//! Iterative, bounded-stack, bounded-descriptor directory tree removal for
//! container writable layers, volume data, layer unpack staging, and whiteouts.
//!
//! `std::fs::remove_dir_all` recurses once per directory level and holds an
//! open descriptor per level, allowing a deep container-created directory tree
//! (`while :; do mkdir d; cd d; done`) to exhaust stack or file descriptors.
//!
//! Security & resource invariants:
//! - Bounded descriptors: at most [`KEEP_OPEN`] (48) deepest directories stay
//!   open in the active window, plus at most [`ANCHORS`] + [`SUB_ANCHORS`]
//!   spaced ancestor descriptors to re-open evicted parents without ever
//!   traversing `..` (which is quadratic on bind mounts of subdirectories).
//! - Symlinks are never followed: every directory step uses `O_NOFOLLOW`, and
//!   re-opened ancestors verify `(st_dev, mnt_id, st_ino)` identity.
//! - Submounts are never entered: both `st_dev` AND `statx(STATX_MNT_ID)`
//!   (same-filesystem bind mounts on Linux 5.8+) must match the parent/root.
//! - Read-only (`0500` / `0000` / `0400`) directories in unprivileged / userns
//!   environments: on `EACCES` during `openat` (only after confirming `S_IFDIR`
//!   via `fstatat(..., AT_SYMLINK_NOFOLLOW)` and same-mount — NEVER on symlinks)
//!   or `unlinkat` inside the tree, grants `0o700` via `fchmodat` / `fchmod`
//!   and retries once, working at arbitrary depth past `PATH_MAX`.

use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::ffi::{CStr, CString, OsString};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Default `.trash` directory on the guest data filesystem (`/var/lib/kiri/.trash`).
pub const DATA_TRASH: &str = "/var/lib/kiri/.trash";

/// Bounded inline sweep budget for volume removals and batch `Retain` /
/// `RetainLayers` passes before handing remaining `.trash` entries to the
/// single background `kiri-trash` process (#1113).
pub const INLINE_TRASH_BUDGET: Duration = Duration::from_millis(150);

/// In-place unlink budget for single container removals (`--rm` teardown and
/// `Msg::Remove`) before moving any remaining directory tree into `.trash`
/// (#1113). Empty and small containers finish in place with zero `.trash`
/// syscalls.
pub const CONTAINER_INLINE_BUDGET: Duration = Duration::from_millis(50);

/// Linux `<linux/fs.h>` `RENAME_NOREPLACE` for `renameat2(2)`.
const RENAME_NOREPLACE: libc::c_uint = 1;

static TRASH_SEQ: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// Active `(pid, trash_dir)` for the single background `kiri-trash` child
    /// owned by this single-threaded agent process.
    static REAPER: RefCell<Option<(libc::pid_t, PathBuf)>> = const { RefCell::new(None) };
}

/// Deepest directories kept open in the active sliding window.
const KEEP_OPEN: usize = 48;
/// Ancestor anchors retained above the window for `..`-free re-open.
const ANCHORS: usize = 24;
const SUB_ANCHORS: usize = 16;
/// Maximum passes when concurrent writers add entries during removal.
const PASSES: usize = 4;
/// Maximum entries visited in a single pass.
const PASS_ENTRIES: u64 = 1 << 26;

type MountId = (libc::dev_t, Option<u64>);

struct Dir {
    dir: *mut libc::DIR,
}

impl Dir {
    fn open(fd: OwnedFd) -> io::Result<Dir> {
        let raw = fd.into_raw_fd();
        // SAFETY: `raw` is an owned directory descriptor; on success `fdopendir` takes ownership.
        let dir = unsafe { libc::fdopendir(raw) };
        if dir.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so `raw` is still ours to close.
            unsafe { libc::close(raw) };
            return Err(e);
        }
        Ok(Dir { dir })
    }

    fn fd(&self) -> RawFd {
        // SAFETY: `self.dir` is a live `DIR` stream.
        unsafe { libc::dirfd(self.dir) }
    }

    fn next(&mut self) -> io::Result<Option<(CString, u8)>> {
        loop {
            // SAFETY: `errno` is thread-local; `readdir` reads a valid open stream.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: `self.dir` is valid; entry buffer lives until next `readdir`/`closedir`.
            let e = unsafe { libc::readdir(self.dir) };
            if e.is_null() {
                let err = io::Error::last_os_error();
                return if err.raw_os_error().unwrap_or(0) == 0 {
                    Ok(None)
                } else {
                    Err(err)
                };
            }
            // SAFETY: `d_name` is NUL-terminated.
            let (name, kind) = unsafe { (CStr::from_ptr((*e).d_name.as_ptr()), (*e).d_type) };
            if name == c"." || name == c".." {
                continue;
            }
            return Ok(Some((name.to_owned(), kind)));
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        // SAFETY: owned stream closed once.
        unsafe { libc::closedir(self.dir) };
    }
}

fn check(ret: libc::c_int) -> io::Result<()> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open_at_raw(dir: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: valid `dir` fd and NUL-terminated `name`.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC) };
    check(fd)?;
    // SAFETY: fresh descriptor owned solely by us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    // SAFETY: zeroed `stat` is valid; `fstat` fills it for a valid `fd`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(st)
}

fn fstatat_nofollow(dir: RawFd, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: zeroed `stat` is valid; `AT_SYMLINK_NOFOLLOW` never follows symlinks.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) })?;
    Ok(st)
}

/// Mount ID of `fd` from `statx(STATX_MNT_ID)` (Linux 5.8+); `None` if unsupported.
fn mount_id_fd(fd: RawFd) -> Option<u64> {
    // SAFETY: `statx` is plain data; `AT_EMPTY_PATH` queries `fd` itself.
    unsafe {
        let mut stx: libc::statx = std::mem::zeroed();
        let ret = libc::syscall(
            libc::SYS_statx,
            libc::c_long::from(fd),
            c"".as_ptr(),
            libc::c_long::from(libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW),
            libc::c_long::from(libc::STATX_MNT_ID),
            &mut stx as *mut libc::statx,
        );
        (ret == 0 && stx.stx_mask & libc::STATX_MNT_ID != 0).then_some(stx.stx_mnt_id)
    }
}

/// Mount ID of `(dir, name)` without following symlinks (`statx` on Linux 5.8+).
fn mount_id_at(dir: RawFd, name: &CStr) -> Option<u64> {
    // SAFETY: `statx` is plain data; `AT_SYMLINK_NOFOLLOW` inspects `name` itself.
    unsafe {
        let mut stx: libc::statx = std::mem::zeroed();
        let ret = libc::syscall(
            libc::SYS_statx,
            libc::c_long::from(dir),
            name.as_ptr(),
            libc::c_long::from(libc::AT_SYMLINK_NOFOLLOW),
            libc::c_long::from(libc::STATX_MNT_ID),
            &mut stx as *mut libc::statx,
        );
        (ret == 0 && stx.stx_mask & libc::STATX_MNT_ID != 0).then_some(stx.stx_mnt_id)
    }
}

fn mount_of(fd: RawFd) -> io::Result<(libc::stat, MountId)> {
    let st = fstat(fd)?;
    Ok((st, (st.st_dev, mount_id_fd(fd))))
}

fn same_mount(a: MountId, b: MountId) -> bool {
    a.0 == b.0 && !matches!((a.1, b.1), (Some(x), Some(y)) if x != y)
}

fn mount_err(name: &CStr) -> io::Error {
    io::Error::other(format!(
        "{} is on another mount inside the tree",
        name.to_string_lossy()
    ))
}

fn fchmod_dir(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is an open directory descriptor (`O_DIRECTORY | O_NOFOLLOW`), never a symlink.
    check(unsafe { libc::fchmod(fd, 0o700) })
}

fn unlink_raw(dir: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    // SAFETY: valid directory descriptor and single NUL-terminated component.
    check(unsafe { libc::unlinkat(dir, name.as_ptr(), flags) })
}

/// Unlinks `name` inside open tree directory `cur_fd`, retrying once after
/// `fchmod(cur_fd, 0o700)` if `cur_fd` was read-only (`EACCES`).
fn unlink_in_tree(cur_fd: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    match unlink_raw(cur_fd, name, flags) {
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            fchmod_dir(cur_fd)?;
            unlink_raw(cur_fd, name, flags)
        }
        r => r,
    }
}

fn is_dir_in_tree(cur_fd: RawFd, name: &CStr) -> io::Result<bool> {
    let st = match fstatat_nofollow(cur_fd, name) {
        Ok(st) => st,
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            fchmod_dir(cur_fd)?;
            fstatat_nofollow(cur_fd, name)?
        }
        Err(e) => return Err(e),
    };
    Ok(st.st_mode & libc::S_IFMT == libc::S_IFDIR)
}

/// Opens child directory `name` under `dir` without following symlinks and
/// verifies it resides on `expected_mnt`. On `EACCES` (e.g. a `0000` directory,
/// or `dir` inside the tree with mode `0400`), confirms `S_IFDIR` via
/// `fstatat(..., AT_SYMLINK_NOFOLLOW)` and same-mount BEFORE calling
/// `fchmodat(dir, name, 0o700, 0)` and retrying once.
fn open_dir_checked(
    dir: RawFd,
    name: &CStr,
    expected_mnt: MountId,
    dir_in_tree: bool,
) -> io::Result<(OwnedFd, libc::stat)> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let fd = match open_at_raw(dir, name, flags) {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            if dir_in_tree {
                let _ = fchmod_dir(dir);
            }
            let st = fstatat_nofollow(dir, name)?;
            if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }
            if !same_mount((st.st_dev, mount_id_at(dir, name)), expected_mnt) {
                return Err(mount_err(name));
            }
            // SAFETY: confirmed `S_IFDIR` via `AT_SYMLINK_NOFOLLOW` on `expected_mnt` (never a symlink).
            check(unsafe { libc::fchmodat(dir, name.as_ptr(), 0o700, 0) })?;
            open_at_raw(dir, name, flags)?
        }
        Err(e) => return Err(e),
    };
    let (st, mnt) = mount_of(fd.as_raw_fd())?;
    if !same_mount(mnt, expected_mnt) {
        return Err(mount_err(name));
    }
    Ok((fd, st))
}

/// Removes `path` (a file, symlink, or directory tree of any depth). Returns
/// `NotFound` if `path` does not exist.
pub fn remove_tree(path: &Path) -> io::Result<()> {
    let done = remove_tree_until(path, None)?;
    debug_assert!(done);
    Ok(())
}

/// Removes `path` up to `deadline`. Returns `Ok(true)` when `path` is completely
/// removed, or `Ok(false)` when `deadline` expired first (with all open
/// descriptors closed cleanly so a background reaper can take over).
pub fn remove_tree_until(path: &Path, deadline: Option<Instant>) -> io::Result<bool> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Ok(false);
    }
    let (parent, parent_mnt, name) = open_parent(path)?;

    match unlink_raw(parent.as_raw_fd(), &name, libc::AT_REMOVEDIR) {
        Ok(()) => return Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
            unlink_raw(parent.as_raw_fd(), &name, 0)?;
            return Ok(true);
        }
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST)) => {}
        Err(e) => return Err(e),
    }

    for _ in 0..PASSES {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(false);
        }
        let (top, _) = open_dir_checked(parent.as_raw_fd(), &name, parent_mnt, false)?;
        let mut removed = 0u64;
        match empty(Dir::open(top)?, parent_mnt, &mut removed, deadline) {
            Ok(false) => return Ok(false),
            Ok(true) => match unlink_raw(parent.as_raw_fd(), &name, libc::AT_REMOVEDIR) {
                Ok(()) => return Ok(true),
                Err(e)
                    if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST))
                        && removed > 0 =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            },
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other(format!(
        "{} kept getting new entries while it was removed",
        path.display()
    )))
}

fn open_parent(path: &Path) -> io::Result<(OwnedFd, MountId, CString)> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot remove {}", path.display()),
        )
    })?;
    let name =
        CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let parent = open_at_raw(libc::AT_FDCWD, &parent, libc::O_PATH | libc::O_DIRECTORY)?;
    let (_, parent_mnt) = mount_of(parent.as_raw_fd())?;
    Ok((parent, parent_mnt, name))
}

/// Best-effort removal for `layers::retain`, ignoring `NotFound` and logging
/// unexpected errors.
pub fn remove_entry(path: &Path) {
    if let Err(e) = remove_tree(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        eprintln!("kiri-init: remove {}: {e}", path.display());
    }
}

/// Alias of [`remove_tree`] for callers that name it `remove_all`.
pub fn remove_all(path: &Path) -> io::Result<()> {
    remove_tree(path)
}

/// Free-space threshold (`2 GiB`) below which layer and archive unpackers
/// synchronously drain pending `.trash/reap-*` trees before allocating blocks.
pub const LOW_SPACE_TRASH_THRESHOLD: u64 = 2 << 30;

/// Resolves `<data_root>/.trash` for a store directory such as
/// `/var/lib/kiri/layers` or `/var/lib/kiri/containers`. Only activates when
/// `<data_root>` is `/var/lib/kiri` or already contains a `.trash` directory.
pub fn trash_for_store(store_dir: &Path) -> Option<PathBuf> {
    let root = store_dir.parent()?;
    let trash = root.join(".trash");
    (root == Path::new(super::DATA) || trash.is_dir()).then_some(trash)
}

/// Resolves `<data_root>/.trash` for a store member path such as
/// `/var/lib/kiri/containers/<id>`, `/var/lib/kiri/volumes/<name>`, or
/// `/var/lib/kiri/layers/<hex>`. Only activates when `<data_root>` is
/// `/var/lib/kiri` or already contains a `.trash` directory, so isolated unit
/// tests under `/tmp` without `.trash` continue using synchronous removal.
fn trash_for_member(path: &Path) -> Option<PathBuf> {
    trash_for_store(path.parent()?)
}

/// Removes a named or anonymous volume directory (`volumes/<name>`): stages it
/// into `<data_root>/.trash` up front so immediate recreation of a volume with
/// the same name never collides, sweeps inline for [`INLINE_TRASH_BUDGET`], and
/// hands any remainder to `kiri-trash` (#1113).
pub fn remove_volume_dir(path: &Path) {
    let res = match trash_for_member(path) {
        Some(trash) => remove_via_trash(path, &trash, INLINE_TRASH_BUDGET),
        None => remove_tree(path),
    };
    if let Err(e) = res
        && e.kind() != io::ErrorKind::NotFound
    {
        eprintln!("kiri-init: remove {}: {e}", path.display());
    }
}

/// Removes a container directory or unpacked layer directory in place up to
/// `deadline`, moving any remaining subtree into `<data_root>/.trash` for
/// background reaping only when `deadline` expires (#1113). Fast `--rm`
/// containers finish in place with zero `.trash` syscalls; batch `Retain` and
/// `RetainLayers` passes share one `deadline` across the whole pass.
pub fn remove_member_until(path: &Path, deadline: Instant) {
    let res = remove_in_place_or_trash_until(path, deadline);
    if let Err(e) = res
        && e.kind() != io::ErrorKind::NotFound
    {
        eprintln!("kiri-init: remove {}: {e}", path.display());
    }
}

fn remove_in_place_or_trash_until(path: &Path, deadline: Instant) -> io::Result<()> {
    match remove_tree_until(path, Some(deadline)) {
        Ok(true) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(false) => {
            let Some(trash_dir) = trash_for_member(path) else {
                return remove_tree(path);
            };
            if ensure_trash_dir(&trash_dir).is_err() {
                return remove_tree(path);
            }
            let (parent, parent_mnt, name) = open_parent(path)?;
            let st = match fstatat_nofollow(parent.as_raw_fd(), &name) {
                Ok(st) => st,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            };
            if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
                return unlink_raw(parent.as_raw_fd(), &name, 0);
            }
            match stage_dir_with_prefix(parent.as_raw_fd(), parent_mnt, &name, &trash_dir, "reap-") {
                Ok(_) => ensure_trash_reaper(&trash_dir),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(_) => remove_tree(path),
            }
        }
        Err(e) => Err(e),
    }
}

/// Atomically moves `path` into `trash_dir`, sweeps it inline for up to
/// `budget`, and hands any remainder to the single background `kiri-trash`
/// reaper process (#1113). Returns `NotFound` if `path` does not exist.
pub fn remove_via_trash(path: &Path, trash_dir: &Path, budget: Duration) -> io::Result<()> {
    remove_via_trash_until(path, trash_dir, Instant::now() + budget)
}

/// Like [`remove_via_trash`], bounded by an explicit `deadline`.
pub fn remove_via_trash_until(path: &Path, trash_dir: &Path, deadline: Instant) -> io::Result<()> {
    if ensure_trash_dir(trash_dir).is_err() {
        return remove_tree(path);
    }
    let (parent, parent_mnt, name) = open_parent(path)?;
    let st = fstatat_nofollow(parent.as_raw_fd(), &name)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return unlink_raw(parent.as_raw_fd(), &name, 0);
    }

    let staged = match stage_dir_into_trash(parent.as_raw_fd(), parent_mnt, &name, trash_dir) {
        Ok(staged) => staged,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
        // Cross-mount synthetic setups (`EXDEV`) or a submount (`EBUSY`) fall
        // back to `remove_tree`, which enforces `same_mount` and refuses mounts.
        Err(_) => return remove_tree(path),
    };

    match remove_tree_until(&staged.inline_path, Some(deadline)) {
        Ok(true) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(false) => {
            if let Err(e) = fs::rename(&staged.inline_path, &staged.reap_path)
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(e);
            }
            ensure_trash_reaper(trash_dir)?;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

struct StagedEntry {
    inline_path: PathBuf,
    reap_path: PathBuf,
}

fn ensure_trash_dir(trash_dir: &Path) -> io::Result<()> {
    if !trash_dir.is_dir() {
        fs::create_dir_all(trash_dir)?;
        let _ = fs::set_permissions(trash_dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn unique_trash_token() -> String {
    let seq = TRASH_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{:x}-{seq}", std::process::id(), super::sys::boottime_ns())
}

fn rename_noreplace(
    old_dir: RawFd,
    old_name: &CStr,
    new_dir: RawFd,
    new_name: &CStr,
) -> io::Result<()> {
    // SAFETY: valid directory descriptors and single-component NUL-terminated names.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::c_long::from(old_dir),
            old_name.as_ptr(),
            libc::c_long::from(new_dir),
            new_name.as_ptr(),
            libc::c_long::from(RENAME_NOREPLACE),
        )
    };
    if ret == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) {
        if fstatat_nofollow(new_dir, new_name).is_ok() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        // SAFETY: fallback on kernels/filesystems without `RENAME_NOREPLACE`.
        return check(unsafe {
            libc::renameat(old_dir, old_name.as_ptr(), new_dir, new_name.as_ptr())
        });
    }
    Err(err)
}

fn stage_dir_into_trash(
    parent_fd: RawFd,
    parent_mnt: MountId,
    name: &CStr,
    trash_dir: &Path,
) -> io::Result<StagedEntry> {
    let token = stage_dir_with_prefix(parent_fd, parent_mnt, name, trash_dir, ".inline-")?;
    Ok(StagedEntry {
        inline_path: trash_dir.join(format!(".inline-{token}")),
        reap_path: trash_dir.join(format!("reap-{token}")),
    })
}

fn stage_dir_with_prefix(
    parent_fd: RawFd,
    parent_mnt: MountId,
    name: &CStr,
    trash_dir: &Path,
    prefix: &str,
) -> io::Result<String> {
    let trash_c = CString::new(trash_dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let trash_fd = open_at_raw(
        libc::AT_FDCWD,
        &trash_c,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    let (_, trash_mnt) = mount_of(trash_fd.as_raw_fd())?;
    if !same_mount(parent_mnt, trash_mnt) {
        return Err(io::Error::from_raw_os_error(libc::EXDEV));
    }

    for _ in 0..16 {
        let token = unique_trash_token();
        let target_name = format!("{prefix}{token}");
        let target_c = CString::new(target_name.as_str()).expect("ASCII token");
        match rename_noreplace(parent_fd, name, trash_fd.as_raw_fd(), &target_c) {
            Ok(()) => return Ok(token),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
                // Moving a `0000` / `0500` directory to a different parent updates
                // its `..` entry, which requires write permission without
                // `CAP_DAC_OVERRIDE`. Confirm `S_IFDIR` and `same_mount` without
                // following symlinks before granting `0o700`.
                let st = fstatat_nofollow(parent_fd, name)?;
                if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
                    return Err(e);
                }
                if !same_mount((st.st_dev, mount_id_at(parent_fd, name)), parent_mnt) {
                    return Err(mount_err(name));
                }
                // SAFETY: confirmed non-symlink directory on `parent_mnt`.
                check(unsafe { libc::fchmodat(parent_fd, name.as_ptr(), 0o700, 0) })?;
                rename_noreplace(parent_fd, name, trash_fd.as_raw_fd(), &target_c)?;
                return Ok(token);
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free staging name in .trash",
    ))
}

/// Promotes any interrupted `.inline-*` entries left in `trash_dir` by a
/// previous boot or stopped agent to `reap-*`, and starts the background reaper
/// without blocking startup if any `reap-*` entries exist (#1113).
pub fn init_trash(trash_dir: &Path) {
    if ensure_trash_dir(trash_dir).is_err() {
        return;
    }
    promote_inline_entries(trash_dir);
    if has_reap_entries(trash_dir) {
        let _ = ensure_trash_reaper(trash_dir);
    }
}

fn promote_inline_entries(trash_dir: &Path) {
    let Ok(entries) = fs::read_dir(trash_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(rest) = s.strip_prefix(".inline-") {
            let _ = fs::rename(entry.path(), trash_dir.join(format!("reap-{rest}")));
        }
    }
}

fn has_reap_entries(trash_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(trash_dir) else {
        return false;
    };
    entries
        .flatten()
        .any(|e| e.file_name().to_str().is_some_and(|s| s.starts_with("reap-")))
}

/// Called from `agent::reap` whenever `waitpid` reaps `pid`. If `pid` was the
/// active `kiri-trash` worker and new `reap-*` entries landed right before it
/// exited, spawns one fresh worker to finish them.
pub fn exited(pid: libc::pid_t) {
    let finished_dir = REAPER.with(|slot| {
        let mut guard = slot.borrow_mut();
        if guard.as_ref().is_some_and(|(p, _)| *p == pid) {
            guard.take().map(|(_, dir)| dir)
        } else {
            None
        }
    });
    if let Some(trash_dir) = finished_dir
        && has_reap_entries(&trash_dir)
    {
        let _ = ensure_trash_reaper(&trash_dir);
    }
}

/// Terminates and reaps any active `kiri-trash` worker so open directory
/// descriptors inside `/var/lib/kiri/.trash` are released immediately before
/// unmount on shutdown (#1113). Leftover `reap-*` entries are swept in the
/// background on the next boot via [`init_trash`].
pub fn stop_trash_reaper() {
    let active = REAPER.with(|slot| slot.borrow_mut().take());
    let Some((pid, _)) = active else { return };
    if try_reap_pid(pid) {
        return;
    }
    // SAFETY: signalling our own unreaped `kiri-trash` child process.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    for _ in 0..50 {
        if try_reap_pid(pid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // SAFETY: escalating to SIGKILL on our own unreaped child and reaping it.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    loop {
        let mut status = 0;
        // SAFETY: blocking wait on our own child until its descriptors close.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            break;
        }
        if r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }
    }
}

/// Stops any active `kiri-trash` worker and synchronously empties `trash_dir`
/// so `Msg::TrimDisk` (`FITRIM`) reclaims every deleted block (#1113).
pub fn drain_trash(trash_dir: &Path) {
    stop_trash_reaper();
    if !trash_dir.is_dir() {
        return;
    }
    promote_inline_entries(trash_dir);
    reap_trash_loop(trash_dir);
}

/// Whether `e` or any nested `io::Error` / `Error::source()` is `ENOSPC` (`os error 28`).
pub fn is_enospc(e: &io::Error) -> bool {
    use std::error::Error as StdError;
    if e.raw_os_error() == Some(libc::ENOSPC) || e.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    let mut cur: Option<&(dyn StdError + 'static)> = e
        .get_ref()
        .map(|r| r as &(dyn StdError + 'static))
        .or_else(|| e.source());
    while let Some(src) = cur {
        if let Some(ioe) = src.downcast_ref::<io::Error>() {
            if ioe.raw_os_error() == Some(libc::ENOSPC)
                || ioe.kind() == io::ErrorKind::StorageFull
            {
                return true;
            }
            if let Some(inner) = ioe.get_ref() {
                cur = Some(inner);
                continue;
            }
        }
        cur = src.source();
    }
    false
}

/// Available unprivileged bytes on `path`'s filesystem from `statvfs(2)`.
fn avail_bytes_on(path: &Path) -> Option<u64> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `st` is plain zero-initialised data; `c` is a valid C string.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `statvfs` populates `st`.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let unit = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
    Some((st.f_bavail as u64).saturating_mul(unit))
}

#[cfg(test)]
pub fn avail_bytes_on_for_test(path: &Path) -> Option<u64> {
    avail_bytes_on(path)
}

/// Stops `REAPER` only when it is a direct child of the current process (the
/// main `kiri-init` agent). In a forked `copy` child `waitpid` returns `ECHILD`,
/// so we clear the inherited thread-local slot without signalling the parent's
/// `kiri-trash` worker and cooperate with it on draining `reap-*` trees.
fn stop_trash_reaper_if_owned() -> bool {
    let owned = REAPER.with(|slot| {
        let mut guard = slot.borrow_mut();
        let Some((pid, _)) = *guard else { return false };
        let mut status = 0;
        // SAFETY: non-blocking waitpid probes whether `pid` is our direct child.
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid || (r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)) {
            *guard = None;
            false
        } else {
            true
        }
    });
    if owned {
        stop_trash_reaper();
    }
    owned
}

/// Synchronously drains pending `.trash/reap-*` entries for `store_dir` (e.g.
/// `/var/lib/kiri/layers`) when `force` is true (an `ENOSPC` retry) or when
/// free disk space on `store_dir` is below `min_avail_bytes` (`#1129` follow-up).
/// Returns `true` if any pending trash was drained. Fast-paths in a single
/// `readdir` when `.trash` is absent or empty.
pub fn drain_trash_for_space(store_dir: &Path, min_avail_bytes: u64, force: bool) -> bool {
    let Some(trash_dir) = trash_for_store(store_dir) else {
        return false;
    };
    if !has_reap_entries(&trash_dir) {
        return false;
    }
    if !force && avail_bytes_on(store_dir).is_some_and(|avail| avail >= min_avail_bytes) {
        return false;
    }
    if stop_trash_reaper_if_owned() {
        promote_inline_entries(&trash_dir);
    }
    reap_trash_loop(&trash_dir);
    true
}

#[cfg(test)]
fn active_reaper_pid() -> Option<libc::pid_t> {
    REAPER.with(|slot| slot.borrow().as_ref().map(|(pid, _)| *pid))
}

fn try_reap_pid(pid: libc::pid_t) -> bool {
    let mut status = 0;
    // SAFETY: non-blocking waitpid on a specific child pid.
    let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    r == pid || (r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
}

fn ensure_trash_reaper(trash_dir: &Path) -> io::Result<()> {
    let already_running = REAPER.with(|slot| {
        let mut guard = slot.borrow_mut();
        if let Some((pid, _)) = *guard {
            if !try_reap_pid(pid) {
                return true;
            }
            *guard = None;
        }
        false
    });
    if already_running {
        return Ok(());
    }
    let pid = spawn_trash_reaper(trash_dir)?;
    REAPER.with(|slot| {
        *slot.borrow_mut() = Some((pid, trash_dir.to_path_buf()));
    });
    Ok(())
}

fn spawn_trash_reaper(trash_dir: &Path) -> io::Result<libc::pid_t> {
    let (ready_r, ready_w) = super::sys::pipe()?;
    let ranges = super::sys::close_ranges(&[ready_w.as_raw_fd()]);
    // SAFETY: `kiri-init` is single-threaded; the child resets cwd, signal mask
    // and handlers, closes every inherited descriptor >= 3 before signalling
    // readiness, sweeps `reap-*` entries in `trash_dir`, and exits via `_exit`.
    match unsafe { libc::fork() } {
        0 => {
            drop(ready_r);
            // SAFETY: async-signal-safe setup in the single-threaded forked child.
            unsafe {
                libc::chdir(c"/".as_ptr());
                let mut dfl: libc::sigaction = std::mem::zeroed();
                dfl.sa_sigaction = libc::SIG_DFL;
                libc::sigemptyset(&mut dfl.sa_mask);
                for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGPIPE] {
                    libc::sigaction(sig, &dfl, std::ptr::null_mut());
                }
                let mut empty_mask: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty_mask);
                libc::sigprocmask(libc::SIG_SETMASK, &empty_mask, std::ptr::null_mut());
                libc::prctl(libc::PR_SET_NAME, c"kiri-trash".as_ptr());
            }
            let ok = close_trash_worker_fds(&ranges);
            let byte = [if ok { b'1' } else { b'0' }];
            // SAFETY: writing one readiness byte to our owned pipe before closing it.
            unsafe {
                libc::write(ready_w.as_raw_fd(), byte.as_ptr().cast(), 1);
            }
            drop(ready_w);
            if !ok {
                // SAFETY: immediate child exit without running parent destructors.
                unsafe { libc::_exit(1) };
            }
            reap_trash_loop(trash_dir);
            // SAFETY: immediate child exit without running parent destructors.
            unsafe { libc::_exit(0) }
        }
        pid if pid < 0 => Err(io::Error::last_os_error()),
        pid => {
            drop(ready_w);
            let mut b = [0u8; 1];
            let n = loop {
                // SAFETY: reading one byte into a stack buffer from our pipe.
                let n = unsafe { libc::read(ready_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
                if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break n;
            };
            if n != 1 || b[0] != b'1' {
                // SAFETY: killing and reaping our failed child.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, std::ptr::null_mut(), 0);
                }
                return Err(io::Error::other(
                    "kiri-trash worker could not close inherited descriptors",
                ));
            }
            Ok(pid)
        }
    }
}

fn close_trash_worker_fds(ranges: &[(libc::c_uint, libc::c_uint)]) -> bool {
    for &(first, last) in ranges {
        // SAFETY: closing unused inherited descriptors in the forked worker.
        if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0) } == 0 {
            continue;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
            return false;
        }
        let high = fs::read_dir("/proc/self/fd")
            .ok()
            .and_then(|list| {
                list.flatten()
                    .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<libc::c_uint>().ok()))
                    .max()
            })
            .or_else(|| {
                // SAFETY: sysconf takes no pointers.
                let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
                (max > 0).then_some((max.min(1 << 20) as libc::c_uint).saturating_sub(1))
            });
        let Some(high) = high else { return false };
        for fd in first..=last.min(high) {
            // SAFETY: closing individual unused descriptors on pre-5.9 kernels.
            unsafe { libc::close(fd as RawFd) };
        }
    }
    true
}

fn reap_trash_loop(trash_dir: &Path) {
    let mut failed: HashSet<OsString> = HashSet::new();
    loop {
        let Ok(entries) = fs::read_dir(trash_dir) else {
            return;
        };
        let mut batch = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            if failed.contains(&name) {
                continue;
            }
            if name.to_str().is_some_and(|s| s.starts_with("reap-")) {
                batch.push((name, entry.path()));
            }
        }
        if batch.is_empty() {
            return;
        }
        for (name, path) in batch {
            if let Err(e) = remove_tree(&path)
                && e.kind() != io::ErrorKind::NotFound
            {
                eprintln!("kiri-init: trash {}: {e}", path.display());
                if let Some(rest) = name.to_str().and_then(|s| s.strip_prefix("reap-")) {
                    let _ = fs::rename(&path, trash_dir.join(format!(".failed-{rest}")));
                }
                failed.insert(name);
            }
        }
    }
}

fn empty(
    top: Dir,
    root_mnt: MountId,
    removed: &mut u64,
    deadline: Option<Instant>,
) -> io::Result<bool> {
    let mut open: VecDeque<(usize, Dir)> = VecDeque::new();
    let mut names: Vec<CString> = Vec::new();
    let mut inos: Vec<libc::ino_t> = Vec::new();
    let mut anchors: Vec<(usize, OwnedFd)> = vec![(0, dup(top.fd())?)];
    let mut spacing = KEEP_OPEN;
    open.push_back((0, top));

    loop {
        let (depth, cur) = open.back_mut().expect("at least one open directory");
        let depth = *depth;
        match cur.next()? {
            Some((name, kind)) => {
                *removed += 1;
                if *removed > PASS_ENTRIES {
                    return Err(io::Error::other(
                        "the tree keeps getting new entries while it is removed",
                    ));
                }
                if (*removed & 31) == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                    return Ok(false);
                }
                let fd = cur.fd();
                let is_dir = match kind {
                    libc::DT_DIR => true,
                    libc::DT_UNKNOWN => match is_dir_in_tree(fd, &name) {
                        Ok(d) => d,
                        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                        Err(e) => return Err(e),
                    },
                    _ => false,
                };
                if !is_dir {
                    match unlink_in_tree(fd, &name, 0) {
                        Ok(()) => continue,
                        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                        Err(e) if e.raw_os_error() == Some(libc::EISDIR) => {}
                        Err(e) => return Err(e),
                    }
                }
                match unlink_in_tree(fd, &name, libc::AT_REMOVEDIR) {
                    Ok(()) => continue,
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                    Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                        match unlink_in_tree(fd, &name, 0) {
                            Ok(()) => continue,
                            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST)) => {}
                    Err(e) => return Err(e),
                }
                let (sub, st) = match open_dir_checked(fd, &name, root_mnt, true) {
                    Ok(v) => v,
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                    Err(e) => return Err(e),
                };
                names.truncate(depth);
                inos.truncate(depth);
                names.push(name);
                inos.push(st.st_ino);
                open.push_back((depth + 1, Dir::open(sub)?));
                if open.len() > KEEP_OPEN {
                    let (d, gone) = open.pop_front().expect("more than KEEP_OPEN");
                    if d > 0 && d % spacing == 0 && anchors.last().is_none_or(|(a, _)| *a < d) {
                        anchors.push((d, dup(gone.fd())?));
                        if anchors.len() > ANCHORS + SUB_ANCHORS {
                            spacing *= 2;
                            anchors.retain(|(a, _)| *a % spacing == 0);
                        }
                    }
                }
            }
            None => {
                let (d, done) = open.pop_back().expect("at least one open directory");
                if d == 0 {
                    return Ok(true);
                }
                drop(done);
                anchors.retain(|(a, _)| *a < d);
                if open.is_empty() {
                    let (a, from) = anchors.last().expect("root anchor stays at 0");
                    let (a, mut fd) = (
                        *a,
                        open_at_raw(from.as_raw_fd(), c".", libc::O_RDONLY | libc::O_DIRECTORY)?,
                    );
                    let sub = ((d - a) / (SUB_ANCHORS + 1)).max(KEEP_OPEN);
                    let mut refill: VecDeque<(usize, OwnedFd)> = VecDeque::new();
                    for k in a + 1..d {
                        if (k - 1 - a) % sub == 0
                            && k - 1 > a
                            && anchors.len() < ANCHORS + SUB_ANCHORS
                        {
                            anchors.push((k - 1, dup(fd.as_raw_fd())?));
                        }
                        refill.push_back((k - 1, fd));
                        if refill.len() > KEEP_OPEN - 1 {
                            refill.pop_front();
                        }
                        let parent = refill.back().expect("just pushed").1.as_raw_fd();
                        let (next_fd, st) =
                            open_dir_checked(parent, &names[k - 1], root_mnt, true)?;
                        if st.st_ino != inos[k - 1] {
                            return Err(io::Error::other("the tree changed while it was removed"));
                        }
                        fd = next_fd;
                    }
                    refill.push_back((d - 1, fd));
                    for (k, fd) in refill {
                        open.push_back((k, Dir::open(fd)?));
                    }
                }
                let (up_depth, up) = open.back().expect("parent directory is open");
                debug_assert_eq!(*up_depth, d - 1);
                unlink_in_tree(up.fd(), &names[d - 1], libc::AT_REMOVEDIR)?;
                names.truncate(d - 1);
                inos.truncate(d - 1);
            }
        }
    }
}

fn dup(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fd` is a live open directory descriptor.
    let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    check(n)?;
    // SAFETY: fresh duplicated descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(n) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-rmtree-{tag}-{}", std::process::id()));
        if d.exists() {
            let _ = remove_tree(&d);
        }
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn deep(root: &Path, depth: usize, every: usize) {
        let mut fd = open_at_raw(
            libc::AT_FDCWD,
            &CString::new(root.as_os_str().as_bytes()).unwrap(),
            libc::O_RDONLY | libc::O_DIRECTORY,
        )
        .unwrap();
        for i in 0..depth {
            // SAFETY: confined `*at` calls under owned descriptor.
            unsafe {
                assert_eq!(libc::mkdirat(fd.as_raw_fd(), c"d".as_ptr(), 0o755), 0);
                if every > 0 && i % every == 0 {
                    let f = libc::openat(
                        fd.as_raw_fd(),
                        c"f".as_ptr(),
                        libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                        0o644,
                    );
                    libc::close(f);
                    libc::symlinkat(c"/".as_ptr(), fd.as_raw_fd(), c"l".as_ptr());
                }
            }
            fd = open_at_raw(fd.as_raw_fd(), c"d", libc::O_RDONLY | libc::O_DIRECTORY).unwrap();
        }
    }

    #[test]
    fn removes_files_wide_dirs_and_never_follows_symlinks() {
        let d = scratch("plain");
        let (t, keep) = (d.join("t"), d.join("keep"));
        fs::create_dir_all(t.join("a/b/c")).unwrap();
        fs::create_dir_all(&keep).unwrap();
        fs::write(keep.join("k"), "k").unwrap();
        fs::set_permissions(&keep, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(t.join("a/f"), "f").unwrap();
        fs::write(t.join("a/b/c/g"), "g").unwrap();
        symlink(&keep, t.join("a/b/to_keep")).unwrap();
        symlink(keep.join("k"), t.join("a/b/c/to_keep_file")).unwrap();
        for i in 0..300 {
            fs::create_dir_all(t.join(format!("wide/{i}/x"))).unwrap();
        }
        remove_tree(&t).unwrap();
        assert!(!t.exists());
        assert_eq!(fs::read_to_string(keep.join("k")).unwrap(), "k");
        symlink(&keep, d.join("top_link")).unwrap();
        remove_tree(&d.join("top_link")).unwrap();
        assert!(keep.join("k").exists());
        assert_eq!(
            remove_tree(&d.join("missing")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        remove_entry(&d.join("missing"));
        remove_tree(&d).unwrap();
    }

    #[test]
    fn removes_deep_tree_past_2000_levels_and_readonly_0500_0000_past_path_max() {
        let d = scratch("deep-ro");
        // 1. 2,500-level tree in-process on a small 256 KiB thread stack.
        let t1 = d.join("t1");
        fs::create_dir(&t1).unwrap();
        deep(&t1, 2_500, 113);
        let t1_clone = t1.clone();
        std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn(move || remove_tree(&t1_clone))
            .unwrap()
            .join()
            .unwrap()
            .unwrap();
        assert!(!t1.exists());

        // 2. Read-only `0500` and `0000` directories at depth 1,200 with 8-char
        // segment names (> 10,000 bytes total path, well past PATH_MAX = 4096),
        // plus symlinks to an external 0555 directory whose mode must not change!
        let outside = d.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), "intact").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o555)).unwrap();
        let outside_c = CString::new(outside.as_os_str().as_bytes()).unwrap();

        let t2 = d.join("t2");
        fs::create_dir(&t2).unwrap();
        let mut cur = open_at_raw(
            libc::AT_FDCWD,
            &CString::new(t2.as_os_str().as_bytes()).unwrap(),
            libc::O_RDONLY | libc::O_DIRECTORY,
        )
        .unwrap();
        for i in 0..1_200 {
            // SAFETY: confined `*at` calls on owned descriptors.
            unsafe {
                assert_eq!(
                    libc::mkdirat(cur.as_raw_fd(), c"sub_dir_".as_ptr(), 0o700),
                    0
                );
                if i % 50 == 0 {
                    let f = libc::openat(
                        cur.as_raw_fd(),
                        c"ro_file".as_ptr(),
                        libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                        0o400,
                    );
                    libc::close(f);
                    assert_eq!(
                        libc::symlinkat(outside_c.as_ptr(), cur.as_raw_fd(), c"sym_out".as_ptr()),
                        0
                    );
                }
            }
            let next = open_at_raw(
                cur.as_raw_fd(),
                c"sub_dir_",
                libc::O_RDONLY | libc::O_DIRECTORY,
            )
            .unwrap();
            let mode = if i % 2 == 0 { 0o000 } else { 0o500 };
            // SAFETY: valid owned directory fd; closed immediately when `cur` is replaced.
            assert_eq!(unsafe { libc::fchmod(cur.as_raw_fd(), mode) }, 0);
            cur = next;
        }
        // SAFETY: valid owned leaf directory fd.
        assert_eq!(unsafe { libc::fchmod(cur.as_raw_fd(), 0o000) }, 0);
        drop(cur);

        remove_tree(&t2).unwrap();
        assert!(!t2.exists());
        assert_eq!(
            fs::symlink_metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o555,
            "symlink target mode untouched"
        );
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            fs::read_to_string(outside.join("secret")).unwrap(),
            "intact"
        );
        remove_tree(&d).unwrap();
    }

    #[test]
    #[ignore]
    fn deep_removal_child() {
        let Some(dir) = std::env::var_os("KIRI_RMTREE_DEEP") else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        let r = std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn(move || remove_tree(&dir).map_err(|e| e.to_string()))
            .unwrap()
            .join()
            .unwrap();
        r.unwrap();
    }

    #[test]
    fn refuses_tmpfs_and_same_fs_bind_mounts_inside_tree() {
        // SAFETY: plain getter.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: needs root for mount checks");
            return;
        }
        let d = scratch("mounts");
        let m = d.join("t/a/m");
        fs::create_dir_all(&m).unwrap();
        let mc = CString::new(m.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid C strings.
        assert_eq!(
            unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    mc.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            },
            0
        );
        fs::write(m.join("kept"), "1").unwrap();
        assert!(remove_tree(&d.join("t")).is_err());
        assert!(m.join("kept").exists());
        // SAFETY: valid C path.
        unsafe { libc::umount2(mc.as_ptr(), libc::MNT_DETACH) };

        // Same-filesystem MS_BIND submount guarded by STATX_MNT_ID.
        let top_fd = open_at_raw(
            libc::AT_FDCWD,
            &CString::new(d.as_os_str().as_bytes()).unwrap(),
            libc::O_RDONLY | libc::O_DIRECTORY,
        )
        .unwrap();
        if mount_id_fd(top_fd.as_raw_fd()).is_some() {
            let bind_src = d.join("bind_src");
            fs::create_dir_all(&bind_src).unwrap();
            fs::write(bind_src.join("bind_kept"), "1").unwrap();
            fs::create_dir_all(&m).unwrap();
            let sc = CString::new(bind_src.as_os_str().as_bytes()).unwrap();
            // SAFETY: valid C strings.
            assert_eq!(
                unsafe {
                    libc::mount(
                        sc.as_ptr(),
                        mc.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )
                },
                0
            );
            assert!(remove_tree(&d.join("t")).is_err());
            assert!(
                bind_src.join("bind_kept").exists(),
                "same-fs bind mount must not be entered"
            );
            // SAFETY: valid C path.
            unsafe { libc::umount2(mc.as_ptr(), libc::MNT_DETACH) };
        }
        let _ = Duration::from_secs(1);
        let _ = Instant::now();
        remove_tree(&d).unwrap();
    }

    /// Regression test for #1113: verifies fast inline `.trash` removal within
    /// budget, zero-budget (`Duration::ZERO`) atomic staging + immediate
    /// same-name recreation + inherited-descriptor closure + `0000`-mode
    /// directory reaping + exit-race respawning, `stop_trash_reaper` clean
    /// termination (including non-busy `umount2(..., 0)` when root), and
    /// `init_trash` / `drain_trash` recovery.
    #[test]
    fn async_trash_stages_atomically_closes_fds_reaps_0000_and_stops_cleanly() {
        const WORKER_ENV: &str = "KIRI_RMTREE_TRASH_WORKER";
        if std::env::var_os(WORKER_ENV).is_none() {
            let module = module_path!();
            let rel = module.split_once("::").map_or(module, |(_, rest)| rest);
            let exact = format!("{rel}::async_trash_stages_atomically_closes_fds_reaps_0000_and_stops_cleanly");
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
                .env(WORKER_ENV, "1")
                .output()
                .expect("spawn single-threaded rmtree worker");
            assert!(
                out.status.success(),
                "rmtree trash worker failed:\n{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }

        let d = scratch("trash");
        let trash = d.join(".trash");
        let vols = d.join("volumes");
        fs::create_dir_all(&trash).unwrap();
        fs::set_permissions(&trash, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&vols).unwrap();

        // 1. Small tree within budget is removed synchronously inline: `.trash`
        // stays empty and no background `kiri-trash` child is forked.
        let small = vols.join("small");
        fs::create_dir_all(small.join("ro_dir")).unwrap();
        for i in 0..120 {
            fs::write(small.join(format!("f{i}")), "x").unwrap();
        }
        fs::write(small.join("ro_dir/inner"), "y").unwrap();
        fs::set_permissions(small.join("ro_dir"), fs::Permissions::from_mode(0o000)).unwrap();

        remove_via_trash(&small, &trash, Duration::from_secs(5)).unwrap();
        assert!(!small.exists(), "small volume removed");
        assert!(
            fs::read_dir(&trash).unwrap().next().is_none(),
            ".trash must be completely empty after inline sweep"
        );
        assert_eq!(active_reaper_pid(), None, "inline sweep must not fork kiri-trash");

        // 2. Zero-ms budget (`Duration::ZERO`): moves tree (including a `0000`
        // top-level and nested directory plus an external `0555` symlink target)
        // to `.trash` atomically, allows recreating the same volume name right
        // away, closes inherited pipes/fds in the child before returning, and
        // empties `.trash` asynchronously.
        let outside = d.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep"), "safe").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o555)).unwrap();

        let async_vol = vols.join("repro-vol");
        fs::create_dir_all(async_vol.join("sub_0000/leaf")).unwrap();
        for i in 0..300 {
            fs::write(async_vol.join(format!("item_{i}")), "data").unwrap();
        }
        fs::write(async_vol.join("sub_0000/leaf/item"), "nested").unwrap();
        symlink(&outside, async_vol.join("sym_out")).unwrap();
        fs::set_permissions(async_vol.join("sub_0000"), fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&async_vol, fs::Permissions::from_mode(0o000)).unwrap();

        let (leak_r, leak_w) = crate::linux::sys::pipe().unwrap();
        crate::linux::sys::set_nonblocking(leak_r.as_raw_fd()).unwrap();

        // Block SIGCHLD around fork as `sys::signal_fd` does, verifying
        // the child restores a clean signal mask and default handlers.
        let mut old_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            let mut block: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut block);
            libc::sigaddset(&mut block, libc::SIGCHLD);
            assert_eq!(libc::sigprocmask(libc::SIG_BLOCK, &block, &mut old_mask), 0);
        }

        remove_via_trash(&async_vol, &trash, Duration::ZERO).unwrap();

        unsafe {
            libc::sigprocmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
        }

        // Original path is already gone, so recreating the same volume name
        // succeeds immediately with zero collision.
        assert!(!async_vol.exists(), "original directory must vanish atomically");
        fs::create_dir_all(&async_vol).unwrap();
        fs::write(async_vol.join("recreated"), "fresh").unwrap();

        // Drop parent's write end of `leak_w`: if `kiri-trash` leaked fds >= 3,
        // `read(leak_r)` would return EAGAIN instead of immediate EOF (0).
        drop(leak_w);
        let mut probe = [0u8; 1];
        // SAFETY: reading into stack byte from owned non-blocking pipe read end.
        let got = unsafe { libc::read(leak_r.as_raw_fd(), probe.as_mut_ptr().cast(), 1) };
        assert_eq!(got, 0, "kiri-trash must close inherited fds >= 3 before returning");
        drop(leak_r);

        let reaper_pid = active_reaper_pid().expect("Duration::ZERO must spawn kiri-trash");
        let wait_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut status = 0;
            // SAFETY: polling our tracked reaper pid.
            let r = unsafe { libc::waitpid(reaper_pid, &mut status, libc::WNOHANG) };
            if r == reaper_pid {
                exited(reaper_pid);
                break;
            }
            assert!(Instant::now() < wait_deadline, "kiri-trash timed out emptying .trash");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            fs::read_dir(&trash).unwrap().next().is_none(),
            ".trash must be empty once kiri-trash exits"
        );
        assert_eq!(fs::read_to_string(async_vol.join("recreated")).unwrap(), "fresh");
        assert_eq!(
            fs::symlink_metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o555
        );
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(fs::read_to_string(outside.join("keep")).unwrap(), "safe");

        // 3. `stop_trash_reaper` terminates an active reaper cleanly, `init_trash`
        // promotes interrupted `.inline-*` entries and reaps them asynchronously,
        // and `drain_trash` empties `.trash` synchronously (for `TrimDisk`).
        let big = vols.join("stop-vol");
        for b in 0..40 {
            let sub = big.join(format!("b{b}"));
            fs::create_dir_all(&sub).unwrap();
            for f in 0..200 {
                fs::write(sub.join(format!("f{f}")), "z").unwrap();
            }
        }
        remove_via_trash(&big, &trash, Duration::ZERO).unwrap();
        let stop_pid = active_reaper_pid().expect("reaper spawned");
        stop_trash_reaper();
        assert_eq!(active_reaper_pid(), None, "reaper slot cleared");
        // SAFETY: `kill(pid, 0)` probes process existence after `waitpid`.
        assert_eq!(unsafe { libc::kill(stop_pid, 0) }, -1, "stopped reaper must be reaped");

        let leftover_inline = trash.join(".inline-boot-leftover");
        fs::create_dir_all(leftover_inline.join("sub")).unwrap();
        fs::write(leftover_inline.join("sub/file"), "boot").unwrap();
        init_trash(&trash);
        drain_trash(&trash);
        assert!(
            fs::read_dir(&trash).unwrap().next().is_none(),
            "drain_trash must leave .trash completely empty"
        );

        // 4. Container/layer `remove_member_until`: fast trees finish in place
        // with zero `.trash` entries or child fork, whereas expired-deadline
        // trees move straight to `.trash/reap-*` and reap asynchronously.
        let containers = d.join("containers");
        let c_fast = containers.join("fast-c");
        fs::create_dir_all(c_fast.join("upper")).unwrap();
        fs::create_dir_all(c_fast.join("work/work")).unwrap();
        fs::create_dir_all(c_fast.join("rootfs")).unwrap();
        fs::write(c_fast.join(".plain-upper"), "").unwrap();
        remove_member_until(&c_fast, Instant::now() + CONTAINER_INLINE_BUDGET);
        assert!(!c_fast.exists(), "fast container removed in place");
        assert_eq!(active_reaper_pid(), None, "in-place fast path must not fork");

        let c_slow = containers.join("slow-c");
        fs::create_dir_all(c_slow.join("upper/ro")).unwrap();
        for i in 0..100 {
            fs::write(c_slow.join(format!("upper/f{i}")), "c").unwrap();
        }
        fs::set_permissions(c_slow.join("upper/ro"), fs::Permissions::from_mode(0o000)).unwrap();
        remove_member_until(&c_slow, Instant::now());
        assert!(!c_slow.exists(), "expired-budget container moved to .trash atomically");
        assert!(active_reaper_pid().is_some(), "expired-budget container spawned kiri-trash");
        drain_trash(&trash);
        assert!(fs::read_dir(&trash).unwrap().next().is_none());

        // When root, also verify `stop_trash_reaper` releases open directory fds
        // on a mounted filesystem so `umount2(mnt, 0)` succeeds without `EBUSY`.
        if unsafe { libc::geteuid() } == 0 {
            let mnt = d.join("mnt");
            fs::create_dir_all(&mnt).unwrap();
            let mc = CString::new(mnt.as_os_str().as_bytes()).unwrap();
            // SAFETY: valid C strings for tmpfs mount.
            assert_eq!(
                unsafe {
                    libc::mount(c"tmpfs".as_ptr(), mc.as_ptr(), c"tmpfs".as_ptr(), 0, std::ptr::null())
                },
                0
            );
            let mnt_trash = mnt.join(".trash");
            let mnt_vol = mnt.join("volumes/busy");
            for b in 0..30 {
                let sub = mnt_vol.join(format!("d{b}"));
                fs::create_dir_all(&sub).unwrap();
                for f in 0..200 {
                    fs::write(sub.join(format!("f{f}")), "m").unwrap();
                }
            }
            remove_via_trash(&mnt_vol, &mnt_trash, Duration::ZERO).unwrap();
            stop_trash_reaper();
            // SAFETY: non-lazy `umount2(..., 0)` must succeed with zero `EBUSY`.
            assert_eq!(unsafe { libc::umount2(mc.as_ptr(), 0) }, 0, "umount2 failed with EBUSY");
        }

        remove_tree(&d).unwrap();
    }

    #[test]
    fn drain_trash_for_space_skips_ample_disk_and_drains_when_low_or_forced() {
        let d = scratch("drain-space");
        let trash = d.join(".trash");
        let layers = d.join("layers");
        fs::create_dir_all(&layers).unwrap();

        // No `.trash` yet: fast-path returns false.
        assert!(!drain_trash_for_space(&layers, u64::MAX, false));

        init_trash(&trash);
        assert!(!drain_trash_for_space(&layers, u64::MAX, false));

        // Stage a directory containing a `0000` subdirectory into `.trash/reap-*`.
        let pending = trash.join("reap-space-test");
        fs::create_dir_all(pending.join("locked")).unwrap();
        fs::write(pending.join("locked/payload"), vec![b'x'; 4096]).unwrap();
        fs::set_permissions(pending.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();

        // Ample free space (`min_avail_bytes = 1`, `force = false`) leaves background trash untouched.
        assert!(!drain_trash_for_space(&layers, 1, false));
        assert!(pending.exists(), "ample disk must not block synchronously on .trash");

        // Low free space (`min_avail_bytes = u64::MAX`) drains synchronously.
        assert!(drain_trash_for_space(&layers, u64::MAX, false));
        assert!(!pending.exists(), "low disk threshold must drain pending reap-* tree");

        // Forced `ENOSPC` drain (`force = true`) drains even when `min_avail_bytes = 0`.
        let forced = trash.join("reap-force-test");
        fs::create_dir_all(&forced).unwrap();
        fs::write(forced.join("f"), "data").unwrap();
        assert!(drain_trash_for_space(&layers, 0, true));
        assert!(!forced.exists());

        // `is_enospc` unwraps nested `tar`-style `io::Error` chains.
        let inner = io::Error::from_raw_os_error(libc::ENOSPC);
        let wrapped = io::Error::other(inner);
        assert!(is_enospc(&wrapped));
        assert!(!is_enospc(&io::Error::from_raw_os_error(libc::EACCES)));

        remove_tree(&d).unwrap();
    }
}

//! Virtio-FS device (device ID 26) implementing FUSE v7.31 over host
//! `ShareDir` directories.
//!
//! Inode `1` is a synthetic read-only root containing each named `ShareDir`
//! (e.g., `Users -> /Users`, `Volumes -> /Volumes`, `private -> /private`),
//! matching `VZMultipleDirectoryShare` so `kiri-init` mounts `kiri-mac` at
//! `/mnt/mac` identically across backends.

use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::Share;

use super::mem::GuestMemory;
use super::virtio::{VIRTIO_F_VERSION_1, VRING_DESC_F_WRITE, VirtQueue, VirtioDevice};

const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_KERNEL_MINOR_VERSION: u32 = 31;

// FUSE opcodes (include/uapi/linux/fuse.h)
const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_SETATTR: u32 = 4;
const FUSE_READLINK: u32 = 5;
const FUSE_SYMLINK: u32 = 6;
const FUSE_MKNOD: u32 = 8;
const FUSE_MKDIR: u32 = 9;
const FUSE_UNLINK: u32 = 10;
const FUSE_RMDIR: u32 = 11;
const FUSE_RENAME: u32 = 12;
const FUSE_LINK: u32 = 13;
const FUSE_OPEN: u32 = 14;
const FUSE_READ: u32 = 15;
const FUSE_WRITE: u32 = 16;
const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_FSYNC: u32 = 20;
const FUSE_SETXATTR: u32 = 21;
const FUSE_GETXATTR: u32 = 22;
const FUSE_LISTXATTR: u32 = 23;
const FUSE_REMOVEXATTR: u32 = 24;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_OPENDIR: u32 = 27;
const FUSE_READDIR: u32 = 28;
const FUSE_RELEASEDIR: u32 = 29;
const FUSE_FSYNCDIR: u32 = 30;
const FUSE_ACCESS: u32 = 34;
const FUSE_CREATE: u32 = 35;
const FUSE_DESTROY: u32 = 38;
const FUSE_BATCH_FORGET: u32 = 42;
const FUSE_FALLOCATE: u32 = 43;
const FUSE_READDIRPLUS: u32 = 44;
const FUSE_RENAME2: u32 = 45;
const FUSE_LSEEK: u32 = 46;

// FUSE_INIT flags
const FUSE_ASYNC_READ: u32 = 1 << 0;
const FUSE_BIG_WRITES: u32 = 1 << 5;
const FUSE_DONT_MASK: u32 = 1 << 6;
const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
const FUSE_MAX_PAGES: u32 = 1 << 22;

// FUSE setattr valid bits
const FATTR_MODE: u32 = 1 << 0;
const FATTR_UID: u32 = 1 << 1;
const FATTR_GID: u32 = 1 << 2;
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_ATIME: u32 = 1 << 4;
const FATTR_MTIME: u32 = 1 << 5;
const FATTR_ATIME_NOW: u32 = 1 << 7;
const FATTR_MTIME_NOW: u32 = 1 << 8;

// Linux errno values that differ from macOS Darwin
const LINUX_ENOENT: i32 = 2;
const LINUX_EIO: i32 = 5;
const LINUX_EBADF: i32 = 9;
const LINUX_EAGAIN: i32 = 11;
#[cfg(test)]
const LINUX_EEXIST: i32 = 17;
const LINUX_EISDIR: i32 = 21;
const LINUX_EINVAL: i32 = 22;
const LINUX_EROFS: i32 = 30;
#[cfg(test)]
const LINUX_ERANGE: i32 = 34;
const LINUX_ENAMETOOLONG: i32 = 36;
const LINUX_ENOSYS: i32 = 38;
const LINUX_ENOTEMPTY: i32 = 39;
const LINUX_ELOOP: i32 = 40;
const LINUX_ENODATA: i32 = 61;
const LINUX_EOPNOTSUPP: i32 = 95;
const LINUX_EDQUOT: i32 = 122;

// Linux RENAME_* flags (include/uapi/linux/fs.h) and macOS renamex_np flags
const LINUX_RENAME_NOREPLACE: u32 = 1 << 0;
const LINUX_RENAME_EXCHANGE: u32 = 1 << 1;
const MAC_RENAME_SWAP: libc::c_uint = 0x0000_0002;
const MAC_RENAME_EXCL: libc::c_uint = 0x0000_0004;

// Linux XATTR_* flags (differ from macOS XATTR_CREATE=0x2 / XATTR_REPLACE=0x4)
const LINUX_XATTR_CREATE: u32 = 0x1;
const LINUX_XATTR_REPLACE: u32 = 0x2;
const XATTR_MAX_SIZE: usize = 65536;

unsafe extern "C" {
    fn renamex_np(from: *const libc::c_char, to: *const libc::c_char, flags: libc::c_uint) -> libc::c_int;
}

// Linux ARM64 O_* flags (differ from macOS Darwin)
const LINUX_O_ACCMODE: u32 = 0o3;
const LINUX_O_CREAT: u32 = 0o100;
const LINUX_O_EXCL: u32 = 0o200;
const LINUX_O_TRUNC: u32 = 0o1000;
const LINUX_O_APPEND: u32 = 0o2000;
const LINUX_O_NONBLOCK: u32 = 0o4000;
const LINUX_O_DIRECTORY: u32 = 0o40000;
const LINUX_O_NOFOLLOW: u32 = 0o100000;

const ROOT_INODE: u64 = 1;
const ENTRY_TTL_SECS: u64 = 1;
const ATTR_TTL_SECS: u64 = 1;

pub fn macos_to_linux_errno(e: i32) -> i32 {
    match e {
        libc::EAGAIN => LINUX_EAGAIN,
        libc::ENAMETOOLONG => LINUX_ENAMETOOLONG,
        libc::ENOTEMPTY => LINUX_ENOTEMPTY,
        libc::ENOSYS => LINUX_ENOSYS,
        libc::ENOTSUP | libc::EOPNOTSUPP => LINUX_EOPNOTSUPP,
        libc::ELOOP => LINUX_ELOOP,
        libc::EDQUOT => LINUX_EDQUOT,
        libc::ENOATTR => LINUX_ENODATA,
        other if other > 0 && other <= 34 => other,
        _ => LINUX_EIO,
    }
}

pub fn linux_to_macos_open_flags(lf: u32) -> libc::c_int {
    let mut mf = match lf & LINUX_O_ACCMODE {
        1 => libc::O_WRONLY,
        2 => libc::O_RDWR,
        _ => libc::O_RDONLY,
    };
    if lf & LINUX_O_CREAT != 0 {
        mf |= libc::O_CREAT;
    }
    if lf & LINUX_O_EXCL != 0 {
        mf |= libc::O_EXCL;
    }
    if lf & LINUX_O_TRUNC != 0 {
        mf |= libc::O_TRUNC;
    }
    if lf & LINUX_O_APPEND != 0 {
        mf |= libc::O_APPEND;
    }
    if lf & LINUX_O_NONBLOCK != 0 {
        mf |= libc::O_NONBLOCK;
    }
    if lf & LINUX_O_DIRECTORY != 0 {
        mf |= libc::O_DIRECTORY;
    }
    if lf & LINUX_O_NOFOLLOW != 0 {
        mf |= libc::O_NOFOLLOW;
    }
    mf
}

fn cstr_path(p: &Path) -> Result<CString, i32> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| LINUX_EINVAL)
}

fn lstat_path(p: &Path) -> Result<libc::stat, i32> {
    let cs = cstr_path(p)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(cs.as_ptr(), &mut st) } != 0 {
        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
    }
    Ok(st)
}

fn fstat_fd(fd: libc::c_int) -> Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
    }
    Ok(st)
}

/// The uid and gid a request came from, in its FUSE header.
#[derive(Clone, Copy, Debug, Default)]
struct Caller {
    uid: u32,
    gid: u32,
}

/// The file's attributes, owned by the caller: Apple's virtiofs server says so
/// in every reply, and the guest kernel (its `caller_owner` patches) counts on
/// it. The Mac's own owner (501:20) would show in containers, on a file they
/// just made or whose kept owner was taken away (#1442).
fn encode_fuse_attr(out: &mut Vec<u8>, ino: u64, st: &libc::stat, caller: Caller) {
    out.extend_from_slice(&ino.to_le_bytes());
    out.extend_from_slice(&(st.st_size as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_blocks as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_atime as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_mtime as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_ctime as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_atime_nsec as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_mtime_nsec as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_ctime_nsec as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_mode as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_nlink as u32).to_le_bytes());
    out.extend_from_slice(&caller.uid.to_le_bytes());
    out.extend_from_slice(&caller.gid.to_le_bytes());
    out.extend_from_slice(&(st.st_rdev as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_blksize as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
}

fn encode_root_attr(out: &mut Vec<u8>, n_entries: usize) {
    out.extend_from_slice(&ROOT_INODE.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // size
    out.extend_from_slice(&0u64.to_le_bytes()); // blocks
    out.extend_from_slice(&0u64.to_le_bytes()); // atime
    out.extend_from_slice(&0u64.to_le_bytes()); // mtime
    out.extend_from_slice(&0u64.to_le_bytes()); // ctime
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(u32::from(libc::S_IFDIR) | 0o555).to_le_bytes());
    out.extend_from_slice(&((2 + n_entries) as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // uid
    out.extend_from_slice(&0u32.to_le_bytes()); // gid
    out.extend_from_slice(&0u32.to_le_bytes()); // rdev
    out.extend_from_slice(&4096u32.to_le_bytes()); // blksize
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
}

fn encode_entry_out(out: &mut Vec<u8>, ino: u64, st: &libc::stat, caller: Caller) {
    out.extend_from_slice(&ino.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes()); // generation
    out.extend_from_slice(&ENTRY_TTL_SECS.to_le_bytes());
    out.extend_from_slice(&ATTR_TTL_SECS.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    encode_fuse_attr(out, ino, st, caller);
}

fn dtype_from_mode(mode: u32) -> u32 {
    match mode & u32::from(libc::S_IFMT) {
        x if x == u32::from(libc::S_IFREG) => libc::DT_REG as u32,
        x if x == u32::from(libc::S_IFDIR) => libc::DT_DIR as u32,
        x if x == u32::from(libc::S_IFLNK) => libc::DT_LNK as u32,
        x if x == u32::from(libc::S_IFCHR) => libc::DT_CHR as u32,
        x if x == u32::from(libc::S_IFBLK) => libc::DT_BLK as u32,
        x if x == u32::from(libc::S_IFIFO) => libc::DT_FIFO as u32,
        x if x == u32::from(libc::S_IFSOCK) => libc::DT_SOCK as u32,
        _ => libc::DT_UNKNOWN as u32,
    }
}

fn validate_name(raw: &[u8]) -> Result<&OsStr, i32> {
    let name = raw.split(|&b| b == 0).next().unwrap_or(raw);
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        return Err(LINUX_EINVAL);
    }
    Ok(OsStr::from_bytes(name))
}

struct DirEntrySnap {
    name: Vec<u8>,
    ino: u64,
    dtype: u32,
    path: Option<PathBuf>,
}

struct OpenDir {
    nodeid: u64,
    snap: Vec<DirEntrySnap>,
}

type HostKey = (libc::dev_t, libc::ino_t);

struct InodeEntry {
    path: PathBuf,
    host_key: Option<HostKey>,
    nlookup: u64,
    dead: bool,
}

pub struct VirtioFs {
    tag: [u8; 36],
    roots: Vec<(String, PathBuf, u64)>,
    inodes: HashMap<u64, InodeEntry>,
    host_to_ino: HashMap<HostKey, u64>,
    next_ino: u64,
    open_files: HashMap<u64, OwnedFd>,
    open_dirs: HashMap<u64, OpenDir>,
    next_fh: u64,
}

impl VirtioFs {
    pub fn new(share: Share) -> Self {
        let mut tag = [0u8; 36];
        let tb = share.tag.as_bytes();
        let n = tb.len().min(36);
        tag[..n].copy_from_slice(&tb[..n]);

        let mut inodes = HashMap::new();
        let mut host_to_ino = HashMap::new();
        let mut roots = Vec::with_capacity(share.dirs.len());
        let mut next_ino = 2u64;
        for d in share.dirs {
            let ino = next_ino;
            next_ino += 1;
            let host_key = lstat_path(&d.dir).ok().map(|st| (st.st_dev, st.st_ino));
            if let Some(k) = host_key {
                host_to_ino.insert(k, ino);
            }
            inodes.insert(ino, InodeEntry { path: d.dir.clone(), host_key, nlookup: 1, dead: false });
            roots.push((d.name, d.dir, ino));
        }

        Self {
            tag,
            roots,
            inodes,
            host_to_ino,
            next_ino,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
            next_fh: 1,
        }
    }

    fn alloc_or_get_ino(&mut self, st: &libc::stat, path: PathBuf) -> u64 {
        let key = (st.st_dev, st.st_ino);
        if let Some(&ino) = self.host_to_ino.get(&key)
            && let Some(e) = self.inodes.get_mut(&ino)
            && !e.dead
        {
            e.nlookup = e.nlookup.saturating_add(1);
            let old_path = if e.path != path {
                Some(std::mem::replace(&mut e.path, path.clone()))
            } else {
                None
            };
            // If a cached directory moved on the host (`mv a b`), rewrite any
            // cached descendants' paths so subsequent child lookups resolve under `b`.
            if let Some(old_dir) = old_path
                && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
            {
                for other in self.inodes.values_mut() {
                    if !other.dead
                        && let Ok(rel) = other.path.strip_prefix(&old_dir)
                        && !rel.as_os_str().is_empty()
                    {
                        other.path = path.join(rel);
                    }
                }
            }
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.host_to_ino.insert(key, ino);
        self.inodes.insert(ino, InodeEntry { path, host_key: Some(key), nlookup: 1, dead: false });
        ino
    }

    fn snapshot_dir(&self, nodeid: u64) -> Result<Vec<DirEntrySnap>, i32> {
        let mut entries = Vec::new();
        if nodeid == ROOT_INODE {
            entries.push(DirEntrySnap { name: b".".to_vec(), ino: ROOT_INODE, dtype: libc::DT_DIR as u32, path: None });
            entries.push(DirEntrySnap { name: b"..".to_vec(), ino: ROOT_INODE, dtype: libc::DT_DIR as u32, path: None });
            for (name, path, ino) in &self.roots {
                entries.push(DirEntrySnap {
                    name: name.as_bytes().to_vec(),
                    ino: *ino,
                    dtype: libc::DT_DIR as u32,
                    path: Some(path.clone()),
                });
            }
        } else {
            let dir_path = self.live_entry(nodeid)?.path.clone();
            let rd = std::fs::read_dir(&dir_path).map_err(|e| {
                macos_to_linux_errno(e.raw_os_error().unwrap_or(libc::ENOTDIR))
            })?;
            entries.push(DirEntrySnap { name: b".".to_vec(), ino: nodeid, dtype: libc::DT_DIR as u32, path: None });
            entries.push(DirEntrySnap { name: b"..".to_vec(), ino: nodeid, dtype: libc::DT_DIR as u32, path: None });
            for item in rd.flatten() {
                let fname = item.file_name();
                let child_path = dir_path.join(&fname);
                if let Ok(st) = lstat_path(&child_path) {
                    entries.push(DirEntrySnap {
                        name: fname.as_bytes().to_vec(),
                        ino: st.st_ino,
                        dtype: dtype_from_mode(u32::from(st.st_mode)),
                        path: Some(child_path),
                    });
                }
            }
        }
        Ok(entries)
    }

    fn forget_one(&mut self, ino: u64, nlookup: u64) {
        if ino == ROOT_INODE || self.roots.iter().any(|(_, _, rino)| *rino == ino) {
            return;
        }
        let remove = if let Some(e) = self.inodes.get_mut(&ino) {
            e.nlookup = e.nlookup.saturating_sub(nlookup);
            e.nlookup == 0
        } else {
            false
        };
        if remove && let Some(e) = self.inodes.remove(&ino)
            && let Some(k) = e.host_key
            && self.host_to_ino.get(&k) == Some(&ino)
        {
            self.host_to_ino.remove(&k);
        }
    }

    fn live_entry(&self, nodeid: u64) -> Result<&InodeEntry, i32> {
        let e = self.inodes.get(&nodeid).ok_or(LINUX_ENOENT)?;
        if e.dead {
            return Err(LINUX_ENOENT);
        }
        Ok(e)
    }

    fn resolve_child(&self, parent: u64, name: &OsStr) -> Result<PathBuf, i32> {
        if parent == ROOT_INODE {
            for (rname, rpath, _) in &self.roots {
                if rname.as_bytes() == name.as_bytes() {
                    return Ok(rpath.clone());
                }
            }
            return Err(LINUX_ENOENT);
        }
        let p = self.live_entry(parent)?;
        Ok(p.path.join(name))
    }

    fn handle_fuse(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 40 {
            return None;
        }
        let opcode = u32::from_le_bytes(req[4..8].try_into().unwrap());
        let unique = u64::from_le_bytes(req[8..16].try_into().unwrap());
        let nodeid = u64::from_le_bytes(req[16..24].try_into().unwrap());
        let caller = Caller { uid: u32::from_le_bytes(req[24..28].try_into().unwrap()), gid: u32::from_le_bytes(req[28..32].try_into().unwrap()) };
        let body = &req[40..];

        // FORGET / BATCH_FORGET have no reply in FUSE.
        if opcode == FUSE_FORGET {
            if body.len() >= 8 {
                let nlookup = u64::from_le_bytes(body[0..8].try_into().unwrap());
                self.forget_one(nodeid, nlookup);
            }
            return None;
        }
        if opcode == FUSE_BATCH_FORGET {
            if body.len() >= 8 {
                let count = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                for i in 0..count {
                    let off = 8 + i * 16;
                    if off + 16 <= body.len() {
                        let ino = u64::from_le_bytes(body[off..off + 8].try_into().unwrap());
                        let nl = u64::from_le_bytes(body[off + 8..off + 16].try_into().unwrap());
                        self.forget_one(ino, nl);
                    }
                }
            }
            return None;
        }

        let mut payload = Vec::new();
        let res = self.dispatch(opcode, nodeid, caller, body, &mut payload);
        let err = match res {
            Ok(()) => 0i32,
            Err(e) => {
                payload.clear();
                -e
            }
        };
        let total_len = (16 + payload.len()) as u32;
        let mut out = Vec::with_capacity(total_len as usize);
        out.extend_from_slice(&total_len.to_le_bytes());
        out.extend_from_slice(&err.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(&payload);
        Some(out)
    }

    fn dispatch(&mut self, opcode: u32, nodeid: u64, caller: Caller, body: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
        match opcode {
            FUSE_INIT => {
                if body.len() < 16 {
                    return Err(LINUX_EINVAL);
                }
                let guest_minor = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let guest_max_ra = u32::from_le_bytes(body[8..12].try_into().unwrap());
                let guest_flags = u32::from_le_bytes(body[12..16].try_into().unwrap());
                let want = FUSE_ASYNC_READ
                    | FUSE_BIG_WRITES
                    | FUSE_DONT_MASK
                    | FUSE_DO_READDIRPLUS
                    | FUSE_READDIRPLUS_AUTO
                    | FUSE_MAX_PAGES;
                let flags = guest_flags & want;
                let minor = guest_minor.min(FUSE_KERNEL_MINOR_VERSION);

                out.extend_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
                out.extend_from_slice(&minor.to_le_bytes());
                out.extend_from_slice(&guest_max_ra.min(1024 * 1024).to_le_bytes()); // max_readahead
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&16u16.to_le_bytes()); // max_background
                out.extend_from_slice(&12u16.to_le_bytes()); // congestion_threshold
                out.extend_from_slice(&(128 * 1024u32).to_le_bytes()); // max_write
                out.extend_from_slice(&1u32.to_le_bytes()); // time_gran
                out.extend_from_slice(&32u16.to_le_bytes()); // max_pages (128 KiB)
                out.extend_from_slice(&0u16.to_le_bytes()); // map_alignment
                out.extend_from_slice(&[0u8; 28]); // flags2 + max_stack_depth + request_timeout + unused
                Ok(())
            }
            FUSE_DESTROY => Ok(()),
            FUSE_LOOKUP => {
                let name = validate_name(body)?;
                let child = self.resolve_child(nodeid, name)?;
                let st = lstat_path(&child)?;
                let ino = self.alloc_or_get_ino(&st, child);
                encode_entry_out(out, ino, &st, caller);
                Ok(())
            }
            FUSE_GETATTR => {
                out.extend_from_slice(&ATTR_TTL_SECS.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes()); // attr_valid_nsec
                out.extend_from_slice(&0u32.to_le_bytes()); // dummy
                if nodeid == ROOT_INODE {
                    encode_root_attr(out, self.roots.len());
                    return Ok(());
                }
                if body.len() >= 16 {
                    let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                    let fh = u64::from_le_bytes(body[8..16].try_into().unwrap());
                    if flags & 1 != 0
                        && let Some(fd) = self.open_files.get(&fh)
                    {
                        let st = fstat_fd(fd.as_raw_fd())?;
                        encode_fuse_attr(out, nodeid, &st, caller);
                        return Ok(());
                    }
                }
                let entry = self.live_entry(nodeid)?;
                let st = lstat_path(&entry.path)?;
                if let Some(k) = entry.host_key
                    && (st.st_dev, st.st_ino) != k
                {
                    return Err(LINUX_ENOENT);
                }
                encode_fuse_attr(out, nodeid, &st, caller);
                Ok(())
            }
            FUSE_SETATTR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 88 {
                    return Err(LINUX_EINVAL);
                }
                let valid = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let fh = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let size = u64::from_le_bytes(body[16..24].try_into().unwrap());
                let atime = i64::from_le_bytes(body[32..40].try_into().unwrap());
                let mtime = i64::from_le_bytes(body[40..48].try_into().unwrap());
                let atime_nsec = u32::from_le_bytes(body[56..60].try_into().unwrap());
                let mtime_nsec = u32::from_le_bytes(body[60..64].try_into().unwrap());
                let mode = u32::from_le_bytes(body[68..72].try_into().unwrap());
                let uid = u32::from_le_bytes(body[76..80].try_into().unwrap());
                let gid = u32::from_le_bytes(body[80..84].try_into().unwrap());

                let path = self.live_entry(nodeid)?.path.clone();
                let cs = cstr_path(&path)?;

                if valid & FATTR_SIZE != 0 {
                    let rc = if let Some(fd) = self.open_files.get(&fh) {
                        unsafe { libc::ftruncate(fd.as_raw_fd(), size as libc::off_t) }
                    } else {
                        unsafe { libc::truncate(cs.as_ptr(), size as libc::off_t) }
                    };
                    if rc != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                }
                if valid & FATTR_MODE != 0 {
                    let rc = unsafe { libc::chmod(cs.as_ptr(), (mode & 0o7777) as libc::mode_t) };
                    if rc != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                }
                if valid & (FATTR_UID | FATTR_GID) != 0 {
                    let new_uid = if valid & FATTR_UID != 0 { uid } else { u32::MAX };
                    let new_gid = if valid & FATTR_GID != 0 { gid } else { u32::MAX };
                    // Unprivileged macOS daemon cannot chown to arbitrary host uids;
                    // ignore EPERM so guest virtual ownership (kernel patch 0009) works cleanly.
                    let rc = unsafe { libc::lchown(cs.as_ptr(), new_uid, new_gid) };
                    if rc != 0 {
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                        if e != libc::EPERM {
                            return Err(macos_to_linux_errno(e));
                        }
                    }
                }
                if valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW) != 0 {
                    let times = [
                        if valid & FATTR_ATIME_NOW != 0 {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW as libc::c_long }
                        } else if valid & FATTR_ATIME != 0 {
                            libc::timespec { tv_sec: atime as libc::time_t, tv_nsec: atime_nsec as libc::c_long }
                        } else {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT as libc::c_long }
                        },
                        if valid & FATTR_MTIME_NOW != 0 {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW as libc::c_long }
                        } else if valid & FATTR_MTIME != 0 {
                            libc::timespec { tv_sec: mtime as libc::time_t, tv_nsec: mtime_nsec as libc::c_long }
                        } else {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT as libc::c_long }
                        },
                    ];
                    unsafe {
                        let _ = libc::utimensat(libc::AT_FDCWD, cs.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW);
                    }
                }

                let st = lstat_path(&path)?;
                out.extend_from_slice(&ATTR_TTL_SECS.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                encode_fuse_attr(out, nodeid, &st, caller);
                Ok(())
            }
            FUSE_READLINK => {
                let path = self.live_entry(nodeid)?.path.clone();
                let cs = cstr_path(&path)?;
                let mut buf = vec![0u8; 4096];
                let n = unsafe { libc::readlink(cs.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&buf[..n as usize]);
                Ok(())
            }
            FUSE_SYMLINK => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let mut parts = body.split(|&b| b == 0);
                let name = validate_name(parts.next().ok_or(LINUX_EINVAL)?)?;
                let target_bytes = parts.next().ok_or(LINUX_EINVAL)?;
                let target_cs = CString::new(target_bytes).map_err(|_| LINUX_EINVAL)?;
                let link_path = self.resolve_child(nodeid, name)?;
                let link_cs = cstr_path(&link_path)?;
                if unsafe { libc::symlink(target_cs.as_ptr(), link_cs.as_ptr()) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let st = lstat_path(&link_path)?;
                let ino = self.alloc_or_get_ino(&st, link_path);
                encode_entry_out(out, ino, &st, caller);
                Ok(())
            }
            FUSE_MKDIR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 9 {
                    return Err(LINUX_EINVAL);
                }
                let mode = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let umask = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let name = validate_name(&body[8..])?;
                let child = self.resolve_child(nodeid, name)?;
                let cs = cstr_path(&child)?;
                let effective = (mode & !umask) & 0o7777;
                if unsafe { libc::mkdir(cs.as_ptr(), effective as libc::mode_t) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let st = lstat_path(&child)?;
                let ino = self.alloc_or_get_ino(&st, child);
                encode_entry_out(out, ino, &st, caller);
                Ok(())
            }
            FUSE_MKNOD => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 17 {
                    return Err(LINUX_EINVAL);
                }
                let mode = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let umask = u32::from_le_bytes(body[8..12].try_into().unwrap());
                let name = validate_name(&body[16..])?;
                let child = self.resolve_child(nodeid, name)?;
                let cs = cstr_path(&child)?;
                let effective = (mode & !umask) & 0o7777;
                if (mode & u32::from(libc::S_IFMT)) == u32::from(libc::S_IFIFO) {
                    if unsafe { libc::mkfifo(cs.as_ptr(), effective as libc::mode_t) } != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                } else {
                    let fd = unsafe {
                        libc::open(
                            cs.as_ptr(),
                            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                            effective as libc::c_uint,
                        )
                    };
                    if fd < 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    unsafe { libc::close(fd) };
                }
                let st = lstat_path(&child)?;
                let ino = self.alloc_or_get_ino(&st, child);
                encode_entry_out(out, ino, &st, caller);
                Ok(())
            }
            FUSE_UNLINK => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let name = validate_name(body)?;
                let child = self.resolve_child(nodeid, name)?;
                let st_before = lstat_path(&child).ok();
                let cs = cstr_path(&child)?;
                if unsafe { libc::unlink(cs.as_ptr()) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                if st_before.is_none_or(|st| st.st_nlink <= 1) {
                    let mut dead_keys = Vec::new();
                    for (&ino, e) in self.inodes.iter_mut() {
                        if !e.dead && e.path == child {
                            e.dead = true;
                            if let Some(k) = e.host_key {
                                dead_keys.push((k, ino));
                            }
                        }
                    }
                    for (k, ino) in dead_keys {
                        if self.host_to_ino.get(&k) == Some(&ino) {
                            self.host_to_ino.remove(&k);
                        }
                    }
                }
                Ok(())
            }
            FUSE_RMDIR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let name = validate_name(body)?;
                let child = self.resolve_child(nodeid, name)?;
                let cs = cstr_path(&child)?;
                if unsafe { libc::rmdir(cs.as_ptr()) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let mut dead_keys = Vec::new();
                for (&ino, e) in self.inodes.iter_mut() {
                    if !e.dead && (e.path == child || e.path.starts_with(&child)) {
                        e.dead = true;
                        if let Some(k) = e.host_key {
                            dead_keys.push((k, ino));
                        }
                    }
                }
                for (k, ino) in dead_keys {
                    if self.host_to_ino.get(&k) == Some(&ino) {
                        self.host_to_ino.remove(&k);
                    }
                }
                Ok(())
            }
            FUSE_RENAME | FUSE_RENAME2 => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let hdr_sz = if opcode == FUSE_RENAME2 { 16 } else { 8 };
                if body.len() <= hdr_sz {
                    return Err(LINUX_EINVAL);
                }
                let newdir = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let flags = if opcode == FUSE_RENAME2 {
                    u32::from_le_bytes(body[8..12].try_into().unwrap())
                } else {
                    0
                };
                if newdir == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let unsupported = flags & !(LINUX_RENAME_NOREPLACE | LINUX_RENAME_EXCHANGE);
                if unsupported != 0 {
                    // Return EINVAL (not ENOSYS) so the Linux FUSE client does
                    // not permanently disable FUSE_RENAME2 for the whole mount.
                    return Err(LINUX_EINVAL);
                }
                if (flags & LINUX_RENAME_NOREPLACE != 0) && (flags & LINUX_RENAME_EXCHANGE != 0) {
                    return Err(LINUX_EINVAL);
                }
                let mut parts = body[hdr_sz..].split(|&b| b == 0);
                let oldname = validate_name(parts.next().ok_or(LINUX_EINVAL)?)?;
                let newname = validate_name(parts.next().ok_or(LINUX_EINVAL)?)?;
                let old_path = self.resolve_child(nodeid, oldname)?;
                let new_path = self.resolve_child(newdir, newname)?;
                let old_st = lstat_path(&old_path).ok();
                let new_st = lstat_path(&new_path).ok();
                let same_inode = matches!((old_st, new_st), (Some(a), Some(b)) if a.st_dev == b.st_dev && a.st_ino == b.st_ino);
                let old_cs = cstr_path(&old_path)?;
                let new_cs = cstr_path(&new_path)?;
                let rc = if flags != 0 {
                    let mut mac_flags: libc::c_uint = 0;
                    if flags & LINUX_RENAME_NOREPLACE != 0 {
                        mac_flags |= MAC_RENAME_EXCL;
                    }
                    if flags & LINUX_RENAME_EXCHANGE != 0 {
                        mac_flags |= MAC_RENAME_SWAP;
                    }
                    unsafe { renamex_np(old_cs.as_ptr(), new_cs.as_ptr(), mac_flags) }
                } else {
                    unsafe { libc::rename(old_cs.as_ptr(), new_cs.as_ptr()) }
                };
                if rc != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                if same_inode && (flags & LINUX_RENAME_EXCHANGE == 0) {
                    // POSIX rename between two hard links to the same file is a no-op;
                    // keep the live inode untouched.
                    return Ok(());
                }
                if flags & LINUX_RENAME_EXCHANGE != 0 {
                    for e in self.inodes.values_mut() {
                        if e.dead {
                            continue;
                        }
                        if e.path == old_path {
                            e.path = new_path.clone();
                        } else if let Ok(rel) = e.path.strip_prefix(&old_path) {
                            e.path = new_path.join(rel);
                        } else if e.path == new_path {
                            e.path = old_path.clone();
                        } else if let Ok(rel) = e.path.strip_prefix(&new_path) {
                            e.path = old_path.join(rel);
                        }
                    }
                } else {
                    // Mark any overwritten target inode dead so stale nodeid
                    // operations never alias the newly renamed file at `new_path`.
                    let mut dead_keys = Vec::new();
                    for (&ino, e) in self.inodes.iter_mut() {
                        if !e.dead && (e.path == new_path || e.path.starts_with(&new_path)) && e.path != old_path {
                            e.dead = true;
                            if let Some(k) = e.host_key {
                                dead_keys.push((k, ino));
                            }
                        }
                    }
                    for (k, ino) in dead_keys {
                        if self.host_to_ino.get(&k) == Some(&ino) {
                            self.host_to_ino.remove(&k);
                        }
                    }
                    for e in self.inodes.values_mut() {
                        if e.dead {
                            continue;
                        }
                        if e.path == old_path {
                            e.path = new_path.clone();
                        } else if let Ok(rel) = e.path.strip_prefix(&old_path) {
                            e.path = new_path.join(rel);
                        }
                    }
                }
                Ok(())
            }
            FUSE_LINK => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 9 {
                    return Err(LINUX_EINVAL);
                }
                let oldnodeid = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let name = validate_name(&body[8..])?;
                let old_path = self.live_entry(oldnodeid)?.path.clone();
                let new_path = self.resolve_child(nodeid, name)?;
                let old_cs = cstr_path(&old_path)?;
                let new_cs = cstr_path(&new_path)?;
                if unsafe { libc::link(old_cs.as_ptr(), new_cs.as_ptr()) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let st = lstat_path(&new_path)?;
                let ino = self.alloc_or_get_ino(&st, new_path);
                encode_entry_out(out, ino, &st, caller);
                Ok(())
            }
            FUSE_CREATE => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 17 {
                    return Err(LINUX_EINVAL);
                }
                let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let mode = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let umask = u32::from_le_bytes(body[8..12].try_into().unwrap());
                let name = validate_name(&body[16..])?;
                let child = self.resolve_child(nodeid, name)?;
                let cs = cstr_path(&child)?;
                let mflags = linux_to_macos_open_flags(flags) | libc::O_CREAT | libc::O_CLOEXEC;
                let effective = (mode & !umask) & 0o7777;
                let fd = unsafe { libc::open(cs.as_ptr(), mflags, effective as libc::c_uint) };
                if fd < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                let st = fstat_fd(owned.as_raw_fd())?;
                let ino = self.alloc_or_get_ino(&st, child);
                let fh = self.next_fh;
                self.next_fh += 1;
                self.open_files.insert(fh, owned);
                encode_entry_out(out, ino, &st, caller);
                out.extend_from_slice(&fh.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes()); // open_flags
                out.extend_from_slice(&0i32.to_le_bytes()); // backing_id
                Ok(())
            }
            FUSE_OPEN => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EISDIR);
                }
                if body.len() < 4 {
                    return Err(LINUX_EINVAL);
                }
                let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let path = self.live_entry(nodeid)?.path.clone();
                let cs = cstr_path(&path)?;
                let mflags = (linux_to_macos_open_flags(flags) & !libc::O_CREAT) | libc::O_CLOEXEC;
                let fd = unsafe { libc::open(cs.as_ptr(), mflags) };
                if fd < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                let fh = self.next_fh;
                self.next_fh += 1;
                self.open_files.insert(fh, owned);
                out.extend_from_slice(&fh.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0i32.to_le_bytes());
                Ok(())
            }
            FUSE_READ => {
                if body.len() < 20 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let fd = self.open_files.get(&fh).ok_or(LINUX_EBADF)?.as_raw_fd();
                let mut buf = vec![0u8; size.min(1024 * 1024)];
                let n = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), offset as libc::off_t) };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&buf[..n as usize]);
                Ok(())
            }
            FUSE_WRITE => {
                if body.len() < 40 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let data = body.get(40..40 + size).ok_or(LINUX_EINVAL)?;
                let fd = self.open_files.get(&fh).ok_or(LINUX_EBADF)?.as_raw_fd();
                let n = unsafe { libc::pwrite(fd, data.as_ptr().cast(), data.len(), offset as libc::off_t) };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&(n as u32).to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                Ok(())
            }
            FUSE_FLUSH => Ok(()),
            FUSE_FSYNC | FUSE_FSYNCDIR => {
                if body.len() >= 8 {
                    let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                    if let Some(fd) = self.open_files.get(&fh) {
                        unsafe {
                            let _ = libc::fsync(fd.as_raw_fd());
                        }
                    }
                }
                Ok(())
            }
            FUSE_RELEASE => {
                if body.len() >= 8 {
                    let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                    self.open_files.remove(&fh);
                }
                Ok(())
            }
            FUSE_OPENDIR => {
                if nodeid != ROOT_INODE {
                    let dir_path = self.live_entry(nodeid)?.path.clone();
                    let st = lstat_path(&dir_path)?;
                    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                        return Err(macos_to_linux_errno(libc::ENOTDIR));
                    }
                }
                let fh = self.next_fh;
                self.next_fh += 1;
                // Snapshot lazily on READDIR/READDIRPLUS(offset == 0) so
                // concurrent creates between OPENDIR and getdents are never
                // missed or stamped into the guest's readdir snapshot cache.
                self.open_dirs.insert(fh, OpenDir { nodeid, snap: Vec::new() });
                out.extend_from_slice(&fh.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0i32.to_le_bytes());
                Ok(())
            }
            FUSE_READDIR | FUSE_READDIRPLUS => {
                if body.len() < 20 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap()) as usize;
                let max_size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let plus = opcode == FUSE_READDIRPLUS;
                let dir_nodeid = self.open_dirs.get(&fh).ok_or(LINUX_EBADF)?.nodeid;
                if offset == 0 {
                    let fresh = self.snapshot_dir(dir_nodeid)?;
                    if let Some(od) = self.open_dirs.get_mut(&fh) {
                        od.snap = fresh;
                    }
                }
                let total_entries = self.open_dirs.get(&fh).ok_or(LINUX_EBADF)?.snap.len();
                let mut i = offset;
                while i < total_entries {
                    let (name, snap_ino, dtype, path) = {
                        let e = &self.open_dirs.get(&fh).ok_or(LINUX_EBADF)?.snap[i];
                        (e.name.clone(), e.ino, e.dtype, e.path.clone())
                    };
                    let entry_hdr = if plus { 128 + 24 } else { 24 };
                    let rec_len = (entry_hdr + name.len() + 7) & !7;
                    if out.len() + rec_len > max_size {
                        break;
                    }
                    let reported_ino = if plus {
                        if let Some(p) = path {
                            let Ok(st) = lstat_path(&p) else {
                                i += 1;
                                continue;
                            };
                            let ino = self.alloc_or_get_ino(&st, p);
                            encode_entry_out(out, ino, &st, caller);
                            ino
                        } else {
                            // "." and ".." in READDIRPLUS carry zero nodeid so kernel skips lookup ref.
                            out.extend_from_slice(&[0u8; 128]);
                            snap_ino
                        }
                    } else {
                        snap_ino
                    };
                    let next_off = (i + 1) as u64;
                    out.extend_from_slice(&reported_ino.to_le_bytes());
                    out.extend_from_slice(&next_off.to_le_bytes());
                    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
                    out.extend_from_slice(&dtype.to_le_bytes());
                    out.extend_from_slice(&name);
                    while !out.len().is_multiple_of(8) {
                        out.push(0);
                    }
                    i += 1;
                }
                Ok(())
            }
            FUSE_RELEASEDIR => {
                if body.len() >= 8 {
                    let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                    self.open_dirs.remove(&fh);
                }
                Ok(())
            }
            FUSE_STATFS => {
                let target = self
                    .roots
                    .first()
                    .map(|(_, p, _)| p.as_path())
                    .unwrap_or_else(|| Path::new("/"));
                let cs = cstr_path(target)?;
                let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
                if unsafe { libc::statvfs(cs.as_ptr(), &mut sv) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&(sv.f_blocks as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_bfree as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_bavail as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_files as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_ffree as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_bsize as u32).to_le_bytes());
                out.extend_from_slice(&(sv.f_namemax as u32).to_le_bytes());
                out.extend_from_slice(&(sv.f_frsize as u32).to_le_bytes());
                out.extend_from_slice(&[0u8; 28]); // padding + spare[6]
                Ok(())
            }
            FUSE_ACCESS => {
                if nodeid == ROOT_INODE {
                    return Ok(());
                }
                if body.len() < 4 {
                    return Err(LINUX_EINVAL);
                }
                let mask = u32::from_le_bytes(body[0..4].try_into().unwrap()) as libc::c_int;
                let path = self.live_entry(nodeid)?.path.clone();
                let cs = cstr_path(&path)?;
                if unsafe { libc::access(cs.as_ptr(), mask) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EACCES)));
                }
                Ok(())
            }
            FUSE_FALLOCATE => {
                if body.len() < 28 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let length = u64::from_le_bytes(body[16..24].try_into().unwrap());
                let mode = u32::from_le_bytes(body[24..28].try_into().unwrap());
                if mode != 0 {
                    return Err(LINUX_EOPNOTSUPP);
                }
                let fd = self.open_files.get(&fh).ok_or(LINUX_EBADF)?.as_raw_fd();
                let st = fstat_fd(fd)?;
                let want = offset.saturating_add(length) as libc::off_t;
                if want > st.st_size && unsafe { libc::ftruncate(fd, want) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                Ok(())
            }
            FUSE_LSEEK => {
                if body.len() < 20 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = i64::from_le_bytes(body[8..16].try_into().unwrap());
                let whence = u32::from_le_bytes(body[16..20].try_into().unwrap()) as libc::c_int;
                let fd = self.open_files.get(&fh).ok_or(LINUX_EBADF)?.as_raw_fd();
                let pos = unsafe { libc::lseek(fd, offset as libc::off_t, whence) };
                if pos < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL)));
                }
                out.extend_from_slice(&(pos as u64).to_le_bytes());
                Ok(())
            }
            FUSE_SETXATTR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 9 {
                    return Err(LINUX_EINVAL);
                }
                let size = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                let linux_flags = u32::from_le_bytes(body[4..8].try_into().unwrap());
                if linux_flags & !(LINUX_XATTR_CREATE | LINUX_XATTR_REPLACE) != 0 {
                    return Err(LINUX_EINVAL);
                }
                let rest = &body[8..];
                let nul = rest.iter().position(|&b| b == 0).ok_or(LINUX_EINVAL)?;
                if nul == 0 {
                    return Err(LINUX_EINVAL);
                }
                let name_cs = CString::new(&rest[..nul]).map_err(|_| LINUX_EINVAL)?;
                let val_start = nul + 1;
                if rest.len() < val_start + size {
                    return Err(LINUX_EINVAL);
                }
                let val = &rest[val_start..val_start + size];
                let path = self.live_entry(nodeid)?.path.clone();
                let path_cs = cstr_path(&path)?;
                let mut opts: libc::c_int = libc::XATTR_NOFOLLOW;
                if linux_flags & LINUX_XATTR_CREATE != 0 {
                    opts |= libc::XATTR_CREATE;
                }
                if linux_flags & LINUX_XATTR_REPLACE != 0 {
                    opts |= libc::XATTR_REPLACE;
                }
                let rc = unsafe {
                    libc::setxattr(
                        path_cs.as_ptr(),
                        name_cs.as_ptr(),
                        val.as_ptr().cast(),
                        val.len(),
                        0,
                        opts,
                    )
                };
                if rc != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                Ok(())
            }
            FUSE_GETXATTR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_ENODATA);
                }
                if body.len() < 9 {
                    return Err(LINUX_EINVAL);
                }
                let size = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                let rest = &body[8..];
                let nul = rest.iter().position(|&b| b == 0).ok_or(LINUX_EINVAL)?;
                if nul == 0 {
                    return Err(LINUX_EINVAL);
                }
                let name_cs = CString::new(&rest[..nul]).map_err(|_| LINUX_EINVAL)?;
                let path = self.live_entry(nodeid)?.path.clone();
                let path_cs = cstr_path(&path)?;
                if size == 0 {
                    let n = unsafe {
                        libc::getxattr(
                            path_cs.as_ptr(),
                            name_cs.as_ptr(),
                            std::ptr::null_mut(),
                            0,
                            0,
                            libc::XATTR_NOFOLLOW,
                        )
                    };
                    if n < 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    out.extend_from_slice(&(n as u32).to_le_bytes());
                    out.extend_from_slice(&0u32.to_le_bytes());
                    return Ok(());
                }
                let cap = size.min(XATTR_MAX_SIZE);
                let mut buf = vec![0u8; cap];
                let n = unsafe {
                    libc::getxattr(
                        path_cs.as_ptr(),
                        name_cs.as_ptr(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        0,
                        libc::XATTR_NOFOLLOW,
                    )
                };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&buf[..n as usize]);
                Ok(())
            }
            FUSE_LISTXATTR => {
                if nodeid == ROOT_INODE {
                    if body.len() >= 4 && u32::from_le_bytes(body[0..4].try_into().unwrap()) == 0 {
                        out.extend_from_slice(&0u32.to_le_bytes());
                        out.extend_from_slice(&0u32.to_le_bytes());
                    }
                    return Ok(());
                }
                if body.len() < 8 {
                    return Err(LINUX_EINVAL);
                }
                let size = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                let path = self.live_entry(nodeid)?.path.clone();
                let path_cs = cstr_path(&path)?;
                if size == 0 {
                    let n = unsafe { libc::listxattr(path_cs.as_ptr(), std::ptr::null_mut(), 0, libc::XATTR_NOFOLLOW) };
                    if n < 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    out.extend_from_slice(&(n as u32).to_le_bytes());
                    out.extend_from_slice(&0u32.to_le_bytes());
                    return Ok(());
                }
                let cap = size.min(XATTR_MAX_SIZE);
                let mut buf = vec![0u8; cap];
                let n = unsafe { libc::listxattr(path_cs.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), libc::XATTR_NOFOLLOW) };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&buf[..n as usize]);
                Ok(())
            }
            FUSE_REMOVEXATTR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let nul = body.iter().position(|&b| b == 0).ok_or(LINUX_EINVAL)?;
                if nul == 0 {
                    return Err(LINUX_EINVAL);
                }
                let name_cs = CString::new(&body[..nul]).map_err(|_| LINUX_EINVAL)?;
                let path = self.live_entry(nodeid)?.path.clone();
                let path_cs = cstr_path(&path)?;
                let rc = unsafe { libc::removexattr(path_cs.as_ptr(), name_cs.as_ptr(), libc::XATTR_NOFOLLOW) };
                if rc != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                Ok(())
            }
            _ => Err(LINUX_ENOSYS),
        }
    }
}

impl VirtioDevice for VirtioFs {
    fn device_id(&self) -> u32 {
        26
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        // 0 = hiprio, 1 = request queue
        2
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let mut cfg = [0u8; 40];
        cfg[0..36].copy_from_slice(&self.tag);
        cfg[36..40].copy_from_slice(&1u32.to_le_bytes()); // num_request_queues = 1
        let off = offset as usize;
        let mut val = 0u64;
        for i in 0..size.min(8) {
            if let Some(&b) = cfg.get(off + i) {
                val |= (b as u64) << (i * 8);
            }
        }
        val
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        if queue_idx > 1 {
            return false;
        }
        let mut signaled = false;
        while let Some(head) = q.pop_avail(mem) {
            let chain = q.collect_chain(mem, head);
            let mut in_buf = Vec::new();
            let mut out_descs = Vec::new();
            for d in chain {
                if d.flags & VRING_DESC_F_WRITE != 0 {
                    out_descs.push(d);
                } else if d.len > 0 {
                    let start = in_buf.len();
                    in_buf.resize(start + d.len as usize, 0);
                    if mem.read_bytes(d.addr, &mut in_buf[start..]).is_err() {
                        in_buf.truncate(start);
                    }
                }
            }

            let mut written = 0u32;
            if let Some(reply) = self.handle_fuse(&in_buf) {
                let mut off = 0usize;
                for d in out_descs {
                    if off >= reply.len() {
                        break;
                    }
                    let cap = (d.len as usize).min(reply.len() - off);
                    if mem.write_bytes(d.addr, &reply[off..off + cap]).is_ok() {
                        off += cap;
                        written = written.saturating_add(cap as u32);
                    }
                }
            }
            q.push_used(mem, head, written);
            signaled = true;
        }
        signaled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ShareDir;

    fn make_hdr(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let len = (40 + body.len()) as u32;
        let mut v = Vec::with_capacity(len as usize);
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&opcode.to_le_bytes());
        v.extend_from_slice(&unique.to_le_bytes());
        v.extend_from_slice(&nodeid.to_le_bytes());
        v.extend_from_slice(&[0u8; 16]);
        v.extend_from_slice(body);
        v
    }

    /// Files belong to whoever asks, as Apple's server has it: the one it
    /// looks up, the one it makes, and the attributes read again later.
    #[test]
    fn every_reply_says_the_caller_owns_the_file() {
        let dir = std::env::temp_dir().join(format!("kiri-hvf-fs-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), b"x").unwrap();
        let mut fs = VirtioFs::new(Share { tag: "kiri-mac".to_owned(), dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }] });
        let mut ask = |opcode, nodeid, uid: u32, gid: u32, body: &[u8]| {
            let mut req = make_hdr(opcode, 1, nodeid, body);
            req[24..28].copy_from_slice(&uid.to_le_bytes());
            req[28..32].copy_from_slice(&gid.to_le_bytes());
            let rep = fs.handle_fuse(&req).unwrap();
            assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "opcode {opcode}");
            rep[16..].to_vec()
        };
        let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        // fuse_entry_out: 40 bytes, then fuse_attr; fuse_attr_out: 16, then it.
        // uid and gid are 68 and 72 bytes into fuse_attr.
        let owner = |b: &[u8], attr: usize| (u32_at(b, attr + 68), u32_at(b, attr + 72));
        let rep = ask(FUSE_LOOKUP, ROOT_INODE, 0, 0, b"proj\0");
        let proj = u64::from_le_bytes(rep[0..8].try_into().unwrap());
        let rep = ask(FUSE_LOOKUP, proj, 1000, 1001, b"f\0");
        assert_eq!(owner(&rep, 40), (1000, 1001));
        let f = u64::from_le_bytes(rep[0..8].try_into().unwrap());
        assert_eq!(owner(&ask(FUSE_GETATTR, f, 0, 0, &[0u8; 16]), 16), (0, 0));
        assert_eq!(owner(&ask(FUSE_GETATTR, f, 33, 34, &[0u8; 16]), 16), (33, 34));
        let mut mkdir = 0o755u32.to_le_bytes().to_vec();
        mkdir.extend_from_slice(&[0u8; 4]);
        mkdir.extend_from_slice(b"d\0");
        assert_eq!(owner(&ask(FUSE_MKDIR, proj, 5, 6, &mkdir), 40), (5, 6));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn translates_macos_errnos_and_linux_open_flags() {
        assert_eq!(macos_to_linux_errno(libc::ENOTEMPTY), LINUX_ENOTEMPTY);
        assert_eq!(macos_to_linux_errno(libc::EAGAIN), LINUX_EAGAIN);
        assert_eq!(macos_to_linux_errno(libc::ENOSYS), LINUX_ENOSYS);
        let mf = linux_to_macos_open_flags(2 | LINUX_O_CREAT | LINUX_O_TRUNC | LINUX_O_NOFOLLOW);
        assert_ne!(mf & libc::O_RDWR, 0);
        assert_ne!(mf & libc::O_CREAT, 0);
        assert_ne!(mf & libc::O_TRUNC, 0);
        assert_ne!(mf & libc::O_NOFOLLOW, 0);
    }

    #[test]
    fn virtio_fs_virtual_root_lookup_and_read_write_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kiri-hvf-fs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hello.txt"), b"from-mac").unwrap();

        let mut fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }],
        });

        // Lookup synthetic root -> "proj"
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"proj\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let proj_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // Lookup "hello.txt" under "proj"
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, proj_ino, b"hello.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let file_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // Open and read "hello.txt"
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 3, file_ino, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let fh = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        let mut read_in = Vec::new();
        read_in.extend_from_slice(&fh.to_le_bytes());
        read_in.extend_from_slice(&0u64.to_le_bytes());
        read_in.extend_from_slice(&64u32.to_le_bytes());
        read_in.extend_from_slice(&[0u8; 20]);
        let rep = fs.handle_fuse(&make_hdr(FUSE_READ, 4, file_ino, &read_in)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(&rep[16..], b"from-mac");

        // Writing inside synthetic root must be rejected with -EROFS
        let rep = fs.handle_fuse(&make_hdr(FUSE_UNLINK, 5, ROOT_INODE, b"proj\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EROFS);

        // Hard link shares the same FUSE nodeid (#1073 Scenario 7)
        std::fs::hard_link(dir.join("hello.txt"), dir.join("hello-hl.txt")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 6, proj_ino, b"hello-hl.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let hl_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        assert_eq!(hl_ino, file_ino);

        // Atomic safe-write rename replaces the file with a new host inode -> new FUSE nodeid (#1073)
        std::fs::write(dir.join(".hello.tmp"), b"replaced").unwrap();
        std::fs::rename(dir.join(".hello.tmp"), dir.join("hello.txt")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 7, proj_ino, b"hello.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let new_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        assert_ne!(new_ino, file_ino);

        // Host directory rename (`mv a b`) rewrites cached descendant paths (#1044)
        std::fs::create_dir_all(dir.join("a/sub")).unwrap();
        std::fs::write(dir.join("a/sub/g"), b"deep").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 8, proj_ino, b"a\0")).unwrap();
        let a_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 9, a_ino, b"sub\0")).unwrap();
        let sub_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::rename(dir.join("a"), dir.join("b")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 10, proj_ino, b"b\0")).unwrap();
        assert_eq!(u64::from_le_bytes(rep[16..24].try_into().unwrap()), a_ino);
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 11, sub_ino, b"g\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        // OPENDIR snapshots lazily at READDIR(offset=0), so concurrent creates
        // after OPENDIR are visible when listing starts.
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPENDIR, 12, proj_ino, &[0u8; 8])).unwrap();
        let dfh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::write(dir.join("after-opendir.txt"), b"x").unwrap();
        let mut rd_in = Vec::new();
        rd_in.extend_from_slice(&dfh.to_le_bytes());
        rd_in.extend_from_slice(&0u64.to_le_bytes());
        rd_in.extend_from_slice(&4096u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_READDIR, 13, proj_ino, &rd_in)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert!(rep[16..].windows(b"after-opendir.txt".len()).any(|w| w == b"after-opendir.txt"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtio_fs_xattrs_rename2_and_dead_node_safety() {
        assert_eq!(macos_to_linux_errno(libc::ENOTSUP), LINUX_EOPNOTSUPP);
        assert_eq!(macos_to_linux_errno(libc::ERANGE), LINUX_ERANGE);

        let dir = std::env::temp_dir().join(format!("kiri-hvf-fs-xattr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"alpha").unwrap();
        std::fs::write(dir.join("b.txt"), b"beta").unwrap();
        std::os::unix::fs::symlink("a.txt", dir.join("lnk")).unwrap();

        let mut fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }],
        });
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"proj\0")).unwrap();
        let proj_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, proj_ino, b"a.txt\0")).unwrap();
        let a_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 3, proj_ino, b"b.txt\0")).unwrap();
        let b_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 4, proj_ino, b"lnk\0")).unwrap();
        let lnk_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // 1. SETXATTR with XATTR_CREATE succeeds once, fails EEXIST second time;
        //    XATTR_REPLACE updates existing value and fails ENODATA on missing attr.
        let make_setx = |name: &[u8], val: &[u8], flags: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&(val.len() as u32).to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b.extend_from_slice(name);
            b.push(0);
            b.extend_from_slice(val);
            b
        };
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 10, a_ino, &make_setx(b"trusted.kiri.owner", b"1000:1000", LINUX_XATTR_CREATE))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 11, a_ino, &make_setx(b"trusted.kiri.owner", b"2000:2000", LINUX_XATTR_CREATE))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EEXIST);
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 12, a_ino, &make_setx(b"trusted.kiri.owner", b"1001:1001", LINUX_XATTR_REPLACE))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 13, a_ino, &make_setx(b"user.missing", b"x", LINUX_XATTR_REPLACE))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENODATA);

        // Symlink XATTR_NOFOLLOW stores on symlink itself, leaving a.txt unchanged.
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 14, lnk_ino, &make_setx(b"trusted.kiri.owner", b"1005:1005", 0))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        // 2. GETXATTR size-0 query, ERANGE on tiny buffer, exact read.
        let make_getx = |name: &[u8], size: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&size.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(name);
            b.push(0);
            b
        };
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 15, a_ino, &make_getx(b"trusted.kiri.owner", 0))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(rep[16..20].try_into().unwrap()), 9);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 16, a_ino, &make_getx(b"trusted.kiri.owner", 4))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ERANGE);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 17, a_ino, &make_getx(b"trusted.kiri.owner", 9))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(&rep[16..], b"1001:1001");
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 18, lnk_ino, &make_getx(b"trusted.kiri.owner", 16))).unwrap();
        assert_eq!(&rep[16..], b"1005:1005");

        // 3. LISTXATTR size-0 + exact read + ERANGE, then REMOVEXATTR.
        let rep = fs.handle_fuse(&make_hdr(FUSE_LISTXATTR, 19, a_ino, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let list_sz = u32::from_le_bytes(rep[16..20].try_into().unwrap());
        assert!(list_sz >= b"trusted.kiri.owner\0".len() as u32);
        let mut lsmall = [0u8; 8];
        lsmall[0..4].copy_from_slice(&4u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LISTXATTR, 20, a_ino, &lsmall)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ERANGE);
        let mut lexact = [0u8; 8];
        lexact[0..4].copy_from_slice(&list_sz.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LISTXATTR, 21, a_ino, &lexact)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert!(rep[16..].windows(b"trusted.kiri.owner\0".len()).any(|w| w == b"trusted.kiri.owner\0"));

        let rep = fs.handle_fuse(&make_hdr(FUSE_REMOVEXATTR, 22, a_ino, b"trusted.kiri.owner\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 23, a_ino, &make_getx(b"trusted.kiri.owner", 0))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENODATA);

        // 4. RENAME2 RENAME_NOREPLACE must NOT overwrite existing target.
        let make_rename2 = |newdir: u64, flags: u32, oldn: &[u8], newn: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(&newdir.to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(oldn);
            b.push(0);
            b.extend_from_slice(newn);
            b.push(0);
            b
        };
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 24, proj_ino, &make_rename2(proj_ino, LINUX_RENAME_NOREPLACE, b"a.txt", b"b.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EEXIST);
        assert_eq!(std::fs::read(dir.join("b.txt")).unwrap(), b"beta");

        // 5. RENAME2 RENAME_EXCHANGE atomically swaps contents and updates cached paths.
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 25, proj_ino, &make_rename2(proj_ino, LINUX_RENAME_EXCHANGE, b"a.txt", b"b.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"beta");
        assert_eq!(std::fs::read(dir.join("b.txt")).unwrap(), b"alpha");

        // 6. Overwriting rename marks overwritten target inode dead so GETATTR returns -ENOENT.
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 26, proj_ino, &make_rename2(proj_ino, 0, b"a.txt", b"b.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 27, a_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENOENT);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 28, b_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        // 7. Unsupported RENAME2 flag returns -EINVAL (never -ENOSYS, which would disable rename2).
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 29, proj_ino, &make_rename2(proj_ino, 0x80, b"b.txt", b"c.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EINVAL);

        // 8. Renaming between two hard links to the same inode is a no-op and keeps the inode live.
        std::fs::hard_link(dir.join("b.txt"), dir.join("b_hl.txt")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 30, proj_ino, &make_rename2(proj_ino, 0, b"b.txt", b"b_hl.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 31, b_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        std::fs::remove_file(dir.join("b_hl.txt")).unwrap();

        // 9. UNLINK marks the unlinked file's node dead so a new file at the same path cannot alias it.
        let rep = fs.handle_fuse(&make_hdr(FUSE_UNLINK, 32, proj_ino, b"b.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        std::fs::write(dir.join("b.txt"), b"recreated").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 33, b_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENOENT);

        // 10. RMDIR marks the removed directory's node dead.
        std::fs::create_dir(dir.join("sub")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 34, proj_ino, b"sub\0")).unwrap();
        let sub_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_RMDIR, 35, proj_ino, b"sub\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        std::fs::create_dir(dir.join("sub")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 36, sub_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENOENT);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

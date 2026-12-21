//! Real ext4 filesystems on loop devices, for the tests that run as root.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// A loop device over a file and the folder it is mounted on; both are let go
/// when it is dropped.
pub struct LoopMountGuard {
    pub dev_path: PathBuf,
    pub mnt: PathBuf,
    mounted: bool,
}

impl LoopMountGuard {
    pub fn attach(backing: &Path, mnt: PathBuf) -> Self {
        const LOOP_CTL_GET_FREE: libc::Ioctl = 0x4C82 as libc::Ioctl;
        const LOOP_SET_FD: libc::Ioctl = 0x4C00 as libc::Ioctl;
        const LOOP_MAJOR: u32 = 7;

        let img_c = super::sys::cstr(backing).unwrap();
        let img_raw = unsafe { libc::open(img_c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        assert!(img_raw >= 0, "open {}: {}", backing.display(), io::Error::last_os_error());
        let img_fd = unsafe { OwnedFd::from_raw_fd(img_raw) };

        let ctl_raw = unsafe { libc::open(c"/dev/loop-control".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        assert!(ctl_raw >= 0, "open /dev/loop-control: {}", io::Error::last_os_error());
        let ctl_fd = unsafe { OwnedFd::from_raw_fd(ctl_raw) };

        for _ in 0..32 {
            let n = unsafe { libc::ioctl(ctl_fd.as_raw_fd(), LOOP_CTL_GET_FREE, 0 as libc::c_ulong) };
            assert!(n >= 0, "LOOP_CTL_GET_FREE: {}", io::Error::last_os_error());
            let dev_path = PathBuf::from(format!("/dev/loop{n}"));
            let dev_c = super::sys::cstr(&dev_path).unwrap();
            let mut lraw = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if lraw < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                let _ = super::sys::mknod(&dev_c, libc::S_IFBLK | 0o660, LOOP_MAJOR, n as u32);
                lraw = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            }
            assert!(lraw >= 0, "open {}: {}", dev_path.display(), io::Error::last_os_error());
            let loop_fd = unsafe { OwnedFd::from_raw_fd(lraw) };
            if unsafe { libc::ioctl(loop_fd.as_raw_fd(), LOOP_SET_FD, img_fd.as_raw_fd() as libc::c_ulong) } == 0 {
                // Close `loop_fd` immediately so Linux 6.5+ `BLK_OPEN_RESTRICT_WRITES`
                // sees no open `O_RDWR` descriptor when `mount(2)` or `e2fsck` opens `/dev/loopN`.
                drop(loop_fd);
                return Self { dev_path, mnt, mounted: false };
            }
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EBUSY),
                "LOOP_SET_FD {}: {}",
                dev_path.display(),
                io::Error::last_os_error()
            );
        }
        panic!("could not claim a free loop device");
    }

    pub fn mount_ext4(&mut self) {
        fs::create_dir_all(&self.mnt).unwrap();
        let dev_c = super::sys::cstr(&self.dev_path).unwrap();
        let mnt_c = super::sys::cstr(&self.mnt).unwrap();
        super::sys::mount(&dev_c, &mnt_c, c"ext4", libc::MS_NOATIME, Some(c"noinit_itable")).unwrap();
        self.mounted = true;
    }

    pub fn umount(&mut self) {
        if self.mounted {
            let mnt_c = super::sys::cstr(&self.mnt).unwrap();
            let until = Instant::now() + Duration::from_secs(5);
            while unsafe { libc::umount2(mnt_c.as_ptr(), 0) } != 0 {
                let e = io::Error::last_os_error();
                assert!(e.raw_os_error() == Some(libc::EBUSY) && Instant::now() < until, "umount {}: {e}", self.mnt.display());
                std::thread::sleep(Duration::from_millis(20));
            }
            self.mounted = false;
        }
    }
}

impl Drop for LoopMountGuard {
    fn drop(&mut self) {
        const LOOP_CLR_FD: libc::Ioctl = 0x4C01 as libc::Ioctl;
        if self.mounted {
            if let Ok(mnt_c) = super::sys::cstr(&self.mnt) {
                unsafe { libc::umount2(mnt_c.as_ptr(), libc::MNT_DETACH) };
            }
        }
        if let Ok(dev_c) = super::sys::cstr(&self.dev_path) {
            let fd = unsafe { libc::open(dev_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd >= 0 {
                unsafe {
                    libc::ioctl(fd, LOOP_CLR_FD, 0 as libc::c_ulong);
                    libc::close(fd);
                }
            }
        }
    }
}

/// Makes `img`, a file of `size_bytes`, an ext4 filesystem. `args` go to mkfs.ext4.
pub fn format_ext4(img: &Path, size_bytes: u64, args: &[&str]) {
    let f = OpenOptions::new().read(true).write(true).create_new(true).open(img).unwrap();
    f.set_len(size_bytes).unwrap();
    drop(f);
    let mkfs = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4", "/bin/mkfs.ext4", "/usr/bin/mkfs.ext4"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .expect("mkfs.ext4 must be installed when running kiri-init root tests");
    let out = Command::new(mkfs)
        .args(["-q", "-F", "-m", "0"])
        .args(args)
        .arg(img)
        .output()
        .unwrap();
    assert!(out.status.success(), "mkfs.ext4 failed: {}", String::from_utf8_lossy(&out.stderr));
}

/// A child another test starts holds this process's open files until it runs its
/// own program, so a file closed here can keep the mount busy for a moment.
#[test]
fn a_child_that_holds_a_file_for_a_moment_does_not_fail_the_unmount() {
    if unsafe { libc::geteuid() } != 0 || super::sys::in_user_namespace() || !Path::new("/dev/loop-control").exists() {
        return;
    }
    let base = std::env::temp_dir().join(format!("kiri-looptest-{}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let img = base.join("a.img");
    format_ext4(&img, 16 << 20, &[]);
    let mut guard = LoopMountGuard::attach(&img, base.join("mnt"));
    guard.mount_ext4();
    let held = fs::File::create(guard.mnt.join("held")).unwrap();
    let mut child = Command::new("sleep").arg("0.3").stdin(held).spawn().unwrap();
    guard.umount();
    child.wait().unwrap();
    drop(guard);
    let _ = fs::remove_dir_all(&base);
}

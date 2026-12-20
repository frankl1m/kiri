//! Virtio-BLK device (device ID 2) backed by a host disk image file.
//!
//! Supports `VIRTIO_BLK_F_FLUSH` (`fsync`), `VIRTIO_BLK_F_BLK_SIZE` (4 KiB),
//! and `VIRTIO_BLK_F_DISCARD` (`fcntl(F_PUNCHHOLE)` so guest `fstrim` reclaims
//! sparse blocks on APFS).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

use super::mem::GuestMemory;
use super::virtio::{VIRTIO_F_VERSION_1, VRING_DESC_F_WRITE, VirtQueue, VirtioDevice};

const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;
const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
const VIRTIO_BLK_F_DISCARD: u64 = 1 << 13;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_GET_ID: u32 = 8;
const VIRTIO_BLK_T_DISCARD: u32 = 11;

const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

const SECTOR_SIZE: u64 = 512;
const APFS_BLOCK_SIZE: u64 = 4096;

#[repr(C)]
struct Fpunchhole {
    fp_flags: libc::c_uint,
    reserved: libc::c_uint,
    fp_offset: libc::off_t,
    fp_length: libc::off_t,
}

pub struct VirtioBlk {
    file: File,
    capacity_sectors: u64,
    config: [u8; 64],
}

impl VirtioBlk {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let len = file.metadata()?.len();
        let capacity_sectors = len / SECTOR_SIZE;
        let mut config = [0u8; 64];
        // 0x00: capacity (u64 LE, 512-byte sectors)
        config[0..8].copy_from_slice(&capacity_sectors.to_le_bytes());
        // 0x14: blk_size (u32 LE) = 4096
        config[0x14..0x18].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        // 0x24: max_discard_sectors (u32 LE) = 1 GiB
        config[0x24..0x28].copy_from_slice(&(0x0020_0000u32).to_le_bytes());
        // 0x28: max_discard_seg (u32 LE) = 128
        config[0x28..0x2c].copy_from_slice(&128u32.to_le_bytes());
        // 0x2c: discard_sector_alignment (u32 LE) = 8 sectors (4096 bytes)
        config[0x2c..0x30].copy_from_slice(&((APFS_BLOCK_SIZE / SECTOR_SIZE) as u32).to_le_bytes());
        Ok(Self { file, capacity_sectors, config })
    }

    fn pread_exact(&self, mut off: u64, buf: &mut [u8]) -> bool {
        let fd = self.file.as_raw_fd();
        let mut done = 0usize;
        while done < buf.len() {
            // SAFETY: valid fd and buffer slice.
            let n = unsafe { libc::pread(fd, buf[done..].as_mut_ptr().cast(), buf.len() - done, off as libc::off_t) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            if n == 0 {
                buf[done..].fill(0);
                return true;
            }
            done += n as usize;
            off += n as u64;
        }
        true
    }

    fn pwrite_exact(&self, mut off: u64, buf: &[u8]) -> bool {
        let fd = self.file.as_raw_fd();
        let mut done = 0usize;
        while done < buf.len() {
            // SAFETY: valid fd and buffer slice.
            let n = unsafe { libc::pwrite(fd, buf[done..].as_ptr().cast(), buf.len() - done, off as libc::off_t) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            if n == 0 {
                return false;
            }
            done += n as usize;
            off += n as u64;
        }
        true
    }

    fn punch_hole(&self, byte_off: u64, byte_len: u64) {
        let start = (byte_off + APFS_BLOCK_SIZE - 1) & !(APFS_BLOCK_SIZE - 1);
        let end = byte_off.saturating_add(byte_len) & !(APFS_BLOCK_SIZE - 1);
        if end <= start {
            return;
        }
        let mut arg = Fpunchhole {
            fp_flags: 0,
            reserved: 0,
            fp_offset: start as libc::off_t,
            fp_length: (end - start) as libc::off_t,
        };
        // SAFETY: `F_PUNCHHOLE` takes `*mut Fpunchhole` on macOS.
        unsafe {
            let _ = libc::fcntl(self.file.as_raw_fd(), libc::F_PUNCHHOLE, &mut arg);
        }
    }
}

impl VirtioDevice for VirtioBlk {
    fn device_id(&self) -> u32 {
        2
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_DISCARD
    }

    fn num_queues(&self) -> usize {
        1
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let off = offset as usize;
        if off >= self.config.len() {
            return 0;
        }
        let mut val = 0u64;
        for i in 0..size.min(8) {
            if let Some(&b) = self.config.get(off + i) {
                val |= (b as u64) << (i * 8);
            }
        }
        val
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        if queue_idx != 0 {
            return false;
        }
        let mut signaled = false;
        while let Some(head) = q.pop_avail(mem) {
            let chain = q.collect_chain(mem, head);
            if chain.len() < 2 {
                q.push_used(mem, head, 0);
                signaled = true;
                continue;
            }
            let hdr_desc = chain[0];
            let status_desc = chain[chain.len() - 1];
            let data_descs = &chain[1..chain.len() - 1];

            let mut hdr = [0u8; 16];
            let mut status = VIRTIO_BLK_S_IOERR;
            let mut written_bytes: u32 = 1; // status byte

            if hdr_desc.len >= 16 && mem.read_bytes(hdr_desc.addr, &mut hdr).is_ok() {
                let req_type = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
                let sector = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                match req_type {
                    VIRTIO_BLK_T_IN => {
                        let mut off = sector.saturating_mul(SECTOR_SIZE);
                        let mut ok = true;
                        for d in data_descs {
                            if d.flags & VRING_DESC_F_WRITE == 0 {
                                ok = false;
                                break;
                            }
                            let len = d.len as usize;
                            if off.saturating_add(len as u64) > self.capacity_sectors.saturating_mul(SECTOR_SIZE) {
                                ok = false;
                                break;
                            }
                            let mut buf = vec![0u8; len];
                            if !self.pread_exact(off, &mut buf) || mem.write_bytes(d.addr, &buf).is_err() {
                                ok = false;
                                break;
                            }
                            off += len as u64;
                            written_bytes = written_bytes.saturating_add(len as u32);
                        }
                        status = if ok { VIRTIO_BLK_S_OK } else { VIRTIO_BLK_S_IOERR };
                    }
                    VIRTIO_BLK_T_OUT => {
                        let mut off = sector.saturating_mul(SECTOR_SIZE);
                        let mut ok = true;
                        for d in data_descs {
                            let len = d.len as usize;
                            if off.saturating_add(len as u64) > self.capacity_sectors.saturating_mul(SECTOR_SIZE) {
                                ok = false;
                                break;
                            }
                            let mut buf = vec![0u8; len];
                            if mem.read_bytes(d.addr, &mut buf).is_err() || !self.pwrite_exact(off, &buf) {
                                ok = false;
                                break;
                            }
                            off += len as u64;
                        }
                        status = if ok { VIRTIO_BLK_S_OK } else { VIRTIO_BLK_S_IOERR };
                    }
                    VIRTIO_BLK_T_FLUSH => {
                        // SAFETY: valid file descriptor.
                        let ok = unsafe { libc::fsync(self.file.as_raw_fd()) == 0 };
                        status = if ok { VIRTIO_BLK_S_OK } else { VIRTIO_BLK_S_IOERR };
                    }
                    VIRTIO_BLK_T_GET_ID => {
                        let id = b"kiri-data\0";
                        if let Some(d) = data_descs.first() {
                            let n = (d.len as usize).min(id.len());
                            if mem.write_bytes(d.addr, &id[..n]).is_ok() {
                                written_bytes = written_bytes.saturating_add(n as u32);
                                status = VIRTIO_BLK_S_OK;
                            }
                        } else {
                            status = VIRTIO_BLK_S_OK;
                        }
                    }
                    VIRTIO_BLK_T_DISCARD => {
                        let mut ok = true;
                        for d in data_descs {
                            let len = d.len as usize;
                            let mut buf = vec![0u8; len];
                            if mem.read_bytes(d.addr, &mut buf).is_err() {
                                ok = false;
                                break;
                            }
                            for seg in buf.as_chunks::<16>().0 {
                                let seg_sector = u64::from_le_bytes(seg[0..8].try_into().unwrap());
                                let num_sectors = u32::from_le_bytes(seg[8..12].try_into().unwrap()) as u64;
                                self.punch_hole(seg_sector.saturating_mul(SECTOR_SIZE), num_sectors.saturating_mul(SECTOR_SIZE));
                            }
                        }
                        status = if ok { VIRTIO_BLK_S_OK } else { VIRTIO_BLK_S_IOERR };
                    }
                    _ => {
                        status = VIRTIO_BLK_S_UNSUPP;
                    }
                }
            }

            let _ = mem.write_bytes(status_desc.addr, &[status]);
            q.push_used(mem, head, written_bytes);
            signaled = true;
        }
        signaled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtio_blk_config_reports_sectors_and_discard_geometry() {
        let path = std::env::temp_dir().join(format!("kiri-hvf-blk-test-{}.img", std::process::id()));
        let f = File::create(&path).unwrap();
        f.set_len(16 << 20).unwrap();
        drop(f);

        let blk = VirtioBlk::open(&path).unwrap();
        assert_eq!(blk.read_config(0, 8), (16 << 20) / SECTOR_SIZE);
        assert_eq!(blk.read_config(0x14, 4), APFS_BLOCK_SIZE);
        assert_eq!(blk.read_config(0x2c, 4), APFS_BLOCK_SIZE / SECTOR_SIZE);
        assert_ne!(blk.device_features() & VIRTIO_BLK_F_DISCARD, 0);
        assert_ne!(blk.device_features() & VIRTIO_BLK_F_FLUSH, 0);
        let _ = std::fs::remove_file(&path);
    }
}

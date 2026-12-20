//! Virtio-RNG device (device ID 4) backed by macOS `getentropy(2)`.

use super::mem::GuestMemory;
use super::virtio::{VIRTIO_F_VERSION_1, VirtQueue, VirtioDevice};

#[derive(Default)]
pub struct VirtioRng;

impl VirtioRng {
    pub fn new() -> Self {
        Self
    }
}

impl VirtioDevice for VirtioRng {
    fn device_id(&self) -> u32 {
        4
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        1
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        if queue_idx != 0 {
            return false;
        }
        let mut signaled = false;
        while let Some(head) = q.pop_avail(mem) {
            let chain = q.collect_chain(mem, head);
            let mut total = 0u32;
            for d in chain {
                let len = d.len as usize;
                if len == 0 {
                    continue;
                }
                let mut buf = vec![0u8; len];
                let mut off = 0usize;
                let mut ok = true;
                while off < len {
                    let chunk = (len - off).min(256);
                    // SAFETY: valid slice of <= 256 bytes, macOS `getentropy` limit.
                    if unsafe { libc::getentropy(buf[off..].as_mut_ptr().cast(), chunk) } != 0 {
                        ok = false;
                        break;
                    }
                    off += chunk;
                }
                if ok && mem.write_bytes(d.addr, &buf).is_ok() {
                    total = total.saturating_add(len as u32);
                }
            }
            q.push_used(mem, head, total);
            signaled = true;
        }
        signaled
    }
}

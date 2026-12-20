//! Virtio-NET device (device ID 1) for the hvf backend, in front of the
//! userspace NAT stack in [`crate::usernet`].

use std::sync::{Arc, Mutex};

pub use crate::usernet::{NetHost, parse_mac, spawn_net_worker};
use crate::usernet::GuestLink;

use super::mem::GuestMemory;
use super::virtio::{VIRTIO_F_VERSION_1, VirtQueue, VirtioDevice, VirtioMmio};

const VIRTIO_NET_F_MAC: u64 = 1 << 5;
const VIRTIO_NET_F_STATUS: u64 = 1 << 16;
const VIRTIO_NET_S_LINK_UP: u16 = 1;
const NET_HDR_LEN: usize = 12;

pub struct VirtioNet {
    mac: [u8; 6],
    host: Arc<NetHost>,
}

impl VirtioNet {
    pub fn new(mac: [u8; 6], host: Arc<NetHost>) -> Self {
        Self { mac, host }
    }
}

impl VirtioDevice for VirtioNet {
    fn device_id(&self) -> u32 {
        1
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS
    }

    fn num_queues(&self) -> usize {
        // 0 = rx, 1 = tx
        2
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let mut cfg = [0u8; 8];
        cfg[0..6].copy_from_slice(&self.mac);
        cfg[6..8].copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());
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
        let mut signaled = false;
        match queue_idx {
            // Queue 0: RX (host -> guest)
            0 => {
                while let Some(frame) = self.host.pop_rx() {
                    let Some(head) = q.pop_avail(mem) else {
                        self.host.unpop_rx(frame);
                        break;
                    };
                    let chain = q.collect_chain(mem, head);
                    let mut buf = Vec::with_capacity(NET_HDR_LEN + frame.len());
                    buf.extend_from_slice(&[0u8; NET_HDR_LEN]);
                    buf.extend_from_slice(&frame);

                    let mut off = 0usize;
                    for d in chain {
                        if off >= buf.len() {
                            break;
                        }
                        let cap = (d.len as usize).min(buf.len() - off);
                        if mem.write_bytes(d.addr, &buf[off..off + cap]).is_ok() {
                            off += cap;
                        }
                    }
                    q.push_used(mem, head, off as u32);
                    signaled = true;
                }
            }
            // Queue 1: TX (guest -> host)
            1 => {
                let mut had_tx = false;
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    let mut raw = Vec::new();
                    for d in chain {
                        let len = d.len as usize;
                        if len > 0 {
                            let start = raw.len();
                            raw.resize(start + len, 0);
                            if mem.read_bytes(d.addr, &mut raw[start..]).is_err() {
                                raw.truncate(start);
                            }
                        }
                    }
                    q.push_used(mem, head, 0);
                    signaled = true;
                    if raw.len() > NET_HDR_LEN {
                        self.host.from_guest(&raw[NET_HDR_LEN..]);
                        had_tx = true;
                    }
                }
                if had_tx {
                    self.host.wake();
                }
            }
            _ => {}
        }
        signaled
    }
}

/// The virtio device as the NAT worker's [`GuestLink`]: frames reach the
/// guest through its receive queue.
pub struct VirtioLink(pub Arc<Mutex<VirtioMmio<VirtioNet>>>);

impl GuestLink for VirtioLink {
    fn deliver(&mut self, _host: &NetHost) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).try_deliver_rx();
    }
}

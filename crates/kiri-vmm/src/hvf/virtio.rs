//! Virtio-MMIO v2 (modern) transport, split virtqueue engine, and Phase 0
//! devices (`VirtioConsole` and `VirtioBalloon` with `VIRTIO_BALLOON_F_REPORTING`).

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::ffi::GicApi;
use super::mem::GuestMemory;

const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_MMIO_VERSION: u32 = 2;
const VIRTIO_VENDOR_KIRI: u32 = 0x4b49_5249; // "KIRI"

pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
const VIRTIO_BALLOON_F_MUST_TELL_HOST: u64 = 1 << 0;
const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: u64 = 1 << 2;
const VIRTIO_BALLOON_F_REPORTING: u64 = 1 << 5;

const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
const VRING_DESC_F_INDIRECT: u16 = 4;

const IRQ_VRING: u32 = 1 << 0;
const IRQ_CONFIG: u32 = 1 << 1;

const QUEUE_MAX: u16 = 256;

#[derive(Clone, Copy)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[derive(Default)]
pub struct VirtQueue {
    num: u16,
    ready: bool,
    desc_addr: u64,
    avail_addr: u64,
    used_addr: u64,
    last_avail_idx: u16,
    used_idx: u16,
}

impl VirtQueue {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn read_desc(&self, mem: &GuestMemory, table_addr: u64, idx: u16) -> Option<Desc> {
        let off = table_addr + (idx as u64) * 16;
        let addr = mem.read_u64(off)?;
        let len = mem.read_u32(off + 8)?;
        let flags = mem.read_u16(off + 12)?;
        let next = mem.read_u16(off + 14)?;
        Some(Desc { addr, len, flags, next })
    }

    pub fn pop_avail(&mut self, mem: &GuestMemory) -> Option<u16> {
        if !self.ready || self.num == 0 {
            return None;
        }
        std::sync::atomic::fence(Ordering::Acquire);
        let avail_idx = mem.read_u16(self.avail_addr + 2)?;
        if avail_idx == self.last_avail_idx {
            return None;
        }
        let ring_slot = (self.last_avail_idx % self.num) as u64;
        let head = mem.read_u16(self.avail_addr + 4 + ring_slot * 2)?;
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        Some(head)
    }

    pub fn collect_chain(&self, mem: &GuestMemory, head: u16) -> Vec<Desc> {
        let mut out = Vec::new();
        let mut idx = head;
        let mut steps = 0usize;
        while steps < 512 {
            let Some(d) = self.read_desc(mem, self.desc_addr, idx) else { break };
            if d.flags & VRING_DESC_F_INDIRECT != 0 {
                let count = (d.len / 16) as u16;
                let mut i = 0u16;
                while i < count && out.len() < 512 {
                    let Some(id) = self.read_desc(mem, d.addr, i) else { break };
                    out.push(id);
                    if id.flags & VRING_DESC_F_NEXT == 0 {
                        break;
                    }
                    i = id.next;
                }
                break;
            }
            out.push(d);
            if d.flags & VRING_DESC_F_NEXT == 0 {
                break;
            }
            idx = d.next;
            steps += 1;
        }
        out
    }

    pub fn push_used(&mut self, mem: &GuestMemory, head: u16, len: u32) {
        if !self.ready || self.num == 0 {
            return;
        }
        let slot = (self.used_idx % self.num) as u64;
        let elem_addr = self.used_addr + 4 + slot * 8;
        let _ = mem.write_u32(elem_addr, head as u32);
        let _ = mem.write_u32(elem_addr + 4, len);
        std::sync::atomic::fence(Ordering::Release);
        self.used_idx = self.used_idx.wrapping_add(1);
        let _ = mem.write_u16(self.used_addr + 2, self.used_idx);
    }
}

/// What a device's `read_config` returns for `size` bytes (at most 8) of
/// `config` from `offset`, little-endian. Bytes past its end read as zero.
pub fn config_bytes(config: &[u8], offset: u64, size: usize) -> u64 {
    let tail = usize::try_from(offset).ok().and_then(|o| config.get(o..)).unwrap_or_default();
    tail.iter().take(size.min(8)).enumerate().fold(0, |val, (i, &b)| val | u64::from(b) << (i * 8))
}

pub trait VirtioDevice: Send {
    fn device_id(&self) -> u32;
    fn device_features(&self) -> u64;
    fn num_queues(&self) -> usize;
    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let _ = (offset, size);
        0
    }
    fn write_config(&mut self, offset: u64, size: usize, val: u64) {
        let _ = (offset, size, val);
    }
    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool;
}

pub struct VirtioMmio<D: VirtioDevice> {
    pub base: u64,
    pub size: u64,
    irq_intid: u32,
    gic: &'static GicApi,
    mem: Arc<GuestMemory>,
    dev_features_sel: u32,
    drv_features_sel: u32,
    drv_features: u64,
    queue_sel: u32,
    queues: Vec<VirtQueue>,
    irq_status: u32,
    status: u32,
    config_gen: u32,
    pub dev: D,
}

impl<D: VirtioDevice> VirtioMmio<D> {
    pub fn new(base: u64, size: u64, irq_intid: u32, gic: &'static GicApi, mem: Arc<GuestMemory>, dev: D) -> Self {
        let nq = dev.num_queues();
        let mut queues = Vec::with_capacity(nq);
        for _ in 0..nq {
            queues.push(VirtQueue::default());
        }
        Self {
            base,
            size,
            irq_intid,
            gic,
            mem,
            dev_features_sel: 0,
            drv_features_sel: 0,
            drv_features: 0,
            queue_sel: 0,
            queues,
            irq_status: 0,
            status: 0,
            config_gen: 0,
            dev,
        }
    }

    fn update_irq(&self) {
        let level = self.irq_status != 0;
        // SAFETY: `gic` was created before vCPUs; `irq_intid` is a valid SPI.
        unsafe {
            let _ = (self.gic.set_spi)(self.irq_intid, level);
        }
    }

    pub fn signal_config_change(&mut self) {
        self.config_gen = self.config_gen.wrapping_add(1);
        self.irq_status |= IRQ_CONFIG;
        self.update_irq();
    }

    pub fn try_deliver_rx(&mut self) {
        if let Some(q) = self.queues.get_mut(0)
            && self.dev.handle_queue(0, q, &self.mem)
        {
            self.irq_status |= IRQ_VRING;
            self.update_irq();
        }
    }

    pub fn mmio_read(&self, offset: u64, size: usize) -> u64 {
        if offset >= 0x100 {
            return self.dev.read_config(offset - 0x100, size);
        }
        match offset {
            0x000 => VIRTIO_MMIO_MAGIC as u64,
            0x004 => VIRTIO_MMIO_VERSION as u64,
            0x008 => self.dev.device_id() as u64,
            0x00c => VIRTIO_VENDOR_KIRI as u64,
            0x010 => {
                let f = self.dev.device_features();
                match self.dev_features_sel {
                    0 => f as u32 as u64,
                    1 => (f >> 32) as u32 as u64,
                    _ => 0,
                }
            }
            0x034 => {
                if (self.queue_sel as usize) < self.queues.len() {
                    QUEUE_MAX as u64
                } else {
                    0
                }
            }
            0x044 => self.queues.get(self.queue_sel as usize).map_or(0, |q| u64::from(q.ready)),
            0x060 => self.irq_status as u64,
            0x070 => self.status as u64,
            0x0fc => self.config_gen as u64,
            _ => 0,
        }
    }

    pub fn mmio_write(&mut self, offset: u64, size: usize, val: u64) {
        if offset >= 0x100 {
            self.dev.write_config(offset - 0x100, size, val);
            return;
        }
        let v32 = val as u32;
        match offset {
            0x014 => self.dev_features_sel = v32,
            0x020 => match self.drv_features_sel {
                0 => self.drv_features = (self.drv_features & 0xffff_ffff_0000_0000) | (v32 as u64),
                1 => self.drv_features = (self.drv_features & 0x0000_0000_ffff_ffff) | ((v32 as u64) << 32),
                _ => {}
            },
            0x024 => self.drv_features_sel = v32,
            0x030 => self.queue_sel = v32,
            0x038 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.num = (v32 as u16).min(QUEUE_MAX);
                }
            }
            0x044 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.ready = v32 != 0;
                }
            }
            0x050 => {
                let qidx = v32 as usize;
                if let Some(q) = self.queues.get_mut(qidx)
                    && self.dev.handle_queue(qidx, q, &self.mem)
                {
                    self.irq_status |= IRQ_VRING;
                    self.update_irq();
                }
            }
            0x064 => {
                self.irq_status &= !v32;
                self.update_irq();
            }
            0x070 => {
                if v32 == 0 {
                    self.status = 0;
                    self.irq_status = 0;
                    self.update_irq();
                    for q in &mut self.queues {
                        q.reset();
                    }
                } else {
                    self.status = v32;
                }
            }
            0x080 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.desc_addr = (q.desc_addr & 0xffff_ffff_0000_0000) | (v32 as u64);
                }
            }
            0x084 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.desc_addr = (q.desc_addr & 0x0000_0000_ffff_ffff) | ((v32 as u64) << 32);
                }
            }
            0x090 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.avail_addr = (q.avail_addr & 0xffff_ffff_0000_0000) | (v32 as u64);
                }
            }
            0x094 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.avail_addr = (q.avail_addr & 0x0000_0000_ffff_ffff) | ((v32 as u64) << 32);
                }
            }
            0x0a0 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.used_addr = (q.used_addr & 0xffff_ffff_0000_0000) | (v32 as u64);
                }
            }
            0x0a4 => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.used_addr = (q.used_addr & 0x0000_0000_ffff_ffff) | ((v32 as u64) << 32);
                }
            }
            _ => {}
        }
    }
}

pub type OutputCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Virtio Console (`hvc0`) with optional host sink fd + callback + host-to-guest input queue.
pub struct VirtioConsole {
    rx_pending: Arc<Mutex<VecDeque<u8>>>,
    echo_stdout: bool,
    sink: Option<std::os::fd::OwnedFd>,
    on_output: Option<OutputCallback>,
    first_tx_seen: Arc<AtomicBool>,
}

impl VirtioConsole {
    pub fn new(rx_pending: Arc<Mutex<VecDeque<u8>>>, echo_stdout: bool, on_output: OutputCallback) -> Self {
        Self {
            rx_pending,
            echo_stdout,
            sink: None,
            on_output: Some(on_output),
            first_tx_seen: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_sink(rx_pending: Arc<Mutex<VecDeque<u8>>>, sink: Option<std::os::fd::OwnedFd>) -> Self {
        Self {
            rx_pending,
            echo_stdout: false,
            sink,
            on_output: None,
            first_tx_seen: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl VirtioDevice for VirtioConsole {
    fn device_id(&self) -> u32 {
        3
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        2
    }

    fn read_config(&self, offset: u64, _size: usize) -> u64 {
        match offset {
            0 => 80, // cols
            2 => 24, // rows
            _ => 0,
        }
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        let mut signaled = false;
        match queue_idx {
            // Queue 0: RX (host -> guest)
            0 => {
                let mut rx = self.rx_pending.lock().unwrap_or_else(|e| e.into_inner());
                while !rx.is_empty() {
                    let Some(head) = q.pop_avail(mem) else { break };
                    let chain = q.collect_chain(mem, head);
                    let mut written = 0u32;
                    for d in chain {
                        let cap = (d.len as usize).min(rx.len());
                        if cap == 0 {
                            break;
                        }
                        let mut buf = vec![0u8; cap];
                        for b in &mut buf {
                            *b = rx.pop_front().unwrap();
                        }
                        if mem.write_bytes(d.addr, &buf).is_ok() {
                            written += cap as u32;
                        }
                    }
                    q.push_used(mem, head, written);
                    signaled = true;
                }
            }
            // Queue 1: TX (guest -> host)
            1 => {
                let mut chunk = Vec::new();
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    for d in chain {
                        if d.len > 0 {
                            let start = chunk.len();
                            chunk.resize(start + d.len as usize, 0);
                            if mem.read_bytes(d.addr, &mut chunk[start..]).is_err() {
                                chunk.truncate(start);
                            }
                        }
                    }
                    q.push_used(mem, head, 0);
                    signaled = true;
                }
                if !chunk.is_empty() {
                    self.first_tx_seen.store(true, Ordering::Relaxed);
                    if let Some(fd) = &self.sink {
                        use std::os::fd::AsRawFd;
                        // SAFETY: valid owned fd for console log capture.
                        unsafe {
                            let _ = libc::write(fd.as_raw_fd(), chunk.as_ptr().cast(), chunk.len());
                        }
                    }
                    if self.echo_stdout {
                        let _ = std::io::stdout().write_all(&chunk);
                        let _ = std::io::stdout().flush();
                    }
                    if let Some(cb) = &self.on_output {
                        cb(&chunk);
                    }
                }
            }
            _ => {}
        }
        signaled
    }
}

/// Virtio Balloon with `VIRTIO_BALLOON_F_REPORTING` (free page reporting) and
/// traditional inflate/deflate queues.
#[derive(Default)]
pub struct VirtioBalloon {
    /// Target number of 4 KiB pages for the balloon (`num_pages` config field).
    pub num_pages: u32,
    /// Actual number of 4 KiB pages reported by the guest (`actual` config field).
    pub actual: u32,
}

impl VirtioBalloon {
    pub fn new() -> Self {
        Self { num_pages: 0, actual: 0 }
    }
}

impl VirtioDevice for VirtioBalloon {
    fn device_id(&self) -> u32 {
        5
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_BALLOON_F_MUST_TELL_HOST | VIRTIO_BALLOON_F_DEFLATE_ON_OOM | VIRTIO_BALLOON_F_REPORTING
    }

    fn num_queues(&self) -> usize {
        // 0 = inflateq, 1 = deflateq, 2 = reporting_vq (since stats & free_page_hint are disabled)
        3
    }

    fn read_config(&self, offset: u64, _size: usize) -> u64 {
        match offset {
            0 => self.num_pages as u64,
            4 => self.actual as u64,
            _ => 0,
        }
    }

    fn write_config(&mut self, offset: u64, _size: usize, val: u64) {
        if offset == 4 {
            self.actual = val as u32;
        }
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        let mut signaled = false;
        match queue_idx {
            // Queue 0: traditional inflate (array of u32 4 KiB PFNs)
            0 => {
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    for d in chain {
                        let count = (d.len as usize) / 4;
                        let mut buf = vec![0u8; count * 4];
                        if mem.read_bytes(d.addr, &mut buf).is_ok() {
                            // Coalesce contiguous 4 KiB PFNs into runs before calling reclaim().
                            let mut run_start: Option<u64> = None;
                            let mut run_len: usize = 0;
                            for c in buf.as_chunks::<4>().0 {
                                let gpa = (u32::from_le_bytes(*c) as u64) << 12;
                                match run_start {
                                    Some(s) if s + (run_len as u64) == gpa => run_len += 4096,
                                    Some(s) => {
                                        mem.reclaim(s, run_len);
                                        run_start = Some(gpa);
                                        run_len = 4096;
                                    }
                                    None => {
                                        run_start = Some(gpa);
                                        run_len = 4096;
                                    }
                                }
                            }
                            if let Some(s) = run_start {
                                mem.reclaim(s, run_len);
                            }
                        }
                    }
                    q.push_used(mem, head, 0);
                    signaled = true;
                }
            }
            // Queue 1: traditional deflate
            1 => {
                while let Some(head) = q.pop_avail(mem) {
                    q.push_used(mem, head, 0);
                    signaled = true;
                }
            }
            // Queue 2: free page reporting (scatter-gather list of free 2 MiB+ buddy blocks!)
            2 => {
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    for d in chain {
                        mem.reclaim(d.addr, d.len as usize);
                    }
                    q.push_used(mem, head, 0);
                    signaled = true;
                }
            }
            _ => {}
        }
        signaled
    }
}

#[cfg(test)]
mod tests {
    use super::config_bytes;

    #[test]
    fn config_space_is_read_little_endian_and_zero_past_its_end() {
        let config = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        assert_eq!(config_bytes(&config, 0, 1), 0x01);
        assert_eq!(config_bytes(&config, 2, 2), 0x0403);
        assert_eq!(config_bytes(&config, 0, 8), 0x0807_0605_0403_0201);
        assert_eq!(config_bytes(&config, 9, 4), 0x0a, "partly past the end");
        assert_eq!(config_bytes(&config, 10, 4), 0);
        assert_eq!(config_bytes(&config, u64::MAX, 8), 0);
    }
}

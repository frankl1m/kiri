//! Guest physical memory management and live macOS host page reclaim.

use std::ffi::c_void;
use std::io;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use super::ffi::{
    HV_ALLOCATE_DEFAULT, HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE, MADV_FREE, MADV_FREE_REUSABLE,
    hv_err, hv_vm_allocate, hv_vm_deallocate, hv_vm_map, hv_vm_unmap,
};

pub const RAM_BASE: u64 = 0x8000_0000;
pub const HOST_PAGE_SIZE: usize = 16384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocKind {
    Mmap,
    HvAllocate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimMode {
    None,
    MadvFree,
    MadvFreeReusable,
    UnmapReusable,
    RemapZero,
}

#[derive(Debug)]
pub struct GuestMemory {
    base_ptr: *mut u8,
    size: usize,
    alloc_kind: AllocKind,
    reclaim_mode: ReclaimMode,
    /// Serializes `hv_vm_unmap` / `mmap(MAP_FIXED)` / `hv_vm_map` for `RemapZero`.
    remap_lock: Mutex<()>,
    pub reclaimed_bytes: AtomicU64,
    pub reclaim_calls: AtomicU64,
    pub reclaim_errors: AtomicU64,
}

// SAFETY: `base_ptr` points to a fixed guest RAM allocation kept mapped for the
// lifetime of `GuestMemory`; guest vCPUs and device threads access guest RAM
// concurrently through shared-memory semantics.
unsafe impl Send for GuestMemory {}
unsafe impl Sync for GuestMemory {}

impl GuestMemory {
    pub fn new(size_bytes: usize, alloc_kind: AllocKind, reclaim_mode: ReclaimMode) -> io::Result<Self> {
        let size = (size_bytes + HOST_PAGE_SIZE - 1) & !(HOST_PAGE_SIZE - 1);
        let base_ptr = match alloc_kind {
            AllocKind::Mmap => {
                // SAFETY: anonymous private mapping, 16 KiB aligned by macOS.
                let p = unsafe {
                    libc::mmap(
                        ptr::null_mut(),
                        size,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANON,
                        -1,
                        0,
                    )
                };
                if p == libc::MAP_FAILED {
                    return Err(io::Error::last_os_error());
                }
                p.cast::<u8>()
            }
            AllocKind::HvAllocate => {
                let mut p: *mut c_void = ptr::null_mut();
                // SAFETY: valid out-pointer; size is a multiple of HOST_PAGE_SIZE.
                hv_err("hv_vm_allocate", unsafe { hv_vm_allocate(&mut p, size, HV_ALLOCATE_DEFAULT) })?;
                p.cast::<u8>()
            }
        };

        let map_res = hv_err("hv_vm_map", unsafe {
            hv_vm_map(
                base_ptr.cast::<c_void>(),
                RAM_BASE,
                size,
                HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
            )
        });
        if let Err(e) = map_res {
            unsafe {
                match alloc_kind {
                    AllocKind::Mmap => {
                        libc::munmap(base_ptr.cast::<c_void>(), size);
                    }
                    AllocKind::HvAllocate => {
                        let _ = hv_vm_deallocate(base_ptr.cast::<c_void>(), size);
                    }
                }
            }
            return Err(e);
        }

        Ok(Self {
            base_ptr,
            size,
            alloc_kind,
            reclaim_mode,
            remap_lock: Mutex::new(()),
            reclaimed_bytes: AtomicU64::new(0),
            reclaim_calls: AtomicU64::new(0),
            reclaim_errors: AtomicU64::new(0),
        })
    }

    pub fn size(&self) -> usize {
        self.size
    }

    #[inline]
    pub fn gpa_to_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let off = gpa.checked_sub(RAM_BASE)?;
        let off = usize::try_from(off).ok()?;
        let end = off.checked_add(len)?;
        if end > self.size {
            return None;
        }
        // SAFETY: `off..end` is strictly within `self.size`.
        Some(unsafe { self.base_ptr.add(off) })
    }

    pub fn write_bytes(&self, gpa: u64, data: &[u8]) -> io::Result<()> {
        let dst = self
            .gpa_to_ptr(gpa, data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("guest write out of bounds: {gpa:#x}+{}", data.len())))?;
        // SAFETY: bounds checked above; `data` does not overlap guest RAM.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len()) };
        Ok(())
    }

    pub fn read_bytes(&self, gpa: u64, out: &mut [u8]) -> io::Result<()> {
        let src = self
            .gpa_to_ptr(gpa, out.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("guest read out of bounds: {gpa:#x}+{}", out.len())))?;
        // SAFETY: bounds checked above.
        unsafe { ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len()) };
        Ok(())
    }

    pub fn read_u16(&self, gpa: u64) -> Option<u16> {
        let mut b = [0u8; 2];
        self.read_bytes(gpa, &mut b).ok()?;
        Some(u16::from_le_bytes(b))
    }

    pub fn write_u16(&self, gpa: u64, v: u16) -> Option<()> {
        self.write_bytes(gpa, &v.to_le_bytes()).ok()
    }

    pub fn read_u32(&self, gpa: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read_bytes(gpa, &mut b).ok()?;
        Some(u32::from_le_bytes(b))
    }

    pub fn write_u32(&self, gpa: u64, v: u32) -> Option<()> {
        self.write_bytes(gpa, &v.to_le_bytes()).ok()
    }

    pub fn read_u64(&self, gpa: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read_bytes(gpa, &mut b).ok()?;
        Some(u64::from_le_bytes(b))
    }

    /// Reclaims a guest-reported free range `[gpa, gpa + len)` back to macOS,
    /// trimming inward to 16 KiB host page boundaries so adjacent live pages
    /// are never touched.
    pub fn reclaim(&self, gpa: u64, len: usize) {
        if self.reclaim_mode == ReclaimMode::None || len < HOST_PAGE_SIZE {
            return;
        }
        let Some(off) = gpa.checked_sub(RAM_BASE).and_then(|o| usize::try_from(o).ok()) else {
            return;
        };
        let Some(end) = off.checked_add(len) else {
            return;
        };
        if end > self.size {
            return;
        }
        // Align inward to 16 KiB host page boundaries.
        let Some((aligned_start, aligned_len)) = align_inward(off, len, HOST_PAGE_SIZE) else {
            return;
        };
        // SAFETY: `aligned_start..aligned_end` is inside `self.size` and 16 KiB aligned.
        let hva = unsafe { self.base_ptr.add(aligned_start) }.cast::<c_void>();
        let aligned_gpa = RAM_BASE + aligned_start as u64;

        let ok = match self.reclaim_mode {
            ReclaimMode::None => true,
            ReclaimMode::MadvFree => unsafe { libc::madvise(hva, aligned_len, MADV_FREE) == 0 },
            ReclaimMode::MadvFreeReusable => unsafe { libc::madvise(hva, aligned_len, MADV_FREE_REUSABLE) == 0 },
            ReclaimMode::UnmapReusable => {
                let _g = self.remap_lock.lock().unwrap_or_else(|e| e.into_inner());
                unsafe {
                    if hv_vm_unmap(aligned_gpa, aligned_len) != 0 {
                        false
                    } else {
                        let advised = libc::madvise(hva, aligned_len, MADV_FREE_REUSABLE) == 0;
                        let mapped = hv_vm_map(
                            hva,
                            aligned_gpa,
                            aligned_len,
                            HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                        ) == 0;
                        advised && mapped
                    }
                }
            }
            ReclaimMode::RemapZero => {
                let _g = self.remap_lock.lock().unwrap_or_else(|e| e.into_inner());
                unsafe {
                    if hv_vm_unmap(aligned_gpa, aligned_len) != 0 {
                        false
                    } else {
                        let p = libc::mmap(
                            hva,
                            aligned_len,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                            -1,
                            0,
                        );
                        let remapped = p != libc::MAP_FAILED;
                        let mapped = hv_vm_map(
                            hva,
                            aligned_gpa,
                            aligned_len,
                            HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                        ) == 0;
                        remapped && mapped
                    }
                }
            }
        };

        if ok {
            self.reclaimed_bytes.fetch_add(aligned_len as u64, Ordering::Relaxed);
            self.reclaim_calls.fetch_add(1, Ordering::Relaxed);
        } else {
            self.reclaim_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        unsafe {
            let _ = hv_vm_unmap(RAM_BASE, self.size);
            match self.alloc_kind {
                AllocKind::Mmap => {
                    libc::munmap(self.base_ptr.cast::<c_void>(), self.size);
                }
                AllocKind::HvAllocate => {
                    let _ = hv_vm_deallocate(self.base_ptr.cast::<c_void>(), self.size);
                }
            }
        }
    }
}

/// Trims `[off, off + len)` inward to multiples of `page_size` so host page
/// reclaim never touches adjacent live guest pages.
fn align_inward(off: usize, len: usize, page_size: usize) -> Option<(usize, usize)> {
    let end = off.checked_add(len)?;
    let start = (off.checked_add(page_size - 1)?) & !(page_size - 1);
    let end = end & !(page_size - 1);
    (end > start).then_some((start, end - start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_inward_never_expands_past_guest_range() {
        // Exact 2 MiB block aligned to 16 KiB
        assert_eq!(align_inward(0x20_0000, 0x20_0000, HOST_PAGE_SIZE), Some((0x20_0000, 0x20_0000)));
        // Unaligned 4 KiB-offset 32 KiB range -> trims to the single enclosed 16 KiB page
        assert_eq!(align_inward(4096, 32768, HOST_PAGE_SIZE), Some((16384, 16384)));
        // Range smaller than one full enclosed 16 KiB host page -> None
        assert_eq!(align_inward(4096, 16384, HOST_PAGE_SIZE), None);
        assert_eq!(align_inward(0, 12288, HOST_PAGE_SIZE), None);
    }
}

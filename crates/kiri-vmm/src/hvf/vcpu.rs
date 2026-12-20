//! ARM64 vCPU execution loop: MMIO data-abort decoding, PSCI 1.0 over HVC,
//! SMP secondary bring-up, and clean shutdown.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};

use super::blk::VirtioBlk;
use super::ffi::{
    HV_EXIT_REASON_CANCELED, HV_EXIT_REASON_EXCEPTION, HV_EXIT_REASON_VTIMER_ACTIVATED, HV_REG_CPSR, HV_REG_PC,
    HV_REG_X0, HV_REG_X1, HV_REG_X2, HV_REG_X3, HV_SYS_REG_MPIDR_EL1, hv_err, hv_vcpu_create, hv_vcpu_destroy,
    hv_vcpu_exit_t, hv_vcpu_get_reg, hv_vcpu_run, hv_vcpu_set_reg, hv_vcpu_set_sys_reg, hv_vcpu_set_vtimer_mask,
    hv_vcpu_t, hv_vcpus_exit,
};
use super::fs::VirtioFs;
use super::net::VirtioNet;
use super::rng::VirtioRng;
use super::virtio::{VirtioBalloon, VirtioConsole, VirtioMmio};
use super::vsock::VirtioVsock;

// ARM64 EL1h with DAIF masked (standard Linux boot PSTATE)
const PSTATE_EL1H: u64 = 0x3c5;

// PSCI 1.0 / SMCCC 1.1 function IDs
const SMCCC_VERSION: u32 = 0x8000_0000;
const SMCCC_ARCH_FEATURES: u32 = 0x8000_0001;
const PSCI_VERSION: u32 = 0x8400_0000;
const PSCI_CPU_SUSPEND_32: u32 = 0x8400_0001;
const PSCI_CPU_SUSPEND_64: u32 = 0xc400_0001;
const PSCI_CPU_OFF: u32 = 0x8400_0002;
const PSCI_CPU_ON_32: u32 = 0x8400_0003;
const PSCI_CPU_ON_64: u32 = 0xc400_0003;
const PSCI_AFFINITY_INFO_32: u32 = 0x8400_0004;
const PSCI_AFFINITY_INFO_64: u32 = 0xc400_0004;
const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;
const PSCI_FEATURES: u32 = 0x8400_000a;

const PSCI_RET_SUCCESS: u64 = 0;
const PSCI_RET_NOT_SUPPORTED: u64 = (-1i64) as u64;
const PSCI_RET_INVALID_PARAMS: u64 = (-2i64) as u64;
const PSCI_RET_ALREADY_ON: u64 = (-4i64) as u64;

#[derive(Clone, Copy)]
pub struct CpuStart {
    pub pc: u64,
    pub x0: u64,
}

pub struct CpuWakeSlot {
    state: Mutex<Option<CpuStart>>,
    cv: Condvar,
}

impl CpuWakeSlot {
    pub fn new(initial: Option<CpuStart>) -> Self {
        Self { state: Mutex::new(initial), cv: Condvar::new() }
    }

    pub fn start(&self, s: CpuStart) -> bool {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_some() {
            return false;
        }
        *g = Some(s);
        self.cv.notify_all();
        true
    }

    pub fn is_on(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    pub fn wait(&self, stop: &AtomicBool) -> Option<CpuStart> {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while g.is_none() && !stop.load(Ordering::Acquire) {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        if stop.load(Ordering::Acquire) {
            return None;
        }
        *g
    }

    pub fn notify_stop(&self) {
        let _g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }
}

pub type StopCallback = Box<dyn FnOnce(Option<String>) + Send>;

pub struct VmShared {
    pub stop: AtomicBool,
    pub vcpus_ready: Barrier,
    pub vcpu_ids: Mutex<Vec<hv_vcpu_t>>,
    pub wake_slots: Vec<CpuWakeSlot>,
    pub console: Mutex<VirtioMmio<VirtioConsole>>,
    pub balloon: Mutex<VirtioMmio<VirtioBalloon>>,
    pub rng: Option<Mutex<VirtioMmio<VirtioRng>>>,
    pub blk: Option<Mutex<VirtioMmio<VirtioBlk>>>,
    pub vsock: Option<Arc<Mutex<VirtioMmio<VirtioVsock>>>>,
    pub net: Option<Arc<Mutex<VirtioMmio<VirtioNet>>>>,
    pub fs: Option<Mutex<VirtioMmio<VirtioFs>>>,
    pub on_stop: Mutex<Option<StopCallback>>,
}

impl VmShared {
    pub fn request_stop(&self) {
        self.request_stop_with(None);
    }

    pub fn request_stop_with(&self, err: Option<String>) {
        self.stop.store(true, Ordering::Release);
        if let Some(cb) = self.on_stop.lock().unwrap_or_else(|e| e.into_inner()).take() {
            cb(err);
        }
        for slot in &self.wake_slots {
            slot.notify_stop();
        }
        let ids = self.vcpu_ids.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if !ids.is_empty() {
            // SAFETY: valid slice of live `hv_vcpu_t` handles.
            unsafe {
                let _ = hv_vcpus_exit(ids.as_ptr(), ids.len() as u32);
            }
        }
    }

    fn mmio_read(&self, ipa: u64, size: usize) -> u64 {
        {
            let c = self.console.lock().unwrap_or_else(|e| e.into_inner());
            if ipa >= c.base && ipa < c.base + c.size {
                return c.mmio_read(ipa - c.base, size);
            }
        }
        {
            let b = self.balloon.lock().unwrap_or_else(|e| e.into_inner());
            if ipa >= b.base && ipa < b.base + b.size {
                return b.mmio_read(ipa - b.base, size);
            }
        }
        if let Some(rng) = &self.rng {
            let r = rng.lock().unwrap_or_else(|e| e.into_inner());
            if ipa >= r.base && ipa < r.base + r.size {
                return r.mmio_read(ipa - r.base, size);
            }
        }
        if let Some(blk) = &self.blk {
            let d = blk.lock().unwrap_or_else(|e| e.into_inner());
            if ipa >= d.base && ipa < d.base + d.size {
                return d.mmio_read(ipa - d.base, size);
            }
        }
        if let Some(vsock) = &self.vsock {
            let v = vsock.lock().unwrap_or_else(|e| e.into_inner());
            if ipa >= v.base && ipa < v.base + v.size {
                return v.mmio_read(ipa - v.base, size);
            }
        }
        if let Some(net) = &self.net {
            let n = net.lock().unwrap_or_else(|e| e.into_inner());
            if ipa >= n.base && ipa < n.base + n.size {
                return n.mmio_read(ipa - n.base, size);
            }
        }
        if let Some(fs) = &self.fs {
            let f = fs.lock().unwrap_or_else(|e| e.into_inner());
            if ipa >= f.base && ipa < f.base + f.size {
                return f.mmio_read(ipa - f.base, size);
            }
        }
        0
    }

    fn mmio_write(&self, ipa: u64, size: usize, val: u64) {
        {
            let mut c = self.console.lock().unwrap_or_else(|e| e.into_inner());
            let base = c.base;
            if ipa >= base && ipa < base + c.size {
                c.mmio_write(ipa - base, size, val);
                return;
            }
        }
        {
            let mut b = self.balloon.lock().unwrap_or_else(|e| e.into_inner());
            let base = b.base;
            if ipa >= base && ipa < base + b.size {
                b.mmio_write(ipa - base, size, val);
                return;
            }
        }
        if let Some(rng) = &self.rng {
            let mut r = rng.lock().unwrap_or_else(|e| e.into_inner());
            let base = r.base;
            if ipa >= base && ipa < base + r.size {
                r.mmio_write(ipa - base, size, val);
                return;
            }
        }
        if let Some(blk) = &self.blk {
            let mut d = blk.lock().unwrap_or_else(|e| e.into_inner());
            let base = d.base;
            if ipa >= base && ipa < base + d.size {
                d.mmio_write(ipa - base, size, val);
                return;
            }
        }
        if let Some(vsock) = &self.vsock {
            let mut v = vsock.lock().unwrap_or_else(|e| e.into_inner());
            let base = v.base;
            if ipa >= base && ipa < base + v.size {
                v.mmio_write(ipa - base, size, val);
                return;
            }
        }
        if let Some(net) = &self.net {
            let mut n = net.lock().unwrap_or_else(|e| e.into_inner());
            let base = n.base;
            if ipa >= base && ipa < base + n.size {
                n.mmio_write(ipa - base, size, val);
                return;
            }
        }
        if let Some(fs) = &self.fs {
            let mut f = fs.lock().unwrap_or_else(|e| e.into_inner());
            let base = f.base;
            if ipa >= base && ipa < base + f.size {
                f.mmio_write(ipa - base, size, val);
            }
        }
    }
}

fn sign_extend(val: u64, size: usize, sf64: bool) -> u64 {
    let bits = size * 8;
    let shift = 64 - bits;
    let signed = ((val << shift) as i64) >> shift;
    if sf64 { signed as u64 } else { (signed as u32) as u64 }
}

fn handle_psci(vcpu: hv_vcpu_t, shared: &VmShared) -> bool {
    let mut x0 = 0u64;
    let mut x1 = 0u64;
    let mut x2 = 0u64;
    let mut x3 = 0u64;
    unsafe {
        let _ = hv_vcpu_get_reg(vcpu, HV_REG_X0, &mut x0);
        let _ = hv_vcpu_get_reg(vcpu, HV_REG_X1, &mut x1);
        let _ = hv_vcpu_get_reg(vcpu, HV_REG_X2, &mut x2);
        let _ = hv_vcpu_get_reg(vcpu, HV_REG_X3, &mut x3);
    }
    let fid = x0 as u32;
    let mut keep_running = true;
    let ret = match fid {
        SMCCC_VERSION => 0x0001_0001,
        SMCCC_ARCH_FEATURES => PSCI_RET_NOT_SUPPORTED,
        PSCI_VERSION => 0x0001_0000, // PSCI 1.0
        PSCI_FEATURES => match x1 as u32 {
            PSCI_VERSION
            | PSCI_CPU_OFF
            | PSCI_CPU_ON_32
            | PSCI_CPU_ON_64
            | PSCI_AFFINITY_INFO_32
            | PSCI_AFFINITY_INFO_64
            | PSCI_SYSTEM_OFF
            | PSCI_SYSTEM_RESET
            | PSCI_FEATURES => PSCI_RET_SUCCESS,
            _ => PSCI_RET_NOT_SUPPORTED,
        },
        PSCI_CPU_ON_32 | PSCI_CPU_ON_64 => {
            let target = (x1 & 0xff) as usize;
            if let Some(slot) = shared.wake_slots.get(target) {
                if slot.start(CpuStart { pc: x2, x0: x3 }) {
                    PSCI_RET_SUCCESS
                } else {
                    PSCI_RET_ALREADY_ON
                }
            } else {
                PSCI_RET_INVALID_PARAMS
            }
        }
        PSCI_AFFINITY_INFO_32 | PSCI_AFFINITY_INFO_64 => {
            let target = (x1 & 0xff) as usize;
            match shared.wake_slots.get(target) {
                Some(slot) if slot.is_on() => 0, // ON
                Some(_) => 1,                    // OFF
                None => PSCI_RET_INVALID_PARAMS,
            }
        }
        PSCI_CPU_SUSPEND_32 | PSCI_CPU_SUSPEND_64 => PSCI_RET_SUCCESS,
        PSCI_CPU_OFF => {
            keep_running = false;
            PSCI_RET_SUCCESS
        }
        PSCI_SYSTEM_OFF | PSCI_SYSTEM_RESET => {
            shared.request_stop();
            keep_running = false;
            PSCI_RET_SUCCESS
        }
        _ => PSCI_RET_NOT_SUPPORTED,
    };
    unsafe {
        let _ = hv_vcpu_set_reg(vcpu, HV_REG_X0, ret);
    }
    keep_running
}

pub fn run_vcpu(cpu_idx: usize, shared: Arc<VmShared>) -> io::Result<()> {
    let mut vcpu: hv_vcpu_t = 0;
    let mut exit_raw: *mut hv_vcpu_exit_t = std::ptr::null_mut();
    // SAFETY: created on its own owning OS thread, after `hv_vm_create` + `hv_gic_create`.
    hv_err("hv_vcpu_create", unsafe { hv_vcpu_create(&mut vcpu, &mut exit_raw, std::ptr::null_mut()) })?;
    let exit_ptr = std::ptr::NonNull::new(exit_raw)
        .ok_or_else(|| io::Error::other("hv_vcpu_create returned null exit pointer"))?;
    // Set MPIDR_EL1 before synchronizing so all GICv3 redistributors match
    // their FDT CPU IDs before vCPU 0 executes its first instruction.
    hv_err("set MPIDR", unsafe { hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_MPIDR_EL1, cpu_idx as u64) })?;
    {
        let mut ids = shared.vcpu_ids.lock().unwrap_or_else(|e| e.into_inner());
        ids.push(vcpu);
    }
    shared.vcpus_ready.wait();

    let result = (|| -> io::Result<()> {
        let Some(start) = shared.wake_slots[cpu_idx].wait(&shared.stop) else {
            return Ok(());
        };
        unsafe {
            hv_err("set CPSR", hv_vcpu_set_reg(vcpu, HV_REG_CPSR, PSTATE_EL1H))?;
            hv_err("set PC", hv_vcpu_set_reg(vcpu, HV_REG_PC, start.pc))?;
            hv_err("set X0", hv_vcpu_set_reg(vcpu, HV_REG_X0, start.x0))?;
            hv_err("set X1", hv_vcpu_set_reg(vcpu, HV_REG_X1, 0))?;
            hv_err("set X2", hv_vcpu_set_reg(vcpu, HV_REG_X2, 0))?;
            hv_err("set X3", hv_vcpu_set_reg(vcpu, HV_REG_X3, 0))?;
        }

        while !shared.stop.load(Ordering::Acquire) {
            hv_err("hv_vcpu_run", unsafe { hv_vcpu_run(vcpu) })?;
            // SAFETY: `exit_ptr` was validated non-null and stays valid for the lifetime of `vcpu`.
            let exit = unsafe { exit_ptr.read() };
            match exit.reason {
                HV_EXIT_REASON_CANCELED => {
                    if shared.stop.load(Ordering::Acquire) {
                        break;
                    }
                }
                HV_EXIT_REASON_VTIMER_ACTIVATED => {
                    // With hardware `hv_gic`, the framework routes vtimer PPIs directly;
                    // unmask in case a host exit fires.
                    unsafe {
                        let _ = hv_vcpu_set_vtimer_mask(vcpu, false);
                    }
                }
                HV_EXIT_REASON_EXCEPTION => {
                    let esr = exit.exception.syndrome;
                    let ec = (esr >> 26) & 0x3f;
                    match ec {
                        // WFI / WFE trapped
                        0x01 => {
                            let mut pc = 0u64;
                            unsafe {
                                let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                let _ = hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4);
                            }
                        }
                        // HVC64 (PSCI / SMCCC). Note: ELR_EL2 already points past HVC.
                        0x16 => {
                            if !handle_psci(vcpu, &shared) {
                                break;
                            }
                        }
                        // SMC64 (if anything invokes SMC instead of HVC). Advance PC by 4.
                        0x17 => {
                            let mut pc = 0u64;
                            unsafe {
                                let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                let _ = hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4);
                            }
                            if !handle_psci(vcpu, &shared) {
                                break;
                            }
                        }
                        // Data Abort from lower EL (MMIO)
                        0x24 => {
                            let isv = (esr >> 24) & 1 != 0;
                            if !isv {
                                return Err(io::Error::other(format!(
                                    "cpu{cpu_idx}: data abort without ISV at ipa={:#x} esr={esr:#x}",
                                    exit.exception.physical_address
                                )));
                            }
                            let sas = ((esr >> 22) & 3) as usize;
                            let size = 1usize << sas;
                            let sse = (esr >> 21) & 1 != 0;
                            let srt = ((esr >> 16) & 0x1f) as u32;
                            let sf64 = (esr >> 15) & 1 != 0;
                            let wnr = (esr >> 6) & 1 != 0;
                            let ipa = exit.exception.physical_address;

                            if wnr {
                                let mut val = 0u64;
                                if srt != 31 {
                                    unsafe {
                                        let _ = hv_vcpu_get_reg(vcpu, srt, &mut val);
                                    }
                                }
                                shared.mmio_write(ipa, size, val);
                            } else {
                                let mut val = shared.mmio_read(ipa, size);
                                if sse {
                                    val = sign_extend(val, size, sf64);
                                }
                                if srt != 31 {
                                    unsafe {
                                        let _ = hv_vcpu_set_reg(vcpu, srt, val);
                                    }
                                }
                            }
                            let mut pc = 0u64;
                            unsafe {
                                let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                let _ = hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4);
                            }
                        }
                        // Trapped MSR/MRS: advance PC cleanly
                        0x18 => {
                            let is_read = (esr & 1) != 0;
                            let rt = ((esr >> 5) & 0x1f) as u32;
                            if is_read && rt != 31 {
                                unsafe {
                                    let _ = hv_vcpu_set_reg(vcpu, rt, 0);
                                }
                            }
                            let mut pc = 0u64;
                            unsafe {
                                let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                let _ = hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4);
                            }
                        }
                        _ => {
                            let mut pc = 0u64;
                            unsafe {
                                let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                            }
                            return Err(io::Error::other(format!(
                                "cpu{cpu_idx}: unhandled exception ec={ec:#x} esr={esr:#x} pc={pc:#x} ipa={:#x}",
                                exit.exception.physical_address
                            )));
                        }
                    }
                }
                other => {
                    return Err(io::Error::other(format!("cpu{cpu_idx}: unexpected exit reason {other}")));
                }
            }
        }
        Ok(())
    })();

    unsafe {
        let _ = hv_vcpu_destroy(vcpu);
    }
    if let Err(ref e) = result {
        shared.request_stop_with(Some(e.to_string()));
    }
    result
}

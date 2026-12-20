//! Raw Apple Silicon `Hypervisor.framework` FFI bindings and dynamic loader
//! for macOS 15+ hardware GICv3 (`hv_gic_*`).
//!
//! `hv_gic_*` symbols are resolved at runtime with `dlsym` so the binary
//! continues to run on macOS 12.3 through 14 without weak-link failures.

#![allow(dead_code, non_camel_case_types)]

use std::ffi::c_void;
use std::io;
use std::sync::OnceLock;

pub type hv_return_t = i32;
pub type hv_ipa_t = u64;
pub type hv_memory_flags_t = u64;
pub type hv_vcpu_t = u64;
pub type hv_vm_config_t = *mut c_void;
pub type hv_vcpu_config_t = *mut c_void;
pub type hv_gic_config_t = *mut c_void;
pub type hv_allocate_flags_t = u64;

pub const HV_SUCCESS: hv_return_t = 0;
pub const HV_ERROR: hv_return_t = 0xfae9_4001_u32 as i32;
pub const HV_BUSY: hv_return_t = 0xfae9_4002_u32 as i32;
pub const HV_BAD_ARGUMENT: hv_return_t = 0xfae9_4003_u32 as i32;
pub const HV_ILLEGAL_GUEST_STATE: hv_return_t = 0xfae9_4004_u32 as i32;
pub const HV_NO_RESOURCES: hv_return_t = 0xfae9_4005_u32 as i32;
pub const HV_NO_DEVICE: hv_return_t = 0xfae9_4006_u32 as i32;
pub const HV_DENIED: hv_return_t = 0xfae9_4007_u32 as i32;
pub const HV_EXISTS: hv_return_t = 0xfae9_4008_u32 as i32;
pub const HV_UNSUPPORTED: hv_return_t = 0xfae9_400f_u32 as i32;

pub const HV_MEMORY_READ: hv_memory_flags_t = 1 << 0;
pub const HV_MEMORY_WRITE: hv_memory_flags_t = 1 << 1;
pub const HV_MEMORY_EXEC: hv_memory_flags_t = 1 << 2;
pub const HV_ALLOCATE_DEFAULT: hv_allocate_flags_t = 0;

pub const HV_EXIT_REASON_CANCELED: u32 = 0;
pub const HV_EXIT_REASON_EXCEPTION: u32 = 1;
pub const HV_EXIT_REASON_VTIMER_ACTIVATED: u32 = 2;
pub const HV_EXIT_REASON_UNKNOWN: u32 = 3;

// ARM64 general-purpose registers (`hv_reg_t`, u32)
pub const HV_REG_X0: u32 = 0;
pub const HV_REG_X1: u32 = 1;
pub const HV_REG_X2: u32 = 2;
pub const HV_REG_X3: u32 = 3;
pub const HV_REG_X30: u32 = 30;
pub const HV_REG_PC: u32 = 31;
pub const HV_REG_FPCR: u32 = 32;
pub const HV_REG_FPSR: u32 = 33;
pub const HV_REG_CPSR: u32 = 34;

// ARM64 system registers (`hv_sys_reg_t`, u16)
pub const HV_SYS_REG_MPIDR_EL1: u16 = 0xc005;
pub const HV_SYS_REG_SCTLR_EL1: u16 = 0xc080;
pub const HV_SYS_REG_SP_EL0: u16 = 0xc208;
pub const HV_SYS_REG_VBAR_EL1: u16 = 0xc600;
pub const HV_SYS_REG_CNTV_CTL_EL0: u16 = 0xdf19;
pub const HV_SYS_REG_CNTV_CVAL_EL0: u16 = 0xdf1a;
pub const HV_SYS_REG_SP_EL1: u16 = 0xe208;

// GIC reserved interrupt IDs (`hv_gic_intid_t`, u16)
pub const HV_GIC_INT_EL1_VIRTUAL_TIMER: u16 = 27;
pub const HV_GIC_INT_EL1_PHYSICAL_TIMER: u16 = 30;

// Darwin madvise flags (from <sys/mman.h>)
pub const MADV_FREE: libc::c_int = 5;
pub const MADV_FREE_REUSABLE: libc::c_int = 7;
pub const MADV_FREE_REUSE: libc::c_int = 8;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct hv_vcpu_exit_exception_t {
    pub syndrome: u64,
    pub virtual_address: u64,
    pub physical_address: hv_ipa_t,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct hv_vcpu_exit_t {
    pub reason: u32,
    pub exception: hv_vcpu_exit_exception_t,
}

#[link(name = "Hypervisor", kind = "framework")]
unsafe extern "C" {
    pub fn hv_vm_get_max_vcpu_count(max_vcpu_count: *mut u32) -> hv_return_t;
    pub fn hv_vm_create(config: hv_vm_config_t) -> hv_return_t;
    pub fn hv_vm_destroy() -> hv_return_t;
    pub fn hv_vm_map(addr: *mut c_void, ipa: hv_ipa_t, size: usize, flags: hv_memory_flags_t) -> hv_return_t;
    pub fn hv_vm_unmap(ipa: hv_ipa_t, size: usize) -> hv_return_t;
    pub fn hv_vm_protect(ipa: hv_ipa_t, size: usize, flags: hv_memory_flags_t) -> hv_return_t;
    pub fn hv_vm_allocate(uvap: *mut *mut c_void, size: usize, flags: hv_allocate_flags_t) -> hv_return_t;
    pub fn hv_vm_deallocate(uva: *mut c_void, size: usize) -> hv_return_t;

    pub fn hv_vcpu_create(vcpu: *mut hv_vcpu_t, exit: *mut *mut hv_vcpu_exit_t, config: hv_vcpu_config_t) -> hv_return_t;
    pub fn hv_vcpu_destroy(vcpu: hv_vcpu_t) -> hv_return_t;
    pub fn hv_vcpu_run(vcpu: hv_vcpu_t) -> hv_return_t;
    pub fn hv_vcpus_exit(vcpus: *const hv_vcpu_t, vcpu_count: u32) -> hv_return_t;
    pub fn hv_vcpu_get_reg(vcpu: hv_vcpu_t, reg: u32, value: *mut u64) -> hv_return_t;
    pub fn hv_vcpu_set_reg(vcpu: hv_vcpu_t, reg: u32, value: u64) -> hv_return_t;
    pub fn hv_vcpu_get_sys_reg(vcpu: hv_vcpu_t, reg: u16, value: *mut u64) -> hv_return_t;
    pub fn hv_vcpu_set_sys_reg(vcpu: hv_vcpu_t, reg: u16, value: u64) -> hv_return_t;
    pub fn hv_vcpu_set_vtimer_mask(vcpu: hv_vcpu_t, vtimer_is_masked: bool) -> hv_return_t;
}

unsafe extern "C" {
    pub fn os_release(object: *mut c_void);
}

pub fn hv_err(what: &str, ret: hv_return_t) -> io::Result<()> {
    if ret == HV_SUCCESS {
        return Ok(());
    }
    let name = match ret {
        HV_ERROR => "HV_ERROR",
        HV_BUSY => "HV_BUSY",
        HV_BAD_ARGUMENT => "HV_BAD_ARGUMENT",
        HV_ILLEGAL_GUEST_STATE => "HV_ILLEGAL_GUEST_STATE",
        HV_NO_RESOURCES => "HV_NO_RESOURCES",
        HV_NO_DEVICE => "HV_NO_DEVICE",
        HV_DENIED => "HV_DENIED (missing com.apple.security.hypervisor entitlement?)",
        HV_EXISTS => "HV_EXISTS",
        HV_UNSUPPORTED => "HV_UNSUPPORTED",
        _ => "HV_UNKNOWN",
    };
    Err(io::Error::other(format!("{what}: {name} (0x{:08x})", ret as u32)))
}

/// Dynamically resolved macOS 15+ hardware GICv3 API (`hv_gic_*`).
#[derive(Clone, Copy)]
pub struct GicApi {
    pub config_create: unsafe extern "C" fn() -> hv_gic_config_t,
    pub config_set_distributor_base: unsafe extern "C" fn(hv_gic_config_t, hv_ipa_t) -> hv_return_t,
    pub config_set_redistributor_base: unsafe extern "C" fn(hv_gic_config_t, hv_ipa_t) -> hv_return_t,
    pub create: unsafe extern "C" fn(hv_gic_config_t) -> hv_return_t,
    pub set_spi: unsafe extern "C" fn(u32, bool) -> hv_return_t,
    pub get_distributor_size: unsafe extern "C" fn(*mut usize) -> hv_return_t,
    pub get_distributor_base_alignment: unsafe extern "C" fn(*mut usize) -> hv_return_t,
    pub get_redistributor_region_size: unsafe extern "C" fn(*mut usize) -> hv_return_t,
    pub get_redistributor_size: unsafe extern "C" fn(*mut usize) -> hv_return_t,
    pub get_redistributor_base_alignment: unsafe extern "C" fn(*mut usize) -> hv_return_t,
    pub get_spi_interrupt_range: unsafe extern "C" fn(*mut u32, *mut u32) -> hv_return_t,
    pub get_intid: unsafe extern "C" fn(u16, *mut u32) -> hv_return_t,
}

unsafe fn load_sym<T: Copy>(name: &std::ffi::CStr) -> Option<T> {
    let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller ensures `T` is a C function pointer matching `name`.
    Some(unsafe { std::mem::transmute_copy(&ptr) })
}

/// Returns the macOS 15+ hardware GICv3 table when available, or `None` on macOS 12-14.
pub fn gic_api() -> Option<&'static GicApi> {
    static API: OnceLock<Option<GicApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        Some(GicApi {
            config_create: load_sym(c"hv_gic_config_create")?,
            config_set_distributor_base: load_sym(c"hv_gic_config_set_distributor_base")?,
            config_set_redistributor_base: load_sym(c"hv_gic_config_set_redistributor_base")?,
            create: load_sym(c"hv_gic_create")?,
            set_spi: load_sym(c"hv_gic_set_spi")?,
            get_distributor_size: load_sym(c"hv_gic_get_distributor_size")?,
            get_distributor_base_alignment: load_sym(c"hv_gic_get_distributor_base_alignment")?,
            get_redistributor_region_size: load_sym(c"hv_gic_get_redistributor_region_size")?,
            get_redistributor_size: load_sym(c"hv_gic_get_redistributor_size")?,
            get_redistributor_base_alignment: load_sym(c"hv_gic_get_redistributor_base_alignment")?,
            get_spi_interrupt_range: load_sym(c"hv_gic_get_spi_interrupt_range")?,
            get_intid: load_sym(c"hv_gic_get_intid")?,
        })
    })
    .as_ref()
}

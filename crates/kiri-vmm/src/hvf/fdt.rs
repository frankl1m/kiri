//! Minimal pure-Rust ARM64 Flattened Device Tree (DTB v17) generator.
//!
//! Describes CPUs (PSCI 1.0 over HVC), memory, hardware GICv3, ARMv8 generic
//! timer, `/chosen` (cmdline + initrd), and Virtio-MMIO slots.

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_VERSION: u32 = 17;
const FDT_LAST_COMP_VERSION: u32 = 16;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;

const GIC_PHANDLE: u32 = 1;
const GIC_SPI: u32 = 0;
const GIC_PPI: u32 = 1;
const IRQ_TYPE_LEVEL_HIGH: u32 = 4;
const IRQ_TYPE_LEVEL_LOW: u32 = 8;

pub struct VirtioSlot {
    pub base: u64,
    pub size: u64,
    /// SPI interrupt number relative to 32 (i.e. `intid - 32`).
    pub spi: u32,
}

pub struct FdtConfig<'a> {
    pub cpus: usize,
    pub ram_base: u64,
    pub ram_size: u64,
    pub gicd_base: u64,
    pub gicd_size: u64,
    pub gicr_base: u64,
    pub gicr_size: u64,
    pub vtimer_ppi: u32,
    pub ptimer_ppi: u32,
    pub cmdline: &'a str,
    pub initrd: Option<(u64, u64)>,
    pub virtio_slots: &'a [VirtioSlot],
}

struct FdtBuilder {
    struct_buf: Vec<u8>,
    strings_buf: Vec<u8>,
}

impl FdtBuilder {
    fn new() -> Self {
        Self { struct_buf: Vec::with_capacity(4096), strings_buf: Vec::with_capacity(512) }
    }

    fn push_u32(&mut self, v: u32) {
        self.struct_buf.extend_from_slice(&v.to_be_bytes());
    }

    fn align4(&mut self) {
        while !self.struct_buf.len().is_multiple_of(4) {
            self.struct_buf.push(0);
        }
    }

    fn intern(&mut self, name: &str) -> u32 {
        let needle = [name.as_bytes(), &[0]].concat();
        if let Some(pos) = self.strings_buf.windows(needle.len()).position(|w| w == needle.as_slice()) {
            // Ensure match starts at string boundary (start of buffer or after NUL).
            if pos == 0 || self.strings_buf[pos - 1] == 0 {
                return pos as u32;
            }
        }
        let off = self.strings_buf.len() as u32;
        self.strings_buf.extend_from_slice(&needle);
        off
    }

    fn begin_node(&mut self, name: &str) {
        self.push_u32(FDT_BEGIN_NODE);
        self.struct_buf.extend_from_slice(name.as_bytes());
        self.struct_buf.push(0);
        self.align4();
    }

    fn end_node(&mut self) {
        self.push_u32(FDT_END_NODE);
    }

    fn prop_bytes(&mut self, name: &str, data: &[u8]) {
        let nameoff = self.intern(name);
        self.push_u32(FDT_PROP);
        self.push_u32(data.len() as u32);
        self.push_u32(nameoff);
        self.struct_buf.extend_from_slice(data);
        self.align4();
    }

    fn prop_empty(&mut self, name: &str) {
        self.prop_bytes(name, &[]);
    }

    fn prop_u32(&mut self, name: &str, v: u32) {
        self.prop_bytes(name, &v.to_be_bytes());
    }

    fn prop_u64(&mut self, name: &str, v: u64) {
        self.prop_bytes(name, &v.to_be_bytes());
    }

    fn prop_u32s(&mut self, name: &str, vals: &[u32]) {
        let mut b = Vec::with_capacity(vals.len() * 4);
        for &v in vals {
            b.extend_from_slice(&v.to_be_bytes());
        }
        self.prop_bytes(name, &b);
    }

    fn prop_str(&mut self, name: &str, s: &str) {
        let mut b = Vec::with_capacity(s.len() + 1);
        b.extend_from_slice(s.as_bytes());
        b.push(0);
        self.prop_bytes(name, &b);
    }

    fn finish(mut self) -> Vec<u8> {
        self.push_u32(FDT_END);
        // Header (40 bytes) + empty mem_rsvmap (16 bytes of zeros) = 56 bytes.
        let off_mem_rsvmap: u32 = 40;
        let off_dt_struct: u32 = 56;
        let size_dt_struct: u32 = self.struct_buf.len() as u32;
        let off_dt_strings: u32 = off_dt_struct + size_dt_struct;
        let size_dt_strings: u32 = self.strings_buf.len() as u32;
        let totalsize: u32 = off_dt_strings + size_dt_strings;

        let mut out = Vec::with_capacity(totalsize as usize);
        for w in [
            FDT_MAGIC,
            totalsize,
            off_dt_struct,
            off_dt_strings,
            off_mem_rsvmap,
            FDT_VERSION,
            FDT_LAST_COMP_VERSION,
            0, // boot_cpuid_phys
            size_dt_strings,
            size_dt_struct,
        ] {
            out.extend_from_slice(&w.to_be_bytes());
        }
        out.extend_from_slice(&[0u8; 16]); // terminating mem_rsvmap entry
        out.extend_from_slice(&self.struct_buf);
        out.extend_from_slice(&self.strings_buf);
        out
    }
}

fn reg_u64_pair(addr: u64, size: u64) -> [u32; 4] {
    [(addr >> 32) as u32, addr as u32, (size >> 32) as u32, size as u32]
}

pub fn build_fdt(cfg: &FdtConfig<'_>) -> Vec<u8> {
    let mut b = FdtBuilder::new();
    b.begin_node("");
    b.prop_str("compatible", "linux,dummy-virt");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);
    b.prop_u32("interrupt-parent", GIC_PHANDLE);

    // /chosen
    b.begin_node("chosen");
    b.prop_str("bootargs", cfg.cmdline);
    if let Some((start, end)) = cfg.initrd {
        b.prop_u64("linux,initrd-start", start);
        b.prop_u64("linux,initrd-end", end);
    }
    b.end_node();

    // /memory@<ram_base>
    b.begin_node(&format!("memory@{:x}", cfg.ram_base));
    b.prop_str("device_type", "memory");
    b.prop_u32s("reg", &reg_u64_pair(cfg.ram_base, cfg.ram_size));
    b.end_node();

    // /cpus
    b.begin_node("cpus");
    b.prop_u32("#address-cells", 1);
    b.prop_u32("#size-cells", 0);
    for id in 0..cfg.cpus {
        b.begin_node(&format!("cpu@{id:x}"));
        b.prop_str("device_type", "cpu");
        b.prop_str("compatible", "arm,arm-v8");
        b.prop_str("enable-method", "psci");
        b.prop_u32("reg", id as u32);
        b.end_node();
    }
    b.end_node();

    // /psci
    b.begin_node("psci");
    b.prop_bytes("compatible", b"arm,psci-1.0\0arm,psci-0.2\0");
    b.prop_str("method", "hvc");
    b.end_node();

    // /intc (GICv3)
    b.begin_node(&format!("intc@{:x}", cfg.gicd_base));
    b.prop_str("compatible", "arm,gic-v3");
    b.prop_u32("#interrupt-cells", 3);
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);
    b.prop_empty("interrupt-controller");
    b.prop_u32("phandle", GIC_PHANDLE);
    let mut gic_reg = Vec::with_capacity(8);
    gic_reg.extend_from_slice(&reg_u64_pair(cfg.gicd_base, cfg.gicd_size));
    gic_reg.extend_from_slice(&reg_u64_pair(cfg.gicr_base, cfg.gicr_size));
    b.prop_u32s("reg", &gic_reg);
    b.end_node();

    // /timer (ARMv8 architectural timer; PPI numbers are intid - 16)
    let ptimer = cfg.ptimer_ppi.saturating_sub(16);
    let vtimer = cfg.vtimer_ppi.saturating_sub(16);
    b.begin_node("timer");
    b.prop_str("compatible", "arm,armv8-timer");
    b.prop_empty("always-on");
    b.prop_u32s(
        "interrupts",
        &[
            GIC_PPI, 13, IRQ_TYPE_LEVEL_LOW, // secure phys
            GIC_PPI, ptimer, IRQ_TYPE_LEVEL_LOW, // non-secure phys
            GIC_PPI, vtimer, IRQ_TYPE_LEVEL_LOW, // virtual
            GIC_PPI, 10, IRQ_TYPE_LEVEL_LOW, // hyp
        ],
    );
    b.end_node();

    // /virtio_mmio@<base>
    for slot in cfg.virtio_slots {
        b.begin_node(&format!("virtio_mmio@{:x}", slot.base));
        b.prop_str("compatible", "virtio,mmio");
        b.prop_u32s("reg", &reg_u64_pair(slot.base, slot.size));
        b.prop_u32s("interrupts", &[GIC_SPI, slot.spi, IRQ_TYPE_LEVEL_HIGH]);
        b.prop_empty("dma-coherent");
        b.end_node();
    }

    b.end_node();
    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fdt_has_valid_header_and_nodes() {
        let dtb = build_fdt(&FdtConfig {
            cpus: 4,
            ram_base: 0x8000_0000,
            ram_size: 1 << 30,
            gicd_base: 0x0800_0000,
            gicd_size: 0x10000,
            gicr_base: 0x080a_0000,
            gicr_size: 0x100_0000,
            vtimer_ppi: 27,
            ptimer_ppi: 30,
            cmdline: "console=hvc0",
            initrd: Some((0x9000_0000, 0x9010_0000)),
            virtio_slots: &[VirtioSlot { base: 0x0a00_0000, size: 0x200, spi: 16 }],
        });
        assert_eq!(u32::from_be_bytes(dtb[0..4].try_into().unwrap()), FDT_MAGIC);
        assert_eq!(u32::from_be_bytes(dtb[4..8].try_into().unwrap()) as usize, dtb.len());
        assert_eq!(u32::from_be_bytes(dtb[20..24].try_into().unwrap()), FDT_VERSION);
        assert!(dtb.windows(b"arm,gic-v3".len()).any(|w| w == b"arm,gic-v3"));
        assert!(dtb.windows(b"virtio,mmio".len()).any(|w| w == b"virtio,mmio"));
        assert!(dtb.windows(b"console=hvc0".len()).any(|w| w == b"console=hvc0"));
    }
}

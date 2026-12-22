//! Private probe only. No entry via ioctl or the RM first-open path.
use super::{c_void, nv_rs_pci_read32, nv_rs_pci_write32};
use nv_rs_core::{
    fifo::load::{
        gp104::window::{Io, Storage, PMC_OFF, PMC_ON},
        SCHEDULING_DISABLE,
    },
    mmu::engine_cache::Owner,
    mmu::gp10x_probe::{self, INDEXED_VPR_SELECTOR_MASK, VPR_INDEX, WPR_INDEX},
};

unsafe extern "C" {
    fn nv_rs_os_busy_us(microseconds: u32);
    fn nv_rs_bringup_note(pci: *mut c_void, code: u32, value: u32);
}

type Check = unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32;

// Same allocation for the engine cache, protection snapshot and LSFM/ACR.
// All-zero devres storage represents an unused slot with null pointers.
struct Allocation {
    storage: Storage,
    pci: *mut c_void,
    console: *mut c_void,
    records: *const u8,
}

struct Window<'a> {
    records: Option<&'a [u8]>,
    pci: *mut c_void,
    console: *mut c_void,
    check: Check,
    nvdec_mode: u32,
    fifo: Option<Owner>,
    lost: bool,
}

impl Window<'_> {
    // The exclusive PCI adapter reports ESTALE if BAR0 moved. A write may
    // already have taken effect, so reject every subsequent access too.
    fn access(&mut self, rc: i32) -> Result<(), i32> {
        if self.nvdec_qualify() && rc == -116 {
            self.lost = true;
        }
        if rc == 0 {
            Ok(())
        } else {
            Err(rc)
        }
    }
}

impl Io for Window<'_> {
    fn nvdec_observe(&self) -> bool {
        self.nvdec_mode != 0
    }

    fn nvdec_capacity(&self) -> bool {
        matches!(self.nvdec_mode, 2 | 3)
    }

    fn nvdec_qualify(&self) -> bool {
        self.nvdec_mode == 3
    }

    fn lsfm_records(&self) -> Option<&[u8]> {
        self.records
    }

    fn bind_fifo(&mut self, owner: Owner) -> Result<(), i32> {
        self.owned()?;
        if !self.nvdec_qualify() || self.fifo.is_some() {
            self.lost = true;
            return Err(-116);
        }
        self.fifo = Some(owner);
        Ok(())
    }

    fn fifo_owner(&self) -> Option<Owner> {
        self.fifo.filter(|_| !self.lost)
    }

    fn switch_nvdec(&mut self, enable: bool) -> Result<(), i32> {
        use gp10x_probe::Io as _;
        use nv_rs_core::gpu::nvdec_hs_run::PMC_ENABLE;
        if !self.nvdec_capacity() || (self.nvdec_qualify() && self.fifo_owner().is_none()) {
            return Err(-95);
        }
        self.owned()?;
        let (before, after) = if enable {
            (PMC_OFF, PMC_ON)
        } else {
            (PMC_ON, PMC_OFF)
        };
        if self.read32(PMC_ENABLE)? != before {
            self.lost = true;
            return Err(-116);
        }
        self.owned()?;
        // _nv041568rm. Never expose PMC via the general writer.
        let rc = unsafe { nv_rs_pci_write32(self.pci, PMC_ENABLE.into(), after) };
        unsafe { nv_rs_os_busy_us(2) };
        self.access(rc)
    }

    fn owned(&mut self) -> Result<(), i32> {
        if self.lost {
            return Err(-116);
        }
        let rc = unsafe { (self.check)(self.pci, self.console) };
        if rc == 0 {
            Ok(())
        } else {
            self.lost = self.nvdec_capacity();
            Err(rc)
        }
    }
    fn note(&mut self, index: u32, value: u32) {
        unsafe { nv_rs_bringup_note(self.pci, 0x4c470d00 + index, value) };
    }
}

impl gp10x_probe::Io for Window<'_> {
    type Error = i32;
    fn read32(&mut self, reg: u32) -> Result<u32, i32> {
        if self.lost {
            return Err(-116);
        }
        if (0x84000..0x85000).contains(&reg) {
            match reg {
                0x84108 | 0x8412c if self.nvdec_capacity() => (),
                0x84008 | 0x84018 | 0x8401c | 0x84040 | 0x84044 | 0x84048 | 0x84100 | 0x8410c
                | 0x84240 | 0x84294 | 0x84624
                    if self.nvdec_qualify() => {}
                _ => return Err(-22),
            }
        }
        let mut word = 0;
        let rc = unsafe { nv_rs_pci_read32(self.pci, reg.into(), &mut word) };
        self.access(rc)?;
        Ok(word)
    }

    fn write32(&mut self, reg: u32, value: u32) -> Result<(), i32> {
        match reg {
            SCHEDULING_DISABLE if value <= 0x7f => (),
            WPR_INDEX if value <= 5 => (),
            // The window only uses 3 to restore a cursor saved at 3.
            VPR_INDEX if value <= INDEXED_VPR_SELECTOR_MASK => (),
            _ => return Err(-22),
        }
        self.owned()?;
        let rc = unsafe { nv_rs_pci_write32(self.pci, reg.into(), value) };
        self.access(rc)
    }
}

/// # Safety
/// Called synchronously on the exact retained 0000:01:00.0 probe after
/// PCI drain and fbcon registration. The C owner provides one exclusive
/// zeroed, aligned 4 KiB devres allocation and a lifetime-matched check.
/// No competing IRQ, RM client, PM transition or bus master is permitted.
/// Mode 3 requires the C owner to retain the verified production image,
/// the exact immutable five 192-byte LS records, exclusive BAR0 and
/// PCI configuration lock throughout the call. Keep both files alive
/// on success until the device resource is retired.
/// No mode exposes a Falcon writer or a hardware authentication verdict.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_window(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *mut c_void,
    check: Option<Check>,
    nvdec_mode: u32,
    records: *const u8,
) -> i32 {
    const _: () = assert!(core::mem::size_of::<Allocation>() <= 4096);
    let Some(check) = check else { return -22 };
    if nvdec_mode > 3
        || pci.is_null()
        || console.is_null()
        || memory.is_null()
        || !memory.cast::<Allocation>().is_aligned()
        || (nvdec_mode == 3) == records.is_null()
    {
        return -22;
    }
    let slot = unsafe { &mut *memory.cast::<Allocation>() };
    if !slot.pci.is_null() {
        return -16;
    }
    slot.pci = pci;
    slot.console = console;
    slot.records = records;
    slot.storage
        .run(&mut Window {
            records: (!records.is_null())
                .then(|| unsafe { core::slice::from_raw_parts(records, 5 * 192) }),
            pci,
            console,
            check,
            nvdec_mode,
            fifo: None,
            lost: false,
        })
        .err()
        .unwrap_or(0)
}

/// Recheck the retained *host* objects only. Never read or drive an engine.
///
/// # Safety
/// The caller holds the same device resources as nv_rs_gp104_window.
/// The completed slot must be immutable and live throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_provider_valid(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *const c_void,
    records: *const u8,
) -> i32 {
    if pci.is_null()
        || console.is_null()
        || records.is_null()
        || memory.is_null()
        || !memory.cast::<Allocation>().is_aligned()
    {
        return -22;
    }
    let slot = unsafe { &*memory.cast::<Allocation>() };
    if slot.pci != pci
        || slot.console != console
        || slot.records != records
        || !slot.storage.provider_retained()
    {
        return -116;
    }
    0
}

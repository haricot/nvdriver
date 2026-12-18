//! Private probe only. No entry via ioctl or the RM first-open path.
use super::{c_void, nv_rs_pci_read32, nv_rs_pci_write32};
use nv_rs_core::{
    fifo::load::{
        gp104::window::{Io, Storage},
        SCHEDULING_DISABLE,
    },
    mmu::gp10x_probe::{self, INDEXED_VPR_SELECTOR_MASK, VPR_INDEX, WPR_INDEX},
};

unsafe extern "C" {
    fn nv_rs_bringup_note(pci: *mut c_void, code: u32, value: u32);
}

type Check = unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32;

struct Window {
    pci: *mut c_void,
    console: *mut c_void,
    check: Check,
}

impl Io for Window {
    fn owned(&mut self) -> Result<(), i32> {
        let rc = unsafe { (self.check)(self.pci, self.console) };
        if rc == 0 {
            Ok(())
        } else {
            Err(rc)
        }
    }
    fn note(&mut self, index: u32, value: u32) {
        unsafe { nv_rs_bringup_note(self.pci, 0x4c470d00 + index, value) };
    }
}

impl gp10x_probe::Io for Window {
    type Error = i32;
    fn read32(&mut self, reg: u32) -> Result<u32, i32> {
        let mut word = 0;
        let rc = unsafe { nv_rs_pci_read32(self.pci, reg.into(), &mut word) };
        if rc == 0 {
            Ok(word)
        } else {
            Err(rc)
        }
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
        if rc == 0 {
            Ok(())
        } else {
            Err(rc)
        }
    }
}

/// # Safety
/// Called synchronously on the exact retained 0000:01:00.0 probe after
/// PCI drain and fbcon registration. The C owner provides one exclusive
/// zeroed, aligned 4 KiB devres allocation and a lifetime-matched check.
/// No competing IRQ, RM client, PM transition or bus master is permitted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_window(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *mut c_void,
    check: Option<Check>,
) -> i32 {
    const _: () = assert!(core::mem::size_of::<Storage>() <= 4096);
    let Some(check) = check else { return -22 };
    if pci.is_null()
        || console.is_null()
        || memory.is_null()
        || !memory.cast::<Storage>().is_aligned()
    {
        return -22;
    }
    let slot = unsafe { &mut *memory.cast::<Storage>() };
    slot.run(&mut Window {
        pci,
        console,
        check,
    })
    .err()
    .unwrap_or(0)
}

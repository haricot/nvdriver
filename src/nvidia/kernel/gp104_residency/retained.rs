//! Linux BOOTFB round trip on the still-running firmware display.
//! This path never switches VGA mode, installs a channel, uses PRAMIN,
//! issues AUX traffic or lends any part of VRAM to another allocator.
use super::{
    channel::instance::panel,
    supervisor::{expect, read},
};
use core::ffi::c_void;
use nv_rs_abi::NvStatus;
use nv_rs_core::fifo::{load, preempt};
use nv_rs_core::{gpu::registers::RegisterIo, rmapi::console::ClientConsole};

const WIDTH: usize = 1920;
const WORDS: usize = WIDTH * 1080;
const BYTES: u64 = (WORDS * 4) as u64;
const READ: u32 = 0;
const PATCH: u32 = 1;
const HOLD: u32 = 2;
const REGISTER: u32 = 3;

unsafe extern "C" {
    fn nv_rs_pci_read32(pci: *mut c_void, offset: u64, value: *mut u32) -> i32;
    fn nv_rs_bringup_note(pci: *mut c_void, code: u32, value: u32);
    fn nv_rs_gp104_screen_io(owner: *mut c_void, op: u32, pixels: *mut u32, bytes: u64) -> i32;
    fn nv_rs_pci_gp104_image(
        pci: *mut c_void,
        bar3: u64,
        generation: u64,
        pixels: *const u8,
        size: u64,
        op: u32,
    ) -> i32;
}

struct Probe {
    pci: *mut c_void,
    owner: *mut c_void,
}

impl RegisterIo for Probe {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        let mut v = 0;
        if unsafe { nv_rs_pci_read32(self.pci, offset.into(), &mut v) } != 0 {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        Ok(v)
    }
    fn write32(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
        Err(NvStatus::NOT_SUPPORTED)
    }
}

pub(super) fn status(rc: i32) -> Result<(), i32> {
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

impl Probe {
    fn note(&self, n: u32, value: u32) {
        unsafe { nv_rs_bringup_note(self.pci, 0x4c47_0c00 + n, value) }
    }

    fn signal(&mut self) -> Result<(), i32> {
        for (reg, expected) in [
            (0, 0x134000a1),
            (0x100ce0, 0x208),
            (0x610490, 0x48070088),
            (0x619480, 0x1fdc0100),
            (0x6194e8, 0x803),
            (0x619f00, 9),
            (0x619f04, 0x20e09),
            (0x619e04, 1),
            (0x619e08, 1),
            (0x619e0c, 1),
            (0x2004, 4),
            (load::SCHEDULING_DISABLE, 0),
            (preempt::PREEMPT, 0),
        ] {
            expect(self, reg, expected).map_err(|_| -116)?;
        }
        // The archived Max-Q PTOP has four lanes and tags 0..8.
        // Reject activity. Quiet samples do not transfer runlist ownership.
        for (reg, step, count, mask) in [
            (load::PBDMA_STATUS, 4, 4, 1 << 15),
            (load::ENGINE_STATUS, 8, 9, 0x80008000),
        ] {
            for i in 0..count {
                if read(self, reg + step * i).map_err(|_| -5)? & mask != 0 {
                    return Err(-16);
                }
            }
        }
        panel(self, 1).map_err(|_| -67)?;
        expect(self, 0x6194e8, 0x803).map_err(|_| -116)
    }

    fn io(&self, op: u32, pixels: &mut [u32]) -> Result<(), i32> {
        status(unsafe { nv_rs_gp104_screen_io(self.owner, op, pixels.as_mut_ptr(), BYTES) })
    }

    fn image(&self, op: u32, pixels: &[u32]) -> Result<(), i32> {
        // This unpublished PCI lease has only one transaction, generation 1.
        status(unsafe {
            nv_rs_pci_gp104_image(self.pci, 0xc0000000, 1, pixels.as_ptr().cast(), BYTES, op)
        })
    }

    fn run(&mut self, saved: &mut [u32], live: &mut [u32]) -> Result<(), i32> {
        self.signal()?;
        self.note(0, 0x803);
        let mut client = ClientConsole::new(BYTES);
        if client.disabled(0, &mut None) != NvStatus::OK || !client.retired(&None) {
            return Err(-16);
        }
        self.io(READ, saved)?;
        self.io(READ, live)?;
        if saved.iter().all(|v| *v == saved[0]) || !same(saved, live) {
            return Err(-116);
        }
        self.image(0, saved)?;
        self.note(1, BYTES as u32);
        for y in 476..604 {
            for x in 576..1344 {
                let i = y * WIDTH + x;
                live[i] = bar(saved[i], x);
            }
        }
        self.signal()?;
        self.image(1, saved)?;
        // A posted store may have reached the display even on error. Keep
        // the failure but still attempt a bounded, ownership-checked undo.
        let painted = self.io(PATCH, live);
        let observed = self.undo(saved, live, painted.is_ok())?;
        painted?;
        observed?;
        self.note(3, BYTES as u32);
        self.signal()?;
        // fbcon may redraw immediately. Finish against the independent
        // full-frame readback obtained before publishing the console.
        self.io(REGISTER, live)?;
        self.signal()?;
        self.image(2, live)?;
        self.note(4, 0x803);
        Ok(())
    }

    fn undo(
        &mut self,
        saved: &mut [u32],
        live: &mut [u32],
        painted: bool,
    ) -> Result<Result<(), i32>, i32> {
        self.signal()?;
        self.io(READ, live)?;
        let complete = check_patch(saved, live)?;
        let observed = if complete && painted {
            self.note(2, 768 * 128);
            let held = self.io(HOLD, live);
            self.signal()?;
            self.io(READ, live)?;
            if check_patch(saved, live)? {
                held
            } else {
                Err(-5)
            }
        } else {
            Err(-5)
        };
        self.signal()?;
        self.io(PATCH, saved)?;
        self.io(READ, live)?;
        if !same(saved, live) {
            return Err(-5);
        }
        self.signal()?;
        Ok(observed)
    }
}

#[inline(never)]
fn same(a: &[u32], b: &[u32]) -> bool {
    let mut delta = 0;
    for (x, y) in a.iter().zip(b) {
        delta |= x ^ y;
    }
    delta == 0
}

fn bar(old: u32, x: usize) -> u32 {
    let rgb = if x < 832 {
        0x00ffff
    } else if x < 1088 {
        0xff00ff
    } else {
        0xffff00
    };
    old & 0xff000000 | rgb
}

// No blind undo across a foreign pixel. Each word must be either the old
// value or the exact expected color, including its preserved high byte.
#[inline(never)]
fn check_patch(saved: &[u32], live: &[u32]) -> Result<bool, i32> {
    let mut complete = true;
    for (i, (&old, &now)) in saved.iter().zip(live).enumerate() {
        let x = i % WIDTH;
        let expected = if (476..604).contains(&(i / WIDTH)) && (576..1344).contains(&x) {
            bar(old, x)
        } else {
            old
        };
        if now != expected {
            if now != old {
                return Err(-116);
            }
            complete = false;
        }
    }
    Ok(complete)
}

/// # Safety
/// Caller holds this unpublished, powered PCI lease throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_signal(pci: *mut c_void) -> i32 {
    if pci.is_null() {
        return -22;
    }
    Probe {
        pci,
        owner: core::ptr::null_mut(),
    }
    .signal()
    .err()
    .unwrap_or(0)
}

/// # Safety
/// The private probe has consumed both claims and drained PCI DMA. The
/// owner pins the exact BOOTFB mapping and two disjoint private buffers
/// for the full synchronous call. Neither slice aliases display memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_roundtrip(
    pci: *mut c_void,
    owner: *mut c_void,
    saved: *mut u32,
    live: *mut u32,
    bytes: u64,
) -> i32 {
    if pci.is_null()
        || owner.is_null()
        || bytes != BYTES
        || saved.is_null()
        || live.is_null()
        || !saved.is_aligned()
        || !live.is_aligned()
        || saved.addr().abs_diff(live.addr()) < WORDS * 4
    {
        return -22;
    }
    let mut p = Probe { pci, owner };
    let (a, b) = unsafe {
        (
            core::slice::from_raw_parts_mut(saved, WORDS),
            core::slice::from_raw_parts_mut(live, WORDS),
        )
    };
    p.run(a, b).err().unwrap_or(0)
}

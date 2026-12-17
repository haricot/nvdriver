//! ASUS GX501VIK VESA surface, retained mode only. No modeset, workspace
//! move, framebuffer registration or boot-time entry. BAR3 is a PCI view,
//! never a VRAM allocator. An alias comparison cannot grant write access.
#[path = "edp.rs"]
pub(crate) mod edp;
use super::*;
use core::{ffi::c_void, num::NonZeroU64};
use nv_rs_core::rmapi::console::ClientConsole;

const TOP: u64 = 8 << 30;
const OFFSET: u64 = 16 << 20;
const FRAME: usize = 1080 * 7680;
const SCREEN: Range = Range {
    start: 0,
    end: 0x7f0000,
};
const WORK: Range = Range {
    start: 0x20e0000,
    end: 0x2100000,
};
const DEST: Range = Range {
    start: TOP - 0x20000,
    end: TOP,
};

// _nv060352rm / _nv060370rm. Valid local target, no unknown bits.
// Strictly qualify this profile before and after the operation.
pub(super) fn check_bases(io: &mut GpuRegisters) -> Result<(), Failure> {
    for _ in 0..2 {
        expect(io, 0x619f00, 9)?;
        expect(io, 0x619f04, ((WORK.start >> 8) as u32) | 9)?;
    }
    Ok(())
}

// _nv044084rm invokes _nv060399rm *before* rereading the workspace.
// Protect both ends of that possible copy. We never perform the move.
// SCREEN is a conservative exclusion, not proof of the VESA mapping.
pub(super) fn check_ranges(
    io: &mut GpuRegisters,
    snapshot: &ReservationSnapshot<'_>,
) -> Result<(), i32> {
    let inv = snapshot.inventory;
    if snapshot.capacity.addressable_bytes() != TOP
        || ![SCREEN, WORK, DEST].iter().all(|span| {
            [inv.display, inv.firmware]
                .into_iter()
                .flatten()
                .flatten()
                .any(|r| r.start <= span.start && r.end >= span.end)
        })
    {
        return Err(-16);
    }
    check_bases(io).map_err(|_| -116)
}

/// The Linux PCI owner captures this before detaching the console and
/// compares the cached kernel metadata on each subsequent ownership check.
#[repr(C)]
#[derive(Default)]
pub(crate) struct LinuxScreen {
    pub base: u64,
    pub resource_start: u64,
    pub resource_bytes: u64,
    pub bar1: u64,
    pub video_type: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub pitch: u32,
}

/// Independent ROM and PCI resource information from the same capture.
pub(crate) struct Boot<'a> {
    /// Immutable x86 video shadow supplied by this capture's ROM owner.
    pub shadow: &'a [u8],
    pub bar3: Range,
}

impl Boot<'_> {
    fn check(&self) -> Result<(), Failure> {
        if self.bar3.start == 0
            || self.bar3.start & 0x1ffffff != 0
            || self.bar3.end.checked_sub(self.bar3.start) != Some(32 << 20)
        {
            return Err(Failure::Readback);
        }
        edp::check_rom(self.shadow)
    }
}

// nv_rs_gp104_image_op. Only a final, verified readback may discard the copy.
#[repr(u32)]
enum ImageOp {
    Save,
    Begin,
    Finish,
}

unsafe extern "C" {
    fn nv_rs_pci_gp104_image(
        pci: *mut c_void,
        bar3: u64,
        generation: u64,
        pixels: *const u8,
        size: u64,
        op: u32,
    ) -> i32;
    fn nv_rs_pci_gp104_bootfb_owned(pci: *mut c_void, bar3: u64, screen: *mut LinuxScreen) -> i32;
    fn nv_rs_pci_bar2_map(pci: *mut c_void, bytes: u64) -> i32;
    fn nv_rs_pci_bar2_unmap(pci: *mut c_void);
    fn nv_rs_pci_bar2_read32(pci: *mut c_void, offset: u64, value: *mut u32) -> i32;
    fn nv_rs_pci_bar2_write32(pci: *mut c_void, offset: u64, value: u32) -> i32;
}

// The Linux adapter calls PCI resource 3 BAR2. The GPU lease pins the
// physical device. No pre-existing mapping may be shared or torn down.
struct Aperture<'a>(&'a GpuLease);
impl Drop for Aperture<'_> {
    fn drop(&mut self) {
        unsafe { nv_rs_pci_bar2_unmap(self.0.pci_token()) }
    }
}

impl<'a> Aperture<'a> {
    fn owned(gpu: &GpuLease, bar3: u64) -> Result<ClientConsole, Failure> {
        let mut screen = LinuxScreen::default();
        if unsafe { nv_rs_pci_gp104_bootfb_owned(gpu.pci_token(), bar3, &mut screen) } != 0 {
            return Err(Failure::Foreign);
        }
        // _nv054158rm uses a nonzero screen size to select client console
        // management. Only the exact GX501VIK VESA surface qualifies here.
        if screen.video_type != 0x23
            || [screen.width, screen.height, screen.depth, screen.pitch] != [1920, 1080, 32, 7680]
            || screen.resource_start != screen.base
            || screen.resource_bytes != FRAME as u64
            || screen.bar1 == 0
            || screen.bar1 >= bar3
            || screen.base.checked_sub(bar3) != Some(OFFSET)
            || u64::from(screen.height) * u64::from(screen.pitch) != FRAME as u64
        {
            return Err(Failure::Readback);
        }
        Ok(ClientConsole::new(screen.resource_bytes))
    }

    fn map(gpu: &'a GpuLease) -> Result<Self, Failure> {
        if unsafe { nv_rs_pci_bar2_map(gpu.pci_token(), OFFSET + FRAME as u64) } != 0 {
            return Err(Failure::Interrupted);
        }
        Ok(Self(gpu))
    }

    fn word(&self, addr: u64) -> Result<u32, Failure> {
        let mut v = 0;
        if unsafe { nv_rs_pci_bar2_read32(self.0.pci_token(), addr, &mut v) } != 0 {
            return Err(Failure::Interrupted);
        }
        Ok(v)
    }

    fn compare(&self, ram: &[u8]) -> Result<(), Failure> {
        for (i, bytes) in ram.as_chunks::<4>().0.iter().enumerate() {
            if self.word(OFFSET + i as u64 * 4)? != u32::from_le_bytes(*bytes) {
                return Err(Failure::Readback);
            }
        }
        Ok(())
    }

    fn repair(&self, live: &[u8], saved: &[u8]) -> Result<(), Failure> {
        for (i, (a, b)) in live
            .as_chunks::<4>()
            .0
            .iter()
            .zip(saved.as_chunks::<4>().0)
            .enumerate()
        {
            if a == b {
                continue;
            }
            let addr = OFFSET + i as u64 * 4;
            if self.word(addr)? != u32::from_le_bytes(*a) {
                return Err(Failure::Readback);
            }
            let pixel = u32::from_le_bytes(*b);
            if unsafe { nv_rs_pci_bar2_write32(self.0.pci_token(), addr, pixel) } != 0
                || self.word(addr)? != pixel
            {
                return Err(Failure::Readback);
            }
        }
        Ok(())
    }
}

// Read only VRAM through the checked PRAMIN selector. The return copy
// writes only the exact BOOTFB extent, never the aligned guard tail.
fn mirror(io: &mut GpuRegisters, image: &mut [u8]) -> Result<(), Failure> {
    check_bases(io)?;
    let mut window = pramin::Window::new();
    let raw = read(io, 0x1700)?;
    window.observe_window(raw).map_err(|_| Failure::Readback)?;
    let mut checked = Checked(io);
    let result = window.read(&mut checked, SCREEN.start, image);
    if result.is_err() {
        window
            .recover(&mut checked)
            .map_err(|_| Failure::Interrupted)?;
    }
    expect(io, 0x1700, raw)?;
    result.map_err(|_| Failure::Readback)?;
    check_bases(io)
}

// The ROM waits on these fields before its banked screen clear. Require
// the complete observed 0x803 state for a retained scanout. Never infer
// ownership from one bit, force an ACK or issue a second mode request.
fn returned_mode(io: &mut GpuRegisters) -> Result<(), Failure> {
    expect(io, 0x6194e8, 0x803)?;
    if read(io, 0x619418)? & 0x100 != 0
        || read(io, 0x610490)? & 0x80000000 != 0
        || read(io, 0x610490)? & 0x80000000 != 0
    {
        return Err(Failure::Readback);
    }
    expect(io, 0x6194e8, 0x803)
}

pub(crate) struct Image<'a> {
    receiver: edp::Receiver,
    generation: NonZeroU64,
    console: ClientConsole,
    bar3: u64,
    saved: &'a [u8],
    current: &'a mut [u8],
}

impl<'a> Image<'a> {
    fn backup(&self, gpu: &GpuLease, op: ImageOp) -> Result<(), Failure> {
        if !self.console.retired(&None) {
            return Err(Failure::Foreign);
        }
        // The FFI copies or compares synchronously under the PCI access
        // mutex. Neither the pointer nor its lifetime escapes this call.
        let pixels = match op {
            ImageOp::Save | ImageOp::Begin => self.saved,
            ImageOp::Finish => &*self.current,
        };
        let rc = unsafe {
            nv_rs_pci_gp104_image(
                gpu.pci_token(),
                self.bar3,
                self.generation.get(),
                pixels.as_ptr(),
                pixels.len() as u64,
                op as u32,
            )
        };
        if rc != 0 {
            return Err(Failure::Readback);
        }
        Ok(())
    }

    pub(crate) fn finish(&self, gpu: &GpuLease) -> Result<(), Failure> {
        self.backup(gpu, ImageOp::Finish)
    }

    /// # Safety
    /// Retain the same powered GPU, full BAR ownership, PRAMIN exclusion,
    /// validated physical scanout backing, unchanged BIOS mapping and frozen
    /// display writers throughout. These grants are external to this module.
    /// Pin the current board's ROM and the internal D panel. Retain the
    /// powered, exclusive AUX1/pad owner, PTIMER and software serialization
    /// against firmware, hotplug and automatic AUX traffic through restore.
    /// No other source may acknowledge AUX status. On an uncertain
    /// transfer quarantine the channel even when save itself fails.
    /// Both buffers are private, preallocated and wiped by their owner.
    pub(crate) unsafe fn save(
        gpu: &GpuLease,
        io: &mut GpuRegisters,
        boot: &Boot,
        generation: NonZeroU64,
        saved: &'a mut [u8],
        current: &'a mut [u8],
    ) -> Result<Self, Failure> {
        boot.check()?;
        if saved.len() != FRAME || current.len() != FRAME {
            return Err(Failure::Sequence);
        }
        // Linux has removed the framebuffer client and the PCI owner has
        // consumed both claims. No RM BAR1 console mapping on this path.
        let mut console = Aperture::owned(gpu, boot.bar3.start)?;
        if !console.managed()
            || console.disabled(0, &mut None) != nv_rs_abi::NvStatus::OK
            || !console.retired(&None)
        {
            return Err(Failure::Foreign);
        }
        panel(io, 1)?;
        mirror(io, saved)?;
        // A flat field (including a failed read returning all ones) has
        // no discriminating information for this comparison.
        if saved
            .as_chunks::<4>()
            .0
            .iter()
            .all(|word| word == &saved[..4])
        {
            return Err(Failure::Readback);
        }
        Aperture::map(gpu)?.compare(saved)?;
        check_bases(io)?;
        panel(io, 1)?;
        let receiver = edp::Receiver::capture(io)?;
        panel(io, 1)?;
        let image = Self {
            receiver,
            console,
            generation,
            bar3: boot.bar3.start,
            saved,
            current,
        };
        image.backup(gpu, ImageOp::Save)?;
        Ok(image)
    }

    /// # Safety
    /// As for save. Synchronous IRQ close, application quiescence and the
    /// same dedicated write grant are required. No replay after a failure.
    pub(crate) unsafe fn restore(
        &mut self,
        gpu: &GpuLease,
        io: &mut GpuRegisters,
        link: Connection,
    ) -> Result<(), Failure> {
        self.backup(gpu, ImageOp::Begin)?;
        Aperture::owned(gpu, self.bar3)?;
        returned_mode(io)?;
        link.retained(io)?;
        mirror(io, self.current)?;
        Aperture::owned(gpu, self.bar3)?;
        let aperture = Aperture::map(gpu)?;
        aperture.compare(self.current)?;
        check_bases(io)?;
        returned_mode(io)?;
        link.retained(io)?;
        // No receiver power request until the two views, SOR and
        // inherited scanout have survived the independent checks.
        self.receiver.wake(io)?;
        returned_mode(io)?;
        link.retained(io)?;
        check_bases(io)?;
        aperture.repair(self.current, self.saved)?;
        aperture.compare(self.saved)?;
        drop(aperture);
        mirror(io, self.current)?;
        // Compare every pixel, including the last. Slice equality lowers
        // to an unsupported indirect memcmp in the production object.
        let mut delta = 0u32;
        for (now, before) in self
            .current
            .as_chunks::<4>()
            .0
            .iter()
            .zip(self.saved.as_chunks::<4>().0)
        {
            delta |= u32::from_le_bytes(*now) ^ u32::from_le_bytes(*before);
        }
        if delta != 0 {
            return Err(Failure::Readback);
        }
        self.receiver.verify(io)?;
        returned_mode(io)?;
        link.retained(io)
    }
}

impl Instance<Video<'_>> {
    pub(crate) fn claim(&self) -> &VideoClaim {
        &self.storage.claim
    }
}

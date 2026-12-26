// SPDX-License-Identifier: MIT
//! SD-34. CPU aperture samples on either side of the control-only RM
//! lifetime. No allocation, CE submission or evidence of DMA coherence.
use super::*;
use nv_rs_core::{
    gpu::{
        bar0_poll::is_pri_fault_word,
        gp104_vram_check::{BAR0_WINDOW_REG, PROBE_DWORDS, WINDOW_ALIGN},
    },
    le::idx,
    mmu::vram::Range,
};

const BLOCKS: usize = 79;
const BYTES: usize = 4 * PROBE_DWORDS;
type Line = [u8; BYTES];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Pass {
    BeforeAcr,
    AfterUnload,
}

// First-open BSS only. Remember the pre-ACR originals across the entire
// lifetime, including withdrawal. Never print data or put it on the stack.
pub(super) struct Probe {
    originals: [Line; BLOCKS],
    state: u8,
}

// Reject PRI fault responses even on the otherwise discarded bus flush
// read. The pattern generator excludes the same sentinels. An ambiguous
// original aborts the capture before any VRAM write.
struct SampleIo<'a, R>(&'a mut R);

impl<R: pramin::Registers> pramin::Registers for SampleIo<'_, R> {
    fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
        let value = self.0.read32(reg)?;
        if is_pri_fault_word(value) {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        Ok(value)
    }

    fn write32(&mut self, reg: u32, value: u32) -> Result<(), NvStatus> {
        self.0.write32(reg, value)
    }
}

struct Aperture<'a, R> {
    io: &'a mut R,
    selector: u32,
    window: pramin::Window,
}
impl<'a, R: pramin::Registers> Aperture<'a, R> {
    fn open(io: &'a mut R) -> Result<Self, i32> {
        let selector = io.read32(BAR0_WINDOW_REG).map_err(|_| -5)?;
        let mut window = pramin::Window::new();
        window.observe_window(selector).map_err(|_| -116)?;
        Ok(Self {
            io,
            selector,
            window,
        })
    }

    fn check(&mut self) -> Result<(), i32> {
        if self.window.recovery_required() || self.io.read32(BAR0_WINDOW_REG) != Ok(self.selector) {
            return Err(-116);
        }
        Ok(())
    }

    // The operation mutex excludes other selectors. Re-sample the live
    // register even if the cached base still looks right (#2997).
    fn access(
        &mut self,
        op: impl FnOnce(&mut pramin::Window, &mut R) -> Result<(), pramin::Error>,
    ) -> Result<(), i32> {
        self.check()?;
        self.window
            .observe_window(self.selector)
            .map_err(|_| -116)?;
        let result = op(&mut self.window, self.io);
        if self.window.recovery_required() {
            self.window.recover(self.io).map_err(|_| -5)?;
        }
        self.check()?;
        result.map_err(|_| -5)
    }

    fn read(&mut self, addr: u64, buf: &mut Line) -> Result<(), i32> {
        self.access(|w, io| w.read(io, addr, buf))
    }

    fn store(&mut self, addr: u64, line: &Line) -> Result<(), i32> {
        self.access(|w, io| w.write(io, addr, line))
    }
}

// Change every byte. Distinguish the pass, window and word even when all
// originals are zero. Keep both generated payloads clear of PRI encodings.
fn pattern(original: &Line, block: usize, pass: Pass, out: &mut Line) {
    for word in 0..PROBE_DWORDS {
        let i = word * 4;
        let key = if pass == Pass::BeforeAcr { 0x5b } else { 0xa6 };
        out[i] = original[i] ^ (block as u8 + 1);
        out[i + 1] = original[i + 1] ^ (word as u8 + 1);
        out[i + 2] = original[i + 2] ^ key;
        out[i + 3] = original[i + 3] ^ key.rotate_left(3);
        if is_pri_fault_word(idx::u32(out, i)) {
            out[i + 3] ^= 0x20;
        }
    }
}

impl Probe {
    #[inline(never)]
    fn run(
        &mut self,
        io: &mut impl pramin::Registers,
        range: Range,
        pass: Pass,
    ) -> Result<(), i32> {
        let first = pass == Pass::BeforeAcr;
        if self.state != u8::from(!first)
            || range.start != 0x1_fe21_0000
            || range.end != range.start + BLOCKS as u64 * WINDOW_ALIGN
        {
            return Err(-116);
        }
        // A failed pass consumes the probe, including failures before stores.
        self.state = 2;
        let mut checked = SampleIo(io);
        let mut port = Aperture::open(&mut checked)?;
        let address = |n: usize| range.start + n as u64 * WINDOW_ALIGN;
        let mut data = [0; BYTES];
        let mut target = [0; BYTES];
        for (n, original) in self.originals.iter_mut().enumerate() {
            port.read(address(n), &mut data)?;
            if first {
                idx::copy(original, &data);
            } else if !idx::eq(original, &data) {
                return Err(-116);
            }
        }
        // Keep all samples distinct and live until the second sweep so
        // aliasing between selectors cannot pass a per-line round trip.
        let mut attempted = 0;
        let test = (|| {
            for (n, original) in self.originals.iter().enumerate() {
                port.read(address(n), &mut data)?;
                if !idx::eq(original, &data) {
                    return Err(-116);
                }
                pattern(original, n, pass, &mut target);
                attempted = n + 1;
                port.store(address(n), &target)?;
            }
            for (n, original) in self.originals.iter().enumerate() {
                port.read(address(n), &mut data)?;
                pattern(original, n, pass, &mut target);
                if !idx::eq(&target, &data) {
                    return Err(-5);
                }
            }
            Ok(())
        })();
        // A failing store can have changed a prefix. Recover even that
        // line, but do not write again through an uncertain selector.
        let mut restored = true;
        for n in (0..attempted).rev() {
            port.check()?;
            restored &= port.store(address(n), &self.originals[n]).is_ok();
        }
        for (n, original) in self.originals.iter().enumerate() {
            port.read(address(n), &mut data)?;
            restored &= idx::eq(original, &data);
        }
        if !restored {
            return Err(-5);
        }
        test?;
        if first {
            self.state = 1;
        } else {
            for original in &mut self.originals {
                idx::zero(original);
            }
        }
        Ok(())
    }
}

impl Runtime<'_, '_> {
    #[inline(never)]
    fn probe_extension(
        &mut self,
        lease: &GpuLease,
        guard: &mut LockedGpuRegisters,
        pass: Pass,
    ) -> Result<Range, i32> {
        if !matches!(self.loan.origin, Origin::Initial(s) if s.arena == initial::InitialArena::ReserveCompute)
            || !guard.matches_gpu(lease)
            || !lease.matches_pci(self.pci)
            || !guard.matches_gpu(self.pin.as_ref().ok_or(-19)?)
            || self.parked.is_none()
            || self.token.is_none()
        {
            return Err(-116);
        }
        self.generation()?;
        current(lease)?;
        let secure = self.secure.as_ref().ok_or(-116)?;
        secure.check_gpu(guard).map_err(reservation_errno)?;
        let claim = secure.claim.as_ref().ok_or(-116)?;
        secure.check_storage(guard, claim)?;
        let (slot, raw) = guard.gp104_residency_io();
        let range = slot
            .extension_range(
                claim,
                self.layout.as_ref().ok_or(-116)?,
                pass == Pass::AfterUnload,
            )
            .map_err(reservation_errno)?;
        self.extension
            .as_mut()
            .ok_or(-116)?
            .run(&mut Checked(raw), range, pass)?;
        current(lease)?;
        self.generation()?;
        self.verify_parked(lease, guard)?;
        Ok(range)
    }

    #[inline(never)]
    pub(super) fn sample_extension(
        &mut self,
        lease: &GpuLease,
        guard: &mut LockedGpuRegisters,
        pass: Pass,
    ) -> Result<(), i32> {
        use crate::adapter_start::gp104_rm_note as note;
        if self.extension.is_none() {
            return Ok(());
        }
        let first = pass == Pass::BeforeAcr;
        let range = self.probe_extension(lease, guard, pass).inspect_err(|rc| {
            note(lease, if first { 0x61e } else { 0x61f }, *rc as u32);
        })?;
        if first {
            note(lease, 0x610, (range.start >> 12) as u32);
            note(lease, 0x611, (range.end >> 12) as u32);
        }
        let step = if first { 0x612 } else { 0x614 };
        note(lease, step, BLOCKS as u32);
        note(lease, step + 1, (BLOCKS * BYTES) as u32);
        Ok(())
    }
}

#[cfg(test)]
#[path = "extension_tests.rs"]
mod tests;

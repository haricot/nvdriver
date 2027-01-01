// SPDX-License-Identifier: MIT
// Under the same PCI ticket, API/node lock and register guard as bind_engine.
// Mode 133 is exclusive of mode 125. No client VMA or other allocator may
// borrow the four huge pages while they back the kernel engine's storage.
use super::*;
use crate::{gp104_residency::client_event::Event, kernel_vec::AutoKernelVec};

impl Runtime<'_, '_> {
    #[inline(never)]
    pub(super) fn admit_client_gr(
        &mut self,
        guard: &mut LockedGpuRegisters,
        engine: &mut LiveEngine,
    ) -> Result<(), i32> {
        #[cfg(not(test))]
        {
            unsafe extern "C" {
                fn nv_rs_pci_gp104_client_current(p: *mut c_void, scheduling: bool) -> i32;
            }
            // SAFETY: initial owner still holds the exact PCI lease.
            status(unsafe { nv_rs_pci_gp104_client_current(self.pci, false) })?;
        }
        let maps = self.client_maps.ok_or(-116)?;
        let (bytes, control, _) = self.gr_parked(guard)?;
        let prefix = self.context.as_ref().ok_or(-116)?.span();
        if self.pfifo
            || self.execute
            || self.extension.is_some()
            || !self.hold_gr
            || self.client_event.is_some()
            || bytes != 0xeb100
            || maps.len() != 0x40000
            || prefix.end.checked_sub(prefix.start) != Some(ContextPrefix::BYTES)
            || prefix.end != self.layout.as_ref().ok_or(-116)?.grant_range().start
            || engine.vram_cursor != control.internal_floor()
            || engine.vram_cursor_init != control.internal_cursor()
        {
            return Err(-116);
        }
        let mut golden = AutoKernelVec::<u32>::new();
        if !golden.0.reserve(bytes as usize / 4) {
            return Err(-12);
        }
        for _ in 0..bytes / 4 {
            golden.0.push(0).ok_or(-12)?;
        }
        let lease = self.pin.as_ref().ok_or(-116)?;
        let held = self.layout.as_ref().ok_or(-116)?;
        let claim = self
            .secure
            .as_ref()
            .and_then(|s| s.claim.as_ref())
            .ok_or(-116)?;
        let fw = self.firmware.gr_firmware();
        let (saved, topology) =
            fw.prepare_gr_client(guard, held, claim, golden.0.as_mut_slice())?;
        // Completion also verifies the saved claim and erases the live scratch.
        // Never retire this temporary GR instance twice.
        fw.finish_gr_channel(guard, held, claim, saved)?;
        self.check_stop(lease)?;
        // SAFETY: sole initial owner, matching pin and operation guard.
        let event = self
            .client_event
            .insert(unsafe { Event::acquire(lease, guard) }?);
        // SAFETY: real FECS save from this exact power epoch, verified maps
        // and a zeroed EVENT pinned by this runtime through withdraw_client_gr.
        unsafe {
            engine.install_gp104_template(event.address(), topology, golden.0.as_slice(), maps)
        }
        .map_err(|_| -116)?;
        for word in golden.0.as_mut_slice() {
            *word = core::hint::black_box(0);
        }
        // Never expand the *internal* descending cursor into the user prefix.
        // Swap in a disjoint, bounded heap, withholding the first 64 KiB.
        engine.vram_floor = prefix.start + 0x10000;
        engine.vram_cursor_init = prefix.end;
        engine.vram_cursor = prefix.end;
        Ok(())
    }

    #[inline(never)]
    pub(super) fn withdraw_client_gr(
        &mut self,
        guard: &mut LockedGpuRegisters,
        engine: &mut LiveEngine,
    ) -> Result<(), i32> {
        let (_, control, _) = self.gr_parked(guard)?;
        let lease = self.pin.as_ref().ok_or(-116)?;
        let prefix = self.context.as_ref().ok_or(-116)?.span();
        let event = self.client_event.as_mut().ok_or(-116)?;
        engine.check_gp104_control(self.pci)?;
        engine.retire_client_heap(prefix.start + 0x10000, prefix.end, event.address())?;
        engine.vram_floor = control.internal_floor();
        engine.vram_cursor_init = control.internal_cursor();
        engine.vram_cursor = engine.vram_floor;
        current(lease)?;
        // SAFETY: the ticket and worker pin still cover the whole function.
        status(unsafe { nv_rs_pci_gp104_runtime_drain(self.pci) })?;
        // SAFETY: no WFI pin, no outstanding tree or list, all engine-owned
        // storage erased. Return through the original PCI context only.
        unsafe { event.release(lease, guard) }?;
        self.client_event = None;
        self.client_maps = None;
        Ok(())
    }
}

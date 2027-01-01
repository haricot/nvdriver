// SPDX-License-Identifier: MIT
// Under the same PCI ticket, API/node lock and register guard as bind_engine.
// Mode 133 reserves its own kernel heap below the four aligned user pages.
// Neither the internal boot heap nor a client VMA can alias that storage.
use super::*;
use crate::{gp104_residency::client_event::Event, kernel_vec::AutoKernelVec};

impl Runtime<'_, '_> {
    /// Called only after bind_engine and under the same API and node locks.
    pub(crate) fn client_video(
        &self,
    ) -> Result<Option<nv_rs_core::rmapi::memory::VideoRegion>, i32> {
        if self.client_maps.is_none() {
            return Ok(None);
        }
        self.generation()?;
        let grant = self.context.as_ref().ok_or(-116)?;
        let heap = grant.client_heap().ok_or(-116)?;
        let first = grant.page(0).ok_or(-116)?;
        let last = grant.page(ContextPrefix::PAGES - 1).ok_or(-116)?;
        if self.client_event.is_none()
            || self.bound_control.is_none()
            || self.bound_control != self.token
            || first.start != heap.end
            || last.end.checked_sub(first.start) != Some(ContextPrefix::BYTES)
            || last.end != self.layout.as_ref().ok_or(-116)?.grant_range().start
        {
            return Err(-116);
        }
        Ok(Some(nv_rs_core::rmapi::memory::VideoRegion {
            base: first.start,
            last: last.end - 1,
        }))
    }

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
        let pages = self.context.as_ref().ok_or(-116)?;
        let heap = pages.client_heap().ok_or(-116)?;
        let prefix = pages.span();
        if heap.end != prefix.start
            || heap.end.checked_sub(heap.start) != Some(ContextPrefix::CLIENT_HEAP_BYTES)
        {
            return Err(-116);
        }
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
        // No page in this prefix is eligible for the RM video allocator
        // until its identity and initial zero contents have been verified.
        engine
            .clear_gp104_client_gr(prefix.start, ContextPrefix::BYTES)
            .map_err(|_| -116)?;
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
        engine.vram_floor = heap.start + 0x10000;
        engine.vram_cursor_init = heap.end;
        engine.vram_cursor = heap.end;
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
        let pages = self.context.as_ref().ok_or(-116)?;
        let heap = pages.client_heap().ok_or(-116)?;
        let prefix = pages.span();
        if heap.end != prefix.start
            || heap.end.checked_sub(heap.start) != Some(ContextPrefix::CLIENT_HEAP_BYTES)
        {
            return Err(-116);
        }
        let event = self.client_event.as_mut().ok_or(-116)?;
        engine.check_gp104_control(self.pci)?;
        engine.retire_client_heap(heap.start + 0x10000, heap.end, event.address())?;
        engine
            .clear_gp104_client_gr(prefix.start, ContextPrefix::BYTES)
            .map_err(|_| -116)?;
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

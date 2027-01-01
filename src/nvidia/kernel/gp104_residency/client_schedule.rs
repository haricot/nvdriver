// SPDX-License-Identifier: MIT
// No generic unbind or recovery is allowed to act on this lifetime.
// A partial bind or removal is terminal even before RM updates its flags.
use nv_rs_core::rmapi::channel::Group as ClientGroup;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupState {
    Ready,
    Running { image: usize, header: u32 },
    Stopped,
    Unconfirmed,
}

impl LiveEngine {
    fn owned_image(
        &self,
        group: &ClientGroup,
        slots: &[(u32, u64); 8],
        enable: bool,
    ) -> Option<usize> {
        if self.arch_mode != EngineArchMode::Pascal(ChipId::Gp104)
            || self.gpu_id != group.gpu
            || group.runlist != 0
            || self.pt_quiescence_unconfirmed()
            || self.client_members.len() != slots.len()
        {
            return None;
        }
        let idx = self.client_images.iter().position(|i| {
            !i.retired
                && i.group == group.id
                && i.generation == group.unique_id
                && i.client == group.client
        })?;
        let image = self.client_images.as_slice()[idx];
        let layout = image.layout?;
        for (i, &(id, instance)) in slots.iter().enumerate() {
            if id >= self.num_channels.min(4096)
                || instance < self.vram_floor
                || instance.checked_add(PAGE)? > self.vram_cursor_init
                || !instance.is_multiple_of(PAGE)
                || slots[..i]
                    .iter()
                    .any(|&(ch, addr)| ch >= id || addr == instance)
            {
                return None;
            }
            let m = self
                .client_members
                .iter()
                .find(|m| m.channel == id && m.instance == instance)?;
            if m.image != idx || m.wfi == 0 || m.wfi != layout[0] || (enable && m.objects == 0) {
                return None;
            }
        }
        Some(idx)
    }

    pub(super) fn primary_running(&self, primary: &ClientGroup) -> bool {
        let Some(GroupState::Running { image, .. }) =
            self.gp104_source.as_ref().map(|s| s.state)
        else {
            return false;
        };
        primary.gpu == self.gpu_id && primary.in_use && !primary.schedule_pending
            && primary.runlist == 0 && !self.pt_quiescence_unconfirmed()
            && self.client_images.as_slice().get(image).is_some_and(|im| {
                !im.retired && im.layout.is_some() && im.group == primary.id
                    && im.generation == primary.unique_id && im.client == primary.client
                    && Some(im.space) == primary.space
            })
    }

    pub(crate) fn client_transport_failed(&mut self) {
        if let Some(source) = self.gp104_source.as_mut() {
            source.state = GroupState::Unconfirmed;
        }
    }

    // Both lists share the powered PCI ticket. Only the worker handling
    // a submission may revoke it. An unclaimed request never enters here.
    fn abort_client_submission(&mut self) -> NvStatus {
        self.client_transport_failed();
        #[cfg(all(not(nv_rs_edu_guest), not(test)))]
        if self.active && !self.pci.is_null() && !self.gp104_private_execute {
            unsafe extern "C" {
                fn nv_rs_pci_gp104_client_abort(p: *mut core::ffi::c_void) -> i32;
            }
            // SAFETY: C checks the task and ticket under the access lock.
            // Keep every GR and CE pin even if PCI revocation itself fails.
            let _ = unsafe { nv_rs_pci_gp104_client_abort(self.pci) };
        }
        status::INVALID_STATE
    }

    pub(super) fn group_quiet(&self) -> bool {
        self.gp104_source
            .as_ref()
            .is_some_and(|s| matches!(s.state, GroupState::Ready | GroupState::Stopped))
    }

    #[inline(never)]
    pub(super) fn transition_client(
        &mut self,
        group: &ClientGroup,
        header: [u32; 4],
        slots: &[(u32, u64); 8],
        enable: bool,
    ) -> NvStatus {
        if self.client_remote() {
            return self.client_mut(move |e| e.transition_client(group, header, slots, enable))
                .unwrap_or(status::INVALID_STATE);
        }
        let Some(source) = self.gp104_source.as_ref() else {
            return status::INVALID_STATE;
        };
        if source.ce_mask != 0 {
            return status::INVALID_STATE;
        }
        let state = source.state;
        let Some(image) = self.owned_image(group, slots, enable) else {
            return status::INVALID_STATE;
        };
        let running = GroupState::Running {
            image,
            header: header[0],
        };
        if state != (if enable { GroupState::Ready } else { running })
            || header[1] != 8
            || header[2] != group.id
            || header[3] != 0
        {
            return status::INVALID_STATE;
        }
        // Never allow generic close to infer idleness from software flags.
        let Some(source) = self.gp104_source.as_mut() else {
            return status::INVALID_STATE;
        };
        source.state = GroupState::Unconfirmed;
        if self
            .transition_hardware(group.id, header, slots, enable)
            .is_err()
        {
            return self.abort_client_submission();
        }
        let Some(source) = self.gp104_source.as_mut() else {
            return status::INVALID_STATE;
        };
        source.state = if enable { running } else { GroupState::Stopped };
        status::OK
    }

    #[inline(never)]
    fn transition_hardware(
        &mut self,
        group: u32,
        header: [u32; 4],
        slots: &[(u32, u64); 8],
        enable: bool,
    ) -> Result<(), i32> {
        #[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
        {
            if !self.active || self.pci.is_null() || self.gp104_private_execute {
                return Err(-116);
            }
            if enable {
                // All WFI words belong to live pinned instances, before
                // the first CCSR write. Do not rely on stale promotion data.
                for m in self.client_members.iter() {
                    if self.wfi_pair(*m) != Some(Self::wfi_words(m.wfi)) {
                        return Err(-116);
                    }
                }
                self.client_power(true)?;
                #[cfg(not(test))]
                ce_hw::prepare(self)?;
                client_master(self, true)?;
                check_client_owner(self)?;
                client_stop::start(self, group, header, slots)?;
                check_client_owner(self)
            } else {
                check_client_owner(self)?;
                client_stop::stop(self, group, slots)?;
                client_master(self, false)?;
                if self.gp104_source.as_ref().is_some_and(|s| s.ce_port.is_some()) {
                    self.client_aux_power(false)?;
                    self.gp104_source.as_mut().ok_or(-116)?.ce_port = None;
                }
                self.client_power(false)
            }
        }
        #[cfg(any(nv_rs_edu_guest, all(test, not(feature = "host"))))]
        {
            let _ = (group, header, slots, enable);
            Err(-95)
        }
    }

    #[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
    #[inline(never)]
    fn client_power(&mut self, start: bool) -> Result<(), i32> {
        let mut probes = core::mem::replace(
            &mut self.gp104_source.as_mut().ok_or(-116)?.power,
            AutoKernelVec::new(),
        );
        if start && probes.0.is_empty() {
            // SAFETY: fresh aligned slot. Initialize the full probe in place.
            unsafe {
                probes
                    .0
                    .push_with(|dst| dst.write(gp104_private::Probe::new()))
            }
            .ok_or(-12)?;
        }
        let result = match probes.0.as_mut_slice() {
            [p] => gp104_private::client_engines(self, p, start),
            _ => Err(-116),
        };
        self.gp104_source.as_mut().ok_or(-116)?.power = probes;
        result
    }

    #[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
    #[inline(never)]
    pub(crate) fn retire_client_heap(
        &mut self,
        floor: u64,
        end: u64,
        event: u64,
    ) -> Result<(), i32> {
        if !self.group_quiet()
            || self.client_gr_busy()
            || !self.external_pd_roots.is_empty()
            || !self.raw_method_bufs.is_empty()
            || !self.method_bufs.is_empty()
            || !self.tsg_gr_ctxs.is_empty()
            || !self.prepared_map_links.is_empty()
            || self.pt_quiescence_unconfirmed()
            || self.vram_floor != floor
            || self.vram_cursor_init != end
            || !(floor..=end).contains(&self.vram_cursor)
            || self
                .gp104_source
                .as_ref()
                .is_none_or(|s| s.event_dma != event || s.ce_mask != 0 || s.ce.0.iter().any(|p| p.token != 0))
            || self.runlist_pending.iter().any(|r| r[0] || r[1])
        {
            return Err(-116);
        }
        // Erase the entire loan, including pages returned to a free list.
        self.clear_gp104_client_gr(floor, end - floor)
            .map_err(|_| -116)?;
        self.free_blocks.clear_and_free();
        self.free_pt_4k.clear_and_free();
        self.free_pt_8k.clear_and_free();
        self.owned_pt_4k.clear_and_free();
        self.client_globals = None;
        self.client_images.clear_and_free();
        self.client_members.clear_and_free();
        // Wipe in place. Moving the eight CE pins onto the stack with
        // Option::take emits an out-of-line memcpy in the kernel build.
        if let Some(source) = self.gp104_source.as_mut() {
            for word in source.words.0.as_mut_slice() {
                *word = core::hint::black_box(0);
            }
        }
        self.gp104_source = None;
        Ok(())
    }
}

// An EVENT loan is not permission for PFIFO to fetch a system-memory
// PDB. The worker must also hold a live, separately authorized DMA window
// and the shared engine grant. Never enable bus mastering here.
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
fn check_client_owner(e: &LiveEngine) -> Result<(), i32> {
    #[cfg(not(test))]
    {
        unsafe extern "C" {
            fn nv_rs_pci_gp104_client_current(p: *mut core::ffi::c_void, scheduling: bool) -> i32;
        }
        // SAFETY: pinned by the publisher. C checks the task and ticket.
        let rc = unsafe { nv_rs_pci_gp104_client_current(e.pci, true) };
        if rc != 0 {
            return Err(rc);
        }
    }
    if e.gp104_source.as_ref().is_some_and(|s| s.ce_port.is_some()) {
        return e.check_client_aux();
    }
    if e.read_pri_register(0x200) != Some(0x400071e1) {
        return Err(-116);
    }
    Ok(())
}

#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
fn client_master(e: &LiveEngine, start: bool) -> Result<(), i32> {
    #[cfg(not(test))]
    {
        unsafe extern "C" {
            fn nv_rs_pci_gp104_client_master(p: *mut core::ffi::c_void, start: bool) -> i32;
        }
        // SAFETY: same ticket, single powered worker, live EVENT and UVM pins.
        let rc = unsafe { nv_rs_pci_gp104_client_master(e.pci, start) };
        if rc != 0 {
            return Err(rc);
        }
    }
    #[cfg(test)]
    let _ = (e, start);
    Ok(())
}

include!("client_ce.rs");
include!("client_power_ce.rs");
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
include!("client_irq.rs");
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
mod ce_hw {
    include!("client_ce_hw.rs");
}

// SPDX-License-Identifier: MIT
// One external TSG owns list 0 for its whole lifetime. Do not mix this
// transaction with generic retry, per-channel removal or engine recovery.
impl<A: RmAlloc> Table<A> {
    /// Includes channels awaiting deferred retirement and orphaned pins.
    pub fn gp104_heap_unused(&self, gpu: u32) -> bool {
        !self.channels.iter().flatten().any(|ch| ch.gpu == gpu)
            && !self.groups.iter().flatten().any(|g| g.gpu == gpu)
            && !self.uvm_pins.iter().flatten().any(|p| p.gpu == gpu)
            && !self.deferred_instances.iter().flatten().any(|d| d.gpu == gpu)
    }

    #[inline(never)]
    fn exclusive_group(
        &mut self,
        engine: &mut dyn Engine,
        group: &Group,
        enable: bool,
    ) -> NvStatus {
        if group.runlist != 0
            || group.schedule_pending
            || group.in_use == enable
            || self.member_count(group.client, group.handle) != 8
        {
            return status::INVALID_STATE;
        }
        let mut slots = [(0u32, 0u64); 8];
        let mut tree = None;
        for (i, ch) in self.members(group.client, group.handle).enumerate() {
            let token = (u64::from(group.client) << 32) | u64::from(ch.handle);
            let Some(pinned) = self.uvm_pinned_tree(token) else {
                return status::INVALID_STATE;
            };
            if tree.replace(pinned).is_some_and(|id| id != pinned)
                || self.uvm_pinned_instance(token) != Some((group.gpu, ch.instance.address, false))
                || ch.gpu != group.gpu
                || ch.runlist != 0
                || !ch.runlist_set
                || ch.runqueue != 0
                || !ch.pascal_bar1_userd
                || ch.instance.aperture != Aperture::Video
                || ch.physical == 0
                || !ch.context_bound
                || ch.runlist_removal_state != 0
                || ch.bound == enable
                || ch.enabled == enable
                || ch.enable_staged == enable
                || ch.on_runlist == enable
                || ch.disables > u32::from(enable)
                || slots[..i]
                    .iter()
                    .any(|&(id, addr)| id == ch.id || addr == ch.instance.address)
            {
                return status::INVALID_STATE;
            }
            // Same ascending ChID order as emit_runlist_group.
            let mut j = i;
            while j > 0 && slots[j - 1].0 > ch.id {
                slots[j] = slots[j - 1];
                j -= 1;
            }
            slots[j] = (ch.id, ch.instance.address);
        }
        let (timeout, scale) = Self::encode_timeslice(group.timeslice_us);
        let header = image::runlist_header(timeout, scale, 8, group.id);
        let rc = engine.gp104_transition(group, header, &slots, enable);
        if rc != status::OK {
            return rc;
        }
        for ch in self.channels.iter_mut().flatten().filter(|ch| {
            !ch.retire_pending && ch.client == group.client && ch.group == group.handle
        }) {
            ch.bound = enable;
            ch.on_runlist = enable;
            ch.enabled = enable;
            ch.enable_staged = enable;
            ch.disables = u32::from(!enable);
        }
        if let Some(g) = self.group_mut(group.client, group.handle) {
            g.in_use = enable;
        }
        status::OK
    }

    /// The one-shot owner retires the entire group before *any* member
    /// releases WFI, method buffers, instance pages or the UVM tree. The
    /// remaining seven pins are still individually owned by UVM.
    #[inline(never)]
    pub fn stop_exclusive_gp104(
        &mut self,
        engine: &mut dyn Engine,
        client: u32,
        handle: u32,
    ) -> bool {
        let Some(ch) = self.channel(client, handle) else {
            return false;
        };
        if !engine.exclusive_gp104(ch.gpu) || !ch.pascal_bar1_userd {
            return true;
        }
        let Some(group) = self.group(client, ch.group) else {
            return !ch.bound && !ch.enabled && !ch.on_runlist && !ch.enable_staged;
        };
        if !group.in_use {
            return !ch.bound
                && !ch.enabled
                && !ch.on_runlist
                && !ch.enable_staged
                && !group.schedule_pending
                && engine.gp104_stopped(ch.gpu);
        }
        self.exclusive_group(engine, &group, false) == status::OK
    }
}

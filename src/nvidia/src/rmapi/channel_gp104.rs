// SPDX-License-Identifier: MIT
// One external TSG owns list 0 for its whole lifetime. Do not mix this
// transaction with generic retry, per-channel removal or engine recovery.
// _nv039920rm +0x3ed..+0x476, 580.178.04. A device-parented
// channel gets an independent A06C. Its notifier belongs to the channel.
// The physical Max-Q profile admits no vGPU calling context.
fn gp104_implicit_params(out: &mut [u8; GROUP_PARAMS], channel: &[u8]) {
    put(out, 8, word(channel, 0x1c));
    put(out, 12, word(channel, 0x80));
}

/// Local GP104 application profile. Each set of ChIDs has its own
/// Pascal runlist. Return the first ChID, runlist and C0B5 engine index.
/// The live owner must also validate this route against its device.
pub fn gp104_ce_route(chid: u32) -> Option<(u32, u32, u32)> {
    match chid {
        8..=11 => Some((8, 5, 2)),
        12..=15 => Some((12, 6, 3)),
        _ => None,
    }
}

impl<A: RmAlloc> Table<A> {
    /// A client may construct separate, unscheduled channels while its
    /// eight-member group runs. No secondary gets authority over list 0.
    #[inline(never)]
    fn gp104_running_primary(
        &self, engine: &mut dyn Engine, client: u32, gpu: u32,
    ) -> Option<&Group> {
        let mut active = self.groups.iter().flatten().filter(|g| g.gpu == gpu && g.in_use && g.runlist == 0);
        let primary = active.next()?;
        if active.next().is_some()
            || primary.client != client
            || primary.schedule_pending
            || primary.runlist != 0
            || self.member_count(client, primary.handle) != 8
            || !engine.gp104_running(primary)
        {
            return None;
        }
        Some(primary)
    }

    #[inline(never)]
    fn gp104_direct_allowed(
        &self, engine: &mut dyn Engine, client: u32, gpu: u32, space: u32,
    ) -> bool {
        let Some(primary) = self.gp104_running_primary(engine, client, gpu) else {
            return false;
        };
        if space == 0 || primary.space != Some(space) {
            return false;
        }
        // C06F arrives before the C0B5 that selects its engine. Limit
        // admission to a prefix of one bank. A partial or uncertain CE2
        // list must never authorize the first CE3 allocation.
        let mut occupied = 0u32;
        let mut running = 0u32;
        for c in self.channels.iter().flatten().filter(|c| c.gpu == gpu) {
            if c.retire_pending || c.client != client || !c.pascal_bar1_userd
                || c.space != space || c.physical == 0 || c.runlist_removal_state != 0
                || c.id >= 16 || occupied & (1 << c.id) != 0
            {
                return false;
            }
            occupied |= 1 << c.id;
            if c.group == primary.handle {
                if c.id >= 8 || c.group_id != primary.id || c.rm_group != 0 || !c.bound
                    || !c.on_runlist || !c.enabled || !c.enable_staged || !c.context_bound
                {
                    return false;
                }
            } else if c.id < 8 || c.rm_group == 0 || c.rm_group != c.group {
                return false;
            } else if c.bound {
                running |= 1 << c.id;
            } else if c.enabled || c.enable_staged || c.on_runlist {
                return false;
            }
        }
        let count = occupied.count_ones();
        if occupied != (1 << count) - 1 {
            return false;
        }
        match running {
            0 => count < 12,
            0x0f00 if count < 16 => {
                let Some(first) = self.members(client, primary.handle).next() else { return false };
                let token = u64::from(client) << 32 | u64::from(first.handle);
                let Some(tree) = self.uvm_pinned_tree(token) else { return false };
                let Some((address, true)) = self.channel_root(client, first.handle) else { return false };
                if tree == 0 || address == 0
                    || engine.engine_runlist(gpu, ENGINE_COPY0 + 2) != Some(5)
                    || engine.engine_runlist(gpu, ENGINE_COPY0 + 3) != Some(6)
                {
                    return false;
                }
                for c in self.channels.iter().flatten() {
                    if c.gpu == gpu && c.bound
                        && (!self.gp104_ce_pinned(c, tree, (address, true))
                            || (c.id >= 8 && self.gp104_ce_group(client, c.handle).is_none()))
                    {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn gp104_can_release_group(&self, engine: &mut dyn Engine, g: &Group) -> bool {
        // Never mistake an uncertain transition for an unused channel.
        // UVM may already have retired the primary before RM_FREE.
        engine.gp104_stopped(g.gpu)
            || self.gp104_running_primary(engine, g.client, g.gpu)
                .is_some_and(|p| p.handle != g.handle && p.id != g.id)
    }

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
                || ch.rm_group != 0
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
        if !enable {
            let st = self.gp104_ce_drain(engine, group);
            if st != status::OK {
                return st;
            }
        }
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
            return false;
        };
        if ch.rm_group != 0 {
            if group.in_use {
                return self.gp104_ce_change(engine, client, handle, false) == status::OK;
            }
            return ch.rm_group == group.handle
                && ch.group_id == group.id
                && ch.gpu == group.gpu
                && !group.in_use
                && !group.schedule_pending
                && self.member_count(client, group.handle) == 1
                && !ch.bound && !ch.enabled && !ch.on_runlist && !ch.enable_staged
                && ch.runlist_removal_state == 0
                && self.gp104_can_release_group(engine, &group);
        }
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

/// Snapshot sent to the exclusive worker for one list. Slot i is ChID
/// 8+i on list 5 or 12+i on list 6. The changed slot identifies the list.
/// Inactive slots outside the union of the two masks stay empty.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gp104CeSlot {
    pub header: [u32; 4],
    pub group: u32,
    pub generation: u32,
    pub id: u32,
    pub instance: u64,
    pub token: u64,
}

impl<A: RmAlloc> Table<A> {
    /// The implicit group, engine object, physical channel and runlist
    /// must agree even after the channel has been scheduled.
    pub fn gp104_ce_group(&self, client: u32, handle: u32) -> Option<&Group> {
        let ch = self.channels.iter().flatten()
            .find(|c| c.client == client && c.handle == handle)?;
        let g = self.groups.iter().flatten()
            .find(|g| g.client == client && g.handle == ch.group)?;
        self.gp104_ce_member(g, ch).then_some(g)
    }

    #[cfg(test)]
    fn gp104_ce_identity(&self, client: u32, handle: u32) -> bool {
        self.gp104_ce_group(client, handle).is_some()
    }

    #[inline(never)]
    fn gp104_ce_member(&self, g: &Group, ch: &Channel) -> bool {
        let Some((_, list, index)) = gp104_ce_route(ch.id) else { return false };
        if g.gpu != ch.gpu || g.id != ch.group_id || g.client != ch.client
            || !g.legacy || g.handle == 0 || g.handle != ch.rm_group || ch.group != g.handle
            || ch.space == 0 || g.space != Some(ch.space) || g.schedule_pending
            || !g.runlist_assigned || !ch.runlist_set || g.runlist != list || ch.runlist != list
            || ch.runqueue != 0 || ch.veid != 0 || ch.retire_pending
            || ch.physical == 0 || !ch.pascal_bar1_userd
            || ch.instance.aperture != Aperture::Video || ch.instance.address == 0
            || ch.runlist_removal_state != 0 || ch.on_runlist != g.in_use
            || ch.bound != g.in_use || ch.enabled != g.in_use || ch.enable_staged != g.in_use
            || ch.disables > u32::from(!g.in_use)
            || self.member_count(ch.client, ch.group) != 1
        {
            return false;
        }
        let mut objects = self.objects.iter().flatten()
            .filter(|o| o.client == ch.client && o.channel == ch.handle);
        objects.next().is_some_and(|o| {
            o.class == CLASS_COPY_PASCAL_A && o.engine == ENGINE_COPY0 + index
                && o.engine_descriptor == (ENGDESC_COPY | index)
        }) && objects.next().is_none()
    }

    #[inline(never)]
    fn gp104_ce_pinned(&self, ch: &Channel, tree: u64, root: (u64, bool)) -> bool {
        let token = u64::from(ch.client) << 32 | u64::from(ch.handle);
        ch.context_bound && self.uvm_pinned_tree(token) == Some(tree)
            && self.uvm_pinned_instance(token) == Some((ch.gpu, ch.instance.address, false))
            && self.channel_root(ch.client, ch.handle) == Some(root)
    }

    /// _nv039940rm dispatches A06F0303 to _nv019339rm. The latter
    /// clears +0x3b0, compares +0x378 bit 2 and passes exactly one
    /// channel through _nv028268rm to _nv028267rm. Here the owner
    /// additionally requires a complete, pinned before/after image.
    #[inline(never)]
    fn gp104_ce_change(
        &mut self, engine: &mut dyn Engine, client: u32, handle: u32, enable: bool,
    ) -> NvStatus {
        let Some(target) = self.channels.iter().flatten()
            .find(|c| c.client == client && c.handle == handle && !c.retire_pending)
        else { return status::OBJECT_NOT_FOUND };
        let gpu = target.gpu;
        let Some((base, list, index)) = gp104_ce_route(target.id)
        else { return status::INVALID_STATE };
        if engine.engine_runlist(gpu, ENGINE_COPY0 + index) != Some(list) {
            return status::NOT_SUPPORTED;
        }
        let Some(primary) = self.gp104_running_primary(engine, client, gpu)
        else { return status::INVALID_STATE };
        let Some((address, true)) = self.channel_root(client, handle)
        else { return status::INVALID_STATE };
        let Some(tree) = self.uvm_pinned_tree(u64::from(client) << 32 | u64::from(handle))
        else { return status::INVALID_STATE };
        let root = (address, true);
        if address == 0 || tree == 0 || target.rm_group == 0
            || primary.space != Some(target.space) || primary.handle == target.group
        {
            return status::INVALID_STATE;
        }
        for c in self.members(client, primary.handle) {
            if c.gpu != gpu || c.space != target.space || c.group_id != primary.id
                || !c.bound || !c.enabled || !c.on_runlist || !c.enable_staged
                || !self.gp104_ce_pinned(c, tree, root)
            {
                return status::INVALID_STATE;
            }
        }
        let bit = 1u8 << (target.id - base);
        let mut before = 0u8;
        // Build in place. Returning a 192-byte array from try_from_fn
        // would introduce a memcpy relocation in the kernel.
        let mut slots = [core::hint::black_box(Gp104CeSlot::default()); 4];
        for g in self.groups.iter().flatten().filter(|g| g.gpu == gpu) {
            if g.client != client || g.schedule_pending {
                return status::INVALID_STATE;
            }
            if g.handle == primary.handle || (!g.in_use && g.handle != target.group) {
                continue;
            }
            let Some(ch) = self.members(client, g.handle).next()
            else { return status::INVALID_STATE };
            if !self.gp104_ce_member(g, ch) || g.id == primary.id || ch.space != target.space
                || !self.gp104_ce_pinned(ch, tree, root)
                || self.channels.iter().flatten().any(|other| {
                    other.gpu == gpu && other.handle != ch.handle
                        && (other.id == ch.id || other.instance.address == ch.instance.address
                            || other.group_id == g.id)
                })
            {
                return status::INVALID_STATE;
            }
            // The other list keeps its live pins but contributes no words
            // to this replacement. Validate its route before proceeding.
            if g.runlist != list {
                let Some((_, _, sibling)) = gp104_ce_route(ch.id)
                else { return status::INVALID_STATE };
                if engine.engine_runlist(gpu, ENGINE_COPY0 + sibling) != Some(g.runlist) {
                    return status::INVALID_STATE;
                }
                continue;
            }
            let index = (ch.id - base) as usize;
            if g.in_use {
                before |= 1 << index;
            }
            let (timeout, scale) = Self::encode_timeslice(g.timeslice_us);
            slots[index] = Gp104CeSlot {
                header: image::runlist_header(timeout, scale, 1, g.id),
                group: g.id, generation: g.unique_id, id: ch.id,
                instance: ch.instance.address,
                token: u64::from(client) << 32 | u64::from(ch.handle),
            };
        }
        if slots[(target.id - base) as usize].token != (u64::from(client) << 32 | u64::from(handle)) {
            return status::INVALID_STATE;
        }
        if (before & bit != 0) == enable {
            return status::OK;
        }
        let st = engine.gp104_ce_transition(primary, &slots, before, before ^ bit);
        if st != status::OK {
            return st;
        }
        // The API lock protects both entries across the synchronous join.
        let group = target.group;
        if let Some(ch) = self.channel_mut(client, handle) {
            ch.flag_3b0 = false;
            ch.bound = enable;
            ch.on_runlist = enable;
            ch.enabled = enable;
            ch.enable_staged = enable;
            ch.disables = u32::from(!enable);
        }
        if let Some(g) = self.group_mut(client, group) {
            g.in_use = enable;
        }
        status::OK
    }

    /// Withdrawing GR must never strand a CE on a released page tree.
    /// Drain both lists in reverse admission order, one confirmation per channel.
    #[inline(never)]
    fn gp104_ce_drain(&mut self, engine: &mut dyn Engine, primary: &Group) -> NvStatus {
        for _ in 0..8 {
            let Some(g) = self.groups.iter().flatten().filter(|g| {
                g.gpu == primary.gpu && g.in_use && g.id != primary.id
            }).min_by_key(|g| core::cmp::Reverse(g.runlist)) else { break };
            if g.client != primary.client || !matches!(g.runlist, 5 | 6) {
                return status::INVALID_STATE;
            }
            let Some(h) = self.members(g.client, g.handle).next().map(|ch| ch.handle)
            else { return status::INVALID_STATE };
            let st = self.gp104_ce_change(engine, primary.client, h, false);
            if st != status::OK {
                return st;
            }
        }
        if self.groups.iter().flatten().any(|g| {
            g.gpu == primary.gpu && (g.schedule_pending || (g.in_use && g.id != primary.id))
        }) || self.channels.iter().flatten().any(|ch| {
            ch.gpu == primary.gpu && ch.rm_group != 0
                && (ch.bound || ch.enabled || ch.on_runlist || ch.enable_staged
                    || ch.runlist_removal_state != 0)
        }) {
            return status::INVALID_STATE;
        }
        status::OK
    }
}

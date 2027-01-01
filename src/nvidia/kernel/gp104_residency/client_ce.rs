// SPDX-License-Identifier: MIT
// GP104 CE2 and CE3 use independent one-channel TSGs. The eight GR channels
// retain their WFI images, list and DMA loan throughout these changes.
use nv_rs_core::rmapi::channel::{gp104_ce_route, Gp104CeSlot, Table as ClientTable};
use nv_rs_core::rmapi::slab::RmAlloc as ClientAlloc;

#[derive(Clone, Copy, Default)]
struct CePin {
    token: u64,
    tree: u64,
    instance: u64,
    generation: u32,
    group: u32,
    bound: bool,
    header: u32,
}

// _nv039940rm -> A06F0303 -> _nv019339rm -> _nv028268rm -> _nv028267rm.
// One changed TSG per command. Use the same 8-byte Pascal encoders as
// the submission path, and always encode the entire surviving list.
#[inline(never)]
fn ce_words(base_id: u32, slots: &[Gp104CeSlot; 4], mask: u8, out: &mut [u32; 16]) -> Result<(), i32> {
    use nv_rs_core::rmapi::{channel::Instance, channel_image};
    if mask & !15 != 0 {
        return Err(-22);
    }
    let mut pos = 0;
    for (i, s) in slots.iter().enumerate() {
        if mask & (1 << i) == 0 {
            continue;
        }
        let scale = ((s.header[0] >> 16) & 15) as u8;
        let timeout = (s.header[0] >> 24) as u8;
        if s.id != base_id + i as u32
            || s.instance == 0
            || !s.instance.is_multiple_of(PAGE)
            || s.header != channel_image::runlist_header(timeout, scale, 1, s.group)
        {
            return Err(-22);
        }
        let h = legacy_fifo::encode_pascal_runlist_tsg(s.group, 1, scale, timeout).ok_or(-22)?;
        let entry = channel_image::runlist_entry(
            0,
            Instance {
                address: s.instance,
                aperture: Aperture::Video,
            },
            s.id,
            0,
        )
        .ok_or(-22)?;
        let ch = legacy_fifo::encode_pascal_runlist_channel(entry).ok_or(-22)?;
        out[pos] = h[0];
        out[pos + 1] = h[1];
        out[pos + 2] = ch[0];
        out[pos + 3] = ch[1];
        pos += 4;
    }
    Ok(())
}

// A provider belongs to this powered source generation, never a caller
// or a userspace argument. It must observe each step before acknowledging.
// A false result after entry holds all pins until the owner is retired.
type CePort = fn(&mut LiveEngine, CeStep, u32, u8, u8, &[u32; 16], &[u32; 16]) -> bool;

#[derive(Clone, Copy, PartialEq, Debug)]
enum CeStep {
    Verify,
    Stage,
    Bind,
    Disable,
    Preempt,
    Publish,
    Drain,
    Unbind,
    Confirm,
}

// _nv028267rm orders disable, preempt, replacement, flush and unbind.
// The two images remain borrowed until the final acknowledgement.
fn ce_transaction(before: u8, after: u8, mut step: impl FnMut(CeStep) -> bool) -> bool {
    use CeStep::*;
    if (before | after) > 15 || (before ^ after).count_ones() != 1 || !step(Verify) || !step(Stage)
    {
        return false;
    }
    let add = after & !before != 0;
    if add {
        if !step(Bind) {
            return false;
        }
    } else if !step(Disable) || !step(Preempt) {
        return false;
    }
    step(Publish) && (add || step(Drain) && step(Unbind)) && step(Confirm)
}

impl LiveEngine {
    pub(crate) fn is_ce_pin(&self, token: u64, instance: u64) -> bool {
        self.gp104_source.as_ref().is_some_and(|s| {
            s.ce.0
                .iter()
                .any(|p| token != 0 && p.token == token && p.instance == instance)
        })
    }

    #[inline(never)]
    pub(crate) fn retain_client_ce<A: ClientAlloc>(
        &mut self,
        table: &mut ClientTable<A>,
        client: u32,
        handle: u32,
        tree: u64,
        root: (u64, bool),
        bind: bool,
    ) -> Result<u32, NvStatus> {
        let bad = status::INVALID_STATE;
        let token = (u64::from(client) << 32) | u64::from(handle);
        let info = table.channel_info(client, handle).ok_or(bad)?;
        let g = table.gp104_ce_group(client, handle).ok_or(bad)?;
        let (group, generation) = (g.id, g.unique_id);
        let (_, list, ce) = gp104_ce_route(info.id).ok_or(bad)?;
        if info.context_bound
            || self.gpu_id != info.gpu
            || self.pt_quiescence_unconfirmed()
            || !root.1
            || root.0 == 0
            || tree == 0
            || token == 0
            || table.channel_root(client, handle) != Some(root)
            || info.instance.address < self.vram_floor
            || info
                .instance
                .address
                .checked_add(PAGE)
                .is_none_or(|v| v > self.vram_cursor_init)
            || !info.instance.address.is_multiple_of(PAGE)
            || self
                .client_members
                .iter()
                .any(|m| m.instance == info.instance.address)
            || info.runlist != list
            || self.engine_runlist(info.gpu, 9 + ce) != Some(list)
        {
            return Err(bad);
        }
        let source = self.gp104_source.as_mut().ok_or(bad)?;
        let GroupState::Running { image, .. } = source.state else {
            return Err(bad);
        };
        let gr = self.client_images.as_slice().get(image).ok_or(bad)?;
        if gr.retired
            || gr.layout.is_none()
            || gr.root != root.0
            || gr.space != info.space
            || gr.client != client
            || g.in_use
            || g.id == gr.group
            || source.ce.0.iter().any(|p| p.token != 0 && p.tree != tree)
        {
            return Err(bad);
        }
        let idx = (info.id - 8) as usize;
        if source.ce_mask & (1 << idx) != 0 {
            return Err(bad);
        }
        if bind {
            let pin = source.ce.0.as_mut_slice().get_mut(idx).ok_or(bad)?;
            if pin.bound
                || pin.tree != tree
                || pin.token != token
                || pin.instance != info.instance.address
                || pin.group != group
                || pin.generation != generation
                || table.uvm_pinned_tree(token) != Some(tree)
                || table.uvm_pinned_instance(token) != Some((info.gpu, pin.instance, false))
                || !table.set_context_bound(client, handle, true)
            {
                return Err(bad);
            }
            pin.bound = true;
        } else {
            while source.ce.0.len() < 8 {
                source
                    .ce
                    .0
                    .push(CePin::default())
                    .ok_or(status::NO_MEMORY)?;
            }
            if source.ce.0.as_slice()[idx].token != 0
                || source.ce.0.iter().any(|p| {
                    p.token != 0
                        && (p.instance == info.instance.address
                            || p.group == group
                            || p.token == token)
                })
            {
                return Err(bad);
            }
            let rc = table.uvm_pin_unique(tree, token, client, handle);
            if rc != status::OK {
                return Err(rc);
            }
            source.ce.0.as_mut_slice()[idx] = CePin {
                token,
                tree,
                instance: info.instance.address,
                generation,
                group,
                bound: false,
                header: 0,
            };
        }
        Ok(group)
    }

    #[inline(never)]
    fn detach_client_ce<A: ClientAlloc>(
        &mut self,
        table: &mut ClientTable<A>,
        client: u32,
        handle: u32,
        instance: u64,
        retired: bool,
    ) -> bool {
        let token = (u64::from(client) << 32) | u64::from(handle);
        if !retired {
            let Some(ch) = table.channel_info(client, handle) else {
                return false;
            };
            if ch.instance.address != instance
                || ch.gpu != self.gpu_id
                || gp104_ce_route(ch.id).is_none_or(|(_, list, _)| list != ch.runlist)
                || !table.stop_exclusive_gp104(self, client, handle)
            {
                return false;
            }
        }
        let Some(source) = self.gp104_source.as_mut() else {
            return false;
        };
        let Some(i) = source
            .ce
            .0
            .iter()
            .position(|p| p.token == token && p.instance == instance)
        else {
            return false;
        };
        let pin = &mut source.ce.0.as_mut_slice()[i];
        if source.state == GroupState::Unconfirmed
            || source.ce_mask & (1 << i) != 0
            || pin.tree != table.uvm_pinned_tree(token).unwrap_or(0)
            || !retired && !table.mark_stopped(client, handle)
        {
            return false;
        }
        pin.bound = false;
        true
    }

    pub(crate) fn release_client_ce(&mut self, token: u64, tree: u64) -> bool {
        let Some(source) = self.gp104_source.as_mut() else {
            return false;
        };
        let Some(i) = source.ce.0.iter().position(|p| p.token == token) else {
            return false;
        };
        let pin = &mut source.ce.0.as_mut_slice()[i];
        if pin.tree != tree
            || pin.bound
            || source.ce_mask & (1 << i) != 0
            || source.state == GroupState::Unconfirmed
        {
            return false;
        }
        pin.token = 0;
        true
    }

    #[inline(never)]
    pub(super) fn transition_client_ce(
        &mut self,
        primary: &ClientGroup,
        slots: &[Gp104CeSlot; 4],
        before: u8,
        after: u8,
    ) -> NvStatus {
        if self.client_remote() {
            return self
                .client_mut(|e| e.transition_client_ce(primary, slots, before, after))
                .unwrap_or(status::INVALID_STATE);
        }
        if !self.primary_running(primary)
            || (before | after) > 15
            || (before ^ after).count_ones() != 1
        {
            return status::INVALID_STATE;
        }
        let Some(source) = self.gp104_source.as_ref() else {
            return status::INVALID_STATE;
        };
        // The changed channel selects one bank. Do not let a caller reinterpret
        // the other bank's pin or change its publication on a local update.
        let changed = (before ^ after).trailing_zeros() as usize;
        let Some((base_id, list, ce)) = gp104_ce_route(slots[changed].id) else {
            return status::INVALID_STATE;
        };
        let offset = (base_id - 8) as usize;
        let shift = offset as u32;
        if (source.ce_mask >> shift) & 15 != before || source.ce.0.len() != 8 {
            return status::INVALID_STATE;
        }
        for (i, s) in slots.iter().enumerate() {
            let pin = source.ce.0.as_slice()[offset + i];
            if (before | after) & (1 << i) == 0 {
                if s.token != 0 || s.instance != 0 {
                    return status::INVALID_STATE;
                }
                continue;
            }
            if !pin.bound
                || pin.token == 0
                || pin.token != s.token
                || pin.instance != s.instance
                || pin.group != s.group
                || pin.generation != s.generation
                || before & (1 << i) != 0 && pin.header != s.header[0]
            {
                return status::INVALID_STATE;
            }
        }
        let mut old = [0; 16];
        let mut new = [0; 16];
        if ce_words(base_id, slots, before, &mut old).is_err() || ce_words(base_id, slots, after, &mut new).is_err() {
            return status::INVALID_STATE;
        }
        let Some(port) = source.ce_port else {
            // No list-specific grant. Nothing has been submitted.
            return status::NOT_SUPPORTED;
        };
        if self.engine_runlist(primary.gpu, 9 + ce) != Some(list) {
            return status::INVALID_STATE;
        }
        if !ce_transaction(before, after, |step| {
            port(self, step, list, before, after, &old, &new)
        }) {
            return self.abort_client_submission();
        }
        let Some(source) = self.gp104_source.as_mut() else {
            return status::INVALID_STATE;
        };
        source.ce_mask = (source.ce_mask & !(15 << shift)) | (after << shift);
        let bank = &mut source.ce.0.as_mut_slice()[offset..offset + 4];
        for (i, pin) in bank.iter_mut().enumerate() {
            pin.header = if after & (1 << i) != 0 {
                slots[i].header[0]
            } else {
                0
            };
        }
        status::OK
    }
}

#[cfg(test)]
mod gp104_client_ce_tests {
    use super::*;

    // A provider can fail after Publish. Keep even the unscheduled
    // sibling pinned and never let another transaction enter the port.
    fn late_failure_holds_pins() {
        let mut e = LiveEngine::new();
        e.gpu_id = 0x100;
        e.arch_mode = EngineArchMode::Pascal(ChipId::Gp104);
        let mut routes = [None; 9];
        routes[2] = Some(5);
        e.ptop_copy = Some(routes);
        let group = ClientGroup {
            client: 1, handle: 2, gpu: e.gpu_id, space: Some(3), error_notifier: 0,
            engine_param: 0, id: 0, unique_id: 1, runlist: 0, runlist_assigned: true,
            timeslice_us: 0, interleave_level: 0, legacy: true, subcontexts: 0,
            method_buffers: [0; 2], context: 0, graphics_context: 0,
            legacy_shares: [0; 2], in_use: true, schedule_pending: false,
        };
        e.client_images.push(Image {
            client: 1, space: 3, root: PAGE, group: 0, generation: 1,
            base: PAGE, bytes: PAGE, retired: false, layout: Some([PAGE; 8]),
        }).unwrap();
        let mut ce = AutoKernelVec::new();
        let mut slots = [Gp104CeSlot::default(); 4];
        for i in 0..8 {
            let pin = CePin {
                token: 20 + i, tree: 7, instance: (30 + i) * PAGE,
                generation: 2 + i as u32, group: 1 + i as u32, bound: i == 0, header: 0,
            };
            ce.0.push(pin).unwrap();
            if i == 0 {
                slots[0] = Gp104CeSlot {
                    header: nv_rs_core::rmapi::channel_image::runlist_header(128, 3, 1, 1),
                    group: 1, generation: 2, id: 8, instance: pin.instance, token: pin.token,
                };
            }
        }
        e.gp104_source = Some(Source {
            state: GroupState::Running { image: 0, header: 0 },
            ce, ce_mask: 0, ce_port: None, ce_power: ClientCePower::default(),
            #[cfg(all(not(nv_rs_edu_guest), feature = "host"))]
            power: AutoKernelVec::new(),
            event_dma: PAGE, topology: [[1, 2, 2]; 4], words: AutoKernelVec::new(),
        });
        assert_eq!(e.transition_client_ce(&group, &slots, 0, 1), status::NOT_SUPPORTED);
        assert!(e.primary_running(&group));
        e.gp104_source.as_mut().unwrap().ce_port =
            Some(|_, step, _, _, _, _, _| step != CeStep::Confirm);
        assert_eq!(e.transition_client_ce(&group, &slots, 0, 1), status::INVALID_STATE);
        let s = e.gp104_source.as_mut().unwrap();
        assert!(s.state == GroupState::Unconfirmed && s.ce_mask == 0);
        s.ce_port = Some(|_, _, _, _, _, _, _| panic!("retry after lost confirmation"));
        assert!(!e.release_client_ce(21, 7));
        assert!(e.is_ce_pin(20, 30 * PAGE) && e.is_ce_pin(21, 31 * PAGE));
        assert_eq!(e.transition_client_ce(&group, &slots, 0, 1), status::INVALID_STATE);
        e.client_images.clear_and_free();
    }

    #[test]
    fn gp104_client_ce_join_and_stop_require_every_ack() {
        use CeStep::*;
        let add = &[Verify, Stage, Bind, Publish, Confirm][..];
        let drop = &[
            Verify, Stage, Disable, Preempt, Publish, Drain, Unbind, Confirm,
        ][..];
        for before in 0u8..16 {
            for after in 0u8..16 {
                let allowed = (before ^ after).count_ones() == 1;
                let seq = if after > before { add } else { drop };
                for fail in 0..=seq.len() {
                    let mut n = 0;
                    let result = ce_transaction(before, after, |step| {
                        assert_eq!(step, seq[n]);
                        n += 1;
                        n != fail
                    });
                    assert_eq!(result, allowed && fail == 0);
                    assert_eq!(
                        n,
                        if !allowed {
                            0
                        } else if fail == 0 {
                            seq.len()
                        } else {
                            fail
                        }
                    );
                }
            }
        }
        assert!(!ce_transaction(0, 16, |_| panic!("out of range")));
        late_failure_holds_pins();
    }

    #[test]
    fn gp104_client_ce_exact_pascal_images() {
        let mut slots = [Gp104CeSlot::default(); 4];
        for (i, s) in slots.iter_mut().enumerate() {
            s.id = 8 + i as u32;
            s.group = i as u32 + 1;
            s.header = nv_rs_core::rmapi::channel_image::runlist_header(128, 3, 1, s.group);
            s.instance = 0x19c2000 - 0x3000 * i as u64;
        }
        for mask in 0u8..16 {
            let mut out = [0; 16];
            ce_words(8, &slots, mask, &mut out).unwrap();
            let mut n = 0;
            for i in 0..4 {
                if mask & (1 << i) == 0 {
                    continue;
                }
                assert_eq!(out[n..n + 4], [0x0600e001 + i, 0, 8 + i, 0x19c2 - i * 3]);
                n += 4;
            }
            assert!(out[n..].iter().all(|v| *v == 0));
        }
        let mut ce3 = slots;
        for s in &mut ce3 {
            s.id += 4;
            s.group += 4;
            s.header = nv_rs_core::rmapi::channel_image::runlist_header(128, 3, 1, s.group);
            s.instance -= 12 * PAGE;
        }
        let mut image = [0;16];
        ce_words(12, &ce3, 15, &mut image).unwrap();
        for (i, row) in image.chunks_exact(4).enumerate() {
            let i = i as u32;
            assert_eq!(row, [0x0600e005 + i, 0, 12 + i, 0x19b6 - i * 3]);
        }
        assert!(ce_words(8, &ce3, 1, &mut image).is_err());
        assert!(ce_words(12, &slots, 1, &mut image).is_err());
        slots[3].header[1] = 8;
        assert!(ce_words(8, &slots, 8, &mut [0; 16]).is_err());
        slots[0].instance += 1;
        assert!(ce_words(8, &slots, 1, &mut [0; 16]).is_err());
    }
}

// SPDX-License-Identifier: MIT
// GP104 CE2 uses independent one-channel TSGs. The eight GR channels
// retain their WFI images, list and DMA loan throughout these changes.
use nv_rs_core::rmapi::channel::{Gp104CeSlot, Table as ClientTable};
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
fn ce_words(slots: &[Gp104CeSlot; 4], mask: u8, out: &mut [u32; 16]) -> Result<(), i32> {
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
        if s.id != 8 + i as u32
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
type CePort = fn(&LiveEngine, CeStep, u8, u8, &[u32; 16], &[u32; 16]) -> bool;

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
        if !table.gp104_ce_identity(client, handle)
            || info.context_bound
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
            || self.engine_runlist(info.gpu, 11) != Some(5)
        {
            return Err(bad);
        }
        let g = table.group(client, info.group).ok_or(bad)?;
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
        let idx = info.id.checked_sub(8).filter(|i| *i < 4).ok_or(bad)? as usize;
        if source.ce_mask & (1 << idx) != 0 {
            return Err(bad);
        }
        if bind {
            let pin = source.ce.0.as_mut_slice().get_mut(idx).ok_or(bad)?;
            if pin.bound
                || pin.tree != tree
                || pin.token != token
                || pin.instance != info.instance.address
                || pin.group != g.id
                || pin.generation != g.unique_id
                || table.uvm_pinned_tree(token) != Some(tree)
                || table.uvm_pinned_instance(token) != Some((info.gpu, pin.instance, false))
                || !table.set_context_bound(client, handle, true)
            {
                return Err(bad);
            }
            pin.bound = true;
        } else {
            while source.ce.0.len() < 4 {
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
                            || p.group == g.id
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
                generation: g.unique_id,
                group: g.id,
                bound: false,
                header: 0,
            };
        }
        Ok(g.id)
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
                || ch.runlist != 5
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
            || self.engine_runlist(primary.gpu, 11) != Some(5)
        {
            return status::INVALID_STATE;
        }
        let Some(source) = self.gp104_source.as_ref() else {
            return status::INVALID_STATE;
        };
        if source.ce_mask != before || source.ce.0.len() != 4 {
            return status::INVALID_STATE;
        }
        for (i, s) in slots.iter().enumerate() {
            let pin = source.ce.0.as_slice()[i];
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
        if ce_words(slots, before, &mut old).is_err() || ce_words(slots, after, &mut new).is_err() {
            return status::INVALID_STATE;
        }
        let Some(port) = source.ce_port else {
            // No list-specific grant. Nothing has been submitted.
            return status::NOT_SUPPORTED;
        };
        if !ce_transaction(before, after, |step| {
            port(self, step, before, after, &old, &new)
        }) {
            self.client_transport_failed();
            return status::INVALID_STATE;
        }
        let Some(source) = self.gp104_source.as_mut() else {
            return status::INVALID_STATE;
        };
        source.ce_mask = after;
        for (i, pin) in source.ce.0.as_mut_slice().iter_mut().enumerate() {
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
            ce_words(&slots, mask, &mut out).unwrap();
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
        slots[3].header[1] = 8;
        assert!(ce_words(&slots, 8, &mut [0; 16]).is_err());
        slots[0].instance += 1;
        assert!(ce_words(&slots, 1, &mut [0; 16]).is_err());
    }
}

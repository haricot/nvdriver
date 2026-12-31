// SPDX-License-Identifier: MIT
//! GP104 external VA spaces. _nv041197rm -> _nv041075rm allocates
//! MAIN and PATCH per graphics context. _nv041132rm leaves VA placement
//! to UVM. Neither a golden copy nor a WFI pointer belongs in this path.
use super::*;

const PAGE: u64 = 4096;
// _nv032909rm, index 16, Graphics+0x1158 on HAL 0x1f -> _nv031648rm.
const PATCH: u64 = PAGE;

#[derive(Clone, Copy)]
pub(super) struct Image {
    client: u32,
    space: u32,
    root: u64,
    group: u32,
    generation: u32,
    base: u64,
    bytes: u64,
    retired: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Member {
    image: usize,
    channel: u32,
    instance: u64,
    objects: u32,
}

impl Image {
    fn owns(&self, obj: &GrObject) -> bool {
        !self.retired
            && self.group == obj.group
            && self.generation == obj.generation
            && self.client == obj.client
            && self.space == obj.space
            && Some((self.root, true)) == obj.root
    }
}

impl LiveEngine {
    // All pages including the partial final FECS page must be private and
    // clean before the first descriptor is visible. Verify by window to
    // avoid a selector round trip for every dword of a nearly 1 MiB image.
    #[inline(never)]
    fn clear_gp104_client_gr(&self, base: u64, bytes: u64) -> Result<(), NvStatus> {
        if !self.active || self.pci.is_null() {
            return Err(status::INVALID_STATE);
        }
        self.pramin_zero_pascal_checked(base, bytes)
            .map_err(|_| status::INVALID_STATE)?;
        self.flush_bus_checked()
            .map_err(|_| status::INVALID_STATE)?;
        let saved = self
            .read_pri_register(PRAMIN_WIN_REG as u32)
            .ok_or(status::INVALID_STATE)?;
        let verify = (|| {
            let mut selected = None;
            for addr in (base..base + bytes).step_by(4) {
                let window = (addr >> 16) as u32;
                if selected != Some(window) {
                    self.select_pramin_checked(window)?;
                    selected = Some(window);
                }
                if self.read_pci_checked(PRAMIN_BASE + (addr & 0xffff)) != Some(0) {
                    return Err(status::INVALID_STATE);
                }
            }
            Ok(())
        })();
        let restore = self.select_pramin_checked(saved);
        verify.and(restore)
    }

    #[inline(never)]
    fn gp104_new_image(&mut self, obj: &GrObject, root: u64) -> Result<usize, NvStatus> {
        let main = self.gr_ctx_sizes[0];
        if self.gr_ctx_count == 0 || main.size == 0 || main.alignment != PAGE {
            return Err(status::INVALID_STATE);
        }
        let bytes = main
            .size
            .checked_add(PAGE - 1)
            .map(|v| v & !(PAGE - 1))
            .and_then(|size| size.checked_add(PATCH))
            .ok_or(status::NO_MEMORY)?;
        let free = self
            .client_images
            .iter()
            .enumerate()
            .position(|(idx, image)| {
                image.retired
                    && image.bytes == bytes
                    && !self.client_members.iter().any(|m| m.image == idx)
            });
        let cursor = self.vram_cursor;
        let base = if let Some(idx) = free {
            self.client_images.as_slice()[idx].base
        } else {
            if !self.client_images.reserve_one() {
                return Err(status::NO_MEMORY);
            }
            self.alloc_vram(bytes, PAGE).ok_or(status::NO_MEMORY)?
        };
        let clear = if base == 0
            || base < self.vram_floor
            || base < self.vram_cursor
            || base
                .checked_add(bytes)
                .is_none_or(|end| end > self.vram_cursor_init)
        {
            Err(status::INVALID_ADDRESS)
        } else {
            self.clear_gp104_client_gr(base, bytes)
        };
        if let Err(st) = clear {
            // Nothing published or submitted. A retry must clear the full span again.
            self.vram_cursor = cursor;
            return Err(st);
        }
        let image = Image {
            client: obj.client,
            space: obj.space,
            root,
            group: obj.group,
            generation: obj.generation,
            base,
            bytes,
            retired: false,
        };
        if let Some(idx) = free {
            self.client_images.as_mut_slice()[idx] = image;
            Ok(idx)
        } else {
            self.client_images.push(image).ok_or(status::NO_MEMORY)
        }
    }

    #[inline(never)]
    pub(super) fn acquire_client_gr(&mut self, gpu: u32, obj: &GrObject) -> Result<(), NvStatus> {
        let Some((root, true)) = obj.root else {
            return Err(status::INVALID_STATE);
        };
        if gpu != self.gpu_id
            || root == 0
            || root % PAGE != 0
            || obj.space == 0
            || obj.instance.aperture != Aperture::Video
            || obj.instance.address == 0
            || !obj.instance.address.is_multiple_of(PAGE)
            || obj.instance.address < self.vram_cursor
            || obj.instance.address >= self.vram_cursor_init
            || !self
                .raw_method_bufs
                .iter()
                .any(|(group, _)| *group == obj.group)
        {
            return Err(status::INVALID_STATE);
        }
        if let Some(m) = self
            .client_members
            .iter_mut()
            .find(|m| m.instance == obj.instance.address)
        {
            if m.channel != obj.channel || !self.client_images.as_slice()[m.image].owns(obj) {
                return Err(status::INVALID_STATE);
            }
            m.objects = m
                .objects
                .checked_add(1)
                .ok_or(status::INSUFFICIENT_RESOURCES)?;
            return Ok(());
        }
        if !self.client_members.reserve_one() {
            return Err(status::NO_MEMORY);
        }
        let existing = self
            .client_images
            .iter()
            .position(|image| !image.retired && image.group == obj.group);
        let image = match existing {
            Some(idx) if self.client_images.as_slice()[idx].owns(obj) => idx,
            None if obj.first_in_group => self.gp104_new_image(obj, root)?,
            _ => return Err(status::INVALID_STATE),
        };
        self.client_members
            .push(Member {
                image,
                channel: obj.channel,
                instance: obj.instance.address,
                objects: 1,
            })
            .ok_or(status::NO_MEMORY)?;
        Ok(())
    }

    pub(super) fn release_client_gr(&mut self, obj: &GrObject) {
        if let Some(m) = self.client_members.iter_mut().find(|m| {
            m.instance == obj.instance.address
                && m.channel == obj.channel
                && self.client_images.as_slice()[m.image].owns(obj)
        }) {
            m.objects = m.objects.saturating_sub(1);
        }
    }

    // Method retirement and instance retirement can happen in either order.
    // The latter is deferred until the last pin, including during RM close.
    pub(super) fn retire_client_group(&mut self, group: u32) {
        for image in self.client_images.iter_mut().filter(|i| i.group == group) {
            image.retired = true;
        }
    }

    pub(super) fn retire_client_instance(&mut self, channel: u32, instance: Instance) {
        let found = self.client_members.iter().position(|m| {
            m.channel == channel
                && m.instance == instance.address
                && instance.aperture == Aperture::Video
        });
        if let Some(idx) = found {
            let last = self.client_members.len() - 1;
            self.client_members.as_mut_slice().swap(idx, last);
            let _ = self.client_members.pop();
        }
    }

    pub(super) fn client_gr_busy(&self) -> bool {
        !self.client_members.is_empty() || self.client_images.iter().any(|i| !i.retired)
    }

    /// The caller checks the UVM tree identity and holds the RM lock through pinning.
    /// Return page spans, never the sub-page FECS byte count or the saved private image.
    #[inline(never)]
    pub(crate) fn gp104_client_spans(&self, obj: &GrObject) -> Result<[(u64, u64); 2], NvStatus> {
        let m = self
            .client_members
            .iter()
            .find(|m| {
                m.channel == obj.channel && m.instance == obj.instance.address && m.objects != 0
            })
            .ok_or(status::INVALID_STATE)?;
        let image = self.client_images.as_slice()[m.image];
        if !image.owns(obj)
            || !obj.external_space
            || obj.instance.aperture != Aperture::Video
            || image.base < self.vram_floor
            || image.base < self.vram_cursor
            || image.base + image.bytes > self.vram_cursor_init
        {
            return Err(status::INVALID_STATE);
        }
        let main = image.bytes - PATCH;
        Ok([(image.base, main), (image.base + main, PATCH)])
    }
}

impl LiveEngine {
    #[inline(never)]
    pub(crate) fn retain_gp104_images<A: nv_rs_core::rmapi::slab::RmAlloc>(
        &self,
        table: &mut nv_rs_core::rmapi::channel::Table<A>,
        client: u32,
        handle: u32,
        token: u64,
        tree: u64,
        root: (u64, bool),
    ) -> Result<(u32, [(u64, u64); 2]), NvStatus> {
        let info = table
            .channel_info(client, handle)
            .ok_or(status::INVALID_CHANNEL)?;
        let group = table
            .group(client, info.group)
            .ok_or(status::INVALID_STATE)?;
        if !self.active
            || self.gpu_id != info.gpu
            || !self.uses_gp104_ramfc(info.gpu)
            || !info.runlist_set
            || info.runlist != 0
            || info.context_bound
            || Some(root) != table.channel_root(client, handle)
        {
            return Err(status::INVALID_STATE);
        }
        let spans = self.gp104_client_spans(&GrObject {
            client,
            space: info.space,
            generation: group.unique_id,
            root: Some(root),
            group: info.group_id,
            channel: info.id,
            instance: info.instance,
            veid: info.veid,
            external_space: true,
            first_in_group: false,
        })?;
        let st = table.uvm_pin_unique(tree, token, client, handle);
        if st != status::OK {
            return Err(st);
        }
        Ok((info.group_id, spans))
    }
}

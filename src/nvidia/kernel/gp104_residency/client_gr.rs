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
    layout: Option<[u64; 8]>,
}

#[derive(Clone, Copy)]
pub(super) struct Member {
    image: usize,
    channel: u32,
    instance: u64,
    objects: u32,
    wfi: u64,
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
    pub(crate) fn clear_gp104_client_gr(&self, base: u64, bytes: u64) -> Result<(), NvStatus> {
        if self.client_remote() {
            return self.client_read(move |e| e.clear_gp104_client_gr(base, bytes))
                .unwrap_or(Err(status::INVALID_STATE));
        }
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
        let bank = match self.prepare_globals(obj, root) {
            Ok(bank) => bank,
            Err(st) => {
                self.vram_cursor = cursor;
                return Err(st);
            }
        };
        let clear = if base == 0
            || base < self.vram_floor
            || base < self.vram_cursor
            || base
                .checked_add(bytes)
                .is_some_and(|end| base < bank.base + bank.bytes && bank.base < end)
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
        self.client_globals = Some(bank);
        let image = Image {
            client: obj.client,
            space: obj.space,
            root,
            group: obj.group,
            generation: obj.generation,
            base,
            bytes,
            retired: false,
            layout: None,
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
        // A device-parented auxiliary channel may coexist with the
        // primary group but must never enlarge its WFI retirement set.
        if self.gp104_source.as_ref().is_some_and(|s| s.state != GroupState::Ready) {
            return Err(status::INVALID_STATE);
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
                wfi: 0,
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
        out: &mut [(u64, u64); 8],
    ) -> Result<u32, NvStatus> {
        let result = self.resolve_gp104_images(table, client, handle, root, out)?;
        let st = table.uvm_pin_unique(tree, token, client, handle);
        if st != status::OK {
            return Err(st);
        }
        Ok(result)
    }

    #[inline(never)]
    pub(crate) fn resolve_gp104_images<A: nv_rs_core::rmapi::slab::RmAlloc>(
        &self,
        table: &nv_rs_core::rmapi::channel::Table<A>,
        client: u32,
        handle: u32,
        root: (u64, bool),
        out: &mut [(u64, u64); 8],
    ) -> Result<u32, NvStatus> {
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
        let image = self
            .client_images
            .iter()
            .find(|i| i.group == info.group_id && !i.retired)
            .ok_or(status::INVALID_STATE)?;
        let source = self.gp104_source.as_ref().ok_or(status::NOT_SUPPORTED)?;
        let [bundle, pool, attrib, event, restricted, full] =
            self.bank_for(*image)?.spans(source.event_dma);
        *out = [
            spans[0], spans[1], bundle, pool, attrib, event, restricted, full,
        ];
        Ok(info.group_id)
    }
}

// _nv031654rm -> _nv031653rm. Sizes are in 256B units, but UVM
// raises the alignment of the descriptor to a complete page.
const BUNDLE: u64 = 0x3000;
const POOL: u64 = 0x20000;
const ATTR_MAX: u32 = 0x80_0000;

#[derive(Clone, Copy)]
pub(super) struct Globals {
    client: u32,
    space: u32,
    root: u64,
    base: u64,
    bytes: u64,
}

impl Globals {
    fn same_space(self, client: u32, space: u32, root: u64) -> bool {
        (self.client, self.space, self.root) == (client, space, root)
    }

    fn spans(self, event_dma: u64) -> [(u64, u64); 6] {
        [
            (self.base, BUNDLE),
            (self.base + BUNDLE, POOL),
            (
                self.base + BUNDLE + POOL,
                self.bytes - BUNDLE - POOL - 2 * ACCESS,
            ),
            ((1u64 << 63) | event_dma, EVENT),
            (self.base + self.bytes - 2 * ACCESS, ACCESS),
            (self.base + self.bytes - ACCESS, ACCESS),
        ]
    }
}

impl LiveEngine {
    // _nv031652rm adds 64 KiB for the native GP104 KGR+0x1a8 profile.
    // This is the external allocation only, not the private image layout.
    pub(crate) fn set_gp104_client_geometry(&mut self, live: Option<u32>) {
        self.gp104_client_attrib = live
            .filter(|&n| n != 0 && n.is_multiple_of(128))
            .and_then(|n| n.checked_add(0x10000))
            .filter(|&n| n <= ATTR_MAX)
            .unwrap_or(0);
    }

    fn global_bytes(&self) -> Result<u64, NvStatus> {
        let n = self.gp104_client_attrib;
        if n == 0 || !n.is_multiple_of(128) || n > ATTR_MAX {
            return Err(status::INVALID_STATE);
        }
        Ok(BUNDLE + POOL + 2 * ACCESS + u64::from(n).div_ceil(PAGE) * PAGE)
    }

    pub(super) fn has_external_gr(&self, group: u32) -> bool {
        self.client_images
            .iter()
            .any(|i| !i.retired && i.group == group)
    }

    // One bank per GPU owner, shared by TSGs of the same address space.
    // Reuse only after the last group and pin retire, even on handle reuse.
    #[inline(never)]
    fn prepare_globals(&mut self, obj: &GrObject, root: u64) -> Result<Globals, NvStatus> {
        let bytes = self.global_bytes()?;
        let base = match self.client_globals {
            Some(bank) => {
                if !self.valid_bank(bank, bytes) {
                    return Err(status::INVALID_STATE);
                }
                // EVENT belongs to the original owner until it retires the source.
                if self.gp104_source.is_some() && !bank.same_space(obj.client, obj.space, root) {
                    return Err(status::INVALID_STATE);
                }
                if self.client_gr_busy() {
                    if !bank.same_space(obj.client, obj.space, root) {
                        return Err(status::INVALID_STATE);
                    }
                    return Ok(bank);
                }
                bank.base
            }
            None => self.alloc_vram(bytes, PAGE).ok_or(status::NO_MEMORY)?,
        };
        let bank = Globals {
            client: obj.client,
            space: obj.space,
            root,
            base,
            bytes,
        };
        if !self.valid_bank(bank, bytes) {
            return Err(status::INVALID_ADDRESS);
        }
        self.clear_gp104_client_gr(base, bytes)?;
        Ok(bank)
    }

    fn valid_bank(&self, bank: Globals, bytes: u64) -> bool {
        bank.bytes == bytes
            && bank.base != 0
            && bank.base.is_multiple_of(PAGE)
            && bank.base >= self.vram_cursor
            && bank.base >= self.vram_floor
            && bank
                .base
                .checked_add(bytes)
                .is_some_and(|end| end <= self.vram_cursor_init)
    }

    fn bank_for(&self, image: Image) -> Result<Globals, NvStatus> {
        let bank = self.client_globals.ok_or(status::INVALID_STATE)?;
        if !self.valid_bank(bank, self.global_bytes()?)
            || !bank.same_space(image.client, image.space, image.root)
            || (bank.base < image.base + image.bytes && image.base < bank.base + bank.bytes)
        {
            return Err(status::INVALID_STATE);
        }
        Ok(bank)
    }

    #[inline(never)]
    pub(super) fn gp104_client_sizes(
        &self,
        gpu: u32,
        group: u32,
        buffers: &mut [ContextBuffer; CONTEXT_BUFFERS],
    ) -> Result<usize, NvStatus> {
        let image = self
            .client_images
            .iter()
            .find(|i| i.group == group && !i.retired)
            .ok_or(status::INVALID_STATE)?;
        if self.gpu_id != gpu || self.gr_ctx_count != 2 || self.gr_ctx_sizes[1].size != PATCH {
            return Err(status::INVALID_STATE);
        }
        for (i, (_, size)) in self.bank_for(*image)?.spans(0).into_iter().enumerate() {
            buffers[i + 2] = ContextBuffer {
                size,
                alignment: PAGE,
            };
        }
        Ok(8)
    }
}

include!("client_promotion.rs");

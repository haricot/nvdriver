// SPDX-License-Identifier: MIT
// External GP104 native, single ordinary client, no profiling or preemption buffers.
// Caller holds the RM lock across retention, mapping validation and promotion.
const EVENT: u64 = 0x10000;
const ACCESS: u64 = 0x80000;
const GOLDEN: usize = 0xeb100;
const MAIN: usize = 0xec000;

pub(super) struct Source {
    state: GroupState,
    ce: AutoKernelVec<CePin>,
    // Low four bits belong to CE2, high four bits to CE3.
    ce_mask: u8,
    ce_power: ClientCePower,
    ce_port: Option<CePort>,
    #[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
    power: AutoKernelVec<gp104_private::Probe>,
    event_dma: u64,
    topology: [[u8; 3]; 4],
    // Immutable snapshot. Never borrow the private laboratory GR image.
    words: AutoKernelVec<u32>,
}

impl LiveEngine {
    /// # Safety
    /// Only the exclusive engine owner may supply the saved FECS image, the
    /// matching native topology and both trusted access maps (restricted first).
    /// It must keep the zeroed coherent EVENT allocation pinned for this engine
    /// lifetime, dedicated to one client, and retire it before a change of owner.
    /// No ioctl or userspace mapping is a source for any of these inputs.
    #[allow(dead_code)]
    pub(crate) unsafe fn install_gp104_template(
        &mut self,
        event_dma: u64,
        topology: [[u8; 3]; 4],
        golden: &[u32],
        maps: &[u32],
    ) -> Result<(), NvStatus> {
        if self.arch_mode != EngineArchMode::Pascal(ChipId::Gp104)
            || self.gp104_source.is_some()
            || self.client_gr_busy()
            || self.gr_ctx_count != 2
            || self.gr_ctx_sizes[0].size != GOLDEN as u64
            || self.gr_ctx_sizes[1].size != PATCH
            || self.gp104_client_attrib != 0x41f800
            || event_dma == 0
            || !event_dma.is_multiple_of(PAGE)
            || event_dma > (1u64 << 40) - EVENT
            || topology
                .iter()
                .any(|c| !matches!(c, [1, 2, 2] | [2, 1, 2] | [2, 2, 1]))
            || golden.len() != GOLDEN / 4
            || !golden.iter().any(|&v| v != 0)
            || maps.len() != ACCESS as usize / 2
        {
            return Err(status::INVALID_STATE);
        }
        let mut words = AutoKernelVec::new();
        if !words.0.reserve(golden.len() + maps.len()) {
            return Err(status::NO_MEMORY);
        }
        for &v in golden.iter().chain(maps) {
            words.0.push(v).ok_or(status::NO_MEMORY)?;
        }
        self.gp104_source = Some(Source {
            state: GroupState::Ready,
            ce: AutoKernelVec::new(),
            ce_mask: 0,
            ce_power: ClientCePower::default(),
            // The worker installs a hardware port only after PCI admission.
            ce_port: None,
            #[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
            power: AutoKernelVec::new(),
            event_dma,
            topology,
            words,
        });
        Ok(())
    }

    fn image_read(&self, addr: u64) -> Option<u32> {
        self.pramin_read32_checked(addr)
    }
    fn image_write(&self, addr: u64, word: u32) -> Result<(), NvStatus> {
        self.pramin_write32_checked(addr, word)
    }
    fn image_fence(&self) -> Result<(), NvStatus> {
        self.flush_bus_checked()
    }

    // Only the first member writes the image. All subsequent members
    // verify the complete contents and identical VA layout before use.
    #[inline(never)]
    fn client_image_pass(
        &self,
        image: Image,
        va: &[u64; 8],
        write: bool,
        init_maps: bool,
    ) -> Result<(), NvStatus> {
        if self.client_remote() {
            // Borrow the image descriptor until the synchronous join. Moving it
            // into the call record would emit an out-of-line kernel memcpy.
            return self.client_read(|e| e.client_image_pass(image, va, write, init_maps))
                .unwrap_or(Err(status::INVALID_STATE));
        }
        let source = self.gp104_source.as_ref().ok_or(status::NOT_SUPPORTED)?;
        let bank = self.bank_for(image)?;
        let main =
            client_main::MainImage::new(va[0], va[1], client_patch::PAIRS as u32, va[6], va[5])
                .ok_or(status::INVALID_ADDRESS)?;
        let transfer = |addr: u64, v: u32| {
            if write {
                self.image_write(addr, v)
            } else if self.image_read(addr) == Some(v) {
                Ok(())
            } else {
                Err(status::INVALID_STATE)
            }
        };
        let globals = client_patch::Globals {
            bundle: va[2],
            pagepool: va[3],
            attrib: va[4],
        };
        let patch = image.base + MAIN as u64;
        let mut result = Ok(());
        let count = client_patch::emit_patch(globals, source.topology, |offset, reg, value| {
            if result.is_ok() {
                result = transfer(patch + offset as u64, reg)
                    .and_then(|_| transfer(patch + offset as u64 + 4, value));
            }
        });
        result?;
        if count != Some(client_patch::PAIRS) {
            return Err(status::INVALID_STATE);
        }
        let (golden, maps) = source.words.0.as_slice().split_at(GOLDEN / 4);
        if !write || init_maps {
            let start = bank.base + bank.bytes - 2 * ACCESS;
            for (i, &word) in maps.iter().enumerate() {
                transfer(start + 4 * i as u64, word)?;
            }
        }
        for (i, &word) in golden.iter().enumerate() {
            transfer(image.base + 4 * i as u64, main.word(4 * i, word))?;
        }
        if write {
            return self.image_fence();
        }
        for offset in (GOLDEN..MAIN).step_by(4) {
            transfer(image.base + offset as u64, 0)?;
        }
        for offset in (client_patch::BYTES..PAGE as usize).step_by(4) {
            transfer(patch + offset as u64, 0)?;
        }
        Ok(())
    }

    fn wfi_read(&self, member: Member, off: u32) -> Option<u32> {
        self.pramin_read32_checked(member.instance + u64::from(off))
    }
    fn wfi_write(&self, member: Member, off: u32, value: u32) -> Result<(), NvStatus> {
        self.pramin_write32_checked(member.instance + u64::from(off), value)
    }
    fn wfi_fence(&self, _member: Member) -> Result<(), NvStatus> {
        self.flush_bus_checked()
    }
    fn wfi_pair(&self, m: Member) -> Option<(u32, u32)> {
        if self.client_remote() {
            return self.client_read(move |e| e.wfi_pair(m))
                .unwrap_or(None);
        }
        Some((self.wfi_read(m, 0x210)?, self.wfi_read(m, 0x214)?))
    }
    fn wfi_words(va: u64) -> (u32, u32) {
        (va as u32 | 4, (va >> 32) as u32)
    }

    // _nv019334rm: two writes of the same low/high pair on promotion.
    // The channel is unscheduled during publication, including rollback.
    #[inline(never)]
    fn publish_wfi(&self, m: Member, va: u64) -> Result<(), NvStatus> {
        if self.client_remote() {
            return self.client_read(move |e| e.publish_wfi(m, va))
                .unwrap_or(Err(status::INVALID_STATE));
        }
        let words = Self::wfi_words(va);
        for _ in 0..if va == 0 { 1 } else { 2 } {
            self.wfi_write(m, 0x210, words.0)?;
            self.wfi_write(m, 0x214, words.1)?;
        }
        self.wfi_fence(m)?;
        if self.wfi_pair(m) != Some(words) {
            return Err(status::INVALID_STATE);
        }
        Ok(())
    }

    pub(crate) fn external_member(&self, channel: u32) -> bool {
        self.client_members.iter().any(|m| m.channel == channel)
    }

    // UVM has verified all eight PTE ranges against the pinned image.
    // None = uncertain WFI, the caller must retain the mappings and pin.
    #[inline(never)]
    pub(crate) fn promote_gp104_client<A: nv_rs_core::rmapi::slab::RmAlloc>(
        &mut self,
        table: &mut nv_rs_core::rmapi::channel::Table<A>,
        client: u32,
        handle: u32,
        tree: u64,
        resources: &[(u32, u64)],
    ) -> Option<NvStatus> {
        let token = (u64::from(client) << 32) | u64::from(handle);
        let Some(ch) = table.channel(client, handle) else {
            return Some(status::INVALID_CHANNEL);
        };
        if table.uvm_pinned_tree(token) != Some(tree)
            || table.uvm_pinned_instance(token) != Some((self.gpu_id, ch.instance.address, false))
            || ch.gpu != self.gpu_id
            || !ch.pascal_bar1_userd
            || ch.context_bound
            || ch.enabled
            || ch.bound
            || ch.on_runlist
            || ch.enable_staged
            || ch.runlist_removal_state != 0
            || resources.len() != 8
        {
            return Some(status::INVALID_STATE);
        }
        let Some(index) = self
            .client_members
            .iter()
            .position(|m| m.channel == ch.id && m.instance == ch.instance.address && m.objects > 0)
        else {
            return Some(status::INVALID_STATE);
        };
        let m = self.client_members.as_slice()[index];
        let image = self.client_images.as_slice()[m.image];
        if m.wfi != 0
            || image.retired
            || image.client != client
            || image.space != ch.space
            || image.bytes != MAIN as u64 + PATCH
            || table.channel_root(client, handle) != Some((image.root, true))
            || !table
                .group(client, ch.group)
                .is_some_and(|g| g.id == image.group && g.unique_id == image.generation)
        {
            return Some(status::INVALID_STATE);
        }
        let mut va = [0u64; 8];
        for (i, &(id, addr)) in resources.iter().enumerate() {
            if id != [0, 2, 3, 4, 5, 9, 10, 11][i]
                || addr == 0
                || !addr.is_multiple_of(PAGE)
                || addr >= 1u64 << 40
            {
                return Some(status::INVALID_ADDRESS);
            }
            va[i] = addr;
        }
        if !matches!(self.wfi_pair(m), Some((0 | 4, 0))) {
            return None;
        }
        if let Some(layout) = image.layout {
            // Preserve a word-at-a-time comparison in the freestanding
            // kernel build. Array equality lowers to a GOT call to memcmp.
            for (expected, observed) in layout.iter().zip(&va) {
                if core::hint::black_box(*expected) != *observed {
                    return Some(status::INVALID_ADDRESS);
                }
            }
        } else {
            let init = !self
                .client_images
                .iter()
                .any(|i| !i.retired && i.layout.is_some());
            if let Err(st) = self.client_image_pass(image, &va, true, init) {
                return Some(st);
            }
        }
        if let Err(st) = self.client_image_pass(image, &va, false, false) {
            return Some(st);
        }
        self.client_images.as_mut_slice()[m.image].layout = Some(va);
        self.client_members.as_mut_slice()[index].wfi = va[0];
        let result = self.publish_wfi(m, va[0]);
        if result.is_ok() && table.set_context_bound(client, handle, true) {
            return Some(status::OK);
        }
        self.publish_wfi(m, 0).ok()?;
        self.forget_wfi(index);
        Some(result.err().unwrap_or(status::INVALID_STATE))
    }

    fn forget_wfi(&mut self, index: usize) {
        let m = &mut self.client_members.as_mut_slice()[index];
        m.wfi = 0;
        let image = m.image;
        if !self
            .client_members
            .iter()
            .any(|other| other.image == image && other.wfi != 0)
        {
            self.client_images.as_mut_slice()[image].layout = None;
        }
    }

    #[inline(never)]
    pub(crate) fn detach_gp104_client<A: nv_rs_core::rmapi::slab::RmAlloc>(
        &mut self,
        table: &mut nv_rs_core::rmapi::channel::Table<A>,
        client: u32,
        handle: u32,
    ) -> bool {
        let token = (u64::from(client) << 32) | u64::from(handle);
        let Some((gpu, instance, retired)) = table.uvm_pinned_instance(token) else {
            return false;
        };
        if self.is_ce_pin(token, instance) {
            return self.detach_client_ce(table, client, handle, instance, retired);
        }
        let Some(idx) = self
            .client_members
            .iter()
            .position(|m| m.instance == instance)
        else {
            return false;
        };
        let m = self.client_members.as_slice()[idx];
        if gpu != self.gpu_id
            || m.wfi == 0
            || self.client_images.as_slice()[m.image].client != client
        {
            return false;
        }
        if (!retired && !table.stop_exclusive_gp104(self, client, handle)) || !self.group_quiet() {
            return false;
        }
        if !retired {
            let Some(ch) = table.channel(client, handle) else {
                return false;
            };
            if ch.gpu != gpu
                || ch.id != m.channel
                || ch.instance.address != instance
                || ch.bound
                || ch.enabled
                || ch.enable_staged
                || ch.on_runlist
                || ch.runlist_removal_state != 0
                || !ch.context_bound
            {
                return false;
            }
        }
        if self.wfi_pair(m) != Some(Self::wfi_words(m.wfi)) || self.publish_wfi(m, 0).is_err() {
            return false;
        }
        self.forget_wfi(idx);
        retired || table.mark_stopped(client, handle)
    }
}

include!("client_schedule.rs");

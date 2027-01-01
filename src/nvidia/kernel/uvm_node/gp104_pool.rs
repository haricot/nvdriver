// SPDX-License-Identifier: MIT
// UVM 580.178.04: uvm_api_alloc_semaphore_pool registers a kernel
// mapping before adding the pool to the GPU user VA space. Pascal's
// uvm_mem_va_base and UVM_MEM_VA_SIZE are 384 TiB and 128 GiB.
// This is the exclusive one-GPU client, with no UVM migration channel.
const GP104_POOL_START: u64 = 384 << 40;
const GP104_POOL_END: u64 = GP104_POOL_START + (128 << 30);

fn gp104_pool_template() -> u64 {
    mmu_v2::make_pte_4k(0, false, Protection::ReadWriteAtomic, false)
}

// uvm_mem_map_gpu_phys. Require the exact page in the live DMA ledger.
// A number returned by a platform fallback alone is not a DMA mapping.
#[cfg(all(not(test), not(nv_rs_edu_guest)))]
fn gp104_pool_cached(gpu: u32, cpu: *mut c_void, dma: u64) -> bool {
    // SAFETY: the pool owns this non-null page under the UVM mutex.
    unsafe { nv_rs_uvm_cached_dma_prefix(gpu, &cpu, dma, 1) == 1 }
}

#[cfg(any(test, nv_rs_edu_guest))]
fn gp104_pool_cached(_: u32, _: *mut c_void, _: u64) -> bool {
    false
}

impl SemPool {
    fn forget_kernel_mapping(&mut self) {
        self.kernel_va = 0;
        self.kernel_ready = false;
        self.kernel_written = 0;
        self.iovas.clear_and_free();
    }

    fn check_page(
        &self,
        n: usize,
        gpu: u32,
        cached: impl Fn(u32, *mut c_void, u64) -> bool,
    ) -> Result<u64, NvStatus> {
        let cpu = *self.pages.as_slice().get(n).ok_or(status::INVALID_STATE)?;
        let dma = *self.iovas.as_slice().get(n).ok_or(status::INVALID_STATE)?;
        if cpu.is_null()
            || dma == 0
            || !dma.is_multiple_of(PAGE_4K)
            || dma >= (1 << 58)
            || !cached(gpu, cpu, dma)
        {
            return Err(status::INVALID_ADDRESS);
        }
        Ok(dma)
    }
}

impl SysmemPageTree {
    // A retry can find the beginning already cleared. It must still walk
    // each entry and wait for an invalidate on this precise system root.
    #[inline(never)]
    fn gp104_remove_pool_pages(
        &mut self,
        pool: &SemPool,
        base: u64,
        template: u64,
        written: usize,
    ) -> Result<(), NvStatus> {
        if written > pool.iovas.len() || pool.kernel_va == 0 || self.vid_lost {
            return Err(status::INVALID_STATE);
        }
        for (i, &dma) in pool.iovas.as_slice()[..written].iter().enumerate() {
            let va = base + i as u64 * PAGE_4K;
            if self.gp104_verify_sysmem_4k(va, 0).is_ok() {
                continue;
            }
            self.gp104_verify_sysmem_4k(
                va,
                mmu_v2::sysmem_pte_from_template(template, dma, false),
            )?;
            if !self.unmap_page_4k(va) {
                return Err(status::INVALID_STATE);
            }
            self.gp104_verify_sysmem_4k(va, 0)?;
        }
        self.flush_tlb_checked()
    }

    #[inline(never)]
    fn gp104_pool_install(
        &mut self,
        pool: &mut SemPool,
        user: Option<(usize, usize, u64)>,
        cached: impl Fn(u32, *mut c_void, u64) -> bool,
    ) -> Result<(), NvStatus> {
        self.ensure_ready()?;
        if self.owner != pool.owner
            || self.is_quarantined()
            || self.hold.keeps_memory()
            || pool.iovas.len() != pool.pages.len()
            || pool.kernel_va == 0
        {
            return Err(status::INVALID_STATE);
        }
        let (base, template) = match user {
            Some((_, _, tpl)) => (pool.base, tpl),
            None => (pool.kernel_va, gp104_pool_template()),
        };
        let len = pool.pages.len() as u64 * PAGE_4K;
        if len == 0
            || !base.is_multiple_of(PAGE_4K)
            || base.checked_add(len).is_none_or(|end| end > (1 << 49))
        {
            return Err(status::INVALID_ADDRESS);
        }
        for i in 0..pool.pages.len() {
            pool.check_page(i, self.gpu_id, &cached)?;
            self.gp104_verify_sysmem_4k(base + i as u64 * PAGE_4K, 0)?;
        }
        for i in 0..pool.pages.len() {
            let va = base + i as u64 * PAGE_4K;
            let dma = pool.iovas.as_slice()[i];
            let pte = mmu_v2::sysmem_pte_from_template(template, dma, false);
            // Retain every attempted page, including a failed publication.
            if let Some((slot, index, _)) = user {
                self.reference_semaphore_pool(slot, index, pool);
                let m = self.semaphore_pools.as_mut_slice()[slot]
                    .as_mut()
                    .ok_or(status::INVALID_STATE)?;
                m.gp104_template = template;
                m.gp104_written = i + 1;
            } else {
                pool.kernel_written = i + 1;
            }
            if !self.write_pte_4k(va, pte) {
                return Err(status::NO_MEMORY);
            }
        }
        self.flush_tlb_checked()?;
        self.gp104_pool_verify(pool, base, template, cached)
    }

    #[inline(never)]
    fn gp104_pool_verify(
        &self,
        pool: &SemPool,
        base: u64,
        template: u64,
        cached: impl Fn(u32, *mut c_void, u64) -> bool,
    ) -> Result<(), NvStatus> {
        for i in 0..pool.pages.len() {
            let dma = pool.check_page(i, self.gpu_id, &cached)?;
            let pte = mmu_v2::sysmem_pte_from_template(template, dma, false);
            self.gp104_verify_sysmem_4k(base + i as u64 * PAGE_4K, pte)?;
        }
        Ok(())
    }
}

impl SemaphorePoolTable {
    // uvm_range_allocator_alloc: lowest aligned free interval. Only
    // PAGE_4K chunks are allocated here. Kept intervals remain occupied.
    fn gp104_pool_reserve(&self, bytes: u64) -> Result<u64, NvStatus> {
        let mut va = GP104_POOL_START;
        loop {
            let end = va
                .checked_add(bytes)
                .filter(|&end| end <= GP104_POOL_END)
                .ok_or(status::UVM_ADDRESS_IN_USE)?;
            let mut next = va;
            for other in self
                .pools
                .iter()
                .filter(|p| p.kernel_va != 0 && p.kernel_va < end)
            {
                next = next.max(other.kernel_va + other.pages.len() as u64 * PAGE_4K);
            }
            if next == va {
                return Ok(va);
            }
            va = next;
        }
    }

    // Kernel allocations are private to the loan and never entered into
    // PAGE_TREES. The same root authorizes the IOVA of each user PTE.
    #[cfg(not(nv_rs_edu_guest))]
    #[inline(never)]
    fn gp104_map_kernel(&mut self, owner: usize, base: u64, minor: u8) -> Result<(), NvStatus> {
        let index = self.find_pool(owner, base).ok_or(status::INVALID_ADDRESS)?;
        // SAFETY: ioctl holds the RM and UVM locks, including the registered file.
        let gpu = unsafe { rmapi_node::gpu_id_of_minor(minor) }.ok_or(status::INVALID_DEVICE)?;
        let trees = unsafe { &*ptr::addr_of!(PAGE_TREES) };
        let mut matching = trees
            .iter()
            .filter(|t| t.active && t.owner == owner && t.gpu_id == gpu);
        let user = matching.next().ok_or(status::INVALID_STATE)?;
        if matching.next().is_some()
            || !user.gp104_external_owner()
            || user.is_quarantined()
            || user.pdb_detached
            || user.quarantine_unset_pending
            || user.hold.keeps_memory()
            || gpu_dma_retained(gpu)
        {
            return Err(status::INVALID_STATE);
        }
        let pool = &self.pools.as_slice()[index];
        let count = pool.pages.len();
        if pool.kernel_va != 0 {
            let root = self
                .gp104_root
                .as_slice()
                .first()
                .ok_or(status::INVALID_STATE)?;
            return Self::gp104_verify_pair(root, user, pool);
        }
        let va = self.gp104_pool_reserve(count as u64 * PAGE_4K)?;
        if self.gp104_root.is_empty() {
            // SAFETY: reserve and initialize the large tree in place.
            unsafe {
                self.gp104_root
                    .push_with(|dst| SysmemPageTree::init_empty(dst))
            }
            .ok_or(status::NO_MEMORY)?;
            if !self.gp104_root.as_mut_slice()[0].init(0, gpu, 0) {
                self.gp104_root.clear_and_free();
                return Err(status::NO_MEMORY);
            }
        }
        let root = &mut self.gp104_root.as_mut_slice()[0];
        let pool = &mut self.pools.as_mut_slice()[index];
        pool.kernel_va = va;
        if root.owner != owner
            || root.gpu_id != gpu
            || root.dev != user.dev
            || root.root_phys == user.root_phys
            || root.root_vid()
            || root.vid_lost
        {
            return Err(status::INVALID_STATE);
        }
        if !pool.iovas.reserve(count) {
            return Err(status::NO_MEMORY);
        }
        for &cpu in pool.pages.iter() {
            // SAFETY: the backing cannot be released under this UVM lock.
            let dma = unsafe { nv_rs_uvm_cpu_to_dma(gpu, cpu) };
            if dma == 0 {
                return Err(status::NO_MEMORY);
            }
            pool.iovas.push(dma).ok_or(status::NO_MEMORY)?;
        }
        root.gp104_pool_install(pool, None, gp104_pool_cached)?;
        pool.kernel_ready = true;
        Ok(())
    }

    #[inline(never)]
    fn gp104_verify_pair(
        root: &SysmemPageTree,
        user: &SysmemPageTree,
        pool: &SemPool,
    ) -> Result<(), NvStatus> {
        if !pool.kernel_ready
            || !root.active
            || root.owner != pool.owner
            || user.owner != pool.owner
            || root.gpu_id != user.gpu_id
            || root.dev != user.dev
            || root.root_phys == user.root_phys
            || !user.gp104_external_owner()
            || root.is_quarantined()
            || root.vid_lost
            || user.is_quarantined()
        {
            return Err(status::INVALID_STATE);
        }
        root.gp104_pool_verify(
            pool,
            pool.kernel_va,
            gp104_pool_template(),
            gp104_pool_cached,
        )
    }

    #[inline(never)]
    fn gp104_map_user(
        &mut self,
        user: &mut SysmemPageTree,
        index: usize,
        protection: Protection,
        cached: bool,
    ) -> Result<(), NvStatus> {
        let root = self
            .gp104_root
            .as_slice()
            .first()
            .ok_or(status::INVALID_STATE)?;
        let pool = &mut self.pools.as_mut_slice()[index];
        Self::gp104_verify_pair(root, user, pool)?;
        if user.semaphore_mapping_index(index).is_some() {
            return Err(status::BUSY_RETRY);
        }
        let slot = user.semaphore_pool_slot(index).ok_or(status::NO_MEMORY)?;
        let tpl = user.sysmem_pte_template(protection, cached, mmu_v2::PTE_KIND_PITCH);
        user.gp104_pool_install(pool, Some((slot, index, tpl)), gp104_pool_cached)?;
        Self::gp104_verify_pair(root, user, pool)
    }

    #[inline(never)]
    fn gp104_retire_pool(&mut self, index: usize) -> Result<(), NvStatus> {
        let pool = &mut self.pools.as_mut_slice()[index];
        if pool.kernel_va == 0 {
            return Ok(());
        }
        let root = self
            .gp104_root
            .as_mut_slice()
            .first_mut()
            .ok_or(status::INVALID_STATE)?;
        if pool.tree_refs != 0 || gpu_dma_retained(root.gpu_id) {
            return Err(status::BUSY_RETRY);
        }
        pool.kernel_ready = false;
        if pool.kernel_written != 0 {
            root.gp104_remove_pool_pages(
                pool,
                pool.kernel_va,
                gp104_pool_template(),
                pool.kernel_written,
            )?;
        }
        pool.forget_kernel_mapping();
        if !self.pools.iter().any(|other| other.kernel_va != 0) {
            self.gp104_retire_root();
        }
        Ok(())
    }

    // Only after verified final unmap, PCI retirement, or module cleanup.
    fn gp104_retire_root(&mut self) {
        if let Some(root) = self.gp104_root.as_mut_slice().first_mut() {
            // This root never owns channel registrations or user pool references.
            root.destroy(&mut SemaphorePoolTable::new());
            self.gp104_root.clear_and_free();
            for pool in self.pools.iter_mut().filter(|p| p.kernel_va != 0) {
                pool.forget_kernel_mapping();
                pool.free_if_unmapped();
            }
        }
    }
}

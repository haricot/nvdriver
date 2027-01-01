// SPDX-License-Identifier: MIT
// GP104 application loan only. Match the bytes in the selected page tables
// against the pinned OS DMA mapping. The CPU never dereferences a DMA address.
// Readback supplements the checked TLB invalidation. It cannot prove GPU fetch.
use super::*;

pub(super) fn application() -> bool {
    #[cfg(all(not(nv_rs_edu_guest), not(test)))]
    {
        unsafe extern "C" {
            fn nv_rs_gp104_session_requested() -> bool;
        }
        // SAFETY: immutable module parameter, independent of the current ioctl.
        unsafe { nv_rs_gp104_session_requested() }
    }
    #[cfg(any(nv_rs_edu_guest, test))]
    false
}

fn valid_range(base: u64, length: u64) -> bool {
    length != 0
        && (base | length).is_multiple_of(PAGE_4K)
        && base.checked_add(length).is_some_and(|end| end <= (1 << 49))
}

// Pascal make_pte_pascal: system address bits [57:12] occupy [53:8].
// Do not compare addresses after truncating an overflow or misalignment.
fn dma_page(dma: u64) -> bool {
    dma != 0 && dma < (1 << 58) && dma.is_multiple_of(PAGE_4K)
}

impl SysmemPageTree {
    fn gp104_table_page(&self, index: usize, level: u8) -> Option<u64> {
        let page = self.pages.as_slice().get(index)?;
        (page.level == level && !page.vid() && !page.cpu.is_null() && dma_page(page.phys))
            .then_some(page.phys)
    }

    fn gp104_child(&self, dir: usize, slot: u16, level: u8, raw: u64) -> Option<usize> {
        let index = self.find_child(dir, slot)?;
        let dma = self.gp104_table_page(index, level)?;
        (raw == mmu_v2::make_single_pde(dma, false)).then_some(index)
    }

    // Returns the exact PTE word and leaf size, (0, 0) for a missing leaf,
    // None for an unconfirmed walk. 580.178.04 make_pde_pascal selects
    // the dual PDE at depth 3. A valid large PTE must not hide a small one.
    #[inline(never)]
    pub(super) fn gp104_leaf(&self, va: u64) -> Option<(u64, u64)> {
        if !self.active
            || self.v3
            || self.ga10x_leaf
            || self.vid_lost
            || self.gp104_table_page(0, 0)? != self.root_phys
            || !valid_range(va, PAGE_4K)
        {
            return None;
        }
        let (a, b, c, slot, i) = self.indices(va);
        let mut dir = 0;
        for (level, part) in [(1, a), (2, b), (3, c)] {
            let word = self.read64(dir, u32::from(part) * 8)?;
            if word == 0 {
                return (*self.children(dir).get(usize::from(part))? == 0).then_some((0, 0));
            }
            dir = self.gp104_child(dir, part, level, word)?;
        }
        if self.pending_split_slot(dir, slot) {
            return None;
        }
        let offset = u32::from(slot) * 16;
        let lo = self.read64(dir, offset)?;
        let hi = self.read64(dir, offset + 8)?;
        let has_small = *self.children(dir).get(usize::from(slot))? != 0;
        let big_idx = self.find_big_child(dir, slot);
        if lo & mmu_v2::PTE_VALID_TRUE != 0 {
            return (hi == 0 && !has_small && big_idx.is_none()).then_some((lo, PAGE_2M));
        }
        let big = if let Some(idx) = big_idx {
            let dma = self.gp104_table_page(idx, 4)?;
            if lo != mmu_v2::make_dual_pde_big(dma, false) {
                return None;
            }
            self.read64(idx, u32::from(i >> 4) * 8)?
        } else if lo == 0 {
            0
        } else {
            return None;
        };
        let small = if has_small {
            let idx = self.gp104_child(dir, slot, 4, hi)?;
            if big_idx == Some(idx) {
                return None;
            }
            self.read64(idx, u32::from(i) * 8)?
        } else if hi == 0 {
            0
        } else {
            return None;
        };
        match (big, small) {
            (0, 0) => Some((0, 0)),
            (0, w) if w & mmu_v2::PTE_VALID_TRUE != 0 => Some((w, PAGE_4K)),
            (w, 0) if w & mmu_v2::PTE_VALID_TRUE != 0 => Some((w, PAGE_64K)),
            // Includes an in-progress 64K split's unmapped_pte_pascal.
            _ => None,
        }
    }

    pub(super) fn gp104_verify_sysmem_4k(
        &self,
        va: u64,
        expected_pte: u64,
    ) -> Result<(), NvStatus> {
        let want = if expected_pte == 0 {
            (0, 0)
        } else if expected_pte & 7
            == (mmu_v2::PTE_VALID_TRUE | mmu_v2::PTE_APERTURE_SYSTEM_COHERENT_MEMORY)
        {
            (expected_pte, PAGE_4K)
        } else {
            return Err(status::INVALID_ADDRESS);
        };
        (self.gp104_leaf(va) == Some(want))
            .then_some(())
            .ok_or(status::INVALID_STATE)
    }

    #[cfg(all(not(nv_rs_edu_guest), not(test)))]
    pub(super) fn gp104_external_owner(&self) -> bool {
        if !rmapi_lock_held()
            || !self.active
            || self.gpu_id == 0
            || self.rm_space_id == 0
            || self.token == 0
            || self.owner == 0
            || self.v3
            || self.vid_lost
            || self.ga10x_leaf
            || self.gp104_table_page(0, 0) != Some(self.root_phys)
        {
            return false;
        }
        unsafe extern "C" {
            fn nv_rs_gp104_dma_device(gpu_id: u32, dev: *mut c_void) -> bool;
        }
        // SAFETY: UVM and RM locks protect the current file, VA space,
        // external root, and pin from map through the final readback.
        unsafe {
            nv_rs_gp104_dma_device(self.gpu_id, self.dev) // GP104 physical DMA adapter
                && self.owner == *ptr::addr_of!(CURRENT_UVM_FILE)
                && self.rm_space_id == rmapi_node::uvm_rm_space_id((self.token >> 32) as u32, self.token as u32)
                && rmapi_node::gp104_directory_matches(self.rm_space_id, self.root_phys)
        }
    }

    #[cfg(any(nv_rs_edu_guest, test))]
    pub(super) fn gp104_external_owner(&self) -> bool {
        false
    }

    // The second lookup is inspection-only. It cannot create a new DMA
    // mapping to make stale PTEs appear correct. Check every 4 KiB portion
    // of a promoted leaf, including its offset, protection and cache policy.
    #[inline(never)]
    pub(super) fn gp104_verify_external(
        &self,
        base: u64,
        length: u64,
        token: u64,
        start: u64,
        template: u64,
    ) -> Result<(), NvStatus> {
        if !valid_range(base, length) || token == 0 || start.checked_add(length / PAGE_4K).is_none()
        {
            return Err(status::INVALID_ADDRESS);
        }
        let mut dma = [0u64; 16];
        let mut page = 0;
        while page < length / PAGE_4K {
            let n = (length / PAGE_4K - page).min(16) as usize;
            fetch_window_dmas(start + page, &mut dma[..n], &mut |first, out| {
                KernelUvmBackend::peek_page_dma_batch(self.gpu_id, token, first, out)
            })?;
            for &bus in &dma[..n] {
                let va = base + page * PAGE_4K;
                let (word, span) = self.gp104_leaf(va).ok_or(status::INVALID_STATE)?;
                if !dma_page(bus)
                    || span == 0
                    || (va ^ bus) & (span - 1) != 0
                    || word != mmu_v2::sysmem_pte_from_template(template, bus & !(span - 1), false)
                {
                    return Err(status::INVALID_STATE);
                }
                page += 1;
            }
        }
        Ok(())
    }

    #[inline(never)]
    pub(super) fn gp104_unmap_external(&mut self, base: u64, length: u64) -> bool {
        let check = application();
        if check && (!valid_range(base, length) || !self.gp104_external_owner()) {
            return false;
        }
        if !self.unmap_range(base, length) {
            return false;
        }
        !check
            || (0..length)
                .step_by(PAGE_4K as usize)
                .all(|offset| self.gp104_verify_sysmem_4k(base + offset, 0).is_ok())
    }
}

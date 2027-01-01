// SPDX-License-Identifier: MIT
// UVM_MAP_DYNAMIC_PARALLELISM_REGION. Pascal's reflected SKED entry
// encodes a kind, not a sysmem DMA address. Never accept it as a pool page.
impl SysmemPageTree {
    fn gp104_sked_ready(&self, owner: fn(&Self) -> bool) -> bool {
        self.hold == TreeHold::Normal
            && !self.pdb_detached
            && !self.quarantine_unset_pending
            && !self.channel_tlb_dirty
            && !self.has_any_pending_split()
            && owner(self)
    }

    #[inline(never)]
    fn gp104_sked_invalidate(&mut self, va: u64, installed: bool) -> Result<(), NvStatus> {
        let expected = if installed {
            (mmu_v2::make_sked_reflected_pte(), PAGE_4K)
        } else {
            (0, 0)
        };
        let root = self.root_phys;
        self.flush_tlb_checked()?;
        if self.root_phys != root || self.gp104_leaf(va) != Some(expected) {
            return Err(status::INVALID_STATE);
        }
        Ok(())
    }

    #[inline(never)]
    fn gp104_sked_install(&mut self, base: u64, length: u64, owner: fn(&Self) -> bool) -> SkedMap {
        if length != PAGE_4K {
            return SkedMap::Rejected(status::NOT_SUPPORTED);
        }
        if !self.gp104_sked_ready(owner) || self.gp104_leaf(base) != Some((0, 0)) {
            return SkedMap::Rejected(status::INVALID_STATE);
        }
        if let Err(st) = self.ensure_ready() {
            return SkedMap::Rejected(st);
        }
        // Never split or replace an existing translation. Verify the path
        // again after allocating intermediate tables, before the first store.
        let Some((pt, off)) = self.pte_slot_4k(base, SplitTlb::Locked) else {
            return SkedMap::Rejected(status::NO_MEMORY);
        };
        if !self.gp104_sked_ready(owner)
            || self.gp104_leaf(base) != Some((0, 0))
            || self.read64(pt, off) != Some(0)
        {
            return SkedMap::Rejected(status::INVALID_STATE);
        }
        let pte = mmu_v2::make_sked_reflected_pte();
        let err = if !self.write64(pt, off, pte) || self.gp104_leaf(base) != Some((pte, PAGE_4K)) {
            status::INVALID_STATE
        } else if let Err(st) = self.gp104_sked_invalidate(base, true) {
            st
        } else if self.gp104_sked_ready(owner) {
            return SkedMap::Mapped;
        } else {
            status::INVALID_STATE
        };
        // Preserve the original failure. A failed rollback is distinct from
        // a rejected request: the VA must remain unavailable for reuse.
        if self.gp104_sked_remove(base, length, owner).is_err() {
            SkedMap::Retiring(err)
        } else {
            SkedMap::Rejected(err)
        }
    }

    #[inline(never)]
    fn gp104_sked_remove(
        &mut self,
        base: u64,
        length: u64,
        owner: fn(&Self) -> bool,
    ) -> Result<(), NvStatus> {
        if length != PAGE_4K || !self.gp104_sked_ready(owner) {
            return Err(status::INVALID_STATE);
        }
        // A retry after a failed invalidate can find a zero word. Require
        // the original 4K path even then, and always repeat the invalidate.
        let (dir, slot) = self.pde0_of(base).ok_or(status::INVALID_STATE)?;
        let pt = self.find_child(dir, slot).ok_or(status::INVALID_STATE)?;
        let off = u32::from(self.indices(base).4) * 8;
        match self.gp104_leaf(base) {
            Some((0, 0)) if self.read64(pt, off) == Some(0) => {}
            Some((w, PAGE_4K)) if w == mmu_v2::make_sked_reflected_pte() => {
                if !self.write64(pt, off, 0) {
                    return Err(status::INVALID_STATE);
                }
            }
            _ => return Err(status::INVALID_STATE),
        }
        self.tlb_rollback_pending = true;
        if self.gp104_leaf(base) != Some((0, 0)) {
            return Err(status::INVALID_STATE);
        }
        self.gp104_sked_invalidate(base, false)?;
        if !self.gp104_sked_ready(owner) {
            return Err(status::INVALID_STATE);
        }
        Ok(())
    }
}

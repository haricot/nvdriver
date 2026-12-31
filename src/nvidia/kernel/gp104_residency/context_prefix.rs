// SPDX-License-Identifier: MIT
//! Private PCI worker only. Exercise the Pascal huge-page encoding and
//! the shared invalidation helper with no channel attached. These VAs
//! never enter a client VA space and the backing bytes are not accessed.
use super::*;
use nv_rs_core::{
    fifo::load::gp104::window::InitialArena,
    uvm::{mmu_v2, va_space::Protection},
};

const ROOT: u64 = 0x1_fe22_9000;
const RING: u64 = 0x1_fe22_a000;
const TABLE_FLOOR: u64 = 0x1_fe21_d000;
const BASE: u64 = InitialArena::ContextPrefix.span().start;
// Four consecutive empty PDE0 slots just after the small FIFO leaf.
const FIRST: u64 = (FIFO_VA >> 21 & 255) + 1;

#[cfg(not(test))]
fn ticket(e: &LiveEngine) -> Result<(), i32> {
    unsafe extern "C" {
        fn nv_rs_pci_gp104_private_context_check(pci: *mut core::ffi::c_void) -> i32;
    }
    // SAFETY: the live PCI lease pins this adapter throughout the callback.
    let rc = unsafe { nv_rs_pci_gp104_private_context_check(e.pci) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

#[cfg(test)]
fn ticket(_: &LiveEngine) -> Result<(), i32> {
    mock_dma::STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.context_checks += 1;
        if !st.context
            || !st.allocated
            || !st.master_active
            || !st.master_used
            || st.fail_context_check == st.context_checks
        {
            return Err(-116);
        }
        Ok(())
    })
}

// Capture the original private directory before submission. Refuse an
// alias, a non-video link, a move or a changed FIFO mapping on retirement.
#[inline(never)]
pub(super) fn path(e: &LiveEngine) -> Result<[u64; 4], i32> {
    if !e.active
        || e.pci.is_null()
        || !e.gp104_private_execute
        || !e.uses_gp104_ramfc(e.gpu_id)
        || !e.is_default_pdb(ROOT)
        || e.vram_cursor != 0x1_fe21_4000
        || e.vram_floor > e.vram_cursor
    {
        return Err(-116);
    }
    let (a, b, c, d, leaf) = mmu_v2::va_indices_4k(FIFO_VA);
    let mut links = [0; 4];
    let mut page = ROOT;
    for (i, off) in [a * 8, b * 8, c * 8, d * 16 + 8].into_iter().enumerate() {
        let slot = page + u64::from(off);
        if i == 3 && e.pramin_read64_checked(slot - 8).map_err(|_| -5)? != 0 {
            return Err(-116);
        }
        let raw = e.pramin_read64_checked(slot).map_err(|_| -5)?;
        let child = (raw >> 8).checked_mul(PAGE).ok_or(-116)?;
        if raw & 255 != mmu_v2::PDE_APERTURE_VIDEO_MEMORY
            || !(TABLE_FLOOR..ROOT).contains(&child)
            || links[..i].contains(&child)
        {
            return Err(-116);
        }
        links[i] = child;
        page = child;
    }
    let pte = e
        .pramin_read64_checked(page + u64::from(leaf) * 8)
        .map_err(|_| -5)?;
    if pte != encode_v2_pte(RING, 0, 0, false, false) {
        return Err(-116);
    }
    Ok(links)
}

fn entry(i: u64) -> Result<u32, i32> {
    let pa = BASE + i * mmu_v2::PAGE_2M;
    let pte = mmu_v2::make_pte_4k_kind(
        pa,
        true,
        Protection::ReadOnly,
        false,
        mmu_v2::PTE_KIND_PITCH,
    );
    // The upper three words must stay zero throughout. Only the low
    // word, including VALID, may change in a single checked write.
    u32::try_from(pte).map_err(|_| -116)
}

#[inline(never)]
fn verify(e: &LiveEngine, saved: &[u64; 4], mask: u32) -> Result<(), i32> {
    // Compare each level as a scalar. The freestanding kernel may not
    // use an out-of-line memcmp for the array.
    let actual = path(e)?;
    let mut changed = 0;
    for i in 0..4 {
        changed |= actual[i] ^ saved[i];
    }
    if changed != 0 {
        return Err(-116);
    }
    for i in 0..4 {
        let addr = saved[2] + (FIRST + i) * 16;
        let expected = if mask & (1 << i) == 0 {
            0
        } else {
            u64::from(entry(i)?)
        };
        if e.pramin_read64_checked(addr).map_err(|_| -5)? != expected
            || e.pramin_read64_checked(addr + 8).map_err(|_| -5)? != 0
        {
            return Err(-116);
        }
    }
    Ok(())
}

#[inline(never)]
pub(super) fn exercise(
    e: &mut LiveEngine,
    d: &Sm61Dma,
    steps: &mut u8,
) -> Result<u32, i32> {
    if !BASE.is_multiple_of(mmu_v2::PAGE_2M)
        || BASE + 4 * mmu_v2::PAGE_2M != InitialArena::ReserveCompute.span().start
        || *steps != 0
        || d.root != ROOT
    {
        return Err(-116);
    }
    let saved = d.prefix_path.as_ref().ok_or(-116)?;
    ticket(e)?;
    let mut word = d.invalidate_parked(e)?;
    let mut mask = 0;
    for i in [0, 1, 2, 3, 1, 2, 3, 0] {
        let next = mask ^ (1 << i);
        let value = if next & (1 << i) == 0 { 0 } else { entry(i)? };
        ticket(e)?;
        verify(e, saved, mask)?;
        e.pramin_write32_checked(saved[2] + (FIRST + i) * 16, value)
            .map_err(|_| -5)?;
        word = d.invalidate_parked(e)?;
        verify(e, saved, next)?;
        ticket(e)?;
        mask = next;
        *steps += 1;
    }
    if mask != 0 || *steps != 8 {
        return Err(-116);
    }
    Ok(word)
}

// SPDX-License-Identifier: MIT
//! A single host-class release on the private Pascal channel. No external
//! command, VA, mapping, channel or scheduling bit is accepted.
use super::{
    clear,
    pfifo_probe::{ModeStats, TargetPoint},
    view, Channels, Engine, List, LiveEngine, Probe, RunlistChannel, Step, FIFO_VA, PAGE,
    RING_BYTES, SCHED_DISABLE_REG,
};
use nv_rs_core::{
    channels::{GpEntry, HostFormat},
    fifo::USERD_BYTES,
    gpu::gp104_compute::GrReadback,
    mmu::{v2_map::encode_v2_pte, vram::Range},
};

#[path = "context_prefix.rs"]
mod context_prefix;

const PUSH: u64 = FIFO_VA + RING_BYTES;
pub(super) const END_LOW: u32 = (PUSH + 48) as u32;
pub(super) const CE_COPY_END_LOW: u32 =
    (PUSH + 4 * crate::gp104_residency::compute::pascal_copy::CE_COPY_WORDS as u64) as u32;
const SIGNAL: u64 = PUSH + PAGE;
const SRC0_VA: u64 = PUSH + 2 * PAGE;
const DST0_VA: u64 = PUSH + 3 * PAGE;
const SRC1_VA: u64 = PUSH + 4 * PAGE;
const DST1_VA: u64 = PUSH + 5 * PAGE;
const PARKED: u32 = 0x7f;
const RUNNING: u32 = PARKED & !1;
const PAGE_WORDS: usize = (PAGE / 4) as usize;

// Deterministic per-token patterns and distinct guards for the two 4 KiB
// VRAM-to-VRAM copies. Computed word-by-word to avoid large stack buffers.
pub(super) fn pattern_a(token: u32, idx: u32) -> u32 {
    token.rotate_left(7) ^ idx.wrapping_mul(0x9e37_79b1) ^ 0x51a7_3c9d
}
pub(super) fn sentinel_a(token: u32, idx: u32) -> u32 {
    let pat = pattern_a(token, idx);
    let s = pat.rotate_left(13) ^ 0xa5a5_5a5a;
    s ^ u32::from(s == pat)
}
pub(super) fn pattern_b(token: u32, idx: u32) -> u32 {
    let a = pattern_a(token, idx);
    let b = token.rotate_right(5) ^ idx.wrapping_mul(0x85eb_ca6b) ^ 0xc2b2_ae35;
    b ^ u32::from(b == a)
}
pub(super) fn sentinel_b(token: u32, idx: u32) -> u32 {
    let pat = pattern_b(token, idx);
    let s = pat.rotate_right(11) ^ 0x3c3c_c3c3;
    s ^ u32::from(s == pat)
}
fn fnv1a_word(mut h: u32, word: u32) -> u32 {
    for b in word.to_le_bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

#[cfg(test)]
pub(crate) fn ce_copy_checksums(token: u32) -> (u32, u32) {
    let mut h0 = 0x811c_9dc5u32;
    let mut h1 = 0x811c_9dc5u32;
    for idx in 0..PAGE_WORDS as u32 {
        h0 = fnv1a_word(h0, pattern_a(token, idx));
        h1 = fnv1a_word(h1, pattern_b(token, idx));
    }
    (h0, h1)
}

#[inline(never)]
fn stage_ce_data(e: &LiveEngine, start: u64, token: u32) -> Result<(), i32> {
    let src0 = start + 2 * PAGE;
    let dst0 = start + 3 * PAGE;
    let src1 = start + 4 * PAGE;
    let dst1 = start + 5 * PAGE;
    for idx in 0..PAGE_WORDS as u32 {
        let off = u64::from(idx) * 4;
        e.pramin_write32_checked(src0 + off, pattern_a(token, idx))
            .map_err(|_| -5)?;
        e.pramin_write32_checked(dst0 + off, sentinel_a(token, idx))
            .map_err(|_| -5)?;
        e.pramin_write32_checked(src1 + off, pattern_b(token, idx))
            .map_err(|_| -5)?;
        e.pramin_write32_checked(dst1 + off, sentinel_b(token, idx))
            .map_err(|_| -5)?;
    }
    Ok(())
}

#[inline(never)]
fn check_ce_page(
    e: &LiveEngine,
    base: u64,
    token: u32,
    word: fn(u32, u32) -> u32,
) -> Result<(u32, u32), i32> {
    let mut matched = 0u32;
    let mut hash = 0x811c_9dc5u32;
    for idx in 0..PAGE_WORDS as u32 {
        let got = e
            .pramin_read32_checked(base + u64::from(idx) * 4)
            .ok_or(-5)?;
        if got != word(token, idx) {
            return Err(-116);
        }
        matched += 1;
        hash = fnv1a_word(hash, got);
    }
    Ok((matched, hash))
}

// 580.178.04 uvm_hal_maxwell_host_semaphore_release with clear push flags.
// uvm_hal_wfi_membar dispatches host +18 and +20 to Maxwell WFI and
// Pascal MEMBAR_SYS. RELEASE_SIZE_4BYTE, explicit WFI already emitted.
// The entry itself uses libcuda's C06F USER writer (0x433f20), never
// the privileged UVM GPFIFO encoder.
fn packet(token: u32) -> [u32; 12] {
    [
        0x2001_001e,
        0,
        0x2004_000a,
        0,
        0,
        0,
        0x2800_0000,
        0x2004_0004,
        (SIGNAL >> 32) as u32,
        SIGNAL as u32,
        token,
        0x0110_0002,
    ]
}
fn descriptor(bytes: u32) -> Result<u64, i32> {
    GpEntry::encode(HostFormat::PascalUser, PUSH, bytes, false)
        .map(|d| d.0)
        .map_err(|_| -22)
}

const PFB_NISO_FLUSH_SYSMEM_ADDR: u32 = 0x0010_0c10;

#[derive(Clone, Copy)]
struct Sm61Dma {
    prefix_path: Option<[u64; 4]>,
    // The pinned private PDB captured while switching the two DMA PTEs.
    root: u64,
    flush_dma: u64,
    input_dma: u64,
    output_dma: u64,
    saved_flush: u32,
}

impl Sm61Dma {
    #[inline(never)]
    fn invalidate_parked(&self, e: &mut LiveEngine) -> Result<u32, i32> {
        use nv_rs_core::uvm::interface_dispatch::UvmPageDirectoryRoot;

        let expected = (self.flush_dma >> 8) as u32;
        if !e.gp104_private_execute
            || !e.uses_gp104_ramfc(e.gpu_id)
            || !e.is_default_pdb(self.root)
            || self.root & (PAGE - 1) != 0
            || e.read_pri_register(PFB_NISO_FLUSH_SYSMEM_ADDR) != Some(expected)
        {
            return Err(-116);
        }
        // Borrow the worker's engine. Do not re-enter LIVE_ENGINES or
        // acquire the RM lock from another task. The same checked helper
        // is used by UVM. ALL_PDB, FIFO_EMPTY and both bus-flush bits are
        // required for this GP104 private video root.
        let root = UvmPageDirectoryRoot { phys: self.root, vidmem: true };
        e.flush_tlb_for_root_checked(root).map_err(|st| {
            if st == nv_rs_core::rmapi::status::TIMEOUT { -110 } else { -5 }
        })?;
        let word = e.read_pri_register(PFB_NISO_FLUSH_SYSMEM_ADDR).ok_or(-5)?;
        if word != expected {
            return Err(-116);
        }
        Ok(word)
    }
}

#[cfg(not(test))]
fn dma_alloc(pci: *mut core::ffi::c_void) -> Result<[u64; 3], i32> {
    unsafe extern "C" {
        fn nv_rs_pci_gp104_private_dma_alloc(pci: *mut core::ffi::c_void, addrs: *mut u64) -> i32;
    }
    let mut addrs = [0u64; 3];
    // SAFETY: pinned worker lease under exclusive ticket.
    let rc = unsafe { nv_rs_pci_gp104_private_dma_alloc(pci, addrs.as_mut_ptr()) };
    if rc == 0 {
        Ok(addrs)
    } else {
        Err(rc)
    }
}

#[cfg(not(test))]
fn dma_write(
    pci: *mut core::ffi::c_void,
    slot: u32,
    start_word: u32,
    words: &[u32],
) -> Result<(), i32> {
    unsafe extern "C" {
        fn nv_rs_pci_gp104_private_dma_write(
            pci: *mut core::ffi::c_void,
            slot: u32,
            start_word: u32,
            words: *const u32,
            count: u32,
        ) -> i32;
    }
    let count = u32::try_from(words.len()).map_err(|_| -22)?;
    // SAFETY: pinned worker lease under exclusive ticket; C validates bounds.
    match unsafe { nv_rs_pci_gp104_private_dma_write(pci, slot, start_word, words.as_ptr(), count) }
    {
        0 => Ok(()),
        rc => Err(rc),
    }
}

#[cfg(not(test))]
fn dma_read(
    pci: *mut core::ffi::c_void,
    slot: u32,
    start_word: u32,
    words: &mut [u32],
) -> Result<(), i32> {
    unsafe extern "C" {
        fn nv_rs_pci_gp104_private_dma_read(
            pci: *mut core::ffi::c_void,
            slot: u32,
            start_word: u32,
            words: *mut u32,
            count: u32,
        ) -> i32;
    }
    let count = u32::try_from(words.len()).map_err(|_| -22)?;
    // SAFETY: pinned worker lease under exclusive ticket; C validates bounds.
    match unsafe {
        nv_rs_pci_gp104_private_dma_read(pci, slot, start_word, words.as_mut_ptr(), count)
    } {
        0 => Ok(()),
        rc => Err(rc),
    }
}

#[cfg(not(test))]
fn dma_master(pci: *mut core::ffi::c_void, enable: bool) -> Result<(), i32> {
    unsafe extern "C" {
        fn nv_rs_pci_gp104_private_dma_master(pci: *mut core::ffi::c_void, enable: bool) -> i32;
    }
    // SAFETY: pinned worker lease; C checks 0x100c10, parked mask, and TRPND drain.
    match unsafe { nv_rs_pci_gp104_private_dma_master(pci, enable) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}

#[cfg(not(test))]
fn dma_free(pci: *mut core::ffi::c_void) -> Result<(), i32> {
    unsafe extern "C" {
        fn nv_rs_pci_gp104_private_dma_free(pci: *mut core::ffi::c_void) -> i32;
    }
    // SAFETY: pinned worker lease; C requires drained ticket and parked DMA.
    match unsafe { nv_rs_pci_gp104_private_dma_free(pci) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}

#[cfg(test)]
pub(crate) mod mock_dma {
    use core::cell::RefCell;

    pub(crate) struct State {
        pub(crate) pages: [[u32; 1024]; 3],
        pub(crate) addrs: [u64; 3],
        pub(crate) allocated: bool,
        pub(crate) master_active: bool,
        pub(crate) master_used: bool,
        pub(crate) fail_alloc: Option<i32>,
        pub(crate) fail_master_on: Option<i32>,
        pub(crate) fail_master_off: Option<i32>,
        pub(crate) context: bool,
        pub(crate) context_collision: bool,
        pub(crate) context_checks: u32,
        pub(crate) fail_context_check: u32,
        pub(crate) post_preempt_ctrl: Option<u32>,
        pub(crate) post_preempt_flush: Option<u32>,
        pub(crate) fail_free: Option<i32>,
        pub(crate) enable_calls: u32,
        pub(crate) disable_calls: u32,
        pub(crate) free_calls: u32,
    }

    impl Default for State {
        fn default() -> Self {
            Self {
                pages: [[0; 1024]; 3],
                addrs: [0x2000_1000, 0x2000_2000, 0x2000_3000],
                allocated: false,
                master_active: false,
                master_used: false,
                fail_alloc: None,
                fail_master_on: None,
                fail_master_off: None,
                context: false,
                context_collision: false,
                context_checks: 0,
                fail_context_check: 0,
                post_preempt_ctrl: None,
                post_preempt_flush: None,
                fail_free: None,
                enable_calls: 0,
                disable_calls: 0,
                free_calls: 0,
            }
        }
    }

    std::thread_local! {
        pub(crate) static STATE: RefCell<State> = RefCell::new(State::default());
    }

    pub(crate) fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }
}

#[cfg(test)]
fn dma_alloc(_pci: *mut core::ffi::c_void) -> Result<[u64; 3], i32> {
    mock_dma::STATE.with(|s| {
        let mut st = s.borrow_mut();
        if let Some(rc) = st.fail_alloc {
            return Err(rc);
        }
        if st.allocated || st.master_used || st.master_active {
            return Err(-16);
        }
        st.pages = [[0; 1024]; 3];
        st.allocated = true;
        Ok(st.addrs)
    })
}

#[cfg(test)]
fn dma_write(
    _pci: *mut core::ffi::c_void,
    slot: u32,
    start_word: u32,
    words: &[u32],
) -> Result<(), i32> {
    if (slot != 1 && slot != 2) || words.is_empty() || words.len() > 64 {
        return Err(-22);
    }
    let start = start_word as usize;
    let end = start.checked_add(words.len()).ok_or(-22)?;
    if end > 1024 {
        return Err(-22);
    }
    mock_dma::STATE.with(|s| {
        let mut st = s.borrow_mut();
        if !st.allocated || st.master_active || st.master_used {
            return Err(-13);
        }
        st.pages[slot as usize][start..end].copy_from_slice(words);
        Ok(())
    })
}

#[cfg(test)]
fn dma_read(
    _pci: *mut core::ffi::c_void,
    slot: u32,
    start_word: u32,
    words: &mut [u32],
) -> Result<(), i32> {
    if slot >= 3 || words.is_empty() || words.len() > 64 {
        return Err(-22);
    }
    let start = start_word as usize;
    let end = start.checked_add(words.len()).ok_or(-22)?;
    if end > 1024 {
        return Err(-22);
    }
    mock_dma::STATE.with(|s| {
        let st = s.borrow();
        if !st.allocated || st.master_active {
            return Err(-13);
        }
        words.copy_from_slice(&st.pages[slot as usize][start..end]);
        Ok(())
    })
}

#[cfg(test)]
fn dma_master(_pci: *mut core::ffi::c_void, enable: bool) -> Result<(), i32> {
    mock_dma::STATE.with(|s| {
        let mut st = s.borrow_mut();
        if enable {
            st.enable_calls += 1;
            if let Some(rc) = st.fail_master_on {
                return Err(rc);
            }
            if !st.allocated || st.master_active || st.master_used {
                return Err(-13);
            }
            st.master_used = true;
            st.master_active = true;
            Ok(())
        } else {
            st.disable_calls += 1;
            if let Some(rc) = st.fail_master_off {
                return Err(rc);
            }
            if !st.master_active {
                return Err(-13);
            }
            st.master_active = false;
            Ok(())
        }
    })
}

#[cfg(test)]
fn dma_free(_pci: *mut core::ffi::c_void) -> Result<(), i32> {
    mock_dma::STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.free_calls += 1;
        if let Some(rc) = st.fail_free {
            return Err(rc);
        }
        if !st.allocated || st.master_active {
            return Err(-13);
        }
        st.pages = [[0; 1024]; 3];
        st.allocated = false;
        Ok(())
    })
}

#[inline(never)]
fn patch_sm61_sysmem_pte(
    e: &LiveEngine,
    table: &Channels,
    ring: u64,
    start: u64,
    va: u64,
    old_pa: u64,
    dma: u64,
    read_only: bool,
) -> Result<(), i32> {
    let v = view(e, table);
    let link = v.gr_link().ok_or(-116)?;
    let tables = Range {
        start: link.instance + PAGE,
        end: ring,
    };
    if !e.is_default_pdb(link.root) || e.vram_cursor != start {
        return Err(-116);
    }
    let read = |addr: u64| {
        if addr < tables.start.max(e.vram_cursor)
            || addr.checked_add(8).is_none_or(|end| end > tables.end)
        {
            return Err(super::status::INVALID_ADDRESS);
        }
        e.pramin_read64_checked(addr)
    };
    let (_, pt) = LiveEngine::walk_v2_pte4k_with_slot_using(link.root, va, read)
        .map_err(|_| -116)?
        .ok_or(-116)?;
    let pte_addr = pt.checked_add(((va >> 12) & 0x1ff) * 8).ok_or(-116)?;
    if pte_addr < tables.start.max(e.vram_cursor)
        || pte_addr.checked_add(8).is_none_or(|end| end > tables.end)
    {
        return Err(-116);
    }
    let expected_old = encode_v2_pte(old_pa, 0, 0, read_only, false);
    if read(pte_addr).map_err(|_| -5)? != expected_old {
        return Err(-116);
    }
    let new_pte = encode_v2_pte(
        dma,
        nv_rs_core::mmu::v2_map::APERTURE_SYSMEM_COHERENT,
        0,
        read_only,
        true,
    );
    e.pramin_write64_checked(pte_addr, new_pte).map_err(|_| -5)
}

pub(super) struct Command {
    pub(super) start: u64,
    userd: u64,
    token: u32,
    pub(super) pages: u64,
    pub(super) end_low: u32,
    ce_copy: bool,
    sm61: bool,
    dma: Option<Sm61Dma>,
}
impl Command {
    // Extend the leaf already covering the GPFIFO. No new table may
    // appear below the instance in the descending heap.
    #[inline(never)]
    pub(super) fn prepare(
        e: &mut LiveEngine,
        table: &Channels,
        m: RunlistChannel,
        ring: u64,
        p: &mut Probe,
    ) -> Result<Self, i32> {
        p.step = Step::ExecAllocation;
        if m.channel != 0
            || m.tsg != 0
            || m.instance_address != e.vram_cursor
            || e.live_pascal_userd().ok_or(-116)?.data != m.userd_address
            || m.instance_address != 0x1_fe21_c000
            || ring != 0x1_fe22_a000
            || !e.tracked_channels.is_empty()
            || !e.tracked_tsgs.is_empty()
        {
            return Err(-116);
        }
        let ce_copy = p.ce_copy_enabled();
        let sm61 = p.sm61_compute_enabled();
        let sm61_dma = p.sm61_dma_enabled();
        if (ce_copy && sm61) || (sm61_dma && !sm61) {
            return Err(-116);
        }
        let pages = p.exec_pages();
        let end_low = p.exec_end_low();
        let start = e.alloc_vram(pages * PAGE, PAGE).ok_or(-28)?;
        if start + pages * PAGE != m.instance_address {
            return Err(-116);
        }
        clear(e, start, m.instance_address, None)?;
        let dma = if sm61_dma {
            let addrs = dma_alloc(e.pci)?;
            for &a in &addrs {
                if a == 0 || (a & 0xfff) != 0 || a > u32::MAX as u64 {
                    return Err(-34);
                }
            }
            if addrs[0] == addrs[1] || addrs[0] == addrs[2] || addrs[1] == addrs[2] {
                return Err(-5);
            }
            let saved_flush = e.read_pri_register(PFB_NISO_FLUSH_SYSMEM_ADDR).ok_or(-5)?;
            Some(Sm61Dma {
                prefix_path: p.context_base.map(|_| context_prefix::path(e)).transpose()?,
                root: e.rm_default_pdb,
                flush_dma: addrs[0],
                input_dma: addrs[1],
                output_dma: addrs[2],
                saved_flush,
            })
        } else {
            None
        };
        let cmd = Self {
            start,
            userd: m.userd_address,
            token: (crate::clock::LinuxClock.monotonic_ns() as u32 & 0x7fff_ffff) | 1,
            pages,
            end_low,
            ce_copy,
            sm61,
            dma,
        };
        if sm61 {
            use crate::gp104_residency::compute::pascal_sm61 as s;
            for (va, pa, ro) in [
                (s::PUSH_VA, start, true),
                (s::SIGNAL_VA, start + PAGE, false),
                (s::INPUT_VA, start + 2 * PAGE, true),
                (s::OUTPUT_VA, start + 3 * PAGE, false),
                (s::PROGRAM_VA, start + 4 * PAGE, true),
                (s::CB0_VA, start + 5 * PAGE, true),
                (s::QMD_VA, start + 6 * PAGE, false),
                (s::SPAN_VA, start + 7 * PAGE, false),
            ] {
                e.map_rm_default_vram_with_flags(va, pa, PAGE, 0, ro, false, false)
                    .map_err(|_| -5)?;
            }
            if let Some(d) = cmd.dma {
                patch_sm61_sysmem_pte(
                    e,
                    table,
                    ring,
                    start,
                    s::INPUT_VA,
                    start + 2 * PAGE,
                    d.input_dma,
                    true,
                )?;
                patch_sm61_sysmem_pte(
                    e,
                    table,
                    ring,
                    start,
                    s::OUTPUT_VA,
                    start + 3 * PAGE,
                    d.output_dma,
                    false,
                )?;
                e.flush_bus_checked().map_err(|_| -5)?;
                e.flush_tlb_checked(e.rm_default_pdb).map_err(|_| -5)?;
            }
        } else {
            for (va, pa, ro) in [(PUSH, start, true), (SIGNAL, start + PAGE, false)] {
                e.map_rm_default_vram_with_flags(va, pa, PAGE, 0, ro, false, false)
                    .map_err(|_| -5)?;
            }
            if ce_copy {
                for (va, pa, ro) in [
                    (SRC0_VA, start + 2 * PAGE, true),
                    (DST0_VA, start + 3 * PAGE, false),
                    (SRC1_VA, start + 4 * PAGE, true),
                    (DST1_VA, start + 5 * PAGE, false),
                ] {
                    e.map_rm_default_vram_with_flags(va, pa, PAGE, 0, ro, false, false)
                        .map_err(|_| -5)?;
                }
            }
        }
        p.step = Step::ExecPrepare;
        cmd.mappings(e, table, ring)?;
        if sm61 {
            crate::gp104_residency::compute::pascal_sm61::stage_sm61_pages(
                start,
                cmd.token,
                cmd.dma.is_some(),
                |addr, val| e.pramin_write32_checked(addr, val).map_err(|_| -5),
            )?;
            if cmd.dma.is_some() {
                crate::gp104_residency::compute::pascal_sm61::stage_sm61_host_pages(
                    cmd.token,
                    |slot, start_word, buf| dma_write(e.pci, slot, start_word, buf),
                )?;
            }
        } else if ce_copy {
            use crate::gp104_residency::compute::pascal_copy::{
                encode_vram_copy_pair, Class, CE_COPY_WORDS,
            };
            let mut words = [0u32; CE_COPY_WORDS];
            encode_vram_copy_pair(
                &mut words,
                Class::PascalA,
                (SRC0_VA, DST0_VA),
                (SRC1_VA, DST1_VA),
                PAGE as u32,
                SIGNAL,
                cmd.token,
            )?;
            for (i, &w) in words.iter().enumerate() {
                e.pramin_write32_checked(start + 4 * i as u64, w)
                    .map_err(|_| -5)?;
            }
            stage_ce_data(e, start, cmd.token)?;
        } else {
            for (i, w) in packet(cmd.token).into_iter().enumerate() {
                e.pramin_write32_checked(start + 4 * i as u64, w)
                    .map_err(|_| -5)?;
            }
        }
        e.pramin_write64_checked(ring, cmd.entry_descriptor()?)
            .map_err(|_| -5)?;
        e.flush_bus_checked().map_err(|_| -5)?;
        let _ = cmd.image(e, ring, 0, false)?;
        if let Some(d) = cmd.dma {
            let flush_word = (d.flush_dma >> 8) as u32;
            e.write_pascal_register(u64::from(PFB_NISO_FLUSH_SYSMEM_ADDR), flush_word)?;
            if e.read_pri_register(PFB_NISO_FLUSH_SYSMEM_ADDR) != Some(flush_word) {
                return Err(-116);
            }
        }
        Ok(cmd)
    }

    /// Called only on the owning PCI worker after preemption, channel
    /// withdrawal and verification of the empty, suspended runlist.
    /// The earlier invalidate during PTE installation predates MASTER
    /// and the final one during cleanup follows the drain. Neither can
    /// establish completion with the live DMA flush page installed.
    #[inline(never)]
    pub(super) fn retire_dma_translations(
        &self,
        e: &mut LiveEngine,
        probe: &mut Probe,
    ) -> Result<(), i32> {
        let Some(d) = self.dma else { return Ok(()) };
        let observed = match probe.context_base {
            Some(base) => context_prefix::exercise(e, &d, base, &mut probe.context_steps),
            None => d.invalidate_parked(e),
        };
        // Even a refused/ambiguous invalidate must attempt containment.
        // Never retire the pages on either error. The PCI owner checks
        // MASTER, the parked mask and zero entries again, then drains.
        dma_master(e.pci, false)?;
        probe.dma_flush_after_ack = Some(observed?);
        Ok(())
    }

    fn entry_descriptor(&self) -> Result<u64, i32> {
        if self.sm61 {
            use crate::gp104_residency::compute::pascal_sm61 as s;
            GpEntry::encode(
                HostFormat::PascalUser,
                s::PUSH_VA,
                s::SM61_PUSH_BYTES,
                false,
            )
            .map(|d| d.0)
            .map_err(|_| -22)
        } else {
            descriptor(self.packet_bytes())
        }
    }

    fn packet_bytes(&self) -> u32 {
        if self.sm61 {
            crate::gp104_residency::compute::pascal_sm61::SM61_PUSH_BYTES
        } else if self.ce_copy {
            4 * crate::gp104_residency::compute::pascal_copy::CE_COPY_WORDS as u32
        } else {
            48
        }
    }

    fn mappings(&self, e: &LiveEngine, table: &Channels, ring: u64) -> Result<(), i32> {
        let v = view(e, table);
        let link = v.gr_link().ok_or(-116)?;
        if e.vram_cursor != self.start
            || self.start < e.vram_floor
            || link.instance != self.start + self.pages * PAGE
            || link.root + PAGE != ring
            || link.gpfifo != FIFO_VA
            || e.pt_quiescence_unconfirmed()
            || e.live_pascal_userd().ok_or(-116)?.data != self.userd
        {
            return Err(-116);
        }
        let tables = Range {
            start: link.instance + PAGE,
            end: ring,
        };
        if self.sm61 {
            use crate::gp104_residency::compute::pascal_sm61 as s;
            let (in_pte, out_pte) = match self.dma {
                Some(d) => (
                    encode_v2_pte(
                        d.input_dma,
                        nv_rs_core::mmu::v2_map::APERTURE_SYSMEM_COHERENT,
                        0,
                        true,
                        true,
                    ),
                    encode_v2_pte(
                        d.output_dma,
                        nv_rs_core::mmu::v2_map::APERTURE_SYSMEM_COHERENT,
                        0,
                        false,
                        true,
                    ),
                ),
                None => (
                    encode_v2_pte(self.start + 2 * PAGE, 0, 0, true, false),
                    encode_v2_pte(self.start + 3 * PAGE, 0, 0, false, false),
                ),
            };
            for (va, expected_pte) in [
                (FIFO_VA, encode_v2_pte(ring, 0, 0, false, false)),
                (
                    FIFO_VA + PAGE,
                    encode_v2_pte(ring + PAGE, 0, 0, false, false),
                ),
                (s::PUSH_VA, encode_v2_pte(self.start, 0, 0, true, false)),
                (
                    s::SIGNAL_VA,
                    encode_v2_pte(self.start + PAGE, 0, 0, false, false),
                ),
                (s::INPUT_VA, in_pte),
                (s::OUTPUT_VA, out_pte),
                (
                    s::PROGRAM_VA,
                    encode_v2_pte(self.start + 4 * PAGE, 0, 0, true, false),
                ),
                (
                    s::CB0_VA,
                    encode_v2_pte(self.start + 5 * PAGE, 0, 0, true, false),
                ),
                (
                    s::QMD_VA,
                    encode_v2_pte(self.start + 6 * PAGE, 0, 0, false, false),
                ),
                (
                    s::SPAN_VA,
                    encode_v2_pte(self.start + 7 * PAGE, 0, 0, false, false),
                ),
            ] {
                if v.gr_pte(link.root, tables, va) != Some(expected_pte) {
                    return Err(-116);
                }
            }
            return Ok(());
        }
        for (va, pa, ro) in [
            (FIFO_VA, ring, false),
            (FIFO_VA + PAGE, ring + PAGE, false),
            (PUSH, self.start, true),
            (SIGNAL, self.start + PAGE, false),
        ] {
            if v.gr_pte(link.root, tables, va) != Some(encode_v2_pte(pa, 0, 0, ro, false)) {
                return Err(-116);
            }
        }
        if self.ce_copy {
            for (va, pa, ro) in [
                (SRC0_VA, self.start + 2 * PAGE, true),
                (DST0_VA, self.start + 3 * PAGE, false),
                (SRC1_VA, self.start + 4 * PAGE, true),
                (DST1_VA, self.start + 5 * PAGE, false),
            ] {
                if v.gr_pte(link.root, tables, va) != Some(encode_v2_pte(pa, 0, 0, ro, false)) {
                    return Err(-116);
                }
            }
        }
        Ok(())
    }
    #[inline(never)]
    fn image(
        &self,
        e: &LiveEngine,
        ring: u64,
        result: u32,
        complete: bool,
    ) -> Result<Option<[u32; 4]>, i32> {
        let entry = self.entry_descriptor()?;
        if self.sm61 {
            for off in (0..RING_BYTES).step_by(4) {
                let expected = match off {
                    0 => entry as u32,
                    4 => (entry >> 32) as u32,
                    _ => 0,
                };
                if e.pramin_read32_checked(ring + off) != Some(expected) {
                    return Err(-116);
                }
            }
            let _ = crate::gp104_residency::compute::pascal_sm61::verify_sm61_pages(
                self.start,
                self.token,
                result,
                complete,
                self.dma.is_some(),
                |addr| e.pramin_read32_checked(addr),
            )?;
            // While suspended the device can still own the coherent
            // pages. Check VRAM here and defer CPU reads to finish().
            if self.dma.is_some() && !complete {
                let _ = crate::gp104_residency::compute::pascal_sm61::verify_sm61_host_pages(
                    self.token,
                    false,
                    |slot, start_word, buf| dma_read(e.pci, slot, start_word, buf),
                )?;
            }
            return Ok(None);
        }
        for (base, size, data) in [
            (ring, RING_BYTES, &[entry as u32, (entry >> 32) as u32][..]),
            (self.start + PAGE, PAGE, &[result][..]),
        ] {
            for off in (0..size).step_by(4) {
                if e.pramin_read32_checked(base + off)
                    != Some(data.get(off as usize / 4).copied().unwrap_or(0))
                {
                    return Err(-116);
                }
            }
        }
        if self.ce_copy {
            use crate::gp104_residency::compute::pascal_copy::{
                encode_vram_copy_pair, Class, CE_COPY_WORDS,
            };
            let mut words = [0u32; CE_COPY_WORDS];
            encode_vram_copy_pair(
                &mut words,
                Class::PascalA,
                (SRC0_VA, DST0_VA),
                (SRC1_VA, DST1_VA),
                PAGE as u32,
                SIGNAL,
                self.token,
            )?;
            for off in (0..PAGE).step_by(4) {
                let expected = words.get(off as usize / 4).copied().unwrap_or(0);
                if e.pramin_read32_checked(self.start + off) != Some(expected) {
                    return Err(-116);
                }
            }
            check_ce_page(e, self.start + 2 * PAGE, self.token, pattern_a)?;
            let (m0, h0) = check_ce_page(
                e,
                self.start + 3 * PAGE,
                self.token,
                if complete { pattern_a } else { sentinel_a },
            )?;
            check_ce_page(e, self.start + 4 * PAGE, self.token, pattern_b)?;
            let (m1, h1) = check_ce_page(
                e,
                self.start + 5 * PAGE,
                self.token,
                if complete { pattern_b } else { sentinel_b },
            )?;
            return Ok(complete.then_some([m0, h0, m1, h1]));
        }
        let words = packet(self.token);
        for off in (0..PAGE).step_by(4) {
            if e.pramin_read32_checked(self.start + off)
                != Some(words.get(off as usize / 4).copied().unwrap_or(0))
            {
                return Err(-116);
            }
        }
        Ok(None)
    }

    fn sample(&self, e: &LiveEngine, p: &mut Probe, start: Option<u64>) -> Result<[u32; 3], i32> {
        p.progress = None;
        // _nv027839rm compares the VRAM USERD GP_GET and GP_PUT pair.
        let get = e.pramin_read32_checked(self.userd + 0x88).ok_or(-5)?;
        if let (1, Some(t)) = (get, start) {
            p.userd.pramin(t);
        }
        let put = e.pramin_read32_checked(self.userd + 0x8c).ok_or(-5)?;
        let signal = e.pramin_read32_checked(self.start + PAGE).ok_or(-5)?;
        if let (true, Some(t)) = (signal == self.token, start) {
            p.userd.signal(t);
        }
        p.progress = Some([get, put, signal, self.token]);
        Ok([get, put, signal])
    }
    #[cfg(not(test))]
    fn put(&self, e: &LiveEngine) -> Result<(), i32> {
        unsafe extern "C" {
            fn nv_rs_pci_gp104_private_put(pci: *mut core::ffi::c_void) -> i32;
        }
        // SAFETY: pinned by the worker through retirement. C independently
        // verifies the ticket and restricts the store to channel zero.
        match unsafe { nv_rs_pci_gp104_private_put(e.pci) } {
            0 => Ok(()),
            rc => Err(rc),
        }
    }
    #[cfg(test)]
    fn put(&self, e: &LiveEngine) -> Result<(), i32> {
        super::super::tests::mock_private_put(e.pci, self.userd)
    }

    /// Read-only Pascal FIFO MMU fault snapshot (`RM 580.196.11` `_nv027961rm` /
    /// `_nv028115rm`): zero writes, zero IRQ acknowledgements.
    #[inline(never)]
    fn capture_mmu_fault(e: &LiveEngine, intr: u32) -> [u32; 6] {
        let fid = e.read_pri_register(0x259c).unwrap_or(0);
        if fid == 0 {
            return [intr, 0, 0, 0, 0, 0];
        }
        let id = fid.trailing_zeros();
        let base = 0x2800 + id * 0x10;
        [
            intr,
            fid,
            e.read_pri_register(base).unwrap_or(u32::MAX),
            e.read_pri_register(base + 4).unwrap_or(u32::MAX),
            e.read_pri_register(base + 8).unwrap_or(u32::MAX),
            e.read_pri_register(base + 12).unwrap_or(u32::MAX),
        ]
    }

    fn running(
        &self,
        e: &LiveEngine,
        loaded: List,
        engines: &mut super::shared_engines::Window,
        step: &mut Step,
        sample: &mut Option<(u32, u32)>,
        mode_stats: &mut Option<ModeStats>,
    ) -> Result<u32, i32> {
        let mask = e.read_pri_register(SCHED_DISABLE_REG as u32).ok_or(-5)?;
        if mask != RUNNING
            || List::read(e)? != loaded
            || e.read_pri_register(super::EVENTS) != Some(0)
            || e.read_pri_register(super::gr::PMC_ENABLE) != Some(super::shared_engines::ACTIVE)
        {
            return Err(-116);
        }
        if self.sm61 {
            use super::shared_engines::{GR_EXCEPTION, GR_INTR};
            for reg in [GR_INTR, GR_EXCEPTION] {
                let v = e.read_pri_register(reg).ok_or(-5)?;
                if v != 0 {
                    *sample = Some((reg, v));
                    *step = Step::EngineInterrupt;
                    return Err(-116);
                }
            }
        }
        let intr = e.read_pri_register(0x2100).ok_or(-5)?;
        if intr != 0 {
            // An unmasked PBDMA interrupt can precede the first poll.
            // Retain its source without acknowledging the summary.
            let fault = Self::capture_mmu_fault(e, intr);
            let has_mmu_fault = fault[1] != 0;
            *mode_stats = Some(ModeStats::MmuFault(fault));
            if !engines.poll(e, true)? {
                *step = Step::EngineInterrupt;
            } else if has_mmu_fault {
                *sample = Some((0x2100, intr));
            }
            return Err(-116);
        }
        Ok(mask)
    }
    #[inline(never)]
    fn wait(&self, e: &LiveEngine, loaded: List, p: &mut Probe) -> Result<[u32; 3], i32> {
        let start = crate::clock::LinuxClock.monotonic_ns();
        let mask = self.running(
            e,
            loaded,
            &mut p.engines,
            &mut p.step,
            &mut p.sample,
            &mut p.mode_stats,
        )?;
        p.step = Step::ExecWait;
        let (mut advanced, mut released) = (false, false);
        let resident_end = p.resident_end_enabled();
        let mut witness = None;
        for poll in 1..=50_000u32 {
            self.running(
                e,
                loaded,
                &mut p.engines,
                &mut p.step,
                &mut p.sample,
                &mut p.mode_stats,
            )?;
            let [get, put, signal] = self.sample(e, p, Some(start))?;
            if put != 1
                || get > 1
                || ((advanced || p.userd.advanced()) && get != 1)
                || (signal != 0 && signal != self.token)
                || (released && signal == 0)
            {
                return Err(-116);
            }
            // At most sixteen periodic comparisons plus one for each
            // first witness. Even on a transition require the regular
            // triplet and a stable final bracket before retirement.
            let compare = poll.is_power_of_two()
                || (!advanced && get == 1)
                || (!released && signal == self.token);
            // Require two complete, successive BAR1 observations of the
            // exact end of this packet, each with a matching VRAM signal.
            let previous = released && p.userd.leading(self.end_low);
            advanced = get == 1;
            released = signal == self.token;
            p.fifo.poll(e)?;
            let clean = p.engines.poll(e, false)?;
            // Only a fresh, complete sample can release the wait. In
            // particular, a pending Get/Put pair cannot pass between polls.
            let complete = clean
                && compare
                && p.userd.compare(
                    e,
                    self.userd,
                    start,
                    poll,
                    [get, put],
                    self.pages,
                    self.end_low,
                )?;
            let elapsed = crate::clock::LinuxClock.monotonic_ns().wrapping_sub(start);
            p.fifo.elapsed(elapsed);
            if !clean {
                p.step = Step::EngineInterrupt;
                return Err(-116);
            }
            if elapsed >= super::visibility::LIMIT_NS {
                break;
            }
            // After L2 the leading BAR1 pair must stay at the packet end.
            // If GP_GET now agrees, require the entire bracket on that poll.
            if compare
                && p.userd.l2.attempted()
                && (!p.userd.at_end(self.end_low) || (advanced && p.userd.advanced() && !complete))
            {
                return Err(-116);
            }
            if compare
                && previous
                && released
                && p.userd.leading(self.end_low)
                && !p.userd.l2.attempted()
            {
                if !p.execute || !p.engines.active {
                    return Err(-116);
                }
                // SD-34. This is diagnostic work inside the original
                // deadline. Never count the triggering sample as success.
                let result = p.userd.l2.synchronize(e, self.userd, poll, start, || {
                    self.running(
                        e,
                        loaded,
                        &mut p.engines,
                        &mut p.step,
                        &mut p.sample,
                        &mut p.mode_stats,
                    )?;
                    p.engines.live(e, self.ce_copy)
                });
                p.fifo
                    .elapsed(crate::clock::LinuxClock.monotonic_ns().wrapping_sub(start));
                result?;
                continue;
            }
            // SD-34 opt-in. The resident route may end the active wait
            // only on the second post-L2 observation. A late match or
            // any failure cannot be retried on a later periodic poll.
            if resident_end
                && p.userd.l2.attempted()
                && matches!(poll, 4 | 8)
                && released
                && !advanced
                && !p.userd.advanced()
            {
                let (id, ns) = p.userd.candidate(poll, self.end_low)?;
                if !p.fifo.resident(false, &id)
                    || e.pramin_read32_checked(self.start + PAGE).ok_or(-5)? != self.token
                {
                    return Err(-116);
                }
                self.running(
                    e,
                    loaded,
                    &mut p.engines,
                    &mut p.step,
                    &mut p.sample,
                    &mut p.mode_stats,
                )?;
                p.engines.live(e, self.ce_copy)?;
                let checked = crate::clock::LinuxClock.monotonic_ns().wrapping_sub(start);
                p.fifo.elapsed(checked);
                if checked >= super::visibility::LIMIT_NS {
                    break;
                }
                if poll == 4 {
                    witness = Some((id, ns));
                } else {
                    let (first, first_ns) = witness.ok_or(-116)?;
                    if !super::pbdma_observation::same_identity(&first, &id) || first_ns > ns {
                        return Err(-116);
                    }
                    p.userd.resident.first_ns = first_ns;
                    p.userd.resident.token = self.token;
                    return Ok([mask, get, signal]);
                }
            }
            if advanced && released && complete {
                self.running(
                    e,
                    loaded,
                    &mut p.engines,
                    &mut p.step,
                    &mut p.sample,
                    &mut p.mode_stats,
                )?;
                return Ok([mask, get, signal]);
            }
            core::hint::spin_loop();
        }
        // A transport or L2 timeout can also return -110. Only a
        // normally exhausted poll loop allows one final diagnostic.
        p.userd.wait_expired = true;
        Err(-110)
    }

    #[inline(never)]
    fn parked_window(&self, e: &LiveEngine, loaded: List, p: &Probe) -> Result<(), i32> {
        if !p.execute
            || !p.engines.active
            || !p.fifo.clean(true)
            || e.read_pri_register(SCHED_DISABLE_REG as u32) != Some(PARKED)
            || List::read(e)? != loaded
            || e.read_pri_register(super::EVENTS) != Some(0)
            || e.read_pri_register(0x2100) != Some(0)
            || e.read_pri_register(super::gr::PMC_ENABLE) != Some(super::shared_engines::ACTIVE)
            || e.live_pascal_userd().ok_or(-116)?.data != self.userd
        {
            return Err(-116);
        }
        if self.sm61 {
            if e.read_pri_register(super::shared_engines::GR_INTR) != Some(0)
                || e.read_pri_register(super::shared_engines::GR_EXCEPTION) != Some(0)
            {
                return Err(-116);
            }
        }
        super::shared_engines::quiet(e)
    }

    // One bounded, read-only revalidation with all lists parked. A
    // semaphore alone cannot show that the descriptor and payload still
    // match. Preserve the active sample and its original deadline.
    #[inline(never)]
    fn suspended(
        &self,
        e: &LiveEngine,
        loaded: List,
        p: &mut Probe,
        table: &Channels,
        ring: u64,
    ) -> Result<(), i32> {
        if p.userd.retirement.parked != 0 {
            return Err(-116);
        }
        self.parked_window(e, loaded, p)?;
        let r = &mut p.userd.retirement;
        r.token = self.token;
        r.parked = 1;
        let signal = self.start + PAGE;
        let first = e.pramin_read32_checked(signal).ok_or(-5)?;
        p.userd.retirement.first = first;
        p.userd.retirement.parked = 2;
        if first != self.token {
            return Err(-116);
        }
        self.mappings(e, table, ring)?;
        let _ = self.image(e, ring, self.token, true)?;
        p.userd.retirement.parked = 3;
        let second = e.pramin_read32_checked(signal).ok_or(-5)?;
        p.userd.retirement.second = second;
        p.userd.retirement.parked = 4;
        if second != self.token {
            return Err(-116);
        }
        self.parked_window(e, loaded, p)?;
        p.userd.suspended(e, self.userd, self.pages, self.end_low)?;
        if p.userd.resident.token != 0
            && (p.userd.resident.token != self.token
                || !p.fifo.resident(true, &p.userd.resident_id(self.end_low)?))
        {
            return Err(-116);
        }
        // An expired wait never authorizes preemption, even if all reads
        // now agree. Stop immediately on any failed read or guard.
        if p.userd.wait_expired {
            return Err(-110);
        }
        if p.userd.resident.token != 0 {
            p.target
                .observe(e, self.start, self.pages, TargetPoint::Suspended)?;
        }
        self.parked_window(e, loaded, p)?;
        if self.sm61 {
            if let Some(cur) = e.read_pri_register(super::gr::GR_CUR_CTX) {
                p.sm61_diag = Some(cur);
            } else {
                return Err(-5);
            }
            if e.read_pri_register(super::gr::GR_STATUS) != Some(0)
                || e.read_pri_register(super::gr::GR_ACTIVITY_PENDING)
                    .is_none_or(|v| v & 1 != 0)
            {
                return Err(-116);
            }
        }
        Ok(())
    }

    #[inline(never)]
    pub(super) fn issue(
        &self,
        e: &LiveEngine,
        loaded: List,
        p: &mut Probe,
        table: &Channels,
        ring: u64,
    ) -> Result<(), i32> {
        super::parked(e, p)?;
        p.step = Step::ExecPut;
        if loaded.entries != 2
            || List::read(e)? != loaded
            || self.userd != e.live_pascal_userd().ok_or(-116)?.data
        {
            return Err(-116);
        }
        let initial = self.sample(e, p, None)?;
        if initial != [0; 3] {
            return Err(-116);
        }
        p.fifo.before(e)?;
        p.step = Step::EngineInterrupt;
        p.engines.before(e)?;
        if !p.fifo.clean(false) {
            return Err(-116);
        }
        p.step = Step::ExecPut;
        self.put(e)?;
        e.flush_pascal_bar1()?;
        let posted = self.sample(e, p, None)?;
        if posted != [0, 1, 0] {
            return Err(-116);
        }
        p.step = Step::ExecEnable;
        let disabled = e.read_pri_register(SCHED_DISABLE_REG as u32).ok_or(-5)?;
        if disabled != PARKED
            || List::read(e)? != loaded
            || e.read_pri_register(0x2100) != Some(0)
            || e.read_pri_register(super::gr::PMC_ENABLE) != Some(super::shared_engines::ACTIVE)
        {
            return Err(-116);
        }
        p.engines.live(e, false)?;
        if self.dma.is_some() {
            dma_master(e.pci, true)?;
        }
        // _nv028277rm. Only list zero can run. From the first attempted
        // enable, no exit (including a posted-write failure) can skip the
        // re-park attempt. An uncertain result pins the entire generation.
        let result = e
            .write_pascal_register(SCHED_DISABLE_REG, disabled & !1)
            .and_then(|_| self.wait(e, loaded, p));
        let phase = p.step;
        p.step = Step::ExecSuspend;
        e.write_pascal_register(SCHED_DISABLE_REG, disabled)?;
        let mask = e.read_pri_register(SCHED_DISABLE_REG as u32).ok_or(-5)?;
        if mask != PARKED {
            return Err(-116);
        }
        // The schedule mask has already been restored and read back.
        // Never add further reads after a transport or consistency fault.
        if result.is_ok() {
            p.fifo.after(e)?;
            p.step = Step::EngineInterrupt;
            p.engines.after(e)?;
            if !p.fifo.clean(true) {
                return Err(-116);
            }
        } else if phase == Step::EngineInterrupt || (phase == Step::ExecWait && result == Err(-110))
        {
            // Preserve the first failure if a post-suspend read fails.
            // Neither case permits preemption, reset or release.
            p.step = phase;
            if p.fifo.after(e).is_ok()
                && p.engines.after(e).is_ok()
                && phase == Step::ExecWait
                && p.userd.wait_expired
            {
                // A late match or any diagnostic fault leaves the original
                // timeout intact. result? below still prevents preemption.
                let _ = self.suspended(e, loaded, p, table, ring);
            }
        }
        p.step = phase;
        let [active, get, signal] = result?;
        p.step = Step::ExecSuspend;
        self.suspended(e, loaded, p, table, ring)?;
        // Preserve the actual PRAMIN value, including zero on the
        // resident route. Only a post-drain one can authorize erasure.
        if get != u32::from(p.userd.resident.token == 0)
            || self.sample(e, p, None)? != [get, 1, self.token]
        {
            return Err(-116);
        }
        p.userd.retirement.eligible = true;
        p.progress = None;
        p.execution = Some([
            (self.start >> 12) as u32,
            ((self.start + PAGE) >> 12) as u32,
            initial[0],
            initial[1],
            initial[2],
            self.token,
            posted[1],
            active,
            get,
            signal,
            mask,
            0,
        ]);
        Ok(())
    }

    // Called with the instance still bound, both lanes idle and an
    // empty runlist. A partial writeback cannot be attributed safely.
    #[inline(never)]
    pub(super) fn evicted(&self, e: &LiveEngine, p: &mut Probe) -> Result<(), i32> {
        if p.userd.resident.token != self.token || !p.userd.retirement.eligible {
            return Err(-116);
        }
        let saved = super::pbdma_observation::saved(e, self.userd, self.pages)?;
        p.userd.resident.evicted = Some(saved);
        if saved != [0; 3] && saved != [1, self.end_low, self.end_low] {
            return Err(-116);
        }
        p.target
            .observe(e, self.start, self.pages, TargetPoint::Evicted)
    }

    // Called only after preemption, two idle PBDMAs, unbind, the full
    // parked observation and the independent PCI drain.
    #[inline(never)]
    pub(super) fn finish(
        &self,
        e: &mut LiveEngine,
        table: &Channels,
        ring: u64,
        p: &mut Probe,
    ) -> Result<(), i32> {
        p.step = Step::ExecReadback;
        if let Some(d) = self.dma {
            if e.read_pri_register(PFB_NISO_FLUSH_SYSMEM_ADDR) != Some((d.flush_dma >> 8) as u32) {
                return Err(-116);
            }
        }
        p.userd.retirement.drained = 1;
        self.mappings(e, table, ring)?;
        if p.userd.resident.token != 0 {
            if p.userd.resident.token != self.token || p.userd.resident.evicted.is_none() {
                return Err(-116);
            }
            p.userd.resident.drained =
                Some(super::pbdma_observation::saved(e, self.userd, self.pages)?);
            p.target
                .observe(e, self.start, self.pages, TargetPoint::Drained)?;
        }
        p.userd.withdrawn(e, self.userd, self.end_low)?;
        let retired = self.sample(e, p, None)?;
        p.userd.retirement.signal = retired[2];
        p.userd.retirement.drained = 3;
        if retired != [1, 1, self.token]
            || (p.userd.resident.token != 0
                && p.userd.resident.drained != Some([1, self.end_low, self.end_low]))
        {
            return Err(-116);
        }
        if self.sm61 {
            let entry = self.entry_descriptor()?;
            for off in (0..RING_BYTES).step_by(4) {
                let expected = match off {
                    0 => entry as u32,
                    4 => (entry >> 32) as u32,
                    _ => 0,
                };
                if e.pramin_read32_checked(ring + off) != Some(expected) {
                    return Err(-116);
                }
            }
            let v = if self.dma.is_some() {
                let _ = crate::gp104_residency::compute::pascal_sm61::verify_sm61_pages(
                    self.start,
                    self.token,
                    self.token,
                    true,
                    true,
                    |addr| e.pramin_read32_checked(addr),
                )?;
                crate::gp104_residency::compute::pascal_sm61::verify_sm61_host_pages(
                    self.token,
                    true,
                    |slot, start_word, buf| dma_read(e.pci, slot, start_word, buf),
                )?
                .ok_or(-116)?
            } else {
                crate::gp104_residency::compute::pascal_sm61::verify_sm61_pages(
                    self.start,
                    self.token,
                    self.token,
                    true,
                    false,
                    |addr| e.pramin_read32_checked(addr),
                )?
                .ok_or(-116)?
            };
            let stats = p.sm61_stats_mut().ok_or(-116)?;
            stats[0] = crate::gp104_residency::compute::pascal_sm61::SM61_THREADS;
            stats[1] = crate::gp104_residency::compute::pascal_sm61::sm61_delta(self.token);
            stats[2] = v.qmd_payload;
            stats[3] = v.active_matched;
            stats[4] = v.active_hash;
            stats[5] = v.guard_matched;
            stats[6] = v.guard_hash;
            stats[7] = v.input_hash;
            if let Some(d) = self.dma {
                let tail = p.sm61_dma_tail_mut().ok_or(-116)?;
                tail[0] = (d.flush_dma >> 12) as u32;
                tail[1] = (d.input_dma >> 12) as u32;
                tail[2] = (d.output_dma >> 12) as u32;
                tail[3] = d.saved_flush;
            }
        } else {
            let ce_data = self.image(e, ring, self.token, true)?;
            if let Some([m0, h0, m1, h1]) = ce_data {
                let stats = p.ce_copy_stats_mut().ok_or(-116)?;
                stats[4] = m0;
                stats[5] = h0;
                stats[6] = m1;
                stats[7] = h1;
            }
        }
        p.userd.retirement.drained = 4;
        p.progress = None;
        p.step = Step::ExecErase;
        if e.userd_clear(e.gpu_id, self.userd, USERD_BYTES as u32) != super::status::OK {
            return Err(-5);
        }
        clear(e, self.start, self.start + self.pages * PAGE, None)?;
        clear(e, ring, ring + RING_BYTES, None)?;
        p.execution.as_mut().ok_or(-116)?[11] = retired[2];
        Ok(())
    }

    // Both PCI drains, the empty runlist and PTE erasure with TLB
    // invalidation are mandatory before restoring the flush target.
    #[inline(never)]
    pub(super) fn retire_dma(&self, e: &mut LiveEngine) -> Result<(), i32> {
        if let Some(d) = self.dma {
            if e.read_pri_register(PFB_NISO_FLUSH_SYSMEM_ADDR) != Some((d.flush_dma >> 8) as u32) {
                return Err(-116);
            }
            e.write_pascal_register(u64::from(PFB_NISO_FLUSH_SYSMEM_ADDR), d.saved_flush)?;
            if e.read_pri_register(PFB_NISO_FLUSH_SYSMEM_ADDR) != Some(d.saved_flush) {
                return Err(-116);
            }
            dma_free(e.pci)?;
        }
        Ok(())
    }
}

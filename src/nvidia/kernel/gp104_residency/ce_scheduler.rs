// SPDX-License-Identifier: MIT
//! Private GP104 CE runlist in the same LiveEngine as the resident GR
//! channel. No allocation from the user heap or from a diagnostic range.
//! The control-only PCI ticket cannot supply an Exclusive channel.
use super::{
    legacy_fifo, mmu_v2_pascal as mmu, status, Aperture, ChipId, Engine, EngineArchMode,
    LiveEngine, SCHED_DISABLE_REG,
};
use crate::gp104_residency::compute::{
    coherence::{
        ce_owner::{Route, Scheduled, ENTRIES, PUSH, RING},
        Binding,
    },
    pascal_copy::Class,
};
use core::cell::RefCell;
use nv_rs_core::{
    fifo::{ccsr_binding, load, preempt, RunlistChannel},
    gpu::gp10x_activation::Plan,
    mmu::v2_map::{encode_v2_pte, PAGE_4K as PAGE},
    rmapi::{channel::PageDir, channel_image::PdbWords},
    uvm::interface_dispatch::{UvmPageDirectoryRoot, UVM_HW_PDE0_WINDOW_BASE as VA},
};

// One private RAMIN page, PDE3/2/1, two pages for PDE0 and one
// 4 KiB leaf table. Never share the GR root with this privileged channel.
const BYTES: u64 = 7 * PAGE;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Port {
    pub owner: Binding,
    pub ce: u8,
    pub runlist: u8,
    pub pbdma: u8,
    pub chid: u32,
    pub tsg: u32,
}

/// # Safety
/// Keep the PCI operation lock, power, bus master, module, GR, all FIFO
/// lists and allocator excluded through retirement or quarantine. Admit
/// only a fresh, reserved CHID/TSG on an empty, exclusive CE list. Check
/// the actual class, route, fault state and all exclusions on each call.
/// Require the privileged GP104 policy used by ramfc, including coherent
/// physical USERD, no software timeslice manager and no outstanding disable.
/// bound checks device admission after enable. No callback may alter
/// mappings, submit work or write DMA. idle independently joins CE and PBDMA traffic
/// and outstanding writes, even after an ambiguous error. No unbounded waits.
/// After withdrawal, verify the channel is no longer reachable and that
/// the exclusive reservation is still held. Never take the RM registry lock.
pub(crate) unsafe trait Exclusive {
    fn current(&mut self) -> Result<Port, i32>;
    fn bound(&mut self, route: Route, userd: u64) -> Result<(), i32>;
    fn idle(&mut self, route: Route, userd: u64) -> Result<(), i32>;
    fn withdrawn(&mut self, route: Route) -> Result<(), i32>;
    /// One terminal transition on this exact port and PCI generation.
    /// Cut bus mastering and verify MASTER clear and no pending transactions
    /// under the same exclusion. This must also contain an aborted attempt,
    /// even if the queue could not be withdrawn. A PCI drain alone never
    /// proves CE retirement. No further work or DMA permission on this grant.
    fn park_dma(&mut self, port: Port) -> Result<(), i32>;
}

pub(super) fn checked(st: super::NvStatus) -> Result<(), i32> {
    match st {
        status::OK => Ok(()),
        status::TIMEOUT => Err(-110),
        _ => Err(-5),
    }
}

// Fixed placement inside the fresh descending allocation. Check the
// *addresses* of all tables as well as both PTEs. A damaged parent cannot
// direct a read or a write outside this reservation.
#[derive(Clone, Copy)]
struct Space(u64);
impl Space {
    // RAMIN and every private table come from the same VRAM grant.
    // Carry the aperture to both consumers (see upstream #2764).
    fn root(self) -> UvmPageDirectoryRoot {
        UvmPageDirectoryRoot {
            phys: self.0 + PAGE,
            vidmem: true,
        }
    }

    // _nv040762rm, _nv040768rm, _nv040766rm and _nv040781rm.
    fn entries(self, base: u64) -> [(u64, u64); 7] {
        let single = |page| {
            mmu::encode_pde_single(mmu::PdeSingleParams {
                aperture: mmu::Aperture::VideoMemory,
                volatile: false,
                addr: page,
            })
        };
        let dual = mmu::encode_pde_multi(mmu::PdeMultiParams {
            aperture_big: mmu::Aperture::Invalid,
            vol_big: false,
            addr_big: 0,
            aperture_small: mmu::Aperture::VideoMemory,
            vol_small: false,
            addr_small: self.0 + 6 * PAGE,
        });
        let pte = |offset| encode_v2_pte(base + offset, 2, 0, false, true);
        // VA is the aligned start of the UVM PDE0 window. Both entries
        // live under one small-page PDE. USERD is never mapped here.
        let top = self.root().phys;
        [
            (top, single(top + PAGE)),
            (top + PAGE, single(top + 2 * PAGE)),
            (
                top + 2 * PAGE + 8 * ((VA >> 29) & 511),
                single(top + 3 * PAGE),
            ),
            (top + 3 * PAGE, dual[0]),
            (top + 3 * PAGE + 8, dual[1]),
            (top + 5 * PAGE, pte(RING)),
            (top + 5 * PAGE + 8, pte(PUSH)),
        ]
    }

    #[inline(never)]
    fn check(self, e: &LiveEngine, base: u64) -> Result<(), i32> {
        if e.vram_cursor != self.0 {
            return Err(-116);
        }
        for (addr, expected) in self.entries(base) {
            if e.pramin_read64_checked(addr) != Ok(expected) {
                return Err(-116);
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn map(self, e: &mut LiveEngine, base: u64) -> Result<(), i32> {
        if e.alloc_vram(BYTES, PAGE) != Some(self.0) {
            return Err(-28);
        }
        // An unpublished table must contain no stale aliases.
        self.clear(e)?;
        for (addr, word) in self.entries(base) {
            e.pramin_write64_checked(addr, word).map_err(|_| -5)?;
        }
        self.flush(e)?;
        self.check(e, base)
    }

    fn flush(self, e: &mut LiveEngine) -> Result<(), i32> {
        e.flush_bus_checked().map_err(|_| -5)?;
        e.flush_tlb_for_root_checked(self.root()).map_err(|_| -5)
    }

    #[inline(never)]
    fn clear(self, e: &mut LiveEngine) -> Result<(), i32> {
        if e.vram_cursor != self.0 {
            return Err(-116);
        }
        e.pramin_zero_pascal_checked(self.0, BYTES)?;
        self.flush(e)?;
        for offset in (0..BYTES).step_by(8) {
            if e.pramin_read64_checked(self.0 + offset) != Ok(0) {
                return Err(-116);
            }
        }
        Ok(())
    }
}

// Record the value that failed the comparison, never a later readback.
fn slot_matches(e: &LiveEngine, reg: u32, expected: u32, sample: &mut Option<(u32, u32)>) -> bool {
    let value = e.read_pri_register(reg);
    if value == Some(expected) {
        return true;
    }
    *sample = value.map(|v| (reg, v));
    false
}

pub(super) fn unbind_slot(
    e: &LiveEngine,
    chid: u32,
    sample: &mut Option<(u32, u32)>,
) -> Result<(), i32> {
    // _nv027719rm. Never clear another channel's interrupts.
    if !slot_matches(e, 0x2100, 0, sample) {
        return Err(-5);
    }
    e.exec_legacy_mmio_checked(legacy_fifo::ccsr_unbind_mmio(chid))
        .map_err(|_| -5)?;
    e.flush_bus_checked().map_err(|_| -5)?;
    if !slot_matches(e, ccsr(chid), 0, sample) {
        return Err(-116);
    }
    Ok(())
}

fn ccsr(chid: u32) -> u32 {
    legacy_fifo::NV_PCCSR_CHANNEL_INST_BASE + chid * legacy_fifo::NV_PCCSR_CHANNEL_STRIDE
}

// _nv028300rm with the GP104 OBJFIFO dispatch, exclusively for this
// channel policy. The 0x200-byte RAMFC was cleared with the allocation.
// No timeout, one device (mask 1), runqueue 0, privileged +3f8, +3f9
// clear. The GP104 +528 target _nv028021rm sets F8, +530 _nv028016rm
// sets only FC bit 0. No Volta subcontext or method-buffer slots.
fn ramfc(r: Route, mut word: impl FnMut(u64, u32) -> Result<(), i32>) -> Result<(), i32> {
    for (offset, value) in nv_rs_core::rmapi::channel_image::gp104_ramfc_slots(
        r.ring_va,
        ENTRIES.trailing_zeros(),
        r.chid,
        true,
        false,
    ) {
        word(u64::from(offset), value)?;
    }
    Ok(())
}

fn directory(r: Route) -> PdbWords {
    let root = Space(r.instance).root();
    PdbWords::new(
        &PageDir {
            address: root.phys,
            entries: 0,
            sysmem: !root.vidmem,
        },
        false,
    )
}

const VA_LIMIT: u64 = (1 << 49) - 1;

#[inline(never)]
fn verify_image(e: &LiveEngine, r: Route, base: u64) -> Result<(), i32> {
    Space(r.instance).check(e, base)?;
    let dir = directory(r);
    let read = |offset, expected| {
        if e.pramin_read32_checked(r.instance + offset) == Some(expected) {
            Ok(())
        } else {
            Err(-116)
        }
    };
    ramfc(r, read)?;
    let userd = nv_rs_core::fifo::userd_words(base, Aperture::SystemCoherent).map_err(|_| -22)?;
    read(8, userd[0])?;
    read(12, userd[1])?;
    read(0x200, dir.lo)?;
    read(0x204, dir.hi)?;
    read(0x208, VA_LIMIT as u32)?;
    read(0x20c, (VA_LIMIT >> 32) as u32)
}

#[inline(never)]
fn prepare_image(e: &LiveEngine, r: Route, base: u64) -> Result<(), i32> {
    let write = |offset, word| {
        e.pramin_write32_checked(r.instance + offset, word)
            .map_err(|_| -5)
    };
    // _nv040840rm and _nv040837rm. Private, non-replayable video root.
    let dir = directory(r);
    e.pramin_write64_checked(r.instance + 0x208, VA_LIMIT)
        .map_err(|_| -5)?;
    write(0x204, dir.hi)?;
    write(0x200, dir.lo)?;
    e.flush_bus_checked().map_err(|_| -5)?;
    ramfc(r, write)?;
    e.flush_bus_checked().map_err(|_| -5)?;
    let [lo, hi] =
        nv_rs_core::fifo::userd_words(base, Aperture::SystemCoherent).map_err(|_| -22)?;
    write(8, lo)?;
    write(12, hi)?;
    e.flush_bus_checked().map_err(|_| -5)?;
    verify_image(e, r, base)
}

#[derive(Clone, Copy)]
pub(super) enum SlotCheck {
    AfterEnable,
    BeforePreempt,
    AfterPreempt,
    StillIdle,
}

impl SlotCheck {
    pub(super) fn accepts(self, runlist: u8, raw: u32) -> bool {
        if (raw >> 16) & 15 != u32::from(runlist) {
            return false;
        }
        if runlist != 0 {
            // Dedicated CE queues keep their existing admission check.
            // They may be scheduled when observed later.
            return !matches!(self, Self::AfterEnable)
                || nv_rs_core::mmu::gv100_channel::channel_status_flags(raw) & 0x1c == 0;
        }

        // _nv027689rm uses _nv027717rm(mask=0x1c, any) to dispatch
        // OBJFIFO+0x588. GP104 selects _nv027821rm, which returns OK
        // without MMIO. PENDING can therefore accompany a successful
        // enable. The suspended private GR list has a narrower contract:
        // no NEXT, faults, active engine, other selector or unknown bits.
        const ENABLE: u32 = 1;
        const PENDING: u32 = 1 << 24;
        const BUSY: u32 = 1 << 28;
        match self {
            Self::AfterEnable | Self::BeforePreempt => {
                raw == ENABLE || raw == (ENABLE | PENDING | BUSY)
            }
            // _nv028338rm waits on TSG PREEMPT. _nv028206rm snapshots
            // the still-bound channel before _nv027719rm clears INST.
            // Max-Q can retain PENDING | BUSY with ENABLE cleared here.
            // This permits withdrawal only. Never accept a return to
            // pending after observing zero, or any residue once unbound.
            Self::AfterPreempt => raw == 0 || raw == (PENDING | BUSY),
            Self::StillIdle => raw == 0,
        }
    }
}

#[inline(never)]
pub(super) fn bind_slot(
    e: &LiveEngine,
    chid: u32,
    runlist: u8,
    instance: u64,
    sample: &mut Option<(u32, u32)>,
) -> Result<(), i32> {
    // _nv027684rm, then _nv027689rm via KernelFifo+2d0. On GP104
    // the table resolves to _nv040207rm (0x400).
    let instance = ccsr_binding(instance, Aperture::Video).map_err(|_| -22)?;
    e.set_legacy_ccsr_runlist_checked(chid, u32::from(runlist))
        .map_err(|_| -5)?;
    let reg = legacy_fifo::ccsr_status_reg(chid);
    let status = || e.read_pri_register(reg).ok_or(-5);
    let selected = status()?;
    if (selected >> 16) & 15 != u32::from(runlist) {
        *sample = Some((reg, selected));
        return Err(-116);
    }
    if !slot_matches(e, ccsr(chid), 0, sample) {
        return Err(-116);
    }
    e.write_pascal_register(u64::from(ccsr(chid)), instance)?;
    if !slot_matches(e, ccsr(chid), instance, sample) {
        return Err(-116);
    }
    e.write_pascal_register(
        u64::from(reg),
        nv_rs_core::fifo::ccsr_enable_command(status()?, true),
    )?;
    let raw = status()?;
    if !SlotCheck::AfterEnable.accepts(runlist, raw) {
        *sample = Some((reg, raw));
        return Err(-116);
    }
    Ok(())
}

#[inline(never)]
fn verify_arm(e: &LiveEngine, r: Route, base: u64) -> Result<(), i32> {
    verify_image(e, r, base)?;
    verify_slot(
        e,
        r.chid,
        r.runlist,
        r.instance,
        SlotCheck::BeforePreempt,
        &mut None,
    )
    .map(|_| ())
}

pub(super) fn verify_slot(
    e: &LiveEngine,
    chid: u32,
    runlist: u8,
    instance: u64,
    check: SlotCheck,
    sample: &mut Option<(u32, u32)>,
) -> Result<u32, i32> {
    let instance = ccsr_binding(instance, Aperture::Video).map_err(|_| -22)?;
    let status = e
        .read_pri_register(legacy_fifo::ccsr_status_reg(chid))
        .ok_or(-5)?;
    if !slot_matches(e, ccsr(chid), instance, sample) {
        return Err(-116);
    }
    if !check.accepts(runlist, status) {
        *sample = Some((legacy_fifo::ccsr_status_reg(chid), status));
        return Err(-116);
    }
    Ok(status)
}

// Additional Max-Q veto at both ends of a private reservation. Match
// gp104_window::scan_empty_channels for the borrowed slot and list.
// _nv027719rm clears INST only. Never infer the _nv028206rm status
// word from that write or try to clear a lingering selector here.
#[inline(never)]
pub(super) fn verify_vacant_slot(
    e: &LiveEngine,
    chid: u32,
    runlist: u8,
    pbdma: u8,
    sample: &mut Option<(u32, u32)>,
) -> Result<(), i32> {
    let list = u32::from(runlist);
    for reg in [
        preempt::PREEMPT,
        legacy_fifo::NV_PFIFO_ENG_RUNLIST_STATUS_BASE + 8 * list,
        ccsr(chid),
        legacy_fifo::ccsr_status_reg(chid),
        preempt::PREEMPT,
    ] {
        let value = e.read_pri_register(reg).ok_or(-5)?;
        if value != 0 {
            *sample = Some((reg, value));
            return Err(-16);
        }
    }
    check_idle_samples(e, runlist, pbdma)
}

pub(super) fn check_idle_samples(e: &LiveEngine, runlist: u8, pbdma: u8) -> Result<(), i32> {
    let read = |reg| e.read_pri_register(reg).ok_or(-5);
    let list = u32::from(runlist);
    if read(legacy_fifo::NV_PFIFO_ENG_RUNLIST_STATUS_BASE + 8 * list)? != 0 {
        return Err(-16);
    }
    // The pinned Max-Q publication (load_gp104::validate_records) has
    // FIFO tag == list for the two private routes. Repeat the passive
    // _nv027923rm / _nv027859rm samples as in gp104_fifo_observe.
    // The full _nv027923rm and _nv028084rm channel states occupy
    // bits 15:13. State 1 still selects a current channel or TSG even
    // though the separate bit-15 output is zero. Require state 0 in
    // this exclusive profile, rejecting unrecognized states too.
    // These can veto retirement, never replace Exclusive::idle.
    for _ in 0..2 {
        if read(preempt::PREEMPT)? != 0
            || !e.gp104_tsg_idle()
            || read(load::PBDMA_STATUS + 4 * u32::from(pbdma))? & 0xe000 != 0
            || read(load::ENGINE_STATUS + 8 * list)? & 0x8000_e000 != 0
            || read(preempt::PREEMPT)? != 0
        {
            return Err(-16);
        }
    }
    Ok(())
}

fn verify_route(e: &mut LiveEngine, ce: u8, runlist: u8, pbdma: u8) -> Result<(), i32> {
    let rl = usize::from(runlist);
    if e.read_ptop_copy_runlists().ok_or(-5)?[usize::from(ce)] != Some(runlist)
        || e.read_pri_register(0x2004).ok_or(-5)? & 0xff != 4
    {
        return Err(-116);
    }
    let mask = 1u32 << rl;
    for i in 0..4 {
        let routes = e.read_pri_register(0x2390 + 4 * i).ok_or(-5)?;
        if (routes & mask != 0) != (i == u32::from(pbdma)) {
            return Err(-116);
        }
    }
    Ok(())
}

// The first owner may inspect both dedicated routes while all seven
// lists are suspended. These reads neither grant a CE queue nor certify
// retirement of a queue that was running. No CE slot is selected here.
#[inline(never)]
pub(super) fn check_parked_routes(e: &mut LiveEngine) -> Result<(), i32> {
    for (ce, list, lane) in [(2, 5, 2), (3, 6, 3)] {
        verify_route(e, ce, list, lane)?;
        if e.read_pri_register(SCHED_DISABLE_REG as u32) != Some(0x7f)
            || !e.uvm_rl_entries[usize::from(list)].is_empty()
        {
            return Err(-16);
        }
        check_idle_samples(e, list, lane)?;
    }
    Ok(())
}

#[inline(never)]
fn verify_port(e: &mut LiveEngine, r: Route) -> Result<(), i32> {
    if e.arch_mode != EngineArchMode::Pascal(ChipId::Gp104)
        || !e.active
        || e.pci.is_null()
        || e.pci != r.owner.pci
        || e.gpu_id != r.owner.id.gpu_id
        || r.owner.class != Class::PascalB
        || r.chid >= e.num_channels
        || r.tsg >= e.num_channels
    {
        return Err(-116);
    }
    verify_route(e, r.ce, r.runlist, r.pbdma)?;
    let rl = usize::from(r.runlist);
    let mask = 1u32 << rl;
    if e.read_pri_register(SCHED_DISABLE_REG as u32).ok_or(-5)? & mask != 0
        || e.scrub_ce.active
        || e.scrub_ce.retire_pending
        || e.scrub_ce.pending_sched_restore_mask != 0
        || !e.uvm_rl_entries[rl].is_empty()
    {
        return Err(-16);
    }
    Ok(())
}

// Reuse the checked Pascal 8-byte entry writer and _nv028203rm /
// _nv028191rm submit path, including double-buffer ownership and wait.
// A private list never inherits a prefix from UVM or a scrub channel.
#[inline(never)]
fn submit(e: &mut LiveEngine, r: Route, base: Option<u64>) -> Result<(), i32> {
    submit_slot(
        e,
        u32::from(r.runlist),
        base.map(|userd| RunlistChannel {
            tsg: r.tsg as u16,
            channel: r.chid as u16,
            runqueue: 0,
            instance_address: r.instance,
            instance_aperture: Aperture::Video,
            userd_address: userd,
            userd_aperture: Aperture::SystemCoherent,
            timeslice_scale: 3,
            timeslice_timeout: 0x80,
        }),
    )
}

#[inline(never)]
pub(super) fn submit_slot(
    e: &mut LiveEngine,
    rl: u32,
    member: Option<RunlistChannel>,
) -> Result<(), i32> {
    let gpu = e.gpu_id;
    checked(e.runlist_wait(gpu, rl))?;
    checked(e.runlist_begin(gpu, rl))?;
    if e.runlist_prefix_entries(gpu, rl) != 0 {
        return Err(-16);
    }
    if let Some(member) = member {
        checked(e.append_single_runlist_channel(gpu, member))?;
    }
    checked(e.runlist_submit(gpu, rl))
}

#[derive(PartialEq, Eq)]
enum Phase {
    Fresh,
    Mapping,
    Arming,
    Bound,
    Submitting,
    Submitted,
    Withdrawing,
    Removed,
}

pub(crate) struct Scheduler<'a, 'e> {
    engine: &'a RefCell<&'e mut LiveEngine>,
    authority: &'a mut dyn Exclusive,
    port: Port,
    route: Route,
    phase: Phase,
    base: Option<u64>,
}

impl<'a, 'e> Scheduler<'a, 'e> {
    #[inline(never)]
    pub(crate) fn with_private(
        engine: &'a RefCell<&'e mut LiveEngine>,
        plan: &Plan,
        gr_instance: u64,
        port: Port,
        authority: &'a mut dyn Exclusive,
        run: impl FnOnce(&mut Self) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let mut e = engine.try_borrow_mut().map_err(|_| -16)?;
        let grant = plan.binding().projection.internal();
        let start = e.vram_cursor.checked_sub(BYTES).ok_or(-28)?;
        // The freshly promoted GR instance is the last allocation of
        // this profile. A stale cursor within the grant could still erase GR.
        if port.owner.id != plan.binding().id || e.vram_cursor != gr_instance {
            return Err(-116);
        }
        if e.vram_floor != grant.start || e.vram_cursor > grant.end || start < grant.start {
            return Err(-28);
        }
        let route = Route {
            owner: port.owner,
            ce: port.ce,
            runlist: port.runlist,
            pbdma: port.pbdma,
            chid: port.chid,
            tsg: port.tsg,
            instance: start,
            ring_va: VA,
            push_va: VA + PAGE,
        };
        route.validate()?;
        verify_port(&mut e, route)?;
        if e.tracked_channels.as_slice().contains(&port.chid)
            || e.tracked_tsgs
                .iter()
                .any(|t| t.tsg_id == port.tsg || t.runlist == port.runlist)
            || e.runlist_pending[usize::from(port.runlist)] != [false; 2]
        {
            return Err(-16);
        }
        verify_vacant_slot(&e, route.chid, route.runlist, route.pbdma, &mut None)?;
        e.runlist_buffer(u32::from(route.runlist))
            .map_err(|_| -16)?;
        if !e.tracked_tsgs.reserve_one() || !e.tracked_channels.reserve_one() {
            return Err(-12);
        }
        drop(e);
        run(&mut Self {
            engine,
            authority,
            port,
            route,
            phase: Phase::Fresh,
            base: None,
        })
    }

    fn same(&mut self, route: Route) -> Result<(), i32> {
        if self.route != route || self.authority.current()? != self.port {
            return Err(-116);
        }
        Ok(())
    }
}

// SAFETY: Exclusive holds the hardware and joins outstanding DMA. All
// channel state changes and GR samples share the same operation guard.
// A partial arm or withdrawal cannot be retried or returned to the allocator.
unsafe impl Scheduled for Scheduler<'_, '_> {
    fn observe(&mut self, base: Option<u64>) -> Result<Route, i32> {
        let r = self.route;
        self.same(r)?;
        let mut e = self.engine.try_borrow_mut().map_err(|_| -16)?;
        verify_port(&mut e, r)?;
        if base != self.base {
            return Err(-116);
        }
        match (&self.phase, base) {
            (Phase::Fresh | Phase::Removed, None) if e.vram_cursor == r.instance + BYTES => {
                verify_vacant_slot(&e, r.chid, r.runlist, r.pbdma, &mut None)?;
            }
            (Phase::Submitted, Some(addr)) => verify_arm(&e, r, addr)?,
            _ => return Err(-16),
        }
        Ok(r)
    }

    #[inline(never)]
    fn install(&mut self, r: Route, base: u64) -> Result<(), i32> {
        self.same(r)?;
        if self.phase != Phase::Fresh
            || base == 0
            || !base.is_multiple_of(PAGE)
            || base > (1u64 << 32) - 3 * PAGE
        {
            return Err(-22);
        }
        let mut e = self.engine.try_borrow_mut().map_err(|_| -16)?;
        verify_port(&mut e, r)?;
        if e.vram_cursor != r.instance + BYTES {
            return Err(-116);
        }
        verify_vacant_slot(&e, r.chid, r.runlist, r.pbdma, &mut None)?;
        self.base = Some(base);
        self.phase = Phase::Mapping;
        let space = Space(r.instance);
        space.map(&mut e, base)?;
        prepare_image(&e, r, base)?;
        if self.authority.current()? != self.port {
            return Err(-116);
        }
        verify_port(&mut e, r)?;
        self.phase = Phase::Arming;
        e.tracked_channels.push(r.chid).ok_or(-12)?;
        bind_slot(&e, r.chid, r.runlist, r.instance, &mut None)?;
        self.phase = Phase::Bound;
        self.authority.bound(r, base)?;
        verify_arm(&e, r, base)?;
        if self.authority.current()? != self.port {
            return Err(-116);
        }
        verify_port(&mut e, r)?;
        self.phase = Phase::Submitting;
        submit(&mut e, r, Some(base))?;
        self.phase = Phase::Submitted;
        Ok(())
    }

    fn retire(&mut self, r: Route, base: u64) -> Result<(), i32> {
        self.same(r)?;
        if self.phase == Phase::Fresh {
            return Ok(());
        }
        if self.base != Some(base)
            || self.phase == Phase::Arming
            || self.phase == Phase::Withdrawing
        {
            return Err(-16);
        }
        if self.phase != Phase::Mapping {
            self.authority.idle(r, base)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn stop(&mut self, r: Route, base: u64) -> Result<(), i32> {
        self.same(r)?;
        if self.phase == Phase::Fresh {
            return Ok(());
        }
        if self.base != Some(base)
            || !matches!(
                self.phase,
                Phase::Mapping | Phase::Bound | Phase::Submitting | Phase::Submitted
            )
        {
            return Err(-16);
        }
        let mut e = self.engine.try_borrow_mut().map_err(|_| -16)?;
        let prior = core::mem::replace(&mut self.phase, Phase::Withdrawing);
        if prior != Phase::Mapping {
            // _nv028267rm: stop admission and preempt before withdrawing
            // the list. A failed submit can still have reached PFIFO.
            verify_port(&mut e, r)?;
            verify_slot(
                &e,
                r.chid,
                r.runlist,
                r.instance,
                SlotCheck::BeforePreempt,
                &mut None,
            )?;
            if e.tracked_channels.as_slice().last() != Some(&r.chid) {
                return Err(-116);
            }
            checked(e.uvm_disable_preempt_ce_channel(r.tsg, r.chid))?;
            if matches!(prior, Phase::Submitting | Phase::Submitted) {
                submit(&mut e, r, None)?;
            }
            self.authority.idle(r, base)?;
            // An empty submission and a provider join must agree with
            // both PFIFO samples while CCSR still points at this instance.
            // verify_vacant_slot repeats the veto after withdrawal.
            check_idle_samples(&e, r.runlist, r.pbdma)?;
            verify_slot(
                &e,
                r.chid,
                r.runlist,
                r.instance,
                SlotCheck::AfterPreempt,
                &mut None,
            )?;
            unbind_slot(&e, r.chid, &mut None)?;
            self.authority.withdrawn(r)?;
        }
        if self.authority.current()? != self.port {
            return Err(-116);
        }
        // Stay Withdrawing with tables, queue pin and allocator cursor
        // retained if any part of the empty profile cannot be observed.
        verify_vacant_slot(&e, r.chid, r.runlist, r.pbdma, &mut None)?;
        Space(r.instance).clear(&mut e)?;
        if prior != Phase::Mapping {
            if let Some(rl) = e.tsg_runlist_of(r.tsg) {
                if rl != r.runlist
                    || e.tracked_tsgs.as_slice().last().map(|t| t.tsg_id) != Some(r.tsg)
                {
                    return Err(-116);
                }
                e.tracked_tsgs.pop();
            }
            e.tracked_channels.pop();
        }
        e.vram_cursor = r.instance + BYTES;
        self.base = None;
        self.phase = Phase::Removed;
        Ok(())
    }
}

#[test]
fn gp104_extension_ce_private_root_carries_vidmem_even_above_512_mib() {
    // _nv040941rm uses bit 1 of the low word for system memory.
    for instance in [0x1_fe21_7000, 0x3000_0000] {
        let space = Space(instance);
        let root = space.root();
        assert_eq!(root.phys, space.entries(0)[0].0);
        let ops = LiveEngine::pascal_tlb_invalidate_ops(root);
        assert!(
            matches!(ops[0], super::MmioOp::Write32 { reg: 0x100cb8, val }
            if val == (((instance + PAGE) >> 12) as u32) << 4)
        );
    }
}

// SPDX-License-Identifier: MIT
//! Scheduling and retirement of the one exclusive graphics group, without a UVM or
//! scrub prefix. The caller retains the PCI lease, RM lock, mappings and
//! instances throughout. An error is terminal and does not permit release.
use super::{
    gp104_ce as slot, legacy_fifo, nv_rs_os_busy_us, runlist_wait_loop, status, Aperture, ChipId,
    Engine, EngineArchMode, LiveEngine, PFIFO_INTR_0_RUNLIST_EVENT, SCHED_DISABLE_REG,
    TSG_PREEMPT_REG,
};
use nv_rs_core::{
    fifo::{self, load, preempt},
    gpu::gr_golden as gr,
    rmapi::{channel::Instance, channel_image as image},
};

type Members = [(u32, u64); 8];
const PARKED: u32 = 0x7f;
const EVENTS: u32 = 0x2a00;
const SUMMARY: u32 = 0x2100;

fn read(e: &LiveEngine, reg: u32) -> Result<u32, i32> {
    e.read_pri_register(reg).ok_or(-5)
}

fn expect(e: &LiveEngine, reg: u32, word: u32) -> Result<(), i32> {
    if read(e, reg)? != word {
        return Err(-116);
    }
    Ok(())
}

fn current(e: &LiveEngine, base: u64, count: u32) -> Result<(), i32> {
    expect(e, legacy_fifo::NV_PFIFO_ENG_RUNLIST_STATUS_BASE, count)?;
    expect(e, 0x2280, (base >> 12) as u32)
}

// Verify the actual Pascal list, including order and video instance pages.
// The owner selected the timeslice at publication. It does not identify a
// group, so retain its encoded fields when checking the header.
#[inline(never)]
fn verify_list(
    e: &LiveEngine,
    base: u64,
    group: u32,
    members: &Members,
    expected: Option<u32>,
) -> Result<(), i32> {
    let head = e.pramin_read32_checked(base).ok_or(-5)?;
    let header = legacy_fifo::encode_pascal_runlist_tsg(
        group,
        8,
        ((head >> 14) & 15) as u8,
        (head >> 18) as u8,
    )
    .ok_or(-22)?;
    if expected.is_some_and(|v| v != head)
        || head != header[0]
        || e.pramin_read32_checked(base + 4) != Some(header[1])
    {
        return Err(-116);
    }
    for (i, &(chid, instance)) in members.iter().enumerate() {
        let address = base + (i as u64 + 1) * 8;
        if e.pramin_read32_checked(address) != Some(chid)
            || e.pramin_read32_checked(address + 4) != Some((instance >> 12) as u32)
        {
            return Err(-116);
        }
    }
    Ok(())
}

// The FECS helpers use an infallible transport. Latch a failed transaction
// and suppress all later MMIO, including writes in the same helper.
struct GrPort<'a> {
    e: &'a LiveEngine,
    failed: bool,
}

impl gr::Io for GrPort<'_> {
    fn read32(&mut self, offset: u32) -> u32 {
        if !self.failed
            && let Some(v) = self.e.read_pri_register(offset)
        {
            return v;
        }
        self.failed = true;
        u32::MAX
    }

    fn write32(&mut self, offset: u32, value: u32) {
        if !self.failed {
            self.failed = self
                .e
                .write_pascal_register(u64::from(offset), value)
                .is_err();
        }
    }

    fn delay_us(&mut self, us: u32) {
        // SAFETY: bounded FECS poll under the owner's lock.
        unsafe { nv_rs_os_busy_us(us) };
    }
}

fn idle_engines(e: &LiveEngine) -> Result<(), i32> {
    if read(e, gr::PMC_ENABLE)? & gr::PMC_ENABLE_GR == 0
        || read(e, gr::GR_ACTIVITY_PENDING)? & 1 != 0
        || read(e, load::ENGINE_STATUS)? & 0xc000_0000 != 0
    {
        return Err(-16);
    }
    // GP104 list zero has GR and CE0/1 (FIFO tags 0, 7 and 8).
    for tag in [7, 8] {
        if read(e, load::ENGINE_STATUS + 8 * tag)? & 0xc000_e000 != 0 {
            return Err(-16);
        }
    }
    for reg in [
        gr::GR_STATUS,
        0x400100,
        0x400108,
        0x40108,
        0x40148,
        0x42108,
        0x42148,
    ] {
        expect(e, reg, 0)?;
    }
    Ok(())
}

// As in private_gr::retire_sm61_gr, preemption can leave a valid GR
// context. _nv033430rm decodes the current instance. Never save a foreign
// context or clear VALID after an unsuccessful FECS save.
#[inline(never)]
fn retire_gr(e: &LiveEngine, members: &Members) -> Result<(), i32> {
    idle_engines(e)?;
    let cur = read(e, gr::GR_CUR_CTX)?;
    if !gr::context_retired(cur) {
        let &(_, inst) = members
            .iter()
            .find(|m| gr::bound_video_instance(cur, m.1))
            .ok_or(-116)?;
        let mut io = GrPort { e, failed: false };
        slot::checked(gr::fecs_bind(&mut io, inst))?;
        slot::checked(gr::fecs_save(&mut io, inst, gr::FECS_METHOD_SAVE))?;
        let saved = read(e, gr::GR_CUR_CTX)?;
        if !gr::context_retired(saved) {
            if !gr::bound_video_instance(saved, inst) {
                return Err(-116);
            }
            e.write_pascal_register(u64::from(gr::GR_CUR_CTX), saved & 0x7fff_ffff)?;
        }
        slot::checked(gr::wait_gr_idle(&mut io))?;
    }
    retired(e)
}

fn retired(e: &LiveEngine) -> Result<(), i32> {
    expect(e, SCHED_DISABLE_REG as u32, PARKED)?;
    expect(e, preempt::PREEMPT, 0)?;
    expect(e, SUMMARY, 0)?;
    expect(e, EVENTS, 0)?;
    idle_engines(e)?;
    if !gr::context_retired(read(e, gr::GR_CUR_CTX)?)
        || read(e, load::ENGINE_STATUS)? & 0xc000_e000 != 0
        || !e.gp104_tsg_idle()
    {
        return Err(-16);
    }
    Ok(())
}

// _nv040364rm + _nv028338rm. The TSG ID can remain latched, PENDING
// is bit 20. Use the same bounded checked poll as the GP104 list wait.
pub(super) fn preempt_tsg(e: &LiveEngine, group: u32) -> Result<(), i32> {
    if !e.gp104_tsg_idle() {
        return Err(-16);
    }
    e.write_pascal_register(TSG_PREEMPT_REG, 0x0100_0000 | group)?;
    runlist_wait_loop(
        || {
            e.read_pri_register(TSG_PREEMPT_REG as u32)
                .ok_or(status::INVALID_STATE)
        },
        // SAFETY: one microsecond per iteration, bounded by runlist_wait_loop.
        || unsafe { nv_rs_os_busy_us(1) },
    )
    .map_err(|s| if s == status::TIMEOUT { -110 } else { -5 })
}

// As in the single-list probe, only the event for this transition may
// be acknowledged. Never issue a global PFIFO interrupt clear.
pub(super) fn consume_event(e: &LiveEngine, list: u32) -> Result<(), i32> {
    let summary = read(e, SUMMARY)?;
    if summary & !PFIFO_INTR_0_RUNLIST_EVENT != 0 {
        return Err(-116);
    }
    match read(e, EVENTS)? {
        0 if summary == 0 => Ok(()),
        word if list < 7 && word == 1 << list => {
            e.write_pascal_register(u64::from(EVENTS), word)?;
            expect(e, EVENTS, 0)?;
            expect(e, SUMMARY, 0)
        }
        _ => Err(-116),
    }
}

#[inline(never)]
fn disable(e: &LiveEngine, members: &Members) -> Result<(), i32> {
    for &(id, inst) in members {
        let bound = fifo::ccsr_binding(inst, Aperture::Video).map_err(|_| -22)?;
        let reg =
            legacy_fifo::NV_PCCSR_CHANNEL_INST_BASE + id * legacy_fifo::NV_PCCSR_CHANNEL_STRIDE;
        expect(e, reg, bound)?;
        let raw = read(e, legacy_fifo::ccsr_status_reg(id))?;
        // A scheduled slot can still be resident (status 3).
        if raw & 1 == 0 || (raw >> 16) & 15 != 0 {
            return Err(-116);
        }
        e.exec_legacy_mmio_checked(legacy_fifo::ccsr_disable_mmio(id, raw))
            .map_err(|_| -5)?;
    }
    Ok(())
}

fn snapshot(e: &LiveEngine, members: &Members, idle: &mut u8) -> Result<(), i32> {
    for (i, &(chid, inst)) in members.iter().enumerate() {
        let check = if *idle & (1 << i) == 0 {
            slot::SlotCheck::AfterPreempt
        } else {
            slot::SlotCheck::StillIdle
        };
        if slot::verify_slot(e, chid, 0, inst, check, &mut None)? == 0 {
            *idle |= 1 << i;
        }
    }
    Ok(())
}

#[inline(never)]
fn exclusive(e: &LiveEngine, group: u32, members: &Members) -> Result<(), i32> {
    if !e.active
        || e.pci.is_null()
        || e.arch_mode != EngineArchMode::Pascal(ChipId::Gp104)
        || group >= e.num_channels.min(4096)
        || e.pt_quiescence_unconfirmed()
        || e.scrub_ce.active
        || e.scrub_ce.retire_pending
        || e.scrub_ce.pending_sched_restore_mask != 0
        || e.uvm_rl_entries.iter().any(|q| !q.is_empty())
        || e.runlist_pending.iter().any(|p| p[0] || p[1])
    {
        return Err(-16);
    }
    for (i, &(id, addr)) in members.iter().enumerate() {
        if id >= e.num_channels.min(4096)
            || addr == 0
            || fifo::ccsr_binding(addr, Aperture::Video).is_err()
            || members[..i].iter().any(|m| m.0 == id || m.1 == addr)
        {
            return Err(-116);
        }
    }
    Ok(())
}

#[inline(never)]
fn bound(e: &LiveEngine, members: &Members) -> Result<(), i32> {
    for &(id, inst) in members {
        slot::verify_slot(e, id, 0, inst, slot::SlotCheck::BeforePreempt, &mut None)?;
    }
    Ok(())
}

/// Publish exactly one TSG to the previously empty list. No member can
/// run until the complete list and all CCSR bindings have been read back.
/// The owner has pinned all eight WFI images and excluded any other submit.
#[inline(never)]
pub(crate) fn start(
    e: &mut LiveEngine,
    group: u32,
    header: [u32; 4],
    members: &[(u32, u64); 8],
) -> Result<(), i32> {
    exclusive(e, group, members)?;
    let scale = ((header[0] >> 16) & 15) as u8;
    let timeout = (header[0] >> 24) as u8;
    let expected = legacy_fifo::encode_pascal_runlist_tsg(group, 8, scale, timeout).ok_or(-22)?[0];
    if header != image::runlist_header(timeout, scale, 8, group)
        || e.used_runlists != 0
        || !e.tracked_channels.is_empty()
        || !e.tracked_tsgs.is_empty()
        || e.gp104_runlist_base != 0
    {
        return Err(-116);
    }
    let (idx, base, bytes) = e.runlist_buffer(0).map_err(|_| -116)?;
    if bytes < 9 * 8 || idx > 1 {
        return Err(-116);
    }
    if !e.tracked_channels.reserve(members.len()) || !e.tracked_tsgs.reserve_one() {
        return Err(-12);
    }
    retired(e)?;
    slot::check_parked_routes(e)?;
    for list in 0..7 {
        expect(
            e,
            legacy_fifo::NV_PFIFO_ENG_RUNLIST_STATUS_BASE + list * 8,
            0,
        )?;
    }
    let initial = read(e, 0x2280)?;
    if initial == (base >> 12) as u32 {
        return Err(-116);
    }
    let gpu = e.gpu_id;
    for &(id, _) in members {
        for lane in [0, 1] {
            slot::verify_vacant_slot(e, id, 0, lane, &mut None)?;
        }
        e.pascal_userd_slot(gpu, id).map_err(|_| -5)?.ok_or(-116)?;
    }

    // _nv028266rm -> _nv028267rm. Account for each slot before its
    // first write, including a failed bind with uncertain side effects.
    slot::checked(e.runlist_wait(gpu, 0))?;
    slot::checked(e.runlist_begin(gpu, 0))?;
    if e.runlist_prefix_entries(gpu, 0) != 0 {
        return Err(-16);
    }
    slot::checked(e.runlist_group(gpu, header))?;
    if e.tracked_tsgs.len() != 1 || e.tsg_runlist_of(group) != Some(0) {
        return Err(-116);
    }
    for &(id, address) in members {
        let (_, userd) = e.pascal_userd_slot(gpu, id).map_err(|_| -5)?.ok_or(-116)?;
        let instance = Instance {
            address,
            aperture: Aperture::Video,
        };
        let entry = image::runlist_entry(userd, instance, id, 0).ok_or(-22)?;
        e.tracked_channels.push(id).ok_or(-12)?;
        slot::bind_slot(e, id, 0, address, &mut None)?;
        slot::checked(e.runlist_channel(gpu, entry))?;
    }
    if e.runlist_entries != 9 || e.staged_runlist(0).map_err(|_| -116)?.1 != base {
        return Err(-116);
    }
    e.flush_bus_checked().map_err(|_| -5)?;
    verify_list(e, base, group, members, Some(expected))?;
    bound(e, members)?;
    retired(e)?;
    current(e, u64::from(initial) << 12, 0)?;
    slot::checked(e.runlist_submit(gpu, 0))?;
    if e.used_runlists != 1
        || e.runlist_flip[0] as usize != 1 - idx
        || e.runlist_pending[0] != [false; 2]
    {
        return Err(-116);
    }
    current(e, base, 9)?;
    consume_event(e, 0)?;
    verify_list(e, base, group, members, Some(expected))?;
    bound(e, members)?;
    current(e, base, 9)?;
    retired(e)?;
    e.write_pascal_register(SCHED_DISABLE_REG, PARKED & !1)?;
    expect(e, SCHED_DISABLE_REG as u32, PARKED & !1)
}

/// Whole group only. No per-channel UVM unregister may silently evict
/// runnable siblings. The caller closes admission before entering here.
#[inline(never)]
pub(crate) fn stop(e: &mut LiveEngine, group: u32, members: &[(u32, u64); 8]) -> Result<(), i32> {
    exclusive(e, group, members)?;
    if e.tracked_channels.len() != members.len()
        || e.tracked_tsgs.len() != 1
        || e.tsg_runlist_of(group) != Some(0)
        || e.used_runlists != 1
        || members
            .iter()
            .any(|m| !e.tracked_channels.as_slice().contains(&m.0))
    {
        return Err(-16);
    }
    let (idx, empty, bytes) = e.runlist_buffer(0).map_err(|_| -116)?;
    if bytes < 9 * 8 || idx > 1 {
        return Err(-116);
    }
    let loaded = e.runlist_bufs[0][1 - idx];
    current(e, loaded, 9)?;
    expect(e, SCHED_DISABLE_REG as u32, PARKED & !1)?;
    e.write_pascal_register(SCHED_DISABLE_REG, PARKED)?;
    expect(e, SCHED_DISABLE_REG as u32, PARKED)?;
    expect(e, preempt::PREEMPT, 0)?;
    expect(e, SUMMARY, 0)?;
    expect(e, EVENTS, 0)?;
    if !e.gp104_tsg_idle() {
        return Err(-16);
    }
    current(e, loaded, 9)?;
    verify_list(e, loaded, group, members, None)?;

    // _nv028267rm orders the operations outside the channel loop.
    // 0x20, 0x10: all disable commands precede the first preemption.
    disable(e, members)?;
    for _ in members {
        preempt_tsg(e, group)?;
    }
    e.flush_bus_checked().map_err(|_| -5)?;
    retire_gr(e, members)?;
    let mut idle = 0;
    snapshot(e, members, &mut idle)?;

    // 8, 4: remove the complete group. Only the first flush has a
    // dirty list. Confirm the new base and length for every member.
    current(e, loaded, 9)?;
    slot::submit_slot(e, 0, None)?;
    if e.runlist_flip[0] as usize != 1 - idx || e.runlist_pending[0] != [false; 2] {
        return Err(-116);
    }
    current(e, empty, 0)?;
    consume_event(e, 0)?;
    for _ in members {
        current(e, empty, 0)?;
        expect(e, SUMMARY, 0)?;
    }
    retired(e)?;
    for lane in [0, 1] {
        slot::check_idle_samples(e, 0, lane)?;
    }

    // 2, 1: take all status snapshots before the first INST clear.
    snapshot(e, members, &mut idle)?;
    for &(chid, _) in members {
        slot::unbind_slot(e, chid, &mut None)?;
    }
    e.flush_bus_checked().map_err(|_| -5)?;
    for &(chid, _) in members {
        for lane in [0, 1] {
            slot::verify_vacant_slot(e, chid, 0, lane, &mut None)?;
        }
    }
    retired(e)?;
    current(e, empty, 0)?;
    for _ in members {
        e.tracked_channels.pop();
    }
    e.tracked_tsgs.pop();
    e.used_runlists &= !1;
    Ok(())
}

// SPDX-License-Identifier: MIT
//! Private RM table for one Pascal graphics TSG and a single GPFIFO.
//! Handles live only inside this table. No client lookup or userspace mapping.
use super::{
    gp104_ce as slot, legacy_fifo, status, Aperture, Engine, Gp104GrView, LiveEngine, NvStatus,
    SCHED_DISABLE_REG,
};
use core::cell::Cell;
use nv_rs_core::{
    compute::pascal,
    fifo::{self, RunlistChannel},
    gpu::{
        gp104_acr_lifecycle::{PMC_OFF, SEC2_RESET_BIT},
        gp104_compute::{
            image::{Area, Failure, PrivateImage},
            Buffers,
        },
        gp104_fecs_lifecycle::GR_RESET_BIT,
        gr_golden as gr,
    },
    le,
    mmu::v2_map::PAGE_4K as PAGE,
    rmapi::{
        channel,
        memory::NoOs,
        providers::class_db::{records_for_arch, Stage},
        vaspace::VaSpace,
    },
};

#[path = "execute.rs"]
#[cfg(not(test))]
mod execute;
#[cfg(test)]
pub(crate) mod execute;
#[cfg(test)]
pub(crate) use execute::ce_copy_checksums;
#[path = "fifo_observation.rs"]
mod fifo_observation;
#[path = "pbdma_observation.rs"]
mod pbdma_observation;
#[path = "pfifo_probe.rs"]
mod pfifo_probe;
#[path = "shared_engines.rs"]
mod shared_engines;
#[path = "userd_observation.rs"]
mod userd_observation;
#[path = "visibility.rs"]
mod visibility;
pub(crate) use pfifo_probe::{Probe, Step};

pub(super) const CLIENT: u32 = 1;
pub(super) const TSG: u32 = 2;
pub(super) const CHANNEL: u32 = 3;
pub(super) const COMPUTE: u32 = 4;
pub(super) const COPY: u32 = 5;
pub(super) const FIFO_VA: u64 = 0x2_0040_0000;
pub(super) type Channels = channel::Table<crate::rmapi_node::kernel_alloc::KernelAlloc>;

pub(super) struct DefaultSpace;

impl channel::Resolver for DefaultSpace {
    fn space(&self, client: u32, handle: u32) -> Result<channel::SpaceInfo, NvStatus> {
        if (client, handle) != (CLIENT, 0) {
            return Err(status::OBJECT_NOT_FOUND);
        }
        Ok(channel::SpaceInfo {
            handle,
            space: VaSpace::DEVICE_DEFAULT,
            directory: None,
        })
    }
    fn memory(&self, _: u32, _: u32) -> Option<channel::MemoryInfo> {
        None
    }
}

pub(super) fn rm_ok(status: NvStatus) -> Result<(), NvStatus> {
    if status == NvStatus::OK {
        Ok(())
    } else {
        Err(status)
    }
}

pub(super) struct Handles(Cell<u32>);
impl Handles {
    pub(super) fn new() -> Self {
        Self(Cell::new(0x100))
    }
    fn alloc(&self, _: u32, _: u32) -> Option<u32> {
        self.0.set(self.0.get().checked_add(1)?);
        Some(self.0.get())
    }
}

#[inline(never)]
pub(super) fn create_group(
    e: &mut LiveEngine,
    table: &mut Channels,
    buffers: &Buffers,
    handles: &Handles,
) -> Result<(u64, u64), NvStatus> {
    if !table.groups.iter().all(Option::is_none)
        || !table.channels.iter().all(Option::is_none)
        || !table.objects.iter().all(Option::is_none)
        || table.unique != 0
    {
        return Err(status::INVALID_STATE);
    }
    let gpu = e.gpu_id;
    let mut group_params = [0; channel::GROUP_PARAMS];
    le::idx::put_u32(&mut group_params, 12, 1);
    rm_ok(table.group_alloc(
        e,
        &DefaultSpace,
        &channel::GroupRequest {
            client: CLIENT,
            handle: TSG,
            gpu,
            va_mode: 0,
            params: &group_params,
            internal: &|a, b| handles.alloc(a, b),
        },
    ))?;

    let group = table.group(CLIENT, TSG).ok_or(status::INVALID_STATE)?;
    if e.vram_cursor != buffers.methods.start {
        return Err(status::INVALID_STATE);
    }
    let (phys, size) = e.gr_context_buffer_for_group(group.id, table)?;
    if phys != buffers.group.1.start
        || size != e.gr_ctx_sizes[0].size
        || e.vram_cursor != phys
        || size == 0
        || size > buffers.group.1.end - phys
    {
        return Err(status::INVALID_STATE);
    }
    Ok((phys, size))
}

#[inline(never)]
fn alloc_channel(
    e: &mut LiveEngine,
    table: &mut Channels,
    internal: &dyn Fn(u32, u32) -> Option<u32>,
    ce_copy: bool,
) -> Result<(), NvStatus> {
    let gpu = e.gpu_id;
    // A runtime word fill avoids a kernel memset relocation for these
    // fixed ABI buffers. Flattening borrows the same storage.
    let mut words = [core::hint::black_box(0u64).to_le_bytes(); channel::CHANNEL_PARAMS / 8];
    let params = words.as_flattened_mut();
    le::idx::put_u64(params, 8, FIFO_VA);
    le::idx::put_u32(params, 0x10, pascal::ENTRIES);
    rm_ok(table.channel_alloc(
        e,
        &mut NoOs,
        &DefaultSpace,
        &|_| Some(1),
        &mut channel::ChannelRequest {
            class: channel::CLASS_CHANNEL_PASCAL,
            client: CLIENT,
            handle: CHANNEL,
            parent: TSG,
            parent_is_group: true,
            va_mode: 0,
            gpu,
            admin: false,
            allow_sysmem_userd: false,
            owner: channel::IsolationId(1),
            userd_owner: channel::UserdFileOwner(1),
            params,
            internal,
        },
    ))?;
    rm_ok(table.object_alloc(
        e,
        &DefaultSpace,
        &channel::ObjectRequest {
            client: CLIENT,
            handle: COMPUTE,
            parent: CHANNEL,
            class: channel::CLASS_COMPUTE_PASCAL_B,
            params: &[0; 16],
            class_on: &|class, desc| {
                records_for_arch([0x130, 4, 0], Stage::Constructed).any(|p| p == (class, desc))
            },
        },
    ))?;

    let obj = table.object(CLIENT, COMPUTE).ok_or(status::INVALID_STATE)?;
    if ce_copy {
        rm_ok(table.object_alloc(
            e,
            &DefaultSpace,
            &channel::ObjectRequest {
                client: CLIENT,
                handle: COPY,
                parent: CHANNEL,
                class: channel::CLASS_COPY_PASCAL_A,
                params: &[0; 16],
                class_on: &|class, desc| {
                    records_for_arch([0x130, 4, 0], Stage::Constructed).any(|p| p == (class, desc))
                },
            },
        ))?;
        let copy = table.object(CLIENT, COPY).ok_or(status::INVALID_STATE)?;
        if (copy.class, copy.engine) != (channel::CLASS_COPY_PASCAL_A, channel::ENGINE_COPY0) {
            return Err(status::INVALID_STATE);
        }
    }
    let ch = table
        .channel(CLIENT, CHANNEL)
        .ok_or(status::INVALID_STATE)?;
    if (obj.class, obj.engine) != (channel::CLASS_COMPUTE_PASCAL_B, 1)
        || ch.runlist != 0
        || !ch.pascal_bar1_userd
        || ch.gpfifo != FIFO_VA
        || ch.entries != pascal::ENTRIES
        || Some(ch.userd) != e.pascal_userd_slot(gpu, ch.id)?.map(|s| s.1)
    {
        return Err(status::INVALID_STATE);
    }
    Ok(())
}

#[inline(never)]
fn promote(e: &mut LiveEngine, table: &mut Channels, buffers: &Buffers) -> Result<(), NvStatus> {
    let phys = buffers.group.1.start;
    let size = e.gr_ctx_sizes[0].size;
    let mut words = [core::hint::black_box(0u64).to_le_bytes(); 560 / 8];
    let promote = words.as_flattened_mut();
    le::idx::put_u32(promote, 16, CHANNEL);
    le::idx::put_u32(promote, 40, 1);
    le::idx::put_u64(promote, 48, phys);
    le::idx::put_u64(promote, 56, buffers.group.0);
    le::idx::put_u64(promote, 64, size);
    rm_ok(table.promote_ctx(e, CLIENT, promote))?;

    Ok(())
}

#[inline(never)]
pub(super) fn map_channel(
    e: &mut LiveEngine,
    table: &mut Channels,
    buffers: &Buffers,
    fifo: u64,
    bytes: u64,
    handles: &Handles,
    probe: &mut Probe,
) -> Result<(), NvStatus> {
    let globals = e.global_ctx_buffers_phys();
    for (&(va, start, size), &(expected, span)) in globals.iter().zip(&buffers.globals) {
        if va != expected || start != span.start || start.checked_add(size) != Some(span.end) {
            return Err(status::INVALID_STATE);
        }
    }
    for (va, start, size) in globals {
        rm_ok(e.map_rm_default_vram(va, start, size, 0))?;
    }
    let (va, span) = buffers.group;
    rm_ok(e.map_rm_default_vram(va, span.start, span.end - span.start, 0))?;
    rm_ok(e.map_rm_default_vram(FIFO_VA, fifo, bytes, 0))?;
    probe.step = Step::Channel;
    alloc_channel(
        e,
        table,
        &|a, b| handles.alloc(a, b),
        probe.ce_copy_enabled(),
    )?;
    probe.step = Step::Promotion;
    promote(e, table, buffers)
}

pub(super) fn view<'a>(
    engine: &'a LiveEngine,
    table: &'a Channels,
) -> Gp104GrView<'a, crate::rmapi_node::kernel_alloc::KernelAlloc> {
    Gp104GrView {
        engine,
        table,
        client: CLIENT,
        channel: CHANNEL,
    }
}

// Both profiles allocate the full ring inside the descending heap.
// The optional host packet and signal never overlap either page.
const RING_BYTES: u64 = pascal::ENTRIES as u64 * 8;
const LIST: u8 = 0;

/// No scheduling grant. Under this contract the entire FIFO stays parked.
/// Each BAR0 transaction is also checked by the current PCI task owner.
fn parked(e: &LiveEngine, probe: &mut Probe) -> Result<(), i32> {
    let pmc = if probe.engines.active {
        shared_engines::ACTIVE
    } else {
        shared_engines::BASE
    };
    if !probe.matches(e, SCHED_DISABLE_REG as u32, |v| v == 0x7f)
        || !probe.matches(e, gr::PMC_ENABLE, |v| v == pmc)
        || !probe.matches(e, gr::GR_STATUS, |v| v == 0)
        || !probe.matches(e, gr::GR_ACTIVITY_PENDING, |v| v & 1 == 0)
        || !probe.matches(e, gr::GR_CUR_CTX, gr::context_retired)
        || !probe.matches(e, 0x2100, |v| v == 0)
        || !probe.matches(e, EVENTS, |v| v == 0)
        || !e.gp104_tsg_idle()
        || e.scrub_ce.active
        || e.scrub_ce.retire_pending
        || e.scrub_ce.pending_sched_restore_mask != 0
        || e.uvm_rl_entries.iter().any(|q| !q.is_empty())
        || e.pt_quiescence_unconfirmed()
        || e.runlist_pending.iter().any(|p| p[0] || p[1])
    {
        return Err(-116);
    }
    Ok(())
}

#[inline(never)]
fn clear(e: &mut LiveEngine, start: u64, end: u64, root: Option<u64>) -> Result<(), i32> {
    let len = end.checked_sub(start).ok_or(-22)?;
    if len == 0
        || start < e.vram_floor
        || end > e.gr_ctx_vram
        || !start.is_multiple_of(PAGE)
        || !end.is_multiple_of(PAGE)
    {
        return Err(-116);
    }
    e.pramin_zero_pascal_checked(start, len)?;
    e.flush_bus_checked().map_err(|_| -5)?;
    if let Some(phys) = root {
        e.flush_tlb_for_root_checked(super::UvmPageDirectoryRoot { phys, vidmem: true })
            .map_err(|_| -5)?;
    }
    for p in (start..end).step_by(4) {
        if e.pramin_read32_checked(p) != Some(0) {
            return Err(-116);
        }
    }
    Ok(())
}

#[inline(never)]
fn retire_sm61_gr(e: &LiveEngine, instance: u64, probe: &mut Probe) -> Result<(), i32> {
    struct LocalGrIo<'a>(&'a LiveEngine);
    impl gr::Io for LocalGrIo<'_> {
        fn read32(&mut self, offset: u32) -> u32 {
            self.0.read_pri_register(offset).unwrap_or(u32::MAX)
        }
        fn write32(&mut self, offset: u32, value: u32) {
            let _ = self.0.write_pascal_register(u64::from(offset), value);
        }
        fn delay_us(&mut self, microseconds: u32) {
            unsafe extern "C" {
                fn nv_rs_os_busy_us(us: u32);
            }
            // SAFETY: bounded microsecond delay helper from stock OS layer.
            unsafe { nv_rs_os_busy_us(microseconds) };
        }
    }

    let intr = e.read_pri_register(shared_engines::GR_INTR).ok_or(-5)?;
    let exc = e
        .read_pri_register(shared_engines::GR_EXCEPTION)
        .ok_or(-5)?;
    if intr != 0 {
        probe.sample = Some((shared_engines::GR_INTR, intr));
        return Err(-116);
    }
    if exc != 0 {
        probe.sample = Some((shared_engines::GR_EXCEPTION, exc));
        return Err(-116);
    }
    let st = e.read_pri_register(gr::GR_STATUS).ok_or(-5)?;
    if st != 0 {
        probe.sample = Some((gr::GR_STATUS, st));
        return Err(-116);
    }
    let pending = e.read_pri_register(gr::GR_ACTIVITY_PENDING).ok_or(-5)?;
    if pending & 1 != 0 {
        probe.sample = Some((gr::GR_ACTIVITY_PENDING, pending));
        return Err(-116);
    }
    let eng0 = e
        .read_pri_register(nv_rs_core::fifo::load::ENGINE_STATUS)
        .ok_or(-5)?;
    // Before unloading a resident context, require only BUSY=0 and FAULTED=0.
    // CTX_STATUS=VALID is expected if GR still holds our channel context.
    if eng0 & 0xc000_0000 != 0 {
        probe.sample = Some((nv_rs_core::fifo::load::ENGINE_STATUS, eng0));
        return Err(-116);
    }
    let cur = e.read_pri_register(gr::GR_CUR_CTX).ok_or(-5)?;
    let (unloaded, final_cur) = if gr::context_retired(cur) {
        (0u32, cur)
    } else if gr::bound_video_instance(cur, instance) {
        let mut io = LocalGrIo(e);
        if gr::fecs_unload_ctx(&mut io, instance) != NvStatus::OK
            || gr::wait_gr_idle(&mut io) != NvStatus::OK
        {
            probe.sample = Some((gr::GR_CUR_CTX, cur));
            return Err(-116);
        }
        let after = e.read_pri_register(gr::GR_CUR_CTX).ok_or(-5)?;
        if !gr::context_retired(after) {
            probe.sample = Some((gr::GR_CUR_CTX, after));
            return Err(-116);
        }
        (1u32, after)
    } else {
        probe.sample = Some((gr::GR_CUR_CTX, cur));
        return Err(-116);
    };
    let eng0_after = e
        .read_pri_register(nv_rs_core::fifo::load::ENGINE_STATUS)
        .ok_or(-5)?;
    if eng0_after & 0xc000_e000 != 0 {
        probe.sample = Some((nv_rs_core::fifo::load::ENGINE_STATUS, eng0_after));
        return Err(-116);
    }
    let mut stats = [0u32; 16];
    stats[8] = cur;
    stats[9] = unloaded;
    stats[10] = final_cur;
    stats[11] = intr;
    stats[12] = exc;
    stats[15] = final_cur;
    if probe.sm61_dma_enabled() {
        let mut dma_stats = [0u32; 20];
        dma_stats[..16].copy_from_slice(&stats);
        probe.mode_stats = Some(pfifo_probe::ModeStats::Sm61Dma(dma_stats));
    } else {
        probe.mode_stats = Some(pfifo_probe::ModeStats::Sm61(stats));
    }
    Ok(())
}

#[inline(never)]
fn verify_image(
    e: &LiveEngine,
    t: &Channels,
    b: &Buffers,
    ring: u64,
    saved: (u32, u32),
    executed: bool,
    probe: &mut Probe,
) -> Result<RunlistChannel, i32> {
    let exec_pages = probe.exec_pages();
    let ce_copy = probe.ce_copy_enabled();
    let sm61 = probe.sm61_compute_enabled();
    // Publish only the terminal post-execution observation. In particular,
    // a failed read is never retried and an absent value is not a zero.
    let mut stale = |failure| {
        if executed {
            probe.image = Some(failure);
        }
        -116
    };
    let c = t
        .channel(CLIENT, CHANNEL)
        .ok_or_else(|| stale(Failure::metadata(Area::Channel)))?;
    let g = t
        .group(CLIENT, TSG)
        .ok_or_else(|| stale(Failure::metadata(Area::Channel)))?;
    if !c.bound
        || c.enabled
        || c.on_runlist
        || g.in_use
        || g.schedule_pending
        || c.runlist != 0
        || g.runlist != 0
        || !c.runlist_set
        || !g.runlist_assigned
        || c.group_id != g.id
        || g.timeslice_us != channel::DEFAULT_TIMESLICE_US
        || c.id >= 4096
        || g.id >= 4096
        || c.runqueue != 0
        || c.userd_aperture != Aperture::Video
        || e.vram_cursor
            .checked_add(if executed { exec_pages * PAGE } else { 0 })
            != Some(c.instance.address)
        || c.instance.aperture != Aperture::Video
        || t.member_count(CLIENT, TSG) != 1
        || c.gpfifo != FIFO_VA
        || c.entries != pascal::ENTRIES
        || c.gpu != e.gpu_id
        || g.gpu != e.gpu_id
    {
        return Err(stale(Failure::metadata(Area::Channel)));
    }
    let instance = c.instance.address;
    let [lo, hi] = fifo::userd_words(c.userd, c.userd_aperture).map_err(|_| -22)?;
    // Only the second verification, after Command::finish, can use saved
    // RAMFC state. Requesting execution does not change admission. CE-only
    // words require both 4 KiB copies verified with zero LAUNCHERR/INTR_FINAL.
    let ce_verified = ce_copy
        && matches!(
            &probe.mode_stats,
            Some(pfifo_probe::ModeStats::Ce(s))
                if s[4] == 1024 && s[6] == 1024 && s[8] == 0 && s[9] == 0 && s[10] == 0 && s[11] == 0
        );
    let sm61_verified = sm61
        && match &probe.mode_stats {
            Some(pfifo_probe::ModeStats::Sm61(s)) => {
                s[0] == crate::gp104_residency::compute::pascal_sm61::SM61_THREADS
                    && s[3] == crate::gp104_residency::compute::pascal_sm61::SM61_THREADS
                    && s[5] == crate::gp104_residency::compute::pascal_sm61::SM61_GUARD_WORDS
                    && s[11] == 0
                    && s[12] == 0
                    && gr::context_retired(s[10])
            }
            Some(pfifo_probe::ModeStats::Sm61Dma(s)) => {
                s[0] == crate::gp104_residency::compute::pascal_sm61::SM61_THREADS
                    && s[3] == crate::gp104_residency::compute::pascal_sm61::SM61_THREADS
                    && s[5] == crate::gp104_residency::compute::pascal_sm61::SM61_GUARD_WORDS
                    && s[11] == 0
                    && s[12] == 0
                    && gr::context_retired(s[10])
            }
            _ => false,
        };
    let image = if !executed {
        PrivateImage::Initial
    } else if sm61_verified {
        PrivateImage::ExecutedSm61
    } else if ce_verified {
        PrivateImage::ExecutedCe
    } else {
        PrivateImage::Executed
    };
    let (group_nonzero, group_diff) = b
        .check_private_image_stats(&view(e, t), ring, saved, image)
        .map_err(&mut stale)?;
    if executed && sm61_verified {
        match &mut probe.mode_stats {
            Some(pfifo_probe::ModeStats::Sm61(stats)) => {
                stats[13] = group_nonzero;
                stats[14] = group_diff;
            }
            Some(pfifo_probe::ModeStats::Sm61Dma(stats)) => {
                stats[13] = group_nonzero;
                stats[14] = group_diff;
            }
            _ => {}
        }
    }
    let mut check_word = |area, off, address, expected| {
        image
            .check_word(
                area,
                off,
                address,
                expected,
                e.pramin_read32_checked(address),
            )
            .map_err(&mut stale)
    };
    let slots = nv_rs_core::rmapi::channel_image::gp104_ramfc_slots(
        FIFO_VA,
        pascal::ENTRIES.trailing_zeros(),
        c.id,
        false,
        false,
    );
    for off in (0..nv_rs_core::rmapi::channel_image::RAMFC_BYTES).step_by(4) {
        // After actual scheduling the channel has live DMA cursor state.
        // Recheck the USERD and GPFIFO bindings, privilege and channel
        // controls. The original, all-word check still gates both profiles
        // before publication and the parked profile after withdrawal.
        if executed
            && !matches!(
                off,
                8 | 12 | 0x48 | 0x4c | 0x84 | 0x94 | 0x9c | 0xe4 | 0xe8 | 0xf4 | 0xf8
            )
        {
            continue;
        }
        let expected = match off {
            8 => lo,
            12 => hi,
            _ => slots.iter().find(|(k, _)| *k == off).map_or(0, |v| v.1),
        };
        check_word(Area::Ramfc, off, instance + u64::from(off), expected)?;
    }
    for off in (0..fifo::USERD_BYTES).step_by(4) {
        check_word(Area::Userd, off as u32, c.userd + off as u64, 0)?;
    }
    for p in (ring..ring + RING_BYTES).step_by(4) {
        check_word(Area::Ring, (p - ring) as u32, p, 0)?;
    }
    Ok(RunlistChannel {
        tsg: g.id as u16,
        channel: c.id as u16,
        runqueue: c.runqueue,
        instance_address: instance,
        instance_aperture: c.instance.aperture,
        userd_address: c.userd,
        userd_aperture: c.userd_aperture,
        timeslice_scale: channel::DEFAULT_TIMESLICE_SCALE,
        timeslice_timeout: channel::DEFAULT_TIMESLICE_TIMEOUT,
    })
}

// _nv027787rm (GP104 FIFO +4b0) snapshots status then base, stride
// eight. _nv028203rm submits page and count through a different pair.
// Compare the full raw values on list 0, target VRAM. PENDING clear
// alone (_nv028191rm) cannot distinguish an ignored SUBMIT.
const CURRENT_BASE: u32 = 0x2280;
const CURRENT_STATUS: u32 = legacy_fifo::NV_PFIFO_ENG_RUNLIST_STATUS_BASE;
const EVENTS: u32 = 0x2a00;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct List {
    page: u32,
    entries: u32,
}

impl List {
    fn read(e: &LiveEngine) -> Result<Self, i32> {
        let entries = e.read_pri_register(CURRENT_STATUS).ok_or(-5)?;
        let page = e.read_pri_register(CURRENT_BASE).ok_or(-5)?;
        Ok(Self { page, entries })
    }

    #[inline(never)]
    fn mismatch(self, e: &LiveEngine, phase: u32) -> i32 {
        // SAFETY: the owner still pins this PCI device. Report precisely
        // the failing sample. Never re-read a potentially lost MMIO window.
        unsafe {
            super::nv_rs_bringup_note(e.pci, 0x4c52_0640, phase);
            super::nv_rs_bringup_note(e.pci, 0x4c52_0641, self.page);
            super::nv_rs_bringup_note(e.pci, 0x4c52_0642, self.entries);
        }
        -116
    }

    #[inline(never)]
    fn confirm(self, e: &LiveEngine, phase: u32) -> Result<Self, i32> {
        let observed = Self::read(e)?;
        if observed != self {
            return Err(observed.mismatch(e, phase));
        }
        Ok(observed)
    }
}

// This worker owns all seven suspended lists and has no deferred
// preemptions. _nv028230rm and _nv028259rm: never write the summary
// register or change interrupt enables. Acknowledge only our own new
// bit after verifying the switch. No event is required on a masked IRQ.
#[inline(never)]
fn collect_event(e: &LiveEngine, probe: &mut Probe) -> Result<u32, i32> {
    let summary = e.read_pri_register(0x2100).ok_or(-5)?;
    let event = e.read_pri_register(EVENTS).ok_or(-5)?;
    if summary & !super::PFIFO_INTR_0_RUNLIST_EVENT != 0 {
        probe.sample = Some((0x2100, summary));
        return Err(-116);
    }
    if event > 1 {
        probe.sample = Some((EVENTS, event));
        return Err(-116);
    }
    if event == 1 {
        e.write_pascal_register(u64::from(EVENTS), event)?;
    } else if summary != 0 {
        probe.sample = Some((0x2100, summary));
        return Err(-116);
    }
    parked(e, probe)?;
    Ok(event)
}

#[inline(never)]
fn verify_entries(e: &LiveEngine, member: RunlistChannel, base: u64) -> Result<(), i32> {
    let header = legacy_fifo::encode_pascal_runlist_tsg(
        u32::from(member.tsg),
        1,
        member.timeslice_scale,
        member.timeslice_timeout,
    )
    .ok_or(-22)?;
    let raw = fifo::single_channel_runlist(member).map_err(|_| -22)?;
    let entry =
        legacy_fifo::encode_pascal_runlist_channel([raw[4], raw[5], raw[6], raw[7]]).ok_or(-22)?;
    for (i, w) in header.iter().chain(&entry).enumerate() {
        if e.pramin_read32_checked(base + 4 * i as u64) != Some(*w) {
            return Err(-116);
        }
    }
    Ok(())
}

#[inline(never)]
fn switch(
    e: &mut LiveEngine,
    before: List,
    member: Option<RunlistChannel>,
    probe: &mut Probe,
) -> Result<(List, u32), i32> {
    let load = member.is_some();
    probe.step = if load {
        Step::LoadPrepare
    } else {
        Step::UnloadPrepare
    };
    let gpu = e.gpu_id;
    let (idx, base, _) = e.runlist_buffer(0).map_err(|st| probe.stale(st))?;
    let page = (base >> 12) as u32;
    let (count, phase) = if member.is_some() { (2, 2) } else { (0, 3) };
    if idx != usize::from(member.is_none()) || before.page == page || before.entries == count {
        return Err(-116);
    }
    probe.checked(e.runlist_wait(gpu, 0))?;
    probe.checked(e.runlist_begin(gpu, 0))?;
    if e.runlist_prefix_entries(gpu, 0) != 0 {
        return Err(-16);
    }
    if let Some(m) = member {
        probe.checked(e.append_single_runlist_channel(gpu, m))?;
        e.flush_bus_checked().map_err(|_| -5)?;
        verify_entries(e, m, base)?;
    }
    if e.runlist_entries != count || e.staged_runlist(0).map_err(|st| probe.stale(st))?.1 != base {
        return Err(-116);
    }
    parked(e, probe)?;
    before.confirm(e, phase - 1)?;
    probe.step = if load {
        Step::LoadSubmit
    } else {
        Step::UnloadSubmit
    };
    probe.checked(e.runlist_submit(gpu, 0))?;
    let actual = List {
        page,
        entries: count,
    }
    .confirm(e, phase)?;
    probe.step = if load {
        Step::LoadEvent
    } else {
        Step::UnloadEvent
    };
    let event = collect_event(e, probe)?;
    probe.step = if load {
        Step::LoadVerify
    } else {
        Step::UnloadVerify
    };
    if e.used_runlists != 1 || usize::from(e.runlist_flip[0]) != 1 - idx {
        return Err(-116);
    }
    if let Some(m) = member {
        verify_entries(e, m, base)?;
        if e.tracked_channels.as_slice() != [u32::from(m.channel)]
            || e.tracked_tsgs.len() != 1
            || e.tsg_runlist_of(u32::from(m.tsg)) != Some(LIST)
        {
            return Err(-116);
        }
        slot::verify_slot(
            e,
            u32::from(m.channel),
            LIST,
            m.instance_address,
            slot::SlotCheck::BeforePreempt,
            &mut probe.sample,
        )?;
    }
    actual.confirm(e, phase)?;
    Ok((actual, event))
}

#[derive(Debug)]
struct Switched {
    loaded: List,
    empty: List,
    events: u32,
}

/// Use the checked private PFIFO primitives. The generic channel_free can
/// enter shared GR recovery after a timeout, forbidden under this owner.
/// A kick requires a separately prepared command and a one-shot PCI ticket.
#[inline(never)]
fn publish_parked(
    e: &mut LiveEngine,
    command: Option<(&execute::Command, &Channels, u64)>,
    m: RunlistChannel,
    probe: &mut Probe,
) -> Result<Switched, i32> {
    probe.step = Step::InitialList;
    let chid = u32::from(m.channel);
    let tsg = u32::from(m.tsg);
    let (idx, base, _) = e.runlist_buffer(0).map_err(|st| probe.stale(st))?;
    if idx != 0 || !e.tracked_tsgs.reserve_one() {
        return Err(-116);
    }
    parked(e, probe)?;
    let initial = List::read(e)?;
    if initial.entries != 0 || initial.page == (base >> 12) as u32 {
        return Err(initial.mismatch(e, 1));
    }
    probe.step = Step::VacantBefore;
    // GR uses list/tag 0 and PBDMA 0 and 1 on this validated PTOP.
    for lane in [0, 1] {
        slot::verify_vacant_slot(e, chid, LIST, lane, &mut probe.sample)?;
    }
    if command.is_some() {
        shared_engines::Window::start(e, probe)?;
        probe.step = Step::VacantBefore;
        parked(e, probe)?;
        initial.confirm(e, 1)?;
        for lane in [0, 1] {
            slot::verify_vacant_slot(e, chid, LIST, lane, &mut probe.sample)?;
        }
    }
    e.tracked_channels.push(chid).ok_or(-12)?;
    probe.step = Step::BindCcsr;
    slot::bind_slot(e, chid, LIST, m.instance_address, &mut probe.sample)?;
    probe.step = Step::BoundCcsr;
    slot::verify_slot(
        e,
        chid,
        LIST,
        m.instance_address,
        slot::SlotCheck::BeforePreempt,
        &mut probe.sample,
    )?;
    parked(e, probe)?;
    let (loaded, first) = switch(e, initial, Some(m), probe)?;
    if let Some((cmd, table, ring)) = command {
        cmd.issue(e, loaded, probe, table, ring)?;
    }
    probe.step = Step::Preempt;
    probe.checked(e.uvm_disable_preempt_ce_channel(tsg, chid))?;
    probe.step = Step::AfterPreempt;
    if probe.sm61_compute_enabled() {
        retire_sm61_gr(e, m.instance_address, probe)?;
    }
    parked(e, probe)?;
    let mut disabled = slot::verify_slot(
        e,
        chid,
        LIST,
        m.instance_address,
        slot::SlotCheck::AfterPreempt,
        &mut probe.sample,
    )?;
    let resident = probe.userd.resident.token != 0;
    if resident {
        let cmd = command.ok_or(-116)?.0;
        probe
            .target
            .observe(e, cmd.start, cmd.pages, pfifo_probe::TargetPoint::Preempted)?;
    }
    let (empty, second) = switch(e, loaded, None, probe)?;
    probe.step = Step::IdlePbdma;
    // The usual path checks once. On the resident path enclose the
    // RAMFC read in two full idle checks, preserving a zero CCSR once
    // observed. A failed check leaves INST and the allocation pinned.
    for pass in 0..=u8::from(resident) {
        parked(e, probe)?;
        if resident {
            empty.confirm(e, 3)?;
        }
        for lane in [0, 1] {
            slot::check_idle_samples(e, LIST, lane)?;
        }
        disabled = slot::verify_slot(
            e,
            chid,
            LIST,
            m.instance_address,
            if disabled == 0 {
                slot::SlotCheck::StillIdle
            } else {
                slot::SlotCheck::AfterPreempt
            },
            &mut probe.sample,
        )?;
        if resident && pass == 0 {
            command.ok_or(-116)?.0.evicted(e, probe)?;
        }
    }
    probe.step = Step::UnbindCcsr;
    slot::unbind_slot(e, chid, &mut probe.sample)?;
    probe.step = Step::VacantAfter;
    for lane in [0, 1] {
        slot::verify_vacant_slot(e, chid, LIST, lane, &mut probe.sample)?;
    }
    parked(e, probe)?;
    empty.confirm(e, 3)?;
    if let Some((cmd, _, _)) = command {
        cmd.retire_dma_translations(e, probe)?;
        shared_engines::Window::stop(e, probe)?;
        probe.step = Step::VacantAfter;
        parked(e, probe)?;
        empty.confirm(e, 3)?;
    }
    Ok(Switched {
        loaded,
        empty,
        events: first | (second << 1),
    })
}

#[derive(Debug)]
pub(crate) struct Observation {
    pub instance: u64,
    pub root: u64,
    pub ring: u64,
    pub group: u64,
    pub chid: u32,
    pub tsg: u32,
    lists: Switched,
    ccsr: [u32; 2],
    mask: u32,
}

impl Observation {
    // Successful completion includes the mandatory PCI drain at Withdrawn.
    pub(crate) fn words(&self, pci_drain: i32) -> [u32; 15] {
        [
            (self.instance >> 12) as u32,
            (self.root >> 12) as u32,
            (self.ring >> 12) as u32,
            (self.group >> 12) as u32,
            self.chid,
            self.tsg,
            self.lists.loaded.page,
            self.lists.loaded.entries,
            self.lists.empty.page,
            self.lists.empty.entries,
            self.ccsr[0],
            self.ccsr[1],
            self.mask,
            pci_drain as u32,
            self.lists.events,
        ]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Boundary {
    Entry,
    Prepared,
    Withdrawn,
    Cleared,
}

/// The PCI operation guard stays held across all four observations.
/// Require the owner's drain at Withdrawn, before reclaiming anything.
/// Any failure retains the whole claim.
#[inline(never)]
pub(crate) fn cycle(
    e: &mut LiveEngine,
    b: &Buffers,
    floor: u64,
    saved: (u32, u32),
    probe: &mut Probe,
    mut verify: impl FnMut(&LiveEngine, Boundary) -> Result<(), i32>,
) -> Result<Observation, i32> {
    // Keep ownership and drop of the complete RM table in their own
    // stack frame. Only this call can borrow it and no handle escapes.
    if e.gp104_private_execute || e.gp104_globals != [(0, 0, 0); 3] {
        return Err(-116);
    }
    let mut table = Channels::new_in();
    // The exclusive engine borrow covers every mapping and its rollback.
    // The suspended-list profile and all later clients keep their own policy.
    e.gp104_private_execute = probe.execute;
    let result = with_table(e, &mut table, b, floor, saved, probe, &mut verify);
    // Withdraw visibility even when the owner must retain the buffers
    // in quarantine. No allocation is returned by clearing this metadata.
    e.gp104_globals = [(0, 0, 0); 3];
    e.gp104_private_execute = false;
    result
}

#[inline(never)]
fn with_table(
    e: &mut LiveEngine,
    t: &mut Channels,
    b: &Buffers,
    floor: u64,
    saved: (u32, u32),
    probe: &mut Probe,
    verify: &mut impl FnMut(&LiveEngine, Boundary) -> Result<(), i32>,
) -> Result<Observation, i32> {
    probe.step = Step::Allocator;
    let control_floor = e.vram_floor;
    let start = b.globals[2].1.start;
    if e.gr_ctx_vram != b.globals[0].1.end
        || e.vram_cursor != control_floor
        || floor >= control_floor
        || e.rm_default_pdb != 0
        || e.num_channels != 4096
        || !e.tsg_gr_ctxs.is_empty()
        || !e.free_blocks.is_empty()
        || !e.free_pt_4k.is_empty()
        || !e.free_pt_8k.is_empty()
        || !e.owned_pt_4k.is_empty()
        || !e.unresolved_pt_detaches.is_empty()
        || !e.method_bufs.is_empty()
        || !e.raw_method_bufs.is_empty()
        || e.runlist_flip[0] != 0
        || start <= floor
        || b.group.1.start <= floor
        || e.gr_ctx_sizes[0].size != 0xeb100
    {
        return Err(-116);
    }
    probe.step = Step::CheckEntry;
    e.check_gp104_control(e.pci)?;
    verify(e, Boundary::Entry)?;
    if probe.execute {
        probe.step = Step::ExecConfig;
        probe.fifo.check_config(e)?;
    }
    probe.step = Step::Parked;
    parked(e, probe)?;
    probe.step = Step::Routes;
    slot::check_parked_routes(e)?;
    // No writes below the internal floor. MAIN and globals are already
    // occupied by the saved FECS image and will be erased by its owner.
    // The owner has just matched SavedGr to the live claim. Use those
    // exact addresses for the whole TSG lifetime, including withdrawal.
    e.gp104_globals = b
        .saved_global_mappings(e.gr_ctx_vram, e.gr_ctx_sizes[0].size, floor)
        .ok_or(-116)?;
    e.vram_floor = floor;
    e.vram_cursor = start;
    let handles = Handles::new();
    probe.step = Step::Group;
    create_group(e, t, b, &handles).map_err(|st| probe.stale(st))?;
    probe.step = Step::Ring;
    let ring = e.alloc_vram(RING_BYTES, PAGE).ok_or(-28)?;
    clear(e, ring, b.group.1.start, None)?;
    probe.step = Step::Mapping;
    map_channel(e, t, b, ring, RING_BYTES, &handles, probe).map_err(|st| probe.stale(st))?;
    probe.step = Step::CheckPrepared;
    verify(e, Boundary::Prepared)?;
    probe.step = Step::ImageBefore;
    let member = verify_image(e, t, b, ring, saved, false, probe)?;
    let root = e.rm_default_pdb;
    let command = if probe.execute {
        let cmd = execute::Command::prepare(e, t, member, ring, probe)?;
        if e.rm_default_pdb != root || !b.verify_private(&view(e, t), ring, saved) {
            return Err(-116);
        }
        Some(cmd)
    } else {
        None
    };
    let cursor = e.vram_cursor;
    let lists = publish_parked(
        e,
        command.as_ref().map(|cmd| (cmd, &*t, ring)),
        member,
        probe,
    )?;
    probe.step = Step::RoutesAfter;
    slot::check_parked_routes(e)?;
    probe.step = Step::CheckAndDrain;
    if probe.userd.resident.token != 0 {
        let cmd = command.as_ref().ok_or(-116)?;
        probe.target.observe(
            e,
            cmd.start,
            cmd.pages,
            pfifo_probe::TargetPoint::BeforeDrain,
        )?;
    }
    verify(e, Boundary::Withdrawn)?;
    if let Some(cmd) = &command {
        cmd.finish(e, t, ring, probe)?;
    }
    probe.step = Step::ImageAfter;
    verify_image(e, t, b, ring, saved, command.is_some(), probe)?;
    probe.step = Step::CheckWithdrawal;
    parked(e, probe)?;
    lists.empty.confirm(e, 4)?;
    let chid = u32::from(member.channel);
    let status = legacy_fifo::ccsr_status_reg(chid);
    let ccsr = [
        e.read_pri_register(status - 4).ok_or(-5)?,
        e.read_pri_register(status).ok_or(-5)?,
    ];
    let mask = e.read_pri_register(SCHED_DISABLE_REG as u32).ok_or(-5)?;
    if ccsr != [0; 2] || mask != 0x7f {
        probe.sample = Some(if ccsr[0] != 0 {
            (status - 4, ccsr[0])
        } else if ccsr[1] != 0 {
            (status, ccsr[1])
        } else {
            (SCHED_DISABLE_REG as u32, mask)
        });
        return Err(-116);
    }
    let obs = Observation {
        instance: member.instance_address,
        root,
        ring,
        group: b.group.1.start,
        chid,
        tsg: u32::from(member.tsg),
        lists,
        ccsr,
        mask,
    };
    if e.rm_default_pdb != root || e.vram_cursor != cursor || e.vram_floor != floor {
        return Err(-116);
    }
    // After the empty flip, the owner has checked both PBDMAs, the
    // detached slot, PCI drain and all seven lists. Erase the two old
    // entries before reclaiming the instance they used to point at.
    probe.step = Step::EraseList;
    let (_, base, _) = e.runlist_buffer(0).map_err(|st| probe.stale(st))?;
    e.pramin_zero_pascal_checked(base, 16)?;
    e.flush_bus_checked().map_err(|_| -5)?;
    for off in [0, 4, 8, 12] {
        if e.pramin_read32_checked(base + off) != Some(0) {
            return Err(-116);
        }
    }
    probe.step = Step::EraseTables;
    clear(e, cursor, start, Some(root))?;
    probe.step = Step::CheckFinal;
    parked(e, probe)?;
    verify(e, Boundary::Cleared)?;
    obs.lists.empty.confirm(e, 4)?;
    if let Some(cmd) = &command {
        cmd.retire_dma(e)?;
    }
    // Both flips have completed, the private slot is vacant and every
    // TSG and translation belongs to this single never-exported table.
    probe.step = Step::AllocatorFinal;
    e.tracked_channels.pop();
    e.tracked_tsgs.pop();
    e.used_runlists &= !1;
    e.rm_default_pdb = 0;
    e.clear_runtime_vecs_preserving_unconfirmed(true, true, true);
    e.vram_floor = control_floor;
    e.vram_cursor = control_floor;
    e.check_gp104_control(e.pci)?;
    Ok(obs)
}

// The shared-engine controls and their saved values have to outlive
// schedule(). Keep the probe on the engine owner's heap across calls.
#[inline(never)]
pub(super) fn client_engines(e: &LiveEngine, probe: &mut Probe, start: bool) -> Result<(), i32> {
    if e.gp104_source.is_none() || e.gp104_private_execute {
        return Err(-116);
    }
    if start {
        probe.execute = true;
        shared_engines::Window::start(e, probe)?;
        probe.engines.before(e)
    } else {
        if !probe.engines.poll(e, false)? {
            return Err(-116);
        }
        probe.engines.after(e)?;
        shared_engines::Window::stop(e, probe)
    }
}

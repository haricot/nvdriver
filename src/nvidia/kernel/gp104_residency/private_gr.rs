// SPDX-License-Identifier: MIT
//! Private RM table for one Pascal graphics TSG and a single, empty GPFIFO.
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
        gp104_compute::Buffers,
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

pub(super) const CLIENT: u32 = 1;
pub(super) const TSG: u32 = 2;
pub(super) const CHANNEL: u32 = 3;
pub(super) const COMPUTE: u32 = 4;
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
) -> Result<(), NvStatus> {
    for &(va, span) in buffers
        .globals
        .iter()
        .chain(core::iter::once(&buffers.group))
    {
        rm_ok(e.map_rm_default_vram(va, span.start, span.end - span.start, 0))?;
    }
    rm_ok(e.map_rm_default_vram(FIFO_VA, fifo, bytes, 0))?;
    alloc_channel(e, table, &|a, b| handles.alloc(a, b))?;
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

// No input, output, QMD or pushbuffer. Unlike the CUDA fixture, this path
// allocates even the ring inside the descending heap, above the 64 KiB guard.
const RING_BYTES: u64 = pascal::ENTRIES as u64 * 8;
const LIST: u8 = 0;

/// No scheduling grant. Under this contract the entire FIFO stays parked.
/// Each BAR0 transaction is also checked by the current PCI task owner.
fn parked(e: &LiveEngine) -> Result<(), i32> {
    if e.read_pri_register(SCHED_DISABLE_REG as u32) != Some(0x7f)
        || e.read_pri_register(gr::PMC_ENABLE) != Some(PMC_OFF | SEC2_RESET_BIT | GR_RESET_BIT)
        || e.read_pri_register(gr::GR_STATUS) != Some(0)
        || !e
            .read_pri_register(gr::GR_ACTIVITY_PENDING)
            .is_some_and(|v| v & 1 == 0)
        || !e
            .read_pri_register(gr::GR_CUR_CTX)
            .is_some_and(gr::context_retired)
        || e.read_pri_register(0x2100) != Some(0)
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
fn verify_image(
    e: &LiveEngine,
    t: &Channels,
    b: &Buffers,
    ring: u64,
    saved: (u32, u32),
) -> Result<RunlistChannel, i32> {
    let c = t.channel(CLIENT, CHANNEL).ok_or(-116)?;
    let g = t.group(CLIENT, TSG).ok_or(-116)?;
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
        || c.instance.address != e.vram_cursor
        || c.instance.aperture != Aperture::Video
        || t.member_count(CLIENT, TSG) != 1
        || c.gpfifo != FIFO_VA
        || c.entries != pascal::ENTRIES
        || c.gpu != e.gpu_id
        || g.gpu != e.gpu_id
    {
        return Err(-116);
    }
    let instance = c.instance.address;
    let [lo, hi] = fifo::userd_words(c.userd, c.userd_aperture).map_err(|_| -22)?;
    if !b.verify_private(&view(e, t), ring, saved) {
        return Err(-116);
    }
    let slots = nv_rs_core::rmapi::channel_image::gp104_ramfc_slots(
        FIFO_VA,
        pascal::ENTRIES.trailing_zeros(),
        c.id,
        false,
        false,
    );
    for off in (0..nv_rs_core::rmapi::channel_image::RAMFC_BYTES).step_by(4) {
        let expected = match off {
            8 => lo,
            12 => hi,
            _ => slots.iter().find(|(k, _)| *k == off).map_or(0, |v| v.1),
        };
        if e.pramin_read32_checked(instance + u64::from(off)) != Some(expected) {
            return Err(-116);
        }
    }
    for off in (0..fifo::USERD_BYTES).step_by(4) {
        if e.pramin_read32_checked(c.userd + off as u64) != Some(0) {
            return Err(-116);
        }
    }
    for p in (ring..ring + RING_BYTES).step_by(4) {
        if e.pramin_read32_checked(p) != Some(0) {
            return Err(-116);
        }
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

#[inline(never)]
fn verify_list(e: &LiveEngine, member: RunlistChannel, base: u64) -> Result<(), i32> {
    let chid = u32::from(member.channel);
    let tsg = u32::from(member.tsg);
    let header = legacy_fifo::encode_pascal_runlist_tsg(
        tsg,
        1,
        member.timeslice_scale,
        member.timeslice_timeout,
    )
    .ok_or(-22)?;
    let raw = fifo::single_channel_runlist(member).map_err(|_| -22)?;
    let entry =
        legacy_fifo::encode_pascal_runlist_channel([raw[4], raw[5], raw[6], raw[7]]).ok_or(-22)?;
    if e.runlist_entries != 2
        || e.used_runlists != 1
        || e.runlist_flip[0] != 1
        || e.tracked_channels.as_slice() != [chid]
        || e.tracked_tsgs.len() != 1
        || e.tsg_runlist_of(tsg) != Some(LIST)
    {
        return Err(-116);
    }
    for (i, w) in header.iter().chain(&entry).enumerate() {
        if e.pramin_read32_checked(base + 4 * i as u64) != Some(*w) {
            return Err(-116);
        }
    }
    parked(e)?;
    slot::verify_slot(e, chid, LIST, member.instance_address)
}

/// Use the checked private PFIFO primitives. The generic channel_free can
/// enter shared GR recovery after a timeout, forbidden under this owner.
/// No public RM table, user mappings, runnable group or kick is involved.
#[inline(never)]
fn publish_parked(e: &mut LiveEngine, m: RunlistChannel) -> Result<(), i32> {
    let chid = u32::from(m.channel);
    let tsg = u32::from(m.tsg);
    let (idx, base, _) = e.runlist_buffer(0).map_err(|_| -116)?;
    if idx != 0 || !e.tracked_tsgs.reserve_one() {
        return Err(-116);
    }
    parked(e)?;
    // GR uses list/tag 0 and PBDMA 0 and 1 on this validated PTOP.
    for lane in [0, 1] {
        slot::verify_vacant_slot(e, chid, LIST, lane)?;
    }
    e.tracked_channels.push(chid).ok_or(-12)?;
    slot::bind_slot(e, chid, LIST, m.instance_address)?;
    slot::verify_slot(e, chid, LIST, m.instance_address)?;
    parked(e)?;
    slot::submit_slot(e, 0, Some(m))?;
    verify_list(e, m, base)?;
    slot::checked(e.uvm_disable_preempt_ce_channel(tsg, chid))?;
    parked(e)?;
    slot::verify_slot(e, chid, LIST, m.instance_address)?;
    slot::submit_slot(e, 0, None)?;
    if e.runlist_flip[0] != 0 || e.runlist_entries != 0 || e.used_runlists != 1 {
        return Err(-116);
    }
    parked(e)?;
    slot::unbind_slot(e, chid)?;
    for lane in [0, 1] {
        slot::verify_vacant_slot(e, chid, LIST, lane)?;
    }
    parked(e)
}

#[derive(Debug)]
pub(crate) struct Observation {
    pub instance: u64,
    pub root: u64,
    pub ring: u64,
    pub group: u64,
    pub chid: u32,
    pub tsg: u32,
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
    mut verify: impl FnMut(&LiveEngine, Boundary) -> Result<(), i32>,
) -> Result<Observation, i32> {
    // Keep ownership and drop of the complete RM table in their own
    // stack frame. Only this call can borrow it and no handle escapes.
    let mut table = Channels::new_in();
    with_table(e, &mut table, b, floor, saved, &mut verify)
}

#[inline(never)]
fn with_table(
    e: &mut LiveEngine,
    t: &mut Channels,
    b: &Buffers,
    floor: u64,
    saved: (u32, u32),
    verify: &mut impl FnMut(&LiveEngine, Boundary) -> Result<(), i32>,
) -> Result<Observation, i32> {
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
    e.check_gp104_control(e.pci)?;
    verify(e, Boundary::Entry)?;
    parked(e)?;
    slot::check_parked_routes(e)?;
    // No writes below the internal floor. MAIN and globals are already
    // occupied by the saved FECS image and will be erased by its owner.
    e.vram_floor = floor;
    e.vram_cursor = start;
    let handles = Handles::new();
    create_group(e, t, b, &handles).map_err(|_| -116)?;
    let ring = e.alloc_vram(RING_BYTES, PAGE).ok_or(-28)?;
    clear(e, ring, b.group.1.start, None)?;
    map_channel(e, t, b, ring, RING_BYTES, &handles).map_err(|_| -116)?;
    verify(e, Boundary::Prepared)?;
    let member = verify_image(e, t, b, ring, saved)?;
    let root = e.rm_default_pdb;
    let obs = Observation {
        instance: member.instance_address,
        root,
        ring,
        group: b.group.1.start,
        chid: u32::from(member.channel),
        tsg: u32::from(member.tsg),
    };
    publish_parked(e, member)?;
    slot::check_parked_routes(e)?;
    verify(e, Boundary::Withdrawn)?;
    verify_image(e, t, b, ring, saved)?;
    if e.rm_default_pdb != root || e.vram_cursor != obs.instance || e.vram_floor != floor {
        return Err(-116);
    }
    // After the empty flip, the owner has checked both PBDMAs, the
    // detached slot, PCI drain and all seven lists. Erase the two old
    // entries before reclaiming the instance they used to point at.
    let (_, base, _) = e.runlist_buffer(0).map_err(|_| -116)?;
    e.pramin_zero_pascal_checked(base, 16)?;
    e.flush_bus_checked().map_err(|_| -5)?;
    for off in [0, 4, 8, 12] {
        if e.pramin_read32_checked(base + off) != Some(0) {
            return Err(-116);
        }
    }
    clear(e, obs.instance, start, Some(root))?;
    parked(e)?;
    verify(e, Boundary::Cleared)?;
    // Both flips have completed, the private slot is vacant and every
    // TSG and translation belongs to this single never-exported table.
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

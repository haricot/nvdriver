//! CPU preparation for a privately owned Max-Q scheduler. No probe entry,
//! scheduling writes, firmware transfer or reuse of a diagnostic transcript.
use super::*;
use nv_rs_core::{
    fifo::{init, load},
    gpu::{
        gp104_fifo_observe, gp104_nvdec_ownership::TopologyScratch,
        gp10x_secure_transport::residency::pmu::fifo::FifoClaim,
        nvdec_hs_run::gp104::RangeRegisters, timeout::GpuId,
    },
    mmu::{engine_cache::EngineCache, engine_discovery::Topology, vram::Range},
};

/// Private, caller-owned scratch for one generation. Initialize in place in
/// zeroed device storage, never by constructing an engine cache on the stack.
/// All fields admit zero, as specified by EngineCache and Topology::EMPTY.
pub(crate) struct Storage {
    pub(super) cache: EngineCache<10>,
    pub(super) scratch: TopologyScratch,
    pub(super) topology: Topology,
    spans: [[Range; 2]; 7],
    pub(super) compute: core::mem::MaybeUninit<nv_rs_core::gpu::gp104_compute::DeviceState>,
}

#[must_use = "retain through firmware and FIFO retirement"]
pub(crate) struct Scheduler<'a> {
    gpu: GpuLease,
    claim: FifoClaim<'a>,
}

fn read_range(io: &mut GpuRegisters) -> Result<RangeRegisters, i32> {
    RangeRegisters::read(|reg| supervisor::read(io, reg).map_err(|_| -5))
}

// +ca8 supplies bounds, not a physical allocation or a WPR/VPR enable bit.
// Require a separate explicit exclusion even if a different heap would fit.
pub(super) fn check_fwsec_range(
    snapshot: &ReservationSnapshot<'_>,
    start: u64,
    last: u64,
) -> Result<(), i32> {
    if !snapshot
        .inventory
        .other
        .is_some_and(|ranges| ranges.iter().any(|r| r.start <= start && last < r.end))
    {
        return Err(-16);
    }
    Ok(())
}

pub(super) enum State {
    Enabled,
    Parked { fwsec: [u32; 2] },
}

#[inline(never)]
pub(super) fn observe_scheduler(
    io: &mut GpuRegisters,
    scratch: &mut TopologyScratch,
    snapshot: &ReservationSnapshot<'_>,
    state: State,
) -> Result<init::Capacity, i32> {
    let before = read_range(io)?;
    if let State::Parked { fwsec } = state {
        if before.raw() != (fwsec[0], Some(fwsec[1])) {
            return Err(-116);
        }
    }
    let range = before.decode();
    if range.valid {
        check_fwsec_range(snapshot, range.start, range.end)?;
    }
    let capacity = init::read_capacity(io, None).map_err(|_| -5)?;
    if capacity.channels != 4096 {
        return Err(-116);
    }
    let read = |r| RegisterIo::read32(io, r).map_err(|_| -5);
    match state {
        State::Enabled => gp104_fifo_observe::check_enabled(scratch, read)?,
        State::Parked { .. } => gp104_fifo_observe::check_parked(scratch, read)?,
    }
    if init::read_capacity(io, None).map_err(|_| -5)? != capacity || read_range(io)? != before {
        return Err(-116);
    }
    scanout::check_bases(io).map_err(|_| -116)?;
    Ok(capacity)
}

pub(super) fn record_topology(topology: &mut Topology, scratch: &TopologyScratch) {
    topology.pbdma_count = 4;
    topology.runlist_masks = scratch.masks;
    for (dst, word) in topology.device_words.iter_mut().zip(&scratch.words) {
        *dst = core::hint::black_box(*word);
    }
}

pub(super) fn publish_scheduler<'a>(
    cache: &'a mut EngineCache<10>,
    token: nv_rs_core::mmu::engine_cache::Owner,
    topology: &Topology,
) -> Result<nv_rs_core::mmu::engine_cache::Published<'a>, i32> {
    cache.construct_gp104(token, topology).map_err(|_| -71)?;
    cache.published(token).map_err(|_| -71)
}

#[inline(never)]
fn capture<'a>(
    io: &mut GpuRegisters,
    cache: &'a mut EngineCache<10>,
    scratch: &mut TopologyScratch,
    topology: &mut Topology,
    snapshot: &ReservationSnapshot<'_>,
) -> Result<(nv_rs_core::mmu::engine_cache::Published<'a>, init::Capacity), i32> {
    let capacity = observe_scheduler(io, scratch, snapshot, State::Enabled)?;
    record_topology(topology, scratch);
    let token = cache.adopt(GpuId(snapshot.id.gpu_id)).map_err(|_| -16)?;
    Ok((publish_scheduler(cache, token, topology)?, capacity))
}

impl<'a> Scheduler<'a> {
    /// # Safety
    /// Requires the same external physical grant, power and serialization
    /// as Reservation::acquire, plus independent ownership of an empty FIFO.
    /// The caller provides a fresh cache for this generation and retains
    /// the exclusion on all failures after the first scheduler operation.
    pub(crate) unsafe fn acquire(
        lease: &GpuLease,
        guard: &mut LockedGpuRegisters,
        owner: OwnershipReport,
        snapshot: ReservationSnapshot<'_>,
        protections: ProtectionEvidence<'_>,
        request: GeometryRequest,
        storage: &'a mut Storage,
    ) -> Result<Self, i32> {
        if lease.device()? != 0x1be0 {
            return Err(-19);
        }
        let heap = checked_inventory(lease, guard, owner, snapshot, protections, request)?;
        let gpu = lease.try_clone()?;
        let (slot, io) = guard.gp104_residency_io();
        let (published, capacity) = capture(
            io,
            &mut storage.cache,
            &mut storage.scratch,
            &mut storage.topology,
            &snapshot,
        )?;
        let claim = slot
            .reserve_pmu_fifo_capture(heap, owner.id, &published, capacity, &mut storage.spans)
            .map_err(reservation_errno)?;
        Ok(Self { gpu, claim })
    }

    pub(crate) fn spans(&self) -> &[Range] {
        self.claim.spans()
    }

    pub(crate) fn records(&self) -> &'a [nv_rs_core::mmu::engine_discovery::EngineRecord] {
        self.claim.records()
    }

    fn check(&self, guard: &LockedGpuRegisters) -> Result<(), Error> {
        if !guard.matches_gpu(&self.gpu) || self.gpu.identity().is_err() {
            return Err(Error::Foreign);
        }
        if guard.gp10x_recovery_required() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    pub(crate) fn cancel(&mut self, guard: &mut LockedGpuRegisters) -> Result<(), Error> {
        self.check(guard)?;
        guard
            .gp104_residency_io()
            .0
            .cancel_pmu_fifo(&mut self.claim)
    }

    /// # Safety
    /// Services and the initialized buffer owners belong to this exact
    /// register guard. Keep power and the scheduler locks across the call.
    pub(crate) unsafe fn stop(
        &mut self,
        guard: &mut LockedGpuRegisters,
        services: &mut impl load::Services,
        inputs: &load::Inputs<'_>,
        state: &mut load::State<'_>,
        scratch: &mut TopologyScratch,
    ) -> Result<(), load::gp104::Error> {
        self.check(guard).map_err(|_| load::gp104::Error::Owner)?;
        self.claim.stop(
            guard.gp104_residency_io().0,
            services,
            inputs,
            state,
            scratch,
        )
    }

    /// Only for CPU composition. A fresh observation alone cannot replace
    /// successful completion of the owned scheduler transaction.
    pub(crate) fn pmu(
        &self,
        guard: &mut LockedGpuRegisters,
    ) -> Result<&nv_rs_core::gpu::gp10x_secure_transport::residency::pmu::PmuClaim, i32> {
        self.check(guard).map_err(reservation_errno)?;
        let pmu = self.claim.pmu().ok_or(-16)?;
        if guard.gp104_posted_capacity()? != pmu.layout().graphics.capacity() {
            return Err(-116);
        }
        check_maxq_engines(guard.gp104_residency_io().1)?;
        Ok(pmu)
    }

    /// # Safety
    /// Independent quiescence of both owners and release of WPR are required.
    pub(crate) unsafe fn retire(&mut self, guard: &mut LockedGpuRegisters) -> Result<(), Error> {
        self.check(guard)?;
        let (slot, io) = guard.gp104_residency_io();
        slot.retire_pmu_fifo_after_quiescence(&mut self.claim, &mut Checked(io))
    }
}

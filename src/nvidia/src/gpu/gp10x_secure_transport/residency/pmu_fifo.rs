//! Joint CPU reservation for the GP104 five-client image and the scheduler.
//! The PF owner supplies an exclusive grant. No inherited list or buffer
//! becomes ours through this calculation or through a scheduling mask.
use super::{plan, Error, PmuClaim, Residency};
use crate::{
    fifo::{
        init,
        load::{
            self,
            gp104::{self, Stop},
        },
    },
    gpu::gp104_nvdec_ownership::TopologyScratch,
    mmu::{
        engine_cache::Published,
        engine_discovery::EngineRecord,
        gp10x_reservations::{maxq, CaptureId},
        placement::InternalHeap,
        vram::Range,
    },
    rmapi::gp10x_layout::Projection,
};

#[must_use = "retain both owners through quiescence, including a failed stop"]
pub struct FifoClaim<'a> {
    pmu: PmuClaim,
    stop: Stop<'a>,
    parked: bool,
}

impl Residency {
    /// Local allocation policy. Keep the existing PMU placement, then use
    /// the first-engine order of the GP104 runlist owner constructor below
    /// it. Commit the entire tail, padding included, in one slot mutation.
    pub fn reserve_pmu_fifo_capture<'a>(
        &mut self,
        heap: Projection,
        capture: CaptureId,
        cache: &Published<'a>,
        capacity: init::Capacity,
        spans: &'a mut [[Range; 2]; 7],
    ) -> Result<FifoClaim<'a>, Error> {
        self.check_generation(capture.generation)?;
        if cache.owner().gpu().0 != capture.gpu_id {
            return Err(Error::Foreign);
        }
        if heap.capacity().addressable_bytes() != maxq::TOP
            || heap.user_region().base < maxq::WORK.end
            || init::capacity(4096, None) != Ok(capacity)
        {
            return Err(Error::Geometry);
        }
        let (request, mut layout) = plan(heap)?;
        let area = layout.graphics.internal();
        let mut free = InternalHeap::new(area.start, area.end).map_err(|_| Error::Geometry)?;
        let stop = Stop::reserve(cache, capacity, &mut free, spans).map_err(|_| Error::Geometry)?;
        let start = stop
            .spans()
            .iter()
            .map(|r| r.start)
            .min()
            .ok_or(Error::Geometry)?;
        // layout.excluded still describes the PMU allocation alone. The
        // returned graphics heap must also exclude all fourteen buffers.
        layout.graphics = layout.graphics.below(start).ok_or(Error::Geometry)?;
        let id = self.reserve_span(Range {
            start,
            end: layout.excluded.end,
        })?;
        self.last_generation = capture.generation.get();
        Ok(FifoClaim {
            pmu: PmuClaim {
                id,
                layout,
                request,
            },
            stop,
            parked: false,
        })
    }

    pub fn cancel_pmu_fifo(&mut self, claim: &mut FifoClaim<'_>) -> Result<(), Error> {
        if claim.stop.attempted() {
            return Err(Error::Busy);
        }
        self.cancel_pmu(&mut claim.pmu)
    }

    /// The caller must independently verify retirement of both firmware
    /// and scheduler references, even after a partial stop.
    pub fn retire_pmu_fifo_after_quiescence(
        &mut self,
        claim: &mut FifoClaim<'_>,
        io: &mut impl crate::mmu::pramin::Registers,
    ) -> Result<(), Error> {
        self.retire_pmu_after_quiescence(&mut claim.pmu, io)
    }
}

impl<'a> FifoClaim<'a> {
    pub fn records(&self) -> &'a [EngineRecord] {
        self.stop.records()
    }

    pub fn spans(&self) -> &[Range] {
        self.stop.spans()
    }

    /// Same engine lock, power, owned empty buffers and service contract
    /// as Stop::run. Never accept a reversible observation as a stop.
    pub fn stop(
        &mut self,
        slot: &Residency,
        services: &mut impl load::Services,
        inputs: &load::Inputs<'_>,
        state: &mut load::State<'_>,
        scratch: &mut TopologyScratch,
    ) -> Result<(), gp104::Error> {
        if !slot.active.as_ref().is_some_and(|a| a.id == self.pmu.id) {
            return Err(gp104::Error::Owner);
        }
        self.stop.run(services, inputs, state, scratch)?;
        self.parked = true;
        Ok(())
    }

    /// The powered owner must revalidate the parked state before transfer.
    pub fn pmu(&self) -> Option<&PmuClaim> {
        (self.parked && self.pmu.id != 0).then_some(&self.pmu)
    }
}

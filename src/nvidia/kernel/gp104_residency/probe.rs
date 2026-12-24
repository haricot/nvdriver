// SPDX-License-Identifier: MIT
//! Synchronous, private PCI probe. A transfer is scoped to the surrendering
//! allocator and scheduler. No file, module parameter or diagnostic receipt
//! can create a handover. This path does not start DMA or publish an RM node.
use super::{physical::Physical, *};
use core::ffi::c_void;
use nv_rs_core::{
    gpu::{gp104_compute::Grants, gp104_nvdec_ownership::Origin},
    mmu::vram::Range,
};

pub(crate) type RetainedGpu<'a, 'b> = Retained<'a, Provider<'b, Physical>>;

/// Offline consumer only. The native engine exposes its allocations but
/// never accepts a modeled plan as evidence for runtime activation.
#[cfg(any(test, feature = "codegen_audit"))]
#[inline(never)]
pub(crate) fn bind_gp104_memory(
    engine: &mut crate::rmapi_engine::LiveEngine,
    held: &mut RetainedGpu<'_, '_>,
    plan: &nv_rs_core::gpu::gp10x_activation::Plan,
) -> Result<(), NvStatus> {
    use nv_rs_core::rmapi::status;
    held.check_engine_binding(plan, |owner| {
        engine.gpu_id == plan.binding().id.gpu_id && owner.lease.matches_pci(engine.pci)
    })
    .map_err(|_| status::INVALID_STATE)?;
    let (actual, channels) = engine.gp104_memory()?;
    held.bind_runtime_memory(plan, actual, channels)
        .map_err(|_| status::INVALID_STATE)?;
    if !held.fifo_matches(&engine.runlist_bufs) {
        return Err(status::INVALID_STATE);
    }
    Ok(())
}

type Authorize = unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32;
type Transfer = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> i32;

unsafe extern "C" {
    fn nv_rs_pci_gp104_compute_probe(
        pdev: *mut c_void,
        ctx: *mut c_void,
        authorize: Authorize,
        transfer: Transfer,
    ) -> i32;
}

/// Kept by the allocator across PCI registrations, independent of the
/// ephemeral KernelGpu and its new residency slot. A failed transfer must
/// not become reusable just because the PCI callback returned.
pub(crate) struct Ledger {
    last: u64,
    pub(super) quarantined: bool,
    pin: Option<ManuallyDrop<(GpuLease, Physical)>>,
}

impl Ledger {
    pub(super) fn consume(&mut self, generation: u64) -> Result<(), i32> {
        if self.quarantined() {
            return Err(-16);
        }
        if generation <= self.last {
            return Err(-116);
        }
        self.last = generation;
        Ok(())
    }

    pub(crate) const fn new() -> Self {
        Self {
            last: 0,
            quarantined: false,
            pin: None,
        }
    }

    pub(crate) fn quarantined(&self) -> bool {
        self.quarantined
    }
}

/// Supplied under the previous owner's exclusion. Counts cover its live
/// clients and mappings, including exported and DMA mappings. The VRAM
/// range is the actual offer, independent of our computed projection.
pub(crate) struct Handover<'a, 'b> {
    pub pdev: *mut c_void,
    pub clients: Observation<u32>,
    pub mappings: Observation<u32>,
    pub grants: &'a Grants,
    pub range: Range,
    pub scheduler: &'a mut fifo::Storage,
    pub inventory: &'a mut Inventory<'b>,
}

#[derive(PartialEq, Eq)]
enum Stage {
    New,
    Authorized,
    Entered,
    Returned,
    Refused,
}

struct Scope<'a, 'b, 'c, F> {
    ledger: &'a mut Ledger,
    offer: Handover<'b, 'c>,
    stage: Stage,
    operation: Option<F>,
    result: Result<(), i32>,
}

impl<F> Scope<'_, '_, '_, F> {
    #[inline(never)]
    fn authorize(&mut self, pdev: *mut c_void) -> Result<(), i32> {
        if self.stage != Stage::New || self.offer.pdev != pdev {
            return Err(-116);
        }
        let input = &mut *self.offer.inventory;
        let id = input.owner.id;
        let empty = Observation::Supplied {
            id,
            origin: Origin::OwnerAssertion,
            value: 0,
        };
        if self.offer.clients != empty || self.offer.mappings != empty {
            return Err(-16);
        }
        if id.gpu_id != inventory::target_gpu() || !self.offer.grants.covers(id) {
            return Err(-116);
        }
        if self.offer.scheduler.cache.state() != nv_rs_core::mmu::engine_cache::State::Empty {
            return Err(-16);
        }
        if input.stage_regions()?.grant_range() != self.offer.range {
            return Err(-116);
        }
        // Never nest the RM node mutex under the GPU operation mutex.
        // This probe cannot publish new clients between here and removal.
        inventory::check_local_vacancy()?;
        self.stage = Stage::Authorized;
        Ok(())
    }
}

unsafe extern "C" fn authorize<F>(ctx: *mut c_void, pdev: *mut c_void) -> i32 {
    // SAFETY: run passes one exclusive, synchronous context to both calls.
    let scope = unsafe { &mut *ctx.cast::<Scope<'_, '_, '_, F>>() };
    match scope.authorize(pdev) {
        Ok(()) => 0,
        Err(rc) => {
            scope.stage = Stage::Refused;
            rc
        }
    }
}

unsafe extern "C" fn transfer<F>(
    ctx: *mut c_void,
    pdev: *mut c_void,
    pci: *mut c_void,
    gpu: *mut c_void,
) -> i32
where
    F: FnOnce(&mut RetainedGpu<'_, '_>) -> Result<(), i32>,
{
    // SAFETY: Linux holds the registration reference and does not recurse,
    // retain the context, or remove the GPU until this function returns.
    let scope = unsafe { &mut *ctx.cast::<Scope<'_, '_, '_, F>>() };
    if scope.stage != Stage::Authorized
        || scope.offer.pdev != pdev
        || pci.is_null()
        || gpu.is_null()
    {
        scope.stage = Stage::Refused;
        return -116;
    }
    scope.stage = Stage::Entered;
    // SAFETY: the freshly registered KernelGpu is pinned by the probe.
    let lease = match unsafe { GpuLease::acquire_pinned(gpu.cast()) } {
        Ok(lease) if lease.matches_pci(pci) => lease,
        Ok(_) => return -19,
        Err(rc) => return rc,
    };
    // SAFETY: dedicated, sleepable PCI probe with no registry or RM lock held.
    let mut guard = match unsafe { lease.lock_register_io() } {
        Ok(guard) => guard,
        Err(rc) => return rc,
    };
    let mut storage =
        match Storage::<Physical>::adopt(&lease, scope.offer.scheduler, &mut scope.ledger.pin) {
            Ok(storage) => storage,
            Err(rc) => return rc,
        };
    let Some(operation) = scope.operation.take() else {
        return -116;
    };
    // SAFETY: authorize checked the cession before open. The allocator
    // exclusion continues through removal. Rebuild and recheck the projection
    // under the operation lock before consuming the hardware ticket.
    let result = unsafe {
        storage.with_transfer(
            &mut guard,
            scope.offer.grants,
            scope.offer.inventory,
            |held| {
                scope.result = operation(held);
                Ok(())
            },
        )
    };
    if storage.held.is_some() {
        scope.ledger.quarantined = true;
        return result.err().unwrap_or(-16);
    }
    match result {
        Ok(()) => {
            scope.stage = Stage::Returned;
            0
        }
        Err(rc) => rc,
    }
}

/// # Safety
/// Called only by the surrendering owner inside a sleepable PCI probe for
/// this pdev. Maintain exclusive custody of the physical allocator, all
/// seven runlists and every producer across the callback and removal. The
/// records must be fresh, authoritative and complete. Keep one persistent
/// ledger for this board. On quarantine keep both region tables, scheduler
/// and exclusions permanently. No async users, firmware, DMA or recursive
/// locking in the operation. Explicitly retire even on a client error.
#[inline(never)]
pub(crate) unsafe fn run<F>(
    ledger: &mut Ledger,
    offer: Handover<'_, '_>,
    operation: F,
) -> Result<(), i32>
where
    F: FnOnce(&mut RetainedGpu<'_, '_>) -> Result<(), i32>,
{
    ledger.consume(offer.inventory.owner.id.generation.get())?;
    // SAFETY: this is the only invocation with the just-consumed generation.
    unsafe { run_consumed(ledger, offer, operation) }
}

/// # Safety
/// Same requirements as run. The sender has already consumed this attempt
/// before asking the Linux device core to enter the synchronous probe.
#[inline(never)]
pub(super) unsafe fn run_consumed<F>(
    ledger: &mut Ledger,
    offer: Handover<'_, '_>,
    operation: F,
) -> Result<(), i32>
where
    F: FnOnce(&mut RetainedGpu<'_, '_>) -> Result<(), i32>,
{
    if ledger.quarantined || ledger.last != offer.inventory.owner.id.generation.get() {
        return Err(-116);
    }
    let pdev = offer.pdev;
    if pdev.is_null() {
        return Err(-19);
    }
    let mut scope = Scope {
        ledger,
        offer,
        stage: Stage::New,
        operation: Some(operation),
        result: Err(-116),
    };
    let ctx = core::ptr::from_mut(&mut scope).cast();
    // SAFETY: both callbacks run serially on this task, at most once in
    // order, with this live context. All locks drop before Linux teardown.
    let rc = unsafe { nv_rs_pci_gp104_compute_probe(pdev, ctx, authorize::<F>, transfer::<F>) };
    if scope.stage != Stage::Returned || rc != 0 {
        // A missing callback or a contradictory teardown must never
        // translate into successful retirement.
        if rc >= 0 || matches!(scope.stage, Stage::Entered | Stage::Returned) {
            scope.ledger.quarantined = true;
        }
        return Err(if rc < 0 { rc } else { -116 });
    }
    scope.result
}

#[cfg(all(test, feature = "host"))]
impl Ledger {
    // The serial fixture destroys the simulated board, including pins.
    pub(super) fn destroy_mock_device(self) {
        assert!(self.quarantined());
        drop(ManuallyDrop::into_inner(self.pin.unwrap()));
    }
}

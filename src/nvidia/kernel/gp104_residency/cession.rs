// SPDX-License-Identifier: MIT
//! Synchronous entry from the cooperating allocator. PCI ownership alone
//! cannot describe the previous owner's clients or memory.
use super::{fifo, inventory, probe, regions, Inventory, Observation};
use core::{
    ffi::c_void,
    sync::atomic::{AtomicU64, Ordering},
};
use nv_rs_core::{
    gpu::gp104_compute::{owner_attested, Grants},
    mmu::{gp10x_reservations::CaptureId, vram::Range},
};

unsafe extern "C" {
    fn nv_rs_pci_gp104_attach(
        pdev: *mut c_void,
        ctx: *mut c_void,
        deliver: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut u32) -> i32,
    ) -> i32;
}

/// Counts from the previous owner after exclusion of all producers.
pub(crate) struct Departing<'a> {
    pub pdev: *mut c_void,
    pub generation: &'a AtomicU64,
    pub clients: Observation<u32>,
    pub bar1: Observation<u32>,
    pub userd: Observation<u32>,
    pub uvm: Observation<u32>,
    pub exports: Observation<u32>,
    pub dma: Observation<u32>,
    pub mappings: Observation<u32>,
    pub span: Observation<Range>,
    pub grants: &'a Grants,
}

impl Departing<'_> {
    pub(super) fn check(&self, id: CaptureId) -> Result<Range, i32> {
        if self.pdev.is_null() || id.gpu_id != inventory::target_gpu() {
            return Err(-19);
        }
        if self.generation.load(Ordering::Acquire) != id.generation.get() || !self.grants.covers(id)
        {
            return Err(-116);
        }
        for count in [
            &self.clients,
            &self.bar1,
            &self.userd,
            &self.uvm,
            &self.exports,
            &self.dma,
            &self.mappings,
        ] {
            if *owner_attested(id, count).map_err(|_| -116)? != 0 {
                return Err(-16);
            }
        }
        owner_attested(id, &self.span).copied().map_err(|_| -116)
    }
}

pub(crate) struct Loan<'a, 'b> {
    pub ledger: &'a mut probe::Ledger,
    pub sender: &'a Departing<'a>,
    pub records: &'a regions::Source<'b>,
    pub inventory: &'a mut Inventory<'b>,
    pub scheduler: &'a mut fifo::Storage,
}

pub(crate) type Client<'a> = dyn FnMut(&mut probe::RetainedGpu<'_, '_>) -> Result<(), i32> + 'a;

impl Loan<'_, '_> {
    /// Validate before touching PCI or the display, with the original
    /// allocator still pinned. Both consumers share the replay ledger.
    pub(super) fn preflight(&mut self) -> Result<(), i32> {
        let id = self.inventory.owner.id;
        self.ledger.consume(id.generation.get())?;
        let range = self.sender.check(id)?;
        self.records.collect(self.inventory)?;
        if self.inventory.check_regions()?.grant_range() != range {
            return Err(-116);
        }
        inventory::check_local_vacancy()
    }
}

struct Request<'a, 'b, 'c> {
    loan: &'a mut Loan<'b, 'c>,
    client: &'a mut Client<'a>,
    entered: bool,
    outcome: Option<i32>,
}

impl Request<'_, '_, '_> {
    #[inline(never)]
    fn receive(&mut self, pdev: *mut c_void) -> Result<(), i32> {
        let loan = &mut *self.loan;
        let sender = loan.sender;
        let id = loan.inventory.owner.id;
        if self.entered || self.outcome.is_some() {
            loan.ledger.quarantined = true;
            return Err(-116);
        }
        if pdev != sender.pdev {
            return Err(-116);
        }
        self.entered = true;
        let range = sender.check(id)?;
        loan.records.verify(loan.inventory)?;
        let offer = probe::Handover {
            pdev,
            clients: sender.clients,
            mappings: sender.mappings,
            grants: sender.grants,
            range,
            scheduler: loan.scheduler,
            inventory: loan.inventory,
        };
        // SAFETY: Linux holds the device lock on the delivering task.
        // No allocation or list can be handed back concurrently.
        let result = unsafe {
            probe::run_consumed(loan.ledger, offer, |held| {
                sender.check(id)?;
                (self.client)(held)
            })
        };
        if !loan.ledger.quarantined()
            && (sender.check(id).is_err() || loan.records.verify(loan.inventory).is_err())
        {
            loan.ledger.quarantined = true;
            return Err(-116);
        }
        result
    }
}

unsafe extern "C" fn deliver(ctx: *mut c_void, pdev: *mut c_void, quarantine: *mut u32) -> i32 {
    // SAFETY: the private dispatcher borrows the request and a separate
    // output word only until this call returns. No concurrent callback.
    let request = unsafe { &mut *ctx.cast::<Request<'_, '_, '_>>() };
    let rc = match request.receive(pdev) {
        Ok(()) => 0,
        Err(n) if n < 0 => n,
        Err(_) => -22,
    };
    request.outcome = Some(rc);
    unsafe { *quarantine = u32::from(request.loan.ledger.quarantined()) };
    rc
}

/// Kernel-private Rust entry. Never exported to other modules or userspace.
///
/// # Safety
/// Caller is the surrendering allocator and owns the pinned, unbound pdev,
/// the registered driver and exclusive custody of all producers through
/// return. Keep the same ledger across probes and all resources pinned on
/// quarantine. No device, GPU or node mutex held on entry. Only the owner
/// may supply live records. Keep the generation stable until retirement.
/// The operation is subject to probe::run's parked, no-DMA contract.
#[unsafe(no_mangle)]
#[inline(never)]
pub(crate) unsafe fn nv_rs_gp104_cede(
    loan: &mut Loan<'_, '_>,
    client: &mut Client<'_>,
) -> Result<(), i32> {
    loan.preflight()?;
    let pdev = loan.sender.pdev;
    let mut request = Request {
        loan,
        client,
        entered: false,
        outcome: None,
    };
    let context = core::ptr::from_mut(&mut request).cast();
    // SAFETY: synchronous, targeted device_driver_attach. The request
    // remains live here even if Linux declines to invoke the callback.
    let result = unsafe { nv_rs_pci_gp104_attach(pdev, context, deliver) };
    match (request.entered, request.outcome) {
        (true, Some(rc)) if rc == result => {
            if rc == 0 {
                Ok(())
            } else {
                Err(rc)
            }
        }
        (false, _) if result < 0 => Err(result),
        _ => {
            request.loan.ledger.quarantined = true;
            Err(-116)
        }
    }
}

// SPDX-License-Identifier: MIT
//! Live readback of an already promoted GP104 channel. Keep the reservation,
//! engine and channel table borrowed through the operation. Neither a saved
//! Golden image nor a nonzero context pointer can manufacture this borrow.

use super::{probe::RetainedGpu, GpuLease};
use crate::rmapi_engine::{pci_read32_checked, Gp104GrView};
use core::{cell::Cell, ffi::c_void};
use nv_rs_core::{
    gpu::{gp104_compute::GrReadback, gp10x_activation::Plan, gr_golden as gr},
    mmu::{engine_cache::Owner, gp10x_reservations::CaptureId},
    rmapi::slab::RmAlloc,
};

/// Attached to the physical ticket, independent of the client stack. After
/// entering the GR path, even an operation error or a dropped guard requires
/// a fresh unload observation before the allocator can return its grant.
#[derive(Default)]
pub(super) struct Retirement(Cell<bool>);

impl Retirement {
    pub(super) fn verify_retired(&self, lease: &GpuLease) -> Result<(), i32> {
        if self.0.get() && !gr::context_retired(current(lease)?) {
            return Err(-16);
        }
        Ok(())
    }
}

/// Read only through the pin. A reset GR block must not be sampled as a
/// retired context. The caller excludes reset and holds the GPU operation
/// lock throughout. Do not enter the runtime registry under this lock.
fn current(lease: &GpuLease) -> Result<u32, i32> {
    let read = |reg: u32| {
        pci_read32_checked(lease.pci_token(), u64::from(reg))
            .ok()
            .filter(|&word| !gr::is_pri_error(word))
            .ok_or(-5)
    };
    if read(gr::PMC_ENABLE)? & gr::PMC_ENABLE_GR == 0 {
        return Err(-16);
    }
    read(gr::GR_CUR_CTX)
}

/// Private construction and a scoped callback prevent replay of a successful
/// read after an intervening operation or a change of PCI registration.
pub(crate) struct Active<'a> {
    id: CaptureId,
    cache: Owner,
    pub(super) lease: GpuLease,
    sample: &'a mut dyn FnMut() -> Result<Owner, i32>,
}

impl Active<'_> {
    pub(crate) fn check(&mut self) -> Result<(), i32> {
        if (self.sample)()? != self.cache {
            return Err(-116);
        }
        Ok(())
    }

    pub(crate) fn matches_pci(&self, pci: *mut c_void) -> bool {
        self.lease.matches_pci(pci)
    }

    pub(crate) fn id(&self) -> CaptureId {
        self.id
    }

    pub(crate) fn cache(&self) -> Owner {
        self.cache
    }
}

// A promoted channel can still be stopped, disabled or awaiting a
// runlist submission. Require the committed Table::schedule state, not just
// the software link that was pinned before scheduling (_nv028267rm).
#[inline(never)]
fn scheduled_instance<A: RmAlloc>(view: &Gp104GrView<'_, A>, id: CaptureId) -> Option<u64> {
    let channel = view.table.channel(view.client, view.channel)?;
    let group = view.table.group(view.client, channel.group)?;
    if !channel.bound
        || !channel.enabled
        || channel.disables != 0
        || !channel.on_runlist
        || channel.runlist_removal_state != 0
        || channel.runlist != group.runlist
        || channel.group_id != group.id
        || !group.in_use
        || group.schedule_pending
    {
        return None;
    }
    let link = view.gr_link()?;
    (link.gpu == id.gpu_id).then_some(link.instance)
}

// _nv033430rm checks validity, target and page number. A mismatch inside
// check_engine_binding closes admission on the retained owner permanently.
// The lease outlives the read. No register access precedes the PCI check.
#[inline(never)]
fn sample_instance<A: RmAlloc>(
    held: &mut RetainedGpu<'_, '_>,
    plan: &Plan,
    view: &Gp104GrView<'_, A>,
) -> Result<Owner, i32> {
    let mut observation = Err(-116);
    held.check_engine_binding(plan, |provider| {
        if !provider.lease.matches_pci(view.engine.pci) {
            return false;
        }
        provider.owner.gr.0.set(true);
        let Some(instance) = scheduled_instance(view, plan.binding().id) else {
            return false;
        };
        observation = current(provider.lease).and_then(|word| {
            if gr::bound_video_instance(word, instance) {
                Ok(provider.token)
            } else {
                Err(-116)
            }
        });
        observation.is_ok()
    })
    .map_err(|_| observation.err().unwrap_or(-116))?;
    observation
}

/// Only a promoted, pinned channel is eligible. Check all fourteen FIFO
/// addresses, RAMIN, the live link and every GR mapping between two matching
/// FECS observations. Limit this pre-copy scope to an idle launch queue.
/// Re-run the same walk even if the operation reports an error.
#[inline(never)]
pub(crate) fn with_active<A: RmAlloc, T>(
    held: &mut RetainedGpu<'_, '_>,
    plan: &Plan,
    view: &Gp104GrView<'_, A>,
    operation: impl FnOnce(&mut Active<'_>) -> Result<T, i32>,
) -> Result<T, i32> {
    with_sampler(held, plan, |held| sample(held, plan, view), operation)
}

pub(crate) fn sample<A: RmAlloc>(
    held: &mut RetainedGpu<'_, '_>,
    plan: &Plan,
    view: &Gp104GrView<'_, A>,
) -> Result<Owner, i32> {
    sample_instance(held, plan, view)?;
    let idle = held
        .with_launch_queue(&view.engine.runlist_bufs, view, |queue| queue.packet_idle())
        .ok_or(-116)?;
    if !idle {
        return Err(-16);
    }
    sample_instance(held, plan, view)
}

/// Take a fresh shared engine borrow for each observation. Release it
/// before the CE scheduler takes its exclusive borrow under the same lock.
#[inline(never)]
pub(super) fn with_sampler<T>(
    held: &mut RetainedGpu<'_, '_>,
    plan: &Plan,
    mut observe: impl FnMut(&mut RetainedGpu<'_, '_>) -> Result<Owner, i32>,
    operation: impl FnOnce(&mut Active<'_>) -> Result<T, i32>,
) -> Result<T, i32> {
    // Keep a pin on this exact PCI registration independently of the
    // mutable readback closure. The retained operation guard spans both.
    let mut pin = Err(-19);
    held.check_engine_binding(plan, |provider| {
        pin = provider.lease.try_clone();
        pin.is_ok()
    })
    .map_err(|_| pin.as_ref().err().copied().unwrap_or(-116))?;
    let lease = pin?;
    let mut sample = || observe(held);
    let mut active = Active {
        cache: sample()?,
        id: plan.binding().id,
        lease,
        sample: &mut sample,
    };
    let result = operation(&mut active);
    active.check()?;
    result
}

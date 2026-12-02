//! Unwired GP10x reservation observation adapter to the real GPU lease.
//! This is not a full reservation supplier or a runtime activation gate.
use crate::gpu::{GpuLease, LockedGpuRegisters};
use nv_rs_core::{
    gpu::legacy_hal::chip::{profile_for_arch_impl, ChipId},
    mmu::{
        gp10x_probe::{self, Observations},
        gp10x_vram::{supports_capacity_register, Gp10xCapacity},
    },
};

/// Holds the actual owner's lease and borrows its already-held operation
/// guard for the entire transaction. No second lock or synthetic owner ID.
#[must_use]
pub(crate) struct ReservationProvider<'a> {
    lease: &'a GpuLease,
    guard: &'a mut LockedGpuRegisters,
    chip: ChipId,
}

impl<'a> ReservationProvider<'a> {
    /// # Safety
    /// Caller holds runtime power, has established the actual HAL/access
    /// policy and exclusive selector access (including other hardware users),
    /// and runs in the live module's sleepable context. Pending recovery is
    /// stored in KernelGpu across provider/guard lifetimes. Before releasing
    /// the guard, the future caller must exclude competing runtime/PM users;
    /// recovery is valid only with verified hardware continuity. Otherwise
    /// quarantine/retire the device. A lease is not memory readiness.
    /// No current runtime caller is authorized by this patch.
    pub(crate) unsafe fn new(
        lease: &'a GpuLease,
        guard: &'a mut LockedGpuRegisters,
    ) -> Result<Self, i32> {
        if !guard.matches_gpu(lease) {
            return Err(-19);
        }
        if lease.pci_identity()?.is_virtfn {
            return Err(-95);
        }
        let (arch, implementation) = lease.identity()?;
        let arch = u8::try_from(arch).map_err(|_| -95)?;
        let implementation = u8::try_from(implementation).map_err(|_| -95)?;
        let profile = profile_for_arch_impl(arch, implementation).ok_or(-95)?;
        if !supports_capacity_register(profile.id) {
            return Err(-95);
        }
        Ok(Self { lease, guard, chip: profile.id })
    }

    pub(crate) fn matches_gpu(&self, lease: &GpuLease) -> bool {
        self.lease.same_owner(lease) && self.guard.matches_gpu(lease)
    }

    /// Capacity-only diagnostic on the same live lease and operation guard.
    /// Does not query WPR/VPR, authorize allocation, or establish memory readiness.
    /// The caller still owes the unsafe constructor's power/access/continuity contract.
    pub(crate) fn read_capacity(&mut self) -> Result<Gp10xCapacity, gp10x_probe::Error<i32>> {
        unsafe { self.guard.gp10x_read_capacity(self.chip) }
    }

    /// Diagnostic data only. It is not a transferable ownership capability.
    pub(crate) fn capture(&mut self) -> Result<Observations, gp10x_probe::Error<i32>> {
        // The unsafe constructor establishes the access-policy contract.
        unsafe { self.guard.gp10x_capture(self.chip) }
    }

    /// Experimental diagnostic, not allocator admission.
    ///
    /// # Safety
    /// The caller must additionally establish exclusive access to both
    /// indexed registers and continuity throughout the experiment.
    pub(crate) unsafe fn capture_grouped_experimental(
        &mut self,
    ) -> Result<
        (
            gp10x_probe::Gp104WprObservations,
            gp10x_probe::vpr_decode::Indexed,
        ),
        gp10x_probe::Error<i32>,
    > {
        unsafe {
            self.guard.gp104_protection_diagnostic(self.chip)
        }
    }

    pub(crate) fn recovery_required(&self) -> bool {
        self.guard.gp10x_recovery_required()
    }

    pub(crate) fn recover(&mut self) -> Result<(), gp10x_probe::Fault<i32>> {
        unsafe { self.guard.gp10x_recover() }
    }

    /// Normal completion refuses while recovery is pending. Dropping this
    /// adapter cannot erase the owner's pending record. This does not yet
    /// implement a global runtime/PM quarantine.
    pub(crate) fn finish(self) -> Result<(), Self> {
        if self.recovery_required() {
            Err(self)
        } else {
            Ok(())
        }
    }
}

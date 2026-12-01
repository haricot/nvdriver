//! Unwired GP10x reservation observation adapter to the real GPU lease.
//! This is not a full reservation supplier or a runtime activation gate.
use crate::gpu::{GpuLease, LockedGpuRegisters};
use nv_rs_core::{
    gpu::legacy_hal::chip::{profile_for_arch_impl, ChipId},
    mmu::{
        gp10x_probe::{self, Observations, Probe},
        gp10x_vram::supports_capacity_register,
    },
};

struct NativeIo<'a>(&'a mut LockedGpuRegisters);

impl gp10x_probe::Io for NativeIo<'_> {
    type Error = i32;

    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        self.0.read(offset)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), i32> {
        self.0.write(offset, value)
    }
}

/// Holds the actual owner's lease and borrows its already-held operation
/// guard for the entire transaction. No second lock or synthetic owner ID.
#[must_use]
pub(crate) struct ReservationProvider<'a> {
    lease: &'a GpuLease,
    guard: &'a mut LockedGpuRegisters,
    chip: ChipId,
    probe: Probe,
}

impl<'a> ReservationProvider<'a> {
    /// # Safety
    /// Caller holds runtime power, has established the actual HAL/access
    /// policy and exclusive selector access (including other hardware users),
    /// and runs in the live module's sleepable context. Keep that power and
    /// guard until recovery succeeds, or enter an explicit quarantine/teardown
    /// path if recovery is impossible. A lease is not memory readiness.
    /// No current runtime caller is authorized by this patch.
    pub(crate) unsafe fn new(
        lease: &'a GpuLease,
        guard: &'a mut LockedGpuRegisters,
    ) -> Result<Self, i32> {
        if !guard.matches_gpu(lease) {
            return Err(-19);
        }
        let (arch, implementation) = lease.identity()?;
        let arch = u8::try_from(arch).map_err(|_| -95)?;
        let implementation = u8::try_from(implementation).map_err(|_| -95)?;
        let profile = profile_for_arch_impl(arch, implementation).ok_or(-95)?;
        if !supports_capacity_register(profile.id) {
            return Err(-95);
        }
        Ok(Self { lease, guard, chip: profile.id, probe: Probe::new() })
    }

    pub(crate) fn matches_gpu(&self, lease: &GpuLease) -> bool {
        self.lease.same_owner(lease) && self.guard.matches_gpu(lease)
    }

    /// Diagnostic data only. It is not a transferable ownership capability.
    pub(crate) fn capture(&mut self) -> Result<Observations, gp10x_probe::Error<i32>> {
        self.probe.capture(self.chip, &mut NativeIo(&mut *self.guard))
    }

    pub(crate) fn recovery_required(&self) -> bool {
        self.probe.recovery_required()
    }

    pub(crate) fn recover(&mut self) -> Result<(), gp10x_probe::Fault<i32>> {
        self.probe.recover(&mut NativeIo(&mut *self.guard))
    }

    /// Normal completion refuses to release the scoped provider while recovery
    /// is pending. Rust cannot forbid dropping a value; the unsafe constructor
    /// contract requires the future caller to preserve it or quarantine.
    pub(crate) fn finish(self) -> Result<(), Self> {
        if self.recovery_required() {
            Err(self)
        } else {
            Ok(())
        }
    }
}

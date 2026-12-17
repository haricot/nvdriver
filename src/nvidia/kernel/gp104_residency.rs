//! One secure firmware reservation per retained GP104 probe.
#![allow(dead_code)]
#[path = "gp104_residency/channel.rs"]
pub(crate) mod channel;
#[path = "gp104_residency/console.rs"]
pub(crate) mod console;
// The QEMU EDU device has no PCI display adapter or fbcon services.
#[cfg(not(nv_rs_edu_guest))]
#[path = "gp104_residency/retained.rs"]
pub(crate) mod retained;
#[path = "gp104_residency/supervisor.rs"]
pub(crate) mod supervisor;
use crate::{
    gp10x_secure::{self, PreparedSecure, SignatureModes},
    gpu::{GpuLease, GpuRegisters, LockedGpuRegisters},
};
use nv_rs_core::{
    gpu::{
        gp10x_secure_transport::{
            residency::{Claim, Error},
            Sec2Preparation, VerifiedWpr,
        },
        legacy_hal::chip::{profile_for_arch_impl, ChipId},
        registers::RegisterIo,
    },
    mmu::{
        gp10x_geometry::GeometryRequest,
        gp10x_reservations::{self, OwnershipReport, ProtectionEvidence, ReservationSnapshot},
        pramin,
    },
    rmapi::gp10x_layout::Projection,
};

impl pramin::Registers for GpuRegisters {
    fn read32(&mut self, offset: u32) -> Result<u32, nv_rs_abi::NvStatus> {
        RegisterIo::read32(self, offset)
    }
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), nv_rs_abi::NvStatus> {
        RegisterIo::write32(self, offset, value)
    }
}

#[derive(PartialEq, Eq)]
enum LaunchState {
    New,
    Attempted,
    Verified(VerifiedWpr),
}

#[must_use = "retain the reservation for the GPU lifetime or explicitly retire it"]
pub(crate) struct Reservation {
    launch: LaunchState,
    gpu: GpuLease,
    claim: Option<Claim>,
    firmware: Option<PreparedSecure>,
}

// Keep physical ownership, WPR/VPR coverage and all display interlocks
// identical across both firmware profiles. No allocator choice by size.
fn checked_heap(
    lease: &GpuLease,
    guard: &mut LockedGpuRegisters,
    owner: OwnershipReport,
    snapshot: ReservationSnapshot<'_>,
    protections: ProtectionEvidence<'_>,
    request: GeometryRequest,
) -> Result<Projection, i32> {
    if !guard.matches_gpu(lease) {
        return Err(-19);
    }
    let (arch, implementation) = lease.identity()?;
    let profile = profile_for_arch_impl(
        u8::try_from(arch).map_err(|_| -95)?,
        u8::try_from(implementation).map_err(|_| -95)?,
    )
    .ok_or(-95)?;
    let identity = lease.pci_identity()?;
    if identity.gpu_id() != owner.id.gpu_id {
        return Err(-19);
    }
    if profile.id != ChipId::Gp104 || identity.is_virtfn {
        return Err(-95);
    }
    let slot = guard.gp104_residency_io().0;
    if slot.occupied().is_some() || slot.display_return_pending() || guard.gp10x_recovery_required()
    {
        return Err(-16);
    }
    // Read capacity under the same retained device lock. Refuse stale,
    // incomplete or uncovered protection data before recording a grant.
    let capacity = guard.gp104_posted_capacity()?;
    let geometry = gp10x_reservations::plan_from_protection_evidence(
        owner,
        capacity,
        snapshot,
        protections,
        request,
    )
    .map_err(|_| -22)?;
    // A free span beside an existing WPR does not grant authority to
    // replace it. This loader programs WPR1 and expects WPR2 unused.
    if snapshot.wpr1 != gp10x_reservations::Wpr1Observation::DisabledVerified
        || protections.additional_wpr != Some(&[][..])
        || snapshot.inventory.wpr != Some(&[][..])
    {
        return Err(-16);
    }
    let heap = Projection::new(geometry).map_err(|_| -22)?;
    Ok(heap)
}

#[must_use]
pub(crate) struct PmuReservation {
    gpu: GpuLease,
    claim: nv_rs_core::gpu::gp10x_secure_transport::residency::pmu::PmuClaim,
}

impl PmuReservation {
    /// # Safety
    /// Same physical ownership and serialized power invariants as
    /// Reservation::acquire. Only the five-client host path accepts this type.
    pub(crate) unsafe fn acquire(
        lease: &GpuLease,
        guard: &mut LockedGpuRegisters,
        owner: OwnershipReport,
        snapshot: ReservationSnapshot<'_>,
        protections: ProtectionEvidence<'_>,
        request: GeometryRequest,
    ) -> Result<Self, i32> {
        let heap = checked_heap(lease, guard, owner, snapshot, protections, request)?;
        let gpu = lease.try_clone()?;
        let claim = guard
            .gp104_residency_io()
            .0
            .reserve_pmu_capture(heap, owner.id.generation)
            .map_err(reservation_errno)?;
        Ok(Self { gpu, claim })
    }

    pub(crate) fn claim(
        &self,
    ) -> &nv_rs_core::gpu::gp10x_secure_transport::residency::pmu::PmuClaim {
        &self.claim
    }

    pub(crate) fn cancel(&mut self, guard: &mut LockedGpuRegisters) -> Result<(), Error> {
        if !guard.matches_gpu(&self.gpu) {
            return Err(Error::Foreign);
        }
        if guard.gp10x_recovery_required() {
            return Err(Error::Busy);
        }
        guard.gp104_residency_io().0.cancel_pmu(&mut self.claim)
    }
}

fn reservation_errno(e: Error) -> i32 {
    match e {
        Error::Busy => -16,
        Error::Exhausted => -75,
        Error::StaleCapture => -116,
        _ => -22,
    }
}

impl Reservation {
    /// # Safety
    /// The complete, current physical inventory has granted this GPU's internal
    /// arena exclusively. Every allocator must honor the narrowed graphics
    /// projection until retirement. Caller holds runtime power, validates the
    /// capture generation and serializes MMIO, selectors, PM and removal.
    pub(crate) unsafe fn acquire(
        lease: &GpuLease,
        guard: &mut LockedGpuRegisters,
        owner: OwnershipReport,
        snapshot: ReservationSnapshot<'_>,
        protections: ProtectionEvidence<'_>,
        request: GeometryRequest,
    ) -> Result<Self, i32> {
        let heap = checked_heap(lease, guard, owner, snapshot, protections, request)?;
        let gpu = lease.try_clone()?;
        let claim = guard
            .gp104_residency_io()
            .0
            .reserve_capture(heap, owner.id.generation)
            .map_err(reservation_errno)?;
        let placement = claim.placement();
        let reservation = Self {
            gpu,
            launch: LaunchState::New,
            claim: Some(claim),
            firmware: None,
        };
        // Half-open grant includes any alignment gap at the top. Record
        // protected bounds separately from the complete exclusion interval.
        for (i, address) in [
            placement.shadow,
            heap.internal().end,
            placement.protected,
            placement.code,
        ]
        .into_iter()
        .enumerate()
        {
            let code = 0x4c47_0320 + 2 * i as u32;
            reservation.note(guard, code, address as u32);
            reservation.note(guard, code + 1, (address >> 32) as u32);
        }
        Ok(reservation)
    }

    /// # Safety
    /// Sleepable context outside the register lock. Signature modes belong
    /// to the corresponding Falcons in this GPU's current powered generation.
    pub(crate) unsafe fn prepare(
        &mut self,
        inputs: gp10x_secure::Inputs,
        modes: SignatureModes,
    ) -> Result<(), i32> {
        let claim = self.claim.as_ref().ok_or(-19)?;
        if self.firmware.is_some() {
            return Err(-16);
        }
        self.gpu.identity()?;
        self.firmware = Some(gp10x_secure::prepare_gp104(
            &self.gpu,
            inputs,
            claim.placement(),
            modes,
        )?);
        Ok(())
    }

    /// # Safety
    /// DMA and Falcon users have retired, WPR is released and no stale work
    /// can reach this span. The external grant persists until this succeeds.
    pub(crate) unsafe fn retire(&mut self, guard: &mut LockedGpuRegisters) -> Result<(), Error> {
        self.check_gpu(guard)?;
        let claim = self.claim.as_ref().ok_or(Error::Foreign)?;
        let (slot, io) = guard.gp104_residency_io();
        slot.retire_after_quiescence(claim, io)?;
        self.claim = None;
        self.firmware = None;
        Ok(())
    }

    fn check_gpu(&self, guard: &LockedGpuRegisters) -> Result<(), Error> {
        if !guard.matches_gpu(&self.gpu) || self.gpu.identity().is_err() {
            return Err(Error::Foreign);
        }
        if guard.gp10x_recovery_required() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// # Safety
    /// The powered engines are quiescent and this caller serializes PRAMIN.
    /// Before unloading, SEC2 has retired all references to the load image.
    unsafe fn stage(&mut self, guard: &mut LockedGpuRegisters, unload: bool) -> Result<(), Error> {
        self.check_gpu(guard)?;
        let claim = self.claim.as_ref().ok_or(Error::Foreign)?;
        let (slot, io) = guard.gp104_residency_io();
        let (image, tables) = self
            .firmware
            .as_mut()
            .ok_or(Error::Sequence)?
            .staging_parts(unload);
        slot.stage(claim, image, tables, io)
    }

    /// Stage and run the signed load once under a single operation guard.
    /// No consumer may observe a staged load as a successful first open. After
    /// any attempted write retain this reservation until verified retirement.
    ///
    /// # Safety
    /// The caller retains the validated physical grant and continuous power,
    /// has quiesced powered engines, serializes PRAMIN and WPR selectors, and
    /// has a qualified PMU unload/recovery path. publish_and_reset must publish
    /// the staged tables and prepare SEC2 on this GPU before reporting success.
    /// This does not discover a physical owner or qualify the provider.
    #[inline(never)]
    pub(crate) unsafe fn start_acr(
        &mut self,
        guard: &mut LockedGpuRegisters,
        publish_and_reset: impl FnOnce(&mut LockedGpuRegisters, u64) -> Result<Sec2Preparation, i32>,
    ) -> Result<VerifiedWpr, i32> {
        self.check_gpu(guard).map_err(|error| match error {
            Error::Busy => -16,
            _ => -19,
        })?;
        if self.launch != LaunchState::New {
            return Err(-16);
        }
        let claim = self.claim.as_ref().ok_or(-19)?;
        if self.firmware.is_none() {
            return Err(-22);
        }
        // Firmware allocation ran outside the operation mutex. A failed
        // observation or changed capacity invalidates this claim for launch:
        // do not retry an old grant after a possible loss of continuity.
        self.launch = LaunchState::Attempted;
        if guard.gp104_posted_capacity()? != claim.graphics().capacity() {
            return Err(-116);
        }
        unsafe { self.stage(guard, false) }.map_err(|_| -5)?;
        self.note(guard, 0x4c47_0328, 0);
        unsafe { self.launch_staged_acr(guard, publish_and_reset) }
    }

    /// # Safety
    /// Same as start_acr. Must follow load staging under the same retained
    /// operation guard; the externally visible entry point is start_acr.
    #[inline(never)]
    unsafe fn launch_staged_acr(
        &mut self,
        guard: &mut LockedGpuRegisters,
        publish_and_reset: impl FnOnce(&mut LockedGpuRegisters, u64) -> Result<Sec2Preparation, i32>,
    ) -> Result<VerifiedWpr, i32> {
        use nv_rs_core::gpu::{
            gp106_sec2_boot as boot,
            gp10x_secure_transport::{Sec2PreparationError, CODE_VA},
        };
        let claim = self.claim.as_ref().ok_or(-19)?;
        guard
            .gp104_residency_io()
            .0
            .check_load(claim)
            .map_err(|_| -22)?;
        let placement = claim.placement();
        let acr = self.firmware.as_ref().ok_or(-22)?.acr(false)?;
        let mut descriptor = [0; 0x4c];
        acr.boot_descriptor(CODE_VA, &mut descriptor)
            .map_err(|_| -22)?;
        let loader =
            boot::Loader::new(acr.bootloader, acr.boot_address >> 8, 511 * 64).map_err(|_| -22)?;
        publish_and_reset(guard, placement.instance)?
            .check(placement)
            .map_err(|why| match why {
                Sec2PreparationError::ResetTimedOut => -110,
                Sec2PreparationError::WrongInstance | Sec2PreparationError::IncompleteReset => -5,
            })?;
        let mut io = Sec2Io(guard);
        use nv_rs_core::gpu::gp106_sec2_control as control;
        let bound =
            control::bind_vid_instance(&mut io, placement.instance, false).map_err(|_| -5)?;
        for status in [bound.request, bound.finish] {
            match status {
                Some(nv_rs_abi::NvStatus::OK) => {}
                Some(control::TIMEOUT) => return Err(-110),
                _ => return Err(-5),
            }
        }
        loader.load_linux_v1(&mut io, &descriptor).map_err(|_| -5)?;
        boot::start(&mut io).map_err(|_| -5)?;
        io.wait_for_acr()?;
        // Completion of the signed loader is separate from WPR admission.
        self.note(guard, 0x4c47_0310, 0);
        let observed = unsafe { guard.gp104_wpr_after_acr() }.map_err(|_| {
            self.note(guard, 0x4c47_0316, 1);
            -5
        })?;
        let verified = nv_rs_core::gpu::gp10x_secure_transport::verify_wpr_readback(
            placement,
            claim.graphics().capacity(),
            observed,
        )
        .map_err(|why| {
            self.note(guard, 0x4c47_0311, why as u32);
            -5
        })?;
        let (start, end) = verified.bounds();
        let words = [
            start as u32,
            (start >> 32) as u32,
            end as u32,
            (end >> 32) as u32,
        ];
        for (i, word) in words.into_iter().enumerate() {
            self.note(guard, 0x4c47_0312 + i as u32, word);
        }
        self.launch = LaunchState::Verified(verified);
        Ok(verified)
    }

    fn note(&self, guard: &LockedGpuRegisters, stage: u32, value: u32) {
        unsafe extern "C" {
            fn nv_rs_bringup_note(pci: *mut core::ffi::c_void, stage: u32, value: u32);
        }
        unsafe { nv_rs_bringup_note(guard.pci_token(), stage, value) };
    }

    pub(crate) fn verified_graphics(
        &self,
        guard: &mut LockedGpuRegisters,
    ) -> Result<Projection, Error> {
        self.check_gpu(guard)?;
        let claim = self.claim.as_ref().ok_or(Error::Foreign)?;
        guard.gp104_residency_io().0.check_load(claim)?;
        if !matches!(self.launch, LaunchState::Verified(_)) {
            return Err(Error::Sequence);
        }
        Ok(claim.graphics())
    }

    /// The live allocator must retain both ends of the narrowed geometry.
    /// This method is deliberately unavailable before verified ACR/WPR.
    pub(crate) fn verified_runtime_layout(
        &self,
        guard: &mut LockedGpuRegisters,
        observed_main_context_bytes: u32,
    ) -> Result<nv_rs_core::mmu::vram::LegacyVramLayout, Error> {
        let projection = self.verified_graphics(guard)?;
        projection
            .preflight(observed_main_context_bytes)
            .map_err(|_| Error::Geometry)?;
        self.claim
            .as_ref()
            .ok_or(Error::Foreign)?
            .legacy_layout()
            .ok_or(Error::Geometry)
    }

    pub(crate) fn firmware(&self) -> Option<&PreparedSecure> {
        self.firmware.as_ref()
    }
}

/// Filter PRI error words before a status-bit test can mistake them for HALTED.
struct Sec2Io<'a>(&'a mut LockedGpuRegisters);

impl RegisterIo for Sec2Io<'_> {
    fn read32(&mut self, offset: u32) -> Result<u32, nv_rs_abi::NvStatus> {
        let word = RegisterIo::read32(self.0, offset)?;
        if word == u32::MAX || word >> 20 == 0xbad {
            return Err(nv_rs_abi::NvStatus::INVALID_ARGUMENT);
        }
        Ok(word)
    }
    fn write32(&mut self, offset: u32, word: u32) -> Result<(), nv_rs_abi::NvStatus> {
        RegisterIo::write32(self.0, offset, word)
    }
}

impl Sec2Io<'_> {
    fn wait_for_acr(&mut self) -> Result<(), i32> {
        use nv_rs_core::gpu::gp106_sec2_boot::BASE;
        unsafe extern "C" {
            fn nv_rs_os_schedule_tick();
        }
        let mut clock = crate::clock::LinuxClock;
        let start = clock.monotonic_ns();
        for _ in 0..500_000 {
            let control = self.read32(BASE + 0x100).map_err(|_| -5)?;
            if clock.monotonic_ns().wrapping_sub(start) >= 2_000_000_000 {
                return Err(-110);
            }
            if control & 0x10 != 0 {
                let mailbox = self.read32(BASE + 0x40).map_err(|_| -5)?;
                return if mailbox == 0 { Ok(()) } else { Err(-5) };
            }
            unsafe { nv_rs_os_schedule_tick() };
        }
        Err(-110)
    }
}

impl nv_rs_core::gpu::gp106_sec2_control::Io for Sec2Io<'_> {
    type Timer = (u64, u32);
    fn timeout_start(&mut self) -> Result<Self::Timer, nv_rs_abi::NvStatus> {
        Ok((crate::clock::LinuxClock.monotonic_ns(), 0))
    }
    fn timeout_check(
        &mut self,
        timer: &mut Self::Timer,
        _: u32,
    ) -> Result<nv_rs_abi::NvStatus, nv_rs_abi::NvStatus> {
        timer.1 += 1;
        if timer.1 >= 500_000
            || crate::clock::LinuxClock
                .monotonic_ns()
                .wrapping_sub(timer.0)
                >= 2_000_000_000
        {
            return Ok(nv_rs_core::gpu::gp106_sec2_control::TIMEOUT);
        }
        Ok(nv_rs_abi::NvStatus::OK)
    }
    fn delay_us(&mut self, us: u32) -> Result<(), nv_rs_abi::NvStatus> {
        unsafe extern "C" {
            fn nv_rs_os_busy_us(us: u32);
        }
        unsafe { nv_rs_os_busy_us(us) };
        Ok(())
    }
}

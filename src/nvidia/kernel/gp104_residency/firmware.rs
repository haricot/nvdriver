// SPDX-License-Identifier: MIT
//! Max-Q firmware kept under the PCI runtime's existing Reservation.
use super::{runtime::FirmwareOwner, *};
use crate::pci::gp104_window::{nv_rs_os_busy_us, nv_rs_os_sleep_us};
use core::mem::MaybeUninit;
use nv_rs_core::gpu::{
    gp104_acr_lifecycle::AcrIo,
    gp104_fecs_lifecycle::retained::{Firmware, PmuRelease},
    gp10x_activation::Binding,
    gp10x_fecs::Discovery,
    gp10x_secure_transport::CODE_VA,
};

impl AcrIo for LockedGpuRegisters {
    fn delay_us(&mut self, us: u32) {
        // SAFETY: bounded delay in the powered runtime worker.
        unsafe { nv_rs_os_busy_us(us) }
    }

    fn sleep_ms(&mut self, ms: u32) {
        // SAFETY: process context, holding only sleepable mutexes.
        unsafe { nv_rs_os_sleep_us(ms.saturating_mul(1000)) }
    }

    fn monotonic_ns(&mut self) -> u64 {
        crate::clock::LinuxClock.monotonic_ns()
    }
}

pub(crate) struct MaxqFirmware(Firmware);

impl MaxqFirmware {
    pub(crate) fn init(slot: &mut MaybeUninit<Self>) -> &mut Self {
        slot.write(Self(Firmware::fresh()))
    }
}

// SAFETY: Runtime pins this owner together with its one-shot PCI grant,
// scheduler and signed images. It verifies generation and holds the GPU
// operation mutex across launch and each teardown transaction. Errors keep
// the grant quarantined. No cleanup is implicit in Drop.
unsafe impl FirmwareOwner for MaxqFirmware {
    fn preflight(&self, binding: Binding) -> Result<(), i32> {
        self.0.preflight(binding)
    }

    fn preflight_transfer(&self, layout: &Layout) -> Result<(), i32> {
        self.0.preflight_transfer(layout)
    }

    fn modes(&mut self, guard: &mut LockedGpuRegisters) -> Result<SignatureModes, i32> {
        self.0.production_pair(guard)?;
        Ok(SignatureModes {
            sec2_debug: false,
            pmu_debug: false,
        })
    }

    fn publish_and_reset(
        &mut self,
        guard: &mut LockedGpuRegisters,
        instance: u64,
    ) -> Result<Sec2Preparation, i32> {
        self.0.publish(guard, instance)
    }

    fn start_graphics(
        &mut self,
        guard: &mut LockedGpuRegisters,
        secure: &Reservation,
        binding: Binding,
    ) -> Result<(), i32> {
        secure.verified_graphics(guard).map_err(|_| -116)?;
        let LaunchState::Verified(verified) = secure.launch else {
            return Err(-116);
        };
        let claim = secure.claim.as_ref().ok_or(-116)?;
        let fw = secure.firmware().ok_or(-116)?;
        if fw.placement() != claim.placement() {
            return Err(-116);
        }
        self.0
            .start(guard, claim, verified, binding, fw.graphics().registers())
    }

    fn gr_firmware(&mut self) -> &mut Firmware {
        &mut self.0
    }

    fn live_attrib_bytes(&self) -> Option<u32> {
        self.0.live_attrib_bytes()
    }

    fn discovery(&self) -> Result<&Discovery, i32> {
        self.0.discovery()
    }

    fn unload(
        &mut self,
        guard: &mut LockedGpuRegisters,
        secure: &mut Reservation,
    ) -> Result<Option<PmuRelease>, i32> {
        secure.verified_graphics(guard).map_err(|_| -116)?;
        self.0.stop(guard)?;
        // SAFETY: GR disabled, LS halt and SEC2 shutdown verified above.
        // Firmware and the serialized PRAMIN slot remain under this claim.
        unsafe { secure.stage(guard, true) }.map_err(|_| -116)?;
        let claim = secure.claim.as_ref().ok_or(-116)?;
        let acr = secure.firmware().ok_or(-116)?.acr(true)?;
        let mut descriptor = [0; 0x4c];
        acr.boot_descriptor(CODE_VA, &mut descriptor)
            .map_err(|_| -22)?;
        self.0
            .unload(
                guard,
                claim,
                acr.bootloader,
                acr.boot_address >> 8,
                &descriptor,
            )
            .map(Some)
    }
}

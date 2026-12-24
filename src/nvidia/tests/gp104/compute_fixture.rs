// SPDX-License-Identifier: MIT
// Common, explicitly simulated FECS and activation inputs for core and kernel tests.
use nv_rs_abi::NvStatus;
use nv_rs_core::gpu::fecs_mailbox::SubmitIo;
use nv_rs_core::gpu::gp10x_activation::{Binding, Evidence};
use nv_rs_core::gpu::gp10x_fecs::{self, BootEvidence, Budget, Gate, MAILBOX0, METHOD_DISCOVER};
use nv_rs_core::gpu::registers::RegisterIo;

struct MockFecsIo {
    now: u64,
    mailbox: u32,
    submitted: bool,
    size: u32,
}

impl RegisterIo for MockFecsIo {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        Ok(match offset {
            MAILBOX0 if !self.submitted => self.mailbox,
            MAILBOX0 => self.size,
            _ => 0,
        })
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        if offset == MAILBOX0 {
            self.mailbox = value;
        } else if offset == 0x409500 {
            assert_eq!(value, 0);
        } else if offset == 0x409504 {
            assert_eq!(value, METHOD_DISCOVER);
            self.submitted = true;
        }
        Ok(())
    }
}

impl SubmitIo for MockFecsIo {
    type Unavailable = NvStatus;
    fn prepare_submit(&mut self, raw_method: u32) -> Result<(), NvStatus> {
        assert_eq!(raw_method, METHOD_DISCOVER);
        Ok(())
    }
}

impl gp10x_fecs::Io for MockFecsIo {
    fn now_us(&mut self) -> Result<u64, NvStatus> {
        self.now += 10;
        Ok(self.now)
    }

    fn yield_poll(&mut self) -> Result<(), NvStatus> {
        Ok(())
    }
}

pub fn discovery(binding: Binding, size: u32) -> (gp10x_fecs::Discovery, Evidence) {
    let Binding { id, projection } = binding;
    let mut gate = Gate::new(id, projection).expect("FECS gate");
    let mut io = MockFecsIo {
        now: 0,
        mailbox: 1,
        submitted: false,
        size,
    };
    let discovery = gate
        .discover(
            &mut io,
            BootEvidence {
                id,
                mailbox_cleared_before_start: true,
                falcons_started: true,
                firmware_protocol_established: true,
                exclusive_method_access: true,
            },
            Budget {
                timeout_us: 1000,
                max_polls: 16,
            },
        )
        .expect("FECS discovery");
    assert_eq!(io.mailbox, 0);

    let full = Evidence {
        binding,
        ownership_and_continuity: true,
        reservations_closed: true,
        recovery_clear: true,
        firmware_protocol_ready: true,
        native_scrub_and_retirement: true,
        memory_and_mapping_abi: true,
        power_policy: true,
    };
    (discovery, full)
}

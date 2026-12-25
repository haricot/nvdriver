//! GP10x FECS main-context discovery. The stock Gate remains offline.
//! The Max-Q linux-firmware path supplies its own measured response.
//! The caller must own the GPU and serialize FECS throughout the transaction.
use super::{
    fecs_mailbox::{self, Submission, SubmitIo},
    gr_fecs_start::FECS_MAILBOX0,
};
use crate::{
    mmu::{gp10x_reservations::CaptureId, gp10x_vram::supports_capacity_register},
    rmapi::gp10x_layout::{self, InitialAllocations, Projection},
};
use nv_rs_abi::NvStatus;

pub const MAILBOX0: u32 = FECS_MAILBOX0;
pub const METHOD_DISCOVER: u32 = super::legacy_hal::pre_gsp_boot::FECS_METHOD_DISCOVER_IMAGE_SIZE;
pub const MAX_TIMEOUT_US: u64 = 2_000_000;
pub const MAX_POLLS: u32 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub timeout_us: u64,
    pub max_polls: u32,
}

/// Explicitly supplied boot evidence, not proof of actual firmware state.
/// The owner must have cleared mailbox0 before the current boot, started
/// the authenticated FECS/GPCCS pair and excluded stale methods/other users.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootEvidence {
    pub id: CaptureId,
    pub mailbox_cleared_before_start: bool,
    pub falcons_started: bool,
    pub firmware_protocol_established: bool,
    pub exclusive_method_access: bool,
}

pub trait Io: SubmitIo<Unavailable = NvStatus> {
    /// Real native supplier must provide a monotonic time source, including
    /// time spent in register IO and preparation, with bounded operations.
    fn now_us(&mut self) -> Result<u64, NvStatus>;
    fn yield_poll(&mut self) -> Result<(), NvStatus>;
    // prepare_submit must preserve the cleared mailbox and not push a
    // competing command. No default provider or implicit power-up here.
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Fresh,
    Failed,
    Complete,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Ready,
    Clear,
    Submit,
    Response,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnsupportedChip,
    ForeignCapture,
    MissingBootEvidence,
    InvalidBudget,
    AlreadyAttempted,
    Provider { stage: Stage, status: NvStatus },
    ClockRegression { stage: Stage },
    Timeout { stage: Stage, last: Option<u32> },
    PollLimit { stage: Stage, last: Option<u32> },
    InvalidWord { stage: Stage, raw: u32 },
    UnexpectedReady(u32),
    ClearMismatch(u32),
    Layout(gp10x_layout::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Discovery {
    id: CaptureId,
    allocations: InitialAllocations,
}
impl Discovery {
    // Internal only. Called immediately after the Max-Q Linux firmware
    // transaction has checked ready, clear and the method 0x10 response.
    // Keep the 16 paired runlist ranges in the pinned owner's storage.
    #[inline(never)]
    pub(super) fn record_maxq(
        slot: &mut Option<Self>,
        binding: super::gp10x_activation::Binding,
        word: u32,
    ) -> Result<(), gp10x_layout::Error> {
        let result = binding.projection.preflight_into(word, |allocations| {
            &mut slot
                .insert(Self {
                    id: binding.id,
                    allocations,
                })
                .allocations
        });
        if result.is_err() {
            *slot = None;
        }
        result
    }

    pub const fn id(&self) -> CaptureId {
        self.id
    }
    pub const fn allocations(&self) -> &InitialAllocations {
        &self.allocations
    }
}

/// One attempt per modeled owner/boot generation. Any attempted IO failure
/// leaves Failed, including uncertain writes and timeout. No retry/reset API:
/// native recovery must retire old firmware work and establish a new unique
/// generation. A fresh Gate with reused identity would violate the contract.
pub struct Gate {
    id: CaptureId,
    projection: Projection,
    phase: Phase,
}

struct Clock {
    last: u64,
    deadline: u64,
}
impl Clock {
    fn new<I: Io>(io: &mut I, budget: Budget, stage: Stage) -> Result<Self, Error> {
        let now = io
            .now_us()
            .map_err(|status| Error::Provider { stage, status })?;
        let deadline = now
            .checked_add(budget.timeout_us)
            .ok_or(Error::InvalidBudget)?;
        Ok(Self {
            last: now,
            deadline,
        })
    }
    fn check<I: Io>(&mut self, io: &mut I, stage: Stage, last: Option<u32>) -> Result<(), Error> {
        let now = io
            .now_us()
            .map_err(|status| Error::Provider { stage, status })?;
        if now < self.last {
            return Err(Error::ClockRegression { stage });
        }
        self.last = now;
        if now >= self.deadline {
            return Err(Error::Timeout { stage, last });
        }
        Ok(())
    }
}

fn read<I: Io>(io: &mut I, stage: Stage) -> Result<u32, Error> {
    let raw = io
        .read32(MAILBOX0)
        .map_err(|status| Error::Provider { stage, status })?;
    if raw == u32::MAX || raw >> 20 == 0xbad {
        return Err(Error::InvalidWord { stage, raw });
    }
    Ok(raw)
}

fn poll<I: Io>(io: &mut I, clock: &mut Clock, budget: Budget, stage: Stage) -> Result<u32, Error> {
    let mut last = None;
    for i in 0..budget.max_polls {
        clock.check(io, stage, last)?;
        let raw = read(io, stage)?;
        last = Some(raw);
        // A late successful word cannot override an expired deadline.
        clock.check(io, stage, last)?;
        if raw != 0 {
            if stage == Stage::Ready && raw != 1 {
                return Err(Error::UnexpectedReady(raw));
            }
            return Ok(raw);
        }
        if i + 1 < budget.max_polls {
            io.yield_poll()
                .map_err(|status| Error::Provider { stage, status })?;
        }
    }
    Err(Error::PollLimit { stage, last })
}

impl Gate {
    pub fn new(id: CaptureId, projection: Projection) -> Result<Self, Error> {
        if !supports_capacity_register(projection.capacity().chip()) {
            return Err(Error::UnsupportedChip);
        }
        Ok(Self {
            id,
            projection,
            phase: Phase::Fresh,
        })
    }
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// The budget covers both waits and the intervening clear/submission.
    /// Strict ready word == 1 is the conservative original RM convention;
    /// Nouveau's external firmware checks bit 0. Other ready patterns need
    /// separate qualification, not acceptance by guessing.
    pub fn discover<I: Io>(
        &mut self,
        io: &mut I,
        evidence: BootEvidence,
        budget: Budget,
    ) -> Result<Discovery, Error> {
        if self.phase != Phase::Fresh {
            return Err(Error::AlreadyAttempted);
        }
        if evidence.id != self.id {
            return Err(Error::ForeignCapture);
        }
        if !(evidence.mailbox_cleared_before_start
            && evidence.falcons_started
            && evidence.firmware_protocol_established
            && evidence.exclusive_method_access)
        {
            return Err(Error::MissingBootEvidence);
        }
        if budget.timeout_us == 0
            || budget.timeout_us > MAX_TIMEOUT_US
            || budget.max_polls == 0
            || budget.max_polls > MAX_POLLS
        {
            return Err(Error::InvalidBudget);
        }
        // Poison before touching the provider. No partial result on failure.
        self.phase = Phase::Failed;
        let mut clock = Clock::new(io, budget, Stage::Ready)?;
        poll(io, &mut clock, budget, Stage::Ready)?;
        clock.check(io, Stage::Clear, None)?;
        io.write32(MAILBOX0, 0).map_err(|status| Error::Provider {
            stage: Stage::Clear,
            status,
        })?;
        let clear = read(io, Stage::Clear)?;
        clock.check(io, Stage::Clear, Some(clear))?;
        if clear != 0 {
            return Err(Error::ClearMismatch(clear));
        }
        clock.check(io, Stage::Submit, None)?;
        // Reuse existing method data/push primitive. clear_index=0 means
        // skip its optional clear; mailbox0 was explicitly cleared above.
        fecs_mailbox::submit(
            io,
            Submission {
                method: METHOD_DISCOVER,
                data: 0,
                clear_index: 0,
                clear_value: 0,
            },
        )
        .map_err(|e| Error::Provider {
            stage: Stage::Submit,
            status: match e {
                fecs_mailbox::Error::Register(s) | fecs_mailbox::Error::Unavailable(s) => s,
                fecs_mailbox::Error::Mailbox => NvStatus(0x1f),
            },
        })?;
        clock.check(io, Stage::Submit, None)?;
        let word = poll(io, &mut clock, budget, Stage::Response)?;
        let allocations = self.projection.preflight(word).map_err(Error::Layout)?;
        self.phase = Phase::Complete;
        Ok(Discovery {
            id: self.id,
            allocations,
        })
    }
}

//! Offline GP10x activation/retirement orchestration. No native provider.
//! The owned backend must be bound to the real owner, serialized through
//! the whole transaction, and implement all operations fail-closed.
//! Neither a modeled plan nor a successful host test authorizes hardware.
use super::gp10x_fecs::Discovery;
use crate::{
    mmu::gp10x_reservations::CaptureId,
    rmapi::gp10x_layout::{InitialAllocations, Projection},
};
use nv_rs_abi::NvStatus;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub id: CaptureId,
    pub projection: Projection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requirement {
    OwnershipAndContinuity,
    ReservationsClosed,
    RecoveryClear,
    FirmwareProtocolReady,
    NativeScrubAndRetirement,
    MemoryAndMappingAbi,
    PowerPolicy,
}

/// Explicit modeled assertions. No native source currently establishes
/// these facts. Never populate them with default success in live code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub binding: Binding,
    pub ownership_and_continuity: bool,
    pub reservations_closed: bool,
    pub recovery_clear: bool,
    pub firmware_protocol_ready: bool,
    pub native_scrub_and_retirement: bool,
    pub memory_and_mapping_abi: bool,
    pub power_policy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    BindingMismatch,
    Missing(Requirement),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    binding: Binding,
    allocations: InitialAllocations,
}

impl Plan {
    /// Correlate actual typed FECS/preflight output, not an arbitrary size
    /// or synthesized fallback. Evidence is still a caller assertion.
    pub fn new(
        binding: Binding,
        discovery: Discovery,
        evidence: Evidence,
    ) -> Result<Self, PlanError> {
        if binding != evidence.binding
            || binding.id != discovery.id()
            || binding.projection != discovery.allocations().projection()
        {
            return Err(PlanError::BindingMismatch);
        }
        use Requirement::*;
        for (requirement, established) in [
            (OwnershipAndContinuity, evidence.ownership_and_continuity),
            (ReservationsClosed, evidence.reservations_closed),
            (RecoveryClear, evidence.recovery_clear),
            (FirmwareProtocolReady, evidence.firmware_protocol_ready),
            (
                NativeScrubAndRetirement,
                evidence.native_scrub_and_retirement,
            ),
            (MemoryAndMappingAbi, evidence.memory_and_mapping_abi),
            (PowerPolicy, evidence.power_policy),
        ] {
            if !established {
                return Err(PlanError::Missing(requirement));
            }
        }
        Ok(Self {
            binding,
            allocations: *discovery.allocations(),
        })
    }

    pub const fn binding(&self) -> Binding {
        self.binding
    }
    pub const fn allocations(&self) -> &InitialAllocations {
        &self.allocations
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Reserve,
    InitializeInternal,
    PrepareEngines,
    StageConsumers,
    Publish,
}
pub const STEPS: [Step; 5] = [
    Step::Reserve,
    Step::InitializeInternal,
    Step::PrepareEngines,
    Step::StageConsumers,
    Step::Publish,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undo {
    CloseAdmission,
    DrainConsumers,
    QuiesceHardware,
    DiscardPrivateState,
    ReleaseReservations,
}
pub const UNDO: [Undo; 5] = [
    Undo::CloseAdmission,
    Undo::DrainConsumers,
    Undo::QuiesceHardware,
    Undo::DiscardPrivateState,
    Undo::ReleaseReservations,
];

/// Provider contract (no native implementation):
/// - binding is a side-effect-free current owner/geometry observation;
///   None includes loss of power/continuity or unavailable owner.
/// - Reserve owns all plan ranges and a private engine slot, or fails.
/// - InitializeInternal initializes all mandatory resources, including
///   padding, and confirms visibility. PrepareEngines constructs and validates
///   the golden context and proves actual engine readiness.
/// - StageConsumers prepares RMAPI/framebuffer/UVM/modeset privately.
/// - Publish is a single visibility commit, with all admissions sharing
///   the same gate. A failed publish may have partially executed, but
///   externally usable access must fail closed even in that case.
/// - Undo is called even for partially attempted or unattempted steps;
///   every operation must be idempotent, including on uncertain results.
/// - CloseAdmission blocks all new access; DrainConsumers retires mappings,
///   clients and references; QuiesceHardware confirms no old DMA/FECS/CE
///   work can reach reservations; only then discard and release.
/// - Do not claim success if any of these obligations is unproven.
/// - Never destroy this owner while cleanup remains pending. No Drop IO.
pub trait Backend {
    fn binding(&self) -> Option<Binding>;
    fn prepare(&mut self, step: Step, plan: &Plan) -> Result<(), NvStatus>;
    fn undo(&mut self, step: Undo, plan: &Plan) -> Result<(), NvStatus>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Fresh,
    Preparing,
    Active,
    Retiring,
    Quarantined,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    BindingLost,
    Provider(NvStatus),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CleanupFailure {
    pub step: Undo,
    pub cause: Cause,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivationError {
    InvalidState,
    BindingMismatch,
    Failed {
        step: Step,
        cause: Cause,
        cleanup: Option<CleanupFailure>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetirementError {
    InvalidState,
    Cleanup(CleanupFailure),
}

/// Persistent modeled transaction owns its backend, avoiding substitution
/// during retry. No allocation, no automatic Drop teardown. The native
/// owner must retain the entire object until terminal retirement (or
/// verified device removal) and enforce unique owner/boot generations.
#[must_use]
pub struct Transaction<B: Backend> {
    plan: Plan,
    backend: B,
    phase: Phase,
    next_undo: usize,
}

impl<B: Backend> Transaction<B> {
    pub fn new(plan: Plan, backend: B) -> Self {
        Self {
            plan,
            backend,
            phase: Phase::Fresh,
            next_undo: 0,
        }
    }

    pub const fn phase(&self) -> Phase {
        self.phase
    }
    pub const fn backend(&self) -> &B {
        &self.backend
    }
    /// Model visibility only; the native provider must implement the
    /// actual shared publication gate and lifecycle synchronization.
    pub fn is_active(&self) -> bool {
        self.phase == Phase::Active && self.bound()
    }
    pub fn pending_cleanup(&self) -> Option<Undo> {
        if matches!(self.phase, Phase::Retiring | Phase::Quarantined) {
            UNDO.get(self.next_undo).copied()
        } else {
            None
        }
    }

    fn bound(&self) -> bool {
        self.backend.binding() == Some(self.plan.binding())
    }

    pub fn activate(&mut self) -> Result<(), ActivationError> {
        if self.phase != Phase::Fresh {
            return Err(ActivationError::InvalidState);
        }
        if !self.bound() {
            return Err(ActivationError::BindingMismatch);
        }
        self.phase = Phase::Preparing;
        for step in STEPS {
            // Validate continuity before and after each potentially
            // side-effecting operation, including the publication commit.
            let result = if !self.bound() {
                Err(Cause::BindingLost)
            } else {
                match self.backend.prepare(step, &self.plan) {
                    Err(status) => Err(Cause::Provider(status)),
                    Ok(()) if !self.bound() => Err(Cause::BindingLost),
                    Ok(()) => Ok(()),
                }
            };
            if let Err(cause) = result {
                let cleanup = self.cleanup().err();
                return Err(ActivationError::Failed {
                    step,
                    cause,
                    cleanup,
                });
            }
        }
        self.phase = Phase::Active;
        Ok(())
    }

    /// Retire active state, or resume a failed rollback at its exact
    /// unfinished step. Never reactivate this generation after retirement.
    pub fn retire(&mut self) -> Result<(), RetirementError> {
        if !matches!(self.phase, Phase::Active | Phase::Quarantined) {
            return Err(RetirementError::InvalidState);
        }
        self.cleanup().map_err(RetirementError::Cleanup)
    }

    fn cleanup(&mut self) -> Result<(), CleanupFailure> {
        self.phase = Phase::Retiring;
        while let Some(&step) = UNDO.get(self.next_undo) {
            let result = if !self.bound() {
                Err(Cause::BindingLost)
            } else {
                match self.backend.undo(step, &self.plan) {
                    Err(status) => Err(Cause::Provider(status)),
                    Ok(()) if !self.bound() => Err(Cause::BindingLost),
                    Ok(()) => Ok(()),
                }
            };
            if let Err(cause) = result {
                self.phase = Phase::Quarantined;
                return Err(CleanupFailure { step, cause });
            }
            self.next_undo += 1;
        }
        self.phase = Phase::Retired;
        Ok(())
    }
}

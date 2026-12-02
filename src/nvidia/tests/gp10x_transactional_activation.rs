use core::{cell::Cell, num::NonZeroU64};
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    gpu::{
        fecs_mailbox::SubmitIo,
        gp10x_activation::{
            ActivationError, Backend, Binding, Cause, CleanupFailure, Evidence, Phase, Plan,
            PlanError, Requirement, RetirementError, Step, Transaction, Undo, STEPS, UNDO,
        },
        gp10x_fecs,
        legacy_hal::chip::ChipId,
        registers::RegisterIo,
    },
    mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_reservations::CaptureId,
        gp10x_vram::Gp10xCapacity,
    },
    rmapi::gp10x_layout::Projection,
};
const M: u64 = 1 << 20;
const PRIMARY: NvStatus = NvStatus(0x40);
const CLEANUP: NvStatus = NvStatus(0x65);

fn binding(generation: u64, raw: u32) -> Binding {
    let c = Gp10xCapacity::from_register(ChipId::Gp104, raw).unwrap();
    let projection = Projection::new(
        Gp10xGeometry::plan(
            c,
            ReservationInventory {
                wpr: Some(&[]),
                vpr: Some(&[]),
                firmware: Some(&[]),
                display: Some(&[]),
                existing_allocations: Some(&[]),
                other: Some(&[]),
            },
            GeometryRequest {
                alignment: 65536,
                internal_bytes: 64 * M,
                min_user_bytes: M,
            },
        )
        .unwrap(),
    )
    .unwrap();
    Binding {
        id: CaptureId {
            gpu_id: 1,
            generation: NonZeroU64::new(generation).unwrap(),
        },
        projection,
    }
}
fn current() -> Binding {
    binding(1, 0x208)
}
fn evidence(b: Binding) -> Evidence {
    Evidence {
        binding: b,
        ownership_and_continuity: true,
        reservations_closed: true,
        recovery_clear: true,
        firmware_protocol_ready: true,
        native_scrub_and_retirement: true,
        memory_and_mapping_abi: true,
        power_policy: true,
    }
}
// Use actual FECS Gate and Projection::preflight to obtain a Discovery.
// This provider is a deterministic host model only.
struct Fecs {
    reads: usize,
    now: u64,
}
impl RegisterIo for Fecs {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        assert_eq!(offset, 0x409800);
        let v = [1, 0, 0x180000][self.reads];
        self.reads += 1;
        Ok(v)
    }
    fn write32(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
        Ok(())
    }
}
impl SubmitIo for Fecs {
    type Unavailable = NvStatus;
    fn prepare_submit(&mut self, _: u32) -> Result<(), NvStatus> {
        Ok(())
    }
}
impl gp10x_fecs::Io for Fecs {
    fn now_us(&mut self) -> Result<u64, NvStatus> {
        self.now += 1;
        Ok(self.now)
    }
    fn yield_poll(&mut self) -> Result<(), NvStatus> {
        Ok(())
    }
}
fn discovery(b: Binding) -> gp10x_fecs::Discovery {
    let mut gate = gp10x_fecs::Gate::new(b.id, b.projection).unwrap();
    gate.discover(
        &mut Fecs { reads: 0, now: 0 },
        gp10x_fecs::BootEvidence {
            id: b.id,
            mailbox_cleared_before_start: true,
            falcons_started: true,
            firmware_protocol_established: true,
            exclusive_method_access: true,
        },
        gp10x_fecs::Budget {
            timeout_us: 100,
            max_polls: 5,
        },
    )
    .unwrap()
}
fn plan() -> Plan {
    let b = current();
    Plan::new(b, discovery(b), evidence(b)).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Prepare(Step),
    Undo(Undo),
}
struct Model {
    binding: Cell<Option<Binding>>,
    trace: Vec<Op>,
    fail: Option<Step>,
    fail_undo: Option<Undo>,
    lose_at: Option<Step>,
    lose_undo: Option<Undo>,
    reserved: bool,
    initialized: bool,
    engines: bool,
    staged: bool,
    visible: bool,
    drained: bool,
    quiesced: bool,
}
impl Model {
    fn new() -> Self {
        Self {
            binding: Cell::new(Some(current())),
            trace: Vec::new(),
            fail: None,
            fail_undo: None,
            lose_at: None,
            lose_undo: None,
            reserved: false,
            initialized: false,
            engines: false,
            staged: false,
            visible: false,
            drained: false,
            quiesced: false,
        }
    }
}
impl Backend for Model {
    fn binding(&self) -> Option<Binding> {
        self.binding.get()
    }
    fn prepare(&mut self, s: Step, p: &Plan) -> Result<(), NvStatus> {
        assert_eq!(Some(p.binding()), self.binding.get());
        assert_eq!(p.allocations().main_context_word(), 0x180000);
        self.trace.push(Op::Prepare(s));
        // Simulate partial side effects even when the operation fails.
        match s {
            Step::Reserve => self.reserved = true,
            Step::InitializeInternal => {
                assert!(self.reserved);
                self.initialized = true;
            }
            Step::PrepareEngines => {
                assert!(self.initialized);
                self.engines = true;
            }
            Step::StageConsumers => {
                assert!(self.engines);
                self.staged = true;
            }
            Step::Publish => {
                assert!(self.staged);
                self.visible = self.fail != Some(s);
            }
        }
        if self.lose_at == Some(s) {
            self.binding.set(None);
            self.visible = false;
        }
        if self.fail == Some(s) {
            Err(PRIMARY)
        } else {
            Ok(())
        }
    }
    fn undo(&mut self, s: Undo, p: &Plan) -> Result<(), NvStatus> {
        assert_eq!(Some(p.binding()), self.binding.get());
        self.trace.push(Op::Undo(s));
        if self.fail_undo == Some(s) {
            self.fail_undo = None;
            return Err(CLEANUP);
        }
        match s {
            Undo::CloseAdmission => self.visible = false,
            Undo::DrainConsumers => {
                assert!(!self.visible);
                self.drained = true;
            }
            Undo::QuiesceHardware => {
                assert!(self.drained);
                self.quiesced = true;
                self.engines = false;
            }
            Undo::DiscardPrivateState => {
                assert!(self.quiesced);
                self.staged = false;
                self.initialized = false;
            }
            Undo::ReleaseReservations => {
                assert!(self.quiesced && !self.staged && !self.initialized);
                self.reserved = false;
            }
        }
        if self.lose_undo == Some(s) {
            self.binding.set(None);
        }
        Ok(())
    }
}
#[test]
fn actual_discovery_and_all_evidence_required() {
    let b = current();
    let d = discovery(b);
    let e = evidence(b);
    for (x, r) in [
        (
            Evidence {
                ownership_and_continuity: false,
                ..e
            },
            Requirement::OwnershipAndContinuity,
        ),
        (
            Evidence {
                reservations_closed: false,
                ..e
            },
            Requirement::ReservationsClosed,
        ),
        (
            Evidence {
                recovery_clear: false,
                ..e
            },
            Requirement::RecoveryClear,
        ),
        (
            Evidence {
                firmware_protocol_ready: false,
                ..e
            },
            Requirement::FirmwareProtocolReady,
        ),
        (
            Evidence {
                native_scrub_and_retirement: false,
                ..e
            },
            Requirement::NativeScrubAndRetirement,
        ),
        (
            Evidence {
                memory_and_mapping_abi: false,
                ..e
            },
            Requirement::MemoryAndMappingAbi,
        ),
        (
            Evidence {
                power_policy: false,
                ..e
            },
            Requirement::PowerPolicy,
        ),
    ] {
        assert_eq!(Plan::new(b, d, x), Err(PlanError::Missing(r)));
    }
    for other in [
        binding(2, 0x208),
        binding(1, 0x108),
        Binding {
            id: CaptureId { gpu_id: 2, ..b.id },
            ..b
        },
    ] {
        assert_eq!(
            Plan::new(other, d, evidence(other)),
            Err(PlanError::BindingMismatch)
        );
        assert_eq!(
            Plan::new(b, d, evidence(other)),
            Err(PlanError::BindingMismatch)
        );
    }
    assert_eq!(Plan::new(b, d, e).unwrap().allocations(), d.allocations());
}
#[test]
fn ordered_activation_then_retirement() {
    let mut t = Transaction::new(plan(), Model::new());
    assert_eq!(t.phase(), Phase::Fresh);
    assert!(!t.is_active());
    assert_eq!(t.retire(), Err(RetirementError::InvalidState));
    t.activate().unwrap();
    assert!(t.is_active() && t.backend().visible && t.backend().reserved);
    assert_eq!(t.backend().trace, STEPS.map(Op::Prepare));
    assert_eq!(t.activate(), Err(ActivationError::InvalidState));
    t.retire().unwrap();
    assert_eq!(t.phase(), Phase::Retired);
    assert!(!t.is_active() && !t.backend().reserved && !t.backend().visible);
    assert_eq!(t.backend().trace[5..], UNDO.map(Op::Undo));
    assert_eq!(t.activate(), Err(ActivationError::InvalidState));
    assert_eq!(t.retire(), Err(RetirementError::InvalidState));
}
#[test]
fn every_activation_failure_rolls_back_even_partial_attempt() {
    for (i, s) in STEPS.into_iter().enumerate() {
        let mut m = Model::new();
        m.fail = Some(s);
        let mut t = Transaction::new(plan(), m);
        assert_eq!(
            t.activate(),
            Err(ActivationError::Failed {
                step: s,
                cause: Cause::Provider(PRIMARY),
                cleanup: None
            })
        );
        assert_eq!(t.phase(), Phase::Retired);
        assert!(!t.is_active() && !t.backend().reserved && !t.backend().visible);
        assert_eq!(
            t.backend().trace[..i + 1],
            STEPS[..i + 1]
                .iter()
                .copied()
                .map(Op::Prepare)
                .collect::<Vec<_>>()
        );
        assert_eq!(t.backend().trace[i + 1..], UNDO.map(Op::Undo));
        assert_eq!(t.pending_cleanup(), None);
    }
}
#[test]
fn every_double_failure_retains_first_unfinished_cleanup() {
    for s in STEPS {
        for (i, u) in UNDO.into_iter().enumerate() {
            let mut m = Model::new();
            m.fail = Some(s);
            m.fail_undo = Some(u);
            let mut t = Transaction::new(plan(), m);
            assert_eq!(
                t.activate(),
                Err(ActivationError::Failed {
                    step: s,
                    cause: Cause::Provider(PRIMARY),
                    cleanup: Some(CleanupFailure {
                        step: u,
                        cause: Cause::Provider(CLEANUP)
                    })
                })
            );
            assert_eq!(t.phase(), Phase::Quarantined);
            assert_eq!(t.pending_cleanup(), Some(u));
            assert!(!t.is_active() && t.backend().reserved);
            assert_eq!(t.backend().trace.last(), Some(&Op::Undo(u)));
            assert_eq!(t.activate(), Err(ActivationError::InvalidState));
            let n = t.backend().trace.len();
            t.retire().unwrap();
            assert_eq!(
                t.backend().trace[n..],
                UNDO[i..].iter().copied().map(Op::Undo).collect::<Vec<_>>()
            );
            assert_eq!(t.phase(), Phase::Retired);
            assert!(!t.backend().reserved);
        }
    }
}
#[test]
fn every_active_retirement_failure_preserves_reservation() {
    for (i, u) in UNDO.into_iter().enumerate() {
        let mut m = Model::new();
        m.fail_undo = Some(u);
        let mut t = Transaction::new(plan(), m);
        t.activate().unwrap();
        assert_eq!(
            t.retire(),
            Err(RetirementError::Cleanup(CleanupFailure {
                step: u,
                cause: Cause::Provider(CLEANUP)
            }))
        );
        assert_eq!(t.phase(), Phase::Quarantined);
        assert!(!t.is_active());
        assert!(t.backend().reserved);
        let n = t.backend().trace.len();
        t.retire().unwrap();
        assert_eq!(
            t.backend().trace[n..],
            UNDO[i..].iter().copied().map(Op::Undo).collect::<Vec<_>>()
        );
    }
}
#[test]
fn foreign_or_unavailable_backend_cannot_start() {
    for b in [None, Some(binding(2, 0x208)), Some(binding(1, 0x108))] {
        let m = Model::new();
        m.binding.set(b);
        let mut t = Transaction::new(plan(), m);
        assert_eq!(t.activate(), Err(ActivationError::BindingMismatch));
        assert_eq!(t.phase(), Phase::Fresh);
        assert!(t.backend().trace.is_empty());
    }
}
#[test]
fn continuity_loss_during_any_activation_step_stops_hardware_calls() {
    for s in STEPS {
        let mut m = Model::new();
        m.lose_at = Some(s);
        let mut t = Transaction::new(plan(), m);
        assert_eq!(
            t.activate(),
            Err(ActivationError::Failed {
                step: s,
                cause: Cause::BindingLost,
                cleanup: Some(CleanupFailure {
                    step: Undo::CloseAdmission,
                    cause: Cause::BindingLost
                })
            })
        );
        assert!(!t.is_active() && t.backend().reserved);
        assert_eq!(t.phase(), Phase::Quarantined);
        let n = t.backend().trace.len();
        assert_eq!(
            t.retire(),
            Err(RetirementError::Cleanup(CleanupFailure {
                step: Undo::CloseAdmission,
                cause: Cause::BindingLost
            }))
        );
        assert_eq!(t.backend().trace.len(), n);
    }
}
#[test]
fn continuity_loss_during_cleanup_never_advances_cursor() {
    for u in UNDO {
        let mut m = Model::new();
        m.lose_undo = Some(u);
        let mut t = Transaction::new(plan(), m);
        t.activate().unwrap();
        assert_eq!(
            t.retire(),
            Err(RetirementError::Cleanup(CleanupFailure {
                step: u,
                cause: Cause::BindingLost
            }))
        );
        assert_eq!(t.pending_cleanup(), Some(u));
        let n = t.backend().trace.len();
        assert!(t.retire().is_err());
        assert_eq!(t.backend().trace.len(), n);
        if u != Undo::ReleaseReservations {
            assert!(t.backend().reserved);
        }
    }
}
#[test]
fn independent_owner_transactions_do_not_share_state() {
    let mut a = Model::new();
    a.fail = Some(Step::InitializeInternal);
    a.fail_undo = Some(Undo::QuiesceHardware);
    let mut a = Transaction::new(plan(), a);
    assert!(a.activate().is_err());
    let b = binding(2, 0x108);
    let m = Model::new();
    m.binding.set(Some(b));
    let mut t = Transaction::new(Plan::new(b, discovery(b), evidence(b)).unwrap(), m);
    t.activate().unwrap();
    assert!(t.is_active());
    assert_eq!(a.phase(), Phase::Quarantined);
    t.retire().unwrap();
    a.retire().unwrap();
}
#[test]
fn wave7_runtime_remains_distinct_from_qualified_transaction() {
    let engine = include_str!("../kernel/rmapi_engine.rs");
    let node = include_str!("../kernel/rmapi_node.rs");
    let adapter = include_str!("../kernel/adapter_start.rs");
    for s in [engine, node, adapter] {
        assert!(!s.contains("gp10x_activation"));
    }
    // Wave 7 owns the native activation path and dynamic geometry.
    // The qualified transaction remains an independent offline model.
    // Native admission is not forbidden by this test.
}

#[test]
fn active_admission_refuses_lost_binding_before_retirement() {
    let mut t = Transaction::new(plan(), Model::new());
    t.activate().unwrap();
    assert!(t.is_active());
    // Simulate external owner invalidation. An actual native shared gate
    // must synchronize this observation with admissions and hardware IO.
    t.backend().binding.set(None);
    assert!(!t.is_active());
    let n = t.backend().trace.len();
    assert_eq!(
        t.retire(),
        Err(RetirementError::Cleanup(CleanupFailure {
            step: Undo::CloseAdmission,
            cause: Cause::BindingLost
        }))
    );
    assert_eq!(t.phase(), Phase::Quarantined);
    assert_eq!(t.backend().trace.len(), n);
    assert!(t.backend().reserved);
}

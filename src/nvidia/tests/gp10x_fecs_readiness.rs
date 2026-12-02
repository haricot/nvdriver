use core::num::NonZeroU64;
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    gpu::{
        fecs_mailbox::SubmitIo,
        gp10x_fecs::{BootEvidence, Budget, Error, Gate, Phase, Stage, MAILBOX0},
        legacy_hal::chip::ChipId,
        registers::RegisterIo,
    },
    mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_reservations::CaptureId,
        gp10x_vram::Gp10xCapacity,
    },
    rmapi::gp10x_layout::{self, Projection},
};
const M: u64 = 1 << 20;
fn id(generation: u64) -> CaptureId {
    CaptureId {
        gpu_id: 1,
        generation: NonZeroU64::new(generation).unwrap(),
    }
}
fn evidence() -> BootEvidence {
    BootEvidence {
        id: id(1),
        mailbox_cleared_before_start: true,
        falcons_started: true,
        firmware_protocol_established: true,
        exclusive_method_access: true,
    }
}
fn budget() -> Budget {
    Budget {
        timeout_us: 100,
        max_polls: 5,
    }
}
fn projection(chip: ChipId) -> Projection {
    let c = Gp10xCapacity::from_register(chip, 0x208).unwrap();
    Projection::new(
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
    .unwrap()
}
fn gate() -> Gate {
    Gate::new(id(1), projection(ChipId::Gp104)).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Read(u32),
    Write(u32, u32),
    Prepare(u32),
    Yield,
}
struct Model {
    words: Vec<u32>,
    next: usize,
    ops: Vec<Op>,
    fail: Option<usize>,
    now: u64,
    tick: u64,
    clock_fail: bool,
    regress_at: Option<usize>,
    clock_reads: usize,
}
impl Model {
    fn new(words: &[u32]) -> Self {
        Self {
            words: words.to_vec(),
            next: 0,
            ops: Vec::new(),
            fail: None,
            now: 0,
            tick: 1,
            clock_fail: false,
            regress_at: None,
            clock_reads: 0,
        }
    }
    fn op(&mut self, op: Op) -> Result<(), NvStatus> {
        self.ops.push(op);
        if self.fail == Some(self.ops.len()) {
            Err(NvStatus(0x40))
        } else {
            Ok(())
        }
    }
}
impl RegisterIo for Model {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        self.op(Op::Read(offset))?;
        assert_eq!(offset, 0x409800);
        let v = self.words.get(self.next).copied().unwrap_or(0);
        self.next += 1;
        Ok(v)
    }
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.op(Op::Write(offset, value))
    }
}
impl SubmitIo for Model {
    type Unavailable = NvStatus;
    fn prepare_submit(&mut self, method: u32) -> Result<(), NvStatus> {
        self.op(Op::Prepare(method))
    }
}
impl nv_rs_core::gpu::gp10x_fecs::Io for Model {
    fn now_us(&mut self) -> Result<u64, NvStatus> {
        self.clock_reads += 1;
        if self.clock_fail {
            return Err(NvStatus(0x40));
        }
        if self.regress_at == Some(self.clock_reads) {
            return Ok(0);
        }
        let now = self.now;
        self.now += self.tick;
        Ok(now)
    }
    fn yield_poll(&mut self) -> Result<(), NvStatus> {
        self.op(Op::Yield)
    }
}
#[test]
fn exact_reference_sequence_for_five_chips() {
    use Op::*;
    for chip in [
        ChipId::Gp102,
        ChipId::Gp104,
        ChipId::Gp106,
        ChipId::Gp107,
        ChipId::Gp108,
    ] {
        let mut g = Gate::new(id(1), projection(chip)).unwrap();
        let mut io = Model::new(&[0, 1, 0, 0, 0x180000]);
        let result = g.discover(&mut io, evidence(), budget()).unwrap();
        assert_eq!(result.id(), id(1));
        assert_eq!(result.allocations().main_context_word(), 0x180000);
        assert_eq!(
            result.allocations().consumed_bytes(),
            4 * M + 4096 + 0x180000
        );
        assert_eq!(g.phase(), Phase::Complete);
        assert_eq!(MAILBOX0, 0x409800);
        assert_eq!(
            io.ops,
            [
                Read(0x409800),
                Yield,
                Read(0x409800),
                Write(0x409800, 0),
                Read(0x409800),
                Prepare(0x10),
                Write(0x409500, 0),
                Write(0x409504, 0x10),
                Read(0x409800),
                Yield,
                Read(0x409800)
            ]
        );
        assert_eq!(
            g.discover(&mut io, evidence(), budget()),
            Err(Error::AlreadyAttempted)
        );
    }
}
#[test]
fn missing_or_foreign_boot_evidence_never_touches_provider() {
    for e in [
        BootEvidence {
            id: id(2),
            ..evidence()
        },
        BootEvidence {
            mailbox_cleared_before_start: false,
            ..evidence()
        },
        BootEvidence {
            falcons_started: false,
            ..evidence()
        },
        BootEvidence {
            firmware_protocol_established: false,
            ..evidence()
        },
        BootEvidence {
            exclusive_method_access: false,
            ..evidence()
        },
    ] {
        let mut g = gate();
        let mut io = Model::new(&[]);
        let expected = if e.id != id(1) {
            Error::ForeignCapture
        } else {
            Error::MissingBootEvidence
        };
        assert_eq!(g.discover(&mut io, e, budget()), Err(expected));
        assert_eq!(g.phase(), Phase::Fresh);
        assert!(io.ops.is_empty());
        assert_eq!(io.clock_reads, 0);
    }
}
#[test]
fn invalid_budget_refused_before_io() {
    for b in [
        Budget {
            timeout_us: 0,
            ..budget()
        },
        Budget {
            timeout_us: 2_000_001,
            ..budget()
        },
        Budget {
            max_polls: 0,
            ..budget()
        },
        Budget {
            max_polls: 1_000_001,
            ..budget()
        },
    ] {
        let mut io = Model::new(&[]);
        assert_eq!(
            gate().discover(&mut io, evidence(), b),
            Err(Error::InvalidBudget)
        );
        assert_eq!(io.clock_reads, 0);
    }
}
#[test]
fn readiness_timeout_or_poll_limit_never_submits() {
    for tick in [1, 0, 100] {
        let mut g = gate();
        let mut io = Model::new(&[]);
        io.tick = tick;
        let err = g.discover(&mut io, evidence(), budget()).unwrap_err();
        assert!(matches!(
            err,
            Error::PollLimit {
                stage: Stage::Ready,
                ..
            } | Error::Timeout {
                stage: Stage::Ready,
                ..
            }
        ));
        assert!(!io
            .ops
            .iter()
            .any(|op| matches!(op, Op::Write(..) | Op::Prepare(_))));
        assert_eq!(g.phase(), Phase::Failed);
    }
}
#[test]
fn invalid_pri_words_rejected_at_all_read_stages() {
    for raw in [u32::MAX, 0xbadf_1201, 0xbad0_1000] {
        for (words, stage) in [
            (vec![raw], Stage::Ready),
            (vec![1, raw], Stage::Clear),
            (vec![1, 0, raw], Stage::Response),
        ] {
            let mut g = gate();
            let mut io = Model::new(&words);
            assert_eq!(
                g.discover(&mut io, evidence(), budget()),
                Err(Error::InvalidWord { stage, raw })
            );
            assert_eq!(g.phase(), Phase::Failed);
            let n = io.ops.len();
            assert_eq!(
                g.discover(&mut io, evidence(), budget()),
                Err(Error::AlreadyAttempted)
            );
            assert_eq!(io.ops.len(), n);
        }
    }
}
#[test]
fn noncanonical_ready_and_stale_clear_are_rejected() {
    for (words, expected) in [
        (vec![3], Error::UnexpectedReady(3)),
        (vec![1, 0x180000], Error::ClearMismatch(0x180000)),
    ] {
        let mut io = Model::new(&words);
        assert_eq!(
            gate().discover(&mut io, evidence(), budget()),
            Err(expected)
        );
        assert!(!io.ops.contains(&Op::Write(0x409504, 0x10)));
    }
}
#[test]
fn response_must_fit_without_fallback() {
    for word in [1, 4095, 0xffff_fffe] {
        let mut io = Model::new(&[1, 0, word]);
        let mut g = gate();
        let err = g.discover(&mut io, evidence(), budget()).unwrap_err();
        assert!(matches!(
            err,
            Error::Layout(gp10x_layout::Error::InvalidContextWord(_))
                | Error::Layout(gp10x_layout::Error::InsufficientSpace { .. })
        ));
        assert_eq!(g.phase(), Phase::Failed);
    }
    let mut io = Model::new(&[1, 0]);
    assert!(matches!(
        gate().discover(&mut io, evidence(), budget()),
        Err(Error::PollLimit {
            stage: Stage::Response,
            last: Some(0)
        })
    ));
}
#[test]
fn every_register_prepare_and_yield_failure_poison_attempt() {
    for at in 1..=11 {
        let mut io = Model::new(&[0, 1, 0, 0, 0x180000]);
        io.fail = Some(at);
        let mut g = gate();
        assert!(matches!(
            g.discover(&mut io, evidence(), budget()),
            Err(Error::Provider {
                status: NvStatus(0x40),
                ..
            })
        ));
        assert_eq!(g.phase(), Phase::Failed);
        let n = io.ops.len();
        assert_eq!(
            g.discover(&mut io, evidence(), budget()),
            Err(Error::AlreadyAttempted)
        );
        assert_eq!(io.ops.len(), n);
    }
}
#[test]
fn deadline_and_clock_errors_cannot_publish_success() {
    let mut io = Model::new(&[1, 0, 0x180000]);
    io.clock_fail = true;
    assert!(matches!(
        gate().discover(&mut io, evidence(), budget()),
        Err(Error::Provider {
            stage: Stage::Ready,
            ..
        })
    ));
    let mut io = Model::new(&[1, 0, 0x180000]);
    io.regress_at = Some(3);
    assert_eq!(
        gate().discover(&mut io, evidence(), budget()),
        Err(Error::ClockRegression {
            stage: Stage::Ready
        })
    );
    let mut io = Model::new(&[1, 0, 0x180000]);
    // Clock samples at 0..8; response read occurs between 7 and 8.
    let b = Budget {
        timeout_us: 8,
        max_polls: 5,
    };
    assert_eq!(
        gate().discover(&mut io, evidence(), b),
        Err(Error::Timeout {
            stage: Stage::Response,
            last: Some(0x180000)
        })
    );
}
#[test]
fn old_runtime_is_not_wired_to_new_protocol() {
    let legacy = include_str!("../src/gpu/legacy_hal.rs");
    assert!(legacy.contains("NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_0: u32 = 0x0040_9040"));
    let runtime = include_str!("../kernel/adapter_start.rs");
    assert!(!runtime.contains("gp10x_fecs"));
    // Wave 7 reconciliation: ignore formatting differences.
    // The old runtime remains distinct from the qualified GP10x gate.
    let normalized = runtime.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        normalized.contains("let main_ctx_size = if fecs_size >= 0x1000 && fecs_size != u32::MAX")
    );
}

use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_probe::{Error, Fault, Io, Probe, VPR_INDEX, WPR_INDEX},
        gp10x_reservations::{decode_wpr1, require_vpr_ready, ReservationError, Wpr1Observation},
        gp10x_vram::{CapacityError, LOCAL_MEMORY_RANGE},
        vram::Range,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Read(u32),
    Write(u32, u32),
}

struct Model {
    wpr: u32,
    vpr: u32,
    capacity: u32,
    vpr_scrub: bool,
    trace: Vec<Op>,
    fail: Vec<usize>,
    bad_read: Option<(usize, u32)>,
}

impl Model {
    fn new() -> Self {
        Self {
            wpr: 5,
            vpr: 7,
            capacity: 0x208,
            vpr_scrub: false,
            trace: Vec::new(),
            fail: Vec::new(),
            bad_read: None,
        }
    }
    fn op(&mut self, op: Op) -> Result<usize, i32> {
        self.trace.push(op);
        let n = self.trace.len();
        if self.fail.contains(&n) {
            Err(-5)
        } else {
            Ok(n)
        }
    }
}

impl Io for Model {
    type Error = i32;

    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        let n = self.op(Op::Read(offset))?;
        if let Some((at, raw)) = self.bad_read {
            if n == at {
                return Ok(raw);
            }
        }
        match offset {
            LOCAL_MEMORY_RANGE => Ok(self.capacity),
            WPR_INDEX => Ok(if self.wpr == 2 || self.wpr == 3 {
                0x0100_0000 | self.wpr
            } else {
                0x0000_0500 | self.wpr
            }),
            VPR_INDEX => Ok(self.vpr
                | if self.vpr == 2 && self.vpr_scrub {
                    0x10
                } else {
                    0
                }),
            _ => panic!("unexpected register read"),
        }
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), i32> {
        // Model a write that can reach hardware even if the transport fails.
        assert!(value <= 0xf);
        match offset {
            WPR_INDEX => self.wpr = value,
            VPR_INDEX => self.vpr = value,
            _ => panic!("unexpected register write"),
        }
        self.op(Op::Write(offset, value)).map(|_| ())
    }
}

#[test]
fn exact_sequence_and_restore_for_five_chips() {
    use Op::*;
    for chip in [
        ChipId::Gp102,
        ChipId::Gp104,
        ChipId::Gp106,
        ChipId::Gp107,
        ChipId::Gp108,
    ] {
        let mut io = Model::new();
        let mut probe = Probe::new();
        let o = probe.capture(chip, &mut io).unwrap();
        assert_eq!(o.capacity.chip(), chip);
        assert_eq!(
            o.wpr1,
            Wpr1Observation::Bounds {
                start_word: 0x0100_0002,
                last_word: 0x0100_0003,
            }
        );
        assert_eq!(
            decode_wpr1(o.capacity, o.wpr1),
            Ok(Some(Range {
                start: 4 << 30,
                end: (4 << 30) + 0x20000,
            }))
        );
        assert_eq!(o.vpr_status, 2);
        assert_eq!(
            io.trace,
            [
                Read(LOCAL_MEMORY_RANGE),
                Read(WPR_INDEX),
                Write(WPR_INDEX, 2),
                Read(WPR_INDEX),
                Write(WPR_INDEX, 3),
                Read(WPR_INDEX),
                Write(WPR_INDEX, 5),
                Read(WPR_INDEX),
                Read(VPR_INDEX),
                Write(VPR_INDEX, 2),
                Read(VPR_INDEX),
                Write(VPR_INDEX, 7),
                Read(VPR_INDEX),
            ]
        );
        assert_eq!((io.wpr, io.vpr), (5, 7));
        assert!(!probe.recovery_required());
    }
}

#[test]
fn unsupported_or_invalid_capacity_stops_before_selectors() {
    let mut io = Model::new();
    let mut p = Probe::new();
    assert_eq!(
        p.capture(ChipId::Gp100, &mut io),
        Err(Error::Capacity(CapacityError::UnsupportedChip(
            ChipId::Gp100
        )))
    );
    assert!(io.trace.is_empty());
    io.capacity = u32::MAX;
    assert_eq!(
        p.capture(ChipId::Gp104, &mut io),
        Err(Error::Capacity(CapacityError::FallenOffBus))
    );
    assert_eq!(io.trace, [Op::Read(LOCAL_MEMORY_RANGE)]);
}

#[test]
fn transport_failure_at_every_operation_restores_or_retains_recovery() {
    for fail in 1..=13 {
        let mut io = Model::new();
        io.fail = vec![fail];
        let mut p = Probe::new();
        let error = p.capture(ChipId::Gp104, &mut io).unwrap_err();
        if [7, 8, 12, 13].contains(&fail) {
            assert!(matches!(error, Error::Restore { .. }));
            assert!(p.recovery_required());
            let n = io.trace.len();
            assert_eq!(
                p.capture(ChipId::Gp104, &mut io),
                Err(Error::RecoveryRequired)
            );
            assert_eq!(io.trace.len(), n);
            p.recover(&mut io).unwrap();
        } else {
            assert!(matches!(error, Error::Access(Fault::Io { error: -5, .. })));
        }
        assert!(!p.recovery_required());
        assert_eq!((io.wpr, io.vpr), (5, 7), "failure at {fail}");
    }
}

#[test]
fn preserves_primary_and_restore_error_and_retries_recovery() {
    let mut io = Model::new();
    io.fail = vec![3, 4, 5];
    let mut p = Probe::new();
    let expected = Fault::Io {
        offset: WPR_INDEX,
        write: true,
        error: -5,
    };
    assert_eq!(
        p.capture(ChipId::Gp104, &mut io),
        Err(Error::Restore {
            primary: Some(expected),
            failure: expected
        })
    );
    assert!(p.recovery_required());
    assert_eq!(p.recover(&mut io), Err(expected));
    assert!(p.recovery_required());
    p.recover(&mut io).unwrap();
    assert!(!p.recovery_required());
    assert_eq!((io.wpr, io.vpr), (5, 7));
}

#[test]
fn invalid_saved_selector_never_writes_that_register() {
    for (at, offset) in [(2, WPR_INDEX), (9, VPR_INDEX)] {
        let mut io = Model::new();
        io.bad_read = Some((at, 0xbadf_1201));
        let mut p = Probe::new();
        assert_eq!(
            p.capture(ChipId::Gp104, &mut io),
            Err(Error::Access(Fault::InvalidWord {
                offset,
                raw: 0xbadf_1201
            }))
        );
        assert!(!io
            .trace
            .iter()
            .any(|op| matches!(op, Op::Write(reg, _) if *reg == offset)));
        assert!(!p.recovery_required());
    }
}

#[test]
fn rejects_bad_data_and_selector_mismatch_with_restore() {
    for (at, offset, selector) in [(4, WPR_INDEX, 2), (6, WPR_INDEX, 3), (11, VPR_INDEX, 2)] {
        for raw in [u32::MAX, 0xbadf_1201, 0] {
            let mut io = Model::new();
            io.bad_read = Some((at, raw));
            let mut p = Probe::new();
            let fault = if raw == 0 {
                Fault::SelectorMismatch {
                    offset,
                    expected: selector,
                    raw,
                }
            } else {
                Fault::InvalidWord { offset, raw }
            };
            assert_eq!(p.capture(ChipId::Gp104, &mut io), Err(Error::Access(fault)));
            assert!(!p.recovery_required());
            assert_eq!((io.wpr, io.vpr), (5, 7));
        }
    }
}

#[test]
fn restore_readback_mismatch_blocks_new_capture() {
    for (at, offset, expected) in [(8, WPR_INDEX, 5), (13, VPR_INDEX, 7)] {
        let mut io = Model::new();
        io.bad_read = Some((at, 0));
        let mut p = Probe::new();
        assert_eq!(
            p.capture(ChipId::Gp104, &mut io),
            Err(Error::Restore {
                primary: None,
                failure: Fault::SelectorMismatch {
                    offset,
                    expected,
                    raw: 0
                },
            })
        );
        assert!(p.recovery_required());
        p.recover(&mut io).unwrap();
        assert!(!p.recovery_required());
    }
}

#[test]
fn vpr_scrub_is_observation_not_automatic_action() {
    let mut io = Model::new();
    io.vpr_scrub = true;
    let o = Probe::new().capture(ChipId::Gp104, &mut io).unwrap();
    assert_eq!(o.vpr_status, 0x12);
    assert_eq!(
        require_vpr_ready(Some(o.vpr_status)),
        Err(ReservationError::VprScrubRequired)
    );
    assert_eq!((io.wpr, io.vpr), (5, 7));
    assert_eq!(io.trace.len(), 13);
}

// Simulate provider scopes borrowing one persistent owner cell. No actual
// kernel lease or MMIO is exercised by this host model.
struct Owner {
    probe: Probe,
    io: Model,
}
impl Owner {
    fn new() -> Self {
        Self {
            probe: Probe::new(),
            io: Model::new(),
        }
    }
    fn session(&mut self) -> (&mut Probe, &mut Model) {
        (&mut self.probe, &mut self.io)
    }
}

#[test]
fn abandoned_session_does_not_clear_owner_recovery() {
    let mut owner = Owner::new();
    owner.io.fail = vec![7];
    {
        let (probe, io) = owner.session();
        assert!(matches!(
            probe.capture(ChipId::Gp104, io),
            Err(Error::Restore { .. })
        ));
    }
    {
        let (probe, io) = owner.session();
        let before = io.trace.len();
        assert_eq!(
            probe.capture(ChipId::Gp104, io),
            Err(Error::RecoveryRequired)
        );
        assert_eq!(io.trace.len(), before);
        probe.recover(io).unwrap();
    }
    let (probe, io) = owner.session();
    assert!(probe.capture(ChipId::Gp104, io).is_ok());
    assert_eq!((io.wpr, io.vpr), (5, 7));
}

#[test]
fn independent_owner_is_not_poisoned_by_first_owner() {
    let mut a = Owner::new();
    let mut b = Owner::new();
    a.io.fail = vec![12];
    assert!(matches!(
        a.probe.capture(ChipId::Gp104, &mut a.io),
        Err(Error::Restore { .. })
    ));
    assert!(b.probe.capture(ChipId::Gp106, &mut b.io).is_ok());
    assert!(a.probe.recovery_required());
    assert!(!b.probe.recovery_required());
    a.probe.recover(&mut a.io).unwrap();
    assert!(!a.probe.recovery_required());
}

#[test]
fn capacity_only_reads_once_without_selector_changes() {
    for chip in [
        ChipId::Gp102,
        ChipId::Gp104,
        ChipId::Gp106,
        ChipId::Gp107,
        ChipId::Gp108,
    ] {
        let mut io = Model::new();
        let probe = Probe::new();
        let capacity = probe.read_capacity(chip, &mut io).unwrap();
        assert_eq!(capacity.chip(), chip);
        assert_eq!(capacity.raw(), io.capacity);
        assert_eq!(io.trace, [Op::Read(LOCAL_MEMORY_RANGE)]);
        assert_eq!((io.wpr, io.vpr), (5, 7));
        assert!(!probe.recovery_required());
        let mut full = Probe::new();
        let mut full_io = Model::new();
        assert_eq!(full.capture(chip, &mut full_io).unwrap().capacity, capacity);
        assert_eq!(full_io.trace.len(), 13);
    }
}

#[test]
fn capacity_only_preserves_transport_and_capacity_errors() {
    let probe = Probe::new();
    let mut io = Model::new();
    assert_eq!(
        probe.read_capacity(ChipId::Gp100, &mut io),
        Err(Error::Capacity(CapacityError::UnsupportedChip(
            ChipId::Gp100
        )))
    );
    assert!(io.trace.is_empty());
    io.fail = vec![1];
    assert_eq!(
        probe.read_capacity(ChipId::Gp104, &mut io),
        Err(Error::Access(Fault::Io {
            offset: LOCAL_MEMORY_RANGE,
            write: false,
            error: -5
        }))
    );
    assert_eq!(io.trace, [Op::Read(LOCAL_MEMORY_RANGE)]);
    io.fail.clear();
    io.trace.clear();
    io.capacity = u32::MAX;
    assert_eq!(
        probe.read_capacity(ChipId::Gp104, &mut io),
        Err(Error::Capacity(CapacityError::FallenOffBus))
    );
    assert_eq!(io.trace, [Op::Read(LOCAL_MEMORY_RANGE)]);
    assert_eq!((io.wpr, io.vpr), (5, 7));
}

#[test]
fn capacity_only_refuses_pending_recovery_without_io() {
    let mut owner = Owner::new();
    owner.io.fail = vec![7];
    assert!(matches!(
        owner.probe.capture(ChipId::Gp104, &mut owner.io),
        Err(Error::Restore { .. })
    ));
    let before = owner.io.trace.len();
    assert_eq!(
        owner.probe.read_capacity(ChipId::Gp104, &mut owner.io),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(owner.io.trace.len(), before);
    owner.probe.recover(&mut owner.io).unwrap();
    let before = owner.io.trace.len();
    assert!(owner
        .probe
        .read_capacity(ChipId::Gp104, &mut owner.io)
        .is_ok());
    assert_eq!(&owner.io.trace[before..], &[Op::Read(LOCAL_MEMORY_RANGE)]);
}

/// Independent literal register model for the two-region original decoding.
/// Reuses the existing failure injection and selector restoration fixture.
struct WprModel {
    inner: Model,
    words: [u32; 6],
}
impl WprModel {
    fn new() -> Self {
        Self {
            inner: Model::new(),
            // Access nibbles (regions 1/2), then start/last pairs.
            words: [
                0xa50,
                0x5a1,
                0x0100_0072,
                0x0100_0083,
                0x0120_0094,
                0x0120_00a5,
            ],
        }
    }
}
impl Io for WprModel {
    type Error = i32;
    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        let raw = self.inner.read32(offset)?;
        if self
            .inner
            .bad_read
            .is_some_and(|(at, _)| at == self.inner.trace.len())
        {
            return Ok(raw);
        }
        if offset == WPR_INDEX {
            return Ok(self.words[self.inner.wpr as usize]);
        }
        Ok(raw)
    }
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), i32> {
        assert_eq!(offset, WPR_INDEX);
        assert!(value < 6);
        self.inner.write32(offset, value)
    }
}

#[test]
fn gp104_original_wpr_two_regions_and_access_nibbles() {
    use nv_rs_core::gpu::acr_wpr_region::Region;
    use Op::*;
    let mut io = WprModel::new();
    let mut probe = Probe::new();
    let observed = probe.observe_gp104_wpr(ChipId::Gp104, &mut io).unwrap();
    assert_eq!(observed.capacity.chip(), ChipId::Gp104);
    assert_eq!(
        observed.raw_reads,
        [
            io.words[2],
            io.words[3],
            io.words[0],
            io.words[1],
            io.words[4],
            io.words[5],
            io.words[0],
            io.words[1],
        ]
    );
    assert_eq!(
        observed.regions,
        [
            Region {
                start: 0x1_0000_7000,
                end: 0x1_0002_7fff,
                third: 5,
                fourth: 10
            },
            Region {
                start: 0x1_2000_9000,
                end: 0x1_2002_9fff,
                third: 10,
                fourth: 5
            },
        ]
    );
    assert_eq!(
        io.inner.trace,
        [
            Read(LOCAL_MEMORY_RANGE),
            Read(WPR_INDEX),
            Write(WPR_INDEX, 2),
            Read(WPR_INDEX),
            Write(WPR_INDEX, 3),
            Read(WPR_INDEX),
            Write(WPR_INDEX, 0),
            Read(WPR_INDEX),
            Write(WPR_INDEX, 1),
            Read(WPR_INDEX),
            Write(WPR_INDEX, 4),
            Read(WPR_INDEX),
            Write(WPR_INDEX, 5),
            Read(WPR_INDEX),
            Write(WPR_INDEX, 0),
            Read(WPR_INDEX),
            Write(WPR_INDEX, 1),
            Read(WPR_INDEX),
            Write(WPR_INDEX, 5),
            Read(WPR_INDEX),
        ]
    );
    assert_eq!((io.inner.wpr, io.inner.vpr), (5, 7));
    assert!(!probe.recovery_required());
}

#[test]
fn gp104_original_wpr_reversed_bounds_are_not_absence() {
    let mut io = WprModel::new();
    io.words[2] = 0x0100_0092;
    io.words[3] = 0x0100_0023;
    let observed = Probe::new()
        .observe_gp104_wpr(ChipId::Gp104, &mut io)
        .unwrap();
    assert_eq!(observed.raw_reads[0], 0x0100_0092);
    assert_eq!(observed.raw_reads[1], 0x0100_0023);

    // Reversed raw bounds remain available even when OBJACR
    // normalizes the returned start to zero.
    assert!(observed.raw_reads[0] >> 4 > observed.raw_reads[1] >> 4);

    assert_eq!(observed.regions[0].start, 0);
    assert_eq!(observed.regions[0].end, 0x1_0000_2000);
    assert_eq!(observed.regions[0].third, 5);
    assert_eq!(observed.regions[0].fourth, 10);
}

#[test]
fn gp104_original_wpr_transport_failure_retains_existing_recovery() {
    for fail in 1..=20 {
        let mut io = WprModel::new();
        io.inner.fail = vec![fail];
        let mut probe = Probe::new();
        let err = probe.observe_gp104_wpr(ChipId::Gp104, &mut io).unwrap_err();
        if fail >= 19 {
            assert!(matches!(err, Error::Restore { .. }));
            assert!(probe.recovery_required());
            let n = io.inner.trace.len();
            assert_eq!(
                probe.observe_gp104_wpr(ChipId::Gp104, &mut io),
                Err(Error::RecoveryRequired)
            );
            assert_eq!(
                probe.read_capacity(ChipId::Gp104, &mut io),
                Err(Error::RecoveryRequired)
            );
            assert_eq!(io.inner.trace.len(), n);
            probe.recover(&mut io).unwrap();
        } else {
            assert!(matches!(err, Error::Access(Fault::Io { error: -5, .. })));
        }
        assert!(!probe.recovery_required());
        assert_eq!((io.inner.wpr, io.inner.vpr), (5, 7));
    }
}

#[test]
fn gp104_original_wpr_rejects_unqualified_chip_and_invalid_readback() {
    let mut io = WprModel::new();
    let mut probe = Probe::new();
    assert_eq!(
        probe.observe_gp104_wpr(ChipId::Gp106, &mut io),
        Err(Error::Capacity(CapacityError::UnsupportedChip(
            ChipId::Gp106
        )))
    );
    assert!(io.inner.trace.is_empty());
    io.inner.bad_read = Some((12, 0xffffffff));
    assert_eq!(
        probe.observe_gp104_wpr(ChipId::Gp104, &mut io),
        Err(Error::Access(Fault::InvalidWord {
            offset: WPR_INDEX,
            raw: u32::MAX
        }))
    );
    assert_eq!(io.inner.wpr, 5);
    assert!(!probe.recovery_required());

    let mut io = WprModel::new();
    io.inner.bad_read = Some((20, 0));
    assert!(matches!(
        probe.observe_gp104_wpr(ChipId::Gp104, &mut io),
        Err(Error::Restore { .. })
    ));
    assert!(probe.recovery_required());
    probe.recover(&mut io).unwrap();
    assert!(!probe.recovery_required());
}

/// Independent two-bit VPR model: bits 2/3 are deliberately nonzero
/// data bits, not part of the modeled selector. Never a physical backend.
struct IndexedVprModel {
    inner: Model,
    words: [u32; 4],
}

impl IndexedVprModel {
    fn new() -> Self {
        let mut inner = Model::new();
        inner.vpr = 3;
        Self {
            inner,
            words: [0x0010_000c, 0x0020_000d, 0x1e, 0xf],
        }
    }
}

impl Io for IndexedVprModel {
    type Error = i32;

    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        let raw = self.inner.read32(offset)?;
        if self
            .inner
            .bad_read
            .is_some_and(|(at, _)| at == self.inner.trace.len())
        {
            return Ok(raw);
        }
        if offset == VPR_INDEX {
            return Ok(self.words[self.inner.vpr as usize]);
        }
        Ok(raw)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), i32> {
        if offset == VPR_INDEX {
            assert!(value < 4, "must not write unrelated readback bits");
        }
        self.inner.write32(offset, value)
    }
}

#[test]
fn gp104_indexed_vpr_two_bit_sequence_and_restore() {
    use Op::*;
    let mut io = IndexedVprModel::new();
    let mut p = Probe::new();
    let o = p.model_gp104_vpr_indexed(ChipId::Gp104, &mut io).unwrap();
    assert_eq!(o.raw, [0x0010_000c, 0x0020_000d, 0x1e]);
    assert_eq!(o.start, 0x1000_0000);
    assert_eq!(o.last_inclusive, 0x200f_ffff);
    assert!(o.flag);
    assert_eq!(
        io.inner.trace,
        [
            Read(VPR_INDEX),
            Write(VPR_INDEX, 0),
            Read(VPR_INDEX),
            Write(VPR_INDEX, 1),
            Read(VPR_INDEX),
            Write(VPR_INDEX, 2),
            Read(VPR_INDEX),
            Write(VPR_INDEX, 3),
            Read(VPR_INDEX),
        ]
    );
    assert_eq!((io.inner.wpr, io.inner.vpr), (5, 3));
    assert!(!p.recovery_required());
}

#[test]
fn gp104_indexed_vpr_failure_at_each_operation() {
    for fail in 1..=9 {
        let mut io = IndexedVprModel::new();
        io.inner.fail = vec![fail];
        let mut p = Probe::new();
        let err = p
            .model_gp104_vpr_indexed(ChipId::Gp104, &mut io)
            .unwrap_err();
        if fail >= 8 {
            assert!(matches!(err, Error::Restore { .. }));
            assert!(p.recovery_required());
            let n = io.inner.trace.len();
            assert_eq!(
                p.model_gp104_vpr_indexed(ChipId::Gp104, &mut io),
                Err(Error::RecoveryRequired)
            );
            assert_eq!(
                p.observe_gp104_wpr(ChipId::Gp104, &mut io),
                Err(Error::RecoveryRequired)
            );
            assert_eq!(
                p.read_capacity(ChipId::Gp104, &mut io),
                Err(Error::RecoveryRequired)
            );
            assert_eq!(io.inner.trace.len(), n);
            p.recover(&mut io).unwrap();
        } else {
            assert!(matches!(err, Error::Access(Fault::Io { error: -5, .. })));
        }
        assert!(!p.recovery_required());
        assert_eq!((io.inner.wpr, io.inner.vpr), (5, 3));
    }
}

#[test]
fn gp104_indexed_vpr_retains_mask_and_both_failures() {
    let mut io = IndexedVprModel::new();
    io.inner.fail = vec![2, 3, 4];
    let mut p = Probe::new();
    let fault = Fault::Io {
        offset: VPR_INDEX,
        write: true,
        error: -5,
    };
    assert_eq!(
        p.model_gp104_vpr_indexed(ChipId::Gp104, &mut io),
        Err(Error::Restore {
            primary: Some(fault),
            failure: fault
        })
    );
    assert!(p.recovery_required());
    assert_eq!(p.recover(&mut io), Err(fault));
    assert!(p.recovery_required());
    p.recover(&mut io).unwrap();
    assert!(!p.recovery_required());
    assert_eq!(io.inner.vpr, 3);
    assert_eq!(
        &io.inner.trace[4..],
        &[Op::Write(VPR_INDEX, 3), Op::Read(VPR_INDEX)]
    );
}

#[test]
fn gp104_indexed_vpr_refuses_invalid_or_mismatched_readback() {
    for raw in [u32::MAX, 0xbad0_0001, 1] {
        let mut io = IndexedVprModel::new();
        io.inner.bad_read = Some((3, raw));
        let mut p = Probe::new();
        let fault = if raw == 1 {
            Fault::SelectorMismatch {
                offset: VPR_INDEX,
                expected: 0,
                raw,
            }
        } else {
            Fault::InvalidWord {
                offset: VPR_INDEX,
                raw,
            }
        };
        assert_eq!(
            p.model_gp104_vpr_indexed(ChipId::Gp104, &mut io),
            Err(Error::Access(fault))
        );
        assert_eq!(io.inner.vpr, 3);
        assert!(!p.recovery_required());
    }
    let mut io = IndexedVprModel::new();
    io.inner.bad_read = Some((9, 0xe));
    let mut p = Probe::new();
    assert_eq!(
        p.model_gp104_vpr_indexed(ChipId::Gp104, &mut io),
        Err(Error::Restore {
            primary: None,
            failure: Fault::SelectorMismatch {
                offset: VPR_INDEX,
                expected: 3,
                raw: 0xe
            },
        })
    );
    assert!(p.recovery_required());
    p.recover(&mut io).unwrap();
    assert!(!p.recovery_required());
}

#[test]
fn gp104_indexed_vpr_no_absence_or_other_chip_inference() {
    let mut io = IndexedVprModel::new();
    let mut p = Probe::new();
    assert_eq!(
        p.model_gp104_vpr_indexed(ChipId::Gp106, &mut io),
        Err(Error::Capacity(CapacityError::UnsupportedChip(
            ChipId::Gp106
        )))
    );
    assert!(io.inner.trace.is_empty());
    io.inner.bad_read = Some((1, u32::MAX));
    assert_eq!(
        p.model_gp104_vpr_indexed(ChipId::Gp104, &mut io),
        Err(Error::Access(Fault::InvalidWord {
            offset: VPR_INDEX,
            raw: u32::MAX
        }))
    );
    assert_eq!(io.inner.trace, [Op::Read(VPR_INDEX)]);
    assert!(!p.recovery_required());
    io.inner.bad_read = None;
    io.inner.trace.clear();
    io.words = [0x0020_000c, 0x0010_000d, 0xe, 0xf];
    let o = p.model_gp104_vpr_indexed(ChipId::Gp104, &mut io).unwrap();
    assert!(o.start > o.last_inclusive);
    assert!(!o.flag);
    assert_eq!(o.raw, [0x0020_000c, 0x0010_000d, 0xe]);
    assert_eq!(io.inner.vpr, 3);
}

/// Combined synthetic backend using the existing fault-injection model.
/// This is not a physical GP104 transport.
struct CombinedProtectionModel {
    inner: Model,
    wpr_words: [u32; 6],
    vpr_words: [u32; 4],
}

impl CombinedProtectionModel {
    fn new() -> Self {
        let mut inner = Model::new();
        inner.vpr = 3;

        Self {
            inner,
            wpr_words: WprModel::new().words,
            vpr_words: IndexedVprModel::new().words,
        }
    }
}

impl Io for CombinedProtectionModel {
    type Error = i32;

    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        let raw = self.inner.read32(offset)?;

        if self
            .inner
            .bad_read
            .is_some_and(|(at, _)| at == self.inner.trace.len())
        {
            return Ok(raw);
        }

        match offset {
            WPR_INDEX => Ok(self.wpr_words[self.inner.wpr as usize]),
            VPR_INDEX => Ok(self.vpr_words[self.inner.vpr as usize]),
            LOCAL_MEMORY_RANGE => Ok(raw),
            _ => panic!("unexpected register"),
        }
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), i32> {
        match offset {
            WPR_INDEX => assert!(value < 6),
            VPR_INDEX => assert!(value < 4),
            _ => panic!("unexpected register"),
        }

        self.inner.write32(offset, value)
    }
}

#[test]
fn gp104_grouped_capture_projects_three_candidates() {
    use nv_rs_core::mmu::gp10x_reservations::{Gp104ProtectionCandidates, ProtectionCandidate};

    let mut io = CombinedProtectionModel::new();
    let mut probe = Probe::new();

    let (wpr, vpr) = probe
        .model_gp104_protections(ChipId::Gp104, &mut io)
        .unwrap();

    let candidates =
        Gp104ProtectionCandidates::from_raw(wpr.capacity, wpr.raw_reads, vpr.raw).unwrap();

    assert_eq!(candidates.wpr_words, wpr.raw_reads);
    assert_eq!(candidates.vpr, vpr);

    assert!(matches!(
        candidates.wpr_bounds[0],
        ProtectionCandidate::Bounds(_)
    ));
    assert!(matches!(
        candidates.wpr_bounds[1],
        ProtectionCandidate::Bounds(_)
    ));
    assert!(matches!(
        candidates.vpr_bounds,
        ProtectionCandidate::Bounds(_)
    ));

    assert_eq!(io.inner.trace.len(), 29);

    assert_eq!(
        io.inner
            .trace
            .iter()
            .filter(|op| **op == Op::Read(LOCAL_MEMORY_RANGE))
            .count(),
        1
    );

    assert_eq!(
        &io.inner.trace[18..21],
        &[
            Op::Write(WPR_INDEX, 5),
            Op::Read(WPR_INDEX),
            Op::Read(VPR_INDEX),
        ]
    );

    assert_eq!((io.inner.wpr, io.inner.vpr), (5, 3));
    assert!(!probe.recovery_required());
}

#[test]
fn gp104_grouped_capture_failure_at_every_operation() {
    for fail in 1..=29 {
        let mut io = CombinedProtectionModel::new();
        io.inner.fail = vec![fail];

        let mut probe = Probe::new();

        let error = probe
            .model_gp104_protections(ChipId::Gp104, &mut io)
            .unwrap_err();

        // A failed WPR observation must never begin VPR.
        if fail <= 20 {
            assert!(!io
                .inner
                .trace
                .iter()
                .any(|op| { matches!(*op, Op::Read(VPR_INDEX) | Op::Write(VPR_INDEX, _)) }));
        }

        if [19, 20, 28, 29].contains(&fail) {
            assert!(matches!(error, Error::Restore { .. }));
            assert!(probe.recovery_required());

            let count = io.inner.trace.len();

            assert_eq!(
                probe.model_gp104_protections(ChipId::Gp104, &mut io,),
                Err(Error::RecoveryRequired)
            );

            assert_eq!(io.inner.trace.len(), count);

            probe.recover(&mut io).unwrap();
        } else {
            assert!(matches!(error, Error::Access(Fault::Io { error: -5, .. })));
        }

        assert!(!probe.recovery_required());
        assert_eq!((io.inner.wpr, io.inner.vpr), (5, 3), "failure at {fail}");
    }

    println!(
        "NVDRIVER_NVI3_0B3C3A_FAILURE_MATRIX=PASS \
         operations=29 restore_failure_cases=4"
    );
}

#[test]
fn gp104_grouped_capture_refuses_foreign_chip_before_io() {
    let mut io = CombinedProtectionModel::new();

    let mut probe = Probe::new();

    assert_eq!(
        probe.model_gp104_protections(ChipId::Gp106, &mut io,),
        Err(Error::Capacity(CapacityError::UnsupportedChip(
            ChipId::Gp106
        )))
    );

    assert!(io.inner.trace.is_empty());
    assert!(!probe.recovery_required());
}

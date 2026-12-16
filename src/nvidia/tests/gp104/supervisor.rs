//! Run the real dispatcher and console transaction on the mock register
//! bank. Only the test device can supply or withhold the pending IRQs.
use super::super::gpu::{GpuRegisters, LockedGpuRegisters};
use super::*;

fn capture<'a>(
    guard: &mut LockedGpuRegisters,
    id: &'a Cell<CaptureId>,
    control: &'a Control,
    fault: &'static str,
) -> Session<Owner<'a>> {
    let services = Owner {
        id,
        control,
        cases: [0; 7],
        fault,
    };
    let bios = Bios {
        restore_bit: false,
        record_bit: false,
        blocked: false,
        option: false,
        selector: 0xff,
    };
    let lease = guard.gpu;
    unsafe { Session::capture(&lease, guard, id.get(), bios, services) }.unwrap()
}

fn saved<'a>(
    guard: &mut LockedGpuRegisters,
    id: &'a Cell<CaptureId>,
    control: &'a Control,
    fault: &'static str,
) -> Session<Owner<'a>> {
    let mut txn = capture(guard, id, control, fault);
    unsafe { txn.finish_save(guard) }.unwrap();
    txn
}

fn setup() -> (LockedGpuRegisters, Cell<CaptureId>) {
    let f = posted_gp104(&mut loader());
    let mut guard = f.guard;
    channel(&mut guard.io);
    guard.io.registers.extend([
        (0x619e04, 1),
        (0x619e08, 0xface0102),
        (0x619e0c, 0xbeef0000),
    ]);
    (guard, Cell::new(f.owner.id))
}

fn acks(trace: &[Event]) -> Vec<u32> {
    trace
        .iter()
        .filter_map(|&(op, x, v)| (op == "w" && x == 0x6100ac).then_some(v))
        .collect()
}

#[test]
fn worker_is_unique_and_must_match_the_pending_generation() {
    let (mut g, id) = setup();
    let control = Control {
        deferred: true,
        ..Control::default()
    };
    let mut txn = saved(&mut g, &id, &control, "");
    let key = id.get();
    let foreign = CaptureId {
        generation: 2.try_into().unwrap(),
        ..key
    };
    assert_eq!(unsafe { txn.worker(&mut g, key) }, Err(Failure::Sequence));
    TRACE.set(Some(Vec::new()));
    assert_eq!(unsafe { txn.resume(&mut g) }, Ok(Outcome::Waiting));
    assert_eq!(acks(&TRACE.take().unwrap()), [1]);
    let original = g.io.clone();
    assert_eq!(unsafe { txn.resume(&mut g) }, Ok(Outcome::Waiting));
    assert_eq!(
        unsafe { txn.worker(&mut g, foreign) },
        Err(Failure::Foreign)
    );
    id.set(foreign);
    assert_eq!(unsafe { txn.worker(&mut g, key) }, Err(Failure::Foreign));
    id.set(key);
    assert_eq!(g.io, original);
    assert_eq!(unsafe { txn.worker(&mut g, key) }, Ok(Outcome::Waiting));
    assert_eq!(unsafe { txn.worker(&mut g, key) }, Err(Failure::Sequence));
    control.remaining.set(true);
    TRACE.set(Some(Vec::new()));
    assert_eq!(unsafe { txn.resume(&mut g) }, Ok(Outcome::Waiting));
    let events = TRACE.take().unwrap();
    assert_eq!(acks(&events), [2, 4]);
    assert!(events.iter().all(|e| e.0 != "event"));
    assert!(g.slot.display_return_pending());
    assert_eq!(g.io.registers[&0x619e0c], 0xbeef0102);
    // If VT_PRE ran twice the second transfer would lose these bytes.
    assert_eq!(g.io.registers[&0x619e08], 0xface0000);
    control.remaining.set(false);
    TRACE.set(Some(Vec::new()));
    assert_eq!(unsafe { txn.resume(&mut g) }, Ok(Outcome::Returned));
    assert!(acks(&TRACE.take().unwrap()).is_empty());
    assert_eq!(*control.notifications.borrow(), [34, 35, 36]);
    assert_eq!(g.io.registers[&0x619e0c], 0xbeef0102);
    assert_eq!(unsafe { txn.resume(&mut g) }, Err(Failure::Foreign));
}

#[test]
fn lost_or_unexpected_events_and_partial_callbacks_keep_exclusion() {
    for fault in [
        "profile",
        "order",
        "gone",
        "poison",
        "detail",
        "gate",
        "submit",
        "bus",
        "sub_b0",
        "apply",
        "sample",
        "convert",
        "methods",
        "assembly",
        "armed",
        "other",
        "init",
        "timer",
        "relax",
        "sub_b8",
        "sub_278",
        "notify36",
        "duplicate",
    ] {
        let (mut g, id) = setup();
        let control = Control {
            deferred: fault == "submit",
            ..Control::default()
        };
        let mut txn = saved(&mut g, &id, &control, fault);
        match fault {
            "order" => g.io.events[0] = 4,
            "gone" => g.io.events[1] = 0,
            "poison" => g.io.events[0] = 0xbad00001,
            "duplicate" => g.io.events[4] = 2,
            "detail" => {
                g.io.registers.insert(0x6109d4, 1);
            }
            "gate" => {
                g.io.registers.insert(0x6194e8, 0);
            }
            "armed" => {
                g.io.registers.insert(0x660220, 0x801);
            }
            "assembly" => {
                g.io.registers.insert(0x640220, 0x900);
            }
            "other" => {
                g.io.registers.insert(0x660240, 0x901);
            }
            "methods" => {
                g.io.registers.insert(0x660530, 1);
            }
            _ => {}
        }
        TRACE.set(Some(Vec::new()));
        assert!(unsafe { txn.resume(&mut g) }.is_err(), "{fault}");
        let events = TRACE.take().unwrap();
        assert!(events.iter().all(|e| e.0 != "event"));
        if matches!(fault, "profile" | "order" | "gone" | "poison") {
            assert!(!events.iter().any(|e| e.0 == "w"));
        }
        if fault == "duplicate" {
            assert_eq!(acks(&events), [1, 2]);
        }
        if fault == "submit" {
            assert_eq!(*control.notifications.borrow(), [34]);
        }
        assert!(g.slot.display_return_pending());
        let before = g.io.clone();
        assert_eq!(unsafe { txn.resume(&mut g) }, Err(Failure::Interrupted));
        assert_eq!(g.io, before);
    }
}

#[test]
fn bounded_wait_cannot_certify_a_missing_irq() {
    for fault in ["disabled", "atomic", "quiet", "late", "busy", "no_zero"] {
        let (mut g, id) = setup();
        let control = Control::default();
        control.busy.set(fault == "busy");
        if fault == "no_zero" {
            g.io.events.clear();
        }
        if fault == "quiet" {
            g.io.events.truncate(2);
        }
        if fault == "late" {
            control.expire.set(true);
        }
        let mut txn = saved(&mut g, &id, &control, fault);
        TRACE.set(Some(Vec::new()));
        let result = unsafe { txn.resume(&mut g) };
        let events = TRACE.take().unwrap();
        assert!(events.iter().all(|e| e.0 != "event"));
        assert!(g.slot.display_return_pending());
        assert_eq!(g.io.registers[&0x619e0c], 0xbeef0000);
        match fault {
            "busy" => {
                assert_eq!(result, Err(Failure::Wait(0xffff)));
                assert!(events.is_empty());
            }
            "atomic" => assert_eq!(result, Err(Failure::Wait(0x10005))),
            _ => assert_eq!(result, Ok(Outcome::Waiting)),
        }
        if fault == "quiet" {
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.0 == "r" && e.1 == 0x6100ac)
                    .count(),
                6
            );
            g.io.events.extend([2, 2, 4, 4]);
        } else if fault == "late" {
            assert_eq!(acks(&events), [1, 2]);
        } else {
            continue;
        }
        assert_eq!(unsafe { txn.resume(&mut g) }, Ok(Outcome::Returned));
        assert_eq!(*control.notifications.borrow(), [34, 35, 36]);
    }
}

fn reference_case(fields: [u8; 4], events: &[(&str, u32, u32)]) {
    let [queue, extended, changed, delay] = fields;
    let (mut g, id) = setup();
    let (init, events) = events.split_at(17);
    // Only the first value of each register seeds the bank. Subsequent
    // values must result from Rust writes. IRQ arrival is a device input.
    g.io = GpuRegisters::default();
    for &(op, reg, value) in init.iter().chain(events) {
        if op != "r" {
            continue;
        }
        if reg == 0x6194e8 && g.io.vga.len() < 3 {
            g.io.vga.push_back(value);
        } else if reg == 0x6100ac {
            g.io.events.push_back(value);
        } else {
            g.io.registers.entry(reg).or_insert(value);
        }
    }
    if queue != 2 {
        assert_eq!(g.io.registers[&0x660220], 0x901 ^ u32::from(changed));
    }
    let control = Control {
        deferred: queue != 0,
        extended: extended != 0,
        expire: Cell::new(delay != 0),
        ..Control::default()
    };
    TRACE.set(Some(Vec::new()));
    let mut txn = saved(
        &mut g,
        &id,
        &control,
        if queue == 2 { "submit" } else { "" },
    );
    let setup_trace = TRACE.take().unwrap();
    // Exactly 12 PRE reads and 13 POST entries before the Core blocks.
    assert_eq!(&setup_trace[25..], init);
    assert!(g.io.vga.is_empty());
    TRACE.set(Some(Vec::new()));
    let mut result = unsafe { txn.resume(&mut g) };
    if queue == 1 {
        assert_eq!(result, Ok(Outcome::Waiting));
        assert_eq!(
            unsafe { txn.worker(&mut g, id.get()) },
            Ok(Outcome::Waiting)
        );
        result = unsafe { txn.resume(&mut g) };
    }
    if delay != 0 {
        assert_eq!(result, Ok(Outcome::Waiting));
        assert!(g.slot.display_return_pending());
        assert_eq!(*control.notifications.borrow(), [34, 35]);
        result = unsafe { txn.resume(&mut g) };
    }
    let actual = TRACE.take().unwrap();
    let end = if queue == 2 {
        assert_eq!(result, Err(Failure::Io(NvStatus::STATE_IN_USE)));
        assert_eq!(*control.notifications.borrow(), [34]);
        assert!(g.slot.display_return_pending());
        actual.len()
    } else {
        assert_eq!(result, Ok(Outcome::Returned));
        assert_eq!(*control.notifications.borrow(), [34, 35, 36]);
        assert_eq!(g.io.registers[&0x619e0c], 1);
        assert_eq!(g.io.registers[&0x619e08], 0);
        actual.iter().position(|e| e.0 == "event").unwrap()
    };
    assert!(g.io.events.is_empty());
    assert_eq!(end, events.len(), "{fields:?}");
    for (i, (a, b)) in actual[..end].iter().zip(events).enumerate() {
        assert_eq!(a, b, "{fields:?} at {i}");
    }
}

#[test]
fn paired_register_updates_and_optional_580_replay() {
    // Exercise nontrivial fields even on hosts without private captures.
    let (mut g, id) = setup();
    let control = Control {
        extended: true,
        ..Control::default()
    };
    g.io.registers.extend([
        (0x62c064, 0xdead0001),
        (0x62c864, 0x1200003f),
        (0xe610, 0x20),
        (0xe61c, 0x40),
        (0x620828, 0x1234),
        (0x620834, 0x5555),
        (0x616300, 0xdeadbeef),
    ]);
    let mut txn = saved(&mut g, &id, &control, "");
    assert_eq!(unsafe { txn.resume(&mut g) }, Ok(Outcome::Returned));
    for (reg, value) in [
        (0x62c064, 63),
        (0x62c864, 0x1200003f),
        (0xe610, 0x2f),
        (0xe61c, 0x4f),
        (0x620828, 0x1230),
        (0x620834, 0x5550),
        (0x616300, 0xdead8000),
    ] {
        assert_eq!(g.io.registers[&reg], value);
    }
    let Some(path) = std::env::var_os("NV_RS_GP104_SUPERVISOR_ORACLE") else {
        return;
    };
    let data = std::fs::read_to_string(path).unwrap();
    let mut lines = data.lines();
    let mut counts = [0; 18];
    let mut totals = [0; 3];
    while let Some(header) = lines.next() {
        let fields: [u8; 4] = header
            .strip_prefix("SV START ")
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let [q, e, c, d] = fields;
        assert!(q <= 2 && e <= 1 && c <= 1 && d <= 1 && (q != 2 || (c == 0 && d == 0)));
        let index = if q == 2 {
            16 + e
        } else {
            8 * q + 4 * e + 2 * c + d
        };
        counts[usize::from(index)] += 1;
        let mut events = vec![];
        loop {
            let line = lines.next().unwrap();
            if line == "SV EVENTS" {
                assert_eq!(events.len(), 17);
                continue;
            }
            if line == "SV END" {
                break;
            }
            let mut fields = line.strip_prefix("SV ").unwrap().split_whitespace();
            let op = fields.next().unwrap();
            let reg = fields.next().unwrap().parse().unwrap();
            let value = fields.next().unwrap().parse().unwrap();
            assert!(fields.next().is_none());
            totals[match op {
                "r" => 0,
                "w" => 1,
                _ => 2,
            }] += 1;
            events.push((op, reg, value));
        }
        reference_case(fields, &events);
    }
    assert_eq!(counts, [2; 18]);
    assert_eq!(totals, [16984, 1756, 1184]);
    eprintln!(
        "GP104_SUPERVISOR_580=36/36 READS={} WRITES={} SERVICES={}",
        totals[0], totals[1], totals[2]
    );
}

#[test]
fn restored_core_uses_the_captured_field_and_reads_back_the_destination() {
    for old in 0..8 {
        for saved_field in 0..8 {
            let (mut g, id) = setup();
            let keep = old & 1 != 0;
            let control = Control {
                keep_e600: keep,
                ..Control::default()
            };
            g.io.registers.extend([
                (0xe2f0, (old << 24) | 0x234),
                (0xe2f4, saved_field << 24),
                (0xe600, 0x12e000e1),
            ]);
            let mut txn = saved(&mut g, &id, &control, "");
            g.io.registers.insert(0xe2f4, 0x76543210);
            TRACE.set(Some(Vec::new()));
            assert_eq!(unsafe { txn.resume(&mut g) }, Ok(Outcome::Returned));
            let t = TRACE.take().unwrap();
            // The final VT_PRE also clears +8. Find the end of event 2
            // independently, before the console switch.
            let stop = t.iter().position(|e| e.0 == "event").unwrap();
            let j = t[..stop]
                .iter()
                .rposition(|e| e.0 == "w" && e.1 == 0x619e38)
                .unwrap();
            assert_eq!(t[j + 1], ("r", 0x619e0c, 0xbeef0102));
            assert_eq!(t[j + 2].1, 0x619e04);
            assert_eq!(g.io.registers[&0xe2f0], (saved_field << 24) | 0x08000274);
            assert_eq!(g.io.registers[&0xe2f4], (saved_field << 24) | 0x78543250);
            assert_eq!(
                g.io.registers[&0xe600],
                if keep { 0x12e000e1 } else { 0x12000001 }
            );
        }
    }
}

#[test]
fn vga_timeout_even_on_the_final_sample_never_reissues_the_request() {
    for fault in [
        "busy", "request", "gate", "deadline", "yield", "mismatch", "stuck", "extra", "config",
        "field",
    ] {
        let (mut g, id) = setup();
        let control = Control::default();
        let mut txn = capture(&mut g, &id, &control, fault);
        match fault {
            "busy" => {
                g.io.registers.insert(0x610490, 0x48070089);
            }
            "gate" => g.io.vga[0] = 0x801,
            "deadline" => g.io.vga = [0x803, 0x800].into(),
            "mismatch" => g.io.vga[2] = 0x801,
            "stuck" => g.io.vga = [0x803, 0x802, 0x802, 0x802, 0x802].into(),
            "extra" => {
                g.io.registers.insert(0x610008, 0x987d0002);
            }
            "field" => {
                g.io.registers.insert(0xe2f4, u32::MAX);
            }
            _ => {}
        }
        TRACE.set(Some(Vec::new()));
        let result = unsafe { txn.finish_save(&mut g) };
        let events = TRACE.take().unwrap();
        assert!(result.is_err(), "{fault}");
        if fault == "deadline" {
            assert_eq!(result, Err(Failure::Wait(0x65)));
        }
        if fault == "stuck" {
            assert_eq!(result, Err(Failure::Clock(delay::Error::SafetyLimit)));
        }
        let issued = !matches!(fault, "busy" | "request" | "gate");
        assert_eq!(
            events
                .iter()
                .filter(|e| e.0 == "w" && e.1 == 0x6194e8)
                .count(),
            usize::from(issued)
        );
        assert!(g.slot.display_return_pending());
        assert!(acks(&events).is_empty());
        let before = g.io.clone();
        assert_eq!(unsafe { txn.finish_save(&mut g) }, Err(Failure::Sequence));
        assert_eq!(unsafe { txn.resume(&mut g) }, Err(Failure::Interrupted));
        assert_eq!(before, g.io);
    }
}

#[path = "channel.rs"]
mod core_channel;

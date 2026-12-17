use super::*;
use crate::{
    edp_mock::{shadow, Bank},
    gpu::GpuRegisters,
};

fn device() -> GpuRegisters {
    let mut io = GpuRegisters::default();
    io.aux = Some(Bank::new());
    io.timer_step = 1280;
    io
}
fn bank(io: &mut GpuRegisters) -> &mut Bank {
    io.aux.as_mut().unwrap()
}

#[test]
fn edp_rejects_retargeted_or_truncated_shadow() {
    let rom = shadow();
    check_rom(&rom).unwrap();
    assert!(check_rom(&rom[..rom.len() - 1]).is_err());
    for idx in [
        0x1a6, 0x5500, 0x5506, 0x55a2, 0x569f, 0x4d39, 0xc07b, 0xc087,
    ] {
        let mut changed = rom.clone();
        changed[idx] = changed[idx].wrapping_add(1);
        changed[500] = changed[500].wrapping_sub(1);
        assert!(check_rom(&changed).is_err());
    }
    if let Some(path) = std::env::var_os("NV_RS_GP104_EDP_SHADOW") {
        check_rom(&std::fs::read(path).unwrap()).unwrap();
        println!("EDP_PRIVATE_SHADOW=OK");
    }
}

#[test]
fn edp_required_lanes_and_alignment_cannot_be_inferred_from_vbe() {
    for lanes in [1, 2, 4] {
        let mut io = device();
        bank(&mut io).config = 0x8014 | (lanes << 8);
        let receiver = Receiver::capture(&mut io).unwrap();
        let mask = 0x17777;
        for bit in 0..17 {
            let b = bank(&mut io);
            b.reply = mask & !(1 << bit);
            let required = bit == 16 || (bit / 4 < lanes && bit % 4 < 3);
            assert_eq!(
                receiver.wake(&mut io).is_err(),
                required,
                "lanes={lanes} bit={bit}"
            );
        }
        bank(&mut io).reply = 0x00ff_ffff;
        assert!(receiver.verify(&mut io).is_err());
        let b = bank(&mut io);
        assert!(b.wakes.is_empty());
        b.reply = mask;
        b.config ^= 0x80;
        assert!(receiver.verify(&mut io).is_err());
    }
    for (caps, config) in [
        (0x841410, 0x8414),
        (0x821412, 0x8414),
        (0x841412, 0x8314),
        (0x841412, 0x841e),
        (0x841412, 0x218414),
    ] {
        let mut io = device();
        bank(&mut io).caps = caps;
        bank(&mut io).config = config;
        assert!(Receiver::capture(&mut io).is_err());
    }
}

#[test]
fn edp_power_is_masked_timed_and_does_not_repeat_an_uncertain_write() {
    for (fault, power, count, ok) in [
        ("", 1, 0, true),
        ("", 2, 2, true),
        ("", 0xa5, 2, true),
        ("", 7, 0, false),
        ("edp_nack", 2, 1, false),
        ("write_count", 2, 2, true),
        ("invalid_count", 2, 1, false),
        ("asleep", 2, 2, false),
        ("short", 2, 0, false),
    ] {
        let mut io = device();
        let receiver = Receiver::capture(&mut io).unwrap();
        io.registers.insert(TIME_LO, 0xfffe0000);
        let b = bank(&mut io);
        b.trace.clear();
        b.power = power;
        b.fault = fault;
        b.words.insert(POLLING, 0x45661234);
        b.words.insert(0xd9b4, 0x12340000);
        assert_eq!(receiver.wake(&mut io).is_ok(), ok, "{fault} {power}");
        let b = bank(&mut io);
        assert_eq!(b.wakes, vec![(power as u8 & 0xf8) | 1; count]);
        assert_eq!(b.words[&POLLING], 0x45661234);
        assert_eq!(b.words[&CTRL] & 0x00710000, 0);
        assert!(b.trace.contains(&('w', POLLING, 0x45661235)));
        if count == 2 {
            assert!(io.registers[&TIME_LO].wrapping_sub(0xfffe0000) >= 2_000_000);
        }
    }
}

#[test]
fn edp_timer_accepts_valid_bad_prefix_and_rejects_unstable_words() {
    // At 0xbad00100 the common register filter used to abort the
    // transaction before the lane status could be sampled.
    for start in [0xbacfff00, 0xbad00100, 0xbadfffe0, 0xffffffe0] {
        let mut io = device();
        io.registers.insert(TIME_LO, start);
        let receiver = Receiver::capture(&mut io).unwrap();
        bank(&mut io).power = 2;
        receiver.wake(&mut io).unwrap();
        assert_eq!(bank(&mut io).wakes, [1, 1]);
        assert_eq!(bank(&mut io).status_samples, 4);
    }
    for (start, step) in [
        (0xbad00101, 1280),
        (u32::MAX, 1280),
        (0, 1281),
        (32, 0xffffffe0),
    ] {
        let mut io = device();
        io.registers.insert(TIME_LO, start);
        io.timer_step = step;
        assert!(Receiver::capture(&mut io).is_err());
        assert!(bank(&mut io).trace.iter().all(|(op, _, _)| *op == 'r'));
    }
}

#[test]
fn edp_busy_channel_stalled_timer_and_lost_grant_are_bounded() {
    for (reg, bit) in [
        (POLLING, 16),
        (STATUS, 20),
        (STATUS, 21),
        (STATUS, 22),
        (STATUS, 23),
    ] {
        let mut io = device();
        bank(&mut io).words.insert(reg, 1 << bit);
        assert!(Receiver::capture(&mut io).is_err());
        assert!(bank(&mut io).trace.iter().all(|(op, _, _)| *op == 'r'));
    }
    for (word, step) in [
        (0, 0),
        (0x100000, 1280),
        (0x07700000, 1280),
        (0x80000000, 1280),
    ] {
        let mut io = device();
        io.timer_step = step;
        bank(&mut io).words.insert(CTRL, word);
        assert!(Receiver::capture(&mut io).is_err());
        let b = bank(&mut io);
        assert_eq!(&b.trace[..2], &[('r', POLLING, 0), ('r', STATUS, 0)]);
        assert!(b.trace[2..].len() <= 1000);
        assert!(b.trace[2..].iter().all(|&(_, reg, _)| reg == CTRL));
        assert!(b.trace.iter().all(|(op, _, _)| *op == 'r'));
    }
    let mut io = device();
    bank(&mut io).fault = "no_grant";
    assert!(Receiver::capture(&mut io).is_err());
    assert_eq!(bank(&mut io).words[&CTRL], 0);
    assert!(!bank(&mut io).words.contains_key(&POLLING));
    let mut io = device();
    bank(&mut io).words.insert(0xd654, 0x4000);
    assert!(Receiver::capture(&mut io).is_err());
    assert!(!bank(&mut io).words.contains_key(&0xd9a0));
    assert_eq!(bank(&mut io).words[&CTRL] & REQ, 0);
    let mut io = device();
    bank(&mut io).latency = 1001;
    assert!(Receiver::capture(&mut io).is_err());
    let b = bank(&mut io);
    assert_eq!(b.words[&CTRL] & (REQ | BUSY), REQ | BUSY);
    assert!(!b
        .trace
        .iter()
        .any(|&(op, reg, _)| op == 'w' && reg == STATUS));
    assert!(b.wakes.is_empty());
}

#[test]
#[ignore = "requires private VBE input via tools/gp104/emulate_edp.py"]
fn edp_compare_receiver_wake_to_vbe() {
    let path = std::env::var_os("NV_RS_GP104_EDP_ORACLE").unwrap();
    let expected = std::fs::read_to_string(path).unwrap();
    let mut lines = expected.lines();
    let mut events = 0;
    let mut padding = 0;
    for power in [2, 0xa5] {
        for latency in [0, 2] {
            let mut io = device();
            let b = bank(&mut io);
            b.power = power;
            b.latency = latency;
            let receiver = Receiver {
                caps: b.caps,
                config: b.config,
            };
            receiver.wake(&mut io).unwrap();
            let mut trace = bank(&mut io).trace.iter().copied();
            assert_eq!(lines.next().unwrap(), format!("CASE {power} {latency}"));
            for phase in 0..4 {
                // In addition to the VBE path Rust refuses a competing
                // automatic DPCD owner and a non-idle AUX engine.
                assert_eq!(trace.next(), Some(('r', POLLING, 0)));
                assert_eq!(trace.next(), Some(('r', STATUS, 0)));
                loop {
                    let (op, addr, word) = trace.next().unwrap();
                    // ROM bbf9 copies four stack words. CTRL declares ONE
                    // byte. The second D0 contains stale stack bytes in
                    // words 2/3. Check both raw values explicitly and
                    // require the driver to zero the unused words.
                    let original = match (phase, op, addr) {
                        (3, 'w', 0xd988) => {
                            assert_eq!(word, 0);
                            padding += 1;
                            if latency == 0 {
                                0x2b80_0000
                            } else {
                                0xdf80_0000
                            }
                        }
                        (3, 'w', 0xd98c) => {
                            assert_eq!(word, 0);
                            padding += 1;
                            0x323d_0202
                        }
                        _ => word,
                    };
                    assert_eq!(
                        lines.next().unwrap(),
                        format!("{op} {addr:04x} {original:08x}")
                    );
                    events += 1;
                    if (op, addr, word) == ('w', POLLING, 0) {
                        // Rust also checks timeout restoration and ownership
                        // release before allowing the next transaction.
                        assert_eq!(trace.next(), Some(('r', POLLING, 0)));
                        let ('r', CTRL, v) = trace.next().unwrap() else {
                            panic!("release");
                        };
                        assert_eq!(v & 0x07710000, 0);
                        break;
                    }
                }
            }
        }
    }
    assert!(lines.next().is_none());
    assert_eq!(events, 352);
    assert_eq!(padding, 8);
    println!("EDP_ROM_CASES=4 EDP_ROM_EVENTS={events} ZEROED_PADDING={padding}");
}

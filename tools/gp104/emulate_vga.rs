//! No arguments, device provider or hardware calls. Synthetic branch traces
//! for GP104 580.178.04 _nv023691rm and part of _nv024537rm only.
use std::fmt::Write;

fn dispatch(mask: u32, flags: [u32; 2]) {
    // The branch at display+1938 is false in this fixture. Treat the
    // broadcast service and the call into +1368 as external boundaries.
    let mut trace = String::new();
    let mut events = String::new();
    for (i, pending) in flags.into_iter().enumerate() {
        let bit = 1 << i;
        if mask & bit == 0 {
            continue;
        }
        write!(trace, "r{pending:x},").unwrap();
        events.push_str(if i == 0 {
            "e:ea2b7ac:121b0000,"
        } else {
            "e:ea2b7ac:12a70000,"
        });
        if pending & bit == 0 {
            // _nv024494rm +90. In this fixture the assertion callback
            // returns, and control rejoins the broadcast path at +23.
            events.push_str("e:e47519f:1310000,A:131,");
        }
        write!(trace, "a{:x},", bit << 8).unwrap();
        trace.push_str(if i == 0 { "core," } else { "out," });
        if i == 0 {
            events.push_str("e:ea2b7ac:123a0000,");
        }
    }
    println!(
        "dispatch {mask} {} {} {trace}end {events}end",
        flags[0], flags[1]
    );
}

fn core(raw: u32, clear: bool, phases: [(u32, bool); 2]) {
    let mut reads = format!("{raw:x}");
    let mut checks = String::new();
    let mut calls = format!("r{raw:x}");
    let mut events = String::from("ts:0:0");
    let mut exit = "next";
    // In this fixture all VGA field services return zero. Bit 0 and
    // state 2 are both necessary to enter the two waits. State 1 with
    // bit 0 set has its own diagnostic path outside this fixture.
    if raw & 1 != 0 && (raw >> 16) & 31 == 2 {
        let mut last = raw;
        for (i, (busy, expire)) in phases.into_iter().enumerate() {
            let (mask, tag, diagnostic) = if i == 0 {
                (0x80_0000, 0x111f, 0x1121_1000)
            } else {
                if clear {
                    last &= !0x100_0000;
                }
                (0x60_0000, 0x11a3, 0x11a5_1000)
            };
            write!(calls, ",w{:x}", last | mask).unwrap();
            for attempt in 0..=busy {
                last = 0x100_0040 | if attempt < busy { mask } else { 0 };
                let timed_out = expire && attempt == busy;
                let rc = if timed_out { 0x65 } else { 0 };
                write!(reads, ",{last:x}").unwrap();
                write!(checks, "{rc:x},").unwrap();
                write!(calls, ",r{last:x}").unwrap();
                write!(events, ",tc:{tag:x}:{rc:x}").unwrap();
                if timed_out {
                    write!(events, ",e:ea2b7ac:{diagnostic:x}").unwrap();
                    exit = "timeout";
                    break;
                }
            }
            if exit == "timeout" {
                break;
            }
        }
    }
    println!(
        "core {} {reads} {checks}- {calls} {events} {exit}",
        u8::from(clear)
    );
}

fn main() {
    for mask in 0..4 {
        for first in 0..4 {
            for second in 0..4 {
                dispatch(mask, [first, second]);
            }
        }
    }
    for state in 0..32 {
        for bit in 0..=1 {
            if bit == 0 || !matches!(state, 1 | 2) {
                core(0x4800_0088 | state << 16 | bit, false, [(0, false); 2]);
            }
        }
    }
    for clear in [true, false] {
        for first in 0..3 {
            core(0x20001, clear, [(first, true), (0, false)]);
            for second in 0..3 {
                for expire in [false, true] {
                    core(0x20001, clear, [(first, false), (second, expire)]);
                }
            }
        }
    }
}

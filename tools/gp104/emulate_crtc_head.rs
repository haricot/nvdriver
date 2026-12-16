//! Synthetic post-ACK branch of the 0208 VGA fixture. No device input.
//! The seven route words and the entire method transport are simulated.
use super::Trace;

const CTRL: u32 = 0x611700;
const BUSY: u32 = 1 << 31;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Poll {
    Ready,
    Delayed,
    Timeout,
}

// _nv024849rm on a synthetic set of enabled outputs (indices 0 and 2).
// The first mask ignores bit 31. The second fixture enters both waits.
// The original instructions reach the write even after the first timeout.
pub(super) fn prepare(t: &mut Trace, (before, after): (Poll, Poll)) {
    t.log.push("ts:0:0".into());
    let reg = if t.sor1 {
        0x61c804
    } else {
        t.read(0x61c004, BUSY | 1);
        0x61d004
    };
    let raw = if let Some([enabled, raw, ..]) = t.snapshot {
        if enabled == 0 {
            return;
        }
        raw
    } else if before == Poll::Ready {
        0
    } else {
        BUSY
    };
    t.read(reg, raw);
    if raw & 0x30003 == 1 {
        return;
    }
    if raw & BUSY != 0 {
        if before == Poll::Timeout {
            t.read(reg, BUSY);
            t.log
                .extend(["tc:848:65".into(), "e:efb0da6:84a1100".into()]);
        } else {
            t.read(reg, 0);
            t.log.push("tc:848:0".into());
        }
    }
    t.output(reg, BUSY | 1);
    if after == Poll::Timeout {
        t.read(reg, BUSY | 1);
        t.log
            .extend(["tc:85c:65".into(), "e:efb0da6:85e1100".into()]);
    } else {
        if after == Poll::Delayed {
            t.read(reg, BUSY | 1);
            t.log.push("tc:85c:0".into());
        }
        t.read(reg, 1);
        t.log.push("tc:85c:0".into());
    }
}

struct Channel<'a> {
    trace: &'a mut Trace,
    control: u32,
    interrupts: [u32; 3],
}

impl Channel<'_> {
    // _nv023140rm for _nv040093rm(3, 0) = channel 0, flag = 0.
    fn method(&mut self, offset: u32, data: u32, poll: Poll) {
        let t = &mut self.trace;
        if t.direct {
            // _nv052478rm calls _nv040073rm before _nv037739rm.
            t.log
                .extend(["r:100:0", "r:0:134000a1", "r:100:0"].map(String::from));
        } else {
            t.service("platform");
        }
        t.log.push("ts:0:0".into());
        t.output(0x610704, data);
        t.read(CTRL, self.control);
        self.control = (self.control & 0xfffe_f003) | (offset & 0xffc) | BUSY;
        t.output(CTRL, self.control);
        if poll != Poll::Ready {
            // The outer VGA handler is active. No SV1..3 or channel exception.
            t.read(CTRL, self.control);
            for (reg, value) in [0x6194e8, 0x610088, 0x6100ac]
                .into_iter()
                .zip(self.interrupts)
            {
                t.read(reg, value);
                // _nv023333rm diagnoses an unfinished VGA transition
                // even while a later method is still making progress.
                if reg == 0x6194e8 && matches!(value & 3, 1 | 2) {
                    t.log.extend(["e:efb0da6:1140000".into(), "A:114".into()]);
                }
            }
            if poll == Poll::Timeout {
                t.log.extend(["tc:a5:65".into(), "e:ef58c48:a71110".into()]);
                let errors: &[_] = match offset {
                    0x200..=0x260 => &["e:e61a625:4d60000", "A:4d6", "e:e596e69:5280000", "A:528"],
                    0x300..=0x340 => &["e:e92f0f7:1a70000", "A:1a7", "e:e596e69:52e0000", "A:52e"],
                    0x52c | 0x530 => &["e:e596e69:a310000", "A:a31"],
                    _ => unreachable!(),
                };
                t.log.extend(errors.iter().map(|s| s.to_string()));
                return;
            }
            t.log.push("tc:a5:0".into());
        }
        self.control &= !BUSY;
        t.read(CTRL, self.control);
    }

    fn head_zero(&mut self, words: [u32; 7], nested: bool, poll: [Poll; 3]) {
        // _nv035174rm -> _nv023098rm. A reference can predate this call.
        self.trace.read(CTRL, self.control);
        if self.control & 1 == 0 {
            self.control |= 1;
            self.trace.output(CTRL, self.control);
        }
        // _nv056811rm and _nv051386rm read the first window (selector
        // 0, raw value). Preserve all other heads and upper control bits.
        for (i, offset) in [0x200, 0x220, 0x240, 0x260, 0x300, 0x320, 0x340]
            .into_iter()
            .enumerate()
        {
            let word = words[i];
            self.trace.read(0x660000 + offset, word);
            if word & 1 != 0 {
                self.method(offset, word & !1, poll[0]);
            }
        }
        // _nv035129rm -> _nv035273rm (uncached) -> _nv035315rm.
        self.trace.read(0x612004, 0x3070_0f0f);
        for (i, reg) in [0x616104, 0x616108, 0x61610c].into_iter().enumerate() {
            self.trace
                .read(reg, self.trace.snapshot.map_or(0, |row| row[2 + i]));
        }
        self.method(0x52c, 0, poll[1]);
        self.method(0x530, 0, poll[2]);
        // _nv023011rm. Even a failed method reaches this point.
        if !nested {
            self.trace.read(CTRL, self.control);
            self.trace.output(CTRL, self.control & !1);
        }
    }
}

pub(super) fn cases() {
    for nested in [false, true] {
        for routes in 0..128 {
            for poll in [Poll::Ready, Poll::Delayed, Poll::Timeout] {
                // Include isolated and combined timeouts, even when both
                // later head methods return immediately.
                let waits = [Poll::Ready, Poll::Delayed, Poll::Timeout, Poll::Timeout];
                let mut t = Trace {
                    prepare: Some((waits[routes as usize % 4], waits[routes as usize / 4 % 4])),
                    ..Trace::default()
                };
                t.read(0x6100ac, 0x100);
                t.event(0x121b_0000);
                t.read(0x6100ac, 0x100);
                t.output(0x6100ac, 0x100);
                // Assume the observed pre-ACK words persisted.
                t.read(0x619494, 0x00f3_0008);
                t.release(0, 0x800, 0);
                t.core(0x0200_0300, [0x0200_3d00, 0, 0, 0], |trace, head| {
                    assert_eq!(head, 0);
                    let control = 0x2001_0ffe | u32::from(nested);
                    let words = std::array::from_fn(|i| {
                        0x5a00_0000 | (i as u32) << 12 | 0xe | ((routes >> i) & 1)
                    });
                    Channel {
                        trace,
                        control,
                        interrupts: [0x803, 0, 0],
                    }
                    .head_zero(words, nested, [poll; 3]);
                });
                t.event(0x123a_0000);
                t.emit(if nested { "nested" } else { "head" });
            }
        }
    }
}

// Profile of the paired 0x901 observations, assuming the fields survive
// acknowledgement. +378 is unknown, both hypotheses have separate traces.
pub(super) fn sor1_cases() {
    let skip = std::env::args().nth(3).as_deref() == Some("skip");
    let direct = std::env::args().nth(4).as_deref() == Some("direct");
    assert!(!direct || skip);
    let snapshot = std::env::args().nth(2).map(|arg| {
        let data: [u32; 5] = arg
            .split(',')
            .map(|s| u32::from_str_radix(s, 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert!(data[0] <= 1 && data.iter().all(|&x| x != u32::MAX && x >> 20 != 0xbad));
        data
    });
    let polls = [Poll::Ready, Poll::Delayed, Poll::Timeout];
    for mut id in 0..3_usize.pow(6) {
        // For each recorded initial state, cover the immediate, delayed,
        // six single failures and combined timeout paths in the simulator.
        if skip {
            // Both preparation timers are unreachable with the sampled
            // power predicate. Exercise each of the 3^4 remaining paths once.
            assert_eq!(snapshot.unwrap()[1] & 0x30003, 1);
            if id / 3 % 9 != 0 {
                continue;
            }
        } else if snapshot.is_some() && !matches!(id, 0 | 364 | 2 | 6 | 18 | 54 | 162 | 486 | 728) {
            continue;
        }
        let [vga, before, after, output, first, last] = std::array::from_fn(|_| {
            let poll = polls[id % 3];
            id /= 3;
            poll
        });
        let mut t = Trace {
            sor1: true,
            topology: skip,
            direct,
            snapshot,
            prepare: Some((before, after)),
            ..Trace::default()
        };
        if direct {
            // _nv024059rm calls +1368 itself. No 0x6100ac ACK here.
            t.log.push("e:e126bc6:8940000".into());
        } else {
            t.read(0x6100ac, 0x100);
            t.event(0x121b_0000);
            t.read(0x6100ac, 0x100);
            t.output(0x6100ac, 0x100);
            t.read(0x619494, 0x00f3_0008);
        }
        let timed_out = vga == Poll::Timeout;
        let control = if timed_out { 0x802 } else { 0x800 };
        t.release(
            usize::from(vga == Poll::Delayed),
            control,
            if timed_out { 0x65 } else { 0 },
        );
        t.core(0x0200_0300, [0x0200_3d00, 0, 0, 0], |trace, head| {
            assert_eq!(head, 0);
            Channel {
                trace,
                control: 0,
                interrupts: [control, 0x0f10_0000, if direct { 0x100 } else { 0 }],
            }
            .head_zero([0, 0x901, 0, 0, 0, 0, 0], false, [output, first, last]);
        });
        if !direct {
            t.event(0x123a_0000);
        }
        t.emit("sor1");
    }
}

//! CPU-only 0208 fixtures. Pre-ACK EVO words and 21 synthetic software records.
//! No address from a report is used as a pointer, command or allocation.
mod core_masks;
mod sor1_denial;
use nv_rs_core::mmu::gp10x_reservations::Evidence;

const CORE: u32 = 0x610490;
const METHOD: u32 = 0x611700;
const TIMEOUT: u32 = 0x65;
const MASKS: [(u32, u32); 8] = [
    (0x610090, 1),
    (0x6100a0, 1),
    (0x6100c0, 0x40),
    (0x6108c0, 0x40),
    (0x6110c0, 0x40),
    (0x6118c0, 0x40),
    (0x6100b0, 0x307),
    (0x6100d0, 0xf00ff),
];

// A frozen-input hypothesis, not a measurement of a post-ACK state.
#[derive(Clone, Copy)]
struct Evo {
    class: u32,
    heads: u32,
    vga17: u32,
    vga2e: u32,
    masks: [u32; 8],
    supervisor: Supervisor,
}

#[derive(Clone, Copy)]
enum Supervisor {
    Legacy,
    Idle,
    Waiting,
    Expired,
}

#[derive(Default)]
struct Trace {
    io: Vec<String>,
    log: Vec<String>,
}

impl Trace {
    fn read(&mut self, r: u32, v: u32) {
        self.io.push(format!("r:{r:x}:{v:x}"));
    }

    fn write(&mut self, r: u32, v: u32) {
        self.io.push(format!("w:{r:x}:{v:x}"));
    }

    fn change(&mut self, r: u32, old: u32, new: u32) {
        self.read(r, old);
        self.write(r, new);
    }

    fn service(&mut self, name: &str) {
        self.io.push(name.into());
    }

    fn emit(&self, name: &str, input: &[u32], output: &[u32], evidence: Evidence) {
        fn numbers(values: &[u32]) -> String {
            values
                .iter()
                .map(|n| format!("{n:x}"))
                .collect::<Vec<_>>()
                .join(",")
        }
        fn join(v: &[String]) -> String {
            if v.is_empty() {
                "-".into()
            } else {
                v.join(",")
            }
        }
        sor1_denial::check(evidence);
        println!(
            "{name} {} {} {} {}",
            numbers(input),
            numbers(output),
            join(&self.io),
            join(&self.log)
        );
    }

    // _nv023011rm. Only the last release writes. It preserves bit 31.
    fn release(&mut self, channel: u32, count: u32, word: u32) -> u32 {
        if count == 1 {
            self.change(METHOD + 8 * channel, word, word & !1);
        }
        count.saturating_sub(1)
    }

    // _nv022816rm checks the timer after the second poll, even if the
    // requested event is already visible. The caller ignores this status.
    fn supervisor(&mut self, mode: Supervisor) {
        self.service("irq");
        if matches!(mode, Supervisor::Legacy | Supervisor::Idle) {
            self.read(
                0x6100ac,
                if matches!(mode, Supervisor::Legacy) {
                    0
                } else {
                    0x100
                },
            );
        } else {
            self.read(0x6100ac, 0x101);
            self.log.push("ts:0:0".into());
            self.service("irq");
            self.service("delay");
            self.read(0x6100ac, 0x104);
            if matches!(mode, Supervisor::Expired) {
                self.log
                    .extend(["tc:3ad:65", "e:e47519f:3af1000"].map(String::from));
                return;
            }
            self.log.push("tc:3ad:0".into());
        }
        self.service("irq");
    }

    // _nv060431rm edits byte 0x99 or 0x81. _nv060423rm reads the enclosing
    // word again. The rest of that byte still comes from the FIRST read.
    fn vga_field(&mut self, field: u32, first: u32, second: u32, set: bool) {
        let (reg, mask) = match field {
            0x17 => (0x619498, 0x8000),
            0x2e => (0x619480, 0x4000),
            _ => unreachable!(),
        };
        let byte = (first & 0xff00 & !mask) | if set { mask } else { 0 };
        self.read(reg, first);
        self.change(reg, second, (second & !0xff00) | byte);
    }

    // _nv023176rm after a hypothetical VGA acknowledgement.
    // A synthetic newly created Core also needs a pre-wait.
    fn stop(&mut self, raw: u32, evo: Evo, failures: u32) -> u32 {
        let opened = raw & 2 != 0;
        for (index, (reg, mask)) in MASKS.into_iter().enumerate() {
            assert_eq!(reg as usize, core_masks::MASKS[index].0);
            let initial = if opened { mask } else { evo.masks[index] };
            self.change(reg, initial, core_masks::after(index, initial));
        }
        self.change(CORE, raw, raw & !0x10);
        self.supervisor(evo.supervisor);
        self.read(CORE, raw & !0x10);
        if opened {
            self.log.extend(["ts:0:0", "tc:89b:0"].map(String::from));
            self.read(0x6194e8, 0x800);
            self.read(CORE, raw);
        }
        let cleared = raw & !0x13;
        self.change(CORE, raw & !0x10, cleared);
        for attempt in 0..=1 {
            self.log.push("ts:0:0".into());
            self.read(0x6194e8, 0x800);
            if failures == attempt {
                self.read(CORE, cleared & !0x1f0000);
                self.log.push("tc:9f6:0".into());
                break;
            }
            self.read(CORE, raw);
            self.log.push("tc:9f6:65".into());
            self.log.push("e:e126bc6:9fc1000".into());
            if attempt == 0 {
                self.log.push("e:e126bc6:cf41100".into());
                self.write(CORE, (cleared & !0xe010) | 0x4b00);
                self.supervisor(evo.supervisor);
            } else {
                self.log.push("e:e126bc6:d0b1100".into());
            }
        }
        // Both setters run even on final timeout and when the bit was clear.
        self.vga_field(0x17, evo.vga17, evo.vga17, false);
        self.vga_field(0x2e, evo.vga2e, evo.vga2e, false);
        for r in [0xe2f0, 0xe2f4] {
            self.change(r, 0, 0x0800_0040);
        }
        self.change(0xe600, 0, 0);
        if failures == 2 {
            TIMEOUT
        } else {
            0
        }
    }

    // _nv024726rm -> _nv023975rm -> _nv025106rm. One matching slot.
    fn remove_slot(&mut self, full: bool, slot: u32, heads: u32) -> bool {
        if full {
            self.log
                .extend(["e:efb0da6:9880000", "e:e9ee97e:8b0000", "A:8b"].map(String::from));
            return false;
        }
        self.service("heads");
        self.read(0x612018, heads);
        self.write(0x610340 + 8 * slot, 0);
        self.write(0x610344 + 8 * slot, 0);
        true
    }
}

// _nv040153rm maps 9870 to 0280. +1e0 calls _nv024775rm. A timeout
// at the first wait is logged and execution continues. The second can
// return 65 while still setting +64. The caller discards the inner result.
fn select_class() {
    for (current, supported, first, last) in [
        (0x280, 0, false, false),
        (0x280, 1, false, false),
        (0x80000270, 1, false, false),
        (0x270, 1, true, false),
        (0x81000280, 1, false, true),
        (0x270, 1, true, true),
    ] {
        let mut t = Trace::default();
        if supported == 0 {
            t.log.push("e:efb0da6:46d0000".into());
        } else {
            t.read(0x61000c, current);
            if current & 0x0100_ffff != 0x280 {
                t.log.push("ts:0:0".into());
                t.read(0x61000c, current);
                if first {
                    t.log
                        .extend(["tc:111:65", "e:efb0da6:41f1000"].map(String::from));
                }
                let request = (current & 0xbeff0000) | 0x40000280;
                t.write(0x61000c, request);
                t.log.push("ts:0:0".into());
                if last {
                    t.read(0x61000c, request);
                    t.log
                        .extend(["tc:111:65", "e:efb0da6:4471000"].map(String::from));
                    t.read(0x61000c, request);
                } else {
                    t.read(0x61000c, request & !0x40000000);
                }
            }
        }
        t.emit(
            "class",
            &[current, supported, first as u32, last as u32],
            &[
                if supported == 0 { 0xffff } else { 0 },
                if last { TIMEOUT } else { 0 },
            ],
            Evidence::Refused,
        );
    }
}

// Keep the constructor's real software records for the matching destructor.
// The prepared memory descriptor, callbacks, pending state and timer responses
// are artificial. No laptop address is supplied to the constructor.
fn cycles(raw: u32, evo: Evo) {
    let active = 0xa0003;
    // Independent constructions, then one persistent context. The first
    // matching type-6 entry wins even when there is a lower free slot.
    let independent = (1..21)
        .map(|p| (p, 0, None))
        .chain((0..=4).map(|n| (0, n, None)));
    let mut slots = [false; 32];
    for (peer, failures, iteration) in independent.chain((0..33).map(|i| (0, 0, Some(i)))) {
        let mut t = Trace::default();
        if iteration.unwrap_or(0) == 0 {
            t.read(0x61000c, evo.class);
        }
        t.read(0x61000c, evo.class);
        if failures == 4 {
            t.log.push("e:e303887:891100".into());
            t.emit("cycle", &[peer, failures], &[0xffff], Evidence::Refused);
            continue;
        }
        t.read(CORE, raw);
        t.write(0x611494, 0x456781);
        t.release(0, 1, 0x531);
        t.write(0x611498, 0x10000);
        t.write(0x61149c, 77);
        t.change(CORE, raw, raw | 0x10);
        t.change(0x640000, 0, 0x18);
        t.write(CORE, 0x01000013);
        t.log.push("ts:0:0".into());
        t.read(0x6194e8, 0x800);
        if failures == 3 {
            t.read(CORE, raw);
            t.log.extend(
                [
                    "tc:89b:65",
                    "e:e126bc6:8a11110",
                    "e:e126bc6:33d0000",
                    "e:e303887:891100",
                ]
                .map(String::from),
            );
            t.emit("cycle", &[peer, failures], &[TIMEOUT], Evidence::Refused);
            continue;
        }
        t.read(CORE, active);
        t.log.push("tc:89b:0".into());
        t.service("setup");
        t.change(0x6100b8, 0, 7);
        for (reg, mask) in MASKS {
            t.change(reg, 0, mask);
        }
        t.write(0x627010, 0x50);
        t.service("heads");
        t.read(0x612018, evo.heads);
        let start = if iteration.is_some() {
            slots.iter().position(|v| *v).unwrap_or(0) as u32
        } else {
            0
        };
        for h in 0..4 {
            for sor in 0..4 {
                let slot = start + 4 * h + sor;
                // _nv025106rm logs each excess pair and skips both writes.
                if slot >= 32 {
                    t.log.push("e:e7a9ab9:3fa1110".into());
                    continue;
                }
                if iteration.is_some() {
                    slots[slot as usize] = true;
                }
                let entry = 0x610340 + 8 * slot;
                t.write(entry + 4, (sor << 21) | (h << 13) | 10);
                t.write(entry, 0xc0000080);
            }
        }
        let rc = if peer != 0 {
            t.log.push("e:e126bc6:d711000".into());
            0xffff
        } else {
            let rc = t.stop(active, evo, failures);
            assert!(t.remove_slot(false, start, evo.heads));
            rc
        };
        if let Some(i) = iteration {
            let mask = slots
                .iter()
                .enumerate()
                .fold(0, |m, (k, v)| m | ((*v as u32) << k));
            slots[start as usize] = false;
            t.emit(
                "reuse",
                &[i],
                &[rc, mask, mask & !(1 << start)],
                Evidence::Refused,
            );
        } else {
            t.emit("cycle", &[peer, failures], &[rc], Evidence::Refused);
        }
    }
}

// _nv023150rm tests the channel via _nv023824rm. On this profile a
// software active byte of 1 contradicts the captured control bit 0.
// An inactive record skips even the comparison of the requester's ID.
fn ownership(raw: u32) {
    for active in [0, 1] {
        for foreign in [0, 1] {
            for flags in [0, 1, 2, 4, 8, 0x10] {
                let mut t = Trace::default();
                let mut rc = 0;
                if active == 1 {
                    t.read(CORE, raw);
                    t.log
                        .extend(["e:e126bc6:5510000", "A:551"].map(String::from));
                    if flags & 12 != 0 {
                        rc = 0x40;
                    } else if foreign == 1 {
                        rc = 0x39;
                    } else {
                        t.change(CORE, raw, raw & !16);
                        t.read(CORE, raw & !16);
                    }
                }
                t.emit("owner", &[active, foreign, flags], &[rc], Evidence::Refused);
            }
        }
    }
}

// _nv023172rm, class 987d. +0x50 non-null selects a different path.
// IDs are synthetic. Absence, wrong IDs, peer and timeout are distinct.
fn close(raw: u32, evo: Evo, recovery_only: bool) {
    for (active, peer, linked) in [
        (0, 0, 0),
        (1, 1, 0),
        (1, 5, 1),
        (1, 8, 0),
        (1, 0, 1),
        (1, 0, 0),
    ] {
        for wrong in 0..4 {
            for full in [0, 1] {
                for refs in 0..=2 {
                    for busy in [0, 1] {
                        for errors in 0..=if active == 1 && peer == 0 && linked == 0 {
                            2
                        } else {
                            0
                        } {
                            if recovery_only
                                && (active, peer, linked, wrong, full, refs, busy)
                                    != (1, 0, 0, 0, 0, 0, 0)
                            {
                                continue;
                            }
                            let mut t = Trace::default();
                            let mut rc = 0;
                            let mut remaining = refs;
                            let mut dropped = false;
                            let mut cleared = false;
                            let mut released = false;
                            if active == 1 {
                                if peer != 0 {
                                    rc = 0xffff;
                                    t.log.push("e:e126bc6:d711000".into());
                                } else if linked == 1 {
                                    if wrong == 0 {
                                        dropped = t.remove_slot(full != 0, 0, evo.heads);
                                        cleared = true;
                                        t.read(CORE, raw);
                                    }
                                } else {
                                    rc = t.stop(raw, evo, errors);
                                    if wrong & 1 == 0 {
                                        dropped = t.remove_slot(full != 0, 0, evo.heads);
                                    }
                                    remaining = t.release(0, refs, 0x531 | (busy << 31));
                                    cleared = true;
                                    released = true;
                                }
                            }
                            // The physical stop, ownership of runlists and memory
                            // inventory are never provided by this CPU fixture.
                            let candidate = released
                                && wrong == 0
                                && refs == 1
                                && busy == 0
                                && errors == 0
                                && dropped
                                && rc == 0;
                            t.emit(
                                match evo.supervisor {
                                    Supervisor::Legacy | Supervisor::Idle => "close",
                                    Supervisor::Waiting => "poll",
                                    Supervisor::Expired => "timeout",
                                },
                                &[active, peer, linked, wrong, full, refs, busy, errors],
                                &[
                                    rc,
                                    remaining,
                                    cleared as u32,
                                    released as u32,
                                    dropped as u32,
                                ],
                                if candidate {
                                    Evidence::Unknown
                                } else {
                                    Evidence::Refused
                                },
                            );
                        }
                    }
                }
            }
        }
    }
}

// _nv024007rm with deferred release, one Base or Overlay per head.
fn defer(t: &mut Trace, index: u32, raw: u32) {
    let ctrl = CORE + 16 * index;
    t.change(METHOD + 8 * index, 0, 1);
    t.read(ctrl, raw);
    t.change(ctrl, raw, raw | 0x100);
    t.change(ctrl, raw | 0x100, raw | 0x200100);
    t.change(ctrl, raw | 0x200100, raw | 0x200000);
}

// _nv023679rm consumes a constructed _nv025057rm context. Test all
// 16 output bit positions and an empty table (16), with the same input.
// The connected fixture injects event 2, one enabled software head,
// zero interrupt detail and a cleared VGA gate. Neither this transition
// nor the software references were observed on the laptop.
#[derive(Clone, Copy)]
struct Event {
    clock: u32,
    caps: u32,
    vga3c: u32,
    prepared: bool,
    first: u32,
    second: u32,
}

impl Event {
    fn dispatch(self, t: &mut Trace) {
        t.read(0x6100ac, 0x104);
        t.change(0x6100ac, 0x104, 4);
        t.read(0x6101d0, 0);
        for h in 0..4 {
            t.read(0x6101d4 + 0x800 * h, 0);
        }
        t.read(0x6194e8, 0x800);
        t.service("lookup");
        t.service("lookup");
        t.read(0x612b00, self.clock);
        t.read(0x612b00, self.clock);
        t.read(0x612004, 0x30700f0f);
        t.read(0x61c800, self.caps);
        t.service("lookup");
    }

    // _nv024342rm samples bits 0, 4 and 8. With bit 4 set,
    // _nv025177rm preserves all OTHER bits from a fresh read.
    fn head(self, t: &mut Trace) {
        t.read(0x616308, self.first);
        if self.first & 16 != 0 {
            t.log.push("e:ea2b7ac:de31000".into());
            t.read(0x616308, self.second);
            if self.second & 16 != 0 {
                t.log.push("e:efb0da6:a221000".into());
            }
            t.write(0x616308, (self.second & !0x111) | (self.first & 0x111));
        }
    }

    fn finish(self, t: &mut Trace) {
        t.write(0x6101d4, 0);
        t.write(0x6101d0, 0x80000000);
        t.read(0x6194e8, 0x800);
        t.read(0x619494, self.vga3c);
        t.change(0x619494, self.vga3c, self.vga3c | 8);
    }
}

fn restore(words: &[u32], vga: u32, channels: &[u32], event: Option<Event>) {
    let last = if event.is_some() { 0 } else { 16 };
    for index in 0..=last {
        for head in 0..4 {
            for (refs, mark, busy) in [
                (0, 1, 0),
                (1, 1, 0),
                (1, 1, 1),
                (2, 1, 1),
                (1, 0, 0),
                (1, 2, 0),
            ] {
                let mut t = Trace::default();
                let layers = [head + 1, head + 5];
                for channel in layers {
                    defer(&mut t, channel, channels[channel as usize]);
                }
                t.log.push("ts:0:0".into());
                let port = if let Some(e) = event {
                    e.dispatch(&mut t);
                    if busy == 0 {
                        0
                    } else {
                        0x80000531
                    }
                } else {
                    for _ in 0..3 {
                        t.service("lookup");
                    }
                    0x531 | (busy << 31)
                };
                let remaining = if mark == 1 {
                    t.release(0, refs, port)
                } else {
                    refs
                };
                for channel in layers {
                    let raw = channels[channel as usize];
                    t.change(CORE + 16 * channel, raw | 0x200000, raw);
                    t.release(channel, 1, 1);
                }
                let mapped = (1u32 << index) & 0xffff;
                for h in 0..4 {
                    let r = 0x619e08 + 16 * h;
                    let off = 3 * h as usize;
                    let src = words[off + 1];
                    let mut dst = words[off + 2];
                    for mask in [255, 0xff00] {
                        t.read(r, src);
                        let next = (dst & !mask) | (src & mask);
                        t.change(r + 4, dst, next);
                        dst = next;
                    }
                    let value = if h == 0 { mapped } else { 0 };
                    let low = (src & !255) | (value & 255);
                    t.change(r, src, low);
                    t.change(r, low, (low & !0xff00) | (value & 0xff00));
                }
                // _nv025028rm scans the saved low bytes. When PRE
                // already cleared them all, the enabled head is used.
                for h in 0..4 {
                    let i = 3 * h;
                    let saved = (words[i + 2] & 0xffff0000) | (words[i + 1] & 0xffff);
                    t.read(0x619e0c + 16 * h as u32, saved);
                    if saved & 255 != 0 {
                        break;
                    }
                }
                for h in 0..4 {
                    let r = 0x619e04 + 16 * h;
                    let word = words[3 * h as usize];
                    t.read(r, word);
                    t.change(r, word, (word & !1) | u32::from(h == 0));
                }
                if let Some(e) = event {
                    t.read(0x61c804, 1);
                    e.head(&mut t);
                } else if mapped != 0 {
                    t.service("type");
                }
                t.vga_field(0x2e, vga, vga, true);
                for h in 0..4 {
                    t.service("lookup");
                    t.io.push(format!("bus:{:x}:0", 0x610798 + h * 0x800));
                }
                t.service("sub_b8");
                t.service("sub_278");
                let mut inputs = vec![index, head, refs, mark, busy];
                let label = if let Some(e) = event {
                    inputs.extend([e.first, e.second]);
                    e.finish(&mut t);
                    if e.prepared {
                        "pre_event"
                    } else {
                        "event_pre"
                    }
                } else {
                    "return"
                };
                // Last call _nv024002rm leaves 56 in EAX. Its caller
                // does not test this value as a completion status.
                t.emit(
                    label,
                    &inputs,
                    &[0x56, remaining, mapped],
                    Evidence::Refused,
                );
            }
        }
    }
}

fn main() {
    let args: Vec<u32> = std::env::args()
        .skip(1)
        .map(|w| u32::from_str_radix(&w, 16).unwrap())
        .collect();
    assert!(matches!(args.len(), 25 | 28 | 36));
    let raw = args[0];
    let evo = Evo {
        supervisor: Supervisor::Legacy,
        vga2e: args[9],
        class: args[10],
        heads: args[11],
        vga17: args[12],
        masks: if args.len() == 36 {
            args[28..].try_into().unwrap()
        } else {
            [0; 8]
        },
    };
    let heads = &args[13..25];
    assert_eq!(evo.class, 0x280);
    assert_eq!(evo.heads & 15, 4);
    assert_eq!(&args[1..9], &[0x4000_0088; 8]);
    assert_eq!(raw, 0x4807_0088);
    assert_eq!(heads[1] & 0xffff, 1);
    assert!([4, 7, 10].iter().all(|i| heads[*i] & 0xffff == 0));
    if args.len() >= 28 {
        let (clock, caps, vga3c) = (args[25], args[26], args[27]);
        for supervisor in [Supervisor::Idle, Supervisor::Waiting, Supervisor::Expired] {
            close(raw, Evo { supervisor, ..evo }, true);
        }
        // _nv024085rm copies the saved mask into the other slot
        // and clears both VGA selectors before returning to PRE.
        let mut prepared = heads.to_vec();
        for head in prepared.chunks_exact_mut(3) {
            head[2] = (head[2] & !0xffff) | (head[1] & 0xffff);
            head[1] &= !0xffff;
        }
        for (is_prepared, words, vga, selector) in [
            (false, heads, evo.vga2e, vga3c),
            (true, prepared.as_slice(), evo.vga2e & !0x4000, vga3c & !8),
        ] {
            for bits in [0, 1, 0x100, 0x101] {
                for (first, second) in [(bits, 0), (bits | 16, 0xa5a50202), (bits | 16, 0x5a5a0111)]
                {
                    let event = Event {
                        clock,
                        caps,
                        vga3c: selector,
                        prepared: is_prepared,
                        first,
                        second,
                    };
                    restore(words, vga, &args[..9], Some(event));
                }
            }
        }
        return;
    }
    ownership(raw);
    close(raw, evo, false);
    restore(heads, evo.vga2e, &args[..9], None);
    select_class();
    cycles(raw, evo);
    // Deliberately vary both the selected byte and the neighbouring bytes.
    // These are isolated setter cases, not extra samples from the laptop.
    for (field, word, bit) in [(0x17, evo.vga17, 0x8000), (0x2e, evo.vga2e, 0x4000)] {
        for delta in [0, bit, 0x1234_5678, 0xffff_ffff] {
            let first = word ^ delta;
            for change in [0, bit, 0xff00 ^ bit, 0xffff_00ff] {
                let second = first ^ change;
                for set in [0, 1] {
                    let mut t = Trace::default();
                    t.vga_field(field, first, second, set != 0);
                    t.emit(
                        "field",
                        &[field, first, second, set],
                        &[0],
                        Evidence::Refused,
                    );
                }
            }
        }
    }
}

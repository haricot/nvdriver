//! Offline branch and register traces for the GP104 0208 display fixture.
//! No input, hardware backend, infinite polling or permission to reuse VRAM.
mod emulate_crtc_head;

#[derive(Default)]
struct Trace {
    io: Vec<String>,
    log: Vec<String>,
    saved: bool,
    active: bool,
    sor1: bool,
    direct: bool,
    topology: bool,
    snapshot: Option<[u32; 5]>,
    prepare: Option<(emulate_crtc_head::Poll, emulate_crtc_head::Poll)>,
}

impl Trace {
    fn read(&mut self, reg: u32, value: u32) {
        self.io.push(format!("r:{reg:x}:{value:x}"));
    }

    fn output(&mut self, reg: u32, value: u32) {
        self.io.push(format!("w:{reg:x}:{value:x}"));
    }

    fn service(&mut self, name: &str) {
        self.io.push(name.into());
    }

    fn event(&mut self, code: u32) {
        self.log.push(format!("e:ea2b7ac:{code:x}"));
    }

    // _nv024698rm via _nv023613rm, request=0. Only the timer service
    // returns synthetic statuses. The check precedes the bit comparison.
    fn release(&mut self, busy: usize, last: u32, status: u32) {
        self.log.extend(["ts:0:0".into(), "ts:0:0".into()]);
        self.read(0x6194e8, 0x803);
        self.saved = true;
        self.output(0x6194e8, 0);
        for _ in 0..busy {
            self.read(0x6194e8, 0x802);
            self.log.push("tc:ef:0".into());
        }
        self.read(0x6194e8, last);
        self.log.push(format!("tc:ef:{status:x}"));
        if status == 0x65 {
            self.log.push("e:efb0da6:f11000".into());
        } else {
            assert_eq!(last & 2, 0);
            if last & 1 != 0 {
                self.log.extend(["e:efb0da6:fc0000".into(), "A:fc".into()]);
            }
        }
        // The parent continues after timeout in this fixture.
    }

    // _nv024537rm with four heads, no optional GPU +1ec0 or +20c8
    // object. Model only a clear Core bit 0 or the active state 10.
    fn core(&mut self, general: u32, words: [u32; 4], mut dispatch: impl FnMut(&mut Self, usize)) {
        let global = general >> 8 & 3;
        let heads = words.map(|w| w >> 8 & 0x7f);
        let mut fields = vec![(0x61949c, general, &[9, 8][..])];
        for (h, word) in words.iter().enumerate() {
            fields.push((
                0x619e00 + (h as u32) * 16,
                *word,
                &[9, 8, 12, 11, 10, 13, 14][..],
            ));
        }
        for &(reg, word, bits) in &fields {
            for _ in bits {
                self.read(reg, word);
            }
        }
        self.active = global != 0 || heads.iter().any(|&v| v != 0);
        if self.active {
            self.service("prepare");
            if let Some(poll) = self.prepare {
                emulate_crtc_head::prepare(self, poll);
            }
        }
        // An early active sample (state 10) also falls through on this branch.
        self.read(0x610490, if self.direct { 0xa0003 } else { 0x4807_0088 });
        if self.active {
            self.service("reconfigure");
            if heads.iter().any(|v| v & 3 != 0) {
                for name in ["lookup", "aux", "apply"] {
                    self.service(name);
                    if self.topology && name == "aux" {
                        // _nv025057rm runs after the preparation timer.
                        self.log.push("dcb".into());
                    }
                }
            }
            self.service("notify");
        }
        for (h, flags) in heads.iter().enumerate() {
            // Bits 3 and 4 alone enter reconfiguration, but do not
            // select the head's +e8 service.
            if flags & 0x67 != 0 {
                dispatch(self, h);
            }
        }
        for (reg, mut word, bits) in fields {
            for &bit in bits {
                self.read(reg, word);
                self.read(reg, word);
                word &= !(1 << bit);
                self.output(reg, word);
            }
        }
    }

    fn emit(&self, path: &str) {
        println!(
            "{path} {} {} {} {}",
            u8::from(self.saved),
            u8::from(self.active),
            self.io.join(","),
            self.log.join(",")
        );
    }
}

fn scenario(path: &str, busy: usize, last: u32, status: u32, global: u32, heads: [u32; 4]) {
    let mut t = Trace::default();
    // _nv024675rm samples the pending word once. Its two getters use
    // the saved value. _nv024494rm later confirms it independently.
    t.read(0x6100ac, 0x100);
    t.event(0x121b_0000);
    t.read(0x6100ac, 0x100);
    t.output(0x6100ac, 0x100);
    if path == "direct" {
        t.read(0x619494, 0x40);
    } else {
        t.read(0x619494, 0xc0);
        t.service("queue");
        t.event(0x1233_0000);
        // Execute exactly one synthetic callback, even when requeued.
        if path == "unavailable" {
            t.service("queue");
            return t.emit(path);
        }
        if path == "withdrawn" {
            t.read(0x6194e8, 0x800);
            t.event(0x127f_0000);
            return t.emit(path);
        }
        t.read(0x6194e8, 0x803);
        if path == "defer" {
            t.read(0x619494, 0xc0);
            t.event(0x1270_0000);
            t.service("queue");
            return t.emit(path);
        }
        assert_eq!(path, "resume");
        t.read(0x619494, 0x40);
    }
    t.release(busy, last, status);
    t.core(
        0xa5a5_80f5 | global << 8,
        heads.map(|flags| 0xc3c3_805a | flags << 8),
        |trace, h| trace.service(&format!("head{h}")),
    );
    t.event(if path == "direct" {
        0x123a_0000
    } else {
        0x1278_0000
    });
    t.emit(path);
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("sor1") {
        return emulate_crtc_head::sor1_cases();
    }
    for path in ["unavailable", "withdrawn", "defer"] {
        scenario(path, 0, 0, 0, 0, [0; 4]);
    }
    for path in ["direct", "resume"] {
        for busy in [0, 1, 3] {
            for (last, status) in [
                (0x800, 0),
                (0x801, 0),
                (0x802, 0x65),
                (0x800, 0x65),
                (0x800, 0x1f),
            ] {
                scenario(path, busy, last, status, 0, [0; 4]);
            }
        }
        for global in 0..4 {
            scenario(path, 0, 0x800, 0, global, [0; 4]);
            scenario(path, 1, 0x802, 0x65, global, [1, 8, 0x40, 0x7f]);
        }
        for mask in 1..128 {
            let mut heads = [0; 4];
            heads[mask as usize % 4] = mask;
            scenario(path, 1, 0x800, 0, 0, heads);
        }
    }
    emulate_crtc_head::cases();
}

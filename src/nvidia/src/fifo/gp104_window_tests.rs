extern crate std;
use super::*;
use gp10x_probe::{VPR_INDEX, WPR_INDEX};
use std::vec::Vec;

#[derive(Default)]
struct Model {
    scheduler: u32,
    wpr: u32,
    vpr: u32,
    wpr_period: u32,
    vpr_period: u32,
    vpr_three: u32,
    drift: Option<(usize, u32)>,
    reads: Vec<(usize, u32, u32)>,
    fault: usize,
    after: bool,
    ignore: usize,
    activity: bool,
    foreign: bool,
    sec2_cpu: u32,
    sec2_dma: [u32; 5],
    pass: usize,
    pmu_dma: u32,
    bit_delta: u32,
    pmc_extra: u32,
    calls: usize,
    writes: Vec<(usize, u32, u32)>,
    notes: Vec<(u32, u32)>,
}
impl Model {
    fn new() -> Self {
        Self {
            wpr: 1,
            vpr: 2,
            sec2_cpu: 0x10,
            sec2_dma: [7; 5],
            ..Self::default()
        }
    }
    fn check(&mut self) -> Result<(), i32> {
        self.calls += 1;
        if self.calls == self.fault {
            Err(-5)
        } else {
            Ok(())
        }
    }
    fn run(&mut self) -> Result<(), i32> {
        let mut slot = Storage {
            cache: EngineCache::new(GpuId(0x100)).unwrap(),
            topology: Topology::EMPTY,
            scratch: TopologyScratch {
                masks: [0; 16],
                words: [0; 64],
            },
            probe: MaybeUninit::uninit(),
            used: 0,
            attempted: 0,
        };
        let result = slot.run(self);
        let calls = self.calls;
        assert_eq!(slot.run(self), Err(-16));
        assert_eq!(self.calls, calls);
        result
    }
}
impl Io for Model {
    fn owned(&mut self) -> Result<(), i32> {
        self.check()
    }
    fn note(&mut self, n: u32, v: u32) {
        self.notes.push((n, v));
    }
}
impl gp10x_probe::Io for Model {
    type Error = i32;
    fn read32(&mut self, reg: u32) -> Result<u32, i32> {
        self.check()?;
        Ok(match reg {
            0 => 0x134000a1,
            0x200 => 0x40002121 | self.pmc_extra,
            0xa00 => 0x134a1000,
            0x2004 => 4,
            0x2008 => 4096,
            0x100ce0 => 0x208,
            0x619f00 => 9,
            0x619f04 => 0x20e09,
            0x6194e8 => 0x803,
            0x610490 => 0x48070088,
            0x2390 | 0x2394 => 1,
            0x2398 => 0x26,
            0x239c => 0x58,
            0x22700..=0x227fc => {
                let i = (reg - 0x22700) / 4;
                let rows = [
                    (0, 0, 0),
                    (7, 19, 0),
                    (8, 19, 1),
                    (5, 19, 2),
                    (1, 16, 0),
                    (3, 13, 0),
                    (2, 14, 0),
                    (4, 14, 1),
                    (6, 19, 3),
                ];
                if let Some(&(tag, kind, instance)) = rows.get((i / 3) as usize) {
                    let list = if tag < 7 { tag } else { 0 };
                    let bit = [12, 15, 18, 14, 19, 21, 22, 6, 7][tag as usize]
                        ^ if tag == 3 { self.bit_delta } else { 0 };
                    [
                        0x8000003e | tag << 26 | list << 21 | bit << 9,
                        0x80000003 | kind << 2,
                        5 | instance << 26 | if tag == 1 { 0x84010 } else { 0 },
                    ][i as usize % 3]
                } else {
                    0
                }
            }
            0x2284..=0x22b4 | 0x3080..=0x308c | 0x2640..=0x2680 | PREEMPT => 0,
            0x800000..=0x807ffc => {
                u32::from(self.activity && self.scheduler == 127 && reg == 0x807ffc)
            }
            0x10a3c4 => 0x77,
            0x10a100 => 0x20,
            0x10a108 => 0x400e0100,
            0x87108 => 0x20420100,
            0x21644 => 1,
            0x87100 => self.sec2_cpu,
            0x8710c => {
                self.pass += 1;
                self.sec2_dma[self.pass - 1]
            }
            0x10a10c => self.pmu_dma,
            0x10a3c0 | 0x10a04c | 0x10ac08 => 0,
            SCHEDULING_DISABLE => self.scheduler,
            WPR_INDEX | VPR_INDEX => {
                let (index, period, mut raw) = if reg == WPR_INDEX {
                    let raw = if self.wpr == 0 {
                        0x0800_0000
                    } else {
                        0x1000 + self.wpr
                    };
                    (&mut self.wpr, self.wpr_period, raw)
                } else {
                    let raw = if self.vpr == 3 {
                        self.vpr_three | 3
                    } else {
                        0x38 + self.vpr
                    };
                    (&mut self.vpr, self.vpr_period, raw)
                };
                if period != 0 {
                    *index = (*index + 1) % period;
                }
                if let Some((at, delta)) = self.drift {
                    if self.reads.len() == at {
                        raw ^= delta;
                    }
                }
                self.reads.push((self.calls, reg, raw));
                raw
            }
            _ => panic!("read {reg:x}"),
        })
    }
    fn write32(&mut self, reg: u32, v: u32) -> Result<(), i32> {
        let rc = self.check();
        if !self.after {
            rc?;
        }
        self.writes.push((self.calls, reg, v));
        if self.ignore == self.calls {
            return Ok(());
        }
        match reg {
            SCHEDULING_DISABLE => {
                assert_eq!((v ^ self.scheduler).count_ones(), 1);
                assert!(v < 128);
                self.scheduler = if self.foreign { v | 0x80 } else { v };
            }
            WPR_INDEX if v <= 5 && self.scheduler == 127 => self.wpr = v,
            VPR_INDEX if v <= 3 && self.scheduler == 127 => self.vpr = v,
            _ => panic!("write {reg:x}={v:x}"),
        }
        rc
    }
}

#[test]
fn reversible_schedule_window() {
    let mut m = Model::new();
    m.run().unwrap();
    assert_eq!((m.scheduler, m.wpr, m.vpr), (0, 1, 2));
    assert_eq!(m.notes.last(), Some(&(0x5b, 1)));
    assert!(m.notes.contains(&(0xd, 65536)) && m.notes.contains(&(0xe, 32768)));
    let sched = [
        1, 0x21, 0x23, 0x2b, 0x2f, 0x3f, 0x7f, 0x3f, 0x2f, 0x2b, 0x23, 0x21, 1, 0,
    ];
    let writes: Vec<_> = m
        .writes
        .iter()
        .filter(|w| w.1 == SCHEDULING_DISABLE)
        .map(|w| w.2)
        .collect();
    assert_eq!(writes, sched);
    assert_eq!(m.writes.len(), 40);
    for &(n, reg, value) in &m.writes {
        for after in [false, true] {
            let mut failed = Model {
                fault: n,
                after,
                ..Model::new()
            };
            assert!(failed.run().is_err());
            assert!(!failed.notes.contains(&(0x5b, 1)));
            if n < m.writes[33].0 {
                assert_eq!(failed.scheduler, 0);
            }
        }
        if reg == SCHEDULING_DISABLE {
            let mut ignored = Model {
                ignore: n,
                ..Model::new()
            };
            assert!(ignored.run().is_err(), "ignored {value}");
        }
    }
    for fault in [1, 2, 18, 204, 205, 4100, 8400, m.calls - 1, m.calls]
        .into_iter()
        .chain(m.writes.iter().flat_map(|w| [w.0 - 1, w.0 + 1]))
    {
        assert!(Model {
            fault,
            ..Model::new()
        }
        .run()
        .is_err());
    }
}

#[test]
fn reject_busy_or_foreign_without_blind_undo() {
    let mut m = Model {
        activity: true,
        ..Model::new()
    };
    assert_eq!(m.run(), Err(-116));
    assert_eq!(m.scheduler, 0);
    assert_eq!(m.writes.len(), 14);
    let mut m = Model {
        foreign: true,
        ..Model::new()
    };
    assert_eq!(m.run(), Err(-116));
    assert_eq!(m.scheduler, 129);
    assert_eq!(m.writes.len(), 1);
    let mut m = Model {
        scheduler: 1,
        ..Model::new()
    };
    assert!(m.run().is_err());
    assert!(m.writes.is_empty());
    let mut m = Model {
        wpr: 6,
        ..Model::new()
    };
    assert_eq!(m.run(), Err(-95));
    assert!(m.writes.is_empty());
    assert!(m.notes.ends_with(&[(0x18, 0x1006), (0x19, 0x3a)]));
}

#[test]
fn vpr_three_is_only_a_saved_cursor() {
    for wpr in 0..=5 {
        for vpr in 0..=3 {
            for (wpr_period, vpr_period) in [(0, 0), (6, 0), (0, 4), (6, 4), (8, 4), (16, 4)] {
                let mut m = Model {
                    wpr,
                    vpr,
                    wpr_period,
                    vpr_period,
                    sec2_dma: [7, 1, 1, 1, 1],
                    ..Model::new()
                };
                m.run().unwrap();
                assert_eq!((m.scheduler, m.wpr, m.vpr), (0, wpr, vpr));
                let writes = |offset| {
                    m.writes
                        .iter()
                        .filter_map(|&(_, r, v)| (r == offset).then_some(v))
                        .collect::<Vec<_>>()
                };
                assert_eq!(writes(WPR_INDEX), [2, 3, 0, 1, 4, 5, 0, 1, wpr].repeat(2));
                assert_eq!(writes(VPR_INDEX), [0, 1, 2, vpr].repeat(2));
                assert_eq!(m.writes.len(), 40);
                let first = [m.reads[0].2, m.reads[1].2];
                for code in [0x18, 0x2b, 0x3b, 0x5d] {
                    assert!(m.notes.contains(&(code, first[0])));
                    assert!(m.notes.contains(&(code + 1, first[1])));
                }
                if wpr == 0 && vpr == 3 {
                    assert_eq!(first, [0x0800_0000, 3]);
                }
            }
        }
    }
}

#[test]
fn cursor_echo_must_repeat_before_suspension() {
    for wpr in 6..16 {
        let mut m = Model {
            wpr,
            ..Model::new()
        };
        assert_eq!(m.run(), Err(-95));
        assert!(m.writes.is_empty());
    }
    for (wpr_period, vpr_period) in [(2, 4), (5, 4), (6, 2), (6, 3)] {
        let mut m = Model {
            wpr: 0,
            vpr: 0,
            wpr_period,
            vpr_period,
            ..Model::new()
        };
        assert_eq!(m.run(), Err(-116));
        assert!(m.writes.is_empty());
    }
    for at in 0..20 {
        for delta in [1, 16, 1 << 31] {
            let mut m = Model {
                wpr: 0,
                vpr: 3,
                wpr_period: 6,
                vpr_period: 4,
                drift: Some((at, delta)),
                ..Model::new()
            };
            assert!(m.run().is_err(), "read {at} delta {delta}");
            assert!(m.writes.is_empty());
        }
    }
}

#[test]
fn full_cursor_recovery_must_finish_before_clearing_pending() {
    let make = || Model {
        wpr: 0,
        vpr: 3,
        wpr_period: 6,
        vpr_period: 4,
        vpr_three: 0x1234_567c,
        ..Model::new()
    };
    let mut m = make();
    m.run().unwrap();
    for &(call, reg, _) in m.writes.iter().filter(|w| w.1 == VPR_INDEX && w.2 == 3) {
        let start = m.reads.iter().position(|&(c, _, _)| c > call).unwrap();
        assert_eq!(m.reads[start].2, 0x1234_567f);
        assert!(m.reads.len() >= start + 4);
        for (i, &(_, port, _)) in m.reads.iter().enumerate().skip(start).take(4) {
            assert_eq!(port, reg);
            for delta in [1, 4, 16, 1 << 31] {
                let mut corrupt = Model {
                    drift: Some((i, delta)),
                    ..make()
                };
                assert_eq!(corrupt.run(), Err(-16));
                assert!(corrupt.notes.windows(3).any(|w| w
                    == [
                        (0x70, port),
                        (0x71, m.reads[i].2 ^ delta),
                        (0x72, m.reads[i].2)
                    ]));
                assert!(corrupt.notes.contains(&(0x5a, 1)));
                assert_eq!(corrupt.scheduler, 0);
                assert!(!corrupt.notes.contains(&(0x5b, 1)));
            }
        }
    }
}

#[test]
fn cursor_read_faults_and_ignored_restores_never_report_success() {
    for (wpr_period, vpr_period) in [(0, 0), (6, 4), (16, 4)] {
        let make = || Model {
            wpr: 0,
            vpr: 3,
            wpr_period,
            vpr_period,
            ..Model::new()
        };
        let mut good = make();
        good.run().unwrap();
        for (i, &(call, reg, _)) in good.reads.iter().enumerate() {
            for mut failed in [
                Model {
                    fault: call,
                    ..make()
                },
                Model {
                    drift: Some((i, 1 << 31)),
                    ..make()
                },
                Model {
                    drift: Some((i, 1)),
                    ..make()
                },
            ] {
                assert!(failed.run().is_err(), "port {reg:x}, read {i}");
                assert_eq!(failed.scheduler, 0);
                assert!(!failed.notes.contains(&(0x5b, 1)));
                if call < good.writes[0].0 {
                    assert!(failed.writes.is_empty());
                }
            }
        }
        if vpr_period == 0 {
            // The final indexed read leaves a fixed port at 2. A lost
            // restore to 3 must leave recovery pending, even on pass two.
            for &(call, _, _) in good.writes.iter().filter(|w| w.1 == VPR_INDEX && w.2 == 3) {
                let mut failed = Model {
                    ignore: call,
                    ..make()
                };
                assert_eq!(failed.run(), Err(-16));
                assert_eq!((failed.scheduler, failed.vpr), (0, 2));
                assert!(failed.notes.contains(&(0x5a, 1)));
                assert!(!failed.notes.contains(&(0x5b, 1)));
            }
        }
    }
}

#[test]
fn cursor_write_scope_and_first_mismatch() {
    let mut m = Model::new();
    let saved = Cursors::capture(&mut m).unwrap();
    {
        use gp10x_probe::Io;
        let mut port = saved.transport(&mut m);
        for (reg, value) in [(VPR_INDEX, 3), (VPR_INDEX, 4), (WPR_INDEX, 6), (0, 0)] {
            assert_eq!(port.write32(reg, value), Err(-22));
        }
    }
    assert!(m.writes.is_empty());
    for (i, reg, expected) in [(2, WPR_INDEX, 0x1001), (3, VPR_INDEX, 0x3a)] {
        let mut m = Model {
            drift: Some((i, 16)),
            ..Model::new()
        };
        assert_eq!(m.run(), Err(-116));
        assert!(m.writes.is_empty());
        assert!(m.notes.ends_with(&[
            (0x70, reg),
            (0x71, expected ^ 16),
            (0x72, expected),
            (0x64, reg)
        ]));
    }
}

#[test]
fn disabled_sec2_does_not_grant_firmware_readiness() {
    for sec2_dma in [0, 1, 6, 7] {
        let mut m = Model {
            sec2_dma: [sec2_dma; 5],
            ..Model::new()
        };
        m.run().unwrap();
        assert!(m.notes.contains(&(0x61, 0x6cd0c0)));
        for base in [1, 0x80, 0xa0, 0x40, 0x90] {
            assert!(m.notes.contains(&(base + 11, sec2_dma)));
        }
        assert_eq!(m.writes.len(), 40);
    }
    for mut m in [
        Model {
            pmc_extra: 1 << 14,
            ..Model::new()
        },
        Model {
            bit_delta: 1,
            ..Model::new()
        },
        Model {
            sec2_cpu: 0x20,
            ..Model::new()
        },
        Model {
            sec2_cpu: 0,
            sec2_dma: [0; 5],
            ..Model::new()
        },
        Model {
            pmu_dma: 6,
            ..Model::new()
        },
        Model {
            sec2_dma: [0xbad00000; 5],
            ..Model::new()
        },
        Model {
            sec2_dma: [u32::MAX; 5],
            ..Model::new()
        },
    ] {
        assert!(m.run().is_err());
        assert!(m.writes.is_empty());
    }
    let mut m = Model {
        sec2_dma: [7, 7, 7, 6, 7],
        ..Model::new()
    };
    assert_eq!(m.run(), Err(-116));
    assert_eq!(m.scheduler, 0);
    assert!(!m.notes.contains(&(0x5b, 1)));
}

#[test]
fn only_complete_scrub_clear_during_channel_scan_can_change_the_baseline() {
    for old in 0..8 {
        for new in 0..8 {
            let mut m = Model {
                sec2_dma: [old, new, new, new, new],
                ..Model::new()
            };
            if old == new || new == old & 1 {
                m.run().unwrap();
                assert_eq!(m.writes.len(), 40);
                assert_eq!((m.scheduler, m.wpr, m.vpr), (0, 1, 2));
                assert!(m.notes.contains(&(0x0c, old)));
                for code in [0x8b, 0xab, 0x4b, 0x9b] {
                    assert!(m.notes.contains(&(code, new)));
                }
            } else {
                assert_eq!(m.run(), Err(-116));
                assert!(m.writes.is_empty());
            }
        }
    }
}

#[test]
fn reject_drift_before_during_and_after_the_hold() {
    let mut before = [0; 12];
    before[11] = 7;
    let mut after = before;
    after[11] = 1;
    for i in 0..12 {
        for bit in 0..32 {
            let mut drift = after;
            drift[i] ^= 1 << bit;
            assert!(!preflight(before, &drift));
        }
    }
    for pass in 2..5 {
        let mut m = Model {
            sec2_dma: [7, 1, 1, 1, 1],
            ..Model::new()
        };
        m.sec2_dma[pass] = 7;
        assert_eq!(m.run(), Err(-116));
        assert_eq!(m.writes.len(), if pass == 2 { 0 } else { 40 });
        assert_eq!((m.scheduler, m.wpr, m.vpr), (0, 1, 2));
        assert!(!m.notes.contains(&(0x5b, 1)));
    }
}

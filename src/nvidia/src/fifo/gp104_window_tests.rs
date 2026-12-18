extern crate std;
use super::*;
use std::vec::Vec;

#[derive(Default)]
struct Model {
    scheduler: u32,
    wpr: u32,
    vpr: u32,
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
            WPR_INDEX => 0x1000 + self.wpr,
            VPR_INDEX => 0x38 + self.vpr,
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
            VPR_INDEX if v <= 2 && self.scheduler == 127 => self.vpr = v,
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
        vpr: 3,
        ..Model::new()
    };
    assert_eq!(m.run(), Err(-95));
    assert!(m.writes.is_empty());
    assert!(m.notes.ends_with(&[(0x18, 0x1001), (0x19, 0x3b)]));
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

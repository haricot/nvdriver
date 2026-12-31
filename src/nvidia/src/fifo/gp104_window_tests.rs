extern crate std;
use super::*;
use gp10x_probe::{VPR_INDEX, WPR_INDEX};
use std::vec::Vec;

#[derive(Default)]
struct Model {
    fifo: Option<Owner>,
    swap_fifo: Option<u32>,
    fifo_override: Option<(u32, u32)>,
    wpr1_needs_acr: bool,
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
    pmu_cpu: u32,
    pmu_dma: u32,
    bit_delta: u32,
    pmc_extra: u32,
    calls: usize,
    writes: Vec<(usize, u32, u32)>,
    notes: Vec<(u32, u32)>,
    observe: bool,
    capacity: bool,
    qualify: bool,
    records: Vec<u8>,
    policy_reads: Vec<(usize, u32)>,
    changed_policy: Option<usize>,
    selector: u32,
    stop: [u32; 4],
    stop_reads: Vec<(usize, u32)>,
    config: [u32; 4],
    caps: Vec<(usize, u32)>,
    nvdec_state: [u32; 9],
    nvdec_state_override: Option<(usize, u32)>,
    state_reads: Vec<(usize, u32)>,
    foreign_pmc: bool,
    dropped_at: usize,
    minimal: bool,
    extra: Vec<(usize, u32)>,
    override_word: Option<(usize, u32)>,
    loss: usize,
    last_owned: usize,
}
impl Model {
    fn new() -> Self {
        Self {
            wpr: 1,
            vpr: 2,
            pmu_cpu: 0x20,
            sec2_cpu: 0x10,
            sec2_dma: [7; 5],
            ..Self::default()
        }
    }
    fn capacity() -> Self {
        Self {
            capacity: true,
            observe: true,
            config: [0x3064, 0x3064, 0x20d, 0x20d],
            sec2_dma: [1; 5],
            vpr: 3,
            vpr_period: 4,
            wpr: 0,
            wpr_period: 16,
            ..Self::new()
        }
    }
    fn qualification() -> Self {
        let mut records = std::vec![0; 5 * 192];
        for (i, id) in [2, 3, 4, 0, 7].into_iter().enumerate() {
            records[i * 192] = 1;
            records[i * 192 + 32] = 1;
            records[i * 192 + 72] = id;
        }
        Self {
            records,
            qualify: true,
            config: [0x996b1136, 0x996b1136, 0x2040c028, 0x2040c028],
            // Synthetic CPUCTL and DMACTL. The capacity trace has neither.
            stop: [0x10, 1, 0x10, 1],
            nvdec_state: [0, 0xfff2, 0x10, 1, 0, 0, 0x1, 0x11, 0x110],
            ..Self::capacity()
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
    fn storage() -> Storage {
        Storage {
            cache: EngineCache::new(GpuId(0x100)).unwrap(),
            topology: Topology::EMPTY,
            scratch: TopologyScratch {
                masks: [0; 16],
                words: [0; 64],
            },
            probe: MaybeUninit::uninit(),
            used: 0,
            attempted: 0,
            power: power::Power::default(),
            provider: lsfm::Slot::Empty,
            complete: false,
            image_bytes: 0,
            inventory: Default::default(),
        }
    }
    fn run(&mut self) -> Result<(), i32> {
        let mut slot = Self::storage();
        let result = slot.run(self);
        assert_eq!(slot.provider_retained(), self.qualify && result.is_ok());
        let calls = self.calls;
        assert_eq!(slot.run(self), Err(-16));
        assert_eq!(self.calls, calls);
        result
    }
}
impl Io for Model {
    fn nvdec_observe(&self) -> bool {
        self.observe
    }
    fn nvdec_capacity(&self) -> bool {
        self.capacity
    }
    fn lsfm_records(&self) -> Option<&[u8]> {
        (!self.records.is_empty()).then_some(&self.records)
    }
    fn nvdec_qualify(&self) -> bool {
        self.qualify
    }
    fn bind_fifo(&mut self, owner: Owner) -> Result<(), i32> {
        assert!(self.qualify && self.fifo.is_none());
        self.fifo = Some(owner);
        Ok(())
    }
    fn fifo_owner(&self) -> Option<Owner> {
        self.fifo
    }
    fn switch_nvdec(&mut self, enable: bool) -> Result<(), i32> {
        assert!(self.capacity && self.observe);
        assert_eq!(self.scheduler, 127);
        self.owned()?;
        let (before, after) = if enable {
            (PMC_OFF, PMC_ON)
        } else {
            (PMC_ON, PMC_OFF)
        };
        assert_eq!(gp10x_probe::Io::read32(self, 0x200)?, before);
        self.owned()?;
        gp10x_probe::Io::write32(self, 0x200, after)
    }
    fn owned(&mut self) -> Result<(), i32> {
        self.check()?;
        if self.loss != 0 && self.calls >= self.loss {
            return Err(-116);
        }
        self.last_owned = self.calls;
        Ok(())
    }
    fn note(&mut self, n: u32, v: u32) {
        self.notes.push((n, v));
        if self.swap_fifo == Some(n) {
            let other = EngineCache::<10>::new(GpuId(0x100)).unwrap().owner();
            assert_ne!(self.fifo, Some(other));
            self.fifo = Some(other);
        }
    }
}
impl gp10x_probe::Io for Model {
    type Error = i32;
    fn read32(&mut self, reg: u32) -> Result<u32, i32> {
        self.check()?;
        if let Some((at, value)) = self.fifo_override {
            if at == reg {
                return Ok(value);
            }
        }
        let policy = self.qualify
            && matches!(
                reg,
                0x1373a0 | 0x21434 | 0x10e5f8 | 0x21c04 | 0x627100 | 0x10ac08 | 0x21644
            )
            && matches!(self.notes.last(), Some((0x4c, 127) | (0x8c, 1)));
        if policy {
            assert_eq!(self.scheduler, 127);
            assert_eq!(self.last_owned + 1, self.calls);
            self.policy_reads.push((self.calls, reg));
        }
        let value = match reg {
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
            0x10a100 => self.pmu_cpu,
            0x10a108 => 0x400e0100,
            0x87108 => 0x20420100,
            0x21644 => 1,
            0x87100 => self.sec2_cpu,
            0x8710c => {
                if self.capacity {
                    return Ok(self.sec2_dma[0]);
                }
                self.pass += 1;
                self.sec2_dma[self.pass - 1]
            }
            0x10a10c => self.pmu_dma,
            0x10a3c0 | 0x10a04c => 0,
            0x10ac08 => self.selector,
            0x84100 | 0x8410c => {
                assert!(self.qualify && self.capacity);
                assert_eq!(self.last_owned + 1, self.calls);
                assert_eq!((self.scheduler, self.pmc_extra), (127, 1 << 15));
                let i = self.stop_reads.len();
                self.stop_reads.push((self.calls, reg));
                self.stop[i]
            }
            0x84108 | 0x8412c => {
                assert!(self.capacity);
                assert_eq!(self.last_owned + 1, self.calls);
                assert_eq!(self.scheduler, 127);
                assert_eq!(self.pmc_extra, 1 << 15);
                self.caps.push((self.calls, reg));
                if self.foreign_pmc {
                    self.pmc_extra |= 1 << 18;
                }
                if self.dropped_at == self.caps.len() {
                    self.pmc_extra = 0;
                }
                self.config[self.caps.len() - 1]
            }
            0x84008 | 0x84018 | 0x8401c | 0x84048 | 0x84040 | 0x84044 | 0x84240 | 0x84294
            | 0x84624 => {
                assert!(self.qualify && self.capacity);
                assert_eq!(self.last_owned + 1, self.calls);
                assert_eq!((self.scheduler, self.pmc_extra), (127, 1 << 15));
                let idx = self.state_reads.len();
                self.state_reads.push((self.calls, reg));
                if let Some((at, word)) = self.nvdec_state_override {
                    if idx == at {
                        return Ok(word);
                    }
                }
                let slot = match reg {
                    0x84008 => 0,
                    0x84018 => 1,
                    0x8401c => 2,
                    0x84048 => 3,
                    0x84040 => 4,
                    0x84044 => 5,
                    0x84240 => 6,
                    0x84294 => 7,
                    0x84624 => 8,
                    _ => unreachable!(),
                };
                self.nvdec_state[slot]
            }
            0x1373a0 | 0x21434 | 0x10e5f8 | 0x21c04 | 0x627100 | 0x10e5f4 | 0x10e5fc | 0x2167c => {
                assert!(self.observe);
                assert_eq!(self.scheduler, 127);
                assert_eq!(self.last_owned + 1, self.calls);
                let n = self.extra.len();
                self.extra.push((self.calls, reg));
                if let Some((at, word)) = self.override_word {
                    if n == at {
                        return Ok(word);
                    }
                }
                if self.capacity {
                    match reg {
                        0x1373a0 => 10,
                        0x21434 | 0x2167c => 1,
                        0x627100 => 16,
                        0x10e5f4 => 0x1e00,
                        0x10e5fc => 0x206001d3,
                        _ => 0,
                    }
                } else {
                    match reg {
                        0x1373a0 => 10,
                        0x21434 => u32::from(!self.minimal),
                        0x10e5f8 => {
                            if self.minimal {
                                1 << 19
                            } else {
                                1 << 23
                            }
                        }
                        0x21c04 => u32::from(self.minimal),
                        0x627100 => {
                            if n % 10 == 5 {
                                0x40
                            } else {
                                0x10
                            }
                        }
                        0x10e5f4 => {
                            if self.minimal {
                                1 << 16
                            } else {
                                0x80000007
                            }
                        }
                        0x10e5fc => 0x10000000,
                        0x2167c => 0,
                        _ => unreachable!(),
                    }
                }
            }
            SCHEDULING_DISABLE => self.scheduler,
            WPR_INDEX | VPR_INDEX => {
                let (index, period, mut raw) = if reg == WPR_INDEX {
                    let raw = if self.qualify && self.wpr == 2 {
                        0x1fff_fe02
                    } else if self.qualify && self.wpr == 3 && !self.wpr1_needs_acr {
                        3
                    } else if self.wpr == 0 {
                        0x0800_0000
                    } else {
                        0x1000 + self.wpr
                    };
                    (&mut self.wpr, self.wpr_period, raw)
                } else {
                    let raw = if self.vpr == 3 {
                        self.vpr_three | 3
                    } else {
                        (if self.minimal { 0x28 } else { 0x38 }) + self.vpr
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
        };
        Ok(
            if policy && self.changed_policy == Some(self.policy_reads.len() - 1) {
                value ^ (1 << 19)
            } else {
                value
            },
        )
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
            0x200 if self.capacity => {
                assert_eq!(self.scheduler, 127);
                assert!(matches!(v, PMC_ON | PMC_OFF));
                self.pmc_extra = v ^ PMC_OFF;
            }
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
fn initial_inventory_brackets_every_channel_and_stops_at_first_fault() {
    let mut scratch = core::array::from_fn(|_| Model::storage().scratch);
    let mut model = Model::new();
    let mut regs = Vec::new();
    inspect_initial(&mut scratch, |reg| {
        regs.push(reg);
        gp10x_probe::Io::read32(&mut model, reg)
    })
    .unwrap();
    assert!(model.writes.is_empty() && model.reads.is_empty());
    assert_eq!(scratch[0].words, scratch[1].words);
    let start = regs.iter().position(|&reg| reg == 0x800000).unwrap();
    let end = start + 8192;
    for (index, &reg) in regs[start..end].iter().enumerate() {
        assert_eq!(reg, 0x800000 + 4 * index as u32);
    }
    let mut fail = |at: usize, fault, expected| {
        let mut calls = 0;
        let mut model = Model::new();
        let rc = inspect_initial(&mut scratch, |reg| {
            calls += 1;
            if calls == at + 1 {
                return fault;
            }
            gp10x_probe::Io::read32(&mut model, reg)
        });
        assert_eq!((rc, calls), (Err(expected), at + 1), "at {at}");
    };
    for list in 0..7 {
        let reg = 0x2284 + 8 * list as u32;
        for at in [start - 7 + list, end + 3 + list] {
            assert_eq!(regs[at], reg);
            fail(at, Ok(1 << 20), -116);
        }
    }
    fail(
        regs.iter().position(|&reg| reg == 0x2004).unwrap(),
        Ok(5),
        -116,
    );
    fail(start - 8, Ok(4095), -116);
    fail(start, Ok(1), -116);
    fail(start + 1, Ok(0xbad00001), -5);
    fail(end - 2, Ok(u32::MAX), -5);
    fail(end - 1, Ok(1), -116);
    fail(end, Ok(4095), -116);
    let last = |reg| regs.iter().rposition(|&r| r == reg).unwrap();
    fail(last(0x308c), Ok(1 << 15), -16);
    fail(last(0x2680), Ok(1 << 31), -16);
    fail(last(PREEMPT), Ok(1), -16);
    fail(last(SCHEDULING_DISABLE), Ok(1), -16);
    fail(last(0x200), Ok(PMC_ON), -116);
    fail(regs.len() - 1, Err(-19), -19);
}

#[test]
fn initial_inventory_rejects_different_stable_tables() {
    let mut scratch = core::array::from_fn(|_| Model::storage().scratch);
    let mut model = Model::new();
    let mut late = false;
    let rc = inspect_initial(&mut scratch, |reg| {
        late |= reg == 0x807ffc;
        let value = gp10x_probe::Io::read32(&mut model, reg)?;
        // Change a reset field across the scan, preserving the routes.
        Ok(if late && reg == 0x22700 {
            value ^ (1 << 9)
        } else {
            value
        })
    });
    assert_eq!(rc, Err(-116));
    assert_eq!(scratch[0].words[0] ^ scratch[1].words[0], 1 << 9);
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
fn acr_wpr_keeps_the_cursor_after_the_restore_read() {
    let make = |wpr| Model {
        scheduler: 0x7f,
        wpr,
        ..Model::capacity()
    };
    for wpr in 0..16 {
        let mut io = make(wpr);
        let mut probe = Probe::new();
        let result = observe_acr_wpr(&mut probe, &mut io);
        assert_eq!((io.wpr, io.vpr), (wpr, 3));
        assert!(io.reads.iter().all(|&(_, r, _)| r == WPR_INDEX));
        assert!(!probe.recovery_required());
        if wpr > 5 {
            assert!(result.is_err() && io.writes.is_empty());
            continue;
        }
        let order = [2, 3, 0, 1, 4, 5, 0, 1];
        assert_eq!(result.unwrap().raw_reads.map(|v| v & 15), order);
        assert_eq!(io.reads.len(), 32 + 8 + 16);
        assert!(io.writes.iter().all(|&(_, r, _)| r == WPR_INDEX));
        assert!(io
            .writes
            .iter()
            .map(|w| w.2)
            .eq(order.into_iter().chain([wpr])));
    }
    for period in [0, 6, 15] {
        let mut io = Model {
            wpr_period: period,
            ..make(0)
        };
        assert!(observe_acr_wpr(&mut Probe::new(), &mut io).is_err());
        assert!(io.writes.is_empty());
    }
}

#[test]
fn acr_wpr_requires_all_passive_and_indexed_words_to_match() {
    for index in 0..56 {
        let mut io = Model {
            scheduler: 0x7f,
            drift: Some((index, 0x10)),
            ..Model::capacity()
        };
        let mut probe = Probe::new();
        assert!(
            observe_acr_wpr(&mut probe, &mut io).is_err(),
            "word {index}"
        );
        assert_eq!(probe.recovery_required(), index >= 40);
        if index < 32 {
            assert!(io.writes.is_empty());
        } else if index < 40 {
            assert_eq!(io.wpr, 0);
        } else {
            let calls = io.calls;
            assert_eq!(
                observe_acr_wpr(&mut probe, &mut io),
                Err(gp10x_probe::Error::RecoveryRequired)
            );
            assert_eq!(calls, io.calls);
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

#[test]
fn nvdec_reads_only_in_the_explicit_window() {
    let mut previous = Model::new();
    previous.run().unwrap();
    assert!(previous.extra.is_empty());
    let writes = |m: &Model| {
        m.writes
            .iter()
            .map(|&(_, reg, v)| (reg, v))
            .collect::<Vec<_>>()
    };
    for minimal in [false, true] {
        let mut m = Model {
            observe: true,
            minimal,
            ..Model::new()
        };
        m.run().unwrap();
        let registers: &[u32] = if minimal {
            &[0x1373a0, 0x21434, 0x10e5f8, 0x1373a0, 0x21c04, 0x10e5f4]
        } else {
            &[
                0x1373a0, 0x21434, 0x10e5f8, 0x1373a0, 0x21c04, 0x627100, 0x627100, 0x10e5f4,
                0x10e5fc, 0x2167c,
            ]
        };
        assert_eq!(
            m.extra.iter().map(|r| r.1).collect::<Vec<_>>(),
            registers.repeat(2)
        );
        assert_eq!(writes(&m), writes(&previous));
        assert_eq!((m.scheduler, m.wpr, m.vpr), (0, 1, 2));
        assert!(m
            .notes
            .ends_with(&[(0xf1, if minimal { 0 } else { 127 }), (0x5b, 1)]));
        if !minimal {
            let strip = m
                .notes
                .iter()
                .copied()
                .filter(|n| n.0 < 0xd0)
                .collect::<Vec<_>>();
            assert_eq!(strip, previous.notes);
        }
    }
}

#[test]
fn nvdec_read_errors_recover_only_while_owned() {
    let mut success = Model {
        observe: true,
        ..Model::new()
    };
    success.run().unwrap();
    assert_eq!(success.extra.len(), 20);
    for (n, &(call, reg)) in success.extra.iter().enumerate() {
        for (fault, override_word) in [
            (call, None),
            (call - 1, None),
            (0, Some((n, u32::MAX))),
            (0, Some((n, 0xbad01234))),
        ] {
            let mut failed = Model {
                observe: true,
                fault,
                override_word,
                ..Model::new()
            };
            assert_eq!(failed.run(), Err(-5));
            assert_eq!((failed.scheduler, failed.wpr, failed.vpr), (0, 1, 2));
            assert!(failed.notes.contains(&(0x57, 0)));
            assert!(!failed.notes.iter().any(|e| matches!(e.0, 0xf1 | 0x5b)));
            if fault != call - 1 {
                assert!(failed.notes.contains(&(0xf2, reg)));
            }
        }
        let mut lost = Model {
            observe: true,
            loss: call - 1,
            ..Model::new()
        };
        assert_eq!(lost.run(), Err(-116));
        assert!(lost.writes.iter().all(|w| w.0 < call));
        assert_eq!(lost.extra.len(), n);
        assert!(lost.notes.contains(&(0x59, 7)));
    }
}

#[test]
fn nvdec_compares_raw_words_and_refuses_unconfirmed_recovery() {
    let mut success = Model {
        observe: true,
        ..Model::new()
    };
    success.run().unwrap();
    for slot in 0..10 {
        let &(_, word) = success
            .notes
            .iter()
            .find(|e| e.0 == 0xd0 + slot as u32)
            .unwrap();
        let mut m = Model {
            observe: true,
            override_word: Some((10 + slot, word ^ (1 << 24))),
            ..Model::new()
        };
        assert_eq!(m.run(), Err(-116));
        assert_eq!(m.extra.len(), 11 + slot);
        assert_eq!((m.scheduler, m.wpr, m.vpr), (0, 1, 2));
        assert!(!m.notes.iter().any(|e| e.0 == 0xf1));
        assert!(m.notes.contains(&(0x70, success.extra[slot].1)));
    }
    let mut changed = Model {
        observe: true,
        override_word: Some((3, 11)),
        ..Model::new()
    };
    assert_eq!(changed.run(), Err(-116));
    assert_eq!(changed.extra.len(), 4);
    for &fault in &[success.writes.last().unwrap().0, success.calls] {
        let mut m = Model {
            observe: true,
            fault,
            ..Model::new()
        };
        assert!(m.run().is_err());
        assert!(!m.notes.iter().any(|e| e.0 == 0xf1));
    }
}

#[test]
fn capacity_interval_is_bounded_and_restored_before_lists() {
    let mut m = Model::capacity();
    let rc = m.run();
    assert_eq!(rc, Ok(()), "{:?}", m.notes);
    assert_eq!(
        m.caps.iter().map(|x| x.1).collect::<Vec<_>>(),
        [0x8412c, 0x8412c, 0x84108, 0x84108]
    );
    assert_eq!(m.writes.len(), 42);
    assert_eq!(
        &m.writes[33..35]
            .iter()
            .map(|&(_, r, v)| (r, v))
            .collect::<Vec<_>>(),
        &[(0x200, PMC_ON), (0x200, PMC_OFF)]
    );
    assert!(m
        .caps
        .iter()
        .all(|&(i, _)| i > m.writes[33].0 && i < m.writes[34].0));
    assert!(m.notes.contains(&(0x75, 0x1000d)));
    assert_eq!((m.scheduler, m.pmc_extra, m.vpr, m.wpr), (0, 0, 3, 0));
    for n in 0..4 {
        for value in [u32::MAX, 0xbad00001, 0] {
            let mut bad = Model::capacity();
            bad.config[n] = value;
            assert!(bad.run().is_err());
            assert_eq!((bad.scheduler, bad.pmc_extra), (0, 0));
            assert!(!bad
                .notes
                .iter()
                .any(|&(code, _)| code == 0x75 || code == 0x5b));
        }
    }
    for value in [0x20c, 13] {
        let mut bad = Model::capacity();
        bad.config[2..].fill(value);
        assert_eq!(bad.run(), Err(-71));
        assert_eq!((bad.scheduler, bad.pmc_extra), (0, 0));
    }
}

#[test]
fn capacity_handles_uncertain_stores_and_never_uses_a_lost_owner() {
    let mut ok = Model::capacity();
    ok.run().unwrap();
    for (index, enable) in [(33, true), (34, false)] {
        for after in [true, false] {
            let mut m = Model::capacity();
            m.fault = ok.writes[index].0;
            m.after = after;
            assert!(m.run().is_err());
            assert_eq!(m.pmc_extra, if !enable && !after { 1 << 15 } else { 0 });
            assert_eq!(m.scheduler, if !enable && !after { 127 } else { 0 });
            if enable {
                assert!(m.caps.is_empty());
            }
            assert!(!m.notes.iter().any(|&(code, _)| code == 0x5b));
        }
        let mut ignored = Model::capacity();
        ignored.ignore = ok.writes[index].0;
        assert!(ignored.run().is_err());
        assert_eq!(ignored.scheduler, if enable { 0 } else { 127 });
    }
    for &(i, _) in &ok.caps {
        let mut m = Model::capacity();
        m.fault = i;
        assert!(m.run().is_err());
        assert_eq!((m.scheduler, m.pmc_extra), (0, 0));
        assert_eq!(m.writes.len(), 42);
    }
    for loss in ok.writes[33].0 + 1..ok.writes[34].0 {
        let mut m = Model::capacity();
        m.loss = loss;
        assert!(m.run().is_err());
        assert_eq!(m.scheduler, 127);
        assert!(!m.writes.iter().any(|&(i, _, _)| i >= loss));
        assert!(!m.caps.iter().any(|&(i, _)| i > loss));
    }
    for dropped_at in 1..=4 {
        let mut m = Model::capacity();
        m.dropped_at = dropped_at;
        assert_eq!(m.run(), Err(-116));
        assert_eq!(
            (m.writes.len(), m.scheduler, m.caps.len()),
            (34, 127, dropped_at)
        );
        assert!(m.notes.contains(&(0x76, 3)));
    }
    let mut m = Model::capacity();
    m.foreign_pmc = true;
    assert!(m.run().is_err());
    assert_eq!(m.writes.len(), 34);
    assert_eq!(m.scheduler, 127);
    assert_eq!(m.caps.len(), 1);
    assert!(m.notes.contains(&(0x76, 3)));
}

#[test]
fn qualification_checks_production_before_any_store() {
    for mut bad in [
        Model {
            capacity: false,
            ..Model::qualification()
        },
        Model {
            observe: false,
            ..Model::qualification()
        },
        Model {
            selector: 1 << 20,
            ..Model::qualification()
        },
        Model {
            wpr_period: 6,
            ..Model::qualification()
        },
        Model {
            vpr_period: 0,
            ..Model::qualification()
        },
    ] {
        assert!(bad.run().is_err());
        assert!(bad.writes.is_empty());
    }
}

#[test]
fn qualification_refuses_a_replaced_fifo_even_on_the_same_pci_device() {
    for (point, writes) in [
        (0x7f, 0),
        (0x10, 1),
        (0x17, 7),
        (0x4c, 33),
        (0x8c, 33),
        (0x8e, 33),
        (0x66, 34),
        (0x78, 34),
        (0x6c, 35),
        (0x7c, 35),
        (0x50, 36),
        (0xf1, 42),
    ] {
        let mut io = Model {
            swap_fifo: Some(point),
            ..Model::qualification()
        };
        assert!(io.run().is_err(), "{point:x}");
        assert_eq!(io.writes.len(), writes, "{point:x}");
        assert!(!io.notes.contains(&(0x8d, 1)));
    }
}

#[test]
fn qualification_cannot_prepare_an_acr_image_under_the_pci_owner() {
    let mut io = Model {
        wpr1_needs_acr: true,
        ..Model::qualification()
    };
    assert_eq!(io.run(), Err(-95));
    assert_eq!(io.scheduler, 0);
    assert_eq!(io.pmc_extra, 0);
    assert!(!io.writes.iter().any(|&(_, reg, _)| reg == 0x200));
    assert!(!io.notes.contains(&(0x8c, 1)));
}

#[test]
fn qualification_reports_the_verified_cycles_in_selector_order() {
    let mut baseline = Model::qualification();
    baseline.run().unwrap();
    for wpr in 0..6 {
        for vpr in 0..4 {
            let mut io = Model {
                wpr,
                vpr,
                vpr_three: 0x1000,
                ..Model::qualification()
            };
            io.run().unwrap();
            assert_eq!(io.reads.len(), baseline.reads.len());
            assert_eq!(io.writes.len(), 42);
            assert_eq!((io.wpr, io.vpr), (wpr, vpr));
            let words = [
                0x0800_0000,
                0x1001,
                0x1fff_fe02,
                3,
                0x1004,
                0x1005,
                0x38,
                0x39,
                0x3a,
                0x1003,
            ];
            let start = io.notes.iter().position(|v| *v == (0x8f, 10)).unwrap();
            for (i, base) in [0xc4, 0xf3].into_iter().enumerate() {
                for (j, raw) in words.iter().enumerate() {
                    assert_eq!(io.notes[start + 1 + 10 * i + j], (base + j as u32, *raw));
                }
            }
            assert_eq!(io.notes[start + 21], (0x8d, 1));
        }
    }
    // A changed final word, including opaque VPR bits, must not
    // publish a partial pair. The scheduler has already resumed.
    for index in baseline.reads.len() - 20..baseline.reads.len() {
        let mut io = Model {
            drift: Some((index, 0x10)),
            ..Model::qualification()
        };
        assert_eq!(io.run(), Err(-116));
        assert_eq!(io.scheduler, 0);
        assert!(!io
            .notes
            .iter()
            .any(|&(code, _)| { matches!(code, 0x8d | 0x8f | 0xc4..=0xcd | 0xf3..=0xfc) }));
    }
    let mut io = Model::capacity();
    io.run().unwrap();
    assert!(!io.notes.iter().any(|&(code, _)| code == 0x8f));
}

#[test]
fn qualification_requires_two_stable_stops_then_both_protection_cycles() {
    let mut m = Model::qualification();
    m.run().unwrap();
    let on = m.writes[33].0;
    let off = m.writes[34].0;
    let resume = m.writes[35].0;
    assert_eq!(
        m.stop_reads.iter().map(|x| x.1).collect::<Vec<_>>(),
        [0x84100, 0x8410c, 0x84100, 0x8410c]
    );
    assert!(m.stop_reads.iter().all(|&(i, _)| on < i && i < off));
    assert_eq!(m.writes.len(), 42);
    assert_eq!((m.scheduler, m.pmc_extra, m.wpr, m.vpr), (0, 0, 0, 3));
    assert!(m.notes.contains(&(0x7c, PMC_OFF)));
    for code in [0x7f, 0x8c, 0x8d] {
        assert!(m.notes.contains(&(code, 1)));
    }
    let mut checked = 0;
    for (i, &(call, reg, raw)) in m.reads.iter().enumerate() {
        if off < call && call < resume {
            checked += 1;
            let mut bad = Model::qualification();
            bad.drift = Some((
                i,
                if reg == VPR_INDEX && raw & 3 == 2 {
                    16
                } else {
                    1 << 20
                },
            ));
            assert_eq!(bad.run(), Err(-116));
            assert_eq!((bad.scheduler, bad.pmc_extra), (127, 0));
            assert!(!bad.notes.contains(&(0x7c, PMC_OFF)));
        }
    }
    assert_eq!(checked, 40);
    for &(call, _) in &m.stop_reads {
        for mut bad in [
            Model {
                fault: call,
                ..Model::qualification()
            },
            Model {
                loss: call - 1,
                ..Model::qualification()
            },
        ] {
            assert!(bad.run().is_err());
            assert!(bad.writes.iter().all(|w| w.0 < call));
            assert_eq!((bad.scheduler, bad.pmc_extra), (127, 1 << 15));
        }
    }
}

#[test]
fn qualification_cannot_infer_stop_from_capacity_or_a_single_sample() {
    for (i, word) in [
        (0, 0),
        (0, u32::MAX),
        (1, 2),
        (1, 4),
        (2, 0x50),
        (2, 0),
        (3, 0),
        (3, 0xbad00000),
        (3, 7),
    ] {
        let mut bad = Model::qualification();
        bad.stop[i] = word;
        assert!(bad.run().is_err());
        assert_eq!((bad.scheduler, bad.pmc_extra), (127, 1 << 15));
        assert_eq!(bad.writes.len(), 34);
        assert!(bad.notes.contains(&(0x76, 3)));
        assert!(!bad
            .notes
            .iter()
            .any(|&(code, _)| matches!(code, 0x5b | 0x75 | 0x7c)));
    }
}

#[test]
fn qualification_requires_five_regular_ls_records_in_registration_order() {
    for size in [0, 959, 961] {
        let mut io = Model::qualification();
        io.records.resize(size, 0);
        assert!(io.run().is_err());
        assert_eq!((io.scheduler, io.pmc_extra), (0, 0));
        assert!(io.caps.is_empty());
    }
    for i in 0..5 {
        for (offset, xor) in [(0, 1), (32, 1), (72, 1), (84, 12)] {
            let mut io = Model::qualification();
            io.records[192 * i + offset] ^= xor;
            assert!(io.run().is_err());
            assert!(!io.notes.contains(&(0x8e, 0x9d)));
            assert!(!io.writes.iter().any(|&(_, reg, _)| reg == 0x200));
            assert_eq!((io.scheduler, io.pmc_extra), (0, 0));
        }
    }
}

#[test]
fn qualification_checks_every_real_policy_read_before_enable() {
    let mut nominal = Model::qualification();
    nominal.run().unwrap();
    // Original GP104 constructors and the InitLocked lookups. WPR1
    // uses the captured region and must not add selector writes.
    let mut order = std::vec![
        0x1373a0, 0x21434, 0x1373a0, 0x21434, 0x1373a0, 0x21434, 0x10e5f8, 0x1373a0, 0x21c04,
        0x627100, 0x627100, 0x10ac08, 0x10ac08, 0x21644,
    ];
    order.extend([0x10ac08; 28]);
    assert_eq!(
        nominal.policy_reads.iter().map(|e| e.1).collect::<Vec<_>>(),
        order
    );
    assert!(nominal.notes.contains(&(0x8e, 0x9d)));
    for (i, &(call, _)) in nominal.policy_reads.iter().enumerate() {
        for mut io in [
            Model {
                fault: call,
                ..Model::qualification()
            },
            Model {
                changed_policy: Some(i),
                ..Model::qualification()
            },
        ] {
            assert!(io.run().is_err(), "{i}");
            assert_eq!((io.scheduler, io.pmc_extra), (0, 0));
            assert!(!io.writes.iter().any(|&(_, reg, _)| reg == 0x200));
            assert!(!io.notes.contains(&(0x8e, 0x9d)));
        }
    }
}

#[test]
fn retained_provider_requires_the_same_published_cache_after_return() {
    let mut slot = Model::storage();
    assert!(!slot.provider_retained());
    let mut io = Model::qualification();
    slot.run(&mut io).unwrap();
    drop(io);
    assert!(slot.provider_retained());
    let mut other = EngineCache::<10>::new(GpuId(0x100)).unwrap();
    other
        .construct_gp104(other.owner(), &slot.topology)
        .unwrap();
    assert_ne!(other.owner(), slot.cache.owner());
    slot.cache = other;
    assert!(!slot.provider_retained());
}

#[test]
fn qualification_samples_passive_nvdec_state_and_restores_pmc_on_fault() {
    let regs = [
        0x84008u32, 0x84018, 0x8401c, 0x84048, 0x84040, 0x84044, 0x84240, 0x84294, 0x84624,
    ];
    let notes = [0x9cu32, 0x9d, 0x9e, 0x9f, 0xac, 0xad, 0xae, 0xaf, 0xce];
    let mut nominal = Model::qualification();
    nominal.run().unwrap();
    let on = nominal.writes[33].0;
    let off = nominal.writes[34].0;
    let expected_reads: Vec<u32> = regs.iter().flat_map(|&r| [r, r]).collect();
    assert_eq!(
        nominal.state_reads.iter().map(|x| x.1).collect::<Vec<_>>(),
        expected_reads
    );
    assert!(nominal.state_reads.iter().all(|&(i, _)| on < i && i < off));
    let pos_6a = nominal.notes.iter().position(|&(k, _)| k == 0x6a).unwrap();
    let pos_6b = nominal.notes.iter().position(|&(k, _)| k == 0x6b).unwrap();
    let expected_notes: Vec<(u32, u32)> = notes.iter().copied().zip(nominal.nvdec_state).collect();
    assert_eq!(
        &nominal.notes[pos_6a + 1..pos_6b],
        expected_notes.as_slice()
    );

    for (slot, &reg) in regs.iter().enumerate() {
        for bad in [u32::MAX, 0xbad0_0001] {
            let mut m = Model::qualification();
            m.nvdec_state_override = Some((slot * 2, bad));
            assert!(m.run().is_err(), "{reg:x} {bad:x}");
            assert!(m.notes.contains(&(0x73, reg)), "{reg:x}");
            assert_eq!((m.pmc_extra, m.scheduler, m.writes.len()), (0, 0, 42));
            assert!(!m
                .notes
                .iter()
                .any(|&(k, _)| matches!(k, 0x75 | 0x5b | 0x8d)));
        }
        let mut drift = Model::qualification();
        drift.nvdec_state_override = Some((slot * 2 + 1, drift.nvdec_state[slot] ^ 1));
        assert_eq!(drift.run(), Err(-116), "{reg:x}");
        assert!(drift.notes.contains(&(0x73, reg)), "{reg:x}");
        assert_eq!(
            (drift.pmc_extra, drift.scheduler, drift.writes.len()),
            (0, 0, 42)
        );
        assert!(!drift
            .notes
            .iter()
            .any(|&(k, _)| matches!(k, 0x75 | 0x5b | 0x8d)));
        let call = nominal.state_reads[slot * 2].0;
        let mut io_err = Model::qualification();
        io_err.fault = call;
        assert_eq!(io_err.run(), Err(-5), "{reg:x}");
        assert!(io_err.notes.contains(&(0x73, reg)), "{reg:x}");
        assert_eq!(
            (io_err.pmc_extra, io_err.scheduler, io_err.writes.len()),
            (0, 0, 42)
        );
        assert!(!io_err
            .notes
            .iter()
            .any(|&(k, _)| matches!(k, 0x75 | 0x5b | 0x8d)));
    }

    let loss_call = nominal.state_reads[0].0;
    let mut lost = Model::qualification();
    lost.loss = loss_call;
    assert!(lost.run().is_err());
    assert_eq!(lost.scheduler, 127);
    assert!(lost.writes.iter().all(|&(i, _, _)| i < loss_call));
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ImageFault {
    ChannelAtBind,
    OwnerAtSave,
    LostFifo,
    NewChannel,
    ChangedWord,
    Scrub,
    Restore,
}

// run-7XKAK3cz only brackets the cursor change between the pre-scrub
// qualification and the first passive cycle after retirement.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WprRotation {
    Halt,
    Retire,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PostScrubFault {
    VprDrift,
    WprFixed,
    WprSkip,
    WprRepeat,
    WprPrefix,
    VprRepeat,
    Pri(u32),
    Permission(usize, u32),
    Ca8BadBefore,
    Ca8BadAfter,
    Ca8Drift,
    Ca8NoBase,
    Ca8Moved,
    OwnerLost,
    VprLocked,
    VprMoved(u32),
    Wpr1Active,
    Wpr1Moved,
    Wpr2Active,
    AfterRestore,
    PmuAfterRestore,
}

#[derive(Default)]
struct ScrubSim {
    inner: Model,
    now_ns: u64,
    scrub_notes: Vec<(u32, u32)>,
    scrub_pmc: u32,
    initial: bool,
    rotation: Option<WprRotation>,
    fault: Option<PostScrubFault>,
    starts: usize,
    halted: bool,
    retired_at: Option<usize>,
    retired_falcon_reads: usize,
    post_halt_reads: Vec<(u32, u32)>,
    corrupt_sample: Option<usize>,
    pmu_returns: Vec<(u32, u8)>,
    pmu_vpr_returns: Vec<(u8, u8)>,
    pmu_mismatches: Vec<(u32, u32)>,
    post_halt_writes: Vec<(u32, u32)>,
    // Raw selector 0/1 data at HALT, at PMC return and after list restoration.
    released_bounds: Option<[[u32; 2]; 3]>,
    vpr_info: u32,
    wpr2: [u32; 2],
    cpuctl: u32,
    mbox0: u32,
    mbox1: u32,
    halt_after_polls: Option<u32>,
    polls: u32,
    release_vpr: bool,
    release_wpr2: bool,
    stick_pmc_on_disable: bool,
    vpr_sel: u32,
    wpr_sel: u32,
    bar0_window: u32,
    pramin: [u32; 16],
    corrupt_pramin_read: Option<usize>,
    stick_bar0_window_restore: bool,
    acr_mode: bool,
    acr_vram: std::collections::BTreeMap<u64, u32>,
    acr_wpr_attr: [u32; 2],
    acr_wpr1: [u32; 2],
    acr_sec2_cpuctl: u32,
    acr_sec2_mbox0: u32,
    acr_sec2_bind_state: u32,
    acr_runs: u32,
    acr_bad_mask: bool,
    acr_unload_timeout: bool,
    acr_pmu_mbox0_override: Option<u32>,
    acr_keep_wpr1: bool,
    acr_pmu_stick_start: bool,
    acr_pmu_cpuctl: u32,
    acr_pmu_mbox0: u32,
    acr_pmu_bind_state: u32,
    acr_pmu_reset_reg: u32,
    acr_pmu_irqsclr: u32,
    acr_pmu_runs: u32,
    fecs_mode: bool,
    fecs_ready_timeout: bool,
    fecs_gr_disable_stuck: bool,
    fecs_emem: Vec<u8>,
    fecs_emem_pos: usize,
    fecs_cmd_head: u32,
    fecs_msg_head: u32,
    fecs_msg_tail: u32,
    fecs_bootstrapped: u8,
    fecs_cpuctl: u32,
    gpccs_cpuctl: u32,
    fecs_mbox0: u32,
    fecs_method_data: u32,
    fecs_started: bool,
    fecs_sec2_ls_unload: bool,
    gr_cur_ctx: u32,
    fecs_bind_inst: u64,
    golden_sparse_readback: bool,
    image_fault: Option<ImageFault>,
    in_borrow: bool,
    seen_image_word: bool,
}

impl ScrubSim {
    fn initial_boot(rotation: Option<WprRotation>) -> Self {
        Self {
            initial: true,
            rotation,
            vpr_info: 0x3a,
            ..Self::new()
        }
    }

    fn begin_phase(&mut self, phase: WprRotation) {
        match phase {
            WprRotation::Halt => self.halted = true,
            WprRotation::Retire => self.retired_at = Some(self.post_halt_reads.len()),
        }
        if self.rotation == Some(phase) {
            self.inner.wpr = 15;
            match self.fault {
                Some(PostScrubFault::VprDrift) => self.inner.vpr = 0,
                Some(PostScrubFault::Permission(i, mask)) => self.acr_wpr_attr[i] |= mask,
                Some(PostScrubFault::Wpr1Active) => self.acr_wpr1[0] = 2,
                Some(PostScrubFault::Wpr1Moved) => self.acr_wpr1[0] = 0x00ff_fe02,
                _ => {}
            }
        }
    }

    fn sample(&mut self, reg: u32, mut word: u32) -> u32 {
        if !self.halted {
            return word;
        }
        if reg == VPR_INDEX {
            if let Some(bounds) = self.released_bounds {
                let phase =
                    usize::from(self.retired_at.is_some()) + usize::from(self.inner.scheduler == 0);
                if let Some(&raw) = bounds[phase].get((word & 3) as usize) {
                    word = raw;
                }
            }
        }
        let phase = if self.retired_at.is_some() {
            WprRotation::Retire
        } else {
            WprRotation::Halt
        };
        if self.rotation == Some(phase) && self.fault.is_some() {
            // Count earlier visits to this selector in the same phase.
            // Corrupt payloads without disturbing their selector echoes.
            let visits = self.post_halt_reads[self.retired_at.unwrap_or(0)..]
                .iter()
                .filter(|&&sample| sample == (reg, word))
                .count();
            match (self.fault, reg, word, visits) {
                (Some(PostScrubFault::Ca8BadBefore), 0x10e5f4, _, 0) => word = 0xbadf_1201,
                (Some(PostScrubFault::Ca8BadAfter), 0x10e5fc, _, 1) => word = u32::MAX,
                (Some(PostScrubFault::Ca8NoBase), 0x10e5f4, _, _) => word = 0,
                (Some(PostScrubFault::Ca8Drift), 0x10e5fc, _, 1) => word ^= 0x4000_0000,
                (Some(PostScrubFault::Ca8Moved), 0x10e5fc, _, _) => word ^= 1,
                (Some(PostScrubFault::VprLocked), VPR_INDEX, 0x2a, _) => word |= 0x10,
                (Some(PostScrubFault::VprMoved(i)), VPR_INDEX, _, _) if word & 3 == i => {
                    word ^= 0x10
                }
                (Some(PostScrubFault::Wpr2Active), WPR_INDEX, 0x1fff_fe04, _) => word = 4,
                (Some(PostScrubFault::WprFixed), WPR_INDEX, 0x6f, _) => self.inner.wpr = 15,
                (Some(PostScrubFault::WprSkip), WPR_INDEX, 7, _) => self.inner.wpr = 9,
                (Some(PostScrubFault::WprRepeat), WPR_INDEX, 7, 1)
                | (Some(PostScrubFault::WprPrefix), WPR_INDEX, 0x6f, 2)
                | (Some(PostScrubFault::VprRepeat), VPR_INDEX, 3, 1) => word ^= 0x10,
                (Some(PostScrubFault::Pri(raw)), WPR_INDEX, _, _) if word & 15 == raw & 15 => {
                    word = raw;
                }
                _ => {}
            }
        }
        if self.corrupt_sample == Some(self.post_halt_reads.len()) {
            word = 0xbad0_0000;
        }
        self.post_halt_reads.push((reg, word));
        word
    }

    fn new() -> Self {
        let mut fecs_emem = std::vec![0u8; 256];
        let init = &mut fecs_emem[0x80..0xa0];
        init[..8].copy_from_slice(&[1, 32, 0, 0, 0, 2, 0, 0]);
        init[8..16].copy_from_slice(&[0, 0, 0, 1, 0x80, 0, 0, 0]);
        init[16..24].copy_from_slice(&[0x80, 0, 0, 1, 0x80, 0, 0, 1]);
        Self {
            inner: Model::qualification(),
            scrub_pmc: PMC_OFF,
            initial: false,
            vpr_info: 0x0000_0032, // bit 4 locked
            wpr2: [0x001d_3004, 0x01ef_fe05],
            cpuctl: 0x10,
            mbox0: 0,
            mbox1: 0,
            halt_after_polls: Some(1),
            release_vpr: true,
            release_wpr2: true,
            bar0_window: 0x0000_0042,
            pramin: core::array::from_fn(|i| 0x1122_0000 + i as u32),
            acr_wpr_attr: [0x0800_0000, 0x0800_0001],
            acr_wpr1: [0x1fff_fe02, 0x0000_0003],
            acr_sec2_cpuctl: 0x10,
            acr_pmu_cpuctl: 0x20,
            fecs_emem,
            fecs_cmd_head: 0x100_0000,
            fecs_msg_head: 0x100_00a0,
            fecs_msg_tail: 0x100_0080,
            fecs_cpuctl: 0x40,
            gpccs_cpuctl: 0x40,
            ..Self::default()
        }
    }

    fn synthetic_scrubber() -> Vec<u8> {
        let mut blob = std::vec![0u8; 0x600];
        let put = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        // Header: vendor=0x10de, version=1, total_size=0x600, hs_hdr=0x40, image=0x100..0x600
        put(&mut blob, 0x00, 0x10de);
        put(&mut blob, 0x04, 1);
        put(&mut blob, 0x08, 0x600);
        put(&mut blob, 0x0c, 0x40);
        put(&mut blob, 0x10, 0x100);
        put(&mut blob, 0x14, 0x500);
        // hs_hdr at 0x40: dbg_sig=0x60, sz=16, prod_sig=0x70, sz=16, patch_loc=0x80, sel=0x84, load_hdr=0x90
        put(&mut blob, 0x40, 0x60);
        put(&mut blob, 0x44, 16);
        put(&mut blob, 0x48, 0x70);
        put(&mut blob, 0x4c, 16);
        put(&mut blob, 0x50, 0x80);
        put(&mut blob, 0x54, 0x84);
        put(&mut blob, 0x58, 0x90);
        put(&mut blob, 0x80, 0x400); // patch offset inside data
        put(&mut blob, 0x84, 0); // sig selector
                                 // load_hdr at 0x90: plain_base=0, plain_size=0x100, data_base=0x400, data_size=0x100, apps=1, sec_off=0x100, sec_size=0x100
        put(&mut blob, 0x90, 0);
        put(&mut blob, 0x94, 0x100);
        put(&mut blob, 0x98, 0x400);
        put(&mut blob, 0x9c, 0x100);
        put(&mut blob, 0xa0, 1);
        put(&mut blob, 0xa4, 0x100);
        put(&mut blob, 0xa8, 0x100);
        blob
    }
}

impl Io for ScrubSim {
    fn pmu_wpr_mismatch(&mut self, unload: u32, parked: u32) {
        self.pmu_mismatches.push((unload, parked));
    }

    fn pmu_wpr_restored(&mut self, echo: u32, position: u8) {
        self.pmu_returns.push((echo, position));
    }

    fn pmu_vpr_restored(&mut self, observed: u8, position: u8) {
        self.pmu_vpr_returns.push((observed, position));
    }

    fn nvdec_observe(&self) -> bool {
        self.inner.nvdec_observe()
    }
    fn nvdec_capacity(&self) -> bool {
        self.inner.nvdec_capacity()
    }
    fn nvdec_qualify(&self) -> bool {
        self.inner.nvdec_qualify()
    }
    fn bind_fifo(&mut self, owner: Owner) -> Result<(), i32> {
        self.inner.bind_fifo(owner)
    }
    fn fifo_owner(&self) -> Option<Owner> {
        self.inner.fifo_owner()
    }
    fn lsfm_records(&self) -> Option<&[u8]> {
        self.inner.lsfm_records()
    }
    fn switch_nvdec(&mut self, enable: bool) -> Result<(), i32> {
        self.inner.switch_nvdec(enable)?;
        self.scrub_pmc = if enable { PMC_ON } else { PMC_OFF };
        Ok(())
    }
    fn owned(&mut self) -> Result<(), i32> {
        self.inner.owned()
    }
    fn note(&mut self, index: u32, value: u32) {
        self.inner.note(index, value);
    }
    fn scrub_note(&mut self, index: u32, value: u32) {
        if index == 0x71 {
            self.in_borrow = true;
            if self.image_fault == Some(ImageFault::LostFifo) {
                self.inner.fifo = None;
            }
        }
        if index == 0x72 && self.image_fault == Some(ImageFault::Restore) {
            self.inner.loss = self.inner.calls + 1;
        }
        if index == 0xb3 && self.fault == Some(PostScrubFault::OwnerLost) {
            self.inner.loss = self.inner.calls + 1;
        }
        self.scrub_notes.push((index, value));
    }
}

impl gp10x_probe::Io for ScrubSim {
    type Error = i32;
    fn read32(&mut self, reg: u32) -> Result<u32, i32> {
        // The firmware and the passive path share the same indexed
        // register contents during the initial control transaction.
        if self.initial {
            match reg {
                0x10e5f4 => return Ok(self.sample(reg, 0x1e00)),
                0x10e5fc => {
                    let base = if self.halted {
                        0x6860_01d3
                    } else {
                        0x2060_01d3
                    };
                    return Ok(self.sample(reg, base));
                }
                WPR_INDEX => {
                    let i = self.inner.wpr;
                    self.inner.wpr = (i + 1) % 16;
                    let word = match i {
                        0 | 1 => self.acr_wpr_attr[i as usize],
                        2 | 3 => self.acr_wpr1[i as usize - 2],
                        4 | 5 => self.wpr2[i as usize - 4],
                        15 => 0x6f,
                        _ => i,
                    };
                    return Ok(self.sample(reg, word));
                }
                VPR_INDEX => {
                    let i = self.inner.vpr;
                    self.inner.vpr = (i + 1) % 4;
                    let word = [0x001d_3000, 0x01ef_f001, self.vpr_info, 3][i as usize];
                    return Ok(self.sample(reg, word));
                }
                _ => {}
            }
        }
        let word = self.inner.read32(reg)?;
        Ok(match reg {
            0x200 if self.fecs_mode => self.scrub_pmc,
            0x807ffc
                if self.gr_cur_ctx >> 31 == 1
                    && self.image_fault == Some(ImageFault::ChannelAtBind) =>
            {
                1
            }
            0x807ffc if self.in_borrow && self.image_fault == Some(ImageFault::NewChannel) => 1,
            _ => word,
        })
    }
    fn write32(&mut self, reg: u32, value: u32) -> Result<(), i32> {
        if self.halted && matches!(reg, WPR_INDEX | VPR_INDEX) {
            self.post_halt_writes.push((reg, value));
        }
        if self.halted && reg == SCHEDULING_DISABLE && value == 0 {
            match self.fault {
                Some(PostScrubFault::AfterRestore) => self.inner.wpr = 15,
                Some(PostScrubFault::PmuAfterRestore) => self.inner.pmu_dma = 0,
                _ => {}
            }
        }
        self.inner.write32(reg, value)
    }
}

#[test]
fn live_gr_rechecks_the_parked_ce_routes_and_every_channel_without_writes() {
    let mut io = ScrubSim::initial_boot(None);
    io.halted = true;
    io.vpr_info = 0x2a;
    io.released_bounds = Some([[0x00ff_0000, 1]; 3]);
    io.wpr2 = [0x1fff_fe04, 5];
    let mut slot = Model::storage();
    slot.prepare(&mut io).unwrap();
    let cache = slot.cache.published(slot.cache.owner()).unwrap();
    let cycle = handoff::protection_cycle(&mut io).unwrap();
    let parked =
        handoff::Parked::transfer(&mut io, &cache, &mut slot.scratch, &slot.topology, cycle)
            .unwrap();
    let writes = io.inner.writes.len();
    let mut check =
        |io: &mut ScrubSim| parked.verify_live_gr(io, &cache, &mut slot.scratch, &slot.topology);
    assert_eq!(check(&mut io), Err(-116));
    io.inner.pmc_extra = 0x5000;
    assert_eq!(check(&mut io), Ok(0x40007121));
    for (reg, value) in [
        (0x800000, 1),
        (0x800004, 0x50000),
        (0x807ff8, 1),
        (0x807ffc, 0x60000),
        (0x3088, 1 << 15),
        (0x308c, 1 << 15),
        (0x2668, 1 << 31),
        (0x2670, 1 << 31),
        (0x22ac, 1),
        (0x22b4, 1),
        (PREEMPT, 1),
    ] {
        io.inner.fifo_override = Some((reg, value));
        assert!(check(&mut io).is_err(), "{reg:x}");
    }
    io.inner.fifo_override = None;
    for bit in [6, 7, 21, 22] {
        io.inner.pmc_extra = 0x5000 | (1 << bit);
        assert_eq!(check(&mut io), Err(-116));
    }
    io.inner.pmc_extra = 0x5000;
    io.inner.activity = true;
    assert_eq!(check(&mut io), Err(-116));
    io.inner.activity = false;
    io.inner.bit_delta = 1;
    assert!(check(&mut io).is_err());
    io.inner.bit_delta = 0;
    io.inner.scheduler &= !(1 << 5);
    assert_eq!(check(&mut io), Err(-16));
    assert_eq!(io.inner.writes.len(), writes);
}

#[test]
fn pmu_release_revalidates_both_controls_around_all_seven_lists() {
    use crate::gpu::gp104_fecs_lifecycle::retained::PmuRelease;
    use crate::mmu::gp10x_reservations::CaptureId;

    let id = CaptureId {
        gpu_id: 0x100,
        generation: core::num::NonZeroU64::MIN,
    };
    for case in 0..11 {
        // XfMMfQy8 before and after the PMU unload. The signed unload
        // itself is simulated separately in the retained firmware tests.
        let mut io = ScrubSim::initial_boot(None);
        io.halted = true;
        io.vpr_info = 0x2a;
        io.released_bounds = Some([[0x00ff_0000, 1]; 3]);
        io.wpr2 = [0x1fff_fe04, 5];
        let mut slot = Model::storage();
        slot.prepare(&mut io).unwrap();
        let token = slot.cache.owner();
        let cache = slot.cache.published(token).unwrap();
        let cycle = handoff::protection_cycle(&mut io).unwrap();
        let mut parked =
            handoff::Parked::transfer(&mut io, &cache, &mut slot.scratch, &slot.topology, cycle)
                .unwrap();
        assert_eq!(io.inner.scheduler, 0x7f);
        let wpr = [0x00ff_fe02, 3];
        let controls = match case {
            1 => [0x10, 0],
            2 => [0x20, 1],
            _ => [0x10, 1],
        };
        let receipt = PmuRelease::for_test(id, wpr, controls);
        if matches!(case, 1 | 2) {
            assert!(matches!(parked.expect_pmu_release(id, receipt), Err(-116)));
            // Neither WPR1 nor the old engine sample was partially updated.
            parked.verify_quiescent(&mut io, token).unwrap();
            continue;
        }
        io.acr_wpr1 = wpr;
        io.inner.pmu_cpu = 0x10;
        io.inner.pmu_dma = 1;
        match case {
            4 => io.inner.pmu_cpu = 0x20,
            5 => io.inner.pmu_dma = 0,
            6 => io.inner.pmu_dma = 7,
            7 => io.inner.sec2_cpu = 0x50,
            8 => io.acr_wpr_attr[0] ^= 0x10,
            _ => {}
        }
        let rc = if case == 3 {
            parked.verify_quiescent(&mut io, token)
        } else {
            parked
                .expect_pmu_release(id, receipt)
                .unwrap()
                .verify(&mut io, token)
        };
        if (3..=8).contains(&case) {
            assert_eq!(rc, Err(if case == 6 { -16 } else { -116 }), "case {case}");
            assert_eq!(io.inner.scheduler, 0x7f);
            continue;
        }
        rc.unwrap();
        if case == 9 {
            io.inner.pmu_dma = 0;
        } else if case == 10 {
            io.fault = Some(PostScrubFault::PmuAfterRestore);
        }
        let result = parked.give_back(&mut io, token, &mut slot.scratch, &slot.topology);
        if case >= 9 {
            assert_eq!(result, Err(-116));
            assert_eq!(io.inner.scheduler, if case == 9 { 0x7f } else { 0 });
        } else {
            result.unwrap();
            assert_eq!(io.inner.scheduler, 0);
            assert_eq!(io.inner.writes.len(), 14);
        }
    }
}

#[test]
fn pmu_cursor_requires_matching_unload_and_full_passive_return_before_drain() {
    use crate::gpu::gp104_fecs_lifecycle::retained::PmuRelease;
    use crate::mmu::gp10x_reservations::CaptureId;

    let id = CaptureId {
        gpu_id: 0x100,
        generation: core::num::NonZeroU64::MIN,
    };
    // Two full protection samples (CA8, WPR, VPR, CA8), bracketing
    // the 14-word prefix and 16-word check. Fault every read in turn.
    const SAMPLE: usize = 2 + 48 + 12 + 2;
    const TOTAL: usize = SAMPLE * 2 + 14 + 16;
    for case in 0..(12 + TOTAL) {
        let mut io = ScrubSim::initial_boot(None);
        io.halted = true;
        io.vpr_info = 0x2a;
        io.released_bounds = Some([[0x00ff_0000, 1]; 3]);
        io.wpr2 = [0x1fff_fe04, 5];
        if case == 8 {
            io.inner.wpr = 1;
        }
        let mut slot = Model::storage();
        slot.prepare(&mut io).unwrap();
        let token = slot.cache.owner();
        let cache = slot.cache.published(token).unwrap();
        let cycle = handoff::protection_cycle(&mut io).unwrap();
        let mut parked =
            handoff::Parked::transfer(&mut io, &cache, &mut slot.scratch, &slot.topology, cycle)
                .unwrap();
        io.post_halt_reads.clear();
        io.inner.wpr = 2;
        if case == 1 {
            // Same rotation without a release must fail, even if all other
            // fields still match the old baseline.
            assert_eq!(parked.verify_quiescent(&mut io, token), Err(-116));
            assert_eq!(io.inner.wpr, 2);
            assert_eq!(io.inner.scheduler, 0x7f);
            continue;
        }
        io.acr_wpr1 = [0x00ff_fe02, 3];
        io.inner.pmu_cpu = 0x10;
        io.inner.pmu_dma = 1;
        let mut receipt = PmuRelease::for_test(id, io.acr_wpr1, [0x10, 1]);
        receipt.wpr_echo = 0x00ff_fe02;
        match case {
            2 => receipt.wpr_echo = io.acr_wpr_attr[0],
            3 => receipt.wpr_echo ^= 0x100,
            4 => io.inner.wpr = 0,
            5 => io.inner.vpr ^= 1,
            6 => io.acr_wpr_attr[0] ^= 0x100,
            7 => io.wpr2[0] ^= 0x100,
            9 => {
                receipt.wpr_echo = 3;
                io.inner.wpr = 3;
            }
            10 => io.inner.pmu_dma = 0,
            12.. => io.corrupt_sample = Some(case - 12),
            _ => {}
        }
        let rc = parked
            .expect_pmu_release(id, receipt)
            .unwrap()
            .verify(&mut io, token);
        if !matches!(case, 0 | 11) {
            assert!(rc.is_err(), "case {case}");
            assert!(io.pmu_returns.is_empty());
            assert_eq!(io.pmu_mismatches.len(), usize::from(matches!(case, 2..=4)));
            assert_eq!(io.inner.scheduler, 0x7f);
            assert_eq!(io.inner.writes.len(), 7);
            if case < 12 {
                assert_eq!(
                    io.post_halt_reads.len(),
                    if case == 10 { 0 } else { SAMPLE }
                );
            }
            continue;
        }
        rc.unwrap();
        assert_eq!(io.post_halt_reads.len(), TOTAL);
        assert_eq!(io.inner.wpr, 0);
        assert_eq!(io.pmu_returns, [(0x00ff_fe02, 0)]);
        if case == 11 {
            io.inner.wpr = 2;
        }
        let result = parked.give_back(&mut io, token, &mut slot.scratch, &slot.topology);
        if case == 11 {
            assert_eq!(result, Err(-116));
            assert_eq!(io.inner.scheduler, 0x7f);
        } else {
            result.unwrap();
            assert_eq!(io.inner.scheduler, 0);
            assert_eq!(io.inner.writes.len(), 14);
        }
        assert_eq!(io.pmu_returns.len(), 1);
    }
}

#[test]
fn pmu_return_realigns_run_e8plnpmu_wpr2_vpr1_passively_and_rejects_other_vpr_shifts() {
    use crate::gpu::gp104_fecs_lifecycle::retained::PmuRelease;
    use crate::mmu::gp10x_reservations::CaptureId;

    let id = CaptureId {
        gpu_id: 0x100,
        generation: core::num::NonZeroU64::MIN,
    };
    // Case 0: [2, 1] from [0, 3] succeeds passively with zero extra writes.
    // Case 1: [2, 0] refused.
    // Case 2: [2, 2] refused.
    // Case 3: [2, 1] with mutated vpr_info refused.
    // Case 4: [2, 1] with mutated wpr2 refused.
    // Case 5: [2, 1] without PMU release (verify_quiescent) refused.
    // Case 6: [2, 1] succeeds, then second vpr = 1 drift before give_back refused.
    for case in 0..7 {
        let mut io = ScrubSim::initial_boot(None);
        io.halted = true;
        io.vpr_info = 0x2a;
        io.released_bounds = Some([[0x00ff_0000, 1]; 3]);
        io.wpr2 = [0x1fff_fe04, 5];
        io.inner.vpr = 3;
        let mut slot = Model::storage();
        slot.prepare(&mut io).unwrap();
        let token = slot.cache.owner();
        let cache = slot.cache.published(token).unwrap();
        let cycle = handoff::protection_cycle(&mut io).unwrap();
        let mut parked =
            handoff::Parked::transfer(&mut io, &cache, &mut slot.scratch, &slot.topology, cycle)
                .unwrap();
        io.post_halt_reads.clear();
        io.inner.wpr = 2;
        io.inner.vpr = match case {
            1 => 0,
            2 => 2,
            _ => 1,
        };
        if case == 5 {
            assert_eq!(parked.verify_quiescent(&mut io, token), Err(-116));
            assert!(io.pmu_vpr_returns.is_empty());
            assert_eq!(io.inner.scheduler, 0x7f);
            continue;
        }
        io.acr_wpr1 = [0x00ff_fe02, 3];
        io.inner.pmu_cpu = 0x10;
        io.inner.pmu_dma = 1;
        let mut receipt = PmuRelease::for_test(id, io.acr_wpr1, [0x10, 1]);
        receipt.wpr_echo = 0x00ff_fe02;
        if case == 3 {
            io.vpr_info ^= 1;
        } else if case == 4 {
            io.wpr2[0] ^= 0x100;
        }
        let writes_before = io.inner.writes.len();
        let rc = parked
            .expect_pmu_release(id, receipt)
            .unwrap()
            .verify(&mut io, token);
        if matches!(case, 1..=4) {
            assert_eq!(rc, Err(-116), "case {case}");
            assert!(io.pmu_returns.is_empty(), "case {case}");
            assert!(io.pmu_vpr_returns.is_empty(), "case {case}");
            assert_eq!(io.inner.writes.len(), writes_before, "case {case}");
            assert_eq!(io.inner.scheduler, 0x7f, "case {case}");
            continue;
        }
        rc.unwrap();
        assert_eq!(io.inner.wpr, 0, "case {case}");
        assert_eq!(io.inner.vpr, 3, "case {case}");
        assert_eq!(io.inner.writes.len(), writes_before, "case {case}");
        assert_eq!(io.pmu_returns, [(0x00ff_fe02, 0)], "case {case}");
        assert_eq!(io.pmu_vpr_returns, [(1, 3)], "case {case}");
        if case == 6 {
            io.inner.vpr = 1;
        }
        let result = parked.give_back(&mut io, token, &mut slot.scratch, &slot.topology);
        if case == 6 {
            assert_eq!(result, Err(-116));
            assert_eq!(io.inner.scheduler, 0x7f);
        } else {
            result.unwrap();
            assert_eq!(io.inner.scheduler, 0);
        }
    }
}

impl ScrubIo for ScrubSim {
    fn delay_us(&mut self, microseconds: u32) {
        self.now_ns += u64::from(microseconds) * 1000;
    }
    fn sleep_ms(&mut self, milliseconds: u32) {
        self.now_ns += u64::from(milliseconds) * 1_000_000;
    }
    fn monotonic_ns(&mut self) -> u64 {
        self.now_ns
    }
    fn scrub_read32(&mut self, reg: u32) -> Result<u32, i32> {
        // run-FFhOOfDh returned PRI fault words on these diagnostic reads
        // after the error path had already retired NVDEC.
        if self.initial
            && self.retired_at.is_some()
            && matches!(reg, 0x8_4100 | 0x8_4044 | 0x8_4008 | 0x8_4240)
        {
            self.retired_falcon_reads += 1;
            return Ok(0xbadf_1201);
        }
        if self.initial && matches!(reg, WPR_INDEX | VPR_INDEX | 0x10e5f4 | 0x10e5fc) {
            return gp10x_probe::Io::read32(self, reg);
        }
        if self.fecs_mode
            && ((0x8_7000..=0x8_7fff).contains(&reg)
                || (0x10_a000..=0x10_afff).contains(&reg)
                || (0x40_0000..0x42_0000).contains(&reg)
                || (0x50_0000..0x53_0000).contains(&reg)
                || matches!(
                    reg,
                    0x10_0800 | 0x10_0804 | 0x10_0cc4 | 0x10_0cc8 | 0x10_0ccc | 0x12_006c
                ))
            && !crate::gpu::gp104_fecs_lifecycle::fecs_reg_allowed(reg, false)
        {
            return Err(-22);
        }
        if !self.fecs_mode
            && self.acr_mode
            && ((0x8_7000..=0x8_7fff).contains(&reg) || (0x10_a000..=0x10_afff).contains(&reg))
            && !crate::gpu::gp104_acr_lifecycle::acr_reg_allowed(reg, false)
        {
            return Err(-22);
        }
        Ok(match reg {
            0 => 0x1340_00a1,
            0x200 => self.scrub_pmc,
            0x2_2700..=0x2_27fc => {
                let i = (reg - 0x2_2700) / 4;
                match i {
                    0 => 0x8008_4001,                   // NVDEC base = 0x84000
                    1 => 0x8000_1e06,                   // reset bit 15
                    2 => (0x10 << 2) | 3,               // TOP_NVDEC
                    3 => 0x8c67_9c3e,                   // SEC2 reset bit 14 (from run-KbKtIptZ)
                    4 => 0x8000_0037,                   // TOP_SEC2 (0x0d)
                    5 => 0x0008_7095,                   // SEC2 base = 0x87000
                    6 if self.fecs_mode => 0x8006_183e, // GR reset bit 12
                    7 if self.fecs_mode => 0x8000_0003, // TOP_GR (0x00)
                    8 if self.fecs_mode => 0x0040_0005, // GR base = 0x400000
                    _ => 0,
                }
            }
            0x8_4100 => {
                if self.cpuctl & 0x10 == 0 {
                    self.polls += 1;
                    if let Some(target) = self.halt_after_polls {
                        if self.polls >= target {
                            self.cpuctl = 0x10;
                            if self.initial {
                                self.begin_phase(WprRotation::Halt);
                            }
                            if self.release_vpr {
                                self.vpr_info &= !0x10;
                            }
                            if self.release_wpr2 {
                                self.wpr2 = [0x1fff_fe04, 0x0000_0005]; // inverted/inactive
                            }
                        }
                    }
                }
                self.cpuctl
            }
            0x8_410c => 0,
            0x8_4040 => self.mbox0,
            0x8_4044 => self.mbox1,
            0x8_4008 if self.halted => 0x10,
            0x8_4008 => 0,
            0x8_4048 => 0,
            0x8_4240 if self.halted => 0x3002,
            0x8_4240 => 0x3000,
            0x8_4d00 => 0, // production signature
            0x8_4624 => 0x110,
            0x10_0cd0 => match self.vpr_sel {
                0 => 0x001d_3000,
                1 => 0x01ef_f001,
                _ => self.vpr_info,
            },
            0x10_0cd4 => match self.wpr_sel {
                0 if self.acr_mode => self.acr_wpr_attr[0],
                1 if self.acr_mode => self.acr_wpr_attr[1],
                2 if self.acr_mode => self.acr_wpr1[0],
                3 if self.acr_mode => self.acr_wpr1[1],
                2 => 0x1fff_fe02,
                3 => 0x0000_0003,
                4 => self.wpr2[0],
                5 => self.wpr2[1],
                _ => self.wpr_sel,
            },
            0x10_e5f4 => 0x1e00,
            0x10_e5fc => {
                if self.acr_mode {
                    0x6860_01d3
                } else {
                    0x2060_01d3
                }
            }
            0x1700 => self.bar0_window,
            0x70000 => 0,
            0x10_0c80 => 0x0001_8000,
            0x8_7108 => 0x2042_0100,
            0x8_712c => 0x30,
            0x8_710c => 0,
            0x8_7008 => 8,
            0x8_70dc => self.acr_sec2_bind_state,
            0x8_7100 => self.acr_sec2_cpuctl,
            0x8_7040 => self.acr_sec2_mbox0,
            0x8_7044 => 0,
            0x8_7a00 | 0x8_7a04 if self.fecs_mode => self.fecs_cmd_head,
            0x8_7a30 if self.fecs_mode => self.fecs_msg_head,
            0x8_7a34 if self.fecs_mode => self.fecs_msg_tail,
            0x8_7ac4 if self.fecs_mode => {
                let v = u32::from_le_bytes(
                    self.fecs_emem[self.fecs_emem_pos..self.fecs_emem_pos + 4]
                        .try_into()
                        .unwrap(),
                );
                self.fecs_emem_pos = (self.fecs_emem_pos + 4).min(self.fecs_emem.len() - 4);
                v
            }
            0x8_7000..=0x8_7fff if self.acr_mode => 0,
            0x40_060c if self.fecs_mode => 0,
            0x40_9604 if self.fecs_mode => 4,
            0x12_006c if self.fecs_mode => 8,
            0x50_2608 | 0x50_a608 | 0x51_2608 | 0x51_a608 if self.fecs_mode => 5,
            0x50_0c30 | 0x50_8c30 | 0x51_0c30 | 0x51_8c30 if self.fecs_mode => 0x7,
            0x50_0c34 | 0x50_8c34 | 0x51_0c34 | 0x51_8c34 if self.fecs_mode => 0x18,
            0x40_9100 if self.fecs_mode => self.fecs_cpuctl,
            0x41_a100 if self.fecs_mode => self.gpccs_cpuctl,
            0x40_9800 if self.fecs_mode => self.fecs_mbox0,
            0x40_9b00 if self.fecs_mode => self.gr_cur_ctx,
            0x10_0800 | 0x10_0804 | 0x10_0cc4 | 0x10_0cc8 | 0x10_0ccc if self.fecs_mode => 0,
            0x40_0000..=0x41_fffc if self.fecs_mode => 0,
            0x50_0000..=0x52_fffc if self.fecs_mode => 0,
            0x10_ac08 if self.acr_mode => 0,
            0x10_a108 if self.acr_mode => 0x400e_0100,
            0x10_a10c if self.acr_mode => 0,
            0x10_a100 if self.acr_mode => self.acr_pmu_cpuctl,
            0x10_a040 if self.acr_mode => self.acr_pmu_mbox0,
            0x10_a044 if self.acr_mode => 0,
            0x10_a3c0 if self.acr_mode => self.acr_pmu_reset_reg,
            0x10_a004 if self.acr_mode => self.acr_pmu_irqsclr,
            0x10_a0dc if self.acr_mode => self.acr_pmu_bind_state,
            0x10_a000..=0x10_afff if self.acr_mode => 0, // already gated by acr_reg_allowed above
            0x70_0000..=0x7f_fffc if self.acr_mode && (reg - 0x70_0000).is_multiple_of(4) => {
                let phys =
                    (u64::from(self.bar0_window & 0x00ff_ffff) << 16) + u64::from(reg - 0x70_0000);
                let word = *self.acr_vram.get(&phys).unwrap_or(&0);
                if self.in_borrow
                    && word == 0x5a00_0001
                    && self.image_fault == Some(ImageFault::ChangedWord)
                {
                    if self.seen_image_word {
                        return Ok(word ^ 1);
                    }
                    self.seen_image_word = true;
                }
                word
            }
            0x70_0000..=0x70_003c if (reg - 0x70_0000).is_multiple_of(4) => {
                let idx = ((reg - 0x70_0000) / 4) as usize;
                let word = self.pramin[idx];
                if self.corrupt_pramin_read == Some(idx) && word != 0x1122_0000 + idx as u32 {
                    word ^ 0xdead_0000
                } else {
                    word
                }
            }
            _ => return Err(-22),
        })
    }
    fn scrub_write32(&mut self, reg: u32, value: u32) -> Result<(), i32> {
        if self.initial && matches!(reg, WPR_INDEX | VPR_INDEX) {
            if self.halted {
                self.post_halt_writes.push((reg, value));
            } else {
                assert!(value <= if reg == WPR_INDEX { 5 } else { 3 });
            }
            if reg == WPR_INDEX {
                self.inner.wpr = value & 15;
            } else {
                self.inner.vpr = value & 3;
            }
            return Ok(());
        }
        if self.fecs_mode
            && ((0x8_7000..=0x8_7fff).contains(&reg)
                || (0x10_a000..=0x10_afff).contains(&reg)
                || (0x40_0000..0x42_0000).contains(&reg)
                || (0x50_0000..0x53_0000).contains(&reg)
                || matches!(
                    reg,
                    0x10_0800 | 0x10_0804 | 0x10_0cc4 | 0x10_0cc8 | 0x10_0ccc | 0x12_006c
                ))
            && !crate::gpu::gp104_fecs_lifecycle::fecs_reg_allowed(reg, true)
        {
            return Err(-22);
        }
        if !self.fecs_mode
            && self.acr_mode
            && ((0x8_7000..=0x8_7fff).contains(&reg) || (0x10_a000..=0x10_afff).contains(&reg))
            && !crate::gpu::gp104_acr_lifecycle::acr_reg_allowed(reg, true)
        {
            return Err(-22);
        }
        match reg {
            0x200 => {
                if self.halted && value == PMC_OFF && self.retired_at.is_none() {
                    self.begin_phase(WprRotation::Retire);
                }
                if self.stick_pmc_on_disable && value & (1 << 15) == 0 {
                    // Simulate stuck NVDEC PMC bit on disable -> must trigger quarantine.
                    self.scrub_pmc = PMC_ON;
                } else if self.fecs_gr_disable_stuck
                    && (self.scrub_pmc & (1 << 12)) != 0
                    && (value & (1 << 12)) == 0
                {
                    self.scrub_pmc = value | (1 << 12);
                } else {
                    self.scrub_pmc = value;
                }
            }
            0x10_0cd0 => self.vpr_sel = value & 3,
            0x10_0cd4 => self.wpr_sel = value & 0xf,
            0x8_4100 if value == 2 => {
                self.starts += 1;
                self.cpuctl = 0;
                self.polls = 0;
            }
            0x1700 => {
                if !(self.stick_bar0_window_restore && value == 0x0000_0042) {
                    self.bar0_window = value;
                }
            }
            0x70_0000..=0x70_003c if !self.acr_mode && (reg - 0x70_0000).is_multiple_of(4) => {
                let idx = ((reg - 0x70_0000) / 4) as usize;
                self.pramin[idx] = value;
            }
            0x70_0000..=0x7f_fffc if self.acr_mode && (reg - 0x70_0000).is_multiple_of(4) => {
                let phys =
                    (u64::from(self.bar0_window & 0x00ff_ffff) << 16) + u64::from(reg - 0x70_0000);
                if self.in_borrow
                    && self.image_fault == Some(ImageFault::Scrub)
                    && phys == self.fecs_bind_inst
                    && value == 0
                {
                    return Err(-5);
                }
                self.acr_vram.insert(phys, value);
            }
            0x8_70a4 if value & 8 != 0 => self.acr_sec2_bind_state = 5 << 12,
            0x8_7058 if value & 2 != 0 => self.acr_sec2_bind_state = 0,
            0x8_7100 if value == 2 => {
                self.acr_runs += 1;
                assert_eq!(
                    self.acr_runs, 1,
                    "linux-firmware ACR unload must use PMU, not SEC2"
                );
                let lo = (0x1_fee8_0000u64 >> 12) as u32;
                let hi = ((0x1_fee8_0000u64 + 0x4_0000 - 1 - 0x1_ffff) >> 12) as u32;
                let mask = if self.acr_bad_mask { 0xf } else { 0xc };
                self.acr_wpr_attr = [0, (mask << 4) | 1];
                self.acr_wpr1 = [(lo << 4) | 2, (hi << 4) | 3];
                self.wpr2 = [0x1fff_fe04, 0x0000_0005];
                self.acr_sec2_cpuctl = if self.fecs_mode { 0x50 } else { 0x10 };
                self.acr_sec2_mbox0 = 0;
            }
            0x8_7130 if self.fecs_mode && value == 2 => {
                self.acr_sec2_cpuctl = 0x40;
            }
            0x8_7a34 if self.fecs_mode => self.fecs_msg_tail = value,
            0x8_7ac0 if self.fecs_mode => self.fecs_emem_pos = (value & 0xffff) as usize,
            0x8_7ac4 if self.fecs_mode => {
                self.fecs_emem[self.fecs_emem_pos..self.fecs_emem_pos + 4]
                    .copy_from_slice(&value.to_le_bytes());
                self.fecs_emem_pos = (self.fecs_emem_pos + 4).min(self.fecs_emem.len() - 4);
            }
            0x8_7a00 if self.fecs_mode => {
                let start = (self.fecs_cmd_head - 0x100_0000) as usize;
                if value == self.fecs_cmd_head + 16 {
                    let id = 2 + self.fecs_bootstrapped;
                    let msg = (self.fecs_msg_head - 0x100_0000) as usize;
                    self.fecs_emem[msg..msg + 16].copy_from_slice(&[
                        8,
                        16,
                        0,
                        self.fecs_bootstrapped,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        id,
                        0,
                        0,
                        0,
                    ]);
                    self.fecs_bootstrapped += 1;
                    self.fecs_msg_head += 16;
                } else if value == self.fecs_cmd_head + 4
                    && self.fecs_emem[start..start + 4] == [6, 4, 3, 2]
                {
                    self.fecs_sec2_ls_unload = true;
                    self.acr_sec2_cpuctl = 0x50;
                }
                self.fecs_cmd_head = value;
            }
            0x40_9800 if self.fecs_mode => self.fecs_mbox0 = value,
            0x40_9840 if self.fecs_mode => self.fecs_mbox0 &= !value,
            0x40_9500 if self.fecs_mode => self.fecs_method_data = value,
            0x40_9504 if self.fecs_mode => match value {
                0x10 => {
                    if self.fecs_started && self.fecs_method_data == 0 {
                        self.fecs_mbox0 = 0xeb100;
                    }
                }
                0x03 => {
                    self.fecs_bind_inst = u64::from(self.fecs_method_data & 0x0fff_ffff) << 12;
                    self.gr_cur_ctx = self.fecs_method_data;
                    self.fecs_mbox0 = 0x10;
                }
                0x09 => {
                    if self.image_fault == Some(ImageFault::OwnerAtSave) {
                        self.inner.fifo = None;
                    }
                    let rd64 = |vram: &std::collections::BTreeMap<u64, u32>, addr: u64| {
                        u64::from(*vram.get(&addr).unwrap_or(&0))
                            | (u64::from(*vram.get(&(addr + 4)).unwrap_or(&0)) << 32)
                    };
                    let inst = self.fecs_bind_inst;
                    let pde3 = rd64(&self.acr_vram, inst + 0x200) & !0xfff;
                    let wfi_va = rd64(&self.acr_vram, inst + 0x210) & !0xfff;
                    let pde2 = (rd64(&self.acr_vram, pde3 + ((wfi_va >> 47) & 3) * 8) >> 8) << 12;
                    let pde1 =
                        (rd64(&self.acr_vram, pde2 + ((wfi_va >> 38) & 0x1ff) * 8) >> 8) << 12;
                    let pde0 =
                        (rd64(&self.acr_vram, pde1 + ((wfi_va >> 29) & 0x1ff) * 8) >> 8) << 12;
                    let pte4k =
                        (rd64(&self.acr_vram, pde0 + ((wfi_va >> 21) & 0xff) * 16 + 8) >> 8) << 12;
                    let ctx_phys = (rd64(&self.acr_vram, pte4k) >> 8) << 12;
                    let count = if self.golden_sparse_readback {
                        4u64
                    } else {
                        128u64
                    };
                    for i in 0..count {
                        self.acr_vram
                            .insert(ctx_phys + 0x20 + i * 4, 0x5a00_0001 + i as u32);
                    }
                    self.fecs_mbox0 = 0x01;
                }
                0x01 => {
                    self.gr_cur_ctx &= 0x7fff_ffff;
                    self.fecs_mbox0 = 0x01;
                }
                _ => {}
            },
            0x41_a130 if self.fecs_mode && value == 2 => self.gpccs_cpuctl = 0,
            0x40_9130 if self.fecs_mode && value == 2 => {
                self.fecs_started = true;
                self.fecs_cpuctl = 0;
                if !self.fecs_ready_timeout {
                    self.fecs_mbox0 = 1;
                }
            }
            0x10_a3c0 if self.acr_mode => {
                self.acr_pmu_reset_reg = value;
                if value & 1 == 0 {
                    self.acr_pmu_cpuctl = if self.acr_pmu_stick_start && self.acr_pmu_runs > 0 {
                        0x02
                    } else {
                        0x00
                    };
                }
            }
            0x10_a040 if self.acr_mode => self.acr_pmu_mbox0 = value,
            0x10_a480 if self.acr_mode && value & (1 << 30) != 0 => {
                self.acr_pmu_bind_state = 5 << 12;
            }
            0x10_a004 if self.acr_mode => self.acr_pmu_irqsclr = value,
            0x10_a058 if self.acr_mode && value & 2 != 0 => {
                self.acr_pmu_bind_state = 0;
            }
            0x10_a100 if self.acr_mode && value == 2 => {
                self.acr_pmu_runs += 1;
                if self.acr_unload_timeout {
                    self.acr_pmu_cpuctl = 0;
                } else {
                    let mb0 = self
                        .acr_pmu_mbox0_override
                        .unwrap_or(crate::gpu::gp104_acr_lifecycle::LINUX_FW_UNLOAD_MBOX0_OK);
                    self.acr_pmu_cpuctl = 0x10;
                    self.acr_pmu_mbox0 = mb0;
                    if mb0 == crate::gpu::gp104_acr_lifecycle::LINUX_FW_UNLOAD_MBOX0_OK
                        && !self.acr_keep_wpr1
                    {
                        self.acr_wpr_attr = [0x0800_0000, 0x0800_0001];
                        self.acr_wpr1 = [0x1fff_fe02, 0x0000_0003];
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[test]
fn scrub_trial_success_failure_and_quarantine() {
    let blob = ScrubSim::synthetic_scrubber();

    // 1. Clean operational success: runlists restored, PMC returned, auth STILL false.
    let mut ok_sim = ScrubSim::new();
    let mut slot = Model::storage();
    let report = slot.run_scrub_trial(&mut ok_sim, &blob).unwrap();
    assert!(slot.provider_retained());
    assert!(report.halted_cleanly);
    assert_eq!(report.mailbox0, 0);
    assert!(!report.vpr_locked_after);
    assert!(!report.wpr2_active_after);
    assert!(report.pmc_restored);
    assert!(!report.quarantined);
    assert!(!report.hardware_auth_verified());
    assert_eq!(ok_sim.inner.scheduler, 0);
    assert_eq!(ok_sim.scrub_pmc, PMC_OFF);
    assert_eq!(report.fwsec_before, [0x1e00, 0x2060_01d3]);
    assert_eq!(report.fwsec_after, [0x1e00, 0x2060_01d3]);
    assert_eq!(
        ok_sim
            .scrub_notes
            .iter()
            .map(|&(k, _)| k)
            .collect::<Vec<_>>(),
        (0..=0x10).collect::<Vec<_>>()
    );
    assert_eq!(ok_sim.scrub_notes[0x0c], (0x0c, 0));
    assert_eq!(ok_sim.scrub_notes[0x0d], (0x0d, 0x1e00));
    assert_eq!(ok_sim.scrub_notes[0x0e], (0x0e, 0x2060_01d3));
    assert_eq!(ok_sim.scrub_notes[0x0f], (0x0f, 0x1e00));
    assert_eq!(ok_sim.scrub_notes[0x10], (0x10, 0x2060_01d3));

    // 2. Timeout: -110, PMC retired, runlists restored (no quarantine).
    let mut timeout_sim = ScrubSim::new();
    timeout_sim.halt_after_polls = None;
    let mut slot = Model::storage();
    assert_eq!(slot.run_scrub_trial(&mut timeout_sim, &blob), Err(-110));
    assert!(!slot.provider_retained());
    assert_eq!(timeout_sim.scrub_pmc, PMC_OFF);
    assert_eq!(timeout_sim.inner.scheduler, 0);
    assert_eq!(timeout_sim.scrub_notes[0x0c], (0x0c, 0));

    // 3. Non-zero mailbox: -5, PMC retired, runlists restored.
    let mut mb_sim = ScrubSim::new();
    mb_sim.mbox0 = 0xdead_0001;
    let mut slot = Model::storage();
    assert_eq!(slot.run_scrub_trial(&mut mb_sim, &blob), Err(-5));
    assert!(!slot.provider_retained());
    assert_eq!(mb_sim.scrub_pmc, PMC_OFF);
    assert_eq!(mb_sim.inner.scheduler, 0);
    assert_eq!(mb_sim.scrub_notes[0x03], (0x03, 0xdead_0001));

    // 4. StillLocked when either VPR bit 4 remains set OR WPR2 stays active.
    for (rel_vpr, rel_wpr2) in [(false, true), (true, false)] {
        let mut locked_sim = ScrubSim::new();
        locked_sim.release_vpr = rel_vpr;
        locked_sim.release_wpr2 = rel_wpr2;
        let mut slot = Model::storage();
        assert_eq!(slot.run_scrub_trial(&mut locked_sim, &blob), Err(-16));
        assert!(!slot.provider_retained());
        assert_eq!(locked_sim.scrub_pmc, PMC_OFF);
        assert_eq!(locked_sim.inner.scheduler, 0);
    }

    // 5. Quarantine when PMC_ENABLE stays stuck on disable: -116, runlists stay parked (127).
    let mut q_sim = ScrubSim::new();
    q_sim.stick_pmc_on_disable = true;
    let mut slot = Model::storage();
    assert_eq!(slot.run_scrub_trial(&mut q_sim, &blob), Err(-116));
    assert!(!slot.provider_retained());
    assert_eq!(q_sim.scrub_pmc, PMC_ON);
    assert_eq!(q_sim.inner.scheduler, 127);
    assert_eq!(q_sim.scrub_notes[0x0c], (0x0c, 1));
    assert!(q_sim.inner.notes.contains(&(0x76, 2)));
}

#[test]
fn host_signed_scrubber_parses_and_fits_maxq_limits() {
    let path = std::path::Path::new("/usr/lib/firmware/nvidia/gp104/nvdec/scrubber.bin.zst");
    if !path.is_file() {
        return;
    }
    let resolved = std::fs::canonicalize(path).unwrap();
    let out = std::process::Command::new("zstd")
        .args(["-qdc", "--"])
        .arg(&resolved)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout.len(), 3840);
    let parsed = crate::gpu::gp10x_vpr_scrub::Scrubber::parse(&out.stdout).unwrap();
    // Max-Q run-KbKtIptZ limits: NVDEC_IMEM_OCTETS=10240, NVDEC_DMEM_OCTETS=24576.
    assert!(parsed.secure_base <= 10240);
    assert!(out.stdout.len() <= 24576);
}

#[test]
fn vram_check_trial_success_mismatch_and_quarantine() {
    let blob = ScrubSim::synthetic_scrubber();
    let expected_orig: [u32; 16] = core::array::from_fn(|i| 0x1122_0000 + i as u32);

    // 1. Clean operational success: 16/16 matched & restored, BAR0_WINDOW restored,
    //    never grants VRAM ownership or hardware authentication.
    let mut ok_sim = ScrubSim::new();
    let mut slot = Model::storage();
    let report = slot.run_vram_check_trial(&mut ok_sim, &blob).unwrap();
    assert!(slot.provider_retained());
    assert_eq!(report.phys_addr, 0x1000_0000);
    assert_eq!(report.matched_dwords, 16);
    assert_eq!(report.restored_dwords, 16);
    assert!(report.window_restored);
    assert!(!report.quarantined);
    assert!(!report.grants_vram_ownership());
    assert!(!report.hardware_auth_verified());
    assert_eq!(ok_sim.bar0_window, 0x0000_0042);
    assert_eq!(ok_sim.pramin, expected_orig);
    assert_eq!(ok_sim.inner.scheduler, 0);
    let vnotes: Vec<(u32, u32)> = ok_sim
        .scrub_notes
        .iter()
        .copied()
        .filter(|&(k, _)| (0x20..=0x27).contains(&k))
        .collect();
    assert_eq!(
        vnotes,
        std::vec![
            (0x20, 1),
            (0x21, 0x1000_0000),
            (0x22, 0),
            (0x23, 0),
            (0x24, 16),
            (0x25, 16),
            (0x26, 1),
            (0x27, 0),
        ]
    );

    // 2. Readback mismatch with clean restore: -5, runlists restored (no quarantine).
    let mut mm_sim = ScrubSim::new();
    mm_sim.corrupt_pramin_read = Some(3);
    let mut slot = Model::storage();
    assert_eq!(slot.run_vram_check_trial(&mut mm_sim, &blob), Err(-5));
    assert!(!slot.provider_retained());
    assert_eq!(mm_sim.inner.scheduler, 0);
    assert_eq!(mm_sim.bar0_window, 0x0000_0042);
    assert_eq!(mm_sim.pramin, expected_orig);
    assert!(mm_sim.scrub_notes.contains(&(0x23, (-5i32) as u32)));
    assert!(mm_sim.scrub_notes.contains(&(0x27, 0)));

    // 3. Unverified BAR0_WINDOW restore: -116, strict quarantine, runlists stay parked (127).
    let mut q_sim = ScrubSim::new();
    q_sim.stick_bar0_window_restore = true;
    let mut slot = Model::storage();
    assert_eq!(slot.run_vram_check_trial(&mut q_sim, &blob), Err(-116));
    assert!(!slot.provider_retained());
    assert_eq!(q_sim.inner.scheduler, 127);
    assert!(q_sim.scrub_notes.contains(&(0x23, (-116i32) as u32)));
    assert!(q_sim.scrub_notes.contains(&(0x27, 1)));
    assert!(q_sim.inner.notes.contains(&(0x76, 2)));
}

#[test]
fn acr_check_trial_success_wpr_mismatch_and_quarantine() {
    use crate::gpu::gp104_acr_lifecycle::{AcrFirmwareSet, AcrWorkspace};
    let load_fw = |rel: &str| -> Option<Vec<u8>> {
        let p = std::path::Path::new("/usr/lib/firmware").join(rel);
        if !p.is_file() {
            return None;
        }
        let real = std::fs::canonicalize(p).ok()?;
        let out = std::process::Command::new("zstd")
            .args(["-qdc", "--"])
            .arg(real)
            .output()
            .ok()?;
        out.status.success().then_some(out.stdout)
    };
    let Some(fecs_bl) = load_fw("nvidia/gp104/gr/fecs_bl.bin.zst") else {
        return;
    };
    let fecs_inst = load_fw("nvidia/gp104/gr/fecs_inst.bin.zst").unwrap();
    let fecs_data = load_fw("nvidia/gp104/gr/fecs_data.bin.zst").unwrap();
    let fecs_sig = load_fw("nvidia/gp104/gr/fecs_sig.bin.zst").unwrap();
    let gpccs_bl = load_fw("nvidia/gp104/gr/gpccs_bl.bin.zst").unwrap();
    let gpccs_inst = load_fw("nvidia/gp104/gr/gpccs_inst.bin.zst").unwrap();
    let gpccs_data = load_fw("nvidia/gp104/gr/gpccs_data.bin.zst").unwrap();
    let gpccs_sig = load_fw("nvidia/gp104/gr/gpccs_sig.bin.zst").unwrap();
    let sec2_desc = load_fw("nvidia/gp104/sec2/desc-1.bin.zst").unwrap();
    let sec2_image = load_fw("nvidia/gp104/sec2/image-1.bin.zst").unwrap();
    let sec2_sig = load_fw("nvidia/gp104/sec2/sig-1.bin.zst").unwrap();
    let acr_bl = load_fw("nvidia/gp104/acr/bl.bin.zst").unwrap();
    let acr_load = load_fw("nvidia/gp104/acr/ucode_load.bin.zst").unwrap();
    let acr_unload = load_fw("nvidia/gp104/acr/ucode_unload.bin.zst").unwrap();
    let acr_unload_bl = load_fw("nvidia/gp104/acr/unload_bl.bin.zst").unwrap();
    let fw = AcrFirmwareSet {
        fecs_bl: &fecs_bl,
        fecs_inst: &fecs_inst,
        fecs_data: &fecs_data,
        fecs_sig: &fecs_sig,
        gpccs_bl: &gpccs_bl,
        gpccs_inst: &gpccs_inst,
        gpccs_data: &gpccs_data,
        gpccs_sig: &gpccs_sig,
        sec2_desc: &sec2_desc,
        sec2_image: &sec2_image,
        sec2_sig: &sec2_sig,
        acr_bl: &acr_bl,
        acr_load: &acr_load,
        acr_unload: &acr_unload,
        acr_unload_bl: &acr_unload_bl,
    };
    let blob = ScrubSim::synthetic_scrubber();
    let mut ws = std::boxed::Box::new(AcrWorkspace::zeroed());

    // 1. Clean operational pass: runlists restored, notes 0x30..=0x47 emitted,
    //    PMU executed linux-firmware unload with boot_mbox0 == 0x1d.
    let mut ok_sim = ScrubSim::new();
    ok_sim.acr_mode = true;
    let mut slot = Model::storage();
    let rep = slot
        .run_acr_check_trial(&mut ok_sim, &blob, &fw, &mut ws)
        .unwrap();
    assert!(rep.acr.wpr1_verified && rep.acr.wpr1_released_after_unload && !rep.acr.quarantined);
    assert_eq!(rep.acr.unload_mailbox0, 0x1d);
    assert!(!rep.grants_vram_ownership() && !rep.fecs_started() && rep.pmu_touched());
    assert_eq!(ok_sim.inner.scheduler, 0);
    let anotes: Vec<u32> = ok_sim
        .scrub_notes
        .iter()
        .copied()
        .filter_map(|(k, _)| (0x30..=0x47).contains(&k).then_some(k))
        .collect();
    assert_eq!(anotes, (0x30..=0x47).collect::<Vec<_>>());
    assert!(ok_sim.scrub_notes.contains(&(0x44, 1)));
    assert!(ok_sim.scrub_notes.contains(&(0x45, 0xf)));

    // 2. WPR1 mask mismatch still runs PMU unload (0x1d) and restores runlists (no quarantine).
    let mut mm_sim = ScrubSim::new();
    mm_sim.acr_mode = true;
    mm_sim.acr_bad_mask = true;
    let mut slot = Model::storage();
    assert_eq!(
        slot.run_acr_check_trial(&mut mm_sim, &blob, &fw, &mut ws),
        Err(-5)
    );
    assert_eq!(mm_sim.inner.scheduler, 0);
    assert!(mm_sim.scrub_notes.contains(&(0x42, 0)));

    // 3. Unload timeout, mailbox 0 (580 sentinel mismatch), WPR1 kept active, or stuck PMU
    //    ALL latch strict quarantine: -116, runlists stay parked (127).
    for case in 0..4 {
        let mut q_sim = ScrubSim::new();
        q_sim.acr_mode = true;
        match case {
            0 => q_sim.acr_unload_timeout = true,
            1 => q_sim.acr_pmu_mbox0_override = Some(0),
            2 => q_sim.acr_keep_wpr1 = true,
            _ => q_sim.acr_pmu_stick_start = true,
        }
        let mut slot = Model::storage();
        assert_eq!(
            slot.run_acr_check_trial(&mut q_sim, &blob, &fw, &mut ws),
            Err(-116),
            "case {case}"
        );
        assert_eq!(q_sim.inner.scheduler, 127, "case {case}");
        assert!(q_sim.scrub_notes.contains(&(0x42, 1)), "case {case}");
        assert!(q_sim.inner.notes.contains(&(0x76, 2)), "case {case}");
    }
}

#[test]
fn fecs_check_trial_success_clean_failure_and_quarantine() {
    use crate::gpu::gp104_acr_lifecycle::{AcrFirmwareSet, AcrWorkspace};
    let load_fw = |rel: &str| -> Option<Vec<u8>> {
        let p = std::path::Path::new("/usr/lib/firmware").join(rel);
        if !p.is_file() {
            return None;
        }
        let real = std::fs::canonicalize(p).ok()?;
        let out = std::process::Command::new("zstd")
            .args(["-qdc", "--"])
            .arg(real)
            .output()
            .ok()?;
        out.status.success().then_some(out.stdout)
    };
    let Some(fecs_bl) = load_fw("nvidia/gp104/gr/fecs_bl.bin.zst") else {
        return;
    };
    let fecs_inst = load_fw("nvidia/gp104/gr/fecs_inst.bin.zst").unwrap();
    let fecs_data = load_fw("nvidia/gp104/gr/fecs_data.bin.zst").unwrap();
    let fecs_sig = load_fw("nvidia/gp104/gr/fecs_sig.bin.zst").unwrap();
    let gpccs_bl = load_fw("nvidia/gp104/gr/gpccs_bl.bin.zst").unwrap();
    let gpccs_inst = load_fw("nvidia/gp104/gr/gpccs_inst.bin.zst").unwrap();
    let gpccs_data = load_fw("nvidia/gp104/gr/gpccs_data.bin.zst").unwrap();
    let gpccs_sig = load_fw("nvidia/gp104/gr/gpccs_sig.bin.zst").unwrap();
    let sec2_desc = load_fw("nvidia/gp104/sec2/desc-1.bin.zst").unwrap();
    let sec2_image = load_fw("nvidia/gp104/sec2/image-1.bin.zst").unwrap();
    let sec2_sig = load_fw("nvidia/gp104/sec2/sig-1.bin.zst").unwrap();
    let acr_bl = load_fw("nvidia/gp104/acr/bl.bin.zst").unwrap();
    let acr_load = load_fw("nvidia/gp104/acr/ucode_load.bin.zst").unwrap();
    let acr_unload = load_fw("nvidia/gp104/acr/ucode_unload.bin.zst").unwrap();
    let acr_unload_bl = load_fw("nvidia/gp104/acr/unload_bl.bin.zst").unwrap();
    let gr_nonctx = load_fw("nvidia/gp104/gr/sw_nonctx.bin.zst").unwrap();
    let fw = AcrFirmwareSet {
        fecs_bl: &fecs_bl,
        fecs_inst: &fecs_inst,
        fecs_data: &fecs_data,
        fecs_sig: &fecs_sig,
        gpccs_bl: &gpccs_bl,
        gpccs_inst: &gpccs_inst,
        gpccs_data: &gpccs_data,
        gpccs_sig: &gpccs_sig,
        sec2_desc: &sec2_desc,
        sec2_image: &sec2_image,
        sec2_sig: &sec2_sig,
        acr_bl: &acr_bl,
        acr_load: &acr_load,
        acr_unload: &acr_unload,
        acr_unload_bl: &acr_unload_bl,
    };
    let blob = ScrubSim::synthetic_scrubber();
    let mut ws = std::boxed::Box::new(AcrWorkspace::zeroed());

    // 1. Full PASS: FECS_READY, FECS_CONTEXT_BYTES, 7/7 runlists restored, notes 0x30..=0x47 + 0x50..=0x5d.
    let mut ok_sim = ScrubSim::new();
    ok_sim.acr_mode = true;
    ok_sim.fecs_mode = true;
    let mut slot = Model::storage();
    let rep = slot
        .run_fecs_check_trial(&mut ok_sim, &blob, &fw, &gr_nonctx, &mut ws)
        .unwrap();
    assert_eq!(rep.fecs.fecs_ready_word, 1);
    assert_eq!(rep.fecs.fecs_context_bytes, 0xeb100);
    assert!(ok_sim.fecs_sec2_ls_unload);
    assert!(!rep.grants_vram_ownership());
    assert!(!rep.grants_runlist_ownership());
    assert!(!rep.golden_context_built());
    assert!(!rep.runtime_activated());
    assert!(!rep.hardware_auth_verified());
    assert_eq!(ok_sim.inner.scheduler, 0);
    let tail_keys: Vec<u32> = ok_sim
        .scrub_notes
        .iter()
        .copied()
        .filter_map(|(k, _)| (0x30..=0x5d).contains(&k).then_some(k))
        .collect();
    let mut expected: Vec<u32> = (0x30..=0x47).collect();
    expected.extend(0x50..=0x5d);
    assert_eq!(tail_keys, expected);

    // 2. FECS ready timeout with clean teardown: -110, 7/7 runlists restored, no quarantine.
    let mut to_sim = ScrubSim::new();
    to_sim.acr_mode = true;
    to_sim.fecs_mode = true;
    to_sim.fecs_ready_timeout = true;
    let mut slot = Model::storage();
    assert_eq!(
        slot.run_fecs_check_trial(&mut to_sim, &blob, &fw, &gr_nonctx, &mut ws),
        Err(-110)
    );
    assert_eq!(to_sim.inner.scheduler, 0);
    assert!(to_sim.scrub_notes.contains(&(0x5d, 0)));

    // 3. Teardown failures latch strict quarantine (-116, 7/7 runlists parked).
    for case in 0..2 {
        let mut q_sim = ScrubSim::new();
        q_sim.acr_mode = true;
        q_sim.fecs_mode = true;
        if case == 0 {
            q_sim.fecs_gr_disable_stuck = true;
        } else {
            q_sim.acr_keep_wpr1 = true;
        }
        let mut slot = Model::storage();
        assert_eq!(
            slot.run_fecs_check_trial(&mut q_sim, &blob, &fw, &gr_nonctx, &mut ws),
            Err(-116),
            "case {case}"
        );
        assert_eq!(q_sim.inner.scheduler, 127, "case {case}");
        assert!(q_sim.scrub_notes.contains(&(0x5d, 1)), "case {case}");
        assert!(q_sim.inner.notes.contains(&(0x76, 2)), "case {case}");
    }
}

#[test]
fn golden_check_trial_success_sparse_and_quarantine() {
    use crate::gpu::gp104_acr_lifecycle::{AcrFirmwareSet, AcrWorkspace};
    use crate::gpu::gp104_fecs_lifecycle::{GoldenFirmwareSet, GoldenTrialReport};
    use std::path::Path;
    use std::process::Command;

    let load_fw = |rel: &str| -> Option<Vec<u8>> {
        let p = Path::new("/usr/lib/firmware").join(rel);
        if !p.is_file() {
            return None;
        }
        let real = std::fs::canonicalize(p).ok()?;
        let out = Command::new("zstd")
            .args(["-qdc", "--"])
            .arg(real)
            .output()
            .ok()?;
        out.status.success().then_some(out.stdout)
    };
    let Some(fecs_bl) = load_fw("nvidia/gp104/gr/fecs_bl.bin.zst") else {
        return;
    };
    let fecs_inst = load_fw("nvidia/gp104/gr/fecs_inst.bin.zst").unwrap();
    let fecs_data = load_fw("nvidia/gp104/gr/fecs_data.bin.zst").unwrap();
    let fecs_sig = load_fw("nvidia/gp104/gr/fecs_sig.bin.zst").unwrap();
    let gpccs_bl = load_fw("nvidia/gp104/gr/gpccs_bl.bin.zst").unwrap();
    let gpccs_inst = load_fw("nvidia/gp104/gr/gpccs_inst.bin.zst").unwrap();
    let gpccs_data = load_fw("nvidia/gp104/gr/gpccs_data.bin.zst").unwrap();
    let gpccs_sig = load_fw("nvidia/gp104/gr/gpccs_sig.bin.zst").unwrap();
    let sec2_desc = load_fw("nvidia/gp104/sec2/desc-1.bin.zst").unwrap();
    let sec2_image = load_fw("nvidia/gp104/sec2/image-1.bin.zst").unwrap();
    let sec2_sig = load_fw("nvidia/gp104/sec2/sig-1.bin.zst").unwrap();
    let acr_bl = load_fw("nvidia/gp104/acr/bl.bin.zst").unwrap();
    let acr_load = load_fw("nvidia/gp104/acr/ucode_load.bin.zst").unwrap();
    let acr_unload = load_fw("nvidia/gp104/acr/ucode_unload.bin.zst").unwrap();
    let acr_unload_bl = load_fw("nvidia/gp104/acr/unload_bl.bin.zst").unwrap();
    let gr_nonctx = load_fw("nvidia/gp104/gr/sw_nonctx.bin.zst").unwrap();
    let sw_ctx = load_fw("nvidia/gp104/gr/sw_ctx.bin.zst").unwrap();
    let sw_bundle_init = load_fw("nvidia/gp104/gr/sw_bundle_init.bin.zst").unwrap();
    let sw_method_init = load_fw("nvidia/gp104/gr/sw_method_init.bin.zst").unwrap();
    let fw = AcrFirmwareSet {
        fecs_bl: &fecs_bl,
        fecs_inst: &fecs_inst,
        fecs_data: &fecs_data,
        fecs_sig: &fecs_sig,
        gpccs_bl: &gpccs_bl,
        gpccs_inst: &gpccs_inst,
        gpccs_data: &gpccs_data,
        gpccs_sig: &gpccs_sig,
        sec2_desc: &sec2_desc,
        sec2_image: &sec2_image,
        sec2_sig: &sec2_sig,
        acr_bl: &acr_bl,
        acr_load: &acr_load,
        acr_unload: &acr_unload,
        acr_unload_bl: &acr_unload_bl,
    };
    let golden = GoldenFirmwareSet {
        sw_ctx: &sw_ctx,
        sw_bundle_init: &sw_bundle_init,
        sw_method_init: &sw_method_init,
    };
    let blob = ScrubSim::synthetic_scrubber();
    let mut ws = std::boxed::Box::new(AcrWorkspace::zeroed());

    // 1. Full PASS: 0xeb100, 0x52_7400, 129 nonzero dwords, notes 0x30..=0x47, 0x50..=0x5d, 0x60..=0x6b.
    let mut ok_sim = ScrubSim::new();
    ok_sim.acr_mode = true;
    ok_sim.fecs_mode = true;
    let mut slot = Model::storage();
    let mut rep = GoldenTrialReport::empty();
    slot.run_golden_check_trial_into(
        &mut ok_sim,
        &blob,
        &fw,
        &gr_nonctx,
        &golden,
        &mut ws,
        &mut rep,
    )
    .unwrap();
    assert!(rep.golden_context_built());
    assert_eq!(rep.fecs.fecs_context_bytes, 0xeb100);
    assert_eq!(rep.attrib_bytes, 0x52_7400);
    assert_eq!(rep.nonzero_dwords, 129);
    assert!(!rep.grants_vram_ownership());
    assert!(!rep.grants_runlist_ownership());
    assert!(!rep.runtime_activated());
    assert!(!rep.hardware_auth_verified());
    assert_eq!(ok_sim.inner.scheduler, 0);
    let tail_keys: Vec<u32> = ok_sim
        .scrub_notes
        .iter()
        .copied()
        .filter_map(|(k, _)| (0x30..=0x6b).contains(&k).then_some(k))
        .collect();
    let mut expected: Vec<u32> = (0x30..=0x47).collect();
    expected.extend(0x50..=0x5d);
    expected.extend(0x60..=0x6b);
    assert_eq!(tail_keys, expected);

    assert!(!ok_sim.scrub_notes.iter().any(|&(n, _)| n >= 0x70));
    let mut shadow =
        std::vec![0xa5; crate::gpu::gp104_fecs_lifecycle::GOLDEN_MAX_CTX_ALLOC as usize];
    let mut prior = slot.cache.owner().cache_generation().unwrap();
    let mut invalid = Model::storage();
    assert_eq!(
        invalid.run_residency_check_trial_into(
            &mut ok_sim,
            &blob,
            &fw,
            &gr_nonctx,
            &golden,
            &mut ws,
            &mut rep,
            Some(&mut shadow[1..])
        ),
        Err(-22)
    );
    assert_eq!(invalid.used, 0);
    // The WPR1 end returned a stale selector. Refuse even a numerically
    // inverted region, before the first ACR write or SEC2 launch.
    let mut conflict = ScrubSim::new();
    conflict.acr_mode = true;
    conflict.fecs_mode = true;
    conflict.acr_wpr1 = [0x1fff_fe02, 7];
    let mut rejected = Model::storage();
    assert_eq!(
        rejected.run_residency_check_trial_into(
            &mut conflict,
            &blob,
            &fw,
            &gr_nonctx,
            &golden,
            &mut ws,
            &mut rep,
            Some(&mut shadow)
        ),
        Err(-16)
    );
    assert!(conflict.acr_vram.is_empty());
    assert_eq!(conflict.acr_runs, 0);
    assert!(!rejected.provider_retained());
    assert!(shadow.iter().all(|&b| b == 0));
    assert_eq!(conflict.inner.scheduler, 0);
    assert!(!conflict.scrub_notes.iter().any(|&(n, _)| n >= 0x90));
    for fault in [
        None,
        Some(ImageFault::ChannelAtBind),
        Some(ImageFault::OwnerAtSave),
        Some(ImageFault::ChangedWord),
        Some(ImageFault::NewChannel),
        Some(ImageFault::LostFifo),
        Some(ImageFault::Scrub),
        Some(ImageFault::Restore),
    ] {
        let mut sim = ScrubSim::new();
        sim.acr_mode = true;
        sim.fecs_mode = true;
        sim.image_fault = fault;
        let mut slot = Model::storage();
        let result = slot.run_residency_check_trial_into(
            &mut sim,
            &blob,
            &fw,
            &gr_nonctx,
            &golden,
            &mut ws,
            &mut rep,
            Some(&mut shadow),
        );
        let current = slot.cache.owner().cache_generation().unwrap();
        if fault.is_some() {
            assert!(!sim.scrub_notes.iter().any(|&(n, _)| n >= 0x90));
        }
        assert_ne!(prior, current);
        prior = current;
        if matches!(
            fault,
            Some(ImageFault::ChannelAtBind | ImageFault::OwnerAtSave)
        ) {
            assert_eq!(result, Err(-116), "{fault:?}");
            assert_eq!(sim.inner.scheduler, 0x7f);
            assert!(!slot.provider_retained());
            assert_eq!(slot.image_bytes, 0);
            assert!(shadow.iter().all(|&b| b == 0));
            assert!(sim.scrub_notes.contains(&(0x77, 1)));
            assert_eq!(
                sim.scrub_notes.iter().any(|&(n, _)| n == 0x79),
                fault == Some(ImageFault::OwnerAtSave)
            );
            assert!(!sim
                .scrub_notes
                .iter()
                .any(|&(n, _)| matches!(n, 0x7a | 0x71 | 0x73)));
            continue;
        }
        assert!(
            sim.scrub_notes.contains(&(0x71, 0x7f)),
            "{fault:?} {result:?} {:?}",
            sim.scrub_notes
        );
        assert_eq!(slot.provider_retained(), fault.is_none());
        assert_eq!(
            sim.inner.scheduler,
            if matches!(fault, None | Some(ImageFault::ChangedWord)) {
                0
            } else {
                127
            }
        );
        if let Some(reason) = fault {
            assert_eq!(
                result,
                Err(if reason == ImageFault::ChangedWord {
                    -5
                } else {
                    -116
                }),
                "{reason:?}"
            );
            assert!(shadow.iter().all(|&b| b == 0));
            assert_eq!(slot.image_bytes, 0);
            assert!(!sim.scrub_notes.iter().any(|&(n, _)| n == 0x73));
        } else {
            result.unwrap();
            assert!(rep.golden_context_built());
            assert_eq!(slot.image_bytes, 0xeb100);
            let observed: Vec<_> = sim
                .scrub_notes
                .iter()
                .copied()
                .filter(|&(k, _)| k >= 0x70)
                .collect();
            assert_eq!(
                observed.iter().map(|&(k, _)| k).collect::<Vec<_>>(),
                [
                    0x70, 0x74, 0x75, 0x77, 0x78, 0x80, 0x81, 0x79, 0x82, 0x83, 0x7a, 0x7b, 0x84,
                    0x85, 0x7c, 0x86, 0x87, 0x71, 0x72, 0x73, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95,
                    0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
                ]
            );
            assert_eq!(observed[3].1, 1);
            assert_eq!(observed[4].1, 0xf9e0_9192);
            let instance = (sim.fecs_bind_inst >> 12) as u32;
            assert_eq!(observed[7].1, 0x8000_0000 | instance);
            assert_eq!(observed[10].1, 129);
            assert_eq!(observed[11].1, rep.checksum);
            assert_eq!(observed[14].1, instance);
            assert!(sim
                .scrub_notes
                .contains(&(0x74, (rep.ctx_phys >> 12) as u32)));
            assert!(sim
                .scrub_notes
                .contains(&(0x75, (rep.fecs.acr.placement_shadow >> 12) as u32)));
            let bundle = (rep.ctx_phys >> 12) as u32 + rep.fecs.fecs_context_bytes.div_ceil(4096);
            assert_eq!(observed[19], (0x73, 0xeb100));
            assert_eq!(
                &observed[20..],
                &[
                    (0x90, 1),
                    (0x91, current.get() as u32),
                    (0x92, (current.get() >> 32) as u32),
                    (0x93, 0x208),
                    (0x94, 0x001d_3000),
                    (0x95, 0x01ef_f001),
                    (0x96, 0x1fff_fe02),
                    (0x97, 3),
                    (0x98, 9),
                    (0x99, 0x20e09),
                    (0x9a, bundle),
                    (0x9b, bundle + 3),
                    (0x9c, bundle + 35),
                    (0x9d, instance),
                    (0x9e, 0x1fef00),
                    (0x9f, 0x8000_0000 | instance)
                ]
            );
            assert_eq!(crate::le::idx::u32(&shadow, 0x1c), 1);
            for i in 0..128 {
                assert_eq!(
                    crate::le::idx::u32(&shadow, 0x20 + 4 * i),
                    0x5a00_0001 + i as u32
                );
            }
            assert!(shadow[0x220..].iter().all(|&b| b == 0));
            assert!(sim
                .acr_vram
                .range(rep.ctx_phys..rep.ctx_phys + 0xeb100)
                .all(|(_, &v)| v == 0));
            assert!(!rep.grants_vram_ownership() && !rep.grants_runlist_ownership());
        }
    }

    // 2. Sparse readback: Err(-5), clean 7/7 restore, no quarantine, golden_context_built == false.
    let mut sp_sim = ScrubSim::new();
    sp_sim.acr_mode = true;
    sp_sim.fecs_mode = true;
    sp_sim.golden_sparse_readback = true;
    let mut slot = Model::storage();
    let mut sp_rep = GoldenTrialReport::empty();
    assert_eq!(
        slot.run_golden_check_trial_into(
            &mut sp_sim,
            &blob,
            &fw,
            &gr_nonctx,
            &golden,
            &mut ws,
            &mut sp_rep
        ),
        Err(-5)
    );
    assert!(!sp_rep.golden_context_built());
    assert_eq!(sp_sim.inner.scheduler, 0);
    assert!(sp_sim.scrub_notes.contains(&(0x5d, 0)));

    // 3. Quarantine: GR disable stuck or WPR1 kept active latches -116 and parks all 7 runlists.
    for case in 0..2 {
        let mut q_sim = ScrubSim::new();
        q_sim.acr_mode = true;
        q_sim.fecs_mode = true;
        if case == 0 {
            q_sim.fecs_gr_disable_stuck = true;
        } else {
            q_sim.acr_keep_wpr1 = true;
        }
        let mut slot = Model::storage();
        let mut q_rep = GoldenTrialReport::empty();
        assert_eq!(
            slot.run_golden_check_trial_into(
                &mut q_sim, &blob, &fw, &gr_nonctx, &golden, &mut ws, &mut q_rep
            ),
            Err(-116),
            "case {case}"
        );
        assert!(!q_rep.golden_context_built(), "case {case}");
        assert_eq!(q_sim.inner.scheduler, 127, "case {case}");
        assert!(q_sim.scrub_notes.contains(&(0x5d, 1)), "case {case}");
        assert!(q_sim.inner.notes.contains(&(0x76, 2)), "case {case}");
    }
}

#[test]
fn initial_compute_reservation_changes_no_scrub_or_scheduler_operations() {
    let blob = ScrubSim::synthetic_scrubber();
    for rotation in [None, Some(WprRotation::Halt), Some(WprRotation::Retire)] {
        let mut io = ScrubSim::initial_boot(rotation);
        let mut cold = ScrubSim::initial_boot(rotation);
        let control = Model::storage().run_initial_scrub(&mut io, &blob).unwrap();
        let mut slot = Model::storage();
        let reserved = slot
            .reserve_first_owner(&mut cold, &blob, InitialArena::ReserveCompute)
            .unwrap();
        assert_eq!(reserved.scrub, control.scrub);
        assert_eq!(reserved.vpr, control.vpr);
        assert_eq!(control.reserved.start, 0x1_fe70_0000);
        assert_eq!(reserved.reserved.start, 0x1_fe20_0000);
        assert_eq!(reserved.reserved.end, 0x1_fef0_0000);
        assert_eq!(control.reserved.end, reserved.reserved.end);
        assert_eq!(io.post_halt_reads, cold.post_halt_reads);
        assert_eq!(io.inner.scheduler, cold.inner.scheduler);
        assert_eq!(cold.inner.scheduler, 0);
        assert_eq!(io.scrub_notes, cold.scrub_notes);
        assert!(slot.run_initial_scrub(&mut cold, &blob).is_err());
        assert_eq!(cold.starts, 1);
    }
}

#[test]
fn initial_scrub_preserves_boot_positions_after_wpr_rotation() {
    let blob = ScrubSim::synthetic_scrubber();
    for rotation in [WprRotation::Halt, WprRotation::Retire] {
        let mut io = ScrubSim::initial_boot(Some(rotation));
        let mut slot = Model::storage();
        assert_eq!((io.inner.wpr, io.inner.vpr), (0, 3));
        let result = slot.run_initial_scrub(&mut io, &blob);
        assert!(result.is_ok(), "{rotation:?}: {result:?}");
        let report = result.unwrap().scrub;
        assert_eq!(report.fwsec_before, [0x1e00, 0x2060_01d3]);
        assert_eq!(report.fwsec_after, [0x1e00, 0x6860_01d3]);
        assert!(report.halted_cleanly && report.pmc_restored && !report.quarantined);
        assert!(!report.vpr_locked_after && !report.wpr2_active_after);
        assert_eq!(io.starts, 1);
        let expected = [
            1,
            0,
            0,
            0,
            0,
            0x10,
            0x10,
            0x3002,
            0x2a,
            0x1fff_fe04,
            5,
            0x4000_2121,
            0,
            0x1e00,
            0x2060_01d3,
            0x1e00,
            0x6860_01d3,
        ];
        for (index, word) in expected.into_iter().enumerate() {
            assert!(io.scrub_notes.contains(&(index as u32, word)), "{index:x}");
        }
        let (halt, retire) = match rotation {
            WprRotation::Halt => (0x6f, 0x0800_0000),
            WprRotation::Retire => (0x0800_0000, 0x6f),
        };
        let phases: Vec<_> = io
            .scrub_notes
            .iter()
            .copied()
            .filter(|(index, _)| (0xb0..=0xb4).contains(index))
            .collect();
        assert_eq!(
            phases,
            [
                (0xb0, halt),
                (0xb2, 0),
                (0xb1, retire),
                (0xb3, 0),
                (0xb4, 1)
            ]
        );
        let (a, b) = io.post_halt_reads.split_at(io.retired_at.unwrap());
        for (reads, first) in [(a, halt), (b, retire)] {
            for (reg, period, head) in [(WPR_INDEX, 16, first), (VPR_INDEX, 4, 3)] {
                let words: Vec<_> = reads
                    .iter()
                    .filter_map(|&(r, word)| (r == reg).then_some(word))
                    .collect();
                assert_eq!(words[0], head);
                assert_eq!(words[..period], words[period..2 * period]);
                for (i, &word) in words[..period].iter().enumerate() {
                    assert_eq!(word as usize % period, (head as usize + i) % period);
                }
            }
        }
        assert_eq!((io.inner.wpr, io.inner.vpr), (0, 3));
        assert!(io.post_halt_writes.is_empty());
        assert_eq!(io.retired_falcon_reads, 0);
        assert!(!io
            .scrub_notes
            .iter()
            .any(|&(n, _)| (0xc0..=0xd0).contains(&n)));
        assert!(slot.provider_retained());
        assert_eq!(io.inner.scheduler, 0);
    }
}

#[test]
fn initial_scrub_replays_cleared_vpr_and_requires_continuity() {
    // run-2lLfhAj2 observed the cleared pair at HALT only. Subsequent
    // observations are simulated inputs, including both directions of drift.
    let cleared = [0x00ff_0000, 1];
    let retained = [0x001d_3000, 0x01ef_f001];
    let blob = ScrubSim::synthetic_scrubber();
    for (bounds, accepted, parked) in [
        ([cleared; 3], true, false),
        ([retained; 3], true, false),
        ([cleared, retained, retained], false, true),
        ([retained, cleared, cleared], false, true),
        ([cleared, cleared, retained], false, false),
        ([retained, retained, cleared], false, false),
        ([[cleared[0], retained[1]]; 3], false, true),
        ([[retained[0], cleared[1]]; 3], false, true),
        ([[0x00fe_0000, 1]; 3], false, true),
        ([[0x00ff_0000, 0x11]; 3], false, true),
        ([[0xbad0_0000, 1]; 3], false, true),
    ] {
        let mut io = ScrubSim::initial_boot(Some(WprRotation::Halt));
        io.released_bounds = Some(bounds);
        let mut slot = Model::storage();
        let result = slot.run_initial_scrub(&mut io, &blob);
        assert_eq!(result.is_ok(), accepted, "{bounds:x?} {result:?}");
        assert_eq!(io.inner.scheduler, if parked { 127 } else { 0 });
        assert_eq!(io.starts, 1);
        assert_eq!(io.retired_falcon_reads, 0);
        assert!(io.post_halt_writes.is_empty());
        assert_eq!(io.scrub_notes.contains(&(0xb4, 1)), accepted);
        if bounds[0] != bounds[1] {
            assert!(io.scrub_notes.contains(&(0xc1, 8)));
            assert!(io.scrub_notes.contains(&(0x0c, 1)));
        }
        if accepted {
            assert_eq!(result.unwrap().vpr, [bounds[0][0], bounds[0][1], 0x2a]);
            for (index, word) in bounds[..2]
                .iter()
                .flat_map(|b| [b[0], b[1], 0x2a])
                .enumerate()
            {
                assert!(io.scrub_notes.contains(&(0xd1 + index as u32, word)));
            }
        }
    }
}

#[test]
fn initial_scrub_rotates_only_the_read_order_for_every_saved_head() {
    for saved in 0..6u8 {
        for start in 0..16u32 {
            for vpr in 0..4u8 {
                let mut io = ScrubSim::initial_boot(None);
                io.halted = true;
                io.inner.wpr = start;
                io.inner.vpr = u32::from(vpr);
                let positions = [saved, vpr];
                let (data, returned) = Cursors::after_scrub(&mut io, positions, 0).unwrap();
                assert_eq!(returned, positions);
                assert_eq!(io.inner.wpr, u32::from(saved));
                assert_eq!(io.inner.vpr, u32::from(vpr));
                let skip = (16 + u32::from(saved) - start) % 16;
                assert_eq!(io.post_halt_reads.len(), 48 + skip as usize + 12);
                assert!(io.inner.writes.is_empty() && io.post_halt_writes.is_empty());
                assert_eq!(data.wpr_permissions(), io.acr_wpr_attr);
                let snapshot = data.snapshot([0, 0]);
                assert_eq!(snapshot.wpr1, io.acr_wpr1);
                assert_eq!(snapshot.wpr2, io.wpr2);
                assert_eq!(snapshot.vpr_start_word, 0x001d_3000);
                assert_eq!(snapshot.vpr_end_word, 0x01ef_f001);
                assert_eq!(snapshot.vpr_info, io.vpr_info);
            }
        }
    }
}

fn check_scrub_refusal(io: &ScrubSim, rotation: WprRotation, fault: PostScrubFault) {
    use PostScrubFault::*;
    let phase = u32::from(rotation == WprRotation::Retire);
    let (reason, mask) = match fault {
        Ca8BadBefore => (1, 0),
        Ca8BadAfter => (3, 0),
        Ca8Drift => (4, 0),
        OwnerLost => (5, 0),
        Ca8NoBase => (6, 0),
        VprLocked => (7, 1 << 1),
        Wpr1Active => (7, (1 << 2) | (1 << 6)),
        Wpr2Active => (7, 1 << 3),
        Permission(..) => (7, 1 << 4),
        Wpr1Moved => (7, 1 << 6),
        VprMoved(i) => (7, 1 << (7 + i)),
        Ca8Moved => (7, 1 << 9),
        _ => (2, 0),
    };
    let rc = match fault {
        Ca8BadBefore | Ca8BadAfter | Pri(_) => -5i32,
        _ => -116,
    };
    let mut expected = std::vec![(0xc0, phase), (0xc1, reason), (0xc2, rc as u32)];
    let (size, base) = match fault {
        Ca8NoBase => (0, u32::MAX),
        Ca8Moved => (0x1e00, 0x6860_01d2),
        _ => (0x1e00, 0x6860_01d3),
    };
    if reason >= 2 {
        expected.extend([(0xc3, size), (0xc4, base)]);
    }
    if reason >= 4 {
        let last = if fault == Ca8Drift { 0x2860_01d3 } else { base };
        expected.extend([(0xc5, size), (0xc6, last)]);
    }
    if reason >= 3 {
        let mut words = [
            io.acr_wpr_attr[0],
            io.acr_wpr_attr[1],
            io.acr_wpr1[0],
            3,
            0x1fff_fe04,
            5,
            0x001d_3000,
            0x01ef_f001,
            0x2a,
        ];
        match fault {
            Wpr2Active => words[4] = 4,
            VprMoved(i) => words[6 + i as usize] ^= 0x10,
            VprLocked => words[8] = 0x3a,
            _ => {}
        }
        expected.extend((0xc7..).zip(words));
    }
    if mask != 0 {
        expected.push((0xd0, mask));
    }
    let notes = &io.scrub_notes;
    let observed: Vec<_> = notes
        .iter()
        .copied()
        .filter(|(n, _)| (0xc0..=0xd0).contains(n))
        .collect();
    assert_eq!(observed, expected, "{rotation:?} {fault:?}");
    assert_eq!(notes.contains(&(0xb2 + phase, 0)), reason >= 3);
    if phase == 0 {
        assert!(notes.contains(&(1, (-5i32) as u32)) && notes.contains(&(2, 7)));
        assert!((4..=7).all(|n| notes.contains(&(n, u32::MAX))));
    } else {
        assert!(notes.contains(&(1, 0)) && notes.contains(&(2, 0)));
    }
}

#[test]
fn initial_scrub_rejects_unverified_cycles_without_retry() {
    use PostScrubFault::*;
    let blob = ScrubSim::synthetic_scrubber();
    for rotation in [WprRotation::Halt, WprRotation::Retire] {
        for fault in [
            VprDrift,
            WprFixed,
            WprSkip,
            WprRepeat,
            WprPrefix,
            VprRepeat,
            Pri(0xbad0_0007),
            Pri(u32::MAX),
            Permission(0, 0x10),
            Permission(1, 0x20),
            Permission(0, 0x100),
            Permission(1, 0x200),
            Ca8BadBefore,
            Ca8BadAfter,
            Ca8Drift,
            Ca8NoBase,
            Ca8Moved,
            VprLocked,
            VprMoved(0),
            VprMoved(1),
            Wpr1Active,
            Wpr1Moved,
            Wpr2Active,
            AfterRestore,
        ]
        .into_iter()
        .chain((rotation == WprRotation::Retire).then_some(OwnerLost))
        {
            let mut io = ScrubSim::initial_boot(Some(rotation));
            io.fault = Some(fault);
            let mut slot = Model::storage();
            let result = slot.run_initial_scrub(&mut io, &blob);
            assert!(result.is_err(), "{rotation:?} {fault:?}: {result:?}");
            assert!(io.halted);
            assert_eq!(io.scrub_pmc, PMC_OFF);
            assert_eq!(io.retired_falcon_reads, 0, "{rotation:?} {fault:?}");
            assert!(
                !io.scrub_notes.contains(&(0xb4, 1)),
                "{rotation:?} {fault:?}"
            );
            if fault == AfterRestore {
                assert_eq!(result, Err(-95));
                assert_eq!(io.inner.scheduler, 0);
                assert!(io.scrub_notes.contains(&(0xb3, 0)));
                assert!(!io
                    .scrub_notes
                    .iter()
                    .any(|&(n, _)| (0xc0..=0xd0).contains(&n)));
            } else {
                assert_eq!(result, Err(-116));
                assert_eq!(io.inner.scheduler, 127);
                assert!(!slot.provider_retained());
                assert!(io.scrub_notes.contains(&(0x0c, 1)));
                check_scrub_refusal(&io, rotation, fault);
                if rotation == WprRotation::Halt {
                    assert!(!io.scrub_notes.iter().any(|&(n, _)| n == 0xb1));
                    assert_eq!(io.retired_at, Some(io.post_halt_reads.len()));
                }
            }
            let writes = io.inner.writes.len();
            let reads = io.post_halt_reads.len();
            assert_eq!(slot.run_initial_scrub(&mut io, &blob), Err(-16));
            assert_eq!(io.post_halt_reads.len(), reads);
            assert_eq!(io.inner.writes.len(), writes);
            assert_eq!(io.starts, 1);
            assert!(io.post_halt_writes.is_empty());
        }
    }
}

#[test]
fn initial_scrub_requires_cold_protection_and_both_release_masks() {
    let blob = ScrubSim::synthetic_scrubber();
    for case in 0..=7 {
        let mut io = ScrubSim::initial_boot(None);
        let mut slot = Model::storage();
        match case {
            0 => io.vpr_info &= !16,
            1 => io.wpr2[0] += 0x1000,
            2 => io.acr_wpr_attr[0] |= 0x10,
            3 => io.acr_wpr_attr[1] |= 0x20,
            4 => io.acr_wpr_attr[0] |= 0x100,
            5 => io.acr_wpr_attr[1] |= 0x200,
            6 => io.release_wpr2 = false,
            _ => {}
        }
        let result = slot.run_initial_scrub(&mut io, &blob);
        assert_eq!(result.is_ok(), case == 7, "case {case}: {result:?}");
        if case < 4 {
            assert!(io.inner.writes.is_empty());
        }
        if case == 7 {
            assert!(slot.provider_retained());
            assert_eq!(io.inner.scheduler, 0);
            assert!(slot.run_initial_scrub(&mut io, &blob).is_err());
        }
    }
}

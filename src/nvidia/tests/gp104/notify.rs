//! Execute the kernel path with the actual DMA adapter ABI and a fake
//! subdevice. No CPU store of 1 is allowed to satisfy a notification.
use super::*;
use crate::gp104_residency::channel::{
    instance::{Connection, Instance},
    notify::{ContextOwner, Fault, Request, Slot, Timing},
};
use nv_rs_core::gpu::display::core_987d::Completion;
use nv_rs_core::gpu::display::evo_context::{Object, Record};

const TABLE: u64 = 0x30000000;
const QUEUE: u64 = 0x12345000;
const REPLY: u64 = 0x45678000;

#[derive(Default)]
struct Memory {
    base: u32,
    words: [u32; 18],
    table: std::collections::BTreeMap<u64, u32>,
    status: u32,
    reads: usize,
    ticks: u64,
    request: Option<Request>,
    retired: bool,
    slot: Option<Slot>,
    record: Option<Record>,
    mode: &'static str,
}

thread_local! { static MEM: RefCell<Memory> = RefCell::default(); }

#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_dma_write_word(
    _: *mut c_void,
    _: *const c_void,
    m: *const [u64; 3],
    offset: u64,
    value: u32,
) -> i32 {
    let addr = unsafe { (*m)[1] };
    MEM.with_borrow_mut(|mem| {
        if addr == TABLE {
            assert!(offset < 0x8000);
            log("table", offset as u32, value);
            if mem.mode == "taken" && offset == 0x1020 {
                mem.table.insert(744, 0x211);
                mem.table.insert(748, 0x20404d);
            }
            if mem.mode == "partial" && offset == 748 && value != 0 {
                return -5;
            }
            if !(mem.mode == "uncleared" && offset == 744 && value == 0) {
                mem.table.insert(offset, value);
            }
        } else if addr == QUEUE {
            if mem.mode == "word" && offset == 40 {
                return -5;
            }
            mem.words[offset as usize / 4] = value;
            log("word", offset as u32, value);
        } else {
            assert_eq!((addr, offset, value), (REPLY, 0, 0));
            if mem.mode != "stale" {
                mem.status = value;
            }
            log("clear", 0, value);
        }
        0
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_dma_read_word(
    _: *mut c_void,
    _: *const c_void,
    m: *const [u64; 3],
    offset: u64,
    out: *mut u32,
) -> i32 {
    if unsafe { (*m)[1] } == TABLE {
        let v = MEM.with_borrow(|m| *m.table.get(&offset).unwrap_or(&0));
        log("table_read", offset as u32, v);
        unsafe { *out = v };
        return 0;
    }
    assert_eq!((unsafe { (*m)[1] }, offset), (REPLY, 0));
    MEM.with_borrow_mut(|mem| {
        mem.reads += 1;
        if mem.reads > 1 {
            match mem.mode {
                "lost" | "busy_get" | "backwards" => {}
                "late_reply" if mem.reads < 4 => {}
                "bad" => mem.status = u32::MAX,
                "fault" => return -5,
                _ => mem.status = 0x81,
            }
        }
        unsafe { *out = mem.status };
        log("response", 0, mem.status);
        0
    })
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_dma_sync_cpu(
    _: *mut c_void,
    _: *const c_void,
    _: *const c_void,
    offset: u64,
    size: u64,
) -> i32 {
    if size == 0x8000 {
        assert_eq!(offset, 0);
        return step("table_rmb");
    }
    assert_eq!((offset, size), (0, 4));
    log("acquire", 0, 0);
    step("acquire")
}

unsafe impl ContextOwner for Owner<'_> {
    unsafe fn install(
        &mut self,
        _: &crate::gpu::GpuLease,
        _: &mut crate::gpu::GpuRegisters,
        _: u32,
    ) -> Result<Connection, Failure> {
        Ok(Connection::Fixture)
    }
    fn plan_reply(&self, _: Request) -> Result<Object, NvStatus> {
        Ok(MEM.with_borrow(|m| Object {
            name: m.base + 1,
            unit: 0x102,
            kind: 1,
            tag: 0,
            flag_120: false,
            flag_124: false,
        }))
    }
    fn slot(&mut self, _: &mut crate::gpu::GpuRegisters, index: usize) -> Result<Slot, NvStatus> {
        Ok(MEM.with_borrow(|m| {
            if m.base == 0x210 {
                assert_eq!(index, 93);
            }
            m.slot.unwrap_or(Slot::EMPTY)
        }))
    }
    fn descriptor(
        &mut self,
        _: &mut crate::gpu::GpuRegisters,
        offset: u32,
    ) -> Result<[u32; 6], NvStatus> {
        assert_eq!(offset, 0x1020);
        Ok(MEM.with_borrow(|m| {
            let mut words = m.record.unwrap().words;
            assert_eq!(words, [0x4a, 0x456780, 0x45678f, 0, 0, 0]);
            if m.mode == "wrong_page" {
                words[1] ^= 16;
            }
            words
        }))
    }
    fn bind_reply(
        &mut self,
        _: &mut crate::gpu::GpuRegisters,
        req: Request,
        record: &Record,
    ) -> Result<(), NvStatus> {
        assert_eq!(
            (req.queue, req.response, req.id, req.client.get()),
            (QUEUE, REPLY, self.id.get(), 77)
        );
        MEM.with_borrow_mut(|m| {
            assert!(m.request.replace(req).is_none());
            assert_eq!(
                req.context(m.base.try_into().unwrap(), true),
                [0, 0x20100000, m.base, 0, 0, 0, 4095, 0]
            );
            assert_eq!(
                req.context((m.base + 2).try_into().unwrap(), false),
                [0, 0x20000000, m.base + 2, 0, 0, 0, 4095, 0]
            );
            log("bind", m.base + 1, m.base + 4);
            self.check("bind")?;
            assert_eq!(record.entry, [m.base + 1, 0x20404d]);
            m.record = Some(*record);
            let mut slot = Slot {
                owner: Some((req, m.base + 1)),
                words: record.entry,
            };
            match m.mode {
                "other" => slot.owner = None,
                "wrong_slot" => slot.words[1] ^= 1,
                "rejected" => {
                    slot.words = [0; 2];
                    m.slot = Some(slot);
                    return Err(NvStatus::STATE_IN_USE);
                }
                _ => {}
            }
            m.slot = Some(slot);
            Ok(())
        })
    }
    fn retire(&mut self, _: &mut crate::gpu::GpuRegisters, req: Request) -> Result<(), NvStatus> {
        self.check("retire")?;
        assert_eq!(self.control.slots.get(), 0xfffe);
        MEM.with_borrow_mut(|m| {
            assert_eq!(m.request, Some(req));
            assert!(!m.retired);
            m.retired = true;
            match m.mode {
                "missed_clear" => m.slot.as_mut().unwrap().owner = None,
                "rejected" => {}
                _ => m.slot = None,
            }
        });
        log("retire", 0, 0);
        Ok(())
    }
}

impl Timing for Owner<'_> {
    fn clock_profile(&self) -> u32 {
        0
    }
    fn time_usec(&mut self) -> Result<u64, NvStatus> {
        Ok(MEM.with_borrow_mut(|m| {
            m.ticks += 1;
            if m.mode == "backwards" {
                100 - m.ticks
            } else {
                m.ticks * 3_000_001
            }
        }))
    }
}

fn pair(g: &LockedGpuRegisters, key: CaptureId, addr: u64) -> (Page, Page) {
    configure(QUEUE, "");
    let page = unsafe { Page::allocate(&g.gpu, key) }.unwrap();
    DMA.with_borrow_mut(|m| m.addr = addr);
    let response = unsafe { Page::allocate(&g.gpu, key) }.unwrap();
    (page, response)
}

fn check(base: u32, mode: &'static str, fault: &'static str) -> [u32; 18] {
    let (mut g, id) = setup();
    let control = Control::default();
    control.expire.set(mode == "delayed_irq");
    fixture(
        &mut g,
        &control,
        if mode == "close" { 2 } else { 0 },
        0x7000f,
    );
    if mode == "lost" {
        g.io.registers.insert(0x640004, 56);
    }
    let mut session = capture(&mut g, &id, &control, fault);
    let mut table = Owner {
        id: &id,
        control: &control,
        cases: [0; 7],
        fault,
    };
    let (mut page, mut response) = pair(&g, id.get(), REPLY);
    MEM.set(Memory {
        base,
        status: 1,
        mode,
        ..Memory::default()
    });
    TRACE.set(Some(Vec::new()));
    let rc = unsafe { session.check_core_reply(&mut g, &mut page, &mut response, &mut table, 1) };
    let trace = TRACE.take().unwrap();
    let memory = MEM.take();
    let puts = trace
        .iter()
        .filter(|e| e.0 == "w" && e.1 == 0x640000)
        .map(|e| e.2)
        .collect::<Vec<_>>();
    assert_eq!(page.release(), Err(-16));
    assert_eq!(response.release(), Err(-16));
    assert!(g.slot.occupied().is_none());
    if matches!(mode, "missed_clear" | "rejected") {
        assert_eq!(rc.unwrap_err(), Failure::Readback);
        assert!(memory.retired && memory.slot.is_some());
        if mode == "rejected" {
            assert_eq!(puts, vec![0]);
        }
        assert!(g.slot.display_return_pending());
        assert_eq!(unsafe { session.resume(&mut g) }, Err(Failure::Interrupted));
    } else if fault == "retire" || mode == "close" {
        assert!(rc.is_err());
        assert!(!memory.retired);
        assert!(g.slot.display_return_pending());
        assert_eq!(unsafe { session.resume(&mut g) }, Err(Failure::Interrupted));
    } else {
        let report = rc.unwrap();
        assert!(memory.retired);
        match (mode, fault) {
            (_, "bind") => assert_eq!(
                report.notification,
                Err(Fault::Owner(NvStatus::STATE_IN_USE))
            ),
            ("stale" | "bad" | "wrong_page" | "wrong_slot" | "other", _) => {
                assert_eq!(report.notification, Err(Fault::Invalid))
            }
            ("word" | "fault", _) => assert_eq!(report.notification, Err(Fault::Dma(-5))),
            ("lost", _) => assert_eq!(report.notification, Ok(Completion::Lost)),
            ("busy_get", _) => assert_eq!(report.notification, Ok(Completion::Exhausted)),
            ("backwards", _) => assert_eq!(report.notification, Ok(Completion::ClockReversed)),
            _ => assert_eq!(report.notification, Ok(Completion::Observed)),
        }
        match (mode, fault) {
            ("delayed_irq", _) => {
                assert_eq!(report.restoration, Ok(Outcome::Waiting));
                assert!(g.slot.display_return_pending());
                assert_eq!(unsafe { session.resume(&mut g) }, Ok(Outcome::Returned));
            }
            (_, "panel") => {
                assert!(report.restoration.is_err());
                assert!(g.slot.display_return_pending());
                assert_eq!(unsafe { session.resume(&mut g) }, Err(Failure::Interrupted));
            }
            _ => {
                assert_eq!(report.restoration, Ok(Outcome::Returned));
                assert!(!g.slot.display_return_pending());
            }
        }
        let expected = if fault == "bind"
            || matches!(
                mode,
                "stale" | "word" | "wrong_page" | "wrong_slot" | "other"
            ) {
            vec![0]
        } else if report.notification == Ok(Completion::Observed) {
            vec![0, 56, 72]
        } else {
            vec![0, 56]
        };
        assert_eq!(puts, expected);
        if puts.len() > 1 {
            let clear = trace.iter().position(|v| v.0 == "clear").unwrap();
            let post = trace
                .iter()
                .position(|v| *v == ("w", 0x640000, 56))
                .unwrap();
            assert!(clear < post);
            assert!(trace[clear..post].contains(&("response", 0, 0)));
        }
        if fault != "panel" {
            assert_eq!(g.io.registers[&0x619e0c] & 0xffff, 0x102);
        }
    }
    assert!(
        unsafe { session.check_core_reply(&mut g, &mut page, &mut response, &mut table, 1) }
            .is_err()
    );
    // Simulate independent drain after terminal failures for fixture teardown.
    unsafe {
        page.drained(&g.gpu, id.get()).unwrap();
        response.drained(&g.gpu, id.get()).unwrap();
    }
    memory.words
}

#[test]
fn kernel_transport_distinguishes_reply_from_recovery() {
    for mode in [
        "now",
        "late_reply",
        "lost",
        "busy_get",
        "backwards",
        "fault",
        "word",
        "bad",
        "stale",
        "close",
        "delayed_irq",
        "wrong_page",
        "wrong_slot",
        "other",
        "missed_clear",
        "rejected",
    ] {
        check(0x210, mode, "");
    }
    for fault in ["bind", "panel", "retire"] {
        check(0x210, "now", fault);
    }
}

#[test]
fn alias_is_rejected_before_switch_or_publication() {
    let (mut g, id) = setup();
    let control = Control::default();
    let mut session = capture(&mut g, &id, &control, "");
    let mut table = Owner {
        id: &id,
        control: &control,
        cases: [0; 7],
        fault: "",
    };
    let (mut page, mut reply) = pair(&g, id.get(), QUEUE);
    TRACE.set(Some(Vec::new()));
    assert_eq!(
        unsafe { session.check_core_reply(&mut g, &mut page, &mut reply, &mut table, 1) }
            .unwrap_err(),
        Failure::Foreign
    );
    assert!(TRACE.take().unwrap().is_empty());
    page.release().unwrap();
    reply.release().unwrap();
}

#[test]
#[ignore = "requires 580.178.04 modeset bind oracle"]
fn compare_580_core_construction_and_sync() {
    let rows = std::fs::read_to_string(std::env::var("NV_RS_GP104_BIND_ORACLE").unwrap()).unwrap();
    let mut count = 0;
    for line in rows.lines() {
        let mut fields = line.split_whitespace();
        assert_eq!(fields.next(), Some("BIND"));
        let base =
            u32::from_str_radix(fields.next().unwrap().strip_prefix("0x").unwrap(), 16).unwrap();
        let rejected = fields.next().unwrap() == "1";
        assert_eq!(base, [0x210, 0x6104, 0xff000001][count / 2]);
        assert_eq!(rejected, count % 2 == 1);
        let expected = fields
            .map(|s| u32::from_str_radix(s, 16).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            check(base, "now", if rejected { "bind" } else { "" }).as_slice(),
            expected
        );
        count += 1;
    }
    assert_eq!(count, 6);
    eprintln!("BIND_580=6/6");
}

#[test]
fn existing_slot_is_untouched_before_handoff() {
    let (mut g, id) = setup();
    let control = Control::default();
    let mut session = capture(&mut g, &id, &control, "");
    let mut table = Owner {
        id: &id,
        control: &control,
        cases: [0; 7],
        fault: "",
    };
    for hardware in [false, true] {
        let (mut page, mut reply) = pair(&g, id.get(), REPLY);
        let req = page.request(&reply, NonZeroU32::new(77).unwrap()).unwrap();
        let slot = if hardware {
            Slot {
                owner: None,
                words: [0x211, 0x20404d],
            }
        } else {
            Slot {
                owner: Some((req, 0x211)),
                words: [0; 2],
            }
        };
        MEM.set(Memory {
            base: 0x210,
            slot: Some(slot),
            ..Memory::default()
        });
        TRACE.set(Some(Vec::new()));
        assert_eq!(
            unsafe { session.check_core_reply(&mut g, &mut page, &mut reply, &mut table, 1) }
                .unwrap_err(),
            Failure::Foreign
        );
        assert!(TRACE.take().unwrap().is_empty());
        let m = MEM.take();
        assert_eq!(m.slot, Some(slot));
        assert!(m.request.is_none() && !m.retired);
        page.release().unwrap();
        reply.release().unwrap();
    }
}

#[test]
fn descriptor_never_truncates_a_bus_address_or_instance() {
    let object = Object {
        name: 0x211,
        unit: 0x102,
        kind: 1,
        tag: 0,
        flag_120: false,
        flag_124: false,
    };
    for unit in [0, 0xfe, 0x101, 0x7ff, 0x800, 0xffff_8102] {
        assert!(Object { unit, ..object }.record(77, 0, REPLY).is_none());
    }
    for bus in [0, 1, REPLY + 1, 0x1_0000_0000, u64::MAX] {
        assert!(object.record(77, 0, bus).is_none());
    }
    for kind in [0, 4, u8::MAX] {
        assert!(Object { kind, ..object }.record(77, 0, REPLY).is_none());
    }
    assert!(object.record(77, 32, REPLY).is_none());
    assert!(Object { name: 0, ..object }.record(77, 0, REPLY).is_none());
    assert_eq!(
        object.record(77, 0, 0xffff_f000).unwrap().words[2],
        0xff_ffff
    );
}

fn output(g: &mut LockedGpuRegisters, previous: u32) {
    g.io.registers.extend([
        (0x610010, previous),
        (0x660220, 0x901),
        (0x640220, 0x901),
        (0x61c804, 1),
    ]);
    for n in 0..7 {
        g.io.registers
            .insert(0x612308 + n * 128, if n == 3 { 0x732 } else { 0x800 });
    }
    g.io.scan_step = 3;
}

fn instance(page: &Page, reply: &Page, base: u64, mode: u32) -> Result<Instance, i32> {
    let object = Object {
        name: 0x211,
        unit: 0x102,
        kind: 1,
        tag: 0,
        flag_120: false,
        flag_124: false,
    };
    DMA.with_borrow_mut(|m| m.addr = base);
    unsafe {
        Instance::allocate(
            page,
            reply,
            NonZeroU32::new(77).unwrap(),
            object,
            mode << 14,
        )
    }
}

#[test]
fn placement_rejects_video_aliases_and_uncertain_mmio() {
    let (mut g, id) = setup();
    let (mut page, mut reply) = pair(&g, id.get(), REPLY);
    for mode in [0, 3] {
        assert_eq!(instance(&page, &reply, TABLE, mode).err(), Some(-95));
    }
    for base in [0, QUEUE & !65535, REPLY & !65535, TABLE + 4096, 0xffff0000] {
        assert!(instance(&page, &reply, base, 1).is_err());
    }
    for n in 0..16 {
        for mode in [1, 2] {
            let base = TABLE + (n << 16);
            let mut table = instance(&page, &reply, base, mode).unwrap();
            let previous = 1 + mode * 64;
            output(&mut g, previous);
            assert!(unsafe { table.install(&g.gpu, &mut g.io, 1) }.is_err());
            assert_eq!(g.io.registers[&0x610010], previous);
            unsafe { table.install(&g.gpu, &mut g.io, previous) }.unwrap();
            assert_eq!(
                g.io.registers[&0x610010],
                ((base >> 8) as u32) | (12 - mode)
            );
            assert_eq!(table.release(), Err(-16));
            assert_eq!(unsafe { table.drained(&mut g, id.get()) }, Err(-16));
            output(&mut g, previous);
            unsafe { table.drained(&mut g, id.get()) }.unwrap();
        }
    }
    let mut table = instance(&page, &reply, TABLE, 2).unwrap();
    output(&mut g, 1);
    g.io.drop_base_write = true;
    assert_eq!(
        unsafe { table.install(&g.gpu, &mut g.io, 1) },
        Err(Failure::Readback)
    );
    assert_eq!(table.release(), Err(-16));
    assert!(unsafe { table.install(&g.gpu, &mut g.io, 1) }.is_err());
    unsafe { table.drained(&mut g, id.get()) }.unwrap();
    page.release().unwrap();
    reply.release().unwrap();
}

#[test]
fn linux_table_and_late_irq_require_real_return_evidence() {
    for mode in [
        "now",
        "lost",
        "partial",
        "uncleared",
        "wrong_base",
        "frozen",
        "power",
        "other_pad",
        "route",
        "invalid",
    ] {
        let (mut g, id) = setup();
        let control = Control::default();
        control.expire.set(true);
        if mode == "lost" {
            g.io.registers.insert(0x640004, 56);
        }
        fixture(&mut g, &control, 0, 0x7000f);
        let mut session = capture(&mut g, &id, &control, "");
        let (mut page, mut reply) = pair(&g, id.get(), REPLY);
        let mut table = instance(&page, &reply, TABLE, 2).unwrap();
        MEM.set(Memory {
            mode,
            status: 1,
            ..Memory::default()
        });
        output(&mut g, 1);
        TRACE.set(Some(Vec::new()));
        let rc = unsafe { session.check_core_reply(&mut g, &mut page, &mut reply, &mut table, 1) };
        let trace = TRACE.take().unwrap();
        assert_eq!(table.release(), Err(-16));
        assert_eq!(page.release(), Err(-16));
        assert_eq!(reply.release(), Err(-16));
        assert!(g.slot.display_return_pending());
        let index = |op| trace.iter().position(|v| *v == op).unwrap();
        let desc = index(("table", 0x1020, 0x4a));
        let slot = index(("table", 744, 0x211));
        assert!(index(("w", 0x610010, 0x30000a)) < desc && desc < slot);
        assert!(trace[desc..slot].contains(&("table_wmb", 0, 0)));
        assert!(trace[desc..slot].contains(&("table_read", 0x1024, 0x456780)));
        if mode == "uncleared" {
            assert!(rc.is_err());
            assert_eq!(unsafe { session.resume(&mut g) }, Err(Failure::Interrupted));
            assert_eq!(unsafe { table.drained(&mut g, id.get()) }, Err(-116));
            continue;
        }
        let r = rc.unwrap();
        assert_eq!(r.restoration, Ok(Outcome::Waiting));
        if mode == "partial" {
            assert!(r.notification.is_err());
            assert!(!trace.contains(&("w", 0x640000, 56)));
        } else {
            assert_eq!(
                r.notification,
                Ok(if mode == "lost" {
                    Completion::Lost
                } else {
                    Completion::Observed
                })
            );
            let put = index(("w", 0x640000, 56));
            assert!(slot < put && put < index(("table", 744, 0)));
            assert!(trace[slot..put].contains(&("table_read", 748, 0x20404d)));
        }
        MEM.with_borrow(|m| assert_eq!((m.table[&744], m.table[&748]), (0, 0)));
        // A separate actor simulates platform restoration between IRQs.
        // No driver write or fake service success can produce this state.
        if mode != "wrong_base" {
            output(&mut g, 1);
        }
        match mode {
            "frozen" => g.io.scan_step = 0,
            "power" => {
                g.io.registers.insert(0x61c804, 0);
            }
            "other_pad" => {
                g.io.registers.insert(0x612308, 0x732);
            }
            "route" => {
                g.io.registers.insert(0x640220, 0);
            }
            "invalid" => {
                g.io.registers.insert(0x616340, u32::MAX);
            }
            _ => {}
        }
        let result = unsafe { session.resume(&mut g) };
        if matches!(mode, "now" | "lost" | "partial") {
            assert_eq!(result, Ok(Outcome::Returned));
            assert!(!g.slot.display_return_pending());
            unsafe {
                table.drained(&mut g, id.get()).unwrap();
                page.drained(&g.gpu, id.get()).unwrap();
                reply.drained(&g.gpu, id.get()).unwrap();
            }
        } else {
            assert!(result.is_err(), "{mode}");
            output(&mut g, 1); // later healthy reads cannot undo interruption
            assert!(g.slot.display_return_pending());
            assert_eq!(unsafe { session.resume(&mut g) }, Err(Failure::Interrupted));
            assert_eq!(unsafe { table.drained(&mut g, id.get()) }, Err(-16));
        }
    }
}

#[test]
fn failed_install_and_foreign_entry_never_reach_the_doorbell() {
    for mode in ["taken", "posted", "stale"] {
        let (mut g, id) = setup();
        let control = Control::default();
        fixture(&mut g, &control, 0, 0x7000f);
        let mut session = capture(&mut g, &id, &control, "");
        let (mut page, mut reply) = pair(&g, id.get(), REPLY);
        let mut table = instance(&page, &reply, TABLE, 1).unwrap();
        MEM.set(Memory {
            mode,
            ..Memory::default()
        });
        output(&mut g, if mode == "stale" { 0x91 } else { 1 });
        g.io.drop_base_write = mode == "posted";
        TRACE.set(Some(Vec::new()));
        let rc = unsafe { session.check_core_reply(&mut g, &mut page, &mut reply, &mut table, 1) };
        let trace = TRACE.take().unwrap();
        assert!(rc.is_err() && g.slot.display_return_pending());
        assert_eq!(unsafe { session.resume(&mut g) }, Err(Failure::Interrupted));
        assert!(!trace.contains(&("w", 0x640000, 56)));
        assert!(!trace
            .iter()
            .any(|e| e.0 == "table" && matches!(e.1, 744 | 748)));
        if mode == "taken" {
            MEM.with_borrow(|m| assert_eq!((m.table[&744], m.table[&748]), (0x211, 0x20404d)));
            assert_eq!(page.release(), Err(-16));
            assert_eq!(reply.release(), Err(-16));
        } else {
            assert!(trace.iter().all(|e| e.0 != "event"));
            page.release().unwrap();
            reply.release().unwrap();
        }
        if mode == "stale" {
            assert!(!trace.iter().any(|e| e.0 == "w"));
            table.release().unwrap();
        } else {
            assert_eq!(table.release(), Err(-16));
        }
    }
}

#[path = "video.rs"]
mod video;

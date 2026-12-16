//! Execute the kernel path with the actual DMA adapter ABI and a fake
//! subdevice. No CPU store of 1 is allowed to satisfy a notification.
use super::*;
use crate::gp104_residency::channel::notify::{ContextOwner, Fault, Request};
use nv_rs_core::gpu::display::core_987d::Completion;

const QUEUE: u64 = 0x12345000;
const REPLY: u64 = 0x45678000;

#[derive(Default)]
struct Memory {
    base: u32,
    words: [u32; 18],
    status: u32,
    reads: usize,
    ticks: u64,
    request: Option<Request>,
    retired: bool,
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
        if addr == QUEUE {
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
    assert_eq!((offset, size), (0, 4));
    log("acquire", 0, 0);
    step("acquire")
}

unsafe impl ContextOwner for Owner<'_> {
    fn bind_reply(&mut self, req: Request) -> Result<NonZeroU32, NvStatus> {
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
            Ok((m.base + 1).try_into().unwrap())
        })
    }
    fn retire(&mut self, req: Request) -> Result<(), NvStatus> {
        self.check("retire")?;
        assert_eq!(self.control.slots.get(), 0xfffe);
        MEM.with_borrow_mut(|m| {
            assert_eq!(m.request, Some(req));
            assert!(!m.retired);
            m.retired = true;
        });
        log("retire", 0, 0);
        Ok(())
    }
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
    let (mut page, mut response) = pair(&g, id.get(), REPLY);
    MEM.set(Memory {
        base,
        status: 1,
        mode,
        ..Memory::default()
    });
    TRACE.set(Some(Vec::new()));
    let rc = unsafe { session.check_core_reply(&mut g, &mut page, &mut response) };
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
    if fault == "retire" || mode == "close" {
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
            ("stale" | "bad", _) => assert_eq!(report.notification, Err(Fault::Invalid)),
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
        let expected = if fault == "bind" || matches!(mode, "stale" | "word") {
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
    assert!(unsafe { session.check_core_reply(&mut g, &mut page, &mut response) }.is_err());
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
    let (mut page, mut reply) = pair(&g, id.get(), QUEUE);
    TRACE.set(Some(Vec::new()));
    assert_eq!(
        unsafe { session.check_core_reply(&mut g, &mut page, &mut reply) }.unwrap_err(),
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

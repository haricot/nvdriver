//! No device access. Native region descriptors and target words from
//! emulate_core_reservation.py, GP104 VGA workspace and 1 MiB ROM guard.
use super::*;
use crate::{
    gp104_residency::{
        channel::instance::video::{
            scanout::{Boot, LinuxScreen},
            Plan,
        },
        console::interrupt::{ReturnIrq, Route, Source},
    },
    irq::{HANDLED, NONE, WAKE_THREAD},
};
use nv_rs_core::{
    gpu::registers::RegisterIo,
    mmu::{
        gp106::{DisplayReservation, HeapSizes, Inputs},
        gp10x_reservations::Evidence,
        placement::{Region, RegionTable},
        vram::Range,
    },
};
const TOP: u64 = 8 << 30;
const BASE: u64 = 0x1ffee0000;
const END: u64 = TOP - (1 << 20);
const SCREEN: Range = Range {
    start: 0,
    end: 0x7f0000,
};

const WORKSPACE: Range = Range {
    start: 0x20e0000,
    end: 0x2100000,
};

fn plan<'a>(regions: &'a mut RegionTable, scratch: &'a mut RegionTable) -> Plan<'a> {
    let f = posted_gp104(&mut loader());
    let mut snapshot = f.snapshot;
    snapshot.inventory.display = Some(&[SCREEN, WORKSPACE]);
    let inputs = Inputs {
        framebuffer_range: 0x208,
        ltc_count: 8,
        ltc_geometry: 0x401c0002,
        hidden_bytes: 0,
        workaround: false,
        display: Some(DisplayReservation {
            instance_bytes: 0x8000,
            heads: 4,
        }),
        memory_extra: None,
        heap: HeapSizes {
            attribute: 0,
            runlists: 0,
            userd: 0,
            context: 0,
            fault: 0,
        },
    };
    Plan {
        owner: f.owner,
        snapshot,
        protections: f.protections,
        request: f.request,
        inputs,
        flags: 0x30033030,
        regions,
        scratch,
    }
}

fn screen_setup() -> (LockedGpuRegisters, Cell<CaptureId>) {
    let (mut g, id) = setup();
    g.io.registers.extend([(0x619f00, 9), (0x619f04, 0x20e09)]);
    (g, id)
}

fn initial(end: u64) -> RegionTable {
    let low = Region {
        limit: WORKSPACE.end - 1,
        reserved_bytes: 1 << 20,
        performance: 1,
        compressed: true,
        iso: true,
        protected: true,
        ..Region::default()
    };
    let free = Region {
        base: WORKSPACE.end,
        limit: end - 1,
        performance: 8,
        compressed: true,
        iso: true,
        ..Region::default()
    };
    let guard = Region {
        base: end,
        limit: TOP - 1,
        reserved_bytes: TOP - end,
        reserved: true,
        protected: true,
        internal_heap: false,
        ..Region::default()
    };
    let rows = [low, free, guard];
    RegionTable::from_regions(&rows[..if end == TOP { 2 } else { 3 }]).unwrap()
}

fn object() -> Object {
    Object {
        name: 0x211,
        unit: 0x102,
        kind: 1,
        tag: 0,
        flag_120: false,
        flag_124: false,
    }
}

#[test]
fn failed_grants_never_commit_a_partial_plan() {
    for case in [
        "engine",
        "detached",
        "guard",
        "inventory",
        "short",
        "workspace",
        "target",
        "wrong_base",
        "screen",
        "other",
        "vpr",
        "wpr",
        "capture",
        "capacity",
        "heads",
        "system",
        "full",
        "gap",
        "overlap",
        "internal",
    ] {
        let (mut g, id) = screen_setup();
        let control = Control::default();
        let session = capture(&mut g, &id, &control, "");
        let (mut page, mut reply) = pair(&g, id.get(), REPLY);
        let mut map = initial(if case == "guard" { TOP } else { END });
        let mut backup = RegionTable::new();
        let mut input = plan(&mut map, &mut backup);
        match case {
            "engine" => input.owner.prior_engines_quiesced = Evidence::Unknown,
            "detached" => input.owner.display_detached = Evidence::Refused,
            "inventory" => input.snapshot.inventory.firmware = None,
            "short" => {
                input.snapshot.inventory.display = Some(&[
                    Range {
                        start: 0,
                        end: 0x7e9000,
                    },
                    WORKSPACE,
                ])
            }
            "workspace" => input.snapshot.inventory.display = Some(&[SCREEN]),
            "target" => {
                g.io.registers.insert(0x619f04, 0x20e0a);
            }
            "wrong_base" => {
                g.io.registers.insert(0x619f00, 0x109);
            }
            "screen" => input.snapshot.inventory.display = Some(&[]),
            "other" => {
                input.snapshot.inventory.other = Some(&[Range {
                    start: BASE - 1,
                    end: BASE,
                }])
            }
            "vpr" => input.protections.vpr = None,
            "wpr" => {
                input.protections.additional_wpr = Some(&[Range {
                    start: BASE,
                    end: END,
                }])
            }
            "capture" => input.snapshot.id.generation = 2.try_into().unwrap(),
            "capacity" => input.inputs.framebuffer_range = 0x204,
            "heads" => input.inputs.display.as_mut().unwrap().heads = 3,
            "system" => input.flags |= 1 << 14,
            "full" => {
                let rows = input.regions.regions();
                let mut split = vec![rows[0], rows[1]];
                for i in 0..14 {
                    let base = END + (i << 16);
                    let limit = if i == 13 { TOP - 1 } else { base + 65535 };
                    split.push(Region {
                        base,
                        limit,
                        reserved_bytes: limit + 1 - base,
                        ..rows[2]
                    });
                }
                *input.regions = RegionTable::from_regions(&split).unwrap();
            }
            "gap" | "overlap" | "internal" => {
                let mut rows = input.regions.regions().to_vec();
                match case {
                    "gap" => rows[1].base += 1,
                    "overlap" => rows[1].base -= 1,
                    _ => rows[1].internal_heap = true,
                }
                *input.regions = RegionTable::from_regions(&rows).unwrap();
            }
            _ => {}
        }
        let before = *input.regions;
        assert!(
            unsafe { session.reserve_video(&mut g, &page, &reply, object(), input) }.is_err(),
            "{case}"
        );
        assert_eq!(map, before);
        assert!(g.slot.occupied().is_none());
        assert_eq!(g.io.word_at(BASE), None);
        page.release().unwrap();
        reply.release().unwrap();
    }
}

struct Line<'a>(&'a RefCell<LockedGpuRegisters>);
unsafe impl Source for Line<'_> {
    fn locked<T>(
        &self,
        _: &crate::gpu::GpuLease,
        f: impl FnOnce(&mut LockedGpuRegisters) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        f(&mut self.0.borrow_mut())
    }
}

fn route(id: CaptureId) -> Route {
    Route {
        id,
        owned: 1 << 26,
        allowed: 1 << 26,
        rail_gated: false,
    }
}

#[test]
fn disp_owned_mask_does_not_consume_or_enable_other_engines() {
    const BIT: u32 = 1 << 26;
    let (mut g, id) = screen_setup();
    let key = id.get();
    let good = route(key);
    for invalid in [
        Route {
            owned: u32::MAX,
            ..good
        },
        Route { owned: 0, ..good },
        Route {
            allowed: !BIT,
            ..good
        },
        Route {
            rail_gated: true,
            ..good
        },
    ] {
        TRACE.set(Some(Vec::new()));
        assert!(unsafe { invalid.program(&mut g.io, key, false, false) }.is_err());
        assert!(TRACE.take().unwrap().is_empty());
    }
    for (enabled, pending) in [(1, 0), (BIT, 0), (0, BIT), (0, u32::MAX)] {
        g.io.registers.extend([(0x140, enabled), (0x100, pending)]);
        TRACE.set(Some(Vec::new()));
        assert!(unsafe { good.program(&mut g.io, key, false, false) }.is_err());
        assert!(!TRACE.take().unwrap().iter().any(|e| e.0 == "w"));
    }
    for allowed in [BIT, BIT | 1, u32::MAX] {
        let r = Route { allowed, ..good };
        g.io.registers.extend([(0x140, 0), (0x100, 0)]);
        TRACE.set(Some(Vec::new()));
        unsafe {
            r.program(&mut g.io, key, false, false).unwrap();
        }
        assert_eq!(
            TRACE.take().unwrap(),
            [
                ("r", 0x140, 0),
                ("r", 0x100, 0),
                ("w", 0x180, 0),
                ("w", 0x160, BIT),
                ("r", 0x140, BIT)
            ]
        );
        g.io.registers.insert(0x140, BIT | 1);
        TRACE.set(Some(Vec::new()));
        assert!(unsafe { r.program(&mut g.io, key, true, true) }.is_err());
        assert_eq!(
            TRACE.take().unwrap(),
            [("w", 0x180, BIT), ("w", 0x160, 0), ("r", 0x140, 1)]
        );
        assert_eq!(g.io.registers[&0x140], 1);
    }
}

#[test]
fn video_instance_and_linux_msi_return_are_one_transaction() {
    for case in [
        "regular",
        "unmask",
        "workaround",
        "deferred",
        "missing",
        "lost",
        "partial",
        "bad_panel",
        "no_platform",
        "stale_capture",
        "selector",
        "dirty",
        "origin",
        "invalid",
        "timeout",
    ] {
        exercise(case);
    }
}

const FRAME: usize = 1080 * 7680;
const LAST: usize = FRAME / 4 - 1;
const PCI_OFFSET: u64 = 16 << 20;
#[derive(Default)]
struct Display {
    pixels: std::rc::Rc<RefCell<Vec<u32>>>,
    mapped: bool,
    backup: Option<Vec<u8>>,
    ops: Vec<u32>,
    stores: Vec<usize>,
    fault: &'static str,
}

thread_local! {
    static ALIAS: RefCell<Display> = RefCell::default();
}

#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_pci_gp104_bootfb_owned(
    _: *mut core::ffi::c_void,
    bar3: u64,
    screen: *mut LinuxScreen,
) -> i32 {
    assert_eq!(bar3, 0xc0000000);
    ALIAS.with_borrow(|d| {
        if d.fault == "owner" {
            return -116;
        }
        let mut info = LinuxScreen {
            base: 0xc1000000,
            bar1: 0xb0000000,
            resource_start: 0xc1000000,
            resource_bytes: FRAME as u64,
            video_type: 0x23,
            width: 1920,
            height: 1080,
            depth: 32,
            pitch: 7680,
        };
        match d.fault {
            "pitch" => info.pitch = 7676,
            "bar1" => info.bar1 = info.base,
            "efi" => info.video_type = 0x70,
            "high_base" | "late_base" => {
                info.base |= 1 << 32;
                info.resource_start = info.base;
            }
            "child_start" => info.resource_start += 4,
            "child_size" => info.resource_bytes += 4,
            _ => {}
        }
        unsafe { screen.write(info) };
        0
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_pci_gp104_image(
    _: *mut core::ffi::c_void,
    bar3: u64,
    generation: u64,
    pixels: *const u8,
    size: u64,
    op: u32,
) -> i32 {
    assert_eq!((bar3, generation, size), (0xc0000000, 1, FRAME as u64));
    let bytes = unsafe { std::slice::from_raw_parts(pixels, FRAME) };
    ALIAS.with_borrow_mut(|d| {
        assert!(!d.mapped);
        assert_eq!(op, d.ops.len() as u32);
        d.ops.push(op);
        if op == 0 {
            if d.fault == "seal" {
                return -116;
            }
            d.backup = Some(bytes.to_vec());
        } else {
            if d.fault == "snapshot" {
                d.backup.as_mut().unwrap()[FRAME - 1] ^= 1;
            }
            if d.backup.as_deref() != Some(bytes) || (op == 2 && d.fault == "final_release") {
                return -116;
            }
            if op == 2 {
                d.backup = None;
            }
        }
        0
    })
}

#[unsafe(no_mangle)]
extern "C" fn nv_rs_pci_bar2_map(_: *mut core::ffi::c_void, bytes: u64) -> i32 {
    ALIAS.with_borrow_mut(|d| {
        assert!(!d.mapped);
        assert_eq!(bytes, PCI_OFFSET + FRAME as u64);
        d.mapped = true;
        0
    })
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_pci_bar2_unmap(_: *mut core::ffi::c_void) {
    ALIAS.with_borrow_mut(|d| assert!(std::mem::take(&mut d.mapped)))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_pci_bar2_read32(
    _: *mut core::ffi::c_void,
    addr: u64,
    out: *mut u32,
) -> i32 {
    ALIAS.with_borrow(|d| {
        assert!(d.mapped && addr.is_multiple_of(4));
        let i = ((addr - PCI_OFFSET) / 4) as usize;
        let v = d.pixels.borrow()[i];
        unsafe { *out = v ^ u32::from(d.fault == "alias" && i == LAST) };
        0
    })
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_pci_bar2_write32(_: *mut core::ffi::c_void, addr: u64, v: u32) -> i32 {
    ALIAS.with_borrow_mut(|d| {
        assert!(d.mapped && addr.is_multiple_of(4));
        let i = ((addr - PCI_OFFSET) / 4) as usize;
        d.stores.push(i);
        if d.fault == "write" && i == LAST {
            return -5;
        }
        d.pixels.borrow_mut()[i] = v;
        if d.fault == "late" && i == LAST {
            d.pixels.borrow_mut()[0] ^= 1;
        }
        0
    })
}

#[test]
fn retained_pixels_need_two_views_an_owned_irq_and_synchronous_close() {
    for case in [
        "pixels",
        "seal",
        "bar1",
        "snapshot",
        "final_release",
        "close_failed",
        "undrained",
        "mask_missing",
        "edp_down",
        "edp_late_loss",
        "edp_nack",
        "vga_wait",
        "head_busy",
        "core_busy",
        "owner",
        "alias",
        "write",
        "late",
        "changed",
        "moved",
        "image_stale",
        "flat",
        "pitch",
        "efi",
        "high_base",
        "late_base",
        "child_start",
        "child_size",
    ] {
        exercise(case);
    }
}

fn exercise(case: &'static str) {
    let (mut g, id) = screen_setup();
    let pixels = matches!(
        case,
        "pixels"
            | "seal"
            | "bar1"
            | "snapshot"
            | "final_release"
            | "close_failed"
            | "undrained"
            | "mask_missing"
            | "edp_down"
            | "edp_late_loss"
            | "edp_nack"
            | "vga_wait"
            | "head_busy"
            | "core_busy"
            | "owner"
            | "alias"
            | "write"
            | "late"
            | "changed"
            | "moved"
            | "image_stale"
            | "flat"
            | "pitch"
            | "efi"
            | "high_base"
            | "late_base"
            | "child_start"
            | "child_size"
    );
    let control = Control {
        deferred: case == "deferred",
        ..Control::default()
    };
    fixture(&mut g, &control, 0, 0x7000f);
    control.expire.set(case == "timeout");
    let key = id.get();
    let foreign = CaptureId {
        generation: 2.try_into().unwrap(),
        ..key
    };
    output(&mut g, 1);
    let mut session = capture(
        &mut g,
        &id,
        &control,
        if case == "no_platform" || pixels {
            ""
        } else {
            "platform"
        },
    );
    let (mut queue, mut reply) = pair(&g, key, REPLY);
    let mut map = initial(END);
    let mut backup = RegionTable::new();
    let mut input = plan(&mut map, &mut backup);
    let prefix = case == "workaround";
    input.inputs.workaround = prefix;
    let mut video =
        unsafe { session.reserve_video(&mut g, &queue, &reply, object(), input) }.unwrap();
    let span = Range {
        start: BASE - if prefix { 65536 } else { 0 },
        end: END,
    };
    assert_eq!(g.slot.occupied(), Some(span));
    let mut second = initial(END);
    let mut other = RegionTable::new();
    assert!(matches!(
        unsafe {
            session.reserve_video(
                &mut g,
                &queue,
                &reply,
                object(),
                plan(&mut second, &mut other),
            )
        },
        Err(-16)
    ));
    assert_eq!(second, initial(END));
    MEM.set(Memory {
        mode: case,
        status: 1,
        ..Memory::default()
    });
    if case == "lost" {
        g.io.registers.insert(0x640004, 56);
    }
    if case == "partial" {
        g.io.fail_video_store = Some(BASE + 0x1024);
    }
    if case == "dirty" {
        g.io.write32(0x1700, (BASE >> 16) as u32).unwrap();
        g.io.write32(0x707ffc, 0x55).unwrap();
    }
    g.io.write32(0x1700, 0x12).unwrap();
    g.io.ignore_window = case == "selector";
    let guard = RefCell::new(g);
    let mut saved = Vec::new();
    let mut current = Vec::new();
    let mut owner = unsafe { ReturnIrq::new(&mut session, Line(&guard), route(key)) }.unwrap();
    if pixels {
        let surface = std::rc::Rc::new(RefCell::new(vec![0; FRAME / 4]));
        if case != "flat" {
            surface.borrow_mut()[0] = 15;
            surface.borrow_mut()[LAST] = 31;
        }
        guard.borrow_mut().io.pixels = Some(surface.clone());
        let bad_screen = matches!(
            case,
            "bar1" | "pitch" | "efi" | "high_base" | "child_start" | "child_size"
        );
        ALIAS.set(Display {
            pixels: surface,
            fault: if bad_screen || case == "seal" {
                case
            } else {
                ""
            },
            ..Display::default()
        });
        let shadow = crate::edp_mock::shadow();
        guard.borrow_mut().io.timer_step = 1280;
        guard.borrow_mut().io.aux = Some(crate::edp_mock::Bank::new());
        let boot = Boot {
            shadow: &shadow,
            bar3: Range {
                start: 0xc0000000,
                end: 0xc2000000,
            },
        };
        saved.resize(FRAME, 0);
        current.resize(FRAME, 0);
        let rc = unsafe {
            owner.save_image(
                &mut guard.borrow_mut(),
                &video,
                &boot,
                &mut saved,
                &mut current,
            )
        };
        if case == "flat" || case == "seal" || bad_screen {
            if case != "seal" {
                assert!(guard.borrow().io.aux.as_ref().unwrap().trace.is_empty());
            }
            assert!(rc.is_err());
            assert!(ALIAS.with_borrow(|d| !d.mapped && d.stores.is_empty()));
            assert_eq!(video.cancel(&mut guard.borrow_mut()), Err(-16));
            assert_eq!(guard.borrow().slot.occupied(), Some(span));
            assert!(guard.borrow().slot.display_return_pending());
            queue.release().unwrap();
            reply.release().unwrap();
            return;
        }
        rc.unwrap();
        assert_eq!(video.cancel(&mut guard.borrow_mut()), Err(-16));
        assert!(ALIAS.with_borrow(|d| d.backup.is_some() && d.ops == [0]));
    }
    let irq = std::pin::pin!(owner);
    let ctx = std::ptr::from_ref(irq.as_ref().get_ref()).cast_mut().cast();
    let ops = ReturnIrq::<Owner<'_>, Line<'_>>::OPS;
    let top = |v| unsafe { (ops.top)(ctx, v) };
    let thread = |v| unsafe { (ops.thread)(ctx, v) };
    assert_eq!(unsafe { (ops.mask)(ctx) }, 0);
    assert_eq!(top(0), NONE);
    if case == "unmask" {
        guard.borrow_mut().io.drop_disp_mask = true;
        assert_eq!(unsafe { (ops.unmask)(ctx) }, -5);
        assert!(unsafe {
            irq.begin(
                &mut guard.borrow_mut(),
                &mut queue,
                &mut reply,
                &mut video,
                1,
            )
        }
        .is_err());
        assert_eq!(guard.borrow().io.registers[&0x610010], 1);
        assert_eq!(top(0), NONE);
        guard.borrow_mut().io.drop_disp_mask = false;
        assert_eq!(unsafe { (ops.mask)(ctx) }, 0);
        video.cancel(&mut guard.borrow_mut()).unwrap();
        queue.release().unwrap();
        reply.release().unwrap();
        return;
    }
    assert_eq!(unsafe { (ops.unmask)(ctx) }, 0);
    assert_eq!(top(0), NONE);
    TRACE.set(Some(Vec::new()));
    let rc = unsafe {
        irq.begin(
            &mut guard.borrow_mut(),
            &mut queue,
            &mut reply,
            &mut video,
            1,
        )
    };
    let trace = TRACE.take().unwrap();
    assert_eq!(guard.borrow_mut().io.read32(0x1700).unwrap(), 0x12);
    if matches!(case, "selector" | "dirty") {
        assert!(rc.is_err());
        assert_eq!(guard.borrow().io.registers[&0x610010], 1);
        assert_eq!(top(0), NONE);
        assert!(!trace.iter().any(|e| e.0 == "video"));
        assert_eq!(guard.borrow().slot.occupied(), Some(span));
        assert_eq!(unsafe { (ops.mask)(ctx) }, 0);
        return;
    }
    assert_eq!(video.cancel(&mut guard.borrow_mut()), Err(-16));
    let report = rc.unwrap();
    assert_eq!(report.restoration, Ok(Outcome::Waiting));
    assert_eq!(guard.borrow().io.registers[&0x610010], 0x1ffee09);
    assert_eq!(guard.borrow().io.word_at(BASE + 0x1024), Some(0x456780));
    assert_eq!(
        guard.borrow().io.word_at((BASE & 0xffff_ffff) + 0x1024),
        None
    );
    if case == "partial" {
        assert!(report.notification.is_err());
        assert!(!trace.contains(&("w", 0x640000, 56)));
    } else {
        assert_eq!(
            report.notification,
            Ok(if case == "lost" {
                Completion::Lost
            } else {
                Completion::Observed
            }),
            "{case}"
        );
        assert_eq!(guard.borrow().io.word_at(BASE + 744), Some(0));
        let at = |op| trace.iter().position(|v| *v == op).unwrap();
        assert!(at(("video", (BASE + 744) as u32, 0x211)) < at(("w", 0x640000, 56)));
    }
    assert!(unsafe { irq.retire_video(&mut guard.borrow_mut(), key, &mut video) }.is_err());
    assert_eq!(irq.wait(&mut guard.borrow_mut()), Ok(Outcome::Waiting));
    TRACE.set(Some(Vec::new()));
    assert_eq!(top(1), NONE);
    thread(0);
    assert_eq!(top(0), WAKE_THREAD);
    assert_eq!(top(0), HANDLED);
    thread(1);
    assert!(TRACE.with_borrow(|x| x.as_ref().unwrap().is_empty()));
    thread(0); // PMC has no DISP bit
    assert_eq!(TRACE.take().unwrap(), [("r", 0x100, 0)]);
    assert_eq!(irq.outcome(), Ok(Outcome::Waiting));
    if case == "stale_capture" {
        id.set(foreign);
    }
    if case == "bad_panel" {
        guard.borrow_mut().io.scan_step = 0;
    }
    if case == "missing" {
        guard.borrow_mut().io.events.push_front(0);
    }
    guard
        .borrow_mut()
        .io
        .registers
        .insert(0x100, if case == "invalid" { u32::MAX } else { 1 << 26 });
    TRACE.set(Some(Vec::new()));
    assert_eq!(top(0), WAKE_THREAD);
    thread(0);
    if case == "missing" {
        assert_eq!(irq.outcome(), Ok(Outcome::Waiting));
        assert!(acks(&TRACE.take().unwrap()).is_empty());
        TRACE.set(Some(Vec::new()));
        assert_eq!(top(0), WAKE_THREAD);
        thread(0);
    }
    if case == "deferred" {
        assert_eq!(
            irq.worker(&mut guard.borrow_mut(), foreign),
            Err(Failure::Foreign)
        );
        assert_eq!(
            irq.worker(&mut guard.borrow_mut(), key),
            Ok(Outcome::Waiting)
        );
        assert_eq!(irq.wait(&mut guard.borrow_mut()), Ok(Outcome::Returned));
    }
    if case == "timeout" {
        assert_eq!(irq.outcome(), Ok(Outcome::Waiting));
        assert!(guard.borrow().slot.display_return_pending());
        assert_eq!(irq.wait(&mut guard.borrow_mut()), Ok(Outcome::Returned));
    }
    let events = TRACE.take().unwrap();
    if pixels {
        assert_eq!(acks(&events), [1, 2, 4]);
        assert!(!trace
            .iter()
            .chain(&events)
            .any(|e| e.0 == "platform" || (e.0 == "event" && e.1 == 0x0e00_e664)));
        assert!(irq.image_pending(), "{case} {:?}", irq.outcome());
        assert_eq!(irq.outcome(), Ok(Outcome::Waiting));
        assert!(guard.borrow().slot.display_held());
        assert_eq!(top(0), NONE);
        ALIAS.with_borrow_mut(|d| {
            assert!(d.stores.is_empty() && !d.mapped);
            d.pixels.borrow_mut()[0] = 8;
            d.pixels.borrow_mut()[LAST] = 9;
            d.fault = case;
        });
        // Synthetic firmware completion, independent of the interrupt.
        // Leave the actual 0x800 from handoff in place in the timeout case.
        if case != "vga_wait" {
            guard.borrow_mut().io.registers.insert(0x6194e8, 0x803);
        }
        if case == "head_busy" {
            guard.borrow_mut().io.registers.insert(0x619418, 0x100);
        }
        if case == "core_busy" {
            guard.borrow_mut().io.registers.insert(0x610490, 0x80000000);
        }
        if case == "changed" {
            guard.borrow_mut().io.registers.insert(0x619e0c, 0);
        }
        if case == "moved" {
            guard.borrow_mut().io.registers.insert(0x619f04, 0x1fffe09);
        }
        if case == "image_stale" {
            id.set(foreign);
        }
        {
            let mut g = guard.borrow_mut();
            let aux = g.io.aux.as_mut().unwrap();
            assert!(aux.wakes.is_empty());
            aux.power = 2;
            aux.status_samples = 0;
            aux.fault = case;
        }
        let mut drained = false;
        let result = unsafe {
            irq.close_and_restore_with(
                &video,
                || {
                    if case == "mask_missing" {
                        return Ok(());
                    }
                    guard.borrow_mut().io.drop_disp_mask = case == "close_failed";
                    let rc = (ops.mask)(ctx);
                    if rc != 0 {
                        return Err(rc);
                    }
                    assert_eq!(top(0), NONE);
                    assert!(ALIAS.with_borrow(|d| d.ops == [0]));
                    Ok(())
                },
                |capture| {
                    assert_eq!(capture, key);
                    assert!(guard.try_borrow_mut().is_ok());
                    assert!(ALIAS.with_borrow(|d| d.ops == [0]));
                    drained = true;
                    if case == "undrained" {
                        return Err(Failure::Interrupted);
                    }
                    Ok(())
                },
            )
        };
        assert_eq!(drained, !matches!(case, "close_failed" | "mask_missing"));
        if matches!(case, "close_failed" | "mask_missing" | "undrained") {
            assert!(ALIAS.with_borrow(|d| d.ops == [0]));
            guard.borrow_mut().io.drop_disp_mask = false;
            assert_eq!(unsafe { (ops.mask)(ctx) }, 0);
        }
        if case == "late_base" {
            let g = guard.borrow();
            let aux = g.io.aux.as_ref().unwrap();
            assert!(aux.wakes.is_empty() && aux.status_samples == 0);
        }
        if case == "pixels" {
            assert_eq!(result, Ok(Outcome::Returned));
            assert_eq!(irq.outcome(), Ok(Outcome::Returned));
            let g = guard.borrow();
            let aux = g.io.aux.as_ref().unwrap();
            assert_eq!(aux.wakes, [1, 1]);
            assert_eq!(aux.status_samples, 4);
        } else {
            assert!(result.is_err(), "{case}");
            assert_eq!(irq.outcome(), Err(Failure::Interrupted));
        }
        assert_eq!(
            unsafe { irq.close_and_restore_with(&video, || unreachable!(), |_| unreachable!()) },
            Err(Failure::Sequence)
        );
        ALIAS.with_borrow(|d| {
            assert!(!d.mapped);
            assert_eq!(d.backup.is_some(), case != "pixels", "{case}");
            if matches!(case, "pixels" | "final_release") {
                assert_eq!(d.ops, [0, 1, 2]);
            } else {
                assert!(!d.ops.contains(&2));
            }
            if matches!(
                case,
                "pixels" | "final_release" | "write" | "late" | "edp_late_loss"
            ) {
                assert_eq!(d.stores, [0, LAST]);
            } else {
                assert!(d.stores.is_empty());
            }
            if case == "pixels" {
                assert_eq!(d.pixels.borrow()[0], 15);
                assert_eq!(d.pixels.borrow()[LAST], 31);
            }
        });
        assert_eq!(guard.borrow().slot.display_held(), case != "pixels");
        assert_eq!(guard.borrow_mut().io.read32(0x1700).unwrap(), 0x12);
        assert_eq!(guard.borrow().io.registers[&0x610010], 0x1ffee09);
        assert!(unsafe { irq.retire_video(&mut guard.borrow_mut(), key, &mut video) }.is_err());
        assert_eq!(guard.borrow().slot.occupied(), Some(span));
        return;
    }
    if matches!(
        case,
        "stale_capture" | "invalid" | "bad_panel" | "no_platform"
    ) {
        assert_eq!(irq.outcome(), Err(Failure::Interrupted));
        if matches!(case, "stale_capture" | "invalid") {
            assert!(acks(&events).is_empty());
        }
        assert!(guard.borrow().slot.display_return_pending());
    } else {
        assert_eq!(irq.outcome(), Ok(Outcome::Returned), "{case}");
        assert_eq!(acks(&events), [1, 2, 4]);
        assert!(events.contains(&("platform", 0x1ffee09, 1)));
        assert_eq!(guard.borrow().io.registers[&0x610010], 1);
        assert!(!guard.borrow().slot.display_held());
    }
    assert_eq!(guard.borrow().slot.occupied(), Some(span));
    assert_eq!(top(0), NONE);
    guard.borrow_mut().io.drop_disp_mask = true;
    assert_eq!(unsafe { (ops.mask)(ctx) }, -5);
    assert!(unsafe { irq.retire_video(&mut guard.borrow_mut(), key, &mut video) }.is_err());
    guard.borrow_mut().io.drop_disp_mask = false;
    assert_eq!(unsafe { (ops.mask)(ctx) }, 0);
    assert_eq!(unsafe { (ops.unmask)(ctx) }, -16);
    thread(0);
    if case == "origin" {
        // Losing the owner must retain both reservations after return.
        drop(video);
        assert!(map
            .regions()
            .iter()
            .any(|r| r.reserved && r.base == span.start && r.limit == span.end - 1));
        assert_eq!(guard.borrow().slot.occupied(), Some(span));
        return;
    }
    assert!(unsafe { irq.retire_video(&mut guard.borrow_mut(), foreign, &mut video) }.is_err());
    let result = unsafe { irq.retire_video(&mut guard.borrow_mut(), key, &mut video) };
    if matches!(
        case,
        "stale_capture" | "invalid" | "partial" | "bad_panel" | "no_platform"
    ) {
        assert!(result.is_err());
        assert_eq!(guard.borrow().slot.occupied(), Some(span));
    } else {
        result.unwrap();
        assert!(guard.borrow().slot.occupied().is_none());
        assert_eq!(map.regions(), initial(END).regions());
        unsafe {
            queue.drained(&guard.borrow().gpu, key).unwrap();
            reply.drained(&guard.borrow().gpu, key).unwrap();
        }
    }
}

#[test]
fn cancel_before_msi_arming_preserves_the_original_console() {
    let (mut g, id) = screen_setup();
    let control = Control::default();
    let session = capture(&mut g, &id, &control, "");
    let (mut queue, mut reply) = pair(&g, id.get(), REPLY);
    let mut map = initial(END);
    let mut backup = RegionTable::new();
    let before = g.io.clone();
    let mut video = unsafe {
        session.reserve_video(
            &mut g,
            &queue,
            &reply,
            object(),
            plan(&mut map, &mut backup),
        )
    }
    .unwrap();
    assert!(g.slot.occupied().is_some());
    video.cancel(&mut g).unwrap();
    assert!(video.cancel(&mut g).is_err());
    assert_eq!(map.regions(), initial(END).regions());
    assert_eq!(before, g.io);
    assert!(g.slot.occupied().is_none());
    assert!(g.slot.display_held());
    queue.release().unwrap();
    reply.release().unwrap();
}

#[path = "retained_console.rs"]
mod retained_console;

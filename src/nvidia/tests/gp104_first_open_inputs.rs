//! Run the kernel firmware validation with a userspace implementation of the
//! two Linux firmware-loader calls. No register or GPU access is available.
#![allow(dead_code)]
#[path = "gp104/console_services.rs"]
mod console_services;
#[path = "../kernel/dma.rs"]
mod dma;
#[path = "gp104/edp_mock.rs"]
mod edp_mock;
#[path = "../kernel/firmware_pack.rs"]
mod firmware_pack;
#[path = "../kernel/gp104_gr.rs"]
mod gp104_gr;
#[path = "../kernel/gp104_residency.rs"]
mod gp104_residency;
#[path = "../kernel/gp10x_reservation_audit.rs"]
mod gp10x_reservation_audit;
#[path = "../kernel/gp10x_secure.rs"]
mod gp10x_secure;
#[path = "../kernel/irq_callbacks.rs"]
mod irq;
#[path = "gp104/pmu_reservation.rs"]
mod pmu_reservation;

use std::{
    cell::Cell,
    ffi::{c_void, CStr},
    fs,
    path::PathBuf,
    process::Command,
};

mod clock {
    pub struct LinuxClock;
    impl LinuxClock {
        pub fn monotonic_ns(&mut self) -> u64 {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NOW: AtomicU64 = AtomicU64::new(0);
            NOW.fetch_add(1_000_000, Ordering::Relaxed)
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn nv_rs_os_schedule_tick() {}

#[unsafe(no_mangle)]
extern "C" fn nv_rs_os_busy_us(_: u32) {}

std::thread_local! {
    static ACR_NOTES: std::cell::RefCell<Vec<(u32, u32)>> = const {
        std::cell::RefCell::new(Vec::new())
    };
}

#[unsafe(no_mangle)]
extern "C" fn nv_rs_bringup_note(_: *mut c_void, stage: u32, word: u32) {
    ACR_NOTES.with_borrow_mut(|notes| notes.push((stage, word)));
}

mod gpu {
    use nv_rs_abi::NvStatus;
    use nv_rs_core::gpu::gp10x_secure_transport::residency::display::Failure;
    use nv_rs_core::{
        gpu::{gp10x_secure_transport::residency::Residency, legacy_hal::chip::ChipId},
        mmu::{
            gp10x_probe::{self, Probe},
            gp10x_vram::{Gp10xCapacity, LOCAL_MEMORY_RANGE},
        },
    };
    use std::ffi::c_void;
    #[derive(Clone, Copy)]
    pub struct GpuLease(pub *mut c_void);
    impl GpuLease {
        pub fn device(&self) -> Result<u16, i32> {
            Ok(0x1be0)
        }
        pub fn identity(&self) -> Result<(u32, u32), i32> {
            Ok((0x13, 4))
        }
        pub fn same_owner(&self, other: &Self) -> bool {
            self.0 == other.0
        }
        pub fn try_clone(&self) -> Result<Self, i32> {
            Ok(*self)
        }
        pub fn pci_token(&self) -> *mut c_void {
            self.0
        }
        pub fn pci_identity(&self) -> Result<Identity, i32> {
            Ok(Identity {
                domain: 0,
                bus: 1,
                slot: 0,
                function: 0,
                is_virtfn: false,
            })
        }
    }
    pub struct Identity {
        pub domain: u32,
        pub bus: u8,
        pub slot: u8,
        pub function: u8,
        pub is_virtfn: bool,
    }
    impl Identity {
        pub fn gpu_id(&self) -> u32 {
            0x100
        }
    }
    #[derive(Clone, Default, Debug, PartialEq)]
    pub struct GpuRegisters {
        pub aux: Option<crate::edp_mock::Bank>,
        window: u32,
        pub pixels: Option<std::rc::Rc<std::cell::RefCell<Vec<u32>>>>,
        memory: std::collections::BTreeMap<u64, u32>,
        pub registers: std::collections::BTreeMap<u32, u32>,
        pub descriptor: Vec<u32>,
        pub bad_mailbox: bool,
        pub fail_pramin_readback: bool,
        pub starts: usize,
        pub timer_step: u32,
        pub scan_step: u32,
        pub drop_base_write: bool,
        pub ignore_window: bool,
        pub drop_disp_mask: bool,
        pub fail_video_store: Option<u64>,
        pub vga: std::collections::VecDeque<u32>,
        pub events: std::collections::VecDeque<u32>,
        pub core_ctrl: std::collections::VecDeque<u32>,
        pub d0_mask: Option<u32>,
        pub wpr: Option<[u32; 8]>,
        pub wpr_selector: u32,
        pub wpr_queries: Vec<u32>,
        pub wpr_restore_fails: bool,
    }
    impl nv_rs_core::gpu::gp10x_secure_transport::residency::display::Console for GpuRegisters {
        fn switch_vga(&mut self, _: bool) -> Result<(), NvStatus> {
            Ok(())
        }
        fn route_head(&mut self, _: u32) -> Result<(), Failure> {
            panic!("failed service")
        }
        fn before_heads(&mut self) -> Result<(), NvStatus> {
            Err(NvStatus::INVALID_ARGUMENT)
        }
        fn after_heads(&mut self) -> Result<(), NvStatus> {
            panic!("failed service")
        }
        fn post_and_verify(&mut self) -> Result<(), NvStatus> {
            panic!("failed service")
        }
    }
    impl GpuRegisters {
        pub fn clear_pramin_fixture(&mut self) {
            self.memory.clear();
        }

        pub fn word_at(&self, address: u64) -> Option<u32> {
            self.memory.get(&address).copied()
        }
    }
    pub struct LockedGpuRegisters {
        pub gpu: GpuLease,
        pub slot: Residency,
        pub probe: Probe,
        pub io: GpuRegisters,
    }
    impl LockedGpuRegisters {
        pub fn read(&mut self, _: u32) -> Result<u32, i32> {
            panic!("premature GR read")
        }
        pub fn write(&mut self, _: u32, _: u32) -> Result<(), i32> {
            panic!("premature GR write")
        }
        pub fn pci_token(&self) -> *mut c_void {
            self.gpu.pci_token()
        }
        pub fn matches_gpu(&self, gpu: &GpuLease) -> bool {
            self.gpu.0 == gpu.0
        }
        pub fn gp10x_recovery_required(&self) -> bool {
            self.probe.recovery_required()
        }
        pub fn gp104_posted_capacity(&mut self) -> Result<Gp10xCapacity, i32> {
            nv_rs_core::gpu::vbios_devinit::gp104_posted_capacity(self)
        }
        pub unsafe fn gp104_wpr_after_acr(
            &mut self,
        ) -> Result<nv_rs_core::mmu::gp10x_probe::Gp104WprObservations, i32> {
            self.probe
                .observe_gp104_wpr(ChipId::Gp104, &mut self.io)
                .map_err(|_| -5)
        }
        pub fn gp104_residency_io(&mut self) -> (&mut Residency, &mut GpuRegisters) {
            (&mut self.slot, &mut self.io)
        }
    }
    impl gp10x_probe::Io for GpuRegisters {
        type Error = i32;

        fn read32(&mut self, offset: u32) -> Result<u32, i32> {
            assert_eq!(self.starts, 1, "WPR readback before SEC2 START");
            match offset {
                LOCAL_MEMORY_RANGE => Ok(0x208),
                gp10x_probe::WPR_INDEX => {
                    let words = self.wpr.as_ref().ok_or(-5)?;
                    Ok(words[self.wpr_selector as usize])
                }
                _ => panic!("unexpected probe read {offset:#x}"),
            }
        }

        fn write32(&mut self, offset: u32, word: u32) -> Result<(), i32> {
            assert_eq!(offset, gp10x_probe::WPR_INDEX);
            self.wpr_queries.push(word);
            if word == 6 && self.wpr_restore_fails {
                return Err(-5);
            }
            self.wpr_selector = word;
            Ok(())
        }
    }
    impl nv_rs_core::gpu::registers::RegisterIo for LockedGpuRegisters {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            nv_rs_core::gpu::registers::RegisterIo::read32(&mut self.io, offset)
        }
        fn write32(&mut self, offset: u32, word: u32) -> Result<(), NvStatus> {
            nv_rs_core::gpu::registers::RegisterIo::write32(&mut self.io, offset, word)
        }
    }
    impl nv_rs_core::gpu::registers::RegisterIo for GpuRegisters {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            if let Some(aux) = &mut self.aux
                && aux.covers(offset)
            {
                return aux.read(offset);
            }
            if offset == 0x1700 {
                return Ok(self.window);
            }
            if (0x700000..0x800000).contains(&offset) {
                let address = (u64::from(self.window) << 16) + u64::from(offset - 0x700000);
                if let Some(pixels) = &self.pixels {
                    if let Some(word) = pixels.borrow().get((address / 4) as usize) {
                        return Ok(*word);
                    }
                }
                return Ok(
                    *self.memory.get(&address).unwrap_or(&0) ^ u32::from(self.fail_pramin_readback)
                );
            }
            let word = if offset == 0x610490 && !self.core_ctrl.is_empty() {
                self.core_ctrl.pop_front().unwrap()
            } else if offset == 0x6194e8 && !self.vga.is_empty() {
                let v = self.vga.pop_front().unwrap();
                self.registers.insert(offset, v);
                v
            } else if offset == 0x6100ac && !self.events.is_empty() {
                self.events.pop_front().unwrap()
            } else {
                *self.registers.get(&offset).unwrap_or(&0)
            };
            super::console_services::log("r", offset, word);
            if offset == 0x616340 {
                self.registers
                    .insert(offset, word.wrapping_add(self.scan_step));
            }
            if offset == nv_rs_core::gpu::timer::TIME_LO {
                self.registers
                    .insert(offset, word.wrapping_add(self.timer_step));
            }
            Ok(word)
        }
        fn write32(&mut self, offset: u32, word: u32) -> Result<(), NvStatus> {
            if let Some(aux) = &mut self.aux
                && aux.covers(offset)
            {
                return aux.write(offset, word);
            }
            const SEC2: u32 = nv_rs_core::gpu::gp106_sec2_boot::BASE;
            if offset == 0x1700 {
                if !self.ignore_window {
                    self.window = word;
                }
                return Ok(());
            }
            if (0x700000..0x800000).contains(&offset) {
                let address = (u64::from(self.window) << 16) + u64::from(offset - 0x700000);
                self.memory.insert(address, word);
                super::console_services::log("video", address as u32, word);
                if self.fail_video_store == Some(address) {
                    return Err(NvStatus(0x65));
                }
                return Ok(());
            }
            super::console_services::log("w", offset, word);
            if matches!(offset, 0x180 | 0x160) {
                if !self.drop_disp_mask {
                    let enabled = self.registers.entry(0x140).or_default();
                    if offset == 0x180 {
                        *enabled &= !word;
                    } else {
                        *enabled |= word;
                    }
                }
                return Ok(());
            }
            if offset == 0x610010 && self.drop_base_write {
                return Ok(());
            }
            // The test device consumes supervisor acknowledgements.
            if offset == 0x6100d0 {
                self.registers
                    .insert(offset, word & self.d0_mask.unwrap_or(u32::MAX));
            } else if matches!(offset, 0x6100ac | 0x6101d0) {
                self.registers.insert(offset, 0);
            } else {
                self.registers.insert(offset, word);
            }
            if offset == SEC2 + 0x58 {
                self.registers.insert(SEC2 + 0xdc, 0);
            }
            if offset == SEC2 + 0x1c4 {
                self.descriptor.push(word);
            }
            if offset == SEC2 + 0x130 {
                self.starts += 1;
                self.registers.insert(SEC2 + 0x100, 0x50);
                self.registers
                    .insert(SEC2 + 0x40, u32::from(self.bad_mailbox));
            }
            Ok(())
        }
    }
}

thread_local! {
    static HANDLES: Cell<usize> = const { Cell::new(0) };
}

struct Loader {
    calls: usize,
    fail_at: Option<usize>,
    corrupt_method: bool,
    malformed: Option<usize>,
}

impl Loader {
    fn run(&mut self) -> Result<[u32; 3], i32> {
        self.calls = 0;
        let lease = gpu::GpuLease(std::ptr::from_mut(self).cast());
        let result =
            unsafe { gp10x_secure::first_open_inputs(&lease) }.map(|inputs| inputs.sizes());
        HANDLES.with(|live| assert_eq!(live.get(), 0, "leaked firmware on call {}", self.calls));
        result
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_firmware_request(
    pci: *mut c_void,
    name: *const u8,
    data: *mut *const u8,
    size: *mut usize,
    handle: *mut *mut c_void,
) -> i32 {
    let loader = unsafe { &mut *pci.cast::<Loader>() };
    loader.calls += 1;
    if loader.fail_at == Some(loader.calls) {
        return -2;
    }
    let Ok(name) = unsafe { CStr::from_ptr(name.cast()) }.to_str() else {
        return -22;
    };
    let root = std::env::var_os("NV_RS_LINUX_FIRMWARE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/lib/firmware"));
    let path = root.join(name);
    let mut bytes = if loader.corrupt_method && name.ends_with("/sw_method_init.bin") {
        vec![0; 7]
    } else if let Ok(bytes) = fs::read(&path) {
        bytes
    } else {
        let Ok(resolved) = path.with_extension("bin.zst").canonicalize() else {
            return -2;
        };
        let Ok(output) = Command::new("zstd")
            .args(["-qdc", "--"])
            .arg(resolved)
            .output()
        else {
            return -5;
        };
        if !output.status.success() {
            return -5;
        }
        output.stdout
    };
    if loader.malformed == Some(loader.calls) {
        let read =
            |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let header = read(12) as usize;
        if name.contains("ucode_") {
            // Fits the file before alignment. Its effective DMA overruns it.
            let load = read(header + 24) as usize;
            let start = read(20) - 0x101;
            bytes[load + 20..load + 24].copy_from_slice(&start.to_le_bytes());
            bytes[load + 24..load + 28].copy_from_slice(&0x101u32.to_le_bytes());
        } else {
            // Valid container slice, invalid IMEM page count.
            bytes[header + 12..header + 16].copy_from_slice(&255u32.to_le_bytes());
        }
    }
    unsafe {
        *data = bytes.as_ptr();
        *size = bytes.len();
        *handle = Box::into_raw(Box::new(bytes)).cast();
    }
    HANDLES.with(|live| live.set(live.get() + 1));
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_firmware_release(handle: *mut c_void) {
    drop(unsafe { Box::from_raw(handle.cast::<Vec<u8>>()) });
    HANDLES.with(|live| live.set(live.get() - 1));
}

#[test]
fn memory_prerequisite_reads_only_post_and_capacity() {
    use nv_rs_abi::NvStatus;
    use nv_rs_core::{
        gpu::{registers::RegisterIo, vbios_devinit::REG_DEVINIT_COMPLETED as POST},
        mmu::gp10x_vram::LOCAL_MEMORY_RANGE as CAPACITY,
    };
    struct Io(Result<u32, NvStatus>, Result<u32, NvStatus>, Vec<u32>);
    impl RegisterIo for Io {
        fn read32(&mut self, addr: u32) -> Result<u32, NvStatus> {
            self.2.push(addr);
            match addr {
                POST => self.0,
                CAPACITY => self.1,
                _ => panic!("unexpected register read"),
            }
        }
        fn write32(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
            panic!("memory prerequisite must not write registers")
        }
    }
    let failure = Err(NvStatus::INVALID_ARGUMENT);
    for (post, cap, status, trace) in [
        (Ok(0), Ok(0x208), Err(-11), &[POST][..]),
        (Ok(u32::MAX), Ok(0x208), Err(-5), &[POST][..]),
        (Ok(0xbad0_0002), Ok(0x208), Err(-5), &[POST][..]),
        (failure, Ok(0x208), Err(-5), &[POST][..]),
        (Ok(2), failure, Err(-5), &[POST, CAPACITY][..]),
        (Ok(2), Ok(0xbad0_0208), Err(-5), &[POST, CAPACITY][..]),
        (Ok(2), Ok(0), Err(-5), &[POST, CAPACITY][..]),
        (Ok(2), Ok(0x208), Ok(0x208), &[POST, CAPACITY][..]),
    ] {
        let mut io = Io(post, cap, Vec::new());
        assert_eq!(
            nv_rs_core::gpu::vbios_devinit::gp104_posted_capacity(&mut io).map(|cap| cap.raw()),
            status
        );
        assert_eq!(io.2, trace);
    }
}

#[test]
fn first_missing_firmware_preserves_linux_errno() {
    let mut loader = Loader {
        calls: 0,
        fail_at: Some(1),
        corrupt_method: false,
        malformed: None,
    };
    assert_eq!(loader.run(), Err(-2));
    assert_eq!(loader.calls, 1);
}

#[test]
#[ignore = "requires installed Linux GP104 firmware"]
fn first_open_validates_real_images_and_releases_every_handle_on_failure() {
    let mut loader = Loader {
        calls: 0,
        fail_at: None,
        corrupt_method: false,
        malformed: None,
    };
    let [region, load, unload] = loader.run().unwrap();
    assert_eq!(region, 0x40000);
    assert!(load > 0 && unload > 0);
    assert_eq!(loader.calls, 19);
    for failure in 1..=19 {
        loader.fail_at = Some(failure);
        assert_eq!(loader.run(), Err(-2));
        assert_eq!(loader.calls, failure);
    }
    loader.fail_at = None;
    for (bad_file, last_request) in [(12, 13), (13, 13), (14, 15), (15, 15)] {
        loader.malformed = Some(bad_file);
        assert_eq!(loader.run(), Err(-22), "malformed request {bad_file}");
        assert_eq!(loader.calls, last_request);
    }
    loader.malformed = None;
    loader.corrupt_method = true;
    assert_eq!(loader.run(), Err(-22));
    assert_eq!(loader.calls, 19);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_rom_buffer_alloc(size: usize) -> *mut c_void {
    unsafe extern "C" {
        fn malloc(size: usize) -> *mut c_void;
    }
    unsafe { malloc(size) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_rom_buffer_free(buffer: *mut c_void) {
    unsafe extern "C" {
        fn free(buffer: *mut c_void);
    }
    unsafe { free(buffer) }
}

use gp104_residency::Reservation;
use nv_rs_core::{
    gpu::{gp10x_secure_transport::residency::Residency, legacy_hal::chip::ChipId},
    mmu::{
        gp10x_geometry::{GeometryRequest, ReservationInventory},
        gp10x_reservations::{
            CaptureId, Evidence, OwnershipReport, ProtectionEvidence, ReservationSnapshot,
            Wpr1Observation, VBIOS_GUARD_BYTES, VGA_GUARD_BYTES,
        },
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
};

struct ReservationFixture {
    guard: gpu::LockedGpuRegisters,
    owner: OwnershipReport,
    snapshot: ReservationSnapshot<'static>,
    protections: ProtectionEvidence<'static>,
    request: GeometryRequest,
}

// Synthetic stopped scheduler. The real retained-console capture has
// SCHEDULING_DISABLE == 0 and must fail the firmware reservation gate.
fn parked(io: &mut gpu::GpuRegisters) {
    io.registers.extend([
        (0, 0x134000a1),
        (0x2004, 4),
        (0x619f00, 9),
        (0x619f04, 0x20e09),
        (0x2390, 1),
        (0x2394, 1),
        (0x2398, 0x26),
        (0x239c, 0x58),
        (0x2630, 0x7f),
    ]);
    for (tag, kind) in [0, 16, 14, 13, 14, 19, 19, 19, 19].into_iter().enumerate() {
        let tag = tag as u32;
        let list = if tag < 7 { tag } else { 0 };
        let base = 0x22700 + tag * 12;
        io.registers.extend([
            (base, 0x8000003e | tag << 26 | list << 21),
            (base + 4, 0x80000003 | kind << 2),
            (base + 8, if tag == 1 { 0x84015 } else { 5 }),
        ]);
    }
}

fn posted_gp104(loader: &mut Loader) -> ReservationFixture {
    use Evidence::Confirmed;
    let lease = gpu::GpuLease(std::ptr::from_mut(loader).cast());
    let mut guard = gpu::LockedGpuRegisters {
        gpu: lease,
        slot: Residency::new(),
        probe: nv_rs_core::mmu::gp10x_probe::Probe::new(),
        io: gpu::GpuRegisters::default(),
    };
    parked(&mut guard.io);
    let post = nv_rs_core::gpu::vbios_devinit::REG_DEVINIT_COMPLETED;
    let capacity_register = nv_rs_core::mmu::gp10x_vram::LOCAL_MEMORY_RANGE;
    guard
        .io
        .registers
        .extend([(post, 2), (capacity_register, 0x208)]);
    let id = CaptureId {
        gpu_id: 0x100,
        generation: 1.try_into().unwrap(),
    };
    let owner = OwnershipReport {
        id,
        exclusive_driver: Confirmed,
        memory_initialized: Confirmed,
        prior_engines_quiesced: Confirmed,
        display_detached: Confirmed,
        selectors_restored: Confirmed,
        inventory_complete: Confirmed,
    };
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    const END: u64 = 8 << 30;
    assert_eq!(capacity.addressable_bytes(), END);
    const FIRMWARE: [Range; 2] = [
        Range {
            start: 0,
            end: VGA_GUARD_BYTES,
        },
        Range {
            start: END - VBIOS_GUARD_BYTES,
            end: END,
        },
    ];
    let snapshot = ReservationSnapshot {
        id,
        capacity,
        wpr1: Wpr1Observation::DisabledVerified,
        vpr_status: Some(2),
        inventory: ReservationInventory {
            wpr: Some(&[]),
            vpr: Some(&[]),
            firmware: Some(&FIRMWARE),
            display: Some(&[
                Range {
                    start: 0,
                    end: 0x7f0000,
                },
                Range {
                    start: 0x20e0000,
                    end: 0x2100000,
                },
            ]),
            existing_allocations: Some(&[]),
            other: Some(&[]),
        },
    };
    let protections = ProtectionEvidence {
        id,
        capacity,
        additional_wpr: Some(&[]),
        vpr: Some(&[]),
    };
    let request = GeometryRequest {
        alignment: 0x1000,
        internal_bytes: 8 << 20,
        min_user_bytes: 0x20000,
    };
    ReservationFixture {
        guard,
        owner,
        snapshot,
        protections,
        request,
    }
}

#[test]
fn incomplete_engine_and_vram_evidence_never_grants_a_reservation() {
    let mut loader = Loader {
        calls: 0,
        fail_at: Some(1),
        corrupt_method: false,
        malformed: None,
    };
    let ReservationFixture {
        mut guard,
        owner,
        snapshot,
        protections,
        request,
    } = posted_gp104(&mut loader);
    let lease = guard.gpu;
    let initial = guard.io.clone();
    ACR_NOTES.with_borrow_mut(Vec::clear);
    let mut refuse = |owner, snapshot, protections| {
        let result = unsafe {
            Reservation::acquire(&lease, &mut guard, owner, snapshot, protections, request)
        };
        assert!(
            matches!(result, Err(-22)),
            "{owner:?} {snapshot:?} {protections:?}"
        );
        assert!(guard.slot.occupied().is_none());
        assert_eq!(guard.io, initial);
        assert!(ACR_NOTES.with_borrow(Vec::is_empty));
    };
    for evidence in [Evidence::Unknown, Evidence::Refused] {
        for incomplete in [
            OwnershipReport {
                exclusive_driver: evidence,
                ..owner
            },
            OwnershipReport {
                memory_initialized: evidence,
                ..owner
            },
            OwnershipReport {
                prior_engines_quiesced: evidence,
                ..owner
            },
            OwnershipReport {
                display_detached: evidence,
                ..owner
            },
            OwnershipReport {
                selectors_restored: evidence,
                ..owner
            },
            OwnershipReport {
                inventory_complete: evidence,
                ..owner
            },
        ] {
            refuse(incomplete, snapshot, protections);
        }
    }
    let known = snapshot.inventory;
    for inventory in [
        ReservationInventory { wpr: None, ..known },
        ReservationInventory { vpr: None, ..known },
        ReservationInventory {
            display: None,
            ..known
        },
        ReservationInventory {
            firmware: None,
            ..known
        },
        ReservationInventory {
            existing_allocations: None,
            ..known
        },
        ReservationInventory {
            other: None,
            ..known
        },
    ] {
        refuse(
            owner,
            ReservationSnapshot {
                inventory,
                ..snapshot
            },
            protections,
        );
    }
    for wpr1 in [
        Wpr1Observation::Unknown,
        Wpr1Observation::Bounds {
            start_word: 2,
            last_word: 3,
        },
        Wpr1Observation::Bounds {
            start_word: 0x1fff_fe02,
            last_word: 3,
        },
    ] {
        refuse(owner, ReservationSnapshot { wpr1, ..snapshot }, protections);
    }
    for vpr_status in [None, Some(0x3a)] {
        refuse(
            owner,
            ReservationSnapshot {
                vpr_status,
                ..snapshot
            },
            protections,
        );
    }
    refuse(
        owner,
        snapshot,
        ProtectionEvidence {
            additional_wpr: None,
            ..protections
        },
    );
    refuse(
        owner,
        snapshot,
        ProtectionEvidence {
            vpr: None,
            ..protections
        },
    );
    assert_eq!(loader.calls, 0);
    let mut reservation =
        unsafe { Reservation::acquire(&lease, &mut guard, owner, snapshot, protections, request) }
            .ok()
            .unwrap();
    assert!(guard.slot.occupied().is_some());
    unsafe { reservation.retire(&mut guard) }.unwrap();
}

#[test]
#[ignore = "requires installed Linux GP104 firmware"]
fn kernel_reservation_survives_firmware_failure_and_binds_prepare_to_device() {
    let mut loader = Loader {
        calls: 0,
        fail_at: Some(1),
        corrupt_method: false,
        malformed: None,
    };
    let ReservationFixture {
        mut guard,
        owner,
        snapshot,
        protections,
        request,
    } = posted_gp104(&mut loader);
    let id = owner.id;
    let lease = guard.gpu;
    let post = nv_rs_core::gpu::vbios_devinit::REG_DEVINIT_COMPLETED;
    let capacity_register = nv_rs_core::mmu::gp10x_vram::LOCAL_MEMORY_RANGE;
    let acquire = |guard: &mut gpu::LockedGpuRegisters, protections| unsafe {
        Reservation::acquire(&lease, guard, owner, snapshot, protections, request)
    };
    for (word, errno) in [(0, -11), (u32::MAX, -5), (0xbad0_0002, -5)] {
        guard.io.registers.insert(post, word);
        assert!(matches!(acquire(&mut guard, protections), Err(e) if e == errno));
        assert!(guard.slot.occupied().is_none());
    }
    guard.io.registers.insert(post, 2);
    let other_ranges = [Range {
        start: 0x100000,
        end: 0x140000,
    }];
    let occupied_snapshot = ReservationSnapshot {
        inventory: ReservationInventory {
            wpr: Some(&other_ranges),
            ..snapshot.inventory
        },
        ..snapshot
    };
    assert!(matches!(
        unsafe {
            Reservation::acquire(
                &lease,
                &mut guard,
                owner,
                occupied_snapshot,
                ProtectionEvidence {
                    additional_wpr: Some(&other_ranges),
                    ..protections
                },
                request,
            )
        },
        Err(-16)
    ));
    assert!(guard.slot.occupied().is_none());
    let mut reservation = acquire(&mut guard, protections).ok().unwrap();
    let modes = || gp10x_secure::SignatureModes {
        sec2_debug: false,
        pmu_debug: false,
    };
    assert_eq!(
        unsafe { reservation.start_acr(&mut guard, |_, _| panic!("unprepared firmware")) },
        Err(-22)
    );
    let request_inputs = || unsafe { gp10x_secure::first_open_inputs(&lease) };
    assert!(matches!(request_inputs(), Err(-2)));
    assert!(matches!(acquire(&mut guard, protections), Err(-16)));
    let mut peer_loader = Loader {
        calls: 0,
        fail_at: None,
        corrupt_method: false,
        malformed: None,
    };
    let peer_lease = gpu::GpuLease(std::ptr::from_mut(&mut peer_loader).cast());
    let foreign = unsafe { gp10x_secure::first_open_inputs(&peer_lease) }.unwrap();
    let original = guard.io.clone();
    assert_eq!(unsafe { reservation.prepare(foreign, modes()) }, Err(-19));
    assert!(reservation.firmware().is_none());
    assert_eq!(guard.io, original);
    HANDLES.with(|live| assert_eq!(live.get(), 0));
    unsafe { reservation.prepare(request_inputs().unwrap(), modes()) }.unwrap();
    assert_eq!(
        unsafe { reservation.prepare(request_inputs().unwrap(), modes()) },
        Err(-16)
    );
    assert!(reservation.verified_graphics(&mut guard).is_err());
    let mut peer = gpu::LockedGpuRegisters {
        gpu: gpu::GpuLease(std::ptr::null_mut()),
        slot: Residency::new(),
        probe: nv_rs_core::mmu::gp10x_probe::Probe::new(),
        io: gpu::GpuRegisters::default(),
    };
    assert_eq!(
        unsafe { reservation.start_acr(&mut peer, |_, _| panic!("foreign guard")) },
        Err(-19)
    );
    assert!(unsafe { reservation.retire(&mut peer) }.is_err());
    assert!(guard.slot.occupied().is_some());
    unsafe { reservation.retire(&mut guard) }.unwrap();
    assert_eq!(
        unsafe { reservation.prepare(request_inputs().unwrap(), modes()) },
        Err(-19)
    );
    assert!(guard.slot.occupied().is_none());
    assert!(matches!(acquire(&mut guard, protections), Err(-116)));
    use nv_rs_core::gpu::{
        gp106_sec2_boot::BASE,
        gp106_sec2_control::{ResetStatus, TIMEOUT},
        gp10x_secure_transport::Sec2Preparation,
    };
    // Run the kernel wrapper with a simulated SEC2 and the actual Linux images.
    // 0 success, 1 publication refused, 2 bind timeout, 3 firmware rejection,
    // 4 wrong protection bounds, 5 PRI failure during load, 6 missing halt, 7 readback unavailable.
    // 8 incorrect instance, 9 reset scrub timeout, 10 zero WPR2 bounds on the wire,
    // 11 selector restore fails after an otherwise matching readback,
    // 12 WPR2 read access, 13 failed PRAMIN readback before SEC2 publication.
    // 14 POST no longer complete after prepare, 15 valid capacity changed.
    // 16 workspace moves after prepare, 17 list 6 is re-enabled.
    for fault in 0..18 {
        ACR_NOTES.with_borrow_mut(Vec::clear);
        let capture = CaptureId {
            generation: (fault as u64 + 2).try_into().unwrap(),
            ..id
        };
        let before = loader.calls;
        let inputs = request_inputs().unwrap();
        assert_eq!(loader.calls, before + 19);
        loader.fail_at = Some(before + 20);
        let mut r = unsafe {
            Reservation::acquire(
                &lease,
                &mut guard,
                OwnershipReport {
                    id: capture,
                    ..owner
                },
                ReservationSnapshot {
                    id: capture,
                    ..snapshot
                },
                ProtectionEvidence {
                    id: capture,
                    ..protections
                },
                request,
            )
        }
        .ok()
        .unwrap();
        unsafe { r.prepare(inputs, modes()) }.unwrap();
        HANDLES.with(|live| assert_eq!(live.get(), 8));
        // No GR access or second request before ACR readback is verified.
        assert!(matches!(
            unsafe { gp104_gr::bootstrap_context_controllers(&mut guard, &r) },
            Err(-22)
        ));
        assert_eq!(loader.calls, before + 19);
        loader.fail_at = None;
        let placement = r.firmware().unwrap().placement();
        assert!(r.verified_graphics(&mut guard).is_err());
        guard.io.clear_pramin_fixture();
        guard.io.registers.clear();
        parked(&mut guard.io);
        if fault == 16 {
            guard.io.registers.insert(0x619f04, 0x1fffe09);
        }
        if fault == 17 {
            guard.io.registers.insert(0x2630, 0x3f);
        }
        guard.io.registers.extend([
            (post, if fault == 14 { 0 } else { 2 }),
            (capacity_register, if fault == 15 { 0x206 } else { 0x208 }),
        ]);
        guard.io.descriptor.clear();
        guard.io.starts = 0;
        // Exercise the same selector transaction and original RM decoder as
        // gpu.rs. WPR's inclusive end adds 128 KiB - 1 to selector 3's data.
        // The reversed WPR2 bounds model an unused region, not a Max-Q trace.
        let raw_bound = |address: u64, selector| u32::try_from(address >> 8).unwrap() | selector;
        guard.io.wpr = (fault != 7).then_some([
            if fault == 12 { 0x1f0 } else { 0xf0 },
            0xc1,
            raw_bound(placement.protected, 2),
            raw_bound(placement.code - 0x2_0000 + (u64::from(fault == 4) << 12), 3),
            if fault == 10 { 4 } else { 0x1fff_fe04 },
            5,
            6,
            7,
        ]);
        guard.io.wpr_selector = 6;
        guard.io.wpr_queries.clear();
        guard.io.wpr_restore_fails = fault == 11;
        guard.io.bad_mailbox = fault == 3;
        guard.io.fail_pramin_readback = fault == 13;
        let rc = unsafe {
            r.start_acr(&mut guard, |io, instance| {
                assert_ne!(fault, 13, "publication after failed staging");
                // These tables were written in this transaction, before
                // the publisher was given their instance address.
                let pdb = (placement.instance + 0x1000) | 0xc00;
                assert_eq!(io.io.word_at(instance + 0x200), Some(pdb as u32));
                assert_eq!(io.io.word_at(instance + 0x204), Some((pdb >> 32) as u32));
                assert_eq!(instance, placement.instance);
                if fault == 1 {
                    return Err(-12);
                }
                io.io.registers.extend([
                    (BASE + 8, if fault == 2 { 0 } else { 8 }),
                    (BASE + 0xdc, 0x5000),
                    (BASE + 0x108, if fault == 5 { u32::MAX } else { 0x100 }),
                    (BASE + 0x100, if fault == 6 { 0 } else { 0x40 }),
                ]);
                Ok(Sec2Preparation {
                    published_instance: if fault == 8 {
                        instance + 4096
                    } else {
                        instance
                    },
                    reset: ResetStatus {
                        interface_scrub: Some(nv_rs_abi::NvStatus::OK),
                        engine_scrub: Some(if fault == 9 {
                            TIMEOUT
                        } else {
                            nv_rs_abi::NvStatus::OK
                        }),
                    },
                })
            })
        };
        let expected = match fault {
            0 => Ok(()),
            14 => Err(-11),
            15 | 16 => Err(-116),
            17 => Err(-16),
            1 => Err(-12),
            2 | 6 | 9 => Err(-110),
            _ => Err(-5),
        };
        assert_eq!(
            rc.map(|receipt| receipt.bounds()),
            expected.map(|()| (placement.protected, placement.code - 1)),
            "case {fault}",
        );
        if matches!(fault, 14..=17) {
            assert_eq!(guard.io.word_at(placement.shadow), None);
            assert_eq!(guard.io.word_at(placement.instance), None);
        }
        if matches!(fault, 8 | 9 | 13..=17) {
            assert_eq!(guard.io.starts, 0);
            assert!(guard.io.descriptor.is_empty());
        }
        let runtime = r.verified_runtime_layout(&mut guard, 0xeb100);
        assert_eq!(runtime.is_ok(), fault == 0);
        if fault == 0 {
            // USERD and its BAR1 tables must fit, but the live allocator
            // still needs to place them immediately below the ACR shadow.
            assert_eq!(runtime.unwrap().internal_cursor(), placement.shadow);
            assert!(matches!(
                r.verified_runtime_layout(&mut guard, 0x18_0000),
                Err(nv_rs_core::gpu::gp10x_secure_transport::residency::Error::Geometry)
            ));
        }
        let split = |v: u64| (v as u32, (v >> 32) as u32);
        let (start_lo, start_hi) = split(placement.protected);
        let (end_lo, end_hi) = split(placement.code - 1);
        let expected_notes: &[(u32, u32)] = match fault {
            0 => &[
                (0x4c47_0310, 0),
                (0x4c47_0312, start_lo),
                (0x4c47_0313, start_hi),
                (0x4c47_0314, end_lo),
                (0x4c47_0315, end_hi),
            ],
            4 => &[(0x4c47_0310, 0), (0x4c47_0311, 4)],
            7 | 11 => &[(0x4c47_0310, 0), (0x4c47_0316, 1)],
            10 | 12 => &[(0x4c47_0310, 0), (0x4c47_0311, 6)],
            _ => &[],
        };
        let span = guard.slot.occupied().unwrap();
        assert_eq!(span.start, placement.shadow);
        assert!(span.end >= placement.end);
        let mut expected = Vec::new();
        for address in [span.start, span.end, placement.protected, placement.code] {
            let code = 0x4c47_0320 + expected.len() as u32;
            expected.push((code, address as u32));
            expected.push((code + 1, (address >> 32) as u32));
        }
        if !matches!(fault, 13..=17) {
            expected.push((0x4c47_0328, 0));
        }
        expected.extend_from_slice(expected_notes);
        ACR_NOTES.with_borrow(|notes| assert_eq!(notes, &expected, "case {fault}"));

        assert_eq!(r.verified_graphics(&mut guard).is_ok(), fault == 0);
        assert!(guard.slot.occupied().is_some());
        if matches!(fault, 0 | 4 | 10 | 11 | 12) {
            assert_eq!(guard.io.wpr_queries, [2, 3, 0, 1, 4, 5, 0, 1, 6]);
        } else {
            assert!(guard.io.wpr_queries.is_empty());
        }
        if fault == 11 {
            assert!(guard.probe.recovery_required());
            assert!(unsafe { r.retire(&mut guard) }.is_err());
            assert!(guard.slot.occupied().is_some());
            // Only the synthetic backend can assert continuity here.
            guard.io.wpr_restore_fails = false;
            guard.probe.recover(&mut guard.io).unwrap();
        }
        assert_eq!(guard.io.wpr_selector, 6);
        assert_eq!(
            unsafe { r.start_acr(&mut guard, |_, _| panic!("retried")) },
            Err(-16)
        );
        if fault == 0 {
            assert_eq!(guard.io.starts, 1);
            assert_eq!(guard.io.descriptor.len(), 0x4c / 4);
            assert_eq!(guard.io.descriptor[9], 0x10000);
            assert_eq!(
                guard.io.registers[&(BASE + 0x54)],
                0x40000000 | ((placement.instance >> 12) as u32)
            );
        }
        unsafe { r.retire(&mut guard) }.unwrap();
        parked(&mut guard.io);
        guard
            .io
            .registers
            .extend([(post, 2), (capacity_register, 0x208)]);
    }
    HANDLES.with(|live| assert_eq!(live.get(), 0));
}

#[test]
fn pending_or_failed_display_return_excludes_kernel_grants() {
    use nv_rs_core::gpu::gp10x_secure_transport::residency::display::{
        Failure, Outcome, Supervisor,
    };
    let mut loader = Loader {
        calls: 0,
        fail_at: None,
        corrupt_method: false,
        malformed: None,
    };
    let ReservationFixture {
        mut guard,
        owner,
        snapshot,
        protections,
        request,
    } = posted_gp104(&mut loader);
    let lease = guard.gpu;
    let key = guard
        .slot
        .save_display(owner.id.generation, &mut guard.io)
        .unwrap();
    guard.slot.finish_display_save(&key, &mut guard.io).unwrap();
    let mut status = Supervisor {
        request_pending: true,
        ..Supervisor::default()
    };
    assert_eq!(
        guard.slot.return_display(&key, status, &mut guard.io),
        Ok(Outcome::Waiting)
    );
    for interrupted in [false, true] {
        if interrupted {
            status.request_pending = false;
            status.event_two_completed = true;
            assert_eq!(
                guard.slot.return_display(&key, status, &mut guard.io),
                Err(Failure::Io(nv_rs_abi::NvStatus::INVALID_ARGUMENT))
            );
        }
        let id = CaptureId {
            generation: 2.try_into().unwrap(),
            ..owner.id
        };
        let before = guard.io.clone();
        let refusal = unsafe {
            Reservation::acquire(
                &lease,
                &mut guard,
                OwnershipReport { id, ..owner },
                ReservationSnapshot { id, ..snapshot },
                ProtectionEvidence { id, ..protections },
                request,
            )
        };
        assert!(matches!(refusal, Err(-16)));
        assert_eq!(guard.io, before);
        assert!(guard.slot.occupied().is_none());
        assert_eq!(loader.calls, 0);
    }
}

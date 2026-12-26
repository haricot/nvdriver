//! Private probe windows and the first owner's bounded NVDEC scrub.
//! No direct ioctl entry point.
use super::{c_void, nv_rs_pci_read32, nv_rs_pci_write32};
use nv_rs_core::{
    fifo::load::{
        gp104::window::{Io, Storage, PMC_OFF, PMC_ON},
        SCHEDULING_DISABLE,
    },
    mmu::engine_cache::Owner,
    mmu::gp10x_probe::{self, INDEXED_VPR_SELECTOR_MASK, VPR_INDEX, WPR_INDEX},
};

unsafe extern "C" {
    pub(crate) fn nv_rs_os_busy_us(microseconds: u32);
    #[cfg(not(nv_rs_edu_guest))]
    pub(crate) fn nv_rs_os_sleep_us(microseconds: u32);
    #[cfg(not(nv_rs_edu_guest))]
    fn nv_rs_os_cpu_clock(which: u32) -> u64;
    #[cfg(not(nv_rs_edu_guest))]
    pub(crate) fn nv_rs_pci_gp104_runtime_current(pci: *mut c_void) -> i32;
    fn nv_rs_bringup_note(pci: *mut c_void, code: u32, value: u32);
}

type Check = unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32;

// Same allocation for the engine cache, protection snapshot and LSFM/ACR.
// All-zero devres storage represents an unused slot with null pointers.
struct Allocation {
    storage: Storage,
    pci: *mut c_void,
    console: *mut c_void,
    records: *const u8,
}

struct Window<'a> {
    records: Option<&'a [u8]>,
    pci: *mut c_void,
    console: *mut c_void,
    check: Check,
    nvdec_mode: u32,
    vram_check: bool,
    acr_check: bool,
    fecs_check: bool,
    fifo: Option<Owner>,
    lost: bool,
}

impl Window<'_> {
    // The exclusive PCI adapter reports ESTALE if BAR0 moved. A write may
    // already have taken effect, so reject every subsequent access too.
    fn access(&mut self, rc: i32) -> Result<(), i32> {
        if self.nvdec_qualify() && rc == -116 {
            self.lost = true;
        }
        if rc == 0 {
            Ok(())
        } else {
            Err(rc)
        }
    }
}

impl Io for Window<'_> {
    fn nvdec_observe(&self) -> bool {
        self.nvdec_mode != 0
    }

    fn nvdec_capacity(&self) -> bool {
        matches!(self.nvdec_mode, 2 | 3)
    }

    fn nvdec_qualify(&self) -> bool {
        self.nvdec_mode == 3
    }

    fn lsfm_records(&self) -> Option<&[u8]> {
        self.records
    }

    fn bind_fifo(&mut self, owner: Owner) -> Result<(), i32> {
        self.owned()?;
        if !self.nvdec_qualify() || self.fifo.is_some() {
            self.lost = true;
            return Err(-116);
        }
        self.fifo = Some(owner);
        Ok(())
    }

    fn fifo_owner(&self) -> Option<Owner> {
        self.fifo.filter(|_| !self.lost)
    }

    fn switch_nvdec(&mut self, enable: bool) -> Result<(), i32> {
        use gp10x_probe::Io as _;
        use nv_rs_core::gpu::nvdec_hs_run::PMC_ENABLE;
        if !self.nvdec_capacity() || (self.nvdec_qualify() && self.fifo_owner().is_none()) {
            return Err(-95);
        }
        self.owned()?;
        let (before, after) = if enable {
            (PMC_OFF, PMC_ON)
        } else {
            (PMC_ON, PMC_OFF)
        };
        if self.read32(PMC_ENABLE)? != before {
            self.lost = true;
            return Err(-116);
        }
        self.owned()?;
        // _nv041568rm. Never expose PMC via the general writer.
        let rc = unsafe { nv_rs_pci_write32(self.pci, PMC_ENABLE.into(), after) };
        unsafe { nv_rs_os_busy_us(2) };
        self.access(rc)
    }

    fn owned(&mut self) -> Result<(), i32> {
        if self.lost {
            return Err(-116);
        }
        let rc = unsafe { (self.check)(self.pci, self.console) };
        if rc == 0 {
            Ok(())
        } else {
            self.lost = self.nvdec_capacity();
            Err(rc)
        }
    }
    fn note(&mut self, index: u32, value: u32) {
        unsafe { nv_rs_bringup_note(self.pci, 0x4c470d00 + index, value) };
    }
    fn scrub_note(&mut self, index: u32, value: u32) {
        unsafe { nv_rs_bringup_note(self.pci, 0x4c470e00 + index, value) };
    }
}

impl gp10x_probe::Io for Window<'_> {
    type Error = i32;
    fn read32(&mut self, reg: u32) -> Result<u32, i32> {
        if self.lost {
            return Err(-116);
        }
        if (0x84000..0x85000).contains(&reg) {
            match reg {
                0x84108 | 0x8412c if self.nvdec_capacity() => (),
                0x84008 | 0x84018 | 0x8401c | 0x84040 | 0x84044 | 0x84048 | 0x84100 | 0x8410c
                | 0x84240 | 0x84294 | 0x84624
                    if self.nvdec_qualify() => {}
                _ => return Err(-22),
            }
        }
        let mut word = 0;
        let rc = unsafe { nv_rs_pci_read32(self.pci, reg.into(), &mut word) };
        self.access(rc)?;
        Ok(word)
    }

    fn write32(&mut self, reg: u32, value: u32) -> Result<(), i32> {
        match reg {
            SCHEDULING_DISABLE if value <= 0x7f => (),
            WPR_INDEX if value <= 5 => (),
            // The window only uses 3 to restore a cursor saved at 3.
            VPR_INDEX if value <= INDEXED_VPR_SELECTOR_MASK => (),
            _ => return Err(-22),
        }
        self.owned()?;
        let rc = unsafe { nv_rs_pci_write32(self.pci, reg.into(), value) };
        self.access(rc)
    }
}

/// # Safety
/// Called synchronously on the exact retained 0000:01:00.0 probe after
/// PCI drain and fbcon registration. The C owner provides one exclusive
/// zeroed, aligned 4 KiB devres allocation and a lifetime-matched check.
/// No competing IRQ, RM client, PM transition or bus master is permitted.
/// Mode 3 requires the C owner to retain the verified production image,
/// the exact immutable five 192-byte LS records, exclusive BAR0 and
/// PCI configuration lock throughout the call. Keep both files alive
/// on success until the device resource is retired.
/// No mode exposes a Falcon writer or a hardware authentication verdict.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_window(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *mut c_void,
    check: Option<Check>,
    nvdec_mode: u32,
    records: *const u8,
) -> i32 {
    const _: () = assert!(core::mem::size_of::<Allocation>() <= 4096);
    let Some(check) = check else { return -22 };
    if nvdec_mode > 3
        || pci.is_null()
        || console.is_null()
        || memory.is_null()
        || !memory.cast::<Allocation>().is_aligned()
        || (nvdec_mode == 3) == records.is_null()
    {
        return -22;
    }
    let slot = unsafe { &mut *memory.cast::<Allocation>() };
    if !slot.pci.is_null() {
        return -16;
    }
    slot.pci = pci;
    slot.console = console;
    slot.records = records;
    slot.storage
        .run(&mut Window {
            records: (!records.is_null())
                .then(|| unsafe { core::slice::from_raw_parts(records, 5 * 192) }),
            pci,
            console,
            check,
            nvdec_mode,
            vram_check: false,
            acr_check: false,
            fecs_check: false,
            fifo: None,
            lost: false,
        })
        .err()
        .unwrap_or(0)
}

/// Recheck the retained *host* objects only. Never read or drive an engine.
///
/// # Safety
/// The caller holds the same device resources as nv_rs_gp104_window.
/// The completed slot must be immutable and live throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_provider_valid(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *const c_void,
    records: *const u8,
) -> i32 {
    if pci.is_null()
        || console.is_null()
        || records.is_null()
        || memory.is_null()
        || !memory.cast::<Allocation>().is_aligned()
    {
        return -22;
    }
    let slot = unsafe { &*memory.cast::<Allocation>() };
    if slot.pci != pci
        || slot.console != console
        || slot.records != records
        || !slot.storage.provider_retained()
    {
        return -116;
    }
    0
}

#[cfg(not(nv_rs_edu_guest))]
fn scrub_reg_allowed(reg: u32, write: bool) -> bool {
    if !write && (reg == 0 || (0x2_2700..0x2_2800).contains(&reg)) {
        return true;
    }
    if !write
        && matches!(
            reg,
            0x10_e5f4 | 0x10_e5fc | 0x8_4008 | 0x8_4044 | 0x8_4240 | 0x8_4294 | 0x8_4d00
        )
    {
        return true;
    }
    matches!(
        reg,
        0x200
            | 0x10_0cd0
            | 0x10_0cd4
            | 0x8_4014
            | 0x8_4040
            | 0x8_4048
            | 0x8_4084
            | 0x8_4100
            | 0x8_4104
            | 0x8_410c
            | 0x8_4180
            | 0x8_4184
            | 0x8_4188
            | 0x8_41c0
            | 0x8_41c4
            | 0x8_4624
    )
}

#[cfg(not(nv_rs_edu_guest))]
fn vram_reg_allowed(reg: u32) -> bool {
    reg == 0x1700 || ((0x70_0000..0x70_0040).contains(&reg) && reg & 3 == 0)
}

#[cfg(not(nv_rs_edu_guest))]
impl nv_rs_core::fifo::load::gp104::window::ScrubIo for Window<'_> {
    fn delay_us(&mut self, microseconds: u32) {
        unsafe { nv_rs_os_busy_us(microseconds) };
    }

    fn sleep_ms(&mut self, milliseconds: u32) {
        unsafe { nv_rs_os_sleep_us(milliseconds.saturating_mul(1000)) };
    }

    fn monotonic_ns(&mut self) -> u64 {
        unsafe { nv_rs_os_cpu_clock(3) }
    }

    fn scrub_read32(&mut self, reg: u32) -> Result<u32, i32> {
        if self.lost {
            return Err(-116);
        }
        if !scrub_reg_allowed(reg, false)
            && !(self.vram_check && vram_reg_allowed(reg))
            && !(self.acr_check
                && nv_rs_core::gpu::gp104_acr_lifecycle::acr_reg_allowed(reg, false))
            && !(self.fecs_check
                && nv_rs_core::gpu::gp104_fecs_lifecycle::fecs_reg_allowed(reg, false))
        {
            return Err(-22);
        }
        let mut word = 0;
        let rc = unsafe { nv_rs_pci_read32(self.pci, reg.into(), &mut word) };
        self.access(rc)?;
        Ok(word)
    }

    fn scrub_write32(&mut self, reg: u32, value: u32) -> Result<(), i32> {
        if !scrub_reg_allowed(reg, true)
            && !(self.vram_check && vram_reg_allowed(reg))
            && !(self.acr_check && nv_rs_core::gpu::gp104_acr_lifecycle::acr_reg_allowed(reg, true))
            && !(self.fecs_check
                && nv_rs_core::gpu::gp104_fecs_lifecycle::fecs_reg_allowed(reg, true))
        {
            return Err(-22);
        }
        self.owned()?;
        let rc = unsafe { nv_rs_pci_write32(self.pci, reg.into(), value) };
        self.access(rc)
    }
}

// Both paths use the same write allowlist. Each selector, scheduler,
// PMC and Falcon write goes through owned() immediately before BAR0.
#[cfg(not(nv_rs_edu_guest))]
fn scrub_window(
    pci: *mut c_void,
    console: *mut c_void,
    check: Check,
    records: &[u8],
) -> Window<'_> {
    Window {
        records: Some(records),
        pci,
        console,
        check,
        nvdec_mode: 3,
        vram_check: false,
        acr_check: false,
        fecs_check: false,
        fifo: None,
        lost: false,
    }
}

/// # Safety
/// The first RM owner holds the powered PCI runtime lease after DMA drain,
/// the same task's configuration lock and the GPU operation mutex. Storage
/// is private, initially zeroed and retained on uncertainty. The immutable
/// slices were copied from the verified firmware before display handoff.
#[cfg(not(nv_rs_edu_guest))]
pub(crate) unsafe fn initial_scrub(
    pci: *mut c_void,
    storage: &mut Storage,
    records: &[u8; 960],
    blob: &[u8; 3840],
    arena: nv_rs_core::fifo::load::gp104::window::InitialArena,
) -> Result<nv_rs_core::fifo::load::gp104::window::InitialScrubReport, i32> {
    unsafe extern "C" fn current(pci: *mut c_void, _: *mut c_void) -> i32 {
        // SAFETY: this synchronous callback borrows the pinned runtime
        // lease. The PCI adapter checks task, power, BARs and DMA state.
        unsafe { nv_rs_pci_gp104_runtime_current(pci) }
    }

    if pci.is_null() {
        return Err(-22);
    }
    let mut window = scrub_window(pci, core::ptr::null_mut(), current, records);
    window.owned()?;
    let report = storage.reserve_first_owner(&mut window, blob, arena)?;
    window.owned()?;
    Ok(report)
}

/// Dedicated bounded signed NVDEC scrubber trial (`nvdec_mode == 4`).
/// Keeps `nv_rs_gp104_window` ABI unchanged.
///
/// # Safety
/// Same ownership, console, exclusive BAR0, PCI config lock, and lifetime
/// guarantees as [`nv_rs_gp104_window`] mode 3, plus a verified immutable
/// `scrubber` firmware slice of length `scrubber_len` (`3840` bytes).
#[cfg(not(nv_rs_edu_guest))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_scrub_window(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *mut c_void,
    check: Option<Check>,
    records: *const u8,
    scrubber: *const u8,
    scrubber_len: usize,
) -> i32 {
    let Some(check) = check else { return -22 };
    if pci.is_null()
        || console.is_null()
        || memory.is_null()
        || records.is_null()
        || scrubber.is_null()
        || scrubber_len == 0
        || scrubber_len > 65536
        || !memory.cast::<Allocation>().is_aligned()
    {
        return -22;
    }
    // SAFETY: the private probe supplies exclusive aligned storage.
    let slot = unsafe { &mut *memory.cast::<Allocation>() };
    if !slot.pci.is_null() {
        return -16;
    }
    slot.pci = pci;
    slot.console = console;
    slot.records = records;
    // SAFETY: C pins all five validated LS records through this call.
    let ls = unsafe { core::slice::from_raw_parts(records, 5 * 192) };
    let mut window = scrub_window(pci, console, check, ls);
    // SAFETY: C pins the verified firmware for the entire trial.
    let blob = unsafe { core::slice::from_raw_parts(scrubber, scrubber_len) };
    slot.storage
        .run_scrub_trial(&mut window, blob)
        .map(|_| 0)
        .unwrap_or_else(|e| e)
}

/// Dedicated bounded scrub + safe-page PRAMIN VRAM roundtrip trial.
/// Keeps `nv_rs_gp104_window` and `nv_rs_gp104_scrub_window` ABI unchanged.
///
/// # Safety
/// Same ownership, console, exclusive BAR0, PCI config lock, lifetime, and
/// immutable `scrubber` firmware guarantees as [`nv_rs_gp104_scrub_window`].
#[cfg(not(nv_rs_edu_guest))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_vram_check_window(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *mut c_void,
    check: Option<Check>,
    records: *const u8,
    scrubber: *const u8,
    scrubber_len: usize,
) -> i32 {
    let Some(check) = check else { return -22 };
    if pci.is_null()
        || console.is_null()
        || memory.is_null()
        || records.is_null()
        || scrubber.is_null()
        || scrubber_len == 0
        || scrubber_len > 65536
        || !memory.cast::<Allocation>().is_aligned()
    {
        return -22;
    }
    let slot = unsafe { &mut *memory.cast::<Allocation>() };
    if !slot.pci.is_null() {
        return -16;
    }
    slot.pci = pci;
    slot.console = console;
    slot.records = records;
    let mut window = Window {
        records: Some(unsafe { core::slice::from_raw_parts(records, 5 * 192) }),
        pci,
        console,
        check,
        nvdec_mode: 3,
        vram_check: true,
        acr_check: false,
        fecs_check: false,
        fifo: None,
        lost: false,
    };
    let blob = unsafe { core::slice::from_raw_parts(scrubber, scrubber_len) };
    slot.storage
        .run_vram_check_trial(&mut window, blob)
        .map(|_| 0)
        .unwrap_or_else(|e| e)
}

#[cfg(not(nv_rs_edu_guest))]
#[repr(C)]
pub struct AcrSlice {
    pub ptr: *const u8,
    pub len: usize,
}

/// Dedicated bounded scrub + 3-client `linux-firmware` SEC2 ACR load/unload trial.
/// Keeps all prior window ABIs unchanged. Caller passes a zeroed heap workspace
/// of size `size_of::<AcrWorkspace>()` (`352256` bytes) and exactly 15 immutable
/// verified firmware slices.
///
/// # Safety
/// Same ownership, console, exclusive BAR0, PCI config lock, lifetime, and
/// immutable firmware guarantees as [`nv_rs_gp104_scrub_window`].
#[cfg(not(nv_rs_edu_guest))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_acr_check_window(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *mut c_void,
    check: Option<Check>,
    records: *const u8,
    scrubber: *const u8,
    scrubber_len: usize,
    slices: *const AcrSlice,
    workspace: *mut c_void,
    workspace_len: usize,
) -> i32 {
    use nv_rs_core::gpu::gp104_acr_lifecycle::{AcrFirmwareSet, AcrWorkspace};

    let Some(check) = check else { return -22 };
    if pci.is_null()
        || console.is_null()
        || memory.is_null()
        || records.is_null()
        || scrubber.is_null()
        || scrubber_len == 0
        || scrubber_len > 65536
        || slices.is_null()
        || workspace.is_null()
        || workspace_len != core::mem::size_of::<AcrWorkspace>()
        || !memory.cast::<Allocation>().is_aligned()
        || !workspace.cast::<AcrWorkspace>().is_aligned()
    {
        return -22;
    }
    let slice_arr = unsafe { core::slice::from_raw_parts(slices, 15) };
    let mut parts: [&[u8]; 15] = [&[]; 15];
    for (i, s) in slice_arr.iter().enumerate() {
        if s.ptr.is_null() || s.len == 0 || s.len > 262_144 {
            return -22;
        }
        parts[i] = unsafe { core::slice::from_raw_parts(s.ptr, s.len) };
    }
    let acr_fw = AcrFirmwareSet {
        fecs_bl: parts[0],
        fecs_inst: parts[1],
        fecs_data: parts[2],
        fecs_sig: parts[3],
        gpccs_bl: parts[4],
        gpccs_inst: parts[5],
        gpccs_data: parts[6],
        gpccs_sig: parts[7],
        sec2_desc: parts[8],
        sec2_image: parts[9],
        sec2_sig: parts[10],
        acr_bl: parts[11],
        acr_load: parts[12],
        acr_unload: parts[13],
        acr_unload_bl: parts[14],
    };
    let slot = unsafe { &mut *memory.cast::<Allocation>() };
    if !slot.pci.is_null() {
        return -16;
    }
    slot.pci = pci;
    slot.console = console;
    slot.records = records;
    let mut window = Window {
        records: Some(unsafe { core::slice::from_raw_parts(records, 5 * 192) }),
        pci,
        console,
        check,
        nvdec_mode: 3,
        vram_check: false,
        acr_check: true,
        fecs_check: false,
        fifo: None,
        lost: false,
    };
    let blob = unsafe { core::slice::from_raw_parts(scrubber, scrubber_len) };
    let ws = unsafe { &mut *workspace.cast::<AcrWorkspace>() };
    slot.storage
        .run_acr_check_trial(&mut window, blob, &acr_fw, ws)
        .map(|_| 0)
        .unwrap_or_else(|e| e)
}

/// Dedicated bounded scrub + ACR load -> GR non-context init -> SEC2 LS ->
/// FECS/GPCCS bootstrap -> `FECS_READY` + `FECS_CONTEXT_BYTES` -> clean reverse
/// teardown -> PMU ACR unload (`0x1d`) trial.
/// Keeps all prior window ABIs unchanged.
///
/// # Safety
/// Same ownership, console, exclusive BAR0, PCI config lock, lifetime, and
/// immutable firmware guarantees as [`nv_rs_gp104_acr_check_window`], plus
/// validated immutable `gr_nonctx` (`sw_nonctx.bin`) bytes.
#[cfg(not(nv_rs_edu_guest))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_fecs_check_window(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *mut c_void,
    check: Option<Check>,
    records: *const u8,
    scrubber: *const u8,
    scrubber_len: usize,
    slices: *const AcrSlice,
    gr_nonctx: *const u8,
    gr_nonctx_len: usize,
    workspace: *mut c_void,
    workspace_len: usize,
) -> i32 {
    use nv_rs_core::gpu::gp104_acr_lifecycle::{AcrFirmwareSet, AcrWorkspace};

    let Some(check) = check else { return -22 };
    if pci.is_null()
        || console.is_null()
        || memory.is_null()
        || records.is_null()
        || scrubber.is_null()
        || scrubber_len == 0
        || scrubber_len > 65536
        || slices.is_null()
        || gr_nonctx.is_null()
        || gr_nonctx_len == 0
        || gr_nonctx_len > 65536
        || workspace.is_null()
        || workspace_len != core::mem::size_of::<AcrWorkspace>()
        || !memory.cast::<Allocation>().is_aligned()
        || !workspace.cast::<AcrWorkspace>().is_aligned()
    {
        return -22;
    }
    let slice_arr = unsafe { core::slice::from_raw_parts(slices, 15) };
    let mut parts: [&[u8]; 15] = [&[]; 15];
    for (i, s) in slice_arr.iter().enumerate() {
        if s.ptr.is_null() || s.len == 0 || s.len > 262_144 {
            return -22;
        }
        parts[i] = unsafe { core::slice::from_raw_parts(s.ptr, s.len) };
    }
    let acr_fw = AcrFirmwareSet {
        fecs_bl: parts[0],
        fecs_inst: parts[1],
        fecs_data: parts[2],
        fecs_sig: parts[3],
        gpccs_bl: parts[4],
        gpccs_inst: parts[5],
        gpccs_data: parts[6],
        gpccs_sig: parts[7],
        sec2_desc: parts[8],
        sec2_image: parts[9],
        sec2_sig: parts[10],
        acr_bl: parts[11],
        acr_load: parts[12],
        acr_unload: parts[13],
        acr_unload_bl: parts[14],
    };
    let slot = unsafe { &mut *memory.cast::<Allocation>() };
    if !slot.pci.is_null() {
        return -16;
    }
    slot.pci = pci;
    slot.console = console;
    slot.records = records;
    let mut window = Window {
        records: Some(unsafe { core::slice::from_raw_parts(records, 5 * 192) }),
        pci,
        console,
        check,
        nvdec_mode: 3,
        vram_check: false,
        acr_check: false,
        fecs_check: true,
        fifo: None,
        lost: false,
    };
    let blob = unsafe { core::slice::from_raw_parts(scrubber, scrubber_len) };
    let nonctx = unsafe { core::slice::from_raw_parts(gr_nonctx, gr_nonctx_len) };
    let ws = unsafe { &mut *workspace.cast::<AcrWorkspace>() };
    let mut fecs_report = nv_rs_core::gpu::gp104_fecs_lifecycle::FecsTrialReport::empty();
    slot.storage
        .run_fecs_check_trial_into(&mut window, blob, &acr_fw, nonctx, ws, &mut fecs_report)
        .map(|_| 0)
        .unwrap_or_else(|e| e)
}

/// Dedicated bounded Phase 5 Golden Context GR trial (`gp104_golden_check`).
///
/// Reuses `fecs_reg_allowed` (no new allowlisted MMIO registers) and requires
/// 3 verified immutable golden firmware slices (`sw_ctx`, `sw_bundle_init`,
/// `sw_method_init`) in addition to the 15 ACR + `sw_nonctx.bin` slices.
///
/// # Safety
/// Caller pins the PCI and console lease, firmware slices and exclusive
/// zeroed storage and workspace through return. The optional shadow is a
/// separate writable allocation owned by the pending provider.
#[cfg(not(nv_rs_edu_guest))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nv_rs_gp104_golden_check_window(
    pci: *mut c_void,
    console: *mut c_void,
    memory: *mut c_void,
    check: Option<Check>,
    records: *const u8,
    scrubber: *const u8,
    scrubber_len: usize,
    slices: *const AcrSlice,
    gr_nonctx: *const u8,
    gr_nonctx_len: usize,
    golden_slices: *const AcrSlice,
    workspace: *mut c_void,
    workspace_len: usize,
    shadow: *mut u8,
    shadow_len: usize,
) -> i32 {
    use nv_rs_core::gpu::gp104_acr_lifecycle::{AcrFirmwareSet, AcrWorkspace};
    use nv_rs_core::gpu::gp104_fecs_lifecycle::{GoldenFirmwareSet, GoldenTrialReport};

    let Some(check) = check else { return -22 };
    if pci.is_null()
        || console.is_null()
        || memory.is_null()
        || records.is_null()
        || scrubber.is_null()
        || scrubber_len == 0
        || scrubber_len > 65536
        || slices.is_null()
        || gr_nonctx.is_null()
        || gr_nonctx_len == 0
        || gr_nonctx_len > 65536
        || golden_slices.is_null()
        || workspace.is_null()
        || workspace_len != core::mem::size_of::<AcrWorkspace>()
        || !memory.cast::<Allocation>().is_aligned()
        || !workspace.cast::<AcrWorkspace>().is_aligned()
    {
        return -22;
    }
    let shadow = if shadow.is_null() && shadow_len == 0 {
        None
    } else if !shadow.is_null()
        && shadow_len == nv_rs_core::gpu::gp104_fecs_lifecycle::GOLDEN_MAX_CTX_ALLOC as usize
    {
        // SAFETY: The C probe owns this disjoint, zeroed allocation until
        // commit or failure. No pointer is retained by the Rust window.
        Some(unsafe { core::slice::from_raw_parts_mut(shadow, shadow_len) })
    } else {
        return -22;
    };
    let slice_arr = unsafe { core::slice::from_raw_parts(slices, 15) };
    let mut parts: [&[u8]; 15] = [&[]; 15];
    for (i, s) in slice_arr.iter().enumerate() {
        if s.ptr.is_null() || s.len == 0 || s.len > 262_144 {
            return -22;
        }
        parts[i] = unsafe { core::slice::from_raw_parts(s.ptr, s.len) };
    }
    let g_arr = unsafe { core::slice::from_raw_parts(golden_slices, 3) };
    let mut g_parts: [&[u8]; 3] = [&[]; 3];
    for (i, s) in g_arr.iter().enumerate() {
        if s.ptr.is_null() || s.len == 0 || s.len > 65536 {
            return -22;
        }
        g_parts[i] = unsafe { core::slice::from_raw_parts(s.ptr, s.len) };
    }
    let acr_fw = AcrFirmwareSet {
        fecs_bl: parts[0],
        fecs_inst: parts[1],
        fecs_data: parts[2],
        fecs_sig: parts[3],
        gpccs_bl: parts[4],
        gpccs_inst: parts[5],
        gpccs_data: parts[6],
        gpccs_sig: parts[7],
        sec2_desc: parts[8],
        sec2_image: parts[9],
        sec2_sig: parts[10],
        acr_bl: parts[11],
        acr_load: parts[12],
        acr_unload: parts[13],
        acr_unload_bl: parts[14],
    };
    let golden_fw = GoldenFirmwareSet {
        sw_ctx: g_parts[0],
        sw_bundle_init: g_parts[1],
        sw_method_init: g_parts[2],
    };
    let slot = unsafe { &mut *memory.cast::<Allocation>() };
    if !slot.pci.is_null() {
        return -16;
    }
    slot.pci = pci;
    slot.console = console;
    slot.records = records;
    let mut window = Window {
        records: Some(unsafe { core::slice::from_raw_parts(records, 5 * 192) }),
        pci,
        console,
        check,
        nvdec_mode: 3,
        vram_check: false,
        acr_check: false,
        fecs_check: true,
        fifo: None,
        lost: false,
    };
    let blob = unsafe { core::slice::from_raw_parts(scrubber, scrubber_len) };
    let nonctx = unsafe { core::slice::from_raw_parts(gr_nonctx, gr_nonctx_len) };
    let ws = unsafe { &mut *workspace.cast::<AcrWorkspace>() };
    let mut golden_report = GoldenTrialReport::empty();
    slot.storage
        .run_residency_check_trial_into(
            &mut window,
            blob,
            &acr_fw,
            nonctx,
            &golden_fw,
            ws,
            &mut golden_report,
            shadow,
        )
        .map(|_| 0)
        .unwrap_or_else(|e| e)
}

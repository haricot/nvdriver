//! GP104 CPU firmware assembly and verified upload into caller-owned VRAM.
#![allow(dead_code)]
use core::{ffi::c_void, ptr::NonNull};
use crate::{firmware_pack::PascalFirmwareBytes, gpu::LockedGpuRegisters};
use nv_rs_core::{gpu::gp10x_secure_transport::{self as transport, Image, Placement, StageError}, mmu::pramin, rmapi::gp10x_layout::Projection};
use nv_rs_core::gpu::{
    gp10x_firmware::{PascalChip, Role}, gp107_acr::AcrFirmware,
    gp107_wpr::{self, GraphicsFirmware, Sec2Firmware},
};

const REGION: u32 = transport::REGION as u32;

pub(crate) struct SignatureModes {
    pub sec2_debug: bool,
    pub pmu_debug: bool,
}

impl pramin::Registers for LockedGpuRegisters {
    fn read32(&mut self, offset: u32) -> Result<u32, nv_rs_abi::NvStatus> {
        nv_rs_core::gpu::registers::RegisterIo::read32(self, offset)
    }
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), nv_rs_abi::NvStatus> {
        nv_rs_core::gpu::registers::RegisterIo::write32(self, offset, value)
    }
}
unsafe extern "C" {
    fn nv_rs_rom_buffer_alloc(bytes: usize) -> *mut c_void;
    fn nv_rs_rom_buffer_free(buffer: *mut c_void);
}
struct Buffer { ptr: NonNull<u8>, size: usize }
impl Buffer {
    fn new(size: usize) -> Result<Self, i32> {
        if size == 0 || size > 16 * 1024 * 1024 { return Err(-22); }
        let ptr = NonNull::new(unsafe { nv_rs_rom_buffer_alloc(size) }.cast()).ok_or(-12)?;
        let mut result = Self { ptr, size };
        for byte in result.bytes_mut() { *byte = core::hint::black_box(0); }
        Ok(result)
    }
    fn bytes_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.size) }
    }
    fn bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.size) }
    }
}
impl Drop for Buffer {
    fn drop(&mut self) { unsafe { nv_rs_rom_buffer_free(self.ptr.as_ptr().cast()) } }
}
struct Graphics([PascalFirmwareBytes; 4]);
impl Graphics {
    unsafe fn request(pci: *mut c_void, chip: PascalChip, roles: [Role; 4]) -> Result<Self, i32> {
        Ok(Self(unsafe { [PascalFirmwareBytes::request(pci, chip, roles[0])?, PascalFirmwareBytes::request(pci, chip, roles[1])?, PascalFirmwareBytes::request(pci, chip, roles[2])?, PascalFirmwareBytes::request(pci, chip, roles[3])?] }))
    }
    fn borrow(&self) -> GraphicsFirmware<'_> {
        GraphicsFirmware { bootloader: self.0[0].bytes(), instructions: self.0[1].bytes(), data: self.0[2].bytes(), signature: self.0[3].bytes() }
    }
}
/// CPU buffers only; must never be treated as DMA mappings or reservations.
pub(crate) struct PreparedSecure {
    shadow: Buffer,
    load: Buffer,
    unload: Buffer,
    load_source: PascalFirmwareBytes,
    unload_source: PascalFirmwareBytes,
    load_boot: PascalFirmwareBytes,
    unload_boot: PascalFirmwareBytes,
    placement: Placement,
    graphics: Projection,
    tables: Buffer,
}
impl PreparedSecure {
    pub(crate) fn images(&self) -> (&[u8], &[u8], &[u8]) { (self.shadow.bytes(), self.load.bytes(), self.unload.bytes()) }
    pub(crate) fn bootloaders(&self) -> (&[u8], &[u8]) { (self.load_boot.bytes(), self.unload_boot.bytes()) }
    pub(crate) fn acr(&self, unload: bool) -> Result<AcrFirmware<'_>, i32> {
        let (source, boot) = if unload { (&self.unload_source, &self.unload_boot) } else { (&self.load_source, &self.load_boot) };
        AcrFirmware::parse(source.bytes(), boot.bytes()).map_err(|_| -22)
    }
    pub(crate) fn placement(&self) -> Placement { self.placement }

    pub(crate) fn graphics_projection(&self) -> Projection { self.graphics }

    /// # Safety
    /// The caller holds the entire placement for this GPU and serializes
    /// window access. Retain the reservation and window on partial failure.
    pub(crate) unsafe fn stage_load(&mut self, guard: &mut LockedGpuRegisters, window: &mut pramin::Window) -> Result<(), StageError> {
        let image = Image::Load { shadow: self.shadow.bytes(), code: self.load.bytes() };
        transport::stage(self.placement, image, self.tables.bytes_mut(), window, guard)
    }

    /// # Safety
    /// Same ownership as stage_load. SEC2 has retired its references to
    /// the shared code and instance before they are replaced for PMU.
    pub(crate) unsafe fn stage_unload(&mut self, guard: &mut LockedGpuRegisters, window: &mut pramin::Window) -> Result<(), StageError> {
        transport::stage(self.placement, Image::Unload { code: self.unload.bytes() }, self.tables.bytes_mut(), window, guard)
    }
}
/// Safety: live GP104 PCI token, sleepable context, no register lock.
/// The projection must belong to this device. Both signature selectors
/// must come from the corresponding Falcon for the same boot.
#[inline(never)]
pub(crate) unsafe fn prepare_gp104(pci: *mut c_void, projection: Projection, modes: SignatureModes) -> Result<PreparedSecure, i32> {
    let (placement, graphics) = Placement::split(projection).ok_or(-22)?;
    let shadow_address = placement.shadow;
    let protected_address = placement.protected;
    let chip = PascalChip::Gp104;
    let request = |role| unsafe { PascalFirmwareBytes::request(pci, chip, role) };
    let fecs = unsafe { Graphics::request(pci, chip, [Role::FecsBoot, Role::FecsInstructions, Role::FecsData, Role::FecsSignature])? };
    let gpccs = unsafe { Graphics::request(pci, chip, [Role::GpccsBoot, Role::GpccsInstructions, Role::GpccsData, Role::GpccsSignature])? };
    let descriptor = request(Role::Sec2Descriptor)?;
    let image = request(Role::Sec2Image)?;
    let signature = request(Role::Sec2Signature)?;
    let mut shadow = Buffer::new(REGION as usize)?;
    let used = gp107_wpr::compose(fecs.borrow(), gpccs.borrow(), Sec2Firmware { descriptor: descriptor.bytes(), image: image.bytes(), signature: signature.bytes() }, protected_address, shadow.bytes_mut()).map_err(|_| -22)?;
    if used != REGION { return Err(-22); }
    let load_boot = request(Role::AcrBoot)?;
    let load_source = request(Role::AcrLoad)?;
    let acr = AcrFirmware::parse(load_source.bytes(), load_boot.bytes()).map_err(|_| -22)?;
    let mut load = Buffer::new(acr.image_size())?;
    acr.prepare_load(shadow_address, protected_address, REGION, modes.sec2_debug, load.bytes_mut()).map_err(|_| -22)?;
    let unload_boot = request(Role::AcrUnloadBoot)?;
    let unload_source = request(Role::AcrUnload)?;
    let acr = AcrFirmware::parse(unload_source.bytes(), unload_boot.bytes()).map_err(|_| -22)?;
    let mut unload = Buffer::new(acr.image_size())?;
    acr.prepare_unload(modes.pmu_debug, unload.bytes_mut()).map_err(|_| -22)?;
    // Validate *both* footprints before the first transfer. The signed unload
    // must fit even if it is larger than the load.
    let mut tables = Buffer::new(transport::INSTANCE_BYTES)?;
    for bytes in [load.size, unload.size] {
        if !bytes.is_multiple_of(4) || placement.instance_image(bytes, tables.bytes_mut()).is_none() {
            return Err(-22);
        }
    }
    Ok(PreparedSecure { shadow, load, unload, load_source, unload_source, load_boot, unload_boot, placement, graphics, tables })
}

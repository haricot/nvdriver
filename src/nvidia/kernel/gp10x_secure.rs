//! CPU-only secure firmware preparation. No GPU mappings or MMIO are created.
#![allow(dead_code)]
use core::{ffi::c_void, ptr::NonNull};
use crate::firmware_pack::PascalFirmwareBytes;
use nv_rs_core::{gpu::{gp10x_firmware::{PascalChip, Role}, gp107_acr::AcrFirmware, gp107_wpr::{self, GraphicsFirmware, Sec2Firmware}}, mmu::vram::LegacyVramLayout};

const REGION: u32 = 0x40000;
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
    shadow_address: u64,
    protected_address: u64,
}
impl PreparedSecure {
    pub(crate) fn images(&self) -> (&[u8], &[u8], &[u8]) { (self.shadow.bytes(), self.load.bytes(), self.unload.bytes()) }
    pub(crate) fn bootloaders(&self) -> (&[u8], &[u8]) { (self.load_boot.bytes(), self.unload_boot.bytes()) }
    pub(crate) fn acr(&self, unload: bool) -> Result<AcrFirmware<'_>, i32> {
        let (source, boot) = if unload { (&self.unload_source, &self.unload_boot) } else { (&self.load_source, &self.load_boot) };
        AcrFirmware::parse(source.bytes(), boot.bytes()).map_err(|_| -22)
    }
    pub(crate) fn addresses(&self) -> (u64, u64) { (self.shadow_address, self.protected_address) }
}
/// Safety: live GP104 PCI token, sleepable context, no register lock.
/// The caller supplies candidate addresses, not proof of allocator ownership.
/// This does not reserve VRAM, map DMA, or authenticate firmware.
#[inline(never)]
pub(crate) unsafe fn prepare_gp104(pci: *mut c_void, layout: LegacyVramLayout, shadow_address: u64, debug_device: bool) -> Result<PreparedSecure, i32> {
    let protected_address = shadow_address.checked_add(u64::from(REGION)).ok_or(-22)?;
    let end = protected_address.checked_add(u64::from(REGION)).ok_or(-22)?;
    if shadow_address & (u64::from(REGION) - 1) != 0 || shadow_address < layout.internal_floor() || end > layout.internal_cursor() { return Err(-22); }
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
    acr.prepare_load(shadow_address, protected_address, REGION, debug_device, load.bytes_mut()).map_err(|_| -22)?;
    let unload_boot = request(Role::AcrUnloadBoot)?;
    let unload_source = request(Role::AcrUnload)?;
    let acr = AcrFirmware::parse(unload_source.bytes(), unload_boot.bytes()).map_err(|_| -22)?;
    let mut unload = Buffer::new(acr.image_size())?;
    acr.prepare_unload(debug_device, unload.bytes_mut()).map_err(|_| -22)?;
    Ok(PreparedSecure { shadow, load, unload, load_source, unload_source, load_boot, unload_boot, shadow_address, protected_address })
}

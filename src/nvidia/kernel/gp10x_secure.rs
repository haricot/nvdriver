//! GP104 CPU firmware assembly and verified upload into caller-owned VRAM.
#![allow(dead_code)]
use crate::firmware_pack::PascalFirmwareBytes;
use core::{ffi::c_void, ptr::NonNull};
use nv_rs_core::gpu::gp10x_secure_transport::{self as transport, Image, Placement};
use nv_rs_core::gpu::{
    gp107_acr::AcrFirmware,
    gp107_wpr::{self, GraphicsFirmware, Sec2Firmware},
    gp10x_firmware::{PascalChip, Role},
};

const REGION: u32 = transport::REGION as u32;

pub(crate) struct SignatureModes {
    pub sec2_debug: bool,
    pub pmu_debug: bool,
}

unsafe extern "C" {
    fn nv_rs_rom_buffer_alloc(bytes: usize) -> *mut c_void;
    fn nv_rs_rom_buffer_free(buffer: *mut c_void);
}
struct Buffer {
    ptr: NonNull<u8>,
    size: usize,
}
impl Buffer {
    fn new(size: usize) -> Result<Self, i32> {
        if size == 0 || size > 16 * 1024 * 1024 {
            return Err(-22);
        }
        let ptr = NonNull::new(unsafe { nv_rs_rom_buffer_alloc(size) }.cast()).ok_or(-12)?;
        let mut result = Self { ptr, size };
        for byte in result.bytes_mut() {
            *byte = core::hint::black_box(0);
        }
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
    fn drop(&mut self) {
        unsafe { nv_rs_rom_buffer_free(self.ptr.as_ptr().cast()) }
    }
}
struct Graphics([PascalFirmwareBytes; 4]);
impl Graphics {
    unsafe fn request(pci: *mut c_void, chip: PascalChip, roles: [Role; 4]) -> Result<Self, i32> {
        Ok(Self(unsafe {
            [
                PascalFirmwareBytes::request(pci, chip, roles[0])?,
                PascalFirmwareBytes::request(pci, chip, roles[1])?,
                PascalFirmwareBytes::request(pci, chip, roles[2])?,
                PascalFirmwareBytes::request(pci, chip, roles[3])?,
            ]
        }))
    }
    fn borrow(&self) -> GraphicsFirmware<'_> {
        GraphicsFirmware {
            bootloader: self.0[0].bytes(),
            instructions: self.0[1].bytes(),
            data: self.0[2].bytes(),
            signature: self.0[3].bytes(),
        }
    }
}
/// Requests sleep in first-open context. Release all Linux firmware handles
/// after the caller has sized or composed the image, including on failure.
#[inline(never)]
unsafe fn with_clients<T>(
    pci: *mut c_void,
    use_clients: impl FnOnce(
        GraphicsFirmware<'_>,
        GraphicsFirmware<'_>,
        Sec2Firmware<'_>,
    ) -> Result<T, i32>,
) -> Result<T, i32> {
    let chip = PascalChip::Gp104;
    let request = |role| unsafe { PascalFirmwareBytes::request(pci, chip, role) };
    let fecs = unsafe {
        Graphics::request(
            pci,
            chip,
            [
                Role::FecsBoot,
                Role::FecsInstructions,
                Role::FecsData,
                Role::FecsSignature,
            ],
        )?
    };
    let gpccs = unsafe {
        Graphics::request(
            pci,
            chip,
            [
                Role::GpccsBoot,
                Role::GpccsInstructions,
                Role::GpccsData,
                Role::GpccsSignature,
            ],
        )?
    };
    let descriptor = request(Role::Sec2Descriptor)?;
    let image = request(Role::Sec2Image)?;
    let signature = request(Role::Sec2Signature)?;
    use_clients(
        fecs.borrow(),
        gpccs.borrow(),
        Sec2Firmware {
            descriptor: descriptor.bytes(),
            image: image.bytes(),
            signature: signature.bytes(),
        },
    )
}

unsafe fn acr_files(
    pci: *mut c_void,
    image: Role,
    boot: Role,
) -> Result<(PascalFirmwareBytes, PascalFirmwareBytes), i32> {
    unsafe {
        Ok((
            PascalFirmwareBytes::request(pci, PascalChip::Gp104, image)?,
            PascalFirmwareBytes::request(pci, PascalChip::Gp104, boot)?,
        ))
    }
}

#[inline(never)]
unsafe fn acr_size(pci: *mut c_void, image: Role, boot: Role) -> Result<u32, i32> {
    let (source, boot) = unsafe { acr_files(pci, image, boot)? };
    let bytes = AcrFirmware::parse(source.bytes(), boot.bytes())
        .map_err(|_| -22)?
        .image_size();
    if bytes == 0 || !bytes.is_multiple_of(4) || bytes as u64 > transport::CODE_BYTES {
        return Err(-22);
    }
    Ok(bytes as u32)
}

/// Address-independent inputs from this GP104 PCI device. This phase may
/// run before the physical VRAM owner is available.
pub(crate) unsafe fn first_open_inputs(pci: *mut c_void) -> Result<[u32; 3], i32> {
    let region = unsafe {
        with_clients(pci, |fecs, gpccs, sec2| {
            gp107_wpr::region_bytes(fecs, gpccs, sec2).map_err(|_| -22)
        })?
    };
    if region != REGION {
        return Err(-22);
    }
    let load = unsafe { acr_size(pci, Role::AcrLoad, Role::AcrBoot)? };
    let unload = unsafe { acr_size(pci, Role::AcrUnload, Role::AcrUnloadBoot)? };
    // request() validates each GR table before returning its Linux handle.
    for role in [Role::NonContext, Role::Context, Role::Bundle, Role::Method] {
        drop(unsafe { PascalFirmwareBytes::request(pci, PascalChip::Gp104, role)? });
    }
    Ok([region, load, unload])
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
    tables: Buffer,
}
impl PreparedSecure {
    pub(crate) fn images(&self) -> (&[u8], &[u8], &[u8]) {
        (self.shadow.bytes(), self.load.bytes(), self.unload.bytes())
    }
    pub(crate) fn bootloaders(&self) -> (&[u8], &[u8]) {
        (self.load_boot.bytes(), self.unload_boot.bytes())
    }
    pub(crate) fn acr(&self, unload: bool) -> Result<AcrFirmware<'_>, i32> {
        let (source, boot) = if unload {
            (&self.unload_source, &self.unload_boot)
        } else {
            (&self.load_source, &self.load_boot)
        };
        AcrFirmware::parse(source.bytes(), boot.bytes()).map_err(|_| -22)
    }
    pub(crate) fn placement(&self) -> Placement {
        self.placement
    }

    pub(super) fn staging_parts(&mut self, unload: bool) -> (Image<'_>, &mut [u8]) {
        let image = if unload {
            Image::Unload {
                code: self.unload.bytes(),
            }
        } else {
            Image::Load {
                shadow: self.shadow.bytes(),
                code: self.load.bytes(),
            }
        };
        (image, self.tables.bytes_mut())
    }
}
/// Safety: live GP104 PCI token, sleepable context, no register lock.
/// The placement must belong to this device. Both signature selectors
/// must come from the corresponding Falcon for the same boot.
#[inline(never)]
pub(crate) unsafe fn prepare_gp104(
    pci: *mut c_void,
    placement: Placement,
    modes: SignatureModes,
) -> Result<PreparedSecure, i32> {
    let shadow_address = placement.shadow;
    let protected_address = placement.protected;
    let mut shadow = Buffer::new(REGION as usize)?;
    let used = unsafe {
        with_clients(pci, |fecs, gpccs, sec2| {
            gp107_wpr::compose(fecs, gpccs, sec2, protected_address, shadow.bytes_mut())
                .map_err(|_| -22)
        })?
    };
    if used != REGION {
        return Err(-22);
    }
    let (load_source, load_boot) = unsafe { acr_files(pci, Role::AcrLoad, Role::AcrBoot)? };
    let acr = AcrFirmware::parse(load_source.bytes(), load_boot.bytes()).map_err(|_| -22)?;
    let mut load = Buffer::new(acr.image_size())?;
    acr.prepare_load(
        shadow_address,
        protected_address,
        REGION,
        modes.sec2_debug,
        load.bytes_mut(),
    )
    .map_err(|_| -22)?;
    let (unload_source, unload_boot) =
        unsafe { acr_files(pci, Role::AcrUnload, Role::AcrUnloadBoot)? };
    let acr = AcrFirmware::parse(unload_source.bytes(), unload_boot.bytes()).map_err(|_| -22)?;
    let mut unload = Buffer::new(acr.image_size())?;
    acr.prepare_unload(modes.pmu_debug, unload.bytes_mut())
        .map_err(|_| -22)?;
    // Validate *both* footprints before the first transfer. The signed unload
    // must fit even if it is larger than the load.
    let mut tables = Buffer::new(transport::INSTANCE_BYTES)?;
    for bytes in [load.size, unload.size] {
        if !bytes.is_multiple_of(4)
            || placement
                .instance_image(bytes, tables.bytes_mut())
                .is_none()
        {
            return Err(-22);
        }
    }
    Ok(PreparedSecure {
        shadow,
        load,
        unload,
        load_source,
        unload_source,
        load_boot,
        unload_boot,
        placement,
        tables,
    })
}

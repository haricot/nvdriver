//! GP104 CPU firmware assembly and verified upload into caller-owned VRAM.
#![allow(dead_code)]
use crate::{firmware_pack::PascalFirmwareBytes, gp104_gr::NonContextInit, gpu::GpuLease};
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
impl AsMut<[u8]> for Buffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self.bytes_mut()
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

struct AcrFiles {
    source: PascalFirmwareBytes,
    boot: PascalFirmwareBytes,
    size: u32,
}

impl AcrFiles {
    fn parse(&self) -> Result<AcrFirmware<'_>, i32> {
        AcrFirmware::parse(self.source.bytes(), self.boot.bytes()).map_err(|_| -22)
    }

    #[inline(never)]
    unsafe fn request(pci: *mut c_void, unload: bool) -> Result<Self, i32> {
        let (image, boot) = if unload {
            (Role::AcrUnload, Role::AcrUnloadBoot)
        } else {
            (Role::AcrLoad, Role::AcrBoot)
        };
        let source = unsafe { PascalFirmwareBytes::request(pci, PascalChip::Gp104, image)? };
        let boot = unsafe { PascalFirmwareBytes::request(pci, PascalChip::Gp104, boot)? };
        let acr = AcrFirmware::parse(source.bytes(), boot.bytes()).map_err(|_| -22)?;
        let bytes = acr.image_size();
        if bytes == 0
            || !bytes.is_multiple_of(4)
            || bytes as u64 > transport::CODE_BYTES
            || (!unload && acr.dmem.end - acr.dmem.start < 0x23c)
        {
            return Err(-22);
        }
        // Validate the effective DMA range and the common Falcon IMEM format
        // for BOTH paths before any VRAM upload. HWCFG is checked again live.
        acr.boot_descriptor(transport::CODE_VA, &mut [0; 0x4c])
            .map_err(|_| -22)?;
        nv_rs_core::gpu::gp106_sec2_boot::Loader::new(
            acr.bootloader,
            acr.boot_address >> 8,
            511 * 64,
        )
        .map_err(|_| -22)?;
        Ok(Self {
            source,
            boot,
            size: bytes as u32,
        })
    }
}

/// A single first-open snapshot. No device addresses and no authority to stage.
/// The retained lease distinguishes a new probe at the same PCI address.
pub(crate) struct Inputs {
    gpu: GpuLease,
    // Consume the owned pieces in place. Moving the entire snapshot
    // through the first-open and firmware frames emits a kernel memcpy.
    shadow: Option<gp107_wpr::RelativeShadow<Buffer>>,
    load: Option<AcrFiles>,
    unload: Option<AcrFiles>,
    gr: Option<NonContextInit>,
    sizes: [u32; 3],
}

impl Inputs {
    pub(crate) fn sizes(&self) -> [u32; 3] {
        self.sizes
    }
}

/// # Safety
/// Caller holds runtime power on the GP104 in sleepable first-open context
/// outside the register lock. Request each Linux file once per attempt.
#[inline(never)]
pub(crate) unsafe fn first_open_inputs(lease: &GpuLease) -> Result<Inputs, i32> {
    let gpu = lease.try_clone()?;
    let pci = gpu.pci_token();
    let shadow = unsafe {
        with_clients(pci, |fecs, gpccs, sec2| {
            gp107_wpr::RelativeShadow::assemble(fecs, gpccs, sec2, Buffer::new(REGION as usize)?)
                .map_err(|_| -22)
        })?
    };
    let load = unsafe { AcrFiles::request(pci, false)? };
    let unload = unsafe { AcrFiles::request(pci, true)? };
    let gr = unsafe { NonContextInit::request(pci, true)? };
    Ok(Inputs {
        gpu,
        sizes: [REGION, load.size, unload.size],
        shadow: Some(shadow),
        load: Some(load),
        unload: Some(unload),
        gr: Some(gr),
    })
}

/// CPU buffers only; must never be treated as DMA mappings or reservations.
pub(crate) struct PreparedSecure {
    shadow: Buffer,
    load: Buffer,
    unload: Buffer,
    load_files: AcrFiles,
    unload_files: AcrFiles,
    gr: NonContextInit,
    placement: Placement,
    tables: Buffer,
}
impl PreparedSecure {
    pub(crate) fn images(&self) -> (&[u8], &[u8], &[u8]) {
        (self.shadow.bytes(), self.load.bytes(), self.unload.bytes())
    }
    pub(crate) fn bootloaders(&self) -> (&[u8], &[u8]) {
        (self.load_files.boot.bytes(), self.unload_files.boot.bytes())
    }
    pub(crate) fn acr(&self, unload: bool) -> Result<AcrFirmware<'_>, i32> {
        if unload {
            self.unload_files.parse()
        } else {
            self.load_files.parse()
        }
    }
    pub(crate) fn graphics(&self) -> &NonContextInit {
        &self.gr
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
/// Consume the snapshot only for a grant belonging to its retained probe.
/// Signature modes must match this powered generation (Reservation::prepare).
#[inline(never)]
pub(super) fn prepare_gp104(
    destination: &mut Option<PreparedSecure>,
    lease: &GpuLease,
    inputs: &mut Inputs,
    placement: Placement,
    modes: SignatureModes,
) -> Result<(), i32> {
    if !lease.same_owner(&inputs.gpu) {
        return Err(-19);
    }
    let shadow_address = placement.shadow;
    let protected_address = placement.protected;
    let shadow = inputs
        .shadow
        .take()
        .ok_or(-116)?
        .bind(protected_address)
        .map_err(|_| -22)?;
    let load_files = inputs.load.take().ok_or(-116)?;
    let unload_files = inputs.unload.take().ok_or(-116)?;
    let gr = inputs.gr.take().ok_or(-116)?;
    let acr = load_files.parse()?;
    let mut load = Buffer::new(acr.image_size())?;
    acr.prepare_load(
        shadow_address,
        protected_address,
        REGION,
        modes.sec2_debug,
        load.bytes_mut(),
    )
    .map_err(|_| -22)?;
    let acr = unload_files.parse()?;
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
    // Write directly to the pinned reservation. An aggregate return
    // followed by a move into Option emits a kernel memcpy.
    *destination = Some(PreparedSecure {
        shadow,
        load,
        unload,
        load_files,
        unload_files,
        gr,
        placement,
        tables,
    });
    Ok(())
}

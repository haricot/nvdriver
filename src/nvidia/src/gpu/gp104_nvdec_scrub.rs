//! GP104 MemorySystem +ca8, +cb8, +c78 and +c80. Offline replay only.
//! The transport supplies the Falcon's responses. No firmware is executed.
use super::{
    clock_gating, vpr_decode, Completion, Error, Falcon, Inputs, Io, MemorySystem, Pack,
    PredicateInputs, Range8be0, Workspace,
};
use crate::{
    gpu::{gp104_nvdec_ownership::Origin, gp104_nvdec_signature as signature},
    mmu::gp10x_reservations::{require_vpr_ready, validate_vpr_words, CaptureId},
};
use nv_rs_abi::NvStatus;

#[path = "gp104_nvdec_init.rs"]
pub mod init;
#[path = "gp104_nvdec_interrupt.rs"]
pub mod interrupt;
#[path = "gp104_nvdec_policy.rs"]
pub mod policy;
#[path = "gp104_nvdec_session.rs"]
pub mod session;

pub const SIZE: u32 = 0x10_e5f4;
pub const BASE: u32 = 0x10_e5fc;
/// OBJFUSE+168 (_nv029047rm) returns 0x21000 + (offset & 0xfff).
/// +cb8 passes 0x67c. +118 (_nv029004rm) maps ID 0xff00003d to
/// the same word through +100 and extracts bit zero.
pub const VPR_FUSE: u32 = 0x2_167c;

/// Preserve all bits across observations. A skipped base read differs from
/// reading a base of zero. The decoded upper endpoint is inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeRegisters {
    size: u32,
    base: Option<u32>,
}

impl RangeRegisters {
    /// GP104 +ca8 (_nv045505rm) is called even on a subsequent early exit
    /// from +cb8. It never consults the GV100 +cb0 or GPU+3b8.
    pub fn read<E>(mut read: impl FnMut(u32) -> Result<u32, E>) -> Result<Self, E> {
        let size = read(SIZE)?;
        let base = if size & 0xffff != 0 {
            Some(read(BASE)?)
        } else {
            None
        };
        Ok(Self { size, base })
    }

    pub const fn raw(self) -> (u32, Option<u32>) {
        (self.size, self.base)
    }

    pub fn decode(self) -> Range8be0 {
        let Some(base) = self.base else {
            return Range8be0::default();
        };
        let start = u64::from(base & 0xfffff) << 20;
        let bytes = u64::from(self.size & 0xffff) << 20;
        Range8be0 {
            valid: true,
            start,
            end: start + bytes - 1,
        }
    }
}

/// Object fields used by GP104 +cc0 (_nv045386rm). Neither field is a
/// substitute for a BAR read or for the physical framebuffer capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryObjects {
    pub gpu_1f70_byte_190a: Option<bool>,
    pub memory_manager_828: Option<u64>,
}

impl MemoryObjects {
    fn cc0(self) -> Result<bool, Error> {
        if self.gpu_1f70_byte_190a != Some(false) {
            return Ok(false);
        }
        Ok(self.memory_manager_828.ok_or(Error::MissingObject)? <= 0x9ff)
    }
}

/// Lines 0x4c0 and 0x4cf are diagnostics, not changes to the return byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub range: Range8be0,
    pub initial: Option<vpr_decode::Indexed>,
    pub run: bool,
    pub diagnostic_4c0: bool,
    pub diagnostic_4cf: bool,
}

/// _nv045404rm on HAL 0x1f. Use a simulated transport. The indexed VPR
/// reader writes its selectors and does not restore an inherited cursor.
/// The caller of this predicate (_nv045171rm) has additional preconditions.
pub fn scrub_predicate(
    io: &mut impl Io,
    inputs: PredicateInputs,
    memory: MemoryObjects,
) -> Result<Decision, Error> {
    let nvdec = inputs.nvdec.is_some_and(|nvdec| !nvdec.byte_50);
    // The closed register wrapper returns all ones without touching BAR0
    // when _nv031156rm denies access. Model that arithmetic here only.
    // The reservation path always rejects an actual all-ones reading.
    let range = RangeRegisters::read(|reg| {
        if inputs.gpu.byte_915 && !inputs.gpu.byte_918 {
            io.read32(reg)
        } else {
            Ok(u32::MAX)
        }
    })?;
    let mut decision = Decision {
        range: range.decode(),
        initial: None,
        run: false,
        diagnostic_4c0: false,
        diagnostic_4cf: false,
    };
    if inputs.gpu_4de4 != 0 || inputs.gpu_90e {
        return Ok(decision);
    }
    decision.initial = super::read_vpr(io, inputs.gpu, inputs.max_vpr_index_writes)?;
    let info = super::decode_vpr(decision.initial);
    if inputs.gpu_914 && (!info.enabled || info.start > info.end) {
        return Ok(decision);
    }
    // Both branches call OBJSEC2+438 (_nv055811rm, constant false).
    // A missing receiver cannot stand in for that call.
    if info.enabled {
        decision.diagnostic_4c0 = io.read32(VPR_FUSE)? & 1 == 0;
        inputs.sec2_byte_50.ok_or(Error::MissingObject)?;
        decision.diagnostic_4cf = !nvdec;
        decision.run = true;
    } else if nvdec {
        inputs.sec2_byte_50.ok_or(Error::MissingObject)?;
        decision.run = memory.cc0()?;
    }
    Ok(decision)
}

/// Opt in explicitly on a simulator. No BAR provider implements this trait.
pub trait ReplayIo: Io {
    fn capture_id(&self) -> CaptureId;
}

/// Cold Linux 580.178.04 path through _nv044439rm, +cc8 and +e90.
/// The constructor clears the allocation, byte +4078 and mode +407c.
/// It leaves the opaque value at +4080 alone. Never infer it from the
/// indexed VPR status, or copy it from a different initialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdRange {
    qword_4080: u64,
    pub console_query: bool,
}

impl ColdRange {
    /// _nv043993rm calls _nv045875rm. Only the low byte of GPU+4de4
    /// suppresses the OBJFUSE+118 query. Supply the word through the
    /// simulated fuse provider, including any aperture and JTAG handling.
    /// _nv049691rm in this Linux object always returns 0x56. Both normal
    /// exits set +4078 and leave mode zero with no descriptor at +4070.
    pub fn prepare(
        gpu_4de4: u16,
        qword_4080: u64,
        read_fuse: impl FnOnce(u32) -> Result<u32, NvStatus>,
    ) -> Result<Self, NvStatus> {
        let console_query = gpu_4de4 as u8 != 0 || read_fuse(VPR_FUSE)? & 1 != 0;
        Ok(Self {
            qword_4080,
            console_query,
        })
    }

    /// The two range calls at the start of _nv045889rm if this cold
    /// state survives until Load. +e98 writes only selectors 2 and 3.
    /// +ea0 (_nv046005rm) returns immediately in mode zero. Neither call
    /// establishes the result of the earlier NVDEC operation.
    pub fn replay_range(self, io: &mut impl ReplayIo) -> Result<(), Error> {
        super::vpr_range_write(io, None, self.qword_4080)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplayError {
    Driver(Error),
    Selection(signature::Error),
}

impl From<Error> for ReplayError {
    fn from(error: Error) -> Self {
        Self::Driver(error)
    }
}

impl From<NvStatus> for ReplayError {
    fn from(status: NvStatus) -> Self {
        Error::Provider(status).into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrubInputs {
    pub predicate: PredicateInputs,
    pub objects: MemoryObjects,
    pub memory: MemorySystem,
    pub clock: clock_gating::Inputs,
    pub load_flags: u32,
    pub max_imem_words: u32,
}

impl ScrubInputs {
    fn engine(self) -> Inputs {
        Inputs {
            nvdec: self.predicate.nvdec,
            gpu: self.predicate.gpu,
            clock: self.clock,
            load_flags: self.load_flags,
            max_imem_words: self.max_imem_words,
            max_vpr_index_writes: self.predicate.max_vpr_index_writes,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scrub {
    pub decision: Decision,
    /// None means +cb8 did not request NVDEC. The other branch of +c68
    /// has its own wait and is outside this replay.
    pub completion: Option<Completion>,
}

impl Scrub {
    /// Local comparison, stronger than _nv046026rm's test of bit 4.
    /// Require exactly that bit changing within one ordered window.
    /// The +220 handoff result remains separate, checked by the session.
    pub fn observed_clear(&self) -> bool {
        let (Some(before), Some(result)) = (self.decision.initial, self.completion) else {
            return false;
        };
        let mut cleared = before.raw;
        cleared[2] &= !0x10;
        self.decision.run
            && before == vpr_decode::indexed(before.raw)
            && before.flag
            && before.start <= before.last_inclusive
            && validate_vpr_words(&before.raw).is_ok()
            && result.status == NvStatus::OK
            && result.post_halt == Some(vpr_decode::indexed(cleared))
            && require_vpr_ready(Some(cleared[2])).is_ok()
    }
}

/// Replay the decision and conditional NVDEC call at _nv045171rm+0x73.
/// The caller supplies the object state at that point. Share the GPU,
/// NVDEC and selector retry bound across both calls.
pub fn replay_scrub(
    io: &mut impl ReplayIo,
    pack: &Pack<'_>,
    workspace: &mut Workspace,
    image: &mut [u8],
    falcon: &mut Falcon,
    inputs: ScrubInputs,
) -> Result<Scrub, ReplayError> {
    let id = io.capture_id();
    let decision = scrub_predicate(io, inputs.predicate, inputs.objects)?;
    let completion = if decision.run {
        let run = inputs.engine();
        Some(replay(
            io,
            pack,
            workspace,
            image,
            falcon,
            inputs.memory,
            run,
        )?)
    } else {
        None
    };
    if id != io.capture_id() {
        return Err(ReplayError::Selection(signature::Error::ForeignCapture));
    }
    Ok(Scrub {
        decision,
        completion,
    })
}

fn sample(io: &mut impl ReplayIo, offset: u32) -> signature::Sample {
    signature::Sample {
        id: io.capture_id(),
        origin: Origin::Synthetic,
        offset,
        result: io.read32(offset),
    }
}

/// One cold _nv045174rm invocation (NVDEC+498 initially clear) after a
/// positive predicate. The caller supplies the independently verified
/// GP104 bundle and scratch of IMAGE_BYTES + SCRATCH_TAIL_BYTES.
pub(super) fn replay(
    io: &mut impl ReplayIo,
    pack: &Pack<'_>,
    workspace: &mut Workspace,
    image: &mut [u8],
    falcon: &mut Falcon,
    memory: MemorySystem,
    inputs: Inputs,
) -> Result<Completion, ReplayError> {
    let Some(nvdec) = inputs.nvdec.filter(|nvdec| !nvdec.byte_50) else {
        return Ok(Completion::unchecked(super::NO_ENGINE));
    };
    // +dc8 (_nv044494rm) is empty. On GP104 both alternative getters
    // +270 (_nv018225rm) and +268 (_nv018227rm) return null.
    if memory.byte_8cc5 || (io.vbios_slot_270()? && nvdec.byte_423) {
        return Ok(Completion::unchecked(NvStatus::NOT_SUPPORTED));
    }
    // +260 (_nv018229rm) returns .rodata+0x298b8. _nv018167rm reads
    // +3d8 before unpacking. _nv016965rm reads the PMU selector later.
    let selector = sample(io, signature::IMAGE_SELECTOR);
    let slot = selector.image_slot().map_err(ReplayError::Selection)?;
    if super::image_tags(pack, signature::BUNDLE, slot)
        .is_some_and(|tags| tags != signature::IMAGE_TAGS)
    {
        return Err(Error::Layout.into());
    }
    let prepared = match super::prepare(pack, signature::BUNDLE, slot, workspace, image)? {
        Ok(prepared) => prepared,
        Err(status) => return Ok(Completion::unchecked(status)),
    };
    let selection =
        signature::Selection::from_samples(selector, sample(io, signature::PMU_SELECTOR))
            .map_err(ReplayError::Selection)?;
    let layout = prepared.layout;
    selection
        .patch_offline(prepared)
        .map_err(ReplayError::Selection)?;
    // Second +3d8 call selects a signature argument that +228 ignores.
    let repeated = sample(io, signature::IMAGE_SELECTOR);
    repeated.image_slot().map_err(ReplayError::Selection)?;
    if repeated.id != selector.id {
        return Err(ReplayError::Selection(signature::Error::ForeignCapture));
    }
    if io.vbios_slot_270()? && nvdec.byte_423 {
        return Err(Error::Unsupported.into());
    }
    // +228 is called with wait=0. Its own status is zero even when it
    // logs a DMEM error. The exact GP104 layout has 256 aligned DMEM bytes.
    let (_, after_start) = super::load_with_status(
        io,
        falcon,
        &inputs,
        layout,
        &image[..signature::IMAGE_BYTES],
    )?;
    falcon.byte_3a2 = true;
    let mut result = super::wait_vpr(io, falcon, &inputs)?;
    result.after_start = Some(after_start);
    Ok(result)
}

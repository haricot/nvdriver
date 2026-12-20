//! GP104 MemorySystem +ca8 and +cb8. The predicate is for offline replay
//! only. In particular it neither establishes ownership nor runs the image.
use super::{vpr_info, Error, Io, PredicateInputs, Range8be0};

pub const SIZE: u32 = 0x10_e5f4;
pub const BASE: u32 = 0x10_e5fc;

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
        run: false,
        diagnostic_4c0: false,
        diagnostic_4cf: false,
    };
    if inputs.gpu_4de4 != 0 || inputs.gpu_90e {
        return Ok(decision);
    }
    let info = vpr_info(io, inputs.gpu, inputs.max_vpr_index_writes)?;
    if inputs.gpu_914 && (!info.enabled || info.start > info.end) {
        return Ok(decision);
    }
    // Both branches call OBJSEC2+438 (_nv055811rm, constant false).
    // A missing receiver cannot stand in for that call.
    if info.enabled {
        let reg = io.fuse_register_67c()?;
        decision.diagnostic_4c0 = io.read32(reg)? & 1 == 0;
        inputs.sec2_byte_50.ok_or(Error::MissingObject)?;
        decision.diagnostic_4cf = !nvdec;
        decision.run = true;
    } else if nvdec {
        inputs.sec2_byte_50.ok_or(Error::MissingObject)?;
        decision.run = memory.cc0()?;
    }
    Ok(decision)
}

//! GP104 policy at ConstructEngine and PreInitLocked. Single-GPU,
//! non-VGX profile. No register-derived authorization to run HS.
use super::{init, interrupt, ReplayIo};
use crate::{
    gpu::{
        clock_gating_providers::{Diagnostics, Registry},
        display::REG_FUSE_STATUS_OPT_DISPLAY,
        lsfm_mask as ls,
        registers::RegisterIo,
    },
    mmu::{
        engine_cache::Owner,
        gp10x_reservations::{CaptureId, Evidence},
    },
};
use core::num::NonZeroU64;
use nv_rs_abi::NvStatus;

const CHIP: ls::Chip = ls::Chip {
    architecture_d00: 0x130,
    implementation_d04: 4,
    selector_9e8: 0x1f,
};
const FUSE: ls::FuseInputs = ls::FuseInputs {
    gpu_4de4: false,
    jtag_108: true,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vbios {
    pub byte_2cf: bool,
    pub word_2d0: u16,
    pub byte_2d2: bool,
}

/// Fields outside the BAR observation. Read from the same simulated
/// objects as the LSFM registry and ACR service, never from a saved log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Objects {
    pub pmu: ls::Pmu,
    pub gpu_5308: u32,
    pub gpu_92b: bool,
    pub vbios: Option<Vbios>,
    pub acr_384: bool,
    pub prepared: bool,
}

/// Passive object observations in the CPU model. MemorySystem Load
/// precedes OBJBSP Load on GP104. The latter can install a class list
/// (+600), set +584 and increment OBJBSP +448 without reporting any
/// result from the HS image. No BAR offset corresponds to these fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadState {
    pub objbsp_448: u32,
    pub byte_584: bool,
    pub allocation_600: bool,
}

/// Additional object state required for the GP104 Falcon+90 replay.
/// The supported NVDEC instance has no auxiliary allocation or callbacks
/// to release. Never infer that profile from an idle engine or a BAR read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unload {
    pub interface_5d8: bool,
    pub byte_581: bool,
    pub word_650: u32,
    pub byte_584: bool,
    pub byte_3a4: bool,
    pub byte_511: u8,
    pub allocation_600: bool,
}

impl Unload {
    pub(super) fn supported(self) -> bool {
        self.interface_5d8
            && self.byte_581
            && self.word_650 == 1
            && !self.byte_584
            && !self.byte_3a4
            && self.byte_511 & 1 == 0
            && !self.allocation_600
    }
}

impl Objects {
    /// _nv045893rm+10e..+14f. _nv054331rm recognizes GP104 (0x1f).
    /// The word at +2d0 is a full 16-bit test.
    pub fn calls_c68(self, gpu_914: bool) -> bool {
        !gpu_914
            || self
                .vbios
                .is_some_and(|v| !v.byte_2cf || (v.word_2d0 == 0 && !v.byte_2d2))
    }
}

/// A GPU id alone survives both a new probe and a new engine cache.
/// Each object must retain the binding it received when it was acquired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub capture: CaptureId,
    pub fifo: Owner,
    pub epoch: NonZeroU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    Pci,
    Fifo,
    Power,
    Memory,
    Lsfm,
    Acr,
}

impl Binding {
    pub(super) fn check(self, io: &impl Control) -> Result<(), NvStatus> {
        use Domain::*;
        if self.capture.gpu_id != self.fifo.gpu().0 || io.capture_id() != self.capture {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        for domain in [Pci, Fifo, Power, Memory, Lsfm, Acr] {
            if io.binding(domain)? != self {
                return Err(NvStatus::INVALID_LOCK_STATE);
            }
        }
        Ok(())
    }
}

/// _nv016972rm (+130) on the supported GP104 path, ACR+391 clear.
/// An error from _nv031156rm leaves the initialized bounds at zero. RM
/// returns success in that case too. Keep this failure visible locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcrInput {
    Pmu9a2,
    PrecheckFailed(NvStatus),
    /// Full words at indices 2, 3, 0, 1, in _nv016745rm order.
    Wpr1([u32; 4]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcrPath {
    PmuSkip,
    EmptyEnd,
    PrepareImage,
}

impl AcrInput {
    /// _nv016925rm tests the *decoded* end. In particular reversed bounds
    /// with a nonzero upper word do not take the same branch as a zero end.
    /// This is a projection of captured data, never a firmware verdict.
    pub fn path(self) -> Result<AcrPath, NvStatus> {
        let words = match self {
            Self::Pmu9a2 => return Ok(AcrPath::PmuSkip),
            Self::PrecheckFailed(rc) if rc != NvStatus::OK => return Err(rc),
            Self::PrecheckFailed(_) => return Err(NvStatus::INVALID_ARGUMENT),
            Self::Wpr1(words) => words,
        };
        let mut words = words.into_iter();
        let region = crate::gpu::acr_wpr_region::read_region_data(1, |index| {
            let raw = words.next().ok_or(NvStatus::INVALID_ARGUMENT)?;
            if raw == u32::MAX || raw >> 20 == 0xbad || raw & 15 != index {
                return Err(NvStatus::INVALID_ARGUMENT);
            }
            Ok(raw >> 4)
        })?;
        Ok(if region.end != 0 && region.end >= region.start {
            AcrPath::PrepareImage
        } else {
            AcrPath::EmptyEnd
        })
    }
}

/// CPU replay only. The GP104 RM interrupt path (_nv028738rm) collects
/// diagnostic data. Neither an IRQ nor a mailbox is a Falcon verdict.
pub enum ReplayEvent {
    Interrupt {
        binding: Binding,
        service: interrupt::Service,
        end: Option<interrupt::Reread>,
    },
    Mailbox,
    Nvdec0Verdict {
        binding: Binding,
        decision: Evidence,
    },
}

/// One closed set of replies and its independently supplied image, including
/// the signature. A matching image alone only identifies the replay input.
pub struct ReplayBatch<'a> {
    /// Last sequence number in the source at the time of collection.
    pub sequence: u64,
    pub events: &'a [ReplayEvent],
    pub image: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceState {
    Unloaded,
    Pending,
    Completed,
}

impl ReplayBatch<'_> {
    /// Even a mixed or stale batch that cannot contribute evidence
    /// may contain an outstanding operation on this engine.
    pub(crate) fn service_state(&self) -> ServiceState {
        let mut state = ServiceState::Unloaded;
        for event in self.events {
            if let ReplayEvent::Interrupt { service, end, .. } = event {
                if !service.finished(*end) {
                    return ServiceState::Pending;
                }
                if matches!(service, interrupt::Service::Loaded { .. }) {
                    state = ServiceState::Completed;
                }
            }
        }
        state
    }

    pub(super) fn classify(
        &self,
        expected: Binding,
        next_event: Option<u64>,
        scratch: &[u8],
    ) -> (Evidence, Option<interrupt::Diagnostic>) {
        if next_event != Some(self.sequence)
            || scratch.get(..super::signature::IMAGE_BYTES) != Some(self.image)
        {
            return (Evidence::Unknown, None);
        }
        match self.events {
            [ReplayEvent::Nvdec0Verdict { binding, decision }] if *binding == expected => {
                (*decision, None)
            }
            [ReplayEvent::Interrupt {
                binding, service, ..
            }] if *binding == expected => (Evidence::Unknown, Some(service.diagnostic())),
            _ => (Evidence::Unknown, None),
        }
    }
}

/// Each provider permanently invalidates its binding on loss. Claim consumes
/// the attempt even if the caller drops the session. No BAR provider implements
/// this interface. An ACR service result cannot substitute for authentication.
pub trait Control: ReplayIo + Registry + Diagnostics {
    fn binding(&self, domain: Domain) -> Result<Binding, NvStatus>;
    /// Read only the original NVDEC0 object's state in this binding.
    fn nvdec_load(&self, binding: Binding) -> Result<LoadState, NvStatus>;
    fn claim(&mut self, binding: Binding) -> Result<Objects, NvStatus>;
    fn acr_input(&mut self, binding: Binding) -> Result<AcrInput, NvStatus>;
    fn acr_prepare(&mut self, flags: DisplayFlags) -> Result<NvStatus, NvStatus>;
    /// Passive cursor in the simulated event stream. It advances once per
    /// published event, including those lost before collection. Remains
    /// readable through release, even after the batch has been consumed.
    fn event_sequence(&self) -> u64;
    /// Local recovery guard when no correlated reply was collected.
    /// Snapshot the last fully serviced publication, without taking any
    /// verdict. Return None if the unloaded profile is no longer known.
    /// The live cursor must agree until the engine is returned.
    fn recovery_sequence(&mut self) -> Option<u64>;
    /// Consume once. The source must retain its original attempt identity
    /// and bytes, even when the caller belongs to a newer session.
    fn take_events(&mut self) -> Result<ReplayBatch<'_>, NvStatus>;
    /// Only the owner of the current simulation may supply this state.
    fn unload_state(&mut self, binding: Binding) -> Result<Unload, NvStatus>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayFlags {
    pub byte_383: bool,
    pub byte_384: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub display: DisplayFlags,
    pub mask_before_init: u32,
    pub acr: ls::Acr,
    pub path: Option<AcrPath>,
    pub preparation: Option<NvStatus>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Service(NvStatus),
    Construct(NvStatus),
    Manager(ls::Error),
}

impl From<NvStatus> for Error {
    fn from(value: NvStatus) -> Self {
        Self::Service(value)
    }
}

/// GP104 _nv016734rm (+108) and _nv016737rm (+118). ACR+384 is
/// sticky. The two accesses to the display Falcon have different uses.
fn display(io: &mut impl RegisterIo, objects: Objects) -> Result<DisplayFlags, NvStatus> {
    let byte_383 = io.read32(0x10_e5f8)? & 0xf0_0000 != 0;
    // OBJFUSE+150 (_nv028946rm) uses GPU+868 when +92b is set.
    // _nv005984rm binds GP104's constant false function in that case.
    let mut byte_384 = objects.acr_384;
    if !objects.gpu_92b {
        io.read32(ls::JTAG_REGISTER)?;
        if io.read32(REG_FUSE_STATUS_OPT_DISPLAY)? & 1 != 0 {
            return Ok(DisplayFlags { byte_383, byte_384 });
        }
        let first = io.read32(0x62_7100)?;
        let second = io.read32(0x62_7100)?;
        byte_384 |= first & 0x40 != 0 || second & 0x10 == 0;
    }
    Ok(DisplayFlags { byte_383, byte_384 })
}

/// _nv043185rm, the policy stores of _nv016731rm, _nv043239rm, then
/// _nv016961rm through +100. +130 is an opaque service, not an assumed OK.
pub(in super::super) fn prepare(
    io: &mut (impl RegisterIo + Registry + Diagnostics),
    objects: Objects,
    gpu_914: bool,
) -> Result<State, Error> {
    construct(io, objects, gpu_914, &mut ls::Lsfm::default())
}

/// The PCI path keeps the actual object, including its version fields.
/// The replay only needs the snapshot returned by prepare().
pub(crate) fn construct(
    io: &mut (impl RegisterIo + Registry + Diagnostics),
    objects: Objects,
    gpu_914: bool,
    lsfm: &mut ls::Lsfm,
) -> Result<State, Error> {
    let status = ls::construct(io, CHIP, lsfm)?;
    if status != NvStatus::OK {
        return Err(Error::Construct(status));
    }
    let mut acr = ls::acr_construct_flags(
        io,
        ls::AcrConstruct {
            acr: ls::Acr::default(),
            chip: CHIP,
            fuse: FUSE,
            gpu_4de5: false,
            gpu_914,
            gpu_92b: objects.gpu_92b,
            pmu_d8c: Some(objects.pmu.word_d8c),
        },
    )?;
    ls::pre_init_locked(io, lsfm, Some(&acr), FUSE)?;
    let display = display(io, objects)?;
    ls::acr_pre_init_locked(&mut acr, Some(&objects.pmu)).map_err(Error::Manager)?;
    Ok(State {
        display,
        mask_before_init: lsfm.mask,
        acr,
        path: None,
        preparation: None,
    })
}

impl State {
    pub(in super::super) fn init(self, objects: Objects) -> init::Inputs {
        init::Inputs {
            mask: self.mask_before_init,
            init: ls::InitInputs {
                acr: Some(self.acr),
                sec2_513: Some(false),
                gpu_4de4: false,
            },
            gpu_5308: objects.gpu_5308,
            prepared: objects.prepared,
        }
    }
}

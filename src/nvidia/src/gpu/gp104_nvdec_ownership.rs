//! GP104 NVDEC evidence and bounded read-only topology acquisition.
//! No firmware or runtime admission.
//! A CaptureId correlates observations; it is not an authenticated lease.
//! Even fully consistent supplied evidence cannot authorize firmware here.
use super::{lsfm_mask, nvdec_hs_run};
use crate::mmu::{
    engine_discovery::{self, Column, EngineRecord, Selector},
    gp10x_reservations::{CaptureId, Evidence},
};
use nv_rs_abi::NvStatus;

pub const NVDEC_BASE: u32 = 0x84000;
pub const IMEM_REQUIRED: u16 = 13;
pub const DMEM_REQUIRED: u16 = 1;

/// Local lease check shared by the private PCI window and the instruction
/// replay. Only valid after PTOP and FIFO have identified tag 1, PBDMA 2.
pub(crate) fn parked_route<E>(
    expected: u32,
    mut read: impl FnMut(u32) -> Result<u32, E>,
) -> Result<bool, E> {
    use crate::fifo::{
        load::{ENGINE_STATUS, PBDMA_STATUS, SCHEDULING_DISABLE},
        preempt::PREEMPT,
    };
    Ok(read(nvdec_hs_run::PMC_ENABLE)? == expected
        && read(SCHEDULING_DISABLE)? == 127
        && read(PREEMPT)? == 0
        && read(ENGINE_STATUS + 8)? & 0x8000_e000 == 0
        && read(PBDMA_STATUS + 8)? & 0x8000 == 0
        && read(PREEMPT)? == 0
        && read(SCHEDULING_DISABLE)? == 127
        && read(nvdec_hs_run::PMC_ENABLE)? == expected)
}

/// _nv028782rm and _nv055400rm. Neither predicate authenticates a start.
pub(crate) fn stopped<E>(mut read: impl FnMut(u32) -> Result<u32, E>) -> Result<bool, E> {
    Ok(
        read(NVDEC_BASE + nvdec_hs_run::CPUCTL)? & nvdec_hs_run::CPUCTL_HALTED != 0
            && read(NVDEC_BASE + nvdec_hs_run::DMACTL)? & 6 == 0,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidWord,
    WrongChip,
    Bounds,
    Malformed,
    MissingNvdec,
    Ambiguous,
    FifoMismatch,
    ForeignCapture,
    InsufficientCapacity,
    UnknownMcPolicy,
    InvalidFalconId,
    Lookup(NvStatus),
}

/// Shared original instance helper _nv027812rm, even for invalid DATA.
pub const fn decode_instance(raw: u32) -> u8 {
    ((raw >> 26) & 15) as u8
}

/// Exact Pascal DATA helper; caller selects the DATA word from PTOP.
pub fn decode_data(raw: u32) -> Result<(u8, u8), NvStatus> {
    if raw & 0x4000_0000 != 0 || raw & 4 == 0 {
        return Err(NvStatus(0x40));
    }
    Ok((decode_instance(raw), ((raw >> 3) & 31) as u8))
}

/// Pascal KernelFifo+1b8: no GV100 GR fault-range normalization.
pub fn lookup(
    records: &[EngineRecord],
    input_type: u32,
    input: u32,
    output_type: u32,
) -> Result<u32, NvStatus> {
    let column = |value: u32| Column::new(u8::try_from(value).unwrap_or(u8::MAX));
    let selector = match input_type {
        16 => Selector::Index(input),
        17 => Selector::Pbdma(input),
        _ => Selector::Column(column(input_type)?, input),
    };
    Ok(engine_discovery::translate(records, selector, column(output_type)?)?.value)
}

/// Deliberately narrow original-body vector scope. 0x41 and 0x15 are
/// synthetic oracle keys, NOT a qualified physical GP104 MC identity.
/// Other policies fail closed, including unsupported MC indices.
pub fn modeled_mc_update(
    records: &[EngineRecord],
    index: u32,
    enable: bool,
    initial: u32,
) -> Result<u32, Error> {
    let mask = match index {
        0x15 => 0,
        0x41 => {
            let bit = lookup(records, 8, index, 6).map_err(Error::Lookup)?;
            1u32.checked_shl(bit).ok_or(Error::Bounds)?
        }
        _ => return Err(Error::UnknownMcPolicy),
    };
    Ok(if enable {
        initial | mask
    } else {
        initial & !mask
    })
}

/// Original helper's modulo-32 arithmetic, not Falcon identity validation.
pub fn original_lsfm_mask_query(mask: u32, identifier: u32) -> bool {
    lsfm_mask::falcon_disabled(
        &lsfm_mask::Lsfm {
            mask,
            ..Default::default()
        },
        identifier,
    )
}

fn valid(raw: u32) -> Result<u32, Error> {
    if raw == u32::MAX || raw >> 20 == 0xbad {
        Err(Error::InvalidWord)
    } else {
        Ok(raw)
    }
}

/// Candidate topology from supplied raw words, never a physical observation
/// by itself. NVDEC device type and base are corroborated static references.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Topology {
    instance: u8,
    fault: u8,
    reset: u8,
    irq: u8,
    runlist: u8,
    tag: u8,
    lanes: [u8; 2],
    lane_count: u8,
    fault_base: u8,
}

impl Topology {
    pub fn decode(boot0: u32, cfg: u32, masks: &[u32], words: &[u32; 64]) -> Result<Self, Error> {
        if (valid(boot0)? >> 20) & 0xfff != 0x134 {
            return Err(Error::WrongChip);
        }
        let count = (valid(cfg)? & 255) as usize;
        if count == 0 || count > 16 || masks.len() != count {
            return Err(Error::Bounds);
        }
        for &mask in masks {
            valid(mask)?;
        }
        let mut chain = [None; 3];
        let mut selected = None;
        for &raw in words {
            let kind = (valid(raw)? & 3) as usize;
            if kind == 0 {
                continue;
            }
            if chain[kind - 1].replace(raw).is_some() {
                return Err(Error::Malformed);
            }
            if raw & 0x8000_0000 != 0 {
                continue;
            }
            if chain[2].is_some_and(|word| (word >> 2) & 0x1fff_ffff == 16) {
                let [Some(data), Some(header), Some(_)] = chain else {
                    return Err(Error::Malformed);
                };
                let (instance, fault) = decode_data(data).map_err(Error::Lookup)?;
                if instance != 0 || data & 0x00ff_f000 != NVDEC_BASE || header & 0x3c != 0x3c {
                    return Err(Error::Malformed);
                }
                let runlist = ((header >> 21) & 15) as u8;
                let mut lanes = [0; 2];
                let mut lane_count = 0;
                for (i, &mask) in masks.iter().enumerate() {
                    if mask & (1u32 << runlist) != 0 {
                        if lane_count == 2 {
                            return Err(Error::Bounds);
                        }
                        lanes[lane_count] = i as u8;
                        lane_count += 1;
                    }
                }
                if lane_count == 0 {
                    return Err(Error::Malformed);
                }
                let candidate = Self {
                    instance,
                    fault,
                    reset: ((header >> 9) & 31) as u8,
                    irq: ((header >> 15) & 31) as u8,
                    runlist,
                    tag: ((header >> 26) & 15) as u8,
                    lanes,
                    lane_count: lane_count as u8,
                    fault_base: ((cfg >> 16) & 255) as u8,
                };
                if selected.replace(candidate).is_some() {
                    return Err(Error::Ambiguous);
                }
            }
            chain = [None; 3];
        }
        if chain.iter().any(Option::is_some) {
            return Err(Error::Malformed);
        }
        selected.ok_or(Error::MissingNvdec)
    }

    pub const fn enum_reset_mask(self) -> u32 {
        1 << self.reset
    }
}

/// Driver-supplied read errors remain distinguishable from invalid or unstable
/// topology. No successful capture implies Falcon ownership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureError<E> {
    Read(E),
    Decode(Error),
    Changed,
}

/// Borrowed raw receipt, published only after two matching bounded reads.
/// The caller supplies the real register owner; this type grants no authority.
pub struct TopologyCapture<'a> {
    pub boot0: u32,
    pub cfg: u32,
    pub pmc_enable: u32,
    pub masks: &'a [u32],
    pub words: &'a [u32; 64],
    pub topology: Topology,
}

/// Caller-owned CPU scratch. All fields are plain u32, so an aligned,
/// zeroed kernel allocation is a valid instance. Never copy or return
/// these arrays by value on the live kernel acquisition path.
#[repr(C)]
pub struct TopologyScratch {
    pub masks: [u32; 16],
    pub words: [u32; 64],
}

/// Read only the original PTOP/PBDMA inventory and PMC enable word.
/// No Falcon MMIO, MC writes, indexed selectors, reset or firmware execution.
/// The caller supplies initialized CPU scratch and must hold the real
/// device's power reference and register lock. Scratch is overwritten in
/// place; only a successful stable capture is published.
#[inline(never)]
pub fn acquire_topology<E>(
    scratch: &mut TopologyScratch,
    mut read: impl FnMut(u32) -> Result<u32, E>,
    publish: impl FnOnce(TopologyCapture<'_>),
) -> Result<(), CaptureError<E>> {
    const BOOT: u32 = 0;
    const PMC: u32 = 0x200;
    const CFG: u32 = 0x2004;
    const MASKS: u32 = 0x2390;
    const TOP: u32 = 0x22700;
    let mut word = |reg| {
        let raw = read(reg).map_err(CaptureError::Read)?;
        valid(raw).map_err(CaptureError::Decode)
    };
    let boot0 = word(BOOT)?;
    if (boot0 >> 20) & 0xfff != 0x134 {
        return Err(CaptureError::Decode(Error::WrongChip));
    }
    let cfg = word(CFG)?;
    let count = (cfg & 255) as usize;
    if count == 0 || count > 16 {
        return Err(CaptureError::Decode(Error::Bounds));
    }
    let pmc_enable = word(PMC)?;
    for (i, slot) in scratch.masks[..count].iter_mut().enumerate() {
        *slot = word(MASKS + 4 * i as u32)?;
    }
    for (i, slot) in scratch.words.iter_mut().enumerate() {
        *slot = word(TOP + 4 * i as u32)?;
    }
    let masks = &scratch.masks[..count];
    let words = &scratch.words;
    // Bracket and replay the entire snapshot in the same borrowed storage.
    // PMC equality is not an ownership proof.
    if word(BOOT)? != boot0 || word(CFG)? != cfg || word(PMC)? != pmc_enable {
        return Err(CaptureError::Changed);
    }
    for (i, &expected) in masks.iter().enumerate() {
        if word(MASKS + 4 * i as u32)? != expected {
            return Err(CaptureError::Changed);
        }
    }
    for (i, &expected) in words.iter().enumerate() {
        if word(TOP + 4 * i as u32)? != expected {
            return Err(CaptureError::Changed);
        }
    }
    if word(BOOT)? != boot0 || word(CFG)? != cfg || word(PMC)? != pmc_enable {
        return Err(CaptureError::Changed);
    }
    let topology = Topology::decode(boot0, cfg, masks, words).map_err(CaptureError::Decode)?;
    publish(TopologyCapture {
        boot0,
        cfg,
        pmc_enable,
        masks,
        words,
        topology,
    });
    Ok(())
}

/// Derived from matching PTOP and supplied exact-format engine records.
/// No fixed GV100 MC index or RM-type metadata is imported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FifoProjection {
    topology: Topology,
    mc_index: u32,
}

impl FifoProjection {
    pub fn correlate(topology: Topology, records: &[EngineRecord]) -> Result<Self, Error> {
        if records.is_empty() || records.len() > 65 {
            return Err(Error::Bounds);
        }
        let descriptor = nvdec_hs_run::NVDEC_ENGINE | u32::from(topology.instance);
        let mut matches = records.iter().filter(|row| row.descriptor() == descriptor);
        let row = matches.next().ok_or(Error::MissingNvdec)?;
        if matches.next().is_some() {
            return Err(Error::Ambiguous);
        }
        let mc = lookup(records, 0, descriptor, 8).map_err(Error::Lookup)?;
        if mc >= 0xb3 {
            return Err(Error::Bounds);
        }
        let bytes = row.to_bytes();
        let word = |i: usize| {
            u32::from_le_bytes([
                bytes[i * 4],
                bytes[i * 4 + 1],
                bytes[i * 4 + 2],
                bytes[i * 4 + 3],
            ])
        };
        if word(12) != 1
            || word(9) != 16
            || word(10) != u32::from(topology.instance)
            || word(1) != u32::from(topology.tag)
            || word(3) != u32::from(topology.runlist)
            || word(4) != u32::from(topology.fault)
            || word(6) != u32::from(topology.reset)
            || word(7) != u32::from(topology.irq)
            || row.pbdmas().len() != usize::from(topology.lane_count)
            || !row
                .pbdmas()
                .iter()
                .zip(topology.lanes)
                .all(|(&a, b)| a == u32::from(b))
            || !row.fault_ids().iter().zip(topology.lanes).all(|(&a, b)| {
                let base = engine_discovery::EngineArchitecture::Gp104
                    .effective_pbdma_base(topology.fault_base);
                a == u32::from(base) + u32::from(b)
            })
        {
            return Err(Error::FifoMismatch);
        }
        // A first-match lookup is not enough for an ownership candidate.
        if records
            .iter()
            .filter(|r| {
                let b = r.to_bytes();
                u32::from_le_bytes([b[32], b[33], b[34], b[35]]) == mc
            })
            .count()
            != 1
        {
            return Err(Error::Ambiguous);
        }
        if lookup(records, 8, mc, 6).map_err(Error::Lookup)? != u32::from(topology.reset) {
            return Err(Error::FifoMismatch);
        }
        Ok(Self {
            topology,
            mc_index: mc,
        })
    }

    pub const fn mc_index(self) -> u32 {
        self.mc_index
    }
}

/// GP104 Falcon diagnostics _nv028423rm (IMEM) and _nv028421rm (DMEM)
/// read +108 through _nv028672rm. Both counts are in 256-byte blocks.
/// +12c is a separate capability word, never a substitute for +108.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    hwcfg: u32,
    hwcfg1: u32,
    imem_pages: u16,
    dmem_pages: u16,
}

impl Capacity {
    pub const HWCFG: u32 = NVDEC_BASE + 0x108;

    pub fn decode(hwcfg: u32, hwcfg1: u32) -> Result<Self, Error> {
        valid(hwcfg)?;
        valid(hwcfg1)?;
        let imem_pages = (hwcfg & 511) as u16;
        let dmem_pages = ((hwcfg >> 9) & 511) as u16;
        if imem_pages < IMEM_REQUIRED || dmem_pages < DMEM_REQUIRED {
            return Err(Error::InsufficientCapacity);
        }
        Ok(Self {
            hwcfg,
            hwcfg1,
            imem_pages,
            dmem_pages,
        })
    }

    pub const fn raw(self) -> (u32, u32) {
        (self.hwcfg, self.hwcfg1)
    }

    pub const fn pages(self) -> (u16, u16) {
        (self.imem_pages, self.dmem_pages)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LsfmOwner {
    Unknown,
    LsfmManaged,
    HostControlled,
}

/// An independently sourced identity and ownership assertion are needed.
/// A disabled bit alone is never interpreted as an owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LsfmObservation {
    identifier: u8,
    mask: u32,
    disabled: bool,
    owner: LsfmOwner,
}

impl LsfmObservation {
    pub fn new(identifier: u32, mask: u32, owner: LsfmOwner) -> Result<Self, Error> {
        if identifier >= 32 {
            return Err(Error::InvalidFalconId);
        }
        Ok(Self {
            identifier: identifier as u8,
            mask,
            disabled: original_lsfm_mask_query(mask, identifier),
            owner,
        })
    }

    pub const fn raw(self) -> (u8, u32) {
        (self.identifier, self.mask)
    }

    pub const fn disabled(self) -> bool {
        self.disabled
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Synthetic,
    PhysicalDiagnostic,
    OwnerAssertion,
}

/// Origin labels are caller assertions, not independently authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observation<T> {
    Unknown,
    Refused,
    Supplied {
        id: CaptureId,
        origin: Origin,
        value: T,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerClaims {
    pub exclusive_driver: Evidence,
    pub serialized_access: Evidence,
    pub engine_quiesced: Evidence,
    pub lsfm_identity: Evidence,
    pub mc_policy: Evidence,
    pub capacity_semantics: Evidence,
    pub recovery_clear: Evidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inputs {
    pub id: CaptureId,
    pub topology: Observation<Topology>,
    pub fifo: Observation<FifoProjection>,
    pub capacity: Observation<Capacity>,
    pub lsfm: Observation<LsfmObservation>,
    pub claims: Observation<OwnerClaims>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocker {
    Topology,
    Fifo,
    Capacity,
    Lsfm,
    Claims,
    NonOwnerSource,
    ExclusiveDriver,
    SerializedAccess,
    EngineQuiesced,
    LsfmIdentity,
    McPolicy,
    CapacitySemantics,
    RecoveryClear,
    NativeProviderAbsent,
}

fn observed<T: Copy>(id: CaptureId, item: Observation<T>) -> Result<Option<(Origin, T)>, Error> {
    match item {
        Observation::Unknown | Observation::Refused => Ok(None),
        Observation::Supplied {
            id: actual,
            origin,
            value,
        } => {
            if actual != id {
                return Err(Error::ForeignCapture);
            }
            Ok(Some((origin, value)))
        }
    }
}

/// Returns a blocker even for fully populated, coherent owner assertions.
/// Never returns a runnable token or writes hardware.
pub fn review(inputs: Inputs) -> Result<Blocker, Error> {
    let topology = observed(inputs.id, inputs.topology)?;
    let fifo = observed(inputs.id, inputs.fifo)?;
    let capacity = observed(inputs.id, inputs.capacity)?;
    let lsfm = observed(inputs.id, inputs.lsfm)?;
    let claims = observed(inputs.id, inputs.claims)?;
    let Some((top_source, top)) = topology else {
        return Ok(Blocker::Topology);
    };
    let Some((fifo_source, fifo)) = fifo else {
        return Ok(Blocker::Fifo);
    };
    if fifo.topology != top {
        return Err(Error::FifoMismatch);
    }
    let Some((capacity_source, _)) = capacity else {
        return Ok(Blocker::Capacity);
    };
    let Some((lsfm_source, lsfm)) = lsfm else {
        return Ok(Blocker::Lsfm);
    };
    if lsfm.owner != LsfmOwner::HostControlled {
        return Ok(Blocker::Lsfm);
    }
    let Some((claim_source, claims)) = claims else {
        return Ok(Blocker::Claims);
    };
    if [
        top_source,
        fifo_source,
        capacity_source,
        lsfm_source,
        claim_source,
    ]
    .iter()
    .any(|&source| source != Origin::OwnerAssertion)
    {
        return Ok(Blocker::NonOwnerSource);
    }
    for (gate, evidence) in [
        (Blocker::ExclusiveDriver, claims.exclusive_driver),
        (Blocker::SerializedAccess, claims.serialized_access),
        (Blocker::EngineQuiesced, claims.engine_quiesced),
        (Blocker::LsfmIdentity, claims.lsfm_identity),
        (Blocker::McPolicy, claims.mc_policy),
        (Blocker::CapacitySemantics, claims.capacity_semantics),
        (Blocker::RecoveryClear, claims.recovery_clear),
    ] {
        if evidence != Evidence::Confirmed {
            return Ok(gate);
        }
    }
    Ok(Blocker::NativeProviderAbsent)
}

/// Proof fields supplied exclusively by a live, serialized kernel PCI provider
/// (never from offline replays or unverified owner claims).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveProviderProof {
    pub capture_id: CaptureId,
    pub exclusive_pci_lease: bool,
    pub d0_pinned: bool,
    pub retained_console: bool,
    pub runlists_parked: bool,
    pub production_fuse_verified: bool,
    pub signed_firmware_sha256_verified: bool,
    pub quarantine_clear: bool,
    pub conservative_envelope_recorded: bool,
}

/// Bounded admission token allowing ONLY the signed NVDEC VPR scrub attempt.
/// Never authorizes VRAM reuse or claims cryptographic hardware authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrubAdmission {
    pub capture_id: CaptureId,
}

impl ScrubAdmission {
    pub const fn grants_vram_reuse(&self) -> bool {
        false
    }

    pub const fn hardware_auth_verified(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Blocked(Blocker),
    ReadyForScrub(ScrubAdmission),
}

/// Evaluates ownership inputs together with an optional live kernel provider proof.
/// Without a provider proof (`None`), preserves [`review`]'s `Blocker::NativeProviderAbsent`.
pub fn review_with_provider(
    inputs: Inputs,
    provider: Option<LiveProviderProof>,
) -> Result<Outcome, Error> {
    let blocker = review(inputs)?;
    if blocker != Blocker::NativeProviderAbsent {
        return Ok(Outcome::Blocked(blocker));
    }
    let Some(proof) = provider else {
        return Ok(Outcome::Blocked(Blocker::NativeProviderAbsent));
    };
    if proof.capture_id != inputs.id {
        return Err(Error::ForeignCapture);
    }
    if !proof.quarantine_clear {
        return Ok(Outcome::Blocked(Blocker::RecoveryClear));
    }
    if !proof.exclusive_pci_lease || !proof.d0_pinned || !proof.retained_console {
        return Ok(Outcome::Blocked(Blocker::ExclusiveDriver));
    }
    if !proof.runlists_parked {
        return Ok(Outcome::Blocked(Blocker::EngineQuiesced));
    }
    if !proof.production_fuse_verified || !proof.signed_firmware_sha256_verified {
        return Ok(Outcome::Blocked(Blocker::LsfmIdentity));
    }
    if !proof.conservative_envelope_recorded {
        return Ok(Outcome::Blocked(Blocker::CapacitySemantics));
    }
    Ok(Outcome::ReadyForScrub(ScrubAdmission {
        capture_id: proof.capture_id,
    }))
}

#[cfg(test)]
#[path = "gp104_nvdec_ownership_tests.rs"]
mod tests;

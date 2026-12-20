//! Private GP104 LSFM/ACR host objects, up to the WPR region request.
//! Only the cold, non-VGX, instance-zero profile with an empty registry.
//! No WPR allocation, HS service, firmware transport or Falcon permission.
use super::{compare_word, nvdec, read, Io};
use crate::{
    gpu::{
        clock_gating_providers::{Diagnostics, Registry},
        display::REG_FUSE_STATUS_OPT_DISPLAY,
        gp104_nvdec_signature::IMAGE_SELECTOR,
        lsf_image::Signature,
        lsfm_mask as ls,
        nvdec_hs_run::gp104::{
            init::Manager,
            policy::{self, AcrInput, AcrPath},
        },
        registers::RegisterIo,
        wpr_blob::{FALCON_FECS, FALCON_GPCCS, FALCON_NVDEC, FALCON_PMU, FALCON_SEC2},
    },
    mmu::engine_cache::{Owner, Published},
};
use nv_rs_abi::NvStatus;

const IDS: [u32; 5] = [
    FALCON_FECS,
    FALCON_GPCCS,
    FALCON_NVDEC,
    FALCON_PMU,
    FALCON_SEC2,
];

/// The kernel verifies the exact digest before exposing this packet.
/// Also check the regular signature layout and instance IDs here.
fn signatures(bytes: &[u8]) -> Result<[ls::Prepared; 5], i32> {
    if bytes.len() != IDS.len() * ls::SIGNATURE_BYTES {
        return Err(-74);
    }
    let mut records = [ls::Prepared::NoSignature; 5];
    for (i, record) in bytes
        .as_chunks::<{ ls::SIGNATURE_BYTES }>()
        .0
        .iter()
        .enumerate()
    {
        let sig = Signature::parse(record).map_err(|_| -74)?;
        let prepared = ls::signature_prepared(sig.bytes()).ok_or(-74)?;
        if sig.falcon_id() != IDS[i]
            || !matches!(
                prepared,
                ls::Prepared::Signature {
                    production_zero: false,
                    debug_zero: false,
                    ..
                }
            )
        {
            return Err(-129);
        }
        records[i] = prepared;
    }
    Ok(records)
}

/// Exact GP104 reads on this one profile. Each value has to match the
/// two complete observations from the same parked scheduler window.
struct Reader<'a, I> {
    io: &'a mut I,
    raw: &'a [u32; 10],
    baseline: &'a [u32; 12],
    position: usize,
    error: Option<i32>,
}

impl<I: Io> Reader<'_, I> {
    fn check(&mut self, reg: u32, expected: u32) -> Result<u32, i32> {
        self.io.owned()?;
        let word = read(self.io, reg)?;
        compare_word(self.io, reg, word, expected)
    }

    fn next(&mut self, reg: u32) -> Result<u32, i32> {
        if let Some(rc) = self.error {
            return Err(rc);
        }
        let (offset, expected) = match self.position {
            0 | 2 | 4 | 7 => (ls::JTAG_REGISTER, self.raw[0]),
            1 | 3 | 5 => (ls::FUSE_BLOCK + ls::FUSE_WORD, self.raw[1]),
            6 => (0x10_e5f8, self.raw[2]),
            8 => (REG_FUSE_STATUS_OPT_DISPLAY, self.raw[4]),
            9 | 10 => (0x62_7100, self.raw[self.position - 4]),
            11..=40 => (ls::DEBUG_REGISTER, self.baseline[7]),
            _ => return Err(-95),
        };
        if offset != reg {
            return Err(-95);
        }
        // First SEC2 lookup in _nv043197rm. _nv028614rm prepares
        // FECS, GPCCS, then NVDEC. Its two variants share the LS record.
        if self.position == 13 {
            self.check(IMAGE_SELECTOR, self.baseline[8])?;
        }
        let word = self.check(reg, expected)?;
        self.position += 1;
        Ok(word)
    }
}

impl<I: Io> RegisterIo for Reader<'_, I> {
    fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
        self.next(reg).map_err(|e| {
            self.error = Some(e);
            NvStatus::INVALID_LOCK_STATE
        })
    }

    fn write32(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
        Err(NvStatus::NOT_SUPPORTED)
    }
}

impl<I> Registry for Reader<'_, I> {
    fn registry_dword(&mut self, _: &'static str) -> Result<Option<u32>, NvStatus> {
        // This private driver has no RM registry override interface.
        Ok(None)
    }
}

impl<I> Diagnostics for Reader<'_, I> {
    // Refuse a diagnostic branch before permitting a PMC cycle.
    fn log(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
        Err(NvStatus::NOT_SUPPORTED)
    }
    fn assert_failed(&mut self, _: u32) -> Result<(), NvStatus> {
        Err(NvStatus::NOT_SUPPORTED)
    }
    fn assert_status(&mut self, _: NvStatus, _: u32) -> Result<(), NvStatus> {
        Err(NvStatus::NOT_SUPPORTED)
    }
}

/// Explicit zero tag for the kernel's zero-filled devres allocation.
/// Never construct an engine owner from a BDF or a userspace receipt.
#[repr(u8)]
#[derive(Default)]
pub(super) enum Slot {
    #[default]
    Empty = 0,
    Constructed(Provider),
}

pub(super) struct Provider {
    fifo: Owner,
    manager: Manager,
    acr: policy::State,
    protections: [u32; 11],
}

impl Slot {
    #[inline(never)]
    pub(super) fn construct(
        &mut self,
        io: &mut impl Io,
        inputs: &nvdec::Inputs,
        baseline: &[u32; 12],
        protections: &[u32; 11],
        cache: &Published<'_>,
    ) -> Result<(), i32> {
        if !matches!(self, Self::Empty) || io.fifo_owner() != Some(cache.owner()) {
            return Err(-116);
        }
        io.owned()?;
        let records = signatures(io.lsfm_records().ok_or(-95)?)?;
        let mut reader = Reader {
            io,
            raw: &inputs.raw,
            baseline,
            position: 0,
            error: None,
        };
        // _nv051986rm and GP104 +330 (_nv052502rm). These are our
        // newly constructed host objects, not a reconstruction of any
        // previous driver's PMU or an inference about firmware state.
        let pmu = ls::pmu_constructor_start(&mut reader, false).map_err(|_| -95)?;
        if pmu.failed.is_some() || pmu.falcon_650 != 0 || !pmu.byte_43c {
            return Err(-95);
        }
        let objects = policy::Objects {
            pmu: ls::Pmu {
                word_d8c: 0,
                byte_43c: pmu.byte_43c,
                instance_first: ls::instance_first(0),
            },
            gpu_5308: 0,
            gpu_92b: false,
            vbios: None,
            acr_384: false,
            prepared: false,
        };
        let mut lsfm = ls::Lsfm::default();
        let mut acr = policy::construct(&mut reader, objects, false, &mut lsfm)
            .map_err(|_| reader.error.unwrap_or(-95))?;
        // Consume the already checked indexed reads in 2,3,0,1 order.
        // Never repeat selector writes or simulate a successful HS call.
        let path = AcrInput::Wpr1([
            protections[0],
            protections[1],
            protections[2],
            protections[3],
        ])
        .path();
        if reader.position != 11
            || acr.acr.byte_37b
            || acr.acr.byte_391
            || path != Ok(AcrPath::EmptyEnd)
        {
            return Err(-95);
        }
        acr.path = Some(AcrPath::EmptyEnd);
        reader.io.owned()?;
        reader.io.note(0x8c, 1);
        // Register clients in their final storage. A failed initialization
        // is single-use and cannot set Storage::complete.
        *self = Self::Constructed(Provider {
            fifo: cache.owner(),
            manager: Manager::new(lsfm, objects.gpu_5308, false, records),
            acr,
            protections: *protections,
        });
        let Self::Constructed(provider) = self else {
            return Err(-116);
        };
        let state = provider
            .manager
            .register(
                &mut reader,
                ls::InitInputs {
                    acr: Some(acr.acr),
                    sec2_513: Some(false),
                    gpu_4de4: false,
                },
            )
            .map_err(|_| reader.error.unwrap_or(-95))?;
        if reader.position != 41 || !state.registered() {
            return Err(-95);
        }
        reader.io.owned()?;
        if !self.matches(cache) {
            return Err(-116);
        }
        io.note(0x8e, state.client_mask);
        Ok(())
    }

    pub(super) fn matches(&self, cache: &Published<'_>) -> bool {
        let Self::Constructed(p) = self else {
            return false;
        };
        let m = &p.manager;
        let w = &p.protections;
        p.fifo == cache.owner()
            && p.acr.path == Some(AcrPath::EmptyEnd)
            && p.acr.preparation.is_none()
            && !p.acr.acr.byte_37b
            && !p.acr.acr.byte_391
            && !p.acr.display.byte_383
            && !p.acr.display.byte_384
            && AcrInput::Wpr1([w[0], w[1], w[2], w[3]]).path() == Ok(AcrPath::EmptyEnd)
            && w[2..4] == w[6..8]
            && crate::mmu::gp10x_probe::vpr_decode::indexed([w[8], w[9], w[10]]).flag
            && p.acr.mask_before_init == 0
            && m.lsfm.mask == 0
            && !m.lsfm.byte_190
            && m.lsfm.versions == [1; 4]
            && m.lsfm.clients == 5
            && m.clients.count == 5
            && m.clients.falcons[..5] == [4, 3, 0, 1, 2]
            && super::matches(
                &m.clients.ids,
                &[
                    FALCON_SEC2,
                    FALCON_PMU,
                    FALCON_FECS,
                    FALCON_GPCCS,
                    FALCON_NVDEC,
                    0,
                    0,
                    0,
                ],
            )
            && m.falcons.iter().zip(IDS).all(|(f, id)| {
                f.word_608 == id
                    && f.word_650 == 1
                    && f.instance_first == 2
                    && f.byte_3a7
                    && !f.byte_3a8
                    && f.byte_3aa
            })
    }
}

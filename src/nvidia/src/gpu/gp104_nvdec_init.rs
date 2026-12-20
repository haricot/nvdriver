//! GP104 LSFM InitLocked, with the five instance-zero Falcons and the
//! regular LS signature layout. The mask and ACR inputs are the state
//! *after* PreInitLocked. No default registry, fuse or ownership assumptions.
use super::ReplayIo;
use crate::gpu::{
    gp104_nvdec_ownership, lsfm_mask as ls, nvdec_hs_run, registers::RegisterIo, wpr_blob as wpr,
};
use nv_rs_abi::NvStatus;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inputs {
    pub mask: u32,
    pub init: ls::InitInputs,
    pub gpu_5308: u32,
    /// All five +408 preparation flags set before the call. A fresh
    /// configuration starts with +608 zero even for a nonzero client id.
    pub prepared: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub status: NvStatus,
    pub mask: u32,
    pub client_mask: u32,
    pub identifier: u32,
    pub managed: bool,
    pub skipped: bool,
}

impl State {
    /// _nv043190rm returns the disable bit. A zero result alone does
    /// not establish that the manager actually registered the engine.
    pub fn disabled(self) -> bool {
        gp104_nvdec_ownership::original_lsfm_mask_query(self.mask, self.identifier)
    }

    pub fn registered(self) -> bool {
        self.status == NvStatus::OK
            && self.identifier == wpr::FALCON_NVDEC
            && self.client_mask & (1 << wpr::FALCON_NVDEC) != 0
            && self.managed
            && !self.skipped
            && !self.disabled()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Image(wpr::Error),
    Manager(ls::Error),
}

/// _nv043236rm and _nv043182rm up to the region request. Registration
/// order differs from both consideration order and the WPR header order.
/// Only the LS metadata is needed here, never a framebuffer placement.
pub fn replay(
    io: &mut impl ReplayIo,
    pack: &super::Pack<'_>,
    inputs: Inputs,
) -> Result<State, Error> {
    let records = wpr::gp104_signatures(pack).map_err(Error::Image)?;
    let mut manager = Manager::new(
        ls::Lsfm {
            mask: inputs.mask,
            ..Default::default()
        },
        inputs.gpu_5308,
        inputs.prepared,
        records.map(|r| ls::signature_prepared(r.bytes()).unwrap_or(ls::Prepared::NoSignature)),
    );
    manager.register(io, inputs.init).map_err(Error::Manager)
}

/// Owned LSFM objects. No references to the packet or the register reader
/// survive registration. This boundary deliberately precedes _nv016949rm.
pub(crate) struct Manager {
    pub(crate) lsfm: ls::Lsfm,
    pub(crate) clients: ls::Clients,
    pub(crate) falcons: [ls::Falcon; 5],
}

impl Manager {
    #[inline(always)]
    pub(crate) fn new(
        lsfm: ls::Lsfm,
        gpu_5308: u32,
        prepared: bool,
        records: [ls::Prepared; 5],
    ) -> Self {
        let engines = [
            0x5ee8_dc00,
            0x4781_e800,
            nvdec_hs_run::NVDEC_ENGINE,
            ls::ENGINE_PMU,
            ls::ENGINE_SEC2,
        ];
        let falcon = |i: usize| {
            let record = records[i];
            ls::Falcon {
                engine_5ec: engines[i],
                byte_3a5: false,
                byte_3a7: false,
                byte_3a8: false,
                byte_3aa: false,
                word_608: match record {
                    ls::Prepared::Signature { word_608, .. } if prepared => word_608,
                    _ => 0,
                },
                word_650: 1,
                instance_first: ls::instance_first(gpu_5308),
                prepared: record,
            }
        };
        // Build directly in the destination. An intermediate from_fn
        // array lowers to an out-of-line memcpy in the kernel.
        Self {
            lsfm,
            falcons: [falcon(0), falcon(1), falcon(2), falcon(3), falcon(4)],
            clients: ls::Clients::default(),
        }
    }

    pub(crate) fn register(
        &mut self,
        io: &mut impl RegisterIo,
        inputs: ls::InitInputs,
    ) -> Result<State, ls::Error> {
        let status = ls::init_locked(
            io,
            &mut self.lsfm,
            inputs,
            &mut self.falcons,
            &[0, 1, 2, 3, 4],
            3,
            &mut self.clients,
        )?;
        let nvdec = &self.falcons[2];
        let clients = &self.clients;
        let client_mask = clients.ids[..clients.count]
            .iter()
            .fold(0, |mask, id| mask | (1 << id));
        Ok(State {
            status,
            mask: self.lsfm.mask,
            client_mask,
            identifier: nvdec.word_608,
            managed: nvdec.byte_3a7,
            skipped: nvdec.byte_3a8,
        })
    }
}

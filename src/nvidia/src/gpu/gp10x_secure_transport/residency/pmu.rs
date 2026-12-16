//! Host preparation of the five signed clients in the *same* residency
//! slot as the smaller Linux image. Neither the three-client transport nor
//! its WPR readback contract accepts this claim.
use super::{Error, Residency};
use crate::gpu::{
    acr_load::Request,
    firmware_pack::Pack,
    firmware_unpack::Workspace,
    gp104_pmu::{layout, Resident},
    lsf_entry::AllocationRequest,
    wpr_blob::{self, Composed, Inputs},
};
use crate::rmapi::gp10x_layout::Projection;
use core::num::NonZeroU64;

#[must_use = "keep this claim until cancellation or verified retirement"]
pub struct PmuClaim {
    id: u64,
    layout: layout::Layout,
    request: AllocationRequest,
}

impl PmuClaim {
    pub fn layout(&self) -> &layout::Layout {
        &self.layout
    }
}

impl Residency {
    /// As for reserve_capture, a complete physical grant is a prerequisite.
    /// The caller must retain exclusion for the entire tail, including PMU
    /// translation tables, the surface and padding above the primary image.
    pub fn reserve_pmu_capture(
        &mut self,
        heap: Projection,
        generation: NonZeroU64,
    ) -> Result<PmuClaim, Error> {
        self.check_generation(generation)?;
        let request = AllocationRequest::for_lsf(0xc6000, false, false, false)
            .map_err(|_| Error::Geometry)?;
        let layout = layout::plan(heap, request).map_err(|_| Error::Geometry)?;
        let id = self.reserve_span(layout.excluded)?;
        self.last_generation = generation.get();
        Ok(PmuClaim {
            id,
            layout,
            request,
        })
    }

    /// The host-only profile has no device upload or start operation.
    /// Never reuse this cancellation operation for staged firmware.
    pub fn cancel_pmu(&mut self, claim: &mut PmuClaim) -> Result<(), Error> {
        let active = self
            .active
            .as_ref()
            .filter(|a| a.id == claim.id)
            .ok_or(Error::Foreign)?;
        if active.phase != super::Phase::Reserved || self.window.recovery_required() {
            return Err(Error::Busy);
        }
        self.active = None;
        claim.id = 0;
        Ok(())
    }
}

/// Caller-owned storage. Neither the 896 KiB image nor decoder workspace
/// belongs on a kernel stack. Only the logical image is exposed on success.
pub struct Storage<'a> {
    pub workspace: &'a mut Workspace,
    pub scratch: &'a mut [u8],
    pub output: &'a mut [u8],
    pub composed: &'a mut Composed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PrepareError {
    Retired,
    Profile,
    Firmware(wpr_blob::Error),
    ResidentMismatch,
}

#[must_use]
pub struct Prepared<'a> {
    claim: &'a PmuClaim,
    bytes: &'a [u8],
    image: &'a Composed,
}

impl Prepared<'_> {
    pub fn layout(&self) -> &layout::Layout {
        self.claim.layout()
    }
    pub fn bytes(&self) -> &[u8] {
        self.bytes
    }
    pub fn request(&self) -> Request {
        Request::from_image(self.image)
    }
}

impl PmuClaim {
    /// Regular LS profile. Only the allocator's primary address may enter
    /// the descriptors. Independently compare the resident payload before
    /// exposing bytes to a future transport. This is not authentication.
    pub fn compose<'a>(
        &'a self,
        pack: &Pack<'_>,
        inputs: &Inputs,
        resident: &Resident<'_>,
        storage: Storage<'a>,
    ) -> Result<Prepared<'a>, PrepareError> {
        use PrepareError::*;
        if self.id == 0 {
            return Err(Retired);
        }
        if [inputs.pmu_debug_word, inputs.nvdec_select_word]
            .iter()
            .any(|&v| v == u32::MAX || v >> 20 == 0xbad)
            || inputs.pmu_debug_word & (1 << 20) != 0
            || inputs.pmu_hwcfg != 0x400e0100
            || inputs.sec2_hwcfg != 0x20420100
        {
            return Err(Profile);
        }
        let bound = Inputs {
            region_base: self.layout.primary.start,
            ..*inputs
        };
        let Storage {
            workspace,
            scratch,
            output,
            composed,
        } = storage;
        let output = output
            .get_mut(..self.request.allocation_bytes as usize)
            .ok_or(Profile)?;
        wpr_blob::Firmware::Gp104
            .compose_into(pack, &bound, workspace, scratch, output, composed)
            .map_err(PrepareError::Firmware)?;
        let ids = [
            wpr_blob::FALCON_NVDEC,
            wpr_blob::FALCON_GPCCS,
            wpr_blob::FALCON_FECS,
            wpr_blob::FALCON_PMU,
            wpr_blob::FALCON_SEC2,
        ];
        if composed.request != self.request
            || composed.total_bytes != self.request.logical_bytes
            || composed.count != ids.len()
            || !composed.clients[..ids.len()]
                .iter()
                .zip(ids)
                .all(|(item, id)| item.is_some_and(|p| p.falcon_id == id))
        {
            return Err(Profile);
        }
        let bytes = output.get(..composed.total_bytes as usize).ok_or(Profile)?;
        let pmu = composed.clients[3].ok_or(Profile)?;
        let start = pmu.placement.image_offset as usize;
        let end = start.checked_add(pmu.image_bytes as usize).ok_or(Profile)?;
        if bytes.get(start..end) != Some(resident.image) {
            return Err(ResidentMismatch);
        }
        Ok(Prepared {
            claim: self,
            bytes,
            image: composed,
        })
    }
}

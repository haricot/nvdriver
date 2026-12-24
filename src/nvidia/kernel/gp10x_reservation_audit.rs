// SPDX-License-Identifier: MIT
use nv_rs_core::{
    gpu::gp10x_vpr_scrub::{ProtectionEnvelope, ProtectionSnapshot},
    mmu::gp10x_vram::Gp10xCapacity,
};

/// Read-only reservation audit snapshot including the conservative VPR/WPR2/+ca8 envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReservationAudit {
    pub(crate) capacity: Gp10xCapacity,
    pub(crate) snapshot: ProtectionSnapshot,
    pub(crate) envelope: ProtectionEnvelope,
    pub(crate) vpr_locked: bool,
    pub(crate) wpr2_active: bool,
}

impl ReservationAudit {
    pub(crate) fn from_snapshot(capacity: Gp10xCapacity, snapshot: ProtectionSnapshot) -> Self {
        Self {
            capacity,
            snapshot,
            envelope: snapshot.protection_envelope(capacity.addressable_bytes()),
            vpr_locked: snapshot.vpr_locked(),
            wpr2_active: snapshot.wpr2_active(),
        }
    }
}

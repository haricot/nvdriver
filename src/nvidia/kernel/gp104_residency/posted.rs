// SPDX-License-Identifier: MIT
//! SD-33 and SD-34 share a read-only BAR0 inspection. The initial
//! descriptor is evidence of geometry, never a free-space inventory.
use super::*;
use crate::pci::LinuxPci;
use nv_rs_core::{
    fifo::load::gp104::window,
    gpu::vbios_devinit::gp104_posted_capacity,
    mmu::{gp10x_probe, gp10x_reservations::maxq, gp10x_vram::Gp10xCapacity, placement},
};

struct Passive<'a>(&'a mut LinuxPci);

impl gp10x_probe::Io for Passive<'_> {
    type Error = i32;
    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        self.0.read(u64::from(offset))
    }
    fn write32(&mut self, _: u32, _: u32) -> Result<(), i32> {
        Err(-13)
    }
}
impl window::Io for Passive<'_> {
    fn owned(&mut self) -> Result<(), i32> {
        // Exclusive BAR0. The adapter checks PCI, power and configuration
        // inside each read. No access to the framebuffer in this phase.
        gp104_posted_capacity(self.0).map(|_| ())
    }
    fn note(&mut self, _: u32, _: u32) {}
}

fn descriptor(io: &mut impl RegisterIo) -> Result<(Gp10xCapacity, u32, Region), i32> {
    scanout::check_bases(io).map_err(|_| -116)?;
    let capacity = gp104_posted_capacity(io)?;
    let ltc = io.read32(placement::LTC_COUNT).map_err(|_| -5)?;
    let raw = io.read32(placement::FRAMEBUFFER_RANGE).map_err(|_| -5)?;
    let original = placement::gp104_initial_region(ltc, raw).map_err(|_| -5)?;
    if raw != 0x208
        || capacity.raw() != raw
        || capacity.addressable_bytes() != maxq::TOP
        || original.base != 0
        || original.limit != maxq::TOP - 1
    {
        return Err(-116);
    }
    Ok((capacity, ltc, original))
}

pub(super) struct Posted {
    pub(super) capacity: Gp10xCapacity,
    ltc: u32,
    pub(super) cycle: handoff::ProtectionCycle,
}

impl Posted {
    #[inline(never)]
    pub(super) fn capture(
        io: &mut LinuxPci,
        ledger: &mut probe::Ledger,
    ) -> Result<(Self, Region), i32> {
        if ledger.quarantined() {
            return Err(-16);
        }
        let (capacity, ltc, region) = descriptor(io)?;
        // Reading the indexed WPR/VPR words advances both selectors. An
        // incomplete turn can leave them changed even before the display
        // handoff. Only a verified full cycle clears this temporary hold.
        ledger.quarantined = true;
        let cycle = handoff::protection_cycle(&mut Passive(io))?;
        ledger.quarantined = false;
        Ok((
            Self {
                capacity,
                ltc,
                cycle,
            },
            region,
        ))
    }

    /// Check the free descriptor supplied by the allocator before eviction.
    /// _nv043988rm gives only the original properties of the underlying
    /// region. Both the reservation records and the PCI sample must agree.
    pub(super) fn transfer(
        io: &mut LinuxPci,
        ledger: &mut probe::Ledger,
        input: &Inventory<'_>,
        layout: &Layout,
    ) -> Result<Self, i32> {
        let (posted, original) = Self::capture(io, ledger)?;
        let free = input.free_region(layout.grant_range())?;
        if !posted.cycle.inactive()
            || *free
                != (Region {
                    base: free.base,
                    limit: free.limit,
                    ..original
                })
        {
            return Err(-116);
        }
        input.verify_audit(&ReservationAudit::from_snapshot(
            posted.capacity,
            posted.cycle.snapshot,
        ))?;
        Ok(posted)
    }

    pub(super) fn revalidate(
        &self,
        io: &mut GpuRegisters,
        cycle: handoff::ProtectionCycle,
    ) -> Result<(), i32> {
        let (capacity, ltc, _) = descriptor(io)?;
        if capacity != self.capacity || self.ltc != ltc || self.cycle != cycle {
            return Err(-116);
        }
        Ok(())
    }
}

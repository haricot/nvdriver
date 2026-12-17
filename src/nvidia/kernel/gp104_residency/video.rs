//! GP104 EVO 0208 video instance. No automatic placement, fallback to
//! host memory or transfer of the table to the firmware allocator.
#[path = "scanout.rs"]
pub(crate) mod scanout;
use super::*;
use nv_rs_core::{
    gpu::gp10x_secure_transport::residency::display::Ticket,
    mmu::{
        gp106::{self, DisplayReservation, Inputs},
        gp10x_geometry::GeometryRequest,
        gp10x_reservations::{
            plan_from_protection_evidence, OwnershipReport, ProtectionEvidence, ReservationSnapshot,
        },
        placement::RegionTable,
        pramin,
        vram::Range,
    },
};

/// Supplied under the physical allocator lock, before internal allocations.
/// The scratch table is independent, preallocated and retained for rollback.
pub(crate) struct Plan<'a> {
    pub owner: OwnershipReport,
    pub snapshot: ReservationSnapshot<'a>,
    pub protections: ProtectionEvidence<'a>,
    pub request: GeometryRequest,
    pub inputs: Inputs,
    pub flags: u32,
    pub regions: &'a mut RegionTable,
    pub scratch: &'a mut RegionTable,
}

pub(crate) struct Video<'a> {
    claim: VideoClaim,
    base: u64,
    regions: &'a mut RegionTable,
    backup: &'a mut RegionTable,
    window: pramin::Window,
    touched: bool,
    failed: bool,
}

impl Plan<'_> {
    // Every free region of the allocator must also be free in the
    // independent inventory. A valid placement alone cannot prove this.
    fn validate(&self, top: u64) -> Result<(), i32> {
        let i = self.snapshot.inventory;
        if i.display.is_none_or(|d| d.is_empty()) {
            return Err(-22);
        }
        let mut next = 0;
        for r in self.regions.regions() {
            if r.base != next
                || r.limit < r.base
                || r.limit >= top
                || r.internal_heap
                || r.reserved_bytes > r.limit + 1 - r.base
            {
                return Err(-22);
            }
            next = r.limit + 1;
            if r.reserved || r.protected {
                continue;
            }
            if r.reserved_bytes != 0 {
                return Err(-16);
            }
            for group in [
                i.wpr,
                i.vpr,
                i.firmware,
                i.display,
                i.existing_allocations,
                i.other,
            ] {
                if group
                    .ok_or(-22)?
                    .iter()
                    .any(|a| a.start <= r.limit && r.base < a.end)
                {
                    return Err(-16);
                }
            }
        }
        if next != top {
            return Err(-22);
        }
        Ok(())
    }

    #[inline(never)]
    fn placement(&mut self, guard: &mut LockedGpuRegisters) -> Result<(Range, u64), i32> {
        if self.flags >> 14 & 3 != 0
            || self.inputs.heap.context > self.snapshot.capacity.addressable_bytes()
            || self.inputs.memory_extra.is_some()
            || self.inputs.display
                != Some(DisplayReservation {
                    instance_bytes: TABLE as u32,
                    heads: 4,
                })
        {
            return Err(-95);
        }
        let capacity = guard.gp104_posted_capacity()?;
        if self.inputs.framebuffer_range != capacity.raw() {
            return Err(-116);
        }
        let geometry = plan_from_protection_evidence(
            self.owner,
            capacity,
            self.snapshot,
            self.protections,
            self.request,
        )
        .map_err(|_| -22)?;
        self.validate(capacity.addressable_bytes())?;
        scanout::check_ranges(guard.gp104_residency_io().1, &self.snapshot)?;
        // _nv044065rm includes the optional 64 KiB prefix. Reserve the
        // whole allocation, never just the 32 KiB view at its beginning.
        self.scratch.copy_regions_from(self.regions);
        let layout = gp106::prepare_regions(self.inputs, self.scratch).map_err(|_| -22)?;
        let table = layout.display_instance.ok_or(-22)?;
        let span = Range {
            start: layout.reserved_base,
            end: layout
                .reserved_base
                .checked_add(layout.reserved_size)
                .ok_or(-34)?,
        };
        if layout.usable != capacity.addressable_bytes()
            || span.start < geometry.user().start
            || span.end > geometry.internal().end
            || table.start < span.start
            || table.end > span.end
            || table.start & (ALIGN - 1) != 0
            || table.end.checked_sub(table.start) != Some(TABLE)
            || table.start < layout.internal_end
            || layout.internal_base < geometry.user().start
            || span.start >= span.end
            || !self.regions.regions().iter().any(|r| {
                !r.reserved && !r.protected && r.base <= span.start && r.limit >= span.end - 1
            })
            || !self
                .scratch
                .regions()
                .iter()
                .any(|r| r.reserved && r.base == span.start && r.limit == span.end - 1)
        {
            return Err(-34);
        }
        Ok((span, table.start))
    }
}

impl<'a> Instance<Video<'a>> {
    pub(crate) fn reserve(
        ticket: &Ticket,
        guard: &mut LockedGpuRegisters,
        page: &Page,
        request: Request,
        object: Object,
        mut plan: Plan<'a>,
    ) -> Result<Self, i32> {
        if plan.owner.id != request.id || !guard.matches_gpu(&page.gpu) {
            return Err(-116);
        }
        if object.kind != 1 || object.unit != 0x102 {
            return Err(-95);
        }
        let record = object
            .record(request.client.get(), 0, request.response)
            .ok_or(-22)?;
        let gpu = page.gpu.try_clone()?;
        let (span, base) = plan.placement(guard)?;
        let claim = guard
            .gp104_residency_io()
            .0
            .hold_video(ticket, span)
            .map_err(|_| -16)?;
        // No fallible operation between publishing both exclusions.
        plan.regions.exchange_regions(plan.scratch);
        Ok(Self {
            gpu,
            request,
            object,
            record,
            state: State::Fresh,
            previous: None,
            connected: false,
            owned: false,
            retired: false,
            storage: Video {
                claim,
                base,
                regions: plan.regions,
                backup: plan.scratch,
                window: pramin::Window::new(),
                touched: false,
                failed: false,
            },
        })
    }

    /// Undo only an unexposed grant, e.g. if MSI preparation fails.
    /// No PRAMIN recovery, MMIO write or release of an installed table.
    pub(crate) fn cancel(&mut self, guard: &mut LockedGpuRegisters) -> Result<(), i32> {
        if self.state != State::Fresh
            || self.storage.failed
            || self.previous.is_some()
            || !guard.matches_gpu(&self.gpu)
            || guard.gp10x_recovery_required()
        {
            return Err(-16);
        }
        guard
            .gp104_residency_io()
            .0
            .cancel_video(&self.storage.claim)
            .map_err(|_| -16)?;
        self.storage.regions.exchange_regions(self.storage.backup);
        self.state = State::Released;
        Ok(())
    }

    /// # Safety
    /// Retain the same PCI, allocator and sequence locks and power. The
    /// caller independently drained all DMA and IRQ work and invalidated
    /// translations. No other user of the provisional layout can exist.
    pub(crate) unsafe fn drained(
        &mut self,
        guard: &mut LockedGpuRegisters,
        owner: super::super::super::console::interrupt::Stopped<'_>,
    ) -> Result<(), i32> {
        if self.state != State::Exposed
            || self.owned
            || !self.retired
            || !owner.matches(&self.gpu, self.request.id)
            || !guard.matches_gpu(&self.gpu)
            || self.storage.failed
            || guard.gp10x_recovery_required()
        {
            return Err(-116);
        }
        let (slot, io) = guard.gp104_residency_io();
        if slot.display_held() {
            return Err(-16);
        }
        panel(io, self.previous.ok_or(-116)?).map_err(|_| -16)?;
        if self.storage.load::<2>(io, (self.record.first * 8) as u64)? != [0; 2] {
            return Err(-16);
        }
        slot.release_video(&self.storage.claim).map_err(|_| -16)?;
        self.storage.regions.exchange_regions(self.storage.backup);
        self.state = State::Released;
        Ok(())
    }
}

// Verify selector writes before allowing any access through the aperture.
// A posted but ignored selector change must never target a different page.
struct Checked<'a>(&'a mut GpuRegisters);
impl pramin::Registers for Checked<'_> {
    fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
        let value = RegisterIo::read32(self.0, reg)?;
        if reg == 0x1700 && (value == u32::MAX || value >> 20 == 0xbad) {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        Ok(value)
    }
    fn write32(&mut self, reg: u32, value: u32) -> Result<(), NvStatus> {
        RegisterIo::write32(self.0, reg, value)?;
        if reg == 0x1700 && self.read32(reg)? != value {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        Ok(())
    }
}

impl Video<'_> {
    fn transfer(
        &mut self,
        io: &mut GpuRegisters,
        offset: u64,
        buf: &mut [u8],
        write: bool,
    ) -> Result<(), i32> {
        if self.failed
            || offset
                .checked_add(buf.len() as u64)
                .is_none_or(|end| end > TABLE)
        {
            return Err(-5);
        }
        self.failed = true;
        let original = read(io, 0x1700).map_err(|_| -5)?;
        self.window.observe_window(original).map_err(|_| -5)?;
        let mut checked = Checked(io);
        let result = if write {
            self.window.write(&mut checked, self.base + offset, buf)
        } else {
            self.window.read(&mut checked, self.base + offset, buf)
        };
        if result.is_err() {
            // Recover only the shared selector. Never replay a payload.
            self.window.recover(&mut checked).map_err(|_| -5)?;
        }
        expect(io, 0x1700, original).map_err(|_| -5)?;
        result.map_err(|_| -5)?;
        self.failed = false;
        Ok(())
    }
}

impl Words<GpuRegisters> for Video<'_> {
    fn word(&self) -> u32 {
        ((self.base >> 16) as u32) << 8 | 9
    }
    fn video(&self) -> Option<&VideoClaim> {
        Some(&self.claim)
    }
    fn touched(&mut self) -> &mut bool {
        &mut self.touched
    }

    fn fresh(&mut self, io: &mut GpuRegisters) -> Result<(), i32> {
        scanout::check_bases(io).map_err(|_| -116)?;
        // No destructive clearing of stale names or unrelated descriptors.
        let mut bytes = [0; 128];
        for offset in (0..TABLE).step_by(bytes.len()) {
            self.transfer(io, offset, &mut bytes, false)?;
            if bytes.iter().any(|&v| v != 0) {
                return Err(-16);
            }
        }
        Ok(())
    }
    fn load<const N: usize>(
        &mut self,
        io: &mut GpuRegisters,
        offset: u64,
    ) -> Result<[u32; N], i32> {
        let mut bytes = [[0; 4]; N];
        self.transfer(io, offset, bytes.as_flattened_mut(), false)?;
        Ok(bytes.map(u32::from_le_bytes))
    }
    fn store(&mut self, io: &mut GpuRegisters, offset: u64, words: &[u32]) -> Result<(), i32> {
        let mut bytes = [[0; 4]; 6];
        let dst = bytes.get_mut(..words.len()).ok_or(-22)?;
        for (d, w) in dst.iter_mut().zip(words) {
            *d = w.to_le_bytes();
        }
        self.transfer(io, offset, dst.as_flattened_mut(), true)
    }
}

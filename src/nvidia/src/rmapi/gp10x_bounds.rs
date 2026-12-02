//! Offline shared RMAPI/PMA extent accounting and BAR1 projection.
//! A single serialized ledger per capture is required. No live owner,
//! allocation, zeroing, mapping, pinning, PTE or hardware operation.
use super::{
    gp10x_framebuffer::HeapUsage,
    gp10x_layout::Projection,
    memory::{first_fit, Extent, FRAME},
};
use crate::mmu::{gp10x_reservations::CaptureId, vram::Range};

pub const CPU_PAGE: u64 = 4096;
pub const MAX_RECORDS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Consumer {
    Rmapi,
    UvmPma,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Clean,
    Quarantined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidRange,
    InvalidAlignment,
    NoSpace,
    TableFull,
    SequenceExhausted,
    ForeignOrStale,
    InvalidState,
    EvidenceMissing,
    InvalidWindow,
    OutsideWindow,
    AddressOverflow,
}

/// Correlation token only; not a native authorization or mapping capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    id: CaptureId,
    serial: u64,
    client: u64,
    consumer: Consumer,
    range: Range,
    page: u64,
}
impl Ticket {
    pub const fn range(self) -> Range {
        self.range
    }
    pub const fn consumer(self) -> Consumer {
        self.consumer
    }
}

#[derive(Clone, Copy)]
struct Record {
    ticket: Ticket,
    state: State,
}

fn contains(outer: Range, inner: Range) -> bool {
    inner.start < inner.end && inner.start >= outer.start && inner.end <= outer.end
}
fn overlap(a: Range, b: Range) -> bool {
    a.start < b.end && b.start < a.end
}
fn aligned(v: u64, align: u64) -> bool {
    v.is_multiple_of(align)
}

/// Fixed-capacity reference ledger. All three states occupy the same heap.
/// No dynamic allocation, no independent PMA bump pointer. The actual
/// native owner must hold the real allocator lock and enforce unique
/// generations, client identity and retirement, including mapping pins.
pub struct Ledger {
    id: CaptureId,
    projection: Projection,
    serial: u64,
    records: [Option<Record>; MAX_RECORDS],
}
impl Ledger {
    pub fn new(id: CaptureId, projection: Projection) -> Self {
        Self {
            id,
            projection,
            serial: 0,
            records: [None; MAX_RECORDS],
        }
    }

    fn heap(&self) -> Range {
        let v = self.projection.user_region();
        Range {
            start: v.base,
            end: v.last + 1,
        }
    }

    /// The same extent view can be supplied to the existing RMAPI allocator
    /// while holding the ledger lock. Includes pending and quarantined work.
    pub fn extent(&self, index: usize) -> Option<Extent> {
        self.records.iter().flatten().nth(index).map(|r| Extent {
            base: r.ticket.range.start,
            last: r.ticket.range.end - 1,
        })
    }

    pub fn usage(&self) -> HeapUsage {
        HeapUsage {
            unavailable_bytes: self
                .records
                .iter()
                .flatten()
                .map(|r| r.ticket.range.end - r.ticket.range.start)
                .sum(),
        }
    }

    /// Reserve an already selected physical range, with a second overlap
    /// check. Every successful reservation starts dirty/pending.
    pub fn reserve_rmapi(&mut self, client: u64, range: Range) -> Result<Ticket, Error> {
        self.reserve(client, Consumer::Rmapi, range, FRAME)
    }

    fn reserve(
        &mut self,
        client: u64,
        consumer: Consumer,
        range: Range,
        page: u64,
    ) -> Result<Ticket, Error> {
        if !contains(self.heap(), range)
            || !aligned(range.start, FRAME)
            || !aligned(range.end, FRAME)
            || client == 0
        {
            return Err(Error::InvalidRange);
        }
        if self
            .records
            .iter()
            .flatten()
            .any(|r| overlap(r.ticket.range, range))
        {
            return Err(Error::NoSpace);
        }
        let index = self
            .records
            .iter()
            .position(Option::is_none)
            .ok_or(Error::TableFull)?;
        let serial = self.serial.checked_add(1).ok_or(Error::SequenceExhausted)?;
        let ticket = Ticket {
            id: self.id,
            serial,
            client,
            consumer,
            range,
            page,
        };
        self.records[index] = Some(Record {
            ticket,
            state: State::Pending,
        });
        self.serial = serial;
        Ok(ticket)
    }

    /// Conservative contiguous PMA batch model, not the full UVM page ABI.
    /// Require at least one existing RMAPI frame per page. Smaller pages
    /// need separately qualified suballocation. No output array is written
    /// before the entire batch has been reserved and cleaned.
    pub fn reserve_pma(&mut self, client: u64, page: u64, count: u64) -> Result<Ticket, Error> {
        if page < FRAME || !page.is_power_of_two() {
            return Err(Error::InvalidAlignment);
        }
        let size = page
            .checked_mul(count)
            .filter(|v| *v != 0)
            .ok_or(Error::InvalidRange)?;
        if size > self.projection.user_bytes() {
            return Err(Error::NoSpace);
        }
        let heap = self.heap();
        let base = first_fit(heap.start, heap.end - 1, size, page, &|i| self.extent(i))
            .ok_or(Error::NoSpace)?;
        let end = base.checked_add(size).ok_or(Error::AddressOverflow)?;
        self.reserve(client, Consumer::UvmPma, Range { start: base, end }, page)
    }

    fn index(&self, client: u64, ticket: Ticket) -> Result<usize, Error> {
        if ticket.id != self.id || ticket.client != client {
            return Err(Error::ForeignOrStale);
        }
        self.records
            .iter()
            .position(|r| r.is_some_and(|r| r.ticket == ticket))
            .ok_or(Error::ForeignOrStale)
    }

    pub fn state(&self, client: u64, ticket: Ticket) -> Result<State, Error> {
        Ok(self.records[self.index(client, ticket)?].unwrap().state)
    }

    /// Modeled assertion only. The native caller must correlate the exact
    /// extent to a completed full scrub and prove visibility, no faults,
    /// and ownership. No default or synthetic success in live code.
    pub fn confirm_clean(
        &mut self,
        client: u64,
        ticket: Ticket,
        complete: bool,
    ) -> Result<(), Error> {
        let i = self.index(client, ticket)?;
        let r = self.records[i].as_mut().unwrap();
        if r.state != State::Pending {
            return Err(Error::InvalidState);
        }
        if !complete {
            r.state = State::Quarantined;
            return Err(Error::EvidenceMissing);
        }
        r.state = State::Clean;
        Ok(())
    }

    pub fn quarantine(&mut self, client: u64, ticket: Ticket) -> Result<(), Error> {
        let i = self.index(client, ticket)?;
        self.records[i].as_mut().unwrap().state = State::Quarantined;
        Ok(())
    }

    /// Explicit modeled retirement of all DMA/mapping references. The native
    /// owner must prove this, even for pending or clean work. Never interpret
    /// a failed scrub or a freed object handle as retirement.
    pub fn retire(&mut self, client: u64, ticket: Ticket, retired: bool) -> Result<(), Error> {
        let i = self.index(client, ticket)?;
        if !retired {
            return Err(Error::EvidenceMissing);
        }
        self.records[i] = None;
        Ok(())
    }

    /// All-or-nothing publication of one contiguous PMA batch. The page size
    /// must describe the full ticket exactly. Real PMA pin/free semantics,
    /// scatter batches and PTE creation remain unqualified.
    pub fn pma_pages(
        &self,
        client: u64,
        ticket: Ticket,
        page: u64,
        out: &mut [u64],
    ) -> Result<(), Error> {
        if self.state(client, ticket)? != State::Clean || ticket.consumer != Consumer::UvmPma {
            return Err(Error::InvalidState);
        }
        if page != ticket.page
            || page < FRAME
            || !page.is_power_of_two()
            || !aligned(ticket.range.start, page)
            || out.is_empty()
            || page.checked_mul(out.len() as u64) != Some(ticket.range.end - ticket.range.start)
        {
            return Err(Error::InvalidRange);
        }
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = ticket.range.start + i as u64 * page;
        }
        Ok(())
    }

    /// Only a numerical mapping plan for a clean RMAPI allocation. The
    /// caller must prove the live BAR1 window, target fd generation, mapping
    /// permissions, lifetime pins and page size; do not treat as mmap.
    pub fn map(
        &self,
        client: u64,
        ticket: Ticket,
        window: Window,
        target: CaptureId,
        offset: u64,
        bytes: u64,
    ) -> Result<Mapping, Error> {
        if self.state(client, ticket)? != State::Clean || ticket.consumer != Consumer::Rmapi {
            return Err(Error::InvalidState);
        }
        if target != self.id || window.id != self.id || window.projection != self.projection {
            return Err(Error::ForeignOrStale);
        }
        let start = ticket
            .range
            .start
            .checked_add(offset)
            .ok_or(Error::AddressOverflow)?;
        let end = start.checked_add(bytes).ok_or(Error::AddressOverflow)?;
        let request = Range { start, end };
        if !contains(ticket.range, request) {
            return Err(Error::InvalidRange);
        }
        let pages = Range {
            start: start & !(CPU_PAGE - 1),
            end: end
                .checked_add(CPU_PAGE - 1)
                .ok_or(Error::AddressOverflow)?
                & !(CPU_PAGE - 1),
        };
        if !contains(ticket.range, pages) || !contains(window.vram, pages) {
            return Err(Error::OutsideWindow);
        }
        let aperture_offset = window.aperture_offset + (start - window.vram.start);
        let aligned_offset = window.aperture_offset + (pages.start - window.vram.start);
        Ok(Mapping {
            bus_address: window.bus_base + aperture_offset,
            aperture_offset,
            aligned_bus_address: window.bus_base + aligned_offset,
            aligned_bytes: pages.end - pages.start,
        })
    }
}

/// Explicit contiguous linear mapping observation; no fallback identity base.
/// A native supplier must prove this describes the actual BAR1 translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    id: CaptureId,
    projection: Projection,
    vram: Range,
    aperture_offset: u64,
    bus_base: u64,
}
impl Window {
    pub fn new(
        id: CaptureId,
        projection: Projection,
        vram: Range,
        aperture_offset: u64,
        bus_base: u64,
        aperture_bytes: u64,
    ) -> Result<Self, Error> {
        if !contains(
            Range {
                start: 0,
                end: projection.capacity().addressable_bytes(),
            },
            vram,
        ) || bus_base == 0
            || aperture_bytes == 0
            || [
                vram.start,
                vram.end,
                aperture_offset,
                bus_base,
                aperture_bytes,
            ]
            .iter()
            .any(|&v| !aligned(v, CPU_PAGE))
        {
            return Err(Error::InvalidWindow);
        }
        let end = aperture_offset
            .checked_add(vram.end - vram.start)
            .ok_or(Error::AddressOverflow)?;
        if end > aperture_bytes {
            return Err(Error::InvalidWindow);
        }
        bus_base
            .checked_add(aperture_bytes)
            .ok_or(Error::AddressOverflow)?;
        Ok(Self {
            id,
            projection,
            vram,
            aperture_offset,
            bus_base,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub bus_address: u64,
    pub aperture_offset: u64,
    pub aligned_bus_address: u64,
    pub aligned_bytes: u64,
}

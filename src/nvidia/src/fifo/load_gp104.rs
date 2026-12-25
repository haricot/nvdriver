//! GP104 Max-Q, already initialized empty runlists only. This leaf cannot
//! acquire a firmware-owned FIFO, create a scheduler or grant VRAM.
use super::*;
use crate::{
    gpu::{
        gp104_fifo_observe as fifo,
        gp104_nvdec_ownership::TopologyScratch,
        legacy_hal::{chip::ChipId, fifo as hal},
    },
    mmu::{
        engine_cache,
        gp10x_reservations::{maxq, VBIOS_GUARD_BYTES},
        placement::{InternalHeap, Request},
        vram::Range,
    },
};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Owner,
    Readback(i32),
    Service(NvStatus),
    Engine { index: u32, status: NvStatus },
    Consumed,
    Memory,
}

/// _nv027760rm caches the greatest physical list ID plus one. The
/// Max-Q topology validated below has nine engines on seven lists.
pub const RUNLIST_COUNT: usize = 7;

// _nv040411rm selects the GR list. Only that list includes groups in
// _nv040339rm. Use the channel manager's cached count and _nv040406rm,
// not the entry size of a GV100. No guest, SLI or size override here.
fn entries(capacity: init::Capacity, graphics: bool) -> Result<u32, Error> {
    let count = capacity.channels;
    if count > u32::MAX / 2 || init::capacity(count, None) != Ok(capacity) {
        return Err(Error::Owner);
    }
    Ok(count + if graphics { capacity.groups } else { 0 })
}

/// Per-buffer limit after gp104_compute installs the seven pairs from
/// Stop::reserve in place of the larger, provisional legacy allocations.
pub fn runtime_entries(channels: u32, runlist: u32) -> Option<u32> {
    if channels != 4096 || runlist as usize >= RUNLIST_COUNT {
        return None;
    }
    entries(init::capacity(channels, None).ok()?, runlist == 0).ok()
}

fn request(capacity: init::Capacity, graphics: bool) -> Result<Request, Error> {
    let entries = entries(capacity, graphics)?;
    Ok(Request {
        size: u64::from(entries) * u64::from(hal::runlist_entry_size(ChipId::Gp104)),
        alignment: RUNLIST_BUFFER_ALIGNMENT,
        small_pages: false,
    })
}

/// Keep the borrowed cache and both grants per list in the scheduler for
/// its entire generation. Even an incomplete preempt can change hardware.
/// Dropping this object neither releases buffers nor enables scheduling.
#[must_use]
pub struct Stop<'a> {
    records: &'a [EngineRecord],
    spans: &'a [[Range; 2]; RUNLIST_COUNT],
    attempted: bool,
}

impl<'a> Stop<'a> {
    /// Reserve from a *previously granted* allocator, in first-engine order.
    /// Only a successful return publishes the caller-owned scratch array.
    /// No partial allocation escapes on failure. The scheduler must initialize
    /// its own empty owners on these buffers before run can use them.
    pub fn reserve(
        cache: &engine_cache::Published<'a>,
        capacity: init::Capacity,
        heap: &mut InternalHeap<4>,
        spans: &'a mut [[Range; 2]; RUNLIST_COUNT],
    ) -> Result<Self, Error> {
        let records = cache.records();
        validate_records(records)?;
        let mut next = *heap;
        let mut seen = 0u32;
        for i in 0..9 {
            let (list, _, _) = row(records, i).map_err(Error::Service)?;
            if seen & (1 << list) != 0 {
                continue;
            }
            seen |= 1 << list;
            let pair = &mut spans[list as usize];
            let req = request(capacity, list == 0)?;
            for span in pair {
                let allocation = next.allocate(req).map_err(|_| Error::Memory)?;
                let start = allocation.address;
                let end = start.checked_add(allocation.bytes).ok_or(Error::Memory)?;
                if start < maxq::WORK.end || end > maxq::TOP - VBIOS_GUARD_BYTES {
                    return Err(Error::Memory);
                }
                *span = Range { start, end };
            }
        }
        *heap = next;
        Ok(Self {
            records,
            spans,
            attempted: false,
        })
    }

    /// The allocator must include these ranges in its live inventory.
    pub fn spans(&self) -> &[Range] {
        self.spans.as_flattened()
    }

    pub(crate) fn records(&self) -> &'a [EngineRecord] {
        self.records
    }

    pub(crate) fn attempted(&self) -> bool {
        self.attempted
    }

    /// The caller retains the power, scheduler and register locks and the
    /// existing independent grants of both buffers per list. The service
    /// provides the live timer and recovery callbacks. No timeout fallthrough.
    pub fn run(
        &mut self,
        services: &mut impl Services,
        inputs: &Inputs<'_>,
        state: &mut State<'_>,
        scratch: &mut TopologyScratch,
    ) -> Result<(), Error> {
        if self.attempted {
            return Err(Error::Consumed);
        }
        self.attempted = true;
        if !core::ptr::eq(self.records, inputs.records)
            || inputs.pbdma_count != 4
            || inputs.config.wait_timeout_us == 0
            || inputs.gpu.byte_917
            || inputs.gpu.word_918 != 0
            || inputs.gpu.byte_926
            || state.owners.len() < RUNLIST_COUNT
            || state.owners[RUNLIST_COUNT..].iter().any(Option::is_some)
        {
            return Err(Error::Owner);
        }
        // _nv028181rm discovers missing owners *after* disabling scheduling.
        // Check all of them here before the first disable.
        for (owner, pair) in state.owners.iter().zip(self.spans) {
            let init = Buffers::at_init(pair.map(|r| r.start));
            if !owner.is_some_and(|o| o.buffers == Some(init) && !o.scheduler_50) {
                return Err(Error::Owner);
            }
        }
        let read = |s: &mut dyn RegisterIo, r| s.read32(r).map_err(|_| -5);
        fifo::check_enabled(scratch, |r| read(services, r)).map_err(Error::Readback)?;
        // _nv027770rm visits the whole engine cache, including *three*
        // visits to list zero. Use the non-forced _nv027771rm branch for
        // each engine so a late busy transition aborts the operation.
        for index in 0..9 {
            let status = stop_engine(services, inputs, state, RUNLIST_COUNT as u32, index, false)
                .map_err(Error::Service)?;
            if status != NvStatus::OK {
                return Err(Error::Engine { index, status });
            }
        }
        fifo::check_parked(scratch, |r| read(services, r)).map_err(Error::Readback)
    }
}

fn validate_records(records: &[EngineRecord]) -> Result<(), Error> {
    if hardware_engine_count(records) != Ok(9) {
        return Err(Error::Owner);
    }
    let mut seen = 0u32;
    for index in 0..9 {
        let (list, tag, _) = row(records, index).map_err(Error::Service)?;
        let lanes: &[u32] = match tag {
            0 => &[0, 1],
            7 => &[0],
            8 => &[1],
            1 | 2 | 5 => &[2],
            3 | 4 | 6 => &[3],
            _ => return Err(Error::Owner),
        };
        let graphics = records[index as usize].descriptor() == clock_gating::GRAPHICS_DESCRIPTOR;
        if graphics != (tag == 0)
            || list != (if tag < RUNLIST_COUNT as u32 { tag } else { 0 })
            || records[index as usize].pbdmas().len() != lanes.len()
            || records[index as usize]
                .pbdmas()
                .iter()
                .zip(lanes)
                .any(|(a, b)| a != b)
            || seen & (1 << tag) != 0
        {
            return Err(Error::Owner);
        }
        seen |= 1 << tag;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn gp104_stop_original_requests() {
    for channels in [1, 32, 1024, 2048, 4096, 8192] {
        let capacity = init::capacity(channels, None).unwrap();
        for (graphics, factor) in [(true, 16), (false, 8)] {
            let req = request(capacity, graphics).unwrap();
            assert_eq!(req.size, u64::from(channels) * factor);
            assert_eq!(req.alignment, 4096);
        }
    }
}

#[cfg(test)]
#[test]
fn gp104_runtime_entries_match_the_seven_grants() {
    let capacity = init::capacity(4096, None).unwrap();
    for list in 0..7 {
        let count = runtime_entries(4096, list).unwrap();
        assert_eq!(count, if list == 0 { 8192 } else { 4096 });
        assert_eq!(
            u64::from(count) * 8,
            request(capacity, list == 0).unwrap().size
        );
    }
    for (channels, list) in [(0, 0), (4095, 0), (4097, 0), (4096, 7), (4096, u32::MAX)] {
        assert_eq!(runtime_entries(channels, list), None);
    }
}

#[path = "gp104_window.rs"]
pub mod window;

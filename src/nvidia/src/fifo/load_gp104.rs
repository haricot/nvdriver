//! GP104 Max-Q, already initialized empty runlists only. This leaf cannot
//! acquire a firmware-owned FIFO, create a scheduler or grant VRAM.
use super::*;
use crate::{
    gpu::{gp104_fifo_observe as fifo, gp104_nvdec_ownership::TopologyScratch},
    mmu::{
        engine_cache,
        gp10x_reservations::{maxq, VBIOS_GUARD_BYTES},
        vram::Range,
    },
    rmapi::gp10x_layout::RUNLIST_BYTES,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Owner,
    Readback(i32),
    Service(NvStatus),
    Engine { index: u32, status: NvStatus },
    Consumed,
}

/// Hold this state in the scheduler for its entire generation. Even an
/// incomplete preempt may have changed the hardware. Never release buffers,
/// retry or enable scheduling on the basis of an error.
#[must_use]
pub struct Stop {
    owner: engine_cache::Owner,
    attempted: bool,
}

impl Stop {
    pub fn new(owner: engine_cache::Owner) -> Self {
        Self {
            owner,
            attempted: false,
        }
    }

    /// The caller retains the power, scheduler and register locks and the
    /// existing independent grants of both buffers per list. The service
    /// provides the live timer and recovery callbacks. No timeout fallthrough.
    pub fn run(
        &mut self,
        services: &mut impl Services,
        cache: &engine_cache::Published<'_>,
        inputs: &Inputs<'_>,
        state: &mut State<'_>,
        grants: &[[Range; 2]; 7],
        scratch: &mut TopologyScratch,
    ) -> Result<(), Error> {
        if self.attempted {
            return Err(Error::Consumed);
        }
        self.attempted = true;
        if cache.owner() != self.owner || !core::ptr::eq(cache.records(), inputs.records) {
            return Err(Error::Owner);
        }
        validate(inputs, state, grants)?;
        let read = |s: &mut dyn RegisterIo, r| s.read32(r).map_err(|_| -5);
        fifo::check_enabled(scratch, |r| read(services, r)).map_err(Error::Readback)?;
        // _nv027770rm visits the whole engine cache, including *three*
        // visits to list zero. Use the non-forced _nv027771rm branch for
        // each engine so a late busy transition aborts the operation.
        for index in 0..9 {
            let status =
                stop_engine(services, inputs, state, 7, index, false).map_err(Error::Service)?;
            if status != NvStatus::OK {
                return Err(Error::Engine { index, status });
            }
        }
        fifo::check_parked(scratch, |r| read(services, r)).map_err(Error::Readback)
    }
}

// Check every owner before the first disable, including the last one.
// _nv028181rm discovers missing owners *after* disabling scheduling.
fn validate(inputs: &Inputs<'_>, state: &State<'_>, grants: &[[Range; 2]; 7]) -> Result<(), Error> {
    if hardware_engine_count(inputs.records) != Ok(9)
        || inputs.pbdma_count != 4
        || inputs.config.wait_timeout_us == 0
        || inputs.gpu.byte_917
        || inputs.gpu.word_918 != 0
        || inputs.gpu.byte_926
        || state.owners.len() < 7
    {
        return Err(Error::Owner);
    }
    let mut seen = 0u32;
    for index in 0..9 {
        let (list, tag, _) = row(inputs.records, index).map_err(Error::Service)?;
        let lanes: &[u32] = match tag {
            0 => &[0, 1],
            7 => &[0],
            8 => &[1],
            1 | 2 | 5 => &[2],
            3 | 4 | 6 => &[3],
            _ => return Err(Error::Owner),
        };
        if list != (if tag < 7 { tag } else { 0 })
            || inputs.records[index as usize].pbdmas() != lanes
            || seen & (1 << tag) != 0
        {
            return Err(Error::Owner);
        }
        seen |= 1 << tag;
    }
    for (owner, pair) in state.owners.iter().zip(grants) {
        let init = Buffers::at_init(pair.map(|r| r.start));
        if !owner.is_some_and(|o| o.buffers == Some(init) && !o.scheduler_50) {
            return Err(Error::Owner);
        }
    }
    for (i, range) in grants.iter().flatten().enumerate() {
        if range.start < maxq::WORK.end
            || !range.start.is_multiple_of(RUNLIST_BUFFER_ALIGNMENT)
            || range.end > maxq::TOP - VBIOS_GUARD_BYTES
            || range
                .end
                .checked_sub(range.start)
                .is_none_or(|len| len < RUNLIST_BYTES)
            || grants
                .iter()
                .flatten()
                .take(i)
                .any(|p| p.start < range.end && range.start < p.end)
        {
            return Err(Error::Owner);
        }
    }
    Ok(())
}

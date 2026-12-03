//! Offline Pascal CE zero-fill packets and allocation admission model.
//! No channel creation, submission, physical access or live RMAPI wiring.
//! A modeled completion is not a hardware fence or ownership proof.
use super::{
    gp10x_layout::Projection,
    memory::{Video, FRAME},
};
use crate::{
    gpu::{gv100_ce_scrub::method_inc, legacy_hal::chip::profile_for_chip},
    mmu::{gp10x_reservations::CaptureId, vram::Range},
};

pub const CLASS_PASCAL_DMA_COPY_B: u32 = 0xc1b5;
pub const MAX_CHUNK_BYTES: u64 = 256 * 1024 * 1024;
pub const TRANSFER_DWORDS: usize = 15;
pub const RELEASE_DWORDS: usize = 6;
const SUBCH: u32 = 4;
const ADDRESS_LIMIT: u64 = 1 << 49;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnsupportedCopyClass,
    InvalidRange,
    Busy,
    NotReady,
    SequenceExhausted,
    MismatchedCompletion,
    CompletionUnproven,
    RetirementUnproven,
    InvalidSemaphore,
}

/// Exact modeled submission identity. Construction is restricted to Gate.
/// The supplier must ensure a unique CaptureId, one persistent gate per
/// owner/channel lifetime, and a non-reused initialized semaphore slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    owner: CaptureId,
    range: Range,
    sequence: u32,
}

impl Chunk {
    pub const fn owner(self) -> CaptureId {
        self.owner
    }
    pub const fn range(self) -> Range {
        self.range
    }
    pub const fn sequence(self) -> u32 {
        self.sequence
    }

    /// C1B5 physical LOCAL_FB zero-fill, one bounded 8-byte-element transfer.
    /// Uses the shared GPFIFO incrementing header encoding only, not the
    /// Volta channel or scrub implementation. FLUSH_ENABLE is clear here.
    /// This fragment is NOT a complete ordered submission.
    pub fn transfer(self) -> [u32; TRANSFER_DWORDS] {
        let start = self.range.start;
        let elements = ((self.range.end - start) / 8) as u32;
        [
            method_inc(SUBCH, 0x0000, 1),
            CLASS_PASCAL_DMA_COPY_B,
            method_inc(SUBCH, 0x0264, 1),
            0, // LOCAL_FB
            method_inc(SUBCH, 0x0700, 3),
            0,
            0,
            0x0103_0054,
            method_inc(SUBCH, 0x0408, 2),
            (start >> 32) as u32,
            start as u32,
            method_inc(SUBCH, 0x0418, 1),
            elements,
            method_inc(SUBCH, 0x0300, 1),
            0x0000_2582,
        ]
    }

    /// Pascal CE one-word semaphore release with flush enabled.
    /// Address validation here is numerical only: the native supplier must
    /// prove mapping, locality, ownership and visibility, initialize the
    /// slot, and implement the required host/CE ordering and fault checks.
    /// Do not concatenate fragments and assume hardware completion.
    pub fn release(self, semaphore_va: u64) -> Result<[u32; RELEASE_DWORDS], Error> {
        if semaphore_va == 0 || semaphore_va >= ADDRESS_LIMIT || !semaphore_va.is_multiple_of(4) {
            return Err(Error::InvalidSemaphore);
        }
        Ok([
            method_inc(SUBCH, 0x0240, 3),
            (semaphore_va >> 32) as u32,
            semaphore_va as u32,
            self.sequence,
            method_inc(SUBCH, 0x0300, 1),
            0x0000_000c,
        ])
    }
}

/// Caller-supplied observations for an exact chunk, not a hardware proof.
/// visibility_confirmed includes the required ordering/barrier semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub chunk: Chunk,
    pub semaphore_payload: u32,
    pub visibility_confirmed: bool,
    pub no_fault: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Dirty,
    InFlight,
    Quarantined,
    Clean,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Job {
    video: Video,
    end: u64,
    cursor: u64,
}

enum State {
    Idle,
    Dirty(Job),
    InFlight(Job, Chunk),
    Quarantined(Chunk),
    Clean(Video),
}

/// Single allocation-at-a-time model. No real extent reservation occurs.
/// A future owner must keep the actual extent reserved throughout this
/// state machine, including failure, and serialize against every allocator,
/// mapping and DMA consumer. Never recreate the gate in the same generation
/// to bypass pending work or reuse sequence numbers.
pub struct Gate {
    owner: CaptureId,
    projection: Projection,
    last_sequence: u32,
    state: State,
}

impl Gate {
    pub fn new(owner: CaptureId, projection: Projection) -> Result<Self, Error> {
        if profile_for_chip(projection.capacity().chip()).copy_class != CLASS_PASCAL_DMA_COPY_B {
            return Err(Error::UnsupportedCopyClass);
        }
        Ok(Self {
            owner,
            projection,
            last_sequence: 0,
            state: State::Idle,
        })
    }

    pub const fn phase(&self) -> Phase {
        match &self.state {
            State::Idle => Phase::Idle,
            State::Dirty(_) => Phase::Dirty,
            State::InFlight(..) => Phase::InFlight,
            State::Quarantined(_) => Phase::Quarantined,
            State::Clean(_) => Phase::Clean,
        }
    }

    /// Accept an already selected contiguous RMAPI extent for scrub planning.
    /// Scatter allocations require separate segment-aware qualification.
    /// No page/PTE-kind qualification is implied by this function.
    pub fn begin(&mut self, video: Video) -> Result<(), Error> {
        if self.phase() != Phase::Idle {
            return Err(Error::Busy);
        }
        let region = self.projection.user_region();
        let end = video
            .offset
            .checked_add(video.size)
            .ok_or(Error::InvalidRange)?;
        if video.scatter_id != 0
            || video.size == 0
            || !video.offset.is_multiple_of(FRAME)
            || !video.size.is_multiple_of(FRAME)
            || video.offset < region.base
            || end - 1 > region.last
        {
            return Err(Error::InvalidRange);
        }
        self.state = State::Dirty(Job {
            video,
            end,
            cursor: video.offset,
        });
        Ok(())
    }

    /// Mark a chunk in flight BEFORE handing it to a submission provider.
    /// Failed/uncertain submission must be treated as potentially executed.
    pub fn next_chunk(&mut self) -> Result<Chunk, Error> {
        let State::Dirty(job) = &self.state else {
            return Err(Error::NotReady);
        };
        let job = *job;
        let sequence = self
            .last_sequence
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        let end = job.cursor + (job.end - job.cursor).min(MAX_CHUNK_BYTES);
        let chunk = Chunk {
            owner: self.owner,
            range: Range {
                start: job.cursor,
                end,
            },
            sequence,
        };
        self.last_sequence = sequence;
        self.state = State::InFlight(job, chunk);
        Ok(chunk)
    }

    /// Advance only on exact identity, payload, fault-free completion and
    /// visibility. Unrelated or stale observations cannot advance this job.
    pub fn complete(&mut self, report: Completion) -> Result<(), Error> {
        let State::InFlight(job, expected) = &self.state else {
            return Err(Error::NotReady);
        };
        if report.chunk != *expected || report.semaphore_payload != expected.sequence {
            return Err(Error::MismatchedCompletion);
        }
        if !report.visibility_confirmed || !report.no_fault {
            self.state = State::Quarantined(*expected);
            return Err(Error::CompletionUnproven);
        }
        let mut job = *job;
        job.cursor = expected.range.end;
        self.state = if job.cursor == job.end {
            State::Clean(job.video)
        } else {
            State::Dirty(job)
        };
        Ok(())
    }

    /// Timeout or uncertain write: no CPU fallback or publication allowed.
    pub fn fail(&mut self, chunk: Chunk) -> Result<(), Error> {
        let State::InFlight(_, expected) = &self.state else {
            return Err(Error::NotReady);
        };
        if chunk != *expected {
            return Err(Error::MismatchedCompletion);
        }
        self.state = State::Quarantined(chunk);
        Ok(())
    }

    /// A native supplier must actually stop/retire all work and establish
    /// hardware continuity before asserting retirement. This only drops the
    /// modeled failed job; it NEVER certifies that its range is clean.
    /// Subsequent use requires a new complete scrub, not just the tail.
    pub fn retire_failed(&mut self, chunk: Chunk, retirement_confirmed: bool) -> Result<(), Error> {
        let State::Quarantined(expected) = &self.state else {
            return Err(Error::NotReady);
        };
        if chunk != *expected {
            return Err(Error::MismatchedCompletion);
        }
        if !retirement_confirmed {
            return Err(Error::RetirementUnproven);
        }
        self.state = State::Idle;
        Ok(())
    }

    /// Consume the modeled admission once, only after all chunks complete.
    /// This is not a transferable hardware capability or authorization for
    /// class 0x40; the kernel must still verify ownership and publish atomically.
    pub fn take_clean(&mut self) -> Result<Video, Error> {
        let State::Clean(video) = &self.state else {
            return Err(Error::NotReady);
        };
        let video = *video;
        self.state = State::Idle;
        Ok(video)
    }
}

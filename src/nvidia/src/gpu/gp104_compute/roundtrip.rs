// SPDX-License-Identifier: MIT
//! Data witness for the single-block add_sm61 fixture. The device owner
//! supplies transport, ordering and queue samples. Nothing here issues MMIO,
//! grants a lease, or turns a simulated result into hardware evidence.
use super::{Bar1, CaptureId, Fifo, GrReadback, Layout, ResidentGr};
use crate::{
    compute::pascal::{self, Launch},
    le::idx,
};

const WORDS: usize = Bar1::PAGE as usize / 4;
const PAGES: u64 = 9;

/// The existing SM61 fixture maps the first nine contiguous user pages.
/// Bindings::launch checks the individual virtual address field widths.
pub const fn bindings(fifo: u64) -> Option<pascal::Bindings> {
    if !fifo.is_multiple_of(Bar1::PAGE) || fifo.checked_add(PAGES * Bar1::PAGE - 1).is_none() {
        return None;
    }
    Some(pascal::Bindings {
        fifo,
        input: fifo + 2 * Bar1::PAGE,
        output: fifo + 3 * Bar1::PAGE,
        program: fifo + 4 * Bar1::PAGE,
        constants: fifo + 5 * Bar1::PAGE,
        qmd: fifo + 6 * Bar1::PAGE,
        completion: fifo + 7 * Bar1::PAGE,
        push: fifo + 8 * Bar1::PAGE,
    })
}

/// The launch and its expected data share one immutable set of parameters.
pub struct Challenge {
    id: CaptureId,
    fifo: u64,
    threads: u32,
    delta: u32,
    launch: Launch,
}

impl Challenge {
    pub fn new(
        id: CaptureId,
        fifo: u64,
        threads: u32,
        sequence: u32,
        delta: u32,
    ) -> Result<Self, pascal::Error> {
        Ok(Self {
            id,
            fifo,
            threads,
            delta,
            launch: bindings(fifo)
                .ok_or(pascal::Error::Address)?
                .launch(threads, sequence, delta)?,
        })
    }

    /// The release payload changes on each submission. Every lane has a
    /// distinct input. Its output sentinel differs from the intended result
    /// even when the arithmetic wraps, and remains in every inactive lane.
    fn lane(&self, index: usize, complete: bool) -> (u32, u32) {
        let n = self.id.generation.get();
        let seed = self.id.gpu_id ^ n as u32 ^ (n >> 32) as u32 ^ self.launch.payload();
        let input = seed.wrapping_sub(index as u32 * 0x10203);
        let sum = input.wrapping_add(self.delta);
        let guard = input.rotate_left(13) ^ 0xa5a5_a5a5;
        (
            input,
            if complete && index < self.threads as usize {
                sum
            } else {
                guard ^ u32::from(guard == sum)
            },
        )
    }

    /// Caller-provided pages keep the kernel stack independent of page size.
    pub fn prepare_pages(&self, input: &mut [u8; WORDS * 4], output: &mut [u8; WORDS * 4]) {
        for index in 0..WORDS {
            let (src, guard) = self.lane(index, false);
            idx::put_u32(input, 4 * index, src);
            idx::put_u32(output, 4 * index, guard);
        }
    }
}

/// A transport-only check may consume a release but never one issued
/// with a data witness. The same restriction applies in reverse.
pub enum Request {
    Transport(Launch),
    Add(Challenge),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Flight {
    Transport,
    Add(CaptureId),
}

impl Request {
    fn flight(&self) -> Flight {
        match self {
            Self::Transport(_) => Flight::Transport,
            Self::Add(trial) => Flight::Add(trial.id),
        }
    }

    pub fn launch(&self) -> &Launch {
        match self {
            Self::Transport(launch) => launch,
            Self::Add(challenge) => &challenge.launch,
        }
    }
}

/// The data result describes one add_sm61 packet in this capture only.
/// The caller must report separately which backend performed the work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    Transport,
    Add {
        id: CaptureId,
        payload: u32,
        threads: u32,
    },
}

type Sample = (u32, u32, u32);

impl Fifo {
    fn producer_ready(&self) -> bool {
        !self.lost.get()
            && !self.retiring
            && self.pending.get().is_none()
            && self.queue.packet_idle()
    }

    /// Reservation failure makes this slot non-reusable, but only a PUT
    /// attempt can leave work on the device. Even an ambiguous PUT error
    /// must keep the claim pinned if consumption cannot be confirmed.
    pub(super) fn issue<E>(
        &self,
        request: &Request,
        sample: Sample,
        stage: impl FnOnce(u32) -> Result<Sample, E>,
        publish: impl FnOnce(u32) -> Result<(), E>,
    ) -> Result<Option<u32>, E> {
        if !self.producer_ready() {
            return Ok(None);
        }
        let (get, put, signal) = sample;
        self.queue
            .issue_slot(request.launch(), get, put, signal, stage, |next| {
                self.pending.set(Some(request.flight()));
                publish(next)
            })
    }

    pub(super) fn consume(
        &self,
        request: &Request,
        sample: Sample,
        verify: impl FnOnce(&Challenge, u32) -> bool,
    ) -> Option<Completion> {
        let (get, put, signal) = sample;
        if self.lost.get()
            || self.pending.get() != Some(request.flight())
            || !self
                .queue
                .observe_release(request.launch(), get, put, signal)
        {
            return None;
        }
        let result = match request {
            Request::Transport(_) => Some(Completion::Transport),
            Request::Add(trial) if verify(trial, signal) => Some(Completion::Add {
                id: trial.id,
                payload: signal,
                threads: trial.threads,
            }),
            Request::Add(_) => {
                self.lost.set(true);
                None
            }
        };
        // GET, PUT and release have matched, including on data failure.
        // Only independent full quiescence may now release the images.
        self.pending.set(None);
        result
    }
}

/// Short-lived view of one promoted channel. Keep the queue and pending
/// observation inside the retained FIFO, including while a result is read.
pub struct Channel<'a> {
    pub(super) fifo: &'a Fifo,
    pub(super) gr: &'a ResidentGr,
    pub(super) io: &'a dyn GrReadback,
    pub(super) layout: &'a Layout,
    pub(super) current: &'a mut dyn FnMut() -> bool,
}

impl Channel<'_> {
    pub(super) fn admit(&mut self) -> bool {
        if self.fifo.lost.get() || !(self.current)() {
            self.fifo.lost.set(true);
            return false;
        }
        true
    }

    pub fn packet_idle(&self) -> bool {
        self.fifo.producer_ready()
    }

    fn transfer_pages_match(&self, trial: &Challenge) -> bool {
        let binding = self.layout.binding();
        let projection = binding.projection;
        binding.id == trial.id
            && self.gr.link.gpfifo == trial.fifo
            && self.gr.link.entries == pascal::ENTRIES
            && projection.user_bytes() >= PAGES * Bar1::PAGE
            && (0..PAGES).all(|page| {
                let offset = page * Bar1::PAGE;
                self.gr
                    .check_page(
                        self.io,
                        super::Area::RingPte,
                        offset as u32,
                        trial.fifo + offset,
                        projection.user_region().base + offset,
                    )
                    .is_ok()
            })
    }

    /// Read the actual data, never caller-provided digest or expected words.
    /// Check all nine mappings on both sides of the page scans. A PTE value
    /// never becomes the source address for a physical read.
    fn verify_data(&mut self, trial: &Challenge, complete: bool, signal: u32) -> bool {
        if !self.admit() || !self.transfer_pages_match(trial) {
            return false;
        }
        let Some(pages) = bindings(self.layout.binding().projection.user_region().base) else {
            return false;
        };
        for index in 0..WORDS {
            let (input, output) = trial.lane(index, complete);
            let offset = 4 * index as u64;
            if self.io.gr_word(pages.input + offset) != Some(input)
                || self.io.gr_word(pages.output + offset) != Some(output)
            {
                return false;
            }
        }
        self.io.gr_word(pages.completion) == Some(signal)
            && self.transfer_pages_match(trial)
            && self.gr.check_resident_gr(self.io).is_ok()
            && self.admit()
    }

    /// Use the Pascal queue for slot reservation, wrap and publication.
    /// Check the input and untouched output after the transport has drained
    /// staged writes. Sample GET, PUT and release again after the long read.
    pub fn issue_slot<E>(
        &mut self,
        request: &Request,
        sample: Sample,
        stage: impl FnOnce(u32) -> Result<(), E>,
        resample: impl FnOnce() -> Result<Sample, E>,
        publish: impl FnOnce(u32) -> Result<(), E>,
    ) -> Result<Option<u32>, E> {
        if !self.packet_idle() || !self.admit() {
            return Ok(None);
        }
        if let Request::Add(trial) = request {
            if !self.transfer_pages_match(trial) {
                self.fifo.lost.set(true);
                return Ok(None);
            }
        }
        let result = self.fifo.issue(
            request,
            sample,
            |slot| {
                stage(slot).map_err(Some)?;
                if let Request::Add(trial) = request {
                    if !self.verify_data(trial, false, sample.2) {
                        self.fifo.lost.set(true);
                        return Err(None);
                    }
                }
                let fresh = resample().map_err(Some)?;
                self.admit().then_some(fresh).ok_or(None)
            },
            |next| publish(next).map_err(Some),
        );
        match result {
            Ok(slot) => Ok(slot),
            Err(Some(e)) => Err(e),
            Err(None) => Ok(None),
        }
    }

    /// Matching GET/PUT and a release suffice only for transport. A measured
    /// launch also requires a fresh read barrier and both full data pages.
    /// Any disagreement after release closes admission until teardown.
    pub fn observe_release(
        &mut self,
        request: &Request,
        sample: Sample,
        read_barrier: impl FnOnce() -> bool,
    ) -> Option<Completion> {
        if !self.admit() {
            return None;
        }
        self.fifo.consume(request, sample, |trial, signal| {
            read_barrier() && self.verify_data(trial, true, signal)
        })
    }
}

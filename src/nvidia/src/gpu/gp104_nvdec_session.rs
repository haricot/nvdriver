//! GP104 Max-Q before WPR placement. One CPU replay for one parked
//! scheduler capture. No physical transport, heap, DMA or PMU grant.
//!
//! The extra reads, bounds and restoration below are local checks around
//! the original replay. They must never be counted as original RM actions.
use super::policy::{self, Control};
use super::{
    init, interrupt, replay_scrub, Pack, ReplayError, ReplayIo, Scrub, ScrubInputs, Workspace,
};
use crate::{
    gpu::{
        clock_gating,
        clock_gating_providers::{Diagnostics, Registry},
        gp104_fifo_observe,
        gp104_nvdec_ownership::{
            self as owner, Capacity, FifoProjection, Topology, TopologyScratch,
        },
        nvdec_hs_run::{self as hs, Io},
        registers::RegisterIo,
    },
    mmu::{
        engine_cache::Published,
        engine_discovery::EngineRecord,
        gp10x_probe::WPR_INDEX,
        gp10x_reservations::{validate_vpr_words, CaptureId, Evidence},
    },
};
use nv_rs_abi::NvStatus;

const BOOT: u32 = 0x1340_00a1;
const LOST: NvStatus = NvStatus::INVALID_LOCK_STATE;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Untouched,
    /// Set before the first potentially effective PMC write.
    EnablePending,
    Enabled,
    CapacityChecked,
    StartPending,
    Halted,
    /// An asynchronous service may still act on the earlier HALT.
    ServicePending,
    Disabling,
    /// LSFM retained ownership. No OBJMC write is permitted.
    PmcRetained,
    /// The disable store may have reached PMC. No further Falcon access.
    DisablePending,
    /// First readback only. Topology, PMC and VPR still need verification.
    Disabled,
    /// PMC restored with the same FIFO owner and all seven lists still parked.
    Returned,
}

/// Failure after an observed stop. Reconciliation never clears this status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticFailure {
    Mailbox(NvStatus),
    Wait(NvStatus),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Consumed,
    Foreign,
    Parked(i32),
    Topology(owner::Error),
    Manager(init::Error),
    Policy(policy::Error),
    Preparation(NvStatus),
    Recovery,
    PmcRetained,
    Readback,
    Authentication(Evidence),
    InvalidProfile,
    Scrub(ReplayError),
    Cursor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VprReadback {
    /// Full cycles in selector order. Word 3 remains opaque.
    pub before: [u32; 4],
    pub after_halt: [u32; 4],
    pub after_return: Option<[u32; 4]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub phase: Phase,
    pub policy: Option<policy::State>,
    pub manager: Option<init::State>,
    pub lost: bool,
    pub authentication: Evidence,
    /// A correlated IRQ contributes diagnostics only.
    pub interrupt: Option<interrupt::Diagnostic>,
    /// The batch ceased to be the latest before release.
    pub events_changed: bool,
    /// The normal NVDEC Load path intervened, or its state became unknown.
    pub load_changed: bool,
    /// Also retained when the independent reply is missing or negative.
    pub vpr: Option<VprReadback>,
    /// A failed or partial WPR cycle makes the inherited cursor uncertain.
    pub wpr_error: Option<NvStatus>,
    pub diagnostic_failure: Option<DiagnosticFailure>,
    pub recovery_attempted: bool,
    pub shutdown_attempted: bool,
    /// From explicit recovery only. Never promotes a failed or timed-out run.
    pub recovered_words: Option<[u32; 3]>,
    /// Set only after matching the driver's two reads against full cycles,
    /// independently confirming HALT and checking this attempt's verdict.
    pub transition_confirmed: bool,
    pub capacity: Option<Capacity>,
    /// Retained even if the restoration write itself reports an error.
    pub pending_cursor: Option<u32>,
    pub cursor_error: Option<NvStatus>,
    pub last_scrub_word: Option<u32>,
    pub first_bad_word: Option<(u32, u32)>,
}

impl Progress {
    /// A halted Falcon can still have outstanding hardware state. No
    /// return path here releases a PCI, FIFO, power or memory owner.
    pub fn engine_touched(self) -> bool {
        self.phase != Phase::Untouched
    }

    /// Final CPU replay result, after the parked FIFO, VPR and original
    /// PMC state have all been rechecked. This never grants VRAM access.
    pub fn recovered_transition(&self) -> bool {
        self.phase == Phase::Returned
            && self.shutdown_attempted
            && !self.recovery_attempted
            && !self.lost
            && !self.events_changed
            && !self.load_changed
            && self.pending_cursor.is_none()
            && self.cursor_error.is_none()
            && self.wpr_error.is_none()
            && self.diagnostic_failure.is_none()
            && self.authentication == Evidence::Confirmed
            && self.transition_confirmed
            && self
                .vpr
                .is_some_and(|v| v.after_return == Some(v.after_halt))
    }
}

/// A successful run only returns observations. Retain the session after
/// any error to inspect the first affected stage. No automatic retry.
#[must_use]
pub struct Session<'a, S: Control> {
    bus: Checked<'a, S>,
    consumed: bool,
    disable: Option<(hs::Falcon, hs::Inputs)>,
    checkpoint: Option<Checkpoint>,
}

type Cycle = (u32, [u32; 4]);

/// Passive echo period of the qualified Max-Q profile. Only selectors
/// 0..=5 are used as protection data. The others must stay identical.
#[derive(Clone, Copy, PartialEq, Eq)]
struct WprCycle {
    first: u32,
    words: [u32; 16],
}

enum Checkpoint {
    /// Restored once, still requires independent read-only reconciliation.
    Diagnostic(Cycle),
    Settled(Cycle),
}

struct Checked<'a, S> {
    inner: &'a mut S,
    binding: policy::Binding,
    load_count: Option<u32>,
    next_event: Option<u64>,
    closed_sequence: Option<u64>,
    wpr: Option<WprCycle>,
    saved: Option<[u32; 4]>,
    post_halt: [Option<u32>; 3],
    ptop: [u32; 64],
    ls_fuse: Option<u32>,
    image_selector: Option<u32>,
    records: &'a [EngineRecord],
    pmc: u32,
    mask: u32,
    hwcfg1: Option<u32>,
    checks_left: u32,
    progress: Progress,
}

impl<'a, S: Control> Session<'a, S> {
    /// Limit timeout checks across both waits even if a simulated clock
    /// stops advancing. This is a local bound, independent of RM time.
    pub fn new(io: &'a mut S, cache: &'a Published<'_>, max_checks: u32) -> Result<Self, Error> {
        let binding = io
            .binding(policy::Domain::Pci)
            .map_err(|_| Error::Foreign)?;
        if binding.fifo != cache.owner() || binding.check(io).is_err() {
            return Err(Error::Foreign);
        }
        Ok(Self {
            consumed: false,
            disable: None,
            checkpoint: None,
            bus: Checked {
                inner: io,
                binding,
                load_count: None,
                next_event: None,
                closed_sequence: None,
                wpr: None,
                saved: None,
                post_halt: [None; 3],
                ptop: [0; 64],
                ls_fuse: None,
                image_selector: None,
                records: cache.records(),
                pmc: 0,
                mask: 0,
                hwcfg1: None,
                checks_left: max_checks,
                progress: Progress {
                    phase: Phase::Untouched,
                    policy: None,
                    manager: None,
                    lost: false,
                    authentication: Evidence::Unknown,
                    interrupt: None,
                    events_changed: false,
                    load_changed: false,
                    vpr: None,
                    wpr_error: None,
                    diagnostic_failure: None,
                    recovery_attempted: false,
                    shutdown_attempted: false,
                    recovered_words: None,
                    transition_confirmed: false,
                    capacity: None,
                    pending_cursor: None,
                    cursor_error: None,
                    last_scrub_word: None,
                    first_bad_word: None,
                },
            },
        })
    }

    pub fn progress(&self) -> Progress {
        self.bus.progress
    }

    /// The caller supplies LS metadata and the separate HS bundle. No
    /// source of a physical ownership grant implements ReplayIo.
    pub fn run(
        &mut self,
        topology: &mut TopologyScratch,
        runtime: &Pack<'_>,
        bundle: &Pack<'_>,
        buffers: (&mut Workspace, &mut [u8]),
        inputs: ScrubInputs,
    ) -> Result<Scrub, Error> {
        if core::mem::replace(&mut self.consumed, true) {
            return Err(Error::Consumed);
        }
        let io = &mut self.bus;
        let gpu = inputs.predicate.gpu;
        if !gpu.byte_915
            || gpu.byte_917
            || gpu.byte_918
            || gpu.byte_919
            || gpu.byte_926
            || inputs.predicate.gpu_4de4 != 0
            || inputs.predicate.gpu_90e
            || inputs
                .predicate
                .nvdec
                .is_none_or(|n| n.byte_50 || n.byte_423)
            || inputs.memory.byte_8cc5
            || inputs.load_flags & hs::LOAD_FLAG_SKIP_VPR_CHECK != 0
            || inputs.predicate.max_vpr_index_writes == 0
        {
            return Err(Error::InvalidProfile);
        }
        io.same().map_err(|_| Error::Foreign)?;
        let objects = io.inner.claim(io.binding);
        io.same().map_err(|_| Error::Foreign)?;
        let objects = objects.map_err(|_| Error::Foreign)?;
        io.parked(topology)?;
        let mut policy =
            policy::prepare(io, objects, inputs.predicate.gpu_914).map_err(Error::Policy)?;
        io.progress.policy = Some(policy);
        if policy.acr.byte_37b || policy.acr.byte_391 {
            return Err(Error::InvalidProfile);
        }
        io.same().map_err(|_| Error::Foreign)?;
        let input = io.inner.acr_input(io.binding);
        io.same().map_err(|_| Error::Foreign)?;
        let input = input.map_err(Error::Preparation)?;
        let path = input.path().map_err(Error::Preparation)?;
        io.capture_wpr(input)?;
        policy.path = Some(path);
        io.progress.policy = Some(policy);
        if path == policy::AcrPath::PrepareImage {
            let prepared = io.inner.acr_prepare(policy.display);
            io.same().map_err(|_| Error::Foreign)?;
            let status = prepared.map_err(|e| Error::Policy(policy::Error::Service(e)))?;
            policy.preparation = Some(status);
            io.progress.policy = Some(policy);
            if status != NvStatus::OK {
                return Err(Error::Preparation(status));
            }
        }
        let manager = init::replay(io, runtime, policy.init(objects)).map_err(Error::Manager)?;
        io.progress.manager = Some(manager);
        if !manager.registered()
            || !objects.calls_c68(inputs.predicate.gpu_914)
            || objects.vbios.is_none()
        {
            return Err(Error::InvalidProfile);
        }
        let mut falcon = hs::Falcon::gp104_nvdec(BOOT);
        falcon.byte_3a7 = manager.managed;
        let result = replay_scrub(io, bundle, buffers.0, buffers.1, &mut falcon, inputs);
        self.disable = Some((falcon, inputs.engine()));
        if io.same().is_err() {
            if io.progress.pending_cursor.is_some() {
                io.progress.cursor_error = Some(LOST);
            }
            return Err(Error::Foreign);
        }
        // An unsuccessful start store may have reached the engine. While
        // its state is unknown, even selecting VPR for cleanup must wait.
        if matches!(
            io.progress.phase,
            Phase::EnablePending | Phase::StartPending
        ) {
            return result.map_err(Error::Scrub);
        }
        if io.progress.phase == Phase::Halted {
            io.halted().map_err(|_| Error::Readback)?;
        }
        let index = io.progress.pending_cursor;
        let restored = io.restore();
        let managed = falcon.byte_3a7 && !falcon.byte_3a5;
        let scrub = result.map_err(|error| {
            // _nv046026rm only requests MAILBOX0 after reading active
            // VPR. Require the exact same active region throughout.
            if managed
                && let Some(DiagnosticFailure::Mailbox(_)) = io.progress.diagnostic_failure
                && let (Some(index), Ok(Some(words))) = (index, restored)
                && io.saved == Some(words)
                && io.post_halt == [Some(words[0]), Some(words[1]), Some(words[2])]
                && io.halted().is_ok()
            {
                self.checkpoint = Some(Checkpoint::Diagnostic((index, words)));
            }
            Error::Scrub(error)
        })?;
        let words = restored.map_err(|_| Error::Cursor)?;
        if io.progress.phase == Phase::Halted {
            io.halted().map_err(|_| Error::Readback)?;
            let completion = scrub.completion.ok_or(Error::Readback)?;
            let before = scrub.decision.initial.ok_or(Error::Readback)?.raw;
            if completion.after_start != Some(NvStatus::OK)
                || io.saved.is_none_or(|cycle| cycle[..3] != before)
            {
                return Err(Error::Readback);
            }
            let cycle = index.zip(words).ok_or(Error::Readback)?;
            if !io.coherent(cycle.1) {
                return Err(Error::Readback);
            }
            io.verify_wpr().map_err(|_| Error::Readback)?;
            // _nv028782rm can return a nonzero timer status on HALT.
            // _nv046026rm then skips the entire post-halt VPR read.
            let Some(after) = completion.post_halt else {
                if managed && completion.status != NvStatus::OK && io.post_halt == [None; 3] {
                    io.progress.diagnostic_failure =
                        Some(DiagnosticFailure::Wait(completion.status));
                    self.checkpoint = Some(Checkpoint::Diagnostic(cycle));
                }
                return Err(Error::Readback);
            };
            if cycle.1[..3] != after.raw || validate_vpr_words(&after.raw).is_err() {
                return Err(Error::Readback);
            }
            io.progress.vpr = Some(VprReadback {
                before: io.saved.ok_or(Error::Readback)?,
                after_halt: cycle.1,
                after_return: None,
            });
            self.checkpoint = Some(Checkpoint::Settled(cycle));
            io.same().map_err(|_| Error::Foreign)?;
            let reply = io.inner.take_events().map(|batch| {
                let (auth, interrupt) = batch.classify(io.binding, io.next_event, buffers.1);
                (batch.sequence, auth, interrupt, batch.service_state())
            });
            io.same().map_err(|_| Error::Foreign)?;
            let (sequence, auth, interrupt, service_state) = reply.map_err(|err| {
                if err == LOST {
                    io.progress.lost = true;
                    Error::Foreign
                } else {
                    Error::Authentication(Evidence::Unknown)
                }
            })?;
            io.progress.interrupt = interrupt;
            match service_state {
                policy::ServiceState::Unloaded => (),
                policy::ServiceState::Pending => {
                    self.checkpoint = None;
                    io.progress.phase = Phase::ServicePending;
                    return Err(Error::Authentication(Evidence::Unknown));
                }
                policy::ServiceState::Completed => {
                    // A cleared final IRQ does not undo the intervening
                    // Load. The normal Load profile owns a class list.
                    self.checkpoint = None;
                    io.load_lost();
                    return Err(Error::Foreign);
                }
            }
            io.progress.authentication = auth;
            if auth != Evidence::Unknown || interrupt.is_some() {
                io.closed_sequence = Some(sequence);
                io.same().map_err(|_| Error::Foreign)?;
            }
            if auth != Evidence::Confirmed {
                return Err(Error::Authentication(auth));
            }
            // A reply may be delayed. Recheck the stopped engine and two
            // complete cycles before accepting the earlier observation.
            self.checkpoint = None;
            io.halted().map_err(|_| Error::Readback)?;
            io.verify_settled(cycle)?;
            io.halted().map_err(|_| Error::Readback)?;
            self.checkpoint = Some(Checkpoint::Settled(cycle));
            io.progress.transition_confirmed = scrub.observed_clear();
        }
        Ok(scrub)
    }

    /// One explicit, bounded reconciliation of a possibly effective start
    /// or an already restored selector after a post-halt diagnostic failure.
    /// No new start, power change, list release or retry after loss. A late
    /// stop cannot retroactively turn a timeout into an authenticated run.
    pub fn recover(&mut self) -> Result<[u32; 3], Error> {
        let io = &mut self.bus;
        if io.progress.shutdown_attempted
            || io.progress.recovery_attempted
            || io.progress.cursor_error.is_some()
            || io.progress.lost
        {
            return Err(Error::Recovery);
        }
        let candidate = match (
            &self.checkpoint,
            io.progress.phase,
            io.progress.pending_cursor,
        ) {
            (Some(Checkpoint::Diagnostic(cycle)), Phase::Halted, None) => Some(*cycle),
            (None, Phase::StartPending, Some(_)) => None,
            _ => return Err(Error::Recovery),
        };
        io.progress.recovery_attempted = true;
        io.watch_recovery()?;
        io.halted().map_err(|_| Error::Recovery)?;
        io.halted().map_err(|_| Error::Recovery)?;
        io.progress.phase = Phase::Halted;
        let (index, words) = if let Some(cycle) = candidate {
            // The diagnostic path has already restored the selector.
            // Verify two full cycles without selecting it a second time.
            io.verify_settled(cycle)?;
            cycle
        } else {
            io.verify_wpr().map_err(|_| Error::Readback)?;
            let (_, words) = io.cursor().map_err(|_| Error::Readback)?;
            if !io.coherent(words) {
                return Err(Error::Readback);
            }
            io.halted().map_err(|_| Error::Recovery)?;
            let index = io.progress.pending_cursor.ok_or(Error::Cursor)?;
            if io.restore().map_err(|_| Error::Cursor)? != Some(words) {
                return Err(Error::Readback);
            }
            (index, words)
        };
        io.halted().map_err(|_| Error::Recovery)?;
        let raw = [words[0], words[1], words[2]];
        validate_vpr_words(&raw).map_err(|_| Error::Readback)?;
        io.progress.recovered_words = Some(raw);
        self.checkpoint = Some(Checkpoint::Settled((index, words)));
        Ok(raw)
    }

    /// Replay one explicit _nv028467rm(hold=0) using the same Falcon and
    /// policy. This is a separate recovery operation, not a call attributed
    /// to +c78. Failure never retries an interrupt or PMC store. Returning
    /// the stopped engine cannot promote a timeout or authenticate firmware.
    pub fn shutdown(&mut self, scratch: &mut TopologyScratch) -> Result<(), Error> {
        self.finish(scratch, false)
    }

    /// Alternative one-shot operation through the GP104 object's Unload
    /// entry (+90, flags=0). Neither operation may follow the other.
    pub fn unload(&mut self, scratch: &mut TopologyScratch) -> Result<(), Error> {
        self.finish(scratch, true)
    }

    fn finish(&mut self, scratch: &mut TopologyScratch, unload: bool) -> Result<(), Error> {
        let io = &mut self.bus;
        if io.progress.phase != Phase::Halted
            || io.progress.lost
            || io.progress.pending_cursor.is_some()
            || io.progress.cursor_error.is_some()
            || core::mem::replace(&mut io.progress.shutdown_attempted, true)
        {
            return Err(Error::Recovery);
        }
        let Some(Checkpoint::Settled(settled)) = self.checkpoint.take() else {
            return Err(Error::Readback);
        };
        let (mut falcon, inputs) = self.disable.take().ok_or(Error::Recovery)?;
        io.watch_recovery()?;
        if falcon.byte_3a5 == falcon.byte_3a7 || falcon.byte_3a6 || falcon.byte_3b4 {
            return Err(Error::InvalidProfile);
        }
        if unload {
            let state = io.inner.unload_state(io.binding);
            io.same().map_err(|_| Error::Foreign)?;
            // _nv005876rm selects _nv028773rm on 0x1f. The wrapper
            // handles the managed case before entering _nv028772rm.
            // Restrict the replay to the measured object profile: +584
            // is already clear, +650 excludes the conditional ACR path,
            // and the epilogue frees NULL and stores NULL at +600.
            if !state.map_err(|_| Error::Foreign)?.supported() {
                return Err(Error::InvalidProfile);
            }
            if falcon.byte_3a7 {
                falcon.byte_3a5 = true;
            }
        }
        io.halted().map_err(|_| Error::Recovery)?;
        io.recheck_parked(scratch, true)?;
        io.verify_settled(settled)?;
        io.halted().map_err(|_| Error::Recovery)?;
        io.progress.phase = Phase::Disabling;
        if !falcon.byte_3a5 {
            // _nv028574rm(after=1) handed the Falcon back to LSFM.
            // _nv028467rm+3a0 takes +610 on this NVDEC. The +370 and
            // interface +68(false) calls are empty. No MC lookup/store.
            hs::irq_mask(io, &falcon, false, false)
                .and_then(|_| hs::interrupt_clear(io, &falcon))
                .and_then(|_| hs::finish_disable(io, &mut falcon))
                .map_err(|e| Error::Scrub(ReplayError::Driver(e)))?;
            io.halted().map_err(|_| Error::Recovery)?;
            io.recheck_parked(scratch, true)?;
            io.verify_settled(settled)?;
            io.halted().map_err(|_| Error::Recovery)?;
            io.progress.phase = Phase::PmcRetained;
            return Err(Error::PmcRetained);
        }
        hs::reset_phase(io, &mut falcon, &inputs, false)
            .map_err(|e| Error::Scrub(ReplayError::Driver(e)))?;
        if io.progress.phase != Phase::Disabled {
            return Err(Error::Recovery);
        }
        io.guard(false).map_err(|_| Error::Recovery)?;
        io.recheck_parked(scratch, false)?;
        let returned = io.verify_settled(settled)?;
        io.guard(false).map_err(|_| Error::Recovery)?;
        if let Some(vpr) = &mut io.progress.vpr {
            vpr.after_return = Some(returned);
        }
        io.progress.phase = Phase::Returned;
        Ok(())
    }
}

impl<S: Control> Checked<'_, S> {
    // Local guards only. Read two full cycles, preserve the inherited
    // selector and never write WPR. Compare the first pass against the
    // previously captured words as they arrive, before any further I/O.
    fn wpr_cycle(&mut self) -> Result<WprCycle, NvStatus> {
        let mut cycle = WprCycle {
            first: 0,
            words: [0; 16],
        };
        for i in 0..32 {
            let raw = self.word(WPR_INDEX)?;
            let index = raw & 15;
            if i == 0 {
                if index > 5 || self.wpr.is_some_and(|saved| saved.first != index) {
                    return Err(LOST);
                }
                cycle.first = index;
            }
            if index != (cycle.first + i) & 15 {
                return Err(LOST);
            }
            let slot = index as usize;
            if i < 16 {
                if self.wpr.is_some_and(|saved| saved.words[slot] != raw) {
                    return Err(LOST);
                }
                cycle.words[slot] = raw;
            } else if cycle.words[slot] != raw {
                return Err(LOST);
            }
        }
        Ok(cycle)
    }

    fn wpr_failure(&mut self, status: NvStatus) {
        self.progress.wpr_error.get_or_insert(status);
        self.progress.lost = true;
    }

    fn capture_wpr(&mut self, input: policy::AcrInput) -> Result<(), Error> {
        let cycle = self.wpr_cycle().map_err(|status| {
            self.wpr_failure(status);
            Error::Readback
        })?;
        // _nv016745rm reads WPR1 indices 2, 3, 0, 1. A response
        // describing a different region must not reach image preparation.
        let w = &cycle.words;
        if let policy::AcrInput::Wpr1(raw) = input
            && raw != [w[2], w[3], w[0], w[1]]
        {
            self.wpr_failure(LOST);
            return Err(Error::Readback);
        }
        self.wpr = Some(cycle);
        Ok(())
    }

    fn verify_wpr(&mut self) -> Result<(), NvStatus> {
        self.wpr.ok_or(LOST)?;
        self.wpr_cycle()
            .map(|_| ())
            .inspect_err(|&e| self.wpr_failure(e))
    }

    fn verify_settled(&mut self, expected: Cycle) -> Result<[u32; 4], Error> {
        self.verify_wpr().map_err(|_| Error::Readback)?;
        let actual = self.cursor();
        if actual != Ok(expected) {
            self.progress.cursor_error = Some(LOST);
            return Err(Error::Readback);
        }
        self.progress.pending_cursor = None;
        actual.map(|cycle| cycle.1).map_err(|_| Error::Readback)
    }

    // A changed window or any other changed payload leaves the
    // comparison ambiguous. Only bit 4 of selector 2 is being tested.
    fn coherent(&self, mut words: [u32; 4]) -> bool {
        self.saved.is_some_and(|mut saved| {
            saved[2] &= !0x10;
            words[2] &= !0x10;
            saved == words
        })
    }

    // A failed start store, a late HALT or a diagnostic error can
    // bypass take_events entirely. A rejected or missing batch also
    // leaves no trusted stream position. Do not recover from the last
    // HALT alone, and never replace a previously established position.
    fn watch_recovery(&mut self) -> Result<(), Error> {
        self.same().map_err(|_| Error::Foreign)?;
        if self.closed_sequence.is_none() {
            let Some(sequence) = self.inner.recovery_sequence() else {
                self.progress.phase = Phase::ServicePending;
                return Err(Error::Recovery);
            };
            self.closed_sequence = Some(sequence);
            self.same().map_err(|_| Error::Foreign)?;
        }
        Ok(())
    }

    fn load_lost(&mut self) {
        self.progress.load_changed = true;
        self.progress.authentication = Evidence::Unknown;
        self.progress.transition_confirmed = false;
        self.progress.lost = true;
    }

    fn same(&mut self) -> Result<(), NvStatus> {
        if self.progress.lost || self.binding.check(self.inner).is_err() {
            self.progress.lost = true;
            return Err(LOST);
        }
        // _nv028572rm allocates the list before setting +584. Checking
        // only that byte would miss both a partial Load and a Load
        // followed by Unload between two observations.
        let stable = self.inner.nvdec_load(self.binding).is_ok_and(|state| {
            !state.byte_584
                && !state.allocation_600
                && *self.load_count.get_or_insert(state.objbsp_448) == state.objbsp_448
        });
        if !stable {
            self.load_lost();
            return Err(LOST);
        }
        // A second publication can be a conflicting verdict, even if
        // the first batch was valid. Never consume a second batch or
        // touch another register after detecting the discontinuity.
        if self
            .closed_sequence
            .is_some_and(|seq| self.inner.event_sequence() != seq)
        {
            self.progress.events_changed = true;
            self.progress.authentication = Evidence::Unknown;
            self.progress.transition_confirmed = false;
            self.progress.lost = true;
            return Err(LOST);
        }
        Ok(())
    }

    // Only on the already correlated Max-Q route (tag 1, PBDMA 2).
    // No read of the NVDEC aperture until PMC and the parked lists agree.
    fn guard(&mut self, powered: bool) -> Result<(), NvStatus> {
        let expected = self.pmc | if powered { self.mask } else { 0 };
        let result = owner::parked_route(expected, |reg| self.word(reg))
            .and_then(|ok| ok.then_some(()).ok_or(LOST));
        if result.is_err() {
            self.progress.lost = true;
        }
        result
    }

    fn halted(&mut self) -> Result<(), NvStatus> {
        self.guard(true)?;
        if !owner::stopped(|reg| self.word(reg))? {
            return Err(LOST);
        }
        self.same()
    }

    fn word(&mut self, offset: u32) -> Result<u32, NvStatus> {
        self.same()?;
        let result = self.inner.read32(offset);
        self.same()?;
        let word = result.inspect_err(|&status| {
            if status == LOST {
                self.progress.lost = true;
            }
        })?;
        if word == u32::MAX || word >> 20 == 0xbad {
            self.progress.first_bad_word.get_or_insert((offset, word));
            return Err(LOST);
        }
        Ok(word)
    }

    fn parked_snapshot(&mut self, scratch: &mut TopologyScratch) -> Result<u32, Error> {
        let mut pmc = None;
        gp104_fifo_observe::check_parked(scratch, |reg| {
            let word = self.word(reg).map_err(|_| -5)?;
            if reg == hs::PMC_ENABLE {
                pmc = Some(word);
            }
            Ok(word)
        })
        .map_err(Error::Parked)?;
        pmc.ok_or(Error::InvalidProfile)
    }

    fn parked(&mut self, scratch: &mut TopologyScratch) -> Result<(), Error> {
        let pmc = self.parked_snapshot(scratch)?;
        // check_parked checked the exact BOOT0, four PBDMAs, routes and
        // all seven lists. Correlate that PTOP with the borrowed cache.
        let top = Topology::decode(BOOT, 4, &scratch.masks[..4], &scratch.words)
            .map_err(Error::Topology)?;
        let fifo = FifoProjection::correlate(top, self.records).map_err(Error::Topology)?;
        let mask = top.enum_reset_mask();
        // _nv043618rm on Pascal uses FIFO column 6 for index 0x41.
        // No other engine may share the target's PMC bit.
        if fifo.mc_index() != 0x41
            || mask != 1 << 15
            || crate::mmu::engine_discovery::hardware_engine_count(self.records) != Ok(9)
        {
            return Err(Error::InvalidProfile);
        }
        // check_parked established nine unique host ENUMs. Match every
        // reset route to the published hardware records, including CE.
        for &header in scratch.words.iter().filter(|&&raw| raw & 0x23 == 0x22) {
            let tag = (header >> 26) & 15;
            let column = |field| {
                owner::lookup(&self.records[..9], 1, tag, field)
                    .map_err(|status| Error::Topology(owner::Error::Lookup(status)))
            };
            let bit = column(6)?;
            if bit != (header >> 9) & 31
                || column(3)? != (header >> 21) & 15
                || (bit == 15 && column(0)? != hs::NVDEC_ENGINE)
            {
                return Err(Error::InvalidProfile);
            }
        }
        self.pmc = pmc;
        if self.pmc & mask != 0 {
            return Err(Error::InvalidProfile);
        }
        self.mask = mask;
        self.ptop = scratch.words;
        Ok(())
    }

    // The cache only projects the NVDEC route. Also reject stable changes
    // to other engines (including a newly shared reset bit). check_parked
    // already requires the exact BOOT0, configuration and four lane masks.
    fn recheck_parked(
        &mut self,
        scratch: &mut TopologyScratch,
        powered: bool,
    ) -> Result<(), Error> {
        let expected = self.pmc | if powered { self.mask } else { 0 };
        let pmc = self
            .parked_snapshot(scratch)
            .inspect_err(|_| self.progress.lost = true)?;
        if pmc != expected || scratch.words != self.ptop {
            self.progress.lost = true;
            return Err(Error::Foreign);
        }
        Ok(())
    }

    // Reading the Max-Q port advances it. Confirm two whole cycles with
    // the same words. After the run the VPR data may legitimately change.
    fn cursor(&mut self) -> Result<(u32, [u32; 4]), NvStatus> {
        let mut words = [0; 4];
        for i in 0..8 {
            let raw = self.word(hs::VPR_INDEX)?;
            let index = i & 3;
            if i == 0 && self.progress.pending_cursor.is_none() {
                self.progress.pending_cursor = Some(raw & 3);
            }
            if i < 4 {
                words[index] = raw;
            }
            if raw != words[index] || raw & 3 != ((words[0] & 3) + index as u32) & 3 {
                return Err(LOST);
            }
        }
        let first = words[0] & 3;
        words.rotate_right(first as usize);
        Ok((first, words))
    }

    fn restore(&mut self) -> Result<Option<[u32; 4]>, NvStatus> {
        let Some(index) = self.progress.pending_cursor else {
            return Ok(None);
        };
        let result = (|| {
            self.same()?;
            self.inner.write32(hs::VPR_INDEX, index)?;
            let (start, words) = self.cursor()?;
            if start != index {
                return Err(LOST);
            }
            Ok(Some(words))
        })();
        if result.is_ok() {
            self.progress.pending_cursor = None;
        }
        self.progress.cursor_error = result.err();
        result
    }
}

impl<S: Control> RegisterIo for Checked<'_, S> {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        if self.progress.phase == Phase::EnablePending {
            // Let the original PMC delay elapse before confirming the
            // enable, still before touching the first NVDEC register.
            if offset != hs::NVDEC_BASE + hs::HWCFG1 {
                return Err(LOST);
            }
            self.guard(true)?;
            self.progress.phase = Phase::Enabled;
        }
        let phase = self.progress.phase;
        match phase {
            Phase::Disabling if offset == hs::NVDEC_BASE + hs::ITFEN => self.halted()?,
            Phase::Disabling | Phase::DisablePending if offset == hs::PMC_ENABLE => (),
            Phase::Disabling | Phase::DisablePending | Phase::Disabled | Phase::Returned => {
                return Err(LOST);
            }
            _ => (),
        }
        let raw = self.word(offset).inspect_err(|&status| {
            if offset == hs::PMC_ENABLE {
                self.progress.lost = true;
            } else if phase == Phase::Halted && offset == hs::NVDEC_BASE + hs::MAILBOX0 {
                self.progress.diagnostic_failure = Some(DiagnosticFailure::Mailbox(status));
            }
        })?;
        match offset {
            reg if reg == crate::gpu::lsfm_mask::FUSE_BLOCK + crate::gpu::lsfm_mask::FUSE_WORD => {
                if self.ls_fuse.replace(raw).is_some_and(|first| first != raw) {
                    return Err(LOST);
                }
            }
            hs::REG_21644 => {
                if self
                    .image_selector
                    .replace(raw)
                    .is_some_and(|first| first != raw)
                {
                    return Err(LOST);
                }
            }
            // _nv045404rm only diagnoses this case. The bounded replay
            // additionally requires the fuse profile of the Max-Q capture.
            super::VPR_FUSE if raw & 1 == 0 => return Err(LOST),
            hs::VPR_INDEX if phase == Phase::Untouched => {
                if self.saved.ok_or(LOST)?[(raw & 3) as usize] != raw {
                    return Err(LOST);
                }
            }
            hs::VPR_INDEX if phase == Phase::Halted => {
                if let Some(sample) = self.post_halt.get_mut((raw & 3) as usize) {
                    *sample = Some(raw);
                }
            }
            hs::PMC_ENABLE => {
                let on = !matches!(phase, Phase::Untouched | Phase::DisablePending);
                if raw != (self.pmc | if on { self.mask } else { 0 }) {
                    self.progress.lost = true;
                    return Err(LOST);
                }
                if phase == Phase::DisablePending {
                    self.progress.phase = Phase::Disabled;
                } else if phase == Phase::Enabled {
                    // After _nv028785rm the original checks the PMC again.
                    // Veto transfer on an unconfirmed scrub, even when RM
                    // continued after its diagnostic timeout.
                    if !self.progress.last_scrub_word.is_some_and(|v| v & 6 == 0) {
                        return Err(LOST);
                    }
                    let hwcfg = self.word(Capacity::HWCFG)?;
                    let capacity =
                        Capacity::decode(hwcfg, self.hwcfg1.ok_or(LOST)?).map_err(|_| LOST)?;
                    self.guard(true)?;
                    self.progress.capacity = Some(capacity);
                    self.progress.phase = Phase::CapacityChecked;
                }
            }
            reg if reg == hs::NVDEC_BASE + hs::HWCFG1 => {
                if self.hwcfg1.replace(raw).is_some_and(|old| old != raw) {
                    return Err(LOST);
                }
            }
            reg if reg == hs::NVDEC_BASE + hs::DMACTL && phase == Phase::Enabled => {
                self.progress.last_scrub_word = Some(raw);
            }
            reg if reg == hs::NVDEC_BASE + hs::CPUCTL
                && phase == Phase::StartPending
                && raw & hs::CPUCTL_HALTED != 0 =>
            {
                self.halted()?;
                self.progress.phase = Phase::Halted;
            }
            _ => {}
        }
        Ok(raw)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.same()?;
        if self.progress.phase == Phase::Disabling {
            self.halted()?;
            match offset {
                hs::PMC_ENABLE if value == self.pmc => self.progress.phase = Phase::DisablePending,
                reg if reg == hs::NVDEC_BASE + hs::ITFEN => {
                    if self.word(reg)? != value | 2 || value & 2 != 0 {
                        return Err(LOST);
                    }
                }
                reg if reg == hs::NVDEC_BASE + hs::IRQMCLR && value == u32::MAX => (),
                _ => return Err(LOST),
            }
            self.inner.write32(offset, value)?;
            return self.same();
        }
        match offset {
            hs::VPR_INDEX => {
                if self.progress.pending_cursor.is_none() {
                    // A failed first read can have advanced the port without
                    // telling us which selector to restore.
                    let (_, words) = self
                        .cursor()
                        .inspect_err(|&err| self.progress.cursor_error = Some(err))?;
                    self.saved = Some(words);
                }
            }
            hs::PMC_ENABLE => {
                if self.progress.phase != Phase::Untouched || value != self.pmc | self.mask {
                    return Err(LOST);
                }
                let words = self.saved.ok_or(LOST)?;
                let initial =
                    crate::mmu::gp10x_probe::vpr_decode::indexed([words[0], words[1], words[2]]);
                if !initial.flag || initial.start > initial.last_inclusive {
                    return Err(LOST);
                }
                self.verify_wpr()?;
                self.guard(false)?;
                self.progress.phase = Phase::EnablePending;
            }
            reg if reg == hs::NVDEC_BASE + hs::CPUCTL
                || reg == hs::NVDEC_BASE + hs::CPUCTL_ALIAS =>
            {
                if self.progress.phase != Phase::CapacityChecked || value != hs::CPUCTL_STARTCPU {
                    return Err(LOST);
                }
                self.verify_wpr()?;
                self.guard(true)?;
                self.progress.phase = Phase::StartPending;
            }
            reg if reg == hs::NVDEC_BASE + hs::MAILBOX0
                && self.progress.phase == Phase::Enabled => {}
            _ if self.progress.phase != Phase::CapacityChecked => return Err(LOST),
            _ => {}
        }
        self.inner.write32(offset, value)?;
        self.same()?;
        if self.progress.phase == Phase::StartPending {
            // Even a correctly tagged reply already queued at the end of
            // the start store is ambiguous. Never wrap the stream cursor.
            self.next_event = self.inner.event_sequence().checked_add(1);
        }
        Ok(())
    }
}

impl<S: Control> ReplayIo for Checked<'_, S> {
    fn capture_id(&self) -> CaptureId {
        self.inner.capture_id()
    }
}

// Device-specific services retain their original ordering. Check the
// generation before delegating. The two balanced software exits below
// must remain possible when a provider fails inside a section.
macro_rules! forward {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $out:ty;)*) => {
        $(fn $name(&mut self, $($arg: $ty),*) -> Result<$out, NvStatus> {
            self.same()?;
            let result = self.inner.$name($($arg),*);
            self.same()?;
            result
        })*
    };
}

impl<S: Control> Registry for Checked<'_, S> {
    forward! { registry_dword(key:&'static str) -> Option<u32>; }
}

impl<S: Control> Diagnostics for Checked<'_, S> {
    forward! {
        log(module:u32, location:u32) -> ();
        assert_failed(line:u32) -> ();
        assert_status(status:NvStatus, line:u32) -> ();
    }
}

impl<S: Control> clock_gating::Services for Checked<'_, S> {
    forward! {
        feature_state(feature:u32, descriptor:u32) -> u32;
        record_feature(feature:u32, descriptor:u32, flag:bool) -> ();
        graphics_select() -> ();
        graphics_write32(offset:u32, value:u32) -> ();
        nv042890() -> bool;
        nv042924() -> ();
        nv042925() -> ();
        child_slot_118(flag:bool) -> ();
        child_slot_178(offset:u32) -> bool;
        graphics_slot_c78() -> u32;
        graphics_slot_1038() -> ();
    }
}

impl<S: Control> Io for Checked<'_, S> {
    type Timeout = S::Timeout;

    forward! {
        delay_us(microseconds:u32) -> ();
        timeout_start(microseconds:u32, flags:u32) -> Self::Timeout;
        vbios_slot_270() -> bool;
        fuse_register_67c() -> u32;
        gpu_slot_3b8() -> bool;
    }

    fn timeout_check(
        &mut self,
        timeout: &mut Self::Timeout,
        line: u32,
    ) -> Result<NvStatus, NvStatus> {
        self.same()?;
        self.checks_left = self.checks_left.checked_sub(1).ok_or(hs::TIMEOUT)?;
        let result = self.inner.timeout_check(timeout, line);
        self.same()?;
        result
    }

    fn timeout_reset(&mut self) -> Result<(), NvStatus> {
        // wait_vpr balances both exits even if the diagnostic read failed.
        // Never reuse a session with an unfinished timeout service.
        self.inner
            .timeout_reset()
            .inspect_err(|_| self.progress.lost = true)
    }
    fn gpu_section(&mut self, begin: bool) -> Result<(), NvStatus> {
        if begin {
            self.same()?;
        }
        self.inner.gpu_section(begin)
    }
    fn fifo_lookup(
        &mut self,
        kind: u32,
        input: u32,
        output: u32,
    ) -> Result<Result<u32, NvStatus>, NvStatus> {
        self.same()?;
        Ok(owner::lookup(self.records, kind, input, output))
    }
    fn lsfm_manages_falcon(&mut self) -> Result<bool, NvStatus> {
        self.same()?;
        Ok(self.progress.manager.ok_or(LOST)?.disabled())
    }
}

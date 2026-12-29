// SPDX-License-Identifier: MIT
//! Compare the two CPU apertures of Pascal channel zero. Keep each
//! ordered PBDMA/RAMFC observation paired with one complete USERD bracket.
use super::{
    pbdma_observation::{Cursors, Identity, Snapshot},
    LiveEngine,
};

const UNSEEN: u32 = u32::MAX;

fn elapsed(start: u64) -> u32 {
    let now = crate::clock::LinuxClock.monotonic_ns();
    now.wrapping_sub(start).min(u64::from(UNSEEN - 1)) as u32
}

// Hardware reads are ordered, not atomic. Bit positions and report order
// are GP_GET, GP_PUT, Get, Put. A changing PRAMIN word cannot establish
// a stable split, even if BAR1 differs from one of its two values.
type Words = [u32; 4];

#[derive(Default)]
struct Bracket {
    before: Words,
    bar1: Words,
    after: Words,
}

impl Bracket {
    fn split(&self, end: u32) -> bool {
        self.before == [0, 1, 0, 0] && self.after == self.before && self.bar1 == [1, 1, end, end]
    }

    fn complete(&self, end: u32) -> bool {
        self.bar1 == [1, 1, end, end] && self.before == self.bar1 && self.after == self.bar1
    }

    fn report(&self, base: u16, note: &mut impl FnMut(u16, u32)) {
        for (i, &word) in self
            .before
            .iter()
            .chain(&self.bar1)
            .chain(&self.after)
            .enumerate()
        {
            note(base + i as u16, word);
        }
    }
}

#[derive(Clone, Copy)]
enum Window {
    Running,
    Suspended,
    Withdrawn,
}

// Keep the active trace intact, including on an expired wait. Only
// completed reads advance the two phase counters (notes 6d1..6e3).
#[derive(Default)]
pub(super) struct Retirement {
    pub(super) token: u32,
    pub(super) parked: u8,
    pub(super) first: u32,
    pub(super) second: u32,
    pub(super) eligible: bool,
    pub(super) drained: u8,
    pub(super) signal: u32,
    withdrawn: Bracket,
}

impl Retirement {
    fn report(&self, mut note: impl FnMut(u16, u32)) {
        if self.parked == 0 {
            return;
        }
        note(0x6d1, self.token);
        note(0x6d2, self.parked.into());
        note(0x6d3, self.first);
        note(0x6d4, self.second);
        note(0x6d5, self.eligible.into());
        note(0x6d6, self.drained.into());
        note(0x6d7, self.signal);
        self.withdrawn.report(0x6d8, &mut note);
    }
}

// SD-34. Only a fresh pair of resident observations inside the wait
// can set token. This allows checking the parked image, never erasure.
#[derive(Default)]
pub(super) struct ResidentEnd {
    pub(super) first_ns: u32,
    pub(super) token: u32,
    pub(super) evicted: Option<Cursors>,
    pub(super) drained: Option<Cursors>,
}

impl ResidentEnd {
    fn report(&self, note: &mut impl FnMut(u16, u32)) {
        if self.token == 0 {
            return;
        }
        note(0x728, 4);
        note(0x729, self.first_ns);
        note(0x72a, self.token);
        for (base, sample) in [(0x72b, self.evicted), (0x72f, self.drained)] {
            note(base, u32::from(sample.is_some()));
            for (i, word) in sample.unwrap_or_default().into_iter().enumerate() {
                note(base + i as u16 + 1, word);
            }
        }
    }
}

pub(super) struct Observation {
    pub(super) resident: ResidentEnd,
    pub(super) retirement: Retirement,
    active_internal: Option<Snapshot>,
    suspended_internal: Option<Snapshot>,
    active: Bracket,
    suspended: Bracket,
    differences: u8,
    changes: u8,
    suspend_state: u8,
    pub(super) wait_expired: bool,
    pub(super) l2: super::visibility::Diagnostic,
    count: u32,
    last_poll: u32,
    signal_ns: u32,
    pramin_ns: u32,
    bar1_ns: u32,
    last_ns: u32,
    last: [u32; 3],
    transitions: u32,
    pointers: [u32; 2],
    leads: u32,
    first_lead_ns: u32,
    convergence_ns: u32,
    pending: u32,
    first_window: u32,
    last_window: u32,
}

impl Observation {
    pub(super) fn new() -> Self {
        Self {
            resident: ResidentEnd::default(),
            retirement: Retirement::default(),
            active_internal: None,
            suspended_internal: None,
            active: Bracket::default(),
            suspended: Bracket::default(),
            differences: 0,
            changes: 0,
            suspend_state: 0,
            wait_expired: false,
            l2: Default::default(),
            count: 0,
            last_poll: 0,
            signal_ns: UNSEEN,
            pramin_ns: UNSEEN,
            bar1_ns: UNSEEN,
            last_ns: 0,
            last: [0; 3],
            transitions: 0,
            pointers: [UNSEEN; 2],
            leads: 0,
            first_lead_ns: UNSEEN,
            convergence_ns: UNSEEN,
            pending: 0,
            first_window: UNSEEN,
            last_window: UNSEEN,
        }
    }

    // These are times of first observation relative to entry into wait,
    // not hardware completion times. Never time a post-suspend read here.
    pub(super) fn pramin(&mut self, start: u64) {
        if self.pramin_ns == UNSEEN {
            self.pramin_ns = elapsed(start);
        }
    }

    pub(super) fn signal(&mut self, start: u64) {
        if self.signal_ns == UNSEEN {
            self.signal_ns = elapsed(start);
        }
    }

    #[cfg(not(test))]
    fn bar1(e: &LiveEngine, _userd: u64, window: Window) -> Result<[u32; 3], i32> {
        unsafe extern "C" {
            fn nv_rs_pci_gp104_private_progress(
                pci: *mut core::ffi::c_void,
                sample: *mut u32,
            ) -> i32;
            fn nv_rs_pci_gp104_private_withdrawn(
                pci: *mut core::ffi::c_void,
                sample: *mut u32,
            ) -> i32;
            fn nv_rs_pci_gp104_private_suspended(
                pci: *mut core::ffi::c_void,
                sample: *mut u32,
            ) -> i32;
        }
        let mut sample = [UNSEEN; 3];
        // SAFETY: the owner pins the adapter through withdrawal. The C
        // side checks the active ticket and returns three words by value
        // through this buffer without retaining its pointer.
        let rc = unsafe {
            match window {
                Window::Running => nv_rs_pci_gp104_private_progress(e.pci, sample.as_mut_ptr()),
                Window::Suspended => nv_rs_pci_gp104_private_suspended(e.pci, sample.as_mut_ptr()),
                Window::Withdrawn => nv_rs_pci_gp104_private_withdrawn(e.pci, sample.as_mut_ptr()),
            }
        };
        match rc {
            0 => Ok(sample),
            rc => Err(rc),
        }
    }

    #[cfg(test)]
    fn bar1(e: &LiveEngine, userd: u64, window: Window) -> Result<[u32; 3], i32> {
        match window {
            Window::Withdrawn => super::super::tests::mock_private_withdrawn(e.pci, userd),
            _ => super::super::tests::mock_private_progress(
                e.pci,
                userd,
                matches!(window, Window::Suspended),
            ),
        }
    }

    fn pointers(e: &LiveEngine, userd: u64, gp_get: u32, gp_put: u32) -> Result<Words, i32> {
        if gp_get > 1 || gp_put != 1 {
            return Err(-116);
        }
        let read = |offset| {
            let word = e.pramin_read32_checked(userd + offset).ok_or(-5)?;
            if word == UNSEEN {
                Err(-116)
            } else {
                Ok(word)
            }
        };
        Ok([gp_get, gp_put, read(0x44)?, read(0x40)?])
    }

    fn pramin_words(e: &LiveEngine, userd: u64) -> Result<(Words, u32), i32> {
        let (gp_get, saved) = e.pramin_read32_with_window(userd + 0x88).ok_or(-5)?;
        if gp_get > 1 {
            return Err(-116);
        }
        let gp_put = e.pramin_read32_checked(userd + 0x8c).ok_or(-5)?;
        Ok((Self::pointers(e, userd, gp_get, gp_put)?, saved))
    }

    // _nv027839rm checks +8c, +88 then +44, +40 if the GP pair
    // matches. SD-34 also records the pointers on a pending channel.
    // The adapter only returns a sample after reading GP_PUT == 1.
    fn bar_words(e: &LiveEngine, userd: u64, window: Window) -> Result<Words, i32> {
        let [gp_get, get, put] = Self::bar1(e, userd, window)?;
        if gp_get > 1 || get == UNSEEN || put == UNSEEN {
            return Err(-116);
        }
        Ok([gp_get, 1, get, put])
    }

    fn bracket(e: &LiveEngine, userd: u64, window: Window) -> Result<Bracket, i32> {
        let (before, _) = Self::pramin_words(e, userd)?;
        let bar1 = Self::bar_words(e, userd, window)?;
        let (after, _) = Self::pramin_words(e, userd)?;
        Ok(Bracket {
            before,
            bar1,
            after,
        })
    }

    // Before erasing USERD, require a fresh read of all four words
    // through both apertures after the channel and engines have stopped.
    #[inline(never)]
    pub(super) fn withdrawn(&mut self, e: &LiveEngine, userd: u64, end: u32) -> Result<(), i32> {
        let r = &mut self.retirement;
        if !r.eligible || r.drained != 1 || self.wait_expired {
            return Err(-116);
        }
        r.withdrawn = Self::bracket(e, userd, Window::Withdrawn)?;
        r.drained = 2;
        if !r.withdrawn.complete(end) {
            return Err(-116);
        }
        Ok(())
    }

    // One fresh observation after re-suspension, before preemption. It
    // can veto retirement, never change the active evidence or its clock.
    #[inline(never)]
    pub(super) fn suspended(
        &mut self,
        e: &LiveEngine,
        userd: u64,
        pages: u64,
        end: u32,
    ) -> Result<(), i32> {
        if self.count == 0 || self.suspend_state != 0 {
            return Err(-116);
        }
        self.suspend_state = 2;
        let internal = Snapshot::begin(e, userd, pages)?;
        let suspended = Self::bracket(e, userd, Window::Suspended)?;
        self.suspended_internal = Some(internal.finish(e, userd, pages)?);
        self.suspended = suspended;
        self.suspend_state = 1;
        if self.resident.token != 0 {
            let id = self.resident_id(end)?;
            let parked = self
                .suspended_internal
                .as_ref()
                .and_then(|s| s.resident(end))
                .ok_or(-116)?;
            if !self.suspended.split(end)
                || !super::pbdma_observation::same_identity(&id, &parked)
            {
                return Err(-116);
            }
        } else if !self.suspended.complete(end) {
            return Err(-116);
        }
        Ok(())
    }

    #[inline(never)]
    pub(super) fn compare(
        &mut self,
        e: &LiveEngine,
        userd: u64,
        start: u64,
        poll: u32,
        gp: [u32; 2],
        pages: u64,
        end: u32,
    ) -> Result<bool, i32> {
        // Command::sample ran before the identity reads. Take both GP
        // words again inside the window and reject any regression.
        let internal = Snapshot::begin(e, userd, pages)?;
        let (first, _) = Self::pramin_words(e, userd)?;
        if first[0] < gp[0] || first[1] != gp[1] {
            return Err(-116);
        }
        // GP_GET can advance during the PBDMA reads. Date this
        // witness before BAR1, but still require a fresh outer sample.
        if first[0] == 1 {
            self.pramin(start);
        }
        let middle = Self::bar_words(e, userd, Window::Running)?;
        let [bar1, _, get, put] = middle;
        if bar1 == 1 && self.bar1_ns == UNSEEN {
            self.bar1_ns = elapsed(start);
        }
        let (last, saved) = Self::pramin_words(e, userd)?;
        self.active_internal = Some(internal.finish(e, userd, pages)?);
        let (before, after) = (first[0], last[0]);
        let now = elapsed(start);
        if after == 1 && self.pramin_ns == UNSEEN {
            self.pramin_ns = now;
        }
        for i in 0..4 {
            if first[i] != last[i] {
                self.changes |= 1 << i;
            } else if first[i] != middle[i] {
                self.differences |= 1 << i;
            }
        }
        self.active = Bracket {
            before: first,
            bar1: middle,
            after: last,
        };
        let previous_bar1 = self.last[1];
        self.count += 1;
        self.last_poll = poll;
        self.last = [before, bar1, after];
        self.last_ns = now;
        self.transitions += u32::from(before < after);
        self.last_window = saved;
        self.pointers = if bar1 == 1 { [get, put] } else { [UNSEEN; 2] };
        self.pending += u32::from(bar1 == 1 && get != put);

        // A single, non-wrapping descriptor. Reject regression on either
        // aperture, including a stale BAR1 after a previously observed 1.
        if before > bar1 || before > after || previous_bar1 > bar1 {
            return Err(-116);
        }
        // e8YE8Lzw: BAR1 may lead a still-zero PRAMIN pair. Keep the
        // original deadline and require a subsequent full 1/1/1 sample.
        if self.last == [0, 1, 0] {
            self.leads += 1;
            if self.leads == 1 {
                self.first_lead_ns = now;
                self.first_window = saved;
            }
        }
        if self.last != [1, 1, 1] {
            return Ok(false);
        }
        // Preserve convergence on a terminal poll. After L2, confirm
        // it at the poll where the independent outer GP_GET also agrees.
        if self.leads != 0 && (self.convergence_ns == UNSEEN || (self.l2.attempted() && gp[0] == 1))
        {
            self.convergence_ns = now;
        }
        Ok(self.active.complete(end))
    }

    pub(super) fn resident_id(&self, end: u32) -> Result<Identity, i32> {
        self.active_internal
            .as_ref()
            .and_then(|s| s.resident(end))
            .ok_or(-116)
    }

    // One descriptor, no wrap. Two leading BAR1 samples triggered the
    // only L2 operation. Only the next two periodic brackets may qualify.
    pub(super) fn candidate(&self, poll: u32, end: u32) -> Result<(Identity, u32), i32> {
        if !matches!(poll, 4 | 8)
            || self.last_poll != poll
            || self.count != poll.ilog2() + 1
            || self.leads != self.count
            || self.signal_ns > self.bar1_ns
            || self.bar1_ns > self.first_lead_ns
            || self.first_lead_ns > self.last_ns
            || self.pramin_ns != UNSEEN
            || self.convergence_ns != UNSEEN
            || self.changes != 0
            || self.differences != 0xd
            || self.first_window != self.last_window
            || self.transitions != 0
            || self.pending != 0
            || self.l2.words() != [2, 7, 8]
            || !self.active.split(end)
            || self.wait_expired
            || self.resident.token != 0
        {
            return Err(-116);
        }
        Ok((self.resident_id(end)?, self.last_ns))
    }

    pub(super) fn at_end(&self, end: u32) -> bool {
        self.pointers == [end; 2]
    }

    pub(super) fn leading(&self, end: u32) -> bool {
        self.last == [0, 1, 0] && self.at_end(end)
    }

    pub(super) fn advanced(&self) -> bool {
        self.last[2] == 1
    }

    pub(super) fn report(&self, mut note: impl FnMut(u16, u32)) {
        if self.count == 0 {
            return;
        }
        let [before, bar1, after] = self.last;
        let [poll, phase, controllers] = self.l2.words();
        for (i, word) in [
            self.count,
            self.last_poll,
            self.signal_ns,
            self.pramin_ns,
            self.bar1_ns,
            self.last_ns,
            before,
            bar1,
            after,
            self.transitions,
            self.pointers[0],
            self.pointers[1],
            self.leads,
            self.first_lead_ns,
            self.convergence_ns,
            self.pending,
            self.first_window,
            self.last_window,
            poll,
            phase,
            controllers,
        ]
        .into_iter()
        .enumerate()
        {
            note(0x6a1 + i as u16, word);
        }
        note(0x6b6, self.differences.into());
        note(0x6b7, self.changes.into());
        self.active.report(0x6b8, &mut note);
        note(0x6c4, self.suspend_state.into());
        self.suspended.report(0x6c5, &mut note);
        self.retirement.report(&mut note);
        if let Some(active) = &self.active_internal {
            active.report(0x700, self.last_poll, &mut note);
        }
        if let Some(suspended) = &self.suspended_internal {
            suspended.report(0x714, self.last_poll, &mut note);
        }
        self.resident.report(&mut note);
    }
}

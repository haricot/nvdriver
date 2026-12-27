// SPDX-License-Identifier: MIT
//! Compare the two CPU apertures of Pascal channel zero. No PBDMA
//! debug register is sampled on a running or merely suspended list.
use super::LiveEngine;

const UNSEEN: u32 = u32::MAX;

fn elapsed(start: u64) -> u32 {
    let now = crate::clock::LinuxClock.monotonic_ns();
    now.wrapping_sub(start).min(u64::from(UNSEEN - 1)) as u32
}

pub(super) struct Observation {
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
    fn bar1(e: &LiveEngine, _userd: u64) -> Result<[u32; 3], i32> {
        unsafe extern "C" {
            fn nv_rs_pci_gp104_private_progress(
                pci: *mut core::ffi::c_void,
                sample: *mut u32,
            ) -> i32;
        }
        let mut sample = [UNSEEN; 3];
        // SAFETY: the owner pins the adapter through resuspension. The C
        // side checks the active ticket and returns three words by value
        // through this buffer without retaining its pointer.
        match unsafe { nv_rs_pci_gp104_private_progress(e.pci, sample.as_mut_ptr()) } {
            0 => Ok(sample),
            rc => Err(rc),
        }
    }

    #[cfg(test)]
    fn bar1(e: &LiveEngine, userd: u64) -> Result<[u32; 3], i32> {
        super::super::tests::mock_private_progress(e.pci, userd)
    }

    // _nv027839rm on the enabled slot reads +8c, +88, then +44, +40
    // only if the GP pair matches. The PCI adapter requires GP_PUT=1.
    // Our additional PRAMIN bracket is independent of that predicate.
    #[inline(never)]
    pub(super) fn compare(
        &mut self,
        e: &LiveEngine,
        userd: u64,
        start: u64,
        poll: u32,
        before: u32,
    ) -> Result<bool, i32> {
        let [bar1, get, put] = Self::bar1(e, userd)?;
        if bar1 > 1 || get == UNSEEN || put == UNSEEN {
            return Err(-116);
        }
        if bar1 == 1 && self.bar1_ns == UNSEEN {
            self.bar1_ns = elapsed(start);
        }
        let (after, saved) = e.pramin_read32_with_window(userd + 0x88).ok_or(-5)?;
        if after > 1 {
            return Err(-116);
        }
        let now = elapsed(start);
        if after == 1 && self.pramin_ns == UNSEEN {
            self.pramin_ns = now;
        }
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
        if self.leads != 0 && self.convergence_ns == UNSEEN {
            self.convergence_ns = now;
        }
        Ok(get == put)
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
    }
}

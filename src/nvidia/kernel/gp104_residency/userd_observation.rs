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
    count: u32,
    last_poll: u32,
    signal_ns: u32,
    pramin_ns: u32,
    bar1_ns: u32,
    last_ns: u32,
    last: [u32; 3],
    transitions: u32,
}

impl Observation {
    pub(super) fn new() -> Self {
        Self {
            count: 0,
            last_poll: 0,
            signal_ns: UNSEEN,
            pramin_ns: UNSEEN,
            bar1_ns: UNSEEN,
            last_ns: 0,
            last: [0; 3],
            transitions: 0,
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
    fn bar1(e: &LiveEngine, _userd: u64) -> Result<u32, i32> {
        unsafe extern "C" {
            fn nv_rs_pci_gp104_private_get(pci: *mut core::ffi::c_void, get: *mut u32) -> i32;
        }
        let mut get = UNSEEN;
        // SAFETY: the owner pins the adapter through resuspension. The C
        // side checks the active ticket and never retains the out-pointer.
        match unsafe { nv_rs_pci_gp104_private_get(e.pci, &mut get) } {
            0 if get <= 1 => Ok(get),
            0 => Err(-116),
            rc => Err(rc),
        }
    }

    #[cfg(test)]
    fn bar1(e: &LiveEngine, userd: u64) -> Result<u32, i32> {
        super::super::tests::mock_private_get(e.pci, userd)
    }

    // 580.178.04 _nv027839rm uses C06F GPGet (+88) and GPPut (+8c)
    // from a 512-byte slot (_nv040349rm). This additional comparison
    // uses that same slot through BAR1, bracketed by PRAMIN reads. A
    // 0 -> 1 transition inside the bracket needs another regular poll.
    #[inline(never)]
    pub(super) fn compare(
        &mut self,
        e: &LiveEngine,
        userd: u64,
        start: u64,
        poll: u32,
        before: u32,
    ) -> Result<(), i32> {
        let bar1 = Self::bar1(e, userd)?;
        if bar1 == 1 && self.bar1_ns == UNSEEN {
            self.bar1_ns = elapsed(start);
        }
        let after = e.pramin_read32_checked(userd + 0x88).ok_or(-5)?;
        if after > 1 {
            return Err(-116);
        }
        let now = elapsed(start);
        if after == 1 && self.pramin_ns == UNSEEN {
            self.pramin_ns = now;
        }
        self.count += 1;
        self.last_poll = poll;
        self.last = [before, bar1, after];
        self.last_ns = now;
        self.transitions += u32::from(before < after);
        if before > bar1 || bar1 > after {
            return Err(-116);
        }
        Ok(())
    }

    pub(super) fn advanced(&self) -> bool {
        self.last[2] == 1
    }

    pub(super) fn report(&self, mut note: impl FnMut(u16, u32)) {
        if self.count == 0 {
            return;
        }
        let [before, bar1, after] = self.last;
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
        ]
        .into_iter()
        .enumerate()
        {
            note(0x6a1 + i as u16, word);
        }
    }
}

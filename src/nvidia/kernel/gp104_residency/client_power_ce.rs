// SPDX-License-Identifier: MIT
// Dedicated engines share a single, one-shot power window with the
// primary GR client. No power transition is allowed on a running list.
#[derive(Clone, Copy, Default)]
struct ClientCePower {
    control: [u32; 2],
    intr_en: [u32; 2],
    active: bool,
    consumed: bool,
}

#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
mod client_aux {
    use super::{gp104_ce, legacy_fifo, mmu_v1, nv_rs_os_busy_us};
    use super::{
        ChipId, ClientCePower, EngineArchMode, LiveEngine, SCHED_DISABLE_REG, TSG_PREEMPT_REG,
    };
    use nv_rs_core::{
        fifo::{load, preempt},
        gpu::gr_golden as gr,
    };

    // _nv019115rm translates CE index + 0xf via _nv043634rm and
    // _nv043618rm, PTOP column 6. Pin the entire GP104 Max-Q records
    // (tag, runlist, reset bit, aperture and engine instance).
    const RECORD: [[u32; 3]; 2] = [
        [0x94a3_aa3e, 0x8000_004f, 0x0810_40dd],
        [0x98c5_2c3e, 0x8000_004f, 0x0c10_40e5],
    ];
    const BASE: u32 = 0x4000_71e1;
    const BITS: [u32; 2] = [
        1 << ((RECORD[0][0] >> 9) & 31),
        1 << ((RECORD[1][0] >> 9) & 31),
    ];
    const ACTIVE: u32 = BASE | BITS[0] | BITS[1];
    // HAL 0x1f _nv018987rm -> _nv019080rm, _nv019098rm.
    const fn reg(i: usize, offset: u32) -> u32 {
        0x104000 + 0x80 * (2 + i as u32) + offset
    }

    trait Port {
        fn read(&self, reg: u32) -> Result<u32, i32>;
        fn write(&self, reg: u32, word: u32) -> Result<(), i32>;
        fn settle(&self);
        fn expect(&self, reg: u32, word: u32) -> Result<(), i32> {
            if self.read(reg)? != word {
                return Err(-116);
            }
            Ok(())
        }
    }

    impl Port for LiveEngine {
        fn read(&self, reg: u32) -> Result<u32, i32> {
            self.read_pri_register(reg).ok_or(-5)
        }

        fn write(&self, reg: u32, word: u32) -> Result<(), i32> {
            self.write_pascal_register(reg.into(), word)
        }

        fn settle(&self) {
            // SAFETY: _nv041568rm delays two microseconds after the RMW.
            unsafe { nv_rs_os_busy_us(2) };
        }
    }

    // The full decoder and route check run first. This extra pass
    // enforces the MC reset bit as well as the scheduler identity.
    fn topology(io: &impl Port) -> Result<(), i32> {
        let mut words = [0; 3];
        let mut seen = 0u8;
        for i in 0..64 {
            words[0] = words[1];
            words[1] = words[2];
            words[2] = io.read(mmu_v1::NV_PTOP_DEVICE_INFO_BASE + i * 4)?;
            for (j, record) in RECORD.iter().enumerate() {
                if &words == record {
                    if seen & (1 << j) != 0 {
                        return Err(-116);
                    }
                    seen |= 1 << j;
                }
            }
        }
        if seen != 3 {
            return Err(-116);
        }
        Ok(())
    }

    fn routes(io: &impl Port) -> Result<(), i32> {
        // _nv019071rm has already mapped PCE0/1/2 to LCE1/2/3.
        // Never reprogram shared routing while GR holds a grant.
        io.expect(0x104028, 7)?;
        io.expect(0x10402c, 0x321)?;
        io.expect(0x104034, 9)?;
        for lane in 0..4 {
            io.expect(0x40108 + lane * legacy_fifo::NV_PPBDMA_STRIDE, 0)?;
            io.expect(0x40148 + lane * legacy_fifo::NV_PPBDMA_STRIDE, 0)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn parked(io: &impl Port) -> Result<(), i32> {
        routes(io)?;
        for list in 0..7 {
            io.expect(legacy_fifo::NV_PFIFO_ENG_RUNLIST_STATUS_BASE + list * 8, 0)?;
        }
        for _ in 0..2 {
            io.expect(SCHED_DISABLE_REG as u32, 0x7f)?;
            io.expect(preempt::PREEMPT, 0)?;
            io.expect(0x2100, 0)?;
            io.expect(0x2a00, 0)?;
            if io.read(TSG_PREEMPT_REG as u32)? & (1 << 20) != 0 {
                return Err(-16);
            }
            for lane in 0..4 {
                if io.read(load::PBDMA_STATUS + lane * 4)? & 0xe000 != 0 {
                    return Err(-16);
                }
            }
            for tag in [0, 5, 6, 7, 8] {
                if io.read(load::ENGINE_STATUS + tag * 8)? & 0xc000_e000 != 0 {
                    return Err(-16);
                }
            }
        }
        Ok(())
    }

    impl ClientCePower {
        fn verify_one(&self, io: &impl Port, i: usize, control: u32) -> Result<(), i32> {
            io.expect(reg(i, 0x414), control)?;
            io.expect(reg(i, 0x40c), self.intr_en[i])?;
            io.expect(reg(i, 0x410), 0)?;
            io.expect(reg(i, 0x418), 0)
        }

        fn check(&self, io: &impl Port) -> Result<(), i32> {
            if !self.active || !self.consumed {
                return Err(-116);
            }
            io.expect(gr::PMC_ENABLE, ACTIVE)?;
            routes(io)?;
            for i in 0..2 {
                self.verify_one(io, i, self.control[i] & !1)?;
            }
            Ok(())
        }

        // _nv019109rm -> +250 -> _nv019098rm -> +388 -> _nv019115rm.
        // +370 and the unload +3e8 are empty on the GP104 HAL. Only
        // access a control register while its engine is powered.
        #[inline(never)]
        fn switch(&mut self, io: &impl Port, start: bool) -> Result<(), i32> {
            if start == self.consumed || (!start && !self.active) {
                return Err(-116);
            }
            self.consumed = true;
            self.active = false;
            topology(io)?;
            let mut pmc = if start { BASE } else { ACTIVE };
            for i in if start { [0, 1] } else { [1, 0] } {
                parked(io)?;
                io.expect(gr::PMC_ENABLE, pmc)?;
                for (j, bit) in BITS.iter().enumerate() {
                    if pmc & bit != 0 {
                        self.verify_one(io, j, self.control[j] & !1)?;
                    }
                }
                let ctrl = reg(i, 0x414);
                if !start && self.control[i] & 1 != 0 {
                    io.write(ctrl, self.control[i])?;
                    self.verify_one(io, i, self.control[i])?;
                    parked(io)?;
                }
                io.expect(SCHED_DISABLE_REG as u32, 0x7f)?;
                io.expect(gr::PMC_ENABLE, pmc)?;
                pmc = if start { pmc | BITS[i] } else { pmc & !BITS[i] };
                io.write(gr::PMC_ENABLE, pmc)?;
                io.settle();
                io.expect(gr::PMC_ENABLE, pmc)?;
                if start {
                    self.control[i] = io.read(ctrl)?;
                    self.intr_en[i] = io.read(reg(i, 0x40c))?;
                    self.verify_one(io, i, self.control[i])?;
                    io.write(ctrl, self.control[i] & !1)?;
                    self.verify_one(io, i, self.control[i] & !1)?;
                }
            }
            parked(io)?;
            io.expect(gr::PMC_ENABLE, if start { ACTIVE } else { BASE })?;
            self.active = start;
            Ok(())
        }
    }

    impl LiveEngine {
        fn client_aux_owner(&self) -> Result<(), i32> {
            if self.pci.is_null()
                || !self.active
                || self.gp104_private_execute
                || self.arch_mode != EngineArchMode::Pascal(ChipId::Gp104)
                || self.client_remote()
                || self
                    .gp104_source
                    .as_ref()
                    .is_none_or(|s| s.ce_port.is_none())
            {
                return Err(-116);
            }
            #[cfg(not(test))]
            {
                unsafe extern "C" {
                    fn nv_rs_pci_gp104_client_current(
                        p: *mut core::ffi::c_void,
                        scheduling: bool,
                    ) -> i32;
                }
                // SAFETY: same generation of the powered worker. This
                // only revalidates the ticket, without arming scheduling.
                let rc = unsafe { nv_rs_pci_gp104_client_current(self.pci, false) };
                if rc != 0 {
                    return Err(rc);
                }
            }
            Ok(())
        }

        #[inline(never)]
        pub(in crate::rmapi_engine) fn client_aux_power(&mut self, start: bool) -> Result<(), i32> {
            self.client_aux_owner()?;
            if self.gp104_source.as_ref().ok_or(-116)?.ce_mask != 0 {
                return Err(-116);
            }
            gp104_ce::check_parked_routes(self)?;
            let mut snapshot = self.gp104_source.as_ref().ok_or(-116)?.ce_power;
            let result = snapshot.switch(self, start);
            self.gp104_source.as_mut().ok_or(-116)?.ce_power = snapshot;
            result?;
            self.client_aux_owner()
        }

        #[inline(never)]
        pub(super) fn check_client_aux(&self) -> Result<(), i32> {
            self.client_aux_owner()?;
            self.gp104_source.as_ref().ok_or(-116)?.ce_power.check(self)
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{
            cell::{Cell, RefCell},
            collections::BTreeMap,
        };

        #[derive(Default)]
        struct Mock {
            words: RefCell<BTreeMap<u32, u32>>,
            writes: RefCell<Vec<(u32, u32)>>,
            settle: Cell<bool>,
            fail: Cell<usize>,
        }

        impl Mock {
            fn ready() -> Self {
                let io = Self::default();
                let mut words = io.words.borrow_mut();
                for (i, &word) in RECORD.iter().flatten().enumerate() {
                    words.insert(mmu_v1::NV_PTOP_DEVICE_INFO_BASE + i as u32 * 4, word);
                }
                words.extend([
                    (gr::PMC_ENABLE, BASE),
                    (SCHED_DISABLE_REG as u32, 0x7f),
                    (0x104028, 7),
                    (0x10402c, 0x321),
                    (0x104034, 9),
                    (0x104514, 0x33),
                    (0x104594, 0x55),
                ]);
                drop(words);
                io
            }
        }

        impl Port for Mock {
            fn read(&self, reg: u32) -> Result<u32, i32> {
                assert!(!self.settle.get());
                if (0x104500..0x104600).contains(&reg) {
                    let i = usize::from(reg >= 0x104580);
                    assert_ne!(self.words.borrow()[&gr::PMC_ENABLE] & BITS[i], 0);
                }
                Ok(*self.words.borrow().get(&reg).unwrap_or(&0))
            }
            fn write(&self, reg: u32, word: u32) -> Result<(), i32> {
                assert!(!self.settle.get());
                self.writes.borrow_mut().push((reg, word));
                if self.writes.borrow().len() == self.fail.get() {
                    return Err(-5);
                }
                self.words.borrow_mut().insert(reg, word);
                self.settle.set(reg == gr::PMC_ENABLE);
                Ok(())
            }
            fn settle(&self) {
                assert!(self.settle.replace(false));
            }
        }

        #[test]
        fn gp104_client_ce_power_sequence_and_lost_ack() {
            let expected = [
                (0x200, 0x402071e1),
                (0x104514, 0x32),
                (0x200, 0x406071e1),
                (0x104594, 0x54),
                (0x104594, 0x55),
                (0x200, 0x402071e1),
                (0x104514, 0x33),
                (0x200, 0x400071e1),
            ];
            for fail in 0..=expected.len() {
                let io = Mock::ready();
                io.fail.set(fail);
                let mut power = ClientCePower::default();
                assert!(power.switch(&io, false).is_err());
                let result = power.switch(&io, true).and_then(|_| {
                    assert!(power.switch(&io, true).is_err());
                    power.check(&io)?;
                    power.switch(&io, false)
                });
                assert_eq!(result, if fail == 0 { Ok(()) } else { Err(-5) });
                assert!(power.check(&io).is_err());
                assert!(power.switch(&io, false).is_err());
                assert!(power.switch(&io, true).is_err());
                let end = if fail == 0 { expected.len() } else { fail };
                assert_eq!(io.writes.borrow().as_slice(), &expected[..end]);
            }
        }

        #[test]
        fn gp104_client_ce_power_drift_refuses_reset() {
            for (reg, value) in [
                (0x200, BASE),
                (0x2630, 0x7e),
                (0x10402c, 0x221),
                (0x104034, 0),
                (0x104028, 3),
                (0x104510, 1),
                (0x104590, 1),
                (0x10450c, 1),
                (0x10458c, 1),
                (0x104518, 1),
                (0x104598, 1),
                (0x104514, 0),
                (0x104594, 0),
                (0x44108, 1),
                (0x44148, 1),
                (0x46108, 1),
                (0x46148, 1),
                (load::ENGINE_STATUS + 40, 0x80000000),
                (load::ENGINE_STATUS + 48, 0x2000),
                (load::PBDMA_STATUS + 8, 0x2000),
                (load::PBDMA_STATUS + 12, 0x2000),
                (mmu_v1::NV_PTOP_DEVICE_INFO_BASE, 0),
                (legacy_fifo::NV_PFIFO_ENG_RUNLIST_STATUS_BASE + 40, 2),
                (legacy_fifo::NV_PFIFO_ENG_RUNLIST_STATUS_BASE + 48, 2),
            ] {
                let io = Mock::ready();
                let mut power = ClientCePower::default();
                power.switch(&io, true).unwrap();
                io.words.borrow_mut().insert(reg, value);
                assert!(power.switch(&io, false).is_err(), "{reg:x}");
                assert_eq!(io.writes.borrow().len(), 4);
                assert!(power.check(&io).is_err());
            }
        }
    }
}

// SPDX-License-Identifier: MIT
// Polling for the GP104 application loan. The caller holds the RM lock,
// and the worker owns the live PCI ticket across the entire sample.
impl LiveEngine {
    #[inline(never)]
    pub(crate) fn gp104_client_interrupts(&mut self, gpu: u32, mask: u32) -> NvStatus {
        if gpu == 0 || self.gpu_id != gpu || self.gp104_source.is_none() {
            return status::INVALID_STATE;
        }
        // _nv058224rm: only ~0 selects all 0xb3 sources. The other
        // selectors require a different, partition-specific bitmap.
        if mask != u32::MAX {
            return status::NOT_SUPPORTED;
        }
        if self.client_remote() {
            return self
                .client_mut(move |e| e.gp104_client_interrupts(gpu, mask))
                .unwrap_or(status::INVALID_STATE);
        }
        let Some(source) = self.gp104_source.as_ref() else {
            return status::INVALID_STATE;
        };
        if !matches!(source.state, GroupState::Running { .. })
            || source.ce_port.is_none()
            || self.gp104_private_execute
            || self.pt_quiescence_unconfirmed()
        {
            return status::INVALID_STATE;
        }
        let owned = 1
            | (u32::from(source.ce_mask & 15 != 0) << 5)
            | (u32::from(source.ce_mask >> 4 != 0) << 6);
        if self.client_poll_owned(owned).is_err() {
            return self.abort_client_submission();
        }
        status::OK
    }

    #[inline(never)]
    fn client_poll_owned(&mut self, owned: u32) -> Result<(), i32> {
        if !self.active
            || self.pci.is_null()
            || self.used_runlists != owned
            || is_gr_reset_in_flight(self.pci)
        {
            return Err(-116);
        }
        self.check_client_aux()?;
        // _nv013843rm checks connectivity before the GP104 HAL reads
        // PMC_INTR_0 (_nv037628rm). Never clear a fault to make a poll pass.
        self.read_pri_register(0).ok_or(-5)?;
        for pass in 0..=1 {
            let master = self.read_pri_register(0x100).ok_or(-5)?;
            let fifo = self.read_pri_register(0x2100).ok_or(-5)?;
            let events = self.read_pri_register(0x2a00).ok_or(-5)?;
            for reg in [0x400100, 0x400108, 0x104410, 0x104418, 0x104490, 0x104498] {
                if self.read_pri_register(reg) != Some(0) {
                    return Err(-116);
                }
            }
            if master == 0 && fifo == 0 && events == 0 {
                if is_gr_reset_in_flight(self.pci) {
                    return Err(-116);
                }
                return self.check_client_aux();
            }
            // _nv028258rm walks the event bits before its W1C. This
            // single-worker path admits only a completed owned list.
            // Foreign and compound events need other callbacks.
            if pass != 0
                || fifo != PFIFO_INTR_0_RUNLIST_EVENT
                || !events.is_power_of_two()
                || events & owned == 0
                || self.runlist_pending.iter().any(|r| r[0] || r[1])
            {
                return Err(-116);
            }
            self.check_client_aux()?;
            client_stop::consume_event(self, events.trailing_zeros())?;
        }
        Err(-116)
    }
}

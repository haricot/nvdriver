// SPDX-License-Identifier: MIT
// One outstanding launch, a single model producer and a serial test consumer.
// These checks never ring a physical doorbell or model CPU/GPU cache coherence.
use nv_rs_core::{
    compute::pascal,
    fifo::{USERD_GP_GET, USERD_GP_PUT},
};

const PAGES: pascal::Bindings = pascal::Bindings {
    fifo: FIFO_VA,
    input: INPUT,
    output: OUTPUT,
    program: FIFO_VA + 4 * Bar1::PAGE,
    constants: FIFO_VA + 5 * Bar1::PAGE,
    qmd: FIFO_VA + 6 * Bar1::PAGE,
    completion: FIFO_VA + 7 * Bar1::PAGE,
    push: FIFO_VA + 8 * Bar1::PAGE,
};

fn userd(tx: &Transaction<Model>, field: u64, write: Option<u32>) -> Result<u32, NvStatus> {
    let m = tx.backend();
    let ch = m
        .channels
        .channel(CLIENT, CHANNEL)
        .ok_or(status::INVALID_STATE)?;
    let pool = m.engine.live_pascal_userd().ok_or(status::INVALID_STATE)?;
    if !tx.is_active()
        || !m.published
        || !m.fifo_matches()
        || !ch.pascal_bar1_userd
        || !ch.on_runlist
        || !ch.bound
        || !ch.enabled
        || ch.entries != pascal::ENTRIES
        || ch.gpfifo != PAGES.fifo
        || ch.userd
            != m.engine
                .pascal_userd_slot(GPU, ch.id)?
                .ok_or(status::INVALID_STATE)?
                .1
    {
        return Err(status::INVALID_STATE);
    }
    // The setup probe has already unmapped its BAR1 test aperture. Resolve
    // this channel's user mapping separately, as in rmapi_memory.
    let block = ((ch.userd - pool.data) / Bar1::PAGE) as u32;
    let offset = m
        .engine
        .pascal_userd_offset(ch.userd + field, 4, block)
        .ok_or(status::INVALID_ADDRESS)?;
    let pci = m.mock.pci();
    assert_eq!(nv_rs_pci_bar1_map(pci, Bar1::VA, pool.bytes), 0);
    let value = userd_word(pci, offset - Bar1::VA, write);
    nv_rs_pci_bar1_unmap(pci);
    Ok(value)
}

fn slot_phys(tx: &Transaction<Model>, index: u32) -> Result<u64, NvStatus> {
    if index >= pascal::ENTRIES {
        return Err(status::INVALID_STATE);
    }
    let byte = 8 * u64::from(index);
    Ok(mapped_page(tx, PAGES.fifo + byte / Bar1::PAGE * Bar1::PAGE)?.0 + byte % Bar1::PAGE)
}

fn queue_access<T>(
    tx: &Transaction<Model>,
    op: impl FnOnce(&pascal::LaunchQueue, u32, u32, u32) -> T,
) -> Result<T, NvStatus> {
    let m = tx.backend();
    let get = userd(tx, USERD_GP_GET, None)?;
    let put = userd(tx, USERD_GP_PUT, None)?;
    let addr = mapped_page(tx, PAGES.completion)?.0;
    let signal = m
        .engine
        .pramin_read32_checked(addr)
        .ok_or(status::INVALID_STATE)?;
    let cache = m
        .cache
        .published(m.cache.owner())
        .map_err(|_| status::INVALID_STATE)?;
    m.owner
        .with_launch_queue(m.grants.get(), &cache, &m.engine.runlist_bufs, |q| {
            op(q, get, put, signal)
        })
        .ok_or(status::INVALID_STATE)
}

struct Packet {
    launch: pascal::Launch,
    push: [u8; pascal::PUSH_BYTES],
    qmd: [u8; pascal::QMD_BYTES],
    cb: [u8; pascal::CB0_BYTES],
}

impl Packet {
    fn new(threads: u32, sequence: u32, delta: u32) -> Self {
        let launch = PAGES.launch(threads, sequence, delta).unwrap();
        let mut packet = Self {
            launch,
            push: [0; pascal::PUSH_BYTES],
            qmd: [0; pascal::QMD_BYTES],
            cb: [0; pascal::CB0_BYTES],
        };
        packet.launch.write_qmd(&mut packet.qmd);
        packet.launch.write_push(&mut packet.push).unwrap();
        packet.launch.write_constants(&mut packet.cb);
        packet
    }

    fn compare_original(&self, vector: &[u8]) {
        assert_eq!(self.qmd, vector[..256]);
        assert_eq!(self.push, vector[256..296]);
        assert_eq!(self.launch.entry().to_le_bytes(), vector[296..304]);
        assert_eq!(self.cb[..0x140], vector[304..]);
    }

    fn submit(&mut self, tx: &Transaction<Model>, code: &mut [u8]) -> Result<u32, NvStatus> {
        self.submit_checked(tx, code, || {})
    }

    fn submit_checked(
        &mut self,
        tx: &Transaction<Model>,
        code: &mut [u8],
        after_stage: impl FnOnce(),
    ) -> Result<u32, NvStatus> {
        if code.is_empty() || code.len() > Bar1::PAGE as usize || !code.len().is_multiple_of(4) {
            return Err(status::INVALID_ARGUMENT);
        }
        for page in [
            INPUT,
            OUTPUT,
            PAGES.fifo,
            PAGES.fifo + Bar1::PAGE,
            PAGES.program,
            PAGES.constants,
            PAGES.qmd,
            PAGES.push,
        ] {
            mapped_page(tx, page)?;
        }
        let e = &tx.backend().engine;
        queue_access(tx, |q, get, put, signal| {
            q.issue_slot(
                &self.launch,
                get,
                put,
                signal,
                |slot| {
                    let addr = slot_phys(tx, slot)?;
                    transfer_page(tx, PAGES.program, code, true)?;
                    // Preserve immutable reference bytes for the readback.
                    for (page, bytes) in [
                        (PAGES.constants, self.cb.as_slice()),
                        (PAGES.qmd, self.qmd.as_slice()),
                        (PAGES.push, self.push.as_slice()),
                    ] {
                        transfer_page(tx, page, &mut bytes.to_vec(), true)?;
                    }
                    e.pramin_write64_checked(addr, self.launch.entry().0)
                        .map_err(|e| e.0)?;
                    after_stage();
                    // PRAMIN transport in the fixture. The WC aperture and
                    // conditional host cache callbacks have separate ELF tests.
                    e.flush_pascal_bar1().map_err(|_| status::INVALID_STATE)?;
                    self.verify_packet(tx, slot, code)?;
                    for va in [PAGES.fifo, PAGES.fifo + Bar1::PAGE] {
                        mapped_page(tx, va)?;
                    }
                    queue_access(tx, |_, get, put, signal| (get, put, signal))
                },
                |next| {
                    // Model the two ordering points around the one USERD
                    // write (libcuda 0x460af0). The emulator checks SFENCE.
                    use core::sync::atomic::{fence, Ordering};
                    fence(Ordering::SeqCst);
                    let result = userd(tx, USERD_GP_PUT, Some(next));
                    fence(Ordering::SeqCst);
                    if result? != next {
                        return Err(status::INVALID_STATE);
                    }
                    Ok(())
                },
            )
        })??
        .ok_or(status::INVALID_STATE)
    }

    fn fetch(&self, tx: &Transaction<Model>, slot: u32, code: &[u8]) -> Result<Fetched, NvStatus> {
        if userd(tx, USERD_GP_GET, None)? != slot
            || userd(tx, USERD_GP_PUT, None)? != (slot + 1) % pascal::ENTRIES
        {
            return Err(status::INVALID_STATE);
        }
        let fetched = self.verify_packet(tx, slot, code)?;
        userd(tx, USERD_GP_GET, Some((slot + 1) % pascal::ENTRIES))?;
        Ok(fetched)
    }

    /// Follow the actual GP entry, PCAS and program references both before
    /// publishing and before interpreting. No USERD mutation here.
    fn verify_packet(
        &self,
        tx: &Transaction<Model>,
        slot: u32,
        code: &[u8],
    ) -> Result<Fetched, NvStatus> {
        let entry = tx
            .backend()
            .engine
            .pramin_read64_checked(slot_phys(tx, slot)?)?;
        if entry != self.launch.entry().0 {
            return Err(status::INVALID_STATE);
        }
        let mut push = [0; pascal::PUSH_BYTES];
        transfer_page(tx, entry & ((1 << 40) - 1), &mut push, false)?;
        if push != self.push {
            return Err(status::INVALID_ARGUMENT);
        }
        let mut qmd = [0; pascal::QMD_BYTES];
        let pc = u64::from(le::idx::u32(&push, 28)) << 8;
        transfer_page(tx, pc, &mut qmd, false)?;
        if qmd != self.qmd {
            return Err(status::INVALID_ARGUMENT);
        }
        let program =
            (u64::from(le::idx::u32(&push, 12)) << 32) | u64::from(le::idx::u32(&qmd, 32));
        let constants = le::idx::u64(&qmd, 128) & ((1 << 49) - 1);
        let release = le::idx::u64(&qmd, 92) & ((1 << 40) - 1);
        let mut bytes = vec![0; code.len()];
        let mut cb = [0; pascal::CB0_BYTES];
        transfer_page(tx, program, &mut bytes, false)?;
        transfer_page(tx, constants, &mut cb, false)?;
        if bytes != code || cb != self.cb {
            return Err(status::INVALID_ARGUMENT);
        }
        for page in [INPUT, OUTPUT, release] {
            mapped_page(tx, page)?;
        }
        Ok(Fetched {
            threads: le::idx::u32(&qmd, 72) >> 16,
            params: std::array::from_fn(|i| le::idx::u32(&cb, 0x140 + i * 4)),
            release,
            payload: le::idx::u32(&qmd, 100),
        })
    }

    fn completed(&self, tx: &Transaction<Model>) -> Result<bool, NvStatus> {
        queue_access(tx, |q, get, put, signal| {
            q.observe_release(&self.launch, get, put, signal)
        })
    }
}

struct Fetched {
    threads: u32,
    params: [u32; 5],
    release: u64,
    payload: u32,
}

#[test]
fn gp104_resident_pascal_ring_guards_and_wrap() {
    let mut tx = Model::maxq().transaction();
    let mut packet = Packet::new(32, 1, 7);
    let mut code = [0x71; 16]; // transport-only canary, never interpreted
    assert!(packet.submit(&tx, &mut code).is_err());
    tx.activate().unwrap();
    let last = pascal::ENTRIES - 1;
    userd(&tx, USERD_GP_PUT, Some(last)).unwrap();
    assert!(packet.submit(&tx, &mut code).is_err());
    userd(&tx, USERD_GP_GET, Some(last)).unwrap();
    let e = &tx.backend().engine;
    let signal = mapped_page(&tx, PAGES.completion).unwrap().0;
    e.pramin_write32_checked(signal, packet.launch.payload())
        .unwrap();
    assert!(packet.submit(&tx, &mut code).is_err());
    assert_eq!(userd(&tx, USERD_GP_PUT, None).unwrap(), last);
    e.pramin_write32_checked(signal, 0).unwrap();
    let slot = packet.submit(&tx, &mut code).unwrap();
    assert_eq!(slot, last);
    assert_eq!(userd(&tx, USERD_GP_PUT, None).unwrap(), 0);
    assert!(packet.submit(&tx, &mut code).is_err());
    for addr in [
        slot_phys(&tx, slot).unwrap() + 4,
        mapped_page(&tx, PAGES.push).unwrap().0 + 28,
        mapped_page(&tx, PAGES.qmd).unwrap().0 + 72,
        mapped_page(&tx, PAGES.constants).unwrap().0 + 0x148,
        mapped_page(&tx, PAGES.program).unwrap().0,
    ] {
        let value = e.pramin_read32_checked(addr).unwrap();
        e.pramin_write32_checked(addr, value ^ 1).unwrap();
        assert!(packet.fetch(&tx, slot, &code).is_err());
        assert_eq!(userd(&tx, USERD_GP_GET, None).unwrap(), last);
        e.pramin_write32_checked(addr, value).unwrap();
    }
    let fetched = packet.fetch(&tx, slot, &code).unwrap();
    assert!(packet.fetch(&tx, slot, &code).is_err());
    assert!(!packet.completed(&tx).unwrap());
    assert!(packet.submit(&tx, &mut code).is_err());
    assert!(copy_page(&tx, INPUT, &mut code, true).is_err());
    assert!(copy_page(&tx, OUTPUT, &mut code, false).is_err());
    assert!(Packet::new(32, 2, 1).submit(&tx, &mut code).is_err());
    e.pramin_write32_checked(signal, fetched.payload ^ 4)
        .unwrap();
    assert!(!packet.completed(&tx).unwrap());
    e.pramin_write32_checked(signal, fetched.payload).unwrap();
    assert!(!Packet::new(1024, 1, 7).completed(&tx).unwrap());
    assert!(!Packet::new(32, 1, 8).completed(&tx).unwrap());
    assert!(packet.completed(&tx).unwrap());
    assert!(!packet.completed(&tx).unwrap());
    assert!(packet.submit(&tx, &mut code).is_err());
    tx.retire().unwrap();
    assert!(packet.completed(&tx).is_err());
}

#[test]
fn gp104_resident_prepublication_rechecks_every_reference() {
    // All mutations occur after the packet writes, before the FB flush.
    for case in 0..10 {
        let mut tx = Model::maxq().transaction();
        tx.activate().unwrap();
        let m = tx.backend();
        let mut packet = Packet::new(32, 1, 7);
        let mut code = [0x71; 16];
        let before = m.mock.with(|io| io.bus_flushes);
        let changed = match case {
            0 => Some(slot_phys(&tx, 0).unwrap() + 4),
            1 => Some(mapped_page(&tx, PAGES.push).unwrap().0 + 28),
            2 => Some(mapped_page(&tx, PAGES.qmd).unwrap().0 + 72),
            3 => Some(mapped_page(&tx, PAGES.constants).unwrap().0 + 0x148),
            4 => Some(mapped_page(&tx, PAGES.program).unwrap().0),
            5 => Some(mapped_page(&tx, PAGES.completion).unwrap().0),
            6 => Some(mapped_page(&tx, INPUT).unwrap().1),
            7 => Some(mapped_page(&tx, PAGES.fifo + Bar1::PAGE).unwrap().1),
            _ => None,
        };
        let mut saved = None;
        let result = packet.submit_checked(&tx, &mut code, || {
            if let Some(addr) = changed {
                let value = m.engine.pramin_read32_checked(addr).unwrap();
                saved = Some((addr, value));
                m.engine.pramin_write32_checked(addr, value ^ 1).unwrap();
            } else if case == 8 {
                m.mock.with(|io| io.fail_bus_flush_after = Some(before));
            } else {
                m.mock
                    .with(|io| io.bus_flush_readback_after_first = Some(0xbad0_0000));
            }
        });
        assert!(result.is_err(), "case {case}");
        m.mock.with(|io| {
            assert_eq!(io.bus_flushes, before + usize::from(case != 8));
            io.fail_bus_flush_after = None;
            io.bus_flush_readback_after_first = None;
        });
        if let Some((addr, value)) = saved {
            m.engine.pramin_write32_checked(addr, value).unwrap();
        }
        assert_eq!(userd(&tx, USERD_GP_PUT, None).unwrap(), 0);
        assert_eq!(userd(&tx, USERD_GP_GET, None).unwrap(), 0);
        assert!(packet.submit(&tx, &mut code).is_err());
        assert!(!packet.completed(&tx).unwrap());
        tx.retire().unwrap();
    }
}

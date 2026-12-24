// SPDX-License-Identifier: MIT
// One outstanding launch, a single model producer and a serial test consumer.
// These checks never ring a physical doorbell or model CPU/GPU cache coherence.
use nv_rs_core::{
    compute::pascal,
    fifo::{USERD_GP_GET, USERD_GP_PUT},
    gpu::gp104_compute::roundtrip::{self, Challenge, Completion, Request},
};

const PAGES: pascal::Bindings = roundtrip::bindings(FIFO_VA).unwrap();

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
                .pascal_userd_slot(m.layout.binding().id.gpu_id, ch.id)?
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
    op: impl FnOnce(&mut roundtrip::Channel<'_>, u32, u32, u32) -> T,
) -> Result<T, NvStatus> {
    let (get, put, signal) = queue_sample(tx)?;
    tx.backend().gp104_queue(|q| op(q, get, put, signal))
}

fn queue_sample(tx: &Transaction<Model>) -> Result<(u32, u32, u32), NvStatus> {
    let m = tx.backend();
    let get = userd(tx, USERD_GP_GET, None)?;
    let put = userd(tx, USERD_GP_PUT, None)?;
    let addr = mapped_page(tx, PAGES.completion)?.0;
    let signal = m
        .engine
        .pramin_read32_checked(addr)
        .ok_or(status::INVALID_STATE)?;
    Ok((get, put, signal))
}

struct Packet {
    request: Request,
    push: [u8; pascal::PUSH_BYTES],
    qmd: [u8; pascal::QMD_BYTES],
    cb: [u8; pascal::CB0_BYTES],
}

impl Packet {
    fn new(threads: u32, sequence: u32, delta: u32) -> Self {
        Self::encode(Request::Transport(
            PAGES.launch(threads, sequence, delta).unwrap(),
        ))
    }

    fn encode(request: Request) -> Self {
        let mut packet = Self {
            request,
            push: [0; pascal::PUSH_BYTES],
            qmd: [0; pascal::QMD_BYTES],
            cb: [0; pascal::CB0_BYTES],
        };
        packet.request.launch().write_qmd(&mut packet.qmd);
        packet
            .request
            .launch()
            .write_push(&mut packet.push)
            .unwrap();
        packet.request.launch().write_constants(&mut packet.cb);
        packet
    }

    fn compare_original(&self, vector: &[u8]) {
        assert_eq!(self.qmd, vector[..256]);
        assert_eq!(self.push, vector[256..296]);
        assert_eq!(
            self.request.launch().entry().to_le_bytes(),
            vector[296..304]
        );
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
                &self.request,
                (get, put, signal),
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
                    e.pramin_write64_checked(addr, self.request.launch().entry().0)
                        .map_err(|e| e.0)?;
                    after_stage();
                    // PRAMIN transport in the fixture. The WC aperture and
                    // conditional host cache callbacks have separate ELF tests.
                    e.flush_pascal_bar1().map_err(|_| status::INVALID_STATE)?;
                    self.verify_packet(tx, slot, code)?;
                    for va in [PAGES.fifo, PAGES.fifo + Bar1::PAGE] {
                        mapped_page(tx, va)?;
                    }
                    Ok(())
                },
                || match (&tx.backend().claim, &self.request) {
                    // The Add verifier just checked live mappings and lease.
                    // Never re-enter a borrowed Retained during this sample.
                    (ClaimSource::Registered { .. }, Request::Add(_)) => queue_sample(tx),
                    _ => queue_access(tx, |_, get, put, signal| (get, put, signal)),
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
        if entry != self.request.launch().entry().0 {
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

    fn completion(&self, tx: &Transaction<Model>) -> Result<Option<Completion>, NvStatus> {
        queue_access(tx, |q, get, put, signal| {
            q.observe_release(&self.request, (get, put, signal), || {
                tx.backend().engine.flush_pascal_bar1().is_ok()
            })
        })
    }

    fn completed(&self, tx: &Transaction<Model>) -> Result<bool, NvStatus> {
        self.completion(tx).map(|result| result.is_some())
    }

    fn assert_unpublished(&mut self, tx: &Transaction<Model>, code: &mut [u8]) {
        assert_eq!(userd(tx, USERD_GP_PUT, None).unwrap(), 0);
        assert_eq!(userd(tx, USERD_GP_GET, None).unwrap(), 0);
        assert!(self.submit(tx, code).is_err());
        assert!(!self.completed(tx).unwrap());
    }
}

struct Fetched {
    threads: u32,
    params: [u32; 5],
    release: u64,
    payload: u32,
}

fn transport_packet() -> (
    Transaction<Model<'static, 'static, 'static>>,
    Packet,
    [u8; 16],
) {
    // Transport-only canary, never interpreted.
    (
        Model::maxq().transaction(),
        Packet::new(32, 1, 7),
        [0x71; 16],
    )
}

// One nonzero word per upload, in the order followed by verify_packet.
fn packet_words(tx: &Transaction<Model>, slot: u32) -> [u64; 5] {
    [
        slot_phys(tx, slot).unwrap() + 4,
        mapped_page(tx, PAGES.push).unwrap().0 + 28,
        mapped_page(tx, PAGES.qmd).unwrap().0 + 72,
        mapped_page(tx, PAGES.constants).unwrap().0 + 0x148,
        mapped_page(tx, PAGES.program).unwrap().0,
    ]
}

#[test]
fn gp104_resident_pascal_ring_guards_and_wrap() {
    let (mut tx, mut packet, mut code) = transport_packet();
    assert!(packet.submit(&tx, &mut code).is_err());
    tx.activate().unwrap();
    let last = pascal::ENTRIES - 1;
    userd(&tx, USERD_GP_PUT, Some(last)).unwrap();
    assert!(packet.submit(&tx, &mut code).is_err());
    userd(&tx, USERD_GP_GET, Some(last)).unwrap();
    let e = &tx.backend().engine;
    let signal = mapped_page(&tx, PAGES.completion).unwrap().0;
    e.pramin_write32_checked(signal, packet.request.launch().payload())
        .unwrap();
    assert!(packet.submit(&tx, &mut code).is_err());
    assert_eq!(userd(&tx, USERD_GP_PUT, None).unwrap(), last);
    e.pramin_write32_checked(signal, 0).unwrap();
    let slot = packet.submit(&tx, &mut code).unwrap();
    assert_eq!(slot, last);
    assert_eq!(userd(&tx, USERD_GP_PUT, None).unwrap(), 0);
    assert!(packet.submit(&tx, &mut code).is_err());
    for addr in packet_words(&tx, slot) {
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
    for case in 0..8 {
        let (mut tx, mut packet, mut code) = transport_packet();
        tx.activate().unwrap();
        let m = tx.backend();
        let before = m.mock.with(|io| io.bus_flushes);
        let addr = match case {
            5 => mapped_page(&tx, PAGES.completion).unwrap().0,
            6 => mapped_page(&tx, INPUT).unwrap().1,
            7 => mapped_page(&tx, PAGES.fifo + Bar1::PAGE).unwrap().1,
            _ => packet_words(&tx, 0)[case],
        };
        let mut saved = None;
        let result = packet.submit_checked(&tx, &mut code, || {
            let value = m.engine.pramin_read32_checked(addr).unwrap();
            saved = Some(value);
            m.engine.pramin_write32_checked(addr, value ^ 1).unwrap();
        });
        assert!(result.is_err(), "case {case}");
        m.mock.with(|io| assert_eq!(io.bus_flushes, before + 1));
        m.engine
            .pramin_write32_checked(addr, saved.unwrap())
            .unwrap();
        packet.assert_unpublished(&tx, &mut code);
        tx.retire().unwrap();
    }
}

#[test]
fn gp104_resident_rejects_lost_gr_even_after_repair() {
    // Alter the last mapped page of each live buffer, both halves of
    // WFI, the PDB and the RAMFC target after staging and before GP_PUT.
    for case in 0..8 {
        let (mut tx, mut packet, mut code) = transport_packet();
        tx.activate().unwrap();
        let m = tx.backend();
        let e = &m.engine;
        let instance = m
            .channels
            .channel(CLIENT, CHANNEL)
            .unwrap()
            .instance
            .address;
        let buffers = m
            .layout
            .resident_buffers(&compute_plan(m.layout, MAIN), ATTRIB)
            .unwrap();
        let (addr, mask) = match case {
            4 => (instance + 0x210, 4),
            5 => (instance + 0x214, 1),
            6 => (instance + 0x200, 0x1000),
            7 => (instance + 0xac, 0x10000),
            _ => {
                let (base, span) = buffers.globals.get(case).copied().unwrap_or(buffers.group);
                let va = base + (span.end - span.start) - Bar1::PAGE;
                let (table, index, _) = e.unmap_leaf_checked(e.rm_default_pdb, 0, va).unwrap();
                (table + 8 * index, 0x100)
            }
        };
        let original = e.pramin_read32_checked(addr).unwrap();
        let result = packet.submit_checked(&tx, &mut code, || {
            e.pramin_write32_checked(addr, original ^ mask).unwrap();
        });
        assert!(result.is_err(), "case {case}");
        assert_eq!(e.pramin_read32_checked(addr), Some(original ^ mask));
        assert_eq!(userd(&tx, USERD_GP_PUT, None).unwrap(), 0);
        assert_eq!(userd(&tx, USERD_GP_GET, None).unwrap(), 0);
        e.pramin_write32_checked(addr, original).unwrap();
        assert!(m.claim.occupied());
        assert!(queue_access(&tx, |_, _, _, _| ()).is_err());
        tx.retire().unwrap();
        assert!(!tx.backend().claim.occupied());
    }
}

#[test]
fn gp104_resident_posted_write_boundaries() {
    let mut io = MockPramin::new();
    io.posted = Some(PostedWrites {
        pages: 0..4,
        ..Default::default()
    });
    io.pci_write32(PRAMIN_BASE, 7).unwrap();
    io.pci_write32(PRAMIN_BASE + 4, 9).unwrap();
    assert_eq!(io.pci_read32(BUS_FLUSH_REG), Ok(0)); // No trigger yet.
    assert_eq!(io.pci_read32(PRAMIN_BASE), Ok(0));
    assert_eq!(io.pci_read32(PRAMIN_BASE + 4), Ok(9));
    io.read_seq.insert(BUS_FLUSH_REG, [1, 2, 3].into());
    io.pci_write32(BUS_FLUSH_REG, 1).unwrap();
    for busy in 1..=3 {
        assert_eq!(io.pci_read32(BUS_FLUSH_REG), Ok(busy));
        assert_eq!(io.pci_read32(PRAMIN_BASE), Ok(0));
    }
    // A later store to the same word needs a second flush.
    io.pci_write32(PRAMIN_BASE, 0).unwrap();
    assert_eq!(io.pci_read32(BUS_FLUSH_REG), Ok(0));
    assert_eq!(io.pci_read32(PRAMIN_BASE), Ok(7));
    io.pci_write32(BUS_FLUSH_REG, 1).unwrap();
    assert_eq!(io.pci_read32(BUS_FLUSH_REG), Ok(0));
    assert!(!io.vram.contains_key(&0));
}

#[test]
fn gp104_resident_posted_packet_visibility() {
    use Flush::*;
    #[derive(Debug, Copy, Clone)]
    enum Flush {
        BusyThenIdle,
        Rejected,
        Fault,
        Timeout,
        HoldWord(usize),
    }
    for case in [BusyThenIdle, Rejected, Fault, Timeout]
        .into_iter()
        .chain((0..5).map(HoldWord))
    {
        let (mut tx, mut packet, mut code) = transport_packet();
        tx.activate().unwrap();
        let m = tx.backend();
        let count = (code.len() + packet.cb.len() + packet.qmd.len() + packet.push.len() + 8) / 4;
        let words = packet_words(&tx, 0);
        let pages = mapped_page(&tx, FIFO_VA).unwrap().0
            ..mapped_page(&tx, PAGES.push).unwrap().0 + Bar1::PAGE;
        let before = m.mock.with(|io| {
            io.posted = Some(PostedWrites {
                pages,
                ..Default::default()
            });
            io.bus_flushes
        });
        let result = packet.submit_checked(&tx, &mut code, || {
            m.mock.with(|io| {
                let posted = io.posted.as_mut().unwrap();
                assert_eq!(posted.pending.len(), count);
                for addr in words {
                    assert!(posted.pending.iter().any(|&(a, v)| a == addr && v != 0));
                    assert!(!io.vram.contains_key(&addr));
                }
                match case {
                    BusyThenIdle => io.bus_flush_pending_reads = 2,
                    Rejected => io.fail_bus_flush_after = Some(before),
                    Fault => io.bus_flush_readback_after_first = Some(0xbad0_0000),
                    Timeout => io.bus_flush_pending_reads = 10_000,
                    HoldWord(i) => posted.hold = Some(words[i]),
                }
            });
        });
        m.mock.with(|io| {
            let posted = io.posted.as_mut().unwrap();
            assert_eq!(
                io.bus_flushes,
                before + usize::from(!matches!(case, Rejected))
            );
            assert_eq!(io.bus_flush_pending_reads, 0);
            io.fail_bus_flush_after = None;
            io.bus_flush_readback_after_first = None;
            if matches!(case, BusyThenIdle) {
                let ch = m.channels.channel(CLIENT, CHANNEL).unwrap();
                assert_eq!(posted.userd_stores, [(ch.userd + USERD_GP_PUT, 1, 0)]);
                assert!(posted.pending.is_empty());
            } else {
                assert!(posted.userd_stores.is_empty(), "{case:?}");
                if let HoldWord(i) = case {
                    assert_eq!(posted.pending.len(), 1);
                    assert_eq!(posted.pending[0].0, words[i]);
                    posted.hold = None;
                } else {
                    assert_eq!(posted.pending.len(), count);
                }
            }
        });
        if matches!(case, BusyThenIdle) {
            assert_eq!(result, Ok(0));
            packet.fetch(&tx, 0, &code).unwrap();
        } else {
            let expected = match case {
                HoldWord(1..) => status::INVALID_ARGUMENT,
                _ => status::INVALID_STATE,
            };
            assert_eq!(result, Err(expected), "{case:?}");
            // Even a later successful drain must not authorize slot reuse.
            m.engine.flush_pascal_bar1().unwrap();
            packet.verify_packet(&tx, 0, &code).unwrap();
            packet.assert_unpublished(&tx, &mut code);
        }
        m.mock
            .with(|io| assert!(io.posted.take().unwrap().pending.is_empty()));
        tx.retire().unwrap();
    }
}

fn staged_challenge(tx: &Transaction<Model>, id: CaptureId, fifo: u64) -> Packet {
    let trial = Challenge::new(id, fifo, 32, 1, 7).unwrap();
    let mut input = [0; Bar1::PAGE as usize];
    let mut output = [0; Bar1::PAGE as usize];
    trial.prepare_pages(&mut input, &mut output);
    copy_page(tx, INPUT, &mut input, true).unwrap();
    copy_page(tx, OUTPUT, &mut output, true).unwrap();
    Packet::encode(Request::Add(trial))
}

#[test]
fn gp104_resident_challenge_checks_staged_data_and_link_before_put() {
    assert!(roundtrip::bindings(u64::MAX - Bar1::PAGE + 1).is_none());
    for case in 0..4 {
        let (mut tx, _, mut code) = transport_packet();
        tx.activate().unwrap();
        let id = maxq_id(if case == 0 { 2 } else { 1 });
        let fifo = if case == 1 {
            FIFO_VA + Bar1::PAGE
        } else {
            FIFO_VA
        };
        let mut packet = staged_challenge(&tx, id, fifo);
        let e = &tx.backend().engine;
        let page = if case == 2 { INPUT } else { OUTPUT };
        let address = mapped_page(&tx, page).unwrap().0 + Bar1::PAGE - 4;
        let original = e.pramin_read32_checked(address).unwrap();
        let mut staged = false;
        let result = packet.submit_checked(&tx, &mut code, || {
            staged = true;
            e.pramin_write32_checked(address, original ^ 1).unwrap();
        });
        assert!(result.is_err());
        assert_eq!(staged, case >= 2);
        assert_eq!(userd(&tx, USERD_GP_PUT, None).unwrap(), 0);
        e.pramin_write32_checked(address, original).unwrap();
        assert!(queue_access(&tx, |_, _, _, _| ()).is_err());
        tx.retire().unwrap();
    }
}

#[test]
fn gp104_resident_challenge_release_alone_never_confirms_data() {
    // Fault injections on the memory model. Only the cubin test interprets
    // real SM61 instructions. Do not treat these synthetic stores as GPU I/O.
    for case in 0..5 {
        let (mut tx, _, mut code) = transport_packet();
        tx.activate().unwrap();
        let mut packet = staged_challenge(&tx, maxq_id(1), FIFO_VA);
        let slot = packet.submit(&tx, &mut code).unwrap();
        let fetched = packet.fetch(&tx, slot, &code).unwrap();
        let m = tx.backend();
        let e = &m.engine;
        let input = mapped_page(&tx, INPUT).unwrap().0;
        let output = mapped_page(&tx, OUTPUT).unwrap().0;
        for lane in 0..32 {
            let at = lane * 4;
            let source = e.pramin_read32_checked(input + at).unwrap();
            e.pramin_write32_checked(output + at, source.wrapping_add(7))
                .unwrap();
        }
        let signal = mapped_page(&tx, fetched.release).unwrap().0;
        e.pramin_write32_checked(signal, fetched.payload).unwrap();
        // An identical transport packet cannot consume a measured launch.
        assert!(!Packet::new(32, 1, 7).completed(&tx).unwrap());
        let addr = match case {
            0 => output + 31 * 4,
            1 => output + Bar1::PAGE - 4,
            2 => input,
            3 => mapped_page(&tx, PAGES.constants).unwrap().1,
            _ => {
                m.mock
                    .with(|io| io.fail_bus_flush_after = Some(io.bus_flushes));
                signal
            }
        };
        let original = e.pramin_read32_checked(addr).unwrap();
        if case < 4 {
            e.pramin_write32_checked(addr, original ^ 1).unwrap();
        }
        assert!(packet.completion(&tx).is_err(), "case {case}");
        e.pramin_write32_checked(addr, original).unwrap();
        m.mock.with(|io| io.fail_bus_flush_after = None);
        assert!(packet.completion(&tx).is_err());
        assert!(m.claim.occupied());
        tx.retire().unwrap();
    }
}

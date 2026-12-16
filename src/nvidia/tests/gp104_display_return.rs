//! No PCI backend. Replays VT_PRE against an in-memory register bank.
use nv_rs_abi::NvStatus;
use nv_rs_core::gpu::{
    gp10x_secure_transport::residency::{
        display::{Console, Failure, Outcome, Supervisor, Ticket},
        Error, Residency,
    },
    registers::RegisterIo,
};
use std::collections::BTreeMap;

const HEAD: u32 = 0x619e00;

#[derive(Default)]
struct Bank {
    words: BTreeMap<u32, u32>,
    trace: Vec<(char, u32, u32)>,
    services: Vec<usize>,
    routes: Vec<(usize, u32)>,
    fail_at: Option<usize>,
    corrupt_post: bool,
}
impl Bank {
    fn step(&mut self, op: char, addr: u32, word: u32) -> Result<(), NvStatus> {
        if self.fail_at == Some(self.trace.len() + self.services.len()) {
            return Err(NvStatus::INVALID_ARGUMENT);
        }
        if op == 's' {
            self.services.push(self.trace.len());
        } else {
            self.trace.push((op, addr, word));
        }
        Ok(())
    }
}
impl RegisterIo for Bank {
    fn read32(&mut self, addr: u32) -> Result<u32, NvStatus> {
        let v = self.words.get(&addr).copied().unwrap_or_default();
        self.step('r', addr, v)?;
        Ok(v)
    }
    fn write32(&mut self, addr: u32, v: u32) -> Result<(), NvStatus> {
        self.step('w', addr, v)?;
        self.words.insert(addr, v);
        Ok(())
    }
}
impl Console for Bank {
    fn switch_vga(&mut self, _: bool) -> Result<(), NvStatus> {
        Ok(())
    }
    fn route_head(&mut self, index: u32) -> Result<(), NvStatus> {
        self.routes.push((self.trace.len(), index));
        Ok(())
    }
    fn before_heads(&mut self) -> Result<(), NvStatus> {
        self.step('s', 0, 0)
    }
    fn after_heads(&mut self) -> Result<(), NvStatus> {
        self.step('s', 0, 0)
    }
    fn post_and_verify(&mut self) -> Result<(), NvStatus> {
        self.step('s', 0, 0)?;
        if self.corrupt_post {
            self.words.insert(HEAD + 12, self.words[&(HEAD + 8)]);
        }
        Ok(())
    }
}

fn save(owner: &mut Residency, bank: &mut Bank) -> Ticket {
    let ticket = owner.save_display(1.try_into().unwrap(), bank).unwrap();
    assert_eq!(bank.trace.len(), 12);
    assert!(bank.trace.iter().all(|(op, _, _)| *op == 'r'));
    bank.trace.clear();
    assert!(owner.display_return_pending());
    owner.finish_display_save(&ticket, bank).unwrap();
    assert!(!owner.display_return_pending());
    assert_eq!(bank.trace.len(), 12);
    bank.trace.clear();
    ticket
}
fn complete() -> Supervisor {
    Supervisor {
        event_two_completed: true,
        ..Supervisor::default()
    }
}
fn fixture() -> (Residency, Bank, Ticket) {
    let mut slot = Residency::new();
    let mut io = Bank::default();
    for h in 0..4 {
        io.words.insert(HEAD + 4 + 16 * h, u32::from(h == 0));
        io.words.insert(HEAD + 8 + 16 * h, 0x1234_5678 + h);
    }
    let key = save(&mut slot, &mut io);
    for h in 0..4 {
        io.words.insert(HEAD + 4 + 16 * h, 0x200);
        io.words.insert(HEAD + 8 + 16 * h, 0xabcd_4321);
        io.words.insert(HEAD + 12 + 16 * h, 0x7890_0000);
    }
    (slot, io, key)
}

#[test]
fn zero_after_timeout_cannot_advance_return_or_release_memory() {
    let (mut slot, mut io, key) = fixture();
    let (_, _, foreign) = fixture();
    assert_eq!(
        slot.return_display(&foreign, complete(), &mut io),
        Err(Failure::Foreign)
    );
    for status in [
        Supervisor::default(),
        Supervisor {
            request_pending: true,
            ..complete()
        },
        Supervisor {
            transition_active: true,
            ..complete()
        },
        Supervisor {
            deferred_work: true,
            ..complete()
        },
        Supervisor {
            dispatch: [true, false, false],
            ..complete()
        },
        Supervisor {
            dispatch: [false, true, false],
            ..complete()
        },
        Supervisor {
            dispatch: [false, false, true],
            ..complete()
        },
    ] {
        assert_eq!(
            slot.return_display(&key, status, &mut io),
            Ok(Outcome::Waiting)
        );
        assert!(slot.display_return_pending());
    }
    for code in [0x10005, 0xffff] {
        let status = Supervisor {
            wait_status: code,
            ..complete()
        };
        assert_eq!(
            slot.return_display(&key, status, &mut io),
            Err(Failure::Wait(code))
        );
    }
    assert!(matches!(
        slot.save_display(2.try_into().unwrap(), &mut io),
        Err(Error::Busy)
    ));
    assert!(io.trace.is_empty() && io.services.is_empty());
    assert_eq!(
        slot.return_display(&key, complete(), &mut io),
        Ok(Outcome::Returned)
    );
    assert!(!slot.display_return_pending());
    assert_eq!(io.services, [6, 56, 60]);
    assert_eq!(io.trace.len(), 72);
    assert_eq!(io.routes, [(57, 4)]);
    for h in 0..4 {
        assert_eq!(io.words[&(HEAD + 4 + 16 * h)], 0x200 + u32::from(h == 0));
        assert_eq!(io.words[&(HEAD + 8 + 16 * h)], 0xabcd_0000);
        assert_eq!(io.words[&(HEAD + 12 + 16 * h)], 0x7890_5678 + h);
    }
    assert_eq!(
        slot.return_display(&key, complete(), &mut io),
        Err(Failure::Foreign)
    );
    assert!(matches!(
        slot.save_display(1.try_into().unwrap(), &mut io),
        Err(Error::StaleCapture)
    ));
}

#[test]
fn interrupted_console_or_late_overwrite_cannot_be_retried_as_success() {
    for index in 0..12 {
        let mut io = Bank {
            fail_at: Some(index),
            ..Bank::default()
        };
        let mut slot = Residency::new();
        assert!(matches!(
            slot.save_display(1.try_into().unwrap(), &mut io),
            Err(Error::Display(Failure::Io(_)))
        ));
        assert!(io.trace.iter().all(|(op, _, _)| *op == 'r'));
        assert!(!slot.display_return_pending());
    }
    for index in 0..=75 {
        let (mut slot, mut io, key) = fixture();
        io.fail_at = Some(index);
        io.corrupt_post = index == 75;
        let error = slot.return_display(&key, complete(), &mut io).unwrap_err();
        if index == 75 {
            assert_eq!(error, Failure::Readback);
        } else {
            assert_eq!(error, Failure::Io(NvStatus::INVALID_ARGUMENT));
        }
        let calls = io.trace.len() + io.services.len();
        assert!(slot.display_return_pending());
        assert_eq!(
            slot.return_display(&key, complete(), &mut io),
            Err(Failure::Interrupted)
        );
        assert_eq!(calls, io.trace.len() + io.services.len());
    }
}

#[test]
#[ignore = "requires 580.178.04 VT_PRE records from GP104 supervisor replay"]
fn compare_original_vt_pre_accesses() {
    let input =
        std::fs::read_to_string(std::env::var_os("NV_RS_GP104_VT_ORACLE").unwrap()).unwrap();
    let mut count = 0;
    for record in input.split("START ").skip(1) {
        let mut lines = record.lines();
        let saved: Vec<u32> = lines
            .next()
            .unwrap()
            .split_whitespace()
            .map(|w| w.parse().unwrap())
            .collect();
        assert_eq!(saved.len(), 8);
        let mut slot = Residency::new();
        let mut io = Bank::default();
        for (h, pair) in saved.as_chunks::<2>().0.iter().enumerate() {
            let b = HEAD + 16 * h as u32;
            io.words.insert(b + 4, pair[0]);
            io.words.insert(b + 8, pair[1]);
        }
        let ticket = save(&mut slot, &mut io);
        io.words.clear();
        let mut expected = Vec::new();
        for line in lines {
            let fields: Vec<_> = line.split_whitespace().collect();
            let (op, addr, v) = (
                fields[0].parse::<char>().unwrap(),
                fields[1].parse::<u32>().unwrap(),
                fields[2].parse::<u32>().unwrap(),
            );
            if op == 'r' {
                io.words.entry(addr).or_insert(v);
            }
            expected.push((op, addr, v));
        }
        assert_eq!(expected.len(), 60);
        // Compare the leaf only. Some reference runs invoked it prematurely.
        // The separate ordering test requires completed event 2 first.
        assert_eq!(
            slot.return_display(&ticket, complete(), &mut io),
            Ok(Outcome::Returned)
        );
        assert_eq!(io.services, [6, 56, 60]);
        assert_eq!(&io.trace[..60], expected);
        count += 1;
    }
    assert_eq!(count, 48);
}

#[test]
fn incomplete_save_excludes_grants_and_cannot_be_replayed() {
    for index in 0..12 {
        let mut io = Bank::default();
        io.words.insert(0x619498, 0x7fff_ffff);
        let mut slot = Residency::new();
        let ticket = slot.save_display(1.try_into().unwrap(), &mut io).unwrap();
        assert_eq!(
            slot.return_display(&ticket, complete(), &mut io),
            Err(Failure::Sequence)
        );
        io.trace.clear();
        io.fail_at = Some(index);
        assert!(matches!(
            slot.finish_display_save(&ticket, &mut io),
            Err(Failure::Io(_))
        ));
        assert!(slot.display_return_pending());
        assert_eq!(
            slot.finish_display_save(&ticket, &mut io),
            Err(Failure::Sequence)
        );
        assert_eq!(
            slot.return_display(&ticket, complete(), &mut io),
            Err(Failure::Interrupted)
        );
        assert_eq!(io.trace.len(), index);
    }
}

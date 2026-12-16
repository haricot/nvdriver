//! Host-only EVO 987d encoding. Inputs stand for one device, the direct
//! pushbuffer path, no implicit additional heads and no pending wrap.
//! No ownership, MMIO or live submission is available to this program.
use core_987d::{encode, notifier, Completion, Transport};
use nv_rs_core::gpu::display::core_987d;

fn main() {
    sync();
    for (put, left) in [
        (0, 0),
        (0, 1),
        (0, 2),
        (1, 3),
        (4088, 3),
        (4096, 3),
        (usize::MAX, 4),
    ] {
        assert_eq!(encode(0, put, left), None);
    }
    for put in [0, 24, 4084] {
        for mask in 0..=u8::MAX {
            let ([method, flags], end) = encode(mask, put, (4096 - put) / 4).unwrap();
            println!("{put} {mask} {method} {flags} {end}");
        }
    }

    assert_eq!(notifier(1, 1024, true, false), None);
    assert_eq!(notifier(0, 0, true, true), None);
    for mode in 0..4 {
        for slot in 0..1024 {
            let handle = 0x1800 + slot;
            let words = notifier(handle, slot, mode & 1 != 0, mode & 2 != 0).unwrap();
            print!("{mode} {slot} {handle}");
            for word in words {
                print!(" {word}");
            }
            println!();
        }
    }
}

#[derive(Default)]
struct Trace {
    scenario: u8,
    limit: u64,
    ticks: u32,
    slot: u32,
    words: Vec<u32>,
    events: Vec<String>,
    fail: Option<usize>,
}

impl Trace {
    fn step(&mut self, name: &str) -> Result<(), usize> {
        let n = self.events.len();
        if self.fail == Some(n) {
            return Err(n);
        }
        self.events.push(name.into());
        Ok(())
    }
}

impl Transport for Trace {
    type Error = usize;
    fn clear_slot(&mut self) -> Result<(), usize> {
        self.step("cpu0")?;
        self.slot = 0;
        Ok(())
    }
    fn publish(&mut self, packet: &[u32], put: u32) -> Result<(), usize> {
        self.words.extend_from_slice(packet);
        assert_eq!(self.words.len() * 4, put as usize);
        self.step("fence")?;
        self.step(&format!("put{put}"))?;
        if put == 24 && self.scenario == 0 {
            self.slot = 0x81;
        }
        Ok(())
    }
    fn read_slot(&mut self) -> Result<u32, usize> {
        self.step("read")?;
        Ok(self.slot)
    }
    fn usec(&mut self) -> Result<u64, usize> {
        self.step("time")?;
        self.ticks += 1;
        Ok(match (self.scenario, self.ticks) {
            (5, _) => 0,
            (3, 2) => 99,
            (_, 1) => 100,
            (_, t) => 98 + self.limit + u64::from(t),
        })
    }
    fn read_get(&mut self) -> Result<u32, usize> {
        self.step("get")?;
        Ok(if self.scenario == 4 || self.scenario == 6 {
            0
        } else {
            24
        })
    }
    fn yield_now(&mut self) -> Result<(), usize> {
        self.step("yield")?;
        self.slot = if matches!((self.scenario, self.ticks), (1, 2) | (4, 3)) {
            0x81
        } else {
            0x80
        };
        Ok(())
    }
}

fn sync() {
    use core::num::NonZeroU32;
    let bound = NonZeroU32::new(8).unwrap();
    let mut invalid = Trace::default();
    assert_eq!(
        core_987d::run(&mut invalid, 0, 0, bound),
        Ok(Completion::InvalidContext)
    );
    assert!(invalid.events.is_empty());
    for profile in [0u32, 1, 7, u32::MAX] {
        let limit = if matches!(profile, 0 | 7) {
            3_000_000
        } else {
            300_000_000
        };
        for scenario in 0..7 {
            let case = || Trace {
                scenario,
                slot: u32::MAX,
                limit,
                ..Trace::default()
            };
            for handle in [1u32, 77, 0xf123_4567] {
                let mut trace = case();
                let result = core_987d::run(&mut trace, handle, profile, bound).unwrap();
                assert_eq!(
                    result,
                    match scenario {
                        0 | 1 | 4 => Completion::Observed,
                        2 => Completion::Lost,
                        3 => Completion::ClockReversed,
                        _ => Completion::Exhausted,
                    }
                );
                for n in 0..trace.events.len() {
                    let mut failure = case();
                    failure.fail = Some(n);
                    assert_eq!(core_987d::run(&mut failure, handle, profile, bound), Err(n));
                    assert_eq!(failure.events, trace.events[..n]);
                }
                if scenario >= 5 {
                    assert_eq!(trace.ticks, 8);
                    assert_eq!(trace.words.len(), 6);
                    continue;
                }
                print!(
                    "{profile} {scenario} {handle} {result:?} {}",
                    trace.events.join(",")
                );
                for word in trace.words {
                    print!(" {word}");
                }
                println!();
            }
        }
    }
}

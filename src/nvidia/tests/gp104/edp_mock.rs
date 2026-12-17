//! Private-memory AUX device, shared by the IRQ test and ROM trace comparison.
use nv_rs_abi::NvStatus;
use std::collections::BTreeMap;

pub(crate) fn shadow() -> Vec<u8> {
    let mut rom = vec![0u8; 59392];
    for (offset, word) in [
        (0, 0x74aa55u32),
        (0x18, 0x01a0),
        (0x1a0, 0x52494350),
        (0x1a4, 0x1be010de),
        (0x36, 0x54dd),
        (0x54dd, 0x08102341),
        (0x54e1, 0xbdcb5580),
        (0x54e5, 0x4cdd4edc),
        (0x54f1, 0x569a),
        (0x5500, 0x02800f76),
        (0x5504, 0x04610020),
        (0x5580, 0x040f0641),
        (0x55a2, 0x10000027),
        (0x569a, 0x04100540),
        (0x569f, 0x00020047),
        (0x4d38, 0x02005211),
        (0xc076, 0x600),
        (0xc081, 0x600),
    ] {
        rom[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    rom[0xe8..0xe8 + 14].copy_from_slice(b"86.04.6D.00.59");
    for i in [0xc07a, 0xc085] {
        rom[i..i + 3].copy_from_slice(&[1, 0xf8, 1]);
    }
    rom[500] = rom.iter().fold(0u8, |a, b| a.wrapping_sub(*b));
    rom
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bank {
    pub words: BTreeMap<u32, u32>,
    pub power: u32,
    pub config: u32,
    pub caps: u32,
    pub reply: u32,
    pub status_samples: u32,
    pub wakes: Vec<u8>,
    pub fault: &'static str,
    pub trace: Vec<(char, u32, u32)>,
    pub busy: u32,
    pub latency: u32,
}
impl Bank {
    pub fn new() -> Self {
        Self {
            power: 1,
            caps: 0x841412,
            config: 0x8414,
            reply: 0x17777,
            ..Self::default()
        }
    }
    pub fn covers(&self, r: u32) -> bool {
        (0xd000..0xe000).contains(&r)
    }
    pub fn read(&mut self, r: u32) -> Result<u32, NvStatus> {
        let mut v = *self.words.get(&r).unwrap_or(&0);
        if r == 0xd9a4 {
            v &= !0x07000000;
            if self.fault != "no_grant" {
                v |= (v & 0x00700000) << 4;
            }
            if self.busy == 0 {
                v &= !0x10000;
            } else {
                self.busy -= 1;
            }
        }
        self.trace.push(('r', r, v));
        Ok(v)
    }
    pub fn write(&mut self, r: u32, v: u32) -> Result<(), NvStatus> {
        self.trace.push(('w', r, v));
        self.words.insert(r, v);
        match r {
            0xd9a4 if v & 0x10000 != 0 => {
                self.busy = self.latency;
                let addr = self.words[&0xd9a0];
                let len = (v & 255) + 1;
                let mut status = 0;
                match (v >> 12) & 15 {
                    9 => {
                        let value = match (addr, len) {
                            (0, 3) => self.caps,
                            (0x100, 3) => self.config,
                            (0x202, 3) => {
                                self.status_samples += 1;
                                if self.fault == "edp_down"
                                    || (self.fault == "edp_late_loss" && self.status_samples == 4)
                                {
                                    0
                                } else {
                                    self.reply
                                }
                            }
                            (0x600, 1) => self.power,
                            _ => panic!("unexpected read {addr:x} {len}"),
                        };
                        self.words.insert(0xd990, value);
                        status = len;
                        if self.fault == "short" {
                            status -= 1;
                        }
                    }
                    8 => {
                        assert_eq!((addr, len), (0x600, 1));
                        let value = self.words[&0xd980];
                        assert_eq!(value & 7, 1);
                        self.wakes.push(value as u8);
                        if self.fault == "write_count" {
                            status = 1;
                        }
                        if self.fault == "invalid_count" {
                            status = 0x21;
                        }
                        if self.fault == "edp_nack" {
                            status = 1 << 16;
                        } else if self.fault != "asleep" {
                            self.power = value;
                        }
                    }
                    _ => panic!("unexpected command"),
                }
                self.words.insert(0xd9a8, status);
            }
            0xd9a8 => {
                self.words.insert(r, 0);
            }
            0xd980 | 0xd984 | 0xd988 | 0xd98c | 0xd9a0 | 0xd9a4 | 0xd9b8 => {}
            _ => panic!("unexpected write {r:x}"),
        }
        Ok(())
    }
}

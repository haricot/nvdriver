//! EVO 0208 instance object, single direct 4 KiB mapping (580.178.04).
//! The caller supplies memory properties from an owned RM object. This
//! module computes bytes only. No access to the display engine or VRAM.

/// _nv005874rm selects _nv037476rm and _nv037473rm. _nv037486rm
/// reserves the first 4 KiB of a 32 KiB instance for 8-byte records.
pub const ENTRIES: usize = 512;

/// _nv037479rm. The overlap in the last fold is an OR.
pub fn first_slot(client: u32, name: u32, channel: u8) -> usize {
    let ch = u32::from(channel);
    let top = (name >> 27) | ((ch & 15) << 5);
    let tail = ((client >> 9) & 31) | ((ch >> 4) & 1);
    ((client ^ name ^ (name >> 9) ^ (name >> 18) ^ top ^ tail) & 511) as usize
}

/// Inputs to _nv037462rm after address translation and memory property
/// lookup. A unit is 16 bytes, not a byte offset or a PCI address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Object {
    pub name: u32,
    pub unit: u32,
    pub kind: u8,
    pub tag: u8,
    pub flag_120: bool,
    pub flag_124: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Record {
    pub first: usize,
    pub entry: [u32; 2],
    pub offset: u32,
    pub words: [u32; 6],
}

impl Object {
    /// _nv037460rm, _nv037482rm, _nv037470rm and _nv037462rm.
    /// Refuse truncation, misalignment and assertions outside the direct
    /// 32-bit domain even where 580 proceeds after a diagnostic.
    pub fn record(self, client: u32, channel: u8, bus: u64) -> Option<Record> {
        if self.name == 0
            || channel >= 32
            || bus == 0
            || bus & 4095 != 0
            || self.unit & 1 != 0
            || !(0x100..=0x7fe).contains(&self.unit)
        {
            return None;
        }
        let base = u32::try_from(bus).ok()?;
        let limit = base.checked_add(4095)?;
        let target = match self.kind {
            1 | 3 => 2 | u32::from(self.flag_124),
            2 => 1,
            _ => return None,
        };
        let access = if self.flag_120 { 4 } else { 8 };
        let flags = (u32::from(self.tag) << 20) | 0x40 | access | target;
        let word = (client & 0x3fff) | ((self.unit / 2) << 14) | (u32::from(channel) << 27);
        Some(Record {
            first: first_slot(client, self.name, channel),
            entry: [self.name, word],
            offset: self.unit * 16,
            words: [flags, base >> 8, limit >> 8, 0, 0, 0],
        })
    }
}

//! Single direct GP104 EVO Core 987d, reference 580.178.04.
//! Pure encoding and offline transport contract. No production transport
//! until a real owner can reserve and isolate both DMA objects.
//! Never reuse a page, infer display stop or grant VRAM from this result.
use nv_rs_core::gpu::display::nvdisp_pushbuf::PushBuf;

pub fn encode(heads: u8, put: usize, available: usize) -> Option<([u32; 2], usize)> {
    // _nv000385kms tests for *more* than two free words. Do not silently
    // use the final pair, or assume a successful MakeRoom or a wrap.
    if !put.is_multiple_of(4) || put > 4096 || available <= 2 || available > (4096 - put) / 4 {
        return None;
    }
    let mut flags = 0;
    for h in 0..4 {
        flags |= u32::from((heads >> h) & 1) << (4 * h + 1);
        flags |= u32::from((heads >> (h + 4)) & 1) << (4 * h + 2);
    }
    let mut data = [0; 2];
    let mut stream = PushBuf::new(&mut data);
    // Only the packet framing is shared with the NvDisplay encoder.
    stream.push_one(0x80, flags).ok()?;
    let end = put + stream.dword_offset() * 4;
    Some((data, end))
}

// _nv000331kms -> _nv000332kms. Use a single allocated Core context
// and no peer channels. Slot numbers are in dwords, never byte offsets.
// Reject out-of-range slots rather than silently aliasing another record.
pub fn notifier(handle: u32, slot: u32, enable: bool, awaken: bool) -> Option<[u32; 6]> {
    if slot > 0x3ff || (enable && handle == 0) {
        return None;
    }
    let mut data = [0; 6];
    let mut pb = PushBuf::new(&mut data);
    pb.push_one(0x88, if enable { handle } else { 0 }).ok()?;
    let control = (slot << 2) | (u32::from(awaken) << 30) | (u32::from(enable) << 31);
    pb.push_one(0x84, control).ok()?;
    pb.push_one(0x80, 0).ok()?;
    Some(data)
}

/// A single idle 4 KiB command page and a distinct, exclusively reserved,
/// CPU-visible notifier page. Slot 0 and subdevice 0 as in _nv002923kms.
/// The model must keep both allocations even on an error after posting.
/// Records are little-endian. Updates from a previous use are excluded.
pub trait Model {
    type Error;
    fn clear_slot(&mut self) -> Result<(), Self::Error>;
    /// Copy the complete packet, fence and only then advance PUT in bytes.
    fn publish(&mut self, packet: &[u32], put: u32) -> Result<(), Self::Error>;
    fn read_slot(&mut self) -> Result<u32, Self::Error>;
    fn usec(&mut self) -> Result<u64, Self::Error>;
    fn read_get(&mut self) -> Result<u32, Self::Error>;
    fn yield_now(&mut self) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// Bit observed and disable packet published. No drain or scanout proof.
    Observed,
    /// Reference driver logged the loss and wrote its own completion bit.
    Lost,
    /// No response within the independent bound. Do not retry.
    Exhausted,
    /// Reference driver followed the expiry path after a clock rollback.
    ClockReversed,
    InvalidContext,
}

/// _nv002923kms -> _nv000386kms, notification enabled, no dependent
/// channels. The waiter is _nv000393kms -> _nv002930kms -> _nv000172kms.
/// Only slot bit 0 matters. The 580 fallback may log and *write* 1 when
/// GET == PUT. Abort before that store and before any cleanup submission.
/// For a still-busy queue bound the number of reads even if time is frozen.
pub fn run<M: Model>(
    model: &mut M,
    handle: u32,
    profile: u32,
    polls: core::num::NonZeroU32,
) -> Result<Completion, M::Error> {
    let Some(packet) = notifier(handle, 0, true, true) else {
        return Ok(Completion::InvalidContext);
    };
    let Some(off) = notifier(0, 0, false, false) else {
        return Ok(Completion::InvalidContext);
    };
    let limit = match profile {
        0 | 7 => 3_000_000,
        _ => 300_000_000,
    };
    model.clear_slot()?;
    model.publish(&packet, 24)?;
    let mut start = None;
    for _ in 0..polls.get() {
        if model.read_slot()? & 1 != 0 {
            // The trailing disable is a separate publication with no UPDATE.
            model.publish(&off[..4], 40)?;
            return Ok(Completion::Observed);
        }
        let now = model.usec()?;
        if let Some(first) = start {
            let Some(elapsed) = now.checked_sub(first) else {
                return Ok(Completion::ClockReversed);
            };
            if elapsed > limit && model.read_get()? == 24 {
                return Ok(Completion::Lost);
            }
        } else if now != 0 {
            start = Some(now);
        }
        model.yield_now()?;
    }
    Ok(Completion::Exhausted)
}

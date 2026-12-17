//! GP104 direct 0208 supervisor, four uncached heads, no secondary
//! request at +1f11 and no method IDs. No interrupt registration here.
//! The caller owns the channel and interrupt source throughout dispatch.
//! 580.178.04 _nv024292rm, _nv023682rm, _nv024937rm and _nv023679rm.
use core::num::NonZeroU32;
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    gpu::{
        gp104_scan_observe::visit_sor1,
        gp10x_secure_transport::residency::display::{Failure, Supervisor},
        registers::RegisterIo,
    },
    mmu::gp10x_reservations::CaptureId,
};

const EVENT: u32 = 0x6100ac;
const CONTROL: u32 = 0x6101d0;
const VGA: u32 = 0x619494;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Profile {
    pub extended: bool,
    pub deferred: bool,
    /// Display +1966 on the empty-mask path, _nv024804rm.
    pub keep_e600: bool,
}

pub(crate) enum Call {
    Lookup,
    Bus(u32),
    PeerBefore,
    Apply,
    PeerAfter,
    PeerEnd,
    Notify(u32),
}

/// The display object supplies OS and HAL operations. None of these may
/// assert event completion. Fail closed on any unimplemented service.
pub(crate) trait Handler {
    /// Validate power, serialization and authority for this direct path.
    /// Request timer includes the _nv059492rm OS policy boundary.
    fn request_timer(&mut self, id: CaptureId) -> Result<(), NvStatus>;
    fn request_relax(&mut self) -> Result<(), NvStatus>;
    /// Handle the configuration services between _nv022703rm and
    /// _nv023736rm. No substitutions for missing HAL state.
    fn configure_core(&mut self, id: CaptureId, classes: &[u16]) -> Result<(), NvStatus>;
    /// Verify the unique pending transition, direct class and OS ownership.
    /// Must exclude other MMIO users and the alternate +1f10 path.
    fn profile(&self, id: CaptureId) -> Result<Profile, NvStatus>;
    fn call(&mut self, call: Call) -> Result<(), NvStatus>;
    /// Queue the same owner's worker without running it under this lock.
    fn submit(&mut self, id: CaptureId) -> Result<(), NvStatus>;
    /// Feed the preallocated owner context, never a kernel-stack image.
    fn sample(&mut self, address: u32, word: u32) -> Result<(), NvStatus>;
    /// Convert that context, check the selected profile and zero head masks.
    fn convert(&mut self) -> Result<(), NvStatus>;
    /// +908 & 0xffff00 == 0. Check OS sleep permission separately.
    fn wait_enabled(&self) -> bool;
    fn start_timer(&mut self) -> Result<(), NvStatus>;
    fn may_sleep(&self) -> bool;
    fn timer_status(&mut self, site: u32) -> Result<u32, NvStatus>;
    fn relax(&mut self) -> Result<(), NvStatus>;
    /// External dispatch fields (+1930..32) and remaining work can only
    /// inhibit release, even after the last callback.
    fn dispatch(&self) -> [bool; 3];
    fn outstanding(&self) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Zero,
    Worker,
    One,
    Two,
    Done,
}

pub(super) struct Dispatcher {
    phase: Phase,
    profile: Option<Profile>,
    saved_field: Option<u32>,
}

impl Dispatcher {
    pub(super) fn saved_clock(&self) -> Result<u32, Failure> {
        self.saved_field.ok_or(Failure::Sequence)
    }

    pub(super) fn new() -> Self {
        Self {
            phase: Phase::Zero,
            profile: None,
            saved_field: None,
        }
    }

    // _nv024895rm calls _nv023820rm, then _nv023613rm with a null
    // output pointer. Only this specific branch is authorized here.
    pub(super) fn begin(
        &mut self,
        id: CaptureId,
        io: &mut impl RegisterIo,
        owner: &mut impl Handler,
        limit: NonZeroU32,
    ) -> Result<(), Failure> {
        if self.saved_field.is_some() || self.phase != Phase::Zero {
            return Err(Failure::Sequence);
        }
        expect(io, 0x610490, 0x48070088)?;
        owner.request_timer(id)?;
        expect(io, 0x6194e8, 0x803)?;
        io.write32(0x6194e8, 0)?;
        // _nv024698rm checks the timer even on the last matching
        // read. It yields before testing bit 1. Treat the diagnostic
        // for inconsistent bit 0 as a refusal on this board.
        let mut complete = false;
        for _ in 0..limit.get() {
            let v = read(io, 0x6194e8)?;
            if owner.timer_status(0xef)? == 0x65 {
                return Err(Failure::Wait(0x65));
            }
            owner.request_relax()?;
            if v & 2 == 0 {
                if v != 0x800 {
                    return Err(Failure::Readback);
                }
                complete = true;
                break;
            }
        }
        if !complete {
            return Err(Failure::Clock(
                nv_rs_core::gpu::timer::delay::Error::SafetyLimit,
            ));
        }

        let mut classes = [0u16; 3];
        let mut count = 0;
        for address in [0x610000, 0x610004, 0x610008] {
            let class = read(io, address)? as u16;
            if class != 0 {
                classes[count] = class;
                count += 1;
            }
        }
        if classes[..count] != [0x280] {
            return Err(Failure::Sequence);
        }
        owner.configure_core(id, &classes[..count])?;
        for h in 0..4 {
            change(io, 0x610038 + 0x800 * h, 0x00ffffff, 0x78, false)?;
        }
        // _nv023736rm saves bits 26:24 at context +49f4 for both
        // _nv013160rm calls. Never substitute the photographed value.
        self.saved_field = Some(read(io, 0xe2f4)? & 0x07000000);
        Ok(())
    }

    pub(super) fn waiting(&self) -> bool {
        matches!(self.phase, Phase::One | Phase::Two | Phase::Done)
    }

    pub(super) fn queued(&self) -> bool {
        self.phase == Phase::Worker
    }

    fn check(&mut self, id: CaptureId, owner: &impl Handler) -> Result<Profile, Failure> {
        if self.saved_field.is_none() {
            return Err(Failure::Sequence);
        }
        let p = owner.profile(id)?;
        if *self.profile.get_or_insert(p) != p {
            return Err(Failure::Foreign);
        }
        Ok(p)
    }

    fn snapshot(&self, owner: &impl Handler, wait_status: u32) -> Supervisor {
        Supervisor {
            wait_status,
            event_two_completed: self.phase == Phase::Done,
            request_pending: matches!(self.phase, Phase::One | Phase::Two),
            transition_active: self.phase != Phase::Done,
            deferred_work: self.queued() || owner.outstanding(),
            dispatch: owner.dispatch(),
        }
    }

    pub(super) fn worker(
        &mut self,
        id: CaptureId,
        io: &mut impl RegisterIo,
        owner: &mut impl Handler,
    ) -> Result<Supervisor, Failure> {
        let p = self.check(id, owner)?;
        if !self.queued() || !p.deferred || owner.dispatch().contains(&true) {
            return Err(Failure::Sequence);
        }
        zero(io, owner, p.extended)?;
        self.phase = Phase::One;
        Ok(self.snapshot(owner, 0))
    }

    pub(super) fn poll(
        &mut self,
        id: CaptureId,
        io: &mut impl RegisterIo,
        owner: &mut impl Handler,
        limit: NonZeroU32,
    ) -> Result<Supervisor, Failure> {
        let p = self.check(id, owner)?;
        // The first delivery is independent of _nv024937rm. A missing
        // request at +192e cannot initiate this transition in the wait loop.
        if self.phase == Phase::Zero {
            if owner.dispatch().contains(&true) {
                return Ok(self.snapshot(owner, 0xffff));
            }
            if !header(io, 1)? {
                return Ok(self.snapshot(owner, 0));
            }
            if p.deferred {
                let submitted = owner.submit(id);
                owner.call(Call::Notify(34))?;
                submitted?;
                self.phase = Phase::Worker;
                return Ok(self.snapshot(owner, 0));
            }
            zero(io, owner, p.extended)?;
            owner.call(Call::Notify(34))?;
            self.phase = Phase::One;
        }
        if self.queued() || self.phase == Phase::Done || !owner.wait_enabled() {
            return Ok(self.snapshot(owner, 0));
        }
        owner.start_timer()?;
        if owner.dispatch().contains(&true) {
            return Ok(self.snapshot(owner, 0xffff));
        }
        // Independent bound even when the timer stops making progress.
        // Expiration preserves the exact next event for a later delivery.
        for _ in 0..limit.get() {
            if !owner.may_sleep() {
                return Ok(self.snapshot(owner, 0x10005));
            }
            let bit = match self.phase {
                Phase::One => 2,
                Phase::Two => 4,
                _ => return Err(Failure::Sequence),
            };
            if header(io, bit)? {
                if bit == 2 {
                    one(io, owner, p, self.saved_field.ok_or(Failure::Sequence)?)?;
                    owner.call(Call::Notify(35))?;
                    self.phase = Phase::Two;
                } else {
                    two(io, owner, p.extended)?;
                    owner.call(Call::Notify(36))?;
                    self.phase = Phase::Done;
                }
            }
            if owner.timer_status(0x13d4)? == 0x65 {
                break;
            }
            owner.relax()?;
            if self.phase == Phase::Done || owner.dispatch().contains(&true) {
                break;
            }
        }
        Ok(self.snapshot(owner, 0))
    }
}

pub(super) fn read(io: &mut impl RegisterIo, reg: u32) -> Result<u32, Failure> {
    let v = io.read32(reg)?;
    if v == u32::MAX || v >> 20 == 0xbad {
        return Err(Failure::Readback);
    }
    Ok(v)
}

pub(super) fn change(
    io: &mut impl RegisterIo,
    reg: u32,
    clear: u32,
    set: u32,
    twice: bool,
) -> Result<(), Failure> {
    let v = read(io, reg)?;
    if twice && read(io, reg)? != v {
        return Err(Failure::Readback);
    }
    io.write32(reg, (v & !clear) | set)?;
    Ok(())
}

pub(super) fn expect(io: &mut impl RegisterIo, reg: u32, value: u32) -> Result<(), Failure> {
    if read(io, reg)? != value {
        return Err(Failure::Readback);
    }
    Ok(())
}

fn header(io: &mut impl RegisterIo, bit: u32) -> Result<bool, Failure> {
    let pending = read(io, EVENT)? & 7;
    if pending == 0 {
        return Ok(false);
    }
    // Lowest bit wins. Refuse an out-of-order or vanished event before
    // acknowledgement, even though _nv024491rm can log and continue.
    if pending.isolate_lowest_one() != bit || read(io, EVENT)? & bit == 0 {
        return Err(Failure::Sequence);
    }
    io.write32(EVENT, bit)?;
    expect(io, CONTROL, 0)?;
    for h in 0..4 {
        expect(io, CONTROL + 4 + 0x800 * h, 0)?;
    }
    if bit == 1 {
        change(io, VGA, 8, 0, true)?;
    }
    expect(io, 0x6194e8, 0x800)?;
    Ok(true)
}

fn ack(io: &mut impl RegisterIo) -> Result<(), Failure> {
    io.write32(CONTROL + 4, 0)?;
    io.write32(CONTROL, 0x80000000)?;
    Ok(())
}

fn head(io: &mut impl RegisterIo, owner: &mut impl Handler, h: u32) -> Result<(), Failure> {
    expect(io, 0x612004, 0x30700f0f)?;
    for reg in [0x616104, 0x616108, 0x61610c] {
        let reg = reg + 0x800 * h;
        owner.sample(reg, read(io, reg)?)?;
    }
    Ok(())
}

// _nv023677rm. Both views are sampled, even for an empty method list.
fn zero(io: &mut impl RegisterIo, owner: &mut impl Handler, extended: bool) -> Result<(), Failure> {
    owner.call(Call::Lookup)?;
    for h in 0..4 {
        owner.call(Call::Bus(0x610798 + 0x800 * h))?;
    }
    owner.call(Call::PeerBefore)?;
    owner.call(Call::Apply)?;
    visit_sor1(|reg| {
        let value = read(io, reg)?;
        // This path has only been reconstructed for SOR1 on head 0.
        // The armed view can still point at that head or have lost bit
        // zero. Neither value certifies quiescence or a successful stop.
        let supported = match reg {
            0x612004 => value == 0x30700f0f,
            0x660220 => matches!(value, 0x900 | 0x901),
            0x640220 => value == 0x901,
            0x660200..=0x660350 | 0x640200..=0x640350 => value == 0,
            _ => true,
        };
        if !supported {
            return Err(Failure::Readback);
        }
        owner.sample(reg, value)?;
        Ok(())
    })?;
    for h in 0..4 {
        head(io, owner, h)?;
        for reg in [0x66052c, 0x660530] {
            expect(io, reg + 0x300 * h, 0)?;
        }
    }
    expect(io, 0x6194e8, 0x800)?;
    owner.call(Call::Lookup)?;
    owner.convert()?;
    for h in 0..4 {
        owner.call(Call::Lookup)?;
        owner.call(Call::Lookup)?;
        let r = 0x62c03c + 0x800 * h;
        owner.sample(r, read(io, r)?)?;
    }
    owner.call(Call::Lookup)?;
    if extended {
        for h in 0..4 {
            let r = 0x62c064 + 0x800 * h;
            if read(io, r)? & 63 != 63 {
                io.write32(r, 63)?;
            }
        }
    }
    ack(io)
}

// _nv023682rm, _nv023770rm and _nv023768rm. Paired reads precede
// paired writes. The last two head passes are interleaved by head.
fn one(
    io: &mut impl RegisterIo,
    owner: &mut impl Handler,
    p: Profile,
    saved_field: u32,
) -> Result<(), Failure> {
    owner.call(Call::Lookup)?;
    owner.call(Call::Lookup)?;
    for _ in 0..5 {
        for h in 0..4 {
            head(io, owner, h)?;
        }
    }
    owner.call(Call::Lookup)?;
    owner.call(Call::Lookup)?;
    for reg in [0xe610, 0xe61c] {
        change(io, reg, 15, 10, false)?;
    }
    owner.call(Call::Lookup)?;
    change(io, 0xe1b8, 0x01800000, 0, false)?;
    restore_clocks(io, saved_field, p.keep_e600)?;
    let a = read(io, 0xe610)?;
    let b = read(io, 0xe61c)?;
    io.write32(0xe610, a | 15)?;
    io.write32(0xe61c, b | 15)?;
    owner.call(Call::Lookup)?;
    for i in 0..3 {
        let base = 0x620000 + 0x800 * i;
        change(io, base + 0x18, 0x8000, 0, false)?;
        let a = read(io, base + 0x28)?;
        let b = read(io, base + 0x34)?;
        io.write32(base + 0x28, a & !15)?;
        io.write32(base + 0x34, b & !15)?;
    }
    owner.call(Call::Lookup)?;
    let word = read(io, 0x616300)?;
    if word & 0x7fff != 0 {
        io.write32(0x616300, word & !0x7fff)?;
    }
    for h in 0..4 {
        head(io, owner, h)?;
        head(io, owner, h)?;
    }
    ack(io)
}

// _nv023679rm, no active method masks. The two bytes move separately.
// The software request can clear before this routine finishes. Only the
// caller, after the final notification and wait checks, may start VT_PRE.
fn two(io: &mut impl RegisterIo, owner: &mut impl Handler, extended: bool) -> Result<(), Failure> {
    for _ in 0..3 {
        owner.call(Call::Lookup)?;
    }
    for h in 0..4 {
        let r = 0x619e08 + 16 * h;
        for mask in [255, 0xff00] {
            let src = read(io, r)?;
            change(io, r + 4, mask, src & mask, false)?;
        }
        for mask in [255, 0xff00] {
            change(io, r, mask, 0, false)?;
        }
    }
    for h in 0..4 {
        // Inspect the destination after clearing the separate source.
        if read(io, 0x619e0c + 16 * h)? & 255 != 0 {
            break;
        }
    }
    for h in 0..4 {
        change(io, 0x619e04 + 16 * h, 1, u32::from(h == 0), true)?;
    }
    expect(io, 0x616308, 0)?;
    change(io, 0x619480, 0, 0x4000, true)?;
    if extended {
        for h in 0..4 {
            let r = 0x62c064 + 0x800 * h;
            owner.sample(r, read(io, r)?)?;
        }
    }
    for h in 0..4 {
        owner.call(Call::Lookup)?;
        owner.call(Call::Bus(0x610798 + 0x800 * h))?;
    }
    owner.call(Call::PeerAfter)?;
    owner.call(Call::PeerEnd)?;
    ack(io)?;
    expect(io, 0x6194e8, 0x800)?;
    change(io, VGA, 0, 8, true)
}

pub(super) fn restore_clocks(
    io: &mut impl RegisterIo,
    saved_field: u32,
    keep: bool,
) -> Result<(), Failure> {
    for reg in [0xe2f0, 0xe2f4] {
        change(io, reg, 0x07000000, saved_field | 0x08000040, false)?;
    }
    change(io, 0xe600, if keep { 0 } else { 0x00e000e0 }, 0, false)?;
    Ok(())
}

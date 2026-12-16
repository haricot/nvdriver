//! Read-before-write operands in one synthetic Core lifecycle. No I/O.
//! This is not a recipe for a physical modeset. The Core parameter,
//! context and output flags come from the offline fixture.
pub const REGS: [usize; 4] = [0x640000, 0xe2f0, 0xe2f4, 0xe600];

pub fn model([channel, a, b, head]: [u32; 4]) -> [u32; 4] {
    [
        // _nv022648rm, synthetic parameter 0x18.
        (channel & !0xffc) | 0x18,
        // _nv013160rm, enable=0, ctx+49f4=0, DISP+1984=0.
        (a & !0x0700_0000) | 0x0800_0040,
        (b & !0x0700_0000) | 0x0800_0040,
        // _nv024804rm -> _nv023468rm with DISP+1966=0.
        head & !0x00e0_00e0,
    ]
}

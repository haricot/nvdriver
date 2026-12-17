"""Emit the four AUX transactions of the private GX501VIK VBE wake script.

Same private RAM and synthetic responses as emulate_vesa. Feed stdout
to the Rust test via NV_RS_GP104_EDP_ORACLE. No device or ROM bytes in
the output. PTIMER is simulated and tested separately by the Rust cases.
"""
import argparse
from pathlib import Path
from emulate_vesa import Sink, execute, load


def trace(rom, delayed, power):
    sink = Sink("late" if delayed else None)
    sink.dpcd[0x600] = power
    events = []
    releases = 0

    def observe(op, reg, value):
        nonlocal releases
        if releases == 4 or not (reg == 0xd654 or 0xd980 <= reg <= 0xd9b8):
            return
        if not events and reg != 0xd9a4:
            return
        events.append((op, reg, value))
        if reg == 0xd9b8 and op == "w" and not value:
            releases += 1

    result = execute(rom, 0x4f02, 0x14d, control=0x800, transition=4,
                     sink=sink, observe=observe)
    target = power & 0xf8 | 1
    assert result[-1] and releases == 4
    assert sink.transactions[:4] == [(op, 0x600, bytes([val])) for op, val in
                                     [(9, power), (8, target), (9, target), (8, target)]]
    assert len(events) == 84 + 4*delayed
    print(f"CASE {power} {delayed}")
    for op, reg, value in events:
        print(f"{op} {reg:04x} {value:08x}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rom", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    image = load(args.rom, args.sha256)
    for initial in (2, 0xa5):
        for delay in (0, 2):
            trace(image, delay, initial)

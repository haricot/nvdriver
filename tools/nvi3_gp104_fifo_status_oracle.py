#!/usr/bin/env python3
"""Exercise both GP104 FIFO engine outputs and PBDMA bit 15 in 580.178.04.

No hardware. Reuse the GP104 binders and a synthetic single-engine table.
The two engine outputs are separate and neither certifies global idle.
"""
import argparse
import hashlib
from pathlib import Path

from _gpu_pmu_oracle_check import require, write_or_check_text
from nvi3_gp104_fifo_stop_oracle import DESCRIPTOR, construct, f


def vectors():
    target = f.OBJ + f.OBJ_SIZE - 64
    for lane, tag, runlist in ((0, 0, 0), (1, 2, 3), (3, 5, 7), (15, 15, 15)):
        case = construct(runlist, tag, lane)
        for group in range(8):
            for high in (0, 1):
                for busy in (0, 1):
                    engine = (high << 31) | (group << 13) | 0x512
                    dma = (busy << 15) | (high << 31) | 0x51
                    case["reads"] = {0x3080 + 4*lane: [dma], 0x2640 + 8*tag: [engine]}
                    f.cpu.mem_write(target, bytes([0xaa]) * 3)
                    f.state["events"].clear()
                    rc = f.call("_nv027871rm", f.GPU, f.OFIFO, DESCRIPTOR,
                                target, target + 1, 0, stack=(0,)) & 0xffffffff
                    pair = [f"r:{0x3080+4*lane:x}:{dma:x}", f"r:{0x2640+8*tag:x}:{engine:x}"]
                    require(not rc and f.state["events"] == pair, (rc, f.state["events"]))
                    f.call("_nv027923rm", f.GPU, f.OFIFO, lane, target + 2, 0, 0, stack=(0,))
                    require(f.state["events"] == pair + pair[:1], f.state["events"])
                    results = list(f.cpu.mem_read(target, 3))
                    require(results == [high, group >> 2, busy], results)
                    yield " ".join(f"{word:x}" for word in (tag, lane, engine, dma, *results))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rows = list(vectors())
    require(len(rows) == 128)
    data = "\n".join(rows) + "\n"
    write_or_check_text(args.out, data, check=args.check)
    print("GP104_STATUS", len(rows), hashlib.sha256(data.encode()).hexdigest())

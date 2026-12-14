#!/usr/bin/env python3
"""Offline GP104 _nv027771rm over one synthetic, owned GR runlist.

Reuse the 580.178.04 ELF, x86 hooks, modeled register/timeout services and
allocation callbacks. Do not construct the V100 or reuse its device table,
addresses or reads. No channel has been submitted. No hardware I/O.
"""
import argparse
import hashlib
from pathlib import Path
import struct

from _gpu_pmu_oracle_check import require, write_or_check_text

# The underlying Unicorn harness uses assertions for bounds and timeouts.
require(__debug__, "run without -O")
import check_gpu_fifo_load_binary as f  # noqa: E402

DESCRIPTOR = 0xd334df00  # KernelFifo+1f0, _nv040411rm
BUFFERS = (0x1fd200000, 0x1fd100000)
TIMEOUT = 500000


def construct(runlist, tag, dma):
    f.cpu.mem_write(f.OBJ, bytes(f.OBJ_SIZE))
    for section, contents in f.PRISTINE.items():
        f.cpu.mem_write(f.BASES[section], contents)
    f.cpu.mem_write(f.CHIP + 16, struct.pack("<H", 0x1f))
    f.cpu.mem_write(f.RM + 16, struct.pack("<H", 2))
    for binder, target in f.BINDERS:
        f.call(binder, target, f.CHIP, f.RM)
    for slot, function in (
            (0x1b8, "040255"), (0x1f0, "040411"), (0x1f8, "040406")):
        require(f.q(f.KFIFO + slot) == f.by_name["_nv" + function + "rm"], hex(slot))
    for slot, function in (
            (0x160, "027753"), (0x1e0, "028344"), (0x1e8, "028063"), (0x2d8, "028277"),
            (0x3b0, "028192"), (0x3b8, "028203"), (0x3e8, "027923"), (0x3f0, "028082"),
            (0x3f8, "028084"), (0x400, "027859")):
        require(f.q(f.OFIFO + slot) == f.by_name["_nv" + function + "rm"], hex(slot))
    f.wq(f.GPU + 0x80, f.CHIP)
    f.wq(f.GPU + 0x88, f.RM)
    for binder in f.GPU_BINDERS:
        f.call(binder, f.GPU)
    for offset, target in ((0x22d0, f.KFIFO), (0x22d8, f.OFIFO), (0x1e88, f.BIF),
                           (0x1e90, f.KBIF), (0x1f78, f.OBUS), (0x1f60, f.TMR),
                           (0x2110, f.INTR), (0x1f50, f.GPU + 0xf000),
                           (0x1ea0, f.MC), (0x1fc0, f.MIG)):
        f.wq(f.GPU + offset, target)
    for slot in (0x1a0, 0x1a8, 0x1f8, 0x200):
        f.wq(f.TMR + slot, f.TIMER_OTHER)
    f.wb(f.GPU + 0x915, 1)
    f.wb(f.GPU + 0x911, 1)
    f.wd(f.GPU + 0x1e0c, TIMEOUT)
    # A cached table with a synthetic GR row and the software terminator.
    f.wd(f.KFIFO + 0x340, 2)
    f.wd(f.KFIFO + 0x33c, 1)
    f.wd(f.KFIFO + 0x338, runlist + 1)
    f.wd(f.KFIFO + 0x2f0, dma + 1)
    f.wq(f.KFIFO + 0x348, f.TABLE)
    for index, value in ((0, DESCRIPTOR), (1, tag), (3, runlist), (12, 1),
                         (16, dma), (20, 1), (25, 0x95a6f500)):
        f.wd(f.TABLE + 4 * index, value)
    case = f.default_case()
    case.update(reads={0x2008: [4096], 0x200: [0x100]}, buffers=list(BUFFERS))
    f.state.update(heap=f.HEAP, events=[], continuations=[], case=case, requests=[],
                   keys=[], phase="init", records={}, checks=0)
    for fun, args in (("_nv040227rm", (f.GPU, f.KFIFO)), ("_nv027761rm", (f.GPU, f.OFIFO)),
                      ("_nv006686rm", (f.OFIFO + 0x7e0, 0, 0)), ("_nv028169rm", (f.GPU, f.OFIFO))):
        require(f.call(fun, *args) & 0xffffffff == 0, fun)
    require(f.state["events"] == ["r:2008:1000"] and not f.state["continuations"], f.state["events"])
    require(f.state["requests"] == [(65536, 4096, 2, 0x86)] * 2, f.state["requests"])
    require(f.d(f.OFIFO + 0x810) == TIMEOUT, "unexpected constructor timeout")
    f.state["phase"] = "load"
    f.state["events"].clear()
    return case


def scenarios(bit):
    for engine in (0, 1, 0x8000, 0x7fffffff, 0x80000000, 0x80008000):
        for force in (0, 1):
            yield engine, force, 0, [0], [], False
    yield 0, 0, 0x80008000, [bit, 0], [0], False
    yield 0, 0, 0, [bit, bit, 0], [0x1f, 0], False
    yield 0, 0, 0, [bit], [0x65], False
    yield 0x80000000, 1, 0, [bit], [0x65], False
    yield 0, 0, 0, [bit ^ 0xffff], [], False
    yield 0, 0, 0, [0], [], True


def listed(words):
    return "/".join(f"{word:x}" for word in words) or "-"


def vectors():
    for runlist, tag, dma in ((0, 0, 0), (3, 2, 1), (7, 5, 3)):
        for engine, force, pbdma, reads, timers, missing in scenarios(1 << runlist):
            case = construct(runlist, tag, dma)
            case.update(reads={0x3080 + 4*dma: [pbdma], 0x2640 + 8*tag: [engine],
                               0x2630: [0x5a00], 0x2638: list(reads)}, check=list(timers))
            if missing:
                manager = f.q(f.OFIFO + 0x7e0)
                f.wq(manager + 0x58, f.q(manager + 0x58) & ~(1 << runlist))
            status = f.call("_nv027771rm", f.GPU, f.OFIFO, DESCRIPTOR, force) & 0xffffffff
            require(not f.state["continuations"] and not case["check"], "incomplete fixture")
            events = f.state["events"]
            if engine >> 31 and not force:
                require(status == 0x3f and len(events) == 2, events)
            elif not missing:
                require(f.owner_states() == {runlist: (0, 0, 0, 0, 1, 0)}, f.owner_states())
            args = (runlist, tag, dma, engine, force, pbdma, int(missing), status)
            yield "|".join((" ".join(f"{v:x}" for v in args), listed(reads),
                            listed(timers), " ".join(events)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--check", action="store_true")
    options = parser.parse_args()
    rows = list(vectors())
    result = "".join(row + "\n" for row in rows)
    write_or_check_text(options.out, result, check=options.check)
    print("GP104 FIFO", len(rows), "cases", hashlib.sha256(result.encode()).hexdigest())

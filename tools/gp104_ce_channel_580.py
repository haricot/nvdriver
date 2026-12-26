#!/usr/bin/env python3
"""GP104 private CE channel, 580.178.04 original instructions under Unicorn.

Reuse the ELF loader, diagnostic stubs, allocator and MMIO recording hooks.
The channel policy is a synthetic input. No client, device or live driver.
"""
from pathlib import Path
import re
import struct

if not __debug__:
    raise SystemExit("Assertions required")
import check_gpu_fifo_load_binary as f  # noqa: E402


def construct():
    # Use the same nine-engine table as the in-memory PCI test. Do not
    # initialise the V100 model in check_gpu_fifo_load_binary.main().
    fixture = Path(__file__).resolve().parents[1] / "src/nvidia/tests/gp104/fifo_fixture.rs"
    engines = re.findall(r"\((\d+), (\d+), (\d+)\)", fixture.read_text())
    assert len(engines) == 9
    f.DEVICE_INFO.clear()
    f.DEVICE_INFO[0x2004] = 4
    for i in range(64):
        f.DEVICE_INFO[0x22700 + 4*i] = 0
    for i, mask in enumerate((1, 1, 0x26, 0x58)):
        f.DEVICE_INFO[0x2390 + 4*i] = mask
    for i, fields in enumerate(engines):
        tag, kind, instance = map(int, fields)
        bit = (12, 15, 18, 14, 19, 21, 22, 6, 7)[tag]
        rl = tag if tag < 7 else 0
        record = (0x8000003e | tag << 26 | rl << 21 | bit << 9,
                  0x80000003 | kind << 2,
                  5 | instance << 26 | (0x84010 if tag == 1 else 0))
        for j, word in enumerate(record):
            f.DEVICE_INFO[0x22700 + 12*i + 4*j] = word
    f.cpu.mem_write(f.CHIP + 0x10, struct.pack("<H", 0x1f))
    f.cpu.mem_write(f.RM + 0x10, struct.pack("<H", 2))
    f.state.update(heap=f.HEAP, events=[], continuations=[], case=f.default_case(),
                   requests=[], keys=[], phase="table", records={})
    for binder, target in f.BINDERS:
        f.call(binder, target, f.CHIP, f.RM)
    f.wq(f.GPU + 0x80, f.CHIP)
    f.wq(f.GPU + 0x88, f.RM)
    for binder in f.GPU_BINDERS:
        f.call(binder, f.GPU)
    for off, obj in ((0x22d0, f.KFIFO), (0x22d8, f.OFIFO), (0x1e88, f.BIF),
                     (0x1e90, f.KBIF), (0x1f78, f.OBUS), (0x1f60, f.TMR),
                     (0x2110, f.INTR), (0x1f50, f.GPU + 0xf000),
                     (0x1ea0, f.MC), (0x1fc0, f.MIG)):
        f.wq(f.GPU + off, obj)
    f.wb(f.GPU + 0x915, 1)
    assert f.call(f.q(f.KFIFO + 0x1a8), f.GPU, f.KFIFO) & 0xffffffff == 0
    assert (f.d(f.KFIFO + 0x33c), f.d(f.KFIFO + 0x338)) == (9, 7)
    f.state["phase"] = "init"
    f.state["case"]["reads"][0x2008] = [4096]
    assert f.call("_nv040227rm", f.GPU, f.KFIFO) & 0xffffffff == 0
    assert f.call(f.q(f.KFIFO + 0x1f8), f.KFIFO) == 8
    for obj, offset, name in ((f.KFIFO, 0x2d0, "040207"), (f.KFIFO, 0x2c8, "040204"),
                              (f.OFIFO, 0x360, "027684"), (f.OFIFO, 0x368, "027719"),
                              (f.OFIFO, 0x390, "027717"), (f.OFIFO, 0x3b8, "028203"),
                              (f.OFIFO, 0x5e8, "028206")):
        assert f.q(obj + offset) == f.by_name[f"_nv{name}rm"]


def check_enable_dispatch():
    # CHID 0, already bound. The 0x1c predicate selects another HAL
    # call. It does not by itself determine the enable result.
    channel, hw = f.allocate(0x900), f.allocate(0x700)
    f.wq(channel + 0x470, hw)
    f.wq(channel + 0x398, f.allocate(0x700))
    f.wd(hw + 0x274, 0)
    f.wd(f.GPU + 0xcb0, 0)
    predicate = f.q(f.OFIFO + 0x390)
    on_match = f.q(f.OFIFO + 0x588)
    assert on_match == f.by_name["_nv027821rm"]
    # ENDBR64, XOR EAX,EAX, RET. Observe execution without stubbing the return.
    assert bytes(f.cpu.mem_read(on_match, 7)) == bytes.fromhex("f30f1efa31c0c3")
    trace = []

    def observe(cpu, pc, size, data):
        if pc == predicate:
            assert (cpu.reg_read(f.UC_X86_REG_RCX), cpu.reg_read(f.UC_X86_REG_R8)) == (0x1c, 0)
        trace.append(pc)

    matched = [on_match, on_match + 4, on_match + 6]
    hooks = [f.cpu.hook_add(f.UC_HOOK_CODE, observe, begin=pc, end=pc) for pc in [predicate, *matched]]
    events = f.state["events"]
    hits = 0
    for state in range(16):
        for bits in range(8):
            # Sweep bits 28, 27:24 and 1:0. Only the post-enable sample
            # 0x11000001 was captured on this GP104. All reads are simulated.
            raw = state << 24 | (bits >> 2) << 28 | (bits & 3)
            before = raw & ~1
            f.wd(channel + 0x378, 1)
            f.wd(channel + 0x3d8, 0)
            f.state["case"]["reads"][0x800004] = [before, raw]
            events.clear()
            trace.clear()
            assert f.call("_nv027689rm", f.GPU, f.OFIFO, channel) & 0xff == 1
            assert events == [f"r:800004:{before:x}", f"w:800004:{before | 0x400:x}", f"r:800004:{raw:x}"]
            dispatch = state in (1, 2, 3, 4, 8, 10, 11, 12, 13, 14)
            assert trace == [predicate] + (matched if dispatch else []), (hex(raw), trace)
            hits += dispatch
            assert f.d(channel + 0x378) == 3
            events.clear()
            f.state["case"]["reads"][0x800004] = [raw]
            assert f.call("_nv027688rm", f.GPU, f.OFIFO, channel) & 0xff == 1
            assert events == [f"r:800004:{raw:x}", f"w:800004:{raw | 0x800:x}"]
            assert f.d(channel + 0x378) == 1
            if raw == 0x11000001:
                print("PASS GP104 CHID=0 CCSR=11000001 enable=1 disable=1 dispatch=390,588")
    for hook in hooks:
        f.cpu.hook_del(hook)
    assert hits == 80
    print("PASS GP104 synthetic CCSR readbacks=128 dispatch+588=80")


def check_retirement_dispatch():
    # Independent leaf calls on a disabled, still bound CHID 0. Only the
    # post-preempt word was observed on Max-Q. Its persistence through the
    # snapshot is simulated, with no assumption about post-unbind readback.
    channel, hw = f.allocate(0x900), f.allocate(0x700)
    f.wq(channel + 0x470, hw)
    f.wd(hw + 0x274, 0)
    f.wd(f.GPU + 0xcb0, 0)
    f.wd(channel + 0x378, 1)
    args = f.GPU, f.OFIFO, channel
    events = f.state["events"]
    # _nv027673rm checks all bits for each mask. _nv028129rm checks any
    # bit of 7 for a diagnostic, which includes BUSY even with ENABLE clear.
    masks = ((8, 1), (0x20, 1), (7, 0))
    for raw, expected in ((0x02000000, (1, 0, 0)), (2, (0, 1, 0)), (0x11000000, (0, 0, 1))):
        events.clear()
        f.state["case"]["reads"][0x800004] = [raw]
        assert tuple(f.call(f.q(f.OFIFO + 0x390), *args, *m) & 0xff for m in masks) == expected
        assert events == [f"r:800004:{raw:x}"] * 3
    # _nv028267rm ops 2 and 1 use separate registers and software fields.
    events.clear()
    f.state["case"]["reads"][0x800004] = [0x11000000]
    assert f.call(f.q(f.OFIFO + 0x5e8), *args) == 0
    assert events == ["r:800004:11000000"]
    assert f.d(channel + 0x3c8) == 0x11000000 and f.d(channel + 0x378) == 1
    assert f.call(f.q(f.OFIFO + 0x368), *args) == 0
    assert events == ["r:800004:11000000", "w:800000:0"]
    assert f.d(channel + 0x3c8) == 0x11000000 and f.d(channel + 0x378) == 0
    print("PASS GP104 simulated CCSR=11000000 masks=0,0,1 snapshot=11000000 INST=0 bound=0")


def check():
    construct()
    # Model the final bus flush only. Execute the full RAMFC constructor
    # and its GP104 slot dispatch. No software timeslice manager installed.
    bus = f.allocate(0x600)
    f.wq(f.GPU + 0x1f80, bus)
    f.wq(bus + 0x4a8, f.TIMER_OTHER)
    channel = f.allocate(0x900)
    hw = f.allocate(0x700)
    f.wq(channel + 0x470, hw)
    f.wb(channel + 0x3f8, 1)
    f.wd(channel + 0x160, 1)
    f.wd(f.OFIFO + 0x818, 0)
    for chid, rl in ((3, 5), (4095, 6)):
        f.wd(hw + 0x274, chid)
        inst = f.allocate(0x1000, 0x55)
        f.state["events"].clear()
        rc = f.call("_nv028300rm", f.GPU, f.OFIFO, channel, inst, 1 << 32, 512)
        assert not rc & 0xffffffff and not f.state["events"]
        words = [(off, f.d(inst + off)) for off in range(0, 512, 4) if f.d(inst + off)]
        assert words == [(0x10, 0xface), (0x30, 0x7ffff902), (0x4c, 0x90001),
                         (0x84, 0x20400000), (0x94, 0x30000001), (0x9c, 0x100),
                         (0xe4, 0x20), (0xe8, chid), (0xf8, 0x10003080)], words
        assert bytes(f.cpu.mem_read(inst + 512, 0xe00)) == b"\x55" * 0xe00
        reg = 0x800004 + 8*chid
        for offset, bit in ((0x2d0, 0x400), (0x2c8, 0x800)):
            f.state["events"].clear()
            f.state["case"]["reads"][reg] = [rl << 16]
            f.call(f.q(f.KFIFO + offset), f.GPU, f.KFIFO, hw)
            assert f.state["events"] == [f"r:{reg:x}:{rl << 16:x}", f"w:{reg:x}:{rl << 16 | bit:x}"]
        for count in (2, 0):
            f.state["events"].clear()
            rc = f.call(f.q(f.OFIFO + 0x3b8), f.GPU, f.OFIFO,
                        0x1fe234, 0, rl, count, stack=(0, 0, 0))
            assert not rc & 0xffffffff
            assert f.state["events"] == ["w:2270:1fe234", f"w:2274:{rl << 20 | count:x}"]
        print(f"PASS GP104 CHID={chid} RL={rl} RAMFC=512 CCSR=enable,disable entries=2,0")
    check_enable_dispatch()
    check_retirement_dispatch()


if __name__ == "__main__":
    check()

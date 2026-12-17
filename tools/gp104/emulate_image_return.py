"""GP104 0208, CPU-only 580.178.04 VGA context save and restore.

Exercise the actual group-8 methods against a synthetic register bank.
Separately execute their callers with stubbed subservices to distinguish
a successful return from a request to restore that group. No device I/O.
"""

import itertools
import sys

from emulate_vga import Legacy, construct, f, require


MODE = 0x6194e8
WORDS = [*range(0x619400, 0x61944c, 4), *range(0x619450, 0x61945c, 4),
         *range(0x619460, 0x61946c, 4), *range(0x619470, 0x619480, 4),
         0x6194a0, 0x6194a8, MODE, 0x6194ec, 0x619500]


def group(d):
    def write(device, address, value, *_):
        require(device == d.interface, "unexpected MMIO object")
        d.io.append(("w", address, value))
        return 0

    f.wq(d.obj + 0x7040, f.STOP + 0x420)
    d.hook(f.STOP + 0x420, write)
    for mode, mask in itertools.product((0x803, 0x800, 0, 0x801), (0, 8)):
        f.cpu.mem_write(d.out, bytes(512))
        d.io.clear()
        d.reads = list(range(len(WORDS)))
        d.reads[31] = mode
        expected = list(zip(WORDS, d.reads))
        f.call(f.q(d.vga + 0xe8), f.GPU, d.vga, 8, d.out)
        require(not d.reads and d.io == [("r", a, v) for a, v in expected]
                and f.d(d.out + 0xf0) == mode, "group-8 save")
        d.io.clear()
        f.call(f.q(d.vga + 0xf0), f.GPU, d.vga, mask, d.out)
        require(d.io == [("w", a, v) for a, v in expected if mask], "group-8 restore")


def callers(d):
    # _nv029329rm supplies the per-display storage. Reserve the tail of
    # the fixture, independent of the VGA object and register interface.
    store = d.obj + 0xb000
    system = d.obj + 0xc000
    f.cpu.mem_write(store, bytes(0x5000))
    f.wq(f.by_name["_nv029075rm"], system)
    f.wq(system + 0x1e0, system + 0x400)
    calls = []

    def lookup(_, index, *_rest):
        require(index == 15, "unexpected object")
        return store

    def service(ptr, name):
        def run(gpu, owner, mask, data, *_):
            require(gpu == f.GPU and owner == ptr, "foreign owner")
            if name in ("save", "restore"):
                require(data == store + 0x47f0, "foreign context")
                calls.append((name, mask))
            else:
                calls.append(name)
            return 0
        return run

    d.hook(f.by_name["_nv029329rm"], lookup)
    address = f.STOP + 0x500
    for ptr, slots in (
        (d.vga, {0xe8: "save", 0xf0: "restore", 0xb0: "screen", 0xc0: "work",
                 0xb8: "restore-screen", 0xd0: "restore-work"}),
        (d.obj, {0x1380: "pre-save", 0x1388: "pre-return", 0x200: "enable",
                 0x428: "save-display", 0x430: "restore-display"}),
    ):
        for slot, name in slots.items():
            f.wq(ptr + slot, address)
            d.hook(address, service(ptr, name))
            address += 0x40
    f.cpu.ctl_flush_tb()
    result = f.call(f.q(d.obj + 0x418), f.GPU, d.obj) & 0xffffffff
    require(not result and calls == ["pre-save", ("save", 3), "screen", "work",
                                    "save-display", ("save", 0x17c)], "save order")

    for bit in range(32):
        d.io.clear()
        d.reads = [1 << bit]
        value = f.call("_nv060364rm", f.GPU, d.vga, 0, 0x28) & 255
        require(d.io == [("r", 0x619480, 1 << bit)] and value == int(bit == 8),
                "selector 0x28")

    restored = skipped = 0
    for word, blocked, state, bases in itertools.product(
            (0, 0x100, 0x4000, 0x4100), (0, 1), (0, 1, 2, 4), (0, 1)):
        d.io.clear()
        d.reads = [word]
        calls.clear()
        f.wb(f.GPU + 0x929, blocked)
        f.wd(f.GPU + 0x69e4, state)
        f.wb(f.GPU + 0x98e, bases)
        rc = f.call(f.q(d.obj + 0x420), f.GPU, d.obj) & 0xffffffff
        expected = ["pre-return", "enable", ("save", 0x80)]
        if (not word & 0x100 and not blocked) or state == 1:
            expected.extend([("restore", 3), "restore-screen", "restore-work",
                             "restore-display", ("restore", 0x17c)])
            restored += 1
        else:
            if bases:
                expected.extend(["restore-screen", "restore-work"])
            skipped += 1
        require(not rc and calls == expected and d.io == [("r", 0x619480, word)],
                "return order or status")
    require((restored, skipped) == (28, 36), "return matrix")
    print("GP104_IMAGE_580=PASS GROUP8_WORDS=34 SELECTOR=32/32 "
          "RETURNS=64 REQUEST_GROUP8=28 SKIP_GROUP8=36 PHYSICAL_OUTPUT=UNTESTED")


if __name__ == "__main__":
    require(len(sys.argv) == 1, "synthetic inputs only")
    construct(0, 0, 0)
    with Legacy(f) as display:
        display.bind_208()
        for obj, slot, name in ((display.obj, 0x418, "024605"), (display.obj, 0x420, "024529"),
                                (display.vga, 0xf0, "060402")):
            require(f.q(obj + slot) == f.by_name["_nv" + name + "rm"], "unexpected HAL")
        group(display)
        callers(display)

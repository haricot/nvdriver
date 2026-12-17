"""GP104 580.178.04 video instance, PRAMIN transfers and notification.

Three independent CPU address spaces. The fixture bridges descriptor
and slot bytes to the physical-copy leaves. This does not establish how
RM selects a mapping, visibility to a GPU or a physical screen return.
"""
import argparse
import itertools
import os
from pathlib import Path
import struct

from emulate_core_chain import ROOT, cycle, prepare, replay, resolves
from emulate_core_instance import Legacy, bind, construct, f, require, scenario
from emulate_core_reservation import compare, layout, o


class Aperture:
    def __init__(self):
        self.target = 0
        self.window = 0
        self.image = bytearray(32768)
        self.events = []
        for name, hook in (("053907", self.read), ("053912", self.write),
                           ("043705", lambda _: 2), ("043721", lambda _: self.target)):
            o.install(o.by_name["_nv" + name + "rm"], hook, replace=True)
        o.cpu.ctl_flush_tb()

    def index(self, at):
        require(0x700000 <= at < 0x800000 and at % 4 == 0, "PRAMIN address")
        pos = ((self.window & 0xffffff) << 16) + at - 0x700000 - self.base
        require(0 <= pos <= len(self.image)-4, "foreign range")
        return pos

    def read(self, args):
        at = args[3] & 0xffffffff
        value = (self.window if at == 0x1700 else
                 struct.unpack_from("<I", self.image, self.index(at))[0])
        self.events.append((0, at, value))
        return value

    def write(self, args):
        at, value = args[3] & 0xffffffff, args[4] & 0xffffffff
        self.events.append((1, at, value))
        if at == 0x1700:
            self.window = value
        else:
            struct.pack_into("<I", self.image, self.index(at), value)
        return 0

    def start(self, base, window):
        o.reset(dict(registers={}, registry={}, sizes={}))
        o.wb(o.GPU + 0x915, 1)
        for offset, tail in ((0x3e0, "039556"), (0x3e8, "039394"), (0x4a8, "039391")):
            require(o.q(o.BUS + offset) == o.by_name["_nv"+tail+"rm"], "GP104 KernelBus")
        self.base = base
        self.window = window
        self.events.clear()
        self.image[:] = bytes(len(self.image))
        self.buffer = o.allocate(24)
        self.desc = o.allocate(0x1000)

    def transfer(self, off, data):
        require(len(data) in (8, 24), "EVO payload")
        self.target = self.base + off
        initial = self.window
        o.cpu.mem_write(self.buffer, data)
        require(o.call("_nv039507rm", o.GPU, o.BUS, self.desc, 0,
                       self.buffer, len(data)) == 0 and self.window == initial, "video copy")
        o.cpu.mem_write(self.buffer, bytes([0xcd])*len(data))
        require(o.call("_nv039508rm", o.GPU, o.BUS, self.buffer, self.desc,
                       0, len(data)) == 0 and self.window == initial, "video readback")
        require(o.cpu.mem_read(self.buffer, len(data)) == data, "payload lost")
        require(not any(e.startswith("A:") for e in o.state["events"]), "RM diagnostic")


def rows():
    kms = Path(os.environ["NV_RS_580_BINARY"]).parents[1] / "nvidia-modeset/nv-modeset-kernel.o_binary"
    machine, entries = prepare(kms)
    o.TEMPLATE = o.build_template(0x1f, 0x134000a1, 0x134a1000)
    o.install(o.SERVICE+0x810, lambda _: 4)
    o.install(o.SERVICE+0x850, lambda _: 1)
    # Construct every layout before replacing any memory service.
    regions = [(war, layout(0x400000, guard, war, 0, 0)[3])
               for war, guard in itertools.product((0, 1), (0x100000, 0x200000))]
    window = Aperture()
    construct(0, 0, 0)
    with Legacy(f) as display:
        actual = bind(display)
        heap = f.state["heap"]
        for (war, region), name, reply in itertools.product(
                regions, (0x210, 0x6104, 0xff000001), (0x45678000, 0xfffff000)):
            f.state["heap"] = heap
            f.state["case"]["registry"] = {"RMBug1848110War": war}
            initial = 0xa0000012 if war else 0x12
            base = sum(region)
            window.start(base, initial)
            resolved = []

            def exercise(table, reg):
                require(reg == (base >> 8) | 9, "video instance")

                def active(image, slot):
                    window.transfer(0x1020, image[0x1020:0x1038])
                    window.transfer(8*slot, image[8*slot:8*slot+8])

                    def answer(packet):
                        require(resolves(packet, window.image, slot, reply), "video binding")
                        resolved.append((packet, slot))
                    cycle(machine, entries, name, resolve=answer)

                pos, rc, seq, before, after, stale = replay(
                    table, ROOT, name+1, 0, 0x102, reply, 1, 0, 0, 0, 0, "none", active=active)
                require((rc, seq, stale, len(resolved)) == (0, "MUPC", False, 1), "EVO cycle")
                require(window.image == before and resolved[0][1] == pos, "bound image")
                window.transfer(8*pos, after[8*pos:8*pos+8])
                require(window.image == after and not resolves(resolved[0][0], after, pos, reply),
                        "name still usable")

            scenario(display, actual, 0, 0, region=region, exercise=exercise)
            yield " ".join(f"{n:x}" for n in (base, initial, name+1, reply,
                             *itertools.chain.from_iterable(window.events)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    require(__debug__, "run without -O")
    samples = "".join(row + "\n" for row in rows())
    if args.emit:
        print(samples, end="")
    else:
        compare(samples, Path(__file__).resolve().with_suffix(".rs"))

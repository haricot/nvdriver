"""Replay GP104 region insertions against 580.178.04, entirely offline.

Run from the repository root with NV_RS_580_BINARY and Unicorn. All
reservations and LTC values are synthetic. SD-33 keeps an exclusively
held region even when the general allocator has no remaining free entry.
"""
import itertools
import struct

from emulate_workspace import TOP, initial_regions, initial_sample, o
from replay_engine_cache import require, rust_check


def cases():
    # Include the 8 MiB control window, the 13 MiB transfer, nearby
    # sizes, a shifted ceiling and a remaining 64 KiB free region.
    sizes = (0x800000, 0x810000, 0xcf0000, 0xd00000, 0xd10000)
    for ltc, size, offset, extra in itertools.product((4, 8), sizes, (0, 65536), (0, 65536)):
        end = 0x1fef00000 - offset
        start = end - size
        yield ltc, ((0, start - extra - 1), (end, TOP - 1), (start, end - 1))


def insert(pointer, base, limit):
    row = bytearray(o.cpu.mem_read(o.MEMMGR + 0x858, 0x28))
    struct.pack_into("<QQQB", row, 0, base, limit, limit - base + 1, 1)
    o.cpu.mem_write(pointer, bytes(row))
    mark = len(o.state["events"])
    index = o.call("_nv044000rm", o.GPU, o.MEMMGR, pointer) & 0xffffffff
    fields = [index]
    regions = o.regions()
    for n, region in enumerate(regions):
        fields.extend(region)
        fields.append(o.cpu.mem_read(o.MEMMGR + 0x858 + 0x28 * n + 0x24, 1)[0])
    # _nv044071rm also rebuilds the general allocator's free index.
    # The fixture returns from its assertion handler. Record the event
    # independently of the descriptor bytes, including in the last step.
    free = sum(r[3] == 0 for r in regions)
    require(o.d(o.MEMMGR + 0xad8) == free, "Unexpected free index count")
    events = [] if free else ["e:61", "A:61"]
    require(o.state["events"][mark:] == events, "Unexpected region assertion")
    return fields, free == 0


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    o.TEMPLATE = o.build_template(0x1f, 0x134000a1, 0x134a1000)
    # This also selects the original OS console service in the emulator.
    require(len(initial_regions()) == 384, "Missing initial region cases")
    args = []
    expected = []
    exhausted = 0
    for ltc, spans in cases():
        initial_sample(ltc, 0x208, 1)
        pointer = o.allocate(0x28)
        args.append(ltc)
        for base, limit in spans:
            args.extend((base, limit))
            fields, empty = insert(pointer, base, limit)
            expected.append(fields)
            exhausted += empty
    actual = rust_check("replay_grant.rs", args).splitlines()
    require(len(expected) == len(actual) == 120 and exhausted == 20, "Incomplete replay")
    for i, (line, fields) in enumerate(zip(actual, expected)):
        require(list(map(int, line.split())) == fields, f"Region mismatch at insertion {i}")
    print(f"GP104 descriptor matches {len(actual)}, stock empty-index assertions {exhausted}")


if __name__ == "__main__":
    main()

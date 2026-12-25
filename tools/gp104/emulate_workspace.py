"""GP104 VGA workspace relocation, 580.178.04. CPU only.
The optional directory is one archived EVO run. No aperture or GPU access.
Register backing, allocator, bytes and display size service are synthetic.
With --initial-regions, also execute the original MemoryManager+120 with
and without the VGA child. Write the first descriptors for the Rust oracle.
"""
from pathlib import Path
import argparse

from emulate_console_services import archived_frame, o
import replay_dma

SIZE = 0x20000
TOP = 8 << 30


def recorded(run):
    if run is None:
        return 9, 0x20e09
    archived_frame(run)
    scan = {}
    report = (run / "result.log").read_text()
    replay_dma.parse(report, (run.parent / "receipt").read_text(),
                     (run / "boot").read_text().strip(), scan=scan, surface=True)
    words = dict(scan["surface"])
    pairs = {(words[b+2], words[b+3]) for b in (0x709, 0x714, 0x809, 0x814)}
    assert pairs == {(9, 0x20e09)}
    for line in ("VRAM_CAPACITY_RAW=00000208", "FB_BOOT_MATCH=OUI",
                 "FB_BOOT_INFO=23 1920 1080 32 7680 00000000c1000000",
                 "FB_HOST_RANGE=BAR3 0xc1000000-0xc17e8fff OCTETS=8294400"):
        assert report.splitlines().count(line) == 1
    return pairs.pop()


def reset_initial(ltc, raw, feature=1):
    o.reset(dict(registers={0x12006c: ltc, 0x100ce0: raw},
                 registry={}, sizes={}, console_feature=feature))
    assert o.q(o.GPU+0x23c0) == 0  # No confidential-memory object.


def initial_row():
    """Fields consumed by placement, excluding C padding."""
    row, = o.regions()
    assert o.d(o.MEMMGR+0xad8) == 1 and o.d(o.MEMMGR+0xaf0) == 0
    assert o.q(o.MEMSYS+0x4070) == 0 and o.cpu.mem_read(o.MEMSYS+0x4078, 1)[0] == 1
    return (*row, o.cpu.mem_read(o.MEMMGR+0x858+0x24, 1)[0])


def initial_sample(ltc, raw, feature):
    reset_initial(ltc, raw, feature)
    assert o.status(o.call(o.q(o.MEMMGR+0x120), o.GPU, o.MEMMGR)) == 0
    # The assertion reporter returns in the fixture. The Rust placement
    # convention is to stop a case at the first reported assertion.
    error = [] if ltc & 31 else ["e:3f1", "A:3f1"]
    expected = [f"r:12006c:{ltc:x}", *error, f"r:100ce0:{raw:x}", "q"]
    if not feature:
        expected.append("e:6e6")
    events = o.state["events"]
    assert events == expected
    assertions = tuple(int(e[2:], 16) for e in events if e.startswith("A:"))
    return assertions or initial_row()


def initial_regions():
    # GP104 HAL 0x1f selects the same initial physical region producer as
    # GV100. Subsequent display work and heap selection are separate stages.
    for obj, slot, name in [(o.MEMMGR, 0x120, "043995"), (o.MEMMGR, 0x340, "043988"),
                            (o.MEMMGR, 0x330, "043812"), (o.MEMMGR, 0x128, "044084"),
                            (o.MEMMGR, 0x1d0, "043993"), (o.MEMSYS, 0xb10, "044754"),
                            (o.MEMSYS, 0xe90, "045875"), (o.KMEMSYS, 0x110, "041622"),
                            (o.KMEMSYS, 0x108, "041679")]:
        assert o.q(obj+slot) == o.by_name["_nv"+name+"rm"]
    # Use the original OS console service (returns 0x56), never infer
    # that the corresponding scanout memory is available.
    for hook in o.INSTALLED.pop(o.by_name["_nv049691rm"]):
        o.cpu.hook_del(hook)
    o.cpu.ctl_flush_tb()
    rows = {}
    for count in range(32):
        for high in (0, 0xffffe0):
            ltc = high | count
            for raw in (0x205, 0x68, 0x208, 0x20a, 0x40000208, 0x4000020a):
                rows[ltc, raw] = initial_sample(ltc, raw, 1)
                assert initial_sample(ltc, raw, 0) == rows[ltc, raw]
    return rows


def replay(run, output=None):
    assert __debug__
    screen, work = recorded(run)
    o.TEMPLATE = o.build_template(0x1f, 0x134000a1, 0x134a1000)
    rows = initial_regions() if output is not None else None
    # Synthetic LTC count. The framebuffer range is that of the Max-Q.
    ltc, raw = 8, 0x208
    reset_initial(ltc, raw)
    disp, vga, rm = map(o.allocate, (0x60000, 0x400, 0x200))
    device, interface, methods = [o.allocate(0x100) for _ in range(3)]
    o.cpu.mem_write(rm, bytes(o.cpu.mem_read(o.RM, 0x12)))
    o.call("_nv006053rm", rm+0x12, 0x208 << 16)
    o.call("_nv006019rm", vga, o.CHIP, rm)
    for binder in ("005962", "005963", "005966", "005960", "005816"):
        o.call("_nv"+binder+"rm", disp, rm, o.CHIP)
    for obj, slot, name in [(vga, 0xb0, "060352"), (vga, 0xc0, "060370"),
                            (vga, 0xd8, "060399"), (vga, 0xe0, "060412"),
                            (vga, 0xd0, "060437"), (disp, 0x1068, "023594"),
                            (o.BUS, 0x3e0, "039556")]:
        assert o.q(obj+slot) == o.by_name["_nv"+name+"rm"]
    for field, value in [(o.GPU+0x1f70, disp), (disp+0x1a70, vga),
                         (disp+0x3d38, device), (device+0x50, interface),
                         (interface, methods)]:
        o.wq(field, value)
    o.wb(o.GPU+0x915, 1)
    o.wb(o.GPU+0x916, 0)
    o.wb(o.GPU+0x98e, 0)
    o.wb(o.GPU+0x990, 0)
    bank = {0x619f00: screen, 0x619f04: work, 0x1700: 0x12}
    src = (work >> 8) << 16
    dst = TOP - SIZE
    reads, writes = [], []
    moves = []

    def bus(args, write):
        reg = args[3] & 0xffffffff
        assert args[0] == o.GPU + 0x4120
        if not write and rows is not None and reg in o.state["case"]["registers"]:
            return o.read_register(args)
        if reg == 0x1700:
            if write:
                bank[reg] = args[4] & 0xffffffff
            return bank[reg]
        offset = reg - 0x700000
        assert 0 <= offset < SIZE and offset % 4 == 0
        addr = (bank[0x1700] << 16) + offset
        if write:
            assert moves and len(reads) == SIZE // 4
            writes.append((addr, args[4] & 0xffffffff))
            return 0
        assert not moves
        value = (0x9137065 * offset + 13) & 0xffffffff
        reads.append((addr, value))
        return value

    def vga_io(args, write):
        assert args[0] == interface
        reg = args[1] & 0xffffffff
        assert reg in (0x619f00, 0x619f04)
        if write:
            assert reg == 0x619f04 and not writes
            moves.append(args[2] & 0xffffffff)
            bank[reg] = moves[-1]
        return bank[reg]

    for idx, slot in enumerate((0x28, 0x40)):
        fn = o.SERVICE+0x900+0x10*idx
        o.install(fn, lambda a, w=bool(idx): vga_io(a, w), replace=True)
        o.wq(methods+slot, fn)
    for idx, name in enumerate(("053907", "053912")):
        o.install(o.by_name["_nv"+name+"rm"], lambda a, w=bool(idx): bus(a, w), replace=True)
    # Display request class 15. Do not infer this object's value on the laptop.
    size_obj = o.allocate(0x40)
    o.wd(size_obj+0x10, 0x40000)
    def lookup(a):
        assert a[1] == 15
        return size_obj
    o.install(o.by_name["_nv029329rm"], lookup, replace=True)
    o.cpu.ctl_flush_tb()
    if rows is None:
        o.wq(o.MEMMGR+0x830, TOP >> 20)
        assert o.call("_nv044084rm", o.GPU, o.MEMMGR) & 0xffffffff == 0
    else:
        # The producer supplies the size before relocating the workspace.
        assert o.q(o.MEMMGR+0x830) == 0
        sizes = []
        o.stage_regions(sizes)
        assert sizes == [TOP, TOP >> 20, ltc]
        assert initial_row() == rows[ltc, raw]
    assert o.q(o.MEMSYS+0x1388) == SIZE
    assert moves == [(dst >> 8) | 9] and len(reads) == len(writes) == SIZE // 4
    for i, ((a, v), (b, w)) in enumerate(zip(reads, writes)):
        assert (a, b, v) == (src+4*i, dst+4*i, w)
    assert not any(e.startswith("A:") for e in o.state["events"])
    print(f"580_WORKSPACE SOURCE=[{src:#x},{src+SIZE:#x}) TARGET=[{dst:#x},{TOP:#x}) "
          f"WORDS={len(reads)} REGISTER={moves[0]:08x} RESERVE={o.q(o.MEMSYS+0x1388):#x}")
    for addr in [dst, TOP-0x100000, 0]:
        bank[0x619f04] = (addr >> 8) | 9
        assert not o.call("_nv060399rm", o.GPU, vga) & 0xffffffff
    bank[0x619f04] = work
    o.wb(o.GPU+0x916, 1)
    assert not o.call("_nv060399rm", o.GPU, vga) & 0xffffffff
    assert len(moves) == 1 and len(reads) == len(writes) == SIZE // 4
    if rows is not None:
        output.write_text("".join(
            " ".join(f"{word:x}" for word in (*key, *row)) + "\n"
            for key, row in rows.items()))
        print(f"INITIAL_REGIONS={len(rows)} CONSOLE_FEATURES=2 DISPLAY_MATCH=1")
    print("NO_COPY=4 OFFLINE=PASS")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path)
    parser.add_argument("--initial-regions", type=Path)
    args = parser.parse_args()
    replay(args.archive, args.initial_regions)

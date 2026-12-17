"""GP104 VGA workspace relocation, 580.178.04. CPU only.
The optional directory is one archived EVO run. No aperture or GPU access.
Register backing, allocator, bytes and display size service are synthetic.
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


def replay(run):
    assert __debug__
    screen, work = recorded(run)
    o.TEMPLATE = o.build_template(0x1f, 0x134000a1, 0x134a1000)
    o.reset(dict(registers={}, registry={}, sizes={}))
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
                         (interface, methods), (o.MEMMGR+0x830, TOP >> 20)]:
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
    assert o.call("_nv044084rm", o.GPU, o.MEMMGR) & 0xffffffff == 0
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
    print("NO_COPY=4 OFFLINE=PASS")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path)
    replay(parser.parse_args().archive)

"""EVO 0208, one direct 4 KiB context. Compare 580 RM with a CPU-only Rust model.

Starts below the RM control dispatcher. Memory kinds, allocation, channel
lookup and the final memory services are synthetic. Bytes stay in Unicorn.
"""
from pathlib import Path
from io import BytesIO
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nvi3_gp104_fifo_stop_oracle import construct, f
from replay_surface import Display, require


def tables(d):
    d.bind(0x208)
    table = f.allocate(0x100)
    f.call("_nv005874rm", table, d.owner)
    for i, method in enumerate((476, 473, 482, 470, 479, 462, 466, 493)):
        require(f.q(table+0x48+8*i) == f.by_name[f"_nv037{method}rm"], "EVO 0208 dispatch")
    f.call(f.q(table+0x48), f.GPU, table, d.out, d.out+4)
    require((f.d(d.out), f.d(d.out+4), f.call(f.q(table+0x50), f.GPU, table)) ==
            (32768, 4096, 0), "Instance and table sizes")
    # _nv037486rm, first 4096 bytes reserved for 512 hardware pairs.
    f.wd(table+0xb8, 512)
    f.wq(table+0xc0, f.allocate(512*16))
    return table


def replay(table, client, name, ch, unit, bus, kind, write, cache, tag, used, fault, active=None):
    """Use a fresh software mirror, a single synthetic page and one channel."""
    d = Display(f)
    gpu, mirror = f.GPU, f.q(table+0xc0)
    ctx, channel, obj, resource, root = (f.allocate(0x300) for _ in range(5))
    mem, image = f.allocate(256), f.allocate(32768)
    if active is None:
        disp, mm, alloc, backing = (f.allocate(n) for n in (0x300, 0x300, 32, 256))
        f.wq(gpu+0x1f58, disp)
        f.wq(gpu+0x1ed0, mm)
        f.wq(table+0xc8, alloc)
        f.wq(table+0xa8, backing)
        f.wq(alloc+8, f.STOP+0x510)
        f.wq(alloc+16, f.STOP+0x520)
    else:
        # Keep the original table, backing, software mirror and allocator.
        disp, mm = f.q(gpu+0x1f58), f.q(gpu+0x1ed0)
        alloc, backing = f.q(table+0xc8), f.q(table+0xa8)
        require(alloc and backing and not used and fault == "none" and f.q(disp+0x220) == table
                and not any(f.cpu.mem_read(mirror, 512*16)), "fresh installed instance")
    f.wq(disp+0x268, f.allocate(16))
    f.wq(ctx+0xe8, obj)
    f.wq(obj+0x48, resource)
    f.wq(resource, root)
    f.wd(root+0x48, client)
    f.wd(resource+0x10, name)
    f.wq(ctx+0x210, mem)
    f.wq(ctx+0x130, 4095)
    f.wb(ctx+0x120, write)
    f.wd(ctx+0x124, cache)
    f.wq(disp+0x128, f.STOP+0x500)
    f.wq(mm+0x280, f.STOP+0x530)

    # Occupied entries have a foreign owner. No address is dereferenced.
    require(f.call(f.q(table+0x68), gpu, table, client, name, ch, d.out) == 0, "hash")
    first = f.d(d.out)
    if active is None:
        f.cpu.mem_write(mirror, bytes(512*16))
    require(first < 512 and 0 <= used <= 512, "collision")
    for n in range(used):
        f.wq(mirror+16*((first+n) % 512), root)
    saved = bytes(f.cpu.mem_read(mirror, 512*16))
    if active is None:
        f.cpu.mem_write(image, bytes([0xa5])*32768)
    events = []

    def reserve(o, label, flags, offset, count, alignment):
        require((o, label, f.d(flags), f.q(count), alignment) ==
                (alloc, 0x696e7374, 0, 2, 2), "instance request")
        events.append("A")
        f.wq(offset, unit)
        return 0x1a if fault == "alloc" else 0

    def release(o, offset, *_):
        require((o, offset) == (alloc, unit), "instance release")
        events.append("F")
        return 0

    def lookup(o, a, b, out, *_):
        require(o == disp, "channel lookup")
        f.wd(out, ch)
        return 0

    def check_mapping(o, where, size, mode):
        require((o, f.q(where), f.q(where+8), size, mode) ==
                (mm, backing, 16*unit, 24, 2), "context mapping")

    def descriptor(o, where, size, mode, *_):
        check_mapping(o, where, size, mode)
        events.append("M")
        return 0 if fault == "map" else image+16*unit

    def unmap(o, where, size, mode, *_):
        check_mapping(o, where, size, mode)
        events.append("U")
        return 0

    def transfer(o, where, src, count, flags, *_):
        off = f.q(where+8)
        require((o, f.q(where), count, flags) == (mm, backing, 8, 0)
                and off < 4096 and off % 8 == 0, "table write")
        clearing = not f.q(src)
        events.append("C" if clearing else "P")
        if fault == ("clear" if clearing else "publish"):
            return 0x1a
        f.wq(image+off, f.q(src))
        return 0

    with Display(f) as hooks:
        hooks.hook(f.STOP+0x500, lookup)
        if active is None:
            hooks.hook(f.STOP+0x510, reserve)
            hooks.hook(f.STOP+0x520, release)
        hooks.hook(f.STOP+0x530, lambda *_: 0)
        for symbol, handler in (("043717", lambda *_: mem), ("043721", lambda *_: bus),
                                ("043705", lambda *_: kind), ("043728", lambda *_: tag),
                                ("044025", descriptor), ("044031", unmap), ("044058", transfer)):
            hooks.hook(f.by_name["_nv"+symbol+"rm"], handler)
        if active is not None:
            f.cpu.ctl_flush_tb()
        args = (gpu, table, ctx, channel)
        status = f.call("_nv037460rm", *args) & 0xffffffff
        copy = bytearray(saved)
        pos = ((first+used) % 512)*16
        if status == 0 or fault == "publish":
            struct.pack_into("<QQ", copy, pos, ctx, channel)
        require(bytes(f.cpu.mem_read(mirror, len(saved))) == copy, "mirror after bind")
        require(f.d(ctx+0x238) == int(status == 0), "reference count")
        before = bytes(f.cpu.mem_read(image, 32768))
        if not status:
            if active is None:
                require(f.call("_nv037460rm", *args) == 0x63, "duplicate")
            else:
                require(f.d(ctx+0x218) == unit, "original allocation")
                active(before, first)
            require(f.call("_nv037490rm", *args) == 0, "remove")
            require(f.call("_nv037490rm", *args) == 0x40, "second removal")
            copy = saved
        require(f.d(ctx+0x238) == 0 and f.d(ctx+0x218) == 0, "retired index")
        require(bytes(f.cpu.mem_read(mirror, len(saved))) == copy, "mirror after remove")
        after = bytes(f.cpu.mem_read(image, 32768))
    return (first, status, "".join(events), before, after, copy != saved)


FAULTS = ("none", "alloc", "map", "publish", "clear")


def cases():
    for i in range(64):
        client = (77, 0x1234, 0x3fff, 0xfeed004d)[i % 4]
        name = (0x211, 0x6105, 0xff000002, 0xffffffff, 0x37)[i % 5]
        for fault in range(5):
            yield (client, name, i % 32, (0x102, 0x7fe, 0x320)[i % 3],
                   (0x1000, 0x400000, 0xfffff000)[i % 3], 1+i % 3,
                   i//2 % 2, i//4 % 2, i*97 % 256, (0, 1, 13, 511)[i//8 % 4], fault)
        yield client, name, i % 32, 0x102, 0x400000, 1, 0, 0, 0, 512, 0


def main():
    construct(0, 0, 0)
    table = tables(Display(f))
    start = f.state["heap"]
    vectors = list(cases())
    with tempfile.TemporaryDirectory(prefix="gp104-hash-") as directory:
        exe = Path(directory) / "hash"
        subprocess.run(["rustc", "--edition=2024", "-Dwarnings", Path(__file__).with_suffix(".rs"),
                        "-o", exe], check=True)
        payload = "".join(" ".join(map(str, v))+"\n" for v in vectors)
        expected = BytesIO(subprocess.check_output([exe], input=payload.encode()))
    clear_failures = rejected_writes = wraps = 0
    for v in vectors:
        f.state["heap"] = start
        fault = FAULTS[v[-1]]
        first, status, events, before, after, stale = replay(table, *v[:-1], fault)
        require(expected.readline() == f"{first} {status} {events} {int(stale)}\n".encode(),
                f"RM status or operation order {v}")
        require(expected.read(32768) == before and expected.read(32768) == after,
                f"RAMHT or descriptor {v}")
        if fault == "clear":
            require(status == 0 and before == after and not stale, "lost clear")
            clear_failures += 1
        if fault == "publish":
            require(status != 0 and stale, "failed publication")
            rejected_writes += 1
        wraps += status == 0 and first + v[-2] >= 512
    require(not expected.read() and wraps > 0, "incomplete comparison")
    print(f"EVO=0208 ENTREES=512 CAS={len(vectors)} RETOURS_DE_TABLE={wraps} GPU=NON")
    print(f"EFFACEMENTS_PERDUS={clear_failures} PUBLICATIONS_REFUSEES={rejected_writes}")


if __name__ == "__main__":
    main()

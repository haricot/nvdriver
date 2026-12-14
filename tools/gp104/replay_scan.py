"""Offline replay of a GP104 scan. No kernel module load, device or MMIO."""
import report
from emulate_dma import Sampler, require


def trace(words, base, sample):
    count, heads, entries = sample
    regs = [0, 0x100ce0, 0x2004, 0x2390, 0x2394, 0x2398, 0x239c, 0x200, 0x2008, 0x612004]
    reads = [(reg, words[base + i]) for i, reg in enumerate(regs)]
    reads.extend((0x2284 + i * 8, words[base + 0x10 + i]) for i in range(7))
    for h in range(4):
        if not heads & (1 << h):
            continue
        raster, core = 0x616340 + 0x800*h, 0x640000 + 0x300*h
        methods = [0x414, 0x450, 0x460, 0x468, 0x46c, 0x470, 0x474, 0x480, 0x484, 0x48c]
        regs = [raster, 0x610038 + 0x800*h, *(core + m for m in methods), raster]
        reads += [(reg, words[base + 0x20 + h*16 + j]) for j, reg in enumerate(regs)]
    # Only valid after the decoder has proved both sparse sets complete.
    for i in range(count):
        inst, ctrl = entries.get(i, (0, 0))
        reads.extend(((0x800000 + 8*i, inst), (0x800004 + 8*i, ctrl)))
    reads.extend((reg, words[base + 0xa4 + i]) for i, reg in
                 enumerate((0x2008, 0x612004, 0x200, 0, 0x100ce0)))
    return reads


def verify(module, rows, samples, *, cpu=None):
    if cpu is None:
        cpu = Sampler(module, scan=True)
    words = dict(rows)
    total = 0
    for phase, base in enumerate((0x500, 0x600)):
        reads = trace(words, base, samples[phase])
        expected = [(k, v) for k, v in rows if base <= k < base + 0xf0]
        require(words[base + 0xa0] <= 8 and words[base + 0xa1] <= 8, "Échantillon incomplet")
        rc, n, log = cpu.run(reads, phase=phase)
        require(not rc and n == len(reads) and log == expected, "Rejeu écran et canaux divergent")
        total += n
    return total


def original(f, rows, samples):
    """Call after constructing the GP104 HAL. Only documented getter leaves."""
    for off, name in ((0x1a8, "027729"), (0x390, "027717"), (0x5e8, "028206"),
                      (0x1b0, "027839"), (0x5c8, "027673"), (0x648, "027701"),
                      (0x360, "027684"), (0x480, "027777")):
        require(f.function_at(f.q(f.OFIFO + off)) == "_nv" + name + "rm", "HAL GP104")

    def get(offset, value, name, *args):
        f.state["case"]["reads"] = {offset: [value]}
        events = f.state["events"]
        events.clear()
        rc = f.call("_nv" + name + "rm", f.GPU, *args) & 0xffffffff
        require(events == [f"r:{offset:x}:{value:x}"], f"Lecture originale inattendue {name}")
        return rc

    words = dict(rows)
    arg = f.OBJ + f.OBJ_SIZE - 0x2000
    f.wq(arg + 0x470, arg + 0x800)
    f.wd(arg + 0x300, 4)
    seen = 0
    for base, (count, heads, entries) in zip((0x500, 0x600), samples, strict=True):
        require(get(0x2008, count, "027729", f.OFIFO) == count, "Capacité des canaux")
        for h in range(4):
            if not heads & (1 << h):
                continue
            for index in (0, 12):
                raw = words[base + 0x20 + h * 16 + index]
                rc = get(0x616340 + h*0x800, raw, "040140", arg, h, arg, arg+4)
                require(not rc and (f.d(arg), f.d(arg+4)) == (raw & 65535, raw >> 16),
                        "Position du balayage")
        for i in sorted(entries.keys() | {0, count - 1}):
            f.wd(arg + 0x800 + 0x274, i)
            reg, ctrl = 0x800004 + i*8, entries.get(i, (0, 0))[1]
            rc = get(reg, ctrl, "028206", f.OFIFO, arg)
            require(not rc and f.d(arg+0x3c8) == ctrl, "Registre de canal")
            flags = 0
            for mask in (1, 2, 4, 8, 16, 32, 64):
                if get(reg, ctrl, "027717", f.OFIFO, arg, mask, 0) & 255:
                    flags |= mask
            require(flags == report.channel_flags(ctrl), "Projection de canal")
            for mask, all_bits in ((1, 1), (8, 1), (32, 1), (0x28, 0)):
                match = get(reg, ctrl, "027717", f.OFIFO, arg, mask, all_bits) & 255
                expected = flags & mask == mask if all_bits else bool(flags & mask)
                require(match == expected, f"Prédicat de canal {mask:x}")
            seen += 1
    return seen

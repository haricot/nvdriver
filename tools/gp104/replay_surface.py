"""Saved GP104 EVO observations or synthetic inputs only. No device I/O."""
import replay_display
import report
from replay_engine_cache import require, rust_check


def trace(words, base, windows, controls):
    regs = [0, 0x100ce0, 0x200, 0x2008, 0x612004, 0x610018, 0x610010, 0x610014]
    reads = [(reg, words[base+i]) for i, reg in enumerate(regs + [controls[3, 0]])]
    legacy = ()
    routes = ()
    if words[base+5] >> 16 == 0x208:
        legacy = (0x6100ac, 0x6194e8, 0x619f00, 0x619f04, 0x619494, 0x61949c,
                  0x619e00, 0x619e10, 0x619e20, 0x619e30)
        routes = [window+method for method in (0x200, 0x220, 0x240, 0x260, 0x300, 0x320, 0x340)
                  for window in (0x660000, 0x640000)] + [0x611700, 0x610088]
    reads += [(reg, words[base+9+i]) for i, reg in enumerate(legacy)]
    reads += [(reg, words[base+0xb0+i]) for i, reg in enumerate(routes)]
    if routes and report.sor1_selected(words[base+4], words[base+5],
                                      [words[base+0xb0+i] for i in range(16)]):
        start = 2*base - 0x500
        registers = (*report.sor1_registers(), *report.EVO_REGS)
        reads += [(reg, words[start+i]) for i, reg in enumerate(registers)]
    for h in range(4):
        if not words[base+4] & (1 << h):
            continue
        raster = 0x616340 + 0x800*h
        core = windows[0x987d, h] + 0x300*h
        primary, overlay = windows[0x927c, h], windows[0x917e, h]
        addresses = [raster, core+0x414, core+0x41c, core+0x420, controls[2, h],
                     *(primary+m for m in (0xc0, 0xc4, 0x400, 0x404, 0x408, 0x40c, 0x410)),
                     controls[4, h], *(overlay+m for m in (0xc0, 0x400, 0x408, 0x40c, 0x410)), raster]
        reads += [(reg, words[base+0x20+32*h+i]) for i, reg in enumerate(addresses)]
    reads += [(reg, words[base+0xc0+i]) for i, reg in enumerate(routes)]
    reads += [(reg, words[base+0x14+i]) for i, reg in enumerate(legacy)]
    return reads + [(reg, words[base+0xa0+i]) for i, reg in enumerate(reversed(regs))]


class Display:
    """Bind the GP104 580.178.04 methods and supply a CPU-only register interface."""

    def __init__(self, f):
        self.f = f
        self.obj = f.OBJ + f.OBJ_SIZE - 0x10000
        self.owner, self.out = self.obj + 0x8000, self.obj + 0x9000
        self.interface = self.obj + 0x6000
        self.io = []
        self.reads = []
        self.hooks = []

    def hook(self, address, handler):
        f = self.f

        def run(emu, pc, _size, _unused):
            args = [emu.reg_read(register) for register in f.ARGS]
            f.leave(handler(*args))

        self.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, run, begin=address, end=address))

    def __enter__(self):
        def read(device, reg, *_):
            require(device == self.interface and self.reads, "Lecture EVO hors scénario")
            value = self.reads.pop(0)
            self.io.append(("r", reg, value))
            return value
        self.hook(self.f.STOP + 0x400, read)
        return self

    def __exit__(self, *_):
        for handle in self.hooks:
            self.f.cpu.hook_del(handle)

    def bind(self, version):
        f, base = self.f, self.obj
        require(0x204 <= version <= 0x209, "Version hors profil EVO")
        f.cpu.mem_write(base, bytes(0xa000))
        f.cpu.mem_write(self.owner, bytes(f.cpu.mem_read(f.RM, 0x12)))
        f.call("_nv006053rm", self.owner + 0x12, version << 16)
        for binder in ("005962", "005963", "005966"):
            f.call("_nv" + binder + "rm", base, self.owner, f.CHIP)
        for slot, function in ((0x4b8, "023280"), (0x518, "024177"), (0x528, "023176"),
                               (0x12a0, "022668"), (0x12b8, "024067"), (0x12c0, "024046"),
                               (0x1308, "023276")):
            require(f.q(base + slot) == f.by_name["_nv" + function + "rm"], f"HAL EVO {slot:x}")
        f.wq(base+0x3d38, base+0x5000)
        f.wq(base+0x5050, self.interface)
        f.wq(self.interface, base+0x7000)
        f.wq(base+0x7028, f.STOP+0x400)
        controls = {}
        for kind in (3, 2, 4):
            for h in range(1 if kind == 3 else 4):
                f.wd(self.out, 0xffffffff)
                rc = f.call(f.q(base+0x4b8), base, kind, h, self.out) & 0xffffffff
                require(not rc and f.d(self.out) != 0xffffffff, "Adresse de contrôle EVO refusée")
                controls[kind, h] = f.d(self.out)
        return controls

    def status(self, kind, h, reg, raw):
        f, base, out = self.f, self.obj, self.out
        self.io.clear()
        self.reads = [raw]
        f.cpu.mem_write(out, b"\xff" * 12)
        # +1308 returns a register, a candidate value and a predicate via
        # pointers. Never submit the candidate, even to a device model.
        f.call(f.q(base+0x1308), f.GPU, base, kind, h, out, out+4, stack=(out+8,))
        require(self.io == [("r", reg, raw)] and f.d(out) == reg and f.d(out+4) == raw & ~2
                and f.d(out+8) == 0xffffff00 | int(not raw & 2), "Prédicat EVO +1308")
        if kind == 3:
            self.reads = [raw]
            result = f.call(f.q(base+0x518), f.GPU, base) & 255
            require(self.io == [("r", reg, raw)] * 2 and result == ((raw >> 16 & 31) == 5),
                    "Prédicat Core +518")


def verify(cpu, rows, mappings):
    total = 0
    words = dict(rows)
    for phase, base in enumerate((0x700, 0x800)):
        reads = trace(words, base, *mappings[phase])
        start = 2*base - 0x500
        expected = [(k, v) for k, v in rows if base <= k < base + 0xf0 or start <= k < start+342]
        rc, n, log = cpu.run(reads, phase=phase, surface=True)
        require(not rc and n == len(reads) and log == expected, "Rejeu des surfaces divergent")
        total += n
    require(cpu.run([], phase=1, surface=True) == (-22, 0, []), "Troisième passe acceptée")
    return total


def replay(f, cpu, scan):
    windows, checks = replay_display.evo_windows(f)
    words = dict(scan["surface"])
    mappings = []
    compared = 0
    with Display(f) as display:
        for i, base in enumerate((0x700, 0x800), 1):
            version = words[base+5] >> 16
            controls = display.bind(version)
            mappings.append((windows, controls))
            raw = words[base+8]
            display.status(3, 0, controls[3, 0], raw)
            compared += 1
            for h in range(4):
                if words[base+4] & (1 << h):
                    for kind, field in ((2, 4), (4, 12)):
                        display.status(kind, h, controls[kind, h], words[base+0x20+32*h+field])
                        compared += 1
            print(f"EVO_PASSE={i} VERSION={version:04x} CORE_ETAT={(raw >> 16) & 31}")
    reads = verify(cpu, scan["surface"], mappings)
    print(f"REJEU_SURFACES=PASS LECTURES={reads} FENETRES_580_RUST={checks} CONTROLES_580={compared}")
    decision = rust_check("replay_surface.rs", surface_inputs(scan)).decode().strip()
    require(decision.startswith(f"MODELE_VRAM_AFFICHAGE=REFUS MASQUE_MOUVEMENT={scan['moving']} "),
            "Divergence entre le mouvement du rapport et le contrôle VRAM Rust")
    print(decision)


def surface_inputs(scan):
    original, words = dict(scan["rows"]), dict(scan["surface"])
    yield original[0x601]
    yield original[0x609] & 15
    for b in (0x700, 0x800):
        yield words[b+8]
    for h in range(4):
        if original[0x609] & (1 << h):
            for b in (0x520, 0x620):
                for i in (0, 12):
                    yield original[b+h*16+i]
            for b in (0x720, 0x820):
                for i in (0, 4, 5, 6, 12, 13, 18):
                    yield words[b+h*32+i]

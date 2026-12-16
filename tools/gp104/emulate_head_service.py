"""KDISP per-head updates during a GP104 IRQ, in Unicorn only.

The inputs in the archive are register samples, never software objects.
Selectors, counters, software flags and empty callback lists are fixtures.
"""
from contextlib import contextmanager
from emulate_sor1 import f
from replay_engine_cache import require


@contextmanager
def observe(disp):
    """Observe the original calls without replacing their instructions."""
    calls = []
    hooks = []
    kd = f.q(f.GPU+0x1f58)
    heads = [f.q(disp+0x19e0+h*8) for h in range(4)]
    for h, head in enumerate(heads):
        require(f.d(head+0x3cc) == h and all(f.q(head+slot) == f.by_name["_nv"+name+"rm"]
                for slot, name in ((0x1d8, "035360"), (0x1f0, "035233"),
                                   (0x2e8, "035249"), (0x1e0, "035394"))), "HAL tête IRQ")

    def enter(cpu, *_, name):
        gpu, owner, flags = [cpu.reg_read(reg) for reg in f.ARGS[:3]]
        if name == "041480":
            h = f.d(owner+0x148)
            require(h < 4 and f.q(kd+0x228+8*h) == owner, "Propriétaire KDISP")
        else:
            require(owner in heads, "Tête IRQ inconnue")
            h = heads.index(owner)
        require(gpu == f.GPU and f.d(kd+0x32c) == 1, "Service hors verrou")
        calls.append((h, name, flags & 0xffffffff))

    try:
        for name in ("035233", "035394", "041480"):
            pc = f.by_name["_nv"+name+"rm"]
            def track(cpu, *args, name=name):
                enter(cpu, *args, name=name)
            hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, track, begin=pc, end=pc))
        f.cpu.ctl_flush_tb()
        yield calls
    finally:
        for hook in hooks:
            f.cpu.hook_del(hook)
        f.cpu.ctl_flush_tb()


def prepare(d, disp, profile):
    # _nv006561rm allocates 0x150, installs _nv005922rm and calls
    # _nv041459rm. The object tree and the list heads are synthetic.
    kd = f.q(f.GPU+0x1f58)
    require(not f.d(kd+0x304) and not f.d(kd+0x32c) and not f.q(kd+0x320), "État KDISP initial")
    mirror = f.allocate(16, 0x5a) if profile & 1 else 0
    f.wq(kd+0x320, mirror)
    f.wb(kd+0x21b, profile >> 1 & 1)
    f.wd(kd+0x304, profile >> 2)
    for h in range(4):
        obj = f.allocate(0x150)
        require(not f.q(kd+0x228+h*8), "Entrée KDISP déjà renseignée")
        f.wq(kd+0x228+h*8, obj)
        f.call("_nv005922rm", obj, d.owner, f.CHIP)
        require(not f.call("_nv041459rm", obj), "Initialisation du compteur")
        for slot, function in ((0x48, "041472"), (0x50, "041513"), (0x60, "041495"),
                               (0x68, "041464"), (0x70, "041522"), (0x78, "041480")):
            require(f.q(obj+slot) == f.by_name["_nv"+function+"rm"], "HAL des compteurs")
        f.wd(obj+0x148, h)
        f.wb(f.q(disp+0x19e0+8*h)+0x6d0, int(h == 0))
        for index in range(3):
            f.wd(obj+0xd0+4*index, initial(h, index))


def initial(head, index):
    return (0xffffffff, 0, 0x80000000, 0x12345678)[(head+index) % 4]


def verify(disp, counters, profile, masks, delivered):
    kd = f.q(f.GPU+0x1f58)
    mirror = f.q(kd+0x320)
    require(not f.d(kd+0x304) and not f.d(kd+0x32c), "Demande ou verrou KDISP résiduel")
    short = bool(profile & 2)
    expected = []
    for h, mask in enumerate(masks):
        if delivered:
            expected.extend([(h, "035233", mask), (h, "035394", 9),
                             (h, "041480", 4 if short else 6), (h, "035394", mask)])
        obj = f.q(kd+0x228+8*h)
        for i in range(3):
            advance = delivered and (i != 1 or not short)
            value = (initial(h, i) + advance) & 0xffffffff
            require(f.d(obj+0xd0+4*i) == value, f"Compteur tête {h}/{i}")
        require(not f.q(obj+0xe0) and not f.q(obj+0xe8)
                and f.d(obj+0x144) == int(delivered and h == 0), "État du service de tête")
        if mirror:
            require(f.d(mirror+4*h) == (value if delivered else 0x5a5a5a5a), "Miroir de compteur")
    require(counters == expected, f"Ordre de service {counters}")

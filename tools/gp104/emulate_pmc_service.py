"""GP104 delivery with a frozen pre-ACK global sample. CPU only.

KDISP, its callbacks, current thread and timers are fixtures. The synthetic
edge cases change the global pending word explicitly, never as an inferred
effect of a mask write.
"""
from contextlib import contextmanager
from unittest.mock import patch

import emulate_head_service as heads
import emulate_managed_irq as intr
from emulate_mask_cycle import verify_cycle
from emulate_return_sequence import begin
from emulate_sor1 import f
from replay_engine_cache import require

SUMMARY = 0x610088
GLOBAL = 0x100
DISPLAY = 1 << 26


def kdisp(d, disp, aggressive):
    kd = f.q(f.GPU+0x1f58)
    # GP104 constructor assignments from _nv006549rm. The options lookup
    # in _nv040082rm sets +21e only for RmEnableAggressiveVblank == 1.
    f.call("_nv005791rm", kd, d.owner, f.CHIP)
    require(not f.b(kd+0x21b) and f.b(kd+0x21d) == 1 and not f.b(kd+0x21e),
            "Options initiales du KDISP GP104")
    f.wb(kd+0x21e, aggressive)
    heads.prepare(d, disp, 0)
    # Model no timer interrupt when _nv037553rm services the method mask.
    require(f.q(f.GPU+0x1f60) == f.TMR, "Horloge du simulateur")
    f.wq(f.TMR+0x1b0, f.STOP+0x940)
    require(f.d(disp+0x1a20) == 4 and f.q(kd+0x1f0) == f.by_name["_nv040156rm"],
            "Nombre de têtes ou traitement KDISP")
    f.wd(kd+0x300, 4)
    for h in range(4):
        obj = f.q(kd+0x228+8*h)
        for slot, function in ((0x80, "041505"), (0x88, "041488"), (0xa0, "041483")):
            require(f.q(obj+slot) == f.by_name["_nv"+function+"rm"], "HAL VBlank")
    return kd


@contextmanager
def thread(d):
    # _nv054113rm compares the current thread with active slots. Preserve
    # the emulator's global state even on a failed assertion.
    base = f.BASES[".bss"]
    slots = base+0x228
    first = base+0x250
    saved = f.d(slots), f.q(first)
    count = len(d.hooks)
    token = 17

    def current(ptr, *_):
        f.wq(ptr, token)
        return 0

    def timer(gpu, tmr, out, *_):
        require((gpu, tmr) == (f.GPU, f.q(f.GPU+0x1f60)) and f.STACK < out < f.STACK+0x100000,
                "Service d'horloge Intr")
        f.wd(out, 0)
        return 0

    try:
        d.hook(f.STOP+0x940, timer)
        f.wd(slots, 1)
        f.wq(first, token)
        d.hook(f.externals["os_get_current_thread"], current)
        d.hook(f.STOP+0x930, lambda *_: 500)
        f.cpu.ctl_flush_tb()
        require(f.call("_nv054113rm") & 255 == 1, "Contexte de service du test")
        yield
    finally:
        f.wd(slots, saved[0])
        f.wq(first, saved[1])
        while len(d.hooks) > count:
            f.cpu.hook_del(d.hooks.pop())
        f.cpu.ctl_flush_tb()


def software(d, disp, kd, frame, pairs, word, aggressive):
    # The first edge is hypothetical. Preserve the observed per-head
    # samples and verify the actual reads of both register interfaces.
    pending = word == DISPLAY
    summary = frame[SUMMARY]
    regs = [0x6100bc+0x800*h for h in range(4)]
    reads = {GLOBAL: [word], SUMMARY: [summary]}
    reads.update({reg: pairs[2*h:2*h+2] for h, reg in enumerate(regs)})
    f.state["case"]["reads"] = reads
    begin(d, [], [summary] if pending else [])
    f.wq(f.TMR+0x1b8, f.STOP+0x930)
    f.call("_nv040073rm", f.GPU, kd)
    events = [f"r:100:{word:x}"]
    io = []
    if pending:
        io.append(("r", SUMMARY, summary))
        # _nv040132rm samples each head twice. _nv040161rm tests high
        # flags first, then refreshes the four-head mask in _nv040136rm.
        order = [h for h in range(4) for _ in range(2)] if aggressive else list(range(4))*6
        for h in order:
            events.extend([f"r:610088:{summary:x}", f"r:{regs[h]:x}:{pairs[2*h]:x}"])
        if aggressive:
            io.extend(("w", reg, 0x333f85) for reg in regs)
    mask = 15 if pending and aggressive else 0
    require(not d.reads and d.io == io and events == f.state["events"]
            and not f.d(kd+0x32c) and f.d(kd+0x304) == mask, "Traitement VBlank sous verrou")
    for h in range(4):
        obj = f.q(kd+0x228+8*h)
        for i in range(3):
            expected = (heads.initial(h, i) + (pending and not aggressive)) & 0xffffffff
            require(f.d(obj+0xd0+4*i) == expected, f"Compteur avant livraison {h}/{i}")
    return mask


@patch.dict(f.HANDLERS, {"os_get_current_thread": None})
def verify_pmc(d, disp, ctx, record, calls, frame, rows, single, owner, steps, sub, reset, samples, saved):
    from emulate_core_vga import integrated
    with intr.observe(d, disp) as manage, thread(d):
        def setup(log, errors):
            if errors == 3:
                require("r:100:" not in log, "Interruption avant ouverture")
                return
            manage(log)
            kd = kdisp(d, disp, False)
            require(not f.d(kd+0x304) and log.count("r:100:0") == (5 if errors else 3),
                    "Nombre de contrôles globaux")

        if saved:
            from emulate_core_init import verify, prepare
            verify(d, disp, ctx, calls, frame, steps, reset)
            if 0x610000 in frame:
                from emulate_supervisor import replay
                replay(d, disp, ctx, record, calls, frame, saved, owner, steps, sub, reset, setup)
            verify_cycle(d, disp, ctx, record, calls, frame, saved, single,
                         owner, steps, sub, reset, manage=setup, prepare=prepare)
        integrated(d, disp, ctx, record, calls, frame, rows, owner, steps, sub, reset, manage, kdisp)
        for n, (_, pairs, _) in enumerate(samples):
            for aggressive in (False, True):
                for edge in (0, DISPLAY):
                    reset()
                    controller = manage("r:100:0")
                    kd = kdisp(d, disp, aggressive)
                    mask = software(d, disp, kd, frame, pairs, edge, aggressive)
                    f.state["case"]["reads"] = {GLOBAL: [0]}
                    f.state["events"].clear()
                    rc = f.call(f.q(controller+0x1d8), f.GPU, controller, 2, 0xffffffff, 0) & 255
                    require(rc == bool(mask) and f.state["events"] == ["r:100:0"]
                            and f.d(kd+0x304) == mask, "Sélection après l'impulsion simulée")

            print(f"PMC_VBLANK_580=4/4 PASSE={n+1} SANS_FRONT=0 IMPULSION_SIMULEE=0,f")
            verify_cycle(d, disp, ctx, record, calls, frame, rows[97*n:97*n+97], single,
                         owner, steps, sub, reset, manage=setup)

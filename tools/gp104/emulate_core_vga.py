"""Offline transition inside the pre-arm wait of the Core constructor.

Only the input profile comes from the laptop. Core and method completions,
all responses after the VGA request, the interrupt line and the timers are
fixture inputs. No address supplied by the caller is executed or mapped.
"""
from collections import Counter
from contextlib import contextmanager

import emulate_sor1_return as core
from emulate_sor1 import f, vectors, verify_sor1
from emulate_return_sequence import begin, console, apply_vga, VGA
from replay_engine_cache import require
import report
from pad_capture import PADS


def transition(frame):
    args = [0, frame[0x61c804], frame[0x616104], frame[0x616108], frame[0x61610c]]
    cases = vectors("sor1", ",".join(f"{n:x}" for n in args), "skip", "direct")
    require(len(cases) == 81, "Matrice des attentes VGA et méthodes")
    capture = ",".join(f"r:{r:x}:{frame[r]:x}" for r in list(report.sor1_registers())[1:289])
    fields = [f"r:{0x619e08+16*h:x}:{frame[0x619e08+16*h]:x}" for h in range(4) for _ in range(2)]
    fields.insert(2, "r:61c984:0")
    pads = ",".join(f"r:{PADS[i]:x}:{frame[PADS[i]]:x}" for i in (2, 2, 2, 2, 3, 3, 4, 4))
    for row in cases:
        mode, saved, active, trace, log = row.split()
        require((mode, saved, active) == ("sor1", "1", "1")
                and trace.count("lookup,aux,apply") == log.count("dcb,") == 1, "Préparation SOR1")
        # DCB 4.1 selects +5c0 and the actual +10d8 and _nv025057rm
        # on the four objects reconstructed from the private ROM.
        trace = trace.replace("lookup,aux,apply", ",".join([pads, "lookup", "lookup", *fields, "apply", capture]))
        yield trace, log.replace("dcb,", "")


@contextmanager
def ordering(d, disp):
    count = len(d.hooks)
    history = []

    def step(cpu, pc, size, name):
        history.append((name, cpu.reg_read(f.ARGS[2]) & 255) if name == "024662" else name)

    def peer_service(obj, *_):
        require(obj == f.q(disp+0x1ed8), "Objet du service +b0")
        d.io.append(("sub_b0", None, None))
        return 0

    try:
        d.hook(f.STOP+0x9a0, peer_service)
        for name in ("024537", "023613", "052478", "040073", "037739", "024662", "023114", "023025", "022816"):
            pc = f.by_name["_nv"+name+"rm"]
            d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, step, name, begin=pc, end=pc))
        f.cpu.ctl_flush_tb()
        yield history
    finally:
        while len(d.hooks) > count:
            f.cpu.hook_del(d.hooks.pop())
        f.cpu.ctl_flush_tb()


def integrated(d, disp, ctx, record, calls, frame, rows, owner, steps, sub, reset, manage, kdisp):
    with ordering(d, disp) as history:
        require(f.q(disp+0x13b0) == f.by_name["_nv023677rm"], "HAL de la demande")
        first = ["024537", "023613"] + ["052478", "040073", "037739"]*3
        close = ["022816", ("024662", 1), ("024662", 1)]
        for index, (action, events) in enumerate(transition(frame)):
            for errors in range(4):
                reset()
                for offset in (0x1914, 0x192e, 0x2b48, 0x2be0):
                    f.wb(disp+offset, 0)
                bank = frame.copy()
                for post in (False, True):
                    console(d, steps, sub, disp, frame, bank, True, post)
                # Two equal PMC pairs. Alternate independent word patterns
                # in the absence of a Core report.
                group = (index % 2)*97
                _, _, result, io, log = rows[group + (errors if errors < 3 else 96)]
                require(io.startswith("r:61000c:280,") and log.startswith("ts:0:0,tc:89b:"), "Avant Core")
                io = io.replace("r:6194e8:800,", "r:6194e8:803,"+action+",", 1)
                log = log.replace("tc:89b:", events+",tc:89b:", 1)
                manage(log)
                kd = kdisp(d, disp, False)
                f.wq(f.q(f.GPU+0x2118)+0x2d0, f.STOP+0x450)
                require(not any(f.b(disp+i) for i in (0x1914, 0x192e, 0x2b48, 0x2be0)),
                        "Transition VGA avant construction")
                f.wb(disp+0x45088, 1)
                f.wb(f.GPU+0x909, 0)
                begin(d, steps, (int(x.split(":")[2], 16) for x in io.split(",") if x.startswith("r:")),
                      (int(x.split(":")[2], 16) for x in log.split(",") if x.startswith("tc:")))
                history.clear()
                require(not f.b(disp+0x1966) and not f.b(disp+0x1984)
                        and not f.d(ctx+0x49f4), "Options du modèle Core")
                core.lifecycle(f, disp, ctx, record, owner, "cycle", (0, errors), (int(result, 16),),
                               calls, Counter(), opening=("023011",))
                order = first.copy()
                if errors != 3:
                    order += [("024662", 0), "023114", "023025"] + close*(1 if not errors else 2)
                require(not d.reads and core.trace(d) == io and f.state["events"] == log.split(",")
                        and history == order and not f.state["case"]["check"],
                        f"Transition intégrée {index}/{errors} {history} {core.trace(d)[-180:]} / {io[-180:]}")
                apply_vga(bank, d.io)
                verify_sor1(ctx, frame)
                require(f.b(disp+0x1914) and f.b(disp+0x2be0) and not f.b(disp+0x2b48)
                        and not f.b(disp+0x192e) and not f.d(kd+0x304), "Demande non attendue")
                calls.clear()
                begin(d, steps, [])
                rc = f.call("_nv024937rm", f.GPU, disp) & 0xffffffff
                require(not rc and not steps and not d.io and not calls and f.state["events"] == ["ts:0:0"],
                        "Attente sans demande")
                if index == 0 and errors in (0, 1):
                    event_zero(d, disp, steps, frame, queued=bool(errors))
                    continue
                for post in (False, True):
                    console(d, steps, sub, disp, frame, bank, False, post)
                require({r for r in VGA if bank[r] != frame[r]} == {0x619e08, 0x619494},
                        "Écart VGA sur les sélecteurs suivis")
    print("CORE_VGA_DIRECT_580_RUST=324/324 DEMANDE_CREEE=0 ATTENTE_SANS_LECTURE=324 "
          "VT_SANS_EVENEMENT=322 ECARTS_VGA_SUIVIS=619e08,619494")


def event_zero(d, disp, steps, frame, *, queued, dispatch=None, trace=None):
    # Synthetic event 0 after the direct cycle. No OS scheduling or live IRQ.
    word = frame[0x619494]
    begin(d, steps, [0x101, 0x101, 0, 0, 0, 0, 0, word, word, 0x800])
    require(f.b(disp+0x1982) == 1 and not f.b(disp+0x1f10) and not f.b(f.GPU+0x96f)
            and f.q(disp+0x13b8) == f.by_name["_nv024019rm"], "Branche superviseur 0")
    f.wd(f.GPU+0x69e4, 0 if queued else 4)
    event = f.call(f.q(disp+0x310), f.GPU, disp, 0) & 0xffffffff
    require(event == 0, "Sélection du superviseur 0")
    for reg, value in ((f.ARGS[0], f.GPU), (f.ARGS[1], disp), (f.ARGS[2], event), (f.ARGS[3], 0),
                       (f.UC_X86_REG_RSP, f.STACK+0xefff8), (f.UC_X86_REG_RBP, f.STACK+0x80000)):
        f.cpu.reg_write(reg, value)
    # In the deferred case stop BEFORE calling the OS and inspect the
    # allocated work item. Then enter the callback after its OS checks.
    offset = 0xd5fea5 if queued else 0x35374b
    end = f.BASES[".text"]+offset
    f.cpu.emu_start(f.by_name["_nv023682rm"], end, count=50000)
    expected = [("r", 0x6100ac, 0x101)]*2 + [("w", 0x6100ac, 1), ("r", 0x6101d0, 0)]
    expected.extend(("r", 0x6101d4+0x800*h, 0) for h in range(4))
    expected.extend([("r", 0x619494, word)]*2 + [("w", 0x619494, word & ~8), ("r", 0x6194e8, 0x800)])
    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == end and f.b(disp+0x1930)
            and f.b(disp+0x192e) == int(not queued), "État de la demande 0")
    if queued:
        task = f.cpu.reg_read(f.ARGS[1])
        require(f.d(task) == 3 and f.d(task+4) == f.d(f.GPU+0xc9c)
                and f.q(task+8) == f.by_name["_nv013136rm"] and f.q(task+16) == disp+0x55550,
                "Rappel du superviseur 0")
        require(not d.reads and not steps and not f.state["events"] and d.io == expected, "Mise en file")
        if dispatch and not dispatch(task):
            if trace:
                trace(d.io)
            return
        # _nv013136rm with the item above, assuming successful OS services.
        for reg, value in ((f.UC_X86_REG_R12, f.GPU), (f.UC_X86_REG_R13, disp+0x55550),
                           (f.UC_X86_REG_RSP, f.STACK+0xf0000), (f.UC_X86_REG_RBP, f.STACK+0x80000)):
            f.cpu.reg_write(reg, value)
        text = f.BASES[".text"]
        f.cpu.emu_start(text+0x350e49, text+0x35374b, count=50000)
        require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text+0x35374b and f.b(disp+0x192e), "Rappel différé")
    expected.append(("lookup", None, None))
    expected.extend(("bus", 0x610798+0x800*h, 0) for h in range(4))
    require(not d.reads and not steps and not f.state["events"] and d.io == expected, "Trace du superviseur 0")
    if trace:
        trace(d.io)
    supervisor_snapshot(d, disp, steps, frame)
    if trace:
        trace(d.io)
    if dispatch is None:
        print(f"EVENEMENT_0_SIMULE=CAPTURE_FILE_OS_{int(queued)} DEMANDE=1 FIN=NON_TESTEE")


def supervisor_snapshot(d, disp, steps, frame):
    # _nv023677rm -> +9a0 (flag zero) -> +9a8. The peer service is
    # simulated. Use only a fixed set of inputs even for archived words.
    from classe_capture import METHODS
    regs = list(report.sor1_registers())[1:289]
    for h in range(4):
        regs.extend([0x612004, *(r+0x800*h for r in (0x616104, 0x616108, 0x61610c)),
                     *METHODS[4*h:4*h+2]])
    words = {r: frame.get(r, 0x80000000 | r) for r in METHODS}
    io = [("r", r, (words if r in words else frame)[r]) for r in regs]
    peer = f.q(disp+0x1ed8)
    require(peer and f.b(disp+0x1914) == 1, "Contexte du superviseur")
    f.wq(peer+0xb0, f.STOP+0x9a0)
    begin(d, steps, [v for _, _, v in io])
    start = f.by_name["_nv023677rm"]
    f.cpu.emu_start(start+0x16b, start+0x1b1, count=180000)
    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == start+0x1b1 and not d.reads and not steps
            and not f.state["events"] and d.io == [("sub_b0", None, None), ("apply", None, None)]+io,
            "Capture complète du superviseur 0")
    ctx = f.q(f.q(disp+0x19d8)+8)
    verify_sor1(ctx, frame)
    require(all(f.d(ctx+0xb70+0x120+0x178*h+4*i) == words[METHODS[4*h+i]]
                for h in range(4) for i in range(2)), "Méthodes du superviseur")

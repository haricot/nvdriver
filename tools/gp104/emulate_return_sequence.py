"""Offline comparison of two candidate console/event orderings on GP104.

Only the initial frame was sampled. Event 2, the state of software head 0,
the interrupt detail, the timer and the cleared gate are hypotheses. No VBE,
PCI or device access. The console and the event share the same VGA words.
"""
from collections import Counter
from unittest.mock import patch

import emulate_sor1_return as core
from emulate_sor1 import f
from replay_engine_cache import require

HEADS = tuple(0x619e00+16*h for h in range(4))
VGA = (0x619480, 0x619494, 0x619498, *(b+i for b in HEADS for i in (4, 8, 12)))


def setup(d, disp, steps, sleep):
    for slot, name in ((0x10d8, "023325"), (0x690, "024342"), (0x698, "025177"),
                       (0x310, "024292"), (0x318, "024491"), (0x900, "024208"),
                       (0x13d0, "024932"), (0x1338, "024085"), (0xed0, "022940"),
                       (0x11a8, "025132")):
        require(f.q(disp+slot) == f.by_name["_nv"+name+"rm"], f"HAL de restitution {slot:x}")
    sub, res, gate = (f.allocate(n) for n in (0x200, 0x100, 0x800))
    f.wq(sub+0x158, res)
    f.wq(res+0xe0, f.GPU)
    # _nv022645rm borrows bit 3 via _nv050291rm. Simulate an existing
    # reference so first/last-user dispatch (+350) is outside this case.
    parent, refs = f.allocate(0x881c0), f.allocate(0x358)
    f.wq(f.GPU+0x2068, parent)
    f.wq(parent+0x881b8, refs)
    f.wd(refs+0x324, 1)
    f.wq(f.GPU+0x2058, gate)
    f.wq(gate+0x6e0, f.STOP+0x6d0)
    # A pending request, outside the dispatcher. Only head 0 is enabled.
    require(f.b(disp+0x192e) == 1 and not f.b(disp+0x192f) and not f.b(disp+0x1f11),
            "État initial de la demande")
    f.wb(disp+0x1932, 0)
    f.wb(f.q(disp+0x19e0)+0x3c0, 1)

    def route(gpu, owner, index, enabled, extra, *_):
        require((gpu, owner, enabled, extra) == (f.GPU, gate, 1, 0), "Service de tête")
        steps.append(index)
        return 0

    def stub(name):
        def service(*_):
            steps.append(name)
            return 0
        return service

    def notify(gpu, size, flag, *_):
        if size in (34, 35):
            require((gpu, flag) == (f.GPU, 0), "Notification du superviseur")
            steps.append(("notify", size))
            return 0
        require((gpu, size, flag) == (f.GPU, 36, 0), "Notification de retour")
        steps.append("notify")
        return 0

    def entered(cpu, *_):
        require((cpu.reg_read(f.ARGS[0]), cpu.reg_read(f.ARGS[1])) == (f.GPU, disp), "Objet de retour")
        steps.append("023679")

    def returned(cpu, *_):
        require(f.b(disp+0x1932) == 1, "Hors traitement de l'événement")
        steps.append(("exit", cpu.reg_read(f.UC_X86_REG_RAX) & 0xffffffff))

    def delay(period, *_):
        require(period == 10, "Délai du superviseur")
        d.io.append(("delay", None, None))
        return 0

    d.hook(f.by_name["_nv049596rm"], delay)
    d.hook(f.STOP+0x6d0, route)
    # _nv030235rm allocates 0x2c zeroed bytes. _nv037437rm defaults
    # +20 to zero when the configuration lookup fails. No OS callbacks.
    require(not f.q(f.GPU+0x6b48) and not f.b(f.GPU+0x94c)
            and not f.b(disp+0x1915) and not f.b(disp+0x1917), "Options VGA non simulées")
    policy = f.allocate(0x2c)
    f.cpu.mem_write(policy, bytes(0x2c))
    f.wq(f.GPU+0x6b48, policy)
    for name in ("021767", "021766"):
        pc = f.by_name["_nv"+name+"rm"]

        def observe(cpu, *_, name=name):
            require(cpu.reg_read(f.ARGS[0]) == f.GPU, "Objet de console VGA")
            steps.append(name)
        d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, observe, begin=pc, end=pc))
    for name in ("050971", "059906", "041460", "049819"):
        d.hook(f.by_name["_nv"+name+"rm"], stub(name))
    # Execute _nv049731rm, mocking only the OS predicate.
    d.hook(f.externals["os_semaphore_may_sleep"], sleep)
    d.hook(f.by_name["_nv023143rm"], notify)
    pc = f.q(disp+0x13c0)
    d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, entered, begin=pc, end=pc))
    # This address is also reached by the alternative path. Check entry separately.
    pc = f.by_name["_nv023682rm"]+0x465
    require(pc == f.BASES[".text"]+0x354bf5, "Adresse de retour de _nv023679rm")
    d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, returned, begin=pc, end=pc))
    f.cpu.ctl_flush_tb()
    return sub


def begin(d, steps, reads, checks=()):
    steps.clear()
    d.io.clear()
    d.reads = list(reads)
    f.state["checks"] = 0
    f.state["case"]["check"] = list(checks)
    f.state["events"].clear()


def vga_fields(disp, word, save):
    # _nv021760rm called with DL=1. The bit 31 veto only applies for
    # DL=0. _nv021766rm clears +11 and _nv021767rm sets it before this.
    policy = f.d(f.q(f.GPU+0x6b48)+0x20)
    enabled = ((policy & 1 and f.b(disp+0x1915)) or (policy & 4 and f.b(disp+0x1917))
               or (policy & 8 and not save))
    fields = [(0x800, bool(enabled))]
    if save:
        fields.extend([(4, False), (16, False)])
    fields.append((0x8000, save))
    trace = []
    for mask, value in fields:
        trace.extend([("r", 0x619498, word)]*2)
        word = word | mask if value else word & ~mask
        trace.append(("w", 0x619498, word))
    return trace


def console(d, steps, sub, disp, frame, bank, save, post):
    expected, services, events = [], [], []
    if save == post:
        expected = vga_fields(disp, bank[0x619498], save)
        events = ["e:e00e664:3f0000" if save else "e:e00e664:720000"]
    if save and not post:
        expected = [("r", b+i, frame[b+i]) for b in HEADS for i in (4, 8, 8)]
    elif save:
        services = ["021766"]
    elif not post:
        services = ["021767", "050971", "059906", 4]
        for b in HEADS:
            a, x, y = bank[b+4], bank[b+8], bank[b+12]
            saved = frame[b+8]
            expected.extend([("r", b+4, a), ("r", b+4, a),
                             ("w", b+4, (a & ~1) | (frame[b+4] & 1)),
                             ("r", b+8, x), ("w", b+8, x & ~255),
                             ("r", b+8, x & ~255), ("w", b+8, x & ~65535),
                             ("r", b+12, y), ("w", b+12, (y & ~255) | (saved & 255)),
                             ("r", b+12, (y & ~255) | (saved & 255)),
                             ("w", b+12, (y & ~65535) | (saved & 65535))])
        for r, mask in ((0x619480, 0x4000), (0x619494, 8)):
            expected.extend([("r", r, bank[r]), ("r", r, bank[r]), ("w", r, bank[r] & ~mask)])
        expected.extend(("r", b+4, frame[b+4]) for b in HEADS)
    begin(d, steps, (v for op, _, v in expected if op == "r"))
    f.wd(d.out, int(save))  # VBE services disabled
    result = f.call("_nv057598rm" if post else "_nv057599rm", sub, d.out) & 0xffffffff
    state = (2, 3)[post] if save else (1, 0)[post]
    require(result == 0 and f.d(disp+0x43e0c) == state and steps == services
            and d.io == expected and not d.reads and f.state["events"] == events,
            f"Console {save}/{post} état {state} services {steps} {core.trace(d)} {f.state['events']}")
    apply_vga(bank, d.io)
    if save == post:
        require(f.b(f.q(f.GPU+0x6b48)+0x11) == int(not save) and f.b(d.vga+0x149) == int(save),
                "État du commutateur VGA")
    if save and not post:
        for h, b in enumerate(HEADS):
            require([f.b(disp+i+h) for i in (0x3d5a, 0x3d62, 0x3d6a)] ==
                    [frame[b+4] & 1, frame[b+8] & 255, (frame[b+8] >> 8) & 255], "Sauvegarde VGA")
    if post:
        require(f.b(f.GPU+0x96f) == int(not save), "Fin de transition console")


def apply_vga(bank, io):
    for op, r, value in io:
        if r in VGA:
            if op == "r":
                require(bank[r] == value, f"Lecture VGA sans continuité {r:x}")
            elif op == "w":
                bank[r] = value


def event_prefix(frame, gate):
    words = [("r", 0x6100ac, frame[0x6100ac] | 4)]*2
    words.extend([("w", 0x6100ac, 4), ("r", 0x6101d0, 0)])
    words.extend(("r", 0x6101d4+0x800*h, 0) for h in range(4))
    return words + [("r", 0x6194e8, gate)]


def alternate(d, disp, steps, frame):
    # Stop immediately after the +192e store. The rest of the alternative
    # handler is outside the model. There is deliberately no return status.
    f.wb(disp+0x1f10, 1)
    expected = event_prefix(frame, frame[0x6194e8] & ~3) + [("lookup", None, None)]
    begin(d, steps, (v for op, _, v in expected if op == "r"))
    for reg, value in ((f.ARGS[0], f.GPU), (f.ARGS[1], disp),
                       (f.UC_X86_REG_RSP, f.STACK+0xefff8), (f.UC_X86_REG_RBP, f.STACK+0x80000)):
        f.cpu.reg_write(reg, value)
    end = f.BASES[".text"]+0x35521c
    f.cpu.emu_start(f.by_name["_nv024937rm"], end, count=20000)
    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == end and not f.b(disp+0x192e)
            and f.b(disp+0x1932) == 1 and not steps and not d.reads and d.io == expected
            and f.state["events"] == ["ts:0:0"], "Branche alternative de l'événement")


def pending(d, disp, steps, frame, checks, gated):
    # _nv024937rm returns zero on timeout even with +192e still set.
    poll = frame[0x6100ac]
    expected = [("r", 0x6100ac, poll)]*len(checks)
    if gated:
        expected = event_prefix(frame, frame[0x6194e8])
        expected.extend([("w", 0x6101d4, 0), ("w", 0x6101d0, 0x80000000),
                         ("r", 0x6194e8, frame[0x6194e8])])
    begin(d, steps, (v for op, _, v in expected if op == "r"), checks)
    result = f.call("_nv024937rm", f.GPU, disp) & 0xffffffff
    events = ["ts:0:0"] + [f"tc:13d4:{rc:x}" for rc in checks]
    require(not result and d.io == expected and not d.reads and f.state["events"] == events
            and not f.state["case"]["check"] and steps == ["049819"]*(len(checks)-1)
            and f.b(disp+0x192e) == 1 and not f.b(disp+0x1932),
            f"Contrôle négatif {checks}/{gated} {steps} {core.trace(d)} {f.state['events']}")


def policy_cases(d, disp, frame, steps, sub, reset):
    count = 0
    for flags in range(4):
        for bits in range(16):
            reset()
            f.wb(disp+0x1915, flags & 1)
            f.wb(disp+0x1917, flags >> 1)
            config = (bits & 1) | ((bits & 6) << 1) | ((bits & 8) << 28)
            f.wd(f.q(f.GPU+0x6b48)+0x20, config)
            for word in (frame[0x619498], 0xa5a5ffff):
                bank = frame.copy()
                bank[0x619498] = word
                for save in (True, False):
                    for post in (False, True):
                        console(d, steps, sub, disp, frame, bank, save, post)
                    enabled = (bits & 7) & (flags | (0 if save else 4))
                    expected = (word & ~0x8814) | (0x8000 if save else 0) | (0x800 if enabled else 0)
                    require(bank[0x619498] == expected, "Champ VGA partagé après VT")
                count += 1
    print(f"CHAMPS_CONSOLE_580=PASS CYCLES={count} CONFIGURATION=SIMULEE RAPPELS_OS=NON")


def wait_guards(d, disp, steps, reset, sleep):
    # _nv024937rm: a blocked wait, recursion, and a skipped service
    # are distinct outcomes. None consumes the pending request.
    for offset in (0x1930, 0x1931, 0x1932, None, 0x908):
        reset()
        sleep.clear()
        if offset == 0x908:
            f.wd(f.GPU+offset, f.d(f.GPU+offset) | 0x100)
        elif offset is not None:
            f.wb(disp+offset, 1)
        begin(d, steps, [])
        result = f.call("_nv024937rm", f.GPU, disp) & 0xffffffff
        if offset == 0x908:
            expected, events = 0, []
        elif offset is None:
            expected, events = 0x10005, ["ts:0:0"]
        else:
            expected, events = 0xffff, ["ts:0:0", "e:ea2b7ac:13ba0000", "A:13ba"]
        require(result == expected and not d.io and not steps and f.b(disp+0x192e) == 1
                and f.state["events"] == events and sleep == ([False] if offset is None else []),
                f"Garde attente {offset} {result:x} {sleep} {f.state['events']}")
    print("GARDES_ATTENTE_580=5/5 SANS_SOMMEIL=10005 REENTREE=ffff SAUT=0 DEMANDE_CONSERVEE=OUI")


@patch.dict(f.HANDLERS, {"os_semaphore_may_sleep": None})
def verify(d, disp, ctx, record, calls, frame, cases, closes, cycle):
    steps, sleep = [], []
    allowed = False

    def may_sleep(*_):
        if not allowed:
            sleep.append(False)
        return int(allowed)

    owner = core.caller(d, disp) if cycle else None
    sub = setup(d, disp, steps, may_sleep)
    top = f.state["heap"]
    heap = bytes(f.cpu.mem_read(f.HEAP, top-f.HEAP))
    objects = bytes(f.cpu.mem_read(f.OBJ, f.OBJ_SIZE))

    def reset():
        f.cpu.mem_write(f.HEAP, heap)
        f.cpu.mem_write(f.OBJ, objects)
        f.state["heap"] = top
        calls.clear()

    wait_guards(d, disp, steps, reset, sleep)
    allowed = True
    policy_cases(d, disp, frame, steps, sub, reset)
    if cycle:
        from emulate_irq_return import verify_irq
        loops, single, irq, samples, managed, saved = cycle
        if managed:
            from emulate_pmc_service import verify_pmc
            verify_pmc(d, disp, ctx, record, calls, frame, managed, single, owner, steps, sub, reset, samples, saved)
        verify_irq(d, disp, calls, frame, irq, steps, sub, reset, samples)
        core.mock_irq(d, disp)
        from emulate_mask_cycle import verify_cycle
        verify_cycle(d, disp, ctx, record, calls, frame, loops, single, owner, steps, sub, reset)
    reset()
    from emulate_recovery import run
    run(d, disp, ctx, record, calls, frame, cases, closes, steps, sub, reset)

    for checks, gated in (((0x65,), False), ((0, 0x65), False), ((0x65,), True)):
        reset()
        pending(d, disp, steps, frame, checks, gated)
        require(not calls, "Traitement inattendu pendant l'attente")
    print("ATTENTE_580=PASS EXPIRATIONS=3 CODE=0 DEMANDE_EN_ATTENTE=OUI TRAITEMENT=NON")

    reset()
    alternate(d, disp, steps, frame)
    require(not calls, "Retour par une autre branche")
    print("BRANCHE_ALTERNATIVE_580=PASS DEMANDE_EFFACEE=OUI ENTREE_023679=NON FIN=NON_TESTEE")

    counts = Counter()
    differences = {}
    from repli_capture import DETAIL
    frozen = all(r in frame for r in DETAIL)
    for order, inputs, outputs, io, log in cases:
        *args, first, second = (int(v, 16) for v in inputs.split(","))
        expected = tuple(int(v, 16) for v in outputs.split(","))
        require(args[0] == 0 and expected[2] == 1 and log.startswith("ts:0:0"), "Profil du retour")
        vector = (order, *args, first, second)
        require(not counts[vector], "Scénario répété")
        counts[vector] += 1
        reset()
        bank = frame.copy()
        for post in (False, True):
            console(d, steps, sub, disp, frame, bank, True, post)

        def dispatch():
            rc = f.call("_nv024937rm", f.GPU, disp) & 0xffffffff
            require(rc == 0 and not f.b(disp+0x1932) and
                    steps == ["023679", "041460", ("exit", expected[0]), "notify", "049819"],
                    f"Traitement de l'événement {steps}")
            return steps[2][1]

        for phase in order.split("_"):
            if phase == "pre":
                console(d, steps, sub, disp, frame, bank, False, False)
            else:
                begin(d, steps, (int(x.split(":")[2], 16) for x in io.split(",") if x.startswith("r:")), [0])
                core.restore(f, disp, record, ctx, args, expected, calls, output_type=2, dispatch=dispatch)
                require(not d.reads and core.trace(d) == io and not f.state["case"]["check"]
                        and f.state["events"] == ["ts:0:0", *log.split(","), "tc:13d4:0"],
                        f"Écart Rust/580 {order} {args} {f.state['events']}")
                flagged = int(bool(first & 16))
                require(f.b(disp+0x2ab0) == f.b(f.q(disp+0x19e0)+0x6e0) == flagged,
                        "Indicateurs de la tête 0")
                if frozen:
                    reads = [(reg, val) for op, reg, val in d.io if op == "r" and reg in DETAIL]
                    if reads == [(r, frame[r]) for r in DETAIL]:
                        require(not any(op == "w" and r == DETAIL[-1] for op, r, _ in d.io),
                                "Écriture de tête après une seule lecture")
                        counts[order, "frozen"] += 1
                counts[order, "head"] += sum(op == "w" and r == 0x616308 for op, r, _ in d.io)
                counts[order, "busy"] += ("w", 0x611700, 0x80000530) in d.io
                counts[order, "idle"] += ("w", 0x611700, 0) in d.io
                apply_vga(bank, d.io)
        console(d, steps, sub, disp, frame, bank, False, True)
        diff = {r: bank[r] for r in VGA if bank[r] != frame[r]}
        wanted = ({0x619e08: 0, 0x619494: frame[0x619494] & ~8} if order == "event_pre" else
                  {0x619e0c: 0, 0x619480: frame[0x619480] | 0x4000})
        if frame[0x619498] & 0x8814:
            wanted[0x619498] = frame[0x619498] & ~0x8814
        require(diff == wanted, f"Écarts VGA {order} {diff}")
        counts[order] += 1
        differences[order] = diff
    for order in ("event_pre", "pre_event"):
        require((counts[order], counts[order, "busy"], counts[order, "idle"], counts[order, "head"])
                == (288, 48, 48, 192),
                "Couverture des références Core")
        fields = ",".join(f"{r:06x}={v:08x}" for r, v in differences[order].items())
        print(f"ORDRE_SIMULE={order} RUST_580=288/288 PORT_ZERO_CONSERVE=48 BIT31_INJECTE_CONSERVE=48 "
              f"ECRITURE_TETE_SIMULEE=192 VGA_IDENTIQUE=NON ECARTS={fields}")
    if frozen:
        matching = sum(counts[order, "frozen"] for order in ("event_pre", "pre_event"))
        expected = 48 if all(frame[r] == 0 for r in DETAIL[:-1]) and frame[DETAIL[-1]] in (0, 1, 256, 257) else 0
        require(matching == expected, "Couverture des six lectures complémentaires")
        print(f"DETAIL_ET_TETE_SI_INCHANGES={matching}/576 ACQUITTEMENT=SIMULE")
    print("RETOUR_PHYSIQUE=NON_TENTE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT")

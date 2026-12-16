"""Private, CPU-only 0208 initialization blocks and class selection.

Exercise selected blocks of _nv024895rm, then check the class, head
and event paths independently. No OS services or physical I/O.
"""
from classe_capture import CASES, CLASSES, METHODS, ids as decode
from core_capture import REGS, render
from emulate_sor1 import f
from emulate_return_sequence import begin
from replay_engine_cache import require

HEADS = tuple(0x610038+0x800*h for h in range(4))


def archived(scan, operands):
    words = dict(scan["rows"])
    heads = [tuple(words[b+0x21+16*h] for h in range(4)) for b in (0x500, 0x600)]
    require(heads[0] == heads[1] and len(scan["samples"]) == 2
            and all(mask & 15 == 15 for _, mask, _ in scan["samples"]),
            "Relevé des quatre têtes incomplet ou variable")
    return dict(zip(HEADS+REGS, heads[0]+operands, strict=True))


def block(disp, start, end):
    text = f.BASES[".text"]
    require(f.q(disp+0x1c8) == f.by_name["_nv024895rm"] == text+0x358c10,
            "Adresse de l'initialisation GP104")
    for reg, value in ((f.UC_X86_REG_R12, f.GPU), (f.UC_X86_REG_R15, disp),
                       (f.UC_X86_REG_RSP, f.STACK+0xf0000), (f.UC_X86_REG_RBP, f.STACK+0x80000)):
        f.cpu.reg_write(reg, value)
    f.cpu.emu_start(text+start, text+end, count=20000)
    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text+end, "Branche initiale différente")


def request(d, disp, steps, frame, expired):
    # _nv023820rm reads channel 0 and takes the +1360 branch. For the
    # zero-output argument of this call, only +2be0 records the old gate.
    f.wb(disp+0x2be0, 0)
    reads = [frame[0x610490], frame[0x6194e8], 0x802]
    log = ["ts:0:0"]
    if expired:
        log.extend(["tc:ef:65", "e:efb0da6:f11000", "e:efb0da6:1be0000"])
    else:
        reads.append(0x800)
        log.extend(["tc:ef:0"]*2)
    begin(d, steps, reads, [0x65] if expired else [0, 0])
    block(disp, 0x358dc5, 0x358ec6 if expired else 0x358e00)
    io = [("r", 0x610490, reads[0]), ("r", 0x6194e8, reads[1]), ("w", 0x6194e8, 0)]
    io.extend(("r", 0x6194e8, v) for v in reads[2:])
    require(not d.reads and d.io == io and f.state["events"] == log and not f.state["case"]["check"]
            and steps == ([] if expired else ["049819"]*2) and f.b(disp+0x2be0) == 1
            and (not expired or f.cpu.reg_read(f.UC_X86_REG_R8) & 0xffffffff == 0x65),
            f"Sortie VGA initiale {d.io} {f.state['events']} {steps}")


def save(d, disp, steps, data):
    ctx = f.q(f.q(disp+0x19d8)+8)
    f.wd(ctx+0x49f0, 0xdead5eed)
    f.wd(ctx+0x49f4, 0xdead5eed)
    begin(d, steps, [*(data[r] for r in HEADS), data[0xe2f4]])
    block(disp, 0x358e51, 0x358e6a)
    trace = []
    for reg in HEADS:
        trace.extend([("r", reg, data[reg]), ("w", reg, (data[reg] & 0xff000000) | 0x78)])
    trace.append(("r", 0xe2f4, data[0xe2f4]))
    require(d.io == trace and not d.reads and not f.state["events"] and not steps
            and f.d(ctx+0x49f0) == 0xa0 and f.d(ctx+0x49f4) == (data[0xe2f4] >> 24 & 7),
            "Sauvegarde du champ commun")


def prepare(d, disp, steps, data, trace=None):
    request(d, disp, steps, data, False)
    if trace:
        trace(d.io)
    ids = None
    if CLASSES[0] in data:
        raw = [data[r] for r in CLASSES]
        begin(d, steps, raw)
        block(disp, 0x358e00, 0x358e12)
        require(not d.reads and not steps and not f.state["events"]
                and d.io == [("r", r, data[r]) for r in CLASSES], "Lecture des classes avant sauvegarde")
        ids = decode(raw)
        if trace:
            trace(d.io)
    save(d, disp, steps, data)
    if trace:
        trace(d.io)
    return ids


def verify(d, disp, ctx, calls, data, steps, reset):
    for slot, name in ((0x12f8, "023820"), (0x1360, "023613"), (0x248, "023736"),
                       (0xd50, "024801"), (0xd40, "023468"), (0x1d8, "022703")):
        require(f.q(disp+slot) == f.by_name["_nv"+name+"rm"], "HAL de préparation")
    reset()
    request(d, disp, steps, data, True)
    priorities(d, disp, data, steps, reset)
    e600_policy(d, disp, ctx, data, steps, reset)
    classes(d, disp, ctx, calls, data, steps, reset)
    for i in range(65):
        reset()
        f.call(f.q(disp+0xdd0), f.GPU, disp)
        frame = data.copy()
        if i < 64:
            for j, r in enumerate((0xe2f0, 0xe2f4)):
                frame[r] = frame[r] & ~0x07000000 | ((i >> (3*j)) & 7) << 24
            frame[HEADS[0]] = i << 24 | 0xabcdef
        save(d, disp, steps, frame)
        raw = [frame[r] for r in REGS]
        after = [(raw[0] & ~0xffc) | 0x18,
                 (raw[1] & ~0x07000000) | (raw[2] & 0x07000000) | 0x08000040,
                 raw[2] | 0x08000040, raw[3] & ~0x00e000e0]
        begin(d, steps, raw[1:])
        f.call(f.q(disp+0xd50), f.GPU, disp, ctx+0x4a00, 0)
        trace = [pair for r, old, new in zip(REGS[1:], raw[1:], after[1:], strict=True)
                 for pair in (("r", r, old), ("w", r, new))]
        require(d.io == trace and not d.reads and not f.state["events"], f"Restitution des champs {i} {d.io}")
    print(f"INIT_CORE_580=65/65 CHAMP_E2F4={f.d(ctx+0x49f4)} "
          f"XOR_APRES_INIT_SIMULE={render([a ^ b for a, b in zip(raw, after, strict=True)])} "
          "EXPIRATION_AVANT_CLASSES=65")


def classes(d, disp, ctx, calls, data, steps, reset):
    archived = all(r in data for r in CLASSES + METHODS)
    require(archived or not any(r in data for r in CLASSES + METHODS), "Profil de classe incomplet")
    inputs = list(CASES)
    if archived:
        inputs.append(tuple(data[r] for r in CLASSES))
    for raw in inputs:
        reset()
        f.call(f.q(disp+0xdd0), f.GPU, disp)
        for i in range(4):
            f.wd(ctx+0x54+4*i, 0xdead5eed)
        ids = decode(raw)
        present = 0x280 in ids
        begin(d, steps, [*raw, *([0x280] if present else [])])
        block(disp, 0x358e00, 0x358e12)
        table = [f.d(ctx+0x54+4*i) for i in range(4)]
        require(table == ids+[0xdead5eed]*(3-len(ids))+[len(ids)], f"Liste de classes {table}")
        kd = f.q(f.GPU+0x1f58)
        rc = f.call(f.q(kd+0x120), f.GPU, kd, 0x9870) & 0xffffffff
        io = [("r", r, word) for r, word in zip(CLASSES, raw, strict=True)]
        if present:
            io.append(("r", 0x61000c, 0x280))
        log = [] if present else ["e:efb0da6:4901000" if ids else "e:efb0da6:46d0000"]
        require(not d.reads and not steps and d.io == io and f.state["events"] == log
                and rc == (0 if present else 0xffff) and calls == ([0] if present else [])
                and f.b(ctx+0x64) == present and f.d(ctx+0x68) == 0x280*present,
                f"Classe 9870 {ids} {rc:x} {calls} {d.io} {f.state['events']} {steps}")
    print("CLASSE_9870_580=27/27 LISTE_ARCHIVEE="+(render(ids) if archived else "NON")
          +f" ADMISE_DANS_ARCHIVE={int(present) if archived else 'INCONNU'}")
    for active in (0, 1):
        reset()
        f.wb(disp+0x1914, active)
        regs = []
        dest = {}
        for h in range(4):
            regs.extend([0x612004, *(r+0x800*h for r in (0x616104, 0x616108, 0x61610c))])
            for i, base in enumerate((0x120+0x178*h, 0xc54+0x100*h)):
                for j in range(2):
                    reg = METHODS[4*h+2*i+j]
                    dst = ctx+0xb70+base+4*j
                    word = data.get(reg, 0x80000000 | reg)
                    f.wd(dst, word ^ 0xffffffff)
                    if i and active:
                        word ^= 0xffffffff
                    else:
                        regs.append(reg)
                    dest[dst] = word
        io = [("r", r, data.get(r, 0x80000000 | r)) for r in regs]
        begin(d, steps, [v for _, _, v in io])
        require(f.q(disp+0x9a8) == f.by_name["_nv024350rm"], "HAL des méthodes Core")
        f.call(f.q(disp+0x9a8), f.GPU, disp, ctx+0xb70)
        require(not d.reads and not steps and d.io == io and not f.state["events"]
                and all(f.d(k) == v for k, v in dest.items()), f"Copie des méthodes {active} {d.io}")
    print("METHODES_580=2/2 MOTS_COPIES=16,8 SOURCE="+("ARCHIVE" if archived else "SIMULATION"))
    require(not archived or present, "Classe 0280 absente de la liste archivée, cycles Core refusés")


def priorities(d, disp, data, steps, reset):
    # _nv024937rm -> _nv024292rm -> _nv023682rm. Exercise the real
    # acknowledgement and snapshot, stopping at each branch entry.
    require(f.q(disp+0x310) == f.by_name["_nv024292rm"]
            and f.q(disp+0x318) == f.by_name["_nv024491rm"]
            and f.q(disp+0x900) == f.by_name["_nv024208rm"], "HAL des événements")
    text = f.BASES[".text"]
    poll = data[0x6100ac]
    require(poll == 0x100 and data[0x6194e8] == 0x803, "Profil du superviseur initial")
    for mask in range(8):
        for gate, lost in ((0x803, False), (0x800, False), (0x800, True)):
            reset()
            word = poll | mask
            io = [("r", 0x6100ac, word)]
            end = 0x357a30
            flags = [0]*3
            log = ["ts:0:0"]
            if mask:
                bit = mask & -mask
                event = bit.bit_length()-1
                io.extend([("r", 0x6100ac, word ^ bit if lost else word),
                           ("w", 0x6100ac, bit), ("r", 0x6101d0, 0)])
                io.extend(("r", 0x6101d4+0x800*h, 0) for h in range(4))
                if lost:
                    log.extend(["e:e47519f:9a0000", "A:9a"])
                if event == 0:
                    vga = data[0x619494]
                    io.extend([("r", 0x619494, vga)]*2+[("w", 0x619494, vga & ~8)])
                io.append(("r", 0x6194e8, gate))
                end = 0x354a2a if gate == 0x803 else (0x354b46, 0x354c11, 0x354bf0)[event]
                flags[event] = int(gate == 0x800)
            begin(d, steps, (v for op, _, v in io if op == "r"))
            for reg, value in ((f.ARGS[0], f.GPU), (f.ARGS[1], disp),
                               (f.UC_X86_REG_RSP, f.STACK+0xefff8), (f.UC_X86_REG_RBP, f.STACK+0x80000)):
                f.cpu.reg_write(reg, value)
            f.cpu.emu_start(f.by_name["_nv024937rm"], text+end, count=30000)
            require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text+end and not d.reads and not steps
                    and f.b(disp+0x192e) and [f.b(disp+0x1930+i) for i in range(3)] == flags
                    and d.io == io and f.state["events"] == log,
                    f"Entrée du superviseur {mask} {gate:x} {lost} {d.io} {f.state['events']}")
    print("PRIORITES_580=24/24 EVENEMENTS_SIMULES=0,1,2 PERTE_ENTRE_LECTURES=7 FIN=NON_TESTEE")


def e600_policy(d, disp, ctx, data, steps, reset):
    # _nv023742rm -> _nv023771rm. Resume immediately after the config
    # lookup. No OS settings are read or changed. Test both initial bytes.
    text = f.BASES[".text"]
    require(f.by_name["_nv023771rm"] == text+0x2e3120, "Bloc de configuration")
    raw = data[0xe600]
    for initial in (0, 1):
        for status, value in ((0, 0), (0, 1), (0, 2), (1, 0), (1, 1)):
            reset()
            f.call(f.q(disp+0xdd0), f.GPU, disp)
            f.wb(disp+0x1966, initial)
            bp = f.STACK+0x80000
            f.wd(bp+0x20, value)
            for reg, word in ((f.UC_X86_REG_RBP, bp), (f.UC_X86_REG_RBX, disp), (f.UC_X86_REG_RAX, status)):
                f.cpu.reg_write(reg, word)
            f.cpu.emu_start(text+0x2e3752, text+0x2e3761, count=10)
            keep = initial if status else int(value == 1)
            require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text+0x2e3761 and f.b(disp+0x1966) == keep,
                    "Option de la fermeture")
            begin(d, steps, [raw])
            f.call("_nv024804rm", f.GPU, disp, ctx+0x4a00, 0)
            target = raw if keep else raw & ~0x00e000e0
            require(not steps and not d.reads and not f.state["events"]
                    and d.io == [("r", 0xe600, raw), ("w", 0xe600, target)], "Traitement de E600")
    print(f"OPTION_E600_SIMULEE=10/10 SI_0={raw & ~0x00e000e0:08x} SI_1={raw:08x} OPTION_REELLE=INCONNUE")

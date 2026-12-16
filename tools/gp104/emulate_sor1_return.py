"""GP104 Core release and VGA return, entirely inside Unicorn.

The report supplies pre-ACK samples only. No driver device, PCI or MMIO
backend. Only the explicit reuse group preserves its software table
across cycles. Hardware replies after the initial sample are synthetic.
"""
from collections import Counter

import report
from replay_engine_cache import require, rust_check


def trace(d):
    return ",".join(op if r is None else f"{op}:{r:x}:{v:x}" for op, r, v in d.io) or "-"


def mock_irq(d, disp):
    f = d.f

    def irq(gpu, owner, flag, *_):
        require((gpu, owner) == (f.GPU, disp) and flag in (0, 1), "Service IRQ Core")
        d.io.append(("irq" if flag else "setup", None, None))
        return 0

    d.hook(f.q(disp+0x1b8), irq)
    f.cpu.ctl_flush_tb()


def fixtures(d, disp, topo, *, stub_irq=True):
    f = d.f
    for slot, name in ((0x1b8, "024662"), (0x1e0, "024775"), (0x1f8, "023865"),
                       (0x298, "023025"), (0x2e8, "022816"), (0x4f8, "022648"),
                       (0x4a0, "023476"), (0x4a8, "023472"), (0x4b0, "023366"),
                       (0xdd0, "023747"),
                       (0x438, "024227"), (0x508, "023824"), (0x510, "023815"),
                       (0x520, "023172"), (0x528, "023176"), (0x630, "023150"),
                       (0x6a8, "025106"), (0x6b0, "023975"), (0x7f0, "024002"),
                       (0x888, "024721"), (0xd68, "022776"), (0xf00, "025040"),
                       (0xf08, "025028"), (0x1178, "023166"), (0x1180, "024151"),
                       (0x13c0, "023679")):
        require(f.q(disp+slot) == f.by_name["_nv"+name+"rm"], f"Liaison EVO {slot:x}")
    require([f.b(f.GPU+i) for i in (0x915, 0x917, 0x918, 0x919, 0x926, 0x929)]
            == [1, 0, 0, 0, 0, 0] and not f.b(disp+0x1940), "Profil de fermeture Core")
    # The FIFO harness models _nv031395rm as a single GPU.
    f.wd(f.GPU+0xcac, 0)
    f.wq(f.by_name["_nv029075rm"], f.allocate(0x400))
    f.wq(f.q(f.by_name["_nv029075rm"])+0x210, f.allocate(0x100))
    f.wq(f.GPU+0x1f48, f.allocate(0x400))
    f.wd(f.GPU+0xcb0, 0)
    f.wq(disp+0x1eb0, f.allocate(0x400))
    # DISP+1ed8 is also passed to _nv022725rm. Its 0x373570 clear
    # covers [0x458, 0x540). Leave space for a trailing test canary.
    peer = f.allocate(0x580)
    f.wq(disp+0x1ed8, peer)
    platform = f.allocate(0x200)
    f.wq(f.GPU+0x1e78, platform)
    f.wq(platform+0x150, f.STOP+0x690)
    meta = f.allocate(0x100)
    f.wq(meta, f.by_name["_nv003093rm"])
    f.wq(meta+0x58, f.STOP+0x680)
    f.wq(topo.device, meta)
    f.wq(topo.device+0x98, topo.device)

    def heads(gpu, obj, out, *_):
        require((gpu, obj) == (f.GPU, platform) and f.STACK < out < f.STACK+0x100000,
                "Service de comptage des têtes")
        f.wb(out, 1)
        d.io.append(("heads", None, None))
        return 0

    def output_type(obj, *_):
        require(obj == topo.device, "Objet de sortie inattendu")
        d.io.append(("type", None, None))
        return 3

    def bus(base, a, b, reg, value, flag):
        require((base, a, b, flag) == (f.GPU+0x4120, 0, 0, 0), "Service de bus inattendu")
        d.io.append(("bus", reg, value))
        return 0

    if stub_irq:
        mock_irq(d, disp)
    d.hook(f.STOP+0x690, heads)
    d.hook(f.STOP+0x680, output_type)
    d.hook(f.by_name["_nv053913rm"], bus)
    for i, slot in enumerate((0xb8, 0x278)):
        def finish(gpu, obj, *_, slot=slot):
            require((gpu, obj) == (f.GPU, peer), "Service de fin de restauration")
            d.io.append((f"sub_{slot:x}", None, None))
            return 0
        addr = f.STOP+0x650+16*i
        f.wq(peer+slot, addr)
        d.hook(addr, finish)

    # Count actual entries, including the table update behind _nv024726rm.
    # This distinguishes a no-op from a request that reached a write.
    calls = []
    for name in ("023176", "024726", "023975", "025106", "023046", "023011",
                 "023166", "025028", "025040", "024002"):
        pc = f.by_name["_nv"+name+"rm"]

        def observe(cpu, *_, name=name):
            require(cpu.reg_read(f.ARGS[0]) == f.GPU and cpu.reg_read(f.ARGS[1]) == disp,
                    f"Propriétaire du service {name}")
            calls.append(name)
        d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, observe, begin=pc, end=pc))
    pc = f.BASES[".text"]+0x359bf9
    require(f.q(f.q(f.GPU+0x1f58)+0x120) == f.by_name["_nv040153rm"] == pc-0x119,
            "Sélection de la classe EVO")

    def inner(cpu, *_):
        calls.append(cpu.reg_read(f.UC_X86_REG_RAX) & 0xffffffff)
    d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, inner, begin=pc, end=pc))
    f.cpu.ctl_flush_tb()
    return calls


def prepare(d, disp, ctx, topo, frame, index):
    # Rebuild +2110 from the four VGA masks. Never use a sampled value
    # as a software object, ID, channel count or pointer. No resolver here.
    from emulate_sor1 import verify_sor1
    f = d.f
    f.wd(topo.dcb+0x188, 0x10 if index < 16 else 0)
    f.wd(topo.device+0xc8, index)
    f.wd(topo.device+0x5ac, 0)
    for h in range(4):
        f.wd(ctx+0x2110+4*h, 0xdead5eed)
        f.wd(disp+0x2a10+4*h, 0xdead5eed)
    mask_regs = [0x619e08+16*h for h in range(4) for _ in range(2)]
    capture = list(report.sor1_registers())[1:289]
    d.io.clear()
    d.reads = [frame[r] for r in mask_regs+capture]
    f.state["events"].clear()
    f.call("_nv025057rm", f.GPU, disp)
    f.call(f.q(disp+0x9a0), f.GPU, disp, ctx+0xb70, 1)
    require(not d.reads and not f.state["events"] and d.io ==
            [("lookup", None, None)]+[("r", r, frame[r]) for r in mask_regs]+
            [("apply", None, None)]+[("r", r, frame[r]) for r in capture],
            "Contexte préalable au retour")
    verify_sor1(ctx, frame)
    for offset in (0x1914, 0x192e, 0x1932, 0x2be0):
        f.wb(disp+offset, 1)


def close(f, disp, record, ctx, link, args, expected, calls):
    active, peer, linked, wrong, full, refs, _, _ = args
    rc, remaining, cleared, released, dropped = expected
    f.wb(record, active)
    f.wq(record+0x50, link if linked else 0)
    f.wd(record+0x68, refs)
    if peer:
        f.wb(record+0x70*peer, 1)
    f.cpu.mem_write(record+0x20, b"\x5a"*48)
    # One type-6 entry. A nonmatching entry still below the channel
    # count is occupied. No free slot exists in that negative control.
    f.wd(ctx+0x50, 1)
    table = [0, 0x20, 6, 0x30 if full else 0x31, 0xabc]
    for j, value in enumerate(table):
        f.wd(ctx+0x44e0+4*j, value)
    result = f.call(f.q(disp+0x520), f.GPU, disp, 77 ^ (wrong & 1), 78 ^ (wrong >> 1),
                    0x987d, 0, stack=(0,)) & 0xffffffff
    route = ["023176"] if released else []
    if (linked and cleared) or (released and not wrong & 1):
        route.extend(["024726", "023975"])
        if dropped:
            route.append("025106")
    if cleared:
        route.append("023011" if released else "023046")
    require(result == rc and calls == route, f"Sortie Core {args} {result:x} {calls}")
    require(f.b(record) == (active and not released) and f.d(record+0x68) == remaining
            and f.q(record+4) == (0 if cleared else (77 | 78 << 32))
            and f.q(record+0x50) == (link if linked else 0)
            and bytes(f.cpu.mem_read(record+0x20, 48)) == bytes([0 if released else 0x5a])*48,
            f"Fiche Core {args}")
    require([f.d(ctx+0x44e0+4*j) for j in range(5)] ==
            ([21, 0, 0, 0, 0xabc] if dropped else table), f"Table Core {args}")
    return rc


def restore(f, disp, record, ctx, args, expected, calls, *, output_type=3, dispatch=None):
    index, head, refs, mark, _ = args
    tail, remaining, mapped = expected
    require([f.d(ctx+0x2110+4*h) for h in range(4)] == [mapped, 0, 0, 0], "Masque DCB avant retour")
    f.wd(record+0x68, refs)
    f.wb(record+0x58, mark)
    route = []
    for kind, channel in ((2, head+1), (4, head+5)):
        slot = record+0x70*channel
        rc = f.call("_nv024007rm", f.GPU, disp, kind, head, 1, 1, stack=(1, 0, 0))
        require(not rc & 0xffffffff and f.b(slot+0x59) == f.b(slot+0x58) == f.d(slot+0x68) == 1,
                f"Référence différée {channel}")
        route.append("023166")
    if mark == 1:
        route.append("023011")
    route.extend(["023166", "023011"]*2+["025028", "025040", "024002"])
    # The direct fixture and the event-driven one both leave +45998 clear.
    require(f.d(disp+0x45998) == 0, "Mode de restauration inconnu")
    eax = (f.call(f.q(disp+0x13c0), f.GPU, disp, 0, 0) if dispatch is None else dispatch()) & 0xffffffff
    require(eax == tail and calls == route and not any(f.b(disp+i) for i in (0x1914, 0x192e, 0x2be0))
            and [f.d(disp+0x2a10+4*h) for h in range(4)] == [output_type if index < 16 else 1, 1, 1, 1],
            f"Retour des têtes {args} {calls}")
    for i in range(21):
        slot = record+0x70*i
        require(f.d(slot+0x68) == (0 if i else remaining) and not f.b(slot+0x59)
                and f.b(slot+0x58) == (mark if not i and mark != 1 else 0), "Références restantes")
    return eax


def caller(d, disp):
    """Single-GPU owner for _nv040067rm and _nv040147rm, synthetic handles."""
    f = d.f
    require(f.q(f.GPU+0x1f70) == disp and not f.q(f.GPU+0x2068)
            and not f.q(f.GPU+0x20f8) and not f.d(f.GPU+0xc9c), "Profil appelant Core")
    owner, proxy, node, client, state, helper = [f.allocate(0x200) for _ in range(6)]
    f.wq(owner+0x140, proxy)
    f.wq(proxy+0x48, node)
    f.wq(node, client)
    f.wd(client+0x48, 77)
    f.wd(node+0x10, 78)
    f.wd(node+0x11c, 0x987d)
    f.wq(owner+0x158, state)
    f.wq(state+0xe0, f.GPU)
    f.wb(state+0xf8, 1)
    f.wq(owner+0x178, helper)
    f.wd(owner+0x184, 0)

    def next_gpu(mask, *_):
        require(mask == 0, "Autre GPU dans la simulation")
        return 0

    d.hook(f.by_name["_nv031424rm"], next_gpu)
    f.cpu.ctl_flush_tb()
    return owner


def initialize(f, disp, ctx, mode, args, expected, calls, counts, ids):
    # _nv023747rm supplies the channel count and the real sentinel.
    # Poison the entire table before each call, including its spare half.
    f.cpu.mem_write(ctx+0x44e0, b"\xab"*(32*20))
    f.call(f.q(disp+0xdd0), f.GPU, disp)

    require([f.d(ctx+i) for i in (0x48, 0x4c, 0x50)] == [21, 13, 32]
            and not f.b(ctx+0x64) and occupancy(f, ctx) == 0, "Initialisation du contexte 0208")
    if ids is None:
        f.wd(ctx+0x54, 0x280)
        f.wd(ctx+0x60, args[1] if mode == "class" else 1)
    else:
        require(mode == "cycle" and 0x280 in ids and f.d(ctx+0x60) == len(ids)
                and [f.d(ctx+0x54+4*i) for i in range(len(ids))] == ids, "Liste des classes avant ouverture")
    kd = f.q(f.GPU+0x1f58)
    rc = f.call(f.q(kd+0x120), f.GPU, kd, 0x9870) & 0xffffffff
    if mode == "class":
        _, present, first, last = args
        require(rc == expected[0] and calls == ([expected[1]] if present else [])
                and f.b(ctx+0x64) == present and f.d(ctx+0x68) == 0x280*present,
                f"Classe 9870 {args} {calls}")
        counts["masked"] += bool(first or last) and rc == 0 and f.b(ctx+0x64) == 1
        return
    require(rc == 0 and calls == [0] and f.b(ctx+0x64) == 1 and f.d(ctx+0x68) == 0x280,
            "Ouverture de classe")
    calls.clear()


def occupancy(f, ctx):
    mask = 0
    for i in range(32):
        slot = tuple(f.d(ctx+0x44e0+20*i+4*j) for j in range(4))
        require(slot in ((21, 0, 0, 0), (0, 0x20, 6, 0x31)), f"Entrée EVO inattendue {i}")
        if not slot[0]:
            mask |= 1 << i
    return mask


def lifecycle(f, disp, ctx, record, owner, mode, args, expected, calls, counts, *, opening=(), ids=None,
              push=0x45678000, put=0x18):
    reuse = mode == "reuse"
    if not reuse or args == (0,):
        initialize(f, disp, ctx, mode, args, expected, calls, counts, ids)
    if mode == "class":
        return
    peer, errors = (0, 0) if reuse else args
    f.wb(record+0x40, int(errors != 4))
    f.wq(record+0x28, 0xffc)
    f.wd(record+0x30, 2)
    f.wq(record+0x38, push)
    f.wd(record+0x68, 1)
    # +508 tests the active byte. The inactive path runs _nv022645rm
    # and +4f8. On this single GPU, failure bypasses multi-GPU cleanup.
    kd = f.q(f.GPU+0x1f58)
    rc = f.call("_nv040067rm", kd, owner, 0, 0, put, 0, stack=(0,)) & 0xffffffff
    if errors >= 3:
        require(rc == expected[0] and calls == (["023011", *opening] if errors == 3 else [])
                and not f.b(record) and not f.q(record+4) and not f.b(record+0x40)
                and occupancy(f, ctx) == 0, "Échec de construction Core")
        return
    require(rc == 0 and calls == ["023011", *opening, "024726", "023975", "025106"]
            and f.b(record) == 1 and not f.d(record+0x68) and not f.q(record+0x50)
            and [f.d(record+4*i) for i in range(1, 6)] == [77, 78, 0x987d, 3, 0]
            and occupancy(f, ctx) == (expected[1] if reuse else 0xffff), "Création et table Core")
    calls.clear()
    if peer:
        f.wb(record+0x70*peer, 1)
    rc = f.call("_nv040147rm", kd, owner) & 0xffffffff
    require(rc == expected[0] and f.b(record) == bool(peer), f"Fin du cycle {args} {rc:x}")
    if peer:
        require(not calls and occupancy(f, ctx) == 0xffff and f.q(record+4) == (77 | 78 << 32),
                "Fermeture malgré un autre canal")
        counts["other"] += 1
    else:
        require(calls == ["023176", "024726", "023975", "025106", "023011"] and not f.q(record+4)
                and occupancy(f, ctx) == (expected[2] if reuse else 0xfffe), "État après fermeture")
        if reuse:
            missing = f.state["events"].count("e:e7a9ab9:3fa1110")
            counts["short"] += bool(missing)
            counts["skipped"] += missing
        else:
            counts["partial"] += 1


def controls(words):
    """Require both observations of all nine channels, in EVO channel order."""
    def sample(b):
        return [words.get(b+8)]+[words.get(b+offset+32*h) for offset in (0x24, 0x2c) for h in range(4)]
    first = sample(0x700)
    if first == sample(0x800) == [0x48070088]+[0x40000088]*8:
        return first
    return None


def evo_inputs(words, channels):
    """Only reuse the stable EVO extension of a matching SOR1 capture.

    The calling replay has already checked the legacy routes, both SOR1
    contexts and the nine plane controls. Never fill gaps from a fixture.
    """
    frames = []
    offset = len(tuple(report.sor1_registers()))
    for base in (0x900, 0xb00):
        start = base + offset
        values = tuple(words.get(start+i) for i in range(len(report.EVO_REGS)))
        if any(v is None or not 0 <= v < 0xffffffff or v >> 20 == 0xbad for v in values):
            return None
        if (values[:3] != values[-3:][::-1] or values[3:12] != tuple(channels)
                or any(word & 1 for word in values[12:20]) or any(values[20:29])):
            return None
        frames.append(values)
    selector, count, vga = frames[0][:3]
    if frames[0] == frames[1] and selector == 0x280 and count & 15 == 4:
        return selector, count, vga
    return None


def verify(frame, words):
    from emulate_sor1_dcb import Topology, supported
    channels = controls(words)
    if not channels or not supported(frame):
        print("RETOUR_CONSOLE_580_RUST=HORS_PROFIL_OU_VARIABLE")
        return
    evo = evo_inputs(words, channels)
    if evo is None:
        print("RETOUR_CONSOLE_580_RUST=EVO_ABSENT_OU_HORS_PROFIL VRAM=REFUSEE")
        return
    from emulate_sor1 import construct, f, Legacy, bindings
    sampled = {0x61000c: evo[0], 0x612018: evo[1]}
    heads = [frame[0x619e00+16*h+off] for h in range(4) for off in (4, 8, 12)]
    rows = rust_check("emulate_sor1_return.rs", [*channels, frame[0x619480], *evo, *heads]).decode().splitlines()
    counts = Counter()
    seen = set()
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp, _, _ = bindings(d, topology=True)
        vga = f.q(disp+0x1a70)
        require(vga == d.vga and f.q(vga+0x50) == f.by_name["_nv060357rm"]
                and f.q(vga+0x58) == f.by_name["_nv060423rm"], "Accesseurs VGA du Core")
        # +d68 uses +4a00. Replace the smaller capture-only context.
        ctx, record, link = f.allocate(0x8000), f.allocate(21*0x70), f.allocate(0x100)
        f.wq(f.q(disp+0x19d8)+8, ctx)
        f.wq(ctx+0x40, record)
        f.wq(ctx+0x4760, f.allocate(21*0xc0))
        f.wd(ctx+0x48, 21)
        topo = Topology(d, disp, ctx)
        calls = fixtures(d, disp, topo)
        owner = caller(d, disp)
        # Isolate all cases except the explicit sequence of 33 cycles.
        top = f.state["heap"]
        heap = bytes(f.cpu.mem_read(f.HEAP, top-f.HEAP))
        objects = bytes(f.cpu.mem_read(f.OBJ, f.OBJ_SIZE))
        for row in rows:
            mode, inputs, outputs, io, log = row.split()
            args = tuple(int(v, 16) for v in inputs.split(","))
            expected = tuple(int(v, 16) for v in outputs.split(","))
            require((mode, args) not in seen, "Doublon de scénario")
            seen.add((mode, args))
            if mode == "reuse":
                require(args == (counts["reuse"],), "Ordre des réouvertures Core")
            if mode != "reuse" or args == (0,):
                f.cpu.mem_write(f.HEAP, heap)
                f.cpu.mem_write(f.OBJ, objects)
                f.state["heap"] = top
            if mode in ("owner", "close"):
                f.wd(record+4, 77)
                f.wd(record+8, 78)
                f.wd(record+12, 0x987d)
                f.wd(record+16, 3)
            if mode == "return":
                prepare(d, disp, ctx, topo, frame, args[0])
            d.io.clear()
            calls.clear()
            f.state["events"].clear()
            f.state["checks"] = 0
            f.state["case"]["check"] = [int(x.split(":")[2], 16) for x in log.split(",") if x.startswith("tc:")]
            d.reads = [int(x.split(":")[2], 16) for x in io.split(",") if x.startswith("r:")]
            if mode == "field":
                selector, first, second, bit = args
                require(selector in (0x17, 0x2e) and bit in (0, 1)
                        and d.reads == [first, second] and expected == (0,), "Entrées VGA")
                f.call("_nv060430rm", f.GPU, vga, 0, selector, bit)
                require(not calls, "Effet annexe du sélecteur VGA")
            elif mode in ("class", "cycle", "reuse"):
                lifecycle(f, disp, ctx, record, owner, mode, args, expected, calls, counts)
            elif mode == "owner":
                active, foreign, flags = args
                f.wb(record, active)
                rc = f.call(f.q(disp+0x630), f.GPU, disp, 77 ^ foreign, 3, 0, flags, stack=(0, 0, 0))
                require((rc & 0xffffffff,) == expected and not calls and f.b(record) == active
                        and f.d(record+4) == 77, f"Propriétaire Core {args}")
            elif mode == "close":
                rc = close(f, disp, record, ctx, link, args, expected, calls)
                counts["peer"] += rc == 0xffff
                counts["late"] += rc == 0x65 and not f.b(record)
                counts["lost"] += rc == 0 and "023975" in calls and "025106" not in calls
                counts["noop"] += rc == 0 and not calls
            else:
                require(mode == "return", "Entrée inconnue")
                restore(f, disp, record, ctx, args, expected, calls)
                written = {r: v for op, r, v in d.io if op == "w"}
                require(written[0x619480] == frame[0x619480] | 0x4000
                        and 0x619498 not in written, "Sélecteurs VGA au retour")
                counts["different"] += written[0x619e08] != frame[0x619e08]
                counts["changed_2e"] += written[0x619480] != frame[0x619480]
                counts["both_match"] += all(written[r] == frame[r] for r in (0x619e08, 0x619480))
                counts["busy"] += ("w", 0x611700, 0x80000530) in d.io
            if "023176" in calls:
                # The driver still invokes the setter after the second
                # timeout. Check its inputs independently of the Rust trace.
                field = [(op, value) for op, reg, value in d.io if reg == 0x619498]
                require(field == [("r", evo[2]), ("r", evo[2]), ("w", evo[2] & ~0x8000)],
                        "Champ VGA 0x17 de fermeture différent du profil")
                counts["stops"] += 1
                counts["timeouts"] += expected[0] == 0x65
            if mode != "class":
                require(all(value == sampled[reg] for op, reg, value in d.io
                            if op == "r" and reg in sampled), "Entrée EVO remplacée")
            require(not d.reads and trace(d) == io and not f.state["case"]["check"]
                    and (",".join(f.state["events"]) or "-") == log,
                    f"Divergence {mode} {args} {trace(d)} / {io} {f.state['events']} / {log}")
            counts[mode] += 1
    require((counts["stops"], counts["timeouts"], counts["field"]) == (180, 49, 64)
            and (counts["owner"], counts["close"], counts["return"]) == (24, 384, 408)
            and (counts["reuse"], counts["short"], counts["skipped"]) == (33, 15, 120)
            and (counts["class"], counts["cycle"], counts["masked"], counts["other"], counts["partial"])
            == (6, 25, 3, 20, 3)
            and tuple(counts[k] for k in ("peer", "noop", "late", "lost", "busy", "different"))
            == (144, 84, 48, 30, 68, 384),
            "Couverture du retour Core incomplète")
    print(f"VGA_17_580_RUST=PASS MOT_AVANT_ACK={evo[2]:08x} TETES_BRUT={evo[1]:08x} "
          f"FERMETURES_SIMULEES={counts['stops']} DONT_EXPIRATIONS={counts['timeouts']} "
          "APRES_ACK=NON_MESURE")
    print(f"VGA_RETOUR_580_RUST=PASS CAS={counts['return']} VARIANTES_CHAMPS={counts['field']} "
          f"VGA_2E_AVANT={frame[0x619480]:08x} VGA_2E_DEMANDE_SIMULEE={frame[0x619480] | 0x4000:08x} "
          f"VGA_2E_DIFFERENT={counts['changed_2e']} MASQUE_ET_VGA_2E_IDENTIQUES={counts['both_match']}")
    print("REOUVERTURE_CORE_580_RUST=PASS CYCLES=33 TABLES_INCOMPLETES=15 PAIRES_OMISES=120 "
          "CONTEXTE_LOGICIEL=CONSERVE REPONSES_MATERIELLES=SIMULEES")
    print(f"CLASSE_EVO_580_RUST=PASS CAS={counts['class']} EXPIRATIONS_MASQUEES={counts['masked']} "
          f"CYCLES={counts['cycle']} AUTRES_CANAUX_REFUSES={counts['other']} "
          f"FERMETURES_PARTIELLES={counts['partial']} ENTREES_RESTANTES=15/16")
    print(f"CANAL_CORE_580_RUST=PASS CONTROLES={counts['owner']} FERMETURES={counts['close']} "
          f"REFUS_AUTRE_CANAL={counts['peer']} SUCCES_SANS_ACTION={counts['noop']} "
          f"TIMEOUT_FICHE_EFFACEE={counts['late']} SUCCES_TABLE_PLEINE={counts['lost']}")
    print(f"RETOUR_CONSOLE_580_RUST=PASS CAS={counts['return']} SELECTEUR_DIFFERENT={counts['different']} "
          f"OCCUPE_APRES_RESTITUTION={counts['busy']} VRAM_REFUS={len(rows)-counts['field']} "
          "PROPRIETAIRES_ET_TABLES=SIMULES RESTAURATION_PHYSIQUE=NON_TESTEE")

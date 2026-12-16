"""Join the private DCB, links and EVO archives in Unicorn. No live backend."""
from pathlib import Path
import subprocess

import emulate_sor1_return as core
from emulate_sor1 import f, verify_sor1
from pad_capture import PADS, VGA, RETURN_REGS, parse_links, check_pads
from replay_engine_cache import require, rust_check
import replay_dma
import report


def archived_evo(retour=None, links=None, repli=None, irq_report=None, pmc_report=None, core_report=None, classe_report=None, cycle_report=None):
    state = Path(__file__).resolve().parents[2] / "target/gp104-laboratory"
    scan = {}
    replay_dma.parse((state/"last/result.log").read_text(), (state/"receipt").read_text(),
                     (state/"last/boot").read_text().strip(), scan=scan, surface=True)
    words = dict(scan["surface"])
    frames = []
    for base in (0x900, 0xb00):
        pairs = [(r, words[base+i]) for i, r in enumerate(report.sor1_registers())]
        frame = dict(pairs)
        require(all(frame[r] == v for r, v in pairs), "Relecture SOR variable")
        frames.append(frame)
    channels = core.controls(words)
    evo = core.evo_inputs(words, channels) if channels else None
    require(frames[0] == frames[1] and evo and frame[0x612004] == 0x30700f0f, "Profil EVO")
    # The IRQ decision and the selector 0x17 come from the separate
    # CRTC and EVO sections of the same archive, never from defaults.
    crtc = [tuple(words[base+i] for i in range(10)) for base in (0x709, 0x714, 0x809, 0x814)]
    require(len(set(crtc)) == 1 and crtc[0][:4] == (0x100, 0x803, frame[0x619f00], frame[0x619f04]),
            "Profil CRTC variable ou inattendu")
    frame.update({0x6100ac: crtc[0][0], 0x6194e8: crtc[0][1], 0x619494: crtc[0][4], 0x619498: evo[2]})
    heads = [frame[0x619e00+16*h+off] for h in range(4) for off in (4, 8, 12)]
    args = [*channels, frame[0x619480], *evo, *heads]
    if retour is not None:
        from return_report import compare_report
        with retour.open("rb") as source:
            frame.update(compare_report(source.read(4097).decode("ascii"), links, frame))
        args.extend([frame[0x612b00], frame[0x61c800], frame[0x619494]])
    if repli is not None:
        from repli_capture import parse_report, MASKS, DETAIL
        with repli.open("rb") as source:
            data = parse_report(source.read(4097).decode("ascii"))
        require(frame.keys().isdisjoint(data), "Adresse dupliquée dans les archives")
        summaries = [words[base+i] for base in (0x700, 0x800) for i in (0xbf, 0xcf)]
        require(len(set(summaries)) == 1 and summaries[0] == 0x0f100000, "Résumé IRQ EVO")
        frame[0x610088] = summaries[0]
        frame.update(data)
        args.extend(data[r] for r in MASKS)
        print(f"MASQUES_AVANT_ACQUITTEMENT=8 TETE0_BIT4={data[DETAIL[-1]] >> 4 & 1} "
              f"DETAIL_NON_NUL={int(any(data[r] for r in DETAIL[:-1]))} EVENEMENT=SIMULE")
    samples = None
    if irq_report is not None:
        from irq_capture import parse_report
        from repli_capture import MASKS, DETAIL
        require(repli is not None and [frame[r] for r in MASKS + DETAIL] == [0]*6+[0x80000000]+[0]*7,
                "État avant IRQ incompatible avec repli")
        with irq_report.open("rb") as source:
            samples = parse_report(source.read(4097).decode("ascii"))
        # Restrict the full dispatch oracle to the observed callbacks. The
        # independent decoder still accepts the other profiles for analysis.
        require(all(masks == [9, 1, 1, 1] for _, _, masks in samples),
                "Autre chemin de service IRQ, analyser avec emulate_irq_heads.py")
        frame[0x6100b8] = samples[0][0]
        args.append(frame[0x6100b8])
        for _, pairs, _ in samples:
            args.extend(pairs)
    global_samples = None
    if pmc_report is not None:
        from joint_pmc import joint
        with pmc_report.open("rb") as source:
            global_samples = joint(source.read(4097).decode("ascii"), samples)
        for words in global_samples:
            args.extend(words)
        require(crtc[0] == (0x100, 0x803, 9, 0x20e09, 0xf30008, 0x02000300, 0x02003d00, 0, 0, 0),
                "CRTC avant interruption différent")
    if core_report is not None:
        from core_capture import parse_report, delta, render
        require(global_samples, "Collecte PMC requise pour le modèle Core")
        with core_report.open("rb") as source:
            operands = parse_report(source.read(4097).decode("ascii"))
        from emulate_core_init import archived
        frame.update(archived(scan, operands))
        frame[0x610490] = channels[0]
        args.extend(operands)
        print(f"ENTREES_CORE=ARCHIVE ECART_XOR_SIMULE={render(delta(operands))} RESTAURATION=NON_PROUVEE")
    elif global_samples:
        print("ENTREES_CORE=SIMULEES MOTIFS_COMPLEMENTAIRES=2")
    if classe_report is not None:
        import classe_capture
        require(core_report is not None and operands == classe_capture.CORE, "Profil Core requis pour les classes")
        with classe_report.open("rb") as source:
            methods = classe_capture.parse_report(source.read(4097).decode("ascii"))
        require(frame.keys().isdisjoint(methods), "Adresse de classe déjà présente dans EVO")
        frame.update(methods)
    if cycle_report is not None:
        import cycle_capture
        require(classe_report is not None and tuple(methods.values()) == cycle_capture.CLASSE,
                "Profil de classe requis pour le cycle")
        with cycle_report.open("rb") as source:
            cycle_words = cycle_capture.parse_report(source.read(4097).decode("ascii"))
        require(frame.keys().isdisjoint(cycle_words), "Adresse du cycle déjà présente dans EVO")
        frame.update(cycle_words)
    closes = []
    rows = rust_check("emulate_sor1_return.rs", args).decode().splitlines()
    cycle = None
    if repli is not None:
        single = [line.split() for line in rows if line.startswith("solo_")]
        labels = ("readback ", "cycle ")
        irq = [line.split() for line in rows if line.startswith("irq_")]
        managed = [line.removeprefix("pmc_").split() for line in rows if line.startswith("pmc_")]
        require(len(managed) == (194 if global_samples else 0), "Cycles de fermeture avec PMC")
        saved = [line.removeprefix("saved_").split() for line in rows if line.startswith("saved_")]
        require(len(saved) == (97 if core_report else 0), "Cycles avec sauvegarde Core")
        cycle = ([line.split() for line in rows if line.startswith(labels)], single, irq, samples, managed, saved)
        rows = [line for line in rows if not line.startswith((*labels, "solo_", "irq_", "pmc_", "saved_"))]
    if retour is None:
        cases = [line.split() for line in rows if line.startswith("return 0,")]
        require(len(cases) == 24, "Matrice des références Core")
    else:
        closes = [line.split() for line in rows[:9]]
        require([row[:2] for row in closes] ==
                [[mode, f"1,0,0,0,0,0,0,{n}"] for mode in ("close", "poll", "timeout") for n in range(3)],
                "Scénarios de fermeture")
        if repli is not None:
            from repli_capture import CLEAR
            prefix = ",".join(f"r:{r:x}:{data[r]:x},w:{r:x}:{data[r] & ~m:x}"
                              for r, m in zip(MASKS, CLEAR, strict=True))
            require(all(row[3].startswith(prefix+",") for row in closes), "Masques initiaux non rejoués")
        cases = [line.split() for line in rows[9:]]
        require([row[0] for row in cases] == ["event_pre"]*288 + ["pre_event"]*288,
                "Matrice des ordres de retour")
    return frame, cases, closes, cycle


def run(d, reads, action, expected=None):
    d.io.clear()
    d.reads = [v for op, _, v in reads if op == "r"]
    f.state["events"].clear()
    action()
    require(d.io == (reads if expected is None else expected) and not d.reads and not f.state["events"],
            f"Trace HAL inattendue {d.io[:10]} {f.state['events']}")


def save_restore(d, disp, frame, assignment):
    # Only the save block of _nv024906rm. Replay its actual two predicates.
    from unicorn.x86_const import UC_X86_REG_R15
    text = f.BASES[".text"]
    require(f.by_name["_nv024906rm"] == text+0x36ffb0 and not f.b(disp+0x197c), "État initial PAD")

    def save():
        for reg, value in ((UC_X86_REG_R15, disp), (f.UC_X86_REG_R12, f.GPU),
                           (f.UC_X86_REG_RBP, f.STACK+0x80000), (f.UC_X86_REG_RSP, f.STACK+0xe0000)):
            f.cpu.reg_write(reg, value)
        f.cpu.emu_start(text+0x37038e, text+0x3703a8, count=2000)
        require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text+0x3703a8, "Fin de sauvegarde PAD")

    def restore():
        f.call("_nv024078rm", f.GPU, disp)

    reads = [("r", r, frame[r]) for r in PADS]
    writes = [("w", r, frame[r]) for r in PADS]
    original = f.d(f.GPU+0x69e4)
    f.wd(f.GPU+0x69e4, 4)
    run(d, [], restore)
    f.wb(disp+0x1916, 0)
    run(d, [], save)
    require(f.b(disp+0x197c) == 0, "Sauvegarde PAD sans routage")
    f.wb(disp+0x1916, 1)
    run(d, reads, save)
    run(d, [], save)
    require(f.b(disp+0x197c) == 1 and
            [f.d(disp+0x2050+4*i) for i in range(7)] == [frame[r] for r in PADS], "Sauvegarde PAD")
    # Model the software gates independently of the laptop.
    for blocked, enabled, mode in ((1, 1, 4), (0, 0, 4), (0, 1, 0), (0, 1, 1), (0, 1, 2), (0, 1, 3)):
        f.wb(disp+0x190a, blocked)
        f.wb(disp+0x1916, enabled)
        f.wd(f.GPU+0x69e4, mode)
        run(d, [], restore)
    f.wd(f.GPU+0x69e4, 4)
    run(d, assignment, restore, writes+assignment)
    restored = d.io[:7]
    # The original only consults C, C, D, E in the reassignment. Verify
    # every word separately against a simulated bank populated by its writes.
    bank = {r: v for _, r, v in restored}
    run(d, [("r", r, bank[r]) for r in PADS], lambda: f.call(f.q(disp+0x5b0), f.GPU, disp))
    check_pads(frame, restored, d.io)
    f.wd(f.GPU+0x69e4, original)


def return_cases(d, disp, ctx, record, calls, frame, cases, reader):
    # The Rust trace for index 0 models a synthetic output. Replace precisely
    # its two service points for the four real DCB rows, with all possible
    # comparisons for the missing SOR1 inputs. No post-ACK sample is known.
    vectors = subprocess.check_output([reader, "--return-vectors"], text=True, timeout=5).splitlines()
    require(len(vectors) == 17 and vectors[0] == "[" + ", ".join(f"{r:06x}" for r in RETURN_REGS) + "]",
            "Registres des scénarios SOR1")
    top = f.state["heap"]
    heap = bytes(f.cpu.mem_read(f.HEAP, top-f.HEAP))
    objects = bytes(f.cpu.mem_read(f.OBJ, f.OBJ_SIZE))
    count = alerts = busy = 0
    for _, inputs, outputs, io, log in cases:
        args = tuple(int(v, 16) for v in inputs.split(","))
        expected = tuple(int(v, 16) for v in outputs.split(","))
        require(args[0] == 0 and expected[2] == 1 and io.count("lookup,lookup,lookup") == 1
                and io.count(",type,") == 1 and log == "ts:0:0", "Trace Core du masque 1")
        for clock in range(4):
            for caps in range(4):
                f.cpu.mem_write(f.HEAP, heap)
                f.cpu.mem_write(f.OBJ, objects)
                f.state["heap"] = top
                # _nv056948rm -> _nv056946rm and _nv056935rm -> _nv056934rm.
                # The comparison uses the SECOND clock word, not the first.
                extra = (f"r:612b00:{(clock ^ 3) << 16:x},r:612b00:{clock << 16:x},"
                         f"r:612004:{frame[0x612004]:x},r:61c800:{caps << 24:x}")
                trace = io.replace("lookup,lookup,lookup", f"lookup,lookup,{extra},lookup")
                trace = trace.replace(",type,", f",r:61c804:{frame[0x61c804]:x},")
                events = [log]
                predicted = "SANS_ASSERTION"
                if clock != int(bool(caps)):
                    code = "60" if caps else "72"
                    events.extend([f"e:e53adfd:{code}0000", f"A:{code}"])
                    predicted = "ASSERTION_"+code
                    alerts += 1
                require(vectors[1+4*clock+caps] == f"{clock} {caps} {predicted}", "Comparaison Rust SOR1")
                calls.clear()
                d.io.clear()
                f.state["events"].clear()
                f.state["checks"] = 0
                f.state["case"]["check"] = []
                d.reads = [int(x.split(":")[2], 16) for x in trace.split(",") if x.startswith("r:")]
                core.restore(f, disp, record, ctx, args, expected, calls, output_type=2)
                require(not d.reads and core.trace(d) == trace and f.state["events"] == events,
                        f"Retour DCB {args} {clock}/{caps} {f.state['events']}")
                written = {r: v for op, r, v in d.io if op == "w"}
                require(written[0x619e08] == frame[0x619e08] and
                        written[0x619480] == frame[0x619480] | 0x4000, "Sélecteurs VGA")
                busy += written.get(0x611700) == 0x80000530
                count += 1
    require((count, alerts, busy) == (384, 288, 64), "Couverture des retours VGA")
    print(f"RETOUR_DCB_580_RUST=PASS CAS={count} ASSERTIONS_SIMULEES={alerts} "
          f"PORT_OCCUPE={busy} VGA_2E={frame[0x619480]:08x}->{frame[0x619480] | 0x4000:08x}")


def replay(d, disp, layout, devices, ids, path, reader, retour=None, repli=None, irq_report=None, pmc_report=None, core_report=None, classe_report=None, cycle_report=None):
    with path.open("rb") as source:
        raw = source.read(4097)
        require(len(raw) <= 4096, "Rapport trop long")
        passes = parse_links(raw.decode("ascii"))
    frame, cases, closes, cycle = archived_evo(retour, passes, repli, irq_report, pmc_report, core_report, classe_report, cycle_report)
    if pmc_report:
        require(passes[0] == passes[1], "PAD variables")
        require(all(frame[r] == v for r, v in passes[0].items() if r in frame),
                "Entrée du routage différente de l'archive EVO")
        frame.update(passes[0])
    for slot, function in ((0x5b0, "024560"), (0x5b8, "024499"), (0x5c0, "025025"),
                           (0x5e0, "025055"), (0x940, "025068")):
        require(f.q(disp+slot) == f.by_name["_nv"+function+"rm"], "HAL de routage")
    sor = f.q(disp+0x1aa0)
    for slot, function in ((0x108, "056948"), (0x90, "056935"), (0xd8, "057037")):
        require(f.q(sor+slot) == f.by_name["_nv"+function+"rm"], "HAL SOR1")
    ctx, record = f.allocate(0x8000), f.allocate(21*0x70)
    layout.ctx = ctx
    f.wq(f.q(disp+0x19d8)+8, ctx)
    f.wq(ctx+0x40, record)
    f.wq(ctx+0x4760, f.allocate(21*0xc0))
    f.wd(ctx+0x48, 21)
    calls = core.fixtures(d, disp, layout, stub_irq=cycle is None)
    layout.name, layout.mask, layout.status, layout.selected = "D", 1, 0, ids[0]
    for n, sample in enumerate(passes, 1):
        require(all(frame[r] == v for r, v in sample.items() if r in frame), "Écart EVO/liens")
        assignment = [("r", PADS[i], sample[PADS[i]]) for i in (2, 2, 2, 2, 3, 3, 4, 4)]
        run(d, assignment, lambda: f.call(f.q(disp+0x5c0), f.GPU, disp))
        require([(f.d(v+16+0xa0), f.d(v+8+0x5b0)) for v in devices] ==
                [(1, 2)] + [(0xffffffff, 0)]*3, "Affectation SOR1/B")
        a, b = f.allocate(16), f.allocate(32)
        run(d, [("r", r, sample[r]) for r in PADS],
            lambda: f.call(f.q(disp+0x5e0), f.GPU, disp, a, 0, b))
        require([f.d(a+4*i) for i in range(4)] == [0, ids[0], 0, 0] and
                [f.d(b+4*i) for i in range(8)] == [0, 0, ids[0], 1, 0, 0, 0, 0], "Masques SOR")
        for h in range(4):
            for addr, _ in layout.expected(h):
                f.wd(addr, 0xdead5eed)
        layout.verified = 0
        regs = [r for r in VGA for _ in range(2)]
        regs.insert(2, 0x61c984)
        run(d, [("lookup", None, None)]+[("r", r, sample[r]) for r in regs],
            lambda: f.call("_nv025057rm", f.GPU, disp))
        layout.verify()
        require(layout.verified == 44 and not layout.unresolved, "Contexte de la tête 0")
        print(f"LIENS_DCB_580=PASS PASSE={n} LIGNE=0 SOR=1/B TETE=0 CHAMPS=44 LECTURES_61C980=0")
    # Both samples agree. Exercise the save and restore blocks once.
    save_restore(d, disp, sample, assignment)
    print("RESTITUTION_PAD_SIMULEE=PASS MOTS=7 REFUS=7 RESTAURATION_PHYSIQUE=NON_TESTEE")
    capture = list(report.sor1_registers())[1:289]
    run(d, [("apply", None, None)]+[("r", r, frame[r]) for r in capture],
        lambda: f.call(f.q(disp+0x9a0), f.GPU, disp, ctx+0xb70, 1))
    verify_sor1(ctx, frame)
    for offset in (0x1914, 0x192e, 0x1932, 0x2be0):
        f.wb(disp+offset, 1)
    if retour is None:
        return_cases(d, disp, ctx, record, calls, frame, cases, reader)
        print("ENTREES_SIMULEES=612b00,61c800 VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT")
    else:
        from emulate_return_sequence import verify
        verify(d, disp, ctx, record, calls, frame, cases, closes, cycle)

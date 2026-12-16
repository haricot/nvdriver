"""CPU-only GP104 EVO 0208 SOR1 release and context capture. No device backend."""
import itertools
from emulate_vga_release import bind, bind_head, construct, dispatch_pending, f, Legacy, require, vectors
from replay_engine_cache import rust_check
import report


def bindings(d, *, topology=False, native_intr=False):
    disp = bind(d, True, capture=True, topology=topology)
    count, ctx = bind_head(d, disp, interrupt_mask=topology, native_intr=native_intr)
    for slot, function in ((0x9a0, "024424"), (0x9b0, "024399"), (0xa00, "024795")):
        require(f.q(disp+slot) == f.by_name["_nv"+function+"rm"], f"Capture HAL {slot:x}")
    return disp, count, ctx


def verify_sor1(ctx, words):
    # _nv024408rm with flag 0 and stack argument 2, both views.
    for offset, reg in ((0x1454, 0x660220), (0x14a4, 0x640220)):
        raw = words[reg]
        fields = [f.d(ctx+0xb70+offset+4*i) for i in range(5)]
        require(fields == [raw & 15, raw >> 8 & 15, 0, raw >> 20 & 3, words[reg+16]],
                "Décodage SOR 1 différent")


def power(d, disp, raw, enabled):
    # The method of submission stays in Unicorn. All register values
    # following the first predicate are synthetic, including completion.
    obj = f.q(disp+0x1aa0)
    require(f.q(disp+0x240) == f.by_name["_nv024849rm"], "HAL de préparation")
    f.wb(obj+0x378, int(enabled))
    reg = 0x61c804
    events = ["ts:0:0"]
    expected = [("prepare", None, None)]
    if enabled:
        expected.append(("r", reg, raw))
        decision = report.sor1_power_predicate(raw)
        if decision == "WAIT":
            expected.append(("r", reg, 1))
            events.append("tc:848:0")
        if decision != "SKIP":
            expected.extend([("w", reg, 0x80000001), ("r", reg, 1)])
            events.append("tc:85c:0")
    f.state["checks"] = 0
    f.state["case"]["check"] = [0]*(len(events)-1)
    f.state["events"].clear()
    d.io.clear()
    d.reads = [value for op, _, value in expected if op == "r"]
    rc = f.call(f.q(disp+0x240), f.GPU, disp) & 0xffffffff
    require(rc == 0 and not d.reads and d.io == expected and f.state["events"] == events
            and not f.state["case"]["check"], f"Prédicat SOR1 {raw:x}/{enabled}")


def power_cases():
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp, _, _ = bindings(d)
        f.cpu.ctl_flush_tb()
        n = 0
        for enabled in (False, True):
            for upper in (0, 0x80000000, 0x534c00fc, 0xd34c00fc):
                for mask in range(16):
                    power(d, disp, upper | (mask & 3) | ((mask >> 2) << 16), enabled)
                    n += 1
    print(f"PREDICAT_SOR1_580=PASS CAS={n} DISPONIBILITE=SIMULEE")


def replay(rows):
    """Verify the saved samples. Only model an ACK on a matching profile."""
    words = dict(rows)
    total = 0
    inputs = []
    frames = []
    for start in (0x900, 0xb00):
        if start not in words:
            continue
        construct(0, 0, 0)
        with Legacy(f) as d:
            disp, _, ctx = bindings(d)
            f.cpu.ctl_flush_tb()
            block = [(reg, words[start+i]) for i, reg in enumerate(report.sor1_registers())]
            frames.append(block)
            expected = block[1:289]
            d.io.clear()
            d.reads = [raw for _, raw in expected]
            f.call(f.q(disp+0x9a0), f.GPU, disp, ctx+0xb70, 1)
            require(not d.reads and len(expected) == 288 and
                    d.io == [("apply", None, None)]+[("r", reg, value) for reg, value in expected],
                    "Capture 580.178.04 différente")
            verify_sor1(ctx, dict(expected))
            for i in (0, 289):
                for enabled in (False, True):
                    power(d, disp, words[start+i], enabled)
            total += len(expected)
        # Never pass a sampled word to a pointer or a hardware operation.
        # Require coherent duplicate reads and both VESA bases in this pass.
        base = 0x700 if start == 0x900 else 0x800
        data = dict(block[290:])
        if (all(data[reg] == raw for reg, raw in block[290:])
                and (data[0x619f00], data[0x619f04]) == (9, 0x20e09)
                and all(words[base+0x14+i] == words[base+9+i] for i in range(10))
                and (words[base+9], words[base+10], words[base+11], words[base+12])
                == (0x100, 0x803, 9, 0x20e09)):
            data.update({0x619494: words[base+13], 0x6100ac: words[base+9]})
            inputs.append(data)
    print(f"CONTEXTE_SOR1_580_LECTURES={total} RESTAURATION=NON_TESTEE VRAM=REFUSEE")
    if len(inputs) == 2 and inputs[0] == inputs[1]:
        import emulate_vga_console
        emulate_vga_console.verify(inputs[0])
    else:
        print("CONSOLE_SOR1_580=HORS_PROFIL_OU_VARIABLE")
    # The original capture occurs later in the IRQ sequence. Reject any
    # drift in the paired pre-ACK inputs. The later values are unknown.
    crtc = (0x100, 0x803, 9, 0x20e09, 0xf30008, 0x02000300, 0x02003d00, 0, 0, 0)
    routes = (0, 0, 0x901, 0x901) + (0,)*11 + (0x0f100000,)
    if not (len(frames) == len(inputs) == 2 and frames[0] == frames[1] and
            all(words[b+8] == 0x48070088 for b in (0x700, 0x800)) and
            all(tuple(words[b+i] for i in range(10)) == crtc for b in (0x709, 0x714, 0x809, 0x814)) and
            all(tuple(words[b+i] for i in range(16)) == routes for b in (0x7b0, 0x7c0, 0x8b0, 0x8c0))):
        print("TRANSITION_SOR1_SIMULEE=HORS_PROFIL_OU_VARIABLE")
        return
    frame = dict(frames[0])
    if (any(frame[r] != v for r, v in frames[0]) or
            any(frame[bank+offset] != (0x901 if offset == 0x220 else 0)
                for bank in (0x660000, 0x640000)
                for offset in (0x200, 0x220, 0x240, 0x260, 0x300, 0x320, 0x340))):
        print("TRANSITION_SOR1_SIMULEE=CONTEXTE_DIVERGENT")
        return
    import emulate_sor1_dcb as dcb
    profiles = dcb.scenarios(frame) if dcb.supported(frame) else None
    for enabled in (False, True):
        compare(frame, enabled, profiles=profiles)
    if profiles:
        import emulate_sor1_rows
        import emulate_sor1_objects
        import emulate_sor1_return
        emulate_sor1_rows.verify(frame)
        emulate_sor1_objects.verify(frame, words[0x709], words[0x70a])
        emulate_sor1_return.verify(frame, words)


def compare(frame=None, enabled=True, *, profiles=None):
    indices = range(729)
    args = []
    if frame is not None:
        indices = [0, 2, 6, 18, 54, 162, 364, 486, 728]
        args = [",".join(f"{v:x}" for v in (int(enabled), frame[0x61c804],
                                            frame[0x616104], frame[0x616108], frame[0x61610c]))]
        if profiles:
            indices = [i for i in range(729) if i // 3 % 9 == 0]
            args.append("skip")
    cases = vectors("sor1", *args)
    require(len(cases) == len(indices), "Matrice SOR1 incomplète")
    construct(0, 0, 0)
    outcomes = []
    with Legacy(f) as d:
        disp, count, ctx = bindings(d, topology=bool(profiles))
        if profiles:
            from emulate_sor1_dcb import Topology
            topology = Topology(d, disp, ctx)
        # 0x378 is a software capability, never inferred from a head bit.
        for i in range(4):
            f.wb(f.q(disp+0x1a98+8*i)+0x378, int(enabled and i == 1))
        observed = []
        calls = []

        def observe(cpu, pc, *_):
            if pc == f.by_name["_nv023140rm"]:
                calls.append(tuple(cpu.reg_read(r) & 0xffffffff for r in f.ARGS[2:6]))
            else:
                observed.append((pc-f.BASES[".text"], cpu.reg_read(f.UC_X86_REG_RAX) & 0xffffffff))

        sites = (0x3589ce, 0x3572a3, 0x37bf74, 0x3780df)
        for pc in [f.by_name["_nv023140rm"], *(f.BASES[".text"] + s for s in sites)]:
            d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, observe, begin=pc, end=pc))
        f.cpu.ctl_flush_tb()
        words = frame if frame is not None else {
            0x612004: 0x30700f0f, 0x660220: 0x901, 0x640220: 0x901,
            0x660230: 0x1234, 0x640230: 0x5678}
        capture = ",".join(f"r:{reg:x}:{words.get(reg, 0):x}"
                           for reg in list(report.sor1_registers())[1:289])
        for profile, (index, row) in itertools.product(profiles or [None], zip(indices, cases)):
            path, saved, active, trace, log = row.split()
            require((path, saved, active) == ("sor1", "1", "1") and trace.count("apply") == 1,
                    "Scénario de transition invalide")
            trace = trace.replace("apply", "apply,"+capture)
            if profile:
                require(trace.count("aux") == 1, "Préparation DCB absente")
                trace = trace.replace("aux", topology.configure(profile))
                require(log.count("dcb,") == 1, "Point de résolution DCB absent")
                log = log.replace("dcb,", "e:e7a9ab9:8701000," if topology.status else "")
            checks = [int(x[2], 16) for item in log.split(",") if (x := item.split(":"))[0] == "tc"]
            f.state["case"]["check"] = checks.copy()
            f.state["checks"] = 0
            f.state["events"].clear()
            d.io.clear()
            observed.clear()
            calls.clear()
            d.reads = [int(item.split(":")[2], 16) for item in trace.split(",") if item.startswith("r:")]
            f.wd(count, 0)
            for offset in (0x1914, 0x2b48, 0x2be0):
                f.wb(disp+offset, 0)
            f.wb(disp+0x45088, 1)
            f.wb(f.GPU+0x909, 0)
            dispatch_pending(disp)
            actual = ",".join(op if reg is None else f"{op}:{reg:x}:{value:x}" for op, reg, value in d.io)
            require(actual == trace and not d.reads, f"Accès SOR1 {index}")
            if profile:
                require(topology.verified == 44, "Contexte logiciel DCB non vérifié")
                require(not any(op == "w" and reg == 0x61c804 for op, reg, _ in d.io),
                        "Préparation électrique inattendue")
            require(",".join(f.state["events"]) == log and f.state["checks"] == len(checks)
                    and not f.state["case"]["check"], f"Diagnostics SOR1 {index} {log} vs {f.state['events']}")
            verify_sor1(ctx, words)
            require(calls == [(0, 0x220, 0x900, 0), (0, 0x52c, 0, 0), (0, 0x530, 0, 0)],
                    f"Commandes SOR1 {index}")
            # Independently decode the six polling outcomes. The preparation
            # combines two timers, the two head calls share one return site.
            late = [index // 3**i % 3 == 2 for i in range(6)]
            if frame is not None:
                decision = report.sor1_power_predicate(frame[0x61c804])
                late[1] &= enabled and decision == "WAIT"
                late[2] &= enabled and decision != "SKIP"
            status = [0x65 if v else 0 for v in (late[0], late[1] or late[2], *late[3:])]
            require(observed == list(zip((*sites, sites[-1]), status)), f"Retours {index} {observed}")
            require(not f.d(count) and not f.b(disp+0x2b48) and f.b(disp+0x2be0)
                    and f.b(disp+0x1914) and not f.b(disp+0x45088), f"Sortie SOR1 {index}")
            failures = [v for _, v in observed]
            failures[1:2] = [0x65 if f"tc:{site}:65" in f.state["events"] else 0
                             for site in ("848", "85c")]
            require([v == 0x65 for v in failures] == late, "Perte d’une expiration")
            mask = sum(1 << i for i, value in enumerate(failures) if value == 0x65)
            if profile:
                require(topology.unresolved is not None, "Aucune décision DCB")
                mask |= int(topology.unresolved) << 6
            outcomes.append(mask)
    if frame is not None:
        if profiles:
            waits = [mask & 63 for mask in outcomes]
            unresolved = sum(bool(mask & 64) for mask in outcomes)
            require(len(waits) == len(profiles)*81 and waits == waits[:81]*len(profiles)
                    and unresolved == 3*81,
                    "Délais de méthode dépendants de la table simulée")
            print(f"DCB_SOR1_580_RUST=PASS CAS={len(outcomes)} TABLES_SIMULEES={len(profiles)} "
                  f"CHAMPS_VERIFIES={44*len(outcomes)} MASQUES_IRQ_VERIFIES={3*len(outcomes)} "
                  f"DCB_NON_RESOLU={unresolved} SANS_EXPIRATION_MAIS_NON_RESOLU={outcomes.count(64)} "
                  f"DISPONIBILITE_SIMULEE={int(enabled)} ECRITURES_ALIMENTATION=0 PROPRIETE=NON_ETABLIE")
        # Preserve repeats in their original positions. replay() required
        # matching values both inside each sample and across both samples.
        inputs = [frame[reg] for reg in report.sor1_registers()]
        print(rust_check("sor1_recovery.rs", [*outcomes, *inputs]).decode().strip())
        print(f"TRANSITION_SOR1_SIMULEE=PASS CAS={len(outcomes)} DISPONIBILITE_SIMULEE={int(enabled)} "
              "ACK_SIMULE=OUI ARRET_PHYSIQUE=NON_ETABLI VRAM=REFUSEE")
        return
    require(set(outcomes) == set(range(64)), "Combinaisons manquantes")
    masked = sum(bool(o & 31) and not o & 32 for o in outcomes)
    print(f"SOR1_580_RUST=PASS CAS={len(cases)} METHODES={3*len(cases)} "
          f"EXPIRATIONS={sum(o.bit_count() for o in outcomes)} ECHEC_AVANT_DERNIER_SUCCES={masked}")
    print(rust_check("sor1_recovery.rs", outcomes).decode().strip())


if __name__ == "__main__":
    power_cases()
    compare()

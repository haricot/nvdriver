"""Only saved inputs and emulated 580.178.04 getters. No hardware provider."""
from replay_engine_cache import require, rust_check


def evo_windows(f):
    """Compare all six EVO version inputs of _nv006053rm. None is a live reading."""
    models = {}
    for line in rust_check("replay_display.rs", ()).splitlines():
        family, rm_class, cls, index, rc, offset, size = map(int, line.split())
        key = family, rm_class, index
        require(key not in models, "Doublon dans le modèle EVO")
        models[key] = cls, rc, offset, size
    require(len(models) == 30, "Modèle EVO incomplet")

    # _nv022921rm -> GPU+6e0 -> _nv031099rm -> _nv024198rm reads
    # 0x610018 conditionally. Do not impersonate that getter with a default.
    require(f.function_at(f.q(f.GPU + 0x6e0)) == "_nv031099rm", "Version d’affichage GP104")
    scratch = f.OBJ + f.OBJ_SIZE - 0x10000
    owner, out = scratch + 0x1000, scratch + 0x2000
    f.cpu.mem_write(owner, bytes(f.cpu.mem_read(f.RM, 0x20)))
    events = f.state["events"]
    events.clear()
    common = {}
    checks = 0
    for version in range(0x204, 0x20a):
        # _nv030825rm invokes the display binder with RM first, GPU second.
        f.cpu.mem_write(scratch, bytes(0x1000))
        f.call("_nv006053rm", owner + 0x12, version << 16)
        selector = f.d(owner + 0x10) >> 16
        require(selector == version - 0x201, "Sélecteur EVO")
        f.call("_nv005910rm", scratch, owner, f.CHIP)
        family = 3 if selector < 7 else 7
        expected = (92, 98) if family == 3 else (93, 99)
        for slot, function in zip((0x128, 0x140), expected):
            require(f.function_at(f.q(scratch + slot)) == f"_nv0400{function}rm",
                    "Liaison EVO inattendue")
        for rm_class in (0x987d, 0x927c, 0x917e):
            f.wd(out, 0xffffffff)
            rc = f.call("_nv040104rm", 0, rm_class, out) & 0xffffffff
            require(not rc, "Classe EVO refusée")
            cls = f.d(out)
            for index in range(5):
                f.wd(out + 4, 0xffffffff)
                f.wd(out + 8, 0xffffffff)
                rc = f.call(f.q(scratch + 0x140), 0, scratch, cls, index, out+4, out+8) & 0xffffffff
                offset, size = f.d(out+4), f.d(out+8)
                require(models[family, rm_class, index] == (cls, rc, offset, size),
                        "Divergence de fenêtre entre le Rust et NVIDIA")
                if index < 4:
                    require(not rc and size == 4096 and offset % size == 0, "Fenêtre EVO invalide")
                    require(common.setdefault((rm_class, index), offset) == offset,
                            "Fenêtres différentes selon la version")
                checks += 1
    require(not events, "Accès inattendu du modèle EVO")
    return common, checks


def timing(first, second):
    """Nominal pixel-clock / raster-total ratio. No assertion about visible dimensions."""
    if first[2:4] != second[2:4]:
        return "VARIABLE"
    raster, clock = first[2:4]
    # _nv024397rm at 39a36d and 39a4c4. Avoid a rate for adjusted clocks,
    # reserved fields, zeros or line values inconsistent with the total.
    width, height = raster & 0x7fff, raster >> 16 & 0x7fff
    if (raster & 0x80008000 or clock & 0x80000000 or not clock or not width or not height
            or any((data[i] & 65535) >= height for data in (first, second) for i in (0, 12))):
        return "INDETERMINE"
    return f"TOTAL={width}x{height} HORLOGE_HZ={clock} RAPPORT_HZ={clock/(width*height):.3f}"


def coverage(words, heads, windows, registers):
    """Require the actual collector's Core reads. Missing planes are unknown, never empty."""
    require(len(registers) == 2, "Deux passages requis")
    result = []
    for h in range(4):
        if not heads & (1 << h):
            continue
        data = [[words[base + h*16 + i] for i in range(13)] for base in (0x520, 0x620)]
        core = windows[0x987d, h] + h*0x300
        fields = {core+m for m in (0x414, 0x450, 0x460, 0x468, 0x46c, 0x470, 0x474)}
        require(all(fields <= regs for regs in registers), "Relevé Core incomplet")
        lines = [row[i] & 65535 for row in data for i in (0, 12)]
        if len(set(lines)) == 1:
            continue
        states = []
        for name, cls in (("BASE", 0x927c), ("OVERLAY", 0x917e)):
            start = windows[cls, h]
            found = any(start <= reg < start+4096 for regs in registers for reg in regs)
            states.append(f"{name}=" + ("A_EXAMINER" if found else "NON_LUE"))
        result.append(f"TETE={h} LIGNES=" + ",".join(map(str, lines)) + " " +
                      timing(*data) + " " + " ".join(states))
    return result


def replay(f, rows, samples):
    from replay_scan import trace
    windows, checks = evo_windows(f)
    words = dict(rows)
    registers = [{reg for reg, _ in trace(words, base, sample)}
                 for base, sample in zip((0x500, 0x600), samples, strict=True)]
    require(not any(0x610018 in regs for regs in registers), "Nouvelle source de version à vérifier")
    summaries = coverage(words, samples[0][1], windows, registers)
    print(f"EVO_MODELES_580_RUST=PASS CAS={checks} VERSION_MATERIELLE=NON_LUE")
    for line in summaries:
        print(line)
    if not summaries:
        print("BALAYAGE=ARRET_NON_PROUVE")
    print("AFFICHAGE_ARRETE=NON_PROUVE TRADUCTION_VRAM=NON_ETABLIE")

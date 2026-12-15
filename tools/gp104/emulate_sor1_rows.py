"""GP104 output table prefix, isolated Unicorn execution without a device.

The only captured inputs are the four VGA masks. Rows, identifiers and object
existence are synthetic. Do not infer completion of object initialization.
"""
from collections import Counter

from replay_engine_cache import require, rust_check


def verify(frame):
    from emulate_sor1 import Legacy, bindings, construct, f
    from emulate_sor1_dcb import Topology, supported
    require(supported(frame), "Masques VGA hors profil DCB")
    cases = rust_check("emulate_sor1_rows.rs", ()).decode().splitlines()
    regs = [0x619e08+16*h for h in range(4) for _ in range(2)]
    text = f.BASES[".text"]
    require(f.by_name["_nv021797rm"] == text+0x24fc60
            and f.by_name["_nv049182rm"] == text+0x2f5330, "Version de la boucle DCB")
    counts = Counter()
    seen = set()
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp, _, ctx = bindings(d, topology=True)
        layout = Topology(d, disp, ctx)
        dcb, device = layout.dcb, layout.device
        require(f.q(dcb+0x120) == f.by_name["_nv021835rm"], "Liaison de masque GP104")
        table, indices = f.allocate(16*12), f.allocate(16*4, 0xff)
        stack = f.STACK+0x80000
        calls = []

        def existing(display, klass, ident, *_):
            # Supply the prebuilt object from Topology. The caller must
            # still find it in the display's own ID and pointer arrays.
            calls.append((display, klass, ident))
            return 0

        d.hook(f.by_name["_nv022970rm"], existing)
        f.cpu.ctl_flush_tb()

        def apply_row(index, mask):
            # Start at the prepared-row load in _nv021797rm. Type 7,
            # head mask at bits 11..8. Execute _nv022967rm and the prefix
            # of _nv049182rm up to the first class-specific cast.
            calls.clear()
            f.state["events"].clear()
            f.wd(table+12*index, 0x01010007 | (mask << 8))
            f.wd(table+12*index+8, 0x10)
            for offset, value in ((0x20, table), (0x28, dcb), (0x30, disp),
                                  (0x40, indices), (0x10, f.GPU)):
                f.wq(stack+offset, value)
            f.cpu.reg_write(f.UC_X86_REG_RBP, stack)
            f.cpu.reg_write(f.UC_X86_REG_RSP, f.STACK+0xe0000)
            f.cpu.reg_write(f.UC_X86_REG_R15, index)
            stop = text + (0x2f548a if mask else 0x2f54f2)
            f.cpu.emu_start(text+0x24fd45, stop, count=700)
            require(f.cpu.reg_read(f.UC_X86_REG_RIP) == stop
                    and calls == [(disp, 0xdf38e6, 0x10)] and not f.state["events"]
                    and f.d(device+0x160) == 1, "Chemin de construction DCB inattendu")

        for case in cases:
            name, *fields = case.split()
            values = [int(s, 16) for s in fields]
            if name == "empty":
                index, = values
                prior = mask = 0
            else:
                prior, index, mask, union, mapped, *slots = values
                require(name == "row" and len(slots) == 16 and 0 < mask < 16,
                        "Format de la ligne DCB")
            key = prior, index, mask
            require(prior in (0, 1) and prior <= index < 16 and key not in seen,
                    "Indice ou répétition DCB")
            seen.add(key)
            f.wd(device+0xc4, 0)
            f.wd(device+0x108, 0)
            f.wd(device+0x160, 0)
            f.cpu.mem_write(device+0xc8, b"\x5a"*64)
            if prior:
                apply_row(0, 1)
                require(f.d(device+0xc4) == 1 and not f.d(device+0xc8)
                        and f.d(device+0x108) == 1, "Entrée précédente")
            apply_row(index, mask)
            if not mask:
                require(f.cpu.reg_read(f.UC_X86_REG_RAX) == 0xffff and not f.d(device+0xc4)
                        and bytes(f.cpu.mem_read(device+0xc8, 64)) == b"\x5a"*64, "Masque vide")
                counts["empty"] += 1
                continue
            actual = [f.d(device+off+4*h) for h in range(8) for off in (0xc8, 0xe8)]
            require(f.d(device+0xc4) == union and actual == slots
                    and f.d(device+0x108) == 1, f"Indices par tête DCB {key}")
            # Independently consume the prepared object with VGA entry 0
            # pointing at its ID. No constructor tail or ROM is implied.
            f.wd(dcb+0x188, 0x10)
            f.wd(device+0x5ac, 0)
            for h in range(4):
                f.wd(ctx+0x2110+4*h, 0xdead5eed)
            d.io.clear()
            d.reads = [frame[r] for r in regs]
            f.call("_nv025057rm", f.GPU, disp)
            require(not d.reads and not f.state["events"]
                    and d.io == [("lookup", None, None)]+[("r", r, frame[r]) for r in regs]
                    and [f.d(ctx+0x2110+4*h) for h in range(4)] == [mapped, 0, 0, 0],
                    f"Rattachement VGA du profil simulé {key}")
            if prior:
                counts["lost" if mapped == 0x80000000 else "changed"] += 1
            elif mapped == 0x80000000:
                counts["missing"] += 1
            else:
                counts["same" if mapped == 1 else "other"] += 1
    require(counts == Counter(empty=16, missing=112, same=8, other=120, lost=105, changed=120),
            "Couverture des entrées DCB")
    print(f"DCB_INDICES_580_RUST=PASS CAS={len(seen)} PREFIXE_SIMULE=OUI "
          f"MASQUES_VIDES={counts['empty']} ALIAS_SANS_TETE_0={counts['lost']} "
          f"ALIAS_INDICE_MODIFIE={counts['changed']} SORTIE_PHYSIQUE=NON_ETABLIE")

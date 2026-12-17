"""Run NVIDIA 580.178.04 VGA logic with synthetic inputs only in Unicorn.

No real GPU, MMIO provider, PCI device or user-supplied trace. Synthetic
dispatch ends at the display service. Separate Core cases stop before
the later display reconfiguration and recovery stages.
"""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nvi3_gp104_fifo_stop_oracle import construct, f
from replay_vga import Legacy, require
from report import console_bytes


def rust_cases():
    with tempfile.TemporaryDirectory(prefix="vga-0208-") as directory:
        exe = Path(directory) / "cases"
        subprocess.run(["rustc", "--edition=2024", "-Dwarnings", Path(__file__).with_suffix(".rs"),
                        "-o", exe], check=True)
        return subprocess.check_output([exe], text=True).splitlines()


def dispatch(cases):
    with Legacy(f) as d:
        d.bind_208()

        def broadcast(obj, reg, value, *_):
            require(obj == d.obj and reg == 0x6100ac, "Service de diffusion")
            d.io.append(("a", reg, value))
            return 0

        def output(dev, reg, value, *_):
            require((dev, reg, value) == (d.interface, 0x6194e8, 0), "Sortie VGA simulée")
            d.io.append(("out", reg, 0))
            return 0

        def service(gpu, obj, *_):
            require(gpu == f.GPU and obj == d.obj, "Service Core")
            d.io.append(("core", 0, 0))
            return 0

        d.hook(f.by_name["_nv024005rm"], broadcast)
        d.hook(f.by_name["_nv024537rm"], service)
        d.hook(f.STOP+0x420, output)
        f.wq(d.obj+0x7040, f.STOP+0x420)
        for row in cases:
            _, mask, first, second, expected, events = row.split()
            mask = int(mask)
            f.state["events"].clear()
            d.io.clear()
            d.reads = [int(raw) << 8 for i, raw in enumerate((first, second)) if mask & 1 << i]
            f.call(f.q(d.obj+0x1348), f.GPU, d.obj, mask, 0)
            require(not d.reads and all(reg == 0x6100ac for op, reg, _ in d.io if op == "r"),
                    "Lecture de confirmation VGA")
            trace = "".join((f"r{value >> 8:x}" if op == "r" else
                             f"a{value:x}" if op == "a" else op) + "," for op, _, value in d.io)
            require(trace+"end" == expected and ",".join([*f.state["events"], "end"]) == events,
                    f"Ordre de traitement VGA {row}")


def core(cases):
    with Legacy(f) as d:
        d.bind_208()
        f.wd(d.obj+0x1a20, 4)

        def output(dev, reg, value, *_):
            require(dev == d.interface and reg == 0x610490, "Sortie Core simulée")
            d.io.append(("w", reg, value))
            return 0

        def field(gpu, vga, head, selector, *_):
            require(gpu == f.GPU and vga == d.vga, "Service de champs VGA")
            fields.append((head, selector))
            return 0

        # No preceding DISPLAY services, wait delay or VGA fields are
        # inferred from hardware. Exercise both answers of _nv023980rm.
        f.wq(d.obj+0x7040, f.STOP+0x420)
        d.hook(f.STOP+0x420, output)
        for slot in (0xe38, 0x1360):
            f.wq(d.obj+slot, f.STOP+0x460)
        d.hook(f.STOP+0x460, lambda *_: 0)
        d.hook(f.by_name["_nv060364rm"], field)
        d.hook(f.by_name["_nv049819rm"], lambda *_: 0)
        d.hook(f.by_name["_nv023980rm"], lambda *_: int(clear))
        # Addresses in .text of the hash-pinned ELF. Stop on entry to
        # the next stage or the timeout epilogue, never fake its result.
        boundaries = {f.BASES[".text"]+pc: label for pc, label in
                      ((0x356ff0, "next"), (0x357195, "timeout"))}

        def stop(cpu, pc, *_):
            exits.append(boundaries[pc])
            cpu.reg_write(f.UC_X86_REG_RIP, f.STOP)

        for pc in boundaries:
            d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, stop, begin=pc, end=pc))
        fields_expected = [(0, 0x3e), (0, 0x3d)] + [
            (head, sel) for head in range(4) for sel in (0x40, 0x3f, 0x43, 0x42, 0x41, 0x44, 0x45)]
        for row in cases:
            _, clear, reads, checks, calls, events, end = row.split()
            d.io.clear()
            fields, exits = [], []
            d.reads = [int(v, 16) for v in reads.split(",")]
            statuses = [int(v, 16) for v in checks.split(",") if v != "-"]
            f.state["case"]["check"] = statuses.copy()
            f.state["checks"] = 0
            f.state["events"].clear()
            f.wb(d.obj+0x2b48, 0)
            f.call(f.q(d.obj+0x1368), f.GPU, d.obj)
            trace = ",".join(f"{op}{value:x}" for op, _, value in d.io)
            require(fields == fields_expected and not d.reads and exits == [end]
                    and all(reg == 0x610490 for _, reg, _ in d.io)
                    and f.state["checks"] == len(statuses) and not f.state["case"]["check"]
                    and f.b(d.obj+0x2b48) == int(end == "next")
                    and calls == trace and events == ",".join(f.state["events"]), f"Core VGA {row}")


def save():
    """PRE_UNIX_CONSOLE save branch, including the primary+PCI I/O test.

    The private descriptor and all CRTC fields are fake. No PCI handle
    or Linux driver participates, and POST/restore are not executed.
    """
    count = 0
    with Legacy(f) as d, patch.dict(f.HANDLERS, {"os_pci_read_word": None}):
        d.bind_208()
        # PRE uses +43e0c, beyond the small getter fixture.
        disp = f.allocate(0x44000)
        f.wq(disp+0x1a70, d.vga)
        f.wq(disp+0x3d38, d.obj+0x5000)
        f.wd(disp+0x1a20, 4)
        f.wq(f.GPU+0x1f70, disp)
        sub, res, nv, priv = (f.allocate(n) for n in (0x200, 0x100, 0x400, 0x80))
        f.wq(sub+0x158, res)
        f.wq(res+0xe0, f.GPU)
        f.wq(f.GPU+0x9d8, nv)
        f.wq(nv, priv)
        f.wq(nv+0x48, nv+0x300)

        def pci(device, offset, ptr, *_):
            require(device == nv+0x300 and offset == 4 and f.STACK <= ptr < f.STACK+0x100000,
                    "Lecture PCI synthétique")
            f.cpu.mem_write(ptr, struct.pack("<H", command))
            log.append("pci")
            return 0

        def field(gpu, vga, head, selector, *_):
            require(gpu == f.GPU and vga == d.vga, "Champs CRTC")
            log.append((head, selector))
            return 0

        d.hook(f.externals["os_pci_read_word"], pci)
        d.hook(f.by_name["_nv060364rm"], field)
        for state in range(32):
            primary, requested, saved = state & 1, (state >> 1) & 1, (state >> 2) & 1
            command = (2, 3, 6, 7)[state >> 3]
            log = []
            d.io.clear()
            d.reads = [0x01ff0409, 0x01fffb09]
            f.wb(nv+0x28b, primary)
            f.wd(disp+0x43e0c, saved)
            f.cpu.mem_write(priv, bytes(0x80))
            params = 1 | (requested << 8)
            f.wd(d.out, params)
            rc = f.call("_nv057599rm", sub, d.out) & 0xffffffff
            fields = [] if saved else [(h, s) for h in range(4) for s in (0x46, 0x23, 0x24)]
            expected = bytearray(0x80)
            reads = []
            if requested and not saved:
                reads = [("r", 0x619f00, 0x01ff0409), ("r", 0x619f04, 0x01fffb09)]
                if primary:
                    fields.append("pci")
                    if command & 1:
                        for offset, addr in ((0x10, 0x1ff040000), (0x28, 0x1fffb0000)):
                            struct.pack_into("<B7xQIB", expected, offset, 1, addr, 0, 1)
            require(not rc and f.d(d.out) == params | (saved << 16)
                    and f.d(disp+0x43e0c) == (1 if saved else 2) and log == fields
                    and d.io == reads and f.cpu.mem_read(priv, 0x80) == expected, f"Sauvegarde VGA {state}")
            count += 1
    print(f"PRE_UNIX_CONSOLE_580=PASS CAS={count} PCI=SIMULE RESTAURATION=NON_TESTEE")


def vt_switch(rom_service=None):
    """_nv022255rm and _nv000839rm with single-device synthetic services.

    The control transport, VBE implementation and locks are deliberately
    intercepted. Check pairs of calls, including the saved fallback mode.
    With a ROM service run the primary, I/O-enabled PRE and POST pair
    with a synthetic current mode 014d. The VBE replies come from INT 10h.
    """
    pre, post = 0x20800a76, 0x20800a77
    services = ("os_pci_read_word", "os_disable_console_access", "os_enable_console_access")
    if rom_service is None:
        services += ("nv_get_screen_info", "nv_printf")
    count = 0
    with Legacy(f) as d, patch.dict(f.HANDLERS, dict.fromkeys(services)):
        d.bind_208()
        dev, res, nv, priv, api = (f.allocate(n) for n in (0x200, 0x100, 0x400, 0x80, 0x100))
        f.wq(dev+0x128, res)
        f.wq(res+0xe0, f.GPU)
        f.wq(f.GPU+0x9d8, nv)
        f.wq(f.GPU+0x1f58, d.obj)
        f.wd(f.GPU+0xcac, 0x20)
        f.wq(nv, priv)
        f.wq(nv+0x48, nv+0x300)
        f.wd(nv+0x2e0, 0x11)
        f.wd(nv+0x2e8, 0x22)
        f.wq(api+0x38, f.STOP+0x440)

        def pci(device, offset, ptr, *_):
            require(device == nv+0x300 and offset == 4, "Adresse PCI simulée")
            f.cpu.mem_write(ptr, struct.pack("<H", command))
            log.append("pci")
            return 0

        def control(obj, client, child, cmd, ptr, size):
            require((obj, client, child, size) == (api, 0x11, 0x22, 3), "Transport console")
            log.append((cmd, *f.cpu.mem_read(ptr, size)))
            if cmd == pre and early:
                f.wb(ptr+2, 1)
            return 0x56 if cmd == fault else 0

        def bios(gpu, ax, bx, *_):
            require(gpu == f.GPU, "Objet BIOS")
            log.append(("vbe", f.d(ax), f.d(bx)))
            if rom_service is not None:
                status, result = rom_service(f.d(ax), f.d(bx))
                f.wd(ax, status)
                f.wd(bx, result)
                return 0
            if f.d(ax) == 0x4f03:
                f.wd(bx, 0xc123)
            f.wd(ax, 0x4f if vbe else 0x14f)
            return 0

        d.hook(f.externals["os_pci_read_word"], pci)
        d.hook(f.STOP+0x440, control)
        d.hook(f.by_name["_nv046894rm"], bios)
        d.hook(f.by_name["_nv046752rm"], lambda *_: 0)
        d.hook(f.by_name["_nv054239rm"], lambda kind, *_: api if kind == 4 else 0)
        d.hook(f.by_name["_nv031424rm"], lambda *_: 0)
        d.hook(f.by_name["_nv000851rm"], lambda _, restore, *_args: log.append(("ref", restore)) or 0)
        d.hook(f.by_name["_nv054115rm"], lambda _, flags, *_args: log.append(("lock", flags)) or locked_out)
        d.hook(f.by_name["_nv054117rm"], lambda *_: log.append("unlock") or 0)
        d.hook(f.externals[services[1]], lambda *_: log.append("off") or 0)
        d.hook(f.externals[services[2]], lambda *_: log.append("on") or 0)
        for case in (range(32) if rom_service is None else (7,)):
            primary, command, vbe = case & 1, 2 | ((case >> 1) & 1), (case >> 2) & 1
            early, locked_out = (case >> 3) & 1, (case >> 4) & 1
            f.wb(nv+0x28b, primary)
            use = primary & command
            for fault in ((0, pre, post) if rom_service is None else (0,)):
                mode = 0x555
                f.wd(priv+0x40, mode)
                for save_state in (1, 0):
                    log = []
                    f.wd(d.out, 2-save_state)
                    rc = f.call("_nv022255rm", dev, d.out) & 0xffffffff
                    expected = [("ref", 1-save_state), ("lock", 0x80002)]
                    if not locked_out:
                        if primary:
                            expected.append("pci")
                        expected.extend(["off", (pre, save_state, use, 0)])
                        if not early and fault != pre:
                            if use:
                                if save_state:
                                    expected.append(("vbe", 0x4f03, 0))
                                    mode = (0x123 if rom_service is None else 0x14d) if vbe else 3
                                else:
                                    expected.append(("vbe", 0x4f02, mode))
                            expected.append((post, save_state, use, (1-save_state) & use & vbe))
                        expected.extend(["on", "unlock"])
                    require(rc == 0 and log == expected and f.d(priv+0x40) == mode,
                            f"VT_SWITCH {case} {fault:x} {save_state} {log}")
                    count += 1
            # KMS suspend releases the reference without a console switch.
            log = []
            f.wd(d.out, 3)
            rc = f.call("_nv022255rm", dev, d.out) & 0xffffffff
            require(rc == 0 and log == [("ref", 1)] and f.d(priv+0x40) == mode,
                    f"VT_SWITCH suspend {case} {log}")
        if rom_service is None:
            # Execute the caller's store to nv_state_t.client_managed_console
            # and feed that very same object to both VT_SWITCH directions.
            # Only the OS screen_info reply is supplied. The PCI command and
            # primary VGA predicate alone cannot tell us whether VBE runs.
            def screen(device, base, *geometry):
                nonlocal queries
                size = f.q(f.cpu.reg_read(f.UC_X86_REG_RSP)+8)
                require(device == nv and len(geometry) == 4, "nv_get_screen_info")
                f.wq(base, address)
                for ptr, field in zip(geometry, fields):
                    f.wd(ptr, field)
                f.wq(size, length)
                queries += 1
                return 0

            command, vbe, early, locked_out, fault = 3, 1, 0, 0, 0
            d.hook(f.externals["nv_get_screen_info"], screen)
            d.hook(f.externals["nv_printf"], lambda *_: 0)
            f.cpu.ctl_flush_tb()
            start = f.by_name["_nv000790rm"] + 0xcab
            stop = f.by_name["_nv000790rm"] + 0xd1b
            require(start == f.BASES[".text"] + 0xd6e91b, "Version de la sélection console")
            totals = [0, 0]
            for primary in (0, 1):
                for address, fields, length in [
                    (0, (0, 0, 0, 0), 0),
                    (0xc1000000, (1920, 1080, 32, 7680), 0),
                    (0xc1000000, (1920, 1080, 32, 7680), 1080*7680),
                    (0xc1000000, (0, 0, 0, 0), 0x7e9000),
                    (0xb0000000, (1920, 1080, 32, 7680), 1080*7680),
                    (0xb0000000, (0, 0, 0, 0), 1 << 32),
                ]:
                    f.wb(nv+0x28b, primary)
                    f.wb(nv+0x30c, int(not length))
                    f.wb(f.GPU+0x90f, 0x5a)
                    queries = 0
                    for reg, value in ((f.UC_X86_REG_RBX, nv), (f.UC_X86_REG_R15, f.GPU),
                                       (f.UC_X86_REG_RBP, f.STACK+0x80000),
                                       (f.UC_X86_REG_RSP, f.STACK+0xf0000)):
                        f.cpu.reg_write(reg, value)
                    f.cpu.emu_start(start, stop, count=160)
                    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == stop and queries == 1
                            and f.b(nv+0x30c) == int(bool(length))
                            and f.b(f.GPU+0x90f) == int(bool(length or primary)),
                            "Décision du propriétaire de console")
                    f.wd(priv+0x40, 0x555)
                    for save_state in (1, 0):
                        log = []
                        f.wd(d.out, 2-save_state)
                        rc = f.call("_nv022255rm", dev, d.out) & 0xffffffff
                        expected = [("ref", 1-save_state), ("lock", 0x80002)]
                        if primary:
                            expected.append("pci")
                        if not length:
                            expected.extend(["off", (pre, save_state, primary, 0)])
                            if primary:
                                expected.append(("vbe", 0x4f03, 0) if save_state
                                                else ("vbe", 0x4f02, 0x123))
                            expected.extend([(post, save_state, primary, primary*(1-save_state)), "on"])
                        expected.append("unlock")
                        mode = 0x123 if primary and not length else 0x555
                        require(not rc and log == expected and f.d(priv+0x40) == mode,
                                f"Console {primary} {length} {save_state} {log}")
                        totals[bool(length)] += 1
            require(totals == [8, 16], "Matrice des tailles de console")
            print("VT_CLIENT_580=PASS TAILLE_NULLE=8 TAILLE_NON_NULLE=16 PRE_VBE_POST_SAUTES=16")
    if rom_service is not None:
        require(count == 2, "Paire de retour VBE incomplète")
        return
    print(f"VT_SWITCH_580=PASS APPELS={count} SUSPENSION=32 VBE=SIMULE RESTAURATION_PHYSIQUE=NON_ETABLIE")


def console_region():
    """Conditional Linux sizing path followed by the GP104 memory HAL.

    Start after the platform predicates in _nv000790rm. The OS callback
    and the initial FB region are synthetic. Do not feed any outputs
    into a reservation planner, not even for the matching laptop size.
    """
    count = 0
    with Legacy(f) as d, patch.dict(f.HANDLERS, {"nv_get_screen_info": None}):
        nv, bus = f.allocate(0x400), f.allocate(0xb000)
        f.wq(f.GPU+0x1f80, bus)
        f.wq(f.GPU+0x9d8, nv)
        f.wq(nv+0x140, nv+0x280)
        f.wq(nv+0x280, 0xb0000000)

        def screen(device, base, *geometry):
            output = f.q(f.cpu.reg_read(f.UC_X86_REG_RSP)+8)
            require(device == nv and base == f.STACK+0x80058, "Adresse de la console simulée")
            for ptr in geometry:
                f.wd(ptr, 0)
            f.wq(base, addr)
            f.wq(output, length)
            return 0

        d.hook(f.externals["nv_get_screen_info"], screen)
        text = f.BASES[".text"]
        end = text+0xd6ea1b
        capacity = 8 << 30
        for addr in (0xb0000000, 0xc1000000):
            for length in (1, 0xffff, 0x10000, 0x10001, 0x7e9000, 0x7f0000, 0x7f0001):
                mm = f.allocate(0x2000)
                f.call("_nv005935rm", mm, f.CHIP, f.RM)
                require(f.q(mm+0x130) == f.by_name["_nv044077rm"]
                        and f.q(mm+0x138) == f.by_name["_nv043809rm"], "HAL mémoire GP104")
                f.wq(f.GPU+0x1ed0, mm)
                f.wq(f.STACK+0x80020, mm)
                f.wb(bus+0xacba, 0xff)
                for reg, value in ((f.UC_X86_REG_RBX, nv), (f.UC_X86_REG_R15, f.GPU),
                                   (f.UC_X86_REG_RBP, f.STACK+0x80000),
                                   (f.UC_X86_REG_RSP, f.STACK+0xf0000)):
                    f.cpu.reg_write(reg, value)
                f.cpu.emu_start(text+0xd6e9d1, end, count=100)
                size = console_bytes(length)
                require(f.cpu.reg_read(f.UC_X86_REG_RIP) == end and f.q(mm+0xb30) == size
                        and f.b(bus+0xacba) == int(addr == 0xb0000000), "Taille Linux ou voie BAR1")
                f.wd(mm+0x850, 1)
                f.wq(mm+0x858, 0)
                f.wq(mm+0x860, capacity-1)
                f.wq(mm+0x820, capacity)
                rc = f.call(f.q(mm+0x130), f.GPU, mm) & 0xffffffff
                require(not rc and f.d(mm+0x850) == 2 and f.q(mm+0x820) == capacity-size
                        and (f.q(mm+0x858), f.q(mm+0x860)) == (0, size-1)
                        and (f.q(mm+0x880), f.q(mm+0x888)) == (size, capacity-1),
                        "Découpage de la région synthétique")
                rc = f.call(f.q(mm+0x138), f.GPU, mm) & 0xffffffff
                desc = f.call("_nv043954rm", f.GPU, mm)
                require(not rc and desc and f.q(desc+0x30) == size
                        and f.call("_nv043721rm", desc, 1, 0) == 0, "Descripteur console simulé")
                count += 1
    print(f"REGION_CONSOLE_580=PASS CAS={count} TABLE=SIMULEE PROPRIETE_VRAM=NON_ETABLIE")


def main():
    require(len(sys.argv) == 1, "Scénarios synthétiques seulement")
    construct(0, 0, 0)
    cases = rust_cases()
    events = [row for row in cases if row.startswith("dispatch ")]
    waits = [row for row in cases if row.startswith("core ")]
    require(len(events) == 64 and len(waits) == 104, "Matrice VGA incomplète")
    dispatch(events)
    core(waits)
    print(f"VGA_580_RUST=PASS EVENEMENTS={len(events)} CORE={len(waits)} "
          f"EXPIRATIONS={sum(r.endswith(' timeout') for r in waits)}")
    with Legacy(f) as d:
        d.bind_208()
        for raw in range(1024):
            high = (raw * 0x9e3779b9) & 0xfffffc00
            d.snapshot((raw, high, high | raw, ~high & 0xfffffc00 | raw))
        # Sweep every bit in isolation, including the ignored bits.
        crtc = 0
        for reg in range(6):
            for bit in range(32):
                crtc += d.crtc(tuple((1 << bit) if i == reg else 0 for i in range(6)))
        require(crtc == 6*32*31, "Matrice CRTC incomplète")
        print(f"CHAMPS_CRTC_580=PASS CAS=192 COMPARAISONS={crtc}")
    print("VGA_DECODEUR_580=PASS CAS=1024 ARRET_PHYSIQUE=NON_ETABLI")
    # PRE hooks _nv060364rm at entry after its full, unhooked execution
    # in the bit sweep. Do not retain a translation without the new hook.
    f.cpu.ctl_flush_tb()
    save()
    vt_switch()
    console_region()


if __name__ == "__main__":
    main()

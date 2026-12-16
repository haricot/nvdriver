"""Supervisor delivery on the direct interrupt path in 580.178.04, CPU only."""
from emulate_sor1 import f
import emulate_sor1_return as core
from emulate_return_sequence import begin, console, apply_vga
from emulate_recovery import request_vga
from replay_engine_cache import require


def verify_irq(d, disp, calls, frame, rows, steps, sub, reset):
    for slot, function in ((0x280, "024675"), (0x330, "024297"), (0x378, "024270")):
        require(f.q(disp+slot) == f.by_name["_nv"+function+"rm"], "HAL IRQ directe")
    require([(r[0], r[1]) for r in rows] == [("irq_prefix", str(n)) for n in range(2)] +
            [("irq_timing", str(n)) for n in range(5)], "Couverture IRQ")

    for mode, value, result, io, log in rows:
        reset()
        bank = frame.copy()
        for post in (False, True):
            console(d, steps, sub, disp, frame, bank, True, post)
        # GPU+2110 is an object pointer in the real driver. The other route
        # through _nv037740rm is not covered by this direct-path fixture.
        f.wq(f.GPU+0x2110, 0)
        if mode == "irq_timing":
            request_vga(d, disp, steps, frame)
        begin(d, steps, (int(x.split(":")[2], 16) for x in io.split(",") if x.startswith("r:")),
              (int(x.split(":")[2], 16) for x in log.split(",") if x.startswith("tc:")))
        if mode == "irq_prefix":
            f.wb(disp+0x2be0, 0)
            end = f.by_name["_nv024537rm"]+0x8b
            require(end == f.BASES[".text"]+0x356c7b, "Retour de +1360")
            for reg, v in ((f.ARGS[0], f.GPU), (f.ARGS[1], disp), (f.ARGS[2], int(value)),
                           (f.UC_X86_REG_RSP, f.STACK+0xefff8), (f.UC_X86_REG_RBP, f.STACK+0x80000)):
                f.cpu.reg_write(reg, v)
            f.cpu.emu_start(f.q(disp+0x1b8), end, count=50000)
            require(f.cpu.reg_read(f.UC_X86_REG_RIP) == end and f.b(disp+0x2be0) == int(result)
                    and f.b(disp+0x5557f) == int(value) and steps == ["049819"]*2 and not calls, "Préfixe IRQ")
        else:
            status, pending = (int(x, 16) for x in result.split(","))
            rc = f.call(f.q(disp+0x2e8), f.GPU, disp) & 0xffffffff
            require(rc == status and f.b(disp+0x192e) == pending and not f.b(disp+0x5557f)
                    and steps == ([] if pending else ["023679", "041460", ("exit", 0x56), "notify"])
                    and calls == ([] if pending else ["025028", "025040", "024002"]),
                    f"Service IRQ {value} {steps} {calls} {rc:x}")
            require(not f.d(f.q(f.GPU+0x1f58)+0x32c) and not f.b(disp+0x1932),
                    "Verrou ou traitement IRQ encore actif")
            apply_vga(bank, d.io)
        require(not d.reads and core.trace(d) == io and not f.state["case"]["check"]
                and f.state["events"] == log.split(","),
                f"IRQ {mode}/{value} {f.state['events']}")
    print("IRQ_DIRECTE_580_RUST=7/7 PREFIXES=2 TRAITES=3 EN_ATTENTE=2 GESTIONNAIRE_INTR=ABSENT_SIMULE")

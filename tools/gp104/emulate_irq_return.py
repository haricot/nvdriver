"""Supervisor delivery on both interrupt paths in 580.178.04, CPU only."""
import emulate_head_service as heads
import emulate_managed_irq as intr
from emulate_sor1 import f
import emulate_sor1_return as core
from emulate_return_sequence import begin, console, apply_vga
from emulate_recovery import request_vga
from replay_engine_cache import require


def verify_irq(d, disp, calls, frame, rows, steps, sub, reset, samples):
    for slot, function in ((0x280, "024675"), (0x330, "024297"), (0x378, "024270")):
        require(f.q(disp+slot) == f.by_name["_nv"+function+"rm"], "HAL IRQ directe")
    order = [("irq_prefix", str(n)) for n in range(2)] + [("irq_timing", str(n)) for n in range(5)]
    managed = [("irq_intr", str(n)) for n in range(7)]
    expected = order + ((order + managed) * 2 if samples else [])
    require([(r[0], r[1]) for r in rows] == expected, "Couverture IRQ")
    run_rows(d, disp, calls, frame, rows[:7], steps, sub, reset)
    print("IRQ_DIRECTE_580_RUST=7/7 PREFIXES=2 TRAITES=3 EN_ATTENTE=2 GESTIONNAIRE_INTR=ABSENT_SIMULE")
    if samples:
        with heads.observe(disp) as counters:
            for n, (_, pairs, masks) in enumerate(samples, 1):
                start = 7+14*(n-1)
                group = rows[start:start+7]
                for profile in range(64):
                    # Only prefix cases use an initial KDISP +304 mask.
                    subset = group if profile < 4 else group[:2]
                    run_rows(d, disp, calls, frame, subset, steps, sub, reset,
                             (counters, profile, masks, pairs))
                print(f"IRQ_SERVICE_580_RUST=148/148 PASSE={n} KDISP_MASQUES=16 "
                      "PREFIXES=128 DELAIS_SIMULES=20 TETES=4 ECRITURES_MATERIELLES=NON")

            with intr.observe(d, disp) as manage:
                for n, (_, pairs, masks) in enumerate(samples, 1):
                    for profile in range(4):
                        run_rows(d, disp, calls, frame, rows[14*n:14*n+7], steps, sub, reset,
                                 (counters, profile, masks, pairs), manage)
                    print(f"IRQ_INTR_580_RUST=28/28 PASSE={n} TRAITES=16 EN_ATTENTE=12 PMC=SIMULE")


def run_rows(d, disp, calls, frame, rows, steps, sub, reset, fixture=None, manage=None):
    for mode, value, result, io, log in rows:
        reset()
        if fixture:
            counters, profile, masks, pairs = fixture
            counters.clear()
            heads.prepare(d, disp, profile)
        bank = frame.copy()
        for post in (False, True):
            console(d, steps, sub, disp, frame, bank, True, post)
        if manage:
            manage(log)
        else:
            f.wq(f.GPU+0x2110, 0)
        if mode in ("irq_timing", "irq_intr"):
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
        if fixture:
            delivered = mode == "irq_prefix" or int(value) in (0, 1, 2, 6)
            heads.verify(disp, counters, profile, masks, delivered)
            if delivered:
                for h in range(4):
                    samples = [v for op, r, v in d.io if op == "r" and r == 0x6100bc+0x800*h]
                    index = 0 if mode == "irq_prefix" or int(value) == 6 else int(value)
                    require(samples[index:index+2] == pairs[2*h:2*h+2], "Paire de tête non rejouée")

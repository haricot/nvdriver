"""Offline-only failure injection using the GP104 display and saved EVO words."""
from itertools import product
from pathlib import Path
import subprocess
import tempfile

import emulate_sor1_return as core
from emulate_sor1 import f
from replay_engine_cache import require


def masks(d, disp, reset):
    require([f.d(disp+off) for off in (0x1a20, 0x1ab8, 0x1b00)] == [4, 4, 3], "Limites de sortie")
    with tempfile.TemporaryDirectory(prefix="repli-") as work:
        binary = Path(work)/"reader"
        subprocess.run(["rustc", "--edition=2024", "-Dwarnings", Path(__file__).with_name("pad_links.rs"),
                        "-o", binary], check=True)
        words = subprocess.check_output([binary, "--repli-vectors"], text=True, timeout=5).splitlines()
    vectors = [tuple(int(v, 16) for v in line.split()) for line in words]
    from repli_capture import MASKS, CLEAR
    patterns = [1 << n for n in range(32)] + [0, 0xffffffff, 0xa5a55a5a]
    require(vectors == [(reg, v, v & ~mask) for reg, mask in zip(MASKS, CLEAR, strict=True)
                        for v in patterns], "Vecteurs de fermeture")
    for pos in range(35):
        reset()
        rows = vectors[pos::35]
        d.io.clear()
        d.reads = [before for _, before, _ in rows]
        f.state["events"].clear()
        result = f.call(f.q(disp+0x298), f.GPU, disp, 0) & 0xffffffff
        io = [entry for r, before, after in rows for entry in (("r", r, before), ("w", r, after))]
        require(not result and not d.reads and not f.state["events"] and d.io == io,
                f"Masques Core {pos} {core.trace(d)}")
    print("MASQUES_CORE_580_RUST=280/280 TETES=4 SOR=4")


def request_vga(d, disp, steps, frame):
    from emulate_return_sequence import begin
    f.wb(disp+0x2be0, 0)
    begin(d, steps, (frame[0x6194e8], 0x802, 0x800), (0, 0))
    result = f.call(f.q(disp+0x1360), f.GPU, disp, d.out) & 0xffffffff
    require(not result and f.d(d.out) == 1 and f.b(disp+0x2be0) == 1 and not d.reads
            and core.trace(d) == "r:6194e8:803,w:6194e8:0,r:6194e8:802,r:6194e8:800"
            and steps == ["049819"]*2 and f.state["events"] == ["ts:0:0"]+["tc:ef:0"]*2,
            f"Demande VGA {result} {steps} {core.trace(d)} {f.state['events']}")


def run(d, disp, ctx, record, calls, frame, cases, closes, steps, sub, reset):
    from emulate_return_sequence import begin, console, apply_vga, pending
    masks(d, disp, reset)
    for slot, function in ((0xe58, "024937"), (0xe60, "024658"), (0x1f0, "024698"),
                           (0x1360, "023613"), (0x1e8, "023333")):
        require(f.q(disp+slot) == f.by_name["_nv"+function+"rm"], "HAL de récupération")

    returns = []

    def observe(cpu, *_):
        returns.append(cpu.reg_read(f.UC_X86_REG_RAX) & 0xffffffff)

    for offset in (0xae, 0x20d):
        pc = f.by_name["_nv023176rm"]+offset
        d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, observe, begin=pc, end=pc))
    f.cpu.ctl_flush_tb()
    # Repeat the same late event with the wait deadline reached immediately
    # after its handler returned. No second hardware release is attempted.
    for final_timer, (mode, inputs, outputs, io, log) in product((0, 0x65), closes):
        returns.clear()
        reset()
        bank = frame.copy()
        for post in (False, True):
            console(d, steps, sub, disp, frame, bank, True, post)
        request_vga(d, disp, steps, frame)
        args = tuple(int(v, 16) for v in inputs.split(","))
        expected = tuple(int(v, 16) for v in outputs.split(","))
        for index, value in enumerate((77, 78, 0x987d, 3), 1):
            f.wd(record+4*index, value)
        begin(d, steps, (int(x.split(":")[2], 16) for x in io.split(",") if x.startswith("r:")),
              (int(x.split(":")[2], 16) for x in log.split(",") if x.startswith("tc:")))
        calls.clear()
        rc = core.close(f, disp, record, ctx, 0, args, expected, calls)
        require(not d.reads and core.trace(d) == io and not f.state["case"]["check"] and
                f.state["events"] == log.split(",") and rc == (0x65 if args[-1] == 2 else 0),
                f"Fermeture {args[-1]} {rc} {f.state['events']}")
        require(returns == [0x65 if mode == "timeout" else 0] * (1 + bool(args[-1])),
                f"Statut du superviseur {mode} {returns}")
        apply_vga(bank, d.io)
        calls.clear()
        # The next poll starts a separate injected sequence. IRQ service is
        # stubbed above, so no event lifetime can be inferred from its status.
        pending(d, disp, steps, frame, [0x65], False)
        for post in (False, True):
            console(d, steps, sub, disp, frame, bank, False, post)
        require(f.b(disp+0x192e) == 1 and f.b(record) == 0, "Demande non conservée")
        # Exercise the other HAL wait in isolation. No automatic fallback
        # from e58 to e60 is inferred. Neither call owns a fresh request.
        for no_wait, status in ((1, 0x10005), (0, 0x65)):
            begin(d, steps, [0x100], [] if no_wait else [0x65])
            result = f.call(f.q(disp+0xe60), f.GPU, disp, no_wait) & 0xffffffff
            require(result == status and f.b(disp+0x192e) == 1 and not steps and not d.reads
                    and d.io == [("r", 0x6100ac, 0x100)] and not f.state["case"]["check"]
                    and f.state["events"] == (["ts:0:0"] if no_wait else ["ts:0:0", "tc:1413:65"]),
                    "Attente alternative")
        _, fields, result, trace, _ = next(row for row in cases if row[:2] == ["pre_event", "0,0,0,1,0,0,0"])
        deferred = tuple(int(v, 16) for v in fields.split(",")[:5])
        out = tuple(int(v, 16) for v in result.split(","))
        begin(d, steps, (int(x.split(":")[2], 16) for x in trace.split(",") if x.startswith("r:")), [final_timer])

        def late():
            status = f.call(f.q(disp+0xe58), f.GPU, disp) & 0xffffffff
            services = ["023679", "041460", ("exit", out[0]), "notify"]
            if not final_timer:
                services.append("049819")
            require(status == 0 and not f.b(disp+0x1932) and steps == services,
                    f"Événement tardif {steps}")
            return steps[2][1]

        core.restore(f, disp, record, ctx, deferred, out, calls, output_type=2, dispatch=late)
        require(not d.reads and core.trace(d) == trace and not f.state["case"]["check"]
                and f.state["events"] == ["ts:0:0", "ts:0:0", f"tc:13d4:{final_timer:x}"], "Retour différé")
        apply_vga(bank, d.io)
        require(bank[0x619480] == frame[0x619480] | 0x4000 and bank[0x619e0c] == 0,
                "Sélecteurs après retour tardif")
        begin(d, steps, [])
        result = f.call(f.q(disp+0xe58), f.GPU, disp) & 0xffffffff
        require(not result and not d.io and not steps and f.state["events"] == ["ts:0:0"],
                "Deuxième traitement après effacement")
        print(f"FERMETURE_580=PASS SUPERVISEUR={mode} STATUT_SUPERVISEUR={returns[0]:x} EXPIRATIONS_CORE={args[-1]} STATUT={rc:x} "
              f"FICHE_EFFACEE=OUI EVENEMENT_TARDIF=TRAITE DERNIER_DELAI={final_timer:x} RELANCE_CORE=NON VRAM=REFUSEE")

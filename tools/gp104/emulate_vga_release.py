"""Differential replay of the GP104 VGA release path on synthetic data.

Unicorn only. No driver device, saved report, MMIO or user-provided inputs.
Only model the mask-1 route. The scheduler records a callback, never runs
it on its own. The test drives at most one callback per scenario.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nvi3_gp104_fifo_stop_oracle import construct, f
from replay_vga import Legacy, require
from emulate_crtc_head import bind_head


def vectors():
    with tempfile.TemporaryDirectory(prefix="vga-release-") as directory:
        exe = Path(directory) / "cases"
        subprocess.run(["rustc", "--edition=2024", "-Dwarnings", Path(__file__).with_suffix(".rs"),
                        "-o", exe], check=True)
        return subprocess.check_output([exe], text=True).splitlines()


def bind(d):
    d.bind_208()
    # Full display object. _nv030825rm +0x103/+0x115 uses this pair
    # with the RM/EVO owner first and the architecture second.
    disp = f.allocate(0x60000)
    f.call("_nv005960rm", disp, d.owner, f.CHIP)
    f.call("_nv005816rm", disp, d.owner, f.CHIP)
    for slot, function in ((0x1348, "023691"), (0x1350, "023688"), (0x1368, "024537"),
                           (0xe38, "023795"), (0x1360, "023613"), (0x1f0, "024698"),
                           (0x1e8, "023333"), (0x338, "024494")):
        require(f.q(disp+slot) == f.by_name["_nv"+function+"rm"], f"HAL complet {slot:x}")
    require(f.b(disp+0x1938) == 1 and not f.b(disp+0x190a) and not f.b(disp+0x1916),
            "Options d’affichage GP104")
    require(f.q(d.vga+0x48) == f.by_name["_nv060343rm"], "Initialisation VGA")
    f.call(f.q(d.vga+0x48), d.vga)
    require(f.d(d.vga+0x14c) == 16, "Taille de la banque VGA")
    f.wq(f.GPU+0x1f70, disp)
    f.wq(disp+0x3d38, d.obj+0x5000)
    f.wq(disp+0x1a70, d.vga)
    f.wd(disp+0x1a20, 4)
    f.wd(f.GPU+0xcac, 0x20)  # synthetic single-device broadcast
    f.wq(f.GPU+0x1ec0, 0)
    f.wq(f.GPU+0x20c8, 0)
    peer = f.allocate(0x400)
    f.wq(f.GPU+0x2118, peer)
    f.wq(peer+0x2d0, f.STOP+0x450)
    heads = [f.allocate(0x100) for _ in range(4)]
    for index, head in enumerate(heads):
        f.wq(disp+0x19e0+8*index, head)
        f.wq(head+0xe8, f.STOP+0x460)

    def output(device, reg, value, *_):
        require(device == d.interface, "Interface synthétique inattendue")
        d.io.append(("w", reg, value))
        return 0

    def service(name):
        def record(gpu, owner, target, param, *_):
            if name == "queue":
                require((gpu, owner, target, param) == (f.GPU, f.by_name["_nv023686rm"], 0, 0),
                        "Rappel VGA inattendu")
            if name == "head":
                require(gpu == f.GPU and owner == disp and target in heads, "Tête VGA inconnue")
            d.io.append((name+str(heads.index(target)) if name == "head" else name, None, None))
            return 0
        return record

    f.wq(d.obj+0x7040, f.STOP+0x420)
    d.hook(f.STOP+0x420, output)
    d.hook(f.STOP+0x450, service("notify"))
    d.hook(f.STOP+0x460, service("head"))
    d.hook(f.BASES[".text"]+0x3510e0, service("aux"))
    d.hook(f.by_name["_nv049813rm"], service("queue"))
    for slot, function, name in ((0x240, "024849", "prepare"), (0x1228, "023797", "reconfigure"),
                                 (0x10d8, "023325", "lookup"), (0x9a0, "024424", "apply")):
        require(f.q(disp+slot) == f.by_name["_nv"+function+"rm"], f"Service {slot:x}")
        d.hook(f.q(disp+slot), service(name))
    return disp


def dispatch_pending(disp):
    """Execute the VGA block of _nv024675rm for a selected interrupt.

    Start after the synthetic IRQ source and lock scope. Stop before
    dispatching any other source. Pin all registers live at entry.
    """
    start = f.by_name["_nv024675rm"]
    require(start == f.BASES[".text"]+0x3631c0 and not f.b(disp+0x5557f), "Contexte IRQ VGA")
    f.cpu.reg_write(f.UC_X86_REG_R12, f.GPU)
    f.cpu.reg_write(f.UC_X86_REG_RBX, disp)
    f.cpu.reg_write(f.UC_X86_REG_RBP, f.STACK+0x80000)
    rsp = f.STACK+0xf0000
    f.cpu.reg_write(f.UC_X86_REG_RSP, rsp)
    f.cpu.emu_start(start+0x2cd, start+0x34d, count=100000)
    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == start+0x34d
            and f.cpu.reg_read(f.UC_X86_REG_RSP) == rsp
            and f.cpu.reg_read(f.UC_X86_REG_RBP) == f.STACK+0x80000, "Sortie du bloc IRQ VGA")


def run():
    require(len(sys.argv) == 1, "Scénarios synthétiques seulement")
    cases = vectors()
    require(len(cases) == 303 + 768, "Matrice de reprise VGA incomplète")
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp = bind(d)
        # Observe the actual return of _nv024698rm at +1360's call site.
        pc = f.BASES[".text"] + 0x3589ce
        returns = []

        def observe(cpu, *_):
            returns.append(cpu.reg_read(f.UC_X86_REG_RAX) & 0xffffffff)

        d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, observe, begin=pc, end=pc))
        count = None
        method_status = []

        def method_return(cpu, *_):
            method_status.append(cpu.reg_read(f.UC_X86_REG_RAX) & 0xffffffff)

        for index, row in enumerate(cases):
            path, saved, active, trace, log = row.split()
            detailed = path in ("head", "nested")
            require(detailed == (index >= 303), "Ordre des matrices VGA")
            if detailed and count is None:
                count = bind_head(d, disp)
                for offset in (0x37bf74, 0x38f904, 0x3780df):
                    pc = f.BASES[".text"] + offset
                    d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, method_return, begin=pc, end=pc))
            if detailed:
                f.wd(count, int(path == "nested"))
            method_status.clear()
            d.io.clear()
            returns.clear()
            d.reads = [int(item.split(":")[2], 16) for item in trace.split(",") if item.startswith("r:")]
            checks = [int(s.split(":")[2], 16) for s in log.split(",") if s.startswith("tc:")]
            f.state["case"]["check"] = checks.copy()
            f.state["checks"] = 0
            f.state["events"].clear()
            for offset in (0x1914, 0x2b48, 0x2be0):
                f.wb(disp+offset, 0)
            f.wb(disp+0x45088, 1)
            f.wb(f.GPU+0x909, int(path == "unavailable"))
            dispatch_pending(disp)
            if not detailed and path != "direct":
                require(d.io[-1][0] == "queue" and not returns, "Rappel VGA absent")
                f.call("_nv023686rm", f.GPU, 0)
            actual = ",".join(op if reg is None else f"{op}:{reg:x}:{value:x}" for op, reg, value in d.io)
            require(actual == trace and not d.reads, f"Accès VGA {path} cas {index}")
            require(",".join(f.state["events"]) == log and f.state["checks"] == len(checks)
                    and not f.state["case"]["check"], f"Diagnostic ou délai VGA {index}")
            if detailed:
                # Only one release poll in these cases. No extra timer
                # check on an immediately available method.
                status = 0x65 if "tc:a5:65" in log else 0
                require(method_status == [status]*trace.count("platform") and len(method_status) >= 2
                        and f.d(count) == int(path == "nested"), f"Canal synthétique {index}")
                checks = checks[:1]
            expected = [0x65 if checks[-1] == 0x65 else 0] if checks else []
            require(returns == expected and not f.b(disp+0x2b48)
                    and f.b(disp+0x2be0) == int(saved) and f.b(disp+0x1914) == int(active)
                    and f.b(disp+0x45088) == int(not checks), f"Sortie VGA {index}")
    base, heads = cases[:303], cases[303:]
    print(f"REPRISE_VGA_580_RUST=PASS CAS={len(base)} RAPPELS={sum(not c.startswith('direct ') for c in base)} "
          f"EXPIRATIONS={sum('tc:ef:65' in c for c in base)} SERVICES=SIMULES ARRET_PHYSIQUE=NON_ETABLI")
    print(f"REPRISE_TETE_580_RUST=PASS CAS={len(heads)} METHODES={sum(c.count('platform') for c in heads)} "
          f"EXPIRATIONS={sum(c.count('tc:a5:65') for c in heads)} ROUTAGE=SIMULE ARRET_PHYSIQUE=NON_ETABLI")


if __name__ == "__main__":
    run()

"""GP104 display engine routing through Intr in the 580.178.04 CPU fixture."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import struct
import subprocess

from pmc_capture import vectors, parse_report
from emulate_sor1 import f
from replay_engine_cache import require


def bind(d, disp):
    kd = f.q(f.GPU+0x1f58)
    intr = f.allocate(0x3000)
    f.call("_nv005896rm", intr, f.CHIP, d.owner)
    f.call("_nv005897rm", intr, f.CHIP, d.owner)
    f.call("_nv005787rm", intr, f.CHIP)
    for slot, function in ((0x1d8, "037675"), (0x330, "037646"), (0x3a8, "037553"),
                           (0x3b0, "037628"), (0x198, "037518")):
        require(f.q(intr+slot) == f.by_name["_nv"+function+"rm"], "HAL Intr")
    # Same vector layout as check_gv100_stall_routes_binary.py, but the
    # GP104 HAL supplies a different fixed table. No dynamic registrations.
    table = f.q(intr+0x330)
    start, end = f.d(table+0x19), f.d(table+0x20)
    require(start == f.BASES[".rodata"]+0x4d3be80 and end-start == 13*16, "Table Intr GP104")
    rows = struct.iter_unpack("<HxxIII", f.cpu.mem_read(start, end-start))
    require([mask for engine, mask, _, _ in rows if engine == 2] == [1 << 26], "Routage DISP")
    f.cpu.mem_write(intr+0x430, struct.pack("<QQIII", start, 0, 16, 0, 13))
    # _nv006549rm installs the IntrService base of KDISP at +e8.
    vtable = f.BASES[".rodata"]+0x4d97f78
    require(f.q(vtable+0x20) == f.by_name["_nv037835rm"]
            and f.q(vtable+0x28) == f.by_name["_nv003812rm"]
            and f.q(kd+0x118) == f.by_name["_nv040159rm"]
            and f.q(f.GPU+0x1f70) == disp, "Fournisseur IRQ")
    f.wq(kd+0xe8, vtable)
    f.wq(intr+0x450+24*2, kd+0xe8)
    f.wq(f.GPU+0x2110, intr)
    f.wq(f.GPU+0x1fd0, 0)
    return intr


def route(intr, split, mask, pmc, expected):
    kd = f.q(f.GPU+0x1f58)
    f.wb(kd+0x21b, split)
    f.wd(kd+0x304, mask)
    f.state["case"]["reads"] = {0x100: [pmc]}
    f.state["events"].clear()
    rc = f.call(f.q(intr+0x1d8), f.GPU, intr, 2, 0xffffffff, 0) & 255
    require(rc == expected and f.state["events"] == [f"r:100:{pmc:x}"]
            and f.d(kd+0x304) == mask, "Sélection de DISP par Intr")
    return rc


@contextmanager
def observe(d, disp):
    """Provide only the OS frame, synthetic clock and register responses."""
    reads = f.state["case"]["reads"]
    serial = f.BASES[".bss"]+0x193e4
    before = f.d(serial)
    hooks = len(d.hooks)
    token = f.STOP + 0x900
    frames = []

    def acquire(out, flag, *_):
        require(not frames and flag == 0, "Entrée du contexte Intr")
        frames.append(token)
        f.wq(out, token)
        return 0

    def release(ctx, *_):
        require(frames == [ctx], "Sortie du contexte Intr")
        frames.clear()
        return 0

    def time(out, *_):
        require(frames, "Horloge hors contexte Intr")
        f.wq(out, 500)
        return 0

    def prepare(log):
        require(not frames, "Contexte précédent non libéré")
        intr = bind(d, disp)
        values = [int(x[6:], 16) for x in log.split(",") if x.startswith("r:100:")]
        require(values and all(v in (0, 1 << 26) for v in values), "Scénario global")
        f.state["case"]["reads"] = {0: [0x134000a1], 0x100: values}
        f.wd(serial, 0)
        return intr

    try:
        for name, handler in (("054076", acquire), ("054075", release), ("049674", time)):
            d.hook(f.by_name["_nv"+name+"rm"], handler)
        f.cpu.ctl_flush_tb()
        yield prepare
        require(not frames, "Contexte Intr résiduel")
    finally:
        while len(d.hooks) > hooks:
            f.cpu.hook_del(d.hooks.pop())
        f.cpu.ctl_flush_tb()
        f.state["case"]["reads"] = reads
        f.wd(serial, before)


def main():
    from emulate_sor1 import Legacy, bindings, construct
    from emulate_irq_heads import compare, HEADS

    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, help="result.log de la collecte PMC")
    args = parser.parse_args()
    reader = Path(__file__).resolve().parents[2]/"target/gp104-laboratory/evidence/pmc/reader"
    cases = vectors(subprocess.check_output([reader, "--pmc-vectors"], text=True, timeout=5))
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp, _, _ = bindings(d, topology=True)
        f.wd(f.GPU+0xcac, 0)
        intr = bind(d, disp)
        f.cpu.ctl_flush_tb()
        for case in cases:
            route(intr, *case)
        print(f"INTR_ROUTAGE_580_RUST={len(cases)}/1152 MOTEUR=2 MASQUE=04000000")
        if args.report:
            with args.report.open("rb") as source:
                samples = parse_report(source.read(4097).decode("ascii"))
            for n, (words, (b8, pairs, flags)) in enumerate(samples, 1):
                active = [route(intr, 0, 0, w, w >> 26 & 1) for w in words]
                for h, reg in enumerate(HEADS):
                    compare(d, disp, h, reg, *pairs[2*h:2*h+2], flags[h])
                print(f"PASSE={n} DISP_SI_KDISP_NUL={active} MASQUE_B8={b8:08x} DRAPEAUX={flags}")
            print("ACQUITTEMENT=NON_TENTE RESTAURATION=NON_TENTEE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT")


if __name__ == "__main__":
    main()

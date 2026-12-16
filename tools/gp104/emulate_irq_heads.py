"""Offline comparison of the fixed IRQ reader against 580.178.04."""
import argparse
from pathlib import Path
import subprocess

from emulate_sor1 import Legacy, bindings, construct, f
from irq_capture import HEADS, parse_report, vectors
from replay_engine_cache import require

READER = Path(__file__).resolve().parents[2]/"target/gp104-laboratory/evidence/irq/reader"


def compare(d, disp, h, reg, first, second, flags):
    head = f.q(disp+0x19e0+8*h)
    require(f.q(head+0x1d8) == f.by_name["_nv035360rm"] and
            f.q(head+0x1f0) == f.by_name["_nv035233rm"] and f.d(head+0x3cc) == h,
            "HAL des interruptions de tête")
    f.wd(d.out, 0x0f100000)
    d.reads = [first, second]
    d.io.clear()
    f.state["events"].clear()
    result = f.call(f.q(head+0x1d8), f.GPU, head, d.out, 0) & 0xffffffff
    require(result == flags and not d.reads and not f.state["events"] and f.d(d.out) == 0x0f100000
            and d.io == [("r", reg, first), ("r", reg, second)], f"Décodage tête {h} {result:x}/{flags:x}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, help="result.log de la collecte IRQ")
    args = parser.parse_args()
    samples = vectors(subprocess.check_output([READER, "--irq-vectors"], text=True, timeout=5))
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp, _, _ = bindings(d, topology=True)
        f.cpu.ctl_flush_tb()
        for row in samples:
            compare(d, disp, *row)
        print(f"IRQ_TETES_580_RUST={len(samples)}/268")
        if args.report:
            with args.report.open("rb") as source:
                frames = parse_report(source.read(4097).decode("ascii"))
            for n, (extra, pairs, masks) in enumerate(frames, 1):
                for h, reg in enumerate(HEADS):
                    compare(d, disp, h, reg, *pairs[2*h:2*h+2], masks[h])
                active = sum(1 << h for h, bits in enumerate(masks) if bits)
                print(f"PASSE={n} TETES_A_SERVIR_SI_KDISP_NUL={active:x} B8_AVANT={extra:08x} "
                      f"B8_SI_OUVERTURE={extra | 7:08x} ECRITURES_MATERIELLES=NON")


if __name__ == "__main__":
    main()

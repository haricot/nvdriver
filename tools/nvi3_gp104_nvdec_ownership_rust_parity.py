#!/usr/bin/env python3
"""Project only Pascal vectors and shared LSFM vectors from exact 6c.1b receipt."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

SHA = "40f301dae13746b40b4ec87dbac139ae4cfd6c68eb7bf78064b9564d0ae57160"
COUNTS = dict(data=3072, properties=12, fifo=24, mc=72, config=2, lsfm=35)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--body-receipt", type=Path, required=True)
    args = parser.parse_args()
    with args.body_receipt.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024 or hashlib.sha256(raw).hexdigest() != SHA:
        raise SystemExit("6c.1b receipt mismatch")
    report = json.loads(raw)
    vectors = report["vectors"]
    if report["counts"] != COUNTS or {k: len(v) for k, v in vectors.items()} != COUNTS:
        raise SystemExit("vector count mismatch")
    if any(report[k] is not False for k in ("physical_gpu_access", "firmware_executed",
                                           "hardware_ownership_proven", "firmware_admitted")):
        raise SystemExit("receipt scope mismatch")
    lines = []
    counts = dict(D=0, F=0, M=0, L=0)

    def add(kind, values):
        if not all(type(v) is int and 0 <= v <= 0xffffffff for v in values):
            raise SystemExit("vector bounds")
        lines.append(kind + " " + " ".join(map(str, values)))
        counts[kind] += 1

    for name, *values in vectors["data"]:
        if name == "_nv028097rm":
            add("D", values)
    for i, (name, *values) in enumerate(vectors["fifo"]):
        if name == "_nv040255rm":
            add("F", [(0, 7, 31)[i // 8], *values])
    for name, *values in vectors["mc"]:
        if name == "_nv043618rm":
            add("M", values[:-1])
    for values in vectors["lsfm"]:
        add("L", values)
    if counts != dict(D=1536, F=12, M=36, L=35):
        raise SystemExit("Pascal vector projection mismatch")
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="nvdriver-gp104-ownership-") as directory:
        path = Path(directory) / "vectors.txt"
        path.write_text("\n".join(lines) + "\n")
        env = dict(os.environ, NV_RS_GP104_OWNERSHIP_VECTORS=str(path))
        subprocess.run(["cargo", "test", "--locked", "--release", "-p", "nv-rs-core",
                        "--lib", "gpu::gp104_nvdec_ownership::tests::original_body_parity",
                        "--", "--ignored", "--exact"], cwd=root, env=env, check=True)
    print("NVDRIVER_NVI3_0B3C4B6C1D1_RUST_PARITY=PASS "
          "data=1536 fifo=12 mc=36 lsfm=35 firmware_admitted=false")


if __name__ == "__main__":
    main()

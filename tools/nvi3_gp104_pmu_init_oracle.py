#!/usr/bin/env python3
"""GP104 host-side Load -> wait -> original interrupt handler -> INIT.

Use --gp104-init-out NEW_DIRECTORY with the 580.178.04 RM object. The addresses
and register replies, allocator, mapping services, clocks, interrupt delivery and
INIT packets are fixtures. The LSFM classification is original x86. This does
not execute ACR, authenticate firmware, run Falcon instructions or touch a GPU.
"""
import argparse
import hashlib
from pathlib import Path
import struct

from unicorn import UC_HOOK_CODE
import unicorn.x86_const as X86

from _gpu_pmu_oracle_check import require

PRIMARY = 0x1ffe00000
INSTANCE = 0x1ffd1f000
SURFACE = 0x1ffb11000
LOGGER = 0x400000000
READS = {
    0: 0x134000a1, 0x10a040: 0x300, 0x10a048: 4, 0x10a04c: 0, 0x10a090: 0x40,
    0x10a100: 0x20, 0x10a108: 0x400e0100, 0x10a10c: 0, 0x10a130: 0x80,
    0x10a268: 0x100, 0x10a3c0: 0, 0x10a3c4: 0x77, 0x10ac0c: 1, 0x1221fc: 0,
}


def include(env, filename, start="", end=""):
    """Share the existing instruction harness without running its V100 cases."""
    path = Path(__file__).with_name(filename).resolve()
    code = path.read_text()
    if start:
        require(code.count(start) == 1, start)
        code = code[code.index(start):]
    if end:
        require(code.count(end) == 1, end)
        code = code[:code.index(end)]
    env["__file__"] = str(path)
    exec(compile(code, str(path), "exec"), env)  # noqa: S102


def start_pmu():
    h = dict(_PMU_ORIGINAL_ENV=True, X86=X86, __name__="gp104_host")
    acr = "check_gpu_acr_load_binary.py"
    include(h, acr, end="    for primary in (0x1defe0000")
    include(h, acr, start="def loaded_state():", end="# InitLocked of the traced configuration")
    require(h["GP104_INIT"] and h["identity"]["GPU+0x9e8"] == 31)
    require(h["init_case"](addresses=(PRIMARY, PRIMARY - 0xe0000), **h["cold"]) == 0)
    require(h["requests"]() == "1:e0000:20000:c:c:1:1:0+e0000")
    h["PRIMARY"], h["SHADOW"] = (h["pointer"](h["REGION_RECORDS"] + 0x38 + off)
                                 for off in (0x18, 0x20))
    h["LOADED"] = h["loaded_state"]()
    include(h, "pmu_original_environment.py", start="calls, asserts, diag =")
    h["construct_pmu"]()
    h["state"]["instance_space"] = 2
    require(h["construct_engine"]() == 0)
    gpu, pmu, falcon = h["GPU"], h["PMU"], h["F_PMU"]
    byte, call, trace = h["byte"], h["call"], h["trace"]
    h["b"](h["VBIOS"] + 0x2d6, 1)
    trace.clear()
    h["state"].update(addresses=[INSTANCE, SURFACE, LOGGER], virtual=[0x4000000, 0x4208000],
                      counts={}, fail={}, reads={}, checks=[])
    require(call("_nv051858rm", gpu, h["PMUX"]) == 0)
    require([(size, base) for _, size, base in h["state"]["ranges"]][-3:] ==
            [(0x1000, INSTANCE), (0x208000, SURFACE), (0x2000, LOGGER)])
    require([e for e in trace if e.startswith("dc:")] == [
        "dc:1000:0:1:2:1:4:0", "dc:207a00:0:0:2:1:4:0", "dc:19d0:0:0:1:1:200000000004:0"])
    require(byte(falcon + 0x3a4) == 1)
    # LSFM Load must follow PMU InitLocked. Do not repair the Falcon flags.
    h["b"](gpu + 0x915, 1)
    require(call("_nv043238rm", gpu, h["LSFM"]) == 0)
    require((byte(falcon + 0x3a4), byte(falcon + 0x3a7)) == (0, 1))
    # The ACR harness saves the allocator cache parameter in its Python
    # descriptor. Materialize it as consumed by _nv052341rm.
    attrs = []
    for address, item in h["descriptors"].items():
        if item["address"] in (INSTANCE, SURFACE, LOGGER):
            attrs.append(item["cache"])
            h["d"](address + 0x7c, item["cache"])
    require(attrs == [1, 1, 1])
    # Observe the child call without intercepting it. On GP104 its +60
    # binding _nv052014rm is a return. GCX is a separate, optional owner.
    child_pc = h["text"]("_nv052030rm")
    h["cpu"].hook_add(UC_HOOK_CODE, lambda *_: trace.append("child"), begin=child_pc, end=child_pc)
    initial = h["pmu_snapshot"]()
    load_rows = []
    kernel = h["pointer"](pmu + 0xb08) - 8
    for case in ("gcx", "pagesize", "vmap", "nominal"):
        h["pmu_restore"](initial)
        if case != "gcx":
            h["q"](gpu + 0x22c0, 0)
        trace.clear()
        h["pmu_vm"]["first"] = True
        fault = {case: (2, 0x56)} if case in ("pagesize", "vmap") else {}
        h["state"].update(reads={k: [v] for k, v in READS.items()}, checks=[], counts={}, fail=fault,
                          v238=0, virtual=[0x4000000, 0x4208000], addresses=[])
        require(call("_nv051860rm", gpu, h["PMUX"]) == 0)
        require(h["word"](kernel + 0x80) == 2 and not byte(falcon + 0x583))
        require(trace.count("child") == 1 and trace.count("gx") == int(case == "gcx"))
        logger = ["ps:400000000:0:1:56"] if case == "pagesize" else [
            "ps:400000000:0:1:0", "vm:400000000:19d0:0:0:0:ffffffffffffffff:" +
            ("56" if case == "vmap" else "0")]
        require([e for e in trace if e.startswith(("ps:", "vm:", "vi:", "w:10a100:", "w:10a130:"))] == [
            "ps:1ffb11000:0:1:0", "vm:1ffb11000:207a00:0:0:0:ffffffffffffffff:0",
            "vi:1ffd1f000:ffffffff:0", *logger, "w:10a100:22", "w:10a130:82",
        ])
        args = bytes(h["cpu"].mem_read(pmu + 0xd30, 48))
        require(hashlib.sha256(args).hexdigest() ==
                "a2ac76e052fbf78c8a07c415a4b7f5d762e3257a31a769026191ebb99ee4b8ab")
        writes = [int(e.split(":")[2], 16) for e in trace if e.startswith("w:10a1c4:")]
        require(writes == list(struct.unpack("<12I", args)), writes)
        if case != "gcx":
            reads = " ".join(f"{r:x}={v:x}" for r, v in READS.items())
            load_rows.append("|".join((case, reads, args.hex(), " ".join(trace))))
    h["SURF"] = next(mem for mem, _, base in h["state"]["ranges"] if base == SURFACE)
    h["READ_BACK"].update((0x10a4cc, 0x10a804))
    h.update(MSGQ=0x10200, MESSAGE=0x40, STARTED=h["pmu_snapshot"](), rows=[], counts={})
    include(h, "check_gpu_pmu_fbq_binary.py", start="def init_message(", end="def schedule(")
    return h, kernel, load_rows


def wait_case(h, kernel, delivery):
    h["begin"]("I")
    rec = h["SCRATCH"] + 0x2000
    h["cpu"].mem_write(rec, bytes([0xe]) + bytes(63))
    h["state"]["reads"].update({0x10a008: [0x40, 0], 0x10a018: [0x387d],
                                0x10a01c: [0x10072], 0x10a094: [0], 0x10a4c8: [1]})
    h["state"].update(idle_checks=0, checks=[0, 0x65])
    h["irq"]["entry"] = lambda: ("_nv052477rm", h["GPU"], h["PMU"], rec)

    def publish():
        h["cpu"].mem_write(h["SURF"] + h["MSGQ"], h["init_message"]())

    if delivery:
        h["irq"]["pending"] = [None] * (delivery - 1) + [publish]
    result = h["call"]("_nv051854rm", h["GPU"], h["PMUX"], 1)
    ready = h["byte"](h["F_PMU"] + 0x583)
    value = h["half"](h["F_PMU"] + 0x5d0)
    state = h["word"](kernel + 0x80)
    expected = (0, 1, 0x1234, 4) if 1 <= delivery <= 3 else (0x65, 0, 0, 2)
    require((result, ready, value, state) == expected, delivery)
    h["finish"]("W", str(delivery), result, f"{ready:x} {value:x} {state:x}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gp104-init-out", required=True, type=Path)
    out = parser.parse_args().gp104_init_out
    require(__debug__, "use unoptimized Python")
    out.mkdir(mode=0o700, exist_ok=False)
    h, kernel, load_rows = start_pmu()
    for case, status in (({}, 0), ({"status": 3}, 0x16), ({"unit": 14}, 0x40),
                         ({"kind": 1}, 0x40), ({"tail": 1}, 0x40)):
        require(h["init_case"](**case) == status, case)
    for delivery in (1, 2, 3, 4, 0):
        wait_case(h, kernel, delivery)
    require(h["counts"] == {"I": 5, "W": 5})
    data = ("\n".join(load_rows) + "\n").encode("ascii")
    with (out / "load.txt").open("xb") as f:
        f.write(data)
    print("GP104_HOST_LOAD_PASS", len(load_rows), hashlib.sha256(data).hexdigest())
    data = ("\n".join(h["rows"]) + "\n").encode("ascii")
    with (out / "init.txt").open("xb") as f:
        f.write(data)
    print("GP104_HOST_INIT_PASS", len(h["rows"]), hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main()

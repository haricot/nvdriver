"""GP104 physical-function placement followed by the 580 EVO instance handler.

Two separate Unicorn address spaces exchange the resolved base and prefix.
The boot words and capacity are from the Max-Q. All other hardware inputs,
the console extent and retained ranges are fixtures. No memory grant.
"""
import argparse
import itertools
import json
from pathlib import Path
import subprocess
import tempfile

from emulate_core_instance import Legacy, bind, construct, f, require, scenario
import check_gpu_memory_placement_binary as o

TOP = 8 << 30


def regions():
    return [(*row, o.cpu.mem_read(o.MEMMGR+0x858+n*0x28+0x24, 1)[0])
            for n, row in enumerate(o.regions())]


def protect(start, end):
    desc = o.allocate(0x28)
    o.wq(desc, start)
    o.wq(desc+8, end-1)
    o.wq(desc+16, end-start)
    for pos in (0x18, 0x22, 0x23):
        o.wb(desc+pos, 1)
    o.call("_nv044000rm", o.GPU, o.MEMMGR, desc)


def layout(console, guard, war, entries, attribute):
    o.reset(dict(registers={0x100ce0: 0x208, 0x12006c: 8,
                            0x17e3f4: 0x401c0002, 0x2a78: entries},
                 registry={"RMBug1848110War": 1} if war else {},
                 sizes=dict(zip(o.SIZE_KEYS, (attribute, 0, 0, 0, 0))),
                 console_feature=1, console=(o.MASK, console)))
    o.call("_nv005825rm", o.GPU)
    require(o.call("_nv030827rm", o.GPU) == 0 and
            o.d(o.GPU+0x5300) == 0x30033030, "GP104 default placement")
    disp, kd, table = o.FALCON, o.SPACE, o.SPACE+0x1000
    owner = o.allocate(0x1000)
    o.cpu.mem_write(owner, bytes(o.cpu.mem_read(o.RM, 0x12)))
    o.call("_nv006053rm", owner+0x12, 0x2080000)
    o.call("_nv005874rm", table, owner)
    require(o.q(table+0x48) == o.by_name["_nv037476rm"], "EVO 0208 size method")
    o.wq(o.GPU+0x1f70, disp)
    o.wq(o.GPU+0x1f58, kd)
    o.wq(kd+0x220, table)
    o.wq(disp+0x438, o.SERVICE+0x810)
    o.wq(o.MEMSYS+0xc50, o.SERVICE+0x850)
    values = []
    o.stage_regions(values)
    if guard:
        protect(TOP-guard, TOP)
    o.call("_nv044071rm", o.GPU, o.MEMMGR)
    before = regions()
    for stage in o.STAGES[1:-1]:
        stage(values)
    # A protected console quarter may be internal too. As in the GP106
    # multi-region oracle, only report the unprotected heap.
    manager = o.MEMMGR
    top = o.call(o.q(manager+0x1f8), o.GPU, manager)
    o.call(o.q(manager+0x1e0), o.GPU, manager)
    whole, start = o.q(manager+0x830) << 20, o.q(manager+0x480)
    mark = len(o.state["events"])
    o.checked("heap", o.call("_nv035551rm", o.GPU, o.HEAPOBJ, start,
                             whole-min(top, whole)-start, 0, 0, stack=(0,)), mark)
    after = regions()
    ordinary = [r for r in after if r[8] and not r[3] and not r[7]]
    require(len(ordinary) == 1, "single internal heap")
    values.extend([ordinary[0][0], ordinary[0][1]+1])
    require(values[0] == TOP and o.d(table+0x88) == 2 and
            o.d(table+0x98) == 32768, "video instance size")
    return before, values, after, (o.q(manager+0x488), o.q(table+0x90))


def rows():
    o.TEMPLATE = o.build_template(0x1f, 0x134000a1, 0x134a1000)
    o.install(o.SERVICE+0x810, lambda _: 4)
    o.install(o.SERVICE+0x850, lambda _: 1)
    construct(0, 0, 0)
    with Legacy(f) as display:
        actual = bind(display)
        f.call("_nv005825rm", f.GPU)
        f.state["case"]["registry"] = {}
        require(f.call("_nv030827rm", f.GPU) == 0, "policy")
        heap = f.state["heap"]
        for n, args in enumerate(itertools.product((0, 0x400000, 0x4000000),
                                                  (0, 0x100000, 0x200000),
                                                  (0, 1), (0, 0x1000), (0, 0x400000))):
            before, values, after, region = layout(*args)
            f.state["heap"] = heap
            f.state["case"]["registry"] = {"RMBug1848110War": args[2]}
            word = scenario(display, actual, 0, n % 16, policy=0x30033030, region=region)
            require(word == (sum(region) >> 8) | 9, "video address")
            yield ";".join(" ".join(f"{v:x}" for v in group) for group in
                           ((*args, *region, word), sum(before, ()), values, sum(after, ())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit", action="store_true", help="print raw 580 rows only")
    args = parser.parse_args()
    require(__debug__, "run without -O")
    samples = "".join(line + "\n" for line in rows())
    if args.emit:
        print(samples, end="")
        return
    compare(samples, Path(__file__).resolve().with_suffix(".rs"))


def compare(samples, source):
    root = Path(__file__).resolve().parents[2]
    build = subprocess.run(["cargo", "build", "--locked", "--offline", "--lib",
                            "-p", "nv-rs-core", "--message-format=json"],
                           cwd=root, stdout=subprocess.PIPE, text=True, check=True)
    libs = {row["target"]["name"]: Path(path)
            for row in map(json.loads, build.stdout.splitlines())
            if row["reason"] == "compiler-artifact"
            for path in row["filenames"] if path.endswith(".rlib")}
    with tempfile.TemporaryDirectory(prefix="gp104-placement-") as directory:
        binary = Path(directory) / "compare"
        subprocess.run(["rustc", "--edition=2024", "-D", "warnings",
                        "-L", f"dependency={libs['nv_rs_abi'].parent}",
                        "--extern", f"nv_rs_core={libs['nv_rs_core']}",
                        "--extern", f"nv_rs_abi={libs['nv_rs_abi']}",
                        source, "-o", binary],
                       cwd=root, check=True)
        subprocess.run([binary], text=True, input=samples, check=True)


if __name__ == "__main__":
    main()

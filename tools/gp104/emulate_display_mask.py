"""GP104-only DISP ownership in the 580.178.04 CPU interrupt fixture.

A synthetic exclusive mask is an input to these calls. Neither the scope
nor zero other producers follows from a pending bit read on the laptop.
"""
import itertools

from emulate_managed_irq import bind, f
from emulate_sor1 import Legacy, bindings, construct
from replay_engine_cache import require

DISP = 1 << 26


def main():
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp, _, _ = bindings(d, topology=True)
        intr = bind(d, disp)
        for off, name in ((0x148, "037550"), (0x150, "037526"), (0x398, "037753"),
                          (0x3a0, "037574"), (0x3b8, "037748")):
            require(f.q(intr+off) == f.by_name["_nv" + name + "rm"], "GP104 dispatch")
        f.wb(intr+0x3f6, 0)
        f.call("_nv037772rm", f.GPU, intr)
        require(f.d(f.GPU+0xdec) == f.d(intr+0x1684) == 0xffffffff, "full PF mask")
        require(not f.b(f.GPU+0xe00), "virtual function")
        # Narrow the synthetic software owner *before* programming.
        f.wd(f.GPU+0xdec, DISP)
        f.cpu.ctl_flush_tb()
        count = 0
        for mode, allowed, report, rail in itertools.product(
                range(4), (0, 1, DISP, 0xfbffffff, 0xffffffff), (0, 1), (0, 3)):
            f.wd(intr+0x16b8, report)
            f.wd(intr+0x1684, allowed)
            f.wd(f.GPU+0x69e4, rail)
            f.state["events"].clear()
            f.call(f.q(intr+0x398), f.GPU, intr, mode, 0)
            active = DISP if mode & 1 else 0
            require((f.d(intr+0x16c0), f.d(intr+0x16c4)) == (active, DISP ^ active),
                    "encoded enable")
            enabled = active & allowed
            expected = [] if rail else [f"w:180:{DISP ^ enabled:x}", f"w:160:{enabled:x}"]
            require(f.state["events"] == expected, "source mask")
            count += 1
        reads = 0
        f.wd(f.GPU+0x69e4, 0)
        for raw in (0, 1, DISP, DISP | 1, 0x80000000, 0xfbffffff):
            f.state["case"]["reads"] = {0x140: [raw]}
            f.state["events"].clear()
            rc = f.call(f.q(intr+0x3a0), f.GPU, intr, 0) & 0xffffffff
            require(f.state["events"] == [f"r:140:{raw:x}"] and rc == int(bool(raw & DISP)),
                    "stall enable decode")
            reads += 1
        print(f"GP104_DISP_580={count}/80 LECTURES={reads}/6 MASQUE_SIMULE=04000000 GPU=NON")


if __name__ == "__main__":
    main()

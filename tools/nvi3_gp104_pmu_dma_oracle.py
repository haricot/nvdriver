#!/usr/bin/env python3
"""Exercise 580.178.04 GP104 PMU virtual memory, including allocation and teardown.

Run only the definitions of the existing PMU address-space harness, with the
original GP104 binders. Never load a driver. The one-surface iterator, physical
placement, PCI/register responses and bind/unbind completion are supplied.
The address returned by the DMA allocator and both stores at +0x10600 are
outputs of unmodified x86 code. The simulated BAR2 layout is not a hardware
reservation. No firmware, authentication or hardware DMA is executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from _gpu_pmu_oracle_check import require


def environment():
    path = Path(__file__).with_name("check_gpu_pmu_vaspace_binary.py")
    source = path.read_text()
    end = "\n# ------------------------------------------------- the traced V100 case\n"
    require(source.count(end) == 1, "unknown harness boundary")
    namespace = {"__file__": str(path), "__name__": "gp104_pmu_vaspace"}
    exec(compile(source.partition(end)[0], str(path), "exec"), namespace)  # noqa: S102
    return namespace


class Gp104:
    # One synthetic 8 GiB framebuffer. No flush page on GP104.
    bar2 = dict(chip_hal=0x1f, fb_megabytes=8192, reserved_base=0x1fffa0000,
                visible_limit=0x1ffffff, rm_limit=0xffffff, hidden_base=0x2000000,
                hidden_limit=0xa090fff, window_register=0x1fff0, window_cache=0x1fff00000,
                pages=[0x1fe000000])

    def __init__(self, env):
        self.h = env
        self.iterator = env["STOP"] + 0x300
        env["install"](self.iterator, self.next_surface)
        self.registry = self.entry = 0

    def next_surface(self, args):
        h = self.h
        require(self.registry and args[0] == self.registry
                and h["STACK"] <= args[1] <= h["STACK"] + 0xffffe, "unexpected iterator")
        index = struct.unpack("<H", h["cpu"].mem_read(args[1], 2))[0]
        require(index in (0xffff, 0), "invalid surface index")
        if index == 0:
            return 0
        h["cpu"].mem_write(args[1], bytes(2))
        return self.entry

    def verify_setup(self, events, layout):
        h = self.h
        require(bytes(h["cpu"].mem_read(h["CHIP"] + 16, 2)) == b"\x1f\0", "wrong chip")
        require(layout == (0x2000, 0x6000, 0x57000, 0x1fffa1000, 0x1fffa2000,
                           0x1fffa6000, 0xa090fff, 4, 0x51), "unexpected BAR2 layout")
        require(not h["state"]["case"]["pages"] and not any(e.startswith("e:") for e in events),
                "BAR2 allocation or diagnostic")
        for obj, slot, symbol in (("BUS", 0x390, "_nv039386rm"), ("BUS", 0x4a8, "_nv039391rm"),
                                  ("MMU", 0x178, "_nv040946rm"), ("MMU", 0x180, "_nv040949rm")):
            require(h["q"](h[obj] + slot) == h["by_name"][symbol], f"binding {obj}+{slot:x}")

    def map_surface(self, entry, case):
        h = self.h
        require(case["surface_bytes"] >= 0x10610 and not self.registry, "single full surface")
        self.registry = h["allocate"](0x80)
        self.entry = entry
        h["wd"](self.registry, 1)
        h["wd"](self.registry + 0x18, 1)
        h["wq"](self.registry + 0x40, self.iterator)
        try:
            rc = h["call"]("_nv052584rm", h["GPU"], self.registry) & 0xffffffff
            # _nv052341rm tests the backing descriptor, not the surface.
            # _nv052601rm propagated cache attribute 1 from surface+0x64.
            descriptor = h["q"](h["q"](entry + 0x30) + 0x58)
            require(rc == 0 and h["d"](descriptor + 0x7c) == 1
                    and h["state"]["map_flags"] == 0, f"mapping {rc:#x}")
            require(h["fb_load"](case["surface"] + 0x10600, 16)
                    == struct.pack("<QQ", case["surface"], 0), "surface publication")
            return rc
        finally:
            self.registry = self.entry = 0

    def logger(self, address):
        """The secondary descriptor allocated by GP104 PMU InitLocked."""
        h = self.h
        name = f"logger_{address:x}"
        result = h["pmu_case"](name, gp104=self, instance=0x1ffd1f000, surface=0x1ffb11000,
                               surface_bytes=0x207a00, levels=h["levels"](6, 0x1ffd1e000),
                               subcontexts=0, buffers=[(0x19d0, address)], bar2_base=0x1000, mmu=[])
        require(result["statuses"] == [0] * 11 and result["addresses"] == [0x4000000, 0x4208000],
                f"{name} status/VA")
        require(h["state"]["phases"] == [
            "_nv060601rm", "_nv044111rm", "_nv026096rm", "_nv040832rm", "_nv044111rm",
            "_nv026096rm", "_nv026107rm", "_nv026107rm", "_nv040832rm", "_nv060602rm",
        ] and h["state"]["map_flags"] == 0, f"{name} mapping lifecycle")
        events = result["events"]
        start = events.index("P:buffer")
        for i in range(2):
            pte = (((address >> 12) + i) << 8 | 0xf).to_bytes(8, "little")
            token = f"C:{0x7040 + 8*i:x}:{0x1ffd19040 + 8*i:x}:{pte.hex()}"
            start = events.index(token, start) + 1

    def run(self, name, size, instance, surface, top, base=0x1000, poll=False):
        h = self.h
        levels = h["levels"](4 + (size + 0x1fffff) // 0x200000, top)
        mmu = [0, 0x10000, 0, 0x8000] * 64 if poll else []
        r = h["pmu_case"](name, gp104=self, instance=instance, surface=surface, surface_bytes=size,
                          levels=levels, subcontexts=0, buffers=[], bar2_base=base, mmu=mmu)
        require(r["statuses"] == [0] * 8 and r["addresses"] == [0x4000000]
                and (r["start"], r["extent"]) == (0x4000000, 0x20000000), f"{name} status/VA")
        require(h["state"]["phases"] == ["_nv060601rm", "_nv044111rm", "_nv026096rm",
                                         "_nv040832rm", "_nv026107rm", "_nv040832rm",
                                         "_nv060602rm"], f"{name} DMA/instance phases")
        events = r["events"]
        require(events.count("bind") == events.count("unbind") == 1, "bind/unbind")
        # Each root update is a limit, PDB high and PDB low only. The GP104
        # slot at +78 returns zero without emitting a subcontext-valid word.
        stores = h["stores"](events, instance)
        words = [f"S8:{base+0x208:x}:{instance+0x208:x}:23ffffff",
                 f"S4:{base+0x204:x}:{instance+0x204:x}:{top>>32:x}",
                 f"S4:{base+0x200:x}:{instance+0x200:x}:{(top & 0xfffff000) | 0xc00:x}"]
        require(stores == [f"Z:{base:x}:{instance:x}:1000:0"] + words * 2, f"{name} instance")
        commands = [e for e in events if e.startswith("w:100cbc:")]
        require([c for c in commands if c != "w:100cbc:80000005"] == ["w:100cbc:80000081"],
                f"{name} PMU invalidate")
        offset = events.index("w:100cbc:80000081")
        tail = events[offset+1:events.index("P:cpumap")]
        require(tail[-4:] == ["tr", "ts:0", "w:70000:1", "r:70000:0"]
                and tail.count("w:70000:1") == 1, f"{name} post-flush")
        return dict(case=name, bytes=size, levels=len(levels), events=len(events),
                    start=r["start"], virtual=r["addresses"][0], instance_writes=len(stores)-1,
                    cache_attribute=1, dma_flags=h["state"]["map_flags"],
                    dma_map_calls=1, dma_unmap_calls=1, instance_calls=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new private output directory")
    args = parser.parse_args()
    args.out.mkdir(mode=0o700, exist_ok=False)
    env = environment()
    profile = Gp104(env)
    cases = []
    for name, size in (("nominal", 0x207a00), ("minimum", 0x10610), ("piece", 0x100001),
                       ("one_table", 0x200000), ("two_tables", 0x200001), ("three_tables", 0x400001)):
        cases.append(profile.run(name, size, 0x1fdf7e000, 0x1fdb00000, 0x1fdf7d000))
        print(name, "OK", flush=True)
    cases.append(profile.run("low", 0x22000, 0x12345000, 0x22000000, 0x40000000, 0x5000))
    cases.append(profile.run("cross_4g", 0x20000, 0x120000000, 0xffff0000, 0x100040000, 0x2000))
    cases.append(profile.run("poll", 0x12000, 0x180000000, 0x100000000, 0x140000000, poll=True))
    require(len(cases) == len(env["rows"]) == 9, "incomplete sweep")
    data = ("\n".join(env["rows"]) + "\n").encode("ascii")
    report = dict(original_sha256=env["DIGEST"], vectors_sha256=hashlib.sha256(data).hexdigest(),
                  chip_hal="0x1f", rm_hal=2, verified_cases=cases, physical_gpu_access=False,
                  firmware_executed=False, pmu_ready=False, fixture_bar2=profile.bar2,
                  supplied=["allocation placements", "BAR2 cache", "surface iterator", "register responses",
                            "bind/unbind completion", "OS services"])
    with (args.out / "dma.txt").open("xb") as f:
        f.write(data)
    with (args.out / "dma.json").open("x") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print("GP104_DMA_PASS", len(cases), report["vectors_sha256"])
    for address in (0x12345000, 0x400000000, 0xfffff000):
        profile.logger(address)
    require(len(env["rows"]) == 12, "incomplete logger sweep")
    data = ("\n".join(env["rows"][9:]) + "\n").encode("ascii")
    with (args.out / "logger.txt").open("xb") as f:
        f.write(data)
    print("GP104_LOGGER_PASS", 3, hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main()

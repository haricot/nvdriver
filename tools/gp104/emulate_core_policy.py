"""GP104 580.178.04 placement policy through EVO 0208, CPU only.

Execute _nv030827rm before _nv044065rm. Policy inputs and the two HAL
booleans are synthetic. Registry reads use their ELF identities only.
No register access, registry edits or GPU opens.
"""
from emulate_core_instance import Legacy, bind, construct, f, require, scenario

KEYS = (0x4c5ef08, 0x4c5ef1e, 0x4c5ef28, 0x4c5ef33, 0x4c5ef3e, 0x4c5ef49)


def select(inputs, flag916=0, flags=(0, 0), flags5310=0, prior=0):
    gpu = f.GPU
    for offset, value in ((0x916, flag916), (0x914, 0), (0x52fc, 0),
                          (0x5310, flags5310), (0x53fa, 0), (0x973, 0)):
        f.wb(gpu+offset, value)
    f.wd(gpu+0x5300, prior)
    for offset in (0x5304, 0x5308, 0x530c):
        f.wd(gpu+offset, 0)
    # Reuse the FIFO harness's original registry boundary. It reports
    # 0x57 on a miss and leaves the target field unmodified.
    names = [f.text(f.BASES[".rodata"] + k) for k in KEYS]
    require(names == ["RmConfidentialCompute", "RMInstLoc", "RMInstLoc2",
                      "RMInstLoc3", "RMInstLoc4", "GlobalSurfaceOverrides"], "ELF key list")
    f.state["keys"].clear()
    f.state["case"]["registry"] = {names[k]: v for k, v in inputs.items()}
    with Legacy(f) as hooks:
        for i, offset in enumerate((0x4a0, 0x4c0)):
            fn = f.STOP+0x580+8*i
            f.wq(gpu+offset, fn)
            hooks.hook(fn, lambda *_, answer=flags[i]: answer)
        f.cpu.ctl_flush_tb()
        require(f.call("_nv030827rm", gpu) == 0, "policy status")
    return f.d(gpu+0x5300), [names.index(k) for k in f.state["keys"]]


def main():
    construct(0, 0, 0)
    with Legacy(f) as display:
        actual = bind(display)
        # Before varying any inputs, run the GP104 property initializer
        # and both unmodified HAL callbacks with the empty fixture registry.
        require((f.q(f.GPU+0x4a0), f.q(f.GPU+0x4c0)) ==
                (f.by_name["_nv030872rm"], f.by_name["_nv030944rm"]), "GP104 HAL")
        f.call("_nv005825rm", f.GPU)
        f.state["case"]["registry"] = {}
        f.state["keys"].clear()
        require(f.b(f.GPU+0x5310) == 1 and f.b(f.GPU+0x916) == 0, "properties")
        require(f.call("_nv030827rm", f.GPU) == 0 and
                f.state["keys"] == [f.text(f.BASES[".rodata"] + k) for k in KEYS[:-1]],
                "default lookups")
        words = tuple(f.d(f.GPU+0x5300+i*4) for i in range(4))
        require(words == (0x30033030, 0, 0xc00000, 0), "placement words")
        heap = f.state["heap"]
        require(scenario(display, actual, 0, 0, policy=words[0]) & 15 == 9, "video path")
        print("GP104_REGISTRE_SIMULE_VIDE=30033030 PLACEMENT=0 MEMOIRE=VRAM")
        for flag, expected in ((0, 0), (1, 0x55555555)):
            word, seen = select({}, flag916=flag)
            require(seen == list(range(6)) and word == expected, "zero inputs")
            print(f"CHAMPS_NULS_916_{flag}={word:08x} PLACEMENT={word >> 14 & 3}")
        for flags in ((1, 0), (0, 1), (1, 1)):
            word, seen = select({1: 1 << 14}, flags=flags)
            require(seen == [0] and word == 0xf3fffff3, "HAL override")
        word, seen = select({}, flags5310=1)
        require(seen == list(range(5)) and word == 0x30033030, "5310 override")
        count = 0
        for mode in range(4):
            for flag in range(2):
                for source in ("prior", "lookup", "override"):
                    inputs = {"prior": {}, "lookup": {1: mode << 14},
                              "override": {1: (3-mode) << 14, 5: 8 | mode}}[source]
                    f.state["heap"] = heap
                    word, seen = select(inputs, flag916=flag,
                                        prior=mode << 14 if source == "prior" else 0)
                    effective = 1 if mode == 0 and flag else mode
                    require(seen == list(range(6)) and (word >> 14) & 3 == effective,
                            f"selector {source} {mode} {flag} {word:x}")
                    published = scenario(display, actual, effective, count % 16, policy=word)
                    require(published & 15 == (9, 11, 10, 9)[effective], "target")
                    count += 1
        print(f"POLITIQUE_VERS_INSTANCE={count}/24 HAL=3/3 CAS_5310=1 REGLAGE_MACHINE=INCONNU")


if __name__ == "__main__":
    main()

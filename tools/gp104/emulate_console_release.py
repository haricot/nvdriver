"""CPU-only 580.178.04 GP104 console mapping and RM control 0x760101.

Synthetic Linux metadata, resource objects and BAR1 map/unmap callbacks.
Execute only the sizing and BAR selection blocks, then the complete
control handler. No Linux ioctl, hardware, allocation or release of VRAM.
"""

import sys
from unittest.mock import patch

from emulate_vga import Legacy, construct, f, require


def block(start, stop, nv, bus):
    # The original uses a separate stack for RBP-relative locals.
    setup = ((f.UC_X86_REG_RBP, f.STACK + 0x80000),
             (f.UC_X86_REG_RSP, f.STACK + 0xf0000),
             (f.UC_X86_REG_R15, f.GPU),
             (f.UC_X86_REG_RBX, nv))
    if start == 0x1502cd:
        setup += ((f.UC_X86_REG_RBX, f.GPU), (f.UC_X86_REG_R12, bus))
    for register, value in setup:
        f.cpu.reg_write(register, value)
    text = f.BASES[".text"]
    f.cpu.emu_start(text + start, text + stop, count=200)
    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text + stop, "Bloc console incomplet")


def replay(display):
    text = f.BASES[".text"]
    for name, offset in [("000790", 0xd6dc70), ("039462", 0x1500f0), ("021606", 0x5a280)]:
        require(f.by_name[f"_nv{name}rm"] == text + offset, "Révision RM inattendue")
    nv, bus, mm = f.allocate(0x400), f.allocate(0xb000), f.allocate(0x2000)
    desc, obj, context, dev = (f.allocate(n) for n in (0x200, 0x300, 0x200, 0x200))
    f.wq(f.GPU + 0x9d8, nv)
    f.wq(f.GPU + 0x1f80, bus)
    f.wq(f.GPU + 0x1ed0, mm)
    f.wq(mm + 0xb50, desc)
    f.wq(desc + 0x30, 0x7f0000)
    f.wq(obj + 0x210, context)
    f.wq(context + 0xf0, f.GPU)
    f.wq(context + 0x118, dev)
    f.wq(bus + 0x488, f.STOP + 0x6a0)
    f.wq(nv + 0x140, nv + 0x280)
    f.wq(nv + 0x280, 0xb0000000)

    def screen(device, base, *geometry):
        require(device == nv, "Périphérique de la console")
        f.wq(base, address)
        for ptr, value in zip(geometry, (1920, 1080, 32, 7680), strict=True):
            f.wd(ptr, value)
        f.wq(f.q(f.cpu.reg_read(f.UC_X86_REG_RSP) + 8), 0x7e9000)
        return 0

    def map_bar(gpu, owner, region, zero, va, size):
        sp = f.cpu.reg_read(f.UC_X86_REG_RSP)
        require((gpu, owner, region, zero, f.q(va), f.q(size), f.q(sp + 8), f.q(sp + 16))
                == (f.GPU, bus, desc, 0, 0, 0x7f0000, 0x460, 0), "Paramètres BAR1")
        events.append("map")
        return 0

    def unmap_bar(gpu, owner, region, slot, count, flags):
        require((gpu, owner, region, f.q(slot), f.q(slot + 8), count, flags)
                == (f.GPU, bus, desc, 0, 0x7f0000, 1, 0x2a0), "Retrait BAR1")
        events.append("unmap")
        return error

    display.hook(f.externals["nv_get_screen_info"], screen)
    display.hook(f.by_name["_nv039501rm"], map_bar)
    display.hook(f.STOP + 0x6a0, unmap_bar)
    f.cpu.ctl_flush_tb()
    totals = [0, 0, 0]
    for address in (0xc1000000, 0xb0000000):
        for index in (0, 1):
            for error in (0, 0x1f):
                events = []
                f.wd(dev + 0xb0, index)
                f.wq(f.STACK + 0x80020, mm)
                f.wb(bus + 0xacba, 0xff)
                f.wb(bus + 0xacbb, 0)
                block(0xd6e9d1, 0xd6ea1b, nv, bus)
                bar1 = int(address == 0xb0000000)
                require(f.q(mm + 0xb30) == 0x7f0000 and f.b(bus + 0xacba) == bar1,
                        "Taille ou sélection de BAR1")
                # _nv039462rm, after the index-zero load predicate. The
                # later control has its own independent device index.
                block(0x1502cd, 0x1502dc, nv, bus)
                require(f.b(bus + 0xacbb) == bar1, "État initial de la fenêtre")
                f.wb(nv + 0x30c, 0)
                expected = ["map"] * bar1 + ["unmap"] * int(bar1 and not index)
                for _ in range(2):
                    rc = f.call("_nv021606rm", obj) & 0xffffffff
                    require(not rc and f.b(nv + 0x30c) == 1, "Console gérée par le client")
                    require(f.b(bus + 0xacbb) == bar1 * index and events == expected,
                            "Retrait BAR1 ou double retrait")
                    require(f.q(mm + 0xb50) == desc
                            and f.q(mm + 0xb30) == f.q(desc + 0x30) == 0x7f0000,
                            "Descripteur ou réservation modifié")
                totals[0] += 1
                totals[1] += events.count("unmap")
                totals[2] += int(error != 0 and "unmap" in events)
    require(totals == [8, 2, 1], "Matrice des retraits")
    print("RM_760101=PASS CAS=8 RAPPELS=8 RETRAITS_BAR1_SIMULES=2 "
          "ERREUR_MASQUEE=1 VRAM_LIBRE=NON_ETABLIE")


if __name__ == "__main__":
    require(len(sys.argv) == 1, "Scénarios synthétiques uniquement")
    construct(0, 0, 0)
    with Legacy(f) as display, patch.dict(f.HANDLERS, {"nv_get_screen_info": None}):
        replay(display)

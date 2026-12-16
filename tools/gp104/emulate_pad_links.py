"""Offline HAL comparison and optional replay of a pinned GX501VIK Video ROM.

No PCI or device backend. Use only a verified local copy. The ROM region in
Unicorn is data, never an instruction source. No dump is distributed.
"""
import argparse
import hashlib
from pathlib import Path
import subprocess

from unicorn import UC_PROT_READ
from emulate_sor1 import Legacy, bindings, construct, f, require
from emulate_sor1_dcb import Topology

HERE = Path(__file__).resolve().parent
READER = HERE.parents[1] / "target/gp104-laboratory/evidence/retour/pad-links"


def verify_profile(d, disp, ctx):
    """Distinguish the class selector and both capability words via the GP104 HAL."""
    for slot, name in ((0x1170, "024198"), (0x1f8, "023865"), (0x458, "024220")):
        require(f.q(disp+slot) == f.by_name["_nv"+name+"rm"], "Liaison HAL de profil")
    # Simulate the platform service queried by _nv024198rm. The HAL itself
    # decides whether to perform the read. No physical service is available.
    service = f.allocate(0x200)
    f.wq(f.GPU+0x1e78, service)
    f.wq(service+0x150, f.STOP+0x720)

    def platform(gpu, owner, out, *_):
        require((gpu, owner) == (f.GPU, service), "Service de plateforme")
        f.wb(out, enabled)
        return status

    d.hook(f.STOP+0x720, platform)
    f.cpu.ctl_flush_tb()
    f.wd(ctx+0x54, 0x280)
    f.wd(ctx+0x60, 1)
    # Archived words replayed as data. The addresses must come from the
    # instructions under test before comparison to the compiled reader.
    def observe(slot, value):
        d.io.clear()
        d.reads = [value] if value is not None else []
        result = f.call(f.q(disp+slot), f.GPU, disp) & 0xffffffff
        require(not d.reads and [(op, raw) for op, _, raw in d.io] ==
                ([] if value is None else [("r", value)]), "Accès de profil EVO")
        return result, d.io[0][1] if d.io else None

    for status, enabled in ((0, 0), (1, 0), (0, 1)):
        value = 0x02080000 if enabled or status else None
        result, hardware = observe(0x1170, value)
        require((result, hardware) == ((value, 0x610018) if value else (0xffffffff, None)),
                "Lecture HW_SYS_CAP")
    result, selector = observe(0x1f8, 0x280)
    require(result & 255 == 1 and selector == 0x61000c, "Lecture du sélecteur de classe")
    _, system = observe(0x458, 0x30700f0f)
    require(system == 0x612004, "Lecture SYS_CAP")
    profile = subprocess.check_output([READER, "--profile"], text=True, timeout=5).splitlines()
    require(profile == ["000000=134000a1", f"{hardware:06x}=02080000", f"{system:06x}=30700f0f"],
            "Adresses ou valeurs du lecteur de liens")
    print(f"PROFIL_580_RUST=PASS CLASSE={selector:06x} HW_SYS_CAP={hardware:06x} SYS_CAP={system:06x}")


def selectors(d, disp, layout):
    slots = {0x5b0: "024560", 0x600: "024877", 0x608: "024921", 0x5a8: "023486",
             0x5c8: "023297", 0x1378: "024235"}
    for slot, name in slots.items():
        require(f.q(disp+slot) == f.by_name["_nv"+name+"rm"], "Liaison HAL GP104")
    f.cpu.ctl_flush_tb()
    count = f.call(f.q(disp+0x1378), f.GPU, disp)
    require(count == 7 and f.d(disp+0x1ab8) == 4, "Profil PAD/SOR")
    f.wd(disp+0x1f78, count)
    words = [0x10000 + i for i in range(count)]
    d.io.clear()
    d.reads = words.copy()
    f.call(f.q(disp+0x5b0), f.GPU, disp)
    require(not d.reads and [f.d(disp+0x2050+4*i) for i in range(count)] == words
            and [(op, v) for op, _, v in d.io] == [("r", w) for w in words], "Capture des liens")
    addresses = [reg for _, reg, _ in d.io]
    cases = subprocess.check_output([READER, "--vectors"], timeout=5).decode().splitlines()
    seen = set()
    invalid = 0
    for row in cases:
        index, address, value, sor, link = (int(x, 16) for x in row.split())
        require(address == addresses[index], "Adresse PAD")
        seen.add((index, value))
        f.wd(layout.device+0x5cc, 1 << index)
        outputs = []
        for off in (0x600, 0x608, 0x5a8, 0x5c8):
            f.state["events"].clear()
            d.io.clear()
            d.reads = [value]
            output = f.call(f.q(disp+off), f.GPU, disp,
                            index if off >= 0x600 else layout.device) & 0xffffffff
            outputs.append(output)
            events = (["e:e9357ee:6dc1100", "e:e9357ee:6df0000", "A:6df"]
                      if off == 0x600 and link == 0xff else [])
            require(d.io == [("r", address, value)] and not d.reads and f.state["events"] == events,
                    f"Accès ou assertion PAD {row}")
        # A returning assertion in 024877 yields zero. The observation
        # policy explicitly rejects this input instead of declaring it off.
        raw, sublink, selected, mask = outputs
        require(selected == sor and raw == ((sor+1) & 0xffffffff)
                and sublink == (value >> 4 & 1), f"Sortie SOR {row}")
        if link == 0xff:
            invalid += 1
            require(mask == 1 << sublink and value & 15 > 4, "Sélecteur invalide")
        else:
            require(mask == link, f"Sous-lien {row}")
    require(len(seen) == len(cases) == 448 and invalid == 308, "Couverture des vecteurs")
    print(f"LIENS_580_RUST=PASS CAS={len(seen)} INVALIDES={invalid} LECTURES_HAL={4*len(seen)+7}")


def board(d, disp, layout, image, occupied):
    """Run the entire four-row interpreter with modeled platform and objects."""
    # _nv006692rm SOR metadata. The FIFO harness supplies the GPU owner.
    ro = f.BASES[".rodata"]
    for i in range(4):
        sor = f.q(disp+0x1a98+8*i)
        for j in range(3):
            f.wq(sor+8*j, ro+0x4da0180+24*j)
    text = f.BASES[".text"]
    require(f.by_name["_nv000057rm"] == text+0x24db20
            and f.by_name["_nv021797rm"] == text+0x24fc60, "Version du pilote")
    dcb = layout.dcb
    # Remove the synthetic device from Topology. The identifier bank can
    # optionally be preoccupied to demonstrate the effect on assignment.
    f.wd(disp+0x1d88, 0)
    f.wq(disp+0x1b08, 0)
    f.wd(disp+0x1d0c, 0)
    f.wd(disp+0x2b0c, occupied)
    vb, offset = f.allocate(0x2000), f.allocate(4)
    buf = 0x50000000
    f.cpu.mem_map(buf, 0x10000, UC_PROT_READ)
    f.cpu.mem_write(buf, image)
    f.wq(f.GPU+0x20c8, vb)
    f.wd(f.GPU+0xcf4, 0x1bf01043)
    f.wq(vb+0x2e8, buf)
    f.wd(vb+0x2f0, len(image))
    f.cpu.ctl_flush_tb()
    require(f.call(f.q(dcb+0x100), f.GPU, dcb, offset) == 0 and f.d(offset) == 0x54dd,
            "Adresse DCB")
    f.wd(dcb+0x180, f.d(offset))
    require(not f.b(disp+0x1916) and f.call("_nv000055rm", f.GPU, f.d(offset)) == 0x41
            and f.b(disp+0x1916) == 1 and f.d(dcb+0x17c) == f.d(vb+0x510) == 0x41,
            "Activation du routage par version DCB")
    # Simulated platform and I2C capabilities. No peripheral emulation.
    bus = f.allocate(0x8000)
    f.wq(f.GPU+0x20e8, bus)
    f.wq(f.GPU+0x2118, f.allocate(0x8000))
    for i in range(15):
        f.wd(bus+0xfb0+4*i, 0x10)
    for name in ("059935", "060136"):
        d.hook(f.by_name["_nv"+name+"rm"], lambda *_: 0)
    devices = []
    calls = []

    def create(out, owner, flags, *_, dp):
        require((owner, flags) == (disp, 0) and len(devices) < 4 and f.STACK < out < base
                and dp == (len(devices) < 2), "Allocation DCB")
        # _nv006477rm (DP) and _nv006695rm (TMDS) use the same subobject offsets.
        meta = ro + (0x4d9fd00 if dp else 0x4da0260)
        size = 0x16e0 if dp else 0xe88
        require(f.d(f.q(meta)) == size, "Taille de la classe DCB")
        dev = f.allocate(size)
        devices.append(dev)
        for i, sub in enumerate((0, 8, 16, 24, 72)):
            require(f.d(meta+24*i+16) == sub, "Décalage de classe DCB")
            f.wq(dev+sub, meta+24*i)
        f.wq(dev+0xe00, dev+16)
        f.wq(dev+0xe08, dev+8)
        f.wq(dev+8+0x580, dev+16)
        f.wq(out, dev)
        return 0

    def initialize(gpu, owner, target, ident, *_):
        require((gpu, owner) == (f.GPU, disp), "Propriétaire DCB")
        calls.append((target-devices[-1], ident))
        f.wd(devices[-1]+16+0x94, ident)
        return 0

    d.hook(f.by_name["_nv006477rm"], lambda *args: create(*args, dp=True))
    d.hook(f.by_name["_nv006695rm"], lambda *args: create(*args, dp=False))
    for name in ("021624", "021625", "021648"):
        d.hook(f.by_name["_nv"+name+"rm"], initialize)
    f.wd(disp+0x1f78, f.call(f.q(disp+0x1378), f.GPU, disp))
    base = f.STACK+0x80000
    stack = base-0x210
    f.cpu.reg_write(f.UC_X86_REG_RBP, base)
    f.cpu.reg_write(f.UC_X86_REG_RSP, f.STACK+0xe0000-8)
    f.wq(f.STACK+0xe0000-8, f.STOP)
    f.cpu.reg_write(f.ARGS[0], f.GPU)
    f.cpu.reg_write(f.ARGS[1], f.d(offset))
    f.cpu.ctl_flush_tb()
    f.state["events"].clear()
    d.io.clear()
    # Stop on return from _nv021797rm, before the next stage of _nv000057rm.
    # Row 0 has bit 16 of its second word set. This logs 0x8071000 and
    # sets the byte at +0x595 (0x2505b0), without an assertion.
    f.cpu.emu_start(text+0x24db20, text+0x24e46a, count=200000)
    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text+0x24e46a
            and not (f.cpu.reg_read(f.UC_X86_REG_RAX) & 0xffffffff) and not d.io
            and f.state["events"] == ["e:e8f3d08:8071000"], "Interpréteur DCB")
    f.state["events"].clear()
    ports = f.q(stack+0x58)
    ids = [f.d(stack+0x158+12*i) for i in range(4)]
    expected = [v << (4 if occupied else 0) for v in (0x400, 0x100, 0x200, 0x800)]
    require(f.d(stack+0x48) == 4 and [f.d(ports+12*i) for i in range(3)] == [0x47, 0x46, 0x61]
            and ids == expected and len(devices) == 4 and f.d(disp+0x1d88) == 4
            and calls == [(off, ident) for ident in ids for off in (8, 0)], "Table préparée")
    require([f.d(dcb+0x188+4*i) for i in range(4)] == ids and
            [f.d(disp+0x1f5c+4*i) for i in range(7)] ==
            [0, 0, ids[1] | ids[2], ids[0], ids[3], 0, 0], "Publication des identifiants")
    require([f.b(v+8+0x595) for v in devices[:2]] == [1, 0], "Attribut DP")
    for i, dev in enumerate(devices):
        pad, link = [(3, 2), (2, 1), (2, 1), (4, 1)][i]
        require(f.d(dev+16+0xc4) == 15 and f.d(dev+16+0xc8) == i
                and f.d(dev+8+0x5c8) == (2 if i == 3 else 1) and f.d(dev+8+0x5cc) == 1 << pad
                and f.d(dev+8+0x5d0) == link,
                f"Routage DCB {i}")
    print(f"DCB_ENTREES_580=PASS VERSION=41 OCCUPES={occupied:x} ID_SIMULES="
          + ",".join(f"{v:x}" for v in ids) + " DP_0=D DP_1=C SERVICES_SIMULES=OUI")
    return devices, ids


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rom", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--occupied", action="store_true")
    parser.add_argument("--liens", type=Path, help="result.log de la collecte de liens v2")
    parser.add_argument("--retour", type=Path, help="result.log de la collecte de retour SOR1")
    parser.add_argument("--repli", type=Path, help="result.log des masques avant fermeture")
    parser.add_argument("--irq", type=Path, help="result.log des quatre têtes avant acquittement")
    parser.add_argument("--pmc", type=Path, help="result.log de l'interruption globale")
    parser.add_argument("--core", type=Path, help="result.log des quatre mots Core avant modification")
    parser.add_argument("--classe", type=Path, help="result.log de la liste de classes et des méthodes Core")
    parser.add_argument("--cycle", type=Path, help="result.log des opérandes du superviseur")
    args = parser.parse_args()
    if args.cycle and not args.classe:
        parser.error("--cycle exige --classe")
    if args.classe and not args.core:
        parser.error("--classe exige --core")
    if args.core and not args.pmc:
        parser.error("--core exige --pmc")
    if args.pmc and not args.irq:
        parser.error("--pmc exige --irq")
    if args.irq and not args.repli:
        parser.error("--irq exige --repli")
    if args.repli and not args.retour:
        parser.error("--repli exige --retour")
    if args.retour and not args.liens:
        parser.error("--retour exige --liens")
    if (args.liens or args.occupied or args.sha256) and not args.rom:
        parser.error("--rom et --sha256 requis")
    construct(0, 0, 0)
    with Legacy(f) as driver:
        display, _, context = bindings(driver, topology=True, native_intr=args.pmc is not None)
        topology = Topology(driver, display, context)
        if args.rom:
            with args.rom.open("rb") as source:
                data = source.read(59393)
            require(len(data) == 59392 and hashlib.sha256(data).hexdigest() == args.sha256,
                    "Copie vidéo différente")
            devices, ids = board(driver, display, topology, data, 0xf00 if args.occupied else 0)
            if args.liens:
                from replay_pad_return import replay
                replay(driver, display, topology, devices, ids, args.liens, READER,
                       args.retour, args.repli, args.irq, args.pmc, args.core, args.classe, args.cycle)
        else:
            verify_profile(driver, display, context)
            selectors(driver, display, topology)

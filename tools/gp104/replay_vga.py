"""CPU-only GP104 EVO 0208 checks. Never translate a CPU BAR into a VRAM offset."""
import re

import report
from replay_engine_cache import require
from replay_surface import Display


def origin(text):
    """NV_IS_CONSOLE_MAPPED in 580.178.04 nv.h. Require the original range
    on both sides of BEFORE_INSMOD. The replacement's own labels end in 'fb'.
    They identify the BAR containers only and must never select the console.
    """
    lines = text.splitlines()
    extents = [s for s in lines if s.startswith("FB_APERTURE=")]
    require(len(extents) == 1, "Plage de démarrage ambiguë")
    match = re.fullmatch(r"FB_APERTURE=([13]) ([0-9]{1,20}) ([0-9]{1,20})", extents[0])
    require(match, "Plage de démarrage invalide")
    index, lo, hi = map(int, match.groups())
    require(lines.count("BEFORE_INSMOD") == 1, "Séparation des ressources absente")
    before = [set(), set()]
    bars = {}
    second = False
    for line in lines:
        if line == "BEFORE_INSMOD":
            second = True
        if not line.startswith(("BEFORE_BAR", "AFTER_BAR")):
            continue
        row = re.fullmatch(r"(BEFORE|AFTER)_BAR([13])=(0x[0-9a-f]{1,16})-(0x[0-9a-f]{1,16}) (.+)", line)
        require(row, "Ressource PCI invalide")
        phase, bar, start, end, owner = row.groups()
        bar, start, end = int(bar), int(start, 16), int(end, 16)
        require(0 < start <= end, "Bornes PCI")
        if phase == "BEFORE":
            owners = before[int(second)]
            require(not bars and (bar, start, end) == (index, lo, hi) and owner not in owners
                    and re.fullmatch(r"BOOTFB|simpledrm|simple-framebuffer(?:\.[0-9]+)?", owner),
                    "Ressource firmware incohérente")
            owners.add(owner)
        else:
            require(second and owner == "nvidia_rs_gp104_fb" and bar not in bars, "Reprise ambiguë")
            bars[bar] = start, end
    require(before[0] == before[1] and before[0] and set(bars) == {1, 3}, "Relevé PCI incomplet")
    require(max(bars[1][0], bars[3][0]) > min(bars[1][1], bars[3][1]), "BAR superposées")
    start, end = bars[index]
    require(start <= lo <= hi <= end, "Plage hors BAR")
    offset = lo - start
    path = {(1, 0): "GOP", (3, 0x1000000): "VBIOS"}.get((index, offset), "INDETERMINEE")
    return f"CONSOLE_580={path} BAR_LINUX={index} DECALAGE={offset:#x} TRADUCTION_VRAM=NON_ETABLIE"


class Legacy(Display):
    """Bind the two HAL owners and the real getters on a synthetic GP104."""

    def bind_208(self):
        f = self.f
        self.bind(0x208)
        # _nv006699rm casts chip (0x74bc71) first and RM (0x34a6d6) second.
        self.vga = self.obj+0xa000
        f.cpu.mem_write(self.vga, bytes(0x150))
        f.call("_nv006019rm", self.vga, f.CHIP, self.owner)
        f.wq(f.GPU+0x1f70, self.obj)
        f.wq(self.obj+0x1a70, self.vga)
        require(not f.b(f.GPU+0x994) and not f.b(self.obj+0x190a), "Voie VGA synthétique inactive")
        for obj, slots in (
            (self.vga, {0xb0: "060352", 0xc0: "060370", 0xe8: "060407",
                        0xf8: "060372", 0x108: "060378", 0x138: "060396"}),
            (self.obj, {0x1e8: "023333", 0x310: "024292", 0x330: "024297", 0x338: "024494", 0x1348: "023691",
                        0x1350: "023688", 0x1368: "024537"}),
        ):
            for slot, name in slots.items():
                require(f.q(obj+slot) == f.by_name["_nv"+name+"rm"], f"Liaison 0208 {slot:x}")

    def pointer(self, raw, work):
        f, out = self.f, self.out
        f.cpu.mem_write(out, b"\xff"*16)
        self.reads = [raw]
        self.io.clear()
        rc = f.call(f.q(self.vga+(0xc0 if work else 0xb0)), f.GPU, self.vga,
                    out, out+8, out+12) & 0xffffffff
        require(self.io == [("r", 0x619f04 if work else 0x619f00, raw)], "Lecture VGA")
        if rc:
            require(rc == 0xffff and f.q(out+8) == 2**64-1, "Cible VGA inattendue")
            return "RC=ffff"
        return f"RC=0 CIBLE_RM={f.d(out+8)} VALIDE={f.b(out+12)} ADRESSE={f.q(out):#x}"

    def snapshot(self, values):
        f, out = self.f, self.out
        pending, control, screen, workspace = values
        self.io.clear()
        self.reads = [pending, pending]
        event, mask = [f.call(f.q(self.obj+i), f.GPU, self.obj, 0) & 0xffffffff for i in (0x310, 0x330)]
        require(self.io == [("r", 0x6100ac, pending)]*2, "Registre d’événements")
        # Save group 8 in _nv060407rm reads 34 words. Only the +f0 field is
        # compared, and all other words here are synthetic even during replay.
        self.io.clear()
        self.reads = list(range(34))
        self.reads[31] = control
        f.wd(out+0xf0, control ^ 0xffffffff)
        f.call(f.q(self.vga+0xe8), f.GPU, self.vga, 8, out)
        require(len(self.io) == 34 and self.io[31] == ("r", 0x6194e8, control)
                and f.d(out+0xf0) == control, "Sauvegarde VGA")
        actual = (f"EVT={event} MASQUE={mask} CONTROLE={control:08x}",
                  self.pointer(screen, False), self.pointer(workspace, True))
        require(actual == report.vga_snapshot(values), "Décodage VGA différent de NVIDIA 580")
        # _nv023333rm is the getter used before the transition. It can
        # return bit 0 even after reporting a disagreement with bit 1.
        self.io.clear()
        self.reads = [control]
        f.wd(out, 0xffffffff)
        events = f.state["events"]
        start = len(events)
        f.call(f.q(self.obj+0x1e8), f.GPU, self.obj, out)
        request, response = control & 1, (control >> 1) & 1
        expected = [] if request == response else ["e:efb0da6:1140000", "A:114"]
        require(self.io == [("r", 0x6194e8, control)] and f.d(out) == request
                and events[start:] == expected, "Lecture préalable VGA différente de NVIDIA 580")
        return request, response


def replay(f, rows):
    words = dict(rows)
    if words[0x705] >> 16 != 0x208:
        return
    previous = f.q(f.GPU+0x1f70)
    try:
        with Legacy(f) as display:
            display.bind_208()
            pairs = [display.snapshot(tuple(words[base+i] for i in range(4)))
                     for base in (0x709, 0x710, 0x809, 0x810)]
    finally:
        f.wq(f.GPU+0x1f70, previous)
    print("REJEU_VGA_580=PASS ECHANTILLONS=4 ARRET_PHYSIQUE=NON_ETABLI")
    print("VGA_PAIRES_INITIALES_580=" + ",".join(f"{a}/{b}" for a, b in pairs)
          + " BIT_7_619494=NON_MESURE TRANSITION=NON_TESTEE")

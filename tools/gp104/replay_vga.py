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
            (self.vga, {0x48: "060343", 0x50: "060357", 0x80: "060363", 0x128: "060390",
                        0xb0: "060352", 0xc0: "060370", 0xe8: "060407",
                        0xf8: "060372", 0x108: "060378", 0x138: "060396"}),
            (self.obj, {0x1e8: "023333", 0x310: "024292", 0x330: "024297", 0x338: "024494", 0x1348: "023691",
                        0x1350: "023688", 0x1368: "024537"}),
        ):
            for slot, name in slots.items():
                require(f.q(obj+slot) == f.by_name["_nv"+name+"rm"], f"Liaison 0208 {slot:x}")

    def output_counts(self, raw, disp=None):
        """Three limits in _nv023755rm, in _nv035174rm iteration order.

        These are object counts, never evidence of a connected output.
        Only the first getter reads a register on this 0208 binding.
        """
        f = self.f
        disp = self.obj if disp is None else disp
        self.io.clear()
        self.reads = [raw]
        counts = []
        for offset, name in ((0x458, "024220"), (0x448, "024244"), (0x440, "024241")):
            target = f.q(disp+offset)
            require(target == f.by_name["_nv"+name+"rm"], f"Accesseur de sortie {offset:x}")
            counts.append(f.call(target, f.GPU, disp) & 0xffffffff)
        require(self.io == [("r", 0x612004, raw)] and not self.reads
                and counts == [((raw >> 4) & 15).bit_length(), 4, 3], "Limites de sorties EVO")
        require(counts[0] <= 3, "Nombre de sorties hors limites de _nv023755rm")
        return tuple(counts)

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

    def crtc(self, words):
        """Repeat each saved word across getters. No post-ACK state exists."""
        f = self.f
        f.call(f.q(self.vga+0x48), self.vga)
        require(f.d(self.vga+0x14c) == 16, "Initialisation des banques CRTC")
        gate, general, heads = report.crtc_fields(words)
        count = 0

        def verify(head, selector, reg, raw, expected):
            nonlocal count
            self.io.clear()
            self.reads = [raw]
            start = len(f.state["events"])
            actual = f.call("_nv060364rm", f.GPU, self.vga, head, selector) & 255
            require(self.io == [("r", reg, raw)] and not self.reads and expected == actual
                    and len(f.state["events"]) == start, f"Champ CRTC {head}/{selector:x}")
            count += 1

        verify(0, 0x50, 0x619494, words[0], gate)
        for selector in (0x3e, 0x3d):
            verify(0, selector, 0x61949c, words[1], general >> (selector-0x3d) & 1)
        for head, flags in enumerate(heads):
            for selector in (0x40, 0x3f, 0x43, 0x42, 0x41, 0x44, 0x45):
                verify(head, selector, 0x619e00+16*head, words[2+head], flags >> (selector-0x3f) & 1)
        return count


def verify_outputs(d, profile, samples):
    """Compare the two raw results, then stop each head path at +1320.

    Only the requested method and data are recorded. The seven words
    are not pointers. Never send a method or reuse the channel state.
    """
    from emulate_crtc_head import bind_head
    f = d.f
    disp = f.allocate(0x60000)
    f.call("_nv005960rm", disp, d.owner, f.CHIP)
    f.call("_nv005816rm", disp, d.owner, f.CHIP)
    f.wq(f.GPU+0x1f70, disp)
    f.wq(disp+0x3d38, d.obj+0x5000)
    f.wd(disp+0x1a20, 4)
    bind_head(d, disp, profile)

    def record(gpu, owner, channel, method, data, flag):
        require((gpu, owner, channel, flag) == (f.GPU, disp, 0, 0), "Commande EVO inattendue")
        d.io.append(("method", method, data))
        return 0

    f.wq(disp+0x1320, f.STOP+0x490)
    d.hook(f.STOP+0x490, record)
    total = checks = 0
    for row in samples:
        for i, method in enumerate((0x200, 0x220, 0x240, 0x260, 0x300, 0x320, 0x340)):
            slot, objects, handler, index = ((0x9d8, 0x1a98, 0xc0, i) if i < 4 else
                                              (0x9e0, 0x1ae8, 0xa0, i-4))
            output = f.q(disp+objects+8*index)
            a, b = row[2*i:2*i+2]
            d.io.clear()
            d.reads = [a, b]
            f.wd(d.out, a ^ 0xffffffff)
            f.wd(d.out+8, b ^ 0xffffffff)
            f.call(f.q(disp+slot), f.GPU, disp, index, d.out, d.out+8, 1, stack=(0,))
            read = ("r", 0x660000+method, a)
            require(d.io == [read, ("r", 0x640000+method, b)] and not d.reads
                    and (f.d(d.out), f.d(d.out+8)) == (a, b), "Vues de sortie divergentes")
            total += 2
            for h in range(4):
                d.io.clear()
                d.reads = [a]
                rc = f.call(f.q(output+handler), f.GPU, disp, output, h) & 0xffffffff
                expected = [read]
                if a & (1 << h):
                    expected.append(("method", method, a & ~(1 << h)))
                require(rc == 0 and not d.reads and d.io == expected, f"Sélection de sortie {i}/{h}")
                checks += 1
    require((total, checks) == (56, 112), "Couverture des sorties")
    return total, checks


def replay(f, rows):
    words = dict(rows)
    if words[0x705] >> 16 != 0x208:
        return
    previous, kernel = f.q(f.GPU+0x1f70), f.q(f.GPU+0x1f58)
    try:
        with Legacy(f) as display:
            display.bind_208()
            samples = [tuple(words[base+i] for i in range(10)) for base in (0x709, 0x714, 0x809, 0x814)]
            pairs = [display.snapshot(row[:4]) for row in samples]
            fields = sum(display.crtc(row[4:]) for row in samples)
            require(fields == 124, "Champs CRTC incomplets")
            limits = {display.output_counts(words[i]) for i in (0x704, 0x7a3, 0x804, 0x8a3)}
            require(len(limits) == 1, "Limites de sorties variables")
            routes = [tuple(words[base+i] for i in range(16)) for base in (0x7b0, 0x7c0, 0x8b0, 0x8c0)]
            total, checks = verify_outputs(display, words[0x704], routes)
    finally:
        f.wq(f.GPU+0x1f70, previous)
        f.wq(f.GPU+0x1f58, kernel)
    print("REJEU_VGA_580=PASS ECHANTILLONS=4 ARRET_PHYSIQUE=NON_ETABLI")
    print("VGA_PAIRES_INITIALES_580=" + ",".join(f"{a}/{b}" for a, b in pairs)
          + f" CHAMPS_CRTC_580={fields} HYPOTHESE_AVANT_ACQUITTEMENT={report.crtc_path(samples)}"
          + " TRANSITION=NON_TESTEE")
    print("SORTIES_OBJETS_580=" + ",".join(map(str, limits.pop()))
          + " TETES_SI_CHAMPS_INCHANGES=" + candidate_heads(samples, (words[0x708], words[0x808]))
          + " TRANSITION=NON_TESTEE")
    decoded = report.output_routes(routes)
    print(f"REJEU_ROUTES_580=PASS MOTS={total} SELECTIONS={checks}"
          f" MASQUES={decoded['ROUTES_MASQUES']} VUES={decoded['ROUTES_VUES']}"
          " METHODES=INTERCEPTEES ARRET_PHYSIQUE=NON_ETABLI")


def candidate_heads(samples, core):
    """Conditional +e8 dispatch on the direct path, never a stop decision."""
    if report.crtc_path(samples) != "DIRECT" or len(core) != 2 or core[0] != core[1] or core[0] & 1:
        return "INDETERMINEES"
    _, _, heads = report.crtc_fields(samples[0][4:])
    return ",".join(str(i) for i, flags in enumerate(heads) if flags & 0x67) or "AUCUNE"

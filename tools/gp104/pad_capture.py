"""Strict offline validation of the GX501VIK links and SOR1 reports."""
import re

from replay_engine_cache import require

PADS = tuple(0x612308 + i*128 for i in range(7))
VGA = tuple(0x619e08 + h*16 for h in range(4))
SOR = tuple(base + i*32 for base in (0x660200, 0x640200) for i in range(4))


RETURN_REGS = (0x612b00, 0x612b00, 0x612004, 0x61c800, 0x619480, 0x619498,
               0x619e04, 0x619e0c, 0x619e14, 0x619e1c, 0x619e24, 0x619e2c, 0x619e34, 0x619e3c)
PROFILE = [0x800, 0x800, 0x800, 0x732, 0x800, 0x800, 0x800]


def parse_links(text):
    """Only accept the two complete, stable passes of the D-only profile."""
    lines = text.splitlines()
    require(len(lines) == 23 and lines[:4] == [
        "MODE=liens KERNEL=7.3.8-1-MANJARO",
        "CONTROLE_EVO_ARCHIVE=36/36 LECTEUR_LIENS=OK REVISION=2 PROFIL_EVO=2/2",
        "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
        "CONFIRMATION_LIENS=ACCEPTEE"], "En-tête liens v2")
    require(lines[-1] == "LIENS_EXIT=0", "Collecte inachevée")
    return parse_frames(lines[4:-1])


def array(key, size):
    return key + r"=\[" + ", ".join(["([0-9a-f]{8})"]*size) + r"\]"


def parse_frames(lines):
    require(len(lines) == 18, "Nombre de lignes des liens")
    frames = []
    for n, start in ((1, 0), (2, 5)):
        pattern = "\n".join([
            f"PASSE_LIENS={n}", array(f"LIENS_BRUTS_{n}", 7),
            array(f"SOR_660_{n}", 4)+" "+array(f"SOR_640_{n}", 4),
            array(f"VGA_{n}", 4)+f" SOR1_POWER_{n}=00000001", f"SOR1_B_61C984_{n}=00000000"])
        fields = re.fullmatch(pattern, "\n".join(lines[start:start+5]))
        require(fields, f"Passe liens {n} incomplète ou autre branche")
        values = [int(x, 16) for x in fields.groups()]
        require([v & 15 for v in values[:7]] == [0, 0, 0, 2, 0, 0, 0] and values[3] & 16
                and values[7:] == [0, 0x901, 0, 0]*2 + [1, 0, 0, 0]
                and all(v != 0xffffffff and v >> 16 != 0xbadf for v in values),
                f"Profil liens {n} incohérent")
        frames.append(dict(zip(PADS+SOR+VGA, values, strict=True)) | {0x61c804: 1, 0x61c984: 0})
    require(frames[0] == frames[1] and lines[10:] == [
        *(f"LIEN_{c}="+("SOR1_B" if c == "D" else "NON_ROUTE") for c in "ABCDEFG"),
        "ROUTAGE=D_VERS_SOR1_B_TETE0"], "Relevé variable ou bilan incohérent")
    return frames


def check_pads(saved, writes, reads):
    # Compare complete transfers, including the six disconnected words.
    require(writes == [("w", r, saved[r]) for r in PADS] and
            reads == [("r", r, saved[r]) for r in PADS], "Restitution des liens incomplète")


def parse_return(text):
    """Check all fields printed by the unprivileged reader, including its summary."""
    lines = text.splitlines()
    require(len(lines) == 23, "Collecte de retour incomplète")
    frames = parse_frames(lines[:5] + lines[6:11] + lines[12:20])
    require([frames[0][r] for r in PADS] == PROFILE, "Liens différents de la v2")
    passes = []
    for n in (1, 2):
        fields = re.fullmatch(array(f"RETOUR_BRUT_{n}", len(RETURN_REGS)), lines[6*n-1])
        require(fields, "Format de la passe de retour")
        raw = [int(x, 16) for x in fields.groups()]
        require(raw[0] == raw[1] and raw[2] == 0x30700f0f
                and all(v != 0xffffffff and v >> 16 != 0xbadf for v in raw), "Lecture SOR1 invalide")
        passes.append(raw)
    require(passes[0] == passes[1], "Registres de retour variables")
    clock, caps = raw[1], raw[3]
    active = bool(caps & 0x03000000)
    predicted = ("SANS_ASSERTION" if (clock >> 16 & 3) == int(active) else
                 "ASSERTION_60" if active else "ASSERTION_72")
    require(lines[-3:] == [f"SOR1_612B00={clock:08x} SOR1_61C800={caps:08x}",
                           f"HYPOTHESE_025068={predicted} VGA_2E={raw[4]:08x} VGA_17={raw[5]:08x}",
                           "RETOUR_PHYSIQUE=NON_TENTE"], "Bilan de retour incohérent")
    return frames[0] | dict(zip(RETURN_REGS, raw, strict=True))

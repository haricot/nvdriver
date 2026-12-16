"""Fixed class table and the two pairs per head read by _nv024350rm."""
from itertools import product
import re

import core_capture
from core_capture import DENIAL, render
from replay_engine_cache import require

CLASSES = (0x610000, 0x610004, 0x610008)
METHODS = tuple(base+0x300*h+offset for h in range(4)
                for base in (0x660000, 0x640000) for offset in (0x52c, 0x530))
REGS = CLASSES + METHODS
CORE = (0, 0x0caa0540, 0x0caa0540, 0xa060a060)
HEADER = "REGISTRES_CLASSE=[" + ", ".join(f"{r:06x}" for r in REGS) + "]"
RECEIPT = core_capture.RECEIPT + " CORE=2/2 LECTEUR_CLASSE=OK"
CASES = tuple(product((0x12340000, 0xffff0270, 0x43210280), repeat=3))


def ids(words):
    return [word & 0xffff for word in words[:3] if word & 0xffff]


def summary(words):
    items = ids(words)
    return ("LISTE_16=["+", ".join(f"{v:04x}" for v in items)
            +f"] PRESENT_0280={int(0x280 in items)}")


def vectors(text):
    require(text.splitlines() == ["PROFIL_CORE="+render(CORE), HEADER, *map(summary, CASES)],
            "Vecteurs de la liste de classes")


def parse_classe(text):
    lines = text.splitlines()
    require(len(lines) == 7 and lines[0] == HEADER and lines[-1] == DENIAL, "Relevé de classe incomplet")
    samples = []
    for n in (1, 2):
        require(lines[2*n-1] == f"PASSE_CLASSE={n}", "Ordre des relevés de classe")
        match = re.fullmatch(rf"CLASSE_BRUT_{n}=\[([0-9a-f]{{8}}(?:, [0-9a-f]{{8}}){{18}})\]", lines[2*n])
        require(match, "Format du relevé de classe")
        words = tuple(int(v, 16) for v in match[1].split(", "))
        require(all(v != 0xffffffff and v >> 16 != 0xbadf for v in words), "Valeur de classe invalide")
        samples.append(words)
    require(samples[0] == samples[1] and lines[5] == summary(samples[0]), "Liste ou méthodes incohérentes")
    return dict(zip(REGS, samples[0], strict=True))


def parse_report(text):
    lines = text.splitlines()
    expected = [
        RECEIPT,
        "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
        "CONFIRMATION_CLASSE=ACCEPTEE",
    ]
    require(len(text) <= 4096 and len(lines) == 12 and lines[0] in
            ("MODE=classe KERNEL=7.3.8-1-MANJARO", "MODE=classe KERNEL=7.3.9-1-MANJARO")
            and lines[1:4] == expected and lines[-1] == "CLASSE_EXIT=0", "Reçu de classe incomplet")
    return parse_classe("\n".join(lines[4:-1]))

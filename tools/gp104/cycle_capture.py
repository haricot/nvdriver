"""Fixed operands for GP104 supervisor events. No hardware backend."""
import re

import classe_capture
from core_capture import DENIAL, render
from replay_engine_cache import require

CLASSE = (0x987d0280,) + (0,)*18
HEAD = tuple(0x62c03c + 0x800*h for h in range(4))
LIMIT = tuple(0x62c064 + 0x800*h for h in range(4))
BLOCK = tuple(0x620000 + 0x800*i + off for i in range(3) for off in (0x18, 0x28, 0x34))
REGS = HEAD + LIMIT + (0xe610, 0xe61c, 0xe1b8) + BLOCK + (0x616300,)
HEADER = "REGISTRES_CYCLE=[" + ", ".join(f"{r:06x}" for r in REGS) + "]"
RECEIPT = classe_capture.RECEIPT + " CLASSE=2/2 LECTEUR_CYCLE=OK"


def delta(words, extended):
    changes = [0]*4
    changes += [v ^ 63 if extended and v & 63 != 63 else 0 for v in words[4:8]]
    changes += [(~v) & 15 for v in words[8:10]]
    changes += [words[10] & 0x01800000]
    changes += [v & (0x8000 if i % 3 == 0 else 15) for i, v in enumerate(words[11:20])]
    return tuple(changes + [words[20] & 0x7fff])


def vectors(text):
    expected = ["PROFIL_CLASSE="+render(CLASSE), HEADER]
    for v in [*(1 << n for n in range(32)), 0, 0xffffffff, 0x8000003f, 0xa55a5aa5]:
        expected.extend(render(delta([v]*21, mode)) for mode in (False, True))
    require(text.splitlines() == expected, "Vecteurs de comparaison du cycle")


def parse_cycle(text):
    lines = text.splitlines()
    require(len(lines) == 8 and lines[0] == HEADER and lines[-1] == DENIAL, "Relevé de cycle incomplet")
    samples = []
    for n in (1, 2):
        require(lines[2*n-1] == f"PASSE_CYCLE={n}", "Ordre des relevés de cycle")
        match = re.fullmatch(rf"CYCLE_BRUT_{n}=\[([0-9a-f]{{8}}(?:, [0-9a-f]{{8}}){{20}})\]", lines[2*n])
        require(match, "Format du relevé de cycle")
        words = tuple(int(v, 16) for v in match[1].split(", "))
        require(all(v != 0xffffffff and v >> 16 != 0xbadf for v in words), "Valeur de cycle invalide")
        samples.append(words)
    require(samples[0] == samples[1] and lines[5:7] == [
        "XOR_SIMULE_BASE="+render(delta(words, False)), "XOR_SIMULE_SEUIL63="+render(delta(words, True))],
        "Cycle ou projections incohérentes")
    return dict(zip(REGS, words, strict=True))


def parse_report(text):
    lines = text.splitlines()
    expected = [
        RECEIPT,
        "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
        "CONFIRMATION_CYCLE=ACCEPTEE",
    ]
    require(len(text) <= 4096 and len(lines) == 13 and lines[0] in
            ("MODE=cycle KERNEL=7.3.8-1-MANJARO", "MODE=cycle KERNEL=7.3.9-1-MANJARO")
            and lines[1:4] == expected and lines[-1] == "CYCLE_EXIT=0", "Reçu de cycle incomplet")
    return parse_cycle("\n".join(lines[4:-1]))

"""Decode the four Core operands. Never use a report as a command stream."""
import re

import pmc_capture
from replay_engine_cache import require

REGS = (0x640000, 0xe2f0, 0xe2f4, 0xe600)
HEADER = "REGISTRES_CORE=[" + ", ".join(f"{r:06x}" for r in REGS) + "]"
RECEIPT = pmc_capture.RECEIPT + " PMC=2/2 LECTEUR_CORE=OK"
DENIAL = "ECRITURES_MATERIELLES=NON RESTAURATION=NON_TENTEE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT"


def delta(words):
    # Compare only the fields affected under the offline fixture's options.
    channel, a, b, head = words
    return ((channel ^ 0x18) & 0xffc, (a ^ 0x08000040) & 0x0f000040,
            (b ^ 0x08000040) & 0x0f000040, head & 0x00e000e0)


def render(values):
    return "[" + ", ".join(f"{v:08x}" for v in values) + "]"


def vectors(text):
    inputs = [*(1 << n for n in range(32)), 0, 0xffffffff, 0xa5a55a5a]
    require(text.splitlines() == [HEADER] + [f"{v:08x} {render(delta([v]*4))}" for v in inputs],
            "Vecteurs de comparaison du canal Core")


def parse_core(text):
    lines = text.splitlines()
    require(len(lines) == 7 and lines[0] == HEADER and lines[-1] == DENIAL, "Relevé Core incomplet")
    samples = []
    for n in (1, 2):
        require(lines[2*n-1] == f"PASSE_CORE={n}", "Ordre des relevés Core")
        match = re.fullmatch(rf"CORE_BRUT_{n}=\[([0-9a-f]{{8}}(?:, [0-9a-f]{{8}}){{3}})\]", lines[2*n])
        require(match, "Format du relevé Core")
        words = tuple(int(v, 16) for v in match[1].split(", "))
        require(all(v != 0xffffffff and v >> 16 != 0xbadf for v in words), "Valeur Core invalide")
        samples.append(words)
    require(samples[0] == samples[1] and lines[5] == "ECART_XOR_MODELE_SIMULE="+render(delta(words)),
            "Comparaison Core incohérente")
    return words


def parse_report(text):
    lines = text.splitlines()
    require(len(text) <= 4096 and len(lines) == 12 and lines[0] in
            ("MODE=core KERNEL=7.3.8-1-MANJARO", "MODE=core KERNEL=7.3.9-1-MANJARO") and
            lines[1:4] == [RECEIPT,
                           "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
                           "CONFIRMATION_CORE=ACCEPTEE"] and lines[-1] == "CORE_EXIT=0", "Reçu Core incomplet")
    return parse_core("\n".join(lines[4:-1]))

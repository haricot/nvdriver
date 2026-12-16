"""Global interrupt samples bracketing the display summary. Offline only."""
import re
import irq_capture
from replay_engine_cache import require

RECEIPT = irq_capture.RECEIPT + " IRQ=2/2 LECTEUR_PMC=OK"


def vectors(text):
    words = [0, 0xffffffff, 0xfbffffff, 0x0f100000, *(1 << i for i in range(32))]
    cases = [(split, mask, word, int(bool(word & (1 << 26) or mask and not split)))
             for split in range(2) for mask in range(16) for word in words]
    require(text.splitlines() == ["PMC=000100 MOTEUR=2"] +
            [" ".join(f"{n:x}" for n in row) for row in cases], "Vecteurs de sélection PMC")
    return cases


def archive(text):
    frames = irq_capture.parse_report(text)
    require(all(b8 == 0xb0000307 and pairs == [0x02000001]*2+[1]*6 and masks == [9, 1, 1, 1]
                for b8, pairs, masks in frames), "Profil de l'archive IRQ")
    return frames


def parse_pmc(text):
    lines = text.splitlines()
    require(len(lines) == 13, "Relevé PMC incomplet")
    samples, heads = [], []
    for n, pos in ((1, 0), (2, 5)):
        require(lines[pos] == f"PASSE_PMC={n}", "Ordre des passes PMC")
        match = re.fullmatch(rf"GLOBAL_{n}=\[([0-9a-f]{{8}}), ([0-9a-f]{{8}})\] "
                             rf"DISP_SI_KDISP_NUL_{n}=\[([01]), ([01])\]", lines[pos+1])
        require(match, "Format du relevé global")
        a, b, x, y = (int(s, 16) for s in match.groups())
        require(all(v != 0xffffffff and v >> 16 != 0xbadf for v in (a, b))
                and (a >> 26 & 1, b >> 26 & 1) == (x, y), "Sélection PMC incohérente")
        samples.append((a, b))
        heads.extend([f"PASSE_IRQ={n}", *lines[pos+2:pos+5]])
    return list(zip(samples, irq_capture.parse_irq("\n".join(heads+lines[10:])), strict=True))


def parse_report(text):
    lines = text.splitlines()
    require(len(text) <= 4096 and len(lines) == 18 and lines[0] in
            ("MODE=pmc KERNEL=7.3.8-1-MANJARO", "MODE=pmc KERNEL=7.3.9-1-MANJARO") and
            lines[1:4] == [RECEIPT,
                           "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
                           "CONFIRMATION_PMC=ACCEPTEE"] and lines[-1] == "PMC_EXIT=0", "Reçu PMC incomplet")
    return parse_pmc("\n".join(lines[4:-1]))

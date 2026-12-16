"""Cross-check the Core mask reader and its fixed GP104 inputs offline."""
import re

from pad_capture import array
from replay_engine_cache import require
import report
from return_report import compare_report

GUARDS = (0x6100ac, 0x6194e8, 0x610490, 0x611700)
MASKS = (0x610090, 0x6100a0, 0x6100c0, 0x6108c0, 0x6110c0, 0x6118c0, 0x6100b0, 0x6100d0)
CLEAR = (1, 1, 0x41, 0x41, 0x41, 0x41, 0x307, 0x7000f)
DETAIL = (0x6101d0, 0x6101d4, 0x6109d4, 0x6111d4, 0x6119d4, 0x616308)
DENIAL = "ARRET=NON_TENTE RESTAURATION=NON_TENTEE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT"


def check_inputs(layout, surface, links, text):
    require(layout.splitlines() == [key+"=["+", ".join(f"{r:06x}" for r in regs)+"]"
            for key, regs in (("GARDES", GUARDS), ("MASQUES", MASKS), ("DETAIL", DETAIL))],
            "Adresses du lecteur de repli")
    words = dict(surface)
    sor = tuple(report.sor1_registers())
    for base in (0x900, 0xb00):
        evo = {r: words[base+i] for i, r in enumerate(sor+report.EVO_REGS)}
        require((evo[0x610490], evo[0x611700]) == (0x48070088, 0), "Contrôle ou port Core")
        compare_report(text, links, evo)
    for base in (0x709, 0x714, 0x809, 0x814):
        require((words[base], words[base+1]) == (0x100, 0x803), "Contrôle VGA hors profil")


def parse_repli(text):
    lines = text.splitlines()
    require(len(lines) == 9 and lines[-1] == DENIAL, "Relevé de repli incomplet")

    def read(key, length, line):
        match = re.fullmatch(array(key, length), line)
        require(match, "Format "+key)
        values = tuple(int(x, 16) for x in match.groups())
        require(all(v != 0xffffffff and v >> 16 != 0xbadf for v in values), "Mot MMIO invalide")
        return values

    frames = []
    for n, i in ((1, 0), (2, 3)):
        require(lines[i] == f"PASSE_REPLI={n}", "Ordre des passes")
        frames.append((read(f"MASQUES_{n}", 8, lines[i+1]), read(f"DETAIL_{n}", 6, lines[i+2])))
    require(frames[0] == frames[1], "Relevés de repli variables")
    masks, detail = frames[0]
    lost = tuple(v & m for v, m in zip(masks, CLEAR, strict=True))
    require(read("BITS_EFFACES_SI_FERMETURE", 8, lines[6]) == lost
            and lines[7] == f"TETE0_BIT4={detail[5] >> 4 & 1} DETAIL_NON_NUL={int(any(detail[:5]))}",
            "Synthèse de repli incohérente")
    return dict(zip(MASKS+DETAIL, masks+detail, strict=True))


def parse_report(text):
    lines = text.splitlines()
    require(len(text) <= 4096 and len(lines) == 14 and
            lines[0] in ("MODE=repli KERNEL=7.3.8-1-MANJARO", "MODE=repli KERNEL=7.3.9-1-MANJARO")
            and lines[1:4] == [
                "CONTROLE_EVO_ARCHIVE=36/36 PROFIL_EVO=2/2 LIENS_V2=2/2 LECTEUR_RETOUR=OK "
                "RETOUR=2/2 LECTEUR_REPLI=OK",
                "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
                "CONFIRMATION_REPLI=ACCEPTEE"] and lines[-1] == "REPLI_EXIT=0",
            "Reçu de repli incomplet ou hors profil")
    return parse_repli("\n".join(lines[4:-1]))

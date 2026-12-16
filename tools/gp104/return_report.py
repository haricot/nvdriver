"""Offline cross-checks for the GP104 SOR1 return archive."""
from pad_capture import PADS, SOR, VGA, parse_return
from replay_engine_cache import require


def compare_report(text, links, evo):
    lines = text.splitlines()
    require(len(text) <= 4096 and len(lines) == 28 and
            lines[0] in ("MODE=retour KERNEL=7.3.8-1-MANJARO", "MODE=retour KERNEL=7.3.9-1-MANJARO")
            and lines[1:4] == [
                "CONTROLE_EVO_ARCHIVE=36/36 PROFIL_EVO=2/2 LIENS_V2=2/2 LECTEUR_RETOUR=OK",
                "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
                "CONFIRMATION_RETOUR=ACCEPTEE"] and lines[-1] == "RETOUR_EXIT=0",
            "Reçu de retour incomplet ou hors profil")
    measured = parse_return("\n".join(lines[4:-1]))
    link_regs = {*PADS, *SOR, *VGA, 0x61c804, 0x61c984}
    require(len(links) == 2 and all(p.keys() == link_regs and p.items() <= measured.items() for p in links),
            "Écart entre le retour et les liens v2")
    common = measured.keys() & evo.keys()
    expected = measured.keys() - {*PADS, 0x61c984, 0x612b00, 0x61c800}
    require(common == expected and all(evo[r] == measured[r] for r in common),
            "Écart entre le retour et EVO")
    # The connected model has no emulated continuation after a SOR assertion.
    require((measured[0x612b00] >> 16 & 3) == int(bool(measured[0x61c800] & 0x03000000)),
            "Comparaison SOR1 hors du scénario sans assertion")
    return measured

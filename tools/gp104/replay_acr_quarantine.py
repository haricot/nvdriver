"""Rejoue hors ligne les notes du seul essai run-zN2m45il en quarantaine.

La comparaison avec les archives fournies ne constitue pas une attestation.
Aucun import depuis les répertoires des journaux, aucun accès au GPU.
"""
import argparse
import hashlib
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report

BUILD = "b3644139277e81c4348bdbd3d8bee644f8d950be"
MODULE = "d2b3eefb2473100cdf633cd6f0eb442253fa0e7bb402ad368e02a320ea0abffd"
# SHA-256 of the entire ASCII DMA_PARTIAL value, including the ACR tail.
# The collector's DMA_TRACE_SHA256 only covers the initial DMA/FIFO notes.
NOTES = "ef2281b07ca2dbc0225ad442b8a5a25574c4ec167bfb0c1dd63870128ec71b35"
RUN = "run-zN2m45il"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def one(lines, key):
    values = [s.partition("=")[2] for s in lines if s.startswith(key + "=")]
    require(len(values) == 1, f"Champ absent ou dupliqué {key}")
    return values[0]


def check_pair(result, launch):
    folder = one(result, "REPORT")
    require(re.fullmatch(r"/var/log/nvdriver-gp104/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-"
                         r"[0-9a-f]{12}/handoff-[a-zA-Z0-9]{6}", folder)
            and result[0] == "REPORT=" + folder, "Origine du rapport")
    require(one(launch, "RAPPORT").endswith("/target/gp104-laboratory/" + RUN)
            and one(launch, "LIVE_REPORT") == folder.rsplit("/", 1)[0] + "/control/live.json"
            and one(launch, "MODE") == "gp104-acr-check", "Essai ou démarrage différent")
    require(one(launch, "HORS_LIGNE") == "80/80 BUILD=" + BUILD
            and one(launch, "LIVE") == one(result, "LIVE") == "PASS VALIDATION=81/81"
            and one(result, "DMA_BUILD") == BUILD and one(result, "DMA_MODULE_SHA256") == MODULE
            and one(result, "DMA_KERNEL") == "7.3.9-1-MANJARO", "Compilation différente")
    require([s for s in launch if s.startswith("CONFIRMATION_")] ==
            ["CONFIRMATION_ACR=EN_ATTENTE", "CONFIRMATION_ACR=ACCEPTEE"], "Confirmation ambiguë")
    for rows in (result, launch):
        require(one(rows, "RELECTURE_SIGNAL_FIN") == "OUI"
                and one(rows, "LAB_EXIT") == "1 PHASE=after", "Fin de collecte")
    raw = one(result, "DMA_PARTIAL")
    require(one(launch, "DMA_PARTIAL") == raw and one(launch, "LAUNCH_EXIT") == "1"
            and launch[-4:-1] == result[-3:] == [
                "DMA_PARTIAL=" + raw, "RELECTURE_SIGNAL_FIN=OUI", "LAB_EXIT=1 PHASE=after"]
            and launch[-1] == "LAUNCH_EXIT=1", "Journaux incohérents")
    require(hashlib.sha256(raw.encode()).hexdigest() == NOTES, "Notes différentes de la référence")
    return [tuple(int(word, 16) for word in pair.split("=")) for pair in raw.split()]


def replay(result, launch):
    notes = check_pair(result, launch)
    # No archived LSFM observation is available. The final state is a failure.
    console = one(result, "CONSOLE_FB")
    decoded = {}
    ok = report.acr_check_findings(notes, decoded, lambda key: console if key == "console" else "")
    require(not ok and decoded.get("NVDEC_START") == "ATTEINT_SCRUBBER_HALT"
            and decoded.get("NVDEC_QUARANTAINE") == "ACTIVE"
            and decoded.get("ACR_UNLOAD") == "FAIL"
            and decoded.get("ETAT_FINAL") == "QUARANTAINE_LISTES_SUSPENDUES"
            and "LISTES_RESTITUEES" not in decoded, "État de quarantaine non reproduit")
    # Compare every decoded field. The only expected difference is the old
    # START default, which was left unchanged when the later ACR check failed.
    expected = dict(decoded, NVDEC_START="NON_ATTEINT", NVDEC_RELEVES="INCOMPLETS",
                    NVDEC_OWNERSHIP="NON_ETABLIE", DISPLAY_HANDOFF="PASS", HOST_APERTURES="PASS",
                    GPU_ENGINES_QUIESCED="NON_ATTEINT", DISPLAY_ENGINE_STOP="NON_ATTEINT",
                    VRAM_RESERVATION_START="NON_ATTEINT", VRAM_RESERVATION_END="NON_ATTEINT",
                    VRAM_READBACK="NON_ATTEINT", FECS_CONTEXT_BYTES="NON_ATTEINT")
    # Two additional decoder fields were never exported by b3644139.
    # The archived start and end notes only contain the low 32 bits.
    words = dict(notes)
    # Compare only the PMU fields shared by the four samples. The last
    # (SEC2 DMA) field of the first sample differs from the later ones.
    pmu = [(words[base + 3], words[base + 6]) for base in (0xd01, 0xd80, 0xda0, 0xd40)]
    require(pmu == [(0x20, 0x400e0100)] * 4 and words[0xd4c] == 0x7f
            and words[0xd59] == 7 and words[0xd76] == 2, "Profil PMU ou listes incohérents")
    require(expected.pop("ACR_WPR1_ETAT_APRES_UNLOAD", None) == "PLAGE_PRESENTE"
            and expected.pop("ACR_WPR1_PLAGE_APRES_UNLOAD", None) == "[0x1fee80000,0x1feebffff]"
            and decoded.get("ACR_PROTECTED_BASE") == "0x1fee80000"
            and (words[0xe39], words[0xe3a]) == (0xfee80000, 0xfeebffff),
            "Bornes WPR1 incohérentes")
    for key, value in expected.items():
        require(one(result, key) == str(value), "Désaccord sur " + key)
    start = result.index("DISPLAY_HANDOFF=PASS")
    require(len(result[start:-3]) == len(expected)
            and all(s.partition("=")[0] in expected for s in result[start:-3])
            and not any(s.startswith(("ACR_", "LISTES_", "NVDEC_", "PMU_", "VRAM_", "ETAT_FINAL="))
                        for s in result[:start]),
            "Champ de synthèse inattendu")
    return [f"REJEU=CONFORME_A_L_ECHEC_ARCHIVE NOTES={len(notes)} ACCES_GPU=NON",
            f"NVDEC_START_ARCHIVE=NON_ATTEINT NVDEC_START={decoded['NVDEC_START']}",
            f"PMU_ECHANTILLONS={len(pmu)} CPUCTL={pmu[0][0]:08x} HWCFG={pmu[0][1]:08x} "
            f"HALT_BIT={(pmu[0][0] >> 4) & 1}",
            *[f"{key}={decoded[key]}" for key in (
                "PMU_START", "ACR_SEC2_BOOT", "ACR_LOAD_MAILBOX0", "ACR_WPR_READBACK",
                "ACR_WPR1_MASK", "ACR_WPR1_PLAGE_APRES_UNLOAD", "ACR_STAGE_ERR",
                "ACR_UNLOAD", "ACR_UNLOAD_MAILBOX0", "ACR_CHECK_RC", "FECS_READY",
                "NVDEC_FALCON_AUTH", "NVDEC_QUARANTAINE", "VRAM_REUSE", "ETAT_FINAL")]]


def read_log(path):
    require(path.is_file() and not path.is_symlink(), "Fichier ordinaire requis")
    with path.open("rb") as stream:
        data = stream.read(1024 * 1024 + 1)
    require(len(data) <= 1024 * 1024, "Journal trop volumineux")
    return data.decode().splitlines()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path, metavar="result.log")
    parser.add_argument("launch", type=Path, metavar="launch.log")
    args = parser.parse_args()
    try:
        print(*replay(read_log(args.result), read_log(args.launch)), sep="\n")
    except (OSError, UnicodeError):
        parser.exit(1, "Journaux illisibles\n")
    except ValueError as exc:
        parser.exit(1, f"Rejeu refusé. {exc}\n")


if __name__ == "__main__":
    main()

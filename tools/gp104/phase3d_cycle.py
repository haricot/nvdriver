"""Offline GP104 completion checks. No device I/O, firmware or runtime admission.

The archive and Unicorn rows describe different runs. Never join them to
produce a completion. Only the test suite supplies synthetic postconditions.

Protocol distinction:
- NVIDIA 580 mode 6 (this Unicorn oracle): PMU launch followed by SEC2 MAILBOX0
  (`0x87040`) check expecting `0` (`0xfe` -> RM `0xffff`).
- linux-firmware / Nouveau v6.18 `gp102_acr_unload_fwif`: PMU launch
  (`NVKM_ACR_HSF_PMU`) checking PMU MAILBOX0 (`0x10a040`) == `0x1d`.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path


# Exact --pmu-cycle JSON including the supplemental mailbox control.
CYCLE_SHA256 = "25749f5ed4d3bd202727792b5f1a0aa10192e56a29d5fad9c2626412f1852435"


@dataclass(frozen=True)
class ReplayChecks:
    scrub_complete: bool = False
    sec2_load_verified: bool = False
    wpr1_active_before: bool = False
    wpr1_inactive_after: bool = False
    wpr2_inactive_after: bool = False
    pmu_retired: bool = False
    sec2_retired: bool = False
    window_restored: bool = False
    runlists_restored: tuple = ()


def outcome(row, checks):
    """First unverified stage in a synthetic cycle, never a hardware verdict."""
    if not checks.scrub_complete or not checks.sec2_load_verified or not checks.wpr1_active_before:
        return "PREFIX_INCOMPLETE"
    if row["recovery_entry"]:
        return "RESET_ONLY"
    if row["reset"] != [0, 0]:
        return "RESET_ERROR"
    if row["launcher"] != 0 or row["status"] != 0 or row["state"][0] != 0:
        return "UNLOAD_ERROR"
    if not (checks.wpr1_inactive_after and checks.wpr2_inactive_after):
        return "WPR_UNVERIFIED"
    if not (checks.pmu_retired and checks.sec2_retired and checks.window_restored):
        return "RETURN_UNVERIFIED"
    if checks.runlists_restored != (True,) * 7:
        return "LISTS_UNVERIFIED"
    return "MODEL_COMPLETE"


def audit(path):
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if hashlib.sha256(raw).hexdigest() != CYCLE_SHA256:
        raise ValueError("Jeu Unicorn différent de la référence GP104 mode 6")
    data = json.loads(raw)
    rows = data["cases"] + [data["mailbox_fe_control"]]
    # Give the *model* the same successful prefix in every case. The host
    # vectors alone cannot establish what happened after the PMU call.
    prefix = ReplayChecks(scrub_complete=True, sec2_load_verified=True, wpr1_active_before=True)
    counts = {}
    for row in rows:
        reason = outcome(row, prefix)
        counts[reason] = counts.get(reason, 0) + 1
    if counts != {"RESET_ONLY": 18, "RESET_ERROR": 8, "UNLOAD_ERROR": 5, "WPR_UNVERIFIED": 12}:
        raise ValueError("Répartition inattendue des contrôles")
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cycle", type=Path, help="JSON produit par --pmu-cycle")
    args = parser.parse_args()
    try:
        counts = audit(args.cycle)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Contrôle refusé. {error}\n")
    print("SOURCE=UNICORN PREFIXE=SIMULE", *(f"{k}={v}" for k, v in sorted(counts.items())))
    print("CYCLE_MATERIEL=NON_DEMONTRE WPR_LIBERATION=NON_DEMONTREE FECS_READY=NON_ETABLI")

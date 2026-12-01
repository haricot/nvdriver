#!/usr/bin/env python3
"""Offline exact-chip candidate provenance contract; never an admission gate."""
import argparse
import copy
from enum import Enum
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import nvi3_gp104_admission_preconditions as pre
from nvi3_gp104_firmware_provenance import (
    ACR_ROOT, DIGEST, MAX_OBJECT, Refusal, inventory, require, sha,
)


class Chip(str, Enum):
    GP104 = "gp104"
    GP106 = "gp106"
    GV100 = "gv100"


def exact_chip(value):
    require(type(value) is str and value in {c.value for c in Chip},
            "unknown or ambiguous exact chip")
    return Chip(value)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def load(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(path.read_text(), object_pairs_hook=unique)


def contract(chip, candidate, prerequisite):
    require(exact_chip(chip) is Chip.GP104, "unsupported candidate chip")
    require(candidate["requested_chip"] == chip
            and candidate["source_sha256"] == DIGEST
            and candidate["reference_version"] == "580.178.04"
            and candidate["candidate_root"] == hex(ACR_ROOT), "candidate provenance mismatch")
    require(prerequisite["requested_chip"] == chip
            and prerequisite["source_sha256"] == DIGEST
            and prerequisite["admission"] == "BLOCKED"
            and prerequisite["prerequisite_audit_validated"] is True
            and prerequisite["baseline_revalidated"] is True
            and prerequisite["blocking_requirements"] == list(pre.BLOCKERS)
            and all(prerequisite.get(k) is False for k in pre.OPEN),
            "prerequisite provenance mismatch")
    require(all(candidate.get(k) is False for k in (
        "role_closure", "chip_selection_proven", "firmware_admitted",
        "hardware_authenticated", "payload_exported")), "candidate overclaim")
    rows = candidate["records"]
    require(len(rows) == 6 and prerequisite["candidate_records"] == 6,
            "candidate coverage mismatch")
    for field in ("tag", "descriptor"):
        require(len({r[field] for r in rows}) == 6, "duplicate object identity")
    for row in rows:
        require(row["bundle"] == hex(ACR_ROOT) and row["role"] is None
                and row["chip_selection_proven"] is False
                and row["hardware_authenticated"] is False, "object scope mismatch")
        for field in ("stored_sha256", "decoded_prefix_sha256"):
            value = row[field]
            require(type(value) is str and len(value) == 64
                    and all(c in "0123456789abcdef" for c in value), "invalid digest")
        for field in ("stored_bytes", "decoded_size", "produced", "consumed"):
            require(type(row[field]) is int and row[field] > 0, "invalid size")
        require(row["produced"] <= row["decoded_size"]
                and row["consumed"] <= row["stored_bytes"], "invalid object bounds")
    body = {"schema": "nvdriver.exact-chip-candidate.v1",
            "chip": chip, "source_sha256": DIGEST,
            "reference_version": "580.178.04",
            "candidate_root": hex(ACR_ROOT),
            "candidate_inventory_sha256": sha(canonical(candidate)),
            "prerequisite_ledger_sha256": sha(canonical(prerequisite)),
            "records": copy.deepcopy(rows),
            "status": "UNQUALIFIED_CANDIDATE",
            "admission": "BLOCKED",
            "runtime_chip_identity_verified": False,
            "catalog_qualified": False,
            **dict.fromkeys(pre.OPEN, False)}
    return {"contract": body, "contract_sha256": sha(canonical(body))}


def verify(document, chip, candidate, prerequisite):
    require(exact_chip(chip) is Chip.GP104, "unsupported requested chip")
    expected = contract(chip, candidate, prerequisite)
    require(canonical(document) == canonical(expected), "contract mismatch")


def self_test():
    row = {"bundle": hex(ACR_ROOT), "role": None,
           "chip_selection_proven": False, "hardware_authenticated": False,
           "stored_sha256": sha(b"test"), "decoded_prefix_sha256": sha(b"test"),
           "stored_bytes": 4, "decoded_size": 4, "produced": 4, "consumed": 4}
    candidate = {"requested_chip": "gp104", "source_sha256": DIGEST,
                 "reference_version": "580.178.04", "candidate_root": hex(ACR_ROOT),
                 "records": [dict(row, tag=hex(i), descriptor=hex(i+100))
                             for i in range(6)],
                 **dict.fromkeys(("role_closure", "chip_selection_proven",
                     "firmware_admitted", "hardware_authenticated", "payload_exported"), False)}
    prerequisite = {"requested_chip": "gp104", "source_sha256": DIGEST,
                    "admission": "BLOCKED", "prerequisite_audit_validated": True,
                    "baseline_revalidated": True, "candidate_records": 6,
                    "blocking_requirements": list(pre.BLOCKERS),
                    **dict.fromkeys(pre.OPEN, False)}
    good = contract("gp104", candidate, prerequisite)
    verify(good, "gp104", candidate, prerequisite)
    cases = []
    for chip in ("gp106", "gv100", "pascal", "GP104", None):
        cases.append(lambda chip=chip: verify(good, chip, candidate, prerequisite))
    for key, value in (("chip", "gp106"), ("source_sha256", "0"*64),
                       ("status", "QUALIFIED"), ("firmware_admitted", True)):
        bad = copy.deepcopy(good)
        bad["contract"][key] = value
        bad["contract_sha256"] = sha(canonical(bad["contract"]))
        cases.append(lambda bad=bad: verify(bad, "gp104", candidate, prerequisite))
    for key, value in (("stored_sha256", "0"*64), ("produced", 5),
                       ("decoded_prefix_sha256", ""), ("descriptor", "0x65")):
        bad = copy.deepcopy(good)
        bad["contract"]["records"][0][key] = value
        bad["contract_sha256"] = sha(canonical(bad["contract"]))
        cases.append(lambda bad=bad: verify(bad, "gp104", candidate, prerequisite))
    cases.append(lambda: contract("gp104", candidate,
                                  dict(prerequisite, firmware_admitted=True)))
    for check in cases:
        try:
            check()
        except Refusal:
            continue
        raise AssertionError("invalid evidence accepted")
    print(f"NVDRIVER_NVI3_0A3B_SELF_TEST=PASS negative_cases={len(cases)} synthetic=true admission=BLOCKED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--chip")
    parser.add_argument("--source-root", type=Path)
    for option in (*pre.OPTIONS, "prerequisite-json", "verify-contract", "json-out"):
        parser.add_argument("--"+option, type=Path)
    a = parser.parse_args()
    try:
        if a.self_test:
            self_test()
            return 0
        inputs = [getattr(a, option.replace("-", "_")) for option in pre.OPTIONS]
        require(all(inputs) and a.source_root and a.prerequisite_json and a.json_out,
                "all prerequisite evidence paths required")
        require(exact_chip(a.chip) is Chip.GP104, "unsupported requested chip")
        paths = inputs + [a.prerequisite_json]
        if a.verify_contract:
            paths.append(a.verify_contract)
        require(not a.json_out.exists() and a.json_out.resolve() not in
                {p.resolve() for p in paths}, "output exists or aliases input")
        with a.rm_object.open("rb") as f:
            source = f.read(MAX_OBJECT+1)
        require(len(source) <= MAX_OBJECT and sha(source) == DIGEST,
                "wrong reference object")
        candidate = inventory(source, a.chip)
        require(canonical(candidate) == canonical(load(a.candidate_json)),
                "candidate differs from original inventory")
        prerequisite = load(a.prerequisite_json)
        with tempfile.TemporaryDirectory(prefix="nvdriver-provenance-") as tmp:
            frozen = Path(tmp)/"reference.o"
            frozen.write_bytes(source)
            fresh = Path(tmp)/"prerequisites.json"
            args = [sys.executable, str(Path(pre.__file__).resolve()),
                    "--source-root", str(a.source_root.resolve()),
                    "--rm-object", str(frozen)]
            for option in pre.OPTIONS:
                if option != "rm-object":
                    args.extend(["--"+option, str(getattr(a, option.replace("-", "_")).resolve())])
            args.extend(["--json-out", str(fresh)])
            subprocess.run(args, check=True, timeout=1500)
            require(canonical(load(fresh)) == canonical(prerequisite),
                    "prerequisite ledger differs from original re-execution")
        document = contract(a.chip, candidate, prerequisite)
        verify(document, a.chip, candidate, prerequisite)
        if a.verify_contract:
            verify(load(a.verify_contract), a.chip, candidate, prerequisite)
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        with a.json_out.open("x") as f:
            json.dump(document, f, indent=2)
            f.write("\n")
        print("NVDRIVER_NVI3_0A3B_PROVENANCE_CONTRACT=PASS "
              "chip=gp104 candidates=6 exact_chip_schema=true catalog_chip_binding=true "
              "source_digest_binding=true object_digest_binding=true "
              "catalog_qualified=false runtime_chip_identity_verified=false "
              "runtime_integration=false hardware_authenticated=false firmware_admitted=false")
        return 0
    except Exception as exc:
        print(f"NVDRIVER_NVI3_0A3B_PROVENANCE_CONTRACT=REFUSED reason={type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

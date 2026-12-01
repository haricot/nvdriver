#!/usr/bin/env python3
"""Read-only admission prerequisite ledger. A PASS is not admission."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import nvi3_gp104_acr_metadata_final as final
from nvi3_gp104_firmware_provenance import (
    ACR_ROOT, DIGEST, MAX_OBJECT, Refusal, inventory, require, sha,
)

# Git blob identities of the six reviewed sources at 70c2e9f0.
# Changes require explicit review rather than silently accepting a new loader.
REVIEWED = {
    "src/nvidia/src/gpu/legacy_hal_data.rs": "6b1600c61a1fb5cfcf2e12a08167028f52417d43",
    "src/nvidia/src/gpu/legacy_hal.rs": "56174588092361f7ebb1c9b84d2b236fbf4e4f66",
    "src/nvidia/src/gpu/firmware_pack.rs": "0a93c75b4c6f223e65236d7f6d58e224d1f71372",
    "src/nvidia/kernel/firmware_pack.rs": "6e2de9e57b51c29e3a22e400e9018ead485bf000",
    "tools/extract_gv100_firmware.py": "6e8971e775272bbab3f46ac6a958c4940b22973a",
    "reports/gv100-firmware-pack.json": "d22f199aff236dbe9899734fa5587fa6c8e75695",
}
OPTIONS = (*final.OPTIONS, "metadata-final-json")
OPEN = (
    "rust_exact_object_parity", "metadata_semantics_complete",
    "region_schema_validated", "consumer_execution_validated",
    "runtime_integration", "pmu_policy_validated", "signature_authentication",
    "role_closure", "chip_selection_proven", "firmware_admitted",
    "hardware_authenticated", "physical_gpu_access", "payload_exported",
)
# These are unresolved requirements, not flags that an input JSON can grant.
# This audit has no admission operation, even with fabricated positive inputs.
BLOCKERS = (
    "exact_runtime_chip_identity_unverified",
    "gp104_catalog_not_qualified",
    "runtime_catalog_digest_verification_unverified",
    "rust_exact_object_parity_missing",
    "metadata_region_semantics_incomplete",
    "consumer_execution_unverified",
    "real_platform_policy_unverified",
    "hardware_authentication_unverified",
)
def git_blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def reviewed_blob(data, expected):
    require(git_blob(data) == expected, "reviewed source changed")


def validate_final(previous, fresh):
    require(previous == fresh, "final report differs from original re-execution")
    require(fresh.get("source_sha256") == DIGEST
            and fresh.get("requested_chip") == "gp104", "final provenance mismatch")
    require(all(fresh.get(k) is True for k in (
        "baseline_revalidated", "metadata_structure_validated",
        "typed_audit_contract_validated", "scoped_evidence_consolidated")),
        "final scoped evidence incomplete")
    require(all(fresh.get(k) is False for k in OPEN), "unexpected qualification claim")
    require(fresh.get("selected_local_transfers_verified") == 6
            and fresh.get("rust_synthetic_tests") == 6, "final coverage mismatch")


def inspect_manifest(manifest):
    require(manifest.get("source_sha256") == DIGEST, "historical source mismatch")
    require(manifest.get("container") == "nvidia-rs/580.178.04/gv100.fw",
            "historical container identity mismatch")
    rows = manifest.get("records", [])
    require(len(rows) == 85, "historical record count changed")
    matching = sum(int(r["bundle"], 16) == ACR_ROOT for r in rows)
    require(matching == 0, "historical manifest scope changed")
    return {"historical_catalog": "gv100", "historical_records": len(rows),
            "gp104_bundle_records_in_historical_manifest": matching,
            "historical_manifest_only": True, "installed_catalog_verified": False}


def inspect_sources(root):
    contents = {}
    for rel, expected in REVIEWED.items():
        data = (root/rel).read_bytes()
        reviewed_blob(data, expected)
        contents[rel] = data
    catalog = inspect_manifest(json.loads(contents["reports/gv100-firmware-pack.json"]))
    return {"reviewed_source_blobs": REVIEWED,
            "reviewed_source_count": len(REVIEWED),
            "generic_structural_parser": True,
            "parser_verifies_stored_digest": False,
            "parser_has_explicit_chip_identity": False,
            "reviewed_linux_request_method": "request_gv100",
            "gp104_gp106_share_static_bundle_reference": True,
            **catalog}


def fixture():
    return {"source_sha256": DIGEST, "requested_chip": "gp104",
            **dict.fromkeys(OPEN, False),
            **dict.fromkeys(("baseline_revalidated", "metadata_structure_validated",
                "typed_audit_contract_validated", "scoped_evidence_consolidated"), True),
            "selected_local_transfers_verified": 6, "rust_synthetic_tests": 6}


def self_test():
    good = fixture()
    validate_final(good, good)
    reviewed_blob(b"test", git_blob(b"test"))
    manifest = {"source_sha256": DIGEST,
                "container": "nvidia-rs/580.178.04/gv100.fw",
                "records": [{"bundle": "0x0"} for _ in range(85)]}
    inspect_manifest(manifest)
    cases = [
        lambda: validate_final(good, dict(good, requested_chip="gv100")),
        lambda: validate_final(dict(good, requested_chip="gv100"),
                               dict(good, requested_chip="gv100")),
        lambda: validate_final(dict(good, firmware_admitted=True),
                               dict(good, firmware_admitted=True)),
        lambda: validate_final(dict(good, hardware_authenticated=True),
                               dict(good, hardware_authenticated=True)),
        lambda: validate_final(dict(good, scoped_evidence_consolidated=False),
                               dict(good, scoped_evidence_consolidated=False)),
        lambda: reviewed_blob(b"changed", git_blob(b"test")),
        lambda: inspect_manifest(dict(manifest, container="gp104.fw")),
        lambda: inspect_manifest(dict(manifest, records=[{"bundle": hex(ACR_ROOT)}]
                                     + manifest["records"][1:])),
    ]
    for check in cases:
        try:
            check()
        except Refusal:
            pass
        else:
            raise AssertionError("invalid prerequisite evidence accepted")
    print("NVDRIVER_NVI3_0A3A_SELF_TEST=PASS negative_cases=8 admission=BLOCKED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--source-root", type=Path)
    for option in (*OPTIONS, "json-out"):
        parser.add_argument("--"+option, type=Path)
    a = parser.parse_args()
    try:
        if a.self_test:
            self_test()
            return 0
        inputs = [getattr(a, option.replace("-", "_")) for option in OPTIONS]
        if not all(inputs) or not a.source_root or not a.json_out:
            parser.error("all evidence paths and --source-root required")
        require(not a.json_out.exists() and a.json_out.resolve() not in
                {p.resolve() for p in inputs}, "output exists or aliases input")
        reviewed = inspect_sources(a.source_root.resolve())
        with a.rm_object.open("rb") as f:
            source = f.read(MAX_OBJECT+1)
        require(len(source) <= MAX_OBJECT and sha(source) == DIGEST,
                "wrong reference object")
        candidate = inventory(source, "gp104")
        require(candidate == json.loads(a.candidate_json.read_text()),
                "candidate differs from original inventory")
        require(len(candidate["records"]) == 6, "unexpected candidate count")
        previous = json.loads(a.metadata_final_json.read_text())
        with tempfile.TemporaryDirectory(prefix="nvdriver-admission-audit-") as tmp:
            frozen = Path(tmp)/"reference.o"
            frozen.write_bytes(source)
            fresh_path = Path(tmp)/"final.json"
            args = [sys.executable, str(Path(final.__file__).resolve()),
                    "--rm-object", str(frozen)]
            for option in OPTIONS[1:-1]:
                args.extend(["--"+option, str(getattr(a, option.replace("-", "_")).resolve())])
            args.extend(["--json-out", str(fresh_path)])
            subprocess.run(args, check=True, timeout=1300)
            validate_final(previous, json.loads(fresh_path.read_text()))
        report = {"source_sha256": DIGEST, "requested_chip": "gp104",
                  "baseline_revalidated": True, "candidate_records": 6,
                  "source_inventory": reviewed,
                  "blocking_requirements": list(BLOCKERS),
                  "prerequisite_audit_validated": True,
                  "admission": "BLOCKED",
                  "scope": "read-only prerequisite ledger, not a runtime admission gate",
                  **dict.fromkeys(OPEN, False)}
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        with a.json_out.open("x") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        print("NVDRIVER_NVI3_0A3A_PREREQUISITES=PASS "
              f"reviewed_sources={len(REVIEWED)} candidates=6 "
              f"blockers={len(BLOCKERS)} admission=BLOCKED firmware_admitted=false")
        return 0
    except Exception as exc:
        print(f"NVDRIVER_NVI3_0A3A_PREREQUISITES=REFUSED reason={type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

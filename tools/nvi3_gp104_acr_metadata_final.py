#!/usr/bin/env python3
"""Final scoped metadata audit, with residual semantics retained as unknown."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import nvi3_gp104_acr_metadata_oracle as metadata
import nvi3_gp104_acr_role_oracle as roles
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, Refusal, require, sha

# Selected original reads and matching stores into the consumer's local record.
# No interpretation of the destination record as a hardware ABI is asserted.
TRANSFERS = {
    0: (0x06bade6b, 0x06bade6d, "mov DWORD PTR [rbp+0x8c],ecx"),
    4: (0x06bade73, 0x06bade76, "mov DWORD PTR [rbp+0x90],edx"),
    8: (0x06badea4, 0x06badeb1, "mov DWORD PTR [rbp+0xa0],edx"),
    12: (0x06badebb, 0x06badec9, "mov DWORD PTR [rbp+0xa8],eax"),
    20: (0x06bade80, 0x06bade83, "mov DWORD PTR [rbp+0x94],edx"),
    24: (0x06bade8d, 0x06bade9a, "mov DWORD PTR [rbp+0x98],edx"),
}
TESTS = {
    "tests::exact_length_and_little_endian",
    "tests::truncated_and_extended_refused",
    "tests::image_boundaries_and_empty_refused",
    "tests::arithmetic_overflow_refused",
    "tests::unclassified_words_preserved_not_interpreted",
    "tests::evidence_partition_exact",
}
OPTIONS = ("rm-object", "candidate-json", "selector-json", "parent-json",
           "final-json", "pmu-json", "roles-json", "metadata-json")


def transfer_anchors():
    require(set(TRANSFERS) == metadata.EXPECTED_OBSERVED, "transfer coverage mismatch")
    anchors = {}
    for off, (read, store, instruction) in TRANSFERS.items():
        field, width, original = metadata.READS[read]
        require(field == off and width == 4 and read < store,
                "transfer source mismatch")
        anchors[read] = original
        anchors[store] = instruction
    require(len(anchors) == 12, "duplicate transfer anchor")
    return anchors


def reconcile(previous, fresh):
    require(fresh == previous, "metadata report differs from fresh audit")
    require(fresh["source_sha256"] == DIGEST and fresh["requested_chip"] == "gp104"
            and fresh["metadata_structure_validated"] is True
            and fresh["metadata_semantics_complete"] is False
            and fresh["consumer_execution_validated"] is False
            and fresh["metadata"]["region_schema_validated"] is False
            and all(fresh.get(k) is False for k in roles.CLOSED_FALSE),
            "metadata scope mismatch")
    require(fresh["metadata_words"] == metadata.coverage(metadata.READS),
            "metadata classification mismatch")


def rust_tests(tmp):
    source = Path(__file__).with_name("nvi3_gp104_metadata_contract.rs")
    exe = Path(tmp)/"metadata-contract-tests"
    subprocess.run(["rustc", "--edition=2021", "--test", str(source),
                    "-D", "warnings", "-o", str(exe)], check=True, timeout=120)
    listed = subprocess.run([str(exe), "--list"], check=True,
                            capture_output=True, text=True, timeout=30)
    actual = {line[:-6] for line in listed.stdout.splitlines()
              if line.endswith(": test")}
    require(actual == TESTS, "Rust synthetic test inventory mismatch")
    subprocess.run([str(exe), "--test-threads=1"], check=True, timeout=30)
    return len(actual)


def static_transfers(frozen):
    anchors = transfer_anchors()
    start = roles.SYMBOLS[roles.CONSUMER]-roles.TEXT_LABEL
    result = subprocess.run(
        ["objdump", "-dr", "-M", "intel", "--no-show-raw-insn",
         f"--start-address={start}", f"--stop-address={start+2386}",
         "-j", ".text", str(frozen)], check=True, capture_output=True,
        text=True, timeout=90)
    ins, _ = roles.parse_disassembly(result.stdout)
    roles.verify_anchors(ins, anchors)
    return len(anchors)


def self_test():
    require(len(transfer_anchors()) == 12, "transfer anchors missing")
    for check in (
        lambda: reconcile({}, {"unexpected": True}),
        lambda: roles.verify_anchors({}, transfer_anchors()),
        lambda: metadata.checked_read(36, 4),
    ):
        try:
            check()
        except Refusal:
            pass
        else:
            raise AssertionError("invalid evidence accepted")
    with tempfile.TemporaryDirectory(prefix="nvdriver-metadata-selftest-") as tmp:
        count = rust_tests(tmp)
    print(f"NVDRIVER_NVI3_0A2B3_FINAL_SELF_TEST=PASS negative_cases=3 rust_tests={count}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    for option in (*OPTIONS, "json-out"):
        parser.add_argument("--"+option, type=Path)
    a = parser.parse_args()
    try:
        if a.self_test:
            self_test()
            return 0
        inputs = [getattr(a, option.replace("-", "_")) for option in OPTIONS]
        if not all(inputs) or not a.json_out:
            parser.error("all nine paths required")
        require(not a.json_out.exists() and a.json_out.resolve() not in
                {p.resolve() for p in inputs}, "output exists or aliases input")
        with a.rm_object.open("rb") as f:
            source = f.read(MAX_OBJECT+1)
        require(len(source) <= MAX_OBJECT and sha(source) == DIGEST,
                "wrong reference object")
        previous = json.loads(a.metadata_json.read_text())
        with tempfile.TemporaryDirectory(prefix="nvdriver-metadata-final-") as tmp:
            frozen = Path(tmp)/"reference.o"
            frozen.write_bytes(source)
            fresh_path = Path(tmp)/"metadata.json"
            args = [sys.executable, str(Path(metadata.__file__).resolve()),
                    "--rm-object", str(frozen)]
            for option in OPTIONS[1:-1]:
                args.extend(["--"+option, str(getattr(a, option.replace("-", "_")).resolve())])
            args.extend(["--json-out", str(fresh_path)])
            subprocess.run(args, check=True, timeout=1100)
            fresh = json.loads(fresh_path.read_text())
            reconcile(previous, fresh)
            count = static_transfers(frozen)
            tests = rust_tests(tmp)
        report = {"source_sha256": DIGEST, "requested_chip": "gp104",
                  "baseline_revalidated": True,
                  "metadata_structure_validated": True,
                  "metadata_words": fresh["metadata_words"],
                  "selected_local_transfers_verified": len(TRANSFERS),
                  "transfer_instruction_anchors": count,
                  "rust_synthetic_tests": tests,
                  "rust_exact_object_parity": False,
                  "typed_audit_contract_validated": True,
                  "scoped_evidence_consolidated": True,
                  "metadata_semantics_complete": False,
                  "region_schema_validated": False,
                  "consumer_execution_validated": False,
                  "runtime_integration": False,
                  "pmu_policy_validated": False, "signature_authentication": False,
                  **dict.fromkeys(roles.CLOSED_FALSE, False)}
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        with a.json_out.open("x") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        print("NVDRIVER_NVI3_0A2B3_FINAL_SCOPED_CONTRACT=PASS "
              f"words=9 transfers=6 anchors={count} rust_tests={tests} "
              "semantic_closure=false firmware_admitted=false")
        return 0
    except Exception as exc:
        print(f"NVDRIVER_NVI3_0A2B3_FINAL_SCOPED_CONTRACT=REFUSED reason={type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

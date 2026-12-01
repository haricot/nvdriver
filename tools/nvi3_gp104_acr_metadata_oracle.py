#!/usr/bin/env python3
"""Read-only GP104 metadata structure audit; no consumer execution or admission."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

import nvi3_gp104_acr_role_oracle as roles
from nvi3_gp104_firmware_provenance import (
    DIGEST, MAX_OBJECT, Image, Refusal, inventory, require, sha,
)

METADATA_SIZE = 36
IMAGE_SIZE = 17152
# Widths of observed reads from the metadata pointer. These are observations
# within the named consumer, not a proof of exhaustive interprocedural use.
READS = {
    0x06bad93f: (8, 4, "sub ecx,DWORD PTR [rdx+0x8]"),
    0x06bad94b: (20, 8, "mov rdi,QWORD PTR [rdx+0x14]"),
    0x06bad95a: (20, 4, "mov edi,DWORD PTR [rdx+0x14]"),
    0x06bad960: (8, 4, "mov edi,DWORD PTR [rdx+0x8]"),
    0x06bad966: (12, 4, "mov edx,DWORD PTR [rdx+0xc]"),
    0x06badc16: (8, 4, "mov edx,DWORD PTR [rdx+0x8]"),
    0x06bade6b: (0, 4, "mov ecx,DWORD PTR [rdx]"),
    0x06bade73: (4, 4, "mov edx,DWORD PTR [rdx+0x4]"),
    0x06bade80: (20, 4, "mov edx,DWORD PTR [rdx+0x14]"),
    0x06bade8d: (24, 4, "mov edx,DWORD PTR [rdx+0x18]"),
    0x06badea4: (8, 4, "mov edx,DWORD PTR [rdx+0x8]"),
    0x06badebb: (12, 4, "mov eax,DWORD PTR [rax+0xc]"),
}
POINTER_ANCHORS = {
    0x06bad92d: "mov rax,QWORD PTR [rbp+0x58]",
    0x06bad931: "mov rdx,QWORD PTR [rax+0x30]",
    0x06badc02: "mov rax,QWORD PTR [rbp+0x58]",
    0x06badc0e: "mov rdx,QWORD PTR [rax+0x30]",
    0x06badc12: "mov rax,QWORD PTR [rax+0x8]",
    0x06badc19: "lea r14,[rax+rdx*1+0x200]",
    0x06bade3e: "mov rax,QWORD PTR [rbp+0x58]",
    0x06bade67: "mov rdx,QWORD PTR [rax+0x30]",
    0x06bade7c: "mov rdx,QWORD PTR [rax+0x30]",
    0x06bade89: "mov rdx,QWORD PTR [rax+0x30]",
    0x06badea0: "mov rdx,QWORD PTR [rax+0x30]",
    0x06badeb7: "mov rax,QWORD PTR [rax+0x30]",
}
EXPECTED_OBSERVED = {0, 4, 8, 12, 20, 24}


def checked_read(offset, width):
    require(type(offset) is int and type(width) is int and offset >= 0
            and offset % 4 == 0 and width in (4, 8)
            and offset + width <= METADATA_SIZE,
            "metadata read outside typed structure")
    return set(range(offset, offset+width, 4))


def coverage(reads):
    observed = set()
    for offset, width, _ in reads.values():
        observed.update(checked_read(offset, width))
    require(observed == EXPECTED_OBSERVED, "metadata read coverage changed")
    return [{"offset": hex(off), "type": "u32_le",
             "consumer_read_observed": off in observed,
             "semantic_status": ("image_relative_address_component" if off == 8 else
                                 "observed_unclassified" if off in observed else
                                 "unclassified_no_selected_read_evidence")}
            for off in range(0, METADATA_SIZE, 4)]


def validate_metadata(data, expected_digest):
    require(len(data) == METADATA_SIZE, "metadata length mismatch")
    require(sha(data) == expected_digest, "metadata digest mismatch")
    words = struct.unpack("<9I", data)
    # This is a conservative structural check of an observed address
    # expression, not a complete region interpretation or firmware policy.
    require(words[2] + 0x200 < IMAGE_SIZE,
            "observed image-relative address exceeds image")
    return {"size": METADATA_SIZE, "word_count": len(words),
            "digest_verified": True, "observed_address_in_image": True,
            "region_schema_validated": False}


def metadata_from_inventory(source, previous):
    actual = inventory(source, "gp104")
    require(actual == previous, "candidate inventory mismatch")
    records = {int(row["tag"], 16): row for row in actual["records"]}
    row = records[0x18]
    require(row["decoded_size"] == row["produced"] == METADATA_SIZE
            and records[0x23]["decoded_size"] == IMAGE_SIZE,
            "unexpected metadata or primary length")
    image = Image(source)
    raw = image.read(int(row["storage"], 16), row["stored_bytes"])
    require(sha(raw) == row["stored_sha256"], "stored metadata digest mismatch")
    if int(row["flags"], 16) & 1:
        inflater = zlib.decompressobj(-15)
        data = inflater.decompress(raw, METADATA_SIZE+1)
        require(inflater.eof and not inflater.unconsumed_tail
                and len(raw)-len(inflater.unused_data) == row["consumed"],
                "incomplete metadata stream")
    else:
        data = raw
    # No metadata words, payload, pointer values or executable bytes are
    # emitted or written. Only lengths, coverage and boolean checks.
    return validate_metadata(data, row["decoded_prefix_sha256"])


def verify_static(source, frozen, previous):
    symbols = roles.static_contract(source, frozen)
    require(symbols == previous["symbols"], "previous symbol report mismatch")
    name = roles.CONSUMER
    start = int(symbols[name]["text_offset"], 16)
    stop = start + symbols[name]["size"]
    anchors = dict(POINTER_ANCHORS)
    anchors.update({label: row[2] for label, row in READS.items()})
    require(all(start <= label-roles.TEXT_LABEL < stop for label in anchors),
            "metadata anchor outside consumer")
    result = subprocess.run(
        ["objdump", "-dr", "-M", "intel", "--no-show-raw-insn",
         f"--start-address={start}", f"--stop-address={stop}",
         "-j", ".text", str(frozen)],
        check=True, capture_output=True, text=True, timeout=90)
    ins, _ = roles.parse_disassembly(result.stdout)
    # GNU may omit the scale 1 in an address; retain all other operands.
    addr = 0x06badc19
    off = addr-roles.TEXT_LABEL
    if roles.normalize(ins.get(off, "")) == roles.normalize(
            "lea r14,[rax+rdx+0x200]"):
        anchors[addr] = "lea r14,[rax+rdx+0x200]"
    roles.verify_anchors(ins, anchors)
    return len(anchors)


def self_test():
    sample = struct.pack("<9I", 0, 0, 256, 0, 0, 0, 0, 0, 0)
    require(validate_metadata(sample, sha(sample))["observed_address_in_image"],
            "positive fixture failed")
    require(len(coverage(READS)) == 9, "coverage fixture failed")
    bad = struct.pack("<9I", 0, 0, IMAGE_SIZE, 0, 0, 0, 0, 0, 0)
    for check in (
        lambda: checked_read(-4, 4),
        lambda: checked_read(2, 4),
        lambda: checked_read(32, 8),
        lambda: checked_read(0, 2),
        lambda: validate_metadata(sample[:-1], sha(sample[:-1])),
        lambda: validate_metadata(sample, "0"*64),
        lambda: validate_metadata(bad, sha(bad)),
        lambda: coverage({}),
    ):
        try:
            check()
        except Refusal:
            pass
        else:
            raise AssertionError("invalid metadata evidence accepted")
    print("NVDRIVER_NVI3_0A2B3B_SELF_TEST=PASS negative_cases=8 words=9")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    options = ("rm-object", "candidate-json", "selector-json", "parent-json",
               "final-json", "pmu-json", "roles-json")
    for option in (*options, "json-out"):
        parser.add_argument("--"+option, type=Path)
    a = parser.parse_args()
    if a.self_test:
        self_test()
        return 0
    inputs = [getattr(a, option.replace("-", "_")) for option in options]
    if not all(inputs) or not a.json_out:
        parser.error("all eight paths required")
    try:
        require(not a.json_out.exists() and a.json_out.resolve() not in
                {p.resolve() for p in inputs}, "output exists or aliases input")
        with a.rm_object.open("rb") as f:
            source = f.read(MAX_OBJECT+1)
        require(len(source) <= MAX_OBJECT and sha(source) == DIGEST,
                "wrong reference object")
        previous = json.loads(a.roles_json.read_text())
        with tempfile.TemporaryDirectory(prefix="nvdriver-acr-metadata-") as tmp:
            frozen = Path(tmp)/"reference.o"
            frozen.write_bytes(source)
            fresh_path = Path(tmp)/"roles.json"
            args = [sys.executable, str(Path(roles.__file__).resolve()),
                    "--rm-object", str(frozen)]
            for option in options[1:-1]:
                args.extend(["--"+option, str(getattr(a, option.replace("-", "_")).resolve())])
            args.extend(["--json-out", str(fresh_path)])
            subprocess.run(args, check=True, timeout=1000)
            fresh = json.loads(fresh_path.read_text())
            require(fresh == previous, "static roles differ from fresh audit")
            count = verify_static(source, frozen, fresh)
            metadata = metadata_from_inventory(source, json.loads(a.candidate_json.read_text()))
        report = {"source_sha256": DIGEST, "requested_chip": "gp104",
                  "baseline_revalidated": True, "metadata": metadata,
                  "metadata_words": coverage(READS), "observed_words": 6,
                  "unclassified_without_selected_read": 3,
                  "metadata_instruction_anchors": count,
                  "metadata_read_sites": len(READS),
                  "metadata_structure_validated": True,
                  "metadata_semantics_complete": False,
                  "consumer_execution_validated": False,
                  "pmu_policy_validated": False, "signature_authentication": False,
                  **dict.fromkeys(roles.CLOSED_FALSE, False)}
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        with a.json_out.open("x") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        print("NVDRIVER_NVI3_0A2B3B_METADATA_STRUCTURE=PASS words=9 "
              f"observed=6 unclassified=3 anchors={count} "
              "semantic_closure=false firmware_admitted=false")
        return 0
    except Exception as exc:
        print(f"NVDRIVER_NVI3_0A2B3B_METADATA_STRUCTURE=REFUSED reason={type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

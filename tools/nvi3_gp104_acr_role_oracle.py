#!/usr/bin/env python3
"""A.2B.3a: read-only semantic consumer contract for the GP104 ACR package."""
import argparse
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, Refusal, require, sha
import nvi3_gp104_acr_parent_oracle as parent

TEXT_LABEL = 0x0616f810
CONSUMER = "_nv016741rm"
WORD_CONSUMER = "_nv016965rm"
SYMBOLS = {CONSUMER: 0x06bad770, WORD_CONSUMER: 0x06bac390,
           "_nv016905rm": 0x06bac570}
# These are read-only observations from the retained same-build REA records.
# They are checked against fresh disassembly of the exact ELF, not merely
# against an editable report. Do not execute the signature consumer here.
ANCHORS = {
    CONSUMER: {
        0x06bad838: "mov rcx,QWORD PTR [rbp+0x58]",
        0x06bad845: "call",
        0x06bad855: "mov rax,QWORD PTR [rbp+0x58]",
        0x06badbc3: "mov r9,QWORD PTR [rax+0x48]",
        0x06badbca: "mov r8,QWORD PTR [rax+0x40]",
        0x06badbce: "mov rcx,QWORD PTR [rax+0x38]",
        0x06badbd2: "mov rdx,QWORD PTR [rax+0x8]",
        0x06badbdf: "movzx esi,BYTE PTR [rax+0x5c]",
        0x06badbe4: "mov esi,DWORD PTR [rax+0x58]",
        0x06badbeb: "push QWORD PTR [rax+0x50]",
        0x06badbee: "call",
        0x06badc02: "mov rax,QWORD PTR [rbp+0x58]",
        0x06badc0e: "mov rdx,QWORD PTR [rax+0x30]",
        0x06badc12: "mov rax,QWORD PTR [rax+0x8]",
        0x06badc16: "mov edx,DWORD PTR [rdx+0x8]",
        0x06bade67: "mov rdx,QWORD PTR [rax+0x30]",
        0x06bade6b: "mov ecx,DWORD PTR [rdx]",
        0x06bade73: "mov edx,DWORD PTR [rdx+0x4]",
    },
    WORD_CONSUMER: {
        0x06bac39d: "mov r13,r9",
        0x06bac3a2: "mov r12,rdx",
        0x06bac3b1: "mov rbx,rcx",
        0x06bac3bf: "mov QWORD PTR [rbp+0x8],r8",
        0x06bac3dd: "mov rax,QWORD PTR [rsi+0x3d8]",
        0x06bac3f4: "test al,al",
        0x06bac3fa: "cmovne rbx,QWORD PTR [rbp+0x8]",
        0x06bac3ff: "mov rax,QWORD PTR [r15+0x370]",
        0x06bac428: "mov rax,QWORD PTR [rsp+0x30]",
        0x06bac42d: "mov esi,DWORD PTR [rax]",
        0x06bac443: "mov ecx,DWORD PTR [rbx+rdx*4]",
        0x06bac446: "mov edx,DWORD PTR [r13]",
        0x06bac452: "mov DWORD PTR [r12+rdx*4],ecx",
    },
}
CALLS = {0x06bad845: "_nv016905rm", 0x06badbee: WORD_CONSUMER}
ROLES = {
    0x23: (0x08, 17152, "primary_image"),
    0x18: (0x30, 36, "image_layout_metadata"),
    0x3d: (0x38, 16, "production_signature_source"),
    0x39: (0x40, 16, "debug_signature_source"),
    0x3b: (0x48, 4, "patch_location_parameter"),
    0x3a: (0x50, 4, "patch_index_parameter"),
}
CLOSED_FALSE = ("role_closure", "chip_selection_proven", "firmware_admitted",
                "hardware_authenticated", "physical_gpu_access", "payload_exported")


def normalize(s):
    s = re.sub(r"\s+", "", s.lower())
    s = s.replace("cmovnz", "cmovne").replace("*0x4", "*4")
    # GNU objdump prints the encoded zero displacement for rbp/r13;
    # REA may omit it. Only canonicalize an entire base-only operand,
    # never nonzero offsets, scaled indexes, operand widths or registers.
    return re.sub(r"\[(rbp|r13)\+0x0\]", r"[\1]", s)


def parse_disassembly(raw):
    ins, reloc = {}, {}
    for line in raw.splitlines():
        m = re.match(r"^\s*([0-9a-fA-F]+):\s+(.+)$", line)
        if not m:
            continue
        off, body = int(m[1], 16), m[2].strip()
        if body.startswith("R_X86_64_"):
            reloc[off] = body.split()
        else:
            ins[off] = body.split("#", 1)[0].strip()
    return ins, reloc


def verify_anchors(ins, expected):
    for label, wanted in expected.items():
        off = label - TEXT_LABEL
        actual = ins.get(off, "")
        if wanted == "call":
            ok = actual.startswith("call ") or actual.startswith("call\t")
        else:
            ok = normalize(actual) == normalize(wanted)
        require(ok, f"consumer instruction mismatch at ELF offset {off:#x}: "
                    f"expected={wanted!r} observed={actual!r}")


def verify_call(reloc, label, name):
    off = label - TEXT_LABEL + 1
    row = reloc.get(off, [])
    require(len(row) == 2 and row[0] in ("R_X86_64_PC32", "R_X86_64_PLT32"),
            f"missing direct call relocation at {off:#x}")
    target = SYMBOLS[name] - TEXT_LABEL - 4
    require(row[1] in (name+"-0x4", name+"-4", f".text+{target:#x}"),
            f"unexpected direct call target at {off:#x}")


def static_contract(source, frozen):
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(source))
    text_index = elf.get_section_index(".text")
    symtab = elf.get_section_by_name(".symtab")
    symbols = {}
    for name, label in SYMBOLS.items():
        matches = [s for s in symtab.get_symbol_by_name(name) or []
                   if s["st_shndx"] == text_index and s["st_info"]["type"] == "STT_FUNC"]
        require(len(matches) == 1 and matches[0]["st_value"] == label-TEXT_LABEL
                and 0 < matches[0]["st_size"] <= 0x10000,
                f"consumer symbol identity mismatch: {name}")
        symbols[name] = {"text_offset": hex(matches[0]["st_value"]),
                         "size": matches[0]["st_size"]}
    for name, anchors in ANCHORS.items():
        start = SYMBOLS[name]-TEXT_LABEL
        stop = start + symbols[name]["size"]
        require(all(start <= a-TEXT_LABEL < stop for a in anchors),
                "anchor outside original symbol")
        result = subprocess.run(
            ["objdump", "-dr", "-M", "intel", "--no-show-raw-insn",
             f"--start-address={start}", f"--stop-address={stop}",
             "-j", ".text", str(frozen)],
            check=True, capture_output=True, text=True, timeout=90)
        ins, reloc = parse_disassembly(result.stdout)
        verify_anchors(ins, anchors)
        if name == CONSUMER:
            for label, target in CALLS.items():
                verify_call(reloc, label, target)
        symbols[name]["checked_instruction_count"] = len(anchors)
    return symbols


def reconcile_outputs(report):
    require(report.get("source_sha256") == DIGEST
            and report.get("requested_chip") == "gp104"
            and report.get("selection_logic_validated") is True
            and report.get("synthetic_register_inputs") is True
            and report.get("pmu_policy_validated") is False
            and all(report.get(k) is False for k in CLOSED_FALSE),
            "PMU report scope mismatch")
    cases = report.get("cases", [])
    require(len(cases) == 2, "wrong scenario coverage")
    expected = set(ROLES)
    by_case = []
    for case in cases:
        require(case.get("source_sha256") == DIGEST
                and case.get("requested_chip") == "gp104"
                and case.get("pmu_present") is True
                and case.get("synthetic_context") is True
                and all(case.get(k) is False for k in CLOSED_FALSE),
                "parent scenario scope mismatch")
        boundary = case["final_hal_boundary"]
        require(boundary["parent_returned"] is True and boundary["parent_status"] == 0
                and boundary["output_unchanged"] is True, "parent did not close")
        outputs = case["outputs"]
        by_tag = {int(row["tag"], 16): row for row in outputs}
        require(len(outputs) == len(by_tag) == 6 and set(by_tag) == expected,
                "duplicate or missing output role")
        for tag, (offset, size, _role) in ROLES.items():
            row = by_tag[tag]
            require(int(row["output_offset"], 16) == offset
                    and row["decoded_size"] == size
                    and row["allocation_size"] == size
                    and re.fullmatch(r"[a-f0-9]{64}", row["decoded_sha256"]),
                    f"role output mismatch tag={tag:#x}")
        by_case.append(by_tag)
    require(by_case[0] == by_case[1], "scenario role outputs differ")
    return [{"tag": hex(tag), "output_offset": hex(off), "decoded_size": size,
             "role": role, "decoded_sha256": by_case[0][tag]["decoded_sha256"],
             "producer": "_nv016905rm", "consumer": CONSUMER,
             "evidence": "original producer execution plus exact ELF static consumer use",
             "consumer_executed": False}
            for tag, (off, size, role) in ROLES.items()]


def self_test():
    sample = "  a3: mov rdx,QWORD PTR [rax+0x8]\n  a4: R_X86_64_PC32 _nv016965rm-0x4"
    ins, rel = parse_disassembly(sample)
    verify_anchors(ins, {TEXT_LABEL+0xa3: "mov rdx,QWORD PTR [rax+0x8]"})
    verify_call(rel, TEXT_LABEL+0xa3, WORD_CONSUMER)
    zero_ins, _ = parse_disassembly(
        "  a3cc36: mov    edx,DWORD PTR [r13+0x0]\n"
        "  a3cc40: mov    eax,DWORD PTR [rbp+0x0]")
    verify_anchors(zero_ins, {
        0x06bac446: "mov edx,DWORD PTR [r13]",
        TEXT_LABEL+0xa3cc40: "mov eax,DWORD PTR [rbp]",
    })
    for check in (
        lambda: verify_anchors({0xa3cc36: "mov edx,DWORD PTR [r13+0x1]"},
                               {0x06bac446: "mov edx,DWORD PTR [r13]"}),
        lambda: verify_anchors({0xa3cc36: "mov edx,DWORD PTR [r13+0x10]"},
                               {0x06bac446: "mov edx,DWORD PTR [r13]"}),
        lambda: verify_anchors({0xa3cc36: "mov edx,DWORD PTR [r12+0x0]"},
                               {0x06bac446: "mov edx,DWORD PTR [r13]"}),
        lambda: verify_anchors({0xa3cc36: "mov edx,WORD PTR [r13+0x0]"},
                               {0x06bac446: "mov edx,DWORD PTR [r13]"}),
        lambda: verify_anchors({0xa3cc36: "mov edx,DWORD PTR [r13+rdx*4+0x0]"},
                               {0x06bac446: "mov edx,DWORD PTR [r13]"}),
        lambda: verify_anchors(ins, {TEXT_LABEL+0xa3: "mov rdx,QWORD PTR [rax+0x9]"}),
        lambda: verify_anchors(ins, {TEXT_LABEL+0xa5: "call"}),
        lambda: verify_call(rel, TEXT_LABEL+0xa3, "_nv016905rm"),
        lambda: verify_call({}, TEXT_LABEL+0xa3, WORD_CONSUMER),
        lambda: reconcile_outputs({}),
    ):
        try:
            check()
        except Refusal:
            pass
        else:
            raise AssertionError("invalid evidence accepted")
    require({tag: off for tag, (off, _, _) in ROLES.items()} == parent.OUTPUTS,
            "role contract and parent layout diverged")
    print("NVDRIVER_NVI3_0A2B3A_SELF_TEST=PASS negative_cases=10 zero_displacement_cases=2")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    for option in ("rm-object", "candidate-json", "selector-json", "parent-json",
                   "final-json", "pmu-json", "json-out"):
        parser.add_argument("--"+option, type=Path)
    a = parser.parse_args()
    if a.self_test:
        self_test()
        return 0
    inputs = (a.rm_object, a.candidate_json, a.selector_json, a.parent_json,
              a.final_json, a.pmu_json)
    if not all(inputs) or not a.json_out:
        parser.error("all seven paths required")
    try:
        require(not a.json_out.exists() and a.json_out.resolve() not in
                {p.resolve() for p in inputs}, "output exists or aliases input")
        with a.rm_object.open("rb") as f:
            source = f.read(MAX_OBJECT+1)
        require(len(source) <= MAX_OBJECT and sha(source) == DIGEST,
                "wrong reference object")
        previous = json.loads(a.pmu_json.read_text())
        with tempfile.TemporaryDirectory(prefix="nvdriver-acr-role-") as tmp:
            # Snapshot exact input; never materialize any decoded payload.
            frozen = Path(tmp)/"reference.o"
            frozen.write_bytes(source)
            symbols = static_contract(source, frozen)
            fresh_path = Path(tmp)/"revalidated-pmu.json"
            subprocess.run(
                [sys.executable, str(Path(parent.__file__).resolve()),
                 "--reconcile-pmu", "--rm-object", str(frozen),
                 "--candidate-json", str(a.candidate_json.resolve()),
                 "--selector-json", str(a.selector_json.resolve()),
                 "--parent-json", str(a.parent_json.resolve()),
                 "--final-json", str(a.final_json.resolve()),
                 "--json-out", str(fresh_path)],
                check=True, timeout=900)
            fresh = json.loads(fresh_path.read_text())
            require(fresh == previous, "PMU report differs from original re-execution")
            roles = reconcile_outputs(fresh)
        report = {"source_sha256": DIGEST, "requested_chip": "gp104",
                  "baseline_revalidated": True, "roles": roles,
                  "static_consumer_contract_validated": True,
                  "consumer_execution_validated": False,
                  "symbols": symbols, "direct_calls_verified": len(CALLS),
                  "checked_instructions": sum(map(len, ANCHORS.values())),
                  "pmu_policy_validated": False, "signature_authentication": False,
                  **dict.fromkeys(CLOSED_FALSE, False)}
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        with a.json_out.open("x") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        print("NVDRIVER_NVI3_0A2B3A_STATIC_ROLES=PASS roles=6 "
              f"anchors={report['checked_instructions']} direct_calls=2 "
              "consumer_executed=false role_closure=false firmware_admitted=false")
        return 0
    except Exception as exc:
        print(f"NVDRIVER_NVI3_0A2B3A_STATIC_ROLES=REFUSED reason={type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

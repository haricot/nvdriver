#!/usr/bin/env python3
"""Offline original GP104 image-selector oracle and signature binding inventory.

The transport leaf is mocked. PMU signature selection is inventoried, not
assumed to use the NVDEC image-selector register. No physical access.
"""
import argparse
import hashlib
import json
from pathlib import Path

import nvi3_gp104_nvdec_binding_audit as binding
from nvi3_gp104_nvdec_ownership_audit import extract_bodies
from _falcon_acr_oracle_elf import DIGEST, GPU, TEXT, OracleUnicornHarness, load_relocated_rm_object

OWNERSHIP_SHA = "b472a5dd846f436677c51b4079c2809fd81e1b01f362aef2e1af38be9d3e58bc"
BODY_SHA = "40f301dae13746b40b4ec87dbac139ae4cfd6c68eb7bf78064b9564d0ae57160"
CHIPS = {"gp104": 0x1f, "gp106": 0x20, "gv100": 0x23}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def receipt(path, digest):
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024 and hashlib.sha256(raw).hexdigest() == digest,
            "receipt identity")
    report = json.loads(raw)
    require(report["source_sha256"] == DIGEST
            and all(report[key] is False for key in
                    ("physical_gpu_access", "firmware_executed", "firmware_admitted")),
            "receipt scope")
    return report


def image_selector(reference, selected):
    loaded = load_relocated_rm_object(reference)
    calls = []
    value = 0

    def transport(h, emu, name):
        if name != "selector_read":
            return False
        x = h.x86
        args = tuple(emu.reg_read(reg) for reg in (x.UC_X86_REG_RDI,
            x.UC_X86_REG_RSI, x.UC_X86_REG_RDX, x.UC_X86_REG_RCX, x.UC_X86_REG_R8))
        require(args == (GPU + 0x4120, 0, 0, 0x21644, 0), "selector transport arguments")
        calls.append(args)
        h.ret(value)
        return True

    h = OracleUnicornHarness(loaded, step_limit=200, custom_handler=transport)
    h.hooks[TEXT + h.defined["_nv053907rm"]] = "selector_read"
    rows = []
    # Exercise every low byte, high-bit variants, and refusal sentinels.
    # Sentinels document original arithmetic only: future native transport
    # must refuse them rather than use the resulting selection.
    for value in [*range(256), 0x80000000, 0x80000001, 0xffffffff, 0xbad00200]:
        calls.clear()
        h.visited.clear()
        h.stores.clear()
        result = h.call(selected, [GPU, GPU + 0x1000])
        require(result == ((~value) & 1) and len(calls) == 1 and not h.stores,
                "original selector result or effects")
        require(h.visited <= {selected, "_nv053907rm"}, "unexpected original callee")
        rows.append(dict(raw=value, result=result, offset=0x21644,
                         invalid_transport_word=value == 0xffffffff or value >> 20 == 0xbad))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rm-object", type=Path, required=True)
    parser.add_argument("--ownership", type=Path, required=True)
    parser.add_argument("--body-receipt", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    a = parser.parse_args()
    require(not a.json_out.exists(), "output exists")
    own = receipt(a.ownership, OWNERSHIP_SHA)
    body = receipt(a.body_receipt, BODY_SHA)
    require(body["ownership_sha256"] == OWNERSHIP_SHA
            and sum(body["counts"].values()) == 3217
            and own["selectors"] == CHIPS, "prior receipt link")
    selected = own["captures"]["gp104"]["OBJBSP"]["slots"]["0x3d8"]["function"]
    require(selected == "_nv046969rm", "GP104 image selector drift")
    reference = a.rm_object.resolve(strict=True)
    require(reference.stat().st_size <= 256 * 1024 * 1024, "RM bounds")
    with reference.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST, "RM identity")
    baseline = json.loads(binding.pinned(binding.REPORT))
    require(baseline["original_sha256"] == DIGEST, "baseline identity")
    classes = {row["class_label"]: row for row in baseline["classes"]}
    pmu = [row for row in baseline["classes"]
           if (row["hal_slots"].get("0x3d8") or {}).get("function") == "_nv052308rm"]
    require(len(pmu) == 1, "PMU baseline ambiguity")
    label = pmu[0]["class_label"]
    binding.SELECTED = {label: ("0x3d8",)}
    binding.PROPERTIES = {}
    source = binding.tracer_source(reference)
    captures = {chip: binding.capture(source, selector, classes)
                for chip, selector in CHIPS.items()}
    require(captures["gv100"][label]["slots"]["0x3d8"] == pmu[0]["hal_slots"]["0x3d8"],
            "GV100 PMU baseline mismatch")
    targets = {chip: captures[chip][label]["slots"]["0x3d8"] for chip in CHIPS}
    names = {selected, "_nv016965rm", "_nv053907rm"}
    names.update(target["function"] for target in targets.values() if target is not None)
    bodies = extract_bodies(reference, names)
    vectors = image_selector(reference, selected)
    receipt(a.ownership, OWNERSHIP_SHA)
    receipt(a.body_receipt, BODY_SHA)
    report = dict(source_sha256=DIGEST, ownership_sha256=OWNERSHIP_SHA,
                  body_sha256=BODY_SHA, image_selector=selected, vectors=vectors,
                  pmu_class=label, pmu_selector_targets=targets, captures=captures,
                  bodies=bodies, constructor_callees_stubbed=True,
                  image_selector_body_executed=True, register_transport_stubbed=True,
                  signature_selector_body_executed=False,
                  original_signature_call_chain_qualified=False,
                  physical_transport_qualified=False, physical_gpu_access=False,
                  firmware_executed=False, firmware_admitted=False)
    a.json_out.parent.mkdir(parents=True, exist_ok=True)
    with a.json_out.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print("NVDRIVER_NVI3_0B3C4B6C2A_SELECTOR=PASS image_vectors=260 "
          "pmu_bindings=3 signature_transport_qualified=false firmware_admitted=false")
    print("REPORT=" + str(a.json_out))


if __name__ == "__main__":
    main()

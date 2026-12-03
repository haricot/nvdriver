#!/usr/bin/env python3
"""GP104 original selectors and exact-shape signature placement, offline only.

Execute the original dispatcher with synthetic ownership pointers and terminal
read services. No physical transport, no signature authentication or firmware.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from _falcon_acr_oracle_elf import (
    DIGEST, GPU, TEXT, STUB, OracleUnicornHarness, load_relocated_rm_object,
)

SELECTOR_SHA = "b241f069f7668a0186aea2d1897117d98357ef8a4d3978fa5527fe35565c01e9"
OWNERSHIP_SHA = "b472a5dd846f436677c51b4079c2809fd81e1b01f362aef2e1af38be9d3e58bc"
ROOT = Path(__file__).resolve().parents[1]
IMAGE_REG, PMU_REG = 0x21644, 0x10ac08
PMU, ACR = GPU + 0x7000, GPU + 0x8000
ROOT_OBJ, CHILD, SERVICE, VTABLE = (GPU + x for x in (0x9000, 0xa000, 0xe000, 0xf000))
IMAGE, PROD, DEBUG, PATCH = (GPU + x for x in (0x10000, 0x12000, 0x13000, 0x14000))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def receipt(path, sha):
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024 and hashlib.sha256(raw).hexdigest() == sha,
            "receipt identity")
    report = json.loads(raw)
    require(report["source_sha256"] == DIGEST and all(report[k] is False for k in
            ("physical_gpu_access", "firmware_executed", "firmware_admitted")), "receipt scope")
    return report


def invalid(raw):
    return raw == 0xffffffff or raw >> 20 == 0xbad


def run(reference, prior):
    loaded = load_relocated_rm_object(reference)
    calls = []
    words = {IMAGE_REG: 0, PMU_REG: 0}

    def leaf(h, emu, name):
        if name not in ("fallback32", "virtual32"):
            return False
        x = h.x86
        a, b, c, d, e, f = (emu.reg_read(reg) for reg in
            (x.UC_X86_REG_RDI, x.UC_X86_REG_RSI, x.UC_X86_REG_RDX,
             x.UC_X86_REG_RCX, x.UC_X86_REG_R8, x.UC_X86_REG_R9))
        if name == "fallback32":
            require(a == GPU + 0x4120 and b == c == f == 0 and e == 32,
                    "fallback arguments")
            offset = d
        else:
            require(a == SERVICE and b == d and c == e == f == 0, "virtual arguments")
            offset = b
        require(offset in words, "foreign register")
        calls.append((name, offset))
        h.ret(words[offset])
        return True

    h = OracleUnicornHarness(loaded, step_limit=2000, custom_handler=leaf)
    # Original _nv053907rm tail branch relocation: .text+0x5decdc (PC32).
    # Effective target addend +4. The terminal service is modeled, not run.
    h.hooks[TEXT + 0x5dece0] = "fallback32"
    h.hooks[STUB + 0x9000] = "virtual32"

    def put(addr, value, width=8):
        h.uc.mem_write(addr, value.to_bytes(width, "little"))

    def fn(name):
        return TEXT + h.defined[name]

    put(GPU + 0x4120, GPU)
    put(GPU + 0x2120, PMU)
    put(PMU + 0x3d8, fn("_nv052308rm"))
    put(ACR + 0x370, fn("_nv016945rm"))
    put(CHILD + 0x3d38, 0)  # replaced below; all addresses in synthetic GPU heap
    put(ROOT_OBJ + 0x50, SERVICE)
    put(SERVICE, VTABLE)
    put(VTABLE + 0x28, STUB + 0x9000)

    def route(case):
        put(GPU + 0x921, int(case != "flag_clear"), 1)
        put(GPU + 0x1f70, 0 if case == "root_null" else CHILD)
        put(CHILD + 0x3d38, 0 if case == "child_null" else ROOT_OBJ)

    dispatch = []
    for offset in (IMAGE_REG, PMU_REG):
        words[offset] = 0x12345678
        calls.clear()
        actual = h.call("_nv053907rm", [0, 0, 0, offset, 0])
        require(actual == 0x3d and not calls, "null owner")
        dispatch.append(["null_owner", offset, actual])
        for case in ("flag_clear", "root_null", "child_null", "virtual"):
            route(case)
            calls.clear()
            actual = h.call("_nv053907rm", [GPU + 0x4120, 0, 0, offset, 0])
            name = "virtual32" if case == "virtual" else "fallback32"
            require(actual == words[offset] and calls == [(name, offset)], "dispatch route")
            dispatch.append([case, offset, actual])
    route("flag_clear")
    vectors = []
    for row in prior["vectors"]:
        raw = row["raw"]
        words[IMAGE_REG] = raw
        calls.clear()
        result = h.call("_nv046969rm", [GPU, 0])
        require(calls == [("fallback32", IMAGE_REG)] and result == row["result"],
                "image selector parity")
        vectors.append(["I", raw, result])
    signature_rows = []
    patches = []
    initial = bytes([0xa5]) * 3584
    production = bytes(range(0x10, 0x20))
    debug = bytes(range(0x90, 0xa0))
    h.uc.mem_write(PROD, production)
    h.uc.mem_write(DEBUG, debug)
    h.uc.mem_write(PATCH, struct.pack("<II", 3328, 0))
    require(h.call("_nv016945rm", [GPU, ACR, 0, 0]) == 0, "ACR version")
    for raw in [0, 0xffffffff, 0xbad00200, 0xefffffff, *[1 << i for i in range(32)]]:
        words[PMU_REG] = raw
        calls.clear()
        result = h.call("_nv052308rm", [GPU])
        require(calls == [("fallback32", PMU_REG)] and result == ((raw >> 20) & 1),
                "PMU selector")
        signature_rows.append(["S", raw, result])
        if invalid(raw):
            continue
        for image_word in (0, 1):
            words[IMAGE_REG] = image_word
            h.uc.mem_write(IMAGE, initial)
            h.visited.clear()
            calls.clear()
            slot = h.call("_nv046969rm", [GPU, 0])
            require(slot == int(image_word == 0), "image selection")
            status = h.call("_nv016965rm",
                [GPU, ACR, IMAGE, PROD, DEBUG, PATCH, PATCH + 4, 16, 1, 0, 0, 0])
            require(status == 0 and calls == [("fallback32", IMAGE_REG),
                                             ("fallback32", PMU_REG)], "consumer chain")
            require({"_nv016965rm", "_nv052308rm", "_nv016945rm", "_nv053907rm"}
                    <= h.visited, "original chain not executed")
            expected = debug if result else production
            actual = bytes(h.uc.mem_read(IMAGE, len(initial)))
            require(actual == initial[:3328] + expected + initial[3344:], "placement parity")
            require(bytes(h.uc.mem_read(PROD, 16)) == production
                    and bytes(h.uc.mem_read(DEBUG, 16)) == debug
                    and bytes(h.uc.mem_read(PATCH, 8)) == struct.pack("<II", 3328, 0),
                    "source mutation")
            patches.append(["P", raw, image_word, *actual[3328:3344]])
    require((len(vectors), len(signature_rows), len(patches), len(dispatch))
            == (260, 36, 68, 10), "vector counts")
    return vectors, signature_rows, patches, dispatch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rm-object", type=Path, required=True)
    parser.add_argument("--selector", type=Path, required=True)
    parser.add_argument("--ownership", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    a = parser.parse_args()
    require(not a.json_out.exists(), "output exists")
    prior = receipt(a.selector, SELECTOR_SHA)
    own = receipt(a.ownership, OWNERSHIP_SHA)
    require(prior["ownership_sha256"] == OWNERSHIP_SHA and len(prior["vectors"]) == 260
            and prior["image_selector_body_executed"] is True
            and all(v == {"function": "_nv052308rm", "binder": "_nv006035rm"}
                    for v in prior["pmu_selector_targets"].values())
            and own["captures"]["gp104"]["OBJACR"]["slots"]["0x370"]["function"]
                == "_nv016945rm", "exact binding closure")
    reference = a.rm_object.resolve(strict=True)
    require(reference.stat().st_size <= 256 * 1024 * 1024, "RM bounds")
    vectors, signatures, patches, dispatch = run(reference, prior)
    with tempfile.TemporaryDirectory(prefix="nvdriver-gp104-signature-") as directory:
        path = Path(directory) / "vectors.txt"
        path.write_text("\n".join(" ".join(map(str, row))
            for row in vectors + signatures + patches) + "\n")
        env = dict(os.environ, NV_RS_GP104_SIGNATURE_VECTORS=str(path))
        subprocess.run(["cargo", "test", "--locked", "--release", "-p", "nv-rs-core",
                        "--lib", "gpu::gp104_nvdec_signature::tests::original_signature_parity",
                        "--", "--ignored", "--exact"], cwd=ROOT, env=env, check=True)
    report = dict(source_sha256=DIGEST, selector_sha256=SELECTOR_SHA,
                  ownership_sha256=OWNERSHIP_SHA, pmu_creator="_nv006725rm",
                  pmu_binding="_nv052308rm", acr_version_binding="_nv016945rm",
                  image_vectors=vectors, signature_vectors=signatures,
                  placement_vectors=patches, dispatch_vectors=dispatch,
                  original_selector_chain_executed=True, original_dispatch_executed=True,
                  terminal_services_stubbed=True, synthetic_signature_bytes=True,
                  native_rust_parity=True, physical_transport_qualified=False,
                  physical_gpu_access=False, firmware_executed=False,
                  firmware_admitted=False, signature_authentication=False)
    a.json_out.parent.mkdir(parents=True, exist_ok=True)
    with a.json_out.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print("NVDRIVER_NVI3_0B3C4B6C2B_SIGNATURE_PARITY=PASS image=260 pmu=36 "
          "placement=68 dispatch=10 physical_transport_qualified=false firmware_admitted=false")
    print("REPORT=" + str(a.json_out))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Exact GP104 RM NVDEC offline parity; never install or execute firmware."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from extract_gv100_firmware import pack_container
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, Image, bundle, require
from nvi3_gp104_nvdec_bundle_audit import GP104_ROOT, decoded, read_bounded

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_SHA = "0ce938c24decaa8389a8dbdab0587c2dfee157eabdf6a3bd13e1558382032b3d"
IMAGE_SHA = "c581260c32738792a606c437d4b25b55014de6969f7d3aa084a54d3a5e434dc2"
EXPECTED = {
    0x23: (0x114b318, 3584, 2038, 2030),
    0x18: (0x114b330, 36, 25, 17),
    0x31: (0x114b348, 4, 4, 4),
    0x32: (0x114b360, 4, 4, 4),
    0x0d: (0x114b378, 16, 16, 16),
    0x0e: (0x114b390, 16, 16, 16),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rm-object", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    output = args.json_out.resolve()
    require(not output.exists() and output not in
            {args.rm_object.resolve(), args.inventory.resolve()}, "unsafe output")
    evidence = read_bounded(args.inventory, 4 * 1024 * 1024)
    require(sha(evidence) == INVENTORY_SHA, "checkpoint inventory identity")
    inventory = json.loads(evidence)
    require(inventory["source_sha256"] == DIGEST
            and not inventory["physical_gpu_access"]
            and not inventory["firmware_executed"]
            and not inventory["firmware_admitted"], "inventory scope")
    source = read_bounded(args.rm_object, MAX_OBJECT)
    require(sha(source) == DIGEST, "RM identity")
    image = Image(source)
    rows = bundle(image, GP104_ROOT)
    require(rows == inventory["bundles"]["gp104"]["records"], "inventory drift")
    require(len(rows) == len(EXPECTED), "record count")
    records, payloads, prepared_hashes = [], {}, {}
    # Only temporary private scratch; no family pack or default installation path.
    scratch = ROOT / "target" / "nvi3-0b"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nvdec-native-parity-", dir=scratch) as name:
        work = Path(name)
        for row in rows:
            tag = int(row["tag"], 16)
            descriptor, size, stored_size, consumed = EXPECTED[tag]
            require((int(row["descriptor"], 16), row["decoded_size"],
                     row["stored_bytes"], row["consumed"]) ==
                    (descriptor, size, stored_size, consumed)
                    and row["produced"] == size, "exact descriptor accounting")
            raw = image.read(int(row["storage"], 16), stored_size)
            data = decoded(image, row)
            payloads[tag] = data
            records.append(dict(descriptor=descriptor, bundle=GP104_ROOT, tag=tag,
                                decoded_size=size, stored_bytes=stored_size,
                                flags=int(row["flags"], 16), stored=raw))
            (work / f"{tag:02x}.stored").write_bytes(raw)
            (work / f"{tag:02x}.decoded").write_bytes(data)
            (work / f"{tag:02x}.sha").write_bytes(bytes.fromhex(row["stored_sha256"]))
        require(set(payloads) == set(EXPECTED), "tag inventory")
        require(sha(payloads[0x23]) == IMAGE_SHA, "exact image identity")
        require(struct.unpack("<9I", payloads[0x18]) ==
                (0, 256, 3328, 256, 1, 256, 3072, 256, 0), "layout")
        require(struct.unpack("<I", payloads[0x31]) == (3328,)
                and struct.unpack("<I", payloads[0x32]) == (0,), "patch words")
        for label, tag in (("debug", 0x0d), ("production", 0x0e)):
            patched = bytearray(payloads[0x23])
            patched[3328:3344] = payloads[tag]
            (work / f"{label}.prepared").write_bytes(patched)
            prepared_hashes[label] = sha(patched)
        packed = pack_container(records)
        (work / "gp104-nvdec-offline.fw").write_bytes(packed)
        env = dict(os.environ, NV_RS_GP104_NVDEC_PARITY_DIR=str(work))
        subprocess.run(["cargo", "test", "--locked", "--release", "-p", "nv-rs-core",
                        "--test", "gp104_nvdec_native_parity", "--", "--ignored",
                        "--exact", "exact_gp104_nvdec_native_parity"],
                       cwd=ROOT, env=env, check=True)
    report = {
        "source_sha256": DIGEST, "inventory_sha256": INVENTORY_SHA,
        "bundle": hex(GP104_ROOT), "records": rows,
        "temporary_pack_sha256": sha(packed),
        "layout_words": list(struct.unpack("<9I", payloads[0x18])),
        "prepared_image_sha256": prepared_hashes,
        "native_unpack_parity": True, "native_prepare_parity": True,
        "signature_placement_parity": True, "negative_cases": 3,
        "physical_gpu_access": False, "firmware_executed": False,
        "firmware_admitted": False, "persistent_payload_exported": False,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print("NVDRIVER_NVI3_0B3C4B6B2_NATIVE_PARITY=PASS records=6 "
          "prepare_cases=4 negative_cases=3 firmware_admitted=false")
    print(f"REPORT={output}")


if __name__ == "__main__":
    main()

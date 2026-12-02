#!/usr/bin/env python3
"""Inventory the original GP104 NVDEC bundle and compare Linux HS v1 data.

Read-only, hash-pinned local evidence. No payload export, no driver loading,
no firmware execution. Reuse the bounded GP104 ELF descriptor reader.
"""
import argparse
import json
from pathlib import Path
import struct
import zlib

from nvi3_gp104_firmware_provenance import (
    BASES, DIGEST, MAX_OBJECT, Image, bundle, require, sha,
)

GP104_ROOT = BASES[".rodata"] + 0x298b8
GV100_ROOT = BASES[".rodata"] + 0x29850
HS_SHA = "0f70a43c184d6db4c4c4f1821bc51576decc9e3d61f45349ed113621df1e06e7"
DELTA_SHA = "1ff70ebb031a171c610f3392216dff58e096f7abd01237b715a97edb32a0bdcc"


def read_bounded(path, maximum):
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "input exceeds bound")
    return raw


def decoded(image, record):
    size = record["decoded_size"]
    stored = image.read(int(record["storage"], 16), record["stored_bytes"])
    require(sha(stored) == record["stored_sha256"], "stored hash")
    if int(record["flags"], 16) & 1:
        inflater = zlib.decompressobj(-15)
        result = inflater.decompress(stored, size + 1)
        require(inflater.eof and not inflater.unconsumed_tail, "incomplete DEFLATE")
    else:
        result = stored
    require(len(result) == record["produced"] <= size
            and sha(result) == record["decoded_prefix_sha256"], "decoded hash")
    return result


def segment_comparison(payload, offset, length, hs):
    require(0 <= offset <= offset + length <= len(payload), "segment outside decoded prefix")
    part = payload[offset:offset + length]
    return {"offset": offset, "length": length, "sha256": sha(part),
            "hs_v1_length": len(hs), "hs_v1_equal": part == hs}


def inspect(image, root, hs):
    records = bundle(image, root)
    by_tag = {int(rec["tag"], 16): rec for rec in records}
    data = {tag: decoded(image, rec) for tag, rec in by_tag.items()}
    layouts = []
    for image_tag, layout_tag in ((0x24, 0x19), (0x26, 0x1a), (0x23, 0x18)):
        if image_tag not in data:
            continue
        row = {"image_tag": hex(image_tag), "layout_tag": hex(layout_tag),
               "layout_present": layout_tag in data, "segments": None}
        layouts.append(row)
        if layout_tag not in data or len(data[layout_tag]) < 36:
            continue
        words = struct.unpack_from("<9I", data[layout_tag])
        row["layout_words"] = list(words)
        payload = data[image_tag]
        specs = {
            "nonsecure_imem": (words[0], words[1], hs[0x200:0x300]),
            "secure_imem": (words[5], words[6], hs[0x300:0xe00]),
            "original_dmem": (words[2], words[3], hs[0xe00:0xf00]),
        }
        if any(off + length > len(payload) for off, length, _ in specs.values()):
            row["segments_refused"] = "range exceeds decoded prefix; no padding inferred"
            continue
        row["segments"] = {
            name: segment_comparison(payload, off, length, expected)
            for name, (off, length, expected) in specs.items()
        }
        row["whole_prefix_equal"] = payload == hs[0x200:]
    signatures = {}
    for tag, expected in ((0xd, hs[0x120:0x130]), (0xe, hs[0x130:0x140])):
        if tag in data:
            signatures[hex(tag)] = {"bytes": len(data[tag]), "hs_v1_equal": data[tag] == expected}
    metadata = {}
    for tag, count in ((0x31, 1), (0x32, 1), (0x2e, 1), (0x3c, 3)):
        if tag in data and len(data[tag]) >= 4 * count:
            metadata[hex(tag)] = list(struct.unpack_from(f"<{count}I", data[tag]))
    return {"root": hex(root), "records": records, "layouts": layouts,
            "signature_comparisons": signatures, "metadata_words": metadata,
            "prepare_required_tags_present": all(tag in data for tag in (0x31, 0x32, 0xd, 0xe))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rm-object", type=Path, required=True)
    parser.add_argument("--delta", type=Path, required=True)
    parser.add_argument("--scrubber", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    output = args.json_out.resolve()
    require(output not in {p.resolve() for p in (args.rm_object, args.delta, args.scrubber)}
            and not output.exists(), "unsafe output")
    delta = read_bounded(args.delta, 4 * 1024 * 1024)
    require(sha(delta) == DELTA_SHA, "unexpected delta evidence identity")
    evidence = json.loads(delta)
    require(evidence["source_sha256"] == DIGEST
            and not evidence["physical_gpu_access"], "delta provenance")
    for name, offset in (("_nv018229rm", 0x298b8), ("_nv018230rm", 0x29850)):
        rows = evidence["functions"][name]["relocations"]
        require(len(rows) == 1 and rows[0]["section"] == ".rodata"
                and rows[0]["type"] == 11
                and int(rows[0]["symbol_plus_addend"], 16) == offset, "getter anchor")
    hs = read_bounded(args.scrubber, 0xf00)
    require(len(hs) == 0xf00 and sha(hs) == HS_SHA, "HS v1 identity")
    source = read_bounded(args.rm_object, MAX_OBJECT)
    require(sha(source) == DIGEST, "RM identity")
    image = Image(source)
    results = {name: inspect(image, root, hs) for name, root in
               (("gp104", GP104_ROOT), ("gv100", GV100_ROOT))}
    for chip, result in results.items():
        print(f"BUNDLE={chip} ROOT={result['root']} RECORDS={len(result['records'])}")
        for rec in result["records"]:
            print(f"TAG={rec['tag']} DESCRIPTOR={rec['descriptor']} "
                  f"DECODED={rec['decoded_size']} PRODUCED={rec['produced']}")
        for row in result["layouts"]:
            print("LAYOUT=", json.dumps(row))
        print("METADATA=", json.dumps(result["metadata_words"]))
        print("SIGNATURE_COMPARISONS=", json.dumps(result["signature_comparisons"]))
    report = {"source_sha256": DIGEST, "delta_sha256": DELTA_SHA,
              "hs_v1_sha256": HS_SHA, "bundles": results,
              "physical_gpu_access": False, "firmware_executed": False,
              "firmware_admitted": False, "payload_exported": False}
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print("NVDRIVER_NVI3_0B3C4B6B1_BUNDLE_INVENTORY=OBSERVED "
          "bundles=2 physical_gpu_access=false firmware_admitted=false")
    print(f"REPORT={output}")


if __name__ == "__main__":
    main()

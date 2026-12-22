#!/usr/bin/env python3
"""Check or prepare the GP104 production image or LS records from the owner's exact RM object.

Only the host file is checked. No installation, GPU access or Falcon verdict.
"""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, Image, bundle, descriptor, require
from nvi3_gp104_nvdec_bundle_audit import GP104_ROOT, decoded, read_bounded
from nvi3_gp104_nvdec_native_parity import EXPECTED, IMAGE_SHA

PRODUCTION = "706a2051b6fa0bde34549bfd071283ae33ec42322b1030ea8dce9eb3f6b055e3"
SIZE = 3584
# 580.178.04 GP104 FECS, GPCCS, NVDEC, PMU, SEC2. Neither an ACR
# image nor a WPR allocation. The driver accepts only this exact file.
LS_DESCRIPTORS = (0x1148cc0, 0x1149e60, 0x11475e0, 0x114b120, 0x1153b20)
LS_SIZE = 5 * 192
LS_SHA = "979bcbd710bab92a85c245d5731f60a63ffe1f8cc13b095ec9265bae6c90a7ef"
SCRUBBER_SIZE = 3840
SCRUBBER_SHA = "0f70a43c184d6db4c4c4f1821bc51576decc9e3d61f45349ed113621df1e06e7"


def read_scrubber(path):
    resolved = path.resolve(strict=True)
    if resolved.suffix == ".zst":
        data = subprocess.check_output(["zstd", "-qdc", "--", str(resolved)])
        if len(data) > SCRUBBER_SIZE:
            raise ValueError("oversized GP104 NVDEC scrubber")
        return data
    return read_bounded(resolved, SCRUBBER_SIZE)


def verify(data, *, lsfm=False, scrubber=False):
    if scrubber:
        require(len(data) == SCRUBBER_SIZE and hashlib.sha256(data).hexdigest() == SCRUBBER_SHA,
                "wrong GP104 NVDEC scrubber image")
        return
    if lsfm:
        require(len(data) == LS_SIZE and hashlib.sha256(data).hexdigest() == LS_SHA,
                "wrong GP104 LS records")
        return
    require(len(data) == SIZE and hashlib.sha256(data).hexdigest() == PRODUCTION,
            "wrong GP104 NVDEC production image")


def prepare(source, *, lsfm=False):
    require(hashlib.sha256(source).hexdigest() == DIGEST, "wrong 580.178.04 RM object")
    image = Image(source)
    if lsfm:
        records = []
        for address, engine in zip(LS_DESCRIPTORS, (2, 3, 4, 0, 7)):
            row = descriptor(image, address)
            require(row["flags"] == "0x2" and row["decoded_size"] == row["stored_bytes"] == 192,
                    "LS descriptor")
            raw = image.read(int(row["storage"], 16), 192)
            require(struct.unpack_from("<III", raw, 64) == (1, 1, engine), "LS engine")
            records.append(raw)
        data = b"".join(records)
        verify(data, lsfm=True)
        return data
    parts = {}
    for row in bundle(image, GP104_ROOT):
        tag = int(row["tag"], 16)
        require(tag in EXPECTED and tag not in parts, "unexpected or repeated tag")
        actual = (int(row["descriptor"], 16), row["decoded_size"],
                  row["stored_bytes"], row["consumed"])
        require(actual == EXPECTED[tag] and row["produced"] == actual[1], "descriptor")
        parts[tag] = decoded(image, row)
    require(parts.keys() == EXPECTED.keys(), "missing NVDEC descriptor")
    require(hashlib.sha256(parts[0x23]).hexdigest() == IMAGE_SHA, "image")
    require(struct.unpack("<9I", parts[0x18]) == (0, 256, 3328, 256, 1, 256, 3072, 256, 0)
            and parts[0x31] == struct.pack("<I", 3328) and parts[0x32] == bytes(4), "layout")
    data = parts[0x23][:3328] + parts[0x0e] + parts[0x23][3344:]
    verify(data)
    return data


def write_new(path, data, *, lsfm=False):
    verify(data, lsfm=lsfm)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--rm-object", type=Path)
    source.add_argument("--check-file", type=Path)
    parser.add_argument("--output", type=Path, help="new private file, only with --rm-object")
    parser.add_argument("--lsfm", action="store_true", help="select the five GP104 LS records (gp104-lsfm.bin)")
    parser.add_argument("--scrubber", action="store_true", help="check the signed GP104 NVDEC scrubber (scrubber.bin[.zst])")
    args = parser.parse_args()
    if args.lsfm and args.scrubber:
        parser.error("--lsfm and --scrubber are mutually exclusive")
    if args.check_file and args.output:
        parser.error("--output requires --rm-object")
    if args.scrubber and args.rm_object:
        parser.error("--scrubber only supports --check-file")
    try:
        if args.check_file:
            if args.scrubber:
                verify(read_scrubber(args.check_file), scrubber=True)
            else:
                verify(read_bounded(args.check_file, LS_SIZE if args.lsfm else SIZE), lsfm=args.lsfm)
        else:
            data = prepare(read_bounded(args.rm_object, MAX_OBJECT), lsfm=args.lsfm)
            if args.output:
                write_new(args.output, data, lsfm=args.lsfm)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    if args.scrubber:
        print("NVDEC_SCRUBBER_SHA256=" + SCRUBBER_SHA)
    else:
        print("NVDEC_LSFM_SHA256=" + LS_SHA if args.lsfm else "NVDEC_HOST_SHA256=" + PRODUCTION)
    print("NVDEC_FALCON_AUTH=NON_ATTEINTE")


if __name__ == "__main__":
    main()

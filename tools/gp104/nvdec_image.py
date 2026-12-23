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
ACR_SET = (
    ("acr/bl.bin.zst", 1280, "01326cc997716bebb0eab9fe1f463fffa0ee586079e4ca0e5bb096ab6fcfedab"),
    ("acr/ucode_load.bin.zst", 17152, "5d2ce92a781c6c42a781a50badfbfc7db9267945996ee46aaa15429facdf2920"),
    ("acr/ucode_unload.bin.zst", 3328, "1f139e5ada193fc191ed9a235a53901076d0008f3ea15ab7ca66d33748ea6a03"),
    ("acr/unload_bl.bin.zst", 1280, "dcee20bfa564da6a8fadc21dd9e0087d45f630b8b18f8e296954a3b8f0e28173"),
    ("gr/fecs_bl.bin.zst", 576, "58a14906a9ad69a141ea417481a9464928aa0e56cff98a35753d712a91029ac7"),
    ("gr/fecs_data.bin.zst", 2576, "5dc0528718dcff24a292fb4a92bd1d73967eeb11e2e838852853496ede46dea0"),
    ("gr/fecs_inst.bin.zst", 22760, "d4f0706e226fd447899fa05bdc94a6ed3f71c67e3ebdb881f47ecd0c7d294e63"),
    ("gr/fecs_sig.bin.zst", 192, "9a47560b4a60c6c203fed3e4dbbf5db5da481400ee13b94c921ff9f703609b9f"),
    ("gr/gpccs_bl.bin.zst", 576, "af1d42219e8184c10ab89fcd93607b36b2240c9c56e239ec797946890c8064c2"),
    ("gr/gpccs_data.bin.zst", 1832, "6db54b7a0b75ac9fbb8feb64488c36c843eec47bf4dccd72b29b7f4c55bdee5e"),
    ("gr/gpccs_inst.bin.zst", 13307, "36ad0ee74de6b79a4101cc6c4d4aa7618c49a967571c044b37f51d0f536cd52c"),
    ("gr/gpccs_sig.bin.zst", 192, "3468062a8f2e02b47a00993e6190fbd2569747b4304fe9eb06f93fdacb626299"),
    ("gr/sw_bundle_init.bin.zst", 7680, "5f543872e72731f164e9e9f1fc19fc30e73a508629d2c6d0724fe6247c976c50"),
    ("gr/sw_ctx.bin.zst", 6216, "eec97c35ccf2c66125c490c12a33f73d8a44fd6826d083100c6ef7f11f0ed0e6"),
    ("gr/sw_method_init.bin.zst", 12288, "1123176ec93df9046b3fb5071141235424c101e405294f505494e00ba925a719"),
    ("gr/sw_nonctx.bin.zst", 2496, "29b22445ed536a852908ec6f1600fe757951de7dd7eff73c627f614639543172"),
    ("sec2/desc-1.bin.zst", 656, "0d0ce7988281fc9115d3c6320e7b904d530719ddeacdd85ea29f744ba7b039ee"),
    ("sec2/image-1.bin.zst", 109568, "90404a9c365eb9b2d3f692c255bc3b50af9313ccae73306df369ec712c4b511e"),
    ("sec2/sig-1.bin.zst", 192, "14c3524427b08a6dca1fc846f3830387ee835c3257792860783e5e4148833ebb"),
)


def verify_acr_set(root):
    root = Path(root)
    for rel, size, sha in ACR_SET:
        path = (root / rel).resolve(strict=True)
        require(str(path).startswith("/usr/lib/firmware/nvidia/"), f"unexpected firmware path: {path}")
        data = subprocess.check_output(["zstd", "-qdc", "--", str(path)])
        require(len(data) == size and hashlib.sha256(data).hexdigest() == sha,
                f"wrong GP104 linux-firmware asset: {rel}")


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
    parser.add_argument("--acr-set", action="store_true", help="check all 19 GP104 linux-firmware WPR/ACR/GR files under the given directory")
    args = parser.parse_args()
    if sum((args.lsfm, args.scrubber, args.acr_set)) > 1:
        parser.error("--lsfm, --scrubber, and --acr-set are mutually exclusive")
    if args.check_file and args.output:
        parser.error("--output requires --rm-object")
    if (args.scrubber or args.acr_set) and args.rm_object:
        parser.error("--scrubber/--acr-set only support --check-file")
    try:
        if args.check_file:
            if args.acr_set:
                verify_acr_set(args.check_file)
            elif args.scrubber:
                verify(read_scrubber(args.check_file), scrubber=True)
            else:
                verify(read_bounded(args.check_file, LS_SIZE if args.lsfm else SIZE), lsfm=args.lsfm)
        else:
            data = prepare(read_bounded(args.rm_object, MAX_OBJECT), lsfm=args.lsfm)
            if args.output:
                write_new(args.output, data, lsfm=args.lsfm)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    if args.acr_set:
        print("GP104_ACR_SET=VERIFIED_19_OF_19")
    elif args.scrubber:
        print("NVDEC_SCRUBBER_SHA256=" + SCRUBBER_SHA)
    else:
        print("NVDEC_LSFM_SHA256=" + LS_SHA if args.lsfm else "NVDEC_HOST_SHA256=" + PRODUCTION)
    print("NVDEC_FALCON_AUTH=NON_ATTEINTE")


if __name__ == "__main__":
    main()

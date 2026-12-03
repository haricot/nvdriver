#!/usr/bin/env python3
"""GP104 NVDEC PTOP diagnostic: bounded read-only observation, not ownership.

No Falcon MMIO, indexed ports, wake, reset, driver unbind or firmware load.
Direct BAR access is optional and is not a driver-owned register lease.
Run only if the GPU is already D0/active under the proprietary driver.
"""
import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import struct
import sys

from read_gpu_registers import read_driver, read_power_state, refusal

BODY_SHA = "40f301dae13746b40b4ec87dbac139ae4cfd6c68eb7bf78064b9564d0ae57160"
RM_SHA = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
COUNTS = dict(data=3072, properties=12, fifo=24, mc=72, config=2, lsfm=35)
BOOT, PMC, CFG = 0, 0x200, 0x2004
MASKS, TOP = 0x2390, 0x22700
BAR_END = TOP + 64 * 4
DEVICE_TYPE = 16
NVDEC_BASE = 0x84000


def require(ok, message):
    if not ok:
        raise ValueError(message)


def good(raw):
    require(0 <= raw <= 0xffffffff and raw != 0xffffffff
            and raw >> 20 != 0xbad, "invalid register response")
    return raw


def decode(snapshot):
    boot, cfg = good(snapshot["boot0"]), good(snapshot["cfg"])
    require((boot >> 20) & 0xfff == 0x134, "not GP104 BOOT0")
    count = cfg & 255
    masks, words = snapshot["masks"], snapshot["words"]
    require(0 < count <= 16 and len(masks) == count and len(words) == 64,
            "PTOP/PBDMA bounds")
    for raw in masks:
        good(raw)
    chain, candidates = {}, []
    for index, raw in enumerate(words):
        good(raw)
        kind = raw & 3
        if not kind:
            continue
        require(kind not in chain, "duplicate PTOP entry in chain")
        chain[kind] = (index, raw)
        if raw & 0x80000000:
            continue
        device = (chain[3][1] >> 2) & 0x1fffffff if 3 in chain else None
        if device == DEVICE_TYPE:
            require(set(chain) == {1, 2, 3}, "incomplete NVDEC chain")
            data, enum = chain[1][1], chain[2][1]
            instance = (data >> 26) & 15
            require(instance == 0, "unexpected NVDEC instance")
            require(data & 0x40000000 == 0 and data & 4, "invalid NVDEC DATA")
            require(enum & 0x3c == 0x3c, "missing NVDEC ENUM validity bits")
            base = data & 0x00fff000
            require(base == NVDEC_BASE, "PTOP NVDEC base mismatch")
            runlist = (enum >> 21) & 15
            lanes = [i for i, mask in enumerate(masks) if mask & (1 << runlist)]
            require(1 <= len(lanes) <= 2, "NVDEC PBDMA projection")
            bit = (enum >> 9) & 31
            candidates.append(dict(
                device_type=device, instance=instance, base=hex(base),
                data_index=chain[1][0], enum_index=chain[2][0],
                type_index=chain[3][0], mmu_fault_id=(data >> 3) & 31,
                runlist=runlist, pbdmas=lanes, reset_bit=bit,
                interrupt_bit=(enum >> 15) & 31, fifo_tag=(enum >> 26) & 15,
                enum_reset_mask=hex(1 << bit)))
        chain = {}
    require(not chain, "unterminated PTOP chain")
    require(len(candidates) == 1, "NVDEC absent or ambiguous")
    return candidates[0]


def capacity_fields(hwcfg, hwcfg1):
    """Pure reference interpretation only; never reads any Falcon register."""
    good(hwcfg)
    good(hwcfg1)
    imem = hwcfg & 511
    dmem = (hwcfg >> 9) & 511
    require(imem and dmem, "zero Falcon capacity")
    return dict(imem_pages=imem, dmem_pages=dmem, imem_bytes=imem * 256,
                dmem_bytes=dmem * 256, version=hwcfg1 & 15,
                security_mode=(hwcfg1 >> 4) & 3,
                imem_ports=(hwcfg1 >> 8) & 15, dmem_ports=(hwcfg1 >> 12) & 15,
                size_fits=imem >= 13 and dmem >= 1)


def check_body(path):
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024 and hashlib.sha256(raw).hexdigest() == BODY_SHA,
            "6c.1b receipt identity")
    body = json.loads(raw)
    require(body["source_sha256"] == RM_SHA and body["counts"] == COUNTS
            and {key: len(rows) for key, rows in body["vectors"].items()} == COUNTS
            and body["original_selected_bodies_executed"] is True
            and all(body[key] is False for key in ("physical_gpu_access", "firmware_executed",
                "hardware_ownership_proven", "firmware_admitted")), "6c.1b scope")


def state(device):
    return dict(driver=read_driver(device), power=read_power_state(device),
                runtime=(device / "power/runtime_status").read_text().strip(),
                vendor=(device / "vendor").read_text().strip(),
                device=(device / "device").read_text().strip(),
                subsystem_vendor=(device / "subsystem_vendor").read_text().strip(),
                subsystem_device=(device / "subsystem_device").read_text().strip())


def ready(info):
    require(info["driver"] == "nvidia" and info["power"] == "D0"
            and info["runtime"] == "active" and info["vendor"] == "0x10de",
            "GPU must already be active in D0 under NVIDIA; no forced wake")


def validate_pci(pci):
    require(re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", pci),
            "explicit PCI BDF required")


def capture(pci):
    validate_pci(pci)
    dev = (Path("/sys/bus/pci/devices") / pci).resolve(strict=True)
    before = state(dev)
    ready(before)
    resource = dev / "resource0"
    try:
        fd = os.open(resource, os.O_RDONLY | os.O_SYNC)
    except OSError as error:
        raise refusal(resource, error)
    try:
        require(os.fstat(fd).st_size >= BAR_END, "BAR0 bounds")
        try:
            bar = mmap.mmap(fd, BAR_END, mmap.MAP_SHARED, mmap.PROT_READ)
        except (OSError, ValueError) as error:
            raise refusal(resource, error)
        with bar:
            def read(offset):
                # Exact allowlist; no media-engine MMIO in this phase.
                require(offset in (BOOT, PMC, CFG)
                        or MASKS <= offset < MASKS + 64 and offset % 4 == 0
                        or TOP <= offset < BAR_END and offset % 4 == 0, "offset")
                return good(struct.unpack_from("<I", bar, offset)[0])

            def once():
                require(state(dev) == before, "device state changed")
                boot = read(BOOT)
                require((boot >> 20) & 0xfff == 0x134, "not GP104 BOOT0")
                cfg = read(CFG)
                count = cfg & 255
                require(0 < count <= 16, "PBDMA count")
                masks = [read(MASKS + 4*i) for i in range(count)]
                words = [read(TOP + 4*i) for i in range(64)]
                require(read(CFG) == cfg, "CFG changed")
                pmc = read(PMC)
                require(state(dev) == before, "device state changed")
                return dict(boot0=boot, cfg=cfg, masks=masks, words=words), pmc

            first, pmc1 = once()
            second, pmc2 = once()
            require(first == second, "PTOP snapshot changed")
            projection = decode(first)
    finally:
        os.close(fd)
    require(state(dev) == before, "device state changed after snapshot")
    mask = int(projection["enum_reset_mask"], 16)
    return dict(schema="nvdriver.gp104.nvdec.ptop-evidence.v1",
                pci=pci, kernel=os.uname().release, device_state=before,
                body_receipt_sha256=BODY_SHA, snapshot=first,
                repeated_snapshot_equal=True, nvdec=projection,
                pmc_enable_reads=[hex(pmc1), hex(pmc2)],
                enum_bit_set_in_pmc=[bool(v & mask) for v in (pmc1, pmc2)],
                physical_gpu_access=True, physical_topology_observed=True,
                physical_falcon_capacity_observed=False, falcon_mmio_reads=0,
                driver_owned_lease=False, hardware_ownership_proven=False,
                mc_index_qualified=False, lsfm_ownership_proven=False,
                firmware_executed=False, firmware_admitted=False,
                mmio_writes=0, scope="two matching diagnostic snapshots, not atomic")


def self_test():
    from copy import deepcopy
    for pci in ("0000:01:00.0", "abcd:ff:1f.7"):
        validate_pci(pci)
    for pci in ("01:00.0", "0000:01:00x0", "0000:01:00.8",
                "0000:01:00\\x0", "../01:00.0", "0000:01:00.0\n"):
        try:
            validate_pci(pci)
        except ValueError:
            continue
        raise AssertionError("invalid PCI BDF accepted")
    data = 0x80000000 | NVDEC_BASE | (31 << 3) | 5
    enum = 0x80000000 | (2 << 21) | (7 << 9) | 0x3e
    fixture = dict(boot0=0x134000a1, cfg=2, masks=[4, 4],
                   words=[data, enum, (16 << 2) | 3] + [0]*61)
    projected = decode(fixture)
    require(projected["mmu_fault_id"] == 31 and projected["pbdmas"] == [0, 1]
            and projected["enum_reset_mask"] == "0x80", "positive fixture")
    # Explicitly set Volta-only upper fault bits; Pascal must ignore them.
    extra = deepcopy(fixture)
    extra["words"][0] |= 3 << 8
    require(decode(extra)["mmu_fault_id"] == 31, "Pascal mask")
    mutations = (
        lambda f: f.update(boot0=0x136000a1),
        lambda f: f.update(cfg=17),
        lambda f: f["words"].__setitem__(0, 0xffffffff),
        lambda f: f["words"].__setitem__(0, data ^ 0x1000),
        lambda f: f["words"].__setitem__(0, data | 0x40000000),
        lambda f: f["words"].__setitem__(0, data & ~4),
        lambda f: f["words"].__setitem__(1, enum & ~4),
        lambda f: f["words"].__setitem__(2, 0),
        lambda f: f["words"].__setitem__(slice(3, 6), [data, enum, 67]),
        lambda f: f.update(masks=[0, 0]),
    )
    for mutate in mutations:
        bad = deepcopy(fixture)
        mutate(bad)
        try:
            decode(bad)
        except ValueError:
            continue
        raise AssertionError("invalid fixture accepted")
    require(capacity_fields(13 | (1 << 9), 0x1132)["size_fits"], "capacity fit")
    require(not capacity_fields(12 | (1 << 9), 0x1132)["size_fits"], "undersized")
    for raw in (0, 0xffffffff, 0xbadf1100):
        try:
            capacity_fields(raw, 0x1132)
        except ValueError:
            continue
        raise AssertionError("invalid capacity")
    print("NVDRIVER_NVI3_0B3C4B6C1C1_SELF_TEST=PASS "
          "topology_negative_cases=10 capacity_negative_cases=3 bdf_positive_cases=2 bdf_negative_cases=6 physical_gpu_access=false")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--capture-ptop", action="store_true")
    parser.add_argument("--pci")
    parser.add_argument("--body-receipt", type=Path)
    args = parser.parse_args()
    require(args.self_test != args.capture_ptop, "select exactly one mode")
    if args.self_test:
        self_test()
        return
    require(args.pci and args.body_receipt, "PCI and body receipt required")
    check_body(args.body_receipt)
    report = capture(args.pci)
    check_body(args.body_receipt)
    json.dump(report, sys.stdout, indent=2)
    print()
    print("NVDRIVER_NVI3_0B3C4B6C1C1_PTOP=OBSERVED "
          "falcon_capacity_observed=false firmware_admitted=false", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"NVDRIVER_NVI3_0B3C4B6C1C1=REFUSED reason={error}")

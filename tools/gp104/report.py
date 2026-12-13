"""Decode a single Max-Q Laboratory attempt. No device or sysfs access."""
from pathlib import Path
import re
import sys

BDF = "0000:01:00.0"
FIELDS = """DISPLAY_HANDOFF HOST_APERTURES PCI_DMA_DRAIN GPU_ENGINES_QUIESCED
WPR_VPR_CAPTURE VRAM_RESERVATION_START VRAM_RESERVATION_END VRAM_READBACK
ACR_SEC2_BOOT ACR_WPR_READBACK FECS_READY FECS_CONTEXT_BYTES GOLDEN_CONTEXT
RM_RUNTIME_ACTIVATION""".split()
PREFIX = re.compile(r"(?:^|\s)nvidia_rs " + re.escape(BDF) + r": (.*)$")
NOTE = re.compile(r"bringup note 4c47([0-9a-f]{4}) ([0-9a-f]{8})")
PROBE = ["gp104 handoff rc=0", "gp104 aperture BAR1 rc=0", "gp104 aperture BAR3 rc=0"]
PMU_FIELDS = ("reset", "allowed", "cpuctl", "dmactl", "idle")
SAMPLE = re.compile("gp104 pmu observe " + " ".join(
    field + "=([0-9a-f]{8})" for field in PMU_FIELDS))
CONFIG_FIELDS = ("boot0", "boot42", "hwcfg", "debug", "nvdec", "sec2", "capacity")
CONFIG = re.compile("gp104 wpr inputs " + " ".join(
    field + "=([0-9a-f]{8})" for field in CONFIG_FIELDS))
END = re.compile("gp104 pmu end " + " ".join(
    field + "=([0-9a-f]{8})" for field in PMU_FIELDS[2:]))
REFUSED = re.compile(r"gp104 pmu refused offset=([0-9a-f]{8}) rc=(-[1-9][0-9]*)")
WPR = list(range(0x110, 0x118))
VPR = list(range(0x120, 0x123))
INVENTORY = [0x100, 0x305, 0x308, 0x309, 0x30a, 0x30b, 0x30c, 0x102,
             *WPR, *VPR, 0x101, 0x100, 0x304]


def pmu_findings(first, config, end):
    """Two samples only. No global quiescence or start inferred here."""
    reset, allowed, cpu, dma, idle = first
    boot0, _, pmu, debug, nvdec, sec2, capacity = config
    if (any(v == 0xffffffff or v >> 20 == 0xbad for v in (*first, *config, *end))
            or reset & 1 or not allowed & 0x10 or boot0 >> 20 != 0x134):
        return None
    if (dma | end[1]) & 6:
        state = "SCRUB_BUSY"
    elif (idle | end[2]) & 0xffff:
        state = "PMU_BUSY"
    elif (cpu ^ end[0]) & 0x10:
        state = "HALT_CHANGED"
    elif not cpu & 0x10:
        state = "HALT_NOT_OBSERVED"
    else:
        state = "HALTED_IDLE_SAMPLES"
    pmu_size, sec2_size = (pmu >> 1) & 0x1ff00, (sec2 >> 1) & 0x1ff00
    data = dict(PMU_DECISION=state, PMU_DMEM_BYTES=pmu_size, SEC2_DMEM_BYTES=sec2_size,
                WPR_NVDEC_VARIANT=nvdec & 1, WPR_DEBUG_MODE=(debug >> 20) & 1)
    if pmu_size < 0x30 or sec2_size < 0x78:
        data.update(WPR_INPUTS="INVALID")
    else:
        match = (capacity == 0x208 and not debug & 0x100000 and
                 pmu_size == ((0x400e0100 >> 1) & 0x1ff00) and
                 sec2_size == ((0x20420100 >> 1) & 0x1ff00))
        data.update(WPR_INPUTS="MATCH_PROFILE" if match else "REPLAY_REQUIRED",
                    PMU_ARGS_OFFSET=pmu_size - 0x30, SEC2_ARGS_OFFSET=sec2_size - 0x78)
    return data


def verdict(directory, mode):
    def read(name):
        path = directory / name
        return path.read_text(errors="replace").strip() if path.is_file() else ""

    result = dict.fromkeys(FIELDS, "NON_ATTEINT")
    messages = [m[1] for line in read("kernel.log").splitlines() if (m := PREFIX.search(line))]
    events = [m for m in messages if m.startswith(("gp104 ", "bringup note 4c47"))]
    probe = [m for m in events if m.startswith("gp104 ")]
    notes = [(int(m[1], 16), int(m[2], 16)) for msg in events if (m := NOTE.fullmatch(msg))]
    ordered = events[:len(probe)] == probe and len(events) == len(probe) + len(notes)
    for msg in probe:
        if msg not in PROBE:
            result["PCI_REFUSAL"] = msg
    if probe:
        result["DISPLAY_HANDOFF"] = "FAIL"
    # Module identity and platform removal are independently checked by the
    # collector. Even a successful helper may have found nothing to detach.
    if (ordered and probe[:1] == PROBE[:1] and probe.count(PROBE[0]) == 1
            and read("detached") == BDF and read("identity") == "verified"):
        result["DISPLAY_HANDOFF"] = "PASS"
    display = result["DISPLAY_HANDOFF"] == "PASS"
    if len(probe) > 1:
        result["HOST_APERTURES"] = "FAIL"
    pmu = mode == "pmu-observe"
    claimed = (display and (probe[:3] if pmu else probe) == PROBE
               and read("claims") == "1 3")
    if claimed:
        result["HOST_APERTURES"] = "PASS"
    if mode == "handoff":
        return result, claimed and not notes
    if pmu:
        result.update(PMU_OBSERVATION="FAIL", PMU_RESET="NON_ATTEINT", PMU_START="NON_ATTEINT")
        if ordered and not notes and probe[:3] == PROBE and len(probe) == 4:
            if refusal := REFUSED.fullmatch(probe[3]):
                result.update(PMU_STOP_OFFSET=refusal[1], PMU_STOP_RC=refusal[2])
        if not claimed or notes or len(probe) != 6 or (directory / "first-open.errno").exists():
            return result, False
        parts = [(pattern.fullmatch(msg), fields, prefix) for msg, (pattern, fields, prefix)
                 in zip(probe[3:], [(SAMPLE, PMU_FIELDS, "PMU_RAW_"),
                                    (CONFIG, CONFIG_FIELDS, "WPR_RAW_"),
                                    (END, PMU_FIELDS[2:], "PMU_END_")])]
        if not all(m for m, _, _ in parts):
            return result, False
        findings = pmu_findings(*([int(v, 16) for v in m.groups()] for m, _, _ in parts))
        if findings is None:
            return result, False
        result.pop("PCI_REFUSAL", None)
        for m, fields, prefix in parts:
            result.update((prefix + field.upper(), word) for field, word in zip(fields, m.groups()))
        result.update(findings)
        result["PMU_OBSERVATION"] = "PASS"
        return result, True

    keys = [k for k, _ in notes]
    words = dict(notes)
    cap, primary = words.get(0x305), words.get(0x309)
    if cap is not None:
        result["VRAM_CAPACITY_RAW"] = f"{cap:08x}"
    if primary in (0, 1):
        result["PRIMARY_DISPLAY"] = primary
    if 0x308 in words and words[0x308]:
        result["HOST_APERTURES"] = f"FAIL errno={words[0x308] - 2**32}"
    if 0x30a in words:
        # Keep a proven drain visible on a later selector or restore error.
        prefix = INVENTORY[:5]
        unique = all(keys.count(k) == 1 for k in prefix[1:])
        if (claimed and unique and keys[:5] == prefix and notes[0][1] == 1
                and cap == 0x208 and primary in (0, 1) and not words[0x308]):
            rc = words[0x30a]
            result["PCI_DMA_DRAIN"] = "PASS" if not rc else f"FAIL errno={rc - 2**32}"
        else:
            result["PCI_DMA_DRAIN"] = "UNVERIFIED"
    if 0x102 in words or 0x103 in words and 0x30c in words:
        result["WPR_VPR_CAPTURE"] = "FAIL"
    if not claimed or keys != INVENTORY or read("first-open.errno") != "95":
        return result, False
    if (notes[0][1] != 1 or words[0x100] != 2 or words[0x304] != 2 or words[0x101]
            or words[0x308] or words[0x30a] or primary not in (0, 1)
            or cap != 0x208 or words[0x102] != cap):
        return result, False
    if any(words[k] == 0xffffffff or words[k] >> 20 == 0xbad for k in [0x30b, 0x30c, *WPR, *VPR]):
        return result, False
    if ([words[k] & 15 for k in WPR] != [2, 3, 0, 1, 4, 5, 0, 1]
            or [words[k] & 3 for k in VPR] != [0, 1, 2]):
        return result, False
    result["WPR_VPR_CAPTURE"] = "PASS"
    result["WPR_WORDS"] = " ".join(f"{words[k]:08x}" for k in WPR)
    result["VPR_WORDS"] = " ".join(f"{words[k]:08x}" for k in VPR)
    # No path in this diagnostic establishes engine idle, grants physical
    # memory, publishes tables, or starts a Falcon. Unexpected boot notes
    # fail the exact transcript check above.
    return result, mode == "inventory"


if __name__ == "__main__":
    report, ok = verdict(Path(sys.argv[1]), sys.argv[2])
    for key, value in report.items():
        print(f"{key}={value}")
    sys.exit(0 if ok else 1)

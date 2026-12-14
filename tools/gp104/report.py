"""Decode a single Max-Q Laboratory attempt. No device or sysfs access."""
import hashlib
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


def fifo_routes(table, masks):
    """Reconstruct host tags independently of the order of PTOP entries."""
    chain, routes, nvdec = {}, {}, 0
    for raw in table:
        kind = raw & 3
        if not kind:
            continue
        if kind in chain:
            raise ValueError("PTOP_DUPLICATE")
        chain[kind] = raw
        if raw >> 31:
            continue
        header, data = chain.get(2, 0), chain.get(1, 0)
        device = (chain.get(3, 0) >> 2) & 0x1fffffff
        runlist, tag = (header >> 21) & 15, (header >> 26) & 15
        lanes = [i for i, mask in enumerate(masks) if mask & (1 << runlist)]
        if header & 0x20:
            if header & 0x38 != 0x38 or tag in routes or not lanes:
                raise ValueError("PTOP_ROUTE")
            routes[tag] = (runlist, lanes)
        if device == 16:
            nvdec += 1
            if (header & 0x3c != 0x3c or data & 0x40000004 != 4 or
                    (data >> 26) & 15 or data & 0xfff000 != 0x84000 or not 1 <= len(lanes) <= 2):
                raise ValueError("PTOP_NVDEC")
        chain.clear()
    if chain or nvdec != 1 or not routes:
        raise ValueError("PTOP_INCOMPLETE")
    return dict(sorted(routes.items()))


def decode_fifo(notes, result):
    """Validate the entire bounded read set, including an independent end marker."""
    stream = iter(notes)

    def word(code):
        key, value = next(stream, (None, None))
        if key != code or value == 0xffffffff or value >> 20 == 0xbad:
            raise ValueError(f"FIFO_WORD_{code:03x}")
        return value

    def fmt(values):
        return " ".join(f"{value:08x}" for value in values)

    capacity, boot, cfg, pmc = (word(code) for code in (0x407, 0x409, 0x40a, 0x408))
    count = cfg & 255
    if capacity != 0x208 or boot >> 20 != 0x134 or not 1 <= count <= 16:
        raise ValueError("FIFO_PROFILE")
    masks = [word(0x410 + i) for i in range(count)]
    table = [word(0x440 + i) for i in range(64)]
    routes = fifo_routes(table, masks)
    result.update(VRAM_CAPACITY_RAW=f"{capacity:08x}", FIFO_BOOT0=f"{boot:08x}",
                  FIFO_CFG=f"{cfg:08x}", FIFO_PMC=f"{pmc:08x}",
                  FIFO_MASKS=fmt(masks), FIFO_PTOP=fmt(table),
                  FIFO_ROUTES=" ".join(f"T{tag}/R{run}/P{','.join(map(str, lanes))}"
                                       for tag, (run, lanes) in routes.items()))
    snapshots = []
    activity = 0
    for index, base in enumerate((0x490, 0x4d0), 1):
        control = [word(base), word(base + 1)]
        dma = {i: word(base + 0x10 + i) for i in range(count)}
        engines = {i: word(base + 0x20 + i) for i in routes}
        snapshots.append((control, dma, engines))
        result[f"FIFO_SCHED_PREEMPT_{index}"] = fmt(control)
        result[f"FIFO_PBDMA_{index}"] = fmt(dma.values())
        result[f"FIFO_ENGINE_{index}"] = fmt(engines.values())
        # 580.178.04 uses distinct status outputs for stop and idle wait.
        for name, rows, shift in (("PBDMA", dma, 15), ("ENGINE", engines, 31),
                                  ("ENGINE", engines, 15)):
            bits = sum(1 << i for i, v in rows.items() if v & (1 << shift))
            result[f"FIFO_{name}_BIT{shift}_{index}"] = f"{bits:04x}"
            activity |= bits
    if word(0x482) != capacity or next(stream, None) is not None:
        raise ValueError("FIFO_END")
    result["FIFO_CHANGED"] = "OUI" if snapshots[0] != snapshots[1] else "NON"
    result["FIFO_DECISION"] = ("ACTIVITE_OBSERVEE" if activity else
                               "ETAT_VARIABLE" if snapshots[0] != snapshots[1] else
                               "AUCUN_BIT_ACTIF_SUR_DEUX_LECTURES")
    result["FIFO_OBSERVATION"] = "PASS"


def dma_findings(notes, result):
    """Require the same private probe from PCI command to final DEVSTA."""
    keys, values = [key for key, _ in notes], dict(notes)
    if len(keys) != len(values) or notes[:1] != [(0x400, 1)]:
        return False
    for key, label in ((0x401, "BEFORE"), (0x403, "AFTER"), (0x404, "END")):
        if key not in values:
            continue
        command, status = values[key] & 65535, values[key] >> 16
        result[f"PCI_COMMAND_{label}"] = f"{command:04x}"
        result[f"PCI_DEVSTA_{label}"] = f"{status:04x}"
        if (command == 65535 or status == 65535 or not command & 2 or
                (key != 0x401 and (command & 4 or status & 0x20))):
            result["PCI_DMA_DRAIN"] = "FAIL"
            return False
    for key, label in ((0x402, "DRAIN"), (0x481, "FIFO"), (0x405, "DMA")):
        if key in values:
            rc = values[key]
            result[label + "_RC"] = rc - 2**32 if rc >> 31 else rc
    if keys[:3] != [0x400, 0x401, 0x402]:
        return False
    if values[0x402]:
        result["PCI_DMA_DRAIN"] = "FAIL"
        return False
    if keys[3:4] != [0x403] or keys[-3:] != [0x481, 0x404, 0x405]:
        return False
    if values[0x481] != values[0x405]:
        return False
    if values[0x481]:
        # A refusal does not erase the two independently checked PCI samples.
        if all(0x406 <= k <= 0x4ff for k in keys[4:-3]) and values[0x481] >> 31:
            result["PCI_DMA_DRAIN"] = "PASS"
            if 0x406 in values:
                result["FIFO_STOP_OFFSET"] = f"{values[0x406]:08x}"
        return False
    try:
        decode_fifo(notes[4:-3], result)
    except ValueError as error:
        result["FIFO_ERROR"] = str(error)
        return False
    result["PCI_DMA_DRAIN"] = "PASS"
    result["DMA_TRACE_SHA256"] = hashlib.sha256(
        "".join(f"{key:04x}{value:08x}" for key, value in notes).encode("ascii")).hexdigest()
    return True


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
    if mode == "dma-observe":
        result.update(PCI_DMA_DRAIN="UNVERIFIED", FIFO_OBSERVATION="FAIL",
                      RUNLIST_OWNERSHIP="NON_ETABLIE", DISPLAY_ENGINE_STOP="NON_ATTEINT",
                      VRAM_OWNERSHIP="NON_ETABLIE", FIRMWARE_AUTH="NON_ATTEINT",
                      PMU_RESET="NON_ATTEINT", PMU_START="NON_ATTEINT")
        if (not claimed or (directory / "first-open.errno").exists() or
                any(m.startswith("bringup note ") and not NOTE.fullmatch(m) for m in messages)):
            return result, False
        ok = dma_findings(notes, result)
        if not ok:
            result["DMA_PARTIAL"] = " ".join(f"{k:03x}={v:08x}" for k, v in notes[:180])
        return result, ok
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

"""Decode a single Max-Q Laboratory attempt. No device or sysfs access."""
import hashlib
import json
from pathlib import Path
import re
import struct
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


def channel_flags(raw):
    """580.178.04 _nv027717rm. No bit in this projection grants ownership."""
    state = raw >> 24 & 15
    return ((raw & 1) | (raw >> 27 & 2) | ((raw & 2) << 4)
            | (4 if state in (3, 8) else 0)
            | (8 if state in (2, 4, 10, 11, 12, 13, 14) else 0)
            | (16 if state == 1 else 64 if state == 5 else 0))


def surface_fields(data):
    """Armed core methods. Coordinates stay within a DMA object's address space.

    NVIDIA 580 _nv000297kms, _nv024568rm and _nv013148rm. Only decode a
    linear, single-sample, known 32-bit layout. A handle cannot translate
    this to VRAM. A core surface need not be the visible base plane.
    """
    offset, size, storage, params, handle, cursor, cur_offset, cur_handle = data[4:12]
    width, height = size & 65535, size >> 16
    pitch = storage & 0x1fff00
    origin = offset << 8
    layout = "INDETERMINE"
    if (handle and width and height and storage & (1 << 24) and not params & 3
            and params >> 8 & 255 in (0xcf, 0xd1, 0xd5) and pitch >= width * 4):
        layout = f"DMA={handle:08x} OFFSET={origin:#x} PAS={pitch} EMPREINTE={pitch*height}"
    cur = "BIT_ENABLE_NUL"
    if cursor & 0x80000000:
        side = 32 << (cursor >> 26 & 3)
        cur = f"DMA={cur_handle:08x} OFFSET={cur_offset << 8:#x} DIM={side}x{side}"
    return layout, cur


def scan_details(notes, dma):
    """Check both complete passes, including exact order, limits and PCI fences."""
    def check(ok, why):
        if not ok:
            raise ValueError(why)

    def word(code):
        key, value = next(stream, (None, None))
        check(key == base + code and 0 <= value < 0xffffffff and value >> 20 != 0xbad,
              f"SCAN_WORD_{base + code:03x}")
        return value

    def pci(code):
        value = word(code)
        check(value == dma[0x404] and value & 6 == 2 and not value & 0x200000,
              "SCAN_PCI_CHANGED")

    def fmt(words):
        return " ".join(f"{v:08x}" for v in words)

    stream = iter(notes)
    profile = [0x134000a1, 0x208, 4, 1, 1, 0x26, 0x58, dma[0x408]]
    check([dma[k] for k in (0x409, 0x407, 0x40a, 0x410, 0x411, 0x412, 0x413, 0x408)]
          == profile, "SCAN_PROFILE")
    routes = fifo_routes([dma[0x440+i] for i in range(64)], profile[3:7])
    check(set(routes) == set(range(9)) and {r for r, _ in routes.values()} == set(range(7)),
          "SCAN_ROUTES")
    check(dma[0x403] == dma[0x404] and dma[0x403] >> 16 & 15 & ~(dma[0x401] >> 16) == 0,
          "SCAN_PCI_ERROR")
    details = {}
    pending = changed = truncated = 0
    positions, configs, previous = {}, {}, {}
    samples = []
    for index, base in enumerate((0x500, 0x600), 1):
        pci(0xf0)
        check([word(i) for i in range(8)] == profile, "SCAN_IDENTITY")
        count, heads = word(8), word(9)
        check(1 <= count <= 4096 and heads & 15, "SCAN_LIMIT")
        if index == 1:
            identity = count, heads
        check((count, heads) == identity, "SCAN_CHANGED")
        lists = [word(0x10 + i) for i in range(7)]
        pending |= sum(1 << i for i, raw in enumerate(lists) if raw & (1 << 20))
        details[f"RUNLIST_RAW_{index}"] = fmt(lists)
        for h in range(4):
            if not heads & (1 << h):
                continue
            data = [word(0x20 + h*16 + j) for j in range(13)]
            positions.setdefault(h, []).extend([data[0] & 65535, data[12] & 65535])
            configs.setdefault(h, []).append(data[1:12])
            details[f"HEAD_{h}_RAW_{index}"] = fmt(data)
            layout, cursor = surface_fields(data)
            details[f"HEAD_{h}_CORE_RELATIVE_{index}"] = layout
            details[f"HEAD_{h}_CURSOR_{index}"] = cursor
        # Sparse samples from the first eight of each kind are interleaved by ID.
        entries, order, shown = {}, [], [0, 0]
        while True:
            key, value = next(stream, (None, None))
            if key == base + 0xa0:
                bound = value
                break
            which = int(key is not None and key >= base + 0x80)
            code = 0x60 + which * 0x20 + 3 * shown[which]
            check(key == base + code and shown[which] < 8 and 0 <= value < count
                  and (not order or value > order[-1]), "SCAN_CHANNEL_ID")
            inst, ctrl = word(code + 1), word(code + 2)
            check((inst or ctrl) and (inst >> 31) == 1 - which, "SCAN_INSTANCE")
            entries[value] = inst, ctrl
            order.append(value)
            shown[which] += 1
        other, flags, delta = (word(i) for i in (0xa1, 0xa2, 0xa3))
        check(0 <= bound <= count and bound + other <= count and
              shown == [min(8, bound), min(8, other)], "SCAN_TOTAL")
        missing = bound + other - len(entries)
        known_flags = sum(bool(channel_flags(ctrl)) for _, ctrl in entries.values())
        check(known_flags <= flags <= known_flags + missing, "SCAN_FLAGS")
        truncated += missing
        check(delta <= count and (index == 2 or not delta), "SCAN_DELTA")
        if index == 2:
            changed = delta
            common = previous.keys() & entries.keys()
            check(delta >= sum(previous[i] != entries[i] for i in common), "SCAN_COMMON")
            for name, value in (("BOUND", bound), ("OTHER", other), ("FLAGS", flags)):
                check(abs(value - details[f"CHANNEL_{name}_1"]) <= delta, "SCAN_COUNT_CHANGE")
            check(delta or entries == previous, "SCAN_UNCHANGED")
            if not truncated:
                check(delta == sum(previous.get(i) != entries.get(i)
                                   for i in previous.keys() | entries.keys()), "SCAN_PAIRS")
        previous = entries
        samples.append((count, heads, entries))
        details[f"CHANNEL_BOUND_{index}"] = bound
        details[f"CHANNEL_OTHER_{index}"] = other
        details[f"CHANNEL_FLAGS_{index}"] = flags
        # _nv027684rm encodes target + instance page. This is a lower
        # bound on evidence needed, not a length for a future reservation.
        details[f"CHANNEL_INSTANCES_{index}"] = " ".join(
            f"CH{i}/T{inst >> 28 & 3}/ADDR{(inst & 0xfffffff) << 12:#x}"
            for i, (inst, _) in entries.items() if inst >> 31) or "AUCUNE_OBSERVEE"
        # _nv027839rm, _nv027673rm and _nv027701rm call +390 with
        # different predicates. Their software channel objects are absent.
        for mask in (1, 8, 32, 0x28):
            ids = [str(i) for i, (_, ctrl) in entries.items() if channel_flags(ctrl) & mask]
            details[f"CCSR_MATCH_{mask:02x}_{index}"] = "INCOMPLET" if missing else ",".join(ids) or "-"
        check([word(i) for i in range(0xa4, 0xa9)] == [count, heads, profile[7], *profile[:2]],
              "SCAN_TAIL")
        pci(0xf1)
        check(word(0xff) == 0, "SCAN_RC")
    check(next(stream, None) is None, "SCAN_EXTRA")
    moving = sum(1 << h for h, pos in positions.items() if len(set(pos)) > 1)
    different = sum(1 << h for h, pair in configs.items() if pair[0] != pair[1])
    for h, pair in configs.items():
        size = pair[-1][4]
        details[f"HEAD_{h}_SIZE_FIELDS"] = f"{size & 65535}x{size >> 16}"
        details[f"HEAD_{h}_LINES"] = " ".join(map(str, positions[h]))
    details.update(SCAN_OBSERVATION="PASS", CHANNEL_COUNT=count, CHANNEL_CHANGED=changed,
                   CHANNEL_UNPRINTED=truncated, RUNLIST_PENDING_MASK=f"{pending:02x}",
                   HEAD_MASK=f"{heads & 15:x}", HEAD_CONFIG_CHANGED=f"{different:x}",
                   RASTER_MOVING_MASK=f"{moving:x}",
                   RASTER_DECISION="MOUVEMENT_OBSERVE" if moving else "ARRET_NON_PROUVE",
                   VRAM_REUSE="REFUSEE", VRAM_SURFACE_MAPPING="NON_ETABLI",
                   SCAN_RAW=" ".join(f"{k:03x}={v:08x}" for k, v in notes))
    details["SCAN_TRACE_SHA256"] = hashlib.sha256(details["SCAN_RAW"].encode("ascii")).hexdigest()
    return details, samples


def scan_findings(notes, result):
    result.update(SCAN_OBSERVATION="FAIL", VRAM_REUSE="REFUSEE")
    split = next((i for i, (k, _) in enumerate(notes) if k >= 0x500), len(notes))
    if not dma_findings(notes[:split], result):
        return False
    try:
        details, _ = scan_details(notes[split:], dict(notes[:split]))
    except ValueError as error:
        result["SCAN_ERROR"] = str(error)
        tail = notes[split:]
        if len(dict(tail)) == len(tail):
            for k, v in tail:
                if k in (0x5fe, 0x6fe):
                    result["SCAN_STOP_OFFSET"] = f"{v:08x}"
                if k in (0x5ff, 0x6ff) and v >> 31:
                    result["SCAN_STOP_PASS"] = (k >> 8) - 4
                    result["SCAN_STOP_RC"] = v - 2**32
        return False
    result.update(details)
    return True


def plane_description(data, overlay):
    """First picture only. Never return a physical address or a safe extent."""
    if overlay:
        ctrl, handle, origin, size, storage, params = data[12:18]
        second = ""
    else:
        ctrl, handle, handle2, origin, origin2, size, storage, params = data[4:12]
        second = f" DMA1={handle2:08x} OFFSET1={origin2 << 8:#x}"
    width, height = size & 65535, size >> 16
    fmt, pitch = (params >> 8) & 255, storage & 0x1fff00
    kind = "LINEAIRE" if storage & (1 << 24) else "BLOCS"
    span = "INCONNUE"
    if (handle and width and height and kind == "LINEAIRE" and pitch >= width * 4
            and (fmt == 0xcf if overlay else fmt in (0xcf, 0xd5) and not params & 3)):
        span = str(pitch * height)
    return (f"CTRL={ctrl:08x} ETAT={(ctrl >> 16) & 15} DMA={handle:08x} OFFSET={origin << 8:#x}{second} "
            f"DIM={width}x{height} FORMAT={fmt:02x} {kind} CHAMP_PAS={pitch} "
            f"EMPREINTE_RELATIVE={span}")


def boot_info(data):
    """x86 screen_info, separate from the current fbdev shadow."""
    if len(data) != 64:
        return "-"
    width, height, depth, addr = struct.unpack_from("<HHHI", data, 0x12)
    pitch, = struct.unpack_from("<H", data, 0x24)
    caps, high = struct.unpack_from("<II", data, 0x36)
    if caps & 2:
        addr |= high << 32
    return f"{data[15]:02x} {width} {height} {depth} {pitch} {addr:016x}"


def rom_flags(resources):
    # PCI_ROM_RESOURCE is resource 6. Only the cached flags, no ROM access.
    rows = resources.splitlines()
    if len(rows) > 6 and re.fullmatch(r"(?:\s*0x[0-9a-f]{1,16}\s+){2}0x[0-9a-f]{1,16}", rows[6]):
        return f"{int(rows[6].split()[2], 16):016x}"
    return "-"


def console_bytes(length):
    # Nonzero nv_get_screen_info size in the Linux path of _nv000790rm.
    # The result is a model input only. Reject the wraparound case.
    if not 0 < length <= (1 << 64) - 0x10000:
        raise ValueError("Taille de console non représentable")
    return (length + 0xffff) & ~0xffff


def console_platform(info, flags, command, aperture, geometry):
    result = dict(FB_BOOT_INFO=info, VGA_ROM_FLAGS=flags, VGA_PRIMARY_580="INDETERMINE",
                  FB_BOOT_TYPE="INDETERMINE", FB_BOOT_MATCH="INDETERMINE")
    if flags != "-":
        if not re.fullmatch("[0-9a-f]{16}", flags):
            raise ValueError("VGA_ROM_FLAGS")
        # nv_set_primary_vga_status (Linux) and _nv000774rm. This is
        # the primary+I/O predicate only, never proof of a VBIOS call.
        primary = bool(int(flags, 16) & 2)
        result["VGA_PRIMARY_580"] = "OUI" if primary else "NON"
    result["VGA_IO_580"] = "OUI" if command & 1 else "NON"
    _, start, end = map(int, aperture.split())
    result["FB_MODELE_580_OCTETS"] = console_bytes(end-start+1)
    if info != "-":
        if not re.fullmatch(r"[0-9a-f]{2} (?:[0-9]{1,5} ){4}[0-9a-f]{16}", info):
            raise ValueError("FB_BOOT_INFO")
        kind, width, height, depth, pitch, addr = info.split()
        result["FB_BOOT_TYPE"] = {"23": "VESA", "70": "EFI"}.get(kind, "AUTRE")
        if kind in ("23", "70") and "-" not in geometry:
            match = (int(addr, 16) == start and int(pitch)*int(height) == end-start+1
                     and geometry == f"{width},{height} {depth} {pitch}")
            result["FB_BOOT_MATCH"] = "OUI" if match else "NON"
    return result


def vga_pointer(raw, workspace):
    """580.178.04 VGA +b0/+c0 with all three outputs requested.

    The address is in the returned target's address space. A valid bit
    doesn't give us a length, a translation from BAR3 or an owner.
    """
    target = raw & 3
    if not target:
        return "RC=ffff"
    shift = 8 if workspace else 10
    address = (raw >> shift) << (shift + 8)
    return f"RC=0 CIBLE_RM={target-1} VALIDE={raw >> 3 & 1} ADRESSE={address:#x}"


def vga_snapshot(words):
    pending, control, screen, workspace = words
    event = next((i for i in range(3) if pending & 1 << i), 3)
    return (f"EVT={event} MASQUE={pending >> 8 & 3} CONTROLE={control:08x}",
            vga_pointer(screen, False), vga_pointer(workspace, True))


def output_routes(snapshots):
    """Compare head masks in both raw return values of the 0208 getters."""
    if len(snapshots) != 4 or any(len(row) != 16 for row in snapshots):
        raise ValueError("OUTPUT_COUNT")
    result = {}
    masks = []
    for i, row in enumerate(snapshots, 1):
        first, second = (tuple(word & 15 for word in row[start:14:2]) for start in (0, 1))
        masks.append((first, second))
        result[f"ROUTES_{i}"] = " ".join(f"{a:x}/{b:x}" for a, b in zip(first, second))
        result[f"ROUTES_CANAL_{i}"] = (f"CTRL={row[14]:08x} BIT_0={row[14] & 1} "
                                     f"BIT_31={row[14] >> 31} INTR={row[15]:08x}")
    stable = len(set(masks)) == 1
    result["ROUTES_MASQUES"] = "STABLES" if stable else "VARIABLES"
    result["ROUTES_MOTS"] = "STABLES" if len({tuple(s[:14]) for s in snapshots}) == 1 else "VARIABLES"
    result["ROUTES_VUES"] = "IDENTIQUES" if all(a == b for a, b in masks) else "DIVERGENTES"
    for window, words in zip(("660", "640"), masks[0]):
        mask = sum((word & 1) << index for index, word in enumerate(words))
        result[f"ROUTES_TETE_0_{window}"] = f"{mask:02x}" if stable else "INDETERMINE"
    if not stable:
        result["ROUTES_TETE_0"] = "MASQUES_VARIABLES"
    elif result["ROUTES_TETE_0_660"] != result["ROUTES_TETE_0_640"]:
        result["ROUTES_TETE_0"] = "VUES_DIVERGENTES"
    else:
        outputs = [str(i) for i, word in enumerate(masks[0][0]) if word & 1]
        result["ROUTES_TETE_0"] = ",".join(outputs) or "AUCUN_BIT"
    result["ROUTES_TRANSITION"] = "NON_TESTEE"
    return result


def crtc_fields(words):
    gate, global_word, *heads = words
    if len(heads) != 4:
        raise ValueError("VGA_CRTC_COUNT")
    return gate >> 7 & 1, global_word >> 8 & 3, tuple(h >> 8 & 0x7f for h in heads)


def crtc_path(samples):
    # This is a pre-acknowledgement observation. The actual field 0x50
    # would be read later, with an active driver and an IRQ service.
    if len(samples) != 4 or any(len(row) != 10 for row in samples):
        raise ValueError("VGA_CRTC_COUNT")
    if len(set(samples)) != 1:
        return "VARIABLE"
    pending, control, _, _, *fields = samples[0]
    if pending & 0x307 != 0x100 or control & 3 != 3:
        return "HORS_SCENARIO"
    return "RAPPEL" if crtc_fields(fields)[0] else "DIRECT"


def sor1_registers():
    """580.178.04 _nv024424rm, flag=1, GP104 0208 with all heads present.

    The SOR1 power predicate brackets this block. No register is selected
    by the recorded data. These are inputs to an offline replay only.
    """
    yield 0x61c804
    for head in range(4):
        present = [0x612004, *(reg + 0x800*head for reg in (0x616104, 0x616108, 0x61610c))]
        yield from present * 3
        armed, assembly = (base + 0x300*head for base in (0x660000, 0x640000))
        for window, offsets in (
            (armed, (0x450, 0x454, 0x458, 0x408, 0x40c, 0x414, 0x418, 0x41c, 0x420, 0x424,
                     0x428, 0x498, 0x4d4, 0x4d0, 0x4b8, 0x4c4, 0x4c8, 0x494, 0x470, 0x494,
                     0x4d0, 0x4d4, 0x440, 0x448, 0x404, 0x54c)),
            (assembly, (0x450, 0x454, 0x458, 0x408, 0x414, 0x418, 0x41c, 0x420, 0x424, 0x428,
                        0x4b8, 0x4c4, 0x404, 0x54c)),
            (armed, (0x528, 0x568)), (assembly, (0x528, 0x568)), (armed, (0x4a0, 0x520)),
        ):
            yield from (window + offset for offset in offsets)
        yield from present
    for i in range(4):
        for bank in (0x660200, 0x640200):
            yield bank + 32*i
            yield bank + 32*i + 16
    for i in range(3):
        for bank in (0x660300, 0x640300):
            yield from (bank + 32*i + offset for offset in (0, 4, 16))
        yield from [0x660300 + 32*i] * 2
    yield 0x61c804
    for head in range(4):
        yield from (reg+head*16 for reg in (0x619e04, 0x619e08, 0x619e08))
    yield 0x619f00
    yield 0x619f04
    yield from (0x619e0c+head*16 for head in range(4))
    yield 0x619480
    yield 0x61940c


EVO_IDS = (*range(9), *range(13, 21))
EVO_REGS = (0x61000c, 0x612018, 0x619498,
            *(0x610490+16*i for i in range(17)), *(0x611700+8*i for i in range(9)),
            0x619498, 0x612018, 0x61000c)


def evo_channel_details(result, frames):
    """Compare two complete frames. The HAL tests bit zero, not ownership."""
    result["EVO_CHANNEL_OWNERSHIP"] = "NON_ETABLIE"
    result["EVO_CAPTURE"] = "INCOMPLETE" if frames else "HORS_PROFIL"
    result["EVO_CLASSE_9870_SANS_OPTION"] = "INDETERMINEE"
    result["EVO_ECARTS_MODELE"] = "INDETERMINES"
    stable = len(frames) == 2 and result.get("SOR1_CAPTURE") == "STABLE"
    for index, (values, repeated, method) in frames.items():
        selector, count, vga = values[:3]
        controls, ports = values[3:20], values[20:29]
        # Compare Core, the four Base and four Overlay controls from
        # the plane samples and the method port sampled with the routes.
        coherent = (values[:3] == values[-3:][::-1] and controls[:9] == repeated
                    and ports[0] == method)
        stable = stable and coherent and values == frames[1][0]
        active = sum((v & 1) << ch for ch, v in zip(EVO_IDS, controls, strict=True))
        claimed = sum((v & 1) << ch for ch, v in enumerate(ports))
        busy = sum((v >> 31) << ch for ch, v in enumerate(ports))
        result[f"EVO_COHERENCE_{index}"] = "OUI" if coherent else "NON"
        result[f"EVO_SELECTEUR_{index}"] = (f"{selector:08x} ID={selector & 65535:04x} "
            f"B24={selector >> 24 & 1} B30={selector >> 30 & 1} B31={selector >> 31}")
        result[f"EVO_TETES_SI_LECTURE_{index}"] = str(count & 15)
        result[f"EVO_VGA_BIT15_{index}"] = str(vga >> 15 & 1)
        result[f"EVO_CONTROLES_{index}"] = " ".join(
            f"{ch}={v:08x}" for ch, v in zip(EVO_IDS, controls, strict=True))
        result[f"EVO_PORTS_{index}"] = " ".join(f"{v:08x}" for v in ports)
        result[f"EVO_MASQUES_{index}"] = (f"CANAUX_B0={active:06x} PORTS_B0={claimed:03x} "
                                         f"PORTS_B31={busy:03x}")
    if len(frames) == 2:
        result["EVO_CAPTURE"] = "STABLE" if stable else "VARIABLE"
    if stable:
        # _nv040153rm -> _nv024775rm. Conditional on a fresh context,
        # 0280 in the supported list and no force flag. No request issued.
        selected = selector & 0x0100ffff == 0x280
        result["EVO_CLASSE_9870_SANS_OPTION"] = (
            "DEJA_SELECTIONNEE" if selected else "REQUETE_NECESSAIRE")
        # Compare *only* the preconditions of the offline model. Matching
        # reads cannot establish software ownership or a post-ACK state.
        differences = (
            ("CLASSE", not selected),
            ("CLASSE_B30", selector & 0x40000000),
            ("TETES", count & 15 != 4),
            ("VGA_17", not vga & 0x8000),
            ("CORE_BASE_OVERLAY", controls[:9] != (0x48070088,)+(0x40000088,)*8),
            ("CANAL_ACTIF", active),
            ("PORT_B0", claimed),
            ("PORT_B31", busy),
        )
        result["EVO_ECARTS_MODELE"] = ",".join(name for name, diff in differences if diff) or "AUCUN_OBSERVE"


def sor1_selected(heads, caps, routes):
    return (heads == 0x30700f0f and caps == 0x02080000 and routes[2] == routes[3] == 0x901
            and routes[14] == 0)


def sor1_power_predicate(raw):
    # _nv024849rm tests the masked value *before* considering the busy bit.
    # This predicts one branch, not the software flag at output +0x378.
    if raw & 0x30003 == 1:
        return "SKIP"
    return "WAIT" if raw >> 31 else "REQUEST"


def surface_details(notes, scan, pci, aperture, geometry):
    """Ordered descriptors, correlated only with this lease and fbdev snapshot."""
    def check(ok, why):
        if not ok:
            raise ValueError(why)

    def word(code):
        k, v = next(stream, (None, None))
        check(k == base + code and 0 <= v < 0xffffffff and v >> 20 != 0xbad,
              f"SURFACE_WORD_{base + code:03x}")
        return v

    check(re.fullmatch(r"[13] [0-9]{1,20} [0-9]{1,20}", aperture), "FB_APERTURE")
    bar, lo, hi = map(int, aperture.split())
    check(0 < lo <= hi < 2**64, "FB_RANGE")
    check(re.fullmatch(r"(?:-|[0-9]{1,6},[0-9]{1,6}) (?:-|[0-9]{1,3}) (?:-|[0-9]{1,10})",
                       geometry), "FB_GEOMETRY")
    size, bpp, stride = geometry.split()
    fb = tuple(map(int, size.split(","))) if size != "-" else ()
    length = hi - lo + 1
    result = dict(FB_APERTURE=aperture, FB_GEOMETRY=geometry,
                  FB_HOST_RANGE=f"BAR{bar} {lo:#x}-{hi:#x} OCTETS={length}",
                  FB_FOOTPRINT="INDETERMINEE")
    if fb and all(fb) and "-" not in (bpp, stride) and int(bpp) and int(stride):
        same = int(stride)*fb[1] == length and int(stride)*8 >= fb[0]*int(bpp)
        result["FB_FOOTPRINT"] = "COMPATIBLE" if same else "DIFFERENTE"
    stream = iter(notes)
    profile = [scan[k] for k in (0x600, 0x601, 0x607, 0x608, 0x609)]
    check(pci & 6 == 2 and not pci & 0x200000, "SURFACE_PCI")
    masks = profile[-1] & 15
    snapshots = []
    legacy = []
    routes = []
    contexts = []
    evo = {}
    positions = {}
    for index, base in enumerate((0x700, 0x800), 1):
        check(word(0xf0) == pci, "SURFACE_PCI_BEFORE")
        check([word(i) for i in range(5)] == profile, "SURFACE_PROFILE")
        caps, cfg, addr, ctrl = (word(i) for i in range(5, 9))
        check(0x204 <= caps >> 16 <= 0x209, "SURFACE_VERSION")
        result[f"EVO_RAW_{index}"] = f"{caps:08x} {cfg:08x} {addr:08x} {ctrl:08x}"
        result[f"EVO_CORE_{index}"] = f"VERSION={caps >> 16:04x} ETAT={(ctrl >> 16) & 31}"
        state = [caps, cfg, addr, ctrl]
        channel = None
        planes = {}
        if caps >> 16 == 0x208:
            legacy.append(tuple(word(i) for i in range(9, 19)))
            routes.append(tuple(word(i) for i in range(0xb0, 0xc0)))
            if sor1_selected(profile[-1], caps, routes[-1]):
                block = [(reg, word(0x100 * (index+1) + i)) for i, reg in enumerate(sor1_registers())]
                check(len(block) == 310 and all(raw == profile[-1] for reg, raw in block
                                                 if reg == 0x612004), "SOR1_PROFILE")
                contexts.append(block)
                by_reg = dict(block)
                power = (block[0][1], block[289][1])
                result[f"SOR1_CONSOLE_{index}"] = " ".join(
                    f"{by_reg[0x619e04+h*16]&1}/{block[291+h*3][1]&255:02x}/{block[292+h*3][1]>>8&255:02x}"
                    for h in range(4))
                result[f"SOR1_POWER_{index}"] = " ".join(f"{p:08x}" for p in power)
                result[f"SOR1_BUSY_{index}"] = " ".join(str(p >> 31) for p in power)
                result[f"SOR1_PREPARE_IF_ENABLED_{index}"] = " ".join(
                    sor1_power_predicate(p) for p in power)
                result[f"SOR1_CONTEXT_{index}"] = " ".join(
                    f"{by_reg[reg]:08x}" for reg in (0x660220, 0x660230, 0x640220, 0x640230))
                result[f"SOR1_REPEATED_CHANGES_{index}"] = str(len(
                    {reg for reg, raw in block if raw != by_reg[reg]}))
                channel = tuple(word(0x100 * (index+1) + len(block) + i) for i in range(len(EVO_REGS)))
        for h in range(4):
            if not masks & (1 << h):
                continue
            data = [word(0x20 + 32*h + i) for i in range(19)]
            planes[h] = (data[4], data[12])
            state.extend(data[1:-1])
            if h not in positions:
                positions[h] = [scan[b + 16*h + j] & 65535 for b in (0x520, 0x620) for j in (0, 12)]
            positions[h].extend([data[0] & 65535, data[-1] & 65535])
            key = f"SURFACE_{h}"
            total, end, start = data[1:4]
            dims = []
            for shift in (0, 16):
                t, e, s = (v >> shift & 65535 for v in (total, end, start))
                if e < s < t <= 0x7fff:
                    dims.append(s - e)
            area = "INDETERMINEE"
            if len(dims) == 2:
                match = "INCONNUE" if not fb else "OUI" if tuple(dims) == fb else "NON"
                area = f"{dims[0]}x{dims[1]} DIM_FB_IDENTIQUES={match}"
            result[f"{key}_ZONE_{index}"] = area
            for overlay, plane in enumerate(("BASE", "OVERLAY")):
                result[f"{key}_{plane}_{index}"] = plane_description(data, overlay)
        snapshots.append(state)
        if channel is not None:
            repeated = (ctrl, *(planes[h][kind] for kind in (0, 1) for h in range(4)))
            evo[index] = (channel, repeated, routes[-1][14])
        if caps >> 16 == 0x208:
            routes.append(tuple(word(i) for i in range(0xc0, 0xd0)))
            legacy.append(tuple(word(i) for i in range(0x14, 0x1e)))
        check([word(i) for i in range(0xa0, 0xa8)] == [addr, cfg, caps, *reversed(profile)],
              "SURFACE_TAIL")
        check(word(0xf1) == pci and word(0xff) == 0, "SURFACE_END")
    check(next(stream, None) is None, "SURFACE_EXTRA")
    if legacy:
        check(len(legacy) == 4, "VGA_VERSION_VARIABLE")
        result.update(output_routes(routes))
        for i, sample in enumerate(legacy, 1):
            event, screen, workspace = vga_snapshot(sample[:4])
            gate, global_bits, heads = crtc_fields(sample[4:])
            result[f"VGA_CRTC_{i}"] = (f"BIT_7={gate} GLOBAL={global_bits} TETES="
                                       + ",".join(f"{h:02x}" for h in heads))
            result[f"VGA_ETAT_{i}"] = event
            result[f"VGA_BASE_{i}"] = screen
            result[f"VGA_TRAVAIL_{i}"] = workspace
        result["VGA_CONFIG"] = "STABLE" if len(set(legacy)) == 1 else "VARIABLE"
        result["VGA_HYPOTHESE_AVANT_ACQUITTEMENT"] = crtc_path(legacy)
        result["VGA_TRANSITION"] = "NON_TESTEE"
        result["VGA_VRAM_OWNERSHIP"] = "NON_ETABLIE"
        result["SOR1_SNAPSHOTS"] = str(len(contexts))
        result["SOR1_CAPTURE"] = "HORS_PROFIL" if not contexts else "INCOMPLETE"
        if len(contexts) == 2:
            result["SOR1_CAPTURE"] = ("STABLE" if contexts[0] == contexts[1]
                and all(result[f"SOR1_REPEATED_CHANGES_{i}"] == "0" for i in (1, 2))
                and all(pair[2] == pair[3] == 0x901 and pair[14] == 0 for pair in routes)
                and len(set(legacy)) == 1
                and all(dict(c)[r] == 0x901 for c in contexts for r in (0x660220, 0x640220))
                and all((dict(c)[0x619f00], dict(c)[0x619f04]) == legacy[0][2:4] for c in contexts)
                else "VARIABLE")
        result["SOR1_RESTORE"] = "NON_TESTEE"
    else:
        result["VGA_CONFIG"] = "HORS_PROFIL"
    evo_channel_details(result, evo)
    moving = sum(1 << h for h, lines in positions.items() if len(set(lines)) > 1)
    for h, lines in positions.items():
        result[f"SURFACE_{h}_LINES"] = " ".join(map(str, lines))
    result.update(SURFACE_OBSERVATION="PASS", SURFACE_MOVING_MASK=f"{moving:x}",
                  SURFACE_CONFIG="STABLE" if snapshots[0] == snapshots[1] else "VARIABLE",
                  DISPLAY_STOP_DECISION="BALAYAGE_ACTIF" if moving else "ARRET_NON_PROUVE",
                  SURFACE_RAW=" ".join(f"{k:03x}={v:08x}" for k, v in notes))
    payload = "\n".join((aperture, geometry, result["SURFACE_RAW"]))
    result["SURFACE_TRACE_SHA256"] = hashlib.sha256(payload.encode("ascii")).hexdigest()
    return result


def surface_findings(notes, result, read):
    split = next((i for i, (k, _) in enumerate(notes) if k >= 0x700), len(notes))
    if not scan_findings(notes[:split], result):
        return False
    earlier = dict(notes[:split])
    tail = notes[split:]
    try:
        result.update(surface_details(tail, earlier, earlier[0x404], read("fb.aperture"),
                                      " ".join(read("fb.geometry").splitlines())))
    except ValueError as error:
        result["SURFACE_ERROR"] = str(error)
        for k, v in tail:
            if k in (0x705, 0x805):
                result[f"SURFACE_CAPS_{(k >> 8) - 6}"] = f"{v:08x}"
            if k in (0x7fe, 0x8fe):
                result["SURFACE_STOP_OFFSET"] = f"{v:08x}"
            if k in (0x7ff, 0x8ff) and v >> 31:
                result["SURFACE_STOP_PASS"] = (k >> 8) - 6
                result["SURFACE_STOP_RC"] = v - 2**32
        return False
    return True


def retained_findings(notes, result, read):
    # Preserve the last completed stage even if fbcon registration fails.
    expected = [(0xc00, 0x803), (0xc01, 8294400), (0xc02, 98304),
                (0xc03, 8294400), (0xc04, 0x803), (0xcff, 0)]
    cut = next((i for i, (k, _) in enumerate(notes) if k >= 0xc00), len(notes))
    tail = notes[cut:]
    if tail and tail[-1][0] == 0xcff:
        rc = tail[-1][1]
        result["MIRE_RC"] = rc - 2**32 if rc >> 31 else rc
    if not dma_findings(notes[:cut], result):
        return False
    for pair, wanted, label in zip(tail, expected, ("SCANOUT_BEFORE", "IMAGE_SAVED",
                                                   "MIRE_READBACK", "IMAGE_RESTORED",
                                                   "SCANOUT_AFTER")):
        if pair != wanted:
            return False
        result[label] = "PASS"
    if (tail != expected or read("console") != "nvrs-gp104" or
            result["FIFO_DECISION"] != "AUCUN_BIT_ACTIF_SUR_DEUX_LECTURES"):
        return False
    result["CONSOLE_FB"] = "nvrs-gp104"
    return True


def window_pmc_mask(table):
    # Independent projection of (device type, instance, reset bit) by FIFO tag.
    # fifo_routes already validated the chains and the host tags.
    expected = [(0, 0, 12), (16, 0, 15), (14, 0, 18), (13, 0, 14),
                (14, 1, 19), (19, 2, 21), (19, 3, 22), (19, 0, 6), (19, 1, 7)]
    mask, chain = 0, {}
    for raw in table:
        if not raw & 3:
            continue
        chain[raw & 3] = raw
        if raw >> 31:
            continue
        header = chain.get(2, 0)
        if header & 0x20:
            if set(chain) != {1, 2, 3} or chain[1] & 0x40000004 != 4:
                return None
            tag, bit = header >> 26 & 15, header >> 9 & 31
            if tag >= len(expected) or expected[tag] != (
                    chain[3] >> 2 & 0x1fffffff, chain[1] >> 26 & 15, bit):
                return None
            mask |= 1 << bit
        chain.clear()
    return mask if mask.bit_count() == len(expected) else None


def window_cursor(values, base, start, required, size):
    """Validate the passive echoes up to and including the original index."""
    keys = [k for k in range(base, base + size) if k in values]
    period = len(keys)
    if keys != list(range(base, base + period)):
        return None
    if period == 1:
        return keys if values[base] == start else None
    if period < required or start >= period:
        return None
    if any(values[k] != (start + i) % period for i, k in enumerate(keys, 1)):
        return None
    return keys


def nvdec_window(values):
    """Reconstruct conditional reads independently from the first raw sample."""
    try:
        if values[0xf0] != 1 or values[0xd0] != values[0xd3]:
            return None
        display = not values[0xd4] & 1
        size = values[0xd7] & 0xffff
        active = bool(values[0x2a] & 0x10)
        if active and (values[0x28] >> 4) << 12 > ((values[0x29] >> 4) << 12 | 0xfffff):
            return None
        before = [0, 1, 2, 3, 4] + ([5, 6] if display else []) + ([7, 8] if size else [7])
        after = [9] if active else []
        if any(values[0xd0+i] != values[0xe0+i] for i in before + after):
            return None
        order = [0xf0]
        for sample, ports in ((0xd0, 0x20), (0xe0, 0x30)):
            order.extend(sample + i for i in before)
            order.extend(range(ports, ports + 13))
            order.extend(sample + i for i in after)
        # _nv016737rm only ever sets +384. A clear condition leaves it unchanged.
        set_384 = display and bool(values[0xd5] & 64 or not values[0xd6] & 16)
        ls = values[0xd1] & 1
        acr = bool(values[0xd2] & 0xf00000)
        diagnostic = active and not values[0xd9] & 1
        flags = (ls | acr << 1 | display << 2 | set_384 << 3 |
                 bool(size) << 4 | active << 5 | diagnostic << 6)
        if values[0xf1] != flags:
            return None
        region = "BASE_NON_LUE"
        if size:
            start = (values[0xd8] & 0xfffff) << 20
            region = f"[0x{start:x},0x{start + (size << 20):x})"
        fields = dict(NVDEC_RELEVES="2/2", NVDEC_PMC_BIT15=0,
                      NVDEC_JTAG_BIT3=values[0xd0] >> 3 & 1,
                      NVDEC_LS_FUSE_BIT0=ls, NVDEC_ACR_383=int(acr),
                      NVDEC_AFFICHAGE_PRESENT=int(display),
                      NVDEC_ACR_384="MISE_A_UN" if set_384 else "INCHANGE",
                      NVDEC_TAILLE_MIO=size, NVDEC_PLAGE_CA8=region,
                      NVDEC_VPR_ACTIF=int(active), NVDEC_DIAGNOSTIC_4C0=int(diagnostic),
                      NVDEC_FUSE_VPR_BIT0=values[0xd9] & 1 if active else "NON_LU",
                      WPR_NVDEC_VARIANT=values[9] & 1, WPR_DEBUG_MODE=values[8] >> 20 & 1)
        return order, fields
    except KeyError:
        return None


def nvdec_capacity(values, baseline):
    """Validate all four configuration reads and both post-disable readbacks."""
    order = [*range(0x65, 0x70), 0x74, 0x75]
    if any(key not in values for key in order):
        return None
    off, on = 0x40002121, 0x4000a121
    if ([values[i] for i in (0x65, 0x66, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x74)] !=
            [off, on, on, off, off, 0, 0, 4096] or baseline[11] & 6 or values[0xf1] != 0x35):
        return None
    cfg1, cfg = values[0x67], values[0x69]
    imem, dmem = cfg & 511, (cfg >> 9) & 511
    if (cfg1 != values[0x68] or cfg != values[0x6a] or imem < 13 or dmem < 1 or
            values[0x75] != imem | (dmem << 16)):
        return None
    return order, dict(NVDEC_PMC_RETOUR="CONFIRME", NVDEC_CAPACITE="VERIFIEE",
                       NVDEC_EXCLUSIVITE_HOTE="FENETRE_PRIVEE", NVDEC_PMC_ACTIF=f"{on:08x}",
                       NVDEC_HWCFG=f"{cfg:08x}", NVDEC_HWCFG1=f"{cfg1:08x}",
                       NVDEC_IMEM_OCTETS=imem * 256, NVDEC_DMEM_OCTETS=dmem * 256)


def _signed_i32(value):
    return value - 2**32 if value >> 31 else value


def _pri_bad(value):
    return value is None or value == 0xffffffff or value >> 20 == 0xbad


def scrub_trial_findings(notes, result, read):
    """Decode bounded signed NVDEC scrubber trial notes (0x0e00..=0x0e0c or 0x0e00..=0x0e10).

    Accepts both 13-note captures (such as run-wkP1EL3K) and 17-note captures
    carrying FwSec +ca8 scratch words before/after the scrub.
    Never promotes Falcon HALT or mailbox0=0 to cryptographic authentication.
    """
    cut = next((i for i, (k, _) in enumerate(notes) if k >= 0xd00), len(notes))
    tail = notes[cut:]
    d_values = {k - 0xd00: v for k, v in tail if 0xd00 <= k < 0xe00}
    e_values = {k - 0xe00: v for k, v in tail if 0xe00 <= k <= 0xe10}

    result["NVDEC_FALCON_AUTH"] = "NON_DEMONTREE_PAR_HALT"
    result["FIRMWARE_AUTH"] = "NON_ATTEINT"
    result["NVDEC_QUARANTAINE"] = "INCONNUE"
    result["NVDEC_SCRUB_HALT"] = "NON_ATTEINT"
    result["NVDEC_TRANSITION_VPR"] = "INCONNUE"
    result["NVDEC_PMC_RETOUR"] = "NON_CONFIRME"

    # Propagate pre-scrub capability and WPR/VPR capture facts when present and consistent.
    if all(k in d_values for k in (0x67, 0x68, 0x69, 0x6a, 0x75)):
        cfg1, cfg = d_values[0x67], d_values[0x69]
        imem, dmem = cfg & 511, (cfg >> 9) & 511
        if (cfg1 == d_values[0x68] and cfg == d_values[0x6a]
                and imem >= 13 and dmem >= 1
                and d_values[0x75] == (imem | (dmem << 16))):
            result.update(
                NVDEC_CAPACITE="VERIFIEE",
                NVDEC_HWCFG=f"{cfg:08x}",
                NVDEC_HWCFG1=f"{cfg1:08x}",
                NVDEC_IMEM_OCTETS=imem * 256,
                NVDEC_DMEM_OCTETS=dmem * 256,
            )
    if (all(k in d_values for k in (*range(0x20, 0x2b), *range(0x30, 0x3b)))
            and [d_values[k] for k in range(0x20, 0x2b)] == [d_values[k] for k in range(0x30, 0x3b)]
            and all(not _pri_bad(d_values[k]) for k in range(0x20, 0x2b))):
        result["WPR_VPR_CAPTURE"] = "PASS"

    if 0x01 in e_values:
        result["NVDEC_SCRUB_RC"] = _signed_i32(e_values[0x01])
    if 0x02 in e_values:
        result["NVDEC_SCRUB_ERR_KIND"] = e_values[0x02]
    if 0x03 in e_values:
        result["NVDEC_SCRUB_MAILBOX0"] = f"{e_values[0x03]:08x}"
    if 0x04 in e_values:
        result["NVDEC_SCRUB_MAILBOX1"] = f"{e_values[0x04]:08x}"
    if 0x05 in e_values:
        result["NVDEC_SCRUB_CPUCTL"] = f"{e_values[0x05]:08x}"
    if 0x06 in e_values:
        result["NVDEC_SCRUB_IRQSTAT"] = f"{e_values[0x06]:08x}"
    if 0x07 in e_values:
        result["NVDEC_SCRUB_SCTL"] = f"{e_values[0x07]:08x}"
    if 0x08 in e_values:
        result["NVDEC_VPR_APRES_SCRUB"] = f"{e_values[0x08]:08x}"
    if 0x09 in e_values and 0x0a in e_values:
        result["NVDEC_WPR2_APRES_SCRUB"] = f"{e_values[0x09]:08x} {e_values[0x0a]:08x}"
    if 0x0b in e_values:
        result["NVDEC_PMC_APRES_SCRUB"] = f"{e_values[0x0b]:08x}"
    if all(k in e_values for k in (0x0d, 0x0e, 0x0f, 0x10)):
        before = (e_values[0x0d], e_values[0x0e])
        after = (e_values[0x0f], e_values[0x10])
        result["NVDEC_FWSEC_CA8_AVANT"] = f"{before[0]:08x} {before[1]:08x}"
        result["NVDEC_FWSEC_CA8_APRES"] = f"{after[0]:08x} {after[1]:08x}"
        if any(_pri_bad(w) for w in (*before, *after)):
            result["NVDEC_FWSEC_CA8_ETAT"] = "INCONNU"
        elif after == before:
            result["NVDEC_FWSEC_CA8_ETAT"] = "INCHANGE"
        elif after == (0, 0):
            result["NVDEC_FWSEC_CA8_ETAT"] = "EFFACE"
        else:
            result["NVDEC_FWSEC_CA8_ETAT"] = "MODIFIE"

    quarantine = e_values.get(0x0c)
    if quarantine is not None:
        result["NVDEC_QUARANTAINE"] = "ACTIVE" if quarantine else "AUCUNE"

    cpuctl = e_values.get(0x05)
    err_kind = e_values.get(0x02)
    if cpuctl is not None and not _pri_bad(cpuctl) and (cpuctl & 0x10) and err_kind in (0, 4, 5):
        result["NVDEC_SCRUB_HALT"] = "CONFIRME"

    vpr_after = e_values.get(0x08)
    wpr2_lo = e_values.get(0x09)
    wpr2_hi = e_values.get(0x0a)
    if not _pri_bad(vpr_after) and not _pri_bad(wpr2_lo) and not _pri_bad(wpr2_hi):
        vpr_locked = bool(vpr_after & 0x10)
        wpr2_active = (wpr2_hi >> 4) >= (wpr2_lo >> 4)
        result["NVDEC_TRANSITION_VPR"] = (
            "TOUJOURS_VERROUILLEE" if (vpr_locked or wpr2_active) else "RELACHEE"
        )

    pmc_after = e_values.get(0x0b)
    if pmc_after == 0x40002121 and quarantine == 0:
        result["NVDEC_PMC_RETOUR"] = "CONFIRME"

    if quarantine:
        result["ETAT_FINAL"] = "QUARANTAINE_LISTES_SUSPENDUES"
    elif d_values.get(0x5b) == 1 and d_values.get(0x60) == 1:
        result["ETAT_FINAL"] = "PROGRAMMATION_RETABLIE"

    if not dma_findings(notes[:cut], result):
        return False
    if read("console") != "nvrs-gp104":
        return False
    result["CONSOLE_FB"] = "nvrs-gp104"

    e_keys = [k - 0xe00 for k, _ in tail if 0xe00 <= k <= 0xe10]
    if e_keys not in (list(range(13)), list(range(17))):
        return False
    # One uninterrupted scrub record, before any subsequent VRAM/ACR trial.
    first = next(i for i, (k, _) in enumerate(tail) if k >= 0xe00)
    if [k - 0xe00 for k, _ in tail[first:first + len(e_keys)]] != e_keys:
        return False
    if any(_pri_bad(e_values[k]) for k in (0x05, 0x08, 0x09, 0x0a, 0x0b)):
        return False

    vpr_locked = bool(e_values[0x08] & 0x10)
    wpr2_active = (e_values[0x0a] >> 4) >= (e_values[0x09] >> 4)
    scrub_complete = (
        e_values[0x00] == 1
        and e_values[0x01] == 0
        and e_values[0x02] == 0
        and e_values[0x03] == 0
        and bool(e_values[0x05] & 0x10)
        and not vpr_locked
        and not wpr2_active
        and e_values[0x0b] == 0x40002121
        and e_values[0x0c] == 0
    )
    # The scrub finishes before ACR. A later quarantine can prevent
    # restoration and the second sample without undoing that observation.
    if scrub_complete:
        result["NVDEC_START"] = "ATTEINT_SCRUBBER_HALT"
    restore_keys = [0x58, 0x59, 0x5a, 0x5b, 0x7e, 0x60, 0xff]
    restored = [k - 0xd00 for k, _ in tail if k - 0xd00 in restore_keys]
    ok = (
        scrub_complete
        and restored == restore_keys
        and 0x76 not in d_values
        and d_values.get(0x58) == 0
        and d_values.get(0x59) == 0
        and d_values.get(0x5a) == 0
        and d_values.get(0x5b) == 1
        and d_values.get(0x60) == 1
        and d_values.get(0xff) == 0
        and d_values.get(0x7e) == 1
        and read("lsfm") == "host-retained"
    )
    if ok:
        result.update(
            NVDEC_RELEVES="2/2",
            NVDEC_BAR0="RESERVATION_EXCLUSIVE",
            NVDEC_CONFIG_PCI="VERROUILLEE_PENDANT_FENETRE",
            NVDEC_CONSOLE="SANS_FERMETURE",
            NVDEC_LSFM_ETAT="host-retained",
            LISTES_RESTITUEES="7/7",
            ETAT_FINAL="PROGRAMMATION_RETABLIE",
        )
    elif not quarantine and d_values.get(0x59) == 0 and d_values.get(0x5a) == 0 and d_values.get(0x5b, 0) == 0:
        # Cleanly restored runlists despite a non-passing scrub result.
        if 0x76 not in d_values:
            result["ETAT_FINAL"] = "PROGRAMMATION_RETABLIE"
            if (all(k in d_values for k in range(0x50, 0x57))
                    and d_values.get(0x56) == 0
                    and d_values.get(0x57) == 0):
                result["LISTES_RESTITUEES"] = "7/7"
    return ok


def vram_check_findings(notes, result, read):
    """Decode bounded scrub + safe-page PRAMIN VRAM roundtrip notes (0x0e20..=0x0e27).

    Never grants VRAM ownership, VRAM reuse, or cryptographic authentication.
    """
    scrub_ok = scrub_trial_findings(notes, result, read)
    cut = next((i for i, (k, _) in enumerate(notes) if k >= 0xd00), len(notes))
    tail = notes[cut:]
    v_values = {k - 0xe20: v for k, v in tail if 0xe20 <= k <= 0xe27}
    result["VRAM_OWNERSHIP"] = "NON_ETABLIE"
    result["VRAM_REUSE"] = "REFUSEE"
    result["NVDEC_FALCON_AUTH"] = "NON_DEMONTREE_PAR_HALT"
    result["FIRMWARE_AUTH"] = "NON_ATTEINT"
    result["VRAM_READBACK"] = "NON_ATTEINT"
    result["VRAM_RESTAURATION"] = "INCONNUE"
    result["VRAM_WINDOW_RETOUR"] = "INCONNU"

    if 0x01 in v_values and 0x02 in v_values and (v_values[0x01] or v_values[0x02]):
        phys = v_values[0x01] | (v_values[0x02] << 32)
        result["VRAM_RESERVATION_START"] = f"{phys:#x}"
        result["VRAM_RESERVATION_END"] = f"{phys + 0x10000:#x}"
    if 0x03 in v_values:
        result["VRAM_CHECK_RC"] = _signed_i32(v_values[0x03])
    if 0x04 in v_values:
        result["VRAM_MATCHED_DWORDS"] = v_values[0x04]
    if 0x05 in v_values:
        result["VRAM_RESTORED_DWORDS"] = v_values[0x05]
    if 0x06 in v_values:
        result["VRAM_WINDOW_RETOUR"] = "CONFIRME" if v_values[0x06] else "NON_CONFIRME"
    if 0x05 in v_values and 0x06 in v_values:
        result["VRAM_RESTAURATION"] = (
            "CONFIRMEE" if v_values[0x05] == 16 and v_values[0x06] == 1 else "NON_CONFIRMEE"
        )
    vram_q = v_values.get(0x07)
    if vram_q:
        result["NVDEC_QUARANTAINE"] = "ACTIVE"
        result["ETAT_FINAL"] = "QUARANTAINE_LISTES_SUSPENDUES"
    if v_values.get(0x03) == 0 and v_values.get(0x04) == 16 and v_values.get(0x05) == 16 and v_values.get(0x06) == 1:
        result["VRAM_READBACK"] = "PASS"
    elif 0x03 in v_values:
        result["VRAM_READBACK"] = "FAIL"
    v_keys = [k - 0xe20 for k, _ in tail if 0xe20 <= k <= 0xe27]
    return (
        scrub_ok
        and v_keys == list(range(8))
        and v_values[0x00] == 1
        and v_values[0x03] == 0
        and v_values[0x04] == 16
        and v_values[0x05] == 16
        and v_values[0x06] == 1
        and v_values[0x07] == 0
    )


def acr_check_findings(notes, result, read):
    """Decode bounded scrub + 3-client linux-firmware ACR notes (0x0e30..=0x0e43 or ..=0x0e47).

    Explicitly distinguishes:
    - Phase 3D (24 notes, proto=1): linux-firmware / Nouveau v6.18 `gp102_acr_unload_fwif`
      executing `acr/ucode_unload.bin` on PMU (`0x10a000`), expecting `MAILBOX0 == 0x1d`.
    - Historical 20-note records (e.g. `run-zN2m45il`): legacy SEC2 unload attempt.
    - Stock NVIDIA 580 mode 6 (proto=2): PMU launch checked via SEC2 `MAILBOX0 (0x87040) == 0`.

    Never grants VRAM ownership, runlist ownership, FECS readiness, or runtime activation.
    """
    scrub_ok = scrub_trial_findings(notes, result, read)
    cut = next((i for i, (k, _) in enumerate(notes) if k >= 0xd00), len(notes))
    tail = notes[cut:]
    a_keys = [k - 0xe30 for k, _ in tail if 0xe30 <= k <= 0xe47]
    a_values = {k - 0xe30: v for k, v in tail if 0xe30 <= k <= 0xe47}
    is_v2_pmu = a_keys == list(range(0x18))
    complete = a_keys == list(range(0x14)) or is_v2_pmu
    if complete:
        start = next(i for i, (k, _) in enumerate(tail) if k == 0xe30)
        count = 0x18 if is_v2_pmu else 0x14
        complete = (start > 0 and tail[start - 1][0] in (0xe0c, 0xe10)
                    and [k for k, _ in tail[start:start + count]] == list(range(0xe30, 0xe30 + count)))
    result["VRAM_OWNERSHIP"] = "NON_ETABLIE"
    result["VRAM_REUSE"] = "REFUSEE"
    result["RUNLIST_OWNERSHIP"] = "NON_ETABLIE"
    result["NVDEC_FALCON_AUTH"] = "NON_DEMONTREE_PAR_HALT"
    result["FIRMWARE_AUTH"] = "NON_ATTEINT"
    result["FECS_READY"] = "NON_ATTEINT"
    result["GOLDEN_CONTEXT"] = "NON_ATTEINT"
    result["PMU_RESET"] = "NON_ATTEINT"
    result["PMU_START"] = "NON_ATTEINT"
    result["RM_RUNTIME_ACTIVATION"] = "NON_ATTEINT"
    result["ACR_SEC2_BOOT"] = "NON_ATTEINT"
    result["ACR_WPR_READBACK"] = "NON_ATTEINT"
    result["ACR_UNLOAD"] = "NON_ATTEINT"
    result["ACR_WPR1_ETAT_APRES_UNLOAD"] = "INCONNU"
    result["ACR_SEC2_PMC_RETOUR"] = "INCONNU"
    result["ACR_WINDOW_RETOUR"] = "INCONNU"

    if 0x01 in a_values and 0x02 in a_values:
        result["ACR_SHADOW_BASE"] = f"{(a_values[0x01] | (a_values[0x02] << 32)):#x}"
    if 0x03 in a_values and 0x04 in a_values:
        result["ACR_PROTECTED_BASE"] = f"{(a_values[0x03] | (a_values[0x04] << 32)):#x}"
    if 0x05 in a_values:
        result["ACR_CHECK_RC"] = _signed_i32(a_values[0x05])
    if 0x06 in a_values:
        result["ACR_STAGE_ERR"] = a_values[0x06]
    if 0x07 in a_values:
        result["ACR_LOAD_MAILBOX0"] = f"{a_values[0x07]:08x}"
    if 0x08 in a_values:
        result["ACR_LOAD_MAILBOX1"] = f"{a_values[0x08]:08x}"
    if 0x0b in a_values:
        result["ACR_WPR1_MASK"] = f"{a_values[0x0b]:#x}"
    if 0x0c in a_values:
        result["ACR_WPR2_INACTIF"] = "OUI" if a_values[0x0c] else "NON"
    if 0x0d in a_values:
        result["ACR_UNLOAD_MAILBOX0"] = f"{a_values[0x0d]:08x}"
    if 0x0e in a_values and 0x0f in a_values:
        lo, hi = a_values[0x0e], a_values[0x0f]
        result["ACR_WPR1_APRES_UNLOAD"] = f"{lo:08x} {hi:08x}"
        if (complete and not _pri_bad(lo) and not _pri_bad(hi)
                and (lo & 15, hi & 15) == (2, 3)):
            # acr_wpr_region::ordered_bounds_from_data, inclusive end.
            # These words do not carry the post-unload permissions mask.
            if hi >> 4 < lo >> 4:
                result["ACR_WPR1_ETAT_APRES_UNLOAD"] = "BORNES_INVERSEES"
            else:
                low, high = (lo >> 4) << 12, ((hi >> 4) << 12) + 0x1ffff
                result["ACR_WPR1_ETAT_APRES_UNLOAD"] = "PLAGE_PRESENTE"
                result["ACR_WPR1_PLAGE_APRES_UNLOAD"] = f"[{low:#x},{high:#x}]"
    if 0x10 in a_values:
        result["ACR_SEC2_PMC_APRES"] = f"{a_values[0x10]:08x}"
        result["ACR_SEC2_PMC_RETOUR"] = "CONFIRME" if a_values[0x10] == 0x40002121 else "NON_CONFIRME"
    if 0x11 in a_values:
        result["ACR_WINDOW_RETOUR"] = "CONFIRME" if a_values[0x11] else "NON_CONFIRME"
    if 0x13 in a_values:
        result["ACR_WPR_READBACK_ERR"] = a_values[0x13]
    proto = a_values.get(0x14, 0) if is_v2_pmu else 0
    pmu_flags = a_values.get(0x15, 0) if is_v2_pmu else 0
    if is_v2_pmu:
        if proto == 1:
            result["ACR_UNLOAD_PROTOCOLE"] = "LINUX_FIRMWARE_PMU_0X1D"
            result["ACR_UNLOAD_MBOX0_ATTENDU"] = "0000001d"
        elif proto == 2:
            result["ACR_UNLOAD_PROTOCOLE"] = "NVIDIA_580_MODE6_SEC2_0X0"
            result["ACR_UNLOAD_MBOX0_ATTENDU"] = "00000000"
        else:
            result["ACR_UNLOAD_PROTOCOLE"] = f"INCONNU_{proto}"
            result["ACR_UNLOAD_MBOX0_ATTENDU"] = "INCONNU"
        result["PMU_RESET"] = "CONFIRME" if pmu_flags & 1 else "NON_ATTEINT"
        result["PMU_START"] = "ATTEINT" if pmu_flags & 2 else "NON_ATTEINT"
        result["PMU_RETOUR"] = "CONFIRME" if pmu_flags & 4 else ("NON_CONFIRME" if pmu_flags & 3 else "NON_ATTEINT")
        result["ACR_UNLOAD_MAILBOX1"] = f"{a_values[0x16]:08x}"
        result["PMU_CPUCTL_APRES"] = f"{a_values[0x17]:08x}"
    if any(v for k, v in tail if k in (0xe42, 0xd76)):
        result["NVDEC_QUARANTAINE"] = "ACTIVE"
        result["ETAT_FINAL"] = "QUARANTAINE_LISTES_SUSPENDUES"
        result.pop("LISTES_RESTITUEES", None)
    if not complete or a_values[0x00] != 1 or result.get("NVDEC_START") != "ATTEINT_SCRUBBER_HALT":
        return False
    readback = a_values[0x0b] == 0xc and a_values[0x0c] == 1 and a_values[0x13] == 0
    if is_v2_pmu:
        expected_mb0 = 0x1d if proto == 1 else (0 if proto == 2 else None)
        unload_ok = (
            proto == 1
            and expected_mb0 is not None
            and a_values[0x05] == a_values[0x06] == a_values[0x07] == 0
            and a_values[0x0d] == expected_mb0
            and (pmu_flags & 0xf) == 0xf
            and readback
            and result["ACR_WPR1_ETAT_APRES_UNLOAD"] == "BORNES_INVERSEES"
            and a_values[0x10] == 0x40002121
            and a_values[0x11] == 1
            and a_values[0x12] == 0
            and result["NVDEC_QUARANTAINE"] == "AUCUNE"
        )
    else:
        unload_ok = (
            a_values[0x05] == a_values[0x06] == a_values[0x07] == a_values[0x0d] == 0
            and readback
            and result["ACR_WPR1_ETAT_APRES_UNLOAD"] == "BORNES_INVERSEES"
            and a_values[0x10] == 0x40002121
            and a_values[0x11] == 1
            and a_values[0x12] == 0
            and result["NVDEC_QUARANTAINE"] == "AUCUNE"
        )
    if unload_ok:
        result["ACR_SEC2_BOOT"] = "PASS"
        result["ACR_WPR_READBACK"] = "PASS"
        result["ACR_UNLOAD"] = "PASS"
    else:
        result["ACR_SEC2_BOOT"] = "FAIL" if a_values.get(0x06) in (10, 11, 12, 13, 14) else "ATTEINT"
        if a_values[0x06] == 15 or a_values[0x13]:
            result["ACR_WPR_READBACK"] = "FAIL"
        elif readback:
            result["ACR_WPR_READBACK"] = "PASS"
        if a_values[0x06] in (0, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27):
            result["ACR_UNLOAD"] = "FAIL"
    return scrub_ok and unload_ok


def fecs_check_findings(notes, result, read):
    """Decode bounded scrub + 24-note ACR/PMU 0x1d + 14-note GR/SEC2 LS/FECS notes (0x0e50..=0x0e5d).

    Requires full scrub PASS, full linux-firmware ACR/PMU 0x1d PASS, contiguous
    0x0e50..=0x0e5d immediately after 0x0e47, all 11 lifecycle flags set (0x7ff),
    FECS_READY == 1, FECS_CONTEXT_BYTES >= 0x1000, GR disable verified (0x40006121),
    and zero quarantine.

    Never grants golden context, VRAM ownership, VRAM reuse, runlist ownership,
    runtime activation, or cryptographic hardware authentication.
    """
    acr_ok = acr_check_findings(notes, result, read)
    cut = next((i for i, (k, _) in enumerate(notes) if k >= 0xd00), len(notes))
    tail = notes[cut:]
    f_keys = [k - 0xe50 for k, _ in tail if 0xe50 <= k <= 0xe5d]
    f_values = {k - 0xe50: v for k, v in tail if 0xe50 <= k <= 0xe5d}
    complete = f_keys == list(range(0x0e))
    if complete:
        start = next(i for i, (k, _) in enumerate(tail) if k == 0xe50)
        complete = (
            start > 0
            and tail[start - 1][0] == 0xe47
            and [k for k, _ in tail[start:start + 0x0e]] == list(range(0xe50, 0xe5e))
        )

    # Strict negative-authority invariants.
    result["GOLDEN_CONTEXT"] = "NON_ATTEINT"
    result["VRAM_OWNERSHIP"] = "NON_ETABLIE"
    result["VRAM_REUSE"] = "REFUSEE"
    result["RUNLIST_OWNERSHIP"] = "NON_ETABLIE"
    result["RM_RUNTIME_ACTIVATION"] = "NON_ATTEINT"
    result["FIRMWARE_AUTH"] = "NON_ATTEINT"
    result["NVDEC_FALCON_AUTH"] = "NON_DEMONTREE_PAR_HALT"
    result["FECS_READY"] = "NON_ATTEINT"
    result["FECS_CONTEXT_BYTES"] = "NON_ATTEINT"
    result["GR_DISABLE_RETOUR"] = "INCONNU"
    result["SEC2_LS_UNLOAD"] = "NON_ATTEINT"

    if 0x00 in f_values:
        result["FECS_CHECK_RC"] = _signed_i32(f_values[0x00])
    if 0x01 in f_values:
        result["FECS_STAGE_ERR"] = f_values[0x01]
    flags = f_values.get(0x02, 0)
    if 0x03 in f_values:
        t = f_values[0x03]
        result["GR_TOPOLOGY"] = f"GPC={t & 0xff} TPC={(t >> 8) & 0xff} ROP={(t >> 16) & 0xff}"
    if 0x04 in f_values:
        result["GR_NONCTX_ROWS"] = f_values[0x04]
    if 0x02 in f_values:
        result["SEC2_LS_INIT"] = "PASS" if (flags & 0x0c) == 0x0c else "NON_ATTEINT"
        result["FECS_BOOTSTRAP"] = "PASS" if (flags & 0x10) else "NON_ATTEINT"
        result["GPCCS_BOOTSTRAP"] = "PASS" if (flags & 0x20) else "NON_ATTEINT"
        result["SEC2_LS_UNLOAD"] = (
            "CONFIRME" if (flags & 0x600) == 0x600
            else ("NON_CONFIRME" if (flags & 0x200) else "NON_ATTEINT")
        )
    if 0x05 in f_values:
        b = f_values[0x05]
        result["SEC2_CMDQ_EMEM"] = f"{0x1000000 + (b & 0xffff):#x}+{(b >> 16) & 0xffff:#x}"
    if 0x06 in f_values:
        b = f_values[0x06]
        result["SEC2_MSGQ_EMEM"] = f"{0x1000000 + (b & 0xffff):#x}+{(b >> 16) & 0xffff:#x}"
    if 0x07 in f_values:
        result["FECS_READY_WORD"] = f"{f_values[0x07]:08x}"
    if 0x08 in f_values:
        result["FECS_CONTEXT_BYTES"] = f"{f_values[0x08]:#x}" if f_values[0x08] else "NON_ATTEINT"
    if 0x09 in f_values:
        result["FECS_CPUCTL_START"] = f"{f_values[0x09]:08x}"
    if 0x0a in f_values:
        result["GPCCS_CPUCTL_START"] = f"{f_values[0x0a]:08x}"
    if 0x0b in f_values:
        result["SEC2_LS_CPUCTL_APRES"] = f"{f_values[0x0b]:08x}"
    if 0x0c in f_values:
        result["GR_PMC_APRES_DISABLE"] = f"{f_values[0x0c]:08x}"
        result["GR_DISABLE_RETOUR"] = "CONFIRME" if f_values[0x0c] == 0x40006121 else "NON_CONFIRME"
    if f_values.get(0x0d) or any(v for k, v in tail if k in (0xe42, 0xd76)):
        result["NVDEC_QUARANTAINE"] = "ACTIVE"
        result["ETAT_FINAL"] = "QUARANTAINE_LISTES_SUSPENDUES"
        result.pop("LISTES_RESTITUEES", None)

    if not complete:
        return False
    fecs_ok = (
        f_values[0x00] == 0
        and f_values[0x01] == 0
        and (flags & 0x7ff) == 0x7ff
        and f_values[0x07] == 1
        and f_values[0x08] >= 0x1000
        and (f_values[0x08] & 0xff) == 0
        and not _pri_bad(f_values[0x08])
        and f_values[0x0c] == 0x40006121
        and f_values[0x0d] == 0
        and result["NVDEC_QUARANTAINE"] == "AUCUNE"
    )
    if (flags & 0x40) and f_values[0x07] == 1:
        result["FECS_READY"] = "PASS"
    elif f_values[0x01] in (13, 14, 15):
        result["FECS_READY"] = "FAIL"
    return acr_ok and fecs_ok


def golden_check_findings(notes, result, read):
    """Decode bounded scrub + ACR/PMU 0x1d + GR/SEC2 LS/FECS + 12-note Golden notes (0x0e60..=0x0e6b).

    Sets GOLDEN_CONTEXT=PASS only when fecs_ok holds, all 12 contiguous notes
    0x0e60..=0x0e6b immediately follow 0x0e5d, step == 7, status == 0,
    nonzero_dwords >= 64, flags & 0x3f == 0x3f, unload_failed == 0, and zero
    quarantine.

    Never grants VRAM ownership, VRAM reuse, runlist ownership, runtime
    activation, or cryptographic hardware authentication.
    """
    fecs_ok = fecs_check_findings(notes, result, read)
    cut = next((i for i, (k, _) in enumerate(notes) if k >= 0xd00), len(notes))
    tail = notes[cut:]
    g_keys = [k - 0xe60 for k, _ in tail if 0xe60 <= k <= 0xe6b]
    g_values = {k - 0xe60: v for k, v in tail if 0xe60 <= k <= 0xe6b}
    complete = g_keys == list(range(0x0c))
    if complete:
        start = next(i for i, (k, _) in enumerate(tail) if k == 0xe60)
        complete = (
            start > 0
            and tail[start - 1][0] == 0xe5d
            and [k for k, _ in tail[start:start + 0x0c]] == list(range(0xe60, 0xe6c))
        )

    # Strict negative-authority invariants.
    result["VRAM_OWNERSHIP"] = "NON_ETABLIE"
    result["VRAM_REUSE"] = "REFUSEE"
    result["RUNLIST_OWNERSHIP"] = "NON_ETABLIE"
    result["RM_RUNTIME_ACTIVATION"] = "NON_ATTEINT"
    result["FIRMWARE_AUTH"] = "NON_ATTEINT"
    result["NVDEC_FALCON_AUTH"] = "NON_DEMONTREE_PAR_HALT"
    result["GOLDEN_CONTEXT"] = "NON_ATTEINT"

    if 0x00 in g_values:
        result["GOLDEN_CHECK_RC"] = _signed_i32(g_values[0x00])
    if 0x01 in g_values:
        result["GOLDEN_STAGE_ERR"] = g_values[0x01]
    if 0x02 in g_values:
        result["GOLDEN_STEP"] = g_values[0x02]
    if 0x03 in g_values:
        result["GOLDEN_STATUS"] = f"{g_values[0x03]:08x}"
    if 0x04 in g_values:
        result["GOLDEN_MAILBOX0"] = f"{g_values[0x04]:08x}"
    if 0x05 in g_values:
        result["GOLDEN_GR_STATUS"] = f"{g_values[0x05]:08x}"
    if 0x06 in g_values and 0x07 in g_values:
        result["GOLDEN_CTX_PHYS"] = f"{(g_values[0x06] | (g_values[0x07] << 32)):#x}"
    if 0x08 in g_values:
        result["GOLDEN_ATTRIB_BYTES"] = f"{g_values[0x08]:#x}"
    if 0x09 in g_values:
        result["GOLDEN_NONZERO_DWORDS"] = g_values[0x09]
    if 0x0a in g_values:
        result["GOLDEN_CHECKSUM"] = f"{g_values[0x0a]:08x}"
    if 0x0b in g_values:
        result["GOLDEN_FLAGS"] = f"{g_values[0x0b]:08x}"

    if any(v for k, v in tail if k in (0xe5d, 0xe42, 0xd76)):
        result["NVDEC_QUARANTAINE"] = "ACTIVE"
        result["ETAT_FINAL"] = "QUARANTAINE_LISTES_SUSPENDUES"
        result.pop("LISTES_RESTITUEES", None)

    if not complete:
        if 0x00 in g_values:
            result["GOLDEN_CONTEXT"] = "FAIL"
        return False

    flags = g_values[0x0b]
    golden_ok = (
        g_values[0x00] == 0
        and g_values[0x01] == 0
        and g_values[0x02] == 7
        and g_values[0x03] == 0
        and g_values[0x09] >= 64
        and (flags & 0x3f) == 0x3f
        and (flags & 0x40) == 0
        and result["NVDEC_QUARANTAINE"] == "AUCUNE"
    )
    if fecs_ok and golden_ok:
        result["GOLDEN_CONTEXT"] = "PASS"
        return True
    result["GOLDEN_CONTEXT"] = "FAIL"
    return False


BOOT_INVENTORY = range(0xe90, 0xea0)


def acr_placement(end):
    region = 0x40000
    shadow = (end - (2 * region + 0x10000 + 0x6000)) & -region
    return shadow, shadow + region, shadow + 2 * region


def valid_fecs_size(size):
    return 0x1000 <= size <= 0x200000 and size % 256 == 0


def fwsec_extent(size, base):
    start = (base & 0xfffff) << 20
    return start, start + ((size & 0xffff) << 20)


def _boot_inventory(w, layout_pages):
    """Cross-check a single parked window. No inference about unobserved VRAM."""
    generation = w[0xe91] | w[0xe92] << 32
    if (w[0xe90] != 1 or not generation or w[0xe93] != 0x208 or w[0xe93] != w.get(0x407)
            or (w[0xe98], w[0xe99]) != (9, 0x20e09)):
        return None

    # Post-scrub ProtectionSnapshot. Inverted WPR bounds do not certify
    # the absence of reservations. Preserve all selector words verbatim.
    vpr = w[0xe94], w[0xe95], w[0xe08]
    wpr1 = w[0xe96], w[0xe97]
    wpr2 = w[0xe09], w[0xe0a]
    if (any(_pri_bad(raw) for raw in (*vpr, *wpr1, *wpr2))
            or tuple(raw & 3 for raw in vpr) != (0, 1, 2)
            or tuple(raw & 15 for raw in (*wpr1, *wpr2)) != (2, 3, 4, 5)
            or any((lo >> 4) <= (hi >> 4) for lo, hi in (wpr1, wpr2))):
        return None

    # FwSec +ca8 flags can change without moving the exclusion. Compare
    # the decoded half-open ranges against one another and the GR floor.
    main = w[0xe74] << 12
    start, end = fwsec_extent(w[0xe0f], w[0xe10])
    if (any(_pri_bad(w[k]) for k in range(0xe0d, 0xe11))
            or (start, end) != fwsec_extent(w[0xe0d], w[0xe0e]) or not start < end <= main):
        return None

    # MaxqAcrReservation includes the alignment gap above the SEC2
    # instance. Placement uses 64-bit addresses. Only the two WPR1
    # readback notes truncate the start and inclusive end to 32 bits.
    acr_end = w[0xe9e] << 12
    shadow, protected, code = acr_placement(acr_end)
    if (acr_end != 0x1fef00000 or main < acr_end - (8 << 20)
            or shadow != (w[0xe31] | w[0xe32] << 32)
            or protected != (w[0xe33] | w[0xe34] << 32)
            or w[0xe39] != (protected & 0xffffffff) or w[0xe3a] != ((code - 1) & 0xffffffff)
            or tuple(w[k] for k in range(0xe9a, 0xe9e)) != layout_pages):
        return None

    # GR_CUR_CTX bit 30 is not part of the FECS instance operand.
    # The first save can already have retired the binding.
    after_save = w[0xe9f]
    bound = bool(after_save & 0x80000000)
    expected = 0x80000000 | layout_pages[-1]
    if _pri_bad(after_save) or (bound and (after_save & 0xbfffffff) != expected):
        return None

    def raw(words):
        return " ".join(f"{word:08x}" for word in words)

    bundle, pool, attrib, instance = (page << 12 for page in layout_pages)
    return dict(INVENTAIRE_VRAM="PARTIEL", INVENTAIRE_VERSION=w[0xe90],
                INVENTAIRE_GENERATION_FIFO=generation, INVENTAIRE_CAPACITE_BRUTE=f"{w[0xe93]:08x}",
                INVENTAIRE_VPR_APRES_SCRUB=raw(vpr), INVENTAIRE_WPR1_APRES_SCRUB=raw(wpr1),
                INVENTAIRE_WPR2_APRES_SCRUB=raw(wpr2),
                INVENTAIRE_ECRAN_TRAVAIL_BRUT=raw((w[0xe98], w[0xe99])),
                INVENTAIRE_FWSEC=f"[{start:#x},{end:#x})", INVENTAIRE_GR=f"[{main:#x},{shadow:#x})",
                INVENTAIRE_BUNDLE=f"{bundle:#x}", INVENTAIRE_PAGEPOOL=f"{pool:#x}",
                INVENTAIRE_ATTRIBUTS=f"{attrib:#x}", INVENTAIRE_INSTANCE_GR=f"{instance:#x}",
                INVENTAIRE_ACR=f"[{shadow:#x},{acr_end:#x})",
                INVENTAIRE_WPR1_ACR=f"[{protected:#x},{code:#x})",
                INVENTAIRE_GR_CUR_CTX_APRES_SAVE=f"{after_save:08x}",
                INVENTAIRE_GR_APRES_SAVE="LIE" if bound else "RETIRE")


def residency_check_findings(notes, result, read):
    """Verify one FECS producer and CPU consumer inside a single PCI window."""
    result.update(GR_LIAISON="NON_VERIFIEE", VISIBILITE_FECS_PRAMIN="NON_VERIFIEE",
                  COHERENCE_CUDA="NON_MESUREE", GR_RESIDENCE_DURABLE="NON_ETABLIE")
    # Keep the original Golden decoder strict. The new transcript brackets
    # the ACR/GR report with observations and a separate post-restore commit.
    golden = [(k, v) for k, v in notes if not 0xe70 <= k < 0xf00]
    if not golden_check_findings(golden, result, read):
        return False
    events = [0xe70, 0xe74, 0xe75, 0xe77, 0xe78, 0xe80, 0xe81,
              0xe79, 0xe82, 0xe83, 0xe7a, 0xe7b, 0xe84, 0xe85,
              0xe7c, 0xe86, 0xe87, 0xe71, 0xe72]
    keys = [k for k, _ in notes]
    w = dict(notes)
    # The commit marker selects the exact transcript. Never fall back to
    # the original format when a version 2 inventory is missing or damaged.
    if w.get(0xe76) not in (1, 2):
        return False
    extra = BOOT_INVENTORY if w[0xe76] == 2 else ()
    if [k for k in keys if 0xe70 <= k < 0xf00] != [*events, 0xe73, *extra, 0xe76]:
        return False
    start = keys.index(0xe70)
    tail = [0xd5b, 0xe73, *extra, 0xd7e, 0xe76, 0xd60, 0xdff]
    if (not start or keys[start - 1:start + len(events) + 1] != [0xe10, *events, 0xe30]
            or keys.index(0xe6b) >= keys.index(0xd58)
            or keys[-len(tail):] != tail):
        return False
    size, attrib = w[0xe58], w[0xe68]
    if not (valid_fecs_size(size)
            and 0 < attrib <= 0x800000 and attrib % 128 == 0):
        return False
    # GoldenScratchLayout places MAIN, bundle, page pool, attributes,
    # instance and V2 tables in ascending physical page order.
    page = w[0xe74]
    bundle = page + (size + 4095) // 4096
    pool = bundle + 3
    attributes = pool + 32
    instance = attributes + (attrib + 4095) // 4096
    ceiling = instance + 8 + (attrib + 0x1fffff) // 0x200000
    words = size // 4
    # golden_readback_ctx hashes words. Baseline is zero except MAIN+0x1c.
    prime, modulus = 0x01000193, 1 << 32
    initial = ((0x811c9dc5 * pow(prime, 7, modulus)) ^ 1) * pow(prime, words - 7, modulus)
    times = [w[k] | (w[k + 1] << 32) for k in range(0xe80, 0xe88, 2)]
    if (w[0xe70] != 0x7f or w[0xe71] != 0x7f or w[0xe72] or w[0xe73] != size
            or w[0xe6b] != 0x3f or not 0 < page < ceiling <= 0x200000
            or w[0xe75] != ceiling or page << 12 != (w[0xe66] | w[0xe67] << 32)
            or ceiling << 12 != (w[0xe31] | w[0xe32] << 32)
            or w[0xe77] != 1 or w[0xe78] != initial % modulus
            or _pri_bad(w[0xe79]) or (w[0xe79] & 0xbfffffff) != (0x80000000 | instance)
            or _pri_bad(w[0xe7c]) or w[0xe7c] & 0x80000000
            or not 64 <= w[0xe7a] <= words or w[0xe69] > words
            or any(t >= u for t, u in zip(times, times[1:]))):
        return False
    if extra:
        inventory = _boot_inventory(w, (bundle, pool, attributes, instance))
        if inventory is None:
            return False
        result.update(inventory)
    # The second save may legitimately change MAIN. Compare the host copy
    # against the final image in the kernel, never against a historical hash.
    result.update(GR_LIAISON="VERIFIEE_PUIS_RETIREE", VISIBILITE_FECS_PRAMIN="PASS",
                  GR_CUR_CTX_LIE=f"{w[0xe79]:08x}", GR_CUR_CTX_RETRAIT=f"{w[0xe7c]:08x}",
                  MAIN_AVANT_NON_NULS=w[0xe77], MAIN_APRES_SAVE_NON_NULS=w[0xe7a],
                  MAIN_APRES_SAVE_CHECKSUM=f"{w[0xe7b]:08x}", MAIN_OCTETS_VERIFIES=size,
                  INTERVALLE_LIAISON_SAVE_NS=times[2] - times[1],
                  INTERVALLE_MESURE_GR_NS=times[3] - times[0])
    return True


def window_findings(notes, result, read, *, nvdec=False, capacity=False, qualify=False):
    """Only a complete single transaction proves a temporary scheduling hold."""
    cut = next((i for i, (k, _) in enumerate(notes) if k >= 0xd00), len(notes))
    tail = [(k - 0xd00, v) for k, v in notes[cut:]]
    values = dict(tail)
    if 0xff in values:
        rc = values[0xff]
        result["LISTES_RC"] = rc - 2**32 if rc >> 31 else rc
    for code, key in [(0x58, "OPERATION_RC"), (0x59, "RETOUR_LISTES_RESTANT"),
                      (0x5a, "RETOUR_SELECTEUR_RESTANT")]:
        if code in values:
            v = values[code]
            result[key] = v - 2**32 if v >> 31 else v
    # Recovery can add a second mismatch. Keep the first complete triple
    # together, even when the remaining scheduler writes succeed.
    for (a, reg), (b, actual), (c, wanted) in zip(tail, tail[1:], tail[2:]):
        if (a, b, c) == (0x70, 0x71, 0x72):
            result.update(LISTES_REGISTRE=f"{reg:06x}", LISTES_LU=f"{actual:08x}",
                          LISTES_ATTENDU=f"{wanted:08x}")
            break
    if 0x63 in values:
        result["LISTES_PMC_MODIFIE"] = f"{values[0x63]:08x}"
    if nvdec and 0xf2 in values:
        result["NVDEC_ECHEC_LECTURE"] = f"{values[0xf2]:06x}"
    if capacity:
        if not nvdec:
            return False
        result["NVDEC_PMC_RETOUR"] = "NON_CONFIRME"
        if 0x73 in values:
            result["NVDEC_ECHEC_LECTURE"] = f"{values[0x73]:06x}"
        if 0x76 in values:
            result["NVDEC_PMC_INCERTAIN"] = values[0x76] & 1
            result["NVDEC_CONTROLE_PERDU"] = values[0x76] >> 1 & 1
        for code, name in [(0x6e, "NVDEC_MESURE_RC"), (0x6f, "NVDEC_RETOUR_RC")]:
            if code in values:
                rc = values[code]
                result[name] = rc - 2**32 if rc >> 31 else rc
    limit = 220 if qualify else 198 if capacity else 182 if nvdec else 160
    result["LISTES_BRUT"] = " ".join(f"{k:02x}={v:08x}" for k, v in tail[:limit])
    if not dma_findings(notes[:cut], result):
        return False
    if (read("console") != "nvrs-gp104" or
            result["FIFO_DECISION"] != "AUCUN_BIT_ACTIF_SUR_DEUX_LECTURES"):
        return False
    result["CONSOLE_FB"] = "nvrs-gp104"
    dma = dict(notes[:cut])
    if ([dma[k] for k in (0x409, 0x40a, 0x408, *range(0x410, 0x414))] !=
            [0x134000a1, 4, 0x40002121, 1, 1, 0x26, 0x58]):
        return False
    if any(dma[b] or dma[b + 1] or any(dma.get(b + 32 + j, 0xffffffff) & 0x8000e000
                                       for j in range(9)) for b in (0x490, 0x4d0)):
        return False
    masks, seen, tags = [], 0, set()
    for i in range(64):
        v = dma[0x440+i]
        if v & 0x23 != 0x22:
            continue
        tag, route = v >> 26 & 15, v >> 21 & 15
        if tag in tags or route != (tag if tag < 7 else 0):
            return False
        tags.add(tag)
        if not (seen >> route & 1):
            seen |= 1 << route
            masks.append(seen)
    if tags != set(range(9)) or seen != 127:
        return False
    mask = window_pmc_mask([dma[0x440+i] for i in range(64)])
    if mask is None or dma[0x408] & mask:
        return False
    if [k for k, _ in tail] == [*range(13), 0xff] and values[0xff] == 0xfffffff0:
        # Legacy module refused a disabled SEC2 before touching scheduling.
        if (values[0] == 1 and not (values[5] & 6 or values[6] & 65535)
                and values[11] & 16 and values[12] & 6):
            result["LISTES_REFUS"] = "AVANT_SUSPENSION_SEC2_DMACTL"
            result["SEC2_DMACTL"] = f"{values[12]:08x}"
        return False
    if qualify and (not nvdec or not capacity or values.get(0x77) != 3584
                    or any(values.get(k) != 1 for k in (0x7d, 0x7e, 0x7f, 0x8c, 0x8d))):
        return False
    prefix = [*([0x7d, 0x77] if qualify else []), 0, 0x61, *([0x7f] if qualify else []),
              *range(1, 16), *range(0x80, 0x8c)]
    if [k for k, _ in tail] == prefix + [0xff] and values[0xff] == 0xffffff8c:
        # The previous probe required raw equality even across the channel scan.
        if (values[0] == 1 and values[0x61] == mask and values[0xf] == 4096 and
                all(values[i+1] == values[0x80+i] for i in range(11)) and
                values[12] & 6 and values[0x8b] == values[12] & ~6):
            result.update(LISTES_REFUS="AVANT_SUSPENSION_VARIATION_SEC2_DMACTL",
                          SEC2_DMACTL_INITIAL=f"{values[12]:08x}",
                          SEC2_DMACTL=f"{values[0x8b]:08x}")
        return False
    prefix += [*range(0xa0, 0xac), 0x18, 0x19]
    keys = [k for k, _ in tail]
    if (keys[:len(prefix)] != prefix or len(values) != len(keys) or
            any(v == 0xffffffff or v >> 20 == 0xbad for _, v in tail[:len(prefix)])):
        return False

    def block(base, count):
        return [values[k] for k in range(base, base + count)]

    initial = block(1, 12)
    baseline = block(0x80, 12)
    if (values[0] != 1 or values[0x61] != mask or initial[0] != 4096 or
            initial[:11] != baseline[:11] or baseline[11] not in (initial[11], initial[11] & ~6) or
            baseline != block(0xa0, 12) or
            initial[1] & 1 or not initial[2] & 0x10 or initial[5] & 65535 or
            initial[4] & 6 or not initial[10] & 16 or block(13, 3) != [65536, 32768, 4096]):
        return False
    wpr, vpr = values[0x18] & 15, values[0x19] & 3
    result.update(WPR_SELECTEUR_INITIAL=wpr, VPR_SELECTEUR_INITIAL=vpr)
    if keys == prefix + [0xff] and values[0xff] == 0xffffffa1:
        if wpr > 5:
            result["LISTES_REFUS"] = "AVANT_SUSPENSION_INDICE_WPR"
        elif vpr == 3:
            # Earlier probe confused the three requested words with the
            # domain of the two-bit VPR cursor. This remains a refusal.
            result["LISTES_REFUS"] = "AVANT_SUSPENSION_INDICE_VPR"
        return False
    wc = window_cursor(values, 0xb0, wpr, 6, 16)
    vc = window_cursor(values, 0xc0, vpr, 4, 4)
    if keys[-2:] == [0x64, 0xff] and values[0xff] >> 31 and wpr <= 5:
        # A failed passive read can leave an incomplete echo sequence.
        partial = keys[len(prefix):-2]
        if partial[-3:] == [0x70, 0x71, 0x72] and values[0x70] == values[0x64]:
            partial = partial[:-3]
        if values[0x64] == 0x100cd4 and partial == list(range(0xb0, 0xc0)[:len(partial)]):
            result["LISTES_REFUS"] = "AVANT_SUSPENSION_LECTURE_WPR"
        elif values[0x64] == 0x100cd0 and wc and partial[:len(wc)] == wc:
            rest = partial[len(wc):]
            if rest == list(range(0xc0, 0xc4)[:len(rest)]):
                result["LISTES_REFUS"] = "AVANT_SUSPENSION_LECTURE_VPR"
        return False
    if wpr > 5 or not wc or not vc:
        return False
    ports = [*range(0x20, 0x2d), *range(0x30, 0x3d)]
    extra = {}
    if nvdec:
        observation = nvdec_window(values)
        if observation is None:
            return False
        ports, extra = observation
    power = []
    readbacks = []
    if capacity:
        measured = nvdec_capacity(values, baseline)
        if measured is None:
            return False
        power, fields = measured
        extra.update(fields)
    if qualify:
        if (len(wc) != 16 or len(vc) != 4 or baseline[7] & (1 << 20)
                or any(k not in values for k in range(0x78, 0x7d))):
            return False
        # _nv016925rm uses the decoded end of WPR1. It is zero only
        # for a reversed pair whose upper word has no data bits.
        for base in (0x20, 0x30):
            if values.get(base, 0) >> 4 == 0 or values.get(base + 1) != 3:
                return False
        # A complete registration and a fresh post-probe read are both
        # required. A probe-tail note cannot prove continued retention.
        if (values.get(0x8e) != 0x9d or read("lsfm") != "host-retained"
                or not values.get(0xd0, 0) & 8):
            return False
        power[:0] = [0x8c, 0x8e]
        cpu, dma_ctl = block(0x78, 2)
        if (not cpu & 16 or dma_ctl & 6 or block(0x7a, 2) != [cpu, dma_ctl]
                or values[0x7c] != 0x40002121):
            return False
        power[power.index(0x6c):power.index(0x6c)] = range(0x78, 0x7c)
        power.insert(power.index(0x75), 0x7c)
        state_notes = [0x9c, 0x9d, 0x9e, 0x9f, 0xac, 0xad, 0xae, 0xaf, 0xce]
        if any(k in values for k in state_notes):
            if not all(k in values for k in state_notes):
                return False
            power[power.index(0x6b):power.index(0x6b)] = state_notes
            irqstat, irqmask, irqdest, itfen = block(0x9c, 4)
            mb0, mb1, sctl, ready = block(0xac, 4)
            base2_24 = values[0xce]
            extra.update(
                NVDEC_IRQSTAT=f"{irqstat:08x}",
                NVDEC_IRQMASK=f"{irqmask:08x}",
                NVDEC_IRQDEST=f"{irqdest:08x}",
                NVDEC_IRQ_PENDING=f"{irqstat & irqmask & irqdest:08x}",
                NVDEC_ITFEN=f"{itfen:08x}",
                NVDEC_MAILBOX0=f"{mb0:08x}",
                NVDEC_MAILBOX1=f"{mb1:08x}",
                NVDEC_SCTL=f"{sctl:08x}",
                NVDEC_READY_STATE=f"{ready:08x}",
                NVDEC_BASE2_24=f"{base2_24:08x}",
            )
        # Older qualifications only logged the two pre-power queries
        # and the restored cursor heads. Never synthesize later samples.
        if 0x8f in values:
            if values[0x8f] != 10:
                return False
            readbacks = [0x8f, *range(0xc4, 0xce), *range(0xf3, 0xfd)]
        # A continuous host bracket cannot attest to a Falcon boot. The
        # 580.178.04 pre-start trace is identical for all three outcomes.
        extra.update(NVDEC_IMAGE_HOTE="PRODUCTION_VERIFIEE", NVDEC_ARRET="CONFIRME_2_SUR_2",
                     NVDEC_BAR0="RESERVATION_EXCLUSIVE", NVDEC_CONFIG_PCI="VERROUILLEE_PENDANT_FENETRE",
                     NVDEC_CONSOLE="SANS_FERMETURE", NVDEC_AUTORISATION_START="REFUSEE",
                     NVDEC_ALIMENTATION="D0_REFERENCE_CONSERVEE",
                     NVDEC_CACHE_FIFO="MEME_INSTANCE",
                     NVDEC_ACR_WPR1="FIN_NULLE", NVDEC_LSFM_ACR="OBJETS_HOTE_CONSERVES",
                     NVDEC_LSFM_ETAT="host-retained", NVDEC_LSFM_CLIENTS="0000009d",
                     NVDEC_CPUCTL=f"{cpu:08x}", NVDEC_DMACTL=f"{dma_ctl:08x}",
                     NVDEC_RETOUR="SANS_DEMARRAGE", NVDEC_PROTECTIONS="INCHANGEES",
                     NVDEC_FALCON_AUTH="NON_ATTEINTE")
    order = [*prefix, *wc, *vc, *range(0x10, 0x18), 0x1a, *ports, *range(0x40, 0x4c),
             0x4d, 0x4c, *power, *range(0x50, 0x5b), 0x5d, 0x5e, 0x5c,
             *range(0x90, 0x9c), *([0xf1] if nvdec else []), *readbacks, *([0x8d] if qualify else []), 0x5b,
             *([0x7e] if qualify else []), 0x60, 0xff]
    if (keys != order or any(v == 0xffffffff or v >> 20 == 0xbad for _, v in tail) or
            any(baseline != block(base, 12) for base in (0x40, 0x90)) or
            any(block(base, 2) != block(0x18, 2) for base in (0x2b, 0x3b, 0x5d)) or
            block(0x10, 8) != masks + [127] or values[0x1a] != 4096 or
            values[0x4d] != 4096 or values[0x4c] != 127 or
            block(0x50, 7) != masks[-2::-1] + [0] or any(block(0x57, 4)) or
            [values[k] for k in (0x5c, 0x5b, 0x60, 0xff)] != [4096, 1, 1, 0]):
        return False
    w, v = block(0x20, 8), block(0x28, 3)
    if (block(0x30, 11) != w + v or w[2:4] != w[6:8] or
            [i & 15 for i in w] != [2, 3, 0, 1, 4, 5, 0, 1] or
            [i & 3 for i in v] != [0, 1, 2]):
        return False
    for saved, words, selector in ((values[0x18], w, 15), (values[0x19], v, 3)):
        if any((word & selector) == (saved & selector) and word != saved for word in words):
            return False
    if readbacks:
        # The two original WPR queries read 2,3,0,1 then 4,5,0,1.
        # Later cycles are reported in selector order. Word 3 of VPR
        # is opaque, and is also known before power if inherited at 3.
        parked, resumed = block(0xc4, 10), block(0xf3, 10)
        if (parked != resumed or parked[:6] != w[2:4] + w[:2] + w[4:6] or
                parked[6:9] != v or parked[9] & 3 != 3 or
                (vpr == 3 and parked[9] != values[0x19])):
            return False
        for stage, sample in (("PMC", parked), ("LISTES", resumed)):
            extra[f"NVDEC_WPR_APRES_{stage}"] = " ".join(f"{word:08x}" for word in sample[:6])
            extra[f"NVDEC_VPR_APRES_{stage}"] = " ".join(f"{word:08x}" for word in sample[6:])
        extra["NVDEC_TRANSITION_VPR"] = "NON_OBSERVEE_SANS_DEMARRAGE"
    for name, pair in [("WPR1", w[:2]), ("WPR2", w[4:6]), ("VPR", v[:2])]:
        start, high = [(x >> 4) << 12 for x in pair]
        end = ((high | 0xfffff) + 1) if name == "VPR" else (high + 0x20000)
        result[name + "_CANDIDAT"] = ("BORNES_INVERSEES" if high < start else
                                        "HORS_CAPACITE" if end > 8 << 30 else
                                        f"[0x{start:x},0x{end:x})")
    result.update(extra)
    result.update(LISTES_SUSPENDUES="7/7", LISTES_RESTITUEES="7/7",
                  CANAUX_VIDES="4096/4096", CONTROLES_CANAUX=5 if capacity else 4,
                  MOTEURS_INACTIFS_PENDANT_SUSPENSION="9/9",
                  WPR_VPR_CAPTURE="PASS", SELECTEURS_RESTITUES="PASS",
                  WPR_PERIODE=len(wc), VPR_PERIODE=len(vc),
                  WPR_WORDS=" ".join(f"{word:08x}" for word in w),
                  VPR_WORDS=" ".join(f"{word:08x}" for word in v),
                  LISTES_MASQUE_PMC=f"{mask:08x}", LISTES_MOTEURS_DESACTIVES="9/9",
                  SEC2_DMACTL_INITIAL=f"{initial[11]:08x}", SEC2_DMACTL=f"{baseline[11]:08x}",
                  SEC2_ETAT="DESACTIVE_ET_HALTED",
                  SEC2_SCRUB="NON_VALIDE", SEC2_RELEVES_COHERENTS="5/5",
                  PMU_CPUCTL=f"{initial[3]:08x}", SEC2_CPUCTL=f"{initial[10]:08x}",
                  PMU_HALT_BIT=int(bool(initial[3] & 16)),
                  SEC2_HALT_BIT=int(bool(initial[10] & 16)),
                  SCANOUT_AFTER="PASS", ETAT_FINAL="PROGRAMMATION_RETABLIE")
    return True


def rm_client():
    # -I excludes the source directory. Use the validator shipped with this decoder.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import rm_attach
        return rm_attach
    finally:
        sys.path.pop(0)


RM_RUNTIME_MODES = ("gp104-rm-runtime", "gp104-rm-reserve", "gp104-rm-extension",
                    "gp104-rm-gr", "gp104-rm-pfifo", "gp104-rm-execute")
RM_RECORDS = {mode: mode.removeprefix("gp104-") + ".json" for mode in ("gp104-rm-attach", *RM_RUNTIME_MODES)}


def rm_record(read, mode):
    """Reject mixed clients and duplicate JSON keys, including profile and worker identity."""
    def unique(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("duplicate RM client field")
        return fields

    if any(read(name) for other, name in RM_RECORDS.items() if other != mode):
        raise ValueError("mixed RM clients")
    return json.loads(read(RM_RECORDS[mode]), object_pairs_hook=unique)


def rm_verdict(read, messages, events):
    """Require one BAR0-backed GPU open and a completed user client cycle."""
    result = dict(RM_PCI_ATTACH="FAIL", RM_RUNTIME_ACTIVATION="NON_ATTEINT",
                  VRAM_OWNERSHIP="NON_ETABLIE", RUNLIST_OWNERSHIP="NON_ETABLIE",
                  COHERENCE_CUDA="NON_MESUREE")
    if read("identity") != "verified" or read("rm-apertures") != "unchanged" or read("rm-closed") != "verified":
        return result, False
    prepared = "Rust PCI/DMA preparation complete; runtime_engines=0 (engine initialization and CUDA disabled)"
    opened = "gp104 rm attach minor=0 boot0=134000a1 boot42=134a1000 capacity=00000208"
    if (events != [opened] or messages.count(prepared) != 1
            or messages.index(prepared) > messages.index(opened)
            or any(m.startswith("bringup note ") for m in messages)
            or any(read(name) for name in ("detached", "claims", "console", "lsfm"))):
        return result, False
    try:
        data = rm_record(read, "gp104-rm-attach")
        rm_client().validate(data)
    except ValueError:
        return result, False
    result.update(RM_PCI_ATTACH="PASS", RM_GPU_ID=f"0x{data['gpu_id']:08x}",
                  RM_CLIENT_IN_USE="0 1 0", RM_CLIENT_CLOSE="PASS",
                  RM_RUNTIME_ENGINES="DESACTIVES", CONSOLE_FB="simpledrmdrmfb")
    return result, True


RM_STEPS = ("OUVERTURE", "DRAIN_PCI", "INVENTAIRE", "RESERVATION", "FECS",
            "ACTIVATION", "DESACTIVATION", "RESTITUTION")
RM_STOP_PREFIX = "nvidia_rs: gp104 rm runtime stop generation=0 rc="
RM_STOP = RM_STOP_PREFIX + "0"
RM_ARMED = "Rust PCI/DMA preparation complete; runtime engines armed for first open"
RM_HOLD = [1, 0x21, 0x23, 0x2b, 0x2f, 0x3f, 0x7f]
RM_RESTORE_STEPS = (None, "ACCES_GPU", "PROPRIETE_PCI", "GENERATION_AVANT", "RESERVATION",
                    "DECHARGEMENT_FIRMWARE", "PREUVE_PMU", "LISTES_SUSPENDUES", "DRAIN_PCI",
                    "LIBERATION_RESERVATION", "RESTITUTION_LISTES", "GENERATION_APRES",
                    "FIN_PCI", "INVENTAIRE_FINAL")
RM_SAMPLE_WORDS = ("PFB_2008", "PMU_10A3C0", "PMU_10A3C4", "PMU_CPUCTL", "PMU_DMACTL",
                   "PMU_10A04C", "PMU_HWCFG", "PMU_10AC08", "REG_21644", "SEC2_HWCFG",
                   "SEC2_CPUCTL", "SEC2_DMACTL")
RM_RESTORE_WORDS = RM_SAMPLE_WORDS + (
    "WPR_POSITION", "VPR_POSITION", "WPR_DROITS_0", "WPR_DROITS_1", "WPR1_DEBUT", "WPR1_FIN",
    "WPR2_DEBUT", "WPR2_FIN", "VPR_DEBUT", "VPR_FIN", "VPR_ETAT", "FWSEC_TAILLE", "FWSEC_BASE")


def rm_scrub_refusal(notes, result):
    """Recognize the SD-34 refusal at the next Cursors::capture, before its first walk."""
    def block(base, values):
        return [(base + i, value) for i, value in enumerate(values)]

    # Two complete passive walks precede the temporary seven-list hold.
    # Keep repeated keys in order. A third d18/d19 alone cannot prove this path.
    capture = [(0xd18, 0x08000000), (0xd19, 3),
               *block(0xdb0, [*range(1, 16), 0]), *block(0xdc0, range(4))]
    before = [
        *capture, *capture, *block(0xd10, RM_HOLD), (0xd17, 127), (0xd1a, 4096),
        (0xdf0, 1), (0xd4d, 4096), (0xd4c, 127),
        (0xd65, 0x40002121), (0xd6c, 0x40002121), (0xd6d, 0x40002121),
        (0xd6e, 0), (0xd6f, 0), (0xd7c, 0x40002121),
    ]
    # Scrub report, reverse mask readbacks, no pending restoration and
    # successful window close. No cursor walk follows the rejected echo.
    if len(notes) < 2:
        return
    echo = notes[-2][1]
    if _pri_bad(echo) or echo & 15 <= 5:
        return
    tail = [
        *block(0xe00, [1, 0, 0, 0, 0, 0x10, 0x10, 0x3002, 0x2a, 0x1ffffe04, 5,
                       0x40002121, 0, 0x1e00, 0x206001d3, 0x1e00, 0x686001d3]),
        *block(0xd50, [*RM_HOLD[-2::-1], 0, 0, 0, 0, 0]), (0xdf1, 0x35), (0xd5b, 1),
        (0xd18, echo), (0xd19, 3),
    ]
    keys = {k for k, _ in before + tail} | {0xd64, 0xd70, 0xd76}
    if (notes[-len(tail):] != tail or
            [(k, v) for k, v in notes[:-len(tail)] if k in keys or k >= 0xe00] != before):
        return
    result.update(RM_REFUS="CAPTURE_WPR_APRES_SCRUB", RM_WPR_ECHO_APRES_SCRUB=f"{echo:08x}",
                  RM_WPR_SELECTEUR_APRES_SCRUB=echo & 15, RM_SCRUB_PMC_RETOUR="CONFIRME",
                  RM_SCRUB_LISTES_RESTITUEES="7/7")


def rm_vpr_released(notes, after):
    """Match the two cold captures and the SD-34 release policy."""
    order = [*range(0xd28, 0xd2b), *range(0xd38, 0xd3b), 0xe00]
    samples = [(k, v) for k, v in notes if k in order]
    if [k for k, _ in samples] != order:
        return False
    before = tuple(v for _, v in samples[:3])
    if (before != tuple(v for _, v in samples[3:6])
            or any(_pri_bad(v) or v & 3 != i for words in (before, after) for i, v in enumerate(words))
            or not before[2] & 0x10 or before[0] >> 4 > before[1] >> 4 or after[2] & 0x10):
        return False
    return (before[:2] == after[:2]
            or (before[2] == 0x3a and after == (0x00ff0000, 1, 0x2a)
                and before[0] != after[0] and before[1] != after[1]))


def rm_scrub_quarantine(notes, result, position):
    """Keep the original sample error separate from the final quarantine status."""
    hold = [*enumerate(RM_HOLD, 0xd10), (0xd17, 127), (0xd1a, 4096),
            (0xd4d, 4096), (0xd4c, 127), (0xe00, 1)]
    stopped = [(0xd76, 2), (0xd58, 0xffffff8c), (0xd59, 7), (0xd5a, 0)]
    # A reverse-mask write, an extra report or a later window close contradicts this path.
    keys = {k for k, _ in hold} | {0xd76, 0xdf1}
    rows = [(k, v) for k, v in notes if k in keys or 0xd50 <= k <= 0xd5b or k >= 0xe00]
    if (rows[:len(hold)] != hold or notes[-4:] != stopped
            or [k for k, _ in rows[-20:-4]] != list(range(0xe01, 0xe11))):
        return
    data = rows[len(hold):-20]
    w = dict(rows)
    if (len(w) != len(rows) or any(k < 0xe00 for k, _ in data) or w[0xe0c] != 1
            or any(w[k] != 0xffffffff for k in (0xe08, 0xe09, 0xe0a, 0xe0f, 0xe10))):
        return
    pmc = w[0xe0b]
    result.update(RM_SCRUB_QUARANTAINE="OUI", RM_SCRUB_LISTES_RESTITUEES="0/7",
                  RM_SCRUB_PMC_LU="INDISPONIBLE" if _pri_bad(pmc) else f"{pmc:08x}",
                  RM_SCRUB_RC=_signed_i32(w[0xe01]),
                  RM_SCRUB_ERR_KIND=w[0xe02])
    # At HALT the callback failed before the register diagnostics. Older modules
    # read a retired Falcon here. Neither PRI faults nor absent words identify why.
    phase = {(-5, 7): 0, (0, 0): 1}.get((result["RM_SCRUB_RC"], w[0xe02]))
    if phase is None or w[0xe03] or (phase and pmc != 0x40002121):
        return
    echoes = [0xeb0, 0xeb2, 0xeb1, 0xeb3]
    reason = w.get(0xec1)
    names = (None, "LECTURE_CA8_AVANT", "CURSEURS", "LECTURE_CA8_APRES", "CA8_INSTABLE",
             "PROPRIETE", "BASE_CA8_ABSENTE", "LIBERATION", "VPR_INSTABLE_APRES_PMC")
    if reason is None:
        # A legacy, complete HALT walk locates the failed check only as a group.
        if (phase == 0 and [k for k, _ in data] == echoes[:2] and w[0xeb2] == position
                and not _pri_bad(w[0xeb0])):
            result["RM_REFUS"] = "CONTROLE_PROTECTIONS_APRES_HALT"
        return
    rc = _signed_i32(w.get(0xec2, 0))
    if (not 0 < reason < len(names) or w.get(0xec0) != phase or rc >= 0
            or reason in (4, 6, 7, 8) and rc != -116 or reason == 8 and phase != 1):
        return
    # The first range read precedes the walk. A cursor failure can occur
    # before its initial echo, or after it but before the full turn completes.
    count = 2 * phase
    if reason == 2:
        count += int(0xeb0 + phase in w)
    elif reason > 2:
        count += 2
    order = [*echoes[:count], 0xec0, 0xec1, 0xec2]
    if reason >= 2:
        order += [0xec3, 0xec4]
    if reason >= 4:
        order += [0xec5, 0xec6]
    if reason >= 3:
        order += range(0xec7, 0xed0)
    if reason == 7:
        order.append(0xed0)
    if ([k for k, _ in data] != order or any(_pri_bad(w[k]) for k in echoes[:count:2])
            or any(w[k] != position for k in echoes[1:count:2])):
        return
    detail = {}
    for key, name in ((0xec3, "AVANT"), (0xec5, "APRES")):
        if key in w:
            size, base = w[key], w[key + 1]
            absent = size & 0xffff == 0
            if _pri_bad(size) or (base != 0xffffffff if absent else _pri_bad(base)):
                return
            detail["RM_CA8_" + name] = f"{size:08x} " + ("BASE_NON_LUE" if absent else f"{base:08x}")
    if reason >= 4:
        changed = (w[0xec3], w[0xec4]) != (w[0xec5], w[0xec6])
        if (reason == 4) != changed or (reason >= 6 and (reason == 6) != (w[0xec3] & 0xffff == 0)):
            return
    if reason >= 3:
        for start, n, mask, name in ((0xec7, 6, 15, "WPR"), (0xecd, 3, 3, "VPR")):
            raw = [w[start + i] for i in range(n)]
            if any(_pri_bad(v) or v & mask != i for i, v in enumerate(raw)):
                return
            detail[f"RM_{name}_RELEVE"] = " ".join(f"{v:08x}" for v in raw)
    if reason in (7, 8):
        # Only the active fields can be recomputed from this sample alone.
        active = (w[0xecf] & 0x10, w[0xec9] >> 4 <= w[0xeca] >> 4, w[0xecb] >> 4 <= w[0xecc] >> 4,
                  (w[0xec7] | w[0xec8]) & 0xff0)
        if reason == 8 and (any(active) or not rm_vpr_released(notes, (w[0xecd], w[0xece], w[0xecf]))):
            return
    if reason == 7:
        flags = ("POSITIONS", "VPR_VERROUILLEE", "WPR1_ACTIVE", "WPR2_ACTIVE", "PERMISSIONS_ACTIVES",
                 "DEMARRAGE_INVALIDE", "WPR1_MODIFIEE", "DEBUT_VPR_MODIFIE", "FIN_VPR_MODIFIEE",
                 "PLAGE_CA8_MODIFIEE")
        mask = w[0xed0]
        if (not 0 < mask < 1 << len(flags)
                or any(bool(mask & (1 << bit)) != bool(value) for bit, value in enumerate(active, 1))):
            return
        detail["RM_LIBERATION_MASQUE"] = f"{mask:08x}"
        detail["RM_LIBERATION_REFUS"] = ",".join(s for i, s in enumerate(flags) if mask & (1 << i))
    result.update(RM_REFUS="CONTROLE_PROTECTIONS_APRES_" + ("PMC" if phase else "HALT"),
                  RM_PROTECTION_MOTIF=names[reason], RM_PROTECTION_RC=rc, **detail)


def rm_scrub_wpr(notes, result, *, quarantine=False, live=False):
    """Validate the new echo witnesses against the initial and subsequent captures."""
    # Older archives can lack the VPR witnesses. A partial set is never valid.
    vpr = live or any(0xed1 <= k <= 0xed6 for k, _ in notes)
    order = [0xd18, 0xd19, 0xd18, 0xd19, 0xe00, 0xeb0, 0xeb2, 0xeb1, 0xeb3,
             *(range(0xed1, 0xed7) if vpr else ()),
             *range(0xe01, 0xe11), 0xd5b, 0xd18, 0xd19, 0xeb4]
    selected = [(k, v) for k, v in notes if k in order or k == 0xd76 or 0xeb0 <= k <= 0xedf]
    result["RM_WPR_REVALIDATION"] = "NON_CONFIRMEE"
    keys = [k for k, _ in selected]
    if keys[:5] != order[:5]:
        return False
    values = [v for _, v in selected]
    position = values[0] & 15
    if (position > 5 or any(map(_pri_bad, values[:2])) or values[:2] != values[2:4]
            or values[4] != 1):
        return False
    if quarantine:
        rm_scrub_quarantine(notes, result, position)
    # A failed walk can still emit the scrub error report and quarantine
    # notes. Keep the valid prefix without inferring the missing readbacks.
    for i, name in ((5, "HALT"), (7, "APRES_PMC")):
        if len(keys) <= i or keys[i] != order[i] or _pri_bad(values[i]):
            return False
        result[f"RM_WPR_ECHO_{name}"] = f"{values[i]:08x}"
        if len(keys) <= i + 1 or selected[i + 1] != (order[i + 1], position):
            return False
        result[f"RM_WPR_POSITION_RESTITUEE_{name}"] = position
    if keys != order:
        return False
    status = dict(selected)
    if (status[0xd5b] != 1 or status[0xeb4] != 1 or status[0xd18] & 15 != position
            or status[0xd19] & 3 != values[1] & 3 or status[0xe08] & 3 != 2
            or status[0xe09] & 15 != 4 or status[0xe0a] & 15 != 5
            or any(_pri_bad(status[k]) for k in (0xd18, 0xd19, 0xe05, 0xe08, 0xe09, 0xe0a))
            or any(status[k] for k in (0xe01, 0xe02, 0xe03, 0xe0c))
            or not status[0xe05] & 0x10 or status[0xe08] & 0x10
            or status[0xe0a] >> 4 >= status[0xe09] >> 4 or status[0xe0b] != 0x40002121):
        return False
    if vpr:
        start = notes.index((0xeb3, position))
        if [k for k, _ in notes[start:start + 8]] != [0xeb3, *range(0xed1, 0xed7), 0xe01]:
            return False
        halt = tuple(status[k] for k in range(0xed1, 0xed4))
        pmc = tuple(status[k] for k in range(0xed4, 0xed7))
        if halt != pmc or pmc[2] != status[0xe08] or not rm_vpr_released(notes, pmc):
            return False
        result.update(RM_VPR_HALT=" ".join(f"{v:08x}" for v in halt),
                      RM_VPR_APRES_PMC=" ".join(f"{v:08x}" for v in pmc),
                      RM_VPR_REVALIDATION="CONFIRMEE")
    result["RM_WPR_REVALIDATION"] = "CONFIRMEE"
    return True


def rm_return_changes(words, rc, *, protection_only=False):
    """Decode one complete report_changes sequence, or reject it as a whole."""
    if words and (len(words) % 2 or rc != -116):
        return None
    detail = {}
    previous = -1
    for i in range(0, len(words), 2):
        before = re.fullmatch(r"bringup note 4c5202([0-9a-f]{2}) ([0-9a-f]{8})", words[i])
        after = re.fullmatch(r"bringup note 4c5203([0-9a-f]{2}) ([0-9a-f]{8})", words[i + 1])
        if not before or not after or before[1] != after[1] or before[2] == after[2]:
            return None
        index = int(before[1], 16)
        if protection_only and index < len(RM_SAMPLE_WORDS):
            return None
        # The second comparison only runs if the first one matched.
        if not previous < index < len(RM_RESTORE_WORDS) or 0 <= previous < len(RM_SAMPLE_WORDS) <= index:
            return None
        detail["RM_ECART_" + RM_RESTORE_WORDS[index]] = f"{before[2]} {after[2]}"
        previous = index
    return detail


def rm_teardown_errno(rows):
    """Match the PCI worker's failure to the final join of this generation."""
    if len(rows) != 2:
        return None
    failed = re.fullmatch(re.escape(f"nvidia_rs {BDF}: nvidia_rs: ") +
                          r"runtime worker teardown failed \((-[1-9][0-9]{0,3})\); GPU session quarantined",
                          rows[0])
    if not failed or int(failed[1]) < -4095 or rows[1] != RM_STOP_PREFIX + failed[1]:
        return None
    return failed[1]


def rm_quarantined_stop(tail, context, result, *, wpr_return, extension_passed=None):
    """Preserve verified kernel milestones even when the last close fails."""
    rc = rm_teardown_errno(tail[-2:])
    if rc is None or ((wpr_return or extension_passed is not None) and len(tail) == 2):
        return

    # run-gOstfP1b predates the stage and difference notes. Once any
    # diagnostic appears, the exact stage and matching errno are mandatory.
    detail = dict(wpr_return)
    if len(tail) > 2:
        stage = re.fullmatch(r"bringup note 4c5201([0-9a-f]{2}) ([0-9a-f]{8})", tail[-3])
        if not stage or _signed_i32(int(stage[2], 16)) != int(rc):
            return
        step = int(stage[1], 16)
        if not 0 < step < len(RM_RESTORE_STEPS):
            return
        words = tail[:-3]
        # The second PRAMIN pass is still in the parked stage, but follows
        # any WPR realignment. A later stage requires both success words.
        if extension_passed is not None and extension_passed != (step > 7):
            return
        if "RM_EXTENSION_RC" in result:
            if step != 7 or words or int(rc) != result["RM_EXTENSION_RC"]:
                return
        elif wpr_return and step <= 7:
            return
        detail["RM_RESTITUTION_ETAPE"] = RM_RESTORE_STEPS[step]
        # A refused PMU receipt can carry the two final reset observations.
        # They precede the parked-list comparison and have no baseline here.
        if step == 6 and words:
            if len(words) != 2 or rc != "-116":
                return
            cpu = re.fullmatch(r"bringup note 4c520403 ([0-9a-f]{8})", words[0])
            dma = re.fullmatch(r"bringup note 4c520404 ([0-9a-f]{8})", words[1])
            if not cpu or not dma:
                return
            cpuctl, dmactl = int(cpu[1], 16), int(dma[1], 16)
            if _pri_bad(cpuctl) or _pri_bad(dmactl) or cpuctl & 2 or dmactl & 6:
                return
            detail.update(RM_PMU_CPUCTL_FIN=cpu[1], RM_PMU_DMACTL_FIN=dma[1])
            words = []
        # A disagreement at the start of the passive check rules out
        # realignment. These two words follow any protection differences.
        if step == 7 and len(words) >= 2 and rc == "-116":
            unload = re.fullmatch(r"bringup note 4c520502 ([0-9a-f]{8})", words[-2])
            parked = re.fullmatch(r"bringup note 4c520503 ([0-9a-f]{8})", words[-1])
            if unload and parked:
                a, b = int(unload[1], 16), int(parked[1], 16)
                if a == b or any(_pri_bad(v) or (v & 15) > 5 for v in (a, b)):
                    return
                detail.update(RM_WPR_ECHO_DECHARGEMENT=unload[1], RM_WPR_ECHO_SUSPENSION=parked[1])
                words = words[:-2]
        if words and step not in (7, 10):
            return
        changes = rm_return_changes(words, int(rc), protection_only="RM_WPR_ECHO_SUSPENSION" in detail)
        if changes is None:
            return
        detail.update(changes)

    result.update(RM_PUBLICATION="CONFIRMEE", RM_DESACTIVATION="CONFIRMEE", RM_RUNTIME_STOP="ECHEC",
                  RM_RESTITUTION="NON_CONFIRMEE", RM_QUARANTAINE="OUI", RM_KERNEL_RC=rc,
                  FECS_CONTEXT_BYTES=f"{context:#x}", BAR1_USERD="PASS", **detail)


def rm_reserve_window(notes, base, result):
    """Cross-check the earlier scrub window, distinct from final RM retirement."""
    hold = [*enumerate(RM_HOLD, 0xd10), (0xd17, 127), (0xd1a, 4096),
            (0xdf0, 1), (0xd4d, 4096), (0xd4c, 127), (0xe00, 1)]
    closed = [*enumerate([*RM_HOLD[-2::-1], 0, 0, 0, 0, 0], 0xd50),
              (0xdf1, 0x35), (0xd5b, 1), (0xeb4, 1)]
    ca8 = range(0xe0d, 0xe11)
    keys = {k for k, _ in hold + closed} | set(ca8)
    rows = [(k, v) for k, v in notes if k in keys]
    if (rows[:len(hold)] != hold or rows[-len(closed):] != closed
            or [k for k, _ in rows[len(hold):-len(closed)]] != list(ca8)):
        return False
    result["RM_SCRUB_LISTES_RESTITUEES"] = "7/7"
    w = dict(rows)
    start, end = fwsec_extent(w[0xe0f], w[0xe10])
    if (any(_pri_bad(w[k]) for k in ca8) or not start < end < base
            or (start, end) != fwsec_extent(w[0xe0d], w[0xe0e])):
        return False
    result["RM_FWSEC"] = f"[{start:#x},{end:#x})"
    return True


def rm_extension_error(rows, key, phase, result):
    """Return the number of failure notes consumed before the independent stop checks."""
    markers = [i for i, row in enumerate(rows) if row.startswith("bringup note 4c52061")]
    if len(markers) != 1:
        return 0
    index = markers[0]
    error = re.fullmatch(rf"bringup note 4c52{key:04x} ([0-9a-f]{{8}})", rows[index])
    if not error or not -4095 <= (rc := _signed_i32(int(error[1], 16))) < 0:
        return 0
    # probe_extension ends in verify_quiescent without a PMU echo. It may
    # report changed fields before the errno, never an unload echo conflict.
    changes = rm_return_changes(rows[:index], rc)
    if changes is None:
        return 0
    result.update(RM_EXTENSION_PRAMIN="ECHEC", RM_EXTENSION_ETAPE=phase, RM_EXTENSION_RC=rc, **changes)
    return index + 1


# Only the fixed 13 MiB Max-Q placement is eligible. Both updates must
# report a transition on list 0, even when the final state is empty.
RM_PFIFO_LOADED = (0x1fec20, 2)
RM_PFIFO_EMPTY = (0x1fec10, 0)
RM_PFIFO_PREFIXES = tuple(f"bringup note 4c5206{n:x}" for n in range(3, 15)) + ("bringup note 4c5207",)
RM_IMAGE_KEYS = range(0x647, 0x650)
RM_IMAGE_ZONES = (
    None, "CANAL_TSG", "LIAISON_GR", "GEOMETRIE_GR", "MAIN", "COPIE_GR",
    "COMPTE_NON_NULS", "SIGNATURE", "INSTANCE", "PTE_GLOBAUX_GR", "PTE_GROUPE",
    "PTE_GPFIFO", "RAMFC", "USERD", "ANNEAU_GPFIFO", "SEUIL_NON_NULS",
)
RM_IMAGE_TYPES = (None, "DIFFERENCE", "LECTURE_INDISPONIBLE", "METADONNEE", "REFERENCE_INDISPONIBLE")
# Buffer VA, VRAM and mapped bytes on the fixed 13 MiB layout. The copy
# comparison ends at MAIN's actual length, before the final page's padding.
RM_IMAGE_PTES = {
    9: ((0x100200000, 0x1fe74a000, 0x3000), (0x100210000, 0x1fe72a000, 0x20000),
        (0x100400000, 0x1fe31a000, 0x410000)),
    10: ((0x100000000, 0x1fe22c000, 0xec000),),
    11: ((0x200400000, 0x1fe22a000, 0x2000),),
}
# The static post-execution subset checked by verify_image. GP_GET,
# Get and Put are live counters and cannot cause an IMAGE_APRES mismatch.
RM_IMAGE_WORDS = {
    8: {0x200: 0xfe229c00, 0x204: 1, 0x210: 4, 0x214: 1, 0xac: 0},
    12: {8: 0xfec40000, 12: 1, 0x48: 0x00400000, 0x4c: 0x000a0002, 0x84: 0x20400000,
         0x94: 0x30000001, 0x9c: 0x100, 0xe4: 0, 0xe8: 0, 0xf4: 0, 0xf8: 0x10003080},
}
RM_EXEC_KEYS = range(0x650, 0x65c)
RM_FIFO_OBSERVATIONS = range(0x670, 0x691)
RM_ENGINE_KEYS = range(0x691, 0x6a1)
RM_USERD_KEYS = range(0x6a1, 0x6ab)
RM_BAR1_KEYS = range(0x6ab, 0x6b3)
RM_L2_KEYS = range(0x6b3, 0x6b6)
RM_VIEW_KEYS = range(0x6b6, 0x6d1)
RM_RETIRE_KEYS = range(0x6d1, 0x6e4)
RM_INTERNAL_ACTIVE = range(0x700, 0x714)
RM_INTERNAL_SUSPENDED = range(0x714, 0x728)
RM_RESIDENT_KEYS = range(0x728, 0x733)
RM_TARGET_KEYS = tuple(range(0x733, 0x738))
RM_TARGET_FIELDS = ("SUSPENDU", "APRES_PREEMPTION", "APRES_EVICTION", "AVANT_DRAINAGE", "APRES_DRAINAGE")
RM_CE_COPY_KEYS = tuple(range(0x740, 0x74c))
RM_CE_INIT_KEYS = tuple(range(0x74c, 0x750))
RM_SM61_KEYS = tuple(range(0x750, 0x760))
RM_SM61_DMA_TAIL_KEYS = tuple(range(0x76a, 0x76e))
RM_CONTEXT_PREFIX_KEYS = (0x76f, 0x770, 0x771)
RM_SM61_DMA_KEYS = (*RM_SM61_KEYS, *RM_SM61_DMA_TAIL_KEYS)
RM_SM61_DIAG_KEYS = tuple(range(0x760, 0x764))
RM_MMU_FAULT_KEYS = tuple(range(0x764, 0x76a))
RM_MMU_FAULT_TYPES = (
    "PDE", "PDE_SIZE", "PTE", "LIMIT", "UNBOUND_INST_BLOCK", "PRIV_VIOLATION",
    "RO_VIOLATION", "PITCH_MASK_VIOLATION", "WORK_CREATION", "UNSUPPORTED_APERTURE",
    "COMPRESSION_FAILURE", "UNSUPPORTED_KIND", "REGION_VIOLATION", "POISONED",
    "ATOMIC_VIOLATION", "UNKNOWN_15",
)
RM_SM61_THREADS = 257
RM_SM61_LEAD_GUARD = 64
RM_SM61_ACTIVE_END = RM_SM61_LEAD_GUARD + RM_SM61_THREADS
RM_SM61_GUARD_WORDS = 1024 - RM_SM61_THREADS
RM_SM61_END_LOW = 0x004082e8
RM_CE_INIT_FIELDS = ("PCE_MAP_LU", "PCE2LCE_LU", "GRCE_LU", "MAPPING_APPLIQUE_LU")
RM_CE_PCE2LCE_DEFAULT = 0x77777321


def _ce_expected_pce2lce(pce_map):
    mask = 0
    for i in range(8):
        if (pce_map >> i) & 1:
            mask |= 0x7 << (4 * i)
    return RM_CE_PCE2LCE_DEFAULT & mask
RM_CE_GRCE_DEFAULT = 0x00000009


def _rotl32(value, shift):
    return ((value << shift) | (value >> (32 - shift))) & 0xffffffff


def _rotr32(value, shift):
    return ((value >> shift) | (value << (32 - shift))) & 0xffffffff


def _ce_copy_expected_checksums(token):
    """Independent FNV-1a-32 digests matching gp104_residency::execute pattern_a/pattern_b."""
    h0 = h1 = 0x811c9dc5
    t_a = _rotl32(token, 7)
    t_b = _rotr32(token, 5)
    for idx in range(1024):
        a = (t_a ^ ((idx * 0x9e3779b1) & 0xffffffff) ^ 0x51a73c9d) & 0xffffffff
        b = (t_b ^ ((idx * 0x85ebca6b) & 0xffffffff) ^ 0xc2b2ae35) & 0xffffffff
        if b == a:
            b ^= 1
        for byte in a.to_bytes(4, "little"):
            h0 = ((h0 ^ byte) * 0x01000193) & 0xffffffff
        for byte in b.to_bytes(4, "little"):
            h1 = ((h1 ^ byte) * 0x01000193) & 0xffffffff
    return h0, h1
def _sm61_expected_values(token):
    """Independent FNV-1a-32 digests matching gp104_residency::compute::pascal_sm61."""
    delta = (_rotr32(token, 9) ^ 0x80000001) | 1
    qmd_payload = ((token ^ 0x5a3c96a4) & 0x7ffffffe) | 2
    t_in = _rotl32(token, 5)
    h_in = h_act = h_grd = 0x811c9dc5
    for idx in range(1024):
        inp = (t_in ^ ((idx * 0x9e3779b1) & 0xffffffff) ^ 0x243f6a88) & 0xffffffff
        s = (inp + delta) & 0xffffffff
        g = (_rotl32(inp, 13) ^ 0xa5a55a5a) & 0xffffffff
        if g == s:
            g ^= 1
        for byte in inp.to_bytes(4, "little"):
            h_in = ((h_in ^ byte) * 0x01000193) & 0xffffffff
        if RM_SM61_LEAD_GUARD <= idx < RM_SM61_ACTIVE_END:
            for byte in s.to_bytes(4, "little"):
                h_act = ((h_act ^ byte) * 0x01000193) & 0xffffffff
        else:
            for byte in g.to_bytes(4, "little"):
                h_grd = ((h_grd ^ byte) * 0x01000193) & 0xffffffff
    return delta, qmd_payload, h_act, h_grd, h_in


RM_USERD_END = (1, 1, 0x00402030, 0x00402030)
RM_RESIDENT_VIEWS = ((0, 1, 0, 0), RM_USERD_END, (0, 1, 0, 0))
RM_COUNTERS_END = (RM_USERD_END[0], *RM_USERD_END[2:])
RM_CE_COPY_END_LOW = 0x0040209c
RM_CE_COPY_USERD_END = (1, 1, RM_CE_COPY_END_LOW, RM_CE_COPY_END_LOW)
RM_CE_COPY_RESIDENT_VIEWS = ((0, 1, 0, 0), RM_CE_COPY_USERD_END, (0, 1, 0, 0))
RM_CE_COPY_COUNTERS_END = (RM_CE_COPY_USERD_END[0], *RM_CE_COPY_USERD_END[2:])
RM_SM61_USERD_END = (1, 1, RM_SM61_END_LOW, RM_SM61_END_LOW)
RM_SM61_RESIDENT_VIEWS = ((0, 1, 0, 0), RM_SM61_USERD_END, (0, 1, 0, 0))
RM_SM61_COUNTERS_END = (RM_SM61_USERD_END[0], *RM_SM61_USERD_END[2:])


def rm_userd_end(ce_copy=False, sm61=False):
    return RM_SM61_USERD_END if sm61 else RM_CE_COPY_USERD_END if ce_copy else RM_USERD_END


def rm_resident_views(ce_copy=False, sm61=False):
    return RM_SM61_RESIDENT_VIEWS if sm61 else RM_CE_COPY_RESIDENT_VIEWS if ce_copy else RM_RESIDENT_VIEWS


def rm_counters_end(ce_copy=False, sm61=False):
    return RM_SM61_COUNTERS_END if sm61 else RM_CE_COPY_COUNTERS_END if ce_copy else RM_COUNTERS_END
RM_L2_STEPS = ("NON_TENTEE", "VERIFICATION_TRADUCTION", "BARRIERE", "TOPOLOGIE",
               "NETTOYAGE", "INVALIDATION", "RELECTURE_TRADUCTION", "TERMINEE")
RM_USERD_FIELDS = (
    "USERD_COMPARAISONS", "USERD_DERNIER_TOUR", "PREMIER_SIGNAL_NS", "PREMIER_GET_PRAMIN_NS",
    "PREMIER_GET_BAR1_NS", "USERD_DERNIERE_COMPARAISON_NS", "USERD_GET_PRAMIN_AVANT",
    "USERD_GET_BAR1", "USERD_GET_PRAMIN_APRES", "USERD_TRANSITIONS",
)
RM_ENGINE_FIELDS = (
    "PMC_AVANT", "PMC_ACTIF", "PBDMA0_INTR_EN0_AVANT", "PBDMA1_INTR_EN0_AVANT",
    "PBDMA0_INTR0_ACTIF", "PBDMA1_INTR0_ACTIF", "PBDMA0_INTR_EN0_APRES", "PBDMA1_INTR_EN0_APRES",
    "CE0_RETRAIT", "CE1_RETRAIT", "PMC_ARRET", "PMC_CONFIRME",
    "PBDMA0_INTR0_FINAL", "PBDMA1_INTR0_FINAL", "PBDMA0_INTR1_FINAL", "PBDMA1_INTR1_FINAL",
)
RM_PFIFO_WORDS = (
    0x1fe21c, 0x1fe229, 0x1fe22a, 0x1fe22c,  # instance, root, GPFIFO, promoted group pages
    0, 0,                                    # CHID, TSG
    *RM_PFIFO_LOADED, *RM_PFIFO_EMPTY,       # current buffer page and length at each update
    0, 0, 0x7f, 0,                           # vacant CCSR, all lists suspended, PCI drain
)

# 0x643 records the first failed operation. Only GR_APRES follows the
# channel observations. Older modules emit just 0x63f or 0x640..642, 0x63f.
RM_PFIFO_STEPS = (
    None, "GR_AVANT", "PROPRIETAIRE", "SAUVEGARDE_GR", "TAMPONS", "ALLOCATEUR", "CONTROLE_ENTREE",
    "REPOS_INITIAL", "ROUTES_CE", "GROUPE_MAIN", "ANNEAU", "MAPPAGES", "CANAL", "PROMOTION",
    "CONTROLE_PREPARE", "IMAGE_AVANT", "LISTE_INITIALE", "VACANCE_AVANT", "LIAISON_CCSR", "CCSR_LIE",
    "PREPARATION_CHARGEMENT", "SOUMISSION_CHARGEMENT", "EVENEMENT_CHARGEMENT", "VERIFICATION_CHARGEMENT",
    "PREEMPTION", "CCSR_APRES_PREEMPTION", "PREPARATION_RETRAIT", "SOUMISSION_RETRAIT", "EVENEMENT_RETRAIT",
    "VERIFICATION_RETRAIT", "REPOS_PBDMA", "DELIAISON_CCSR", "VACANCE_APRES", "ROUTES_APRES",
    "CONTROLE_ET_DRAINAGE", "IMAGE_APRES", "CONTROLE_RETRAIT", "EFFACEMENT_LISTE", "EFFACEMENT_TABLES",
    "CONTROLE_FINAL", "ALLOCATEUR_FINAL", "GENERATION", "EFFACEMENT_GR", "GR_APRES",
    "EXEC_ALLOCATION", "EXEC_PREPARATION", "EXEC_GP_PUT", "EXEC_ACTIVATION",
    "EXEC_ATTENTE", "EXEC_SUSPENSION", "EXEC_RELECTURE", "EXEC_EFFACEMENT", "EXEC_CONFIG_FIFO",
    "CONTROLE_MOTEURS", "ACTIVATION_MOTEURS", "INTERRUPTION_PBDMA", "REPOS_MOTEURS",
    "ARRET_MOTEURS", "VERIFICATION_ARRET",
)


def rm_engine_sizes(stage, fifo_size):
    """Lengths of the Window prefix at the first failed operation."""
    # Each lane pair is emitted as a whole. A failed register read can
    # prevent the next pair, including the first mask before GP_PUT.
    if stage is None or stage in (50, 51) or 33 <= stage <= 42:
        return (16,)
    if stage in (53, 54):
        return (0, 1) if stage == 53 else (1, 2)
    if stage == 55:
        return {9: (2, 4, 6, 8), 14: (6,), 33: (6, 8)}[fifo_size]
    if stage in (56, 57, 58):
        return {56: (8, 10), 57: (10,), 58: (10, 11, 12, 14, 16)}[stage]
    if 17 <= stage <= 23:
        return (2,)
    if 24 <= stage <= 32:
        # Vacancy is checked on both sides of the stop.
        return (8, 16) if stage == 32 else (8,)
    if stage == 46:
        return (2,) if fifo_size == 4 else (2, 4)
    if stage == 47:
        return (4,)
    if stage in (48, 49):
        return {9: (4, 6), 14: (4, 6), 33: (6, 8)}[fifo_size]
    return ()


def rm_engine_observations(values, keys, *, stage, fifo_size):
    """Keep ordered partial observations on refusal. Only a full stop can pass."""
    # Earlier execute refusals and failures before Window::start have
    # no engine record. They cannot establish successful execution.
    if not keys and stage is not None and stage <= 52:
        return {}
    if (len(keys) not in rm_engine_sizes(stage, fifo_size)
            or keys != tuple(RM_ENGINE_KEYS[:len(keys)]) or any(_pri_bad(values[k]) for k in keys)):
        return None
    if stage is None or values.get(0x6d6, 0):
        # GR stays enabled. Both CEs must be powered in the active sample.
        # A post-drain observation also requires both shutdown readings,
        # even if the subsequent USERD read or erase failed.
        if (len(keys) != len(RM_ENGINE_KEYS) or values[0x692] != 0x400071e1
                or any(values[k] != 0x40007121 for k in (0x691, 0x69b, 0x69c))
                or any(values[k] & 0x8000e000 for k in (0x699, 0x69a))
                or any(values[0x693 + lane] != values[0x697 + lane] for lane in (0, 1))
                or any(values[k] for k in (0x695, 0x696, 0x69d, 0x69e, 0x69f, 0x6a0))):
            return None
    fields = {"RM_PFIFO_" + name: f"{values[k]:08x}" for k, name in zip(keys, RM_ENGINE_FIELDS)}
    for lane in (0, 1):
        if 0x695 + lane in keys:
            # Intersection with the initial mask only. No observation
            # establishes its value between the two register reads.
            masked = values[0x695 + lane] & values[0x693 + lane]
            fields[f"RM_PFIFO_PBDMA{lane}_INTR0_ACTIVEES"] = f"{masked:08x}"
    return fields


def rm_bar1_observations(values, stage, *, resident=False):
    """Validate the second USERD pair and the history of BAR1 leading PRAMIN."""
    unseen = 0xffffffff
    samples, _, _, pramin, bar1, elapsed, before, via_bar1, after, transitions = (
        values[k] for k in RM_USERD_KEYS)
    get, put, gaps, first, converged, pending, first_window, window = (values[k] for k in RM_BAR1_KEYS)
    bracket = before, via_bar1, after
    # This pair follows _nv027839rm and is valid only on GP_PUT == GP_GET.
    # The independent four-word views can also include data while pending.
    # Only the saved 0x1700 words are PRI registers.
    if any((pointer == unseen) != (via_bar1 == 0) for pointer in (get, put)):
        return None
    if (_pri_bad(window) or pending > samples or (get != put and not pending)
            or (get == put and pending == samples) or (via_bar1 and bar1 > elapsed)
            or ((before or after or transitions) and pramin > elapsed)
            or gaps + transitions > samples or elapsed > values.get(0x684, unseen)):
        return None
    if gaps:
        if (_pri_bad(first_window) or not bar1 <= first <= elapsed
                or (gaps == 1 and bracket == (0, 1, 0) and (first, first_window) != (elapsed, window))):
            return None
        if converged != unseen:
            if not first <= pramin <= converged <= elapsed or gaps + transitions >= samples:
                return None
        elif (stage is None and not resident) or bracket == (1, 1, 1):
            return None
    elif (first, converged, first_window) != (unseen,) * 3 or bracket == (0, 1, 0):
        return None
    if stage is None and (get != put or (not transitions and not gaps and bar1 < pramin)):
        return None

    # A single comparison or an interrupted wait cannot establish persistence.
    # This describes the sampled GP_GET values alone, never engine retirement.
    if before > via_bar1 or before > after:
        state = "INDETERMINEE"
    elif not gaps:
        state = "AUCUNE_OBSERVEE"
    elif converged != unseen:
        state = "TRANSITOIRE"
    elif resident:
        state = "PERSISTANTE_AUX_SONDAGES"
    elif (stage == 48 and _signed_i32(values[0x63f]) == -110 and gaps >= 2
          and values.get(0x6b4, 0) in (0, 7)
          and bracket == (0, 1, 0) and pramin == unseen
          and values.get(0x660) == 0 and values.get(0x661) == 1
          and (values.get(0x683) == 50_000 or values.get(0x684, 0) >= 50_000_000)):
        state = "PERSISTANTE_AUX_SONDAGES"
    else:
        state = "INDETERMINEE"

    def word(raw):
        return "NON_OBSERVE" if raw == unseen else f"{raw:08x}"

    return dict(RM_PFIFO_BAR1_GET=word(get), RM_PFIFO_BAR1_PUT=word(put), RM_PFIFO_USERD_ECARTS_010=gaps,
                RM_PFIFO_USERD_PREMIER_ECART_NS="NON_OBSERVE" if first == unseen else first,
                RM_PFIFO_USERD_CONVERGENCE_NS="NON_OBSERVE" if converged == unseen else converged,
                RM_PFIFO_BAR1_ATTENTES_GET_PUT=pending, RM_PFIFO_PRAMIN_FENETRE_PREMIER_ECART=word(first_window),
                RM_PFIFO_PRAMIN_FENETRE_DERNIERE=word(window), RM_PFIFO_USERD_DIVERGENCE=state)


def rm_l2_observations(values, stage, *, resident=False, ce_copy=False, sm61=False):
    """A completed L2 operation still needs a fresh, independent USERD comparison."""
    poll, phase, ltc = (values[k] for k in RM_L2_KEYS)
    if phase >= len(RM_L2_STEPS) or bool(poll) != bool(phase) or ltc != (8 if phase >= 4 else 0):
        return None
    if phase:
        samples, last, signal, pramin, bar1, elapsed, before, via_bar1, after, _ = (
            values[k] for k in RM_USERD_KEYS)
        get, put, gaps, _, converged, pending, _, _ = (values[k] for k in RM_BAR1_KEYS)
        # Both triggering brackets had the final pair and the signal.
        # Neither first advance nor first signal can trigger the second
        # bracket, so it must have been one of the periodic comparisons.
        # At poll 2 both comparisons must have triggered L2, even if
        # more gaps follow. With only two gaps the same ordering holds.
        # The signal is sampled before BAR1 on the first triggering poll.
        if (not 2 <= poll <= last or poll & (poll - 1) or gaps < 2 or signal > elapsed
                or ((poll == 2 or gaps == 2) and signal > bar1) or pending > samples - 2):
            return None
        # A failed operation can also surface at re-suspension. Neither a
        # timeout there nor completion at the trigger poll proves convergence.
        if phase < 7 and (stage not in (48, 49, 55) or last != poll):
            return None
        # Preserve evidence of a pointer regression on a later refusal.
        end_low = RM_SM61_END_LOW if sm61 else RM_CE_COPY_END_LOW if ce_copy else 0x00402030
        if (stage is None or last == poll) and (get != end_low or put != get):
            return None
        if last == poll and (stage is None or (before, via_bar1, after) != (0, 1, 0)
                             or (phase < 7 and pramin != 0xffffffff)):
            return None
        if stage is None and not resident and (signal > pramin or converged != elapsed or pending > samples - 3):
            return None
    return dict(RM_PFIFO_L2_TOUR=poll, RM_PFIFO_L2_ETAPE=RM_L2_STEPS[phase], RM_PFIFO_L2_LTC=ltc)


def rm_view_masks(views):
    """Bit order is GP_GET, GP_PUT, Get, Put. Each PRAMIN pair brackets BAR1."""
    gaps = transitions = 0
    for bit, (before, bar1, after) in enumerate(zip(*views)):
        if before != after:
            transitions |= 1 << bit
        elif before != bar1:
            gaps |= 1 << bit
    return gaps, transitions


def rm_userd_bracket(fields, phase, views):
    """Keep incomplete or out-of-range observations out of the report."""
    prefix = f"RM_PFIFO_USERD_{phase}_"
    for name, view in zip(("PRAMIN_AVANT", "BAR1", "PRAMIN_APRES"), views):
        if view[0] > 1 or view[1] != 1 or 0xffffffff in view[2:]:
            return False
        fields[prefix + name] = " ".join(f"{word:08x}" for word in view)
    stable, changing = rm_view_masks(views)
    fields[prefix + "ECARTS"] = f"{stable:x}"
    fields[prefix + "TRANSITIONS"] = f"{changing:x}"
    return True


def rm_retirement_observations(values, stage, fields, *, ce_copy=False, sm61=False):
    """A complete parked image cannot promote an expired wait or prove withdrawal."""
    token, park, first, last, eligible, retired, signal, *words = (values[k] for k in RM_RETIRE_KEYS)
    if (token & 0x80000001 != 1 or values.get(0x663, token) != token
            or (stage is None and values.get(0x655) != token)):
        return False
    # A missing read leaves a zero in its slot. A measured zero is
    # preserved as a mismatch, never confused with an absent sample.
    if (not 1 <= park <= 4 or (park < 2 and first) or (park < 4 and last)
            or (park >= 3 and first != token)):
        return False
    confirmed = park == 4 and last == token
    if (eligible or values[0x6c4]) and not confirmed:
        return False
    if stage in (48, 49):
        phases = (0,)
    elif stage is None or 35 <= stage <= 42 or stage == 51:
        phases = (4,)
    elif stage == 50:
        phases = (1, 2, 3)
    elif 24 <= stage <= 34 or stage in (56, 57, 58):
        phases = (0,)
    else:
        return False
    if (eligible != int(stage not in (48, 49)) or retired not in phases
            or (retired < 2 and any(words)) or (retired < 3 and signal)):
        return False
    if retired >= 2:
        views = tuple(tuple(words[i:i+4]) for i in (0, 4, 8))
        if not rm_userd_bracket(fields, "RETIRE", views):
            return False
        # The final signal is sampled only after all three views match.
        if retired >= 3 and views != (rm_userd_end(ce_copy, sm61),) * 3:
            return False
        if retired == 4 and signal != token:
            return False
    fields.update(
        RM_PFIFO_JETON_ATTENDU=f"{token:08x}",
        RM_PFIFO_SIGNAL_AVANT_IMAGE=f"{first:08x}" if park >= 2 else "NON_OBSERVE",
        RM_PFIFO_SIGNAL_APRES_IMAGE=f"{last:08x}" if park == 4 else "NON_OBSERVE",
        RM_PFIFO_IMAGE_SUSPENDUE="VERIFIEE" if park >= 3 else "NON_CONFIRMEE",
        RM_PFIFO_PREEMPTION_AUTORISEE="OUI" if eligible else "NON",
        RM_PFIFO_RELECTURE_APRES_DRAINAGE=("NON_TENTEE", "INCOMPLETE", "COMPTEURS_LUS",
                                          "COMPTEURS_ET_SIGNAL_LUS", "VERIFIEE")[retired],
        RM_PFIFO_SIGNAL_RELU_APRES_DRAINAGE=f"{signal:08x}" if retired >= 3 else "NON_OBSERVE",
        RM_PFIFO_IMAGE_APRES_DRAINAGE="VERIFIEE" if retired == 4 else "NON_CONFIRMEE",
    )
    return True


def rm_internal_observations(fields, phase, values, keys, views):
    """Attribute a lane only within its own stable bracket. Never establish completion."""
    poll, *words = (values[key] for key in keys)
    before, after = words[:5], words[14:]
    counters = (words[5:8], words[8:11])
    ramfc = words[11:14]
    # RAMFC is memory. A 0xbadxxxxx data word there is not a PRI error.
    if (poll != values[0x6a2] or before[0] != 0x801fe21c or after[0] != before[0]
            or 0xffffffff in ramfc or any(_pri_bad(w) for w in (*words[:11], *after))):
        return False
    prefix = f"RM_PFIFO_INTERNE_{phase}_"
    fields[prefix + "TOUR"] = poll
    for when, witness in (("AVANT", before), ("APRES", after)):
        names = ("INST", "PBDMA0_STATUT", "PBDMA0_CHID", "PBDMA1_STATUT", "PBDMA1_CHID")
        for name, value in zip(names, witness):
            fields[f"{prefix}{name}_{when}"] = f"{value:08x}"
    # The triplets are GP_GET, Get low and Put low. GP_FETCH is unrelated.
    for name, row in (("PBDMA0", counters[0]), ("PBDMA1", counters[1]), ("RAMFC", ramfc)):
        fields[prefix + name] = " ".join(f"{word:08x}" for word in row)

    fields[prefix + "CANAL_0"] = "NON_DEMONTRE"
    if before != after:
        return True
    _, status0, chid0, status1, chid1 = before
    # A TSG 0 indication alone does not identify CHID 0. Require a
    # valid channel word and a vacant second lane at both boundaries.
    if status0 & 0xffff == 0x3000 and chid0 & 0x2fff == 0x2000 and not status1 & 0xe000:
        lane = 0
    elif status1 & 0xffff == 0x3000 and chid1 & 0x2fff == 0x2000 and not status0 & 0xe000:
        lane = 1
    else:
        return True
    fields[prefix + "CANAL_0"] = f"PBDMA{lane}"

    def compare(pair, left, right):
        # Reuse the USERD masks, leaving the CPU's GP_PUT bit clear.
        mask = sum(bit for bit, a, b in zip((1, 4, 8), left, right) if a != b)
        fields[prefix + "ECARTS_" + pair] = f"{mask:x}"

    pramin, bar1, last = ([row[0], row[2], row[3]] for row in views)
    compare("PBDMA_BAR1", counters[lane], bar1)
    compare("PBDMA_RAMFC", counters[lane], ramfc)
    if pramin == last:
        compare("PBDMA_PRAMIN", counters[lane], pramin)
        compare("RAMFC_PRAMIN", ramfc, pramin)
    return True


def rm_resident_observations(values, stage, fields, *, ce_copy=False, sm61=False):
    """Authorize only the dedicated two-sample path, with separate RAMFC readbacks."""
    userd_end = rm_userd_end(ce_copy, sm61)
    counters_end = rm_counters_end(ce_copy, sm61)
    poll, timestamp, token, evicted, *rest = (values[k] for k in RM_RESIDENT_KEYS)
    eviction, drained, final = tuple(rest[:3]), rest[3], tuple(rest[4:])
    samples, last, signal, pramin, bar1, elapsed, _, _, _, transitions = (values[k] for k in RM_USERD_KEYS)
    get, put, gaps, first, converged, pending, first_window, window = (values[k] for k in RM_BAR1_KEYS)
    # Polls 1 and 2 trigger L2. Polls 4 and 8 must independently confirm
    # the active lane, packet end and signal before suspension starts.
    if ((samples, last, poll, gaps, transitions, pending) != (4, 8, 4, 4, 0, 0)
            or not signal <= bar1 <= first <= timestamp <= elapsed < 50_000_000
            or first_window != window
            or (pramin, converged) != (0xffffffff, 0xffffffff) or (get, put) != userd_end[2:]
            or tuple(values[k] for k in RM_L2_KEYS) != (2, 7, 8)
            or (values[0x6b6], values[0x6b7]) != (0xd, 0)
            or token & 0x80000001 != 1 or any(values.get(k, token) != token for k in (0x655, 0x663, 0x6d1))
            or (values[0x691], values[0x692]) != (0x40007121, 0x400071e1)
            or (0x683 in values and (values[0x683] != last or not elapsed <= values[0x684] < 50_000_000))
            or (stage not in (49, 55) and 0x6d1 not in values) or stage == 48):
        return False

    def resident_lane(phase, keys, ccsr):
        # rm_internal_observations has already checked both witnesses
        # around each triplet. The other lane's counters have no bearing.
        return (fields[f"RM_PFIFO_INTERNE_{phase}_CANAL_0"] == "PBDMA0"
                and values[ccsr] == 3 and values[ccsr + 4] == RM_PFIFO_LOADED[1]
                and (values[ccsr + 1], values[ccsr + 2]) == (values[keys[2]], values[keys[4]])
                and tuple(values[k] for k in keys[6:9]) == counters_end
                and not any(values[k] for k in keys[12:15]))

    if not resident_lane("ACTIF", RM_INTERNAL_ACTIVE, 0x679):
        return False
    if values.get(0x6d5) and (
            not resident_lane("SUSPENDU", RM_INTERNAL_SUSPENDED, 0x67e)
            or any(values[a] != values[b] for a, b in zip(RM_INTERNAL_ACTIVE[1:6], RM_INTERNAL_SUSPENDED[1:6]))):
        return False

    # The last active sample survives until the parked bracket completes.
    # On this path EngineInterrupt is entered only after fifo.after().
    if stage == 55 and 0x683 not in values:
        return False
    if stage in (49, 55) and values[0x6c4] != 1:
        if tuple(values.get(k) for k in (0x660, 0x661, 0x662)) != (0, 1, token):
            return False

    # At the failing operation, preserve a complete but unexpected
    # triplet. Unread triplets have all three slots zeroed together.
    retired = values.get(0x6d6, 0)
    if stage == 50:
        # finish() copies one and the same signal into progress and
        # retirement. Until that read completes neither can be present.
        if (0x662 in values) != (retired == 3) or (retired == 3 and values[0x662] != values[0x6d7]):
            return False
    past_eviction = stage is None or 31 <= stage <= 42 or stage in (50, 51, 56, 57, 58)
    if (evicted not in (0, 1) or drained not in (0, 1)
            or 0xffffffff in (*eviction, *final)
            or (not evicted and any(eviction)) or (not drained and any(final))
            or (stage != 30 and evicted != int(past_eviction))
            or (past_eviction and eviction not in ((0, 0, 0), counters_end))
            or (retired != 1 and drained != int(retired >= 2))
            or (retired == 4 and final != counters_end)):
        return False

    def triplet(read, words):
        return " ".join(f"{word:08x}" for word in words) if read else "NON_OBSERVE"

    fields.update(RM_PFIFO_MODE_PREEMPTION="PBDMA0_BAR1_RESIDENT",
                  RM_PFIFO_PREUVE_RESIDENTE_TOUR=poll, RM_PFIFO_PREUVE_RESIDENTE_NS=timestamp,
                  RM_PFIFO_PREUVE_RESIDENTE_JETON=f"{token:08x}",
                  RM_PFIFO_RAMFC_APRES_EVICTION=triplet(evicted, eviction),
                  RM_PFIFO_RAMFC_APRES_DRAINAGE=triplet(drained, final))
    return True


def rm_userd_views(values, stage, fifo_size, engine_size, has_retirement, internal, *, resident=False, ce_copy=False, sm61=False):
    """Keep the post-suspension observation separate from every in-budget witness."""
    gaps, transitions, *words = (values[k] for k in RM_VIEW_KEYS)
    active = tuple(tuple(words[i:i+4]) for i in (0, 4, 8))
    state = words[12]
    suspended = tuple(tuple(words[i:i+4]) for i in (13, 17, 21))
    if state not in (0, 1, 2) or (state != 1 and any(words[13:])):
        return None
    started = state or has_retirement
    if started and (fifo_size != len(RM_FIFO_OBSERVATIONS) or engine_size < 8 or stage == 55
                    or any(values[k] for k in (0x68c, 0x68d, 0x68f, 0x690, 0x695, 0x696))
                    or any(values[0x693 + lane] != values[0x697 + lane] for lane in (0, 1))):
        return None
    if stage == 48 and started and (
            _signed_i32(values[0x63f]) != -110 or values[0x6b4] not in (0, 7)
            or (values[0x683] != 50_000 and values[0x684] < 50_000_000)):
        return None
    # A timeout can still be followed by a diagnostic read. If suspension
    # itself fails, a read was only possible after in-budget agreement.
    target = rm_resident_views(ce_copy, sm61) if resident else (rm_userd_end(ce_copy, sm61),) * 3
    if stage == 49 and started and active != target:
        return None
    # Keep both brackets bound to the same mode through preemption.
    if stage is None or 24 <= stage <= 42 or stage in (50, 51, 56, 57, 58):
        if state != 1 or active != target or suspended != active:
            return None
    if (tuple(view[0] for view in active) != tuple(values[k] for k in (0x6a7, 0x6a8, 0x6a9))
            or (active[1][0] and active[1][2:] != (values[0x6ab], values[0x6ac]))):
        return None
    last_gaps, last_transitions = rm_view_masks(active)
    # The masks accumulate only completed active brackets. GP_PUT must
    # stay at one. A terminal regression can add a reverse GP_GET gap or
    # transition without incrementing the older forward-only counters.
    samples = values[0x6a1]
    if ((gaps | transitions) & ~0xd
            or last_gaps & ~gaps or last_transitions & ~transitions
            or bool(gaps & 1) != bool(values[0x6ad] or last_gaps & 1)
            or bool(transitions & 1) != bool(values[0x6aa] or active[0][0] > active[2][0])
            or (samples == 1 and (gaps, transitions) != (last_gaps, last_transitions))
            or (samples == 2 and (gaps & transitions) & ~(last_gaps | last_transitions))):
        return None
    fields = dict(RM_PFIFO_USERD_ECARTS_CUMULES=f"{gaps:x}",
                  RM_PFIFO_USERD_TRANSITIONS_CUMULEES=f"{transitions:x}",
                  RM_PFIFO_USERD_SUSPENSION=("NON_TENTEE", "TERMINEE", "LECTURE_REFUSEE")[state])
    if (not rm_userd_bracket(fields, "ACTIF", active)
            or (state == 1 and not rm_userd_bracket(fields, "SUSPENDU", suspended))
            or (has_retirement and not rm_retirement_observations(values, stage, fields, ce_copy=ce_copy, sm61=sm61))):
        return None
    # Old refusals may predate the internal observations. A new record
    # must cover exactly the USERD brackets that were read completely.
    if internal or stage is None or resident:
        expected = (*RM_INTERNAL_ACTIVE, *RM_INTERNAL_SUSPENDED) if state == 1 else tuple(RM_INTERNAL_ACTIVE)
        if (internal != expected or (state and not has_retirement)
                or not rm_internal_observations(fields, "ACTIF", values, RM_INTERNAL_ACTIVE, active)
                or (state == 1 and not rm_internal_observations(
                    fields, "SUSPENDU", values, RM_INTERNAL_SUSPENDED, suspended))):
            return None
    if resident and (active != target or not rm_resident_observations(values, stage, fields, ce_copy=ce_copy, sm61=sm61)):
        return None
    return fields


def rm_userd_observations(values, keys, *, stage, fifo_size, engine_size, ce_copy=False):
    """One indivisible record following the engine prefix, after the first complete comparison."""
    if not keys and stage is not None:
        # Legacy refusals, or a failure before any complete BAR1 sample.
        return {}
    split = keys.index(0x700) if 0x700 in keys else len(keys)
    keys, internal = keys[:split], keys[split:]
    # Newer modules append the five raw RAMFC_TARGET readings only once
    # erasure has completed. They never substitute for the resident proof
    # or the separate check of the final image at INSTANCE + 0xac.
    # The DMA page record is legal once, only after the complete SM61
    # record. A malformed tail must never fall back to the VRAM verdict.
    # A legacy DMA capture says nothing about an invalidate with MASTER
    # enabled. The optional readback is valid only on the complete record.
    has_prefix = internal[-len(RM_CONTEXT_PREFIX_KEYS):] == RM_CONTEXT_PREFIX_KEYS
    if has_prefix:
        internal = internal[:-len(RM_CONTEXT_PREFIX_KEYS)]
        if tuple(values[k] for k in RM_CONTEXT_PREFIX_KEYS) != (0x1fda00, 0x1fe200, 8):
            return None
    if any(k in RM_CONTEXT_PREFIX_KEYS for k in (*keys, *internal)):
        return None
    has_dma_ack = internal[-1:] == (0x76e,)
    if has_prefix and not has_dma_ack:
        return None
    if has_dma_ack:
        internal = internal[:-1]
    has_sm61_dma_stats = internal[-len(RM_SM61_DMA_KEYS):] == RM_SM61_DMA_KEYS
    if 0x76e in keys or 0x76e in internal or (has_dma_ack and not has_sm61_dma_stats):
        return None
    if has_sm61_dma_stats:
        internal = internal[:-len(RM_SM61_DMA_TAIL_KEYS)]
    if any(k in RM_SM61_DMA_TAIL_KEYS for k in (*keys, *internal)):
        return None
    has_sm61_stats = internal[-len(RM_SM61_KEYS):] == RM_SM61_KEYS
    if has_sm61_stats:
        internal = internal[:-len(RM_SM61_KEYS)]
    has_ce_stats = not has_sm61_stats and internal[-len(RM_CE_COPY_KEYS):] == RM_CE_COPY_KEYS
    if has_ce_stats:
        internal = internal[:-len(RM_CE_COPY_KEYS)]
    ce_mode = ce_copy or has_ce_stats
    sm61_mode = has_sm61_stats
    target = internal[-len(RM_TARGET_KEYS):] == RM_TARGET_KEYS
    if target:
        internal = internal[:-len(RM_TARGET_KEYS)]
    resident = internal[-len(RM_RESIDENT_KEYS):] == tuple(RM_RESIDENT_KEYS)
    if resident:
        internal = internal[:-len(RM_RESIDENT_KEYS)]
    legacy = stage is not None and keys == tuple(RM_USERD_KEYS)
    pair = (*RM_USERD_KEYS, *RM_BAR1_KEYS)
    with_l2 = (*pair, *RM_L2_KEYS)
    with_views = (*with_l2, *RM_VIEW_KEYS)
    has_retirement = keys == (*with_views, *RM_RETIRE_KEYS)
    has_views = has_retirement or (stage is not None and keys == with_views)
    if has_sm61_dma_stats:
        pfns = (values[0x76a], values[0x76b], values[0x76c])
        saved_flush = values[0x76d]
        if has_dma_ack and values[0x76e] != pfns[0] << 4:
            return None
        if (any(not 1 <= pfn <= 0xfffff for pfn in pfns)
                or len(set(pfns)) != 3
                or _pri_bad(saved_flush)):
            return None
    if has_sm61_stats:
        if (resident != target or not has_retirement or has_ce_stats
                or values[0x750] != RM_SM61_THREADS
                or values[0x753] != RM_SM61_THREADS
                or values[0x755] != RM_SM61_GUARD_WORDS
                or values[0x759] not in (0, 1)
                or _pri_bad(values[0x758]) or _pri_bad(values[0x75a]) or _pri_bad(values[0x75f])
                or (values[0x75a] & 0x80000000) != 0
                or (values[0x75f] & 0x80000000) != 0
                or values[0x75b] != 0 or values[0x75c] != 0
                or values[0x75d] < 64):
            return None
        exp_delta, exp_payload, exp_act, exp_grd, exp_in = _sm61_expected_values(values[0x6d1])
        if (values[0x751] != exp_delta or values[0x752] != exp_payload
                or values[0x754] != exp_act or values[0x756] != exp_grd
                or values[0x757] != exp_in):
            return None
    if has_ce_stats:
        if (resident != target or not has_retirement
                or (values[0x740] & 1) == 0 or (values[0x740] & ~0xff) != 0
                or _pri_bad(values[0x740]) or _pri_bad(values[0x741]) or _pri_bad(values[0x742])
                or values[0x743] != int((values[0x741], values[0x742]) != (_ce_expected_pce2lce(values[0x740]), RM_CE_GRCE_DEFAULT))
                or values[0x744] != 1024 or values[0x746] != 1024
                or values[0x748] != 0 or values[0x749] != 0
                or values[0x74a] != 0 or values[0x74b] != 0):
            return None
        expected_crc0, expected_crc1 = _ce_copy_expected_checksums(values[0x6d1])
        if values[0x745] != expected_crc0 or values[0x747] != expected_crc1:
            return None
    if target and (not resident or not has_retirement or (stage is not None and not 35 <= stage <= 42)
                   or any(values[k] == 0xffffffff for k in RM_TARGET_KEYS)):
        return None
    if ((internal and not has_views) or (resident and (not internal or not has_views))
            or not (has_views or legacy or (stage is not None and keys in (pair, with_l2)))
            or fifo_size < 14 or engine_size < 6
            or (has_retirement and (fifo_size != len(RM_FIFO_OBSERVATIONS) or engine_size < 8
                                    or values[0x691] != 0x40007121 or values[0x692] != 0x400071e1))):
        return None
    samples, last, signal, pramin, bar1, elapsed, before, via_bar1, after, transitions = (
        values[k] for k in RM_USERD_KEYS)
    # Each power of two, plus the first regular GP_GET and signal. The
    # last comparison itself consumes an extra slot off that schedule.
    powers = last.bit_length()
    minimum = powers + (1 if last & (last - 1) else 0)
    if (not 1 <= last <= 50_000 or not minimum <= samples <= min(last, powers + 2)
            or (0x683 in values and last > values[0x683])
            or elapsed == 0xffffffff or max(before, via_bar1, after) > 1 or transitions > samples):
        return None
    # Once the parked reread starts, only an expired wait may lack
    # in-budget agreement. A later fault cannot revive an earlier timeout.
    wait_stage = None if has_retirement and stage != 48 else stage
    if wait_stage is None and not resident:
        # Ordered observations of the same slot. A transition inside the
        # last bracket or a signal alone cannot qualify a submission.
        if (last != values[0x683] or max(signal, pramin, bar1) > elapsed
                or not elapsed <= values[0x684] < 50_000_000
                or (before, via_bar1, after) != (1, 1, 1)
                or transitions > 1 or transitions >= samples):
            return None
    # The first observations can be later than the last complete comparison
    # on an error path. Zero ns is valid, only U32_MAX denotes absence.
    fields = {"RM_PFIFO_" + name: ("NON_OBSERVE" if values[k] == 0xffffffff else values[k])
              for k, name in zip(RM_USERD_KEYS, RM_USERD_FIELDS)}
    if not legacy:
        detail = rm_bar1_observations(values, wait_stage, resident=resident)
        if detail is None:
            return None
        fields.update(detail)
    if keys == with_l2 or has_views:
        detail = rm_l2_observations(values, wait_stage, resident=resident, ce_copy=ce_mode, sm61=sm61_mode)
        if detail is None:
            return None
        fields.update(detail)
    if has_views:
        detail = rm_userd_views(values, stage, fifo_size, engine_size, has_retirement, internal,
                                resident=resident, ce_copy=ce_mode, sm61=sm61_mode)
        if detail is None:
            return None
        fields.update(detail)
    if target:
        fields.update((f"RM_PFIFO_TARGET_{name}", f"{values[k]:08x}")
                      for name, k in zip(RM_TARGET_FIELDS, RM_TARGET_KEYS))
    if has_sm61_stats:
        fields.update(
            RM_SM61_COMPUTE="PASS",
            RM_SM61_THREADS=int(values[0x750]),
            RM_SM61_DELTA=f"{values[0x751]:08x}",
            RM_SM61_QMD_PAYLOAD=f"{values[0x752]:08x}",
            RM_SM61_ACTIVE_MOTS=int(values[0x753]),
            RM_SM61_ACTIVE_CHECKSUM=f"{values[0x754]:08x}",
            RM_SM61_GUARD_MOTS=int(values[0x755]),
            RM_SM61_GUARD_CHECKSUM=f"{values[0x756]:08x}",
            RM_SM61_INPUT_CHECKSUM=f"{values[0x757]:08x}",
            RM_SM61_GR_CUR_CTX_PREEMPT=f"{values[0x758]:08x}",
            RM_SM61_GR_FECS_UNLOAD=int(values[0x759]),
            RM_SM61_GR_CUR_CTX_FINAL=f"{values[0x75a]:08x}",
            RM_SM61_GR_INTR_FINAL=f"{values[0x75b]:08x}",
            RM_SM61_GR_EXC_FINAL=f"{values[0x75c]:08x}",
            RM_SM61_GROUP_NON_NULS=int(values[0x75d]),
            RM_SM61_GROUP_DIFF_MOTS=int(values[0x75e]),
            RM_SM61_GR_CUR_CTX_STOP=f"{values[0x75f]:08x}",
        )
    if has_sm61_dma_stats:
        fields.update(
            RM_SM61_DMA_FLUSH_PFN=f"{values[0x76a]:#x}",
            RM_SM61_DMA_INPUT_PFN=f"{values[0x76b]:#x}",
            RM_SM61_DMA_OUTPUT_PFN=f"{values[0x76c]:#x}",
            RM_SM61_DMA_FLUSH_SAVED=f"{values[0x76d]:08x}",
            RM_SM61_DMA_TLB="ACQUITTE_SOUS_MASTER" if has_dma_ack else "NON_MESURE",
        )
    if has_prefix:
        fields.update(
            RM_PREFIXE_PRIVE_DEBUT=f"{values[0x76f] << 12:#x}",
            RM_PREFIXE_PRIVE_FIN_EXCLUE=f"{values[0x770] << 12:#x}",
            RM_PREFIXE_PRIVE_INVALIDATIONS="8/8",
        )
    if has_ce_stats:
        fields.update(
            RM_CE_COPY="PASS",
            RM_CE_PCE_MAP=f"{values[0x740]:08x}",
            RM_CE_PCE2LCE_INITIAL=f"{values[0x741]:08x}",
            RM_CE_GRCE_INITIAL=f"{values[0x742]:08x}",
            RM_CE_MAPPING_APPLIQUE=int(values[0x743]),
            RM_CE_COPY_DST0_MOTS=int(values[0x744]),
            RM_CE_COPY_DST0_CHECKSUM=f"{values[0x745]:08x}",
            RM_CE_COPY_DST1_MOTS=int(values[0x746]),
            RM_CE_COPY_DST1_CHECKSUM=f"{values[0x747]:08x}",
            RM_CE_LAUNCHERR=f"{values[0x748]:08x} {values[0x749]:08x}",
            RM_CE_INTR_FINAL=f"{values[0x74a]:08x} {values[0x74b]:08x}",
        )
    return fields


def rm_fifo_observations(values, keys, *, stage=None):
    """The engine prefix follows the last complete FIFO group on refusal."""
    ce_init_keys = ()
    sm61_diag_keys = ()
    mmu_fault_keys = ()
    if 0x764 in keys:
        if stage is None:
            return None
        cut = keys.index(0x764)
        keys, mmu_fault_keys = keys[:cut], keys[cut:]
        if mmu_fault_keys != RM_MMU_FAULT_KEYS:
            return None
    if 0x760 in keys:
        if stage is None:
            return None
        cut = keys.index(0x760)
        keys, sm61_diag_keys = keys[:cut], keys[cut:]
        if (not 1 <= len(sm61_diag_keys) <= len(RM_SM61_DIAG_KEYS)
                or sm61_diag_keys != RM_SM61_DIAG_KEYS[:len(sm61_diag_keys)]
                or any(_pri_bad(values[k]) for k in sm61_diag_keys)):
            return None
    if 0x74c in keys:
        if stage is None:
            return None
        cut = keys.index(0x74c)
        keys, ce_init_keys = keys[:cut], keys[cut:]
        if (not 1 <= len(ce_init_keys) <= len(RM_CE_INIT_KEYS)
                or ce_init_keys != RM_CE_INIT_KEYS[:len(ce_init_keys)]
                or any(_pri_bad(values[k]) for k in ce_init_keys)
                or (0x74f in ce_init_keys and values[0x74f] not in (0, 1))):
            return None
    split = keys.index(0x6a1) if 0x6a1 in keys else len(keys)
    keys, comparisons = keys[:split], keys[split:]
    split = keys.index(0x691) if 0x691 in keys else len(keys)
    keys, engines = keys[:split], keys[split:]
    size = len(keys)
    # Config precedes channel creation. The first snapshot precedes PUT.
    # A transport fault can preclude the active or post-suspend reads.
    # AFTER includes the two timing words and both PBDMA readbacks.
    full = len(RM_FIFO_OBSERVATIONS)
    if stage is None or 24 <= stage <= 42 or stage in (50, 51, 56, 57, 58):
        sizes = (full,)
    elif 7 <= stage <= 23 or stage in (44, 45, 52, 53, 54):
        sizes = (4,)
    elif stage == 46:
        sizes = (4, 9)
    elif stage == 47:
        sizes = (9,)
    elif stage in (48, 49, 55):
        sizes = (9, 14, full)
    else:
        return None
    if (size not in sizes or keys != tuple(RM_FIFO_OBSERVATIONS[:size])
            or any(_pri_bad(values[k]) for k in keys if k not in (0x683, 0x684))):
        return None
    low, high, mask, userd = (values[k] for k in keys[:4])
    # _nv017752rm writes BAR1 bits 39:26. The probe never reads 0x12d0.
    # Match the BAR1 pinned by resources.py, ignoring PCI attributes.
    expected = (low >> 26) | ((high & 255) << 6)
    valid = (low & ~15, high, mask, userd) == (0xb0000000, 0, 0x7f, 0x10000200)
    if valid == (stage == 52):
        return None
    fields = dict(RM_PFIFO_BAR1_BAS=f"{low:08x}", RM_PFIFO_BAR1_HAUT=f"{high:08x}",
                  RM_PFIFO_BIF_LU="NON_MESURE", RM_PFIFO_BIF_ATTENDU=f"{expected:08x}",
                  RM_PFIFO_MASQUE_INITIAL=f"{mask:08x}", RM_PFIFO_USERD_LU=f"{userd:08x}")
    # Keep every bit. A cleared busy bit alone does not establish idle.
    for offset, phase in ((4, "AVANT"), (9, "ACTIF"), (14, "APRES")):
        if size <= offset:
            break
        if stage is None and values[keys[offset + 4]] != RM_PFIFO_LOADED[1]:
            return None
        for i, name in enumerate(("CCSR", "PBDMA0", "PBDMA1", "GR", "LISTE")):
            fields[f"RM_PFIFO_{name}_{phase}"] = f"{values[keys[offset + i]]:08x}"
    if size == full:
        count, elapsed = values[0x683], values[0x684]
        # A saturated duration is a real counter, not a PRI error word.
        if not 1 <= count <= 50_000 or (stage is None and elapsed >= 50_000_000):
            return None
        fields.update(RM_PFIFO_ECHANTILLONS=count, RM_PFIFO_DUREE_NS=elapsed)
        # GP_BASE, INTR0 and INTR1 are sampled without acknowledgement.
        # They do not substitute for GP_GET or the independent VRAM signal.
        for base, phase in ((0x685, "AVANT"), (0x68b, "APRES")):
            for lane in (0, 1):
                for i, name in enumerate(("BASE", "INTR0", "INTR1")):
                    raw = values[base + 3*lane + i]
                    if stage is None and name != "BASE" and raw:
                        return None
                    fields[f"RM_PFIFO_PBDMA{lane}_{name}_{phase}"] = f"{raw:08x}"
    shared = rm_engine_observations(values, engines, stage=stage, fifo_size=size)
    if shared is None:
        return None
    comparison = rm_userd_observations(values, comparisons, stage=stage, fifo_size=size,
                                       engine_size=len(engines), ce_copy=bool(ce_init_keys))
    if comparison is None:
        return None
    fields.update(shared)
    fields.update(comparison)
    for k, name in zip(ce_init_keys, RM_CE_INIT_FIELDS):
        fields["RM_CE_" + name] = int(values[k]) if k == 0x74f else f"{values[k]:08x}"
    for i, k in enumerate(sm61_diag_keys):
        fields[f"RM_SM61_DIAG_{i}"] = f"{values[k]:08x}"
    if mmu_fault_keys:
        intr, fid, inst, va_lo, va_hi, info = (values[k] for k in mmu_fault_keys)
        fields.update(
            RM_PFIFO_MMU_INTR=f"{intr:08x}",
            RM_PFIFO_MMU_FAULT_ID=f"{fid:08x}",
            RM_PFIFO_MMU_FAULT_INST=f"{inst:08x}",
            RM_PFIFO_MMU_FAULT_VA=f"{((va_hi & 0xff) << 32) | va_lo:010x}",
            RM_PFIFO_MMU_FAULT_INFO=f"{info:08x}",
        )
        if fid:
            fault_type = info & 0xf
            # RM 580.196.11 _nv028115rm + FIFO_MMU_EXCEPTION_DATA:
            # bit 6 == 1 -> HUB (bGpc = bit6 ^ 1); bit 7 == 1 -> WRITE (accessType = bit7).
            client_type = "HUB" if ((info >> 6) & 1) != 0 else "GPC"
            access = "WRITE" if ((info >> 7) & 1) != 0 else "READ"
            client_id = (info >> 8) & 0x3f
            fields.update(
                RM_PFIFO_MMU_FAULT_TYPE=RM_MMU_FAULT_TYPES[fault_type],
                RM_PFIFO_MMU_FAULT_ACCES=access,
                RM_PFIFO_MMU_FAULT_CLIENT_TYPE=client_type,
                RM_PFIFO_MMU_FAULT_CLIENT_ID=f"{client_id:02x}",
            )
    return fields


RM_SHARED_ENGINE_REGS = (
    0x200, 0x2630, 0x2678, 0x2680,
    0x40108, 0x42108, 0x40148, 0x42148,
    0x104028, 0x10402c, 0x104034,
    0x10440c, 0x10448c, 0x104410, 0x104490,
    0x104414, 0x104494, 0x104418, 0x104498,
    0x400100, 0x400108, 0x40013c, 0x40060c, 0x400700, 0x409b00,
)


def rm_pfifo_sample(stage, reg, value, rc, *, execute, shared):
    """Only decode an actual PRI observation from this failing operation."""
    if execute and stage in (53, 54, 57, 58) and reg in RM_SHARED_ENGINE_REGS:
        if rc == -5:
            return _pri_bad(value)
        if rc == -16:
            return reg in (0x2678, 0x2680) and not _pri_bad(value) and bool(value & 0x8000e000)
        return rc == -116 and not _pri_bad(value)
    if _pri_bad(value):
        return False
    # verify_vacant_slot rejects the first nonzero read before bind or
    # after INST removal. The private GR route uses list 0 and CHID 0.
    if stage in (17, 32) and rc == -16:
        return reg in (0x2638, 0x2284, 0x800000, 0x800004) and value != 0
    # unbind_slot returns EIO for an interrupt pending before unbind.
    if stage == 31 and reg == 0x2100:
        return rc == -5 and value != 0
    # Command::running records PFIFO_INTR_0 (0x2100) on refusal when non-zero.
    if execute and stage in (47, 48, 55) and reg == 0x2100:
        return rc == -116 and value != 0
    if rc != -116:
        return False
    if reg in (0x800000, 0x800004):
        return stage in (18, 19, 23, 25, 30, 31, 36)
    # parked() runs once more after enabling the CEs, and again
    # immediately before issuing the command on the loaded list.
    return (((stage in (7, 16, 19, 20, 22, 25, 26, 28, 30, 32, 36, 39)
              or (stage == 17 and shared) or (stage == 23 and execute))
             and reg in (0x200, 0x2100, 0x2630, 0x2a00, 0x400700, 0x40060c, 0x409b00))
            or (stage == 25 and execute and reg in (0x2640, 0x400100, 0x400108)))


def rm_image_error(values):
    """Decode a single failed check without inferring a read from a zero placeholder."""
    zone, kind, offset, addr_lo, addr_hi, exp_lo, exp_hi, got_lo, got_hi = (values[k] for k in RM_IMAGE_KEYS)
    address, expected, actual = addr_lo | addr_hi << 32, exp_lo | exp_hi << 32, got_lo | got_hi << 32
    if not (0 < zone < len(RM_IMAGE_ZONES) and 0 < kind < len(RM_IMAGE_TYPES)):
        return None
    fields = dict(RM_PFIFO_IMAGE_ZONE=RM_IMAGE_ZONES[zone], RM_PFIFO_IMAGE_TYPE=RM_IMAGE_TYPES[kind])
    if zone <= 3:
        return fields if kind == 3 and not (offset or address or expected or actual) else None
    if ((kind == 1 and expected == actual) or (kind == 2 and actual) or kind == 3
            or (kind == 4) != (zone == 4) or (zone not in RM_IMAGE_PTES and (exp_hi or got_hi))):
        return None
    if zone in (6, 7, 15):
        if (kind != 1 or offset or address
                or (zone == 6 and not (64 <= min(expected, actual) and max(expected, actual) <= 0xeb100 // 4))
                or (zone == 15 and (expected != 64 or actual >= expected))):
            return None
    else:
        fields["RM_PFIFO_IMAGE_DECALAGE"] = f"{offset:#x}"
        if zone in RM_IMAGE_PTES:
            if offset % 4096 or not any(
                    offset < size and address == va + offset and expected == (((phys + offset) >> 12) << 8 | 1)
                    for va, phys, size in RM_IMAGE_PTES[zone]):
                return None
            fields["RM_PFIFO_IMAGE_VA"] = f"{address:#x}"
        else:
            if offset % 4:
                return None
            if zone in RM_IMAGE_WORDS:
                if address != 0x1fe21c000 + offset or RM_IMAGE_WORDS[zone].get(offset) != expected:
                    return None
            elif zone in (4, 5):
                base = 0x1fe74d000 if zone == 4 else 0x1fe22c000
                if offset >= 0xeb100 or address != base + offset or (zone == 4 and (expected or actual)):
                    return None
            else:
                base, size = (0x1fec40000, 0x200) if zone == 13 else (0x1fe22a000, 0x2000)
                if offset >= size or address != base + offset or expected:
                    return None
            fields["RM_PFIFO_IMAGE_VRAM"] = f"{address:#x}"
    width = 16 if zone in RM_IMAGE_PTES else 8
    if kind != 4:
        fields["RM_PFIFO_IMAGE_ATTENDU"] = f"{expected:0{width}x}"
    fields["RM_PFIFO_IMAGE_LU"] = f"{actual:0{width}x}" if kind == 1 else "NON_OBSERVE"
    return fields


def rm_pfifo_error(rows, result, *, late, before, pmc, context, execute):
    """Report only a single contiguous refusal on the private channel path."""
    notes = [row for row in rows if row.startswith(RM_PFIFO_PREFIXES)]
    if not notes or notes != rows[:len(notes)]:
        return
    values = {}
    for row in notes:
        match = re.fullmatch(r"bringup note 4c52([0-9a-f]{4}) ([0-9a-f]{8})", row)
        if not match or (key := int(match[1], 16)) in values:
            return
        values[key] = int(match[2], 16)
    codes = tuple(values)
    if codes[-1] != 0x63f or not -4095 <= (rc := _signed_i32(values[0x63f])) < 0:
        return
    detail = {}
    extra = codes[:-1]
    stage = values.get(0x643)
    if execute and stage is None:
        # All execute modules include the failing step. Only older,
        # suspended-list archives may lack it.
        return
    if 0x670 in extra:
        if not execute or late:
            return
        start = extra.index(0x670)
        detail = rm_fifo_observations(values, extra[start:], stage=stage)
        if detail is None:
            return
        extra = extra[:start]
        # Inside the synchronization no new sample can replace the one
        # that authorized it. A later fault after completion may have done so.
        if 1 <= values.get(0x6b4, 0) < 7 and (
                extra != (0x643, 0x660, 0x661, 0x662, 0x663)
                or (values[0x660], values[0x661], values[0x662]) != (0, 1, values[0x663])):
            return
    if stage == 52 and (extra != (0x643,) or rc != (-116 if detail else -5)):
        return
    if stage is not None and stage >= 53 and not detail:
        return
    if extra[:3] == (0x640, 0x641, 0x642):
        stages = {1: "AVANT_PUBLICATION", 2: "LISTE_CHARGEE", 3: "LISTE_VIDE", 4: "APRES_DRAINAGE"}
        phase = values[0x640]
        observed = values[0x641], values[0x642]
        # List::mismatch reports ESTALE after two successful PRI reads.
        # The old empty buffer at phase 1 has no fixed base.
        expected = {2: RM_PFIFO_LOADED, 3: RM_PFIFO_EMPTY, 4: RM_PFIFO_EMPTY}
        # Only the resident path confirms the empty list on both
        # sides of the RAMFC read at IdlePbdma.
        checks = {1: (16, 17, 20) if 0x692 in values else (16, 20),
                  2: (21, 23, 26), 3: (27, 29, 30, 32) if 0x728 in values else (27, 29, 32), 4: (36, 39)}
        if (late or rc != -116 or phase not in stages or any(_pri_bad(v) for v in observed)
                or observed == expected.get(phase) or extra[3:] not in ((), (0x643,))
                or (stage is not None and stage not in checks[phase])):
            return
        detail["RM_PFIFO_ETAPE" if stage is None else "RM_PFIFO_PHASE_LISTE"] = stages[phase]
        detail.update(RM_PFIFO_BASE_LUE=f"{values[0x641]:08x}", RM_PFIFO_ETAT_LU=f"{values[0x642]:08x}")
    elif extra == (0x643, 0x660, 0x661, 0x662, 0x663):
        # A failed poll can report a partial advance or a wrong semaphore.
        # Its last sample never substitutes for the success observations.
        if (not 46 <= stage <= 50 and stage != 55) or values[0x663] & 0x80000001 != 1:
            return
        detail.update(RM_PFIFO_GP_GET_LU=values[0x660], RM_PFIFO_GP_PUT_LU=values[0x661],
                      RM_PFIFO_SIGNAL_LU=f"{values[0x662]:08x}", RM_PFIFO_JETON=f"{values[0x663]:08x}")
    elif extra == (0x643, *RM_IMAGE_KEYS):
        # A new IMAGE_APRES refusal must include the complete active and
        # suspended brackets, verified drainage and both engine stop reads.
        if not execute or stage != 35 or rc != -116 or RM_INTERNAL_SUSPENDED[-1] not in values:
            return
        image = rm_image_error(values)
        if image is None:
            return
        detail.update(image)
    elif extra not in ((), (0x643,), (0x643, 0x644, 0x645), (0x643, 0x646)):
        return
    if stage is not None:
        if not 0 < stage < len(RM_PFIFO_STEPS) or late != (stage == 43) or (stage > 43 and not execute):
            return
        detail["RM_PFIFO_ETAPE"] = RM_PFIFO_STEPS[stage]
    if 0x644 in values:
        reg, value = values[0x644], values[0x645]
        if not rm_pfifo_sample(stage, reg, value, rc, execute=execute, shared=0x692 in values):
            return
        detail.update(RM_PFIFO_REGISTRE=f"{reg:08x}", RM_PFIFO_VALEUR=f"{value:08x}")
    if 0x646 in values:
        if not values[0x646] or stage not in (9, 11, 12, 13, 16, 20, 21, 24, 26, 27, 37):
            return
        detail["RM_PFIFO_STATUT_RM"] = f"{values[0x646]:08x}"
    result.update(RM_PFIFO_RC=rc, **detail)
    # gr_boundary records the original errno before forcing -ESTALE to
    # retain ownership. The worker and join must both report that refusal.
    # This happens before step 6, so there is no deactivation witness.
    if rm_teardown_errno(rows[len(notes):]) == "-116":
        result.update(RM_ETAPE="FERMETURE_PFIFO", RM_PUBLICATION="CONFIRMEE",
                      RM_GR_CUR_CTX_AVANT=f"{before:08x}", RM_GR_PMC_AVANT=f"{pmc:08x}",
                      FECS_CONTEXT_BYTES=f"{context:#x}", RM_QUARANTAINE="OUI", RM_KERNEL_RC="-116",
                      RM_RUNTIME_STOP="ECHEC", RM_RESTITUTION="NON_CONFIRMEE")


def rm_gr_cycle(rows, context, result, *, pfifo=False, execute=False):
    """Check the private GR binding across RM publication and its retirement before shutdown."""
    before_save = (0x620, 0x621, 0x622, 0x623, 0x629, 5)
    after_save = (0x624, 0x625, 0x626, 0x627, 0x628, 0x62a)
    channel = range(0x630, 0x63f) if pfifo else ()
    observations = (*RM_FIFO_OBSERVATIONS, *RM_ENGINE_KEYS, *RM_USERD_KEYS, *RM_BAR1_KEYS,
                    *RM_L2_KEYS, *RM_VIEW_KEYS, *RM_RETIRE_KEYS,
                    *RM_INTERNAL_ACTIVE, *RM_INTERNAL_SUSPENDED) if execute else ()
    # Only the complete extra record can distinguish the resident path.
    # Neither a stale GP_GET nor a previous timeout selects this mode.
    position = len(before_save) + len(channel) + len(RM_EXEC_KEYS) + len(observations)
    resident = execute and len(rows) > position and rows[position].startswith("bringup note 4c520728 ")
    if resident:
        observations = (*observations, *RM_RESIDENT_KEYS)
        position += len(RM_RESIDENT_KEYS)
    target = resident and len(rows) > position and rows[position].startswith("bringup note 4c520733 ")
    if target:
        observations = (*observations, *RM_TARGET_KEYS)
        position += len(RM_TARGET_KEYS)
    if execute and (not resident or target) and len(rows) > position:
        if rows[position].startswith("bringup note 4c520740 "):
            observations = (*observations, *RM_CE_COPY_KEYS)
        elif rows[position].startswith("bringup note 4c520750 "):
            tail_pos = position + len(RM_SM61_KEYS)
            dma = len(rows) > tail_pos and rows[tail_pos].startswith("bringup note 4c52076a ")
            observations = (*observations, *(RM_SM61_DMA_KEYS if dma else RM_SM61_KEYS))
            ack_pos = tail_pos + len(RM_SM61_DMA_TAIL_KEYS)
            if dma and len(rows) > ack_pos and rows[ack_pos].startswith("bringup note 4c52076e "):
                observations = (*observations, 0x76e)
                if len(rows) > ack_pos + 1 and rows[ack_pos+1].startswith("bringup note 4c52076f "):
                    observations = (*observations, *RM_CONTEXT_PREFIX_KEYS)
    ce_copy = execute and (0x740 in observations)
    sm61 = execute and (0x750 in observations)
    sm61_dma = sm61 and (0x76a in observations)
    execution = (*RM_EXEC_KEYS, *observations) if execute else ()
    keys = (*before_save, *channel, *execution, *after_save)
    words = {}
    diagnostic = {}
    for key, row in zip(keys, rows):
        note = re.fullmatch(r"bringup note 4c52([0-9a-f]{4}) ([0-9a-f]{8})", row)
        if not note:
            return None
        code, raw = int(note[1], 16), int(note[2], 16)
        if code != key:
            # A failed bind or retirement grants no part of the success verdict.
            # A final GR check can still fail after the PFIFO witnesses.
            if pfifo and key in (0x630, 0x624):
                rm_pfifo_error(rows[len(words):], result, late=key == 0x624,
                               before=words[0x623], pmc=words[0x629], context=context, execute=execute)
                if key == 0x624 and result.get("RM_PFIFO_ETAPE") == "GR_APRES":
                    result.update(diagnostic)
            if code == (0x62f if 5 in words else 0x62e) and -4095 <= (rc := _signed_i32(raw)) < 0:
                result.update(RM_GR_ETAPE="RETRAIT" if 5 in words else "LIAISON", RM_GR_RC=rc)
            return None
        words[key] = raw
        # The refusal path can report publication only after the same
        # binding and PMC checks as the full success path.
        if key == 5:
            main, attrib, instance, before, pmc_before, published = (words[k] for k in before_save)
            if ((main, attrib, instance) != (0x1fe74d, 0x1fe31a, 0x1fe221)
                    or published or pmc_before != 0x40007121
                    or _pri_bad(before) or (before & 0xbfffffff) != (0x80000000 | instance)):
                return None
        # Either list event can be missed. Require both current buffer
        # pairs also for a refusal during the final GR check.
        if key == 0x63e and (tuple(words[k] for k in channel[:-1]) != RM_PFIFO_WORDS or raw > 3):
            return None
        if key == 0x65b:
            # A single submission with a fresh VRAM signal, checked while
            # list 0 alone runs and again after withdrawal and PCI drain.
            token = words[0x655]
            push_page, signal_page = (
                (0x1fe214, 0x1fe215) if sm61
                else (0x1fe216, 0x1fe217) if ce_copy
                else (0x1fe21a, 0x1fe21b)
            )
            expected = (push_page, signal_page, 0, 0, 0, token, 1, 0x7e, 0 if resident else 1, token, 0x7f, token)
            if token & 0x80000001 != 1 or tuple(words[k] for k in RM_EXEC_KEYS) != expected:
                return None
        if execute and key == observations[-1]:
            diagnostic = rm_fifo_observations(words, observations)
            if diagnostic is None:
                return None
    if len(words) != len(keys):
        return None
    after, count, checksum, retired, removed, pmc_after = (words[k] for k in after_save)
    # Match gr_golden::bound_video_instance and context_retired. Bit 30
    # is independent of the target/page. A retired context may lose its page.
    if (pmc_after != 0x40007121 or removed
            or _pri_bad(after) or (after & 0xbfffffff) != (0x80000000 | instance)
            or not 64 <= count <= context // 4
            or _pri_bad(retired) or retired & 0x80000000):
        return None
    # The checksum is a raw u32 over the fresh save, not a PRI read.
    fields = dict(RM_GR_RESIDENCE="LIEE_PENDANT_CLIENT_PUIS_RETIREE", RM_GR_TAMPONS="PASS",
                  RM_GR_SAUVEGARDE="PASS", RM_GR_RETRAIT="PASS", RM_GR_MAIN_PHYS=f"{main << 12:#x}",
                  RM_GR_ATTRIB_PHYS=f"{attrib << 12:#x}", RM_GR_INSTANCE_PHYS=f"{instance << 12:#x}",
                  RM_GR_CUR_CTX_AVANT=f"{before:08x}", RM_GR_CUR_CTX_APRES=f"{after:08x}",
                  RM_GR_PMC_AVANT=f"{pmc_before:08x}", RM_GR_PMC_APRES=f"{pmc_after:08x}",
                  RM_CE=("SM61_DMA_PUIS_RETIREE" if sm61_dma
                         else "SM61_VRAM_PUIS_RETIREE" if sm61
                         else "COPIE_VRAM_PUIS_ARRETES" if ce_copy
                         else "ACTIVES_SANS_COPIE_PUIS_ARRETES" if execute
                         else "DESACTIVE_LISTES_VIDES"),
                  RM_GR_CUR_CTX_RETRAIT=f"{retired:08x}", RM_GR_MAIN_NON_NULS=count,
                  RM_GR_MAIN_CHECKSUM=f"{checksum:08x}")
    if pfifo:
        # 7/7 counts restored suspension bits. The empty list can now
        # have a different base. Current page and length identify the
        # updates, without proving that PFIFO read the entries.
        fields.update(RM_PFIFO_TRANSITIONS="2/2", RM_PFIFO_RETRAIT="PASS", RM_PFIFO_LISTE=0,
                      RM_PFIFO_RESTITUTION="MASQUE_DE_SUSPENSION_7/7",
                      RM_PFIFO_BASE_INITIALE="RESTITUTION_NON_DEMONTREE",
                      RM_PFIFO_LECTURE_DESCRIPTEURS="PASS" if execute else "NON_DEMONTREE",
                      RM_PFIFO_EXECUTION="PASS" if execute else "NON_DEMONTREE",
                      RM_PFIFO_ORDONNANCEMENT="LISTE_0_ACTIVE_PUIS_SUSPENDUE" if execute else "SUSPENDU",
                      RM_PFIFO_CANAL=words[0x634], RM_PFIFO_TSG=words[0x635],
                      RM_PFIFO_INSTANCE_PHYS=f"{words[0x630] << 12:#x}",
                      RM_PFIFO_RACINE_PHYS=f"{words[0x631] << 12:#x}",
                      RM_PFIFO_GPFIFO_PHYS=f"{words[0x632] << 12:#x}",
                      RM_PFIFO_GROUPE_PHYS=f"{words[0x633] << 12:#x}",
                      RM_PFIFO_BASE_CHARGEE=f"{words[0x636]:#x}", RM_PFIFO_LONGUEUR_CHARGEE=words[0x637],
                      RM_PFIFO_BASE_VIDE=f"{words[0x638]:#x}", RM_PFIFO_LONGUEUR_VIDE=words[0x639],
                      RM_PFIFO_MASQUE_EVENEMENTS=f"{words[0x63e]:#x}",
                      RM_PFIFO_EVENEMENTS=f"{words[0x63e].bit_count()}/2")
    if execute:
        fields.update(diagnostic)
        fields.update(RM_PFIFO_PUSH_PHYS=f"{words[0x650] << 12:#x}",
                      RM_PFIFO_SIGNAL_PHYS=f"{words[0x651] << 12:#x}",
                      RM_PFIFO_GP_GET_AVANT=words[0x652], RM_PFIFO_GP_PUT_AVANT=words[0x653],
                      RM_PFIFO_SIGNAL_AVANT=f"{words[0x654]:08x}", RM_PFIFO_JETON=f"{words[0x655]:08x}",
                      RM_PFIFO_GP_PUT=words[0x656], RM_PFIFO_MASQUE_ACTIF=f"{words[0x657]:#x}",
                      RM_PFIFO_GP_GET=words[0x658], RM_PFIFO_SIGNAL=f"{words[0x659]:08x}",
                      RM_PFIFO_MASQUE_SUSPENDU=f"{words[0x65a]:#x}",
                      RM_PFIFO_SIGNAL_APRES_DRAINAGE=f"{words[0x65b]:08x}")
    return fields, rows[len(keys):]


def rm_runtime_verdict(read, lines, *, live=False, reserve_compute=False, test_extension=False, hold_gr=False,
                       pfifo=False, execute=False):
    """Cross-check the pinned module's messages, worker and completed client.

    Only the new 4c52 steps belong to the initial RM path. The earlier
    4c47 notes independently witness the actual WPR and USERD readbacks.
    The stop message is from the misc node after join, without a PCI prefix.
    The fresh minor's slot generation starts at zero.
    """
    result = dict(RM_RUNTIME_ACTIVATION="NON_DEMONTREE", RM_ETAPE="SONDE",
                  RM_CLIENT_CLOSE="NON_CONFIRME", RUNLIST_OWNERSHIP="NON_ETABLIE",
                  VRAM_OWNERSHIP="NON_ETABLIE", COHERENCE_CUDA="NON_MESUREE")
    if reserve_compute:
        # This profile has no legacy archives without post-scrub witnesses.
        live = True
        result["RM_RESERVATION_13MIO"] = "NON_CONFIRMEE"
    if pfifo:
        result.update(RM_PFIFO_TRANSITIONS="NON_CONFIRMEES", RM_PFIFO_RETRAIT="NON_CONFIRME")
    if hold_gr:
        result["RM_GR_RESIDENCE"] = "NON_ETABLIE"
    if execute:
        result.update(RM_PFIFO_LECTURE_DESCRIPTEURS="NON_DEMONTREE", RM_PFIFO_EXECUTION="NON_DEMONTREE")
    try:
        client = rm_client()
        mode, _ = client.selected_profile(True, reserve_compute, test_extension, hold_gr, pfifo, execute)
    except ValueError:
        return result, False
    if test_extension:
        result.update(RM_EXTENSION_PRAMIN="NON_CONFIRME", RM_EXTENSION_RESTAURATION="NON_CONFIRMEE")

    def step(n, value=0):
        return f"bringup note 4c52{n:04x} {value:08x}"

    start = [*PROBE, "gp104 rm initial admission rc=0", RM_ARMED, step(0), step(1)]
    wpr_pair = [step(0x500, 0x00fffe02), step(0x501)]
    vpr_pair = [step(0x504, 1), step(0x505, 3)]
    sequence = []
    window = []
    has_wpr = False
    bad_window = False
    context = None
    for line in lines:
        if "gp104 rm runtime stop" in line or "runtime worker teardown failed" in line:
            sequence.append(line)
            continue
        if "runtime stop timed out" in line:
            sequence.append("error")
        if not (match := PREFIX.search(line)):
            continue
        msg = match[1]
        if sequence and sequence[-1] == wpr_pair[0] and msg != wpr_pair[1]:
            return result, False
        if sequence and sequence[-1] == vpr_pair[0] and msg != vpr_pair[1]:
            return result, False
        if sequence and sequence[-1].startswith("bringup note 4c520502 ") and not msg.startswith("bringup note 4c520503 "):
            return result, False
        if msg.startswith(("gp104 ", "Rust PCI/DMA preparation complete")):
            sequence.append(msg)
            if refusal := re.fullmatch(r"gp104 rm (?:initial admission|first open) rc=(-[1-9][0-9]*)", msg):
                result["RM_KERNEL_RC"] = refusal[1]
        elif msg.startswith("bringup note 4c52"):
            sequence.append(msg)
            stage = re.fullmatch("bringup note 4c52000([0-7]) ([0-9a-f]{8})", msg)
            if stage:
                index = int(stage[1])
                result["RM_ETAPE"] = RM_STEPS[index]
                if index == 4:
                    context = int(stage[2], 16)
        elif msg.startswith(("bringup note 4c47007", "bringup note 4c47031", "bringup note 4c47032")):
            sequence.append(msg)
        elif msg.startswith(("bringup note 4c470d", "bringup note 4c470e")):
            if reserve_compute and sequence != start:
                bad_window = True
            if msg.startswith(("bringup note 4c470eb", "bringup note 4c470ec",
                               "bringup note 4c470ed", "bringup note 4c470d76")):
                has_wpr = True
                if sequence != start:
                    bad_window = True
            if sequence == start:
                if note := NOTE.fullmatch(msg):
                    window.append((int(note[1], 16), int(note[2], 16)))
                else:
                    bad_window = True
        elif (test_extension or hold_gr) and sequence and msg.startswith("bringup note "):
            # An unrelated device note must not split the PRAMIN or GR observations.
            previous = sequence[-1]
            if (previous in (step(3), wpr_pair[1])
                    or previous.startswith(("bringup note 4c52061", "bringup note 4c470315 "))):
                return result, False
            if hold_gr and (previous == step(5) or previous.startswith(
                    ("bringup note 4c470075 ", "bringup note 4c52062", *RM_PFIFO_PREFIXES))):
                return result, False

    if not (has_wpr or bad_window) and sequence == [*start, "gp104 rm first open rc=-95"]:
        rm_scrub_refusal(window, result)
    # A fresh activation must supply both post-scrub observations even
    # if all cursor and VPR notes were lost.
    refusal = sequence == [*start, "gp104 rm first open rc=-116"]
    if (live or has_wpr) and (bad_window or not rm_scrub_wpr(window, result, quarantine=refusal, live=live)):
        return result, False

    def sample(n, value):
        return f"bringup note 4c47{n:04x} {value:08x}"

    def addresses(n, *bounds):
        return [sample(n + i, value) for i, value in enumerate(
            word for address in bounds for word in (address & 0xffffffff, address >> 32))]

    # The boot allocator ends at the GP104 staging area. Compare both
    # halves of the signed loader's inclusive readback to the reservation.
    end = 0x1fef00000
    shadow, protected, code = acr_placement(end)
    # Reservation::install emits the four ACR addresses first. Only the
    # cold, parked and matched SD-34 claim emits both half-open page bounds.
    base = end - (13 << 20)
    if reserve_compute and not rm_reserve_window(window, base, result):
        return result, False
    pages = [step(0x601, base >> 12), step(0x602, end >> 12)] if reserve_compute else []
    prefix = [*start, step(2), *addresses(0x320, shadow, end, protected, code), *pages, step(3)]
    if sequence[:len(prefix)] != prefix:
        return result, False
    sequence = sequence[len(prefix):]
    projection = []
    after = []
    if test_extension:
        # Skip the first 64 KiB granule and all 8 MiB of the boot reservation.
        # Each pass samples one 64-byte line per remaining granule.
        first, limit = base + (1 << 16), end - (8 << 20)
        granules = (limit - first) >> 16
        tested = granules * 64
        before = [step(0x610, first >> 12), step(0x611, limit >> 12),
                  step(0x612, granules), step(0x613, tested)]
        if sequence[:len(before)] != before:
            rm_extension_error(sequence, 0x61e, "AVANT_ACR", result)
            return result, False
        sequence = sequence[len(before):]
        after = [step(0x614, granules), step(0x615, tested)]
    if test_extension or hold_gr:
        # GX501VIK only. Match the current FECS word, the observed topology
        # and the group bound from the descending resident allocation plan.
        # These are sizing observations, never a promoted GR channel.
        if context != 0xeb100:
            return result, False
        projection = [step(0x616, 0x40f800), step(0x617, 0x1fe22c)]
    if context is None or not valid_fecs_size(context):
        return result, False
    expected = [
        sample(0x328, 0), sample(0x310, 0), *addresses(0x312, protected, code - 1),
        *projection, step(4, context), sample(0x7a, 1), sample(0x7b, 0),
        sample(0x72, 0x73c10001), sample(0x72, 0x73c10002),
        sample(0x73, 0x8c3efffe), sample(0x73, 0x8c3efffd), sample(0x75, 0x10000200),
    ]
    if not hold_gr:
        expected.append(step(5))
    if sequence[:len(expected)] != expected:
        return result, False
    tail = sequence[len(expected):]
    gr = {}
    if hold_gr:
        cycle = rm_gr_cycle(tail, context, result, pfifo=pfifo, execute=execute)
        if cycle is None:
            return result, False
        gr, tail = cycle
    if tail[:1] != [step(6)]:
        return result, False
    tail = tail[1:]
    # Optional after withdrawal. The two words attest only the completed
    # parked check and must agree with the original selector position.
    wpr_return = {}
    if tail[:2] == wpr_pair:
        if (result.get("RM_VPR_REVALIDATION") != "CONFIRMEE"
                or result.get("RM_WPR_POSITION_RESTITUEE_APRES_PMC") != 0):
            return result, False
        wpr_return.update(RM_WPR_ECHO_DECHARGEMENT="00fffe02", RM_WPR_POSITION_RESTITUEE_FIN=0)
        tail = tail[2:]
        if tail[:2] == vpr_pair:
            wpr_return.update(RM_VPR_POSITION_DECHARGEMENT=1, RM_VPR_POSITION_RESTITUEE_FIN=3)
            tail = tail[2:]
    if tail != [*after, step(7), RM_STOP]:
        if result.get("RM_VPR_REVALIDATION") == "CONFIRMEE":
            passed = None
            if test_extension:
                passed = tail[:len(after)] == after
                if passed:
                    tail = tail[len(after):]
                else:
                    consumed = rm_extension_error(tail, 0x61f, "APRES_RM", result)
                    tail = tail[consumed:]
            rm_quarantined_stop(tail, context, result, wpr_return=wpr_return, extension_passed=passed)
            if result.get("RM_DESACTIVATION") == "CONFIRMEE" and gr:
                result.update({
                    k: v for k, v in gr.items()
                    if k.startswith(("RM_SM61_", "RM_CE_")) or k == "RM_PFIFO_JETON"
                })
        return result, False
    markers = {"identity": "verified", "rm-closed": "verified", "rm-apertures": "runtime",
               "claims": "0 1 3", "detached": BDF, "fb.aperture": f"3 {0xc1000000} {0xc17e8fff}"}
    if (any(read(key) != val for key, val in markers.items())
            or any(read(name) for name in ("lsfm", "console"))):
        return result, False
    try:
        data = rm_record(read, mode)
        client.validate_runtime(data, reserve_compute=reserve_compute, test_extension=test_extension,
                                hold_gr=hold_gr, pfifo=pfifo, execute=execute)
    except ValueError:
        return result, False
    if reserve_compute:
        if gr and gr.get("RM_PREFIXE_PRIVE_INVALIDATIONS") == "8/8":
            if gr.get("RM_PREFIXE_PRIVE_FIN_EXCLUE") != f"{base:#x}":
                return result, False
            result["RM_RESERVATION_21MIO"] = "PASS"
        result.update(RM_RESERVATION_13MIO="PASS", RM_RESERVATION_DEBUT=f"{base:#x}",
                      RM_RESERVATION_FIN_EXCLUE=f"{end:#x}")
    if test_extension:
        result.update(RM_EXTENSION_PRAMIN="PASS", RM_EXTENSION_GRANULES=f"{granules}/{granules}",
                      RM_EXTENSION_OCTETS_PAR_MOTIF=tested, RM_EXTENSION_MOTIFS="2/2",
                      RM_EXTENSION_RESTAURATION="PASS", RM_GR_RESIDENCE="NON_ETABLIE")
    if test_extension or hold_gr:
        result.update(RM_GR_ATTRIB_OCTETS="0x40f800", RM_GR_GROUPE_PROJETE="0x1fe22c000", **gr)
    result.update(RM_RUNTIME_ACTIVATION="PASS", RM_GPU_ID=f"0x{data['gpu_id']:08x}",
                  RM_WORKER_PID=data["workers"][1][0]["pid"], RM_CLIENT_IN_USE="0 1 0",
                  RM_CLIENT_CLOSE="PASS", RM_RUNTIME_STOP="PASS", DISPLAY_HANDOFF="PASS",
                  HOST_APERTURES="PASS", PCI_DMA_DRAIN="PASS", ACR_SEC2_BOOT="PASS",
                  ACR_WPR_READBACK="PASS", FECS_READY="PASS", FECS_CONTEXT_BYTES=f"{context:#x}",
                  BAR1_USERD="PASS", VRAM_OWNERSHIP="CONTROLE_PUIS_LIBEREE",
                  RUNLIST_OWNERSHIP="CONTROLE_PUIS_RESTITUEE", LISTES_RESTITUEES="7/7", **wpr_return)
    return result, True


def verdict(directory, mode, *, live=False):
    def read(name):
        path = directory / name
        return path.read_text(errors="replace").strip() if path.is_file() else ""

    result = dict.fromkeys(FIELDS, "NON_ATTEINT")
    lines = read("kernel.log").splitlines()
    if mode in RM_RUNTIME_MODES:
        execute = mode == "gp104-rm-execute"
        pfifo = mode == "gp104-rm-pfifo" or execute
        return rm_runtime_verdict(read, lines, live=live, reserve_compute=mode != "gp104-rm-runtime",
                                  test_extension=mode == "gp104-rm-extension",
                                  hold_gr=mode == "gp104-rm-gr" or pfifo, pfifo=pfifo, execute=execute)
    messages = [m[1] for line in lines if (m := PREFIX.search(line))]
    events = [m for m in messages if m.startswith(("gp104 ", "bringup note 4c47"))]
    if mode == "gp104-rm-attach":
        return rm_verdict(read, messages, events)
    if any(m.startswith(("bringup note 4c52061", "bringup note 4c52062", *RM_PFIFO_PREFIXES)) for m in messages):
        return result, False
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
               and read("claims") == ("0 1 3" if mode in ("nvdec-qualification", "nvdec-scrub-trial", "gp104-vram-check", "gp104-acr-check", "gp104-fecs-check", "gp104-golden-check", "gp104-residency-check") else "1 3"))
    if claimed:
        result["HOST_APERTURES"] = "PASS"
    if mode in ("dma-observe", "scan-observe", "surface-observe", "mire-observe", "window-observe",
                "nvdec-observe", "nvdec-capacity", "nvdec-qualification", "nvdec-scrub-trial", "gp104-vram-check", "gp104-acr-check", "gp104-fecs-check", "gp104-golden-check", "gp104-residency-check"):
        if mode in ("nvdec-observe", "nvdec-capacity", "nvdec-qualification", "nvdec-scrub-trial", "gp104-vram-check", "gp104-acr-check", "gp104-fecs-check", "gp104-golden-check", "gp104-residency-check"):
            result.update(NVDEC_RELEVES="INCOMPLETS", NVDEC_START="NON_ATTEINT",
                          NVDEC_CAPACITE="NON_VERIFIEE" if mode in ("nvdec-capacity", "nvdec-qualification", "nvdec-scrub-trial", "gp104-vram-check", "gp104-acr-check", "gp104-fecs-check", "gp104-golden-check", "gp104-residency-check") else "NON_LUE",
                          NVDEC_OWNERSHIP="NON_ETABLIE")
        if mode == "mire-observe":
            result.update(MIRE_VISIBLE="NON_CONFIRMEE", IMAGE_RESTORED="NON_CONFIRMEE",
                          CONSOLE_FB="NON_CONFIRMEE", LINK_RETRAIN="NON_TENTE")
        if mode == "surface-observe":
            result.update(SURFACE_OBSERVATION="FAIL", DISPLAY_STOP_DECISION="DONNEES_INCOMPLETES")
        if mode in ("scan-observe", "surface-observe"):
            result.update(SCAN_OBSERVATION="FAIL")
        if mode != "dma-observe":
            result["VRAM_REUSE"] = "REFUSEE"
        result.update(PCI_DMA_DRAIN="UNVERIFIED", FIFO_OBSERVATION="FAIL",
                      RUNLIST_OWNERSHIP="NON_ETABLIE", DISPLAY_ENGINE_STOP="NON_ATTEINT",
                      VRAM_OWNERSHIP="NON_ETABLIE", FIRMWARE_AUTH="NON_ATTEINT",
                      PMU_RESET="NON_ATTEINT", PMU_START="NON_ATTEINT")
        if mode == "mire-observe" and not claimed and ordered and probe == PROBE and read("identity") == "verified":
            retained_findings(notes, result, read)
        if (not claimed or (directory / "first-open.errno").exists() or
                any(m.startswith("bringup note ") and not NOTE.fullmatch(m) for m in messages)):
            return result, False
        if mode != "gp104-residency-check" and any(k in BOOT_INVENTORY for k, _ in notes):
            return result, False
        if mode == "gp104-residency-check":
            # Keep version 1 for archived logs only. A truncated current
            # report cannot qualify by falling back to an old transcript.
            if live and dict(notes).get(0xe76) != 2:
                return result, False
            ok = residency_check_findings(notes, result, read)
        elif mode == "gp104-golden-check":
            ok = golden_check_findings(notes, result, read)
        elif mode == "gp104-fecs-check":
            ok = fecs_check_findings(notes, result, read)
        elif mode == "gp104-acr-check":
            ok = acr_check_findings(notes, result, read)
        elif mode == "gp104-vram-check":
            ok = vram_check_findings(notes, result, read)
        elif mode == "nvdec-scrub-trial":
            ok = scrub_trial_findings(notes, result, read)
        elif mode in ("window-observe", "nvdec-observe", "nvdec-capacity", "nvdec-qualification"):
            ok = window_findings(notes, result, read, nvdec=mode != "window-observe",
                                 capacity=mode in ("nvdec-capacity", "nvdec-qualification"),
                                 qualify=mode == "nvdec-qualification")
        elif mode == "mire-observe":
            ok = retained_findings(notes, result, read)
        elif mode == "surface-observe":
            ok = surface_findings(notes, result, read)
            if ok:
                cached = directory / "screen.info"
                info = boot_info(cached.read_bytes() if cached.is_file() else b"")
                result.update(console_platform(info, rom_flags(read("before.resource")),
                                               int(result["PCI_COMMAND_AFTER"], 16),
                                               result["FB_APERTURE"], result["FB_GEOMETRY"]))
        else:
            ok = (scan_findings if mode == "scan-observe" else dma_findings)(notes, result)
        if not ok:
            result["DMA_PARTIAL"] = " ".join(f"{k:03x}={v:08x}" for k, v in notes[:640])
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
    if len(sys.argv) < 3 or sys.argv[3:] not in ([], ["--live"]):
        sys.exit("usage: report.py DIRECTORY MODE [--live]")
    report, ok = verdict(Path(sys.argv[1]), sys.argv[2], live=bool(sys.argv[3:]))
    for key, value in report.items():
        print(f"{key}={value}")
    sys.exit(0 if ok else 1)

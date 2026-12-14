"""Fictional inherited state. No module, driver, privileged command or device."""
from pathlib import Path
import tempfile
import unittest

import report
import replay_dma
import replay_display


def fifo():
    masks = [1, 1, 0x26, 0x58]
    ptop = []
    for tag in range(9):
        route = tag if tag < 7 else 0
        data = 0x80084005 if tag == 1 else 0x80004005
        ptop += [data, 0x80000e3e | tag << 26 | route << 21, 67 if tag == 1 else 3]
    rows = [(0x400, 1), (0x401, 0x90007), (0x402, 0), (0x403, 0x90003),
            (0x407, 0x208), (0x409, 0x134000a1), (0x40a, 4), (0x408, 0x40002121),
            *enumerate(masks, 0x410), *enumerate(ptop + [0]*(64-len(ptop)), 0x440)]
    for base in (0x490, 0x4d0):
        rows += [(base + i, 0) for i in [0, 1, *range(16, 20), *range(32, 41)]]
    return rows + [(0x482, 0x208), (0x481, 0), (0x404, 0x90003), (0x405, 0)]


def scan(count=32, heads=9, active=True):
    rows = []
    for phase, base in enumerate((0x500, 0x600)):
        rows.append((base + 0xf0, 0x90003))
        rows += list(enumerate([0x134000a1, 0x208, 4, 1, 1, 0x26, 0x58, 0x40002121,
                                count, heads], base))
        rows += list(enumerate([0]*6 + [int(phase and active) << 20], base + 16))
        for h in range(4):
            if heads & (1 << h):
                line = 155*phase if h == 3 and active else 0
                state = [line, 0, 0x04650898, 148500000, 65536, 0x04380780,
                         0x01001e00, 0xcf00, 0xcafe, 0, 0, 0, line]
                rows += list(enumerate(state, base + 0x20 + h*16))
        if active:
            rows += list(enumerate([1, 0, 8 << 24], base+0x80))
            rows += list(enumerate([count-1, 0x80000300, phase], base+0x60))
        rows += list(enumerate(([1, 1, 1+phase, phase] if active else [0]*4)
                               + [count, heads, 0x40002121, 0x134000a1, 0x208], base+0xa0))
        rows.extend([(base + 0xf1, 0x90003), (base + 0xff, 0)])
    return rows


class DisplayReplay(unittest.TestCase):
    def test_timing_uses_totals_and_clock_instead_of_surface_size(self):
        data = [0] * 13
        data[2:4] = [0x04760820, 285050000]
        self.assertEqual(replay_display.timing(data, data),
                         "TOTAL=2080x1142 HORLOGE_HZ=285050000 RAPPORT_HZ=120.003")
        for field, value in [(2, 0), (2, 0x80010002), (2, 0x00018002),
                             (3, 0), (3, 0x80012345), (0, 1142), (12, 1143)]:
            changed = data.copy()
            changed[field] = value
            self.assertEqual(replay_display.timing(changed, changed), "INDETERMINE")
            if field in (2, 3):
                self.assertEqual(replay_display.timing(data, changed), "VARIABLE")

    def test_sparse_heads_and_only_collected_windows(self):
        windows, regs = {}, set()
        for h in (0, 3):
            windows.update({(0x987d, h): 0x640000, (0x927c, h): 0x641000 + 4096*h,
                            (0x917e, h): 0x645000 + 4096*h})
            regs.update(0x640000 + 0x300*h + m
                        for m in (0x414, 0x450, 0x460, 0x468, 0x46c, 0x470, 0x474))
        def replay(reads, active=True):
            return replay_display.coverage(dict(scan(active=active)), 9, windows, reads)
        self.assertEqual(replay([regs, regs], False), [])
        self.assertEqual(len(replay([regs, regs])), 1)
        self.assertIn("TETE=3 ", replay([regs, regs])[0])
        self.assertIn("BASE=NON_LUE OVERLAY=NON_LUE", replay([regs, regs])[0])
        self.assertIn("BASE=A_EXAMINER OVERLAY=NON_LUE",
                      replay([regs, regs | {0x644400}])[0])
        self.assertIn("BASE=NON_LUE OVERLAY=A_EXAMINER",
                      replay([regs | {0x648400}, regs])[0])
        with self.assertRaises(ValueError):
            replay([regs, regs - {0x640450}])


class Scan(unittest.TestCase):
    def test_surface_coordinates_are_only_relative(self):
        raw = [0]*4 + [65536, 0x04380780, 0x01001e00, 0xcf00, 0xcafe,
                       0x85000000, 0x100, 0xbabe, 0]
        surface, cursor = report.surface_fields(raw)
        self.assertEqual(surface, "DMA=0000cafe OFFSET=0x1000000 PAS=7680 EMPREINTE=8294400")
        self.assertEqual(cursor, "DMA=0000babe OFFSET=0x10000 DIM=64x64")
        for i, bad in [(5, 1920), (6, 0x1e00), (6, 0x01000400), (7, 0xcf02),
                       (7, 0xe800), (8, 0)]:
            broken = raw.copy()
            broken[i] = bad
            self.assertEqual(report.surface_fields(broken)[0], "INDETERMINE")

    def decode(self, rows, ok=False, mode="scan-observe", opened=False):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            lines = report.PROBE + [f"bringup note 4c47{k:04x} {v:08x}" for k, v in rows]
            (path / "kernel.log").write_text("".join(
                f"nvidia_rs {report.BDF}: {line}\n" for line in lines))
            for key, value in dict(detached=report.BDF, identity="verified", claims="1 3").items():
                (path / key).write_text(value)
            if opened:
                (path / "first-open.errno").write_text("0")
            data, passed = report.verdict(path, mode)
        self.assertEqual(passed, ok)
        for key in ("RUNLIST_OWNERSHIP", "VRAM_OWNERSHIP"):
            self.assertEqual(data[key], "NON_ETABLIE")
        for key in ("DISPLAY_ENGINE_STOP", "GPU_ENGINES_QUIESCED", "PMU_START", "PMU_RESET",
                    "VRAM_RESERVATION_START", "VRAM_RESERVATION_END", "FIRMWARE_AUTH"):
            self.assertEqual(data[key], "NON_ATTEINT")
        return data

    def test_motion_pending_last_channel_and_unknown_ownership(self):
        data = self.decode(fifo() + scan(4096, 15), True)
        self.assertEqual((data["RASTER_MOVING_MASK"], data["RUNLIST_PENDING_MASK"],
                          data["CHANNEL_CHANGED"], data["CHANNEL_COUNT"]), ("8", "40", 1, 4096))
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.assertEqual(data["CCSR_MATCH_01_2"], "4095")
        self.assertEqual(data["CCSR_MATCH_01_1"], "-")
        self.assertEqual(data["CCSR_MATCH_28_2"], "-")
        quiet = self.decode(fifo() + scan(1, 1, False), True)
        self.assertEqual(quiet["VRAM_REUSE"], "REFUSEE")
        self.assertEqual(quiet["RASTER_DECISION"], "ARRET_NON_PROUVE")
        self.assertEqual(quiet["HEAD_0_SIZE_FIELDS"], "1920x1080")

    def test_no_mixed_modes_or_unexpected_first_open(self):
        self.decode(fifo())
        self.decode(fifo() + scan(), mode="dma-observe")
        self.decode(fifo() + scan(), opened=True)
        self.decode(fifo() + scan() + scan())

    def test_partial_refusal_preserves_first_failed_register(self):
        readings = scan()
        end = next(i for i, (k, _) in enumerate(readings) if k == 0x620)
        partial = [(0x6fe, 0x616340), (0x6f1, 0x90003), (0x6ff, 0xfffffffb)]
        data = self.decode(fifo() + readings[:end] + partial)
        self.assertEqual(data["SCAN_STOP_OFFSET"], "00616340")
        self.assertEqual((data["SCAN_STOP_PASS"], data["SCAN_STOP_RC"]), (2, -5))
        self.assertEqual(data["PCI_DMA_DRAIN"], "PASS")
        self.assertEqual(data["SCAN_OBSERVATION"], "FAIL")

    def test_print_limit_never_fills_in_other_channels(self):
        readings = []
        for key, value in scan(64, 1, False):
            if key & 255 == 0xa0:
                for i in range(8):
                    readings.extend(enumerate([i, 0x80000000+i, 0], key-0x40+3*i))
                value = 9
            readings.append((key, value))
        data = self.decode(fifo() + readings, True)
        self.assertEqual(data["CHANNEL_UNPRINTED"], 2)
        self.assertEqual(data["CCSR_MATCH_01_2"], "INCOMPLET")
        rows = dict(readings)
        rows[0x6a0] = 10
        self.decode(fifo() + list(rows.items()))

    def test_every_truncation_duplicate_and_sentinel(self):
        dma = fifo()
        rows = scan()
        for i in range(len(rows)):
            for bad in (rows[:i], rows[:i] + rows[i+1:], rows[:i+1] + rows[i:],
                        rows[:i] + [(rows[i][0], 0xffffffff)] + rows[i+1:]):
                self.assertFalse(report.scan_findings(dma+bad, {}), i)

    def test_pci_fences_ambiguity_and_inconsistent_totals(self):
        for key, value in [(0x403, 0x90007), (0x5f1, 0x90007), (0x6f0, 0x290003),
                           (0x6f1, 0xb0003), (0x5ff, 1), (0x6ff, 1), (0x604, 3),
                           (0x508, 4097), (0x609, 1), (0x5a4, 31), (0x6a2, 0), (0x6a3, 0),
                           (0x580, 40), (0x560, 1), (0x561, 0), (0x661, 0xbad00000)]:
            data = dict(fifo()+scan())
            self.assertIn(key, data)
            data[key] = value
            self.decode(list(data.items()))

    def test_offline_replay_enforces_scan_identity(self):
        boot = "01234567-aaaa-bbbb-cccc-123456789abc"
        head, kernel, digest = "2"*40, "7.3.8-test", "1"*64
        receipt = f"{head} {kernel} {digest}"
        data = self.decode(fifo() + scan(), True)
        log = "\n".join([f"REPORT=/var/log/nvdriver-gp104/{boot}/handoff-abcdef",
                         "LIVE=PASS VALIDATION=36/36", f"DMA_BUILD={head}", f"DMA_KERNEL={kernel}",
                         f"DMA_MODULE_SHA256={digest}", *(f"{k}={v}" for k, v in data.items()),
                         "LAB_EXIT=0 PHASE=after"])
        extra = {}
        replay_dma.parse(log, receipt, boot, scan=extra)
        self.assertEqual(extra["rows"], scan())
        with self.assertRaises(ValueError):
            replay_dma.parse(log, receipt, boot)
        for stale in (log.replace("RASTER_MOVING_MASK=8", "RASTER_MOVING_MASK=0"),
                      log.replace("500=134000a1", "500=134000a2"),
                      log.replace("REFUSEE", "PASS"), log.replace("SCAN_RAW=", "LOST=")):
            with self.assertRaises(ValueError):
                replay_dma.parse(stale, receipt, boot, scan={})

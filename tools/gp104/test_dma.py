"""Private GP104 probe transcripts. No drivers, devices or privileges."""
from pathlib import Path
import struct
import tempfile
import unittest

import report
import replay_dma
import replay_engine_cache


class EngineCache(unittest.TestCase):
    @staticmethod
    def records(count=1):
        data = bytearray(200)
        struct.pack_into("<4I", data, 0, 0x793ceb00, 7, 9, 0)
        struct.pack_into("<5I", data, 64, 0, 1, 0, 1, count)
        struct.pack_into("<2I", data, 100, 0x95a6f500, 0xffffffff)
        struct.pack_into("<I", data, 180, 1)
        return data

    def test_compare_every_byte_including_software_and_normalized_lanes(self):
        for count in (1, 2):
            expected = self.records(count)
            routes = {7: (0, [0, 1])}
            for offset in range(200):
                actual = expected.copy()
                actual[offset] ^= 1
                inactive = (offset % 100 in (*range(68, 72), *range(76, 80))
                            and (offset >= 100 or count == 1))
                if inactive:
                    rows, differences = replay_engine_cache.compare(actual, expected, routes)
                    self.assertEqual(differences, 1)
                    self.assertEqual(rows[7][3], tuple(range(count)))
                else:
                    with self.assertRaises(ValueError):
                        replay_engine_cache.compare(actual, expected, routes)

    def test_cache_refuses_invalid_or_unrouted_rows(self):
        for count, routes in ((0, {7: (0, [0])}), (3, {7: (0, [0])}), (1, {7: (0, [1])}),
                              (1, {7: (1, [0])}), (1, {8: (0, [0])})):
            data = self.records(count)
            with self.assertRaises(ValueError):
                replay_engine_cache.compare(data, data, routes)


def fixture():
    # Declare two host tags in reverse order, with two distinct lanes.
    ptop = [0x800840fd, 0x94400e3e, 67, 0x80004005, 0x84000e3e, 3] + [0] * 58
    notes = [(0x400, 1), (0x401, 0x00200006), (0x402, 0), (0x403, 2),
             (0x407, 0x208), (0x409, 0x134000a1), (0x40a, 2), (0x408, 0x100),
             (0x410, 1), (0x411, 4), *enumerate(ptop, 0x440)]
    for base in (0x490, 0x4d0):
        notes += [(base + i, 0) for i in [0, 1, 16, 17, 33, 37]]
    return notes + [(0x482, 0x208), (0x481, 0), (0x404, 2), (0x405, 0)]


class Dma(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for key, value in dict(detached=report.BDF, identity="verified", claims="1 3").items():
            (self.root / key).write_text(value)

    def decode(self, notes, ok=False, extra=""):
        lines = report.PROBE + [f"bringup note 4c47{k:04x} {v:08x}" for k, v in notes]
        if extra:
            lines.append(extra)
        (self.root / "kernel.log").write_text("".join(
            f"nvidia_rs {report.BDF}: {line}\n" for line in lines))
        data, passed = report.verdict(self.root, "dma-observe")
        self.assertEqual(passed, ok)
        for key in ("GPU_ENGINES_QUIESCED", "WPR_VPR_CAPTURE", "PMU_START", "PMU_RESET",
                    "VRAM_RESERVATION_START", "VRAM_READBACK", "FIRMWARE_AUTH", "ACR_SEC2_BOOT"):
            self.assertEqual(data[key], "NON_ATTEINT")
        self.assertEqual(data["VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["RUNLIST_OWNERSHIP"], "NON_ETABLIE")
        return data

    def test_replay_reconstructs_exact_log_and_rejects_stale_reports(self):
        boot = "01234567-aaaa-bbbb-cccc-123456789abc"
        head, kernel, digest = "2" * 40, "7.3.8-test", "1" * 64
        receipt = f"{head} {kernel} {digest}"
        rows = dict(fixture())
        rows.update({0x4a1: 0x8000, 0x4f5: 0x8000})
        data = self.decode(list(rows.items()), True)
        lines = [f"REPORT=/var/log/nvdriver-gp104/{boot}/handoff-abcdef",
                 "LIVE=PASS VALIDATION=36/36", f"DMA_BUILD={head}", f"DMA_KERNEL={kernel}",
                 f"DMA_MODULE_SHA256={digest}", *(f"{k}={v}" for k, v in data.items()),
                 "LAB_EXIT=0 PHASE=after"]
        log = "\n".join(lines)
        notes, routes = replay_dma.parse(log, receipt, boot)
        self.assertEqual(notes, list(rows.items())[4:-3])
        self.assertEqual(routes, {1: (0, [0]), 5: (2, [1])})
        for stale in (log.replace(head, "3" * 40), log.replace(digest, "4" * 64),
                      log.replace(boot, boot[::-1]), log.replace("00008000", "00008001"),
                      log.replace("NON_ETABLIE", "PASS"), log + "\nLAB_EXIT=0 PHASE=after",
                      log.replace("PCI_COMMAND_END=0002", "PCI_COMMAND_END=0006")):
            with self.assertRaises(ValueError):
                replay_dma.parse(stale, receipt, boot)

    def test_retained_console_requires_complete_ordered_roundtrip(self):
        tail = [(0xc00, 0x803), (0xc01, 8294400), (0xc02, 98304),
                (0xc03, 8294400), (0xc04, 0x803), (0xcff, 0)]
        mode = "mire-observe"

        def check(notes, expected=False):
            self.decode(notes)
            data, ok = report.verdict(self.root, mode)
            self.assertEqual(ok, expected)
            self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
            self.assertEqual(data["MIRE_VISIBLE"], "NON_CONFIRMEE")
            self.assertEqual(data["PMU_START"], "NON_ATTEINT")
            return data

        check(fixture()+tail)
        (self.root/"console").write_text("nvrs-gp104")
        data = check(fixture()+tail, True)
        self.assertEqual(data["CONSOLE_FB"], "nvrs-gp104")
        self.assertEqual(data["IMAGE_RESTORED"], "PASS")
        for i in range(len(tail)):
            check(fixture()+tail[:i]+tail[i+1:])
            check(fixture()+tail[:i]+tail[i:]+[tail[i]])
        check(fixture()[:-1]+tail)
        data = check(fixture()+tail[:3]+[(0xcff, 2**32-110)])
        self.assertEqual(data["MIRE_RC"], -110)
        self.assertEqual(data["IMAGE_RESTORED"], "NON_CONFIRMEE")
        (self.root/"first-open.errno").write_text("0")
        check(fixture()+tail)

    @staticmethod
    def window_trace(saved=(1, 0x3a), periods=(1, 1)):
        from test_scan import fifo
        initial = [4096, 0, 0x77, 32, 0, 0, 0x400e0100, 0, 1, 0x20420100, 16, 7]
        words = [2, 3, 0, 1, 4, 5, 0, 1, 8, 9, 0x3a]
        echoes = []
        for raw, period, mask, offset, slots in (
                (saved[0], periods[0], 15, 0xdb0, range(8)),
                (saved[1], periods[1], 3, 0xdc0, range(8, 11))):
            start = raw & mask
            for i in slots:
                if words[i] & mask == start:
                    words[i] = raw
            for j in range(period):
                echoes.append((offset + j, start if period == 1 else (start+j+1) % period))
        masks = [1, 3, 7, 15, 31, 63, 127]
        table = dict(fifo())
        for tag, (kind, instance, bit) in enumerate([
                (0, 0, 12), (16, 0, 15), (14, 0, 18), (13, 0, 14), (14, 1, 19),
                (19, 2, 21), (19, 3, 22), (19, 0, 6), (19, 1, 7)]):
            i = 0x440 + 3*tag
            table[i] |= instance << 26
            table[i+1] = (table[i+1] & ~(31 << 9)) | bit << 9
            table[i+2] = kind << 2 | 3
        notes = [(0xd00, 1), (0xd61, 0x6cd0c0),
                 *enumerate([*initial, 65536, 32768, 4096], 0xd01),
                 *enumerate(initial, 0xd80), *enumerate(initial, 0xda0),
                 *enumerate(saved, 0xd18), *echoes, *enumerate(masks, 0xd10),
                 (0xd17, 127), (0xd1a, 4096), *enumerate([*words, *saved], 0xd20),
                 *enumerate([*words, *saved], 0xd30), *enumerate(initial, 0xd40),
                 (0xd4d, 4096), (0xd4c, 127), *enumerate(masks[-2::-1], 0xd50),
                 *enumerate([0]*5, 0xd56), *enumerate(saved, 0xd5d),
                 (0xd5c, 4096), *enumerate(initial, 0xd90), (0xd5b, 1),
                 (0xd60, 1), (0xdff, 0)]
        return table, notes

    def nvdec_trace(self, minimal=False):
        (self.root/"console").write_text("nvrs-gp104")
        table, tail = self.window_trace((0x08000000, 3), (16, 4))
        rows = list(table.items())
        for k, v in tail:
            if k in (0xd20, 0xd30):
                base = 0xdd0 if k == 0xd20 else 0xde0
                if k == 0xd20:
                    rows.append((0xdf0, 1))
                if minimal:
                    rows.extend(enumerate([0, 0, 1 << 19, 0, 1], base))
                    rows.append((base + 7, 0x10000))
                else:
                    rows.extend(enumerate([10, 1, 1 << 23, 10, 0, 64, 16, 0x80000007, 0xf0000123], base))
            if k == 0xd5b:
                rows.append((0xdf1, 0 if minimal else 127))
            rows.append((k, 0x2a if minimal and k in (0xd2a, 0xd3a) else v))
            if not minimal and k in (0xd2c, 0xd3c):
                rows.append((base + 9, 0))
        return rows

    def test_capacity_needs_separate_confirmation_and_restored_pmc(self):
        rows = self.nvdec_trace()
        overrides = {0xdf1: 0x35, 0xd8b: 1, 0xdab: 1, 0xd4b: 1, 0xd9b: 1}
        for base in (0xdd0, 0xde0):
            overrides.update({base + 2: 0, base + 5: 16, base + 9: 1})
        rows = [(k, overrides.get(k, v)) for k, v in rows]
        i = rows.index((0xd4c, 127)) + 1
        off, on = 0x40002121, 0x4000a121
        power = [*enumerate([off, on, 0x3064, 0x3064, 0x20d, 0x20d,
                             on, off, off, 0, 0], 0xd65), (0xd74, 4096), (0xd75, 0x1000d)]
        def decode(sequence):
            self.decode(rows[:i] + sequence + rows[i:])
            return report.verdict(self.root, "nvdec-capacity")
        data, passed = decode(power)
        self.assertTrue(passed, data)
        self.assertEqual(data["NVDEC_IMEM_OCTETS"], 3328)
        self.assertEqual(data["NVDEC_DMEM_OCTETS"], 256)
        self.assertEqual(data["NVDEC_PMC_RETOUR"], "CONFIRME")
        self.assertEqual(data["NVDEC_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.assertFalse(report.verdict(self.root, "nvdec-observe")[1])
        boot = "01234567-aaaa-bbbb-cccc-123456789abc"
        head, kernel, digest = "2" * 40, "7.3.8-test", "1" * 64
        receipt = f"{head} {kernel} {digest}"
        log = "\n".join([f"REPORT=/var/log/nvdriver-gp104/{boot}/handoff-abcdef",
                         "LIVE=PASS VALIDATION=36/36", f"DMA_BUILD={head}", f"DMA_KERNEL={kernel}",
                         f"DMA_MODULE_SHA256={digest}", *(f"{k}={v}" for k, v in data.items()),
                         "LAB_EXIT=0 PHASE=after"])
        replay_dma.parse(log, receipt, boot, window=True, nvdec=True, capacity=True)
        with self.assertRaises(ValueError):
            replay_dma.parse(log, receipt, boot, window=True, nvdec=True)
        for key in ("NVDEC_PMC_RETOUR", "NVDEC_IMEM_OCTETS", "NVDEC_DMEM_OCTETS", "NVDEC_HWCFG1"):
            with self.assertRaises(ValueError):
                replay_dma.parse(log.replace(f"{key}=", f"{key}=X"), receipt, boot,
                                 window=True, nvdec=True, capacity=True)
        for j, (key, value) in enumerate(power):
            for replacement in [[], [(key, value ^ 1)], [(key, value)] * 2]:
                self.assertFalse(decode(power[:j] + replacement + power[j+1:])[1])
        self.assertFalse(decode([])[1])
        for raw in (0x20c, 13, 0xbad0020d, 0xffffffff):
            wrong = power[:]
            wrong[4:6] = [(0xd69, raw), (0xd6a, raw)]
            wrong[-1] = (0xd75, (raw & 511) | ((raw >> 9) & 511) << 16)
            self.assertFalse(decode(wrong)[1])
        failed, ok = decode(power[:2] + [(0xd73, 0x84108), (0xd76, 3)])
        self.assertFalse(ok)
        self.assertEqual(failed["NVDEC_CONTROLE_PERDU"], 1)
        self.assertEqual(failed["NVDEC_PMC_INCERTAIN"], 1)
        self.assertEqual(failed["NVDEC_ECHEC_LECTURE"], "084108")

    def test_nvdec_qualification_is_only_a_stopped_engine_observation(self):
        rows = self.nvdec_trace()
        replace = {0xdf1: 0x35, 0xd8b: 1, 0xdab: 1, 0xd4b: 1, 0xd9b: 1}
        replace.update({0xd20: 0x1ffffe02, 0xd30: 0x1ffffe02})
        for base in (0xdd0, 0xde0):
            replace.update({base + 2: 0, base + 5: 16, base + 9: 1})
        rows = [(k, replace.get(k, v)) for k, v in rows]
        rows.insert(rows.index((0xd00, 1)), (0xd77, 3584))
        rows.insert(rows.index((0xd77, 3584)), (0xd7d, 1))
        rows.insert(rows.index((0xd60, 1)), (0xd7e, 1))
        rows.insert(rows.index((0xd61, 0x6cd0c0)) + 1, (0xd7f, 1))
        rows.insert(rows.index((0xd5b, 1)), (0xd8d, 1))
        i = rows.index((0xd4c, 127)) + 1
        off, on = 0x40002121, 0x4000a121
        rows[i:i] = [(0xd8c, 1), (0xd8e, 0x9d), *enumerate([off, on, 0x996b1136, 0x996b1136, 0x2040c028,
                                 0x2040c028, on], 0xd65),
                     *enumerate([16, 1, 16, 1], 0xd78),
                     *enumerate([off, off, 0, 0], 0xd6c),
                     (0xd74, 4096), (0xd7c, off), (0xd75, 0x600028)]
        def decode(sequence):
            self.decode(sequence)
            return report.verdict(self.root, "nvdec-qualification")
        self.assertFalse(decode(rows)[1])
        (self.root / "claims").write_text("0 1 3")
        self.assertFalse(decode(rows)[1])
        for status in ("unavailable", "host-retained\nhost-retained", "1"):
            (self.root / "lsfm").write_text(status)
            bad, ok = decode(rows)
            self.assertFalse(ok)
            self.assertNotIn("NVDEC_LSFM_ACR", bad)
        (self.root / "lsfm").write_text("host-retained\n")
        data, passed = decode(rows)
        self.assertTrue(passed, data)
        self.assertFalse(report.verdict(self.root, "nvdec-capacity")[1])
        self.assertEqual(data["NVDEC_RETOUR"], "SANS_DEMARRAGE")
        self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_ATTEINTE")
        self.assertEqual(data["NVDEC_AUTORISATION_START"], "REFUSEE")
        self.assertEqual(data["NVDEC_BAR0"], "RESERVATION_EXCLUSIVE")
        self.assertEqual(data["NVDEC_CONFIG_PCI"], "VERROUILLEE_PENDANT_FENETRE")
        self.assertEqual(data["NVDEC_CONSOLE"], "SANS_FERMETURE")
        self.assertEqual(data["NVDEC_CACHE_FIFO"], "MEME_INSTANCE")
        self.assertEqual(data["NVDEC_ALIMENTATION"], "D0_REFERENCE_CONSERVEE")
        self.assertEqual(data["NVDEC_ACR_WPR1"], "FIN_NULLE")
        self.assertEqual(data["NVDEC_LSFM_ACR"], "OBJETS_HOTE_CONSERVES")
        self.assertEqual(data["NVDEC_LSFM_CLIENTS"], "0000009d")
        self.assertEqual(data["FIRMWARE_AUTH"], "NON_ATTEINT")
        self.assertEqual(data["NVDEC_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.assertNotIn("NVDEC_TRANSITION_VPR", data)
        self.assertNotIn("NVDEC_VPR_APRES_PMC", data)
        self.assertNotIn("NVDEC_WPR_APRES_LISTES", data)
        words = [0x08000000, 1, 0x1ffffe02, 3, 4, 5, 8, 9, 0x3a, 3]
        captures = [(0xd8f, 10), *enumerate(words, 0xdc4), *enumerate(words, 0xdf3)]
        at = rows.index((0xd8d, 1))

        def recorded(samples):
            return decode(rows[:at] + samples + rows[at:])

        current, ok = recorded(captures)
        self.assertTrue(ok, current)
        self.assertEqual(current["NVDEC_TRANSITION_VPR"], "NON_OBSERVEE_SANS_DEMARRAGE")
        self.assertEqual(current["NVDEC_FALCON_AUTH"], "NON_ATTEINTE")
        self.assertEqual(current["VRAM_REUSE"], "REFUSEE")
        for step in ("PMC", "LISTES"):
            self.assertEqual(current[f"NVDEC_WPR_APRES_{step}"], " ".join(f"{x:08x}" for x in words[:6]))
            self.assertEqual(current[f"NVDEC_VPR_APRES_{step}"], " ".join(f"{x:08x}" for x in words[6:]))
        for j, (key, value) in enumerate(captures):
            for bad in [[], [(key, value ^ 16)], [(key, value)] * 2]:
                result, ok = recorded(captures[:j] + bad + captures[j+1:])
                self.assertFalse(ok)
                self.assertNotIn("NVDEC_TRANSITION_VPR", result)
        # Matching changes at both later stages still diverge from
        # the two earlier samples, including the inherited selector 3.
        for i in range(10):
            self.assertFalse(recorded([(k, v ^ 16 if k in (0xdc4+i, 0xdf3+i) else v)
                                       for k, v in captures])[1])
        self.assertFalse(recorded(captures[:1] + captures[11:] + captures[1:11])[1])
        for j, (key, value) in enumerate(rows):
            if 0xd77 <= key <= 0xd7f or key in (0xd8c, 0xd8d, 0xd8e):
                for bad in [[], [(key, value ^ 1)], [(key, value)] * 2]:
                    result, passed = decode(rows[:j] + bad + rows[j+1:])
                    self.assertFalse(passed)
                    self.assertNotIn("NVDEC_RETOUR", result)
                    self.assertNotIn("NVDEC_BAR0", result)
        # Neither an old transcript nor markers moved inside the operation
        # can attest to the scope of the private PCI lock.
        self.assertFalse(decode([(k, v) for k, v in rows if k not in (0xd7d, 0xd7e)])[1])
        for marker, other in [(0xd7d, 0xd00), (0xd7e, 0xd5b), (0xd7f, 0xd8c), (0xd8c, 0xd8d)]:
            changed = rows.copy()
            i, j = changed.index((marker, 1)), changed.index((other, 1))
            changed[i], changed[j] = changed[j], changed[i]
            self.assertFalse(decode(changed)[1])
        for lo, hi in [(2, 3), (0x22, 0x43), (0x32, 0x13)]:
            other = {0xd20: lo, 0xd30: lo, 0xd21: hi, 0xd31: hi}
            result, ok = decode([(k, other.get(k, v)) for k, v in rows])
            self.assertFalse(ok)
            self.assertNotIn("NVDEC_ACR_WPR1", result)
        for regs, bit in [((0xd78, 0xd7a), 16), ((0xd79, 0xd7b), 2),
                          ((0xd08, 0xd87, 0xda7, 0xd47, 0xd97), 1 << 20)]:
            self.assertFalse(decode([(k, v ^ bit if k in regs else v) for k, v in rows])[1])

    def test_nvdec_qualification_replay_parse_accepts_both_formats_and_rejects_forgery(self):
        rows = self.nvdec_trace()
        replace = {0xdf1: 0x35, 0xd8b: 1, 0xdab: 1, 0xd4b: 1, 0xd9b: 1}
        replace.update({0xd20: 0x1ffffe02, 0xd30: 0x1ffffe02})
        for base in (0xdd0, 0xde0):
            replace.update({base + 2: 0, base + 5: 16, base + 9: 1})
        rows = [(k, replace.get(k, v)) for k, v in rows]
        rows.insert(rows.index((0xd00, 1)), (0xd77, 3584))
        rows.insert(rows.index((0xd77, 3584)), (0xd7d, 1))
        rows.insert(rows.index((0xd60, 1)), (0xd7e, 1))
        rows.insert(rows.index((0xd61, 0x6cd0c0)) + 1, (0xd7f, 1))
        rows.insert(rows.index((0xd5b, 1)), (0xd8d, 1))
        i = rows.index((0xd4c, 127)) + 1
        off, on = 0x40002121, 0x4000a121
        rows[i:i] = [(0xd8c, 1), (0xd8e, 0x9d), *enumerate([off, on, 0x996b1136, 0x996b1136, 0x2040c028,
                                 0x2040c028, on], 0xd65),
                     *enumerate([16, 1, 16, 1], 0xd78),
                     *enumerate([off, off, 0, 0], 0xd6c),
                     (0xd74, 4096), (0xd7c, off), (0xd75, 0x600028)]
        (self.root / "claims").write_text("0 1 3")
        (self.root / "lsfm").write_text("host-retained\n")

        boot = "01234567-aaaa-bbbb-cccc-123456789abc"
        head, kernel, digest = "2" * 40, "7.3.8-test", "1" * 64
        receipt = f"{head} {kernel} {digest}"

        def format_log(data):
            return "\n".join([
                f"REPORT=/var/log/nvdriver-gp104/{boot}/handoff-abcdef",
                "LIVE=PASS VALIDATION=36/36",
                f"DMA_BUILD={head}",
                f"DMA_KERNEL={kernel}",
                f"DMA_MODULE_SHA256={digest}",
                *(f"{k}={v}" for k, v in data.items()),
                "LAB_EXIT=0 PHASE=after",
            ])

        # Historical format (no 0x8f readback block).
        self.decode(rows)
        hist_data, hist_ok = report.verdict(self.root, "nvdec-qualification")
        self.assertTrue(hist_ok, hist_data)
        hist_log = format_log(hist_data)
        replay_dma.parse(hist_log, receipt, boot, window=True, nvdec=True, capacity=True, qualify=True)
        with self.assertRaises(ValueError):
            replay_dma.parse(hist_log, receipt, boot, window=True, nvdec=True, capacity=False, qualify=True)
        with self.assertRaises(ValueError):
            replay_dma.parse(hist_log, receipt, boot, window=True, nvdec=True, capacity=True, qualify=False)
        for injected in (
            "NVDEC_TRANSITION_VPR=NON_OBSERVEE_SANS_DEMARRAGE",
            "NVDEC_VPR_APRES_PMC=00000008 00000009 0000003a 00000003",
        ):
            forged = hist_log.replace("LAB_EXIT=0 PHASE=after", f"{injected}\nLAB_EXIT=0 PHASE=after")
            with self.assertRaises(ValueError, msg=injected):
                replay_dma.parse(forged, receipt, boot, window=True, nvdec=True, capacity=True, qualify=True)

        # Current d463315c format (with 0x8f + 0xc4..0xcd + 0xf3..0xfc readbacks).
        words = [0x08000000, 1, 0x1ffffe02, 3, 4, 5, 8, 9, 0x3a, 3]
        captures = [(0xd8f, 10), *enumerate(words, 0xdc4), *enumerate(words, 0xdf3)]
        at = rows.index((0xd8d, 1))
        self.decode(rows[:at] + captures + rows[at:])
        cur_data, cur_ok = report.verdict(self.root, "nvdec-qualification")
        self.assertTrue(cur_ok, cur_data)
        cur_log = format_log(cur_data)
        replay_dma.parse(cur_log, receipt, boot, window=True, nvdec=True, capacity=True, qualify=True)
        decisive = (
            "NVDEC_FALCON_AUTH",
            "NVDEC_AUTORISATION_START",
            "NVDEC_START",
            "NVDEC_RETOUR",
            "NVDEC_PROTECTIONS",
            "NVDEC_LSFM_ETAT",
            "NVDEC_TRANSITION_VPR",
            "NVDEC_WPR_APRES_PMC",
            "NVDEC_VPR_APRES_PMC",
            "NVDEC_WPR_APRES_LISTES",
            "NVDEC_VPR_APRES_LISTES",
            "VRAM_REUSE",
        )
        for field in decisive:
            line = f"{field}={cur_data[field]}"
            self.assertIn(line, cur_log)
            for mutated in ("", f"{field}=FALSIFIE"):
                with self.assertRaises(ValueError, msg=f"{field}:{mutated}"):
                    replay_dma.parse(
                        cur_log.replace(line, mutated, 1),
                        receipt,
                        boot,
                        window=True,
                        nvdec=True,
                        capacity=True,
                        qualify=True,
                    )
        for injected in ("NVDEC_SCTL=00000001", "NVDEC_IRQSTAT=00000000"):
            forged = cur_log.replace("LAB_EXIT=0 PHASE=after", f"{injected}\nLAB_EXIT=0 PHASE=after")
            with self.assertRaises(ValueError, msg=injected):
                replay_dma.parse(forged, receipt, boot, window=True, nvdec=True, capacity=True, qualify=True)

        # Full format (218 notes: 0x8f readbacks + 9 passive NVDEC0 state notes).
        state_notes = [
            (0xd9c, 0x00000050),
            (0xd9d, 0x0000fff2),
            (0xd9e, 0x00000010),
            (0xd9f, 0x00000001),
            (0xdac, 0x00000000),
            (0xdad, 0x00000000),
            (0xdae, 0x00000001),
            (0xdaf, 0x00000011),
            (0xdce, 0x00000110),
        ]
        pos_6b = rows.index((0xd6b, on))
        full_rows = rows[:pos_6b] + state_notes + rows[pos_6b:]
        full_at = full_rows.index((0xd8d, 1))
        full_rows = full_rows[:full_at] + captures + full_rows[full_at:]
        self.assertEqual(len([k for k, _ in full_rows if k >= 0xd00]), 218)
        self.decode(full_rows)
        full_data, full_ok = report.verdict(self.root, "nvdec-qualification")
        self.assertTrue(full_ok, full_data)
        self.assertEqual(full_data["NVDEC_IRQ_PENDING"], "00000010")
        self.assertEqual(full_data["NVDEC_IRQSTAT"], "00000050")
        self.assertEqual(full_data["NVDEC_IRQMASK"], "0000fff2")
        self.assertEqual(full_data["NVDEC_IRQDEST"], "00000010")
        self.assertEqual(full_data["NVDEC_ITFEN"], "00000001")
        self.assertEqual(full_data["NVDEC_MAILBOX0"], "00000000")
        self.assertEqual(full_data["NVDEC_MAILBOX1"], "00000000")
        self.assertEqual(full_data["NVDEC_SCTL"], "00000001")
        self.assertEqual(full_data["NVDEC_READY_STATE"], "00000011")
        self.assertEqual(full_data["NVDEC_BASE2_24"], "00000110")
        self.assertEqual(full_data["NVDEC_START"], "NON_ATTEINT")
        self.assertEqual(full_data["NVDEC_FALCON_AUTH"], "NON_ATTEINTE")
        self.assertEqual(full_data["NVDEC_AUTORISATION_START"], "REFUSEE")
        self.assertEqual(full_data["NVDEC_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(full_data["VRAM_REUSE"], "REFUSEE")

        full_log = format_log(full_data)
        replay_dma.parse(full_log, receipt, boot, window=True, nvdec=True, capacity=True, qualify=True)
        state_fields = (
            "NVDEC_IRQSTAT",
            "NVDEC_IRQMASK",
            "NVDEC_IRQDEST",
            "NVDEC_IRQ_PENDING",
            "NVDEC_ITFEN",
            "NVDEC_MAILBOX0",
            "NVDEC_MAILBOX1",
            "NVDEC_SCTL",
            "NVDEC_READY_STATE",
            "NVDEC_BASE2_24",
        )
        for field in state_fields:
            line = f"{field}={full_data[field]}"
            self.assertIn(line, full_log)
            for mutated in ("", f"{field}=deadbeef"):
                with self.assertRaises(ValueError, msg=f"{field}:{mutated}"):
                    replay_dma.parse(
                        full_log.replace(line, mutated, 1),
                        receipt,
                        boot,
                        window=True,
                        nvdec=True,
                        capacity=True,
                        qualify=True,
                    )
        # Reject deletion, duplication, poison words, and reordering of each state note.
        for j, (key, value) in enumerate(state_notes):
            idx = pos_6b + j
            for bad in (
                full_rows[:idx] + full_rows[idx + 1:],
                full_rows[:idx] + [(key, value), (key, value)] + full_rows[idx + 1:],
                full_rows[:idx] + [(key, 0xffffffff)] + full_rows[idx + 1:],
                full_rows[:idx] + [(key, 0xbad00001)] + full_rows[idx + 1:],
            ):
                self.decode(bad)
                self.assertFalse(report.verdict(self.root, "nvdec-qualification")[1], f"{key:x}")
            swapped = full_rows[:]
            other = idx + 1 if j + 1 < len(state_notes) else idx - 1
            swapped[idx], swapped[other] = swapped[other], swapped[idx]
            self.decode(swapped)
            self.assertFalse(report.verdict(self.root, "nvdec-qualification")[1], f"swap {key:x}")

    def test_nvdec_conditional_reads_and_replay(self):
        boot = "01234567-aaaa-bbbb-cccc-123456789abc"
        head, kernel, digest = "2" * 40, "7.3.8-test", "1" * 64
        receipt = f"{head} {kernel} {digest}"
        for minimal in (False, True):
            rows = self.nvdec_trace(minimal)
            self.decode(rows)
            self.assertFalse(report.verdict(self.root, "window-observe")[1])
            data, ok = report.verdict(self.root, "nvdec-observe")
            self.assertTrue(ok)
            self.assertEqual(data["NVDEC_RELEVES"], "2/2")
            self.assertEqual(data["NVDEC_START"], "NON_ATTEINT")
            self.assertEqual(data["NVDEC_CAPACITE"], "NON_LUE")
            self.assertEqual(data["NVDEC_OWNERSHIP"], "NON_ETABLIE")
            self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
            self.assertEqual(data["NVDEC_ACR_384"], "INCHANGE" if minimal else "MISE_A_UN")
            self.assertEqual(data["NVDEC_FUSE_VPR_BIT0"], "NON_LU" if minimal else 0)
            self.assertEqual(data["NVDEC_PLAGE_CA8"], "BASE_NON_LUE" if minimal else "[0x12300000,0x12a00000)")
            for name in ("ACR_383", "DIAGNOSTIC_4C0", "VPR_ACTIF", "LS_FUSE_BIT0", "JTAG_BIT3"):
                self.assertEqual(data["NVDEC_" + name], int(not minimal))
            lines = [f"REPORT=/var/log/nvdriver-gp104/{boot}/handoff-abcdef",
                     "LIVE=PASS VALIDATION=36/36", f"DMA_BUILD={head}", f"DMA_KERNEL={kernel}",
                     f"DMA_MODULE_SHA256={digest}", *(f"{k}={v}" for k, v in data.items()),
                     "LAB_EXIT=0 PHASE=after"]
            log = "\n".join(lines)
            replay_dma.parse(log, receipt, boot, window=True, nvdec=True)
            for opts in ({}, {"window": True}, {"nvdec": True}):
                with self.assertRaises(ValueError):
                    replay_dma.parse(log, receipt, boot, **opts)
            for key, value in data.items():
                if key.startswith(("NVDEC_", "WPR_NVDEC_", "WPR_DEBUG_")):
                    with self.assertRaises(ValueError):
                        replay_dma.parse(log.replace(f"{key}={value}", f"{key}=X"), receipt,
                                         boot, window=True, nvdec=True)

    def test_nvdec_refuses_mixed_incomplete_or_unrestored_samples(self):
        def reject(rows):
            self.decode(rows)
            data, ok = report.verdict(self.root, "nvdec-observe")
            self.assertFalse(ok)
            self.assertEqual(data["NVDEC_RELEVES"], "INCOMPLETS")
            self.assertNotIn("NVDEC_VPR_ACTIF", data)
            self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
            self.assertEqual(data["WPR_VPR_CAPTURE"], "NON_ATTEINT")
            return data

        rows = self.nvdec_trace()
        reject([(k, v) for k, v in rows if not 0xdd0 <= k <= 0xdf1])
        for i, (k, v) in enumerate(rows):
            if 0xdd0 <= k <= 0xdf1 or k in (0xd57, 0xd59, 0xd5b, 0xd5e, 0xd60, 0xdff):
                reject(rows[:i] + rows[i+1:])
                reject(rows[:i] + rows[i:i+1] + rows[i:])
                reject(rows[:i] + [(k, v ^ 0x1000000)] + rows[i+1:])
        for changes in ({0xde3: 11, 0xdd3: 11}, {0xde7: 0xffffffff, 0xdd7: 0xffffffff},
                        {0xdd1: 0xbad00001, 0xde1: 0xbad00001}, {0xd28: 0x2008, 0xd38: 0x2008}):
            reject([(k, changes.get(k, v)) for k, v in rows])
        cut = rows.index((0xdd5, 64))
        failure = reject(rows[:cut] + [(0xdf2, 0x627100), (0xdff, 0xfffffffb)])
        self.assertEqual(failure["NVDEC_ECHEC_LECTURE"], "627100")
        reject(rows[:cut] + [rows[cut+1], rows[cut]] + rows[cut+2:])
        rows = self.nvdec_trace(True)
        i = rows.index((0xdd7, 0x10000)) + 1
        reject(rows[:i] + [(0xdd8, 0)] + rows[i:])

    def test_window_vpr_three_requires_all_cursor_proofs(self):
        (self.root/"console").write_text("nvrs-gp104")

        def verify(rows, expected=False):
            self.decode(list(table.items()) + rows)
            data, ok = report.verdict(self.root, "window-observe")
            self.assertEqual(ok, expected)
            self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
            self.assertEqual(data["WPR_VPR_CAPTURE"], "PASS" if expected else "NON_ATTEINT")
            self.assertEqual(data.get("SELECTEURS_RESTITUES") == "PASS", expected)
            return data

        for periods in ((1, 1), (6, 4), (8, 1), (16, 4)):
            table, notes = self.window_trace((0x08000000, 3), periods)
            notes = [(k, 1 if k in (0xd8b, 0xdab, 0xd4b, 0xd9b) else v) for k, v in notes]
            data = verify(notes, True)
            self.assertEqual((data["WPR_PERIODE"], data["VPR_PERIODE"]), periods)
            self.assertEqual((data["WPR_SELECTEUR_INITIAL"], data["VPR_SELECTEUR_INITIAL"]), (0, 3))
            self.assertEqual(data["VPR_WORDS"], "00000008 00000009 0000003a")
            self.assertEqual(len(data["LISTES_BRUT"].split()), len(notes))
            for i, (k, v) in enumerate(notes):
                if k in (0xd18, 0xd19, 0xd2b, 0xd2c, 0xd3b, 0xd3c, 0xd5d, 0xd5e) or 0xdb0 <= k < 0xdc4:
                    verify(notes[:i] + notes[i+1:])
                    verify(notes[:i] + [(k, v ^ 16)] + notes[i+1:])
                    verify(notes[:i] + [(k, v ^ 1)] + notes[i+1:])
        old = notes[:notes.index((0xd19, 3))+1] + [(0xdff, 0xffffffa1)]
        self.assertEqual(verify(old)["LISTES_REFUS"], "AVANT_SUSPENSION_INDICE_VPR")
        for k in (0xd61, 0xdab, 0xd19, 0xdff):
            self.assertNotIn("LISTES_REFUS", verify([(i, v ^ int(i == k)) for i, v in old]))
        for periods in ((2, 4), (5, 4), (6, 3)):
            table, notes = self.window_trace((0, 0), periods)
            verify(notes)
        table, notes = self.window_trace((6, 3))
        verify(notes)
        table, notes = self.window_trace((5, 0x456789af), (6, 4))
        verify(notes, True)

    def test_window_replay_requires_both_passes_and_all_derived_fields(self):
        boot = "01234567-aaaa-bbbb-cccc-123456789abc"
        head, kernel, digest = "2" * 40, "7.3.8-test", "1" * 64
        receipt = f"{head} {kernel} {digest}"
        (self.root/"console").write_text("nvrs-gp104")
        table, tail = self.window_trace((0x08000000, 3), (16, 4))
        self.decode(list(table.items()) + tail)
        data, ok = report.verdict(self.root, "window-observe")
        self.assertTrue(ok)
        lines = [f"REPORT=/var/log/nvdriver-gp104/{boot}/handoff-abcdef",
                 "LIVE=PASS VALIDATION=36/36", f"DMA_BUILD={head}", f"DMA_KERNEL={kernel}",
                 f"DMA_MODULE_SHA256={digest}", *(f"{k}={v}" for k, v in data.items()),
                 "LAB_EXIT=0 PHASE=after"]
        log = "\n".join(lines)
        notes, routes = replay_dma.parse(log, receipt, boot, window=True)
        self.assertEqual(notes, list(table.items())[4:-3])
        self.assertEqual(len(routes), 9)
        with self.assertRaises(ValueError):
            replay_dma.parse(log, receipt, boot)
        with self.assertRaises(ValueError):
            replay_dma.parse(log, receipt, boot, window=True, scan={})
        for field in ("LISTES_BRUT", "LISTES_RESTITUEES", "SELECTEURS_RESTITUES",
                      "SEC2_DMACTL", "WPR_WORDS", "VPR_CANDIDAT", "VPR_WORDS", "CONSOLE_FB",
                      "SCANOUT_AFTER", "VRAM_REUSE", "ETAT_FINAL"):
            item = f"{field}={data[field]}"
            for other in ("", item + "x", item + "\n" + item):
                with self.assertRaises(ValueError, msg=field):
                    replay_dma.parse(log.replace(item, other), receipt, boot, window=True)
        for word in ("38=00000008", "3a=0000003a", "5e=00000003", "ff=00000000"):
            self.assertIn(word, log)
            for other in ("", word + " " + word, word[:-1] + "f"):
                with self.assertRaises(ValueError, msg=word):
                    replay_dma.parse(log.replace(word, other), receipt, boot, window=True)

    def test_window_reports_first_cursor_failure_even_after_recovery(self):
        table, notes = self.window_trace((0x08000000, 3))
        (self.root/"console").write_text("nvrs-gp104")

        def failed(tail):
            self.decode(list(table.items()) + tail)
            data, ok = report.verdict(self.root, "window-observe")
            self.assertFalse(ok)
            self.assertNotIn("SELECTEURS_RESTITUES", data)
            self.assertEqual(data["WPR_VPR_CAPTURE"], "NON_ATTEINT")
            return data

        refusal = [(0xdff, 2**32-116)]
        for port, reg, key, saved in [("WPR", 0x100cd4, 0xdb0, 0x08000000),
                                      ("VPR", 0x100cd0, 0xdc0, 3)]:
            i = next(i for i, (k, _) in enumerate(notes) if k == key)
            mark = [(0xd64, reg)]
            why = "AVANT_SUSPENSION_LECTURE_" + port
            self.assertEqual(failed(notes[:i] + mark + [(0xdff, 2**32-5)])["LISTES_REFUS"], why)
            diff = [(0xd70, reg), (0xd71, saved ^ 16), (0xd72, saved)]
            data = failed(notes[:i+1] + diff + mark + refusal)
            self.assertEqual(data["LISTES_REFUS"], why)
            self.assertEqual(data["LISTES_LU"], f"{saved ^ 16:08x}")
            self.assertNotIn("LISTES_REFUS", failed(notes[:i+1] + diff[1:] + mark + refusal))
            second = [(0xd70, 0x2630), (0xd71, 0xff), (0xd72, 0x7f)]
            data = failed(notes[:notes.index((0xd1a, 4096))+1] + diff + second +
                          [(0xd58, 2**32-16), (0xd59, 7), (0xd5a, 1)] + refusal)
            self.assertEqual(data["LISTES_REGISTRE"], f"{reg:06x}")
            self.assertEqual(data["LISTES_ATTENDU"], f"{saved:08x}")
            self.assertEqual(data["RETOUR_SELECTEUR_RESTANT"], 1)
            self.assertNotIn("LISTES_REFUS", data)

    def test_window_rejects_partial_or_wrong_generation(self):
        table, notes = self.window_trace()
        initial = [v for k, v in notes if 0xd01 <= k <= 0xd0c]

        def check(rows, expected=False):
            self.decode(list(table.items()) + rows)
            data, ok = report.verdict(self.root, "window-observe")
            self.assertEqual(ok, expected)
            self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
            self.assertEqual(data["PMU_START"], "NON_ATTEINT")
            self.assertEqual(data["RUNLIST_OWNERSHIP"], "NON_ETABLIE")
            return data

        check(notes)
        (self.root/"console").write_text("nvrs-gp104")
        result = check(notes, True)
        self.assertEqual(result["LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["PMU_HALT_BIT"], 0)
        self.assertEqual(result["WPR_VPR_CAPTURE"], "PASS")
        self.assertEqual(result["SEC2_DMACTL"], "00000007")
        self.assertEqual(result["SEC2_SCRUB"], "NON_VALIDE")
        self.assertEqual(result["LISTES_MOTEURS_DESACTIVES"], "9/9")
        self.assertEqual(result["LISTES_MASQUE_PMC"], "006cd0c0")
        self.assertEqual(result["SEC2_RELEVES_COHERENTS"], "5/5")
        settled = [(k, 1 if k in (0xd8b, 0xdab, 0xd4b, 0xd9b) else v) for k, v in notes]
        ok = check(settled, True)
        self.assertEqual(ok["SEC2_DMACTL_INITIAL"], "00000007")
        self.assertEqual(ok["SEC2_DMACTL"], "00000001")
        self.assertEqual(ok["SEC2_SCRUB"], "NON_VALIDE")
        old = settled[:settled.index((0xda0, 4096))] + [(0xdff, 0xffffff8c)]
        self.assertEqual(check(old)["LISTES_REFUS"], "AVANT_SUSPENSION_VARIATION_SEC2_DMACTL")
        for code in (0xd8b, 0xdab, 0xd4b, 0xd9b):
            check([(k, 7 if k == code else v) for k, v in settled])
        for bad in (0, 3, 5, 9):
            check([(k, bad if k in (0xd8b, 0xdab, 0xd4b, 0xd9b) else v) for k, v in notes])
        check([(k, 1 if k == 0xd0c else v) for k, v in notes])
        check([(k, v) for k, v in notes if not 0xda0 <= k < 0xdac])
        self.assertEqual(len(result["LISTES_BRUT"].split()), len(notes))
        legacy = check([*enumerate([1, *initial], 0xd00), (0xdff, 0xfffffff0)])
        self.assertEqual(legacy["LISTES_REFUS"], "AVANT_SUSPENSION_SEC2_DMACTL")
        for idx in (0x408, 0x44a, 0x44b):
            table[idx] ^= 1 << {0x408: 14, 0x44a: 9, 0x44b: 2}[idx]
            check(notes)
            table[idx] ^= 1 << {0x408: 14, 0x44a: 9, 0x44b: 2}[idx]
        for offset in (0x61, 0x0c, 0x8b, 0xab, 0x4b, 0x9b):
            check([(k, v ^ int(k == 0xd00 + offset)) for k, v in notes])
        for column, value in ((10, 0x20), (4, 6)):
            check([(k, value if k in [b+column for b in (0xd01, 0xd80, 0xda0, 0xd40, 0xd90)] else v)
                   for k, v in notes])
        for i, (k, v) in enumerate(notes):
            check(notes[:i] + notes[i+1:])
            check(notes[:i] + [notes[i]] + notes[i:])
            check(notes[:i] + [(k, 0xffffffff)] + notes[i+1:])
        for index in (0x19, 0x17, 0x2a, 0x32, 0x40, 0x53, 0x58, 0x59, 0x5a, 0x5c):
            check([(k, v ^ int(k == 0xd00 + index)) for k, v in notes])
        (self.root/"first-open.errno").write_text("95")
        check(notes)

    def test_idle_samples_never_authorize(self):
        data = self.decode(fixture(), True)
        self.assertEqual(data["PCI_DMA_DRAIN"], "PASS")
        self.assertEqual(data["FIFO_OBSERVATION"], "PASS")
        self.assertEqual(data["FIFO_ROUTES"], "T1/R0/P0 T5/R2/P1")
        self.assertEqual(data["FIFO_DECISION"], "AUCUN_BIT_ACTIF_SUR_DEUX_LECTURES")
        for mode in ("inventory", "handoff", "pmu-observe"):
            self.assertFalse(report.verdict(self.root, mode)[1])

    def test_sparse_tags_and_independent_outputs(self):
        rows = dict(fixture())
        rows.update({0x4a1: 0x8000, 0x4b1: 0x80000000, 0x4f5: 0x8000})
        data = self.decode(list(rows.items()), True)
        self.assertEqual(data["FIFO_ENGINE_BIT31_1"], "0002")
        self.assertEqual(data["FIFO_ENGINE_BIT15_1"], "0000")
        self.assertEqual(data["FIFO_ENGINE_BIT15_2"], "0020")
        self.assertEqual(data["FIFO_ENGINE_BIT31_2"], "0000")
        self.assertEqual(data["FIFO_PBDMA_BIT15_1"], "0002")
        self.assertEqual(data["FIFO_CHANGED"], "OUI")
        self.assertEqual(data["FIFO_DECISION"], "ACTIVITE_OBSERVEE")

    def test_truncation_duplicate_or_foreign_stage(self):
        rows = fixture()
        for i in range(len(rows)):
            self.decode(rows[:i] + rows[i + 1:])
            self.decode(rows[:i + 1] + rows[i:])
        for message in ("bringup note 4c470490", "bringup note 11110000 00000000",
                        "gp104 handoff rc=0"):
            self.decode(rows, extra=message)
        (self.root / "first-open.errno").write_text("95")
        self.decode(rows)

    def test_timeout_and_final_pci_recheck(self):
        rc = 2**32 - 110
        data = self.decode(fixture()[:2] + [(0x402, rc), (0x405, rc)])
        self.assertEqual(data["DRAIN_RC"], -110)
        self.assertEqual(data["PCI_DMA_DRAIN"], "FAIL")
        for code in (0x403, 0x404):
            for value in (0, 6, 0x200002, 0xffff0002, 0xffff):
                rows = dict(fixture())
                rows[code] = value
                self.assertEqual(self.decode(list(rows.items()))["PCI_DMA_DRAIN"], "FAIL")

    def test_drain_can_succeed_before_fifo_refusal(self):
        rc = 2**32 - 5
        rows = fixture()[:4] + [(0x406, 0x100ce0), (0x481, rc), (0x404, 2), (0x405, rc)]
        data = self.decode(rows)
        self.assertEqual(data["PCI_DMA_DRAIN"], "PASS")
        self.assertEqual(data["FIFO_OBSERVATION"], "FAIL")
        self.assertEqual(data["FIFO_STOP_OFFSET"], "00100ce0")
        self.assertNotEqual(self.decode(rows[:-1])["PCI_DMA_DRAIN"], "PASS")

    def test_wrong_profile_or_invalid_data(self):
        for key, replacement in ((0x407, 0x408), (0x482, 0), (0x409, 0x13500000),
                                  (0x40a, 17), (0x410, 0), (0x411, 0), (0x440, 0),
                                  (0x441, 0x84400e3e), (0x442, 3), (0x47f, 0x80000001),
                                  (0x4a0, 0xbad00123), (0x4f1, 0xffffffff), (0x405, 1)):
            rows = dict(fixture())
            rows[key] = replacement
            self.decode(list(rows.items()))
        for marker in ("claims", "identity", "detached"):
            (self.root / marker).unlink()
            self.decode(fixture())

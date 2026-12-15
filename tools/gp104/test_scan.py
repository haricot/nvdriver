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


def surfaces(count=32, heads=9, moving=True, version=0x209):
    rows = []
    for phase, base in enumerate((0x700, 0x800)):
        rows.append((base + 0xf0, 0x90003))
        pre = [0x134000a1, 0x208, 0x40002121, count, heads, version << 16 | 0x10,
               0xabc, 0x54, 0x50000]
        rows.extend(enumerate(pre, base))
        if version == 0x208:
            legacy = [0x105, 2, 0x01ff0409, 0x01fffb09, 0x80, 0x300, 0x100, 0x400, 0x2000, 0x4000]
            rows.extend(enumerate(legacy, base+9))
            routes = [0x2101, 0x1001, 2, 2, 0, 0, 4, 4, 8, 8, 0, 0, 3, 3, 0x80000001, 0]
            rows.extend(enumerate(routes, base+0xb0))
        for h in range(4):
            if heads & (1 << h):
                line = 33*phase if h == 0 and moving else 0
                data = [line, 0x04650898, 0x001e0080, 0x04560800,
                        0x40000, 0xcafe, 0, 0x10000, 0, 0x04380780, 0x01001e00, 0xcf00,
                        0x30000, 0xbabe, 0x20000, 0x00f00140, 0x01000500, 0xcf00, line]
                rows.extend(enumerate(data, base + 0x20 + h*32))
        if version == 0x208:
            rows.extend(enumerate(routes, base+0xc0))
            rows.extend(enumerate(legacy, base+0x14))
        rows.extend(enumerate(reversed(pre[:8]), base + 0xa0))
        rows.extend([(base + 0xf1, 0x90003), (base + 0xff, 0)])
    return rows


def sor1_rows(count=32, active=True):
    profile = 0x30700f0f
    vga = [0x100, 0x803, 9, 0x20e09, 0xf30008, 0x02000300, 0x02003d00, 0, 0, 0]
    result = []
    for k, v in surfaces(count, profile, active, 0x208):
        i = k & 255
        if i in (5, 0xa2):
            v = 0x02080000
        if i == 8:
            v = 0x48070088
        for start in (9, 0x14):
            if start <= i < start+10:
                v = vga[i-start]
        if 0xb0 <= i < 0xd0:
            v = {2: 0x901, 3: 0x901, 15: 0x0f100000}.get(i & 15, 0)
        result.append((k, v))
        if i == 0xbf:
            raw = {0x61c804: 1, 0x612004: profile, 0x660220: 0x901, 0x640220: 0x901,
                   0x660230: 123, 0x640230: 456, 0x619e04: 1, 0x619e08: 0xabcdef34,
                   0x616104: 0x102, 0x616108: 0x10001, 0x61610c: 0x2222,
                   0x619f00: 9, 0x619f04: 0x20e09, 0x61940c: 0xa51b3e40, 0x619480: 0xf1234567}
            raw.update({0x61000c: 0x280, 0x612018: 4, 0x619498: 0x8000, 0x610490: 0x48070088,
                        **{0x610490+16*i: 0x40000 if i <= 4 else 0x30000 for i in range(1, 9)}})
            registers = (*report.sor1_registers(), *report.EVO_REGS)
            result.extend(enumerate((raw.get(reg, 0) for reg in registers),
                                    0x900 if k == 0x7bf else 0xb00))
    return result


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
    def test_return_requires_all_nine_controls_in_both_samples(self):
        from emulate_sor1_return import controls
        rows = {b+8: 0x48070088 for b in (0x700, 0x800)}
        for b in (0x700, 0x800):
            for h in range(4):
                rows[b+0x24+32*h] = rows[b+0x2c+32*h] = 0x40000088
        self.assertEqual(controls(rows), [0x48070088]+[0x40000088]*8)
        for reg, raw in rows.items():
            partial = rows.copy()
            del partial[reg]
            self.assertIsNone(controls(partial))
            for mask in (1, 2, 0x10000, 0x80000000):
                self.assertIsNone(controls({**rows, reg: raw ^ mask}))
        self.assertIsNone(controls(dict.fromkeys(rows, 0)))

    def test_return_uses_only_two_matching_evo_extensions(self):
        from emulate_sor1_return import evo_inputs
        channels = [0x48070088] + [0x40000088]*8
        rows = {}
        self.assertIsNone(evo_inputs(rows, channels))
        for start in (0xa36, 0xc36):
            block = [0x280, 0x21a04, 0, *channels, *([0x84]*8), *([0]*9), 0, 0x21a04, 0x280]
            rows.update(enumerate(block, start))
        self.assertEqual(evo_inputs(rows, channels), (0x280, 0x21a04, 0))
        for key in rows:
            partial = rows.copy()
            del partial[key]
            self.assertIsNone(evo_inputs(partial, channels))
            self.assertIsNone(evo_inputs({**rows, key: rows[key] ^ 0x8000}, channels))

        def changed(offsets, value):
            return {**rows, **{base+i: value for base in (0xa36, 0xc36) for i in offsets}}

        for word in (0x8000, 0x12345678, 0xabcdaffe):
            self.assertEqual(evo_inputs(changed((2, 29), word), channels), (0x280, 0x21a04, word))
        for offsets, value in [((0, 31), 0x1000280), ((1, 30), 0x21a03),
                               ((2,), 0x8000), ((2, 29), 0xbad00000), ((2, 29), 0xffffffff),
                               ((3,), 0), ((11,), 0), ((12,), 1), ((19,), 0x85),
                               ((20,), 1), ((28,), 0x80000000)]:
            self.assertIsNone(evo_inputs(changed(offsets, value), channels))

    def test_sor1_dcb_fixture_requires_one_selector_and_power_one(self):
        from emulate_sor1_dcb import supported
        words = {0x61c804: 1, 0x619e08: 0x12340001, 0x619e18: 0, 0x619e28: 0, 0x619e38: 0}
        self.assertTrue(supported(words))
        for reg, raw in ((0x61c804, 0), (0x61c804, 0x80000001),
                         (0x619e08, 0), (0x619e08, 0x101),
                         (0x619e18, 1), (0x619e28, 1), (0x619e38, 0x8000)):
            self.assertFalse(supported({**words, reg: raw}))

    def test_sor1_capture_is_not_a_release(self):
        rows = sor1_rows()
        self.assertEqual(len(rows), 980)
        prefix = fifo() + scan(heads=0x30700f0f)
        data = self.decode(prefix + rows, True, "surface-observe")
        self.assertEqual(data["SOR1_CAPTURE"], "STABLE")
        self.assertEqual(data["SOR1_SNAPSHOTS"], "2")
        self.assertEqual(data["SOR1_RESTORE"], "NON_TESTEE")
        self.assertEqual(data["SOR1_CONTEXT_1"], "00000901 0000007b 00000901 000001c8")
        self.assertEqual(data["SOR1_CONSOLE_1"], "1/34/ef 0/00/00 0/00/00 0/00/00")
        self.assertEqual(data["SOR1_PREPARE_IF_ENABLED_1"], "SKIP SKIP")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.assertEqual(data["DISPLAY_STOP_DECISION"], "BALAYAGE_ACTIF")
        values = dict(rows)
        values.update({0xb00: 0x80000000, 0xc21: 0})
        data = self.decode(prefix + list(values.items()), True, "surface-observe")
        self.assertEqual(data["SOR1_PREPARE_IF_ENABLED_2"], "WAIT REQUEST")
        self.assertEqual(data["SOR1_CAPTURE"], "VARIABLE")
        self.assertEqual(data["SOR1_REPEATED_CHANGES_2"], "1")
        values[0x8b2] = 0x801
        self.decode(prefix + list(values.items()), False, "surface-observe")
        self.assertEqual(self.decode(prefix + [(k, v) for k, v in values.items() if k < 0xb00],
                                     True, "surface-observe")["SOR1_CAPTURE"], "INCOMPLETE")

    def test_channel_ids_and_selector(self):
        prefix = fifo() + scan(heads=0x30700f0f)
        rows = dict(sor1_rows())
        def verify():
            return self.decode(prefix + list(rows.items()), True, "surface-observe")
        self.assertEqual(verify()["EVO_CAPTURE"], "STABLE")
        self.assertEqual(verify()["EVO_CLASSE_9870_SANS_OPTION"], "DEJA_SELECTIONNEE")
        for start in (0xa36, 0xc36):
            rows[start] = rows[start+31] = 0xc1000280
            rows[start+3+9] = rows[start+3+16] = 1
            rows[start+20+8] = 0x80000001
        data = verify()
        self.assertEqual(data["EVO_CAPTURE"], "STABLE")
        self.assertEqual(data["EVO_CLASSE_9870_SANS_OPTION"], "REQUETE_NECESSAIRE")
        self.assertEqual(data["EVO_ECARTS_MODELE"],
                         "CLASSE,CLASSE_B30,CORE_BASE_OVERLAY,CANAL_ACTIF,PORT_B0,PORT_B31")
        self.assertEqual(data["EVO_MASQUES_1"], "CANAUX_B0=102000 PORTS_B0=100 PORTS_B31=100")
        self.assertEqual(data["EVO_CHANNEL_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        for key in (0x708, 0x824, 0x78c, 0xa36, 0xc37, 0xa38, 0xa4a, 0xc55, 0xc48):
            rows[key] ^= 1
            data = verify()
            self.assertEqual(data["EVO_CAPTURE"], "VARIABLE")
            self.assertEqual(data["EVO_CLASSE_9870_SANS_OPTION"], "INDETERMINEE")
            self.assertEqual(data["EVO_ECARTS_MODELE"], "INDETERMINES")
            rows[key] ^= 1

    def test_idle_control_bits_do_not_prove_ownership(self):
        prefix = fifo() + scan(heads=0x30700f0f)
        rows = dict(sor1_rows())
        for base, start in ((0x700, 0xa36), (0x800, 0xc36)):
            for h in range(4):
                for off in (0x24, 0x2c):
                    rows[base+off+32*h] = 0x40000088
            for ctl in range(1, 9):
                rows[start+3+ctl] = 0x40000088
        data = self.decode(prefix + list(rows.items()), True, "surface-observe")
        self.assertEqual(data["EVO_ECARTS_MODELE"], "AUCUN_OBSERVE")
        self.assertEqual(data["EVO_CHANNEL_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.assertEqual(data["PMU_START"], "NON_ATTEINT")
        for start in (0xa36, 0xc36):
            rows[start+1] = rows[start+30] = 3
            rows[start+2] = rows[start+29] = 0
        data = self.decode(prefix + list(rows.items()), True, "surface-observe")
        self.assertEqual(data["EVO_ECARTS_MODELE"], "TETES,VGA_17")

    def test_sor1_strict_order_and_read_errors(self):
        rows = sor1_rows()
        scan_words = dict(scan(heads=0x30700f0f))
        def verify(data):
            return report.surface_details(data, scan_words, 0x90003, "3 100 200", "- - -")
        with self.assertRaises(ValueError):
            verify([(k, v) for k, v in rows if k < 0x900])
        for i, (k, v) in enumerate(rows):
            if k < 0x900:
                continue
            for change in ([], [(k, v)]*2, [(k, 0xffffffff)], [(k, 0xbad00001)]):
                with self.assertRaises(ValueError):
                    verify(rows[:i] + change + rows[i+1:])
            if v == 0x30700f0f:
                with self.assertRaises(ValueError):
                    verify(rows[:i] + [(k, v ^ 1)] + rows[i+1:])

    def test_sor1_replay_requires_both_saves_and_refuses_invented_success(self):
        rows = sor1_rows()
        data = self.decode(fifo() + scan(heads=0x30700f0f) + rows, True, "surface-observe")
        boot = "01234567-aaaa-bbbb-cccc-123456789abc"
        head, kernel, digest = "2"*40, "7.3.8-test", "1"*64
        receipt = f"{head} {kernel} {digest}"
        log = "\n".join([f"REPORT=/var/log/nvdriver-gp104/{boot}/handoff-abcdef",
                         "LIVE=PASS VALIDATION=36/36", f"DMA_BUILD={head}", f"DMA_KERNEL={kernel}",
                         f"DMA_MODULE_SHA256={digest}", *(f"{k}={v}" for k, v in data.items()),
                         "LAB_EXIT=0 PHASE=after"])
        extra = {}
        replay_dma.parse(log, receipt, boot, scan=extra, surface=True)
        self.assertEqual(extra["surface"], rows)
        for key, value in (("SOR1_CAPTURE=STABLE", "SOR1_CAPTURE=VARIABLE"),
                           ("EVO_CAPTURE=STABLE", "EVO_CAPTURE=STABLE\nEVO_STOP=PASS"),
                           ("EVO_CHANNEL_OWNERSHIP=NON_ETABLIE", "EVO_CHANNEL_OWNERSHIP=PASS"),
                           ("EVO_ECARTS_MODELE=CORE_BASE_OVERLAY", "EVO_ECARTS_MODELE=AUCUN_OBSERVE"),
                           ("a36=00000280", "a36=00000281"),
                           ("SOR1_RESTORE=NON_TESTEE", "SOR1_RESTORE=PASS"),
                           ("SOR1_SNAPSHOTS=2", "SOR1_SNAPSHOTS=2\nSOR1_STOP=PASS"),
                           ("SOR1_SNAPSHOTS=2", "SOR1_SNAPSHOTS=2\nSOR1_SNAPSHOTS=2"),
                           ("a35=a51b3e40", "a35=a51b3e41"),
                           ("c35=a51b3e40", "c35=ffffffff"),
                           ("900=00000001 ", "")):
            self.assertIn(key, log)
            with self.assertRaises(ValueError):
                replay_dma.parse(log.replace(key, value), receipt, boot, scan={}, surface=True)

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
            if mode == "surface-observe":
                (path / "fb.aperture").write_text(f"3 {0xc1000000} {0xc17e8fff}\n")
                (path / "fb.geometry").write_text("1920,1080\n32\n7680\n")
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

    def test_legacy_sample_is_not_a_reservation_or_an_acknowledgement(self):
        prefix = fifo() + scan(active=False)
        rows = surfaces(version=0x208, moving=False)
        d = self.decode(prefix + rows, True, "surface-observe")
        self.assertEqual(d["VGA_CONFIG"], "STABLE")
        self.assertEqual(d["VGA_ETAT_1"], "EVT=0 MASQUE=1 CONTROLE=00000002")
        self.assertEqual(d["VGA_BASE_2"], "RC=0 CIBLE_RM=0 VALIDE=1 ADRESSE=0x1ff040000")
        self.assertEqual(d["VGA_TRAVAIL_4"], "RC=0 CIBLE_RM=0 VALIDE=1 ADRESSE=0x1fffb0000")
        self.assertEqual(d["VGA_VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(d["DISPLAY_STOP_DECISION"], "ARRET_NON_PROUVE")
        self.assertEqual(d["VRAM_REUSE"], "REFUSEE")
        data = dict(rows)
        data.update({0x809: 0x300, 0x80b: 8, 0x817: 0x01000002})
        d = self.decode(prefix + list(data.items()), True, "surface-observe")
        self.assertEqual(d["VGA_CONFIG"], "VARIABLE")
        self.assertEqual(d["VGA_ETAT_3"], "EVT=3 MASQUE=3 CONTROLE=00000002")
        self.assertEqual(d["VGA_BASE_3"], "RC=ffff")
        self.assertIn("CIBLE_RM=1 VALIDE=0", d["VGA_TRAVAIL_4"])
        self.assertEqual(d["VRAM_REUSE"], "REFUSEE")

    def test_legacy_requires_all_four_samples(self):
        rows = surfaces(version=0x208)
        for base in (0x709, 0x714, 0x809, 0x814):
            for key in range(base, base+10):
                for replacement in ([], [(key, 0xffffffff)], [(key, 0xbad00000)], [(key, 1)]*2):
                    bad = [row for item in rows for row in (replacement if item[0] == key else [item])]
                    with self.assertRaises(ValueError):
                        report.surface_details(bad, dict(scan()), 0x90003, "3 100 200", "- - -")
        mixed = [r for r in rows if r[0] < 0x800] + [r for r in surfaces() if r[0] >= 0x800]
        with self.assertRaisesRegex(ValueError, "VGA_VERSION_VARIABLE"):
            report.surface_details(mixed, dict(scan()), 0x90003, "3 100 200", "- - -")

    def test_crtc_pre_ack_never_grants_memory(self):
        values = dict(surfaces(count=4096, heads=15, version=0x208))
        self.assertEqual(len(values), 296)
        prefix = fifo() + scan(count=4096, heads=15, active=False)
        for gate, event, ctrl, path in ((0x40, 0x100, 0x803, "DIRECT"), (0xc0, 0x100, 0x803, "RAPPEL"),
                                        (0x80, 0x101, 0x803, "HORS_SCENARIO"),
                                        (0, 0x300, 0x803, "HORS_SCENARIO"),
                                        (0, 0x100, 0x802, "HORS_SCENARIO")):
            for base in (0x709, 0x714, 0x809, 0x814):
                values[base], values[base+1], values[base+4] = event, ctrl, gate
            data = self.decode(prefix + list(values.items()), True, "surface-observe")
            self.assertEqual(data["VGA_CRTC_4"], f"BIT_7={gate >> 7} GLOBAL=3 TETES=01,04,20,40")
            self.assertEqual(data["VGA_HYPOTHESE_AVANT_ACQUITTEMENT"], path)
            self.assertEqual(data["VGA_TRANSITION"], "NON_TESTEE")
            self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
            values[0x818] ^= 0x80
            changed = self.decode(prefix + list(values.items()), True, "surface-observe")
            self.assertEqual(changed["VGA_HYPOTHESE_AVANT_ACQUITTEMENT"], "VARIABLE")

    def test_route_views_and_changing_masks_do_not_authorize_stop(self):
        prefix = fifo() + scan(count=4096, heads=15, active=False)
        values = dict(surfaces(count=4096, heads=15, version=0x208))

        def decode():
            result = self.decode(prefix + list(values.items()), True, "surface-observe")
            self.assertEqual(result["VRAM_REUSE"], "REFUSEE")
            self.assertEqual(result["ROUTES_TRANSITION"], "NON_TESTEE")
            return result

        data = decode()
        self.assertEqual(data["ROUTES_1"], "1/1 2/2 0/0 4/4 8/8 0/0 3/3")
        self.assertEqual(data["ROUTES_TETE_0_660"], "41")
        self.assertEqual(data["ROUTES_TETE_0_640"], "41")
        self.assertEqual(data["ROUTES_TETE_0"], "0,6")
        self.assertEqual(data["ROUTES_CANAL_4"], "CTRL=80000001 BIT_0=1 BIT_31=1 INTR=00000000")
        self.assertEqual(data["ROUTES_VUES"], "IDENTIQUES")
        for base in (0x7b0, 0x7c0, 0x8b0, 0x8c0):
            values[base+1] ^= 1
        data = decode()
        self.assertEqual(data["ROUTES_MASQUES"], "STABLES")
        self.assertEqual(data["ROUTES_VUES"], "DIVERGENTES")
        self.assertEqual(data["ROUTES_TETE_0_640"], "40")
        self.assertEqual(data["ROUTES_TETE_0"], "VUES_DIVERGENTES")
        values[0x8c2] ^= 0x100
        data = decode()
        self.assertEqual(data["ROUTES_MOTS"], "VARIABLES")
        self.assertEqual(data["ROUTES_MASQUES"], "STABLES")
        values[0x8c2] ^= 8
        data = decode()
        self.assertEqual(data["ROUTES_MASQUES"], "VARIABLES")
        self.assertEqual(data["ROUTES_TETE_0"], "MASQUES_VARIABLES")
        for view in ("660", "640"):
            self.assertEqual(data[f"ROUTES_TETE_0_{view}"], "INDETERMINE")

    def test_output_numbering_for_every_head_zero_mask(self):
        for mask in range(128):
            bits = [(mask >> i) & 1 for i in range(7)]
            row = tuple(word for bit in bits for word in (0x1234000e | bit, 2 | bit)) + (0, 0)
            data = report.output_routes([row]*4)
            self.assertEqual(data["ROUTES_VUES"], "DIVERGENTES")
            self.assertEqual(data["ROUTES_TETE_0_660"], f"{mask:02x}")
            self.assertEqual(data["ROUTES_TETE_0_640"], f"{mask:02x}")
            expected = ",".join(str(i) for i in range(7) if mask & 1 << i) or "AUCUN_BIT"
            self.assertEqual(data["ROUTES_TETE_0"], expected)

    def test_route_reads_are_ordered_complete_and_only_for_208(self):
        rows = surfaces(version=0x208)
        tags = {base+i for base in (0x7b0, 0x7c0, 0x8b0, 0x8c0) for i in range(16)}
        self.assertTrue(tags.isdisjoint(dict(surfaces())))
        for key in tags:
            for replacement in ([], [(key, 0xffffffff)], [(key, 0xbad00000)], [(key, 1)]*2):
                bad = [item for pair in rows for item in (replacement if pair[0] == key else [pair])]
                with self.assertRaises(ValueError):
                    report.surface_details(bad, dict(scan()), 0x90003, "3 100 200", "- - -")
        crtc = [row for row in rows if row[0] not in tags]
        self.decode(fifo() + scan(active=False) + crtc, False, "surface-observe")
        i = next(i for i, pair in enumerate(rows) if pair[0] == 0x8b2)
        rows[i], rows[i+1] = rows[i+1], rows[i]
        self.decode(fifo() + scan(active=False) + rows, False, "surface-observe")

    def test_surface_motion_is_distinct_from_channels_and_vram(self):
        prefix = fifo() + scan(active=False)
        details = self.decode(prefix + surfaces(), True, "surface-observe")
        self.assertEqual(details["FB_FOOTPRINT"], "COMPATIBLE")
        self.assertEqual(details["SURFACE_0_ZONE_1"], "1920x1080 DIM_FB_IDENTIQUES=OUI")
        self.assertIn("EMPREINTE_RELATIVE=8294400", details["SURFACE_0_BASE_1"])
        self.assertIn("EMPREINTE_RELATIVE=307200", details["SURFACE_0_OVERLAY_1"])
        self.assertNotIn("SURFACE_1_BASE_1", details)
        self.assertEqual(details["SURFACE_CONFIG"], "STABLE")
        self.assertEqual(details["EVO_CORE_1"], "VERSION=0209 ETAT=5")
        self.assertIn("ETAT=4 ", details["SURFACE_0_BASE_1"])
        self.assertIn("ETAT=3 ", details["SURFACE_0_OVERLAY_1"])
        self.assertEqual(details["RASTER_MOVING_MASK"], "0")
        self.assertEqual(details["SURFACE_MOVING_MASK"], "1")
        self.assertEqual(details["DISPLAY_STOP_DECISION"], "BALAYAGE_ACTIF")
        self.assertEqual(details["VRAM_REUSE"], "REFUSEE")
        quiet = self.decode(prefix + surfaces(moving=False), True, "surface-observe")
        self.assertEqual(quiet["DISPLAY_STOP_DECISION"], "ARRET_NON_PROUVE")
        self.assertEqual(quiet["VRAM_REUSE"], "REFUSEE")
        self.decode(prefix, mode="surface-observe")
        self.decode(prefix + surfaces())
        self.decode(prefix + surfaces(), mode="surface-observe", opened=True)

    def test_unresolved_plane_and_no_fbdev_metadata(self):
        data = dict(surfaces())
        data.update({0x725: 0, 0x729: 0, 0x730: 0x500, 0x822: 0x80000000})
        details = report.surface_details(list(data.items()), dict(scan()), 0x90003, "1 100 200", "- - -")
        self.assertEqual(details["SURFACE_CONFIG"], "VARIABLE")
        self.assertEqual(details["FB_FOOTPRINT"], "INDETERMINEE")
        self.assertIn("INCONNUE", details["SURFACE_0_ZONE_1"])
        self.assertIn("INCONNUE", details["SURFACE_0_BASE_1"])
        self.assertIn("INCONNUE", details["SURFACE_0_OVERLAY_1"])
        self.assertEqual(details["SURFACE_0_ZONE_2"], "INDETERMINEE")
        self.assertEqual(details["SURFACE_MOVING_MASK"], "9")

    def test_surface_all_truncations_sentinels_and_duplicates_fail(self):
        rows = surfaces(heads=15)
        earlier = dict(scan(heads=15))
        def refuse(bad):
            with self.assertRaises(ValueError):
                report.surface_details(bad, earlier, 0x90003, "3 100 200", "- - -")
        for i, (k, _) in enumerate(rows):
            refuse(rows[:i])
            refuse(rows[:i] + rows[i+1:])
            refuse(rows[:i+1] + rows[i:])
            for value in (0xbad00001, 0xffffffff):
                refuse(rows[:i] + [(k, value)] + rows[i+1:])
        for k, v in [(0x703, 17), (0x704, 1), (0x705, 0x3000000), (0x7f0, 0x90007),
                     (0x8f1, 0x290003), (0x8a6, 0x108), (0x8ff, 1), (0x8a0, 0)]:
            changed = dict(rows)
            changed[k] = v
            refuse(list(changed.items()))

    def test_surface_refusal_reports_offset_and_version(self):
        rows = [(k, v) for k, v in surfaces() if k < 0x800 or k == 0x8f0 or 0x800 <= k < 0x825]
        rows.extend([(0x8fe, 0x6410c0), (0x8f1, 0x90003), (0x8ff, 0xfffffffb)])
        data = self.decode(fifo() + scan() + rows, mode="surface-observe")
        self.assertEqual(data["SCAN_OBSERVATION"], "PASS")
        self.assertEqual(data["SURFACE_OBSERVATION"], "FAIL")
        self.assertEqual(data["SURFACE_CAPS_2"], "02090010")
        self.assertEqual(data["SURFACE_STOP_OFFSET"], "006410c0")
        self.assertEqual((data["SURFACE_STOP_RC"], data["SURFACE_STOP_PASS"]), (-5, 2))
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")

    def test_surface_replay_requires_original_geometry_and_mode(self):
        data = self.decode(fifo() + scan() + surfaces(version=0x208), True, "surface-observe")
        boot = "01234567-aaaa-bbbb-cccc-123456789abc"
        head, kernel, digest = "2"*40, "7.3.8-test", "1"*64
        receipt = f"{head} {kernel} {digest}"
        log = "\n".join([f"REPORT=/var/log/nvdriver-gp104/{boot}/handoff-abcdef",
                         "LIVE=PASS VALIDATION=36/36", f"DMA_BUILD={head}", f"DMA_KERNEL={kernel}",
                         f"DMA_MODULE_SHA256={digest}", *(f"{k}={v}" for k, v in data.items()),
                         "LAB_EXIT=0 PHASE=after"])
        extra = {}
        replay_dma.parse(log, receipt, boot, scan=extra, surface=True)
        self.assertEqual(extra["surface"], surfaces(version=0x208))
        with self.assertRaises(ValueError):
            replay_dma.parse(log, receipt, boot, scan={})
        for bad in (log.replace("705=02080010", "705=020a0010"), log.replace("1920,1080", "800,600"),
                    log.replace("VGA_CONFIG=STABLE", "VGA_CONFIG=VARIABLE"), log.replace("CIBLE_RM=0", "CIBLE_RM=2"),
                    log.replace("VGA_IO_580=OUI", "VGA_IO_580=NON"),
                    log.replace("BIT_7=1", "BIT_7=0"), log.replace("VGA_TRANSITION=NON_TESTEE", "VGA_TRANSITION=PASS"),
                    log.replace("HORS_SCENARIO", "DIRECT"), log.replace("TETES=01", "TETES=00"),
                    log.replace("VGA_CONFIG=", "VGA_STOP=PASS\nVGA_CONFIG="),
                    log.replace("BALAYAGE_ACTIF", "PASS"), log.replace("SURFACE_RAW=", "LOST="),
                    log.replace("SURFACE_TRACE_SHA256=", "SURFACE_TRACE_SHA256=0")):
            with self.assertRaises(ValueError):
                replay_dma.parse(bad, receipt, boot, scan={}, surface=True)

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

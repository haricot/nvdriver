"""Replay the private control session with synthetic words, without device access."""
from copy import deepcopy
import json
import unittest

import report
import test_rm_runtime_client as client

PREFIX = "nvidia_rs 0000:01:00.0: "


def transcript():
    # Independent GX501 values for the reservation, inclusive WPR1,
    # FECS main size and the two USERD echoes, in kernel emission order.
    log = [
        "gp104 handoff rc=0", "gp104 aperture BAR1 rc=0", "gp104 aperture BAR3 rc=0",
        "gp104 rm initial admission rc=0",
        "Rust PCI/DMA preparation complete; runtime engines armed for first open",
    ]
    log.extend(f"bringup note {n} {v}" for n, v in [
        ("4c520000", "00000000"), ("4c520001", "00000000"), ("4c520002", "00000000"),
        ("4c470320", "fee40000"), ("4c470321", "00000001"),
        ("4c470322", "fef00000"), ("4c470323", "00000001"),
        ("4c470324", "fee80000"), ("4c470325", "00000001"),
        ("4c470326", "feec0000"), ("4c470327", "00000001"),
        ("4c520003", "00000000"), ("4c470328", "00000000"), ("4c470310", "00000000"),
        ("4c470312", "fee80000"), ("4c470313", "00000001"),
        ("4c470314", "feebffff"), ("4c470315", "00000001"),
        ("4c520004", "000eb100"), ("4c47007a", "00000001"), ("4c47007b", "00000000"),
        ("4c470072", "73c10001"), ("4c470072", "73c10002"),
        ("4c470073", "8c3efffe"), ("4c470073", "8c3efffd"), ("4c470075", "10000200"),
        ("4c520005", "00000000"), ("4c520006", "00000000"), ("4c520007", "00000000"),
    ])
    return [PREFIX + m for m in log] + ["nvidia_rs: gp104 rm runtime stop generation=0 rc=0"]


def sample(n, value):
    return PREFIX + f"bringup note 4c47{n:04x} {value:08x}"


def scrub_window(*, witnesses):
    def block(base, *words):
        return [sample(base + i, value) for i, value in enumerate(words)]

    capture = [*block(0xd18, 0x08000000, 3), *block(0xdb0, *range(1, 16), 0),
               *block(0xdc0, 0, 1, 2, 3)]
    return [
        *capture, *capture, *block(0xd10, 1, 0x21, 0x23, 0x2b, 0x2f, 0x3f, 0x7f, 0x7f),
        sample(0xd1a, 4096), sample(0xdf0, 1), sample(0xd4d, 4096), sample(0xd4c, 127),
        sample(0xd65, 0x40002121), *block(0xd6c, 0x40002121, 0x40002121, 0, 0),
        sample(0xd7c, 0x40002121), sample(0xe00, 1),
        *([sample(0xeb0, 0x6f), sample(0xeb2, 0), sample(0xeb1, 0x50), sample(0xeb3, 0)]
          if witnesses else []),
        *block(0xe01, 0, 0, 0, 0, 0x10, 0x10, 0x3002, 0x2a, 0x1ffffe04, 5, 0x40002121, 0,
               0x1e00, 0x206001d3, 0x1e00, 0x686001d3),
        *block(0xd50, 0x3f, 0x2f, 0x2b, 0x23, 0x21, 1, 0, 0, 0, 0, 0),
        sample(0xdf1, 0x35), sample(0xd5b, 1),
        # A later read can have different high bits at the restored position.
        *block(0xd18, 0x50 if witnesses else 0x6f, 3),
        *([sample(0xeb4, 1)] if witnesses else []),
    ]


class RuntimeReport(unittest.TestCase):
    def setUp(self):
        trial = client.RuntimeClient()
        trial.setUp()
        self.addCleanup(trial.doCleanups)
        self.data = trial.run_client(deepcopy(client.SAMPLES))
        self.files = {"identity": "verified", "rm-closed": "verified", "rm-apertures": "runtime",
                      "claims": "0 1 3", "detached": "0000:01:00.0",
                      "fb.aperture": "3 3238002688 3246297087",
                      "rm-runtime.json": json.dumps(self.data)}

    def verdict(self, lines, *, live=False, **override):
        files = {**self.files, **override}
        return report.rm_runtime_verdict(lambda k: files.get(k, ""), lines, live=live)

    def test_post_scrub_refusal_is_distinct_from_last_rm_step(self):
        lines = [*transcript()[:7], *scrub_window(witnesses=False),
                 PREFIX + "gp104 rm first open rc=-95"]
        result, ok = self.verdict(lines)
        self.assertFalse(ok)
        self.assertEqual((result["RM_ETAPE"], result["RM_KERNEL_RC"]), ("DRAIN_PCI", "-95"))
        self.assertEqual(result["RM_REFUS"], "CAPTURE_WPR_APRES_SCRUB")
        self.assertEqual(result["RM_WPR_ECHO_APRES_SCRUB"], "0000006f")
        self.assertEqual(result["RM_WPR_SELECTEUR_APRES_SCRUB"], 15)
        self.assertEqual(result["RM_SCRUB_LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["RM_SCRUB_PMC_RETOUR"], "CONFIRME")
        self.assertNotIn("LISTES_RESTITUEES", result)
        self.assertEqual(result["RUNLIST_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(result["VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
        self.assertEqual(result["RM_CLIENT_CLOSE"], "NON_CONFIRME")
        for i, line in enumerate(lines):
            with self.subTest(i=i, line=line):
                for replacement in ([], [line, line], [line + "1"]):
                    result, ok = self.verdict(lines[:i] + replacement + lines[i + 1:])
                    self.assertFalse(ok)
                    self.assertNotIn("RM_REFUS", result)
                    self.assertNotIn("RM_SCRUB_LISTES_RESTITUEES", result)
        for extra in (sample(0xd76, 1), sample(0xeb0, 0x6f), sample(0xd64, 1)):
            self.assertNotIn("RM_REFUS", self.verdict(lines[:8] + [extra] + lines[8:])[0])
        self.assertNotIn("RM_REFUS", self.verdict(lines[:-3] + lines[-3:-1][::-1] + lines[-1:])[0])
        for raw in (0x50, 0x55, 0xffffffff, 0xbad0000f):
            self.assertNotIn("RM_REFUS", self.verdict(lines[:-3] + [sample(0xd18, raw)] + lines[-2:])[0])

    def test_wpr_witnesses_bound_to_the_pre_inventory_window(self):
        start, end = transcript()[:7], transcript()[7:]
        window = scrub_window(witnesses=True)
        self.assertFalse(self.verdict(start + end, live=True)[1])
        stripped = [line for line in window if "4c470eb" not in line]
        self.assertFalse(self.verdict(start + stripped + end, live=True)[1])
        result, ok = self.verdict(start + window + end, live=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_WPR_ECHO_HALT"], "0000006f")
        self.assertEqual(result["RM_WPR_ECHO_APRES_PMC"], "00000050")
        self.assertEqual(result["RM_WPR_POSITION_RESTITUEE_HALT"], 0)
        self.assertEqual(result["RM_WPR_POSITION_RESTITUEE_APRES_PMC"], 0)
        self.assertEqual(result["RM_WPR_REVALIDATION"], "CONFIRMEE")
        for i, line in enumerate(window):
            if "4c470eb" not in line:
                continue
            with self.subTest(line=line):
                for replacement in ([], [line, line], [line + "1"]):
                    self.assertFalse(self.verdict(start + window[:i] + replacement + window[i + 1:] + end)[1])
                self.assertFalse(self.verdict(start + window + end + [line])[1])
        for code, old, bad in ((0xeb0, 0x6f, 0xffffffff), (0xeb1, 0x50, 0xbad00001),
                               (0xeb2, 0, 1), (0xeb3, 0, 1), (0xeb4, 1, 0),
                               (0xd18, 0x50, 0x51), (0xd18, 0x08000000, 0x08000006),
                               (0xe08, 0x2a, 0x2b), (0xe09, 0x1ffffe04, 0x1ffffe05), (0xe0a, 5, 4),
                               (0xe01, 0, 1), (0xe0c, 0, 1), (0xd5b, 1, 0)):
            with self.subTest(code=code):
                broken = window.copy()
                broken[window.index(sample(code, old))] = sample(code, bad)
                self.assertFalse(self.verdict(start + broken + end)[1])
        self.assertFalse(self.verdict(start + window[:-2] + [sample(0xd19, 2)] + window[-1:] + end)[1])
        i = window.index(sample(0xeb0, 0x6f))
        swapped = window[:i] + window[i:i + 2][::-1] + window[i + 2:]
        self.assertFalse(self.verdict(start + swapped + end)[1])
        self.assertFalse(self.verdict(start + end[:1] + window + end[1:])[1])
        refusal = [PREFIX + "gp104 rm first open rc=-116"]
        incomplete = window[:i + 1] + [sample(0xe01, 0xffffff8c), sample(0xd76, 1)]
        result, ok = self.verdict(start + incomplete + refusal)
        self.assertFalse(ok)
        self.assertEqual(result["RM_WPR_ECHO_HALT"], "0000006f")
        self.assertEqual(result["RM_WPR_REVALIDATION"], "NON_CONFIRMEE")
        self.assertNotIn("RM_WPR_POSITION_RESTITUEE_HALT", result)
        result, ok = self.verdict(start + window + refusal)
        self.assertFalse(ok)
        self.assertEqual(result["RM_WPR_REVALIDATION"], "CONFIRMEE")
        self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")

    def test_activation_and_join_require_all_observations(self):
        lines = transcript()
        result, ok = self.verdict(lines)
        self.assertTrue(ok)
        self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "PASS")
        self.assertEqual(result["LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["COHERENCE_CUDA"], "NON_MESUREE")
        for i, line in enumerate(lines):
            with self.subTest(line=line):
                self.assertFalse(self.verdict(lines[:i] + lines[i + 1:])[1])
                self.assertFalse(self.verdict(lines[:i] + [line] + lines[i:])[1])
                self.assertFalse(self.verdict(lines[:i] + [line + "1"] + lines[i + 1:])[1])
        for key in self.files:
            self.assertFalse(self.verdict(lines, **{key: ""})[1])

    def test_bad_worker_teardown_mixed_profiles_and_early_failure(self):
        lines = transcript()
        for extra in ("nvidia_rs: gp104 rm runtime stop generation=0 rc=-116",
                      "nvidia_rs: runtime worker teardown failed (-5)",
                      "nvidia_rs 0000:01:00.0: gp104 rm attach minor=0",
                      "nvidia_rs 0000:01:00.0: bringup note 4c470074 fffffffb"):
            self.assertFalse(self.verdict([*lines, extra])[1])
        result, ok = self.verdict(lines[:-4] + ["nvidia_rs 0000:01:00.0: gp104 rm first open rc=-116"])
        self.assertFalse(ok)
        self.assertEqual((result["RM_ETAPE"], result["RM_KERNEL_RC"]), ("FECS", "-116"))
        self.assertFalse(self.verdict(lines[:-2] + lines[-2:][::-1])[1])
        self.assertFalse(self.verdict(lines, **{"rm-attach.json": "{}"})[1])
        self.data["workers"][2][0]["pid"] += 1
        self.assertFalse(self.verdict(lines, **{"rm-runtime.json": json.dumps(self.data)})[1])

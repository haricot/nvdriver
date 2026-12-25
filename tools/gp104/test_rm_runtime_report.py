"""Replay the private control session with synthetic words, without device access."""
import json
import unittest

import report
import test_rm_runtime_client as client


def transcript():
    # Independent GX501 values for the reservation, inclusive WPR1,
    # FECS main size and the two USERD echoes, in kernel emission order.
    prefix = "nvidia_rs 0000:01:00.0: "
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
    return [prefix + m for m in log] + ["nvidia_rs: gp104 rm runtime stop generation=0 rc=0"]


class RuntimeReport(unittest.TestCase):
    def setUp(self):
        trial = client.RuntimeClient()
        trial.setUp()
        self.addCleanup(trial.doCleanups)
        self.data = trial.run_client()
        self.files = {"identity": "verified", "rm-closed": "verified", "rm-apertures": "runtime",
                      "claims": "0 1 3", "detached": "0000:01:00.0",
                      "fb.aperture": "3 3238002688 3246297087",
                      "rm-runtime.json": json.dumps(self.data)}

    def verdict(self, lines, **override):
        files = {**self.files, **override}
        return report.rm_runtime_verdict(lambda k: files.get(k, ""), lines)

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

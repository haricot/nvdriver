"""Pass result.log and launch.log as positional arguments for the private tests."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay_acr_quarantine as replay

ARCHIVE = None


class Fields(unittest.TestCase):
    def test_exact_key_once(self):
        line = "DMA_PARTIAL=e00=00000001"
        self.assertEqual(replay.one([line], "DMA_PARTIAL"), "e00=00000001")
        for rows in ([], [line, line], ["PREFIX_" + line]):
            self.assertRaises(ValueError, replay.one, rows, "DMA_PARTIAL")

    def test_missing_capture(self):
        self.assertRaises(ValueError, replay.replay, [], [])


class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if ARCHIVE is None:
            raise unittest.SkipTest("requires the private run-zN2m45il log pair")
        cls.result, cls.launch = [replay.read_log(Path(name)) for name in ARCHIVE]

    def test_failure_retained(self):
        output = "\n".join(replay.replay(self.result, self.launch))
        for field in ("NVDEC_START=ATTEINT_SCRUBBER_HALT", "ACR_UNLOAD=FAIL",
                      "ACR_WPR1_PLAGE_APRES_UNLOAD=[0x1fee80000,0x1feebffff]",
                      "NVDEC_FALCON_AUTH=NON_DEMONTREE_PAR_HALT", "VRAM_REUSE=REFUSEE",
                      "ETAT_FINAL=QUARANTAINE_LISTES_SUSPENDUES"):
            self.assertIn(field, output)
        for field in ("DMA_PARTIAL", "REPORT=", "RAPPORT=", "LISTES_RESTITUEES", "MODULE_SHA256"):
            self.assertNotIn(field, output)

    def test_capture_binding(self):
        for side, field in ((0, "REPORT"), (0, "DMA_BUILD"), (0, "DMA_MODULE_SHA256"),
                            (1, "RAPPORT"), (1, "LIVE_REPORT"), (1, "MODE"), (1, "HORS_LIGNE"),
                            (1, "CONFIRMATION_ACR"), (1, "LAUNCH_EXIT"), (0, "LAB_EXIT")):
            with self.subTest(field=field):
                logs = [self.result.copy(), self.launch.copy()]
                idx = next(i for i, line in enumerate(logs[side]) if line.startswith(field + "="))
                logs[side][idx] += "x"
                self.assertRaises(ValueError, replay.replay, *logs)

    def test_changed_notes_in_one_or_both_logs(self):
        def altered(rows):
            return [line.replace("e3d=000000fe", "e3d=00000000") for line in rows]
        self.assertRaises(ValueError, replay.replay, altered(self.result), self.launch)
        self.assertRaisesRegex(ValueError, "Notes différentes", replay.replay,
                               altered(self.result), altered(self.launch))

    def test_inconsistent_or_duplicate_summary(self):
        for field in ("ACR_WPR1_MASK", "ACR_UNLOAD", "NVDEC_START", "NVDEC_SCRUB_HALT",
                      "NVDEC_QUARANTAINE", "DMA_TRACE_SHA256", "VRAM_OWNERSHIP", "ETAT_FINAL"):
            with self.subTest(field=field):
                idx = next(i for i, line in enumerate(self.result) if line.startswith(field + "="))
                rows = self.result.copy()
                rows[idx] += "x"
                self.assertRaises(ValueError, replay.replay, rows, self.launch)
                self.assertRaises(ValueError, replay.replay, self.result[:idx+1] + self.result[idx:], self.launch)
        rows = self.result.copy()
        rows.insert(1, "LISTES_RESTITUEES=7/7")
        self.assertRaises(ValueError, replay.replay, rows, self.launch)


if __name__ == "__main__":
    if len(sys.argv) == 3 and not sys.argv[1].startswith("-"):
        ARCHIVE, sys.argv[1:] = sys.argv[1:], []
    unittest.main()

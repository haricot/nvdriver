"""Synthetic PCI resource trees and journal transcripts, no device access."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest

import report
import resources


class Laboratory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.write("identity", "verified")
        self.write("before.fb", "/sys/class/graphics/fb0 simpledrmdrmfb "
                   "/sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/simple-framebuffer.0")
        self.write("before.iomem", "    c1000000-c17fffff : simpledrm\n")
        for stage in ("before", "after"):
            self.write(stage + ".resource", "0 0 0\n0xb0000000 0xbfffffff 0x14220c\n"
                       "0 0 0\n0xc0000000 0xc1ffffff 0x14220c\n")
        self.write("after.platform", "")
        self.write("after.fb", "")
        self.write("after.iomem", " b0000000-bfffffff : nvidia_rs_gp104_fb\n"
                   " c0000000-c1ffffff : nvidia_rs_gp104_fb\n")
        self.write("first-open.errno", "95")
        self.notes = [(0x100, 1), (0x305, 0x208), (0x308, 0), (0x309, 1),
                      (0x30a, 0), (0x30b, 0), (0x30c, 0x03000000), (0x102, 0x208),
                      *zip(range(0x110, 0x118), [2, 3, 0, 1, 4, 5, 0, 1]),
                      (0x120, 0), (0x121, 1), (0x122, 2), (0x101, 0),
                      (0x100, 2), (0x304, 2)]

    def write(self, name, text):
        (self.directory / name).write_text(text)

    def check_resources(self):
        with contextlib.redirect_stdout(io.StringIO()):
            resources.check(self.directory, "before")
            resources.check(self.directory, "after")

    def run_report(self, notes, mode="inventory", probe=report.PROBE, bdf=report.BDF):
        lines = list(probe) + [f"bringup note 4c47{k:04x} {v:08x}" for k, v in notes]
        self.write("kernel.log", "".join(f"nvidia_rs {bdf}: {line}\n" for line in lines))
        return report.verdict(self.directory, mode)

    def test_primary_handoff_does_not_certify_scanout_or_idle(self):
        self.check_resources()
        values, ok = self.run_report([], "handoff")
        self.assertTrue(ok)
        self.assertEqual(values["PCI_DMA_DRAIN"], "NON_ATTEINT")
        values, ok = self.run_report(self.notes)
        self.assertTrue(ok)
        self.assertEqual(values["WPR_VPR_CAPTURE"], "PASS")
        self.assertEqual(values["PRIMARY_DISPLAY"], 1)
        for key in report.FIELDS:
            if key not in ("DISPLAY_HANDOFF", "HOST_APERTURES", "PCI_DMA_DRAIN", "WPR_VPR_CAPTURE"):
                self.assertEqual(values[key], "NON_ATTEINT")
        self.assertFalse(self.run_report(self.notes, "handoff")[1])

    def test_exact_claim_extent_and_detachment(self):
        for file, value in [("after.fb", "fb0"), ("after.platform", "simple-framebuffer.0"),
                            ("before.iomem", " 0-0 : simpledrm"),
                            ("after.resource", "0 0 0\n0x80000000 0xbfffffff 0x200\n"
                             "0 0 0\n0xc0000000 0xc1ffffff 0x14220c"),
                            ("after.iomem", "b0000000-bfffffff : nvidia_rs_gp104_fb\n"
                             "c0000000-c0ffffff : nvidia_rs_gp104_fb")]:
            with self.subTest(file=file):
                old = (self.directory / file).read_text()
                self.write(file, value)
                with self.assertRaises(ValueError):
                    self.check_resources()
                self.write(file, old)

    def test_reject_partial_duplicate_bad_selector_or_pri_fault(self):
        self.check_resources()
        for notes in [self.notes[:-1], self.notes + [(0x310, 0)], self.notes * 2,
                      *[[(k, bad if k == code else v) for k, v in self.notes]
                        for code, bad in [(0x110, 3), (0x122, 0xbad00002), (0x30b, 0xffffffff),
                                          (0x30a, 0xffffff92), (0x101, 1), (0x102, 0x206)]]]:
            values, ok = self.run_report(notes)
            self.assertFalse(ok)
            self.assertNotEqual(values["WPR_VPR_CAPTURE"], "PASS")
        self.assertFalse(self.run_report(self.notes, bdf="0000:02:00.0")[1])
        self.write("first-open.errno", "16")
        self.assertFalse(self.run_report(self.notes)[1])

    def test_later_selector_failure_preserves_drain_evidence(self):
        self.check_resources()
        values, ok = self.run_report(self.notes[:7] + [(0x101, 1), (0x100, 3), (0x103, 0xfffffffb)])
        self.assertFalse(ok)
        self.assertEqual(values["PCI_DMA_DRAIN"], "PASS")
        self.assertEqual(values["WPR_VPR_CAPTURE"], "FAIL")

    def test_unordered_or_malformed_probe_evidence(self):
        self.check_resources()
        for bad in ["bringup note 4c470100 00000001", "bringup note 4c470100 truncated",
                    "gp104 handoff rc=0"]:
            values, ok = self.run_report(self.notes, probe=[bad, *report.PROBE])
            self.assertFalse(ok)
            self.assertNotEqual(values["DISPLAY_HANDOFF"], "PASS")

    def test_bar3_failure_is_identified_without_first_open(self):
        failure = "gp104 aperture BAR3 rc=-16"
        values, ok = self.run_report([], "handoff", report.PROBE[:2] + [failure])
        self.assertFalse(ok)
        self.assertEqual(values["HOST_APERTURES"], "FAIL")
        self.assertEqual(values["PCI_REFUSAL"], failure)
        self.assertEqual(values["PCI_DMA_DRAIN"], "NON_ATTEINT")

    def test_old_log_and_missing_module_proof(self):
        self.check_resources()
        old = [(0x100, 1), (0x305, 0x208), (0x308, 0xfffffff0), (0x309, 1),
               (0x101, 0), (0x100, 3), (0x103, 0xfffffff0)]
        values, ok = self.run_report(old, probe=[])
        self.assertFalse(ok)
        self.assertEqual(values["HOST_APERTURES"], "FAIL errno=-16")
        self.write("identity", "")
        self.assertFalse(self.run_report(self.notes)[1])

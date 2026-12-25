"""Offline CPU resource snapshots for GP104 RM attachment with simpledrm."""
import contextlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import resources


class RmAttach(unittest.TestCase):
    # Reconstruct the extents printed by the residency run. The PCI
    # containers, flags and successful post-attach snapshot are synthetic.
    bars = ("0xdb000000 0xdbffffff 0x40200\n"
            "0xb0000000 0xbfffffff 0x14220c\n"
            "0 0 0\n"
            "0xc0000000 0xc1ffffff 0x14220c\n")
    fb = ("/sys/class/graphics/fb0 simpledrmdrmfb "
          "/sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/simple-framebuffer.0\n")
    platform = "/sys/bus/pci/devices/0000:01:00.0/simple-framebuffer.0\n"
    tree = ("b0000000-c1ffffff : PCI Bus 0000:01\n"
            "  b0000000-bfffffff : 0000:01:00.0\n"
            "  c0000000-c1ffffff : 0000:01:00.0\n")
    boot = "    c1000000-c17e8fff : BOOTFB\n"
    drm = "      c1000000-c17e8fff : simpledrm\n"
    bar0 = "db000000-dbffffff : 0000:01:00.0\n"
    claim = "  db000000-dbffffff : nvidia_rs_gp104_nvdec\n"
    before = tree + boot + drm + bar0
    after = before + claim

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.marker = self.out / "rm-apertures"
        for phase in ("before", "after"):
            (self.out / f"{phase}.resource").write_text(self.bars)
            (self.out / f"{phase}.fb").write_text(self.fb)
            (self.out / f"{phase}.platform").write_text(self.platform)
        (self.out / "before.iomem").write_text(self.before)
        (self.out / "after.iomem").write_text(self.after)

    def verify(self, phase):
        with contextlib.redirect_stdout(io.StringIO()):
            resources.check(self.out, phase, rm_attach=True)

    def cli(self, phase, *args, profile="--rm-attach"):
        return subprocess.run(
            [sys.executable, "-IB", resources.__file__, self.out, phase, profile, *args],
            capture_output=True, text=True)

    def test_cli_keeps_display_and_emits_only_rm_verdict(self):
        for drm in (self.drm, ""):
            with self.subTest(drm=drm):
                initial = self.tree + self.boot + drm + self.bar0
                (self.out / "before.iomem").write_text(initial)
                (self.out / "after.iomem").write_text(initial + self.claim)
                before = self.cli("before")
                self.assertEqual(before.returncode, 0, before.stderr)
                self.assertFalse(self.marker.exists())
                after = self.cli("after")
                self.assertEqual(after.returncode, 0, after.stderr)
                self.assertEqual(self.marker.read_text(), "unchanged")
                for name in ("detached", "claims", "console", "fb.aperture"):
                    self.assertFalse((self.out / name).exists())
        self.assertNotEqual(self.cli("before", "gp104-residency-check").returncode, 0)
        self.assertFalse(self.marker.exists())

    def reject(self, phase, field, variants):
        file = self.out / f"{phase}.{field}"
        old = file.read_text()
        for value in variants:
            with self.subTest(file=file.name, bad=value):
                self.verify("after")
                self.assertTrue(self.marker.exists())
                file.write_text(value)
                with self.assertRaises(ValueError):
                    self.verify(phase)
                self.assertFalse(self.marker.exists())
                file.write_text(old)

    def test_requires_residency_boot_profile_before_attach(self):
        self.reject("before", "iomem", [
            self.after, self.before.replace(self.boot, ""), self.before + self.boot,
            self.before.replace("c17e8fff", "c17fffff"),
            self.before + "b0000000-b000ffff : competitor\n",
        ])
        self.reject("before", "resource", [
            self.bars.replace("dbffffff", "db7fffff"),
            self.bars.replace("0x40200", "0x20040200"),
            self.bars.replace("0x40200", "0x40300"),
            self.bars.replace("bfffffff", "b7ffffff"),
            self.bars.replace("c1ffffff", "c0ffffff"),
        ])
        self.reject("before", "fb", ["", self.fb * 2, self.fb.replace("01:00.0", "02:00.0")])
        self.reject("before", "platform", ["", self.platform.replace("framebuffer.0", "framebuffer.1")])

    def test_requires_one_complete_bar0_and_no_other_claim_change(self):
        self.reject("after", "iomem", [
            self.before, self.after + self.claim,
            self.before + self.claim.replace("dbffffff", "dbfffffe"),
            self.before + self.claim.replace("gp104_nvdec", "gp104_fb"),
            self.after + "db001000-db001fff : competitor\n",
            self.after + "c0000000-c1ffffff : nvidia_rs_gp104_fb\n",
            self.after + "b0000000-bfffffff : nvidia_rs_gp104_fb\n",
            self.after.replace(self.boot, ""), self.after.replace(self.drm, ""),
            self.after + self.drm, self.after + "db000000-dbffffff :\n",
        ])
        self.reject("after", "resource", [
            self.bars.replace("0xdb", "0xda"),
            self.bars.replace("0x40200", "0x200"),
        ])
        self.reject("after", "fb", ["", self.fb.replace("fb0", "fb1"), self.fb * 2])
        self.reject("after", "platform", ["", self.platform * 2, self.fb.split()[2]])

    def test_residency_handoff_cannot_validate_rm_attach(self):
        self.verify("after")
        (self.out / "after.fb").write_text(
            "/sys/class/graphics/fb0 nvrs-gp104 /sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0\n")
        (self.out / "after.platform").write_text("")
        (self.out / "after.iomem").write_text(
            "b0000000-bfffffff : nvidia_rs_gp104_fb\n"
            "c0000000-c1ffffff : nvidia_rs_gp104_fb\n" + self.claim)
        self.assertNotEqual(self.cli("after").returncode, 0)
        self.assertFalse(self.marker.exists())
        with contextlib.redirect_stdout(io.StringIO()):
            resources.check(self.out, "after", retained=True, qualify=True)
        self.assertEqual((self.out / "claims").read_text(), "0 1 3")
        self.assertFalse(self.marker.exists())

    def test_runtime_requires_bootfb_then_three_complete_claims_without_console(self):
        def verify(phase, *args):
            return self.cli(phase, *args, profile="--rm-runtime")

        before = verify("before")
        self.assertEqual(before.returncode, 0, before.stderr)
        self.assertTrue((self.out / "fb.aperture").is_file())
        self.assertFalse(self.marker.exists())
        self.assertNotEqual(verify("after").returncode, 0)  # attach still owns simpledrm
        self.assertNotEqual(verify("after", "--rm-attach").returncode, 0)
        owned = (self.tree + "    b0000000-bfffffff : nvidia_rs_gp104_fb\n"
                 "    c0000000-c1ffffff : nvidia_rs_gp104_fb\n" + self.bar0 + self.claim)
        (self.out / "after.iomem").write_text(owned)
        (self.out / "after.fb").write_text("")
        (self.out / "after.platform").write_text("")
        after = verify("after")
        self.assertEqual(after.returncode, 0, after.stderr)
        self.assertEqual(self.marker.read_text(), "runtime")
        self.assertEqual((self.out / "claims").read_text(), "0 1 3")
        self.assertEqual((self.out / "detached").read_text(), resources.BDF)
        self.assertFalse((self.out / "console").exists())
        self.assertNotEqual(self.cli("after").returncode, 0)
        for field, variants in {
            "before.iomem": [self.before.replace(self.boot, ""), self.after],
            "before.resource": [self.bars.replace("dbffffff", "db7fffff")],
            "after.resource": [self.bars.replace("0x40200", "0x200")],
            "after.iomem": [owned + self.claim, owned + self.boot,
                            owned.replace(self.claim, ""), owned.replace("gp104_nvdec", "gp104_fb"),
                            owned.replace("bfffffff : nvidia", "bffffff0 : nvidia"),
                            owned.replace("c1ffffff : nvidia", "c1fffff0 : nvidia"),
                            owned + "b0000000-b000ffff : competitor\n", owned + "invalid\n"],
            "after.fb": [self.fb, self.fb.replace("simpledrmdrmfb", "nvrs-gp104")],
            "after.platform": [self.platform],
            "fb.aperture": ["bad"],
        }.items():
            path = self.out / field
            previous = path.read_text()
            for value in variants:
                with self.subTest(field=field, value=value), contextlib.redirect_stdout(io.StringIO()):
                    resources.check(self.out, "after", rm_runtime=True)
                    path.write_text(value)
                    with self.assertRaises(ValueError):
                        resources.check(self.out, "after", rm_runtime=True)
                    for marker in ("claims", "detached", "rm-apertures"):
                        self.assertFalse((self.out / marker).exists())
                    path.write_text(previous)

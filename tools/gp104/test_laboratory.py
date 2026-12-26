"""Synthetic PCI resource trees and journal transcripts, no device access."""
import contextlib
import io
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import report
import resources
import replay_wpr


class Laboratory(unittest.TestCase):
    def test_synthetic_pmu_layout_and_bad_bounds(self):
        layout = (0x200000000, 0x1ffe00000, 0x1ffd20000, 0x1ffd1f000,
                  0x1ffd1e000, 0x1ffb11000, 0x1fff00000)

        def decode(values):
            return replay_wpr.decode_layout(bytes(20) + struct.pack("<7Q", *values))

        self.assertEqual(decode(layout), layout)
        for field in range(len(layout)):
            changed = list(layout)
            changed[field] += 4096
            with self.subTest(field=field), self.assertRaises(ValueError):
                decode(changed)
        # A self-consistent pair of WPR bases can still hit the VBIOS guard.
        with self.assertRaises(ValueError):
            decode((layout[0], 0x1ffea0000, 0x1ffdc0000, *layout[3:]))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.write("identity", "verified")
        self.write("before.fb", "/sys/class/graphics/fb0 simpledrmdrmfb "
                   "/sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/simple-framebuffer.0")
        self.write("before.platform", "/sys/bus/pci/devices/0000:01:00.0/simple-framebuffer.0\n")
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

    def test_rm_commands_reject_mixed_profiles(self):
        source = Path(__file__).with_name("laboratory.sh").read_text()
        start = source.index('case "$mode" in')
        # Simulate the unprivileged selector only. Never invoke Laboratory.
        check = """
            mode=$1
            start_user() { echo "selected $mode"; }
            fail() { echo "$*"; exit 17; }
        """ + source[start:source.index("phase=$mode", start)].replace("EUID", "1000")
        for mode in ("gp104-rm-attach", "gp104-rm-runtime", "gp104-rm-reserve", "gp104-rm-extension", "gp104-rm-gr",
                     "gp104-rm-pfifo", "gp104-rm-execute"):
            for extra in ([], ["gp104-rm-reserve"], ["gp104-rm-extension"], ["--test-extension"],
                          ["gp104-rm-gr"], ["--hold-gr"], ["gp104-rm-pfifo"], ["--pfifo"],
                          ["gp104-rm-execute"], ["--execute"]):
                result = subprocess.run(["bash", "-euc", check, "mock", mode, *extra],
                                        cwd=self.directory, text=True, capture_output=True, timeout=4)
                self.assertEqual(result.returncode, 17 if extra else 0, (mode, extra, result.stdout, result.stderr))
                self.assertEqual(f"selected {mode}" in result.stdout, not extra)

    def test_worker_consumes_only_this_reservation_consent(self):
        source = Path(__file__).with_name("laboratory.sh").read_text()
        start = source.index('verified_live || fail "Missing isolated control"')
        attempts = source[source.index('for prior in "$dir"/*.attempt'):source.index('if [[ $phase == control ]]')]
        # Isolate the worker checks from the service, live probe and journal.
        check = """
            mode=$1 dir=. run=run head=head digest=digest
            fail() { echo "$*"; exit 17; }
            verified_live() { return 0; }
            sync() { :; }
        """ + attempts + source[start:source.index('out=$(mktemp', start)]

        def verify(profile, expected):
            result = subprocess.run(["bash", "-euc", check, "mock", "gp104-rm-" + profile],
                                    cwd=self.directory, text=True, capture_output=True, timeout=4)
            self.assertEqual(result.returncode, expected, (profile, result.stdout, result.stderr))

        def record(profile):
            return f"run head digest gp104-rm-{profile}\n"

        profiles = ("runtime", "reserve", "extension", "gr", "pfifo", "execute")
        for profile in profiles:
            marker = self.directory / f"rm-{profile}.confirmed"
            attempt = marker.with_suffix(".attempt")
            verify(profile, 17)
            for other in profiles:
                if profile == other:
                    continue
                # Neither renaming a consent nor presenting two approvals
                # can authorize a different worker on this boot.
                marker.write_text(record(other))
                verify(profile, 17)
                marker.write_text(record(profile))
                verify(other, 17)
                peer = self.directory / f"rm-{other}.confirmed"
                peer.write_text(record(other))
                verify(profile, 17)
                verify(other, 17)
                peer.unlink()
            verify("attach", 17)
            old = marker.rename(self.directory / "previous.confirmed")
            marker.symlink_to(old)
            verify(profile, 17)
            marker.unlink()
            for field in ("run", "head", "digest"):
                marker.write_text(record(profile).replace(field, "old"))
                verify(profile, 17)
            for bad in ("run head digest\n", record(profile) + "\n"):
                marker.write_text(bad)
                verify(profile, 17)
            self.assertFalse(attempt.exists())
            marker.write_text(record(profile))
            verify(profile, 0)
            if profile in ("reserve", "extension", "gr", "pfifo", "execute"):
                self.assertTrue(marker.samefile(attempt))
                verify(profile, 17)
                marker.unlink()
                for other in profiles:
                    replacement = self.directory / f"rm-{other}.confirmed"
                    replacement.write_text(record(other))
                    verify(other, 17)
                    replacement.unlink()
                verify("attach", 17)
                attempt.unlink()
            else:
                marker.unlink()

    def check_resources(self):
        with contextlib.redirect_stdout(io.StringIO()):
            resources.check(self.directory, "before")
            resources.check(self.directory, "after")

    def run_report(self, notes, mode="inventory", probe=report.PROBE, bdf=report.BDF):
        lines = list(probe) + [f"bringup note 4c47{k:04x} {v:08x}" for k, v in notes]
        self.write("kernel.log", "".join(f"nvidia_rs {bdf}: {line}\n" for line in lines))
        return report.verdict(self.directory, mode)

    def test_retained_console_requires_exact_aperture_parent_and_exclusive_claims(self):
        node = "/sys/class/graphics/fb0 nvrs-gp104 /sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0"
        self.write("after.fb", node)
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(ValueError):
                resources.check(self.directory, "before", retained=True)
            self.write("before.iomem", " c1000000-c17e8fff : BOOTFB\n c1000000-c17e8fff : simpledrm\n")
            resources.check(self.directory, "before", retained=True)
            with self.assertRaises(ValueError):
                resources.check(self.directory, "after")
            for bad in ("", node+"\n"+node, node[:-1]+"1", node.replace("nvrs-gp104", "simpledrmdrmfb")):
                self.write("after.fb", node)
                resources.check(self.directory, "after", retained=True)
                self.assertEqual((self.directory/"console").read_text(), "nvrs-gp104")
                self.write("after.fb", bad)
                with self.assertRaises(ValueError):
                    resources.check(self.directory, "after", retained=True)
                for marker in ("claims", "console", "detached"):
                    self.assertFalse((self.directory/marker).exists())

    def test_qualification_requires_one_unchanged_exclusive_bar0(self):
        boot = " c1000000-c17e8fff : BOOTFB\n"
        window = " a0000000-a0ffffff : 0000:01:00.0\n"
        claim = "  a0000000-a0ffffff : nvidia_rs_gp104_nvdec\n"
        fb_claims = (self.directory / "after.iomem").read_text()
        bars = (self.directory / "before.resource").read_text().replace(
            "0 0 0\n", "0xa0000000 0xa0ffffff 0x200\n", 1)
        self.write("after.fb", "/sys/class/graphics/fb0 nvrs-gp104 "
                   "/sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0")
        for phase in ("before", "after"):
            self.write(phase + ".resource", bars)
        self.write("before.iomem", window + boot)

        def verify(phase):
            with contextlib.redirect_stdout(io.StringIO()):
                resources.check(self.directory, phase, retained=True, qualify=True)

        verify("before")
        for wrong in ("", claim * 2, claim.replace("gp104_nvdec", "gp104_fb"),
                      claim.replace("a0ffffff", "a0fffffe"), claim + claim.replace("nvdec", "other")):
            self.write("after.iomem", window + claim + fb_claims)
            verify("after")
            self.assertEqual((self.directory / "claims").read_text(), "0 1 3")
            self.write("after.iomem", window + wrong + fb_claims)
            with self.assertRaises(ValueError):
                verify("after")
            self.assertFalse((self.directory / "claims").exists())
        self.write("after.iomem", window + claim + fb_claims)
        for bad in (bars.replace("0x200\n", "0x20000200\n"),
                    bars.replace("0xa0", "0xae"), bars.replace("0xa0", "0xb0")):
            self.write("after.resource", bad)
            with self.assertRaises(ValueError):
                verify("after")
        self.write("before.iomem", window + claim + boot)
        with self.assertRaises(ValueError):
            verify("before")

    def test_pmu_observation_is_separate_from_handoff_and_recovery(self):
        self.check_resources()
        line = ("gp104 pmu observe reset=00000000 allowed=00000010 cpuctl=00000032 "
                "dmactl=00000080 idle=00000003")
        config = ("gp104 wpr inputs boot0=134000a1 boot42=134a1000 hwcfg=400e0100 "
                  "debug=00000000 nvdec=00000003 sec2=20420100 capacity=00000208")
        end = "gp104 pmu end cpuctl=00000010 dmactl=00000080 idle=00000000"
        probe = report.PROBE + [line, config, end]
        mode = "pmu-observe"
        self.assertFalse(self.run_report([], mode, probe)[1])
        (self.directory / "first-open.errno").unlink()
        values, ok = self.run_report([], mode, probe)
        self.assertTrue(ok)
        self.assertEqual(values["PMU_OBSERVATION"], "PASS")
        self.assertEqual(values["PMU_RAW_IDLE"], "00000003")
        self.assertEqual(values["PMU_DECISION"], "PMU_BUSY")
        self.assertEqual(values["WPR_INPUTS"], "MATCH_PROFILE")
        self.assertEqual(values["WPR_NVDEC_VARIANT"], 1)
        self.assertEqual(values["PMU_ARGS_OFFSET"], 0xffd0)
        self.assertEqual(values["SEC2_ARGS_OFFSET"], 0xff88)
        self.assertEqual(values["WPR_RAW_NVDEC"], "00000003")
        self.assertNotIn("PCI_REFUSAL", values)
        for key in ("PMU_RESET", "PMU_START", "GPU_ENGINES_QUIESCED", "ACR_SEC2_BOOT"):
            self.assertEqual(values[key], "NON_ATTEINT")
        self.assertFalse(self.run_report([], "handoff", probe)[1])
        self.assertFalse(self.run_report(self.notes, mode, probe)[1])
        for lines in (report.PROBE, probe + [line], probe[1:], [line] + report.PROBE):
            self.assertFalse(self.run_report([], mode, lines)[1])
        for bad in ("gp104 pmu observe rc=-5", line[:-1], line + " x",
                    line.replace("00000000", "00000001"), line.replace("00000010", "00000000"),
                    line.replace("00000032", "ffffffff"), line.replace("00000080", "bad00000")):
            self.assertFalse(self.run_report([], mode, report.PROBE + [bad, config, end])[1])
        for bad in (probe[:-1], probe + [end], probe[:4] + [end, config],
                    probe[:4] + [config.replace("134000a1", "140000a1"), end],
                    probe[:4] + [config.replace("20420100", "bad00000"), end],
                    probe[:5] + [end.replace("00000080", "ffffffff")]):
            self.assertFalse(self.run_report([], mode, bad)[1])
        quiet = line.replace("00000003", "00000000")
        for first, last, expected in (
                (quiet, end, "HALTED_IDLE_SAMPLES"),
                (quiet, end.replace("00000080", "00000086"), "SCRUB_BUSY"),
                (quiet, end.replace("00000010", "00000000"), "HALT_CHANGED"),
                (quiet.replace("00000032", "00000022"), end.replace("00000010", "00000000"),
                 "HALT_NOT_OBSERVED")):
            data, ok = self.run_report([], mode, report.PROBE + [first, config, last])
            self.assertTrue(ok)
            self.assertEqual(data["PMU_DECISION"], expected)
        for original, new, expected in (("400e0100", "00000000", "INVALID"),
                                        ("20420100", "20410100", "REPLAY_REQUIRED"),
                                        ("00000000", "00100000", "REPLAY_REQUIRED")):
            data, ok = self.run_report([], mode, probe[:4] + [config.replace(original, new), end])
            self.assertTrue(ok)
            self.assertEqual(data["WPR_INPUTS"], expected)
            if expected == "INVALID":
                self.assertNotIn("PMU_ARGS_OFFSET", data)
        refused = "gp104 pmu refused offset=00087108 rc=-5"
        data, ok = self.run_report([], mode, report.PROBE + [refused])
        self.assertFalse(ok)
        self.assertEqual(data["PMU_STOP_OFFSET"], "00087108")
        self.assertEqual(data["PMU_STOP_RC"], "-5")
        (self.directory / "identity").unlink()
        self.assertFalse(self.run_report([], mode, probe)[1])

    def test_replay_requires_correlated_measurements(self):
        self.write("before.iomem", " c1000000-c17e8fff : BOOTFB\n"
                   " c1000000-c17e8fff : simpledrm\n")
        self.check_resources()
        (self.directory / "first-open.errno").unlink()
        probe = report.PROBE + [
            "gp104 pmu observe reset=00000000 allowed=00000010 cpuctl=00000010 "
            "dmactl=00000000 idle=00000000",
            "gp104 wpr inputs boot0=134000a1 boot42=134a1000 hwcfg=400e0100 "
            "debug=00000000 nvdec=00000002 sec2=20420100 capacity=00000208",
            "gp104 pmu end cpuctl=00000010 dmactl=00000000 idle=00000000"]
        values, ok = self.run_report([], "pmu-observe", probe)
        self.assertTrue(ok)
        head, sha = "a" * 40, "b" * 64
        receipt = f"{head} 7.3.8-1-MANJARO {sha}\n"
        boot = "01234567-aaaa-bbbb-cccc-123456789abc"
        lines = [f"REPORT=/var/log/nvdriver-gp104/{boot}/handoff-QwertY",
                 "LIVE=PASS VALIDATION=36/36", f"PMU_BUILD={head}", f"PMU_MODULE_SHA256={sha}",
                 "PMU_KERNEL=7.3.8-1-MANJARO", "BEFORE_INSMOD"]
        lines.extend(f"{k}={v}" for k, v in values.items())
        text = "\n".join([*lines, "LAB_EXIT=0 PHASE=after", ""])
        self.assertEqual(replay_wpr.parse(text, receipt, boot),
                         (0x134000a1, 0x134a1000, 0x400e0100, 0, 2, 0x20420100, 0x208))
        for bad in (text.replace(boot, "0" * 36), text.replace(sha, "0" * 64),
                    text.replace("LAB_EXIT=0", "LAB_EXIT=1"), text.replace("36/36", "35/36"),
                    text.replace("HOST_APERTURES=PASS", "HOST_APERTURES=FAIL"),
                    text.replace("00000002", "00000001"), text.replace("00000002", "bad00000"),
                    text.replace("400e0100", "00000000"), text.replace("400e0100", "400e010"),
                    text.replace("PMU_OBSERVATION=PASS", "PMU_OBSERVATION=FAIL"),
                    text.replace("BEFORE_INSMOD", "WPR_RAW_NVDEC=00000002"),
                    text + "LAB_EXIT=0 PHASE=after\n"):
            with self.assertRaises(ValueError):
                replay_wpr.parse(bad, receipt, boot)
        text_v2 = text.replace("VALIDATION=36/36", "VALIDATION=81/81")
        self.assertEqual(replay_wpr.parse(text_v2, receipt, boot, contract="v2"),
                         (0x134000a1, 0x134a1000, 0x400e0100, 0, 2, 0x20420100, 0x208))
        with self.assertRaises(ValueError):
            replay_wpr.parse(text, receipt, boot, contract="v2")
        with self.assertRaises(ValueError):
            replay_wpr.parse(text_v2, receipt, boot, contract="v1")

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

    def test_complete_claims_without_verified_module_cannot_pass_handoff(self):
        (self.directory / "identity").unlink()
        self.write("before.iomem", " c1000000-c17e8fff : BOOTFB\n"
                   " c1000000-c17e8fff : simpledrm\n")
        self.check_resources()
        values, ok = self.run_report([], "handoff")
        self.assertFalse(ok)
        self.assertEqual(values["DISPLAY_HANDOFF"], "FAIL")
        self.assertEqual(values["HOST_APERTURES"], "FAIL")
        self.assertEqual(values["WPR_VPR_CAPTURE"], "NON_ATTEINT")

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

    def test_surface_resource_matches_both_snapshots(self):
        from test_scan import fifo, scan, surfaces
        self.write("before.iomem", " c1000000-c17e8fff : BOOTFB\n"
                   " c1000000-c17e8fff : simpledrm\n")
        self.write("fb.geometry", "1920,1080\n32\n7680\n")
        (self.directory / "first-open.errno").unlink()
        self.check_resources()
        rows = fifo() + scan() + surfaces()
        data, passed = self.run_report(rows, "surface-observe")
        self.assertTrue(passed)
        self.assertEqual(data["FB_HOST_RANGE"], "BAR3 0xc1000000-0xc17e8fff OCTETS=8294400")
        self.assertEqual(data["FB_FOOTPRINT"], "COMPATIBLE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.write("fb.aperture", "3 100 200\n")
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
            resources.check(self.directory, "after")
        self.assertFalse(self.run_report(rows, "surface-observe")[1])
        self.write("before.iomem", "")
        with self.assertRaises(ValueError):
            self.check_resources()
        self.assertFalse((self.directory / "fb.aperture").exists())

    def test_platform_resource_and_optional_simpledrm_child(self):
        windows = ("a0000000-dfffffff : PCI Bus 0000:00\n"
                   "  b0000000-c1ffffff : PCI Bus 0000:01\n"
                   "    b0000000-bfffffff : 0000:01:00.0\n"
                   "    c0000000-c1ffffff : 0000:01:00.0\n")
        self.write("after.iomem", windows + (self.directory / "after.iomem").read_text())
        for labels in [("BOOTFB",), ("simple-framebuffer",), ("simple-framebuffer.0",),
                       ("BOOTFB", "simpledrm"), ("simple-framebuffer.0", "simpledrm")]:
            with self.subTest(labels=labels):
                self.write("before.iomem", windows + "".join(
                    f"      c1000000-c17fffff : {name}\n" for name in labels))
                self.check_resources()
                self.assertTrue(self.run_report([], "handoff")[1])

    def test_firmware_resource_must_match_one_target_and_one_extent(self):
        platform = (self.directory / "before.platform").read_text()
        for bad in ["", platform * 2, platform.replace("01:00.0", "02:00.0"),
                    platform.replace("framebuffer.0", "framebuffer.1")]:
            with self.subTest(platform=bad):
                self.write("before.platform", bad)
                with self.assertRaises(ValueError):
                    self.check_resources()
        self.write("before.platform", platform)
        for extra in ["c1000000-c17fffff : simple-framebuffer.1",
                      "c1000000-c17fffff : simpledrm",
                      "c1000000-c16fffff : BOOTFB",
                      "b1000000-b17fffff : BOOTFB",
                      "b1000000-b17fffff : other",
                      "c1ffff00-c200ffff : simpledrm"]:
            with self.subTest(extra=extra):
                self.write("before.iomem", "c1000000-c17fffff : simpledrm\n" + extra)
                with self.assertRaises(ValueError):
                    self.check_resources()

    def test_both_claims_do_not_hide_residual_or_duplicate_owners(self):
        claims = (self.directory / "after.iomem").read_text()
        for extra in ["c1000000-c17fffff : BOOTFB", "c1000000-c17fffff : simpledrm",
                      "c1000000-c17fffff : simple-framebuffer.0",
                      "c1000000-c17fffff : other", "c0000000-c1ffffff : nvidia_rs_gp104_fb"]:
            with self.subTest(extra=extra):
                self.write("after.iomem", claims + extra)
                with self.assertRaises(ValueError):
                    self.check_resources()
                self.assertFalse(self.run_report([], "handoff")[1])

    def test_failed_recheck_cannot_reuse_proof(self):
        self.check_resources()
        self.assertTrue(self.run_report([], "handoff")[1])
        self.write("after.platform", "simple-framebuffer.0")
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
            resources.check(self.directory, "after")
        values, ok = self.run_report([], "handoff")
        self.assertFalse(ok)
        self.assertEqual(values["DISPLAY_HANDOFF"], "FAIL")
        self.assertEqual(values["HOST_APERTURES"], "FAIL")

    def test_overlapping_bars_refused_even_before_probe(self):
        self.write("before.resource", "0 0 0\n0xb0000000 0xc07fffff 0x200\n"
                   "0 0 0\n0xc0000000 0xc1ffffff 0x200\n")
        with self.assertRaisesRegex(ValueError, "Overlapping"):
            resources.check(self.directory, "before")

    def test_scrub_trial_report_distinguishes_success_locked_and_quarantine(self):
        from test_dma import fixture
        self.write("detached", report.BDF)
        self.write("claims", "0 1 3")
        self.write("console", "nvrs-gp104")
        self.write("lsfm", "host-retained")
        (self.directory / "first-open.errno").unlink()
        base_dma = fixture()

        def scrub_notes(rc=0, kind=0, mbox0=0, cpuctl=0x10, vpr_info=0x22,
                        wpr2=(0x1ffffe04, 0x00000005), pmc=0x40002121, q=0):
            return [
                (0x0e00, 1),
                (0x0e01, rc & 0xffffffff),
                (0x0e02, kind),
                (0x0e03, mbox0),
                (0x0e04, 0),
                (0x0e05, cpuctl),
                (0x0e06, 0),
                (0x0e07, 0x3000),
                (0x0e08, vpr_info),
                (0x0e09, wpr2[0]),
                (0x0e0a, wpr2[1]),
                (0x0e0b, pmc),
                (0x0e0c, q),
            ]

        tail_ok = [(0x0d58, 0), (0x0d59, 0), (0x0d5a, 0), (0x0d5b, 1),
                   (0x0d7e, 1), (0x0d60, 1), (0x0dff, 0)]
        data, ok = self.run_report(base_dma + scrub_notes() + tail_ok, "nvdec-scrub-trial")
        self.assertTrue(ok)
        self.assertEqual(data["NVDEC_SCRUB_HALT"], "CONFIRME")
        self.assertEqual(data["NVDEC_TRANSITION_VPR"], "RELACHEE")
        self.assertEqual(data["NVDEC_PMC_RETOUR"], "CONFIRME")
        self.assertEqual(data["NVDEC_QUARANTAINE"], "AUCUNE")
        self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_DEMONTREE_PAR_HALT")
        self.assertEqual(data["FIRMWARE_AUTH"], "NON_ATTEINT")
        self.assertEqual(data["ETAT_FINAL"], "PROGRAMMATION_RETABLIE")

        # StillLocked must fail closed even with HALT and mailbox0=0.
        tail_locked = [(0x0d58, (-16) & 0xffffffff), (0x0d59, 0), (0x0d5a, 0), (0x0dff, (-16) & 0xffffffff)]
        data, ok = self.run_report(
            base_dma + scrub_notes(rc=-16, kind=5, vpr_info=0x32) + tail_locked,
            "nvdec-scrub-trial",
        )
        self.assertFalse(ok)
        self.assertEqual(data["NVDEC_TRANSITION_VPR"], "TOUJOURS_VERROUILLEE")
        self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_DEMONTREE_PAR_HALT")

        # Quarantine must fail closed and report suspended runlists.
        self.write("lsfm", "unavailable")
        tail_q = [(0x0d76, 2), (0x0d58, (-116) & 0xffffffff), (0x0d59, 7), (0x0d5a, 0), (0x0dff, (-116) & 0xffffffff)]
        data, ok = self.run_report(
            base_dma + scrub_notes(rc=-116, kind=6, pmc=0x4000a121, q=1, vpr_info=0x32) + tail_q,
            "nvdec-scrub-trial",
        )
        self.assertFalse(ok)
        self.assertEqual(data["NVDEC_QUARANTAINE"], "ACTIVE")
        self.assertEqual(data["NVDEC_PMC_RETOUR"], "NON_CONFIRME")
        self.assertEqual(data["ETAT_FINAL"], "QUARANTAINE_LISTES_SUSPENDUES")

    def test_scrub_trial_wkp1el3k_regression_and_fwsec_ca8_before_after(self):
        from test_dma import fixture
        self.write("detached", report.BDF)
        self.write("claims", "0 1 3")
        self.write("console", "nvrs-gp104")
        self.write("lsfm", "host-retained")
        (self.directory / "first-open.errno").unlink()
        base_dma = fixture()

        # Real run-wkP1EL3K 13-note values (backwards-compatible decoding).
        wkp = [
            (0x0e00, 1), (0x0e01, 0), (0x0e02, 0), (0x0e03, 0), (0x0e04, 0),
            (0x0e05, 0x10), (0x0e06, 0x10), (0x0e07, 0x3002), (0x0e08, 0x2a),
            (0x0e09, 0x1ffffe04), (0x0e0a, 0x00000005), (0x0e0b, 0x40002121), (0x0e0c, 0),
        ]
        tail_ok = [(0x0d58, 0), (0x0d59, 0), (0x0d5a, 0), (0x0d5b, 1),
                   (0x0d7e, 1), (0x0d60, 1), (0x0dff, 0)]
        data, ok = self.run_report(base_dma + wkp + tail_ok, "nvdec-scrub-trial")
        self.assertTrue(ok)
        self.assertEqual(data["NVDEC_SCRUB_IRQSTAT"], "00000010")
        self.assertEqual(data["NVDEC_SCRUB_SCTL"], "00003002")
        self.assertEqual(data["NVDEC_VPR_APRES_SCRUB"], "0000002a")
        self.assertEqual(data["NVDEC_WPR2_APRES_SCRUB"], "1ffffe04 00000005")
        self.assertEqual(data["NVDEC_TRANSITION_VPR"], "RELACHEE")
        self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_DEMONTREE_PAR_HALT")
        self.assertEqual(data["FIRMWARE_AUTH"], "NON_ATTEINT")
        self.assertNotIn("NVDEC_FWSEC_CA8_ETAT", data)

        # 17-note capture with FwSec +ca8 before/after + pre-scrub capacity & WPR/VPR capture.
        wpr_vpr = [0x1ffffe02, 0x00000003, 0x08000000, 0x08000001,
                   0x001d3004, 0x01effe05, 0x08000000, 0x08000001,
                   0x001d3000, 0x01eff001, 0x0000003a]
        prescrub = [
            *[(0x0d20 + i, w) for i, w in enumerate(wpr_vpr)],
            *[(0x0d30 + i, w) for i, w in enumerate(wpr_vpr)],
            (0x0d67, 0x996b1136), (0x0d68, 0x996b1136),
            (0x0d69, 0x2040c028), (0x0d6a, 0x2040c028),
            (0x0d75, 0x28 | (0x60 << 16)),
        ]
        for (before, after, state) in [
            ((0x1e00, 0x206001d3), (0x1e00, 0x206001d3), "INCHANGE"),
            ((0x1e00, 0x206001d3), (0, 0), "EFFACE"),
            ((0x1e00, 0x206001d3), (0x1d00, 0x206001d3), "MODIFIE"),
        ]:
            fwsec_notes = [
                (0x0e0d, before[0]), (0x0e0e, before[1]),
                (0x0e0f, after[0]), (0x0e10, after[1]),
            ]
            data, ok = self.run_report(base_dma + prescrub + wkp + fwsec_notes + tail_ok, "nvdec-scrub-trial")
            self.assertTrue(ok)
            self.assertEqual(data["NVDEC_FWSEC_CA8_ETAT"], state)
            self.assertEqual(data["WPR_VPR_CAPTURE"], "PASS")
            self.assertEqual(data["NVDEC_CAPACITE"], "VERIFIEE")
            self.assertEqual(data["NVDEC_IMEM_OCTETS"], 10240)
            self.assertEqual(data["NVDEC_DMEM_OCTETS"], 24576)
            self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_DEMONTREE_PAR_HALT")

    def test_vram_check_report_distinguishes_pass_mismatch_and_quarantine(self):
        from test_dma import fixture
        self.write("detached", report.BDF)
        self.write("claims", "0 1 3")
        self.write("console", "nvrs-gp104")
        self.write("lsfm", "host-retained")
        (self.directory / "first-open.errno").unlink()
        base_dma = fixture()
        wkp = [
            (0x0e00, 1), (0x0e01, 0), (0x0e02, 0), (0x0e03, 0), (0x0e04, 0),
            (0x0e05, 0x10), (0x0e06, 0x10), (0x0e07, 0x3002), (0x0e08, 0x2a),
            (0x0e09, 0x1ffffe04), (0x0e0a, 0x00000005), (0x0e0b, 0x40002121), (0x0e0c, 0),
            (0x0e0d, 0x1e00), (0x0e0e, 0x206001d3), (0x0e0f, 0x1e00), (0x0e10, 0x206001d3),
        ]

        def vram_notes(rc=0, matched=16, restored=16, win_ok=1, q=0):
            return [
                (0x0e20, 1), (0x0e21, 0x10000000), (0x0e22, 0), (0x0e23, rc & 0xffffffff),
                (0x0e24, matched), (0x0e25, restored), (0x0e26, win_ok), (0x0e27, q),
            ]

        tail_ok = [(0x0d58, 0), (0x0d59, 0), (0x0d5a, 0), (0x0d5b, 1),
                   (0x0d7e, 1), (0x0d60, 1), (0x0dff, 0)]
        data, ok = self.run_report(base_dma + wkp + vram_notes() + tail_ok, "gp104-vram-check")
        self.assertTrue(ok)
        self.assertEqual(data["VRAM_READBACK"], "PASS")
        self.assertEqual(data["VRAM_RESTAURATION"], "CONFIRMEE")
        self.assertEqual(data["VRAM_WINDOW_RETOUR"], "CONFIRME")
        self.assertEqual(data["VRAM_RESERVATION_START"], "0x10000000")
        self.assertEqual(data["VRAM_RESERVATION_END"], "0x10010000")
        self.assertEqual(data["VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_DEMONTREE_PAR_HALT")
        self.assertEqual(data["FIRMWARE_AUTH"], "NON_ATTEINT")
        self.assertEqual(data["ETAT_FINAL"], "PROGRAMMATION_RETABLIE")

        # Readback mismatch with clean restore fails closed without quarantine.
        self.write("lsfm", "unavailable")
        tail_mm = [(0x0d58, (-5) & 0xffffffff), (0x0d59, 0), (0x0d5a, 0), (0x0dff, (-5) & 0xffffffff)]
        data, ok = self.run_report(
            base_dma + wkp + vram_notes(rc=-5, matched=15, restored=16, win_ok=1, q=0) + tail_mm,
            "gp104-vram-check",
        )
        self.assertFalse(ok)
        self.assertEqual(data["VRAM_READBACK"], "FAIL")
        self.assertEqual(data["VRAM_RESTAURATION"], "CONFIRMEE")
        self.assertEqual(data["NVDEC_QUARANTAINE"], "AUCUNE")
        self.assertEqual(data["VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")

        # Unverified restore latches strict quarantine and suspended runlists.
        tail_q = [(0x0d76, 2), (0x0d58, (-116) & 0xffffffff), (0x0d59, 7), (0x0d5a, 0), (0x0dff, (-116) & 0xffffffff)]
        data, ok = self.run_report(
            base_dma + wkp + vram_notes(rc=-116, matched=0, restored=15, win_ok=0, q=1) + tail_q,
            "gp104-vram-check",
        )
        self.assertFalse(ok)
        self.assertEqual(data["VRAM_READBACK"], "FAIL")
        self.assertEqual(data["VRAM_RESTAURATION"], "NON_CONFIRMEE")
        self.assertEqual(data["VRAM_WINDOW_RETOUR"], "NON_CONFIRME")
        self.assertEqual(data["NVDEC_QUARANTAINE"], "ACTIVE")
        self.assertEqual(data["ETAT_FINAL"], "QUARANTAINE_LISTES_SUSPENDUES")
        self.assertEqual(data["VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_DEMONTREE_PAR_HALT")

    def test_vram_check_gihopjxt_silicon_regression(self):
        from test_dma import fixture
        self.write("detached", report.BDF)
        self.write("claims", "0 1 3")
        self.write("console", "nvrs-gp104")
        self.write("lsfm", "host-retained")
        (self.directory / "first-open.errno").unlink()
        base_dma = fixture()

        # Exact run-giHopjxT silicon values: FwSec +ca8 0x206001d3 -> 0x686001d3 (MODIFIE),
        # PRAMIN 64-byte roundtrip 16/16 matched & restored, BAR0_WINDOW restored.
        wkp = [
            (0x0e00, 1), (0x0e01, 0), (0x0e02, 0), (0x0e03, 0), (0x0e04, 0),
            (0x0e05, 0x10), (0x0e06, 0x10), (0x0e07, 0x3002), (0x0e08, 0x2a),
            (0x0e09, 0x1ffffe04), (0x0e0a, 0x00000005), (0x0e0b, 0x40002121), (0x0e0c, 0),
            (0x0e0d, 0x00001e00), (0x0e0e, 0x206001d3), (0x0e0f, 0x00001e00), (0x0e10, 0x686001d3),
        ]
        vram = [
            (0x0e20, 1), (0x0e21, 0x10000000), (0x0e22, 0), (0x0e23, 0),
            (0x0e24, 16), (0x0e25, 16), (0x0e26, 1), (0x0e27, 0),
        ]
        tail_ok = [(0x0d58, 0), (0x0d59, 0), (0x0d5a, 0), (0x0d5b, 1),
                   (0x0d7e, 1), (0x0d60, 1), (0x0dff, 0)]
        data, ok = self.run_report(base_dma + wkp + vram + tail_ok, "gp104-vram-check")
        self.assertTrue(ok)
        self.assertEqual(data["NVDEC_FWSEC_CA8_AVANT"], "00001e00 206001d3")
        self.assertEqual(data["NVDEC_FWSEC_CA8_APRES"], "00001e00 686001d3")
        self.assertEqual(data["NVDEC_FWSEC_CA8_ETAT"], "MODIFIE")
        self.assertEqual(data["VRAM_READBACK"], "PASS")
        self.assertEqual(data["VRAM_RESTAURATION"], "CONFIRMEE")
        self.assertEqual(data["VRAM_WINDOW_RETOUR"], "CONFIRME")
        self.assertEqual(data["VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_DEMONTREE_PAR_HALT")
        self.assertEqual(data["FIRMWARE_AUTH"], "NON_ATTEINT")
        self.assertEqual(data["ETAT_FINAL"], "PROGRAMMATION_RETABLIE")

    def check_boot_inventory(self, legacy):
        """Exercise the inventory extension against the unchanged residency transcript."""
        mode = "gp104-residency-check"
        block = [
            (0xe90, 1), (0xe91, 5), (0xe92, 1), (0xe93, 0x208),
            (0xe94, 0x001d3000), (0xe95, 0x01eff001),
            (0xe96, 0x00fffe02), (0xe97, 3), (0xe98, 9), (0xe99, 0x20e09),
            (0xe9a, 0x1fea02), (0xe9b, 0x1fea05), (0xe9c, 0x1fea25),
            (0xe9d, 0x1fee35), (0xe9e, 0x1fef00), (0xe9f, 0xc01fee35),
        ]
        start = legacy.index((0xd7e, 1))
        notes = legacy[:start] + block + [(0xd7e, 1), (0xe76, 2)] + legacy[-2:]
        data, ok = self.run_report(notes, mode)
        self.assertTrue(ok, data)
        self.assertEqual(report.verdict(self.directory, mode, live=True), (data, True))
        self.assertEqual({k: v for k, v in data.items() if k.startswith("INVENTAIRE_")}, {
            "INVENTAIRE_VRAM": "PARTIEL", "INVENTAIRE_VERSION": 1,
            "INVENTAIRE_GENERATION_FIFO": (1 << 32) + 5, "INVENTAIRE_CAPACITE_BRUTE": "00000208",
            "INVENTAIRE_VPR_APRES_SCRUB": "001d3000 01eff001 0000002a",
            "INVENTAIRE_WPR1_APRES_SCRUB": "00fffe02 00000003",
            "INVENTAIRE_WPR2_APRES_SCRUB": "1ffffe04 00000005",
            "INVENTAIRE_ECRAN_TRAVAIL_BRUT": "00000009 00020e09",
            "INVENTAIRE_FWSEC": "[0x1d300000,0x1fd300000)",
            "INVENTAIRE_GR": "[0x1fe916000,0x1fee40000)",
            "INVENTAIRE_BUNDLE": "0x1fea02000", "INVENTAIRE_PAGEPOOL": "0x1fea05000",
            "INVENTAIRE_ATTRIBUTS": "0x1fea25000", "INVENTAIRE_INSTANCE_GR": "0x1fee35000",
            "INVENTAIRE_ACR": "[0x1fee40000,0x1fef00000)",
            "INVENTAIRE_WPR1_ACR": "[0x1fee80000,0x1feec0000)",
            "INVENTAIRE_GR_CUR_CTX_APRES_SAVE": "c01fee35", "INVENTAIRE_GR_APRES_SAVE": "LIE",
        })
        previous, ok = self.run_report(legacy, mode)
        self.assertTrue(ok)
        self.assertFalse(report.verdict(self.directory, mode, live=True)[1])
        self.assertEqual(previous, {k: v for k, v in data.items() if not k.startswith("INVENTAIRE_")})
        self.assertFalse(self.run_report(notes, "gp104-golden-check")[1])

        def changed(values):
            return [(k, values.get(k, v)) for k, v in notes]

        # A low-only or high-only generation is nonzero. When valid is
        # clear, the other CUR_CTX bits are not a live channel identity.
        for generation in (1, 1 << 32):
            sample = changed({0xe91: generation & 0xffffffff, 0xe92: generation >> 32,
                              0xe94: 0, 0xe95: 1, 0xe9f: 0x1234})
            data, ok = self.run_report(sample, mode)
            self.assertTrue(ok)
            self.assertEqual(data["INVENTAIRE_GENERATION_FIFO"], generation)
            self.assertEqual(data["INVENTAIRE_GR_APRES_SAVE"], "RETIRE")
            self.assertEqual(data["GR_RESIDENCE_DURABLE"], "NON_ETABLIE")

        def reject(sample):
            data, ok = self.run_report(sample, mode)
            self.assertFalse(ok)
            self.assertFalse(any(k.startswith("INVENTAIRE_") for k in data))
            self.assertNotEqual(data.get("VISIBILITE_FECS_PRAMIN"), "PASS")

        reject(notes[:start] + notes[start+len(block):])
        reject(legacy[:start] + block + legacy[start:])
        reject(notes[:start-1] + block + notes[start-1:start] + notes[start+len(block):])
        # A self-consistent wider layout would extend below the 8 MiB
        # boot interval, even though it still clears the FwSec exclusion.
        reject(changed({0xe68: 0x70f800, 0xe74: 0x1fe615, 0xe66: 0xfe615000,
                        0xe9a: 0x1fe701, 0xe9b: 0x1fe704, 0xe9c: 0x1fe724, 0xe9d: 0x1fee34,
                        0xe79: 0x801fee34, 0xe9f: 0xc01fee34, 0xe7c: 0x1fee34}))
        for i in range(start, start + len(block)):
            with self.subTest(key=hex(notes[i][0])):
                reject(notes[:i] + notes[i+1:])
                reject(notes[:i] + notes[i:i+1] + notes[i:])
                reject(notes[:i] + notes[i:i+2][::-1] + notes[i+2:])
                reject(notes[:i] + [(0xea0, 1)] + notes[i:])

        for edits in (
            {0xe76: 3}, {0xe90: 2}, {0xe91: 0, 0xe92: 0}, {0xe93: 0x108},
            {0xe94: 0xbad00000}, {0xe95: 0xbad00001}, {0xe94: 1}, {0xe95: 0}, {0xe08: 0x28},
            {0xe96: 0xbad00002}, {0xe97: 0xbad00003}, {0xe96: 0x00fffe04}, {0xe97: 5},
            {0xe96: 2}, {0xe97: 0x00fffe03}, {0xe09: 0x1ffffe02}, {0xe0a: 3},
            {0xe98: 1}, {0xe99: 0x20e08}, {0xe9a: 0x1fea03}, {0xe9b: 0x1fea06},
            {0xe9c: 0x1fea24}, {0xe9d: 0x1fee34}, {0xe9e: 0x1feed6},
            {0xe9f: 0xffffffff}, {0xe9f: 0xbad00000}, {0xe9f: 0x801fee36},
            {0xe9f: 0x901fee35}, {0xe9f: 0xa01fee35}, {0xe9f: 0xb01fee35},
            {0xe0d: 0xbad01e00}, {0xe10: 0xbad001d3}, {0xe0d: 0x1d00}, {0xe0e: 0x206001d4},
            {0xe0d: 0, 0xe0f: 0}, {0xe0d: 0x1e20, 0xe0f: 0x1e20},
            {0xe33: 0xfee81000}, {0xe34: 0}, {0xe39: 0xfee81000}, {0xe3a: 0xfeec0000},
        ):
            with self.subTest(edits=edits):
                reject(changed(edits))

    def test_acr_check_report_distinguishes_pass_wpr_mismatch_and_quarantine(self):
        from test_dma import fixture
        self.write("detached", report.BDF)
        self.write("claims", "0 1 3")
        self.write("console", "nvrs-gp104")
        self.write("lsfm", "host-retained")
        (self.directory / "first-open.errno").unlink()
        base_dma = fixture()
        wkp = [
            (0x0e00, 1), (0x0e01, 0), (0x0e02, 0), (0x0e03, 0), (0x0e04, 0),
            (0x0e05, 0x10), (0x0e06, 0x10), (0x0e07, 0x3002), (0x0e08, 0x2a),
            (0x0e09, 0x1ffffe04), (0x0e0a, 0x00000005), (0x0e0b, 0x40002121), (0x0e0c, 0),
            (0x0e0d, 0x00001e00), (0x0e0e, 0x206001d3), (0x0e0f, 0x00001e00), (0x0e10, 0x686001d3),
        ]

        def acr_notes(rc=0, err=0, mb0=0, mask=0xc, wpr2_ok=1, umb0=0, pmc=0x40002121, win=1, q=0, rberr=0):
            return [
                (0x0e30, 1), (0x0e31, 0xfee40000), (0x0e32, 1), (0x0e33, 0xfee80000), (0x0e34, 1),
                (0x0e35, rc & 0xffffffff), (0x0e36, err), (0x0e37, mb0), (0x0e38, 0),
                (0x0e39, 0xfee80000), (0x0e3a, 0xfeebffff), (0x0e3b, mask), (0x0e3c, wpr2_ok),
                (0x0e3d, umb0), (0x0e3e, 0x1ffffe02), (0x0e3f, 0x00000003),
                (0x0e40, pmc), (0x0e41, win), (0x0e42, q), (0x0e43, rberr),
            ]

        tail_ok = [(0x0d58, 0), (0x0d59, 0), (0x0d5a, 0), (0x0d5b, 1),
                   (0x0d7e, 1), (0x0d60, 1), (0x0dff, 0)]
        data, ok = self.run_report(base_dma + wkp + acr_notes() + tail_ok, "gp104-acr-check")
        self.assertTrue(ok)
        self.assertEqual(data["ACR_SEC2_BOOT"], "PASS")
        self.assertEqual(data["ACR_WPR_READBACK"], "PASS")
        self.assertEqual(data["ACR_UNLOAD"], "PASS")
        self.assertEqual(data["ACR_SEC2_PMC_RETOUR"], "CONFIRME")
        self.assertEqual(data["ACR_WINDOW_RETOUR"], "CONFIRME")
        self.assertEqual(data["FECS_READY"], "NON_ATTEINT")
        self.assertEqual(data["GOLDEN_CONTEXT"], "NON_ATTEINT")
        self.assertEqual(data["PMU_RESET"], "NON_ATTEINT")
        self.assertEqual(data["VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")
        self.assertEqual(data["RM_RUNTIME_ACTIVATION"], "NON_ATTEINT")
        self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_DEMONTREE_PAR_HALT")

        # A zero status cannot substitute for a post-unload WPR sample,
        # verified mailbox, controller return and restored window.
        for changes in ({0xe3e: 0x01fee802, 0xe3f: 0x01feea03},
                        {0xe3d: 0xfe}, {0xe3e: 0x1ffffe03}, {0xe3f: 0xbad00003},
                        {0xe40: 0x40006121}, {0xe41: 0}, {0xe42: 1}, {0xe43: 5}):
            with self.subTest(changes=changes):
                bad = [(k, changes.get(k, v)) for k, v in acr_notes()]
                data, ok = self.run_report(base_dma + wkp + bad + tail_ok, "gp104-acr-check")
                self.assertFalse(ok)
                self.assertNotEqual(data["ACR_UNLOAD"], "PASS")
                self.assertEqual(data["VRAM_REUSE"], "REFUSEE")

        # WPR1 mismatch with clean unload fails closed without quarantine.
        self.write("lsfm", "unavailable")
        tail_mm = [(0x0d58, (-5) & 0xffffffff), (0x0d59, 0), (0x0d5a, 0), (0x0dff, (-5) & 0xffffffff)]
        data, ok = self.run_report(
            base_dma + wkp + acr_notes(rc=-5, err=15, mask=0xf, rberr=5) + tail_mm,
            "gp104-acr-check",
        )
        self.assertFalse(ok)
        self.assertEqual(data["ACR_WPR_READBACK"], "FAIL")
        self.assertEqual(data["NVDEC_QUARANTAINE"], "AUCUNE")
        self.assertEqual(data["VRAM_OWNERSHIP"], "NON_ETABLIE")

        # Unverified unload latches strict quarantine.
        tail_q = [(0x0d76, 2), (0x0d58, (-116) & 0xffffffff), (0x0d59, 7), (0x0d5a, 0), (0x0dff, (-116) & 0xffffffff)]
        data, ok = self.run_report(
            base_dma + wkp + acr_notes(rc=-116, err=17, umb0=0x11, pmc=0x40006121, win=0, q=1) + tail_q,
            "gp104-acr-check",
        )
        self.assertFalse(ok)
        self.assertEqual(data["ACR_UNLOAD"], "FAIL")
        self.assertEqual(data["ACR_SEC2_PMC_RETOUR"], "NON_CONFIRME")
        self.assertEqual(data["ACR_WINDOW_RETOUR"], "NON_CONFIRME")
        self.assertEqual(data["NVDEC_QUARANTAINE"], "ACTIVE")
        self.assertEqual(data["ETAT_FINAL"], "QUARANTAINE_LISTES_SUSPENDUES")

        # run-zN2m45il: exact scrub, ACR and stop records with synthetic DMA.
        actual = acr_notes(rc=-116, err=18, umb0=0xfe, q=1)
        actual[14:16] = [(0xe3e, 0x01fee802), (0xe3f, 0x01feea03)]
        data, ok = self.run_report(base_dma + wkp + actual + tail_q, "gp104-acr-check")
        self.assertFalse(ok)
        self.assertEqual(data["NVDEC_START"], "ATTEINT_SCRUBBER_HALT")
        self.assertEqual(data["NVDEC_RELEVES"], "INCOMPLETS")
        self.assertEqual(data["NVDEC_FALCON_AUTH"], "NON_DEMONTREE_PAR_HALT")
        self.assertEqual(data["ACR_LOAD_MAILBOX0"], "00000000")
        self.assertEqual(data["ACR_WPR1_MASK"], "0xc")
        self.assertEqual(data["ACR_WPR_READBACK"], "PASS")
        self.assertEqual(data["ACR_WPR1_ETAT_APRES_UNLOAD"], "PLAGE_PRESENTE")
        self.assertEqual(data["ACR_WPR1_PLAGE_APRES_UNLOAD"], "[0x1fee80000,0x1feebffff]")
        self.assertEqual(data["ACR_UNLOAD_MAILBOX0"], "000000fe")
        self.assertEqual(data["ACR_UNLOAD"], "FAIL")
        self.assertEqual(data["ACR_STAGE_ERR"], 18)
        self.assertEqual(data["ACR_CHECK_RC"], -116)
        self.assertEqual(data["NVDEC_QUARANTAINE"], "ACTIVE")
        self.assertEqual(data["ETAT_FINAL"], "QUARANTAINE_LISTES_SUSPENDUES")
        self.assertNotIn("LISTES_RESTITUEES", data)
        for name in ("PMU_RESET", "PMU_START", "FECS_READY", "GOLDEN_CONTEXT", "RM_RUNTIME_ACTIVATION"):
            self.assertEqual(data[name], "NON_ATTEINT")

        # Neither an isolated HALT nor a spliced or incomplete scrub proves START.
        for broken in (wkp[5:6], wkp[1:], wkp + wkp, wkp[:5] + [(0xd55, 0)] + wkp[5:],
                       [(k, 0x3a if k == 0xe08 else v) for k, v in wkp]):
            data, ok = self.run_report(base_dma + broken + actual + tail_q, "gp104-acr-check")
            self.assertFalse(ok)
            self.assertNotEqual(data["NVDEC_START"], "ATTEINT_SCRUBBER_HALT")
            self.assertEqual(data["NVDEC_QUARANTAINE"], "ACTIVE")

        # Phase 3D (24 notes): linux-firmware PMU unload expects boot_mbox0 == 0x1d
        # (distinct from NVIDIA 580 mode 6 SEC2 mailbox 0).
        self.write("lsfm", "host-retained")
        def acr_pmu_notes(rc=0, err=0, umb0=0x1d, proto=1, flags=0xf, wpr1=(0x1ffffe02, 0x00000003),
                          pmc=0x40002121, win=1, q=0, rberr=0, pmu_cpuctl=0x10):
            base = acr_notes(rc=rc, err=err, umb0=umb0, pmc=pmc, win=win, q=q, rberr=rberr)
            base[14:16] = [(0x0e3e, wpr1[0]), (0x0e3f, wpr1[1])]
            return base + [(0x0e44, proto), (0x0e45, flags), (0x0e46, 0), (0x0e47, pmu_cpuctl)]

        data, ok = self.run_report(base_dma + wkp + acr_pmu_notes() + tail_ok, "gp104-acr-check")
        self.assertTrue(ok)
        self.assertEqual(data["ACR_UNLOAD_PROTOCOLE"], "LINUX_FIRMWARE_PMU_0X1D")
        self.assertEqual(data["ACR_UNLOAD_MBOX0_ATTENDU"], "0000001d")
        self.assertEqual(data["ACR_UNLOAD"], "PASS")
        self.assertEqual(data["PMU_RESET"], "CONFIRME")
        self.assertEqual(data["PMU_START"], "ATTEINT")
        self.assertEqual(data["PMU_RETOUR"], "CONFIRME")
        self.assertEqual(data["FECS_READY"], "NON_ATTEINT")

        # run-wNkZod9C (build 0b698730): exact real-silicon PASS replay.
        data, ok = self.run_report(
            base_dma + wkp + acr_pmu_notes(wpr1=(0x00fffe02, 0x00000003), pmu_cpuctl=0x10) + tail_ok,
            "gp104-acr-check",
        )
        self.assertTrue(ok)
        self.assertEqual(data["ACR_SEC2_BOOT"], "PASS")
        self.assertEqual(data["ACR_WPR_READBACK"], "PASS")
        self.assertEqual(data["ACR_UNLOAD"], "PASS")
        self.assertEqual(data["ACR_UNLOAD_PROTOCOLE"], "LINUX_FIRMWARE_PMU_0X1D")
        self.assertEqual(data["ACR_UNLOAD_MBOX0_ATTENDU"], "0000001d")
        self.assertEqual(data["ACR_UNLOAD_MAILBOX0"], "0000001d")
        self.assertEqual(data["ACR_WPR1_APRES_UNLOAD"], "00fffe02 00000003")
        self.assertEqual(data["ACR_WPR1_ETAT_APRES_UNLOAD"], "BORNES_INVERSEES")
        self.assertEqual(data["PMU_RESET"], "CONFIRME")
        self.assertEqual(data["PMU_START"], "ATTEINT")
        self.assertEqual(data["PMU_RETOUR"], "CONFIRME")
        self.assertEqual(data["PMU_CPUCTL_APRES"], "00000010")
        self.assertEqual(data["LISTES_RESTITUEES"], "7/7")
        self.assertEqual(data["ETAT_FINAL"], "PROGRAMMATION_RETABLIE")
        self.assertEqual(data["FECS_READY"], "NON_ATTEINT")
        self.assertEqual(data["GOLDEN_CONTEXT"], "NON_ATTEINT")
        self.assertEqual(data["VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")

        # Under linux-firmware PMU protocol, mb0=0, 0xfe, 0xcafebeef, active WPR1,
        # missing PMU flags, or proto=2 MUST ALL fail closed.
        for bad in (
            acr_pmu_notes(umb0=0x0),
            acr_pmu_notes(umb0=0xfe),
            acr_pmu_notes(umb0=0xcafebeef),
            acr_pmu_notes(wpr1=(0x01fee802, 0x01feea03)),
            acr_pmu_notes(flags=0x7),
            acr_pmu_notes(flags=0xb),
            acr_pmu_notes(proto=2, umb0=0),
        ):
            with self.subTest(bad=bad[-4:]):
                data, ok = self.run_report(base_dma + wkp + bad + tail_ok, "gp104-acr-check")
                self.assertFalse(ok)
                self.assertNotEqual(data["ACR_UNLOAD"], "PASS")
                self.assertEqual(data["VRAM_REUSE"], "REFUSEE")

        # Phase 4B: gp104-fecs-check (scrub + 24-note ACR/PMU 0x1d + 14-note GR/SEC2 LS/FECS).
        def fecs_notes(rc=0, err=0, flags=0x7ff, ready=1, ctx=0x180000, pmc_gr=0x40006121, q=0):
            return [
                (0x0e50, rc & 0xffffffff), (0x0e51, err), (0x0e52, flags),
                (0x0e53, 4 | (20 << 8) | (8 << 16)), (0x0e54, 312),
                (0x0e55, 0x00800000), (0x0e56, 0x00800080),
                (0x0e57, ready), (0x0e58, ctx),
                (0x0e59, 0x0), (0x0e5a, 0x0), (0x0e5b, 0x50),
                (0x0e5c, pmc_gr), (0x0e5d, q),
            ]

        acr_ok = acr_pmu_notes(wpr1=(0x00fffe02, 0x00000003), pmu_cpuctl=0x10)
        data, ok = self.run_report(base_dma + wkp + acr_ok + fecs_notes() + tail_ok, "gp104-fecs-check")
        self.assertTrue(ok)
        self.assertEqual(data["FECS_READY"], "PASS")
        self.assertEqual(data["FECS_READY_WORD"], "00000001")
        self.assertEqual(data["FECS_CONTEXT_BYTES"], "0x180000")
        self.assertEqual(data["GR_TOPOLOGY"], "GPC=4 TPC=20 ROP=8")
        self.assertEqual(data["GR_NONCTX_ROWS"], 312)
        self.assertEqual(data["GR_DISABLE_RETOUR"], "CONFIRME")
        self.assertEqual(data["SEC2_LS_UNLOAD"], "CONFIRME")
        self.assertEqual(data["ACR_UNLOAD"], "PASS")
        self.assertEqual(data["LISTES_RESTITUEES"], "7/7")
        for neg, val in (
            ("GOLDEN_CONTEXT", "NON_ATTEINT"),
            ("VRAM_OWNERSHIP", "NON_ETABLIE"),
            ("VRAM_REUSE", "REFUSEE"),
            ("RUNLIST_OWNERSHIP", "NON_ETABLIE"),
            ("RM_RUNTIME_ACTIVATION", "NON_ATTEINT"),
            ("FIRMWARE_AUTH", "NON_ATTEINT"),
            ("NVDEC_FALCON_AUTH", "NON_DEMONTREE_PAR_HALT"),
        ):
            self.assertEqual(data[neg], val)

        # Negative FECS cases must all fail closed.
        for bad_fecs in (
            fecs_notes(rc=-110, err=14, flags=0x73f, ready=0, ctx=0),
            fecs_notes(ready=2),
            fecs_notes(ctx=0x100),
            fecs_notes(ctx=0xeb104),
            fecs_notes(flags=0x5ff),
            fecs_notes(pmc_gr=0x40007121, q=1),
            fecs_notes(q=1),
        ):
            with self.subTest(bad_fecs=bad_fecs):
                data, ok = self.run_report(base_dma + wkp + acr_ok + bad_fecs + tail_ok, "gp104-fecs-check")
                self.assertFalse(ok)
                self.assertEqual(data["GOLDEN_CONTEXT"], "NON_ATTEINT")
                self.assertEqual(data["VRAM_REUSE"], "REFUSEE")

        # Failed PMU ACR unload invalidates gp104-fecs-check even if FECS notes are clean.
        data, ok = self.run_report(
            base_dma + wkp + acr_pmu_notes(umb0=0xfe) + fecs_notes() + tail_q,
            "gp104-fecs-check",
        )
        self.assertFalse(ok)
        self.assertEqual(data["NVDEC_QUARANTAINE"], "ACTIVE")

        # run-9oeg2DEV (build cdc4af59): real-silicon replay where FECS_READY=PASS,
        # discovery timed out (-110, stage 16, flags=0x77f) due to swapped
        # FECS_METHOD_DATA/FECS_METHOD_PUSH, and full reverse teardown restored 7/7 lists.
        fecs_9oeg2dev = [
            (0x0e50, 0xffffff92), (0x0e51, 16), (0x0e52, 0x77f),
            (0x0e53, 4 | (20 << 8) | (8 << 16)), (0x0e54, 312),
            (0x0e55, 0x00800000), (0x0e56, 0x00800080),
            (0x0e57, 1), (0x0e58, 0),
            (0x0e59, 0x40), (0x0e5a, 0x40), (0x0e5b, 0x50),
            (0x0e5c, 0x40006121), (0x0e5d, 0),
        ]
        tail_9oeg2dev = [
            (0x0d50, 0x3f), (0x0d51, 0x2f), (0x0d52, 0x2b), (0x0d53, 0x23),
            (0x0d54, 0x21), (0x0d55, 0x01), (0x0d56, 0x00), (0x0d57, 0x00),
            (0x0d58, 0xffffff92), (0x0d59, 0x00), (0x0d5a, 0x00), (0x0dff, 0xffffff92),
        ]
        data, ok = self.run_report(
            base_dma + wkp + acr_ok + fecs_9oeg2dev + tail_9oeg2dev,
            "gp104-fecs-check",
        )
        self.assertFalse(ok)
        self.assertEqual(data["FECS_READY"], "PASS")
        self.assertEqual(data["FECS_READY_WORD"], "00000001")
        self.assertEqual(data["FECS_CONTEXT_BYTES"], "NON_ATTEINT")
        self.assertEqual(data["FECS_CHECK_RC"], -110)
        self.assertEqual(data["FECS_STAGE_ERR"], 16)
        self.assertEqual(data["GR_TOPOLOGY"], "GPC=4 TPC=20 ROP=8")
        self.assertEqual(data["GR_NONCTX_ROWS"], 312)
        self.assertEqual(data["SEC2_LS_INIT"], "PASS")
        self.assertEqual(data["FECS_BOOTSTRAP"], "PASS")
        self.assertEqual(data["GPCCS_BOOTSTRAP"], "PASS")
        self.assertEqual(data["GR_DISABLE_RETOUR"], "CONFIRME")
        self.assertEqual(data["SEC2_LS_UNLOAD"], "CONFIRME")
        self.assertEqual(data["ACR_UNLOAD"], "PASS")
        self.assertEqual(data["NVDEC_QUARANTAINE"], "AUCUNE")
        self.assertEqual(data["ETAT_FINAL"], "PROGRAMMATION_RETABLIE")
        self.assertEqual(data["LISTES_RESTITUEES"], "7/7")
        for neg, val in (
            ("GOLDEN_CONTEXT", "NON_ATTEINT"),
            ("VRAM_OWNERSHIP", "NON_ETABLIE"),
            ("VRAM_REUSE", "REFUSEE"),
            ("RUNLIST_OWNERSHIP", "NON_ETABLIE"),
            ("RM_RUNTIME_ACTIVATION", "NON_ATTEINT"),
            ("FIRMWARE_AUTH", "NON_ATTEINT"),
            ("NVDEC_FALCON_AUTH", "NON_DEMONTREE_PAR_HALT"),
        ):
            self.assertEqual(data[neg], val)

        # run-kkyJzqeb (build 85c2a5b8): real-silicon replay where FECS returned
        # 256B-aligned 0xeb100 and the old 4 KiB check rejected it with -22 / stage 17.
        fecs_kkyjzqeb = [
            (0x0e50, 0xffffffea), (0x0e51, 17), (0x0e52, 0x77f),
            (0x0e53, 4 | (20 << 8) | (8 << 16)), (0x0e54, 312),
            (0x0e55, 0x00800000), (0x0e56, 0x00800080),
            (0x0e57, 1), (0x0e58, 0xeb100),
            (0x0e59, 0x40), (0x0e5a, 0x40), (0x0e5b, 0x50),
            (0x0e5c, 0x40006121), (0x0e5d, 0),
        ]
        tail_kkyjzqeb = [
            (0x0d50, 0x3f), (0x0d51, 0x2f), (0x0d52, 0x2b), (0x0d53, 0x23),
            (0x0d54, 0x21), (0x0d55, 0x01), (0x0d56, 0x00), (0x0d57, 0x00),
            (0x0d58, 0xffffffea), (0x0d59, 0x00), (0x0d5a, 0x00), (0x0dff, 0xffffffea),
        ]
        data, ok = self.run_report(
            base_dma + wkp + acr_ok + fecs_kkyjzqeb + tail_kkyjzqeb,
            "gp104-fecs-check",
        )
        self.assertFalse(ok)
        self.assertEqual(data["FECS_READY"], "PASS")
        self.assertEqual(data["FECS_CONTEXT_BYTES"], "0xeb100")
        self.assertEqual(data["FECS_CHECK_RC"], -22)
        self.assertEqual(data["FECS_STAGE_ERR"], 17)
        self.assertEqual(data["ACR_UNLOAD"], "PASS")
        self.assertEqual(data["LISTES_RESTITUEES"], "7/7")
        self.assertEqual(data["NVDEC_QUARANTAINE"], "AUCUNE")
        self.assertEqual(data["ETAT_FINAL"], "PROGRAMMATION_RETABLIE")

        # Real Max-Q context size 0xeb100 passes when flags == 0x7ff and rc == 0.
        data, ok = self.run_report(
            base_dma + wkp + acr_ok + fecs_notes(ctx=0xeb100) + tail_ok,
            "gp104-fecs-check",
        )
        self.assertTrue(ok)
        self.assertEqual(data["FECS_CONTEXT_BYTES"], "0xeb100")
        self.assertEqual(data["GOLDEN_CONTEXT"], "NON_ATTEINT")
        self.assertEqual(data["VRAM_REUSE"], "REFUSEE")

        # Phase 5: gp104-golden-check (scrub + 24-note ACR/PMU 0x1d + 14-note FECS + 12-note Golden).
        def golden_notes(rc=0, err=0, step=7, status=0, mb0=0x01, gr_st=0,
                         ctx_phys=0x1fe7fe000, attrib=0x527400, nonzero=129, csum=0x12345678, flags=0x3f):
            return [
                (0x0e60, rc & 0xffffffff), (0x0e61, err), (0x0e62, step),
                (0x0e63, status), (0x0e64, mb0), (0x0e65, gr_st),
                (0x0e66, ctx_phys & 0xffffffff), (0x0e67, (ctx_phys >> 32) & 0xffffffff),
                (0x0e68, attrib), (0x0e69, nonzero), (0x0e6a, csum), (0x0e6b, flags),
            ]

        fecs_ok_maxq = fecs_notes(ctx=0xeb100)
        data, ok = self.run_report(
            base_dma + wkp + acr_ok + fecs_ok_maxq + golden_notes() + tail_ok,
            "gp104-golden-check",
        )
        self.assertTrue(ok)
        self.assertEqual(data["GOLDEN_CONTEXT"], "PASS")
        self.assertEqual(data["GOLDEN_STEP"], 7)
        self.assertEqual(data["GOLDEN_CTX_PHYS"], "0x1fe7fe000")
        self.assertEqual(data["GOLDEN_ATTRIB_BYTES"], "0x527400")
        self.assertEqual(data["GOLDEN_NONZERO_DWORDS"], 129)
        self.assertEqual(data["GOLDEN_CHECKSUM"], "12345678")
        self.assertEqual(data["GOLDEN_FLAGS"], "0000003f")
        self.assertEqual(data["FECS_CONTEXT_BYTES"], "0xeb100")
        self.assertEqual(data["LISTES_RESTITUEES"], "7/7")
        for neg, val in (
            ("VRAM_OWNERSHIP", "NON_ETABLIE"),
            ("VRAM_REUSE", "REFUSEE"),
            ("RUNLIST_OWNERSHIP", "NON_ETABLIE"),
            ("RM_RUNTIME_ACTIVATION", "NON_ATTEINT"),
            ("FIRMWARE_AUTH", "NON_ATTEINT"),
            ("NVDEC_FALCON_AUTH", "NON_DEMONTREE_PAR_HALT"),
        ):
            self.assertEqual(data[neg], val)

        # A single bounded measurement. The second FECS save may change
        # MAIN and the 32-bit low half of the clock may roll over.
        observed = [
            (0xe70, 127), (0xe74, 0x1fe916), (0xe75, 0x1fee40),
            (0xe77, 1), (0xe78, 0xf9e09192), (0xe80, 0xfffffffe), (0xe81, 1),
            (0xe79, 0x801fee35), (0xe82, 5), (0xe83, 2),
            (0xe7a, 127), (0xe7b, 0xbeef), (0xe84, 40), (0xe85, 2),
            (0xe7c, 0x1fee35), (0xe86, 51), (0xe87, 2), (0xe71, 127), (0xe72, 0),
        ]
        measured = (base_dma + wkp + observed + acr_ok + fecs_ok_maxq
                    + golden_notes(ctx_phys=0x1fe916000, attrib=0x40f800)
                    + tail_ok[:4] + [(0xe73, 0xeb100), (0xd7e, 1), (0xe76, 1)] + tail_ok[-2:])
        mode = "gp104-residency-check"
        data, ok = self.run_report(measured, mode)
        self.assertTrue(ok, data)
        self.assertEqual(data["VISIBILITE_FECS_PRAMIN"], "PASS")
        self.assertEqual(data["GR_LIAISON"], "VERIFIEE_PUIS_RETIREE")
        self.assertEqual(data["MAIN_OCTETS_VERIFIES"], 0xeb100)
        self.assertEqual(data["INTERVALLE_LIAISON_SAVE_NS"], 35)
        self.assertEqual(data["INTERVALLE_MESURE_GR_NS"], 53)
        for key in ["VRAM_OWNERSHIP", "RUNLIST_OWNERSHIP", "GR_RESIDENCE_DURABLE"]:
            self.assertEqual(data[key], "NON_ETABLIE")
        self.assertEqual(data["COHERENCE_CUDA"], "NON_MESUREE")
        self.check_boot_inventory(measured)
        self.assertFalse(self.run_report(measured, "gp104-golden-check")[1])
        for key, bad in [
                (0xe70, 63), (0xe74, 0x1fe917), (0xe75, 0x1fee41), (0xe77, 2),
                (0xe78, 0), (0xe79, 0x801fee34), (0xe79, 0x901fee35), (0xe79, 0x1fee35),
                (0xe7a, 63), (0xe7a, 0xffffffff), (0xe84, 4), (0xe7c, 0x801fee35),
                (0xe71, 126), (0xe72, 1), (0xe73, 0xec000), (0xe76, 0), (0xd59, 1),
                (0xe68, 0x408000), (0xe66, 0xfe915000), (0xe5d, 1)]:
            data, ok = self.run_report([(k, bad if k == key else v) for k, v in measured], mode)
            self.assertFalse(ok, hex(key))
            self.assertNotEqual(data.get("VISIBILITE_FECS_PRAMIN"), "PASS")
        for i, (k, _) in enumerate(measured):
            if 0xe70 <= k < 0xf00:
                for replacement in ([], measured[i:i+1] * 2, measured[i+1:i+2]):
                    self.assertFalse(self.run_report(measured[:i] + replacement + measured[i+1:], mode)[1])

        # Negative golden cases must all fail closed.
        for bad_g in (
            golden_notes(rc=-5, err=6, nonzero=5, flags=0x2f),  # sparse readback < 64
            golden_notes(rc=-5, err=5, step=5, status=0x65, flags=0x27),  # step < 7
            golden_notes(flags=0x7f),  # unload_failed bit 6 set
            golden_notes(flags=0x1f),  # missing scrubbed bit 5
            golden_notes()[:-1],  # truncated
        ):
            with self.subTest(bad_g=bad_g[-2:]):
                data, ok = self.run_report(
                    base_dma + wkp + acr_ok + fecs_ok_maxq + bad_g + tail_ok,
                    "gp104-golden-check",
                )
                self.assertFalse(ok)
                self.assertEqual(data["GOLDEN_CONTEXT"], "FAIL")
                self.assertEqual(data["VRAM_REUSE"], "REFUSEE")

        # Failed ACR/PMU unload invalidates gp104-golden-check and quarantines.
        data, ok = self.run_report(
            base_dma + wkp + acr_pmu_notes(umb0=0xfe) + fecs_ok_maxq + golden_notes() + tail_q,
            "gp104-golden-check",
        )
        self.assertFalse(ok)
        self.assertEqual(data["GOLDEN_CONTEXT"], "FAIL")
        self.assertEqual(data["NVDEC_QUARANTAINE"], "ACTIVE")
        self.assertNotIn("LISTES_RESTITUEES", data)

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

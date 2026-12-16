"""Fake PCI and fake privilege boundary only. No driver, sudo or sysfs."""
from contextlib import redirect_stdout, ExitStack
from io import StringIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import pad_lab as lab


class Guards(unittest.TestCase):
    def test_reader_profile_must_match_both_evo_frames(self):
        surface = [(base+tag, word) for base in (0x700, 0x800)
                   for tag, word in ((0, 0x134000a1), (4, 0x30700f0f), (5, 0x02080000))]
        profile = ["000000=134000a1", "610018=02080000", "612004=30700f0f"]
        lab.verify_profile(surface, profile)
        for wrong in [profile[:-1], profile[::-1], profile+profile[:1],
                      [profile[0], "61000c=02080000", profile[2]]]:
            with self.assertRaises(ValueError):
                lab.verify_profile(surface, wrong)
        for i, (tag, value) in enumerate(surface):
            with self.assertRaises(ValueError):
                lab.verify_profile(surface[:i]+[(tag, value ^ 1)]+surface[i+1:], profile)

    def test_retired_command_never_launches(self):
        with patch.object(sys, "argv", ["pad_lab.py", "essai"]), self.assertRaises(SystemExit):
            lab.main()
        self.run.assert_not_called()
        self.guard.assert_not_called()

    def test_bar(self):
        bar = "0xc2000000 0xc2ffffff 0x40200"
        data = bytearray(64)
        data[:6] = bytes.fromhex("de10e01b0700")
        data[16:20] = bytes.fromhex("000000c2")
        data[44:48] = bytes.fromhex("4310f01b")
        self.assertEqual(lab.check_bar(bar, data), (0xc2000000, 7))
        for at in (0, 2, 4, 16, 19, 44, 46):
            other = data.copy()
            other[at] ^= 2
            with self.assertRaises(ValueError):
                lab.check_bar(bar, other)
        for invalid in ("", bar.replace("0200", "0100"), bar.replace("ffffff", "ffefff")):
            with self.assertRaises(ValueError):
                lab.check_bar(invalid, data)

    def test_broker_order(self):
        fake = Mock(environ={"SUDO_UID": "501", "SUDO_GID": "502"},
                    O_RDONLY=0, O_NOFOLLOW=131072)
        fake.getuid.return_value = 0
        fake.open.return_value = 4
        fake.getresuid.return_value = (501,)*3
        fake.getresgid.return_value = (502,)*3
        fake.getgroups.return_value = []
        with patch.dict(sys.modules, {"os": fake}), patch.object(sys, "argv", ["-c", "/fake"]):
            exec(lab.BROKER, {})
        self.assertEqual(fake.method_calls, [
            call.getuid(), call.open("/sys/bus/pci/devices/0000:01:00.0/resource0", 131072),
            call.setgroups([]), call.setresgid(502, 502, 502), call.setresuid(501, 501, 501),
            call.getresuid(), call.getresgid(), call.getgroups(), call.dup2(4, 3), call.close(4),
            call.set_inheritable(3, True),
            call.execve("/fake", ["/fake", "--lab-fd3"], {"PATH": "/usr/bin", "LC_ALL": "C"})])
        fake.reset_mock()
        fake.getresuid.return_value = (501, 501, 0)
        with patch.dict(sys.modules, {"os": fake}), self.assertRaises(SystemExit):
            exec(lab.BROKER, {})
        fake.execve.assert_not_called()

    def setUp(self):
        ctx = self.enterContext(ExitStack())
        root = Path(ctx.enter_context(tempfile.TemporaryDirectory()))
        (root / "boot").write_text("démarrage1")
        self.reports = root / "liens"
        self.run = ctx.enter_context(patch.object(subprocess, "run"))
        ctx.enter_context(patch.multiple(lab, STATE=root, BOOT=root / "boot", REPORTS=self.reports))
        ctx.enter_context(patch.object(lab, "offline", return_value="archive"))
        self.guard = ctx.enter_context(patch.object(lab.dcb_lab, "guard"))
        self.pci = ctx.enter_context(patch.object(lab, "guard", return_value=(0xc2000000, 7)))
        self.answer = ctx.enter_context(patch("builtins.input", return_value="OUI LIENS"))
        ctx.enter_context(redirect_stdout(StringIO()))

    def test_no_session_no_sudo(self):
        self.guard.side_effect = ValueError("session")
        with self.assertRaises(ValueError):
            lab.attempt()
        self.run.assert_not_called()
        self.pci.assert_not_called()

    def test_cancel_before_config(self):
        self.answer.return_value = ""
        lab.attempt()
        self.run.assert_not_called()
        self.pci.assert_not_called()
        self.assertFalse(self.reports.exists())

    def test_no_retry_or_fallback(self):
        self.run.side_effect = [None, subprocess.CompletedProcess([], 1, b"refus")]
        with self.assertRaises(SystemExit):
            lab.attempt()
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("LIENS_EXIT=1", result.read_text())
        with self.assertRaisesRegex(ValueError, "déjà enregistré"):
            lab.attempt()
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.run.call_args.args[0],
                         [*lab.dcb_lab.SUDO, "/usr/bin/python3", "-ISB", "-c", lab.BROKER, str(lab.READER)])

    def test_timeout_keeps_first_read(self):
        self.run.side_effect = [None, subprocess.TimeoutExpired([], 8, b"LIENS_BRUTS_1=[]")]
        with self.assertRaises(SystemExit):
            lab.attempt()
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("LIENS_BRUTS_1=[]\nLIENS_EXIT=1", result.read_text())
        self.assertEqual(self.run.call_count, 2)

    def test_missing_or_duplicate_frame(self):
        fields = b"LIENS_BRUTS_1=x\nVGA_1=x\nSOR_660_1=x\nLIENS_BRUTS_2=x\nVGA_2=x\nSOR_660_2=x\nROUTAGE=VARIABLE"
        for text in (fields.split(b"\n", 1)[1], fields+b"\nROUTAGE=x"):
            self.run.return_value = subprocess.CompletedProcess([], 0, text)
            with self.assertRaises(ValueError):
                lab.capture(lambda msg: None)
        self.run.return_value = subprocess.CompletedProcess([], 0, fields)
        lab.attempt()
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("ROUTAGE=VARIABLE\nLIENS_EXIT=0", result.read_text())
        self.assertEqual(self.pci.call_count, 2)


if __name__ == "__main__":
    unittest.main()

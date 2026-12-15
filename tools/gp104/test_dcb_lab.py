"""No sudo, real ROM, console or PCI dependency, even on a Laboratory boot."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import dcb_lab as lab

REGIONS = "00001000-0009fbff : System RAM\n000c0000-000c8dff : Video ROM\n000c9000-000c95ff : Adapter ROM\n"
RESOURCE = "0x0 0x0 0x0\n"*6 + "0x00000000000c0000 0x00000000000dffff 0x0000000000000212\n"


def shadow():
    data = bytearray(512)
    data[:3] = b"\x55\xaa\x01"
    data[0x18] = 0x40
    data[0x40:0x48] = b"PCIR\xde\x10\xe0\x1b"
    data[0x4f] = 3
    return bytes(data)


class Capture(unittest.TestCase):
    def test_shadow(self):
        lab.verify_resource(RESOURCE)
        self.assertEqual(lab.video_size(REGIONS), 36352)
        self.assertEqual(lab.video_size("000c0000-000dffff : Video ROM"), 131072)

    def test_resource_must_be_the_exact_shadow(self):
        for text in ("", RESOURCE.replace("0212", "0210"), RESOURCE.replace("dffff", "effff"),
                     RESOURCE.replace("c0000", "b0000")):
            with self.assertRaises(ValueError):
                lab.verify_resource(text)

    def test_conflicting_ranges(self):
        for text in ("", REGIONS*2, REGIONS.replace("Video ROM", "Reserved"),
                     REGIONS.replace("c8dff", "e01ff"), REGIONS.replace("c8dff", "c8dfe"),
                     REGIONS.replace("c0000", "b0000"), REGIONS+"000c0400-000c0600 : System RAM",
                     REGIONS+"000c0000-000c0040 : Reserved", "00000000-00000000 : Video ROM"):
            with self.assertRaises(ValueError):
                lab.video_size(text)

    @patch.object(subprocess, "check_output")
    def test_bounded_read(self, command):
        command.return_value = bytes(36352)
        lab.capture(36352)
        command.assert_called_once_with([*lab.SUDO, "/usr/bin/dd", "if=/dev/mem", "bs=512",
                                         "skip=1536", "count=71", "status=none"], timeout=8)
        for size in (0, -512, 513, 0x20200):
            with self.assertRaises(ValueError):
                lab.capture(size)
        self.assertEqual(command.call_count, 1)
        with self.assertRaises(ValueError):
            lab.capture(512)

    @patch.object(subprocess, "check_output", side_effect=subprocess.CalledProcessError(1, ["fake"]))
    def test_denial_stops_without_an_alternate_read(self, read):
        with self.assertRaisesRegex(ValueError, "protections"):
            lab.capture(512)
        self.assertEqual(read.call_count, 1)

    def test_only_the_declared_video_image_can_be_kept(self):
        self.assertEqual(lab.nvidia_image(shadow()+bytes(512)), shadow())
        for at in (0, 2, 0x19, 0x40, 0x44, 0x4f, 0x54):
            data = bytearray(shadow())
            data[at] ^= 0xff
            self.assertIsNone(lab.nvidia_image(data))

    @patch.object(lab, "guard", side_effect=ValueError("session"))
    @patch.object(subprocess, "run")
    def test_refused_session_no_authentication(self, run, guard):
        with self.assertRaises(ValueError):
            lab.attempt()
        run.assert_not_called()

    @patch.object(lab, "guard")
    @patch.object(subprocess, "run")
    @patch("builtins.input", return_value="")
    def test_cancellation(self, answer, run, guard):
        with tempfile.TemporaryDirectory() as td, patch.object(lab, "STATE", Path(td)), redirect_stdout(StringIO()):
            lab.attempt()
            self.assertEqual([p.name for p in Path(td).iterdir()], ["prepare.lock"])
        run.assert_not_called()

    @patch.object(lab, "guard")
    @patch.object(lab, "get_map", side_effect=[REGIONS, REGIONS.replace("c8dff", "c8bff")])
    @patch.object(lab, "capture", return_value=shadow())
    @patch.object(lab, "decode")
    def test_unstable_map(self, decode, capture, get_map, guard):
        with tempfile.TemporaryDirectory() as td, self.assertRaisesRegex(ValueError, "modifiée"):
            lab.collect(Path(td), lambda line: None)
        decode.assert_not_called()

    @patch.object(lab, "guard")
    @patch.object(lab, "get_map", return_value=REGIONS)
    @patch.object(lab, "capture", return_value=bytes(36352))
    @patch.object(lab, "decode", return_value=subprocess.CompletedProcess([], 1, b"DCB_LECTURE=REFUSEE"))
    def test_foreign_bytes_not_saved(self, decode, capture, get_map, guard):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                lab.collect(Path(td), lambda line: None)
            self.assertEqual(list(Path(td).iterdir()), [])


if __name__ == "__main__":
    unittest.main()

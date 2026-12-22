"""Host image pinning. Never write firmware to a system directory."""
import os
from pathlib import Path
import re
import tempfile
import unittest

import nvdec_image as nv


class Production(unittest.TestCase):
    def test_driver_pin(self):
        src = (Path(__file__).resolve().parents[2] / "kernel-open/nvidia/pci_driver.c").read_text()
        body = src.split("production[SHA256_DIGEST_SIZE] = {", 1)[1].split("}", 1)[0]
        self.assertEqual("".join(re.findall(r"0x([0-9a-f]{2})", body)), nv.PRODUCTION)
        self.assertIn(f"fw->size != {nv.SIZE}", src)
        body = src.split("records[SHA256_DIGEST_SIZE] = {", 1)[1].split("}", 1)[0]
        self.assertEqual("".join(re.findall(r"0x([0-9a-f]{2})", body)), nv.LS_SHA)
        self.assertIn(f"ls->size != {nv.LS_SIZE}", src)
        for part in ("hs", "ls"):
            self.assertIn(f"request_firmware_direct(&fw.{part},", src)
        body = src.split("expected[SHA256_DIGEST_SIZE] = {", 1)[1].split("}", 1)[0]
        self.assertEqual("".join(re.findall(r"0x([0-9a-f]{2})", body)), nv.SCRUBBER_SHA)
        self.assertIn(f"scrubber->size != {nv.SCRUBBER_SIZE}", src)
        self.assertIn("request_firmware_direct(&fw.scrubber,", src)

    def test_host_scrubber_verification_and_tamper_rejection(self):
        scrubber = Path("/usr/lib/firmware/nvidia/gp104/nvdec/scrubber.bin.zst")
        if not scrubber.is_file():
            self.skipTest("host scrubber.bin.zst absent")
        data = nv.read_scrubber(scrubber)
        self.assertEqual(len(data), nv.SCRUBBER_SIZE)
        nv.verify(data, scrubber=True)
        with self.assertRaises(ValueError):
            nv.verify(data[:0] + bytes([data[0] ^ 1]) + data[1:], scrubber=True)
        with self.assertRaises(ValueError):
            nv.verify(data[:-1], scrubber=True)

    @unittest.skipUnless(os.environ.get("NV_RS_580_BINARY"), "requires local 580.178.04")
    def test_exact_lsfm_records_and_independent_pins(self):
        data = nv.prepare(Path(os.environ["NV_RS_580_BINARY"]).read_bytes(), lsfm=True)
        self.assertEqual(len(data), 960)
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work) / "records"
            nv.write_new(dest, data, lsfm=True)
            self.assertEqual(dest.stat().st_mode & 0o077, 0)
            nv.verify(dest.read_bytes(), lsfm=True)
            with self.assertRaises(FileExistsError):
                nv.write_new(dest, data, lsfm=True)
        with self.assertRaises(ValueError):
            nv.verify(data)
        for wrong in [data[192:] + data[:192], data[:-1], data + b"x", bytes(nv.SIZE)]:
            with self.assertRaises(ValueError):
                nv.verify(wrong, lsfm=True)
        for i in range(len(data)):
            with self.assertRaises(ValueError):
                nv.verify(data[:i] + bytes([data[i] ^ 1]) + data[i+1:], lsfm=True)

    def test_wrong_source_and_unverified_output(self):
        with self.assertRaises(ValueError):
            nv.prepare(bytes(32))
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work) / "image"
            for length in (0, nv.SIZE - 1, nv.SIZE, nv.SIZE + 1):
                with self.assertRaises(ValueError):
                    nv.write_new(dest, bytes(length))
                self.assertFalse(dest.exists())

    @unittest.skipUnless(os.environ.get("NV_RS_580_BINARY"), "requires local 580.178.04")
    def test_exact_image_and_corruption(self):
        data = nv.prepare(Path(os.environ["NV_RS_580_BINARY"]).read_bytes())
        self.assertEqual(len(data), nv.SIZE)
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work) / "image"
            nv.write_new(dest, data)
            self.assertEqual(dest.stat().st_mode & 0o077, 0)
            nv.verify(dest.read_bytes())
            with self.assertRaises(FileExistsError):
                nv.write_new(dest, data)
        for i in range(len(data)):
            with self.assertRaises(ValueError):
                nv.verify(data[:i] + bytes([data[i] ^ 1]) + data[i+1:])

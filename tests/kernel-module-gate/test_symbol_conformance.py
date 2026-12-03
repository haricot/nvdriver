#!/usr/bin/env python3
"""Offline unit tests for UVM & modeset symbol conformance checks (#180)."""
from __future__ import annotations

import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import check_modeset_symbol_conformance as ms_check  # noqa: E402
import check_uvm_symbol_conformance as uvm_check  # noqa: E402


class TestSymbolConformance(unittest.TestCase):
    def _uvm_base_inputs(self, modversions: bool = True) -> dict:
        uvm_syms = [f"nvUvmInterfaceSym{i:02d}" for i in range(76)]
        rust_syms = [f"nv_rs_uvm_iface_sym{i:02d}" for i in range(76)]
        crc = "0x12345678" if modversions else "0x00000000"
        return {
            "stock_uvm_ko": "/fake/nvidia-uvm.ko",
            "stock_nv_ko": "/fake/nvidia.ko",
            "stock_uvm_und": set(uvm_syms),
            "stock_nv_def": set(uvm_syms),
            "stock_uvm_crcs": {s: crc for s in uvm_syms} if modversions else None,
            "bridge_symvers": {s: crc for s in uvm_syms},
            "bridge_def": set(uvm_syms),
            "bridge_und": set(rust_syms),
            "bridge_modvers": {s: crc for s in rust_syms} if modversions else None,
            "nv_rs_symvers": {s: crc for s in rust_syms},
            "rust_def": set(rust_syms),
        }

    def _modeset_base_inputs(self, modversions: bool = True) -> dict:
        rust_syms = [f"nv_rs_modeset_op{i}" for i in range(8)]
        crc = "0xfb08ecf0" if modversions else "0x00000000"
        return {
            "stock_modeset_ko": "/fake/nvidia-modeset.ko",
            "stock_drm_ko": "/fake/nvidia-drm.ko",
            "stock_nv_ko": "/fake/nvidia.ko",
            "stock_nv_def": {"nvidia_get_rm_ops"},
            "stock_ms_def": {"nvKmsKapiGetFunctionsTable"},
            "stock_ms_und": {"nvidia_get_rm_ops"},
            "stock_drm_und": {"nvKmsKapiGetFunctionsTable"},
            "stock_ms_crcs": {"nvidia_get_rm_ops": crc} if modversions else None,
            "stock_drm_crcs": {"nvKmsKapiGetFunctionsTable": "0xabcdef01"} if modversions else None,
            "combined_symvers": {"nvidia_get_rm_ops": crc},
            "combined_def": {"nvidia_get_rm_ops"},
            "bridge_und": set(rust_syms),
            "bridge_modvers": {s: crc for s in rust_syms} if modversions else None,
            "nv_rs_symvers": {s: crc for s in rust_syms},
            "rust_def": set(rust_syms),
        }

    def test_uvm_passes_with_modversions(self) -> None:
        report = uvm_check.evaluate_conformance(**self._uvm_base_inputs(modversions=True))
        self.assertTrue(report["passed"])
        self.assertTrue(report["modversions_enabled"])
        self.assertEqual(report["exact_crc_match_count"], 76)

    def test_uvm_passes_without_modversions(self) -> None:
        report = uvm_check.evaluate_conformance(**self._uvm_base_inputs(modversions=False))
        self.assertTrue(report["passed"])
        self.assertFalse(report["modversions_enabled"])
        self.assertEqual(report["exact_crc_match_count"], 0)
        self.assertEqual(report["bridge_exported_count"], 76)

    def test_uvm_fails_without_modversions_when_export_missing(self) -> None:
        inputs = self._uvm_base_inputs(modversions=False)
        inputs["bridge_def"].remove("nvUvmInterfaceSym00")
        report = uvm_check.evaluate_conformance(**inputs)
        self.assertFalse(report["passed"])
        self.assertFalse(report["checks"]["all_stock_uvm_symbols_exported_by_bridge"])

    def test_uvm_fails_on_modversions_enabled_mismatch(self) -> None:
        inputs = self._uvm_base_inputs(modversions=True)
        inputs["bridge_modvers"] = None
        report = uvm_check.evaluate_conformance(**inputs)
        self.assertFalse(report["passed"])
        self.assertFalse(report["checks"]["all_stock_uvm_modversions_crcs_match"])
        self.assertFalse(report["checks"]["bridge_to_nvidia_rs_modversions_crcs_match"])

    def test_uvm_fails_without_modversions_on_direct_collision(self) -> None:
        inputs = self._uvm_base_inputs(modversions=False)
        inputs["nv_rs_symvers"]["nvUvmInterfaceSym00"] = "0x00000000"
        report = uvm_check.evaluate_conformance(**inputs)
        self.assertFalse(report["passed"])
        self.assertFalse(report["checks"]["no_direct_nvUvmInterface_collision_in_nvidia_rs"])

    def test_modeset_passes_with_modversions(self) -> None:
        report = ms_check.evaluate_conformance(**self._modeset_base_inputs(modversions=True))
        self.assertTrue(report["passed"])
        self.assertTrue(report["modversions_enabled"])
        self.assertEqual(report["exact_crc_match_count"], 1)

    def test_modeset_passes_without_modversions(self) -> None:
        report = ms_check.evaluate_conformance(**self._modeset_base_inputs(modversions=False))
        self.assertTrue(report["passed"])
        self.assertFalse(report["modversions_enabled"])
        self.assertEqual(report["exact_crc_match_count"], 0)
        self.assertEqual(report["bridge_exported_count"], 1)

    def test_modeset_fails_on_modversions_enabled_mismatch(self) -> None:
        inputs = self._modeset_base_inputs(modversions=True)
        inputs["stock_ms_crcs"] = None
        report = ms_check.evaluate_conformance(**inputs)
        self.assertFalse(report["passed"])
        self.assertFalse(report["checks"]["all_stock_modeset_drm_modversions_crcs_match"])
        self.assertEqual(report["missing_modversions_inputs"], ["stock_modeset"])
        self.assertEqual(report["crc_mismatches"], [])

    def test_modeset_reports_missing_stock_drm_modversions_separately_from_crc_mismatches(self) -> None:
        inputs = self._modeset_base_inputs(modversions=True)
        inputs["stock_drm_crcs"] = None
        report = ms_check.evaluate_conformance(**inputs)
        self.assertFalse(report["passed"])
        self.assertFalse(report["checks"]["all_stock_modeset_drm_modversions_crcs_match"])
        self.assertEqual(report["missing_modversions_inputs"], ["stock_drm"])
        # stock modeset and bridge CRCs for nvidia_get_rm_ops are equal, so crc_mismatches stays empty.
        self.assertEqual(report["crc_mismatches"], [])

    def test_parse_modversions_returns_none_when_versions_section_absent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nvrs-modver-test-") as tmpdir:
            src = Path(tmpdir) / "empty.s"
            obj = Path(tmpdir) / "empty.ko"
            src.write_text(".text\n.globl dummy\ndummy:\n  ret\n")
            subprocess.check_call(["as", "-o", str(obj), str(src)])
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                self.assertIsNone(uvm_check.parse_modversions(obj))
                self.assertIsNone(ms_check.parse_modversions(obj))
            self.assertEqual(err_buf.getvalue(), "")

    def test_parse_modversions_raises_and_prints_stderr_when_versions_section_present(self) -> None:
        fake_fail = subprocess.CompletedProcess(
            args=["modprobe", "--dump-modversions", "/fake.ko"],
            returncode=1,
            stdout="",
            stderr="modprobe: ERROR: malformed __versions section\n",
        )
        for mod in (uvm_check, ms_check):
            err_buf = io.StringIO()
            with mock.patch.object(mod.subprocess, "run", return_value=fake_fail):
                with mock.patch.object(mod, "has_modversions_section", return_value=True):
                    with redirect_stderr(err_buf):
                        with self.assertRaises(subprocess.CalledProcessError):
                            mod.parse_modversions(Path("/fake.ko"))
            self.assertIn("malformed __versions section", err_buf.getvalue())

    def test_parse_modversions_detects_extended_modversions_sections_in_real_elf(self) -> None:
        cases = (
            (
                "pair",
                '.section __version_ext_crcs,"a"\n.long 0x12345678\n'
                '.section __version_ext_names,"a"\n.asciz "nvUvmInterfaceSessionCreate"\n',
            ),
            (
                "crcs_only",
                '.section __version_ext_crcs,"a"\n.long 0x12345678\n',
            ),
            (
                "names_only",
                '.section __version_ext_names,"a"\n.asciz "nvUvmInterfaceSessionCreate"\n',
            ),
        )
        with tempfile.TemporaryDirectory(prefix="nvrs-ext-modver-test-") as tmpdir:
            for label, asm in cases:
                src = Path(tmpdir) / f"{label}.s"
                obj = Path(tmpdir) / f"{label}.ko"
                src.write_text(f".text\n.globl dummy\ndummy:\n  ret\n{asm}")
                subprocess.check_call(["as", "-o", str(obj), str(src)])
                for mod in (uvm_check, ms_check):
                    self.assertTrue(
                        mod.has_modversions_section(obj),
                        f"{mod.__name__} failed to detect extended modversions for {label}",
                    )
                    with self.assertRaises(subprocess.CalledProcessError):
                        mod.parse_modversions(obj)


if __name__ == "__main__":
    unittest.main()

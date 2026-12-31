"""No sudo, module insertion, PCI, LED or control-node access."""
import copy
import hashlib
import itertools
import json
import os
from pathlib import Path
import pty
import subprocess
import tempfile
import unittest

import gates

RM_ACTIVE = ("gp104-rm-runtime", "gp104-rm-reserve", "gp104-rm-extension", "gp104-rm-gr", "gp104-rm-pfifo", "gp104-rm-execute")
RM_FLAGS = ("gp104_rm_reserve_compute", "gp104_rm_test_extension", "gp104_rm_hold_gr",
            "gp104_rm_pfifo", "gp104_rm_execute", "gp104_rm_shared_ce", "gp104_rm_userd_l2",
            "gp104_rm_resident_end", "gp104_rm_ce_copy", "gp104_rm_sm61_compute", "gp104_rm_sm61_dma",
            "gp104_rm_context_prefix")
PBDMA_CONSENT = "COMPARER PBDMA ET RAMFC"


class Session(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        evidence = self.root / "evidence"
        evidence.mkdir()
        (self.root / "nvidia_rs.ko").write_bytes(b"fixture")
        self.sha = hashlib.sha256(b"fixture").hexdigest()
        self.gate = evidence / "kernel-module-codegen-validation.json"
        self.audit = dict(passed=True, ibt_gate_enforced=True, module_checks_run=True, module_sha256=self.sha)
        self.gate.write_text(json.dumps(self.audit))
        self.validation = evidence / "validation.log"
        self.lines = [f"PASS {name}" for name in gates.OFFLINE] + [
            "SKIP live (--offline / NV_RS_SKIP_LIVE=1)", f"{self.sha}  kernel-open/nvidia_rs.ko"]
        self.validation.write_text("\n".join(self.lines))
        bindings = {gates.BDF: {"driver": None, "device": "0x1be0"}}
        self.report = dict(passed=True, pci_target="", pci_before=bindings, pci_after=bindings,
                           module_unloaded=True, module_sha256=self.sha, runs=[{"exit_code": 0}] * 6)

    def test_exact_module(self):
        self.assertEqual(len(gates.OFFLINE), 35)
        gates.offline(self.root, self.sha)
        gates.live(self.report, self.sha)
        (self.root / "nvidia_rs.ko").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            gates.offline(self.root, self.sha)

    def test_prepare_target_is_offline_only_and_never_licenses_a_live_boot(self):
        lab = self.root / "tools/gp104/laboratory.sh"
        lab.parent.mkdir(parents=True)
        lab.write_bytes(Path(__file__).with_name("laboratory.sh").read_bytes())
        for release, flags, text in [
                ("other-release", [], "requires prepare --offline"),
                ("../other", ["--offline"], "requires prepare --offline"),
                ("gp104-nonexistent-kernel", ["--offline"], "Missing target kernel image")]:
            run = subprocess.run(["bash", lab, "prepare", *flags], cwd=self.root, text=True,
                                 env=dict(os.environ, KERNEL_UNAME=release), capture_output=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn(text, run.stderr)
        (self.root / "receipt").write_text(f"{'a' * 40} other-release {self.sha}\n")
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.shell("state=.; KERNEL_UNAME=other-release; fail() { echo \"$*\" >&2; exit 1; }; read_receipt")
        self.assertIn("Stale receipt", error.exception.stderr)

    def test_incomplete_or_inconsistent_validation(self):
        for changed in [self.lines[1:], self.lines + ["FAIL fmt"], self.lines[:-1],
                        self.lines[:-2] + ["PASS live", self.lines[-1]],
                        ["PASS test"] + self.lines[1:]]:
            self.validation.write_text("\n".join(changed))
            with self.assertRaises(ValueError):
                gates.offline(self.root, self.sha)

    def test_audit_and_ibt_required(self):
        for key in self.audit:
            self.gate.write_text(json.dumps({**self.audit, key: False}))
            with self.assertRaises(ValueError):
                gates.offline(self.root, self.sha)

    def test_live_refuses_failed_stale_bound_or_incomplete_control(self):
        for key, value in [("passed", False), ("module_unloaded", False), ("pci_target", "*"),
                           ("module_sha256", "0" * 64), ("pci_after", {}), ("runs", []),
                           ("runs", [{"exit_code": 1}] * 6)]:
            with self.assertRaises(ValueError):
                gates.live({**self.report, key: value}, self.sha)
        for key, value in [("device", "0x1bb3"), ("driver", "nvidia")]:
            report = copy.deepcopy(self.report)
            report["pci_before"][gates.BDF][key] = value
            with self.assertRaises(ValueError):
                gates.live(report, self.sha)

    def shell(self, command):
        session = Path(__file__).with_name("session.sh").resolve()
        return subprocess.run(
            ["/usr/bin/bash", "-euc", 'source "$1"; ' + command, "test", str(session)],
            text=True, capture_output=True, check=True, cwd=self.root)

    def test_module_parameters_require_full_pci_target_and_exact_flags(self):
        parameters = dict(pci_target=gates.BDF, bringup="0", runtime_engines="Y",
                          gp104_display_handoff="Y", gp104_protection_diagnostic="Y",
                          gp104_cold_topology="N", enable_resizable_bar="N", live_pci_irq="N",
                          gp104_rm_test_extension="N", gp104_rm_hold_gr="N", gp104_rm_pfifo="N",
                          gp104_rm_execute="N", gp104_rm_shared_ce="N", gp104_rm_userd_l2="N",
                          gp104_rm_resident_end="N", gp104_rm_ce_copy="N", gp104_rm_sm61_compute="N",
                          gp104_rm_sm61_dma="N", gp104_rm_context_prefix="N")
        for name, value in parameters.items():
            (self.root / name).write_text(value + "\n")
        command = f'bdf={gates.BDF}; fail() {{ exit 1; }}; verify_module_parameters .'
        self.shell(command)
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(command + " pmu-observe")
        flag = self.root / "gp104_pmu_observe"
        flag.write_text("Y\n")
        self.shell(command + " pmu-observe")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(command)
        flag.write_text("N\n")
        self.shell(command)
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(command + " pmu-observe")
        for name, value in parameters.items():
            with self.subTest(parameter=name):
                parameter = self.root / name
                parameter.write_text("0001:01:00.0\n" if name == "pci_target" else "unexpected\n")
                with self.assertRaises(subprocess.CalledProcessError):
                    self.shell(command)
                parameter.unlink()
                with self.assertRaises(subprocess.CalledProcessError):
                    self.shell(command)
                parameter.write_text(value + "\n")

    def test_rm_attach_excludes_display_and_compute(self):
        import rm_attach
        params = rm_attach.PARAMETERS
        for name, value in params.items():
            (self.root / name).write_text(value + "\n")
        command = f'bdf={gates.BDF}; fail() {{ exit 1; }}; verify_module_parameters . '
        self.shell(command + "gp104-rm-attach")
        for name in ("gp104_display_handoff", "gp104_dma_observe", "runtime_engines",
                     "gp104_residency_check", "live_pci_irq", "gp104_rm_attach_check",
                     *RM_FLAGS):
            with self.subTest(parameter=name):
                (self.root / name).write_text("Y" if params[name] == "N" else "N")
                with self.assertRaises(subprocess.CalledProcessError):
                    self.shell(command + "gp104-rm-attach")
                (self.root / name).write_text(params[name])
        for name in ("gp104_display_handoff", "gp104_dma_observe"):
            (self.root / name).write_text("Y")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(command + "dma-observe")

    def test_rm_runtime_load_and_validation_agree_with_client(self):
        import rm_attach
        args = """fail() { exit 17; }; rm_probe_arguments
            echo "$runtime $handoff $protection $resource_mode $rm_limit ${rm_options[*]}"
            printf '%s\\n' "${probe_args[@]}"
        """
        for mode, first in [("gp104-rm-attach", "0 0 0 --rm-attach 15s"),
                            ("gp104-rm-runtime", "1 1 0 --rm-runtime 30s --runtime"),
                            ("gp104-rm-reserve", "1 1 0 --rm-runtime 30s --runtime --reserve-compute"),
                            ("gp104-rm-extension", "1 1 0 --rm-runtime 30s --runtime --reserve-compute --test-extension"),
                            ("gp104-rm-gr", "1 1 0 --rm-runtime 30s --runtime --reserve-compute --hold-gr"),
                            ("gp104-rm-pfifo", "1 1 0 --rm-runtime 30s --runtime --reserve-compute --hold-gr --pfifo"),
                            ("gp104-rm-execute", "1 1 0 --rm-runtime 30s --runtime --reserve-compute --hold-gr --pfifo --execute")]:
            output = self.shell(f"mode={mode}; " + args).stdout.splitlines()
            self.assertEqual(output[0].strip(), first)
            settings = dict(x.split("=", 1) for x in output[1:])
            self.assertEqual(len(output) - 1, len(settings))
            reserved = mode in ("gp104-rm-reserve", "gp104-rm-extension", "gp104-rm-gr", "gp104-rm-pfifo", "gp104-rm-execute")
            self.assertEqual(settings.pop("gp104_rm_reserve_compute"), "1" if reserved else "0")
            self.assertEqual(settings.pop("gp104_rm_test_extension"), "1" if mode == "gp104-rm-extension" else "0")
            gr = mode in ("gp104-rm-gr", "gp104-rm-pfifo", "gp104-rm-execute")
            self.assertEqual(settings.pop("gp104_rm_hold_gr"), "1" if gr else "0")
            pfifo = mode in ("gp104-rm-pfifo", "gp104-rm-execute")
            self.assertEqual(settings.pop("gp104_rm_pfifo"), "1" if pfifo else "0")
            for key in ("gp104_rm_execute", "gp104_rm_shared_ce", "gp104_rm_userd_l2"):
                self.assertEqual(settings.pop(key), "1" if mode == "gp104-rm-execute" else "0")
            self.assertEqual(settings.pop("gp104_rm_resident_end"), "0")
            self.assertEqual(settings.pop("gp104_rm_ce_copy"), "0")
            self.assertEqual(settings.pop("gp104_rm_sm61_compute"), "0")
            self.assertEqual(settings.pop("gp104_rm_sm61_dma"), "0")
            self.assertEqual(settings.pop("gp104_rm_context_prefix"), "0")
            self.assertEqual(settings.pop("hardware_inventory"), "0")
            self.assertEqual(settings.pop("driver_version"), rm_attach.VERSION)
            self.assertEqual(settings.pop("strict_version_check"), "1")
            self.assertEqual(settings.pop("gsp_abi"), "580")
            self.assertEqual(settings.pop("compat_chardev_major"), "0")
            self.assertEqual(settings.pop("NVreg_DeviceFileMode"), "0600")
            if mode == "gp104-rm-attach":
                self.assertEqual(settings, {"gp104_rm_attach_check": "1"})
            else:
                self.assertEqual(settings, dict(gp104_rm_initial="1", gp104_rm_runtime="1",
                                                gp104_nvdec_scrub="1"))
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell("mode=other; " + args)
        command = f'bdf={gates.BDF}; fail() {{ exit 1; }}; verify_module_parameters . '
        for mode, params in (("gp104-rm-runtime", rm_attach.RUNTIME_PARAMETERS),
                             ("gp104-rm-reserve", rm_attach.RESERVE_PARAMETERS),
                             ("gp104-rm-extension", rm_attach.EXTENSION_PARAMETERS),
                             ("gp104-rm-gr", rm_attach.selected_profile(True, True, hold_gr=True)[1]),
                             ("gp104-rm-pfifo", rm_attach.PFIFO_PARAMETERS),
                             ("gp104-rm-execute", rm_attach.EXECUTE_PARAMETERS)):
            for name, value in params.items():
                (self.root / name).write_text(value + "\n")
            self.shell(command + mode)
            for other in ("gp104-rm-attach", "gp104-residency-check", "local", *RM_ACTIVE):
                if mode != other:
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.shell(command + other)
            for name in ("gp104_rm_initial", "gp104_rm_runtime", "gp104_rm_attach_check", *RM_FLAGS,
                         "gp104_display_handoff", "gp104_protection_diagnostic", "runtime_engines",
                         "gp104_nvdec_qualify", "gp104_retained_console", "gp104_nvdec_scrub",
                         "gp104_dma_observe", "gp104_schedule_window", "hardware_inventory"):
                with self.subTest(profile=mode, parameter=name):
                    (self.root / name).write_text("Y" if params[name] == "N" else "N")
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.shell(command + mode)
                    (self.root / name).write_text(params[name])
            for name in RM_FLAGS:
                (self.root / name).unlink()
                with self.subTest(profile=mode, missing=name), self.assertRaises(subprocess.CalledProcessError):
                    self.shell(command + mode)
                (self.root / name).write_text(params[name])

    def test_rm_runtime_requires_a_local_confirmation(self):
        for mode in RM_ACTIVE:
            with self.subTest(profile=mode):
                command = f"""
                    mode={mode} SUDO_UID=1000 SUDO_GID=1000 dir=.
                    fail() {{ echo "$*"; exit 17; }}
                    signal_keyboard() {{ echo UNEXPECTED; }}
                    systemd-run() {{ echo UNEXPECTED; }}
                    start_control
                """
                with self.assertRaises(subprocess.CalledProcessError) as error:
                    phrase = {"gp104-rm-gr": "MAINTENIR GR", "gp104-rm-pfifo": "VERIFIER PFIFO",
                              "gp104-rm-execute": PBDMA_CONSENT}.get(mode, "TESTER EXTENSION")
                    self.shell(command + f" <<< '{phrase}'")
                self.assertEqual(error.exception.stdout, "Confirmation locale requise\n")
                self.assertEqual(list(self.root.glob("*.confirmed")), [])

    def test_worker_keeps_extension_patterns_and_gr_exclusive(self):
        source = Path(__file__).with_name("laboratory.sh").read_text()
        start = source.index("probe_args=()")
        # Isolate argument selection. No module, device or worker starts.
        select = """
            ko=fixture
            verify_rm_inputs() { echo "preflight $mode $1"; }
            modinfo() { :; }
            grep() { :; }
        """ + source[start:source.index("objcopy --dump-section", start)]
        for mode in ("handoff", "inventory", "pmu-observe", "dma-observe", "gp104-vram-check",
                     "gp104-residency-check", "gp104-rm-attach", *RM_ACTIVE):
            with self.subTest(mode=mode):
                result = self.shell(f"mode={mode}; " + select + 'printf "%s\\n" "${probe_args[@]}"')
                self.assertEqual([arg for arg in result.stdout.splitlines() if arg.startswith("preflight ")],
                                 [f"preflight {mode} fixture"] if mode.startswith("gp104-rm-") else [])
                for flag, enabled in (
                        ("test_extension", mode == "gp104-rm-extension"),
                        ("hold_gr", mode in ("gp104-rm-gr", "gp104-rm-pfifo", "gp104-rm-execute")),
                        ("pfifo", mode in ("gp104-rm-pfifo", "gp104-rm-execute")),
                        ("execute", mode == "gp104-rm-execute"),
                        ("shared_ce", mode == "gp104-rm-execute"),
                        ("userd_l2", mode == "gp104-rm-execute"),
                        ("resident_end", False)):
                    prefix = f"gp104_rm_{flag}="
                    self.assertEqual([arg for arg in result.stdout.splitlines() if arg.startswith(prefix)],
                                     [prefix + str(int(enabled))])

    def test_rm_runtime_firmware_checked_before_handoff(self):
        import nvdec_image
        assets = {name for name, _, _ in nvdec_image.ACR_SET}
        for netlist in ("sw_ctx", "sw_bundle_init", "sw_method_init"):
            self.assertIn(f"gr/{netlist}.bin.zst", assets)
        command = """
            fail() { exit 17; }
            modinfo() {
                printf '%s:\\n' gp104_rm_attach_check gp104_rm_reserve_compute gp104_rm_test_extension
                printf '%s:\\n' gp104_rm_hold_gr gp104_rm_pfifo gp104_rm_execute gp104_rm_shared_ce gp104_rm_userd_l2 gp104_rm_resident_end gp104_rm_ce_copy gp104_rm_sm61_compute gp104_rm_sm61_dma gp104_rm_context_prefix
                printf '%s:\\n' gp104_rm_initial gp104_rm_runtime gp104_nvdec_scrub gp104_display_handoff runtime_engines
            }
            python3() { echo "$*"; [[ "$*" != *"$bad"* ]]; }
            verify_rm_inputs module
        """
        for profile in ("gp104-rm-attach", *RM_ACTIVE):
            for name in RM_FLAGS:
                with self.subTest(profile=profile, missing=name), self.assertRaises(subprocess.CalledProcessError) as failed:
                    self.shell(f"mode={profile}; bad=absent; " + command.replace(name, ""))
                self.assertEqual(failed.exception.returncode, 17)
                self.assertEqual(failed.exception.stdout, "")  # Before firmware checks
        self.assertEqual(self.shell("mode=gp104-rm-attach; bad=absent; " + command).stdout, "")
        for profile in RM_ACTIVE:
            script = f"mode={profile}; " + command
            output = self.shell("bad=absent; " + script).stdout.splitlines()
            self.assertEqual(len(output), 4)
            self.assertIn("-IB tools/gp104/nvdec_image.py --acr-set --check-file /usr/lib/firmware/nvidia/gp104", output)
            for stage in ("gp104-nvdec-prod.bin", "gp104-lsfm.bin", "--scrubber", "--acr-set"):
                with self.subTest(profile=profile, stage=stage):
                    self.assertTrue(any(stage in line and "--check-file" in line for line in output))
                    with self.assertRaises(subprocess.CalledProcessError) as failed:
                        self.shell(f'bad={stage}; ' + script)
                    self.assertEqual(failed.exception.returncode, 17)

    def test_dma_flags_disable_all_runtime_paths(self):
        parameters = dict(pci_target=gates.BDF, bringup="0", runtime_engines="N",
                          gp104_display_handoff="Y", gp104_protection_diagnostic="N",
                          gp104_cold_topology="N", enable_resizable_bar="N", live_pci_irq="N",
                          gp104_dma_observe="Y", gp104_pmu_observe="N", hardware_inventory="N",
                          gp104_rm_test_extension="N", gp104_rm_hold_gr="N", gp104_rm_pfifo="N",
                          gp104_rm_execute="N", gp104_rm_shared_ce="N", gp104_rm_userd_l2="N",
                          gp104_rm_resident_end="N", gp104_rm_ce_copy="N", gp104_rm_sm61_compute="N",
                          gp104_rm_sm61_dma="N", gp104_rm_context_prefix="N")
        for name, value in parameters.items():
            (self.root / name).write_text(value + "\n")
        cmd = f'bdf={gates.BDF}; fail() {{ exit 1; }}; verify_module_parameters . '
        self.shell(cmd + "dma-observe")
        reserve = self.root / "gp104_rm_reserve_compute"
        reserve.write_text("Y")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "dma-observe")
        reserve.write_text("N")
        retained = self.root / "gp104_retained_console"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "mire-observe")
        retained.write_text("Y")
        self.shell(cmd + "mire-observe")
        window = self.root / "gp104_schedule_window"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "window-observe")
        window.write_text("Y")
        self.shell(cmd + "window-observe")
        nvdec = self.root / "gp104_nvdec_observe"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "nvdec-observe")
        nvdec.write_text("Y")
        self.shell(cmd + "nvdec-observe")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "window-observe")
        for flag in (nvdec, window, retained, self.root / "gp104_dma_observe"):
            flag.write_text("N")
            with self.assertRaises(subprocess.CalledProcessError):
                self.shell(cmd + "nvdec-observe")
            flag.write_text("Y")
        capacity = self.root / "gp104_nvdec_capacity"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "nvdec-capacity")
        capacity.write_text("Y")
        self.shell(cmd + "nvdec-capacity")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "nvdec-observe")
        qualify = self.root / "gp104_nvdec_qualify"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "nvdec-qualification")
        qualify.write_text("Y")
        self.shell(cmd + "nvdec-qualification")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "nvdec-capacity")
        scrub = self.root / "gp104_nvdec_scrub"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "nvdec-scrub-trial")
        scrub.write_text("Y")
        self.shell(cmd + "nvdec-scrub-trial")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "nvdec-qualification")
        vram = self.root / "gp104_vram_check"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-vram-check")
        vram.write_text("Y")
        self.shell(cmd + "gp104-vram-check")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "nvdec-scrub-trial")
        vram.write_text("N")
        acr = self.root / "gp104_acr_check"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-acr-check")
        acr.write_text("Y")
        self.shell(cmd + "gp104-acr-check")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "nvdec-scrub-trial")
        vram.write_text("Y")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-acr-check")
        vram.write_text("N")
        acr.write_text("N")
        fecs = self.root / "gp104_fecs_check"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-fecs-check")
        fecs.write_text("Y")
        self.shell(cmd + "gp104-fecs-check")
        golden = self.root / "gp104_golden_check"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-golden-check")
        golden.write_text("Y")
        self.shell(cmd + "gp104-golden-check")
        residency = self.root / "gp104_residency_check"
        for value in (None, "N", "1"):
            if value is not None:
                residency.write_text(value)
            with self.assertRaises(subprocess.CalledProcessError):
                self.shell(cmd + "gp104-residency-check")
        residency.write_text("Y")
        self.shell(cmd + "gp104-residency-check")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-golden-check")
        golden.write_text("N")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-residency-check")
        golden.write_text("Y")
        residency.write_text("N")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-fecs-check")
        fecs.write_text("N")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-golden-check")
        fecs.write_text("Y")
        golden.write_text("N")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-acr-check")
        acr.write_text("Y")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "gp104-fecs-check")
        acr.write_text("N")
        fecs.write_text("N")
        scrub.write_text("N")
        qualify.write_text("N")
        capacity.write_text("N")
        nvdec.write_text("N")
        self.shell(cmd + "window-observe")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "mire-observe")
        window.write_text("N")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "window-observe")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "dma-observe")
        retained.write_text("N")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "scan-observe")
        scan = self.root / "gp104_scan_observe"
        scan.write_text("Y")
        self.shell(cmd + "scan-observe")
        surface = self.root / "gp104_surface_observe"
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "surface-observe")
        surface.write_text("Y")
        self.shell(cmd + "surface-observe")
        for mode in ("dma-observe", "scan-observe", "handoff"):
            with self.assertRaises(subprocess.CalledProcessError):
                self.shell(cmd + mode)
        scan.write_text("N")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "surface-observe")
        scan.write_text("Y")
        surface.write_text("N")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "surface-observe")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "dma-observe")
        scan.write_text("N")
        with self.assertRaises(subprocess.CalledProcessError):
            self.shell(cmd + "scan-observe")
        for other in ("pmu-observe", "handoff", "inventory"):
            with self.assertRaises(subprocess.CalledProcessError):
                self.shell(cmd + other)
        for name, value in parameters.items():
            file = self.root / name
            file.write_text("Y" if value == "N" else "N")
            with self.assertRaises(subprocess.CalledProcessError):
                self.shell(cmd + "dma-observe")
            file.write_text(value)

    def test_local_confirmations_are_distinct(self):
        for mode, word in (("local", "OUI"), ("pmu-observe", "OUI PMU"),
                           ("gp104-rm-attach", "OUI RM"),
                           ("gp104-rm-runtime", "OUI RM ACTIF"),
                           ("gp104-rm-reserve", "RESERVER 13 MIO"),
                           ("gp104-rm-extension", "TESTER EXTENSION"),
                           ("gp104-rm-gr", "MAINTENIR GR"),
                           ("gp104-rm-pfifo", "VERIFIER PFIFO"),
                           ("gp104-rm-execute", PBDMA_CONSENT),
                           ("dma-observe", "OUI DMA"), ("scan-observe", "OUI ECRAN"),
                           ("surface-observe", "OUI EVO"), ("mire-observe", "OUI MIRE"),
                           ("window-observe", "OUI LISTES"), ("nvdec-observe", "OUI NVDEC"),
                           ("nvdec-capacity", "OUI CAPACITE"), ("nvdec-qualification", "OUI QUALIFICATION"),
                           ("nvdec-scrub-trial", "OUI SCRUB"), ("gp104-vram-check", "OUI VRAM"),
                           ("gp104-acr-check", "OUI ACR"), ("gp104-fecs-check", "OUI FECS"),
                           ("gp104-golden-check", "OUI GOLDEN"), ("gp104-residency-check", "OUI RESIDENCE")):
            command = f'mode={mode}; fail() {{ exit 1; }}; confirm_local'
            prompt = self.shell(command + f' <<< "{word}"').stdout
            self.assertEqual("cache L2" in prompt, mode == "gp104-rm-execute")
            if mode in RM_ACTIVE:
                self.assertIn("Retrait de simpledrm", prompt)
                self.assertIn("écran noir ou un gel", prompt)
                self.assertIn("redémarrage manuel qui peut lui aussi se bloquer", prompt)
                self.assertIn("sans récupération automatique", prompt)
                self.assertIn("Aucune soumission CUDA", prompt)
                if mode == "gp104-rm-extension":
                    for warning in ("13 Mio", "5 Mio", "premier granule de 64 Kio reste exclu",
                                    "deux motifs par PRAMIN", "64 octets par granule interne admissible de 64 Kio",
                                    "79 granules", "restaurer", "corruption de la VRAM", "firmware",
                                    "quarantaine", "Aucun transfert DMA de calcul"):
                        self.assertIn(warning, prompt)
                    self.assertEqual([s for s in prompt.splitlines() if s.startswith("CONFIRMATION_")],
                                     ["CONFIRMATION_EXTENSION=EN_ATTENTE", "CONFIRMATION_EXTENSION=ACCEPTEE"])
                    self.assertNotIn("RESERVER 13 MIO", prompt)
                    self.assertNotIn("sans écriture", prompt)
                elif mode in ("gp104-rm-gr", "gp104-rm-pfifo", "gp104-rm-execute"):
                    for warning in ("sans console de remplacement", "13 Mio", "5 Mio supplémentaires",
                                    "écritures temporaires des tampons en VRAM", "contexte GR lié pendant le contrôle du client RM",
                                    "retrait explicite", "corruption de la VRAM", "quarantaine",
                                    "Aucun transfert DMA de calcul", "Aucune soumission CE"):
                        self.assertIn(warning, prompt)
                    token = {"gp104-rm-pfifo": "PFIFO", "gp104-rm-execute": "PBDMA_RAMFC"}.get(mode, "GR_ACTIF")
                    if token == "PBDMA_RAMFC":
                        for warning in ("activer brièvement la liste 0", "canal GR privé", "sémaphore en VRAM",
                                        "contrôle PCI exclusif", "CE0 et CE1 avec GR déjà actif", "Aucun transfert CE",
                                        "un seul paquet hôte", "interruptions PBDMA sans les acquitter", "GP_GET",
                                        "arrêt vérifié de CE0 et CE1", "six autres listes restent suspendues",
                                        "bus master PCI reste coupé", "USERD par BAR1 et PRAMIN", "50 ms",
                                        "GP_PUT et GP_GET puis Get et Put", "BAR1 avance avant PRAMIN",
                                        "deux voies PBDMA et dans RAMFC", "canal avant et après",
                                        "ne permettent pas à eux seuls le retrait",
                                        "jeton exact du sémaphore", "relectures BAR1 confirmant la fin du paquet",
                                        "une seule tentative de nettoyage et d’invalidation", "cache L2 de toute la carte",
                                        "corrompre la VRAM ou geler la machine", "même limite de 50 ms",
                                        "sans jeton exact", "GP_GET recule", "adresse différente",
                                        "Aucun échange DMA avec l’hôte", "liste 0 peut rester active"):
                            self.assertIn(warning, prompt)
                        self.assertNotIn("GPFIFO reste vide", prompt)
                        self.assertNotIn("VERIFIER PFIFO", prompt)
                    if token == "PFIFO":
                        for warning in ("GPFIFO reste vide", "canal GR privé", "liste 0",
                                        "sept listes suspendues", "bus master PCI coupé",
                                        "adresse différente", "lecture des descripteurs reste à démontrer"):
                            self.assertIn(warning, prompt)
                    self.assertEqual([s for s in prompt.splitlines() if s.startswith("CONFIRMATION_")],
                                     [f"CONFIRMATION_{token}=EN_ATTENTE", f"CONFIRMATION_{token}=ACCEPTEE"])
                    self.assertNotIn("TESTER EXTENSION", prompt)
                    self.assertNotIn("sans écriture", prompt)
                elif mode == "gp104-rm-reserve":
                    self.assertIn("CONFIRMATION_RESERVATION_13MIO=ACCEPTEE", prompt)
                    self.assertNotIn("CONFIRMATION_RM_ACTIF", prompt)
                    self.assertIn("8 Mio supérieurs", prompt)
                    self.assertIn("5 Mio supplémentaires restent sans écriture", prompt)
                else:
                    self.assertIn("CONFIRMATION_RM_ACTIF=ACCEPTEE", prompt)
                    self.assertNotIn("RESERVER 13 MIO", prompt)
            if mode == "gp104-rm-attach":
                self.assertIn("CONFIRMATION_RM=ACCEPTEE", prompt)
                self.assertIn("simpledrm", prompt)
                with self.assertRaises(subprocess.CalledProcessError):
                    self.shell(command + ' <<< "OUI RESIDENCE"')
            if mode == "gp104-residency-check":
                self.assertIn("FECS vers PRAMIN", prompt)
                self.assertIn("Aucune soumission CUDA", prompt)
                with self.assertRaises(subprocess.CalledProcessError):
                    self.shell(command + ' <<< "OUI GOLDEN"')
            if mode == "gp104-golden-check":
                self.assertIn("create_golden_diag_gp10x", prompt)
                self.assertIn("unload ACR PMU (0x10a000 mbox0=0x1d)", prompt)
                self.assertNotIn("Aucun démarrage de firmware", prompt)
            if mode == "gp104-fecs-check":
                self.assertIn("bootstrap FECS/GPCCS", prompt)
                self.assertIn("unload ACR sur PMU 0x10a000 mbox0=0x1d", prompt)
                self.assertNotIn("Aucun démarrage de firmware", prompt)
            if mode == "gp104-acr-check":
                self.assertIn("load ACR sur SEC2", prompt)
                self.assertIn("unload ACR sur PMU (0x10a000, mbox0=0x1d)", prompt)
                self.assertIn("scrubber signé sur NVDEC", prompt)
                self.assertNotIn("Aucun démarrage de firmware", prompt)
            if mode == "window-observe":
                self.assertIn("Aucun démarrage de firmware", prompt)
            for other in ("", "OUI", "OUI PMU", "OUI PMU ", "OUI DMA", "OUI DMA ",
                          "OUI ECRAN", "OUI ECRAN ", "OUI SURFACES", "OUI VGA", "OUI CRTC",
                          "OUI ROUTES", "OUI SOR1", "OUI EVO", "OUI EVO ", "OUI MIRE", "OUI MIRE ",
                          "OUI LISTES", "OUI LISTES ", "OUI NVDEC", "OUI NVDEC ", "OUI CAPACITE", "OUI CAPACITE ",
                          "OUI QUALIFICATION", "OUI QUALIFICATION ", "OUI SCRUB", "OUI SCRUB ",
                          "OUI VRAM", "OUI VRAM ", "OUI ACR", "OUI ACR ", "OUI FECS", "OUI FECS ",
                          "OUI GOLDEN", "OUI GOLDEN ", "OUI RM", "OUI RM ACTIF", "OUI RM ACTIF ",
                          "RESERVER 13 MIO", "RESERVER 13 MIO ", "RESERVER 8 MIO",
                          "TESTER EXTENSION", "TESTER EXTENSION ", "TESTER", "OUI RESIDENCE",
                          "MAINTENIR GR", "MAINTENIR GR ", " MAINTENIR GR", "VERIFIER PFIFO",
                          "EXECUTER PFIFO", "VERIFIER BAR1 POUR PFIFO", PBDMA_CONSENT,
                          " " + PBDMA_CONSENT, PBDMA_CONSENT + " "):
                if other != word:
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.shell(command + f' <<< "{other}"')
            with self.assertRaises(subprocess.CalledProcessError):
                self.shell(command + ' < /dev/null')

    def test_confirmed_nvdec_preserves_last_across_modes(self):
        last = self.root / "last"
        last.mkdir()
        for token in ("NVDEC", "CAPACITE", "QUALIFICATION", "SCRUB", "VRAM", "ACR", "FECS", "GOLDEN",
                      "RM", "RM_ACTIF", "RESERVATION_13MIO", "EXTENSION", "GR_ACTIF", "PFIFO",
                      "EXECUTION_PFIFO", "MOTEURS_PFIFO", "USERD_PFIFO", "BAR1_PFIFO", "VISIBILITE_PFIFO", "PBDMA_RAMFC"):
            (last / "launch.log").write_text(f"CONFIRMATION_{token}=ACCEPTEE\n")
            for mode in ("nvdec-observe", "nvdec-capacity", "nvdec-qualification", "nvdec-scrub-trial",
                         "gp104-vram-check", "gp104-acr-check", "gp104-fecs-check", "gp104-golden-check",
                         "gp104-residency-check", "window-observe", "local", "live", "mire-observe",
                         "gp104-rm-attach", *RM_ACTIVE):
                command = ('state=.; fail() { exit 17; }; read_receipt() { exit 18; }; '
                           f'mode={mode}; start_user')
                with self.assertRaises(subprocess.CalledProcessError) as failed:
                    self.shell(command)
                self.assertEqual(failed.exception.returncode, 17)
                self.assertEqual(list(self.root.glob("run-*")), [])

    def test_pmu_old_module_preserves_last(self):
        last = self.root / "last"
        last.mkdir()
        command = ('mode=pmu-observe; state=.; fail() { exit 1; }; '
                   'tty() { echo /dev/tty1; }; read_receipt() { true; }; '
                   'modinfo() { echo "gp104_display_handoff:old"; }; start_user')
        with self.assertRaises(subprocess.CalledProcessError) as failed:
            self.shell(command)
        self.assertEqual(failed.exception.returncode, 1)
        self.assertTrue(last.is_dir())
        self.assertEqual(list(self.root.glob("run-*")), [])

    def test_signal_and_confirmation_both_required_before_dispatch(self):
        (self.root / "control").mkdir()
        # Isolate all side effects. Provide only a PTY for the tty check.
        session = Path(__file__).with_name("session.sh").resolve()
        script = """
            source "$1"
            dir=. mode=$3 SUDO_UID=1000 SUDO_GID=1000 run=test
            script=unused head=unused digest=unused
            fail() { echo "STOP $*"; exit 1; }
            verified_live() { return 0; }
            lab_validation_total=36
            sleep() { :; }
            signal_keyboard() { echo "MOCK_SIGNAL=$1"; return "$signal_rc"; }
            flock() { :; }
            sync() { :; }
            tty() { echo /dev/tty1; }
            unset SSH_CONNECTION
            systemd-run() { echo MOCK_DISPATCH; }
            signal_rc=$2
            start_control
        """
        for name, signal_rc, word, success in (
                ("PMU", 1, "OUI PMU", False), ("PMU", 0, "", False),
                ("PMU", 0, "OUI", False), ("PMU", 0, "OUI PMU", True),
                ("DMA", 1, "OUI DMA", False), ("DMA", 0, "", False),
                ("DMA", 0, "OUI PMU", False), ("DMA", 0, "OUI DMA", True),
                ("ECRAN", 1, "OUI ECRAN", False), ("ECRAN", 0, "", False),
                ("ECRAN", 0, "OUI DMA", False), ("ECRAN", 0, "OUI ECRAN", True),
                ("EVO", 1, "OUI EVO", False), ("EVO", 0, "", False),
                ("EVO", 0, "OUI SOR1", False), ("EVO", 0, "OUI EVO", True),
                ("MIRE", 1, "OUI MIRE", False), ("MIRE", 0, "", False),
                ("MIRE", 0, "OUI EVO", False), ("MIRE", 0, "OUI MIRE", True),
                ("NVDEC", 1, "OUI NVDEC", False), ("NVDEC", 0, "", False),
                ("NVDEC", 0, "OUI LISTES", False), ("NVDEC", 0, "OUI NVDEC", True),
                ("RM_ACTIF", 1, "OUI RM ACTIF", False), ("RM_ACTIF", 0, "", False),
                ("RM_ACTIF", 0, "OUI RM", False), ("RM_ACTIF", 0, "OUI RM ACTIF", True),
                ("RESERVATION_13MIO", 1, "RESERVER 13 MIO", False), ("RESERVATION_13MIO", 0, "", False),
                ("RESERVATION_13MIO", 0, "OUI RM ACTIF", False), ("RESERVATION_13MIO", 0, "RESERVER 13 MIO", True),
                ("RESERVATION_13MIO", 0, "TESTER EXTENSION", False), ("EXTENSION", 1, "TESTER EXTENSION", False),
                ("EXTENSION", 0, "", False), ("EXTENSION", 0, "RESERVER 13 MIO", False),
                ("EXTENSION", 0, "OUI RM ACTIF", False), ("EXTENSION", 0, "TESTER EXTENSION", True),
                ("GR_ACTIF", 1, "MAINTENIR GR", False), ("GR_ACTIF", 0, "", False),
                ("GR_ACTIF", 0, "TESTER EXTENSION", False), ("GR_ACTIF", 0, "RESERVER 13 MIO", False),
                ("GR_ACTIF", 0, "OUI RM ACTIF", False), ("GR_ACTIF", 0, "MAINTENIR GR", True),
                ("GR_ACTIF", 0, "VERIFIER PFIFO", False), ("PFIFO", 0, "MAINTENIR GR", False),
                ("PFIFO", 1, "VERIFIER PFIFO", False), ("PFIFO", 0, "", False),
                ("PFIFO", 0, "OUI RM ACTIF", False), ("PFIFO", 0, "VERIFIER PFIFO", True),
                ("PFIFO", 0, PBDMA_CONSENT, False), ("PBDMA_RAMFC", 0, "VERIFIER PFIFO", False),
                ("PBDMA_RAMFC", 1, PBDMA_CONSENT, False), ("PBDMA_RAMFC", 0, "", False),
                ("PBDMA_RAMFC", 0, "EXECUTER PFIFO", False),
                ("PBDMA_RAMFC", 0, "ACTIVER CE0 CE1 POUR PFIFO", False),
                ("PBDMA_RAMFC", 0, "COMPARER USERD POUR PFIFO", False),
                ("PBDMA_RAMFC", 0, "VERIFIER BAR1 POUR PFIFO", False),
                ("PBDMA_RAMFC", 0, "VERIFIER VISIBILITE PFIFO", False),
                ("PBDMA_RAMFC", 0, PBDMA_CONSENT, True)):
            mode = {"ECRAN": "scan-observe", "EVO": "surface-observe", "RM_ACTIF": "gp104-rm-runtime",
                    "RESERVATION_13MIO": "gp104-rm-reserve", "EXTENSION": "gp104-rm-extension",
                    "GR_ACTIF": "gp104-rm-gr", "PFIFO": "gp104-rm-pfifo",
                    "PBDMA_RAMFC": "gp104-rm-execute"}.get(
                        name, name.lower() + "-observe")
            master, slave = pty.openpty()
            try:
                os.write(master, (word + "\n").encode())
                p = subprocess.run(["bash", "-euc", script, "mock", str(session), str(signal_rc), mode],
                                   cwd=self.root, stdin=slave, capture_output=True, timeout=4, text=True)
            finally:
                os.close(master)
                os.close(slave)
            self.assertIn("MOCK_SIGNAL=2", p.stdout)
            self.assertEqual(f"CONFIRMATION_{name}=EN_ATTENTE" in p.stdout, signal_rc == 0)
            self.assertEqual(f"CONFIRMATION_{name}=ACCEPTEE" in p.stdout, success)
            self.assertEqual("MOCK_DISPATCH" in p.stdout, success)
            self.assertEqual(p.returncode == 0, success)
            self.assertEqual("TESTER EXTENSION" in p.stdout, name == "EXTENSION" and not signal_rc)
            self.assertEqual("MAINTENIR GR" in p.stdout, name == "GR_ACTIF" and not signal_rc)
            self.assertEqual("VERIFIER PFIFO" in p.stdout, name == "PFIFO" and not signal_rc)
            self.assertEqual(PBDMA_CONSENT in p.stdout, name == "PBDMA_RAMFC" and not signal_rc)
            if name in ("PBDMA_RAMFC", "EXTENSION") and not signal_rc:
                visible = PBDMA_CONSENT if name == "PBDMA_RAMFC" else "TESTER EXTENSION"
                self.assertLess(p.stdout.index("MOCK_SIGNAL=2"), p.stdout.index(visible))
            for profile in RM_ACTIVE:
                marker = self.root / (profile.removeprefix("gp104-") + ".confirmed")
                self.assertEqual(marker.exists(), mode == profile and success)
                if marker.exists():
                    self.assertEqual(marker.read_text(), f"test unused unused {mode}\n")
                    marker.unlink()

    def test_runtime_one_bounded_client_and_no_close_marker_after_timeout(self):
        source = Path(__file__).with_name("laboratory.sh").read_text()
        start = source.index('if [[ $mode == gp104-rm-@(attach|runtime|reserve|extension|gr|pfifo|execute) ]]; then',
                             source.index('fail "Probe failed"'))
        trial = source[start:source.index('\ncapture\nprobe_mode=', start)]
        for mode, result in itertools.product(RM_ACTIVE, (0, 1, 124, 137)):
            output = self.root / "rm-closed"
            output.unlink(missing_ok=True)
            client = self.root / (mode.removeprefix("gp104-") + ".json")
            client.unlink(missing_ok=True)
            command = """
                out=. pci=.
                fail() { echo "$*"; exit 17; }
                health() { echo health; }
                mkdir() { :; }
                cp() { echo "copied $*"; }
                sync() { :; }
                publish_result() { cat summary; }
                timeout() { echo "command=$*" >&2; echo '{}'; return "$client_result"; }
                snapshot() { echo "snapshot $*"; }
                python3() { echo "resources $*"; }
                realpath() { echo /sys/bus/pci/drivers/nvidia_rs; }
                cmp() { :; }
                verify_module_parameters() { echo "recheck $2"; }
                rm_probe_arguments
            """ + trial
            with self.subTest(mode=mode, result=result):
                try:
                    ran = self.shell(f"mode={mode} client_result={result}; " + command)
                    self.assertEqual(result, 0)
                except subprocess.CalledProcessError as error:
                    self.assertNotEqual(result, 0)
                    self.assertEqual(error.returncode, 17)
                    ran = error
                extra = {"gp104-rm-runtime": "", "gp104-rm-reserve": " --reserve-compute",
                         "gp104-rm-extension": " --reserve-compute --test-extension",
                         "gp104-rm-gr": " --reserve-compute --hold-gr",
                         "gp104-rm-pfifo": " --reserve-compute --hold-gr --pfifo",
                         "gp104-rm-execute": " --reserve-compute --hold-gr --pfifo --execute"}[mode]
                self.assertEqual(ran.stderr.splitlines(), [
                    "command=-k 2s 30s python3 -IB tools/gp104/rm_attach.py --runtime" + extra])
                self.assertIn(f"BEFORE_RM_OPEN={mode}", ran.stdout)
                self.assertIn("after.driver ./pre-open/", ran.stdout)
                self.assertIn("RM_RUNTIME_ACTIVATION=EN_ATTENTE", ran.stdout)
                self.assertEqual("snapshot after" in ran.stdout, result == 0)
                self.assertEqual("after --rm-runtime" in ran.stdout, result == 0)
                self.assertEqual(output.exists(), result == 0)
                self.assertEqual(f"recheck {mode}" in ran.stdout, result == 0)
                self.assertEqual(client.read_text(), "{}\n")

    def test_pmu_wrong_boot_or_repeat_preserves_last(self):
        last = self.root / "last"
        last.mkdir()
        (last / "boot").write_text("previous\n")
        for boot, status in (("current", "exit 1"), ("previous", "true")):
            command = ('mode=pmu-observe; state=.; fail() { exit 1; }; '
                       'tty() { echo /dev/tty1; }; read_receipt() { true; }; '
                       'modinfo() { echo "gp104_pmu_observe:present"; }; '
                       f'boot={boot}; lab_boot() {{ {status}; }}; start_user')
            with self.assertRaises(subprocess.CalledProcessError):
                self.shell(command)
            self.assertEqual((last / "boot").read_text(), "previous\n")
            self.assertEqual(list(self.root.glob("run-*")), [])

    def test_probe_sequences(self):
        for kind in ("pmu", "dma"):
            source = Path(__file__).with_name(f"test_{kind}_observe.c")
            binary = self.root / "sample"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            str(source), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

    def test_controlled_reports_are_saved_before_and_after_the_two_pairs(self):
        source = Path(__file__).with_name("laboratory.sh").read_text()
        finish = source[source.index("finish() {"):source.index("trap finish EXIT")]
        (self.root / "session.log").write_text("BEFORE_INSMOD\n")
        # Execute the exit handler alone, substituting all external services.
        script = finish + """
            mode=$2 phase=after out=. watch= attempted=true local_signal=true
            head=commit digest=module release=kernel
            capture() { echo CAPTURE; }
            python3() { echo PCI_DMA_DRAIN=PASS; }
            sync() { :; }
            publish_result() { cat summary; }
            signal_keyboard() { echo PAIRS=$1; return "$signal_rc"; }
            signal_rc=$1
            finish
        """
        for mode in ("dma-observe", "scan-observe", "surface-observe", "mire-observe",
                     "window-observe", "nvdec-observe", *RM_ACTIVE):
            for status, value in ((0, "OUI"), (1, "NON_CONFIRMEE")):
                p = subprocess.run(["bash", "-euc", script, "mock", str(status), mode],
                                   text=True, capture_output=True, cwd=self.root, timeout=4)
                self.assertEqual(p.returncode, status)
                first, final = p.stdout.split("PAIRS=4\n")
                for block in (first, final):
                    self.assertIn("PCI_DMA_DRAIN=PASS", block)
                    if mode.startswith("gp104-rm-"):
                        self.assertIn("RM_BUILD=commit\nRM_MODULE_SHA256=module\nRM_KERNEL=kernel", block)
                    self.assertTrue(block.endswith("LAB_EXIT=0 PHASE=after\n"))
                self.assertNotIn("RELECTURE_SIGNAL_FIN", first)
                self.assertIn(f"RELECTURE_SIGNAL_FIN={value}", final)

    def test_keyboard_restores_level_and_counts_pulses(self):
        for flashes in [2, 4]:
            (self.root / "brightness").write_text("1")
            (self.root / "max_brightness").write_text("3")
            result = self.shell('led=.; sleep() { cat brightness; }; signal_keyboard ' + str(flashes))
            self.assertEqual(result.stdout.splitlines(), ["0", "3"] * flashes + ["0"])
            self.assertEqual((self.root / "brightness").read_text().strip(), "1")

    def test_status_uses_saved_boot_only_if_result_incomplete(self):
        last = self.root / "last"
        last.mkdir()
        (last / "boot").write_text("01234567-aaaa-bbbb-cccc-123456789abc")
        (last / "launch.log").write_text("MODE=local\n")
        command = 'state=.; mode=status; journalctl() { echo "journal $*"; }; start_user'
        for status in ["", "PROBE=PENDING\n", "LAB_EXIT=0 PHASE=after\n"]:
            (last / "result.log").write_text(status)
            text = self.shell(command).stdout
            self.assertIn("MODE=local", text)
            self.assertIn(status, text)
            self.assertEqual("journal -b 01234567aaaabbbbcccc123456789abc" in text,
                             "LAB_EXIT" not in status)
        (last / "result.log").unlink()
        (last / "launch.log").write_text("MODE=pmu-observe\nLIVE=PASS VALIDATION=36/36\nLAUNCH_EXIT=130\n")
        text = self.shell(command).stdout
        self.assertIn("Lancement interrompu", text)
        self.assertIn("Aucun rapport de sonde PMU", text)
        self.assertNotIn("LAB_EXIT=", text)
        for mode in RM_ACTIVE:
            (last / "launch.log").write_text(f"MODE={mode}\n")
            self.assertIn("Rapport RM absent. Ne pas relancer.", self.shell(command).stdout)
            (last / "result.log").write_text("RM_RUNTIME_ACTIVATION=EN_ATTENTE\n")
            self.assertIn("Rapport RM incomplet. Ne pas relancer.", self.shell(command).stdout)
            (last / "result.log").unlink()

    def test_v2_contract_accepts_optional_skips_and_rejects_violations(self):
        self.assertEqual(len(gates.OFFLINE_V2), 80)
        self.assertEqual(len(gates.OPTIONAL_V2), 8)
        self.assertEqual(len(set(gates.OFFLINE_V2)), 80)
        self.assertTrue(gates.OPTIONAL_V2.issubset(set(gates.OFFLINE_V2)))
        lines_v2 = [
            (f"SKIP {name} (optional)" if name in gates.OPTIONAL_V2 else f"PASS {name}")
            for name in gates.OFFLINE_V2
        ] + [
            "SKIP live (--offline / NV_RS_SKIP_LIVE=1)",
            f"{self.sha}  kernel-open/nvidia_rs.ko",
        ]
        self.validation.write_text("\n".join(lines_v2))
        meta = gates.offline(self.root, self.sha)
        self.assertEqual(meta, dict(version="v2", offline_total=80, validation_total=81, passed=72, skipped=8))
        out = subprocess.check_output(
            ["python3", "-IB", str(Path(__file__).with_name("gates.py")), "offline-meta", str(self.root), self.sha],
            text=True,
        ).strip()
        self.assertEqual(out, "v2 80 81 72 8")

        # All optional passing is also valid v2.
        all_pass = [f"PASS {name}" for name in gates.OFFLINE_V2] + lines_v2[-2:]
        self.validation.write_text("\n".join(all_pass))
        self.assertEqual(gates.offline(self.root, self.sha)["skipped"], 0)

        # Missing step, mandatory SKIP, optional FAIL, and reordered steps all fail closed.
        mandatory_idx = gates.OFFLINE_V2.index("fmt")
        bad_skip_mand = list(lines_v2)
        bad_skip_mand[mandatory_idx] = "SKIP fmt (reason)"
        bad_fail_opt = list(lines_v2)
        bad_fail_opt[0] = "FAIL parity_ledger_strict (reason)"
        bad_order = list(lines_v2)
        bad_order[1], bad_order[2] = bad_order[2], bad_order[1]
        for bad in (lines_v2[1:], bad_skip_mand, bad_fail_opt, bad_order, all_pass[:-2] + ["PASS live", all_pass[-1]]):
            self.validation.write_text("\n".join(bad))
            with self.assertRaises(ValueError):
                gates.offline(self.root, self.sha)

        # v1/v2 contract line expectations stay strictly separated.
        self.assertEqual(gates.expected_lines("v1"), ("PASS VALIDATION=36/36", "35/35"))
        self.assertEqual(gates.expected_lines("v2"), ("PASS VALIDATION=81/81", "80/80"))
        with self.assertRaises(ValueError):
            gates.expected_lines("v9")

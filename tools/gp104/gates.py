"""Offline and empty-target gates for the same Laboratory module.

Versioned offline contracts:
- v1: historical 35-step contract (VALIDATION=36/36, HORS_LIGNE=35/35).
- v2: master 27e8a7b7+ 80-step contract (VALIDATION=81/81, HORS_LIGNE=80/80),
      with 72 mandatory PASS steps and 8 optional/skip77 steps (PASS or SKIP).
"""
import hashlib
import json
from pathlib import Path
import re
import sys

BDF = "0000:01:00.0"

OFFLINE = """fmt clippy test test_device_software test_software_manager test_timeout_runtime
test_pf_software test_dma_bridge test_clock_store test_file_cleanup test_gpu_arch_codegen
test_gpu_registry test_pci_bridge test_registry_bridge test_rom_capture_bridge
test_system_memory_bridge test_thread_state_bridge test_wpr_shadow_owner test_native_compute
test_kernel_module_gate test_symbol_conformance test_kernel_archive test_first_open_verdict
test_gpu_firmware_owner test_lsf_image_owner modules audit native_codegen gsp_620_headers
gp106_oracles guest_build initramfs guest guest_iommu result_gate""".split()

OFFLINE_V2 = (
    "parity_ledger_strict",
    "fmt",
    "clippy",
    "test",
    "validate_all_summary",
    "gpu_clock_gating_gv100",
    "gpu_clock_gating_gm200",
    "dev_health_module_state",
    "generation_integration",
    "test_uninstall_unbind_order",
    "board_reference",
    "hda_audio_probe",
    "gsp_firmware_store",
    "startup_provenance",
    "test_bind_dev_nodes",
    "ga10x_firmware_request",
    "ga10x_parity_cleanup",
    "gsp_radix3_adapter",
    "ga10x_cmdq_push",
    "test_dev_reload",
    "ac_unplug_helpers",
    "gpu_load_gate",
    "test_selected_device_aliases",
    "test_ioctl_capture",
    "test_capture_verdict_tools",
    "desktop_output_route",
    "connector_edid",
    "gl_vk_probe_args",
    "gl_vk_probe_egl_device",
    "desktop_smoke_args",
    "desktop_crc",
    "desktop_gl_probe_gate",
    "desktop_acceptance_script",
    "test_device_software",
    "test_software_manager",
    "test_timeout_runtime",
    "test_pf_software",
    "test_dma_bridge",
    "test_clock_store",
    "test_file_cleanup",
    "test_gpu_arch_codegen",
    "test_gpu_registry",
    "test_pci_bridge",
    "test_registry_bridge",
    "test_rom_capture_bridge",
    "test_system_memory_bridge",
    "test_thread_state_bridge",
    "test_wpr_shadow_owner",
    "test_native_compute",
    "test_kernel_unit",
    "test_kernel_make_flags",
    "test_kernel_module_gate",
    "test_symbol_conformance",
    "test_replay_uvm_status",
    "test_kernel_archive",
    "test_rust_kbuild",
    "test_first_open_verdict",
    "test_parity_ledger",
    "composable_qualification",
    "qualification_assembly",
    "build_receipt",
    "qualification_cargo",
    "evidence_json",
    "test_gpu_firmware_owner",
    "test_lsf_image_owner",
    "ctrl_ext_commands",
    "test_nvkms_idle_base_channel",
    "modules",
    "audit",
    "native_codegen",
    "gsp_620_headers",
    "gp106_oracles",
    "guest_build",
    "initramfs",
    "guest",
    "guest_iommu",
    "result_gate",
    "run_guest_report",
    "git_isolation",
    "guest_poweroff_marker",
)

OPTIONAL_V2 = frozenset({
    "parity_ledger_strict",
    "gpu_clock_gating_gv100",
    "gpu_clock_gating_gm200",
    "ac_unplug_helpers",
    "test_native_compute",
    "test_rust_kbuild",
    "gsp_620_headers",
    "gp106_oracles",
})

CONTRACTS = {
    "v1": {"offline_total": len(OFFLINE), "validation_total": len(OFFLINE) + 1},
    "v2": {"offline_total": len(OFFLINE_V2), "validation_total": len(OFFLINE_V2) + 1},
}

_RESULT_RE = re.compile(r"^(PASS|FAIL|SKIP) ([A-Za-z0-9_]+)(?: .*)?$")
_SKIP_LIVE = "SKIP live (--offline / NV_RS_SKIP_LIVE=1)"


def expected_lines(contract="v1"):
    if contract not in CONTRACTS:
        raise ValueError(f"Unknown offline contract: {contract}")
    meta = CONTRACTS[contract]
    return (
        f"PASS VALIDATION={meta['validation_total']}/{meta['validation_total']}",
        f"{meta['offline_total']}/{meta['offline_total']}",
    )


def offline_contract(directory, digest):
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid receipt digest")
    if hashlib.sha256((directory / "nvidia_rs.ko").read_bytes()).hexdigest() != digest:
        raise ValueError("Wrong module")
    evidence = directory / "evidence"
    audit = json.loads((evidence / "kernel-module-codegen-validation.json").read_text())
    if not (all(audit[key] is True for key in ("passed", "ibt_gate_enforced", "module_checks_run"))
            and audit["module_sha256"] == digest):
        raise ValueError("Missing module audit or IBT")
    lines = (evidence / "validation.log").read_text().splitlines()
    if f"{digest}  kernel-open/nvidia_rs.ko" not in lines:
        raise ValueError("Missing module SHA-256 in validation log")
    results = [line for line in lines if line.startswith(("PASS ", "FAIL ", "SKIP "))]
    if any(line.startswith("FAIL ") for line in results):
        raise ValueError("Offline validation contains FAIL")
    if results == [f"PASS {step}" for step in OFFLINE] + [_SKIP_LIVE]:
        return {
            "version": "v1",
            "offline_total": 35,
            "validation_total": 36,
            "passed": 35,
            "skipped": 0,
        }
    if len(results) == len(OFFLINE_V2) + 1 and results[-1] == _SKIP_LIVE:
        passed = 0
        skipped = 0
        for line, expected in zip(results[:-1], OFFLINE_V2):
            match = _RESULT_RE.fullmatch(line)
            if not match:
                raise ValueError(f"Malformed validation line: {line}")
            status, name = match.groups()
            if name != expected:
                raise ValueError(f"Expected step {expected}, got {name}")
            if status == "PASS":
                if "(" in line:
                    raise ValueError(f"Unexpected suffix on PASS {name}")
                passed += 1
            elif status == "SKIP" and name in OPTIONAL_V2:
                skipped += 1
            else:
                raise ValueError(f"Mandatory step did not PASS: {line}")
        return {
            "version": "v2",
            "offline_total": len(OFFLINE_V2),
            "validation_total": len(OFFLINE_V2) + 1,
            "passed": passed,
            "skipped": skipped,
        }
    raise ValueError("Expected v1 (35) or v2 (80) offline checks for this exact module")


def offline(directory, digest):
    return offline_contract(directory, digest)


def live(report, digest):
    before = report["pci_before"]
    if not (report["passed"] is True and report["module_unloaded"] is True
            and report["module_sha256"] == digest and report["pci_target"] == ""
            and before == report["pci_after"]
            and before[BDF] == {"driver": None, "device": "0x1be0"}
            and len(report["runs"]) == 6 and all(r["exit_code"] == 0 for r in report["runs"])):
        raise ValueError("Isolated control did not pass or changed PCI bindings")


if __name__ == "__main__":
    try:
        mode, path, sha = sys.argv[1:]
        if mode == "offline":
            offline(Path(path), sha)
        elif mode == "offline-meta":
            meta = offline_contract(Path(path), sha)
            print(
                f"{meta['version']} {meta['offline_total']} "
                f"{meta['validation_total']} {meta['passed']} {meta['skipped']}"
            )
        elif mode == "live":
            live(json.loads(Path(path).read_text()), sha)
        elif mode == "failure":
            report = json.loads(Path(path).read_text())
            print(f"LIVE=FAIL {report.get('error')}")
            for step in report.get("runs", []):
                if step["exit_code"]:
                    print(step["command"], step["stderr"][-500:])
        else:
            raise ValueError("Unknown gate")
    except (OSError, KeyError, TypeError, ValueError) as error:
        sys.exit(f"STOP {error}")

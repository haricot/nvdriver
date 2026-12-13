"""Offline and empty-target gates for the same Laboratory module."""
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


def offline(directory, digest):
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
    results = [line for line in lines if line.startswith(("PASS ", "FAIL ", "SKIP "))]
    if (results != [f"PASS {step}" for step in OFFLINE] + ["SKIP live (--offline / NV_RS_SKIP_LIVE=1)"]
            or f"{digest}  kernel-open/nvidia_rs.ko" not in lines):
        raise ValueError("Expected 35 offline checks for this exact module")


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

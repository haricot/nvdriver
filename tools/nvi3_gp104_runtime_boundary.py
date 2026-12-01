#!/usr/bin/env python3
"""Source-only runtime boundary inventory; never opens a device or changes driver logic."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from nvi3_gp104_exact_object_parity import canonical, load
from nvi3_gp104_firmware_provenance import DIGEST, require, sha, Refusal
import nvi3_gp104_consumer_final as final

HANDOFF="d5b96eda38437150a0643416e55daff4d7922eb595a0d837157f78e8db58725a"
SOURCES={
    "src/nvidia/kernel/adapter_start.rs":"c82774149127939ce73144c6f4dbadd018950631",
    "src/nvidia/kernel/gpu.rs":"d2788bdeeb88f5e934d34a4f5bdd009e54f5fdcb",
    "src/nvidia/kernel/gpu_registry.rs":"f1d62bdf27e6cdca272ca044785f4a7c2adcb7e1",
    "src/nvidia/src/gpu/legacy_hal.rs":"56174588092361f7ebb1c9b84d2b236fbf4e4f66",
    "src/nvidia/src/gpu/legacy_hal_data.rs":"6b1600c61a1fb5cfcf2e12a08167028f52417d43",
    "src/nvidia/kernel/firmware_pack.rs":"6e2de9e57b51c29e3a22e400e9018ead485bf000",
    "src/nvidia/src/gpu/firmware_pack.rs":"0a93c75b4c6f223e65236d7f6d58e224d1f71372",
    "src/nvidia/kernel/acr_bringup.rs":"3c9b7e8638bca6d009af7118a7d1378fcc9c92f1",
    "src/nvidia/kernel/rmapi_node.rs":"694df7277a7ae97c299a327e8237265f3a950ba2",
    "src/nvidia/kernel/rmapi_engine.rs":"391783aee3917df6bd9525359167bd22922cc22b",
}
K="src/nvidia/kernel/"
G="src/nvidia/src/gpu/"
# Ordered anchors in independently reviewed source windows, not a parsed CFG.
WINDOWS=[
    ("registry_lease",K+"gpu_registry.rs",125,135,("pub unsafe fn acquire(key: Key)", "slot.generation != key.generation","GpuLease::acquire_pinned(slot.gpu)")),
    ("retained_identity",K+"gpu.rs",385,396,("pub fn pci_identity(",".pci_identity.ok_or(-95)","pub fn boot(")),
    ("probe_tuple",K+"gpu.rs",742,790,("pub unsafe fn prepare(","let architecture =","let implementation =","LinuxDma::from_owned_pci","pci_identity: None")),
    ("probe_address",K+"gpu.rs",846,871,("fn nv_rs_gpu_set_probe_identity(","pci_identity.is_some()","pci_identity = Some(PciIdentity")),
    ("profile_selection",G+"legacy_hal.rs",199,209,("pub fn profile_for_pmc_boot(","let word = if","profile_for_arch_impl(arch, impl_id)")),
    ("first_open_dispatch",K+"adapter_start.rs",1711,1743,("fn nv_rs_gpu_first_open(","gpu_registry::acquire(key.read())?","lease.with_open_power(","let boot = lease.boot()?","is_gsp_rm_arch(&boot_id)","profile_for_pmc_boot(boot.boot0, boot.boot42)","return boot_maxwell_pascal_pre_gsp(")),
    ("legacy_side_effects",K+"adapter_start.rs",1624,1689,("fn boot_maxwell_pascal_pre_gsp(","if level == 0","lease.lock_register_io()","acr_bootstrap_plan(profile.id)","encode_wpr_query_mmio()","pmu_pri_reset_mmio(","fault_intr_mmio(","fecs_method_push_mmio(","0x18_0000","drop(guard)")),
    ("legacy_activation",K+"adapter_start.rs",1691,1705,("if runtime","activate_legacy_runtime(pci, profile, main_ctx_size)","return Ok(())")),
    ("legacy_poll",K+"adapter_start.rs",1593,1616,("fn exec_legacy_mmio_ops(","MmioOp::Write32","MmioOp::Poll32","for _ in 0..10_000","break;","Ok(last_read)")),
    ("gv100_request_site",K+"adapter_start.rs",1552,1582,("fn run_first_open_stages(","if level >= 5","LoadedPack::request_gv100(pci)","StageOwner::new(")),
    ("gv100_catalog_owner",K+"firmware_pack.rs",10,81,("const GV100:","pub unsafe fn request_gv100(","nv_rs_firmware_request(pci, GV100.as_ptr()","Pack::parse(loaded.bytes())","impl Drop for LoadedPack","nv_rs_firmware_release(self.handle.as_ptr())")),
    ("generic_pack",G+"firmware_pack.rs",61,95,("pub fn parse(","let count = word(bytes, 12)","let end = offset","if offset < table_end || end > bytes.len()")),
    ("gv100_acr_boundary",K+"acr_bringup.rs",1484,1544,("pub(crate) fn run(","let pack = match firmware","software.gpu_de0 >> 20 != GV100_BOOT0 >> 20","refuse(UNRESOLVED_GPU_STATE)")),
    ("node_activation",K+"rmapi_node.rs",781,808,("fn activate_legacy_runtime(","if node_ptr.is_null()","return;","if gpu_id == u32::MAX","facts.video = Some","last: 0x3_dfff_ffff","LIVE_ENGINES)).activate_legacy(","register_live_gpu(gpu_id)")),
    ("engine_activation",K+"rmapi_engine.rs",2590,2643,("fn activate_legacy(","self.vram_cursor = 0x3_fd00_0000","self.vram_floor = 0x3_e000_0000","self.alloc_vram(","self.pramin_zero(","self.active = true")),
    ("engine_slot",K+"rmapi_engine.rs",3755,3770,("fn activate_legacy(",".position(|e| e.active && e.gpu_id == gpu_id)",".or_else(|| self.engines.iter().position(|e| !e.active))","if let Some(idx) = slot","self.engines[idx].activate_legacy(")),
]
FINDINGS=[
    ("legacy_pre_mmio","legacy_side_effects","Proposed fail-closed check before the legacy register-operation phase; not installed"),
    ("legacy_poll_status","legacy_poll","Poll exhaustion has no explicit error in this helper; review caller requirements"),
    ("catalog_acquisition","gv100_catalog_owner","Current loader is GV100-specific; do not substitute its pack for GP104"),
    ("acr_scope","gv100_acr_boundary","GV100-specific ACR predicate; GP104 authentication boundary not implemented"),
    ("activation_result","node_activation","Void activation and early returns require explicit outcome propagation review"),
    ("activation_slot","engine_slot","Void slot dispatch does not report missing capacity"),
    ("vram_geometry","engine_activation","Fixed legacy VRAM cursor/floor and node region need actual device capacity evidence"),
    ("activation_publication","legacy_activation","Proposed final gate before publication; current caller has no qualified GP104 token"),
]
def blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def ordered(lines,anchors):
    cursor=0
    found=[]
    for token in anchors:
        matches=[i for i in range(cursor,len(lines)) if token in lines[i]]
        require(bool(matches),"missing or out-of-order anchor: "+token)
        i=matches[0]
        found.append(i)
        cursor=i+1
    return found

def check_handoff(doc):
    c=doc["contract"]
    require(sha(canonical(c))==doc["contract_sha256"]==HANDOFF,"handoff identity mismatch")
    require(c["schema"]=="nvdriver.gp104.scoped-consumer-qualification.v1" and c["chip"]=="gp104"
            and c["source_sha256"]==DIGEST and c["admission"]=="BLOCKED","handoff scope mismatch")
    require(all(c.get(k) is False for k in (*final.FALSE_FIELDS,"runtime_ready","runtime_admission_gate_implemented")),
            "handoff scope overclaim")
    require(all(c.get(k) is True for k in ("scoped_offline_consumer_qualification_validated",
            "runtime_handoff_ledger_validated","independent_state_table_match")),"handoff proof missing")
    require(c["blocker_count"]==10 and c["real_missing_mask"]=="0x3ff"
            and canonical(c["blockers"])==canonical(final.handoff([
                {"requirement":n,"evidence_field":f,"satisfied":False} for n,f in final.policy.SPEC])),
            "handoff blockers mismatch")
    return c

def self_test():
    require(ordered(["a","b","c"],("a","c"))==[0,2],"anchor positive fixture")
    require(blob(b"abc")=="f2ba8f84ab5c1bce84a7b441cb1959cfc7093b7f","git blob fixture")
    for lines,anchors in ((["a"],("b",)),(["b","a"],("a","b")),(["a"],("a","a"))):
        try:
            ordered(lines,anchors)
        except Refusal:
            continue
        raise AssertionError("invalid anchor sequence accepted")
    print("NVDRIVER_NVI3_0A4_1_SELF_TEST=PASS negative_cases=3")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--consumer-json",type=Path)
    p.add_argument("--json-out",type=Path)
    a=p.parse_args()
    self_test()
    if a.self_test:
        return
    require(a.consumer_json and a.json_out and not a.json_out.exists(),"missing input or output exists")
    prior=check_handoff(load(a.consumer_json))
    root=Path(__file__).resolve().parent.parent
    files={}
    for path,expected in SOURCES.items():
        raw=(root/path).read_bytes()
        require(blob(raw)==expected,"reviewed source changed: "+path)
        files[path]=raw.decode("utf-8").splitlines()
    windows=[]
    for label,path,start,end,anchors in WINDOWS:
        loc=ordered(files[path][start-1:end],anchors)
        windows.append({"id":label,"path":path,"start_line":start,"end_line":end,
                        "anchor_lines":[start+i for i in loc]})
    # Textual references supplement the reviewed windows; not proof of call reachability.
    refs=subprocess.run(["git","grep","-n","-E",
        "nv_rs_gpu_first_open|activate_legacy_runtime|boot_maxwell_pascal_pre_gsp|request_gv100",
        "--","src/nvidia","kernel-open"],cwd=root,check=True,capture_output=True,text=True,timeout=60)
    body={"schema":"nvdriver.gp104.runtime-boundary-inventory.v1","chip":"gp104",
          "source_sha256":DIGEST,"consumer_contract_sha256":HANDOFF,
          "consumer_contract_digest_verified":True,"consumer_oracle_reexecuted":False,
          "source_blobs":SOURCES,"reviewed_windows":windows,
          "source_reference_inventory":refs.stdout.splitlines(),
          "findings":[{"id":n,"window":w,"observation_or_proposal":d} for n,w,d in FINDINGS],
          "runtime_boundary_inventory_validated":True,"gate_placement_proposed":True,
          "runtime_admission_gate_implemented":False,"runtime_ready":False,
          "blockers":prior["blockers"],"blocker_count":10,
          "scope":"pinned source windows and textual references; no complete CFG or hardware qualification",
          "admission":"BLOCKED",**dict.fromkeys(final.FALSE_FIELDS,False)}
    report={"contract":body,"contract_sha256":sha(canonical(body))}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A4_1_RUNTIME_BOUNDARY=PASS sources={len(SOURCES)} windows={len(windows)} "
          f"findings={len(FINDINGS)} blockers=10 gate_placement_proposed=true "
          "runtime_admission_gate_implemented=false admission=BLOCKED firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A4_1_RUNTIME_BOUNDARY=REFUSED reason={e}")

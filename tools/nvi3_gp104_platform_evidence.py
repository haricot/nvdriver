#!/usr/bin/env python3
"""Offline platform evidence ledger; public references are not RM admission evidence."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import nvi3_gp104_consumer_dependencies as deps
from nvi3_gp104_exact_object_parity import canonical, load
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, require, sha, Refusal

HAL_BLOB="6b1600c61a1fb5cfcf2e12a08167028f52417d43"
HAL_PATH="src/nvidia/src/gpu/legacy_hal_data.rs"
CHIPS={"Gp104":(0x1f,0x13,0x04),"Gp106":(0x20,0x13,0x06)}
PUBLIC=[
    {"id":"nouveau-device","url":"https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/engine/device/base.c.html",
     "observation":"GP104 has a distinct device profile using GP102 ACR and SEC2 constructors"},
    {"id":"nouveau-acr","url":"https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/acr/gp102.c.html",
     "observation":"ACR firmware declarations include GP104 and GP106"},
    {"id":"nouveau-sec2","url":"https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/engine/sec2/gp102.c.html",
     "observation":"SEC2 firmware declarations include GP104 and GP106"},
    {"id":"linux-firmware-whence","url":"https://kernel.googlesource.com/pub/scm/linux/kernel/git/firmware/linux-firmware/+/6569484e6b57bc1c688b383ba6719bf2e25574c4/WHENCE",
     "observation":"GP104 has four ACR and six SEC2 links to GP102 in this manifest revision"},
    {"id":"nvidia-r580","url":"https://download.nvidia.com/XFree86/Linux-x86_64/580.95.05/README/kernel_open.html",
     "observation":"Open kernel modules require Turing or later"},
]
POLICY=[
    ("exact_chip","runtime_chip_identity_verified"),
    ("catalog","catalog_qualified"),
    ("role_semantics","role_closure"),
    ("metadata","metadata_semantics_complete"),
    ("consumer_dependencies","transitive_dependency_closure"),
    ("consumer_execution","consumer_execution_validated"),
    ("platform_policy","platform_policy_validated"),
    ("pmu_policy","pmu_policy_validated"),
    ("authentication","hardware_authenticated"),
    ("runtime_integration","runtime_integration"),
]
def hal_profiles(raw):
    blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    require(blob==HAL_BLOB,"HAL source blob mismatch")
    text=raw.decode("utf-8")
    profiles={}
    for chip,expected in CHIPS.items():
        matches=re.findall(r"chip::ChipProfile\s*\{\s*id:\s*chip::ChipId::"+chip+r",([^}]+)\}",text)
        require(len(matches)==1,"HAL profile identity mismatch")
        fields=dict(re.findall(r"^\s*(\w+):\s*([^,\n]+),",matches[0],re.M))
        numeric=tuple(int(fields[k].replace("_",""),0) for k in ("hal_index","arch","impl_id"))
        require(numeric==expected,"HAL identity fields mismatch")
        root=int(fields["acr_bundle_offset"].replace("_",""),0)
        require(root==0x1143150 and fields["acr_target"]=="chip::AcrFalconTarget::Sec2",
                "HAL reference mismatch")
        profiles[chip.lower()]={"hal_index":hex(numeric[0]),"arch":hex(numeric[1]),
            "impl_id":hex(numeric[2]),"candidate_root":hex(root),"static_acr_target":"Sec2",
            "runtime_identity_verified":False}
    require(profiles["gp104"]["impl_id"]!=profiles["gp106"]["impl_id"],"chip identity collapsed")
    return profiles

def check_inventory(prior,fresh):
    require(canonical(prior)==canonical(fresh),"dependency replay mismatch")
    require(fresh["chip"]=="gp104" and fresh["source_sha256"]==DIGEST and
            fresh["final_region_contract_sha256"]==deps.FINAL and fresh["triage_sha256"]==deps.TRIAGE,
            "dependency identity mismatch")
    require(fresh["admission"]=="BLOCKED" and all(fresh.get(k) is False for k in
            (*deps.FALSE_FIELDS,"transitive_dependency_closure","platform_policy_validated")),
            "dependency scope overclaim")
    require(all(fresh.get(k) is True for k in ("prior_contract_digest_verified","static_scan_replayed",
            "rust_exact_object_parity","real_metadata_rust_relation_parity","dependency_inventory_validated")),
            "missing dependency proof")
    require((fresh["instructions"],fresh["control_sites"],fresh["call_sites"])==(1640,438,177),
            "dependency coverage mismatch")
    require(fresh["call_categories"]=={"named_relocation":99,"indirect_thunk":70,"section_relative":8},
            "call category mismatch")
    for name,want in ((deps.roles.CONSUMER,(39,12,0)),(deps.roles.WORD_CONSUMER,(1,2,0)),
                      ("_nv016905rm",(59,56,8))):
        f=fresh["functions"][name]
        rows=f["calls"]
        counts=Counter(r["category"] for r in rows)
        require(tuple(counts.get(k,0) for k in ("named_relocation","indirect_thunk","section_relative"))==want
                and len(rows)==sum(want)==f["call_sites"] and dict(counts)==f["call_categories"],
                "per-symbol call partition mismatch")
        require(all(r["callee_semantics_verified"] is False and r["hardware_independent_proven"] is False
                    for r in rows),"callee scope overclaim")

def gate_rows(inventory):
    rows=[]
    for name,field in POLICY:
        require(inventory.get(field) is False,"unexpected evidence promotion: "+field)
        rows.append({"requirement":name,"evidence_field":field,"satisfied":False})
    return rows

def public_rows():
    return [dict(row,evidence_domain="external_public_reference",
                 reviewed_during_authoring=True,source_retrieved_by_oracle=False,
                 proves_rm_equivalence=False,authorizes_substitution=False) for row in PUBLIC]

def negative_tests(fresh):
    cases=[dict(fresh,**{field:True}) for _,field in POLICY]
    cases.extend([dict(fresh,chip="gp106"),dict(fresh,admission="ADMITTED"),
                  dict(fresh,call_sites=176),dict(fresh,source_sha256="0"*64)])
    for bad in cases:
        try:
            check_inventory(bad,fresh)
        except Refusal:
            continue
        raise AssertionError("altered inventory accepted")
    # Independent guard: a replayed input with a promoted blocker must also fail.
    for _,field in POLICY:
        try:
            gate_rows(dict(fresh,**{field:True}))
        except Refusal:
            continue
        raise AssertionError("promoted blocker accepted")
    return len(cases)+len(POLICY)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    for n in ("rm-object","final-region-json","triage-json","dependency-json","json-out"):
        p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    if a.self_test:
        deps.self_test()
        fixture=dict.fromkeys((f for _,f in POLICY),False)
        require(len(gate_rows(fixture))==10,"gate fixture")
        for _,field in POLICY:
            try:
                gate_rows(dict(fixture,**{field:True}))
            except Refusal:
                continue
            raise AssertionError("promoted blocker accepted")
        require(len(public_rows())==5 and all(not x["authorizes_substitution"] for x in public_rows()),
                "public reference scope")
        print("NVDRIVER_NVI3_0A3E2_SELF_TEST=PASS gate_negative_cases=10 public_references=5 prior_tests_replayed=true")
        return
    require(all((a.rm_object,a.final_region_json,a.triage_json,a.dependency_json,a.json_out)),"missing input")
    require(not a.json_out.exists(),"output exists")
    prior=load(a.dependency_json)
    root=Path(__file__).resolve().parent.parent
    profiles=hal_profiles((root/HAL_PATH).read_bytes())
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
    with tempfile.TemporaryDirectory(prefix="nvdriver-platform-evidence-") as tmp:
        tmp=Path(tmp)
        frozen=tmp/"reference.o"
        frozen.write_bytes(source)
        fresh_path=tmp/"dependencies.json"
        subprocess.run([sys.executable,str(Path(deps.__file__).resolve()),
            "--rm-object",str(frozen),"--final-region-json",str(a.final_region_json.resolve()),
            "--triage-json",str(a.triage_json.resolve()),"--json-out",str(fresh_path)],
            check=True,timeout=420)
        fresh=load(fresh_path)
        check_inventory(prior,fresh)
        count=negative_tests(fresh)
        blockers=gate_rows(fresh)
    deps.self_test()
    body={"schema":"nvdriver.gp104.platform-evidence.v1","chip":"gp104",
          "source_sha256":DIGEST,"final_region_contract_sha256":deps.FINAL,
          "dependency_inventory_sha256":sha(canonical(fresh)),"dependency_inventory_replayed":True,
          "hal_source_git_blob":HAL_BLOB,"static_hal_profiles":profiles,
          "public_references":public_rows(),"public_reference_count":len(PUBLIC),
          "public_source_revalidation_performed":False,"public_rm_equivalence_proven":False,
          "automatic_cross_chip_substitution_authorized":False,
          "shared_static_root_observed":True,"exact_runtime_chip_identity_verified":False,
          "dependency_call_sites":177,"blockers":blockers,"negative_cases":count,
          "platform_evidence_inventory_validated":True,"dependency_inventory_validated":True,
          "rust_exact_object_parity":True,"real_metadata_rust_relation_parity":True,
          "transitive_dependency_closure":False,"platform_policy_validated":False,
          "admission":"BLOCKED",**dict.fromkeys(deps.FALSE_FIELDS,False)}
    report={"contract":body,"contract_sha256":sha(canonical(body))}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A3E2_PLATFORM_EVIDENCE=PASS profiles=2 public_refs=5 call_sites=177 "
          f"blockers={len(blockers)} negative_cases={count} dependency_replayed=true "
          "platform_policy_validated=false firmware_admitted=false admission=BLOCKED")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3E2_PLATFORM_EVIDENCE=REFUSED reason={e}")

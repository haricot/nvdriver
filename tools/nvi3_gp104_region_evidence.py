#!/usr/bin/env python3
"""Offline selected metadata arithmetic evidence; no region or admission promotion."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import nvi3_gp104_metadata_trace as trace
import nvi3_gp104_acr_role_oracle as roles
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, require, sha, Refusal
from nvi3_gp104_exact_object_parity import canonical, load

# Exact instruction observations from the validated 3d.1 windows.
# No execution of the consumer and no interpretation as a hardware ABI.
GROUPS = {
    "subtraction_u32": {
        0xa3e125:"mov rcx,QWORD PTR [rax+0x48]",
        0xa3e129:"mov rdi,QWORD PTR [rax+0x8]",
        0xa3e12d:"mov ecx,DWORD PTR [rcx]",
        0xa3e12f:"sub ecx,DWORD PTR [rdx+0x8]",
    },
    "relative_address": {
        0xa3e3f2:"mov rax,QWORD PTR [rbp+0x58]",
        0xa3e3f6:"cmp DWORD PTR [r13+0x398],0x2",
        0xa3e3fe:"mov rdx,QWORD PTR [rax+0x30]",
        0xa3e402:"mov rax,QWORD PTR [rax+0x8]",
        0xa3e406:"mov edx,DWORD PTR [rdx+0x8]",
        0xa3e409:"lea r14,[rax+rdx*1+0x200]",
    },
    "wide_copy": {
        0xa3e13b:"mov rdi,QWORD PTR [rdx+0x14]",
        0xa3e13f:"mov DWORD PTR [rbp+0x74],0x0",
        0xa3e146:"mov QWORD PTR [rbp+0x6c],rdi",
    },
}

def normalize(ins):
    return roles.normalize(ins).replace("rdx*1+", "rdx+")

def verify(ins):
    for group, anchors in GROUPS.items():
        lo,hi=min(anchors),max(anchors)
        selected={k:v for k,v in ins.items() if lo<=k<=hi}
        require(set(selected)==set(anchors),"instruction coverage mismatch: "+group)
        for k,v in anchors.items():
            require(normalize(selected[k])==normalize(v),"instruction mismatch: "+group)
    return sum(map(len,GROUPS.values()))

def self_test():
    good={k:v for g in GROUPS.values() for k,v in g.items()}
    require(verify(good)==13,"fixture coverage")
    cases=[]
    for k in good:
        bad=dict(good)
        del bad[k]
        cases.append(bad)
    for k in good:
        bad=dict(good)
        bad[k]="nop"
        cases.append(bad)
    bad=dict(good)
    bad[0xa3e407]="nop"
    cases.append(bad)
    for bad in cases:
        try:
            verify(bad)
        except Refusal:
            continue
        raise AssertionError("invalid static evidence accepted")
    print(f"NVDRIVER_NVI3_0A3D2_SELF_TEST=PASS negative_cases={len(cases)} synthetic=true")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    for n in ("rm-object","scoped-parity-json","trace-json","json-out"):
        p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    if a.self_test:
        self_test()
        return
    require(all((a.rm_object,a.scoped_parity_json,a.trace_json,a.json_out)),"missing input")
    require(not a.json_out.exists(),"output exists")
    prior=load(a.trace_json)
    trace.check_contract(load(a.scoped_parity_json))
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
    with tempfile.TemporaryDirectory(prefix="nvdriver-region-evidence-") as tmp:
        frozen=Path(tmp)/"reference.o"
        frozen.write_bytes(source)
        fresh_path=Path(tmp)/"trace.json"
        subprocess.run([sys.executable,str(Path(trace.__file__).resolve()),
            "--rm-object",str(frozen),"--scoped-parity-json",str(a.scoped_parity_json.resolve()),
            "--json-out",str(fresh_path)],check=True,timeout=240)
        fresh=load(fresh_path)
        require(canonical(prior)==canonical(fresh),"trace replay mismatch")
        start=int(fresh["symbols"][roles.CONSUMER]["text_offset"],16)
        stop=start+fresh["symbols"][roles.CONSUMER]["size"]
        result=subprocess.run(["objdump","-dr","-M","intel","--no-show-raw-insn",
            f"--start-address={start}",f"--stop-address={stop}","-j",".text",str(frozen)],
            capture_output=True,text=True,check=True,timeout=90)
        ins,_=roles.parse_disassembly(result.stdout)
        count=verify(ins)
    report={"schema":"nvdriver.gp104.region-evidence.v1","chip":"gp104",
            "source_sha256":DIGEST,"scoped_parity_contract_sha256":trace.PARITY,
            "trace_sha256":sha(canonical(fresh)),"trace_replayed":True,
            "instruction_groups":list(GROUPS),"instruction_anchors":count,
            "arithmetic_widths_observed":[32,64],"wide_transfer_observed":True,
            "local_instruction_sequences_verified":True,
            "rust_exact_object_parity":True,
            "boundary_policy_validated":False,"dataflow_closure":False,
            "region_schema_validated":False,"metadata_semantics_complete":False,
            "consumer_execution_validated":False,"runtime_integration":False,
            "catalog_qualified":False,"pmu_policy_validated":False,
            "signature_authentication":False,"admission":"BLOCKED",
            **dict.fromkeys(roles.CLOSED_FALSE,False)}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A3D2_REGION_EVIDENCE=PASS groups={len(GROUPS)} anchors={count} "
          "trace_replayed=true boundary_policy_validated=false region_schema_validated=false firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3D2_REGION_EVIDENCE=REFUSED reason={e}")

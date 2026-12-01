#!/usr/bin/env python3
"""Scoped residual candidate provenance ledger; no global alias exclusion."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from collections import Counter

import nvi3_gp104_residual_triage as triage
import nvi3_gp104_acr_role_oracle as roles
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, require, sha, Refusal
from nvi3_gp104_exact_object_parity import canonical, load

FRAME={
    roles.CONSUMER:(0xa3df78,0xa3e1f9,0x1b0,10),
    roles.WORD_CONSUMER:(0xa3cb98,0xa3cc56,0x20,4),
    "_nv016905rm":(0xa3cd76,0xa3d1ce,0x40,35),
}
CHAINS={
    0xa3e10f:(roles.CONSUMER,"nested_pointer_chain",{
        0xa3e104:"mov rax,QWORD PTR [rbp+0x30]",
        0xa3e108:"mov rax,QWORD PTR [rax+0x1b8]",
        0xa3e10f:"mov rsi,QWORD PTR [rax+0x18]"}),
    0xa3e2c4:(roles.CONSUMER,"nested_pointer_chain",{
        0xa3e2b9:"mov rax,QWORD PTR [rbp+0x30]",
        0xa3e2bd:"mov rax,QWORD PTR [rax+0x1b8]",
        0xa3e2c4:"mov rsi,QWORD PTR [rax+0x18]"}),
    0xa3e3a5:(roles.CONSUMER,"nested_pointer_chain",{
        0xa3e39a:"mov rax,QWORD PTR [rbp+0x20]",
        0xa3e39e:"mov rax,QWORD PTR [rax+0x188]",
        0xa3e3a5:"mov rsi,QWORD PTR [rax+0x18]"}),
    0xa3d473:("_nv016905rm","saved_output_argument_candidate",{
        0xa3d464:"mov rcx,QWORD PTR [rbp+0x0]",
        0xa3d468:"mov eax,DWORD PTR [rbp+0x3c]",
        0xa3d46b:"lea rsi,[rbp+0x3c]",
        0xa3d46f:"mov rdi,QWORD PTR [rbp+0x18]",
        0xa3d473:"mov DWORD PTR [rcx+0x10],eax"}),
    0xa3d495:("_nv016905rm","saved_output_argument_candidate",{
        0xa3d48e:"mov eax,DWORD PTR [rbp+0x3c]",
        0xa3d491:"mov rcx,QWORD PTR [rbp+0x0]",
        0xa3d495:"mov DWORD PTR [rcx+0x20],eax"}),
}
def norm(s):
    return roles.normalize(s).replace("[rbp+0x0]","[rbp]")

def match(ins,anchors,contiguous=False):
    if contiguous:
        require({k for k in ins if min(anchors)<=k<=max(anchors)}==set(anchors),
                "unexpected intermediate instruction")
    for k,v in anchors.items():
        require(norm(ins.get(k,""))==norm(v),f"anchor mismatch {k:#x}")

def frame_refs(ins):
    return {k:v for k,v in ins.items()
            if re.search(r"\b(rbp|ebp|bp|bpl)\b",re.sub(r"\[[^\]]*\]","",v),re.I)}

def verify_frame(name,ins):
    start,end,size,_=FRAME[name]
    refs=frame_refs(ins)
    require(set(refs)=={start,end},"explicit RBP inventory mismatch")
    match(refs,{start:f"sub rbp,{size:#x}",end:f"add rbp,{size:#x}"})
    return [{"text_offset":hex(k),"instruction":v} for k,v in sorted(refs.items())]

def ledger(name,ins,scan):
    refs=verify_frame(name,ins)
    rows=[]
    for site in scan["memory_sites"]:
        k=int(site["text_offset"],16)
        require(ins.get(k)==site["instruction"],"memory site mismatch")
        for i,o in enumerate(site["operands"]):
            if not o["residual_displacement_overlap"]:
                continue
            if o["base"]=="rbp":
                require(0<=o["offset"] and o["offset"]+o["width"]<=FRAME[name][2],
                        "local displacement outside allocation")
                kind="frame_relative_operand"
                evidence=refs
            else:
                require(k in CHAINS and CHAINS[k][0]==name,"unreviewed candidate")
                _,kind,anchors=CHAINS[k]
                match(ins,anchors,True)
                if kind=="saved_output_argument_candidate":
                    match(ins,{0xa3cd83:"mov QWORD PTR [rbp+0x0],rcx"})
                evidence=[{"text_offset":hex(x),"instruction":ins[x]} for x in anchors]
            rows.append({"text_offset":hex(k),"operand_index":i,"instruction":ins[k],
                         "operand":o,"local_provenance":kind,"evidence":evidence,
                         "global_alias_excluded":False,"metadata_access_proven":False})
    require(sum(r["local_provenance"]=="frame_relative_operand" for r in rows)==FRAME[name][3],
            "frame candidate count mismatch")
    return rows

def self_test():
    name=roles.CONSUMER
    a,b,n,_=FRAME[name]
    good={a:f"sub rbp,{n:#x}",b:f"add rbp,{n:#x}"}
    verify_frame(name,good)
    cases=[lambda:verify_frame(name,{a:good[a]}),
           lambda:verify_frame(name,dict(good)|{a+1:"mov ebp,eax"}),
           lambda:verify_frame(name,dict(good)|{b:"add rbp,0x20"}),
           lambda:match({1:"mov rax,rbx",2:"nop",3:"mov rcx,rax"},
                        {1:"mov rax,rbx",3:"mov rcx,rax"},True),
           lambda:match({1:"mov rax,rbx"},{1:"mov rax,rdx"})]
    for case in cases:
        try:
            case()
        except Refusal:
            continue
        raise AssertionError("invalid evidence accepted")
    triage.self_test()
    print("NVDRIVER_NVI3_0A3D3B_SELF_TEST=PASS negative_cases=5 prior_tests_replayed=true")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    for n in ("rm-object","scoped-parity-json","trace-json","region-json","triage-json","json-out"):
        p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    if a.self_test:
        self_test()
        return
    require(all((a.rm_object,a.scoped_parity_json,a.trace_json,a.region_json,a.triage_json,a.json_out)),
            "missing input")
    require(not a.json_out.exists(),"output exists")
    prior=load(a.triage_json)
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
    with tempfile.TemporaryDirectory(prefix="nvdriver-alias-ledger-") as tmp:
        tmp=Path(tmp)
        frozen=tmp/"reference.o"
        frozen.write_bytes(source)
        fresh=tmp/"triage.json"
        subprocess.run([sys.executable,str(Path(triage.__file__).resolve()),
            "--rm-object",str(frozen),"--scoped-parity-json",str(a.scoped_parity_json.resolve()),
            "--trace-json",str(a.trace_json.resolve()),"--region-json",str(a.region_json.resolve()),
            "--json-out",str(fresh)],check=True,timeout=600)
        replay=load(fresh)
        require(canonical(prior)==canonical(replay),"triage replay mismatch")
        records={}
        for name,size in triage.SIZES.items():
            start=int(replay["symbols"][name]["text_offset"],16)
            raw=subprocess.run(["objdump","-dr","-M","intel","--no-show-raw-insn",
                f"--start-address={start}",f"--stop-address={start+size}","-j",".text",str(frozen)],
                capture_output=True,text=True,check=True,timeout=90)
            ins,rel=roles.parse_disassembly(raw.stdout)
            scan=triage.scan(ins,rel,start,size)
            require(canonical(scan)==canonical(replay["scans"][name]),"scan mismatch")
            records[name]=ledger(name,ins,scan)
    counts=Counter(r["local_provenance"] for rows in records.values() for r in rows)
    require(counts=={"frame_relative_operand":49,"nested_pointer_chain":3,
                     "saved_output_argument_candidate":2},"ledger coverage mismatch")
    require({int(r["text_offset"],16) for rows in records.values() for r in rows
             if r["local_provenance"]!="frame_relative_operand"}==set(CHAINS),"chain coverage mismatch")
    report={"schema":"nvdriver.gp104.residual-local-provenance.v1","chip":"gp104",
            "source_sha256":DIGEST,"scoped_parity_contract_sha256":triage.trace.PARITY,
            "triage_sha256":sha(canonical(replay)),"triage_replayed":True,
            "candidate_count":54,"local_provenance_counts":dict(counts),"records":records,
            "residual_fields":replay["residual_fields"],"global_alias_exclusions":0,
            "new_proven_metadata_accesses":0,"explicit_rbp_inventory_verified":True,
            "scope":"local syntax and selected contiguous instruction chains only",
            "rust_exact_object_parity":True,"alias_closure":False,"dataflow_closure":False,
            "residual_semantics_complete":False,"boundary_policy_validated":False,
            "region_schema_validated":False,"metadata_semantics_complete":False,
            "consumer_execution_validated":False,"runtime_integration":False,
            "catalog_qualified":False,"pmu_policy_validated":False,
            "signature_authentication":False,"admission":"BLOCKED",
            **dict.fromkeys(roles.CLOSED_FALSE,False)}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print("NVDRIVER_NVI3_0A3D3B_LOCAL_PROVENANCE=PASS candidates=54 frame=49 nested=3 "
          "output_argument=2 global_exclusions=0 residual_unknown=3 alias_closure=false firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3D3B_LOCAL_PROVENANCE=REFUSED reason={e}")

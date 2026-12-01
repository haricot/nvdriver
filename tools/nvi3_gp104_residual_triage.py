#!/usr/bin/env python3
"""Static triage of residual metadata fields. Operand candidates are not proven aliases."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import nvi3_gp104_metadata_trace as trace
import nvi3_gp104_region_evidence as region
import nvi3_gp104_acr_role_oracle as roles
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, require, sha, Refusal
from nvi3_gp104_exact_object_parity import canonical, load

RESIDUAL=(16,28,32)
SIZES={roles.CONSUMER:2386,roles.WORD_CONSUMER:277,"_nv016905rm":4454}
WIDTH={"BYTE":1,"WORD":2,"DWORD":4,"QWORD":8,"TBYTE":10,"XMMWORD":16,
       "OWORD":16,"YMMWORD":32,"ZMMWORD":64}
MEM=re.compile(r"(?:(BYTE|WORD|DWORD|QWORD|TBYTE|XMMWORD|OWORD|YMMWORD|ZMMWORD)\s+PTR\s+)?\[(.*?)\]",re.I)
SIMPLE=re.compile(r"([a-z][a-z0-9]*)(?:([+-])(0x[0-9a-f]+|[0-9]+))?$",re.I)

def operands(instruction):
    result=[]
    for m in MEM.finditer(instruction):
        width=WIDTH.get((m[1] or "").upper())
        expr=re.sub(r"\s+","",m[2].lower())
        simple=SIMPLE.fullmatch(expr)
        offset=None
        base=None
        if simple:
            base= simple[1]
            offset=int(simple[3],0) if simple[3] else 0
            if simple[2]=="-":
                offset=-offset
        overlap=[k for k in RESIDUAL if width is not None and offset is not None
                 and offset<k+4 and k<offset+width]
        result.append({"expression":expr,"width":width,"base":base,"offset":offset,
                       "residual_displacement_overlap":overlap})
    return result

def scan(ins,rel,start,size):
    require(start in ins and all(start<=k<start+size for k in ins),"symbol instruction range")
    memory=[]
    control=[]
    for k,v in sorted(ins.items()):
        op=v.split()[0].lower()
        mem=operands(v)
        if mem:
            memory.append({"text_offset":hex(k),"instruction":v,"operands":mem})
        if op.startswith(("call","j","loop","ret")):
            control.append({"text_offset":hex(k),"instruction":v,
                            "relocations":[{"text_offset":hex(r),"record":row}
                                           for r,row in sorted(rel.items()) if k<r<min(
                                               (x for x in ins if x>k),default=start+size)]})
    return {"instruction_count":len(ins),"memory_sites":memory,"control_sites":control,
            "instruction_inventory_sha256":sha(canonical([[k,v] for k,v in sorted(ins.items())]))}

def partition(words):
    require(len(words)==9 and [int(w["offset"],16) for w in words]==list(range(0,36,4)),
            "word coverage mismatch")
    require(tuple(int(w["offset"],16) for w in words if not w["consumer_read_observed"])==RESIDUAL,
            "residual partition mismatch")
    return [{"offset":hex(k),"classification":"unknown_no_selected_read_evidence",
             "unused_proven":False,"reserved_proven":False,"semantic_role_proven":False}
            for k in RESIDUAL]

def self_test():
    fixtures=[
        ("mov eax,DWORD PTR [rdx+0x10]",[16]),
        ("mov rax,QWORD PTR [rdx+0x18]",[28]),
        ("mov rax,QWORD PTR [rdx+0x1c]",[28,32]),
        ("mov eax,DWORD PTR [rdx+0x8]",[]),
        ("mov eax,DWORD PTR [rdx+rcx*4]",[]),
        ("lea rax,[rdx+0x20]",[]),
        ("mov eax,DWORD PTR [rbp-0x10]",[]),
        ("movdqu xmm0,XMMWORD PTR [rax+0x10]",[16,28]),
    ]
    for ins,want in fixtures:
        require(operands(ins)[0]["residual_displacement_overlap"]==want,"operand fixture")
    words=trace.map_evidence()
    require(len(partition(words))==3,"partition fixture")
    cases=[words[:-1],words[::-1], [dict(w,consumer_read_observed=True) for w in words]]
    for bad in cases:
        try:
            partition(bad)
        except Refusal:
            continue
        raise AssertionError("invalid partition accepted")
    region.self_test()
    print("NVDRIVER_NVI3_0A3D3_SELF_TEST=PASS operand_cases=8 partition_negative_cases=3 prior_negative_cases=27")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    for n in ("rm-object","scoped-parity-json","trace-json","region-json","json-out"):
        p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    if a.self_test:
        self_test()
        return
    require(all((a.rm_object,a.scoped_parity_json,a.trace_json,a.region_json,a.json_out)),"missing input")
    require(not a.json_out.exists(),"output exists")
    prior=load(a.region_json)
    trace_doc=load(a.trace_json)
    trace.check_contract(load(a.scoped_parity_json))
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
    with tempfile.TemporaryDirectory(prefix="nvdriver-residual-triage-") as tmp:
        tmp=Path(tmp)
        frozen=tmp/"reference.o"
        frozen.write_bytes(source)
        fresh=tmp/"region.json"
        subprocess.run([sys.executable,str(Path(region.__file__).resolve()),
            "--rm-object",str(frozen),"--scoped-parity-json",str(a.scoped_parity_json.resolve()),
            "--trace-json",str(a.trace_json.resolve()),"--json-out",str(fresh)],
            check=True,timeout=420)
        replay=load(fresh)
        require(canonical(prior)==canonical(replay),"region replay mismatch")
        require(replay["trace_sha256"]==sha(canonical(trace_doc)),"trace identity mismatch")
        symbols=roles.static_contract(source,frozen)
        scans={}
        for name,size in SIZES.items():
            require(symbols[name]["size"]==size,"symbol size mismatch")
            start=int(symbols[name]["text_offset"],16)
            raw=subprocess.run(["objdump","-dr","-M","intel","--no-show-raw-insn",
                f"--start-address={start}",f"--stop-address={start+size}","-j",".text",str(frozen)],
                capture_output=True,text=True,check=True,timeout=90)
            ins,rel=roles.parse_disassembly(raw.stdout)
            scans[name]=scan(ins,rel,start,size)
    fields=partition(trace_doc["words"])
    candidates=sum(bool(o["residual_displacement_overlap"]) for s in scans.values()
                   for m in s["memory_sites"] for o in m["operands"])
    report={"schema":"nvdriver.gp104.residual-triage.v1","chip":"gp104",
            "source_sha256":DIGEST,"scoped_parity_contract_sha256":trace.PARITY,
            "region_evidence_sha256":sha(canonical(replay)),"region_replayed":True,
            "symbols":symbols,"symbol_bytes":sum(SIZES.values()),"scans":scans,
            "residual_fields":fields,"displacement_candidates":candidates,
            "candidate_scope":"syntactic operand overlap only; base identity, access direction and reachability not established",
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
    print(f"NVDRIVER_NVI3_0A3D3_RESIDUAL_TRIAGE=PASS symbols=3 symbol_bytes={sum(SIZES.values())} "
          f"displacement_candidates={candidates} residual_unknown=3 region_replayed=true "
          "alias_closure=false metadata_semantics_complete=false firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3D3_RESIDUAL_TRIAGE=REFUSED reason={e}")

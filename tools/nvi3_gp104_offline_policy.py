#!/usr/bin/env python3
"""Exhaustive offline boundary-policy comparison. Never issues an admission token."""
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import nvi3_gp104_consumer_boundary_audit as boundary
from nvi3_gp104_exact_object_parity import canonical, load
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, require, sha, Refusal

BOUNDARY="5859146efd77e9aa6649031cfac974326ea90411d6937c468f3d29424763ff1f"
RUST_SOURCE="7ad21dd6232ae02483d04cd195f79961a70f6b68c651b0678a50dd6ee69b52e4"
# Independent ordered specification: do not derive expected bit order from Rust
# or the previous packet builder.
SPEC=(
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
)
FALSE_FIELDS=(*boundary.platform.deps.FALSE_FIELDS,"transitive_dependency_closure",
              "platform_policy_validated","public_rm_equivalence_proven",
              "automatic_cross_chip_substitution_authorized")
TRUE_FIELDS=("platform_evidence_replayed","real_blocker_parity","offline_boundary_contract_validated",
             "all_claimed_still_blocked","rust_exact_object_parity","real_metadata_rust_relation_parity")
OUTPUT=re.compile(rb"decision=BLOCKED missing_count=([0-9]+) missing_mask=(0x[0-9a-f]{3}) reason=(missing_evidence|offline_only)\n")

def validate_body(c):
    require(c["schema"]=="nvdriver.gp104.consumer-boundary.v1" and c["chip"]=="gp104"
            and c["source_sha256"]==DIGEST and c["admission"]=="BLOCKED",
            "boundary identity mismatch")
    require((c["platform_contract_sha256"],c["dependency_inventory_sha256"],
             c["final_region_contract_sha256"],c["rust_source_sha256"])==
            (boundary.PLATFORM,boundary.DEPENDENCY,boundary.platform.deps.FINAL,RUST_SOURCE),
            "boundary provenance mismatch")
    require(all(c.get(k) is True for k in TRUE_FIELDS),"boundary guarantee absent")
    require(all(c.get(k) is False for k in FALSE_FIELDS),"boundary scope overclaim")
    rows=[{"requirement":name,"evidence_field":field,"satisfied":False} for name,field in SPEC]
    require(canonical(c["requirements"])==canonical(rows),"requirement order or state mismatch")
    require(tuple(c[k] for k in ("requirement_count","missing_count","missing_mask",
             "rust_tests","synthetic_cli_vectors","malformed_packets","report_negative_cases"))
            ==(10,10,"0x3ff",8,12,5,27),"boundary coverage mismatch")

def check_document(doc):
    c=doc["contract"]
    require(sha(canonical(c))==doc["contract_sha256"]==BOUNDARY,"boundary digest mismatch")
    validate_body(c)
    return c

def report_negatives(c):
    mutations=[dict(c,**{k:True}) for k in FALSE_FIELDS]
    mutations.extend(dict(c,**{k:False}) for k in TRUE_FIELDS)
    for i in range(10):
        bad=copy.deepcopy(c)
        bad["requirements"][i]["satisfied"]=True
        mutations.append(bad)
    rows=c["requirements"]
    mutations.extend(dict(c,requirements=x) for x in (rows[:-1],rows[::-1],rows+[rows[0]]))
    mutations.extend((dict(c,chip="gp106"),dict(c,admission="ADMITTED"),
                      dict(c,missing_mask="0x000"),dict(c,rust_source_sha256="0"*64)))
    for bad in mutations:
        try:
            validate_body(bad)
        except Refusal:
            continue
        raise AssertionError("altered boundary body accepted")
    return len(mutations)

def packet(claimed):
    return "".join(f"{name}={(claimed>>i)&1}\n" for i,(name,_) in enumerate(SPEC)).encode("ascii")

def evaluate(cli,claimed):
    r=subprocess.run([str(cli)],input=packet(claimed),capture_output=True,timeout=15)
    m=OUTPUT.fullmatch(r.stdout)
    require(r.returncode==0 and not r.stderr and m is not None,"native output refused")
    actual=(int(m[1]),int(m[2],16),m[3].decode("ascii"))
    missing=1023-claimed
    expected=(bin(missing).count("1"),missing,"missing_evidence" if missing else "offline_only")
    require(actual==expected,"native state mismatch")
    return actual

def exhaustive(cli):
    rows=[evaluate(cli,state) for state in range(1024)]
    distribution=Counter(r[0] for r in rows)
    require([distribution[i] for i in range(11)]==[1,10,45,120,210,252,210,120,45,10,1],
            "state coverage distribution mismatch")
    transitions=0
    for claimed,(count,mask,_) in enumerate(rows):
        for i in range(10):
            other=claimed^(1<<i)
            new_count,new_mask,_=rows[other]
            delta=1 if claimed&(1<<i) else -1
            require(new_mask==mask^(1<<i) and new_count==count+delta,
                    "single-bit relation mismatch")
            transitions+=1
    require(transitions==10240,"transition coverage")
    return {"states":len(rows),"directed_single_bit_relations":transitions,
            "missing_evidence_decisions":sum(r[2]=="missing_evidence" for r in rows),
            "offline_only_decisions":sum(r[2]=="offline_only" for r in rows),
            "blocked_decisions":len(rows),"admitted_decisions":0,
            "missing_count_distribution":[distribution[i] for i in range(11)],
            "state_table_sha256":sha(canonical(rows))}

def malformed_tests(cli):
    lines=packet(0).splitlines(keepends=True)
    cases=[]
    for i,line in enumerate(lines):
        cases.append(b"".join(lines[:i]+lines[i+1:]))
        cases.append(b"".join(lines[:i]+[line]+lines[i:]))
        cases.append(b"".join(lines[:i]+[line.replace(b"=0",b"=2")]+lines[i+1:]))
        cases.append(b"".join(lines[:i]+[b"unknown_"+line]+lines[i+1:]))
    for i in range(9):
        swapped=lines[:]
        swapped[i],swapped[i+1]=swapped[i+1],swapped[i]
        cases.append(b"".join(swapped))
    good=packet(0)
    cases.extend((b"",good[:-1],good+b"\n",good.replace(b"\n",b"\r\n"),b"x"*1025))
    require(len(cases)==len(set(cases))==54,"malformed fixture coverage")
    for bad in cases:
        r=subprocess.run([str(cli)],input=bad,capture_output=True,timeout=15)
        require(r.returncode==1 and not r.stdout and r.stderr==b"boundary packet refused\n",
                "malformed packet not explicitly refused")
    return len(cases)

def qualify(tmp):
    require(tuple(boundary.platform.POLICY)==SPEC,"upstream policy order changed")
    cli,rust_sha=boundary.compile_and_test(tmp)
    require(rust_sha==RUST_SOURCE,"native source changed")
    result=exhaustive(cli)
    result["malformed_packets_refused"]=malformed_tests(cli)
    print("NVDRIVER_NVI3_0A3E4_EXHAUSTIVE=PASS states=1024 transitions=10240 blocked=1024 "
          "offline_only=1 malformed_packets=54")
    return result,rust_sha

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    names=("rm-object","final-region-json","triage-json","dependency-json","platform-json","boundary-json")
    for n in (*names,"json-out"):
        p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="nvdriver-offline-policy-") as tmp:
        tmp=Path(tmp)
        if a.self_test:
            qualify(tmp)
            print("NVDRIVER_NVI3_0A3E4_SELF_TEST=PASS rust_tests=8")
            return
        require(all(getattr(a,n.replace("-","_")) for n in (*names,"json-out")),"missing input")
        require(not a.json_out.exists(),"output exists")
        prior=load(a.boundary_json)
        check_document(prior)
        with a.rm_object.open("rb") as f:
            source=f.read(MAX_OBJECT+1)
        require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
        frozen=tmp/"reference.o"
        frozen.write_bytes(source)
        fresh_path=tmp/"boundary.json"
        args=[sys.executable,str(Path(boundary.__file__).resolve()),"--rm-object",str(frozen)]
        for n in names[1:-1]:
            args.extend(["--"+n,str(getattr(a,n.replace("-","_")).resolve())])
        subprocess.run(args+["--json-out",str(fresh_path)],check=True,timeout=900)
        fresh=load(fresh_path)
        require(canonical(prior)==canonical(fresh),"boundary replay mismatch")
        c=check_document(fresh)
        negatives=report_negatives(c)
        result,rust_sha=qualify(tmp)
    body={"schema":"nvdriver.gp104.offline-policy-oracle.v1","chip":"gp104",
          "source_sha256":DIGEST,"boundary_contract_sha256":BOUNDARY,
          "platform_contract_sha256":boundary.PLATFORM,
          "dependency_inventory_sha256":boundary.DEPENDENCY,
          "final_region_contract_sha256":boundary.platform.deps.FINAL,
          "rust_source_sha256":rust_sha,"boundary_replayed":True,
          "requirements":c["requirements"],"requirement_count":10,
          "real_missing_mask":"0x3ff","real_missing_count":10,
          **result,"report_negative_cases":negatives,
          "offline_policy_exhaustive_validated":True,"offline_boundary_contract_validated":True,
          "all_claimed_still_blocked":True,"rust_exact_object_parity":True,
          "real_metadata_rust_relation_parity":True,
          "scope":"exhaustive ten-bit declaration model and adjacent-state relations; not a runtime state machine",
          "admission":"BLOCKED",**dict.fromkeys(FALSE_FIELDS,False)}
    report={"contract":body,"contract_sha256":sha(canonical(body))}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A3E4_OFFLINE_POLICY=PASS states=1024 transitions=10240 blocked=1024 "
          f"malformed_packets=54 report_negative_cases={negatives} boundary_replayed=true "
          "platform_policy_validated=false admission=BLOCKED firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3E4_OFFLINE_POLICY=REFUSED reason={e}")

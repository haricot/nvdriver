#!/usr/bin/env python3
"""Close the offline consumer qualification, not consumer execution or admission."""
import argparse
import copy
import itertools
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile

import nvi3_gp104_offline_policy as policy
from nvi3_gp104_exact_object_parity import canonical, load
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, require, sha, Refusal

POLICY="e56e6da307a189d2322ea18d9b3d6541fb8e7f7e2c813910e1155ea33af229cc"
TABLE="c78a3fcd9e9cfb81b425079dd92c9afe0d363e666fd895bf850fe5caf0459011"
TRUE_FIELDS=("boundary_replayed","offline_policy_exhaustive_validated",
             "offline_boundary_contract_validated","all_claimed_still_blocked",
             "rust_exact_object_parity","real_metadata_rust_relation_parity")
FALSE_FIELDS=policy.FALSE_FIELDS
NEXT_EVIDENCE={
    "exact_chip":"Read-only runtime identity tied to the exact device and qualified profile",
    "catalog":"Exact-chip catalog provenance and verified object identity at the runtime boundary",
    "role_semantics":"Independent evidence for required roles and their actual consumer use",
    "metadata":"Evidence for required region semantics and explicit treatment of opaque fields",
    "consumer_dependencies":"Resolved dependency and side-effect boundaries, including indirect calls",
    "consumer_execution":"Qualified consumer behavior with controlled inputs and observable results",
    "platform_policy":"Original platform selection and rejection evidence for the exact chip",
    "pmu_policy":"Platform-specific PMU policy evidence beyond synthetic selection",
    "authentication":"Evidence from the original hardware authentication mechanism",
    "runtime_integration":"Qualified runtime wiring, error handling and lifecycle evidence",
}
COUNTS={"requirement_count":10,"real_missing_count":10,"states":1024,
        "directed_single_bit_relations":10240,"missing_evidence_decisions":1023,
        "offline_only_decisions":1,"blocked_decisions":1024,"admitted_decisions":0,
        "malformed_packets_refused":54,"report_negative_cases":45}
LINKS={"source_sha256":DIGEST,"boundary_contract_sha256":policy.BOUNDARY,
       "platform_contract_sha256":policy.boundary.PLATFORM,
       "dependency_inventory_sha256":policy.boundary.DEPENDENCY,
       "final_region_contract_sha256":policy.boundary.platform.deps.FINAL,
       "rust_source_sha256":policy.RUST_SOURCE}

def independent_table():
    # Product enumerates the highest bit first; reverse the tuple for bit zero.
    rows=[]
    for bits in itertools.product((False,True),repeat=10):
        missing=[i for i,claimed in enumerate(reversed(bits)) if not claimed]
        mask=sum(2**i for i in missing)
        rows.append([len(missing),mask,"missing_evidence" if missing else "offline_only"])
    digest=sha(canonical(rows))
    require(digest==TABLE,"independent table digest mismatch")
    return digest

def validate_body(c):
    require(c.get("schema")=="nvdriver.gp104.offline-policy-oracle.v1"
            and c.get("chip")=="gp104" and c.get("admission")=="BLOCKED",
            "policy identity mismatch")
    require(all(c.get(k)==v for k,v in LINKS.items()),"evidence chain mismatch")
    require(all(c.get(k) is True for k in TRUE_FIELDS),"missing offline guarantee")
    require(all(c.get(k) is False for k in FALSE_FIELDS),"scope overclaim")
    require(all(type(c.get(k)) is int and c[k]==v for k,v in COUNTS.items()),
            "policy coverage mismatch")
    require(c.get("real_missing_mask")=="0x3ff"
            and c.get("state_table_sha256")==TABLE,"state identity mismatch")
    require(canonical(c.get("missing_count_distribution"))==
            canonical([math.comb(10,k) for k in range(11)]),"distribution mismatch")
    expected=[{"requirement":name,"evidence_field":field,"satisfied":False}
              for name,field in policy.SPEC]
    require(canonical(c.get("requirements"))==canonical(expected),"requirement mismatch")
    require(c.get("scope")=="exhaustive ten-bit declaration model and adjacent-state relations; not a runtime state machine",
            "scope mismatch")
    return expected

def validate_document(doc):
    require(isinstance(doc,dict) and set(doc)=={"contract","contract_sha256"},"document shape")
    c=doc["contract"]
    require(isinstance(c,dict),"contract shape")
    require(sha(canonical(c))==doc["contract_sha256"]==POLICY,"policy digest mismatch")
    return validate_body(c)

def negative_tests(c):
    cases=[dict(c,**{k:True}) for k in FALSE_FIELDS]
    cases.extend(dict(c,**{k:False}) for k in TRUE_FIELDS)
    cases.extend(dict(c,**{k:"0"*64}) for k in LINKS)
    cases.extend(dict(c,**{k:v+1}) for k,v in COUNTS.items())
    for i in range(10):
        bad=copy.deepcopy(c)
        bad["requirements"][i]["satisfied"]=True
        cases.append(bad)
    rows=c["requirements"]
    cases.extend(dict(c,requirements=x) for x in (rows[:-1],rows[::-1],rows+[rows[0]]))
    cases.extend((dict(c,chip="gp106"),dict(c,admission="ADMITTED"),
                  dict(c,real_missing_mask="0x000"),dict(c,state_table_sha256="0"*64),
                  dict(c,missing_count_distribution=[1024]+[0]*10),
                  dict(c,scope="runtime qualified"),dict(c,admitted_decisions=True)))
    for bad in cases:
        # Semantic check independent of the pinned digest.
        try:
            validate_body(bad)
        except Refusal:
            pass
        else:
            raise AssertionError("altered policy body accepted")
        # A recomputed digest does not authorize an altered contract.
        try:
            validate_document({"contract":bad,"contract_sha256":sha(canonical(bad))})
        except Refusal:
            continue
        raise AssertionError("rehashed alteration accepted")
    return len(cases)

def handoff(rows):
    require(len(rows)==10 and {r["requirement"] for r in rows}==set(NEXT_EVIDENCE),
            "handoff coverage mismatch")
    return [dict(r,required_next_evidence=NEXT_EVIDENCE[r["requirement"]],
                 status="UNESTABLISHED") for r in rows]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    names=("rm-object","final-region-json","triage-json","dependency-json",
           "platform-json","boundary-json","offline-policy-json")
    for n in (*names,"json-out"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    require(not a.json_out.exists(),"output exists")
    prior=load(a.offline_policy_json)
    rows=validate_document(prior)
    table=independent_table()
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
    with tempfile.TemporaryDirectory(prefix="nvdriver-consumer-final-") as tmp:
        tmp=Path(tmp)
        frozen=tmp/"reference.o"
        frozen.write_bytes(source)
        fresh_path=tmp/"offline-policy.json"
        args=[sys.executable,str(Path(policy.__file__).resolve()),"--rm-object",str(frozen)]
        for n in names[1:-1]:
            args.extend(["--"+n,str(getattr(a,n.replace("-","_")).resolve())])
        subprocess.run(args+["--json-out",str(fresh_path)],check=True,timeout=1200)
        fresh=load(fresh_path)
        require(canonical(prior)==canonical(fresh),"offline policy replay mismatch")
        require(canonical(rows)==canonical(validate_document(fresh)),"replayed requirement mismatch")
        negatives=negative_tests(fresh["contract"])
    blockers=handoff(rows)
    body={"schema":"nvdriver.gp104.scoped-consumer-qualification.v1","chip":"gp104",
          **LINKS,"offline_policy_contract_sha256":POLICY,"offline_policy_replayed":True,
          "independent_state_table_sha256":table,"independent_state_table_match":True,
          **COUNTS,"real_missing_mask":"0x3ff","blockers":blockers,"blocker_count":len(blockers),
          "final_report_negative_cases":negatives,
          "final_rehashed_report_negative_cases":negatives,
          "scoped_offline_consumer_qualification_validated":True,
          "runtime_handoff_ledger_validated":True,
          "runtime_admission_gate_implemented":False,
          "runtime_ready":False,"admission":"BLOCKED",
          "scope":"fixed-reference static dependency inventory, evidence ledger and offline declaration model only",
          **dict.fromkeys(TRUE_FIELDS,True),**dict.fromkeys(FALSE_FIELDS,False)}
    report={"contract":body,"contract_sha256":sha(canonical(body))}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A3E5_SCOPED_CONSUMER=PASS states=1024 transitions=10240 "
          f"blockers=10 report_negative_cases={negatives} rehashed_negative_cases={negatives} "
          "offline_policy_replayed=true independent_table_match=true runtime_ready=false "
          "consumer_execution_validated=false admission=BLOCKED firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3E5_SCOPED_CONSUMER=REFUSED reason={e}")

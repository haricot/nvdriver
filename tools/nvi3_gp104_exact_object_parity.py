#!/usr/bin/env python3
"""Replay independent Python and Rust GP104 inventories on one verified snapshot.
Scoped exact-object parity means descriptor/accounting/digest equality, not admission.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from nvi3_gp104_firmware_provenance import inventory, MAX_OBJECT, sha, DIGEST, require
from nvi3_gp104_integrity_parity import CONTRACT

LOCK = "c494374c7dc270fc99b9085039bd97a63e49179b79db99ed449f5855e365401c"

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")

def load(path):
    def unique(pairs):
        d = {}
        for k,v in pairs:
            require(k not in d, "duplicate JSON key")
            d[k]=v
        return d
    return json.loads(path.read_text(), object_pairs_hook=unique)

def project(r):
    return tuple(int(r[k],16) for k in ("tag","descriptor","storage","flags")) + (
        r["decoded_size"], r["stored_bytes"], r["produced"], r["consumed"],
        r["stored_bytes"]-r["consumed"], r["stored_sha256"], r["decoded_prefix_sha256"])

def parse_native(stdout):
    lines=stdout.splitlines()
    require(len(lines)==7 and lines[0]=="SOURCE_SHA256 "+DIGEST,"native source or coverage mismatch")
    rows=[]
    for line in lines[1:]:
        f=line.split()
        require(len(f)==11,"native row shape")
        rows.append(tuple(int(x,16) for x in f[:4])+tuple(int(x) for x in f[4:9])+tuple(f[9:]))
    return rows

def compare(expected, actual):
    require(len(expected)==len(actual)==6,"object count")
    require(len({r[0] for r in expected})==6 and len({r[1] for r in expected})==6,"duplicate identity")
    require(expected==actual,"exact object mismatch")
    require(all(r[4]==r[6] and r[5]==r[7]+r[8] for r in actual),"size accounting")
    require([r[8] for r in actual if r[3]&1]==[8,8],"compressed residuals")
    require([r[8] for r in actual if not r[3]&1]==[0,0,0,0],"raw residuals")

def self_test():
    from nvi3_gp104_firmware_provenance import Refusal
    good=[(i,i+100,i+200,1 if i<2 else 0,4,12 if i<2 else 4,4,4,8 if i<2 else 0,
           "a"*64,"b"*64) for i in range(6)]
    compare(good,good)
    cases=[good[:-1],good[::-1],good[:1]+good[:1]+good[2:]]
    for field in range(11):
        row=list(good[0])
        row[field]=row[field]+1 if isinstance(row[field],int) else "c"*64
        cases.append([tuple(row)]+good[1:])
    for bad in cases:
        try:
            compare(good,bad)
        except Refusal:
            continue
        raise AssertionError("altered row accepted")
    print(f"NVDRIVER_NVI3_0A3C4_SELF_TEST=PASS negative_cases={len(cases)} synthetic=true")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    for n in ("rm-object","provenance-json","decoder","cargo-lock","json-out"):
        p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    if a.self_test:
        self_test()
        return
    require(all((a.rm_object,a.provenance_json,a.decoder,a.cargo_lock,a.json_out)),"missing paths")
    require(not a.json_out.exists(),"output exists")
    require(sha(a.cargo_lock.read_bytes())==LOCK,"local audit lock differs from recorded 3c.3 lock")
    doc=load(a.provenance_json)
    c=doc["contract"]
    require(sha(canonical(c))==doc["contract_sha256"]==CONTRACT,"contract mismatch")
    require(c["chip"]=="gp104" and c["source_sha256"]==DIGEST and c["admission"]=="BLOCKED"
            and c["firmware_admitted"] is False and c["catalog_qualified"] is False,"contract scope")
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"reference mismatch")
    fresh=inventory(source,"gp104")
    require(sha(canonical(fresh))==c["candidate_inventory_sha256"],"fresh inventory digest mismatch")
    require(canonical(fresh["records"])==canonical(c["records"]),"fresh inventory records mismatch")
    expected=[project(r) for r in fresh["records"]]
    with tempfile.TemporaryDirectory(prefix="nvdriver-exact-parity-") as tmp:
        frozen=Path(tmp)/"reference.o"
        frozen.write_bytes(source)
        result=subprocess.run([str(a.decoder.resolve()),"--integrity",str(frozen)],
                              capture_output=True,text=True,check=True,timeout=120)
    actual=parse_native(result.stdout)
    compare(expected,actual)
    keys=("tag","descriptor","storage","flags","decoded_size","stored_bytes",
          "produced","consumed","residual","stored_sha256","decoded_prefix_sha256")
    report={"chip":"gp104","source_sha256":DIGEST,"provenance_contract_sha256":CONTRACT,
            "candidate_inventory_sha256":sha(canonical(fresh)),
            "cargo_lock_sha256":LOCK,"objects":6,"fields_per_object":11,"field_matches":66,
            "descriptor_matches":6,"produced_matches":6,"consumed_matches":6,
            "stored_digest_matches":6,"decoded_digest_matches":6,"residual_bytes":16,
            "python_inventory_replayed":True,"rust_source_digest_verified":True,
            "object_digests_verified":True,"rust_exact_object_parity":True,
            "scope":"fixed-reference descriptor, accounting and SHA-256 parity; no direct byte comparison",
            "records":[dict(zip(keys,r)) for r in actual],
            "catalog_qualified":False,"runtime_chip_identity_verified":False,
            "metadata_semantics_complete":False,"consumer_execution_validated":False,
            "pmu_policy_validated":False,"runtime_integration":False,
            "hardware_authenticated":False,"firmware_admitted":False,"payload_exported":False}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    for r in actual:
        print(f"TAG={r[0]:#x} fields=11 parity=PASS")
    print("NVDRIVER_NVI3_0A3C4_EXACT_OBJECT_PARITY=PASS chip=gp104 objects=6 field_matches=66 "
          "python_inventory_replayed=true stored_digest_matches=6 decoded_digest_matches=6 "
          "rust_exact_object_parity=true firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3C4_EXACT_OBJECT_PARITY=REFUSED reason={e}")

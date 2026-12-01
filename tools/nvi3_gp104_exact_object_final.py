#!/usr/bin/env python3
"""Final offline parity evidence gate. Never admits firmware or authenticates hardware."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import nvi3_gp104_exact_object_parity as parity
from nvi3_gp104_firmware_provenance import require, Refusal, sha, DIGEST, MAX_OBJECT

FALSE_FIELDS = (
    "catalog_qualified", "runtime_chip_identity_verified",
    "metadata_semantics_complete", "consumer_execution_validated",
    "pmu_policy_validated", "runtime_integration", "hardware_authenticated",
    "firmware_admitted", "payload_exported",
)
TRUE_FIELDS = (
    "python_inventory_replayed", "rust_source_digest_verified",
    "object_digests_verified", "rust_exact_object_parity",
)
COUNTS = dict(objects=6, fields_per_object=11, field_matches=66,
              descriptor_matches=6, produced_matches=6, consumed_matches=6,
              stored_digest_matches=6, decoded_digest_matches=6, residual_bytes=16)
KEYS = ("tag","descriptor","storage","flags","decoded_size","stored_bytes",
        "produced","consumed","residual","stored_sha256","decoded_prefix_sha256")
SCOPE = "fixed-reference descriptor, accounting and SHA-256 parity; no direct byte comparison"

def validate(previous, fresh):
    require(parity.canonical(previous)==parity.canonical(fresh),"prior report differs from replay")
    require(fresh["chip"]=="gp104" and fresh["source_sha256"]==DIGEST
            and fresh["provenance_contract_sha256"]==parity.CONTRACT
            and fresh["cargo_lock_sha256"]==parity.LOCK
            and fresh["candidate_inventory_sha256"]==
            "ce06898e0fd1b98613e0146ccff8611cd0ecd39d64de4b236f2644dd0f3a26be",
            "identity mismatch")
    require(fresh["scope"]==SCOPE,"scope mismatch")
    require(all(fresh.get(k) is False for k in FALSE_FIELDS),"admission overclaim")
    require(all(fresh.get(k) is True for k in TRUE_FIELDS),"missing parity proof")
    require(all(type(fresh.get(k)) is int and fresh[k]==v for k,v in COUNTS.items()),"coverage mismatch")
    rows=[tuple(r[k] for k in KEYS) for r in fresh["records"]]
    parity.compare(rows,rows)
    require([r[0] for r in rows]==[0x23,0x18,0x3d,0x39,0x3b,0x3a],"tag identity")
    for r in rows:
        require(all(type(x) is int and x>=0 for x in r[:9]),"numeric field type")
        require(all(type(x) is str and len(x)==64 and all(c in "0123456789abcdef" for c in x)
                    for x in r[9:]),"digest format")
    require(sum(r[8] for r in rows)==16,"residual sum")

def negative_reports(good):
    cases=[]
    for k in FALSE_FIELDS:
        cases.append((k+"_overclaim",dict(good,**{k:True})))
    for k in TRUE_FIELDS:
        cases.append((k+"_missing",dict(good,**{k:False})))
    for k in COUNTS:
        cases.append((k+"_changed",dict(good,**{k:good[k]+1})))
    for k in ("source_sha256","provenance_contract_sha256","candidate_inventory_sha256","cargo_lock_sha256"):
        cases.append((k+"_changed",dict(good,**{k:"0"*64})))
    cases.extend([("wrong_chip",dict(good,chip="gp106")),
                  ("wrong_scope",dict(good,scope="hardware authenticated")),
                  ("missing_record",dict(good,records=good["records"][:-1])),
                  ("reordered_records",dict(good,records=good["records"][::-1])),
                  ("extra_claim",dict(good,admission="ADMITTED"))])
    for k in KEYS:
        bad=copy.deepcopy(good)
        old=bad["records"][0][k]
        bad["records"][0][k]=old+1 if type(old) is int else "0"*64
        cases.append(("record_"+k,bad))
    for name,bad in cases:
        try:
            validate(bad,good)
        except Refusal:
            continue
        raise AssertionError("accepted mutation: "+name)
    return len(cases)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("rm-object","provenance-json","decoder","cargo-lock","parity-json","json-out"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    require(not a.json_out.exists(),"output exists")
    prior=parity.load(a.parity_json)
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
    with tempfile.TemporaryDirectory(prefix="nvdriver-final-parity-") as tmp:
        tmp=Path(tmp)
        frozen=tmp/"reference.o"
        frozen.write_bytes(source)
        fresh_path=tmp/"parity.json"
        subprocess.run([sys.executable,str(Path(parity.__file__).resolve()),
            "--rm-object",str(frozen),"--provenance-json",str(a.provenance_json.resolve()),
            "--decoder",str(a.decoder.resolve()),"--cargo-lock",str(a.cargo_lock.resolve()),
            "--json-out",str(fresh_path)],check=True,timeout=240)
        fresh=parity.load(fresh_path)
        validate(prior,fresh)
        count=negative_reports(fresh)
        # Native source refusal, independently of Python's digest guard.
        # Only a temporary copy is changed; never touch the original.
        with frozen.open("r+b") as f:
            first=f.read(1)
            f.seek(0)
            f.write(bytes([first[0]^1]))
        bad=subprocess.run([str(a.decoder.resolve()),"--integrity",str(frozen)],
            capture_output=True,text=True,timeout=120)
        require(bad.returncode==1 and not bad.stdout and "SHA-256 mismatch" in bad.stderr,
                "native wrong-source refusal missing")
    body={"schema":"nvdriver.gp104.scoped-parity.v1",
          "chip":"gp104","source_sha256":DIGEST,
          "provenance_contract_sha256":parity.CONTRACT,
          "cargo_lock_sha256":parity.LOCK,
          "parity_report_sha256":sha(parity.canonical(fresh)),
          "objects":6,"field_matches":66,
          "report_negative_cases":count,"native_wrong_source_refused":True,
          "parity_replayed":True,"rust_exact_object_parity":True,
          "admission":"BLOCKED","scope":SCOPE,
          **dict.fromkeys(FALSE_FIELDS,False)}
    report={"contract":body,"contract_sha256":sha(parity.canonical(body))}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A3C5_FINAL_SCOPED_PARITY=PASS objects=6 field_matches=66 "
          f"report_negative_cases={count} native_wrong_source_refused=true "
          "rust_exact_object_parity=true admission=BLOCKED firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3C5_FINAL_SCOPED_PARITY=REFUSED reason={e}")

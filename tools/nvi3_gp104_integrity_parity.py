#!/usr/bin/env python3
"""Compare native integrity verification against the pinned 3b contract."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

SOURCE="5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
CONTRACT="9384fb40ec57df8757f959b911d6956b84c3c504a360d966f75db99b1387dec8"

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("rm-object","provenance-json","decoder","json-out"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    require(not a.json_out.exists(),"output exists")
    doc=json.loads(a.provenance_json.read_text())
    c=doc["contract"]
    canonical=json.dumps(c,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
    require(hashlib.sha256(canonical).hexdigest()==doc["contract_sha256"]==CONTRACT,"contract mismatch")
    require(c["chip"]=="gp104" and c["source_sha256"]==SOURCE and
            c["firmware_admitted"] is False and c["catalog_qualified"] is False,"contract scope")
    result=subprocess.run([str(a.decoder.resolve()),"--integrity",str(a.rm_object.resolve())],
                          capture_output=True,text=True,timeout=120)
    require(result.returncode==0,"native verification refused: "+result.stderr.strip())
    lines=result.stdout.splitlines()
    require(len(lines)==7 and lines[0]=="SOURCE_SHA256 "+SOURCE,"native source verification missing")
    expected=[]
    for r in c["records"]:
        expected.append(tuple(int(r[k],16) for k in ("tag","descriptor","storage","flags"))+
                        tuple(r[k] for k in ("decoded_size","stored_bytes","produced","consumed"))+
                        (r["stored_bytes"]-r["consumed"],r["stored_sha256"],r["decoded_prefix_sha256"]))
    actual=[]
    for line in lines[1:]:
        f=line.split()
        require(len(f)==11,"invalid native row")
        actual.append(tuple(int(x,16) for x in f[:4])+tuple(int(x) for x in f[4:9])+tuple(f[9:]))
    require(len(expected)==6 and actual==expected,"native integrity parity mismatch")
    require(sum(r[8] for r in actual)==16,"residual mismatch")
    for r in actual:
        print(f"TAG={r[0]:#x} stored_digest=PASS decoded_digest=PASS residual={r[8]}")
    report={"chip":"gp104","source_sha256":SOURCE,"provenance_contract_sha256":CONTRACT,
            "objects":6,"rust_source_digest_verified":True,"stored_digest_matches":6,
            "decoded_digest_matches":6,"residual_bytes":16,"object_digests_verified":True,
            "rust_exact_object_parity":False,"runtime_integration":False,
            "hardware_authenticated":False,"firmware_admitted":False,"payload_exported":False}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print("NVDRIVER_NVI3_0A3C3_INTEGRITY=PASS chip=gp104 objects=6 rust_source_digest_verified=true "
          "stored_digest_matches=6 decoded_digest_matches=6 residual_bytes=16 object_digests_verified=true "
          "rust_exact_object_parity=false runtime_integration=false hardware_authenticated=false firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3C3_INTEGRITY=REFUSED reason={e}")

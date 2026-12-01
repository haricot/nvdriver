#!/usr/bin/env python3
"""Compare Rust decoding accounting against the pinned GP104 provenance contract."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

SOURCE = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
CONTRACT = "9384fb40ec57df8757f959b911d6956b84c3c504a360d966f75db99b1387dec8"

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("rm-object", "provenance-json", "decoder", "json-out"):
        p.add_argument("--"+name, type=Path, required=True)
    a = p.parse_args()
    require(not a.json_out.exists(), "output exists")
    with a.rm_object.open("rb") as f:
        source = f.read(256*1024*1024+1)
    require(len(source)<=256*1024*1024 and hashlib.sha256(source).hexdigest()==SOURCE,
            "source mismatch")
    doc=json.loads(a.provenance_json.read_text())
    c=doc["contract"]
    canonical=json.dumps(c,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
    require(hashlib.sha256(canonical).hexdigest()==doc["contract_sha256"]==CONTRACT,
            "contract mismatch")
    require(c["chip"]=="gp104" and c["source_sha256"]==SOURCE and
            c["firmware_admitted"] is False and c["catalog_qualified"] is False,
            "contract scope")
    expected=[]
    for r in c["records"]:
        expected.append(tuple(int(r[k],16) for k in ("tag","descriptor","storage","flags"))+
                        tuple(r[k] for k in ("decoded_size","stored_bytes","produced","consumed"))+
                        (r["stored_bytes"]-r["consumed"],))
    with tempfile.TemporaryDirectory(prefix="nvdriver-decode-") as tmp:
        frozen=Path(tmp)/"reference.o"
        frozen.write_bytes(source)
        result=subprocess.run([str(a.decoder.resolve()),str(frozen)],capture_output=True,
                              text=True,check=True,timeout=120)
    actual=[]
    for line in result.stdout.splitlines():
        fields=line.split()
        require(len(fields)==9,"invalid reader row")
        actual.append(tuple(int(x,16) for x in fields[:4])+tuple(int(x) for x in fields[4:]))
    require(len(actual)==6 and actual==expected,"accounting mismatch")
    compressed=[r for r in actual if r[3]&1]
    require(len(compressed)==2 and [r[8] for r in compressed]==[8,8],"compressed residual mismatch")
    require(all(r[8]==0 for r in actual if not r[3]&1),"raw residual mismatch")
    for r in actual:
        print(f"TAG={r[0]:#x} stored={r[5]} produced={r[6]} consumed={r[7]} residual={r[8]} parity=PASS")
    report={"chip":"gp104","source_sha256":SOURCE,"provenance_contract_sha256":CONTRACT,
            "objects":6,"compressed_objects":2,"raw_objects":4,"produced_matches":6,
            "consumed_matches":6,"compressed_tail_matches":2,"residual_bytes":16,
            "decompression_validated":True,"object_digests_verified":False,
            "rust_exact_object_parity":False,"runtime_integration":False,
            "hardware_authenticated":False,"firmware_admitted":False,"payload_exported":False}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print("NVDRIVER_NVI3_0A3C2_DECODE_PARITY=PASS chip=gp104 objects=6 compressed_objects=2 "
          "raw_objects=4 produced_matches=6 consumed_matches=6 compressed_tail_matches=2 "
          "residual_bytes=16 decompression_validated=true object_digests_verified=false "
          "rust_exact_object_parity=false firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3C2_DECODE_PARITY=REFUSED reason={e}")

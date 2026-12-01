#!/usr/bin/env python3
"""Final scoped metadata relation parity; no consumer execution or hardware admission."""
import argparse
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

import nvi3_gp104_region_contract_audit as typed
from nvi3_gp104_exact_object_parity import canonical, load, LOCK
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, Image, inventory, require, sha, Refusal

RUST_SOURCE="99ad53c3d56068ad1c3a3a2c22ff89d8150faab43adcfaede4cd6669911c3468"
PROVENANCE="04c11874ece4ef4e1058d49957c7251afc276ab5d683920a450e468640ae8e0f"
STORED="5e75398493b121c699dd1e5040b9fabaa89727ce13700e165c19db8f939ef9d6"
DECODED="910c2d7e54eb756119b14bba4d8df08a7e961540a92988824ad8669264da3865"
FALSE_FIELDS=("alias_closure","dataflow_closure","residual_semantics_complete",
              "boundary_policy_validated","region_schema_validated","metadata_semantics_complete",
              "consumer_execution_validated","runtime_integration","catalog_qualified",
              "pmu_policy_validated","signature_authentication","role_closure","chip_selection_proven",
              "firmware_admitted","hardware_authenticated","physical_gpu_access","payload_exported")
TRUE_FIELDS=("provenance_replayed","prior_tests_replayed","typed_synthetic_contract_validated",
             "rust_exact_object_parity")
NATIVE="NVDRIVER_NVI3_0A3D5_NATIVE_REGION_PARITY=PASS bytes=36 vectors=6 relation_matches=18 predicate_matches=6 negative_cases=98"

def reconcile(prior,fresh):
    require(canonical(prior)==canonical(fresh),"typed evidence replay mismatch")
    require(fresh["chip"]=="gp104" and fresh["source_sha256"]==DIGEST and
            fresh["rust_source_sha256"]==RUST_SOURCE and fresh["local_provenance_sha256"]==PROVENANCE,
            "typed source identity mismatch")
    require(fresh["admission"]=="BLOCKED" and fresh["real_metadata_rust_relation_parity"] is False
            and all(fresh.get(k) is False for k in FALSE_FIELDS),"scope overclaim")
    require(all(fresh.get(k) is True for k in TRUE_FIELDS),"missing typed proof")
    require(tuple(fresh[k] for k in ("metadata_bytes","observed_words","relative_words","opaque_words",
            "synthetic_rust_tests"))==(36,5,1,3,8),"typed coverage mismatch")

def negative_reports(fresh):
    cases=[dict(fresh,**{k:True}) for k in (*FALSE_FIELDS,"real_metadata_rust_relation_parity")]
    cases.extend(dict(fresh,**{k:False}) for k in TRUE_FIELDS)
    cases.extend([dict(fresh,admission="ADMITTED"),dict(fresh,chip="gp106"),
                  dict(fresh,rust_source_sha256="0"*64),dict(fresh,opaque_words=0)])
    for bad in cases:
        try:
            reconcile(bad,fresh)
        except Refusal:
            continue
        raise AssertionError("altered report accepted")
    return len(cases)

def extract(source):
    rows=[r for r in inventory(source,"gp104")["records"] if int(r["tag"],16)==0x18]
    require(len(rows)==1,"metadata identity")
    r=rows[0]
    require((int(r["descriptor"],16),int(r["storage"],16),int(r["flags"],16),
             r["decoded_size"],r["stored_bytes"],r["consumed"],r["produced"])==
             (0x114fcc8,0x1ffffc0,0xb,36,27,19,36),"metadata descriptor")
    stored=Image(source).read(int(r["storage"],16),r["stored_bytes"])
    require(sha(stored)==r["stored_sha256"]==STORED,"stored digest")
    dec=zlib.decompressobj(-15)
    data=dec.decompress(stored,37)
    require(dec.eof and not dec.unconsumed_tail and len(dec.unused_data)==8
            and len(data)==36 and sha(data)==r["decoded_prefix_sha256"]==DECODED,
            "decoded identity")
    return data

def packet(data):
    require(len(data)==36,"metadata size")
    w=int.from_bytes(data[8:12],"little")
    wide=int.from_bytes(data[20:28],"little")
    offset=w+512
    max32=(1<<32)-1
    max64=(1<<64)-1
    cases=((0,0,17152),(max32,0,17152),(w,0,offset),(w,0,offset+1),
           (w,max64,offset+1),(w,0,0))
    rows=[]
    for lhs,base,size in cases:
        status=1 if size==0 else 2 if lhs<w else 3 if offset>=size else 4 if base+offset>max64 else 0
        rows.append(struct.pack("<IQQIQQB",lhs,base,size,(lhs-w)%(1<<32),
                                (base+offset)%(1<<64),wide,status))
    return data+b"".join(rows)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    names=("rm-object","scoped-parity-json","trace-json","region-json","triage-json","provenance-json")
    for n in (*names,"typed-json","json-out"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    require(not a.json_out.exists(),"output exists")
    prior=load(a.typed_json)
    root=Path(__file__).resolve().parent
    crate=root/"nvi3-gp104-decode-audit"
    rust=root/"nvi3_gp104_region_contract.rs"
    require(sha((crate/"Cargo.lock").read_bytes())==LOCK,"dependency lock mismatch")
    require(sha(rust.read_bytes())==RUST_SOURCE,"typed Rust source mismatch")
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"reference mismatch")
    with tempfile.TemporaryDirectory(prefix="nvdriver-final-region-") as tmp:
        tmp=Path(tmp)
        frozen=tmp/"reference.o"
        frozen.write_bytes(source)
        fresh_path=tmp/"typed.json"
        args=[sys.executable,str(Path(typed.__file__).resolve()),"--rm-object",str(frozen)]
        for n in names[1:]:
            args.extend(["--"+n,str(getattr(a,n.replace("-","_")).resolve())])
        subprocess.run(args+["--json-out",str(fresh_path)],check=True,timeout=1200)
        fresh=load(fresh_path)
        reconcile(prior,fresh)
        count=negative_reports(fresh)
        data=extract(source)
        build=tmp/"build"
        subprocess.run(["cargo","build","--release","--locked","--manifest-path",str(crate/"Cargo.toml"),
                        "--bin","nvi3-gp104-region-parity","--target-dir",str(build)],check=True,timeout=300)
        exe=build/"release"/"nvi3-gp104-region-parity"
        binary_sha=sha(exe.read_bytes())
        result=subprocess.run([str(exe),str(frozen)],input=packet(data),capture_output=True,timeout=120)
        require(result.returncode==0 and result.stdout.decode("ascii").strip()==NATIVE
                and not result.stderr,"native comparison refused")
        require(sha(rust.read_bytes())==RUST_SOURCE and sha((crate/"Cargo.lock").read_bytes())==LOCK,
                "build input changed")
        print(NATIVE)
    body={"schema":"nvdriver.gp104.scoped-region-parity.v1","chip":"gp104",
          "source_sha256":DIGEST,"scoped_parity_contract_sha256":fresh["scoped_parity_contract_sha256"],
          "typed_report_sha256":sha(canonical(fresh)),"rust_source_sha256":RUST_SOURCE,
          "local_provenance_sha256":PROVENANCE,"cargo_lock_sha256":LOCK,
          "native_binary_sha256":binary_sha,"metadata_sha256":DECODED,
          "metadata_bytes":36,"direct_byte_matches":36,"operand_vectors":6,
          "relation_matches":18,"defensive_predicate_matches":6,"native_negative_cases":98,
          "report_negative_cases":count,"typed_evidence_replayed":True,
          "typed_synthetic_contract_validated":True,"rust_exact_object_parity":True,
          "real_metadata_rust_relation_parity":True,
          "scope":"independent fixed-reference decode and selected arithmetic on test operands; no consumer execution or full region semantics",
          "admission":"BLOCKED","runtime_chip_identity_verified":False,
          **dict.fromkeys(FALSE_FIELDS,False)}
    report={"contract":body,"contract_sha256":sha(canonical(body))}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A3D5_FINAL_SCOPED_REGION=PASS bytes=36 vectors=6 relation_matches=18 "
          f"predicate_matches=6 native_negative_cases=98 report_negative_cases={count} "
          "real_metadata_rust_relation_parity=true metadata_semantics_complete=false admission=BLOCKED firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3D5_FINAL_SCOPED_REGION=REFUSED reason={e}")

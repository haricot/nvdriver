#!/usr/bin/env python3
"""Replay platform evidence and qualify the typed offline consumer boundary."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import nvi3_gp104_platform_evidence as platform
from nvi3_gp104_exact_object_parity import canonical, load
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, require, sha, Refusal

PLATFORM="627c18f307ea02e7ef67c28a9a639cc4f948413600293814ab1d3818073983ee"
DEPENDENCY="863a6d2d3d5b7fe87d44698df3badee98c7fbeb35683d5c2a024e50a3bbadd46"
TESTS={"tests::"+n for n in ("exact_names_and_order","all_missing_blocked",
    "all_claimed_still_blocked","each_missing_bit","each_claimed_bit",
    "truncated_packets_refused","invalid_names_and_states_refused","extra_line_refused")}

def validate_body(c):
    require(c["schema"]=="nvdriver.gp104.platform-evidence.v1" and c["chip"]=="gp104"
            and c["source_sha256"]==DIGEST and c["admission"]=="BLOCKED",
            "platform identity mismatch")
    require(c["dependency_inventory_sha256"]==DEPENDENCY
            and c["final_region_contract_sha256"]==platform.deps.FINAL
            and c["hal_source_git_blob"]==platform.HAL_BLOB,"prior evidence mismatch")
    require(all(c.get(k) is True for k in ("dependency_inventory_replayed",
            "platform_evidence_inventory_validated","dependency_inventory_validated",
            "rust_exact_object_parity","real_metadata_rust_relation_parity")),"missing proof")
    require(all(c.get(k) is False for k in (*platform.deps.FALSE_FIELDS,
            "transitive_dependency_closure","platform_policy_validated",
            "public_rm_equivalence_proven","automatic_cross_chip_substitution_authorized",
            "exact_runtime_chip_identity_verified","public_source_revalidation_performed")),
            "scope overclaim")
    expected=platform.gate_rows(c)
    require(canonical(c["blockers"])==canonical(expected),"blocker partition mismatch")
    require(len(expected)==10,"requirement coverage")
    return expected

def validate_document(doc):
    c=doc["contract"]
    require(sha(canonical(c))==doc["contract_sha256"]==PLATFORM,"platform digest mismatch")
    return validate_body(c)

def negative_cases(c):
    mutations=[]
    for _,field in platform.POLICY:
        mutations.append(dict(c,**{field:True}))
    for i in range(10):
        bad=copy.deepcopy(c)
        bad["blockers"][i]["satisfied"]=True
        mutations.append(bad)
    for rows in (c["blockers"][:-1],c["blockers"][::-1],c["blockers"]+[c["blockers"][0]]):
        mutations.append(dict(c,blockers=rows))
    mutations.extend([dict(c,chip="gp106"),dict(c,admission="ADMITTED"),
                      dict(c,automatic_cross_chip_substitution_authorized=True),
                      dict(c,public_rm_equivalence_proven=True)])
    for bad in mutations:
        try:
            validate_body(bad)
        except Refusal:
            continue
        raise AssertionError("altered platform body accepted")
    return len(mutations)

def packet(states):
    require(len(states)==10 and all(type(x) is bool for x in states),"packet state mismatch")
    return "".join(f"{name}={int(state)}\n" for (name,_),state in zip(platform.POLICY,states)).encode("ascii")

def compile_and_test(tmp):
    source=Path(__file__).with_name("nvi3_gp104_consumer_boundary.rs")
    # Compile a frozen copy so that the digest refers to the tested source.
    frozen=tmp/"boundary.rs"
    data=source.read_bytes()
    frozen.write_bytes(data)
    tests=tmp/"boundary-tests"
    cli=tmp/"boundary-cli"
    common=["rustc","--edition=2021","-D","warnings",str(frozen)]
    subprocess.run(common+["--test","-o",str(tests)],check=True,timeout=120)
    listing=subprocess.run([str(tests),"--list"],check=True,capture_output=True,text=True,timeout=30)
    require({x[:-6] for x in listing.stdout.splitlines() if x.endswith(": test")}==TESTS,
            "Rust test inventory mismatch")
    subprocess.run([str(tests),"--test-threads=1"],check=True,timeout=30)
    subprocess.run(common+["--cfg","boundary_cli","-o",str(cli)],check=True,timeout=120)
    return cli,sha(data)

def native(cli,states):
    mask=sum(1<<i for i,state in enumerate(states) if not state)
    reason="missing_evidence" if mask else "offline_only"
    expected=f"decision=BLOCKED missing_count={mask.bit_count()} missing_mask={mask:#05x} reason={reason}"
    result=subprocess.run([str(cli)],input=packet(states),capture_output=True,timeout=15)
    require(result.returncode==0 and result.stdout.decode("ascii").strip()==expected
            and not result.stderr,"native boundary mismatch")
    return mask

def cli_tests(cli):
    require(native(cli,[False]*10)==1023,"all missing fixture")
    require(native(cli,[True]*10)==0,"all claimed fixture")
    for i in range(10):
        states=[True]*10
        states[i]=False
        require(native(cli,states)==1<<i,"single missing fixture")
    good=packet([False]*10)
    malformed=[good[:-1],good+b"\n",good.replace(b"exact_chip=0",b"exact_chip=2",1),
               good.replace(b"catalog=0",b"exact_chip=0",1),b"x"*1025]
    for bad in malformed:
        result=subprocess.run([str(cli)],input=bad,capture_output=True,timeout=15)
        require(result.returncode!=0 and not result.stdout,"malformed packet accepted")
    return len(malformed)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    names=("rm-object","final-region-json","triage-json","dependency-json","platform-json")
    for n in (*names,"json-out"):
        p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="nvdriver-boundary-") as tmp:
        tmp=Path(tmp)
        if a.self_test:
            subprocess.run([sys.executable,str(Path(platform.__file__).resolve()),"--self-test"],
                           check=True,timeout=120)
            cli,_=compile_and_test(tmp)
            cli_tests(cli)
            print("NVDRIVER_NVI3_0A3E3_SELF_TEST=PASS rust_tests=8 cli_vectors=12 malformed_packets=5")
            return
        require(all(getattr(a,n.replace("-","_")) for n in (*names,"json-out")),"missing input")
        require(not a.json_out.exists(),"output exists")
        prior=load(a.platform_json)
        validate_document(prior)
        with a.rm_object.open("rb") as f:
            source=f.read(MAX_OBJECT+1)
        require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
        frozen=tmp/"reference.o"
        frozen.write_bytes(source)
        fresh_path=tmp/"platform.json"
        args=[sys.executable,str(Path(platform.__file__).resolve()),"--rm-object",str(frozen)]
        for n in names[1:-1]:
            args.extend(["--"+n,str(getattr(a,n.replace("-","_")).resolve())])
        subprocess.run(args+["--json-out",str(fresh_path)],check=True,timeout=600)
        fresh=load(fresh_path)
        require(canonical(prior)==canonical(fresh),"platform replay mismatch")
        blockers=validate_document(fresh)
        count=negative_cases(fresh["contract"])
        cli,rust_sha=compile_and_test(tmp)
        malformed=cli_tests(cli)
        mask=native(cli,[r["satisfied"] for r in blockers])
        require(mask==1023,"unexpected real report state")
    body={"schema":"nvdriver.gp104.consumer-boundary.v1","chip":"gp104",
          "source_sha256":DIGEST,"platform_contract_sha256":PLATFORM,
          "dependency_inventory_sha256":DEPENDENCY,"final_region_contract_sha256":platform.deps.FINAL,
          "platform_evidence_replayed":True,"rust_source_sha256":rust_sha,
          "requirements":blockers,"requirement_count":10,"missing_count":10,"missing_mask":"0x3ff",
          "rust_tests":len(TESTS),"synthetic_cli_vectors":12,"malformed_packets":malformed,
          "report_negative_cases":count,"real_blocker_parity":True,
          "offline_boundary_contract_validated":True,"all_claimed_still_blocked":True,
          "public_rm_equivalence_proven":False,"automatic_cross_chip_substitution_authorized":False,
          "transitive_dependency_closure":False,"platform_policy_validated":False,
          "rust_exact_object_parity":True,"real_metadata_rust_relation_parity":True,
          "admission":"BLOCKED","scope":"offline evidence classification only; no admission success type",
          **dict.fromkeys(platform.deps.FALSE_FIELDS,False)}
    report={"contract":body,"contract_sha256":sha(canonical(body))}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A3E3_CONSUMER_BOUNDARY=PASS requirements=10 missing=10 mask=0x3ff "
          f"rust_tests=8 cli_vectors=12 malformed_packets={malformed} report_negative_cases={count} "
          "real_blocker_parity=true all_claimed_still_blocked=true admission=BLOCKED firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3E3_CONSUMER_BOUNDARY=REFUSED reason={e}")

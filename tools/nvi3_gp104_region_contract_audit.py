#!/usr/bin/env python3
"""Qualify the synthetic typed Rust region contract against replayed local evidence."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import nvi3_gp104_residual_provenance as provenance
from nvi3_gp104_exact_object_parity import canonical, load
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, require, sha

TESTS = {
    "tests::exact_partition_and_roundtrip",
    "tests::invalid_length",
    "tests::all_byte_mutations_detected",
    "tests::opaque_words_independent",
    "tests::subtraction_wraps_u32",
    "tests::lea_zero_extends_and_wraps_u64",
    "tests::wide_copy_little_endian",
    "tests::defensive_bounds",
}

def rust_tests(tmp):
    source=Path(__file__).with_name("nvi3_gp104_region_contract.rs")
    exe=tmp/"region-contract-tests"
    subprocess.run(["rustc","--edition=2021","--test",str(source),
                    "-D","warnings","-o",str(exe)],check=True,timeout=120)
    listed=subprocess.run([str(exe),"--list"],check=True,capture_output=True,
                          text=True,timeout=30)
    actual={line[:-6] for line in listed.stdout.splitlines() if line.endswith(": test")}
    require(actual==TESTS,"Rust test inventory mismatch")
    subprocess.run([str(exe),"--test-threads=1"],check=True,timeout=30)
    return sha(source.read_bytes())

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    names=("rm-object","scoped-parity-json","trace-json","region-json","triage-json","provenance-json")
    for n in (*names,"json-out"):
        p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="nvdriver-typed-region-") as tmp:
        tmp=Path(tmp)
        if a.self_test:
            provenance.self_test()
            rust_tests(tmp)
            print("NVDRIVER_NVI3_0A3D4_SELF_TEST=PASS rust_tests=8 prior_tests_replayed=true")
            return
        require(all(getattr(a,n.replace("-","_")) for n in (*names,"json-out")),"missing input")
        require(not a.json_out.exists(),"output exists")
        prior=load(a.provenance_json)
        with a.rm_object.open("rb") as f:
            source=f.read(MAX_OBJECT+1)
        require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
        frozen=tmp/"reference.o"
        frozen.write_bytes(source)
        fresh=tmp/"provenance.json"
        args=[sys.executable,str(Path(provenance.__file__).resolve()),"--rm-object",str(frozen)]
        for n in names[1:-1]:
            args.extend(["--"+n,str(getattr(a,n.replace("-","_")).resolve())])
        subprocess.run(args+["--json-out",str(fresh)],check=True,timeout=900)
        replay=load(fresh)
        require(canonical(prior)==canonical(replay),"provenance replay mismatch")
        require(replay["candidate_count"]==54 and replay["global_alias_exclusions"]==0
                and replay["new_proven_metadata_accesses"]==0,"provenance scope mismatch")
        require([r["offset"] for r in replay["residual_fields"]]==["0x10","0x1c","0x20"],
                "opaque partition mismatch")
        require(all(r[k] is False for r in replay["residual_fields"]
                    for k in ("unused_proven","reserved_proven","semantic_role_proven")),
                "residual overclaim")
        provenance.self_test()
        rust_sha=rust_tests(tmp)
    report={"schema":"nvdriver.gp104.typed-region-evidence.v1","chip":"gp104",
            "source_sha256":DIGEST,"scoped_parity_contract_sha256":replay["scoped_parity_contract_sha256"],
            "local_provenance_sha256":sha(canonical(replay)),
            "rust_source_sha256":rust_sha,"provenance_replayed":True,
            "metadata_bytes":36,"observed_words":5,"relative_words":1,"opaque_words":3,
            "synthetic_rust_tests":len(TESTS),"prior_tests_replayed":True,
            "typed_synthetic_contract_validated":True,"real_metadata_rust_relation_parity":False,
            "rust_exact_object_parity":True,"admission":"BLOCKED"}
    for k in ("alias_closure","dataflow_closure","residual_semantics_complete",
              "boundary_policy_validated","region_schema_validated","metadata_semantics_complete",
              "consumer_execution_validated","runtime_integration","catalog_qualified",
              "pmu_policy_validated","signature_authentication","role_closure","chip_selection_proven",
              "firmware_admitted","hardware_authenticated","physical_gpu_access","payload_exported"):
        require(replay.get(k) is False,"unexpected scope promotion: "+k)
        report[k]=False
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print("NVDRIVER_NVI3_0A3D4_TYPED_REGION_CONTRACT=PASS words=9 observed=5 relative=1 opaque=3 "
          "rust_tests=8 provenance_replayed=true real_metadata_rust_relation_parity=false "
          "region_schema_validated=false firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3D4_TYPED_REGION_CONTRACT=REFUSED reason={e}")

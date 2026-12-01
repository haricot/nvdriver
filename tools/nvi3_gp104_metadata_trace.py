#!/usr/bin/env python3
"""Replay selected metadata consumer evidence, without asserting semantic closure."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

import nvi3_gp104_acr_metadata_oracle as metadata
import nvi3_gp104_acr_metadata_final as final
import nvi3_gp104_acr_role_oracle as roles
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, inventory, require, sha, Refusal
from nvi3_gp104_exact_object_parity import canonical, load, CONTRACT

PARITY = "e4d865caeff93348263f8533c716dc34c296916f361f9284a6293de92002611d"

def map_evidence():
    words=metadata.coverage(metadata.READS)
    for word in words:
        off=int(word["offset"],16)
        word["read_sites"]=[{"address":hex(addr),"width":width,"operand_offset":hex(base)}
                            for addr,(base,width,_) in metadata.READS.items()
                            if off in metadata.checked_read(base,width)]
        word["selected_transfer"]=None
        if off in final.TRANSFERS:
            read,store,ins=final.TRANSFERS[off]
            word["selected_transfer"]={"read":hex(read),"store":hex(store),"store_instruction":ins}
    return words

def check_contract(doc):
    c=doc["contract"]
    require(sha(canonical(c))==doc["contract_sha256"]==PARITY,"scoped parity digest mismatch")
    require(c["chip"]=="gp104" and c["source_sha256"]==DIGEST and
            c["provenance_contract_sha256"]==CONTRACT and c["rust_exact_object_parity"] is True
            and c["admission"]=="BLOCKED" and c["firmware_admitted"] is False,
            "scoped parity mismatch")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("rm-object","scoped-parity-json","json-out"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    require(not a.json_out.exists(),"output exists")
    check_contract(load(a.scoped_parity_json))
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
    fresh=inventory(source,"gp104")
    structure=metadata.metadata_from_inventory(source,fresh)
    with tempfile.TemporaryDirectory(prefix="nvdriver-metadata-trace-") as tmp:
        frozen=Path(tmp)/"reference.o"
        frozen.write_bytes(source)
        symbols=roles.static_contract(source,frozen)
        count=metadata.verify_static(source,frozen,{"symbols":symbols})
        transfers=final.static_transfers(frozen)
        start=int(symbols[roles.CONSUMER]["text_offset"],16)
        stop=start+symbols[roles.CONSUMER]["size"]
        result=subprocess.run(["objdump","-dr","-M","intel","--no-show-raw-insn",
            f"--start-address={start}",f"--stop-address={stop}","-j",".text",str(frozen)],
            capture_output=True,text=True,check=True,timeout=90)
        ins,rel=roles.parse_disassembly(result.stdout)
        # Capture bounded context around selected anchors for later dataflow review.
        # These windows are static instruction observations, not proven value flows.
        ordered=sorted(k for k in ins if start<=k<stop)
        anchors=sorted(set(metadata.READS)|set(metadata.POINTER_ANCHORS)|
                       set(final.transfer_anchors())|set(roles.CALLS))
        windows=[]
        for addr in anchors:
            off=addr-roles.TEXT_LABEL
            require(off in ordered,"missing trace anchor")
            i=ordered.index(off)
            windows.append({"anchor":hex(addr),"instructions":[
                {"text_offset":hex(k),"instruction":ins[k]}
                for k in ordered[max(0,i-4):i+5]]})
    words=map_evidence()
    require(len(words)==9 and sum(bool(w["read_sites"]) for w in words)==6,"coverage")
    report={"schema":"nvdriver.gp104.metadata-trace.v1","source_sha256":DIGEST,
            "scoped_parity_contract_sha256":PARITY,"chip":"gp104",
            "consumer":roles.CONSUMER,"symbols":symbols,"metadata":structure,
            "words":words,"metadata_anchors":count,"transfer_anchors":transfers,
            "direct_calls_verified":len(roles.CALLS),"trace_windows":windows,
            "selected_evidence_replayed":True,"rust_exact_object_parity":True,
            "dataflow_closure":False,"metadata_semantics_complete":False,
            "region_schema_validated":False,"consumer_execution_validated":False,
            "runtime_integration":False,"pmu_policy_validated":False,
            "signature_authentication":False,"catalog_qualified":False,
            "admission":"BLOCKED",**dict.fromkeys(roles.CLOSED_FALSE,False)}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A3D1_METADATA_TRACE=PASS words=9 observed=6 unobserved=3 "
          f"metadata_anchors={count} transfer_anchors={transfers} windows={len(windows)} "
          "dataflow_closure=false region_schema_validated=false firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3D1_METADATA_TRACE=REFUSED reason={e}")

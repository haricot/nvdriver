#!/usr/bin/env python3
"""Read-only immediate consumer dependency inventory. No execution or policy inference."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import tempfile

import nvi3_gp104_region_final as final
import nvi3_gp104_residual_triage as triage
import nvi3_gp104_acr_role_oracle as roles
from nvi3_gp104_exact_object_parity import canonical, load
from nvi3_gp104_firmware_provenance import DIGEST, MAX_OBJECT, require, sha, Refusal

FINAL="0901712f8b7a1b60f51d56bc564e6bc9069e9a185e96cb52956ee8cf8535e684"
TRIAGE="2c8d1d3aef10d92806a89ba93601d083ccb73bd7d7445032fea34716aa3da3cc"
EXPECTED={roles.CONSUMER:(542,203,118),roles.WORD_CONSUMER:(82,29,11),
          "_nv016905rm":(1016,264,309)}
FALSE_FIELDS=(*final.FALSE_FIELDS,"runtime_chip_identity_verified")

def check_final(doc):
    c=doc["contract"]
    require(sha(canonical(c))==doc["contract_sha256"]==FINAL,"final contract digest mismatch")
    require(c["schema"]=="nvdriver.gp104.scoped-region-parity.v1" and c["chip"]=="gp104"
            and c["source_sha256"]==DIGEST and c["admission"]=="BLOCKED",
            "final contract identity mismatch")
    require(all(c.get(k) is False for k in FALSE_FIELDS),"scope overclaim")
    require(all(c.get(k) is True for k in ("typed_evidence_replayed",
            "typed_synthetic_contract_validated","rust_exact_object_parity",
            "real_metadata_rust_relation_parity")),"prior guarantee absent")
    require(tuple(c[k] for k in ("direct_byte_matches","operand_vectors","relation_matches",
             "defensive_predicate_matches","native_negative_cases","report_negative_cases"))
            ==(36,6,18,6,98,26),"prior coverage mismatch")

def classify(instruction,relocs):
    # The objdump immediate alone may be a relocation placeholder.
    op,_,operand=instruction.strip().partition(" ")
    op=op.lower()
    require(op in ("call","callq"),"not a call")
    if len(relocs)!=0:
        if len(relocs)!=1:
            return "unresolved_relocation",None
        rec=relocs[0]["record"]
        if len(rec)!=2 or rec[0] not in ("R_X86_64_PC32","R_X86_64_PLT32"):
            return "unresolved_relocation",None
        symbol=re.sub(r"[+-](?:0x[0-9a-fA-F]+|[0-9]+)$","",rec[1])
        if symbol.startswith("__x86_indirect_thunk"):
            return "indirect_thunk",symbol
        if symbol.startswith("."):
            return "section_relative",symbol
        if symbol:
            return "named_relocation",symbol
        return "unresolved_relocation",None
    if re.match(r"^(?:0x)?[0-9a-fA-F]+(?:\s|$)",operand.strip()):
        return "unrelocated_immediate",None
    return "indirect_or_unresolved_operand",None

def calls(scan):
    rows=[]
    for site in scan["control_sites"]:
        instruction=site["instruction"]
        if instruction.split()[0].lower() not in ("call","callq"):
            continue
        category,symbol=classify(re.sub(r"\s+"," ",instruction),site["relocations"])
        rows.append({"text_offset":site["text_offset"],"category":category,
                     "relocation_symbol":symbol,
                     "callee_semantics_verified":False,"hardware_independent_proven":False})
    require(len({x["text_offset"] for x in rows})==len(rows),"duplicate call site")
    return rows

def verify_scan(name,scan,prior):
    require(canonical(scan)==canonical(prior),"static scan replay mismatch")
    require((scan["instruction_count"],len(scan["memory_sites"]),len(scan["control_sites"]))
            ==EXPECTED[name],"instruction coverage mismatch")

def self_test():
    def reloc(target,kind="R_X86_64_PC32"):
        return [{"record":[kind,target]}]
    fixtures=[
        ("call 10 <placeholder>",reloc("_nv123rm-0x4"),("named_relocation","_nv123rm")),
        ("call 10",reloc("__x86_indirect_thunk_rax-0x4"),("indirect_thunk","__x86_indirect_thunk_rax")),
        ("call 10",reloc(".text+0x100"),("section_relative",".text")),
        ("call 10",[],("unrelocated_immediate",None)),
        ("call rax",[],("indirect_or_unresolved_operand",None)),
        ("call QWORD PTR [rax]",[],("indirect_or_unresolved_operand",None)),
        ("call 10",reloc("_nv123rm-0x4","R_X86_64_64"),("unresolved_relocation",None)),
        ("call 10",reloc("_nv123rm-0x4")+reloc("_nv456rm-0x4"),("unresolved_relocation",None)),
    ]
    for ins,rs,want in fixtures:
        require(classify(ins,rs)==want,"classification fixture mismatch")
    bad_calls=[{"text_offset":"0x10","instruction":"call rax","relocations":[]}]
    negative=[
        lambda:check_final({"contract":{},"contract_sha256":FINAL}),
        lambda:classify("jmp rax",[]),
        lambda:calls({"control_sites":bad_calls*2}),
        lambda:verify_scan(roles.CONSUMER,{},{"different":True}),
    ]
    for check in negative:
        try:
            check()
        except Refusal:
            continue
        raise AssertionError("invalid inventory accepted")
    print("NVDRIVER_NVI3_0A3E1_SELF_TEST=PASS classification_cases=8 negative_cases=4")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    for n in ("rm-object","final-region-json","triage-json","json-out"):
        p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    if a.self_test:
        self_test()
        return
    require(all((a.rm_object,a.final_region_json,a.triage_json,a.json_out)),"missing input")
    require(not a.json_out.exists(),"output exists")
    check_final(load(a.final_region_json))
    prior=load(a.triage_json)
    require(sha(canonical(prior))==TRIAGE,"triage digest mismatch")
    with a.rm_object.open("rb") as f:
        source=f.read(MAX_OBJECT+1)
    require(len(source)<=MAX_OBJECT and sha(source)==DIGEST,"source mismatch")
    inventory={}
    with tempfile.TemporaryDirectory(prefix="nvdriver-consumer-dependencies-") as tmp:
        frozen=Path(tmp)/"reference.o"
        frozen.write_bytes(source)
        symbols=roles.static_contract(source,frozen)
        require(canonical(symbols)==canonical(prior["symbols"]),"symbol inventory mismatch")
        for name,size in triage.SIZES.items():
            start=int(symbols[name]["text_offset"],16)
            raw=subprocess.run(["objdump","-dr","-M","intel","--no-show-raw-insn",
                f"--start-address={start}",f"--stop-address={start+size}","-j",".text",str(frozen)],
                capture_output=True,text=True,check=True,timeout=90)
            ins,rel=roles.parse_disassembly(raw.stdout)
            scan=triage.scan(ins,rel,start,size)
            verify_scan(name,scan,prior["scans"][name])
            rows=calls(scan)
            counts=dict(Counter(r["category"] for r in rows))
            inventory[name]={"instruction_count":len(ins),"control_sites":len(scan["control_sites"]),
                             "memory_sites":len(scan["memory_sites"]),"call_sites":len(rows),
                             "call_categories":counts,"calls":rows,
                             "instruction_inventory_sha256":scan["instruction_inventory_sha256"]}
    total=sum(x["call_sites"] for x in inventory.values())
    categories=Counter()
    for x in inventory.values():
        categories.update(x["call_categories"])
    require(total==sum(categories.values()) and total>0,"call inventory coverage mismatch")
    report={"schema":"nvdriver.gp104.consumer-dependency-inventory.v1","chip":"gp104",
            "source_sha256":DIGEST,"final_region_contract_sha256":FINAL,"triage_sha256":TRIAGE,
            "prior_contract_digest_verified":True,"static_scan_replayed":True,
            "prior_native_parity_reexecuted":False,"symbols":symbols,
            "instructions":sum(x["instruction_count"] for x in inventory.values()),
            "control_sites":sum(x["control_sites"] for x in inventory.values()),
            "call_sites":total,"call_categories":dict(categories),"functions":inventory,
            "scope":"immediate syntactic call sites only; no transitive dependency or execution proof",
            "rust_exact_object_parity":True,"real_metadata_rust_relation_parity":True,
            "dependency_inventory_validated":True,"transitive_dependency_closure":False,
            "platform_policy_validated":False,"admission":"BLOCKED",
            **dict.fromkeys(FALSE_FIELDS,False)}
    a.json_out.parent.mkdir(parents=True,exist_ok=True)
    with a.json_out.open("x") as f:
        json.dump(report,f,indent=2)
        f.write("\n")
    print(f"NVDRIVER_NVI3_0A3E1_DEPENDENCY_INVENTORY=PASS symbols=3 instructions=1640 "
          f"control_sites=438 call_sites={total} prior_contract_verified=true "
          "transitive_dependency_closure=false platform_policy_validated=false firmware_admitted=false")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        raise SystemExit(f"NVDRIVER_NVI3_0A3E1_DEPENDENCY_INVENTORY=REFUSED reason={e}")

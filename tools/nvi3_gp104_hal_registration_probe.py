#!/usr/bin/env python3
"""Extract selected immutable legacy HAL interface labels from pinned original ELF."""
import sys
if not any(arg == "--registration-probe" or arg.startswith("--registration-probe=") for arg in sys.argv[1:]):
    raise SystemExit("This preserved offline probe requires --registration-probe; use the upstream generator for normal/check mode.")
from pathlib import Path
import json,hashlib,argparse,struct
from elftools.elf.elffile import ELFFile
R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
REFERENCE='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b'
opt=argparse.ArgumentParser()
opt.add_argument('--check',action='store_true')
opt.add_argument('--registration-probe',action='store_true',
                 help='Discover original OBJHAL setup-registration call sites; write only a diagnostic JSON')
opt.add_argument('--rm-object',type=Path)
opt.add_argument('--json-out',type=Path)
a=opt.parse_args()

def registration_probe(source_path, output):
    import io
    import re
    import subprocess
    import tempfile
    from collections import defaultdict

    def need(condition,message):
        if not condition:
            raise SystemExit('NVDRIVER_NVI3_0B2C_HAL_REGISTRATION=REFUSED reason='+message)

    need(not output.exists(),'output already exists')
    with source_path.open('rb') as f:
        source=f.read((256<<20)+1)
    need(len(source)<=256<<20 and hashlib.sha256(source).hexdigest()==REFERENCE,
         'reference identity mismatch')
    elf=ELFFile(io.BytesIO(source))
    need(elf['e_type']=='ET_REL' and elf['e_machine']=='EM_X86_64' and elf.little_endian,
         'unexpected ELF')
    text_index=elf.get_section_index('.text')
    text=elf.get_section_by_name('.text').data()
    symtab=elf.get_section_by_name('.symtab')
    symbols=list(symtab.iter_symbols())
    target_symbols=[x for x in symbols if x.name=='_nv053989rm' and x['st_shndx']==text_index]
    need(len(target_symbols)==1,'registration target not unique')
    target=int(target_symbols[0]['st_value'])
    need(target+0x0616f810==0x0617c1e0,'registration target differs from REA')
    relsec=elf.get_section_by_name('.rela.text')
    need(relsec is not None and relsec['sh_info']==text_index and
         relsec['sh_link']==elf.get_section_index('.symtab'),'unexpected text relocation section')
    relocs=defaultdict(list)
    candidates={}
    for rel in relsec.iter_relocations():
        off=int(rel['r_offset'])
        relocs[off].append(rel)
        if rel['r_info_type'] not in (2,4): # R_X86_64_PC32 / PLT32
            continue
        sym=symbols[rel['r_info_sym']]
        if sym['st_shndx']==text_index and sym['st_value']+rel['r_addend']+4==target:
            if 1<=off and off+4<=len(text) and text[off-1]==0xe8:
                candidates[off-1]='pc_relative_relocation'
    # Local resolved rel32 calls may not have a relocation. Byte scanning only
    # proposes candidates; full caller disassembly must confirm boundaries.
    off=text.find(b'\xe8')
    while off!=-1:
        if off+5<=len(text) and off+1 not in relocs:
            if off+5+struct.unpack_from('<i',text,off+1)[0]==target:
                candidates[off]='resolved_rel32_candidate'
        off=text.find(b'\xe8',off+1)
    need(len(candidates)<=4096,'unexpected candidate count')

    # Known GV100 descriptor is an independent control of the label mapping.
    ro_index=elf.get_section_index('.rodata')
    ro=elf.get_section_by_name('.rodata').data()
    ro_relocs={int(x['r_offset']):x for x in elf.get_section_by_name('.rela.rodata').iter_relocations()}
    bases={text_index:0x0616f810,ro_index:0x0111d660,
           elf.get_section_index('.data'):0x00f7e890,elf.get_section_index('.bss'):0x05fd2180}
    def pointer(address):
        off=address-bases[ro_index]
        need(0<=off<=len(ro)-8,'descriptor outside rodata')
        if off not in ro_relocs:
            return struct.unpack_from('<Q',ro,off)[0]
        rel=ro_relocs[off]
        sym=symbols[rel['r_info_sym']]
        need(rel['r_info_type']==1 and sym['st_shndx'] in bases,
             'unsupported descriptor relocation')
        return bases[sym['st_shndx']]+sym['st_value']+rel['r_addend']
    control=[pointer(0x0113b3f0+i*8) for i in range(2)]
    need(control==[102196832,102197792],'GV100 descriptor control mismatch')

    funcs=[(int(x['st_value']),int(x['st_size']),x.name) for x in symbols
           if x['st_shndx']==text_index and x['st_info']['type']=='STT_FUNC'
           and x['st_size']>0]
    # Search all RELA sections for references to the entry and the known
    # GV100 descriptor. A relocation candidate is not a decoded call.
    anchors={(text_index,target):'registration_entry',
             (ro_index,0x0113b3f0-bases[ro_index]):'gv100_setup_descriptor'}
    references=[]
    from elftools.elf.relocation import RelocationSection
    def reference_scan(wanted):
        found=[]
        for sec in elf.iter_sections():
            if not isinstance(sec,RelocationSection) or not sec.is_RELA():
                continue
            linked=elf.get_section(sec['sh_link'])
            origin=elf.get_section(sec['sh_info'])
            for rel in sec.iter_relocations():
                sym=linked.get_symbol(rel['r_info_sym'])
                idx=sym['st_shndx']
                if not isinstance(idx,int):
                    continue
                typ=int(rel['r_info_type'])
                value=int(sym['st_value'])+int(rel['r_addend'])
                # Absolute targets use S+A. PC-relative candidates preserve
                # raw S+A and possible trailing instruction bytes. Only the
                # decoded instruction can establish its actual RIP base.
                adjustments=(0,) if typ in (1,10,11) else (0,4,5,6,7,8) if typ in (2,4) else ()
                for adjustment in adjustments:
                    label=wanted.get((idx,value+adjustment))
                    if label is not None:
                        found.append({'anchor':label,'section':origin.name,
                            'section_index':int(sec['sh_info']),
                            'offset':hex(int(rel['r_offset'])),
                            'relocation_type':typ,'symbol':sym.name,
                            'symbol_section':elf.get_section(idx).name,
                            'symbol_value':hex(int(sym['st_value'])),
                            'addend':int(rel['r_addend']),'candidate_adjustment':adjustment})
                if len(found)>4096:
                    need(False,'reference candidate bound exceeded')
        return found
    references=reference_scan(anchors)
    # One additional hop through absolute pointer slots, not a claim that
    # these slots are called or belong to a HAL table.
    slots={(row['section_index'],int(row['offset'],16)):
           row['anchor']+'@'+row['section']+':'+row['offset']
           for row in references if row['relocation_type']==1 and row['section_index']!=text_index}
    need(len(slots)<=128,'pointer slot bound exceeded')
    slot_references=reference_scan(slots) if slots else []
    rows=[]
    unresolved=[]
    cache={}
    address_re=re.compile(r'\s*([0-9a-fA-F]+):\s*(.*?)\s*')
    with tempfile.TemporaryDirectory(prefix='nvdriver-hal-registration-') as tmp:
        frozen=Path(tmp)/'reference.o'
        frozen.write_bytes(source)
        for off,kind in sorted(candidates.items()):
            if kind=='pc_relative_relocation':
                need(len(relocs[off+1])==1,'ambiguous call relocation')
            owners=sorted((x for x in funcs if x[0]<=off and off+5<=x[0]+x[1]),
                          key=lambda x:(x[1],x[0],x[2]))
            if not owners:
                unresolved.append({'text_offset':hex(off),'reason':'no sized enclosing function'})
                continue
            start,size,name=owners[0]
            need(size<=1<<20,'caller disassembly bound exceeded')
            key=(start,size)
            if key not in cache:
                proc=subprocess.run(['objdump','-dr','-M','intel','--no-show-raw-insn',
                    '-j','.text',f'--start-address={start}',f'--stop-address={start+size}',str(frozen)],
                    check=True,capture_output=True,text=True,timeout=90)
                cache[key]=proc.stdout.splitlines()
            lines=cache[key]
            hits=[]
            for i,line in enumerate(lines):
                m=address_re.fullmatch(line)
                if m and int(m[1],16)==off and re.match(r'^callq?\s',m[2]):
                    hits.append(i)
            if len(hits)!=1:
                unresolved.append({'text_offset':hex(off),'reason':'not a unique decoded CALL boundary'})
                continue
            i=hits[0]
            # The register arguments are intentionally not inferred from a
            # textual window. Preserve relocations and the actual instructions.
            rows.append({'caller':name,'caller_text_offset':hex(start),'caller_size':size,
                         'call_text_offset':hex(off),'analysis_label':hex(off+bases[text_index]),
                         'target_evidence':kind,'window':lines[max(0,i-24):i+8]})
        # Include disassembly around text relocation fields, whether calls,
        # jumps, address loads, or another instruction. Preserve uncertainty.
        for row in references+slot_references:
            if row['section_index']!=text_index:
                continue
            off=int(row['offset'],16)
            owners=sorted((x for x in funcs if x[0]<=off<x[0]+x[1]),
                          key=lambda x:(x[1],x[0],x[2]))
            if not owners:
                row['window_status']='no sized enclosing function'
                continue
            start,size,name=owners[0]
            need(size<=1<<20,'caller disassembly bound exceeded')
            key=(start,size)
            if key not in cache:
                proc=subprocess.run(['objdump','-dr','-M','intel','--no-show-raw-insn',
                    '-j','.text',f'--start-address={start}',f'--stop-address={start+size}',str(frozen)],
                    check=True,capture_output=True,text=True,timeout=90)
                cache[key]=proc.stdout.splitlines()
            lines=cache[key]
            hits=[i for i,line in enumerate(lines) if
                  (m:=address_re.fullmatch(line)) and int(m[1],16)==off and
                  m[2].startswith('R_X86_64_')]
            row['caller']=name
            row['window_status']='relocation_line_found' if len(hits)==1 else 'relocation_line_not_unique'
            if len(hits)==1:
                i=hits[0]
                row['window']=lines[max(0,i-24):i+12]
    # Empty direct-call inventories are a valid observation, not an admission.
    # Preserve the report even if the bounded reference scan finds nothing.
    report={'schema':'nvdriver.legacy-hal-registration-observation.v1',
            'artifact_sha256':REFERENCE,'registration_symbol':'_nv053989rm',
            'registration_target':hex(target+bases[text_index]),
            'gv100_control':{'index':35,'setup_identity':'0x0113b3f0','setup_labels':[hex(v) for v in control]},
            'confirmed_direct_calls':len(rows),'unresolved_candidates':unresolved,'calls':rows,
            'reference_candidates':references,'pointer_slot_reference_candidates':slot_references,
            'direct_call_candidates':len(candidates),
            'gp104_setup_identity_established':False,
            'scope':'direct calls and bounded relocation candidates including known GV100 descriptor and one pointer-slot hop; no argument dataflow closure or indirect-call proof',
            'runtime_integration':False,'physical_gpu_access':False,'firmware_admitted':False}
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x') as out:
        json.dump(report,out,indent=2);out.write('\n')
    print(f'NVDRIVER_NVI3_0B2C_HAL_REGISTRATION=OBSERVED direct_calls={len(rows)} '
          f'unresolved={len(unresolved)} references={len(references)} slot_references={len(slot_references)} '
          'gv100_control=true gp104_setup_identity_established=false')

if a.registration_probe:
    if a.check or not a.rm_object or not a.json_out:
        opt.error('--registration-probe requires --rm-object and --json-out, without --check')
    registration_probe(a.rm_object,a.json_out)
    raise SystemExit(0)
if a.rm_object or a.json_out:
    opt.error('custom paths require --registration-probe')

assert hashlib.sha256(P.read_bytes()).hexdigest()=='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b'
with P.open('rb')as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());relocs={r['r_offset']:r for r in e.get_section_by_name('.rela.rodata').iter_relocations()};raw=e.get_section_by_name('.rodata').data();bases={e.get_section_index('.text'):0x0616f810,e.get_section_index('.rodata'):0x0111d660,e.get_section_index('.data'):0x00f7e890,e.get_section_index('.bss'):0x05fd2180}
 def pointer(address):
  offset=address-0x0111d660;r=relocs.get(offset)
  if r is None:return struct.unpack_from('<Q',raw,offset)[0]
  s=symbols[r['r_info_sym']];return bases[s['st_shndx']]+s['st_value']+r['r_addend']
 setup=[pointer(0x0113b3f0+i*8)for i in range(2)];entries=[pointer(0x01137f20+i*8)for i in range(205)]
code='// Original GV100 legacy HAL setup labels; metadata, never native calls.\nconst SETUP_IDENTITY:u64=0x0113b3f0;\nconst SETUP:[u64;2]=['+','.join(map(str,setup))+'];\n#[rustfmt::skip]\nconst INTERFACES:[u64;205]=[\n'+''.join(str(v)+',\n'for v in entries)+'];\n'
p=R/'src/nvidia/src/gpu/legacy_hal_data.rs'
if a.check:assert p.read_text()==code
else:p.write_text(code)
(R/'reports/gpu-legacy-hal-data.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'hal_index':35,'setup_identity':0x0113b3f0,'setup':setup,'interface_source':0x01137f20,'interface_count':205,'interfaces':entries,'scope':'immutable metadata labels only; method implementations not established by presence'},indent=2)+'\n')
print('2 setup labels,205 interfaces')

#!/usr/bin/env python3
"""Read-only GP104 firmware candidate inventory; no executable code or payload export."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib

DIGEST = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
BASES = {".data": 0x00f7e890, ".rodata": 0x0111d660}
ACR_ROOT = 0x01143150
MAX_BYTES = 16 * 1024 * 1024
MAX_OBJECT = 256 * 1024 * 1024

class Refusal(ValueError):
    pass

def require(condition, reason):
    if not condition:
        raise Refusal(reason)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def select(chip, digest):
    require(chip == "gp104", "only explicit GP104 candidate scope is admitted")
    require(digest == DIGEST, "wrong original RM object SHA-256")

class Image:
    """Fixed-build ELF data/relocation reader; addresses are analysis labels."""
    def __init__(self, source):
        require(len(source) >= 64 and source[:7] == b"\x7fELF\x02\x01\x01",
                "expected little-endian ELF64")
        require(struct.unpack_from("<HH", source, 16) == (1, 62),
                "expected x86-64 relocatable ELF")
        shoff, = struct.unpack_from("<Q", source, 40)
        entsize, count, names_index = struct.unpack_from("<HHH", source, 58)
        require(entsize == 64 and 0 < count <= 4096 and names_index < count
                and shoff + count * entsize <= len(source), "invalid section table")
        sections = [struct.unpack_from("<IIQQQQIIQQ", source, shoff + i*64)
                    for i in range(count)]
        def content(s):
            require(s[1] != 8 and s[4]+s[5] <= len(source), "section outside file")
            return source[s[4]:s[4]+s[5]]
        names = content(sections[names_index])
        by_name = {}
        for i,s in enumerate(sections):
            end = names.find(b"\0", s[0])
            require(end >= s[0], "invalid section name")
            name = names[s[0]:end].decode("ascii")
            if name in (*BASES, ".symtab", ".rela.data", ".rela.rodata"):
                require(name not in by_name, "duplicate required section")
                by_name[name] = (i,s)
        require(all(n in by_name for n in (*BASES, ".symtab", ".rela.data", ".rela.rodata")),
                "missing required section")
        self.regions = {}
        for name,base in BASES.items():
            idx,s = by_name[name]
            self.regions[idx] = (base,content(s))
        sym_idx, sym = by_name[".symtab"]
        symbols = content(sym)
        require(sym[1] == 2 and sym[9] == 24 and len(symbols)%24 == 0,
                "invalid symbol table")
        self.pointers = {}
        for name in BASES:
            tidx,_ = by_name[name]
            base, raw = self.regions[tidx]
            _,rs = by_name[".rela"+name]
            rel = content(rs)
            require(rs[1] == 4 and rs[9] == 24 and rs[6] == sym_idx
                    and rs[7] == tidx and len(rel)%24 == 0, "invalid relocation table")
            for off,info,add in struct.iter_unpack("<QQq", rel):
                if info & 0xffffffff != 1: # R_X86_64_64 only
                    continue
                si = info >> 32
                require(si < len(symbols)//24 and off+8 <= len(raw), "invalid relocation")
                _,_,_,idx,value,_ = struct.unpack_from("<IBBHQQ", symbols, si*24)
                if idx not in self.regions:
                    continue
                target_base,target_raw = self.regions[idx]
                target = value+add
                require(0 <= target <= len(target_raw), "relocation target outside section")
                address = base+off
                require(address not in self.pointers, "duplicate pointer relocation")
                self.pointers[address] = target_base+target

    def read(self, address, length):
        require(length >= 0, "negative length")
        for base,data in self.regions.values():
            if base <= address and address+length <= base+len(data):
                return data[address-base:address-base+length]
        raise Refusal(f"data address outside section: {address:#x}+{length:#x}")

    def pointer(self, address):
        self.read(address, 8)
        require(address in self.pointers, f"missing absolute data relocation: {address:#x}")
        return self.pointers[address]

def word(image,address):
    return struct.unpack("<I",image.read(address,4))[0]

def descriptor(image,address):
    decoded,stored,_,flags,_ = struct.unpack("<IIQII",image.read(address,24))
    require(0 < decoded <= MAX_BYTES and 0 < stored <= MAX_BYTES, "descriptor size limit")
    storage = image.pointer(address+8)
    payload = image.read(storage,stored)
    if flags & 1:
        inflater = zlib.decompressobj(-15)
        try:
            prefix = inflater.decompress(payload,decoded+1)
        except zlib.error as exc:
            raise Refusal("invalid raw DEFLATE") from exc
        require(inflater.eof and not inflater.unconsumed_tail and len(prefix)<=decoded,
                "incomplete or oversized decoded prefix")
        consumed = stored-len(inflater.unused_data)
    else:
        require(decoded == stored, "uncompressed size mismatch")
        prefix,consumed = payload,stored
    require(len(prefix)>0 and consumed>0, "empty descriptor")
    return {"descriptor":hex(address),"storage":hex(storage),"flags":hex(flags),
            "decoded_size":decoded,"stored_bytes":stored,"produced":len(prefix),
            "consumed":consumed,"stored_sha256":sha(payload),
            "decoded_prefix_sha256":sha(prefix),"role":None,
            "chip_selection_proven":False,"hardware_authenticated":False}

def bundle(image,root):
    count = word(image,root)
    require(0 < count <= 128, "candidate bundle count outside policy")
    image.read(root,8+16*count)
    records, tags, addresses = [],set(),set()
    for i in range(count):
        entry = root+8+16*i
        tag,address = word(image,entry),image.pointer(entry+8)
        require(tag not in tags and address not in addresses, "duplicate tag or descriptor")
        tags.add(tag)
        addresses.add(address)
        records.append(dict(descriptor(image,address),bundle=hex(root),tag=hex(tag)))
    return records

def inventory(source,chip):
    digest=sha(source)
    select(chip,digest)
    records=bundle(Image(source),ACR_ROOT)
    return {"source_sha256":digest,"reference_version":"580.178.04",
            "requested_chip":chip,"candidate_root":hex(ACR_ROOT),
            "root_source":"legacy_hal_data.rs acr_bundle_offset",
            "records":records,"role_closure":False,"chip_selection_proven":False,
            "firmware_admitted":False,"hardware_authenticated":False,
            "payload_exported":False}

def self_test():
    class Fixture:
        def __init__(self):
            self.data=bytearray(512)
            self.pointers={16:64,72:128}
            struct.pack_into("<I",self.data,0,1)
            struct.pack_into("<I",self.data,8,0x23)
            struct.pack_into("<IIQII",self.data,64,4,4,0,0,0)
            self.data[128:132]=b"test"
        def read(self,a,n):
            require(0<=a<=a+n<=len(self.data),"fixture bounds")
            return bytes(self.data[a:a+n])
        def pointer(self,a):
            require(a in self.pointers,"fixture missing relocation")
            return self.pointers[a]
    def rejects(fn):
        try:
            fn()
        except Refusal:
            return
        raise AssertionError("unexpected admission")
    f=Fixture()
    rec=bundle(f,0)[0]
    assert rec["stored_sha256"]==sha(b"test") and rec["role"] is None
    assert not rec["chip_selection_proven"]
    select("gp104",DIGEST)
    rejects(lambda:select("gv100",DIGEST))
    rejects(lambda:select("gp106",DIGEST))
    rejects(lambda:select("gp104","0"*64))
    rejects(lambda:Image(b"not ELF"))
    f=Fixture();struct.pack_into("<I",f.data,0,129)
    rejects(lambda:bundle(f,0))
    f=Fixture();del f.pointers[16]
    rejects(lambda:bundle(f,0))
    f=Fixture();struct.pack_into("<I",f.data,68,MAX_BYTES+1)
    rejects(lambda:bundle(f,0))
    f=Fixture();struct.pack_into("<I",f.data,64,5)
    rejects(lambda:bundle(f,0))
    f=Fixture();struct.pack_into("<I",f.data,80,1)
    rejects(lambda:bundle(f,0))
    f=Fixture();struct.pack_into("<I",f.data,0,2);f.pointers[32]=64
    rejects(lambda:bundle(f,0))
    # Positive compressed prefix with trailing storage padding.
    f=Fixture()
    enc=zlib.compressobj(wbits=-15)
    payload=enc.compress(b"hello")+enc.flush()+b"\0\0"
    struct.pack_into("<IIQII",f.data,64,256,len(payload),0,1,0)
    f.data[128:128+len(payload)]=payload
    rec=bundle(f,0)[0]
    assert rec["produced"]==5 and rec["consumed"]==len(payload)-2
    print("NVDRIVER_NVI3_0A_SELF_TEST=PASS negative_cases=10")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",action="store_true")
    parser.add_argument("--rm-object",type=Path)
    parser.add_argument("--chip",choices=["gp104"])
    parser.add_argument("--json-out",type=Path)
    args=parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not (args.rm_object and args.chip and args.json_out):
        parser.error("--rm-object, --chip and --json-out required")
    try:
        # Never overwrite source or an earlier evidence file.
        require(args.json_out.resolve()!=args.rm_object.resolve(),"output aliases source")
        require(not args.json_out.exists(),"output already exists")
        with args.rm_object.open("rb") as f:
            source=f.read(MAX_OBJECT+1)
        require(len(source)<=MAX_OBJECT,"object too large")
        report=inventory(source,args.chip)
        args.json_out.parent.mkdir(parents=True,exist_ok=True)
        with args.json_out.open("x") as f:
            json.dump(report,f,indent=2)
            f.write("\n")
    except (OSError,ValueError,struct.error) as exc:
        print(f"NVDRIVER_NVI3_0A_INVENTORY=REFUSED reason={exc}",file=sys.stderr)
        return 1
    print(f"NVDRIVER_NVI3_0A_INVENTORY=PASS chip=gp104 candidates={len(report['records'])} "
          "role_closure=false firmware_admitted=false hardware_authenticated=false")
    return 0

if __name__=="__main__":
    sys.exit(main())

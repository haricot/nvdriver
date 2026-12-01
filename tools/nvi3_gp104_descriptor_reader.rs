//! NV-I3.0A.3c.1: offline, fixed-build descriptor and bounded ELF reader.
//! No decompression, digest verification, hardware access or payload export.
use std::{collections::{BTreeMap, BTreeSet}, fs::File, io::Read};

type R<T> = Result<T, &'static str>;
const MAX_OBJECT: u64 = 256 * 1024 * 1024;
const MAX_BYTES: u32 = 16 * 1024 * 1024;
const ROOT: u64 = 0x1143150;

fn slice(b: &[u8], off: u64, len: u64) -> R<&[u8]> {
    let end = off.checked_add(len).ok_or("range overflow")?;
    let a = usize::try_from(off).map_err(|_| "offset overflow")?;
    let z = usize::try_from(end).map_err(|_| "end overflow")?;
    b.get(a..z).ok_or("range outside image")
}
fn u16le(b: &[u8], o: u64) -> R<u16> {
    Ok(u16::from_le_bytes(slice(b,o,2)?.try_into().unwrap()))
}
fn u32le(b: &[u8], o: u64) -> R<u32> {
    Ok(u32::from_le_bytes(slice(b,o,4)?.try_into().unwrap()))
}
fn u64le(b: &[u8], o: u64) -> R<u64> {
    Ok(u64::from_le_bytes(slice(b,o,8)?.try_into().unwrap()))
}
#[derive(Debug, PartialEq, Eq)]
struct Descriptor {
    decoded: u32, stored: u32, flags: u32,
    opaque_pointer_word: u64, opaque_tail: u32,
}
impl Descriptor {
    fn parse(b: &[u8]) -> R<Self> {
        if b.len() != 24 { return Err("descriptor length"); }
        let d = Self { decoded: u32le(b,0)?, stored: u32le(b,4)?,
            opaque_pointer_word: u64le(b,8)?, flags: u32le(b,16)?,
            opaque_tail: u32le(b,20)? };
        if d.decoded == 0 || d.stored == 0 || d.decoded > MAX_BYTES || d.stored > MAX_BYTES {
            return Err("descriptor size");
        }
        if d.flags & 1 == 0 && d.decoded != d.stored { return Err("raw size mismatch"); }
        Ok(d)
    }
}
#[derive(Clone, Copy)]
struct Section { name: u32, kind: u32, off: u64, len: u64, link: u32, info: u32, ent: u64 }
impl Section {
    fn parse(b: &[u8]) -> R<Self> {
        Ok(Self { name:u32le(b,0)?, kind:u32le(b,4)?, off:u64le(b,24)?,
            len:u64le(b,32)?, link:u32le(b,40)?, info:u32le(b,44)?, ent:u64le(b,56)? })
    }
    fn bytes(self, b: &[u8]) -> R<&[u8]> {
        if self.kind == 8 { return Err("NOBITS section"); }
        slice(b,self.off,self.len)
    }
}
struct Image<'a> {
    regions: BTreeMap<usize,(u64,&'a [u8])>,
    pointers: BTreeMap<u64,u64>,
}
impl<'a> Image<'a> {
    fn parse(b: &'a [u8]) -> R<Self> {
        if b.len() < 64 || &b[..7] != b"\x7fELF\x02\x01\x01"
            || u16le(b,16)? != 1 || u16le(b,18)? != 62 { return Err("ELF identity"); }
        let off=u64le(b,40)?;
        let count=u16le(b,60)? as usize;
        let ni=u16le(b,62)? as usize;
        if u16le(b,58)? != 64 || count == 0 || count > 4096 || ni >= count {
            return Err("section table");
        }
        let table=slice(b,off,(count as u64)*64)?;
        let sections: Vec<_> = table.chunks_exact(64).map(Section::parse).collect::<R<_>>()?;
        let names=sections[ni].bytes(b)?;
        let required=[".data",".rodata",".symtab",".rela.data",".rela.rodata"];
        let mut ids=BTreeMap::new();
        for (i,s) in sections.iter().enumerate() {
            let tail=names.get(s.name as usize..).ok_or("name offset")?;
            let end=tail.iter().position(|&x|x==0).ok_or("name terminator")?;
            let name=std::str::from_utf8(&tail[..end]).map_err(|_|"name encoding")?;
            if !name.is_ascii() { return Err("non-ASCII section name"); }
            if required.contains(&name) && ids.insert(name,i).is_some() { return Err("duplicate section"); }
        }
        if ids.len()!=required.len() { return Err("missing section"); }
        let mut image=Self {regions:BTreeMap::new(),pointers:BTreeMap::new()};
        for (name,base) in [(".data",0xf7e890u64),(".rodata",0x111d660u64)] {
            let i=ids[name];
            image.regions.insert(i,(base,sections[i].bytes(b)?));
        }
        let si=ids[".symtab"];
        let sym=sections[si];
        let symbols=sym.bytes(b)?;
        if sym.kind!=2 || sym.ent!=24 || symbols.len()%24!=0 { return Err("symbol table"); }
        for (name,relname) in [(".data",".rela.data"),(".rodata",".rela.rodata")] {
            let ti=ids[name];
            let (base,raw)=image.regions[&ti];
            let rs=sections[ids[relname]];
            let rel=rs.bytes(b)?;
            if rs.kind!=4 || rs.ent!=24 || rs.link as usize!=si || rs.info as usize!=ti || rel.len()%24!=0 {
                return Err("relocation table");
            }
            for r in rel.chunks_exact(24) {
                let info=u64le(r,8)?;
                if info as u32 != 1 { continue; }
                let ro=u64le(r,0)?;
                slice(raw,ro,8)?;
                let symbol=slice(symbols,(info>>32)*24,24)?;
                let target=u16le(symbol,6)? as usize;
                if let Some(&(tb,tr))=image.regions.get(&target) {
                    let add=u64le(r,16)? as i64;
                    let value=u64le(symbol,8)? as i128 + add as i128;
                    if value<0 || value>tr.len() as i128 { return Err("relocation target"); }
                    let addr=base.checked_add(ro).ok_or("relocation overflow")?;
                    let resolved=tb.checked_add(value as u64).ok_or("target overflow")?;
                    if image.pointers.insert(addr,resolved).is_some() { return Err("duplicate relocation"); }
                }
            }
        }
        Ok(image)
    }
    fn read(&self, addr:u64, len:u64) -> R<&'a [u8]> {
        let mut found=None;
        for &(base,raw) in self.regions.values() {
            if let Some(off)=addr.checked_sub(base) {
                if let Ok(bytes)=slice(raw,off,len) {
                    if found.is_some() { return Err("ambiguous region"); }
                    found=Some(bytes);
                }
            }
        }
        found.ok_or("address outside region")
    }
    fn pointer(&self,addr:u64) -> R<u64> {
        self.read(addr,8)?;
        self.pointers.get(&addr).copied().ok_or("missing relocation")
    }
    fn records(&self) -> R<Vec<(u32,u64,u64,Descriptor)>> {
        let count=u32le(self.read(ROOT,4)?,0)?;
        if count==0 || count>128 { return Err("bundle count"); }
        self.read(ROOT,8+16*u64::from(count))?;
        let mut tags=BTreeSet::new();
        let mut addresses=BTreeSet::new();
        let mut result=Vec::new();
        for i in 0..count {
            let entry=ROOT+8+16*u64::from(i);
            let tag=u32le(self.read(entry,4)?,0)?;
            let address=self.pointer(entry+8)?;
            if !tags.insert(tag) || !addresses.insert(address) { return Err("duplicate object"); }
            let descriptor=Descriptor::parse(self.read(address,24)?)?;
            let storage=self.pointer(address.checked_add(8).ok_or("pointer overflow")?)?;
            self.read(storage,u64::from(descriptor.stored))?;
            result.push((tag,address,storage,descriptor));
        }
        Ok(result)
    }
}
#[allow(dead_code)]
pub fn audit_objects(path: &std::path::Path, visit: impl FnMut(u32,u64,u64,u32,u32,&[u8])->R<()>) -> Result<(),Box<dyn std::error::Error>> {
    let mut source=Vec::new();
    File::open(path)?.take(MAX_OBJECT+1).read_to_end(&mut source)?;
    if source.len() as u64>MAX_OBJECT { return Err("object size limit".into()); }
    audit_snapshot(&source, visit)
}
#[allow(dead_code)]
pub fn audit_snapshot(source: &[u8], mut visit: impl FnMut(u32,u64,u64,u32,u32,&[u8])->R<()>) -> Result<(),Box<dyn std::error::Error>> {
    if source.len() as u64>MAX_OBJECT { return Err("object size limit".into()); }
    let image=Image::parse(source)?;
    let records=image.records()?;
    if records.len()!=6 { return Err("unexpected candidate count".into()); }
    for (tag,address,storage,d) in records {
        let bytes=image.read(storage,u64::from(d.stored))?;
        visit(tag,address,storage,d.flags,d.decoded,bytes)?;
    }
    Ok(())
}
#[allow(dead_code)]
fn run() -> Result<(),Box<dyn std::error::Error>> {
    let args:Vec<_>=std::env::args_os().collect();
    if args.len()!=2 { return Err("usage: reader REFERENCE_OBJECT".into()); }
    let mut source=Vec::new();
    File::open(&args[1])?.take(MAX_OBJECT+1).read_to_end(&mut source)?;
    if source.len() as u64>MAX_OBJECT { return Err("object size limit".into()); }
    let image=Image::parse(&source)?;
    let records=image.records()?;
    if records.len()!=6 { return Err("unexpected candidate count".into()); }
    for (tag,address,storage,d) in records {
        println!("{:#x} {:#x} {:#x} {:#x} {} {}",tag,address,storage,d.flags,d.decoded,d.stored);
    }
    Ok(())
}
#[allow(dead_code)]
fn main() {
    if let Err(e)=run() { eprintln!("reader refused: {e}"); std::process::exit(1); }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn descriptor(decoded:u32,stored:u32,flags:u32)->[u8;24] {
        let mut b=[0;24];
        b[..4].copy_from_slice(&decoded.to_le_bytes());
        b[4..8].copy_from_slice(&stored.to_le_bytes());
        b[16..20].copy_from_slice(&flags.to_le_bytes());
        b
    }
    #[test] fn typed_little_endian() {
        let mut b=descriptor(0x1234,27,0xb);
        b[8..16].copy_from_slice(&123u64.to_le_bytes());
        b[20..24].copy_from_slice(&456u32.to_le_bytes());
        let d=Descriptor::parse(&b).unwrap();
        assert_eq!((d.decoded,d.stored,d.flags,d.opaque_pointer_word,d.opaque_tail),(0x1234,27,0xb,123,456));
    }
    #[test] fn exact_length() {
        assert!(Descriptor::parse(&[0;23]).is_err());
        assert!(Descriptor::parse(&[0;25]).is_err());
    }
    #[test] fn size_limits() {
        for (d,s) in [(0,1),(1,0),(MAX_BYTES+1,1),(1,MAX_BYTES+1)] {
            assert!(Descriptor::parse(&descriptor(d,s,1)).is_err());
        }
        assert!(Descriptor::parse(&descriptor(MAX_BYTES,MAX_BYTES,0)).is_ok());
    }
    #[test] fn raw_size_mismatch() {
        assert!(Descriptor::parse(&descriptor(4,3,0xa)).is_err());
        assert!(Descriptor::parse(&descriptor(4,4,0xa)).is_ok());
    }
    #[test] fn range_bounds() {
        assert_eq!(slice(&[1,2],1,1),Ok(&[2][..]));
        assert!(slice(&[1,2],1,2).is_err());
        assert!(slice(&[1,2],u64::MAX,2).is_err());
    }
    #[test] fn malformed_elf() { assert!(Image::parse(&[0;64]).is_err()); }
    #[test] fn region_and_relocation_bounds() {
        let bytes=[0u8;24];
        let mut image=Image{regions:BTreeMap::new(),pointers:BTreeMap::new()};
        image.regions.insert(1,(100,&bytes));
        assert!(image.read(100,24).is_ok());
        assert!(image.read(99,1).is_err());
        assert!(image.read(123,2).is_err());
        assert!(image.pointer(100).is_err());
        image.pointers.insert(100,110);
        assert_eq!(image.pointer(100),Ok(110));
        image.regions.insert(2,(100,&bytes));
        assert!(image.read(100,1).is_err());
    }
}

//! Independent native metadata relation audit. No device access or payload output.
#![forbid(unsafe_code)]
#[path="../nvi3_gp104_descriptor_reader.rs"]
mod reader;
use flate2::{Decompress,FlushDecompress,Status};
use sha2::{Digest,Sha256};
use nvi3_gp104_decode_audit::{RegionEvidence,AuditError};
use std::{fs::File,io::{self,Read},path::Path};

const SOURCE:&str="5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b";
const STORED:&str="5e75398493b121c699dd1e5040b9fabaa89727ce13700e165c19db8f939ef9d6";
const DECODED:&str="910c2d7e54eb756119b14bba4d8df08a7e961540a92988824ad8669264da3865";
const CASES:usize=6;
const ROW:usize=41;
const PACKET:usize=36+CASES*ROW;
type R<T>=Result<T,&'static str>;
fn sha(b:&[u8])->String {format!("{:x}",Sha256::digest(b))}
fn extract(path:&Path)->Result<[u8;36],Box<dyn std::error::Error>> {
    let mut source=Vec::new();
    File::open(path)?.take(256*1024*1024+1).read_to_end(&mut source)?;
    if source.len()>256*1024*1024 || sha(&source)!=SOURCE {
        return Err("reference identity mismatch".into());
    }
    let mut metadata=None;
    reader::audit_snapshot(&source,|tag,addr,storage,flags,declared,bytes|{
        if tag!=0x18 {return Ok(());}
        if metadata.is_some() || (addr,storage,flags,declared,bytes.len()) !=
            (0x114fcc8,0x1ffffc0,0xb,36,27) || sha(bytes)!=STORED {
            return Err("metadata descriptor or stored identity mismatch");
        }
        let mut output=[0u8;37];
        let mut decoder=Decompress::new(false);
        let status=decoder.decompress(bytes,&mut output,FlushDecompress::Finish)
            .map_err(|_|"metadata inflate")?;
        if status!=Status::StreamEnd || decoder.total_in()!=19 || decoder.total_out()!=36
            || sha(&output[..36])!=DECODED {
            return Err("metadata decoded identity mismatch");
        }
        metadata=Some(<[u8;36]>::try_from(&output[..36]).map_err(|_|"metadata length")?);
        Ok(())
    })?;
    metadata.ok_or_else(||"missing metadata".into())
}
fn code(r:Result<(),AuditError>)->u8 {
    match r { Ok(())=>0,Err(AuditError::EmptyImage)=>1,
        Err(AuditError::SubtractionUnderflow)=>2,Err(AuditError::OutsideImage)=>3,
        Err(AuditError::AddressOverflow)=>4,Err(AuditError::Length)=>5 }
}
fn u32_at(b:&[u8],i:usize)->u32 {
    u32::from_le_bytes(b[i..i+4].try_into().expect("fixed row"))
}
fn u64_at(b:&[u8],i:usize)->u64 {
    u64::from_le_bytes(b[i..i+8].try_into().expect("fixed row"))
}
fn verify(data:&[u8;36],packet:&[u8])->R<()> {
    if packet.len()!=PACKET {return Err("packet length");}
    if data.as_slice()!=&packet[..36] {return Err("independent byte comparison");}
    let m=RegionEvidence::parse(data).map_err(|_|"typed parse")?;
    if !m.matches_input(&packet[..36]) {return Err("lossless representation");}
    for i in 0..36 {
        let mut bad=*data;
        bad[i]^=1;
        if m.matches_input(&bad) {return Err("byte mutation accepted");}
    }
    for row in packet[36..].chunks_exact(ROW) {
        let (lhs,base,size,sub,lea,wide,status)=(u32_at(row,0),u64_at(row,4),
            u64_at(row,12),u32_at(row,20),u64_at(row,24),u64_at(row,32),row[40]);
        if !m.matches_observed_relations(lhs,base,sub,lea,wide) ||
            code(m.check_defensive(lhs,base,size))!=status {
            return Err("relation or defensive predicate mismatch");
        }
        if m.matches_observed_relations(lhs,base,sub^1,lea,wide) ||
           m.matches_observed_relations(lhs,base,sub,lea^1,wide) ||
           m.matches_observed_relations(lhs,base,sub,lea,wide^1) {
            return Err("relation mutation accepted");
        }
    }
    Ok(())
}
fn run()->Result<(),Box<dyn std::error::Error>> {
    let args:Vec<_>=std::env::args_os().collect();
    if args.len()!=2 {return Err("usage: region parity REFERENCE_OBJECT".into());}
    let data=extract(Path::new(&args[1]))?;
    let mut packet=Vec::new();
    io::stdin().lock().take((PACKET+1) as u64).read_to_end(&mut packet)?;
    verify(&data,&packet)?;
    // Refuse corrupted protocol inputs without outputting values.
    for i in 0..36 {
        let mut bad=packet.clone();
        bad[i]^=1;
        if verify(&data,&bad).is_ok() {return Err("packet byte mutation accepted".into());}
    }
    for i in 0..CASES {
        let mut bad=packet.clone();
        bad[36+i*ROW+40]^=1;
        if verify(&data,&bad).is_ok() {return Err("predicate mutation accepted".into());}
    }
    if verify(&data,&packet[..PACKET-1]).is_ok() {return Err("truncated packet accepted".into());}
    packet.push(0);
    if verify(&data,&packet).is_ok() {return Err("extended packet accepted".into());}
    println!("NVDRIVER_NVI3_0A3D5_NATIVE_REGION_PARITY=PASS bytes=36 vectors=6 relation_matches=18 predicate_matches=6 negative_cases=98");
    Ok(())
}
fn main() {
    if let Err(e)=run() {eprintln!("native region audit refused: {e}");std::process::exit(1);}
}

//! Fixed-reference, offline integrity oracle. Hash equality is not hardware authentication.
use sha2::{Digest,Sha256};
use std::{fs::File,io::Read,path::Path};
use super::{reader,decode_with_digest,R};

const SOURCE: &str = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b";
const EXPECTED: [(u32,&str,&str);6] = [
    (0x23, "4ad78b9089dfe97d2c65a34cb92ed0af5d5cb18e54d91f5cf66f0197324a8210", "8e5a8fcce81f04947b20d86a7a0071e99c7687ca04f734a110e31a98c8c99fae"),
    (0x18, "5e75398493b121c699dd1e5040b9fabaa89727ce13700e165c19db8f939ef9d6", "910c2d7e54eb756119b14bba4d8df08a7e961540a92988824ad8669264da3865"),
    (0x3d, "600638cf0bb29349d07ec773c06f0ee23e46a13c534f4375d0241944b9464870", "600638cf0bb29349d07ec773c06f0ee23e46a13c534f4375d0241944b9464870"),
    (0x39, "ca58ad2a46730c4c1bb37b3dcb435608258c2f29ee78bf5fd70c44c0dcdd8030", "ca58ad2a46730c4c1bb37b3dcb435608258c2f29ee78bf5fd70c44c0dcdd8030"),
    (0x3b, "da9d1ddace61f318ab9d1f034cfedbb61f700f7f693a8370f06c8efe969db576", "da9d1ddace61f318ab9d1f034cfedbb61f700f7f693a8370f06c8efe969db576"),
    (0x3a, "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119", "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"),
];

pub fn sha(bytes:&[u8])->String { format!("{:x}",Sha256::digest(bytes)) }
fn verify(bytes:&[u8], expected:&str)->R<()> {
    if sha(bytes)!=expected { return Err("SHA-256 mismatch"); }
    Ok(())
}
fn check_object(flags:u32,declared:u32,bytes:&[u8],stored:&str,decoded:&str)->R<super::Accounting> {
    verify(bytes,stored)?;
    let (a,d)=decode_with_digest(flags,declared,bytes)?;
    if d!=decoded { return Err("decoded SHA-256 mismatch"); }
    Ok(a)
}
pub fn run(path:&Path)->Result<(),Box<dyn std::error::Error>> {
    const MAX:u64=256*1024*1024;
    let mut source=Vec::new();
    File::open(path)?.take(MAX+1).read_to_end(&mut source)?;
    if source.len() as u64>MAX { return Err("source size limit".into()); }
    verify(&source,SOURCE)?;
    let mut rows=Vec::new();
    reader::audit_snapshot(&source,|tag,address,storage,flags,declared,bytes|{
        let &(expected_tag,s,d)=EXPECTED.get(rows.len()).ok_or("unexpected object")?;
        if tag!=expected_tag { return Err("unexpected tag"); }
        let a=check_object(flags,declared,bytes,s,d)?;
        rows.push(format!("{tag:#x} {address:#x} {storage:#x} {flags:#x} {declared} {} {} {} {} {s} {d}",
            bytes.len(),a.produced,a.consumed,a.residual));
        Ok(())
    })?;
    if rows.len()!=EXPECTED.len() { return Err("object count mismatch".into()); }
    println!("SOURCE_SHA256 {SOURCE}");
    for row in rows { println!("{row}"); }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const HELLO:&[u8]=&[1,5,0,250,255,104,101,108,108,111];
    #[test] fn known_vector() {
        assert_eq!(sha(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    #[test] fn source_mismatch() { assert!(verify(b"wrong source",SOURCE).is_err()); }
    #[test] fn raw_mutation() {
        let h=sha(b"test");
        assert!(check_object(0,4,b"test",&h,&h).is_ok());
        assert!(check_object(0,4,b"tent",&h,&h).is_err());
    }
    #[test] fn residual_mutation() {
        let mut b=HELLO.to_vec(); b.extend_from_slice(&[0;8]);
        let s=sha(&b); let d=sha(b"hello");
        assert!(check_object(1,5,&b,&s,&d).is_ok());
        b[10]=1;
        assert_eq!(decode_with_digest(1,5,&b).unwrap().1,d);
        assert!(check_object(1,5,&b,&s,&d).is_err());
    }
    #[test] fn valid_stream_mutation() {
        let mut b=HELLO.to_vec(); b[5]=b'j';
        assert!(decode_with_digest(1,5,&b).is_ok());
        assert!(check_object(1,5,&b,&sha(&b),&sha(b"hello")).is_err());
    }
    #[test] fn swapped_digest() {
        assert!(check_object(0,4,b"test",&sha(b"test"),&sha(b"abcd")).is_err());
    }
}

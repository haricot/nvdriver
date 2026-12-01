//! Offline audit only. Output is accounting metadata, never firmware bytes.
#[path = "../nvi3_gp104_descriptor_reader.rs"]
mod reader;
use flate2::{Decompress, FlushDecompress, Status};
mod integrity;

const LIMIT: usize = 16 * 1024 * 1024;
type R<T> = Result<T, &'static str>;

#[derive(Debug, PartialEq, Eq)]
struct Accounting { produced: usize, consumed: usize, residual: usize }

fn decode(flags: u32, declared: u32, stored: &[u8]) -> R<Accounting> {
    decode_with_digest(flags, declared, stored).map(|(a,_)| a)
}
fn decode_with_digest(flags: u32, declared: u32, stored: &[u8]) -> R<(Accounting,String)> {
    let n = declared as usize;
    if n == 0 || n > LIMIT || stored.is_empty() || stored.len() > LIMIT {
        return Err("object size");
    }
    if flags & 1 == 0 {
        if stored.len() != n { return Err("raw size mismatch"); }
        return Ok((Accounting { produced:n, consumed:n, residual:0 }, integrity::sha(stored)));
    }
    // One sentinel byte detects output exceeding the declared limit.
    let mut output = vec![0u8; n+1];
    let mut decoder = Decompress::new(false);
    let status = decoder.decompress(stored, &mut output, FlushDecompress::Finish)
        .map_err(|_| "invalid raw DEFLATE")?;
    let produced = usize::try_from(decoder.total_out()).map_err(|_| "output overflow")?;
    let consumed = usize::try_from(decoder.total_in()).map_err(|_| "input overflow")?;
    if status != Status::StreamEnd { return Err("missing stream end or output limit"); }
    // This fixed GP104 contract requires the full declared size, not merely a prefix.
    if produced != n || consumed == 0 || consumed > stored.len() {
        return Err("decoded length or consumption mismatch");
    }
    Ok((Accounting { produced, consumed, residual:stored.len()-consumed }, integrity::sha(&output[..produced])))
}

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let args:Vec<_> = std::env::args_os().collect();
    if args.len()==3 && args[1]=="--integrity" {
        return integrity::run(std::path::Path::new(&args[2]));
    }
    if args.len()!=2 { return Err("usage: decoder [--integrity] REFERENCE_OBJECT".into()); }
    let mut rows = Vec::new();
    reader::audit_objects(std::path::Path::new(&args[1]), |tag,address,storage,flags,declared,bytes| {
        let a=decode(flags,declared,bytes)?;
        rows.push(format!("{tag:#x} {address:#x} {storage:#x} {flags:#x} {declared} {} {} {} {}",
                          bytes.len(),a.produced,a.consumed,a.residual));
        Ok(())
    })?;
    for row in rows { println!("{row}"); }
    Ok(())
}
fn main() {
    if let Err(e)=run() { eprintln!("decode refused: {e}"); std::process::exit(1); }
}

#[cfg(test)]
mod tests {
    use super::*;
    // RFC 1951 final stored block containing "hello".
    const HELLO: &[u8] = &[1,5,0,250,255,104,101,108,108,111];
    #[test] fn exact_stream() {
        assert_eq!(decode(1,5,HELLO),Ok(Accounting{produced:5,consumed:10,residual:0}));
    }
    #[test] fn opaque_tail() {
        let mut b=HELLO.to_vec();
        b.extend_from_slice(&[0x5a;8]);
        assert_eq!(decode(1,5,&b),Ok(Accounting{produced:5,consumed:10,residual:8}));
    }
    #[test] fn raw() {
        assert_eq!(decode(0xa,4,b"test"),Ok(Accounting{produced:4,consumed:4,residual:0}));
        assert!(decode(0xa,5,b"test").is_err());
    }
    #[test] fn truncated() {
        for i in 0..HELLO.len() { assert!(decode(1,5,&HELLO[..i]).is_err()); }
    }
    #[test] fn corrupt() {
        assert!(decode(1,5,&[7,0,0]).is_err());
        let mut b=HELLO.to_vec(); b[3]=0;
        assert!(decode(1,5,&b).is_err());
    }
    #[test] fn size_mismatch() {
        assert!(decode(1,4,HELLO).is_err());
        assert!(decode(1,6,HELLO).is_err());
        assert!(decode(1,0,HELLO).is_err());
        assert!(decode(1,(LIMIT+1) as u32,HELLO).is_err());
    }
    #[test] fn fixed_huffman() {
        assert_eq!(decode(1,5,&[203,72,205,201,201,7,0]),
                   Ok(Accounting{produced:5,consumed:7,residual:0}));
    }
    #[test] fn second_stream_is_residual() {
        let mut b=HELLO.to_vec(); b.extend_from_slice(HELLO);
        assert_eq!(decode(1,5,&b),Ok(Accounting{produced:5,consumed:10,residual:10}));
    }
}

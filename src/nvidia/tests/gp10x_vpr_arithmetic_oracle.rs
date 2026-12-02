//! Differential comparison against the locally executed original RM oracle.
//! No dependencies or runtime access. Run explicitly with the generated corpus.
use nv_rs_core::mmu::gp10x_probe::vpr_decode::{indexed, sequential};

const HEADER: &str =
    "nvi3-vpr-v1 5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b 1286";

#[test]
#[ignore = "requires locally generated exact-RM Unicorn corpus"]
fn original_vpr_arithmetic_parity() {
    let path = std::env::var("NVDRIVER_VPR_ORACLE_TSV")
        .expect("set NVDRIVER_VPR_ORACLE_TSV to the fresh original oracle corpus");
    let text = std::fs::read_to_string(path).expect("read oracle corpus");
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some(HEADER),
        "oracle version/reference mismatch"
    );
    let mut cases = 0usize;
    for (i, line) in lines.enumerate() {
        let v: Vec<u64> = line
            .split_ascii_whitespace()
            .map(|w| u64::from_str_radix(w, 16).expect("hex oracle field"))
            .collect();
        assert_eq!(v.len(), 15, "case {i}: field count");
        let word = |n: usize| u32::try_from(v[n]).expect("raw u32");
        let raw = [word(0), word(1), word(2), word(3)];
        let idx = [word(4), word(5), word(6)];
        for j in 0..3 {
            assert_eq!(idx[j], (raw[j] & !3) | j as u32, "case {i}: indexed input");
        }
        let a = indexed(idx);
        let b = sequential(raw);
        assert_eq!(a.raw, idx);
        assert_eq!(b.raw, raw);
        assert_eq!(
            [a.start, a.last_inclusive, u64::from(a.flag)],
            v[7..10],
            "case {i}: indexed mismatch, words {idx:x?}"
        );
        assert_eq!(
            [
                b.start,
                b.end_exclusive,
                b.original_size,
                u64::from(b.flag),
                b.opaque
            ],
            v[10..15],
            "case {i}: sequential mismatch, words {raw:x?}"
        );
        assert_eq!(
            b.checked_size(),
            v[11].checked_sub(v[10]),
            "case {i}: checked size"
        );
        cases += 1;
    }
    assert_eq!(cases, 1286, "incomplete oracle corpus");
    println!(
        "NVDRIVER_NVI3_0B3B3B_VPR_PARITY=PASS cases={cases} indexed_fields=3 sequential_fields=5 field_matches={} physical_gpu_access=false",
        cases * 8
    );
}

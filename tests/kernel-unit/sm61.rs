// SPDX-License-Identifier: MIT
// Strict, straight-line interpreter for the nvcc 12.9 output of add_sm61.cu.
// The input is cuobjdump text. No instruction scheduling,
// QMD, firmware, physical dispatch, warp synchronization or CUDA API emulation.
fn sm61_program(dump: &str) -> Vec<Vec<&str>> {
    let (metadata, text) = dump.split_once("code for sm_61").expect("SM61 code");
    let info: Vec<_> = metadata
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .collect();
    for field in [
        "Value: Index : 0x0 Ordinal : 0x0 Offset : 0x0 Size : 0x8",
        "Value: Index : 0x0 Ordinal : 0x1 Offset : 0x8 Size : 0x8",
        "Value: Index : 0x0 Ordinal : 0x2 Offset : 0x10 Size : 0x4",
    ] {
        assert!(
            info.contains(&field.split_whitespace().collect()),
            "{field}"
        );
    }
    assert_eq!(metadata.matches("EIATTR_KPARAM_INFO").count(), 3);
    assert_eq!(text.matches("Function :").count(), 1);
    let mut lines = text.lines().map(str::trim).filter(|s| !s.is_empty());
    assert_eq!(lines.next(), Some("Function : add_sm61"));
    assert!(lines.next().unwrap().contains("EF_CUDA_SM61"));
    let mut program = Vec::new();
    for line in lines {
        if line.starts_with("/* 0x") && line.ends_with(" */") {
            continue;
        } // scheduling word
        let (pc, body) = line.split_once("*/").unwrap();
        let i = program.len();
        assert_eq!(pc, format!("/*{:04x}", 8 * (i + 1 + i / 3)));
        let (asm, _) = body.split_once(';').unwrap();
        let words: Vec<_> = asm
            .split_whitespace()
            .map(|s| s.trim_end_matches(','))
            .collect();
        let exit = words == ["EXIT"];
        program.push(words);
        if exit {
            return program;
        }
    }
    panic!("missing EXIT")
}

fn sm61_reg(name: &str) -> usize {
    let name = name.strip_suffix(".reuse").unwrap_or(name);
    name.strip_prefix('R').unwrap().parse().unwrap()
}

fn run_sm61_thread(tx: &Transaction<Model>, program: &[Vec<&str>], tid: u32, delta: u32) {
    let mut r = [None::<u32>; 256];
    let mut carry = None;
    let (mut loads, mut stores) = (0, 0);
    let params = [
        OUTPUT as u32,
        (OUTPUT >> 32) as u32,
        INPUT as u32,
        (INPUT >> 32) as u32,
        delta,
    ];
    let offset = 4 * u64::from(tid);
    assert!(offset < Bar1::PAGE);
    for instruction in program {
        let reg = |name| r[sm61_reg(name)].expect("read before write");
        let address = |operand: &str, base| {
            let lo = sm61_reg(
                operand
                    .strip_prefix('[')
                    .unwrap()
                    .strip_suffix(']')
                    .unwrap(),
            );
            let va = u64::from(r[lo].unwrap()) | (u64::from(r[lo + 1].unwrap()) << 32);
            assert_eq!(va, base + offset, "unexpected access for thread {tid}");
            mapped_page(tx, base).unwrap().0 + offset
        };
        let e = &tx.backend().engine;
        match instruction.as_slice() {
            // Stack pointer prologue. A stack use would read an undefined register.
            ["MOV", "R1", "c[0x0][0x20]"] => r[1] = None,
            ["S2R", dst, "SR_TID.X"] => r[sm61_reg(dst)] = Some(tid),
            [op @ ("SHL" | "SHR.U32"), dst, src, shift] => {
                let n = u32::from_str_radix(shift.strip_prefix("0x").unwrap(), 16).unwrap();
                r[sm61_reg(dst)] = Some(if *op == "SHL" {
                    reg(src) << n
                } else {
                    reg(src) >> n
                });
            }
            [op @ ("IADD" | "IADD.X"), dst, src, arg] => {
                let arg = arg
                    .strip_prefix("c[0x0][0x")
                    .unwrap()
                    .strip_suffix(']')
                    .unwrap();
                let byte = usize::from_str_radix(arg, 16)
                    .unwrap()
                    .checked_sub(0x140)
                    .unwrap();
                assert!(byte.is_multiple_of(4));
                let cin = if *op == "IADD.X" {
                    carry.take().expect("missing carry")
                } else {
                    false
                };
                let result = u64::from(reg(src)) + u64::from(params[byte / 4]) + u64::from(cin);
                let dst = if let Some(name) = dst.strip_suffix(".CC") {
                    carry = Some(result >> 32 != 0);
                    name
                } else {
                    dst
                };
                r[sm61_reg(dst)] = Some(result as u32);
            }
            ["LDG.E", dst, src] => {
                let word = e.pramin_read32_checked(address(src, INPUT)).unwrap();
                r[sm61_reg(dst)] = Some(word);
                loads += 1;
            }
            ["STG.E", dst, src] => {
                e.pramin_write32_checked(address(dst, OUTPUT), reg(src))
                    .unwrap();
                stores += 1;
            }
            ["EXIT"] => {
                assert_eq!((loads, stores), (1, 1));
                return;
            }
            _ => panic!("unsupported SM61 instruction {instruction:?}"),
        }
    }
    panic!("thread did not exit")
}

#[test]
#[ignore = "compile the SM61 cubin with tools/gp104/sm61_offline.sh"]
fn gp104_resident_cubin_sm61() {
    let dump = std::fs::read_to_string(std::env::var_os("NV_RS_GP104_SM61_DUMP").unwrap()).unwrap();
    let program = sm61_program(&dump);
    let mut tx = Model::maxq().transaction();
    tx.activate().unwrap();
    let generation = tx.backend().engine.runtime_gen;
    for (threads, delta) in [(32, 1), (257, 0x8000_0001), (1024, u32::MAX)] {
        let mut input = [0; Bar1::PAGE as usize];
        for i in 0..threads {
            le::idx::put_u32(&mut input, i * 4, u32::MAX.wrapping_sub(i as u32 * 0x10203));
        }
        let mut output = [0xa5; Bar1::PAGE as usize];
        copy_page(&tx, INPUT, &mut input, true).unwrap();
        copy_page(&tx, OUTPUT, &mut output, true).unwrap();
        for tid in 0..threads {
            run_sm61_thread(&tx, &program, tid as u32, delta);
        }
        copy_page(&tx, OUTPUT, &mut output, false).unwrap();
        for i in 0..threads {
            let expected = le::idx::u32(&input, i * 4).wrapping_add(delta);
            assert_eq!(le::idx::u32(&output, i * 4), expected, "thread {i}");
        }
        assert!(output[4 * threads..].iter().all(|&b| b == 0xa5));
        copy_page(&tx, INPUT, &mut output, false).unwrap();
        assert_eq!(input, output);
        assert_eq!(tx.backend().engine.runtime_gen, generation);
    }
    tx.retire().unwrap();
    assert!(!tx.backend().owner.occupied());
}

// SPDX-License-Identifier: MIT
// Strict, straight-line interpreter for the nvcc 12.9 output of add_sm61.cu.
// SASS text is matched against the cubin bytes fetched via the Pascal packet.
// No warp scheduling, firmware, physical dispatch or CUDA API emulation.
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

fn run_sm61_thread(tx: &Transaction<Model>, program: &[Vec<&str>], tid: u32, params: &[u32; 5]) {
    let mut r = [None::<u32>; 256];
    let mut carry = None;
    let (mut loads, mut stores) = (0, 0);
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

fn sm61_text(dump: &str, cubin: &[u8]) -> Vec<u8> {
    let (metadata, sass) = dump.split_once("code for sm_61").unwrap();
    let section = |name| {
        let row: Vec<_> = metadata
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|fields| fields.len() == 10 && fields[5] == "PROGBITS" && fields[9] == name)
            .expect("cubin section");
        let offset = usize::from_str_radix(row[1], 16).unwrap();
        let size = usize::from_str_radix(row[2], 16).unwrap();
        &cubin[offset..offset + size]
    };
    assert_eq!(section(".nv.constant0.add_sm61"), [0; 0x154]);
    for attr in [
        "register count: 7",
        "frame size: 0x0",
        "min stack size: 0x0",
    ] {
        assert!(metadata.lines().any(|line| line.trim_end().ends_with(attr)));
    }
    let bytes: Vec<_> = sass
        .split("/* 0x")
        .skip(1)
        .flat_map(|s| u64::from_str_radix(&s[..16], 16).unwrap().to_le_bytes())
        .collect();
    assert_eq!(
        bytes,
        section(".text.add_sm61"),
        "SASS words, including scheduling"
    );
    bytes
}

#[test]
#[ignore = "compile the SM61 cubin with tools/gp104/sm61_offline.sh"]
fn gp104_resident_cubin_sm61() {
    run_sm61_model(Model::maxq(), sm61_image());
}

#[test]
#[ignore = "compile the SM61 cubin with tools/gp104/sm61_offline.sh"]
fn gp104_resident_transfer_cubin_sm61() {
    // Load external fixtures before entering the registered transfer.
    let image = sm61_image();
    transfer::with_test_probe(|held, layout, pci| {
        assert_eq!(layout.binding().id.gpu_id, 0x100);
        run_sm61_model(Model::registered(held, layout, pci), image);
        Ok(())
    })
    .unwrap();
}

struct Sm61Image {
    dump: String,
    code: Vec<u8>,
    vectors: Option<Vec<u8>>,
}

fn sm61_image() -> Sm61Image {
    let path = std::path::PathBuf::from(std::env::var_os("NV_RS_GP104_SM61_DUMP").unwrap());
    let dump = std::fs::read_to_string(&path).unwrap();
    let code = sm61_text(&dump, &std::fs::read(path.with_extension("cubin")).unwrap());
    let vectors = std::env::var_os("NV_RS_GP104_SM61_ORACLE").map(|path| {
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(bytes.len(), 3 * 624);
        bytes
    });
    Sm61Image {
        dump,
        code,
        vectors,
    }
}

fn run_sm61_model(model: Model, image: Sm61Image) {
    let Sm61Image {
        dump,
        mut code,
        vectors,
    } = image;
    let program = sm61_program(&dump);
    let mut tx = model.transaction();
    tx.activate().unwrap();
    let generation = tx.backend().engine.runtime_gen;
    let m = tx.backend();
    assert!(m.published && m.claim.occupied() && m.fifo_matches());
    assert_eq!(m.engine.gpu_id, m.layout.binding().id.gpu_id);
    assert_eq!(m.engine.pci, m.mock.pci());
    let lists = m.engine.runlist_bufs;
    let link = gp104_compute::GrReadback::gr_link(&Model::gr_view(&m.engine, &m.channels)).unwrap();
    for (i, (threads, delta)) in [(32, 1), (257, 0x8000_0001), (1024, u32::MAX)]
        .into_iter()
        .enumerate()
    {
        let trial = Challenge::new(
            tx.backend().layout.binding().id,
            FIFO_VA,
            threads as u32,
            i as u32 + 1,
            delta,
        )
        .unwrap();
        let mut input = [0; Bar1::PAGE as usize];
        let mut output = [0; Bar1::PAGE as usize];
        trial.prepare_pages(&mut input, &mut output);
        let guards = output;
        let mut packet = Packet::encode(Request::Add(trial));
        if let Some(bytes) = &vectors {
            packet.compare_original(&bytes[i * 624..(i + 1) * 624]);
        }
        copy_page(&tx, INPUT, &mut input, true).unwrap();
        copy_page(&tx, OUTPUT, &mut output, true).unwrap();
        let slot = packet.submit(&tx, &mut code).unwrap();
        assert_eq!(slot as usize, i);
        let fetched = packet.fetch(&tx, slot, &code).unwrap();
        assert!(!packet.completed(&tx).unwrap());
        for tid in 0..fetched.threads {
            run_sm61_thread(&tx, &program, tid, &fetched.params);
        }
        // Model the QMD release only after every thread has exited.
        let signal = mapped_page(&tx, fetched.release).unwrap().0;
        tx.backend()
            .engine
            .pramin_write32_checked(signal, fetched.payload)
            .unwrap();
        assert_eq!(
            packet.completion(&tx).unwrap(),
            Some(Completion::Add {
                id: tx.backend().layout.binding().id,
                payload: fetched.payload,
                threads: fetched.threads,
            })
        );
        assert!(!packet.completed(&tx).unwrap());
        copy_page(&tx, OUTPUT, &mut output, false).unwrap();
        for i in 0..threads {
            let expected = le::idx::u32(&input, i * 4).wrapping_add(delta);
            assert_eq!(le::idx::u32(&output, i * 4), expected, "thread {i}");
        }
        assert_eq!(output[4 * threads..], guards[4 * threads..]);
        copy_page(&tx, INPUT, &mut output, false).unwrap();
        assert_eq!(input, output);
        let m = tx.backend();
        assert_eq!(m.engine.runtime_gen, generation);
        assert!(m.claim.occupied() && m.fifo_matches());
        assert_eq!(m.engine.runlist_bufs, lists);
        assert!(
            gp104_compute::GrReadback::gr_link(&Model::gr_view(&m.engine, &m.channels))
                == Some(link)
        );
    }
    tx.retire().unwrap();
    assert!(!tx.backend().claim.occupied());
}

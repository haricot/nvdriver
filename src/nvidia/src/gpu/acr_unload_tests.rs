extern crate std;
use super::*;
use crate::gpu::{
    acr_load::tests::{firmware, model, numbers, status_of, Model},
    wpr_blob::tests::sha256,
};
use std::{boxed::Box, format, string::String, string::ToString, vec, vec::Vec};

impl Services for Model {
    fn power_slot_160(&mut self) -> Result<NvStatus, NvStatus> {
        let status = self.n("pg");
        self.trace.push(format!("pg:{status:x}"));
        Ok(NvStatus(status))
    }
    fn interrupt_service(&mut self) -> Result<(), NvStatus> {
        self.trace.push("is:0".to_string());
        Ok(())
    }
    fn memory_slot_f10(&mut self) -> Result<(), NvStatus> {
        self.trace.push("mf".to_string());
        Ok(())
    }
    fn vbios_slot_1b8(&mut self) -> Result<(), NvStatus> {
        self.trace.push("vb".to_string());
        Ok(())
    }
}

fn inputs_of(model: &Model) -> Inputs {
    let flag = |key: &str| model.n(key) != 0;
    Inputs {
        acr: AcrBytes {
            byte_37b: flag("a37b"),
            byte_37f: flag("a37f"),
            byte_390: flag("a390"),
            byte_391: flag("a391"),
            ..AcrBytes::GV100
        },
        gpu: GpuFlags {
            byte_915: flag("g915"),
            byte_917: flag("g917"),
            byte_918: flag("g918"),
            byte_919: false,
            byte_926: flag("g926"),
        },
        gpu_91d: flag("g91d"),
        gpu_69e4: model.n("g69e4"),
        gpu_22c0_1eb: flag("o1eb"),
        gpu_914: flag("g914"),
        gpu_252c: model.n("g252c"),
        gpu_97c: flag("g97c"),
        gpu_4de4: flag("g4de4"),
        gpu_e00: model.n("ge00") as u16,
        gpu_997: false,
        mc_present: flag("mc"),
        pmu_9a2: flag("p9a2"),
        pmu_state: model.n("ps"),
        gpu_1e70_108: flag("k108"),
        lpwr_234: flag("lp234"),
        memory_8ccf: flag("m8ccf"),
        vbios_2d8: flag("v2d8"),
        // The harness has a GPU+22c8 object without the +11d8 child.
        clock: clock_gating::Inputs {
            gpu_22c8: Some(clock_gating::Object22c8 {
                ptr_11c0: false,
                byte_269: false,
                byte_280: false,
                child_11d8: None,
            }),
            gpu_6d41: false,
        },
        // What the emulated stack held in the three reserved words and in
        // the two argument words of the boot descriptor.
        stale: [0, 0, 0x800, 0, 0],
        max_imem_words: 0x1_0000,
    }
}

/// The gate on the readings of transcript lines 37715 to 37722 (OBJACR
/// PreInitLocked reaches it at first open) and on those the traced Load left.
#[test]
fn gate_reads_region_1_as_the_transcript_shows() {
    let mut empty = model("g6=0 fail=", "100cd4=fffe02,3,8000000,8000001", "", &[]);
    assert!(!region_set(&mut empty, AcrBytes::GV100).unwrap());
    assert_eq!(
        empty.trace.join(" "),
        "g6:0 w:100cd4:2 r:100cd4:fffe02 w:100cd4:3 r:100cd4:3 w:100cd4:0 r:100cd4:8000000 \
         w:100cd4:1 r:100cd4:8000001"
    );
    let mut set = model(
        "g6=0 fail=",
        "100cd4=7fde802,7fdf403,80000c0,80000c1",
        "",
        &[],
    );
    assert!(region_set(&mut set, AcrBytes::GV100).unwrap());
    // OBJACR+37b set: no register access.
    let mut disabled = model("g6=0 fail=", "", "", &[]);
    let acr = AcrBytes {
        byte_37b: true,
        ..AcrBytes::GV100
    };
    assert!(!region_set(&mut disabled, acr).unwrap());
    assert!(disabled.trace.is_empty());
    assert_eq!(pmu().base, 0x10_a000);
    assert_eq!(DMA_WORDS + DMA_INDEX * 4, 0x10_ae10);
}

#[test]
fn gp104_unload_gate_matches_emulated_wpr_cases() {
    let acr = AcrBytes {
        byte_37b: false,
        byte_37f: true,
        byte_380: false,
        byte_38a: false,
        byte_38b: false,
        byte_390: false,
        byte_391: false,
    };
    let mut refused = model("g6=56 fail=", "", "", &[]);
    assert!(!region_set(&mut refused, acr).unwrap());
    assert_eq!(refused.trace.join(" "), "g6:56");
    for (words, expected) in [
        ("100cd4=1ffffe02,3,c0,c1", false),
        ("100cd4=2,3,c0,c1", true),
        ("100cd4=602,403,c0,c1", true),
        ("100cd4=402,603,c0,c1", true),
    ] {
        let mut io = model("g6=0 fail=", words, "", &[]);
        assert_eq!(region_set(&mut io, acr).unwrap(), expected, "{words}");
        assert_eq!(io.trace.len(), 9);
    }
}

#[test]
fn gp104_mode6_status_matches_original_reads() {
    let mut trace = Vec::new();
    for use_sec2 in [1u32, 0] {
        let mut falcon = pmu();
        if use_sec2 == 1 {
            falcon.base = acr_load::SEC2_BASE;
        }
        for first in (0u32..256).chain([0x100, 0x8000_0000, 0xbad0_0002, 0xcafe_beef, u32::MAX]) {
            let fixture = || {
                let mut io = Model::default();
                io.reads.insert(falcon.base + 0x40, vec![first]);
                io.reads
                    .insert(falcon.base + 0x44, vec![first ^ 0x55, first ^ 0xaa]);
                io
            };
            let mut io = fixture();
            let status = acr_load::run_status(&mut io, &falcon).unwrap();
            if use_sec2 == 1 {
                let mut sec2 = fixture();
                let (result, observed) =
                    crate::gpu::gp106_acr_verify::check_mailbox(&mut sec2).unwrap();
                assert_eq!(result, status);
                assert_eq!(sec2.trace, io.trace);
                assert_eq!((observed.first, observed.second), (first, first ^ 0x55));
                assert_eq!(observed.secondary, (first == 0xb).then_some(first ^ 0xaa));
            }
            for value in [use_sec2, status.0, io.trace.len() as u32] {
                trace.extend_from_slice(&value.to_le_bytes());
            }
            for entry in &io.trace {
                let (register, value) = entry.strip_prefix("r:").unwrap().split_once(':').unwrap();
                for field in [register, value] {
                    trace.extend_from_slice(&u32::from_str_radix(field, 16).unwrap().to_le_bytes());
                }
            }
        }
    }
    assert_eq!(
        sha256(&trace),
        "6efb63b487afaf879f093a99ef578b19fa2e240580e4ed1c691ef90c6abe571f"
    );
}

const GP104_IMAGE: u32 = 0x114_13c0;
const GP104_SIGNATURES: u32 = 0x114_10e8;

fn gp104_mode6_pack() -> Vec<u8> {
    let raw = std::fs::read(std::env::var_os("NV_RS_RM_OBJECT").unwrap()).unwrap();
    assert_eq!(
        sha256(&raw),
        "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
    );
    let image_bundle = GP104_IMAGE;
    let signatures = GP104_SIGNATURES;
    let loader = 0x114_32e0;
    let records = [
        (0x115_26c8, image_bundle, 0x23, 5376, 0xb, 0x1dd_3f40, 2524),
        (0x115_26e0, image_bundle, 0x18, 36, 0xb, 0x1dd_3f10, 27),
        (0x115_2a58, signatures, 0x3d, 16, 0xa, 0x1db_a770, 16),
        (0x115_2a70, signatures, 0x39, 16, 0xa, 0x1db_a760, 16),
        (0x115_2a88, signatures, 0x3b, 4, 0xa, 0x1db_a754, 4),
        (0x115_2aa0, signatures, 0x3a, 4, 0xa, 0x1db_a750, 4),
        (0x114_fb00, loader, 0x12, 24, 2, 0x1f0_4330, 24),
        (0x114_fb18, loader, 0x23, 768, 0xb, 0x1f0_4200, 303),
    ];
    crate::gpu::firmware_pack::tests::build(&records.map(
        |(descriptor, root, tag, decoded, flags, offset, stored)| {
            (
                descriptor,
                root,
                tag,
                decoded,
                flags,
                &raw[offset..offset + stored],
            )
        },
    ))
}

fn gp104_mode6_inputs() -> Inputs {
    let mut inputs = inputs_of(&model(
        "fail= a37b=0 a37f=1 a390=0 a391=0 g252c=0 g4de4=0 g69e4=0 g914=0 g915=1 \
         g917=0 g918=0 g91d=0 g926=0 g97c=0 ge00=0 k108=0 lp234=0 m8ccf=0 mc=1 \
         o1eb=0 p9a2=0 ps=0 v2d8=0",
        "",
        "",
        &[],
    ));
    inputs.stale = [0; 5];
    inputs
}

#[test]
#[ignore = "requires NV_RS_RM_OBJECT and NV_RS_GP104_PMU_ORACLE from --pmu-cycle"]
fn gp104_mode6_launch_and_reset_match_original() {
    let vectors =
        std::fs::read_to_string(std::env::var_os("NV_RS_GP104_PMU_ORACLE").unwrap()).unwrap();
    assert_eq!(
        sha256(vectors.as_bytes()),
        "fd86b7e2a8b44c53dbd4f365ca5be4ccfe51e00a621ec48c3f9b0781f8fe8e8b"
    );
    let bytes = gp104_mode6_pack();
    let pack = Pack::parse(&bytes).unwrap();
    let mut workspace = Box::new(Workspace::new());
    let inputs = gp104_mode6_inputs();
    let mut launches = 0;
    let mut recoveries = 0;
    // Supplemental negative control from --pmu-cycle (mailbox_fe_control).
    // Protocol: NVIDIA 580 mode 6 (PMU launcher followed by SEC2 0x87040 == 0;
    // 0xfe yields RM status 0xffff). Distinct from linux-firmware/Nouveau v6.18
    // `gp102_acr_unload_fwif` (PMU 0x10a040 == 0x1d).
    // Preserve the pinned 42 cases and their on-disk format.
    let mut control: Vec<_> = vectors.lines().next().unwrap().split('|').collect();
    assert_eq!(control[0], "normal");
    let reads = control[1].replace("87040=0 ", "87040=fe ");
    assert_ne!(reads, control[1]);
    control[0] = "mailbox_fe";
    control[1] = &reads;
    control[3] = "1,14,0,1,300,0,1";
    control[4] = "9bf5aa30259b7b34954c98cd35c68ad25f44621d2e6d734e1eb6dd4517737c72";
    control[6] = "ffff";
    let extra = control.join("|");
    for row in vectors.lines().chain([extra.as_str()]) {
        let fields: Vec<_> = row.split('|').collect();
        assert_eq!(fields.len(), 9);
        let label = fields[0];
        let recovery = label.starts_with("reset_");
        let fixture = || {
            model(
                "g6=0 fail= ps=0 pg=0",
                fields[1],
                fields[2],
                &[0x1_2345_6000],
            )
        };
        let mut io = fixture();
        let mut falcon = PmuFalcon {
            byte_3aa: true,
            ..PmuFalcon::default()
        };
        let mut state = PmuState::default();
        let mut acr_37d = true;
        let mut phases = fixture();
        if recovery {
            idle_wait(&mut phases, &pmu(), &falcon, &inputs).unwrap();
        }
        let held = reset(&mut phases, &pmu(), &falcon, &inputs, false).unwrap();
        let mut observed = vec![u64::from(held.0)];
        if !recovery || held == NvStatus::OK {
            let released = reset(&mut phases, &pmu(), &falcon, &inputs, true).unwrap();
            observed.push(u64::from(released.0));
        }
        assert_eq!(observed, numbers(fields[7], ','), "{label} reset phases");
        let status = if recovery {
            recoveries += 1;
            pmu_reset_sequence(&mut io, &falcon, &inputs).unwrap()
        } else {
            launches += 1;
            let mut buffer = vec![0; 5376 + flcn::SCRATCH_TAIL_BYTES];
            let prepared = flcn::prepare_tagged(
                &pack,
                GP104_IMAGE,
                GP104_SIGNATURES,
                false,
                acr_load::HS_TAGS,
                &mut workspace,
                &mut buffer,
            )
            .unwrap()
            .unwrap();
            let mut image = Image {
                prepared,
                bytes: 5376,
            };
            let mut scratch = vec![0; loader_scratch_bytes(&pack).unwrap()];
            let result = unload(
                &mut io,
                &pack,
                &mut workspace,
                &mut image,
                &mut scratch,
                &mut falcon,
                &mut state,
                &mut acr_37d,
                &inputs,
            )
            .unwrap();
            assert_eq!(io.allocations.len(), 1);
            assert_eq!(sha256(&io.allocations[0].data), fields[8], "{label} image");
            let end = io.trace.iter().position(|event| event == "gs:0").unwrap();
            io.trace.drain(..=end);
            result
        };
        assert!(io.checks.is_empty(), "{label} unused time checks");
        assert_eq!(
            status.0,
            u32::from_str_radix(fields[6], 16).unwrap(),
            "{label} result"
        );
        let flags = [
            u64::from(acr_37d),
            u64::from(state.word_f60),
            u64::from(state.byte_42f),
            u64::from(state.saved_mailbox.is_some()),
            u64::from(state.saved_mailbox.unwrap_or(0)),
            u64::from(falcon.byte_3a7),
            u64::from(falcon.byte_3aa),
        ];
        assert_eq!(flags.as_slice(), numbers(fields[3], ','), "{label} state");
        assert_eq!(
            io.trace.len(),
            fields[5].parse::<usize>().unwrap(),
            "{label} event count"
        );
        assert_eq!(
            sha256(io.trace.join(" ").as_bytes()),
            fields[4],
            "{label} trace"
        );
    }
    assert_eq!((launches, recoveries), (24 + 1, 18));
}

#[test]
#[ignore = "requires NV_RS_RM_OBJECT pointing to the pinned 580.178.04 object"]
fn gp104_mode6_copy_and_launcher_match_until_reset_read() {
    let bytes = gp104_mode6_pack();
    let pack = Pack::parse(&bytes).unwrap();
    let mut workspace = Box::new(Workspace::new());
    let mut scratch = vec![0; loader_scratch_bytes(&pack).unwrap()];
    let inputs = gp104_mode6_inputs();
    let mut traces = Vec::new();
    for (word, digest) in [
        (
            0,
            "568582987586b290685170236911ad88da6de13988435a24141ef364d1b011cc",
        ),
        (
            1 << 20,
            "ebc641bdf6e68c6c7003f01f964bc5022c76a9aec3dd2786aa02bbf6fdbb09f6",
        ),
    ] {
        let mut buffer = vec![0; 5376 + flcn::SCRATCH_TAIL_BYTES];
        let prepared = flcn::prepare_tagged(
            &pack,
            GP104_IMAGE,
            GP104_SIGNATURES,
            word != 0,
            acr_load::HS_TAGS,
            &mut workspace,
            &mut buffer,
        )
        .unwrap()
        .unwrap();
        assert_eq!(prepared.signature_bytes, 16);
        assert_eq!(prepared.signature_count, 1);
        assert_eq!(prepared.versions, [0; 3]);
        let outputs = [
            sha256(prepared.image),
            sha256(&prepared.layout.0.map(u32::to_le_bytes).concat()),
            sha256(&prepared.production_signature[..16]),
            sha256(&prepared.debug_signature[..16]),
            sha256(&prepared.patch_location.to_le_bytes()),
            sha256(&prepared.patch_index.to_le_bytes()),
        ];
        assert_eq!(
            sha256(outputs.concat().as_bytes()),
            "8b74b0f24274b4fdd0e7e450d1000fd29e2701154a7b144026393149865a1d1e"
        );
        let mut image = Image {
            prepared,
            bytes: 5376,
        };
        for state in [None, Some(2), Some(0x8000_0000), Some(u32::MAX)] {
            let inputs = Inputs {
                gpu: GpuFlags {
                    byte_915: false,
                    ..inputs.gpu
                },
                mc_present: state.is_some(),
                pmu_state: state.unwrap_or(0),
                ..inputs
            };
            for cached in [false, true] {
                if state.is_none() && cached {
                    continue;
                }
                let mut io = model(
                    "g6=0 fail=",
                    &format!("100cd4=402,603,c0,c1 10ac08={word:x}"),
                    "",
                    &[0x1_2345_6000],
                );
                let saved_mailbox = cached.then_some(0xabcd_ef01);
                let mut pmu_state = PmuState {
                    saved_mailbox,
                    ..PmuState::default()
                };
                let mut acr_37d = true;
                let result = unload(
                    &mut io,
                    &pack,
                    &mut workspace,
                    &mut image,
                    &mut scratch,
                    &mut PmuFalcon::default(),
                    &mut pmu_state,
                    &mut acr_37d,
                    &inputs,
                );
                assert_eq!(
                    result,
                    Ok(NvStatus(if state.is_none() { 0x56 } else { 0x63 }))
                );
                assert!(acr_37d);
                assert_eq!(pmu_state.saved_mailbox, saved_mailbox);
                assert_eq!(pmu_state.word_f60, 0x14);
                assert_eq!(io.allocations.len(), 1);
                assert_eq!(sha256(&io.allocations[0].data), digest);
                assert_eq!(
                    io.trace.join(" "),
                    format!(
                        "g6:0 w:100cd4:2 r:100cd4:402 w:100cd4:3 r:100cd4:603 w:100cd4:0 \
                         r:100cd4:c0 w:100cd4:1 r:100cd4:c1 r:10ac08:{word:x} \
                         dc:1500:100:1:1:1:0:0 da:a7:1500:0:123456000 gs:1 m:123456000:1500:0 \
                         s:123456000+1500 u:123456000:0 gs:0 df:123456000 dd:123456000"
                    )
                );
            }
        }
        for state in [0, 1] {
            for cached in [false, true] {
                for (device, gpu_997, pmc_20c) in [
                    (0x8fu32, false, 0x206c_d0ccu32),
                    (0, true, 0),
                    (0x70, false, 0x1357_2468),
                    (u32::MAX, true, u32::MAX),
                    (0x60, false, 0),
                ] {
                    let inputs = Inputs {
                        pmu_state: state,
                        gpu_997,
                        ..inputs
                    };
                    let mut io = model(
                        "g6=0 fail=",
                        &format!(
                            "100cd4=402,603,c0,c1 10ac08={word:x} 10a040=12345678 \
                             80={device:x} 20c={pmc_20c:x}"
                        ),
                        "",
                        &[0x1_2345_6000],
                    );
                    io.stop_before_read = Some(0x10_a3c0);
                    let mut pmu_state = PmuState {
                        saved_mailbox: cached.then_some(0xabcd_ef01),
                        ..PmuState::default()
                    };
                    let mut falcon = PmuFalcon {
                        byte_3a7: true,
                        byte_3aa: true,
                        ..PmuFalcon::default()
                    };
                    let mut acr_37d = true;
                    let result = unload(
                        &mut io,
                        &pack,
                        &mut workspace,
                        &mut image,
                        &mut scratch,
                        &mut falcon,
                        &mut pmu_state,
                        &mut acr_37d,
                        &inputs,
                    );
                    assert_eq!(result, Err(Error::Provider(NvStatus::NOT_SUPPORTED)));
                    assert!(acr_37d && !falcon.byte_3a7 && !falcon.byte_3aa);
                    assert_eq!(pmu_state.word_f60, 0);
                    assert_eq!(
                        pmu_state.saved_mailbox,
                        Some(if cached { 0xabcd_ef01 } else { 0x1234_5678 })
                    );
                    assert_eq!(sha256(&io.allocations[0].data), digest);
                    let (code, header) = scratch.split_at(768);
                    assert_eq!(
                        sha256(code),
                        "18328b687f89e21857dddffc7ed8d41b6554367b95660af0b158e9dd3bba8293"
                    );
                    assert_eq!(u32::from_le_bytes(header[12..16].try_into().unwrap()), 512);
                    assert_eq!(io.trace.last().unwrap(), "stop:10a3c0");
                    let begin = io.trace.iter().position(|event| event == "gs:0").unwrap() + 1;
                    traces.push(io.trace[begin..io.trace.len() - 1].join(" "));
                }
            }
        }
    }
    assert_eq!(traces.len(), 40);
    assert_eq!(
        sha256(traces.join("\n").as_bytes()),
        "88c87cd9e86706d545f5c81dc7077ac0eb9e7653af9041522db933c89e354cfe"
    );
}

#[test]
#[ignore = "requires the original-instruction oracle and the GV100 firmware container"]
fn compare_original_acr_unload() {
    let oracle = std::fs::read_to_string(
        std::env::var_os("NV_RS_ACR_UNLOAD_ORACLE").expect("run the oracle harness first"),
    )
    .unwrap();
    let expected_image =
        std::fs::read(std::env::var_os("NV_RS_ACR_UNLOAD_IMAGE").expect("run the harness"))
            .unwrap();
    let firmware = firmware();
    let pack = Pack::parse(&firmware.bytes).unwrap();
    assert!(records_present(&pack));
    let mut workspace = Box::new(Workspace::new());
    let mut scratch = vec![0u8; scratch_bytes(&pack).unwrap()];
    let (mut rows, mut images) = (0, 0);
    for (number, line) in oracle.lines().enumerate() {
        let fields: Vec<&str> = line.split('|').collect();
        let context = format!("row {} {}", number + 1, fields[1]);
        assert_eq!(fields[0], "U", "{context}");
        // The constructor's read of the fuse word is not part of the row.
        let dma = numbers(
            fields[1]
                .split_whitespace()
                .find_map(|item| item.strip_prefix("dma="))
                .unwrap(),
            ',',
        );
        let mut model = model(fields[1], fields[2], fields[3], &dma);
        let fuse = model.n("fuse");
        model.reads.entry(0x10_ac08).or_insert_with(|| vec![fuse]);
        let inputs = inputs_of(&model);
        let (mut image, rest) = prepare(&mut model, &pack, &mut workspace, &mut scratch)
            .unwrap()
            .unwrap();
        assert_eq!(model.trace, [format!("r:10ac08:{fuse:x}")], "{context}");
        model.trace.clear();
        assert_eq!(image.upload_bytes(), 0x1800);
        let mut falcon = PmuFalcon {
            byte_3a7: model.n("f3a7") != 0,
            // What the PMU configuration leaves in the harness state.
            byte_3aa: true,
            byte_3af: model.n("f3af") != 0,
            byte_3bb: model.n("f3bb") != 0,
            ..PmuFalcon::default()
        };
        let mut pmu_state = PmuState::default();
        let mut acr_37d = false;
        let result = unload(
            &mut model,
            &pack,
            &mut workspace,
            &mut image,
            rest,
            &mut falcon,
            &mut pmu_state,
            &mut acr_37d,
            &inputs,
        );
        assert_eq!(model.trace.join(" "), fields[7], "{context}");
        assert_eq!(status_of(result), fields[4], "{context}");
        let uploaded = model
            .allocations
            .iter()
            .find(|allocation| allocation.address.is_some());
        let state: String = format!(
            "a37d={:x} a37f={:x} pf60={:x} p42f={:x} pf34={:x} pf38={:x} pf40=0 f3a7={:x} \
             f3aa={:x} f28c4=0 img={}",
            u8::from(acr_37d),
            u8::from(inputs.acr.byte_37f),
            pmu_state.word_f60,
            u8::from(pmu_state.byte_42f),
            u8::from(pmu_state.saved_mailbox.is_some()),
            pmu_state.saved_mailbox.unwrap_or(0),
            u8::from(falcon.byte_3a7),
            u8::from(falcon.byte_3aa),
            uploaded.map_or("-".to_string(), |allocation| sha256(&allocation.data))
        );
        assert_eq!(state, fields[5], "{context}");
        if let Some(allocation) = uploaded {
            if fuse == 0 && model.trace.iter().any(|token| token.starts_with("s:")) {
                assert_eq!(allocation.data, expected_image, "{context}");
                images += 1;
            }
        }
        rows += 1;
    }
    assert!(rows >= 171 && images >= 100, "{rows} rows, {images} images");
}

fn gp104_cold_pmu() -> Model {
    // Cold P4 inputs. The reset readbacks and the final halt are emulated.
    model(
        "fail= a37b=0 a37f=1 a390=0 a391=0 g252c=0 g4de4=0 g69e4=0 g914=0 g915=1 \
         g917=0 g918=0 g91d=0 g926=0 g97c=0 ge00=0 k108=0 lp234=1 m8ccf=0 mc=1 \
         o1eb=0 p9a2=0 pg=0 ps=0 v2d8=0",
        "10a040=300 80=8f 20c=206cd0cc 10a3c0=0,1,1,1,1,1,1,1,1,1,1,1,0 \
         1221fc=0 10a3c4=77 10a10c=80 10a04c=0 0=134000a1 10ae24=110 10a268=100 \
         2240c=0 10a108=400e0100 10a100=20,32",
        "",
        &[],
    )
}

#[test]
fn gp104_halt_checks_post_before_requesting_a_stop() {
    let mut io = gp104_cold_pmu();
    let inputs = inputs_of(&io);
    let state = PmuFalcon {
        byte_3b6: true,
        byte_3bb: true,
        ..PmuFalcon::default()
    };
    assert_eq!(halt(&mut io, &pmu(), &state, &inputs), Ok(NvStatus::OK));
    assert_eq!(io.trace, ["gs:1", "r:2240c:0", "gs:0"]);

    io.trace.clear();
    io.reads.insert(0x2240c, vec![2]);
    io.reads.insert(0x10a048, vec![0]);
    io.reads.insert(0x10a0a4, vec![0x200]);
    assert_eq!(halt(&mut io, &pmu(), &state, &inputs), Ok(NvStatus::OK));
    assert_eq!(
        io.trace,
        [
            "gs:1",
            "r:2240c:2",
            "pg:0",
            "ts:0:0",
            "r:10a048:0",
            "w:10a048:100",
            "w:10a0a4:2",
            "r:10a0a4:200",
            "gs:0"
        ]
    );
}

#[test]
#[ignore = "requires the stock 580.178.04 PMU loader and the captured P4 board PROM"]
fn gp104_devinit_launch_matches_original() {
    use crate::gpu::vbios_devinit;

    let board = std::fs::read(std::env::var_os("NV_RS_P4_PROM").unwrap()).unwrap();
    let image = vbios_devinit::parse_devinit_from_rom(&board).unwrap();
    let mut code = vec![0; vbios_devinit::MAX_DEVINIT_DMA_BYTES];
    let mut data = vec![0; vbios_devinit::MAX_DEVINIT_DMA_BYTES];
    let packed = vbios_devinit::pack_devinit_buffers(&board, &image, &mut code, &mut data).unwrap();
    let descriptor = vbios_devinit::build_pmu_bl_desc(&packed, 0x1_2345_6000, 0x2_3456_7000);
    let mut io = gp104_cold_pmu();
    let inputs = inputs_of(&io);
    let fw = std::fs::read(std::env::var_os("NV_RS_GP104_DEVINIT_FIRMWARE").unwrap()).unwrap();
    let pack = Pack::parse(&fw).unwrap();
    let mut workspace = Box::new(Workspace::new());
    let mut scratch = vec![0; loader_scratch_bytes(&pack).unwrap()];
    let mut falcon = PmuFalcon {
        byte_3b6: true,
        byte_3bb: true,
        ..PmuFalcon::default()
    };
    let mut pmu = PmuState::default();
    let status = launch(
        &mut io,
        &pack,
        &mut workspace,
        &mut scratch,
        &mut falcon,
        &mut pmu,
        &inputs,
        &descriptor,
        vbios_devinit::PMU_IMAGE_TYPE_DEVINIT,
    );
    assert_eq!(status, Ok(NvStatus::OK));
    assert_eq!(pmu.word_f60, 0xb);
    let registers: Vec<_> = io
        .trace
        .iter()
        .map(String::as_str)
        .filter(|entry| entry.starts_with("r:") || entry.starts_with("w:"))
        .collect();
    assert_eq!(registers.len(), 215);
    assert_eq!(
        sha256(registers.join(" ").as_bytes()),
        "ae77c6d78a06dbd57a6287a4475a6611499d28406a26ebae11ac96f2cbbcbb00"
    );
    for (mc_present, post, expected) in [
        (true, 2, NvStatus::OK),
        (true, 0, acr_load::GENERIC),
        (false, 2, NvStatus::NOT_SUPPORTED),
        (false, 0, acr_load::GENERIC),
    ] {
        let mut io = gp104_cold_pmu();
        io.reads.insert(0x1728, vec![0]);
        io.reads.insert(0x1724, vec![0x6800_e208]);
        io.reads.insert(0x1594, vec![0x7000_501b]);
        io.reads.insert(0x1598, vec![0x2208_1000]);
        io.reads.insert(0x10_a100, vec![0x20, 0x20, 0x32]);
        let post_reads = if mc_present {
            vec![0, post]
        } else {
            vec![post]
        };
        io.reads.insert(0x2_240c, post_reads);
        let inputs = Inputs {
            mc_present,
            ..inputs
        };
        let mut pmu = PmuState::default();
        let status = gp104_devinit_on_pmu(
            &mut io,
            &pack,
            &mut workspace,
            &mut scratch,
            &mut falcon,
            &mut pmu,
            &inputs,
            &descriptor,
        );
        assert_eq!(status, Ok(expected));
        assert_eq!(pmu.word_f60, NO_IMAGE);
        assert_eq!(io.trace.last(), Some(&format!("r:2240c:{post:x}")));
    }
}

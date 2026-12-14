extern crate std;
use super::*;
use crate::gpu::pmu_bar2::{
    self,
    tests::{gp104_dma_vectors, gp104_logger_vectors, gp104_plan, Replay},
};
use std::{collections::BTreeMap, format, string::String, string::ToString, vec::Vec};

const BUFFER_ADDRESS: u64 = 0x7_fdf7_d000;
const GP104_LOGGER: u64 = 0x4_0000_0000;
const BUFFER_BYTES: u32 = 0x19d0;
const SECOND_ADDRESS: u64 = 0x1_2340_0000;
const SECOND_BYTES: u32 = 0x1_f5b0;
const SURFACE_VA: u64 = 0x400_0000;
const BUFFER_VA: u64 = 0x500_0000;
/// Registers that belong to memory services in the transcript.
const SERVICE_REGISTERS: [u32; 6] = [
    0x10_0c80, 0x10_0cb8, 0x10_0cec, 0x10_0cbc, 0x7_0000, 0x13_73a0,
];

/// Join the two independent x86 oracles at the first bind. The address
/// returned to Load comes from Space::map_begin, never from the boot row.
struct Dma<'a> {
    io: Replay<'a>,
    space: pmu_bar2::Space,
    va: Option<u64>,
    logger_va: Option<u64>,
}

impl<'a> Dma<'a> {
    fn new(vectors: &'a str, plan: &'a crate::mmu::bar2_setup::Plan, inputs: &Inputs) -> Self {
        let name = if inputs.buffer {
            "logger_400000000"
        } else {
            "nominal"
        };
        let row = vectors
            .lines()
            .find(|line| line.split(';').next() == Some(name))
            .unwrap();
        let fields: Vec<_> = row.split(';').collect();
        let mut words = fields[1]
            .split_whitespace()
            .map(|s| u64::from_str_radix(s, 16).unwrap());
        assert_eq!(words.next(), Some(inputs.instance_address));
        assert_eq!(words.next(), Some(inputs.surface_address));
        assert_eq!(words.next(), Some(inputs.surface_bytes.into()));
        assert_eq!(words.next(), Some(0));
        let mut space = pmu_bar2::Space::gp104(words.next().unwrap().try_into().unwrap());
        let mut io = Replay::new(fields[0], fields[4], plan);
        io.expect(&format!("a:e:{:x}", inputs.instance_address));
        space
            .instance_block_zero(&mut io, plan, inputs.instance_address)
            .unwrap();
        io.expect(&format!("a:e:{:x}", inputs.surface_address));
        space
            .surface_zero(
                &mut io,
                plan,
                inputs.surface_address,
                inputs.surface_bytes.into(),
            )
            .unwrap();
        Self {
            io,
            space,
            va: None,
            logger_va: None,
        }
    }

    // Independent Unload, after the simulated Load. No firmware is running.
    fn retire(mut self, inputs: &Inputs) {
        let plan = self.io.plan;
        self.space.surface_cpu_unmap(&mut self.io).unwrap();
        assert_eq!(
            self.space.unmap(&mut self.io, plan, self.va.unwrap()),
            Ok(NvStatus::OK)
        );
        if inputs.buffer {
            let va = self.logger_va.unwrap();
            assert_eq!(va, 0x420_8000);
            assert_eq!(self.space.unmap(&mut self.io, plan, va), Ok(NvStatus::OK));
            self.io.expect(&format!("x:{GP104_LOGGER:x}"));
        }
        self.io.expect(&format!("x:{:x}", inputs.surface_address));
        self.io.expect(&format!("x:{:x}", inputs.instance_address));
        self.space.release().unwrap();
        assert!(self.io.exhausted() && self.space.root().is_none() && !self.space.in_use());
    }
}

/// Records every service call in the notation of the oracle harness.
#[derive(Default)]
struct Model<'a> {
    dma: Option<Dma<'a>>,
    logger: Option<u64>,
    reads: BTreeMap<u32, Vec<u32>>,
    checks: Vec<u32>,
    used_checks: Vec<u32>,
    settings: BTreeMap<String, String>,
    trace: Vec<String>,
    fail: BTreeMap<String, (u32, u32)>,
    counts: BTreeMap<String, u32>,
    inputs: Option<Inputs>,
    strict_checks: bool,
}

impl Model<'_> {
    fn setting(&self, name: &str) -> u32 {
        u32::from_str_radix(&self.settings[name], 16).unwrap()
    }

    fn failing(&mut self, kind: &str) -> u32 {
        let count = self.counts.entry(kind.to_string()).or_insert(0);
        *count += 1;
        match self.fail.get(kind) {
            Some((number, status)) if number == count => *status,
            _ => 0,
        }
    }

    fn address(&self, memory: Memory) -> (u64, u32) {
        let inputs = self.inputs.unwrap();
        match memory {
            Memory::Surface => (inputs.surface_address, inputs.surface_bytes),
            Memory::Buffer => (self.logger.unwrap_or(BUFFER_ADDRESS), BUFFER_BYTES),
            Memory::Second => (SECOND_ADDRESS, SECOND_BYTES),
        }
    }
}

impl Io for Model<'_> {
    type Timeout = ();

    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        let values = self
            .reads
            .get_mut(&offset)
            .unwrap_or_else(|| panic!("unexpected read {offset:#x}"));
        let value = if values.len() > 1 {
            values.remove(0)
        } else {
            values[0]
        };
        self.trace.push(format!("r:{offset:x}:{value:x}"));
        Ok(value)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.trace.push(format!("w:{offset:x}:{value:x}"));
        Ok(())
    }

    fn timeout_start(&mut self) -> Result<(), NvStatus> {
        self.trace.push("ts:0:0".to_string());
        Ok(())
    }

    fn timeout_check(&mut self, _: &mut (), line: u32) -> Result<NvStatus, NvStatus> {
        let status = if self.checks.is_empty() {
            assert!(!self.strict_checks, "unexpected extra timer check");
            0
        } else {
            self.checks.remove(0)
        };
        self.used_checks.push(status);
        self.trace.push(format!("tc:{line:x}:{status:x}"));
        Ok(NvStatus(status))
    }

    fn gpu_section(&mut self, begin: bool) -> Result<(), NvStatus> {
        self.trace.push(format!("gs:{}", u32::from(begin)));
        Ok(())
    }

    fn feature_state(&mut self, feature: u32, engine: u32) -> Result<u32, NvStatus> {
        let value = self.setting(&format!("fs{feature:x}"));
        self.trace
            .push(format!("fs:{feature:x}:{engine:x}:{value:x}"));
        Ok(value)
    }

    fn record_feature(&mut self, feature: u32, engine: u32, on: bool) -> Result<(), NvStatus> {
        self.trace
            .push(format!("rf:{feature:x}:{engine:x}:{}", u32::from(on)));
        Ok(())
    }

    fn vbios_slot_238(&mut self, argument: u32) -> Result<u32, NvStatus> {
        assert_eq!(argument, 6);
        let value = self.setting("vbios");
        self.trace.push(format!("v8:{value:x}"));
        Ok(value)
    }

    fn gcx_slot_30(&mut self) -> Result<NvStatus, NvStatus> {
        self.trace.push("gx".to_string());
        Ok(NvStatus::OK)
    }

    fn page_size(&mut self, memory: Memory) -> Result<NvStatus, NvStatus> {
        let status = self.failing("pagesize");
        let (address, _) = self.address(memory);
        self.trace.push(format!("ps:{address:x}:0:1:{status:x}"));
        Ok(NvStatus(status))
    }

    fn address_space_map(&mut self, memory: Memory) -> Result<Result<u64, NvStatus>, NvStatus> {
        let status = self.failing("vmap");
        let (address, bytes) = self.address(memory);
        let flags = if self.settings.contains_key("cache") && self.setting("cache") != 0 {
            0
        } else {
            0x10
        };
        self.trace.push(format!(
            "vm:{address:x}:{bytes:x}:{flags:x}:0:0:ffffffffffffffff:{status:x}"
        ));
        if status != 0 {
            return Ok(Err(NvStatus(status)));
        }
        if memory == Memory::Surface {
            self.trace.push("pin".to_string());
            if let Some(dma) = &mut self.dma {
                assert_eq!(flags, 0);
                let plan = dma.io.plan;
                let result = dma.space.map_begin(&mut dma.io, plan)?;
                dma.va = result.ok();
                return Ok(result);
            }
            if let Some(va) = self.settings.get("va") {
                return Ok(Ok(u64::from_str_radix(va, 16).unwrap()));
            }
            return Ok(Ok(SURFACE_VA));
        }
        if let Some(dma) = &mut self.dma {
            assert_eq!(address, GP104_LOGGER);
            dma.io.expect(&format!("a:e:{address:x}"));
            let plan = dma.io.plan;
            let result = dma
                .space
                .map_system(&mut dma.io, plan, address, bytes.into())?;
            dma.logger_va = result.ok();
            return Ok(result);
        }
        Ok(Ok(BUFFER_VA))
    }

    fn instance_block_init(&mut self) -> Result<NvStatus, NvStatus> {
        let status = self.failing("instance");
        let instance = self.inputs.unwrap().instance_address;
        self.trace
            .push(format!("vi:{instance:x}:ffffffff:{status:x}"));
        if let Some(dma) = &mut self.dma {
            assert_eq!(status, 0);
            let plan = dma.io.plan;
            return dma.space.instance_block_init(&mut dma.io, plan);
        }
        Ok(NvStatus(status))
    }

    fn bus_flush(&mut self) -> Result<(), NvStatus> {
        self.trace.push("kb:1".to_string());
        self.trace.push("kf".to_string());
        if let Some(dma) = &mut self.dma {
            let plan = dma.io.plan;
            pmu_bar2::bus_flush(&mut dma.io, plan)?;
        }
        Ok(())
    }

    fn surface_store_address(&mut self, address: u64) -> Result<bool, NvStatus> {
        let inputs = self.inputs.unwrap();
        assert_eq!(address, inputs.surface_address);
        if self.failing("m") != 0 {
            self.trace
                .push(format!("m:{address:x}:{:x}:0:fail", inputs.surface_bytes));
            return Ok(false);
        }
        if let Some(dma) = &mut self.dma {
            // The first bind's registers were already checked by the Load
            // trace. The address-space trace has a single marker there.
            dma.io.expect("bind");
            let plan = dma.io.plan;
            assert_eq!(dma.space.map_finish(&mut dma.io, plan)?, NvStatus::OK);
            dma.space.surface_cpu_map(&mut dma.io, plan)?;
            assert!(dma.space.surface_store_address(&mut dma.io)?);
        }
        self.trace
            .push(format!("m:{address:x}:{:x}:0", inputs.surface_bytes));
        self.trace
            .push(format!("s:{:x}+8", address + SURFACE_ADDRESS_OFFSET));
        Ok(true)
    }

    fn clock_frequency_khz(&mut self) -> Result<Result<u32, NvStatus>, NvStatus> {
        let (status, value) = (self.setting("clk"), self.setting("freq"));
        self.trace.push(format!("ck:13:{status:x}:{value:x}"));
        Ok(if status == 0 {
            Ok(value)
        } else {
            Err(NvStatus(status))
        })
    }

    fn fuse_slot_150(&mut self) -> Result<(NvStatus, bool), NvStatus> {
        let (status, value) = (self.setting("fuse"), self.setting("fusev"));
        self.trace.push(format!("fu:{status:x}:{value:x}"));
        Ok((NvStatus(status), value != 0))
    }

    fn state_dump(&mut self) -> Result<(), NvStatus> {
        self.trace.push("dump:1".to_string());
        Ok(())
    }
}

impl Gp104ResidentIo for Model<'_> {
    fn service_busy(&mut self) -> Result<(), NvStatus> {
        self.trace.push("is:0".to_string());
        Ok(())
    }

    fn load_child(&mut self) -> Result<(), NvStatus> {
        self.trace.push("child".to_string());
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn traced_argument_block_layout() {
    let arguments = Arguments {
        cpu_frequency_hz: 540_000_000,
        surface_address: SURFACE_VA,
        surface_params: DMA_INDEX_VIRTUAL << 29 | 0x20_7a00,
        flags: 0,
        word_cb0: 0,
    };
    // Transcript lines 147435-147446: the twelve words written to DMEM 0xffd0.
    let words: Vec<u32> = arguments
        .to_bytes()
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_le_bytes(*word))
        .collect();
    assert_eq!(
        words,
        [
            0x202f_bf00,
            0,
            0,
            0,
            0,
            0,
            0,
            0x400_0000,
            0,
            0x2020_7a00,
            0,
            0
        ]
    );
    assert_eq!(instance_word(0x7_fdf7_e000), 0x407f_df7e);
    assert_eq!(dmem_bytes(0x400e_0100), 0x1_0000);
}

#[test]
fn unsupported_inputs_are_refused_before_any_access() {
    let mut model = Model::default();
    let mut inputs = Inputs::traced_v100();
    inputs.surface_bytes = 0x2000_0000;
    assert_eq!(load(&mut model, &inputs), Err(NvStatus::INVALID_ARGUMENT));
    inputs = Inputs::traced_v100();
    inputs.instance_address |= 1;
    assert_eq!(load(&mut model, &inputs), Err(NvStatus::INVALID_ARGUMENT));
    assert!(model.trace.is_empty());
}

fn pairs(text: &str) -> BTreeMap<String, String> {
    text.split_whitespace()
        .map(|item| {
            let (key, value) = item.split_once('=').unwrap();
            (key.to_string(), value.to_string())
        })
        .collect()
}

fn model_for_row<'a>(fields: &[&str]) -> Model<'a> {
    let mut model = Model {
        settings: pairs(fields[1]),
        ..Model::default()
    };
    for (offset, values) in pairs(fields[2]) {
        model.reads.insert(
            u32::from_str_radix(&offset, 16).unwrap(),
            values
                .split(',')
                .map(|value| u32::from_str_radix(value, 16).unwrap())
                .collect(),
        );
    }
    model.checks = fields[3]
        .split(',')
        .filter(|value| !value.is_empty())
        .map(|value| u32::from_str_radix(value, 16).unwrap())
        .collect();
    model
}

#[test]
#[ignore = "requires GP104 firmware pack, logger DMA and host Load vectors"]
fn gp104_pmu_logger_load_matches_original() {
    use crate::gpu::{
        firmware_pack::Pack, firmware_unpack::Workspace, gp104_pmu, wpr_blob::tests::sha256,
    };
    let bytes = std::fs::read(std::env::var_os("NV_RS_GP104_PMU_PACK").unwrap()).unwrap();
    assert_eq!(
        sha256(&bytes),
        "945041b8522af2bf709d1d4e9e18841327a00d686a14172caf9fa48ecc25d9d2"
    );
    let pack = Pack::parse(&bytes).unwrap();
    let mut scratch = std::vec![0; gp104_pmu::SCRATCH_BYTES];
    let resident = gp104_pmu::prepare(&pack, &mut scratch, &mut Workspace::new()).unwrap();
    let mut mode = gp104_pmu::tests::Mode {
        debug: false,
        reads: 0,
    };
    let review = resident.review(&mut mode, false, 0, 2).unwrap();
    let words = review.candidate_words().unwrap();
    let load =
        std::fs::read_to_string(std::env::var_os("NV_RS_GP104_LOAD_ORACLE").unwrap()).unwrap();
    assert_eq!(
        sha256(load.as_bytes()),
        "7024036fc2dbba957ff20ecd822233ff8b018afbe8ff231d254a4fc40c93022e"
    );
    let dma = gp104_logger_vectors();
    let plan = gp104_plan();
    let inputs = Inputs {
        instance_address: 0x1_ffd1_f000,
        surface_address: 0x1_ffb1_1000,
        surface_bytes: gp104_pmu::layout::SURFACE_BYTES as u32,
        buffer: true,
        boot_vector: words.boot_vector,
        os_version: words.os_version,
        gpu_90c: false,
        gpu_916: false,
        gpu_6d59: false,
        argument_cb0: 0,
        gcx: false,
        lpwr_gating: false,
        second_surface: false,
    };
    let wrong = Inputs {
        surface_bytes: inputs.surface_bytes - 1,
        ..inputs
    };
    assert_eq!(
        load_gp104_resident(&mut Model::default(), &wrong, &review),
        Err(NOT_SUPPORTED)
    );
    assert_eq!(load.lines().count(), 3);
    for line in load.lines() {
        let parts: Vec<_> = line.split('|').collect();
        let [name, reads, args, expected] = parts.as_slice() else {
            panic!("bad load row")
        };
        let settings = "cache=1 fs13=0 fs7=0 clk=0 freq=83d60 fuse=56 fusev=0";
        let mut model = model_for_row(&[name, settings, reads, ""]);
        model.inputs = Some(inputs);
        model.strict_checks = true;
        model.logger = Some(GP104_LOGGER);
        match *name {
            "nominal" => model.dma = Some(Dma::new(&dma, &plan, &inputs)),
            "pagesize" | "vmap" => {
                model.fail.insert(name.to_string(), (2, 0x56));
            }
            _ => panic!("unexpected case"),
        }
        let run = load_gp104_resident(&mut model, &inputs, &review).unwrap();
        assert_eq!((run.status, run.state), (NvStatus::OK, 2));
        assert_eq!(hex(&run.arguments), *args);
        assert_eq!(model.trace.join(" "), *expected, "{name}");
        if let Some(mapped) = model.dma.take() {
            mapped.retire(&inputs);
        }
    }
}

#[test]
#[ignore = "requires gp104-pmu.fw, --pmu-resident and GP104 DMA vectors for 580.178.04"]
fn gp104_resident_boot_matches_original() {
    use crate::gpu::{
        firmware_pack::Pack, firmware_unpack::Workspace, gp104_pmu, wpr_blob::tests::sha256,
    };

    let bytes = std::fs::read(std::env::var_os("NV_RS_GP104_PMU_PACK").unwrap()).unwrap();
    assert_eq!(
        sha256(&bytes),
        "945041b8522af2bf709d1d4e9e18841327a00d686a14172caf9fa48ecc25d9d2"
    );
    let pack = Pack::parse(&bytes).unwrap();
    let mut scratch = std::vec![0xa5; gp104_pmu::SCRATCH_BYTES + 16];
    let resident = gp104_pmu::prepare(&pack, &mut scratch, &mut Workspace::new()).unwrap();
    assert_eq!(
        sha256(resident.layout),
        "02f2af6553e42fa4cdb07613799cff5a3abd62056bf59685806f910e68b6733a"
    );
    assert_eq!(
        sha256(resident.image),
        "2980c0eea45a0bfcb93a5138b8ab222826e8248672672caef2a88b6eb0a45b5f"
    );
    assert_eq!(
        sha256(resident.signature.bytes()),
        "5f61eef8f1749300e248e7d5aa196d7abfc106d38ee00f3a4a924c9cb32211b5"
    );
    let mut mode = gp104_pmu::tests::Mode {
        debug: false,
        reads: 0,
    };
    let review = resident.review(&mut mode, false, 0, 2).unwrap();
    assert_eq!(mode.reads, 2);
    let words = review.candidate_words().unwrap();

    let path = std::env::var_os("NV_RS_GP104_RESIDENT_ORACLE").unwrap();
    let oracle = std::fs::read_to_string(path).unwrap();
    assert_eq!(
        sha256(oracle.as_bytes()),
        "448827aa202bd304d83bc61a0d7ce2c8149e848f13b5c6054bfb95f02abc4e13"
    );
    let dma_vectors = gp104_dma_vectors();
    let plan = gp104_plan();
    let (mut started, mut stopped) = (0, 0);
    for row in oracle.lines() {
        let fields: Vec<&str> = row.split('|').collect();
        assert_eq!(fields.len(), 9);
        let name = fields[0];
        let mut model = model_for_row(&fields);
        model.strict_checks = true;
        for (service, field) in [
            ("pagesize", "pagesize"),
            ("vmap", "mapping"),
            ("instance", "init"),
            ("m", "cpu_fail"),
        ] {
            model
                .fail
                .insert(service.to_string(), (1, model.setting(field)));
        }
        assert_eq!(model.setting("vector"), words.boot_vector, "{name}");
        assert_eq!(model.setting("os"), words.os_version, "{name}");
        let inputs = Inputs {
            instance_address: u64::from_str_radix(&model.settings["instance"], 16).unwrap(),
            surface_address: u64::from_str_radix(&model.settings["surface"], 16).unwrap(),
            surface_bytes: model.setting("size"),
            buffer: false,
            boot_vector: words.boot_vector,
            os_version: words.os_version,
            gpu_90c: model.setting("g90c") != 0,
            gpu_916: model.setting("g916") != 0,
            gpu_6d59: model.setting("g6d59") != 0,
            argument_cb0: model.setting("cb0"),
            gcx: false,
            lpwr_gating: false,
            second_surface: false,
        };
        model.inputs = Some(inputs);
        if name == "nominal" {
            let masked = resident.review(&mut mode, false, 1, 2).unwrap();
            assert_eq!(
                load_gp104_resident(&mut model, &inputs, &masked),
                Err(NOT_SUPPORTED)
            );
            assert!(model.trace.is_empty());
            for (invalid, expected) in [
                (
                    Inputs {
                        gcx: true,
                        ..inputs
                    },
                    NOT_SUPPORTED,
                ),
                (
                    Inputs {
                        boot_vector: inputs.boot_vector ^ 1,
                        ..inputs
                    },
                    NvStatus::INVALID_ARGUMENT,
                ),
            ] {
                assert_eq!(
                    load_gp104_resident(&mut model, &invalid, &review),
                    Err(expected)
                );
                assert!(model.trace.is_empty());
            }
        }
        if name == "nominal" {
            model.dma = Some(Dma::new(&dma_vectors, &plan, &inputs));
            model.settings.remove("va");
        }
        let run = load_gp104_resident(&mut model, &inputs, &review).unwrap();
        if name == "nominal" {
            assert_eq!(run.status, NvStatus::OK);
            assert_eq!(run.state, 2);
            model.dma.take().unwrap().retire(&inputs);
        }
        let status = run.status;
        assert_eq!(
            status.0,
            u32::from_str_radix(fields[4], 16).unwrap(),
            "{name}"
        );
        assert_eq!(run.state, fields[5].parse::<u32>().unwrap(), "{name}");
        assert_eq!(sha256(&run.arguments), fields[6], "{name}");
        assert!(model.checks.is_empty(), "{name}");
        assert_eq!(
            model.trace.len(),
            fields[8].parse::<usize>().unwrap(),
            "{name}"
        );
        assert_eq!(
            sha256(model.trace.join(" ").as_bytes()),
            fields[7],
            "{name} {:?}",
            model.trace
        );
        if status == NvStatus::OK {
            started += 1;
        } else {
            stopped += 1;
        }
    }
    assert_eq!((started, stopped), (42, 15));
    assert_eq!(scratch[gp104_pmu::SCRATCH_BYTES..], [0xa5; 16]);
}

#[test]
#[ignore = "requires --lifecycle-vectors on the GP104 no-INIT snapshot"]
fn gp104_resident_explicit_reset_after_timeout() {
    let oracle = crate::gpu::gp104_pmu::tests::rows(
        "reset ",
        "becba58b1015cd39f7f366e661894d01adf46df2c1403804e9bd41c9450e63bf",
    );
    assert_eq!(oracle.lines().count(), 8);
    for row in oracle.lines() {
        let fields: Vec<_> = row.split('|').collect();
        assert_eq!(fields.len(), 6);
        let mut model = model_for_row(&fields);
        model.strict_checks = true;
        let status = checked_reset(&mut model, Some(Model::service_busy)).unwrap();
        assert_eq!(
            status.0,
            u32::from_str_radix(fields[4], 16).unwrap(),
            "{}",
            fields[0]
        );
        assert!(model.checks.is_empty());
        assert_eq!(model.trace.join(" "), fields[5], "{}", fields[0]);
    }
}

#[test]
#[ignore = "requires the original-instruction oracle (tools/check_gpu_pmu_ls_start_binary.py)"]
fn load_matches_the_original_instruction_oracle() {
    let path = std::env::var_os("NV_RS_PMU_LS_START_ORACLE").expect("run the oracle harness first");
    let oracle = std::fs::read_to_string(path).unwrap();
    let (mut cases, mut failed, mut timed_out) = (0, 0, 0);
    for (number, row) in oracle.lines().enumerate() {
        let fields: Vec<&str> = row.split('|').collect();
        assert_eq!(fields.len(), 8, "row {number}");
        let mut model = model_for_row(&fields);
        if let Some(fail) = model.settings.get("fail").filter(|value| !value.is_empty()) {
            for item in fail.clone().split(',') {
                let parts: Vec<&str> = item.split(':').collect();
                model.fail.insert(
                    parts[0].to_string(),
                    (
                        parts[1].parse().unwrap(),
                        u32::from_str_radix(parts[2], 16).unwrap(),
                    ),
                );
            }
        }
        let mut inputs = Inputs::traced_v100();
        inputs.gpu_90c = model.setting("g90c") != 0;
        inputs.gpu_916 = model.setting("g916") != 0;
        inputs.gpu_6d59 = model.setting("g6d59") != 0;
        inputs.lpwr_gating = model.setting("lp") != 0;
        assert_eq!(
            model.setting("g69e4"),
            0,
            "row {number}: resume is not modelled"
        );
        model.inputs = Some(inputs);
        let outcome = load(&mut model, &inputs).unwrap();
        let context = format!(
            "row {number}: {} | {} | {}",
            fields[1], fields[2], fields[3]
        );
        assert_eq!(model.trace.join(" "), fields[7], "{context}");
        assert_eq!(format!("{:x}", outcome.status.0), fields[4], "{context}");
        assert_eq!(hex(&outcome.arguments), fields[5], "{context}");
        assert_eq!(format!("{:x}", outcome.state), fields[6], "{context}");
        assert!(model.checks.is_empty(), "{context}");
        cases += 1;
        failed += usize::from(outcome.status != NvStatus::OK);
        timed_out += usize::from(outcome.status == TIMEOUT);
    }
    assert!(
        cases >= 70 && failed >= 12 && timed_out >= 4,
        "{cases} {failed} {timed_out}"
    );
}

#[test]
#[ignore = "requires the physical transcript target/trace/b3-bar0.txt"]
fn load_reproduces_transcript_lines_147279_to_147456() {
    const FIRST: usize = 147_279;
    const LAST: usize = 147_456;
    // 147426-147431 are the clock manager's own reads behind ClockManager+198.
    const CLOCK: core::ops::RangeInclusive<usize> = 147_426..=147_431;
    let path = std::env::var_os("NV_RS_B3_BAR0_TRANSCRIPT").expect("the BAR0 transcript");
    let transcript = std::fs::read_to_string(path).unwrap();
    let mut model = Model::default();
    let mut expected = Vec::new();
    for (index, line) in transcript
        .lines()
        .enumerate()
        .skip(FIRST - 1)
        .take(LAST + 1 - FIRST)
    {
        let number = index + 1;
        let fields: Vec<&str> = line.split_whitespace().collect();
        let offset = u32::from_str_radix(fields[1], 16).unwrap();
        let value = u32::from_str_radix(fields[2].trim_start_matches("0x"), 16).unwrap();
        if SERVICE_REGISTERS.contains(&offset) || CLOCK.contains(&number) {
            continue;
        }
        if fields[0] == "R" {
            model.reads.entry(offset).or_default().push(value);
        }
        expected.push(format!("{}:{offset:x}:{value:x}", fields[0].to_lowercase()));
    }
    for (name, value) in [
        ("vbios", "0"),
        ("fs13", "0"),
        ("fs7", "0"),
        ("clk", "0"),
        ("freq", "83d60"),
        ("fuse", "56"),
        ("fusev", "0"),
    ] {
        model.settings.insert(name.to_string(), value.to_string());
    }
    let inputs = Inputs::traced_v100();
    model.inputs = Some(inputs);
    let outcome = load(&mut model, &inputs).unwrap();
    assert_eq!(outcome.status, NvStatus::OK);
    assert_eq!(outcome.state, 2);
    let registers: Vec<String> = model
        .trace
        .iter()
        .filter(|token| token.starts_with("r:") || token.starts_with("w:"))
        .cloned()
        .collect();
    assert_eq!(registers.len(), 105);
    assert_eq!(registers, expected);
}

#[test]
#[ignore = "requires the original-instruction oracle (tools/check_gpu_pmu_unbind_binary.py)"]
fn unbind_matches_the_original_instruction_oracle() {
    let path = std::env::var_os("NV_RS_PMU_UNBIND_ORACLE").expect("run the oracle harness first");
    let text = std::fs::read_to_string(path).unwrap();
    let number = |text: &str| u32::from_str_radix(text, 16).unwrap();
    let mut compared = 0;
    for line in text.lines() {
        let fields: Vec<&str> = line.split('|').collect();
        assert_eq!(fields[0], "U");
        let mut inputs = UnbindInputs {
            gpu_917: false,
            gpu_918: 0,
            gpu_926: false,
            falcon_3af: false,
            mode: 1,
        };
        for setting in fields[1].split_whitespace() {
            let (key, value) = setting.split_once('=').unwrap();
            let value = number(value);
            match key {
                "g917" => inputs.gpu_917 = value != 0,
                "g918" => inputs.gpu_918 |= value as u16,
                "g919" => inputs.gpu_918 |= (value as u16) << 8,
                "g926" => inputs.gpu_926 = value != 0,
                // Without the space object's byte +80 it changes nothing.
                "g4de4" => {}
                "f3af" => inputs.falcon_3af = value != 0,
                "f650" => inputs.mode = value,
                other => panic!("{other}"),
            }
        }
        let mut model = Model::default();
        for read in fields[2].split_whitespace() {
            let (offset, values) = read.split_once('=').unwrap();
            model
                .reads
                .insert(number(offset), values.split(',').map(number).collect());
        }
        model.checks = fields[3]
            .split(',')
            .filter(|text| !text.is_empty())
            .map(number)
            .collect();
        let status = unbind(&mut model, &inputs).unwrap();
        let events: Vec<&str> = model
            .trace
            .iter()
            .map(String::as_str)
            .filter(|event| !event.starts_with("ts:"))
            .collect();
        assert_eq!(format!("{:x}", status.0), fields[4], "{line}");
        assert_eq!(events.join(" "), fields[5], "{line}");
        compared += 1;
    }
    assert_eq!(compared, 69);
}

#[test]
fn unbind_requests_waits_and_clears() {
    let mut model = Model::default();
    model.reads.insert(UNBIND_REQUEST, std::vec![4]);
    model.reads.insert(BIND_DONE, std::vec![0]);
    model.reads.insert(BIND_STATE, std::vec![0x2000, 0x2002]);
    let inputs = UnbindInputs {
        gpu_917: false,
        gpu_918: 0,
        gpu_926: false,
        falcon_3af: false,
        mode: 1,
    };
    assert_eq!(unbind(&mut model, &inputs), Ok(NvStatus::OK));
    assert_eq!(
        model.trace.join(" "),
        "r:10a0a4:4 w:10a0a4:5 r:10ac0c:0 ts:0:0 r:10a0dc:2000 w:10a058:1 tc:72:0 \
         r:10a0dc:2002 w:10a058:1 w:10a004:8 w:10a050:0"
    );
}

#[test]
fn second_surface_is_mapped_between_the_transfer_indices_and_the_boot() {
    let mut model = Model::default();
    for (key, value) in [
        ("fs13", "0"),
        ("fs7", "0"),
        ("vbios", "0"),
        ("freq", "83d60"),
    ] {
        model.settings.insert(key.to_string(), value.to_string());
    }
    for (key, value) in [("clk", "0"), ("fuse", "56"), ("fusev", "0")] {
        model.settings.insert(key.to_string(), value.to_string());
    }
    for (offset, values) in [
        (CPUCTL, std::vec![0x50]),
        (ENGINE_RESET, std::vec![0]),
        (REG_1221FC, std::vec![0]),
        (ENGINE_RESET_STATUS, std::vec![0x77]),
        (MAILBOX0, std::vec![0]),
        (DMACTL, std::vec![1]),
        (IDLESTATE, std::vec![0]),
        (BOOT0, std::vec![0x1400_00a1]),
        (ITFEN, std::vec![4, 5]),
        (DEBUG1, std::vec![0x40, 0x1_0040]),
        (BIND_DONE, std::vec![1]),
        (HWCFG, std::vec![0x400e_0100]),
        (DMEM_BOUNDARY, std::vec![0x100]),
        (CPUCTL_ALIAS, std::vec![0]),
        (DMEMC, std::vec![0]),
    ] {
        model.reads.insert(offset, values);
    }
    let inputs = Inputs {
        second_surface: true,
        ..Inputs::traced_v100()
    };
    model.inputs = Some(inputs);
    let outcome = load(&mut model, &inputs).unwrap();
    assert_eq!(outcome.status, NvStatus::OK);
    let position = |needle: &str| {
        model
            .trace
            .iter()
            .position(|event| event.starts_with(needle))
            .unwrap_or_else(|| panic!("{needle}: {:?}", model.trace))
    };
    let last_index = position("w:10ae10:");
    let mapped = model
        .trace
        .iter()
        .rposition(|event| event.starts_with("vm:"))
        .unwrap();
    assert!(last_index < mapped && mapped < position("w:10a1c0:"));
    assert_eq!(
        model
            .trace
            .iter()
            .filter(|event| event.starts_with("vm:"))
            .count(),
        3
    );
}

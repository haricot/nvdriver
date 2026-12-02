use nv_rs_core::gpu::{
    firmware_pack::Pack,
    firmware_unpack::{self, Limits, Workspace},
};

#[test]
#[ignore = "requires the locally extracted GP10x firmware"]
fn gp10x_production_decoder_parity() {
    let path = std::env::var_os("NV_RS_GP10X_FIRMWARE").expect("extract GP10x firmware first");

    let bytes = std::fs::read(path).unwrap();
    let pack = Pack::parse(&bytes).unwrap();

    assert_eq!(pack.len(), 10);

    let expected = [
        (0x1143150, 0x23, 0x114fcb0, 17152, 7572, 8),
        (0x1143150, 0x18, 0x114fcc8, 36, 27, 8),
        (0x1143150, 0x3d, 0x114fce0, 16, 16, 0),
        (0x1143150, 0x39, 0x114fcf8, 16, 16, 0),
        (0x1143150, 0x3b, 0x114fd10, 4, 4, 0),
        (0x1143150, 0x3a, 0x114fd28, 4, 4, 0),
        (0x1143308, 0x12, 0x114fad0, 24, 24, 0),
        (0x1143308, 0x23, 0x114fae8, 768, 292, 8),
        (0x1143768, 0x12, 0x114f680, 940, 679, 8),
        (0x1143768, 0x23, 0x114f698, 300288, 126032, 8),
    ];

    let mut workspace = Box::new(Workspace::new());
    let mut total = 0;

    for (bundle, tag, descriptor, decoded, stored, residual) in expected {
        let rec = pack.tagged(bundle, tag).unwrap();

        assert_eq!(rec.descriptor, descriptor);
        assert_eq!(rec.header.decoded_size as usize, decoded);
        assert_eq!(rec.stored.len(), stored);

        let mut output = vec![0u8; decoded];

        let result = firmware_unpack::unpack(
            rec.header,
            rec.stored,
            &mut output,
            &mut workspace,
            Limits {
                max_output: decoded,
                max_blocks: 4096,
                max_symbols: 1 << 24,
            },
        )
        .unwrap();

        assert_eq!(result.bytes(), decoded);
        assert_eq!(result.input_consumed(), stored - residual);

        total += result.bytes();

        println!(
            "GP10X_DECODE=PASS bundle={bundle:#x} \
             tag={tag:#x} bytes={decoded} residual={residual}"
        );
    }

    assert_eq!(total, 319248);

    println!(
        "NVDRIVER_NVI3_GP10X_PRODUCTION_DECODER=PASS \
         records=10 decoded_bytes={total} \
         physical_gpu_access=false"
    );
}

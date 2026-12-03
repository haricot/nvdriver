//! Offline exact-GP104 parity against the hash-pinned independent ELF/zlib
//! oracle. No register I/O, loader, or hardware authentication.
use nv_rs_core::gpu::{
    firmware_pack::Pack,
    firmware_signature::{self, Policy},
    firmware_unpack::{self, Limits, Workspace},
    nvdec_hs_run::{self, Layout},
};
use std::{fs, path::Path};

const BUNDLE: u32 = 0x1146f18;
const IMAGE_BYTES: usize = 3584;
const ROWS: [(u32, u32, usize, usize, usize); 6] = [
    (0x23, 0x114b318, 3584, 2038, 2030),
    (0x18, 0x114b330, 36, 25, 17),
    (0x31, 0x114b348, 4, 4, 4),
    (0x32, 0x114b360, 4, 4, 4),
    (0x0d, 0x114b378, 16, 16, 16),
    (0x0e, 0x114b390, 16, 16, 16),
];
const SOURCE: [u8; 32] = [
    0x52, 0x69, 0xa2, 0x3f, 0xfb, 0xa1, 0x9a, 0x17, 0xfe, 0x16, 0xf0, 0x76, 0x46, 0x3e, 0x7a, 0xd4,
    0x15, 0x12, 0x54, 0x65, 0x94, 0x41, 0xd1, 0x71, 0x1b, 0xee, 0x6c, 0x62, 0x21, 0xff, 0x6f, 0x4b,
];

fn read(root: &Path, tag: u32, suffix: &str) -> Vec<u8> {
    fs::read(root.join(format!("{tag:02x}.{suffix}"))).expect("oracle fixture")
}

fn matches_oracle(pack: &Pack<'_>, root: &Path) -> bool {
    pack.len() == 6
        && pack.source_sha256() == SOURCE
        && ROWS.iter().all(|&(tag, descriptor, size, stored, _)| {
            pack.tagged(BUNDLE, tag).is_some_and(|record| {
                record.descriptor == descriptor
                    && record.header.decoded_size as usize == size
                    && record.stored.len() == stored
                    && record.stored == read(root, tag, "stored")
                    && record.stored_sha256.as_slice() == read(root, tag, "sha")
            })
        })
}

#[test]
#[ignore = "requires local exact RM and reviewed GP104 inventory; run the parity tool"]
fn exact_gp104_nvdec_native_parity() {
    let root = std::env::var_os("NV_RS_GP104_NVDEC_PARITY_DIR").expect("parity tool");
    let root = Path::new(&root);
    let bytes = fs::read(root.join("gp104-nvdec-offline.fw")).unwrap();
    let pack = Pack::parse(&bytes).unwrap();
    assert!(matches_oracle(&pack, root), "pack identity");
    let mut workspace = Box::new(Workspace::new());
    for (tag, _, size, _, consumed) in ROWS {
        let record = pack.tagged(BUNDLE, tag).unwrap();
        let mut output = vec![0u8; size];
        let result = firmware_unpack::unpack(
            record.header,
            record.stored,
            &mut output,
            &mut workspace,
            Limits {
                max_output: size,
                max_blocks: 4096,
                max_symbols: 1 << 24,
            },
        )
        .unwrap();
        assert_eq!(result.bytes(), size);
        assert_eq!(result.input_consumed(), consumed);
        assert!(output == read(root, tag, "decoded"), "tag {tag:#x}");
    }

    for slot_3d8 in [false, true] {
        assert_eq!(
            nvdec_hs_run::image_tags(&pack, BUNDLE, slot_3d8),
            Some((0x23, 0x18))
        );
        for debug_fuse in [false, true] {
            let mut scratch = vec![0u8; IMAGE_BYTES + nvdec_hs_run::SCRATCH_TAIL_BYTES];
            let prepared =
                nvdec_hs_run::prepare(&pack, BUNDLE, slot_3d8, &mut workspace, &mut scratch)
                    .unwrap()
                    .unwrap();
            assert!(prepared.image == read(root, 0x23, "decoded"));
            assert_eq!(
                prepared.layout,
                Layout([0, 256, 3328, 256, 1, 256, 3072, 256, 0])
            );
            assert_eq!(prepared.patch_location, 3328);
            assert_eq!(prepared.patch_index, 0);
            assert_eq!(prepared.signature_bytes, 16);
            assert_eq!(prepared.signature_count, 1);
            assert_eq!(prepared.versions, [0; 3]);
            assert!(prepared.debug_signature[..16] == read(root, 0x0d, "decoded"));
            assert!(prepared.production_signature[..16] == read(root, 0x0e, "decoded"));
            assert!(prepared.debug_signature[16..].iter().all(|&b| b == 0));
            assert!(prepared.production_signature[16..].iter().all(|&b| b == 0));
            let result = firmware_signature::apply(
                prepared.image,
                &prepared.production_signature[..16],
                &prepared.debug_signature[..16],
                Policy {
                    debug_fuse,
                    signature_version: 0,
                    maximum_version: prepared.versions[0],
                    signature_count: prepared.signature_count,
                    signature_bytes: prepared.signature_bytes,
                    patch_location: prepared.patch_location,
                    patch_index: prepared.patch_index,
                },
            )
            .unwrap();
            assert_eq!(result.words, 4);
            assert!(!result.version_above_maximum);
            let name = if debug_fuse { "debug" } else { "production" };
            assert!(prepared.image == fs::read(root.join(format!("{name}.prepared"))).unwrap());
        }
    }

    // Reject a foreign source, a foreign bundle identity, or a mutated
    // signature before invoking the preparer. These are offline checks.
    let mut bad = bytes.clone();
    bad[16] ^= 1;
    assert!(!matches_oracle(&Pack::parse(&bad).unwrap(), root));
    let mut bad = bytes.clone();
    bad[48 + 4..48 + 8].copy_from_slice(&0x1146eb0u32.to_le_bytes());
    assert!(!matches_oracle(&Pack::parse(&bad).unwrap(), root));
    let mut bad = bytes.clone();
    let index = pack.records().position(|r| r.tag == 0x0d).unwrap();
    let field = 48 + 64 * index + 24;
    let offset = u32::from_le_bytes(bad[field..field + 4].try_into().unwrap()) as usize;
    bad[offset] ^= 1;
    assert!(!matches_oracle(&Pack::parse(&bad).unwrap(), root));
}

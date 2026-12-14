//! GP104 resident PMU, regular LS profile from 580.178.04.
//! The CPU selectors _nv052098rm and _nv052124rm return the tagged bundle
//! and direct signature independently. This is separate from Devinit.
//! No device I/O, authentication, WPR installation or firmware execution.
use super::{
    firmware_pack::{Pack, Record},
    firmware_unpack::{unpack, Limits, Workspace},
    lsf_entry::Loader,
    lsf_image::Signature,
    lsfm_mask::{self, Acr, Clients, Falcon, InitInputs, Lsfm, Prepared},
    pmu_level::{boot_words, BootWords},
    registers::RegisterIo,
};
use nv_rs_abi::NvStatus;

#[path = "gp104_pmu_layout.rs"]
pub mod layout;

const BUNDLE: u32 = 0x114_3768;
const LAYOUT: usize = 940;
const IMAGE: usize = 300_288;
pub const SCRATCH_BYTES: usize = LAYOUT + IMAGE;

/// Borrowed, untrusted host data. Only the GPU can authenticate the image.
pub struct Resident<'a> {
    pub layout: &'a [u8],
    pub image: &'a [u8],
    pub signature: Signature<'a>,
    pub loader: Loader,
    pub words: BootWords,
}

/// LS selection for the isolated single-PMU list, prior to ACR registration.
/// A pending region request confers neither WPR ownership nor authentication.
pub struct LsReview {
    pub status: NvStatus,
    pub mask: u32,
    pub clients: u16,
    pub managed: bool,
    pub skipped: bool,
    pub flag_3aa: bool,
    words: Option<BootWords>,
}

impl LsReview {
    /// Only for the offline Load model. A managed flag alone is insufficient.
    pub fn candidate_words(&self) -> Option<BootWords> {
        self.words
    }
}

impl Resident<'_> {
    /// _nv043236rm with the GP104 cold profile, one PMU client, Falcon mode 1,
    /// normal signature policy and the sibling engine's +513 clear.
    pub fn review<S: RegisterIo>(
        &self,
        io: &mut S,
        disabled: bool,
        mask: u32,
        first: u32,
    ) -> Result<LsReview, lsfm_mask::Error> {
        let prepared =
            lsfm_mask::signature_prepared(self.signature.bytes()).unwrap_or(Prepared::NoSignature);
        self.review_prepared(io, disabled, mask, first, prepared)
    }

    fn review_prepared<S: RegisterIo>(
        &self,
        io: &mut S,
        disabled: bool,
        mask: u32,
        first: u32,
        prepared: Prepared,
    ) -> Result<LsReview, lsfm_mask::Error> {
        let mut manager = Lsfm {
            mask,
            ..Lsfm::default()
        };
        let mut falcon = Falcon {
            engine_5ec: lsfm_mask::ENGINE_PMU,
            byte_3a5: false,
            byte_3a7: false,
            byte_3a8: false,
            byte_3aa: false,
            word_608: 0,
            word_650: 1,
            instance_first: first,
            prepared,
        };
        let inputs = InitInputs {
            acr: Some(Acr {
                byte_37b: disabled,
                ..Acr::default()
            }),
            sec2_513: Some(false),
            gpu_4de4: false,
        };
        let mut clients = Clients::default();
        let status = lsfm_mask::init_locked(
            io,
            &mut manager,
            inputs,
            core::slice::from_mut(&mut falcon),
            &[0],
            0,
            &mut clients,
        )?;
        let request = status == NvStatus::OK
            && manager.clients == 1
            && clients.count == 1
            && clients.ids[0] == 0
            && falcon.byte_3a7
            && !falcon.byte_3a8
            && !lsfm_mask::falcon_disabled(&manager, 0);
        Ok(LsReview {
            status,
            mask: manager.mask,
            clients: manager.clients,
            managed: falcon.byte_3a7,
            skipped: falcon.byte_3a8,
            flag_3aa: falcon.byte_3aa,
            words: request.then_some(self.words),
        })
    }
}

fn unique<'a>(pack: &Pack<'a>, tag: u32, descriptor: u32) -> Option<Record<'a>> {
    let mut records = pack
        .records()
        .filter(|r| r.bundle == BUNDLE && r.tag == tag);
    let record = records.next()?;
    (record.descriptor == descriptor && records.next().is_none()).then_some(record)
}

// A local integrity check on the packed input, independent of GPU
// authentication and of any status returned by the RM decoder.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn decode(record: Record<'_>, output: &mut [u8], workspace: &mut Workspace) -> Option<()> {
    let limits = Limits {
        max_output: output.len(),
        max_blocks: 4096,
        max_symbols: 1 << 24,
    };
    if record.header.flags != 0xb || record.header.decoded_size as usize != output.len() {
        return None;
    }
    // Both GP104 LS records end in little-endian CRC32 and ISIZE after
    // the raw DEFLATE stream. Keep the trailer out of the bit reader.
    let (stream, trailer) = record.stored.split_last_chunk::<8>()?;
    if trailer[4..] != record.header.decoded_size.to_le_bytes() {
        return None;
    }
    let decoded = unpack(record.header, stream, output, workspace, limits).ok()?;
    (decoded.bytes() == output.len()
        && decoded.input_consumed() == stream.len()
        && trailer[..4] == crc32(output).to_le_bytes())
    .then_some(())
}

/// Decode the three selected records into caller-owned storage. On failure,
/// discard the scratch contents. No partial image is returned to the caller.
pub fn prepare<'a>(
    pack: &Pack<'a>,
    scratch: &'a mut [u8],
    workspace: &mut Workspace,
) -> Option<Resident<'a>> {
    let layout_record = unique(pack, 0x12, 0x114_f680)?;
    let image_record = unique(pack, 0x23, 0x114_f698)?;
    let direct = pack.descriptor(0x114_b120)?;
    if direct.bundle != 0 || direct.tag != 0 || direct.header.flags != 2 {
        return None;
    }
    let signature = Signature::parse(direct.stored).ok()?;
    if signature.falcon_id() != 0 {
        return None;
    }
    let (layout, image) = scratch.get_mut(..SCRATCH_BYTES)?.split_at_mut(LAYOUT);
    decode(layout_record, layout, workspace)?;
    if layout[8..12] != 4u32.to_le_bytes() {
        return None;
    }
    let loader = Loader::parse(layout).ok()?;
    let words = boot_words(layout)?;
    if loader.bootloader_size > loader.app_start
        || loader.app_start.checked_add(loader.app_size)? as usize != image.len()
        || loader.code_offset.checked_add(loader.code_size)? > loader.app_size
        || loader.data_offset.checked_add(loader.data_size)? > loader.app_size
    {
        return None;
    }
    decode(image_record, image, workspace)?;
    Some(Resident {
        layout,
        image,
        signature,
        loader,
        words,
    })
}

#[cfg(test)]
pub(super) mod tests {
    extern crate std;
    use super::*;
    use crate::gpu::firmware_pack::tests::{build, Row};
    use std::{string::String, vec, vec::Vec};

    pub(in crate::gpu) struct Mode {
        pub debug: bool,
        pub reads: u32,
    }

    impl RegisterIo for Mode {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            assert_eq!(offset, lsfm_mask::DEBUG_REGISTER);
            self.reads += 1;
            Ok(u32::from(self.debug) << 20)
        }

        fn write32(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
            panic!("unexpected write during LS classification");
        }
    }

    pub(crate) fn rows(prefix: &str, digest: &str) -> String {
        let path = std::env::var_os("NV_RS_GP104_LIFECYCLE").unwrap();
        let input = std::fs::read_to_string(path).unwrap();
        let rows: String = input
            .split_inclusive('\n')
            .filter_map(|row| row.strip_prefix(prefix))
            .collect();
        assert_eq!(crate::gpu::wpr_blob::tests::sha256(rows.as_bytes()), digest);
        rows
    }

    #[test]
    #[ignore = "requires GP104 PMU pack and --lifecycle-vectors"]
    fn gp104_resident_ls_selection_matches_original() {
        let bytes = std::fs::read(std::env::var_os("NV_RS_GP104_PMU_PACK").unwrap()).unwrap();
        let pack = Pack::parse(&bytes).unwrap();
        let mut scratch = vec![0; SCRATCH_BYTES];
        let resident = prepare(&pack, &mut scratch, &mut Workspace::new()).unwrap();
        let oracle = rows(
            "ls ",
            "5c4d1dbd73ac124e8faad685478e1590636b060de7907f7ed00bbc99e7f8f964",
        );
        assert_eq!(oracle.lines().count(), 11);
        for row in oracle.lines() {
            let values: Vec<_> = row
                .split_whitespace()
                .map(|x| u32::from_str_radix(x, 16).unwrap())
                .collect();
            let [mask, disabled, first, debug, record, after, count, managed, skip, flag, reads, pending, status]: [u32;13]
                = values.try_into().unwrap();
            let mut io = Mode {
                debug: debug != 0,
                reads: 0,
            };
            let mut signature = resident.signature.bytes().to_vec();
            let prepared = match record {
                1 => Prepared::NoSignature,
                0 | 2 | 3 => {
                    if record != 0 {
                        let start = (record as usize - 2) * 32;
                        signature[start..start + 32].fill(0);
                    }
                    lsfm_mask::signature_prepared(&signature).unwrap()
                }
                _ => panic!("unknown LS fixture"),
            };
            let result = resident
                .review_prepared(&mut io, disabled != 0, mask, first, prepared)
                .unwrap();
            assert_eq!(
                [
                    result.mask,
                    u32::from(result.clients),
                    u32::from(result.managed),
                    u32::from(result.skipped),
                    u32::from(result.flag_3aa),
                    io.reads,
                    u32::from(result.candidate_words().is_some()),
                    result.status.0
                ],
                [after, count, managed, skip, flag, reads, pending, status],
                "{row}"
            );
        }
    }

    // Synthetic DEFLATE stored blocks allow testing without a proprietary image.
    fn stored(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut blocks = data.chunks(65535).peekable();
        while let Some(block) = blocks.next() {
            let size = block.len() as u16;
            out.push(u8::from(blocks.peek().is_none()));
            out.extend(size.to_le_bytes());
            out.extend((!size).to_le_bytes());
            out.extend(block);
        }
        out.extend(crc32(data).to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn gp104_resident_rejects_malformed_inputs() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let mut layout = [0; LAYOUT];
        layout[8] = 4;
        layout[0x68..0x6c].copy_from_slice(&(IMAGE as u32).to_le_bytes());
        let descriptor = stored(&layout);
        let data = stored(&vec![0x47; IMAGE]);
        let mut scratch = vec![0; SCRATCH_BYTES];
        let mut workspace = Workspace::new();
        let normal = [0; 192];
        let mut wrong = normal;
        wrong[72] = 1;
        let loader = (
            0x114_f680,
            BUNDLE,
            0x12,
            LAYOUT as u32,
            0xb,
            descriptor.as_slice(),
        );
        let image = (0x114_f698, BUNDLE, 0x23, IMAGE as u32, 0xb, data.as_slice());
        let signature = (0x114_b120, 0, 0, 192, 2, normal.as_slice());
        let mut check = |rows: &[Row<'_>], size| {
            let bytes = build(rows);
            let pack = Pack::parse(&bytes).unwrap();
            prepare(&pack, &mut scratch[..size], &mut workspace).is_some()
        };
        assert!(check(&[loader, image, signature], SCRATCH_BYTES));
        assert!(!check(&[loader, image, signature], SCRATCH_BYTES - 1));
        assert!(!check(&[loader, image], SCRATCH_BYTES));
        let mut other = signature;
        other.5 = &wrong;
        assert!(!check(&[loader, image, other], SCRATCH_BYTES));
        let mut duplicate = image;
        duplicate.0 += 1;
        assert!(!check(
            &[loader, image, signature, duplicate],
            SCRATCH_BYTES
        ));
        for offset in [8, 4] {
            let mut corrupt = data.clone();
            corrupt[data.len() - offset] ^= 1;
            let mut bad = image;
            bad.5 = &corrupt;
            assert!(!check(&[loader, bad, signature], SCRATCH_BYTES));
        }
        layout[0x68..0x6c].copy_from_slice(&u32::MAX.to_le_bytes());
        layout[0x64] = 1;
        let overflow = stored(&layout);
        let mut bad = loader;
        bad.5 = &overflow;
        assert!(!check(&[bad, image, signature], SCRATCH_BYTES));
    }
}

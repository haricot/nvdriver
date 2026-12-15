//! Inspect one x86 Video ROM shadow on stdin. No device or firmware execution.
//! Keep raw DCB slots separate from the compacted BoardOutputs indices.
use nv_rs_core::gpu::{
    chip_arch::ArchFamily,
    display::DisplayProfile,
    display_outputs::BoardOutputs,
    rom_dcb::{self, Dcb4xDeviceEntry},
    rom_dcb_factory::{legacy_offset, ImageView},
};
use std::io::{self, Read};

const LIMIT: usize = 128 * 1024;
type Result<T> = std::result::Result<T, &'static str>;

fn word(data: &[u8], offset: usize) -> Result<usize> {
    let v = data.get(offset..offset + 2).ok_or("MOT_TRONQUE")?;
    Ok(usize::from(u16::from_le_bytes([v[0], v[1]])))
}

fn dword(data: &[u8]) -> u32 {
    u32::from_le_bytes(data[..4].try_into().unwrap())
}

fn table(data: &[u8]) -> Result<String> {
    if data.len() < 512
        || data.len() > LIMIT
        || !data.len().is_multiple_of(512)
        || data[..2] != [0x55, 0xaa]
    {
        return Err("FORMAT_ROM");
    }
    let bytes = usize::from(data[2]) * 512;
    if bytes == 0 || bytes > data.len() {
        return Err("IMAGE_TRONQUEE");
    }
    let image = &data[..bytes];
    let pci = word(image, 0x18)?;
    let pcir = image.get(pci..pci + 22).ok_or("PCIR_TRONQUE")?;
    if pci < 0x1a
        || &pcir[..4] != b"PCIR"
        || word(pcir, 4)? != 0x10de
        || pcir[0xf] != 3
        || pcir[0x14] != 0
    {
        return Err("PCIR_HORS_PROFIL");
    }
    let id = word(pcir, 6)?;
    let pci_bytes = word(pcir, 0x10)? * 512;
    let checksum = image.iter().fold(0u8, |s, b| s.wrapping_add(*b));
    // GP104 chip 31, RM 2: DCB+12d = 0 and +100 = _nv021800rm.
    let offset = legacy_offset(ImageView::Bytes(image), ImageView::MissingObject)
        .map_err(|_| "POINTEUR_ABSENT")?;
    let start = offset as usize;
    let prefix = image.get(start..start + 4).ok_or("DCB_HORS_IMAGE")?;
    if start < 0x38 || !(0x40..=0x43).contains(&prefix[0]) || prefix[2] == 0 || prefix[3] != 8 {
        return Err("DCB_FORMAT");
    }
    let mut hdr = [0; 60];
    if rom_dcb::parse_header(image, offset, &mut hdr)
        .map_err(|_| "DCB_ENTETE")?
        .0
        != 0
        || dword(&hdr[12..]) != 0x4edc_bdcb
    {
        return Err("DCB_SIGNATURE_OU_ENTETE");
    }
    let first = start + dword(&hdr) as usize;
    let end = first + usize::from(hdr[4]) * 8;
    let rows = image.get(first..end).ok_or("DCB_TRONQUE")?;
    if start < pci + 22 && end > pci {
        return Err("DCB_CHEVAUCHE_PCIR");
    }
    let board = BoardOutputs::enumerate(image, offset).map_err(|_| "DCB_ENUMERATION")?;
    board
        .validate_heads(&DisplayProfile::for_family(ArchFamily::Pascal))
        .map_err(|_| "DCB_TETES")?;
    let cp = dword(&hdr[36..]) as usize;
    // The connector table is optional. Do not silently use a truncated
    // table, even when the desired connector precedes the missing bytes.
    let connectors = cp != 0
        && image.get(cp..cp + 4).is_some_and(|c| {
            let last = cp + usize::from(c[1]) + 4 * usize::from(c[2]);
            c[0] != 0
                && c[1] >= 4
                && c[3] == 4
                && last <= image.len()
                && cp >= 0x38
                && (cp >= end || last <= start)
                && (cp >= pci + 22 || last <= pci)
        });
    let mut report = format!(
        "ROM_OCTETS={bytes} PCIR=10de:{id:04x} PCIR_OCTETS={pci_bytes} SOMME8={checksum:02x}\n\
         DCB_OFFSET={offset:04x} VERSION={:02x} EMPLACEMENTS={} SORTIES={} CONNECTEURS={}\n",
        prefix[0],
        hdr[4],
        board.output_count(),
        board.connector_count()
    );
    let mut number = 0;
    let mut candidates = Vec::new();
    for (slot, row) in rows.chunks_exact(8).enumerate() {
        let path = dword(row);
        let caps = dword(&row[4..]);
        let entry = Dcb4xDeviceEntry::decode(path, caps);
        if path == 0 || entry.is_eol() {
            report.push_str(&format!("DCB_FIN={slot}\n"));
            break;
        }
        if entry.is_skip() {
            report.push_str(&format!("DCB_IGNORE={slot}\n"));
            continue;
        }
        let output = board.get(number).ok_or("DCB_INDICE")?;
        if output.entry != entry {
            return Err("DCB_DECODEUR");
        }
        number += 1;
        let connector = output
            .connector
            .filter(|_| connectors)
            .map_or_else(|| "INCONNU".to_string(), |c| format!("{:08x}", c.raw));
        report.push_str(&format!(
            "DCB_LIGNE_{slot}={path:08x} {caps:08x} TYPE={} TETES={:x} OR={:x} LIEN={} INDEX={} CONNECTEUR={connector}\n",
            entry.dev_type, entry.head_mask, entry.or_mask, entry.sor_link_mask, entry.connector_index
        ));
        // Only a necessary subset of predicates. The previous scan used SOR 1.
        // No PCI, runtime ID, link negotiation or connector ownership inferred.
        if output.is_dp() && entry.location == 0 && entry.head_mask & 1 != 0 && entry.or_mask == 2 {
            candidates.push(slot.to_string());
        }
    }
    if board.is_headless() || number != board.output_count() {
        return Err("DCB_SANS_SORTIE");
    }
    report.push_str(&format!(
        "DCB_DP_TETE0_OR2={}\n",
        if candidates.is_empty() {
            "AUCUNE".to_string()
        } else {
            candidates.join(",")
        }
    ));
    // A shadow may contain only the relocated legacy image. Do not infer
    // firmware authenticity or a match with the running RM output objects.
    let verdict = if checksum == 0 && id == 0x1be0 && pci_bytes >= bytes {
        "LISIBLE"
    } else {
        "A_VERIFIER"
    };
    report.push_str(&format!("DCB_LECTURE={verdict}\n"));
    Ok(report)
}

fn main() {
    let mut bytes = Vec::new();
    let result = io::stdin()
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "ENTREE")
        .and_then(|_| table(&bytes));
    match result {
        Ok(report) => print!("{report}"),
        Err(reason) => {
            println!("DCB_LECTURE=REFUSEE MOTIF={reason}");
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seal(mut image: Vec<u8>) -> Vec<u8> {
        image[511] = 0;
        image[511] = image.iter().fold(0u8, |s, b| s.wrapping_sub(*b));
        image
    }

    fn image() -> Vec<u8> {
        let mut data = vec![0; 512];
        data[..3].copy_from_slice(&[0x55, 0xaa, 1]);
        data[0x18] = 0x40;
        data[0x36] = 0x80;
        data[0x40..0x48].copy_from_slice(b"PCIR\xde\x10\xe0\x1b");
        data[0x4f] = 3;
        data[0x50] = 1;
        data[0x80..0x84].copy_from_slice(&[0x41, 0x1b, 5, 8]);
        data[0x86..0x8a].copy_from_slice(&0x4edc_bdcb_u32.to_le_bytes());
        data[0x94] = 0xe0;
        data[0xe0..0xe4].copy_from_slice(&[0x40, 4, 1, 4]);
        data[0xe4] = 0x47;
        // Two identical DP rows with an empty slot between them. The
        // terminating row must hide the otherwise valid final DP entry.
        for (i, path) in [0x0200_0106u32, 15, 0x0200_0106, 14, 0x0200_0106]
            .iter()
            .enumerate()
        {
            let at = 0x9b + 8 * i;
            data[at..at + 4].copy_from_slice(&path.to_le_bytes());
            data[at + 4] = 0x20;
        }
        seal(data)
    }

    #[test]
    fn original_indices_survive_compaction() {
        let report = table(&image()).unwrap();
        assert!(report.contains("DCB_DP_TETE0_OR2=0,2\n"));
        assert!(report.contains("DCB_IGNORE=1\n"));
        assert!(report.contains("DCB_FIN=3\n"));
        assert!(report.contains("CONNECTEUR=00000047"));
        assert!(!report.contains("DCB_LIGNE_4="));
        assert!(report.contains("DCB_LECTURE=LISIBLE"));
    }

    #[test]
    fn do_not_guess_at_other_routes() {
        for path in [
            0x0100_0106u32,
            0x0200_0206,
            0x0300_0106,
            0x0210_0106,
            0x0200_0102,
        ] {
            let mut rom = image();
            rom[0x9b..0x9f].copy_from_slice(&path.to_le_bytes());
            assert!(table(&seal(rom)).unwrap().contains("DCB_DP_TETE0_OR2=2\n"));
        }
    }

    #[test]
    fn truncation_and_foreign_rom() {
        let image = image();
        for n in 0..512 {
            assert!(table(&image[..n]).is_err());
        }
        for (index, value) in [
            (0, 0),
            (2, 0),
            (2, 2),
            (0x18, 0xff),
            (0x19, 2),
            (0x40, 0),
            (0x44, 0),
            (0x4f, 0),
            (0x54, 3),
            (0x36, 0),
            (0x37, 2),
            (0x80, 0x30),
            (0x81, 1),
            (0x82, 0),
            (0x82, 255),
            (0x83, 12),
            (0x86, 0),
            (0x9b, 14),
        ] {
            let mut rom = image.clone();
            rom[index] = value;
            assert!(table(&seal(rom)).is_err(), "{index:x}");
        }
        let mut extended = image;
        extended.resize(1024, 0);
        extended[0x37] = 2;
        assert!(table(&extended).is_err());
    }

    #[test]
    fn qualify_weak_evidence() {
        let mut rom = image();
        rom[0xe2] = 100;
        let s = table(&rom).unwrap();
        assert!(s.contains("CONNECTEUR=INCONNU") && s.contains("DCB_LECTURE=A_VERIFIER"));
        rom[0x46] = 0;
        assert!(table(&seal(rom))
            .unwrap()
            .contains("DCB_LECTURE=A_VERIFIER"));
    }
}

//! Exact-chip Linux firmware selection for the Pascal CUDA runtime.
//! File selection and table validation do not establish GPU authentication.
use super::legacy_hal::chip::ChipId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PascalChip {
    Gp104,
    Gp106,
    Gp107,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnsupportedChip,
    InvalidTable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    FecsBoot,
    FecsInstructions,
    FecsData,
    FecsSignature,
    GpccsBoot,
    GpccsInstructions,
    GpccsData,
    GpccsSignature,
    NonContext,
    Context,
    Bundle,
    Method,
    Sec2Descriptor,
    Sec2Image,
    Sec2Signature,
    AcrBoot,
    AcrLoad,
    AcrUnload,
    AcrUnloadBoot,
}

impl PascalChip {
    pub const fn from_chip(chip: ChipId) -> Result<Self, Error> {
        match chip {
            ChipId::Gp104 => Ok(Self::Gp104),
            ChipId::Gp106 => Ok(Self::Gp106),
            ChipId::Gp107 => Ok(Self::Gp107),
            _ => Err(Error::UnsupportedChip),
        }
    }

    pub const fn path(self, role: Role) -> &'static [u8] {
        macro_rules! path {
            ($name:literal) => {
                match self {
                    Self::Gp104 => concat!("nvidia/gp104/", $name, ".bin\0").as_bytes(),
                    Self::Gp106 => concat!("nvidia/gp106/", $name, ".bin\0").as_bytes(),
                    Self::Gp107 => concat!("nvidia/gp107/", $name, ".bin\0").as_bytes(),
                }
            };
        }
        match role {
            Role::FecsBoot => path!("gr/fecs_bl"),
            Role::FecsInstructions => path!("gr/fecs_inst"),
            Role::FecsData => path!("gr/fecs_data"),
            Role::FecsSignature => path!("gr/fecs_sig"),
            Role::GpccsBoot => path!("gr/gpccs_bl"),
            Role::GpccsInstructions => path!("gr/gpccs_inst"),
            Role::GpccsData => path!("gr/gpccs_data"),
            Role::GpccsSignature => path!("gr/gpccs_sig"),
            Role::NonContext => path!("gr/sw_nonctx"),
            Role::Context => path!("gr/sw_ctx"),
            Role::Bundle => path!("gr/sw_bundle_init"),
            Role::Method => path!("gr/sw_method_init"),
            Role::Sec2Descriptor => path!("sec2/desc-1"),
            Role::Sec2Image => path!("sec2/image-1"),
            Role::Sec2Signature => path!("sec2/sig-1"),
            Role::AcrBoot => path!("acr/bl"),
            Role::AcrLoad => path!("acr/ucode_load"),
            Role::AcrUnload => path!("acr/ucode_unload"),
            Role::AcrUnloadBoot => path!("acr/unload_bl"),
        }
    }
}

/// Validate the four GR table formats used by the reference runtime.
/// No MMIO or firmware execution is performed here.
pub fn validate_gr_table(role: Role, bytes: &[u8]) -> Result<(), Error> {
    let stride = match role {
        Role::Context => 12,
        Role::NonContext | Role::Bundle | Role::Method => 8,
        _ => return Err(Error::InvalidTable),
    };
    if bytes.is_empty() || bytes.len() > 4096 * stride || !bytes.len().is_multiple_of(stride) {
        return Err(Error::InvalidTable);
    }
    for row in bytes.chunks_exact(stride) {
        let address = u32::from_le_bytes([row[0], row[1], row[2], row[3]]);
        let valid = match role {
            Role::NonContext | Role::Context => {
                (0x400000..0x420000).contains(&address)
                    && address & 3 == 0
                    && (role != Role::Context || row[4..8] == [0; 4])
            }
            Role::Bundle => address < 0x20000,
            Role::Method => {
                address & 0xf000_0000 == 0 && matches!(address as u16, 0x902d | 0xc197 | 0xc1c0)
            }
            _ => false,
        };
        if !valid {
            return Err(Error::InvalidTable);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_chip_paths() {
        let roles = [
            (Role::FecsBoot, "gr/fecs_bl"),
            (Role::FecsInstructions, "gr/fecs_inst"),
            (Role::FecsData, "gr/fecs_data"),
            (Role::FecsSignature, "gr/fecs_sig"),
            (Role::GpccsBoot, "gr/gpccs_bl"),
            (Role::GpccsInstructions, "gr/gpccs_inst"),
            (Role::GpccsData, "gr/gpccs_data"),
            (Role::GpccsSignature, "gr/gpccs_sig"),
            (Role::NonContext, "gr/sw_nonctx"),
            (Role::Context, "gr/sw_ctx"),
            (Role::Bundle, "gr/sw_bundle_init"),
            (Role::Method, "gr/sw_method_init"),
            (Role::Sec2Descriptor, "sec2/desc-1"),
            (Role::Sec2Image, "sec2/image-1"),
            (Role::Sec2Signature, "sec2/sig-1"),
            (Role::AcrBoot, "acr/bl"),
            (Role::AcrLoad, "acr/ucode_load"),
            (Role::AcrUnload, "acr/ucode_unload"),
            (Role::AcrUnloadBoot, "acr/unload_bl"),
        ];
        for (chip, prefix) in [
            (PascalChip::Gp104, b"nvidia/gp104/".as_slice()),
            (PascalChip::Gp106, b"nvidia/gp106/".as_slice()),
            (PascalChip::Gp107, b"nvidia/gp107/".as_slice()),
        ] {
            for (role, suffix) in roles {
                let path = chip.path(role);
                assert!(path.starts_with(prefix));
                assert_eq!(&path[prefix.len()..path.len() - 5], suffix.as_bytes());
                assert!(path.ends_with(b".bin\0"));
            }
        }
        for chip in [
            ChipId::Gm107,
            ChipId::Gm108,
            ChipId::Gm200,
            ChipId::Gm204,
            ChipId::Gm206,
            ChipId::Gp100,
            ChipId::Gp102,
            ChipId::Gp108,
        ] {
            assert_eq!(PascalChip::from_chip(chip), Err(Error::UnsupportedChip));
        }
        assert_eq!(PascalChip::from_chip(ChipId::Gp104), Ok(PascalChip::Gp104));
        assert_eq!(PascalChip::from_chip(ChipId::Gp106), Ok(PascalChip::Gp106));
        assert_eq!(PascalChip::from_chip(ChipId::Gp107), Ok(PascalChip::Gp107));
    }

    #[test]
    fn gr_table_contract() {
        let mut row = [0u8; 12];
        row[..4].copy_from_slice(&0x400000u32.to_le_bytes());
        assert!(validate_gr_table(Role::Context, &row).is_ok());
        assert!(validate_gr_table(Role::NonContext, &row[..8]).is_ok());
        row[4] = 1;
        assert_eq!(
            validate_gr_table(Role::Context, &row),
            Err(Error::InvalidTable)
        );
        row[0] = 1;
        assert!(validate_gr_table(Role::NonContext, &row[..8]).is_err());
        assert!(validate_gr_table(Role::Bundle, &[0; 8]).is_ok());
        assert!(validate_gr_table(Role::Bundle, &[0, 0, 2, 0, 0, 0, 0, 0]).is_err());
        assert!(validate_gr_table(Role::Method, &[0x2d, 0x90, 0, 0, 0, 0, 0, 0]).is_ok());
        assert!(validate_gr_table(Role::Method, &[0; 8]).is_err());
        assert!(validate_gr_table(Role::Context, &[]).is_err());
        assert!(validate_gr_table(Role::Context, &[0; 11]).is_err());
        assert!(validate_gr_table(Role::FecsData, &[0; 8]).is_err());
    }
}

//! CPU projection of the first service boundary on the GP104 NVDEC0
//! route (engine 0x41). No OBJCIPHER partner, channel or auxiliary
//! allocation. GPU +915/+918 = 1/0, Falcon +650 = 1, +5d8 present.
//! Nothing here dispatches a service, acknowledges an IRQ or starts a
//! Falcon. The record is diagnostic, including on an ordinary return.

/// _nv028741rm only enters the collector when Falcon +584 is set.
/// The unloaded case is the one observed during the HS replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Unloaded,
    Loaded {
        status: u32,
        mask: u32,
        mailbox: [u32; 2],
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boundary {
    Unloaded,
    Returned,
    DeviceService,      // interface +118, _nv053829rm
    ExtendedDiagnostic, // _nv028526rm
    NonReturning,       // _nv028606rm +423
    Reentry,            // Falcon +1c8, _nv028764rm
}

/// Fields of the 56-byte record at Falcon +590 at the first boundary.
/// In particular the service can clear the code and keep the raw mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub causes: u32,
    pub mailbox: Option<[u32; 2]>,
    pub code: u32,
    pub class: u32,
    pub boundary: Boundary,
}

impl Service {
    pub fn diagnostic(self) -> Diagnostic {
        let mut d = Diagnostic {
            causes: 0,
            mailbox: None,
            code: 0,
            class: 1,
            boundary: Boundary::Unloaded,
        };
        let Self::Loaded {
            status,
            mask,
            mailbox,
        } = self
        else {
            return d;
        };
        // _nv028738rm +99. Neither IRQDEST nor a later sample is
        // consulted here. An empty set skips both mailbox reads.
        d.causes = status & mask & 0xfff2;
        d.boundary = Boundary::DeviceService;
        if d.causes == 0 {
            return d;
        }
        d.mailbox = Some(mailbox);
        d.code = mailbox[0] & 0xfff;

        // _nv028736rm / _nv028606rm with no channel. SWGEN1 alone
        // cannot clear class 1 on this profile (+d8 returns 0xffff).
        if d.causes & 0x40 != 0 {
            match d.code {
                0xa => {
                    d.boundary = Boundary::NonReturning;
                    return d;
                }
                0x800 => {
                    d.code = 0;
                    d.class = 0;
                }
                0x17 | 0x27 | 0x3c => d.class = 0,
                3 | 5 | 6 | 0x400 => d.class = 2,
                _ => (),
            }
        }
        // Stop at the first external call. Bit 1 dispatches before
        // assigning class 2. HALT is handled before diagnostic 9, which
        // in turn precedes the updates for bits 8 and 9.
        if d.causes & 2 != 0 {
            return d;
        }
        if d.causes & 0x10 != 0 {
            d.class = 2;
        }
        if d.causes & 0x40 != 0 && d.code == 9 {
            d.boundary = Boundary::ExtendedDiagnostic;
            return d;
        }
        if d.causes & 0x300 != 0 {
            d.class = 2;
        }
        if d.class == 0 {
            // +266 compares the entire original MAILBOX0.
            d.boundary = if mailbox[0] == 0x800 {
                Boundary::Returned
            } else {
                Boundary::Reentry
            };
        }
        d
    }
}

/// _nv028510rm -> _nv028663rm uses three fresh samples at the end of
/// service. The software filter at +568 is absent from this expression.
pub fn remaining(status: u32, mask: u32, destination: u32) -> u32 {
    status & mask & destination
}

/// Independent samples from the return path, after acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reread {
    pub status: u32,
    pub mask: u32,
    pub destination: u32,
}

impl Service {
    /// Local release guard. A diagnostic cut before the original
    /// service finishes cannot establish quiescence. In particular
    /// Reentry can reach another CPUCTL or CPUCTL_ALIAS store.
    pub(super) fn finished(self, end: Option<Reread>) -> bool {
        let boundary = self.diagnostic().boundary;
        if boundary == Boundary::Unloaded {
            return end.is_none();
        }
        let (
            Self::Loaded {
                status,
                mask,
                mailbox,
            },
            Some(end),
        ) = (self, end)
        else {
            return false;
        };
        boundary == Boundary::Returned
            && [
                status,
                mask,
                mailbox[0],
                mailbox[1],
                end.status,
                end.mask,
                end.destination,
            ]
            .iter()
            .all(|&word| word != u32::MAX && word >> 20 != 0xbad)
            && remaining(end.status, end.mask, end.destination) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::{remaining, Boundary::*, Diagnostic, Service};

    fn sample(status: u32, raw: u32) -> Diagnostic {
        Service::Loaded {
            status,
            mask: u32::MAX,
            mailbox: [raw, 0x1234],
        }
        .diagnostic()
    }

    #[test]
    fn nvdec_unloaded_empty_and_reread_are_distinct() {
        let cold = Service::Unloaded.diagnostic();
        assert_eq!(
            (cold.boundary, cold.mailbox, cold.class),
            (Unloaded, None, 1)
        );
        let empty = sample(0xffff_000d, 0x800);
        assert_eq!(
            (empty.causes, empty.mailbox, empty.boundary),
            (0, None, DeviceService)
        );
        assert_eq!(remaining(0x1_0001, 0x1_000d, 0x1_0000), 0x1_0000);
        assert_eq!(remaining(u32::MAX, 0xf0, 0), 0);
        assert_eq!(
            Service::Loaded {
                status: 0x352,
                mask: 0x40,
                mailbox: [0x800, 0x1234],
            }
            .diagnostic(),
            sample(0x40, 0x800)
        );
    }

    #[test]
    fn nvdec_first_boundary_precedes_later_cause_updates() {
        for (status, raw, code, class, boundary) in [
            (0xfff2, 0x100a, 10, 1, NonReturning),
            (0xfff2, 0x1009, 9, 1, DeviceService),
            (0xfff0, 0x1009, 9, 2, ExtendedDiagnostic),
            (0x340, 9, 9, 1, ExtendedDiagnostic),
            (0x352, 0x800, 0, 0, DeviceService),
            (0x350, 0x800, 0, 2, DeviceService),
            (0x80, 0x800, 0x800, 1, DeviceService),
            (0x40, 0x800, 0, 0, Returned),
            (0xc0, 0x1800, 0, 0, Reentry),
            (0x50, 0x17, 0x17, 2, DeviceService),
        ] {
            let d = sample(status, raw);
            assert_eq!(d.mailbox, Some([raw, 0x1234]));
            assert_eq!((d.code, d.class, d.boundary), (code, class, boundary));
        }
        for raw in [3, 5, 6, 0x400] {
            assert_eq!(sample(0x40, raw).class, 2);
        }
        for raw in [0x17, 0x27, 0x3c] {
            assert_eq!(sample(0x40, raw).boundary, Reentry);
        }
    }
}

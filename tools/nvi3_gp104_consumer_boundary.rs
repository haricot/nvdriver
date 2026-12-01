//! Offline boundary classification only. No admission token or hardware interface.
#![cfg_attr(not(boundary_cli), no_std)]
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requirement {
    ExactChip, Catalog, RoleSemantics, Metadata, ConsumerDependencies,
    ConsumerExecution, PlatformPolicy, PmuPolicy, Authentication, RuntimeIntegration,
}
pub const REQUIREMENTS: [Requirement; 10] = [
    Requirement::ExactChip, Requirement::Catalog, Requirement::RoleSemantics,
    Requirement::Metadata, Requirement::ConsumerDependencies,
    Requirement::ConsumerExecution, Requirement::PlatformPolicy,
    Requirement::PmuPolicy, Requirement::Authentication, Requirement::RuntimeIntegration,
];
impl Requirement {
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExactChip => "exact_chip",
            Self::Catalog => "catalog",
            Self::RoleSemantics => "role_semantics",
            Self::Metadata => "metadata",
            Self::ConsumerDependencies => "consumer_dependencies",
            Self::ConsumerExecution => "consumer_execution",
            Self::PlatformPolicy => "platform_policy",
            Self::PmuPolicy => "pmu_policy",
            Self::Authentication => "authentication",
            Self::RuntimeIntegration => "runtime_integration",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditState { NotEstablished, ClaimedEstablished }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundaryError { Packet }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason { MissingEvidence, OfflineOnly }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundaryReport { missing: u16 }
impl BoundaryReport {
    pub fn missing_mask(self) -> u16 { self.missing }
    pub fn missing_count(self) -> u32 { self.missing.count_ones() }
    pub fn reason(self) -> BlockReason {
        if self.missing == 0 { BlockReason::OfflineOnly }
        else { BlockReason::MissingEvidence }
    }
    // This offline type has no successful admission variant.
    pub const fn decision(self) -> &'static str { "BLOCKED" }
}
pub fn evaluate(states: [AuditState; 10]) -> BoundaryReport {
    let mut missing=0u16;
    for (i,state) in states.iter().enumerate() {
        match state {
            AuditState::NotEstablished => missing |= 1u16 << i,
            AuditState::ClaimedEstablished => {}
        }
    }
    BoundaryReport { missing }
}
// Exact ordered ASCII protocol, including final newline. No implicit defaults.
pub fn parse(packet: &[u8]) -> Result<[AuditState; 10], BoundaryError> {
    let mut states=[AuditState::NotEstablished;10];
    let mut lines=packet.split(|&b| b==b'\n');
    for (i,req) in REQUIREMENTS.iter().enumerate() {
        let line=lines.next().ok_or(BoundaryError::Packet)?;
        let value=line.strip_prefix(req.name().as_bytes())
            .ok_or(BoundaryError::Packet)?;
        states[i]=match value {
            b"=0" => AuditState::NotEstablished,
            b"=1" => AuditState::ClaimedEstablished,
            _ => return Err(BoundaryError::Packet),
        };
    }
    if lines.next()!=Some(&b""[..]) || lines.next().is_some() {
        return Err(BoundaryError::Packet);
    }
    Ok(states)
}

#[cfg(boundary_cli)]
fn main() {
    use std::io::{self, Read};
    let mut packet=Vec::new();
    if io::stdin().lock().take(1025).read_to_end(&mut packet).is_err() || packet.len()>1024 {
        eprintln!("boundary packet refused");
        std::process::exit(1);
    }
    let report=match parse(&packet) {
        Ok(states)=>evaluate(states),
        Err(_)=>{eprintln!("boundary packet refused");std::process::exit(1);}
    };
    let reason=match report.reason() {
        BlockReason::MissingEvidence=>"missing_evidence",
        BlockReason::OfflineOnly=>"offline_only",
    };
    println!("decision={} missing_count={} missing_mask={:#05x} reason={}",
             report.decision(),report.missing_count(),report.missing_mask(),reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    const ZERO:&[u8]=b"exact_chip=0\ncatalog=0\nrole_semantics=0\nmetadata=0\nconsumer_dependencies=0\nconsumer_execution=0\nplatform_policy=0\npmu_policy=0\nauthentication=0\nruntime_integration=0\n";
    #[test] fn exact_names_and_order() {
        assert_eq!(parse(ZERO),Ok([AuditState::NotEstablished;10]));
    }
    #[test] fn all_missing_blocked() {
        let r=evaluate([AuditState::NotEstablished;10]);
        assert_eq!((r.decision(),r.missing_mask(),r.missing_count(),r.reason()),
                   ("BLOCKED",0x3ff,10,BlockReason::MissingEvidence));
    }
    #[test] fn all_claimed_still_blocked() {
        let r=evaluate([AuditState::ClaimedEstablished;10]);
        assert_eq!((r.decision(),r.missing_mask(),r.missing_count(),r.reason()),
                   ("BLOCKED",0,0,BlockReason::OfflineOnly));
    }
    #[test] fn each_missing_bit() {
        for i in 0..10 {
            let mut s=[AuditState::ClaimedEstablished;10];
            s[i]=AuditState::NotEstablished;
            let r=evaluate(s);
            assert_eq!((r.missing_mask(),r.missing_count(),r.decision()),(1<<i,1,"BLOCKED"));
        }
    }
    #[test] fn each_claimed_bit() {
        for i in 0..10 {
            let mut s=[AuditState::NotEstablished;10];
            s[i]=AuditState::ClaimedEstablished;
            assert_eq!(evaluate(s).missing_mask(),0x3ff ^ (1<<i));
        }
    }
    #[test] fn truncated_packets_refused() {
        for i in 0..ZERO.len() { assert_eq!(parse(&ZERO[..i]),Err(BoundaryError::Packet)); }
    }
    #[test] fn invalid_names_and_states_refused() {
        let mut b=[0u8;256];
        b[..ZERO.len()].copy_from_slice(ZERO);
        b[0]=b'X';
        assert_eq!(parse(&b[..ZERO.len()]),Err(BoundaryError::Packet));
        b[..ZERO.len()].copy_from_slice(ZERO);
        b[11]=b'2';
        assert_eq!(parse(&b[..ZERO.len()]),Err(BoundaryError::Packet));
    }
    #[test] fn extra_line_refused() {
        let mut b=[0u8;256];
        b[..ZERO.len()].copy_from_slice(ZERO);
        b[ZERO.len()]=b'\n';
        assert_eq!(parse(&b[..ZERO.len()+1]),Err(BoundaryError::Packet));
    }
}

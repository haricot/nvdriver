//! Read-only preconditions for the saved GP104 profile. The masks, event
//! detail and head word are inputs to the offline oracle, never commands.
use super::{
    bar,
    core_masks::{after, MASKS},
    ensure, io, snapshot, Result, Write,
};

// Pending supervisor event, VGA gate, Core control, Core method port.
const GUARD: [(usize, u32); 4] = [
    (0x6100ac, 0x100),
    (0x6194e8, 0x803),
    (0x610490, 0x48070088),
    (0x611700, 0),
];
// _nv024208rm reads the global word, then one per head. _nv024342rm
// only needs head 0 in the emulated single-head case.
const DETAIL: [usize; 6] = [0x6101d0, 0x6101d4, 0x6109d4, 0x6111d4, 0x6119d4, 0x616308];

pub fn layout() {
    println!("GARDES={:06x?}", GUARD.map(|(r, _)| r));
    println!("MASQUES={:06x?}", MASKS.map(|(r, _)| r));
    println!("DETAIL={DETAIL:06x?}");
}

pub fn vectors() {
    for (i, (r, _)) in MASKS.into_iter().enumerate() {
        for v in (0..32)
            .map(|bit| 1u32 << bit)
            .chain([0, u32::MAX, 0xa5a55a5a])
        {
            println!("{r:06x} {v:08x} {:08x}", after(i, v));
        }
    }
}

pub(super) fn sample(mut read: impl FnMut(usize) -> Result<u32>) -> Result<([u32; 8], [u32; 6])> {
    let frame = snapshot(|reg| {
        let v = read(reg)?;
        if reg == 0x61c984 {
            ensure(v == 0, "Longueur SOR1/B différente")?;
        }
        Ok(v)
    })?;
    ensure(
        frame.verdict() == "D_VERS_SOR1_B_TETE0"
            && frame.branch == Some((0, None))
            && frame.pads == [0x800, 0x800, 0x800, 0x732, 0x800, 0x800, 0x800]
            && frame.vga == [1, 0, 0, 0],
        "Routage hors profil",
    )?;
    let guard = |reg, want, v| {
        if v != want {
            return Err(io::Error::other(format!(
                "GARDE_REFUSEE REG={reg:06x} ATTENDU={want:08x} LU={v:08x}"
            )));
        }
        Ok(())
    };
    for (reg, want) in GUARD {
        guard(reg, want, read(reg)?)?;
    }
    let mut masks = [0; 8];
    let mut detail = [0; 6];
    for (word, (reg, _)) in masks.iter_mut().zip(MASKS) {
        *word = read(reg)?;
    }
    for (word, reg) in detail.iter_mut().zip(DETAIL) {
        *word = read(reg)?;
    }
    for (reg, want) in GUARD.into_iter().rev() {
        guard(reg, want, read(reg)?)?;
    }
    Ok((masks, detail))
}

pub fn capture() -> Result<()> {
    let pages = bar::Pages::open_repli()?;
    let pass = |n| {
        bar::check()?;
        println!("PASSE_REPLI={n}");
        io::stdout().flush()?;
        let (masks, detail) = sample(|reg| pages.read(reg))?;
        bar::check()?;
        println!("MASQUES_{n}={masks:08x?}");
        println!("DETAIL_{n}={detail:08x?}");
        io::stdout().flush()?;
        Ok::<_, io::Error>((masks, detail))
    };
    let a = pass(1)?;
    std::thread::sleep(std::time::Duration::from_millis(50));
    let b = pass(2)?;
    drop(pages);
    ensure(a == b, "Relevés de repli variables")?;
    let (masks, detail) = a;
    let lost = std::array::from_fn::<_, 8, _>(|i| masks[i] ^ after(i, masks[i]));
    println!("BITS_EFFACES_SI_FERMETURE={lost:08x?}");
    println!(
        "TETE0_BIT4={} DETAIL_NON_NUL={}",
        (detail[5] >> 4) & 1,
        u8::from(detail[..5].iter().any(|&v| v != 0))
    );
    println!("ARRET=NON_TENTE RESTAURATION=NON_TENTEE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn value(r: usize) -> u32 {
        if let Some((_, v)) = GUARD.iter().find(|(reg, _)| *reg == r) {
            return *v;
        }
        match r {
            0x612488 => 0x732,
            r if super::super::SELECTORS.contains(&r) => 0x800,
            0x61c984 => 0,
            r if MASKS.iter().any(|&(reg, _)| r == reg) || DETAIL.contains(&r) => r as u32,
            _ => super::super::tests::sample(r),
        }
    }

    #[test]
    fn exact_order_and_no_retry() {
        let mut seen = Vec::new();
        let data = sample(|reg| {
            seen.push(reg);
            Ok(value(reg))
        })
        .unwrap();
        assert_eq!(
            data,
            (MASKS.map(|(r, _)| r as u32), DETAIL.map(|r| r as u32))
        );
        assert_eq!(seen.len(), 46);
        let guards = GUARD.map(|(r, _)| r);
        let tail: Vec<_> = guards
            .into_iter()
            .chain(MASKS.map(|(r, _)| r))
            .chain(DETAIL)
            .chain(guards.into_iter().rev())
            .collect();
        assert_eq!(seen[24..], tail);
        for at in 0..seen.len() {
            let mut n = 0;
            assert!(sample(|r| {
                assert_eq!(r, seen[n]);
                n += 1;
                ensure(n != at + 1, "stop")?;
                Ok(value(r))
            })
            .is_err());
            assert_eq!(n, at + 1);
        }
    }

    #[test]
    fn reject_all_guard_changes_and_unexpected_length() {
        for at in (23..28).chain(42..46) {
            for bit in 0..32 {
                let mut n = 0;
                assert!(sample(|r| {
                    let change = n == at;
                    n += 1;
                    Ok(value(r) ^ if change { 1 << bit } else { 0 })
                })
                .is_err());
                assert_eq!(n, at + 1);
            }
        }
        for r in [0x612408, 0x640220, 0x619e08, 0x61c804] {
            assert!(sample(|reg| {
                assert!(!GUARD.iter().any(|&(g, _)| g == reg));
                Ok(value(reg) ^ if r == reg { 0x10000 } else { 0 })
            })
            .is_err());
        }
    }
}

//! Only these four fixed words are new. No command, acknowledgement,
//! channel handle or restorable state is derived from their values.
use super::{
    bar,
    core_words::{model, REGS},
    ensure, io, irq, Result, Write,
};

const VGA: [(usize, u32); 7] = [
    (0x61000c, 0x280),
    (0x612018, 0x21a04),
    (0x61949c, 0x02000300),
    (0x619e00, 0x02003d00),
    (0x619e10, 0),
    (0x619e20, 0),
    (0x619e30, 0),
];

pub(super) fn sample(mut read: impl FnMut(usize) -> Result<u32>) -> Result<[u32; 4]> {
    irq::check_pmc(&mut read)?;
    for (r, v) in VGA {
        ensure(
            read(r)? == v,
            "Profil du canal Core ou des champs VGA modifié",
        )?;
    }
    let mut raw = [0; 4];
    for (word, reg) in raw.iter_mut().zip(REGS) {
        *word = read(reg)?;
    }
    for (r, v) in VGA.into_iter().rev() {
        ensure(read(r)? == v, "Champs VGA ou canal Core variables")?;
    }
    irq::check_pmc(read)?;
    Ok(raw)
}

fn delta(words: [u32; 4]) -> [u32; 4] {
    let simulated = model(words);
    std::array::from_fn(|i| words[i] ^ simulated[i])
}

pub fn vectors() {
    println!("REGISTRES_CORE={REGS:06x?}");
    for x in (0..32).map(|i| 1u32 << i).chain([0, u32::MAX, 0xa5a55a5a]) {
        println!("{x:08x} {:08x?}", delta([x; 4]));
    }
}

pub fn capture() -> Result<()> {
    let pages = bar::Pages::open_core()?;
    println!("REGISTRES_CORE={REGS:06x?}");
    let pass = |n| {
        bar::check()?;
        println!("PASSE_CORE={n}");
        io::stdout().flush()?;
        let words = sample(|reg| pages.read(reg))?;
        bar::check()?;
        println!("CORE_BRUT_{n}={words:08x?}");
        io::stdout().flush()?;
        Ok::<_, io::Error>(words)
    };
    let a = pass(1)?;
    std::thread::sleep(std::time::Duration::from_millis(50));
    let b = pass(2)?;
    drop(pages);
    ensure(a == b, "Lectures Core différentes")?;
    println!("ECART_XOR_MODELE_SIMULE={:08x?}", delta(a));
    println!("ECRITURES_MATERIELLES=NON RESTAURATION=NON_TENTEE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT");
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    pub(crate) fn value(r: usize) -> u32 {
        match r {
            0x612488 => 0x732,
            r if super::super::SELECTORS.contains(&r) => 0x800,
            0x61c984 => 0,
            0x6100ac => 0x100,
            0x6194e8 => 0x803,
            0x610490 => 0x48070088,
            0x6100b0 => 0x80000000,
            0x610088 => 0x0f100000,
            0x6100b8 => 0xb0000307,
            0x6100bc => 0x02000001,
            0x6108bc | 0x6110bc | 0x6118bc => 1,
            0x61949c => 0x02000300,
            0x619e00 => 0x02003d00,
            0x612018 => 0x21a04,
            r if REGS.contains(&r) => r as u32,
            _ => super::super::tests::sample(r),
        }
    }

    #[test]
    fn exact_window_and_first_error() {
        let mut regs = Vec::new();
        let data = sample(|r| {
            regs.push(r);
            Ok(value(r))
        })
        .unwrap();
        assert_eq!(data, [0x640000, 0xe2f0, 0xe2f4, 0xe600]);
        assert_eq!(regs.len(), 146);
        assert_eq!(&regs[71..75], &REGS);
        assert_eq!(&regs[..64], &regs[82..]);
        for i in 0..regs.len() {
            let mut n = 0;
            assert!(sample(|r| {
                n += 1;
                ensure(n != i + 1, "interruption")?;
                Ok(value(r))
            })
            .is_err());
            assert_eq!(n, i + 1);
        }
    }

    #[test]
    fn reject_profile_changes_before_and_after() {
        for bad in [
            0x100, 0x610088, 0x6100b8, 0x6100bc, 0x6118bc, 0x61000c, 0x610490, 0x611700, 0x61949c,
            0x619e30,
        ] {
            for late in [false, true] {
                let mut seen = false;
                assert!(sample(|r| {
                    seen |= REGS.contains(&r);
                    Ok(value(r) ^ u32::from(r == bad && seen == late))
                })
                .is_err());
                assert_eq!(seen, late);
            }
        }
    }
}

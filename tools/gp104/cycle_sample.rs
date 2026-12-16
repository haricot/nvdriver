//! One fixed read-only snapshot for the GP104 supervisor model.
//! No address or action depends on a sampled word.
use super::{
    bar, class_sample,
    cycle_words::{delta, REGS},
    ensure, io, Result, Write,
};

const CLASSE: [u32; 19] = {
    let mut profile = [0; 19];
    profile[0] = 0x987d0280;
    profile
};

fn sample(mut read: impl FnMut(usize) -> Result<u32>) -> Result<[u32; 21]> {
    ensure(
        class_sample::sample(&mut read)? == CLASSE,
        "Profil de classe modifié avant lecture",
    )?;
    let mut raw = [0; 21];
    for (word, reg) in raw.iter_mut().zip(REGS) {
        *word = read(reg)?;
    }
    ensure(
        class_sample::sample(read)? == CLASSE,
        "Profil de classe modifié après lecture",
    )?;
    Ok(raw)
}

pub fn vectors() {
    println!("PROFIL_CLASSE={CLASSE:08x?}");
    println!("REGISTRES_CYCLE={REGS:06x?}");
    for x in (0..32)
        .map(|i| 1u32 << i)
        .chain([0, u32::MAX, 0x8000003f, 0xa55a5aa5])
    {
        for limit in [false, true] {
            println!("{:08x?}", delta([x; 21], limit));
        }
    }
}

pub fn capture() -> Result<()> {
    let pages = bar::Pages::open_cycle()?;
    println!("REGISTRES_CYCLE={REGS:06x?}");
    let pass = |n| {
        bar::check()?;
        println!("PASSE_CYCLE={n}");
        io::stdout().flush()?;
        let words = sample(|reg| pages.read(reg))?;
        bar::check()?;
        println!("CYCLE_BRUT_{n}={words:08x?}");
        io::stdout().flush()?;
        Ok::<_, io::Error>(words)
    };
    let a = pass(1)?;
    std::thread::sleep(std::time::Duration::from_millis(50));
    let b = pass(2)?;
    drop(pages);
    ensure(a == b, "Opérandes du superviseur variables")?;
    println!("XOR_SIMULE_BASE={:08x?}", delta(a, false));
    println!("XOR_SIMULE_SEUIL63={:08x?}", delta(a, true));
    println!("ECRITURES_MATERIELLES=NON RESTAURATION=NON_TENTEE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{core_sample, core_words};

    fn value(r: usize) -> u32 {
        if let Some(i) = core_words::REGS.iter().position(|v| *v == r) {
            [0, 0x0caa0540, 0x0caa0540, 0xa060a060][i]
        } else if let Some(i) = class_sample::REGS.iter().position(|v| *v == r) {
            CLASSE[i]
        } else if REGS.contains(&r) {
            r as u32
        } else {
            core_sample::tests::value(r)
        }
    }
    #[test]
    fn fixed_window_stops_on_first_error() {
        let mut regs = Vec::new();
        let data = sample(|r| {
            regs.push(r);
            Ok(value(r))
        })
        .unwrap();
        assert_eq!(data, REGS.map(|r| r as u32));
        assert_eq!(&regs[311..332], &REGS);
        assert_eq!(&regs[..311], &regs[332..]);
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
    fn require_profile_before_and_after() {
        for bad in core_words::REGS.into_iter().chain(class_sample::REGS) {
            for late in [false, true] {
                let mut seen = false;
                assert!(sample(|r| {
                    seen |= REGS.contains(&r);
                    Ok(value(r) ^ u32::from(r == bad && late == seen))
                })
                .is_err());
                assert_eq!(seen, late);
            }
        }
    }
}

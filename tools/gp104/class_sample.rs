//! _nv022703rm and _nv024350rm, channel 0, four heads. This is a
//! snapshot before any transition. Values cannot select an address.
use super::{bar, core_sample, ensure, io, Result, Write};

const CORE: [u32; 4] = [0, 0x0caa0540, 0x0caa0540, 0xa060a060];
pub(super) const REGS: [usize; 19] = [
    0x610000, 0x610004, 0x610008, 0x66052c, 0x660530, 0x64052c, 0x640530, 0x66082c, 0x660830,
    0x64082c, 0x640830, 0x660b2c, 0x660b30, 0x640b2c, 0x640b30, 0x660e2c, 0x660e30, 0x640e2c,
    0x640e30,
];

pub(super) fn sample(mut read: impl FnMut(usize) -> Result<u32>) -> Result<[u32; 19]> {
    ensure(
        core_sample::sample(&mut read)? == CORE,
        "Profil Core modifié avant lecture",
    )?;
    let mut raw = [0; 19];
    for (word, reg) in raw.iter_mut().zip(REGS) {
        *word = read(reg)?;
    }
    ensure(
        core_sample::sample(read)? == CORE,
        "Profil Core modifié après lecture",
    )?;
    Ok(raw)
}

fn ids(raw: &[u32]) -> Vec<u32> {
    raw[..3]
        .iter()
        .map(|x| x & 0xffff)
        .filter(|x| *x != 0)
        .collect()
}

fn summary(raw: &[u32]) -> String {
    let ids = ids(raw);
    format!(
        "LISTE_16={ids:04x?} PRESENT_0280={}",
        u8::from(ids.contains(&0x280))
    )
}

pub fn vectors() {
    println!("PROFIL_CORE={CORE:08x?}");
    println!("REGISTRES_CLASSE={REGS:06x?}");
    let cases = [0x12340000, 0xffff0270, 0x43210280];
    for a in cases {
        for b in cases {
            for c in cases {
                println!("{}", summary(&[a, b, c]));
            }
        }
    }
}

pub fn capture() -> Result<()> {
    let pages = bar::Pages::open_core()?;
    println!("REGISTRES_CLASSE={REGS:06x?}");
    let pass = |n| {
        bar::check()?;
        println!("PASSE_CLASSE={n}");
        io::stdout().flush()?;
        let words = sample(|reg| pages.read(reg))?;
        bar::check()?;
        println!("CLASSE_BRUT_{n}={words:08x?}");
        io::stdout().flush()?;
        Ok::<_, io::Error>(words)
    };
    let a = pass(1)?;
    std::thread::sleep(std::time::Duration::from_millis(50));
    let b = pass(2)?;
    drop(pages);
    ensure(a == b, "Liste des classes ou méthodes variables")?;
    println!("{}", summary(&a));
    println!("ECRITURES_MATERIELLES=NON RESTAURATION=NON_TENTEE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_words;
    fn value(r: usize) -> u32 {
        if let Some(i) = core_words::REGS.iter().position(|v| *v == r) {
            CORE[i]
        } else if REGS.contains(&r) {
            r as u32
        } else {
            core_sample::tests::value(r)
        }
    }

    #[test]
    fn list_order_duplicates_and_width() {
        assert_eq!(ids(&[0x2800000, 0x80000280, 0x280]), [0x280, 0x280]);
        assert_eq!(summary(&[0, 0, 0, 0x280]), "LISTE_16=[] PRESENT_0280=0");
        assert_eq!(ids(&[0x282, 0x281, 0x280]), [0x282, 0x281, 0x280]);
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
        assert_eq!(&regs[146..165], &REGS);
        assert_eq!(&regs[..146], &regs[165..]);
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
    fn require_core_before_and_after() {
        for bad in core_words::REGS {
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

//! Read-only GP104 inputs to the head dispatch before the VGA branch.
use super::{bar, ensure, io, repli, Result, Write};

const GLOBAL: usize = 0x100;
const SUMMARY: usize = 0x610088;
const EXTRA: usize = 0x6100b8;
const HEADS: [usize; 4] = [0x6100bc, 0x6108bc, 0x6110bc, 0x6118bc];

// _nv035358rm consumes the first sample, _nv035360rm tests bit 26
// of a second sample. The four head bits in the summary must all be set.
// No pending software bits (KDISP +304) are assumed in this calculation.
fn decode(first: u32, second: u32) -> u32 {
    let mut flags = (second >> 26 & 1) << 6;
    for (source, target) in [
        (0, 0),
        (31, 9),
        (30, 13),
        (6, 1),
        (24, 2),
        (25, 3),
        (2, 4),
        (27, 5),
        (29, 10),
    ] {
        flags |= ((first >> source) & 1) << target;
    }
    flags
}

pub fn vectors() {
    println!("IRQ={SUMMARY:06x},{EXTRA:06x} TETES={HEADS:06x?}");
    for (h, reg) in HEADS.into_iter().enumerate() {
        let bits = (0..32).flat_map(|i| [(1 << i, 0), (0, 1 << i)]);
        for (a, b) in bits.chain([(0, 0), (u32::MAX, u32::MAX), (0x12345678, 0x87654321)]) {
            println!("{h} {reg:x} {a:x} {b:x} {:x}", decode(a, b));
        }
    }
}

// _nv037675rm, fixed GP104 table from _nv037646rm. The single GPU
// model has no extra sources. Neither KDISP field is a BAR0 register.
fn selected(pending: u32, software: u32, split: bool) -> bool {
    pending & (1 << 26) != 0 || (software != 0 && !split)
}

pub fn pmc_vectors() {
    println!("PMC={GLOBAL:06x} MOTEUR=2");
    for split in [false, true] {
        for mask in 0..16 {
            for word in [0, u32::MAX, 0xfbffffff, 0x0f100000]
                .into_iter()
                .chain((0..32).map(|i| 1 << i))
            {
                println!(
                    "{} {mask:x} {word:x} {}",
                    u8::from(split),
                    u8::from(selected(word, mask, split))
                );
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Inputs {
    global: Option<[u32; 2]>,
    extra: u32,
    pairs: [u32; 8],
}

fn sample(pmc: bool, mut read: impl FnMut(usize) -> Result<u32>) -> Result<Inputs> {
    let (masks, detail) = repli::sample(&mut read)?;
    ensure(
        masks == [0, 0, 0, 0, 0, 0, 0x80000000, 0] && detail == [0; 6],
        "État de repli modifié",
    )?;
    let before = pmc.then(|| read(GLOBAL)).transpose()?;
    ensure(read(SUMMARY)? == 0x0f100000, "Résumé IRQ hors profil")?;
    let extra = read(EXTRA)?;
    let mut pairs = [0; 8];
    for (pair, reg) in pairs.chunks_exact_mut(2).zip(HEADS) {
        pair[0] = read(reg)?;
        pair[1] = read(reg)?;
    }
    ensure(
        read(EXTRA)? == extra && read(SUMMARY)? == 0x0f100000,
        "Masque complémentaire ou résumé IRQ variable",
    )?;
    let global = match before {
        Some(word) => Some([word, read(GLOBAL)?]),
        None => None,
    };
    ensure(
        read(0x6100ac)? == 0x100
            && read(0x6194e8)? == 0x803
            && read(0x610490)? == 0x48070088
            && read(0x611700)? == 0,
        "État du canal ou de VGA modifié",
    )?;
    Ok(Inputs {
        global,
        extra,
        pairs,
    })
}

pub(super) fn check_pmc(read: impl FnMut(usize) -> Result<u32>) -> Result<()> {
    let data = sample(true, read)?;
    ensure(
        data.global == Some([0; 2])
            && data.extra == 0xb0000307
            && data.pairs == [0x02000001, 0x02000001, 1, 1, 1, 1, 1, 1],
        "Profil PMC ou IRQ différent",
    )
}

impl Inputs {
    fn flags(&self) -> [u32; 4] {
        std::array::from_fn(|h| decode(self.pairs[2 * h], self.pairs[2 * h + 1]))
    }
}

pub fn capture(pmc: bool) -> Result<()> {
    let mode = if pmc { "PMC" } else { "IRQ" };
    let pages = bar::Pages::open_repli()?;
    let pass = |n| {
        bar::check()?;
        println!("PASSE_{mode}={n}");
        io::stdout().flush()?;
        let data = sample(pmc, |reg| pages.read(reg))?;
        bar::check()?;
        if let Some(words) = data.global {
            let bits = words.map(|w| u8::from(selected(w, 0, false)));
            println!("GLOBAL_{n}={words:08x?} DISP_SI_KDISP_NUL_{n}={bits:?}");
        }
        println!("RESUME_{n}=0f100000 MASQUE_B8_{n}={:08x}", data.extra);
        println!("PAIRES_{n}={:08x?}", data.pairs);
        println!("DRAPEAUX_SI_KDISP_NUL_{n}={:08x?}", data.flags());
        io::stdout().flush()?;
        Ok::<_, io::Error>(data)
    };
    let a = pass(1)?;
    std::thread::sleep(std::time::Duration::from_millis(50));
    let b = pass(2)?;
    drop(pages);
    ensure(a.extra == b.extra, "Masque complémentaire instable")?;
    println!("BITS_AJOUTES_SI_OUVERTURE_B8={:08x}", 7 & !a.extra);
    println!(
        "DRAPEAUX_ENTRE_PASSES={}",
        if a.flags() == b.flags() {
            "IDENTIQUES"
        } else {
            "VARIABLES"
        }
    );
    println!(
        "ACQUITTEMENT=NON_TENTE RESTAURATION=NON_TENTEE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn value(r: usize) -> u32 {
        match r {
            0x612488 => 0x732,
            r if super::super::SELECTORS.contains(&r) => 0x800,
            0x61c984 => 0,
            0x6100ac => 0x100,
            0x6194e8 => 0x803,
            0x610490 => 0x48070088,
            0x6100b0 => 0x80000000,
            SUMMARY => 0x0f100000,
            EXTRA => 4,
            _ => super::super::tests::sample(r),
        }
    }
    #[test]
    fn guarded_pairs() {
        let mut regs = Vec::new();
        let data = sample(false, |r| {
            regs.push(r);
            Ok(if HEADS.contains(&r) {
                if regs.len() % 2 == 1 {
                    0x80000001
                } else {
                    1 << 26
                }
            } else {
                value(r)
            })
        })
        .unwrap();
        assert_eq!(data.flags(), [0x241; 4]);
        assert_eq!(data.extra, 4);
        assert_eq!(
            &regs[46..],
            &[
                SUMMARY, EXTRA, HEADS[0], HEADS[0], HEADS[1], HEADS[1], HEADS[2], HEADS[2],
                HEADS[3], HEADS[3], EXTRA, SUMMARY, 0x6100ac, 0x6194e8, 0x610490, 0x611700
            ]
        );
        for bad in [
            0x6100d0, 0x616308, SUMMARY, 0x6100ac, 0x6194e8, 0x610490, 0x611700,
        ] {
            let mut seen = Vec::new();
            assert!(sample(false, |r| {
                seen.push(r);
                Ok(value(r) ^ u32::from(r == bad))
            })
            .is_err());
            assert!(!seen.contains(&HEADS[0]));
        }
        for i in 46..regs.len() {
            let mut n = 0;
            assert!(sample(false, |r| {
                n += 1;
                ensure(n != i + 1, "error")?;
                Ok(value(r))
            })
            .is_err());
            assert_eq!(n, i + 1);
        }
    }
    #[test]
    fn global_brackets_summary_after_guards() {
        let mut regs = Vec::new();
        let data = sample(true, |r| {
            regs.push(r);
            Ok(if r == GLOBAL {
                if regs.len() == 47 {
                    1 << 26
                } else {
                    0
                }
            } else {
                value(r)
            })
        })
        .unwrap();
        assert_eq!(data.global, Some([1 << 26, 0]));
        assert_eq!(&regs[46..48], &[GLOBAL, SUMMARY]);
        assert_eq!(&regs[58..61], &[SUMMARY, GLOBAL, 0x6100ac]);
        assert_eq!(regs.iter().filter(|&&r| r == GLOBAL).count(), 2);
        for stop in [47, 60] {
            let mut n = 0;
            assert!(sample(true, |r| {
                n += 1;
                ensure(n != stop, "interruption")?;
                Ok(value(r))
            })
            .is_err());
            assert_eq!(n, stop);
        }
        assert!(sample(true, |r| {
            assert_ne!(r, GLOBAL);
            Ok(value(r) ^ u32::from(r == 0x6100d0))
        })
        .is_err());
    }
    #[test]
    fn independent_samples() {
        assert_eq!(decode(1 << 26, 1), 0);
        assert_eq!(decode(0, 1 << 26), 0x40);
        assert_eq!(decode(u32::MAX, u32::MAX), 0x267f);
    }
}

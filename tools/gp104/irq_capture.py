"""Fixed GP104 head interrupt samples. No hardware backend."""
import re
from pad_capture import array
from replay_engine_cache import require

HEADS = tuple(0x6100bc+0x800*h for h in range(4))
DENIAL = "ACQUITTEMENT=NON_TENTE RESTAURATION=NON_TENTEE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT"
RECEIPT = ("CONTROLE_EVO_ARCHIVE=36/36 PROFIL_EVO=2/2 LIENS_V2=2/2 LECTEUR_RETOUR=OK "
           "RETOUR=2/2 LECTEUR_REPLI=OK REPLI=2/2 LECTEUR_IRQ=OK")


def flags(first, second):
    bits = (0, 6, 24, 25, 2, 27, None, None, None, 31, 29, None, None, 30)
    return sum(((first >> b) & 1) << i for i, b in enumerate(bits) if b is not None) | (second >> 20 & 64)


def vectors(text):
    lines = text.splitlines()
    require(len(lines) == 269 and lines[0] == "IRQ=610088,6100b8 TETES=[6100bc, 6108bc, 6110bc, 6118bc]",
            "Disposition du lecteur IRQ")
    pairs = [(1 << i, 0) if j == 0 else (0, 1 << i) for i in range(32) for j in range(2)]
    pairs.extend([(0, 0), (0xffffffff, 0xffffffff), (0x12345678, 0x87654321)])
    samples = [(h, r, a, b, flags(a, b)) for h, r in enumerate(HEADS) for a, b in pairs]
    require(lines[1:] == [" ".join(f"{n:x}" for n in sample) for sample in samples], "Décodage des têtes")
    return samples


def parse_irq(text):
    lines = text.splitlines()
    require(len(lines) == 11 and lines[-1] == DENIAL, "Relevé IRQ incomplet")
    result = []
    for n, pos in ((1, 0), (2, 4)):
        match = re.fullmatch("\n".join([f"PASSE_IRQ={n}", f"RESUME_{n}=0f100000 MASQUE_B8_{n}=([0-9a-f]{{8}})",
                                       array(f"PAIRES_{n}", 8), array(f"DRAPEAUX_SI_KDISP_NUL_{n}", 4)]),
                             "\n".join(lines[pos:pos+4]))
        require(match, f"Format IRQ {n}")
        extra, *data = (int(s, 16) for s in match.groups())
        require(all(v != 0xffffffff and v >> 16 != 0xbadf for v in (extra, *data)), "Mot IRQ invalide")
        pairs, masks = data[:8], data[8:]
        require([flags(*pairs[i:i+2]) for i in range(0, 8, 2)] == masks, "Drapeaux IRQ incohérents")
        result.append((extra, pairs, masks))
    require(result[0][0] == result[1][0] and lines[8] == f"BITS_AJOUTES_SI_OUVERTURE_B8={7 & ~extra:08x}",
            "État du masque B8")
    state = "IDENTIQUES" if result[0][2] == result[1][2] else "VARIABLES"
    require(lines[9] == f"DRAPEAUX_ENTRE_PASSES={state}", "Variation des drapeaux")
    return result


def parse_report(text):
    lines = text.splitlines()
    require(len(text) <= 4096 and len(lines) == 16 and lines[0] in
            ("MODE=irq KERNEL=7.3.8-1-MANJARO", "MODE=irq KERNEL=7.3.9-1-MANJARO") and
            lines[1:4] == [RECEIPT,
                           "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
                           "CONFIRMATION_IRQ=ACCEPTEE"] and lines[-1] == "IRQ_EXIT=0", "Reçu IRQ incomplet")
    return parse_irq("\n".join(lines[4:-1]))

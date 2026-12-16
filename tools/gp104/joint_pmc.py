"""Profile admitted by the combined, CPU-only service and Core replay."""
from pmc_capture import parse_report
from replay_engine_cache import require


def joint(text, heads):
    """Only replay this specific frozen profile. Keep parse_report general."""
    samples = parse_report(text)
    require([row for _, row in samples] == heads, "Les têtes ou B8 diffèrent de l'archive IRQ")
    require(all(b8 == 0xb0000307 and pairs == [0x02000001]*2+[1]*6 for b8, pairs, _ in heads),
            "Profil des têtes hors scénario PMC")
    require(all(words == (0, 0) for words, _ in samples),
            "Interruption globale différente, analyser avec emulate_managed_irq.py")
    return [words for words, _ in samples]

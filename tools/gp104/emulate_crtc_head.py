"""Additional CPU-only bindings for the GP104 direct VGA release fixture."""
from replay_vga import require


def bind_head(d, disp, profile=0x30700f0f, *, interrupt_mask=False, native_intr=False):
    """Replace the +e8 recorder with the real 0208 head, output and method HALs."""
    f = d.f

    def slot(obj, offset, suffix):
        require(f.q(obj+offset) == f.by_name["_nv"+suffix+"rm"], f"Liaison EVO {offset:x}")

    for offset, suffix in ((0x640, "023098"), (0x648, "023011"), (0x650, "023356"),
                           (0x9d8, "024408"), (0x9e0, "024405"), (0x1320, "023140"),
                           (0x350, "024653"), (0x310, "024292")):
        slot(disp, offset, suffix)
    kd = f.allocate(0x4000)
    f.call("_nv005910rm", kd, d.owner, f.CHIP)
    f.wq(f.GPU+0x1f58, kd)
    slot(kd, 0x128, "040093")

    # _nv029329rm looks up id 15. Only channel 0 is used in this fixture.
    # _nv025057rm writes both software head arrays at +4424 and +4484.
    entry, ctx, record = f.allocate(0x20), f.allocate(0x4500), f.allocate(0x70)
    f.wd(entry, 15)
    f.wq(entry+8, ctx)
    f.wq(ctx+0x40, record)
    f.wq(disp+0x19d8, entry)
    count = record+0x68

    # _nv022970rm -> _nv006662rm -> _nv021632rm. Synthetic owner links.
    for index in range(4):
        head = f.allocate(0x8c8)
        f.call("_nv005989rm", head, f.CHIP, d.owner)
        f.call("_nv005990rm", head, f.CHIP, d.owner)
        f.wq(disp+0x19e0+8*index, head)
        require(not f.call("_nv021632rm", f.GPU, disp, head, index), "Création tête")
        slot(head, 0xe8, "035174")
        slot(head, 0xf0, "035129")
        slot(head, 0xf8, "035315")
        require(f.d(head+0x3cc) == index and not f.b(head+0x3c6), "Tête synthétique")

    # Same _nv023755rm limits as in the actual replay. No +1a78 object.
    limits = d.output_counts(profile, disp)
    require(limits == (0, 4, 3), "Limites du modèle 0208")
    for offset, limit in zip((0x1a90, 0x1ab8, 0x1b00), limits):
        f.wd(disp+offset, limit)
    # _nv006692rm and _nv006678rm bind the chip first, then the RM.
    # The third family's constructor reads 0x620038 + 0x800*i.
    for index in range(limits[1]):
        output = f.allocate(0x3b8)
        f.wq(output+0x68, output+8)
        f.wq(output+0x70, output)
        for suffix in ("006014", "006015", "005842"):
            f.call("_nv"+suffix+"rm", output, f.CHIP, d.owner)
        f.wq(disp+0x1a98+8*index, output)
        slot(output, 0xc0, "056811")
        require(not f.call("_nv021647rm", f.GPU, disp, output, index), "Création sortie +1a98")
    for index in range(limits[2]):
        output = f.allocate(0xf0)
        f.wq(output+0x68, output+8)
        f.wq(output+0x70, output)
        f.call("_nv006006rm", output, f.CHIP, d.owner)
        f.wq(disp+0x1ae8+8*index, output)
        slot(output, 0xa0, "051386")
        d.io.clear()
        d.reads = [0]
        require(not f.call("_nv021640rm", f.GPU, disp, output, index)
                and d.io == [("r", 0x620038+0x800*index, 0)], "Création sortie +1ae8")

    def platform(gpu, service, *_):
        require(gpu == f.GPU and service == f.q(gpu+0x2120)
                and f.b(disp+0x2b48) == 1, "Contexte de méthode")
        d.io.append(("platform", None, None))
        return 0

    if native_intr:
        require(interrupt_mask, "Contexte d'interruption absent")
        # No replacement of _nv052478rm or its service _nv037739rm.
        return count, ctx
    if interrupt_mask:
        # _nv052478rm builds a 179-bit set, then reaches the interrupt
        # service. Keep that service and its effects external to this test.
        def interrupts(gpu, intr, bits, flag, *_):
            require(gpu == f.GPU and intr == f.q(gpu+0x2110) and flag == 0
                    and [f.q(bits+8*i) for i in range(3)] == [0x4086, 0, 0]
                    and f.b(disp+0x2b48) == 1, "Masque du service d’interruption")
            d.io.append(("platform", None, None))
            return 0
        require(not f.b(kd+0x21d), "Service conditionnel KDISP inattendu")
        d.hook(f.by_name["_nv037739rm"], interrupts)
    else:
        d.hook(f.by_name["_nv052478rm"], platform)
    return count, ctx

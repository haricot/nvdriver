# GP104 Max-Q DMA echo

## Evidence and how to reproduce it

* [D] The GP10x UVM HAL inherits Maxwell's non-pipelined memory copy. Pascal
  overrides the address methods and system barrier. Each 19-word operation
  ends in host WFI and MEMBAR_SYS. The first copies 24 bytes into the reply.
  The second reads the first four bytes **from that reply** into a separate
  completion line. The SET_OBJECT pair selects the owner's CE class.
* [E] Run the pinned x86-64 580.178.04 UVM encoder with Unicorn and
  pyelftools. This uses synthetic non-peer addresses and HAL bindings. It
  reads the ELF as a file and performs no GPU operations.

```sh
mkdir -p target
python3 tools/gp104/pascal_ce_580.py "$UVM_KO" > target/ce.oracle &&
NV_RS_GP104_CE_ORACLE="$PWD/target/ce.oracle" \
    sh tools/test_kernel_unit.sh --include-ignored gp104_ce_ gp104_resident_dma
```

  Ordinary tests always check the ten vectors in
  `src/nvidia/tests/gp104/pascal_ce_580.txt`. Supplying the environment variable
  above additionally checks the freshly generated file byte for byte.
  The oracle covers both Pascal classes, both system operations and three
  transfers involving local video addresses. Only the system pair is built
  by the production echo path. The local-memory vectors test encoding.
* Host fault injection checks the exclusive GR binding before and after each
  exchange. A changed CE class, previous reply, previous signal, damaged
  source or guards, or ambiguous submission blocks the first payload.
  A failed drain keeps the page pinned and blocks release of the registration.
* The offline guest checks in `tools/validate_all.sh --offline` use EDU.
  Its probe alone owns the DMA producer and consumes the completion IRQ for
  each leg. It runs the same page setup, descriptor addresses and lengths,
  release observation, synchronization and full 4096-byte comparison.
  `edu_echo_bytes=48` excludes release words and the separate 64-byte check.
  EDU executes its own transfers and cannot execute NVIDIA methods.

## Physical boundary

A control-only RM transfer keeps PCI bus mastering disabled. Its one 32-bit
preparation context cannot acquire another DMA context while held.
The system echo requires a separately admitted GP104 owner with an active
GR channel, a privileged CE channel and a proven independent drain. No
hardware producer is registered for the control profile. The guest has no
NVIDIA binding. A successful control run, packet match or guest echo gives
no evidence of physical GPU writes, VRAM readback or SM61 execution.

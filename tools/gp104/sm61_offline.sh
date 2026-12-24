#!/bin/sh
# SPDX-License-Identifier: MIT
# Compiler, disassembler and host-only RM tests. No CUDA runtime or device.
set -eu
cd "$(dirname "$0")/../.."
umask 077
dir=$(mktemp -d "${TMPDIR:-/tmp}/gp104-sm61.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
nvcc -arch=sm_61 --cubin tools/gp104/add_sm61.cu -o "$dir/add.cubin"
export NV_RS_GP104_SM61_DUMP="$dir/add.dump"
cuobjdump -elf -sass "$dir/add.cubin" > "$NV_RS_GP104_SM61_DUMP"
sh tools/test_kernel_unit.sh --include-ignored --nocapture gp104_resident > "$dir/results" || {
    cat "$dir/results"
    exit 1
}
cat "$dir/results"
grep -q 'gp104_resident_cubin_sm61 .* ok$' "$dir/results"

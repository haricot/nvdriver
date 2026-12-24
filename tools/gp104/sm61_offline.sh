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
# Opt in to the independent vectors with the pinned ELF and the directory
# containing clc1c0.h, clc1c0qmd.h and clc06f.h (see pascal_oracle.py).
unset NV_RS_GP104_SM61_ORACLE
if [ -n "${NV_RS_LIBCUDA:-}${NV_RS_PASCAL_HEADERS:-}" ]; then
    export NV_RS_GP104_SM61_ORACLE="$dir/add.oracle"
    "${REA_PYTHON:-python3}" -IB tools/gp104/pascal_oracle.py \
        "${NV_RS_LIBCUDA:?missing libcuda 580.178.04}" \
        "${NV_RS_PASCAL_HEADERS:?missing Pascal headers}" "$NV_RS_GP104_SM61_ORACLE"
else
    echo "SKIP independent Pascal vectors (set NV_RS_LIBCUDA and NV_RS_PASCAL_HEADERS)"
fi
sh tools/test_kernel_unit.sh --include-ignored --nocapture gp104_resident > "$dir/results" || {
    cat "$dir/results"
    exit 1
}
cat "$dir/results"
grep -q 'gp104_resident_cubin_sm61 .* ok$' "$dir/results"
grep -q 'gp104_resident_transfer_cubin_sm61 .* ok$' "$dir/results"

// SPDX-License-Identifier: MIT
// One block. The test owns one non-overlapping u32 per thread in each array.
extern "C" __global__ void add_sm61(unsigned *output, const unsigned *input, unsigned delta)
{
    const unsigned i = threadIdx.x;
    output[i] = input[i] + delta;
}

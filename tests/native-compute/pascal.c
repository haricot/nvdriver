/* SPDX-License-Identifier: MIT
 * Offline comparison against NVIDIA open-gpu-doc 9fdf5c4062007929d9f4e6cbad9c9771fe61b880.
 * The caller supplies the five validated GPU addresses, block width and payload.
 * The cache, barrier and release fields match the observed 580 fixture.
 */
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include "clc06f.h"
#include "clc1c0.h"
#include "clc1c0qmd.h"

/* The Volta oracle's put() only accepts uint32_t. Reject wide inputs before
 * narrowing here so a lost address bit cannot produce a false match. */
#define MW(x) x
#define LO(x) (0 ? x)
#define HI(x) (1 ? x)
#define FIELD(x, value) packed_field(LO(x), HI(x), (value))
#define QMD(x, value) qmd[LO(NVC1C0_QMDV02_01_##x) / 32] |= FIELD(NVC1C0_QMDV02_01_##x, value)

static uint32_t packed_field(unsigned lo, unsigned hi, uint64_t value)
{
    if (hi < lo || lo / 32 != hi / 32 || (value >> (hi - lo + 1)) != 0)
        exit(EXIT_FAILURE);
    return (uint32_t)value << (lo % 32);
}

static uint64_t parse_unsigned(const char *text)
{
    char *end;
    if (*text < '0' || *text > '9')
        exit(EXIT_FAILURE);
    errno = 0;
    uintmax_t value = strtoumax(text, &end, 0);
    if (errno || *end || value > UINT64_MAX)
        exit(EXIT_FAILURE);
    return value;
}

static uint32_t method_header(uint32_t method)
{
    return FIELD(NVC06F_DMA_INCR_OPCODE, NVC06F_DMA_INCR_OPCODE_VALUE) |
           FIELD(NVC06F_DMA_INCR_COUNT, 1) |
           FIELD(NVC06F_DMA_INCR_SUBCHANNEL, 1) |
           FIELD(NVC06F_DMA_INCR_ADDRESS, method >> 2);
}

static void emit_words(const uint32_t *words, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        for (unsigned shift = 0; shift < 32; shift += 8)
            if (putchar((words[i] >> shift) & 0xff) == EOF)
                exit(EXIT_FAILURE);
}

int main(int argc, char **argv)
{
    if (argc != 8)
        return EXIT_FAILURE;
    const uint64_t program = parse_unsigned(argv[1]);
    const uint64_t cb0 = parse_unsigned(argv[2]);
    const uint64_t descriptor = parse_unsigned(argv[3]);
    const uint64_t completion = parse_unsigned(argv[4]);
    const uint64_t push = parse_unsigned(argv[5]);
    const uint64_t threads = parse_unsigned(argv[6]);
    const uint64_t payload = parse_unsigned(argv[7]);
    if (!program || !cb0 || !descriptor || !completion || !push ||
        (descriptor & 255) || ((push | completion) & 3) || !threads || threads > 1024)
        return EXIT_FAILURE;

    uint32_t qmd[64] = {0};
    QMD(QMD_MAJOR_VERSION, 2);
    QMD(QMD_VERSION, 1);
    QMD(INVALIDATE_TEXTURE_HEADER_CACHE, 1);
    QMD(INVALIDATE_TEXTURE_SAMPLER_CACHE, 1);
    QMD(INVALIDATE_TEXTURE_DATA_CACHE, 1);
    QMD(INVALIDATE_SHADER_DATA_CACHE, 1);
    QMD(RELEASE_MEMBAR_TYPE, NVC1C0_QMDV02_01_RELEASE_MEMBAR_TYPE_FE_NONE);
    QMD(CWD_MEMBAR_TYPE, NVC1C0_QMDV02_01_CWD_MEMBAR_TYPE_L1_SYSMEMBAR);
    QMD(API_VISIBLE_CALL_LIMIT, NVC1C0_QMDV02_01_API_VISIBLE_CALL_LIMIT_NO_CHECK);
    QMD(PROGRAM_OFFSET, (uint32_t)program);
    QMD(CTA_RASTER_WIDTH, 1);
    QMD(CTA_RASTER_HEIGHT, 1);
    QMD(CTA_RASTER_DEPTH, 1);
    QMD(CTA_THREAD_DIMENSION0, threads);
    QMD(CTA_THREAD_DIMENSION1, 1);
    QMD(CTA_THREAD_DIMENSION2, 1);
    QMD(BARRIER_COUNT, 1);
    QMD(REGISTER_COUNT, 7);
    QMD(SASS_VERSION, 0x57); /* raw GP104 ISA, distinct from SM 6.1 */
    QMD(CONSTANT_BUFFER_VALID(0), 1);
    QMD(CONSTANT_BUFFER_ADDR_LOWER(0), (uint32_t)cb0);
    QMD(CONSTANT_BUFFER_ADDR_UPPER(0), cb0 >> 32);
    QMD(CONSTANT_BUFFER_INVALIDATE(0), 1);
    QMD(CONSTANT_BUFFER_SIZE_SHIFTED4(0), 0x200 >> 4);
    QMD(SEMAPHORE_RELEASE_ENABLE0, 1);
    QMD(RELEASE0_ADDRESS_LOWER, (uint32_t)completion);
    QMD(RELEASE0_ADDRESS_UPPER, completion >> 32);
    QMD(RELEASE0_STRUCTURE_SIZE, NVC1C0_QMDV02_01_RELEASE0_STRUCTURE_SIZE_ONE_WORD);
    QMD(RELEASE0_PAYLOAD, payload);

    const uint32_t methods[] = {
        method_header(NVC1C0_SET_OBJECT),
        FIELD(NVC1C0_SET_OBJECT_CLASS_ID, PASCAL_COMPUTE_B),
        method_header(NVC1C0_SET_PROGRAM_REGION_A),
        FIELD(NVC1C0_SET_PROGRAM_REGION_A_ADDRESS_UPPER, program >> 32),
        method_header(NVC1C0_SET_PROGRAM_REGION_B),
        FIELD(NVC1C0_SET_PROGRAM_REGION_B_ADDRESS_LOWER, 0),
        method_header(NVC1C0_SEND_PCAS_A),
        FIELD(NVC1C0_SEND_PCAS_A_QMD_ADDRESS_SHIFTED8, descriptor >> 8),
        method_header(NVC1C0_SEND_SIGNALING_PCAS_B),
        FIELD(NVC1C0_SEND_SIGNALING_PCAS_B_INVALIDATE, NVC1C0_SEND_SIGNALING_PCAS_B_INVALIDATE_TRUE) |
        FIELD(NVC1C0_SEND_SIGNALING_PCAS_B_SCHEDULE, NVC1C0_SEND_SIGNALING_PCAS_B_SCHEDULE_TRUE),
    };
    const size_t count = sizeof(methods) / sizeof(methods[0]);
    const uint32_t entry[] = {
        FIELD(NVC06F_GP_ENTRY0_GET, (uint32_t)push >> 2),
        FIELD(NVC06F_GP_ENTRY1_GET_HI, push >> 32) |
        FIELD(NVC06F_GP_ENTRY1_LENGTH, count) |
        FIELD(NVC06F_GP_ENTRY1_PRIV, NVC06F_GP_ENTRY1_PRIV_USER) |
        FIELD(NVC06F_GP_ENTRY1_LEVEL, NVC06F_GP_ENTRY1_LEVEL_SUBROUTINE) |
        FIELD(NVC06F_GP_ENTRY1_SYNC, NVC06F_GP_ENTRY1_SYNC_PROCEED),
    };
    emit_words(qmd, sizeof(qmd) / sizeof(qmd[0]));
    emit_words(methods, count);
    emit_words(entry, sizeof(entry) / sizeof(entry[0]));
    return fflush(stdout) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

#ifndef COMPILER_COMPAT_H
#define COMPILER_COMPAT_H

#include <stdint.h>

/* ARM Compiler 5 source compatibility used by the recovered firmware. */
#ifndef __align
#define __align(n) __attribute__((aligned(n)))
#endif

#ifndef ARMCC_DSB_ISB
#define ARMCC_DSB_ISB() do {             \
    __asm__ volatile ("dsb sy" ::: "memory"); \
    __asm__ volatile ("isb sy" ::: "memory"); \
} while (0)
#endif

#ifndef __clz
#define __clz(v) __builtin_clz(v)
#endif

#ifndef BITS_PER_BYTE
#define BITS_PER_BYTE 8u
#endif

#define ARRAY_LENGTH(a) (sizeof(a) / sizeof((a)[0]))
#define IS_ALIGNED_TO_16_BYTES(v)  ((((uintptr_t)(v)) & 15u) == 0)
#define IS_ALIGNED_TO_64_BYTES(v)  ((((uintptr_t)(v)) & 63u) == 0)
#define IS_ALIGNED_TO_128_BYTES(v) ((((uintptr_t)(v)) & 127u) == 0)
#define ALIGN_TO_16_BYTES(v)       ((((uintptr_t)(v)) + 15u) & ~(uintptr_t)15u)
#define ALIGN_TO_32_BYTES(v)       ((((uintptr_t)(v)) + 31u) & ~(uintptr_t)31u)
#define IS_ALIGNED_TO_32_BYTES(v)  ((((uintptr_t)(v)) & 31u) == 0)
#define IS_ALIGNED_BYTES(v, n)     ((((uintptr_t)(v)) & ((n) - 1u)) == 0)
#define IS_ALIGNED_TO_4KB(v)       IS_ALIGNED_BYTES((v), 4u * 1024u)
#define IS_ALIGNED_TO_8KB(v)       IS_ALIGNED_BYTES((v), 8u * 1024u)
#define IS_ALIGNED_TO_1MB(v)       IS_ALIGNED_BYTES((v), 1024u * 1024u)
#define IS_ALIGNED_TO_2MB(v)       IS_ALIGNED_BYTES((v), 2u * 1024u * 1024u)
#define GET_LOWER_32(v) ((uint32_t)((uint64_t)(v)))
#define GET_UPPER_32(v) ((uint32_t)((uint64_t)(v) >> 32))
#define GET_MASK64(lo, hi) (((uint64_t)(hi) << 32) | (uint64_t)(lo))
#define DF_SMN_ADDR(function, offset) ((uint32_t)(offset) | ((uint32_t)(function) << 10))
#define UMCCH_SMN_ADDR(base, umc) ((uint32_t)(base) + ((uint32_t)(umc) * 0x100000u))
uint32_t ReadReg32(uint32_t address);
void WriteReg32(uint32_t address, uint32_t value);
#ifndef mmUMCCH_BaseAddrCS0
#define mmUMCCH_BaseAddrCS0 0x00050000u
#endif
#ifndef ASEG_BASE_ADDR
#define ASEG_BASE_ADDR UINT64_C(0xA0000)
#define ASEG_LIMIT_ADDR UINT64_C(0xBFFFF)
#endif

#endif

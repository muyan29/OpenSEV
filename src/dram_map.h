#ifndef DRAM_MAP_H
#define DRAM_MAP_H

#include <stdint.h>
#include <stddef.h>

#define MAX_MEM_DESC 33
#define DRAM_SEV_RESERVED_MEMORY_SIZE (2u * 1024u * 1024u)
#define PSP_SECURE_DRAM_TOTAL_SIZE_BYTES (8u * 1024u * 1024u)
#define PSP_SECURE_DRAM_USABLE_SIZE_BYTES (6u * 1024u * 1024u)
#define PSP_SEV_RESERVED_DRAM_OFFSET UINT32_C(0x3D000)
#define SIZE_4GB UINT64_C(0x100000000)

typedef enum mem_desc_type {
    MEM_DESC_TYPE_DRAM = 0,
    MEM_DESC_TYPE_MMIO = 1,
    MEM_DESC_TYPE_MMIO_HOLE = 2,
    MEM_DESC_TYPE_MERGED = 3
} MEM_DESC_TYPE;

typedef struct mem_desc {
    uint64_t Base;
    uint64_t Limit;
    uint32_t Type;
    uint32_t Reserved;
} MEM_DESC;

typedef struct sys_mem_map {
    uint64_t Tom;
    uint64_t Tom2;
    uint64_t Reserved0;
    uint32_t DescNum;
    uint32_t Reserved;
    MEM_DESC MemRegion[MAX_MEM_DESC];
} SYS_MEM_MAP;

_Static_assert(sizeof(MEM_DESC) == 0x18, "MEM_DESC boot-loader ABI");
_Static_assert(offsetof(SYS_MEM_MAP, DescNum) == 0x18, "SYS_MEM_MAP DescNum offset");
_Static_assert(offsetof(SYS_MEM_MAP, MemRegion) == 0x20, "SYS_MEM_MAP region offset");
_Static_assert(sizeof(SYS_MEM_MAP) == 0x338, "SYS_MEM_MAP boot-loader ABI");

typedef struct PSP_DRAM_DATA_SPX {
    uint8_t Prefix[PSP_SEV_RESERVED_DRAM_OFFSET];
    uint8_t SevReservedMemory[DRAM_SEV_RESERVED_MEMORY_SIZE];
} PSP_DRAM_DATA_SPX;

_Static_assert(offsetof(PSP_DRAM_DATA_SPX, SevReservedMemory) == 0x3D000,
               "Milan SEV reserved DRAM offset");
#endif

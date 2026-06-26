#include <stdint.h>
#include "psp_key_image.h"

bl_boot_rom_table_t g_bl_boot_rom_table;

uint32_t ReadReg32(uint32_t address)
{
    return *(volatile uint32_t *)(uintptr_t)address;
}

void WriteReg32(uint32_t address, uint32_t value)
{
    *(volatile uint32_t *)(uintptr_t)address = value;
}

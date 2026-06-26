#ifndef PSP_KEY_IMAGE_H
#define PSP_KEY_IMAGE_H
#include <stddef.h>
#include <stdint.h>
#define PSP_HASHSTICK_LENGTH 48
#define PSP_SKIP_RSMU_COUNT 190
typedef struct HASH_STICK { uint8_t HashStick[PSP_HASHSTICK_LENGTH]; } HASH_STICK;
typedef struct bl_boot_rom_config { uint8_t SkipRSMU[PSP_SKIP_RSMU_COUNT]; } bl_boot_rom_config_t;
typedef struct bl_boot_rom_table {
    HASH_STICK HashSticks[8];
    bl_boot_rom_config_t Config;
} bl_boot_rom_table_t;
_Static_assert(sizeof(HASH_STICK) == 0x30, "Boot-ROM hash-stick ABI");
_Static_assert(offsetof(bl_boot_rom_table_t, Config) == 0x180, "Boot-ROM config offset");
_Static_assert(sizeof(bl_boot_rom_config_t) == 0xbe, "Boot-ROM SkipRSMU ABI");
_Static_assert(sizeof(bl_boot_rom_table_t) == 0x23e, "Boot-ROM table ABI");
extern bl_boot_rom_table_t g_bl_boot_rom_table;
#define BL_BOOT_ROM_TABLE_PTR (&g_bl_boot_rom_table)
#endif

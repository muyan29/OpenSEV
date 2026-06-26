#ifndef BOOTROM_MAILBOX_H
#define BOOTROM_MAILBOX_H

#include <stdint.h>
#include "dram_map.h"
#include "psp_key_image.h"

#define MAX_SOCKET_NUM 2
#define MCM_MAX_SOCKET_NUM 2
#define MCM_MAX_NUM_CCDS 16
#define MCM_MAX_CORE_NUM 16
#define RSMU_PRESENT_COUNT 190
#define UMCCH_TOTAL_NUM 8

typedef enum SOC_VER_E {
    INVAL_SOC_VER_VAL = 0,
    RS_A0_SOC_VER_VAL = 1,
    RS_B0_SOC_VER_VAL = 2,
    MILAN_A0_SOC_VER_VAL = 3,
    MILAN_B0_SOC_VER_VAL = 4,
    MILAN_B1_SOC_VER_VAL = 5,
    RSDN_A0_SOC_VER_VAL = 0x0a00,
    SOC_VER_FORCE_32BIT = 0x7fffffff
} SOC_VER_E;
_Static_assert(sizeof(SOC_VER_E) == 4, "SOC version property is a 32-bit ABI value");

typedef struct sev_initpkg_core_regs { uint32_t initpkg0; uint32_t initpkg7; } sev_initpkg_core_regs_t;
typedef struct sev_initpkg_ccd_regs { sev_initpkg_core_regs_t ccd_info[MCM_MAX_CORE_NUM]; } sev_initpkg_ccd_regs_t;
typedef struct sev_initpkg_socket_regs { sev_initpkg_ccd_regs_t socket_info[MCM_MAX_NUM_CCDS]; } sev_initpkg_socket_regs_t;
typedef struct sev_scfctp_init_pkg_regs { sev_initpkg_socket_regs_t init_regs[MCM_MAX_SOCKET_NUM]; } sev_scfctp_init_pkg_regs_t;

#define MILAN_INITPKG_DIE_STRIDE           (0x200u)
#define MILAN_INITPKG_CCD_STRIDE           (0x40u)
#define MILAN_INITPKG_CORE_STRIDE          (0x8u)

// not reliable...
static inline sev_initpkg_core_regs_t *milan_initpkg_core_regs(sev_scfctp_init_pkg_regs_t *initpkg,
                                                               uint32_t die,
                                                               uint32_t ccd,
                                                               uint32_t core)
{
    return (sev_initpkg_core_regs_t *)((uint8_t *)initpkg +
                                       (die * MILAN_INITPKG_DIE_STRIDE) +
                                       (ccd * MILAN_INITPKG_CCD_STRIDE) +
                                       (core * MILAN_INITPKG_CORE_STRIDE));
}
// not reliable...
typedef struct MCM_INFO {
    uint8_t reserved_000[0x0c];
    uint32_t ccd_present_bit_mask;
    uint8_t core_present_in_ccd_bit_mask[8];
    uint8_t reserved_018[0x0c];
    uint32_t umc_present_bit_mask;
} MCM_INFO;
_Static_assert(sizeof(MCM_INFO) == 0x28, "Milan MCM_INFO boot-loader ABI");

enum sev_uapp_state {
    SEV_UAPP_STATE_FIRST_RUN = 0,
    SEV_UAPP_STATE_RUNNING = 1,
    SEV_UAPP_STATE_RELOADED = 2,
    SEV_UAPP_STATE_NEW_FW = 3
};

typedef struct SEV_MBOX {
    volatile uint32_t MboxCmdSts;
    volatile uint32_t CmdRsp_Lo;
    volatile uint32_t CmdRsp_Hi;
    volatile uint32_t Flags;
} SEV_MBOX;

#define UPDATE_MAILBOX 0
#define CONTINUE 8
#define SEV_MBOX_FLAG_CONTINUE_TRUE 1u
#define SEV_MBOX_FLAG_GET(flags, bit) (((flags) >> (bit)) & 1u)
#define SEV_MBOX_FLAG_SET(flags, bit) \
    ((flags) = ((bit) == UPDATE_MAILBOX) ? (((flags) & ~0xffu) | 1u) : ((flags) | (1u << (bit))))
#define SEV_MBOX_FLAG_CLEAR(flags, bit) \
    ((flags) = ((bit) == UPDATE_MAILBOX) ? ((flags) & ~0xffu) : ((flags) & ~(1u << (bit))))
#endif

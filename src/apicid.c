// Copyright(C) 2018-2020 Advanced Micro Devices, Inc. All rights reserved.

#include <stdint.h>
#include <string.h>
#include <limits.h>

#include "apicid.h"
#include "sev_globals.h"
#include "sev_hal.h"
#include "sev_scmd.h"
#include "bl_syscall.h"
#include "core.h"
#include "sev_hal_interface.h"

/**
 * SMT enabled:
 *  APICID format from PPR:
 *  | Socket ID | LogicalDieID[3:0] | LogicalCoreId[2:0] | ThreadId |
 *
 * SMT disabled:
 *  | 1'b0 | Socket ID | LogicalDieId[3:0] | LogicalCoreId[2:0] |
 */

/* SMT Enabled */
#define APIC_ID_SMT_THREAD_ID_SHIFT       (0)
#define APIC_ID_SMT_LOGICAL_CORE_SHIFT    (1)
#define APIC_ID_SMT_LOGICAL_DIE_SHIFT     (4)
#define APIC_ID_SMT_LOGICAL_SOCKET_SHIFT  (8)

/* SMT Disabled */
#define APIC_ID_LOGICAL_CORE_SHIFT     (APIC_ID_SMT_LOGICAL_CORE_SHIFT - 1)

/* INITPKG0 Register Defines. PPR L3::SCFCTP::PMREG_INITPKG0 */
#define INITPKG0_SOCKET_ID(x)          (((x) & 0x00003000) >> 12)
#define INITPKG0_LOGICAL_DIE_ID(x)     (((x) & 0x00780000) >> 19)
#define INITPKG0_LOGICAL_CCX_ID(x)     (((x) & 0x00040000) >> 18)
#define INITPKG0_LOGICAL_CORE_ID(x)    (((x) & 0x0003C000) >> 14)
#define INITPKG0_SMT_EN(x)             ((x) & 1)

/* INITPKG7 Register Defines. PPR L3::SCFCTP::PMREG_INITPKG7 */
#define INITPKG7_NUM_LOGICAL_DIES(x)   (((x) >> 21) & 0xf)
#define INITPKG7_NUM_LOGICAL_CCXS(x)   (((x) >> 20) & 0x1)
#define INITPKG7_NUM_LOGICAL_CORES(x)  (((x) >> 16) & 0xf)
#define INITPKG7_NUM_SOCKETS(x)        (((x) >> 25) & 0x3)
#define INITPKG7_APIC_16T_MODE(x)      (((x) >> 11) & 0x1)

#define INITPKG_ZERO_PADDING_BIT_POS   4

/* APIC ID Table Entry */
#define APIC_ID_ENTRY_VALID         (0x80)
#define APIC_ID_ENTRY_SOCKET_SHIFT  (3)     /* 3 bits of CCDs to address Milan's 8 CCDs */
#define APIC_ID_ENTRY_CCD_SHIFT     (0)

#define APIC_ID_ZERO_PAD_SHIFT      (3)

uint32_t get_field_width(uint32_t num_instances)
{
    return (32ul - __clz(num_instances));
}

/*
 * Helper function to read INITPKG0.
 * The value changes per core.
 */
static sev_status_t read_initpkg0(uint32_t socketid, uint32_t ccx_ccd, uint32_t core, uint32_t *value)
{
    sev_scfctp_init_pkg_regs_t *initpkg = gPersistent.initpkg_addr;

    /*
     * Validate input against initpkg structure's limits
     * so that we don't have illegal accesses
     */
    if ((initpkg == NULL) ||
        (socketid >= MCM_MAX_SOCKET_NUM) ||
        (ccx_ccd >= MCM_MAX_NUM_CCDS) ||
        (core >= MCM_MAX_CORE_NUM))
        return ERR_INVALID_PARAMS;

    *value = milan_initpkg_core_regs(initpkg, socketid, ccx_ccd, core)->initpkg0;
    return SEV_STATUS_SUCCESS;
}

/* Helper function to return the maximum physical cores per ccd */
static uint32_t get_max_physical_cores_per_ccd(void)
{
    if (gPersistent.soc_version >= RSDN_A0_SOC_VER_VAL)
         return MAX_NUM_CORES_PER_CCD_RSDN;
     else
         return MAX_NUM_CORES_PER_CCD;
}

sev_status_t get_apic_id_format(apicid_fmt_specifier_t *afs)
{
    memset(afs, 0, sizeof(*afs));

    afs->thread_bit_shift = APIC_ID_SMT_THREAD_ID_SHIFT;
    afs->core_bit_shift = gPersistent.smt_enabled ? APIC_ID_SMT_LOGICAL_CORE_SHIFT
                                                  : APIC_ID_LOGICAL_CORE_SHIFT;
    afs->ccd_bit_shift = gPersistent.smt_enabled ? APIC_ID_SMT_LOGICAL_DIE_SHIFT
                                                 : APIC_ID_SMT_LOGICAL_DIE_SHIFT - 1;
    afs->sock_bit_shift = APIC_ID_SMT_LOGICAL_SOCKET_SHIFT;

    return SEV_STATUS_SUCCESS;
}

/**
 * Helper functions to parse INITPKG7
 * Contains Max complex/socket/ccd id
 * See http://twiki.amd.com/twiki/bin/view/CBArch/CBApicID
 *
 */
uint32_t get_num_cores_per_complex(void)
{
    return MAX_NUM_CORES_PER_CCD;
}

uint32_t get_ccds_per_socket(void)
{
    return MILAN_PERSISTENT_CCDS;
}

uint32_t get_ccxs_per_ccd(void)
{
    return CCXS_PER_CCD_RS;
}

uint32_t get_max_ccds(void)
{
    return MILAN_PERSISTENT_CCDS;
}

uint32_t get_physical_ccxs_per_ccd(void)
{
    return CCXS_PER_CCD_RS;
}

/**
 * Master and Slave - using PSP Secure Dram
 */
sev_status_t create_apicid_table(sev_t *sev)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t ccd = 0, core = 0;
    uint8_t *apicid_table = NULL;
    sev_scfctp_init_pkg_regs_t *initpkg = gPersistent.initpkg_addr;

    uint32_t initpkg0 = 0, initpkg7 = 0;
    uint32_t logical_core_id = 0, logical_die_id = 0;
    uint32_t core_width = 0, die_width = 0;
    uint32_t socket_id = 0;
    uint8_t apicid_lookup = 0;

    if (!sev || !initpkg)
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    /* Enable ACTIVATE EX unless APIC table has a conflict */
    sev->activate_ex_enable = true;
    apicid_table = sev->apic_ids;

    memset(apicid_table, 0, sizeof(sev->apic_ids));

    for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
    {
        for (core = 0; core < MAX_NUM_CORES_PER_CCD; core++)
        {
            uint32_t apicid = 0;

            /* Skip if core is not enabled */
            if (is_core_enabled(gCurrentDieID, ccd, 0, core) == false)
                continue;

            sev_initpkg_core_regs_t *core_regs =
                milan_initpkg_core_regs(initpkg, gCurrentDieID, ccd, core);

            initpkg0 = core_regs->initpkg0;
            initpkg7 = core_regs->initpkg7;

            logical_core_id = INITPKG0_LOGICAL_CORE_ID(initpkg0);
            logical_die_id = INITPKG0_LOGICAL_DIE_ID(initpkg0);
            core_width = get_field_width(INITPKG7_NUM_LOGICAL_CORES(initpkg7));
            die_width = get_field_width(INITPKG7_NUM_LOGICAL_DIES(initpkg7));

            if ((logical_core_id > INITPKG7_NUM_LOGICAL_CORES(initpkg7)) ||
                (logical_die_id > INITPKG7_NUM_LOGICAL_DIES(initpkg7)))
            {
                /* This should never happen */
                status = SEV_STATUS_HARDWARE_PLATFORM;
                goto end;
            }

            socket_id = INITPKG0_SOCKET_ID(initpkg0);
            apicid_lookup = (ccd << APIC_ID_ENTRY_CCD_SHIFT) |
                            (socket_id << APIC_ID_ENTRY_SOCKET_SHIFT);

            if (INITPKG0_SMT_EN(initpkg0))
            {
                uint32_t apicid_1 = 0;

                core_width++;
                apicid = (logical_die_id << core_width) |
                         (logical_core_id << 1) |
                         (socket_id << (core_width + die_width));
                apicid_1 = apicid | 1;

                if ((apicid >= MAX_APIC_IDS) || (apicid_1 >= MAX_APIC_IDS) ||
                    (apicid_table[apicid] != 0) ||
                    (apicid_table[apicid_1] != 0))
                {
                    /* Conflict detected. Disable ACTIVATE EX and exit table creation */
                    sev->activate_ex_enable = false;
                    status = SEV_STATUS_SUCCESS;  /* Yes, return Success. */
                    goto end;
                }

                apicid_table[apicid] = apicid_lookup | APIC_ID_ENTRY_VALID;
                apicid_table[apicid_1] = apicid_lookup | APIC_ID_ENTRY_VALID;
            }
            else
            {
                apicid = (logical_die_id << core_width) |
                         logical_core_id |
                         (socket_id << (core_width + die_width));

                if ((apicid >= MAX_APIC_IDS) || (apicid_table[apicid] != 0))
                {
                    /* Conflict detected. Disable ACTIVATE EX and exit table creation */
                    sev->activate_ex_enable = false;
                    status = SEV_STATUS_SUCCESS;  /* Yes, return Success. */
                    goto end;
                }

                apicid_table[apicid] = apicid_lookup | APIC_ID_ENTRY_VALID;
            }
        }
    }

end:
    return status;
}

/**
 * Master only
 */
sev_status_t sync_apicid_tables(sev_t *sev)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    sev_scmd_t cmd;
    uint8_t *m_apic_table = NULL;
    uint8_t *s_apic_table = NULL;
    uint32_t i;

    /* Return if it's just one socket */
    if (gTotalDieNum == 1)
        goto end;

    if (!sev)
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    memset(&cmd, 0, sizeof(cmd));
    cmd.id = SEV_SCMD_ID_GET_APICID;
    status = sev_hal_master_to_slave(1, &cmd, sizeof(cmd));
    if (status != SEV_STATUS_SUCCESS)
        goto end;

    sev_hal_invalidate_dcache((uint32_t)&gpDram->p1_info, sizeof(gpDram->p1_info));

    /*
     * If slave has issue with activate_ex_enable, then master also needs
     * to be updated
     */
    if (gpDram->p1_info.activate_ex_enable == false)
    {
        sev->activate_ex_enable = false;
        status = SEV_STATUS_SUCCESS;    /* Yes, return Success. */
        goto end;
    }

    m_apic_table = sev->apic_ids;
    s_apic_table = gpDram->p1_info.apic_ids;

    for (i = 0; i < MAX_APIC_IDS; i++)
    {
        if (s_apic_table[i] != 0)
        {
            if (m_apic_table[i] == 0)
                m_apic_table[i] = s_apic_table[i];
            else
            {
                /*
                 * If master die already has entry, this is an error for the
                 * APICID. Disable the activate ex
                 */
                sev->activate_ex_enable = false;
                status = SEV_STATUS_SUCCESS;    /* Yes, return Success */
                goto end;
            }
        }
    }

end:
    return status;
}

/**
 * Utility intended for Master.
 */
sev_status_t apicid_to_ccx_bitmask(sev_t *sev, uint32_t *apicid_list,
                                   size_t listcnt, uint32_t *ccx_bitmask)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint8_t *apic_lookup = NULL;
    uint32_t bitmask = 0;
    size_t i = 0;
    uint32_t phy_ccx_val = 0, apicid = 0;

    if (!sev || !apicid_list || !ccx_bitmask || (listcnt > APIC_ID_LIST_MAX_CNT))
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    apic_lookup = sev->apic_ids;
    for (i = 0; i < listcnt; i++)
    {
        apicid = apicid_list[i];
        if (apicid >= MAX_APIC_IDS)
        {
            status = ERR_INVALID_PARAMS;
            goto end;
        }

        /*
         * Get the physical ccx value:
         * | 1 bit socket id | 4 bits ccd |, plus a valid bit (0x80)
         * 0x80 = socket 0, CCD 0, CCX0
         * 0x81 = socket 0, CCD 0, CCX1
         * ...
         * 0x8F = socket 0, CCD 7, CCX1
         * 0x90 = socket 1, CCD 0, CCX0
         * 0x91 = socket 1, CCD 1, CCX1
         * etc.
         */

        phy_ccx_val = (uint32_t)apic_lookup[apicid];
        if (phy_ccx_val & APIC_ID_ENTRY_VALID)
        {
            /* Valid entry, build bitmask */
            phy_ccx_val &= ~APIC_ID_ENTRY_VALID;
            bitmask |= (1 << phy_ccx_val);
        }
        else
        {
            /* Invalid entry */
            status = SEV_STATUS_INVALID_CONFIG;
            goto end;
        }
    }

    *ccx_bitmask = bitmask;

end:
    return status;
}

/**
 * Given the Socket ID and CCD ID, return the first APIC ID for the CCD
 *   - Note: the parameters are LOGICAL IDs
 *
 * Examples: Note that Socket and Die do not move based on padding, only cores do.
 * SDDDDCCCT (no down-core/SMT enabled)
 * SDDDD0CCT (4 cores, SMT enabled)
 * SDDDD0CCC (8 cores, SMT disabled)
 *  SDDDCCCT (8 cores, SMT enabled, 8 CCDs)
 *
 * Note: The APIC IDs for the threads in the 2nd socket start at 0x100 (256).
 *       There's a hole in the allocation of APIC IDs since the number of CCDs is not a power of 2.
 *       Ex: 2P, 12 CCD, 8 core system, SMT enabled: 384 total threads (2*12*8*2)
 *           So APIC IDs on P0 are 0->191 and on P1 are 256->447
 *
 * Apic ID format Specifier (AFS) is already checked for errors and hence suppressing
 * Coverity errors.
*/

uint32_t get_apic_id_logical(uint32_t socket_id, uint32_t ccd, uint32_t ccx, uint32_t core, uint32_t thread_id)
{
    uint32_t apicid = 0;
    apicid_fmt_specifier_t afs;

    if (get_apic_id_format(&afs) != SEV_STATUS_SUCCESS)
        return 0;

    if (gPersistent.smt_enabled)
        /* coverity[cert_int34_c_violation] Suppress intentional CERT C error on next line */
        apicid = (thread_id << afs.thread_bit_shift);

    /* coverity[cert_int34_c_violation] Suppress intentional CERT C error on next line */
    apicid |= ((core << afs.core_bit_shift) |
              (ccd << afs.ccd_bit_shift));

    if (get_ccxs_per_ccd() > 1)
        /* coverity[cert_int34_c_violation] Suppress intentional CERT C error on next line */
        apicid |= (ccx << afs.ccx_bit_shift);

    /* coverity[cert_int34_c_violation] Suppress intentional CERT C error on next line */
    return (apicid | (socket_id << afs.sock_bit_shift));
}


/**
 * Given the Socket ID and CCD ID, return the first APIC ID for the CCD
 *   - Note: the parameters are physical ids
 *
 */
sev_status_t get_apic_id(uint32_t socket_id, uint32_t ccd, uint32_t ccx, uint32_t core, uint32_t thread_id, uint32_t *apicid)
{
    uint32_t value = 0;
    uint32_t logical_core_id = 0, logical_die_id = 0, logical_ccx_id = 0;
    uint32_t physical_ccx = 0;
    sev_status_t status = SEV_STATUS_SUCCESS;

    if (apicid == NULL) {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    if (get_physical_ccxs_per_ccd() == 2)
    {
        physical_ccx = ((ccd * get_physical_ccxs_per_ccd()) + ccx);
        if ((status = read_initpkg0(socket_id, physical_ccx, core, &value)) != SEV_STATUS_SUCCESS)
            goto end;
    }
    else
    {
        if ((status = read_initpkg0(socket_id, ccd, core, &value)) != SEV_STATUS_SUCCESS)
            goto end;
    }

    logical_core_id = INITPKG0_LOGICAL_CORE_ID(value);
    logical_die_id = INITPKG0_LOGICAL_DIE_ID(value);
    logical_ccx_id = INITPKG0_LOGICAL_CCX_ID(value);

    *apicid = get_apic_id_logical(socket_id, logical_die_id, logical_ccx_id, logical_core_id, thread_id);
end:
    return status;
}

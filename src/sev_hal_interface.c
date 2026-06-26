// Copyright(C) 2016-2020 Advanced Micro Devices, Inc. All rights reserved.

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "apicid.h"
#include "sev_globals.h"
#include "sev_hal.h"
#include "sev_hal_interface.h"
#include "core.h"
#include "x86_copy.h"
#include "df_regs.h"

#ifdef DIAG_HANG_AFTER_UAPP_INIT
static __attribute__((noreturn)) void diag_hang_forever(void)
{
    for (;;)
        __asm volatile("nop" ::: "memory");
}
#endif


/**
 * http://twiki.amd.com/twiki/bin/viewauth/PSArch/TrustedMemoryAccess
 * CPU TMR Allocation: Register Offset Section.
 *
 * Note: If you are writing (SEV_ES_TMR_BASE), then you have to write to every thread
 *       If you are reading, then you can just read per-core except for VM_HSAVE_PA,
 *       which is per thread
 */
#define CPU_TMR_RMP_BASE_ADDR_OFFSET       (0x0)
#define CPU_TMR_RMP_END_ADDR_OFFSET        (0x8)
#define CPU_TMR_WBINVD_DONE_T0_OFFSET      (0x10)
#define CPU_TMR_WBINVD_DONE_T1_OFFSET      (0x11)
#define CPU_TMR_WBNOINVD_DONE_T0_OFFSET    (0x12)
#define CPU_TMR_WBNOINVD_DONE_T1_OFFSET    (0x13)
#define CPU_TMR_SME_EN_OFFSET              (0x14)
#define CPU_TMR_SNP_EN_OFFSET              (0x15)
#define CPU_TMR_VMPL_EN_OFFSET             (0x16)
#define CPU_TMR_SMKE_EN_OFFSET             (0x17)
#define CPU_TMR_UCODE_PATCH_LEVEL_OFFSET   (0x18)
#define CPU_TMR_VM_HSAVE_PA_OFFSET         (0x20) /* 8 bytes */
#define CPU_TMR_SEV_ES_TMR_BASE            (0x28) /* 8 bytes */
#define CPU_TMR_INVALID_ASID0_OFFSET       (0x40)

#define MILAN_CPU_TMR_SEV_ES_TMR_BASE      (0x3F38)
#define MILAN_CPU_TMR_RMP_BASE_ADDR_OFFSET (0x3F80)
#define MILAN_CPU_TMR_RMP_END_ADDR_OFFSET  (0x3F88)
#define MILAN_CPU_TMR_CONTROL_OFFSET       (0x3F90)
#define MILAN_CPU_TMR_UCODE_PATCH_LEVEL    (0x3F98)
#define MILAN_CPU_TMR_VM_HSAVE_PA_OFFSET   (0x3FA0)
#define MILAN_CPU_TMR_INVALID_ASID0_OFFSET (0x3FC0)
#define MILAN_INVALID_ASID_RSVD_MASK       (0x9FFFFFFF)

/**
 * Bit offsets from the byte offsets above
 */
#define CPU_TMR_WBINVD_DONE_BIT     (0)
#define CPU_TMR_WBINVD_DONE_FLAG    (1ul << (CPU_TMR_WBINVD_DONE_BIT))

#define CPU_TMR_SME_EN_BIT   (0)
#define CPU_TMR_SME_EN_FLAG  (1ul << (CPU_TMR_SME_EN_BIT))

#define CPU_TMR_SNP_EN_BIT   (0)
#define CPU_TMR_SNP_EN_FLAG  (1ul << (CPU_TMR_SNP_EN_BIT))

#define CPU_TMR_VMPL_EN_BIT  (0)
#define CPU_TMR_VMPL_EN_FLAG (1ul << (CPU_TMR_VMPL_EN_BIT))

#define CPU_TMR_SMKE_EN_BIT  (0)
#define CPU_TMR_SMKE_EN_FLAG (1ul << (CPU_TMR_SMKE_EN_BIT))

/**
 * SMT Enabled  => 8 Cores per CCD => 16 (0 to 15) threads.
 * SMT Disabled => 8 Cores per CCD => 8  (0 to 7) threads.
 */
#define SMT_EN_CCD_INVALID_MASK    (0xFFFF)
#define SMT_DIS_CCD_INVALID_MASK   (0xFF)

static uint32_t get_milan_cpu_tmr_control_bit(uint32_t offset)
{
    switch (offset)
    {
    case CPU_TMR_WBINVD_DONE_T0_OFFSET:
        return 1;
    case CPU_TMR_WBINVD_DONE_T1_OFFSET:
        return 2;
    case CPU_TMR_SME_EN_OFFSET:
        return 0;
    case CPU_TMR_SNP_EN_OFFSET:
        return 10;
    case CPU_TMR_VMPL_EN_OFFSET:
        return 10;
    case CPU_TMR_SMKE_EN_OFFSET:
        return 9;
    default:
        return 0xFFFFFFFFu;
    }
}

static uint32_t decode_cpu_tmr_control_bits(const uint8_t *reg)
{
    return ((uint32_t)reg[0] << 1) |
           ((uint32_t)reg[1] << 2) |
           ((uint32_t)reg[4]) |
           ((uint32_t)reg[5] << 9) |
           ((uint32_t)reg[6] << 10);
}

static void encode_cpu_tmr_control_bits(uint8_t *reg, uint32_t value)
{
    reg[0] = (uint8_t)((value >> 1) & 1);
    reg[1] = (uint8_t)((value >> 2) & 1);
}

static sev_status_t get_cpu_tmr_offset(uint32_t offset, uint32_t *milan_offset)
{
    sev_status_t status = SEV_STATUS_SUCCESS;

    if (!milan_offset)
        return ERR_INVALID_PARAMS;

    switch (offset)
    {
    case CPU_TMR_RMP_BASE_ADDR_OFFSET:
        *milan_offset = MILAN_CPU_TMR_RMP_BASE_ADDR_OFFSET;
        break;
    case CPU_TMR_RMP_END_ADDR_OFFSET:
        *milan_offset = MILAN_CPU_TMR_RMP_END_ADDR_OFFSET;
        break;
    case CPU_TMR_UCODE_PATCH_LEVEL_OFFSET:
        *milan_offset = MILAN_CPU_TMR_UCODE_PATCH_LEVEL;
        break;
    case CPU_TMR_VM_HSAVE_PA_OFFSET:
        *milan_offset = MILAN_CPU_TMR_VM_HSAVE_PA_OFFSET;
        break;
    case CPU_TMR_SEV_ES_TMR_BASE:
        *milan_offset = MILAN_CPU_TMR_SEV_ES_TMR_BASE;
        break;
    default:
        status = ERR_INVALID_PARAMS;
        break;
    }

    return status;
}

static uint64_t calc_cpu_tmr_thread_base(uint32_t die, uint32_t ccd, uint32_t core,
                                         uint32_t smt_enabled, uint32_t thread)
{
    uint32_t initpkg0 = 0;
    uint32_t core_fabric_id = 0;
    uint32_t thread_shift = (smt_enabled != 0) ? 2 : 1;
    uint32_t map_index = (die * 0x10) + (ccd * 2);
    uint32_t df_target_low = gPersistent.ccd_df_id_map[map_index];
    uint32_t df_target_high = gPersistent.ccd_df_id_map[map_index + 1];
    uint32_t addr = 0;

    if (gPersistent.initpkg_addr == NULL)
        return 0;

    if (smt_enabled == 0)
        thread = 0;

    initpkg0 = *(uint32_t *)((uint8_t *)gPersistent.initpkg_addr +
                             (die * MILAN_INITPKG_DIE_STRIDE) +
                             (ccd * MILAN_INITPKG_CCD_STRIDE) +
                             (core * MILAN_INITPKG_CORE_STRIDE));
    core_fabric_id = (initpkg0 >> 14) & 0xF;

    addr = ((thread << 15) | (core_fabric_id << (14 + thread_shift)) | 0xF7000000u);
    addr &= (0xFF03FFFFu | (df_target_low << 18));
    addr |= (df_target_high << 18);

    return (uint64_t)addr + 0x4000;
}

bool is_core_enabled(uint32_t die, uint32_t ccd, uint32_t complex, uint32_t coreid)
{
    uint16_t core_present = 0;

    if (die >= gTotalDieNum || ccd >= MILAN_PERSISTENT_CCDS ||
        complex != 0 || coreid >= MAX_NUM_CORES_PER_CCX)
        return false;

    core_present = gPersistent.socket_info[die].core_present_in_ccd_bit_mask[ccd];

    return (core_present & (1 << coreid));
}

uint32_t asid_to_reg_mask(uint32_t asid, uint32_t *reg)
{
    uint32_t mask_bit = 0;

    /*
     * ASID1 is bit 0 on the first register and ASID32 is on bit31 on the first
     * register, etc.
     *
     * We need to reduce the asid by one to map to the register.
     */

    if (!reg)
        return 0;

    asid = asid - 1;
    *reg = asid / INVALID_ASID_BITS_PER_REG;
    mask_bit = asid - (*reg * INVALID_ASID_BITS_PER_REG);
    return 1ul << mask_bit;
}

static uint64_t invalid_asid_address(uint32_t die, uint32_t ccd, uint32_t complex,
                                     uint32_t core, uint32_t asid, uint32_t thread)
{
    uint32_t reg_offset = 0;

    (void)complex;

    (void)asid_to_reg_mask(asid, &reg_offset);

    return calc_cpu_tmr_thread_base(die, ccd, core, gPersistent.smt_enabled, thread) +
           MILAN_CPU_TMR_INVALID_ASID0_OFFSET + (reg_offset * INVALID_ASID_REG_SIZE);
}

static uint32_t get_max_complexes(void)
{
    return MAX_NUM_CCXS_PER_CCD;
}

static sev_status_t access_invalid_asid_regs(uint32_t asid, uint32_t ccd_mask,
                                             uint32_t *value, bool read)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t die = 0, ccd = 0, complex = 0, core = 0, thread = 0, threads_per_core = 0;
    uint32_t ccd_bit = 0;
    uint32_t max_complexes;

    void *reg_addr = NULL;
    uint64_t invalidate_addr = CPU_TMR_INVALID_ASID0_OFFSET;

    if (!value)
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    threads_per_core = (gPersistent.smt_enabled) ? THREADS_PER_CORE : 1;
    max_complexes = get_max_complexes();

    for (die = 0; die < gTotalDieNum; die++)
    {
        for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
        {
            /* Skip CCD if it's not available */
            if (((gPersistent.socket_info[die].ccd_present_bit_mask >> ccd) & 1) == 0)
                continue;

            for (complex = 0; complex < max_complexes; complex++)
            {
                /* Only read/write to CCDs that were requested (part of Activate EX) */
                ccd_bit = 1ul << (die * MAX_CCX_PER_SOCKET_SHIFT + ccd * max_complexes + complex);

                if ((ccd_mask & ccd_bit & gPersistent.ccx_present_bit_mask) == 0)
                    continue;

                for (core = 0; core < MAX_NUM_CORES_PER_CCX; core++)
                {
                    /* Skip if core is not enabled */
                    if (is_core_enabled(die, ccd, complex, core) == false)
                        continue;

                    /* Access per thread since we're writing */
                    for (thread = 0; thread < threads_per_core; thread++)
                    {
                        status = select_df_access_target_die_ccd(die, ccd);
                        if (status != SEV_STATUS_SUCCESS)
                            goto end;

                        invalidate_addr = invalid_asid_address(die, ccd, complex, core, asid, thread);

                        status = sev_hal_map_memory(invalidate_addr, &reg_addr);
                        if (status != SEV_STATUS_SUCCESS)
                            goto end;

                        if (read)
                        {
                            *value = ReadReg32((uint32_t)reg_addr);
                            status = sev_hal_unmap_memory(reg_addr);
                            /*
                            * Since we program all core registers identically,
                            * one successful read is enough.
                            */
                            goto end;
                        }
                        else
                        {
                            WriteReg32((uint32_t)reg_addr, *value);
                            status = sev_hal_unmap_memory(reg_addr);
                            if (status != SEV_STATUS_SUCCESS)
                                goto end;
                        }
                    }

                    status = reset_df_access_target_die_ccd();
                    if (status != SEV_STATUS_SUCCESS)
                        goto end;
                }
            }
        }
    }

end:
    (void)reset_df_access_target_die_ccd();
    return status;
}

static sev_status_t read_invalid_asid_reg(uint32_t asid, uint32_t ccd_mask, uint32_t *value)
{
    return access_invalid_asid_regs(asid, ccd_mask, value, true);
}

static sev_status_t write_invalid_asid_reg(uint32_t asid, uint32_t ccd_mask, uint32_t *value)
{
    return access_invalid_asid_regs(asid, ccd_mask, value, false);
}

/**
 * Set or clear INVALID_ASID register for specified ASID, for specified CCDs.
 * This is on all dies (sockets) as specified by ccd_mask.
 */
static sev_status_t mark_asid(uint32_t asid, uint32_t ccd_mask, bool set_valid)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t value = 0, reg = 0;
    uint32_t ccd_bit = 0;
    uint32_t lastbit = 0;

    if (ccd_mask)
    {
        lastbit = 31 - __clz(ccd_mask);    /* Count leading zeroes */
        for (uint32_t i = 0; i <= lastbit; i++)
        {
            ccd_bit = 1ul << (i);

            /* Skip CCD if it's not available or not requested */
            if ((ccd_mask & ccd_bit & gPersistent.ccx_present_bit_mask) == 0)
                continue;

            status = read_invalid_asid_reg(asid, ccd_bit, &value);
            if (status != SEV_STATUS_SUCCESS)
                goto end;

            if (set_valid == true)
                /* Clear the invalid bit for this ASID */
                value &= ~asid_to_reg_mask(asid, &reg);
            else
                /* Set the invalid bit for this ASID */
                value |= asid_to_reg_mask(asid, &reg);

            status = write_invalid_asid_reg(asid, ccd_bit, &value);
            if (status != SEV_STATUS_SUCCESS)
                goto end;
        }
    }

end:
    return status;
}

sev_status_t mark_asid_valid(uint32_t asid, uint32_t ccd_mask)
{
    return mark_asid(asid, ccd_mask, true);
}

sev_status_t mark_asid_invalid(uint32_t asid, uint32_t ccd_mask)
{
    return mark_asid(asid, ccd_mask, false);
}

static sev_status_t write_all_invalid_asid_regs(bool is_invalid)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t ccd_bit = 0;
    uint32_t max_complexes = get_max_complexes();
    uint32_t max_ccds = get_max_ccds();

    uint32_t value = is_invalid ? ~0U : 0;
    uint32_t masked_value = value & MILAN_INVALID_ASID_RSVD_MASK;

    for (uint32_t ccd = 0; ccd < max_ccds * MAX_SOCKET_NUM * max_complexes; ccd++)
    {
        /* Skip CCD if it's not available */
        ccd_bit = (1 << ccd);
        if ((ccd_bit & gPersistent.ccx_present_bit_mask) == 0)
            continue;

        for (uint32_t asid = 1; asid < MAX_SEV_ASIDS; asid += INVALID_ASID_BITS_PER_REG)
        {
            uint32_t reg = 0;
            uint32_t reg_value = value;

            (void)asid_to_reg_mask(asid, &reg);

            if (reg == 15)
                reg_value = masked_value;
            else if (reg == 7 && gpDram &&
                     gpDram->runtime.asid_mode == MILAN_ASID_MODE_RESERVED)
                reg_value = masked_value;

            status = write_invalid_asid_reg(asid, ccd_bit, &reg_value);
            if (status != SEV_STATUS_SUCCESS)
                goto end;

            if (reg == 7 && gpDram &&
                gpDram->runtime.asid_mode == MILAN_ASID_MODE_RESERVED)
                break;
        }
    }

end:
    return status;
}

/**
 * Mark all ASIDs valid on all cores on this die.
 */
sev_status_t mark_all_asids_valid(void)
{
    return write_all_invalid_asid_regs(0);
}

/**
 * Mark all ASIDs invalid on all cores on this die.
 */
sev_status_t mark_all_asids_invalid(void)
{
    return write_all_invalid_asid_regs(1);
}

static sev_status_t access_cpu_tmr(uint32_t die, uint32_t ccd, uint32_t complex,
                                   uint32_t core, uint32_t thread, uint32_t offset,
                                   uint32_t *value, uint32_t num_regs, bool read)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    void *reg_addr = NULL;
    uint64_t tmr_addr = 0;
    uint32_t milan_offset = 0;
    uint32_t control_bit = 0;
    uint32_t i = 0;
    bool control_access = false;

    if (!value)
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    (void)complex;

    control_bit = get_milan_cpu_tmr_control_bit(offset);
    if (control_bit != 0xFFFFFFFFu)
    {
        control_access = true;
        milan_offset = MILAN_CPU_TMR_CONTROL_OFFSET;
    }
    else
    {
        status = get_cpu_tmr_offset(offset, &milan_offset);
        if (status != SEV_STATUS_SUCCESS)
            goto end;
    }

    status = select_df_access_target_die_ccd(die, ccd);
    if (status != SEV_STATUS_SUCCESS)
        goto end;

    tmr_addr = calc_cpu_tmr_thread_base(die, ccd, core, gPersistent.smt_enabled, thread) +
               milan_offset;

    skip_cpu_tmr_addr_check(true);
    status = sev_hal_map_memory(tmr_addr, &reg_addr);
    if (status != SEV_STATUS_SUCCESS)
        goto end;

    if (control_access)
    {
        uint32_t decoded = decode_cpu_tmr_control_bits((uint8_t *)reg_addr);

        if (num_regs != 1)
        {
            status = ERR_INVALID_PARAMS;
            goto unmap;
        }

        if (read)
            value[0] = (decoded >> control_bit) & 1;
        else
        {
            if (offset != CPU_TMR_WBINVD_DONE_T0_OFFSET)
            {
                status = ERR_INVALID_PARAMS;
                goto unmap;
            }

            encode_cpu_tmr_control_bits((uint8_t *)reg_addr, value[0]);
        }
    }
    else if (read)
    {
        for (i = 0; i < num_regs; i++)
            value[i] = ReadReg32((uint32_t)((uint32_t *)reg_addr + i));
    }
    else
    {
        for (i = 0; i < num_regs; i++)
            WriteReg32((uint32_t)((uint32_t *)reg_addr + i), value[i]);
    }

unmap:
    status = sev_hal_unmap_memory(reg_addr);

end:
    skip_cpu_tmr_addr_check(false);
    (void)reset_df_access_target_die_ccd();
    return status;
}

static sev_status_t read_cpu_tmr_decoded_control(uint32_t die, uint32_t ccd,
                                                 uint32_t complex, uint32_t core,
                                                 uint32_t *value)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    void *reg_addr = NULL;
    uint64_t tmr_addr = 0;

    if (!value)
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    (void)complex;

    status = select_df_access_target_die_ccd(die, ccd);
    if (status != SEV_STATUS_SUCCESS)
        goto end;

    tmr_addr = calc_cpu_tmr_thread_base(die, ccd, core, gPersistent.smt_enabled, 0) +
               MILAN_CPU_TMR_CONTROL_OFFSET;

    skip_cpu_tmr_addr_check(true);
    status = sev_hal_map_memory(tmr_addr, &reg_addr);
    if (status != SEV_STATUS_SUCCESS)
        goto end;

    *value = decode_cpu_tmr_control_bits((uint8_t *)reg_addr);
    status = sev_hal_unmap_memory(reg_addr);

end:
    skip_cpu_tmr_addr_check(false);
    (void)reset_df_access_target_die_ccd();
    return status;
}

static bool is_decoded_control_mask_enabled_all_cores(uint32_t bit_mask)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t die = 0, ccd = 0, complex = 0, core = 0, value = 0;
    uint32_t max_complexes = get_max_complexes();

    for (die = 0; die < gTotalDieNum; die++)
    {
        for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
        {
            if (((gPersistent.socket_info[die].ccd_present_bit_mask >> ccd) & 1) == 0)
                continue;

            for (complex = 0; complex < max_complexes; complex++)
            {
                for (core = 0; core < MAX_NUM_CORES_PER_CCX; core++)
                {
                    if (is_core_enabled(die, ccd, complex, core) == false)
                        continue;

                    status = read_cpu_tmr_decoded_control(die, ccd, complex, core, &value);
                    if ((status != SEV_STATUS_SUCCESS) || ((value & bit_mask) != bit_mask))
                        return false;
                }
            }
        }
    }

    return true;
}

/**
 * Check if the bit mask is set on all of the cores.
 * Ignores all the bits we don't care about
 */
static bool is_enabled_all_cores(uint32_t tmr_offset, uint32_t bit_mask)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t die = 0, ccd = 0, complex = 0, core = 0, value = 0;
    uint32_t max_complexes = get_max_complexes();

    for (die = 0; die < gTotalDieNum; die++)
    {
        for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
        {
            /* Skip CCD if it's not available */
            if (((gPersistent.socket_info[die].ccd_present_bit_mask >> ccd) & 1) == 0)
                continue;

            for (complex = 0; complex < max_complexes; complex++)
            {
                for (core = 0; core < MAX_NUM_CORES_PER_CCX; core++)
                {
                    /* Skip if core is not enabled */
                    if (is_core_enabled(die, ccd, complex, core) == false)
                        continue;

                    status = access_cpu_tmr(die, ccd, complex, core, 0,
                                            tmr_offset, &value, 1, true);
                    if ((status != SEV_STATUS_SUCCESS) || ((value & bit_mask) != bit_mask))
                        return false;
                }
            }
        }
    }

    return true;
}

/**
 * Get the value of either 1 or 2 registers and make sure they are the same across all threads or cores
 * For uCode patch level, get the lowest value across all cores.
 * params: per_thread - To check per core or per thread
 *                      Certain registers are the same across threads so checking per core is enough
 */
static sev_status_t get_reg_all_threads(uint32_t tmr_offset, uint32_t *value,
                                        uint32_t num_regs, bool per_thread)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t die = 0, ccd = 0, complex = 0, core = 0, threads_per_core = 0, thread = 0;
    uint32_t current_value[2] = {0};
    uint32_t value0 = 0;
    uint32_t value1 = 0;
    bool first = true;
    uint32_t max_complexes = get_max_complexes();

    /* Currently no reason to be reading more than 64 bits */
    if (!value || (num_regs != 1 && num_regs != 2))
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    threads_per_core = (gPersistent.smt_enabled) ? THREADS_PER_CORE : 1;
    if (!per_thread)        /* We only want to read per-core, so just thread_0 */
        threads_per_core = 1;

    for (die = 0; die < gTotalDieNum; die++)
    {
        for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
        {
            /* Skip CCD if it's not available */
            if (((gPersistent.socket_info[die].ccd_present_bit_mask >> ccd) & 1) == 0)
                continue;

            for (complex = 0; complex < max_complexes; complex++)
            {
                for (core = 0; core < MAX_NUM_CORES_PER_CCX; core++)
                {
                    /* Skip if core is not enabled */
                    if (is_core_enabled(die, ccd, complex, core) == false)
                        continue;

                    for (thread = 0; thread < threads_per_core; thread++)
                    {
                        status = access_cpu_tmr(die, ccd, complex, core, thread,
                                                tmr_offset, &current_value[0], num_regs, true);
                        if (status != SEV_STATUS_SUCCESS)
                            goto end;

                        /* Read all cores and make sure they match. */
                        if (first)
                        {
                            value0 = current_value[0];
                            if (num_regs == 2)
                                value1 = current_value[1];

                            first = false;
                        }
                        else
                        {
                            if ((value0 == current_value[0]) &&
                                (num_regs == 1 || value1 == current_value[1]))
                                continue; /* This thread matches previous threads */

                            status = SEV_STATUS_INVALID_CONFIG;
                            goto end;
                        }
                    }
                }
            }
        }
    }

    /* All threads are good... update caller's return values. */
    value[0] = value0;
    if (num_regs == 2)
        value[1] = value1;
end:
    return status;
}

/**
 * Set the value of registers across all threads
 */
static sev_status_t write_regs_all_threads(uint32_t tmr_offset, uint32_t *value,
                                           uint32_t num_regs)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t die = 0, ccd = 0, complex = 0, core = 0, threads_per_core = 0, thread = 0;
    uint32_t max_complexes = get_max_complexes();

    if (!value)
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    threads_per_core = (gPersistent.smt_enabled) ? THREADS_PER_CORE : 1;

    for (die = 0; die < gTotalDieNum; die++)
    {
        for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
        {
            /* Skip CCD if it's not available */
            if (((gPersistent.socket_info[die].ccd_present_bit_mask >> ccd) & 1) == 0)
                continue;

            for (complex = 0; complex < max_complexes; complex++)
            {
                for (core = 0; core < MAX_NUM_CORES_PER_CCX; core++)
                {
                    /* Skip if core is not enabled */
                    if (is_core_enabled(die, ccd, complex, core) == false)
                        continue;

                    for (thread = 0; thread < threads_per_core; thread++)
                    {
                        status = access_cpu_tmr(die, ccd, complex, core, thread,
                                                tmr_offset, value, num_regs, false);
                        if (status != SEV_STATUS_SUCCESS)
                            goto end;
                    }
                }
            }
        }
    }

end:
    return status;
}

sev_status_t get_rmp_base_end(uint64_t *rmp_base, uint64_t *rmp_end)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t die = 0, ccd = 0, complex = 0, core = 0;
    uint32_t ccd_bit = 0;
    uint32_t current[4] = {0};
    uint32_t saved[4] = {0};
    uint32_t max_complexes = get_max_complexes();
    bool first = true;
    void *reg_addr = NULL;
    uint64_t tmr_addr = 0;

    if ((!rmp_base) || (!rmp_end))
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    for (die = 0; die < gTotalDieNum; die++)
    {
        for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
        {
            if (((gPersistent.socket_info[die].ccd_present_bit_mask >> ccd) & 1) == 0)
                continue;

            status = select_df_access_target_die_ccd(die, ccd);
            if (status != SEV_STATUS_SUCCESS)
                goto end;

            for (complex = 0; complex < max_complexes; complex++)
            {
                ccd_bit = 1ul << (die * MAX_CCX_PER_SOCKET_SHIFT + ccd * max_complexes + complex);
                if ((ccd_bit & gPersistent.ccx_present_bit_mask) == 0)
                    continue;

                for (core = 0; core < MAX_NUM_CORES_PER_CCX; core++)
                {
                    if (is_core_enabled(die, ccd, complex, core) == false)
                        continue;

                    tmr_addr = calc_cpu_tmr_thread_base(die, ccd, core,
                                                        gPersistent.smt_enabled, 0) +
                               MILAN_CPU_TMR_RMP_BASE_ADDR_OFFSET;

                    skip_cpu_tmr_addr_check(true);
                    status = sev_hal_map_memory(tmr_addr, &reg_addr);
                    if (status != SEV_STATUS_SUCCESS)
                        goto end;

                    current[0] = ReadReg32((uint32_t)&((uint32_t *)reg_addr)[0]);
                    current[1] = ReadReg32((uint32_t)&((uint32_t *)reg_addr)[1]);
                    current[2] = ReadReg32((uint32_t)&((uint32_t *)reg_addr)[2]);
                    current[3] = ReadReg32((uint32_t)&((uint32_t *)reg_addr)[3]);

                    if (first)
                    {
                        saved[0] = current[0];
                        saved[1] = current[1];
                        saved[2] = current[2];
                        saved[3] = current[3];
                        first = false;
                    }
                    else if (((saved[0] ^ current[0]) | (saved[1] ^ current[1]) |
                              (saved[2] ^ current[2]) | (saved[3] ^ current[3])) != 0)
                    {
                        status = sev_hal_unmap_memory(reg_addr);
                        reg_addr = NULL;
                        if (status != SEV_STATUS_SUCCESS)
                            goto end;

                        status = SEV_STATUS_HARDWARE_PLATFORM;
                        goto end;
                    }

                    status = sev_hal_unmap_memory(reg_addr);
                    reg_addr = NULL;
                    if (status != SEV_STATUS_SUCCESS)
                        goto end;
                }
            }

            status = reset_df_access_target_die_ccd();
            if (status != SEV_STATUS_SUCCESS)
                goto end;
        }
    }

    ((uint32_t *)rmp_base)[0] = saved[0];
    ((uint32_t *)rmp_base)[1] = saved[1];
    ((uint32_t *)rmp_end)[0] = saved[2];
    ((uint32_t *)rmp_end)[1] = saved[3];

end:
    skip_cpu_tmr_addr_check(false);
    if (reg_addr)
        (void)sev_hal_unmap_memory(reg_addr);
    (void)reset_df_access_target_die_ccd();
    return status;
}

/**
 * Check WBINVD_DONE bits on all existing die/ccd/cores in the system.
 * Return overall done status in *is_done, and a bit mask of which CCDs were
 * seen as done even if not all were. Don't stop on negative result.
 * Note: Master only.
 */
sev_status_t is_wbinvd_done(bool *is_done, uint32_t *ccds_done)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t die = 0, ccd = 0, complex = 0, core = 0;
    uint32_t ccd_bit = 0;
    uint32_t value = 0;
    bool ccx_done = false;
    bool core_done = false;
    bool core_seen = false;
    uint32_t max_complexes = get_max_complexes();

    if ((!is_done) || (!ccds_done))
    {
        status = ERR_INVALID_PARAMS;
        goto end;
    }

    *ccds_done = 0;
    *is_done = true;
    for (die = 0; die < gTotalDieNum; die++)
    {
        for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
        {
            /* Skip CCD if it's not available */
            if (((gPersistent.socket_info[die].ccd_present_bit_mask >> ccd) & 1) == 0)
                continue;

            for (complex = 0; complex < max_complexes; complex++)
            {
                ccd_bit = 1ul << (die * MAX_CCX_PER_SOCKET_SHIFT + ccd * max_complexes + complex);
                ccx_done = true;
                core_seen = false;
                for (core = 0; core < MAX_NUM_CORES_PER_CCX; core++)
                {
                    /* Skip if core is not enabled */
                    if (is_core_enabled(die, ccd, complex, core) == false)
                        continue;

                    status = read_cpu_tmr_decoded_control(die, ccd, complex, core, &value);
                    if (status != SEV_STATUS_SUCCESS)
                        goto end;

                    core_seen = true;
                    value &= (1u << 1) | (1u << 2);

                    if (gPersistent.smt_enabled)
                        core_done = (value == ((1u << 1) | (1u << 2)));
                    else
                        core_done = ((value & (1u << 1)) != 0);

                    if (!core_done)
                    {
                        *is_done = false;
                        ccx_done = false;
                        break;
                    }
                }

                if (core_seen && ccx_done)
                    *ccds_done |= ccd_bit;
            }
        }
    }

end:
    return status;
}

sev_status_t clear_wbinvd_done(uint32_t ccd_mask)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint32_t die = 0, ccd = 0, complex = 0, core = 0;
    uint32_t ccd_bit = 0;
    uint32_t value = 0;
    uint32_t max_complexes = get_max_complexes();

    for (die = 0; die < gTotalDieNum; die++)
    {
        for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
        {
            /* Skip CCD if it's not available */
            if (((gPersistent.socket_info[die].ccd_present_bit_mask >> ccd) & 1) == 0)
                continue;

            for (complex = 0; complex < max_complexes; complex++)
            {
                /* Skip this CCX if not requested */
                ccd_bit = 1ul << (die * MAX_CCX_PER_SOCKET_SHIFT + ccd * max_complexes + complex);
                if ((ccd_mask & ccd_bit) == 0)
                    continue;

                for (core = 0; core < MAX_NUM_CORES_PER_CCX; core++)
                {
                    /* Skip if core is not enabled */
                    if (is_core_enabled(die, ccd, complex, core) == false)
                        continue;

                    status = read_cpu_tmr_decoded_control(die, ccd, complex, core, &value);
                    if (status != SEV_STATUS_SUCCESS)
                        goto end;

                    value &= ~((1u << 1) | (1u << 2));
                    status = access_cpu_tmr(die, ccd, complex, core, 0,
                                            CPU_TMR_WBINVD_DONE_T0_OFFSET, &value, 1, false);
                    if (status != SEV_STATUS_SUCCESS)
                        goto end;
                }
            }
        }
    }

end:
    return status;
}

bool sme_is_enabled_all_cores(void)
{
    return is_decoded_control_mask_enabled_all_cores(1);
}

bool vmpl_is_enabled_all_cores(void)
{
    return is_enabled_all_cores(CPU_TMR_VMPL_EN_OFFSET, CPU_TMR_VMPL_EN_FLAG);
}

bool smke_is_enabled_all_cores(void)
{
    return is_decoded_control_mask_enabled_all_cores(0x200);
}

bool snp_is_enabled_all_cores(void)
{
    return is_decoded_control_mask_enabled_all_cores(0x400);
}

uint32_t retrieve_microcode_patch_level(void)
{
    uint32_t mc_level = 0;
    sev_status_t status = SEV_STATUS_SUCCESS;

    status = get_microcode_patch_level_all_threads(&mc_level);
    if (status != SEV_STATUS_SUCCESS)
        return 0;

    return mc_level;
}

sev_status_t get_microcode_patch_level_all_threads(uint32_t *microcode_patch_level)
{
    sev_status_t status = SEV_STATUS_SUCCESS;

    microcode_patch_level = 0;
    return status;

    //todo: to be fix....
//     uint32_t die = 0, ccd = 0, complex = 0, core = 0;
//     uint32_t current_value = 0;
//     uint32_t max_complexes = get_max_complexes();
//     bool first = true;
//     void *reg_addr = NULL;
//     uint64_t tmr_addr = 0;

//     if (!microcode_patch_level)
//     {
//         status = ERR_INVALID_PARAMS;
//         goto end;
//     }

//     for (die = 0; die < gTotalDieNum; die++)
//     {
//         for (ccd = 0; ccd < MILAN_PERSISTENT_CCDS; ccd++)
//         {
//             if (((gPersistent.socket_info[die].ccd_present_bit_mask >> ccd) & 1) == 0)
//                 continue;

//             status = select_df_access_target_die_ccd(die, ccd);
//             if (status != SEV_STATUS_SUCCESS)
//                 goto end;

//             for (complex = 0; complex < max_complexes; complex++)
//             {
//                 for (core = 0; core < MAX_NUM_CORES_PER_CCX; core++)
//                 {
//                     if (is_core_enabled(die, ccd, complex, core) == false)
//                         continue;

//                     tmr_addr = calc_cpu_tmr_thread_base(die, ccd, core,
//                                                         gPersistent.smt_enabled, 0) +
//                                MILAN_CPU_TMR_UCODE_PATCH_LEVEL;

//                     status = sev_hal_map_memory(tmr_addr, &reg_addr);
//                     if (status != SEV_STATUS_SUCCESS)
//                         goto end;

//                     current_value = ReadReg32((uint32_t)reg_addr);
// #ifdef DIAG_HANG_AFTER_UAPP_INIT
//     diag_hang_forever();
// #endif
//                     if (first)
//                     {
//                         *microcode_patch_level = current_value;
//                         first = false;
//                     }
//                     else if (*microcode_patch_level != current_value)
//                     {
//                         status = sev_hal_unmap_memory(reg_addr);
//                         reg_addr = NULL;
//                         if (status != SEV_STATUS_SUCCESS)
//                             goto end;

//                         status = SEV_STATUS_INVALID_CONFIG;
//                         goto end;
//                     }

//                     status = sev_hal_unmap_memory(reg_addr);
//                     reg_addr = NULL;
//                     if (status != SEV_STATUS_SUCCESS)
//                         goto end;
//                 }
//             }

//             status = reset_df_access_target_die_ccd();
//             if (status != SEV_STATUS_SUCCESS)
//                 goto end;
//         }
//     }

// end:
//     if (reg_addr)
//         (void)sev_hal_unmap_memory(reg_addr);
//     (void)reset_df_access_target_die_ccd();
//     return status;
}

bool vm_hsave_pa_cleared_all_cores(void)
{
    sev_status_t status = SEV_STATUS_SUCCESS;
    uint64_t value = 0;

    status = get_reg_all_threads(CPU_TMR_VM_HSAVE_PA_OFFSET, (uint32_t *)&value, 2, true);
    if (status != SEV_STATUS_SUCCESS || value != 0)
        return false;
    return true;
}

/**
 * This function writes SEV-ES TMR address to the CPU TMR for all cores
 */
sev_status_t write_sev_es_tmr_address_to_all_cores(uint64_t value)
{
    return write_regs_all_threads(CPU_TMR_SEV_ES_TMR_BASE, (uint32_t *)&value, 2);
}

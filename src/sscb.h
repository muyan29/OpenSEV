#ifndef SSCB_H
#define SSCB_H
#include <stdint.h>
#define SSCB_TSEG_MASK (1u << 0)
#define SSCB_ASEG_MASK (1u << 1)
#define SSCB_RMP_MASK  (1u << 3)
#define SSCB_SNP_MASK  (1u << 4)
#define ASEG_BASE_ADDR UINT64_C(0xA0000)
#define ASEG_LIMIT_ADDR UINT64_C(0xBFFFF)
typedef struct sscb {
    uint32_t Reserved0;
    uint32_t SSCB_Control;
    uint8_t Reserved1[0x10];
    uint64_t SMM_Base;
    uint64_t SMM_End;
    uint8_t Reserved2[0x10];
    uint64_t RMP_Base;
    uint64_t RMP_End;
    uint8_t Reserved3[0x10];
} sscb_t;
_Static_assert(sizeof(sscb_t) == 0x58, "SSCB boot-loader ABI");
extern sscb_t gSSCB;
#endif

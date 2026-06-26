#ifndef SEV_SVC_H
#define SEV_SVC_H

#include <stdint.h>

#define ECC_SVC_SCALAR_BYTES 72
typedef struct ecc_scalar { uint8_t s[ECC_SVC_SCALAR_BYTES]; } ecc_scalar_t;
typedef struct ecc_point { ecc_scalar_t x; ecc_scalar_t y; } ecc_point_t;

typedef enum sev_ecc_primitive_type {
    SEV_ECC_SCALAR_ADD     = 1,
    SEV_ECC_SCALAR_INV     = 2,
    SEV_ECC_SCALAR_MUL     = 3,
    SEV_ECC_POINT_ADD      = 4,
    SEV_ECC_POINT_SCALE    = 5,
    SEV_ECC_POINT_DOUBLE   = 6,
    SEV_ECC_POINT_DUAL_MUL = 7,
    SEV_ECC_PRIMITIVE_FORCE_32BIT = 0x7fffffff
} sev_ecc_primitive_type_t;
_Static_assert(sizeof(sev_ecc_primitive_type_t) == 4,
               "ECC primitive selector is a 32-bit SVC ABI value");
_Static_assert(SEV_ECC_SCALAR_ADD == 1 && SEV_ECC_SCALAR_INV == 2 &&
               SEV_ECC_SCALAR_MUL == 3 && SEV_ECC_POINT_SCALE == 5 &&
               SEV_ECC_POINT_DUAL_MUL == 7,
               "ECC primitive SVC selectors");
#define SCALAR_ADD     SEV_ECC_SCALAR_ADD
#define SCALAR_MUL     SEV_ECC_SCALAR_MUL
#define SCALAR_INV     SEV_ECC_SCALAR_INV
#define POINT_ADD      SEV_ECC_POINT_ADD
#define POINT_SCALE    SEV_ECC_POINT_SCALE
#define POINT_DOUBLE   SEV_ECC_POINT_DOUBLE
#define POINT_DUAL_MUL SEV_ECC_POINT_DUAL_MUL
#endif

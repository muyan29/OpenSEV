#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#define AES_BLOCKLEN 16
#define LSB_SHIFT_PER_SLOT 5

enum { CCP_ENGINE_AES = 0, CCP_ENGINE_SHA = 3, CCP_ENGINE_PT = 5 };
enum { CCP_MEM_LSB = 1, CCP_MEM_LOCAL = 2 };
enum { CCP_AES_MODE_ECB = 0, CCP_AES_MODE_CBC, CCP_AES_MODE_OFB,
       CCP_AES_MODE_CFB, CCP_AES_MODE_CTR, CCP_AES_MODE_CMAC,
       CCP_AES_MODE_GHASH, CCP_AES_MODE_GCTR };
enum { CCP_AES_KEY_SIZE_128 = 0, CCP_AES_KEY_SIZE_256 = 2 };
enum { CCP_SHA_TYPE_256 = 3 };

typedef union ccp_function {
    uint32_t raw;
    struct { uint32_t size:7, encrypt:1, mode:5, key_size:2, reserved:17; } aes;
    struct { uint32_t reserved0:10, type:4, reserved1:18; } sha;
} ccp_function;

typedef union ccp_cmd0 {
    uint32_t raw;
    struct {
        uint32_t hoc:1, ioc:1, reserved0:1, som:1, eom:1,
                 function:15, engine:4, prot:1, reserved1:7;
    } fields;
} ccp_cmd0_t;
typedef union ccp_cmd1 { uint32_t raw; struct { uint32_t length; }; } ccp_cmd1_t;
typedef union ccp_cmd2 { uint32_t raw; struct { uint32_t source_pointer_lo; }; } ccp_cmd2_t;
typedef union ccp_cmd3 {
    uint32_t raw;
    uint32_t data;
    struct { uint32_t source_pointer_hi:16, source_mem:2, lsb_context_id:8, reserved:6; } fields;
} ccp_cmd3_t;
#define CCP_DWORD3_FIXED_BIT (1u << 31)
typedef union ccp_cmd4 { uint32_t raw; struct { uint32_t dest_pointer_lo; }; struct { uint32_t sha_length_lo; }; } ccp_cmd4_t;
typedef union ccp_cmd5 {
    uint32_t raw;
    struct { uint32_t dest_pointer_hi:16, dest_mem:2, reserved:14; } fields;
    uint32_t sha_length_hi;
} ccp_cmd5_t;
typedef union ccp_cmd6 { uint32_t raw; struct { uint32_t key_pointer_lo; }; } ccp_cmd6_t;
typedef union ccp_cmd7 {
    uint32_t raw;
    struct { uint32_t key_pointer_hi:16, key_mem:2, reserved:14; } fields;
} ccp_cmd7_t;

typedef struct bl_ccp_cmd_desc {
    ccp_cmd0_t cmd0; ccp_cmd1_t cmd1; ccp_cmd2_t cmd2; ccp_cmd3_t cmd3;
    ccp_cmd4_t cmd4; ccp_cmd5_t cmd5; ccp_cmd6_t cmd6; ccp_cmd7_t cmd7;
} bl_ccp_cmd_desc;
#endif

#ifndef BL_SYSCALL_H
#define BL_SYSCALL_H

#include <stddef.h>
#include <stdint.h>

typedef uint32_t BL_RETCODE;
enum {
    BL_OK = 0,
    BL_ERR_INVALID_PARAMETER = 0x04,
    BL_ERR_DATA_LENGTH = 0x05,
    BL_ERR_FUNCTION_NOT_SUPPORTED = 0x06,
    BL_ERR_FWTYPE_MISMATCH = 0x08,
    BL_ERR_INVALID_ADDRESS = 0x0a,
    BL_ERR_OUT_OF_RESOURCES = 0x0b,
    BL_ERR_FWVALIDATION = 0x18,
    BL_ERR_SEV_DOWNLOADFW_BROADCAST_FAIL = 0x84,
    BL_ERR_SEV_ROLLBACK_DETECTED = 0x85,
    BL_ERR_CCP_QUEUE_FULL = 0x8a,
    BL_ERR_CCP_CMD_ERROR = 0x8b,
    BL_ERR_CCP_CMD_NOTSCHEDULED = 0x8c,
    BL_ERR_CCP_CMD_BEINGWORKEDON = 0x8d,
    BL_ERR_SVC_CALL_ADDR_VIOLATION = 0x93,
    /* ? */
    BL_ERR_DATA_ALIGNMENT = 0x03,
    BL_ERR_DATA_CORRUPTION = 0x07
};

typedef enum SHA_TYPE {
    SHA_TYPE_256 = 0,
    SHA_TYPE_384 = 1,
    SHA_TYPE_512 = 2,
    SHA_TYPE_FORCE_32BIT = 0x7fffffff
} SHA_TYPE;
typedef uint8_t AES_GENERIC[52];
typedef uint8_t SHA_DATA[40];
typedef enum SEV_NEWFW_SUBOP_ENUM {
    SEV_NEWFW_LOAD_AND_COMMIT = 0,
    SEV_NEWFW_LOAD_ONLY = 1,
    SEV_NEWFW_COMMIT_ONLY = 2,
    SEV_NEWFW_RESTORE_BACKUP = 3,
    SEV_NEWFW_SUBOP_LOAD = SEV_NEWFW_LOAD_ONLY,
    SEV_NEWFW_SUBOP_COMMIT = SEV_NEWFW_COMMIT_ONLY
} SEV_NEWFW_SUBOP_ENUM;
typedef SHA_DATA SHA_OPERATION;
typedef uint8_t RSAPSS_VERIFY_PARAMS[28];

#define SHA_GENERIC 3u
#define SEV_PERSISTENT_OP_WRITE 0u
#define SEV_PERSISTENT_OP_READ 1u
#define SEV_PERSISTENT_OP_ERASE 2u
#define ALIGN_SAFE_OFFSET_32_BYTES 31u
#define MBEDTLS_USER_APP_PSP_DIR_TYPE 0x39u
#define SEV_NEWFW_SUBOP_SHIFT 24u
// not reliable..
#define AxUSER_DRAM_BYPASS_IOMMU 0x00000004u
#define INITIAL_TLB_ATTRIBUTE 0xc0000000u
#define INLINE_AES_EN 0x00008000u
#define INLINE_AES_KEY0_SEL 0x00000000u
#define MA_PSP_CCP_SET 0x00800000u

_Static_assert(sizeof(SHA_TYPE) == 4, "SHA_TYPE is a 32-bit SVC ABI value");
_Static_assert((INITIAL_TLB_ATTRIBUTE | MA_PSP_CCP_SET) == 0xc0800000u,
               "CCP SysHub mapping attributes");
_Static_assert((INITIAL_TLB_ATTRIBUTE | MA_PSP_CCP_SET |
                INLINE_AES_EN | INLINE_AES_KEY0_SEL) == 0xc0808000u,
               "guest-context SysHub mapping attributes");
#define SYSHUB_TLB_WINDOW_SIZE (64u * 1024u * 1024u)

enum {
    PROP_ID_TCB_VERSION = 0x03,
    PROP_ID_SYS_MEM_MAP = 0x09,
    PROP_ID_READ_SNP_GLOBALS = 0x0a,
    PROP_ID_WRITE_SNP_GLOBALS = 0x0b,
    PROP_ID_GET_SSCB = 0x21,
    PROP_ID_SET_SNP_STATE = 0x22,
    PROP_ID_GENERATE_INTR_x86 = 0x25,
    PROP_ID_GET_HASHSTICKS = 0x26,
    PROP_ID_GET_SKIP_RSMU = 0x27,
    /* ? */
    PROP_ID_SEV_INITPKG = 0x06,
    PROP_ID_SOC_VERSION = 0x29
};

uint32_t Svc_AesGeneric();
uint32_t Svc_CacheOperation();
uint32_t Svc_CcpVcqCmdEnqueue();
uint32_t Svc_CcpVcqCmdQuery();
uint32_t Svc_DebugPrint();
uint32_t Svc_DebugPrintEx();
uint32_t Svc_EccPrimitive();
void Svc_Exit(uint32_t status);
uint32_t Svc_GetCUK();
uint32_t Svc_GetBlFwVersion();
uint32_t Svc_GetMcmInfo();
uint32_t Svc_GetMinSevAsid();
uint32_t Svc_GetRootKeyHash();
uint32_t Svc_GetSevAsidMode();
uint32_t Svc_GetSetSystemProperty();
uint32_t Svc_GetSevReservedDram();
uint32_t Svc_GetSmmRange(uint64_t *base, uint64_t *length);
uint32_t Svc_MapSmnOnDieNum();
uint32_t Svc_MapSysHub();
uint32_t Svc_MapSysHubGeneric();
uint32_t Svc_MapUserStack();
uint32_t Svc_MasterToSlave();
uint32_t Svc_RSAPSSVerify();
uint32_t Svc_SendPspSmuMsg();
uint32_t Svc_SEVCacheNewImage();
uint32_t Svc_SevEsInfo();
uint32_t Svc_SevKeyDerive();
uint32_t Svc_SevPersistentWrite();
uint32_t Svc_SevPersistentRead();
uint32_t Svc_SevPersistentErase();
uint32_t Svc_SnpGlobals();
uint32_t Svc_SHA();
uint32_t Svc_Trng();
uint32_t Svc_UnmapSmn();
uint32_t Svc_UnmapSysHub();
uint32_t Svc_Yield(void);
#endif

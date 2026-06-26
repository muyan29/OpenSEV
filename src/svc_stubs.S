.syntax unified
.thumb

/* Boot-loader SVC veneers. The service selector occupies the SVC immediate. */
.macro SVC_WRAPPER name, number
    .global \name
    .type \name, %function
    .thumb_func
\name:
    svc #\number
    bx lr
    .size \name, .-\name
.endm

SVC_WRAPPER Svc_AesGeneric,           0x35
SVC_WRAPPER Svc_CacheOperation,       0x37
SVC_WRAPPER Svc_CcpVcqCmdEnqueue,     0x56
SVC_WRAPPER Svc_CcpVcqCmdQuery,       0x57
SVC_WRAPPER Svc_EccPrimitive,         0x41
SVC_WRAPPER Svc_GetCUK,               0x42
SVC_WRAPPER Svc_GetBlFwVersion,       0x58
SVC_WRAPPER Svc_GetMcmInfo,           0x10
SVC_WRAPPER Svc_GetMinSevAsid,        0x3b
SVC_WRAPPER Svc_GetRootKeyHash,       0x3f
SVC_WRAPPER Svc_GetSevAsidMode,       0x54
SVC_WRAPPER Svc_GetSetSystemProperty, 0x5b
SVC_WRAPPER Svc_GetSevReservedDram,   0x3c
SVC_WRAPPER Svc_GetSmmRange,          0x48
SVC_WRAPPER Svc_MapSmnOnDieNum,       0x03
SVC_WRAPPER Svc_MapSysHub,            0x25
SVC_WRAPPER Svc_MapSysHubGeneric,     0x5d
SVC_WRAPPER Svc_MapUserStack,         0x01
SVC_WRAPPER Svc_MasterToSlave,        0x31
SVC_WRAPPER Svc_RSAPSSVerify,         0x0d
SVC_WRAPPER Svc_SEVCacheNewImage,     0x50
SVC_WRAPPER Svc_SHA,                  0x55
SVC_WRAPPER Svc_SendPspSmuMsg,        0x28
SVC_WRAPPER Svc_SevEsInfo,            0x52
SVC_WRAPPER Svc_SevKeyDerive,         0x36
SVC_WRAPPER Svc_SevPersistentWrite,   0x32
SVC_WRAPPER Svc_SevPersistentRead,    0x33
SVC_WRAPPER Svc_SevPersistentErase,   0x34
SVC_WRAPPER Svc_SnpGlobals,           0x60
SVC_WRAPPER Svc_Trng,                 0x39
SVC_WRAPPER Svc_UnmapSmn,             0x05
SVC_WRAPPER Svc_UnmapSysHub,          0x08
SVC_WRAPPER Svc_Yield,                0x5e

.global Svc_Exit
.type Svc_Exit, %function
.thumb_func
Svc_Exit:
    svc #0
    bx lr
.size Svc_Exit, .-Svc_Exit

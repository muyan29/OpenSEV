#ifndef P2P_CMD_H
#define P2P_CMD_H
#include <stddef.h>
#include <stdint.h>
typedef struct p2p_buf { uint8_t *pdata; uint32_t size; uint32_t status; } p2p_buf_t;
typedef struct p2p_cmd {
    uint16_t cmd_id;
    uint16_t reserved;
    p2p_buf_t *pbuf;
} p2p_cmd_t;
typedef struct p2p_resp {
    uint16_t cmd_id;
    uint16_t reserved0;
    p2p_buf_t *pbuf;
    uint32_t num_resp_data;
    uint32_t reserved1[2];
} p2p_resp_t;
#define COMMAND_SEV_SYNC_STATUS 0x42u

_Static_assert(sizeof(p2p_buf_t) == 0x0c, "P2P buffer ABI");
_Static_assert(sizeof(p2p_cmd_t) == 0x08, "P2P request ABI");
_Static_assert(sizeof(p2p_resp_t) == 0x14, "P2P response ABI");
_Static_assert(offsetof(p2p_resp_t, pbuf) == 0x04, "P2P response buffer offset");
_Static_assert(offsetof(p2p_resp_t, num_resp_data) == 0x08, "P2P response count offset");
#endif

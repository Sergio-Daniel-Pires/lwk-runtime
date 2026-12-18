#ifndef LWK_IPC_PROTO_H
#define LWK_IPC_PROTO_H

#include <stdint.h>

/* Generic LWK device bridge protocol: Wine builtin driver <-> LWK runtime. */
#define LWK_IPC_MAGIC          0x314B574Cu /* 'LWK1' in little-endian memory */
#define LWK_IPC_VERSION        1u
#define LWK_IPC_MAX_PAYLOAD    (16u * 1024u * 1024u)

#define LWK_NT_SUCCESS                 0
#define LWK_NT_UNSUCCESSFUL            ((int32_t)0xC0000001u)
#define LWK_NT_NOT_IMPLEMENTED         ((int32_t)0xC0000002u)
#define LWK_NT_INFO_LENGTH_MISMATCH    ((int32_t)0xC0000004u)
#define LWK_NT_INVALID_DEVICE_REQUEST  ((int32_t)0xC0000010u)
#define LWK_NT_ACCESS_DENIED           ((int32_t)0xC0000022u)

enum lwk_ipc_op {
    LWK_IPC_OP_OPEN  = 1,
    LWK_IPC_OP_IOCTL = 2,
    LWK_IPC_OP_CLOSE = 3,
    LWK_IPC_OP_PING  = 4,
};

struct lwk_ipc_header {
    uint32_t magic;
    uint32_t op;
    int32_t  status;          /* NTSTATUS in response */
    uint32_t code;            /* IOCTL code */
    uint64_t handle;          /* device instance handle */
    uint32_t input_len;       /* request: bytes following this header */
    uint32_t output_len;      /* request: max output; response: bytes following */
    uint32_t bytes_returned;  /* response IoStatus.Information */
    uint32_t reserved;
};

/* Unixlib calls implemented by lwkdev.so and dispatched from lwkdev.sys. */
enum lwk_unix_func {
    LWK_UNIX_FUNC_OPEN = 0,
    LWK_UNIX_FUNC_IOCTL,
    LWK_UNIX_FUNC_CLOSE,
    LWK_UNIX_FUNC_PING,
    LWK_UNIX_FUNC_CONFIG,
    LWK_UNIX_FUNC_COUNT,
};

struct lwk_unix_open_params {
    uint64_t handle;
    int32_t  status;
    uint32_t reserved;
};

struct lwk_unix_ioctl_params {
    uint64_t handle;
    uint32_t code;
    int32_t  status;
    uint32_t input_len;
    uint32_t output_len;
    uint32_t bytes_returned;
    uint32_t reserved;
    const void *input;
    void *output;
};

struct lwk_unix_close_params {
    uint64_t handle;
    int32_t  status;
    uint32_t reserved;
};

struct lwk_unix_ping_params {
    int32_t status;
    uint32_t reserved;
};

struct lwk_unix_config_params {
    char device_name[128];
    char link_name[128];
    int32_t status;
    uint32_t reserved;
};

#endif /* LWK_IPC_PROTO_H */

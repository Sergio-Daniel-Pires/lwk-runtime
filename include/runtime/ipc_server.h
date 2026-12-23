#ifndef LWK_RUNTIME_IPC_SERVER_H
#define LWK_RUNTIME_IPC_SERVER_H

#include "lwk_ipc_proto.h"
#include "nt/ntdef.h"

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Shared AF_UNIX transport for the standalone lwk_ipc_server tool and the
 * post-DriverEntry device IPC endpoint.  The protocol framing lives in
 * lwk_ipc_proto.h; this module owns socket setup, full reads/writes, request
 * validation and the accept/dispatch loop.  Callers only implement the
 * operation table in LWK_IPC_HANDLER. */
typedef NTSTATUS (*LWK_IPC_HANDLER)(void* context,
                                    const struct lwk_ipc_header* request,
                                    const uint8_t* input, uint8_t* output,
                                    struct lwk_ipc_header* response);

int lwk_ipc_read_full(int fd, void* buffer, size_t length);
int lwk_ipc_write_full(int fd, const void* buffer, size_t length);
void lwk_ipc_init_header(struct lwk_ipc_header* header, uint32_t op);
int lwk_ipc_create_listener(const char* path, mode_t mode, int backlog);
int lwk_ipc_serve_client(int fd, LWK_IPC_HANDLER handler, void* context,
                         unsigned long* served);
int lwk_ipc_serve_listener(int listen_fd, LWK_IPC_HANDLER handler,
                           void* context, unsigned long max_requests,
                           volatile sig_atomic_t* stop_requested,
                           unsigned long* served);

#endif /* LWK_RUNTIME_IPC_SERVER_H */

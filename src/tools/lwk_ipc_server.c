#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "driver/driver_runtime.h"
#include "driver/log.h"
#include "lwk_ipc_proto.h"
#include "nt/ntdef.h"
#include "nt/runtime_event_trace.h"
#include "runtime/ipc_server.h"

static volatile sig_atomic_t stop_requested;

static void handle_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

static NTSTATUS dispatch_operation(void *context,
                                   const struct lwk_ipc_header *request,
                                   const uint8_t *input, uint8_t *output,
                                   struct lwk_ipc_header *response)
{
    DRIVER_RUNTIME *runtime = (DRIVER_RUNTIME *)context;
    ULONG bytes_returned = 0;
    NTSTATUS status = LWK_NT_NOT_IMPLEMENTED;

    switch (request->op) {
    case LWK_IPC_OP_PING:
        status = LWK_NT_SUCCESS;
        break;
    case LWK_IPC_OP_OPEN:
        /* The runtime currently owns one device object per loaded driver. */
        response->handle = 1;
        status = LWK_NT_SUCCESS;
        break;
    case LWK_IPC_OP_CLOSE:
        status = LWK_NT_SUCCESS;
        break;
    case LWK_IPC_OP_IOCTL:
        status = driver_runtime_device_io_control(
            runtime, request->code, (void *)input, request->input_len,
            output, request->output_len, &bytes_returned);
        response->bytes_returned = (uint32_t)bytes_returned;
        response->output_len = bytes_returned <= request->output_len
            ? (uint32_t)bytes_returned : request->output_len;
        break;
    default:
        break;
    }
    return status;
}

int main(int argc, char **argv)
{
    DRIVER_RUNTIME runtime;
    struct sigaction sa;
    unsigned long served = 0;

    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: %s <driver.sys> [socket_path]\n", argv[0]);
        return 2;
    }

    log_set_level(LOG_LEVEL_INFO);
    runtime_trace_init();

    memset(&runtime, 0, sizeof(runtime));
    NTSTATUS load_status = driver_runtime_load(&runtime, argv[1]);
    if (!NT_SUCCESS(load_status)) {
        fprintf(stderr, "driver_runtime_load(%s) failed: 0x%08X\n",
                argv[1], (unsigned)load_status);
        return 1;
    }
    fprintf(stderr, "lwk_ipc_server: driver loaded: %s\n", argv[1]);

    const char *socket_path = argc >= 3 ? argv[2] : "/tmp/lwk-ipc.sock";
    int listen_fd = lwk_ipc_create_listener(socket_path, 0600, 8);
    if (listen_fd < 0) {
        fprintf(stderr, "lwk_ipc_server: listen on %s failed: %s\n",
                socket_path, strerror(errno));
        driver_runtime_unload(&runtime);
        return 1;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    fprintf(stderr, "lwk_ipc_server: listening on %s\n", socket_path);
    fflush(stderr);

    if (lwk_ipc_serve_listener(listen_fd, dispatch_operation, &runtime, 0,
                               &stop_requested, &served) != 0)
        fprintf(stderr, "lwk_ipc_server: accept loop failed: %s\n",
                strerror(errno));

    close(listen_fd);
    unlink(socket_path);
    driver_runtime_unload(&runtime);
    return 0;
}

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "driver/driver_runtime.h"
#include "driver/log.h"
#include "lwk_ipc_proto.h"
#include "nt/ntdef.h"
#include "nt/runtime_event_trace.h"

static volatile sig_atomic_t stop_requested;

static void handle_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

static int read_full(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    while (len) {
        ssize_t n = read(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return len ? 0 : 1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 1;
}

static int write_full(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static void init_header(struct lwk_ipc_header *h, uint32_t op)
{
    memset(h, 0, sizeof(*h));
    h->magic = LWK_IPC_MAGIC;
    h->op = op;
}

static void handle_client(int fd, DRIVER_RUNTIME *runtime)
{
    for (;;) {
        struct lwk_ipc_header req;
        struct lwk_ipc_header resp;
        uint8_t *input = NULL;
        uint8_t *output = NULL;
        ULONG bytes_returned = 0;
        int rr = read_full(fd, &req, sizeof(req));
        if (rr <= 0) return;

        if (req.magic != LWK_IPC_MAGIC || req.op == 0 ||
            req.input_len > LWK_IPC_MAX_PAYLOAD ||
            req.output_len > LWK_IPC_MAX_PAYLOAD) {
            init_header(&resp, req.op);
            resp.status = LWK_NT_INVALID_DEVICE_REQUEST;
            (void)write_full(fd, &resp, sizeof(resp));
            return;
        }

        if (req.input_len) {
            input = (uint8_t *)malloc(req.input_len);
            if (!input) {
                init_header(&resp, req.op);
                resp.status = LWK_NT_UNSUCCESSFUL;
                (void)write_full(fd, &resp, sizeof(resp));
                return;
            }
            if (read_full(fd, input, req.input_len) <= 0) {
                free(input);
                return;
            }
        }

        init_header(&resp, req.op);
        resp.code = req.code;
        resp.handle = req.handle;

        switch (req.op) {
        case LWK_IPC_OP_PING:
            resp.status = LWK_NT_SUCCESS;
            break;
        case LWK_IPC_OP_OPEN:
            /* The runtime currently owns one device object per loaded driver. */
            resp.handle = 1;
            resp.status = LWK_NT_SUCCESS;
            break;
        case LWK_IPC_OP_CLOSE:
            resp.status = LWK_NT_SUCCESS;
            break;
        case LWK_IPC_OP_IOCTL:
            if (req.output_len) {
                output = (uint8_t *)calloc(1, req.output_len);
                if (!output) {
                    resp.status = LWK_NT_UNSUCCESSFUL;
                    break;
                }
            }
            resp.status = driver_runtime_device_io_control(
                runtime, req.code, input, req.input_len, output, req.output_len,
                &bytes_returned);
            resp.bytes_returned = (uint32_t)bytes_returned;
            if (bytes_returned <= req.output_len) {
                resp.output_len = (uint32_t)bytes_returned;
            } else {
                resp.output_len = req.output_len;
            }
            break;
        default:
            resp.status = LWK_NT_NOT_IMPLEMENTED;
            break;
        }

        if (write_full(fd, &resp, sizeof(resp)) < 0) {
            free(input);
            free(output);
            return;
        }
        if (resp.output_len && write_full(fd, output, resp.output_len) < 0) {
            free(input);
            free(output);
            return;
        }
        free(input);
        free(output);
    }
}

int main(int argc, char **argv)
{
    DRIVER_RUNTIME runtime;
    struct sockaddr_un addr;
    struct sigaction sa;
    int listen_fd;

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
    if (strlen(socket_path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "socket path too long: %s\n", socket_path);
        driver_runtime_unload(&runtime);
        return 1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);

    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        driver_runtime_unload(&runtime);
        return 1;
    }
    unlink(socket_path);
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(listen_fd);
        driver_runtime_unload(&runtime);
        return 1;
    }
    chmod(socket_path, 0600);
    if (listen(listen_fd, 8) < 0) {
        perror("listen");
        close(listen_fd);
        unlink(socket_path);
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

    while (!stop_requested) {
        struct pollfd pfd;
        int pr;
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        if (pr > 0 && (pfd.revents & POLLIN)) {
            int client_fd = accept(listen_fd, NULL, NULL);
            if (client_fd < 0) {
                if (errno == EINTR) continue;
                perror("accept");
                break;
            }
            handle_client(client_fd, &runtime);
            close(client_fd);
        }
    }

    close(listen_fd);
    unlink(socket_path);
    driver_runtime_unload(&runtime);
    return 0;
}

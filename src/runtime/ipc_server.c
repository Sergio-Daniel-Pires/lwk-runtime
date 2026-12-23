#include "runtime/ipc_server.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

int lwk_ipc_read_full(int fd, void* buffer, size_t length) {
    uint8_t* cursor = (uint8_t*)buffer;
    while (length) {
        ssize_t n = read(fd, cursor, length);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return length ? 0 : 1;
        cursor += (size_t)n;
        length -= (size_t)n;
    }
    return 1;
}

int lwk_ipc_write_full(int fd, const void* buffer, size_t length) {
    const uint8_t* cursor = (const uint8_t*)buffer;
    while (length) {
        ssize_t n = write(fd, cursor, length);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        cursor += (size_t)n;
        length -= (size_t)n;
    }
    return 0;
}

void lwk_ipc_init_header(struct lwk_ipc_header* header, uint32_t op) {
    memset(header, 0, sizeof(*header));
    header->magic = LWK_IPC_MAGIC;
    header->op = op;
}

int lwk_ipc_create_listener(const char* path, mode_t mode, int backlog) {
    if (!path || !*path) {
        errno = EINVAL;
        return -1;
    }
    struct sockaddr_un addr;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    unlink(path);
    if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
        listen(listen_fd, backlog) != 0) {
        int saved = errno;
        close(listen_fd);
        unlink(path);
        errno = saved;
        return -1;
    }
    (void)chmod(path, mode);
    return listen_fd;
}

static int read_request(int fd, struct lwk_ipc_header* request,
                        uint8_t** input_out, uint8_t** output_out,
                        struct lwk_ipc_header* response) {
    memset(request, 0, sizeof(*request));
    int rr = lwk_ipc_read_full(fd, request, sizeof(*request));
    if (rr <= 0) return rr;
    lwk_ipc_init_header(response, request->op);
    response->code = request->code;
    response->handle = request->handle;
    if (request->magic != LWK_IPC_MAGIC || request->op == 0 ||
        request->input_len > LWK_IPC_MAX_PAYLOAD ||
        request->output_len > LWK_IPC_MAX_PAYLOAD) {
        response->status = LWK_NT_INVALID_DEVICE_REQUEST;
        return 2; /* invalid header: reply once, then close */
    }
    if (request->input_len) {
        uint8_t* input = (uint8_t*)malloc(request->input_len);
        if (!input) {
            response->status = LWK_NT_UNSUCCESSFUL;
            return 2;
        }
        if (lwk_ipc_read_full(fd, input, request->input_len) <= 0) {
            free(input);
            return 0;
        }
        *input_out = input;
    }
    if (request->output_len) {
        uint8_t* output = (uint8_t*)calloc(1, request->output_len);
        if (!output) {
            free(*input_out);
            *input_out = NULL;
            response->status = LWK_NT_UNSUCCESSFUL;
            return 2;
        }
        *output_out = output;
    }
    return 1;
}

int lwk_ipc_serve_client(int fd, LWK_IPC_HANDLER handler, void* context,
                         unsigned long* served) {
    for (;;) {
        struct lwk_ipc_header request;
        struct lwk_ipc_header response;
        uint8_t* input = NULL;
        uint8_t* output = NULL;
        int rr = read_request(fd, &request, &input, &output, &response);
        if (rr <= 0) {
            free(input);
            free(output);
            return rr == 0 ? 1 : -1;
        }
        if (rr == 2) {
            (void)lwk_ipc_write_full(fd, &response, sizeof(response));
            free(input);
            free(output);
            if (served) ++(*served);
            return 0;
        }
        response.status = (int32_t)handler(context, &request, input, output,
                                           &response);
        if (response.output_len > request.output_len)
            response.output_len = request.output_len;
        if (lwk_ipc_write_full(fd, &response, sizeof(response)) < 0 ||
            (response.output_len &&
             lwk_ipc_write_full(fd, output, response.output_len) < 0)) {
            free(input);
            free(output);
            return -1;
        }
        free(input);
        free(output);
        if (served) ++(*served);
    }
}

int lwk_ipc_serve_listener(int listen_fd, LWK_IPC_HANDLER handler,
                           void* context, unsigned long max_requests,
                           volatile sig_atomic_t* stop_requested,
                           unsigned long* served) {
    int stop = 0;
    while (!stop) {
        int client_fd;
        if (stop_requested) {
            struct pollfd pfd = { .fd = listen_fd, .events = POLLIN };
            int pr = poll(&pfd, 1, 200);
            if (pr < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            if (pr == 0) {
                if (*stop_requested) break;
                continue;
            }
        }
        client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        (void)lwk_ipc_serve_client(client_fd, handler, context, served);
        close(client_fd);
        if (max_requests && served && *served >= max_requests) stop = 1;
        if (stop_requested && *stop_requested) stop = 1;
    }
    return 0;
}

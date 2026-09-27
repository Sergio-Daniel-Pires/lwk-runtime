#ifndef LWK_RUNTIME_HOST_STACKS_H
#define LWK_RUNTIME_HOST_STACKS_H

#include <stdbool.h>
#include <stddef.h>

#ifndef _WIN32
#include <signal.h>
#endif

typedef struct _LWK_HOST_SIGNAL_STACK {
#ifndef _WIN32
    void* mapping;
    size_t mapping_size;
    void* base;
    size_t size;
    stack_t previous;
#else
    void* mapping;
    size_t mapping_size;
    void* base;
    size_t size;
#endif
    bool installed;
} LWK_HOST_SIGNAL_STACK;

typedef struct {
    void* mapping;
    size_t mapping_size;
    void* base;
    size_t size;
    bool live;
} LWK_HOST_STACK;

int lwk_host_stack_create(LWK_HOST_STACK* stack, size_t usable_size);
int lwk_host_stack_destroy(LWK_HOST_STACK* stack);

int lwk_host_signal_stack_install(LWK_HOST_SIGNAL_STACK* stack);
int lwk_host_signal_stack_uninstall(LWK_HOST_SIGNAL_STACK* stack);

#endif

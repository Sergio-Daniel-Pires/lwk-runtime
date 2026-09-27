#include "runtime/host_stacks.h"

#ifndef _WIN32

#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif

#define LWK_HOST_SIGNAL_STACK_SIZE (1u << 20)

int lwk_host_stack_create(LWK_HOST_STACK* stack, size_t usable_size) {
    if (!stack || stack->live || !usable_size) return -1;
    const long page_value = sysconf(_SC_PAGESIZE);
    if (page_value <= 0) return -1;
    const size_t page = (size_t)page_value;
    if (usable_size > SIZE_MAX - (2 * page)) return -1;
    usable_size = (usable_size + page - 1) & ~(page - 1);
    const size_t total = usable_size + 2 * page;
    void* mapping = mmap(NULL, total, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return -1;
    void* base = (uint8_t*)mapping + page;
    if (mprotect(base, usable_size, PROT_READ | PROT_WRITE) != 0) {
        munmap(mapping, total);
        return -1;
    }
    stack->mapping = mapping;
    stack->mapping_size = total;
    stack->base = base;
    stack->size = usable_size;
    stack->live = true;
    return 0;
}

int lwk_host_stack_destroy(LWK_HOST_STACK* stack) {
    if (!stack) return -1;
    int result = 0;
    if (stack->live && stack->mapping)
        result = munmap(stack->mapping, stack->mapping_size);
    memset(stack, 0, sizeof(*stack));
    return result;
}

int lwk_host_signal_stack_install(LWK_HOST_SIGNAL_STACK* stack) {
    if (!stack || stack->installed) return -1;

    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return -1;
    const size_t page = (size_t)page_size;
    const size_t total = LWK_HOST_SIGNAL_STACK_SIZE + 2 * page;
    void* mapping = mmap(NULL, total, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return -1;

    void* base = (uint8_t*)mapping + page;
    if (mprotect(base, LWK_HOST_SIGNAL_STACK_SIZE,
                 PROT_READ | PROT_WRITE) != 0) {
        munmap(mapping, total);
        return -1;
    }

    stack_t signal_stack;
    memset(&signal_stack, 0, sizeof(signal_stack));
    signal_stack.ss_sp = base;
    signal_stack.ss_size = LWK_HOST_SIGNAL_STACK_SIZE;
    if (sigaltstack(&signal_stack, &stack->previous) != 0) {
        munmap(mapping, total);
        return -1;
    }

    stack->mapping = mapping;
    stack->mapping_size = total;
    stack->base = base;
    stack->size = LWK_HOST_SIGNAL_STACK_SIZE;
    stack->installed = true;
    return 0;
}

int lwk_host_signal_stack_uninstall(LWK_HOST_SIGNAL_STACK* stack) {
    if (!stack || !stack->installed) return 0;

    if (sigaltstack(&stack->previous, NULL) != 0) return -1;
    int result = munmap(stack->mapping, stack->mapping_size);
    memset(stack, 0, sizeof(*stack));
    return result;
}

#else

int lwk_host_signal_stack_install(LWK_HOST_SIGNAL_STACK* stack) {
    (void)stack;
    return -1;
}

int lwk_host_signal_stack_uninstall(LWK_HOST_SIGNAL_STACK* stack) {
    (void)stack;
    return 0;
}

#endif

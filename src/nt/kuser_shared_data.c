#define _GNU_SOURCE

#include "nt/kuser_shared_data.h"
#include "driver/log.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static void* g_kuser_page = NULL;
static size_t g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

static void runtime_fill_kuser_shared_data(uint8_t* page) {
    memset(page, 0, KUSER_SHARED_DATA_SIZE);

    *(uint32_t*)(page + 0x000) = 0;
    *(uint32_t*)(page + 0x004) = 0;
    *(uint64_t*)(page + 0x008) = 0;
    *(uint64_t*)(page + 0x014) = 0;

    *(uint32_t*)(page + 0x026C) = 10;
    *(uint32_t*)(page + 0x0270) = 0;
    *(uint32_t*)(page + 0x02D4) = 19045;
}

int runtime_map_kuser_shared_data(void) {
    if (g_kuser_page != NULL) {
        return KUSER_SHARED_DATA_MAP_ALREADY_MAPPED;
    }

    void* desired = (void*)(uintptr_t)KUSER_SHARED_DATA_ADDRESS;

    void* mapped = mmap(
        desired,
        KUSER_SHARED_DATA_SIZE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
        -1,
        0
    );

    if (mapped == MAP_FAILED) {
        int saved_errno = errno;

        LOG_WARN("Failed to map modeled KUSER_SHARED_DATA at %p: %s",
                 desired, strerror(saved_errno));

        if (saved_errno == ENOMEM ||
            saved_errno == EPERM ||
            saved_errno == EINVAL) {
            return KUSER_SHARED_DATA_MAP_UNSUPPORTED;
        }

        return KUSER_SHARED_DATA_MAP_FAILED;
    }

    if (mapped != desired) {
        LOG_WARN("KUSER_SHARED_DATA mapped at unexpected address %p, expected %p",
                 mapped, desired);

        munmap(mapped, KUSER_SHARED_DATA_SIZE);
        return KUSER_SHARED_DATA_MAP_FAILED;
    }

    g_kuser_page = mapped;
    g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

    runtime_fill_kuser_shared_data((uint8_t*)g_kuser_page);

    LOG_INFO("Mapped modeled KUSER_SHARED_DATA at %p (%lu bytes)",
             g_kuser_page,
             (unsigned long)g_kuser_page_size);

    return KUSER_SHARED_DATA_MAP_OK;
}

void runtime_unmap_kuser_shared_data(void) {
    if (!g_kuser_page) {
        return;
    }

    void* old_page = g_kuser_page;

    munmap(g_kuser_page, g_kuser_page_size);

    g_kuser_page = NULL;
    g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

    LOG_INFO("Unmapped modeled KUSER_SHARED_DATA at %p", old_page);
}

int runtime_kuser_shared_data_is_mapped(void) {
    return g_kuser_page != NULL;
}

void* runtime_kuser_shared_data_address(void) {
    return g_kuser_page;
}

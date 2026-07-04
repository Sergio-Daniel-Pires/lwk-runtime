#define _GNU_SOURCE

#include "nt/kuser_shared_data.h"
#include "driver/log.h"
#include "nt/structured_log.h"
#include "runtime/memory_region.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#else
#include <windows.h>
#endif
#include "nt/platform/platform.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static void* g_kuser_page = NULL;
static size_t g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

static void runtime_register_kuser_shared_data_region(void) {
    if (!g_kuser_page) return;

    lwk_mem_region_remove(KUSER_SHARED_DATA_ADDRESS);
    lwk_mem_region_remove(KUSER_SHARED_DATA_USER_ADDRESS);

    lwk_memory_region_t reg = {
        .guest_base = KUSER_SHARED_DATA_ADDRESS,
        .size = KUSER_SHARED_DATA_SIZE,
        .host_base = g_kuser_page,
        .perms = MEM_PERM_READ,
        .kind = MEM_KUSER,
        .name = "kuser_shared_data",
    };
    if (lwk_mem_region_add(&reg) != 0) {
        LOG_WARN("Failed to register KUSER_SHARED_DATA translation region");
    }

    reg.guest_base = KUSER_SHARED_DATA_USER_ADDRESS;
    reg.name = "kuser_shared_data_user";
    if (lwk_mem_region_add(&reg) != 0) {
        LOG_WARN("Failed to register KUSER_SHARED_DATA user alias");
    }
}

static void runtime_fill_kuser_shared_data(uint8_t* page) {
    memset(page, 0, KUSER_SHARED_DATA_SIZE);

    const char* profile = getenv("LWK_KUSER_PROFILE");
    int realistic = (profile && strcmp(profile, "realistic") == 0);
    int fixed_cookie = getenv("LWK_KUSER_FIXED_COOKIE") && atoi(getenv("LWK_KUSER_FIXED_COOKIE"));
    int fixed_time = getenv("LWK_KUSER_FIXED_TIME") && atoi(getenv("LWK_KUSER_FIXED_TIME"));

    struct timespec ts_real, ts_mono;
    clock_gettime(CLOCK_REALTIME, &ts_real);
    clock_gettime(CLOCK_MONOTONIC, &ts_mono);

    // Windows FILETIME: 100ns intervals since 1601-01-01
    #define EPOCH_OFFSET_SEC 11644473600ULL
    #define NS100_PER_SEC   10000000ULL

    int64_t system_time, interrupt_time;
    uint32_t tick_count;

    if (fixed_time) {
        // Fixed Windows 10 era timestamp: 2026-01-01 00:00:00 UTC
        system_time = ((int64_t)(1973289600 + EPOCH_OFFSET_SEC)) * NS100_PER_SEC;
        interrupt_time = (int64_t)3600 * NS100_PER_SEC; // 1 hour uptime
        tick_count = 3600000; // 1 hour in ms
    } else if (getenv("LWK_KUSER_TICK_FAST")) {
        // Fast-forward: 30 days uptime to break time-based init polls
        system_time = ((int64_t)time(NULL) + 86400*30 + EPOCH_OFFSET_SEC) * NS100_PER_SEC;
        interrupt_time = (int64_t)86400 * 30 * NS100_PER_SEC;
        tick_count = 86400 * 30 * 1000;
    } else {
        system_time = ((int64_t)ts_real.tv_sec + EPOCH_OFFSET_SEC) * NS100_PER_SEC
                     + ts_real.tv_nsec / 100;
        interrupt_time = (int64_t)ts_mono.tv_sec * NS100_PER_SEC
                        + ts_mono.tv_nsec / 100;
        tick_count = (uint32_t)(ts_mono.tv_sec * 1000 + ts_mono.tv_nsec / 1000000);
    }

    // 0x000: TickCount (ULONG) — milliseconds since boot
    *(uint32_t*)(page + 0x000) = tick_count;

    // 0x008: InterruptTime (KSYSTEM_TIME = ULONGLONG)
    *(uint64_t*)(page + 0x008) = (uint64_t)interrupt_time;

    // 0x014: SystemTime (ULONGLONG)
    *(uint64_t*)(page + 0x014) = (uint64_t)system_time;

    // 0x030: SharedSystemTime / alternate SystemTime (ULONGLONG)
    *(uint64_t*)(page + 0x030) = (uint64_t)system_time;

    // 0x260: Cookie (security cookie)
    // Use fixed value if requested, otherwise coherent with SystemTime
    if (fixed_cookie) {
        *(uint64_t*)(page + 0x260) = 0x123456789ABCDEF0ULL;
    } else {
        *(uint64_t*)(page + 0x260) = (uint64_t)system_time ^ 0x0123456789ABCDEFULL;
    }

    // 0x26C: NtMajorVersion (Windows 10 = 10)
    *(uint32_t*)(page + 0x026C) = 10;

    // 0x270: NtMinorVersion (Windows 10 = 0)
    *(uint32_t*)(page + 0x0270) = 0;

    // 0x2D4: NtBuildNumber (Win10 22H2 = 19045)
    *(uint32_t*)(page + 0x02D4) = 19045;

    // 0x320: field read by vgk early on Windows (unknown exact semantic here)
    // Provide a stable synthetic value to avoid uninitialized reads.
    *(uint64_t*)(page + 0x0320) = (uint64_t)interrupt_time;

    LOG_INFO("KUSER fill: SystemTime=%016lx SharedTime=%016lx Interrupt=%016lx Tick=%u Build=%u",
             (unsigned long)*(uint64_t*)(page + 0x014),
             (unsigned long)*(uint64_t*)(page + 0x030),
             (unsigned long)*(uint64_t*)(page + 0x008),
             *(uint32_t*)(page + 0x000),
             *(uint32_t*)(page + 0x02D4));
}

int lwk_kuser_shared_data_init(void) {
    if (g_kuser_page != NULL) {
        return KUSER_SHARED_DATA_MAP_ALREADY_MAPPED;
    }

    lwk_structured_emit("KUSER_INIT", NULL);

#ifdef _WIN32
    void* desired = (void*)(uintptr_t)KUSER_SHARED_DATA_ADDRESS;

    // Attempt to map the real KUSER address on Windows.
    void* base = VirtualAlloc(
        desired,
        (SIZE_T)KUSER_SHARED_DATA_SIZE,
        MEM_RESERVE | MEM_COMMIT,
        PAGE_READWRITE);

    if (base == NULL) {
        DWORD err = GetLastError();
        LOG_WARN("VirtualAlloc fixed KUSER at %p failed: GetLastError=%lu", desired, (unsigned long)err);

        {
            char kv[256];
            snprintf(kv, sizeof(kv), "\"desired\":\"0x%llx\",\"winerr\":%lu",
                     (unsigned long long)(uintptr_t)desired, (unsigned long)err);
            lwk_structured_emit("KUSER_FIXED_MAP_FAIL", kv);
        }

        // Fallback: shadow KUSER at arbitrary address (requires patching absolute refs).
        int rc = runtime_map_kuser_shared_data_low();
        if (rc < 0) {
            return rc;
        }

        if (lwk_vm_protect(g_kuser_page, (SIZE_T)KUSER_SHARED_DATA_SIZE, PROT_READ) != 0) {
            LOG_WARN("VirtualProtect(READONLY) on shadow KUSER failed: GetLastError=%lu",
                     (unsigned long)GetLastError());
        }

        LOG_INFO("KUSER init: using shadow page at %p", g_kuser_page);

        {
            char kv2[256];
            snprintf(kv2, sizeof(kv2), "\"shadow\":\"0x%llx\",\"size\":%lu",
                     (unsigned long long)(uintptr_t)g_kuser_page,
                     (unsigned long)KUSER_SHARED_DATA_SIZE);
            lwk_structured_emit("KUSER_SHADOW_MAP", kv2);
        }
        return KUSER_SHARED_DATA_MAP_UNSUPPORTED;
    }

    if (base != desired) {
        LOG_WARN("VirtualAlloc returned unexpected address %p (expected %p)", base, desired);
        VirtualFree(base, 0, MEM_RELEASE);
        return KUSER_SHARED_DATA_MAP_FAILED;
    }

    g_kuser_page = base;
    g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

    runtime_fill_kuser_shared_data((uint8_t*)g_kuser_page);
    runtime_register_kuser_shared_data_region();

    if (lwk_vm_protect(g_kuser_page, (SIZE_T)KUSER_SHARED_DATA_SIZE, PROT_READ) != 0) {
        LOG_WARN("VirtualProtect(READONLY) on fixed KUSER failed: GetLastError=%lu",
                 (unsigned long)GetLastError());
    }

    LOG_INFO("KUSER init: mapped at fixed address %p (%lu bytes)",
             g_kuser_page, (unsigned long)g_kuser_page_size);

    {
        char kv3[256];
        snprintf(kv3, sizeof(kv3), "\"fixed\":true,\"base\":\"0x%llx\",\"size\":%lu",
                 (unsigned long long)(uintptr_t)g_kuser_page,
                 (unsigned long)g_kuser_page_size);
        lwk_structured_emit("KUSER_FIXED_MAP_OK", kv3);
    }
    return KUSER_SHARED_DATA_MAP_OK;
#else
    // On POSIX, keep existing behavior.
    int rc = runtime_map_kuser_shared_data();
    if (rc != KUSER_SHARED_DATA_MAP_OK && rc != KUSER_SHARED_DATA_MAP_ALREADY_MAPPED) return rc;

    // Best-effort: protect read-only after init.
    if (mprotect(g_kuser_page, KUSER_SHARED_DATA_SIZE, PROT_READ) != 0) {
        LOG_WARN("mprotect(PROT_READ) on KUSER_SHARED_DATA failed: %s", strerror(errno));
    }

    return rc;
#endif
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
    runtime_register_kuser_shared_data_region();

    LOG_INFO("Mapped modeled KUSER_SHARED_DATA at %p (%lu bytes)",
             g_kuser_page,
             (unsigned long)g_kuser_page_size);

    return KUSER_SHARED_DATA_MAP_OK;
}

int runtime_map_kuser_shared_data_low(void) {
    if (g_kuser_page != NULL) {
        return KUSER_SHARED_DATA_MAP_ALREADY_MAPPED;
    }

    void* mapped = mmap(
        NULL,
        KUSER_SHARED_DATA_SIZE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0
    );

    if (mapped == MAP_FAILED) {
        int saved_errno = errno;

        LOG_WARN("Failed to map low modeled KUSER_SHARED_DATA: %s",
                 strerror(saved_errno));

        return KUSER_SHARED_DATA_MAP_FAILED;
    }

    g_kuser_page = mapped;
    g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

    runtime_fill_kuser_shared_data((uint8_t*)g_kuser_page);

    LOG_INFO("Mapped low modeled KUSER_SHARED_DATA at %p (%lu bytes)",
             g_kuser_page,
             (unsigned long)g_kuser_page_size);

    return KUSER_SHARED_DATA_MAP_OK;
}

void runtime_unmap_kuser_shared_data(void) {
    if (!g_kuser_page) {
        return;
    }

    void* old_page = g_kuser_page;

    lwk_mem_region_remove(KUSER_SHARED_DATA_ADDRESS);
    lwk_mem_region_remove(KUSER_SHARED_DATA_USER_ADDRESS);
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

int runtime_patch_kuser_shared_data_references(void* image_base, size_t image_size) {
    if (!image_base || image_size < sizeof(uint64_t)) {
        LOG_WARN("Cannot patch KUSER_SHARED_DATA references: invalid image");
        return -1;
    }

    if (!g_kuser_page) {
        LOG_WARN("Cannot patch KUSER_SHARED_DATA references: model page is not mapped");
        return -1;
    }

    uint8_t* base = (uint8_t*)image_base;

    uint64_t old_base = KUSER_SHARED_DATA_ADDRESS;
    uint64_t old_end  = KUSER_SHARED_DATA_ADDRESS + KUSER_SHARED_DATA_SIZE;
    uint64_t new_base = (uint64_t)(uintptr_t)g_kuser_page;

    int patched = 0;
    int patched_plain = 0;
    int patched_not_encoded = 0;

    // Scan byte-wise: constants may be unaligned in code.
    for (size_t off = 0; off + sizeof(uint64_t) <= image_size; off++) {
        uint64_t* slot = (uint64_t*)(base + off);
        uint64_t value = *slot;

        if (value >= old_base && value < old_end) {
            uint64_t delta = value - old_base;
            uint64_t replacement = new_base + delta;

            *slot = replacement;
            patched++;
            patched_plain++;
            continue;
        }

        uint64_t decoded = ~value;

        if (decoded >= old_base && decoded < old_end) {
            uint64_t delta = decoded - old_base;
            uint64_t replacement_decoded = new_base + delta;
            uint64_t replacement_encoded = ~replacement_decoded;

            *slot = replacement_encoded;
            patched++;
            patched_not_encoded++;
            continue;
        }
    }

    LOG_INFO("Patched %d KUSER_SHARED_DATA reference(s): %d plain, %d NOT-encoded",
             patched,
             patched_plain,
             patched_not_encoded);

    {
        char kv[256];
        snprintf(kv, sizeof(kv), "\"patched\":%d,\"plain\":%d,\"not_encoded\":%d,\"new_base\":\"0x%llx\"",
                 patched, patched_plain, patched_not_encoded,
                 (unsigned long long)(uintptr_t)g_kuser_page);
        lwk_structured_emit("KUSER_PATCH_REFERENCE", kv);
    }

    return patched;
}


#include "nt/kuser_shared_data.h"
#include "nt/system_stubs.h"
#include "nt/determinism.h"
#include "runtime/address_space.h"
#include "driver/log.h"

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <wchar.h>
#endif
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif
#include "nt/platform/platform.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static void* g_kuser_page = NULL;
static size_t g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

typedef struct {
    int initialized;
    int fixed_cookie;
    int fixed_time;
    int tick_fast;
    char system_root[300];
} kuser_env_config_t;

static kuser_env_config_t g_kuser_env;

typedef struct {
    int64_t system_time;
    int64_t interrupt_time;
    uint64_t uptime_ms;
} LWK_TIME_SNAPSHOT;

static LWK_TIME_SNAPSHOT capture_time_snapshot(void) {
    LWK_TIME_SNAPSHOT snapshot = {0};
    struct timespec realtime;
    struct timespec monotonic;
    clock_gettime(CLOCK_REALTIME, &realtime);
    clock_gettime(CLOCK_MONOTONIC, &monotonic);
    snapshot.system_time = ((int64_t)realtime.tv_sec + 11644473600LL) * 10000000LL
                         + realtime.tv_nsec / 100;
    snapshot.interrupt_time = (int64_t)monotonic.tv_sec * 10000000LL
                            + monotonic.tv_nsec / 100;
    snapshot.uptime_ms = (uint64_t)monotonic.tv_sec * 1000
                       + (uint64_t)monotonic.tv_nsec / 1000000;
    return snapshot;
}

static int kuser_fidelity_enabled(void) {
    const char* v = getenv("LWK_KUSER_FIDELITY");
    return v && *v && strcmp(v, "0") != 0;
}

static uint64_t current_qpc_100ns(void) {
    uint64_t freq = 0, counter = 0;
    if (lwk_det_try_perf_counter(&freq, &counter))
        return counter;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)ts.tv_nsec / 100ULL;
}

static void write_kuser_qpc_baseline(uint8_t* page) {
    uint64_t freq = 0;
    memcpy(&freq, page + 0x300, sizeof(freq));
    if (!freq) freq = 10000000ULL;
    uint64_t qpc = current_qpc_100ns();
    /* KeQuerySystemTimePrecise computes:
     * base + high64(((qpc - baseline) << shift) * increment).
     * With shift=1 and increment = (10MHz/frequency) * 2^63 this advances
     * 100 ns per QPC tick when frequency is 10 MHz. */
    uint64_t inc = (uint64_t)(((__uint128_t)10000000ULL << 63) / freq);
    if (!inc) inc = UINT64_C(0x8000000000000000);
    memcpy(page + 0x348, &qpc, sizeof(qpc)); /* BaselineSystemTimeQpc */
    memcpy(page + 0x350, &qpc, sizeof(qpc)); /* BaselineInterruptTimeQpc */
    memcpy(page + 0x358, &inc, sizeof(inc)); /* QpcSystemTimeIncrement */
    memcpy(page + 0x360, &inc, sizeof(inc)); /* QpcInterruptTimeIncrement */
    page[0x368] = 1; /* QpcSystemTimeIncrementShift */
    page[0x369] = 1; /* QpcInterruptTimeIncrementShift */
}

/* KSYSTEM_TIME is three ULONGs (LowPart, High1Time, High2Time) with
 * High1Time == High2Time so readers can retry torn updates. */
static void write_ksystem_time(uint8_t* page, size_t off, uint64_t value) {
    uint32_t lo = (uint32_t)(value & 0xFFFFFFFFULL);
    uint32_t hi = (uint32_t)(value >> 32);
    memcpy(page + off + 0, &lo, sizeof(lo));
    memcpy(page + off + 4, &hi, sizeof(hi));
    memcpy(page + off + 8, &hi, sizeof(hi));
}

static void register_kuser_region(void) {
    (void)lwk_address_space_register(
        KUSER_SHARED_DATA_ADDRESS, g_kuser_page, KUSER_SHARED_DATA_SIZE,
        LWK_REGION_PERM_READ, LWK_REGION_KUSER, 0, NULL);
    (void)lwk_address_space_record_producer(
        KUSER_SHARED_DATA_ADDRESS, g_kuser_page, KUSER_SHARED_DATA_SIZE,
        LWK_REGION_KUSER, "KUSER_SHARED_DATA");
}

static void runtime_init_kuser_env_config(void) {
    if (g_kuser_env.initialized) return;
    g_kuser_env.initialized = 1;

    const char* v;
    v = getenv("LWK_KUSER_FIXED_COOKIE");
    g_kuser_env.fixed_cookie = (v && v[0] && atoi(v));
    v = getenv("LWK_KUSER_FIXED_TIME");
    g_kuser_env.fixed_time = (v && v[0] && atoi(v));
    v = getenv("LWK_KUSER_TICK_FAST");
    g_kuser_env.tick_fast = (v && v[0] && atoi(v));

    v = getenv("SystemRoot");
    if (v && v[0]) {
        snprintf(g_kuser_env.system_root, sizeof(g_kuser_env.system_root), "%s", v);
    } else {
        snprintf(g_kuser_env.system_root, sizeof(g_kuser_env.system_root), "C:\\Windows");
    }
}

static void runtime_fill_kuser_shared_data(uint8_t* page) {
    memset(page, 0, KUSER_SHARED_DATA_SIZE);

    runtime_init_kuser_env_config();
    int fixed_cookie = g_kuser_env.fixed_cookie;
    int fixed_time = g_kuser_env.fixed_time;
    const int determinism = lwk_determinism_enabled();

    // Windows FILETIME: 100ns intervals since 1601-01-01
    #define EPOCH_OFFSET_SEC 11644473600ULL
    #define NS100_PER_SEC   10000000ULL

    int64_t system_time, interrupt_time;
    uint64_t uptime_ms;

    uint32_t tick_count_multiplier = determinism
        ? lwk_det_tick_multiplier() : 0x0FA00000u;
    if (tick_count_multiplier == 0) tick_count_multiplier = 0x0FA00000u;

    if (determinism) {
        // The profile is the single source of truth for a differential run.
        system_time = lwk_det_kuser_system_time_100ns();
        int64_t boot_time = lwk_det_boot_time_100ns();
        interrupt_time = system_time - boot_time;
        if (interrupt_time < 0) interrupt_time = 0;
        uptime_ms = (uint64_t)(interrupt_time / 10000);
    } else if (fixed_time) {
        // Fixed Windows 10 era timestamp: 2026-01-01 00:00:00 UTC
        system_time = ((int64_t)(1973289600 + EPOCH_OFFSET_SEC)) * NS100_PER_SEC;
        interrupt_time = (int64_t)3600 * NS100_PER_SEC; // 1 hour uptime
        uptime_ms = 3600000; // 1 hour in ms
    } else if (g_kuser_env.tick_fast) {
        // Fast-forward: 30 days uptime to break time-based init polls
        system_time = ((int64_t)time(NULL) + 86400*30 + EPOCH_OFFSET_SEC) * NS100_PER_SEC;
        interrupt_time = (int64_t)86400 * 30 * NS100_PER_SEC;
        uptime_ms = 86400ULL * 30 * 1000;
    } else {
        LWK_TIME_SNAPSHOT snapshot = capture_time_snapshot();
        system_time = snapshot.system_time;
        interrupt_time = snapshot.interrupt_time;
        uptime_ms = snapshot.uptime_ms;
    }

    if (getenv("LWK_KUSER_DIAG"))
        fprintf(stderr, "[KUSER_TIME] system_time=0x%016llX"
                        " interrupt_time=0x%016llX fixed=%d fast=%d\n",
                (unsigned long long)(uint64_t)system_time,
                (unsigned long long)(uint64_t)interrupt_time,
                fixed_time, g_kuser_env.tick_fast);

    /* TickCountQuad is the raw counter consumed with TickCountMultiplier.
       InterruptTime is in 100ns units, while TickCount is in milliseconds. */
    uint64_t tick_count_quad =
        (uint64_t)(((__uint128_t)uptime_ms << 24) / tick_count_multiplier);

    // 0x000: TickCountLowDeprecated — zero on modern Windows.
    *(uint32_t*)(page + 0x000) = 0;
    // 0x004: TickCountMultiplier (ULONG) — realistic Win10 value
    // InterruptTime = TickCount * Multiplier >> 24
    // Real Windows: ~0x0FA00000. We use a close power-of-2 for consistency.
    *(uint32_t*)(page + 0x004) = tick_count_multiplier;

    // 0x008: InterruptTime (KSYSTEM_TIME)
    write_ksystem_time(page, 0x008, (uint64_t)interrupt_time);

    // 0x014: SystemTime (KSYSTEM_TIME)
    write_ksystem_time(page, 0x014, (uint64_t)system_time);

    // 0x020: TimeZoneBias (KSYSTEM_TIME)
    {
        int64_t bias = 0;
        if (determinism) lwk_det_try_timezone_bias_100ns(&bias);
        write_ksystem_time(page, 0x020, (uint64_t)bias);
    }

    // 0x02C/0x02E: ImageNumberLow/High (IMAGE_FILE_MACHINE_AMD64)
    *(uint16_t*)(page + 0x02C) = 0x8664u;
    *(uint16_t*)(page + 0x02E) = 0x8664u;

    // 0x030: NtSystemRoot[260] (guest UTF-16)
    {
        const char* sysroot = g_kuser_env.system_root;
        for (int i = 0; sysroot[i] && i < 259; i++)
            ((uint16_t*)(page + 0x030))[i] = (uint16_t)(unsigned char)sysroot[i];
        ((uint16_t*)(page + 0x030))[strlen(sysroot)] = 0;
    }

    // 0x244: LargePageMinimum
    *(uint32_t*)(page + 0x244) = 0x200000u;

    // 0x2B4/0x2B8: deprecated address limits kept for layout identity.
    *(uint32_t*)(page + 0x2B4) = 0x7FFEFFFFu;
    *(uint32_t*)(page + 0x2B8) = 0x80000000u;

    // 0x260: NtBuildNumber — must agree with the mapped ntoskrnl image.
    *(uint32_t*)(page + 0x260) = lwk_profile_build_number();
    // 0x264: NtProductType (WinNt = 1)
    *(uint32_t*)(page + 0x264) = 1;
    // 0x268: ProductTypeIsValid = 1
    page[0x268] = 1;
    // 0x26A: NativeProcessorArchitecture (PROCESSOR_ARCHITECTURE_AMD64 = 9)
    *(uint16_t*)(page + 0x26A) = 9;
    // 0x26C: NtMajorVersion = 10
    *(uint32_t*)(page + 0x026C) = 10;
    // 0x270: NtMinorVersion = 0
    *(uint32_t*)(page + 0x0270) = 0;

    // 0x274: ProcessorFeatures[] (BOOLEAN per PF_* index), consistent
    // with the CPU model returned by lwk_cpuid_raptorlake().
    {
        uint8_t* pf = page + 0x0274;
        pf[2]  = 1; /* PF_COMPARE_EXCHANGE_DOUBLE */
        pf[3]  = 1; /* PF_MMX_INSTRUCTIONS_AVAILABLE */
        pf[6]  = 1; /* PF_XMMI_INSTRUCTIONS_AVAILABLE (SSE) */
        pf[8]  = 1; /* PF_RDTSC_INSTRUCTION_AVAILABLE */
        pf[9]  = 1; /* PF_PAE_ENABLED */
        pf[10] = 1; /* PF_XMMI64_INSTRUCTIONS_AVAILABLE (SSE2) */
        pf[11] = 1; /* PF_SSE_DAZ_MODE_AVAILABLE */
        pf[12] = 1; /* PF_NX_ENABLED */
        pf[13] = 1; /* PF_SSE3_INSTRUCTIONS_AVAILABLE */
        pf[14] = 1; /* PF_COMPARE_EXCHANGE128 (CMPXCHG16B) */
        pf[15] = 1; /* PF_COMPARE64_EXCHANGE128 */
        pf[17] = 1; /* PF_XSAVE_ENABLED */
        pf[22] = 1; /* PF_RDWRFSGSBASE_AVAILABLE */
        pf[23] = 1; /* PF_FASTFAIL_AVAILABLE */
        pf[32] = 1; /* PF_RDTSCP_INSTRUCTION_AVAILABLE */
        pf[36] = 1; /* PF_SSSE3_INSTRUCTIONS_AVAILABLE */
        pf[37] = 1; /* PF_SSE4_1_INSTRUCTIONS_AVAILABLE */
        pf[38] = 1; /* PF_SSE4_2_INSTRUCTIONS_AVAILABLE */
        pf[41] = 1; /* PF_SMEP_INSTRUCTIONS_AVAILABLE */
        pf[42] = 1; /* PF_SMEP_ENABLED */
        pf[28] = 1; /* PF_RDRAND_INSTRUCTION_AVAILABLE */
        pf[43] = 1; /* PF_BMI1_INSTRUCTIONS_AVAILABLE */
        pf[44] = 1; /* PF_BMI2_INSTRUCTIONS_AVAILABLE */
    }

    // 0x2D4: KdDebuggerEnabled (shared with the kernel debug environment)
    page[0x2D4] = KdDebuggerEnabled;
    // 0x2D6: CyclesPerYield — typical value
    *(uint16_t*)(page + 0x2D6) = 0x0064;

    // 0x2E8: NumberOfPhysicalPages (1024 MiB / 4 KiB? model uses 4 GiB)
    *(uint32_t*)(page + 0x2E8) = 0x100000u;

    // 0x2F8: TestRetInstruction — x64 uses 0xC3 (RET) in the low byte.
    *(uint64_t*)(page + 0x2F8) = 0xC3ULL;

    // 0x300: QpcFrequency — typically 10000000 (10 MHz)
    *(uint64_t*)(page + 0x300) = determinism
        ? lwk_det_perf_frequency() : 10000000;
    // 0x310: FullNumberOfPhysicalPages (same physical model)
    *(uint64_t*)(page + 0x310) = 0x100000ULL;

    // 0x320: TickCount (KSYSTEM_TIME) / TickCountQuad
    write_ksystem_time(page, 0x320, tick_count_quad);

    // 0x330: Cookie (security cookie)
    if (determinism) {
        *(uint32_t*)(page + 0x330) = lwk_det_security_cookie();
    } else if (fixed_cookie) {
        *(uint32_t*)(page + 0x330) = 0x12345678;
    } else {
        *(uint32_t*)(page + 0x330) = (uint32_t)(system_time ^ 0x01234567);
    }

    // 0x3C0: ActiveProcessorCount
    *(uint32_t*)(page + 0x3C0) = determinism
        ? lwk_det_processor_count() : 4;
    // 0x3C4: ActiveGroupCount
    page[0x3C4] = 1;

    /* Boot-time fields the kernel normally publishes.  Keep them coherent
     * with the CPUID model and the QPC clock.  Deterministic profiles pin the
     * comparison environment, so only override those when explicitly asked. */
    if (!determinism || kuser_fidelity_enabled()) {
        uint32_t procs = *(uint32_t*)(page + 0x3C0);
        if (!procs) procs = 1;
        uint32_t boot_id = 0x6F3A1C5Du;
        uint32_t suite_mask = 0x00000110u; /* single-user TS + terminal */
        uint32_t console_id = 1;
        uint16_t unparked = (uint16_t)(procs > 0xFFFFu ? 0xFFFFu : procs);
        memcpy(page + 0x2C4, &boot_id, sizeof(boot_id));
        memcpy(page + 0x2D0, &suite_mask, sizeof(suite_mask));
        memcpy(page + 0x2D8, &console_id, sizeof(console_id));
        memcpy(page + 0x36A, &unparked, sizeof(unparked));
        write_kuser_qpc_baseline(page);
        /* Minimal XSTATE_CONFIGURATION consistent with CPUID.0xD: x87,
         * SSE and AVX state are enabled; Size=0x340. */
        uint64_t enabled_features = 0x7ULL;
        uint32_t xstate_size = 0x340u;
        memcpy(page + 0x3D8, &enabled_features, sizeof(enabled_features));
        memcpy(page + 0x3E8, &xstate_size, sizeof(xstate_size));
        uint32_t rng_seed_version = 1;
        memcpy(page + 0x250, &rng_seed_version, sizeof(rng_seed_version));
    }

    LOG_INFO("KUSER fill: SysTime=%016lx Interrupt=%016lx TickCount=%016lx Mult=%08lx Build=%u det=%d",
             (unsigned long)(system_time),
             (unsigned long)interrupt_time,
             (unsigned long)*(uint64_t*)(page + 0x320),
             (unsigned long)*(uint32_t*)(page + 0x004),
             *(uint32_t*)(page + 0x260),
             determinism);
}

/* Functional (non-deterministic) Windows keeps the shared time/tick fields
 * moving on every clock interrupt.  Deterministic/pinned runs keep their
 * profile values untouched. */
void runtime_refresh_kuser_shared_data(void) {
    if (!g_kuser_page) return;
    runtime_init_kuser_env_config();
    if (lwk_determinism_enabled() || g_kuser_env.fixed_time ||
        g_kuser_env.tick_fast)
        return;
    uint8_t* page = (uint8_t*)g_kuser_page;
    uint32_t multiplier = 0;
    memcpy(&multiplier, page + 0x004, sizeof(multiplier));
    if (!multiplier) multiplier = 0x0FA00000u;
    LWK_TIME_SNAPSHOT snapshot = capture_time_snapshot();
    uint64_t tick_count_quad =
        (uint64_t)(((__uint128_t)snapshot.uptime_ms << 24) / multiplier);
    write_ksystem_time(page, 0x008, (uint64_t)snapshot.interrupt_time);
    write_ksystem_time(page, 0x014, (uint64_t)snapshot.system_time);
    write_ksystem_time(page, 0x320, tick_count_quad);
    write_kuser_qpc_baseline(page);
}

int runtime_map_kuser_shared_data(void) {
    if (g_kuser_page != NULL) {
        return KUSER_SHARED_DATA_MAP_ALREADY_MAPPED;
    }

    void* desired = (void*)(uintptr_t)KUSER_SHARED_DATA_ADDRESS;

    void* mapped = lwk_vm_map(
        desired,
        KUSER_SHARED_DATA_SIZE,
        LWK_VM_PROT_RW,
        LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_FIXED_NOREPLACE
    );

    if (!mapped) {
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

        lwk_vm_unmap(mapped, KUSER_SHARED_DATA_SIZE);
        return KUSER_SHARED_DATA_MAP_FAILED;
    }

    g_kuser_page = mapped;
    g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

    runtime_fill_kuser_shared_data((uint8_t*)g_kuser_page);
    register_kuser_region();

    LOG_INFO("Mapped modeled KUSER_SHARED_DATA at %p (%lu bytes)",
             g_kuser_page,
             (unsigned long)g_kuser_page_size);

    return KUSER_SHARED_DATA_MAP_OK;
}

int runtime_map_kuser_shared_data_low(void) {
    if (g_kuser_page != NULL) {
        return KUSER_SHARED_DATA_MAP_ALREADY_MAPPED;
    }

    /* The low user-mode alias lives at 0x7FFE0000 on Windows.  Map it at the
     * same host VA so direct native-mode accesses from guest code work; fall
     * back to a host-chosen address if that slot is unavailable. */
    void* mapped = lwk_vm_map(
        (void*)(uintptr_t)0x7FFE0000ULL,
        KUSER_SHARED_DATA_SIZE,
        LWK_VM_PROT_RW,
        LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_FIXED_NOREPLACE
    );

    if (!mapped) {
        int saved_errno = errno;

        LOG_WARN("Failed to map low modeled KUSER_SHARED_DATA at 0x7FFE0000: %s;"
                 " falling back to host-chosen address", strerror(saved_errno));

        mapped = lwk_vm_map(
            NULL,
            KUSER_SHARED_DATA_SIZE,
            LWK_VM_PROT_RW,
            LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON
        );
    }

    if (!mapped) {
        int saved_errno = errno;

        LOG_WARN("Failed to map low modeled KUSER_SHARED_DATA: %s",
                 strerror(saved_errno));

        return KUSER_SHARED_DATA_MAP_FAILED;
    }

    g_kuser_page = mapped;
    g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

    runtime_fill_kuser_shared_data((uint8_t*)g_kuser_page);
    register_kuser_region();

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
    (void)lwk_address_space_unregister(KUSER_SHARED_DATA_ADDRESS);

    lwk_vm_unmap(g_kuser_page, g_kuser_page_size);

    g_kuser_page = NULL;
    g_kuser_page_size = KUSER_SHARED_DATA_SIZE;

    LOG_INFO("Unmapped modeled KUSER_SHARED_DATA at %p", old_page);
}

int runtime_kuser_shared_data_is_mapped(void) {
    return g_kuser_page != NULL;
}

int lwk_kuser_shared_data_init(void) {
    if (runtime_map_kuser_shared_data() == 0) return 0;
    return runtime_map_kuser_shared_data_low();
}

void* runtime_kuser_shared_data_address(void) {
    return g_kuser_page;
}

void* runtime_kuser_translate(uint64_t guest_address, size_t size) {
    if (guest_address >= KUSER_SHARED_DATA_ADDRESS &&
        guest_address < KUSER_SHARED_DATA_ADDRESS + KUSER_SHARED_DATA_SIZE)
        runtime_refresh_kuser_shared_data();
    return lwk_address_space_translate_read(guest_address, size);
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

    return patched;
}

#ifndef _WIN32
#include "runtime/lwk_runtime_internal.h"
#include "runtime/trace_state.h"



KUSER_STEP_POINT g_kuser_step_points[2] = {
    {0x2F7D0A4, "mov r8,[rax+rcx]", 0, 0, 0, 0, 0},
    {0x2F7D7F7, "mov r9d,[r8]",     0, 0, 0, 0, 0},
};


void capture_kuser_step(const GPR_SNAPSHOT* regs) {
    uintptr_t offset = regs->rip - g_image_base;
    for (unsigned i = 0; i < sizeof(g_kuser_step_points) / sizeof(g_kuser_step_points[0]); ++i) {
        KUSER_STEP_POINT* point = &g_kuser_step_points[i];
        if (offset != point->offset) continue;

        uint64_t ea = 0;
        if (i == 0) ea = regs->gpr[0] + regs->gpr[1];
        else ea = regs->gpr[8];
        point->hits++;
        point->last_ea = ea;
        point->last_rax = regs->gpr[0];
        point->last_r10 = regs->gpr[10];
        point->last_r14 = regs->gpr[14];
        fprintf(stderr,
                "[KUSER_STEP] rip=image+0x%lX ins=%s hit=%u guest_ea=0x%016" PRIX64
                " RAX=0x%016" PRIX64 " R10=0x%016" PRIX64
                " R14=0x%016" PRIX64 "\n",
                (unsigned long)point->offset, point->name, point->hits,
                point->last_ea, point->last_rax, point->last_r10, point->last_r14);
    }
}


void apply_kuser_mutations(void) {
    uint8_t* page = (uint8_t*)runtime_kuser_shared_data_address();
    if (!page) return;
    const char* value = getenv("LWK_MUT_KUSER_320");
    if (value && *value) {
        uint64_t v = strtoull(value, NULL, 0);
        memcpy(page + 0x320, &v, sizeof(v));
        fprintf(stderr, "[KUSER_MUTATION] offset=0x320 value=0x%016" PRIX64 "\n", v);
    }
    value = getenv("LWK_MUT_KUSER_004");
    if (value && *value) {
        uint32_t v = (uint32_t)strtoul(value, NULL, 0);
        memcpy(page + 0x004, &v, sizeof(v));
        fprintf(stderr, "[KUSER_MUTATION] offset=0x004 value=0x%08" PRIX32 "\n", v);
    }
}

#endif /* !_WIN32 */

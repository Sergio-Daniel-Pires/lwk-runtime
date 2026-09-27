#include "nt/thread_environment.h"
#include <string.h>

typedef struct _LWK_THREAD_ENV {
    LWK_THREAD_CONTEXT context;
} LWK_THREAD_ENV;

static __thread LWK_THREAD_ENV g_thread_env = {
    .context = { .irql = 0, .previous_mode_valid = 0,
                 .previous_mode = KernelMode, .system_thread = 1 },
};

LWK_THREAD_CONTEXT* lwk_current_thread_context(void) {
    return &g_thread_env.context;
}

void lwk_bind_thread_context(const LWK_THREAD_CONTEXT* context) {
    if (context) g_thread_env.context = *context;
}

void lwk_bind_driver_entry_thread_profile(uint8_t irql, int previous_mode_valid,
                                          KPROCESSOR_MODE previous_mode,
                                          uint64_t gs18, uint64_t gs28,
                                          uint64_t gs30, uint64_t gs60,
                                          uint64_t gs188) {
    LWK_THREAD_CONTEXT* ctx = &g_thread_env.context;
    ctx->irql = irql;
    ctx->previous_mode_valid = previous_mode_valid;
    ctx->previous_mode = previous_mode;
    ctx->gs18 = gs18;
    ctx->gs28 = gs28;
    ctx->gs30 = gs30;
    ctx->gs60 = gs60;
    ctx->gs188 = gs188;
}

uint64_t lwk_current_gs_field(unsigned offset) {
    switch (offset) {
        case 0x18: return g_thread_env.context.gs18;
        case 0x28: return g_thread_env.context.gs28;
        case 0x30: return g_thread_env.context.gs30;
        case 0x60: return g_thread_env.context.gs60;
        case 0x188: return g_thread_env.context.gs188;
        default: return 0;
    }
}

void lwk_set_current_irql(uint8_t irql) {
    g_thread_env.context.irql = irql;
}

uint8_t lwk_get_current_irql(void) {
    return g_thread_env.context.irql;
}

KPROCESSOR_MODE runtime_get_previous_mode(void) {
    return g_thread_env.context.previous_mode_valid
        ? g_thread_env.context.previous_mode : KernelMode;
}

void runtime_set_previous_mode(KPROCESSOR_MODE mode) {
    g_thread_env.context.previous_mode = mode == UserMode ? UserMode : KernelMode;
    g_thread_env.context.previous_mode_valid = 1;
}

void runtime_reset_thread_environment(void) {
    memset(&g_thread_env.context, 0, sizeof(g_thread_env.context));
    g_thread_env.context.previous_mode = KernelMode;
    g_thread_env.context.system_thread = 1;
}

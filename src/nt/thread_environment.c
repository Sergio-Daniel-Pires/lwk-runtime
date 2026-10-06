#include "nt/thread_environment.h"
#include "nt/page_provider.h"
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
                                           uint64_t gs_base) {
    LWK_THREAD_CONTEXT* ctx = &g_thread_env.context;
    ctx->irql = irql;
    ctx->previous_mode_valid = previous_mode_valid;
    ctx->previous_mode = previous_mode;
    ctx->gs_base = gs_base;
}

uint64_t lwk_current_gs_field(unsigned offset) {
    uint64_t value = 0;
    if (!g_thread_env.context.gs_base ||
        !NT_SUCCESS(lwk_page_provider_read(g_thread_env.context.gs_base + offset,
                                           &value, sizeof(value))))
        return 0;
    return value;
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

#include "nt/thread_environment.h"

typedef struct _LWK_THREAD_ENV {
    KPROCESSOR_MODE previous_mode;
} LWK_THREAD_ENV;

static __thread LWK_THREAD_ENV g_thread_env = {
    .previous_mode = KernelMode,
};

KPROCESSOR_MODE runtime_get_previous_mode(void) {
    return g_thread_env.previous_mode;
}

void runtime_set_previous_mode(KPROCESSOR_MODE mode) {
    g_thread_env.previous_mode = mode == UserMode ? UserMode : KernelMode;
}

void runtime_reset_thread_environment(void) {
    g_thread_env.previous_mode = KernelMode;
}

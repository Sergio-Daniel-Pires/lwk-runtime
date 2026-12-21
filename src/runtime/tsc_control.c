#include "runtime/tsc_control.h"

#include <errno.h>
#include <stddef.h>

#if defined(__linux__) && defined(__x86_64__)
#include <sys/prctl.h>

#ifndef PR_SET_TSC
#define PR_SET_TSC 26
#endif
#ifndef PR_GET_TSC
#define PR_GET_TSC 25
#endif
#ifndef PR_TSC_ENABLE
#define PR_TSC_ENABLE 1
#endif
#ifndef PR_TSC_SIGSEGV
#define PR_TSC_SIGSEGV 2
#endif

typedef struct {
    int active;
    int trapped;
    int original_mode;
} LWK_TSC_THREAD_STATE;

static _Thread_local LWK_TSC_THREAD_STATE g_tsc_state;

static int set_tsc_trap(int enabled) {
    return prctl(PR_SET_TSC, enabled ? PR_TSC_SIGSEGV : PR_TSC_ENABLE, 0, 0, 0);
}

int lwk_tsc_pin_arm(void) {
    if (g_tsc_state.active) {
        errno = EBUSY;
        return -1;
    }
    int original_mode = PR_TSC_ENABLE;
    if (prctl(PR_GET_TSC, &original_mode, 0, 0, 0) != 0) return -1;
    if (original_mode != PR_TSC_ENABLE && original_mode != PR_TSC_SIGSEGV) {
        errno = EINVAL;
        return -1;
    }
    if (set_tsc_trap(1) != 0) return -1;
    g_tsc_state.active = 1;
    g_tsc_state.trapped = 1;
    g_tsc_state.original_mode = original_mode;
    return 0;
}

int lwk_tsc_scope_enter(LWK_TSC_DOMAIN domain, LWK_TSC_SCOPE* scope) {
    if (!scope) {
        errno = EINVAL;
        return -1;
    }
    scope->active = 0;
    scope->prior_trapped = 0;
    if (!g_tsc_state.active) return 0;
    if (domain != LWK_TSC_DOMAIN_HOST && domain != LWK_TSC_DOMAIN_GUEST) {
        errno = EINVAL;
        return -1;
    }

    int want_trapped = domain == LWK_TSC_DOMAIN_GUEST;
    int prior_trapped = g_tsc_state.trapped;
    if (want_trapped != prior_trapped && set_tsc_trap(want_trapped) != 0)
        return -1;

    scope->active = 1;
    scope->prior_trapped = prior_trapped;
    g_tsc_state.trapped = want_trapped;
    return 1;
}

int lwk_tsc_scope_leave(LWK_TSC_SCOPE* scope) {
    if (!scope) {
        errno = EINVAL;
        return -1;
    }
    if (!scope->active) return 0;
    if (!g_tsc_state.active) {
        scope->active = 0;
        return 0;
    }

    int prior_trapped = scope->prior_trapped;
    if (set_tsc_trap(prior_trapped) != 0) return -1;
    scope->active = 0;
    g_tsc_state.trapped = prior_trapped;
    return 0;
}

int lwk_tsc_pin_disarm(void) {
    if (!g_tsc_state.active) return 0;
    if (set_tsc_trap(g_tsc_state.original_mode == PR_TSC_SIGSEGV) != 0)
        return -1;
    g_tsc_state.active = 0;
    g_tsc_state.trapped = 0;
    g_tsc_state.original_mode = PR_TSC_ENABLE;
    return 0;
}

#else

int lwk_tsc_pin_arm(void) {
    errno = ENOTSUP;
    return -1;
}

int lwk_tsc_scope_enter(LWK_TSC_DOMAIN domain, LWK_TSC_SCOPE* scope) {
    (void)domain;
    if (!scope) {
        errno = EINVAL;
        return -1;
    }
    scope->active = 0;
    scope->prior_trapped = 0;
    return 0;
}

int lwk_tsc_scope_leave(LWK_TSC_SCOPE* scope) {
    if (!scope) {
        errno = EINVAL;
        return -1;
    }
    scope->active = 0;
    return 0;
}

int lwk_tsc_pin_disarm(void) {
    return 0;
}

#endif

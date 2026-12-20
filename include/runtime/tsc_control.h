#ifndef LWK_TSC_CONTROL_H
#define LWK_TSC_CONTROL_H

typedef enum {
    LWK_TSC_DOMAIN_HOST = 0,
    LWK_TSC_DOMAIN_GUEST = 1
} LWK_TSC_DOMAIN;

/* Scope state lives with the caller (for example in a suspended ucontext
 * frame), not in a thread-global stack. */
typedef struct {
    int active;
    int prior_trapped;
} LWK_TSC_SCOPE;

/* Arm PR_SET_TSC trapping for guest-side RDTSC/RDTSCP emulation.
 * Returns 0 on success, -1 on unsupported platform or system-call failure. */
int lwk_tsc_pin_arm(void);

/* Enter a host or guest execution scope. The token must remain with this
 * synchronous call frame across context switches. Returns 1 when a pinned
 * scope was applied, 0 when pinning is inactive, and -1 on error. */
int lwk_tsc_scope_enter(LWK_TSC_DOMAIN domain, LWK_TSC_SCOPE* scope);
int lwk_tsc_scope_leave(LWK_TSC_SCOPE* scope);

/* Disable pin trapping and clear any outstanding scopes. Safe after a
 * non-local guest exit. */
int lwk_tsc_pin_disarm(void);

#endif

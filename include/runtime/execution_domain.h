#ifndef LWK_EXECUTION_DOMAIN_H
#define LWK_EXECUTION_DOMAIN_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    LWK_DOMAIN_BOOTSTRAP = 0,
    LWK_DOMAIN_GUEST_NATIVE,
    LWK_DOMAIN_GUEST_ALIAS,
    LWK_DOMAIN_HOST_RUNTIME,
    LWK_DOMAIN_HOST_STUB,
    LWK_DOMAIN_SIGNAL,
    LWK_DOMAIN_HOST_RESUME,
} LWK_EXEC_DOMAIN;

typedef enum {
    LWK_TRANSITION_DRIVER_ENTRY = 0,
    LWK_TRANSITION_IMPORT_STUB,
    LWK_TRANSITION_RETURN_GATE,
    LWK_TRANSITION_GUEST_CALLBACK,
    LWK_TRANSITION_GUEST_DB,
    LWK_TRANSITION_EXCEPTION_DISPATCH,
    LWK_TRANSITION_SIGNAL_ENTER,
    LWK_TRANSITION_SIGNAL_RETURN,
} LWK_TRANSITION_REASON;

typedef struct {
    uint64_t sequence;
    LWK_EXEC_DOMAIN from;
    LWK_EXEC_DOMAIN to;
    uint64_t guest_rip;
    uintptr_t host_rip;
    uintptr_t caller_rip;
    uint64_t saved_guest_rsp;
    uint64_t restored_guest_rsp;
    uint64_t owner;
    uint64_t generation;
    uint32_t guest_nesting;
    uint32_t signal_nesting;
    LWK_TRANSITION_REASON reason;
} LWK_STACK_TRANSITION;

typedef struct {
    uint64_t guest_rip_host_rsp_count;
    uint64_t host_code_guest_rsp_count;
    uint64_t unknown_rsp_count;
    uint64_t legacy_stack_window_uses;
    uint64_t escape_reports;
} LWK_EXECUTION_METRICS;

const char* lwk_execution_domain_name(LWK_EXEC_DOMAIN domain);
const char* lwk_transition_reason_name(LWK_TRANSITION_REASON reason);
void lwk_execution_transition(LWK_EXEC_DOMAIN from, LWK_EXEC_DOMAIN to,
                               uint64_t guest_rip, uintptr_t host_rip,
                               uint64_t saved_guest_rsp,
                               uint64_t restored_guest_rsp, uint64_t owner,
                               uint64_t generation,
                               LWK_TRANSITION_REASON reason);
int lwk_observe_guest_rsp(LWK_EXEC_DOMAIN domain, uint64_t guest_rip,
                          uintptr_t host_rip, uintptr_t rsp, uint64_t owner,
                          uint64_t generation, const char* boundary_id);
void lwk_execution_metrics(LWK_EXECUTION_METRICS* out);
size_t lwk_execution_transition_count(void);
const LWK_STACK_TRANSITION* lwk_execution_transition_at(size_t index);

#endif

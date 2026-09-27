#include "runtime/execution_domain.h"

#include "runtime/address_space.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define LWK_TRANSITION_RING_SIZE 32

static _Thread_local LWK_STACK_TRANSITION g_ring[LWK_TRANSITION_RING_SIZE];
static _Thread_local size_t g_ring_count;
static _Thread_local uint64_t g_sequence;
static _Thread_local LWK_EXECUTION_METRICS g_metrics;

const char* lwk_execution_domain_name(LWK_EXEC_DOMAIN domain) {
    switch (domain) {
        case LWK_DOMAIN_BOOTSTRAP: return "BOOTSTRAP";
        case LWK_DOMAIN_GUEST_NATIVE: return "GUEST_NATIVE";
        case LWK_DOMAIN_GUEST_ALIAS: return "GUEST_ALIAS";
        case LWK_DOMAIN_HOST_RUNTIME: return "HOST_RUNTIME";
        case LWK_DOMAIN_HOST_STUB: return "HOST_STUB";
        case LWK_DOMAIN_SIGNAL: return "SIGNAL";
        case LWK_DOMAIN_HOST_RESUME: return "HOST_RESUME";
        default: return "UNKNOWN";
    }
}

const char* lwk_transition_reason_name(LWK_TRANSITION_REASON reason) {
    switch (reason) {
        case LWK_TRANSITION_DRIVER_ENTRY: return "DRIVER_ENTRY";
        case LWK_TRANSITION_IMPORT_STUB: return "IMPORT_STUB";
        case LWK_TRANSITION_RETURN_GATE: return "RETURN_GATE";
        case LWK_TRANSITION_GUEST_CALLBACK: return "GUEST_CALLBACK";
        case LWK_TRANSITION_GUEST_DB: return "GUEST_DB";
        case LWK_TRANSITION_EXCEPTION_DISPATCH: return "EXCEPTION_DISPATCH";
        case LWK_TRANSITION_SIGNAL_ENTER: return "SIGNAL_ENTER";
        case LWK_TRANSITION_SIGNAL_RETURN: return "SIGNAL_RETURN";
        default: return "UNKNOWN";
    }
}

void lwk_execution_transition(LWK_EXEC_DOMAIN from, LWK_EXEC_DOMAIN to,
                              uint64_t guest_rip, uintptr_t host_rip,
                              uint64_t saved_guest_rsp,
                              uint64_t restored_guest_rsp, uint64_t owner,
                              uint64_t generation,
                              LWK_TRANSITION_REASON reason) {
    LWK_STACK_TRANSITION* item = &g_ring[g_sequence % LWK_TRANSITION_RING_SIZE];
    memset(item, 0, sizeof(*item));
    item->sequence = ++g_sequence;
    item->from = from;
    item->to = to;
    item->guest_rip = guest_rip;
    item->host_rip = host_rip;
    item->saved_guest_rsp = saved_guest_rsp;
    item->restored_guest_rsp = restored_guest_rsp;
    item->owner = owner;
    item->generation = generation;
    item->reason = reason;
    if (g_ring_count < LWK_TRANSITION_RING_SIZE) ++g_ring_count;
}

int lwk_observe_guest_rsp(LWK_EXEC_DOMAIN domain, uint64_t guest_rip,
                          uintptr_t host_rip, uintptr_t rsp, uint64_t owner,
                          uint64_t generation, const char* boundary_id) {
    const LwkGuestRegion* region =
        (domain == LWK_DOMAIN_GUEST_NATIVE || domain == LWK_DOMAIN_GUEST_ALIAS)
            ? lwk_address_space_lookup_guest((uint64_t)rsp)
            : lwk_address_space_lookup_host((const void*)rsp);
    int guest_rsp = region && region->region_class == LWK_REGION_STACK &&
                    region->owner_id == owner &&
                    region->generation == generation;
    if (domain == LWK_DOMAIN_GUEST_NATIVE || domain == LWK_DOMAIN_GUEST_ALIAS) {
        if (guest_rsp) return 0;
        ++g_metrics.guest_rip_host_rsp_count;
    } else if (domain == LWK_DOMAIN_HOST_RUNTIME ||
               domain == LWK_DOMAIN_HOST_STUB) {
        if (!guest_rsp) return 0;
        ++g_metrics.host_code_guest_rsp_count;
    } else {
        ++g_metrics.unknown_rsp_count;
    }
    ++g_metrics.escape_reports;
    fprintf(stderr, "[GUEST_RSP_ESCAPE] domain=%s guest_rip=0x%016" PRIX64
                    " host_rip=0x%016" PRIXPTR " rsp=0x%016" PRIXPTR
                    " boundary=%s owner=%" PRIu64 " generation=%" PRIu64 "\n",
            lwk_execution_domain_name(domain), guest_rip, host_rip, rsp,
            boundary_id && *boundary_id ? boundary_id : "UNKNOWN", owner,
            generation);
    return -1;
}

void lwk_execution_metrics(LWK_EXECUTION_METRICS* out) {
    if (out) *out = g_metrics;
}

size_t lwk_execution_transition_count(void) { return g_ring_count; }

const LWK_STACK_TRANSITION* lwk_execution_transition_at(size_t index) {
    if (index >= g_ring_count) return NULL;
    size_t first = g_sequence >= g_ring_count
        ? (size_t)(g_sequence - g_ring_count) % LWK_TRANSITION_RING_SIZE : 0;
    return &g_ring[(first + index) % LWK_TRANSITION_RING_SIZE];
}

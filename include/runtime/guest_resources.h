#ifndef LWK_GUEST_RESOURCES_H
#define LWK_GUEST_RESOURCES_H

#include "runtime/address_space.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    /* Complete physical reservation, including both PROT_NONE guards. */
    void* mapping;
    size_t mapping_size;
    uint64_t reservation_base;
    uint64_t reservation_end;

    uint64_t guest_base;
    uint64_t guest_end;
    void* host_base;
    size_t size;
    size_t guard_low_size;
    size_t guard_high_size;

    uint64_t initial_rsp;
    uint64_t owner_id;
    uint64_t generation;
    int registered;
} LWK_GUEST_STACK;

typedef struct {
    void* mapping;
    uint64_t guest_base;
    uint64_t generation;
    int registered;
} LWK_GUEST_RETURN_GATE;

/* requested_guest_base is the usable guest VA; zero lets the host choose. */
int lwk_guest_stack_create_owned(LWK_GUEST_STACK* stack, uint64_t owner_id,
                                 uint64_t requested_guest_base,
                                 size_t usable_size);
int lwk_guest_stack_create(LWK_GUEST_STACK* stack, uint64_t requested_guest_base,
                           size_t usable_size);
int lwk_guest_stack_prepare_initial(LWK_GUEST_STACK* stack,
                                    uint64_t return_gate,
                                    uint64_t* initial_rsp_out);
int lwk_guest_stack_preflight(const LWK_GUEST_STACK* stack, uint64_t initial_rsp,
                              const char* phase);
int lwk_guest_stack_destroy(LWK_GUEST_STACK* stack);
int lwk_guest_return_gate_create(LWK_GUEST_RETURN_GATE* gate,
                                  uint64_t requested_guest_va);
uint64_t lwk_guest_return_gate_slot(const LWK_GUEST_RETURN_GATE* gate,
                                    uint32_t depth);
int lwk_guest_return_gate_destroy(LWK_GUEST_RETURN_GATE* gate);

#ifdef __cplusplus
}
#endif

#endif

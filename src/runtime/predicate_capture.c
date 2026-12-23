#include "runtime/lwk_runtime_internal.h"
#include "runtime/predicate_capture.h"

#ifndef _WIN32


int g_force_zero_predicates = 0;

int g_force_one_predicates = 0;

unsigned g_forced_zero_predicate_count = 0;

/* Keep enough samples for a complete short native run, not just the first
 * 512 instructions used by the original diagnostic. */
GPR_SNAPSHOT g_raw_steps[400000];

unsigned g_raw_step_count = 0;

GPR_SNAPSHOT g_raw_predicates[64];

unsigned g_raw_predicate_count = 0;

GPR_SNAPSHOT g_raw_after_predicates[1024];

unsigned g_raw_after_predicate_count = 0;

uint8_t g_raw_predicate_slots[64][7];

uint8_t g_raw_after_predicate_slots[1024][7];

void* g_gs_page = NULL;


const uintptr_t g_predicate_slot_offsets[7] = {
    0x30, 0x18, 0x10, 0x1C8, 0xA0, 0x170, 0xC8
};


void capture_raw_predicate_slots(const GPR_SNAPSHOT* regs,
                                        uint8_t slots[7]) {
    uintptr_t rsp = (uintptr_t)regs->gpr[4];
    for (unsigned i = 0; i < 7; ++i)
        slots[i] = *(volatile uint8_t*)(rsp + g_predicate_slot_offsets[i]);
}

#endif /* !_WIN32 */

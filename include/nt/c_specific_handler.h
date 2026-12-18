#ifndef LWK_C_SPECIFIC_HANDLER_H
#define LWK_C_SPECIFIC_HANDLER_H
#include "nt/amd64_unwind.h"
#include "nt/guest_exception.h"
#include <stddef.h>
#include <stdint.h>

typedef struct _LWK_WIN64_EXCEPTION_RECORD {
    uint32_t exception_code, exception_flags;
    uint64_t exception_record, exception_address;
    uint32_t number_parameters, reserved;
    uint64_t exception_information[15];
} LWK_WIN64_EXCEPTION_RECORD;

typedef struct _LWK_WIN64_CONTEXT {
    uint64_t p_home[6];
    uint32_t context_flags, mx_csr;
    uint16_t seg_cs, seg_ds, seg_es, seg_fs, seg_gs, seg_ss;
    uint32_t eflags;
    uint64_t dr[6];
    union {
        struct {
            uint64_t rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
            uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
        } named;
        uint64_t r[16];
    } registers;
    uint64_t rip;
    uint8_t float_save[512];
    uint8_t vector[26][16];
    uint64_t vector_control, debug_control, last_branch_to, last_branch_from;
    uint64_t last_exception_to, last_exception_from;
} LWK_WIN64_CONTEXT;

typedef struct _LWK_WIN64_DISPATCHER_CONTEXT {
    uint64_t control_pc, image_base, function_entry, establisher_frame, target_ip;
    uint64_t context_record, language_handler, handler_data, history_table;
    uint32_t scope_index;
    uint32_t fill0;
} LWK_WIN64_DISPATCHER_CONTEXT;

_Static_assert(offsetof(LWK_WIN64_EXCEPTION_RECORD, exception_information) == 32, "EXCEPTION_RECORD layout");
_Static_assert(sizeof(LWK_WIN64_EXCEPTION_RECORD) == 152, "EXCEPTION_RECORD size");
_Static_assert(offsetof(LWK_WIN64_CONTEXT, rip) == 248, "CONTEXT RIP layout");
_Static_assert(sizeof(LWK_WIN64_CONTEXT) == 1232, "CONTEXT size");
_Static_assert(sizeof(LWK_WIN64_DISPATCHER_CONTEXT) == 80, "DISPATCHER_CONTEXT size");

typedef enum _LWK_C_HANDLER_RESULT {
    LWK_C_HANDLER_CONTINUE_SEARCH = 0,
    LWK_C_HANDLER_CONTINUE_EXECUTION = 1,
    LWK_C_HANDLER_UNSUPPORTED = 2,
    LWK_C_HANDLER_EXECUTE_HANDLER = 3
} LWK_C_HANDLER_RESULT;

typedef struct _LWK_HANDLER_DIAGNOSTIC {
    uint64_t handler_guest_va, handler_host_va;
    uint64_t rcx, rdx, r8, r9, rsp;
    uint64_t exception_guest, context_guest, dispatcher_guest;
    uint32_t active;
} LWK_HANDLER_DIAGNOSTIC;

int lwk_handler_diagnostic_snapshot(LWK_HANDLER_DIAGNOSTIC* out);
LWK_C_HANDLER_RESULT lwk_c_specific_handler_dispatch(const LWK_RUNTIME_FUNCTION* function,
                                                     const LWK_AMD64_CONTEXT* exception_context,
                                                     const LWK_AMD64_CONTEXT* frame_context,
                                                     const LWK_AMD64_CONTEXT* unwind_context,
                                                     uint64_t establisher_frame,
                                                     const LWK_GUEST_EXCEPTION* exception,
                                                     LWK_AMD64_CONTEXT* handler_live_context);
#endif

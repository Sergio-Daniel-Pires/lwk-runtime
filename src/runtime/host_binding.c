#include "runtime/lwk_runtime_internal.h"
#include "runtime/entry_stack.h"
#include "runtime/host_binding.h"

#ifndef _WIN32


/* Callee returned: record the return-address instruction's pre-state (the
 * following single-step trap records the instruction after it), then resume
 * single-stepping the region. */
/* Import redirect semantics (Kernemul parity): an import call changes only
 * RAX.  The LWK runs the real ms_abi host function on the guest stack, so the
 * compiler's volatile-register clobbers would otherwise leak into the guest's
 * saved VM state (observed: RDX held the call's return address instead of the
 * caller's size argument, and RCX/R8/R9 were zeroed in the packer's spill
 * slots).  Stash the volatile argument registers at dispatch and put them back
 * when the return address is reached. */
struct _LWK_IMPORT_REDIRECT g_import_redirect;


/* Host-binding trampoline.
 *
 * Host stubs are real ms_abi C functions; they must not run on the guest stack
 * (that leaves host return addresses/frames in guest stack slots the packer
 * later reuses) and they must not leak their caller-saved register clobbers
 * into the guest's saved VM state (Kernemul's redirect changes only RAX).  Run
 * each binding on a dedicated host stack segment under the same MS ABI frame
 * (copied stack args/shadow space), returning through a tiny assembly
 * trampoline that restores RFLAGS and the volatile GPRs and jumps back to the
 * original guest return with the guest RSP advanced exactly as a `ret` would.
 * In traced mode the existing return-execution HWBP still fires at the guest
 * return address after the trampoline jumps there. */
_Static_assert(offsetof(HOST_BINDING_FRAME, guest_rsp_post) == 0x00, "frame.guest_rsp_post");

_Static_assert(offsetof(HOST_BINDING_FRAME, rflags) == 0x08, "frame.rflags");

_Static_assert(offsetof(HOST_BINDING_FRAME, rcx) == 0x10, "frame.rcx");

_Static_assert(offsetof(HOST_BINDING_FRAME, rdx) == 0x18, "frame.rdx");

_Static_assert(offsetof(HOST_BINDING_FRAME, r8) == 0x20, "frame.r8");

_Static_assert(offsetof(HOST_BINDING_FRAME, r9) == 0x28, "frame.r9");

_Static_assert(offsetof(HOST_BINDING_FRAME, r10) == 0x30, "frame.r10");

_Static_assert(offsetof(HOST_BINDING_FRAME, r11) == 0x38, "frame.r11");

_Static_assert(offsetof(HOST_BINDING_FRAME, prev) == 0x40, "frame.prev");

_Static_assert(offsetof(HOST_BINDING_FRAME, tsc_scope) == 0x48,
               "frame.tsc_scope");

_Static_assert(offsetof(HOST_BINDING_FRAME, host_return_rax) == 0x50,
               "frame.host_return_rax");


HOST_BINDING_FRAME g_host_binding_frames[HOST_BINDING_MAX_DEPTH];

HOST_BINDING_FRAME* g_host_binding_top;

unsigned g_host_binding_depth;

uint8_t g_host_binding_stacks[HOST_BINDING_MAX_DEPTH][HOST_BINDING_STACK_SIZE]
    __attribute__((aligned(16)));

uint64_t g_host_binding_trampoline_uses;

uint64_t g_last_binding_rax;


void check_last_binding_host_leak(const char* where) {
    if (!g_last_binding_guest_va || g_last_binding_rax_reported) return;
    g_last_binding_rax_reported = 1;
    uint64_t value = g_last_binding_rax;
    if (!value) return;
    if (!((value >= UINT64_C(0x500000000000) &&
           value < UINT64_C(0x600000000000)) ||
          (value >= UINT64_C(0x7F0000000000) &&
           value < UINT64_C(0x800000000000))))
        return;
    const LwkGuestRegion* host_region =
        lwk_address_space_lookup_host((const void*)(uintptr_t)value);
    const LwkGuestRegion* guest_region =
        lwk_address_space_lookup_guest(value);
    if (host_region && !guest_region) {
        static unsigned reports;
        if (reports < 64) {
            ++reports;
            fprintf(stderr,
                    "[API_RET_HOST_BACKING] #%u where=%s api_guest=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " region_guest=0x%016" PRIX64
                    " region_class=%d offset=0x%016" PRIX64 "\n",
                    reports, where, g_last_binding_guest_va, value,
                    host_region->guest_base, (int)host_region->region_class,
                    value - (uint64_t)(uintptr_t)host_region->host_base);
        }
    }
}


extern void lwk_host_binding_return_trampoline(void);

__attribute__((used, noinline))
static void lwk_host_binding_tsc_scope_leave_or_abort(void) {
    HOST_BINDING_FRAME* frame = g_host_binding_top;
    if (!frame ||
        lwk_tsc_scope_leave(&frame->tsc_scope) != 0) {
        static const char message[] =
            "[RDTSC_HOST_SCOPE] failed to restore guest TSC trap\n";
        ssize_t ignored = write(STDERR_FILENO, message, sizeof(message) - 1);
        (void)ignored;
        _exit(127);
    }
}


__asm__(
".text\n"
".globl lwk_host_binding_return_trampoline\n"
".type lwk_host_binding_return_trampoline,@function\n"
"lwk_host_binding_return_trampoline:\n"
"    movq %rax, g_last_binding_rax(%rip)\n"
"    movq g_host_binding_top(%rip), %r11\n"
"    movq %rax, 0x50(%r11)\n"
"    cmpq $0, 0x48(%r11)\n"
"    je 1f\n"
"    call lwk_host_binding_tsc_scope_leave_or_abort\n"
"1:\n"
"    movq g_host_binding_top(%rip), %r11\n"
"    movq 0x50(%r11), %rax\n"
"    movq 0x40(%r11), %r10\n"
"    movq %r10, g_host_binding_top(%rip)\n"
"    subl $1, g_host_binding_depth(%rip)\n"
"    pushq 0x08(%r11)\n"
"    popfq\n"
"    movq 0x10(%r11), %rcx\n"
"    movq 0x18(%r11), %rdx\n"
"    movq 0x20(%r11), %r8\n"
"    movq 0x28(%r11), %r9\n"
"    movq 0x30(%r11), %r10\n"
"    movq 0x00(%r11), %rsp\n"
"    movq 0x38(%r11), %r11\n"
"    jmp *-8(%rsp)\n"
".size lwk_host_binding_return_trampoline, .-lwk_host_binding_return_trampoline\n"
);

#endif /* !_WIN32 */

#include "runtime/lwk_runtime_internal.h"
#include "runtime/flag_virtualization.h"
#include "runtime/runtime_state.h"
#include "runtime/trace_state.h"

#ifndef _WIN32


static int virtualize_pushfq(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (current && g_image_base &&
        current->rip == g_image_base + (uintptr_t)UINT64_C(0x2CD1A6F)) {
        const uint8_t* o = (const uint8_t*)(uintptr_t)current->rip;
        fprintf(stderr, "[PUSHFQ_CALL] rip=0x%016" PRIX64
                " raw=%p init=%d hide=%s op=0x%02x%02x\n",
                (uint64_t)current->rip, (void*)raw,
                g_debug_flags_initialized,
                getenv("LWK_TRACE_HIDE_TF_PUSHFQ")
                    ? getenv("LWK_TRACE_HIDE_TF_PUSHFQ") : "(null)",
                o[0], o[1]);
    }
    if (!raw || !current || !g_debug_flags_initialized) return 0;
    /* Latched: this path runs on every single-step resume. */
    static int hide_tf_disabled = -1;
    if (hide_tf_disabled < 0) {
        const char* hide_tf = getenv("LWK_TRACE_HIDE_TF_PUSHFQ");
        hide_tf_disabled = hide_tf && strcmp(hide_tf, "0") == 0;
    }
    if (hide_tf_disabled) return 0;
    const uint8_t* op = NULL;
    if (g_image_base && current->rip >= g_image_base &&
        current->rip < g_image_end)
        op = (const uint8_t*)(uintptr_t)current->rip;
    else if (g_host_image_base && current->rip >= g_host_image_base &&
             current->rip < g_host_image_base +
                              (g_image_end - g_image_base))
        op = lwk_address_space_translate_read(current->rip, 2);
    if (!op) return 0;
    unsigned width = 0;
    if (op[0] == 0x9C) width = 8;
    else if (op[0] == 0x66 && op[1] == 0x9C) width = 2;
    else return 0;

    uintptr_t new_rsp = (uintptr_t)raw[REG_RSP] - width;
    uint64_t flags = lwk_debug_flags_guest_visible(&g_debug_flags);
    /* PUSHFQ's architectural image never exposes RF or VM.  Keep the
     * tracer-owned TF out by sourcing the image from guest_visible_rflags. */
    flags &= ~(X86_EFLAGS_RF | X86_EFLAGS_VM);
    if (getenv("LWK_PUSHFQ_EMU_TRACE")) {
        uint64_t phys = (uint64_t)current->rflags;
        uint64_t mask = g_debug_flags.tracer_forced_mask;
        fprintf(stderr,
                "[PUSHFQ_EMU] rip=0x%016" PRIX64 " phys=0x%016" PRIX64
                " guest=0x%016" PRIX64 " tracer_mask=0x%016" PRIX64
                " native_equiv=0x%016" PRIX64 " guest_matches_native=%d\n",
                (uint64_t)current->rip, phys, flags, mask,
                phys & ~mask, (int)(flags == (phys & ~mask)));
    }
    g_flags_slot = new_rsp;
    g_flags_writer_rip = current->rip;
    g_flags_writer_logical = flags;
    g_flags_writer_physical = current->rflags;
    g_flags_writer_value = flags;
    g_flags_slot_valid = 1;
    if (width == 2) {
        uint16_t short_flags = (uint16_t)flags;
        memcpy((void*)new_rsp, &short_flags, sizeof(short_flags));
    } else {
        memcpy((void*)new_rsp, &flags, sizeof(flags));
    }
    raw[REG_RSP] = (greg_t)new_rsp;
    uint64_t from_rip = (uint64_t)current->rip;
    uint64_t to_rip = from_rip + (width == 2 ? 2 : 1);
    raw[REG_RIP] = (greg_t)to_rip;
    if (!g_trace_count_only)
        fprintf(stderr, "[VIRTUALIZE] kind=PUSHFQ from=0x%016" PRIX64
                        " to=0x%016" PRIX64 " actual=1 width=%u"
                        " rsp=0x%016" PRIXPTR " materialized=0x%016" PRIX64 "\n",
                from_rip, to_rip, width, new_rsp, flags);
    return 1;
}


/* POPF/POPFQ applies a guest stack value to RFLAGS.  Without virtualization the
 * real instruction runs and can promote the tracer's single-step TF into
 * guest_rflags (the driver's anti-trace).  Virtualize it the same way as
 * PUSHFQ: apply the value ourselves, but strip a TF that belongs to the tracer
 * (guest did not own it and the tracer mask did) so the tracer keeps single-
 * stepping the region.  See docs/popfq_tf_virtualization.md. */
int virtualize_popfq(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (!raw || !current || !g_debug_flags_initialized) return 0;
    /* Opt-in: LWK_POPFQ_VIRTUALIZE=1 enables the POPFQ virtualization.  It is
     * off by default because stripping the guest-visible TF changes the
     * driver's anti-trace control flow (see docs/popfq_tf_virtualization.md). */
    const char* enable = getenv("LWK_POPFQ_VIRTUALIZE");
    if (!enable || strcmp(enable, "1") != 0) return 0;
    const uint8_t* op = NULL;
    if (g_image_base && current->rip >= g_image_base &&
        current->rip < g_image_end)
        op = (const uint8_t*)(uintptr_t)current->rip;
    else if (g_host_image_base && current->rip >= g_host_image_base &&
             current->rip < g_host_image_base +
                              (g_image_end - g_image_base))
        op = lwk_address_space_translate_read(current->rip, 2);
    if (!op) return 0;
    unsigned width = 0;
    if (op[0] == 0x9D) width = 8;
    else if (op[0] == 0x66 && op[1] == 0x9D) width = 2;
    else return 0;

    uintptr_t rsp = (uintptr_t)raw[REG_RSP];
    uint64_t popped = 0;
    memcpy(&popped, (const void*)rsp, width);
    if (width == 2) popped = (uint64_t)(uint16_t)popped;

    uint64_t old_guest = lwk_debug_flags_guest_visible(&g_debug_flags);
    uint64_t tracer_mask = g_debug_flags.tracer_forced_mask;
    uint64_t applied = lwk_debug_flags_apply_guest_flags(&g_debug_flags, popped);
    raw[REG_RSP] = (greg_t)(rsp + width);
    uint64_t from_rip = (uint64_t)current->rip;
    uint64_t to_rip = from_rip + (width == 2 ? 2 : 1);
    raw[REG_RIP] = (greg_t)to_rip;
    /* The observe path may already have queued this POPFQ.  Consume it here so
     * the following trap does not apply the same value a second time. */
    g_pending_popfq_width = 0;
    g_pending_popfq_rsp = 0;
    if (!g_trace_count_only)
        fprintf(stderr, "[VIRTUALIZE] kind=POPFQ from=0x%016" PRIX64
                        " to=0x%016" PRIX64 " actual=1 width=%u"
                        " rsp=0x%016" PRIXPTR
                        " popped=0x%016" PRIX64 " applied=0x%016" PRIX64
                        " old_guest=0x%016" PRIX64 " tracer_mask=0x%016" PRIX64
                        " stripped_tf=%d\n",
                from_rip, to_rip, width, rsp, popped, applied,
                old_guest, tracer_mask,
                (int)((popped ^ applied) & LWK_X86_EFLAGS_TF));
    return 1;
}


int virtualize_flags_instruction(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (virtualize_pushfq(raw, current)) return 1;
    return virtualize_popfq(raw, current);
}

#endif /* !_WIN32 */

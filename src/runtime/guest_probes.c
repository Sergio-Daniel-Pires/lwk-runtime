#include "runtime/lwk_runtime_internal.h"
#include "runtime/guest_probes.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"
#include "runtime/x86_decode.h"

#ifndef _WIN32


/* Targeted probe for the bisected leak instruction 0x14315A7CD (pop rbx) in
 * the target image.  Set LWK_POP_PROBE=1 to emit.  Only the architectural
 * fields needed to locate the corrupted phase are printed. */
static uint64_t pop_probe_read(uint64_t guest_ea) {
    guest_ptr_result_t t = runtime_guest_to_host(guest_ea, 8, GUEST_ACCESS_READ);
    if (!t.host_ptr || t.available_bytes < 8) return UINT64_MAX;
    uint64_t v = 0;
    memcpy(&v, t.host_ptr, 8);
    return v;
}


void pop_probe(const char* phase, greg_t* raw, uintptr_t prev_rip) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_POP_PROBE") != NULL;
    if (!raw || !g_image_base || !enabled) return;
    const uintptr_t pop_rip = g_image_base + (uintptr_t)UINT64_C(0x315A7CD);
    const uintptr_t next_rip = g_image_base + (uintptr_t)UINT64_C(0x315A7CE);
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    if (rip != pop_rip && rip != next_rip && prev_rip != pop_rip) return;
    fprintf(stderr,
            "[POP_PROBE] phase=%s rip=0x%016" PRIXPTR " prev=0x%016" PRIXPTR
            " rsp=0x%016" PRIX64 " rbx=0x%016" PRIX64
            " mem_rsp=0x%016" PRIX64 " raw_flags=0x%016" PRIX64
            " guest_flags=0x%016" PRIX64 " physical_tf=%d step=%" PRIu64 "\n",
            phase, rip, prev_rip, (uint64_t)raw[REG_RSP],
            (uint64_t)raw[REG_RBX], pop_probe_read((uint64_t)raw[REG_RSP]),
            (uint64_t)raw[REG_EFL],
            g_debug_flags_initialized
                ? (uint64_t)lwk_debug_flags_guest_visible(&g_debug_flags)
                : 0,
            (int)((raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0), g_p33_step);
}


/* Minimal PUSH/POP/MOV store probe.  decode_memory_store() only covers
 * 88/89/C6/C7; a VM flags save uses `push [rsp+disp]`, which is invisible to
 * the ring.  Emit the source/destination of any store that lands on the guest
 * stack carrying TF, or that hits an explicitly watched absolute slot. */
void stack_store_probe(uintptr_t rip, const GPR_SNAPSHOT* regs) {
    if (!regs || !g_image_base || rip < g_image_base || rip >= g_image_end)
        return;
    int tf_trace = getenv("LWK_TF_STACK_WRITE") != NULL;
    int watched = 0;
    const char* watch_env = getenv("LWK_SLOT_WATCH_EA");
    uintptr_t watch_ea = watch_env && *watch_env
        ? (uintptr_t)strtoull(watch_env, NULL, 0) : 0;
    if (!tf_trace && !watch_ea) return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    uintptr_t store_ea = 0;
    uint64_t store_value = 0;
    uintptr_t src_ea = 0;
    const char* kind = "?";
    int have = 0;
    uint64_t rsp = regs->gpr[4];

    if (opcode >= 0x50 && opcode <= 0x57) {
        store_ea = rsp - 8;
        store_value = regs->gpr[opcode - 0x50];
        kind = "PUSH_REG"; have = 1;
    } else if (opcode == 0x6A || opcode == 0x68) {
        store_ea = rsp - 8;
        store_value = (opcode == 0x6A)
            ? (uint64_t)(int64_t)(int8_t)bytes[op + 1]
            : (uint64_t)(int64_t)(int32_t)load_u32(bytes + op + 1);
        kind = "PUSH_IMM"; have = 1;
    } else if (opcode == 0xFF && ((bytes[op + 1] >> 3) & 7u) == 6u) {
        MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, regs);
        if (mem.valid && ((mem.modrm >> 6) & 3u) != 3u) {
            store_ea = rsp - 8;
            src_ea = mem.ea;
            store_value = load_memory_value(src_ea, 8);
            kind = "PUSH_MEM"; have = 1;
        }
    } else if (opcode == 0x8F && ((bytes[op + 1] >> 3) & 7u) == 0u) {
        MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, regs);
        if (mem.valid && ((mem.modrm >> 6) & 3u) != 3u) {
            store_ea = mem.ea;
            store_value = load_memory_value(rsp, 8);
            src_ea = rsp;
            kind = "POP_MEM"; have = 1;
        }
    } else {
        MEM_WRITE_EVENT ev;
        if (decode_memory_store(rip, regs, &ev)) {
            store_ea = ev.ea; store_value = ev.value;
            kind = "MOV"; have = 1;
        }
    }
    if (!have) return;

    int is_stack = store_ea >= UINT64_C(0x600000000000) &&
                   store_ea < UINT64_C(0x600000080000);
    int has_tf = (store_value & LWK_X86_EFLAGS_TF) != 0;
    if (watch_ea && store_ea == watch_ea) watched = 1;
    if (!watched && !(tf_trace && is_stack && has_tf)) return;

    uint64_t old_value = load_memory_value(store_ea, 8);
    fprintf(stderr,
            "[STACK_STORE] kind=%s rip=0x%016" PRIXPTR
            " dst_ea=0x%016" PRIXPTR " dst_old=0x%016" PRIX64
            " dst_new=0x%016" PRIX64 " src_ea=0x%016" PRIXPTR
            " src_value=0x%016" PRIX64 " rsp=0x%016" PRIX64
            " watched=%d step=%" PRIu64 "\n",
            kind, rip, store_ea, old_value, store_value, src_ea,
            src_ea ? load_memory_value(src_ea, 8) : store_value,
            rsp, watched, g_p33_step);
}


void prepare_current_instruction(uintptr_t rip,
                                        const GPR_SNAPSHOT* regs) {
    /* Host bindings can return through host-backed code while tracing. */
    if (!g_image_base || rip < g_image_base || rip >= g_image_end) {
        g_pending_write.valid = 0;
        return;
    }
    stack_store_probe(rip, regs);
    g_pending_write.valid = decode_memory_store(rip, regs, &g_pending_write.event);
    if (g_pending_write.valid) {
        size_t width = g_pending_write.event.width;
        if (width > sizeof(uint64_t)) width = sizeof(uint64_t);
        memcpy(&g_pending_write.event.old_value,
               (const void*)g_pending_write.event.ea, width);
    }

    /* Never write the instrumentation TF bit into guest-visible stack data. */
}

#endif /* !_WIN32 */

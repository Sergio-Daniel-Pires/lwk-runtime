#include "nt/pointer_provenance.h"
#include <stdio.h>
#include <stdlib.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#include "nt/platform/platform.h"
#include <string.h>

// === Classification context ===
static struct {
    uintptr_t image_base, image_end;
    uintptr_t pool_base,  pool_end;
    uintptr_t kuser_base, kuser_end;
    int initialized;
} g_ptr_ctx;

void ptr_classify_init(uintptr_t image_base, uintptr_t image_end,
                       uintptr_t pool_base,  uintptr_t pool_end,
                       uintptr_t kuser_base, uintptr_t kuser_end) {
    g_ptr_ctx.image_base = image_base;
    g_ptr_ctx.image_end  = image_end;
    g_ptr_ctx.pool_base  = pool_base;
    g_ptr_ctx.pool_end   = pool_end;
    g_ptr_ctx.kuser_base = kuser_base;
    g_ptr_ctx.kuser_end  = kuser_end;
    g_ptr_ctx.initialized = 1;
}

ptr_class_t ptr_classify(uintptr_t p) {
    if (!g_ptr_ctx.initialized) {
        // No guest regions registered yet — assume host pointer (safe)
        // Once ptr_classify_init is called, guest regions become active
        if (p < 0x10000) return PTR_CLASS_LOW32;
        return PTR_CLASS_HOST;
    }
    if (p >= g_ptr_ctx.image_base && p < g_ptr_ctx.image_end) return PTR_CLASS_IMAGE;
    if (p >= g_ptr_ctx.pool_base && p < g_ptr_ctx.pool_end)   return PTR_CLASS_POOL;
    if (p >= g_ptr_ctx.kuser_base && p < g_ptr_ctx.kuser_end) return PTR_CLASS_KUSER;
    if (p < 0x10000) return PTR_CLASS_LOW32;
    return PTR_CLASS_HOST;
}

// Signal-safe write of a message to stderr
static void safe_write(const char* s) {
    size_t len = 0;
    while (s[len]) len++;
    write(STDERR_FILENO, s, len);
}

static void safe_hex(uint64_t v) {
    char buf[19];
    int i = 18;
    buf[i--] = 0;
    if (v == 0) { safe_write("0x0"); return; }
    while (v && i >= 2) {
        unsigned d = v & 0xF;
        buf[i--] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v >>= 4;
    }
    buf[i--] = 'x';
    buf[i--] = '0';
    write(STDERR_FILENO, &buf[i + 1], 18 - i - 1);
}

static const char* class_name(ptr_class_t c) {
    switch (c) {
        case PTR_CLASS_IMAGE:   return "IMAGE";
        case PTR_CLASS_POOL:    return "POOL";
        case PTR_CLASS_STACK:   return "STACK";
        case PTR_CLASS_KUSER:   return "KUSER";
        case PTR_CLASS_HOST:    return "HOST";
        case PTR_CLASS_LIBC:    return "LIBC";
        case PTR_CLASS_LOW32:   return "LOW32(truncated)";
        case PTR_CLASS_UNKNOWN: return "UNKNOWN";
        default: return "?";
    }
}

void ptr_die(uintptr_t ptr, ptr_class_t class, const char* stub,
             const char* file, int line, const char* assert_type) {
    // Signal-safe: use only write(), no printf/malloc
    safe_write("\n=== GUEST_PTR_VIOLATION ===\n");
    safe_write("  assert: "); safe_write(assert_type); safe_write("\n");
    safe_write("  stub:   "); safe_write(stub ? stub : "?"); safe_write("\n");
    safe_write("  ptr:    "); safe_hex(ptr); safe_write("\n");
    safe_write("  class:  "); safe_write(class_name(class)); safe_write("\n");
    safe_write("  file:   "); safe_write(file ? file : "?"); safe_write("\n");
    // line as decimal
    char lbuf[32];
    int li = snprintf(lbuf, sizeof(lbuf), "  line:   %d\n", line);
    if (li > 0) write(STDERR_FILENO, lbuf, (size_t)li);
    safe_write("  action: ABORT (fail-fast — guest ptr crossed host boundary)\n");
    safe_write("=== END VIOLATION ===\n\n");
    _exit(1);
}

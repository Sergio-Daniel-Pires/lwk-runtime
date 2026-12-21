#include "nt/pointer_provenance.h"
#include "runtime/address_space.h"
#include "runtime/memory_region.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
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

int ptr_is_host_addressable(uintptr_t p) {
    return lwk_address_space_lookup_host((const void*)p) != NULL;
}

ptr_class_t ptr_classify(uintptr_t p) {
    /* The live address-space registry takes precedence over legacy range
     * profiles. This keeps guest identity independent from VA placement. */
    const LwkGuestRegion* guest = lwk_address_space_lookup_guest((uint64_t)p);
    if (guest) {
        switch (guest->region_class) {
            case LWK_REGION_IMAGE_CODE:
            case LWK_REGION_IMAGE_DATA:
            case LWK_REGION_KERNEL_EXPORT:
                return PTR_CLASS_IMAGE;
            case LWK_REGION_POOL:
                return PTR_CLASS_POOL;
            case LWK_REGION_KUSER:
                return PTR_CLASS_KUSER;
            case LWK_REGION_STACK:
            case LWK_REGION_RETURN_GATE:
                return PTR_CLASS_STACK;
            case LWK_REGION_OBJECT:
            case LWK_REGION_BUFFER:
                return PTR_CLASS_OBJECT;
            case LWK_REGION_UNKNOWN:
            default:
                return PTR_CLASS_UNKNOWN;
        }
    }
    const lwk_memory_region_t* legacy_guest = lwk_mem_region_lookup((uint64_t)p);
    if (legacy_guest) {
        switch (legacy_guest->kind) {
            case MEM_IMAGE: return PTR_CLASS_IMAGE;
            case MEM_POOL: return PTR_CLASS_POOL;
            case MEM_KUSER: return PTR_CLASS_KUSER;
            case MEM_KERNEL_OBJECT: return PTR_CLASS_OBJECT;
            case MEM_HOST: return PTR_CLASS_HOST;
            case MEM_UNKNOWN: break;
        }
    }
    if (lwk_address_space_lookup_host((const void*)p)) return PTR_CLASS_HOST;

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
        case PTR_CLASS_OBJECT:  return "GUEST_OBJECT";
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

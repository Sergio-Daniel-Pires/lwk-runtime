#include "nt/guest_ptr.h"
#include "runtime/memory_region.h"
#include "driver/log.h"
#include <string.h>
#include <stdlib.h>

// === Internal region table (wraps memory_region for now) ===

static const char* region_kind_name(guest_region_kind_t k) {
    switch (k) {
        case GUEST_REGION_POOL:      return "POOL";
        case GUEST_REGION_KUSER:     return "KUSER";
        case GUEST_REGION_IMAGE:     return "IMAGE";
        case GUEST_REGION_MEMREGION: return "MEMREGION";
        case GUEST_REGION_STACK:     return "STACK";
        case GUEST_REGION_UNKNOWN:   return "UNKNOWN";
        default:                     return "?";
    }
}

// === Classification: determine region kind from guest address ===

static guest_region_kind_t classify_guest_address(uint64_t addr) {
    // Stack range: 0x7FF000000000 - 0x800000000000
    if (addr >= 0x7FF000000000ULL && addr < 0x800000000000ULL)
        return GUEST_REGION_STACK;

    // Kernel pool: 0xFFFF800000000000 - 0xFFFF810000000000
    if (addr >= 0xFFFF800000000000ULL && addr < 0xFFFF810000000000ULL)
        return GUEST_REGION_POOL;

    // KUSER: 0xFFFFF78000000000 - 0xFFFFF78000001000
    if (addr >= 0xFFFFF78000000000ULL && addr < 0xFFFFF78000001000ULL)
        return GUEST_REGION_KUSER;

    // Image: 0x140000000 - 0x170000000 (approximate)
    if (addr >= 0x140000000ULL && addr < 0x170000000ULL)
        return GUEST_REGION_IMAGE;

    // Check registered memory_regions
    void* host = lwk_mem_ptr(addr);
    if (host) return GUEST_REGION_MEMREGION;

    return GUEST_REGION_UNKNOWN;
}

// === Main translation function ===

guest_ptr_result_t runtime_guest_to_host(
    uint64_t        guest_ptr,
    size_t          requested_bytes,
    guest_access_t  access
) {
    guest_ptr_result_t r;
    memset(&r, 0, sizeof(r));
    r.guest_original = guest_ptr;
    r.region = GUEST_REGION_UNKNOWN;
    r.region_name = "UNKNOWN";
    r.exact = false;

    // NULL pointer
    if (guest_ptr == 0) {
        r.fail_reason = "NULL guest pointer";
        return r;
    }

    // Classify
    guest_region_kind_t kind = classify_guest_address(guest_ptr);
    r.region = kind;
    r.region_name = region_kind_name(kind);

    switch (kind) {
    case GUEST_REGION_STACK:
        // Pass-through as identity. Stack is shared between guest and host.
        r.host_ptr = (void*)(uintptr_t)guest_ptr;
        r.available_bytes = 4096; // best-effort: assume at least 1 page
        r.exact = true;
        r.fail_reason = NULL;
        return r;

    case GUEST_REGION_POOL:
    case GUEST_REGION_KUSER:
    case GUEST_REGION_MEMREGION:
    case GUEST_REGION_IMAGE: {
        size_t cap = requested_bytes > 0 ? requested_bytes : 64; // default 64 bytes
        if (access == GUEST_ACCESS_STRING || access == GUEST_ACCESS_WSTRING) {
            cap = requested_bytes; // use the bound
        }
        if (access == GUEST_ACCESS_FREE) {
            cap = 0; // free doesn't need size
        }

        void* host = lwk_mem_ptr(guest_ptr);
        if (host) {
            r.host_ptr = host;
            r.exact = true;
            r.fail_reason = NULL;

            // Get available bytes from the region
            // Re-scan to find the exact region for bounds
            for (int i = 0; i < 128; i++) {
                // We can't access g_regions directly from here since it's static
                // in memory_region.c. Use a simpler approach: assume 64KB
                // if we have a valid translation.
            }
            // Conservative: assume at least requested_bytes are available
            r.available_bytes = cap;
            return r;
        }

        // Address is in the range but not in any registered region
        r.fail_reason = "guest address in known range but not backed by any memory region";
        return r;
    }

    case GUEST_REGION_UNKNOWN:
    default: {
        // Check if it's a plausible HOST pointer that leaked
        // (0x500000000000 - 0x7F0000000000 range)
        if (guest_ptr >= 0x500000000000ULL && guest_ptr < 0x7F0000000000ULL) {
            r.fail_reason = "UNKNOWN region — looks like leaked HOST pointer "
                           "(was a host address passed back to the driver?)";
        } else if (guest_ptr < 0x10000) {
            r.fail_reason = "UNKNOWN region — small integer, not a pointer";
        } else if (guest_ptr < 0x800000000000ULL) {
            r.fail_reason = "UNKNOWN region — appears to be a truncated/computed Windows user VA "
                           "(likely 32-bit arithmetic on a 64-bit host pointer)";
        } else {
            r.fail_reason = "UNKNOWN region — no translation available";
        }
        return r;
    }
    }
}

// === Region registration ===

void guest_ptr_register_region(
    uint64_t             guest_base,
    size_t               size,
    void*                host_base,
    guest_region_kind_t  kind,
    const char*          name
) {
    lwk_memory_region_t reg;
    memset(&reg, 0, sizeof(reg));
    reg.guest_base = guest_base;
    reg.size       = size;
    reg.host_base  = host_base;
    reg.perms      = MEM_PERM_READ | MEM_PERM_WRITE;
    reg.kind       = (lwk_mem_kind_t)kind; // compatible enum values
    reg.name       = name;
    lwk_mem_region_add(&reg);
}

// === HOST_PTR_LEAK detection ===

void guest_ptr_detect_host_leak(uint64_t value, const char* context) {
    // Host pointers are typically in 0x500000000000 - 0x7F0000000000 or 0x7F0000000000 - 0x800000000000
    // If a guest stub receives a value in this range, it might be a leaked host pointer.
    if (value >= 0x500000000000ULL && value < 0x7F0000000000ULL) {
        LOG_WARN("[HOST_PTR_LEAK] value=0x%lx looks like host heap pointer, context=%s",
                 (unsigned long)value, context ? context : "?");
    }
}

// === Diagnostics ===

const char* guest_ptr_describe(uint64_t guest) {
    guest_region_kind_t kind = classify_guest_address(guest);

    switch (kind) {
    case GUEST_REGION_POOL: {
        void* host = lwk_mem_ptr(guest);
        if (host) {
            static char buf[128];
            snprintf(buf, sizeof(buf), "POOL guest=0x%lx host=%p offset=0x%lx",
                     (unsigned long)guest, host,
                     (unsigned long)((uintptr_t)host - (uintptr_t)lwk_mem_ptr(
                         guest & ~0xFFFFULL))); // approximate
            return buf;
        }
        return "POOL (not backed)";
    }
    case GUEST_REGION_KUSER:   return "KUSER_SHARED_DATA";
    case GUEST_REGION_IMAGE:   return "IMAGE (PE)";
    case GUEST_REGION_MEMREGION: {
        void* host = lwk_mem_ptr(guest);
        if (host) {
            static char buf[96];
            snprintf(buf, sizeof(buf), "MEMREGION host=%p", host);
            return buf;
        }
        return "MEMREGION (not backed)";
    }
    case GUEST_REGION_STACK:   return "STACK (identity mapping)";
    case GUEST_REGION_UNKNOWN:
    default:
        if (guest < 0x10000) return "SMALL_INT";
        if (guest >= 0x500000000000ULL && guest < 0x7F0000000000ULL)
            return "UNKNOWN (HOST_PTR_LEAK?)";
        if (guest < 0x800000000000ULL)
            return "UNKNOWN (truncated Windows UA?)";
        return "UNKNOWN";
    }
}

void guest_ptr_dump_regions(void) {
    lwk_mem_region_dump();
}

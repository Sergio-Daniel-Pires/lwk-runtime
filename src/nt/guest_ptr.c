#include "nt/guest_ptr.h"
#include "nt/kuser_shared_data.h"
#include "nt/kernel_profile.h"
#include "nt/amd64_processor_layout.h"

extern void lwk_test_guest_memory_milestone(uint64_t guest_address,
                                             size_t size, int access,
                                             const void* host_ptr)
    __attribute__((weak));
#include "runtime/address_space.h"
#include "runtime/memory_region.h"
#include "nt/pointer_provenance.h"
#include "nt/trap_stubs.h"
#include "driver/log.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "nt/guest_address_profile.h"

void lwk_watch_activate(uintptr_t pool_page) {
    (void)pool_page; /* mprotect approach blocked by kernel; dummy */
}

int      lwk_watch_is_active(void)  { return 0; }
uintptr_t lwk_watch_page(void)       { return 0; }
void     lwk_watch_deactivate(void)  {}

// Backing table accessors (defined in pool_stubs.c)
extern void*    kernel_pool_backing_ptr(void);
extern uint64_t kernel_pool_guest_base(void);
extern size_t   kernel_pool_total_size(void);

// Forward declaration
static const char* find_known_backing(uintptr_t hp);

static int strict_leak_should_trap(void) {
    const char* policy = getenv("LWK_STRICT_LEAK_POLICY");
    return lwk_address_mode_is_strict() &&
           (!policy || strcmp(policy, "log") != 0);
}

static guest_region_kind_t guest_kind_from_lwk(LwkRegionClass region_class) {
    switch (region_class) {
        case LWK_REGION_KUSER: return GUEST_REGION_KUSER;
        case LWK_REGION_POOL: return GUEST_REGION_POOL;
        case LWK_REGION_IMAGE_CODE:
        case LWK_REGION_IMAGE_DATA:
        case LWK_REGION_KERNEL_EXPORT: return GUEST_REGION_IMAGE;
        case LWK_REGION_STACK: return GUEST_REGION_STACK;
        case LWK_REGION_RETURN_GATE: return GUEST_REGION_RETURN_GATE;
        case LWK_REGION_OBJECT: return GUEST_REGION_OBJECT;
        case LWK_REGION_BUFFER: return GUEST_REGION_MEMREGION;
        default: return GUEST_REGION_MEMREGION;
    }
}

static guest_region_kind_t guest_kind_from_mem(lwk_mem_kind_t kind) {
    switch (kind) {
        case MEM_KUSER: return GUEST_REGION_KUSER;
        case MEM_POOL: return GUEST_REGION_POOL;
        case MEM_IMAGE: return GUEST_REGION_IMAGE;
        case MEM_KERNEL_OBJECT: return GUEST_REGION_OBJECT;
        case MEM_HOST:
        case MEM_UNKNOWN:
        default: return GUEST_REGION_MEMREGION;
    }
}

// === Internal region table (wraps memory_region for now) ===

static const char* region_kind_name(guest_region_kind_t k) {
    switch (k) {
        case GUEST_REGION_POOL:      return "POOL";
        case GUEST_REGION_KUSER:     return "KUSER";
        case GUEST_REGION_IMAGE:     return "IMAGE";
        case GUEST_REGION_MEMREGION: return "MEMREGION";
        case GUEST_REGION_STACK:     return "STACK";
        case GUEST_REGION_OBJECT:    return "OBJECT";
        case GUEST_REGION_RETURN_GATE: return "RETURN_GATE";
        case GUEST_REGION_UNKNOWN:   return "UNKNOWN";
        default:                     return "?";
    }
}

// Validate that a null terminator exists within the given bound.
// Returns the actual string length (up to bound), or bound if no terminator found.
static size_t validate_string_terminator(const void* host, size_t bound, int is_wide) {
    if (!host || bound == 0) return bound;
    if (is_wide) {
        size_t units = bound / sizeof(uint16_t);
        const uint16_t* wide = (const uint16_t*)host;
        for (size_t i = 0; i < units; ++i)
            if (wide[i] == 0) return i * sizeof(uint16_t);
        return bound;
    }
    const uint8_t* p = (const uint8_t*)host;
    for (size_t i = 0; i < bound; i++) {
        if (p[i] == 0) {
            return i;
        }
    }
    return bound; // no terminator found within bound
}

// === Classification: determine region kind from guest address ===

static guest_region_kind_t classify_guest_address(uint64_t addr) {
    /* Live registry entries are authoritative. Numeric ranges below remain
     * only as compatibility fallback for legacy regions not yet registered. */
    const LwkGuestRegion* registered = lwk_address_space_lookup_guest(addr);
    if (registered) return guest_kind_from_lwk(registered->region_class);
    const lwk_memory_region_t* memory_region = lwk_mem_region_lookup(addr);
    if (memory_region) return guest_kind_from_mem(memory_region->kind);

    /* KUSER has a fixed Windows ABI address; keep this fallback in every mode. */
    if (addr >= KUSER_SHARED_DATA_ADDRESS &&
        addr - KUSER_SHARED_DATA_ADDRESS < KUSER_SHARED_DATA_SIZE)
        return GUEST_REGION_KUSER;

    /* Unregistered legacy ranges are recognized only in native compatibility
     * mode. Fidelity modes require a live region registration. */
    if (lwk_address_mode() != LWK_ADDRESS_MODE_NATIVE)
        return GUEST_REGION_UNKNOWN;

    // Legacy identity-mapped stack range.
    if (addr >= 0x7FF000000000ULL && addr < 0x800000000000ULL)
        return GUEST_REGION_STACK;

    // Kernel pool (mapped at 0x700000000000 in LWK user-space)
    if (addr >= 0x700000000000ULL && addr < 0x708000000000ULL)
        return GUEST_REGION_POOL;

    // Legacy kernel pool range (0xFFFF8000xxxxxxxx) — for diagnostics
    if (addr >= 0xFFFF800000000000ULL && addr < 0xFFFF810000000000ULL)
        return GUEST_REGION_POOL;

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
    r.status = LWK_TRANSLATE_OK;

    if (requested_bytes && (uint64_t)requested_bytes > UINT64_MAX - guest_ptr) {
        r.status = LWK_TRANSLATE_OVERFLOW;
        r.fail_reason = "guest_va + length overflows 64-bit";
        return r;
    }
    if (guest_ptr == 0) {
        r.status = LWK_TRANSLATE_UNMAPPED;
        r.fail_reason = "NULL guest pointer";
        return r;
    }

    const LwkGuestRegion* mapped = lwk_address_space_lookup_guest(guest_ptr);
    if (mapped && (lwk_address_mode_is_hybrid() || lwk_address_mode_is_strict() ||
        lwk_address_mode_is_windows_profile() || mapped->region_class == LWK_REGION_OBJECT)) {
        uint32_t required = (access == GUEST_ACCESS_WRITE || access == GUEST_ACCESS_FREE)
            ? LWK_REGION_PERM_WRITE : LWK_REGION_PERM_READ;
        size_t size = requested_bytes ? requested_bytes : 1;
        uint64_t offset = guest_ptr - mapped->guest_base;
        if (offset >= mapped->size || size > mapped->size - (size_t)offset) {
            r.status = LWK_TRANSLATE_OUT_OF_BOUNDS;
            r.fail_reason = "requested range exceeds the registered region";
            return r;
        }
        if ((mapped->permissions & required) != required) {
            r.status = LWK_TRANSLATE_PERMISSION_DENIED;
            r.fail_reason = "registered region lacks the requested permission";
            return r;
        }
        void* host = (access == GUEST_ACCESS_FREE)
            ? lwk_address_space_translate_write(guest_ptr, size)
            : ((required == LWK_REGION_PERM_WRITE)
                ? lwk_address_space_translate_write(guest_ptr, size)
                : lwk_address_space_translate_read(guest_ptr, size));
        if (!host) {
            r.status = LWK_TRANSLATE_INTERNAL_ERROR;
            r.fail_reason = "registered region translation failed";
            return r;
        }
        if (lwk_test_guest_memory_milestone)
            lwk_test_guest_memory_milestone(guest_ptr, size, access, host);
        r.host_ptr = host;
        r.available_bytes = mapped->size - (size_t)offset;
        r.exact = true;
        r.region = guest_kind_from_lwk(mapped->region_class);
        r.region_name = region_kind_name(r.region);
        r.fail_reason = NULL;
        return r;
    }

    guest_region_kind_t kind = classify_guest_address(guest_ptr);
    r.region = kind;
    r.region_name = region_kind_name(kind);

    switch (kind) {
    case GUEST_REGION_STACK:
        if (lwk_address_mode_is_strict()) {
            r.status = LWK_TRANSLATE_UNMAPPED;
            r.fail_reason = "STRICT requires an explicitly registered stack region";
            return r;
        }
        r.host_ptr = (void*)(uintptr_t)guest_ptr;
        r.available_bytes = 4096;
        r.exact = true;
        r.fail_reason = NULL;
        return r;

    case GUEST_REGION_POOL: {
        if (lwk_address_mode_is_strict()) {
            r.status = LWK_TRANSLATE_UNMAPPED;
            r.fail_reason = "STRICT requires an explicitly registered pool region";
            return r;
        }
        extern int kernel_pool_is_mapped(void);
        if (kernel_pool_is_mapped()) {
            r.host_ptr = (void*)(uintptr_t)guest_ptr;
            r.available_bytes = requested_bytes > 0 ? requested_bytes : 64;
            r.exact = true;
            r.fail_reason = NULL;
            if (access == GUEST_ACCESS_STRING || access == GUEST_ACCESS_WSTRING) {
                int is_wide = (access == GUEST_ACCESS_WSTRING);
                size_t term_off = validate_string_terminator(r.host_ptr, r.available_bytes, is_wide);
                if (term_off >= r.available_bytes) {
                    r.fail_reason = "STRING access: no null terminator within bound";
                } else {
                    r.available_bytes = term_off + (is_wide ? 2 : 1);
                }
            }
            return r;
        }
        __attribute__((fallthrough));
    }
    case GUEST_REGION_KUSER:
    case GUEST_REGION_OBJECT:
    case GUEST_REGION_RETURN_GATE:
    case GUEST_REGION_MEMREGION:
    case GUEST_REGION_IMAGE: {
        if (lwk_address_mode_is_strict()) {
            r.status = LWK_TRANSLATE_UNMAPPED;
            r.fail_reason = "STRICT requires an explicitly registered memory region";
            return r;
        }
        size_t cap = requested_bytes > 0 ? requested_bytes : 64;
        if (access == GUEST_ACCESS_STRING || access == GUEST_ACCESS_WSTRING)
            cap = requested_bytes;
        if (access == GUEST_ACCESS_FREE)
            cap = 0;

        void* host = lwk_mem_ptr(guest_ptr);
        if (host) {
            r.host_ptr = host;
            r.exact = true;
            r.fail_reason = NULL;
            r.available_bytes = cap;
            if (access == GUEST_ACCESS_STRING || access == GUEST_ACCESS_WSTRING) {
                int is_wide = (access == GUEST_ACCESS_WSTRING);
                size_t term_off = validate_string_terminator(host, cap, is_wide);
                if (term_off >= cap) {
                    r.fail_reason = "STRING access: no null terminator within bound";
                    r.available_bytes = cap;
                } else {
                    r.available_bytes = term_off + (is_wide ? 2 : 1);
                }
            }
            return r;
        }

        r.status = LWK_TRANSLATE_UNMAPPED;
        r.fail_reason = "guest address in known range but not backed by any memory region";
        return r;
    }

    case GUEST_REGION_UNKNOWN:
    default: {
        const char* backing = find_known_backing(guest_ptr);
        if (backing) {
            r.status = LWK_TRANSLATE_ADDRESS_CLASS_MISMATCH;
            r.fail_reason = "HOST_BACKING_LEAK — pointer belongs to host backing but "
                           "appeared in guest context (likely POOL_REDIR artifact)";
            r.region_name = backing;
            return r;
        }
        if (guest_ptr >= 0x500000000000ULL && guest_ptr < 0x7F0000000000ULL) {
            r.status = LWK_TRANSLATE_ADDRESS_CLASS_MISMATCH;
            r.fail_reason = "UNKNOWN region — looks like leaked HOST pointer "
                           "(was a host address passed back to the driver?)";
        } else if (guest_ptr < 0x10000) {
            r.status = LWK_TRANSLATE_ADDRESS_CLASS_MISMATCH;
            r.fail_reason = "UNKNOWN region — small integer, not a pointer";
        } else if (guest_ptr < 0x800000000000ULL) {
            r.status = LWK_TRANSLATE_ADDRESS_CLASS_MISMATCH;
            r.fail_reason = "UNKNOWN region — appears to be a truncated/computed Windows user VA "
                           "(likely 32-bit arithmetic on a 64-bit host pointer)";
        } else {
            r.status = LWK_TRANSLATE_UNMAPPED;
            r.fail_reason = "UNKNOWN region — no translation available";
        }
        return r;
    }
    }
}

const char* lwk_translate_status_name(lwk_translate_status_t status) {
    switch (status) {
        case LWK_TRANSLATE_OK: return "OK";
        case LWK_TRANSLATE_UNMAPPED: return "UNMAPPED";
        case LWK_TRANSLATE_OUT_OF_BOUNDS: return "OUT_OF_BOUNDS";
        case LWK_TRANSLATE_PERMISSION_DENIED: return "PERMISSION_DENIED";
        case LWK_TRANSLATE_ADDRESS_CLASS_MISMATCH: return "ADDRESS_CLASS_MISMATCH";
        case LWK_TRANSLATE_OVERFLOW: return "OVERFLOW";
        case LWK_TRANSLATE_INTERNAL_ERROR: return "INTERNAL_ERROR";
        default: return "?";
    }
}

bool runtime_host_to_guest(const void* host, uint64_t* guest_out) {
    const LwkGuestRegion* region;
    uintptr_t address;
    if (!host || !guest_out) return false;
    region = lwk_address_space_lookup_host(host);
    if (!region) return false;
    address = (uintptr_t)host;
    *guest_out = region->guest_base + (address - (uintptr_t)region->host_base);
    return true;
}

lwk_probe_result_t runtime_probe_guest_read(
    uint64_t guest_address,
    uint64_t length,
    uint64_t alignment,
    int previous_mode
) {
    if (length == 0) return LWK_PROBE_OK;
    if (alignment == 0 || (alignment & (alignment - 1)) != 0 ||
        (guest_address & (alignment - 1)) != 0)
        return LWK_PROBE_MISALIGNED;
    if (guest_address > UINT64_MAX - (length - 1))
        return LWK_PROBE_OVERFLOW;

    uint64_t last = guest_address + length - 1;
    if (previous_mode == 1) {
        LWK_KERNEL_PROFILE profile;
        lwk_kernel_profile_get(&profile);
        uint64_t highest_user = profile.highest_user_address_valid
            ? profile.highest_user_address
            : LWK_AMD64_DEFAULT_HIGHEST_USER_ADDRESS;
        const LwkGuestRegion* region = lwk_address_space_lookup_guest(guest_address);
        if ((region && region->region_class != LWK_REGION_BUFFER) ||
            guest_address > highest_user || last > highest_user)
            return LWK_PROBE_WRONG_ADDRESS_CLASS;
    }

    guest_ptr_result_t translated = runtime_guest_to_host(
        guest_address, (size_t)length, GUEST_ACCESS_READ);
    if (!translated.host_ptr || !translated.exact ||
        translated.available_bytes < length)
        return LWK_PROBE_UNMAPPED;
    return LWK_PROBE_OK;
}

lwk_probe_result_t runtime_probe_guest_write(
    uint64_t guest_address,
    uint64_t length,
    uint64_t alignment,
    int previous_mode
) {
    if (length == 0) return LWK_PROBE_OK;
    if (alignment == 0 || (alignment & (alignment - 1)) != 0 ||
        (guest_address & (alignment - 1)) != 0)
        return LWK_PROBE_MISALIGNED;
    if (guest_address > UINT64_MAX - (length - 1))
        return LWK_PROBE_OVERFLOW;

    uint64_t last = guest_address + length - 1;
    if (previous_mode == 1) {
        LWK_KERNEL_PROFILE profile;
        lwk_kernel_profile_get(&profile);
        uint64_t highest_user = profile.highest_user_address_valid
            ? profile.highest_user_address
            : LWK_AMD64_DEFAULT_HIGHEST_USER_ADDRESS;
        const LwkGuestRegion* region = lwk_address_space_lookup_guest(guest_address);
        if ((region && region->region_class != LWK_REGION_BUFFER) ||
            guest_address > highest_user || last > highest_user)
            return LWK_PROBE_WRONG_ADDRESS_CLASS;
    }

    guest_ptr_result_t translated = runtime_guest_to_host(
        guest_address, (size_t)length, GUEST_ACCESS_WRITE);
    if (!translated.host_ptr || !translated.exact ||
        translated.available_bytes < length)
        return LWK_PROBE_UNMAPPED;
    return LWK_PROBE_OK;
}

// === Region registration ===

int runtime_guest_wstring_span(uint64_t guest, const uint16_t** units,
                               size_t* chars_span) {
    if (units) *units = NULL;
    if (chars_span) *chars_span = 0;
    if (!guest) return -1;
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(guest);
    if (!region || !(region->permissions & LWK_REGION_PERM_READ)) return -1;
    uint64_t offset = guest - region->guest_base;
    if (offset >= region->size) return -1;
    size_t available = (size_t)(region->size - offset);
    void* host = lwk_address_space_translate_read(guest, available);
    if (!host) return -1;
    const uint16_t* wide = (const uint16_t*)host;
    size_t max_units = available / sizeof(uint16_t);
    size_t chars = 0;
    while (chars < max_units && wide[chars]) ++chars;
    if (units) *units = wide;
    if (chars_span) *chars_span = chars;
    return 0;
}

int runtime_guest_string_span(uint64_t guest, const char** text,
                              size_t* bytes_span) {
    if (text) *text = NULL;
    if (bytes_span) *bytes_span = 0;
    if (!guest) return -1;
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(guest);
    if (!region || !(region->permissions & LWK_REGION_PERM_READ)) return -1;
    uint64_t offset = guest - region->guest_base;
    if (offset >= region->size) return -1;
    size_t available = (size_t)(region->size - offset);
    void* host = lwk_address_space_translate_read(guest, available);
    if (!host) return -1;
    const char* narrow = (const char*)host;
    size_t bytes = 0;
    while (bytes < available && narrow[bytes]) ++bytes;
    if (text) *text = narrow;
    if (bytes_span) *bytes_span = bytes;
    return 0;
}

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
    switch (kind) {
        case GUEST_REGION_KUSER: reg.kind = MEM_KUSER; break;
        case GUEST_REGION_POOL: reg.kind = MEM_POOL; break;
        case GUEST_REGION_IMAGE: reg.kind = MEM_IMAGE; break;
        case GUEST_REGION_OBJECT:
        case GUEST_REGION_RETURN_GATE:
        case GUEST_REGION_STACK:
            reg.kind = MEM_KERNEL_OBJECT;
            break;
        case GUEST_REGION_MEMREGION:
        case GUEST_REGION_UNKNOWN:
        default:
            reg.kind = MEM_UNKNOWN;
            break;
    }
    reg.name       = name;
    lwk_mem_region_add(&reg);
}

// Check if a host pointer is inside a known backing buffer.
// Returns the backing name, or NULL if unknown.
static const char* find_known_backing(uintptr_t hp) {
    // If pool is mapped at guest VA, the pool range IS the backing
    extern int kernel_pool_is_mapped(void);
    if (kernel_pool_is_mapped()) {
        extern uint64_t kernel_pool_guest_base(void);
        extern size_t kernel_pool_total_size(void);
        uint64_t base = kernel_pool_guest_base();
        size_t size = kernel_pool_total_size();
        if (hp >= base && hp < base + size) return "kernel_pool (mapped, identity)";
    }
    // Check against kernel pool backing (fallback mode)
    void* kp_backing = kernel_pool_backing_ptr();
    if (kp_backing) {
        uintptr_t start = (uintptr_t)kp_backing;
        size_t size = kernel_pool_total_size();
        if (hp >= start && hp < start + size) return "kernel_pool_backing";
    }
    return NULL;
}

// === HOST_PTR_LEAK detection ===

void guest_ptr_detect_host_leak(uint64_t value, const char* context) {
    const char* backing = find_known_backing((uintptr_t)value);
    if (backing) {
        if (strict_leak_should_trap()) {
            ptr_die((uintptr_t)value, PTR_CLASS_HOST, "HOST_POINTER_LEAK",
                    __FILE__, __LINE__, context ? context : "unknown");
            return;
        }
        LOG_WARN("[HOST_PTR_LEAK] value=0x%lx belongs to backing '%s', context=%s",
                 (unsigned long)value, backing, context ? context : "?");
    } else if (value >= 0x7F0000000000ULL && value < 0x800000000000ULL) {
        // Stack range — likely a legitimate stack pointer, not a leak
        return;
    } else if (value >= 0x140000000ULL && value < 0x170000000ULL) {
        // Image range — legitimate PE pointer
        return;
    } else if (value > 0x100000000000ULL) {
        // High address — may be a host pointer we don't track yet
        LOG_WARN("[HOST_PTR_LEAK] value=0x%lx (high, unknown backing) context=%s",
                 (unsigned long)value, context ? context : "?");
    }
}

void guest_ptr_detect_host_backing_leak(uint64_t value, const char* context) {
    const char* backing = find_known_backing((uintptr_t)value);
    if (backing) {
        if (strict_leak_should_trap()) {
            ptr_die((uintptr_t)value, PTR_CLASS_HOST, "HOST_BACKING_LEAK",
                    __FILE__, __LINE__, context ? context : "unknown");
            return;
        }
        LOG_WARN("[HOST_BACKING_LEAK] value=0x%lx is from backing '%s' but appeared in guest context=%s",
                 (unsigned long)value, backing, context ? context : "?");
    }
}

// === Raw pointer fallback gate ===
int guest_ptr_allow_raw_fallback(void) {
    if (lwk_address_mode_is_strict()) return 0;
    const char* env = getenv("LWK_NO_RAW_FALLBACK");
    const char* allow = getenv("LWK_ALLOW_RAW_FALLBACK");
    if (env && atoi(env)) return 0;
    if (allow && atoi(allow)) return 1;
    return 1; // native compatibility default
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
    case GUEST_REGION_OBJECT:  return "GUEST_OBJECT";
    case GUEST_REGION_RETURN_GATE: return "RETURN_GATE";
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

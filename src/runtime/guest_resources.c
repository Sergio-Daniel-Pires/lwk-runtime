#include "runtime/guest_resources.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

static size_t page_size(void) {
#ifndef _WIN32
    long value = sysconf(_SC_PAGESIZE);
    return value > 0 ? (size_t)value : 4096;
#else
    return 4096;
#endif
}

static int checked_add_u64(uint64_t a, uint64_t b, uint64_t* out) {
    if (!out || b > UINT64_MAX - a) return -1;
    *out = a + b;
    return 0;
}

static int checked_sub_u64(uint64_t a, uint64_t b, uint64_t* out) {
    if (!out || b > a) return -1;
    *out = a - b;
    return 0;
}

static int checked_align_up_size(size_t value, size_t alignment, size_t* out) {
    if (!out || !alignment || value > SIZE_MAX - (alignment - 1)) return -1;
    *out = (value + alignment - 1) & ~(alignment - 1);
    return 0;
}

#ifndef _WIN32
static int checked_align_up_u64(uint64_t value, uint64_t alignment,
                                uint64_t* out) {
    if (!out || !alignment || value > UINT64_MAX - (alignment - 1)) return -1;
    *out = (value + alignment - 1) & ~(alignment - 1);
    return 0;
}

static void stack_map_failure(uint64_t requested, int error_number) {
    fprintf(stderr, "[GUEST_STACK_MAP_FAILED] requested=0x%016" PRIX64
                    " errno=%s\n", requested, strerror(error_number));
}
#endif

int lwk_guest_stack_create_owned(LWK_GUEST_STACK* stack, uint64_t owner_id,
                                 uint64_t requested_guest_base,
                                 size_t usable_size) {
    if (!stack || stack->registered || !usable_size) return -1;
    memset(stack, 0, sizeof(*stack));
#ifdef _WIN32
    const size_t page = page_size();
    size_t aligned_usable = 0;
    if (checked_align_up_size(usable_size, page, &aligned_usable) != 0 ||
        requested_guest_base < page ||
        (requested_guest_base & (page - 1)) != 0)
        return -1;
    if (page > SIZE_MAX - page || aligned_usable > SIZE_MAX - (2 * page))
        return -1;
    const size_t mapping_size = aligned_usable + 2 * page;
    uint64_t reservation_base = requested_guest_base - page;
    void* mapping = VirtualAlloc((void*)(uintptr_t)reservation_base,
                                 mapping_size, MEM_RESERVE | MEM_COMMIT,
                                 PAGE_NOACCESS);
    if (!mapping || (uint64_t)(uintptr_t)mapping != reservation_base) {
        if (mapping) VirtualFree(mapping, 0, MEM_RELEASE);
        return -1;
    }
    uint8_t* usable = (uint8_t*)mapping + page;
    DWORD old_protect = 0;
    if (!VirtualProtect(usable, aligned_usable, PAGE_READWRITE, &old_protect)) {
        VirtualFree(mapping, 0, MEM_RELEASE);
        return -1;
    }
    uint64_t reservation_end = 0, guest_end = 0;
    if (checked_add_u64(reservation_base, mapping_size, &reservation_end) != 0 ||
        checked_add_u64(requested_guest_base, aligned_usable, &guest_end) != 0 ||
        lwk_address_space_register(requested_guest_base, usable, aligned_usable,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_STACK, owner_id, &stack->generation) != 0 ||
        lwk_address_space_record_producer(requested_guest_base, usable,
                                          aligned_usable, LWK_REGION_STACK,
                                          "guest-stack") != 0) {
        lwk_address_space_unregister(requested_guest_base);
        VirtualFree(mapping, 0, MEM_RELEASE);
        memset(stack, 0, sizeof(*stack));
        return -1;
    }
    stack->mapping = mapping;
    stack->mapping_size = mapping_size;
    stack->reservation_base = reservation_base;
    stack->reservation_end = reservation_end;
    stack->host_base = usable;
    stack->guest_base = requested_guest_base;
    stack->guest_end = guest_end;
    stack->size = aligned_usable;
    stack->guard_low_size = page;
    stack->guard_high_size = page;
    stack->owner_id = owner_id;
    stack->registered = 1;
    return 0;
#else
    const size_t page = page_size();
    size_t aligned_usable = 0;
    if (checked_align_up_size(usable_size, page, &aligned_usable) != 0)
        return -1;
    size_t guards = 0;
    if (page > SIZE_MAX - page) return -1;
    guards = page + page;
    if (aligned_usable > SIZE_MAX - guards) return -1;
    size_t mapping_size = aligned_usable + guards;
    int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK;
    void* requested = NULL;
    if (requested_guest_base) {
        uint64_t aligned_requested = 0;
        if (checked_align_up_u64(requested_guest_base, page,
                                 &aligned_requested) != 0 ||
            aligned_requested != requested_guest_base ||
            requested_guest_base < page)
            return -1;
        uint64_t reservation = 0;
        if (checked_sub_u64(requested_guest_base, page, &reservation) != 0)
            return -1;
        requested = (void*)(uintptr_t)reservation;
#ifdef MAP_FIXED_NOREPLACE
        flags |= MAP_FIXED_NOREPLACE;
#else
        stack_map_failure(requested_guest_base, ENOTSUP);
        return -1;
#endif
    }
    void* mapping = mmap(requested, mapping_size, PROT_NONE,
                         flags, -1, 0);
    if (mapping == MAP_FAILED) {
        stack_map_failure(requested_guest_base, errno);
        return -1;
    }
    if (requested && mapping != requested) {
        int saved_errno = EFAULT;
        munmap(mapping, mapping_size);
        stack_map_failure(requested_guest_base, saved_errno);
        return -1;
    }
    uint8_t* usable = (uint8_t*)mapping + page;
    if (mprotect(usable, aligned_usable, PROT_READ | PROT_WRITE) != 0) {
        int saved_errno = errno;
        munmap(mapping, mapping_size);
        stack_map_failure(requested_guest_base, saved_errno);
        return -1;
    }
    uint64_t reservation_base = (uint64_t)(uintptr_t)mapping;
    uint64_t reservation_end = 0;
    uint64_t guest_base = (uint64_t)(uintptr_t)usable;
    uint64_t guest_end = 0;
    if (checked_add_u64(reservation_base, mapping_size, &reservation_end) != 0 ||
        checked_add_u64(guest_base, aligned_usable, &guest_end) != 0) {
        munmap(mapping, mapping_size);
        return -1;
    }
    uint64_t generation = 0;
    if (lwk_address_space_register(guest_base, usable, aligned_usable,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_STACK, owner_id, &generation) != 0) {
        munmap(mapping, mapping_size);
        return -1;
    }
    if (lwk_address_space_record_producer(guest_base, usable, aligned_usable,
                                          LWK_REGION_STACK,
                                          "guest-stack") != 0) {
        lwk_address_space_unregister(guest_base);
        munmap(mapping, mapping_size);
        return -1;
    }
    stack->mapping = mapping;
    stack->mapping_size = mapping_size;
    stack->reservation_base = reservation_base;
    stack->reservation_end = reservation_end;
    stack->host_base = usable;
    stack->guest_base = guest_base;
    stack->guest_end = guest_end;
    stack->size = aligned_usable;
    stack->guard_low_size = page;
    stack->guard_high_size = page;
    stack->owner_id = owner_id;
    stack->generation = generation;
    stack->registered = 1;
    return 0;
#endif
}

int lwk_guest_stack_create(LWK_GUEST_STACK* stack, uint64_t requested_guest_base,
                           size_t usable_size) {
    return lwk_guest_stack_create_owned(stack, 0, requested_guest_base,
                                        usable_size);
}

int lwk_guest_stack_preflight(const LWK_GUEST_STACK* stack, uint64_t initial_rsp,
                              const char* phase) {
    if (!stack || !stack->registered || !stack->size) return -1;
    const char* when = phase && *phase ? phase : "PRE_DRIVERENTRY";
    uint64_t end = 0;
    if (checked_add_u64(stack->guest_base, stack->size, &end) != 0) {
        fprintf(stderr, "[STACK_PREFLIGHT_FAILURE] reason=range_overflow\n");
        return -1;
    }
    if (end < stack->guest_base || initial_rsp < stack->guest_base ||
        initial_rsp >= end || initial_rsp < 8) {
        fprintf(stderr, "[ADDRESS_SPACE_INVARIANT_FAILURE] resource=execution_stack"
                        " guest=0x%016" PRIX64 " kind=STACK reason=range"
                        " phase=%s\n", stack->guest_base, when);
        return -1;
    }
    uint64_t initial_rsp_minus_8 = 0;
    if (checked_sub_u64(initial_rsp, 8, &initial_rsp_minus_8) != 0) {
        fprintf(stderr, "[STACK_PREFLIGHT_FAILURE] reason=rsp_underflow\n");
        return -1;
    }
    const uint64_t points[] = {
        stack->guest_base, initial_rsp, initial_rsp_minus_8, end - 1
    };
    const size_t lengths[] = {1, 1, 8, 1};
    const uint32_t accesses[] = {
        LWK_REGION_PERM_READ, LWK_REGION_PERM_READ,
        LWK_REGION_PERM_WRITE, LWK_REGION_PERM_WRITE
    };
    for (size_t i = 0; i < sizeof(points) / sizeof(points[0]); ++i) {
        const LwkGuestRegion* region = lwk_address_space_lookup_guest(points[i]);
        void* backing = (accesses[i] == LWK_REGION_PERM_WRITE)
            ? lwk_address_space_translate_write(points[i], lengths[i])
            : lwk_address_space_translate_read(points[i], lengths[i]);
        if (!region || region->region_class != LWK_REGION_STACK || !backing) {
            fprintf(stderr, "[ADDRESS_SPACE_INVARIANT_FAILURE]"
                            " resource=execution_stack guest=0x%016" PRIX64
                            " kind=STACK reason=not_registered phase=%s"
                            " point=%s\n", stack->guest_base, when,
                    i == 0 ? "stack_base" : i == 1 ? "initial_rsp"
                    : i == 2 ? "initial_rsp_minus_8" : "stack_end_minus_1");
            return -1;
        }
    }
    return 0;
}

int lwk_guest_stack_prepare_initial(LWK_GUEST_STACK* stack,
                                    uint64_t return_gate,
                                    uint64_t* initial_rsp_out) {
    if (!stack || !stack->registered || !stack->host_base || !return_gate ||
        !initial_rsp_out || stack->size < 0x28)
        return -1;

    uint64_t initial_rsp = 0;
    if (checked_add_u64(stack->guest_base, stack->size, &initial_rsp) != 0 ||
        initial_rsp < 0x28)
        return -1;
    if (checked_sub_u64(initial_rsp, 0x28, &initial_rsp) != 0)
        return -1;
    if ((initial_rsp & 0xF) != 8) return -1;

    uint64_t* frame = (uint64_t*)(uintptr_t)initial_rsp;
    frame[0] = return_gate;
    frame[1] = 0;
    frame[2] = 0;
    frame[3] = 0;
    frame[4] = 0;
    stack->initial_rsp = initial_rsp;
    *initial_rsp_out = initial_rsp;
    return lwk_guest_stack_preflight(stack, initial_rsp, "INITIAL_FRAME");
}

int lwk_guest_stack_destroy(LWK_GUEST_STACK* stack) {
    if (!stack) return -1;
    if (stack->registered) {
        if (lwk_address_space_unregister(stack->guest_base) != 0) return -1;
        stack->registered = 0;
    }
    if (stack->mapping && stack->mapping_size) {
#ifdef _WIN32
        if (!VirtualFree(stack->mapping, 0, MEM_RELEASE)) return -1;
#else
        if (munmap(stack->mapping, stack->mapping_size) != 0) return -1;
#endif
    }
    memset(stack, 0, sizeof(*stack));
    return 0;
}

int lwk_guest_return_gate_create(LWK_GUEST_RETURN_GATE* gate,
                                 uint64_t requested_guest_va) {
    if (!gate || gate->registered || !requested_guest_va) return -1;
    memset(gate, 0, sizeof(*gate));
#ifdef _WIN32
    const size_t page = page_size();
    if ((requested_guest_va & (page - 1)) != 0) return -1;
    void* mapping = VirtualAlloc((void*)(uintptr_t)requested_guest_va, page,
                                 MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!mapping || (uint64_t)(uintptr_t)mapping != requested_guest_va) {
        if (mapping) VirtualFree(mapping, 0, MEM_RELEASE);
        return -1;
    }
    for (size_t offset = 0; offset + 1 < page; offset += 16) {
        ((uint8_t*)mapping)[offset] = 0x0F;
        ((uint8_t*)mapping)[offset + 1] = 0x0B;
    }
    DWORD old_protect = 0;
    if (!VirtualProtect(mapping, page, PAGE_EXECUTE_READ, &old_protect)) {
        VirtualFree(mapping, 0, MEM_RELEASE);
        return -1;
    }
    uint64_t generation = 0;
    if (lwk_address_space_register(requested_guest_va, mapping, page,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                   LWK_REGION_RETURN_GATE, 0, &generation) != 0) {
        VirtualFree(mapping, 0, MEM_RELEASE);
        return -1;
    }
    gate->mapping = mapping;
    gate->guest_base = requested_guest_va;
    gate->generation = generation;
    gate->registered = 1;
    return 0;
#else
    const size_t page = page_size();
    uint64_t aligned = 0;
    if (checked_align_up_u64(requested_guest_va, page, &aligned) != 0 ||
        aligned != requested_guest_va) return -1;
#ifndef MAP_FIXED_NOREPLACE
    stack_map_failure(requested_guest_va, ENOTSUP);
    return -1;
#else
    void* mapping = mmap((void*)(uintptr_t)requested_guest_va, page,
                         PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                         -1, 0);
    if (mapping == MAP_FAILED) {
        stack_map_failure(requested_guest_va, errno);
        return -1;
    }
    if (mapping != (void*)(uintptr_t)requested_guest_va) {
        munmap(mapping, page);
        stack_map_failure(requested_guest_va, EFAULT);
        return -1;
    }
    for (size_t offset = 0; offset + 1 < page; offset += 16) {
        ((uint8_t*)mapping)[offset] = 0x0F;
        ((uint8_t*)mapping)[offset + 1] = 0x0B;
    }
    if (mprotect(mapping, page, PROT_READ | PROT_EXEC) != 0) {
        int saved_errno = errno;
        munmap(mapping, page);
        stack_map_failure(requested_guest_va, saved_errno);
        return -1;
    }
    uint64_t generation = 0;
    if (lwk_address_space_register(requested_guest_va, mapping, page,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                   LWK_REGION_RETURN_GATE, 0,
                                   &generation) != 0) {
        munmap(mapping, page);
        return -1;
    }
    gate->mapping = mapping;
    gate->guest_base = requested_guest_va;
    gate->generation = generation;
    gate->registered = 1;
    return 0;
#endif
#endif
}

int lwk_guest_return_gate_destroy(LWK_GUEST_RETURN_GATE* gate) {
    if (!gate) return -1;
    if (gate->registered) {
        if (lwk_address_space_unregister(gate->guest_base) != 0) return -1;
        gate->registered = 0;
    }
    if (gate->mapping) {
#ifdef _WIN32
        if (!VirtualFree(gate->mapping, 0, MEM_RELEASE)) return -1;
#else
        if (munmap(gate->mapping, page_size()) != 0) return -1;
#endif
    }
    memset(gate, 0, sizeof(*gate));
    return 0;
}

uint64_t lwk_guest_return_gate_slot(const LWK_GUEST_RETURN_GATE* gate,
                                    uint32_t depth) {
    if (!gate || !gate->registered || depth >= 256) return 0;
    uint64_t offset = (uint64_t)depth * 16;
    size_t page = page_size();
    if (offset + 2 > page) return 0;
    uint8_t* slot = (uint8_t*)gate->mapping + offset;
    if (slot[0] != 0x0F || slot[1] != 0x0B) {
        /* The mapping is RX after creation; all slots are initialized before
         * mprotect in the create path below. */
        return 0;
    }
    return gate->guest_base + offset;
}

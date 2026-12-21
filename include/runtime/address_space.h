#ifndef LWK_ADDRESS_SPACE_H
#define LWK_ADDRESS_SPACE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    LWK_ADDRESS_MODE_NATIVE = 0,
    LWK_ADDRESS_MODE_HYBRID = 1,
    LWK_ADDRESS_MODE_STRICT = 2,
    LWK_ADDRESS_MODE_WINDOWS_PROFILE = 3,
} lwk_address_mode_t;

typedef enum {
    LWK_REGION_IMAGE_CODE = 0,
    LWK_REGION_IMAGE_DATA,
    LWK_REGION_KERNEL_EXPORT,
    LWK_REGION_KUSER,
    LWK_REGION_POOL,
    LWK_REGION_OBJECT,
    LWK_REGION_STACK,
    LWK_REGION_BUFFER,
    LWK_REGION_RETURN_GATE,
    LWK_REGION_UNKNOWN,
} LwkRegionClass;

enum {
    LWK_REGION_PERM_READ  = 1u << 0,
    LWK_REGION_PERM_WRITE = 1u << 1,
    LWK_REGION_PERM_EXEC  = 1u << 2,
};

typedef struct {
    uint64_t guest_base;
    void*    host_base;
    size_t   size;
    uint32_t permissions;
    LwkRegionClass region_class;
    uint64_t owner_id;
    uint64_t generation;
} LwkGuestRegion;

typedef struct {
    uint64_t regions_registered;
    uint64_t guest_to_host_reads;
    uint64_t guest_to_host_writes;
    uint64_t guest_to_host_execs;
    uint64_t raw_fallback_reads;
    uint64_t raw_fallback_writes;
    uint64_t raw_fallback_execs;
    uint64_t guest_read_faults;
    uint64_t guest_write_faults;
    uint64_t guest_exec_faults;
    uint64_t modeled_code_dispatches;
    uint64_t invalid_guest_execs;
    uint64_t legacy_register_rewrite_fallbacks;
} LwkAddressSpaceMetrics;

typedef struct {
    uint64_t guest_address;
    void* host_address;
    size_t size;
    LwkRegionClass region_class;
    uint32_t access_kind;
    int has_first_use;
    int active;
    char producer[48];
} LwkGuestPointerEvent;

typedef enum {
    LWK_POINTER_PRODUCED = 0,
    LWK_POINTER_ESCAPED,
    LWK_POINTER_FIRST_USE,
    LWK_POINTER_RELEASED,
} LwkPointerLifecycleState;

typedef struct {
    LwkGuestPointerEvent event;
    LwkPointerLifecycleState state;
    uint64_t escape_rip;
    char escape_destination[16];
} LwkGuestPointerLifecycle;

/* The mode is read once, before the first address-space decision. */
lwk_address_mode_t lwk_address_mode(void);
const char*        lwk_address_mode_name(void);
int                lwk_address_mode_is_hybrid(void);
int                lwk_address_mode_is_strict(void);
int                lwk_address_mode_is_windows_profile(void);

void lwk_address_space_reset(void);
int lwk_address_space_register(uint64_t guest_base, void* host_base, size_t size,
                               uint32_t permissions, LwkRegionClass region_class,
                               uint64_t owner_id, uint64_t* generation_out);
int lwk_address_space_unregister(uint64_t guest_base);
int lwk_address_space_set_permissions(uint64_t guest_base, uint32_t permissions);
/* Adds write access to an existing IMAGE_DATA region without changing identity. */
int lwk_address_space_promote_image_write(uint64_t guest_address, size_t size);
int lwk_address_space_check_invariants(const char* phase);
size_t lwk_address_space_region_count(void);
const LwkGuestRegion* lwk_address_space_region_at(size_t index);
const LwkGuestRegion* lwk_address_space_lookup_guest(uint64_t guest_address);
const LwkGuestRegion* lwk_address_space_lookup_host(const void* host_address);
int lwk_address_space_is_guest_exec(uint64_t guest_address);
void* lwk_address_space_translate_read(uint64_t guest_address, size_t size);
void* lwk_address_space_translate_write(uint64_t guest_address, size_t size);
void* lwk_address_space_translate_exec(uint64_t guest_address, size_t size);
void lwk_address_space_record_raw_fallback(int access_kind);
void lwk_address_space_record_code_dispatch(int valid);
void lwk_address_space_record_register_rewrite_fallback(void);
void lwk_address_space_metrics(LwkAddressSpaceMetrics* out);
int lwk_address_space_record_producer(uint64_t guest_base, void* host_base,
                                      size_t size, LwkRegionClass region_class,
                                      const char* producer);
size_t lwk_address_space_pointer_events(const LwkGuestPointerEvent** out);
int lwk_address_space_record_escape(uint64_t guest_address, uint64_t rip,
                                    const char* destination);
size_t lwk_address_space_pointer_lifecycles(
    const LwkGuestPointerLifecycle** out);

#ifdef __cplusplus
}
#endif

#endif

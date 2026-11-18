#ifndef LWK_GUEST_COPY_H
#define LWK_GUEST_COPY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Typed result of a guest<->guest or guest<->host copy.
 *
 * The point of this contract is to distinguish *translation* failure from a
 * *copy* failure: callers must be able to tell "the source VA is not mapped",
 * "the destination is read-only" and "the range crosses the region end" apart
 * instead of receiving a bare NULL.  Every copy is performed with the runtime
 * region registry; no address class is special-cased.
 */

typedef enum {
    LWK_COPY_OK = 0,
    LWK_COPY_INVALID_ARGUMENT,
    LWK_COPY_LENGTH_OVERFLOW,
    LWK_COPY_SOURCE_UNMAPPED,
    LWK_COPY_SOURCE_OUT_OF_BOUNDS,
    LWK_COPY_SOURCE_PERMISSION_DENIED,
    LWK_COPY_DEST_UNMAPPED,
    LWK_COPY_DEST_OUT_OF_BOUNDS,
    LWK_COPY_DEST_PERMISSION_DENIED,
} lwk_copy_status_t;

typedef struct {
    lwk_copy_status_t status;
    size_t copied;
    uint64_t source_address;
    uint64_t dest_address;
    uint64_t source_generation;
    uint64_t dest_generation;
    uint64_t source_available;
    uint64_t dest_available;
    const char* source_region;
    const char* dest_region;
} lwk_copy_result_t;

/* Copy `length` bytes from one guest VA to another.  Overlap is supported and
 * the result is memmove semantics.  Regions may differ (that is the normal
 * case for loader objects and pool buffers). */
lwk_copy_result_t lwk_guest_memmove(uint64_t dest, uint64_t source,
                                    size_t length);

/* Copy a host buffer into guest memory and back out of it. */
lwk_copy_result_t lwk_guest_copy_from_host(uint64_t dest, const void* source,
                                           size_t length);
lwk_copy_result_t lwk_guest_copy_to_host(void* dest, uint64_t source,
                                         size_t length);

const char* lwk_copy_status_name(lwk_copy_status_t status);
int lwk_copy_status_ok(lwk_copy_status_t status);

#ifdef __cplusplus
}
#endif

#endif

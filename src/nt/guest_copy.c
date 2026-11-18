#include "nt/guest_copy.h"

#include "nt/guest_ptr.h"
#include "runtime/address_space.h"

#include <stdlib.h>
#include <string.h>

#define LWK_COPY_OVERLAP_TEMP_MAX (16u * 1024u * 1024u)

const char* lwk_copy_status_name(lwk_copy_status_t status) {
    switch (status) {
        case LWK_COPY_OK: return "OK";
        case LWK_COPY_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
        case LWK_COPY_LENGTH_OVERFLOW: return "LENGTH_OVERFLOW";
        case LWK_COPY_SOURCE_UNMAPPED: return "SOURCE_UNMAPPED";
        case LWK_COPY_SOURCE_OUT_OF_BOUNDS: return "SOURCE_OUT_OF_BOUNDS";
        case LWK_COPY_SOURCE_PERMISSION_DENIED: return "SOURCE_PERMISSION_DENIED";
        case LWK_COPY_DEST_UNMAPPED: return "DEST_UNMAPPED";
        case LWK_COPY_DEST_OUT_OF_BOUNDS: return "DEST_OUT_OF_BOUNDS";
        case LWK_COPY_DEST_PERMISSION_DENIED: return "DEST_PERMISSION_DENIED";
        default: return "UNKNOWN";
    }
}

int lwk_copy_status_ok(lwk_copy_status_t status) {
    return status == LWK_COPY_OK;
}

static lwk_copy_status_t classify_source(const guest_ptr_result_t* result) {
    switch (result->status) {
        case LWK_TRANSLATE_OK: return LWK_COPY_OK;
        case LWK_TRANSLATE_OUT_OF_BOUNDS: return LWK_COPY_SOURCE_OUT_OF_BOUNDS;
        case LWK_TRANSLATE_PERMISSION_DENIED:
            return LWK_COPY_SOURCE_PERMISSION_DENIED;
        case LWK_TRANSLATE_OVERFLOW: return LWK_COPY_LENGTH_OVERFLOW;
        default: return LWK_COPY_SOURCE_UNMAPPED;
    }
}

static lwk_copy_status_t classify_dest(const guest_ptr_result_t* result) {
    switch (result->status) {
        case LWK_TRANSLATE_OK: return LWK_COPY_OK;
        case LWK_TRANSLATE_OUT_OF_BOUNDS: return LWK_COPY_DEST_OUT_OF_BOUNDS;
        case LWK_TRANSLATE_PERMISSION_DENIED:
            return LWK_COPY_DEST_PERMISSION_DENIED;
        case LWK_TRANSLATE_OVERFLOW: return LWK_COPY_LENGTH_OVERFLOW;
        default: return LWK_COPY_DEST_UNMAPPED;
    }
}

static void fill_regions(lwk_copy_result_t* out, uint64_t source,
                         uint64_t dest) {
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(source);
    if (region) {
        out->source_region = "guest_region";
        out->source_generation = region->generation;
        out->source_available = region->size -
            (source - region->guest_base);
    }
    region = lwk_address_space_lookup_guest(dest);
    if (region) {
        out->dest_region = "guest_region";
        out->dest_generation = region->generation;
        out->dest_available = region->size - (dest - region->guest_base);
    }
}

lwk_copy_result_t lwk_guest_memmove(uint64_t dest, uint64_t source,
                                    size_t length) {
    lwk_copy_result_t out;
    memset(&out, 0, sizeof(out));
    out.source_address = source;
    out.dest_address = dest;
    out.source_region = "unmapped";
    out.dest_region = "unmapped";

    if (length == 0) {
        out.status = LWK_COPY_OK;
        return out;
    }
    if ((source > UINT64_MAX - length) || (dest > UINT64_MAX - length)) {
        out.status = LWK_COPY_LENGTH_OVERFLOW;
        return out;
    }
    fill_regions(&out, source, dest);

    guest_ptr_result_t src = runtime_guest_to_host(source, length,
                                                   GUEST_ACCESS_READ);
    if (!src.host_ptr) {
        out.status = classify_source(&src);
        return out;
    }
    guest_ptr_result_t dst = runtime_guest_to_host(dest, length,
                                                   GUEST_ACCESS_WRITE);
    if (!dst.host_ptr) {
        out.status = classify_dest(&dst);
        return out;
    }

    uint8_t* d = (uint8_t*)dst.host_ptr;
    const uint8_t* s = (const uint8_t*)src.host_ptr;
    int overlap = (s < d + length) && (d < s + length);
    if (!overlap) {
        memcpy(d, s, length);
    } else if (length <= LWK_COPY_OVERLAP_TEMP_MAX) {
        uint8_t* temporary = (uint8_t*)malloc(length);
        if (!temporary) {
            out.status = LWK_COPY_INVALID_ARGUMENT;
            return out;
        }
        memcpy(temporary, s, length);
        memcpy(d, temporary, length);
        free(temporary);
    } else {
        /* Large overlapping copies are not needed by the environment model;
         * refuse instead of silently corrupting bytes. */
        out.status = LWK_COPY_INVALID_ARGUMENT;
        return out;
    }
    out.status = LWK_COPY_OK;
    out.copied = length;
    return out;
}

lwk_copy_result_t lwk_guest_copy_from_host(uint64_t dest, const void* source,
                                           size_t length) {
    lwk_copy_result_t out;
    memset(&out, 0, sizeof(out));
    out.dest_address = dest;
    out.source_region = "host";
    out.dest_region = "unmapped";
    if (!source && length) {
        out.status = LWK_COPY_INVALID_ARGUMENT;
        return out;
    }
    if (length == 0) {
        out.status = LWK_COPY_OK;
        return out;
    }
    if (dest > UINT64_MAX - length) {
        out.status = LWK_COPY_LENGTH_OVERFLOW;
        return out;
    }
    fill_regions(&out, dest, dest);
    out.source_region = "host";
    guest_ptr_result_t dst = runtime_guest_to_host(dest, length,
                                                   GUEST_ACCESS_WRITE);
    if (!dst.host_ptr) {
        out.status = classify_dest(&dst);
        return out;
    }
    memcpy(dst.host_ptr, source, length);
    out.status = LWK_COPY_OK;
    out.copied = length;
    return out;
}

lwk_copy_result_t lwk_guest_copy_to_host(void* dest, uint64_t source,
                                         size_t length) {
    lwk_copy_result_t out;
    memset(&out, 0, sizeof(out));
    out.source_address = source;
    out.source_region = "unmapped";
    out.dest_region = "host";
    if (!dest && length) {
        out.status = LWK_COPY_INVALID_ARGUMENT;
        return out;
    }
    if (length == 0) {
        out.status = LWK_COPY_OK;
        return out;
    }
    if (source > UINT64_MAX - length) {
        out.status = LWK_COPY_LENGTH_OVERFLOW;
        return out;
    }
    fill_regions(&out, source, source);
    out.dest_region = "host";
    guest_ptr_result_t src = runtime_guest_to_host(source, length,
                                                   GUEST_ACCESS_READ);
    if (!src.host_ptr) {
        out.status = classify_source(&src);
        return out;
    }
    memcpy(dest, src.host_ptr, length);
    out.status = LWK_COPY_OK;
    out.copied = length;
    return out;
}

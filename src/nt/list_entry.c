#include "nt/list_entry.h"

#include "nt/guest_ptr.h"

#include <string.h>

const char* lwk_list_status_name(lwk_list_status_t status) {
    switch (status) {
        case LWK_LIST_OK: return "OK";
        case LWK_LIST_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
        case LWK_LIST_UNMAPPED: return "UNMAPPED";
        case LWK_LIST_OUT_OF_BOUNDS: return "OUT_OF_BOUNDS";
        case LWK_LIST_PERMISSION_DENIED: return "PERMISSION_DENIED";
        case LWK_LIST_CORRUPT: return "CORRUPT";
        case LWK_LIST_TOO_LONG: return "TOO_LONG";
        default: return "UNKNOWN";
    }
}

static lwk_list_status_t translation_status(const guest_ptr_result_t* result) {
    switch (result->status) {
        case LWK_TRANSLATE_OK: return LWK_LIST_OK;
        case LWK_TRANSLATE_OUT_OF_BOUNDS: return LWK_LIST_OUT_OF_BOUNDS;
        case LWK_TRANSLATE_PERMISSION_DENIED: return LWK_LIST_PERMISSION_DENIED;
        default: return LWK_LIST_UNMAPPED;
    }
}

static lwk_list_status_t read_link(uint64_t entry, LWK_LIST_ENTRY* out) {
    if (!out) return LWK_LIST_INVALID_ARGUMENT;
    guest_ptr_result_t result = runtime_guest_to_host(
        entry, sizeof(*out), GUEST_ACCESS_READ);
    if (!result.host_ptr) return translation_status(&result);
    memcpy(out, result.host_ptr, sizeof(*out));
    return LWK_LIST_OK;
}

static lwk_list_status_t write_link(uint64_t entry,
                                    const LWK_LIST_ENTRY* value) {
    if (!value) return LWK_LIST_INVALID_ARGUMENT;
    guest_ptr_result_t result = runtime_guest_to_host(
        entry, sizeof(*value), GUEST_ACCESS_WRITE);
    if (!result.host_ptr) return translation_status(&result);
    memcpy(result.host_ptr, value, sizeof(*value));
    return LWK_LIST_OK;
}

lwk_list_status_t lwk_list_init(uint64_t head) {
    if (!head || (head & 7)) return LWK_LIST_INVALID_ARGUMENT;
    LWK_LIST_ENTRY self = {head, head};
    return write_link(head, &self);
}

lwk_list_status_t lwk_list_insert_tail(uint64_t head, uint64_t entry) {
    if (!head || !entry || (head & 7) || (entry & 7) || head == entry)
        return LWK_LIST_INVALID_ARGUMENT;
    LWK_LIST_ENTRY head_link, entry_link, last;
    lwk_list_status_t status = read_link(head, &head_link);
    if (status != LWK_LIST_OK) return status;
    status = read_link(head_link.blink, &last);
    if (status != LWK_LIST_OK) return status;

    entry_link.flink = head;
    entry_link.blink = head_link.blink;
    status = write_link(entry, &entry_link);
    if (status != LWK_LIST_OK) return status;
    last.flink = entry;
    status = write_link(head_link.blink, &last);
    if (status != LWK_LIST_OK) return status;
    /* The write above may have targeted the head itself (empty list), so
     * re-read it instead of writing a stale Flink back. */
    status = read_link(head, &head_link);
    if (status != LWK_LIST_OK) return status;
    head_link.blink = entry;
    return write_link(head, &head_link);
}

lwk_list_status_t lwk_list_insert_head(uint64_t head, uint64_t entry) {
    if (!head || !entry || (head & 7) || (entry & 7) || head == entry)
        return LWK_LIST_INVALID_ARGUMENT;
    LWK_LIST_ENTRY head_link, entry_link, first;
    lwk_list_status_t status = read_link(head, &head_link);
    if (status != LWK_LIST_OK) return status;
    status = read_link(head_link.flink, &first);
    if (status != LWK_LIST_OK) return status;

    entry_link.flink = head_link.flink;
    entry_link.blink = head;
    status = write_link(entry, &entry_link);
    if (status != LWK_LIST_OK) return status;
    first.blink = entry;
    status = write_link(head_link.flink, &first);
    if (status != LWK_LIST_OK) return status;
    head_link.flink = entry;
    return write_link(head, &head_link);
}

lwk_list_status_t lwk_list_remove(uint64_t entry) {
    if (!entry || (entry & 7)) return LWK_LIST_INVALID_ARGUMENT;
    LWK_LIST_ENTRY link, flink, blink;
    lwk_list_status_t status = read_link(entry, &link);
    if (status != LWK_LIST_OK) return status;
    if (link.flink == entry && link.blink == entry) {
        LWK_LIST_ENTRY empty = {entry, entry};
        return write_link(entry, &empty);
    }
    status = read_link(link.flink, &flink);
    if (status != LWK_LIST_OK) return status;
    status = read_link(link.blink, &blink);
    if (status != LWK_LIST_OK) return status;
    blink.flink = link.flink;
    flink.blink = link.blink;
    status = write_link(link.blink, &blink);
    if (status != LWK_LIST_OK) return status;
    status = write_link(link.flink, &flink);
    if (status != LWK_LIST_OK) return status;
    link.flink = entry;
    link.blink = entry;
    return write_link(entry, &link);
}

lwk_list_status_t lwk_list_validate(uint64_t head, size_t max_entries,
                                    size_t* count) {
    if (count) *count = 0;
    if (!head || (head & 7)) return LWK_LIST_INVALID_ARGUMENT;
    LWK_LIST_ENTRY head_link;
    lwk_list_status_t status = read_link(head, &head_link);
    if (status != LWK_LIST_OK) return status;

    uint64_t previous = head;
    uint64_t current = head_link.flink;
    size_t seen = 0;
    while (current != head) {
        if (seen >= max_entries) return LWK_LIST_TOO_LONG;
        LWK_LIST_ENTRY link;
        status = read_link(current, &link);
        if (status != LWK_LIST_OK) return status;
        if (link.blink != previous) return LWK_LIST_CORRUPT;
        previous = current;
        current = link.flink;
        ++seen;
        if (current == 0) return LWK_LIST_CORRUPT;
    }
    if (previous != head_link.blink) return LWK_LIST_CORRUPT;
    if (count) *count = seen;
    return LWK_LIST_OK;
}

uint64_t lwk_list_entry_to_object(uint64_t entry, uint32_t offset) {
    return entry ? entry - offset : 0;
}

uint64_t lwk_list_object_to_entry(uint64_t object, uint32_t offset) {
    return object ? object + offset : 0;
}

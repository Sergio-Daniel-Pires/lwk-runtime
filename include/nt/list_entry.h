#ifndef LWK_LIST_ENTRY_H
#define LWK_LIST_ENTRY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Windows x64 LIST_ENTRY (Flink at +0, Blink at +8).  The helpers operate on
 * guest VAs and validate the invariant the guest will rely on: a doubly linked
 * list that terminates at the head and whose back-links are exact. */
typedef struct {
    uint64_t flink;
    uint64_t blink;
} LWK_LIST_ENTRY;

_Static_assert(sizeof(LWK_LIST_ENTRY) == 16, "LIST_ENTRY must be 16 bytes");

typedef enum {
    LWK_LIST_OK = 0,
    LWK_LIST_INVALID_ARGUMENT,
    LWK_LIST_UNMAPPED,
    LWK_LIST_OUT_OF_BOUNDS,
    LWK_LIST_PERMISSION_DENIED,
    LWK_LIST_CORRUPT,
    LWK_LIST_TOO_LONG,
} lwk_list_status_t;

const char* lwk_list_status_name(lwk_list_status_t status);

/* Initialise a list head as an empty self-referential list. */
lwk_list_status_t lwk_list_init(uint64_t head);

lwk_list_status_t lwk_list_insert_head(uint64_t head, uint64_t entry);
lwk_list_status_t lwk_list_insert_tail(uint64_t head, uint64_t entry);
lwk_list_status_t lwk_list_remove(uint64_t entry);

/* Walk the list once.  count receives the number of entries (excluding the
 * head).  Returns LWK_LIST_CORRUPT when a Blink does not point back, when a
 * non-head entry repeats, or when an entry's Flink is not a mapped guest VA. */
lwk_list_status_t lwk_list_validate(uint64_t head, size_t max_entries,
                                    size_t* count);

/* Container lookup, as Windows CONTAINING_RECORD does. */
uint64_t lwk_list_entry_to_object(uint64_t entry, uint32_t offset);
uint64_t lwk_list_object_to_entry(uint64_t object, uint32_t offset);

#ifdef __cplusplus
}
#endif

#endif

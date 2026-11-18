#ifndef LWK_RUNTIME_SNAPSHOT_H
#define LWK_RUNTIME_SNAPSHOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char* run_id;
    const char* phase;
    uint64_t sequence;
    bool capture_complete;
} lwk_snapshot_context_t;

/* Capture selected registered guest regions to a JSON file.
 *
 * region_ids are LwkGuestRegion.generation values.  When region_ids is NULL
 * or region_count is 0, every registered region is captured.  A requested id
 * that is not registered is reported in "unknown" and makes the capture
 * incomplete.  The file is written to "<path>.tmp.<pid>" and renamed.
 *
 * Returns 0 on a written snapshot (even if capture_complete is false), or -1
 * when the file could not be written.
 */
int lwk_snapshot_capture(const lwk_snapshot_context_t* context,
                         const uint64_t* region_ids,
                         size_t region_count,
                         const char* output_path);

#ifdef __cplusplus
}
#endif

#endif

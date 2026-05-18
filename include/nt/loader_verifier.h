#ifndef LOADER_VERIFIER_H
#define LOADER_VERIFIER_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// === Loader Verifier ===
// Post-load audit: check for W+X pages, overlaps, guard integrity.

// Audit a loaded image region. Returns 0 on success, negative on violation.
// Checks:
//   - No W+X pages (write+execute is dangerous)
//   - Guard pages are not writable
//   - Image range is fully mapped
int loader_verify_region(uint8_t* base, size_t img_size,
                         uint8_t* guard_before, uint8_t* guard_after,
                         size_t guard_size);

// Take a snapshot of /proc/self/maps for overlap checking.
// Returns a human-readable string (caller frees with free()).
char* loader_maps_snapshot(void);

// Check if a specific address range overlaps with any loaded library.
// Returns 1 if overlapping, 0 if safe.
int loader_check_overlap(uintptr_t start, size_t len);

#ifdef __cplusplus
}
#endif

#endif // LOADER_VERIFIER_H

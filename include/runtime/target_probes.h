#ifndef LWK_RUNTIME_TARGET_PROBES_H
#define LWK_RUNTIME_TARGET_PROBES_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/target_probes.c (exported across translation units). */
void exercise_target_guest_code_map(void);
void print_import_seed_snapshot(const PE_IMAGE* image);
void exercise_target_guest_code_cpu(void);
void exercise_target_guest_image_cpu(const PE_IMAGE* image);
void exercise_divergent_rip_relative_identity(void);
void exercise_shared_image_alias_identity(void);

#endif /* LWK_RUNTIME_TARGET_PROBES_H */

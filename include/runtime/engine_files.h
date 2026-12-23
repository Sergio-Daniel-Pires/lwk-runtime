#ifndef LWK_RUNTIME_ENGINE_FILES_H
#define LWK_RUNTIME_ENGINE_FILES_H

#include <stddef.h>
#include <stdint.h>

/* Engine-local support-file resolution and host-file image registration. */

int lwk_diagnostic_trace_enabled(void);
int lwk_fault_entry_log_enabled(void);

uint8_t* lwk_read_host_file_bytes(const char* path, size_t* size_out);

void lwk_register_host_system_image(const char* guest_path,
                                    const char* const* candidates,
                                    size_t candidate_count);

const char* lwk_engine_root_dir(void);
int lwk_engine_support_path(const char* rel, char* out, size_t out_size);
const char* harness_target_driver_path(void);

#endif /* LWK_RUNTIME_ENGINE_FILES_H */

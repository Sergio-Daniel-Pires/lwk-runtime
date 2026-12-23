#ifndef LWK_RUNTIME_ENV_SNAPSHOT_H
#define LWK_RUNTIME_ENV_SNAPSHOT_H

#include "driver/driver_entry_env.h"
#include "nt/kernel_execution_context.h"
#include "nt/ntdef.h"

void env_snapshot_write(const char* path, const DRIVER_OBJECT* d,
                        const LWK_DRIVER_ENTRY_OBJECTS* o,
                        const LWK_LOADED_MODULE_LIST* modules,
                        const LWK_KERNEL_EXECUTION_CONTEXT* context,
                        uint64_t driver_guest, uint64_t image_base,
                        uint64_t image_size);

#endif

#ifndef LWK_RUNTIME_POST_DRIVER_H
#define LWK_RUNTIME_POST_DRIVER_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/post_driver.c (exported across translation units). */
void run_post_driver_phase(NTSTATUS status);
void post_driver_log_device_namespace(const char* phase);
void post_driver_probe_device_ioctl(void);
void post_driver_probe_lifecycle(void);
void post_driver_ipc_server(void);

#endif /* LWK_RUNTIME_POST_DRIVER_H */

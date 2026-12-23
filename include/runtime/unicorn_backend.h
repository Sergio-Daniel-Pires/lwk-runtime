#ifndef LWK_RUNTIME_UNICORN_BACKEND_H
#define LWK_RUNTIME_UNICORN_BACKEND_H

#include "nt/ntdef.h"

/* Run DriverEntry through the opt-in Unicorn CPU backend.  Built only when
 * LWK_WITH_UNICORN is enabled in CMake. */
int lwk_unicorn_backend_run(PDRIVER_INITIALIZE entry, PDRIVER_OBJECT driver,
                            PUNICODE_STRING registry_path);

#endif /* LWK_RUNTIME_UNICORN_BACKEND_H */

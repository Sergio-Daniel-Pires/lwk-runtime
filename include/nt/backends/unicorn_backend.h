#ifndef LWK_RUNTIME_UNICORN_BACKEND_H
#define LWK_RUNTIME_UNICORN_BACKEND_H


#include "nt/ntdef.h"
#include "nt/amd64_unwind.h"

/* Run DriverEntry through the opt-in Unicorn CPU backend.  Built only when
 * LWK_WITH_UNICORN is enabled in CMake. */
int lwk_unicorn_backend_run(PDRIVER_INITIALIZE entry, PDRIVER_OBJECT driver,
                            PUNICODE_STRING registry_path);


/* Runtime module API shared with the rest of the harness. */
int call_driver_entry_unicorn(PDRIVER_INITIALIZE entry, PDRIVER_OBJECT driver, PUNICODE_STRING registry_path);

/* Post-DriverEntry guest-call bridge: when the Unicorn backend is active,
 * cooperative system threads, callbacks and post-driver IRP dispatch execute
 * their guest code in Unicorn too instead of the native host JIT path. */
int lwk_unicorn_backend_is_active(void);
int lwk_unicorn_guest_call_msabi(LWK_GUEST_CALL* call);
void lwk_unicorn_backend_cleanup(void);

#endif /* LWK_RUNTIME_UNICORN_BACKEND_H */

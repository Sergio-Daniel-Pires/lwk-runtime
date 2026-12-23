#ifndef LWK_RUNTIME_GUEST_LEAK_AUDIT_H
#define LWK_RUNTIME_GUEST_LEAK_AUDIT_H

#include <stddef.h>


#include "runtime/guest_resources.h"

unsigned lwk_guest_stack_audit_host_leaks(const LWK_GUEST_STACK* stack);


/* Runtime module API shared with the rest of the harness. */
void audit_guest_host_leaks(void);

#endif

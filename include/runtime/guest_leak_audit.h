#ifndef LWK_RUNTIME_GUEST_LEAK_AUDIT_H
#define LWK_RUNTIME_GUEST_LEAK_AUDIT_H

#include "runtime/guest_resources.h"

unsigned lwk_guest_stack_audit_host_leaks(const LWK_GUEST_STACK* stack);

#endif

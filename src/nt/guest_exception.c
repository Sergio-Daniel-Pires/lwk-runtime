#include "nt/guest_exception.h"
#include <string.h>

#define LWK_MAX_EXCEPTION_HANDLERS 16
typedef struct _LWK_EXCEPTION_HANDLER_ENTRY {
    LWK_GUEST_EXCEPTION_HANDLER handler;
    void* context;
} LWK_EXCEPTION_HANDLER_ENTRY;

static LWK_EXCEPTION_HANDLER_ENTRY g_handlers[LWK_MAX_EXCEPTION_HANDLERS];
static size_t g_handler_count;

void lwk_guest_exception_reset(void) {
    memset(g_handlers, 0, sizeof(g_handlers));
    g_handler_count = 0;
}

int lwk_guest_exception_register(LWK_GUEST_EXCEPTION_HANDLER handler, void* context) {
    if (!handler || g_handler_count >= LWK_MAX_EXCEPTION_HANDLERS) return -1;
    g_handlers[g_handler_count++] = (LWK_EXCEPTION_HANDLER_ENTRY){handler, context};
    return 0;
}

int lwk_guest_exception_dispatch(const LWK_GUEST_EXCEPTION* exception) {
    if (!exception) return 0;
    for (size_t i = 0; i < g_handler_count; ++i)
        if (g_handlers[i].handler(exception, g_handlers[i].context)) return 1;
    return 0;
}

__attribute__((constructor)) static void lwk_guest_exception_ctor(void) {
    lwk_guest_exception_reset();
}

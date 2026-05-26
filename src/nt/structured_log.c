#include "nt/structured_log.h"
#include "nt/platform/platform.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static int g_structured_enabled = -1;

int lwk_structured_enabled(void) {
    if (g_structured_enabled >= 0) return g_structured_enabled;
    const char* e = getenv("LWK_TRACE_STRUCTURED");
    g_structured_enabled = (e && e[0] && e[0] != '0') ? 1 : 0;
    return g_structured_enabled;
}

void lwk_structured_emit(const char* event, const char* json_kv) {
    if (!event) return;
    if (!lwk_structured_enabled()) return;

    char buf[2048];
    int n = 0;

    // Minimal JSON escaping: event is static in-code; json_kv is trusted.
    if (json_kv && json_kv[0]) {
        n = snprintf(buf, sizeof(buf), "{\"event\":\"%s\",%s}\n", event, json_kv);
    } else {
        n = snprintf(buf, sizeof(buf), "{\"event\":\"%s\"}\n", event);
    }
    if (n <= 0) return;
    if ((size_t)n >= sizeof(buf)) {
        // Truncate safely.
        buf[sizeof(buf) - 2] = '\n';
        buf[sizeof(buf) - 1] = 0;
        lwk_log_write(buf, sizeof(buf) - 1);
        return;
    }

    lwk_log_write(buf, (size_t)n);
}

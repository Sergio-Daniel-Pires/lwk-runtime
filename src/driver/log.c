#include "driver/log.h"
#include "nt/trace_ring.h"
#include <stdarg.h>
#include <stdlib.h>
#include <time.h>

static log_level_t g_log_level = LOG_LEVEL_DEBUG;
static int g_log_muted = 0;
static int g_dev_log_enabled = -1;

static const char* level_strings[] = {
    "\033[34mDEBUG\033[0m",
    "\033[32mINFO\033[0m",
    "\033[33mWARN\033[0m",
    "\033[31mERROR\033[0m"
};

void log_set_level(log_level_t level) {
    g_log_level = level;
}

void log_mute(int muted) {
    g_log_muted = muted;
}

int log_dev_enabled(void) {
    if (g_dev_log_enabled < 0) {
#ifdef _WIN32
        g_dev_log_enabled = 1; /* always on for Windows debugging */
#else
        g_dev_log_enabled = (getenv("LWK_DEV_LOG") != NULL) ? 1 : 0;
#endif
    }
    return g_dev_log_enabled;
}

void log_internal(log_level_t level, const char* file, int line, const char* fmt, ...) {
    TRACE_HOST_CALL(TRACE_HOST_FPRINTF, fmt, (uint64_t)level, (uint64_t)line);

    if (g_log_muted) return;
    if (level < g_log_level) return;

    if (!log_dev_enabled() && level < LOG_LEVEL_WARN) return;

    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    char time_buf[20];
    strftime(time_buf, sizeof(time_buf), "%H:%M:%S", tm_info);

    fprintf(stderr, "[%s] [%s] [%s:%d] ", time_buf, level_strings[level], file, line);

    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);

    fprintf(stderr, "\n");
    fflush(stderr);
}

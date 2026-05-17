#include "driver/log.h"
#include "nt/trace_ring.h"
#include <stdarg.h>
#include <time.h>

static log_level_t g_log_level = LOG_LEVEL_DEBUG;
static int g_log_muted = 0;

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

void log_internal(log_level_t level, const char* file, int line, const char* fmt, ...) {
    if (g_log_muted) return;
    if (level < g_log_level) return;

    // Trace: every LOG call goes through fprintf/vfprintf (libc)
    TRACE_HOST_CALL(TRACE_HOST_FPRINTF, fmt, (uint64_t)level, (uint64_t)line);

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

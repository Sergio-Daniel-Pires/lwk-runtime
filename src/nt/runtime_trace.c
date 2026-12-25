#include "nt/runtime_trace.h"
#include <stdio.h>
#include <string.h>

static const char* g_last_stub_called = NULL;
static const char* g_last_failure_stub = NULL;
static NTSTATUS g_last_failure_status = 0;
#define RUNTIME_TRACE_MAX_UNIQUE_STUBS 512
static const char* g_unique_stubs[RUNTIME_TRACE_MAX_UNIQUE_STUBS];
static uint64_t g_stub_calls;
static size_t g_unique_stub_count;

int g_runtime_trace_stub_live = 0;

void runtime_trace_stub_call(const char* name) {
    g_last_stub_called = name;
    g_stub_calls++;
    if (g_runtime_trace_stub_live)
        fprintf(stderr, "[STUB_LIVE] %s\n", name ? name : "(null)");
    for (size_t i = 0; i < g_unique_stub_count; ++i)
        if (g_unique_stubs[i] == name ||
            (g_unique_stubs[i] && name && strcmp(g_unique_stubs[i], name) == 0))
            return;
    if (g_unique_stub_count < RUNTIME_TRACE_MAX_UNIQUE_STUBS)
        g_unique_stubs[g_unique_stub_count++] = name;
}

void runtime_trace_stub_failure(const char* name, NTSTATUS status) {
    g_last_failure_stub = name;
    g_last_failure_status = status;
}

const char* runtime_trace_last_stub(void) {
    return g_last_stub_called ? g_last_stub_called : "<none>";
}

const char* runtime_trace_last_failure_stub(void) {
    return g_last_failure_stub ? g_last_failure_stub : "<none>";
}

NTSTATUS runtime_trace_last_failure_status(void) {
    return g_last_failure_status;
}

uint64_t runtime_trace_stub_call_count(void) {
    return g_stub_calls;
}

uint64_t runtime_trace_stub_unique_count(void) {
    return (uint64_t)g_unique_stub_count;
}

const char* runtime_trace_stub_name_at(size_t index) {
    return index < g_unique_stub_count ? g_unique_stubs[index] : NULL;
}

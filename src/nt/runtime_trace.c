#include "nt/runtime_trace.h"
#include <string.h>
#include <stdio.h>

static const char* g_last_stub_called = NULL;
static const char* g_last_failure_stub = NULL;
static NTSTATUS g_last_failure_status = 0;

void runtime_trace_stub_call(const char* name) {
    g_last_stub_called = name;
#ifdef _WIN32
    fprintf(stderr, "  [STUB] -> %s\n", name);
    fflush(stderr);
#endif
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

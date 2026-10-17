#ifndef RUNTIME_TRACE_H
#define RUNTIME_TRACE_H

#include "nt/ntdef.h"

void runtime_trace_stub_call(const char* name);
void runtime_trace_stub_failure(const char* name, NTSTATUS status);
const char* runtime_trace_last_stub(void);
const char* runtime_trace_last_failure_stub(void);
NTSTATUS runtime_trace_last_failure_status(void);
uint64_t runtime_trace_stub_call_count(void);
uint64_t runtime_trace_stub_unique_count(void);
const char* runtime_trace_stub_name_at(size_t index);

#endif

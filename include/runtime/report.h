#ifndef LWK_RUNTIME_REPORT_H
#define LWK_RUNTIME_REPORT_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/report.c (exported across translation units). */
void print_state_watch_report(void);
void print_frame_return_breakpoint_report(void);
void print_cmov_sink_probe_report(void);
void print_state_snapshot_report(void);
void print_import_pointer_uses(void);
void print_iat_access_report(void);
void print_candidate_value_report(void);
void print_report(NTSTATUS status, int crashed);

#endif /* LWK_RUNTIME_REPORT_H */

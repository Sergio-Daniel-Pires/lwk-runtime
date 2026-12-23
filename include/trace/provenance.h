#ifndef LWK_TRACE_PROVENANCE_H
#define LWK_TRACE_PROVENANCE_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/trace/provenance.c (exported across translation units). */
extern PE_IMPORT_AUDIT_REPORT g_identity_report;
void rktrace_open(const PE_IMAGE* image);
const IMPORT_POINTER_IDENTITY* find_import_pointer_identity(uint64_t value);
int find_import_iat_rva(const char* dll_name, const char* symbol_name, uint64_t* rva_out);
int find_iat_slot(uintptr_t ea);
void append_mem_write(MEM_WRITE_EVENT event);
void record_zf_writer(uintptr_t rip, const GPR_SNAPSHOT* pre, const GPR_SNAPSHOT* post);
const ZF_WRITE_EVENT* last_zf_writer(void);
void capture_gate_before(const GPR_SNAPSHOT* current);
void capture_gate_slot(const GPR_SNAPSHOT* current);
void capture_gate_dispatcher(const GPR_SNAPSHOT* current);
int find_last_writer(uintptr_t ea, size_t width, MEM_WRITE_EVENT* out);
void record_register_changes(uintptr_t writer_rip, const GPR_SNAPSHOT* pre, const GPR_SNAPSHOT* post);
void record_control_transfer(uintptr_t from, uintptr_t to, const GPR_SNAPSHOT* pre);
void observe_return_address_data(const GPR_SNAPSHOT* regs);
void observe_entry_pointer_provenance(const GPR_SNAPSHOT* regs);
void observe_entry_memory_access(const GPR_SNAPSHOT* regs);
int instruction_materializes_pointer(uintptr_t rip);
extern uint64_t g_rtl_pc_iat_rva;
extern IAT_ACCESS_COUNTER g_iat_access[IMPORT_AUDIT_MAX_IDENTITIES];

#endif /* LWK_TRACE_PROVENANCE_H */

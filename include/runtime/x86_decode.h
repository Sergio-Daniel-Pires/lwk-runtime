#ifndef LWK_RUNTIME_X86_DECODE_H
#define LWK_RUNTIME_X86_DECODE_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/x86_decode.c (exported across translation units). */
void copy_instruction_bytes(uintptr_t rip, uint8_t out[BYTE_SNAPSHOT]);
PREFIX_INFO parse_prefixes(const uint8_t* p);
int trace_rip_is_plausible(uintptr_t rip);
uint32_t load_u32(const uint8_t* p);
MEM_DECODE decode_memory_operand(uintptr_t rip, const uint8_t* bytes, PREFIX_INFO prefix, size_t opcode_length, size_t immediate_length, const GPR_SNAPSHOT* regs);
unsigned operand_width(PREFIX_INFO prefix, unsigned default_width);
int decode_memory_store(uintptr_t rip, const GPR_SNAPSHOT* regs, MEM_WRITE_EVENT* event);
void audit_single_step_memory_operand(const GPR_SNAPSHOT* regs);
int decode_mov_memory_read(uintptr_t rip, const GPR_SNAPSHOT* regs, uintptr_t* ea_out, unsigned* destination_out, unsigned* width_out);
REG_WRITE_DECODE decode_register_writer(uintptr_t rip, const GPR_SNAPSHOT* pre, unsigned changed_reg);
extern const uint8_t* g_step_instruction_bytes;
extern uintptr_t g_step_instruction_rip;

#endif /* LWK_RUNTIME_X86_DECODE_H */

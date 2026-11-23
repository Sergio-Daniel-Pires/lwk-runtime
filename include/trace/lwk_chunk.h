#ifndef LWK_CHUNK_H
#define LWK_CHUNK_H

#include <stdint.h>

/*
 * CV3-lite live checkpoint emitter.
 *
 * Called once per retired instruction with the PRE_STATE of that instruction.
 * The chunk boundary state is therefore the PRE_STATE of the next instruction,
 * matching the CV1 PRE_STATE rule.  Output is JSON Lines (lchunk-v1, with
 * "cpu":"fnv1a64" and per-record cpu_raw64/cpu_sym64) and is
 * consumed by lwk-tools/chunk_checkpoint.py.
 *
 * Enable with LWK_CHUNK_OUT.  Optional:
 *   LWK_CHUNK_KIND=insn|block
 *   LWK_CHUNK_EVERY=4096
 *   LWK_CHUNK_BLOCKS=16
 *   LWK_CHUNK_IGNORE_OPCODES=9C,9D
 *   LWK_CHUNK_MODULE=target_driver.sys
 *   LWK_CHUNK_IMAGE_SIZE=0x...
 *   LWK_CHUNK_STACK=<base>:<size>[,...]       (cpu_sym64 stack classification)
 *   LWK_CHUNK_POOL=<base>:<size>[,...]        (cpu_sym64 pool classification)
 *   LWK_CHUNK_NO_CPU=1                        (debug: disable the per-step
 *                                              CPU digests, emit lchunk-v1)
 *   LWK_CHUNK_WATCH=name:address:size,...     (guest bytes at each boundary)
 *   LWK_CHUNK_MBA=name:rva:register,...
 *   LWK_CHUNK_WRITES=1                        (ordered write digest)
 *   LWK_CHUNK_WRITE_LOG=N                     (also emit the first N writes
 *                                              of every chunk, max 256)
 *   LWK_CHUNK_CTRL=1                          (ordered indirect control-target
 *                                              digest)
 *   LWK_CHUNK_CTRL_LOG=N                      (also emit the first N indirect
 *                                              transfers, max 64, default 16)
 *   LWK_CHUNK_CTRL_STACK=<base>:<size>        (classify stack targets)
 *   LWK_CHUNK_CTRL_THUNK=<base>:<size>        (classify thunk/other-module)
 *   LWK_CHUNK_CTRL_POOL=<base>:<size>         (classify pool targets)
 *
 * LWK_CHUNK_WRITES decodes a subset of store forms from the same 15-byte
 * opcode window the flow digest uses: mov r/m,r (0x88/0x89), mov r/m,imm32
 * (0xC7 /0), push r64 (0x50-0x57) and call rel32 (0xE8).  Each write is
 * hashed in execution order as (effective address RVA, width, value); an
 * address outside the module image is hashed raw.  Stores whose effective
 * address cannot be decoded are counted in writes_skipped instead of being
 * guessed.
 *
 * LWK_CHUNK_CTRL hashes the *targets of indirect control transfers* in
 * execution order as (ordinal, target_class, target), with target rebased to
 * the module RVA when it is inside the image.  Decoded forms: jmp r/m64
 * (0xFF /4), call r/m64 (0xFF /2), ret (0xC3), ret imm16 (0xC2) and the
 * ModRM/SIB/disp indirect memory forms.  A target that lives in memory (ret,
 * jmp/call [mem]) is recorded class 4 (unread) when guest memory cannot be
 * read, and undecodable indirect forms (retf, iret, far call/jmp) are counted
 * in ct_skipped.  Classes: 0 image/RVA, 1 stack, 2 pool/other,
 * 3 thunk/other-module, 4 unread.
 *
 * cpu_raw64 / cpu_sym64 are per-chunk FNV-1a 64 digests accumulated over every
 * observed step: raw hashes the 16 GPRs then RFLAGS; symbolic replaces each
 * register by (class, payload) so a stack/pool placement difference does not
 * make an otherwise identical chunk differ.  Classes: 0 scalar (payload =
 * value), 1 module (payload = RVA), 2 stack (payload 0), 3 pool (payload 0).
 * RFLAGS is always scalar and is masked with 0xCD5, the same architectural
 * subset the boundary record already compares.
 */

void lwk_chunk_set_write_rip(uint64_t rip);
void lwk_chunk_observe(uint64_t rip, uint64_t rflags,
                       const uint64_t gprs[16],
                       const uint8_t opcode[15], uint64_t image_base);
void lwk_chunk_finish(void);
int lwk_chunk_active(void);

#endif

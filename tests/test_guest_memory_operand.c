#include "nt/guest_memory_operand.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(condition, message)                                        \
    do {                                                                 \
        if (!(condition)) {                                              \
            fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__);   \
            ++failures;                                                  \
        }                                                                \
    } while (0)

static void init_regs(uint64_t regs[16], uint64_t rcx, uint64_t rdx,
                      uint64_t r8, uint64_t rsp, uint64_t rax) {
    memset(regs, 0, 16 * sizeof(uint64_t));
    regs[0] = rax;
    regs[1] = rcx;
    regs[2] = rdx;
    regs[4] = rsp;
    regs[8] = r8;
}

static void expect(const char* name, const uint8_t* code, uint64_t regs[16],
                   uint64_t rip, lwk_mem_operand_kind_t kind,
                   lwk_mem_operand_access_t access, unsigned width,
                   unsigned reg, uint64_t ea) {
    lwk_mem_operand_t op;
    int status = lwk_guest_memory_operand_decode(code, 16, regs, rip, &op);
    if (status != 0 || op.kind != kind || op.access != access ||
        op.width != width || op.register_index != reg ||
        op.effective_address != ea) {
        fprintf(stderr,
                "FAIL: %s got status=%d kind=%s(%d) access=%s(%d) width=%u"
                " reg=%u ea=0x%016" PRIX64 " want kind=%s access=%s width=%u"
                " reg=%u ea=0x%016" PRIX64 "\n",
                name, status, lwk_mem_kind_name(op.kind), (int)op.kind,
                lwk_mem_operand_access_name(op.access), (int)op.access,
                op.width, op.register_index, op.effective_address,
                lwk_mem_kind_name(kind),
                lwk_mem_operand_access_name(access), width, reg, ea);
        ++failures;
    }
}

static void expect_reject(const char* name, const uint8_t* code,
                          uint64_t regs[16], uint64_t rip) {
    lwk_mem_operand_t op;
    if (lwk_guest_memory_operand_decode(code, 16, regs, rip, &op) == 0) {
        fprintf(stderr, "FAIL: %s was accepted as %s\n", name,
                lwk_mem_kind_name(op.kind));
        ++failures;
    }
}

int main(void) {
    /* The exact encodings the packer's CRT memmove executes.  The large-copy
     * branch is used for every length above 0x20, so 72/92/128-byte copies all
     * reach these three instructions. */
    uint64_t regs[16];
    const uint64_t dst = UINT64_C(0x700000017320);
    const uint64_t src = UINT64_C(0xFFFF900000001150);

    init_regs(regs, dst, src - dst, 0x48, UINT64_C(0x6000007FD700), 0);
    const uint8_t movups_load[] = {0x0F, 0x10, 0x04, 0x11};         /* movups xmm0,[rcx+rdx] */
    expect("movups load rcx+rdx", movups_load, regs,
           UINT64_C(0x14009F6D2), LWK_MEM_OPERAND_SSE,
           LWK_MEM_OPERAND_ACCESS_READ, 16, 0, src);

    init_regs(regs, 0, src, 0x48, UINT64_C(0x6000007FD700), 0);
    const uint8_t movups_tail[] = {0x42, 0x0F, 0x10, 0x4C, 0x02, 0xF0};
    expect("movups load reg+index-0x10", movups_tail, regs,
           UINT64_C(0x14009F669), LWK_MEM_OPERAND_SSE,
           LWK_MEM_OPERAND_ACCESS_READ, 16, 1, src + 0x48 - 0x10);

    init_regs(regs, dst, 0, 0, UINT64_C(0x6000007FD700), 0);
    const uint8_t movups_store[] = {0x0F, 0x11, 0x01};
    expect("movups store [rcx]", movups_store, regs,
           UINT64_C(0x14009F66F), LWK_MEM_OPERAND_SSE,
           LWK_MEM_OPERAND_ACCESS_WRITE, 16, 0, dst);

    init_regs(regs, 0, src, 0, UINT64_C(0x6000007FD700), 0);
    const uint8_t gpr_load[] = {0x4C, 0x8B, 0x1A};                  /* mov r11,[rdx] */
    expect("mov r11,[rdx]", gpr_load, regs, UINT64_C(0x14009F64F),
           LWK_MEM_OPERAND_GPR, LWK_MEM_OPERAND_ACCESS_READ, 8, 11, src);

    init_regs(regs, 0, src, 0x48, UINT64_C(0x6000007FD700), 0);
    const uint8_t gpr_tail[] = {0x4A, 0x8B, 0x54, 0x02, 0xF8};
    expect("mov rdx,[rdx+r8-8]", gpr_tail, regs, UINT64_C(0x14009F652),
           LWK_MEM_OPERAND_GPR, LWK_MEM_OPERAND_ACCESS_READ, 8, 2,
           src + 0x48 - 8);

    /* Stack loads from the caller that selected the copy arguments. */
    init_regs(regs, 0, 0, 0, UINT64_C(0x6000007FD700), 0);
    const uint8_t load_len[] = {0x4C, 0x8B, 0x84, 0x24, 0x88, 0x00, 0x00, 0x00};
    expect("mov r8,[rsp+0x88]", load_len, regs, UINT64_C(0x140189AC4),
           LWK_MEM_OPERAND_GPR, LWK_MEM_OPERAND_ACCESS_READ, 8, 8,
           UINT64_C(0x6000007FD788));

    const uint8_t load_src[] = {0x48, 0x8B, 0x54, 0x24, 0x68};
    expect("mov rdx,[rsp+0x68]", load_src, regs, UINT64_C(0x140189ADC),
           LWK_MEM_OPERAND_GPR, LWK_MEM_OPERAND_ACCESS_READ, 8, 2,
           UINT64_C(0x6000007FD768));

    /* Other encodings the same emulator must keep understanding. */
    init_regs(regs, 0, 0, 0, UINT64_C(0x6000007FD700), UINT64_C(0x1400189A50));
    const uint8_t movaps_load[] = {0x0F, 0x28, 0x00};
    expect("movaps load", movaps_load, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_SSE, LWK_MEM_OPERAND_ACCESS_READ, 16, 0,
           UINT64_C(0x1400189A50));

    const uint8_t movaps_store[] = {0x0F, 0x29, 0x08};
    expect("movaps store", movaps_store, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_SSE, LWK_MEM_OPERAND_ACCESS_WRITE, 16, 1,
           UINT64_C(0x1400189A50));

    const uint8_t movdqa_load[] = {0x66, 0x0F, 0x6F, 0x00};
    expect("movdqa load", movdqa_load, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_SSE, LWK_MEM_OPERAND_ACCESS_READ, 16, 0,
           UINT64_C(0x1400189A50));

    const uint8_t movdqu_load[] = {0xF3, 0x0F, 0x6F, 0x00};
    expect("movdqu load", movdqu_load, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_SSE, LWK_MEM_OPERAND_ACCESS_READ, 16, 0,
           UINT64_C(0x1400189A50));

    const uint8_t movss_load[] = {0xF3, 0x0F, 0x10, 0x00};
    expect("movss load", movss_load, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_SSE, LWK_MEM_OPERAND_ACCESS_READ, 4, 0,
           UINT64_C(0x1400189A50));

    const uint8_t movsd_load[] = {0xF2, 0x0F, 0x10, 0x00};
    expect("movsd load", movsd_load, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_SSE, LWK_MEM_OPERAND_ACCESS_READ, 8, 0,
           UINT64_C(0x1400189A50));

    init_regs(regs, 0, 0, 0, UINT64_C(0x6000007FD700), UINT64_C(0x1400189A55));
    /* rax = the memory base for the [rax]-form encodings below */
    const uint8_t mov_imm_store[] = {0xC7, 0x00, 0x01, 0x00, 0x00, 0x00};
    expect("mov dword [rax],imm32", mov_imm_store, regs,
           UINT64_C(0x140000000), LWK_MEM_OPERAND_IMMEDIATE_STORE,
           LWK_MEM_OPERAND_ACCESS_WRITE, 4, 0, UINT64_C(0x1400189A55));

    const uint8_t cmp_imm[] = {0x80, 0x38, 0x00};
    expect("cmp byte [rax],imm8", cmp_imm, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_COMPARE, LWK_MEM_OPERAND_ACCESS_READ, 1, 7,
           UINT64_C(0x1400189A55));

    const uint8_t cmpxchg[] = {0xF0, 0x0F, 0xB1, 0x0F};
    expect("lock cmpxchg [rdi],ecx", cmpxchg, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_CMPXCHG, LWK_MEM_OPERAND_ACCESS_WRITE, 4, 1, 0);

    const uint8_t movzx[] = {0x0F, 0xB6, 0x00};
    expect("movzx eax,byte [rax]", movzx, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_MOVE_EXTEND, LWK_MEM_OPERAND_ACCESS_READ, 1, 0,
           UINT64_C(0x1400189A55));

    const uint8_t movsxd[] = {0x48, 0x63, 0x00};
    expect("movsxd rax,dword [rax]", movsxd, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_SIGN_EXTEND_32, LWK_MEM_OPERAND_ACCESS_READ, 4,
           0, UINT64_C(0x1400189A55));

    /* SIB base=R12 with index=RAX: the "no index" test belongs to the index
     * field, not the base field. */
    init_regs(regs, 0, 0, 0, UINT64_C(0x6000007FD700), 5);
    regs[12] = UINT64_C(0xFFFFF800019EA100);
    const uint8_t sib_load[] = {0x41, 0x8B, 0x04, 0x84};
    expect("mov eax,[r12+rax*4]", sib_load, regs, UINT64_C(0x140000000),
           LWK_MEM_OPERAND_GPR, LWK_MEM_OPERAND_ACCESS_READ, 4, 0,
           UINT64_C(0xFFFFF800019EA114));
    init_regs(regs, 0, 0, 0, UINT64_C(0x6000007FD700), 5);
    regs[12] = UINT64_C(0xFFFFF800019EA100);
    const uint8_t sib_store[] = {0x41, 0xC7, 0x04, 0x84, 0, 0, 0, 0};
    expect("mov dword [r12+rax*4],0", sib_store, regs,
           UINT64_C(0x140000000), LWK_MEM_OPERAND_IMMEDIATE_STORE,
           LWK_MEM_OPERAND_ACCESS_WRITE, 4, 0,
           UINT64_C(0xFFFFF800019EA114));

    /* The same four encodings with a 72/92/128-byte copy length: the decoder
     * must not depend on the length; it only sees the effective address. */
    const size_t lengths[3] = {72, 92, 128};
    for (unsigned i = 0; i < 3; ++i) {
        init_regs(regs, dst, src - dst, lengths[i], UINT64_C(0x6000007FD700), 0);
        lwk_mem_operand_t op;
        CHECK(lwk_guest_memory_operand_decode(movups_load, 16, regs,
                                              UINT64_C(0x14009F6D2), &op) == 0,
              "copy length must not change decoding");
        CHECK(op.width == 16 && op.effective_address == src,
              "vector copy decodes 16 bytes at the source");
    }

    /* Rejections: register-direct form has no memory operand. */
    init_regs(regs, 0, 0, 0, UINT64_C(0x6000007FD700), 0);
    const uint8_t reg_direct[] = {0x83, 0xF8, 0x08};
    expect_reject("cmp eax,8", reg_direct, regs, UINT64_C(0x140000000));

    init_regs(regs, 0, 0, 0, UINT64_C(0x6000007FD700), UINT64_C(0x1400189A55));
    const uint8_t misaligned_movaps[] = {0x0F, 0x28, 0x00};
    expect_reject("misaligned movaps", misaligned_movaps, regs,
                  UINT64_C(0x140000000));

    const uint8_t unknown[] = {0x90, 0x90, 0x90, 0x90};
    expect_reject("nop", unknown, regs, UINT64_C(0x140000000));

    const uint8_t add_mem[] = {0x00, 0x00};   /* add [rax],al: unsupported write */
    expect_reject("add [rax],al", add_mem, regs, UINT64_C(0x140000000));

    if (failures) {
        fprintf(stderr, "guest-memory-operand: %d failure(s)\n", failures);
        return 1;
    }
    printf("guest-memory-operand=ok sse-load/store sse-width=16/8/4 "
           "gpr/move-extend/compare/immediate/cmpxchg\n");
    return 0;
}

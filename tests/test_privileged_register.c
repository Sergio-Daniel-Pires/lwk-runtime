#include "nt/privileged_register.h"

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

static void expect(const char* name, const uint8_t* code, size_t size,
                   lwk_priv_reg_kind_t kind, unsigned index, unsigned gpr,
                   size_t length) {
    lwk_priv_reg_access_t out;
    int status = lwk_privileged_register_decode(code, size, &out);
    if (status != 0 || out.kind != kind || out.index != index ||
        out.gpr != gpr || out.length != length) {
        fprintf(stderr,
                "FAIL: %s status=%d kind=%s index=%u gpr=%u length=%zu\n",
                name, status, lwk_priv_reg_kind_name(out.kind), out.index,
                out.gpr, out.length);
        ++failures;
    }
}

int main(void) {
    /* mov rax,cr0 (the instruction the packer hits at 0x140127941). */
    const uint8_t read_cr0[] = {0x0F, 0x20, 0xC0};
    expect("mov rax,cr0", read_cr0, sizeof(read_cr0), LWK_PRIV_REG_READ_CR,
           0, 0, 3);

    const uint8_t read_cr3_rdi[] = {0x0F, 0x20, 0xDF};
    expect("mov rdi,cr3", read_cr3_rdi, sizeof(read_cr3_rdi),
           LWK_PRIV_REG_READ_CR, 3, 7, 3);

    const uint8_t write_cr0[] = {0x0F, 0x22, 0xC0};
    expect("mov cr0,rax", write_cr0, sizeof(write_cr0), LWK_PRIV_REG_WRITE_CR,
           0, 0, 3);

    const uint8_t read_cr8_lock[] = {0xF0, 0x0F, 0x20, 0xC0};
    expect("lock mov rax,cr8", read_cr8_lock, sizeof(read_cr8_lock),
           LWK_PRIV_REG_READ_CR, 8, 0, 4);

    const uint8_t read_dr7[] = {0x0F, 0x21, 0xF8};
    expect("mov rax,dr7", read_dr7, sizeof(read_dr7), LWK_PRIV_REG_READ_DR,
           7, 0, 3);

    const uint8_t write_dr0[] = {0x0F, 0x23, 0xC0};
    expect("mov dr0,rax", write_dr0, sizeof(write_dr0), LWK_PRIV_REG_WRITE_DR,
           0, 0, 3);

    const uint8_t rex_r8[] = {0x41, 0x0F, 0x20, 0xC0};
    expect("mov r8,cr0", rex_r8, sizeof(rex_r8), LWK_PRIV_REG_READ_CR, 0, 8, 4);

    const uint8_t memory_form[] = {0x0F, 0x20, 0x00};
    lwk_priv_reg_access_t out;
    CHECK(lwk_privileged_register_decode(memory_form, sizeof(memory_form),
                                         &out) != 0,
          "memory form is rejected");

    const uint8_t not_cr[] = {0x0F, 0x10, 0x00};
    CHECK(lwk_privileged_register_decode(not_cr, sizeof(not_cr), &out) != 0,
          "SSE load is not a CR move");

    const uint8_t short_code[] = {0x0F, 0x20};
    CHECK(lwk_privileged_register_decode(short_code, sizeof(short_code),
                                         &out) != 0,
          "truncated encoding is rejected");

    if (failures) {
        fprintf(stderr, "privileged-register: %d failure(s)\n", failures);
        return 1;
    }
    printf("privileged-register=ok cr0/cr3/cr8 dr7 lock=cr8 "
           "memory-form=rejected\n");
    return 0;
}

/*
 * Etapa A/B fixture: a deliberately small native-block translator.
 *
 * Scope of this fixture:
 *   - arithmetic register-register/imm instructions are copied natively;
 *   - LEA RIP-relative is rewritten so its result is the *guest* address;
 *   - direct JMP and Jcc return a guest target to a tiny dispatcher;
 *   - unsupported instructions fail before executing anything.
 *
 * It intentionally does NOT implement memory operands, CALL/RET-to-guest,
 * imports, SEH, or the real .grfn1.  The goal is to prove the contract:
 * the CPU executes native x86-64 from a low code cache, while RIP-relative
 * addresses are computed with the synthetic guest RIP.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define CODE_CAP 4096

typedef struct {
    uint8_t bytes[CODE_CAP];
    size_t len;
} CODE_BUF;

static void emit8(CODE_BUF* b, uint8_t v) {
    if (b->len < CODE_CAP) b->bytes[b->len++] = v;
}

static void emit32(CODE_BUF* b, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) emit8(b, (uint8_t)(v >> (8 * i)));
}

static void emit64(CODE_BUF* b, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) emit8(b, (uint8_t)(v >> (8 * i)));
}

static void emit_movabs_rax(CODE_BUF* b, uint64_t v) {
    emit8(b, 0x48);
    emit8(b, 0xB8);
    emit64(b, v);
}

static void emit_ret(CODE_BUF* b) {
    emit8(b, 0xC3);
}

/* Return 0 on success, -1 on an unsupported/truncated instruction. */
static int translate_block(const uint8_t* code, size_t len, uint64_t guest_rip,
                           CODE_BUF* out) {
    size_t pos = 0;
    uint64_t rip = guest_rip;
    out->len = 0;

    while (pos < len) {
        const uint64_t insn_rip = rip;

        /* mov rax, rdi (fixture input) */
        if (len - pos >= 3 && code[pos] == 0x48 && code[pos + 1] == 0x89 &&
            code[pos + 2] == 0xF8) {
            emit8(out, code[pos]);
            emit8(out, code[pos + 1]);
            emit8(out, code[pos + 2]);
            pos += 3;
            rip += 3;
            continue;
        }

        /* movabs rax, imm64 */
        if (len - pos >= 10 && code[pos] == 0x48 && code[pos + 1] == 0xB8) {
            memcpy(out->bytes + out->len, code + pos, 10);
            out->len += 10;
            pos += 10;
            rip += 10;
            continue;
        }

        /* mov rax, imm32 (sign-extended by the original instruction) */
        if (len - pos >= 7 && code[pos] == 0x48 && code[pos + 1] == 0xC7 &&
            code[pos + 2] == 0xC0) {
            memcpy(out->bytes + out->len, code + pos, 7);
            out->len += 7;
            pos += 7;
            rip += 7;
            continue;
        }

        /* add rax, imm8 */
        if (len - pos >= 4 && code[pos] == 0x48 && code[pos + 1] == 0x83 &&
            code[pos + 2] == 0xC0) {
            memcpy(out->bytes + out->len, code + pos, 4);
            out->len += 4;
            pos += 4;
            rip += 4;
            continue;
        }

        /* cmp rax, imm8 */
        if (len - pos >= 4 && code[pos] == 0x48 && code[pos + 1] == 0x83 &&
            code[pos + 2] == 0xF8) {
            memcpy(out->bytes + out->len, code + pos, 4);
            out->len += 4;
            pos += 4;
            rip += 4;
            continue;
        }

        /* xor rax, rax */
        if (len - pos >= 3 && code[pos] == 0x48 && code[pos + 1] == 0x31 &&
            code[pos + 2] == 0xC0) {
            memcpy(out->bytes + out->len, code + pos, 3);
            out->len += 3;
            pos += 3;
            rip += 3;
            continue;
        }

        /* pushfq / pop rax: used to expose guest flags to the fixture. */
        if (code[pos] == 0x9C || code[pos] == 0x58) {
            emit8(out, code[pos]);
            pos += 1;
            rip += 1;
            continue;
        }

        /* LEA rax, [rip + disp32] */
        if (len - pos >= 7 && code[pos] == 0x48 && code[pos + 1] == 0x8D &&
            code[pos + 2] == 0x05) {
            int32_t disp;
            memcpy(&disp, code + pos + 3, sizeof(disp));
            const uint64_t guest_target =
                insn_rip + 7 + (int64_t)disp;
            /* A host LEA cannot reach the high guest VA with disp32; emit the
             * architecturally equivalent constant for this fixture. */
            emit_movabs_rax(out, guest_target);
            pos += 7;
            rip += 7;
            continue;
        }

        /* jmp rel32: return the guest target to the dispatcher. */
        if (len - pos >= 5 && code[pos] == 0xE9) {
            int32_t disp;
            memcpy(&disp, code + pos + 1, sizeof(disp));
            emit_movabs_rax(out, insn_rip + 5 + (int64_t)disp);
            emit_ret(out);
            return 0;
        }

        /* short jmp rel8. */
        if (len - pos >= 2 && code[pos] == 0xEB) {
            int8_t disp = (int8_t)code[pos + 1];
            emit_movabs_rax(out, insn_rip + 2 + (int64_t)disp);
            emit_ret(out);
            return 0;
        }

        /* jcc rel8: preserve flags, return taken/fallthrough guest target. */
        if (len - pos >= 2 && (code[pos] == 0x74 || code[pos] == 0x75)) {
            const int8_t disp = (int8_t)code[pos + 1];
            emit8(out, code[pos]);
            const size_t relpos = out->len;
            emit8(out, 0);
            /* Not-taken path falls through immediately after the jcc. */
            emit_movabs_rax(out, insn_rip + 2);
            emit_ret(out);
            const size_t taken_label = out->len;
            emit_movabs_rax(out, insn_rip + 2 + (int64_t)disp);
            emit_ret(out);
            out->bytes[relpos] = (uint8_t)(taken_label - (relpos + 1));
            return 0;
        }

        /* ret: end of the translated block. */
        if (code[pos] == 0xC3) {
            emit8(out, 0xC3);
            return 0;
        }

        /* Anything else is a deliberate hard failure, not an approximation. */
        return -1;
    }

    /* No terminator: fail rather than falling through into unrelated bytes. */
    return -1;
}

static uint64_t run_translated(const uint8_t* code, size_t len,
                               uint64_t guest_rip, uint64_t input,
                               int* ok) {
    CODE_BUF buf;
    if (translate_block(code, len, guest_rip, &buf) != 0 || buf.len == 0) {
        *ok = 0;
        return 0;
    }
    uint8_t* cache = (uint8_t*)mmap(NULL, CODE_CAP, PROT_READ | PROT_WRITE | PROT_EXEC,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cache == MAP_FAILED) {
        *ok = 0;
        return 0;
    }
    memcpy(cache, buf.bytes, buf.len);
    uint64_t (*fn)(uint64_t) = (uint64_t (*)(uint64_t))(void*)cache;
    const uint64_t result = fn(input);
    munmap(cache, CODE_CAP);
    *ok = 1;
    return result;
}

static uint64_t run_direct(const uint8_t* code, size_t len, uint64_t input,
                           int* ok) {
    uint8_t* page = (uint8_t*)mmap(NULL, CODE_CAP, PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        *ok = 0;
        return 0;
    }
    memcpy(page, code, len);
    uint64_t (*fn)(uint64_t) = (uint64_t (*)(uint64_t))(void*)page;
    const uint64_t result = fn(input);
    munmap(page, CODE_CAP);
    *ok = 1;
    return result;
}

static int failures = 0;

static void expect_u64(const char* name, uint64_t got, uint64_t want) {
    if (got != want) {
        printf("[FAIL] %s: got=0x%016llX want=0x%016llX\n", name,
               (unsigned long long)got, (unsigned long long)want);
        failures++;
    } else {
        printf("[OK] %s = 0x%016llX\n", name, (unsigned long long)got);
    }
}

int main(void) {
    int ok = 0;

    /* 1. Native arithmetic must match direct execution. */
    const uint8_t arith[] = {
        0x48, 0x89, 0xF8,             /* mov rax, rdi */
        0x48, 0x83, 0xC0, 0x07,       /* add rax, 7 */
        0xC3                          /* ret */
    };
    uint64_t direct = run_direct(arith, sizeof(arith), 5, &ok);
    uint64_t translated = run_translated(arith, sizeof(arith),
                                         UINT64_C(0xFFFFF802A31EC000), 5, &ok);
    expect_u64("arith direct", direct, 12);
    expect_u64("arith translated", translated, 12);

    /* 2. Flags must survive the native copy identically. */
    const uint8_t flags_code[] = {
        0x48, 0x89, 0xF8,             /* mov rax, rdi */
        0x48, 0x83, 0xF8, 0x00,       /* cmp rax, 0 */
        0x9C,                         /* pushfq */
        0x58,                         /* pop rax */
        0xC3                          /* ret */
    };
    direct = run_direct(flags_code, sizeof(flags_code), 0, &ok);
    translated = run_translated(flags_code, sizeof(flags_code),
                                UINT64_C(0xFFFFF802A31EC000), 0, &ok);
    expect_u64("flags direct", direct, direct);
    expect_u64("flags translated", translated, direct);

    /* 3. High-VA LEA: the result must be guest RIP + len + disp, not host RIP. */
    const uint8_t lea_code[] = {
        0x48, 0x8D, 0x05, 0x7A, 0x00, 0x00, 0x00, /* lea rax,[rip+0x7A] */
        0xC3
    };
    const uint64_t guest_lea = UINT64_C(0xFFFFF802A31EC000) + 7 + 0x7A;
    translated = run_translated(lea_code, sizeof(lea_code),
                                UINT64_C(0xFFFFF802A31EC000), 0, &ok);
    expect_u64("high-VA LEA translated", translated, guest_lea);
    direct = run_direct(lea_code, sizeof(lea_code), 0, &ok);
    if (direct == guest_lea) {
        printf("[FAIL] direct LEA unexpectedly produced guest target\n");
        failures++;
    } else {
        printf("[OK] direct LEA differs (host RIP), translated uses guest RIP\n");
    }

    /* 4. Direct JMP returns the guest target, not the cache address. */
    const uint8_t jmp_code[] = {
        0xE9, 0x10, 0x00, 0x00, 0x00 /* jmp guest+0x15 */
    };
    translated = run_translated(jmp_code, sizeof(jmp_code),
                                UINT64_C(0xFFFFF802A31EC000), 0, &ok);
    expect_u64("JMP guest target", translated,
               UINT64_C(0xFFFFF802A31EC000) + 5 + 0x10);

    /* 5. Jcc selects taken/fall-through guest targets while preserving flags. */
    const uint8_t jcc_code[] = {
        0x48, 0x89, 0xF8,             /* mov rax, rdi */
        0x48, 0x83, 0xF8, 0x00,       /* cmp rax, 0 */
        0x74, 0x04                    /* je guest+0x0A */
    };
    translated = run_translated(jcc_code, sizeof(jcc_code),
                                UINT64_C(0xFFFFF802A31EC000), 0, &ok);
    expect_u64("Jcc taken target", translated,
               UINT64_C(0xFFFFF802A31EC000) + 0x0D);
    translated = run_translated(jcc_code, sizeof(jcc_code),
                                UINT64_C(0xFFFFF802A31EC000), 1, &ok);
    expect_u64("Jcc fallthrough target", translated,
               UINT64_C(0xFFFFF802A31EC000) + 0x09);

    /* 6. EB FF must start decoding at the byte actually reached (guest+1). */
    const uint8_t overlap[] = {
        0xEB, 0xFF,                   /* jmp guest+1 */
        0x48, 0x89, 0xF8, 0xC3        /* mov rax,rdi; ret at guest+2 */
    };
    translated = run_translated(overlap, 2, UINT64_C(0xFFFFF802A31EC000), 0, &ok);
    expect_u64("EB FF guest target", translated,
               UINT64_C(0xFFFFF802A31EC000) + 1);
    translated = run_translated(overlap + 2, 4,
                                UINT64_C(0xFFFFF802A31EC000) + 2, 42, &ok);
    expect_u64("overlap target decode", translated, 42);

    /* 7. Unsupported instruction must fail before any execution. */
    const uint8_t bad[] = {0x0F, 0x0B, 0xC3}; /* ud2; ret */
    translated = run_translated(bad, sizeof(bad), UINT64_C(0xFFFFF802A31EC000), 0, &ok);
    if (ok) {
        printf("[FAIL] unsupported instruction was executed\n");
        failures++;
    } else {
        printf("[OK] unsupported instruction rejected\n");
    }

    printf("=== test_translated_exec %s (%d failures) ===\n",
           failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}

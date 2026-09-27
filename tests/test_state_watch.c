#include "driver/driver_runtime.h"
#include "driver/log.h"
#include "nt/runtime_event_trace.h"
#include "nt/platform/platform.h"
#include "nt/kuser_shared_data.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif

/* VEH que emula KUSER_SHARED_DATA (traduz FFFFF78000000000+off -> shadow) */
static LONG WINAPI kuser_veh(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;

    uintptr_t fault = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    uintptr_t kbase = 0xFFFFF78000000000ULL;
    uintptr_t kend  = kbase + 0x1000;
    if (fault < kbase || fault >= kend)
        return EXCEPTION_CONTINUE_SEARCH;

    extern void* runtime_kuser_shared_data_address(void);
    void* shadow = runtime_kuser_shared_data_address();
    if (!shadow) return EXCEPTION_CONTINUE_SEARCH;

    uintptr_t off = fault - kbase;
    CONTEXT* ctx = ep->ContextRecord;
    uint8_t* ip = (uint8_t*)ep->ExceptionRecord->ExceptionAddress;

    static int veh_count = 0;
    veh_count++;
    fprintf(stderr, "[KUSER_VEH #%d] fault=0x%llx off=0x%lx rip=0x%llx bytes=%02x %02x %02x %02x\n",
            veh_count, (unsigned long long)fault, (unsigned long)off,
            (unsigned long long)ep->ExceptionRecord->ExceptionAddress,
            ip[0], ip[1], ip[2], ip[3]);
    fflush(stderr);

    int has_rex = 0;
    if (ip[0] >= 0x40 && ip[0] <= 0x4F) { has_rex = 1; ip++; }
    if (ip[0] == 0x8B || ip[0] == 0x8A) {
        int is_byte = (ip[0] == 0x8A);
        int is_32bit = (!has_rex || !((ip[-1] >> 3) & 1));
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (has_rex ? ((ip[-1] >> 2) & 1) << 3 : 0);
        uintptr_t* dst = NULL;
        switch (reg) {
            case  0: dst = &ctx->Rax; break; case  1: dst = &ctx->Rcx; break;
            case  2: dst = &ctx->Rdx; break; case  3: dst = &ctx->Rbx; break;
            case  4: dst = &ctx->Rsp; break; case  5: dst = &ctx->Rbp; break;
            case  6: dst = &ctx->Rsi; break; case  7: dst = &ctx->Rdi; break;
            case  8: dst = &ctx->R8;  break; case  9: dst = &ctx->R9;  break;
            case 10: dst = &ctx->R10; break; case 11: dst = &ctx->R11; break;
            case 12: dst = &ctx->R12; break; case 13: dst = &ctx->R13; break;
            case 14: dst = &ctx->R14; break; case 15: dst = &ctx->R15; break;
        }
        if (dst) {
            if (is_byte) *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + off);
            else if (is_32bit) *(uint64_t*)dst = (uint64_t)*(uint32_t*)((uint8_t*)shadow + off);
            else memcpy(dst, (uint8_t*)shadow + off, 8);
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    if (ip[0] == 0x0F && (ip[1] == 0xB6 || ip[1] == 0xB7)) {
        int is_word = (ip[1] == 0xB7);
        uint8_t modrm = ip[2];
        int reg = ((modrm >> 3) & 7) | (has_rex ? ((ip[-1] >> 2) & 1) << 3 : 0);
        uintptr_t* dst = NULL;
        switch (reg) {
            case  0: dst = &ctx->Rax; break; case  1: dst = &ctx->Rcx; break;
            case  2: dst = &ctx->Rdx; break; case  3: dst = &ctx->Rbx; break;
            case  4: dst = &ctx->Rsp; break; case  5: dst = &ctx->Rbp; break;
            case  6: dst = &ctx->Rsi; break; case  7: dst = &ctx->Rdi; break;
            case  8: dst = &ctx->R8;  break; case  9: dst = &ctx->R9;  break;
            case 10: dst = &ctx->R10; break; case 11: dst = &ctx->R11; break;
            case 12: dst = &ctx->R12; break; case 13: dst = &ctx->R13; break;
            case 14: dst = &ctx->R14; break; case 15: dst = &ctx->R15; break;
        }
        if (dst) {
            if (is_word) *(uint64_t*)dst = (uint64_t)*(uint16_t*)((uint8_t*)shadow + off);
            else *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + off);
            int insn_len = (has_rex ? 1 : 0) + 3;
            uint8_t modrm2 = ip[2];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    if (ip[0] == 0x8D) {
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (has_rex ? ((ip[-1] >> 2) & 1) << 3 : 0);
        uintptr_t* dst = NULL;
        switch (reg) {
            case  0: dst = &ctx->Rax; break; case  1: dst = &ctx->Rcx; break;
            case  2: dst = &ctx->Rdx; break; case  3: dst = &ctx->Rbx; break;
            case  4: dst = &ctx->Rsp; break; case  5: dst = &ctx->Rbp; break;
            case  6: dst = &ctx->Rsi; break; case  7: dst = &ctx->Rdi; break;
            case  8: dst = &ctx->R8;  break; case  9: dst = &ctx->R9;  break;
            case 10: dst = &ctx->R10; break; case 11: dst = &ctx->R11; break;
            case 12: dst = &ctx->R12; break; case 13: dst = &ctx->R13; break;
            case 14: dst = &ctx->R14; break; case 15: dst = &ctx->R15; break;
        }
        if (dst) {
            *dst = (uintptr_t)shadow + off;
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    uintptr_t* regs[] = {
        &ctx->Rax, &ctx->Rcx, &ctx->Rdx, &ctx->Rbx,
        &ctx->Rsp, &ctx->Rbp, &ctx->Rsi, &ctx->Rdi,
        &ctx->R8,  &ctx->R9,  &ctx->R10, &ctx->R11,
        &ctx->R12, &ctx->R13, &ctx->R14, &ctx->R15
    };
    uintptr_t shadow_addr = (uintptr_t)shadow + off;
    for (int i = 0; i < 16; i++) {
        uintptr_t val = *regs[i];
        if (val >= kbase && val < kend) {
            *regs[i] = shadow_addr;
            fprintf(stderr, "[KUSER_FALLBACK] reg[%d] 0x%llx -> 0x%llx\n",
                    i, (unsigned long long)val, (unsigned long long)shadow_addr);
            fflush(stderr);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (val == kbase) {
            *regs[i] = (uintptr_t)shadow;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(void) {
    log_set_level(LOG_LEVEL_INFO);
    lwk_windows_install_veh();  /* instala state_watch_veh (single-step) */
    AddVectoredExceptionHandler(1, kuser_veh);

    const char* path = getenv("LWK_DRIVER_PATH");
    if (!path) path = "data/drivers/target_driver_ai.sys";
    fprintf(stderr, "=== state_watch test ===\n");
    fprintf(stderr, "Driver: %s\n", path);
    fflush(stderr);

    DRIVER_RUNTIME runtime = {0};
    NTSTATUS status = driver_runtime_load(&runtime, path);
    if (!NT_SUCCESS(status)) {
        fprintf(stderr, "FAIL: driver_runtime_load returned 0x%08X\n", status);
        return 1;
    }
    fprintf(stderr, "OK: DriverEntry succeeded, DeviceObject=%p\n",
            runtime.DriverObject.DeviceObject);
    driver_runtime_unload(&runtime);
    fprintf(stderr, "=== DONE ===\n");
    return 0;
}

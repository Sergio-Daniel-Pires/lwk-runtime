
#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "pe/import_audit.h"
#include "pe/import_address_space.h"
#include "pe/import_registry.h"
#include "nt/guest_module_registry.h"
#include "nt/stub_override.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "driver/log.h"
#include "trace/lwk_chunk.h"
#include "runtime/memory_region.h"
#include "runtime/host_stacks.h"
#include "runtime/guest_resources.h"
#include "runtime/native_stack.h"
#include "runtime/execution_domain.h"
#include "runtime/native_frames.h"
#include "runtime/tsc_control.h"
#include "nt/guest_ptr.h"
#include "nt/guest_memory_operand.h"
#include "nt/privileged_register.h"
#include "nt/sync_stubs.h"
#include "nt/timer_stubs.h"
#include "nt/file_stubs.h"
#include "nt/fs_core.h"
#include "nt/kuser_shared_data.h"
#include "nt/trap_stubs.h"
#include "nt/object_manager.h"
#include "nt/pool_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/trace_ring.h"
#include "runtime/address_space.h"
#include "runtime/scheduler.h"
#include "nt/ntstatus_decode.h"
#include "nt/nt_image_fetch.h"
#include "nt/utf16.h"
#include "nt/guest_exception.h"
#include "nt/cpu_environment.h"
#include "nt/process_registry.h"
#include "nt/page_provider.h"
#include "nt/amd64_unwind.h"
#include "nt/exception_dispatch.h"
#include "nt/c_specific_handler.h"
#include "nt/kernel_profile.h"
#include "nt/kernel_execution_context.h"
#include "nt/page_table.h"
#include "nt/thread_environment.h"
#include "nt/list_entry.h"
#include "nt/guest_copy.h"
#include "nt/module_runtime.h"
#include "nt/guest_address_profile.h"
#include "nt/amd64_processor_layout.h"

#include "nt/kernel_callbacks.h"
#include "nt/system_stubs.h"
#include "lwk_ipc_proto.h"
#include "runtime/engine_files.h"
#include "runtime/target_profile.h"
#include "runtime/support_modules.h"
#include "runtime/env_snapshot.h"
#include "runtime/guest_leak_audit.h"
#include "runtime/unicorn_backend.h"
#include "nt/platform/platform.h"
#include "runtime/lwk_runtime_internal.h"

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

#ifndef _WIN32
#include <signal.h>
#include <setjmp.h>
#include <time.h>
#include <ucontext.h>
#include "runtime/debug_flags.h"
#include <unistd.h>

extern void* RtlPcToFileHeader(void* PcValue, void** BaseOfImage);
extern uint32_t DbgPrompt(const char* Prompt, void* Response, uint32_t Length);
#include <errno.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <asm/prctl.h>
#ifndef TRAP_PERF
#define TRAP_PERF 6
#endif
#ifndef PERF_ATTR_SIGTRAP_BIT
#define PERF_ATTR_SIGTRAP_BIT 1u
#endif
#ifndef MAP_STACK
#define MAP_STACK 0
#endif

#ifndef ARCH_SET_GS
#define ARCH_SET_GS 0x1001
#endif
#endif


#include "runtime/lwk_runtime_internal.h"

void exercise_target_guest_code_map(void) {
    if (!lwk_import_guest_lazy_enabled() || g_identity_report.PointerIdentityCount == 0)
        return;

    uintptr_t guest_target = g_identity_report.PointerIdentities[0].VisibleValue;
    void* host_target = lwk_import_host_target(guest_target);
    void* invalid_target = lwk_import_host_target(
        (uintptr_t)(g_nt_kernel_guest_base + UINT64_C(0x0007FF00)));
    fprintf(stderr,
            "[TARGET_GUEST_CODE] guest_va=0x%016" PRIXPTR
            " host_target=%p invalid_target=%p\n",
            guest_target, host_target, invalid_target);
    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (strcmp(item->SymbolName, "RtlPcToFileHeader") != 0) continue;
        void* target = lwk_import_host_target(item->VisibleValue);
        fprintf(stderr,
                "[TARGET_GUEST_CODE_B00] guest_va=0x%016" PRIXPTR
                " binding_host=%p identity_host=0x%016" PRIXPTR
                " kind=%d\n", item->VisibleValue, target, item->HostTarget,
                (int)lwk_import_code_kind(item->VisibleValue));
        break;
    }
}

void print_import_seed_snapshot(const PE_IMAGE* image) {
    if (!image) return;
    const char* tsv_path = getenv("LWK_IMPORT_SEEDS_TSV");
    FILE* tsv = tsv_path && tsv_path[0] ? fopen(tsv_path, "w") : NULL;
    fprintf(stderr, "=== IMPORT SEEDS AT DRIVERENTRY ===\n");
    fprintf(stderr, "id\tkind\tmodule\tsymbol\tslot_guest\tslot_rva\t"
                    "target_guest\thost_target\n");
    if (tsv) fprintf(tsv, "id\tkind\tmodule\tsymbol\tslot_guest\tslot_rva\t"
                         "target_guest\thost_target\n");
    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        uint64_t slot_guest = image->guest_base + item->IatRva;
        const char* id = "STATIC_IAT";
        fprintf(stderr, "IMP-%03d\t%s\t%s\t%s\t0x%016" PRIX64
                        "\t0x%08lX\t0x%016" PRIXPTR "\t0x%016" PRIXPTR "\n",
                i + 1, id, item->DllName, item->SymbolName, slot_guest,
                (unsigned long)item->IatRva, item->VisibleValue,
                item->HostTarget);
        if (tsv) fprintf(tsv, "IMP-%03d\t%s\t%s\t%s\t0x%016" PRIX64
                         "\t0x%08lX\t0x%016" PRIXPTR "\t0x%016" PRIXPTR "\n",
                         i + 1, id, item->DllName, item->SymbolName, slot_guest,
                         (unsigned long)item->IatRva, item->VisibleValue,
                         item->HostTarget);
    }
    if (tsv) fclose(tsv);
}

void exercise_target_guest_code_cpu(void) {
    if (!lwk_import_guest_lazy_enabled()) return;

    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (strcmp(item->SymbolName, "strcmp") != 0) continue;

        typedef int (*guest_strcmp_fn)(const char*, const char*);
        guest_strcmp_fn guest_strcmp = (guest_strcmp_fn)item->VisibleValue;
        fprintf(stderr, "[TARGET_GUEST_CODE_CPU_BEGIN] guest_va=0x%016" PRIXPTR
                        " mapped_host=%p\n", item->VisibleValue,
                lwk_import_host_target(item->VisibleValue));
        int result = guest_strcmp("lwk-guest-code", "lwk-guest-code");
        fprintf(stderr,
                "[TARGET_GUEST_CODE_CPU] guest_va=0x%016" PRIXPTR
                " result=%d\n", item->VisibleValue, result);
        return;
    }

    fprintf(stderr, "[TARGET_GUEST_CODE_CPU] strcmp import not found\n");
}

void exercise_target_guest_image_cpu(const PE_IMAGE* image) {
    if (!lwk_import_guest_lazy_enabled() || !image) return;

    /* This RIP is a known RET in the v1.18 DriverEntry image map.  The image
     * differs between driver builds, so verify the mapped first byte before
     * calling the probe target as a function; otherwise another target build
     * (e.g. v1.19 has 0x89 at this RVA) faults in the harness before
     * DriverEntry runs. */
    uintptr_t guest_ret = image->guest_base + UINT64_C(0x2CBE181);
    typedef void (*guest_ret_fn)(void);
    void* mapped_ret = lwk_address_space_translate_exec(guest_ret, 1);
    if (mapped_ret) lwk_address_space_record_code_dispatch(1);
    fprintf(stderr, "[TARGET_GUEST_IMAGE_MAP] guest_va=0x%016" PRIXPTR
                    " host_target=%p\n", guest_ret, mapped_ret);
    if (!mapped_ret) {
        fprintf(stderr,
                "[TARGET_GUEST_IMAGE_CPU_SKIP] guest_va=0x%016" PRIXPTR
                " reason=unmapped\n", guest_ret);
        return;
    }
    const uint8_t first_byte = *(const uint8_t*)mapped_ret;
    if (first_byte != 0xC3) {
        fprintf(stderr,
                "[TARGET_GUEST_IMAGE_CPU_SKIP] guest_va=0x%016" PRIXPTR
                " host_target=%p first_byte=0x%02X expected_ret=0xC3\n",
                guest_ret, mapped_ret, (unsigned)first_byte);
        return;
    }
    fprintf(stderr, "[TARGET_GUEST_IMAGE_CPU_BEGIN] guest_va=0x%016" PRIXPTR "\n",
            guest_ret);
    ((guest_ret_fn)guest_ret)();
    fprintf(stderr, "[TARGET_GUEST_IMAGE_CPU] guest_va=0x%016" PRIXPTR
                    " returned=1\n", guest_ret);
}

void exercise_divergent_rip_relative_identity(void) {
#ifndef _WIN32
    if (!lwk_import_guest_lazy_enabled()) return;

    const uint64_t guest_base = UINT64_C(0x150000000);
    uint8_t* host = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (host == MAP_FAILED) return;

    /* lea rax,[rip+1]; ret: native execution returns host+8. */
    const uint8_t code[] = {0x48, 0x8D, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    memcpy(host, code, sizeof(code));
    if (lwk_address_space_register(guest_base, host, sizeof(code),
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                   LWK_REGION_IMAGE_CODE, 0, NULL) != 0) {
        munmap(host, 0x1000);
        return;
    }

    typedef uintptr_t (*rip_fn)(void);
    uintptr_t result = ((rip_fn)(uintptr_t)guest_base)();
    fprintf(stderr, "[TARGET_RIP_RELATIVE] guest_base=0x%016" PRIX64
                    " host_base=%p expected_guest=0x%016" PRIX64
                    " result_host=0x%016" PRIXPTR " leaked=%d\n",
            guest_base, (void*)host, guest_base + 8, result,
            result != guest_base + 8);
    lwk_address_space_unregister(guest_base);
    munmap(host, 0x1000);
#endif
}

void exercise_shared_image_alias_identity(void) {
#ifndef _WIN32
    if (!lwk_import_guest_lazy_enabled()) return;

    const uint64_t guest_base = UINT64_C(0x160000000);
    const size_t page_size = 0x1000;
    int fd = (int)syscall(SYS_memfd_create, "lwk-image-alias", 1u);
    if (fd < 0 || ftruncate(fd, (off_t)page_size) != 0) {
        if (fd >= 0) close(fd);
        return;
    }
    uint8_t* host = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_SHARED, fd, 0);
    uint8_t* guest = mmap((void*)(uintptr_t)guest_base, page_size,
                          PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
    if (host == MAP_FAILED || guest == MAP_FAILED) {
        if (host != MAP_FAILED) munmap(host, page_size);
        if (guest != MAP_FAILED) munmap(guest, page_size);
        close(fd);
        return;
    }

    /* LEA/RIP, CALL/POP, and CALL -> [RSP] -> RET in one shared image. */
    const uint8_t lea_code[] = {0x48, 0x8D, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    const uint8_t pop_code[] = {0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xC3};
    const uint8_t stack_code[] = {
        0xE8, 0x06, 0x00, 0x00, 0x00, 0xC3,
        0x90, 0x90, 0x90, 0x90, 0x90,
        0x48, 0x8B, 0x04, 0x24, 0xC3
    };
    memcpy(host + 0x00, lea_code, sizeof(lea_code));
    memcpy(host + 0x20, pop_code, sizeof(pop_code));
    memcpy(host + 0x40, stack_code, sizeof(stack_code));
    if (lwk_address_space_register(guest_base, host, page_size,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                   LWK_REGION_IMAGE_CODE, 0, NULL) == 0) {
        typedef uintptr_t (*alias_fn)(void);
        uintptr_t lea = ((alias_fn)(uintptr_t)(guest_base + 0x00))();
        uintptr_t pop = ((alias_fn)(uintptr_t)(guest_base + 0x20))();
        uintptr_t stack = ((alias_fn)(uintptr_t)(guest_base + 0x40))();
        fprintf(stderr, "[TARGET_IMAGE_ALIAS] guest=0x%016" PRIX64
                        " host=%p lea=0x%016" PRIXPTR
                        " pop=0x%016" PRIXPTR
                        " stack=0x%016" PRIXPTR
                        " pass=%d\n", guest_base, (void*)host, lea, pop,
                stack, lea == guest_base + 8 && pop == guest_base + 0x25 &&
                stack == guest_base + 0x45);
        lwk_address_space_unregister(guest_base);
    }
    munmap(guest, page_size);
    munmap(host, page_size);
    close(fd);
#endif
}


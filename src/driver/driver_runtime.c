#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "driver/log.h"
#include "nt/ioctl_decode.h"
#include "pe/import_audit.h"
#include "pe/pe_delay_import.h"
#include "nt/kuser_shared_data.h"
#include "nt/runtime_trace.h"
#include "nt/trace_ring.h"
#include "nt/runtime_crt_isolated.h"
#include "nt/platform/platform.h"
#include "nt/thread_environment.h"
#include "nt/sync_stubs.h"
#include "nt/ntstatus_decode.h"
#include "driver/driver_entry_env.h"
#include "nt/utf16.h"
#include "nt/guest_ptr.h"
#include "nt/guest_module_registry.h"
#include "nt/amd64_unwind.h"
#include "runtime/execution_domain.h"
#include <inttypes.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#ifndef _WIN32
#include <signal.h>
#include <ucontext.h>
#endif

#ifndef _WIN32
static _Thread_local LWK_NATIVE_CONTEXT* g_native_context;
static _Thread_local LWK_GUEST_RETURN_GATE* g_native_gate;
static _Thread_local LWK_NATIVE_FRAME_STACK* g_native_frames;
static _Thread_local LWK_NATIVE_FRAME* g_native_frame;
static uint64_t g_next_execution_id = 1;

static void native_return_gate_handler(int signal_number, siginfo_t* info,
                                       void* opaque) {
    (void)info;
    if (signal_number != SIGILL || !opaque || !g_native_context ||
        !g_native_gate || !g_native_gate->registered)
        abort();
    ucontext_t* context = (ucontext_t*)opaque;
    greg_t* raw = context->uc_mcontext.gregs;
    if ((uint64_t)raw[REG_RIP] != g_native_gate->guest_base ||
        !g_native_context->valid ||
        g_native_context->expected_return_gate != g_native_gate->guest_base)
        abort();
    if (!g_native_frames ||
        lwk_native_frame_mark_gate(g_native_frames,
                                   g_native_gate->guest_base,
                                   (uint64_t)raw[REG_RSP]) != LWK_FRAME_OK)
        abort();
    g_native_context->return_status = (uint64_t)raw[REG_RAX];
    raw[REG_RIP] = (greg_t)g_native_frame->continuation_address;
    raw[REG_RSP] = (greg_t)g_native_context->host_rsp;
    raw[REG_RDI] = (greg_t)(uintptr_t)g_native_context;
}
#endif

#ifndef _WIN32
extern void lwk_state_watch_set_image(uintptr_t base, uintptr_t end)
    __attribute__((weak));
#endif

#ifdef _WIN32
#include <windows.h>
#include <intrin.h>
#include "runtime/native_backend.h"
#include "runtime/snapshots.h"

typedef struct {
    PDRIVER_INITIALIZE Entry;
    PDRIVER_OBJECT DriverObject;
    UNICODE_STRING* RegistryPath;
    int SkipDriverEntry;
    int NoLibcDuringDriverEntry;
    LWK_DRIVER_ENTRY_CPU_CONTEXT Cpu;
    LWK_KERNEL_EXECUTION_CONTEXT* ExecutionContext;
    NTSTATUS Result;
} driverentry_thread_args_t;

static DWORD WINAPI driverentry_thread_start(LPVOID param) {
    driverentry_thread_args_t* a = (driverentry_thread_args_t*)param;
    if (a->SkipDriverEntry) {
        a->Result = STATUS_SUCCESS;
        return 0;
    }

    if (a->NoLibcDuringDriverEntry)
        runtime_crt_set_libc_allowed(0);

    if (a->ExecutionContext)
        lwk_kernel_execution_context_activate(a->ExecutionContext);
    else
        lwk_bind_driver_entry_thread_profile(PASSIVE_LEVEL, 0, KernelMode, 0);
    lwk_current_thread_context()->system_thread = 1;

    if (getenv("LWK_WINDOWS_ENTRY_PROFILE")) {
        LOG_INFO("[WINDOWS_ENTRY_PROFILE] RCX=%p RDX=%p R8=0x%016llX "
                 "R9=0x%016llX RAX=0x%016llX R10=%p R11=0x%016llX",
                 (void*)a->DriverObject, (void*)a->RegistryPath,
                  (unsigned long long)a->Cpu.gpr[8],
                  (unsigned long long)a->Cpu.gpr[9],
                  (unsigned long long)a->Cpu.gpr[0],
                 (void*)a->Entry,
                  (unsigned long long)a->Cpu.gpr[11]);
    }

    a->Result = lwk_driver_entry_call_context(a->Entry, a->DriverObject,
                                              a->RegistryPath, &a->Cpu);

    if (a->NoLibcDuringDriverEntry)
        runtime_crt_set_libc_allowed(1);

    runtime_reset_thread_environment();

    return (DWORD)(uint32_t)a->Result;
}
#endif

#ifndef _WIN32
static NTSTATUS native_driver_entry_call(DRIVER_RUNTIME* runtime,
                                          PDRIVER_INITIALIZE entry,
                                          PDRIVER_OBJECT driver,
                                          PUNICODE_STRING registry,
                                          const LWK_DRIVER_ENTRY_CPU_CONTEXT* cpu) {
    if (!runtime || !entry || !driver || !registry || !cpu) return STATUS_INVALID_PARAMETER;
    if ((uintptr_t)runtime->Image.entry_point != runtime->Image.guest_entry_point) {
        LOG_ERROR("native DriverEntry requires identity-mapped executable code");
        return STATUS_NOT_IMPLEMENTED;
    }

    uint64_t stack_base = UINT64_C(0x600000000000);
    const char* requested = getenv("LWK_STACK_BASE");
    if (requested && *requested) stack_base = strtoull(requested, NULL, 0);
    uint64_t return_gate_base = UINT64_C(0x670000000000);
    const char* requested_gate = getenv("LWK_RETURN_GATE_BASE");
    if (requested_gate && *requested_gate)
        return_gate_base = strtoull(requested_gate, NULL, 0);
    uint64_t execution_id = g_next_execution_id++;
    if (!execution_id) execution_id = g_next_execution_id++;
    if (lwk_guest_stack_create_owned(&runtime->NativeGuestStack, execution_id,
                                     stack_base, 1u << 20) != 0)
        return STATUS_INSUFFICIENT_RESOURCES;
    if (!return_gate_base || (return_gate_base & 0xFFFu) ||
        return_gate_base >= UINT64_C(0x800000000000) ||
        lwk_guest_return_gate_create(&runtime->NativeReturnGate,
                                     return_gate_base) != 0) {
        lwk_guest_stack_destroy(&runtime->NativeGuestStack);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    uint64_t initial_rsp = 0;
    if (lwk_guest_stack_prepare_initial(&runtime->NativeGuestStack,
                                        runtime->NativeReturnGate.guest_base,
                                        &initial_rsp) != 0) {
        lwk_guest_return_gate_destroy(&runtime->NativeReturnGate);
        lwk_guest_stack_destroy(&runtime->NativeGuestStack);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (lwk_host_signal_stack_install(&runtime->NativeSignalStack) != 0) {
        lwk_guest_return_gate_destroy(&runtime->NativeReturnGate);
        lwk_guest_stack_destroy(&runtime->NativeGuestStack);
        return STATUS_UNSUCCESSFUL;
    }

    struct sigaction action;
    struct sigaction old_action;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_sigaction = native_return_gate_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGILL, &action, &old_action) != 0) {
        lwk_host_signal_stack_uninstall(&runtime->NativeSignalStack);
        lwk_guest_return_gate_destroy(&runtime->NativeReturnGate);
        lwk_guest_stack_destroy(&runtime->NativeGuestStack);
        return STATUS_UNSUCCESSFUL;
    }

    memset(&runtime->NativeContext, 0, sizeof(runtime->NativeContext));
    runtime->NativeContext.expected_return_gate =
        runtime->NativeReturnGate.guest_base;
    runtime->NativeContext.guest_rsp = initial_rsp;
    runtime->NativeContext.guest_rcx = (uint64_t)(uintptr_t)driver;
    runtime->NativeContext.guest_rdx = (uint64_t)(uintptr_t)registry;
    runtime->NativeContext.guest_rax = cpu->gpr[0];
    runtime->NativeContext.guest_r8 = cpu->gpr[8];
    runtime->NativeContext.guest_r9 = cpu->gpr[9];
    runtime->NativeContext.guest_r11 = cpu->gpr[11];
    runtime->NativeContext.owner_id = runtime->NativeGuestStack.owner_id;
    runtime->NativeContext.generation = runtime->NativeGuestStack.generation;
    lwk_native_frame_stack_init(&runtime->NativeFrames,
                                runtime->NativeGuestStack.owner_id);
    if (lwk_native_frame_push(
            &runtime->NativeFrames, runtime->NativeGuestStack.generation,
            LWK_RESUME_EXTERNAL_HOST, LWK_CONT_DRIVER_RETURN,
            (uintptr_t)lwk_driver_return_continuation, initial_rsp, 0,
            runtime->NativeReturnGate.guest_base, &g_native_frame) != LWK_FRAME_OK) {
        lwk_host_signal_stack_uninstall(&runtime->NativeSignalStack);
        lwk_guest_return_gate_destroy(&runtime->NativeReturnGate);
        lwk_guest_stack_destroy(&runtime->NativeGuestStack);
        return STATUS_UNSUCCESSFUL;
    }
    g_native_context = &runtime->NativeContext;
    g_native_gate = &runtime->NativeReturnGate;
    g_native_frames = &runtime->NativeFrames;
    runtime->NativeEntryActive = 1;
    lwk_execution_transition(
        LWK_DOMAIN_BOOTSTRAP, LWK_DOMAIN_GUEST_NATIVE,
        runtime->NativeContext.expected_return_gate, 0, 0, initial_rsp,
        runtime->NativeContext.owner_id, runtime->NativeContext.generation,
        LWK_TRANSITION_DRIVER_ENTRY);
    (void)lwk_observe_guest_rsp(
        LWK_DOMAIN_GUEST_NATIVE, (uint64_t)(uintptr_t)entry, 0, initial_rsp,
        runtime->NativeContext.owner_id, runtime->NativeContext.generation,
        "DriverEntry");
    lwk_enter_guest_native(&runtime->NativeContext,
                           (LWK_NATIVE_ENTRY)(uintptr_t)entry,
                           initial_rsp, 0, 0);
    g_native_frame->saved_host_rsp = runtime->NativeContext.host_rsp;
    if (lwk_native_frame_begin_resume(
            &runtime->NativeFrames, runtime->NativeContext.owner_id,
            runtime->NativeContext.generation, LWK_RESUME_EXTERNAL_HOST,
            LWK_CONT_DRIVER_RETURN, (uintptr_t)lwk_driver_return_continuation,
            runtime->NativeContext.host_rsp) != LWK_FRAME_OK ||
        lwk_native_frame_pop(&runtime->NativeFrames, g_native_frame) != LWK_FRAME_OK)
        abort();
    lwk_execution_transition(
        LWK_DOMAIN_GUEST_NATIVE, LWK_DOMAIN_HOST_RESUME,
        runtime->NativeContext.expected_return_gate, 0, initial_rsp, 0,
        runtime->NativeContext.owner_id, runtime->NativeContext.generation,
        LWK_TRANSITION_RETURN_GATE);
    runtime->NativeEntryActive = 0;
    g_native_context = NULL;
    g_native_gate = NULL;
    g_native_frames = NULL;
    g_native_frame = NULL;
    sigaction(SIGILL, &old_action, NULL);
    lwk_host_signal_stack_uninstall(&runtime->NativeSignalStack);
    NTSTATUS result = (NTSTATUS)(uint32_t)runtime->NativeContext.return_status;
    lwk_guest_return_gate_destroy(&runtime->NativeReturnGate);
    lwk_guest_stack_destroy(&runtime->NativeGuestStack);
    return result;
}
#endif

static uint32_t driver_runtime_published_device_count(PDRIVER_OBJECT DriverObject);

static NTSTATUS driver_runtime_load_internal(
    DRIVER_RUNTIME* Runtime, const char* DriverPath,
    const LWK_KERNEL_RUNTIME* Kernel) {
    if (!Runtime || !DriverPath) {
        return STATUS_INVALID_PARAMETER;
    }

    memset(Runtime, 0, sizeof(*Runtime));
    if (Kernel) {
        Runtime->KernelProfile = Kernel->profile;
    } else {
        lwk_kernel_profile_reset();
        const char* load_mode = getenv("LWK_LOAD_MODE");
        if (load_mode && strcmp(load_mode, "ntloaddriver") == 0) {
            lwk_kernel_profile_set_load_context(LWK_LOAD_MODE_NTLOADDRIVER,
                                                LWK_ORACLE_NTLOADDRIVER,
                                                "ntloaddriver");
        } else if (load_mode && strcmp(load_mode, "boot") == 0) {
            lwk_kernel_profile_set_load_context(LWK_LOAD_MODE_BOOT,
                                                LWK_ORACLE_BOOT, "boot");
        } else if (load_mode && strcmp(load_mode, "replay") == 0) {
            lwk_kernel_profile_set_load_context(LWK_LOAD_MODE_REPLAY,
                                                LWK_ORACLE_MODELED, "replay");
        } else {
            lwk_kernel_profile_set_load_context(LWK_LOAD_MODE_ANALYSIS,
                                                LWK_ORACLE_MODELED, "analysis");
        }
        lwk_kernel_profile_get(&Runtime->KernelProfile);
    }
    lwk_driver_entry_stack_context_init(&Runtime->EntryStackContext);
    Runtime->EntryCpuContext.rflags_valid = 0;

    LOG_DEBUG("Loading driver: %s", DriverPath);

    Runtime->Image = pe_load(DriverPath);
    if (!Runtime->Image.base_address) {
        LOG_ERROR("pe_load failed for: %s", DriverPath);
        return STATUS_UNSUCCESSFUL;
    }

    if (Runtime->Image.guest_entry_point < Runtime->Image.guest_base ||
        lwk_kernel_profile_set_image_contract(
            Runtime->Image.guest_entry_point - Runtime->Image.guest_base,
            Runtime->Image.image_size) != 0) {
        LOG_ERROR("invalid guest image entry contract");
        return STATUS_UNSUCCESSFUL;
    }
    lwk_kernel_profile_set_entry_tf(
        0, Runtime->KernelProfile.load_mode == LWK_LOAD_MODE_NTLOADDRIVER
               ? LWK_ORACLE_NTLOADDRIVER : LWK_ORACLE_MODELED);
    lwk_kernel_profile_set_driver_flags(
        0x2, Runtime->KernelProfile.load_mode == LWK_LOAD_MODE_NTLOADDRIVER
                 ? LWK_ORACLE_NTLOADDRIVER : LWK_ORACLE_MODELED);
    lwk_kernel_profile_get(&Runtime->KernelProfile);

    LOG_DEBUG("Image loaded at %p, entry %p, size %zu",
              Runtime->Image.base_address,
              Runtime->Image.entry_point,
              Runtime->Image.image_size);

    if (lwk_state_watch_set_image)
        lwk_state_watch_set_image((uintptr_t)Runtime->Image.base_address,
                                  (uintptr_t)Runtime->Image.base_address + Runtime->Image.image_size);

    if (pe_apply_relocations(&Runtime->Image) != 0) {
        LOG_ERROR("pe_apply_relocations failed");
        return STATUS_UNSUCCESSFUL;
    }

    PE_IMPORT_AUDIT_REPORT report;
    if (pe_resolve_imports_ex(&Runtime->Image, &report, 0) != 0) {
        if (log_dev_enabled()) import_audit_print(&report);
        LOG_ERROR("pe_resolve_imports failed");
        return STATUS_UNSUCCESSFUL;
    }
    if (log_dev_enabled()) import_audit_print(&report);

    PE_IMPORT_AUDIT_REPORT delay_report;
    if (pe_resolve_delay_imports_ex(&Runtime->Image, &delay_report) != 0) {
        if (log_dev_enabled()) import_audit_print(&delay_report);
        LOG_ERROR("pe_resolve_delay_imports failed");
        return STATUS_UNSUCCESSFUL;
    }
    if (log_dev_enabled()) import_audit_print(&delay_report);

    const char* module_name = strrchr(DriverPath, '/');
    if (!module_name) module_name = strrchr(DriverPath, '\\');
    module_name = module_name ? module_name + 1 : DriverPath;
    if (lwk_guest_module_register_image(module_name, &Runtime->Image) != 0) {
        LOG_ERROR("failed to register guest module: %s", module_name);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    const char* execution_context = getenv("LWK_KERNEL_EXECUTION_CONTEXT");
    if (execution_context && atoi(execution_context) != 0) {
        lwk_kernel_profile_get(&Runtime->KernelProfile);
        if (lwk_kernel_execution_context_build(&Runtime->KernelProfile,
                                                &Runtime->KernelExecutionContext) != 0 ||
            !NT_SUCCESS(lwk_kernel_execution_context_materialize(
                &Runtime->KernelExecutionContext)) ||
            !NT_SUCCESS(lwk_kernel_execution_context_activate(
                &Runtime->KernelExecutionContext))) {
            LOG_ERROR("failed to activate coherent kernel execution context");
            return STATUS_UNSUCCESSFUL;
        }
    }

    if (!report.SafeToCallDriverEntry) {
        LOG_ERROR("Refusing to call DriverEntry: %d unresolved, %d blockers, %d safety traps",
                  report.Unresolved, report.Blockers, report.SafetyTraps);
        return STATUS_NOT_IMPLEMENTED;
    }

    int kernel_objects = 0;
    const char* kernel_objects_env = getenv("LWK_DRIVER_ENTRY_KERNEL_OBJECTS");
    if (kernel_objects_env && atoi(kernel_objects_env) != 0) kernel_objects = 1;

    dispatch_initialize_loader_profile(&Runtime->DriverObject, &Runtime->Image);
    Runtime->DriverObjectHost = &Runtime->DriverObject;
    Runtime->DriverObjectGuest = (uint64_t)(uintptr_t)&Runtime->DriverObject;

    WCHAR registry_path_buf[128];
    const char registry_path_ascii[] =
        "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\CompatRuntime";
    lwk_utf16_from_ascii(registry_path_buf, sizeof(registry_path_buf) / sizeof(registry_path_buf[0]),
                         registry_path_ascii);
    UNICODE_STRING registry_path = {
        .Length = (USHORT)(lwk_utf16_len(registry_path_buf) * sizeof(WCHAR)),
        .MaximumLength = (USHORT)(lwk_utf16_len(registry_path_buf) * sizeof(WCHAR)),
        .Buffer = registry_path_buf
    };

    PDRIVER_OBJECT entry_driver = &Runtime->DriverObject;
    PUNICODE_STRING entry_registry = &registry_path;
    if (kernel_objects) {
        if (lwk_guest_kernel_alloc(sizeof(DRIVER_OBJECT), 0x10,
                                   "DriverEntry.DriverObject",
                                   &Runtime->DriverObjectObject) != 0 ||
            lwk_driver_entry_build_registry_path(&Runtime->RegistryPathObject) != 0) {
            lwk_driver_entry_free_object(&Runtime->DriverObjectObject);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        LWK_MODULE guest_module;
        if (lwk_driver_entry_build_guest_objects(module_name,
                                                  &Runtime->DriverEntryObjects) != 0 ||
            lwk_guest_module_find(module_name, &guest_module) != 0) {
            lwk_driver_entry_free_object(&Runtime->DriverObjectObject);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        Runtime->DriverObjectHost = (PDRIVER_OBJECT)Runtime->DriverObjectObject.host_ptr;
        Runtime->DriverObjectGuest = Runtime->DriverObjectObject.guest_va;
        dispatch_initialize_guest_loader_profile(Runtime->DriverObjectHost,
                                                 &Runtime->Image, &guest_module,
                                                 &Runtime->DriverEntryObjects);
        if (lwk_driver_entry_link_driver_object(&Runtime->DriverEntryObjects,
                                                Runtime->DriverObjectGuest) != 0) {
            lwk_driver_entry_free_object(&Runtime->DriverObjectObject);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        Runtime->RegistryPathGuest = Runtime->RegistryPathObject.guest_descriptor;
        entry_driver = (PDRIVER_OBJECT)(uintptr_t)Runtime->DriverObjectGuest;
        entry_registry = (PUNICODE_STRING)(uintptr_t)Runtime->RegistryPathGuest;
    }

    PDRIVER_INITIALIZE driver_entry = NULL;
    /* The PE loader stores the entry point as an object pointer because the
     * image structure also represents data-only images. Copy the
     * implementation-defined pointer representation without an invalid C
     * function/object pointer cast. */
    memcpy(&driver_entry, &Runtime->Image.entry_point, sizeof(driver_entry));

    // Must be initialized before executing any driver code: vgk reads KUSER_SHARED_DATA early.
    int kuser_rc = lwk_kuser_shared_data_init();
    if (kuser_rc == KUSER_SHARED_DATA_MAP_UNSUPPORTED
#ifdef _WIN32
        || kuser_rc == KUSER_SHARED_DATA_MAP_OK /* always patch on Windows, no SIGSEGV redirect */
#endif
        ) {
        // Fixed mapping is impossible in user-mode Windows; patch absolute refs to our shadow page.
        runtime_patch_kuser_shared_data_references(Runtime->Image.base_address, Runtime->Image.image_size);
    }

#ifdef _WIN32
    // Optional TF-based provenance for the first moment EAX/RAX becomes a specific status.
    // Enable with: LWK_WATCH_STATUS=0xD4494E49  (hex or decimal).
    uint32_t watch_status = 0;
    int watch_enabled = 0;
    int no_libc_during_driverentry = 0;
    int skip_driverentry = 0;
    {
        const char* no_libc = getenv("LWK_NO_LIBC_DURING_DRIVERENTRY");
        no_libc_during_driverentry = (no_libc && no_libc[0] && atoi(no_libc));

        const char* skip = getenv("LWK_SKIP_DRIVERENTRY");
        skip_driverentry = (skip && skip[0] && atoi(skip));

        const char* ws = getenv("LWK_WATCH_STATUS");
        if (ws && ws[0]) {
            unsigned long long v = strtoull(ws, NULL, 0);
            watch_status = (uint32_t)v;
            watch_enabled = 1;
            lwk_windows_status_watch_configure(watch_status, 1);

            // Optional: restrict which registers can trigger.
            // LWK_WATCH_REG=r11 (supported: rax, rcx, rdx, rbx, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15, any)
            const char* wr = getenv("LWK_WATCH_REG");
            uint32_t mask = 0;
            if (!wr || !wr[0] || strcmp(wr, "any") == 0) {
                mask = 0;
            } else if (strcmp(wr, "rax") == 0) mask = (1u << 0);
            else if (strcmp(wr, "rcx") == 0) mask = (1u << 1);
            else if (strcmp(wr, "rdx") == 0) mask = (1u << 2);
            else if (strcmp(wr, "rbx") == 0) mask = (1u << 3);
            else if (strcmp(wr, "rsi") == 0) mask = (1u << 4);
            else if (strcmp(wr, "rdi") == 0) mask = (1u << 5);
            else if (strcmp(wr, "r8")  == 0) mask = (1u << 6);
            else if (strcmp(wr, "r9")  == 0) mask = (1u << 7);
            else if (strcmp(wr, "r10") == 0) mask = (1u << 8);
            else if (strcmp(wr, "r11") == 0) mask = (1u << 9);
            else if (strcmp(wr, "r12") == 0) mask = (1u << 10);
            else if (strcmp(wr, "r13") == 0) mask = (1u << 11);
            else if (strcmp(wr, "r14") == 0) mask = (1u << 12);
            else if (strcmp(wr, "r15") == 0) mask = (1u << 13);
            lwk_windows_status_watch_set_regmask(mask);

            // Enable extra provenance around a specific guest image offset.
            // Defaults to 0x304DD36 (the RCX/R11 pipeline observed for target_driver).
            {
                const char* to = getenv("LWK_WATCH_TARGET_OFF");
                uint32_t off = 0x304DD36u;
                if (to && to[0]) off = (uint32_t)strtoull(to, NULL, 0);
                lwk_windows_status_watch_set_target_off(off);
            }

            // Optional experiment: bypass the [rsp+0xd8] gate (forces it to 0).
            {
                const char* b = getenv("LWK_BYPASS_SLOT_D8");
                int enabled = (b && b[0] && strtoull(b, NULL, 0) != 0);
                lwk_windows_status_watch_set_bypass_slot_d8(enabled);
            }
        }
    }

    NTSTATUS result;
    int state_watch_on = 0;
    {
        const char* sw = getenv("LWK_STATE_WATCH");
        state_watch_on = (sw && sw[0] && atoi(sw));
    }
    (void)watch_enabled;
    driverentry_thread_args_t args = {
        .Entry = driver_entry,
        .DriverObject = entry_driver,
        .RegistryPath = entry_registry,
        .SkipDriverEntry = skip_driverentry,
        .NoLibcDuringDriverEntry = no_libc_during_driverentry,
        .Cpu = Runtime->EntryCpuContext,
        .ExecutionContext = (execution_context && atoi(execution_context) != 0)
            ? &Runtime->KernelExecutionContext : NULL,
        .Result = 0,
    };

    if (state_watch_on) lwk_state_watch_arm(0, 0x800, "state");

    HANDLE th = CreateThread(NULL, 0, driverentry_thread_start, &args, 0, NULL);
    if (!th) {
        lwk_state_watch_disarm();
        lwk_windows_status_watch_configure(0, 0);
        lwk_windows_status_watch_set_regmask(0);
        lwk_windows_status_watch_set_target_off(0);
        lwk_windows_status_watch_set_bypass_slot_d8(0);
        return STATUS_UNSUCCESSFUL;
    }

    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);

    lwk_state_watch_disarm();
    lwk_windows_status_watch_configure(0, 0);
    lwk_windows_status_watch_set_regmask(0);
    lwk_windows_status_watch_set_target_off(0);
    lwk_windows_status_watch_set_bypass_slot_d8(0);
    result = args.Result;
#else
    if (execution_context && atoi(execution_context) != 0)
        lwk_kernel_execution_context_activate(&Runtime->KernelExecutionContext);
    else
        lwk_bind_driver_entry_thread_profile(PASSIVE_LEVEL, 0, KernelMode, 0);
    lwk_current_thread_context()->system_thread = 1;
    const char* native_entry = getenv("LWK_NATIVE_ENTRY");
    int use_native_entry = native_entry && atoi(native_entry) != 0;
    NTSTATUS result;
    if (use_native_entry) {
        result = native_driver_entry_call(Runtime, driver_entry, entry_driver,
                                           entry_registry, &Runtime->EntryCpuContext);
    } else {
        result = driver_entry(entry_driver, entry_registry);
    }
    runtime_reset_thread_environment();
#endif

    Runtime->Stages.EntryStatus = result;
    Runtime->Stages.EntryStatusValid = 1;

    if (!NT_SUCCESS(result)) {
        LOG_ERROR("DriverEntry returned 0x%08X", result);

        // Extra context for the first Windows post-KUSER blocker.
        if ((uint32_t)result == 0xD4494E49u) {
            LOG_ERROR("FIRST_STATUS_D4494E49: last_stub=%s", runtime_trace_last_stub());
            LOG_ERROR("FIRST_STATUS_D4494E49: last_failure_stub=%s status=0x%08X",
                      runtime_trace_last_failure_stub(), (uint32_t)runtime_trace_last_failure_status());
            trace_ring_dump(128);
        }
        return result;
    }

    PDRIVER_OBJECT driver_host = Runtime->DriverObjectHost;
    if (!driver_host) return STATUS_UNSUCCESSFUL;

    /* Loading is independent from opening a device or issuing an IOCTL. */
    Runtime->DeviceObject = driver_host->DeviceObject;
    if (kernel_objects && Runtime->DeviceObject) {
        Runtime->DeviceObjectGuest = (uint64_t)(uintptr_t)Runtime->DeviceObject;
        guest_ptr_result_t device_translation = runtime_guest_to_host(
            (uint64_t)(uintptr_t)Runtime->DeviceObject,
            sizeof(DEVICE_OBJECT), GUEST_ACCESS_STRUCT);
        if (device_translation.host_ptr)
            Runtime->DeviceObject = (PDEVICE_OBJECT)device_translation.host_ptr;
    }
    Runtime->Stages.PublishedDevices =
        driver_runtime_published_device_count(driver_host);
    Runtime->Stages.PublishedDevicesValid = 1;
    Runtime->Stages.DeviceIoAvailable =
        (Runtime->DeviceObject != NULL &&
         driver_host->MajorFunction[IRP_MJ_DEVICE_CONTROL] != NULL) ? 1 : 0;
    Runtime->Loaded = 1;

    LOG_DEBUG("Driver loaded: DeviceObject=%p, DEVICE_CONTROL handler=%p",
              Runtime->DeviceObject,
              driver_host->MajorFunction[IRP_MJ_DEVICE_CONTROL]);

    return STATUS_SUCCESS;
}

static void driver_runtime_log_stages(const DRIVER_RUNTIME* Runtime,
                                      const char* Where) {
    if (!Runtime) return;
    const LWK_DRIVER_RUNTIME_STAGES* s = &Runtime->Stages;
    char entry[32];
    char load[32];
    char published[32];
    if (s->EntryStatusValid)
        snprintf(entry, sizeof(entry), "0x%08X", (unsigned)s->EntryStatus);
    else
        snprintf(entry, sizeof(entry), "ABSENT");
    if (s->LoadStatusValid)
        snprintf(load, sizeof(load), "0x%08X", (unsigned)s->LoadStatus);
    else
        snprintf(load, sizeof(load), "ABSENT");
    if (s->PublishedDevicesValid)
        snprintf(published, sizeof(published), "%u", s->PublishedDevices);
    else
        snprintf(published, sizeof(published), "ABSENT");
    LOG_INFO("[RUNTIME_STAGE:%s] entry_status=%s load_status=%s published_devices=%s device_io_available=%d",
             Where ? Where : "runtime", entry, load, published,
             s->DeviceIoAvailable);
}

static NTSTATUS driver_runtime_finish_load(DRIVER_RUNTIME* Runtime,
                                           NTSTATUS Status,
                                           const char* Where) {
    if (Runtime) {
        Runtime->Stages.LoadStatus = Status;
        Runtime->Stages.LoadStatusValid = 1;
        driver_runtime_log_stages(Runtime, Where ? Where : "load");
    }
    return Status;
}

static uint32_t driver_runtime_published_device_count(PDRIVER_OBJECT DriverObject) {
    uint32_t count = 0;
    PDEVICE_OBJECT current = DriverObject ? DriverObject->DeviceObject : NULL;
    while (current && count < 1024u) {
        count++;
        current = current->NextDevice;
    }
    return count;
}

NTSTATUS driver_runtime_load(DRIVER_RUNTIME* Runtime, const char* DriverPath) {
    if (!Runtime) return STATUS_INVALID_PARAMETER;
    return driver_runtime_finish_load(Runtime,
        driver_runtime_load_internal(Runtime, DriverPath, NULL), "load");
}

NTSTATUS driver_runtime_load_with_kernel(DRIVER_RUNTIME* Runtime,
                                          const char* DriverPath,
                                          const LWK_KERNEL_RUNTIME* Kernel) {
    if (!Runtime) return STATUS_INVALID_PARAMETER;
    if (!Kernel || !Kernel->bootstrapped ||
        !NT_SUCCESS(lwk_kernel_runtime_validate(Kernel)))
        return driver_runtime_finish_load(Runtime, STATUS_INVALID_PARAMETER,
                                          "load_with_kernel");
    if (lwk_kernel_profile_set(&Kernel->profile) != 0)
        return driver_runtime_finish_load(Runtime, STATUS_INVALID_PARAMETER,
                                          "load_with_kernel");
    return driver_runtime_finish_load(Runtime,
        driver_runtime_load_internal(Runtime, DriverPath, Kernel),
        "load_with_kernel");
}

NTSTATUS driver_runtime_device_io_control(
    DRIVER_RUNTIME* Runtime,
    ULONG IoControlCode,
    void* InputBuffer,
    ULONG InputBufferLength,
    void* OutputBuffer,
    ULONG OutputBufferLength,
    ULONG* BytesReturned
) {
    if (!Runtime || !Runtime->Loaded || !Runtime->DeviceObject) {
        return STATUS_INVALID_PARAMETER;
    }

    KPROCESSOR_MODE previous_mode = runtime_get_previous_mode();
    runtime_set_previous_mode(UserMode);

    LOG_INFO("IOCTL 0x%08X (method=%s, input=%lu, output=%lu)",
             IoControlCode,
             ioctl_method_to_string(IOCTL_METHOD(IoControlCode)),
             (unsigned long)InputBufferLength,
             (unsigned long)OutputBufferLength);

    PDRIVER_OBJECT driver_host = Runtime->DriverObjectHost
        ? Runtime->DriverObjectHost : &Runtime->DriverObject;
    PDRIVER_DISPATCH handler = dispatch_lookup(driver_host, IRP_MJ_DEVICE_CONTROL);
    PDEVICE_OBJECT dispatch_device = Runtime->DeviceObjectGuest
        ? (PDEVICE_OBJECT)(uintptr_t)Runtime->DeviceObjectGuest
        : Runtime->DeviceObject;
    int use_guest_irp = Runtime->DeviceObjectGuest && handler &&
        dispatch_handler_is_guest(handler) &&
        IOCTL_METHOD(IoControlCode) == METHOD_BUFFERED;
    PIRP irp = use_guest_irp
        ? irp_create_guest_device_control(
              IoControlCode, InputBuffer, InputBufferLength,
              OutputBuffer, OutputBufferLength)
        : irp_create_device_control(
              IoControlCode, InputBuffer, InputBufferLength,
              OutputBuffer, OutputBufferLength);

    if (!irp) {
        LOG_ERROR("irp_create_device_control failed");
        runtime_set_previous_mode(previous_mode);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    uint64_t request_id = irp_get_request_id(irp);
    NTSTATUS dispatch_status = dispatch_irp(
        driver_host,
        dispatch_device,
        IRP_MJ_DEVICE_CONTROL,
        irp
    );
    Runtime->Stages.DispatchStatus = dispatch_status;
    Runtime->Stages.DispatchStatusValid = 1;

    if (!irp_is_completed(irp)) {
        if (dispatch_status == STATUS_PENDING ||
            irp->IoStatus.Status == STATUS_PENDING) {
            /* Do not infer completion or destroy a pending IRP. The v1
             * synchronous runtime cannot drain it; the request remains
             * owned by the IRP state until an async lifecycle handles it. */
            LOG_WARN("IRP request %llu is pending (dispatch=0x%08X); not finalizing or freeing",
                     (unsigned long long)request_id, (unsigned)dispatch_status);
            runtime_set_previous_mode(previous_mode);
            return STATUS_PENDING;
        }

        LOG_ERROR("IRP request %llu dispatch 0x%08X returned without explicit completion",
                  (unsigned long long)request_id, (unsigned)dispatch_status);
        (void)irp_free_request(irp, request_id);
        runtime_set_previous_mode(previous_mode);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    NTSTATUS finalize_status = irp_finalize(irp);
    NTSTATUS io_status = irp_get_completion_status(irp);
    uint64_t info64 = irp_get_completion_information(irp);
    Runtime->Stages.CompletionStatus = io_status;
    Runtime->Stages.CompletionStatusValid = 1;

    ULONG information = 0;
    if (info64 > (uint64_t)UINT32_MAX || finalize_status != STATUS_SUCCESS ||
        irp_has_completion_violation(irp)) {
        information = 0;
        if (finalize_status != STATUS_SUCCESS)
            io_status = finalize_status;
    } else {
        information = (ULONG)info64;
    }

    if (BytesReturned) {
        *BytesReturned = information;
    }

    LOG_INFO("  dispatch: 0x%08X, io: 0x%08X, bytes: %lu (req=%llu finalized=%d)",
             dispatch_status, io_status, (unsigned long)information,
             (unsigned long long)request_id, irp_is_finalized(irp));

    (void)irp_free_request(irp, request_id);
    runtime_set_previous_mode(previous_mode);

    return io_status;
}

static NTSTATUS driver_runtime_dispatch_to_device(DRIVER_RUNTIME* Runtime,
                                                  PDRIVER_OBJECT driver_host,
                                                  PDEVICE_OBJECT device_host,
                                                  uint64_t device_guest,
                                                  int MajorFunction) {
    PDRIVER_DISPATCH handler = dispatch_lookup(driver_host, MajorFunction);
    int use_guest_irp = device_guest && handler &&
        dispatch_handler_is_guest(handler);
    PDEVICE_OBJECT dispatch_device = use_guest_irp
        ? (PDEVICE_OBJECT)(uintptr_t)device_guest : device_host;

    KPROCESSOR_MODE previous_mode = runtime_get_previous_mode();
    runtime_set_previous_mode(UserMode);
    PIRP irp = use_guest_irp ? irp_create_guest() : irp_create();
    if (!irp) {
        runtime_set_previous_mode(previous_mode);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    uint64_t request_id = irp_get_request_id(irp);
    NTSTATUS dispatch_status = dispatch_irp(driver_host, dispatch_device,
                                            MajorFunction, irp);
    if (MajorFunction == IRP_MJ_CREATE) {
        Runtime->Stages.OpenStatus = dispatch_status;
        Runtime->Stages.OpenStatusValid = 1;
    }
    if (!irp_is_completed(irp)) {
        if (dispatch_status == STATUS_PENDING ||
            irp->IoStatus.Status == STATUS_PENDING) {
            LOG_WARN("simple IRP %llu major=0x%02X pending; not finalizing",
                     (unsigned long long)request_id, MajorFunction);
            runtime_set_previous_mode(previous_mode);
            return STATUS_PENDING;
        }
        LOG_ERROR("simple IRP %llu major=0x%02X returned without completion",
                  (unsigned long long)request_id, MajorFunction);
        (void)irp_free_request(irp, request_id);
        runtime_set_previous_mode(previous_mode);
        if (MajorFunction == IRP_MJ_CREATE) {
            Runtime->Stages.OpenStatus = STATUS_INVALID_DEVICE_REQUEST;
            Runtime->Stages.OpenStatusValid = 1;
        }
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    NTSTATUS finalize_status = irp_finalize(irp);
    NTSTATUS io_status = irp_get_completion_status(irp);
    if (finalize_status != STATUS_SUCCESS || irp_has_completion_violation(irp))
        io_status = finalize_status != STATUS_SUCCESS
            ? finalize_status : STATUS_BUFFER_TOO_SMALL;
    (void)irp_free_request(irp, request_id);
    runtime_set_previous_mode(previous_mode);
    if (MajorFunction == IRP_MJ_CREATE) {
        Runtime->Stages.OpenStatus = io_status;
        Runtime->Stages.OpenStatusValid = 1;
    }
    return io_status;
}

static NTSTATUS driver_runtime_dispatch_simple_irp(DRIVER_RUNTIME* Runtime,
                                                   int MajorFunction,
                                                   const char* DevicePath) {
    if (!Runtime || !Runtime->Loaded)
        return STATUS_INVALID_PARAMETER;

    PDRIVER_OBJECT driver_host = Runtime->DriverObjectHost
        ? Runtime->DriverObjectHost : &Runtime->DriverObject;
    PDEVICE_OBJECT device_host = Runtime->DeviceObject;
    uint64_t device_guest = Runtime->DeviceObjectGuest;
    if (DevicePath && *DevicePath) {
        char resolved[256];
        device_host = device_resolve_name(DevicePath, resolved, sizeof(resolved));
        if (!device_host) return STATUS_OBJECT_NAME_NOT_FOUND;
        device_guest = device_get_guest_address(device_host);
    }
    if (!device_host) return STATUS_OBJECT_NAME_NOT_FOUND;
    return driver_runtime_dispatch_to_device(Runtime, driver_host, device_host,
                                              device_guest, MajorFunction);
}

NTSTATUS driver_runtime_shutdown(DRIVER_RUNTIME* Runtime) {
    if (!Runtime || !Runtime->Loaded)
        return STATUS_INVALID_PARAMETER;
    PDRIVER_OBJECT driver_host = Runtime->DriverObjectHost
        ? Runtime->DriverObjectHost : &Runtime->DriverObject;
    NTSTATUS overall = STATUS_SUCCESS;
    size_t count = device_shutdown_notification_count();
    if (count == 0) {
        PDEVICE_OBJECT fallback = Runtime->DeviceObject;
        if (fallback && (fallback->Flags & 0x00000800u)) {
            NTSTATUS st = driver_runtime_dispatch_to_device(
                Runtime, driver_host, fallback, Runtime->DeviceObjectGuest,
                IRP_MJ_SHUTDOWN);
            if (!NT_SUCCESS(st)) overall = st;
        }
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t guest = 0;
        PDEVICE_OBJECT host = NULL;
        if (device_shutdown_notification_at(i, &guest, &host) != 0) continue;
        PDEVICE_OBJECT dispatch_host = host ? host : Runtime->DeviceObject;
        NTSTATUS st = driver_runtime_dispatch_to_device(
            Runtime, driver_host, dispatch_host, guest, IRP_MJ_SHUTDOWN);
        LOG_INFO("[SHUTDOWN_IRP] device=0x%016" PRIX64
                 " host=%p major=0x10 status=0x%08X\n",
                 guest, (void*)dispatch_host, (unsigned)st);
        if (!NT_SUCCESS(st)) overall = st;
    }
    Runtime->Stages.ShutdownStatus = overall;
    Runtime->Stages.ShutdownStatusValid = 1;
    return overall;
}

NTSTATUS driver_runtime_device_open(DRIVER_RUNTIME* Runtime,
                                    const char* DevicePath) {
    return driver_runtime_dispatch_simple_irp(Runtime, IRP_MJ_CREATE,
                                              DevicePath);
}

NTSTATUS driver_runtime_device_close(DRIVER_RUNTIME* Runtime,
                                     const char* DevicePath) {
    return driver_runtime_dispatch_simple_irp(Runtime, IRP_MJ_CLOSE,
                                              DevicePath);
}

void driver_runtime_unload(DRIVER_RUNTIME* Runtime) {
    if (!Runtime || !Runtime->Loaded) {
        return;
    }

    LOG_INFO("Unloading driver %p", Runtime->Image.base_address);

    PDRIVER_OBJECT driver_host = Runtime->DriverObjectHost
        ? Runtime->DriverObjectHost : &Runtime->DriverObject;
    if (driver_host->DriverUnload) {
        uint64_t unload = (uint64_t)(uintptr_t)driver_host->DriverUnload;
        uint64_t driver_guest = Runtime->DriverObjectGuest
            ? Runtime->DriverObjectGuest
            : (uint64_t)(uintptr_t)driver_host;
        PDRIVER_DISPATCH dispatch_handler = NULL;
        memcpy(&dispatch_handler, &driver_host->DriverUnload,
               sizeof(dispatch_handler));
        if (dispatch_handler_is_guest(dispatch_handler)) {
            LWK_GUEST_STACK stack;
            memset(&stack, 0, sizeof(stack));
            LWK_GUEST_CALL call;
            memset(&call, 0, sizeof(call));
            call.entry = unload;
            call.rcx = driver_guest;
            if (lwk_guest_stack_create_owned(&stack, UINT64_C(0x554E4C44),
                                             0, 0x100000) == 0) {
                call.rsp = (stack.guest_base + stack.size - 0x200) &
                           ~UINT64_C(0xF);
                int rc = lwk_guest_call_msabi(&call);
                LOG_INFO("[DRIVER_UNLOAD] guest=0x%016" PRIX64
                         " driver=0x%016" PRIX64 " rc=%d\n",
                         unload, driver_guest, rc);
                lwk_guest_stack_destroy(&stack);
            } else {
                LOG_ERROR("[DRIVER_UNLOAD] guest stack allocation failed");
            }
        } else {
            driver_host->DriverUnload((PDRIVER_OBJECT)(uintptr_t)driver_guest);
            LOG_INFO("[DRIVER_UNLOAD] host=0x%016" PRIX64
                     " driver=0x%016" PRIX64 "\n", unload, driver_guest);
        }
    }

    device_shutdown_notification_reset();
    Runtime->Loaded = 0;
    Runtime->DeviceObject = NULL;
    Runtime->Stages.ShutdownStatus = STATUS_SUCCESS;
    Runtime->Stages.ShutdownStatusValid = 1;
    lwk_driver_entry_free_guest_objects(&Runtime->DriverEntryObjects);
    driver_runtime_log_stages(Runtime, "shutdown");
}

void driver_runtime_print_info(DRIVER_RUNTIME* Runtime) {
    if (!Runtime) {
        LOG_INFO("DRIVER_RUNTIME: NULL");
        return;
    }

    LOG_INFO("=== DRIVER_RUNTIME ===");
    LOG_INFO("  Loaded: %d", Runtime->Loaded);
    LOG_INFO("  Image base: %p", Runtime->Image.base_address);
    LOG_INFO("  Image size: %zu", Runtime->Image.image_size);
    LOG_INFO("  Entry point: %p", Runtime->Image.entry_point);
    LOG_INFO("  DeviceObject: %p", Runtime->DeviceObject);
    LOG_INFO("  Stages: entry=%s", Runtime->Stages.EntryStatusValid ? "present" : "ABSENT");
    if (Runtime->Stages.EntryStatusValid)
        LOG_INFO("    entry_status=0x%08X", (unsigned)Runtime->Stages.EntryStatus);
    LOG_INFO("    load_status=%s", Runtime->Stages.LoadStatusValid ? "present" : "ABSENT");
    if (Runtime->Stages.LoadStatusValid)
        LOG_INFO("    load_status_value=0x%08X", (unsigned)Runtime->Stages.LoadStatus);
    LOG_INFO("    published_devices=%s%u",
             Runtime->Stages.PublishedDevicesValid ? "" : "ABSENT:",
             Runtime->Stages.PublishedDevicesValid ? Runtime->Stages.PublishedDevices : 0u);
    LOG_INFO("    device_io_available=%d", Runtime->Stages.DeviceIoAvailable);
    LOG_INFO("    open_status=%s", Runtime->Stages.OpenStatusValid ? "present" : "ABSENT");
    LOG_INFO("    dispatch_status=%s", Runtime->Stages.DispatchStatusValid ? "present" : "ABSENT");
    LOG_INFO("    completion_status=%s", Runtime->Stages.CompletionStatusValid ? "present" : "ABSENT");
    LOG_INFO("    shutdown_status=%s", Runtime->Stages.ShutdownStatusValid ? "present" : "ABSENT");

    if (Runtime->Loaded) {
        dispatch_print_table(Runtime->DriverObjectHost
                             ? Runtime->DriverObjectHost : &Runtime->DriverObject);
        device_print_all();
    }
}

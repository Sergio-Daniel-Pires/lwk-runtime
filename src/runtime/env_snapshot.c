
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
#include "nt/backends/unicorn_backend.h"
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


#include "runtime/env_snapshot.h"

/* LWK_ENV_SNAPSHOT: diagnostic JSON of the object graph handed to DriverEntry.
 * It is written before the first driver instruction and never mutates guest
 * state.  The auditor (lwk-tools/env_contract_audit.py) consumes this file. */
static int env_bytes_zeroed(const void* p, size_t n) {
    if (!p) return 1;
    const uint8_t* b = (const uint8_t*)p;
    for (size_t i = 0; i < n; ++i) if (b[i]) return 0;
    return 1;
}

static void env_json_wtext(FILE* f, const WCHAR* s, size_t chars) {
    fputc('"', f);
    for (size_t i = 0; i < chars && s; ++i) {
        uint32_t c = s[i];
        if (c == '\\' || c == '"') { fputc('\\', f); fputc((int)c, f); }
        else if (c >= 0x20 && c < 0x7F) fputc((int)c, f);
        else fprintf(f, "\\u%04x", c);
    }
    fputc('"', f);
}

static void env_json_text_from_guest(FILE* f, const UNICODE_STRING* us) {
    if (!us || !us->Buffer || !us->Length) { fputs("\"\"", f); return; }
    const WCHAR* host = (const WCHAR*)lwk_address_space_translate_read(
        (uint64_t)(uintptr_t)us->Buffer, us->Length);
    env_json_wtext(f, host, us->Length / sizeof(WCHAR));
}

/* The GS/KPCR alias is published through the guest_ptr registry (legacy
 * GUEST_REGION_MEMREGION), while most objects live in the address space.
 * runtime_guest_to_host is the common lookup. */
static uint64_t env_guest_u64(uint64_t guest, uint64_t fallback) {
    guest_ptr_result_t r = runtime_guest_to_host(guest, sizeof(uint64_t),
                                                 GUEST_ACCESS_READ);
    return r.host_ptr ? *(const uint64_t*)r.host_ptr : fallback;
}

static uint32_t env_guest_u32(uint64_t guest, uint32_t fallback) {
    guest_ptr_result_t r = runtime_guest_to_host(guest, sizeof(uint32_t),
                                                 GUEST_ACCESS_READ);
    return r.host_ptr ? *(const uint32_t*)r.host_ptr : fallback;
}

static uint16_t env_guest_u16(uint64_t guest, uint16_t fallback) {
    guest_ptr_result_t r = runtime_guest_to_host(guest, sizeof(uint16_t),
                                                 GUEST_ACCESS_READ);
    return r.host_ptr ? *(const uint16_t*)r.host_ptr : fallback;
}

static void env_json_guest_ustring(FILE* f, uint64_t descriptor) {
    const uint8_t* host =
        (const uint8_t*)lwk_address_space_translate_read(descriptor, 16);
    if (!host) { fputc('"', f); fputc('"', f); return; }
    uint16_t length = *(const uint16_t*)host;
    uint64_t buffer = *(const uint64_t*)(host + 8);
    if (!buffer || !length) { fputs("\"\"", f); return; }
    const WCHAR* text =
        (const WCHAR*)lwk_address_space_translate_read(buffer, length);
    env_json_wtext(f, text, length / sizeof(WCHAR));
}

void env_snapshot_write(const char* path, const DRIVER_OBJECT* d,
                               const LWK_DRIVER_ENTRY_OBJECTS* o,
                               const LWK_LOADED_MODULE_LIST* modules,
                               const LWK_KERNEL_EXECUTION_CONTEXT* context,
                               uint64_t driver_guest, uint64_t image_base,
                               uint64_t image_size) {
    FILE* f = fopen(path, "w");
    if (!f) { fprintf(stderr, "warning: LWK_ENV_SNAPSHOT open failed\n"); return; }
    const uint8_t* kldr = (const uint8_t*)o->driver_section.host_ptr;
    const uint8_t* ext = (const uint8_t*)o->driver_extension.host_ptr;
    uint64_t section_guest = o->driver_section.guest_va;
    uint64_t extension_guest = o->driver_extension.guest_va;
    fprintf(f, "{\n\"side\":\"lwk\",\n");
    fprintf(f, "\"image\":{\"base\":\"0x%016" PRIX64 "\",\"size\":\"0x%016" PRIX64 "\"},\n",
            image_base, image_size);
    fprintf(f, "\"regions\":[\n");
    fprintf(f, " {\"name\":\"DRIVER_OBJECT\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":336,\"zeroed\":false},\n", driver_guest);
    fprintf(f, " {\"name\":\"DriverSection\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":256,\"zeroed\":%s},\n",
            section_guest, env_bytes_zeroed(kldr, 0x100) ? "true" : "false");
    fprintf(f, " {\"name\":\"DRIVER_EXTENSION\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":40,\"zeroed\":%s},\n",
            extension_guest, env_bytes_zeroed(ext, 0x28) ? "true" : "false");
    fprintf(f, " {\"name\":\"IMAGE\",\"kind\":\"image\",\"base\":\"0x%016" PRIX64 "\",\"size\":\"0x%016" PRIX64 "\"}", image_base, image_size);
    if (modules && modules->head.guest_va)
        fprintf(f, ",\n {\"name\":\"PS_LOADED_MODULE_LIST\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":16,\"zeroed\":false}", modules->head.guest_va);
    if (context && context->materialized) {
        fprintf(f, ",\n {\"name\":\"KPCR\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":4096,\"zeroed\":false}", context->kpcr_guest_va);
        fprintf(f, ",\n {\"name\":\"KPRCB\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":1792,\"zeroed\":false}", context->kprcb_guest_va);
        fprintf(f, ",\n {\"name\":\"KTHREAD\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":1072,\"zeroed\":false}", context->kthread_guest_va);
        fprintf(f, ",\n {\"name\":\"ETHREAD\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":2200,\"zeroed\":false}", context->ethread_guest_va);
        fprintf(f, ",\n {\"name\":\"EPROCESS\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":2048,\"zeroed\":false}", context->eprocess_guest_va);
    }
    fprintf(f, "\n],\n\"objects\":{\n");
    fprintf(f, " \"DRIVER_OBJECT\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", driver_guest);
    fprintf(f, "  \"Type\":%d,\"Size\":%u,\"Flags\":%u,\n", d->Type, d->Size, d->Flags);
    fprintf(f, "  \"DeviceObject\":\"0x%016" PRIXPTR "\",\"DriverStart\":\"0x%016" PRIXPTR "\",\"DriverSize\":%u,\n",
            (uintptr_t)d->DeviceObject, (uintptr_t)d->DriverStart, d->DriverSize);
    fprintf(f, "  \"DriverSection\":\"0x%016" PRIXPTR "\",\"DriverExtension\":\"0x%016" PRIXPTR "\",\n",
            (uintptr_t)d->DriverSection, (uintptr_t)d->DriverExtension);
    fprintf(f, "  \"DriverName\":"); env_json_text_from_guest(f, &d->DriverName); fputs(",\n", f);
    fprintf(f, "  \"HardwareDatabase\":\"0x%016" PRIXPTR "\",\"DriverInit\":\"0x%016" PRIXPTR "\",\n",
            (uintptr_t)d->HardwareDatabase, (uintptr_t)d->DriverInit);
    fprintf(f, "  \"DriverStartIo\":\"0x%016" PRIXPTR "\",\"DriverUnload\":\"0x%016" PRIXPTR "\",\n",
            (uintptr_t)d->DriverStartIo, (uintptr_t)d->DriverUnload);
    fprintf(f, "  \"MajorFunction\":[");
    for (int i = 0; i < IRP_MJ_FUNCTION_COUNT; ++i)
        fprintf(f, "%s\"0x%016" PRIXPTR "\"", i ? "," : "", (uintptr_t)d->MajorFunction[i]);
    fprintf(f, "]\n }},\n");
    fprintf(f, " \"DRIVER_EXTENSION\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", extension_guest);
    fprintf(f, "  \"DriverObject\":\"0x%016" PRIX64 "\",\"AddDevice\":\"0x%016" PRIX64 "\",\"Count\":%u,\n",
            ext ? *(const uint64_t*)(ext + 0x00) : 0,
            ext ? *(const uint64_t*)(ext + 0x08) : 0,
            ext ? *(const uint32_t*)(ext + 0x10) : 0);
    fprintf(f, "  \"ServiceKeyName\":\"\"\n }},\n");
    fprintf(f, " \"KLDR_DATA_TABLE_ENTRY\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", section_guest);
    fprintf(f, "  \"ExceptionTable\":\"0x%016" PRIX64 "\",\"ExceptionTableSize\":%u,\"GpValue\":\"0x%016" PRIX64 "\",\"NonPagedDebugInfo\":\"0x%016" PRIX64 "\",\n",
            kldr ? *(const uint64_t*)(kldr + 0x10) : 0,
            kldr ? *(const uint32_t*)(kldr + 0x18) : 0,
            kldr ? *(const uint64_t*)(kldr + 0x20) : 0,
            kldr ? *(const uint64_t*)(kldr + 0x28) : 0);
    fprintf(f, "  \"DllBase\":\"0x%016" PRIX64 "\",\"EntryPoint\":\"0x%016" PRIX64 "\",\"SizeOfImage\":%u,\n",
            kldr ? *(const uint64_t*)(kldr + 0x30) : 0,
            kldr ? *(const uint64_t*)(kldr + 0x38) : 0,
            kldr ? *(const uint32_t*)(kldr + 0x40) : 0);
    fprintf(f, "  \"FullDllName\":{\"Length\":%u,\"MaximumLength\":%u,\"text\":",
            kldr ? *(const uint16_t*)(kldr + 0x48) : 0,
            kldr ? *(const uint16_t*)(kldr + 0x4A) : 0);
    env_json_wtext(f, o->section_full_name.host_ptr,
                   kldr ? (*(const uint16_t*)(kldr + 0x48) / sizeof(WCHAR)) : 0);
    fprintf(f, "},\n  \"BaseDllName\":{\"Length\":%u,\"MaximumLength\":%u,\"text\":",
            kldr ? *(const uint16_t*)(kldr + 0x58) : 0,
            kldr ? *(const uint16_t*)(kldr + 0x5A) : 0);
    env_json_wtext(f, o->section_base_name.host_ptr,
                   kldr ? (*(const uint16_t*)(kldr + 0x58) / sizeof(WCHAR)) : 0);
    fprintf(f, "},\n  \"Flags\":%u,\"LoadCount\":%u\n }}", 
            kldr ? *(const uint32_t*)(kldr + 0x68) : 0,
            kldr ? *(const uint16_t*)(kldr + 0x6C) : 0);

    /* KUSER_SHARED_DATA: the harness shadow at the canonical address. */
    {
        uint64_t base = KUSER_SHARED_DATA_ADDRESS;
        fprintf(f, ",\n \"KUSER_SHARED_DATA\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", base);
        fprintf(f, "  \"NtSystemRoot\":");
        {
            const WCHAR* root = (const WCHAR*)lwk_address_space_translate_read(
                base + 0x30, 520);
            size_t root_chars = 0;
            while (root && root_chars < 260 && root[root_chars])
                ++root_chars;
            env_json_wtext(f, root, root_chars);
        }
        fprintf(f, ",\n  \"NtBuildNumber\":%u,\"NtMajorVersion\":%u,\"NtMinorVersion\":%u,\n",
                env_guest_u32(base + 0x260, 0), env_guest_u32(base + 0x26C, 0),
                env_guest_u32(base + 0x270, 0));
        fprintf(f, "  \"KdDebuggerEnabled\":%u,\"ActiveProcessorCount\":%u,\"ActiveGroupCount\":%u,\n",
                env_guest_u16(base + 0x2D4, 0) & 0xFF,
                env_guest_u32(base + 0x3C0, 0), env_guest_u16(base + 0x3C4, 0) & 0xFF);
        fprintf(f, "  \"Cookie\":%u,\"QpcFrequency\":%lld,\n",
                env_guest_u32(base + 0x330, 0),
                (long long)env_guest_u64(base + 0x300, 0));
        fprintf(f, "  \"ProcessorFeatures\":\"");
        {
            const uint8_t* pf = (const uint8_t*)lwk_address_space_translate_read(
                base + 0x274, 64);
            for (unsigned i = 0; pf && i < 64; ++i) fprintf(f, "%02x", pf[i]);
        }
        fprintf(f, "\",\n  \"TickCount\":{\"LowPart\":%u,\"High1Time\":%d,\"High2Time\":%d}\n }}",
                env_guest_u32(base + 0x320, 0),
                (int32_t)env_guest_u32(base + 0x324, 0),
                (int32_t)env_guest_u32(base + 0x328, 0));
    }

    if (context && context->materialized) {
        uint64_t kpcr = context->kpcr_guest_va;
        uint64_t kprcb = context->kprcb_guest_va;
        fprintf(f, ",\n \"KPCR\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", kpcr);
        fprintf(f, "  \"Self\":\"0x%016" PRIX64 "\",\"CurrentPrcb\":\"0x%016" PRIX64 "\",\"Used_Self\":\"0x%016" PRIX64 "\",\n",
                env_guest_u64(kpcr + 0x18, 0), env_guest_u64(kpcr + 0x20, 0),
                env_guest_u64(kpcr + 0x30, 0));
        fprintf(f, "  \"Irql\":%u,\"MajorVersion\":%u,\"MinorVersion\":%u\n }}",
                env_guest_u16(kpcr + 0x50, 0) & 0xFF,
                env_guest_u16(kpcr + 0x60, 0), env_guest_u16(kpcr + 0x62, 0));
        fprintf(f, ",\n \"KPRCB\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", kprcb);
        fprintf(f, "  \"CurrentThread\":\"0x%016" PRIX64 "\",\"Number\":%u\n }}",
                env_guest_u64(kprcb + 0x08, 0), env_guest_u32(kprcb + 0x24, 0));
        uint64_t kthread = context->kthread_guest_va;
        fprintf(f, ",\n \"KTHREAD\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", kthread);
        fprintf(f, "  \"InitialStack\":\"0x%016" PRIX64 "\",\"StackLimit\":\"0x%016" PRIX64 "\","
                   "\"StackBase\":\"0x%016" PRIX64 "\",\"KernelStack\":\"0x%016" PRIX64 "\"\n }}",
                env_guest_u64(kthread + 0x28, 0), env_guest_u64(kthread + 0x30, 0),
                env_guest_u64(kthread + 0x38, 0), env_guest_u64(kthread + 0x58, 0));
        uint64_t ethread = context->ethread_guest_va;
        fprintf(f, ",\n \"ETHREAD\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", ethread);
        fprintf(f, "  \"Cid\":{\"UniqueProcess\":\"0x%016" PRIX64 "\",\"UniqueThread\":\"0x%016" PRIX64 "\"},\n",
                env_guest_u64(ethread + 0x478, 0), env_guest_u64(ethread + 0x480, 0));
        fprintf(f, "  \"ThreadListEntry\":{\"Flink\":\"0x%016" PRIX64 "\",\"Blink\":\"0x%016" PRIX64 "\"}\n }}",
                env_guest_u64(ethread + 0x4E8, 0), env_guest_u64(ethread + 0x4F0, 0));
        uint64_t eprocess = context->eprocess_guest_va;
        fprintf(f, ",\n \"EPROCESS\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", eprocess);
        fprintf(f, "  \"DirectoryTableBase\":\"0x%016" PRIX64 "\"\n }}",
                env_guest_u64(eprocess + 0x28, 0));
    }

    if (modules && modules->head.guest_va) {
        uint64_t head = modules->head.guest_va;
        size_t count = 0;
        lwk_driver_entry_validate_module_list(modules, &count);
        fprintf(f, ",\n \"PS_LOADED_MODULE_LIST\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", head);
        fprintf(f, "  \"Flink\":\"0x%016" PRIX64 "\",\"Blink\":\"0x%016" PRIX64 "\",\"Count\":%zu,\n",
                env_guest_u64(head + 0x00, 0), env_guest_u64(head + 0x08, 0), count);
        fprintf(f, "  \"Modules\":[");
        uint64_t current = env_guest_u64(head + 0x00, 0);
        for (size_t i = 0; i < count && current && current != head; ++i) {
            fprintf(f, "%s{\"DllBase\":\"0x%016" PRIX64 "\",\"BaseDllName\":",
                    i ? "," : "", env_guest_u64(current + 0x30, 0));
            env_json_guest_ustring(f, current + 0x58);
            fprintf(f, ",\"FullDllName\":");
            env_json_guest_ustring(f, current + 0x48);
            fprintf(f, "}");
            current = env_guest_u64(current + 0x00, 0);
        }
        fprintf(f, "]\n }}");
    }
    fprintf(f, "\n}}\n");
    fclose(f);
    fprintf(stderr, "[ENV_SNAPSHOT] wrote %s\n", path);
}


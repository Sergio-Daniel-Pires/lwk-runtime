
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
#include "runtime/ipc_server.h"
#include "runtime/engine_files.h"
#include "runtime/target_profile.h"
#include "nt/backends/unicorn_backend.h"
#include "nt/platform/platform.h"
#include "runtime/lwk_runtime_internal.h"
#include "nt/cpuid_emulation.h"
#include "runtime/breakpoints.h"
#include "runtime/post_driver.h"
#include "runtime/runtime_state.h"
#include "runtime/trace_state.h"
#include "runtime/watchpoints.h"
#include "trace/rktrace.h"

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

static void lwk_runtime_post_driver_defer_start_bp(void);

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

static uint64_t g_post_driver_vgc_process = 0;

static uint64_t post_driver_read_u64(uint64_t guest_va) {
    const void* host = lwk_address_space_translate_read(guest_va, 8);
    if (!host) return UINT64_MAX;
    uint64_t value = 0;
    memcpy(&value, host, sizeof(value));
    return value;
}

static uint32_t post_driver_read_u32(uint64_t guest_va) {
    const void* host = lwk_address_space_translate_read(guest_va, 4);
    if (!host) return UINT32_MAX;
    uint32_t value = 0;
    memcpy(&value, host, sizeof(value));
    return value;
}

static int post_driver_write_guest(uint64_t guest_va, const void* data,
                                   size_t length) {
    if (!guest_va || !data) return 0;
    const uint8_t* src = (const uint8_t*)data;
    while (length) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            guest_va, length, GUEST_ACCESS_WRITE);
        if (!tr.host_ptr) return 0;
        size_t chunk = tr.available_bytes ? tr.available_bytes : length;
        if (chunk > length) chunk = length;
        memcpy(tr.host_ptr, src, chunk);
        guest_va += chunk;
        src += chunk;
        length -= chunk;
    }
    return 1;
}

static int post_driver_zero_guest(uint64_t guest_va, size_t length) {
    if (!guest_va) return 0;
    while (length) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            guest_va, length, GUEST_ACCESS_WRITE);
        if (!tr.host_ptr) return 0;
        size_t chunk = tr.available_bytes ? tr.available_bytes : length;
        if (chunk > length) chunk = length;
        memset(tr.host_ptr, 0, chunk);
        guest_va += chunk;
        length -= chunk;
    }
    return 1;
}

static const uint64_t g_post_monitor_events[6] = {
    UINT64_C(0x1400B4058), UINT64_C(0x1400B4080),
    UINT64_C(0x1400B40A8), UINT64_C(0x1400B40D0),
    UINT64_C(0x1400B40F8), UINT64_C(0x1400B4120),
};

static void post_driver_log_monitor_event(const char* phase, int index) {
    if (index < 0 || index >= 6) return;
    uint64_t event = g_post_monitor_events[index];
    uint32_t signal = post_driver_read_u32(event + 4);
    uint32_t status = post_driver_read_u32(event + 0x1c);
    uint64_t context = post_driver_read_u64(event + 0x20);
    fprintf(stderr,
            "[POST_DRIVER_MONITOR_EVENT] phase=%s index=%d event=0x%016" PRIX64
            " signal=%u status=0x%08X context=0x%016" PRIX64 "\n",
            phase, index, event, signal, status, context);
}

static void post_driver_log_scan_ring_at(const char* phase, const char* label,
                                         uint64_t base) {
    unsigned used = 0;
    for (unsigned i = 0; i < 32; ++i) {
        uint64_t slot = base + (uint64_t)i * 0x20u;
        uint64_t q0 = post_driver_read_u64(slot);
        uint64_t q1 = post_driver_read_u64(slot + 8);
        uint64_t q2 = post_driver_read_u64(slot + 0x10);
        uint64_t q3 = post_driver_read_u64(slot + 0x18);
        if (!q0 && !q1 && !q2 && !q3) continue;
        ++used;
        if (used <= 8) {
            fprintf(stderr,
                    "[POST_DRIVER_%s_SCAN_SLOT] phase=%s index=%u"
                    " q0=0x%016" PRIX64 " q1=0x%016" PRIX64
                    " q2=0x%016" PRIX64 " q3=0x%016" PRIX64 "\n",
                    label, phase, i, q0, q1, q2, q3);
        }
    }
    fprintf(stderr, "[POST_DRIVER_%s_SCAN_RING] phase=%s used=%u\n", label,
            phase, used);
}

static void post_driver_log_scan_ring(const char* phase) {
    post_driver_log_scan_ring_at(phase, "", UINT64_C(0x1400B36E8));
    post_driver_log_scan_ring_at(phase, "THREAD", UINT64_C(0x1400B3AF0));
}

static void post_driver_write_utf16(uint64_t guest_va, size_t capacity_chars,
                                    const char* text) {
    if (!guest_va || !text) return;
    size_t len = strlen(text);
    if (len + 1 > capacity_chars) len = capacity_chars - 1;
    for (size_t i = 0; i <= len; ++i) {
        uint16_t ch = i < len ? (uint16_t)(uint8_t)text[i] : 0;
        (void)post_driver_write_guest(guest_va + i * 2, &ch, sizeof(ch));
    }
}

static void post_driver_register_synthetic_vgc_image(void);

static int synth_riot_header_enabled(void) {
    const char* v = getenv("LWK_SYNTH_PROCESS_RIOT_HEADER");
    return !v || !*v || strcmp(v, "0") != 0;
}

static uint64_t post_driver_alloc_synthetic_process(const char* image_name,
                                                    uint64_t pid) {
    uint64_t process = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 0x1000, 0x43524F50u);
    if (!process) return 0;
    (void)post_driver_zero_guest(process, 0x1000);
    uint64_t section_base = UINT64_C(0x140000000);
    if (synth_riot_header_enabled()) {
        post_driver_register_synthetic_vgc_image();
        uint64_t image = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x1000, 0x474D4952u); /* 'RIMG' */
        if (image) {
            (void)post_driver_zero_guest(image, 0x1000);
            const uint8_t dos[0x20] = {
                'M','Z',0x90,0x00,0x03,0x00,0x00,0x00,
                0x04,0x00,0x00,0x00,0xff,0xff,'R','I',
                'O','T',0x00,0x00,0x07,0x14,0x03,0xba,
                0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00
            };
            (void)post_driver_write_guest(image, dos, sizeof(dos));
            uint32_t pe_off = 0x80;
            const uint8_t pe_sig[4] = { 'P', 'E', 0, 0 };
            (void)post_driver_write_guest(image + 0x3c, &pe_off, 4);
            (void)post_driver_write_guest(image + pe_off, pe_sig, 4);
            section_base = image;
        }
    }
    uint64_t unique_pid = pid;
    uint32_t active_threads = 1;
    uint64_t session = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 0x20, 0x53534553u);
    if (session) {
        (void)post_driver_zero_guest(session, 0x20);
        uint32_t session_id = 1;
        (void)post_driver_write_guest(session + 8, &session_id,
                                      sizeof(session_id));
        (void)post_driver_write_guest(process + 0x2e8, &session,
                                      sizeof(session));
    }
    (void)post_driver_write_guest(process + 0x1d0, &unique_pid, 8);
    (void)post_driver_write_guest(process + 0x2b0, &section_base, 8);
    (void)post_driver_write_guest(process + 0x380, &active_threads, 4);
    size_t name_len = strlen(image_name);
    if (name_len > 15) name_len = 15;
    (void)post_driver_write_guest(process + 0x338, image_name, name_len);
    lwk_model_register_process_image_path(process, image_name);
    fprintf(stderr,
            "[POST_DRIVER_SYNTH_PROCESS] guest=0x%016" PRIX64
            " pid=%" PRIu64 " name=%s read_pid=%" PRIu64
            " read_name=%s read_section=0x%016" PRIX64
            " read_session=0x%016" PRIX64 "\n",
            process, pid, image_name,
            post_driver_read_u64(process + 0x1d0),
            (const char*)(lwk_address_space_translate_read(process + 0x338, 1)
                              ? (const char*)lwk_address_space_translate_read(
                                    process + 0x338, 1)
                              : ""),
            post_driver_read_u64(process + 0x2b0),
            post_driver_read_u64(process + 0x2e8));
    return process;
}

static void post_driver_find_pointer(const char* phase, uint64_t value) {
    if (!value) return;
    unsigned hits = 0;
    for (uint64_t addr = UINT64_C(0x1400AF000);
         addr + 8 <= UINT64_C(0x1400C4000); addr += 8) {
        if (post_driver_read_u64(addr) == value) {
            ++hits;
            if (hits <= 8)
                fprintf(stderr,
                        "[POST_DRIVER_PTR_HIT] phase=%s value=0x%016" PRIX64
                        " addr=0x%016" PRIX64 "\n",
                        phase, value, addr);
        }
    }
    fprintf(stderr,
            "[POST_DRIVER_PTR_SCAN] phase=%s value=0x%016" PRIX64
            " hits=%u\n", phase, value, hits);
}

static const char* post_driver_host_process_image_name(void) {
    const char* env = getenv("LWK_HOST_PROCESS_IMAGE_NAME");
    if (env && *env) return env;
    return "VALORANT-Win64-Shipping.exe";
}

static void post_driver_register_synthetic_vgc_image(void) {
    static int registered = 0;
    if (registered) return;
    registered = 1;
    static uint8_t image[0x2000];
    memset(image, 0, sizeof(image));
    static const uint8_t dos[0x20] = {
        'M','Z',0x90,0x00,0x03,0x00,0x00,0x00,
        0x04,0x00,0x00,0x00,0xff,0xff,'R','I',
        'O','T',0x00,0x00,0x07,0x14,0x03,0xba,
        0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };
    memcpy(image, dos, sizeof(dos));
    uint32_t pe_off = 0x80;
    memcpy(image + 0x3c, &pe_off, sizeof(pe_off));
    static const uint8_t pe_sig[4] = { 'P','E',0,0 };
    memcpy(image + pe_off, pe_sig, sizeof(pe_sig));
    const char* basenames[3] = {
        "vgc.exe", post_driver_host_process_image_name(), "VALORANT-Win64-"
    };
    unsigned paths = 0;
    for (size_t bi = 0; bi < 3; ++bi) {
        const char* base = basenames[bi];
        if (!base || !*base) continue;
        char system_path[256];
        char device_path[256];
        snprintf(system_path, sizeof(system_path),
                 "\\SystemRoot\\System32\\%s", base);
        snprintf(device_path, sizeof(device_path),
                 "\\Device\\HarddiskVolume1\\Windows\\System32\\%s",
                 base);
        (void)lwk_file_stub_register_image(system_path, image, sizeof(image));
        (void)lwk_file_stub_register_image(device_path, image, sizeof(image));
        (void)lwk_fs_set_signature_valid_utf8(system_path, 1);
        (void)lwk_fs_set_signature_valid_utf8(device_path, 1);
        paths += 2;
    }
    fprintf(stderr,
            "[POST_DRIVER_CLASSIFY_IMAGE] paths=%u size=0x%zX marker=RIOT"
            " signature=valid\n",
            paths, sizeof(image));
}
static void post_driver_probe_classify(void) {
    LWK_GUEST_STACK probe_stack;
    memset(&probe_stack, 0, sizeof(probe_stack));
    if (synth_riot_header_enabled()) post_driver_register_synthetic_vgc_image();
    uint64_t probe_rsp = 0;
    if (lwk_guest_stack_create_owned(&probe_stack, UINT64_C(0x50524F42),
                                     0, 0x100000) == 0)
        probe_rsp = (probe_stack.guest_base + probe_stack.size - 0x200) &
                    ~UINT64_C(0xF);
    uint64_t vgc_process = post_driver_alloc_synthetic_process("vgc.exe", 12);
    uint64_t model_vgc = 0;
    {
        /* model process index 40 (pid 164) when LWK_MODEL_PROCESS_OVERRIDE is set */
        uint64_t pid = 164;
        void* out = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(pid, &out)))
            model_vgc = (uint64_t)(uintptr_t)out;
    }
    uint64_t candidates[3] = { vgc_process, model_vgc, UINT64_C(0) };
    const char* names[3] = { "synth_vgc", "model_pid164", "none" };
    for (int i = 0; i < 3; ++i) {
        if (!candidates[i]) continue;
        uint64_t out_buf = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x434C4153u);
        if (!out_buf) continue;
        (void)post_driver_zero_guest(out_buf, 0x100);
        LWK_GUEST_CALL call1;
        memset(&call1, 0, sizeof(call1));
        call1.entry = UINT64_C(0x140080028);
        call1.rcx = candidates[i];
        call1.rdx = out_buf;
        call1.rsp = probe_rsp;
        int rc1 = lwk_guest_call_msabi(&call1);
        fprintf(stderr,
                "[POST_DRIVER_CLASSIFY] name=%s fn=0x140080028 rc=%d"
                " rax=0x%016" PRIX64 " out0=0x%016" PRIX64
                " out8=0x%016" PRIX64 "\n",
                names[i], rc1, call1.result_rax,
                post_driver_read_u64(out_buf),
                post_driver_read_u64(out_buf + 8));

        (void)post_driver_zero_guest(out_buf, 0x100);
        LWK_GUEST_CALL call2;
        memset(&call2, 0, sizeof(call2));
        call2.entry = UINT64_C(0x14007fdc0);
        call2.rcx = candidates[i];
        call2.rdx = out_buf;
        call2.r8 = out_buf + 0x10;
        call2.rsp = probe_rsp;
        int rc2 = lwk_guest_call_msabi(&call2);
        fprintf(stderr,
                "[POST_DRIVER_CLASSIFY] name=%s fn=0x14007fdc0 rc=%d"
                " rax=0x%016" PRIX64 " out0=0x%016" PRIX64
                " out8=0x%016" PRIX64 " out10=0x%016" PRIX64 "\n",
                names[i], rc2, call2.result_rax,
                post_driver_read_u64(out_buf),
                post_driver_read_u64(out_buf + 8),
                post_driver_read_u64(out_buf + 0x10));
    }
    if (probe_stack.registered) lwk_guest_stack_destroy(&probe_stack);
}

static void post_driver_invoke_callbacks(void) {
    fprintf(stderr,
            "[POST_DRIVER_CALLBACKS] counts process_legacy=%zu process_ex=%zu"
            " thread=%zu image=%zu object=%zu registry=%zu\n",
            lwk_kernel_callbacks_count(6), lwk_kernel_callbacks_count(1),
            lwk_kernel_callbacks_count(2), lwk_kernel_callbacks_count(3),
            lwk_kernel_callbacks_count(4), lwk_kernel_callbacks_count(5));
    post_driver_log_scan_ring("before-callbacks");

    uint64_t vgc_process = post_driver_alloc_synthetic_process("vgc.exe", 12);
    g_post_driver_vgc_process = vgc_process;
    uint64_t val_process = post_driver_alloc_synthetic_process(
        "VALORANT-Win64-Shipping.exe", 16);
    const char* callback_pid_env = getenv("LWK_POST_DRIVER_CALLBACK_PID");
    uint64_t callback_pid = (callback_pid_env && *callback_pid_env)
        ? strtoull(callback_pid_env, NULL, 0) : 12;
    const char* callback_image_env = getenv("LWK_POST_DRIVER_CALLBACK_IMAGE");
    const char* load_image_name = (callback_image_env && *callback_image_env)
        ? callback_image_env : "\\SystemRoot\\System32\\loader.exe";
    uint64_t result = 0;
    int rc = 0;

    /* Legacy process notify: ParentId, ProcessId, Create. */
    rc = lwk_kernel_callbacks_invoke_kind(6, 4, 12, 1, 0, &result);
    fprintf(stderr,
            "[POST_DRIVER_CALLBACK_RESULT] kind=6 invoked=%d result=0x%016"
            PRIX64 " flags=0x%08X\n", rc, result,
            post_driver_read_u32(UINT64_C(0x1400B36D8)));

    /* Extended process notify: EPROCESS, ProcessId, PS_CREATE_NOTIFY_INFO. */
    if (vgc_process) {
        uint64_t info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x4E435450u);
        if (info) {
            (void)post_driver_zero_guest(info, 0x100);
            uint64_t size = 0x48;
            uint32_t flags = 1;
            uint64_t parent = 4;
            uint64_t creating_process = 4;
            uint64_t creating_thread = 0x800;
            uint64_t image_name = info + 0x60;
            uint64_t image_buffer = info + 0x80;
            uint32_t image_length = 14;
            uint32_t image_maximum = 16;
            uint16_t image_text[8] = { 'v','g','c','.','e','x','e', 0 };
            (void)post_driver_write_guest(info + 0x00, &size, 8);
            (void)post_driver_write_guest(info + 0x08, &flags, 4);
            (void)post_driver_write_guest(info + 0x10, &parent, 8);
            (void)post_driver_write_guest(info + 0x18, &creating_process, 8);
            (void)post_driver_write_guest(info + 0x20, &creating_thread, 8);
            (void)post_driver_write_guest(info + 0x30, &image_name, 8);
            (void)post_driver_write_guest(image_name + 0, &image_length, 2);
            (void)post_driver_write_guest(image_name + 2, &image_maximum, 2);
            (void)post_driver_write_guest(image_name + 8, &image_buffer, 8);
            (void)post_driver_write_guest(image_buffer, image_text,
                                          sizeof(image_text));
            rc = lwk_kernel_callbacks_invoke_kind(1, vgc_process, 12, info, 0,
                                                  &result);
            fprintf(stderr,
                    "[POST_DRIVER_CALLBACK_RESULT] kind=1 invoked=%d"
                    " result=0x%016" PRIX64 " flags=0x%08X\n", rc, result,
                    post_driver_read_u32(UINT64_C(0x1400B36D8)));
        }
    }
    const char* val_create_env = getenv("LWK_POST_DRIVER_VAL_CREATE");
    int val_create = val_create_env && *val_create_env;
    if (val_process && val_create) {
        uint64_t info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x4E435456u);
        if (info) {
            (void)post_driver_zero_guest(info, 0x100);
            uint64_t size = 0x48;
            uint32_t flags = 1;
            uint64_t parent = 4;
            uint64_t creating_process = 4;
            uint64_t creating_thread = 0x800;
            uint64_t image_name = info + 0x60;
            uint64_t image_buffer = info + 0x80;
            const char* vn = "VALORANT-Win64-Shipping.exe";
            uint32_t image_length = (uint32_t)(strlen(vn) * 2);
            uint32_t image_maximum = image_length + 2;
            uint16_t image_text[64];
            memset(image_text, 0, sizeof(image_text));
            for (size_t ci = 0; vn[ci] && ci < 63; ++ci)
                image_text[ci] = (uint16_t)(unsigned char)vn[ci];
            (void)post_driver_write_guest(info + 0x00, &size, 8);
            (void)post_driver_write_guest(info + 0x08, &flags, 4);
            (void)post_driver_write_guest(info + 0x10, &parent, 8);
            (void)post_driver_write_guest(info + 0x18, &creating_process, 8);
            (void)post_driver_write_guest(info + 0x20, &creating_thread, 8);
            (void)post_driver_write_guest(info + 0x30, &image_name, 8);
            (void)post_driver_write_guest(image_name + 0, &image_length, 2);
            (void)post_driver_write_guest(image_name + 2, &image_maximum, 2);
            (void)post_driver_write_guest(image_name + 8, &image_buffer, 8);
            (void)post_driver_write_guest(image_buffer, image_text,
                                          sizeof(image_text));
            rc = lwk_kernel_callbacks_invoke_kind(1, val_process, 16, info,
                                                  0, &result);
            fprintf(stderr,
                    "[POST_DRIVER_CALLBACK_RESULT] kind=1(val_create)"
                    " invoked=%d result=0x%016" PRIX64 " flags=0x%08X\n",
                    rc, result, post_driver_read_u32(UINT64_C(0x1400B36D8)));
        }
    }
    if (val_process && !val_create) {
        rc = lwk_kernel_callbacks_invoke_kind(1, val_process, 16, 0, 0,
                                              &result);
        fprintf(stderr,
                "[POST_DRIVER_CALLBACK_RESULT] kind=1(exit) invoked=%d"
                " result=0x%016" PRIX64 " flags=0x%08X\n", rc, result,
                post_driver_read_u32(UINT64_C(0x1400B36D8)));
    }

    /* Thread notify: ProcessId, ThreadId, Create.  Give the synthetic thread
     * the synthetic vgc.exe EPROCESS so the callback sees a consistent pair. */
    uint64_t thread_out_guest = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 8, 0x4D485452u);
    uint64_t ethread = 0;
    if (thread_out_guest) {
        (void)post_driver_zero_guest(thread_out_guest, 8);
        (void)PsLookupThreadByThreadId(
            (uint64_t)0x800, (void*)(uintptr_t)thread_out_guest);
        ethread = post_driver_read_u64(thread_out_guest);
        if (ethread && vgc_process)
            (void)post_driver_write_guest(ethread + 0x220, &vgc_process, 8);
    }
    fprintf(stderr,
            "[POST_DRIVER_CALLBACK_THREAD] ethread=0x%016" PRIX64
            " process=0x%016" PRIX64 "\n", ethread, vgc_process);
    rc = lwk_kernel_callbacks_invoke_kind(2, 12, 0x800, 1, 0, &result);
    fprintf(stderr,
            "[POST_DRIVER_CALLBACK_RESULT] kind=2 invoked=%d result=0x%016"
            PRIX64 " flags=0x%08X\n", rc, result,
            post_driver_read_u32(UINT64_C(0x1400B36D8)));

    /* Load-image notify: FullImageName, ProcessId, IMAGE_INFO. */
    {
        uint64_t name_info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x4D47494Cu);
        uint64_t image_info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x40, 0x494D4749u);
        if (name_info && image_info) {
            (void)post_driver_zero_guest(name_info, 0x100);
            (void)post_driver_zero_guest(image_info, 0x40);
            uint64_t image_base = UINT64_C(0x140000000);
            uint64_t image_size = UINT64_C(0x100000);
            uint32_t properties = 0;
            (void)post_driver_write_guest(image_info + 0x00, &properties, 4);
            (void)post_driver_write_guest(image_info + 0x08, &image_base, 8);
            (void)post_driver_write_guest(image_info + 0x18, &image_size, 8);
            const char* all_images_env = getenv("LWK_POST_DRIVER_CALLBACK_ALL_IMAGES");
            const char* candidate_images[] = {
                "\\SystemRoot\\System32\\gamingservices.exe",
                "\\SystemRoot\\System32\\WmiPrvSE.exe",
                "\\SystemRoot\\System32\\loader.exe",
                "\\SystemRoot\\System32\\RiotClientServices.exe",
            };
            int candidate_count = (all_images_env && *all_images_env) ? 4 : 1;
            for (int ci = 0; ci < candidate_count; ++ci) {
                const char* full_path = (candidate_count > 1)
                    ? candidate_images[ci] : load_image_name;
                uint16_t length = (uint16_t)(strlen(full_path) * 2);
                uint16_t maximum = (uint16_t)(length + 2);
                uint64_t buffer_va = name_info + 0x40;
                (void)post_driver_zero_guest(name_info, 0x80);
                (void)post_driver_write_guest(name_info + 0, &length, 2);
                (void)post_driver_write_guest(name_info + 2, &maximum, 2);
                (void)post_driver_write_guest(name_info + 8, &buffer_va, 8);
                post_driver_write_utf16(buffer_va, 64, full_path);
                rc = lwk_kernel_callbacks_invoke_kind(3, name_info, callback_pid,
                                                      image_info, 0, &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] kind=3 image=%s invoked=%d"
                        " result=0x%016" PRIX64 " flags=0x%08X\n",
                        full_path, rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
                post_driver_log_scan_ring("after-image");
            }
        }
    }

    const char* cb_matrix_env = getenv("LWK_POST_DRIVER_CALLBACK_MATRIX");
    if (cb_matrix_env && *cb_matrix_env) {
        static const char* image_names[] = {
            "\\SystemRoot\\System32\\vgc.exe",
            "\\SystemRoot\\System32\\drivers\\vgk.sys",
            "\\SystemRoot\\System32\\VALORANT-Win64-Shipping.exe",
            "\\SystemRoot\\System32\\League of Legends.exe",
            "\\SystemRoot\\System32\\gamingservices.exe",
            "\\SystemRoot\\System32\\WmiPrvSE.exe",
            "\\SystemRoot\\System32\\RiotClientServices.exe",
            "\\SystemRoot\\System32\\vgtray.exe",
        };
        if (vgc_process) {
            rc = lwk_kernel_callbacks_invoke_kind(1, vgc_process, 12, 0, 0,
                                                  &result);
            fprintf(stderr,
                    "[POST_DRIVER_CALLBACK_RESULT] matrix=kind1_vgc_exit"
                    " invoked=%d result=0x%016" PRIX64 " flags=0x%08X\n",
                    rc, result,
                    post_driver_read_u32(UINT64_C(0x1400B36D8)));
        }
        if (val_process) {
            uint64_t minfo = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
                0, 0x100, 0x4E435450u);
            if (minfo) {
                (void)post_driver_zero_guest(minfo, 0x100);
                uint64_t size = 0x48;
                uint32_t flags = 1;
                uint64_t parent = 4;
                uint64_t creating_process = 4;
                uint64_t creating_thread = 0x800;
                uint64_t image_name = minfo + 0x60;
                uint64_t image_buffer = minfo + 0x80;
                const char* vn = "VALORANT-Win64-Shipping.exe";
                uint32_t image_length = (uint32_t)(strlen(vn) * 2);
                uint32_t image_maximum = image_length + 2;
                uint16_t image_text[64];
                memset(image_text, 0, sizeof(image_text));
                for (size_t ci = 0; vn[ci] && ci < 63; ++ci)
                    image_text[ci] = (uint16_t)(unsigned char)vn[ci];
                (void)post_driver_write_guest(minfo + 0x00, &size, 8);
                (void)post_driver_write_guest(minfo + 0x08, &flags, 4);
                (void)post_driver_write_guest(minfo + 0x10, &parent, 8);
                (void)post_driver_write_guest(minfo + 0x18, &creating_process,
                                              8);
                (void)post_driver_write_guest(minfo + 0x20, &creating_thread,
                                              8);
                (void)post_driver_write_guest(minfo + 0x30, &image_name, 8);
                (void)post_driver_write_guest(image_name + 0, &image_length,
                                              2);
                (void)post_driver_write_guest(image_name + 2, &image_maximum,
                                              2);
                (void)post_driver_write_guest(image_name + 8, &image_buffer,
                                              8);
                (void)post_driver_write_guest(image_buffer, image_text,
                                              sizeof(image_text));
                rc = lwk_kernel_callbacks_invoke_kind(1, val_process, 16,
                                                      minfo, 0, &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] matrix=kind1_val_create"
                        " invoked=%d result=0x%016" PRIX64 " flags=0x%08X\n",
                        rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
            }
        }
        for (int pi = 0; pi < 2; ++pi) {
            uint64_t p = pi ? val_process : vgc_process;
            uint64_t pid = pi ? 16 : 12;
            if (!p) continue;
            for (int create = 1; create >= 0; --create) {
                rc = lwk_kernel_callbacks_invoke_kind(
                    6, 4, pid, (uint64_t)create, 0, &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] matrix=kind6 pid=%" PRIu64
                        " create=%d invoked=%d result=0x%016" PRIX64
                        " flags=0x%08X\n",
                        pid, create, rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
                rc = lwk_kernel_callbacks_invoke_kind(
                    2, pid, 0x800 + (uint64_t)pi, (uint64_t)create, 0,
                    &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] matrix=kind2 pid=%" PRIu64
                        " create=%d invoked=%d result=0x%016" PRIX64
                        " flags=0x%08X\n",
                        pid, create, rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
            }
        }
        uint64_t mname = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x4D47494Cu);
        uint64_t mimage = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x40, 0x494D4749u);
        if (mname && mimage &&
            lwk_kernel_callbacks_count(3) > 0) {
            for (size_t ii = 0;
                 ii < sizeof(image_names) / sizeof(image_names[0]); ++ii) {
                (void)post_driver_zero_guest(mname, 0x100);
                (void)post_driver_zero_guest(mimage, 0x40);
                uint64_t image_base = UINT64_C(0x140000000);
                uint64_t image_size = UINT64_C(0x100000);
                uint32_t properties = 0;
                (void)post_driver_write_guest(mimage + 0x00, &properties, 4);
                (void)post_driver_write_guest(mimage + 0x08, &image_base, 8);
                (void)post_driver_write_guest(mimage + 0x18, &image_size, 8);
                const char* full_path = image_names[ii];
                uint16_t length = (uint16_t)(strlen(full_path) * 2);
                uint16_t maximum = (uint16_t)(length + 2);
                uint64_t buffer_va = mname + 0x40;
                (void)post_driver_write_guest(mname + 0, &length, 2);
                (void)post_driver_write_guest(mname + 2, &maximum, 2);
                (void)post_driver_write_guest(mname + 8, &buffer_va, 8);
                post_driver_write_utf16(buffer_va, 64, full_path);
                rc = lwk_kernel_callbacks_invoke_kind(3, mname, callback_pid,
                                                      mimage, 0, &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] matrix=kind3 image=%s"
                        " invoked=%d result=0x%016" PRIX64
                        " flags=0x%08X\n",
                        full_path, rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
            }
        }
    }

    const char* ext_cb_env = getenv("LWK_POST_DRIVER_INVOKE_EXT_CALLBACKS");
    if (ext_cb_env && *ext_cb_env) {
        uint64_t ext_result = 0;
        fprintf(stderr, "[POST_DRIVER_EXT_CALLBACKS] begin vgc=0x%016" PRIX64
                        " ethread=0x%016" PRIX64 "\n",
                vgc_process, ethread);
        for (uint64_t operation = 1; operation <= 2; ++operation) {
            int inv = lwk_kernel_callbacks_invoke_ob(
                operation, vgc_process, 0, 0x1FFFFF, 0, &ext_result);
            fprintf(stderr,
                    "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ob_pre"
                    " operation=%" PRIu64 " object=0x%016" PRIX64
                    " invoked=%d result=0x%016" PRIX64 "\n",
                    operation, vgc_process, inv, ext_result);
            inv = lwk_kernel_callbacks_invoke_ob(
                operation, vgc_process, 0, 0x1FFFFF, 1, &ext_result);
            fprintf(stderr,
                    "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ob_post"
                    " operation=%" PRIu64 " object=0x%016" PRIX64
                    " invoked=%d result=0x%016" PRIX64 "\n",
                    operation, vgc_process, inv, ext_result);
            if (ethread) {
                inv = lwk_kernel_callbacks_invoke_ob(
                    operation, ethread, 0, 0x1FFFFF, 0, &ext_result);
                fprintf(stderr,
                        "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ob_pre"
                        " operation=%" PRIu64 " object=0x%016" PRIX64
                        " invoked=%d result=0x%016" PRIX64 "\n",
                        operation, ethread, inv, ext_result);
                inv = lwk_kernel_callbacks_invoke_ob(
                    operation, ethread, 0, 0x1FFFFF, 1, &ext_result);
                fprintf(stderr,
                        "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ob_post"
                        " operation=%" PRIu64 " object=0x%016" PRIX64
                        " invoked=%d result=0x%016" PRIX64 "\n",
                        operation, ethread, inv, ext_result);
            }
        }
        uint64_t cm_info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x200, 0x434D496Eu);
        if (cm_info) {
            uint8_t zero[0x200];
            memset(zero, 0, sizeof(zero));
            (void)guest_ptr_write(cm_info, zero, sizeof(zero));
            static const uint32_t default_classes[] = {
                0, 1, 2, 3, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
            };
            const char* classes_env =
                getenv("LWK_POST_DRIVER_EXT_CALLBACK_CLASSES");
            if (classes_env && *classes_env) {
                const char* cursor = classes_env;
                while (*cursor) {
                    char* end = NULL;
                    unsigned long cls = strtoul(cursor, &end, 0);
                    if (end == cursor) break;
                    fprintf(stderr,
                            "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=cm"
                            " class=0x%lX\n", cls);
                    int inv = lwk_kernel_callbacks_invoke_cm(
                        cls, cm_info, &ext_result);
                    fprintf(stderr,
                            "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=cm_done"
                            " class=0x%lX invoked=%d result=0x%016" PRIX64 "\n",
                            cls, inv, ext_result);
                    cursor = end;
                    while (*cursor == ',' || *cursor == ' ')
                        ++cursor;
                }
            } else {
                for (size_t ci = 0;
                     ci < sizeof(default_classes) / sizeof(default_classes[0]);
                     ++ci) {
                    uint32_t cls = default_classes[ci];
                    fprintf(stderr,
                            "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=cm"
                            " class=0x%X\n", cls);
                    int inv = lwk_kernel_callbacks_invoke_cm(
                        cls, cm_info, &ext_result);
                    fprintf(stderr,
                            "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=cm_done"
                            " class=0x%X invoked=%d result=0x%016" PRIX64 "\n",
                            cls, inv, ext_result);
                }
            }
        }
        fprintf(stderr, "[POST_DRIVER_EXT_CALLBACKS] end\n");
    }

    const char* ex_cb_env = getenv("LWK_POST_DRIVER_INVOKE_EX_CALLBACKS");
    if (ex_cb_env && *ex_cb_env) {
        uint64_t ex_result = 0;
        static const uint64_t ex_values[] = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0xFFFFFFFFFFFFFFFFULL
        };
        uint64_t ex_info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x4558494Eu);
        if (ex_info) {
            uint8_t zero[0x100];
            memset(zero, 0, sizeof(zero));
            (void)guest_ptr_write(ex_info, zero, sizeof(zero));
        }
        int inv = lwk_kernel_callbacks_invoke_ex(0, 0, &ex_result);
        fprintf(stderr,
                "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ex arg1=0 arg2=0"
                " invoked=%d result=0x%016" PRIX64 "\n",
                inv, ex_result);
        for (size_t vi = 0;
             vi < sizeof(ex_values) / sizeof(ex_values[0]); ++vi) {
            inv = lwk_kernel_callbacks_invoke_ex(ex_values[vi], 0,
                                                 &ex_result);
            fprintf(stderr,
                    "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ex"
                    " arg1=0x%" PRIX64 " arg2=0 invoked=%d result=0x%016"
                    PRIX64 "\n",
                    ex_values[vi], inv, ex_result);
            inv = lwk_kernel_callbacks_invoke_ex(0, ex_values[vi],
                                                 &ex_result);
            fprintf(stderr,
                    "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ex"
                    " arg1=0 arg2=0x%" PRIX64 " invoked=%d result=0x%016"
                    PRIX64 "\n",
                    ex_values[vi], inv, ex_result);
            if (ex_info) {
                inv = lwk_kernel_callbacks_invoke_ex(ex_values[vi], ex_info,
                                                     &ex_result);
                fprintf(stderr,
                        "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ex"
                        " arg1=0x%" PRIX64 " arg2=info invoked=%d"
                        " result=0x%016" PRIX64 "\n",
                        ex_values[vi], inv, ex_result);
            }
        }
    }

    post_driver_log_scan_ring("after-callbacks");
    post_driver_find_pointer("after-callbacks", vgc_process);
    post_driver_find_pointer("after-callbacks", val_process);
    post_driver_find_pointer("after-callbacks", UINT64_C(0xFFFF9000002AE000));
}

static int post_driver_parse_env_pair_u64(const char* name,
                                          uint64_t* out0, uint64_t* out1,
                                          int base) {
    const char* v = getenv(name);
    if (!v || !*v || !out0 || !out1) return 0;
    char* end = NULL;
    unsigned long long a = strtoull(v, &end, base);
    if (end == v) return 0;
    unsigned long long b = a;
    while (*end == ' ' || *end == '\t') ++end;
    if (*end == ',') {
        const char* second = end + 1;
        char* end2 = NULL;
        unsigned long long parsed = strtoull(second, &end2, base);
        if (end2 != second) b = parsed;
    }
    *out0 = (uint64_t)a;
    *out1 = (uint64_t)b;
    return 1;
}

static void post_driver_inject_scan_ring(void) {
    uint64_t vgc_process = post_driver_alloc_synthetic_process("vgc.exe", 0x200);
    uint64_t val_process = post_driver_alloc_synthetic_process(
        "VALORANT-Win64-Shipping.exe", 0x204);
    uint64_t slot0 = UINT64_C(0x1400B36E8);
    uint64_t slot1 = slot0 + 0x20;
    uint64_t age_ms[2] = {0, 0};
    uint64_t timestamps[2] = {0, 0};
    uint64_t flags[2] = {0x18, 0x18};
    int age_set = post_driver_parse_env_pair_u64(
        "LWK_POST_DRIVER_INJECT_RING_AGE_MS", &age_ms[0], &age_ms[1], 10);
    int ts_set = post_driver_parse_env_pair_u64(
        "LWK_POST_DRIVER_INJECT_RING_TIMESTAMP", &timestamps[0],
        &timestamps[1], 0);
    int flags_set = post_driver_parse_env_pair_u64(
        "LWK_POST_DRIVER_INJECT_RING_FLAGS", &flags[0], &flags[1], 0);
    uint64_t now_100ns = post_driver_read_u64(UINT64_C(0xFFFFF78000000014));
    if (now_100ns == UINT64_MAX) now_100ns = 0;
    for (unsigned i = 0; i < 2; ++i) {
        if (ts_set) continue;
        if (!age_set) {
            timestamps[i] = 0;
            continue;
        }
        uint64_t delta = age_ms[i] > UINT64_MAX / 10000
                             ? UINT64_MAX
                             : age_ms[i] * UINT64_C(10000);
        timestamps[i] = now_100ns > delta ? now_100ns - delta : 0;
    }
    if (!flags_set) {
        flags[0] = 0x18;
        flags[1] = 0x18;
    }
    if (vgc_process) {
        uint16_t type = 7;
        uint32_t reason = 0x122;
        uint32_t sub_record = (uint32_t)flags[0];
        (void)post_driver_zero_guest(slot0, 0x20);
        (void)post_driver_write_guest(slot0 + 0, &type, 2);
        (void)post_driver_write_guest(slot0 + 8, &reason, 4);
        (void)post_driver_write_guest(slot0 + 0x0c, &sub_record, 4);
        (void)post_driver_write_guest(slot0 + 0x10, &vgc_process, 8);
        (void)post_driver_write_guest(slot0 + 0x18, &timestamps[0], 8);
    }
    if (val_process) {
        uint16_t type = 6;
        uint32_t reason = 0x1FDF;
        uint32_t sub_record = (uint32_t)flags[1];
        (void)post_driver_zero_guest(slot1, 0x20);
        (void)post_driver_write_guest(slot1 + 0, &type, 2);
        (void)post_driver_write_guest(slot1 + 8, &reason, 4);
        (void)post_driver_write_guest(slot1 + 0x0c, &sub_record, 4);
        (void)post_driver_write_guest(slot1 + 0x10, &val_process, 8);
        (void)post_driver_write_guest(slot1 + 0x18, &timestamps[1], 8);
    }
    fprintf(stderr,
            "[POST_DRIVER_RING_INJECT] vgc_process=0x%016" PRIX64
            " val_process=0x%016" PRIX64
            " flags0=0x%08X flags1=0x%08X"
            " age_ms0=%" PRIu64 " age_ms1=%" PRIu64
            " stamp0=0x%016" PRIX64 " stamp1=0x%016" PRIX64
            " kuser_0x14=0x%016" PRIX64 " age_env=%d ts_env=%d flags_env=%d\n",
            vgc_process, val_process, (unsigned)flags[0], (unsigned)flags[1],
            age_ms[0], age_ms[1], timestamps[0], timestamps[1], now_100ns,
            age_set, ts_set, flags_set);
    post_driver_log_scan_ring("after-ring-inject");
}

static void post_driver_signal_monitor_event(int index) {
    if (index < 0 || index >= 6) return;
    uint64_t event = g_post_monitor_events[index];
    uint64_t context = 0;
    if (index != 0) {
        context = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x1000, 0x58544350u);
        if (context) {
            (void)post_driver_zero_guest(context, 0x1000);
            uint32_t request_length = 0x40u;
            (void)post_driver_write_guest(context, &request_length,
                                          sizeof(request_length));
            (void)post_driver_write_guest(event + 0x20, &context,
                                          sizeof(context));
            uint32_t zero_status = 0;
            (void)post_driver_write_guest(event + 0x1c, &zero_status,
                                          sizeof(zero_status));
        }
    }
    int32_t previous = KeSetEvent((void*)(uintptr_t)event, 1, 0);
    fprintf(stderr,
            "[POST_DRIVER_EVENT_SIGNAL] index=%d event=0x%016" PRIX64
            " context=0x%016" PRIX64 " previous_state=%d\n",
            index, event, context, (int)previous);
    post_driver_log_monitor_event("after-signal", index);
}

#define POST_DRIVER_LBR_CTX_BASE UINT64_C(0x1400BF4D0)
#define POST_DRIVER_LBR_CTX_LEN 0x80u
#define POST_DRIVER_LBR_GLOBAL_BASE UINT64_C(0x1400C2FD0)
#define POST_DRIVER_LBR_GLOBAL_LEN 0x660u
#define POST_DRIVER_LBR_SNAPSHOT_QWORDS \
    ((POST_DRIVER_LBR_CTX_LEN + POST_DRIVER_LBR_GLOBAL_LEN) / 8u)

static void post_driver_lbr_snapshot(const char* phase) {
    static uint64_t prev[POST_DRIVER_LBR_SNAPSHOT_QWORDS];
    static int have_prev = 0;
    uint64_t cur[POST_DRIVER_LBR_SNAPSHOT_QWORDS];
    size_t index = 0;
    for (uint64_t off = 0; off < POST_DRIVER_LBR_CTX_LEN; off += 8)
        cur[index++] = post_driver_read_u64(POST_DRIVER_LBR_CTX_BASE + off);
    for (uint64_t off = 0; off < POST_DRIVER_LBR_GLOBAL_LEN; off += 8)
        cur[index++] = post_driver_read_u64(POST_DRIVER_LBR_GLOBAL_BASE + off);
    fprintf(stderr,
            "[POST_DRIVER_LBR_STATE] phase=%s"
            " ctx00=0x%016" PRIX64 " ctx08=0x%016" PRIX64
            " ctx10=0x%016" PRIX64 " ctx18=0x%016" PRIX64
            " ctx20=0x%016" PRIX64 " ctx28=0x%016" PRIX64
            " ctx30=0x%016" PRIX64 " ctx38=0x%016" PRIX64
            " ring1=0x%016" PRIX64 " ring2=0x%016" PRIX64
            " ring1_alias=0x%016" PRIX64 " ring2_alias=0x%016" PRIX64
            " count1=0x%016" PRIX64 " entry1=0x%016" PRIX64
            " count2=0x%016" PRIX64 " entry2=0x%016" PRIX64
            " lockA=0x%016" PRIX64 " lockB=0x%016" PRIX64
            " lockC=0x%016" PRIX64 " vendor=0x%016" PRIX64
            " lockB3AE8=0x%016" PRIX64 "\n",
            phase, cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6],
            cur[7],
            post_driver_read_u64(UINT64_C(0x1400C3530)),
            post_driver_read_u64(UINT64_C(0x1400C3538)),
            post_driver_read_u64(UINT64_C(0x1400C35B8)),
            post_driver_read_u64(UINT64_C(0x1400C35E8)),
            post_driver_read_u64(UINT64_C(0x1400C35D0)),
            post_driver_read_u64(UINT64_C(0x1400C35D8)),
            post_driver_read_u64(UINT64_C(0x1400C3600)),
            post_driver_read_u64(UINT64_C(0x1400C3608)),
            post_driver_read_u64(UINT64_C(0x1400C2FE8)),
            post_driver_read_u64(UINT64_C(0x1400C35E0)),
            post_driver_read_u64(UINT64_C(0x1400C3610)),
            post_driver_read_u64(UINT64_C(0x1400C3558)),
            post_driver_read_u64(UINT64_C(0x1400B3AE8)));
    if (have_prev) {
        unsigned shown = 0;
        for (size_t i = 0; i < index; ++i) {
            if (cur[i] == prev[i]) continue;
            uint64_t addr = i < (POST_DRIVER_LBR_CTX_LEN / 8u)
                                ? POST_DRIVER_LBR_CTX_BASE + i * 8u
                                : POST_DRIVER_LBR_GLOBAL_BASE +
                                      (i - POST_DRIVER_LBR_CTX_LEN / 8u) * 8u;
            if (shown < 24)
                fprintf(stderr,
                        "[POST_DRIVER_LBR_DIFF] phase=%s addr=0x%016" PRIX64
                        " old=0x%016" PRIX64 " new=0x%016" PRIX64 "\n",
                        phase, addr, prev[i], cur[i]);
            ++shown;
        }
        if (shown)
            fprintf(stderr,
                    "[POST_DRIVER_LBR_DIFF_SUMMARY] phase=%s changed=%u\n",
                    phase, shown);
    }
    memcpy(prev, cur, sizeof(prev));
    have_prev = 1;
}

#define POST_DRIVER_QUEUE_DPC_CONTEXT UINT64_C(0x1111111111111111)
#define POST_DRIVER_QUEUE_DPC_ARG1 UINT64_C(0x2222222222222222)
#define POST_DRIVER_QUEUE_DPC_ARG2 UINT64_C(0x3333333333333333)
#define POST_DRIVER_QUEUE_APC_CONTEXT UINT64_C(0x4444444444444444)
#define POST_DRIVER_QUEUE_APC_ARG1 UINT64_C(0x5555555555555555)
#define POST_DRIVER_QUEUE_APC_ARG2 UINT64_C(0x6666666666666666)
#define POST_DRIVER_QUEUE_WORK_DEVICE UINT64_C(0x7777777777777777)
#define POST_DRIVER_QUEUE_WORK_CONTEXT UINT64_C(0x8888888888888888)

static int g_post_driver_dpc_hits = 0;
static int g_post_driver_dpc_args_ok = 0;
static int g_post_driver_apc_hits = 0;
static int g_post_driver_apc_args_ok = 0;
static int g_post_driver_work_hits = 0;
static int g_post_driver_work_args_ok = 0;

static void __attribute__((ms_abi))
post_driver_queue_dpc_callback(void* dpc, void* context, void* arg1,
                               void* arg2) {
    int args_ok = (uint64_t)(uintptr_t)context ==
                      POST_DRIVER_QUEUE_DPC_CONTEXT &&
                  (uint64_t)(uintptr_t)arg1 == POST_DRIVER_QUEUE_DPC_ARG1 &&
                  (uint64_t)(uintptr_t)arg2 == POST_DRIVER_QUEUE_DPC_ARG2;
    ++g_post_driver_dpc_hits;
    if (args_ok) ++g_post_driver_dpc_args_ok;
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=execute kind=dpc hit=%d"
            " dpc=0x%016" PRIX64 " context=0x%016" PRIX64
            " arg1=0x%016" PRIX64 " arg2=0x%016" PRIX64 " args_ok=%d\n",
            g_post_driver_dpc_hits, (uint64_t)(uintptr_t)dpc,
            (uint64_t)(uintptr_t)context, (uint64_t)(uintptr_t)arg1,
            (uint64_t)(uintptr_t)arg2, args_ok);
    post_driver_signal_monitor_event(1);
}

static void __attribute__((ms_abi))
post_driver_queue_apc_callback(void* context, void* arg1, void* arg2) {
    int args_ok = (uint64_t)(uintptr_t)context ==
                      POST_DRIVER_QUEUE_APC_CONTEXT &&
                  (uint64_t)(uintptr_t)arg1 == POST_DRIVER_QUEUE_APC_ARG1 &&
                  (uint64_t)(uintptr_t)arg2 == POST_DRIVER_QUEUE_APC_ARG2;
    ++g_post_driver_apc_hits;
    if (args_ok) ++g_post_driver_apc_args_ok;
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=execute kind=apc hit=%d"
            " context=0x%016" PRIX64 " arg1=0x%016" PRIX64
            " arg2=0x%016" PRIX64 " args_ok=%d\n",
            g_post_driver_apc_hits, (uint64_t)(uintptr_t)context,
            (uint64_t)(uintptr_t)arg1, (uint64_t)(uintptr_t)arg2, args_ok);
    post_driver_signal_monitor_event(2);
}

static void __attribute__((ms_abi))
post_driver_queue_work_callback(void* device, void* context) {
    int args_ok = (uint64_t)(uintptr_t)device ==
                      POST_DRIVER_QUEUE_WORK_DEVICE &&
                  (uint64_t)(uintptr_t)context ==
                      POST_DRIVER_QUEUE_WORK_CONTEXT;
    ++g_post_driver_work_hits;
    if (args_ok) ++g_post_driver_work_args_ok;
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=execute kind=work_item hit=%d"
            " device=0x%016" PRIX64 " context=0x%016" PRIX64
            " args_ok=%d\n",
            g_post_driver_work_hits, (uint64_t)(uintptr_t)device,
            (uint64_t)(uintptr_t)context, args_ok);
    post_driver_signal_monitor_event(3);
}

static void post_driver_probe_queue(void) {
    if (!getenv("LWK_QUEUE_DIAG")) setenv("LWK_QUEUE_DIAG", "1", 1);
    g_post_driver_dpc_hits = 0;
    g_post_driver_dpc_args_ok = 0;
    g_post_driver_apc_hits = 0;
    g_post_driver_apc_args_ok = 0;
    g_post_driver_work_hits = 0;
    g_post_driver_work_args_ok = 0;
    uint64_t dpc = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 0x40, 0x4350444Bu);
    uint64_t apc = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 0x40, 0x4150434Bu);
    if (dpc)
        KeInitializeDpc((void*)(uintptr_t)dpc,
                        (void*)post_driver_queue_dpc_callback,
                        (void*)(uintptr_t)POST_DRIVER_QUEUE_DPC_CONTEXT);
    int dpc_queued = dpc ? KeInsertQueueDpc(
        (void*)(uintptr_t)dpc, (void*)(uintptr_t)POST_DRIVER_QUEUE_DPC_ARG1,
        (void*)(uintptr_t)POST_DRIVER_QUEUE_DPC_ARG2) : 0;
    int dpc_dup = dpc ? KeInsertQueueDpc(
        (void*)(uintptr_t)dpc, NULL, NULL) : 0;
    if (apc)
        KeInitializeApc((void*)(uintptr_t)apc, NULL, 0, NULL, NULL,
                        (void*)post_driver_queue_apc_callback, 0,
                        (void*)(uintptr_t)POST_DRIVER_QUEUE_APC_CONTEXT);
    int apc_queued = apc ? KeInsertQueueApc(
        (void*)(uintptr_t)apc, (void*)(uintptr_t)POST_DRIVER_QUEUE_APC_ARG1,
        (void*)(uintptr_t)POST_DRIVER_QUEUE_APC_ARG2, 0) : 0;
    int apc_dup = apc ? KeInsertQueueApc(
        (void*)(uintptr_t)apc, NULL, NULL, 0) : 0;
    void* work = IoAllocateWorkItem(
        (void*)(uintptr_t)POST_DRIVER_QUEUE_WORK_DEVICE);
    if (work)
        IoQueueWorkItem(work, (void*)post_driver_queue_work_callback, 0,
                        (void*)(uintptr_t)POST_DRIVER_QUEUE_WORK_CONTEXT);
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=enqueue dpc=0x%016" PRIX64
            " apc=0x%016" PRIX64 " work=0x%016" PRIX64
            " dpc_queued=%d dpc_dup=%d apc_queued=%d apc_dup=%d work_queued=%d\n",
            dpc, apc, (uint64_t)(uintptr_t)work, dpc_queued, dpc_dup,
            apc_queued, apc_dup, work != NULL);
}

static void post_driver_queue_probe_summary(void) {
    uint32_t signal[4] = {0, 0, 0, 0};
    uint32_t status[4] = {0, 0, 0, 0};
    for (int index = 1; index <= 3; ++index) {
        uint64_t event = g_post_monitor_events[index];
        signal[index] = post_driver_read_u32(event + 4);
        status[index] = post_driver_read_u32(event + 0x1c);
    }
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=summary"
            " dpc_hits=%d dpc_args_ok=%d apc_hits=%d apc_args_ok=%d"
            " work_hits=%d work_args_ok=%d"
            " event1_signal=%u event1_status=0x%08X"
            " event2_signal=%u event2_status=0x%08X"
            " event3_signal=%u event3_status=0x%08X\n",
            g_post_driver_dpc_hits, g_post_driver_dpc_args_ok,
            g_post_driver_apc_hits, g_post_driver_apc_args_ok,
            g_post_driver_work_hits, g_post_driver_work_args_ok,
            signal[1], status[1], signal[2], status[2], signal[3],
            status[3]);
}

static void post_driver_phase_log(const char* phase) {
    if (!phase) phase = "?";
    const uint64_t tick = post_driver_read_u64(UINT64_C(0x1400B36E0));
    const uint64_t flags = post_driver_read_u64(UINT64_C(0x1400B36D8));
    const uint64_t mailbox = post_driver_read_u64(UINT64_C(0x1400B36B4));
    const uint64_t mailbox_prev = post_driver_read_u64(UINT64_C(0x1400B36B8));
    const uint64_t scan1 = post_driver_read_u64(UINT64_C(0x1400B3348));
    const uint64_t scan1_cfg = post_driver_read_u64(UINT64_C(0x1400B3350));
    const uint64_t scan2 = post_driver_read_u64(UINT64_C(0x1400B3358));
    const uint64_t scan2_cfg = post_driver_read_u64(UINT64_C(0x1400B3360));
    const uint64_t scan_event = post_driver_read_u64(UINT64_C(0x1400B3368));
    fprintf(stderr,
            "[POST_DRIVER_SNAPSHOT] phase=%s pending=%zu threads=%zu"
            " scan_tick=0x%016" PRIX64 " scan_flags=0x%016" PRIX64
            " mailbox_new=0x%016" PRIX64 " mailbox_old=0x%016" PRIX64
            " scan1_ctx=0x%016" PRIX64 " scan1_cfg=0x%016" PRIX64
            " scan2_ctx=0x%016" PRIX64 " scan2_cfg=0x%016" PRIX64
            " scan_event_header=0x%016" PRIX64 "\n",
            phase, lwk_scheduler_pending(),
            lwk_process_registry_thread_count(), tick, flags, mailbox,
            mailbox_prev, scan1, scan1_cfg, scan2, scan2_cfg, scan_event);
}

void post_driver_log_device_namespace(const char* phase) {
    if (!phase) phase = "?";
    const size_t devices = device_count();
    const size_t links = device_symbolic_link_count();
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_NAMESPACE] phase=%s devices=%zu links=%zu\n",
            phase, devices, links);
    for (size_t i = 0; i < devices; ++i) {
        PDEVICE_OBJECT device = device_at(i);
        if (!device) continue;
        const char* name = device_get_name(device);
        uint64_t guest_va = device_get_guest_address(device);
        fprintf(stderr,
                "[POST_DRIVER_DEVICE] phase=%s index=%zu name=%s"
                " host=%p guest=0x%016" PRIX64 " type=0x%X flags=0x%X"
                " device_type=0x%X characteristics=0x%X extension=%p\n",
                phase, i, name ? name : "<unnamed>", (void*)device, guest_va,
                (unsigned)device->Type, (unsigned)device->Flags,
                (unsigned)device->DeviceType,
                (unsigned)device->Characteristics, device->DeviceExtension);
        if (guest_va) {
            uint64_t guest_flags = post_driver_read_u32(guest_va + 0x30);
            uint64_t guest_type = post_driver_read_u32(guest_va + 0x48);
            uint64_t guest_extension = post_driver_read_u64(guest_va + 0x40);
            fprintf(stderr,
                    "[POST_DRIVER_DEVICE_GUEST_VIEW] phase=%s index=%zu"
                    " flags=0x%llX device_type=0x%llX extension=0x%016" PRIX64
                    "\n",
                    phase, i, (unsigned long long)guest_flags,
                    (unsigned long long)guest_type, guest_extension);
        }
    }
    for (size_t i = 0; i < links; ++i) {
        const char* link_name = NULL;
        const char* target_name = NULL;
        PDEVICE_OBJECT target = NULL;
        if (device_symbolic_link_at(i, &link_name, &target_name, &target) == 0) {
            fprintf(stderr,
                    "[POST_DRIVER_SYMLINK] phase=%s index=%zu link=%s"
                    " target=%s device=%p\n",
                    phase, i, link_name ? link_name : "<null>",
                    target_name ? target_name : "<null>", (void*)target);
        }
    }
    if (g_driver_object_host) {
        PDRIVER_OBJECT live = (PDRIVER_OBJECT)(uintptr_t)g_driver_object_host;
        fprintf(stderr,
                "[POST_DRIVER_DRIVER_OBJECT] phase=%s host=%p guest=0x%016" PRIX64
                " type=%u size=0x%X flags=0x%X DeviceObject=%p"
                " DriverUnload=%p\n",
                phase, (void*)live, (uint64_t)g_driver_object_guest,
                (unsigned)live->Type, (unsigned)live->Size,
                (unsigned)live->Flags, (void*)live->DeviceObject,
                (void*)(uintptr_t)live->DriverUnload);
        for (int i = 0; i < IRP_MJ_FUNCTION_COUNT; ++i) {
            uint64_t handler = (uint64_t)(uintptr_t)live->MajorFunction[i];
            if (!handler) continue;
            fprintf(stderr,
                    "[POST_DRIVER_MAJOR_FUNCTION] phase=%s major=0x%02X"
                    " handler=0x%016" PRIX64,
                    phase, i, handler);
            if (g_image_base && handler >= g_image_base &&
                handler < g_image_end)
                fprintf(stderr, " rva=0x%016" PRIX64,
                        handler - (uint64_t)g_image_base);
            fprintf(stderr, "\n");
        }
    }
}

typedef struct _POST_DRIVER_PROBE_PROCESS {
    int bound;
    uint64_t saved_thread_process;
    uint64_t kthread_va;
    uint64_t saved_kthread_process;
    uint64_t saved_kthread_apc_process;
    int kthread_modified;
    uint64_t probe_process;
} POST_DRIVER_PROBE_PROCESS;

static uint64_t post_driver_bind_probe_process(
    const char* image_name, POST_DRIVER_PROBE_PROCESS* context) {
    memset(context, 0, sizeof(*context));
    if (!image_name || !*image_name || strcmp(image_name, "none") == 0)
        return 0;

    /* Use an EPROCESS that PsLookupProcessByProcessId() also resolves, so
     * a driver that cross-checks current-process pid/name sees one object. */
    uint64_t pid = 164;
    void* looked_up = NULL;
    uint64_t process = 0;
    if (NT_SUCCESS(PsLookupProcessByProcessId(pid, &looked_up)) && looked_up)
        process = (uint64_t)(uintptr_t)looked_up;
    if (!process)
        process = post_driver_alloc_synthetic_process(image_name, pid);
    if (!process) return 0;

    (void)post_driver_write_guest(
        process + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET,
        &pid, sizeof(pid));
    char truncated[16];
    memset(truncated, 0, sizeof(truncated));
    size_t name_len = strlen(image_name);
    if (name_len > 15) name_len = 15;
    memcpy(truncated, image_name, name_len);
    (void)post_driver_zero_guest(
        process + LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET,
        sizeof(truncated));
    (void)post_driver_write_guest(
        process + LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET,
        truncated, sizeof(truncated));
    uint64_t section_base = UINT64_C(0x140000000);
    (void)post_driver_write_guest(
        process + LWK_CONTEXT_EPROCESS_SECTION_BASE_ADDRESS_OFFSET,
        &section_base, sizeof(section_base));

    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    context->saved_thread_process = thread->guest_process_va;
    context->kthread_va = thread->guest_kthread_va;
    context->probe_process = process;
    if (context->kthread_va) {
        context->saved_kthread_process = post_driver_read_u64(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET);
        context->saved_kthread_apc_process = post_driver_read_u64(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET);
        (void)post_driver_write_guest(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET,
            &process, sizeof(process));
        (void)post_driver_write_guest(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET,
            &process, sizeof(process));
        context->kthread_modified = 1;
    }
    thread->guest_process_va = process;
    context->bound = 1;
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_PROCESS] phase=bind guest=0x%016" PRIX64
            " pid=%" PRIu64 " name=%s saved_process=0x%016" PRIX64
            " kthread=0x%016" PRIX64 "\n",
            process, pid, truncated, context->saved_thread_process,
            context->kthread_va);
    return process;
}

static void post_driver_restore_probe_process(
    POST_DRIVER_PROBE_PROCESS* context) {
    if (!context || !context->bound) return;
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    thread->guest_process_va = context->saved_thread_process;
    if (context->kthread_modified && context->kthread_va) {
        (void)post_driver_write_guest(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET,
            &context->saved_kthread_process,
            sizeof(context->saved_kthread_process));
        (void)post_driver_write_guest(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET,
            &context->saved_kthread_apc_process,
            sizeof(context->saved_kthread_apc_process));
    }
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_PROCESS] phase=restore process=0x%016" PRIX64
            "\n", context->saved_thread_process);
    context->bound = 0;
}

static int post_driver_probe_ring_add_process(const char* image_name,
                                              uint64_t process,
                                              uint8_t saved_slot[0x20],
                                              uint64_t* slot_out) {
    if (!process || !saved_slot || !slot_out) return 0;
    const uint64_t ring_base = UINT64_C(0x1400B36E8);
    for (unsigned i = 0; i < 32; ++i) {
        uint64_t slot = ring_base + (uint64_t)i * 0x20u;
        if (post_driver_read_u64(slot) || post_driver_read_u64(slot + 8) ||
            post_driver_read_u64(slot + 0x10) ||
            post_driver_read_u64(slot + 0x18))
            continue;
        if (lwk_guest_read(slot, saved_slot, 0x20) != STATUS_SUCCESS) return 0;
        uint16_t type = 7;
        uint32_t reason = 0x122u;
        if (image_name && strstr(image_name, "VALORANT")) {
            type = 6;
            reason = 0x1FDFu;
        }
        uint32_t sub_record = 0x18u;
        uint64_t stamp = 0;
        (void)post_driver_zero_guest(slot, 0x20);
        (void)post_driver_write_guest(slot + 0x00, &type, sizeof(type));
        (void)post_driver_write_guest(slot + 0x08, &reason, sizeof(reason));
        (void)post_driver_write_guest(slot + 0x0c, &sub_record,
                                      sizeof(sub_record));
        (void)post_driver_write_guest(slot + 0x10, &process,
                                      sizeof(process));
        (void)post_driver_write_guest(slot + 0x18, &stamp, sizeof(stamp));
        *slot_out = slot;
        fprintf(stderr,
                "[POST_DRIVER_DEVICE_RING] phase=insert slot=0x%016" PRIX64
                " process=0x%016" PRIX64 " type=%u reason=0x%X\n",
                slot, process, (unsigned)type, reason);
        return 1;
    }
    fprintf(stderr, "[POST_DRIVER_DEVICE_RING] no empty ring slot\n");
    return 0;
}

static void post_driver_probe_ring_remove_process(uint64_t slot,
                                                  const uint8_t saved_slot[0x20]) {
    if (!slot || !saved_slot) return;
    (void)post_driver_write_guest(slot, saved_slot, 0x20);
    fprintf(stderr, "[POST_DRIVER_DEVICE_RING] phase=remove slot=0x%016"
                    PRIX64 "\n", slot);
}

static void post_driver_log_device_file_object(const char* phase,
                                               uint64_t file_object_guest) {
    if (!file_object_guest) return;
    uint64_t device = post_driver_read_u64(file_object_guest + 0x08);
    uint64_t fs_context = post_driver_read_u64(file_object_guest + 0x18);
    uint64_t fs_context2 = post_driver_read_u64(file_object_guest + 0x20);
    uint64_t flags = post_driver_read_u64(file_object_guest + 0x50);
    uint32_t type = post_driver_read_u32(file_object_guest + 0x00);
    uint32_t size = post_driver_read_u32(file_object_guest + 0x02);
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_FILE_OBJECT] phase=%s guest=0x%016" PRIX64
            " type=0x%X size=0x%X device=0x%016" PRIX64
            " fs_context=0x%016" PRIX64 " fs_context2=0x%016" PRIX64
            " flags=0x%016" PRIX64 "\n",
            phase, file_object_guest, type, size & 0xFFFF, device,
            fs_context, fs_context2, flags);
}

static uint64_t g_post_driver_probe_irp_information = 0;

static NTSTATUS post_driver_dispatch_probe_irp(
    PDRIVER_OBJECT live, uint64_t device_guest, int major, ULONG code,
    const char* input, ULONG input_length, uint8_t* output,
    ULONG output_length, uint64_t file_object_guest,
    uint32_t create_options, const char* tag) {
    g_post_driver_probe_irp_information = 0;
    uint64_t handler = (uint64_t)(uintptr_t)live->MajorFunction[major];
    KPROCESSOR_MODE previous_mode = runtime_get_previous_mode();
    runtime_set_previous_mode(UserMode);
    PIRP irp = NULL;
    if (major == IRP_MJ_DEVICE_CONTROL) {
        irp = irp_create_guest_device_control(
            code, (void*)input, input_length, output, output_length);
    } else {
        irp = irp_create_guest();
    }
    runtime_set_previous_mode(previous_mode);
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_IOCTL_START] tag=%s major=0x%02X"
            " code=0x%08X device=0x%016" PRIX64 " handler=0x%016" PRIX64
            " input_len=%lu output_len=%lu file_object=0x%016" PRIX64
            " requestor_mode=%d\n",
            tag ? tag : "", major, code, device_guest, handler,
            (unsigned long)input_length, (unsigned long)output_length,
            file_object_guest, (int)UserMode);
    if (getenv("LWK_DUMP_IOCTL_HEX") && major == IRP_MJ_DEVICE_CONTROL) {
        fprintf(stderr, "[POST_DRIVER_DEVICE_INPUT_FULL_HEX] tag=%s len=%lu hex=",
                tag ? tag : "", (unsigned long)input_length);
        for (ULONG i = 0; i < input_length; ++i)
            fprintf(stderr, "%02X", (unsigned char)input[i]);
        fprintf(stderr, "\n");
    }
    if (!irp) {
        fprintf(stderr, "[POST_DRIVER_DEVICE_IOCTL] IRP creation failed\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    irp->RequestorMode = (char)UserMode;
    if (major == IRP_MJ_CREATE)
        irp->Flags |= 0x80u;  /* IRP_CREATE_OPERATION */
    else if (major == IRP_MJ_CLOSE)
        irp->Flags |= 0x400u; /* IRP_CLOSE_OPERATION */
    else if (major == IRP_MJ_DEVICE_CONTROL) {
        irp->Flags |= 0x10u;  /* IRP_BUFFERED_IO */
        if (input_length) irp->Flags |= 0x40u; /* IRP_INPUT_OPERATION */
    }
    if (file_object_guest)
        irp->Tail.Overlay.OriginalFileObject =
            (PVOID)(uintptr_t)file_object_guest;

    PIO_STACK_LOCATION stack = irp_get_current_stack_location(irp);
    if (stack) {
        if (file_object_guest && !stack->FileObject)
            stack->FileObject = (PVOID)(uintptr_t)file_object_guest;
        if (major == IRP_MJ_CREATE) {
            /* IO_STACK_LOCATION.Parameters.Create (Win64 offsets). */
            uint8_t* raw = (uint8_t*)stack;
            uint64_t security_context = 0;
            uint16_t file_attributes = 0x80;
            uint16_t share_access = 3;
            ULONG ea_length = 0;
            memcpy(raw + 0x08, &security_context, sizeof(security_context));
            memcpy(raw + 0x10, &create_options, sizeof(create_options));
            memcpy(raw + 0x14, &file_attributes, sizeof(file_attributes));
            memcpy(raw + 0x16, &share_access, sizeof(share_access));
            memcpy(raw + 0x18, &ea_length, sizeof(ea_length));
        }
    }

    LWK_GUEST_OBJECT iosb_object = {0};
    uint64_t iosb_guest = 0;
    if (lwk_guest_kernel_alloc(sizeof(IO_STATUS_BLOCK), 8,
                               "ProbeIrp.IoStatus", &iosb_object) == 0) {
        iosb_guest = iosb_object.guest_va;
        irp->UserIosb = (PVOID)(uintptr_t)iosb_guest;
    }

    NTSTATUS dispatch_status = dispatch_irp(
        live, (PDEVICE_OBJECT)(uintptr_t)device_guest, major, irp);
    NTSTATUS io_status = dispatch_status;
    uint64_t information = 0;
    if (irp_is_completed(irp)) {
        NTSTATUS finalize_status = irp_finalize(irp);
        io_status = irp_get_completion_status(irp);
        information = irp_get_completion_information(irp);
        g_post_driver_probe_irp_information = information;
        if (major == IRP_MJ_DEVICE_CONTROL && code == 0x22C00Cu &&
            output_length >= 12) {
            const char* override_env = getenv("LWK_OVERRIDE_22C00C_LAST");
            if (override_env && *override_env) {
                unsigned char before = output[11];
                output[11] = (unsigned char)strtoul(override_env, NULL, 0);
                fprintf(stderr,
                        "[TEST_OVERRIDE_22C00C_LAST] before=0x%02X after=0x%02X\n",
                        before, output[11]);
            }
            const char* file = getenv("LWK_OVERRIDE_22C00C_FILE");
            if (file && *file) {
                char hexbuf[128] = {0};
                FILE* fp = fopen(file, "r");
                if (fp) {
                    if (fgets(hexbuf, sizeof(hexbuf), fp)) {
                        char* nl = strpbrk(hexbuf, "\r\n");
                        if (nl) *nl = '\0';
                    }
                    fclose(fp);
                }
                size_t len = strlen(hexbuf);
                if (len >= 2) {
                    if (len > 24) len = 24;
                    uint8_t before[12];
                    memcpy(before, output, 12);
                    for (size_t i = 0; i + 1 < len; i += 2) {
                        char pair[3] = {hexbuf[i], hexbuf[i + 1], 0};
                        output[i / 2] = (uint8_t)strtoul(pair, NULL, 16);
                    }
                    fprintf(stderr,
                            "[TEST_OVERRIDE_22C00C_FILE] before="
                            "%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X"
                            " after="
                            "%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X\n",
                            before[0], before[1], before[2], before[3],
                            before[4], before[5], before[6], before[7],
                            before[8], before[9], before[10], before[11],
                            output[0], output[1], output[2], output[3],
                            output[4], output[5], output[6], output[7],
                            output[8], output[9], output[10], output[11]);
                }
            }
        }
        if (major == IRP_MJ_DEVICE_CONTROL && code == 0x22C034u &&
            output_length >= 8) {
            char hexbuf[128] = {0};
            const char* file = getenv("LWK_OVERRIDE_22C034_FILE");
            if (file && *file) {
                FILE* fp = fopen(file, "r");
                if (fp) {
                    if (fgets(hexbuf, sizeof(hexbuf), fp)) {
                        char* nl = strpbrk(hexbuf, "\r\n");
                        if (nl) *nl = '\0';
                    }
                    fclose(fp);
                }
            }
            if (!hexbuf[0]) {
                const char* env = getenv("LWK_OVERRIDE_22C034_HEX");
                if (env && *env) snprintf(hexbuf, sizeof(hexbuf), "%s", env);
            }
            if (hexbuf[0]) {
                uint8_t before[8];
                memcpy(before, output, 8);
                size_t nbytes = strlen(hexbuf) / 2;
                if (nbytes > 8) nbytes = 8;
                for (size_t i = 0; i < nbytes; ++i) {
                    char pair[3] = {hexbuf[i*2], hexbuf[i*2+1], 0};
                    output[i] = (uint8_t)strtoul(pair, NULL, 16);
                }
                fprintf(stderr,
                        "[TEST_OVERRIDE_22C034] before="
                        "%02X%02X%02X%02X%02X%02X%02X%02X after="
                        "%02X%02X%02X%02X%02X%02X%02X%02X input=",
                        before[0], before[1], before[2], before[3],
                        before[4], before[5], before[6], before[7],
                        output[0], output[1], output[2], output[3],
                        output[4], output[5], output[6], output[7]);
                for (ULONG i = 0; i < input_length && i < 16; ++i)
                    fprintf(stderr, "%02X", (unsigned char)input[i]);
                fprintf(stderr, "\n");
            }
        }
        fprintf(stderr,
                "[POST_DRIVER_DEVICE_IOCTL_RESULT] tag=%s major=0x%02X"
                " dispatch=0x%08X io=0x%08X"
                " info=%" PRIu64 " finalize=0x%08X bytes=",
                tag ? tag : "", major, (unsigned)dispatch_status,
                (unsigned)io_status, information, (unsigned)finalize_status);
        if (major == IRP_MJ_DEVICE_CONTROL) {
            size_t shown = information < 32 ? (size_t)information : 32;
            for (size_t i = 0; i < shown; ++i)
                fprintf(stderr, "%02X", output[i]);
        }
        fprintf(stderr, "\n");
        if (getenv("LWK_DUMP_IOCTL_HEX") && major == IRP_MJ_DEVICE_CONTROL) {
            size_t full = (size_t)information;
            if (full > output_length) full = output_length;
            fprintf(stderr, "[POST_DRIVER_DEVICE_OUTPUT_FULL_HEX] tag=%s len=%zu hex=",
                    tag ? tag : "", full);
            for (size_t i = 0; i < full; ++i)
                fprintf(stderr, "%02X", output[i]);
            fprintf(stderr, "\n");
        }
        (void)irp_free_request(irp, irp_get_request_id(irp));
    } else {
        fprintf(stderr,
                "[POST_DRIVER_DEVICE_IOCTL_RESULT] tag=%s major=0x%02X"
                " dispatch=0x%08X io=0x%08X completed=0 (left owned)\n",
                tag ? tag : "", major, (unsigned)dispatch_status,
                (unsigned)irp->IoStatus.Status);
        if (dispatch_status != STATUS_PENDING)
            (void)irp_free_request(irp, irp_get_request_id(irp));
    }
    if (iosb_guest) (void)iosb_guest;
    if (iosb_object.host_ptr) lwk_driver_entry_free_object(&iosb_object);
    return io_status;
}

void post_driver_probe_device_ioctl(void) {
    const char* code_env = getenv("LWK_POST_DRIVER_PROBE_IOCTL");
    if (!code_env || !*code_env) return;
    if (!g_driver_object_host) {
        fprintf(stderr, "[POST_DRIVER_DEVICE_IOCTL] no live DriverObject\n");
        return;
    }
    PDRIVER_OBJECT live = (PDRIVER_OBJECT)(uintptr_t)g_driver_object_host;
    ULONG code = (ULONG)strtoul(code_env, NULL, 0);
    int major = IRP_MJ_DEVICE_CONTROL;
    const char* major_env = getenv("LWK_POST_DRIVER_PROBE_MAJOR");
    if (major_env && *major_env) major = (int)strtol(major_env, NULL, 0);
    if (major < 0 || major >= IRP_MJ_FUNCTION_COUNT) major = IRP_MJ_DEVICE_CONTROL;

    const char* input_env = getenv("LWK_POST_DRIVER_PROBE_INPUT");
    const char* input_hex_env = getenv("LWK_POST_DRIVER_PROBE_INPUT_HEX");
    static uint8_t probe_input_hex[4096];
    const char* input = (input_env && *input_env) ? input_env
                                                   : "device-ioctl-probe";
    ULONG input_length = (ULONG)(strlen(input) + 1);
    if (input_hex_env && *input_hex_env) {
        size_t hex_len = strlen(input_hex_env);
        size_t bytes = 0;
        for (size_t i = 0; i + 1 < hex_len && bytes < sizeof(probe_input_hex);
             i += 2) {
            unsigned int byte = 0;
            if (sscanf(input_hex_env + i, "%2x", &byte) != 1) break;
            probe_input_hex[bytes++] = (uint8_t)byte;
        }
        input = (const char*)probe_input_hex;
        input_length = (ULONG)bytes;
        fprintf(stderr, "[POST_DRIVER_DEVICE_INPUT_HEX] bytes=%zu\n", bytes);
    }
    uint8_t output[4096];
    memset(output, 0xCC, sizeof(output));
    ULONG output_length = 256;
    const char* output_len_env = getenv("LWK_POST_DRIVER_PROBE_OUTPUT_LEN");
    if (output_len_env && *output_len_env) {
        unsigned long parsed = strtoul(output_len_env, NULL, 0);
        if (parsed > 0 && parsed <= sizeof(output))
            output_length = (ULONG)parsed;
    }

    uint64_t device_guest = (uint64_t)(uintptr_t)live->DeviceObject;
    if (!device_guest && device_count() > 0)
        device_guest = device_get_guest_address(device_at(0));
    if (!device_guest) {
        fprintf(stderr, "[POST_DRIVER_DEVICE_IOCTL] no device object\n");
        return;
    }
    PDEVICE_OBJECT host_device = NULL;
    for (size_t i = 0; i < device_count(); ++i) {
        PDEVICE_OBJECT candidate = device_at(i);
        if (candidate && device_get_guest_address(candidate) == device_guest) {
            host_device = candidate;
            break;
        }
    }
    if (!host_device && device_count() > 0) host_device = device_at(0);

    POST_DRIVER_PROBE_PROCESS process_context;
    const char* process_env = getenv("LWK_POST_DRIVER_PROBE_PROCESS");
    const char* process_name =
        (process_env && *process_env) ? process_env : "vgc.exe";
    uint64_t probe_process =
        post_driver_bind_probe_process(process_name, &process_context);
    uint8_t saved_ring_slot[0x20];
    uint64_t probe_ring_slot = 0;
    if (probe_process)
        (void)post_driver_probe_ring_add_process(
            process_name, probe_process, saved_ring_slot,
            &probe_ring_slot);

    LWK_GUEST_OBJECT file_object = {0};
    uint64_t file_object_guest = 0;
    const char* fileobj_env = getenv("LWK_POST_DRIVER_PROBE_FILEOBJECT");
    if (host_device &&
        device_file_object_create(host_device, &file_object) ==
            STATUS_SUCCESS) {
        file_object_guest = file_object.guest_va;
        post_driver_log_device_file_object("created", file_object_guest);
    } else if (fileobj_env && *fileobj_env) {
        file_object_guest = strtoull(fileobj_env, NULL, 0);
    }

    ULONG create_options = 0x20; /* FILE_SYNCHRONOUS_IO_NONALERT */
    const char* options_env = getenv("LWK_POST_DRIVER_PROBE_CREATE_OPTIONS");
    if (options_env && *options_env)
        create_options = (ULONG)strtoul(options_env, NULL, 0);
    int no_create = getenv("LWK_POST_DRIVER_PROBE_NO_CREATE") &&
                    *getenv("LWK_POST_DRIVER_PROBE_NO_CREATE");
    int do_close = getenv("LWK_POST_DRIVER_PROBE_CLOSE") &&
                   *getenv("LWK_POST_DRIVER_PROBE_CLOSE");

    NTSTATUS open_status = STATUS_SUCCESS;
    int ran_open = 0;
    if (major == IRP_MJ_CREATE ||
        (major == IRP_MJ_DEVICE_CONTROL && !no_create)) {
        open_status = post_driver_dispatch_probe_irp(
            live, device_guest, IRP_MJ_CREATE, 0, input, input_length,
            output, output_length, file_object_guest, create_options,
            "open");
        ran_open = 1;
        post_driver_log_device_file_object("after-create", file_object_guest);
    }
    if (major != IRP_MJ_CREATE) {
        if (major == IRP_MJ_DEVICE_CONTROL) {
            (void)post_driver_dispatch_probe_irp(
                live, device_guest, major, code, input, input_length,
                output, output_length, file_object_guest,
                create_options, "ioctl");
        } else {
            (void)post_driver_dispatch_probe_irp(
                live, device_guest, major, code, input, input_length,
                output, output_length, file_object_guest,
                create_options, "major");
        }
        post_driver_log_device_file_object("after-major", file_object_guest);
        if (major != IRP_MJ_CLOSE && do_close) {
            (void)post_driver_dispatch_probe_irp(
                live, device_guest, IRP_MJ_CLOSE, 0, input, input_length,
                output, output_length, file_object_guest,
                create_options, "close");
            post_driver_log_device_file_object("after-close",
                                               file_object_guest);
        }
    }
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_PROBE_SUMMARY] process=%s open_ran=%d"
            " open_status=0x%08X file_object=0x%016" PRIX64 "\n",
            process_name, ran_open, (unsigned)open_status, file_object_guest);

    post_driver_probe_ring_remove_process(probe_ring_slot, saved_ring_slot);
    post_driver_restore_probe_process(&process_context);
    if (file_object.guest_va)
        device_file_object_destroy(&file_object);
}

void post_driver_probe_lifecycle(void) {
    const char* shutdown_env = getenv("LWK_POST_DRIVER_PROBE_SHUTDOWN");
    const char* unload_env = getenv("LWK_POST_DRIVER_PROBE_UNLOAD");
    int do_shutdown = shutdown_env && *shutdown_env;
    int do_unload = unload_env && *unload_env;
    if (!do_shutdown && !do_unload) return;
    if (!g_driver_object_host) {
        fprintf(stderr, "[POST_DRIVER_LIFECYCLE] no live DriverObject\n");
        return;
    }
    DRIVER_RUNTIME runtime;
    memset(&runtime, 0, sizeof(runtime));
    runtime.Loaded = 1;
    runtime.DriverObjectHost = (PDRIVER_OBJECT)(uintptr_t)g_driver_object_host;
    runtime.DriverObjectGuest = g_driver_object_guest;
    runtime.DeviceObject = device_count() ? device_at(0) : NULL;
    runtime.DeviceObjectGuest = runtime.DeviceObject
        ? device_get_guest_address(runtime.DeviceObject) : 0;

    if (do_shutdown) {
        NTSTATUS shutdown_status = driver_runtime_shutdown(&runtime);
        fprintf(stderr,
                "[POST_DRIVER_LIFECYCLE] shutdown=0x%08X"
                " stage=0x%08X valid=%d notifications=%zu\n",
                (unsigned)shutdown_status,
                (unsigned)runtime.Stages.ShutdownStatus,
                runtime.Stages.ShutdownStatusValid,
                device_shutdown_notification_count());
    }
    if (do_unload) {
        driver_runtime_unload(&runtime);
        fprintf(stderr,
                "[POST_DRIVER_LIFECYCLE] unload loaded=%d device=%p"
                " stage=0x%08X valid=%d devices=%zu shutdown_notifications=%zu\n",
                runtime.Loaded, (void*)runtime.DeviceObject,
                (unsigned)runtime.Stages.ShutdownStatus,
                runtime.Stages.ShutdownStatusValid,
                device_count(), device_shutdown_notification_count());
    }
}

#ifndef _WIN32
static int post_driver_bind_explicit_process(uint64_t process,
                                             POST_DRIVER_PROBE_PROCESS* context) {
    memset(context, 0, sizeof(*context));
    if (!process) return 0;
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    context->saved_thread_process = thread->guest_process_va;
    context->kthread_va = thread->guest_kthread_va;
    context->probe_process = process;
    if (context->kthread_va) {
        context->saved_kthread_process = post_driver_read_u64(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET);
        context->saved_kthread_apc_process = post_driver_read_u64(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET);
        (void)post_driver_write_guest(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET,
            &process, sizeof(process));
        (void)post_driver_write_guest(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET,
            &process, sizeof(process));
        context->kthread_modified = 1;
    }
    thread->guest_process_va = process;
    context->bound = 1;
    return 1;
}

#define POST_DRIVER_IPC_HANDLE_SLOTS 64

typedef struct {
    uint64_t handle;
    LWK_GUEST_OBJECT file_object;
    uint64_t file_object_guest;
} POST_DRIVER_IPC_FILE;

typedef struct {
    PDRIVER_OBJECT live;
    PDEVICE_OBJECT host_device;
    uint64_t device_guest;
    uint64_t next_handle;
    POST_DRIVER_IPC_FILE files[POST_DRIVER_IPC_HANDLE_SLOTS];
} POST_DRIVER_IPC_CONTEXT;

static POST_DRIVER_IPC_FILE* post_driver_ipc_find_file(
    POST_DRIVER_IPC_CONTEXT* ctx, uint64_t handle) {
    if (!handle) return NULL;
    for (size_t i = 0; i < POST_DRIVER_IPC_HANDLE_SLOTS; ++i) {
        if (ctx->files[i].handle == handle) return &ctx->files[i];
    }
    return NULL;
}

static POST_DRIVER_IPC_FILE* post_driver_ipc_alloc_file(
    POST_DRIVER_IPC_CONTEXT* ctx, uint64_t* handle_out) {
    for (size_t i = 0; i < POST_DRIVER_IPC_HANDLE_SLOTS; ++i) {
        if (ctx->files[i].handle) continue;
        uint64_t handle = 0;
        for (size_t attempt = 0; attempt < POST_DRIVER_IPC_HANDLE_SLOTS;
             ++attempt) {
            uint64_t candidate = ++ctx->next_handle;
            if (candidate && !post_driver_ipc_find_file(ctx, candidate)) {
                handle = candidate;
                break;
            }
        }
        if (!handle) return NULL;
        memset(&ctx->files[i], 0, sizeof(ctx->files[i]));
        ctx->files[i].handle = handle;
        *handle_out = handle;
        return &ctx->files[i];
    }
    return NULL;
}

static void post_driver_ipc_destroy_files(POST_DRIVER_IPC_CONTEXT* ctx) {
    for (size_t i = 0; i < POST_DRIVER_IPC_HANDLE_SLOTS; ++i) {
        if (ctx->files[i].file_object.guest_va)
            device_file_object_destroy(&ctx->files[i].file_object);
        memset(&ctx->files[i], 0, sizeof(ctx->files[i]));
    }
}

static NTSTATUS post_driver_ipc_dispatch(void* opaque,
                                         const struct lwk_ipc_header* request,
                                         const uint8_t* input, uint8_t* output,
                                         struct lwk_ipc_header* response) {
    POST_DRIVER_IPC_CONTEXT* ctx = (POST_DRIVER_IPC_CONTEXT*)opaque;
    NTSTATUS status = STATUS_SUCCESS;
    switch (request->op) {
        case LWK_IPC_OP_PING:
            return STATUS_SUCCESS;
        case LWK_IPC_OP_OPEN: {
            uint64_t handle = 0;
            POST_DRIVER_IPC_FILE* file =
                post_driver_ipc_alloc_file(ctx, &handle);
            if (!file) return STATUS_INSUFFICIENT_RESOURCES;
            if (device_file_object_create(ctx->host_device,
                                          &file->file_object) !=
                STATUS_SUCCESS) {
                memset(file, 0, sizeof(*file));
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            file->file_object_guest = file->file_object.guest_va;
            status = post_driver_dispatch_probe_irp(
                ctx->live, ctx->device_guest, IRP_MJ_CREATE, 0, NULL, 0,
                NULL, 0, file->file_object_guest, 0x20, "ipc-open");
            if (!NT_SUCCESS(status)) {
                device_file_object_destroy(&file->file_object);
                memset(file, 0, sizeof(*file));
                return status;
            }
            response->handle = handle;
            return status;
        }
        case LWK_IPC_OP_IOCTL: {
            POST_DRIVER_IPC_FILE* file =
                post_driver_ipc_find_file(ctx, request->handle);
            if (!file || !file->file_object_guest)
                return STATUS_INVALID_HANDLE;
            status = post_driver_dispatch_probe_irp(
                ctx->live, ctx->device_guest, IRP_MJ_DEVICE_CONTROL,
                request->code, (const char*)input, request->input_len,
                output, request->output_len, file->file_object_guest, 0x20,
                "ipc-ioctl");
            if (NT_SUCCESS(status)) {
                uint64_t info = g_post_driver_probe_irp_information;
                if (info > request->output_len) {
                    status = STATUS_INFO_LENGTH_MISMATCH;
                } else {
                    response->bytes_returned = (uint32_t)info;
                    response->output_len = (uint32_t)info;
                }
                if (request->code == 0x0022C0D4u && output &&
                    response->output_len >= 9) {
                    const char* ov_path = getenv("LWK_OVERRIDE_D4_FILE");
                    if (ov_path && *ov_path) {
                        FILE* ov = fopen(ov_path, "r");
                        if (ov) {
                            char lines[16][64];
                            size_t nlines = 0;
                            while (nlines < 16 &&
                                   fgets(lines[nlines],
                                         sizeof(lines[nlines]), ov)) {
                                char* c = lines[nlines];
                                while (*c == ' ' || *c == '\t') ++c;
                                if (!*c || *c == '#' || *c == '\n') continue;
                                memmove(lines[nlines], c, strlen(c) + 1);
                                ++nlines;
                            }
                            fclose(ov);
                            static unsigned d4_seq;
                            unsigned seq = d4_seq++;
                            if (nlines) {
                                const char* hex = lines[seq % nlines];
                                if (strncmp(hex, "native", 6) == 0 ||
                                    strncmp(hex, "passthru", 8) == 0) {
                                    fprintf(stderr,
                                            "[D4_OVERRIDE] call=%u line=%u/%zu"
                                            " left-native %02X%02X%02X%02X"
                                            "%02X%02X%02X%02X%02X\n",
                                            seq, seq % nlines, nlines,
                                            output[0], output[1], output[2],
                                            output[3], output[4], output[5],
                                            output[6], output[7], output[8]);
                                } else {
                                    size_t n = 0;
                                    for (size_t i = 0; hex[i] && n < 9;) {
                                        while (hex[i] == ' ' ||
                                               hex[i] == '\t') ++i;
                                        if (!hex[i] || hex[i] == '\n') break;
                                        unsigned int v = 0;
                                        if (sscanf(hex + i, "%2x", &v) != 1)
                                            break;
                                        output[n++] = (uint8_t)v;
                                        i += 2;
                                    }
                                    if (n == 9)
                                        fprintf(stderr,
                                                "[D4_OVERRIDE] call=%u line=%u/%zu"
                                                " applied %02X%02X%02X%02X%02X"
                                                "%02X%02X%02X%02X\n",
                                                seq, seq % nlines, nlines,
                                                output[0], output[1], output[2],
                                                output[3], output[4], output[5],
                                                output[6], output[7], output[8]);
                                }
                            }
                        }
                    }
                }
            }
            return status;
        }
        case LWK_IPC_OP_CLOSE: {
            POST_DRIVER_IPC_FILE* file =
                post_driver_ipc_find_file(ctx, request->handle);
            if (!file || !file->file_object_guest)
                return STATUS_INVALID_HANDLE;
            status = post_driver_dispatch_probe_irp(
                ctx->live, ctx->device_guest, IRP_MJ_CLOSE, 0, NULL, 0,
                NULL, 0, file->file_object_guest, 0x20, "ipc-close");
            device_file_object_destroy(&file->file_object);
            memset(file, 0, sizeof(*file));
            return status;
        }
        default:
            return LWK_NT_NOT_IMPLEMENTED;
    }
}

void post_driver_ipc_server(void) {
    const char* path = getenv("LWK_POST_DRIVER_IPC_SOCKET");
    if (!path || !*path) return;
    if (!g_driver_object_host) {
        fprintf(stderr, "[POST_DRIVER_IPC] no live DriverObject\n");
        return;
    }
    PDRIVER_OBJECT live = (PDRIVER_OBJECT)(uintptr_t)g_driver_object_host;
    uint64_t device_guest = (uint64_t)(uintptr_t)live->DeviceObject;
    if (!device_guest && device_count() > 0)
        device_guest = device_get_guest_address(device_at(0));
    PDEVICE_OBJECT host_device = NULL;
    for (size_t i = 0; i < device_count(); ++i) {
        PDEVICE_OBJECT candidate = device_at(i);
        if (candidate && device_get_guest_address(candidate) == device_guest) {
            host_device = candidate;
            break;
        }
    }
    if (!host_device && device_count() > 0) host_device = device_at(0);
    if (!host_device || !device_guest) {
        fprintf(stderr, "[POST_DRIVER_IPC] no device object\n");
        return;
    }

    /* Model vgc.exe process/load notifications through the driver's real
     * registered callbacks; the classifier/insert path fills B36E8 naturally. */
    if (!g_post_driver_vgc_process) post_driver_invoke_callbacks();
    uint64_t vgc_process = g_post_driver_vgc_process;
    post_driver_log_scan_ring("ipc-setup");
    if (!vgc_process) {
        fprintf(stderr, "[POST_DRIVER_IPC] no vgc process model\n");
        return;
    }
    POST_DRIVER_PROBE_PROCESS process_context;
    post_driver_bind_explicit_process(vgc_process, &process_context);
    fprintf(stderr,
            "[POST_DRIVER_IPC_SETUP] path=%s device=%s guest=0x%016" PRIX64
            " process=0x%016" PRIX64 "\n", path,
            device_get_name(host_device) ? device_get_name(host_device) : "?",
            device_guest, vgc_process);

    int listen_fd = lwk_ipc_create_listener(path, 0666, 8);
    if (listen_fd < 0) {
        fprintf(stderr, "[POST_DRIVER_IPC] socket setup failed errno=%d\n", errno);
        post_driver_restore_probe_process(&process_context);
        return;
    }
    unsigned long max_requests = 0;
    const char* max_env = getenv("LWK_POST_DRIVER_IPC_MAX_REQUESTS");
    if (max_env && *max_env) max_requests = strtoul(max_env, NULL, 0);
    if (getenv("LWK_TEST_ZERO_E1368")) {
        uint32_t before = post_driver_read_u32(UINT64_C(0x1401E1368));
        uint32_t zero = 0;
        post_driver_write_guest(UINT64_C(0x1401E1368), &zero, sizeof(zero));
        fprintf(stderr, "[TEST_ZERO_E1368] before=0x%08X after=0x%08X\n",
                before, post_driver_read_u32(UINT64_C(0x1401E1368)));
    }
    {
        const char* clear_env = getenv("LWK_TEST_CLEAR_E1368_MASK");
        if (clear_env && *clear_env) {
            uint32_t before = post_driver_read_u32(UINT64_C(0x1401E1368));
            uint32_t mask = (uint32_t)strtoul(clear_env, NULL, 0);
            uint32_t after = before & ~mask;
            post_driver_write_guest(UINT64_C(0x1401E1368), &after, sizeof(after));
            fprintf(stderr,
                    "[TEST_CLEAR_E1368_MASK] before=0x%08X mask=0x%08X after=0x%08X\n",
                    before, mask, post_driver_read_u32(UINT64_C(0x1401E1368)));
        }
    }
    if (getenv("LWK_POST_DRIVER_DIAG_BITMASK"))
        fprintf(stderr, "[POST_DRIVER_BITMASK] E1368=0x%08X E136C=0x%08X"
                        " chk=%08X,%08X,%08X,%08X,%08X state=%08X/%08X\n",
                post_driver_read_u32(UINT64_C(0x1401E1368)),
                post_driver_read_u32(UINT64_C(0x1401E136C)),
                post_driver_read_u32(UINT64_C(0x1401BCB70)),
                post_driver_read_u32(UINT64_C(0x1401BCB74)),
                post_driver_read_u32(UINT64_C(0x1401BCB78)),
                post_driver_read_u32(UINT64_C(0x1401BCB84)),
                post_driver_read_u32(UINT64_C(0x1401BCB88)),
                post_driver_read_u32(UINT64_C(0x1401E1CC4)),
                post_driver_read_u32(UINT64_C(0x1401E1CC8)));
    fprintf(stderr, "[POST_DRIVER_IPC_LISTEN] path=%s max_requests=%lu\n",
            path, max_requests);
    fflush(stderr);

    POST_DRIVER_IPC_CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.live = live;
    ctx.host_device = host_device;
    ctx.device_guest = device_guest;
    unsigned long served = 0;
    (void)lwk_ipc_serve_listener(listen_fd, post_driver_ipc_dispatch, &ctx,
                                 max_requests, NULL, &served);
    close(listen_fd);
    unlink(path);
    post_driver_ipc_destroy_files(&ctx);
    post_driver_restore_probe_process(&process_context);
    fprintf(stderr, "[POST_DRIVER_IPC_DONE] served=%lu\n", served);
}
#endif

/* Post-DriverEntry phase.  The product runtime schedules queued worker
 * threads after a successful DriverEntry by default (one canonical round);
 * LWK_SCHEDULE_SYSTEM_THREAD=0 keeps the old gate-only behavior for tests and
 * LWK_POST_DRIVER_ROUNDS overrides the round count. */
void run_post_driver_phase(NTSTATUS status) {
    const char* mode = getenv("LWK_SCHEDULE_SYSTEM_THREAD");
    if (mode && strcmp(mode, "0") == 0) return;
    if (!mode || !*mode) mode = "1";
    if (!NT_SUCCESS(status)) {
        fprintf(stderr, "[POST_DRIVER_PHASE_SKIP] status=0x%08X non-success\n",
                (unsigned)status);
        return;
    }
    if (lwk_scheduler_pending() == 0) {
        fprintf(stderr, "[POST_DRIVER_PHASE_SKIP] no pending threads\n");
        return;
    }
    const char* rounds_env = getenv("LWK_POST_DRIVER_ROUNDS");
    unsigned rounds = 1;
    if (rounds_env && *rounds_env) {
        unsigned long parsed = strtoul(rounds_env, NULL, 0);
        if (parsed <= 1000) rounds = (unsigned)parsed;
    }
    fprintf(stderr,
            "[POST_DRIVER_PHASE_START] status=0x%08X mode=%s pending=%zu"
            " threads=%zu rounds=%u\n",
            (unsigned)status, mode, lwk_scheduler_pending(),
            lwk_process_registry_thread_count(), rounds);
    lwk_runtime_post_driver_defer_start_bp();
    /* System-thread stacks are created during DriverEntry (PsCreateSystemThread
     * enqueues above).  A watchpoint requested on such a stack slot could not
     * translate when the early arm ran before that allocation existed; retry
     * here once the thread-stack regions are registered. */
    if (g_hwwrite_ea && g_hwwrite_armed != 1 && g_hwwrite_fd < 0) {
        release_cpuid_hwbp();
        g_hwwrite_armed = install_hwwrite_watchpoint(g_hwwrite_ea) == 0 ? 1 : 0;
        fprintf(stderr, "[HWWRITE_POST_DRIVER_ARM] ea=0x%016" PRIXPTR
                        " armed=%d\n", g_hwwrite_ea, g_hwwrite_armed);
    }
    const char* trace_loops_env = getenv("LWK_POST_DRIVER_TRACE_LOOPS");
    int trace_loops = trace_loops_env && *trace_loops_env &&
                      strcmp(trace_loops_env, "0") != 0;
    const char* queue_probe_env = getenv("LWK_POST_DRIVER_PROBE_QUEUE");
    int queue_probe = queue_probe_env && *queue_probe_env &&
                      strcmp(queue_probe_env, "0") != 0;
    const char* ring_inject_env = getenv("LWK_POST_DRIVER_INJECT_RING");
    int ring_inject = ring_inject_env && *ring_inject_env &&
                      strcmp(ring_inject_env, "0") != 0;
    const RUNTIME_TRAP_STATE* trap_before = runtime_trap_get_state();
    uint64_t trap_hits_before = trap_before ? trap_before->HitCount : 0;
    post_driver_phase_log("before");
    if (trace_loops) post_driver_lbr_snapshot("before");
    const char* dump_env = getenv("LWK_POST_DRIVER_DUMP_RANGE");
    if (dump_env && *dump_env) {
        char range_buf[256];
        strncpy(range_buf, dump_env, sizeof(range_buf) - 1);
        range_buf[sizeof(range_buf) - 1] = '\0';
        char* second = strchr(range_buf, ':');
        char* third = second ? strchr(second + 1, ':') : NULL;
        if (second && third) {
            *second = '\0';
            *third = '\0';
            uint64_t dump_va = strtoull(range_buf, NULL, 0);
            size_t dump_len = (size_t)strtoull(second + 1, NULL, 0);
            const char* dump_path = third + 1;
            uint8_t* dump_buf = dump_len ? malloc(dump_len) : NULL;
            if (dump_buf && lwk_guest_read(dump_va, dump_buf, dump_len) == 0) {
                FILE* dump_fp = fopen(dump_path, "wb");
                if (dump_fp) {
                    size_t wrote = fwrite(dump_buf, 1, dump_len, dump_fp);
                    fclose(dump_fp);
                    fprintf(stderr,
                            "[POST_DRIVER_DUMP_RANGE] va=0x%016" PRIX64
                            " len=0x%zX path=%s wrote=0x%zX\n",
                            dump_va, dump_len, dump_path, wrote);
                } else {
                    fprintf(stderr,
                            "[POST_DRIVER_DUMP_RANGE] open failed path=%s\n",
                            dump_path);
                }
            } else {
                fprintf(stderr,
                        "[POST_DRIVER_DUMP_RANGE] read failed va=0x%016" PRIX64
                        " len=0x%zX\n", dump_va, dump_len);
            }
            free(dump_buf);
        }
    }
    const char* probe_classify_env = getenv("LWK_POST_DRIVER_PROBE_CLASSIFY");
    if (probe_classify_env && *probe_classify_env)
        post_driver_probe_classify();
    const char* invoke_env = getenv("LWK_POST_DRIVER_INVOKE_CALLBACKS");
    if (invoke_env && *invoke_env) {
        post_driver_invoke_callbacks();
        post_driver_phase_log("after-callbacks");
    }
    if (ring_inject) post_driver_inject_scan_ring();
    if (trace_loops) post_driver_lbr_snapshot("after-ring-inject");
    if (queue_probe) post_driver_probe_queue();
    int signal_events[16];
    unsigned signal_round = 0;
    int signal_event_count = 0;
    const char* signal_env = getenv("LWK_POST_DRIVER_SIGNAL_EVENT");
    if (signal_env && *signal_env) {
        const char* cursor = signal_env;
        while (*cursor && signal_event_count < 16) {
            char* end = NULL;
            long parsed = strtol(cursor, &end, 0);
            if (end == cursor) break;
            if (parsed >= 0 && parsed <= 5)
                signal_events[signal_event_count++] = (int)parsed;
            cursor = end;
            while (*cursor == ',' || *cursor == ' ' || *cursor == '\t')
                ++cursor;
        }
    }
    const char* signal_round_env = getenv("LWK_POST_DRIVER_EVENT_ROUND");
    if (signal_round_env && *signal_round_env) {
        unsigned long parsed = strtoul(signal_round_env, NULL, 0);
        if (parsed < 1000) signal_round = (unsigned)parsed;
    }
    int signaled_count = 0;
    unsigned ran_total = 0;
    for (unsigned round = 0; round < rounds; ++round) {
        size_t ran = lwk_scheduler_run();
        ran_total += (unsigned)ran;
        fprintf(stderr,
                "[POST_DRIVER_ROUND] index=%u ran=%zu pending=%zu"
                " ran_total=%u\n",
                round, ran, lwk_scheduler_pending(), ran_total);
        post_driver_phase_log("round");
        if (trace_loops) {
            char phase_buf[32];
            snprintf(phase_buf, sizeof(phase_buf), "round%u", round);
            post_driver_lbr_snapshot(phase_buf);
            post_driver_log_scan_ring(phase_buf);
        }
        while (signaled_count < signal_event_count &&
               round >= signal_round + (unsigned)signaled_count) {
            post_driver_signal_monitor_event(
                signal_events[signaled_count++]);
        }
        if (ran == 0) break;
        if (lwk_scheduler_pending() == 0) break;
    }
    if (trace_loops) post_driver_lbr_snapshot("after");
    if (queue_probe) post_driver_queue_probe_summary();
    if (trace_loops || ring_inject || queue_probe) {
        const RUNTIME_TRAP_STATE* trap = runtime_trap_get_state();
        uint64_t hits = trap ? trap->HitCount : 0;
        fprintf(stderr,
                "[POST_DRIVER_TRAP_STATE] phase=after hit=%d name=%s"
                " hit_count=%" PRIu64 " delta=%" PRIu64
                " arg0=0x%016" PRIX64 " arg1=0x%016" PRIX64 "\n",
                trap ? trap->Hit : 0,
                trap && trap->Name ? trap->Name : "<none>",
                hits, hits >= trap_hits_before ? hits - trap_hits_before : 0,
                trap ? trap->Args[0] : 0, trap ? trap->Args[1] : 0);
    }
    if (invoke_env && *invoke_env) post_driver_find_pointer(
        "after-rounds", UINT64_C(0xFFFF9000002AE000));
    post_driver_log_scan_ring("after-rounds");
    for (int i = 0; i < signal_event_count; ++i)
        post_driver_log_monitor_event("final", signal_events[i]);
    size_t count = lwk_process_registry_thread_count();
    for (size_t i = 0; i < count; ++i) {
        LWK_THREAD_RECORD record;
        if (lwk_process_registry_get_thread_at(i, &record) != 0) continue;
        fprintf(stderr,
                "[POST_DRIVER_THREAD] index=%zu start=0x%016" PRIX64
                " context=0x%016" PRIX64 " ethread=0x%016" PRIX64
                " state=%d\n",
                i, (uint64_t)(uintptr_t)record.start_routine,
                (uint64_t)(uintptr_t)record.start_context,
                record.guest_ethread, (int)record.state);
    }
    post_driver_phase_log("after");
    fprintf(stderr,
            "[POST_DRIVER_PHASE_END] ran_total=%u pending=%zu threads=%zu\n",
            ran_total, lwk_scheduler_pending(), count);
}




static void lwk_runtime_post_driver_defer_start_bp(void) {
    if (!g_start_bp.installed && g_trace_start_address &&
        !g_trace_active && g_single_step_disabled == 0) {
        const char* defer_start = getenv("LWK_DEFER_START_BP");
        if (defer_start && *defer_start && strcmp(defer_start, "0") != 0) {
            int bp_rc = install_breakpoint(&g_start_bp, g_trace_start_address);
            fprintf(stderr, "[DEFERRED_START_BP] rip=0x%016" PRIXPTR
                            " installed=%d\n", g_trace_start_address,
                    bp_rc == 0 ? 1 : 0);
        }
    }
}

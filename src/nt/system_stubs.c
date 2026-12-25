#include "nt/system_stubs.h"
#include "pe/pe_format.h"
#include "pe/pe_loader.h"
#include "nt/guest_module_registry.h"
#include "nt/amd64_unwind.h"
#include "nt/determinism.h"
#include "runtime/scheduler.h"
#include "runtime/address_space.h"
#include "runtime/guest_resources.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/object_manager.h"
#include "nt/fs_core.h"
#include "nt/file_names.h"
#include "nt/data_exports.h"
#include "nt/trace_ring.h"
#include "nt/process_registry.h"
#include "nt/thread_environment.h"
#include "nt/sync_stubs.h"
#include "nt/guest_ptr.h"
#include "nt/kernel_execution_context.h"
#include "nt/kernel_profile.h"
#include "nt/kernel_callbacks.h"
#include "driver/driver_entry_env.h"
#include "nt/page_table.h"
#include "nt/page_provider.h"
#include "nt/pool_stubs.h"
#include "nt/kuser_shared_data.h"
#include "trace/trace_dfg.h"
#include "driver/log.h"

extern int g_dfg_enabled;
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <stdio.h>
#include <inttypes.h>
#ifndef _WIN32
#include <dirent.h>
#endif

#define LWK_NT_MAJOR_VERSION 10
#define LWK_NT_MINOR_VERSION 0
#define LWK_NT_BUILD_NUMBER  19045
#define LWK_PROCESSOR_COUNT  4
#define LWK_PAGE_SIZE        4096

#define EPOCH_OFFSET_SECONDS 11644473600ULL
#define NS100_PER_SEC        10000000ULL

static int g_zqsi_call_count = 0;
static int64_t g_boot_time;

/* Deterministic process table matching Kernemul's seeded PsActiveProcessHead
 * (System + 40 dummy user processes).  PIDs start at 4 and advance by 4. */
#define LWK_MODEL_PROCESS_COUNT 41
static LWK_GUEST_OBJECT g_model_thread_objects[16];
static uint64_t g_model_thread_ids[16];
static uint64_t g_model_thread_processes[16];
static const char* const g_model_process_names[LWK_MODEL_PROCESS_COUNT] = {
    "System", "Registry", "smss.exe", "csrss.exe", "wininit.exe",
    "csrss.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "svchost.exe", "svchost.exe", "svchost.exe",
    "svchost.exe", "svchost.exe", "svchost.exe", "svchost.exe",
    "fontdrvhost.ex", "fontdrvhost.ex", "dwm.exe", "svchost.exe",
    "svchost.exe", "svchost.exe", "svchost.exe", "svchost.exe",
    "svchost.exe", "svchost.exe", "WmiPrvSE.exe", "spoolsv.exe",
    "MsMpEng.exe", "NisSrv.exe", "SearchIndexer.", "explorer.exe",
    "RuntimeBroker.", "sihost.exe", "taskhostw.exe", "ctfmon.exe",
    "conhost.exe", "dllhost.exe", "SearchHost.exe", "StartMenuExper"
};

static const char* lwk_model_process_name(size_t index) {
    if (index >= LWK_MODEL_PROCESS_COUNT) return "";
    const char* override = getenv("LWK_MODEL_PROCESS_OVERRIDE");
    if (override && *override && index == LWK_MODEL_PROCESS_COUNT - 1)
        return override;
    /* Default Windows minimal workload models the Vanguard usermode client
     * in the last process slot (PID 164); LWK_MODEL_PROCESS_OVERRIDE can
     * replace it for other targets. */
    if (index == LWK_MODEL_PROCESS_COUNT - 1)
        return "vgc.exe";
    return g_model_process_names[index];
}

static LWK_GUEST_OBJECT g_model_process_objects[LWK_MODEL_PROCESS_COUNT];
static int g_model_process_attempted[LWK_MODEL_PROCESS_COUNT];

#define LWK_MODEL_IMAGE_PATH_MAX 256
typedef struct {
    uint64_t process_va;
    char path[192];
} LWK_MODEL_IMAGE_PATH_ENTRY;
static LWK_MODEL_IMAGE_PATH_ENTRY
    g_model_image_paths[LWK_MODEL_IMAGE_PATH_MAX];

void lwk_model_register_process_image_path(uint64_t process,
                                           const char* basename) {
    if (!process || !basename || !*basename) return;
    char full_path[192];
    int written = snprintf(
        full_path, sizeof(full_path),
        "\\Device\\HarddiskVolume1\\Windows\\System32\\%s", basename);
    if (written <= 0 || (size_t)written >= sizeof(full_path)) return;
    for (size_t i = 0; i < LWK_MODEL_IMAGE_PATH_MAX; ++i) {
        if (g_model_image_paths[i].process_va == process) {
            strncpy(g_model_image_paths[i].path, full_path,
                    sizeof(g_model_image_paths[i].path) - 1);
            g_model_image_paths[i].path[
                sizeof(g_model_image_paths[i].path) - 1] = '\0';
            return;
        }
        if (!g_model_image_paths[i].process_va) {
            g_model_image_paths[i].process_va = process;
            strncpy(g_model_image_paths[i].path, full_path,
                    sizeof(g_model_image_paths[i].path) - 1);
            g_model_image_paths[i].path[
                sizeof(g_model_image_paths[i].path) - 1] = '\0';
            return;
        }
    }
}

static const char* lwk_model_process_image_path(uint64_t process) {
    if (!process) return NULL;
    for (size_t i = 0; i < LWK_MODEL_IMAGE_PATH_MAX; ++i)
        if (g_model_image_paths[i].process_va == process)
            return g_model_image_paths[i].path;
    return NULL;
}

static uint64_t lwk_model_process_id(size_t index) {
    return (uint64_t)(index + 1) * 4u;
}

static uint64_t lwk_model_process_eprocess(size_t index) {
    if (index >= LWK_MODEL_PROCESS_COUNT) return 0;
    if (!g_model_process_attempted[index]) {
        g_model_process_attempted[index] = 1;
        char label[64];
        snprintf(label, sizeof(label), "Process.EPROCESS.%s",
                 lwk_model_process_name(index));
        if (lwk_guest_kernel_alloc_paged(LWK_PAGE_SIZE, LWK_PAGE_SIZE,
                                         label,
                                         &g_model_process_objects[index]) != 0)
            return 0;
        uint8_t* host = (uint8_t*)g_model_process_objects[index].host_ptr;
        uint64_t pid = lwk_model_process_id(index);
        uint64_t dtb = UINT64_C(0x100000000);
        uint32_t active_threads = 1;
        memcpy(host + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET, &pid, 8);
        memcpy(host + LWK_CONTEXT_EPROCESS_DIRECTORY_TABLE_BASE_OFFSET, &dtb, 8);
        const char* name = lwk_model_process_name(index);
        size_t len = strlen(name);
        if (len > 15) len = 15;
        memcpy(host + LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET, name, len);
        memcpy(host + LWK_CONTEXT_EPROCESS_ACTIVE_THREADS_OFFSET,
               &active_threads, sizeof(active_threads));
        host[0x90] = 8; /* EPROCESS.BasePriority */
    }
    return g_model_process_objects[index].guest_va;
}

static uint64_t lwk_model_thread_ethread(uint64_t tid, uint64_t process_va) {
    for (size_t i = 0; i < 16; ++i)
        if (g_model_thread_objects[i].guest_va &&
            g_model_thread_ids[i] == tid)
            return g_model_thread_objects[i].guest_va;
    if (!process_va) process_va = lwk_model_process_eprocess(2); /* pid 12 */
    for (size_t i = 0; i < 16; ++i) {
        if (g_model_thread_objects[i].guest_va) continue;
        if (lwk_guest_kernel_alloc_paged(LWK_PAGE_SIZE, LWK_PAGE_SIZE,
                                         "Thread.ETHREAD",
                                         &g_model_thread_objects[i]) != 0)
            return 0;
        g_model_thread_ids[i] = tid;
        g_model_thread_processes[i] = process_va;
        uint8_t* host = (uint8_t*)g_model_thread_objects[i].host_ptr;
        memcpy(host + 0x220, &process_va, sizeof(process_va));
        host[0x233] = 8; /* KTHREAD.BasePriority */
        host[0x285] = 0; /* KTHREAD.Saturation */
        uint64_t pid = 12;
        memcpy(host + 0x508, &pid, sizeof(pid));
        memcpy(host + 0x510, &tid, sizeof(tid));
        return g_model_thread_objects[i].guest_va;
    }
    return 0;
}

static int lwk_model_write_guest(uint64_t guest, const void* data, size_t len) {
    if (!len) return 1;
    if (!guest || !data) return 0;
    uint64_t cur = guest;
    const uint8_t* src = (const uint8_t*)data;
    size_t remaining = len;
    while (remaining) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            cur, remaining, GUEST_ACCESS_WRITE);
        if (!tr.host_ptr) {
            tr = runtime_guest_to_host(cur, 1, GUEST_ACCESS_WRITE);
            if (!tr.host_ptr) return 0;
        }
        size_t chunk = tr.available_bytes ? tr.available_bytes : remaining;
        if (chunk > remaining) chunk = remaining;
        memcpy(tr.host_ptr, src, chunk);
        cur += chunk;
        src += chunk;
        remaining -= chunk;
    }
    return 1;
}

#define LWK_HOST_PROCESS_MAX 256
typedef struct {
    int in_use;
    int notified;
    uint64_t pid;
    uint64_t host_pid;
    uint64_t host_start_time;
    uint64_t process_va;
    uint64_t image_va;
    uint64_t session_va;
    LWK_GUEST_OBJECT notify_info_object;
} LWK_HOST_PROCESS_MODEL;

static LWK_HOST_PROCESS_MODEL g_host_processes[LWK_HOST_PROCESS_MAX];
static int g_host_process_notify_busy = 0;

static const char* lwk_host_process_image_name(void) {
    const char* env = getenv("LWK_HOST_PROCESS_IMAGE_NAME");
    if (env && *env) return env;
    return "VALORANT-Win64-Shipping.exe";
}

static int lwk_pid_cmdline_matches(uint64_t pid, const char* image_name) {
    if (!image_name || !*image_name) return 0;
    const char* base = strrchr(image_name, '\\');
    if (!base) base = strrchr(image_name, '/');
    base = base ? base + 1 : image_name;
#ifdef _WIN32
    (void)pid;
    (void)base;
    return 1;
#else
    char path[64];
    snprintf(path, sizeof(path), "/proc/%llu/cmdline",
             (unsigned long long)pid);
    FILE* fp = fopen(path, "rb");
    if (!fp) return 0;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    size_t i = 0;
    while (i < n) {
        size_t len = strlen(buf + i);
        if (len && strstr(buf + i, base)) return 1;
        i += len + 1;
    }
    return 0;
#endif
}

#ifndef _WIN32
static int lwk_proc_start_time(uint64_t pid, uint64_t* start_out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%llu/stat",
             (unsigned long long)pid);
    FILE* fp = fopen(path, "rb");
    if (!fp) return 0;
    char buf[1024];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    char* rp = strrchr(buf, ')');
    if (!rp) return 0;
    char* p = rp + 1;
    /* Fields after comm start at field 3 (state); starttime is field 22. */
    for (int field = 3; field < 22; ++field) {
        while (*p == ' ') ++p;
        while (*p && *p != ' ') ++p;
        if (!*p) return 0;
    }
    while (*p == ' ') ++p;
    if (!*p) return 0;
    unsigned long long v = strtoull(p, NULL, 10);
    if (start_out) *start_out = (uint64_t)v;
    return 1;
}
#endif

static int lwk_host_process_find_live(const char* image_name,
                                      uint64_t* host_pid_out,
                                      uint64_t* start_time_out) {
#ifdef _WIN32
    (void)image_name;
    if (host_pid_out) *host_pid_out = 0;
    if (start_time_out) *start_time_out = 0;
    return 1;
#else
    if (host_pid_out) *host_pid_out = 0;
    if (start_time_out) *start_time_out = 0;
    if (!image_name || !*image_name) return 0;
    DIR* dir = opendir("/proc");
    if (!dir) return 0;
    int found = 0;
    struct dirent* ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        uint64_t pid = strtoull(ent->d_name, NULL, 10);
        if (!lwk_pid_cmdline_matches(pid, image_name)) continue;
        uint64_t start = 0;
        if (!lwk_proc_start_time(pid, &start)) continue;
        if (host_pid_out) *host_pid_out = pid;
        if (start_time_out) *start_time_out = start;
        found = 1;
        break;
    }
    closedir(dir);
    return found;
#endif
}

static void lwk_host_process_fill_image(uint64_t image_va) {
    if (!image_va) return;
    uint8_t img[LWK_PAGE_SIZE];
    memset(img, 0, sizeof(img));
    static const uint8_t dos[0x20] = {
        'M','Z',0x90,0x00,0x03,0x00,0x00,0x00,
        0x04,0x00,0x00,0x00,0xff,0xff,'R','I',
        'O','T',0x00,0x00,0x07,0x14,0x03,0xba,
        0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };
    memcpy(img, dos, sizeof(dos));
    uint32_t pe_off = 0x80;
    memcpy(img + 0x3c, &pe_off, sizeof(pe_off));
    static const uint8_t pe_sig[4] = { 'P', 'E', 0, 0 };
    memcpy(img + pe_off, pe_sig, sizeof(pe_sig));
    (void)lwk_model_write_guest(image_va, img, sizeof(img));
}

static LWK_HOST_PROCESS_MODEL* lwk_host_process_find(uint64_t pid) {
    for (size_t i = 0; i < LWK_HOST_PROCESS_MAX; ++i)
        if (g_host_processes[i].in_use && g_host_processes[i].pid == pid)
            return &g_host_processes[i];
    return NULL;
}

static int lwk_host_process_slot_alive(const LWK_HOST_PROCESS_MODEL* slot) {
    if (!slot || !slot->in_use) return 0;
#ifdef _WIN32
    return 1;
#else
    if (!slot->host_pid) return 0;
    uint64_t start = 0;
    if (!lwk_proc_start_time(slot->host_pid, &start)) return 0;
    if (!lwk_pid_cmdline_matches(slot->host_pid,
                                 lwk_host_process_image_name()))
        return 0;
    return start == slot->host_start_time;
#endif
}

static void lwk_host_process_sweep(void) {
    if (g_host_process_notify_busy) return;
    for (size_t i = 0; i < LWK_HOST_PROCESS_MAX; ++i) {
        LWK_HOST_PROCESS_MODEL* slot = &g_host_processes[i];
        if (!slot->in_use) continue;
        if (lwk_host_process_slot_alive(slot)) continue;
        if (slot->notified && lwk_kernel_callbacks_count(1) > 0) {
            uint64_t result = 0;
            g_host_process_notify_busy = 1;
            int invoked = lwk_kernel_callbacks_invoke_kind(
                1, slot->process_va, slot->pid, 0, 0, &result);
            g_host_process_notify_busy = 0;
            fprintf(stderr,
                    "[HOST_PROCESS_EXIT] pid=%" PRIu64 " process=0x%016"
                    PRIX64 " invoked=%d result=0x%016" PRIX64 "\n",
                    slot->pid, slot->process_va, invoked, result);
        }
        memset(slot, 0, sizeof(*slot));
    }
}

static LWK_HOST_PROCESS_MODEL* lwk_host_process_alloc(uint64_t pid,
                                                      uint64_t host_pid,
                                                      uint64_t host_start) {
    for (size_t i = 0; i < LWK_HOST_PROCESS_MAX; ++i) {
        LWK_HOST_PROCESS_MODEL* slot = &g_host_processes[i];
        if (slot->in_use) continue;
        memset(slot, 0, sizeof(*slot));
        void* process = ExAllocatePoolWithTag(0, LWK_PAGE_SIZE, 0x43524F50u);
        void* image = ExAllocatePoolWithTag(0, LWK_PAGE_SIZE, 0x474D4952u);
        void* session = ExAllocatePoolWithTag(0, 0x20, 0x53534553u);
        if (!process || !image || !session) return NULL;
        slot->process_va = (uint64_t)(uintptr_t)process;
        slot->image_va = (uint64_t)(uintptr_t)image;
        slot->session_va = (uint64_t)(uintptr_t)session;
        slot->host_pid = host_pid;
        slot->host_start_time = host_start;
        uint8_t proc[LWK_PAGE_SIZE];
        memset(proc, 0, sizeof(proc));
        uint8_t zeros[LWK_PAGE_SIZE];
        memset(zeros, 0, sizeof(zeros));
        (void)lwk_model_write_guest(slot->image_va, zeros, sizeof(zeros));
        (void)lwk_model_write_guest(slot->session_va, zeros, 0x20);
        lwk_host_process_fill_image(slot->image_va);
        uint32_t session_id = 1;
        (void)lwk_model_write_guest(slot->session_va + 8, &session_id,
                                    sizeof(session_id));
        uint64_t dtb = UINT64_C(0x100000000);
        uint32_t active_threads = 1;
        uint64_t section_base = slot->image_va;
        uint64_t session_va = slot->session_va;
        const char* name = lwk_host_process_image_name();
        memcpy(proc + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET, &pid, 8);
        memcpy(proc + LWK_CONTEXT_EPROCESS_DIRECTORY_TABLE_BASE_OFFSET,
               &dtb, 8);
        memcpy(proc + LWK_CONTEXT_EPROCESS_SECTION_BASE_ADDRESS_OFFSET,
               &section_base, 8);
        memcpy(proc + LWK_CONTEXT_EPROCESS_ACTIVE_THREADS_OFFSET,
               &active_threads, sizeof(active_threads));
        memcpy(proc + LWK_CONTEXT_EPROCESS_SESSION_OFFSET, &session_va, 8);
        size_t len = strlen(name);
        if (len > 15) len = 15;
        memcpy(proc + LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET, name, len);
        proc[0x90] = 8;
        (void)lwk_model_write_guest(slot->process_va, proc, sizeof(proc));
        lwk_model_register_process_image_path(slot->process_va, name);
        slot->in_use = 1;
        slot->pid = pid;
        fprintf(stderr,
                "[HOST_PROCESS] pid=%" PRIu64 " host_pid=%" PRIu64
                " process=0x%016" PRIX64
                " image=%s session=0x%016" PRIX64 " section=0x%016" PRIX64
                "\n", pid, host_pid, slot->process_va, name, session_va,
                section_base);
        return slot;
    }
    return NULL;
}

static void lwk_host_process_notify_create(LWK_HOST_PROCESS_MODEL* slot) {
    if (!slot || slot->notified) return;
    if (g_host_process_notify_busy) return;
    if (lwk_kernel_callbacks_count(1) == 0) return;
    LWK_GUEST_OBJECT info_obj;
    memset(&info_obj, 0, sizeof(info_obj));
    if (lwk_guest_kernel_alloc(0x100, 8, "PS_CREATE_NOTIFY_INFO",
                               &info_obj) != 0)
        return;
    uint8_t* info = (uint8_t*)info_obj.host_ptr;
    memset(info, 0, 0x100);
    const char* name = lwk_host_process_image_name();
    size_t nlen = strlen(name);
    if (nlen > 63) nlen = 63;
    uint64_t info_va = info_obj.guest_va;
    uint64_t image_name = info_va + 0x60;
    uint64_t image_buffer = info_va + 0x80;
    uint64_t size = 0x48;
    uint32_t flags = 1;
    uint64_t parent = 4;
    uint64_t creating_process = 4;
    uint64_t creating_thread = 0x800;
    uint32_t image_length = (uint32_t)(nlen * 2);
    uint32_t image_maximum = image_length + 2;
    memcpy(info + 0x00, &size, 8);
    memcpy(info + 0x08, &flags, 4);
    memcpy(info + 0x10, &parent, 8);
    memcpy(info + 0x18, &creating_process, 8);
    memcpy(info + 0x20, &creating_thread, 8);
    memcpy(info + 0x30, &image_name, 8);
    memcpy(info + 0x60, &image_length, 2);
    memcpy(info + 0x62, &image_maximum, 2);
    memcpy(info + 0x68, &image_buffer, 8);
    uint16_t* image_text = (uint16_t*)(info + 0x80);
    for (size_t i = 0; i < nlen; ++i)
        image_text[i] = (uint16_t)(unsigned char)name[i];
    image_text[nlen] = 0;
    uint64_t result = 0;
    g_host_process_notify_busy = 1;
    int invoked = lwk_kernel_callbacks_invoke_kind(
        1, slot->process_va, slot->pid, info_va, 0, &result);
    g_host_process_notify_busy = 0;
    slot->notify_info_object = info_obj;
    slot->notified = 1;
    fprintf(stderr,
            "[HOST_PROCESS_CREATE] pid=%" PRIu64 " process=0x%016" PRIX64
            " image=%s invoked=%d result=0x%016" PRIX64 "\n",
            slot->pid, slot->process_va, name, invoked, result);
}

static uint64_t lwk_host_process_eprocess(uint64_t pid) {
    if (g_host_process_notify_busy) {
        LWK_HOST_PROCESS_MODEL* existing = lwk_host_process_find(pid);
        return existing ? existing->process_va : 0;
    }
    uint64_t host_pid = 0;
    uint64_t host_start = 0;
    if (!lwk_host_process_find_live(lwk_host_process_image_name(),
                                    &host_pid, &host_start))
        return 0;
    LWK_HOST_PROCESS_MODEL* slot = lwk_host_process_find(pid);
    if (!slot) {
        /* Reuse the synthetic client EPROCESS across repeated launches.
         * The real vgk driver keeps a fixed 32-row protected-process table
         * and Wine recycles process IDs; reusing the modeled process avoids
         * exhausting that table with stale rows from earlier launches. */
        for (size_t i = 0; i < LWK_HOST_PROCESS_MAX; ++i) {
            if (g_host_processes[i].in_use && g_host_processes[i].notified) {
                slot = &g_host_processes[i];
                break;
            }
        }
        if (!slot)
            slot = lwk_host_process_alloc(pid, host_pid, host_start);
    }
    if (!slot) return 0;
    if (slot->pid != pid) {
        uint64_t new_pid = pid;
        (void)lwk_model_write_guest(
            slot->process_va + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET,
            &new_pid, sizeof(new_pid));
        slot->pid = pid;
    }
    slot->host_pid = host_pid;
    slot->host_start_time = host_start;
    lwk_host_process_notify_create(slot);
    return slot->process_va;
}

static void lwk_model_write_u32(void* ptr, ULONG value) {
    if (!ptr) return;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)ptr, sizeof(value), GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= sizeof(value))
        memcpy(tr.host_ptr, &value, sizeof(value));
    else
        *(ULONG*)ptr = value;
}

typedef struct _LWK_SYSTEM_THREAD_INFORMATION {
    int64_t KernelTime;
    int64_t UserTime;
    int64_t CreateTime;
    uint32_t WaitTime;
    uint32_t Padding0;
    uint64_t StartAddress;
    uint64_t UniqueProcessId;
    uint64_t UniqueThreadId;
    int32_t Priority;
    int32_t BasePriority;
    uint32_t ContextSwitches;
    uint32_t ThreadState;
    uint32_t WaitReason;
    uint32_t Padding1;
} LWK_SYSTEM_THREAD_INFORMATION;

typedef struct _LWK_SYSTEM_PROCESS_INFORMATION {
    uint32_t NextEntryOffset;
    uint32_t NumberOfThreads;
    int64_t WorkingSetPrivateSize;
    uint32_t HardFaultCount;
    uint32_t NumberOfThreadsHighWatermark;
    uint64_t CycleTime;
    int64_t CreateTime;
    int64_t UserTime;
    int64_t KernelTime;
    uint16_t ImageNameLength;
    uint16_t ImageNameMaximumLength;
    uint8_t ImageNamePad[4];
    uint64_t ImageNameBuffer;
    int32_t BasePriority;
    uint32_t Padding0;
    uint64_t UniqueProcessId;
    uint64_t InheritedFromUniqueProcessId;
    uint32_t HandleCount;
    uint32_t SessionId;
    uint64_t UniqueProcessKey;
    uint64_t PeakVirtualSize;
    uint64_t VirtualSize;
    uint32_t PageFaultCount;
    uint32_t Padding1;
    uint64_t PeakWorkingSetSize;
    uint64_t WorkingSetSize;
    uint64_t QuotaPeakPagedPoolUsage;
    uint64_t QuotaPagedPoolUsage;
    uint64_t QuotaPeakNonPagedPoolUsage;
    uint64_t QuotaNonPagedPoolUsage;
    uint64_t PagefileUsage;
    uint64_t PeakPagefileUsage;
    uint64_t PrivatePageCount;
    int64_t ReadOperationCount;
    int64_t WriteOperationCount;
    int64_t OtherOperationCount;
    int64_t ReadTransferCount;
    int64_t WriteTransferCount;
    int64_t OtherTransferCount;
} LWK_SYSTEM_PROCESS_INFORMATION;

_Static_assert(sizeof(LWK_SYSTEM_THREAD_INFORMATION) == 0x50,
               "system thread information layout mismatch");
_Static_assert(sizeof(LWK_SYSTEM_PROCESS_INFORMATION) == 0x100,
               "system process information layout mismatch");

ULONG lwk_profile_build_number(void) {
    if (lwk_determinism_enabled())
        return (ULONG)lwk_det_build_number();
    const char* value = getenv("LWK_BUILD_NUMBER");
    if (value && *value) return (ULONG)strtoul(value, NULL, 0);
    /* In image mode the loaded ntoskrnl is the authority on its own build;
     * KUSER_SHARED_DATA must agree with it. */
    uint64_t build_va = 0;
    if (lwk_guest_module_find_export("ntoskrnl.exe", "NtBuildNumber",
                                     &build_va) == 0 && build_va) {
        void* slot = lwk_address_space_translate_read(build_va,
                                                       sizeof(uint32_t));
        if (slot) {
            uint32_t raw = 0;
            memcpy(&raw, slot, sizeof(raw));
            uint32_t build = raw & 0xFFFFu;
            if (build) return build;
        }
    }
    return LWK_NT_BUILD_NUMBER;
}

unsigned char KdDebuggerEnabled = 0;
unsigned char KdDebuggerNotPresent = 1;
unsigned char KdEnteredDebugger = 0;

static LWK_SYSTEM_ENVIRONMENT g_system_environment = {
    1, 0, 0, 0, 0, 1, 0, 0, NULL
};
static int g_system_environment_initialized;

static void system_environment_init_from_env(void) {
    if (g_system_environment_initialized) return;
    g_system_environment_initialized = 1;

    const char* value;
    value = getenv("LWK_CI_OPTIONS");
    if (value) g_system_environment.CodeIntegrityOptions = strtoul(value, NULL, 0);
    value = getenv("LWK_VSM_LEVEL");
    if (value) g_system_environment.VsmProtectionLevel = strtoul(value, NULL, 0);
    value = getenv("LWK_VSM_FLAGS");
    if (value) g_system_environment.VsmFlags = strtoul(value, NULL, 0);
    value = getenv("LWK_SECUREBOOT_POLICY");
    if (value) g_system_environment.SecureBootPolicy = strtoul(value, NULL, 0);
    value = getenv("LWK_KD_DEBUGGER_ENABLED");
    if (value) g_system_environment.DebuggerEnabled = (unsigned char)strtoul(value, NULL, 0);
    value = getenv("LWK_KD_DEBUGGER_NOT_PRESENT");
    if (value) g_system_environment.DebuggerNotPresent = (unsigned char)strtoul(value, NULL, 0);
    value = getenv("LWK_KD_ENTERED_DEBUGGER");
    if (value) g_system_environment.EnteredDebugger = (unsigned char)strtoul(value, NULL, 0);
    value = getenv("LWK_KD_CHANGE_OPTION");
    if (value) g_system_environment.DebugChangeOption = strtoul(value, NULL, 0);
    value = getenv("LWK_PROCESS_DEBUG_PORT");
    if (value) g_system_environment.ProcessDebugPort = (void*)(uintptr_t)strtoull(value, NULL, 0);

    KdDebuggerEnabled = g_system_environment.DebuggerEnabled;
    KdDebuggerNotPresent = g_system_environment.DebuggerNotPresent;
    KdEnteredDebugger = g_system_environment.EnteredDebugger;
}

typedef struct _LWK_SYSTEM_THREAD_OBJECT {
    uint32_t Magic;
    void (*StartRoutine)(void*);
    void* StartContext;
    ULONG DesiredAccess;
    void* ProcessHandle;
    int Started;
    LWK_GUEST_OBJECT kthread_object;
    LWK_GUEST_OBJECT ethread_object;
    uint64_t guest_kthread_va;
    uint64_t guest_ethread_va;
} LWK_SYSTEM_THREAD_OBJECT;

#define LWK_MAX_WORK_ITEMS 64
typedef struct _LWK_WORK_ITEM {
    void* key;
    void* DeviceObject;
    void* WorkerRoutine;
    void* Context;
    ULONG QueueType;
    int initialized;
    int queued;
} LWK_WORK_ITEM;
static LWK_WORK_ITEM g_work_items[LWK_MAX_WORK_ITEMS];

static int work_item_diag_enabled(void) {
    const char* v = getenv("LWK_QUEUE_DIAG");
    return v && *v && strcmp(v, "0") != 0;
}

static LWK_WORK_ITEM* work_item_slot(void* key, int create) {
    LWK_WORK_ITEM* free_slot = NULL;
    for (size_t i = 0; i < LWK_MAX_WORK_ITEMS; ++i) {
        if (g_work_items[i].initialized && g_work_items[i].key == key)
            return &g_work_items[i];
        if (!g_work_items[i].initialized && !free_slot)
            free_slot = &g_work_items[i];
    }
    if (!create || !free_slot) return NULL;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->key = key;
    free_slot->initialized = 1;
    return free_slot;
}

static int work_item_invoke4(void* routine, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, uint64_t* rax_out) {
    if (!routine) return -1;
    if (rax_out) *rax_out = 0;
    void* host_pc = NULL;
    if (lwk_exec_translate((uint64_t)(uintptr_t)routine, &host_pc, NULL) == 0) {
        LWK_GUEST_STACK stack;
        memset(&stack, 0, sizeof(stack));
        if (lwk_guest_stack_create_owned(&stack, UINT64_C(0x57494B31), 0,
                                         0x100000) != 0)
            return -1;
        LWK_GUEST_CALL call;
        memset(&call, 0, sizeof(call));
        call.entry = (uint64_t)(uintptr_t)routine;
        call.rcx = a1;
        call.rdx = a2;
        call.r8 = a3;
        call.r9 = a4;
        call.rsp = (stack.guest_base + stack.size - 0x200) & ~UINT64_C(0xF);
        int rc = lwk_guest_call_msabi(&call);
        lwk_guest_stack_destroy(&stack);
        if (rax_out) *rax_out = call.result_rax;
        return rc;
    }
    typedef void (__attribute__((ms_abi)) *LWK_HOST_CB4)(
        void*, void*, void*, void*);
    LWK_HOST_CB4 fn;
    memcpy(&fn, &routine, sizeof(fn));
    fn((void*)(uintptr_t)a1, (void*)(uintptr_t)a2, (void*)(uintptr_t)a3,
       (void*)(uintptr_t)a4);
    return 0;
}

typedef struct _LWK_WORK_ITEM_QUEUED {
    void* key;
    void* routine;
    void* device;
    void* context;
} LWK_WORK_ITEM_QUEUED;

static void run_work_item(void* opaque) {
    LWK_WORK_ITEM_QUEUED* item = (LWK_WORK_ITEM_QUEUED*)opaque;
    if (!item) return;
    LWK_WORK_ITEM* slot = work_item_slot(item->key, 0);
    if (slot) slot->queued = 0;
    if (work_item_diag_enabled())
        fprintf(stderr,
                "[WORK_ITEM_EXECUTE] work_item=0x%016" PRIX64
                " routine=0x%016" PRIX64 " device=0x%016" PRIX64
                " context=0x%016" PRIX64 "\n",
                (uint64_t)(uintptr_t)item->key,
                (uint64_t)(uintptr_t)item->routine,
                (uint64_t)(uintptr_t)item->device,
                (uint64_t)(uintptr_t)item->context);
    uint64_t rax = 0;
    int rc = work_item_invoke4(item->routine,
                               (uint64_t)(uintptr_t)item->device,
                               (uint64_t)(uintptr_t)item->context,
                               0, 0, &rax);
    if (work_item_diag_enabled())
        fprintf(stderr,
                "[WORK_ITEM_RETURN] work_item=0x%016" PRIX64
                " rc=%d rax=0x%016" PRIX64 "\n",
                (uint64_t)(uintptr_t)item->key, rc, rax);
    free(item);
}

#define LWK_SYSTEM_THREAD_MAGIC 0x54485244u

void lwk_system_environment_reset(void) {
    g_system_environment_initialized = 1;
    g_system_environment.CodeIntegrityOptions = 1;
    g_system_environment.VsmProtectionLevel = 0;
    g_system_environment.VsmFlags = 0;
    g_system_environment.SecureBootPolicy = 0;
    g_system_environment.DebuggerEnabled = 0;
    g_system_environment.DebuggerNotPresent = 1;
    g_system_environment.EnteredDebugger = 0;
    g_system_environment.DebugChangeOption = 0;
    g_system_environment.ProcessDebugPort = NULL;

    KdDebuggerEnabled = 0;
    KdDebuggerNotPresent = 1;
    KdEnteredDebugger = 0;
}

void lwk_system_environment_get(LWK_SYSTEM_ENVIRONMENT* out) {
    system_environment_init_from_env();
    LOG_DEBUG("[OS_PROFILE] build=%u processors=%u page_size=%u",
              lwk_profile_build_number(), LWK_PROCESSOR_COUNT, LWK_PAGE_SIZE);
    if (out) *out = g_system_environment;
}

void lwk_system_environment_set(const LWK_SYSTEM_ENVIRONMENT* value) {
    if (!value) return;
    g_system_environment_initialized = 1;
    g_system_environment = *value;
    KdDebuggerEnabled = value->DebuggerEnabled;
    KdDebuggerNotPresent = value->DebuggerNotPresent;
    KdEnteredDebugger = value->EnteredDebugger;
}

__attribute__((ms_abi))
NTSTATUS KdChangeOption(ULONG Option, ULONG InBufferLength, void* InBuffer,
                        ULONG OutBufferLength, void* OutBuffer,
                        ULONG* ReturnLength) {
    (void)InBufferLength;
    (void)InBuffer;
    (void)OutBufferLength;
    (void)OutBuffer;
    if (ReturnLength) *ReturnLength = 0;
    /* No kernel debugger is attached to hold a debugger option.  Kernemul's
     * redirect answers the same for option=0 (the target's probe). */
    (void)Option;
    {
        const char* override = getenv("LWK_KDCHANGE_STATUS");
        if (override && *override)
            return (NTSTATUS)strtoul(override, NULL, 0);
    }
    return (NTSTATUS)0xC0000354u; /* STATUS_DEBUGGER_INACTIVE */
}

void lwk_set_process_debug_port(void* port) {
    g_system_environment_initialized = 1;
    g_system_environment.ProcessDebugPort = port;
}

static uint32_t active_processor_count(void) {
    if (lwk_determinism_enabled()) {
        uint32_t count = lwk_det_processor_count();
        if (count) return count;
    }
    return LWK_PROCESSOR_COUNT;
}

static uint32_t active_processor_affinity(uint32_t count) {
    return count >= 32 ? 0xFFFFFFFFu : ((1u << count) - 1u);
}

static void fill_system_basic_information(SYSTEM_BASIC_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    const uint32_t processors = active_processor_count();
    info->PageSize = LWK_PAGE_SIZE;
    info->NumberOfPhysicalPages = 1024 * 1024;
    info->AllocationGranularity = 65536;
    info->MinimumUserModeAddress = 0x10000;
    info->MaximumUserModeAddress = 0x00007FFFFFFEFFFF;
    info->ActiveProcessorsAffinityMask = active_processor_affinity(processors);
    info->NumberOfProcessors = processors;
}

static void fill_system_processor_information(SYSTEM_PROCESSOR_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->ProcessorArchitecture = 9;
    info->ProcessorLevel = 6;
    info->ProcessorRevision = 0;
    info->MaximumProcessors = active_processor_count();
    info->ProcessorFeatureBits = 0;
}

static void fill_system_time_of_day_information(SYSTEM_TIME_OF_DAY_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));

    int64_t deterministic_time;
    if (lwk_det_try_system_time_100ns(&deterministic_time)) {
        lwk_det_mock_log("SystemTimeOfDayInformation",
                         (uint64_t)deterministic_time);
        info->CurrentTime.QuadPart = deterministic_time;
        info->BootTime.QuadPart = lwk_det_boot_time_100ns();
        int64_t deterministic_bias;
        if (lwk_det_try_timezone_bias_100ns(&deterministic_bias))
            info->TimeZoneBias.QuadPart = deterministic_bias;
        g_boot_time = info->BootTime.QuadPart;
        info->TimeZoneId = 0;
        info->BootTimeBias = 0;
        info->SleepTimeBias = 0;
        return;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);

    int64_t nt_now = ((int64_t)ts.tv_sec + (int64_t)EPOCH_OFFSET_SECONDS) * (int64_t)NS100_PER_SEC
                   + ts.tv_nsec / 100;

    if (!g_boot_time) g_boot_time = nt_now;
    info->CurrentTime.QuadPart = nt_now;
    info->BootTime.QuadPart = g_boot_time;
    info->TimeZoneBias.QuadPart = 0;
    info->TimeZoneId = 0;
    info->BootTimeBias = 0;
    info->SleepTimeBias = 0;
}

static void fill_code_integrity_information(SYSTEM_CODEINTEGRITY_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->Length = sizeof(*info);
    info->CodeIntegrityOptions = g_system_environment.CodeIntegrityOptions;
}

static void fill_boot_environment_information(
    SYSTEM_BOOT_ENVIRONMENT_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    /* Deterministic boot identifier.  The kernel exposes this GUID from the
     * loader block; its value is not a security check, only boot identity. */
    static const uint8_t boot_id[16] = {
        0x6c, 0x67, 0x76, 0x2d, 0x31, 0x31, 0x39, 0x34,
        0x2d, 0x62, 0x6f, 0x6f, 0x74, 0x2d, 0x30, 0x01
    };
    memcpy(info->BootIdentifier, boot_id, sizeof(boot_id));
    /* Windows 10/11 desktop installation: UEFI firmware, no boot-menu /
     * debug / hiberboot boot flags.  Overridable for A/B profiles. */
    info->FirmwareType = 2; /* FirmwareTypeUefi */
    info->BootFlags = 0;
    const char* value = getenv("LWK_FIRMWARE_TYPE");
    if (value && *value) info->FirmwareType = (uint32_t)strtoul(value, NULL, 0);
    value = getenv("LWK_BOOT_FLAGS");
    if (value && *value) info->BootFlags = strtoull(value, NULL, 0);
}

/* Modeled raw SMBIOS table (provider 'RSMB'): RawSMBIOSData header plus
 * DSP0134 structures for a desktop Z790/13th-gen Intel system.  The bytes are
 * deterministic and contain no hypervisor/VM identifiers. */
static uint8_t g_smbios_raw[2048];
static size_t g_smbios_raw_len;
static int g_smbios_built;

static void smbios_put16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)(v >> 8);
}

static void smbios_put32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static void smbios_put64(uint8_t* p, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

static size_t smbios_append_struct(uint8_t* out, size_t cap, size_t pos,
                                   const uint8_t* fixed, size_t len,
                                   const char* const* strings,
                                   size_t nstrings) {
    if (pos + len + 2 > cap) return pos;
    memcpy(out + pos, fixed, len);
    pos += len;
    for (size_t i = 0; i < nstrings; ++i) {
        size_t slen = strlen(strings[i]);
        if (pos + slen + 1 > cap) return pos;
        memcpy(out + pos, strings[i], slen);
        pos += slen;
        out[pos++] = 0;
    }
    out[pos++] = 0;
    if (nstrings == 0) {
        if (pos >= cap) return pos;
        out[pos++] = 0;
    }
    return pos;
}

static void build_smbios_raw(void) {
    if (g_smbios_built) return;
    g_smbios_built = 1;
    uint8_t* out = g_smbios_raw;
    const size_t cap = sizeof(g_smbios_raw);
    memset(out, 0, cap);
    /* RawSMBIOSData: Used20CallingMethod, SMBIOS 3.3, DMI rev 0, Length. */
    out[0] = 0; out[1] = 3; out[2] = 3; out[3] = 0;
    size_t pos = 8;
    uint8_t s[64];

    /* Type 0 - BIOS Information. */
    memset(s, 0, sizeof(s));
    s[0] = 0; s[1] = 0x18; smbios_put16(s + 2, 0x0000);
    s[4] = 1; s[5] = 2; smbios_put16(s + 6, 0xF000); s[8] = 3;
    s[9] = 0xFF;
    s[10] = 0x09;
    s[11] = 0x04;
    s[18] = 0; s[19] = 0; s[20] = 5; s[21] = 27; s[22] = 3; s[23] = 0;
    {
        static const char* const strs[] = {
            "American Megatrends International, LLC.", "F.25", "09/22/2024"
        };
        pos = smbios_append_struct(out, cap, pos, s, 0x18, strs, 3);
    }

    /* Type 1 - System Information. */
    memset(s, 0, sizeof(s));
    s[0] = 1; s[1] = 0x1B; smbios_put16(s + 2, 0x0100);
    s[4] = 1; s[5] = 2; s[6] = 3; s[7] = 4;
    {
        static const uint8_t uuid[16] = {
            0x8f, 0x4a, 0x7c, 0x2b, 0x3e, 0x19, 0x4d, 0x6c,
            0xa5, 0x72, 0x93, 0x0b, 0x64, 0x7e, 0xc1, 0x28
        };
        memcpy(s + 8, uuid, sizeof(uuid));
    }
    s[24] = 6; s[25] = 5; s[26] = 6;
    {
        static const char* const strs[] = {
            "Micro-Star International Co., Ltd.", "MS-7D91", "1.0",
            "MS7D9101234567", "Default string", "Z790"
        };
        pos = smbios_append_struct(out, cap, pos, s, 0x1B, strs, 6);
    }

    /* Type 2 - Baseboard Information. */
    memset(s, 0, sizeof(s));
    s[0] = 2; s[1] = 0x0F; smbios_put16(s + 2, 0x0200);
    s[4] = 1; s[5] = 2; s[6] = 3; s[7] = 4; s[8] = 5;
    s[9] = 0x09; s[10] = 6; smbios_put16(s + 11, 0x0300);
    s[13] = 0x0A; s[14] = 0;
    {
        static const char* const strs[] = {
            "Micro-Star International Co., Ltd.",
            "MPG Z790 CARBON WIFI (MS-7D91)", "1.0",
            "07D9101234567", "Default string", "Default string"
        };
        pos = smbios_append_struct(out, cap, pos, s, 0x0F, strs, 6);
    }

    /* Type 3 - System Enclosure / Chassis. */
    memset(s, 0, sizeof(s));
    s[0] = 3; s[1] = 0x15; smbios_put16(s + 2, 0x0300);
    s[4] = 1; s[5] = 2; s[6] = 3; s[7] = 4;
    s[8] = 3; s[9] = 3; s[10] = 3; s[11] = 3;
    s[16] = 0; s[17] = 0; s[18] = 0; s[19] = 0; s[20] = 5;
    {
        static const char* const strs[] = {
            "Micro-Star International Co., Ltd.", "1.0", "Default string",
            "Default string", "Default string"
        };
        pos = smbios_append_struct(out, cap, pos, s, 0x15, strs, 5);
    }

    /* Type 4 - Processor Information (matches modeled Raptor Lake CPUID). */
    memset(s, 0, sizeof(s));
    s[0] = 4; s[1] = 0x30; smbios_put16(s + 2, 0x0400);
    s[4] = 1; s[5] = 3; s[6] = 0xCD; s[7] = 2;
    smbios_put32(s + 8, 0x000B0671u);
    smbios_put32(s + 12, 0x078BFBFDu);
    s[16] = 3; s[17] = 0x8C;
    smbios_put16(s + 18, 100);
    smbios_put16(s + 20, 5800);
    smbios_put16(s + 22, 3000);
    s[24] = 0x41; s[25] = 0x3B;
    smbios_put16(s + 26, 0xFFFF);
    smbios_put16(s + 28, 0xFFFF);
    smbios_put16(s + 30, 0xFFFF);
    s[32] = 4; s[33] = 5; s[34] = 6;
    s[35] = 24; s[36] = 24; s[37] = 32;
    smbios_put16(s + 38, 0x0004);
    smbios_put16(s + 40, 0x00CD);
    smbios_put16(s + 42, 24);
    smbios_put16(s + 44, 24);
    smbios_put16(s + 46, 32);
    {
        static const char* const strs[] = {
            "LGA1700", "Intel(R) Corporation",
            "13th Gen Intel(R) Core(TM) i9-13900K",
            "To Be Filled By O.E.M.", "To Be Filled By O.E.M.",
            "To Be Filled By O.E.M."
        };
        pos = smbios_append_struct(out, cap, pos, s, 0x30, strs, 6);
    }

    /* Type 16 - Physical Memory Array. */
    memset(s, 0, sizeof(s));
    s[0] = 16; s[1] = 0x17; smbios_put16(s + 2, 0x1000);
    s[4] = 3; s[5] = 3; s[6] = 3;
    smbios_put32(s + 7, 0x02000000u);
    smbios_put16(s + 11, 0xFFFE);
    smbios_put16(s + 13, 2);
    pos = smbios_append_struct(out, cap, pos, s, 0x17, NULL, 0);

    /* Type 17 - Memory Device x2. */
    for (unsigned dimm = 0; dimm < 2; ++dimm) {
        memset(s, 0, sizeof(s));
        s[0] = 17; s[1] = 0x28; smbios_put16(s + 2, (uint16_t)(0x1100 + dimm));
        smbios_put16(s + 4, 0x1000);
        smbios_put16(s + 6, 0xFFFE);
        smbios_put16(s + 8, 64);
        smbios_put16(s + 10, 64);
        smbios_put16(s + 12, 16384);
        s[14] = 0x09; s[15] = 0;
        s[16] = 1; s[17] = 2; s[18] = 0x22;
        smbios_put16(s + 19, 0x0080);
        smbios_put16(s + 21, 5600);
        s[23] = 3; s[24] = 4; s[25] = 5; s[26] = 6; s[27] = 0x02;
        smbios_put32(s + 28, 0);
        smbios_put16(s + 32, 5600);
        smbios_put16(s + 34, 1100);
        smbios_put16(s + 36, 1100);
        smbios_put16(s + 38, 1100);
        const char* loc = dimm == 0 ? "DIMM_A1" : "DIMM_B1";
        const char* bank = dimm == 0 ? "BANK 0" : "BANK 1";
        const char* const strs[] = {
            loc, bank, "Corsair", dimm == 0 ? "00000001" : "00000002",
            "Default string", "CMK32GX5M2B5600C36"
        };
        pos = smbios_append_struct(out, cap, pos, s, 0x28, strs, 6);
    }

    /* Type 19 - Memory Array Mapped Address (32 GiB). */
    memset(s, 0, sizeof(s));
    s[0] = 19; s[1] = 0x1F; smbios_put16(s + 2, 0x1300);
    smbios_put32(s + 4, 0);
    smbios_put32(s + 8, 0x01FFFFFFu);
    smbios_put16(s + 12, 0x1000);
    s[14] = 2;
    smbios_put64(s + 15, 0);
    smbios_put64(s + 23, UINT64_C(0x7FFFFFFFF));
    pos = smbios_append_struct(out, cap, pos, s, 0x1F, NULL, 0);

    /* Type 32 - System Boot Information (boot status 0 = no errors). */
    memset(s, 0, sizeof(s));
    s[0] = 32; s[1] = 0x0B; smbios_put16(s + 2, 0x2000);
    s[10] = 0;
    pos = smbios_append_struct(out, cap, pos, s, 0x0B, NULL, 0);

    /* Type 127 - End of Table. */
    memset(s, 0, sizeof(s));
    s[0] = 127; s[1] = 4; smbios_put16(s + 2, 0xFFFF);
    pos = smbios_append_struct(out, cap, pos, s, 4, NULL, 0);

    smbios_put32(out + 4, (uint32_t)(pos - 8));
    g_smbios_raw_len = pos;
}

static void fill_code_integrity_policy_information(
    SYSTEM_CODEINTEGRITY_POLICY_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    /* A normal non-SMode Windows session reports NoLockdown (bit 30) with
     * no custom SiPolicy GUID and no HVCI.  Keep both fields overridable for
     * A/B comparison against a hardened Windows profile. */
    info->Options = 0x40000000u;
    info->HVCIOptions = 0;
    info->Version = 0;
    memset(info->PolicyGuid, 0, sizeof(info->PolicyGuid));
    const char* value = getenv("LWK_CI_POLICY_OPTIONS");
    if (value && *value) info->Options = (ULONG)strtoul(value, NULL, 0);
    value = getenv("LWK_CI_POLICY_HVCI");
    if (value && *value) info->HVCIOptions = (ULONG)strtoul(value, NULL, 0);
    value = getenv("LWK_CI_POLICY_VERSION");
    if (value && *value) info->Version = strtoull(value, NULL, 0);
}

static void fill_kernel_va_shadow_information(
    SYSTEM_KERNEL_VA_SHADOW_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    /* Modeled Raptor Lake is not Meltdown-vulnerable: KVA shadow is neither
     * required nor enabled, and KvaShadowRequiredAvailable (bit 5) is set.
     * Allow an explicit override for A/B diagnostics. */
    uint32_t flags = 1u << 5;
    const char* override = getenv("LWK_KVA_SHADOW_FLAGS");
    if (override && *override) flags = (uint32_t)strtoul(override, NULL, 0);
    info->KvaShadowFlags = flags;
}

static void fill_vsm_protection_information(SYSTEM_VSM_PROTECTION_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->Length = sizeof(*info);
    info->ProtectionLevel = g_system_environment.VsmProtectionLevel;
    info->Flags = g_system_environment.VsmFlags;
}

static void fill_secureboot_policy_information(SYSTEM_SECUREBOOT_POLICY_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->PolicyInformationSize = sizeof(info->PolicyInformation);
    info->PolicyInformation = g_system_environment.SecureBootPolicy;
}

__attribute__((ms_abi))
NTSTATUS ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    void* SystemInformation,
    ULONG SystemInformationLength,
    ULONG* ReturnLength
) {
    system_environment_init_from_env();
    void* caller = __builtin_return_address(0);

    g_zqsi_call_count++;

    const char* class_name = "?";
    switch (SystemInformationClass) {
        case SystemBasicInformation:      class_name = "SystemBasicInformation(0)"; break;
        case SystemProcessorInformation:   class_name = "SystemProcessorInformation(1)"; break;
        case SystemTimeOfDayInformation:   class_name = "SystemTimeOfDayInformation(3)"; break;
        case SystemModuleInformation:      class_name = "SystemModuleInformation(11)"; break;
        case SystemModuleInformationEx:    class_name = "SystemModuleInformationEx(77)"; break;
        case SystemProcessInformation:     class_name = "SystemProcessInformation(5)"; break;
        case SystemBootEnvironmentInformation: class_name = "SystemBootEnvironmentInformation(0x5A)"; break;
        case SystemCodeIntegrityInformation: class_name = "SystemCodeIntegrityInformation(0x67)"; break;
        case SystemCodeIntegrityPolicyInformation: class_name = "SystemCodeIntegrityPolicyInformation(0xA4)"; break;
        case SystemSecureBootPolicyInformation: class_name = "SystemSecureBootPolicyInformation(0x8F)"; break;
        case SystemVsmProtectionInformation: class_name = "SystemVsmProtectionInformation(0xA9)"; break;
        case SystemShadowStackInformation: class_name = "SystemShadowStackInformation(0xB7)"; break;
        case SystemKernelVaShadowInformation: class_name = "SystemKernelVaShadowInformation(0xC4)"; break;
        case 0x4C:                         class_name = "SystemFirmwareTableInformation(0x4C)"; break;
        default:                           class_name = "UNKNOWN"; break;
    }

    LOG_ERROR("=== ZwQuerySystemInformation TRACE ===");
    LOG_ERROR("  call=%d class=0x%lx name=%s caller=%p",
              g_zqsi_call_count, (unsigned long)SystemInformationClass,
              class_name, caller);
    LOG_ERROR("  buffer=%p buffer_length=%lu ReturnLength=%p",
              SystemInformation, (unsigned long)SystemInformationLength, (void*)ReturnLength);

    if (SystemInformationClass == 0x4C) {
        enum {
            FIRMWARE_TABLE_HEADER = 16,
            FIRMWARE_ACTION_ENUMERATE = 0,
            FIRMWARE_ACTION_GET = 1
        };
        if (!SystemInformation || SystemInformationLength < FIRMWARE_TABLE_HEADER) {
            if (ReturnLength)
                lwk_model_write_u32(ReturnLength, FIRMWARE_TABLE_HEADER);
            LOG_ERROR("  status=STATUS_INFO_LENGTH_MISMATCH (need %d, got %lu)",
                      FIRMWARE_TABLE_HEADER, (unsigned long)SystemInformationLength);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        uint32_t fw[4] = {0, 0, 0, 0};
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)SystemInformation, sizeof(fw), GUEST_ACCESS_READ);
        if (tr.host_ptr && tr.available_bytes >= sizeof(fw))
            memcpy(fw, tr.host_ptr, sizeof(fw));
        uint32_t provider = fw[0], action = fw[1], table_id = fw[2];
        LOG_ERROR("  fw provider=0x%08x action=%u table=0x%08x capacity=%u bytes=%02x%02x%02x%02x",
                  provider, action, table_id, fw[3],
                  ((uint8_t*)fw)[0], ((uint8_t*)fw)[1], ((uint8_t*)fw)[2],
                  ((uint8_t*)fw)[3]);
        uint8_t enum_buf[4] = {0, 0, 0, 0};
        const uint8_t* body = NULL;
        size_t body_len = 0;
        int provider_known = 0;
        int is_rsmb = (provider == 0x52534D42u || provider == 0x424D5352u);
        if (is_rsmb) {
            provider_known = 1;
            build_smbios_raw();
            if (action == FIRMWARE_ACTION_ENUMERATE) {
                body = enum_buf;
                body_len = sizeof(enum_buf);
            } else if (action == FIRMWARE_ACTION_GET) {
                if (table_id != 0) {
                    if (ReturnLength) lwk_model_write_u32(ReturnLength, 0);
                    LOG_ERROR("  status=STATUS_OBJECT_NAME_NOT_FOUND (rsmb table=%08x)",
                              table_id);
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                }
                body = g_smbios_raw;
                body_len = g_smbios_raw_len;
            }
        }
        if (!provider_known) {
            if (ReturnLength) lwk_model_write_u32(ReturnLength, 0);
            LOG_ERROR("  status=STATUS_OBJECT_NAME_NOT_FOUND (provider %08x)", provider);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (action != FIRMWARE_ACTION_ENUMERATE &&
            action != FIRMWARE_ACTION_GET) {
            if (ReturnLength) lwk_model_write_u32(ReturnLength, 0);
            LOG_ERROR("  status=STATUS_NOT_SUPPORTED (action %u)", action);
            return STATUS_NOT_SUPPORTED;
        }
        uint32_t capacity = fw[3];
        uint32_t extent = SystemInformationLength - FIRMWARE_TABLE_HEADER;
        if (capacity > extent) capacity = extent;
        uint32_t len32 = (uint32_t)body_len;
        lwk_model_write_u32((uint8_t*)SystemInformation + 12, len32);
        if (ReturnLength)
            lwk_model_write_u32(ReturnLength,
                                FIRMWARE_TABLE_HEADER + len32);
        if (capacity < len32) {
            LOG_ERROR("  status=STATUS_BUFFER_TOO_SMALL (need %u, got %u)",
                      len32, capacity);
            return STATUS_BUFFER_TOO_SMALL;
        }
        if (len32 &&
            !lwk_model_write_guest(
                (uint64_t)(uintptr_t)SystemInformation + FIRMWARE_TABLE_HEADER,
                body, len32)) {
            LOG_ERROR("  status=STATUS_ACCESS_VIOLATION (body write)");
            return STATUS_ACCESS_VIOLATION;
        }
        LOG_ERROR("  status=STATUS_SUCCESS (body=%u return=%u)", len32,
                  FIRMWARE_TABLE_HEADER + len32);
        return STATUS_SUCCESS;
    }

    ULONG RequiredLength = 0;

    switch (SystemInformationClass) {
        case SystemBasicInformation:
            RequiredLength = sizeof(SYSTEM_BASIC_INFORMATION_LWK);
            break;
        case SystemProcessorInformation:
            RequiredLength = sizeof(SYSTEM_PROCESSOR_INFORMATION_LWK);
            break;
        case SystemTimeOfDayInformation:
            RequiredLength = sizeof(SYSTEM_TIME_OF_DAY_INFORMATION_LWK);
            break;
        case SystemModuleInformation: {
            size_t num_modules = lwk_guest_module_count();
            if (num_modules > (UINT32_MAX - 8u) /
                                  sizeof(RTL_PROCESS_MODULE_INFORMATION_LWK))
                return STATUS_INSUFFICIENT_RESOURCES;
            /* RTL_PROCESS_MODULES: NumberOfModules (4) + padding (4), entries at +8. */
            RequiredLength = 8u + (ULONG)(num_modules *
                sizeof(RTL_PROCESS_MODULE_INFORMATION_LWK));
            break;
        }
        case SystemModuleInformationEx: {
            size_t num_modules = lwk_guest_module_count();
            if (num_modules > (UINT32_MAX - sizeof(uint16_t)) /
                                  sizeof(RTL_PROCESS_MODULE_INFORMATION_EX_LWK))
                return STATUS_INSUFFICIENT_RESOURCES;
            RequiredLength = sizeof(uint16_t) +
                (ULONG)(num_modules * sizeof(RTL_PROCESS_MODULE_INFORMATION_EX_LWK));
            break;
        }
        case SystemProcessInformation: {
            RequiredLength = 0;
            for (size_t i = 0; i < LWK_MODEL_PROCESS_COUNT; ++i) {
                uint32_t name_bytes = (uint32_t)strlen(g_model_process_names[i]) * 2u;
                uint32_t name_padded = (name_bytes + 7u) & ~7u;
                RequiredLength += (ULONG)(sizeof(LWK_SYSTEM_PROCESS_INFORMATION) +
                                          sizeof(LWK_SYSTEM_THREAD_INFORMATION) +
                                          name_padded);
            }
            break;
        }
        case SystemBootEnvironmentInformation:
            RequiredLength = sizeof(SYSTEM_BOOT_ENVIRONMENT_INFORMATION_LWK);
            break;
        case SystemCodeIntegrityInformation:
            RequiredLength = sizeof(SYSTEM_CODEINTEGRITY_INFORMATION_LWK);
            break;
        case SystemCodeIntegrityPolicyInformation:
            RequiredLength = sizeof(SYSTEM_CODEINTEGRITY_POLICY_INFORMATION_LWK);
            break;
        case SystemSecureBootPolicyInformation:
            RequiredLength = sizeof(SYSTEM_SECUREBOOT_POLICY_INFORMATION_LWK);
            break;
        case SystemVsmProtectionInformation:
            RequiredLength = sizeof(SYSTEM_VSM_PROTECTION_INFORMATION_LWK);
            break;
        case SystemShadowStackInformation:
            /* The modeled CPU advertises no CET; report a single ULONG 0. */
            RequiredLength = sizeof(ULONG);
            break;
        case SystemKernelVaShadowInformation:
            RequiredLength = sizeof(SYSTEM_KERNEL_VA_SHADOW_INFORMATION_LWK);
            break;
        default:
            LOG_WARN("[ZwQuerySystemInformation] unknown class: %lu", (unsigned long)SystemInformationClass);
            if (ReturnLength) *ReturnLength = 0;
            LOG_ERROR("  status=STATUS_INVALID_INFO_CLASS");
            return STATUS_INVALID_INFO_CLASS;
    }

    if (ReturnLength) {
        lwk_model_write_u32(ReturnLength, RequiredLength);
        LOG_ERROR("  RequiredLength=%lu", (unsigned long)RequiredLength);
    } else {
        LOG_ERROR("  RequiredLength=%lu (ReturnLength=NULL)", (unsigned long)RequiredLength);
    }

    if (!SystemInformation || SystemInformationLength < RequiredLength) {
        LOG_ERROR("  status=STATUS_INFO_LENGTH_MISMATCH (need %lu, got %lu)",
                  (unsigned long)RequiredLength, (unsigned long)SystemInformationLength);
        return STATUS_INFO_LENGTH_MISMATCH;
    }

    switch (SystemInformationClass) {
        case SystemBasicInformation:
            fill_system_basic_information((SYSTEM_BASIC_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemProcessorInformation:
            fill_system_processor_information((SYSTEM_PROCESSOR_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemTimeOfDayInformation:
            fill_system_time_of_day_information((SYSTEM_TIME_OF_DAY_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemModuleInformation: {
            memset(SystemInformation, 0, RequiredLength);
            uint32_t* num_ptr = (uint32_t*)SystemInformation;
            *num_ptr = (uint32_t)lwk_guest_module_count();
            RTL_PROCESS_MODULE_INFORMATION_LWK* mod =
                (RTL_PROCESS_MODULE_INFORMATION_LWK*)((uint8_t*)SystemInformation + 8);
            for (uint32_t i = 0; i < *num_ptr; ++i) {
                LWK_MODULE module;
                if (lwk_guest_module_get(i, &module) != 0) continue;
                mod[i].ImageBase = (void*)(uintptr_t)module.guest_base;
                mod[i].MappedBase = mod[i].ImageBase;
                mod[i].ImageSize = (uint32_t)module.guest_size;
                snprintf((char*)mod[i].FullPathName, sizeof(mod[i].FullPathName),
                         "\\SystemRoot\\system32\\%s", module.name);
                const char* slash = strrchr((char*)mod[i].FullPathName, '\\');
                mod[i].OffsetToFileName = slash ? (uint16_t)(slash + 1 - (char*)mod[i].FullPathName) : 0;
                mod[i].LoadOrderIndex = (uint16_t)i;
                mod[i].LoadCount = 1;
            }
            LOG_ERROR("  dumped: modules=%u", *num_ptr);
            break;
        }
        case SystemModuleInformationEx: {
            memset(SystemInformation, 0, RequiredLength);
            size_t count = lwk_guest_module_count();
            uint8_t* cursor = (uint8_t*)SystemInformation;
            for (size_t i = 0; i < count; ++i) {
                RTL_PROCESS_MODULE_INFORMATION_EX_LWK* entry =
                    (RTL_PROCESS_MODULE_INFORMATION_EX_LWK*)cursor;
                entry->NextOffset = (uint16_t)sizeof(*entry);
                LWK_MODULE module;
                if (lwk_guest_module_get(i, &module) == 0) {
                    RTL_PROCESS_MODULE_INFORMATION_LWK* mod = &entry->BaseInfo;
                    mod->ImageBase = (void*)(uintptr_t)module.guest_base;
                    mod->MappedBase = mod->ImageBase;
                    mod->ImageSize = (uint32_t)module.guest_size;
                    /* SystemModuleInformationEx reports the image's
                     * OptionalHeader.CheckSum and FileHeader.TimeDateStamp
                     * from the mapped PE header, plus the preferred base
                     * from the image (Win32_ModuleLoadTrace contract). */
                    if (module.image && module.image->base_address &&
                        module.image->image_size >= sizeof(DOS_HEADER)) {
                        const uint8_t* base =
                            (const uint8_t*)module.image->base_address;
                        const DOS_HEADER* dos = (const DOS_HEADER*)base;
                        if (dos->e_magic == 0x5A4D && dos->e_lfanew >= 0 &&
                            (size_t)dos->e_lfanew <=
                                module.image->image_size - sizeof(NT_HEADERS64)) {
                            const NT_HEADERS64* nt =
                                (const NT_HEADERS64*)(base + dos->e_lfanew);
                            if (nt->Signature == 0x00004550) {
                                entry->ImageChecksum = nt->OptionalHeader.CheckSum;
                                entry->TimeDateStamp = nt->FileHeader.TimeDateStamp;
                                entry->DefaultBase =
                                    (void*)(uintptr_t)module.image->preferred_base;
                            }
                        }
                    }
                    size_t name_len = strlen(module.name);
                    bool driver_image = name_len >= 4 &&
                        strcmp(module.name + name_len - 4, ".sys") == 0;
                    snprintf((char*)mod->FullPathName, sizeof(mod->FullPathName),
                             driver_image
                                 ? "\\SystemRoot\\System32\\drivers\\%s"
                                 : "\\SystemRoot\\System32\\%s",
                             module.name);
                    const char* slash = strrchr((char*)mod->FullPathName, '\\');
                    mod->OffsetToFileName = slash ? (uint16_t)(slash + 1 - (char*)mod->FullPathName) : 0;
                    mod->LoadOrderIndex = (uint16_t)i;
                    mod->LoadCount = 1;
                    if (getenv("LWK_MODULE_INFO_DIAG")) {
                        fprintf(stderr,
                                "[SYSINFO_MODULE] index=%zu name=%s base=0x%llX"
                                " size=0x%llX load_order=%u checksum=0x%08X"
                                " timestamp=0x%08X default_base=%p path=\"%s\"\n",
                                i, module.name,
                                (unsigned long long)module.guest_base,
                                (unsigned long long)module.guest_size,
                                (unsigned)i, entry->ImageChecksum,
                                entry->TimeDateStamp, entry->DefaultBase,
                                (char*)mod->FullPathName);
                    }
                }
                cursor += sizeof(*entry);
            }
            LOG_ERROR("  dumped: modules=%zu (ex)", count);
            break;
        }
        case SystemProcessInformation: {
            uint8_t* out = (uint8_t*)calloc(1, RequiredLength);
            if (!out) return STATUS_INSUFFICIENT_RESOURCES;
            uint64_t guest_base = (uint64_t)(uintptr_t)SystemInformation;
            uint32_t offset = 0;
            for (size_t i = 0; i < LWK_MODEL_PROCESS_COUNT; ++i) {
                const char* name = lwk_model_process_name(i);
                uint32_t name_bytes = (uint32_t)strlen(name) * 2u;
                uint32_t name_padded = (name_bytes + 7u) & ~7u;
                uint32_t entry_size = (uint32_t)(
                    sizeof(LWK_SYSTEM_PROCESS_INFORMATION) +
                    sizeof(LWK_SYSTEM_THREAD_INFORMATION) + name_padded);
                LWK_SYSTEM_PROCESS_INFORMATION* proc =
                    (LWK_SYSTEM_PROCESS_INFORMATION*)(out + offset);
                LWK_SYSTEM_THREAD_INFORMATION* thread =
                    (LWK_SYSTEM_THREAD_INFORMATION*)(out + offset +
                        sizeof(LWK_SYSTEM_PROCESS_INFORMATION));
                uint16_t* wide = (uint16_t*)(out + offset +
                    sizeof(LWK_SYSTEM_PROCESS_INFORMATION) +
                    sizeof(LWK_SYSTEM_THREAD_INFORMATION));
                for (uint32_t j = 0; j < name_bytes / 2u; ++j)
                    wide[j] = (uint8_t)name[j];
                proc->NextEntryOffset = (i + 1 < LWK_MODEL_PROCESS_COUNT)
                    ? entry_size : 0;
                proc->NumberOfThreads = 1;
                proc->ImageNameLength = (uint16_t)name_bytes;
                proc->ImageNameMaximumLength = (uint16_t)(name_bytes + 2u);
                proc->ImageNameBuffer = guest_base + offset +
                    sizeof(LWK_SYSTEM_PROCESS_INFORMATION) +
                    sizeof(LWK_SYSTEM_THREAD_INFORMATION);
                proc->BasePriority = 8;
                proc->UniqueProcessId = lwk_model_process_id(i);
                proc->HandleCount = 32;
                thread->UniqueProcessId = proc->UniqueProcessId;
                thread->UniqueThreadId = proc->UniqueProcessId + 4;
                thread->Priority = 8;
                thread->BasePriority = 8;
                thread->ThreadState = 5;
                thread->WaitReason = 13;
                offset += entry_size;
            }
            int wrote = lwk_model_write_guest(guest_base, out, RequiredLength);
            free(out);
            if (!wrote) return STATUS_ACCESS_VIOLATION;
            LOG_ERROR("  dumped: process_info (%u processes)", LWK_MODEL_PROCESS_COUNT);
            break;
        }
        case SystemBootEnvironmentInformation:
            fill_boot_environment_information((SYSTEM_BOOT_ENVIRONMENT_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemCodeIntegrityInformation:
            fill_code_integrity_information((SYSTEM_CODEINTEGRITY_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemCodeIntegrityPolicyInformation:
            fill_code_integrity_policy_information((SYSTEM_CODEINTEGRITY_POLICY_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemSecureBootPolicyInformation:
            fill_secureboot_policy_information((SYSTEM_SECUREBOOT_POLICY_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemVsmProtectionInformation:
            fill_vsm_protection_information((SYSTEM_VSM_PROTECTION_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemShadowStackInformation: {
            uint32_t no_shadow_stack_support = 0;
            memcpy(SystemInformation, &no_shadow_stack_support,
                   sizeof(no_shadow_stack_support));
            break;
        }
        case SystemKernelVaShadowInformation:
            fill_kernel_va_shadow_information(
                (SYSTEM_KERNEL_VA_SHADOW_INFORMATION_LWK*)SystemInformation);
            break;
    }

    LOG_ERROR("  status=STATUS_SUCCESS");
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS PsCreateSystemThread(
    void** ThreadHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes,
    void* ProcessHandle,
    LWK_CLIENT_ID* ClientId,
    void (*StartRoutine)(void*),
    void* StartContext
) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    (void)ObjectAttributes;
    runtime_trace_stub_call("PsCreateSystemThread");

    if (!ThreadHandle || !StartRoutine) {
        runtime_trace_stub_failure("PsCreateSystemThread", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    LWK_SYSTEM_THREAD_OBJECT* thread = calloc(1, sizeof(*thread));
    if (!thread) return STATUS_INSUFFICIENT_RESOURCES;

    thread->Magic = LWK_SYSTEM_THREAD_MAGIC;
    thread->StartRoutine = StartRoutine;
    thread->StartContext = StartContext;
    thread->DesiredAccess = DesiredAccess;
    thread->ProcessHandle = ProcessHandle;

    /* A system thread has a guest-visible ETHREAD/KTHREAD pair so an
     * ObReferenceObjectByHandle on its handle returns real kernel memory. */
    if (lwk_guest_kernel_alloc_paged(LWK_PAGE_SIZE, LWK_PAGE_SIZE,
                                     "SystemThread.KTHREAD",
                                     &thread->kthread_object) != 0 ||
        lwk_guest_kernel_alloc_paged(LWK_PAGE_SIZE, LWK_PAGE_SIZE,
                                     "SystemThread.ETHREAD",
                                     &thread->ethread_object) != 0) {
        free(thread);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    thread->guest_kthread_va = thread->kthread_object.guest_va;
    thread->guest_ethread_va = thread->ethread_object.guest_va;
    {
        uint64_t kthread = thread->guest_kthread_va;
        uint64_t process = lwk_current_thread_context()->guest_process_va;
        memcpy((uint8_t*)thread->ethread_object.host_ptr +
                   LWK_CONTEXT_ETHREAD_KTHREAD_OFFSET,
               &kthread, sizeof(kthread));
        if (process) {
            memcpy((uint8_t*)thread->kthread_object.host_ptr +
                       LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET,
                   &process, sizeof(process));
            memcpy((uint8_t*)thread->kthread_object.host_ptr +
                       LWK_CONTEXT_KTHREAD_PROCESS_OFFSET,
                   &process, sizeof(process));
            memcpy((uint8_t*)thread->ethread_object.host_ptr +
                       LWK_CONTEXT_KTHREAD_PROCESS_OFFSET,
                   &process, sizeof(process));
        }
        ((uint8_t*)thread->kthread_object.host_ptr)[0x233] = 8;
        ((uint8_t*)thread->kthread_object.host_ptr)[0x285] = 0;
        ((uint8_t*)thread->ethread_object.host_ptr)[0x233] = 8;
        ((uint8_t*)thread->ethread_object.host_ptr)[0x285] = 0;
    }

    LWK_THREAD_RECORD thread_record = {
        .pid = ProcessHandle ? (uint64_t)(uintptr_t)ProcessHandle : 4,
        .start_routine = StartRoutine,
        .start_context = StartContext,
        .guest_kthread = thread->guest_kthread_va,
        .guest_ethread = thread->guest_ethread_va
    };
    if (lwk_process_registry_add_thread(&thread_record) != 0) {
        free(thread);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Publish the handle/client id before the thread can be scheduled.
     * DriverEntry paths (including the Scan start wrappers) pass a context
     * that aliases the caller's ThreadHandle slot; running the thread inside
     * this stub used to expose an uninitialized slot and made scheduler order
     * depend on the stub internals. */
    uint64_t handle_value = 0;
    if (!lwk_object_table_create_handle(thread, LWK_OBJECT_TYPE_THREAD, &handle_value)) {
        free(thread);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    *ThreadHandle = (void*)(uintptr_t)handle_value;
    if (ClientId) {
        ClientId->UniqueProcess = ProcessHandle ? ProcessHandle : (void*)(uintptr_t)4;
        ClientId->UniqueThread = (void*)(uintptr_t)handle_value;
    }

    NTSTATUS schedule_status = lwk_scheduler_enqueue_guest(
        (uint64_t)(uintptr_t)StartRoutine,
        (uint64_t)(uintptr_t)StartContext,
        thread->guest_ethread_va);
    if (!NT_SUCCESS(schedule_status)) {
        free(thread);
        return schedule_status;
    }

    runtime_trace_event("PsCreateSystemThread",
        (uintptr_t)*ThreadHandle, (uintptr_t)StartRoutine,
        (uintptr_t)StartContext, (uintptr_t)ProcessHandle,
        (uintptr_t)handle_value, STATUS_SUCCESS,
        "created; routine queued for post-driver phase");
    if (getenv("LWK_THREAD_CREATE_TRACE")) {
        fprintf(stderr,
                "[PS_CREATE_SYSTEM_THREAD] caller_rip=0x%016lx"
                " handle_slot=0x%016lx access=0x%08lx"
                " object_attrs=0x%016lx process=0x%016lx"
                " client_id=0x%016lx start_routine=0x%016lx"
                " context=0x%016lx handle=0x%016lx status=0x%08x scheduled=NO\n",
                (unsigned long)caller_rip,
                (unsigned long)(uintptr_t)ThreadHandle,
                (unsigned long)DesiredAccess,
                (unsigned long)(uintptr_t)ObjectAttributes,
                (unsigned long)(uintptr_t)ProcessHandle,
                (unsigned long)(uintptr_t)ClientId,
                (unsigned long)(uintptr_t)StartRoutine,
                (unsigned long)(uintptr_t)StartContext,
                (unsigned long)handle_value,
                (unsigned)STATUS_SUCCESS);
    }
    LOG_INFO("[PS_CREATE_SYSTEM_THREAD] caller_rip=0x%016lx start_routine=0x%016lx "
             "context=0x%016lx handle=0x%016lx status=0x%08x scheduled=NO",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)StartRoutine,
             (unsigned long)(uintptr_t)StartContext, (unsigned long)handle_value,
             (unsigned)STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void PsTerminateSystemThread(NTSTATUS ExitStatus) {
    runtime_trace_event("PsTerminateSystemThread", 0, 0, 0, 0, 0,
                        (uint32_t)ExitStatus, NULL);
    lwk_scheduler_terminate_current(ExitStatus);
}

__attribute__((ms_abi))
void* PsGetProcessDebugPort(void* Process) {
    system_environment_init_from_env();
    runtime_trace_event("PsGetProcessDebugPort", (uintptr_t)Process, 0, 0, 0,
                        (uintptr_t)g_system_environment.ProcessDebugPort,
                        STATUS_SUCCESS, NULL);
    return g_system_environment.ProcessDebugPort;
}

__attribute__((ms_abi))
NTSTATUS ObReferenceObjectByHandle(
    void* Handle,
    uint32_t DesiredAccess,
    void* ObjectType,
    uint32_t AccessMode,
    void** Object,
    void* HandleInformation
) {
    runtime_trace_stub_call("ObReferenceObjectByHandle");

    (void)DesiredAccess;
    (void)AccessMode;
    (void)HandleInformation;

    if (ObjectType && ObjectType != &g_lwk_file_object_type) {
        runtime_trace_event("ObRefTypeMismatch",
            (uintptr_t)ObjectType, (uintptr_t)&g_lwk_file_object_type, 0, 0,
            0, STATUS_OBJECT_TYPE_MISMATCH, NULL);
    }

    if (!Handle || !Object) {
        runtime_trace_stub_failure("ObReferenceObjectByHandle", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    void* obj = NULL;
    uint32_t obj_type = 0;
    NTSTATUS st = lwk_object_table_reference_by_handle_any(
        (uint64_t)Handle, &obj, &obj_type);

    runtime_trace_event("ObRefByHandle",
        (uintptr_t)Handle, (uintptr_t)obj, obj_type, 0,
        (uintptr_t)obj, st, NULL);

    if (!NT_SUCCESS(st)) {
        runtime_trace_stub_failure("ObReferenceObjectByHandle", st);
        return st;
    }

    if (ObjectType) {
        uint32_t expected = 0;
        if (ObjectType == &g_lwk_file_object_type) expected = LWK_OBJECT_TYPE_FILE;
        if (expected && expected != obj_type) {
            runtime_trace_stub_failure("ObReferenceObjectByHandle",
                                       STATUS_OBJECT_TYPE_MISMATCH);
            return STATUS_OBJECT_TYPE_MISMATCH;
        }
    }

    uint64_t result_object = 0;
    if (obj_type == LWK_OBJECT_TYPE_THREAD) {
        LWK_SYSTEM_THREAD_OBJECT* thread = (LWK_SYSTEM_THREAD_OBJECT*)obj;
        result_object = thread->guest_ethread_va;
        if (!result_object) {
            runtime_trace_stub_failure("ObReferenceObjectByHandle",
                                       STATUS_INVALID_HANDLE);
            return STATUS_INVALID_HANDLE;
        }
    } else if (obj_type == LWK_OBJECT_TYPE_SECTION) {
        if (!lwk_section_reference_object(obj, &result_object)) {
            runtime_trace_stub_failure("ObReferenceObjectByHandle",
                                       STATUS_INVALID_HANDLE);
            return STATUS_INVALID_HANDLE;
        }
    } else {
        /* Hand the guest the guest VA of the modeled FILE_OBJECT, never the
         * host pointer of the internal open. */
        result_object = (uint64_t)(uintptr_t)lwk_fs_reference_object(obj);
        if (!result_object) {
            runtime_trace_stub_failure("ObReferenceObjectByHandle",
                                       STATUS_INVALID_HANDLE);
            return STATUS_INVALID_HANDLE;
        }
    }

    guest_ptr_result_t object_out = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Object, sizeof(uint64_t), GUEST_ACCESS_WRITE);
    if (!object_out.host_ptr || object_out.available_bytes < sizeof(uint64_t)) {
        if (obj_type == LWK_OBJECT_TYPE_SECTION)
            lwk_section_dereference_object((void*)(uintptr_t)result_object);
        else if (obj_type != LWK_OBJECT_TYPE_THREAD)
            lwk_fs_dereference_object((void*)(uintptr_t)result_object);
        runtime_trace_stub_failure("ObReferenceObjectByHandle",
                                   STATUS_ACCESS_VIOLATION);
        return STATUS_ACCESS_VIOLATION;
    }
    memcpy(object_out.host_ptr, &result_object, sizeof(result_object));
    return STATUS_SUCCESS;
}

/* KBUGCHECK_REASON_CALLBACK_RECORD layout used by the Kernemul oracle. */
#define LWK_BUGCHECK_RECORD_CALLBACK_ROUTINE 0x10u
#define LWK_BUGCHECK_RECORD_COMPONENT        0x18u
#define LWK_BUGCHECK_RECORD_CHECKSUM         0x20u
#define LWK_BUGCHECK_RECORD_REASON           0x28u
#define LWK_BUGCHECK_RECORD_STATE            0x2Cu

static uint64_t lwk_stub_read_u64(uint64_t guest_va, uint64_t fallback);
static int lwk_stub_write_bytes(uint64_t guest_va, const void* bytes, size_t size);

__attribute__((ms_abi))
unsigned KeRegisterBugCheckReasonCallback(
    void* CallbackRecord,
    void* CallbackRoutine,
    ULONG Reason,
    const unsigned char* Component
) {
    runtime_trace_stub_call("KeRegisterBugCheckReasonCallback");
    runtime_trace_event("KeRegBugChkCB",
        (uintptr_t)CallbackRecord, (uintptr_t)CallbackRoutine,
        (uintptr_t)Reason, (uintptr_t)Component,
        1, 0, NULL);
    TRACE_STUB_ENTER(STUB_KEREGCB, (uint64_t)(uintptr_t)CallbackRecord, (uint64_t)(uintptr_t)CallbackRoutine);
    if (getenv("LWK_BCREG_LEGACY"))
        return 1;

    uint64_t base = (uint64_t)(uintptr_t)CallbackRecord;
    unsigned result = 0;
    if (base) {
        uint8_t state = (uint8_t)(lwk_stub_read_u64(
            base + LWK_BUGCHECK_RECORD_STATE, 0) & 0xFFu);
        if (state != 0) {
            result = 0;
        } else {
            uint64_t routine = (uint64_t)(uintptr_t)CallbackRoutine;
            uint64_t component = (uint64_t)(uintptr_t)Component;
            uint64_t checksum = routine + (uint64_t)Reason + component;
            uint32_t reason = (uint32_t)Reason;
            uint8_t registered = 1;
            if (lwk_stub_write_bytes(
                    base + LWK_BUGCHECK_RECORD_CALLBACK_ROUTINE,
                    &routine, sizeof(routine)) == 0 &&
                lwk_stub_write_bytes(
                    base + LWK_BUGCHECK_RECORD_COMPONENT,
                    &component, sizeof(component)) == 0 &&
                lwk_stub_write_bytes(
                    base + LWK_BUGCHECK_RECORD_CHECKSUM,
                    &checksum, sizeof(checksum)) == 0 &&
                lwk_stub_write_bytes(
                    base + LWK_BUGCHECK_RECORD_REASON,
                    &reason, sizeof(reason)) == 0 &&
                lwk_stub_write_bytes(
                    base + LWK_BUGCHECK_RECORD_STATE,
                    &registered, sizeof(registered)) == 0) {
                result = 1;
            }
        }
    }
    TRACE_STUB_EXIT(STUB_KEREGCB, result);
    return result;
}

__attribute__((ms_abi))
unsigned KeDeregisterBugCheckReasonCallback(
    void* CallbackRecord
) {
    runtime_trace_stub_call("KeDeregisterBugCheckReasonCallback");
    TRACE_STUB_ENTER(STUB_KEDEREGCB, (uint64_t)(uintptr_t)CallbackRecord, 0);
    uint64_t base = (uint64_t)(uintptr_t)CallbackRecord;
    unsigned registered = 0;
    if (base) {
        uint8_t state = (uint8_t)(lwk_stub_read_u64(
            base + LWK_BUGCHECK_RECORD_STATE, 0) & 0xFFu);
        if (state == 1) {
            uint8_t cleared = 0;
            (void)lwk_stub_write_bytes(
                base + LWK_BUGCHECK_RECORD_STATE,
                &cleared, sizeof(cleared));
            registered = 1;
        }
    }
    TRACE_STUB_EXIT(STUB_KEDEREGCB, registered);

    {
        const char* ret_off = getenv("LWK_KEDEREG_RET");
        if (ret_off) {
            uintptr_t off = (uintptr_t)strtoull(ret_off, NULL, 0);
            runtime_bp_install_at_image_offset(off);
        }
    }
    return registered;
}

__attribute__((ms_abi))
void ObfDereferenceObject(void* Object) {
    if (lwk_section_dereference_object(Object)) return;
    lwk_fs_dereference_object(Object);
}

static uint64_t lwk_stub_read_u64(uint64_t guest_va, uint64_t fallback) {
    if (!guest_va) return fallback;
    guest_ptr_result_t tr = runtime_guest_to_host(guest_va, sizeof(uint64_t),
                                                 GUEST_ACCESS_READ);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint64_t)) return fallback;
    uint64_t value = 0;
    memcpy(&value, tr.host_ptr, sizeof(value));
    return value;
}

static int lwk_stub_write_bytes(uint64_t guest_va, const void* bytes, size_t size) {
    if (!guest_va || !bytes || !size) return -1;
    guest_ptr_result_t tr = runtime_guest_to_host(guest_va, size,
                                                 GUEST_ACCESS_WRITE);
    if (!tr.host_ptr || tr.available_bytes < size) return -1;
    memcpy(tr.host_ptr, bytes, size);
    return 0;
}

static uint64_t lwk_stub_current_process_va(void) {
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    if (thread->guest_process_va) return thread->guest_process_va;
    if (thread->guest_kthread_va) {
        uint64_t process = lwk_stub_read_u64(
            thread->guest_kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET, 0);
        if (process) return process;
    }
    uint64_t ps_initial = 0;
    if (lwk_guest_module_find_export("ntoskrnl.exe",
                                     "PsInitialSystemProcess",
                                     &ps_initial) == 0 && ps_initial) {
        uint64_t process = lwk_stub_read_u64(ps_initial, 0);
        if (process) return process;
    }
    return 0;
}

__attribute__((ms_abi))
void* IoGetCurrentProcess(void) {
    uint64_t process = lwk_stub_current_process_va();
    if (!process) process = 0xFFFFF80000001000ULL;
    return (void*)(uintptr_t)process;
}

__attribute__((ms_abi))
uint64_t PsGetCurrentProcessId(void) {
    uint64_t process = lwk_stub_current_process_va();
    return lwk_stub_read_u64(
        process + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET, 4);
}

__attribute__((ms_abi))
uint64_t PsGetCurrentThreadProcessId(void) {
    return PsGetCurrentProcessId();
}

__attribute__((ms_abi))
uint64_t PsGetCurrentThreadId(void) {
    uint64_t pid = PsGetCurrentProcessId();
    if (pid) return pid + 4;
    return 8;
}

__attribute__((ms_abi))
NTSTATUS ObReferenceObjectByPointer(void* Object, ULONG DesiredAccess,
                                    void* ObjectType, uint8_t AccessMode) {
    runtime_trace_stub_call("ObReferenceObjectByPointer");
    (void)DesiredAccess;
    (void)ObjectType;
    (void)AccessMode;
    if (!Object) {
        runtime_trace_stub_failure("ObReferenceObjectByPointer",
                                   STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
uint64_t PsGetProcessId(void* Process) {
    if (!Process) return 0;
    return lwk_stub_read_u64(
        (uintptr_t)Process + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET, 0);
}

__attribute__((ms_abi))
char* PsGetProcessImageFileName(void* Process) {
    if (!Process) return NULL;
    return (char*)((uintptr_t)Process +
                   LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET);
}

__attribute__((ms_abi))
void* PsGetProcessSectionBaseAddress(void* Process) {
    if (!Process) return NULL;
    return (void*)(uintptr_t)lwk_stub_read_u64(
        (uintptr_t)Process + LWK_CONTEXT_EPROCESS_SECTION_BASE_ADDRESS_OFFSET, 0);
}

__attribute__((ms_abi))
uint32_t PsGetProcessSessionId(void* Process) {
    if (!Process) return 0;
    uint64_t pid = PsGetProcessId(Process);
    if (pid == 4) return 0;
    uint64_t session = lwk_stub_read_u64(
        (uintptr_t)Process + LWK_CONTEXT_EPROCESS_SESSION_OFFSET, 0);
    if (!session) return 0;
    guest_ptr_result_t tr = runtime_guest_to_host(
        session + 8, sizeof(uint32_t), GUEST_ACCESS_READ);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint32_t)) return 0;
    uint32_t id = 0;
    memcpy(&id, tr.host_ptr, sizeof(id));
    return id;
}

__attribute__((ms_abi))
NTSTATUS PsGetProcessExitStatus(void* Process) {
    if (!Process) return STATUS_INVALID_PARAMETER;
    runtime_trace_stub_call("PsGetProcessExitStatus");
    return STATUS_PENDING;
}

__attribute__((ms_abi))
NTSTATUS PsGetThreadExitStatus(void* Thread) {
    if (!Thread) return STATUS_INVALID_PARAMETER;
    runtime_trace_stub_call("PsGetThreadExitStatus");
    return STATUS_PENDING;
}

__attribute__((ms_abi))
NTSTATUS PsAcquireProcessExitSynchronization(void* Process) {
    runtime_trace_stub_call("PsAcquireProcessExitSynchronization");
    /* nt!PsAcquireProcessExitSynchronization calls
     * ExAcquireRundownProtection(&Process->RundownProtect) at +0x1E8 and maps
     * failure to STATUS_PROCESS_IS_TERMINATING. */
    if (!Process) return STATUS_INVALID_PARAMETER;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Process + 0x1e8u, sizeof(uint64_t),
        GUEST_ACCESS_READ);
    const char* diag = getenv("LWK_CALLBACK_DIAG");
    if (diag && *diag && strcmp(diag, "0") != 0)
        fprintf(stderr,
                "[PS_ACQUIRE_EXIT_SYNC] process=0x%016" PRIX64
                " rundown_mapped=%d\n",
                (uint64_t)(uintptr_t)Process, tr.host_ptr != NULL);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint64_t))
        return STATUS_INVALID_PARAMETER;
    uint64_t rundown = 0;
    memcpy(&rundown, tr.host_ptr, sizeof(rundown));
    /* The modeled system process has no exit in progress: an initialized
     * (zero) rundown block is acquirable, matching ExAcquireRundownProtection. */
    (void)rundown;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void PsReleaseProcessExitSynchronization(void* Process) {
    runtime_trace_stub_call("PsReleaseProcessExitSynchronization");
    (void)Process;
}

static LWK_GUEST_OBJECT g_fake_client_process_object;
static LWK_GUEST_OBJECT g_fake_client_session_object;
static LWK_GUEST_OBJECT g_fake_client_image_object;

static void lwk_fake_client_apply_patches(uint8_t* host) {
    const char* path = getenv("LWK_PSLOOKUP_FAKE_PATCH_FILE");
    if (!path || !*path) return;
    FILE* fp = fopen(path, "r");
    if (!fp) return;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char* p = line;
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '#' || *p == '\n' || *p == '\0') continue;
        unsigned long offset = strtoul(p, &p, 0);
        if (offset >= LWK_PAGE_SIZE) continue;
        while (*p == ' ' || *p == '\t') ++p;
        while (*p && *p != '\n' && offset < LWK_PAGE_SIZE) {
            while (*p == ' ' || *p == '\t' || *p == ',') ++p;
            if (!*p || *p == '\n' || *p == '#') break;
            char* end = NULL;
            unsigned long value = strtoul(p, &end, 16);
            if (end == p) break;
            host[offset++] = (uint8_t)value;
            p = end;
        }
    }
    fclose(fp);
}

static uint64_t lwk_fake_client_eprocess(uint64_t pid, const char* name) {
    if (!g_fake_client_process_object.guest_va) {
        if (lwk_guest_kernel_alloc_paged(LWK_PAGE_SIZE, LWK_PAGE_SIZE,
                                         "Process.EPROCESS.fake_client",
                                         &g_fake_client_process_object) != 0)
            return 0;
    }
    uint8_t* host = (uint8_t*)g_fake_client_process_object.host_ptr;
    memset(host, 0, LWK_PAGE_SIZE);
    uint64_t dtb = UINT64_C(0x100000000);
    uint32_t active_threads = 1;
    uint64_t section_base = UINT64_C(0x140000000);
    if (!g_fake_client_image_object.guest_va &&
        lwk_guest_kernel_alloc_paged(LWK_PAGE_SIZE, LWK_PAGE_SIZE,
                                     "Process.Image.fake_client",
                                     &g_fake_client_image_object) == 0) {
        uint8_t* img = (uint8_t*)g_fake_client_image_object.host_ptr;
        memset(img, 0, LWK_PAGE_SIZE);
        const uint8_t dos[0x20] = {
            'M','Z',0x90,0x00,0x03,0x00,0x00,0x00,
            0x04,0x00,0x00,0x00,0xff,0xff,'R','I',
            'O','T',0x00,0x00,0x07,0x14,0x03,0xba,
            0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00
        };
        memcpy(img, dos, sizeof(dos));
        uint32_t pe_off = 0x80;
        memcpy(img + 0x3c, &pe_off, sizeof(pe_off));
        const uint8_t pe_sig[4] = { 'P', 'E', 0, 0 };
        memcpy(img + pe_off, pe_sig, sizeof(pe_sig));
        const char* image_file = getenv("LWK_PSLOOKUP_FAKE_IMAGE_FILE");
        if (image_file && *image_file) {
            FILE* fp = fopen(image_file, "rb");
            if (fp) {
                size_t got = fread(img, 1, LWK_PAGE_SIZE, fp);
                fclose(fp);
                fprintf(stderr, "[PS_LOOKUP] image file=%s bytes=%zu\n",
                        image_file, got);
            }
        }
    }
    if (g_fake_client_image_object.guest_va)
        section_base = g_fake_client_image_object.guest_va;
    if (!g_fake_client_session_object.guest_va &&
        lwk_guest_kernel_alloc_paged(LWK_PAGE_SIZE, LWK_PAGE_SIZE,
                                     "Process.Session.fake_client",
                                     &g_fake_client_session_object) == 0) {
        uint8_t* session = (uint8_t*)g_fake_client_session_object.host_ptr;
        memset(session, 0, LWK_PAGE_SIZE);
        uint32_t session_id = 1;
        memcpy(session + 8, &session_id, sizeof(session_id));
    }
    uint64_t session = g_fake_client_session_object.guest_va;
    memcpy(host + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET, &pid, 8);
    memcpy(host + LWK_CONTEXT_EPROCESS_DIRECTORY_TABLE_BASE_OFFSET, &dtb, 8);
    memcpy(host + LWK_CONTEXT_EPROCESS_SECTION_BASE_ADDRESS_OFFSET,
           &section_base, 8);
    memcpy(host + LWK_CONTEXT_EPROCESS_ACTIVE_THREADS_OFFSET,
           &active_threads, sizeof(active_threads));
    memcpy(host + 0x2e8, &session, sizeof(session));
    size_t len = strlen(name);
    if (len > 15) len = 15;
    memcpy(host + LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET, name, len);
    host[0x90] = 8;
    lwk_fake_client_apply_patches(host);
    memcpy(host + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET, &pid, 8);
    return g_fake_client_process_object.guest_va;
}

static uint64_t g_fake_client_notified_pid = 0;
static int g_fake_client_notify_busy = 0;

static void lwk_notify_fake_client_create(uint64_t pid, uint64_t process,
                                           const char* name) {
    if (!name || !*name || g_fake_client_notify_busy) return;
    if (g_fake_client_notified_pid == pid) return;
    g_fake_client_notified_pid = pid;
    g_fake_client_notify_busy = 1;
    uint64_t info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 0x100, 0x4E435450u);
    if (info) {
        uint8_t zero[0x100];
        memset(zero, 0, sizeof(zero));
        (void)lwk_model_write_guest(info, zero, sizeof(zero));
        uint64_t size = 0x48;
        uint32_t flags = 1;
        uint64_t parent = 4;
        uint64_t creating_process = 4;
        uint64_t creating_thread = 0x800;
        uint64_t image_name = info + 0x60;
        uint64_t image_buffer = info + 0x80;
        size_t nlen = strlen(name);
        if (nlen > 63) nlen = 63;
        uint32_t image_length = (uint32_t)(nlen * 2);
        uint32_t image_maximum = image_length + 2;
        (void)lwk_model_write_guest(info + 0x00, &size, 8);
        (void)lwk_model_write_guest(info + 0x08, &flags, 4);
        (void)lwk_model_write_guest(info + 0x10, &parent, 8);
        (void)lwk_model_write_guest(info + 0x18, &creating_process, 8);
        (void)lwk_model_write_guest(info + 0x20, &creating_thread, 8);
        (void)lwk_model_write_guest(info + 0x30, &image_name, 8);
        (void)lwk_model_write_guest(image_name + 0, &image_length, 2);
        (void)lwk_model_write_guest(image_name + 2, &image_maximum, 2);
        (void)lwk_model_write_guest(image_name + 8, &image_buffer, 8);
        for (size_t i = 0; i <= nlen; ++i) {
            uint16_t ch = i < nlen ? (uint16_t)(unsigned char)name[i] : 0;
            (void)lwk_model_write_guest(image_buffer + i * 2, &ch, 2);
        }
        uint64_t result = 0;
        int rc = lwk_kernel_callbacks_invoke_kind(1, process, pid, info, 0,
                                                  &result);
        fprintf(stderr,
                "[PS_LOOKUP_NOTIFY] pid=%" PRIu64 " process=0x%016" PRIX64
                " name=%s invoked=%d result=0x%016" PRIX64 "\n",
                pid, process, name, rc, result);
    }
    g_fake_client_notify_busy = 0;
}

__attribute__((ms_abi))
NTSTATUS PsLookupProcessByProcessId(uint64_t ProcessId, void** ProcessOut) {
    runtime_trace_stub_call("PsLookupProcessByProcessId");
    uint64_t eprocess = 0;
    if (ProcessId >= 4 && !(ProcessId & 3u)) {
        size_t index = (size_t)(ProcessId / 4u) - 1u;
        if (index < LWK_MODEL_PROCESS_COUNT)
            eprocess = lwk_model_process_eprocess(index);
    }
    if (!eprocess) eprocess = lwk_host_process_eprocess(ProcessId);
    if (!eprocess) {
        const char* fake_name = getenv("LWK_PSLOOKUP_FAKE_NAME");
        if (fake_name && *fake_name &&
            lwk_pid_cmdline_matches(ProcessId, fake_name)) {
            eprocess = lwk_fake_client_eprocess(ProcessId, fake_name);
            fprintf(stderr, "[PS_LOOKUP] pid=%" PRIu64 " fake name=%s"
                    " eprocess=0x%016" PRIX64 "\n",
                    ProcessId, fake_name, eprocess);
            extern int g_runtime_trace_stub_live;
            g_runtime_trace_stub_live = 1;
            lwk_notify_fake_client_create(ProcessId, eprocess, fake_name);
        } else {
            fprintf(stderr, "[PS_LOOKUP] pid=%" PRIu64 " miss\n", ProcessId);
            return STATUS_INVALID_CID;
        }
    } else {
        fprintf(stderr, "[PS_LOOKUP] pid=%" PRIu64 " model eprocess=0x%016"
                PRIX64 "\n", ProcessId, eprocess);
    }
    if (!eprocess) return STATUS_INSUFFICIENT_RESOURCES;
    {
        const char* force_path = getenv("LWK_PSLOOKUP_FORCE_EPROCESS_FILE");
        if (force_path && *force_path) {
            FILE* fp = fopen(force_path, "r");
            if (fp) {
                unsigned long long forced = 0;
                if (fscanf(fp, "%llx", &forced) == 1 && forced) {
                    eprocess = (uint64_t)forced;
                    fprintf(stderr,
                            "[PS_LOOKUP] pid=%" PRIu64
                            " forced eprocess=0x%016" PRIX64 "\n",
                            ProcessId, eprocess);
                }
                fclose(fp);
            }
        }
    }
    if (ProcessOut) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)ProcessOut, sizeof(uint64_t),
            GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= sizeof(uint64_t))
            memcpy(tr.host_ptr, &eprocess, sizeof(eprocess));
        else
            *ProcessOut = (void*)(uintptr_t)eprocess;
    }
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS PsLookupThreadByThreadId(uint64_t ThreadId, void** ThreadOut) {
    runtime_trace_stub_call("PsLookupThreadByThreadId");
    if (!ThreadOut) return STATUS_INVALID_PARAMETER;
    uint64_t ethread = lwk_model_thread_ethread(ThreadId, 0);
    if (!ethread) return STATUS_INSUFFICIENT_RESOURCES;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)ThreadOut, sizeof(ethread), GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= sizeof(ethread))
        memcpy(tr.host_ptr, &ethread, sizeof(ethread));
    else
        *ThreadOut = (void*)(uintptr_t)ethread;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void* PsGetThreadProcess(void* Thread) {
    runtime_trace_stub_call("PsGetThreadProcess");
    if (!Thread) return NULL;
    return (void*)(uintptr_t)lwk_stub_read_u64(
        (uintptr_t)Thread + 0x220u, 0);
}

__attribute__((ms_abi))
void* PsGetProcessWin32Process(void* Process) {
    runtime_trace_stub_call("PsGetProcessWin32Process");
    if (!Process) return NULL;
    uint64_t win32_process = lwk_stub_read_u64(
        (uintptr_t)Process + 0x310u, 0);
    return (void*)(uintptr_t)win32_process;
}

__attribute__((ms_abi))
void* PsGetProcessPeb(void* Process) {
    runtime_trace_stub_call("PsGetProcessPeb");
    if (!Process) return NULL;
    return (void*)(uintptr_t)lwk_stub_read_u64(
        (uintptr_t)Process + 0x2e0u, 0);
}

__attribute__((ms_abi))
unsigned char PsGetProcessExitProcessCalled(void* Process) {
    runtime_trace_stub_call("PsGetProcessExitProcessCalled");
    if (!Process) return 0;
    uint64_t flags = lwk_stub_read_u64((uintptr_t)Process + 0x1f4u, 0);
    return (flags & 4u) ? 1 : 0;
}

__attribute__((ms_abi))
unsigned char PsIsProtectedProcessLight(void* Process) {
    (void)Process;
    runtime_trace_stub_call("PsIsProtectedProcessLight");
    /* The LWK process model has no protected-light processes; Arctic's
     * reference implementation also answers zero for every process. */
    return 0;
}

__attribute__((ms_abi))
unsigned char PsIsProtectedProcess(void* Process) {
    (void)Process;
    runtime_trace_stub_call("PsIsProtectedProcess");
    /* Model _EPROCESS protection byte (offset 0x5FA, low 3 bits) as zero for
     * all modeled processes, matching the zero-initialized EPROCESS objects. */
    return 0;
}

__attribute__((ms_abi))
void* ObReferenceProcessHandleTable(void* Process) {
    runtime_trace_stub_call("ObReferenceProcessHandleTable");
    if (!Process) return NULL;
    /* EPROCESS.ObjectTable (+0x300) is not populated by the LWK process
     * model yet, so modeled processes have no handle table and the caller
     * correctly skips enumeration. */
    uint64_t table = lwk_stub_read_u64(
        (uintptr_t)Process + 0x300u, 0);
    return (void*)(uintptr_t)table;
}

__attribute__((ms_abi))
NTSTATUS NtTraceControl(ULONG RequestCode, void* InputBuffer,
                        ULONG InputBufferLength, void* OutputBuffer,
                        ULONG OutputBufferLength, ULONG* ReturnLength) {
    runtime_trace_stub_call("NtTraceControl");
    const char* diag = getenv("LWK_STUB_ARG_DIAG");
    if (RequestCode == 42 || RequestCode == 43) {
        /* EtwMaxLoggers / EtwMaxPmcCounter are fixed-size ULONG queries. */
        if (!OutputBuffer || OutputBufferLength < sizeof(ULONG))
            return STATUS_INVALID_PARAMETER;
        ULONG value = (RequestCode == 42) ? 64u : 4u;
        if (lwk_model_write_guest((uint64_t)(uintptr_t)OutputBuffer,
                                  &value, sizeof(value)) != 1)
            return STATUS_ACCESS_VIOLATION;
        if (ReturnLength) {
            ULONG out_len = sizeof(value);
            if (lwk_model_write_guest((uint64_t)(uintptr_t)ReturnLength,
                                      &out_len, sizeof(out_len)) != 1)
                return STATUS_ACCESS_VIOLATION;
        }
        if (diag && *diag)
            fprintf(stderr,
                    "[NtTraceControl] request=0x%lX out=0x%016" PRIX64
                    " value=%lu -> STATUS_SUCCESS\n",
                    (unsigned long)RequestCode,
                    (uint64_t)(uintptr_t)OutputBuffer, (unsigned long)value);
        return STATUS_SUCCESS;
    }
    if (ReturnLength) {
        ULONG zero = 0;
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)ReturnLength, sizeof(zero),
            GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= sizeof(zero))
            memcpy(tr.host_ptr, &zero, sizeof(zero));
    }
    if (diag && *diag) {
        fprintf(stderr,
                "[NtTraceControl] request=0x%lX in=0x%016" PRIX64 "/%lu"
                " out=0x%016" PRIX64 "/%lu retlen=0x%016" PRIX64
                " -> STATUS_SUCCESS\n",
                (unsigned long)RequestCode,
                (uint64_t)(uintptr_t)InputBuffer,
                (unsigned long)InputBufferLength,
                (uint64_t)(uintptr_t)OutputBuffer,
                (unsigned long)OutputBufferLength,
                (uint64_t)(uintptr_t)ReturnLength);
    }
    (void)InputBuffer;
    (void)OutputBuffer;
    /* Kernemul models NtTraceControl as a no-op trace manager: there is no
     * ETW session in this environment, ReturnLength is zero, and the call
     * succeeds. */
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS SeLocateProcessImageName(void* Process, void** ImageFileName) {
    runtime_trace_stub_call("SeLocateProcessImageName");
    if (!Process || !ImageFileName) return STATUS_INVALID_PARAMETER;
    char name[32];
    memset(name, 0, sizeof(name));
    size_t name_len = 0;
    {
        guest_ptr_result_t nr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)Process +
                LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET,
            15, GUEST_ACCESS_READ);
        if (nr.host_ptr && nr.available_bytes) {
            const char* src = (const char*)nr.host_ptr;
            size_t n = nr.available_bytes < 15 ? nr.available_bytes : 15;
            while (name_len < n && src[name_len] &&
                   (unsigned char)src[name_len] >= 0x20 &&
                   (unsigned char)src[name_len] < 0x7f)
                ++name_len;
            memcpy(name, src, name_len);
            name[name_len] = '\0';
        }
    }
    const char* prefix = "\\Device\\HarddiskVolume1\\Windows\\System32\\";
    char full_path[192];
    const char* registered_path =
        lwk_model_process_image_path((uint64_t)(uintptr_t)Process);
    if (registered_path && *registered_path)
        snprintf(full_path, sizeof(full_path), "%s", registered_path);
    else
        snprintf(full_path, sizeof(full_path), "%s%s", prefix, name);
    size_t chars = strlen(full_path);
    PUNICODE_STRING us = (PUNICODE_STRING)ExAllocatePoolWithTag(
        0, sizeof(UNICODE_STRING), 0x4E455049u); /* 'IPEN' */
    if (!us) return STATUS_INSUFFICIENT_RESOURCES;
    size_t bytes = chars * sizeof(uint16_t);
    uint16_t* buffer = (uint16_t*)ExAllocatePoolWithTag(
        0, bytes + sizeof(uint16_t), 0x4E455049u);
    if (!buffer) {
        ExFreePoolWithTag(us, 0x4E455049u);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (size_t i = 0; i < chars; ++i)
        buffer[i] = (uint16_t)(unsigned char)full_path[i];
    buffer[chars] = 0;
    {
        UNICODE_STRING local;
        memset(&local, 0, sizeof(local));
        local.Length = (USHORT)bytes;
        local.MaximumLength = (USHORT)(bytes + sizeof(uint16_t));
        local.Buffer = buffer;
        if (lwk_model_write_guest((uint64_t)(uintptr_t)us, &local,
                                  sizeof(local)) != 1) {
            memcpy(us, &local, sizeof(local));
        }
    }
    uint64_t out_ptr = (uint64_t)(uintptr_t)us;
    if (lwk_model_write_guest((uint64_t)(uintptr_t)ImageFileName,
                              &out_ptr, sizeof(out_ptr)) != 1)
        memcpy(ImageFileName, &out_ptr, sizeof(out_ptr));
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwQueryInformationProcess(void* ProcessHandle,
                                   ULONG ProcessInformationClass,
                                   void* ProcessInformation,
                                   ULONG ProcessInformationLength,
                                   ULONG* ReturnLength) {
    runtime_trace_stub_call("ZwQueryInformationProcess");
    void* process = NULL;
    uint32_t object_type = 0;
    if (!ProcessHandle ||
        (uint64_t)(uintptr_t)ProcessHandle == UINT64_MAX) {
        process = lwk_stub_current_process_va();
    } else if (lwk_object_table_reference_by_handle_any(
                   (uint64_t)(uintptr_t)ProcessHandle, &process,
                   &object_type) != STATUS_SUCCESS) {
        uint64_t h = (uint64_t)(uintptr_t)ProcessHandle;
        /* Kernel callers sometimes pass an EPROCESS pointer directly in
         * this model; accept kernel pointers, otherwise report bad handle. */
        if (h >= UINT64_C(0xFFFF800000000000) ||
            (h >= UINT64_C(0x0000700000000000) &&
             h < UINT64_C(0x0000800000000000)))
            process = ProcessHandle;
        else
            return STATUS_INVALID_HANDLE;
    }
    if (!process) return STATUS_INVALID_HANDLE;

    uint64_t pid = lwk_stub_read_u64(
        (uintptr_t)process + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET, 4);
    const char* diag = getenv("LWK_STUB_ARG_DIAG");
    if (diag && *diag)
        fprintf(stderr,
                "[ZwQueryInformationProcess] handle=0x%016" PRIX64
                " process=0x%016" PRIX64 " class=%lu len=%lu pid=%" PRIu64 "\n",
                (uint64_t)(uintptr_t)ProcessHandle,
                (uint64_t)(uintptr_t)process,
                (unsigned long)ProcessInformationClass,
                (unsigned long)ProcessInformationLength, pid);

    uint8_t out[0x200];
    memset(out, 0, sizeof(out));
    ULONG required = 0;
    NTSTATUS status = STATUS_SUCCESS;
    switch (ProcessInformationClass) {
    case 0: { /* ProcessBasicInformation */
        required = 0x30;
        uint64_t peb = lwk_stub_read_u64((uintptr_t)process + 0x2e0u, 0);
        uint64_t inherited = lwk_stub_read_u64((uintptr_t)process + 0x1d8u, 4);
        memcpy(out + 0x08, &peb, 8);
        memcpy(out + 0x18, &(LONG){ 8 }, 4);
        memcpy(out + 0x20, &pid, 8);
        memcpy(out + 0x28, &inherited, 8);
        break;
    }
    case 7: { /* ProcessDebugPort */
        required = 8;
        uint64_t debug_port = 0;
        memcpy(out, &debug_port, sizeof(debug_port));
        break;
    }
    case 26: { /* ProcessWow64Information */
        required = 8;
        uint64_t wow64 = 0;
        memcpy(out, &wow64, sizeof(wow64));
        break;
    }
    case 27: { /* ProcessImageFileName (UNICODE_STRING + path) */
        char name[32];
        memset(name, 0, sizeof(name));
        guest_ptr_result_t nr = runtime_guest_to_host(
            (uintptr_t)process + LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET,
            sizeof(name) - 1, GUEST_ACCESS_READ);
        if (nr.host_ptr && nr.available_bytes)
            memcpy(name, nr.host_ptr,
                   nr.available_bytes < sizeof(name) - 1
                       ? nr.available_bytes : sizeof(name) - 1);
        const char* prefix = "\\SystemRoot\\System32\\";
        char full[128];
        snprintf(full, sizeof(full), "%s%s", prefix, name);
        size_t n = strlen(full);
        uint16_t len_bytes = (uint16_t)(n * 2);
        uint16_t max_bytes = (uint16_t)(len_bytes + 2);
        uint64_t buffer_va = (uint64_t)(uintptr_t)ProcessInformation + 0x10u;
        memcpy(out + 0x00, &len_bytes, 2);
        memcpy(out + 0x02, &max_bytes, 2);
        memcpy(out + 0x08, &buffer_va, 8);
        for (size_t i = 0; i < n; ++i)
            out[0x10 + i * 2] = (uint8_t)full[i];
        required = (ULONG)(0x10 + max_bytes);
        break;
    }
    case 30: { /* ProcessDebugObjectHandle */
        required = 8;
        uint64_t handle = 0;
        memcpy(out, &handle, sizeof(handle));
        status = NTSTATUS_VALUE(0xC0000353); /* STATUS_PORT_NOT_SET */
        break;
    }
    case 31: { /* ProcessDebugFlags: 1 means no debug inheritance */
        required = 4;
        uint32_t flags = 1;
        memcpy(out, &flags, sizeof(flags));
        break;
    }
    case 37: { /* ProcessImageInformation: SECTION_IMAGE_INFORMATION (0x40) */
        required = 0x40;
        uint64_t transfer = 0;
        uint64_t max_stack = 0x100000;
        uint64_t commit_stack = 0x1000;
        uint32_t subsystem = 3; /* IMAGE_SUBSYSTEM_WINDOWS_CUI */
        uint16_t sub_minor = 0;
        uint16_t sub_major = 10;
        uint16_t characteristics = 0x0022;
        uint16_t dll_characteristics = 0x8160;
        uint16_t machine = 0x8664;
        uint8_t contains_code = 1;
        uint32_t image_file_size = 0x1000;
        memcpy(out + 0x00, &transfer, 8);
        memcpy(out + 0x10, &max_stack, 8);
        memcpy(out + 0x18, &commit_stack, 8);
        memcpy(out + 0x20, &subsystem, 4);
        memcpy(out + 0x24, &sub_minor, 2);
        memcpy(out + 0x26, &sub_major, 2);
        memcpy(out + 0x2c, &characteristics, 2);
        memcpy(out + 0x2e, &dll_characteristics, 2);
        memcpy(out + 0x30, &machine, 2);
        out[0x32] = contains_code;
        memcpy(out + 0x38, &image_file_size, 4);
        break;
    }
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
    if (ProcessInformationLength < required) {
        status = STATUS_INFO_LENGTH_MISMATCH;
    } else if (ProcessInformation) {
        size_t copy_len = required <= sizeof(out) ? required : sizeof(out);
        if (lwk_model_write_guest((uint64_t)(uintptr_t)ProcessInformation,
                                  out, copy_len) != 1) {
            /* lwk_guest_call_msabi runs the caller on the host stack; accept
             * those output pointers as well as guest address-space pointers. */
            memcpy(ProcessInformation, out, copy_len);
        }
    } else if (required != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (ReturnLength) {
        ULONG rlen = required;
        if (lwk_model_write_guest((uint64_t)(uintptr_t)ReturnLength,
                                  &rlen, sizeof(rlen)) != 1)
            memcpy(ReturnLength, &rlen, sizeof(rlen));
    }
    return status;
}

__attribute__((ms_abi))
NTSTATUS ObOpenObjectByPointer(void* Object, ULONG HandleAttributes,
                              void* PassedAccessState, ULONG DesiredAccess,
                              void* ObjectType, uint8_t AccessMode,
                              void** Handle) {
    runtime_trace_stub_call("ObOpenObjectByPointer");
    (void)HandleAttributes;
    (void)PassedAccessState;
    (void)ObjectType;
    (void)AccessMode;
    if (!Object || !Handle) return STATUS_INVALID_PARAMETER;
    uint64_t handle_value = 0;
    if (!lwk_object_table_create_handle(Object, 3, &handle_value))
        return STATUS_INSUFFICIENT_RESOURCES;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Handle, sizeof(handle_value), GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= sizeof(handle_value))
        memcpy(tr.host_ptr, &handle_value, sizeof(handle_value));
    else
        *Handle = (void*)(uintptr_t)handle_value;
    LOG_INFO("[ObOpenObjectByPointer] object=0x%016" PRIX64
             " access=0x%lX -> handle=0x%" PRIX64 "\n",
             (uint64_t)(uintptr_t)Object, (unsigned long)DesiredAccess,
             handle_value);
    return STATUS_SUCCESS;
}

static size_t lwk_object_ascii_name(void* object, char* out, size_t cap) {
    if (!object || !out || cap < 2) return 0;
    out[0] = '\0';
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)object + LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET,
        16, GUEST_ACCESS_READ);
    if (!tr.host_ptr || tr.available_bytes == 0) return 0;
    size_t n = tr.available_bytes < 15 ? tr.available_bytes : 15;
    const char* src = (const char*)tr.host_ptr;
    size_t len = 0;
    while (len < n && src[len] && (unsigned char)src[len] >= 0x20 &&
           (unsigned char)src[len] < 0x7f) {
        out[len] = src[len];
        ++len;
    }
    out[len] = '\0';
    return len;
}

static NTSTATUS lwk_query_object_write(void* buffer, ULONG length,
                                       const void* data, size_t required,
                                       ULONG* return_length) {
    ULONG req32 = (ULONG)required;
    if (return_length) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)return_length, sizeof(req32),
            GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= sizeof(req32))
            memcpy(tr.host_ptr, &req32, sizeof(req32));
    }
    if (!buffer || length < required)
        return STATUS_INFO_LENGTH_MISMATCH;
    if (lwk_model_write_guest((uint64_t)(uintptr_t)buffer, data, required) != 1)
        return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwQueryObject(void* Handle, ULONG ObjectInformationClass,
                       void* ObjectInformation, ULONG ObjectInformationLength,
                       ULONG* ReturnLength) {
    runtime_trace_stub_call("ZwQueryObject");
    void* object = NULL;
    uint32_t object_type = 0;
    uint64_t handle_value = (uint64_t)(uintptr_t)Handle;
    NTSTATUS ref_status = lwk_object_table_reference_by_handle_any(
        handle_value, &object, &object_type);
    char name[16];
    size_t name_len = lwk_object_ascii_name(object, name, sizeof(name));
    const char* type_name = name_len ? "Process" : "Thread";
    if (ref_status != STATUS_SUCCESS) {
        fprintf(stderr,
                "[ZwQueryObject] handle=0x%016" PRIX64 " class=%lu len=%lu"
                " -> handle not found (0x%08X)\n",
                handle_value, (unsigned long)ObjectInformationClass,
                (unsigned long)ObjectInformationLength,
                (unsigned)ref_status);
        return ref_status;
    }
    if (ObjectInformationClass == 0) {
        uint8_t basic[0x38];
        memset(basic, 0, sizeof(basic));
        uint32_t granted = 0x1F0FFFu;
        uint32_t handles = 1;
        uint32_t pointers = 1;
        memcpy(basic + 0x04, &granted, 4);
        memcpy(basic + 0x08, &handles, 4);
        memcpy(basic + 0x0c, &pointers, 4);
        NTSTATUS st = lwk_query_object_write(
            ObjectInformation, ObjectInformationLength, basic, sizeof(basic),
            ReturnLength);
        fprintf(stderr,
                "[ZwQueryObject] handle=0x%016" PRIX64 " class=0 object=%s"
                " len=%lu -> 0x%08X\n",
                handle_value, type_name,
                (unsigned long)ObjectInformationLength, (unsigned)st);
        return st;
    }
    if (ObjectInformationClass == 1) {
        uint16_t wname[16];
        size_t wlen = name_len;
        if (!wlen) {
            const char* fallback = type_name;
            wlen = strlen(fallback);
            if (wlen > 15) wlen = 15;
            for (size_t i = 0; i < wlen; ++i)
                wname[i] = (uint16_t)(unsigned char)fallback[i];
        } else {
            for (size_t i = 0; i < wlen; ++i)
                wname[i] = (uint16_t)(unsigned char)name[i];
        }
        uint8_t info[0x10 + 32];
        memset(info, 0, sizeof(info));
        uint16_t len_bytes = (uint16_t)(wlen * 2u);
        uint16_t max_bytes = (uint16_t)((wlen + 1u) * 2u);
        uint64_t buf_ptr = (uint64_t)(uintptr_t)ObjectInformation + 0x10u;
        memcpy(info + 0x00, &len_bytes, 2);
        memcpy(info + 0x02, &max_bytes, 2);
        memcpy(info + 0x08, &buf_ptr, 8);
        memcpy(info + 0x10, wname, len_bytes);
        info[0x10 + len_bytes] = 0;
        info[0x10 + len_bytes + 1] = 0;
        size_t required = 0x10u + max_bytes;
        NTSTATUS st = lwk_query_object_write(
            ObjectInformation, ObjectInformationLength, info, required,
            ReturnLength);
        fprintf(stderr,
                "[ZwQueryObject] handle=0x%016" PRIX64 " class=1 name=%s"
                " len=%lu req=%zu -> 0x%08X\n",
                handle_value, name_len ? name : type_name,
                (unsigned long)ObjectInformationLength, required,
                (unsigned)st);
        return st;
    }
    if (ObjectInformationClass == 2) {
        uint8_t info[0x68 + 32];
        memset(info, 0, sizeof(info));
        size_t type_len = strlen(type_name);
        uint16_t len_bytes = (uint16_t)(type_len * 2u);
        uint16_t max_bytes = (uint16_t)((type_len + 1u) * 2u);
        uint64_t buf_ptr = (uint64_t)(uintptr_t)ObjectInformation + 0x68u;
        memcpy(info + 0x00, &len_bytes, 2);
        memcpy(info + 0x02, &max_bytes, 2);
        memcpy(info + 0x08, &buf_ptr, 8);
        uint32_t total_objects = 1;
        uint32_t total_handles = 1;
        memcpy(info + 0x10, &total_objects, 4);
        memcpy(info + 0x14, &total_handles, 4);
        memcpy(info + 0x28, &total_objects, 4);
        memcpy(info + 0x2c, &total_handles, 4);
        for (size_t i = 0; i < type_len; ++i)
            info[0x68 + i * 2] = (uint8_t)type_name[i];
        info[0x68 + type_len * 2] = 0;
        size_t required = 0x68u + max_bytes;
        NTSTATUS st = lwk_query_object_write(
            ObjectInformation, ObjectInformationLength, info, required,
            ReturnLength);
        fprintf(stderr,
                "[ZwQueryObject] handle=0x%016" PRIX64 " class=2 type=%s"
                " len=%lu req=%zu -> 0x%08X\n",
                handle_value, type_name,
                (unsigned long)ObjectInformationLength, required,
                (unsigned)st);
        return st;
    }
    if (ObjectInformationClass == 4) {
        uint8_t flags[2] = { 0, 0 };
        NTSTATUS st = lwk_query_object_write(
            ObjectInformation, ObjectInformationLength, flags, sizeof(flags),
            ReturnLength);
        fprintf(stderr,
                "[ZwQueryObject] handle=0x%016" PRIX64 " class=4 len=%lu -> 0x%08X\n",
                handle_value, (unsigned long)ObjectInformationLength,
                (unsigned)st);
        return st;
    }
    fprintf(stderr,
            "[ZwQueryObject] handle=0x%016" PRIX64 " class=%lu len=%lu"
            " -> STATUS_NOT_SUPPORTED\n",
            handle_value, (unsigned long)ObjectInformationClass,
            (unsigned long)ObjectInformationLength);
    return STATUS_NOT_SUPPORTED;
}

__attribute__((ms_abi))
NTSTATUS ZwQueryVirtualMemory(void* ProcessHandle, void* BaseAddress,
                             ULONG MemoryInformationClass,
                             void* MemoryInformation,
                             SIZE_T MemoryInformationLength,
                             SIZE_T* ReturnLength) {
    runtime_trace_stub_call("ZwQueryVirtualMemory");
    (void)ProcessHandle;
    uint64_t base = (uint64_t)(uintptr_t)BaseAddress & ~UINT64_C(0xFFF);
    if (ReturnLength) {
        SIZE_T length = 0x30;
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)ReturnLength, sizeof(length),
            GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= sizeof(length))
            memcpy(tr.host_ptr, &length, sizeof(length));
    }
    if (MemoryInformationClass != 0) {
        LOG_INFO("[ZwQueryVirtualMemory] class=0x%lX base=0x%016" PRIX64
                 " -> STATUS_NOT_SUPPORTED\n",
                 (unsigned long)MemoryInformationClass, base);
        return STATUS_NOT_SUPPORTED;
    }
    if (!MemoryInformation || MemoryInformationLength < 0x30)
        return STATUS_INFO_LENGTH_MISMATCH;
    uint8_t info[0x30];
    memset(info, 0, sizeof(info));
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(base);
    int mapped = region != NULL;
    uint64_t allocation_base = mapped ? region->guest_base : 0;
    uint64_t region_size = 0x1000;
    uint32_t allocation_protect = mapped ? 0x04u : 0u;
    uint32_t state = mapped ? 0x1000u : 0x10000u;
    uint32_t protect = mapped ? 0x04u : 0u;
    uint32_t type = mapped ? 0x20000u : 0u;
    if (mapped) {
        region_size = region->size ? region->size : 0x1000;
        if (region_size < 0x1000) region_size = 0x1000;
    } else {
        const uint64_t user_end = UINT64_C(0x00007FFFFFFF0000);
        if (base >= user_end) return STATUS_INVALID_PARAMETER;
        uint64_t next = user_end;
        size_t count = 0;
        for (size_t i = 0; ; ++i) {
            const LwkGuestRegion* r = lwk_address_space_region_at(i);
            if (!r) { count = i; break; }
            if (r->guest_base > base && r->guest_base < next)
                next = r->guest_base;
        }
        (void)count;
        region_size = next - base;
    }
    memcpy(info + 0x00, &base, 8);
    memcpy(info + 0x08, &allocation_base, 8);
    memcpy(info + 0x10, &allocation_protect, 4);
    memcpy(info + 0x18, &region_size, 8);
    memcpy(info + 0x20, &state, 4);
    memcpy(info + 0x24, &protect, 4);
    memcpy(info + 0x28, &type, 4);
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)MemoryInformation, sizeof(info),
        GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= sizeof(info))
        memcpy(tr.host_ptr, info, sizeof(info));
    else if (tr.host_ptr && tr.available_bytes)
        memcpy(tr.host_ptr, info, tr.available_bytes);
    else
        return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwSetSystemInformation(ULONG SystemInformationClass,
                                void* SystemInformation,
                                ULONG SystemInformationLength) {
    runtime_trace_stub_call("ZwSetSystemInformation");
    if (getenv("LWK_STUB_ARG_DIAG")) {
        uint8_t preview[32];
        size_t preview_len = SystemInformationLength < sizeof(preview)
            ? SystemInformationLength : sizeof(preview);
        memset(preview, 0, sizeof(preview));
        if (SystemInformation && preview_len) {
            guest_ptr_result_t tr = runtime_guest_to_host(
                (uint64_t)(uintptr_t)SystemInformation, preview_len,
                GUEST_ACCESS_READ);
            if (tr.host_ptr && tr.available_bytes >= preview_len)
                memcpy(preview, tr.host_ptr, preview_len);
        }
        fprintf(stderr,
                "[ZwSetSystemInformation] class=0x%lX info=0x%016" PRIX64
                "/%lu preview=",
                (unsigned long)SystemInformationClass,
                (uint64_t)(uintptr_t)SystemInformation,
                (unsigned long)SystemInformationLength);
        for (size_t i = 0; i < preview_len; ++i)
            fprintf(stderr, "%02X", preview[i]);
        fprintf(stderr, "\n");
    }
    if (SystemInformationClass == 0x1FUL) {
        /* SystemPerformanceTraceInformation: ETW performance-trace controls
         * are accepted by the modeled kernel (no trace session is active). */
        if (!SystemInformation || SystemInformationLength == 0)
            return STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    LOG_INFO("[ZwSetSystemInformation] class=0x%lX info=0x%016" PRIX64
             "/%lu -> STATUS_NOT_SUPPORTED\n",
             (unsigned long)SystemInformationClass,
             (uint64_t)(uintptr_t)SystemInformation,
             (unsigned long)SystemInformationLength);
    (void)SystemInformation;
    return STATUS_NOT_SUPPORTED;
}

__attribute__((ms_abi))
void ObfReferenceObject(void* Object) {
    runtime_trace_stub_call("ObfReferenceObject");
    (void)Object;
}

static int lwk_read_firmware_name(void* VariableName, char* out,
                                  size_t out_cap) {
    if (!out || !out_cap) return -1;
    out[0] = '\0';
    if (!VariableName) return -1;
    guest_ptr_result_t us_tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)VariableName, sizeof(UNICODE_STRING),
        GUEST_ACCESS_READ);
    if (us_tr.host_ptr && us_tr.available_bytes >= sizeof(UNICODE_STRING)) {
        UNICODE_STRING us;
        memcpy(&us, us_tr.host_ptr, sizeof(us));
        if (us.Length > 0 && us.Length <= 0x200 && (us.Length & 1u) == 0 &&
            us.Buffer) {
            guest_ptr_result_t b = runtime_guest_to_host(
                (uint64_t)(uintptr_t)us.Buffer, us.Length, GUEST_ACCESS_READ);
            if (b.host_ptr && b.available_bytes >= us.Length) {
                const uint16_t* u = (const uint16_t*)b.host_ptr;
                size_t chars = us.Length / 2;
                size_t n = 0;
                for (size_t i = 0; i < chars && n + 1 < out_cap; ++i)
                    out[n++] = (u[i] >= 0x20 && u[i] < 0x7f)
                        ? (char)u[i] : '?';
                out[n] = '\0';
                return 0;
            }
        }
    }
    /* Some modeled callers pass the raw wide string pointer directly. */
    const uint16_t* u = (const uint16_t*)VariableName;
    for (size_t i = 0; i + 1 < out_cap && i < 128; ++i) {
        guest_ptr_result_t c = runtime_guest_to_host(
            (uint64_t)(uintptr_t)(u + i), 2, GUEST_ACCESS_READ);
        if (!c.host_ptr || c.available_bytes < 2) break;
        uint16_t ch;
        memcpy(&ch, c.host_ptr, 2);
        if (!ch) { out[i] = '\0'; return i ? 0 : -1; }
        out[i] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
        out[i + 1] = '\0';
    }
    return out[0] ? 0 : -1;
}

static int lwk_firmware_is_efi_global(const uint8_t guid[16]) {
    static const uint8_t global[16] = {
        0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11,
        0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c
    };
    return memcmp(guid, global, 16) == 0;
}

static size_t lwk_build_windows_boot_option(uint8_t* out, size_t cap) {
    static const char desc[] = "Windows Boot Manager";
    static const char efi_path[] = "\\EFI\\Microsoft\\Boot\\bootmgfw.efi";
    size_t desc_bytes = (strlen(desc) + 1) * 2;
    size_t path_chars = strlen(efi_path) + 1;
    size_t path_node_len = 4 + path_chars * 2;
    size_t device_path_len = 42 + path_node_len + 4;
    size_t total = 6 + desc_bytes + device_path_len;
    if (!out || cap < total) return total;
    memset(out, 0, total);
    uint32_t attributes = 1; /* LOAD_OPTION_ACTIVE */
    uint16_t path_len16 = (uint16_t)device_path_len;
    memcpy(out, &attributes, 4);
    memcpy(out + 4, &path_len16, 2);
    uint16_t* d = (uint16_t*)(out + 6);
    size_t dl = strlen(desc);
    for (size_t i = 0; i <= dl; ++i) d[i] = (uint16_t)(uint8_t)desc[i];
    uint8_t* p = out + 6 + desc_bytes;
    /* Hard Drive media device path node. */
    p[0] = 0x04; p[1] = 0x01;
    p[2] = 42; p[3] = 0;
    uint32_t part = 1;
    uint64_t part_start = 0x800;
    uint64_t part_size = 0x100000;
    static const uint8_t part_guid[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01
    };
    memcpy(p + 4, &part, 4);
    memcpy(p + 8, &part_start, 8);
    memcpy(p + 16, &part_size, 8);
    memcpy(p + 24, part_guid, 16);
    p[40] = 0; /* MBR type */
    p[41] = 2; /* GPT signature type */
    p += 42;
    /* File Path media device path node. */
    p[0] = 0x04; p[1] = 0x04;
    p[2] = (uint8_t)path_node_len;
    p[3] = (uint8_t)(path_node_len >> 8);
    uint16_t* fp = (uint16_t*)(p + 4);
    size_t fl = strlen(efi_path);
    for (size_t i = 0; i <= fl; ++i) fp[i] = (uint16_t)(uint8_t)efi_path[i];
    p += path_node_len;
    /* End of device path. */
    p[0] = 0x7f; p[1] = 0xff; p[2] = 4; p[3] = 0;
    return total;
}

__attribute__((ms_abi))
NTSTATUS ZwAllocateVirtualMemory(void* ProcessHandle, void** BaseAddress,
                                 uint64_t ZeroBits, SIZE_T* RegionSize,
                                 uint32_t AllocationType, uint32_t Protect) {
    runtime_trace_stub_call("ZwAllocateVirtualMemory");
    (void)ProcessHandle;
    (void)ZeroBits;
    if (!BaseAddress || !RegionSize) return STATUS_INVALID_PARAMETER;
    guest_ptr_result_t br = runtime_guest_to_host(
        (uint64_t)(uintptr_t)BaseAddress, sizeof(uint64_t), GUEST_ACCESS_WRITE);
    guest_ptr_result_t sr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)RegionSize, sizeof(SIZE_T), GUEST_ACCESS_READ);
    if (!br.host_ptr || br.available_bytes < sizeof(uint64_t) ||
        !sr.host_ptr || sr.available_bytes < sizeof(SIZE_T))
        return STATUS_ACCESS_VIOLATION;
    uint64_t requested_base = 0;
    SIZE_T requested_size = 0;
    memcpy(&requested_base, br.host_ptr, sizeof(requested_base));
    memcpy(&requested_size, sr.host_ptr, sizeof(requested_size));
    if (!requested_size) return STATUS_INVALID_PARAMETER;
    if (requested_size > (SIZE_T)UINT64_C(256) * 1024 * 1024)
        return STATUS_INVALID_PARAMETER;
    SIZE_T rounded = (requested_size + LWK_PAGE_SIZE - 1) &
                     ~(SIZE_T)(LWK_PAGE_SIZE - 1);
    void* mem = ExAllocatePoolWithTag(0, rounded, 0x6D655256u);
    if (!mem) return STATUS_INSUFFICIENT_RESOURCES;
    uint64_t addr = (uint64_t)(uintptr_t)mem;
    uint8_t zero[256];
    memset(zero, 0, sizeof(zero));
    for (SIZE_T off = 0; off < rounded; off += sizeof(zero)) {
        SIZE_T chunk = rounded - off < sizeof(zero) ? rounded - off
                                                   : sizeof(zero);
        (void)lwk_model_write_guest(addr + off, zero, chunk);
    }
    memcpy(br.host_ptr, &addr, sizeof(addr));
    memcpy(sr.host_ptr, &rounded, sizeof(rounded));
    fprintf(stderr,
            "[ZW_ALLOC_VM] req_base=0x%016" PRIX64 " req_size=0x%zX"
            " type=0x%X protect=0x%X -> base=0x%016" PRIX64 " size=0x%zX\n",
            requested_base, (size_t)requested_size, AllocationType, Protect,
            addr, (size_t)rounded);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwFreeVirtualMemory(void* ProcessHandle, void** BaseAddress,
                             SIZE_T* RegionSize, uint32_t FreeType) {
    runtime_trace_stub_call("ZwFreeVirtualMemory");
    (void)ProcessHandle;
    (void)BaseAddress;
    (void)FreeType;
    if (RegionSize) {
        guest_ptr_result_t sr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)RegionSize, sizeof(SIZE_T),
            GUEST_ACCESS_WRITE);
        if (sr.host_ptr && sr.available_bytes >= sizeof(SIZE_T)) {
            SIZE_T zero = 0;
            memcpy(sr.host_ptr, &zero, sizeof(zero));
        }
    }
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwProtectVirtualMemory(void* ProcessHandle, void** BaseAddress,
                                SIZE_T* RegionSize, uint32_t NewProtect,
                                uint32_t* OldProtect) {
    runtime_trace_stub_call("ZwProtectVirtualMemory");
    (void)ProcessHandle;
    (void)BaseAddress;
    (void)RegionSize;
    (void)NewProtect;
    if (OldProtect) {
        guest_ptr_result_t op = runtime_guest_to_host(
            (uint64_t)(uintptr_t)OldProtect, sizeof(uint32_t),
            GUEST_ACCESS_WRITE);
        if (op.host_ptr && op.available_bytes >= sizeof(uint32_t)) {
            uint32_t old = 0x40u; /* PAGE_EXECUTE_READWRITE */
            memcpy(op.host_ptr, &old, sizeof(old));
        }
    }
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwLockVirtualMemory(void* ProcessHandle, void** BaseAddress,
                             SIZE_T* RegionSize, uint32_t LockType) {
    runtime_trace_stub_call("ZwLockVirtualMemory");
    (void)ProcessHandle;
    (void)BaseAddress;
    (void)RegionSize;
    (void)LockType;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwUnlockVirtualMemory(void* ProcessHandle, void** BaseAddress,
                               SIZE_T* RegionSize, uint32_t LockType) {
    runtime_trace_stub_call("ZwUnlockVirtualMemory");
    (void)ProcessHandle;
    (void)BaseAddress;
    (void)RegionSize;
    (void)LockType;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwFlushVirtualMemory(void* ProcessHandle, void** BaseAddress,
                              SIZE_T* RegionSize, void** IoStatus) {
    runtime_trace_stub_call("ZwFlushVirtualMemory");
    (void)ProcessHandle;
    (void)BaseAddress;
    (void)RegionSize;
    (void)IoStatus;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ExGetFirmwareEnvironmentVariable(
    void* VariableName, void* VendorGuid, void* Buffer,
    ULONG* BufferSize, ULONG* Attributes)
{
    runtime_trace_stub_call("ExGetFirmwareEnvironmentVariable");
    if (getenv("LWK_FIRMWARE_TRACE")) {
        char name[256] = "";
        if (VariableName) {
            guest_ptr_result_t us_tr = runtime_guest_to_host(
                (uint64_t)(uintptr_t)VariableName, sizeof(UNICODE_STRING),
                GUEST_ACCESS_READ);
            int got = 0;
            if (us_tr.host_ptr && us_tr.available_bytes >= sizeof(UNICODE_STRING)) {
                UNICODE_STRING us;
                memcpy(&us, us_tr.host_ptr, sizeof(us));
                if (us.Length > 0 && us.Length <= 0x200 &&
                    (us.Length & 1u) == 0 && us.Buffer) {
                    size_t chars = us.Length / 2;
                    guest_ptr_result_t b = runtime_guest_to_host(
                        (uint64_t)(uintptr_t)us.Buffer, us.Length,
                        GUEST_ACCESS_READ);
                    if (b.host_ptr && b.available_bytes >= us.Length) {
                        const uint16_t* u = (const uint16_t*)b.host_ptr;
                        size_t out = 0;
                        for (size_t i = 0; i < chars && out + 1 < sizeof(name); ++i)
                            name[out++] = (u[i] >= 0x20 && u[i] < 0x7f)
                                ? (char)u[i] : '?';
                        name[out] = 0;
                        got = 1;
                    }
                }
            }
            if (!got) {
                const uint16_t* u = (const uint16_t*)VariableName;
                for (size_t i = 0; i < 64; ++i) {
                    guest_ptr_result_t c = runtime_guest_to_host(
                        (uint64_t)(uintptr_t)(u + i), 2, GUEST_ACCESS_READ);
                    if (!c.host_ptr || c.available_bytes < 2) break;
                    uint16_t ch;
                    memcpy(&ch, c.host_ptr, 2);
                    if (!ch) break;
                    if (i + 1 < sizeof(name))
                        name[i] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
                    name[i + 1] = 0;
                }
            }
        }
        uint8_t guid[16] = {0};
        if (VendorGuid) {
            guest_ptr_result_t g = runtime_guest_to_host(
                (uint64_t)(uintptr_t)VendorGuid, 16, GUEST_ACCESS_READ);
            if (g.host_ptr && g.available_bytes >= 16)
                memcpy(guid, g.host_ptr, 16);
        }
        uint32_t size_in = 0;
        if (BufferSize) {
            guest_ptr_result_t bs = runtime_guest_to_host(
                (uint64_t)(uintptr_t)BufferSize, 4, GUEST_ACCESS_READ);
            if (bs.host_ptr && bs.available_bytes >= 4)
                memcpy(&size_in, bs.host_ptr, 4);
        }
        fprintf(stderr,
                "[FIRMWARE_TRACE] name=\"%s\" guid=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x"
                " buffer=%p/%lu attrs=%p\n",
                name,
                (unsigned)(guid[0] | (guid[1] << 8) | (guid[2] << 16) |
                           ((uint32_t)guid[3] << 24)),
                (unsigned)(guid[4] | (guid[5] << 8)),
                (unsigned)(guid[6] | (guid[7] << 8)),
                guid[8], guid[9], guid[10], guid[11], guid[12], guid[13],
                guid[14], guid[15], Buffer, (unsigned long)size_in,
                (void*)Attributes);
    }

    char var_name[128];
    uint8_t guid[16];
    memset(guid, 0, sizeof(guid));
    uint32_t size_in = 0;
    if (VariableName)
        (void)lwk_read_firmware_name(VariableName, var_name,
                                     sizeof(var_name));
    else
        var_name[0] = '\0';
    if (VendorGuid) {
        guest_ptr_result_t g = runtime_guest_to_host(
            (uint64_t)(uintptr_t)VendorGuid, 16, GUEST_ACCESS_READ);
        if (g.host_ptr && g.available_bytes >= 16)
            memcpy(guid, g.host_ptr, 16);
    }
    if (BufferSize) {
        guest_ptr_result_t bs = runtime_guest_to_host(
            (uint64_t)(uintptr_t)BufferSize, 4, GUEST_ACCESS_READ);
        if (bs.host_ptr && bs.available_bytes >= 4)
            memcpy(&size_in, bs.host_ptr, 4);
    }

    static const uint8_t boot_current_value[2] = { 0, 0 };
    uint8_t boot_option[256];
    size_t boot_option_len = lwk_build_windows_boot_option(
        boot_option, sizeof(boot_option));
    const uint8_t* data = NULL;
    size_t data_len = 0;
    int is_variable = 0;
    if (lwk_firmware_is_efi_global(guid)) {
        if (strcasecmp(var_name, "BootCurrent") == 0) {
            is_variable = 1;
            data = boot_current_value;
            data_len = sizeof(boot_current_value);
        } else if (strcasecmp(var_name, "Boot0000") == 0) {
            is_variable = 1;
            data = boot_option;
            data_len = boot_option_len;
        }
    }

    if (is_variable) {
        if (BufferSize) {
            guest_ptr_result_t bs = runtime_guest_to_host(
                (uint64_t)(uintptr_t)BufferSize, 4, GUEST_ACCESS_WRITE);
            uint32_t out_len = (uint32_t)data_len;
            if (bs.host_ptr && bs.available_bytes >= 4)
                memcpy(bs.host_ptr, &out_len, 4);
        }
        if (Attributes) {
            guest_ptr_result_t at = runtime_guest_to_host(
                (uint64_t)(uintptr_t)Attributes, 4, GUEST_ACCESS_WRITE);
            uint32_t attrs = 7; /* NV | BS | RT */
            if (at.host_ptr && at.available_bytes >= 4)
                memcpy(at.host_ptr, &attrs, 4);
        }
        if (!Buffer || size_in < data_len)
            return STATUS_BUFFER_TOO_SMALL;
        guest_ptr_result_t bw = runtime_guest_to_host(
            (uint64_t)(uintptr_t)Buffer, data_len, GUEST_ACCESS_WRITE);
        if (!bw.host_ptr || bw.available_bytes < data_len)
            return STATUS_ACCESS_VIOLATION;
        memcpy(bw.host_ptr, data, data_len);
        return STATUS_SUCCESS;
    }

    if (BufferSize) {
        uint32_t zero = 0;
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)BufferSize, sizeof(zero), GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= sizeof(zero))
            memcpy(tr.host_ptr, &zero, sizeof(zero));
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

__attribute__((ms_abi))
unsigned char MmIsAddressValid(void* VirtualAddress) {
    if (!VirtualAddress) return 0;
    uint64_t address = (uint64_t)(uintptr_t)VirtualAddress;
    if (lwk_page_table_translate_current(address, NULL) == 0) return 1;
    guest_ptr_result_t tr = runtime_guest_to_host(address, 1, GUEST_ACCESS_READ);
    return (tr.host_ptr && tr.status == LWK_TRANSLATE_OK) ? 1 : 0;
}

__attribute__((ms_abi))
uint64_t MmGetPhysicalAddress(void* BaseAddress) {
    uint64_t va = (uint64_t)(uintptr_t)BaseAddress;
    /* Windows resolves the entry from the low 48 bits and canonicalizes the
     * result before walking the current directory. */
    uint64_t low = va & UINT64_C(0x0000FFFFFFFFFFFF);
    uint64_t canonical = (low & (UINT64_C(1) << 47))
        ? (low | UINT64_C(0xFFFF000000000000))
        : low;
    uint64_t ret = 0;
    if (lwk_page_table_translate_current(canonical, &ret) != 0)
        ret = 0;
    uint64_t pml4 = (va >> 39) & UINT64_C(0x1FF);
    if (getenv("LWK_MM_PA_TRACE") && pml4 >= 490u)
        fprintf(stderr, "[MM_PA_TRACE] va=0x%llX pml4=%llu ret=0x%llX\n",
                (unsigned long long)va, (unsigned long long)pml4,
                (unsigned long long)ret);
    return ret;
}

__attribute__((ms_abi))
void* MmGetPhysicalMemoryRanges(void) {
    struct { int64_t base; int64_t bytes; } ranges[LWK_PHYS_MAX_RUNS + 1];
    memset(ranges, 0, sizeof(ranges));
    LWK_KERNEL_PROFILE profile;
    lwk_kernel_profile_get(&profile);
    uint32_t count = 0;
    if (profile.physical_memory_valid) {
        count = profile.physical_run_count;
        if (count > LWK_PHYS_MAX_RUNS) count = LWK_PHYS_MAX_RUNS;
        for (uint32_t i = 0; i < count; ++i) {
            ranges[i].base = (int64_t)(profile.physical_runs[i].base_pfn << 12);
            ranges[i].bytes = (int64_t)(profile.physical_runs[i].page_count << 12);
        }
    }
    void* guest = ExAllocatePoolWithTag(0, sizeof(ranges), 0x68506D4Du);
    if (!guest) return NULL;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)guest, sizeof(ranges), GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= sizeof(ranges))
        memcpy(tr.host_ptr, ranges, sizeof(ranges));
    uint64_t base0 = count ? (uint64_t)ranges[0].base : 0;
    uint64_t size0 = count ? (uint64_t)ranges[0].bytes : 0;
    LOG_INFO("[MM_RANGES] guest=0x%llx range=0x%llx..0x%llx runs=%u",
             (unsigned long long)(uintptr_t)guest,
             (unsigned long long)base0,
             (unsigned long long)(base0 + size0),
             (unsigned)count);
    return guest;
}

__attribute__((ms_abi))
uint32_t KeCapturePersistentThreadState(
    void* Context, void* Thread, uint32_t BugCheckCode,
    uint64_t BugCheckParameter1, uint64_t BugCheckParameter2,
    uint64_t BugCheckParameter3, uint64_t BugCheckParameter4, void* Buffer) {
    runtime_trace_stub_call("KeCapturePersistentThreadState");
    const size_t dump_size = 0x40000u;
    if (!Buffer) return 0;
    uint8_t* dump = (uint8_t*)calloc(1, dump_size);
    if (!dump) return 0;
    const uint32_t sign = 0x45474150u;       /* 'PAGE' */
    const uint32_t valid = 0x34365544u;      /* 'DU64' */
    const uint32_t free_build = 0xFu;
    const uint32_t end_sign = 0x444D5054u;
    const uint32_t build = lwk_profile_build_number();
    memcpy(dump + 0, &sign, 4);
    memcpy(dump + 4, &valid, 4);
    memcpy(dump + 8, &free_build, 4);
    memcpy(dump + 12, &build, 4);

    uint64_t owner = (uintptr_t)Thread;
    if (!owner) owner = lwk_current_thread_context()->guest_kthread_va;
    if (owner) {
        uint64_t process = lwk_stub_read_u64(
            owner + LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET, 0);
        if (process) {
            uint64_t dtb = lwk_stub_read_u64(
                process + LWK_CONTEXT_EPROCESS_DIRECTORY_TABLE_BASE_OFFSET, 0);
            fprintf(stderr, "[CAPTURE_DTB] owner=0x%llx process=0x%llx raw=0x%llx\n",
                    (unsigned long long)owner, (unsigned long long)process,
                    (unsigned long long)dtb);
            dtb &= ~UINT64_C(0xFFF);
            memcpy(dump + 16, &dtb, 8);
        }
    }
    uint64_t ps_loaded = 0;
    if (lwk_guest_module_find_export("ntoskrnl.exe", "PsLoadedModuleList",
                                     &ps_loaded) == 0 && ps_loaded)
        memcpy(dump + 32, &ps_loaded, 8);
    uint64_t pfn_db = lwk_stub_read_u64(UINT64_C(0xFFFFF80000FC1D88),
                                        UINT64_C(0xFFFFFA8000000000));
    memcpy(dump + 24, &pfn_db, 8);
    uint64_t active_head = UINT64_C(0xFFFFF80000F0B2D0);
    memcpy(dump + 40, &active_head, 8);
    uint64_t kdbg_va = UINT64_C(0xFFFFF80000E01070);
    memcpy(dump + 128, &kdbg_va, 8);
    {
        guest_ptr_result_t block = runtime_guest_to_host(
            kdbg_va, 0x3A0u, GUEST_ACCESS_READ);
        uint64_t kdbg_pte_readback = 0;
        if (block.host_ptr && block.available_bytes >= 0x3A0u) {
            memcpy(dump + 0x3000, block.host_ptr, 0x3A0u);
            memcpy(&kdbg_pte_readback, dump + 0x3000 + 0x360, 8);
        }
        fprintf(stderr, "[CAPTURE_KDBG] ptr=0x%llx avail=0x%llx pte=0x%llx\n",
                (unsigned long long)(uintptr_t)block.host_ptr,
                (unsigned long long)block.available_bytes,
                (unsigned long long)kdbg_pte_readback);
        uint32_t triage_off = 0x3000u, triage_size = 0x3A0u;
        memcpy(dump + 0x2070, &triage_off, 4);
        memcpy(dump + 0x2074, &triage_size, 4);
    }
    uint32_t machine = 0x8664u;
    uint32_t cpus = active_processor_count();
    memcpy(dump + 48, &machine, 4);
    memcpy(dump + 52, &cpus, 4);
    memcpy(dump + 56, &BugCheckCode, 4);
    memcpy(dump + 64, &BugCheckParameter1, 8);
    memcpy(dump + 72, &BugCheckParameter2, 8);
    memcpy(dump + 80, &BugCheckParameter3, 8);
    memcpy(dump + 88, &BugCheckParameter4, 8);

    if (Context) {
        guest_ptr_result_t ctx_tr = runtime_guest_to_host(
            (uintptr_t)Context, 0x4d0u, GUEST_ACCESS_READ);
        if (ctx_tr.host_ptr && ctx_tr.available_bytes >= 0x4d0u)
            memcpy(dump + 840, ctx_tr.host_ptr, 0x4d0u);
        uint64_t pc = lwk_stub_read_u64((uintptr_t)Context + 0xF8u, 0);
        memcpy(dump + 3856, &pc, 8);
    }
    uint32_t status_breakpoint = 0x80000003u;
    uint32_t one = 1, four = 4, val_4152 = 0x82u, val_4176 = 24u;
    memcpy(dump + 3840, &status_breakpoint, 4);
    memcpy(dump + 3844, &one, 4);
    memcpy(dump + 3992, &four, 4);
    uint64_t dump_size64 = dump_size;
    memcpy(dump + 4000, &dump_size64, 8);
    memcpy(dump + 4152, &val_4152, 4);
    memcpy(dump + 4176, &val_4176, 4);

    void* kuser = runtime_kuser_shared_data_address();
    if (kuser) {
        memcpy(dump + 4008, (const uint8_t*)kuser + 0x14, 4);
        memcpy(dump + 4012, (const uint8_t*)kuser + 0x18, 4);
        memcpy(dump + 4144, (const uint8_t*)kuser + 0x08, 4);
        memcpy(dump + 4148, (const uint8_t*)kuser + 0x0C, 4);
    }
    uint32_t sz = (uint32_t)dump_size;
    uint32_t sz_m4 = (uint32_t)(dump_size - 4);
    uint32_t ctx_off = 840u;
    uint32_t v3840 = 3840u;
    memcpy(dump + 8196, &sz, 4);
    memcpy(dump + 8200, &sz_m4, 4);
    memcpy(dump + 8204, &ctx_off, 4);
    memcpy(dump + 8208, &v3840, 4);
    memcpy(dump + dump_size - 4, &end_sign, 4);

    guest_ptr_result_t out = runtime_guest_to_host(
        (uintptr_t)Buffer, dump_size, GUEST_ACCESS_WRITE);
    if (out.host_ptr && out.available_bytes >= dump_size)
        memcpy(out.host_ptr, dump, dump_size);
    else
        LOG_WARN("[CAPTURE_THREAD_STATE] buffer=0x%llx write failed",
                 (unsigned long long)(uintptr_t)Buffer);
    free(dump);
    LOG_INFO("[CAPTURE_THREAD_STATE] context=0x%llx thread=0x%llx"
             " bugcheck=0x%x buffer=0x%llx wrote=0x%zx",
             (unsigned long long)(uintptr_t)Context,
             (unsigned long long)(uintptr_t)Thread,
             BugCheckCode, (unsigned long long)(uintptr_t)Buffer, dump_size);
    return (uint32_t)dump_size;
}

__attribute__((ms_abi))
void KeStackAttachProcess(void* Process, void* ApcState) {
    runtime_trace_stub_call("KeStackAttachProcess");
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    uint64_t kthread = thread->guest_kthread_va;
    uint64_t process = (uintptr_t)Process;
    uint64_t apc_state = (uintptr_t)ApcState;
    uint64_t previous = thread->guest_process_va;
    uint64_t apc_process_va = kthread +
        LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET;
    if (kthread) {
        if (!previous)
            previous = lwk_stub_read_u64(apc_process_va, 0);
        if (apc_state) {
            uint8_t saved[0x30] = {0};
            memcpy(saved + 0x20, &previous, sizeof(previous));
            uint64_t head0 = apc_state;
            uint64_t head1 = apc_state + 0x10;
            memcpy(saved + 0x00, &head0, sizeof(head0));
            memcpy(saved + 0x08, &head0, sizeof(head0));
            memcpy(saved + 0x10, &head1, sizeof(head1));
            memcpy(saved + 0x18, &head1, sizeof(head1));
            (void)lwk_stub_write_bytes(apc_state, saved, sizeof(saved));
        }
        (void)lwk_stub_write_bytes(apc_process_va, &process, sizeof(process));
    }
    thread->guest_process_va = process;
    LOG_INFO("[PROCESS_ATTACH] process=0x%016llx previous=0x%016llx"
             " apc_state=0x%016llx kthread=0x%016llx",
             (unsigned long long)process, (unsigned long long)previous,
             (unsigned long long)apc_state, (unsigned long long)kthread);
}

__attribute__((ms_abi))
void KeUnstackDetachProcess(void* ApcState) {
    runtime_trace_stub_call("KeUnstackDetachProcess");
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    uint64_t kthread = thread->guest_kthread_va;
    uint64_t apc_state = (uintptr_t)ApcState;
    uint64_t previous = thread->guest_process_va;
    if (apc_state)
        previous = lwk_stub_read_u64(apc_state + 0x20, previous);
    if (kthread) {
        uint64_t apc_process_va = kthread +
            LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET;
        (void)lwk_stub_write_bytes(apc_process_va, &previous,
                                   sizeof(previous));
    }
    thread->guest_process_va = previous;
    LOG_INFO("[PROCESS_DETACH] previous=0x%016llx apc_state=0x%016llx",
             (unsigned long long)previous, (unsigned long long)apc_state);
}

__attribute__((ms_abi))
NTSTATUS IoQueryFileInformation(void* FileObject, ULONG FileInformationClass,
                               ULONG Length, void* FileInformation,
                               ULONG* ReturnedLength) {
    runtime_trace_stub_call("IoQueryFileInformation");
    size_t written = 0;
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    if (FileObject && FileInformation) {
        guest_ptr_result_t out = runtime_guest_to_host(
            (uint64_t)(uintptr_t)FileInformation, Length, GUEST_ACCESS_WRITE);
        if (!out.host_ptr || out.available_bytes < Length) {
            status = STATUS_ACCESS_VIOLATION;
        } else {
            status = lwk_fs_query_object(FileObject, FileInformationClass,
                                         out.host_ptr, Length, &written);
        }
    }
    if (ReturnedLength) {
        ULONG written32 = (ULONG)written;
        guest_ptr_result_t ret = runtime_guest_to_host(
            (uint64_t)(uintptr_t)ReturnedLength, sizeof(written32),
            GUEST_ACCESS_WRITE);
        if (ret.host_ptr && ret.available_bytes >= sizeof(written32))
            memcpy(ret.host_ptr, &written32, sizeof(written32));
        else if (NT_SUCCESS(status))
            status = STATUS_ACCESS_VIOLATION;
    }
    runtime_trace_event("IoQueryFileInformation",
                        (uintptr_t)FileObject, FileInformationClass,
                        (uintptr_t)FileInformation, Length,
                        written, status, NULL);
    return status;
}

/* ------------------------------------------------------------------ */
/* Section objects (MmCreateSection / MmMapViewInSystemSpace)          */
/* ------------------------------------------------------------------ */

#ifndef STATUS_MAPPED_FILE_SIZE_ZERO
#define STATUS_MAPPED_FILE_SIZE_ZERO  NTSTATUS_VALUE(0xC000011E)
#endif
#ifndef STATUS_INVALID_IMAGE_FORMAT
#define STATUS_INVALID_IMAGE_FORMAT    NTSTATUS_VALUE(0xC000007B)
#endif

#define LWK_SECTION_MAX 32
#define LWK_SECTION_VIEW_MAX 32
#define LWK_SECTION_SEC_IMAGE 0x01000000u
#define LWK_SECTION_BODY_SIZE 0x40u
#define LWK_SECTION_BODY_SIZE_OFFSET 0x30u
/* Win10/11 x64 _OBJECT_HEADER: the object body follows the 0x30-byte
 * ObjectHeader (sizeof 0x38 overlaps Body).  TypeIndex is header+0x18,
 * InfoMask +0x1A and Flags +0x1B, i.e. body-0x18/body-0x16/body-0x15. */
#define LWK_SECTION_OBJECT_HEADER_SIZE 0x30u
#define LWK_OBJECT_HEADER_TYPE_INDEX_OFFSET 0x18u
#define LWK_OBJECT_HEADER_INFO_MASK_OFFSET 0x1au
#define LWK_OBJECT_HEADER_FLAGS_OFFSET 0x1bu
#define LWK_SECTION_WRITE_PROTECTIONS \
    (0x04u | 0x08u | 0x40u | 0x80u) /* PAGE_READWRITE / WRITECOPY / EXEC variants */
#define LWK_SECTION_EXEC_PROTECTIONS \
    (0x10u | 0x20u | 0x40u | 0x80u)

typedef struct _LWK_SECTION_RECORD {
    int in_use;
    uint64_t section_va;
    LWK_GUEST_OBJECT object;
    uint8_t* data;
    size_t size;
    size_t allocation_size;
    uint32_t protection;
    uint32_t attributes;
    uint16_t* name;
    size_t name_chars;
    unsigned handle_count;
    unsigned view_count;
    unsigned ref_count;
    int writable;
    int temporary;
} LWK_SECTION_RECORD;

typedef struct _LWK_SECTION_VIEW_RECORD {
    int in_use;
    uint64_t base_va;
    uint64_t size;
    uint64_t rounded_size;
    uint64_t offset;
    LWK_SECTION_RECORD* section;
} LWK_SECTION_VIEW_RECORD;

static LWK_SECTION_RECORD g_sections[LWK_SECTION_MAX];
static LWK_SECTION_VIEW_RECORD g_section_views[LWK_SECTION_VIEW_MAX];

static int lwk_guest_write_pointer(void* out_ptr, uint64_t value) {
    if (!out_ptr) return 0;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)out_ptr, sizeof(uint64_t), GUEST_ACCESS_WRITE);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint64_t)) return 0;
    memcpy(tr.host_ptr, &value, sizeof(value));
    return 1;
}

static int lwk_guest_read_u64_value(void* in_ptr, uint64_t* value) {
    if (!in_ptr || !value) return 0;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)in_ptr, sizeof(uint64_t), GUEST_ACCESS_READ);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint64_t)) return 0;
    memcpy(value, tr.host_ptr, sizeof(*value));
    return 1;
}

static size_t lwk_section_round_up(size_t value) {
    if (value > SIZE_MAX - (LWK_PAGE_SIZE - 1)) return 0;
    return (value + LWK_PAGE_SIZE - 1) & ~(size_t)(LWK_PAGE_SIZE - 1);
}

static LWK_SECTION_RECORD* lwk_section_find(uint64_t section_va) {
    for (size_t i = 0; i < LWK_SECTION_MAX; ++i)
        if (g_sections[i].in_use && g_sections[i].section_va == section_va)
            return &g_sections[i];
    return NULL;
}

static LWK_SECTION_VIEW_RECORD* lwk_section_view_find(uint64_t base_va) {
    for (size_t i = 0; i < LWK_SECTION_VIEW_MAX; ++i)
        if (g_section_views[i].in_use &&
            g_section_views[i].base_va == base_va)
            return &g_section_views[i];
    return NULL;
}

/* Reads an optional ObjectName from OBJECT_ATTRIBUTES.  NULL ObjectAttributes
 * and an OBJECT_ATTRIBUTES with ObjectName == NULL both denote an unnamed
 * section.  A named object is stored as its normalized absolute path. */
static NTSTATUS lwk_section_object_name(void* ObjectAttributes,
                                        uint16_t** name_out,
                                        size_t* chars_out) {
    if (!name_out || !chars_out) return STATUS_INVALID_PARAMETER;
    *name_out = NULL;
    *chars_out = 0;
    if (!ObjectAttributes) return STATUS_SUCCESS;

    uint64_t oa_guest = (uint64_t)(uintptr_t)ObjectAttributes;
    guest_ptr_result_t oa = runtime_guest_to_host(oa_guest, 0x20,
                                                  GUEST_ACCESS_READ);
    if (!oa.host_ptr || oa.status != LWK_TRANSLATE_OK ||
        oa.available_bytes < 0x1cu) {
        oa = runtime_guest_to_host(oa_guest, 0x1cu, GUEST_ACCESS_READ);
        if (!oa.host_ptr || oa.status != LWK_TRANSLATE_OK ||
            oa.available_bytes < 0x1cu)
            return STATUS_ACCESS_VIOLATION;
    }
    const uint8_t* header = (const uint8_t*)oa.host_ptr;
    uint32_t length = *(const uint32_t*)(header + 0x00);
    uint64_t root_directory = *(const uint64_t*)(header + 0x08);
    uint64_t object_name = *(const uint64_t*)(header + 0x10);
    uint32_t attributes = *(const uint32_t*)(header + 0x18);
    if (getenv("LWK_OPEN_SECTION_TRACE"))
        fprintf(stderr,
                "[SECTION_OA_TRACE] attrs=0x%llx length=0x%X root=0x%llx"
                " name=0x%llx flags=0x%X\n",
                (unsigned long long)(uintptr_t)ObjectAttributes, length,
                (unsigned long long)root_directory,
                (unsigned long long)object_name, attributes);
    if (length != 0 && length < 0x18u) return STATUS_OBJECT_NAME_INVALID;
    if (!object_name) return STATUS_SUCCESS;

    LWK_NT_PATH parsed;
    NTSTATUS status = lwk_nt_path_from_guest(oa_guest, &parsed);
    if (!NT_SUCCESS(status)) return status;
    LWK_RESOLVED_PATH resolved;
    memset(&resolved, 0, sizeof(resolved));
    status = lwk_nt_path_resolve(&parsed, NULL, 0, &resolved);
    lwk_nt_path_free(&parsed);
    if (!NT_SUCCESS(status)) return status;
    if (!resolved.chars || !resolved.units) {
        lwk_nt_resolved_free(&resolved);
        return STATUS_OBJECT_NAME_INVALID;
    }
    *name_out = resolved.units;
    *chars_out = resolved.chars;
    resolved.units = NULL;
    lwk_nt_resolved_free(&resolved);
    return STATUS_SUCCESS;
}

static LWK_SECTION_RECORD* lwk_section_find_by_name(const uint16_t* name,
                                                    size_t chars) {
    if (!name || !chars) return NULL;
    for (size_t i = 0; i < LWK_SECTION_MAX; ++i) {
        LWK_SECTION_RECORD* rec = &g_sections[i];
        if (!rec->in_use || rec->temporary || !rec->name ||
            rec->name_chars != chars)
            continue;
        if (lwk_nt_path_equals_ci(rec->name, rec->name_chars, name, chars))
            return rec;
    }
    return NULL;
}

static void lwk_section_try_free(LWK_SECTION_RECORD* rec) {
    if (!rec || !rec->in_use) return;
    if (rec->handle_count || rec->view_count || rec->ref_count) return;
    if (rec->data) free(rec->data);
    free(rec->name);
    lwk_driver_entry_free_object(&rec->object);
    memset(rec, 0, sizeof(*rec));
}

void lwk_section_reset(void) {
    for (size_t i = 0; i < LWK_SECTION_VIEW_MAX; ++i) {
        LWK_SECTION_VIEW_RECORD* view = &g_section_views[i];
        if (!view->in_use) continue;
        lwk_page_provider_unregister_range(view->base_va,
                                           (size_t)view->rounded_size);
        lwk_address_space_unregister(view->base_va);
    }
    memset(g_section_views, 0, sizeof(g_section_views));
    for (size_t i = 0; i < LWK_SECTION_MAX; ++i) {
        LWK_SECTION_RECORD* rec = &g_sections[i];
        if (!rec->in_use) continue;
        if (rec->data) free(rec->data);
        free(rec->name);
        if (rec->object.host_ptr) lwk_driver_entry_free_object(&rec->object);
    }
    memset(g_sections, 0, sizeof(g_sections));
}

static uint8_t* lwk_section_build_image(const uint8_t* raw, size_t raw_size,
                                        size_t* out_size) {
    if (!raw || raw_size < sizeof(DOS_HEADER) || !out_size) return NULL;
    const DOS_HEADER* dos = (const DOS_HEADER*)raw;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        (size_t)dos->e_lfanew > raw_size ||
        raw_size - (size_t)dos->e_lfanew < sizeof(NT_HEADERS64))
        return NULL;
    const NT_HEADERS64* nt = (const NT_HEADERS64*)(raw + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != 0x020B)
        return NULL;
    uint32_t image_size = nt->OptionalHeader.SizeOfImage;
    if (!image_size) return NULL;
    const uint8_t* sec_base = (const uint8_t*)&nt->OptionalHeader +
                              nt->FileHeader.SizeOfOptionalHeader;
    size_t sec_offset = (size_t)(sec_base - raw);
    size_t sec_count = nt->FileHeader.NumberOfSections;
    if (sec_offset > raw_size ||
        sec_count > (raw_size - sec_offset) / sizeof(SECTION_HEADER))
        return NULL;
    const SECTION_HEADER* secs = (const SECTION_HEADER*)sec_base;
    size_t allocation_size = lwk_section_round_up(image_size);
    if (!allocation_size) return NULL;
    uint8_t* image = (uint8_t*)calloc(1, allocation_size);
    if (!image) return NULL;
    size_t headers = nt->OptionalHeader.SizeOfHeaders;
    if (headers > raw_size) headers = raw_size;
    if (headers > image_size) headers = image_size;
    if (headers) memcpy(image, raw, headers);
    for (size_t i = 0; i < sec_count; ++i) {
        const SECTION_HEADER* sec = &secs[i];
        if (sec->VirtualAddress >= image_size) continue;
        size_t dst_rva = sec->VirtualAddress;
        size_t n = sec->SizeOfRawData;
        if (n > image_size - dst_rva) n = image_size - dst_rva;
        if (sec->PointerToRawData >= raw_size) continue;
        size_t avail = raw_size - sec->PointerToRawData;
        if (n > avail) n = avail;
        if (n) memcpy(image + dst_rva, raw + sec->PointerToRawData, n);
    }
    *out_size = image_size;
    return image;
}

static LWK_FILE_OPEN* lwk_section_file_open(void* FileHandle, void* FileObject) {
    if (FileHandle) {
        void* obj = NULL;
        uint32_t type = 0;
        NTSTATUS st = lwk_object_table_reference_by_handle_any(
            (uint64_t)(uintptr_t)FileHandle, &obj, &type);
        if (!NT_SUCCESS(st) || type != LWK_OBJECT_TYPE_FILE) return NULL;
        return (LWK_FILE_OPEN*)obj;
    }
    if (FileObject) return lwk_fs_open_from_object(FileObject);
    return NULL;
}

static NTSTATUS lwk_section_create_internal(
    uint32_t DesiredAccess, void* ObjectAttributes, int64_t* MaximumSize,
    uint32_t SectionPageProtection, uint32_t AllocationAttributes,
    void* FileHandle, void* FileObject, LWK_SECTION_RECORD** out_rec) {
    if (!out_rec) return STATUS_INVALID_PARAMETER;
    *out_rec = NULL;
    (void)DesiredAccess;

    uint16_t* name = NULL;
    size_t name_chars = 0;
    NTSTATUS name_status = lwk_section_object_name(ObjectAttributes, &name,
                                                    &name_chars);
    if (!NT_SUCCESS(name_status)) {
        if (getenv("LWK_OPEN_SECTION_TRACE"))
            fprintf(stderr,
                    "[SECTION_CREATE_TRACE] attrs=0x%llx name_status=0x%08X\n",
                    (unsigned long long)(uintptr_t)ObjectAttributes,
                    (unsigned)name_status);
        return name_status;
    }
    if (getenv("LWK_OPEN_SECTION_TRACE")) {
        char utf8[256] = "-";
        if (name && name_chars)
            lwk_nt_path_to_utf8(name, name_chars, utf8, sizeof(utf8));
        fprintf(stderr,
                "[SECTION_CREATE_TRACE] attrs=0x%llx name='%s' access=0x%X"
                " file=0x%llx object=0x%llx max_ptr=0x%llx prot=0x%X"
                " alloc=0x%X\n",
                (unsigned long long)(uintptr_t)ObjectAttributes, utf8,
                DesiredAccess,
                (unsigned long long)(uintptr_t)FileHandle,
                (unsigned long long)(uintptr_t)FileObject,
                (unsigned long long)(uintptr_t)MaximumSize,
                SectionPageProtection, AllocationAttributes);
    }
    if (name_chars && lwk_section_find_by_name(name, name_chars)) {
        free(name);
        return STATUS_OBJECT_NAME_COLLISION;
    }

    uint64_t max_size = 0;
    if (MaximumSize && !lwk_guest_read_u64_value(MaximumSize, &max_size)) {
        free(name);
        return STATUS_ACCESS_VIOLATION;
    }

    LWK_FILE_OPEN* open = lwk_section_file_open(FileHandle, FileObject);
    if ((FileHandle || FileObject) && !open) {
        free(name);
        return STATUS_INVALID_HANDLE;
    }

    size_t file_size = open ? (size_t)lwk_fs_node_size(open->node) : 0;
    if (open && file_size == 0) {
        free(name);
        return STATUS_MAPPED_FILE_SIZE_ZERO;
    }
    if (!open && max_size == 0) {
        free(name);
        return STATUS_INVALID_PARAMETER;
    }

    uint8_t* raw = NULL;
    size_t raw_allocation = 0;
    if (open) {
        raw_allocation = lwk_section_round_up(file_size);
        if (!raw_allocation) {
            free(name);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        raw = (uint8_t*)calloc(1, raw_allocation);
        if (!raw) {
            free(name);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        size_t actual = 0;
        NTSTATUS st = lwk_fs_read(open, 0, raw, file_size, &actual);
        if (!NT_SUCCESS(st) || actual != file_size) {
            free(raw);
            free(name);
            return NT_SUCCESS(st) ? STATUS_INVALID_PARAMETER : st;
        }
    }

    uint8_t* data = NULL;
    size_t section_size = 0;
    size_t allocation_size = 0;
    int is_image = (AllocationAttributes & LWK_SECTION_SEC_IMAGE) != 0;
    if (is_image && raw) {
        data = lwk_section_build_image(raw, file_size, &section_size);
        free(raw);
        if (!data) {
            free(name);
            return STATUS_INVALID_IMAGE_FORMAT;
        }
        allocation_size = lwk_section_round_up(section_size);
    } else if (raw) {
        data = raw;
        section_size = file_size;
        allocation_size = raw_allocation;
    } else {
        if (max_size > (uint64_t)SIZE_MAX) {
            free(name);
            return STATUS_INVALID_PARAMETER;
        }
        section_size = (size_t)max_size;
        allocation_size = lwk_section_round_up(section_size);
        if (!allocation_size) {
            free(name);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        data = (uint8_t*)calloc(1, allocation_size);
        if (!data) {
            free(name);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }

    LWK_SECTION_RECORD* rec = NULL;
    for (size_t i = 0; i < LWK_SECTION_MAX; ++i)
        if (!g_sections[i].in_use) { rec = &g_sections[i]; break; }
    if (!rec) {
        free(data);
        free(name);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    LWK_GUEST_OBJECT body;
    memset(&body, 0, sizeof(body));
    if (lwk_guest_kernel_alloc(LWK_SECTION_OBJECT_HEADER_SIZE +
                                   LWK_SECTION_BODY_SIZE,
                               0x10, "SectionObject", &body) != 0) {
        free(data);
        free(name);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    uint8_t* object_host = (uint8_t*)body.host_ptr;
    memset(object_host, 0, LWK_SECTION_OBJECT_HEADER_SIZE +
                                LWK_SECTION_BODY_SIZE);
    /* OBJECT_HEADER before the body pointer returned to the guest. */
    int64_t pointer_count = 1;
    memcpy(object_host + 0x00, &pointer_count, sizeof(pointer_count));
    uint8_t* body_host = object_host + LWK_SECTION_OBJECT_HEADER_SIZE;
    uint64_t section_va = body.guest_va + LWK_SECTION_OBJECT_HEADER_SIZE;
    int64_t size64 = (int64_t)section_size;
    memcpy(body_host + LWK_SECTION_BODY_SIZE_OFFSET, &size64, sizeof(size64));

    memset(rec, 0, sizeof(*rec));
    rec->in_use = 1;
    rec->section_va = section_va;
    rec->object = body;
    rec->data = data;
    rec->size = section_size;
    rec->allocation_size = allocation_size;
    rec->protection = SectionPageProtection;
    rec->attributes = AllocationAttributes;
    rec->name = name;
    rec->name_chars = name_chars;
    rec->writable = (SectionPageProtection & LWK_SECTION_WRITE_PROTECTIONS) != 0;
    rec->ref_count = 1; /* creator reference returned through SectionObject */

    char utf8[256] = "-";
    if (rec->name && rec->name_chars)
        lwk_nt_path_to_utf8(rec->name, rec->name_chars, utf8, sizeof(utf8));
    fprintf(stderr, "[MM_CREATE_SECTION] section=0x%016" PRIX64
                    " file=0x%016llx object=0x%016llx size=0x%zX image=%d"
                    " protection=0x%X attrs=0x%X name='%s'\n",
            section_va, (unsigned long long)(uintptr_t)FileHandle,
            (unsigned long long)(uintptr_t)FileObject, section_size,
            is_image, SectionPageProtection, AllocationAttributes, utf8);
    *out_rec = rec;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS MmCreateSection(void** SectionObject, uint32_t DesiredAccess,
                         void* ObjectAttributes, int64_t* MaximumSize,
                         uint32_t SectionPageProtection,
                         uint32_t AllocationAttributes, void* FileHandle,
                         void* FileObject) {
    runtime_trace_stub_call("MmCreateSection");
    if (!SectionObject) return STATUS_INVALID_PARAMETER;
    LWK_SECTION_RECORD* rec = NULL;
    NTSTATUS status = lwk_section_create_internal(
        DesiredAccess, ObjectAttributes, MaximumSize, SectionPageProtection,
        AllocationAttributes, FileHandle, FileObject, &rec);
    if (!NT_SUCCESS(status)) return status;
    if (!lwk_guest_write_pointer(SectionObject, rec->section_va)) {
        if (rec->ref_count) --rec->ref_count;
        lwk_section_try_free(rec);
        return STATUS_ACCESS_VIOLATION;
    }
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwCreateSection(void** SectionHandle, ULONG DesiredAccess,
                         void* ObjectAttributes, void* MaximumSize,
                         ULONG SectionPageProtection,
                         ULONG AllocationAttributes, void* FileHandle) {
    runtime_trace_stub_call("ZwCreateSection");
    if (!SectionHandle) return STATUS_INVALID_PARAMETER;
    if (!lwk_guest_write_pointer(SectionHandle, 0))
        return STATUS_ACCESS_VIOLATION;
    LWK_SECTION_RECORD* rec = NULL;
    NTSTATUS st = lwk_section_create_internal(
        DesiredAccess, ObjectAttributes, (int64_t*)MaximumSize,
        SectionPageProtection, AllocationAttributes, FileHandle, NULL, &rec);
    if (!NT_SUCCESS(st)) {
        fprintf(stderr,
                "[ZwCreateSection] access=0x%lX attrs=0x%lX prot=0x%lX"
                " file=0x%016" PRIX64 " -> 0x%08X\n",
                (unsigned long)DesiredAccess,
                (unsigned long)AllocationAttributes,
                (unsigned long)SectionPageProtection,
                (uint64_t)(uintptr_t)FileHandle, (unsigned)st);
        return st;
    }
    uint64_t handle_value = 0;
    if (!lwk_object_table_create_handle((void*)(uintptr_t)rec->section_va,
                                        LWK_OBJECT_TYPE_SECTION,
                                        &handle_value)) {
        if (rec->ref_count) --rec->ref_count;
        lwk_section_try_free(rec);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    /* The creator reference is transferred into the returned handle. */
    rec->handle_count++;
    if (rec->ref_count) --rec->ref_count;
    if (!lwk_guest_write_pointer(SectionHandle, handle_value)) {
        rec->handle_count--;
        lwk_object_table_close_handle(handle_value);
        lwk_section_try_free(rec);
        return STATUS_ACCESS_VIOLATION;
    }
    char utf8[256] = "-";
    if (rec->name && rec->name_chars)
        lwk_nt_path_to_utf8(rec->name, rec->name_chars, utf8, sizeof(utf8));
    fprintf(stderr,
            "[ZwCreateSection] access=0x%lX attrs=0x%lX prot=0x%lX"
            " file=0x%016" PRIX64 " -> section=0x%016" PRIX64
            " handle=0x%" PRIX64 " name='%s'\n",
            (unsigned long)DesiredAccess,
            (unsigned long)AllocationAttributes,
            (unsigned long)SectionPageProtection,
            (uint64_t)(uintptr_t)FileHandle,
            (uint64_t)(uintptr_t)rec->section_va, handle_value, utf8);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS lwk_section_open_guest(void** SectionHandle, ULONG DesiredAccess,
                                void* ObjectAttributes) {
    if (!SectionHandle) return STATUS_INVALID_PARAMETER;
    if (!lwk_guest_write_pointer(SectionHandle, 0))
        return STATUS_ACCESS_VIOLATION;
    uint16_t* name = NULL;
    size_t name_chars = 0;
    NTSTATUS status = lwk_section_object_name(ObjectAttributes, &name,
                                              &name_chars);
    if (!NT_SUCCESS(status)) {
        if (getenv("LWK_OPEN_SECTION_TRACE"))
            fprintf(stderr,
                    "[OPEN_SECTION_TRACE] attrs=0x%llx access=0x%lx"
                    " -> name_status=0x%08X\n",
                    (unsigned long long)(uintptr_t)ObjectAttributes,
                    (unsigned long)DesiredAccess, (unsigned)status);
        return status;
    }
    if (!name_chars || !name) {
        free(name);
        if (getenv("LWK_OPEN_SECTION_TRACE"))
            fprintf(stderr,
                    "[OPEN_SECTION_TRACE] attrs=0x%llx access=0x%lx"
                    " -> empty_name\n",
                    (unsigned long long)(uintptr_t)ObjectAttributes,
                    (unsigned long)DesiredAccess);
        return STATUS_OBJECT_NAME_INVALID;
    }
    LWK_SECTION_RECORD* rec = lwk_section_find_by_name(name, name_chars);
    char utf8[256] = "?";
    lwk_nt_path_to_utf8(name, name_chars, utf8, sizeof(utf8));
    free(name);
    if (!rec) {
        if (getenv("LWK_OPEN_SECTION_TRACE"))
            fprintf(stderr, "[OPEN_SECTION_TRACE] path='%s' access=0x%lx"
                            " handle_slot=0x%llx attrs=0x%llx -> NOT_FOUND\n",
                    utf8, (unsigned long)DesiredAccess,
                    (unsigned long long)(uintptr_t)SectionHandle,
                    (unsigned long long)(uintptr_t)ObjectAttributes);
        runtime_trace_event("ZwOpenSection", (uintptr_t)SectionHandle,
                            DesiredAccess, 0, 0, 0,
                            STATUS_OBJECT_NAME_NOT_FOUND, utf8);
        LOG_WARN("[ZwOpenSection] path='%s' access=0x%lx status=0x%08X",
                 utf8, (unsigned long)DesiredAccess,
                 (unsigned)STATUS_OBJECT_NAME_NOT_FOUND);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    uint64_t handle_value = 0;
    if (!lwk_object_table_create_handle((void*)(uintptr_t)rec->section_va,
                                        LWK_OBJECT_TYPE_SECTION,
                                        &handle_value))
        return STATUS_INSUFFICIENT_RESOURCES;
    rec->handle_count++;
    if (!lwk_guest_write_pointer(SectionHandle, handle_value)) {
        rec->handle_count--;
        lwk_object_table_close_handle(handle_value);
        lwk_section_try_free(rec);
        return STATUS_ACCESS_VIOLATION;
    }
    if (getenv("LWK_OPEN_SECTION_TRACE"))
        fprintf(stderr, "[OPEN_SECTION_TRACE] path='%s' access=0x%lx"
                        " handle_slot=0x%llx attrs=0x%llx -> handle=0x%"
                        PRIX64 "\n",
                utf8, (unsigned long)DesiredAccess,
                (unsigned long long)(uintptr_t)SectionHandle,
                (unsigned long long)(uintptr_t)ObjectAttributes,
                handle_value);
    runtime_trace_event("ZwOpenSection", (uintptr_t)SectionHandle,
                        DesiredAccess, 0, rec->section_va, handle_value,
                        STATUS_SUCCESS, utf8);
    LOG_INFO("[ZwOpenSection] path='%s' access=0x%lx -> handle=0x%" PRIX64,
             utf8, (unsigned long)DesiredAccess, handle_value);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwMakeTemporaryObject(void* Handle) {
    runtime_trace_stub_call("ZwMakeTemporaryObject");
    if (!Handle) return STATUS_INVALID_HANDLE;
    void* obj = NULL;
    uint32_t type = 0;
    NTSTATUS status = lwk_object_table_reference_by_handle_any(
        (uint64_t)(uintptr_t)Handle, &obj, &type);
    if (!NT_SUCCESS(status)) return status;
    if (type == LWK_OBJECT_TYPE_SECTION) {
        LWK_SECTION_RECORD* rec = lwk_section_find((uint64_t)(uintptr_t)obj);
        if (!rec) return STATUS_INVALID_HANDLE;
        /* Unlink the name immediately; handles and views keep the backing. */
        rec->temporary = 1;
    }
    runtime_trace_event("ZwMakeTemporaryObject", (uintptr_t)Handle,
                        (uintptr_t)obj, type, 0, 0, STATUS_SUCCESS, NULL);
    LOG_INFO("[ZwMakeTemporaryObject] handle=0x%llx type=%u -> 0",
             (unsigned long long)(uintptr_t)Handle, type);
    return STATUS_SUCCESS;
}

void lwk_section_close_handle(void* Handle, void* Object) {
    uint64_t handle = (uint64_t)(uintptr_t)Handle;
    LWK_SECTION_RECORD* rec =
        lwk_section_find((uint64_t)(uintptr_t)Object);
    lwk_object_table_close_handle(handle);
    if (!rec) return;
    if (rec->handle_count) --rec->handle_count;
    lwk_section_try_free(rec);
}

int lwk_section_reference_object(void* Object, uint64_t* out_object) {
    if (!Object || !out_object) return 0;
    LWK_SECTION_RECORD* rec =
        lwk_section_find((uint64_t)(uintptr_t)Object);
    if (!rec) return 0;
    ++rec->ref_count;
    *out_object = rec->section_va;
    return 1;
}

int lwk_section_dereference_object(void* Object) {
    if (!Object) return 0;
    LWK_SECTION_RECORD* rec =
        lwk_section_find((uint64_t)(uintptr_t)Object);
    if (!rec) return 0;
    if (rec->ref_count) --rec->ref_count;
    lwk_section_try_free(rec);
    return 1;
}

static NTSTATUS lwk_section_map_view(LWK_SECTION_RECORD* rec, uint64_t offset,
                                     uint64_t requested_size,
                                     uint64_t* out_base, uint64_t* out_size) {
    if (!rec || !rec->in_use || !out_base || !out_size)
        return STATUS_INVALID_PARAMETER;
    if (offset & (LWK_PAGE_SIZE - 1)) return STATUS_INVALID_PARAMETER;
    if (offset >= rec->size) return STATUS_INVALID_PARAMETER;
    uint64_t available = (uint64_t)rec->size - offset;
    uint64_t view_size = requested_size ? requested_size : available;
    if (view_size > available) view_size = available;
    if (!view_size) return STATUS_INVALID_PARAMETER;
    size_t rounded_size = lwk_section_round_up((size_t)view_size);
    if (!rounded_size) return STATUS_INSUFFICIENT_RESOURCES;

    LWK_SECTION_VIEW_RECORD* view = NULL;
    for (size_t i = 0; i < LWK_SECTION_VIEW_MAX; ++i)
        if (!g_section_views[i].in_use) {
            view = &g_section_views[i];
            break;
        }
    if (!view) return STATUS_INSUFFICIENT_RESOURCES;

    LWK_GUEST_OBJECT slot;
    memset(&slot, 0, sizeof(slot));
    if (lwk_guest_kernel_alloc(rounded_size, LWK_PAGE_SIZE, "SectionView",
                               &slot) != 0)
        return STATUS_INSUFFICIENT_RESOURCES;
    uint64_t base_va = slot.guest_va;
    lwk_address_space_unregister(base_va);
    lwk_guest_kernel_free(slot.host_ptr);

    int exec = (rec->protection & LWK_SECTION_EXEC_PROTECTIONS) != 0;
    uint32_t perms = LWK_REGION_PERM_READ |
        (rec->writable ? LWK_REGION_PERM_WRITE : 0) |
        (exec ? LWK_REGION_PERM_EXEC : 0);
    if (lwk_address_space_register(base_va, rec->data + offset,
                                   (size_t)view_size, perms,
                                   LWK_REGION_BUFFER, 0, NULL) != 0)
        return STATUS_INSUFFICIENT_RESOURCES;

    size_t pages = rounded_size / LWK_PAGE_SIZE;
    for (size_t i = 0; i < pages; ++i) {
        LWK_PAGE_INFO page;
        memset(&page, 0, sizeof(page));
        page.guest_page = base_va + (uint64_t)i * LWK_PAGE_SIZE;
        page.physical_page = page.guest_page;
        page.permissions = LWK_PAGE_PRESENT |
            (rec->writable ? LWK_PAGE_WRITE : 0) |
            (exec ? LWK_PAGE_EXEC : 0);
        page.source = LWK_PAGE_MODELED;
        page.host_page = rec->data + offset + (uint64_t)i * LWK_PAGE_SIZE;
        if (lwk_page_provider_register(&page) != 0) {
            lwk_page_provider_unregister_range(base_va, rounded_size);
            lwk_address_space_unregister(base_va);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    lwk_address_space_record_producer(base_va, rec->data + offset,
                                      (size_t)view_size, LWK_REGION_BUFFER,
                                      "SectionView");
    memset(view, 0, sizeof(*view));
    view->in_use = 1;
    view->base_va = base_va;
    view->size = view_size;
    view->rounded_size = rounded_size;
    view->offset = offset;
    view->section = rec;
    ++rec->view_count;
    fprintf(stderr, "[MM_MAP_VIEW] section=0x%016" PRIX64
                    " base=0x%016" PRIX64 " size=0x%zX offset=0x%" PRIX64 "\n",
            rec->section_va, view->base_va, (size_t)view_size, offset);
    *out_base = base_va;
    *out_size = view_size;
    return STATUS_SUCCESS;
}

static NTSTATUS lwk_section_unmap_view(uint64_t base_va) {
    LWK_SECTION_VIEW_RECORD* view = lwk_section_view_find(base_va);
    if (!view) return STATUS_INVALID_PARAMETER;
    LWK_SECTION_RECORD* rec = view->section;
    lwk_page_provider_unregister_range(view->base_va,
                                       (size_t)view->rounded_size);
    lwk_address_space_unregister(view->base_va);
    fprintf(stderr, "[MM_UNMAP_VIEW] base=0x%016" PRIX64 " size=0x%" PRIX64
                    "\n", view->base_va, view->size);
    if (rec && rec->view_count) --rec->view_count;
    memset(view, 0, sizeof(*view));
    lwk_section_try_free(rec);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwMapViewOfSection(void* SectionHandle, void* ProcessHandle,
                            void** BaseAddress, SIZE_T ZeroBits,
                            SIZE_T CommitSize, void* SectionOffset,
                            SIZE_T* ViewSize, ULONG InheritDisposition,
                            ULONG AllocationType, ULONG Win32Protect) {
    runtime_trace_stub_call("ZwMapViewOfSection");
    (void)ProcessHandle; (void)ZeroBits; (void)CommitSize;
    (void)InheritDisposition; (void)AllocationType; (void)Win32Protect;
    if (!BaseAddress) return STATUS_INVALID_PARAMETER;
    void* obj = NULL;
    uint32_t type = 0;
    NTSTATUS st = lwk_object_table_reference_by_handle_any(
        (uint64_t)(uintptr_t)SectionHandle, &obj, &type);
    if (!NT_SUCCESS(st)) {
        fprintf(stderr, "[ZwMapViewOfSection] section=0x%016" PRIX64
                        " -> bad handle 0x%08X\n",
                (uint64_t)(uintptr_t)SectionHandle, (unsigned)st);
        return st;
    }
    if (type != LWK_OBJECT_TYPE_SECTION) {
        fprintf(stderr, "[ZwMapViewOfSection] handle=0x%016" PRIX64
                        " -> object type mismatch (type=%u)\n",
                (uint64_t)(uintptr_t)SectionHandle, type);
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    LWK_SECTION_RECORD* rec = lwk_section_find((uint64_t)(uintptr_t)obj);
    if (!rec) {
        fprintf(stderr, "[ZwMapViewOfSection] section=0x%016" PRIX64
                        " handle=0x%016" PRIX64 " -> not a section\n",
                (uint64_t)(uintptr_t)obj,
                (uint64_t)(uintptr_t)SectionHandle);
        return STATUS_INVALID_HANDLE;
    }
    uint64_t offset = 0;
    if (SectionOffset &&
        !lwk_guest_read_u64_value(SectionOffset, &offset))
        return STATUS_ACCESS_VIOLATION;
    if (offset & (LWK_PAGE_SIZE - 1)) return STATUS_INVALID_PARAMETER;
    uint64_t requested = 0;
    if (ViewSize && !lwk_guest_read_u64_value(ViewSize, &requested))
        return STATUS_ACCESS_VIOLATION;
    uint64_t base_va = 0;
    uint64_t mapped_size = 0;
    st = lwk_section_map_view(rec, offset, requested, &base_va, &mapped_size);
    if (!NT_SUCCESS(st)) {
        fprintf(stderr, "[ZwMapViewOfSection] section=0x%016" PRIX64
                        " -> map failed 0x%08X\n",
                rec->section_va, (unsigned)st);
        return st;
    }
    if (!lwk_guest_write_pointer(BaseAddress, base_va)) {
        lwk_section_unmap_view(base_va);
        return STATUS_ACCESS_VIOLATION;
    }
    if (ViewSize && !lwk_guest_write_pointer(ViewSize, mapped_size)) {
        lwk_section_unmap_view(base_va);
        return STATUS_ACCESS_VIOLATION;
    }
    fprintf(stderr,
            "[ZwMapViewOfSection] section=0x%016" PRIX64
            " handle=0x%016" PRIX64 " base=0x%016" PRIX64
            " view_size=0x%" PRIX64 " offset=0x%" PRIX64 "\n",
            rec->section_va, (uint64_t)(uintptr_t)SectionHandle,
            base_va, mapped_size, offset);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwUnmapViewOfSection(void* ProcessHandle, void* BaseAddress) {
    runtime_trace_stub_call("ZwUnmapViewOfSection");
    (void)ProcessHandle;
    NTSTATUS st = lwk_section_unmap_view((uint64_t)(uintptr_t)BaseAddress);
    fprintf(stderr, "[ZwUnmapViewOfSection] base=0x%016" PRIX64 " -> 0x%08X\n",
            (uint64_t)(uintptr_t)BaseAddress, (unsigned)st);
    return st;
}

__attribute__((ms_abi))
NTSTATUS MmMapViewInSystemSpace(void* Section, void** MappedBase,
                                uint64_t* ViewSize) {
    runtime_trace_stub_call("MmMapViewInSystemSpace");
    if (!MappedBase) return STATUS_INVALID_PARAMETER;
    LWK_SECTION_RECORD* rec = lwk_section_find((uint64_t)(uintptr_t)Section);
    if (!rec) return STATUS_INVALID_PARAMETER;
    uint64_t requested_size = 0;
    if (ViewSize && !lwk_guest_read_u64_value(ViewSize, &requested_size)) {
        if (getenv("LWK_ALLOC_DIAG"))
            fprintf(stderr, "[MM_MAP_VIEW_FAIL] reason=read_view_size section=0x%016" PRIX64
                            " ViewSize=%p page_count=%zu regions=%zu\n",
                    rec->section_va, (void*)ViewSize,
                    lwk_page_provider_count(), lwk_address_space_region_count());
        return STATUS_ACCESS_VIOLATION;
    }
    uint64_t base_va = 0;
    uint64_t mapped_size = 0;
    NTSTATUS st = lwk_section_map_view(rec, 0, requested_size, &base_va,
                                       &mapped_size);
    if (!NT_SUCCESS(st)) {
        if (getenv("LWK_ALLOC_DIAG"))
            fprintf(stderr, "[MM_MAP_VIEW_FAIL] reason=map section=0x%016" PRIX64
                            " rec_size=0x%zx requested=0x%llx"
                            " page_count=%zu regions=%zu status=0x%08X\n",
                    rec->section_va, rec->size,
                    (unsigned long long)requested_size,
                    lwk_page_provider_count(), lwk_address_space_region_count(),
                    (unsigned)st);
        return st;
    }
    if (!lwk_guest_write_pointer(MappedBase, base_va)) {
        lwk_section_unmap_view(base_va);
        return STATUS_ACCESS_VIOLATION;
    }
    if (ViewSize && !lwk_guest_write_pointer(ViewSize, mapped_size)) {
        lwk_section_unmap_view(base_va);
        return STATUS_ACCESS_VIOLATION;
    }
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS MmUnmapViewInSystemSpace(void* MappedBase) {
    runtime_trace_stub_call("MmUnmapViewInSystemSpace");
    return lwk_section_unmap_view((uint64_t)(uintptr_t)MappedBase);
}

__attribute__((ms_abi))
void* IoAllocateWorkItem(void* DeviceObject) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    void* token = calloc(1, sizeof(LWK_WORK_ITEM));
    if (!token) return NULL;
    LWK_WORK_ITEM* slot = work_item_slot(token, 1);
    if (!slot) {
        free(token);
        return NULL;
    }
    slot->DeviceObject = DeviceObject;
    slot->queued = 0;
    LOG_INFO("[WORK_ITEM_ALLOCATE] caller_rip=0x%016lx device=0x%016lx "
             "work_item=0x%016lx",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)DeviceObject,
             (unsigned long)(uintptr_t)token);
    return token;
}

__attribute__((ms_abi))
void IoInitializeWorkItem(void* DeviceObject, void* IoWorkItem) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    if (IoWorkItem) {
        LWK_WORK_ITEM* slot = work_item_slot(IoWorkItem, 1);
        if (slot) {
            slot->DeviceObject = DeviceObject;
            slot->queued = 0;
        }
    }
    LOG_INFO("[WORK_ITEM_INITIALIZE] caller_rip=0x%016lx device=0x%016lx "
             "work_item=0x%016lx",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)DeviceObject,
             (unsigned long)(uintptr_t)IoWorkItem);
}

__attribute__((ms_abi))
void IoQueueWorkItem(void* IoWorkItem, void* WorkerRoutine, ULONG QueueType, void* Context) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    if (!IoWorkItem || !WorkerRoutine) return;
    LWK_WORK_ITEM* slot = work_item_slot(IoWorkItem, 1);
    if (!slot || slot->queued) {
        LOG_INFO("[WORK_ITEM_QUEUE] caller_rip=0x%016lx worker_routine=0x%016lx "
                 "context=0x%016lx work_item=0x%016lx queue_type=%lu queued=NO",
                 (unsigned long)caller_rip, (unsigned long)(uintptr_t)WorkerRoutine,
                 (unsigned long)(uintptr_t)Context, (unsigned long)(uintptr_t)IoWorkItem,
                  QueueType);
        return;
    }
    slot->WorkerRoutine = WorkerRoutine;
    slot->Context = Context;
    slot->QueueType = QueueType;
    LWK_WORK_ITEM_QUEUED* item = (LWK_WORK_ITEM_QUEUED*)calloc(1, sizeof(*item));
    if (!item) return;
    item->key = IoWorkItem;
    item->routine = WorkerRoutine;
    item->device = slot->DeviceObject;
    item->context = Context;
    slot->queued = 1;
    if (lwk_scheduler_enqueue(run_work_item, item) != STATUS_SUCCESS) {
        slot->queued = 0;
        free(item);
        LOG_INFO("[WORK_ITEM_QUEUE] caller_rip=0x%016lx worker_routine=0x%016lx "
                 "context=0x%016lx work_item=0x%016lx queue_type=%lu queued=NO",
                 (unsigned long)caller_rip, (unsigned long)(uintptr_t)WorkerRoutine,
                 (unsigned long)(uintptr_t)Context, (unsigned long)(uintptr_t)IoWorkItem,
                  QueueType);
        return;
    }
    LOG_INFO("[WORK_ITEM_QUEUE] caller_rip=0x%016lx worker_routine=0x%016lx "
             "context=0x%016lx work_item=0x%016lx queue_type=%lu queued=YES",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)WorkerRoutine,
             (unsigned long)(uintptr_t)Context, (unsigned long)(uintptr_t)IoWorkItem,
              QueueType);
    if (work_item_diag_enabled())
        fprintf(stderr,
                "[WORK_ITEM_QUEUE] work_item=0x%016" PRIX64
                " routine=0x%016" PRIX64 " device=0x%016" PRIX64
                " context=0x%016" PRIX64 " queue_type=%lu queued=YES\n",
                (uint64_t)(uintptr_t)IoWorkItem,
                (uint64_t)(uintptr_t)WorkerRoutine,
                (uint64_t)(uintptr_t)slot->DeviceObject,
                (uint64_t)(uintptr_t)Context, (unsigned long)QueueType);
}

__attribute__((ms_abi))
NTSTATUS KeExpandKernelStackAndCalloutEx(void* Callout, void* Parameter,
                                         SIZE_T Size, unsigned char Wait,
                                         void* Context) {
    runtime_trace_stub_call("KeExpandKernelStackAndCalloutEx");
    (void)Context;
    if (!Callout) return STATUS_INVALID_PARAMETER;
    LWK_GUEST_STACK stack;
    memset(&stack, 0, sizeof(stack));
    if (lwk_guest_stack_create_owned(&stack, UINT64_C(0x4B534341), 0,
                                     0x100000) != 0)
        return STATUS_INSUFFICIENT_RESOURCES;
    LWK_GUEST_CALL call;
    memset(&call, 0, sizeof(call));
    call.entry = (uint64_t)(uintptr_t)Callout;
    call.rcx = (uint64_t)(uintptr_t)Parameter;
    call.rsp = (stack.guest_base + stack.size - 0x200) & ~UINT64_C(0xF);
    int rc = lwk_guest_call_msabi(&call);
    lwk_guest_stack_destroy(&stack);
    if (getenv("LWK_DIAG_RT"))
        fprintf(stderr, "[EXPAND_STACK_CALLOUT] callout=0x%016" PRIX64
                        " param=0x%016" PRIX64 " size=0x%zx wait=%u"
                        " rc=%d\n",
                (uint64_t)(uintptr_t)Callout, (uint64_t)(uintptr_t)Parameter,
                (size_t)Size, (unsigned)Wait, rc);
    return rc == 0 ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

__attribute__((ms_abi))
uint64_t KeIpiGenericCall(void* BroadcastFunction, uint64_t Context) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    runtime_trace_stub_call("KeIpiGenericCall");
    if (!BroadcastFunction) {
        LOG_WARN("[IPI_GENERIC_CALL] caller_rip=0x%016lx null broadcast function",
                 (unsigned long)caller_rip);
        return 0;
    }
    if (getenv("LWK_IPI_LEGACY")) {
        LWK_GUEST_CALL call = {
            .entry = (uint64_t)(uintptr_t)BroadcastFunction,
            .rcx = Context,
        };
        uint64_t legacy_result = 0;
        if (lwk_guest_call_msabi(&call) == 0)
            legacy_result = call.result_rax;
        return legacy_result;
    }
    unsigned long processors = KeNumberProcessors ? KeNumberProcessors : 1;
    uint64_t result = 0;
    uint32_t previous_processor = LwkCurrentProcessorNumber;
    uint32_t calling_processor = previous_processor < processors
        ? previous_processor : 0;
    /* KeIpiGenericCall executes the broadcast routine with interrupts at
     * IPI_LEVEL on each processor and returns the calling processor's value. */
    KIRQL previous_irql = runtime_get_current_irql();
    runtime_update_irql(IPI_LEVEL);
    int diag = getenv("LWK_DIAG_RT") != NULL;
    if (diag)
        fprintf(stderr, "[DIAG_RT] IPI caller=0x%016lx broadcast=0x%016lx"
                        " context=0x%016" PRIx64 " processors=%lu irql=%u\n",
                (unsigned long)caller_rip,
                (unsigned long)(uintptr_t)BroadcastFunction,
                Context, processors, (unsigned)previous_irql);
    for (unsigned long processor = 0; processor < processors; ++processor) {
        runtime_set_current_processor_number((uint32_t)processor);
        LWK_GUEST_CALL call = {
            .entry = (uint64_t)(uintptr_t)BroadcastFunction,
            .rcx = Context,
        };
        int rc = lwk_guest_call_msabi(&call);
        if (diag)
            fprintf(stderr, "[DIAG_RT] IPI cpu=%lu rc=%d rax=0x%016" PRIx64 "\n",
                    processor, rc, (uint64_t)call.result_rax);
        if (rc == 0 && (uint32_t)processor == calling_processor) {
            result = call.result_rax;
        }
    }
    runtime_update_irql(previous_irql);
    runtime_set_current_processor_number(previous_processor);
    if (diag)
        fprintf(stderr, "[DIAG_RT] IPI result=0x%016" PRIx64 "\n", result);
    LOG_INFO("[IPI_GENERIC_CALL] caller_rip=0x%016lx broadcast=0x%016lx "
             "context=0x%016" PRIx64 " processors=%lu result=0x%016" PRIx64 "\n",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)BroadcastFunction,
             Context, processors, result);
    return result;
}

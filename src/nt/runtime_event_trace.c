#include "nt/runtime_event_trace.h"
#include "driver/log.h"
#include <string.h>
#include "nt/platform/platform.h"

static RUNTIME_EVENT g_events[RUNTIME_TRACE_MAX];
static volatile uint64_t g_trace_index = 0;
static volatile uint64_t g_trace_timestamp = 0;

void runtime_trace_init(void) {
    memset(g_events, 0, sizeof(g_events));
    g_trace_index = 1;
    g_trace_timestamp = 0;

#ifdef _WIN32
    // Install crash capture as early as possible on Windows.
    lwk_windows_install_veh();
#endif
}

void runtime_trace_event(
    const char* type,
    uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4,
    uintptr_t result, uint32_t status, const char* text)
{
    uint64_t idx = __atomic_fetch_add(&g_trace_index, 1, __ATOMIC_RELAXED);
    uint64_t ts = __atomic_fetch_add(&g_trace_timestamp, 1, __ATOMIC_RELAXED);

    RUNTIME_EVENT* e = &g_events[idx % RUNTIME_TRACE_MAX];

    e->Index = idx;
    e->Timestamp = ts;

    size_t tlen = strlen(type);
    memcpy(e->Type, type, tlen < 31 ? tlen : 31);
    e->Type[tlen < 31 ? tlen : 31] = 0;

    e->A1 = a1;
    e->A2 = a2;
    e->A3 = a3;
    e->A4 = a4;
    e->Result = result;
    e->Status = status;

    if (text) {
        size_t slen = strlen(text);
        memcpy(e->Text, text, slen < 95 ? slen : 95);
        e->Text[slen < 95 ? slen : 95] = 0;
    } else {
        e->Text[0] = 0;
    }
}

void runtime_trace_dump_recent(size_t count) {
    uint64_t current_idx = g_trace_index;

    if (count > RUNTIME_TRACE_MAX) count = RUNTIME_TRACE_MAX;
    if (count > current_idx) count = (size_t)current_idx;

    if (count == 0) {
        LOG_ERROR("=== FLIGHT RECORDER: no events recorded ===");
        return;
    }

    uint64_t start = current_idx - count;

    LOG_ERROR("=== FLIGHT RECORDER: last %zu events ===", count);

    for (uint64_t i = start; i < current_idx; i++) {
        RUNTIME_EVENT* e = &g_events[i % RUNTIME_TRACE_MAX];

        char buf[256];
        int off = snprintf(buf, sizeof(buf),
            "[%03lu] %s", (unsigned long)(i - start + 1), e->Type);

        if (e->A1) off += snprintf(buf + off, sizeof(buf) - off, " a1=%p", (void*)e->A1);
        if (e->A2) off += snprintf(buf + off, sizeof(buf) - off, " a2=%p", (void*)e->A2);
        if (e->A3) off += snprintf(buf + off, sizeof(buf) - off, " a3=%016lx", (unsigned long)e->A3);
        if (e->A4) off += snprintf(buf + off, sizeof(buf) - off, " a4=%016lx", (unsigned long)e->A4);
        if (e->Result) off += snprintf(buf + off, sizeof(buf) - off, " => %p", (void*)e->Result);
        if (e->Status) off += snprintf(buf + off, sizeof(buf) - off, " [0x%08X]", e->Status);
        if (e->Text[0]) off += snprintf(buf + off, sizeof(buf) - off, " (%s)", e->Text);

        LOG_ERROR("%s", buf);
    }
}

const char* runtime_trace_describe_pointer(const void* ptr) {
    if (!ptr) return "NULL";

    extern const char* lwk_object_manager_describe_pointer(const void* ptr);
    const char* desc = lwk_object_manager_describe_pointer(ptr);
    if (desc && strcmp(desc, "unknown (not in object manager)") != 0)
        return desc;

    return "unknown";
}

uintptr_t g_bp_image_base = 0;
uintptr_t g_bp_image_end = 0;
uintptr_t g_bp_return_addr = 0;
uint8_t  g_bp_original_byte = 0;
int      g_bp_installed = 0;

void runtime_bp_install_at_return(void) {
    void* ret = __builtin_return_address(0);
    if (!ret) return;

    uintptr_t addr = (uintptr_t)ret;
    if (g_bp_image_base == 0 || g_bp_image_end == 0) return;
    if (addr < g_bp_image_base || addr >= g_bp_image_end) return;

    g_bp_return_addr = addr;
    g_bp_original_byte = *(uint8_t*)addr;
    *(uint8_t*)addr = 0xCC;
    g_bp_installed = 1;

    LOG_INFO("[BP] installed at driver image+0x%lx (original=0x%02x) caller=0x%lx",
             (unsigned long)(addr - g_bp_image_base), g_bp_original_byte,
             (unsigned long)(uintptr_t)__builtin_return_address(0));
}

void runtime_bp_install_at_image_offset(uintptr_t rva) {
    if (g_bp_image_base == 0 || g_bp_image_end == 0) return;
    uintptr_t addr = g_bp_image_base + rva;
    if (addr < g_bp_image_base || addr >= g_bp_image_end) return;

    if (g_bp_installed) {
        *(uint8_t*)g_bp_return_addr = g_bp_original_byte;
        g_bp_installed = 0;
    }

    g_bp_return_addr = addr;
    g_bp_original_byte = *(uint8_t*)addr;
    *(uint8_t*)addr = 0xCC;
    g_bp_installed = 1;
}

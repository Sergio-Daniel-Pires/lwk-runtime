#include "nt/system_stubs.h"
#include "nt/guest_ptr.h"
#include "nt/object_manager.h"
#include "nt/file_stubs.h"
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(c, m) do { if (!(c)) { printf("FAIL: %s\n", m); failures++; } } while (0)

static void thread_entry(void* context) { (void)context; }

int main(void) {
    LWK_SYSTEM_ENVIRONMENT env;
    ULONG length = 0;
    NTSTATUS status;

    lwk_system_environment_reset();
    lwk_system_environment_get(&env);
    env.CodeIntegrityOptions = 0x1234;
    env.VsmProtectionLevel = 2;
    env.VsmFlags = 0x40;
    env.SecureBootPolicy = 1;
    env.DebuggerEnabled = 1;
    env.DebuggerNotPresent = 0;
    env.EnteredDebugger = 1;
    env.DebugChangeOption = 7;
    env.ProcessDebugPort = (void*)0x12345678;
    lwk_system_environment_set(&env);

    SYSTEM_CODEINTEGRITY_INFORMATION_LWK ci;
    status = ZwQuerySystemInformation(SystemCodeIntegrityInformation,
                                       &ci, sizeof(ci), &length);
    CHECK(status == (NTSTATUS)STATUS_SUCCESS, "code integrity query succeeds");
    CHECK(ci.Length == sizeof(ci) && ci.CodeIntegrityOptions == 0x1234,
          "code integrity data is configurable");

    SYSTEM_VSM_PROTECTION_INFORMATION_LWK vsm;
    status = ZwQuerySystemInformation(SystemVsmProtectionInformation,
                                       &vsm, sizeof(vsm), &length);
    CHECK(status == (NTSTATUS)STATUS_SUCCESS, "VSM query succeeds");
    CHECK(vsm.ProtectionLevel == 2 && vsm.Flags == 0x40,
          "VSM data is configurable");

    SYSTEM_SECUREBOOT_POLICY_INFORMATION_LWK sb;
    status = ZwQuerySystemInformation(SystemSecureBootPolicyInformation,
                                       &sb, sizeof(sb), &length);
    CHECK(status == (NTSTATUS)STATUS_SUCCESS, "SecureBoot query succeeds");
    CHECK(sb.PolicyInformation == 1, "SecureBoot data is configurable");

    uint32_t shadow_stack = 0xDEADBEEF;
    status = ZwQuerySystemInformation(SystemShadowStackInformation,
                                       &shadow_stack, sizeof(shadow_stack), &length);
    CHECK(status == (NTSTATUS)STATUS_SUCCESS && shadow_stack == 0 && length == 4,
          "shadow stack query reports no CET support");
    status = ZwQuerySystemInformation(SystemShadowStackInformation,
                                       &shadow_stack, sizeof(shadow_stack) - 1, &length);
    CHECK(status == (NTSTATUS)STATUS_INFO_LENGTH_MISMATCH && length == 4,
          "shadow stack query enforces buffer length");

    status = ZwQuerySystemInformation(SystemCodeIntegrityInformation,
                                       &ci, sizeof(ci) - 1, &length);
    CHECK(status == (NTSTATUS)STATUS_INFO_LENGTH_MISMATCH && length == sizeof(ci),
          "new classes report required length");

    {
        uint8_t process_buffer[0x4000];
        memset(process_buffer, 0, sizeof(process_buffer));
        length = 0;
        status = ZwQuerySystemInformation(SystemProcessInformation,
                                          process_buffer, sizeof(process_buffer),
                                          &length);
        CHECK(status == (NTSTATUS)STATUS_SUCCESS && length == 0x39C0,
              "process information returns the 41-process chain");
        if (status == (NTSTATUS)STATUS_SUCCESS && length == 0x39C0) {
            uint32_t next = 0, threads = 0;
            uint64_t pid = 0;
            uint16_t name_len = 0, name_max = 0;
            uint64_t name_buf = 0;
            memcpy(&next, process_buffer + 0, 4);
            memcpy(&threads, process_buffer + 4, 4);
            memcpy(&name_len, process_buffer + 0x38, 2);
            memcpy(&name_max, process_buffer + 0x3a, 2);
            memcpy(&name_buf, process_buffer + 0x40, 8);
            memcpy(&pid, process_buffer + 0x50, 8);
            CHECK(next != 0 && threads == 1 && pid == 4 &&
                  name_len == 12 && name_max == 14 && name_buf != 0,
                  "first process entry is System pid 4");
        }
        void* process = NULL;
        status = PsLookupProcessByProcessId(4, &process);
        CHECK(status == (NTSTATUS)STATUS_SUCCESS && process != NULL,
              "PsLookupProcessByProcessId(4) succeeds");
        if (process) {
            CHECK(PsGetProcessId(process) == 4, "process id matches lookup");
            const char* image = PsGetProcessImageFileName((void*)process);
            guest_ptr_result_t image_tr = runtime_guest_to_host(
                (uint64_t)(uintptr_t)image, 16, GUEST_ACCESS_READ);
            CHECK(image_tr.host_ptr && image_tr.available_bytes >= 16 &&
                  strncmp((const char*)image_tr.host_ptr, "System", 7) == 0,
                  "process image name matches");
            CHECK(PsGetProcessSectionBaseAddress(process) == NULL,
                  "dummy process has no section base");
            CHECK(PsGetProcessSessionId(process) == 0,
                  "dummy process session id is zero");
        }
    }

    void* thread_handle = NULL;
    LWK_CLIENT_ID client_id;
    status = PsCreateSystemThread(&thread_handle, 0, NULL, NULL,
                                  &client_id, thread_entry, NULL);
    CHECK(status == (NTSTATUS)STATUS_SUCCESS && thread_handle != NULL,
          "system thread gets deterministic handle");
    CHECK(client_id.UniqueThread == thread_handle,
          "thread client id matches handle");
    status = ZwClose(thread_handle);
    CHECK(status == (NTSTATUS)STATUS_SUCCESS &&
          !lwk_object_table_is_live_handle((uint64_t)(uintptr_t)thread_handle, NULL),
          "thread handle closes through ZwClose");
    CHECK(PsGetProcessDebugPort(NULL) == (void*)0x12345678,
          "debug port is configurable");
    CHECK(KdDebuggerEnabled == 1 && KdDebuggerNotPresent == 0 &&
          KdEnteredDebugger == 1,
          "debug symbols mirror environment");

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}

#include "nt/system_stubs.h"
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

    status = ZwQuerySystemInformation(SystemCodeIntegrityInformation,
                                       &ci, sizeof(ci) - 1, &length);
    CHECK(status == (NTSTATUS)STATUS_INFO_LENGTH_MISMATCH && length == sizeof(ci),
          "new classes report required length");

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
          KdEnteredDebugger == 1 && KdChangeOption == 7,
          "debug symbols mirror environment");

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}

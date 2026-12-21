#include "nt/cpu_environment.h"
#include "nt/kernel_callbacks.h"
#include "nt/guest_ptr.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(c, m) do { if (!(c)) { printf("FAIL: %s\n", m); failures++; } } while (0)

static NTSTATUS open_named_callback(const char* name, unsigned char create,
                                    void** object) {
    uint16_t wide[128];
    size_t n = strlen(name);
    if (n >= sizeof(wide) / sizeof(wide[0])) return STATUS_INVALID_PARAMETER;
    for (size_t i = 0; i < n; ++i) wide[i] = (uint8_t)name[i];
    UNICODE_STRING us = {(USHORT)(n * 2), (USHORT)(n * 2), wide};
    struct {
        uint32_t length;
        uint32_t padding;
        uint64_t root;
        uint64_t name;
        uint32_t attributes;
        uint32_t padding2;
    } oa = {sizeof(oa), 0, 0, (uint64_t)(uintptr_t)&us, 0, 0};
    return ExCreateCallback(object, &oa, create, 0);
}

int main(void) {
    LWK_CPU_ENVIRONMENT cpu;
    ULONG regs[4];
    uint64_t value;
    void* cookie = NULL;

    lwk_cpu_environment_reset();
    lwk_cpu_environment_get(&cpu);
    cpu.FeatureEcx = 0x1234;
    cpu.DebugCtl = 0x55;
    cpu.LbrFrom = 0x1000;
    cpu.LbrTo = 0x2000;
    lwk_cpu_environment_set(&cpu);
    lwk_cpuid(1, 0, regs);
    CHECK(regs[2] == 0x1234, "CPUID feature bits are configurable");
    CHECK(lwk_read_msr(LWK_MSR_DEBUGCTL, &value) == (NTSTATUS)STATUS_SUCCESS && value == 0x55,
          "DEBUGCTL MSR is modeled");
    CHECK(lwk_read_msr(0xDEAD, &value) == (NTSTATUS)STATUS_NOT_SUPPORTED,
          "unknown MSR remains observable as unsupported");
    CHECK(lwk_read_msr(0xC0000082, &value) == (NTSTATUS)STATUS_SUCCESS &&
          value == 0, "IA32_LSTAR is modeled");
    CHECK(lwk_write_msr(0xC0000082, UINT64_C(0x14000109C)) ==
          (NTSTATUS)STATUS_SUCCESS &&
          lwk_read_msr(0xC0000082, &value) == (NTSTATUS)STATUS_SUCCESS &&
          value == UINT64_C(0x14000109C), "IA32_LSTAR write/read round-trips");
    CHECK(lwk_write_msr(0xC0000082, 0) == (NTSTATUS)STATUS_SUCCESS,
          "IA32_LSTAR restores");

    CHECK(PsSetCreateThreadNotifyRoutine((void*)1) == (NTSTATUS)STATUS_SUCCESS,
          "thread callback registers");
    CHECK(PsSetCreateProcessNotifyRoutine((void*)4, 0) == (NTSTATUS)STATUS_SUCCESS,
          "legacy process callback registers");
    CHECK(PsSetCreateProcessNotifyRoutine((void*)4, 1) == (NTSTATUS)STATUS_SUCCESS,
          "legacy process callback unregisters");
    CHECK(PsRemoveCreateThreadNotifyRoutine((void*)1) == (NTSTATUS)STATUS_SUCCESS,
          "thread callback unregisters");
    CHECK(ObRegisterCallbacks((void*)2, &cookie) == (NTSTATUS)STATUS_SUCCESS && cookie == (void*)2,
          "object callback registers");
    ObUnRegisterCallbacks(cookie);
    CHECK(CmRegisterCallbackEx((void*)3, NULL, NULL, NULL, &cookie, NULL) == (NTSTATUS)STATUS_SUCCESS,
          "registry callback registers");
    CHECK(CmUnRegisterCallback(cookie) == (NTSTATUS)STATUS_SUCCESS,
          "registry callback unregisters");

    {
        void* callback_object = NULL;
        CHECK(ExCreateCallback(&callback_object, NULL, 1, 1) ==
                  (NTSTATUS)STATUS_SUCCESS && callback_object != NULL,
              "ExCreateCallback creates unnamed object");
        guest_ptr_result_t body = runtime_guest_to_host(
            (uint64_t)(uintptr_t)callback_object, 0x38, GUEST_ACCESS_READ);
        CHECK(body.host_ptr != NULL, "callback object body is translated");
        if (body.host_ptr) {
            uint32_t signature = 0;
            uint64_t flink = 0, blink = 0;
            memcpy(&signature, body.host_ptr, sizeof(signature));
            memcpy(&flink, (const uint8_t*)body.host_ptr + 0x10, sizeof(flink));
            memcpy(&blink, (const uint8_t*)body.host_ptr + 0x18, sizeof(blink));
            const uint64_t self = (uint64_t)(uintptr_t)callback_object + 0x10;
            CHECK(signature == UINT32_C(0x6C6C6143),
                  "callback object has 'Call' signature");
            CHECK(flink == self && blink == self,
                  "callback object wait list points to itself");
            CHECK(((const uint8_t*)body.host_ptr)[0x20] == 1,
                  "callback object preserves allow-multiple flag");
        }
        CHECK(ExCreateCallback(&callback_object, NULL, 0, 0) ==
                  (NTSTATUS)STATUS_UNSUCCESSFUL,
              "unnamed ExCreateCallback with create=false fails");
        void* registration = ExRegisterCallback(callback_object,
                                               (void*)UINT64_C(0x1234),
                                               (void*)UINT64_C(0x5678));
        CHECK(registration != NULL, "ExRegisterCallback returns registration");
        ExUnregisterCallback(registration);
    }
    {
        void* object = NULL;
        void* same = NULL;
        CHECK(open_named_callback("\\Callback\\PowerState", 0, &object) ==
                  STATUS_SUCCESS && object != NULL,
              "system PowerState exists without create");
        CHECK(open_named_callback("\\Callback\\PowerState", 0, &same) ==
                  STATUS_SUCCESS && same == object,
              "reopening PowerState returns the same object");
        object = NULL;
        CHECK(open_named_callback(
                  "\\Callback\\542875F90F9B47F497B64BA219CACF69",
                  0, &object) == STATUS_SUCCESS && object != NULL,
              "modeled kernel callback exists without create");
        void* sentinel = (void*)(uintptr_t)0x1234;
        CHECK(open_named_callback("\\Callback\\NotASystemCallback", 0,
                                  &sentinel) == STATUS_OBJECT_NAME_NOT_FOUND &&
                  sentinel == (void*)(uintptr_t)0x1234,
              "missing private callback is not created by open");
    }

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}

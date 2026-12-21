#include "driver/device.h"
#include "driver/dispatch.h"
#include "driver/driver_entry_env.h"
#include "driver/driver_runtime.h"
#include "driver/irp.h"
#include "driver/log.h"
#include "nt/guest_ptr.h"
#include "nt/ntdef.h"
#include "nt/nt_file_defs.h"
#include "runtime/address_space.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int __attribute__((ms_abi)) IoCreateDevice(
    void* DriverObject, ULONG DeviceExtensionSize, void* DeviceName,
    ULONG DeviceType, ULONG DeviceCharacteristics, int Exclusive,
    void** DeviceObject);
extern int __attribute__((ms_abi)) IoCreateSymbolicLink(
    void* SymbolicLinkName, void* DeviceName);
extern int __attribute__((ms_abi)) IoDeleteSymbolicLink(void* SymbolicLinkName);
extern int __attribute__((ms_abi)) IoDeleteDevice(void* DeviceObject);
extern int __attribute__((ms_abi)) IoRegisterShutdownNotification(void* DeviceObject);
extern void __attribute__((ms_abi)) IoUnregisterShutdownNotification(void* DeviceObject);

static int failures;
static int g_open_calls;
static int g_close_calls;
static int g_shutdown_calls;
static int g_unload_calls;

static NTSTATUS __attribute__((ms_abi))
test_shutdown_handler(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    if (!DeviceObject || !Irp) return STATUS_INVALID_PARAMETER;
    ++g_shutdown_calls;
    irp_complete(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

static void __attribute__((ms_abi))
test_unload_handler(PDRIVER_OBJECT DriverObject) {
    if (DriverObject) ++g_unload_calls;
}

static NTSTATUS __attribute__((ms_abi))
test_open_handler(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    (void)DeviceObject;
    ++g_open_calls;
    irp_complete(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS __attribute__((ms_abi))
test_close_handler(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    (void)DeviceObject;
    ++g_close_calls;
    irp_complete(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__);       \
            ++failures;                                                    \
        }                                                                  \
    } while (0)

typedef struct {
    LWK_GUEST_OBJECT descriptor;
    LWK_GUEST_OBJECT buffer;
    uint64_t guest_va;
} guest_ustring;

static int make_guest_ustring(const char* text, guest_ustring* out) {
    memset(out, 0, sizeof(*out));
    size_t length = strlen(text);
    uint16_t* units = (uint16_t*)calloc(length ? length : 1, sizeof(uint16_t));
    if (!units) return -1;
    for (size_t i = 0; i < length; ++i) units[i] = (uint16_t)(unsigned char)text[i];
    LWK_GUEST_UNICODE_STRING64 us = {0};
    int rc = lwk_guest_unicode_string_build(&us, &out->buffer, units,
                                            length, 1);
    free(units);
    if (rc != 0) return -1;
    if (lwk_guest_kernel_alloc(sizeof(us), 8, "test.UNICODE_STRING",
                               &out->descriptor) != 0) {
        lwk_driver_entry_free_object(&out->buffer);
        return -1;
    }
    memcpy(out->descriptor.host_ptr, &us, sizeof(us));
    out->guest_va = out->descriptor.guest_va;
    return 0;
}

static void free_guest_ustring(guest_ustring* value) {
    lwk_driver_entry_free_object(&value->descriptor);
    lwk_driver_entry_free_object(&value->buffer);
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();
    device_namespace_reset();

    LWK_GUEST_OBJECT driver_object = {0};
    if (lwk_guest_kernel_alloc(sizeof(DRIVER_OBJECT), 0x10,
                               "test.DriverObject", &driver_object) != 0) {
        fprintf(stderr, "FAIL: driver object allocation\n");
        return 1;
    }
    DRIVER_OBJECT* host_driver = (DRIVER_OBJECT*)driver_object.host_ptr;
    dispatch_initialize_loader_profile(host_driver, NULL);
    host_driver->Type = 4;
    host_driver->Size = (USHORT)sizeof(DRIVER_OBJECT);

    guest_ustring device_name;
    guest_ustring link_name;
    guest_ustring bad_name;
    CHECK(make_guest_ustring("\\Device\\gobbledygook", &device_name) == 0,
          "device UNICODE_STRING build");
    CHECK(make_guest_ustring("\\DosDevices\\gobbledygook", &link_name) == 0,
          "link UNICODE_STRING build");
    CHECK(make_guest_ustring("\\Device\\second", &bad_name) == 0,
          "second UNICODE_STRING build");

    char parsed[128];
    CHECK(device_read_guest_unicode_string(device_name.guest_va, parsed,
                                           sizeof(parsed)) == 0,
          "read guest UNICODE_STRING");
    CHECK(strcmp(parsed, "\\Device\\gobbledygook") == 0,
          "parsed device name matches");
    CHECK(device_read_guest_unicode_string(device_name.descriptor.guest_va + 1,
                                           parsed, sizeof(parsed)) != 0,
          "misaligned descriptor rejected");

    void* guest_device_va = NULL;
    int status = IoCreateDevice((void*)(uintptr_t)driver_object.guest_va, 0,
                                (void*)(uintptr_t)device_name.guest_va,
                                0x22, 0x100, 0, &guest_device_va);
    CHECK(status == (int)STATUS_SUCCESS, "IoCreateDevice success");
    CHECK(guest_device_va != NULL && (uint64_t)(uintptr_t)guest_device_va >> 63,
          "IoCreateDevice returns guest VA");

    PDEVICE_OBJECT host_device = device_find_by_name("\\Device\\gobbledygook");
    CHECK(host_device != NULL, "device discoverable by name");
    CHECK(strcmp(device_get_name(host_device), "\\Device\\gobbledygook") == 0,
          "device name stored");
    CHECK(host_device->DeviceType == 0x22, "IoCreateDevice stores DeviceType");
    guest_ptr_result_t guest_view = runtime_guest_to_host(
        (uint64_t)(uintptr_t)guest_device_va, sizeof(DEVICE_OBJECT),
        GUEST_ACCESS_READ);
    CHECK(guest_view.host_ptr &&
              ((PDEVICE_OBJECT)guest_view.host_ptr)->DeviceType == 0x22,
          "guest DeviceObject view carries DeviceType");
    CHECK(device_get_guest_address(host_device) ==
              (uint64_t)(uintptr_t)guest_device_va,
          "guest device VA tracked in metadata");
    CHECK((uint64_t)(uintptr_t)host_driver->DeviceObject ==
              (uint64_t)(uintptr_t)guest_device_va,
          "DriverObject->DeviceObject is guest-visible VA");
    CHECK(device_count() == 1, "one device in registry");
    {
        LWK_GUEST_OBJECT file_object = {0};
        CHECK(device_file_object_create(host_device, &file_object) ==
                  STATUS_SUCCESS,
              "device FILE_OBJECT allocated");
        LWK_DEVICE_FILE_OBJECT* fo =
            (LWK_DEVICE_FILE_OBJECT*)file_object.host_ptr;
        CHECK(fo && fo->Type == 5 && fo->Size == sizeof(*fo),
              "device FILE_OBJECT type/size");
        CHECK((uint64_t)(uintptr_t)fo->DeviceObject ==
                  (uint64_t)(uintptr_t)guest_device_va,
              "device FILE_OBJECT points at guest device VA");
        CHECK(fo->ReadAccess && fo->WriteAccess && fo->SharedRead &&
                  fo->SharedWrite,
              "device FILE_OBJECT default access/share flags");
        device_file_object_destroy(&file_object);
        CHECK(file_object.guest_va == 0, "device FILE_OBJECT destroyed");
    }

    status = IoCreateSymbolicLink((void*)(uintptr_t)link_name.guest_va,
                                  (void*)(uintptr_t)device_name.guest_va);
    CHECK(status == (int)STATUS_SUCCESS, "IoCreateSymbolicLink success");
    CHECK(device_symbolic_link_count() == 1, "one symbolic link registered");
    const char* registered_link = NULL;
    const char* registered_target = NULL;
    PDEVICE_OBJECT link_target = NULL;
    CHECK(device_symbolic_link_at(0, &registered_link, &registered_target,
                                  &link_target) == 0,
          "symbolic link inspect");
    CHECK(strcmp(registered_link, "\\??\\gobbledygook") == 0,
          "DosDevices link canonicalized to \\??");
    CHECK(strcmp(registered_target, "\\Device\\gobbledygook") == 0,
          "link target name preserved");
    CHECK(link_target == host_device, "link resolved to device");

    CHECK(device_find_by_name("\\??\\gobbledygook") == host_device,
          "lookup via \\??");
    CHECK(device_find_by_name("\\DosDevices\\gobbledygook") == host_device,
          "lookup via \\DosDevices");
    CHECK(device_find_by_name("\\\\.\\gobbledygook") == host_device,
          "lookup via Win32 \\\\.\\");
    CHECK(device_find_by_name("\\device\\GOBBLEDYGOOK") == host_device,
          "device lookup case-insensitive");

    char resolved[128];
    CHECK(device_resolve_name("\\\\.\\gobbledygook", resolved,
                              sizeof(resolved)) == host_device,
          "resolve_name returns device");
    CHECK(strcmp(resolved, "\\Device\\gobbledygook") == 0,
          "resolve_name returns target path");

    status = IoCreateSymbolicLink((void*)(uintptr_t)link_name.guest_va,
                                  (void*)(uintptr_t)device_name.guest_va);
    CHECK(status == (int)STATUS_OBJECT_NAME_COLLISION,
          "duplicate symbolic link rejected");

    /* Second device cannot claim the same device name. */
    void* second_guest_va = NULL;
    status = IoCreateDevice((void*)(uintptr_t)driver_object.guest_va, 0,
                            (void*)(uintptr_t)bad_name.guest_va,
                            0x22, 0x100, 0, &second_guest_va);
    CHECK(status == (int)STATUS_SUCCESS, "second IoCreateDevice success");
    PDEVICE_OBJECT second_host = device_find_by_name("\\Device\\second");
    CHECK(second_host != NULL, "second device discoverable");
    CHECK(device_set_name(second_host, "\\Device\\gobbledygook") ==
              STATUS_OBJECT_NAME_COLLISION,
          "duplicate device name rejected");
    CHECK(device_destroy_guest(NULL, (uint64_t)(uintptr_t)second_guest_va) ==
              STATUS_SUCCESS,
          "intermediate guest device destroy");
    CHECK(device_find_by_name("\\Device\\second") == NULL,
          "second device removed");

    /* Target cleanup path: IoDeleteDevice must match guest metadata, and
     * IoDeleteSymbolicLink must remove the canonical link. */
    status = IoDeleteDevice((void*)(uintptr_t)guest_device_va);
    CHECK(status == (int)STATUS_SUCCESS, "IoDeleteDevice success");
    CHECK(device_find_by_name("\\Device\\gobbledygook") == NULL,
          "deleted device no longer resolves");
    CHECK(device_count() == 0, "registry empty after delete");
    CHECK(device_find_by_name("\\??\\gobbledygook") == NULL,
          "dangling link does not resolve after device delete");
    status = IoDeleteSymbolicLink((void*)(uintptr_t)link_name.guest_va);
    CHECK(status == (int)STATUS_SUCCESS, "IoDeleteSymbolicLink success");
    CHECK(device_symbolic_link_count() == 0, "symbolic link removed");
    status = IoDeleteSymbolicLink((void*)(uintptr_t)link_name.guest_va);
    CHECK(status == (int)STATUS_OBJECT_NAME_NOT_FOUND,
          "deleting missing symbolic link reports not found");

    CHECK((uint64_t)(uintptr_t)host_driver->DeviceObject == 0,
          "DriverObject->DeviceObject cleared after guest device delete");

    /* Reusable runtime open/close path resolves the namespace and dispatches
     * IRP_MJ_CREATE / IRP_MJ_CLOSE. */
    DRIVER_OBJECT runtime_driver = {0};
    dispatch_initialize(&runtime_driver);
    dispatch_register(&runtime_driver, IRP_MJ_CREATE, test_open_handler);
    dispatch_register(&runtime_driver, IRP_MJ_CLOSE, test_close_handler);
    PDEVICE_OBJECT runtime_device = device_create(&runtime_driver, 0);
    CHECK(runtime_device != NULL, "runtime host device created");
    CHECK(device_set_name(runtime_device, "\\Device\\runtime_test") ==
              STATUS_SUCCESS,
          "runtime device named");
    DRIVER_RUNTIME runtime = {0};
    runtime.Loaded = 1;
    runtime.DriverObjectHost = &runtime_driver;
    runtime.DeviceObject = runtime_device;
    CHECK(driver_runtime_device_open(&runtime, "\\Device\\runtime_test") ==
              STATUS_SUCCESS,
          "runtime open dispatches IRP_MJ_CREATE");
    CHECK(g_open_calls == 1, "open handler invoked");
    CHECK(runtime.Stages.OpenStatusValid == 1 &&
              runtime.Stages.OpenStatus == STATUS_SUCCESS,
          "runtime records open stage");
    CHECK(driver_runtime_device_close(&runtime, NULL) == STATUS_SUCCESS,
          "runtime close dispatches IRP_MJ_CLOSE");
    CHECK(g_close_calls == 1, "close handler invoked");
    CHECK(driver_runtime_device_open(&runtime, "\\Device\\missing") ==
              STATUS_OBJECT_NAME_NOT_FOUND,
          "runtime open rejects unknown device path");
    CHECK(g_open_calls == 1, "unknown device did not call handler");

    /* Shutdown notification registration and IRP_MJ_SHUTDOWN delivery. */
    dispatch_register(&runtime_driver, IRP_MJ_SHUTDOWN, test_shutdown_handler);
    PDEVICE_OBJECT shutdown_host = NULL;
    uint64_t shutdown_guest = 0;
    CHECK(device_create_guest(&runtime_driver, 0, 0, &shutdown_host,
                              &shutdown_guest) == STATUS_SUCCESS,
          "shutdown guest device created");
    CHECK(shutdown_host != NULL && shutdown_guest != 0,
          "shutdown host/guest device present");
    CHECK(device_set_name(shutdown_host, "\\Device\\shutdown_test") ==
              STATUS_SUCCESS, "shutdown device named");
    CHECK(IoRegisterShutdownNotification(
              (void*)(uintptr_t)shutdown_guest) == (int)STATUS_SUCCESS,
          "IoRegisterShutdownNotification success");
    CHECK(device_shutdown_notification_count() == 1,
          "shutdown notification registered");
    CHECK((shutdown_host->Flags & 0x800u) != 0,
          "DO_SHUTDOWN_REGISTERED set on host device");
    DRIVER_RUNTIME shutdown_runtime = {0};
    shutdown_runtime.Loaded = 1;
    shutdown_runtime.DriverObjectHost = &runtime_driver;
    shutdown_runtime.DeviceObject = shutdown_host;
    shutdown_runtime.DeviceObjectGuest = shutdown_guest;
    CHECK(driver_runtime_shutdown(&shutdown_runtime) == STATUS_SUCCESS,
          "driver_runtime_shutdown dispatches IRP_MJ_SHUTDOWN");
    CHECK(g_shutdown_calls == 1, "shutdown handler invoked once");
    CHECK(shutdown_runtime.Stages.ShutdownStatusValid == 1 &&
              shutdown_runtime.Stages.ShutdownStatus == STATUS_SUCCESS,
          "shutdown stage recorded");
    IoUnregisterShutdownNotification((void*)(uintptr_t)shutdown_guest);
    CHECK(device_shutdown_notification_count() == 0,
          "shutdown notification unregistered");
    CHECK((shutdown_host->Flags & 0x800u) == 0,
          "DO_SHUTDOWN_REGISTERED cleared");
    CHECK(device_destroy_guest(shutdown_host, shutdown_guest) == STATUS_SUCCESS,
          "shutdown guest device destroyed");

    /* Unload invokes DriverUnload and leaves runtime state clean. */
    runtime_driver.DriverUnload = test_unload_handler;
    DRIVER_RUNTIME unload_runtime = {0};
    unload_runtime.Loaded = 1;
    unload_runtime.DriverObjectHost = &runtime_driver;
    unload_runtime.DeviceObject = runtime_device;
    driver_runtime_unload(&unload_runtime);
    CHECK(g_unload_calls == 1, "DriverUnload invoked on unload");
    CHECK(unload_runtime.Loaded == 0 && unload_runtime.DeviceObject == NULL,
          "runtime state clean after unload");
    CHECK(unload_runtime.Stages.ShutdownStatusValid == 1 &&
              unload_runtime.Stages.ShutdownStatus == STATUS_SUCCESS,
          "unload records shutdown stage");

    device_destroy(runtime_device);

    free_guest_ustring(&device_name);
    free_guest_ustring(&link_name);
    free_guest_ustring(&bad_name);
    lwk_driver_entry_free_object(&driver_object);
    device_namespace_reset();

    if (failures) {
        fprintf(stderr, "FAIL: test_device_namespace failures=%d\n", failures);
        return 1;
    }
    puts("PASS: test_device_namespace");
    return 0;
}

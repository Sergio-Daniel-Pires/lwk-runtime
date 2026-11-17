#include "driver/driver_entry_env.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "nt/guest_ptr.h"
#include "nt/guest_module_registry.h"
#include "nt/utf16.h"
#include "runtime/address_space.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    DRIVER_OBJECT object;
    PE_IMAGE image = { .guest_base = UINT64_C(0x140000000),
                       .image_size = UINT64_C(0x4419000) };
    LWK_GUEST_OBJECT guest_object = {0};
    LWK_GUEST_UNICODE_STRING path = {0};
    uint64_t guest;
    LWK_DRIVER_ENTRY_OBJECTS entry_objects = {0};

    lwk_address_space_reset();
    dispatch_initialize_loader_profile(&object, &image);
    assert(object.Type == 4 && object.Size == 0x150);
    assert(object.DeviceObject == NULL && object.Flags == 2);
    assert((uint64_t)(uintptr_t)object.DriverStart == image.guest_base);

    lwk_guest_module_registry_reset();
    assert(lwk_guest_module_register("vgk.sys", image.guest_base,
                                     image.image_size) == 0);
    LWK_MODULE module;
    assert(lwk_guest_module_find("vgk.sys", &module) == 0);
    assert(lwk_driver_entry_build_guest_objects("vgk.sys", &entry_objects) == 0);
    assert(lwk_guest_module_find("vgk.sys", &module) == 0);
    dispatch_initialize_guest_loader_profile(&object, &image, &module, &entry_objects);
    assert((uint64_t)(uintptr_t)object.DriverSection == module.driver_section_guest_va);
    assert((uint64_t)(uintptr_t)object.DriverExtension == entry_objects.driver_extension.guest_va);
    assert(runtime_guest_to_host((uint64_t)(uintptr_t)object.DriverSection, 1,
                                 GUEST_ACCESS_READ).host_ptr != NULL);
    assert(runtime_guest_to_host((uint64_t)(uintptr_t)object.DriverExtension, 1,
                                 GUEST_ACCESS_READ).host_ptr != NULL);
    for (int i = 0; i < IRP_MJ_FUNCTION_COUNT; ++i) {
        assert(object.MajorFunction[i] == object.MajorFunction[0]);
        assert(runtime_guest_to_host((uint64_t)(uintptr_t)object.MajorFunction[i], 1,
                                     GUEST_ACCESS_READ).host_ptr != NULL);
        assert(!((uint64_t)(uintptr_t)object.MajorFunction[i] >=
                 (uint64_t)(uintptr_t)&object &&
                 (uint64_t)(uintptr_t)object.MajorFunction[i] <
                 (uint64_t)(uintptr_t)&object + sizeof(object)));
    }

    assert(lwk_guest_kernel_alloc(sizeof(object), 0x10, "test.DriverObject",
                                  &guest_object) == 0);
    assert(lwk_driver_entry_link_driver_object(&entry_objects,
                                               guest_object.guest_va) == 0);
    assert(*(uint64_t*)entry_objects.driver_extension.host_ptr ==
           guest_object.guest_va);
    assert(entry_objects.driver_object_guest_va == guest_object.guest_va);
    assert(lwk_driver_entry_build_registry_path(&path) == 0);
    assert((guest_object.guest_va >> 63) == 1);
    assert((path.guest_descriptor >> 63) == 1);
    assert((path.guest_buffer >> 63) == 1);
    assert(path.host_descriptor->Length == 0x66);
    assert(path.host_descriptor->MaximumLength == 0x66);
    assert(path.host_buffer[51] == 0);
    assert(lwk_utf16_len(path.host_buffer) == 51);
    assert(runtime_host_to_guest(path.host_buffer, &guest));
    assert(guest == path.guest_buffer);
    assert(runtime_guest_to_host(path.guest_buffer, 102, GUEST_ACCESS_READ).host_ptr
           == path.host_buffer);

    DRIVER_OBJECT host_driver = {0};
    PDEVICE_OBJECT host_device = NULL;
    uint64_t guest_device = 0;
    assert(device_create_guest(&host_driver, guest_object.guest_va, 32,
                               &host_device, &guest_device) == STATUS_SUCCESS);
    assert((guest_device >> 63) == 1);
    PDEVICE_OBJECT guest_device_view = (PDEVICE_OBJECT)runtime_guest_to_host(
        guest_device, sizeof(DEVICE_OBJECT), GUEST_ACCESS_READ).host_ptr;
    assert(guest_device_view != NULL);
    assert((uint64_t)(uintptr_t)guest_device_view->DriverObject ==
           guest_object.guest_va);
    assert((uint64_t)(uintptr_t)guest_device_view->DeviceExtension >> 63 == 1);
    assert(device_destroy(host_device) == STATUS_SUCCESS);

    lwk_driver_entry_free_object(&path.buffer);
    lwk_driver_entry_free_object(&path.descriptor);
    lwk_driver_entry_free_object(&guest_object);
    lwk_driver_entry_free_guest_objects(&entry_objects);
    puts("PASS");
    return 0;
}

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <string.h>
#include "pe/pe_loader.h"
#include "driver/log.h"
#include "nt/ntdef.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"

int main(int argc, char* argv[]) {
    log_set_level(LOG_LEVEL_DEBUG);

    if (argc < 2) {
        LOG_ERROR("Usage: %s <driver.sys>", argv[0]);
        return 1;
    }

    const char* sys_path = argv[1];
    LOG_INFO("Starting compat-runtime for: %s", sys_path);

    PE_IMAGE image = pe_load(sys_path);
    if (!image.base_address) {
        LOG_ERROR("Failed to load driver image.");
        return 1;
    }

    LOG_INFO("Driver base address: %p", image.base_address);
    LOG_INFO("Driver entry point: %p", image.entry_point);

    // Apply relocations
    if (pe_apply_relocations(&image) != 0) {
        LOG_ERROR("Failed to apply relocations");
        return 1;
    }

    // Resolve imports
    if (pe_resolve_imports(&image) != 0) {
        LOG_ERROR("Failed to resolve imports");
        return 1;
    }

    LOG_INFO("Calling DriverEntry...");
    
    // Define DriverEntry function type
    typedef int (*DriverEntry_t)(void* DriverObject, void* RegistryPath);
    
    // Cast entry point to DriverEntry function
    DriverEntry_t driver_entry = (DriverEntry_t)image.entry_point;
    
    // Create real DRIVER_OBJECT structure
    DRIVER_OBJECT driver_obj = {0};
    
    // Initialize the dispatch table
    dispatch_initialize(&driver_obj);
    
    // Set driver name (optional)
    static wchar_t driver_name_buffer[] = L"TestDriver";
    UNICODE_STRING driver_name = {
        .Length = sizeof(driver_name_buffer) - sizeof(wchar_t),
        .MaximumLength = sizeof(driver_name_buffer),
        .Buffer = driver_name_buffer
    };
    driver_obj.DriverName = &driver_name;
    
    // Create RegistryPath (UNICODE_STRING)
    static wchar_t registry_path_buffer[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TestDriver";
    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_path_buffer) - sizeof(wchar_t), // Exclude null terminator
        .MaximumLength = sizeof(registry_path_buffer),
        .Buffer = registry_path_buffer
    };
    
    LOG_DEBUG("Calling DriverEntry with DriverObject=%p, RegistryPath=%p", 
              &driver_obj, &registry_path);
    
    // Call DriverEntry with real parameters
    int result = driver_entry(&driver_obj, &registry_path);
    
    LOG_INFO("DriverEntry returned: %d (0x%X)", result, result);
    
    // Print dispatch table to see what handlers were registered
    dispatch_print_table(&driver_obj);
    
    // Print all registered devices
    device_print_all();

    return 0;
}

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "pe/pe_loader.h"
#include "driver/log.h"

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
    
    // Create minimal modeled DriverObject structure
    // In real Windows, this would be allocated by the I/O manager
    // We'll create a minimal structure with some basic fields
    typedef struct {
        unsigned short Type;
        unsigned short Size;
        void* DeviceObject;
        unsigned long Flags;
        void* DriverStart;
        unsigned long DriverSize;
        void* DriverSection;
        void* DriverExtension;
        char* DriverName;
        // ... more fields would be here in real structure
    } RUNTIME_DRIVER_OBJECT;
    
    RUNTIME_DRIVER_OBJECT runtime_driver_obj = {0};
    runtime_driver_obj.Type = 4; // IO_TYPE_DEVICE
    runtime_driver_obj.Size = sizeof(RUNTIME_DRIVER_OBJECT);
    
    // Create minimal modeled RegistryPath (UNICODE_STRING)
    typedef struct {
        unsigned short Length;
        unsigned short MaximumLength;
        wchar_t* Buffer;
    } RUNTIME_UNICODE_STRING;
    
    static wchar_t registry_path_buffer[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TestDriver";
    RUNTIME_UNICODE_STRING runtime_registry_path = {
        .Length = sizeof(registry_path_buffer) - sizeof(wchar_t), // Exclude null terminator
        .MaximumLength = sizeof(registry_path_buffer),
        .Buffer = registry_path_buffer
    };
    
    LOG_DEBUG("Calling DriverEntry with modeled DriverObject=%p, RegistryPath=%p", 
              &runtime_driver_obj, &runtime_registry_path);
    
    // Call DriverEntry with modeled parameters
    int result = driver_entry(&runtime_driver_obj, &runtime_registry_path);
    
    LOG_INFO("DriverEntry returned: %d", result);

    return 0;
}

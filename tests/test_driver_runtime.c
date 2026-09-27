#include "nt/ntdef.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "driver/log.h"
#include <stdio.h>
#include <string.h>

// ============================================
// Test Dispatch Handler Functions
// ============================================

/**
 * @brief Test CREATE handler
 */
NTSTATUS __attribute__((ms_abi)) test_create_handler(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    LOG_INFO("[TEST] CREATE handler called for device %p", DeviceObject);
    
    // Complete the IRP with success
    irp_complete(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

/**
 * @brief Test CLOSE handler
 */
NTSTATUS __attribute__((ms_abi)) test_close_handler(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    LOG_INFO("[TEST] CLOSE handler called for device %p", DeviceObject);
    
    // Complete the IRP with success
    irp_complete(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

/**
 * @brief Test DEVICE_CONTROL handler
 */
NTSTATUS __attribute__((ms_abi)) test_device_control_handler(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    LOG_INFO("[TEST] DEVICE_CONTROL handler called for device %p", DeviceObject);
    
    // Get IOCTL information
    ULONG ioctl_code;
    void* input_buffer;
    ULONG input_length;
    void* output_buffer;
    ULONG output_length;
    
    NTSTATUS status = irp_get_device_control_info(Irp, &ioctl_code, 
                                                  &input_buffer, &input_length,
                                                  &output_buffer, &output_length);
    
    if (NT_SUCCESS(status)) {
        LOG_INFO("[TEST] IOCTL Code: 0x%08X", ioctl_code);
        LOG_INFO("[TEST] Input: %p (%lu bytes)", input_buffer, input_length);
        LOG_INFO("[TEST] Output: %p (%lu bytes)", output_buffer, output_length);
        
        // Simple echo test: copy input to output if sizes match
        if (input_buffer && output_buffer && input_length <= output_length) {
            memcpy(output_buffer, input_buffer, input_length);
            irp_complete(Irp, STATUS_SUCCESS, input_length);
        } else {
            irp_complete(Irp, STATUS_SUCCESS, 0);
        }
    } else {
        irp_complete(Irp, STATUS_SUCCESS, 0);
    }
    
    return STATUS_SUCCESS;
}

/**
 * @brief Test driver unload handler
 */
void __attribute__((ms_abi)) test_unload_handler(PDRIVER_OBJECT DriverObject) {
    LOG_INFO("[TEST] UNLOAD handler called for driver %p", DriverObject);
}

// ============================================
// Main Test Function
// ============================================

int main() {
    log_set_level(LOG_LEVEL_DEBUG);
    LOG_INFO("=== Driver Runtime Test ===");
    
    // Create a driver object
    DRIVER_OBJECT driver_obj = {0};
    dispatch_initialize(&driver_obj);
    
    LOG_INFO("1. Testing dispatch registration...");
    
    // Register test handlers
    dispatch_register(&driver_obj, IRP_MJ_CREATE, test_create_handler);
    dispatch_register(&driver_obj, IRP_MJ_CLOSE, test_close_handler);
    dispatch_register(&driver_obj, IRP_MJ_DEVICE_CONTROL, test_device_control_handler);
    dispatch_set_unload(&driver_obj, test_unload_handler);
    
    // Print dispatch table
    dispatch_print_table(&driver_obj);
    
    LOG_INFO("2. Testing device creation...");
    
    // Create a device
    PDEVICE_OBJECT device = device_create(&driver_obj, 128); // 128 byte extension
    if (!device) {
        LOG_ERROR("Failed to create device");
        return 1;
    }
    
    LOG_INFO("Device created: %p (Extension: %p)", device, device->DeviceExtension);
    
    // Print all devices
    device_print_all();
    
    LOG_INFO("3. Testing IRP creation...");
    
    // Create a simple IRP
    PIRP irp = irp_create();
    if (!irp) {
        LOG_ERROR("Failed to create IRP");
        device_destroy(device);
        return 1;
    }
    
    irp_print(irp);
    
    LOG_INFO("4. Testing IRP dispatch...");
    
    // Dispatch CREATE IRP
    NTSTATUS status = dispatch_irp(&driver_obj, device, IRP_MJ_CREATE, irp);
    LOG_INFO("CREATE dispatch returned: 0x%08X", status);
    
    // Print IRP after completion
    irp_print(irp);
    
    LOG_INFO("5. Testing IOCTL IRP...");
    
    // Create test buffers
    char input_data[] = "Hello, Driver Runtime!";
    char output_data[256] = {0};
    
    // Create IOCTL IRP
    PIRP ioctl_irp = irp_create_device_control(
        0x80002000,  // Test IOCTL code
        input_data, strlen(input_data) + 1,
        output_data, sizeof(output_data)
    );
    
    if (!ioctl_irp) {
        LOG_ERROR("Failed to create IOCTL IRP");
        irp_free(irp);
        device_destroy(device);
        return 1;
    }
    
    irp_print(ioctl_irp);
    
    // Dispatch DEVICE_CONTROL IRP
    status = dispatch_irp(&driver_obj, device, IRP_MJ_DEVICE_CONTROL, ioctl_irp);
    LOG_INFO("DEVICE_CONTROL dispatch returned: 0x%08X", status);
    
    // Check output
    LOG_INFO("Input data: %s", input_data);
    LOG_INFO("Output data: %s", output_data);
    LOG_INFO("Bytes returned: %lu", ioctl_irp->IoStatus.Information);
    
    LOG_INFO("6. Testing driver unload...");
    
    // Call unload handler
    dispatch_call_unload(&driver_obj);
    
    LOG_INFO("7. Cleanup...");
    
    // Free IRPs
    irp_free(irp);
    irp_free(ioctl_irp);
    
    // Destroy device
    device_destroy(device);
    
    LOG_INFO("=== Test Complete ===");
    return 0;
}

#include "nt/ntdef.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>

// ============================================
// IRP Management Implementation
// ============================================

/**
 * @brief Create a new IRP
 * 
 * @return PIRP Newly created IRP, or NULL on failure
 */
PIRP irp_create(void) {
    LOG_DEBUG("Creating new IRP");
    
    // Allocate memory for the IRP
    PIRP irp = (PIRP)malloc(sizeof(IRP));
    if (!irp) {
        LOG_ERROR("Failed to allocate memory for IRP");
        return NULL;
    }
    
    // Zero out the IRP structure
    memset(irp, 0, sizeof(IRP));
    
    // Initialize basic fields
    irp->Type = 6;                     // IO_TYPE_IRP
    irp->Size = (unsigned short)sizeof(IRP);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    irp->StackCount = 1;               // Single stack location
    irp->CurrentLocation = 1;          // Current stack location
    irp->Cancel = 0;                   // Not cancelled
    irp->CancelIrql = 0;               // Not at dispatch level
    
    LOG_DEBUG("IRP created at %p", irp);
    return irp;
}

/**
 * @brief Create an IRP for device control (IOCTL)
 * 
 * @param IoControlCode The IOCTL code
 * @param InputBuffer Input buffer (can be NULL)
 * @param InputBufferLength Length of input buffer
 * @param OutputBuffer Output buffer (can be NULL)
 * @param OutputBufferLength Length of output buffer
 * @return PIRP Newly created IRP, or NULL on failure
 */
PIRP irp_create_device_control(ULONG IoControlCode,
                               void* InputBuffer,
                               ULONG InputBufferLength,
                               void* OutputBuffer,
                               ULONG OutputBufferLength) {
    LOG_DEBUG("Creating device control IRP (IOCTL: 0x%08X)", IoControlCode);
    
    // Create the base IRP
    PIRP irp = irp_create();
    if (!irp) {
        return NULL;
    }
    
    // Store buffer information in UserBuffer field
    // In real Windows, this would be more complex with METHOD_* flags
    // For simplicity, we'll just store a pointer to a structure with the info
    typedef struct {
        ULONG IoControlCode;
        void* InputBuffer;
        ULONG InputBufferLength;
        void* OutputBuffer;
        ULONG OutputBufferLength;
    } IOCTL_INFO;
    
    IOCTL_INFO* ioctl_info = (IOCTL_INFO*)malloc(sizeof(IOCTL_INFO));
    if (!ioctl_info) {
        free(irp);
        LOG_ERROR("Failed to allocate IOCTL info");
        return NULL;
    }
    
    ioctl_info->IoControlCode = IoControlCode;
    ioctl_info->InputBuffer = InputBuffer;
    ioctl_info->InputBufferLength = InputBufferLength;
    ioctl_info->OutputBuffer = OutputBuffer;
    ioctl_info->OutputBufferLength = OutputBufferLength;
    
    irp->UserBuffer = ioctl_info;
    
    LOG_DEBUG("Device control IRP created at %p (IOCTL info at %p)", irp, ioctl_info);
    return irp;
}

/**
 * @brief Get IOCTL information from an IRP
 * 
 * @param Irp The IRP
 * @param IoControlCode Output: IOCTL code
 * @param InputBuffer Output: Input buffer pointer
 * @param InputBufferLength Output: Input buffer length
 * @param OutputBuffer Output: Output buffer pointer
 * @param OutputBufferLength Output: Output buffer length
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
NTSTATUS irp_get_device_control_info(PIRP Irp,
                                     ULONG* IoControlCode,
                                     void** InputBuffer,
                                     ULONG* InputBufferLength,
                                     void** OutputBuffer,
                                     ULONG* OutputBufferLength) {
    if (!Irp || !Irp->UserBuffer) {
        LOG_ERROR("Invalid IRP or no IOCTL info");
        return STATUS_INVALID_PARAMETER;
    }
    
    typedef struct {
        ULONG IoControlCode;
        void* InputBuffer;
        ULONG InputBufferLength;
        void* OutputBuffer;
        ULONG OutputBufferLength;
    } IOCTL_INFO;
    
    IOCTL_INFO* ioctl_info = (IOCTL_INFO*)Irp->UserBuffer;
    
    if (IoControlCode) *IoControlCode = ioctl_info->IoControlCode;
    if (InputBuffer) *InputBuffer = ioctl_info->InputBuffer;
    if (InputBufferLength) *InputBufferLength = ioctl_info->InputBufferLength;
    if (OutputBuffer) *OutputBuffer = ioctl_info->OutputBuffer;
    if (OutputBufferLength) *OutputBufferLength = ioctl_info->OutputBufferLength;
    
    return STATUS_SUCCESS;
}

/**
 * @brief Complete an IRP
 * 
 * @param Irp The IRP to complete
 * @param Status Completion status
 * @param Information Completion information
 */
void irp_complete(PIRP Irp, NTSTATUS Status, ULONG Information) {
    if (!Irp) {
        LOG_ERROR("Cannot complete NULL IRP");
        return;
    }
    
    LOG_DEBUG("Completing IRP %p (Status: 0x%08X, Information: %lu)", 
              Irp, Status, Information);
    
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    
    // Mark as completed (in real Windows, this would signal completion event)
    // For our simple implementation, we just set the status
}

/**
 * @brief Free an IRP and associated resources
 * 
 * @param Irp The IRP to free
 */
void irp_free(PIRP Irp) {
    if (!Irp) {
        return;
    }
    
    LOG_DEBUG("Freeing IRP %p", Irp);
    
    // Free IOCTL info if present
    if (Irp->UserBuffer) {
        // Check if this is an IOCTL IRP by looking for our IOCTL_INFO structure
        // In a real implementation, we'd have a better way to identify this
        free(Irp->UserBuffer);
    }
    
    // Free the IRP itself
    free(Irp);
}

/**
 * @brief Print information about an IRP
 * 
 * @param Irp The IRP to print
 */
void irp_print(PIRP Irp) {
    if (!Irp) {
        LOG_ERROR("Cannot print NULL IRP");
        return;
    }
    
    LOG_INFO("=== IRP %p ===", Irp);
    LOG_INFO("  Type: %d, Size: %u", Irp->Type, Irp->Size);
    LOG_INFO("  IoStatus: Status=0x%08X, Information=%lu", 
             Irp->IoStatus.Status, Irp->IoStatus.Information);
    LOG_INFO("  StackCount: %d, CurrentLocation: %d", 
             Irp->StackCount, Irp->CurrentLocation);
    LOG_INFO("  Cancel: %d, CancelIrql: %d", Irp->Cancel, Irp->CancelIrql);
    LOG_INFO("  UserBuffer: %p, MdlAddress: %p", Irp->UserBuffer, Irp->MdlAddress);
    
    // Check if this is an IOCTL IRP
    if (Irp->UserBuffer) {
        // Try to interpret as IOCTL_INFO
        typedef struct {
            ULONG IoControlCode;
            void* InputBuffer;
            ULONG InputBufferLength;
            void* OutputBuffer;
            ULONG OutputBufferLength;
        } IOCTL_INFO;
        
        IOCTL_INFO* info = (IOCTL_INFO*)Irp->UserBuffer;
        LOG_INFO("  IOCTL Info:");
        LOG_INFO("    Code: 0x%08X", info->IoControlCode);
        LOG_INFO("    Input: %p (%lu bytes)", info->InputBuffer, info->InputBufferLength);
        LOG_INFO("    Output: %p (%lu bytes)", info->OutputBuffer, info->OutputBufferLength);
    }
}
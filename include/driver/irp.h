#ifndef IRP_H
#define IRP_H

#include "nt/ntdef.h"

/**
 * @brief Create a new IRP
 * 
 * @return PIRP Newly created IRP, or NULL on failure
 */
PIRP irp_create(void);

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
                               ULONG OutputBufferLength);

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
                                     ULONG* OutputBufferLength);

/**
 * @brief Complete an IRP
 * 
 * @param Irp The IRP to complete
 * @param Status Completion status
 * @param Information Completion information
 */
void irp_complete(PIRP Irp, NTSTATUS Status, ULONG Information);

/**
 * @brief Free an IRP and associated resources
 * 
 * @param Irp The IRP to free
 */
void irp_free(PIRP Irp);

/**
 * @brief Print information about an IRP
 * 
 * @param Irp The IRP to print
 */
void irp_print(PIRP Irp);

#endif // IRP_H
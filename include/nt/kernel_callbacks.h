#ifndef KERNEL_CALLBACKS_H
#define KERNEL_CALLBACKS_H

#include "nt/ntdef.h"

__attribute__((ms_abi)) NTSTATUS PsSetCreateProcessNotifyRoutine(
    void* NotifyRoutine, unsigned char Remove);
__attribute__((ms_abi)) NTSTATUS PsSetCreateProcessNotifyRoutineEx(
    void* NotifyRoutine, unsigned char Remove);
__attribute__((ms_abi)) NTSTATUS PsSetCreateThreadNotifyRoutine(void* NotifyRoutine);
__attribute__((ms_abi)) NTSTATUS PsRemoveCreateThreadNotifyRoutine(void* NotifyRoutine);
__attribute__((ms_abi)) NTSTATUS PsSetLoadImageNotifyRoutine(void* NotifyRoutine);
__attribute__((ms_abi)) NTSTATUS PsRemoveLoadImageNotifyRoutine(void* NotifyRoutine);
__attribute__((ms_abi)) NTSTATUS ObRegisterCallbacks(
    void* Registration, void** RegistrationHandle);
__attribute__((ms_abi)) void ObUnRegisterCallbacks(void* RegistrationHandle);
__attribute__((ms_abi)) NTSTATUS SeRegisterImageVerificationCallback(
    uint32_t ImageType, uint32_t CallbackType, void* CallbackFunction,
    void* CallbackContext, void* Token, void** CallbackHandle);
__attribute__((ms_abi)) void SeUnregisterImageVerificationCallback(
    void* CallbackHandle);
__attribute__((ms_abi)) NTSTATUS CmRegisterCallbackEx(
    void* Function, void* Altitude, void* Driver, void* Context,
    void** Cookie, void* Reserved);
__attribute__((ms_abi)) NTSTATUS CmUnRegisterCallback(void* Cookie);

__attribute__((ms_abi)) NTSTATUS ExCreateCallback(
    void** CallbackObject, void* ObjectAttributes,
    unsigned char CreateIfDoesNotExist,
    unsigned char AllowMultipleCallbacks);
__attribute__((ms_abi)) void* ExRegisterCallback(
    void* CallbackObject, void* CallbackFunction, void* CallbackContext);
__attribute__((ms_abi)) void ExUnregisterCallback(void* CallbackRegistration);
__attribute__((ms_abi)) void ExNotifyCallback(
    void* CallbackObject, void* Argument1, void* Argument2);

/* Diagnostic invocation of registered driver callbacks (post-load tests). */
size_t lwk_kernel_callbacks_count(uint32_t kind);
int lwk_kernel_callbacks_invoke_kind(uint32_t kind, uint64_t a1, uint64_t a2,
                                     uint64_t a3, uint64_t a4,
                                     uint64_t* result_out);
int lwk_kernel_callbacks_invoke_ob(uint64_t operation, uint64_t object,
                                   uint64_t object_type, uint32_t access_mask,
                                   int post, uint64_t* result_out);
int lwk_kernel_callbacks_invoke_cm(uint64_t notify_class, uint64_t info_va,
                                   uint64_t* result_out);
int lwk_kernel_callbacks_invoke_ex(uint64_t arg1, uint64_t arg2,
                                   uint64_t* result_out);

#endif

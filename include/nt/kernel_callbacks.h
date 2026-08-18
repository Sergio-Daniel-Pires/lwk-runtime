#ifndef KERNEL_CALLBACKS_H
#define KERNEL_CALLBACKS_H

#include "nt/ntdef.h"

NTSTATUS PsSetCreateProcessNotifyRoutineEx(void* NotifyRoutine, unsigned char Remove);
NTSTATUS PsSetCreateThreadNotifyRoutine(void* NotifyRoutine);
NTSTATUS PsRemoveCreateThreadNotifyRoutine(void* NotifyRoutine);
NTSTATUS PsSetLoadImageNotifyRoutine(void* NotifyRoutine);
NTSTATUS PsRemoveLoadImageNotifyRoutine(void* NotifyRoutine);
NTSTATUS ObRegisterCallbacks(void* Registration, void** RegistrationHandle);
void ObUnRegisterCallbacks(void* RegistrationHandle);
NTSTATUS CmRegisterCallbackEx(void* Function, void* Altitude, void* Driver,
                              void* Context, void** Cookie, void* Reserved);
NTSTATUS CmUnRegisterCallback(void* Cookie);

#endif

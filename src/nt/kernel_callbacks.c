#include "nt/kernel_callbacks.h"
#include "nt/runtime_event_trace.h"
#include "driver/log.h"
#include <stdlib.h>

typedef struct _LWK_CALLBACK_ENTRY {
    void* callback;
    void* context;
    uint32_t kind;
    struct _LWK_CALLBACK_ENTRY* next;
} LWK_CALLBACK_ENTRY;

static LWK_CALLBACK_ENTRY* g_callbacks;

static NTSTATUS callback_add(void* callback, void* context, uint32_t kind) {
    if (!callback) return STATUS_INVALID_PARAMETER;
    LWK_CALLBACK_ENTRY* entry = calloc(1, sizeof(*entry));
    if (!entry) return STATUS_INSUFFICIENT_RESOURCES;
    entry->callback = callback;
    entry->context = context;
    entry->kind = kind;
    entry->next = g_callbacks;
    g_callbacks = entry;
    runtime_trace_event("KernelCallbackRegister", (uintptr_t)callback,
                        kind, (uintptr_t)context, 0, 0, STATUS_SUCCESS, NULL);
    return STATUS_SUCCESS;
}

static NTSTATUS callback_remove(void* callback, uint32_t kind) {
    LWK_CALLBACK_ENTRY** link = &g_callbacks;
    while (*link) {
        LWK_CALLBACK_ENTRY* entry = *link;
        if (entry->callback == callback && entry->kind == kind) {
            *link = entry->next;
            free(entry);
            runtime_trace_event("KernelCallbackRemove", (uintptr_t)callback,
                                kind, 0, 0, 0, STATUS_SUCCESS, NULL);
            return STATUS_SUCCESS;
        }
        link = &entry->next;
    }
    /* Windows returns STATUS_PROCEDURE_NOT_FOUND when the routine is not
     * registered; Kernemul does the same and logs it.  LWK used to answer
     * STATUS_OBJECT_NAME_NOT_FOUND, which changes what the caller sees. */
    LOG_WARN("[CALLBACK] remove kind=%u routine=%p was not registered",
             kind, callback);
    return STATUS_PROCEDURE_NOT_FOUND;
}

NTSTATUS PsSetCreateProcessNotifyRoutineEx(void* NotifyRoutine, unsigned char Remove) {
    return Remove ? callback_remove(NotifyRoutine, 1) : callback_add(NotifyRoutine, NULL, 1);
}

NTSTATUS PsSetCreateThreadNotifyRoutine(void* NotifyRoutine) {
    return callback_add(NotifyRoutine, NULL, 2);
}

NTSTATUS PsRemoveCreateThreadNotifyRoutine(void* NotifyRoutine) {
    return callback_remove(NotifyRoutine, 2);
}

NTSTATUS PsSetLoadImageNotifyRoutine(void* NotifyRoutine) {
    return callback_add(NotifyRoutine, NULL, 3);
}

NTSTATUS PsRemoveLoadImageNotifyRoutine(void* NotifyRoutine) {
    return callback_remove(NotifyRoutine, 3);
}

NTSTATUS ObRegisterCallbacks(void* Registration, void** RegistrationHandle) {
    if (!RegistrationHandle) return STATUS_INVALID_PARAMETER;
    NTSTATUS status = callback_add(Registration, Registration, 4);
    if (NT_SUCCESS(status)) *RegistrationHandle = Registration;
    return status;
}

void ObUnRegisterCallbacks(void* RegistrationHandle) {
    (void)callback_remove(RegistrationHandle, 4);
}

NTSTATUS CmRegisterCallbackEx(void* Function, void* Altitude, void* Driver,
                              void* Context, void** Cookie, void* Reserved) {
    (void)Altitude; (void)Driver; (void)Reserved;
    if (!Cookie) return STATUS_INVALID_PARAMETER;
    NTSTATUS status = callback_add(Function, Context, 5);
    if (NT_SUCCESS(status)) *Cookie = Function;
    return status;
}

NTSTATUS CmUnRegisterCallback(void* Cookie) {
    return callback_remove(Cookie, 5);
}

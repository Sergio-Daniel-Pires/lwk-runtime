#include "nt/kernel_callbacks.h"
#include "nt/amd64_unwind.h"
#include "runtime/guest_resources.h"
#include "nt/file_names.h"
#include "nt/guest_ptr.h"
#include "nt/pool_stubs.h"
#include "nt/runtime_event_trace.h"
#include "driver/log.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

__attribute__((ms_abi))
NTSTATUS PsSetCreateProcessNotifyRoutine(void* NotifyRoutine, unsigned char Remove) {
    return Remove ? callback_remove(NotifyRoutine, 6)
                  : callback_add(NotifyRoutine, NULL, 6);
}

__attribute__((ms_abi))
NTSTATUS PsSetCreateProcessNotifyRoutineEx(void* NotifyRoutine, unsigned char Remove) {
    return Remove ? callback_remove(NotifyRoutine, 1) : callback_add(NotifyRoutine, NULL, 1);
}

__attribute__((ms_abi))
NTSTATUS PsSetCreateThreadNotifyRoutine(void* NotifyRoutine) {
    return callback_add(NotifyRoutine, NULL, 2);
}

__attribute__((ms_abi))
NTSTATUS PsRemoveCreateThreadNotifyRoutine(void* NotifyRoutine) {
    return callback_remove(NotifyRoutine, 2);
}

__attribute__((ms_abi))
NTSTATUS PsSetLoadImageNotifyRoutine(void* NotifyRoutine) {
    return callback_add(NotifyRoutine, NULL, 3);
}

__attribute__((ms_abi))
NTSTATUS PsRemoveLoadImageNotifyRoutine(void* NotifyRoutine) {
    return callback_remove(NotifyRoutine, 3);
}

__attribute__((ms_abi))
NTSTATUS ObRegisterCallbacks(void* Registration, void** RegistrationHandle) {
    if (!RegistrationHandle) return STATUS_INVALID_PARAMETER;
    NTSTATUS status = callback_add(Registration, Registration, 4);
    if (NT_SUCCESS(status)) *RegistrationHandle = Registration;
    return status;
}

__attribute__((ms_abi))
void ObUnRegisterCallbacks(void* RegistrationHandle) {
    (void)callback_remove(RegistrationHandle, 4);
}

__attribute__((ms_abi))
NTSTATUS CmRegisterCallbackEx(void* Function, void* Altitude, void* Driver,
                              void* Context, void** Cookie, void* Reserved) {
    (void)Altitude; (void)Driver; (void)Reserved;
    if (!Cookie) return STATUS_INVALID_PARAMETER;
    NTSTATUS status = callback_add(Function, Context, 5);
    if (NT_SUCCESS(status)) *Cookie = Function;
    return status;
}

__attribute__((ms_abi))
NTSTATUS CmUnRegisterCallback(void* Cookie) {
    return callback_remove(Cookie, 5);
}

/* ------------------------------------------------------------------ */
/* Executive callback objects (ExCreateCallback / ExRegisterCallback) */
/* ------------------------------------------------------------------ */

#define LWK_CALLBACK_OBJECT_SIZE 0x38
#define LWK_CALLBACK_OBJECT_SIGNATURE 0x6C6C6143u /* 'Call' */
#define LWK_EX_CALLBACK_MAX_OBJECTS 16
#define LWK_EX_CALLBACK_MAX_NAMES 16
#define LWK_EX_CALLBACK_MAX_REGISTRATIONS 64
#define LWK_EX_CALLBACK_NAME_MAX 256

typedef struct _LWK_EX_CALLBACK_OBJECT {
    int in_use;
    uint64_t guest_addr;
    int allow_multiple;
    size_t registration_count;
} LWK_EX_CALLBACK_OBJECT;

typedef struct _LWK_EX_CALLBACK_NAME {
    int in_use;
    char name[LWK_EX_CALLBACK_NAME_MAX];
    uint64_t object_addr;
} LWK_EX_CALLBACK_NAME;

typedef struct _LWK_EX_CALLBACK_REGISTRATION {
    int in_use;
    uint64_t guest_addr;
    uint64_t object_addr;
    uint64_t function;
    uint64_t context;
} LWK_EX_CALLBACK_REGISTRATION;

static LWK_EX_CALLBACK_OBJECT g_ex_callback_objects[LWK_EX_CALLBACK_MAX_OBJECTS];
static LWK_EX_CALLBACK_NAME g_ex_callback_names[LWK_EX_CALLBACK_MAX_NAMES];
static LWK_EX_CALLBACK_REGISTRATION
    g_ex_callback_registrations[LWK_EX_CALLBACK_MAX_REGISTRATIONS];

static LWK_EX_CALLBACK_OBJECT* ex_callback_find_object(uint64_t addr) {
    for (size_t i = 0; i < LWK_EX_CALLBACK_MAX_OBJECTS; ++i)
        if (g_ex_callback_objects[i].in_use &&
            g_ex_callback_objects[i].guest_addr == addr)
            return &g_ex_callback_objects[i];
    return NULL;
}

static LWK_EX_CALLBACK_NAME* ex_callback_find_name(const char* name) {
    if (!name || !*name) return NULL;
    for (size_t i = 0; i < LWK_EX_CALLBACK_MAX_NAMES; ++i)
        if (g_ex_callback_names[i].in_use &&
            strcmp(g_ex_callback_names[i].name, name) == 0)
            return &g_ex_callback_names[i];
    return NULL;
}

static int ex_callback_read_name(void* object_attributes, char* name,
                                 size_t name_size) {
    if (!name || name_size == 0) return 0;
    name[0] = 0;
    if (!object_attributes) return 1;
    uint64_t oa_addr = (uint64_t)(uintptr_t)object_attributes;
    guest_ptr_result_t oa = runtime_guest_to_host(oa_addr, 0x20,
                                                  GUEST_ACCESS_READ);
    if (!oa.host_ptr) return 0;
    uint64_t object_name_addr = 0;
    memcpy(&object_name_addr, (const uint8_t*)oa.host_ptr + 0x10,
           sizeof(object_name_addr));
    if (!object_name_addr) return 1;
    LWK_NT_PATH path;
    memset(&path, 0, sizeof(path));
    if (!NT_SUCCESS(lwk_nt_path_from_guest(oa_addr, &path))) return 0;
    int ok = lwk_nt_path_to_utf8(path.units, path.chars, name,
                                 (int)name_size);
    lwk_nt_path_free(&path);
    return ok;
}

__attribute__((ms_abi))
NTSTATUS ExCreateCallback(void** CallbackObject, void* ObjectAttributes,
                          unsigned char CreateIfDoesNotExist,
                          unsigned char AllowMultipleCallbacks) {
    if (!CallbackObject) return STATUS_INVALID_PARAMETER;
    char name[LWK_EX_CALLBACK_NAME_MAX];
    if (!ex_callback_read_name(ObjectAttributes, name, sizeof(name)))
        name[0] = 0;

    if (!name[0] && !CreateIfDoesNotExist)
        return STATUS_UNSUCCESSFUL;

    if (name[0]) {
        LWK_EX_CALLBACK_NAME* existing = ex_callback_find_name(name);
        if (existing && ex_callback_find_object(existing->object_addr)) {
            uint64_t addr = existing->object_addr;
            if (!guest_ptr_write((uint64_t)(uintptr_t)CallbackObject,
                                 &addr, sizeof(addr)))
                return STATUS_INVALID_PARAMETER;
            return STATUS_SUCCESS;
        }
        /* Match the Kernemul/Windows callback namespace contract used by the
         * target: a named open creates the callback object when it does not
         * exist yet and returns it to the caller. */
    }

    LWK_EX_CALLBACK_OBJECT* slot = NULL;
    for (size_t i = 0; i < LWK_EX_CALLBACK_MAX_OBJECTS; ++i)
        if (!g_ex_callback_objects[i].in_use) {
            slot = &g_ex_callback_objects[i];
            break;
        }
    if (!slot) return STATUS_INSUFFICIENT_RESOURCES;

    void* guest = ExAllocatePoolWithTag(0, LWK_CALLBACK_OBJECT_SIZE,
                                        0x6C6C6143u);
    if (!guest) return STATUS_INSUFFICIENT_RESOURCES;
    uint64_t addr = (uint64_t)(uintptr_t)guest;

    uint8_t body[LWK_CALLBACK_OBJECT_SIZE];
    memset(body, 0, sizeof(body));
    uint32_t signature = LWK_CALLBACK_OBJECT_SIGNATURE;
    memcpy(body + 0, &signature, sizeof(signature));
    uint64_t list_head = addr + 0x10;
    memcpy(body + 0x10, &list_head, sizeof(list_head));
    memcpy(body + 0x18, &list_head, sizeof(list_head));
    body[0x20] = AllowMultipleCallbacks ? 1 : 0;
    if (!guest_ptr_write(addr, body, sizeof(body)))
        return STATUS_INVALID_PARAMETER;

    slot->in_use = 1;
    slot->guest_addr = addr;
    slot->allow_multiple = AllowMultipleCallbacks ? 1 : 0;
    slot->registration_count = 0;

    if (name[0]) {
        LWK_EX_CALLBACK_NAME* name_slot = NULL;
        for (size_t i = 0; i < LWK_EX_CALLBACK_MAX_NAMES; ++i)
            if (!g_ex_callback_names[i].in_use) {
                name_slot = &g_ex_callback_names[i];
                break;
            }
        if (name_slot) {
            name_slot->in_use = 1;
            snprintf(name_slot->name, sizeof(name_slot->name), "%s", name);
            name_slot->object_addr = addr;
        }
    }

    if (!guest_ptr_write((uint64_t)(uintptr_t)CallbackObject,
                         &addr, sizeof(addr)))
        return STATUS_INVALID_PARAMETER;
    LOG_INFO("[EX_CALLBACK] create name='%s' create=%d allow_multiple=%d -> 0x%016" PRIX64 "\n",
             name, (int)CreateIfDoesNotExist,
             (int)AllowMultipleCallbacks, addr);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void* ExRegisterCallback(void* CallbackObject, void* CallbackFunction,
                         void* CallbackContext) {
    uint64_t object_addr = (uint64_t)(uintptr_t)CallbackObject;
    LWK_EX_CALLBACK_OBJECT* object = ex_callback_find_object(object_addr);
    if (!object) {
        LOG_WARN("[EX_CALLBACK] register invalid object=0x%016" PRIX64 "\n",
                 object_addr);
        return NULL;
    }
    if (!object->allow_multiple && object->registration_count != 0)
        return NULL;
    LWK_EX_CALLBACK_REGISTRATION* slot = NULL;
    for (size_t i = 0; i < LWK_EX_CALLBACK_MAX_REGISTRATIONS; ++i)
        if (!g_ex_callback_registrations[i].in_use) {
            slot = &g_ex_callback_registrations[i];
            break;
        }
    if (!slot) return NULL;
    void* guest = ExAllocatePoolWithTag(0, sizeof(uint64_t), 0x67655258u);
    if (!guest) return NULL;
    uint64_t registration_addr = (uint64_t)(uintptr_t)guest;
    slot->in_use = 1;
    slot->guest_addr = registration_addr;
    slot->object_addr = object_addr;
    slot->function = (uint64_t)(uintptr_t)CallbackFunction;
    slot->context = (uint64_t)(uintptr_t)CallbackContext;
    ++object->registration_count;
    LOG_INFO("[EX_CALLBACK] register object=0x%016" PRIX64
             " function=0x%016" PRIX64 " context=0x%016" PRIX64
             " -> 0x%016" PRIX64 "\n",
             object_addr, slot->function, slot->context, registration_addr);
    return guest;
}

__attribute__((ms_abi))
void ExUnregisterCallback(void* CallbackRegistration) {
    uint64_t registration_addr = (uint64_t)(uintptr_t)CallbackRegistration;
    for (size_t i = 0; i < LWK_EX_CALLBACK_MAX_REGISTRATIONS; ++i) {
        LWK_EX_CALLBACK_REGISTRATION* slot = &g_ex_callback_registrations[i];
        if (!slot->in_use || slot->guest_addr != registration_addr) continue;
        LWK_EX_CALLBACK_OBJECT* object = ex_callback_find_object(slot->object_addr);
        if (object && object->registration_count > 0)
            --object->registration_count;
        slot->in_use = 0;
        return;
    }
    LOG_WARN("[EX_CALLBACK] unregister unknown=0x%016" PRIX64 "\n",
             registration_addr);
}

__attribute__((ms_abi))
void ExNotifyCallback(void* CallbackObject, void* Argument1, void* Argument2) {
    LWK_EX_CALLBACK_OBJECT* object =
        ex_callback_find_object((uint64_t)(uintptr_t)CallbackObject);
    LOG_INFO("[EX_CALLBACK] notify object=%p arg1=%p arg2=%p modeled=%d\n",
             CallbackObject, Argument1, Argument2, object != NULL);
}

size_t lwk_kernel_callbacks_count(uint32_t kind) {
    size_t count = 0;
    for (LWK_CALLBACK_ENTRY* entry = g_callbacks; entry; entry = entry->next)
        if (entry->kind == kind) ++count;
    return count;
}

int lwk_kernel_callbacks_invoke_kind(uint32_t kind, uint64_t a1, uint64_t a2,
                                     uint64_t a3, uint64_t a4,
                                     uint64_t* result_out) {
    int invoked = 0;
    LWK_GUEST_STACK stack;
    memset(&stack, 0, sizeof(stack));
    int have_stack = 0;
    uint64_t stack_rsp = 0;
    for (LWK_CALLBACK_ENTRY* entry = g_callbacks; entry; entry = entry->next) {
        if (entry->kind != kind) continue;
        if (!have_stack) {
            if (lwk_guest_stack_create_owned(&stack, UINT64_C(0x43414C42),
                                             0, 0x100000) == 0) {
                stack_rsp = (stack.guest_base + stack.size - 0x200) &
                            ~UINT64_C(0xF);
                have_stack = 1;
            }
        }
        LWK_GUEST_CALL call;
        memset(&call, 0, sizeof(call));
        call.entry = (uint64_t)(uintptr_t)entry->callback;
        call.rcx = a1;
        call.rdx = a2;
        call.r8 = a3;
        call.r9 = a4;
        call.rsp = stack_rsp;
        int rc = lwk_guest_call_msabi(&call);
        LOG_INFO("[KERNEL_CALLBACK_INVOKE] kind=%u callback=0x%016" PRIX64
                 " args=(0x%016" PRIX64 ",0x%016" PRIX64 ",0x%016" PRIX64
                 ",0x%016" PRIX64 ") rc=%d rax=0x%016" PRIX64 "\n",
                 (unsigned)kind, call.entry, a1, a2, a3, a4, rc,
                 call.result_rax);
        if (rc != 0) {
            if (have_stack) lwk_guest_stack_destroy(&stack);
            return -1;
        }
        ++invoked;
        if (result_out) *result_out = call.result_rax;
    }
    if (have_stack) lwk_guest_stack_destroy(&stack);
    return invoked;
}

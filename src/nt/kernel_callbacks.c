#include "nt/kernel_callbacks.h"
#include "driver/driver_entry_env.h"
#include "runtime/address_space.h"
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

#define LWK_OB_MAX_REGISTRATIONS 16
#define LWK_OB_MAX_OPERATIONS 8
typedef struct {
    uint64_t type;
    uint32_t operations;
    uint64_t pre;
    uint64_t post;
} LWK_OB_OPERATION;
typedef struct {
    int in_use;
    uint64_t handle;
    uint64_t context;
    size_t operation_count;
    LWK_OB_OPERATION operations[LWK_OB_MAX_OPERATIONS];
} LWK_OB_REGISTRATION;
static LWK_OB_REGISTRATION g_ob_registrations[LWK_OB_MAX_REGISTRATIONS];

static LWK_OB_REGISTRATION* ob_registration_slot(uint64_t handle, int create) {
    if (create) {
        for (size_t i = 0; i < LWK_OB_MAX_REGISTRATIONS; ++i)
            if (g_ob_registrations[i].in_use &&
                g_ob_registrations[i].handle == handle)
                return &g_ob_registrations[i];
        for (size_t i = 0; i < LWK_OB_MAX_REGISTRATIONS; ++i)
            if (!g_ob_registrations[i].in_use) {
                memset(&g_ob_registrations[i], 0,
                       sizeof(g_ob_registrations[i]));
                g_ob_registrations[i].in_use = 1;
                g_ob_registrations[i].handle = handle;
                return &g_ob_registrations[i];
            }
        return NULL;
    }
    for (size_t i = 0; i < LWK_OB_MAX_REGISTRATIONS; ++i)
        if (g_ob_registrations[i].in_use &&
            g_ob_registrations[i].handle == handle)
            return &g_ob_registrations[i];
    return NULL;
}

static int callback_diag_enabled(void) {
    const char* v = getenv("LWK_CALLBACK_DIAG");
    return v && *v && strcmp(v, "0") != 0;
}

static void callback_diag_ob_registration(void* Registration) {
    if (!callback_diag_enabled()) return;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Registration, 0x28, GUEST_ACCESS_READ);
    fprintf(stderr,
            "[KERNEL_CALLBACK_DIAG] kind=4 registration=0x%016" PRIX64
            " readable=%d avail=%zu\n",
            (uint64_t)(uintptr_t)Registration, tr.host_ptr != NULL,
            tr.available_bytes);
    if (!tr.host_ptr || tr.available_bytes < 0x28) return;
    const uint8_t* p = (const uint8_t*)tr.host_ptr;
    uint16_t version = 0, count = 0;
    uint32_t raw0 = 0, raw1 = 0;
    uint64_t ctx = 0, ops = 0;
    memcpy(&version, p + 0, 2);
    memcpy(&count, p + 2, 2);
    memcpy(&raw0, p + 0, 4);
    memcpy(&raw1, p + 4, 4);
    memcpy(&ctx, p + 0x18, 8);
    memcpy(&ops, p + 0x20, 8);
    fprintf(stderr,
            "[KERNEL_CALLBACK_DIAG] kind=4 raw0=0x%08X raw1=0x%08X"
            " version=0x%04X count=%u context=0x%016" PRIX64
            " ops=0x%016" PRIX64 "\n",
            raw0, raw1, version, count, ctx, ops);
    for (uint16_t i = 0; i < count && i < 8; ++i) {
        guest_ptr_result_t op = runtime_guest_to_host(
            ops + (uint64_t)i * 0x20, 0x20, GUEST_ACCESS_READ);
        if (!op.host_ptr || op.available_bytes < 0x20) break;
        const uint8_t* q = (const uint8_t*)op.host_ptr;
        uint64_t object_type = 0, pre = 0, post = 0;
        uint32_t operation = 0;
        memcpy(&object_type, q + 0x00, 8);
        memcpy(&operation, q + 0x08, 4);
        memcpy(&pre, q + 0x10, 8);
        memcpy(&post, q + 0x18, 8);
        fprintf(stderr,
                "[KERNEL_CALLBACK_DIAG] kind=4 op[%u] type=0x%016" PRIX64
                " operation=0x%X pre=0x%016" PRIX64
                " post=0x%016" PRIX64 "\n",
                (unsigned)i, object_type, operation, pre, post);
    }
}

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

/* SE_IMAGE_TYPE / SE_IMAGE_VERIFICATION_CALLBACK_TYPE contract from the real
 * ntoskrnl implementation (build 28000.3779, RVA 0x826110): only
 * (SeImageTypeDriver=1, Informational=0) and (SeImageTypeAll=4, Block=1) are
 * accepted, Token must be NULL, and the callback object is a pool allocation
 * returned through *CallbackHandle. */
#define LWK_SE_IMAGE_CALLBACK_MAX 16
typedef struct {
    int in_use;
    uint64_t guest_handle;
    LWK_GUEST_OBJECT object;
    void* function;
    void* context;
    uint32_t image_type;
    uint32_t callback_type;
} LWK_SE_IMAGE_CALLBACK;

static LWK_SE_IMAGE_CALLBACK g_se_image_callbacks[LWK_SE_IMAGE_CALLBACK_MAX];

__attribute__((ms_abi))
NTSTATUS SeRegisterImageVerificationCallback(
    uint32_t ImageType, uint32_t CallbackType, void* CallbackFunction,
    void* CallbackContext, void* Token, void** CallbackHandle) {
    runtime_trace_stub_call("SeRegisterImageVerificationCallback");
    if (ImageType == 1u) {
        if (CallbackType != 0u)
            return NTSTATUS_VALUE(0xC00000F0); /* STATUS_INVALID_PARAMETER_2 */
    } else if (ImageType == 4u) {
        if (CallbackType != 1u)
            return NTSTATUS_VALUE(0xC00000F0);
    } else {
        return NTSTATUS_VALUE(0xC00000EF); /* STATUS_INVALID_PARAMETER_1 */
    }
    if (Token != NULL)
        return NTSTATUS_VALUE(0xC00000F3); /* STATUS_INVALID_PARAMETER_5 */
    if (!CallbackHandle)
        return NTSTATUS_VALUE(0xC00000F3);
    uint64_t handle_va = (uint64_t)(uintptr_t)CallbackHandle;
    guest_ptr_result_t out = runtime_guest_to_host(
        handle_va, sizeof(void*), GUEST_ACCESS_WRITE);
    if (!out.host_ptr || out.available_bytes < sizeof(void*))
        return STATUS_ACCESS_VIOLATION;
    LWK_SE_IMAGE_CALLBACK* slot = NULL;
    for (size_t i = 0; i < LWK_SE_IMAGE_CALLBACK_MAX; ++i)
        if (!g_se_image_callbacks[i].in_use) {
            slot = &g_se_image_callbacks[i];
            break;
        }
    if (!slot)
        return STATUS_INSUFFICIENT_RESOURCES;
    /* _SEP_IMAGE_CALLBACK: LIST_ENTRY (0x10), image type, callback type,
     * callback function, context. */
    LWK_GUEST_OBJECT obj;
    memset(&obj, 0, sizeof(obj));
    if (lwk_guest_kernel_alloc(0x30, 0x10, "SeImageCallback", &obj) != 0)
        return NTSTATUS_VALUE(0xC0000017); /* STATUS_NO_MEMORY */
    uint8_t* rec = (uint8_t*)obj.host_ptr;
    memset(rec, 0, 0x30);
    memcpy(rec + 0x10, &ImageType, sizeof(ImageType));
    memcpy(rec + 0x14, &CallbackType, sizeof(CallbackType));
    uint64_t fn = (uint64_t)(uintptr_t)CallbackFunction;
    uint64_t ctx = (uint64_t)(uintptr_t)CallbackContext;
    memcpy(rec + 0x18, &fn, sizeof(fn));
    memcpy(rec + 0x20, &ctx, sizeof(ctx));
    uint64_t handle = obj.guest_va;
    memcpy(out.host_ptr, &handle, sizeof(handle));
    memset(slot, 0, sizeof(*slot));
    slot->in_use = 1;
    slot->guest_handle = handle;
    slot->object = obj;
    slot->function = CallbackFunction;
    slot->context = CallbackContext;
    slot->image_type = ImageType;
    slot->callback_type = CallbackType;
    const char* diag = getenv("LWK_CALLBACK_DIAG");
    if (diag && *diag && strcmp(diag, "0") != 0)
        fprintf(stderr,
                "[SE_IMAGE_CALLBACK_REGISTER] type=%u cbtype=%u fn=0x%016" PRIX64
                " ctx=0x%016" PRIX64 " out=0x%016" PRIX64
                " handle=0x%016" PRIX64 "\n",
                ImageType, CallbackType, fn, ctx, handle_va, handle);
    runtime_trace_event("SeImageCallbackRegister", (uintptr_t)CallbackFunction,
                        ImageType, (uintptr_t)CallbackContext, handle, 0,
                        STATUS_SUCCESS, NULL);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void SeUnregisterImageVerificationCallback(void* CallbackHandle) {
    runtime_trace_stub_call("SeUnregisterImageVerificationCallback");
    uint64_t handle = (uint64_t)(uintptr_t)CallbackHandle;
    if (!handle) return;
    for (size_t i = 0; i < LWK_SE_IMAGE_CALLBACK_MAX; ++i) {
        LWK_SE_IMAGE_CALLBACK* slot = &g_se_image_callbacks[i];
        if (slot->in_use && slot->guest_handle == handle) {
            LWK_GUEST_OBJECT obj = slot->object;
            runtime_trace_event("SeImageCallbackUnregister",
                                (uintptr_t)slot->function, slot->image_type,
                                (uintptr_t)slot->context, handle, 0,
                                STATUS_SUCCESS, NULL);
            lwk_address_space_unregister(obj.guest_va);
            free(obj.host_ptr);
            memset(slot, 0, sizeof(*slot));
            return;
        }
    }
}

__attribute__((ms_abi))
NTSTATUS ObRegisterCallbacks(void* Registration, void** RegistrationHandle) {
    if (!RegistrationHandle) return STATUS_INVALID_PARAMETER;
    callback_diag_ob_registration(Registration);
    /* The registration and operation arrays are normally stack locals in
     * DriverEntry; copy their contents now before the caller unwinds. */
    uint64_t reg_va = (uint64_t)(uintptr_t)Registration;
    guest_ptr_result_t tr = runtime_guest_to_host(
        reg_va, 0x28, GUEST_ACCESS_READ);
    LWK_OB_REGISTRATION* stored =
        ob_registration_slot(reg_va, 1);
    if (stored) {
        stored->operation_count = 0;
        if (tr.host_ptr && tr.available_bytes >= 0x28) {
            const uint8_t* rp = (const uint8_t*)tr.host_ptr;
            uint16_t count = 0;
            uint64_t context = 0, ops = 0;
            memcpy(&count, rp + 2, 2);
            memcpy(&context, rp + 0x18, 8);
            memcpy(&ops, rp + 0x20, 8);
            stored->context = context;
            if (ops) {
                for (uint16_t i = 0; i < count &&
                                     stored->operation_count <
                                         LWK_OB_MAX_OPERATIONS;
                     ++i) {
                    guest_ptr_result_t op = runtime_guest_to_host(
                        ops + (uint64_t)i * 0x20, 0x20, GUEST_ACCESS_READ);
                    if (!op.host_ptr || op.available_bytes < 0x20) break;
                    const uint8_t* q = (const uint8_t*)op.host_ptr;
                    LWK_OB_OPERATION* dst =
                        &stored->operations[stored->operation_count++];
                    memset(dst, 0, sizeof(*dst));
                    memcpy(&dst->type, q + 0x00, 8);
                    memcpy(&dst->operations, q + 0x08, 4);
                    memcpy(&dst->pre, q + 0x10, 8);
                    memcpy(&dst->post, q + 0x18, 8);
                }
            }
        }
    }
    NTSTATUS status = callback_add(Registration, Registration, 4);
    if (NT_SUCCESS(status)) *RegistrationHandle = Registration;
    return status;
}

__attribute__((ms_abi))
void ObUnRegisterCallbacks(void* RegistrationHandle) {
    LWK_OB_REGISTRATION* stored = ob_registration_slot(
        (uint64_t)(uintptr_t)RegistrationHandle, 0);
    if (stored) stored->in_use = 0;
    (void)callback_remove(RegistrationHandle, 4);
}

__attribute__((ms_abi))
NTSTATUS CmRegisterCallbackEx(void* Function, void* Altitude, void* Driver,
                              void* Context, void** Cookie, void* Reserved) {
    (void)Altitude; (void)Driver; (void)Reserved;
    if (!Cookie) return STATUS_INVALID_PARAMETER;
    if (callback_diag_enabled())
        fprintf(stderr,
                "[KERNEL_CALLBACK_DIAG] kind=5 function=0x%016" PRIX64
                " context=0x%016" PRIX64 " driver=0x%016" PRIX64 "\n",
                (uint64_t)(uintptr_t)Function,
                (uint64_t)(uintptr_t)Context,
                (uint64_t)(uintptr_t)Driver);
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

/* Windows creates these named callback objects at boot.  Materialize their
 * guest backing on first open, without treating arbitrary missing names as
 * existing objects. */
static int ex_callback_system_name(const char* name) {
    return strcmp(name, "\\Callback\\PowerState") == 0 ||
           strcmp(name, "\\Callback\\SetSystemTime") == 0 ||
           strcmp(name, "\\Callback\\ProcessorAdd") == 0 ||
           strcmp(name, "\\Callback\\542875F90F9B47F497B64BA219CACF69") == 0;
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
    if (getenv("LWK_EX_CALLBACK_DIAGNOSTICS"))
        fprintf(stderr, "[EX_CALLBACK_OPEN] name='%s' create=%u multiple=%u"
                        " present=%d\n", name, (unsigned)CreateIfDoesNotExist,
                (unsigned)AllowMultipleCallbacks,
                name[0] && ex_callback_find_name(name) != NULL);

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
        /* Real ntoskrnl ExCreateCallback (RVA 0xAF6DA0) opens a named
         * callback object with ObOpenObjectByNameEx; when the open fails and
         * Create is FALSE it returns that error without creating or writing
         * the out pointer.  Only Create=TRUE creates a new named object. */
        if (!CreateIfDoesNotExist && !ex_callback_system_name(name)) {
            const char* legacy = getenv("LWK_EXCREATE_NAMED_OPEN_CREATES");
            if (!(legacy && *legacy && strcmp(legacy, "0") != 0))
                return STATUS_OBJECT_NAME_NOT_FOUND;
        }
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
    body[0x20] = (ex_callback_system_name(name) ||
                  AllowMultipleCallbacks) ? 1 : 0;
    if (!guest_ptr_write(addr, body, sizeof(body)))
        return STATUS_INVALID_PARAMETER;

    slot->in_use = 1;
    slot->guest_addr = addr;
    slot->allow_multiple = body[0x20];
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
    if (callback_diag_enabled())
        fprintf(stderr,
                "[KERNEL_CALLBACK_DIAG] ex_create name='%s' create=%d"
                " allow_multiple=%d object=0x%016" PRIX64 "\n",
                name, (int)CreateIfDoesNotExist,
                (int)AllowMultipleCallbacks, addr);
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
    if (callback_diag_enabled())
        fprintf(stderr,
                "[KERNEL_CALLBACK_DIAG] ex_register object=0x%016" PRIX64
                " function=0x%016" PRIX64 " context=0x%016" PRIX64
                " -> 0x%016" PRIX64 "\n",
                object_addr, slot->function, slot->context, registration_addr);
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

/* Invoke Object Manager Pre/PostOperation callbacks parsed from the
 * OB_CALLBACK_REGISTRATION supplied to ObRegisterCallbacks. */
int lwk_kernel_callbacks_invoke_ob(uint64_t operation, uint64_t object,
                                   uint64_t object_type, uint32_t access_mask,
                                   int post, uint64_t* result_out) {
    int invoked = 0;
    uint64_t last_result = 0;
    for (size_t ri = 0; ri < LWK_OB_MAX_REGISTRATIONS; ++ri) {
        LWK_OB_REGISTRATION* stored = &g_ob_registrations[ri];
        if (!stored->in_use) continue;
        uint64_t reg_context = stored->context;
        for (size_t i = 0; i < stored->operation_count; ++i) {
            LWK_OB_OPERATION* op = &stored->operations[i];
            uint64_t type = op->type;
            uint32_t operations = op->operations;
            uint64_t pre = op->pre;
            uint64_t post_cb = op->post;
            if (!(operations & (uint32_t)operation)) continue;
            if (object_type && type && type != object_type) continue;
            uint64_t callback = post ? post_cb : pre;
            if (!callback) continue;

            uint64_t params_guest = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
                0, 0x40, post ? 0x4F425050u : 0x52425050u);
            uint64_t info_guest = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
                0, 0x40, post ? 0x4F425049u : 0x52425049u);
            if (!params_guest || !info_guest) continue;
            uint8_t params[0x40];
            uint8_t info[0x40];
            memset(params, 0, sizeof(params));
            memset(info, 0, sizeof(info));
            uint32_t desired = access_mask ? access_mask : 0x1FFFFFu;
            uint32_t original = desired;
            memcpy(params + 0x00, &desired, 4);
            memcpy(params + 0x04, &original, 4);
            if (operation == 2) {
                memcpy(params + 0x08, &object, 8);
                memcpy(params + 0x10, &object, 8);
            }
            uint32_t op32 = (uint32_t)operation;
            uint32_t flags = 0;
            memcpy(info + 0x00, &op32, 4);
            memcpy(info + 0x04, &flags, 4);
            memcpy(info + 0x08, &object, 8);
            memcpy(info + 0x10, &type, 8);
            uint64_t call_context = 0;
            memcpy(info + 0x18, &call_context, 8);
            if (post) {
                int32_t return_status = 0;
                memcpy(info + 0x20, &return_status, 4);
                memcpy(info + 0x28, &params_guest, 8);
            } else {
                memcpy(info + 0x20, &params_guest, 8);
            }
            (void)guest_ptr_write(params_guest, params, sizeof(params));
            (void)guest_ptr_write(info_guest, info, sizeof(info));

            LWK_GUEST_STACK stack;
            memset(&stack, 0, sizeof(stack));
            if (lwk_guest_stack_create_owned(&stack, UINT64_C(0x4F424A43),
                                             0, 0x100000) != 0) continue;
            LWK_GUEST_CALL call;
            memset(&call, 0, sizeof(call));
            call.entry = callback;
            call.rcx = reg_context;
            call.rdx = info_guest;
            call.rsp = (stack.guest_base + stack.size - 0x200) &
                       ~UINT64_C(0xF);
            int rc = lwk_guest_call_msabi(&call);
            lwk_guest_stack_destroy(&stack);
            last_result = call.result_rax;
            ++invoked;
            if (callback_diag_enabled())
                fprintf(stderr,
                        "[KERNEL_CALLBACK_DIAG] ob phase=%s operation=%" PRIu64
                        " type=0x%016" PRIX64 " object=0x%016" PRIX64
                        " callback=0x%016" PRIX64 " rc=%d rax=0x%016" PRIX64 "\n",
                        post ? "post" : "pre", operation, type, object,
                        callback, rc, call.result_rax);
            if (!callback) break;
        }
    }
    if (result_out) *result_out = last_result;
    return invoked;
}

int lwk_kernel_callbacks_invoke_ex(uint64_t arg1, uint64_t arg2,
                                   uint64_t* result_out) {
    int invoked = 0;
    uint64_t last_result = 0;
    for (size_t i = 0; i < LWK_EX_CALLBACK_MAX_REGISTRATIONS; ++i) {
        LWK_EX_CALLBACK_REGISTRATION* slot = &g_ex_callback_registrations[i];
        if (!slot->in_use || !slot->function) continue;
        LWK_GUEST_STACK stack;
        memset(&stack, 0, sizeof(stack));
        if (lwk_guest_stack_create_owned(&stack, UINT64_C(0x45584342),
                                         0, 0x100000) != 0) continue;
        LWK_GUEST_CALL call;
        memset(&call, 0, sizeof(call));
        call.entry = slot->function;
        call.rcx = slot->context;
        call.rdx = arg1;
        call.r8 = arg2;
        call.rsp = (stack.guest_base + stack.size - 0x200) & ~UINT64_C(0xF);
        int rc = lwk_guest_call_msabi(&call);
        lwk_guest_stack_destroy(&stack);
        last_result = call.result_rax;
        ++invoked;
        if (callback_diag_enabled())
            fprintf(stderr,
                    "[KERNEL_CALLBACK_DIAG] ex_notify arg1=0x%016" PRIX64
                    " arg2=0x%016" PRIX64 " callback=0x%016" PRIX64
                    " rc=%d rax=0x%016" PRIX64 "\n",
                    arg1, arg2, call.entry, rc, call.result_rax);
    }
    if (result_out) *result_out = last_result;
    return invoked;
}

int lwk_kernel_callbacks_invoke_cm(uint64_t notify_class, uint64_t info_va,
                                   uint64_t* result_out) {
    int invoked = 0;
    uint64_t last_result = 0;
    for (LWK_CALLBACK_ENTRY* entry = g_callbacks; entry; entry = entry->next) {
        if (entry->kind != 5) continue;
        LWK_GUEST_STACK stack;
        memset(&stack, 0, sizeof(stack));
        if (lwk_guest_stack_create_owned(&stack, UINT64_C(0x434D4342),
                                         0, 0x100000) != 0) continue;
        LWK_GUEST_CALL call;
        memset(&call, 0, sizeof(call));
        call.entry = (uint64_t)(uintptr_t)entry->callback;
        call.rcx = (uint64_t)(uintptr_t)entry->context;
        call.rdx = notify_class;
        call.r8 = info_va;
        call.rsp = (stack.guest_base + stack.size - 0x200) & ~UINT64_C(0xF);
        int rc = lwk_guest_call_msabi(&call);
        lwk_guest_stack_destroy(&stack);
        last_result = call.result_rax;
        ++invoked;
        if (callback_diag_enabled())
            fprintf(stderr,
                    "[KERNEL_CALLBACK_DIAG] cm notify_class=0x%" PRIX64
                    " info=0x%016" PRIX64 " callback=0x%016" PRIX64
                    " rc=%d rax=0x%016" PRIX64 "\n",
                    notify_class, info_va, call.entry, rc, call.result_rax);
    }
    if (result_out) *result_out = last_result;
    return invoked;
}

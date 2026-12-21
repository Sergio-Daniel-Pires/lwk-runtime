#include "driver/driver_entry_env.h"
#include "nt/file_stubs.h"
#include "nt/nt_file_defs.h"
#include "nt/object_manager.h"
#include "nt/system_stubs.h"
#include "nt/guest_ptr.h"
#include "runtime/address_space.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(condition, message)                                        \
    do {                                                                 \
        if (!(condition)) {                                              \
            fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__);   \
            ++failures;                                                  \
        }                                                                \
    } while (0)

typedef struct {
    LWK_GUEST_OBJECT oa;
    LWK_GUEST_OBJECT handle;
    LWK_GUEST_OBJECT io_status;
} api_create;

static int make_ustring(const char* text, LWK_GUEST_OBJECT* holder) {
    uint16_t units[256];
    size_t chars = strlen(text);
    for (size_t i = 0; i < chars; ++i)
        units[i] = (uint16_t)(unsigned char)text[i];
    LWK_GUEST_UNICODE_STRING64 descriptor;
    LWK_GUEST_OBJECT storage;
    if (lwk_guest_unicode_string_build(&descriptor, &storage, units, chars, 0) != 0)
        return -1;
    if (lwk_guest_kernel_alloc(sizeof(descriptor), 8, "api.ustring", holder) != 0)
        return -1;
    memcpy(holder->host_ptr, &descriptor, sizeof(descriptor));
    return 0;
}

static int api_prepare(api_create* create, const char* path) {
    LWK_GUEST_OBJECT name;
    if (make_ustring(path, &name) != 0) return -1;
    if (lwk_guest_kernel_alloc(0x30, 8, "api.oa", &create->oa) != 0 ||
        lwk_guest_kernel_alloc(8, 8, "api.handle", &create->handle) != 0 ||
        lwk_guest_kernel_alloc(16, 8, "api.io_status", &create->io_status) != 0)
        return -1;
    uint8_t* oa = (uint8_t*)create->oa.host_ptr;
    memset(oa, 0, 0x30);
    *(uint32_t*)(oa + 0x00) = 0x30;
    *(uint64_t*)(oa + 0x10) = name.guest_va;
    *(uint32_t*)(oa + 0x18) = LWK_OBJ_CASE_INSENSITIVE;
    return 0;
}

static NTSTATUS api_create_file(api_create* create, uint32_t access,
                                uint32_t share, uint32_t disposition,
                                uint32_t options) {
    return IoCreateFileEx(
        (void*)(uintptr_t)create->handle.guest_va, access,
        (void*)(uintptr_t)create->oa.guest_va,
        (void*)(uintptr_t)create->io_status.guest_va, NULL, 0, share,
        disposition, options, NULL, 0, 0, NULL, 0, NULL);
}

static uint64_t api_handle(const api_create* create) {
    return *(uint64_t*)create->handle.host_ptr;
}

static uint64_t api_information(const api_create* create) {
    return ((uint64_t*)create->io_status.host_ptr)[1];
}

static NTSTATUS api_status(const api_create* create) {
    return (NTSTATUS)(uint32_t)((uint64_t*)create->io_status.host_ptr)[0];
}

static api_create open_file(const char* path, uint32_t access,
                            uint32_t share, uint32_t disposition,
                            uint32_t options, NTSTATUS* status) {
    api_create create;
    memset(&create, 0, sizeof(create));
    if (api_prepare(&create, path) != 0 || create.handle.host_ptr == NULL) {
        *status = (NTSTATUS)0xC0000001;
        return create;
    }
    *status = api_create_file(&create, access, share, disposition, options);
    return create;
}

static uint64_t api_read(uint64_t handle, uint64_t buffer, uint32_t length,
                         int64_t offset, NTSTATUS* status, uint64_t* info) {
    LWK_GUEST_OBJECT io_status, byte_offset;
    if (lwk_guest_kernel_alloc(16, 8, "api.io_status", &io_status) != 0 ||
        lwk_guest_kernel_alloc(8, 8, "api.byte_offset", &byte_offset) != 0) {
        *status = (NTSTATUS)0xC0000001;
        return 0;
    }
    *(int64_t*)byte_offset.host_ptr = offset;
    *status = ZwReadFile((void*)(uintptr_t)handle, NULL, NULL, NULL,
                         (void*)(uintptr_t)io_status.guest_va,
                         (void*)(uintptr_t)buffer, length,
                         (void*)(uintptr_t)byte_offset.guest_va, NULL);
    *info = ((uint64_t*)io_status.host_ptr)[1];
    return *info;
}

static uint64_t api_write(uint64_t handle, uint64_t buffer, uint32_t length,
                          int64_t offset, NTSTATUS* status) {
    LWK_GUEST_OBJECT io_status, byte_offset;
    if (lwk_guest_kernel_alloc(16, 8, "api.io_status", &io_status) != 0 ||
        lwk_guest_kernel_alloc(8, 8, "api.byte_offset", &byte_offset) != 0) {
        *status = (NTSTATUS)0xC0000001;
        return 0;
    }
    *(int64_t*)byte_offset.host_ptr = offset;
    *status = ZwWriteFile((void*)(uintptr_t)handle, NULL, NULL, NULL,
                          (void*)(uintptr_t)io_status.guest_va,
                          (void*)(uintptr_t)buffer, length,
                          (void*)(uintptr_t)byte_offset.guest_va, NULL);
    return ((uint64_t*)io_status.host_ptr)[1];
}

static uint64_t api_query(uint64_t handle, uint32_t info_class,
                          LWK_GUEST_OBJECT* buffer, NTSTATUS* status) {
    LWK_GUEST_OBJECT io_status;
    if (lwk_guest_kernel_alloc(16, 8, "api.io_status", &io_status) != 0) {
        *status = (NTSTATUS)0xC0000001;
        return 0;
    }
    *status = ZwQueryInformationFile((void*)(uintptr_t)handle,
                                     (void*)(uintptr_t)io_status.guest_va,
                                     (void*)(uintptr_t)buffer->guest_va,
                                     (ULONG)buffer->size, info_class);
    return ((uint64_t*)io_status.host_ptr)[1];
}

static int section_make_attributes(const char* path, LWK_GUEST_OBJECT* oa) {
    LWK_GUEST_OBJECT name_holder;
    memset(&name_holder, 0, sizeof(name_holder));
    if (path && make_ustring(path, &name_holder) != 0) return -1;
    if (lwk_guest_kernel_alloc(0x30, 8, "section.oa", oa) != 0) return -1;
    uint8_t* header = (uint8_t*)oa->host_ptr;
    memset(header, 0, 0x30);
    *(uint32_t*)(header + 0x00) = 0x30;
    if (path) *(uint64_t*)(header + 0x10) = name_holder.guest_va;
    *(uint32_t*)(header + 0x18) = LWK_OBJ_CASE_INSENSITIVE;
    return 0;
}

static void section_test_write(LWK_GUEST_OBJECT* base, uint64_t offset,
                               const void* data, size_t length) {
    guest_ptr_result_t tr = runtime_guest_to_host(
        *(uint64_t*)base->host_ptr + offset, length, GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= length)
        memcpy(tr.host_ptr, data, length);
}

static int section_test_matches(LWK_GUEST_OBJECT* base, uint64_t offset,
                                const void* expected, size_t length) {
    guest_ptr_result_t tr = runtime_guest_to_host(
        *(uint64_t*)base->host_ptr + offset, length, GUEST_ACCESS_READ);
    return tr.host_ptr && tr.available_bytes >= length &&
           memcmp(tr.host_ptr, expected, length) == 0;
}

static void test_section_names_and_views(void) {
    lwk_section_reset();
    const char* name = "\\BaseNamedObjects\\vgk_shared_test";
    const char* missing = "\\BaseNamedObjects\\vgk_missing_test";

    LWK_GUEST_OBJECT oa, oa_missing, max_size, handle_slot, handle2_slot;
    LWK_GUEST_OBJECT unknown_handle, base1, base2, base3, base4;
    LWK_GUEST_OBJECT view1, view2, view3, offset_obj;
    LWK_GUEST_OBJECT object_out, sec_out, sys_base, sys_vsize, oa_unnamed;
    CHECK(section_make_attributes(name, &oa) == 0, "section oa");
    CHECK(section_make_attributes(missing, &oa_missing) == 0,
          "missing section oa");
    CHECK(lwk_guest_kernel_alloc(8, 8, "section.max", &max_size) == 0,
          "max size slot");
    *(uint64_t*)max_size.host_ptr = 0x2000;
    CHECK(lwk_guest_kernel_alloc(8, 8, "section.handle", &handle_slot) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.handle2", &handle2_slot) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.unknown", &unknown_handle) == 0,
          "section handles");
    CHECK(lwk_guest_kernel_alloc(8, 8, "section.base1", &base1) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.base2", &base2) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.base3", &base3) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.base4", &base4) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.view1", &view1) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.view2", &view2) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.view3", &view3) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.offset", &offset_obj) == 0,
          "section map slots");
    *(uint64_t*)view1.host_ptr = 0;
    *(uint64_t*)view2.host_ptr = 0;
    *(uint64_t*)view3.host_ptr = 0x1000;
    *(uint64_t*)offset_obj.host_ptr = 0;

    NTSTATUS status = ZwCreateSection(
        (void**)(uintptr_t)handle_slot.guest_va, 0x000F001F,
        (void*)(uintptr_t)oa.guest_va, (void*)(uintptr_t)max_size.guest_va,
        0x04u /* PAGE_READWRITE */, 0x08000000u /* SEC_COMMIT */, NULL);
    CHECK(status == STATUS_SUCCESS, "ZwCreateSection named");
    uint64_t h1 = *(uint64_t*)handle_slot.host_ptr;
    uint32_t obj_type = 0;
    CHECK(h1 != 0 && lwk_object_table_is_live_handle(h1, &obj_type) &&
          obj_type == LWK_OBJECT_TYPE_SECTION,
          "named section handle live with SECTION type");

    /* Duplicate named creation collides. */
    *(uint64_t*)unknown_handle.host_ptr = 0xDEAD;
    status = ZwCreateSection(
        (void**)(uintptr_t)unknown_handle.guest_va, 0x000F001F,
        (void*)(uintptr_t)oa.guest_va, (void*)(uintptr_t)max_size.guest_va,
        0x04u, 0x08000000u, NULL);
    CHECK(status == STATUS_OBJECT_NAME_COLLISION,
          "duplicate section name is STATUS_OBJECT_NAME_COLLISION");
    CHECK(*(uint64_t*)unknown_handle.host_ptr == 0,
          "failed create publishes NULL handle");

    /* Unknown section name is NOT_FOUND and publishes NULL. */
    *(uint64_t*)unknown_handle.host_ptr = 0xDEAD;
    status = ZwOpenSection((void**)(uintptr_t)unknown_handle.guest_va,
                           0x000F001F,
                           (void*)(uintptr_t)oa_missing.guest_va);
    CHECK(status == STATUS_OBJECT_NAME_NOT_FOUND,
          "ZwOpenSection missing returns NOT_FOUND");
    CHECK(*(uint64_t*)unknown_handle.host_ptr == 0,
          "failed open publishes NULL handle");

    /* Open the named section by a second handle. */
    status = ZwOpenSection((void**)(uintptr_t)handle2_slot.guest_va,
                           0x000F001F, (void*)(uintptr_t)oa.guest_va);
    CHECK(status == STATUS_SUCCESS, "ZwOpenSection named succeeds");
    uint64_t h2 = *(uint64_t*)handle2_slot.host_ptr;
    CHECK(h2 != 0 && h2 != h1, "second section handle is distinct");

    /* Map two views and verify they alias the same backing. */
    status = ZwMapViewOfSection(
        (void*)(uintptr_t)h1, NULL, (void**)(uintptr_t)base1.guest_va,
        0, 0, NULL, (SIZE_T*)(uintptr_t)view1.guest_va, 0, 0, 0x04u);
    CHECK(status == STATUS_SUCCESS &&
          *(uint64_t*)base1.host_ptr != 0 &&
          *(uint64_t*)view1.host_ptr == 0x2000,
          "map view 1 size 0x2000");
    status = ZwMapViewOfSection(
        (void*)(uintptr_t)h2, NULL, (void**)(uintptr_t)base2.guest_va,
        0, 0, NULL, (SIZE_T*)(uintptr_t)view2.guest_va, 0, 0, 0x04u);
    CHECK(status == STATUS_SUCCESS &&
          *(uint64_t*)base2.host_ptr != 0 &&
          *(uint64_t*)base2.host_ptr != *(uint64_t*)base1.host_ptr &&
          *(uint64_t*)view2.host_ptr == 0x2000,
          "map view 2 distinct base size 0x2000");
    const char* pattern = "VGC-SHARED-1234";
    section_test_write(&base1, 0, pattern, 16);
    CHECK(section_test_matches(&base2, 0, pattern, 16),
          "second section view aliases first view writes");
    const char* update = "UPDATE";
    section_test_write(&base2, 4, update, 6);
    CHECK(section_test_matches(&base1, 4, update, 6),
          "first section view observes second view writes");

    /* Offset view aliases the same backing at page 1. */
    *(uint64_t*)offset_obj.host_ptr = 0x1000;
    section_test_write(&base1, 0x1000, "PAGE2-DATA", 10);
    status = ZwMapViewOfSection(
        (void*)(uintptr_t)h1, NULL, (void**)(uintptr_t)base3.guest_va,
        0, 0, (void*)(uintptr_t)offset_obj.guest_va,
        (SIZE_T*)(uintptr_t)view3.guest_va, 0, 0, 0x04u);
    CHECK(status == STATUS_SUCCESS &&
          *(uint64_t*)base3.host_ptr != 0 &&
          *(uint64_t*)view3.host_ptr == 0x1000,
          "offset view maps 0x1000 bytes");
    CHECK(section_test_matches(&base3, 0, "PAGE2-DATA", 10),
          "offset view aliases backing at page 1");
    CHECK(ZwUnmapViewOfSection(
              NULL, (void*)(uintptr_t)*(uint64_t*)base3.host_ptr) ==
              STATUS_SUCCESS,
          "unmap offset view");
    CHECK(lwk_address_space_lookup_guest(*(uint64_t*)base3.host_ptr) == NULL,
          "unmapped offset view region removed");

    /* Unaligned SectionOffset is rejected. */
    *(uint64_t*)offset_obj.host_ptr = 0x100;
    status = ZwMapViewOfSection(
        (void*)(uintptr_t)h1, NULL, (void**)(uintptr_t)base4.guest_va,
        0, 0, (void*)(uintptr_t)offset_obj.guest_va,
        (SIZE_T*)(uintptr_t)view3.guest_va, 0, 0, 0x04u);
    CHECK(status == STATUS_INVALID_PARAMETER,
          "unaligned section offset rejected");
    *(uint64_t*)offset_obj.host_ptr = 0;

    /* ObReferenceObjectByHandle on the section object is not a FILE_OBJECT. */
    CHECK(lwk_guest_kernel_alloc(8, 8, "section.object_out", &object_out) == 0,
          "object out slot");
    status = ObReferenceObjectByHandle(
        (void*)(uintptr_t)h1, 0, NULL, 0,
        (void**)(uintptr_t)object_out.guest_va, NULL);
    CHECK(status == STATUS_SUCCESS &&
          *(uint64_t*)object_out.host_ptr != 0,
          "ObReferenceObjectByHandle section returns object VA");
    uint64_t section_object = *(uint64_t*)object_out.host_ptr;
    ObfDereferenceObject((void*)(uintptr_t)section_object);

    /* Unmap first view; the second keeps the section alive. */
    uint64_t b1 = *(uint64_t*)base1.host_ptr;
    uint64_t b2 = *(uint64_t*)base2.host_ptr;
    CHECK(ZwUnmapViewOfSection(NULL, (void*)(uintptr_t)b1) == STATUS_SUCCESS,
          "unmap view 1");
    CHECK(lwk_address_space_lookup_guest(b1) == NULL,
          "view 1 region removed");
    CHECK(ZwUnmapViewOfSection(NULL, (void*)(uintptr_t)b1) ==
              STATUS_INVALID_PARAMETER,
          "double unmap rejected");
    CHECK(section_test_matches(&base2, 0, pattern, 4),
          "view 2 survives view 1 unmap");
    CHECK(ZwUnmapViewOfSection(NULL, (void*)(uintptr_t)b2) == STATUS_SUCCESS,
          "unmap view 2");

    /* Close handles; last close removes the name. */
    CHECK(ZwClose((void*)(uintptr_t)h1) == STATUS_SUCCESS, "close section h1");
    CHECK(ZwClose((void*)(uintptr_t)h2) == STATUS_SUCCESS, "close section h2");
    CHECK(ZwClose((void*)(uintptr_t)h2) == STATUS_INVALID_HANDLE,
          "double close section handle rejected");
    *(uint64_t*)unknown_handle.host_ptr = 0xDEAD;
    status = ZwOpenSection((void**)(uintptr_t)unknown_handle.guest_va,
                           0x000F001F, (void*)(uintptr_t)oa.guest_va);
    CHECK(status == STATUS_OBJECT_NAME_NOT_FOUND &&
          *(uint64_t*)unknown_handle.host_ptr == 0,
          "closed named section is not openable");

    /* Unnamed section: empty OBJECT_ATTRIBUTES (ObjectName == NULL). */
    CHECK(section_make_attributes(NULL, &oa_unnamed) == 0,
          "unnamed section oa");
    status = ZwCreateSection(
        (void**)(uintptr_t)handle_slot.guest_va, 0x000F001F,
        (void*)(uintptr_t)oa_unnamed.guest_va,
        (void*)(uintptr_t)max_size.guest_va, 0x04u, 0x08000000u, NULL);
    CHECK(status == STATUS_SUCCESS, "ZwCreateSection unnamed");
    uint64_t hu = *(uint64_t*)handle_slot.host_ptr;
    CHECK(hu != 0, "unnamed section handle");
    *(uint64_t*)view1.host_ptr = 0;
    status = ZwMapViewOfSection(
        (void*)(uintptr_t)hu, NULL, (void**)(uintptr_t)base1.guest_va,
        0, 0, NULL, (SIZE_T*)(uintptr_t)view1.guest_va, 0, 0, 0x04u);
    CHECK(status == STATUS_SUCCESS && *(uint64_t*)view1.host_ptr == 0x2000,
          "unnamed section maps");
    CHECK(ZwUnmapViewOfSection(
              NULL, (void*)(uintptr_t)*(uint64_t*)base1.host_ptr) ==
              STATUS_SUCCESS, "unmap unnamed view");
    CHECK(ZwClose((void*)(uintptr_t)hu) == STATUS_SUCCESS,
          "close unnamed section");

    /* Direct MmCreateSection + MmMapViewInSystemSpace + ObfDereferenceObject. */
    CHECK(lwk_guest_kernel_alloc(8, 8, "section.sec_out", &sec_out) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.sys_base", &sys_base) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "section.sys_vsize", &sys_vsize) == 0,
          "direct section slots");
    *(uint64_t*)sys_vsize.host_ptr = 0;
    status = MmCreateSection(
        (void**)(uintptr_t)sec_out.guest_va, 0x000F001F, NULL,
        (int64_t*)(uintptr_t)max_size.guest_va, 0x04u, 0x08000000u, NULL,
        NULL);
    CHECK(status == STATUS_SUCCESS && *(uint64_t*)sec_out.host_ptr != 0,
          "direct MmCreateSection");
    uint64_t direct_section = *(uint64_t*)sec_out.host_ptr;
    status = MmMapViewInSystemSpace(
        (void*)(uintptr_t)direct_section,
        (void**)(uintptr_t)sys_base.guest_va,
        (uint64_t*)(uintptr_t)sys_vsize.guest_va);
    CHECK(status == STATUS_SUCCESS &&
          *(uint64_t*)sys_base.host_ptr != 0 &&
          *(uint64_t*)sys_vsize.host_ptr == 0x2000,
          "direct MmMapViewInSystemSpace");
    uint64_t sys_base_va = *(uint64_t*)sys_base.host_ptr;
    CHECK(MmUnmapViewInSystemSpace((void*)(uintptr_t)sys_base_va) ==
              STATUS_SUCCESS,
          "direct MmUnmapViewInSystemSpace");
    ObfDereferenceObject((void*)(uintptr_t)direct_section);
    CHECK(MmMapViewInSystemSpace(
              (void*)(uintptr_t)direct_section,
              (void**)(uintptr_t)sys_base.guest_va,
              (uint64_t*)(uintptr_t)sys_vsize.guest_va) ==
              STATUS_INVALID_PARAMETER,
          "dereferenced direct section is freed");
    lwk_section_reset();
}

/* Target DriverEntry requests \Device\vgk_CHEATINGBAD with SECTION_ALL_ACCESS
 * (0xF001F) and no create fallback is observed in the target.  Model the
 * consumer flow: missing open fails, an existing named section opens through
 * the normalized device path, and the handle maps a coherent view. */
static void test_section_target_shared_channel_pattern(void) {
    lwk_section_reset();
    const char* name = "\\Device\\vgk_CHEATINGBAD";
    const char* normalized = "\\Device\\\\.\\vgk_cheatingbad";
    LWK_GUEST_OBJECT oa_name, oa_norm, max_size, open_slot, open_norm_slot;
    LWK_GUEST_OBJECT base_slot, view_size, object_out, temp_open_slot;
    CHECK(section_make_attributes(name, &oa_name) == 0 &&
          section_make_attributes(normalized, &oa_norm) == 0,
          "target section oa");
    CHECK(lwk_guest_kernel_alloc(8, 8, "targetsec.max", &max_size) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "targetsec.open", &open_slot) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "targetsec.open2",
                                 &open_norm_slot) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "targetsec.base", &base_slot) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "targetsec.vsize", &view_size) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "targetsec.object", &object_out) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "targetsec.temp_open",
                                 &temp_open_slot) == 0,
          "target section slots");
    *(uint64_t*)max_size.host_ptr = 0x2000;
    *(uint64_t*)view_size.host_ptr = 0;

    /* Open-before-create: target's observed first call returns NOT_FOUND. */
    *(uint64_t*)open_slot.host_ptr = 0xDEAD;
    NTSTATUS status = ZwOpenSection(
        (void**)(uintptr_t)open_slot.guest_va, 0x000F001F,
        (void*)(uintptr_t)oa_name.guest_va);
    CHECK(status == STATUS_OBJECT_NAME_NOT_FOUND &&
          *(uint64_t*)open_slot.host_ptr == 0,
          "target section missing open is NOT_FOUND/NULL");

    /* An existing producer creates the section; consumer opens it. */
    status = ZwCreateSection(
        (void**)(uintptr_t)open_slot.guest_va, 0x000F001F,
        (void*)(uintptr_t)oa_name.guest_va,
        (void*)(uintptr_t)max_size.guest_va, 0x04u, 0x08000000u, NULL);
    CHECK(status == STATUS_SUCCESS, "target section create");
    uint64_t create_handle = *(uint64_t*)open_slot.host_ptr;
    CHECK(create_handle != 0, "target section create handle");

    status = ZwOpenSection(
        (void**)(uintptr_t)open_norm_slot.guest_va, 0x000F001F,
        (void*)(uintptr_t)oa_norm.guest_va);
    CHECK(status == STATUS_SUCCESS,
          "target section reopen normalizes case/separators");
    uint64_t open_handle = *(uint64_t*)open_norm_slot.host_ptr;
    CHECK(open_handle != 0 && open_handle != create_handle,
          "target section open handle distinct");

    /* The body pointer returned by ObReferenceObjectByHandle must have a
     * readable Win10/11 OBJECT_HEADER prefix (body-0x18 TypeIndex, -0x16
     * InfoMask, -0x15 Flags). */
    status = ObReferenceObjectByHandle(
        (void*)(uintptr_t)open_handle, 0, NULL, 0,
        (void**)(uintptr_t)object_out.guest_va, NULL);
    CHECK(status == STATUS_SUCCESS && *(uint64_t*)object_out.host_ptr != 0,
          "target section ObReferenceObjectByHandle");
    uint64_t object_va = *(uint64_t*)object_out.host_ptr;
    guest_ptr_result_t header_flags = runtime_guest_to_host(
        object_va - 0x15, 1, GUEST_ACCESS_READ);
    guest_ptr_result_t header_type = runtime_guest_to_host(
        object_va - 0x18, 1, GUEST_ACCESS_READ);
    guest_ptr_result_t header_info = runtime_guest_to_host(
        object_va - 0x16, 1, GUEST_ACCESS_READ);
    CHECK(header_flags.host_ptr && header_type.host_ptr && header_info.host_ptr,
          "section body has readable OBJECT_HEADER prefix");
    ObfDereferenceObject((void*)(uintptr_t)object_va);

    /* The target calls ZwMakeTemporaryObject on the opened section handle;
     * the name unlinks immediately while the handle still maps views. */
    CHECK(ZwMakeTemporaryObject((void*)(uintptr_t)open_handle) ==
              STATUS_SUCCESS,
          "target section ZwMakeTemporaryObject");
    *(uint64_t*)temp_open_slot.host_ptr = 0xDEAD;
    status = ZwOpenSection((void**)(uintptr_t)temp_open_slot.guest_va,
                           0x000F001F, (void*)(uintptr_t)oa_name.guest_va);
    CHECK(status == STATUS_OBJECT_NAME_NOT_FOUND &&
          *(uint64_t*)temp_open_slot.host_ptr == 0,
          "temporary section name unlinked for new opens");

    status = ZwMapViewOfSection(
        (void*)(uintptr_t)open_handle, NULL,
        (void**)(uintptr_t)base_slot.guest_va, 0, 0, NULL,
        (SIZE_T*)(uintptr_t)view_size.guest_va, 0, 0, 0x04u);
    CHECK(status == STATUS_SUCCESS && *(uint64_t*)view_size.host_ptr == 0x2000 &&
          *(uint64_t*)base_slot.host_ptr != 0,
          "target section view maps full 0x2000 size");
    section_test_write(&base_slot, 0, "target-shared!", 14);
    CHECK(section_test_matches(&base_slot, 0, "target-shared!", 14),
          "target section view coherent");
    CHECK(ZwUnmapViewOfSection(
              NULL, (void*)(uintptr_t)*(uint64_t*)base_slot.host_ptr) ==
              STATUS_SUCCESS,
          "target section unmap");
    CHECK(ZwClose((void*)(uintptr_t)open_handle) == STATUS_SUCCESS &&
          ZwClose((void*)(uintptr_t)create_handle) == STATUS_SUCCESS,
          "target section closes");
    *(uint64_t*)open_slot.host_ptr = 0xDEAD;
    status = ZwOpenSection((void**)(uintptr_t)open_slot.guest_va, 0x000F001F,
                           (void*)(uintptr_t)oa_name.guest_va);
    CHECK(status == STATUS_OBJECT_NAME_NOT_FOUND &&
          *(uint64_t*)open_slot.host_ptr == 0,
          "target section removed after last close");
    lwk_section_reset();
}

int main(void) {
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();
    lwk_object_manager_init();

    NTSTATUS status = 0;
    LWK_GUEST_OBJECT buffer;
    CHECK(lwk_guest_kernel_alloc(0x200, 8, "api.buffer", &buffer) == 0,
          "buffer allocated");

    /* Scenario 1: missing file, create with FILE_OPEN_IF, close. */
    api_create missing = open_file(
        "\\??\\C:\\api\\missing.dat", LWK_GENERIC_READ, 0, LWK_DISP_OPEN, 0,
        &status);
    CHECK(status == STATUS_OBJECT_NAME_NOT_FOUND && api_handle(&missing) == 0,
          "ZwOpenFile-style open on a missing file fails");
    CHECK(((uint64_t*)missing.handle.host_ptr)[0] == 0, "handle is published as NULL");

    api_create created = open_file(
        "\\??\\C:\\api\\file.dat",
        LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
        LWK_DISP_OPEN_IF, 0, &status);
    CHECK(status == STATUS_SUCCESS, "FILE_OPEN_IF succeeds");
    CHECK(((uint64_t*)created.handle.host_ptr)[0] != 0, "handle published");
    /* Information is written into the same IO_STATUS_BLOCK used by the call. */
    {
        static api_create create;
        memset(&create, 0, sizeof(create));
        CHECK(api_prepare(&create, "\\??\\C:\\api\\file2.dat") == 0,
              "second create prepared");
        CHECK(api_create_file(&create, LWK_GENERIC_READ | LWK_GENERIC_WRITE,
                              0, LWK_DISP_OPEN_IF, 0) == STATUS_SUCCESS,
              "second create succeeds");
        CHECK(api_information(&create) == LWK_FILE_INFO_CREATED,
              "Information=FILE_CREATED");
        CHECK(ZwClose((void*)(uintptr_t)api_handle(&create)) == 0,
              "close the second file");
    }

    /* Scenario 2: persist content through a close/reopen. */
    memcpy(buffer.host_ptr, "ABCDEFGH", 8);
    uint64_t written = api_write(api_handle(&created), buffer.guest_va, 8, 0,
                                 &status);
    CHECK(status == STATUS_SUCCESS && written == 8, "write 8 bytes");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&created)) == 0,
          "close after write");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&created)) ==
          STATUS_INVALID_HANDLE, "double close is not idempotent");

    api_create reopened = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SUCCESS, "reopen succeeds");
    uint64_t info = 0;
    uint64_t actual = api_read(api_handle(&reopened), buffer.guest_va, 8, 0,
                               &status, &info);
    CHECK(status == STATUS_SUCCESS && actual == 8 &&
          memcmp(buffer.host_ptr, "ABCDEFGH", 8) == 0,
          "content survives close");
    CHECK(info == 8, "Information is the transferred byte count");

    /* Scenario 3: offset write and read. */
    memcpy(buffer.host_ptr, "12", 2);
    CHECK(api_write(api_handle(&reopened), buffer.guest_va, 2, 3, &status) == 2 &&
          status == STATUS_SUCCESS, "write at offset 3");
    memset(buffer.host_ptr, 0, 16);
    actual = api_read(api_handle(&reopened), buffer.guest_va, 8, 0, &status,
                      &info);
    CHECK(actual == 8 && memcmp(buffer.host_ptr, "ABC12FGH", 8) == 0,
          "offset write is visible");

    /* Scenario 4: two handles with independent positions (synchronous I/O). */
    api_create second = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SUCCESS, "second handle opens");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&reopened)) == 0,
          "close the first handle");
    LWK_GUEST_OBJECT offset_none;
    LWK_GUEST_OBJECT io_status;
    /* The reopened handle was opened without synchronous I/O, so NULL
     * ByteOffset must be rejected instead of inventing a cursor. */
    CHECK(lwk_guest_kernel_alloc(16, 8, "api.io_status", &io_status) == 0,
          "status block for cursor test");
    CHECK(lwk_guest_kernel_alloc(1, 1, "api.dummy", &offset_none) == 0,
          "dummy object");
    status = ZwReadFile((void*)(uintptr_t)api_handle(&second), NULL, NULL, NULL,
                        (void*)(uintptr_t)io_status.guest_va,
                        (void*)(uintptr_t)buffer.guest_va, 4, NULL, NULL);
    CHECK(status == STATUS_INVALID_PARAMETER,
          "NULL ByteOffset without synchronous I/O is rejected");

    /* Scenario 4b: a synchronous handle advances its own position. */
    api_create sync_handle = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ | LWK_SYNCHRONIZE,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN,
        LWK_FILE_SYNCHRONOUS_IO_NONALERT, &status);
    CHECK(status == STATUS_SUCCESS, "synchronous handle opens");
    LWK_GUEST_OBJECT cursor_io;
    CHECK(lwk_guest_kernel_alloc(16, 8, "api.cursor_io", &cursor_io) == 0,
          "cursor status block");
    memset(buffer.host_ptr, 0, 16);
    status = ZwReadFile((void*)(uintptr_t)api_handle(&sync_handle), NULL, NULL,
                        NULL, (void*)(uintptr_t)cursor_io.guest_va,
                        (void*)(uintptr_t)buffer.guest_va, 3, NULL, NULL);
    CHECK(status == STATUS_SUCCESS && ((uint64_t*)cursor_io.host_ptr)[1] == 3,
          "first cursor read transfers 3 bytes");
    CHECK(memcmp(buffer.host_ptr, "ABC", 3) == 0, "first cursor read data");
    status = ZwReadFile((void*)(uintptr_t)api_handle(&sync_handle), NULL, NULL,
                        NULL, (void*)(uintptr_t)cursor_io.guest_va,
                        (void*)(uintptr_t)buffer.guest_va, 2, NULL, NULL);
    CHECK(status == STATUS_SUCCESS && ((uint64_t*)cursor_io.host_ptr)[1] == 2,
          "second cursor read transfers 2 bytes");
    CHECK(memcmp(buffer.host_ptr, "12", 2) == 0, "second cursor read data");
    LWK_GUEST_OBJECT position;
    CHECK(lwk_guest_kernel_alloc(8, 8, "api.position", &position) == 0,
          "position buffer");
    CHECK(api_query(api_handle(&sync_handle), LWK_FILE_POSITION_INFORMATION,
                    &position, &status) == 8 && status == STATUS_SUCCESS &&
          *(uint64_t*)position.host_ptr == 5,
          "file position advanced to 5");

    /* A zero-length read is legal and transfers nothing. */
    status = ZwReadFile((void*)(uintptr_t)api_handle(&sync_handle), NULL, NULL,
                        NULL, (void*)(uintptr_t)cursor_io.guest_va,
                        (void*)(uintptr_t)buffer.guest_va, 0, NULL, NULL);
    CHECK(status == STATUS_SUCCESS && ((uint64_t*)cursor_io.host_ptr)[1] == 0,
          "zero-length read succeeds with zero bytes");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&sync_handle)) == 0,
          "close the synchronous handle");

    /* A guest buffer that only partly fits its region must be refused before
     * any copy happens. */
    static uint8_t partial_backing[8];
    memset(partial_backing, 0x7E, sizeof(partial_backing));
    uint64_t partial_guest = 0xFFFF900001200000ull;
    CHECK(lwk_address_space_register(partial_guest, partial_backing,
                                     sizeof(partial_backing),
                                     LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                     LWK_REGION_BUFFER, 0, NULL) == 0,
          "partial guest region registered");
    LWK_GUEST_OBJECT partial_offset;
    CHECK(lwk_guest_kernel_alloc(8, 8, "api.partial_offset",
                                 &partial_offset) == 0,
          "partial offset object");
    *(int64_t*)partial_offset.host_ptr = 0;
    status = ZwReadFile((void*)(uintptr_t)api_handle(&second), NULL, NULL, NULL,
                        (void*)(uintptr_t)cursor_io.guest_va,
                        (void*)(uintptr_t)(partial_guest + 4), 8,
                        (void*)(uintptr_t)partial_offset.guest_va, NULL);
    CHECK(status == STATUS_INVALID_USER_BUFFER,
          "buffer crossing the region end is rejected");
    for (size_t i = 0; i < sizeof(partial_backing); ++i)
        CHECK(partial_backing[i] == 0x7E, "partial region was not written");

    /* Scenario 5: sharing violation. */
    api_create exclusive = open_file(
        "\\??\\C:\\api\\share.dat", LWK_GENERIC_READ, 0, LWK_DISP_OPEN_IF, 0,
        &status);
    CHECK(status == STATUS_SUCCESS, "exclusive open");
    api_create conflicting = open_file(
        "\\??\\C:\\api\\share.dat", LWK_GENERIC_READ, LWK_FILE_SHARE_READ,
        LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SHARING_VIOLATION &&
          api_handle(&conflicting) == 0, "sharing violation");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&exclusive)) == 0,
          "close the exclusive handle");

    CHECK(ZwClose((void*)(uintptr_t)api_handle(&second)) == 0,
          "close the second handle before the error cases");

    /* Scenario 6: real errors. */
    CHECK(ZwReadFile((void*)0xDEAD, NULL, NULL, NULL,
                     (void*)(uintptr_t)io_status.guest_va,
                     (void*)(uintptr_t)buffer.guest_va, 4, NULL, NULL) ==
          STATUS_INVALID_HANDLE, "invalid handle");
    CHECK((uint32_t)((uint64_t*)io_status.host_ptr)[0] ==
          (uint32_t)STATUS_INVALID_HANDLE,
          "invalid handle status is published");

    api_create write_only = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_WRITE, 0, LWK_DISP_OPEN,
        LWK_FILE_SYNCHRONOUS_IO_NONALERT, &status);
    CHECK(status == STATUS_SUCCESS, "write-only open");
    CHECK(ZwReadFile((void*)(uintptr_t)api_handle(&write_only), NULL, NULL,
                     NULL, (void*)(uintptr_t)io_status.guest_va,
                     (void*)(uintptr_t)buffer.guest_va, 4, NULL, NULL) ==
          STATUS_ACCESS_DENIED, "read without read access");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&write_only)) == 0,
          "close write-only");

    /* A read-only guest destination must fail before copying. */
    static uint8_t read_only_backing[16];
    memset(read_only_backing, 0x5A, sizeof(read_only_backing));
    uint64_t read_only_guest = 0xFFFF900001100000ull;
    CHECK(lwk_address_space_register(read_only_guest, read_only_backing,
                                     sizeof(read_only_backing),
                                     LWK_REGION_PERM_READ, LWK_REGION_BUFFER,
                                     0, NULL) == 0,
          "read-only guest buffer registered");
    api_create reader = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SUCCESS, "reader opens");
    LWK_GUEST_OBJECT byte_offset;
    CHECK(lwk_guest_kernel_alloc(8, 8, "api.byte_offset", &byte_offset) == 0,
          "byte offset object");
    *(int64_t*)byte_offset.host_ptr = 0;
    CHECK(ZwReadFile((void*)(uintptr_t)api_handle(&reader), NULL, NULL, NULL,
                     (void*)(uintptr_t)io_status.guest_va,
                     (void*)(uintptr_t)read_only_guest, 4,
                     (void*)(uintptr_t)byte_offset.guest_va, NULL) ==
          STATUS_INVALID_USER_BUFFER, "read-only guest destination rejected");
    for (size_t i = 0; i < sizeof(read_only_backing); ++i)
        CHECK(read_only_backing[i] == 0x5A, "guest buffer was not written");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&reader)) == 0, "close reader");

    /* Scenario 7: query through guest structures. */
    LWK_GUEST_OBJECT query_buffer;
    CHECK(lwk_guest_kernel_alloc(0x100, 8, "api.query", &query_buffer) == 0,
          "query buffer");
    api_create queried = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SUCCESS, "query open");
    uint64_t queried_written = api_query(api_handle(&queried),
                                         LWK_FILE_STANDARD_INFORMATION,
                                         &query_buffer, &status);
    CHECK(status == STATUS_SUCCESS && queried_written == 24, "standard query");
    CHECK(*(uint64_t*)((uint8_t*)query_buffer.host_ptr + 0x08) == 8,
          "EndOfFile is the real size");
    queried_written = api_query(api_handle(&queried), LWK_FILE_NAME_INFORMATION,
                                &query_buffer, &status);
    CHECK(status == STATUS_SUCCESS, "name query");
    {
        uint32_t bytes = *(uint32_t*)query_buffer.host_ptr;
        CHECK(bytes == strlen("\\??\\C:\\api\\file.dat") * 2,
              "file name length");
        const char* expected_name = "\\??\\C:\\api\\file.dat";
        uint16_t expected_units[64];
        for (uint32_t i = 0; i < bytes / 2; ++i)
            expected_units[i] = (uint16_t)(unsigned char)expected_name[i];
        CHECK(memcmp((uint8_t*)query_buffer.host_ptr + 4, expected_units,
                     bytes) == 0, "file name text");
    }
    CHECK(api_query(api_handle(&queried), 999, &query_buffer, &status) == 0 &&
          status == STATUS_INVALID_INFO_CLASS, "unknown info class");
    {
        LWK_GUEST_OBJECT object_out, returned_length;
        CHECK(lwk_guest_kernel_alloc(8, 8, "api.file_object", &object_out) == 0 &&
              lwk_guest_kernel_alloc(4, 4, "api.returned_length",
                                     &returned_length) == 0,
              "IoQueryFileInformation buffers");
        status = ObReferenceObjectByHandle(
            (void*)(uintptr_t)api_handle(&queried), 0, NULL, 0,
            (void**)(uintptr_t)object_out.guest_va, NULL);
        CHECK(status == STATUS_SUCCESS,
              "ObReferenceObjectByHandle for file object");
        void* file_object = *(void**)object_out.host_ptr;
        memset(query_buffer.host_ptr, 0, query_buffer.size);
        status = IoQueryFileInformation(
            file_object, LWK_FILE_STANDARD_INFORMATION,
            sizeof(uint64_t) * 3, (void*)(uintptr_t)query_buffer.guest_va,
            (ULONG*)(uintptr_t)returned_length.guest_va);
        CHECK(status == STATUS_SUCCESS &&
              *(uint32_t*)returned_length.host_ptr == 24 &&
              *(uint64_t*)((uint8_t*)query_buffer.host_ptr + 0x08) == 8,
              "IoQueryFileInformation(FileStandardInformation) layout");
        ObfDereferenceObject(file_object);
    }
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&queried)) == 0, "close queried");

    test_section_names_and_views();
    test_section_target_shared_channel_pattern();

    if (failures) {
        fprintf(stderr, "file-api: %d failure(s)\n", failures);
        return 1;
    }
    printf("file-api=ok create/open/close persistence offsets share errors "
           "guest-structures query\n");
    return 0;
}

#include "nt/guest_module_registry.h"
#include "nt/trap_stubs.h"
#include "pe/import_audit.h"
#include "pe/import_registry.h"
#include "pe/pe_format.h"
#include "pe/pe_loader.h"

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

#define IMAGE_SIZE 0x4000u
#define EXPORT_DIR_RVA 0x400u
#define EXPORT_DIR_SIZE 0x100u

static uint8_t* new_image(uint64_t guest_base) {
    uint8_t* backing = (uint8_t*)calloc(1, IMAGE_SIZE);
    if (!backing) return NULL;
    DOS_HEADER* dos = (DOS_HEADER*)backing;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x100;
    NT_HEADERS64* nt = (NT_HEADERS64*)(backing + dos->e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.ImageBase = guest_base;
    nt->OptionalHeader.SizeOfImage = IMAGE_SIZE;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    return backing;
}

/* One export table with every shape the loader must tell apart. */
static uint8_t* build_export_image(uint64_t guest_base) {
    uint8_t* backing = new_image(guest_base);
    if (!backing) return NULL;
    NT_HEADERS64* nt = (NT_HEADERS64*)(backing + 0x100);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] =
        (IMAGE_DATA_DIRECTORY){EXPORT_DIR_RVA, EXPORT_DIR_SIZE};

    LWK_IMAGE_EXPORT_DIRECTORY* exports =
        (LWK_IMAGE_EXPORT_DIRECTORY*)(backing + EXPORT_DIR_RVA);
    exports->Base = 1;
    exports->NumberOfFunctions = 5;
    exports->NumberOfNames = 3;
    exports->AddressOfFunctions = 0x500;
    exports->AddressOfNames = 0x520;
    exports->AddressOfNameOrdinals = 0x530;

    uint32_t* functions = (uint32_t*)(backing + 0x500);
    functions[0] = 0x900;                     /* ordinal 1: named export */
    functions[1] = 0;                         /* ordinal 2: free slot */
    functions[2] = 0x450;                     /* ordinal 3: forwarder */
    functions[3] = 0x920;                     /* ordinal 4: ordinal-only */
    functions[4] = 0x800;                     /* ordinal 5: named export */

    uint32_t* names = (uint32_t*)(backing + 0x520);
    names[0] = 0x540;
    names[1] = 0x550;
    names[2] = 0x3FFC;                        /* truncated: no NUL */

    uint16_t* name_ordinals = (uint16_t*)(backing + 0x530);
    name_ordinals[0] = 0;
    name_ordinals[1] = 2;
    name_ordinals[2] = 4;

    memcpy(backing + 0x450, "NTDLL.RtlForwarded", 18);
    memcpy(backing + 0x540, "ExportedName", 13);
    memcpy(backing + 0x550, "ForwardedName", 14);
    memset(backing + 0x3FFC, 'X', 4);          /* unterminated candidate */
    return backing;
}

static PE_IMAGE image_for(uint8_t* backing, uint64_t guest_base) {
    PE_IMAGE image;
    memset(&image, 0, sizeof(image));
    image.base_address = backing;
    image.guest_base = guest_base;
    image.host_backing = backing;
    image.image_size = IMAGE_SIZE;
    return image;
}

static void test_export_classification(void) {
    const uint64_t guest_base = UINT64_C(0xFFFFF80030000000);
    uint8_t* backing = build_export_image(guest_base);
    CHECK(backing != NULL, "export image allocated");
    if (!backing) return;
    PE_IMAGE image = image_for(backing, guest_base);
    PE_EXPORT_RESULT result;

    CHECK(pe_lookup_export(&image, "ExportedName", 0, 0, &result) == 0,
          "named lookup returns");
    CHECK(result.status == PE_EXPORT_FOUND, "named export is FOUND");
    CHECK(result.kind == PE_EXPORT_NAMED, "named export kind");
    CHECK(result.guest_va == guest_base + 0x900, "named export VA");

    CHECK(pe_lookup_export(&image, "ForwardedName", 0, 0, &result) == 0,
          "forwarder lookup returns");
    CHECK(result.status == PE_EXPORT_IS_FORWARDER,
          "forwarder is not reported as code");
    CHECK(result.guest_va == 0, "forwarder has no local VA");
    CHECK(strcmp(result.forwarder, "NTDLL.RtlForwarded") == 0,
          "forwarder target is preserved");

    CHECK(pe_lookup_export(&image, "NoSuchExport", 0, 0, &result) == 0,
          "missing name returns a classified result");
    CHECK(result.status == PE_EXPORT_NOT_FOUND, "missing name is NOT_FOUND");

    CHECK(pe_lookup_export(&image, "XXXX", 0, 0, &result) == 0,
          "lookup walks past an unterminated name entry");
    CHECK(result.status == PE_EXPORT_NOT_FOUND,
          "unterminated name entry does not match and does not read past the image");

    CHECK(pe_lookup_export(&image, NULL, 1, 1, &result) == 0,
          "ordinal 1 lookup");
    CHECK(result.status == PE_EXPORT_FOUND &&
          result.kind == PE_EXPORT_ORDINAL &&
          result.guest_va == guest_base + 0x900, "ordinal 1 resolves");

    CHECK(pe_lookup_export(&image, NULL, 2, 1, &result) == 0,
          "free ordinal slot lookup");
    CHECK(result.status == PE_EXPORT_NOT_FOUND,
          "RVA 0 is a free slot, not an export at the image base");

    CHECK(pe_lookup_export(&image, NULL, 3, 1, &result) == 0,
          "forwarded ordinal lookup");
    CHECK(result.status == PE_EXPORT_IS_FORWARDER,
          "ordinal forwarder classified");

    CHECK(pe_lookup_export(&image, NULL, 4, 1, &result) == 0 &&
          result.status == PE_EXPORT_FOUND &&
          result.guest_va == guest_base + 0x920, "ordinal-only export");

    CHECK(pe_lookup_export(&image, NULL, 99, 1, &result) == 0,
          "ordinal outside NumberOfFunctions");
    CHECK(result.status == PE_EXPORT_NOT_FOUND, "out-of-range ordinal");

    CHECK(pe_lookup_export(&image, NULL, 0, 1, &result) == 0,
          "ordinal below Base");
    CHECK(result.status == PE_EXPORT_NOT_FOUND, "ordinal below Base is missing");

    /* Legacy wrappers keep their published behaviour. */
    uint64_t guest_va = 0;
    PE_EXPORT_KIND kind = PE_EXPORT_NAMED;
    CHECK(pe_find_export(&image, "ForwardedName", &guest_va, &kind) == 0 &&
          kind == PE_EXPORT_FORWARDER && guest_va == 0,
          "pe_find_export still reports forwarders as such");
    CHECK(pe_find_export(&image, "NoSuchExport", &guest_va, &kind) != 0,
          "pe_find_export fails for a missing name");
    CHECK(pe_find_export_ordinal(&image, 2, &guest_va, &kind) != 0,
          "pe_find_export_ordinal fails for a free slot");

    /* A registry entry without an image, and an image without an export
     * directory, are invalid-image cases, not missing exports. */
    uint8_t* bare = new_image(guest_base + 0x1000000);
    CHECK(bare != NULL, "bare image allocated");
    if (bare) {
        PE_IMAGE bare_image = image_for(bare, guest_base + 0x1000000);
        CHECK(pe_lookup_export(&bare_image, "Anything", 0, 0, &result) != 0,
              "missing export directory is reported");
        CHECK(result.status == PE_EXPORT_INVALID_IMAGE,
              "classified as INVALID_IMAGE");
        free(bare);
    }

    lwk_guest_module_registry_reset();
    CHECK(lwk_guest_module_register_image("exports.sys", &image) == 0,
          "module registered");
    CHECK(lwk_guest_module_lookup_export("exports.sys", "ExportedName", 0, 0,
                                         &result) == 0 &&
          result.status == PE_EXPORT_FOUND, "module export found");
    CHECK(lwk_guest_module_lookup_export("exports.sys", "ForwardedName", 0, 0,
                                         &result) == 1 &&
          result.status == PE_EXPORT_IS_FORWARDER,
          "module forwarder is distinguished");
    CHECK(lwk_guest_module_lookup_export("exports.sys", "NoSuchExport", 0, 0,
                                         &result) == -1 &&
          result.status == PE_EXPORT_NOT_FOUND,
          "module exists, export missing");
    CHECK(lwk_guest_module_lookup_export("absent.sys", "ExportedName", 0, 0,
                                         &result) == -2,
          "module missing is distinct from export missing");
    CHECK(lwk_guest_module_lookup_export("exports.sys", NULL, 2, 1,
                                         &result) == -1,
          "module ordinal hole is missing, not an export");

    free(backing);
}

/* Import table with one named import from an unknown DLL and one ordinal. */
static uint8_t* build_import_image(void) {
    uint8_t* backing = new_image(UINT64_C(0xFFFFF80040000000));
    if (!backing) return NULL;
    NT_HEADERS64* nt = (NT_HEADERS64*)(backing + 0x100);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
        (IMAGE_DATA_DIRECTORY){0x200, 0x40};

    IMAGE_IMPORT_DESCRIPTOR* desc =
        (IMAGE_IMPORT_DESCRIPTOR*)(backing + 0x200);
    desc->OriginalFirstThunk = 0x360;
    desc->Name = 0x300;
    desc->FirstThunk = 0x380;

    memcpy(backing + 0x300, "unknown.dll", 12);

    uint64_t* int_table = (uint64_t*)(backing + 0x360);
    int_table[0] = 0x3A0;
    int_table[1] = UINT64_C(0x800000000000002A);   /* ordinal 42 */
    int_table[2] = 0;

    uint64_t* iat = (uint64_t*)(backing + 0x380);
    iat[0] = 0x3A0;
    iat[1] = UINT64_C(0x800000000000002A);
    iat[2] = 0;

    IMAGE_IMPORT_BY_NAME* by_name = (IMAGE_IMPORT_BY_NAME*)(backing + 0x3A0);
    by_name->Hint = 0;
    memcpy(by_name->Name, "MissingName", 12);
    return backing;
}

static void test_import_audit(void) {
    uint8_t* backing = build_import_image();
    CHECK(backing != NULL, "import image allocated");
    if (!backing) return;
    PE_IMAGE image = image_for(backing, UINT64_C(0xFFFFF80040000000));

    PE_IMPORT_AUDIT_REPORT report;
    CHECK(pe_resolve_imports_ex(&image, &report, 0) == 0,
          "import resolution runs");
    CHECK(report.TotalImports == 2, "named + ordinal imports counted");
    CHECK(report.MissingModules == 1, "unknown DLL counted as a missing module");
    CHECK(report.OrdinalImports == 1, "ordinal import counted");
    CHECK(report.Unresolved == 2, "both imports are unresolved");
    CHECK(report.SafeToCallDriverEntry == 0,
          "unresolved imports make DriverEntry unsafe");

    int saw_named = 0;
    int saw_ordinal = 0;
    for (int i = 0; i < report.UnresolvedItemCount; ++i) {
        if (strcmp(report.UnresolvedItems[i].SymbolName, "MissingName") == 0)
            saw_named = 1;
        if (strcmp(report.UnresolvedItems[i].SymbolName, "#42") == 0)
            saw_ordinal = 1;
    }
    CHECK(saw_named, "named import reported");
    CHECK(saw_ordinal, "ordinal import reported as #42");

    uint64_t* iat = (uint64_t*)(backing + 0x380);
    CHECK(iat[0] == (uint64_t)(uintptr_t)&runtime_unresolved_import_trap,
          "named import traps");
    CHECK(iat[1] == (uint64_t)(uintptr_t)&runtime_unresolved_import_trap,
          "ordinal import traps instead of leaving the raw ordinal");

    free(backing);
}

int main(void) {
    test_export_classification();
    test_import_audit();

    /* Registry categories are not collapsed: implemented stubs, unresolved
     * symbols and unknown modules are three different answers. */
    const IMPORT_REGISTRY_ENTRY* implemented =
        import_registry_lookup("ntoskrnl.exe", "ExAllocatePoolWithTag");
    CHECK(implemented != NULL, "known symbol is found");
    CHECK(implemented && implemented->Address != NULL,
          "implemented symbol has an address");
    CHECK(implemented && implemented->Kind != IMPORT_UNRESOLVED &&
          implemented->Kind != IMPORT_BLOCKER,
          "implemented symbol is not reported as unresolved/blocker");

    CHECK(import_registry_lookup("ntoskrnl.exe", "NoSuchRoutineAtAll") == NULL,
          "known module + unknown symbol");
    CHECK(import_registry_has_module("ntoskrnl.exe") == 1,
          "ntoskrnl.exe is a known module");
    CHECK(import_registry_lookup("notakernel.sys", "ExAllocatePoolWithTag") == NULL,
          "unknown module + known symbol");
    CHECK(import_registry_has_module("notakernel.sys") == 0,
          "unknown module is distinguishable");

    if (failures) {
        fprintf(stderr, "pe-import-contract: %d failure(s)\n", failures);
        return 1;
    }
    printf("pe-import-contract=ok exports=named/ordinal/hole/forwarder "
           "modules=present/missing-or-module imports=ordinal-trapped "
           "registry=implemented/unresolved/missing-module\n");
    return 0;
}

#include "pe/pe_loader.h"
#include "pe/import_audit.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "nt/kuser_shared_data.h"
#include "nt/trap_stubs.h"
#include "nt/object_manager.h"
#include "nt/runtime_event_trace.h"
#include "nt/runtime_trace.h"

#include "nt/ntstatus_decode.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver.sys"
#endif

/*
 * Minimal Windows harness for executing DriverEntry.
 *
 * Kept because the target needs them:
 *   - PE loading, relocations and import resolution;
 *   - modeled DRIVER_OBJECT and runtime initialization;
 *   - KUSER_SHARED_DATA shadow/patching;
 *   - VEH fallback for KUSER accesses and packed-driver INT3 instructions;
 *   - direct DriverEntry invocation through the runtime trampoline.
 *
 * Deliberately removed:
 *   - DR0, Trap Flag and instruction tracing;
 *   - D449 last-writer tracking and all event rings;
 *   - custom instruction decoders unrelated to KUSER emulation;
 *   - mutation/campaign diagnostics and Linux implementation.
 */

static uintptr_t* context_register(CONTEXT* context, unsigned index) {
    switch (index) {
        case 0:  return (uintptr_t*)&context->Rax;
        case 1:  return (uintptr_t*)&context->Rcx;
        case 2:  return (uintptr_t*)&context->Rdx;
        case 3:  return (uintptr_t*)&context->Rbx;
        case 4:  return (uintptr_t*)&context->Rsp;
        case 5:  return (uintptr_t*)&context->Rbp;
        case 6:  return (uintptr_t*)&context->Rsi;
        case 7:  return (uintptr_t*)&context->Rdi;
        case 8:  return (uintptr_t*)&context->R8;
        case 9:  return (uintptr_t*)&context->R9;
        case 10: return (uintptr_t*)&context->R10;
        case 11: return (uintptr_t*)&context->R11;
        case 12: return (uintptr_t*)&context->R12;
        case 13: return (uintptr_t*)&context->R13;
        case 14: return (uintptr_t*)&context->R14;
        case 15: return (uintptr_t*)&context->R15;
        default: return NULL;
    }
}

/*
 * Handles only exceptions required by this harness:
 *
 * 1. The packed image contains intentional INT3 instructions. On Windows the
 *    saved RIP already points after the one-byte INT3, so execution can resume.
 *
 * 2. Canonical KUSER_SHARED_DATA accesses cannot be mapped directly in user
 *    mode. Most references are patched beforehand; this handler emulates the
 *    remaining MOV/MOVZX/LEA cases or redirects a register that still contains
 *    a canonical KUSER address to the modeled shadow page.
 */
static LONG WINAPI runtime_veh(EXCEPTION_POINTERS* exception) {
    EXCEPTION_RECORD* record = exception->ExceptionRecord;
    CONTEXT* context = exception->ContextRecord;

    if (record->ExceptionCode == EXCEPTION_BREAKPOINT) {
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    if (record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        record->NumberParameters < 2) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const uintptr_t canonical_base = (uintptr_t)UINT64_C(0xFFFFF78000000000);
    const uintptr_t canonical_end = canonical_base + KUSER_SHARED_DATA_SIZE;
    const uintptr_t fault_address = (uintptr_t)record->ExceptionInformation[1];

    if (fault_address < canonical_base || fault_address >= canonical_end) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    uint8_t* shadow = (uint8_t*)runtime_kuser_shared_data_address();
    if (!shadow) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const uintptr_t offset = fault_address - canonical_base;
    uint8_t* instruction = (uint8_t*)record->ExceptionAddress;
    size_t prefix_length = 0;
    uint8_t rex = 0;

    /* Consume the prefixes relevant to the instructions emulated below. */
    for (;;) {
        uint8_t byte = instruction[prefix_length];
        if (byte >= 0x40 && byte <= 0x4F) {
            rex = byte;
            ++prefix_length;
            continue;
        }
        if (byte == 0x66 || byte == 0x67 || byte == 0xF2 || byte == 0xF3 ||
            byte == 0x2E || byte == 0x36 || byte == 0x3E || byte == 0x26 ||
            byte == 0x64 || byte == 0x65) {
            ++prefix_length;
            continue;
        }
        break;
    }

    uint8_t* opcode = instruction + prefix_length;
    const int rex_w = (rex & 0x08) != 0;
    const int rex_r = (rex & 0x04) != 0;

    /* Return the encoded instruction length through end_offset. */
    size_t end_offset = 0;
    size_t modrm_offset = 0;

    if (opcode[0] == 0x8B || opcode[0] == 0x8A || opcode[0] == 0x8D) {
        modrm_offset = prefix_length + 1;
    } else if (opcode[0] == 0x0F &&
               (opcode[1] == 0xB6 || opcode[1] == 0xB7)) {
        modrm_offset = prefix_length + 2;
    }

    if (modrm_offset != 0) {
        const uint8_t modrm = instruction[modrm_offset];
        const unsigned mod = (modrm >> 6) & 3u;
        const unsigned rm = modrm & 7u;
        const unsigned destination = ((modrm >> 3) & 7u) | (rex_r ? 8u : 0u);
        uintptr_t* destination_register = context_register(context, destination);

        if (destination_register && mod != 3u) {
            size_t position = modrm_offset + 1;
            int sib_base_is_disp32 = 0;

            if (rm == 4u) {
                const uint8_t sib = instruction[position++];
                sib_base_is_disp32 = (mod == 0u && (sib & 7u) == 5u);
            }

            if (mod == 1u) {
                position += 1;
            } else if (mod == 2u || (mod == 0u && rm == 5u) ||
                       sib_base_is_disp32) {
                position += 4;
            }
            end_offset = position;

            if (opcode[0] == 0x8A) {
                *destination_register = shadow[offset];
                context->Rip += end_offset;
                return EXCEPTION_CONTINUE_EXECUTION;
            }

            if (opcode[0] == 0x8B) {
                if (rex_w) {
                    uint64_t value;
                    memcpy(&value, shadow + offset, sizeof(value));
                    *destination_register = (uintptr_t)value;
                } else {
                    uint32_t value;
                    memcpy(&value, shadow + offset, sizeof(value));
                    *destination_register = (uintptr_t)value;
                }
                context->Rip += end_offset;
                return EXCEPTION_CONTINUE_EXECUTION;
            }

            if (opcode[0] == 0x8D) {
                *destination_register = (uintptr_t)(shadow + offset);
                context->Rip += end_offset;
                return EXCEPTION_CONTINUE_EXECUTION;
            }

            if (opcode[0] == 0x0F && opcode[1] == 0xB6) {
                *destination_register = shadow[offset];
                context->Rip += end_offset;
                return EXCEPTION_CONTINUE_EXECUTION;
            }

            if (opcode[0] == 0x0F && opcode[1] == 0xB7) {
                uint16_t value;
                memcpy(&value, shadow + offset, sizeof(value));
                *destination_register = (uintptr_t)value;
                context->Rip += end_offset;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
    }

    /* Retry the original instruction after redirecting canonical registers. */
    for (unsigned index = 0; index < 16; ++index) {
        uintptr_t* reg = context_register(context, index);
        if (*reg >= canonical_base && *reg < canonical_end) {
            *reg = (uintptr_t)shadow + (*reg - canonical_base);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

int main(void) {
    int exit_code = 1;
    PVOID veh = AddVectoredExceptionHandler(1, runtime_veh);
    if (!veh) {
        fprintf(stderr, "AddVectoredExceptionHandler failed\n");
        return 1;
    }

    fprintf(stderr, "=== Minimal target DriverEntry harness ===\n");
    fprintf(stderr, "target=%s\n", TARGET_DRIVER_PATH);

    PE_IMAGE image;
    memset(&image, 0, sizeof(image));
    image = pe_load(TARGET_DRIVER_PATH);
    if (!image.base_address) {
        fprintf(stderr, "pe_load failed\n");
        goto cleanup_veh;
    }

    if (!image.fixed_base && pe_apply_relocations(&image) != 0) {
        fprintf(stderr, "pe_apply_relocations failed\n");
        goto cleanup_veh;
    }

    PE_IMPORT_AUDIT_REPORT audit;
    memset(&audit, 0, sizeof(audit));
    if (pe_resolve_imports_ex(&image, &audit, 0) != 0) {
        fprintf(stderr, "pe_resolve_imports_ex failed\n");
        import_audit_print(&audit);
        goto cleanup_veh;
    }

    DRIVER_OBJECT driver;
    memset(&driver, 0, sizeof(driver));
    dispatch_initialize(&driver);
    driver.DriverStart = image.base_address;
    driver.DriverSize = (ULONG)image.image_size;

    static wchar_t registry_buffer[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\vgk";
    static UNICODE_STRING registry_path = {
        .Length = sizeof(registry_buffer) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_buffer),
        .Buffer = registry_buffer,
    };

    runtime_trap_reset();
    lwk_object_manager_init();
    runtime_trace_init();

    int kuser_result = runtime_map_kuser_shared_data_low();
    if (kuser_result < 0) {
        fprintf(stderr, "runtime_map_kuser_shared_data_low failed: %d\n",
                kuser_result);
    } else {
        int patched = runtime_patch_kuser_shared_data_references(
            image.base_address, image.image_size);
        if (patched < 0) {
            fprintf(stderr,
                    "runtime_patch_kuser_shared_data_references failed\n");
        }
    }

    if (getenv("LWK_DIAG")) {
        fprintf(stderr, "[harness] direct call start: entry=%p driver=%p registry=%p\n",
                image.entry_point, (void*)&driver, (void*)&registry_path);
    }

    NTSTATUS status = ((PDRIVER_INITIALIZE)image.entry_point)(&driver, &registry_path);

    if (getenv("LWK_DIAG")) {
        fprintf(stderr, "[harness] direct call end: status=0x%08X (%s)\n",
                (uint32_t)status,
                ntstatus_to_string((uint32_t)status));
    }

    fprintf(stderr, "DriverEntry returned 0x%08X (%s)\n",
            (uint32_t)status,
            ntstatus_to_string((uint32_t)status));

    exit_code = ((int32_t)status >= 0) ? 0 : 2;

    runtime_unmap_kuser_shared_data();
cleanup_veh:
    RemoveVectoredExceptionHandler(veh);
    return exit_code;
}

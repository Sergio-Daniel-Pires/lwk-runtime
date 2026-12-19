#include "driver/device.h"
#include "driver/dispatch.h"
#include "driver/irp.h"
#include "driver/log.h"
#include "nt/amd64_unwind.h"
#include "nt/guest_module_registry.h"
#include "nt/guest_ptr.h"
#include "nt/ntdef.h"
#include "nt/nt_file_defs.h"
#include "pe/pe_format.h"
#include "pe/pe_loader.h"
#include "runtime/address_space.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <sys/mman.h>
#endif

extern void __attribute__((ms_abi)) IofCompleteRequest(void* Irp,
                                                      unsigned char PriorityBoost);

static int failures;

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__);       \
            ++failures;                                                    \
        }                                                                  \
    } while (0)

static uint64_t g_seen_device_guest;
static uint64_t g_seen_irp_guest;

static NTSTATUS __attribute__((ms_abi))
guest_irp_host_probe(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    g_seen_device_guest = (uint64_t)(uintptr_t)DeviceObject;
    g_seen_irp_guest = (uint64_t)(uintptr_t)Irp;
    guest_ptr_result_t irp_map = runtime_guest_to_host(
        g_seen_irp_guest, sizeof(IRP), GUEST_ACCESS_READ);
    if (!irp_map.host_ptr) return STATUS_ACCESS_VIOLATION;
    PIRP host_irp = (PIRP)irp_map.host_ptr;

    PIO_STACK_LOCATION stack = irp_get_current_stack_location(host_irp);
    if (!stack) return STATUS_INVALID_PARAMETER;
    uint64_t stack_guest_expected = g_seen_irp_guest + sizeof(IRP);
    uint64_t stack_guest_field = 0;
    if (!lwk_guest_read_u64(g_seen_irp_guest +
                                offsetof(IRP, Tail.Overlay.CurrentStackLocation),
                            &stack_guest_field) ||
        stack_guest_field != stack_guest_expected)
        return STATUS_INVALID_PARAMETER;
    if (stack->IoControlCode != 0x22C000UL ||
        stack->DeviceObject != DeviceObject ||
        stack->FileObject != (PVOID)(uintptr_t)0x12345678u)
        return STATUS_INVALID_PARAMETER;

    void* system_guest = host_irp->AssociatedIrp.SystemBuffer;
    guest_ptr_result_t sys_map = runtime_guest_to_host(
        (uint64_t)(uintptr_t)system_guest, 64, GUEST_ACCESS_READ);
    if (!sys_map.host_ptr) return STATUS_ACCESS_VIOLATION;
    if (strcmp((const char*)sys_map.host_ptr, "guest-input") != 0)
        return STATUS_INVALID_PARAMETER;

    /* Write an output value through guest memory and complete using the
     * guest-visible IRP pointer (as a real guest handler would). */
    const char* reply = "guest-output";
    guest_ptr_result_t out_map = runtime_guest_to_host(
        (uint64_t)(uintptr_t)system_guest, strlen(reply) + 1,
        GUEST_ACCESS_WRITE);
    if (!out_map.host_ptr) return STATUS_ACCESS_VIOLATION;
    memcpy(out_map.host_ptr, reply, strlen(reply) + 1);
    host_irp->IoStatus.Status = STATUS_SUCCESS;
    host_irp->IoStatus.Information = (ULONG)strlen(reply) + 1;
    IofCompleteRequest((void*)(uintptr_t)g_seen_irp_guest, 0);
    return STATUS_SUCCESS;
}

static int build_executable_guest_module(void** mapping_out,
                                         uint64_t* guest_base_out,
                                         uint64_t* handler_out,
                                         uint64_t* stack_probe_out) {
#ifdef _WIN32
    (void)mapping_out; (void)guest_base_out; (void)handler_out;
    (void)stack_probe_out;
    return -1;
#else
    uint8_t* page = (uint8_t*)mmap(NULL, 0x2000, PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return -1;
    memset(page, 0, 0x2000);
    DOS_HEADER* dos = (DOS_HEADER*)page;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    NT_HEADERS64* nt = (NT_HEADERS64*)(page + dos->e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.ImageBase = (uint64_t)(uintptr_t)page;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(OPTIONAL_HEADER64);
    SECTION_HEADER* section = (SECTION_HEADER*)((uint8_t*)nt +
        sizeof(uint32_t) + sizeof(FILE_HEADER) +
        nt->FileHeader.SizeOfOptionalHeader);
    section->VirtualAddress = 0x400;
    section->VirtualSize = 0x200;
    section->SizeOfRawData = 0x200;
    section->Characteristics = 0x20000000u;

    /* mov eax, 0x11223344 ; ret */
    const uint8_t code[] = {0xB8, 0x44, 0x33, 0x22, 0x11, 0xC3};
    memcpy(page + 0x400, code, sizeof(code));
    /* Record the handler RSP into the host context passed as DeviceObject
     * (rcx), then return 0x11223344: mov [rcx], rsp; mov eax, 0x11223344; ret */
    const uint8_t stack_probe[] = {
        0x48, 0x89, 0x21,
        0xB8, 0x44, 0x33, 0x22, 0x11, 0xC3
    };
    memcpy(page + 0x500, stack_probe, sizeof(stack_probe));

    static PE_IMAGE image;
    memset(&image, 0, sizeof(image));
    image.base_address = page;
    image.guest_base = (uint64_t)(uintptr_t)page;
    image.host_backing = page;
    image.image_size = 0x2000;
    image.executable_base = page;
    image.executable = 1;
    lwk_guest_module_registry_reset();
    if (lwk_guest_module_register_image("guest-dispatch.sys", &image) != 0) {
        munmap(page, 0x2000);
        return -1;
    }
    *mapping_out = page;
    *guest_base_out = image.guest_base;
    *handler_out = image.guest_base + 0x400;
    if (stack_probe_out) *stack_probe_out = image.guest_base + 0x500;
    return 0;
#endif
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();
    lwk_guest_module_registry_reset();
    device_namespace_reset();

    DRIVER_OBJECT driver = {0};
    dispatch_initialize(&driver);
    DEVICE_OBJECT device = {0};
    device.DriverObject = &driver;
    driver.DeviceObject = &device;

    dispatch_register(&driver, IRP_MJ_DEVICE_CONTROL, guest_irp_host_probe);

    char input[] = "guest-input";
    char output[64];
    memset(output, 0xAA, sizeof(output));
    PIRP irp = irp_create_guest_device_control(0x22C000, input,
                                               (ULONG)sizeof(input),
                                               output, (ULONG)sizeof(output));
    CHECK(irp != NULL, "guest buffered IRP created");
    CHECK(irp_is_guest_backed(irp), "IRP marked guest-backed");
    uint64_t guest_irp = irp_get_guest_va(irp);
    CHECK(guest_irp != 0, "guest IRP exposes guest VA");

    uint64_t stack_field = 0;
    CHECK(lwk_guest_read_u64(guest_irp + offsetof(IRP, Tail.Overlay.CurrentStackLocation),
                             &stack_field) &&
              stack_field == guest_irp + sizeof(IRP),
          "guest IRP stack-location pointer is guest VA");
    uint64_t system_buffer = 0;
    CHECK(lwk_guest_read_u64(guest_irp + offsetof(IRP, AssociatedIrp.SystemBuffer),
                             &system_buffer) &&
              system_buffer != 0 && system_buffer != guest_irp,
          "guest IRP SystemBuffer is guest VA");
    guest_ptr_result_t input_view = runtime_guest_to_host(
        system_buffer, sizeof(input), GUEST_ACCESS_READ);
    CHECK(input_view.host_ptr &&
              strcmp((const char*)input_view.host_ptr, "guest-input") == 0,
          "guest SystemBuffer holds copied input");

    PIO_STACK_LOCATION host_stack = irp_get_current_stack_location(irp);
    CHECK(host_stack && host_stack->IoControlCode == 0x22C000 &&
              host_stack->InputBufferLength == sizeof(input) &&
              host_stack->OutputBufferLength == sizeof(output),
          "host stack view matches guest IRP stack");

    irp->Tail.Overlay.OriginalFileObject =
        (PVOID)(uintptr_t)UINT64_C(0x12345678);
    NTSTATUS status = dispatch_irp(&driver, &device, IRP_MJ_DEVICE_CONTROL, irp);
    CHECK(status == STATUS_SUCCESS, "dispatch to guest IRP handler success");
    CHECK(g_seen_irp_guest == guest_irp, "handler received guest IRP VA");
    CHECK(g_seen_device_guest == (uint64_t)(uintptr_t)&device,
          "handler received device object");
    CHECK(irp_is_completed(irp), "IofCompleteRequest(guest VA) recorded completion");
    CHECK(irp_finalize(irp) == STATUS_SUCCESS, "finalize guest IRP success");
    CHECK(strcmp(output, "guest-output") == 0,
          "METHOD_BUFFERED output copied back to caller");
    CHECK(irp_get_completion_information(irp) == strlen("guest-output") + 1,
          "completion information preserved");
    irp_free(irp);

    /* Guest-backed non-buffered requests are not silently mis-modeled. */
    CHECK(irp_create_guest_device_control(0x22C001, input, sizeof(input),
                                          output, sizeof(output)) == NULL,
          "guest non-buffered IRP rejected");

    /* Real guest-module handler route via lwk_guest_call_msabi. */
    void* exec_mapping = NULL;
    uint64_t guest_base = 0;
    uint64_t handler_guest = 0;
    uint64_t stack_probe_guest = 0;
    if (build_executable_guest_module(&exec_mapping, &guest_base,
                                      &handler_guest,
                                      &stack_probe_guest) == 0) {
        DRIVER_OBJECT guest_driver = {0};
        dispatch_initialize(&guest_driver);
        DEVICE_OBJECT guest_device = {0};
        guest_device.DriverObject = &guest_driver;
        guest_driver.DeviceObject = &guest_device;
        dispatch_register(&guest_driver, IRP_MJ_CREATE,
                          (PDRIVER_DISPATCH)(uintptr_t)handler_guest);
        PIRP create_irp = irp_create_guest();
        CHECK(create_irp != NULL, "generic guest IRP created");
        NTSTATUS create_status = dispatch_irp(&guest_driver, &guest_device,
                                              IRP_MJ_CREATE, create_irp);
        CHECK(create_status == (NTSTATUS)0x11223344,
              "guest module handler executed via guest call path");
        CHECK(create_irp->IoStatus.Status == (NTSTATUS)0x11223344,
              "guest module handler status stored on IRP");
        irp_free(create_irp);

        /* Guest handlers run on a registered guest stack, not the host
         * stack, and the stack is released after each dispatch. */
        dispatch_register(&guest_driver, IRP_MJ_DEVICE_CONTROL,
                          (PDRIVER_DISPATCH)(uintptr_t)stack_probe_guest);
        for (int attempt = 0; attempt < 2; ++attempt) {
            PIRP stack_irp = irp_create_guest();
            CHECK(stack_irp != NULL, "stack-probe guest IRP created");
            uint64_t handler_rsp = 0;
            size_t regions_before = lwk_address_space_region_count();
            NTSTATUS stack_status = dispatch_irp(
                &guest_driver, (PDEVICE_OBJECT)(uintptr_t)&handler_rsp,
                IRP_MJ_DEVICE_CONTROL, stack_irp);
            CHECK(stack_status == (NTSTATUS)0x11223344,
                  "guest stack-probe handler returned status");
            CHECK(handler_rsp != 0,
                  "guest handler recorded its RSP");
            CHECK((handler_rsp & 0xFu) == 8,
                  "guest handler RSP has ms_abi entry alignment");
            uintptr_t host_here = (uintptr_t)&stack_irp;
            CHECK(handler_rsp + 0x100000 < host_here ||
                      host_here + 0x100000 < handler_rsp,
                  "guest handler RSP is off the host stack");
            CHECK(lwk_address_space_lookup_guest(handler_rsp) == NULL,
                  "guest dispatch stack released after handler return");
            CHECK(lwk_address_space_region_count() == regions_before,
                  "guest dispatch stack does not leak address-space regions");
            irp_free(stack_irp);
        }
#ifndef _WIN32
        munmap(exec_mapping, 0x2000);
#endif
    } else {
        fprintf(stderr, "SKIP: executable guest module fixture unavailable\n");
    }

    device_namespace_reset();

    if (failures) {
        fprintf(stderr, "FAIL: test_irp_guest_dispatch failures=%d\n", failures);
        return 1;
    }
    puts("PASS: test_irp_guest_dispatch");
    return 0;
}

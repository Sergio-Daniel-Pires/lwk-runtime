#include "runtime/lwk_runtime_internal.h"
#include "nt/guest_address_profile.h"
#include "nt/processor_control_region.h"
#include "runtime/entry_stack.h"

#ifndef _WIN32

uint64_t g_nt_kernel_guest_size = LWK_SYNTHETIC_NT_IMAGE_SIZE;

uint64_t g_nt_gs_lock_field_rva = LWK_DEFAULT_NT_GS_LOCK_FIELD_RVA;

uint32_t g_nt_e_lfanew_offset = LWK_SYNTHETIC_NT_E_LFANEW;

uint64_t g_nt_image_logged_rvas[20];

unsigned g_nt_image_logged_count;

uint64_t g_mm_physical_memory_block_slot;

int g_mm_physical_memory_first_use;


int initialize_guest_address_profile(void) {
    const LWK_AMD64_PROCESSOR_LAYOUT* processor_layout =
        lwk_amd64_processor_layout();
    if (!processor_layout) return -1;
    g_gs_prcb_offset = processor_layout->kpcr_prcb_embedded;
    g_gs_lock_queue_offset = processor_layout->kprcb_lock_queue;
    const char* nt_base = getenv("LWK_NT_GUEST_BASE");
    const char* kpcr_base = getenv("LWK_KPCR_GUEST_BASE");
    const char* gs_field_rva = getenv("LWK_NT_GS_FIELD_RVA");
    if (nt_base && *nt_base) g_nt_kernel_guest_base = strtoull(nt_base, NULL, 0);
    if (kpcr_base && *kpcr_base) g_gs_kpcr_guest = strtoull(kpcr_base, NULL, 0);
    if (gs_field_rva && *gs_field_rva)
        g_nt_gs_lock_field_rva = strtoull(gs_field_rva, NULL, 0);
    if (!g_nt_kernel_guest_base || !g_gs_kpcr_guest ||
        (g_nt_kernel_guest_base >> 48) != UINT64_C(0xFFFF) ||
        (g_gs_kpcr_guest >> 48) != UINT64_C(0xFFFF) ||
        !g_nt_gs_lock_field_rva) {
        fprintf(stderr, "[GUEST_ADDRESS_PROFILE] invalid NT/KPCR/GS profile\n");
        return -1;
    }
    fprintf(stderr, "[GUEST_ADDRESS_PROFILE] nt=0x%016" PRIX64
                    " kpcr=0x%016" PRIX64 " gs_field_rva=0x%08" PRIX64 "\n",
            g_nt_kernel_guest_base, g_gs_kpcr_guest, g_nt_gs_lock_field_rva);
    return 0;
}


void record_nt_environment_access(uint64_t ea, unsigned width,
                                         int is_read, int is_store,
                                         uint64_t value) {
    if (is_read && !g_mm_physical_memory_first_use &&
        ea == g_mm_physical_memory_block_slot && width >= sizeof(uint64_t)) {
        const LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE* descriptor =
            (const LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE*)
                lwk_address_space_translate_read(value,
                    sizeof(LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE));
        g_mm_physical_memory_first_use = 1;
        fprintf(stderr, "[PHYSICAL_MEMORY_FIRST_USE] slot_va=0x%016" PRIX64
                        " descriptor=0x%016" PRIX64 " number_of_runs=%u"
                        " number_of_pages=%" PRIu64 " run0.base_page=0x%" PRIX64
                        " run0.page_count=0x%" PRIX64 "\n",
                ea, value, descriptor ? descriptor->NumberOfRuns : 0,
                descriptor ? descriptor->NumberOfPages : 0,
                descriptor && descriptor->NumberOfRuns ? descriptor->Run[0].BasePage : 0,
                descriptor && descriptor->NumberOfRuns ? descriptor->Run[0].PageCount : 0);
    }
    if (is_read && ea == g_nt_kernel_guest_base + 0x3C && width >= 4)
        g_nt_e_lfanew_offset = (uint32_t)value;
}


void lwk_test_guest_memory_milestone(uint64_t guest_address, size_t size,
                                     int access, const void* host_ptr) {
    int is_store = access == GUEST_ACCESS_WRITE;
    int is_read = !is_store;
    uint64_t lock_base =
        g_nt_kernel_guest_base + g_nt_gs_lock_field_rva;
    if (guest_address >= lock_base && guest_address < lock_base + 0x80) {
        static unsigned range_host_reports;
        if (range_host_reports < 256) {
            ++range_host_reports;
            uint64_t value = 0;
            if (host_ptr && size <= sizeof(value))
                memcpy(&value, host_ptr, size);
            fprintf(stderr,
                    "[LOCK_RANGE_HOST] #%u api_guest=0x%016" PRIX64
                    " ea=0x%016" PRIX64 " off=0x%02" PRIX64
                    " size=%zu access=%s current=0x%016" PRIX64 "\n",
                    range_host_reports, g_last_binding_guest_va,
                    guest_address, guest_address - lock_base, size,
                    is_store ? "WRITE" : "READ", value);
        }
    }
    if (guest_address >= g_nt_kernel_guest_base &&
        guest_address - g_nt_kernel_guest_base < g_nt_kernel_guest_size &&
        size <= sizeof(uint64_t)) {
        uint64_t value = 0;
        memcpy(&value, host_ptr, size);
        record_nt_environment_access(guest_address, (unsigned)size,
                                     is_read, is_store, value);
    }
}


int register_mock_nt_kernel(void) {
    const char* enabled = getenv("LWK_MOCK_NTOSKRNL");
    if (!enabled || !*enabled) return 0;
    const size_t image_size = (size_t)g_nt_kernel_guest_size;
    /* The modeled GS lock field lives at the observed ntoskrnl RVA; the
     * synthetic module must logically cover it even though only image_size
     * bytes are backed, otherwise the module-provenance probe fails. */
    size_t module_size = image_size;
    {
        uint64_t gs_field_end = g_nt_gs_lock_field_rva + 0x1000;
        if (module_size < gs_field_end) module_size = (size_t)gs_field_end;
    }
    g_nt_mock_backing = mmap(NULL, image_size, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_nt_mock_backing == MAP_FAILED) {
        g_nt_mock_backing = NULL;
        fprintf(stderr, "[NT_KERNEL_MOCK] backing map failed (%s)\n",
                strerror(errno));
        return -1;
    }
    memset(g_nt_mock_backing, 0, image_size);
    DOS_HEADER* dos = (DOS_HEADER*)g_nt_mock_backing;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = LWK_SYNTHETIC_NT_E_LFANEW;
    g_nt_e_lfanew_offset = dos->e_lfanew;
    NT_HEADERS64* nt = (NT_HEADERS64*)((uint8_t*)g_nt_mock_backing +
                                       LWK_SYNTHETIC_NT_E_LFANEW);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = 0x8664;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.ImageBase = g_nt_kernel_guest_base;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[0].VirtualAddress = 0x134000;
    nt->OptionalHeader.SizeOfImage = (uint32_t)module_size;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.Subsystem = 1;
    /* The first consumers of the observed export directory read these two
     * RVAs before walking the function/name tables. NumberOfNames is read
     * later at ExportDirectory+0x18 and is copied from the Windows trace. */
    uint8_t* export_directory = (uint8_t*)g_nt_mock_backing + 0x134000;
    *(uint32_t*)(export_directory + 0x18) = 0xBFE;
    *(uint32_t*)(export_directory + 0x1C) = 0x134028;
    *(uint32_t*)(export_directory + 0x20) = 0x13707C;
    uint64_t generation = 0;
    /* The import namespace occupies the first 0x80000 bytes after the
     * synthetic base; leave those individual code-map entries authoritative. */
    int header_rc = lwk_address_space_register(
        g_nt_kernel_guest_base, g_nt_mock_backing, 0x100,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    /* Keep the NT headers normally addressable. Import stubs occupy isolated
     * one-byte slots at +0x100, +0x200, ...; this gap contains e_lfanew. */
    int nt_headers_rc = lwk_address_space_register(
        g_nt_kernel_guest_base + 0x101,
        (uint8_t*)g_nt_mock_backing + 0x101, 0xFF,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    int body_rc = lwk_address_space_register(
        g_nt_kernel_guest_base + 0x80000,
        (uint8_t*)g_nt_mock_backing + 0x80000, image_size - 0x80000,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    if (header_rc != 0 || nt_headers_rc != 0 || body_rc != 0) {
        munmap(g_nt_mock_backing, image_size);
        g_nt_mock_backing = NULL;
        fprintf(stderr, "[NT_KERNEL_MOCK] guest registration failed"
                        " header=%d nt_headers=%d body=%d\n",
                header_rc, nt_headers_rc, body_rc);
        return -1;
    }
    g_nt_kernel_guest_size = image_size;
    (void)lwk_guest_module_register("ntoskrnl.exe", g_nt_kernel_guest_base,
                                    module_size);
    fprintf(stderr, "[NT_KERNEL_MOCK] guest=0x%016" PRIX64
                    " host=%p SizeOfImage=0x%zX SizeOfHeaders=0x400\n",
            g_nt_kernel_guest_base, g_nt_mock_backing, module_size);
    return 1;
}


/* The observed run has no .riot0 stores. Keep the missing loader/environment
 * input explicit and opt-in rather than silently manufacturing it. */
void apply_continuation_base_model(void) {
    const char* value = getenv("LWK_MUT_CONT_BASE");
    if (!value || !*value) return;

    uint64_t base = strtoull(value, NULL, 0);
    uintptr_t address = TARGET_VA(continuation_base_rva);
    memcpy((void*)address, &base, sizeof(base));
    fprintf(stderr, "[CONT_BASE_MODEL] context=0x%016" PRIXPTR
                    " base=0x%016" PRIX64 " source=LWK_MUT_CONT_BASE\n",
            TARGET_VA(continuation_context_rva), base);
}

#endif /* !_WIN32 */

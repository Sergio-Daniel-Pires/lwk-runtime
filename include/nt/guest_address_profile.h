#ifndef LWK_GUEST_ADDRESS_PROFILE_H
#define LWK_GUEST_ADDRESS_PROFILE_H

#include <stddef.h>


#include <stdint.h>

/* Defaults for the Windows AMD64 guest namespace. Every runtime/harness use
 * can override these through its profile/environment; keep ABI constants here
 * rather than duplicating literals across subsystems. */
#define LWK_DEFAULT_NT_GUEST_BASE UINT64_C(0xFFFFF80010000000)
#define LWK_DEFAULT_KPCR_GUEST_BASE UINT64_C(0xFFFFF80000000000)
#define LWK_DEFAULT_IMPORT_GUEST_BASE UINT64_C(0xFFFFF80010000000)
#define LWK_DEFAULT_IMPORT_DATA_GUEST_BASE UINT64_C(0xFFFFF80011000000)
#define LWK_IMPORT_DATA_GUEST_OFFSET UINT64_C(0x01000000)
#define LWK_IMAGE_IMPORT_NAMESPACE_OFFSET UINT64_C(0x1F000000)
#define LWK_IMAGE_IMPORT_DATA_OFFSET UINT64_C(0x10000000)

/* Build/profile defaults for the currently selected ntoskrnl image. */
#define LWK_DEFAULT_NT_MM_PHYSICAL_MEMORY_BLOCK_RVA UINT64_C(0x00FC0CB0)
/* nt!NonPagedPoolLock in the pinned image-mode kernel
 * (cache key 71be168d..., md5 e42eb072...).  Kernemul resolves the same symbol
 * from the PDB at RVA 0xFCA5C8; the KPCR.LockArray entry, however, points at
 * the KSPIN_LOCK_QUEUE that *contains* that lock: the guest executes
 * 'mov rcx,[lock_array+0x68]; add rcx,8', so the entry must be the queue at
 * 0xFCA5C0 for the guest to reach the lock at 0xFCA5C8 (Kernemul's stored
 * value).  With the entry at 0xFCA5C8 the guest reached 0xFCA5D0 and every
 * lock-derived VM slot differed by 8.  Override with LWK_NT_GS_FIELD_RVA when
 * pinning a different kernel. */
#define LWK_DEFAULT_NT_GS_LOCK_FIELD_RVA UINT64_C(0x00FCA5C0)
#define LWK_DEFAULT_NT_KPCR_ARENA_PROBE_OFFSET UINT64_C(0x3008)

/* Synthetic model dimensions/layout, not claimed to describe a real PE. */
#define LWK_SYNTHETIC_NT_IMAGE_SIZE UINT64_C(0x00200000)
#define LWK_SYNTHETIC_NT_E_LFANEW UINT32_C(0x118)


/* Runtime module API shared with the rest of the harness. */
extern uint64_t g_nt_kernel_guest_size;
int initialize_guest_address_profile(void);
void record_nt_environment_access(uint64_t ea, unsigned width, int is_read, int is_store, uint64_t value);
void lwk_test_guest_memory_milestone(uint64_t guest_address, size_t size, int access, const void* host_ptr);
int register_mock_nt_kernel(void);
void apply_continuation_base_model(void);
extern uint64_t g_nt_gs_lock_field_rva;
extern uint32_t g_nt_e_lfanew_offset;
extern uint64_t g_nt_image_logged_rvas[20];
extern unsigned g_nt_image_logged_count;
extern uint64_t g_mm_physical_memory_block_slot;

#endif

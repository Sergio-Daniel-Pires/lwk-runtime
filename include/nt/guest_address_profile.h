#ifndef LWK_GUEST_ADDRESS_PROFILE_H
#define LWK_GUEST_ADDRESS_PROFILE_H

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
#define LWK_DEFAULT_NT_GS_LOCK_FIELD_RVA UINT64_C(0x00D23880)
#define LWK_DEFAULT_NT_KPCR_ARENA_PROBE_OFFSET UINT64_C(0x3008)

/* Synthetic model dimensions/layout, not claimed to describe a real PE. */
#define LWK_SYNTHETIC_NT_IMAGE_SIZE UINT64_C(0x00200000)
#define LWK_SYNTHETIC_NT_E_LFANEW UINT32_C(0x118)

#endif

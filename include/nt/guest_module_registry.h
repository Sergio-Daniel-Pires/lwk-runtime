#ifndef NT_GUEST_MODULE_REGISTRY_H
#define NT_GUEST_MODULE_REGISTRY_H

#include <stdint.h>
#include <stddef.h>

#include "pe/pe_loader.h"

struct _PE_IMAGE;

#define LWK_MODULE_NAME_MAX 64

typedef struct _LWK_MODULE {
    char name[LWK_MODULE_NAME_MAX];
    uint64_t guest_base;
    uint64_t guest_size;
    uint64_t entry_guest_va;
    uint64_t driver_section_guest_va;
    const struct _PE_IMAGE* image;
} LWK_MODULE;

void lwk_guest_module_registry_reset(void);
int lwk_guest_module_register(const char* name, uint64_t guest_base,
                              uint64_t guest_size);
uint64_t lwk_guest_module_find_base(uint64_t guest_pc);
int lwk_guest_module_register_image(const char* name,
                                    const struct _PE_IMAGE* image);
int lwk_guest_module_find_export(const char* module_name, const char* symbol,
                                 uint64_t* guest_va);

/* Distinguishes the outcomes a loader must not conflate:
 *   0  module exists and the export was found (out->status == FOUND)
 *   1  module exists, export is a forwarder (out->forwarder holds the target)
 *  -1  module exists, no such export (or a free ordinal slot)
 *  -2  no module with that name is registered
 *  -3  module registered without an image, or a malformed export directory
 */
int lwk_guest_module_lookup_export(const char* module_name, const char* symbol,
                                   uint16_t ordinal, int by_ordinal,
                                   PE_EXPORT_RESULT* out);
int lwk_guest_module_bind_export(const char* module_name, const char* symbol,
                                  void* host_target);
int lwk_guest_module_bind_internal_rva(const char* module_name, const char* symbol,
                                       uint64_t rva, void* host_target);
void* lwk_guest_module_resolve_binding(uint64_t guest_va);
size_t lwk_guest_module_count(void);
int lwk_guest_module_get(size_t index, LWK_MODULE* out);
int lwk_guest_module_find(const char* name, LWK_MODULE* out);
int lwk_guest_module_set_driver_section(const char* name, uint64_t guest_va);

#endif

#ifndef NT_GUEST_MODULE_REGISTRY_H
#define NT_GUEST_MODULE_REGISTRY_H

#include <stdint.h>

void lwk_guest_module_registry_reset(void);
int lwk_guest_module_register(const char* name, uint64_t guest_base,
                              uint64_t guest_size);
uint64_t lwk_guest_module_find_base(uint64_t guest_pc);

#endif

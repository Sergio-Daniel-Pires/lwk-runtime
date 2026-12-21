#ifndef LWK_PAGE_TABLE_H
#define LWK_PAGE_TABLE_H

#include "runtime/physical_memory.h"
#include <stddef.h>
#include <stdint.h>

#define LWK_PAGE_TABLE_PAGE_SIZE UINT64_C(0x1000)
#define LWK_PAGE_TABLE_SELF_MAP_DEFAULT_INDEX 0x1EDu
#define LWK_PAGE_TABLE_SYSTEM_RANGE_START UINT64_C(0xFFFF800000000000)
#define LWK_PAGE_TABLE_PTE_BASE_DEFAULT UINT64_C(0xFFFFF68000000000)

/* A modeled 4-level x86-64 address space for kernel page-table reads and
 * physical-address queries.  Page-table pages are synthesized from the live
 * guest memory registry; data frames are assigned deterministically inside
 * the configured physical-memory runs. */
void lwk_page_table_reset(void);
int lwk_page_table_configure_physical_memory(const LWK_PHYSICAL_RUN* runs,
                                             uint32_t run_count);
int lwk_page_table_set_self_map_index(uint32_t index);
uint32_t lwk_page_table_self_map_index(void);
uint64_t lwk_page_table_pte_base(void);
uint64_t lwk_page_table_pte_address(uint64_t address);
int lwk_page_table_set_cr3(uint64_t cr3);
uint64_t lwk_page_table_current_cr3(void);

int lwk_page_table_translate(uint64_t directory_base, uint64_t address,
                             uint64_t* physical_out);
int lwk_page_table_translate_current(uint64_t address, uint64_t* physical_out);
int lwk_page_table_is_mapped(uint64_t directory_base, uint64_t address);
int lwk_page_table_virtual_read(uint64_t cr3, uint64_t address, void* out,
                                size_t length);
int lwk_page_table_virtual_write(uint64_t cr3, uint64_t address,
                                 const void* in, size_t length);
int lwk_page_table_read_physical(uint64_t address, void* out, size_t length);
int lwk_page_table_write_physical(uint64_t address, const void* in,
                                  size_t length);
int lwk_page_table_virtual_for_physical(uint64_t physical, uint64_t* out);
const char* lwk_page_table_last_error(void);

#endif

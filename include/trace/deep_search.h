#ifndef LWK_TRACE_DEEP_SEARCH_H
#define LWK_TRACE_DEEP_SEARCH_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/trace/deep_search.c (exported across translation units). */
extern int g_df_enabled;
void deep_search_root_start(uintptr_t entry, greg_t* raw);
void deep_search_on_retired(uintptr_t from, const GPR_SNAPSHOT* pre,
                            uintptr_t to, const GPR_SNAPSHOT* post,
                            greg_t* raw);
void deep_search_after_resume(greg_t* raw);
void deep_search_finish(void);
void deep_search_setup(void);

/* Unicorn backend: transfer-only Deep Search (UC_HOOK_BLOCK boundaries).
 * Marks call/ret/jcc/jmp transitions instead of single-stepping every
 * instruction.  The tree and [DEEP_*] log format stay identical. */
void deep_search_unicorn_start(uintptr_t entry);
void deep_search_unicorn_on_block_edge(uintptr_t from, uintptr_t to,
                                       const GPR_SNAPSHOT* post,
                                       int from_valid);
int deep_search_is_done(void);

#endif /* LWK_TRACE_DEEP_SEARCH_H */

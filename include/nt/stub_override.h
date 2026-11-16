#ifndef LWK_STUB_OVERRIDE_H
#define LWK_STUB_OVERRIDE_H

/*
 * Generic stub return overrides.
 *
 *   LWK_STUB_OVERRIDE="ZwOpenKey:0xC0000034;BCryptVerifySignature:0"
 *
 * One table instead of one dedicated environment variable per stub.  Entries
 * are `name:value` separated by `;`.  Values are parsed with strtoull(value,
 * NULL, 0), so decimal and `0x` hexadecimal both work.  The table is read once
 * (lazily) from the environment; every stub that consults it is then
 * overridable from the same variable.
 *
 * A stub opts in with a single line at its return path:
 *
 *     return lwk_stub_override_status("ZwOpenKey", STATUS_OBJECT_NAME_NOT_FOUND);
 *
 * Keep the existing per-stub variables working: the table is applied *after*
 * them, i.e. it wins.
 */

#include <stddef.h>
#include <stdint.h>

#include "nt/ntdef.h"

#define LWK_STUB_OVERRIDE_MAX 64
#define LWK_STUB_OVERRIDE_NAME_MAX 64

/* Parse/refresh the table.  Passing NULL re-reads LWK_STUB_OVERRIDE. */
void lwk_stub_override_configure(const char* spec);

/* Returns 1 and stores the value when `name` has an override. */
int lwk_stub_override_u64(const char* name, uint64_t* value);

/* Returns the override as NTSTATUS when present, otherwise `fallback`. */
NTSTATUS lwk_stub_override_status(const char* name, NTSTATUS fallback);

size_t lwk_stub_override_count(void);
const char* lwk_stub_override_name_at(size_t index);
uint64_t lwk_stub_override_value_at(size_t index);

/* Clears the table (tests). */
void lwk_stub_override_reset(void);

#endif

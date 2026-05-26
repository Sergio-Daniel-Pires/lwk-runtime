#ifndef NT_STRUCTURED_LOG_H
#define NT_STRUCTURED_LOG_H

#include <stdint.h>
#include <stddef.h>

/*
 * Structured logging (JSONL) for cross-platform diffs.
 *
 * Enable with: LWK_TRACE_STRUCTURED=1
 *
 * This is intentionally tiny: emit one JSON object per line to stderr.
 */

#ifdef __cplusplus
extern "C" {
#endif

int  lwk_structured_enabled(void);

/*
 * Emit a JSONL line for an event.
 * - event: required event name.
 * - json_kv: optional additional fields WITHOUT surrounding braces.
 *   Example: "\"status\":\"0xC0000005\",\"rip\":\"0x...\""
 */
void lwk_structured_emit(const char* event, const char* json_kv);

#ifdef __cplusplus
}
#endif

#endif

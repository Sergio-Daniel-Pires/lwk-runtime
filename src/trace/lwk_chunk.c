#include "trace/lwk_chunk.h"
#include "runtime/address_space.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* LWK_WRITE_RIP=<file>: log the writer RIP of every recorded store, so a value
 * that reaches a spill slot can be attributed to the instruction that produced
 * it.  Separate from the chunk stream: the digest must not depend on it. */
static FILE* g_write_rip_stream;
static uint64_t g_write_rip_count;
static uint64_t g_write_rip_cap;
static uint64_t g_write_rip_rip;

void lwk_chunk_set_write_rip(uint64_t rip) { g_write_rip_rip = rip; }


#define CHUNK_FNV_OFFSET UINT64_C(0xCBF29CE484222325)
#define CHUNK_FNV_PRIME  UINT64_C(0x100000001B3)

#define CHUNK_MAX_WATCH 16
#define CHUNK_MAX_MBA 16
#define CHUNK_MAX_CPU_RANGES 4
#define CHUNK_MAX_CPU_RULES 16

/* cpu_sym64 value classes.  Deliberately NOT the CTRL target classes: this
 * classifier is a property of one register value, not of a transfer target. */
#define CHUNK_CPU_SCALAR 0
#define CHUNK_CPU_MODULE 1
#define CHUNK_CPU_STACK  2
#define CHUNK_CPU_POOL   3

/* Same architectural subset the boundary record already compares; TF/DF/RF
 * are tracer- or runtime-owned and are not part of guest state equality. */
#define CHUNK_CPU_FLAGS_MASK UINT64_C(0xCD5)
#define CHUNK_MAX_WRITE_LOG 256
#define CHUNK_DEFAULT_WRITE_LOG 0
#define CHUNK_MAX_CTRL_LOG 64
#define CHUNK_DEFAULT_CTRL_LOG 16

/* CTRL_TARGETS target classes; the C/++ emitters and chunk_domains.py agree. */
#define CHUNK_CTRL_IMAGE  0
#define CHUNK_CTRL_STACK  1
#define CHUNK_CTRL_POOL   2
#define CHUNK_CTRL_THUNK  3
#define CHUNK_CTRL_UNREAD 4

typedef struct {
    uint64_t base;
    uint64_t size;
} LWK_CHUNK_RANGE;

typedef struct {
    char name[32];
    uint64_t address;
    uint32_t size;
} LWK_CHUNK_WATCH;

typedef struct {
    char name[32];
    uint64_t rva;
    uint8_t reg;
    int seen;
    uint64_t value;
} LWK_CHUNK_MBA;

/* One decoded guest store, kept only when the ordered log is enabled. */
typedef struct {
    uint64_t insn_seq;
    uint64_t ea;
    uint64_t value;
    uint8_t width;
} LWK_CHUNK_WRITE;

typedef struct {
    uint64_t ea;
    uint64_t value;
    uint8_t width;
} LWK_CHUNK_STORE;

/* One ordered cpu_sym64 classification rule.  The first match wins; values
 * that match no rule are SCALAR.  ``payload_mode`` is 0 to hash the offset
 * inside the region and 1 to hash zero (the address is not guest state).
 * Rules come from LWK_CHUNK_REGION_RULES ("kind:base:size:mode;...") and from
 * the legacy LWK_CHUNK_STACK/LWK_CHUNK_POOL sugar, so a new edge case is a new
 * line of data, not a rebuild of the classifier's semantics. */
typedef struct {
    uint8_t kind;
    uint8_t payload_mode;
    uint64_t base;
    uint64_t size;
} LWK_CHUNK_CPU_RULE;

/* One decoded indirect control transfer, kept only when CTRL is enabled. */
typedef struct {
    uint64_t ordinal;
    uint64_t rip_rva;
    uint64_t target;
    uint8_t target_class;
} LWK_CHUNK_CTRL;

typedef struct {
    int initialized;
    int active;
    int header_written;
    int started;
    int last_was_boundary;
    FILE* stream;
    char kind[16];
    char module[128];
    char ignore_text[128];
    uint64_t every;
    uint64_t blocks_per_chunk;
    uint64_t image_size;
    uint64_t base;
    uint64_t first_seq;
    uint64_t last_seq;
    uint64_t first_rva;
    uint64_t last_rva;
    uint64_t flow;
    uint64_t steps;
    uint64_t blocks;
    uint64_t index;
    uint64_t sequence;
    LWK_CHUNK_WATCH watch[CHUNK_MAX_WATCH];
    int watch_count;
    LWK_CHUNK_MBA mba[CHUNK_MAX_MBA];
    int mba_count;
    int ignore[256];
    int writes_enabled;
    uint64_t writes_hash;
    uint64_t writes_count;
    uint64_t writes_skipped;
    uint64_t writes_block;
    uint64_t write_log_cap;
    uint64_t write_log_count;
    int write_log_truncated;
    LWK_CHUNK_WRITE write_log[CHUNK_MAX_WRITE_LOG];
    int ctrl_enabled;
    uint64_t ctrl_hash;
    uint64_t ctrl_count;
    uint64_t ctrl_skipped;
    uint64_t ctrl_log_cap;
    uint64_t ctrl_log_count;
    int ctrl_log_truncated;
    LWK_CHUNK_CTRL ctrl_log[CHUNK_MAX_CTRL_LOG];
    LWK_CHUNK_RANGE ctrl_stack;
    LWK_CHUNK_RANGE ctrl_thunk;
    LWK_CHUNK_RANGE ctrl_pool;
    int cpu_enabled;
    uint64_t cpu_raw_hash;
    uint64_t cpu_sym_hash;
    uint64_t writes_sym_hash;
    LWK_CHUNK_RANGE cpu_stack[CHUNK_MAX_CPU_RANGES];
    int cpu_stack_count;
    LWK_CHUNK_RANGE cpu_pool[CHUNK_MAX_CPU_RANGES];
    int cpu_pool_count;
    LWK_CHUNK_CPU_RULE cpu_rules[CHUNK_MAX_CPU_RULES];
    int cpu_rule_count;
} LWK_CHUNK_STATE;

static LWK_CHUNK_STATE g_chunk;

static void load_cpu_rules(void);
static void cpu_classify(uint64_t value, uint8_t* cls, uint64_t* payload);
static uint64_t writes_sym_update(uint64_t hash, uint64_t ea,
                                  uint64_t value, uint8_t width);
static void run_cpu_probe(const char* text);

static uint64_t parse_u64(const char* value, uint64_t fallback) {
    if (!value || !*value) return fallback;
    char* end = NULL;
    unsigned long long parsed = strtoull(value, &end, 0);
    return end == value ? fallback : (uint64_t)parsed;
}

static void parse_ignore(const char* text) {
    memset(g_chunk.ignore, 0, sizeof(g_chunk.ignore));
    if (!text || !*text) return;
    snprintf(g_chunk.ignore_text, sizeof(g_chunk.ignore_text), "%s", text);
    const char* cursor = text;
    while (*cursor) {
        char* end = NULL;
        unsigned long value = strtoul(cursor, &end, 16);
        if (end == cursor) break;
        if (value < 256) g_chunk.ignore[value] = 1;
        cursor = end;
        while (*cursor == ',' || isspace((unsigned char)*cursor)) ++cursor;
    }
}

static void parse_watch(const char* text) {
    if (!text || !*text) return;
    char copy[512];
    snprintf(copy, sizeof(copy), "%s", text);
    char* save = NULL;
    for (char* item = strtok_r(copy, ",", &save);
         item && g_chunk.watch_count < CHUNK_MAX_WATCH;
         item = strtok_r(NULL, ",", &save)) {
        char* first = strchr(item, ':');
        if (!first) continue;
        *first = '\0';
        char* second = strchr(first + 1, ':');
        if (!second) continue;
        *second = '\0';
        LWK_CHUNK_WATCH* watch = &g_chunk.watch[g_chunk.watch_count];
        snprintf(watch->name, sizeof(watch->name), "%s", item);
        watch->address = strtoull(first + 1, NULL, 0);
        watch->size = (uint32_t)strtoul(second + 1, NULL, 0);
        if (watch->size == 0 || watch->size > 256) continue;
        ++g_chunk.watch_count;
    }
}

/* ``<base>:<size>`` placement range; an unset range is size 0 (never matches). */
static LWK_CHUNK_RANGE parse_range(const char* text) {
    LWK_CHUNK_RANGE range = {0, 0};
    if (!text || !*text) return range;
    const char* colon = strchr(text, ':');
    if (!colon) return range;
    range.base = strtoull(text, NULL, 0);
    range.size = strtoull(colon + 1, NULL, 0);
    return range;
}

/* ``<base>:<size>[,<base>:<size>...]`` (also accepts ``;``); returns the count
 * actually stored, capped at ``capacity``. */
static int parse_ranges(const char* text, LWK_CHUNK_RANGE* ranges,
                        int capacity) {
    int count = 0;
    if (!text || !*text) return 0;
    char copy[512];
    snprintf(copy, sizeof(copy), "%s", text);
    char* save = NULL;
    for (char* item = strtok_r(copy, ",;", &save);
         item && count < capacity;
         item = strtok_r(NULL, ",;", &save)) {
        const LWK_CHUNK_RANGE range = parse_range(item);
        if (range.size == 0) continue;
        ranges[count++] = range;
    }
    return count;
}

static void parse_mba(const char* text) {
    if (!text || !*text) return;
    char copy[512];
    snprintf(copy, sizeof(copy), "%s", text);
    char* save = NULL;
    for (char* item = strtok_r(copy, ",", &save);
         item && g_chunk.mba_count < CHUNK_MAX_MBA;
         item = strtok_r(NULL, ",", &save)) {
        char* first = strchr(item, ':');
        if (!first) continue;
        *first = '\0';
        char* second = strchr(first + 1, ':');
        if (!second) continue;
        *second = '\0';
        LWK_CHUNK_MBA* mba = &g_chunk.mba[g_chunk.mba_count];
        snprintf(mba->name, sizeof(mba->name), "%s", item);
        mba->rva = strtoull(first + 1, NULL, 0);
        mba->reg = (uint8_t)(strtoul(second + 1, NULL, 0) & 15);
        ++g_chunk.mba_count;
    }
}

static void chunk_init(void) {
    if (g_chunk.initialized) return;
    g_chunk.initialized = 1;
    memset(&g_chunk, 0, sizeof(g_chunk));
    g_chunk.initialized = 1;

    const char* path = getenv("LWK_CHUNK_OUT");
    if (!path || !*path) return;

    snprintf(g_chunk.kind, sizeof(g_chunk.kind), "%s",
             getenv("LWK_CHUNK_KIND") ? getenv("LWK_CHUNK_KIND") : "insn");
    if (strcmp(g_chunk.kind, "insn") != 0 && strcmp(g_chunk.kind, "block") != 0)
        snprintf(g_chunk.kind, sizeof(g_chunk.kind), "insn");
    snprintf(g_chunk.module, sizeof(g_chunk.module), "%s",
             getenv("LWK_CHUNK_MODULE") ? getenv("LWK_CHUNK_MODULE")
                                        : "target_driver.sys");
    g_chunk.every = parse_u64(getenv("LWK_CHUNK_EVERY"), 4096);
    g_chunk.blocks_per_chunk = parse_u64(getenv("LWK_CHUNK_BLOCKS"), 16);
    g_chunk.image_size = parse_u64(getenv("LWK_CHUNK_IMAGE_SIZE"), 0);
    g_chunk.base = parse_u64(getenv("LWK_CHUNK_BASE"), 0);
    if (g_chunk.every == 0) g_chunk.every = 4096;
    if (g_chunk.blocks_per_chunk == 0) g_chunk.blocks_per_chunk = 16;
    parse_ignore(getenv("LWK_CHUNK_IGNORE_OPCODES"));
    parse_watch(getenv("LWK_CHUNK_WATCH"));
    parse_mba(getenv("LWK_CHUNK_MBA"));
    g_chunk.writes_enabled = parse_u64(getenv("LWK_CHUNK_WRITES"), 0) != 0;
    g_chunk.write_log_cap = parse_u64(getenv("LWK_CHUNK_WRITE_LOG"),
                                      CHUNK_DEFAULT_WRITE_LOG);
    if (g_chunk.write_log_cap > CHUNK_MAX_WRITE_LOG)
        g_chunk.write_log_cap = CHUNK_MAX_WRITE_LOG;
    g_chunk.ctrl_enabled = parse_u64(getenv("LWK_CHUNK_CTRL"), 0) != 0;
    g_chunk.ctrl_log_cap = parse_u64(getenv("LWK_CHUNK_CTRL_LOG"),
                                     CHUNK_DEFAULT_CTRL_LOG);
    if (g_chunk.ctrl_log_cap > CHUNK_MAX_CTRL_LOG)
        g_chunk.ctrl_log_cap = CHUNK_MAX_CTRL_LOG;
    g_chunk.ctrl_stack = parse_range(getenv("LWK_CHUNK_CTRL_STACK"));
    g_chunk.ctrl_thunk = parse_range(getenv("LWK_CHUNK_CTRL_THUNK"));
    g_chunk.ctrl_pool = parse_range(getenv("LWK_CHUNK_CTRL_POOL"));

    /* Per-step CPU digests are on by default; the escape hatch exists only to
     * measure emitter cost and is a debug switch, not a comparison mode. */
    g_chunk.cpu_enabled = parse_u64(getenv("LWK_CHUNK_NO_CPU"), 0) == 0;
    load_cpu_rules();
    g_chunk.cpu_stack_count = parse_ranges(getenv("LWK_CHUNK_STACK"),
                                           g_chunk.cpu_stack,
                                           CHUNK_MAX_CPU_RANGES);
    g_chunk.cpu_pool_count = parse_ranges(getenv("LWK_CHUNK_POOL"),
                                          g_chunk.cpu_pool,
                                          CHUNK_MAX_CPU_RANGES);
    run_cpu_probe(getenv("LWK_CHUNK_REGION_PROBE"));

    g_chunk.stream = fopen(path, "wb");
    if (!g_chunk.stream) return;
    setvbuf(g_chunk.stream, NULL, _IOFBF, 1 << 20);
    g_chunk.active = 1;
    g_chunk.flow = CHUNK_FNV_OFFSET;
    g_chunk.writes_hash = CHUNK_FNV_OFFSET;
    g_chunk.writes_sym_hash = CHUNK_FNV_OFFSET;
    g_chunk.ctrl_hash = CHUNK_FNV_OFFSET;
    {
        const char* path = getenv("LWK_WRITE_RIP");
        if (path && *path) {
            g_write_rip_stream = fopen(path, "w");
            const char* cap = getenv("LWK_WRITE_RIP_CAP");
            g_write_rip_cap = cap && *cap ? strtoull(cap, NULL, 0) : 200000;
        }
    }
    g_chunk.cpu_raw_hash = CHUNK_FNV_OFFSET;
    g_chunk.cpu_sym_hash = CHUNK_FNV_OFFSET;
    atexit(lwk_chunk_finish);
}

static int is_boundary(const uint8_t* opcode, size_t length) {
    if (!opcode || length == 0) return 0;
    static const uint8_t prefixes[] = {
        0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67, 0xF2, 0xF3
    };
    size_t index = 0;
    while (index < length) {
        int prefix = 0;
        for (size_t p = 0; p < sizeof(prefixes); ++p)
            prefix |= opcode[index] == prefixes[p];
        if (!prefix) break;
        ++index;
    }
    if (index >= length) return 0;
    const uint8_t first = opcode[index];
    if (first == 0xE8 || first == 0xE9 || first == 0xEB ||
        first == 0xC2 || first == 0xC3 || first == 0xCA ||
        first == 0xCB || first == 0xCC || first == 0xCD ||
        first == 0xCE || first == 0xCF)
        return 1;
    if (first >= 0x70 && first <= 0x7F) return 1;
    if (first == 0x0F && index + 1 < length) {
        const uint8_t second = opcode[index + 1];
        if (second >= 0x80 && second <= 0x8F) return 1;
        if (second == 0x05 || second == 0x07 ||
            second == 0x34 || second == 0x35) return 1;
    }
    if (first == 0xFF && index + 1 < length) {
        const unsigned group = (opcode[index + 1] >> 3) & 7;
        if (group >= 2 && group <= 5) return 1;
    }
    if (index > 0) {
        if (first == 0x6C || first == 0x6D || first == 0x6E ||
            first == 0x6F || (first >= 0xA4 && first <= 0xA7) ||
            (first >= 0xAA && first <= 0xAF))
            return 1;
    }
    return 0;
}

static int is_rep_string_opcode(const uint8_t* opcode, size_t length) {
    if (!opcode || !length) return 0;
    size_t index = 0;
    int rep = 0;
    while (index < length) {
        const uint8_t byte = opcode[index];
        if (byte == 0xF2 || byte == 0xF3) {
            rep = 1;
            ++index;
        } else if (byte == 0x2E || byte == 0x36 || byte == 0x3E ||
                   byte == 0x26 || byte == 0x64 || byte == 0x65 ||
                   byte == 0x66 || byte == 0x67 ||
                   (byte >= 0x40 && byte <= 0x4F)) {
            ++index;
        } else {
            break;
        }
    }
    if (!rep || index >= length) return 0;
    const uint8_t first = opcode[index];
    return first == 0x6C || first == 0x6D || first == 0x6E || first == 0x6F ||
           (first >= 0xA4 && first <= 0xA7) ||
           (first >= 0xAA && first <= 0xAF);
}

static int opcode_ignored(const uint8_t* opcode, size_t length,
                          const int* ignore) {
    if (!opcode || !length) return 0;
    size_t index = 0;
    while (index < length) {
        const uint8_t byte = opcode[index];
        if (byte == 0x2E || byte == 0x36 || byte == 0x3E || byte == 0x26 ||
            byte == 0x64 || byte == 0x65 || byte == 0x66 || byte == 0x67 ||
            byte == 0xF2 || byte == 0xF3 ||
            (byte >= 0x40 && byte <= 0x4F))
            ++index;
        else
            break;
    }
    return index < length && ignore[opcode[index]];
}

static uint64_t fnv_step(uint64_t hash, uint64_t rva,
                         const uint8_t* opcode, size_t length) {
    for (unsigned i = 0; i < 8; ++i) {
        hash ^= (rva >> (i * 8)) & 0xFF;
        hash *= CHUNK_FNV_PRIME;
    }
    hash ^= (uint64_t)length & 0xFF;
    hash *= CHUNK_FNV_PRIME;
    for (size_t i = 0; i < length; ++i) {
        hash ^= opcode[i];
        hash *= CHUNK_FNV_PRIME;
    }
    return hash;
}

/* ---------------------------------------------------------------------------
 * Ordered writes (CV4 H_WRITES).
 *
 * The decoder is a mirror of lwk-tools/chunk_domains.py:decode_store, which is
 * what the unit tests exercise.  Return values:
 *    1  a store was decoded
 *    0  not one of the handled store forms
 *   -1  a handled store form whose effective address cannot be decoded
 * ------------------------------------------------------------------------- */

static int read_signed(const uint8_t* data, size_t length, size_t* index,
                       size_t size, int64_t* out) {
    if (*index + size > length) return 0;
    uint64_t value = 0;
    for (size_t i = 0; i < size; ++i) value |= (uint64_t)data[*index + i] << (8 * i);
    if (size < 8 && (value & (UINT64_C(1) << (size * 8 - 1))))
        value |= ~UINT64_C(0) << (size * 8);
    *out = (int64_t)value;
    *index += size;
    return 1;
}

/* Decode ModRM/SIB/disp into a guest effective address.  ``imm_size`` only
 * matters for a RIP-relative operand: the displacement is relative to the end
 * of the instruction. */
static int read_modrm_ea(const uint8_t* data, size_t length, size_t* index,
                         const uint64_t gprs[16], int rex_b, int rex_x,
                         int addr32, uint64_t rip, size_t imm_size,
                         uint64_t* ea) {
    if (*index >= length) return -1;
    const uint8_t modrm = data[(*index)++];
    const unsigned mod = modrm >> 6;
    const unsigned rm = modrm & 7;
    if (mod == 3) return 0; /* register destination: not a store */

    const uint64_t mask = addr32 ? UINT64_C(0xFFFFFFFF) : ~UINT64_C(0);
    uint64_t address = 0;
    int has_base = 0, has_index = 0, rip_relative = 0;
    uint64_t base_value = 0, index_value = 0;
    unsigned scale = 1;

    if (rm == 4) {
        if (*index >= length) return -1;
        const uint8_t sib = data[(*index)++];
        scale = 1u << (sib >> 6);
        const unsigned index_low = (sib >> 3) & 7;
        if (index_low != 4 || rex_x) {
            has_index = 1;
            index_value = gprs[(index_low + (unsigned)rex_x) & 15] & mask;
        }
        const unsigned base_low = sib & 7;
        if (mod == 0 && base_low == 5) {
            int64_t disp = 0;
            if (!read_signed(data, length, index, 4, &disp)) return -1;
            address += (uint64_t)disp;
        } else {
            has_base = 1;
            base_value = gprs[(base_low + (unsigned)rex_b) & 15] & mask;
        }
    } else if (mod == 0 && rm == 5) {
        int64_t disp = 0;
        if (!read_signed(data, length, index, 4, &disp)) return -1;
        if (addr32) {
            address += (uint64_t)disp & UINT64_C(0xFFFFFFFF);
        } else {
            rip_relative = 1;
            address += (uint64_t)disp;
        }
    } else {
        has_base = 1;
        base_value = gprs[(rm + (unsigned)rex_b) & 15] & mask;
    }

    if (mod == 1) {
        int64_t disp = 0;
        if (!read_signed(data, length, index, 1, &disp)) return -1;
        address += (uint64_t)disp;
    } else if (mod == 2) {
        int64_t disp = 0;
        if (!read_signed(data, length, index, 4, &disp)) return -1;
        address += (uint64_t)disp;
    }

    if (has_base) address += base_value;
    if (has_index) address += index_value * scale;
    if (rip_relative) address += rip + (uint64_t)*index + imm_size;
    *ea = address & mask;
    return 1;
}

static int decode_store(const uint8_t* opcode, size_t length, uint64_t rip,
                        const uint64_t gprs[16], LWK_CHUNK_STORE* store) {
    if (!opcode || !gprs || length == 0) return 0;
    size_t index = 0;
    unsigned rex = 0;
    int operand16 = 0, addr32 = 0;
    while (index < length) {
        const uint8_t byte = opcode[index];
        if (byte == 0x2E || byte == 0x36 || byte == 0x3E || byte == 0x26 ||
            byte == 0x64 || byte == 0x65 || byte == 0x66 || byte == 0x67 ||
            byte == 0xF0 || byte == 0xF2 || byte == 0xF3) {
            if (byte == 0x66) operand16 = 1;
            if (byte == 0x67) addr32 = 1;
            ++index;
            continue;
        }
        if (byte >= 0x40 && byte <= 0x4F) {
            rex = byte;
            ++index;
            continue;
        }
        break;
    }
    if (index >= length) return 0;
    const uint8_t op = opcode[index++];
    const int rex_w = (rex & 0x08) != 0;
    const int rex_r = (rex & 0x04) ? 8 : 0;
    const int rex_x = (rex & 0x02) ? 8 : 0;
    const int rex_b = (rex & 0x01) ? 8 : 0;

    if (op >= 0x50 && op <= 0x57) {
        const unsigned bits = operand16 ? 2 : 8;
        const unsigned reg = (op - 0x50) + (unsigned)rex_b;
        store->width = (uint8_t)bits;
        store->value = gprs[reg & 15] & (bits == 2 ? UINT64_C(0xFFFF)
                                                  : ~UINT64_C(0));
        store->ea = gprs[4] - bits;
        return 1;
    }
    if (op == 0xE8) {
        if (operand16) return -1; /* rel16 call: not modelled */
        store->width = 8;
        store->ea = gprs[4] - 8;
        store->value = rip + (uint64_t)index + 4;
        return 1;
    }
    if (op != 0x88 && op != 0x89 && op != 0xC7) return 0;
    if (index >= length) return -1;
    const uint8_t modrm = opcode[index];
    const unsigned group = (modrm >> 3) & 7;
    if (op == 0xC7 && group != 0) return 0; /* only /0 is mov r/m, imm32 */
    const unsigned bits = op == 0x88 ? 1u : (rex_w ? 8u : (operand16 ? 2u : 4u));
    const size_t imm_size = op == 0xC7 ? (operand16 ? 2u : 4u) : 0;
    uint64_t ea = 0;
    const int decoded = read_modrm_ea(opcode, length, &index, gprs, rex_b,
                                      rex_x, addr32, rip, imm_size, &ea);
    if (decoded <= 0) return decoded;
    store->ea = ea;
    store->width = (uint8_t)bits;
    if (op == 0xC7) {
        int64_t immediate = 0;
        if (!read_signed(opcode, length, &index, imm_size, &immediate))
            return -1;
        const uint64_t mask = bits == 8 ? ~UINT64_C(0)
                            : ((UINT64_C(1) << (bits * 8)) - 1);
        store->value = (uint64_t)immediate & mask;
        return 1;
    }
    const unsigned source = (group + (unsigned)rex_r) & 15;
    const uint64_t mask = bits == 8 ? ~UINT64_C(0)
                         : ((UINT64_C(1) << (bits * 8)) - 1);
    store->value = gprs[source] & mask;
    return 1;
}

/* Effective address token: RVA inside the module image, else the raw EA. */
static uint64_t write_ea_token(uint64_t ea) {
    if (g_chunk.base && g_chunk.image_size) {
        const uint64_t rva = ea - g_chunk.base;
        if (rva < g_chunk.image_size) return rva;
    }
    return ea;
}

static uint64_t writes_hash_update(uint64_t hash, uint64_t ea,
                                   uint64_t value, uint8_t width) {
    uint8_t bytes[17];
    for (unsigned i = 0; i < 8; ++i) bytes[i] = (uint8_t)(ea >> (i * 8));
    bytes[8] = width;
    for (unsigned i = 0; i < 8; ++i) bytes[9 + i] = (uint8_t)(value >> (i * 8));
    for (unsigned i = 0; i < sizeof(bytes); ++i) {
        hash ^= bytes[i];
        hash *= CHUNK_FNV_PRIME;
    }
    return hash;
}

/* rep movs/stos write memory without a ModRM store, so decode_store cannot see
 * them and the write log silently misses them.  Record the destination range
 * as a block entry (width 0, value = bytes copied) so the log cannot lie. */
static int decode_block_copy(const uint8_t* opcode, size_t length,
                             const uint64_t gprs[16], uint64_t* ea,
                             uint64_t* bytes) {
    size_t i = 0;
    int rep = 0, rex_w = 0;
    while (i < length) {
        const uint8_t b = opcode[i];
        if (b == 0xF3) { rep = 1; ++i; }
        else if (b == 0x66 || b == 0x67 || b == 0x2E || b == 0x36 ||
                 b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) ++i;
        else if (b >= 0x40 && b <= 0x4F) { if (b & 8) rex_w = 1; ++i; }
        else break;
    }
    if (!rep || i >= length) return 0;
    const uint8_t op = opcode[i];
    uint64_t size;
    if (op == 0xA4 || op == 0xAA) size = 1;          /* movsb / stosb */
    else if (op == 0xA5 || op == 0xAB) size = rex_w ? 8 : 4;
    else return 0;
    const uint64_t count = gprs[1];                  /* rcx */
    if (!count) return 0;
    *ea = gprs[7];                                   /* rdi */
    *bytes = count * size;
    return 1;
}

/* Stores that decode_store does not model: SSE register->memory moves, push
 * [mem] and pop [mem].  The value being written lives in an XMM register or in
 * memory, so it is recorded as opaque (real EA and width, value 0).  Both
 * emitters do the same, so the digest still compares where, how wide and in
 * what order each unmodelled store went without pretending to know its bytes. */
static int decode_other_store(const uint8_t* opcode, size_t length,
                              const uint64_t gprs[16], uint64_t rip,
                              LWK_CHUNK_STORE* store) {
    if (!opcode || !gprs || !length) return 0;
    size_t index = 0;
    unsigned rex = 0;
    int addr32 = 0, prefix_f2 = 0, prefix_f3 = 0;
    while (index < length) {
        const uint8_t byte = opcode[index];
        if (byte == 0x2E || byte == 0x36 || byte == 0x3E || byte == 0x26 ||
            byte == 0x64 || byte == 0x65 || byte == 0x66 || byte == 0x67 ||
            byte == 0xF0 || byte == 0xF2 || byte == 0xF3) {
            if (byte == 0x67) addr32 = 1;
            if (byte == 0xF2) prefix_f2 = 1;
            if (byte == 0xF3) prefix_f3 = 1;
            ++index;
            continue;
        }
        if (byte >= 0x40 && byte <= 0x4F) {
            rex = byte;
            ++index;
            continue;
        }
        break;
    }
    if (index >= length) return 0;
    const uint8_t op = opcode[index++];
    const int rex_b = (rex & 0x01) ? 8 : 0;
    const int rex_x = (rex & 0x02) ? 8 : 0;

    if (op == 0x0F) {                       /* SSE store */
        if (index >= length) return 0;
        const uint8_t op2 = opcode[index++];
        uint8_t width;
        switch (op2) {
            case 0x11: width = prefix_f3 ? 4 : (prefix_f2 ? 8 : 16); break;
            case 0x13: case 0x17: case 0xD6: width = 8; break;
            case 0x29: case 0x7F: width = 16; break;
            default: return 0;
        }
        uint64_t ea = 0;
        const int decoded = read_modrm_ea(opcode, length, &index, gprs, rex_b,
                                          rex_x, addr32, rip, 0, &ea);
        if (decoded <= 0) return decoded;
        store->ea = ea;
        store->width = width;
        store->value = 0;
        return 1;
    }

    if (op == 0xFF || op == 0x8F) {         /* push r/m64, pop r/m64 */
        if (index >= length) return 0;
        const uint8_t modrm = opcode[index];
        const unsigned group = (modrm >> 3) & 7;
        const unsigned mod = modrm >> 6;
        if (op == 0xFF && group != 6) return 0;
        if (op == 0x8F && group != 0) return 0;
        if (mod == 3) {
            if (op != 0xFF) return 0;       /* pop reg: no store */
            const unsigned reg = (modrm & 7) + (unsigned)rex_b;
            store->ea = gprs[4] - 8;
            store->width = 8;
            store->value = gprs[reg & 15];
            return 1;
        }
        uint64_t ea = 0;
        const int decoded = read_modrm_ea(opcode, length, &index, gprs, rex_b,
                                          rex_x, addr32, rip, 0, &ea);
        if (decoded <= 0) return decoded;
        store->ea = (op == 0x8F) ? ea : gprs[4] - 8;
        store->width = 8;
        store->value = 0;
        return 1;
    }
    return 0;
}

static void record_block_write(uint64_t ea, uint64_t bytes, uint64_t insn_seq) {
    ++g_chunk.writes_block;
    if (!g_chunk.write_log_cap) return;
    if (g_chunk.write_log_count < g_chunk.write_log_cap) {
        LWK_CHUNK_WRITE* entry = &g_chunk.write_log[g_chunk.write_log_count++];
        entry->insn_seq = insn_seq;
        entry->ea = ea;
        entry->value = bytes;
        entry->width = 0;
    } else {
        g_chunk.write_log_truncated = 1;
    }
}

static void record_write(const LWK_CHUNK_STORE* store, uint64_t insn_seq) {
    if (g_write_rip_stream && g_write_rip_count < g_write_rip_cap) {
        ++g_write_rip_count;
        fprintf(g_write_rip_stream, "%llu %llu %llu %llu %llu\n",
                (unsigned long long)insn_seq, (unsigned long long)store->ea,
                (unsigned long long)store->width,
                (unsigned long long)store->value,
                (unsigned long long)g_write_rip_rip);
    }
    g_chunk.writes_hash = writes_hash_update(g_chunk.writes_hash,
                                             write_ea_token(store->ea),
                                             store->value, store->width);
    g_chunk.writes_sym_hash = writes_sym_update(g_chunk.writes_sym_hash,
                                                store->ea, store->value,
                                                store->width);
    ++g_chunk.writes_count;
    if (!g_chunk.write_log_cap) return;
    if (g_chunk.write_log_count < g_chunk.write_log_cap) {
        LWK_CHUNK_WRITE* entry = &g_chunk.write_log[g_chunk.write_log_count++];
        entry->insn_seq = insn_seq;
        entry->ea = store->ea;
        entry->value = store->value;
        entry->width = store->width;
    } else {
        g_chunk.write_log_truncated = 1;
    }
}

/* ---------------------------------------------------------------------------
 * Indirect control-transfer targets (CTRL_TARGETS).
 *
 * Mirror of lwk-tools/chunk_domains.py:decode_ctrl_target_status.  Return
 * values: 1 a transfer was decoded (class 4 means the target lives in memory
 * and could not be read), 0 not an indirect transfer, -1 an indirect form that
 * is not modelled (retf/iret/far call or jmp) and is counted in ct_skipped.
 * ------------------------------------------------------------------------- */

static int range_contains(LWK_CHUNK_RANGE range, uint64_t value) {
    return range.size != 0 && value >= range.base &&
           value - range.base < range.size;
}

static int ctrl_target_class(uint64_t target) {
    if (g_chunk.base && g_chunk.image_size) {
        if (target - g_chunk.base < g_chunk.image_size)
            return CHUNK_CTRL_IMAGE;
    }
    /* Most specific first; an unset range never matches. */
    if (range_contains(g_chunk.ctrl_thunk, target)) return CHUNK_CTRL_THUNK;
    if (range_contains(g_chunk.ctrl_stack, target)) return CHUNK_CTRL_STACK;
    if (range_contains(g_chunk.ctrl_pool, target)) return CHUNK_CTRL_POOL;
    return CHUNK_CTRL_POOL;
}

static int read_guest_qword(uint64_t address, uint64_t* out) {
    void* host = lwk_address_space_translate_read(address, 8);
    if (!host) return 0;
    const uint8_t* bytes = (const uint8_t*)host;
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)bytes[i] << (8 * i);
    *out = value;
    return 1;
}

static int decode_ctrl(const uint8_t* opcode, size_t length, uint64_t rip,
                       const uint64_t gprs[16], LWK_CHUNK_CTRL* target) {
    if (!opcode || !gprs || length == 0) return 0;
    size_t index = 0;
    unsigned rex = 0;
    int addr32 = 0;
    while (index < length) {
        const uint8_t byte = opcode[index];
        if (byte == 0x2E || byte == 0x36 || byte == 0x3E || byte == 0x26 ||
            byte == 0x64 || byte == 0x65 || byte == 0x66 || byte == 0x67 ||
            byte == 0xF0 || byte == 0xF2 || byte == 0xF3) {
            if (byte == 0x67) addr32 = 1;
            ++index;
            continue;
        }
        if (byte >= 0x40 && byte <= 0x4F) {
            rex = byte;
            ++index;
            continue;
        }
        break;
    }
    if (index >= length) return 0;
    const uint8_t op = opcode[index++];
    const int rex_b = (rex & 0x01) ? 8 : 0;
    const int rex_x = (rex & 0x02) ? 8 : 0;

    target->target = 0;
    target->target_class = CHUNK_CTRL_UNREAD;

    if (op == 0xC3 || op == 0xC2) {
        if (op == 0xC2 && index + 2 > length) return -1;
        if (!read_guest_qword(gprs[4], &target->target)) return 1; /* unread */
        target->target_class = (uint8_t)ctrl_target_class(target->target);
        return 1;
    }
    if (op == 0xCA || op == 0xCB || op == 0xCF) return -1; /* retf / iret */
    if (op != 0xFF) return 0;
    if (index >= length) return -1;
    const uint8_t modrm = opcode[index];
    const unsigned group = (modrm >> 3) & 7;
    if (group == 3 || group == 5) return -1; /* far call/jmp m16:64 */
    if (group != 2 && group != 4) return 0;
    if ((modrm >> 6) == 3) {
        target->target = gprs[((modrm & 7) + (unsigned)rex_b) & 15];
        target->target_class = (uint8_t)ctrl_target_class(target->target);
        return 1;
    }
    uint64_t ea = 0;
    if (read_modrm_ea(opcode, length, &index, gprs, rex_b, rex_x, addr32, rip,
                      0, &ea) <= 0)
        return -1;
    if (!read_guest_qword(ea, &target->target)) return 1; /* unread */
    target->target_class = (uint8_t)ctrl_target_class(target->target);
    return 1;
}

static uint64_t ctrl_hash_update(uint64_t hash, uint64_t ordinal,
                                 uint8_t target_class, uint64_t token) {
    uint8_t bytes[17];
    for (unsigned i = 0; i < 8; ++i) bytes[i] = (uint8_t)(ordinal >> (i * 8));
    bytes[8] = target_class;
    for (unsigned i = 0; i < 8; ++i) bytes[9 + i] = (uint8_t)(token >> (i * 8));
    for (unsigned i = 0; i < sizeof(bytes); ++i) {
        hash ^= bytes[i];
        hash *= CHUNK_FNV_PRIME;
    }
    return hash;
}

static void record_ctrl(const LWK_CHUNK_CTRL* decoded, uint64_t rip_rva) {
    LWK_CHUNK_CTRL entry = *decoded;
    entry.ordinal = g_chunk.ctrl_count;
    entry.rip_rva = rip_rva;
    uint64_t token = entry.target;
    if (entry.target_class == CHUNK_CTRL_IMAGE)
        token = entry.target - g_chunk.base;
    g_chunk.ctrl_hash = ctrl_hash_update(g_chunk.ctrl_hash, entry.ordinal,
                                         entry.target_class, token);
    ++g_chunk.ctrl_count;
    if (entry.target_class == CHUNK_CTRL_UNREAD) ++g_chunk.ctrl_skipped;
    if (!g_chunk.ctrl_log_cap) return;
    if (g_chunk.ctrl_log_count < g_chunk.ctrl_log_cap) {
        g_chunk.ctrl_log[g_chunk.ctrl_log_count++] = entry;
    } else {
        g_chunk.ctrl_log_truncated = 1;
    }
}

/* ---------------------------------------------------------------------------
 * Per-step CPU digests (CPU_RAW / CPU_SYMBOLIC).
 *
 * Every observed step contributes, in execution order:
 *   cpu_raw64  - 8 bytes little-endian of each of the 16 GPRs, then RFLAGS.
 *   cpu_sym64  - for each GPR ``class:u8`` then ``payload:u64`` little-endian:
 *                  module [base, base+image_size) -> 1, payload = value-base
 *                  configured stack range         -> 2, payload = 0
 *                  configured pool range          -> 3, payload = 0
 *                  anything else                  -> 0, payload = value
 *                RFLAGS always as class 0 (SCALAR) with payload = rflags.
 * RFLAGS is masked to the architectural subset the boundary record already
 * compares (0xCD5), so a tracer-owned TF cannot make every step differ.
 * The exact same rule lives in Kernemul's src/chunk_emitter.hpp.
 * ------------------------------------------------------------------------- */

static int range_list_contains(const LWK_CHUNK_RANGE* ranges, int count,
                               uint64_t value) {
    for (int i = 0; i < count; ++i)
        if (range_contains(ranges[i], value)) return 1;
    return 0;
}

static uint64_t fnv_bytes(uint64_t hash, const uint8_t* bytes,
                          size_t length) {
    for (size_t i = 0; i < length; ++i) {
        hash ^= bytes[i];
        hash *= CHUNK_FNV_PRIME;
    }
    return hash;
}

static uint64_t fnv_u64(uint64_t hash, uint64_t value) {
    uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (uint8_t)(value >> (i * 8));
    return fnv_bytes(hash, bytes, sizeof(bytes));
}

static uint64_t fnv_u8(uint64_t hash, uint8_t value) {
    hash ^= value;
    return hash * CHUNK_FNV_PRIME;
}

/* writes_sym64: the store's EA and value go through the same rule table as
 * cpu_sym64, so pointer stores stop being cross-environment noise. */
static uint64_t writes_sym_update(uint64_t hash, uint64_t ea, uint64_t value,
                                  uint8_t width) {
    uint8_t ea_cls = CHUNK_CPU_SCALAR, val_cls = CHUNK_CPU_SCALAR;
    uint64_t ea_payload = 0, val_payload = 0;
    cpu_classify(ea, &ea_cls, &ea_payload);
    cpu_classify(value, &val_cls, &val_payload);
    hash = fnv_u8(hash, ea_cls);
    hash = fnv_u64(hash, ea_payload);
    hash = fnv_u8(hash, width);
    /* Narrow stores carry pointer fragments: the low half of an address is
     * indistinguishable from a scalar and changes with ASLR, so only full
     * 64-bit values are hashed.  EA and width still discriminate. */
    if (width < 8) return hash;
    hash = fnv_u8(hash, val_cls);
    return fnv_u64(hash, val_payload);
}

static void cpu_classify(uint64_t value, uint8_t* cls, uint64_t* payload) {
    if (g_chunk.base && g_chunk.image_size &&
        value - g_chunk.base < g_chunk.image_size) {
        *cls = CHUNK_CPU_MODULE;
        *payload = value - g_chunk.base;
        return;
    }
    for (int i = 0; i < g_chunk.cpu_rule_count; ++i) {
        const LWK_CHUNK_CPU_RULE* rule = &g_chunk.cpu_rules[i];
        if (rule->size && value - rule->base < rule->size) {
            *cls = rule->kind;
            *payload = rule->payload_mode ? 0 : (value - rule->base);
            return;
        }
    }
    *cls = CHUNK_CPU_SCALAR;
    *payload = value;
}

static void cpu_rule_add(uint8_t kind, uint8_t payload_mode, uint64_t base,
                         uint64_t size) {
    if (!size || g_chunk.cpu_rule_count >= CHUNK_MAX_CPU_RULES) return;
    LWK_CHUNK_CPU_RULE* rule = &g_chunk.cpu_rules[g_chunk.cpu_rule_count++];
    rule->kind = kind;
    rule->payload_mode = payload_mode;
    rule->base = base;
    rule->size = size;
}

/* LWK_CHUNK_REGION_RULES="kind:base:size:mode;..." (mode 0 = hash offset,
 * 1 = hash zero).  This is the extension point: a new edge case is one more
 * rule, ordered before the broader ones, with no change to the classifier. */
static void load_cpu_rules(void) {
    const char* text = getenv("LWK_CHUNK_REGION_RULES");
    if (text && *text) {
        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", text);
        char* save = NULL;
        for (char* item = strtok_r(copy, ";", &save);
             item;
             item = strtok_r(NULL, ";", &save)) {
            unsigned kind = 0, mode = 1;
            unsigned long long base = 0, size = 0;
            if (sscanf(item, "%u:%llx:%llx:%u", &kind, &base, &size, &mode) < 3)
                continue;
            cpu_rule_add((uint8_t)kind, (uint8_t)(mode ? 1 : 0),
                         (uint64_t)base, (uint64_t)size);
        }
    }
    /* Legacy sugar: the dedicated variables append rules with kind STACK/POOL
     * and a zero payload, exactly as before the rule list existed. */
    LWK_CHUNK_RANGE ranges[CHUNK_MAX_CPU_RANGES];
    int count = parse_ranges(getenv("LWK_CHUNK_STACK"), ranges,
                             CHUNK_MAX_CPU_RANGES);
    for (int i = 0; i < count; ++i)
        cpu_rule_add(CHUNK_CPU_STACK, 1, ranges[i].base, ranges[i].size);
    count = parse_ranges(getenv("LWK_CHUNK_POOL"), ranges,
                         CHUNK_MAX_CPU_RANGES);
    for (int i = 0; i < count; ++i)
        cpu_rule_add(CHUNK_CPU_POOL, 1, ranges[i].base, ranges[i].size);
}

/* LWK_CHUNK_REGION_PROBE="0x...,0x..." prints the classification of fixed
 * probe values so the C and C++ classifiers can be diffed without a capture. */
static void run_cpu_probe(const char* text) {
    if (!text || !*text) return;
    const char* cursor = text;
    while (*cursor) {
        while (*cursor == ',' || *cursor == ' ') ++cursor;
        if (!*cursor) break;
        char* end = NULL;
        const uint64_t value = strtoull(cursor, &end, 0);
        if (end == cursor) break;
        uint8_t cls = CHUNK_CPU_SCALAR;
        uint64_t payload = 0;
        cpu_classify(value, &cls, &payload);
        fprintf(stderr, "[CPU_CLASS] value=0x%016llX kind=%u payload=0x%016llX\n",
                (unsigned long long)value, (unsigned)cls,
                (unsigned long long)payload);
        cursor = end;
        while (*cursor && *cursor != ',') ++cursor;
    }
}

static uint64_t cpu_raw_update(uint64_t hash, uint64_t rflags,
                               const uint64_t gprs[16]) {
    for (unsigned i = 0; i < 16; ++i) hash = fnv_u64(hash, gprs[i]);
    return fnv_u64(hash, rflags & CHUNK_CPU_FLAGS_MASK);
}

static uint64_t cpu_sym_update(uint64_t hash, uint64_t rflags,
                               const uint64_t gprs[16]) {
    for (unsigned i = 0; i < 16; ++i) {
        uint8_t cls = CHUNK_CPU_SCALAR;
        uint64_t payload = 0;
        cpu_classify(gprs[i], &cls, &payload);
        hash = fnv_u8(hash, cls);
        hash = fnv_u64(hash, payload);
    }
    hash = fnv_u8(hash, CHUNK_CPU_SCALAR);
    return fnv_u64(hash, rflags & CHUNK_CPU_FLAGS_MASK);
}

static void write_hex(FILE* stream, uint64_t value) {
    fprintf(stream, "\"0x%016llX\"", (unsigned long long)value);
}

static void write_header(void) {
    g_chunk.header_written = 1;
    fprintf(g_chunk.stream,
            "{\"schema\":\"lchunk-v1\",\"chunk_kind\":\"%s\","
            "\"chunk_size\":%llu,\"blocks_per_chunk\":%llu,\"base\":",
            g_chunk.kind, (unsigned long long)g_chunk.every,
            (unsigned long long)g_chunk.blocks_per_chunk);
    write_hex(g_chunk.stream, g_chunk.base);
    fprintf(g_chunk.stream, ",\"image_size\":");
    write_hex(g_chunk.stream, g_chunk.image_size);
    fprintf(g_chunk.stream, ",\"module\":\"%s\",\"ignore_opcodes\":\"%s\","
            "\"watch\":[",
            g_chunk.module, g_chunk.ignore_text);
    for (int i = 0; i < g_chunk.watch_count; ++i) {
        fprintf(g_chunk.stream, "%s\"%s:%u\"", i ? "," : "",
                g_chunk.watch[i].name, g_chunk.watch[i].size);
    }
    fprintf(g_chunk.stream, "],\"mba\":[");
    for (int i = 0; i < g_chunk.mba_count; ++i) {
        fprintf(g_chunk.stream, "%s\"%s:%llu:%u\"", i ? "," : "",
                g_chunk.mba[i].name,
                (unsigned long long)g_chunk.mba[i].rva,
                (unsigned)g_chunk.mba[i].reg);
    }
    fprintf(g_chunk.stream, "],\"flow_hash\":\"fnv1a64\"");
    if (g_chunk.cpu_enabled)
        fprintf(g_chunk.stream, ",\"cpu\":\"fnv1a64\"");
    if (g_chunk.writes_enabled) {
        fprintf(g_chunk.stream, ",\"writes\":\"fnv1a64\",\"write_log\":%llu",
                (unsigned long long)g_chunk.write_log_cap);
    }
    if (g_chunk.ctrl_enabled) {
        fprintf(g_chunk.stream, ",\"ctrl\":\"fnv1a64\",\"ctrl_log\":%llu",
                (unsigned long long)g_chunk.ctrl_log_cap);
    }
    fprintf(g_chunk.stream, "}\n");
}

static void write_record(int final, uint64_t rip, uint64_t rflags,
                         const uint64_t gprs[16]) {
    fprintf(g_chunk.stream, "{\"index\":%llu,\"first_seq\":%llu,"
            "\"last_seq\":%llu,\"first_rva\":",
            (unsigned long long)g_chunk.index++,
            (unsigned long long)g_chunk.first_seq,
            (unsigned long long)g_chunk.last_seq);
    write_hex(g_chunk.stream, g_chunk.first_rva);
    fprintf(g_chunk.stream, ",\"last_rva\":");
    write_hex(g_chunk.stream, g_chunk.last_rva);
    fprintf(g_chunk.stream, ",\"n_steps\":%llu,\"n_blocks\":%llu,"
            "\"flow64\":",
            (unsigned long long)g_chunk.steps,
            (unsigned long long)g_chunk.blocks);
    write_hex(g_chunk.stream, g_chunk.flow);
    if (g_chunk.cpu_enabled) {
        fprintf(g_chunk.stream, ",\"cpu_raw64\":");
        write_hex(g_chunk.stream, g_chunk.cpu_raw_hash);
        fprintf(g_chunk.stream, ",\"cpu_sym64\":");
        write_hex(g_chunk.stream, g_chunk.cpu_sym_hash);
    }
    fprintf(g_chunk.stream, ",\"final\":%s", final ? "true" : "false");
    if (final && gprs) {
        fprintf(g_chunk.stream, ",\"rip\":");
        write_hex(g_chunk.stream, g_chunk.base ? rip - g_chunk.base : rip);
        fprintf(g_chunk.stream, ",\"rflags\":%llu",
                (unsigned long long)(rflags & UINT64_C(0xCD5)));
        fprintf(g_chunk.stream, ",\"regs\":[");
        for (unsigned i = 0; i < 16; ++i) {
            if (i) fputc(',', g_chunk.stream);
            write_hex(g_chunk.stream, gprs[i]);
        }
        fputc(']', g_chunk.stream);
    }
    if (final && g_chunk.watch_count) {
        fprintf(g_chunk.stream, ",\"watch\":{");
        for (int i = 0; i < g_chunk.watch_count; ++i) {
            const LWK_CHUNK_WATCH* watch = &g_chunk.watch[i];
            void* host = lwk_address_space_translate_read(watch->address,
                                                          watch->size);
            if (!host) continue;
            fprintf(g_chunk.stream, "%s\"%s\":\"", i ? "," : "",
                    watch->name);
            const uint8_t* bytes = (const uint8_t*)host;
            for (uint32_t b = 0; b < watch->size; ++b)
                fprintf(g_chunk.stream, "%02X", bytes[b]);
            fputc('"', g_chunk.stream);
        }
        fputc('}', g_chunk.stream);
    }
    if (final && g_chunk.mba_count) {
        fprintf(g_chunk.stream, ",\"mba\":{");
        int first = 1;
        for (int i = 0; i < g_chunk.mba_count; ++i) {
            if (!g_chunk.mba[i].seen) continue;
            fprintf(g_chunk.stream, "%s\"%s\":\"0x%016llX\"", first ? "" : ",",
                    g_chunk.mba[i].name,
                    (unsigned long long)g_chunk.mba[i].value);
            first = 0;
        }
        fputc('}', g_chunk.stream);
    }
    if (g_chunk.writes_enabled) {
        fprintf(g_chunk.stream, ",\"writes64\":");
        write_hex(g_chunk.stream, g_chunk.writes_hash);
        fprintf(g_chunk.stream, ",\"writes_sym64\":");
        write_hex(g_chunk.stream, g_chunk.writes_sym_hash);
        fprintf(g_chunk.stream, ",\"writes_block\":%llu,"
                "\"writes_skipped\":%llu",
                (unsigned long long)g_chunk.writes_block,
                (unsigned long long)g_chunk.writes_skipped);
        if (g_chunk.write_log_cap && g_chunk.write_log_count) {
            fprintf(g_chunk.stream, ",\"wlog\":[");
            for (uint64_t i = 0; i < g_chunk.write_log_count; ++i) {
                const LWK_CHUNK_WRITE* entry = &g_chunk.write_log[i];
                fprintf(g_chunk.stream, "%s\"%llu:0x%016llX:%u:0x%016llX\"",
                        i ? "," : "",
                        (unsigned long long)entry->insn_seq,
                        (unsigned long long)entry->ea,
                        (unsigned)entry->width,
                        (unsigned long long)entry->value);
            }
            fprintf(g_chunk.stream, "]");
            if (g_chunk.write_log_truncated)
                fprintf(g_chunk.stream, ",\"wlog_capped\":true");
        }
    }
    if (g_chunk.ctrl_enabled) {
        fprintf(g_chunk.stream, ",\"ctargets64\":");
        write_hex(g_chunk.stream, g_chunk.ctrl_hash);
        fprintf(g_chunk.stream, ",\"ct_skipped\":%llu",
                (unsigned long long)g_chunk.ctrl_skipped);
        if (g_chunk.ctrl_log_cap && g_chunk.ctrl_log_count) {
            fprintf(g_chunk.stream, ",\"ctlog\":[");
            for (uint64_t i = 0; i < g_chunk.ctrl_log_count; ++i) {
                const LWK_CHUNK_CTRL* entry = &g_chunk.ctrl_log[i];
                fprintf(g_chunk.stream, "%s\"%llu:0x%016llX:%u:0x%016llX\"",
                        i ? "," : "",
                        (unsigned long long)entry->ordinal,
                        (unsigned long long)entry->rip_rva,
                        (unsigned)entry->target_class,
                        (unsigned long long)entry->target);
            }
            fprintf(g_chunk.stream, "]");
            if (g_chunk.ctrl_log_truncated)
                fprintf(g_chunk.stream, ",\"ctlog_capped\":true");
        }
    }
    fputc('}', g_chunk.stream);
    fputc('\n', g_chunk.stream);
}

static void start_chunk(void) {
    g_chunk.started = 0;
    g_chunk.steps = 0;
    g_chunk.blocks = 0;
    g_chunk.last_was_boundary = 0;
    g_chunk.writes_hash = CHUNK_FNV_OFFSET;
    g_chunk.writes_sym_hash = CHUNK_FNV_OFFSET;
    g_chunk.writes_count = 0;
    g_chunk.writes_skipped = 0;
    g_chunk.writes_block = 0;
    g_chunk.write_log_count = 0;
    g_chunk.write_log_truncated = 0;
    g_chunk.ctrl_hash = CHUNK_FNV_OFFSET;
    g_chunk.ctrl_count = 0;
    g_chunk.ctrl_skipped = 0;
    g_chunk.ctrl_log_count = 0;
    g_chunk.ctrl_log_truncated = 0;
    g_chunk.cpu_raw_hash = CHUNK_FNV_OFFSET;
    g_chunk.cpu_sym_hash = CHUNK_FNV_OFFSET;
    for (int i = 0; i < g_chunk.mba_count; ++i)
        g_chunk.mba[i].seen = 0;
}

/* Cheap, idempotent check so a caller can skip building the 15-byte opcode
 * snapshot when chunk output is off. */
int lwk_chunk_active(void) {
    chunk_init();
    return g_chunk.active;
}

void lwk_chunk_observe(uint64_t rip, uint64_t rflags,
                       const uint64_t gprs[16],
                       const uint8_t opcode[15], uint64_t image_base) {
    chunk_init();
    if (!g_chunk.active) return;
    if (!g_chunk.base) g_chunk.base = image_base;
    if (opcode && opcode_ignored(opcode, 15, g_chunk.ignore)) return;
    if (opcode && gprs && is_rep_string_opcode(opcode, 15) && gprs[1] == 0)
        return;
    if (!g_chunk.header_written) write_header();

    if (g_chunk.started) {
        const int boundary = strcmp(g_chunk.kind, "block") == 0
            ? (g_chunk.blocks >= g_chunk.blocks_per_chunk &&
               g_chunk.last_was_boundary)
            : (g_chunk.steps >= g_chunk.every);
        if (boundary) {
            write_record(1, rip, rflags, gprs);
            start_chunk();
        }
    }
    if (!g_chunk.started) {
        g_chunk.first_seq = g_chunk.sequence;
        g_chunk.first_rva = g_chunk.base ? rip - g_chunk.base : rip;
        g_chunk.flow = CHUNK_FNV_OFFSET;
        g_chunk.started = 1;
    }

    const uint64_t rva = g_chunk.base ? rip - g_chunk.base : rip;
    for (int i = 0; i < g_chunk.mba_count; ++i) {
        if (g_chunk.mba[i].rva == rva) {
            g_chunk.mba[i].seen = 1;
            g_chunk.mba[i].value = gprs[g_chunk.mba[i].reg];
        }
    }
    if (g_chunk.writes_enabled && opcode && gprs) {
        LWK_CHUNK_STORE store;
        const int decoded = decode_store(opcode, 15, rip, gprs, &store);
        if (decoded > 0)
            record_write(&store, g_chunk.sequence);
        else if (decoded < 0)
            ++g_chunk.writes_skipped;
        else {
            uint64_t block_ea = 0, block_bytes = 0;
            LWK_CHUNK_STORE other;
            if (decode_block_copy(opcode, 15, gprs, &block_ea, &block_bytes))
                record_block_write(block_ea, block_bytes, g_chunk.sequence);
            else if (decode_other_store(opcode, 15, gprs, rip, &other) > 0)
                record_write(&other, g_chunk.sequence);
        }
    }
    if (g_chunk.ctrl_enabled && opcode && gprs) {
        LWK_CHUNK_CTRL target;
        const int decoded = decode_ctrl(opcode, 15, rip, gprs, &target);
        if (decoded > 0)
            record_ctrl(&target, rva);
        else if (decoded < 0)
            ++g_chunk.ctrl_skipped;
    }
    g_chunk.last_seq = g_chunk.sequence++;
    g_chunk.last_rva = rva;
    g_chunk.flow = fnv_step(g_chunk.flow, rva, opcode, 15);
    if (g_chunk.cpu_enabled && gprs) {
        g_chunk.cpu_raw_hash = cpu_raw_update(g_chunk.cpu_raw_hash, rflags,
                                              gprs);
        g_chunk.cpu_sym_hash = cpu_sym_update(g_chunk.cpu_sym_hash, rflags,
                                              gprs);
    }
    ++g_chunk.steps;
    g_chunk.last_was_boundary = is_boundary(opcode, 15);
    if (g_chunk.last_was_boundary) ++g_chunk.blocks;
}

void lwk_chunk_finish(void) {
    if (!g_chunk.active) return;
    if (g_chunk.started) {
        write_record(0, 0, 0, NULL);
        g_chunk.started = 0;
    }
    if (g_chunk.stream) {
        fflush(g_chunk.stream);
        fclose(g_chunk.stream);
        g_chunk.stream = NULL;
    }
    g_chunk.active = 0;
}

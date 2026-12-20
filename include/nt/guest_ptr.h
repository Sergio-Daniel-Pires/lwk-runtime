#ifndef GUEST_PTR_H
#define GUEST_PTR_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// === Tipos de região de memória guest ===
typedef enum {
    GUEST_REGION_POOL,       // kernel pool (0xFFFF8000xxxxxxxx)
    GUEST_REGION_KUSER,      // KUSER_SHARED_DATA (0xFFFFF78000000xxx)
    GUEST_REGION_IMAGE,      // PE imagem carregada (0x140000000+)
    GUEST_REGION_MEMREGION,  // memory_region dinâmica
    GUEST_REGION_STACK,      // stack do driver (0x7FF...)
    GUEST_REGION_OBJECT,     // objetos guest (DriverObject, contextos, etc.)
    GUEST_REGION_RETURN_GATE,// gate de retorno guest
    GUEST_REGION_UNKNOWN,    // não reconhecido → erro
} guest_region_kind_t;

// === Tipo de acesso ===
typedef enum {
    GUEST_ACCESS_READ,       // leitura de bytes
    GUEST_ACCESS_WRITE,      // escrita de bytes
    GUEST_ACCESS_STRING,     // leitura de string até \0, com bound máximo
    GUEST_ACCESS_WSTRING,    // leitura de wide string até \0\0, com bound máximo
    GUEST_ACCESS_FREE,       // liberação de memória
    GUEST_ACCESS_STRUCT,     // leitura de struct com campos
} guest_access_t;

typedef enum {
    LWK_PROBE_OK = 0,
    LWK_PROBE_MISALIGNED,
    LWK_PROBE_OVERFLOW,
    LWK_PROBE_UNMAPPED,
    LWK_PROBE_WRONG_ADDRESS_CLASS,
} lwk_probe_result_t;

// === Constantes ===
#define GUEST_STRING_MAX_BOUND 16384   // nunca buscar \0 além deste limite

// === Classificação tipada da falha de tradução ===
typedef enum {
    LWK_TRANSLATE_OK = 0,
    LWK_TRANSLATE_UNMAPPED,
    LWK_TRANSLATE_OUT_OF_BOUNDS,
    LWK_TRANSLATE_PERMISSION_DENIED,
    LWK_TRANSLATE_ADDRESS_CLASS_MISMATCH,
    LWK_TRANSLATE_OVERFLOW,
    LWK_TRANSLATE_INTERNAL_ERROR
} lwk_translate_status_t;

const char* lwk_translate_status_name(lwk_translate_status_t status);

// === Resultado da tradução ===
typedef struct {
    void*               host_ptr;         // ponteiro host traduzido (NULL se falha)
    uint64_t            guest_original;   // guest VA original
    size_t              available_bytes;  // bytes disponíveis a partir de host_ptr
    guest_region_kind_t region;           // tipo de região
    const char*         region_name;      // nome legível (ex: "kernel_pool", "IMAGE")
    bool                exact;            // true se guest_original está contido numa região registrada
    const char*         fail_reason;      // NULL se sucesso, senão motivo da falha
    lwk_translate_status_t status;        // classificação tipada (não comparar strings)
} guest_ptr_result_t;

// === API principal ===
// Traduz guest VA → host ptr, com verificação de acesso e bounds
guest_ptr_result_t runtime_guest_to_host(
    uint64_t        guest_ptr,
    size_t          requested_bytes,
    guest_access_t  access
);

bool runtime_host_to_guest(const void* host, uint64_t* guest_out);

/* Span of a guest C string inside its registered region.  Unlike
 * runtime_guest_to_host(..., GUEST_STRING_MAX_BOUND) this does not require the
 * whole 16 KiB bound to fit: it uses the region's real extent, which is what a
 * small kernel string buffer provides.  Returns 0 on success and writes the
 * host pointer plus the number of units before the terminator (or the region
 * end when unterminated). */
int runtime_guest_wstring_span(uint64_t guest, const uint16_t** units,
                               size_t* chars_span);
int runtime_guest_string_span(uint64_t guest, const char** text,
                              size_t* bytes_span);

lwk_probe_result_t runtime_probe_guest_read(
    uint64_t guest_address,
    uint64_t length,
    uint64_t alignment,
    int previous_mode
);

lwk_probe_result_t runtime_probe_guest_write(
    uint64_t guest_address,
    uint64_t length,
    uint64_t alignment,
    int previous_mode
);

// === Helpers de conveniência ===

// Traduz para leitura simples. Retorna host_ptr ou NULL.
static inline void* guest_ptr_read(uint64_t guest, size_t len, guest_ptr_result_t* out) {
    *out = runtime_guest_to_host(guest, len, GUEST_ACCESS_READ);
    return out->host_ptr;
}

// Traduz para leitura de string narrow. Retorna host_ptr com bound máximo.
static inline void* guest_ptr_string(uint64_t guest, guest_ptr_result_t* out) {
    *out = runtime_guest_to_host(guest, GUEST_STRING_MAX_BOUND, GUEST_ACCESS_STRING);
    return out->host_ptr;
}

// Traduz para leitura de string wide. Retorna host_ptr com bound máximo.
static inline void* guest_ptr_wstring(uint64_t guest, guest_ptr_result_t* out) {
    *out = runtime_guest_to_host(guest, GUEST_STRING_MAX_BOUND, GUEST_ACCESS_WSTRING);
    return out->host_ptr;
}

// Traduz para escrita. Retorna true se sucesso.
static inline bool guest_ptr_write(uint64_t guest, const void* src, size_t len) {
    guest_ptr_result_t r = runtime_guest_to_host(guest, len, GUEST_ACCESS_WRITE);
    if (!r.host_ptr) return false;
    __builtin_memcpy(r.host_ptr, src, len);
    return true;
}

// === Registro de regiões (usado por pool_init, loader, etc.) ===
void guest_ptr_register_region(
    uint64_t             guest_base,
    size_t               size,
    void*                host_base,
    guest_region_kind_t  kind,
    const char*          name
);

// === Diagnóstico ===
const char* guest_ptr_describe(uint64_t guest);
void        guest_ptr_dump_regions(void);

// === HOST_PTR_LEAK: loga se um valor parece host pointer vindo do driver ===
void guest_ptr_detect_host_leak(uint64_t value, const char* context);
void guest_ptr_detect_host_backing_leak(uint64_t value, const char* context);

// === Raw pointer fallback: returns true if raw dereference is allowed when translation fails ===
// Default: false (hard fail). Set LWK_ALLOW_RAW_FALLBACK=1 for legacy behavior.
int guest_ptr_allow_raw_fallback(void);

#ifdef __cplusplus
}
#endif

#endif // GUEST_PTR_H

#ifndef LWK_API_CONTRACT_H
#define LWK_API_CONTRACT_H

#include <stddef.h>

typedef enum _LWK_API_CONTRACT {
    LWK_API_IMPLEMENTED,
    LWK_API_MODELED,
    LWK_API_SNAPSHOT_BACKED,
    LWK_API_HOST_BACKEND,
    LWK_API_FAILURE,
    LWK_API_TRAP,
    LWK_API_UNSUPPORTED
} LWK_API_CONTRACT;

typedef struct _LWK_API_CONTRACT_ENTRY {
    const char* module;
    const char* name;
    LWK_API_CONTRACT contract;
} LWK_API_CONTRACT_ENTRY;

const char* lwk_api_contract_name(LWK_API_CONTRACT contract);
int lwk_api_contract_register(const char* module, const char* name,
                              LWK_API_CONTRACT contract);
int lwk_api_contract_find(const char* module, const char* name,
                          LWK_API_CONTRACT* out);
size_t lwk_api_contract_count(void);

#endif

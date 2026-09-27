#include "nt/api_contract.h"
#include <string.h>

#define LWK_MAX_CONTRACTS 512
static LWK_API_CONTRACT_ENTRY g_contracts[LWK_MAX_CONTRACTS];
static size_t g_contract_count;

const char* lwk_api_contract_name(LWK_API_CONTRACT contract) {
    static const char* names[] = {"IMPLEMENTED", "MODELED", "SNAPSHOT_BACKED",
                                  "HOST_BACKEND", "FAILURE", "TRAP", "UNSUPPORTED"};
    return contract <= LWK_API_UNSUPPORTED ? names[contract] : "UNKNOWN";
}

int lwk_api_contract_register(const char* module, const char* name,
                              LWK_API_CONTRACT contract) {
    if (!module || !name || !*module || !*name || contract > LWK_API_UNSUPPORTED)
        return -1;
    for (size_t i = 0; i < g_contract_count; ++i) {
        if (!strcmp(g_contracts[i].module, module) && !strcmp(g_contracts[i].name, name)) {
            g_contracts[i].contract = contract;
            return 0;
        }
    }
    if (g_contract_count >= LWK_MAX_CONTRACTS) return -1;
    g_contracts[g_contract_count++] = (LWK_API_CONTRACT_ENTRY){module, name, contract};
    return 0;
}

int lwk_api_contract_find(const char* module, const char* name,
                          LWK_API_CONTRACT* out) {
    if (!module || !name || !out) return -1;
    for (size_t i = 0; i < g_contract_count; ++i)
        if (!strcmp(g_contracts[i].module, module) && !strcmp(g_contracts[i].name, name)) {
            *out = g_contracts[i].contract;
            return 0;
        }
    return -1;
}

size_t lwk_api_contract_count(void) { return g_contract_count; }

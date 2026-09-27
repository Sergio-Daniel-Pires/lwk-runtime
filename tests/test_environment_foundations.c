#include "nt/guest_exception.h"
#include "nt/api_contract.h"
#include <assert.h>
#include <stdio.h>

static int handled;
static int handle_exception(const LWK_GUEST_EXCEPTION* exception, void* context) {
    (void)context;
    handled = exception && exception->code == LWK_EXCEPTION_GP;
    return handled;
}

int main(void) {
    LWK_GUEST_EXCEPTION exception = {
        LWK_EXCEPTION_GP, UINT64_C(0x140001000), UINT64_C(0xFFFF900000001000), 0, 0, 0
    };
    LWK_API_CONTRACT contract;
    lwk_guest_exception_reset();
    assert(lwk_guest_exception_register(handle_exception, NULL) == 0);
    assert(lwk_guest_exception_dispatch(&exception) == 1 && handled);
    assert(lwk_api_contract_register("ntoskrnl.exe", "RtlPcToFileHeader",
                                    LWK_API_MODELED) == 0);
    assert(lwk_api_contract_find("ntoskrnl.exe", "RtlPcToFileHeader", &contract) == 0);
    assert(contract == LWK_API_MODELED);
    assert(lwk_api_contract_name(contract)[0] == 'M');
    puts("PASS");
    return 0;
}

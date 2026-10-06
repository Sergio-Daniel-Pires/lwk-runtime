#include "nt/guest_module_registry.h"
#include "nt/page_provider.h"
#include "nt/processor_control_region.h"
#include "runtime/address_space.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    LWK_PROCESSOR_STATE state;
    const LWK_AMD64_PROCESSOR_LAYOUT* layout = lwk_amd64_processor_layout();
    uint64_t value;
    uint32_t expected;
    LWK_PAGE_INFO page;

    lwk_address_space_reset();
    lwk_page_provider_reset();
    lwk_guest_module_registry_reset();
    assert(lwk_processor_state_create(&state) == 0);
    assert(lwk_processor_state_materialize(&state) == STATUS_SUCCESS);
    assert(lwk_processor_state_bind_current_thread(&state, UINT64_C(0xFFFF900000400000)) == STATUS_SUCCESS);
    assert(lwk_processor_state_validate(&state) == STATUS_SUCCESS);
    assert(lwk_page_provider_read(state.region.kpcr_guest + layout->kpcr_self,
                                  &value, sizeof(value)) == STATUS_SUCCESS);
    assert(value == state.region.kpcr_guest);
    assert(lwk_page_provider_read(state.region.kpcr_guest + layout->kpcr_lock_array,
                                  &value, sizeof(value)) == STATUS_SUCCESS);
    assert(value == state.region.lock_array_guest);
    assert(lwk_page_provider_read(state.region.lock_array_guest +
             LWK_LOCK_QUEUE_NONPAGED_POOL * layout->lock_queue_entry_size +
             layout->lock_queue_lock_offset, &value, sizeof(value)) == STATUS_SUCCESS);
    assert(value == state.lock_objects[LWK_LOCK_QUEUE_NONPAGED_POOL].guest_va);
    assert(lwk_page_provider_lookup(value, &page) == 0 && page.source == LWK_PAGE_MODELED);
    assert(lwk_guest_module_find_base(value) == 0);
    value += 8;
    assert(lwk_page_provider_read(value + 0x10, &expected, sizeof(expected)) == STATUS_SUCCESS);
    assert(expected == 0);
    expected = UINT32_C(0x80000000);
    assert(lwk_page_provider_write(value + 0x10, &expected, sizeof(expected)) == STATUS_SUCCESS);
    assert(lwk_page_provider_read(value + 0x10, &expected, sizeof(expected)) == STATUS_SUCCESS);
    assert(expected == UINT32_C(0x80000000));
    puts("PASS");
    return 0;
}

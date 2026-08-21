#ifndef LWK_ADDRESS_SPACE_H
#define LWK_ADDRESS_SPACE_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    LWK_ADDRESS_MODE_NATIVE = 0,
    LWK_ADDRESS_MODE_HYBRID = 1,
    LWK_ADDRESS_MODE_STRICT = 2,
} lwk_address_mode_t;

/* The mode is read once, before the first address-space decision. */
lwk_address_mode_t lwk_address_mode(void);
const char*        lwk_address_mode_name(void);
int                lwk_address_mode_is_hybrid(void);
int                lwk_address_mode_is_strict(void);

#ifdef __cplusplus
}
#endif

#endif

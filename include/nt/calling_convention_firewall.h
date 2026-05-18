#ifndef CALLING_CONVENTION_FIREWALL_H
#define CALLING_CONVENTION_FIREWALL_H

// === Calling Convention Firewall ===
// Windows x64 (ms_abi): RCX, RDX, R8, R9 + shadow space
// Linux SysV:           RDI, RSI, RDX, RCX, R8, R9
//
// Rule: ms_abi stubs must translate guest arguments to host-equivalents
// before touching any host API. This header enforces that.

#include "nt/pointer_provenance.h"
#include <stdint.h>

// === Validation macros for ms_abi stub arguments ===

// Assert that an ms_abi argument (guest ptr from RCX/RDX/R8/R9) has been
// translated to host. Use in stubs like:
//   ASSERT_ARG_TRANSLATED(rcx, "KeRegBugChkCB", "CallbackRecord");
#define ASSERT_ARG_TRANSLATED(arg, stub, name) do { \
    uintptr_t _a = (uintptr_t)(arg); \
    ptr_class_t _c = ptr_classify(_a); \
    if (_c == PTR_CLASS_IMAGE || _c == PTR_CLASS_POOL || _c == PTR_CLASS_LOW32) { \
        ptr_die(_a, _c, stub "[arg " name "]", __FILE__, __LINE__, "ASSERT_ARG_TRANSLATED"); \
    } \
} while(0)

// Assert argument is a valid guest pointer (in IMAGE or POOL range)
#define ASSERT_ARG_GUEST(arg, stub, name) do { \
    uintptr_t _a = (uintptr_t)(arg); \
    ptr_class_t _c = ptr_classify(_a); \
    if (_c != PTR_CLASS_IMAGE && _c != PTR_CLASS_POOL && _c != PTR_CLASS_KUSER) { \
        ptr_die(_a, _c, stub "[arg " name "]", __FILE__, __LINE__, \
            "ASSERT_ARG_GUEST: expected guest ptr (IMAGE/POOL/KUSER)"); \
    } \
} while(0)

// === Shadow space validation ===
// Windows ABI requires 32 bytes of shadow space (home space) before stack args.
// The stub receives shadow space from the caller (driver).
// Stack args start at [RSP + 0x28] (after shadow + return addr).

#define SHADOW_SPACE_SIZE 32

#endif // CALLING_CONVENTION_FIREWALL_H

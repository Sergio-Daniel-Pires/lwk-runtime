#ifndef LWK_EXCEPTION_DISPATCH_H
#define LWK_EXCEPTION_DISPATCH_H
#include "nt/amd64_unwind.h"
#include "nt/guest_exception.h"
typedef enum _LWK_EXCEPTION_DISPATCH_RESULT { LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION = 1, LWK_EXCEPTION_DISPATCH_SEARCH = 0, LWK_EXCEPTION_DISPATCH_UNSUPPORTED = -1 } LWK_EXCEPTION_DISPATCH_RESULT;
#define LWK_EXCEPTION_DISPATCH_HANDLED LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION
LWK_EXCEPTION_DISPATCH_RESULT lwk_exception_dispatch(const LWK_GUEST_EXCEPTION* exception,
                                                      const LWK_AMD64_CONTEXT* context,
                                                      LWK_AMD64_CONTEXT* unwound,
                                                      uint64_t* establisher_frame);
#endif

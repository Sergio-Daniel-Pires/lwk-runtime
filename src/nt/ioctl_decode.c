#include "nt/ioctl_decode.h"

const char* ioctl_method_to_string(ULONG method) {
    switch (method) {
        case METHOD_BUFFERED:     return "METHOD_BUFFERED";
        case METHOD_IN_DIRECT:    return "METHOD_IN_DIRECT";
        case METHOD_OUT_DIRECT:   return "METHOD_OUT_DIRECT";
        case METHOD_NEITHER:      return "METHOD_NEITHER";
        default:                  return "METHOD_UNKNOWN";
    }
}

const char* ioctl_access_to_string(ULONG access) {
    switch (access) {
        case 0:  return "FILE_ANY_ACCESS";
        case 1:  return "FILE_READ_ACCESS";
        case 2:  return "FILE_WRITE_ACCESS";
        case 3:  return "FILE_READ_ACCESS | FILE_WRITE_ACCESS";
        default: return "FILE_ACCESS_UNKNOWN";
    }
}

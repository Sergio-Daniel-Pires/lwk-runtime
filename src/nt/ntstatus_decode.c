#include "nt/ntstatus_decode.h"

const char* ntstatus_to_string(NTSTATUS status) {
    switch (status) {
        case STATUS_SUCCESS:              return "STATUS_SUCCESS";
        case STATUS_NOT_IMPLEMENTED:      return "STATUS_NOT_IMPLEMENTED";
        case STATUS_INVALID_PARAMETER:    return "STATUS_INVALID_PARAMETER";
        case STATUS_INSUFFICIENT_RESOURCES: return "STATUS_INSUFFICIENT_RESOURCES";
        case STATUS_OBJECT_NAME_NOT_FOUND:  return "STATUS_OBJECT_NAME_NOT_FOUND";
        case STATUS_INVALID_DEVICE_REQUEST: return "STATUS_INVALID_DEVICE_REQUEST";
        case STATUS_BUFFER_TOO_SMALL:     return "STATUS_BUFFER_TOO_SMALL";
        case STATUS_ACCESS_VIOLATION:     return "STATUS_ACCESS_VIOLATION";
        case STATUS_UNSUCCESSFUL:         return "STATUS_UNSUCCESSFUL";
        default:                          return "STATUS_UNKNOWN";
    }
}

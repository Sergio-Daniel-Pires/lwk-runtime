#include "nt/ntstatus_decode.h"
#include "nt/nt_file_defs.h"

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
        case STATUS_PROCEDURE_NOT_FOUND:  return "STATUS_PROCEDURE_NOT_FOUND";
        /* File-system statuses: without these the canonical terminal line says
         * STATUS_UNKNOWN for every file failure. */
        case STATUS_ACCESS_DENIED:        return "STATUS_ACCESS_DENIED";
        case STATUS_INVALID_HANDLE:       return "STATUS_INVALID_HANDLE";
        case STATUS_OBJECT_TYPE_MISMATCH: return "STATUS_OBJECT_TYPE_MISMATCH";
        case STATUS_OBJECT_NAME_INVALID:  return "STATUS_OBJECT_NAME_INVALID";
        case STATUS_OBJECT_NAME_COLLISION: return "STATUS_OBJECT_NAME_COLLISION";
        case STATUS_OBJECT_PATH_NOT_FOUND: return "STATUS_OBJECT_PATH_NOT_FOUND";
        case STATUS_SHARING_VIOLATION:    return "STATUS_SHARING_VIOLATION";
        case STATUS_FILE_IS_A_DIRECTORY:  return "STATUS_FILE_IS_A_DIRECTORY";
        case STATUS_NOT_A_DIRECTORY:      return "STATUS_NOT_A_DIRECTORY";
        case STATUS_END_OF_FILE:          return "STATUS_END_OF_FILE";
        case STATUS_DISK_FULL:            return "STATUS_DISK_FULL";
        case STATUS_MEDIA_WRITE_PROTECTED: return "STATUS_MEDIA_WRITE_PROTECTED";
        case STATUS_INVALID_INFO_CLASS:   return "STATUS_INVALID_INFO_CLASS";
        case STATUS_INFO_LENGTH_MISMATCH: return "STATUS_INFO_LENGTH_MISMATCH";
        case STATUS_BUFFER_OVERFLOW:      return "STATUS_BUFFER_OVERFLOW";
        case STATUS_NOT_SUPPORTED:        return "STATUS_NOT_SUPPORTED";
        case STATUS_INVALID_USER_BUFFER:  return "STATUS_INVALID_USER_BUFFER";
        case STATUS_NO_MORE_ENTRIES:      return "STATUS_NO_MORE_ENTRIES";
        default:                          return "STATUS_UNKNOWN";
    }
}

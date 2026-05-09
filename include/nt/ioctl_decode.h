#ifndef IOCTL_DECODE_H
#define IOCTL_DECODE_H

#include "nt/ntdef.h"

#define IOCTL_DEVICE_TYPE(code)   (((code) >> 16) & 0xFFFF)
#define IOCTL_ACCESS(code)        (((code) >> 14) & 0x3)
#define IOCTL_FUNCTION(code)      (((code) >> 2) & 0xFFF)

const char* ioctl_method_to_string(ULONG method);
const char* ioctl_access_to_string(ULONG access);

#endif

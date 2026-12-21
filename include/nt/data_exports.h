#ifndef DATA_EXPORTS_H
#define DATA_EXPORTS_H

#include <stddef.h>
#include <stdint.h>

extern unsigned char KeNumberProcessors;
extern void* MmHighestUserAddress;
extern void* IoFileObjectType;
extern void* PsThreadType;
extern void* ExEventObjectType;
extern uint32_t LwkCurrentProcessorNumber;

#endif

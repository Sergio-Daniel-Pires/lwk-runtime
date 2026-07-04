#include "nt/data_exports.h"
#include "nt/object_manager.h"

unsigned char KeNumberProcessors = 4;

void* MmHighestUserAddress = (void*)0x00007FFFFFFEFFFFULL;

void* IoFileObjectType = &g_lwk_file_object_type;

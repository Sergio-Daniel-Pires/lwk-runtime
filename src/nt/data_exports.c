#include "nt/data_exports.h"
#include "nt/object_manager.h"

static LWK_OBJECT_TYPE g_lwk_thread_object_type = {
    "Thread", LWK_OBJECT_TYPE_THREAD
};
static LWK_OBJECT_TYPE g_lwk_event_object_type = {
    "Event", LWK_OBJECT_TYPE_EVENT
};

unsigned char KeNumberProcessors = 4;

void* MmHighestUserAddress = (void*)0x00007FFFFFFEFFFFULL;

void* IoFileObjectType = &g_lwk_file_object_type;
void* PsThreadType = &g_lwk_thread_object_type;
void* ExEventObjectType = &g_lwk_event_object_type;
uint32_t LwkCurrentProcessorNumber = 0;

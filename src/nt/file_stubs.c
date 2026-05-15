#include "nt/file_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/object_manager.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

__attribute__((ms_abi))
NTSTATUS ZwClose(void* Handle) {
    runtime_trace_stub_call("ZwClose");
    runtime_trace_event("ZwClose", (uintptr_t)Handle, 0, 0, 0, 0, 0, NULL);

    if (!Handle) {
        runtime_trace_stub_failure("ZwClose", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    lwk_object_table_close_handle((uint64_t)Handle);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwFlushBuffersFile(void* Handle) {
    runtime_trace_stub_call("ZwFlushBuffersFile");
    runtime_trace_event("ZwFlush", (uintptr_t)Handle, 0, 0, 0, 0, 0, NULL);
    (void)Handle;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                    void* ApcContext, void* IoStatusBlock,
                    void* Buffer, unsigned long Length,
                    void* ByteOffset, void* Key) {
    runtime_trace_stub_call("ZwReadFile");
    runtime_trace_event("ZwReadFile", (uintptr_t)Handle, (uintptr_t)Buffer, Length, 0, 0, 0, NULL);
    (void)Event; (void)ApcRoutine;
    (void)ApcContext; (void)ByteOffset; (void)Key;

    unsigned long actual = 0;
    if (Buffer && Length >= 52) {
        actual = 52;
        memset(Buffer, 0, actual);
        ((uint8_t*)Buffer)[0] = 0x2c;  // header matching write format
    } else if (Buffer && Length > 0) {
        actual = Length < 64 ? Length : 64;
        memset(Buffer, 0, actual);
    }

    if (IoStatusBlock) {
        uintptr_t* iob = (uintptr_t*)IoStatusBlock;
        iob[0] = 0;         // STATUS_SUCCESS
        iob[1] = actual;    // bytes read
    }

    fprintf(stderr, "[ZwReadFile] h=0x%lx len=%lu => Info=%lu\n",
            (unsigned long)(uintptr_t)Handle, Length, actual);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                     void* ApcContext, void* IoStatusBlock,
                     void* Buffer, unsigned long Length,
                     void* ByteOffset, void* Key) {
    runtime_trace_stub_call("ZwWriteFile");
    runtime_trace_event("ZwWriteFile", (uintptr_t)Handle, (uintptr_t)Buffer, Length, 0, 0, 0, NULL);
    (void)Event; (void)ApcRoutine;
    (void)ApcContext; (void)ByteOffset; (void)Key;

    if (IoStatusBlock) {
        uintptr_t* iob = (uintptr_t*)IoStatusBlock;
        uintptr_t status_before = iob[0];
        uintptr_t info_before  = iob[1];
        iob[0] = 0;             // STATUS_SUCCESS
        iob[1] = (uintptr_t)Length; // Information = bytes written
        fprintf(stderr, "[ZwWriteFile] IO_STATUS_BLOCK at %p: Status %p→0 Info %p→%lu\n",
                IoStatusBlock, (void*)status_before, (void*)info_before, Length);
    } else {
        fprintf(stderr, "[ZwWriteFile] IO_STATUS_BLOCK = NULL\n");
    }

    if (Buffer && Length > 0 && Length < 4096) {
        const unsigned char* b = (const unsigned char*)Buffer;
        int is_text = 1;
        for (unsigned long i = 0; i < Length && i < 128; i++) {
            if (b[i] < 0x20 && b[i] != 0x0a && b[i] != 0x0d && b[i] != 0x09) {
                is_text = 0; break;
            }
        }
        if (is_text) {
            char preview[512]; size_t p = 0;
            for (unsigned long i = 0; i < Length && p < 500; i++)
                preview[p++] = (b[i] >= 0x20 && b[i] < 0x7f) ? b[i] : (b[i] == 0x0a ? '\n' : '.');
            preview[p] = 0;
            fprintf(stderr, "[ZwWriteFile] TEXT handle=0x%lx len=%lu: %s\n",
                    (unsigned long)(uintptr_t)Handle, Length, preview);
        }
        char hex_buf[256];
        size_t off = 0;
        for (unsigned long i = 0; i < Length && i < 64; i++)
            off += snprintf(hex_buf + off, sizeof(hex_buf) - off, "%02x", b[i]);
        LOG_INFO("[ZwWriteFile] handle=0x%lx len=%lu buf=%.80s", (unsigned long)(uintptr_t)Handle, Length, hex_buf);
        if (Length >= 2 && Length < 64) {
            int is_ascii = 1;
            for (unsigned long i = 0; i < Length; i++) {
                if (b[i] < 0x20 && b[i] != 0x0a && b[i] != 0x0d) { is_ascii = 0; break; }
            }
            char txt[128]; size_t t = 0;
            for (unsigned long i = 0; i < Length && t < sizeof(txt)-1; i++)
                txt[t++] = (b[i] >= 0x20 && b[i] < 0x7f) ? b[i] : '.';
            txt[t] = 0;
            if (is_ascii) fprintf(stderr, "[ZwWriteFile] ASCII: %s\n", txt);
            else fprintf(stderr, "[ZwWriteFile] BINARY (non-printable)\n");
        }
    }
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS IoCreateFileEx(
    void** FileHandle,
    unsigned long DesiredAccess,
    void* ObjectAttributes,
    void* IoStatusBlock,
    void* AllocationSize,
    unsigned long FileAttributes,
    unsigned long ShareAccess,
    unsigned long Disposition,
    unsigned long CreateOptions,
    void* EaBuffer,
    unsigned long EaLength,
    unsigned long CreateFileType,
    void* ExtraCreateParameters,
    unsigned long Options,
    void* DriverContext)
{
    runtime_trace_stub_call("IoCreateFileEx");
    fprintf(stderr, "[IO_CREATE_FILE_EX_CALLED] FileHandle=%p IoStatusBlock=%p Access=0x%lx Disp=%lu Opt=0x%lx\n",
            (void*)FileHandle, IoStatusBlock, DesiredAccess, Disposition, CreateOptions);

    // Log OBJECT_ATTRIBUTES path
    if (ObjectAttributes) {
        uint8_t* oa = (uint8_t*)ObjectAttributes;
        uint32_t oa_len = *(uint32_t*)(oa + 0);
        uintptr_t root_dir = *(uintptr_t*)(oa + 8);
        void* object_name = *(void**)(oa + 0x10);
        fprintf(stderr, "[IoCreateFileEx] ObjAttr=%p len=%u RootDir=0x%lx ObjName=%p\n",
                ObjectAttributes, oa_len, (unsigned long)root_dir, object_name);
        if (object_name) {
            uint8_t* us = (uint8_t*)object_name;
            uint16_t us_len = *(uint16_t*)(us + 0);
            uint16_t us_max = *(uint16_t*)(us + 2);
            void* us_buf   = *(void**)(us + 8);
            fprintf(stderr, "[IoCreateFileEx]   ObjName: len=%u max=%u buf=%p\n",
                    us_len, us_max, us_buf);
            if (us_buf && us_len > 0 && us_len < 512) {
                char path[256]; int pi = 0;
                const uint16_t* wbuf = (const uint16_t*)us_buf;
                for (int i = 0; i < (int)(us_len/2) && pi < (int)sizeof(path)-1; i++) {
                    uint16_t wc = wbuf[i];
                    path[pi++] = (wc >= 32 && wc < 127) ? (char)wc : '?';
                }
                path[pi] = 0;
                fprintf(stderr, "[IoCreateFileEx]   PATH: %s\n", path);
            }
        }
    } else {
        fprintf(stderr, "[IoCreateFileEx] ObjAttr=NULL\n");
    }

    static int if_create_count = 0;
    if_create_count++;
    void* caller_ret = __builtin_return_address(0);
    uintptr_t caller_off = (uintptr_t)caller_ret - g_bp_image_base;
    LOG_INFO("[IoCreateFileEx #%d] caller=image+0x%lx FileHandle=%p",
             if_create_count, (unsigned long)caller_off, (void*)FileHandle);

    if (!FileHandle) {
        return STATUS_INVALID_PARAMETER;
    }

    FILE_OBJECT* file = calloc(1, sizeof(FILE_OBJECT));
    if (!file) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    file->Type = 5;
    file->Size = sizeof(FILE_OBJECT);

    uint64_t handle_val = 0;
    if (!lwk_object_table_create_handle(file, LWK_OBJECT_TYPE_FILE, &handle_val)) {
        free(file);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    *FileHandle = (void*)handle_val;

    if (IoStatusBlock) {
        uintptr_t* iob = (uintptr_t*)IoStatusBlock;
        uintptr_t s_before = iob[0], i_before = iob[1];
        iob[0] = 0;          // STATUS_SUCCESS
        iob[1] = 1;          // FILE_OPENED (or FILE_CREATED)
        fprintf(stderr, "[IoCreateFileEx] IO_STATUS_BLOCK at %p: Status %p→0 Info %p→1 handle=0x%lx\n",
                IoStatusBlock, (void*)s_before, (void*)i_before, handle_val);
    } else {
        fprintf(stderr, "[IoCreateFileEx] IO_STATUS_BLOCK = NULL\n");
    }

    {
        char txt[96];
        snprintf(txt, sizeof(txt), "file=%p low32=0x%08x handle=0x%lx",
                 (void*)file, (uint32_t)(uintptr_t)file, (unsigned long)handle_val);
        runtime_trace_event("IoCreateFileEx",
            (uintptr_t)file, handle_val, 0, 0,
            handle_val, 0, txt);
    }

    return STATUS_SUCCESS;
}

// ---- ZwOpenFile / ZwQueryInformationFile ----

__attribute__((ms_abi))
NTSTATUS ZwOpenFile(
    void** FileHandle,
    unsigned long DesiredAccess,
    void* ObjectAttributes,
    void* IoStatusBlock,
    unsigned long ShareAccess,
    unsigned long OpenOptions)
{
    runtime_trace_stub_call("ZwOpenFile");
    char path[256] = "?";
    if (ObjectAttributes) {
        void* obj_name = *(void**)((uint8_t*)ObjectAttributes + 0x10);
        if (obj_name) {
            uint16_t us_len = *(uint16_t*)((uint8_t*)obj_name + 0);
            void* us_buf = *(void**)((uint8_t*)obj_name + 8);
            if (us_buf && us_len > 0 && us_len < 512) {
                int pi = 0;
                const uint16_t* wbuf = (const uint16_t*)us_buf;
                for (int i = 0; i < (int)(us_len/2) && pi < 250; i++)
                    path[pi++] = (wbuf[i] >= 32 && wbuf[i] < 127) ? (char)wbuf[i] : '?';
                path[pi] = 0;
            }
        }
    }
    fprintf(stderr, "[ZwOpenFile] path='%s' Handle=%p\n", path, FileHandle);
    if (IoStatusBlock) {
        uintptr_t* iob = (uintptr_t*)IoStatusBlock;
        fprintf(stderr, "[ZwOpenFile] IO_STATUS: S=%016lx I=%016lx\n", (unsigned long)iob[0], (unsigned long)iob[1]);
    }

    FILE_OBJECT* file = calloc(1, sizeof(FILE_OBJECT));
    if (!file) { if (IoStatusBlock) { uintptr_t* iob = (uintptr_t*)IoStatusBlock; iob[0] = STATUS_INSUFFICIENT_RESOURCES; iob[1] = 0; } return STATUS_INSUFFICIENT_RESOURCES; }
    file->Type = 5; file->Size = sizeof(FILE_OBJECT);
    uint64_t hv = 0;
    lwk_object_table_create_handle(file, LWK_OBJECT_TYPE_FILE, &hv);
    *FileHandle = (void*)hv;
    if (IoStatusBlock) { uintptr_t* iob = (uintptr_t*)IoStatusBlock; iob[0] = 0; iob[1] = 1; }
    fprintf(stderr, "[ZwOpenFile] success handle=0x%lx\n", hv);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwQueryInformationFile(
    void* FileHandle, void* IoStatusBlock, void* FileInformation,
    unsigned long Length, unsigned long FileInformationClass)
{
    fprintf(stderr, "[ZwQueryInformationFile] handle=%p buf=%p len=%lu class=%lu\n",
            FileHandle, FileInformation, Length, FileInformationClass);
    if (IoStatusBlock) {
        uintptr_t* iob = (uintptr_t*)IoStatusBlock;
        fprintf(stderr, "[ZwQueryInformationFile] IO_STATUS before: S=%016lx I=%016lx\n", (unsigned long)iob[0], (unsigned long)iob[1]);
    }

    unsigned long info_sz = 0;
    const char* cn = "?";
    switch (FileInformationClass) {
        case 4:  // FileBasicInformation 40b
            if (Length >= 40 && FileInformation) memset(FileInformation, 0, 40);
            info_sz = 40; cn = "Basic"; break;
        case 5:  // FileStandardInformation 24b
            if (Length >= 24 && FileInformation) {
                struct { int64_t Alloc; int64_t End; uint32_t Links; uint8_t Del; uint8_t Dir; } *si = FileInformation;
                memset(si, 0, sizeof(*si)); si->Links = 1;
            }
            info_sz = 24; cn = "Standard"; break;
        case 9:  // FileNameInformation
            if (Length >= 6 && FileInformation) {
                uint32_t* fl = (uint32_t*)FileInformation;
                *fl = 2; ((uint16_t*)(fl+1))[0] = '?';
            }
            info_sz = 6; cn = "Name"; break;
        case 14: // FilePositionInformation 8b
            if (Length >= 8 && FileInformation) *(uint64_t*)FileInformation = 0;
            info_sz = 8; cn = "Position"; break;
        case 34: // FileNetworkOpenInformation 56b
            if (Length >= 56 && FileInformation) memset(FileInformation, 0, 56);
            info_sz = 56; cn = "NetOpen"; break;
        default:
            fprintf(stderr, "[ZwQueryInformationFile] UNKNOWN class=%lu\n", FileInformationClass);
            if (IoStatusBlock) { uintptr_t* iob = (uintptr_t*)IoStatusBlock; iob[0] = 0xC0000365; iob[1] = 0; }
            return 0xC0000365;
    }

    if (IoStatusBlock) { uintptr_t* iob = (uintptr_t*)IoStatusBlock; iob[0] = 0; iob[1] = info_sz; }
    fprintf(stderr, "[ZwQueryInformationFile] success class=%s sz=%lu\n", cn, info_sz);
    return STATUS_SUCCESS;
}

#ifdef _WIN32
/* test_execution_trace uses ptrace (Linux-specific) */
int main(void) { return 0; }
#else
#include "pe/pe_loader.h"
#include "nt/utf16.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <unistd.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

// Simple tracer for debugging
void trace_execution(pid_t pid) {
    int status;
    long counter = 0;
    
    printf("=== Starting execution trace ===\n");
    fflush(stdout);
    
    while (1) {
        // Wait for child to stop
        waitpid(pid, &status, 0);
        
        if (WIFEXITED(status)) {
            printf("Child exited with status %d\n", WEXITSTATUS(status));
            break;
        }
        
        if (WIFSIGNALED(status)) {
            printf("Child killed by signal %d\n", WTERMSIG(status));
            break;
        }
        
        // Get register state
        struct user_regs_struct regs;
        ptrace(PTRACE_GETREGS, pid, NULL, &regs);
        
        // Print instruction pointer
        if (counter % 1000 == 0) {
            printf("Instruction #%ld: RIP = 0x%llx\n", counter, regs.rip);
            fflush(stdout);
        }
        
        counter++;
        
        // Single step
        ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
    }
    
    printf("=== Execution trace complete ===\n");
    fflush(stdout);
}

int main() {
    printf("=== Execution Trace Test ===\n");
    fflush(stdout);
    
    // Fork to trace child process
    pid_t pid = fork();
    
    if (pid == 0) {
        // Child process - run the driver
        
        // Allow parent to trace
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        
        // Raise SIGSTOP to let parent attach
        raise(SIGSTOP);
        
        // Now load and run driver
        PE_IMAGE img = pe_load(DRIVER_PATH);
        if (!img.base_address) {
            printf("Child: Failed to load PE image\n");
            return 1;
        }
        
        // Apply relocations
        if (pe_apply_relocations(&img) != 0) {
            printf("Child: Failed to apply relocations\n");
            return 1;
        }
        
        // Resolve imports
        if (pe_resolve_imports(&img) != 0) {
            printf("Child: Failed to resolve imports\n");
            return 1;
        }
        
        printf("Child: Calling DriverEntry...\n");
        fflush(stdout);
        
        // Call DriverEntry
        typedef int (*DriverEntry_t)(void* DriverObject, void* RegistryPath);
        DriverEntry_t driver_entry;
        memcpy(&driver_entry, &img.entry_point, sizeof(driver_entry));
        
        // Minimal minimal modeled structures
        typedef struct {
            unsigned short Type;
            unsigned short Size;
        } RUNTIME_DRIVER_OBJECT;
        
        typedef struct {
            unsigned short Length;
            unsigned short MaximumLength;
            uint16_t* Buffer;
        } RUNTIME_UNICODE_STRING;
        
        static uint16_t registry_path[128];
        lwk_utf16_from_ascii(registry_path, 128,
                             "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TestDriver");
        RUNTIME_UNICODE_STRING runtime_registry_path = {
            .Length = (unsigned short)(lwk_utf16_len(registry_path) * sizeof(uint16_t)),
            .MaximumLength = (unsigned short)(lwk_utf16_len(registry_path) * sizeof(uint16_t)),
            .Buffer = registry_path
        };
        
        RUNTIME_DRIVER_OBJECT runtime_driver_obj = {
            .Type = 4,
            .Size = sizeof(RUNTIME_DRIVER_OBJECT)
        };
        
        int result = driver_entry(&runtime_driver_obj, &runtime_registry_path);
        
        printf("Child: DriverEntry returned: %d\n", result);
        return 0;
        
    } else {
        // Parent process - trace child
        int status;
        
        // Wait for child to stop
        waitpid(pid, &status, 0);
        
        if (WIFSTOPPED(status)) {
            printf("Parent: Child stopped, starting trace...\n");
            fflush(stdout);
            
            // Continue child
            ptrace(PTRACE_CONT, pid, NULL, NULL);
            
            // Trace execution
            trace_execution(pid);
        }
    }
    
    return 0;
}
#endif

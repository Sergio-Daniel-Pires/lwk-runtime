#ifndef TRACE_DFG_H
#define TRACE_DFG_H

#include <stdint.h>

typedef enum {
    DFG_NODE_STUB_CALL,
    DFG_NODE_STUB_RETURN,
    DFG_NODE_FILE_READ,
    DFG_NODE_FILE_WRITE,
    DFG_NODE_KUSER_READ,
    DFG_NODE_POOL_ALLOC,
    DFG_NODE_POOL_FIELD,
    DFG_NODE_VM_BLOCK,
    DFG_NODE_BRANCH_GATE,
    DFG_NODE_STATUS,
    DFG_NODE_LOG,
    DFG_NODE_CLEANUP,
    DFG_NODE_REGISTER_WRITE,
    DFG_NODE_UNKNOWN
} DFG_NODE_KIND;

typedef struct {
    uint64_t id;
    DFG_NODE_KIND kind;
    uint64_t step;
    uint64_t image_off;
    char label[128];
    uint64_t value;
    uint64_t aux_value;
    char details[512];
} DFG_NODE;

typedef struct {
    uint64_t from_id;
    uint64_t to_id;
    char reason[128];
} DFG_EDGE;

#define DFG_MAX_NODES 4096
#define DFG_MAX_EDGES 8192

uint64_t dfg_add_node(DFG_NODE_KIND kind,
                      uint64_t step,
                      uint64_t image_off,
                      const char* label,
                      uint64_t value,
                      const char* details);

void dfg_add_edge(uint64_t from_id,
                  uint64_t to_id,
                  const char* reason);

void dfg_export_dot(const char* path);
void dfg_reset(void);

// Register last-producer table for taint tracking
void dfg_reg_write(int reg_index, uint64_t new_value, uint64_t step, uint64_t image_off);
uint64_t dfg_reg_last_node(int reg_index);
uint64_t dfg_reg_last_value(int reg_index);

// Current step tracking (call before each step)
void dfg_set_current_step(uint64_t step, uint64_t image_off);

// VM block summarization — collapses REG_WRITE noise in obfuscated regions
void dfg_vm_block_set_config(int enabled, uint64_t vm_start, uint64_t vm_end, int verbose_regs);
void dfg_vm_block_on_step(uint64_t step, uint64_t image_off);
void dfg_vm_block_flush(uint64_t step, uint64_t image_off, const char* label);

// Semantic-input tracking (remember last node of each type for edge wiring)
void dfg_track_semantic_node(uint64_t node_id);

#endif

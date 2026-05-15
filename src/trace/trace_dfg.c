#include "trace/trace_dfg.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static DFG_NODE  g_dfg_nodes[DFG_MAX_NODES];
static DFG_EDGE  g_dfg_edges[DFG_MAX_EDGES];
static uint64_t  g_dfg_node_count = 0;
static uint64_t  g_dfg_edge_count = 0;
static int       g_dfg_initialized = 0;

static struct {
    uint64_t node_id;
    uint64_t value;
    uint64_t step;
    uint64_t image_off;
} g_dfg_regs[16];

static uint64_t g_dfg_current_step = 0;
static uint64_t g_dfg_current_off = 0;

// VM block summarization
static int    g_vm_summarize = 0;
static int    g_vm_verbose_regs = 0;
static uint64_t g_vm_start = 0;
static uint64_t g_vm_end = 0;

typedef struct {
    int active;
    uint64_t step_start;
    uint64_t step_end;
    uint64_t off_start;
    uint64_t off_end;
    uint64_t input_reg_node[16];
    uint64_t input_reg_value[16];
    uint64_t output_reg_value[16];
    int      output_reg_written[16];
    uint64_t reg_write_count;
    uint64_t instruction_count;
    uint64_t semantic_input_ids[64];
    size_t   semantic_input_count;
} DFG_VM_BLOCK_BUILDER;

static DFG_VM_BLOCK_BUILDER g_vm_block;

// Semantic last-node tracking
static uint64_t g_last_semantic_ids[64];
static size_t   g_last_semantic_count = 0;

static const char* dfg_kind_name(DFG_NODE_KIND k) {
    switch (k) {
        case DFG_NODE_STUB_CALL:    return "STUB_CALL";
        case DFG_NODE_STUB_RETURN:  return "STUB_RETURN";
        case DFG_NODE_FILE_READ:    return "FILE_READ";
        case DFG_NODE_FILE_WRITE:   return "FILE_WRITE";
        case DFG_NODE_KUSER_READ:   return "KUSER_READ";
        case DFG_NODE_POOL_ALLOC:   return "POOL_ALLOC";
        case DFG_NODE_POOL_FIELD:   return "POOL_FIELD";
        case DFG_NODE_VM_BLOCK:     return "VM_BLOCK";
        case DFG_NODE_BRANCH_GATE:  return "BRANCH_GATE";
        case DFG_NODE_STATUS:       return "STATUS";
        case DFG_NODE_LOG:          return "LOG";
        case DFG_NODE_CLEANUP:      return "CLEANUP";
        case DFG_NODE_REGISTER_WRITE: return "REG_WRITE";
        default:                    return "UNKNOWN";
    }
}

static void dfg_ensure_init(void) {
    if (!g_dfg_initialized) {
        memset(g_dfg_nodes, 0, sizeof(g_dfg_nodes));
        memset(g_dfg_edges, 0, sizeof(g_dfg_edges));
        memset(g_dfg_regs, 0, sizeof(g_dfg_regs));
        g_dfg_node_count = 0;
        g_dfg_edge_count = 0;
        g_dfg_initialized = 1;
    }
}

uint64_t dfg_add_node(DFG_NODE_KIND kind,
                      uint64_t step,
                      uint64_t image_off,
                      const char* label,
                      uint64_t value,
                      const char* details) {
    dfg_ensure_init();
    if (g_dfg_node_count >= DFG_MAX_NODES) return 0;

    uint64_t id = ++g_dfg_node_count;
    DFG_NODE* n = &g_dfg_nodes[id - 1];
    n->id = id;
    n->kind = kind;
    n->step = step;
    n->image_off = image_off;
    n->value = value;
    n->aux_value = 0;
    strncpy(n->label, label ? label : "", sizeof(n->label) - 1);
    strncpy(n->details, details ? details : "", sizeof(n->details) - 1);

    return id;
}

void dfg_add_edge(uint64_t from_id, uint64_t to_id, const char* reason) {
    if (!from_id || !to_id) return;
    if (g_dfg_edge_count >= DFG_MAX_EDGES) return;

    DFG_EDGE* e = &g_dfg_edges[g_dfg_edge_count++];
    e->from_id = from_id;
    e->to_id = to_id;
    strncpy(e->reason, reason ? reason : "", sizeof(e->reason) - 1);
}

void dfg_reg_write(int reg_index, uint64_t new_value, uint64_t step, uint64_t image_off) {
    if (reg_index < 0 || reg_index >= 16) return;
    dfg_ensure_init();

    uint64_t old_node = g_dfg_regs[reg_index].node_id;
    uint64_t old_val  = g_dfg_regs[reg_index].value;

    // In VM summarize mode, accumulate instead of creating nodes
    if (g_vm_summarize && g_vm_block.active && !g_vm_verbose_regs) {
        g_vm_block.output_reg_value[reg_index] = new_value;
        g_vm_block.output_reg_written[reg_index] = 1;
        g_vm_block.reg_write_count++;

        g_dfg_regs[reg_index].node_id   = g_dfg_node_count + 1;
        g_dfg_regs[reg_index].value     = new_value;
        g_dfg_regs[reg_index].step      = step;
        g_dfg_regs[reg_index].image_off = image_off;
        return;
    }

    g_dfg_regs[reg_index].node_id   = g_dfg_node_count + 1;
    g_dfg_regs[reg_index].value     = new_value;
    g_dfg_regs[reg_index].step      = step;
    g_dfg_regs[reg_index].image_off = image_off;

    if (new_value != old_val && old_node != 0) {
        char lbl[64];
        snprintf(lbl, sizeof(lbl), "REG_WRITE reg=%d old=0x%llx new=0x%llx",
                 reg_index, (unsigned long long)old_val, (unsigned long long)new_value);
        uint64_t nid = dfg_add_node(DFG_NODE_REGISTER_WRITE, step, image_off,
                                     lbl, new_value, "");
        if (old_node) dfg_add_edge(old_node, nid, "reg overwritten");
        g_dfg_regs[reg_index].node_id = nid;
    }
}

uint64_t dfg_reg_last_node(int reg_index) {
    if (reg_index < 0 || reg_index >= 16) return 0;
    return g_dfg_regs[reg_index].node_id;
}

uint64_t dfg_reg_last_value(int reg_index) {
    if (reg_index < 0 || reg_index >= 16) return 0;
    return g_dfg_regs[reg_index].value;
}

void dfg_set_current_step(uint64_t step, uint64_t image_off) {
    g_dfg_current_step = step;
    g_dfg_current_off = image_off;
}

void dfg_export_dot(const char* path) {
    FILE* f = fopen(path, "w");
    if (!f) { LOG_ERROR("DFG: cannot open %s", path); return; }

    fprintf(f, "digraph vgk_trace {\n");
    fprintf(f, "  rankdir=LR;\n");
    fprintf(f, "  node [fontname=\"monospace\" fontsize=10];\n");
    fprintf(f, "  edge [fontname=\"monospace\" fontsize=8];\n\n");

    for (uint64_t i = 0; i < g_dfg_node_count; i++) {
        DFG_NODE* n = &g_dfg_nodes[i];
        const char* color = "black";
        const char* shape = "ellipse";

        switch (n->kind) {
            case DFG_NODE_STUB_CALL:    shape = "box"; color = "blue"; break;
            case DFG_NODE_STUB_RETURN:  shape = "box"; color = "darkgreen"; break;
            case DFG_NODE_FILE_READ:    shape = "folder"; color = "brown"; break;
            case DFG_NODE_FILE_WRITE:   shape = "folder"; color = "orange"; break;
            case DFG_NODE_KUSER_READ:   shape = "hexagon"; color = "purple"; break;
            case DFG_NODE_POOL_ALLOC:   shape = "component"; color = "darkcyan"; break;
            case DFG_NODE_VM_BLOCK:     shape = "diamond"; color = "gray"; break;
            case DFG_NODE_BRANCH_GATE:  shape = "diamond"; color = "red"; break;
            case DFG_NODE_STATUS:       shape = "octagon"; color = "red"; break;
            case DFG_NODE_LOG:          shape = "note"; color = "darkred"; break;
            case DFG_NODE_CLEANUP:      shape = "invtriangle"; color = "darkorange"; break;
            case DFG_NODE_REGISTER_WRITE: shape = "point"; color = "gray50"; break;
            default: break;
        }

        char escaped_label[256];
        char escaped_details[600];
        {
            int p = 0;
            for (int j = 0; n->label[j] && p < 250; j++) {
                if (n->label[j] == '"' || n->label[j] == '\\') escaped_label[p++] = '\\';
                if (n->label[j] == '\n') escaped_label[p++] = '\\';
                escaped_label[p++] = n->label[j];
            }
            escaped_label[p] = 0;

            p = 0;
            for (int j = 0; n->details[j] && p < 590; j++) {
                if (n->details[j] == '"' || n->details[j] == '\\') escaped_details[p++] = '\\';
                if (n->details[j] == '\n') escaped_details[p++] = '\\';
                escaped_details[p++] = n->details[j];
            }
            escaped_details[p] = 0;
        }

        fprintf(f, "  n%llu [shape=%s color=%s label=\"%s\\nstep=%llu\\noff=0x%llx\\nval=0x%llx%s%s\"];\n",
                (unsigned long long)n->id, shape, color, escaped_label,
                (unsigned long long)n->step, (unsigned long long)n->image_off,
                (unsigned long long)n->value,
                n->details[0] ? "\\n" : "",
                n->details[0] ? escaped_details : "");
    }

    fprintf(f, "\n");

    for (uint64_t i = 0; i < g_dfg_edge_count; i++) {
        DFG_EDGE* e = &g_dfg_edges[i];
        char escaped_reason[160];
        {
            int p = 0;
            for (int j = 0; e->reason[j] && p < 155; j++) {
                if (e->reason[j] == '"' || e->reason[j] == '\\') escaped_reason[p++] = '\\';
                escaped_reason[p++] = e->reason[j];
            }
            escaped_reason[p] = 0;
        }
        fprintf(f, "  n%llu -> n%llu [label=\"%s\"];\n",
                (unsigned long long)e->from_id, (unsigned long long)e->to_id,
                escaped_reason);
    }

    fprintf(f, "}\n");
    fclose(f);

    LOG_INFO("DFG exported: %zu nodes, %zu edges → %s",
             (size_t)g_dfg_node_count, (size_t)g_dfg_edge_count, path);
}

void dfg_reset(void) {
    g_dfg_node_count = 0;
    g_dfg_edge_count = 0;
    g_dfg_initialized = 0;
    memset(g_dfg_regs, 0, sizeof(g_dfg_regs));
    memset(&g_vm_block, 0, sizeof(g_vm_block));
    g_last_semantic_count = 0;
}

void dfg_vm_block_set_config(int enabled, uint64_t vm_start, uint64_t vm_end, int verbose_regs) {
    g_vm_summarize = enabled;
    g_vm_verbose_regs = verbose_regs;
    g_vm_start = vm_start;
    g_vm_end = vm_end;
    LOG_INFO("DFG VM_BLOCK: summarize=%d range=0x%lx-0x%lx verbose_regs=%d",
             enabled, (unsigned long)vm_start, (unsigned long)vm_end, verbose_regs);
}

static void vm_block_flush_internal(uint64_t step, uint64_t off, const char* label) {
    if (!g_vm_block.active) return;

    g_vm_block.step_end = step;
    g_vm_block.off_end = off;
    g_vm_block.active = 0;

    char details[512];
    int dp = snprintf(details, sizeof(details),
                      "steps=%llu-%llu offs=0x%llx-0x%llx reg_writes=%llu",
                      (unsigned long long)g_vm_block.step_start,
                      (unsigned long long)g_vm_block.step_end,
                      (unsigned long long)g_vm_block.off_start,
                      (unsigned long long)g_vm_block.off_end,
                      (unsigned long long)g_vm_block.reg_write_count);

    // Append output register dump
    dp += snprintf(details + dp, sizeof(details) - dp, "\\noutputs:");
    const char* rn[] = {"RAX","RBX","RCX","RDX","RSI","RDI","RBP","RSP","R8","R9","R10","R11","R12","R13","R14","R15"};
    for (int i = 0; i < 16; i++) {
        if (g_vm_block.output_reg_written[i]) {
            dp += snprintf(details + dp, sizeof(details) - dp,
                          "\\n  %s=0x%llx", rn[i],
                          (unsigned long long)g_vm_block.output_reg_value[i]);
        }
    }

    uint64_t nid = dfg_add_node(DFG_NODE_VM_BLOCK,
                                 g_vm_block.step_start,
                                 g_vm_block.off_start,
                                 label ? label : "VM_BLOCK",
                                 g_vm_block.reg_write_count,
                                 details);

    // Connect semantic inputs
    for (size_t si = 0; si < g_vm_block.semantic_input_count; si++) {
        dfg_add_edge(g_vm_block.semantic_input_ids[si], nid, "semantic input");
    }

    // Connect register inputs
    for (int i = 0; i < 16; i++) {
        if (g_vm_block.input_reg_node[i]) {
            dfg_add_edge(g_vm_block.input_reg_node[i], nid, "reg input");
        }
    }

    // Track this VM_BLOCK as a semantic node
    dfg_track_semantic_node(nid);

    // Reset builder
    memset(&g_vm_block, 0, sizeof(g_vm_block));
}

void dfg_vm_block_flush(uint64_t step, uint64_t off, const char* label) {
    vm_block_flush_internal(step, off, label);
}

void dfg_vm_block_on_step(uint64_t step, uint64_t off) {
    if (!g_vm_summarize) return;

    int in_vm = (off >= g_vm_start && off < g_vm_end);

    if (in_vm && !g_vm_block.active) {
        // Entering VM region
        memset(&g_vm_block, 0, sizeof(g_vm_block));
        g_vm_block.active = 1;
        g_vm_block.step_start = step;
        g_vm_block.off_start = off;
        g_vm_block.step_end = step;
        g_vm_block.off_end = off;

        // Snapshot current register producers and values
        for (int i = 0; i < 16; i++) {
            g_vm_block.input_reg_node[i] = g_dfg_regs[i].node_id;
            g_vm_block.input_reg_value[i] = g_dfg_regs[i].value;
        }

        // Copy semantic inputs from last tracking
        g_vm_block.semantic_input_count = g_last_semantic_count;
        if (g_last_semantic_count > 64) g_last_semantic_count = 64;
        for (size_t si = 0; si < g_last_semantic_count; si++) {
            g_vm_block.semantic_input_ids[si] = g_last_semantic_ids[si];
        }

        // Sub-region splits
        const char* auto_label = "VM_BLOCK";
        if (off == g_vm_start) auto_label = "VM_ENTRY";
        else if (off == 0x31dd14) auto_label = "VM_FAIL_SINK_GATE";

        // We'll let the caller flush with proper labels
    } else if (!in_vm && g_vm_block.active) {
        // Exiting VM region — flush
        vm_block_flush_internal(step, off, "VM_BLOCK");
    } else if (in_vm && g_vm_block.active) {
        // Still in VM region
        g_vm_block.step_end = step;
        g_vm_block.off_end = off;
        g_vm_block.instruction_count++;

        // Sub-region flush points
        if (off == 0x31dd14 || off == 0x31e131 || off == 0x31e300) {
            const char* split_label = "VM_BLOCK";
            if (off == 0x31dd14) split_label = "VM_PRE_GATE";
            else if (off == 0x31e131) split_label = "VM_FAIL_DECISION";
            else if (off == 0x31e300) split_label = "VM_CLEANUP_DISPATCH";
            vm_block_flush_internal(step, off, split_label);
        }
    }
}

void dfg_track_semantic_node(uint64_t node_id) {
    if (!node_id) return;
    if (!g_vm_summarize) return;
    if (g_last_semantic_count < 64) {
        g_last_semantic_ids[g_last_semantic_count++] = node_id;
    }
}

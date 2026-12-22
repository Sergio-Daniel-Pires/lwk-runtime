#include "nt/cpu_environment.h"
#include "nt/runtime_event_trace.h"
#include <stdlib.h>
#include <string.h>
#include <cpuid.h>

static int cpuid_strip_hypervisor(void) {
    const char* v = getenv("LWK_CPUID_STRIP_HV");
    return !v || !*v || strcmp(v, "0") != 0;
}

static LWK_CPU_ENVIRONMENT g_cpu = {
    "GenuineIntel", 1, 0, 0, 0, 0, 0, 0
};

/* QEMU/Unicorn executes these architectural MSRs directly.  The target saves,
 * temporarily redirects and restores IA32_LSTAR (0xC0000082), so a read must
 * return the stored value rather than #GP. */
#define LWK_MSR_STAR         0xC0000081u
#define LWK_MSR_LSTAR        0xC0000082u
#define LWK_MSR_CSTAR        0xC0000083u
#define LWK_MSR_FMASK        0xC0000084u
#define LWK_MSR_FSBASE       0xC0000100u
#define LWK_MSR_GSBASE       0xC0000101u
#define LWK_MSR_KERNELGSBASE 0xC0000102u

static uint64_t g_msr_star;
static uint64_t g_msr_lstar;
static uint64_t g_msr_cstar;
static uint64_t g_msr_fmask;
static uint64_t g_msr_fsbase;
static uint64_t g_msr_gsbase;
static uint64_t g_msr_kernelgsbase;

void lwk_cpu_environment_reset(void) {
    memset(&g_cpu, 0, sizeof(g_cpu));
    memcpy(g_cpu.Vendor, "GenuineIntel", 12);
    g_cpu.MaximumBasicLeaf = 1;
    g_msr_star = 0;
    g_msr_lstar = 0;
    g_msr_cstar = 0;
    g_msr_fmask = 0;
    g_msr_fsbase = 0;
    g_msr_gsbase = 0;
    g_msr_kernelgsbase = 0;
}

void lwk_cpu_environment_get(LWK_CPU_ENVIRONMENT* out) {
    if (out) *out = g_cpu;
}

void lwk_cpu_environment_set(const LWK_CPU_ENVIRONMENT* value) {
    if (!value) return;
    g_cpu = *value;
    g_cpu.Vendor[sizeof(g_cpu.Vendor) - 1] = 0;
}

void lwk_cpuid(ULONG leaf, ULONG subleaf, ULONG regs[4]) {
    if (!regs) return;
    memset(regs, 0, sizeof(ULONG) * 4);
    if (leaf == 0) {
        regs[0] = g_cpu.MaximumBasicLeaf;
        memcpy(&regs[1], g_cpu.Vendor + 0, 4);
        memcpy(&regs[3], g_cpu.Vendor + 4, 4);
        memcpy(&regs[2], g_cpu.Vendor + 8, 4);
    } else if (leaf == 1 && subleaf == 0) {
        regs[2] = g_cpu.FeatureEcx;
        regs[3] = g_cpu.FeatureEdx;
    }
    runtime_trace_event("CPUID", leaf, subleaf, regs[0], regs[1],
                        regs[2], STATUS_SUCCESS, NULL);
}

static int msr_implemented(uint32_t msr) {
    if (msr >= 0x40000000u && msr <= 0x400000FFu) return 1;
    if (msr == LWK_MSR_DEBUGCTL) return 1;
    if (msr == 0x1C9u || msr == 0x1D9u || msr == 0x1DBu) return 1;
    if (msr == 0x17u || (msr >= 0x34u && msr <= 0x35u) ||
        msr == 0x3Bu || (msr >= 0x48u && msr <= 0x4Fu) ||
        msr == 0x8Bu || msr == 0xCEu || msr == 0xE2u ||
        (msr >= 0xE7u && msr <= 0xE8u) || msr == 0xFEu ||
        (msr >= 0x10Au && msr <= 0x10Bu) ||
        (msr >= 0x122u && msr <= 0x123u) ||
        msr == 0x198u || (msr >= 0x19Au && msr <= 0x19Cu) ||
        (msr >= 0x1A0u && msr <= 0x1A2u) ||
        (msr >= 0x1B0u && msr <= 0x1B1u) ||
        (msr >= 0x1F2u && msr <= 0x1F3u) ||
        (msr >= 0x280u && msr <= 0x2FFu) ||
        msr == 0x345u || (msr >= 0x38Du && msr <= 0x391u) ||
        (msr >= 0x3F1u && msr <= 0x3F7u) ||
        (msr >= 0x6E0u && msr <= 0x6E1u) ||
        (msr >= 0xC80u && msr <= 0xC82u) ||
        (msr >= 0xC0000081u && msr <= 0xC0000084u) ||
        (msr >= 0xC0000100u && msr <= 0xC0000104u)) return 1;
    return 0;
}

void lwk_cpuid_host(ULONG leaf, ULONG subleaf, ULONG regs[4]) {
    if (!regs) return;
    unsigned int a = 0, b = 0, c = 0, d = 0;
    __cpuid_count((unsigned int)leaf, (unsigned int)subleaf, a, b, c, d);
    regs[0] = (ULONG)a; regs[1] = (ULONG)b;
    regs[2] = (ULONG)c; regs[3] = (ULONG)d;
    if (cpuid_strip_hypervisor()) regs[2] &= ~0x80000000u;
}

void lwk_cpuid_raptorlake(ULONG leaf, ULONG subleaf, ULONG regs[4]) {
    if (!regs) return;
    memset(regs, 0, sizeof(ULONG) * 4);
    {
        const char* hm = getenv("LWK_CPUID_HOST_MODEL");
        if (hm && *hm && strcmp(hm, "0") != 0) {
            lwk_cpuid_host(leaf, subleaf, regs);
            return;
        }
    }
    (void)subleaf;
    switch (leaf) {
    case 0x0:
        regs[0] = 0x20;
        regs[1] = 0x756e6547u; /* Genu */
        regs[2] = 0x6c65746eu; /* ntel */
        regs[3] = 0x49656e69u; /* ineI */
        break;
    case 0x1:
        regs[0] = 0x000b0671u;
        regs[1] = 0x00000800u;
        regs[2] = 0xced82203u;
        if (cpuid_strip_hypervisor())
            regs[2] &= ~0x80000000u;
        regs[3] = 0x078bfbfdu;
        break;
    case 0x2:
        regs[0] = 0x00000001u;
        regs[3] = 0x002c307du;
        break;
    case 0x4:
        regs[0] = 0x00000121u;
        regs[1] = 0x01c0003fu;
        regs[2] = 0x0000003fu;
        regs[3] = 0x00000001u;
        break;
    case 0x6:
        regs[0] = 0x77u;
        regs[1] = 0x2u;
        regs[2] = 0x9u;
        break;
    case 0x7:
        if (subleaf == 0) {
            regs[1] = 0x389u;
        }
        break;
    case 0xd:
        if (subleaf == 0) {
            regs[0] = 0x7u;
            regs[1] = 0x240u;
            regs[2] = 0x340u;
        }
        break;
    case 0x15:
        regs[0] = 2u;
        regs[1] = 156u;
        regs[2] = 38400000u;
        break;
    case 0x16:
        regs[0] = 3000u;
        regs[1] = 5800u;
        regs[2] = 100u;
        break;
    case 0x80000000u:
        regs[0] = 0x80000008u;
        regs[1] = 0x756e6547u;
        regs[2] = 0x6c65746eu;
        regs[3] = 0x49656e69u;
        break;
    case 0x80000001u:
        regs[0] = 0x000b0671u;
        /* RDTSCP (ECX bit 27) is present on the modeled Raptor Lake and
         * matches KUSER_SHARED_DATA.ProcessorFeatures[PF_RDTSCP_...]. */
        regs[2] = 0x08000021u;
        regs[3] = 0x28100800u;
        break;
    case 0x80000002u:
        regs[0] = 0x68743331u; regs[1] = 0x6e654720u;
        regs[2] = 0x746e4920u; regs[3] = 0x52286c65u;
        break;
    case 0x80000003u:
        regs[0] = 0x6f432029u; regs[1] = 0x54286572u;
        regs[2] = 0x6920294du; regs[3] = 0x33312d39u;
        break;
    case 0x80000004u:
        regs[0] = 0x4b303930u;
        break;
    case 0x80000008u:
        regs[0] = 0x302eu;
        break;
    case 0x40000000u:
        if (cpuid_strip_hypervisor())
            break; /* bare metal: no hypervisor vendor leaf */
        regs[0] = 0x40000006u;
        regs[1] = 0x7263694du; /* Micr */
        regs[2] = 0x666f736fu; /* osof */
        regs[3] = 0x76482074u; /* t Hv */
        break;
    case 0x40000001u:
        if (cpuid_strip_hypervisor())
            break;
        regs[0] = 0x31237648u;
        break;
    default:
        break;
    }
}

static int msr_env_value(uint32_t msr, uint64_t* value) {
    const char* env = NULL;
    switch (msr) {
    case 0x0u:
        env = getenv("LWK_MSR_P5_MC_ADDR_VALUE");
        break;
    case 0x4B564D00u:
        env = getenv("LWK_MSR_KVM_WALL_CLOCK_VALUE");
        break;
    default:
        return 0;
    }
    if (!env || !*env) return 0;
    *value = strtoull(env, NULL, 0);
    runtime_trace_event("RDMSR", msr, 0, 0, 0, (uintptr_t)*value,
                        STATUS_SUCCESS, "env model");
    return 1;
}

NTSTATUS lwk_read_msr(uint32_t msr, uint64_t* value) {
    if (!value) return STATUS_INVALID_PARAMETER;
    if (msr_env_value(msr, value)) return STATUS_SUCCESS;
    switch (msr) {
        case LWK_MSR_DEBUGCTL: *value = g_cpu.DebugCtl; break;
        case LWK_MSR_STAR: *value = g_msr_star; break;
        case LWK_MSR_LSTAR: *value = g_msr_lstar; break;
        case LWK_MSR_CSTAR: *value = g_msr_cstar; break;
        case LWK_MSR_FMASK: *value = g_msr_fmask; break;
        case LWK_MSR_FSBASE: *value = g_msr_fsbase; break;
        case LWK_MSR_GSBASE: *value = g_msr_gsbase; break;
        case LWK_MSR_KERNELGSBASE: *value = g_msr_kernelgsbase; break;
        case LWK_MSR_LBR_FROM:
        case LWK_MSR_LBR_TO:
        case LWK_MSR_LASTBRANCH_TOS:
            if (!msr_implemented(msr)) {
                *value = 0;
                runtime_trace_event("RDMSR", msr, 0, 0, 0, 0,
                                    STATUS_NOT_SUPPORTED, "unmodeled MSR");
                return STATUS_NOT_SUPPORTED;
            }
            *value = 0;
            break;
        default:
            if (!msr_implemented(msr)) {
                *value = 0;
                runtime_trace_event("RDMSR", msr, 0, 0, 0, 0,
                                    STATUS_NOT_SUPPORTED, "unmodeled MSR");
                return STATUS_NOT_SUPPORTED;
            }
            *value = 0;
            break;
    }
    runtime_trace_event("RDMSR", msr, 0, 0, 0, (uintptr_t)*value,
                        STATUS_SUCCESS, NULL);
    return STATUS_SUCCESS;
}

NTSTATUS lwk_write_msr(uint32_t msr, uint64_t value) {
    if (!msr_implemented(msr)) return STATUS_NOT_SUPPORTED;
    switch (msr) {
    case LWK_MSR_DEBUGCTL:
        if (value & ~UINT64_C(0xFFC3)) return STATUS_ACCESS_VIOLATION;
        g_cpu.DebugCtl = value;
        return STATUS_SUCCESS;
    case LWK_MSR_STAR: g_msr_star = value; return STATUS_SUCCESS;
    case LWK_MSR_LSTAR: g_msr_lstar = value; return STATUS_SUCCESS;
    case LWK_MSR_CSTAR: g_msr_cstar = value; return STATUS_SUCCESS;
    case LWK_MSR_FMASK: g_msr_fmask = value; return STATUS_SUCCESS;
    case LWK_MSR_FSBASE: g_msr_fsbase = value; return STATUS_SUCCESS;
    case LWK_MSR_GSBASE: g_msr_gsbase = value; return STATUS_SUCCESS;
    case LWK_MSR_KERNELGSBASE: g_msr_kernelgsbase = value; return STATUS_SUCCESS;
    default:
        return STATUS_SUCCESS;
    }
}

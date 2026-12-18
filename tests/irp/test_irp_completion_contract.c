#include "nt/ntdef.h"
#include "driver/dispatch.h"
#include "driver/irp.h"
#include "driver/log.h"
#include <stdint.h>
#include <string.h>

static NTSTATUS g_complete_rc;
static unsigned char g_response[4] = {0x10, 0x00, 0x20, 0xFF};

static int check(int condition, const char* message) {
    if (!condition) {
        LOG_ERROR("FAIL: %s", message);
        return 1;
    }
    return 0;
}

static NTSTATUS __attribute__((ms_abi)) immediate_handler(PDEVICE_OBJECT dev, PIRP irp) {
    (void)dev;
    ULONG code = 0, inlen = 0, outlen = 0;
    void *inbuf = NULL, *outbuf = NULL;
    (void)irp_get_device_control_info(irp, &code, &inbuf, &inlen, &outbuf, &outlen);
    if (outbuf && outlen >= sizeof(g_response))
        memcpy(outbuf, g_response, sizeof(g_response));
    g_complete_rc = irp_complete_ex(irp, STATUS_SUCCESS, sizeof(g_response));
    return STATUS_SUCCESS;
}

static NTSTATUS __attribute__((ms_abi)) late_handler(PDEVICE_OBJECT dev, PIRP irp) {
    (void)dev;
    /* Writes data but deliberately does not complete; completion happens
     * after dispatch returns, through the ownership token. */
    if (irp && irp->AssociatedIrp.SystemBuffer)
        memcpy(irp->AssociatedIrp.SystemBuffer, g_response, sizeof(g_response));
    return STATUS_SUCCESS;
}

static NTSTATUS __attribute__((ms_abi)) pending_handler(PDEVICE_OBJECT dev, PIRP irp) {
    (void)dev;
    (void)irp;
    return STATUS_PENDING;
}

static void setup_dispatch(DRIVER_OBJECT* drv, DEVICE_OBJECT* dev,
                           PDRIVER_DISPATCH handler) {
    memset(drv, 0, sizeof(*drv));
    memset(dev, 0, sizeof(*dev));
    dispatch_initialize(drv);
    dev->DriverObject = drv;
    drv->DeviceObject = dev;
    dispatch_register(drv, IRP_MJ_DEVICE_CONTROL, handler);
}

static PIRP make_irp(unsigned char* output, size_t output_len) {
    unsigned char input[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    return irp_create_device_control(0x9C402408, input, sizeof(input),
                                     output, (ULONG)output_len);
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);
    int failures = 0;

    DRIVER_OBJECT drv;
    DEVICE_OBJECT dev;

    /* Immediate completion inside dispatch, then one bounded finalize. */
    setup_dispatch(&drv, &dev, immediate_handler);
    unsigned char out1[16];
    memset(out1, 0xCC, sizeof(out1));
    PIRP irp = make_irp(out1, sizeof(out1));
    failures += check(irp != NULL, "immediate IRP creation");
    if (irp) {
        g_complete_rc = STATUS_UNSUCCESSFUL;
        NTSTATUS st = dispatch_irp(&drv, &dev, IRP_MJ_DEVICE_CONTROL, irp);
        failures += check(st == STATUS_SUCCESS, "immediate dispatch status");
        failures += check(g_complete_rc == STATUS_SUCCESS, "immediate complete_ex status");
        failures += check(irp_is_completed(irp), "immediate completion not recorded");
        failures += check(!irp_is_finalized(irp), "dispatch must not finalize output");
        failures += check(out1[0] == 0xCC, "dispatch copied output before finalize");
        failures += check(irp_finalize(irp) == STATUS_SUCCESS, "immediate finalize");
        failures += check(irp_is_finalized(irp), "immediate finalized indicator");
        failures += check(memcmp(out1, g_response, sizeof(g_response)) == 0,
                          "immediate output mismatch");
        for (size_t i = sizeof(g_response); i < sizeof(out1); i++)
            failures += check(out1[i] == 0xCC, "immediate sentinel modified");

        NTSTATUS dup = irp_complete_ex(irp, STATUS_ACCESS_DENIED, 8);
        failures += check(dup == STATUS_UNSUCCESSFUL, "duplicate completion accepted");
        failures += check(irp_get_duplicate_completion_count(irp) == 1,
                          "duplicate count not recorded");
        failures += check(irp_get_completion_status(irp) == STATUS_SUCCESS,
                          "duplicate changed first completion status");
        failures += check(irp_get_completion_information(irp) == sizeof(g_response),
                          "duplicate changed first completion information");
        failures += check(irp_finalize(irp) == STATUS_SUCCESS,
                          "re-finalize after duplicate must not fail first payload");
        failures += check(memcmp(out1, g_response, sizeof(g_response)) == 0,
                          "duplicate altered first output");
        irp_free(irp);
    }

    /* Late completion after dispatch returned. */
    setup_dispatch(&drv, &dev, late_handler);
    unsigned char out2[16];
    memset(out2, 0x7E, sizeof(out2));
    irp = make_irp(out2, sizeof(out2));
    failures += check(irp != NULL, "late IRP creation");
    if (irp) {
        NTSTATUS st = dispatch_irp(&drv, &dev, IRP_MJ_DEVICE_CONTROL, irp);
        failures += check(st == STATUS_SUCCESS, "late dispatch status");
        failures += check(!irp_is_completed(irp), "late handler should not complete");
        failures += check(irp_finalize(irp) == STATUS_INVALID_DEVICE_REQUEST,
                          "finalize without explicit completion must fail");
        failures += check(out2[0] == 0x7E, "output copied without completion");
        uint64_t id = irp_get_request_id(irp);
        failures += check(id != 0, "late request id");
        failures += check(irp_complete_request(irp, id + 1, STATUS_SUCCESS, 4) ==
                          STATUS_INVALID_HANDLE, "stale token accepted");
        failures += check(!irp_is_completed(irp), "stale token marked completed");
        failures += check(irp_complete_request(irp, id, STATUS_SUCCESS, 4) == STATUS_SUCCESS,
                          "late completion with token failed");
        failures += check(irp_finalize(irp) == STATUS_SUCCESS, "late finalize failed");
        failures += check(memcmp(out2, g_response, sizeof(g_response)) == 0,
                          "late response output mismatch");
        for (size_t i = sizeof(g_response); i < sizeof(out2); i++)
            failures += check(out2[i] == 0x7E, "late sentinel modified");
        failures += check(irp_free_request(irp, id + 1) == STATUS_INVALID_HANDLE,
                          "stale free token accepted");
        failures += check(irp_free_request(irp, id) == STATUS_SUCCESS, "token free failed");
    }

    /* Pending return: no completion inferred; no finalize/copy. */
    setup_dispatch(&drv, &dev, pending_handler);
    unsigned char out3[16];
    memset(out3, 0x3C, sizeof(out3));
    irp = make_irp(out3, sizeof(out3));
    failures += check(irp != NULL, "pending IRP creation");
    if (irp) {
        NTSTATUS st = dispatch_irp(&drv, &dev, IRP_MJ_DEVICE_CONTROL, irp);
        failures += check(st == STATUS_PENDING, "pending dispatch status");
        failures += check(!irp_is_completed(irp), "pending inferred completion");
        failures += check(irp_finalize(irp) == STATUS_INVALID_DEVICE_REQUEST,
                          "pending finalize must fail");
        failures += check(out3[0] == 0x3C, "pending copied output");
        failures += check(irp_complete_ex(irp, STATUS_PENDING, 0) ==
                          STATUS_INVALID_DEVICE_REQUEST,
                          "complete_ex accepted STATUS_PENDING");
        irp_free(irp);
    }

    /* Ownership prevents free while dispatch is active. */
    setup_dispatch(&drv, &dev, late_handler);
    unsigned char out4[8];
    irp = make_irp(out4, sizeof(out4));
    failures += check(irp != NULL, "active dispatch IRP creation");
    if (irp) {
        uint64_t id = irp_get_request_id(irp);
        failures += check(irp_dispatch_begin(irp) == STATUS_SUCCESS,
                          "dispatch_begin failed");
        failures += check(irp_free_request(irp, id) == STATUS_UNSUCCESSFUL,
                          "free while dispatch active must fail");
        irp_dispatch_end(irp);
        failures += check(irp_free_request(irp, id) == STATUS_SUCCESS,
                          "free after dispatch_end failed");
    }

    if (failures) {
        LOG_ERROR("FAIL: test_irp_completion_contract failures=%d", failures);
        return 1;
    }
    LOG_INFO("PASS: test_irp_completion_contract");
    return 0;
}

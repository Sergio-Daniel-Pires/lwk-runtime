#!/usr/bin/env bash
set -euo pipefail

# Defaults
VERBOSE=false

# Simple output functions
info() {
    echo "[INFO] $*"
}

warn() {
    echo "[WARN] $*"
}

error() {
    echo "[ERROR] $*" >&2
}

debug() {
    if [[ "$VERBOSE" == true ]]; then
        echo "[DEBUG] $*"
    fi
}

# Print usage
usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Run tests for compat-runtime.

Options:
    -v, --verbose    Enable verbose output
    -h, --help       Show this help message
EOF
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -v|--verbose)
            VERBOSE=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            error "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

# Ensure we are in the project root
if [[ ! -f "CMakeLists.txt" ]]; then
    error "CMakeLists.txt not found. Please run this script from the project root."
    exit 1
fi

# Build directory
BUILD_DIR="build"

# Step 1: Configure if build directory doesn't exist
if [[ ! -d "$BUILD_DIR" ]]; then
    info "Build directory not found, running cmake..."
    debug "cmake -B $BUILD_DIR"
    cmake -B "$BUILD_DIR"
else
    debug "Build directory exists, skipping cmake"
fi

# Step 2: Build the project
info "Building project..."
if [[ "$VERBOSE" == true ]]; then
    make -C "$BUILD_DIR"
else
    make -C "$BUILD_DIR" > /dev/null
fi

# Step 3: Run unit tests
info "Running unit tests..."
UNIT_TESTS=("test_pe_loader" "test_pe_reloc" "test_pe_imports" "test_iat_write" "test_iat_debug" "test_execution_trace" "test_ntcrt_stubs" "test_pool_stubs" "test_file_stubs" "test_time_stubs" "test_trap_stubs" "test_sync_stubs" "test_system_stubs" "test_kuser_shared_data_mapping" "test_kuser_shared_data_patch" "test_import_registry" "test_import_audit_sioctl" "test_import_audit_categories" "test_irp_create_basic" "test_irp_buffered_create" "test_irp_buffered_copy_back" "test_irp_buffered_copy_back_information" "test_irp_buffered_copy_back_clamped" "test_irp_buffered_input_output_same_system_buffer" "test_irp_device_control_layout_offsets" "test_irp_direct_mdl_byte_count" "test_irp_get_device_control_info_buffered" "test_irp_buffer_sentinel" "test_irp_completion_contract" "test_irp_guest_dispatch" "test_device_namespace" "test_dispatch_sets_stack_device_object" "test_dispatch_missing_handler" "test_dispatch_calls_registered_handler" "test_runtime_mdl_helpers" "test_ioctl_method_decode" "test_ntstatus_decode" "test_driver_ioctl_matrix" "test_driver_ioctl" "test_driver_runtime_api")
FAILED=0
PASSED=0

for test in "${UNIT_TESTS[@]}"; do
    TEST_PATH="$BUILD_DIR/$test"

    if [[ ! -x "$TEST_PATH" ]]; then
        warn "Test not found (skipping): $TEST_PATH"
        continue
    fi

    debug "Running $test..."

    if [[ "$VERBOSE" == true ]]; then
        timeout 3 "$TEST_PATH"
    else
        timeout 3 "$TEST_PATH" > /dev/null 2>&1
    fi

    RESULT=$?

    if [[ $RESULT -eq 0 ]]; then
        info "$test: PASSED"
        PASSED=$((PASSED + 1))
    else
        error "$test: FAILED (exit code $RESULT)"
        FAILED=$((FAILED + 1))
    fi
done

# Step 4: Test driver loading
info "Testing driver loading..."
DRIVER_TEST="$BUILD_DIR/run_driver"
DRIVER_FILE="data/drivers/sioctl.sys"

if [[ ! -x "$DRIVER_TEST" ]]; then
    error "Driver test executable not found: $DRIVER_TEST"
    exit 1
fi

if [[ ! -f "$DRIVER_FILE" ]]; then
    error "Driver file not found: $DRIVER_FILE"
    exit 1
fi

debug "Running $DRIVER_TEST $DRIVER_FILE..."
if [[ "$VERBOSE" == true ]]; then
    if timeout 5 "$DRIVER_TEST" "$DRIVER_FILE"; then
        info "driver_load: PASSED"
        ((PASSED++))
    else
        error "driver_load: FAILED"
        ((FAILED++))
    fi
else
    if timeout 5 "$DRIVER_TEST" "$DRIVER_FILE" > /dev/null 2>&1; then
        info "driver_load: PASSED"
        ((PASSED++))
    else
        error "driver_load: FAILED"
        ((FAILED++))
    fi
fi

# Step 5: Summary
info "=== Test Summary ==="
info "Passed: $PASSED"
info "Failed: $FAILED"

if [[ $FAILED -eq 0 ]]; then
    info "All tests passed!"
    exit 0
else
    error "Some tests failed."
    exit 1
fi
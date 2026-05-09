LWK Runtime
===========

LWK Runtime is a lightweight compatibility runtime for loading, inspecting,
auditing, and controlled execution of PE-based kernel driver images in
user mode.

The project focuses on modeling a small subset of NT-style kernel interfaces
well enough to support import auditing, runtime diagnostics, and selected
driver execution paths.

Status
------

LWK currently supports:

- loading PE-based ``.sys`` images;
- applying base relocations;
- resolving registered imports;
- auditing unresolved imports, implemented stubs, failure stubs,
  instrumented stubs, and blockers;
- initializing modeled ``DRIVER_OBJECT`` and ``DEVICE_OBJECT`` structures;
- creating modeled IRPs;
- dispatching ``IRP_MJ_DEVICE_CONTROL`` requests;
- handling common IOCTL transfer methods;
- returning modeled ``IoStatus.Status`` and ``IoStatus.Information`` values;
- running selected driver paths through a local command-line tool.

Safety Model
------------

LWK does not blindly execute a driver's entry point.

Before execution, the import audit checks whether the image still depends on
unresolved imports or blocker APIs.

A driver should only be considered safe for regular entry-point execution when:

::

   unresolved == 0
   blockers == 0
   safe_to_call_driverentry == true

Until then, the expected workflow is:

::

   load image
   apply relocations
   audit imports
   classify unresolved imports
   add modeled stubs or traps
   test behavior
   repeat

Import Classification
---------------------

Imports can be classified as:

``IMPLEMENTED``
   A modeled implementation exists and is expected to provide useful behavior.

``FAILURE_STUB``
   The function is present, but intentionally returns a controlled failure.

``INSTRUMENTED``
   The function records diagnostic information and may provide limited behavior.

``TRAP``
   The function represents a dangerous or semantically important operation.
   Instead of executing it directly, the runtime should record a diagnostic
   event and stop or alter execution in a controlled way.

``BLOCKER``
   The function must prevent regular entry-point execution until explicitly
   handled.

Local Target Driver Audit
-------------------------

A local target driver can be audited by placing it at:

::

   data/drivers/target_driver.sys

This file is intentionally local-only and should not be committed.

If the file exists, CMake enables the optional target-driver audit executable:

::

   test_import_audit_target_driver

If the file does not exist, that target is skipped.

Build
-----

Configure and build:

::

   cmake -S . -B build
   cmake --build build

Run the local test script:

::

   ./run-test.sh

Run selected test binaries manually:

::

   ./build/test_ntcrt_stubs
   ./build/test_pool_stubs
   ./build/test_file_stubs
   ./build/test_time_stubs
   ./build/test_driver_ioctl
   ./build/test_driver_ioctl_matrix
   ./build/test_import_audit_sioctl

Run the optional local target-driver audit, if available:

::

   ./build/test_import_audit_target_driver

Repository Notes
----------------

Driver binaries are local artifacts and should not be committed.

Markdown files are ignored in this repository. Documentation intended for
version control should use reStructuredText.

Naming Guidelines
-----------------

Prefer neutral compatibility/runtime terminology in file names, functions,
tests, and documentation.

Recommended terms include:

- ``runtime``
- ``compat``
- ``modeled``
- ``instrumented``
- ``synthetic``
- ``target_driver``

Avoid names tied to a specific vendor, product, or protected external driver.

Project Direction
-----------------

The current development direction is incremental:

1. keep PE loading and relocation stable;
2. expand the import registry;
3. classify unresolved imports;
4. implement small, well-tested runtime stubs;
5. add safety traps for dangerous operations;
6. only execute more complex paths after the audit allows it.

The goal is not to emulate an entire kernel. The goal is to build a small,
testable compatibility runtime for controlled driver analysis and execution
experiments.
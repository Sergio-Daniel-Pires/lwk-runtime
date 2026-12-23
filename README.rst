LWK Runtime
===========

LWK Runtime is a userspace compatibility runtime and diagnostics harness for
Windows x86-64 PE kernel driver images. It loads and relocates a driver,
builds a modeled NT-style address space and kernel environment, binds imports
to modeled stubs, and can execute driver entry points and a limited
post-``DriverEntry`` phase under controlled instrumentation.

The project is intended for compatibility research, import auditing, trace
analysis, and controlled execution experiments. It is not a complete kernel
emulator and it does not include or require proprietary Windows system files.

Current Scope
-------------

- PE loading, section mapping, base relocations, exports, and import resolution.
- Import auditing/classification: implemented, failure stub, instrumented,
  trap, blocker, unresolved, missing module, and missing export.
- Modeled guest address space with registered regions, lazy mappings, guest
  stacks/frames, page tables, physical memory, GS/KPCR aliases, and the kernel
  object arena.
- Modeled NT driver environment: ``DRIVER_OBJECT``, ``DEVICE_OBJECT``, IRPs
  and MDLs, registry and filesystem paths, object manager, pool allocator,
  synchronization/timer/system/CI/CNG stubs, CPUID/RDTSC/TSC control, debug
  flags, exception dispatch, and unwind support.
- Native execution backend (default) using the host process, signal-based
  traps, single-step/hardware watchpoints where requested.
- Opt-in Unicorn CPU backend for A/B execution and non-single-step runs.
- Post-``DriverEntry`` system-thread scheduling and optional device/IPC probes.
- RKTRACE emission, chunk checkpoints (CV1), Deep Frame Search, provenance and
  environment-snapshot diagnostics.
- Declarative/dynamic support-module resolution for ``ci.dll``, ``cng.sys``,
  ``ntdll.dll``, and ``ntoskrnl.exe``.

Observed driver status values are terminal diagnostics, not goals. Different
kernel images and modeled environments can legitimately produce different
return values; runtime changes should fix the underlying environmental or
modeling cause rather than force a particular status.

Architecture
------------

The codebase is split by responsibility:

``src/pe/``
    PE parsing, relocations, exports, import audit and import registry.

``src/nt/``
    NT API surface and guest environment: stubs, address space/guest pointers,
    page tables, exceptions, kernel/user shared data, file and sync primitives,
    plus platform-specific helpers.

``src/nt/backends/``
    CPU execution backends. ``native_nt.c`` is the default backend and
    ``unicorn_backend.c`` is built only when Unicorn support is enabled.

``src/driver/``
    Driver object, device, IRP/MDL, dispatch and I/O modeling.

``src/runtime/``
    Shared runtime services: address-space and memory-region helpers, guest
    resources/stacks/frames, scheduler, TSC control, target profile, engine
    file resolution, support-module registry, environment snapshot, guest leak
    audit, post-driver phase, mutation hooks, and target probes.

``src/trace/``
    RKTRACE/chunk support, trace DFG, and Deep Frame Search.

``src/tools/``
    Command-line entry points and server front ends:
    ``lwk_runtime.c`` (driver harness), ``run_driver.c`` (loader/audit tool),
    and ``lwk_ipc_server.c`` (IPC server).

``include/``
    Public headers mirroring the source layout. ``include/runtime/`` holds the
    runtime module APIs, including the internal bridge used by the harness
    modules.

``tests/``
    C unit and integration tests registered in CMake/CTest.

``lwk-tools/``
    Reusable Python/C analysis tools for trace comparison, chunk verification,
    provenance, semantic reduction, RKTRACE inspection, and deep-search reports.
    See ``lwk-tools/README.md``.

Support Modules and Host Files
------------------------------

The runtime does not depend on local hardcoded paths or on the ``fs_x86_64``
bundle. Support images are resolved dynamically by ``src/runtime/support_modules.c``
in this order:

1. an explicit per-module environment override;
2. ``LWK_SYSTEM32_DIR`` / ``LWK_FS_SYSTEM32_DIR``;
3. the engine's ``share/lwk/system32`` directory;
4. the engine's Wine ``x86_64-windows`` directories;
5. for ``ntoskrnl.exe``, the cached kernel image resolver or
   ``LWK_NTOSKRNL_PATH``.

``ci.dll`` and ``cng.sys`` are registered at boot if present. ``ntdll.dll`` and
``ntoskrnl.exe`` are resolved on demand when the guest opens them through the
modeled filesystem. Missing modules are logged (for example
``[SUPPORT_MODULE_MISSING]``) and remain unavailable rather than being invented.

Build
-----

Requirements on Linux x86-64:

- a C11 compiler and CMake 3.10 or newer;
- ``libcurl``, ``zlib``, and OpenSSL development libraries;
- pthreads and ``dl``;
- for ``lwk-tools/``, Python 3.10 (the project Python includes Triton).

Configure and build the native runtime/tests:

::

   cmake -S . -B build-opt
   cmake --build build-opt -j4

The ``lwk-runtime`` executable is configured with a local driver image for
its default integration path. Driver binaries are not tracked in git, so if
``data/drivers/target_driver_newest.sys`` is absent, point CMake at any local
PE driver (or use any tracked test driver path):

::

   cmake -S . -B build-opt -DTARGET_DRIVER_PATH=/path/to/driver.sys
   cmake --build build-opt -j4

Optional Unicorn backend:

::

   cmake -S . -B build-unicorn \
     -DLWK_WITH_UNICORN=ON \
     -DLWK_UNICORN_INCLUDE_DIR=/path/to/unicorn/include \
     -DLWK_UNICORN_LIBRARY=/path/to/libunicorn.a
   cmake --build build-unicorn -j4

Unicorn is never required for the native build. When enabled, the same
``lwk-runtime`` executable selects it with ``LWK_CPU_BACKEND=unicorn``.
Post-``DriverEntry`` system threads and guest dispatch/callback handlers run
through pooled Unicorn ``lwk_unicorn_guest_call_msabi()`` engines with their
own registered guest stacks; the ``.grfn1`` VM handler bank is executed in
host-native windows between Unicorn boundaries discovered from the standard
prologue/epilogue pairs.  ``LWK_POST_DRIVER_IPC_SOCKET`` / ``--ipc-socket``
exposes the driver's device IPC and serves guest IOCTLs (for example the
Vanguard ``0x22C000`` probe).

Running
-------

Basic harness invocation:

::

   ./build-opt/lwk-runtime /path/to/driver.sys
   ./build-opt/lwk-runtime --driver /path/to/driver.sys --ipc-socket /tmp/lwk.sock

The driver path can also be supplied with ``LWK_TARGET_DRIVER_PATH``. Native
execution is the default. Single-step tracing is opt-in through
``LWK_TRACE_FROM_ENTRY=1``; ``LWK_NO_SINGLE_STEP=1`` selects the native
reference execution path. The optional Unicorn backend is selected with:

::

   LWK_CPU_BACKEND=unicorn ./build-opt/lwk-runtime /path/to/driver.sys

Useful environment variables include:

``LWK_ADDRESS_MODE=hybrid``
    Address-space modeling mode (``hybrid`` is the default for the driver
    harness).

``LWK_NT_MODE=image|synthetic``
    Use the cached/downloaded ``ntoskrnl.exe`` image or the synthetic model.

``LWK_NTOSKRNL_PATH``
    Explicit kernel image path; overrides cache lookup.

``LWK_SYSTEM32_DIR`` / ``LWK_FS_SYSTEM32_DIR``
    Explicit support-module directory for ``ci.dll``/``cng.sys``/``ntdll.dll``.

``LWK_TRACE_FROM_ENTRY=1``
    Enable the diagnostic single-step/RKTRACE path.

``LWK_RKTRACE=/path/file.rktrace``
    Write an RKTRACE capture when tracing is enabled.

``LWK_DEEPSEARCH=1``
    Enable Deep Frame Search; summarize with
    ``lwk-tools/deep_search_report.py``.

``LWK_ENV_SNAPSHOT=/path/env.json``
    Write the pre-entry environment snapshot consumed by
    ``lwk-tools/env_contract_audit.py``.

``LWK_VERBOSE_DIAGNOSTICS=1``
    Restore verbose per-step diagnostics while keeping compact health signals.

Additional diagnostic knobs (trace-ignore pairs, hardware watchpoints,
mutation hooks, mutation-of-register-at-RVA, probe traces, deterministic
profiles, and post-driver probes) are documented in ``AGENTS.md`` and the
local ``docs/`` tree. Generated traces, logs, and experimental outputs belong in
``/tmp/opencode`` or ``lwk-tools/out/``, never in the repository root.

Tests
-----

Run the CMake/CTest suite:

::

   ctest --test-dir build-opt --output-on-failure

Run the legacy convenience test script:

::

   ./run-test.sh

Run selected individual binaries (examples):

::

   ./build-opt/test_pe_loader
   ./build-opt/test_ntcrt_stubs
   ./build-opt/test_pool_stubs
   ./build-opt/test_file_stubs
   ./build-opt/test_time_stubs
   ./build-opt/test_irp_buffer_sentinel
   ./build-opt/test_ntstatus

Run the Python tool tests:

::

   PYTHONPATH=lwk-tools /root/.pyenv/versions/3.10.14/bin/python3.10 \
     -m unittest discover -s lwk-tools/tests

Python tooling
--------------

The canonical trace and provenance tools live in ``lwk-tools/``. Common
entry points include:

- ``rktrace.py`` — validate/inspect RKTRACE files and build block indexes;
- ``compare_traces.py`` — normalized trace comparison;
- ``chunk_checkpoint.py`` / ``chunk_verify.py`` — CV1 differential chunk
  checkpoints and domain comparison (FLOW, MEMORY, WRITES, CTRL);
- ``trace_provenance.py`` — register/memory reaching-writer explanations;
- ``semantic_block_reducer.py`` — semantic block reduction;
- ``deep_search_report.py`` — Deep Frame Search tree report;
- ``env_contract_audit.py`` / ``ke_phase_snapshot.py`` — environment snapshot
  auditing;
- ``pwndbg-tmux.sh`` — GDB/pwndbg tmux layout helper.

See ``lwk-tools/README.md`` for the tool inventory and Python requirements.

Repository Notes
----------------

- Driver binaries (``*.sys``), generated traces (``*.rktrace``, ``*.htrace``),
  build directories, local docs, and investigation scratch files are ignored.
  Do not commit local driver images or generated artifacts.
- ``proxy.md`` and ``docs/`` are local working notes and are ignored; the
  tracked README is ``README.rst``. Markdown files are ignored by default, so
  versioned documentation should use reStructuredText.
- Keep analysis scripts and diagnostics out of the source root: reusable tools
  belong in ``lwk-tools/``, tests in ``lwk-tools/tests/`` or ``tests/``, and
  generated output in ``lwk-tools/out/`` or ``/tmp/opencode``.
- Prefer neutral compatibility/runtime terminology in names and documentation:
  ``runtime``, ``compat``, ``modeled``, ``instrumented``, ``synthetic``,
  ``target_driver``. Avoid names tied to a specific vendor or protected
  external driver.

Project Direction
-----------------

The development direction is incremental and evidence-driven:

1. keep PE loading, relocation, import auditing, and the address-space model
   stable;
2. fix environmental/modeling causes exposed by traces and A/B comparisons;
3. expand modeled NT interfaces in small, tested increments;
4. keep native execution as the functional reference and Unicorn as an
   optional comparison/execution backend;
5. preserve diagnostic contracts (RKTRACE, env snapshots, leak audits) while
   keeping the main runtime modular and the repository clean.

The goal is not to emulate an entire kernel, but to build a small, testable
compatibility runtime for controlled driver analysis and execution experiments.

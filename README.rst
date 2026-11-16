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

Pwndbg em Tmux
--------------

Para abrir um GDB com pwndbg em um layout 2x2 (70% para
disassembly/stack e 30% para registradores/backtrace):

::

    ./lwk-tools/pwndbg-tmux.sh ./build/meu_programa

As panes mostram disassembly, registradores, stack e backtrace. Para iniciar
um programa com argumentos, use a sintaxe do GDB:

::

    ./lwk-tools/pwndbg-tmux.sh --args ./build/meu_programa argumento

Para iniciar o programa automaticamente desde a primeira instrucao:

::

    ./lwk-tools/pwndbg-tmux.sh --starti ./build/meu_programa

Para parar automaticamente na entrada real do driver, depois que o wrapper
preencher ``g_driver_entry``:

::

    ./lwk-tools/pwndbg-tmux.sh --starti --driver-entry ./build/meu_programa

O mesmo fluxo pode ser ativado manualmente dentro do GDB com o comando curto
``drentry``.

Dentro do tmux, ``Ctrl-b`` seguido de uma seta seleciona outra pane. Com a
pane selecionada, digite comandos GDB normalmente. ``Ctrl-b`` seguido de
``z`` maximiza a pane atual e ``Ctrl-b`` seguido de ``z`` novamente restaura
o layout 2x2.

Atalhos na pane de disassembly: ``Ctrl-b F7`` faz ``si``, ``Ctrl-b F8`` faz
``ni``, ``Ctrl-b F9`` continua, ``Ctrl-b F10`` mostra instrucoes anteriores ao
PC, ``Ctrl-b F11`` mostra instrucoes ao redor do PC e ``Ctrl-b F12`` cria um
breakpoint no PC atual. Os comandos ``prevpc`` e ``aroundpc`` tambem podem ser
digitados diretamente no GDB.

O GDB da pane ``disasm`` e a unica instancia de depuracao. As outras panes
recebem a saida do pwndbg, portanto ``si``, ``ni``, ``continue``, breakpoints e
buscas atualizam todas elas para o mesmo processo.

A sessao pode ser reaberta com ``tmux attach -t pwndbg`` e encerrada com
``tmux kill-session -t pwndbg``.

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

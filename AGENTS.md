# AGENTS.md

## Rules

- Use `/root/.pyenv/versions/3.10.14/bin/python3.10` for every Python command.
- Verify it first with `/root/.pyenv/versions/3.10.14/bin/python3.10 --version`.
- Read the relevant current document in `docs/` before investigating.
- Before running any Python tool, check `out/`, `proxy.md`, and the relevant
  canonical document for an existing output with the same input/parameters.
  Reuse it instead of rerunning an expensive trace or analysis. Only rerun when
  the input, parameters, or implementation changed, and record the reason.
- Keep the project tree clean: do not leave one-off scripts, generated traces,
  reports, scratch files, or versioned tool variants in the root. Put reusable
  tools in `tools/`, tool tests in `tools/tests/`, LWK runtime tests in
  `tests/`, and historical material in `archive/`.
- Before creating a new analysis script or test, check whether an existing
  canonical tool or test already covers the input and behavior. Extend it when
  practical instead of creating another version-specific file.
- Treat claims as proven facts, observations, or hypotheses; do not promote
  `OBSOLETE` or `INFERENCE` claims in `docs/d449_investigation.md`.

## Objective

Make `test_target_driver_entry_experimental` return:

```text
DriverEntry NTSTATUS = 0 (STATUS_SUCCESS)
```

The current result is `0xD4494E49`. Its arithmetic and propagation are already
documented; the task is to find the incorrect LWK semantic or environmental
input that makes the D449 path occur. Do not force D449 to zero.

## Default Run

Use:

```text
LWK_MOCK_NTOSKRNL=1 LWK_ADDRESS_MODE=hybrid
```

The NT mock is synthetic and needs no kernel PE path. Set `LWK_NTOSKRNL_PATH`
only when intentionally loading a real `ntoskrnl.exe`. `LWK_TRACE_MAX_STEPS`
and `LWK_RKTRACE` are optional diagnostics, not default requirements.

## Investigation Order

```text
target run
  -> RKTRACE / milestones
  -> collapse_jumps_callstack_v11.py
  -> semantic_block_reducer_v18_1.py
  -> tools/compare_trace64_htrace.py
  -> first incorrect LWK environmental input or behavior
```

The Windows reference is `real-800k.htrace` with exactly `800000` HTRACE V1
records. A corresponding mock capture used an `800000`-step cap and expanded
to `710206` events; these are different counts.

## Canonical References

- `docs/project_findings.md`: current operational findings and next steps.
- `docs/d449_investigation.md`: D449 investigation, normative claims, route-gate gap and
  canonical value comparison.
- `docs/trace_htrace_rktrace_comparison.md`: Windows/LWK trace alignment findings.
- `docs/named_blocks.md`: editable manual labels for the target trace.
- `proxy.md`: latest mock-run and reducer artifacts.

## Tools

- `collapse_jumps_callstack_v11.py`: `.trace64`, `.htrace`, `.rktrace` callstack reduction.
- `semantic_block_reducer_v18_1.py`: semantic block reduction and MemorySSA.
- `apply_pe_patches_v23.py`: V23 semantic facts and indirect-target support used by the reducer.
- `semantic_fact_engine_v23.py`: proof-aware semantic fact library used by the patcher/reducer.
- `tools/rktrace_v2.py`: RKTRACE reader/validation.
- `tools/compare_trace64_htrace.py`: legacy `.trace64` versus Windows HTRACE comparison.

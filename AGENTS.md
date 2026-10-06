# AGENTS.md

## Rules

- Use `/root/.pyenv/versions/3.10.14/bin/python3.10` for every Python command (this version has Triton installed).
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
- Do not use the standard `read` tool on huge artifacts such as `events.jsonl`,
  `.htrace`, `.rktrace`, or large CSV/JSONL traces. Use `grep` for narrow
  searches, or a filtered Python 3.10 query that prints only matching records.
- Treat claims as proven facts, observations, or hypotheses; do not promote
  `OBSOLETE` or `INFERENCE` claims in `docs/d449_investigation.md`.
- Use new tmux session for heavy commands such as semantics jsonl.
- Always run the target both with single-step (`LWK_TRACE_FROM_ENTRY=1`) and
  without (`LWK_NO_SINGLE_STEP=1`) to check for native-execution leaks. The
  no-single-step run is the reference and must not fault; if it faults while
  the single-stepped run completes, the harness is doing per-instruction work
  that native execution does not reproduce. Bisect where single-step is
  required with `lwk-tools/bisect_leak.sh` (see
  `docs/leak_bisection_sop.md`). Note that `LWK_TRACE_IGNORE_PAIRS` only turns
  off TF over a region (it does not skip instructions) and `LWK_RKTRACE` only
  controls the capture file, so neither disables single-step.

## Objective

Do not treat `0xD4494E49` as the target to eliminate or force to zero. It is an
observed terminal symptom used to validate progress while investigating the
underlying LWK environmental/modeling contract. The investigation may fix the
environmental cause, but must not optimize for `STATUS_SUCCESS` or rerun broad
reducers/provenance/route analysis without a concrete environmental question.

The completed operational objective is to document and validate the guest
module-identity contract for the GS-derived `PcValue`:

```text
Windows field VA -> Windows module RVA -> guest field VA -> guest PcValue
PcValue belongs to the registered guest module
RtlPcToFileHeader resolves through the normal module registry
```

The current target result may remain `0xD4494E49`; record it as an observed
terminal outcome while working on the specific environmental contract.

## Non-Regression Contracts

### Continuation Dispatch

`0x4BE84` is a continuation offset, never an absolute execution target. When
the continuation consumer is reached, require a nonzero base derived from the
registered target module and a target that belongs to that module. Do not
repair this by writing a literal base through `LWK_MUT_CONT_BASE`.

Before changing continuation behavior, verify the guest stack is registered as
`LWK_REGION_STACK`, `RtlPcToFileHeader` resolves normally, and the setup writer
path is observable. See `archive/docs/continuation_context.md`.

## Default Run

Use:

```text
GS_VARIANT=windows_minimal \
LWK_ADDRESS_MODE=hybrid \
LWK_NT_MODE=image
```

The default investigation uses the real cached/downloaded `ntoskrnl.exe`,
functional guest `#DB` return, and TF-hidden `PUSHFQ` virtualization.
`LWK_NT_MODE=image` uses the cached image when available; set
`LWK_NTOSKRNL_PATH` explicitly only when selecting a particular kernel PE.
`LWK_TRACE_MAX_STEPS` and `LWK_RKTRACE` are optional diagnostics, not default
requirements.
`LWK_GUEST_DB_RETURN` and `LWK_TRACE_HIDE_TF_PUSHFQ` are enabled by default.
Set either variable to `0` only for an explicit A/B comparison, and record both
run parameters and artifacts.

Use `LWK_MOCK_NTOSKRNL=1 LWK_NT_MODE=synthetic` only for an explicit A/B
comparison against the synthetic model. Do not treat a synthetic run as the
default image run.

## Focused Loop Run

For the current LWK image loop investigation, `frame 14` is the operational
target. A finite `1,000,000`-step RKTRACE is the standard focused run:

```text
GS_VARIANT=windows_minimal \
LWK_ADDRESS_MODE=hybrid \
LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 \
LWK_TRACE_MAX_STEPS=1000000 \
LWK_RKTRACE=/tmp/lwk-image-1m-loop.rktrace \
./build/test_target_driver_entry_experimental
```

This limit reaches frame 14 and exposes the stable loop without requiring a
10M capture. In the validated 10M run, frame 14 opened at step `685147` and
the stable repeated region began at `760285`. The representative cycle ends
at `1044937`, so use `LWK_TRACE_MAX_STEPS=1100000` only when a complete first
cycle is required. Do not use the 10M run as the default loop input.

### Skip The Two Dominant Loops

Two repeated regions dominate the full run; each contributes roughly 14M
steps, so when the question is outside them, skip both:

```text
LWK_TRACE_IGNORE_PAIRS=0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE
```

- `0x142D4AFA9:0x142CCBBDA` — **frame 14** A/B loop (HEAD_A `0x142D4AFA9`,
  back-edge `0x142CC30B8`). Confirmed in
  `lwk-tools/out/lwk-16mi-new.events_calltree.txt` as
  `[REPEAT x201] sequence len=5 idx=759974..819786`; the alternation is
  `0x142D4AFA9 -> 0x142CB66EA` (A) / `0x142D4AFF2 -> 0x142D0AD98` (B).
- `0x142D40488:0x142D1A7DE` — **frame 5** companion loop documented in
  `docs/project_findings.md` ("LOOP GRANDE", 248 A/B pairs). The frame 5 gate
  itself is `0x142D0B0D8 -> 0x142D4A00F` (which nests the frame 14 call).

A third loop dominates the single-stepped run with `LWK_POPFQ_VIRTUALIZE=1`
(and any path that diverges before frame 14): the `.riot1` trampoline loop,
entered/back-edged at `0x142DBE18D`, body `0x142DC0446..0x143084168`, exit
branch `jne 0x142CC3D75` (fall-through `0x142CC3D7B`). Observed as
`[REPEAT x137]` in the 1M feature-ON collapse and ~5237 iterations at 12M.
Skip it with:

```text
LWK_TRACE_IGNORE_PAIRS=0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D7B
```

`LWK_TRACE_IGNORE_PAIRS` only turns off TF over the region; it does not skip
instructions (`docs/leak_bisection_sop.md`).

## Unlimited Run

For an unlimited run using the real cached/downloaded Windows kernel image, use:

```text
GS_VARIANT=windows_minimal \
LWK_ADDRESS_MODE=hybrid \
LWK_NT_MODE=image \
LWK_RKTRACE=/tmp/lwk-unlimited-image.rktrace \
./build/test_target_driver_entry_experimental
```

Do not set `LWK_TRACE_MAX_STEPS` for this run and do not set
`LWK_MOCK_NTOSKRNL=1`. `LWK_NT_MODE=image` uses the cached image when available;
set `LWK_NTOSKRNL_PATH` explicitly only when selecting a particular kernel PE.
The output must report `[NT_KERNEL_PE] ... mode=image`; a run reporting
`mode=synthetic` is not an image run, even if its trace is unlimited.

## Canonical Run Logs

The canonical run is expected to emit these compact health signals:

- `[NT_KERNEL_PE] ... mode=image`, confirming the real cached kernel image.
- `[MODULE_IDENTITY]`, confirming the GS-derived `PcValue` module/RVA path.
- `[GS_GUEST_ALIAS]`, confirming the guest-visible GS backing registration.
- `[HOST_LEAK_AUDIT] ... leaks=0`, confirming no modeled host pointer leak.
- `[STUB_CALL_COUNTS] total=<n> unique=<n>`, reporting all calls recorded by
  `runtime_trace_stub_call()` and the number of distinct stub names.
- `driver_status=0x...`, `crashed=0`, and `steps_captured=...` as the terminal
  execution result. `0xD4494E49` remains an observed result, not a success
  criterion.

Per-step `[TF_DB_CLASSIFY]` and repeated `[GUEST_MEMORY_*]` diagnostics are
suppressed by default. Set `LWK_VERBOSE_DIAGNOSTICS=1` for those logs while
keeping the canonical health signals enabled.

## Investigation Order

```text
target run
  -> RKTRACE / milestones
  -> guest module identity and RVA rebasing
  -> normal `RtlPcToFileHeader` registry lookup
  -> isolate the next concrete environmental state/input
  -> document the observed D449 terminal path without forcing its value
```

For a concrete register or stack-slot writer, use the provenance tool with
`--at-rip` plus `--explain-reg` or `--explain-slot`. Do not use the semantic
block reducer as the primary writer-provenance tool; that reducer is for block
semantics and MemorySSA-oriented block analysis.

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

- `tools/collapse_jumps_callstack.py`: `.trace64`, `.htrace`, `.rktrace` callstack reduction.
- `tools/semantic_block_reducer.py`: semantic block reduction and MemorySSA.
- `tools/trace_provenance.py`: register/memory provenance and
  reaching-writer explanations for `semantic_events.jsonl`; use
  `--at-rip ... --explain-reg ...` or `--explain-slot ...`.
- `archive/tools/trace_provenance_v5_trace64.py`: V5 provenance pipeline for
  `.trace64` semantic events, including register and stack-slot writers.
- `tools/apply_pe_patches.py`: semantic facts and indirect-target support used by the reducer.
- `tools/semantic_fact_engine.py`: proof-aware semantic fact library used by the patcher/reducer.
- `tools/rktrace.py`: RKTRACE reader/validation.
- `tools/validate_htrace.py`: Windows HTRACE V1 validation.
- `tools/compare_traces.py`: normalized execution-trace comparison.
- `lwk-tools/bisect_leak.sh`: binary-search the single-step prefix
  (`LWK_TRACE_MAX_STEPS=N`) where native execution first diverges; see
  `docs/leak_bisection_sop.md`.
- `archive/tools/compare_trace64_htrace.py`: legacy `.trace64` versus Windows HTRACE comparison.

## Concise Trace Investigation Workflow

Use this sequence for a concrete environmental/modeling question:

1. Read `docs/project_findings.md`, `docs/d449_investigation.md`,
   `docs/trace_htrace_rktrace_comparison.md`, and `proxy.md` before changing
   code. Check `out/` and `/tmp/opencode/` for an existing artifact with the
   same input and parameters.
2. Verify Python before any Python command:
   ```text
   /root/.pyenv/versions/3.10.14/bin/python3.10 --version
   ```
3. Run the canonical target with:
   ```text
     LWK_MOCK_NTOSKRNL=1 LWK_ADDRESS_MODE=hybrid
   ```
   For HTRACE alignment, add `LWK_TRACE_FROM_ENTRY=1` and write a new
   `LWK_RKTRACE` to `/tmp`, not the repository root.
4. Validate the RKTRACE with `tools/rktrace.py` and compare it against
   `real-800k.htrace` using the correct image bases:
   ```text
   RKTRACE base  = 0x140000000
   HTRACE base   = 0xFFFFF802A31EC000
   ```
   Use `tools/compare_traces.py`; do not compare raw indices or
   confuse HTRACE records, RKTRACE steps, and expanded events.
5. Treat the first aligned divergence as the question. Print the relevant
   RIP/opcode/flags/registers and memory value on both sides. Do not patch a
   later crash before explaining that divergence.
6. For a concrete writer, use `tools/trace_provenance.py` with
   `--at-rip` and `--explain-reg` or `--explain-slot`. Do not use the semantic
   reducer as the primary writer-provenance tool.
7. Apply only the smallest correction backed by the comparison. Rebuild the
   target, rerun with a new RKTRACE, and require the first divergence to move
   later or the relevant milestone to pass. If it does not, revert the
   hypothesis, not unrelated user changes.
8. Record every confirmed correction and remaining failure in `proxy.md` and
   the relevant canonical document. Include exact artifact paths, run flags,
   counts, first-divergence RVAs, milestone values, and whether a claim is a
   fact, observation, or hypothesis.
9. Keep generated traces, logs, semantic events, and provenance under `/tmp`
   or `out/`; do not leave one-off files or tool variants in the project root.

## Run Times

```text
1M: 47.41s
```

# Determinism notes (LWK harness and Kernemul)

Observed 2026-11-17 while preparing the full `entry -> cookie -> first log emitter`
trace comparison.  Claims are marked as facts when a run produced them.

## 1. The LWK harness is not deterministic at flags/registers (FACT)

Two runs of the *same* binary, same environment, same 20,000-step cap, with
`LWK_RDTSC_PIN=0x186529B8A004E0`:

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=20000 \
LWK_RDTSC_PIN=0x186529B8A004E0 LWK_RKTRACE=<out>
```

Result: **RIP sequence identical for all 20,001 records**, but

- `logical_rflags` differs in 400 records, first at index 129
  (`0x286` vs `0x206`; `raw_rflags` `0x386` vs `0x306` - the SF bit),
- GPR values differ in 3,728 records: `rbx`/`rbp` hold host addresses
  (`0x559d...` vs `0x5571...`, ASLR), and `r10`/`r11` hold values that look
  random (`0xaa1e678697c20d35` vs `0x53d7727ff748dd35`).

So a flag or register comparison across runs is not sound today; the *flow*
(RVA order) is what can be compared.  The same caveat applies to the shipped
`frame4-skip-10m` capture.

## 2. Known sources of nondeterminism

- **Time**: `RDTSC` is the packer's entropy source.  The harness only pins it
  when `LWK_RDTSC_PIN` (or an `LWK_STUB_OVERRIDE="rdtsc:0x..."`) is set;
  Kernemul only when `KERNEMUL_RDTSC_VALUE` is set.  Unpinned runs diverge.
- **KUSER_SHARED_DATA**: `SystemTime`, `InterruptTime`, `TickCount`,
  `TickCountMultiplier`, `SystemTimeBias`, `Qpc` - the harness models them and
  Kernemul has a determinism profile (`KERNEMUL_DETERMINISM=1` /
  `KERNEMUL_DETERMINISM_PROFILE`), but they are per-run inputs, not constants.
- **Host pointers**: stack/ASLR addresses leak into guest registers and into the
  packer's VM state (`HOST_LEAK_AUDIT leaks=0` only covers modelled regions).
- **Harness machinery**: the TF single-step path, HW breakpoints and the perf
  event ioctls are host-side and change timing; a flag difference appears as
  early as step 129 between two runs of the same binary.
- **The packer itself** derives VM state from these inputs (it hashes `rsp`,
  `gs:[0x28]`, module base and time), so a different seed changes flags without
  changing the visible code path.

## 3. Practical rules

1. Pin TSC on **both** sides before any LWK x Kernemul comparison
   (`LWK_RDTSC_PIN=0x186529B8A004E0` and
   `KERNEMUL_RDTSC_VALUE=0x186529B8A004E0`).
2. Compare **RVA sequences**, never flags or registers, across runs.
3. For provenance, resolve values that are invariant under the sources above;
   anything derived from time/KUSER/host pointers is an input, not a fact.
4. When a trace is captured for comparison, record the exact env (pin value,
   determinism flags, ignore/allow pairs) next to the artifact.

## 4. Run anchors measured on 2026-11-17 (Kernemul, `idx` = driver instructions)

```text
entry                                    0
__security_init_cookie (RVA 0x5A518)     182,360,256   (also 182,498,104 in another config)
first log emitter (RVA 0x18AD30)         376,821,508   (single occurrence)
end of run                               376,882,424
cookie -> first log emitter              194,461,252   (stable within 12 steps across configs)
```

The pre-cookie span varies (~138k) with the instrumentation, the cookie -> Z
span does not.  The comparison therefore anchors at the cookie.

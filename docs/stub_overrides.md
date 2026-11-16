# Stub return overrides (`LWK_STUB_OVERRIDE`)

## Why

Every emulated kernel stub used to grow its own environment variable when an
experiment needed a different return value or behaviour
(`LWK_CNG_VERIFY_STATUS`, `LWK_CNG_VERIFY_MODE`, `LWK_CNG_ASSUME_VALID_SIGNATURE`,
`LWK_FILE_STUB_LOGS_ENOENT`, `LWK_FILE_STUB_BOOTSTATUS_ENOENT`,
`LWK_BOOTSTATUS_HEX`, `LWK_KUSER_FIXED_COOKIE`, `LWK_KUSER_FIXED_TIME`, ...).
That is one variable per stub, one parser per stub, and no single place to ask
"what is overridden in this run?".

`LWK_STUB_OVERRIDE` is one table for all of them:

```text
LWK_STUB_OVERRIDE="ZwOpenKey:0xC0000034;BCryptVerifySignature:0;NtClose:0"
```

- Entries are `name:value`, separated by `;`.
- `value` is parsed with `strtoull(value, NULL, 0)`, so `0x...`, decimal and
  octal all work.
- Spaces around names/values are trimmed; empty or malformed entries are
  skipped with a `[STUB_OVERRIDE] ... ignored` warning, the valid ones stay.
- A repeated name replaces the earlier value (last one wins).
- The table is read once, lazily, from the environment
  (`lwk_stub_override_configure(NULL)` re-reads it).

## How a stub opts in

One line at the return path:

```c
return lwk_stub_override_status("ZwOpenKey", STATUS_OBJECT_NAME_NOT_FOUND);
```

or, when the return value is not an `NTSTATUS`:

```c
uint64_t value;
if (lwk_stub_override_u64("SomeStub", &value))
    return (unsigned)value;
```

The name must match the string the stub passes to `runtime_trace_stub_call()`;
that keeps the override table aligned with `[STUB_CALL_COUNTS]` and with the
stub names in the traces.

Precedence: **the table wins** over the per-stub variables. `BCryptVerifySignature`
is the first adopter — its `LWK_CNG_*` knobs still work, and an entry in
`LWK_STUB_OVERRIDE` overrides whatever they produced:

```text
LWK_CNG_VERIFY_MODE=configured LWK_CNG_VERIFY_STATUS=0xC0000022   -> 0xC0000022
+ LWK_STUB_OVERRIDE="BCryptVerifySignature:0"                     -> 0x00000000
```

## API

`include/nt/stub_override.h`:

| function | purpose |
|---|---|
| `lwk_stub_override_configure(spec)` | parse `spec` (NULL = re-read `LWK_STUB_OVERRIDE`) |
| `lwk_stub_override_u64(name, &value)` | 1 when `name` is overridden |
| `lwk_stub_override_status(name, fallback)` | override as `NTSTATUS`, else `fallback` |
| `lwk_stub_override_count/name_at/value_at` | inspection (logging, tests) |
| `lwk_stub_override_reset()` | clear the table (tests) |

Implementation: `src/nt/stub_override.c`. Tests: `tests/test_stub_override.c`
(`ctest -R stub_override`).

## Limits

- Only the **return value** is replaced. Out-parameters (handles, buffers,
  sizes written through pointers) are not; a stub whose usefulness is mostly in
  its out-parameters still needs its own logic.
- The override is applied where the stub consults it, so a stub that returns
  early from several branches must route them through a single value (see
  `BCryptVerifySignature`, restructured to one `return`).
- `LWK_STUB_OVERRIDE` is an environment convenience for experiments, not a
  contract: it is not part of the guest-visible model and must not be used to
  approximate real Windows behaviour in the default run.

## Adopters

| stub | variable replaced | notes |
|---|---|---|
| `BCryptVerifySignature` | `LWK_CNG_VERIFY_MODE` / `LWK_CNG_VERIFY_STATUS` / `LWK_CNG_ASSUME_VALID_SIGNATURE` | table wins; both still work |
| `rdtsc` | `LWK_RDTSC_PIN` | instruction-level pseudo-stub: `rdtsc:0x186529B8A004E0` pins `EDX:EAX` after every traced `0F 31` |

`rdtsc` is not a C stub, but the driver calls it and gets a value back, so it is
covered by the same table: the harness looks up `rdtsc`/`RDTSC` in
`LWK_STUB_OVERRIDE` and configures the pin from it (the table wins over
`LWK_RDTSC_PIN`).  Anything else that currently needs a hand-written `getenv`
in the harness should be moved here the same way instead of growing a new
variable.

The remaining per-stub variables keep their behaviour until the stub is
converted; the conversion is mechanical (compute one `status`, return through
`lwk_stub_override_status`).

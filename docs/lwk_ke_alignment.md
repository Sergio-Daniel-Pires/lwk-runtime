# LWK x Kernemul alignment: method and measured map (2026-11-17)

How far do the LWK single-step capture and the Kernemul run execute the *same*
code, from the `__security_init_cookie` boundary to the status dispatch?  The
flow-level topology that comes out of this measurement is in
`docs/frame_topology_cookie_dispatch.md`.

## 1. Method: subsequence alignment

The shipped LWK capture (`out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace`)
runs natively inside its ignore pairs, so its RVA stream is **partial but
ordered**: the heavy loops are absent, every other instruction is present.
Kernemul's stream (`km-full.rva.bin`, 376,882,424 entries) is complete.

A partial-but-ordered stream is a *subsequence* of a complete one, so the test is
a walk of a cursor over the full stream: each partial instruction must appear at
or after the cursor.

```text
found at the cursor ......... aligned
found N instructions later ... N Kernemul-only instructions = a native hole
not found in the window ...... the partial side took different code = divergence
```

Tool: `lwk-tools/subsequence_align.py` (`--resync` reports every rejoin,
`--skip-partial` tolerates instructions that exist only on the partial side).

Why this is sound: skipping instructions never reorders them, so a hole cannot
fake a match.  Caveat: the test only says that *what the LWK traced* appears in
order in Kernemul; it does not compare the interior of the skipped loops, only
that their exits line up.

Artifacts:
- LWK: `lwk-cookie-to-Z.txt`, 4,166,386 RVAs, cookie -> dispatch
  (`lwk[0] = 0x5A518`, `lwk[-1] = 0x18AD30`).
- Kernemul: `km-full.rva.bin`, `KERNEMUL_CHUNK_DUMP_BIN`, anchored so that
  `0x5A518` is at index 182,360,256 and the dispatch `0x18AD30` at 376,821,508.

## 2. Measured map

```text
cookie           LWK 0           0x5A518      KE 182,360,256
shared prefix    LWK 0..25,457   25,458 instructions identical (ends at the
                                 `jmp rax` itself, 0x165933C)
split #1 (X)     LWK 25,458      0x165933C    jmp rax
                 LWK -> 0xD59863 (function entry) with nothing in between
                 KE  -> 0x30046F -> 0x18695D2, then 610,556 instructions
                        (47,460 distinct RVAs; RVA 0x3005AF appears 46
                        times with a 7,481-instruction period; one pool
                        allocation)
rejoin (Z)       LWK 25,459 / KE 183,016,569 at 0xD59863
                 3,813 instructions identical
split #2         LWK 29,270      0xD5A7F0     jmp rax
                 LWK -> 0xAEB247, a 74,998-instruction detour
                        (9,631 distinct RVAs, all in `.grfn1`; RVA 0x300087
                        appears 11 times with a 6,872-instruction period)
                 KE  -> 0xCC63E5 immediately
rejoin #2        LWK 104,269 = 0xCC63E5 = KE 183,020,382
                 (KE reaches 0xCC63E5 directly; LWK arrives 74,998
                  instructions later, at the same function entry)
shared stretch   LWK 104,269..558,036 over KE 183,020,382..183,630,398
                 with loop holes, largest +85,878 / +37,776 / +21,673 / +10,884
helper order     LWK 558,037 calls the `.text` memset at 0x9F93B; the Kernemul
                 cursor at that point continues and only reaches 0x9F93B about
                 2.3M instructions later.  The routine itself exists on both
                 sides (it is also called at KE 182,418,138, inside split #1).
LWK-only block   LWK 4,129,733..4,130,168 436 instructions from 0x61AD3B
LWK-only tail    LWK 4,158,882..4,158,899 18 instructions from 0x176687
                 (`mov [rsp+0x238],rax; add rsp,0x40; jmp 0x1B40B9`)
final stretch    LWK 4,158,900..4,158,908 = KE 376,814,022..376,814,030 (9)
                 1 Kernemul-only instruction
                 LWK 4,158,909..4,166,385 = KE 376,814,032..376,821,508 (7,477)
                 => 7,486 of 7,486 final LWK instructions align
dispatch         both at 0x18AD30
```

`FACT` (RVA presence, order ignored): after split #2, **98.2%** of the LWK tail
instructions (4,061,663 / 4,137,115) also exist somewhere in the Kernemul
remainder.  The only LWK-only runs are the three above (74,998 + 436 + 18 =
75,452 instructions).  So the two runs do not wander into disjoint code: they
execute almost the same instruction set, in a different order.

`FACT` (split #1 is not a small branch difference): only **65 of the 47,459**
distinct RVAs of the Kernemul detour (0.14%; 66 of 47,460 if the rejoin is
counted) ever appear in the LWK slice.  The
detour is a genuinely different VM stage, not a reordering of shared code.

`FACT` (`rep` is not a divergence): the only run of identical consecutive RVAs
in the whole LWK slice is `0x9FA75 rep stosb` repeated 2,016 times
(LWK 570,249..572,264).  Kernemul records the same instruction per iteration
too (17,382 hits), so the run is present on both sides and is not a code
difference; the neighbouring `0x9FA70 movq rax,xmm0` is the same memset.

## 3. What is confirmed, and what is not

| item | status | evidence |
|---|---|---|
| X = `0x165933C` (`jmp rax`) is the first divergence after the cookie | confirmed | 25,458 identical instructions before it; targets differ there |
| X+Y = 610,556 | confirmed (count) | Kernemul reaches `0xD59863` 610,556 instructions after the split |
| Z = `0xD59863` is a real rejoin | confirmed | both run `0xD59863`, and the next 3,813 instructions match one for one |
| second split at `0xD5A7F0` | confirmed | LWK detours through `0xAEB247` (74,998) and rejoins at `0xCC63E5`; KE goes to `0xCC63E5` directly |
| tail | confirmed | 98.2% of the LWK tail exists in the KE remainder; the last 7,486 instructions align to the dispatch with one 1-instruction KE hole |
| cause of X (why the `jmp rax` target differs) | **resolved 2026-11-17** | `DriverObject->DriverSection` is NULL in LWK and non-NULL in KE; the null test at `0x16593F7` drives the `cmovne` at `0x165945C` (see §3.1) |

### 3.1 Cause of X: `DriverObject->DriverSection`

`FACT` (KE per-step dump, 900k window): the packer loads `DriverObject` from
`[rsp+0x678]` (`0x1658A28`), forms `&DriverObject->DriverSection` with
`lea r8,[rcx+r8]` (`0x1658A38`, offset 0x28), and reads it with
`mov r8,[rax]` (`0x16593E9`).  Kernemul's driver object is
`0xFFFFF80004CC4038` and its `+0x28` field is `0xFFFFF80004CC2000` (the
section object printed by the Kernemul log).  The chain is:

```text
0x16593F7  test r8,r8          ; r8 = DriverSection
0x165940C  sete r14b           ; r14b = (DriverSection == 0)
0x1659448  test r13b,r14b      ; r13b = [rsp+0x90] = 1
0x165945C  cmovne rdx,[rsp+0x268]
```

KE: `r8 != 0` -> `r14b=0` -> ZF=1 -> `cmovne` is not taken -> `rdx` keeps the
default handler `0x14030046F`.  LWK: `r8 == 0` -> `r14b=1` -> ZF=0 -> `cmovne`
takes `[rsp+0x268] = 0x140D59863`.

`FACT` (LWK): the canonical harness called `dispatch_initialize(&driver)`
(zeroes the object) and set `DriverStart`/`DriverSize`, but never
`DriverSection`; the field was 0.  The runtime already provides
`lwk_driver_entry_build_guest_objects()` and
`dispatch_initialize_guest_loader_profile()`, which populate `DriverSection` and
`DriverExtension`, but the experimental harness did not use them.

`CORRECTION` (`tests/test_target_driver_entry_experimental.c`): build the
`vgk.sys` loader objects and set `driver.DriverSection`/`driver.DriverExtension`
before `setup_guest_entry_arguments()`; log
`[ENTRY_LOADER_PROFILE] section=... extension=...`.

`VALIDATION` (1.5M-step run, same ignore pairs): at `0x165933C` the LWK now
reads `r8=0xFFFF900000001000` (non-null), the `cmovne` does not fire, and the
target is `0x14030046F`; the trace follows `0x30046F -> 0x18695D2` like
Kernemul and rejoins `0xD59863` at KE cursor `183016569` (native hole
`+606060`).  The no-single-step reference stays `crashed=0`, `leaks=0`,
`driver_status=0xC0000365`.

`REMAINING`: split #2 at `0xD5A7F0` (`0xAEB247` vs `0xCC63E5`) is unchanged;
the next environmental input to recover is the one at that site.

## 4. Runtime creation

`FACT` (direct IAT call sites in the driver, all `call [rip+disp]` to the
`ExAllocatePoolWithTag` / `ExFreePoolWithTag` slots; 14 alloc + 29 free sites
scanned by byte pattern, only three are ever executed):

| site | LWK hits | Kernemul hits |
|---|---:|---:|
| `0xE0EB1` alloc | 7 | 22 |
| `0x6932` free | 0 | 16 |
| `0xE1000` free | 0 | 6 |

So both sides create pool objects at runtime, but not the same number: Kernemul
allocates 22 and frees 22 inside the cookie -> dispatch window; LWK allocates 7
and executes none of the scanned free sites in the traced stream.  The
Kernemul detour of split #1 contains the first allocation at detour +12,099
(`0xE0EB1`), followed by the `.text` memset at `0x9F900`.  LWK performs the same
allocation helper after its own detour (first hit at LWK 179,871).

`CAVEAT`: this count covers direct IAT call sites in the traced stream.  A free
inside a natively executed ignore pair would not appear; the 0 for LWK is a
statement about the capture, not proof that LWK never frees.

## 5. Runtime code generation (self-modifying code): global negative

The Debray/Patel unpacker-extraction first pass asks whether an executed
instruction's bytes were written after load.  That question can be answered
globally from artifacts we already have, without a byte trace: the Kernemul
chunk emitter hashes, for every executed instruction, the fixed 15-byte window
at RIP as `(rva, length=15, window)` with FNV-1a 64 (`flow64` per 4,096-step
chunk).  Recomputing the same digest from the *loaded* image (file sections +
the 500 DIR64 relocations with `base - ImageBase`) and comparing gives a proof
per chunk that the executed bytes equal the image bytes.

Tool: `lwk-tools/flow_check.c` (build: `cc -O2 -o flow_check flow_check.c`).

```text
$ ./flow_check km-full.rva.bin km-full.kchunk target_driver.sys 0xFFFFF800019D2000
image: base=0x140000000 size=0x32ee000 sections=16 relocs64=500
chunks=92013 steps=376882424 mismatches=0 short_windows=0
```

`FACT`: all 376,882,424 executed instructions of the dumped prefix (of
377,020,283 total) hash to the loaded image.  The same result holds for the
`smc-full.rva.bin` + `smc-full.kchunk` pair produced by a single run, so it is
not a cross-run coincidence.  **No drafted/modified code is executed anywhere
in the dumped prefix.**  This also rules out the focal hypothesis at
`0xE85782`: with `KERNEMUL_MEM_SNAPSHOT_RVA`/`_VA` the qword at that RVA is
`0x894CD1F749C18949` both at entry (idx 0, i.e. the loaded image) and
immediately before execution (idx 374,869,755) — the same
`49 89 C1 49 F7 D1 4C 89` (`mov r9,rax; not r9; mov [rsp+0x3f8],r9`) as the
file.  No DIR64 relocation covers its 16-byte window.  The odd
`ror [rax-0x77],0x84` disassembly comes from decoding at a non-instruction
offset, not from modified bytes.

### 5.1 Audit of the digest and a controlled positive test

`FACT` (source audit): the Kernemul emitter reads the 15-byte window from
**live virtual memory** at RIP (`cpu.read_virt_mem(addr, bytes, 15)`), then
hashes `(rva, length=15, bytes)` with FNV-1a 64.  It does not hash the file.
`flow_check.c` recomputes the same digest from the loaded image (sections
copied to their VAs + the 500 DIR64 entries with `base - ImageBase`).

`FACT` (positive control, 2026-11-17): flipping one byte of the image at RVA
`0x165933C` (`0x49` -> `0x48`) and rerunning the same command produces exactly
one failing chunk:

```text
MISMATCH chunk=44532 first_rva=0x0165896c n=4096
         computed=0x071431fb0e840218 expected=0x96e675883f2e3fb3
chunks=92013 steps=376882424 mismatches=1 short_windows=0
```

So the digest is sensitive to a single executed byte, and the 0-mismatch
result is not vacuous.

`FACT` (independent LWK literal check, 2026-11-17): the RKTRACE `opcode` field
is the 15-byte window read from live guest memory.  Comparing all **4,804,644**
records of `frame4-skip.rktrace` with the loaded image (sections at their VAs,
DIR64 at delta 0) gives **6 mismatches, all at `0x2E7E4FE..0x2E7E50A`**: the
harness's `candidate_read` software breakpoint (`CANDIDATE_READ_RVA =
0x2E7E50A`) writes `0xCC` there, and the trace captures the `0xCC` in the
overlapping 15-byte windows (2 hits x 3 windows).  No other executed byte
differs; the LWK side is therefore also image-consistent apart from its own
breakpoint instrumentation.

`CAVEAT`: the digest covers the fetched window, not every write.  A write that
is reverted before the next fetch of that instruction is not observable.  For
the observed execution, however, the instruction bytes are the loaded image's.

`OBSERVATION` (same run, different instrumentation): the `km-full.rva.bin`
stream and `km-full.kchunk` come from two Kernemul invocations whose total
lengths differ by 137,859 steps, yet all 376,882,424 common steps have matching
flow digests; the extra instructions are after the dumped prefix (teardown).
That is why cross-run index comparisons must anchor at an RVA, not at step 0.

## 6. Reproduce

```text
lwk-tools/subsequence_align.py lwk-cookie-to-Z.txt km-full.rva.bin \
  --start 182360256 --end 376821508 --window 4000000 --resync
```

Expected output: the five pre-split holes, split #1, the `+610556` rejoin, then
`DIVERGENCE at partial index 29271` (`0xAEB247`).  Resuming at partial 104,270
shows the second rejoin at `0xCC63E5`.

The LWK side is regenerated from the capture with the RKTRACE reader (start at
the first `0x5A518`, stop at the first `0x18AD30`); the Kernemul side with
`KERNEMUL_CHUNK_DUMP_BIN=<path> KERNEMUL_CHUNK_DUMP_STEPS=380000000` on the
pinned run (`KERNEMUL_RDTSC_VALUE=0x186529B8A004E0`).  The flow digests come
from `KERNEMUL_CHUNK_OUT=<path>` on the same kind of run.

## 7. Estado 2026-11-18: onde LWK e KE divergem hoje

> Os três terminais observados (`0xC0000365`, `0xC000007A`, `0xC0000022`), a
> taxonomia de erro e as regras de validação estão em
> `docs/terminal_status_matrix.md`.

O mapa das seções 2–3 foi medido com uma captura LWK que terminava no dispatch.
Com uma captura **completa** do run atual (13.617.952 passos, tolerando os
ignore-pairs) e o stream completo do KE (`km-full.rva.bin`, 376.882.424
instruções), o quadro depois de N5 é outro: os dois runs chegam ao dispatch,
mas por caminhos diferentes, e o status final difere.

### 7.1 Âncoras e terminais

| evento | LWK | KE |
|---|---:|---:|
| N2 `0x165933C` | 679.439 | — |
| Z `0xD59863` | 1.215.177 | 183.016.569 |
| N5 `0xD5A7F0` | 1.218.989 | 183.020.381 |
| `0xCC63E5` | 1.218.990 | 183.020.382 |
| dispatch `0x18AD30` | 13.383.892 | 376.821.508 |
| terminal | `0xC000007A` | `0xC0000022` |

`FATO` — o LWK chega ao dispatch com `r9=0xC000007A`
(`rax=0x30666F0F`, `r12=0x142CBE13C`); o KE termina em
`STATUS_ACCESS_DENIED`.  Ou seja: não é "um lado passa, o outro falha"; os dois
falham, com status distintos, e o status é o critério de alinhamento que falta.

### 7.2 O status não nasce de um `mov` literal

`FATO` — o valor `0xC000007A` **não** existe como constante em `.text`.  A
primeira materialização no run do LWK é aritmética, em `.grfn1`:

```text
idx 12.591.403  0x16CE597  imul ecx,ecx,0xA1AE6366
                 ecx 0x05D130405B19CEE3 -> 0xC000007A
idx 12.591.404  0x16CE59D  mov r8,[rsp+0xd8]      (segue a expressão MBA)
idx 12.592.350  0x16CF654  ...                    (segunda materialização, r8)
```

Há um único `mov eax,0xC000007A` em `.text` (`0x7CC9E`, dentro do resolver
`0x7C9DC`), mas **nem o LWK nem o KE o executam** neste run (0 ocorrências nos
dois streams).  Ele é código morto para este caminho; o status é *calculado*
pela camada ofuscada, o que é coerente com MBA/constantes escondidas
(`docs/frame_topology_cookie_dispatch.md`, RE//verse 2026, `libgriffin`).

### 7.3 Onde a execução separa (medido)

`FATO` — o LWK executa **um único bloco contíguo em `.grfn1` que o KE nunca
executa**:

```text
entrada   idx 12.589.068   0x16CBB04   (via `jmp` em 0x27382A)
saída     idx 12.592.401   últimas instruções do handler
tamanho   3.334 instruções
janela    0x16C0000..0x16D0000   KE: 0 instruções executadas
```

Verificações que delimitam a divergência:

| medida | LWK | KE |
|---|---:|---:|
| RVAs executados em `0x16C0000..0x16D0000` | 3.334 (1 run) | **0** |
| 2.000 RVAs do LWK imediatamente anteriores ao bloco | 0 presentes no KE | — |
| thunk de `strcmp` `0x8E9C0` | **0** | 2.479 |
| probe de cabeçalho PE `0x7CDA0` | **0** | 236 |
| resolver de exports `0x7C9DC` / wrapper `0x7C900` | 0 | 0 |
| dispatch thunk `0x2C44` (`jmp rax`) | 25 | — |

Interpretação (`HIPÓTESE` sustentada pela medida): o dispatcher da camada de
proteção escolhe **handlers diferentes** nos dois ambientes.  O KE faz a
comparação de nomes por `strcmp` (2.479 chamadas, sempre de `0x10B182`) e
valida cabeçalhos PE (236 × `0x7CDA0`); o LWK não faz nenhum dos dois e entra
num handler de 3.334 instruções que termina por calcular `0xC000007A`.

### 7.4 Classes de divergência (como registrar)

Toda diferença entre os runs deve ser registrada em uma destas classes, com
índices dos dois lados:

| classe | assinatura | exemplo |
|---|---|---|
| **native hole** | instruções só no KE, contíguas, terminando no mesmo RVA | seção 2 (`+606.060`) |
| **detour** | o LWK executa um bloco ausente no KE e rejunta depois | `0xAEB247` (histórico), `0x16CBB04` (atual) |
| **KE-only block** | o KE executa um bloco ausente no LWK | `0x10B182` + `strcmp`, `0x7CDA0` |
| **value divergence** | mesmos RVAs, valores/flags/status diferentes | terminal `0xC0000022` vs `0xC000007A` |

`REGRA` — quando os dois runs **estiverem alinhados** (mesmos RVAs, mesmas
contagens), o desalinhamento deixa de existir como sintoma: a partir daí o bug
só pode ser encontrado por **valor** (registrador, memória, status, retorno de
API), nunca por "onde o trace difere".  Por isso as divergências precisam estar
documentadas com classe + índices: para não confundir um detour conhecido com
um defeito novo, e para não usar o alinhamento como búsca de bug quando ele já
não discrimina nada.

### 7.5 Reproduzir

```text
# LWK completo (13,6M), com os ignore-pairs canônicos
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=14000000 \
  LWK_TRACE_IGNORE_PAIRS=0x142D3A8FB:0x142D3A900,0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D75 \
  LWK_RKTRACE=/tmp/opencode/full-14m.rktrace \
  ./build-opt/test_target_driver_entry_experimental

# contagem de um RVA no stream do KE (u64 LE)
python3 -c "import numpy as np; m=np.memmap('/tmp/opencode/cmp/km-full.rva.bin',dtype='<u8',mode='r'); \
print(np.count_nonzero(m==0x16CE597))"
```

`ATENÇÃO` — capturas maiores que o teto de eventos (`LWK_TRACE_MAX_STEPS`)
perdem a cauda: com 14M o arquivo tem 13.414.871 registros e
`steps_captured=13.617.952`, ou seja ~200k instruções finais não escritas.
Para o retorno, use teto ≥ 20M ou `LWK_RKTRACE_RAW_BIN`.

## 8. O ponto que decide o C7A: `jmp rax` em `0xFF90DD`

`FATO` (2026-11-18) — o primeiro ponto de divergência atribuível ao terminal
C7A não é o handler que calcula o status: é **uma seleção de entrada numa
tabela de saltos**, numa instrução que os dois runs executam.

```text
idx 11.954.198   0xFF90DD   jmp rax
  LWK: rax = 0x14030082F  ->  0x30082F  ->  jmp 0x141689510
  KE : (mesma instrução)  ->  0x300857  ->  jmp 0x14272F8A8   (índice +8)
```

`FATO` — `0x30082F` e `0x300857` são entradas de uma tabela de stubs
`jmp rel32` de 5 bytes em `.grfn1` (`0x30082F + 0x28 = 0x300857`, oito entradas
de diferença).  Cada entrada leva a um handler distinto:

| run | entrada | handler |
|---|---|---|
| LWK | `0x30082F` | `0x141689510` |
| KE | `0x300857` | `0x14272F8A8` |

O handler do LWK segue por `0x1689510 … 0x2737CF … 0x27381B → 0x16CBB04`
(3.334 instruções, só no LWK) e produz `0xC000007A`; o do KE não entra nesse
bloco e o run termina em `0xC0000022`.

`FATO` — o alvo não é um ponteiro carregado diretamente: ele é montado por
aritmética antes do salto (`not`/`and`/`lea`), aparecendo como
`~0x14030082F = 0xFFFFFFFEBFCFF7D0` na cadeia.  Portanto a diferença é de
**estado da VM** (o índice/operando que seleciona a entrada), não de um branch
condicional direto.

### 8.1 Consequência para a investigação

- O C7A é uma **decisão de despacho** da camada de proteção: um índice de tabela
  oito posições antes do que o KE escolhe.
- Isso descarta as hipóteses de loader, import table e resolução de nome: o LWK
  não executa nenhuma comparação de nome nesta rodada (`strcmp` 0, `hash`
  `0x7B964` 0, probe de cabeçalho `0x7CDA0` 0), enquanto o KE executa 2.479
  `strcmp` e 236 probes.
- O próximo dado necessário é o **estado no instante do `0xFF90DD`**.  Do lado
  do LWK já sabemos: `rax=0x14030082F`, `rcx=0x42`, `rdx=0x14030082F`,
  `r8=0xFFFFFFF9BF0FD715`, `rsp=0x6000007FD840`.  Do lado do KE só existe o
  RVA (`idx 303.152.320`, entrada `0x300857`); falta uma captura de
  registradores nesse índice.
- Enquanto isso não existe, a comparação honesta é: **mesma instrução, índice
  diferente** — e o índice é o que se rastreia (não o status).

### 8.2 Os dois lados medidos no `jmp rax` (KE rodando)

`FATO` — o KE **roda** com o driver alvo e o coletor de chunks aceita um dump
de registradores disparado por RVA.  Patch local (em
`/tmp/opencode/kernemul`, não é upstream): `KERNEMUL_CHUNK_DUMP_RVA=<rva>` arma
o dump quando a instrução casa; combinado com `DUMP_STEPS`, `DUMP_REGS`,
`DUMP_TEXT` e `STOP_AFTER_DUMP`, para a execução logo depois da janela.

```text
KERNEMUL_VCPUS=1 KERNEMUL_DETERMINISM=1 KERNEMUL_RDTSC_VALUE=0x186529B8A004E0 \
KERNEMUL_CHUNK_OUT=/tmp/opencode/keE.kchunk KERNEMUL_CHUNK_KIND=insn \
KERNEMUL_CHUNK_EVERY=4096 KERNEMUL_CHUNK_IGNORE_OPCODES=9C,9D \
KERNEMUL_CHUNK_IMAGE_SIZE=0x32EE000 \
KERNEMUL_CHUNK_DUMP_RVA=0xFF90A1 KERNEMUL_CHUNK_DUMP_STEPS=40 \
KERNEMUL_CHUNK_DUMP_REGS=1 KERNEMUL_CHUNK_DUMP_TEXT=1 \
KERNEMUL_CHUNK_STOP_AFTER_DUMP=1 \
./build-x64/kernemul target_driver.sys
```

Mesma sequência de RVAs nos dois lados (`0xFF90A1 → … → 0xFF90DD`), logo **é o
mesmo caminho de código**; o que difere são valores:

| registrador | LWK (idx 11.954.178) | KE (seq 303.290.155) | leitura |
|---|---|---|---|
| `rax` | `0x14030082F` (RVA `0x30082F`) | `0xFFFFF80001CD2857` (RVA `0x300857`) | **alvo da tabela: +8 entradas** |
| `rcx` | `0` | `0` | igual |
| `rdx` | `0` | `0` | igual |
| `r8` | `0xFFFFFFF9BF0FD712` | `0x000027FFF6FE364A` | **difere** |
| `rsi` | `0xFFFF900000003000` (RegistryPath) | `0x000037FFF363E59C` | difere |
| `rbp` | `0xEB5FEFFFFFFFFFFF` | `0x14A018017EF6FFFF` | difere |

No `jmp rax` (`0xFF90DD`) os dois já restauram os mesmos objetos lógicos
(`rdi` = driver object, `rbx`/`rsi` = RegistryPath), com `rcx=0x42` idêntico.

`FATO` — **o alvo já está em `rax` na entrada do bloco `0xFF90A1`**, nos dois
lados.  Ou seja: o bloco `0xFF90A1..0xFF90DD` não decide nada; ele *re-deriva*
por MBA (`not`/`and`/`lea`, com o ponteiro guardado negado:
`~0x14030082F = 0xFFFFFFFEBFCFF7D0` em `rcx`) um valor escolhido **antes**.

Consequência: o próximo passo é andar para trás com a mesma técnica — dump do
KE disparado em `0xFF9053` (onde o `rcx` negado entra em cena) e nos pontos
anteriores, comparando registrador a registrador.  A ferramenta para isso já
existe dos dois lados:

- LWK: `LWK_RKTRACE` (registradores por passo) + `lwk-tools/terminal_origin.py`;
- KE: `KERNEMUL_CHUNK_DUMP_RVA` + `DUMP_REGS` (patch local acima).

### 8.3 O que o chunk analyzer diz hoje (e por que para no primeiro buraco)

Rodado com os dois lados em CV1 (`full14.chunk` gerado de
`full-14m.rktrace` e `keA.kchunk` da execução do KE):

```text
chunk_verify.py /tmp/opencode/full14.chunk /tmp/opencode/keA.kchunk \
  --flow-only --allow-profile-mismatch \
  --ignore-pairs 0x142D3A8FB:0x142D3A900,0x142D4AFA9:0x142CCBBDA,\
0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D75 \
  --left-base 0x140000000 --right-base 0xFFFFF800019D2000 \
  --left-image-size 0x32EE000 --right-image-size 0x32EE000 → status DIVERGED
```

```text
Compared: 145  Aligned: 144  Realignments: 0
First mismatch: chunk 144   class CONTROL_FLOW_OR_INDIRECT_TARGET
First divergent RVA: 0x2D76FE6
Last equal anchor: 0x2F1B223 (chunk 143)
```

`FATO` — esse primeiro hit **é o buraco do `LWK_TRACE_IGNORE_PAIRS`**, não o
driver.  O par `0x2D3A8FB:0x2D3A900` começa exatamente na instrução seguinte a
`0x2D3A8F7` (`sub rsp,0x28`):

```text
0x2D3A8F7  sub rsp,0x28       ; último record do LWK antes do par
0x2D3A8FB  call 0x2D0C4C1     ; início do par: TF desligado, não é gravado
0x2D3A900  jmp rax            ; fim do par
```

O LWK desliga o TF ali e só volta a gravar em `0x2D6438E` (o próximo trap); o KE
grava `0x2D3A8FB` e `0x2D0C4C1`.  Logo o digest do chunk 144 difere por
**instrumentação**, e o verificador não consegue avançar porque a partir desse
ponto os índices de record deixam de ser comparáveis.

`REGRA` — o `chunk_verify` só é conclusivo com captura **completa** (sem
ignore-pairs).  Para captura parcial, use alinhamento por RVA
(`lwk-tools/subsequence_align.py`) ou compare janelas entre buracos.

`FATO` — a primeira divergência **semântica** (mesma instrução, arestas
diferentes, nenhum par por perto) é o `jmp rax` em `0xFF90DD`: LWK
`0x30082F`, KE `0x300857` (§8).  Os dois lados gravam a instrução; só o
sucessor muda — não é buraco.

### 8.4 O primeiro desvio de fluxo sem buracos: `jne` em `0x2CC3D75` (ZF)

`FATO` — o run completo do LWK **sem** `LWK_TRACE_IGNORE_PAIRS` terminou com
`driver_status=0xC000007A`, `crashed=0`, `steps_captured=470.298.439`
(`out/nopairs-470m/full-nopairs.rktrace`, 17,43 GB; `.lchunk` CV1 no mesmo
diretório).  É a primeira captura em que o `chunk_verify` não bate em buraco de
instrumentação:

```text
chunk_verify.py out/nopairs-470m/full-nopairs.lchunk out/ke-reference/keA.kchunk \
  --flow-only --allow-profile-mismatch --lookahead 64
→ DIVERGED
  Compared: 1997   Aligned: 1996   Realignments: 0
  First mismatch: chunk 1996
  First divergent RVA: 0x2DBFDA3
  Last equal anchor: 0x2DC015D (chunk 1995)
```

Ou seja, **8.175.616 instruções com fluxo idêntico** ao KE antes do primeiro
desvio (contra 144 chunks da captura parcial, §8.3).

O passo exato saiu do par canônico `rktrace_chunk_map.py` +
`chunk_divergence_dump.py` (um único rerun do KE com janela só do chunk 1996):

```text
[CHUNK_DUMP] chunk=1996 n_steps=4096 status=DIVERGED
[CHUNK_DUMP] compared=2687
[CHUNK_DUMP] first divergence at step 2686 (kind=RVA)
[DIFF] lwk rva=0x03084000
[DIFF] km  rva=0x2CC3D7B
[SUMMARY] status=DIVERGED chunk=1996 first_divergent_step=2686 kind=RVA compared=2687
```

`FATO` — os dois lados executam a mesma instrução no passo 2685,
`0x2CC3D75  jne 0x143084000`, e divergem no sucessor:

| | LWK | KE |
|---|---|---|
| `rflags` em `0x2CC3D75` | `0x286` (ZF=0, IF=1) | `0xC6` (ZF=1, IF=0) |
| sucessor | `0x3084000` (salta) | `0x2CC3D7B` (cai) |

`FATO` — o ZF consumido ali vem do `popfq` em `0x2CC3D58`, no idioma
`push qword [rsp+0xa0]` / `popfq` que restaura um *slot* de flags salvo:

```text
[TF_POPFQ_PRE] rip=0x142CC3D58 logical_before=0x202 rsp=0x6000007FD6B8 \
    stack_flags=0x286 guest_tf_before=0 stack_tf=0 physical_tf=1
```

No KE o mesmo `popfq` restaura `0xC6`.  Modulo o IF (diferença de modelagem já
conhecida: o LWK carrega IF=1 nas flags lógicas, o KE roda com IF=0), o valor
restaurado é `0x86` no LWK e `0xC6` no KE — **exatamente o bit ZF**.

`FATO` — o slot é escrito por `mov [rax],r9` em `0x2DC0733`, com `r9` = as
flags salvas pelo guest.  No mesmo passo os dois lados gravam valores que
diferem **só no IF**: LWK `0x286`, KE `0x86`.

`OBSERVAÇÃO` — as flags já divergem desde o início do chunk: comparando
`rflags` semânticas (CF/PF/AF/ZF/SF/OF) passo a passo na janela de 2.687
passos, **963 passos diferem**, e no `idx=0` o LWK está em `0x207` e o KE em
`0x86`.  As diferenças de endereço de stack e de estado da VM entre os dois
ambientes produzem flags distintas o tempo todo; o desvio em `0x2CC3D75` é a
primeira vez que uma dessas diferenças **muda o fluxo**.

`CONSEQUÊNCIA` — comparar só FLOW acha a primeira *consequência* de fluxo, não
a primeira *causa* de valor.  Os checkpoints CV1 atuais reportam
`CPU_RAW=UNKNOWN` / `CPU_SYMBOLIC=UNKNOWN`, logo a origem da diferença de ZF
não é localizável com eles.  Localizar exige um domínio de CPU (ou um walk de
valores) que ainda não existe nos dois emissores.

### 8.5 Correção no `chunk_divergence_dump.py --plan`

`FATO` — o comando impresso pelo `--plan` não funcionava: faltavam
`KERNEMUL_RIP_TRACE=1` (o emissor só é alimentado pelo hook instalado pelo RIP
tracer), `KERNEMUL_CHUNK_IMAGE_SIZE` (sem ele `region_allows()` descarta todos
os passos), `KERNEMUL_CHUNK_DUMP_TEXT=1` (o dump que o analisador lê é gated
por `DUMP_TEXT`) e o argumento da imagem.  Corrigido em
`lwk-tools/chunk_divergence_dump.py`, com teste em
`tests/test_chunk_divergence_dump.py`; o `--plan` agora também emite
`KERNEMUL_CHUNK_STOP_AFTER_DUMP=1` e usa o `.kchunk` original na etapa de
análise (o rerun para dentro do chunk e não grava o record completo dele).

### 8.6 O ZF é sintetizado pela VM, não é vazamento do TF

`FATO` — o bloco que produz a "imagem de flags" é este (mesmo RVA nos dois
lados; slice completo em `out/nopairs-470m/slice-1996.txt`):

```text
0x2DC0703  shl   r15, 6            ; bit 0 de r15 -> bit 6 (ZF)
0x2DC0707  mov   rax, [rsp+0x100]  ; flags salvas (pushfq/pop do bloco anterior)
0x2DC070F  and   rax, ~0x7F        ; preserva SF/IF, limpa CF/PF/AF/ZF
0x2DC0713  or    rax, r15
0x2DC0716  or    r9, rax           ; r9 = 0x286 (LWK) / 0xC6 (KE)
0x2DC0733  mov   [rax], r9         ; grava no slot que o popfq vai restaurar
```

`FATO` — o bit 6 (**ZF**) não vem de instrução nenhuma: vem de `r15 << 6`, e
`r15` é carregado de `mov r15, [rsp+0x280]` em `0x2DC00CB`, ou seja, de um
booleano guardado no frame da VM.  O bit 9 (**IF**) vem do slot
`[rsp+0x100]`, escrito por `pushfq; pop [rsp+0x100]` — é a diferença de
modelagem conhecida (LWK lógico `IF=1`, KE `IF=0`) e o `jne` não a consome.

`FATO` — teste de vazamento: rodando o LWK com o TF **desligado** sobre o bloco
(`LWK_TRACE_IGNORE_PAIRS=0x142CC3D4C:0x142CC3D7B`), o `jne` continua saltando:

```text
LWK (TF off no bloco)   4.777 execuções de 0x2CC3D75   4.575 -> 0x3084000   202 -> 0x2CC3D7B
KE (stream completo)    4.876 execuções de 0x2CC3D75   4.668 -> 0x3084000   208 -> 0x2CC3D7B
```

Se o `popfq` virtualizado do harness estivesse produzindo o ZF, desligar o TF
no bloco teria mudado o destino.  Não muda: o valor vem do estado do guest.  A
distribuição dos dois lados é praticamente a mesma (~95,7% de salto), logo não
é inversão sistemática — é **uma** iteração em ~4.800 onde o booleano calculado
difere.

`FATO` — teste de mutação (só env, sem tocar código):

```text
KERNEMUL_MUTATIONS=force_flag:0x2CC3D75:0x40:0x0:chunk=1996   (força ZF=0)
→ chunk_verify: Aligned 1999 (era 1996), próxima divergência no chunk 1999,
  RVA 0x2DBF224; terminal segue 0xC0000022.
```

Ou seja, o ZF era o **único** bloqueio naquele ponto: forçado o mesmo destino do
LWK, o fluxo segue igual por mais 3 chunks (12.288 instruções) e só então
diverge de novo.

`OBSERVAÇÃO` — o teste inverso (allow-pair) mostra o limite do modo nativo:

```text
LWK_TRACE_ALLOW_PAIRS=0x142CC3D4C:0x142CC3D7B
→ 200.117 passos, driver_status=0xC000007A, 56.315 entradas [FAULT_ENTRY]
  com single_step_disabled=1, e o bloco nunca é alcançado (0 ocorrências).
```

Com execução nativa fora da região, o driver chega ao terminal em 200k passos
em vez dos 470M do single-step — o caminho nativo não reproduz o caminho
single-stepped, exatamente a classe de vazamento que o `AGENTS.md` manda
checar.  Não é conclusivo sobre *este* bloco (ele nem é executado), mas diz que
allow-pair não serve como A/B de flags aqui.

### 8.7 Mini provenance do ZF: o ponteiro aponta para dentro do kernel, e os kernels são diferentes

`FATO` — cadeia medida (ferramentas canônicas: `triton_trace_semantics.py`
com janela `--start-idx/--end-idx`, depois `trace_provenance.py
--at-idx ... --explain-slot 370`; o lado KE vem do `[KCHUNK_STEP]`):

1. `[rsp+0x280]` (o slot que o `popfq` restaura) **não é a causa**: é escrito
   por `mov [rsp+0x280], r8` em `0x2DBF7C6` com o **mesmo** valor nos dois
   lados (`r8 = 0x45B98BF83EEBA72F`).
2. O bit que o `jne` consome nasce em `0x2DC07F0`:
   `cmp byte ptr [rax], 0` seguido de `sete r15b` (`41 0F 94 C7`); portanto
   `r15 = (byte == 0)`.
3. `rax` vem de `mov rax, [rsp+0x370]` (`0x2DC07E8`) e é um **ponteiro para
   dentro da imagem do kernel**.

| | ponteiro | RVA no kernel | byte lido | resultado |
|---|---|---|---|---|
| LWK | `0xFFFFF8001016EEC2` | `0x16EEC2` | `0x43` (`"Check\0DbgB"`) | ≠0 → ZF=0 → `r15=0` |
| KE | `0xFFFFF8000015BD46` | `0x15BD46` | `0x00` (`"\0CsanRead6"`) | =0 → ZF=1 → `r15=1` |

A janela de eventos confirma que o ponteiro já existia antes dela
(`trace_provenance` classifica o valor do slot `0x6000007FD288` como
`PREWINDOW`/`TRACE_BOUNDARY_ROOT`), ou seja, é calculado bem antes do bloco.

`FATO` — **os dois ambientes rodam kernels diferentes**:

```text
LWK  /root/.cache/lwk/windows/ntoskrnl/71be16.../ntoskrnl.exe
     13.921.664 bytes   SizeOfImage 0x1459000   37 seções   TimeDateStamp 0x85C858F3
KE   fs_x86_64/Windows/System32/ntoskrnl.exe
     13.104.632 bytes   SizeOfImage 0x1450000   36 seções   TimeDateStamp 0x5ADFD5D6
```

`FATO` — teste direto (só ambiente, sem tocar código): rodar o KE com o
**mesmo** `ntoskrnl.exe` do LWK.

```text
chunk_verify LWK.lchunk x KE(kernel do LWK)
  Aligned: 9281 chunks   (38.014.976 instruções de fluxo idêntico)
  antes, com o kernel original do KE: 1996 chunks (8.175.616)
  terminal do KE: 0xC00000022 (inalterado)
  primeira divergência agora: chunk 9281
```

`CONSEQUÊNCIA` — a divergência do chunk 1996 **não era** defeito de emulação
de flags nem do `popfq` virtualizado: era assimetria de ambiente (build do
kernel diferente), que muda a string que o guest varre e portanto o booleano.
Alinhar a imagem do kernel moveu o primeiro desvio por 30 milhões de
instruções.  O kernel do KE foi restaurado depois do teste
(md5 `0dde8a85...`).

`PRÓXIMO` — com as imagens alinhadas, a nova primeira divergência é o chunk
9281.  É esse que vale investigar agora; e a lição operacional é que qualquer
comparação LWK×KE precisa registrar o hash do `ntoskrnl.exe` dos dois lados
(o `[NT_KERNEL_PE]` do LWK já imprime o caminho; do KE vem do log
`mapped ntoskrnl.exe at ...`).

### 8.8 Com os kernels fixados: o desvio seguinte é um índice de estado (`mod 6`)

`FATO` — com o KE rodando o **mesmo** `ntoskrnl.exe` do LWK
(`md5 e42eb072be6969d562edd7af25d50008`, mapeado em
`0xFFFFF80000000000`, `SizeOfImage 0x1459000`), o `chunk_verify` alinha
**9.281 chunks / 38.014.976 instruções** e a primeira divergência passa a ser
o chunk 9281, passo 1854:

```text
0x2D3204C  cmp r12d, 5
0x2D32050  je  0x2D3254B
   LWK  r12=4 → não salta → 0x2D32056
   KE   r12=5 → salta    → 0x2D3254B
```

`FATO` — `r12` é o **resto de uma divisão por 6** em `0x2D12E03`
(`div ecx`, `ecx=6`):

| | dividendo (`eax` na `div`) | `mod 6` | `r12` |
|---|---:|---:|---:|
| LWK | `0x235A890C` = 593.135.884 | **4** | 4 |
| KE | `0x449C074D` = 1.151.076.173 | **5** | 5 |

O `div` é precedido por uma cadeia MBA; o `trace_provenance --explain-reg r12`
sobre a janela do chunk (`out/nopairs-470m/prov-9281/`) devolve o slice
completo, sem frontier:

```text
#502 CMOVE  r12 <- cmove r12d, edx          (0x2D31DE8)
#500 MOV    rdx <- [rsp+0x48]               (0x2D31DDB)
#491 MEM_READ 0x6000007FCB78 size=4
#488 DIV    rdx <- div ecx                  (0x2D12E03, ecx=6)
#473 MOV    rax <- [rsp+0x70]               (0x2D12DF6)
#462 MOV    rax <- [rsp+rax+0xd0]           (0x30DFA37)
#95  IMUL   rax <- imul eax, ecx, 0xE10A1AD0
... (imul/and/not/add) ...
#4   EXTERNAL_MEM_INPUT 0x6000007FCA48 size=4   (PREWINDOW)
```

`OBSERVAÇÃO` — os dois lados executam 38 milhões de instruções com fluxo
idêntico, então o dividendo é um **valor** que já divergia antes do branch: a
cadeia MBA transforma diferenças pequenas em dividendos completamente
diferentes (593M × 1.151M), e o `mod 6` cai em índices de estado vizinhos
(4 × 5).  O slice é `COMPLETE` dentro da janela, mas as folhas são leituras de
memória classificadas `PREWINDOW` — estender a janela para trás é o único
caminho com o ferramental atual.

`REGRA` — o terminal do KE continua `0xC0000022` com o kernel fixado, e o LWK
segue `0xC000007A`; nenhum dos dois muda por alinhar este branch.  O valor
deste resultado é metodológico: com FLOW apenas, cada divergência custa uma
janela semântica + walk manual, e a causa raiz (o primeiro valor que difere)
fica sempre fora do alcance — é exatamente o buraco que o domínio de
CPU/memória nos checkpoints fecharia.

### 8.9 O desvio do chunk 9281 re-alinha a cada iteração (delta de 120)

`FATO` — medido nos dois streams a partir do passo da divergência:

```text
rejoin em 0x2D32B74:
   LWK  +912 passos
   KE  +1032 passos            (LWK 120 instruções mais curto)
depois do rejoin: 1428 instruções idênticas
próxima divergência: LWK 0x2D32056 / KE 0x2D3254B   (o mesmo cmp r12d,5)
```

O ciclo é: código comum → `cmp r12d,5` → LWK copia por qword (912 passos),
KE por `rep movsb` (1032) → ambos chegam a `0x2D32B74` → 1428 instruções
idênticas → mesmo `cmp`.  O `rep movsb` gasta ~1 passo por byte (1024 bytes),
o laço de qword gasta ~128×7, daí os ~120 de diferença por volta.

`CONSEQUÊNCIA` — o `chunk_verify` **não** recupera (`Realignments: 0`) porque
re-alinha por índice de chunk (4096 passos fixos) e a fase desliza 120 por
iteração.  O conteúdo volta a coincidir; o índice não.  Prova formal disso é
`lwk-tools/subsequence_align.py --resync` sobre streams de RVA
(`LWK_RKTRACE_RAW_BIN` / `KERNEMUL_CHUNK_DUMP_BIN`), que reporta
divergência/detour/rejoin.

### 8.10 Raiz do `r12`: um índice de buffer vindo de `V / 0x04000000`

`FATO` — o `trace_provenance` com a janela de 20k instruções
(`out/nopairs-470m/prov-9281b/`) resolve o dividendo até uma leitura de
buffer:

```text
r12   <- cmove <- [rsp+0x48] <- div 6     <- [rsp+0x70]
[rsp+0x70] <- [rsp+0x38] <- [rsp+rax+0xd0] <- [rsp+0x...]
          <- mov eax, [r11 + rdx*4 + 0x90]    (0x2D35311)
          <- rdx = movsxd(index) <- idiv ebx  (0x2CC3710)
          <- ebx = 0x04000000
```

Ou seja: **`index = V / 0x04000000`** (divisão por 64 MB), e o "dividendo" é
`buffer[r11 + index*4 + 0x90]`.

| | `V` no `idiv` | `V / 0x04000000` | `r11` (base do buffer) |
|---|---:|---:|---|
| LWK | `0x51CE5931` | **20** (`0x14`) | `0x142C29000` (dentro da imagem) |
| KE | `0x4478E32B` | **17** (`0x11`) | `0xFFFFF80004604000` (pool) |

`OBSERVAÇÃO` — duas diferenças ao mesmo tempo: a **base** do buffer (imagem
vs pool) e o **índice** (20 vs 17).  A base é ambiental (onde a alocação caiu);
o índice é valor, e vem de `V`, montado por `add rax, rbx` sobre leituras de
frame (`0x2E434BF`, `[rsp+0x2d8]`, `[rsp+0xf8]`).  Seguindo mais um nível, a
cadeia cai em `INPUT_REG` (valor popado da pilha) — ou seja, o próximo passo
precisa de janela ainda mais larga ou do domínio de CPU.

`REGRA` — cada nível dessa cadeia custa uma janela semântica nova (a de 20k
leva ~10 min para pular 38M registros).  É a terceira vez que a investigação
para em "valor que veio de antes da janela"; o domínio de CPU/memória nos
checkpoints continua sendo o que fecha a classe.

### 8.11 Raiz do `0xB7` vs `0xF7`: registrador de host na entrada do guest (corrigido)

`FATO` (2026-11-19) — o primeiro desvio real de **dado** entre LWK e KE no
chunk 13 vinha de um registrador de host herdado pelo guest, não de lógica do
driver.  A cadeia completa, medida com `LWK_STACK_WATCH_EA` + RKTRACE:

```text
step 72   0x2D30F94  mov [rsp+0x98],r15   r15=0x562B8AC86B40  <- HOST (ASLR)
                    (é o RtlCaptureContext montando o CONTEXT na pilha)
seq 545   0x3284F1B  mov rax,[rdi]        rdi=0x6000007FDD88 -> rax=0x562B8AC86B40
seq 546   0x3284F1E  mov [rsp+0x80],rax   spill do host pointer
seq 1868  0x32866F8  not rcx              ~0x562B8AC86B40 = 0xFFFFA9D4753794BF
seq 1869  0x32866FB  mov [rsp+0x68],rcx   spill invertido
seq 3366  0x3287DFF  mov rax,[rsp+0x68]   lê de volta
          0x3287E06  and edx,0xF7         0xBF -> 0xB7 (LWK) | 0xFF -> 0xF7 (KE)
```

`FATO` — no `seq 0` (entrada do `DriverEntry`) os registradores já eram:

```text
rbx=0x562B8AC86400  rdi=0x562B8AC86B40  r15=0x562B8AC86B40   <- endereços HOST (PIE)
r12=0x142CBE13C (entry)  r13=0xFFFF900000002000  rbp=0xFFFF900000003000 (guest)
rcx/rdx = argumentos (guest), rax/r8/r9/r11 = 0
```

`CAUSA` — `lwk_enter_guest_native` (`src/runtime/native_stack.S`) salvava os
registradores callee-saved do host no `LWK_NATIVE_CONTEXT` para poder retornar
ao host, mas **não zerava os registradores vivos** antes do `jmp *%rsi`.  O
guest começava, portanto, com ponteiros de host em RBX/RDI/R15 (e o RDI era o
próprio `&g_native_context`).  O KE não tem esse caminho: ele cria a thread e
define só `arg0`/`arg1` (RCX/RDX) num vcpu zerado.

`CORREÇÃO` (commit `14f8990`) — zerar RBX, RBP, RDI, RSI, R12–R15 antes de
entrar no guest; o contexto salvo continua com os valores do host, então o
retorno não muda.  Contrato resultante: **só RAX, RCX, RDX, R8, R9, R11 e RSP
são definidos na entrada do guest; o resto é zero.**

`VERIFICAÇÃO` (mesmos parâmetros, 1M steps):

| medida | antes | depois |
|---|---|---|
| writer do slot `[rsp+0x98]` no step 72 | `0x562B8AC86B40` (host) | não existe |
| wlog do chunk 13 (`0x7FD830` / `0x7FD800`) | `0xB7` / `0x40` | `0xF7` / `0x00` = KE |
| `writes_sym64` do chunk 13 | MISMATCH | **MATCH** (`0xE406EA2280BC4316`) |
| chunks 0–39 com `writes_sym` divergente vs KE | 272/400 (0–400) | 187/400 |

`OBSERVAÇÃO` — `[HOST_LEAK_AUDIT]` só varre três páginas GS
(`GS_KPCR`, `GS_OBJECT_A/B`), então essa classe (ponteiro de host em pilha ou
pool do guest) **não tinha guarda**.  Foi adicionado
`audit_guest_stack_host_leaks()` (`destroy_driver_stack()`): varre a pilha do
guest e reporta todo qword que cai num mapping do processo mas **não** resolve
para uma região guest, emitindo `[HOST_LEAK_AUDIT_STACK] bytes=… leaks=N
source=stub_frames` (detalhe só com `LWK_VERBOSE_DIAGNOSTICS=1`).

`FATO` (mesma data) — com a guarda, o run pós-correção ainda acusa **80**
qwords de host na pilha (96 antes da correção: os 16 extras eram exatamente os
spills dos registradores de entrada).  Os 80 restantes são **frames de host
deixados por stubs que rodam na pilha do guest**: o despacho de API troca só
o RIP, então a função de host empilha endereços de retorno e literais da PIE
nas mesmas posições (valores `0x55…C44/C20/C42/C37`, determinísticos entre
runs).  Eles ficam em espaço morto (abaixo do `rsp` do chamador), mas são
legíveis pelo guest — é a mesma classe de contrato, ainda aberta.  Uma
correção exigiria um trampolim de upcall para uma pilha de host; fica
registrado como item, não como bloqueio (o valor não foi lido pelo alvo até
1M).

`OBSERVAÇÃO` — `LWK_MUT_REG_AT=0x2CBE13C:R15:0:1` (o RVA da primeira
instrução) reporta `[MUT_REG_AT_PATH]` mas **não altera** o valor que a
execução vê; use uma instrução posterior quando for testar causalidade na
entrada.

### 8.12 Determinismo do LWK: registradores de host + relógio

`FATO` (2026-11-19) — com a correção acima, dois runs LWK **sem**
`LWK_DETERMINISM` ainda divergiam entre si: primeiro chunk 40, valores
`0x0A9026F0` vs `0x0A906706` (delta constante `0x4016`).  A origem é a leitura
de `KUSER_SHARED_DATA+0x320` (`TickCount`) em `0x2F7D0A4` (`mov r8,[rax+rcx]`,
`rcx=0xFFFFF78000000320`), que o LWK preenche do relógio do host.

`REGRA` — para comparar LWK×KE é preciso fixar o tempo dos dois lados, como já
se faz com o kernel:

```text
LWK: LWK_DETERMINISM=1 LWK_RDTSC_PIN=0x186529B8A004E0
KE : KERNEMUL_DETERMINISM=1 KERNEMUL_RDTSC_VALUE=0x186529B8A004E0
```

`VERIFICAÇÃO` — dois runs LWK com esses dois flags deram `flow64`,
`cpu_sym64` e `writes_sym64` **idênticos nos 400 chunks** comparados (antes:
80/400 e 56/400 divergentes).  Sem `LWK_DETERMINISM`, qualquer diferença de
`writes_sym` a partir do chunk 40 é ruído de relógio, não de código.

`OBSERVAÇÃO` — o domínio `cpu_sym64` é acumulado **por instrução** (não só no
boundary): valores derivados de `rsp` que caem fora da faixa configurada viram
SCALAR com payload diferente, então `cpu_sym` continua divergindo em 400/400
chunks contra o KE mesmo com tudo alinhado.  Para decisão use `flow` +
`writes_sym`; `cpu_sym` serve para detectar divergência *dentro* da mesma
configuração (controle LWK×LWK), onde ele é exato.

### 8.13 Cobertura do log de escrita, classe única e ambiente de pilha (2026-11-19)

`FATO` — o log de escrita não era autoritativo.  `decode_store` modelava só
`MOV r/m`, `push reg` (50-57) e `call rel32`; ficavam de fora **stores SSE**
(`0F 11/13/17/29/7F/D6`, com as formas F3/F2), `push r/m64` (`FF /6`, inclusive
`push rax` com mod=11) e `pop r/m64` (`8F /0`).  Um chunk podia executar uma
store que nunca aparecia no log.  Dois emissores ganharam
`decode_other_store`: a store é registrada como **opaca** (EA e largura reais,
valor 0 nos dois lados), porque o conteúdo está num registrador XMM ou em
memória; o digest continua comparando *onde*, *quanto* e *em que ordem*.

`FATO` — `writes_block` estava sempre 0: o commit que introduziu a contagem de
`rep movs/stos` não inseriu a chamada.  Corrigido; com o mesmo build nos dois
lados, a contagem de escritas por chunk ficou **idêntica nos 3904 chunks**
(`writes_block` 100 = 100, zero chunks com contagem divergente).

`REGRA` — classe única de memória privada.  O KE aloca objetos e stacks do
mesmo pool (objetos em `0xFFFFF800019D…`, pilha em `0xFFFFF800019E…`), então
nenhuma faixa separa "objeto" de "stack" do lado dele.  A comparação usa
**uma** classe (2) para tudo que é memória privada do runtime:

```text
LWK: 2:0x600000000000:0x800000 (pilha inteira), 2:0x700000000000:0x10000000 (pool),
     2:0xFFFF900000000000:0x100000000 (objetos)
KE : 2:0xFFFFF80001460000:0x0EBA0000 (pool + objetos + stacks)
```

`FATO` — o `+0x200` que separava `0x202` de `0x82` era o **`pushfq`
virtualizado**: o LWK empilha a imagem lógica de flags (igual à nativa, com TF
mascarado) e o KE empilhava as flags emuladas, que começavam em `0x2` (sem
IF).  Uma thread de kernel do Windows roda com IF=1; o KE passou a iniciar
assim (`add65a1`).  O valor virou `0x202` vs `0x282`: o IF bateu, sobrou `0x80`
(SF).

`FATO` — o SF restante é **geométrico**, não de código: a pilha do KE estava em
`0xFFFFF800…` (bit 63 = 1), então `sub rsp, N` seta SF; a do LWK em `0x6000…`
(bit 63 = 0), SF claro.  Pinar a pilha no mesmo endereço resolve.  O KE aceita
`KERNEMUL_STACK_BASE` e o LWK `LWK_STACK_BASE`.

`MEDIÇÃO` (1M passos, mesmo kernel, `LWK_DETERMINISM=1`+`LWK_RDTSC_PIN`,
`KERNEMUL_DETERMINISM=1`+`KERNEMUL_RDTSC_VALUE`; 3904 chunks comparados):

| configuração | `flow` | `writes_sym` | `value_class` |
|---|---:|---:|---:|
| antes de hoje (só entry scrub) | 3904 | 2173 (55,7%) | 640 |
| + decoder completo + classe única | 3904 | 2176 (55,7%) | 631 |
| + KE com IF=1 | 3904 | 2277 (58,3%) | — |
| + pilha pinada em `0x600000000000` | **3904** | **2955 (75,7%)** | **11** |

`REGRA` — receita de ambiente para comparar LWK×KE (todas obrigatórias).  O
runner canônico `lwk-tools/run_pinned.sh` aplica e valida a tabela inteira
(`pins`, `lwk <outdir> [steps]`, `ke <outdir>`, `compare <lwk> <ke>`); o
`sha256` do kernel é checado antes de cada lado:

```text
kernel (hash)          LWK_NTOSKRNL_PATH=<KE fs>/Windows/System32/ntoskrnl.exe
                       (sha256 71be168d…; LWK_NT_MODE=image sozinho segue
                       current.json, que mudou em 2026-11-25)
TSC                    LWK_RDTSC_PIN / KERNEMUL_RDTSC_VALUE = 0x186529B8A004E0
relógio                LWK_DETERMINISM=1 + LWK_DETERMINISM_PROFILE
                       (tests/profiles/determinism-ke.json) /
                       KERNEMUL_DETERMINISM=1
base do módulo         LWK_CHUNK_BASE / KERNEMUL_IMAGE_BASE = 0x140000000
pilha                  LWK_STACK_BASE = 0x600000000000 /
                       KERNEMUL_STACK_BASE = 0x6000007EE0E0
namespace do kernel    LWK_NT_GUEST_BASE = 0xFFFFF80000000000
KPCR                   LWK_KPCR_GUEST_BASE = LWK_GS_GUEST_BASE = 0xFFFFF800019D1000
fila do lock           LWK_GS_LOCK_QUEUE_OFFSET = 0x8E80
pool                   LWK_POOL_GUEST_BASE = 0xFFFFF80001460000
                       LWK_POOL_HEADER_SIZE = 0x582FC0
import namespace       LWK_IMPORT_GUEST_BASE = 0xFFFFF8001F000000
                       LWK_IMPORT_DATA_GUEST_BASE = 0xFFFFF8002F000000
emissor                insn, every 256, ignore 9C,9D, image size 0x32EE000,
                       writes on, write_log 256, regras de classe abaixo
```

`OBSERVAÇÃO` — os 938 chunks restantes (24%) diferem em valores escalares
derivados de endereços: o estado da VM do packer é ofuscado a partir de
ponteiros de objeto/pool, que ainda caem em faixas diferentes (LWK
`0xFFFF9000…`/`0x7000…` vs KE `0xFFFFF80001…`).  Alinhar isso exigiria mover as
alocações de um dos dois runtimes; não é regra de classificação.

### 8.14 O que sobrou depois de 75,7%: avaliação dos 938 chunks

`FATO` — classificando a **primeira** store divergente de cada chunk com a
mesma tabela dos emissores, os 938 restantes (par com pilha pinada em
`0x600000000000`) se distribuem assim:

| classe | chunks | evidência | veredito |
|---|---:|---|---|
| valor escalar grande/médio | 648 | `0xFFFF9FFFFF80293F` vs `0xFFFF9FFFFFFF0A1F`; `0x6FFFFFFFCFFF` vs `0x7FFFE627FFF` | estado da VM ofuscado a partir de endereço — ambiente |
| escalar pequeno | 206 | pares `0x297`/`0x293` (Δ=0x4), `0x206`/`0x202` (Δ=0x4), `0x2B05`/`0x2B09` (Δ=0xC) | **flags** (PF/AF) de comparações com endereço — ambiente |
| `class_6_vs_2` | 6 | LWK `0xFFFFF800000007F0` (KPCR+0x7F0, `[GS_KPCR_LOCK_ARRAY]`) vs KE `0xFFFFF800019D1000` | KPCR do KE vive no pool, não na página GS — layout (em aberto) |
| `module_payload` | 3 | LWK `+0x28020C0` (`.grfn1`) vs KE `+0x2CB00C0` (`.riot1`) | ponteiro de dispatch vindo do estado da VM — downstream |
| `class_7_vs_0`, `class_2_vs_4`, `class_8_vs_0` | 4 | valores ofuscados / objeto diferente | ambiente |

`FATO` (achado por essa avaliação) — a categoria `class_1_vs_0` (9 chunks) era
**bug do harness**, não ambiente: o registrador `r10` chegava sujo na primeira
instrução do guest.  Primeiro com o endereço de entrada (efeito do salto via
`r10` introduzido em `14f8990`), depois com o `rsp` inicial (herdado do
`movq %rdx,%r10` do trampolim).  O packer salva `r10` no contexto da VM e a
store aparecia como `0x142CBE13C`/`0x6000007FDFD8` contra `0` do KE.
`dc4214a` salta por memória (`jmp *lwk_guest_entry_target(%rip)`) e zera `r10`.

`MEDIÇÃO` — 3041/3904 (77,9%) de `writes_sym` após `dc4214a`, contra 2173
(55,7%) no início do dia; `flow` continua 3904/3904.  Dos 863 que restam,
857 são valores derivados de endereço (nenhum é lógica do driver) e 6 são a
questão do KPCR acima.

### 8.15 TF do tracer nunca chega à memória do guest (2026-11-23)

`FATO` — o resíduo de TF do 24M não era fidelidade do Kernemul: era o harness.
Quando uma instrução de guest falha (aqui `cmp word [rax],0x5A4D` em
`0x2D14BE5`, lendo VA de kernel não mapeada), `emulate_guest_memory_fault()`
a emula e retoma no RIP seguinte.  Esse RIP (`0x2D14BEA`) é um `pushfq`;
o caminho de retomada do SIGSEGV não chamava
`virtualize_resume_sensitive_instruction()`, então o `pushfq` executava nativo
e empilhava o RFLAGS físico **com o TF do tracer** (`0x346`).  O `pop [rsp+0xF8]`
seguinte guardava essa imagem no estado spilled do packer, e a cascata de
22,1M a consumia.

`CORREÇÃO` — dois pontos, ambos em `tests/test_target_driver_entry_experimental.c`:

- a retomada de fault emulado passa por
  `virtualize_resume_sensitive_instruction(ctx)` antes de emitir o PRE (mesma
  virtualização de `pushfq`/`popfq` do caminho de trap; também cobre
  `emulate_privileged_register`, que retorna pelo mesmo bloco);
- `virtualize_resume_sensitive_instruction()` chama
  `observe_guest_debug_flags()` antes de montar a imagem, para o `pushfq`
  carregar os flags da instrução emulada (o `cmp`) e não um passo atrasado.

`MEDIDO`:

| run | flow | writes_sym | observação |
|---|---:|---:|---|
| 645k + `LWK_WRITE_RIP` | -- | -- | 0 stores na pilha com TF (antes 4) |
| 1M vs `out/uni10` | 100% | 3874/3904 = 99,23% | antes do patch: 99,10% |
| 3M vs `out/deep3m` | 100% | 11680/11710 = 99,74% | receita antiga: 87,4% |
| 1M `LWK_NO_SINGLE_STEP=1` | -- | -- | `crashed=0` |

`RESÍDUO` — 30 chunks, todos na família de `§8.11` (ponteiro
`0xFFFFF80000FCA5D0` vs `0xFFFFF80000FCA5C8`, diferença de 8 na base de
pilha).  Nenhum diff com XOR de forma TF (`0x100`).  A regra de propriedade
de TF continua: `observe` e `guest_restore` mascaram TF enquanto o tracer é
dono, e agora nenhuma retomada consegue executar um `pushfq` com TF físico.

`REDE DE SEGURANÇA` — `scrub_tracer_tf_from_native_pushfq()`, chamada no início
de `observe_guest_debug_flags()`: se a instrução aposentada foi um `pushfq`
nativo e o TF físico é do tracer, o bit é removido no slot da pilha e o evento
vira `[PUSHFQ_TF_SCRUB]` (0 num run saudável).  A/B que isola a rede, com todo
`pushfq` executando nativo: `LWK_TRACE_HIDE_TF_PUSHFQ=0` + rede = 99,23% de
`writes`; sem rede = 79,79%.  Logo o alinhamento não depende de nenhum caminho
de retomada específico estar correto.

`24M MEDIDO` (2026-11-23, `out/tffix24m` × `out/deep24m`, 93.593 chunks):
`flow` 100%, `writes_sym` 91.736/93.593 = 98,016%.  O TF desapareceu por
completo: as 5 chunks com a imagem `0x346` (2490, 2492, 2734, 2745, 2746) e as
2 de `59531/59532` deixaram de divergir; nenhuma divergência restante tem xor
`0x100`.  O resíduo é exatamente a família de `§8.13/§8.14`: 30 chunks de
ambiente abaixo de 2.747 e 1.827 chunks a partir de 86.474, cujo primeiro valor
divergente é o **ponteiro de poço** `0x700000010040` (LWK) vs
`0xFFFFF800019E3000` (KE).  Não há divergência entre 2.747 e 86.473.

### 8.16 Família de 86.474: endereço da alocação de pool (2026-11-23)

`FATO` (SOP `docs/lwk_ke_comparison_sop.md`, janela do KE em
`out/tffix24m/ke-dump-86474.err`, mesmo kernel `71be168d…` e mesmo driver
`68735b29…`): o primeiro valor divergente da família é o retorno de
`ExAllocatePoolWithTag(flags=0x42, size=24832, tag='Stub')` em
`0x2D4ACF6` (`call [rsp+0x48]`).  O KE devolve `0xFFFFF800019E3000`; o LWK
devolve `0x700000010040`.  O valor é empilhado em `0x2D21D7D` (`push rax`,
EA `0x7FD8E0`) e copiado para `[rsp+0xD8]` em `0x2D0FB03` (EA `0x7FD798`);
tudo depois disso é o estado ofuscado do packer derivado do ponteiro.

`FATO` — o pedido é idêntico: a alocação seguinte do LWK começa em
`0x700000016140`, ou seja `0x6100 = 24832` bytes depois.  A diferença é só o
endereço: LWK `pool_base 0x700000000000 + header 0x10000 + 0x40`; KE
`0xFFFFF800019E3000`, `0x582FC0` dentro da faixa de pool dele porque o pool do
KE já serviu `0x582FC0` em alocações anteriores do próprio runtime.

`CLASSIFICAÇÃO` — `ENVIRONMENT_TARGET` (layout de alocador), não divergência de
código: `flow` idêntico, mesmo call site, mesmo tamanho; nenhuma condição ou
flag envolvida.

`HIPÓTESE DE ALINHAMENTO` — `LWK_POOL_GUEST_BASE=0xFFFFF80001460000` +
`LWK_POOL_HEADER_SIZE=0x582FC0` deslocam a primeira alocação do LWK para
`0xFFFFF800019E2FC0` e esta para `0xFFFFF800019E3000`.  Não validado; exige um
rerun de 24M.

`A/B DO KNOB DE POOL (2026-11-23)` — **REFUTADO**.  Run de 24M com
`LWK_POOL_GUEST_BASE=0xFFFFF80001460000` e `LWK_POOL_HEADER_SIZE=0x582FC0`
(`out/pool24m`; mesmos 23.981.668 passos, `flow` 100%):

```text
alocações: 0xFFFFF800019E2FC0 (0x40) -> 0xFFFFF800019E3000 (0x6100)   [alvo OK]
writes_sym: 68.226/93.593 = 72,896%   (default: 98,016%)
chunks: 25.367 divergentes; 23.515 novos a partir do 2747; só 5 dos antigos sumiram
```

O primeiro chunk novo é o 2747, e o primeiro valor divergente é um escalar
pequeno que **batia** no default:

```text
ea=0x7FD940  default 0x1B999 (== KE)   knob 0x1B9B4
ea=0x7FD700  default 0x1B999 (== KE)   knob 0x1B9B4
```

`FATO` (1M reproduz o mesmo, `out/pool1m`: 445 divergências contra 30 do
default).  Ou seja, o deslocamento do pool **piora o estado do packer** antes de
chegar à alocação alvo: o ponteiro certo não compensa o resto do estado que
depende do layout (o pool do KE tem `0x582FC0` de histórico de alocação que o
LWK não reproduz; forçar só a base muda valores derivados).  Conclusão: a
família de 86.474 continua classificada como `ENVIRONMENT_TARGET` e o resultado
canônico segue **98,016%**.

`INVÁLIDO (2026-11-25)` — este A/B foi refeito e o resultado abaixo **não se
sustenta**.  Naquele dia o cache de kernels ganhou uma entrada nova
(`182020eb…`, `current.json` atualizado às 14:05) e `LWK_NT_MODE=image` sem
`LWK_NTOSKRNL_PATH` passou a usar **outro ntoskrnl** que o do KE
(`71be168d…`).  Com o kernel pinado no arquivo do KE, o mesmo knob dá
**exatamente as 30 divergências do baseline** no 1M.  Ver `docs/chunk_verifier_comparison.md`, "Kernel pin".

`KERNEL PIN (2026-11-25)` — `current.json` do cache de ntoskrnl mudou no meio do
dia (`182020eb…`), então `LWK_NT_MODE=image` sem `LWK_NTOSKRNL_PATH` rodou com
kernel diferente do KE (`71be168d…`): 445 diffs no 1M e 25.367 no 24M, com a
primeira divergência em `nt+0x1B4` (`0x1B9B4` vs `0x1B999`, Size do diretório
de export).  Com o caminho pinado no ntoskrnl do KE, o 1M volta a 30 diffs e o
knob de pool e o `pc_value_delta=0` dão os mesmos 30 (nenhum efeito).

`KNOB COM KERNEL PINADO (2026-11-25)` — `out/poolpin24m`: `writes_sym`
91.741/93.593 = 98,021% (baseline 98,016%); 1.852 chunks (baseline 1.857); no
1M, 30 diffs (igual ao baseline).  As stores do ponteiro de pool no chunk
86.474 passam a bater; o resíduo do chunk é o estado da VM em volta da chamada
(`0x6100`/`'Stub'` no KE vs `0x142D4ACFA` — o retorno do call — no LWK).  Ou
seja: alinhar a base do pool não basta; o próximo contrato é o do stub de
import (argumentos/retorno no estado do packer).

### 8.17 99,25% no 24M: redirect de import, fila do lock e cluster final (2026-11-25)

Três correções medidas, todas validadas com o kernel pinado (`71be168d…`):

| correção | 1M | 3M | 24M |
|---|---:|---:|---:|
| baseline (23/11) | 30 diffs | 30 | 1.857 (98,016%) |
| + import redirect só-RAX | 30 | 6 | 733 (99,217%) |
| + KPCR.LockArray = fila (`0xFCA5C0`) | **6** | **6** | **699 (99,253%)** |
| + knob de pool (`0xFFFFF80001460000`, header `0x582FC0`) | 6 | 6 | incluído acima |

`1M`: 3.898/3.904 = 99,85%; `3M`: 11.704/11.710 = 99,95%; `24M`:
92.894/93.593 = **99,253%**, `flow` 100%, `crashed=0`, `0xC000007A`.

`FATO` — o redirect do KE altera só RAX.  No dump do KE (chunk 86.474,
seq 22175540) `rcx=0x200, rdx=0x6100, r8='Stub', r9=0x78C0…` são idênticos antes
e depois do `call [rsp+0x48]`; o LWK executava o stub `ms_abi` real e deixava os
voláteis sujos (RDX = endereço de retorno).  O harness agora guarda
`rcx/rdx/r8/r9/r10/r11` no dispatch e os restaura no retorno (HWBP já existente
do `[GUEST_API_REARM]`).

`FATO` — o guest faz `mov rcx,[lock_array+0x68]; add rcx,8`; o KPCR do KE
guarda a **fila** (`0xFCA5C0`) e o lock (`nt!NonPagedPoolLock`,
`0xFCA5C8`) é alcançado pelo `+8`.  O default era o próprio lock, então todo
slot derivado saía `+8` (`0xFCA5D0` vs `0xFCA5C8`); corrigido para a fila.

`RESÍDUO` — 6 chunks em 1M/3M: `2, 3, 5, 7, 73` (objetos do
`KernelExecutionContext` em `0xFFFF9000…` vs os objetos do KE em
`0xFFFFF800019…`) e `2549` (relógio: `0x20978F` vs `0x186529`).  No 24M, a
partir de 86.474 aparecem 693 chunks que são a **ofuscação da VM do packer**
mexendo nesse estado; é a mesma classe de ambiente (layout de objetos), não
código: `flow` 100% e nenhuma divergência de branch.

### 8.18 C7A: a seleção em `0xFF5685` vem de `[rsp+0x3c0]` (2026-12-16)

`FATO` — no capture canônico de 14M (`/tmp/opencode/c7a-14m.rktrace`,
13.201.804 steps, `0xC000007A`, `crashed=0`), o ponto de decisão exato é
`0x140FF5683`:

```text
0x140FF54B9  mov r14, [rsp+0x3c0]     ; LWK: r14 = 0
0x140FF54C1  test r14b, r14b
0x140FF54C4  sete bl                  ; bl = 1
0x140FF54CF  mov r8, [rsp+r13+0x4c0]  ; r13=0x118 -> [rsp+0x5d8] = 0x0E50458DF847E3A1
0x140FF54DE  bt r8, 0x3c              ; bit 60 = 0 -> CF=0
0x140FF54E3  setae al                 ; al = 1
0x140FF54EE  and bl, al               ; bl = 1
0x140FF54F0  xor bl, 1                ; bl = 0
0x140FF54AE  shr rcx, 0x33            ; rcx = [rsp+0x5a8] = 0xCC0B9502AA642 -> rcx=1
...
0x140FF5683  test cl, bl              ; cl=1, bl=0 -> ZF=1
0x140FF5685  cmovne r8, rax           ; NÃO toma: r8=0x14030082F, rax=0x140300857
0x140FF5689  mov [rsp+0x3d0], r8      ; alvo = 0x14030082F -> handler 0x141689510
```

Depois `0x140FF8FB4..0x140FF90DD` re-deriva o alvo por MBA e `jmp rax` vai para
`0x14030082F -> 0x141689510`, que leva ao bloco `0x1416CBB04` e ao terminal
`0xC000007A`.

`FATO` (dump KE em `/tmp/opencode/ke-ff54b9.log`, rodada
`KERNEMUL_RIP_TRACE=1 ... KERNEMUL_CHUNK_DUMP_RVA=0xFF54B9`):
na mesma instrução `0xFF54B9`, o KE tem `r14 = [rsp+0x3c0] =
0x00186529B8A00401` (byte baixo 1) e `rcx = 0x1AF9` (cl=0xF9). Logo
`test r14b,r14b` é diferente de zero -> `sete bl=0`; `and/xor` deixa `bl=1`;
`test cl,bl` é diferente de zero -> `cmovne` toma `rax=0x140300857`. O valor em
`rax` é depois rebaseado para `0xFFFFF80001CD2857` (base KE
`0xFFFFF800019D2000`, RVA `0x300857`) e o handler é `0x14272F8A8` (C22).

`FATO` — em LWK `[rsp+0x3c0]` foi escrito em `0x140FF5140` a partir de
`[rsp+0x628]` (`0x6000007FD9A8`), que recebeu `rax=0` em `0x1401772DE`
(`mov [rsp+0x188], rax`, seq 11.534.351). Esse `rax` é o retorno da chamada
`call 0x14007409C` feita em `0x1401772D9` (seq 7.261.853). Dentro de
`0x14007409C`:

```text
0x1401026A9  call 0x14008D138        ; rcx=rdx=r8=r9=0 (seq 7.261.880)
0x1401026AE  mov [rsp+0x30], rax     ; retorno = 0 (seq 8.685.978)
0x1401026F3  cmp [rsp+0x30], r15     ; r15=0 -> ZF=1 (seq 11.534.316)
0x1401026F8  je 0x140107450          ; TOMADO (seq 11.534.318)
0x140107450  xor al, al              ; AL=0
...
0x1401074B4  ret                     ; retorna rax=0 para 0x1401772DE
```

`OBSERVAÇÃO` — no KE o caminho até `0xFF54B9` passa pelo bloco
`0x1401072D0..0x14010740B` (inclui `rdtsc` em `0x14010735D`/`0x1401073BB` e
`mov al, r14b` em `0x140107411`); o valor resultante é exatamente
`(RDTSC_PIN & ~0xFF) | 1`: `0x186529B8A004E0 -> 0x00186529B8A00401`.
Esse valor alimenta `[rsp+0x3c0]` e inverte `bl` em `0x140FF54B9`.

`FATO` — em LWK o primeiro zero da cadeia é o retorno de
`0x14008D138` (chamada com os quatro registradores de argumento zerados,
executando ~1,42M passos em `.grfn1`/`.stub0`, sem imports externos nesse
intervalo). Portanto o early-exit em `0x1401026F8` (`je 0x140107450`), que
zera `AL`, é o que produz `[rsp+0x3c0]=0` e seleciona `0x30082F` (C7A).

`ABERTO` — falta identificar a semântica de `0x14008D138` e qual campo de
ambiente faz seu retorno ser `0` no LWK e não-zero no KE; o dump KE em
`0xFF54B9` confirma o efeito, mas não passa por `0x1401026F3` na mesma janela.

### 8.19 Semântica de `0x8D138`: `SystemModuleInformationEx` e `ci.dll`/`cng.sys` (2026-12-16)

`FATO` — `0x14008D138` é um resolvedor de base de módulo. Recebe `rcx` como
ponteiro para um nome C de módulo (ou NULL) e devolve o `ImageBase` do módulo
correspondente em `SystemModuleInformationEx` (classe 77):
consulta `ZwQuerySystemInformation` pelo slot de IAT `0xA3228` (`0x27C278`),
usa `ReturnLength`, aloca/preenche a corrente
`RTL_PROCESS_MODULE_INFORMATION_EX`, percorre as entradas via `NextOffset` +
`OffsetToFileName` e compara o basename. Com `rcx = 0`, devolve o `ImageBase`
da primeira entrada (`ntoskrnl.exe`, `0xFFFFF80010000000` no LWK).

`FATO` — os três chamadores no run são:

| chamada | `rcx` | nome construído | resultado LWK após o fix |
|---|---|---|---|
| `0x1026A9` (`call 0x8D138`) | `0` | primeiro módulo | `0xFFFFF80010000000` (`ntoskrnl.exe`) |
| `0xF922F` (helper `0x6DFA8`) | `&stack[0x30]` | `ci.dll` (`0x482ADC761B20048E ^ 0x482AB01A7F0E6DED`) | `0xFFFFF80020000000` |
| `0xF3546` (helper `0x6A35C`) | `&stack[0x30]` | `cng.sys` (`0x4859C9695169038E ^ 0x482AB01A7F0E6DED`) | `0xFFFFF80021000000` |

Os demais call sites diretos a `0x8D138` (`0x10AD59`, também `ci.dll`, e
`0xD1316`, `rcx=0`) não executam no stream KE completo.

`FATO` — com o stub antigo, o primeiro desvio LWK×KE dentro de `0x8D138` era
`0x28712D2 jmp rdx`: LWK `rdx=0x141B4E87F`, KE
`rdx=0x140300500 -> 0x1402652120`. A origem é a resposta da classe 77:
em `0x27C278` / retorno `0x27C27E`, o LWK retornava
`0xC00000BB` (`STATUS_NOT_SUPPORTED`, `*ReturnLength=0`); o dump KE
(`/tmp/opencode/ke-zqsi27c.log`, `KERNEMUL_RIP_TRACE=1`,
`KERNEMUL_CHUNK_DUMP_RVA=0x27C27E`) mostra
`rax=0xC0000004` (`STATUS_INFO_LENGTH_MISMATCH`) e
`buffer 0x0 < required 0xF02 for 12 module(s)`.

`FATO` — o contrato KE (`nt_sysinfo_ops.cpp`) para a classe 77 é:
`required = count * 0x140 + 2`; escreve `ReturnLength`; se
`length < required` devolve `STATUS_INFO_LENGTH_MISMATCH`; senão preenche
uma corrente de entradas `RTL_PROCESS_MODULE_INFORMATION_EX`
(`NextOffset=0x140`, `OffsetToFileName` do basename, `FullPathName` com
`\SystemRoot\System32\drivers\` para `.sys` e `\SystemRoot\System32\` para
os demais) seguida de um `uint16_t` zero.

`FATO` — depois de obter as bases, o driver não usa só nome/tamanho: ele
valida e interpreta a **imagem PE** em cada base. A cadeia observada é:

- `0x7CDA0` — validador de cabeçalho no formato `RtlImageNtHeaderEx`
  (`rcx=Flags`, `rdx=Base`, `r8=Size`, `r9=OutHeaders`): lê `MZ` em
  `[rdx]`, depois `e_lfanew` e `PE\0\0`; se `Base` não tem backing na
  address space, a primeira leitura (`0x7CDDE`, lendo `word ptr [rdx]`) é
  um fault de ambiente.
- `0x7D1B4` — resolvedor de data-directory (`RtlImageDirectoryEntryToDataEx`
  shape: `rcx=Base`, `dl=Mapped`, `r8w=DirectoryIndex`, `r9=Size*`,
  `stack=OutPointer`): valida `OptionalHeader.Magic` (`0x10B`/`0x20B`),
  `NumberOfRvaAndSizes`, bounds contra `MmHighestUserAddress`, usa a tabela
  de seções quando `Mapped=0` e chama `0x7CDA0`.
- `0x7D58C` → `0x10B46D`/`0x7D31C`/`0x10B028` — resolvedor interno de
  export por nome/ordinal: chama `0x7D1B4` com `r8=0`
  (`IMAGE_DIRECTORY_ENTRY_EXPORT`), lê `AddressOfFunctions` (`+0x1C`),
  `AddressOfNames` (`+0x20`) e `NumberOfNames` (`+0x18`), faz busca binária
  com `strcmp` pelo thunk `0x8E9C0` (import `ntoskrnl.exe!strcmp`) e devolve
  `Base + AddressOfFunctions[ordinal]`.  No call `0xFB431` observado no LWK,
  `rcx=0xFFFFF80020000000` (`ci.dll`), `rdx=0x6000007FCF50` (nome no stack),
  `r8=0`, `r9=0`; a primeira leitura PE em `0x7CDDE` falhou antes porque
  `ci.dll`/`cng.sys` estavam só no registro de módulos, sem regiões de
  memória image-backed.

Correções de ambiente LWK derivadas desta cadeia:

1. `src/nt/system_stubs.c` + `include/nt/system_stubs.h`: modelar
   `SystemModuleInformationEx` (probe, `ReturnLength`, corrente, cauda zero,
   caminho por classe); testes em `tests/test_system_stubs.c`.
2. `tests/test_target_driver_entry_experimental.c`: a lista de módulos do
   ambiente LWK passa a incluir os módulos carregados que o driver procura,
   `ci.dll` e `cng.sys` (bases modelo `0xFFFFF80020000000`/`0xFFFFF80021000000`,
   tamanhos `0xEC000`/`0xE9000`), e deixa de duplicar `vgk.sys`.
   Além do registro, o harness carrega os PE reais em cada base
   (`pe_load_at_guest_base` + `pe_apply_relocations`, procurando
   `LWK_CI_DLL_PATH`/`LWK_CNG_SYS_PATH` e depois
   `../kernemul/fs_x86_64/Windows/System32/{ci.dll,drivers/cng.sys}`) e
   registra file-image stubs para os paths `\SystemRoot\System32\ci.dll` e
   `\SystemRoot\System32\drivers\cng.sys`; log
   `[SUPPORT_MODULE_IMAGE] name=... guest=... size=...`.  Sem esse backing,
   a primeira validação PE num dos módulos falha em `0x7CDDE` com
   `si_addr=0xFFFFF80020000000`.
3. `src/nt/pointer_provenance.c`/`.h`: `ASSERT_HOST_PTR` aceita endereço que
   também é host addressable em região viva identity-mapped (stack do guest);
   o caso apareceu quando o caminho corrigido passou a chamar `strcmp` sobre
   a string em `[rsp+...]` (`0x6000007FCF50`, classe antes rejeitada como
   `STACK`).
4. `src/nt/ntcrt_stubs.c`: `safe_str_ptr`/`safe_wstr_ptr` usam
   `runtime_guest_string_span`/`runtime_guest_wstring_span` antes do bound
   fixo de 16 KiB; uma string no fim da seção `.edata` do kernel
   (`0xFFFFF8001017FE70`, com menos de 16 KiB até o fim da região) falhava em
   `runtime_guest_to_host` por `OUT_OF_BOUNDS`.
5. `src/nt/sync_stubs.c`/`.h`, `src/pe/import_registry.c` e
   `tests/test_target_driver_entry_experimental.c`: o caminho corrigido alcança
   uma chamada dinâmica ao export `KeInitializeEvent` do ntoskrnl
   (`0xFFFFF8001046ED30`, RVA `0x46ED30`). A imagem PE é registrada como
   guest-backed não executável; a chamada precisa de binding export VA →
   stub host. Foi adicionado o stub `KeInitializeEvent` (inicializa
   `_DISPATCHER_HEADER`: Type 0/1, Signalling=0, Size=6 ULONGs,
   SignalState=State, WaitListHead em `+8` apontando para si) e o helper
   `import_registry_bind_guest_exports()` liga todas as entradas modeladas
   de ntoskrnl/cng/HAL aos exports correspondentes (também cobre exports
   resolvidos dinamicamente pelo parser do alvo, além do IAT estático).
   Testes: `tests/test_sync_stubs.c` (layout notification/synchronization).
6. `tests/test_target_driver_entry_experimental.c`: para varreduras grandes
   do driver sobre a imagem do kernel, os faults de leitura geram um
   `[FAULT_ENTRY]` por byte; `LWK_NO_FAULT_ENTRY_LOG=1` suprime só esse log
   (mantém health signals e `[GUEST_API_*]`).
7. `src/nt/kernel_callbacks.c`, `include/nt/kernel_callbacks.h`,
   `src/pe/import_registry.c`: o próximo export resolvido dinamicamente é
   `ExCreateCallback` (`ntoskrnl+0xAF6DA0`). Foram modelados
   `ExCreateCallback`/`ExRegisterCallback`/`ExUnregisterCallback`/
   `ExNotifyCallback` no contrato do Kernemul (objeto de 0x38 bytes com
   assinatura `'Call'` em +0, `WaitListHead` self em +0x10/+0x18, flag
   `AllowMultipleCallbacks` em +0x20, registro nome→objeto, registro de
   callbacks). Teste: `tests/test_cpu_callbacks.c`.
8. `tests/test_target_driver_entry_experimental.c`: `emulate_guest_memory_fault`
   passou a decodificar também `CMP r/m8, r8` (`0x38`) e `CMP r8, r/m8`
   (`0x3A`), evitando o redirect de registrador + trap TF em cada byte lido
   pela varredura de padrão sobre a imagem do kernel (o loop usa
   `cmp byte [r10+rdi], sil` em `0x8E30A`).
9. `tests/test_target_driver_entry_experimental.c`: depois de
   `ExCreateCallback`, o alvo executa `int 0x20` em `0x14000109D` (código de
   probe do driver). No Linux isso vira `#GP` (`trapno=13`, `err=0x102`,
   `SI_KERNEL`) porque o gate do vetor 0x20 tem DPL=0; no KE/Unicorn
   `intr_to_excp` classifica vetor >=32 como interrupção e retoma na instrução
   seguinte sem despachar handler.  LWK passou a consumir `CD imm8` com
   `imm8 >= 32` (`emulate_guest_software_interrupt`: `RIP += 2`, sem alterar
   registradores/flags).  Sem isso o run terminava em
   `[NONCANONICAL_FAULT] rip=0x14000109D` / `[HOST_FAULT] trapno=13`.
10. `src/nt/ntoskrnl_stubs.c` + `src/pe/import_registry.c`: stub de
    `DbgPrompt` (`ntoskrnl+0x632CD0`). Com nenhum debugger tratando o
    breakpoint, o KE retorna `0` bytes; o stub LWK devolve 0 sem dereferenciar
    prompt/response.
11. `src/nt/sync_stubs.c`/`.h` + `src/pe/import_registry.c`: após `DbgPrompt`
    o alvo grava os logs via `ZwWriteFile` e chama `KeSetEvent`
    (`ntoskrnl+0x285900`). Foram modelados `KeSetEvent`, `KeResetEvent`,
    `KeClearEvent`, `KeReadStateEvent`, `KeWaitForSingleObject` e
    `KeDelayExecutionThread` sobre `_DISPATCHER_HEADER.SignalState` (+4),
    seguindo `nt_sync_ops.cpp`/`nt_wait_ops.cpp`: `KeSetEvent` retorna o estado
    anterior e grava 1; reset/clear retornam o anterior e gravam 0;
    `KeReadStateEvent` lê o estado; wait de evento sinalizado retorna
    `STATUS_SUCCESS` (evento de sincronização Type=1 consome o sinal);
    timeout nulo/zero devolve `STATUS_TIMEOUT (0x102)` sem bloquear o
    harness single-thread. Testes em `tests/test_sync_stubs.c`.

12. `src/nt/kernel_callbacks.c`/`.h` + `src/pe/import_registry.c`: o alvo
    chama os callbacks de processo/thread/imagem; faltava o export legado
    `PsSetCreateProcessNotifyRoutine` (`ntoskrnl+0x815650`, depois de
    `PsSetCreateProcessNotifyRoutineEx`, `PsRemoveCreateThreadNotifyRoutine`
    e `PsRemoveLoadImageNotifyRoutine`). Foi adicionado com kind próprio
    (6) no registro de callbacks para não colidir com `Ex` (kind 1).
    Teste em `tests/test_cpu_callbacks.c`.

13. `src/nt/timer_stubs.c`/`.h` + `src/pe/import_registry.c`: o alvo
    inicializa timer, agenda 180 s (`KeSetTimer` com `rdx` = `-1800000000`
    em 100 ns), chama `KeDelayExecutionThread` e depois `KeCancelTimer`
    (`ntoskrnl+0x2A7AB0`). Foram modelados `KeInitializeTimer`/`Ex`,
    `KeSetTimer`/`Ex`, `KeCancelTimer` e `KeReadStateTimer` no layout
    `_KTIMER` do Kernemul: Header em +0 (timer_notification=8,
    timer_synchronization=9, Size=0x40/4=0x10, WaitListHead self em
    +8/+16), `DueTime` +0x18, `Dpc` +0x30, `Period` +0x3C; `KeSetTimer`
    guarda DueTime/Dpc/Period e devolve `was_set` anterior; `KeCancelTimer`
    zera DueTime/Dpc e devolve `was_set`.

O roteiro reutilizável para sair de um status terminal até o input de
ambiente/modelo responsável (e extrapolar para outros terminais) está em
`docs/terminal_error_source_sop.md`.

`FATO` (run `c7a-nostep6`, `LWK_NO_SINGLE_STEP=1`) — após o callback legado
`PsSetCreateProcessNotifyRoutine`, o driver usou
`KeAcquireSpinLockRaiseToDpc`/`KeReleaseSpinLock`,
`IoDeleteSymbolicLink`, `ExWaitForRundownProtectionRelease`,
`KeDelayExecutionThread` e chegou a `KeCancelTimer` sem stub.

`FATO` (run `c7a-nostep4`, `LWK_NO_SINGLE_STEP=1`) — após o stub de
`DbgPrompt`, o driver abriu/gravou os arquivos de status e chegou a 28 exports
distintos do ntoskrnl (lista completa em `c7a-nostep4.log` / `LK_STRCMP_TRACE`);
o próximo gap foi `KeSetEvent`.

`FATO` (run `c7a-env4-14m`, single-step) — depois do PE backing, o driver
executou a varredura de padrão em `0x8E2A8`/`0x8E30A` sobre o ntoskrnl
(534.427 faults de leitura no log) e alcançou `KeInitializeEvent`; com o stub
binding ausente o primeiro evento foi `[GUEST_API_UNMAPPED] guest_va=0xFFFFF8001046ED30`.

`FATO` (run `c7a-nostep`, `LWK_NO_SINGLE_STEP=1`) — com o binding de
`KeInitializeEvent`, o driver executou também `KeInitializeTimer`
(`ntoskrnl+0x48D980`) e `KeSetTimer` (`ntoskrnl+0x2A6740`), depois parou em
`[GUEST_API_UNMAPPED] guest_va=0xFFFFF80010AF6DA0` =
`ntoskrnl!ExCreateCallback` (`RVA 0xAF6DA0`); os dois primeiros já tinham
stubs por `import_registry_bind_guest_exports`.

`FATO` (run `c7a-nostep7`, `LWK_NO_SINGLE_STEP=1`, 2026-12-17) — com
`LWK_NO_FAULT_ENTRY_LOG=1` e os stubs acima, o alvo completou sem fault de
ambiente: `[NATIVE_DRIVER_ENTRY] ... status=0xC0000022`,
`driver_status=0xC0000022 (STATUS_ACCESS_DENIED)`, `crashed=0`,
`final_signal=none`, `[HOST_LEAK_AUDIT] modeled_regions=3 leaks=0`,
`STUB_CALL_COUNTS total=29 unique=7` (7 stubs: RtlPcToFileHeader,
IoCreateFileEx, ZwClose, ZwWriteFile, ZwFlushBuffersFile,
KeRegisterBugCheckReasonCallback, KeDeregisterBugCheckReasonCallback),
`address_space regions=226 ... invalid_execs=0`, e
`image_execution ... host_backing_leaks_total=0`.  O terminal
`0xC0000022` coincide com a referência KE e é consequência do ambiente
corrigido (não foi escrito/forçado).  Artefato:
`/tmp/opencode/c7a-nostep7.log` (stdout vazio).

`FATO` (run `c7a-single-final`, `LWK_TRACE_FROM_ENTRY=1`, 2026-12-17) —
single-step com teto de eventos `LWK_TRACE_MAX_STEPS=14000000` e pares de
ignore documentados parou o trace em `TRACE_EVENT_LIMIT events=14000000
step=13475729 rip=0x14008E3BD` (o loop de varredura byte a byte), mas o
alvo seguiu até o terminal sem fault: `driver_status=0xC0000022
(STATUS_ACCESS_DENIED)`, `crashed=0`, `trace_done=1`,
`steps_captured=13475729`, `final_signal=none`, `[NT_KERNEL_PE] ... mode=image`,
`[GS_GUEST_ALIAS] ...`, `[HOST_LEAK_AUDIT] modeled_regions=3 leaks=0`,
`STUB_CALL_COUNTS total=29 unique=7`, `invalid_execs=0`, e
`image_execution guest_alias_rips=13473177 host_backing_rips=13473177
host_backing_leaks_total=0`.  Artefatos:
`/tmp/opencode/c7a-single-final.log` e
`/tmp/opencode/c7a-single-final.rktrace` (581.739.903 bytes; o trace para
no teto de eventos, a execução continua sem TF até o terminal).

`NOTA` — `[HOST_LEAK_AUDIT_STACK] ... leaks=88 source=stub_frames` nos runs
longos é o item aberto já documentado em §8.11 (frames de host deixados por
stubs na pilha guest, memória morta), não um leak de execução nativa: o
audit de regiões/backing aponta `leaks=0` e `image_execution` zera todos os
contadores de leak.

### 8.20 C22 atual: mesma rota/handler do KE e cadeia de slots (2026-12-17)

`FATO` — para o trace single-step chegar ao terminal foi preciso ignorar
apenas o helper de varredura `0x8E2A8..0x8E3DE` (par extra
`0x14008E2A8:0x14008E3DE`): sem ele o teto de 20M eventos para em
`TRACE_EVENT_LIMIT events=20000000 step=18974646 rip=0x14008E301`
(`/tmp/opencode/c22-origin-20m.*`).  O helper é executado nativamente (como
nos pares de ignore já usados), não contém `rdtsc`/`pushfq`/imports e não
altera registradores/flags observáveis.  Com o par extra, a captura
`/tmp/opencode/c22-origin-scanignore.rktrace` (466.845.701 bytes,
`steps_captured=10892917`) chega ao terminal: `[NATIVE_DRIVER_ENTRY] ...
status=0xC0000022`, `driver_status=0xC0000022 (STATUS_ACCESS_DENIED)`,
`crashed=0`, `final_signal=none`, `[HOST_LEAK_AUDIT] modeled_regions=3
leaks=0`, `STUB_CALL_COUNTS total=29 unique=7`, `invalid_execs=0`.

`FATO` — `terminal_origin.py` sobre essa captura
(`/tmp/opencode/c22-origin-scanignore.json`) devolve `status=0xC0000022`,
`carrier=r9`, `dispatch=0x18AD30 @ 10634172`, `carrier_first=0xE85785 @
8581721`, `handler_of_producer=0x2AB3B7` (11.365 instr,
`[8572549..8583913]`) e `handler_at_dispatch=0x22001F` (49.416 instr,
`[10622958..10672373]`), com as âncoras N2/Z/N5 inalteradas
(`679439/1215177/1218989`).  O trace confirma ainda que
`0xFF54B9`/`0xFF5683`/`0xFF5685`/`0xFF90DD`/`0x300857`/`0x272F8A8` ocorrem
uma vez cada, enquanto `0x30082F`, `0x16CBB04` e `0x16CE597` (rota C7A) têm
0 ocorrências.

`FATO` — a decisão em `0xFF5685` agora é a mesma do KE (§8.18).  No probe
nativo `/tmp/opencode/c22-native-probe.log`, em `0xFF54B9` o slot
`[rsp+0x3c0]` vale `0x00330606F583D501` (byte baixo 1; em `0xFF54C1` o
`r14` carregado é não-zero), então `test cl,bl` em `0xFF5683` tem `rcx=1` e
ZF=0 em `0xFF5685` (`eflags=0x10202`); `cmovne r8,rax` seleciona
`rax=0x140300857` em vez de `r8=0x14030082F`.  Em `0xFF90DD` (`jmp rax`) o
alvo é `0x140300857`, e `0x300857` salta para `0x14272F8A8` (RVA
`0x272F8A8`, handler C22).  O stream KE (`out/ke-reference/keA.rva.bin`)
mostra a mesma sequência `0xFF90DD -> 0x300857 -> 0x272F8A8` (índices
303062017, 303062018, 303062019), e o dump KE de §8.18 aponta o mesmo
handler `0x14272F8A8`.  O trace LWK também executa `0x7CDA0` 236 vezes
(igual ao KE) e `0x8E9C0` 2.428 vezes (2.479 no `keA`; observação).

`FATO` — cadeia de transporte observada no trace (PRE_STATE; slots em
`0x6000007FD...`):

| ponto | instrução / valor |
|---|---|
| `0xE8577A` (idx 8581719) | `mov rax,[rsp+0x220]` (frame `rsp=0x7FD120`; slot `0x7FD340`) → `rax=0xC0000022` |
| `0xE85782` (idx 8581720) | `mov r9,rax` → idx 8581721 (`0xE85785`, `not r9`) já tem `r9=0xC0000022` (`carrier_first`) |
| `0x20C798` (idx 8583906) | `mov r9,[rsp+0x1c0]` (frame `rsp=0x7FD5F0`; slot `0x7FD7B0` = `0xC0000022`) → em `0x20C7A0` `r9=0xC0000022` (antes `0x3C062559A`); mesmo thunk/slot do C22 histórico do KE em `docs/grfn1_f4skip_coverage.md` |
| `0x18ACE4` → `0x18AD30` | `0x18ACE4 mov r9,[rsp+0xc0]` carrega `C22`; no dispatch `0x18AD30` `r9=0xC0000022`, `rsp=0x7FD0D0`, `rax=0x80CDB745` (com `rcx=0x1004`, `rdx=ntoskrnl+0x2A7AB0`) |

`FATO` — watches nativos ancorados no handler C22 (`0x14272F8A8`) capturam
os stores explícitos de `C0000022` nesses slots:

- `/tmp/opencode/c22-slot-watch2.log`: no frame de `0x20C798` (`rsp=0x7FD5F0`),
  o slot `0x7FD7B0` recebe `C22` em `0xE871BD: mov [rsi+r11+1], r9`
  (pós-store `0xE871C2`, `r9=C0000022`) e de novo em
  `0xBD3920: mov [rdx+rax], rcx` (pós-store `0xBD3924`, `rcx=C0000022`).
- `/tmp/opencode/c22-slot-watch3.log`: o slot `0x7FD340` (`[rsp+0x220]` no
  frame `rsp=0x7FD120`) recebe `C22` em `0xE841DC: mov [rsp+0x220], rax`
  (pós-store `0xE841E4`, `rax=C0000022`).
- `/tmp/opencode/c22-native-probe2.log`: `0xE841CE mov rax,[rsp+0xa8]`
  (`0xFFFF9FFFFF802837`) → `0xE841D6 not rax` (`0x6000007FD7C8`) →
  `0xE841D9 mov rax,[rax]` (`rax=0xC0000022`) → `0xE841DC` grava em
  `[rsp+0x220]`.
- `/tmp/opencode/c22-slot-watch4.log`: o slot `0x7FD7C8` recebe `C22` em
  `0x1424AD45C: mov [r12], r11` (`r12=0x6000007FD7C8`, `r11=C0000022`).
  No trace, a primeira ocorrência de `r11=C22` está em `0x24ACD39:
  add r11,rdi` (índice 8579824); os operandos desse `add` não foram
  desdobrados além do bloco (MBA), conforme a orientação de não caçar
  escritor por escritor.

`FATO` — comparação com o C22 histórico do KE
(`docs/grfn1_f4skip_coverage.md`, 2026-11-17): a conclusão anterior é que
`0xC0000022` não vem de stub/API/access-check, é um veredito do packer
materializado na VM e transportado por `[rsp+0x1c0]`; o thunk `0x20C798
mov r9,[rsp+0x1c0]` leva o valor a `r9` e no dispatch `0x18AD30` o KE tem
`r9=0xC0000022` (e `[rsp+0xc0]=0xC0000022` no snapshot do KE).  Nesta
captura LWK: (1) o mesmo handler C22 (`0x272F8A8`) é selecionado por
`0x300857`; (2) o mesmo thunk `0x20C798` lê o mesmo slot `[rsp+0x1c0]`;
(3) o mesmo carrier `r9` chega ao mesmo dispatch; (4) os 9 imediatos
`0xC0000022` do binário (`0x5127C, 0x51FED, 0x5220B, 0x523B7, 0x52566,
0x542D4, 0x547F4` em `.text`, `0xD21B6, 0xDB6FD` em `.stub0`) têm 0
ocorrências no trace; (5) nenhum dos 7 stubs retorna `C22` (FS/eventos
fecham com `status=0x00000000`).  Logo o C22 atual é o mesmo veredito do
packer que o KE já produzia, agora alcançado pelo LWK pela mesma rota de
seleção do handler; não é um novo erro de ambiente/API e não comprova
fidelidade ao Windows real.

`OBSERVAÇÃO` — o C22 atual também foi validado no caminho nativo
(`LWK_NO_SINGLE_STEP=1 LWK_NO_FAULT_ENTRY_LOG=1`,
`/tmp/opencode/c7a-nostep7.log` e probes atuais): `driver_status=0xC0000022`,
`crashed=0`, `final_signal=none`, leaks canônicos zero.  O trace single-step
com o par extra de ignore termina em `C0000022`/`crashed=0`; o par ignora
somente o helper de varredura (`0x8E2A8..0x8E3DE`), não altera instruções
nem o status.

### 8.21 CR3 modeling fix: MmGetPhysicalAddress scan exits at n=493 (2026-12-17)

`FATO` — the loop-carried value compared against `MmGetPhysicalAddress` at
`0x14E941D` originates from the guest `CR3` read at `0x1402F921C`
(`mov rbx,cr3` -> stored at `[rsp+0xd0]` = `0x7FD480`), loaded by the
obfuscated helper at `0x14138009E` (`0x138026E`) and decoded by the selector
to the expected `MmGetPhysicalAddress` return.  The LWK privileged-register
model in `tests/test_target_driver_entry_experimental.c` hardcoded `cr[3] =
0x1000`, while LWK EPROCESS DTB / `KeCapturePersistentThreadState` and the
Kernemul MMU use `0x100000000` (Kernemul `phys_base`/`pml4_pa`).  This made the
LWK expected value `0x1000` and the loop miss the `n=493` return
`0x100000000`.

`CORREÇÃO` — set `cr[3] = 0x100000000` in
`tests/test_target_driver_entry_experimental.c`.  With the diagnostic
original-header target (`target_driver.sys` restored to stripped
`04a449c0...` afterwards), `/tmp/opencode/testcr3.log` (`LWK_NO_SINGLE_STEP=1
LWK_NO_FAULT_ENTRY_LOG=1 LWK_MM_PA_TRACE=1`, pinned env) now reports
`MM_PA_TRACE ... pml4=493 ret=0x100000000` followed immediately by the next
kernel stub (`0xFFFFF8000086B2F0`), with no `pml4=494..511` calls.  The
driver then advanced through the post-scan path and initially terminated at
`0xC0000005` (`crash: signal=11 rip=0x1400DFAC7 fault=0xFFFFF6FB7DBEDF68`),
a new observed terminal caused by the missing guest PTE self-map mapping, not
the old C365 loop failure.  That self-map C5 was subsequently fixed by the
modeled page-table module in §8.22.  Canonical stripped target remains
`0xC0000022` (header exception-directory issue still open).


### 8.22 Modeled kernel page tables replace the synthetic self-map (2026-12-17)

`FATO` — the C0000005 at `0x1400DFAC7`/`0x1400DFB53`/`0x1400DFB9D` was caused by
the driver walking the Windows self-map (PML4 index `0x1ED`, `PteBase
0xFFFFF68000000000`) and reading synthetic entries whose PFN was zero.  The
ad-hoc fault mapping (`entries=3`) was removed and replaced by a clean-room C
model in `include/nt/page_table.h` and `src/nt/page_table.c` (design informed
by the public Arctic Emu `kernel_paging.cpp` contract; no GPL code copied).

`CORREÇÃO` — the model implements 4-level synthetic page tables per CR3:
- root frame = `CR3 >> 12`; self-map entry at index `0x1ED` points to the root
  frame; `pte_address(va)` uses `PteBase + ((va >> 9) & 0x7FFFFFFFF8)`;
- PML4E/PDPTE/PDE/PTE are generated lazily from the live
  `lwk_address_space`/`lwk_page_provider` mappings with present/write/user/
  accessed/dirty/NX bits; data frames are allocated deterministically inside
  the configured physical runs and stay stable;
- `lwk_page_table_read/write_physical` materialize table frames and service
  reads through self-map aliases; writes to synthetic page-table frames are
  ignored once with `[PAGE_TABLE_WRITE_IGNORED]`;
- `MmGetPhysicalAddress` now masks/canonicalizes the low 48 bits and translates
  through the current directory; `MmIsAddressValid` uses the same model;
  `MmGetPhysicalMemoryRanges` returns the kernel-profile runs instead of a
  hardcoded pair;
- the harness configures the pinned Kernemul physical run
  `{base_pfn=0x100000, page_count=0x100000}` (`0x100000000..0x200000000`),
  sets CR3 `0x100000000`, and logs `[PAGE_TABLE] ... self_map_pa=0x100000000
  contract=YES`; CR3 reads also check EPROCESS DTB via
  `[PRIV_REG_CONTRACT] ... modeled_dtb=0x100000000 match=YES`;
- the fault emulator now also handles memory `TEST` (`0x84/0x85/0xF6/0xF7`)
  with logical flags, needed by the same page walker.

`VALIDAÇÃO` — `tests/test_page_table.c` (`ctest -R page_table`) passes and
asserts self-map root translation, PTE view of user/kernel pages, permission
bits, page-provider mappings, read-only tables, write-ignore, unmapped faults
and a CR3 change.  Native original-header target (`target_driver.sys` restored
to stripped `04a449c0...` afterwards), pinned env + `LWK_NO_SINGLE_STEP=1`,
`/tmp/opencode/pt_native1.log`: `driver_status=0xC0000365`, `crashed=0`,
`final_signal=none`, `STUB_CALL_COUNTS total=58 unique=13` (adds
`PsCreateSystemThread`, `ObReferenceObjectByHandle`), no self-map crash.
Canonical stripped target, `/tmp/opencode/pt_stripped_native.log`:
previously `driver_status=0xC0000022`, `crashed=0`; the header
exception-directory cause was fixed in §8.23, after which it reaches
`driver_status=0xC0000365`, `crashed=0`.  Single-step original-header run `/tmp/opencode/pt_orig_trace4m.log`
hit the 4M trace-event budget at `rip=0x142DBF108` (`step=3997738`) and ended
`driver_status=0xC0000022`, `crashed=0`; this single-step/native terminal
difference is an observed harness/path divergence to track separately.

`PENDENTE (melhoria conhecida)` — o PFN database sintético
(`MmPfnDatabase`) e a realocação dos imediatos de `MiGetPteAddress` não foram
portados para o módulo C; o target atual ainda não precisa disso.  O C365 do
target original-header é o mesmo status/logger de boot (`STATUS_FAILED_DRIVER_ENTRY`,
`0x1400DF0CC`/`0x1400DF0D9`, `E0000050`/`C0000365`), mas o caminho atual tem
mais progresso que o C365 histórico (58 chamadas/13 stubs, incluindo
`PsCreateSystemThread`/`ObReferenceObjectByHandle`/`__C_specific_handler`/
`KeCapturePersistentThreadState`, contra 8 stubs no histórico pré-FS).

### 8.23 Canonical stripped C22 fixed by exception-directory recovery (2026-12-17)

`FATO` — the canonical stripped `target_driver.sys` PE header has data
directory 3 pointing at RVA `0xC4000`, size `0x25F8` (`.pdata` garbage, mostly
invalid `RUNTIME_FUNCTION` entries).  The original signed header points at RVA
`0x2C29128`, size `0x41AA8` (`.riot0`, 22,414 sorted entries with valid
begin/end/unwind RVAs).  At `DbgPrompt`, `lwk_exception_dispatch` returned
`dispatch=-1` on the stripped target; with the valid table it returns
`dispatch=1` and lands at `0x1402EC9AE`.

`CORREÇÃO` — added in `src/pe/pe_loader.c`:
- `pe_validate_exception_directory()` scans/validates every
  `RUNTIME_FUNCTION` entry (bounds, sorted begin, unwind header/version/wire
  bounds);
- `pe_resolve_exception_directory()` uses the header directory when valid,
  otherwise scans non-executable sections for the longest monotonic valid table
  and logs `[PE_EXCEPTION_DIRECTORY] recovered rva=... size=...`;
- `src/nt/amd64_unwind.c` lookup now uses the resolver (no target RVA hardcode).
The recovered table is uniquely `.riot0` (`0x2C29128`/`0x41AA8`) and the
original kernel image keeps its own valid header directory (no spurious
kernel recovery).

`VALIDAÇÃO` — `test_amd64_unwind` adds an invalid-header fixture and recovers a
valid table from a non-exec section (`recovered rva=0x1100 size=0x18`), PASS.
Canonical stripped native run `/tmp/opencode/pt_stripped_excdir3.log`:
`[PE_EXCEPTION_DIRECTORY] recovered rva=0x2C29128 size=0x41AA8
header_rva=0xC4000 header_size=0x25F8`, `[DBGPROMPT_EXCEPTION] ...
dispatch=1`, `NATIVE_DRIVER_ENTRY ... status=0xC0000365`,
`driver_status=0xC0000365`, `crashed=0`, `STUB_CALL_COUNTS total=58
unique=13` — matching the original-header path after §8.22.  PFN database
synthetic remains a known pending improvement.

### 8.24 CPUID model and ntoskrnl object-type globals (2026-12-18)

`FATO` — the earlier `C0000022` on the native pinned run was an environment
leak, not an API return: host AMD CPUID values reached the target when the four
perf-hwbp slots were incomplete (for example `native_probe2.log`:
`[CPUID_HWBP_SETUP] index=3 rip=0x140290E29 ... errno=28`, then
`driver_status=0xC0000022`, `STUB_CALL_COUNTS total=34 unique=9`).  With all
four slots armed (`native_ci4.log`), the target executes the modeled Intel
values (`[CPUID_EMU] hwbp` leaf 0/1/7 and `0x140290E29`) and advances past the
early C22 path to a later `0xC0000005`.  The single-step trap path in
`tests/test_target_driver_entry_experimental.c` now rewrites the completed
`0F A2` result after retirement from `lwk_cpuid_raptorlake` and logs
`[CPUID_EMU] trace`, instead of leaving the host AMD values in the trace.

`FATO` — the `0xC0000005` at `rip=0x141A771F0`, `fault=0x2C` in
`/tmp/opencode/native_ci4.log` was a null dereference through the exported
ntoskrnl global `PsProcessType`.  The pinned-image PDB resolves that global to
RVA `0xFC1B98`; the late-SWBP dump `/tmp/opencode/native_latebp.log`
(`[SINGLE_STEP_AFTER_ARMED]`) shows entry `rax=0xFFFFF80000FC1B98`, then
`mov rcx,[rax]` loads zero and `cmp dword ptr [rax], r11d` faults at `0x2C`
(`r12d=0x2526AD15`: `r12d*0xE2C2027C=0x2C`, `r12d*0xD3F32331=5`).
Kernemul's `nt_data_globals.cpp` documents the same failure for Vanguard
reading `PsProcessType->TotalNumberOfObjects` at `+0x2C` and writes minimal
`_OBJECT_TYPE` objects into the exported globals because ntoskrnl boot never
ran.

`CORREÇÃO` — `src/nt/kernel_runtime.c` now publishes minimal `_OBJECT_TYPE`
records for `PsProcessType` (`0xFC1B98`), `PsThreadType` (`0xFC1BC0`),
`IoFileObjectType` (`0xFC1BE0`), `ExEventObjectType` (`0xFC1C78`) and
`MmSectionObjectType` (`0xFC1CD0`), each with self-linked `TypeList`/
`CallbackList`, a UTF-16 `Name`, and zero object/handle counts (matching
Kernemul).  The pinned-image non-exported globals from the PDB are also
initialized: `PsNtosImageBase` (`0xFC1C40`), `KeTimeIncrement` (`0xFC1C88` =
156250), `ExpTickCountMultiplier` (`0xF03824` = `0x0FA00000`), self-linked
`PiDDBCacheList` (`0xFD9088`), `CallbackListHead` (`0xEFC610`),
`ExpCallbackListHead` (`0xEFF730`) and `PiDDBLock` (`0xF85380`).  Regression
test `tests/test_kernel_runtime_globals.c` (CTest `kernel_runtime_globals`)
loads the pinned image and verifies the five exported pointers, names, list
links and the two scalar globals; PASS.

`VALIDAÇÃO` — canonical pinned native run `/tmp/opencode/native_globals.log`
logs all five `[NT_DATA_GLOBAL] ... object_type=...` records, passes the
`0x141A771F0` block, reaches `NtQuerySystemInformation(SystemProcessInformation)`
(41 processes) and `PsLookupProcessByProcessId` iterations, and raises
`STUB_CALL_COUNTS total=135 unique=30` before the next unrelated fault
(see §8.25).  The target file remains SHA-256
`04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`.

### 8.25 KUSER `moffs64` fault-emulation gap (2026-12-18)

`FATO` — `/tmp/opencode/native_globals.log` next crashes at
`rip=0x14010D320`, `fault=0xFFFFF78000000014`, `err=5`.  Disassembly of the
stripped target at RVA `0x10D320` is
`48 A1 14 00 00 00 80 F7 FF FF` = `movabs rax, qword ptr
[0xfffff78000000014]` (KUSER_SHARED_DATA `SystemTime`).  The fault decoder in
`emulate_guest_memory_fault` only recognized register/ModRM loads and returns
0 for opcodes `0xA0..0xA3`, so the SIGSEGV became a terminal
`STATUS_ACCESS_VIOLATION` instead of reading the modeled KUSER shadow page.

`CORREÇÃO` — added `MOV AL/rAX, moffs64` and `MOV moffs64, AL/rAX`
(opcodes `A0`/`A1`/`A2`/`A3`) decoding/emulation to
`tests/test_target_driver_entry_experimental.c` (full 64-bit absolute address
immediate, width from operand-size/REX.W, accumulator register).  Validation is
the next pinned native run (`/tmp/opencode/native_run3.log`).

### 8.26 XCHG/SIB fix, `ZwCreateFile` binding and `STATUS_SUCCESS` (2026-12-18)

`FATO` — after the `moffs64` fix the pinned native run advanced into a spin at
`0x142F72BFA`: the list-head comparison expected `[rsp+0x118]` to equal the
guest self-pointer `0xFFFFF800019EA168`, but the stack slot contained a host
backing pointer (`host_backing(obj)+0x68`).  The leak was traced to guest EA
`0xFFFFF80000FCA5E0` (`nt!NonPagedPoolLock`, lock-range `0xFCA5C0+0x20`),
written by `xchg qword ptr [rax+0x20], rcx` at guest RIP
`0x1402D5002F` with `RAX=0xFFFFF80000FCA5C0` and
`RCX=0xFFFFF800019EA100`.

`FATO` — `emulate_guest_memory_fault()` did not handle XCHG opcodes
`0x86`/`0x87`, so `redirect_guest_pointer_fault()` translated both the address
and pointer-valued data register to host backing pointers and executed the
native XCHG, storing a host pointer into the ntoskrnl global.  While fixing the
decoder, the SIB check `(sib & 7) != 4` in `src/nt/guest_memory_operand.c` and
the harness was also found to be testing the base field instead of the index
field.

`CORREÇÃO`:
- `src/nt/guest_memory_operand.c` and
  `tests/test_target_driver_entry_experimental.c`: SIB index/base check now
  uses `(((sib >> 3) & 7) != 4 || (rex & 2))`; SIB R12+RAX regression cases
  added to `tests/test_guest_memory_operand.c` (`PASS`).
- `tests/test_target_driver_entry_experimental.c`: emulated XCHG `0x86`/`0x87`
  in the memory fault path, including `AH/CH/DH/BH` byte-register handling and
  read/write fault-access mismatch exemption.  Memory `[EA]` receives the guest
  register value and the register receives the old memory value.
- `include/nt/file_stubs.h`, `src/nt/file_stubs.c`,
  `src/pe/import_registry.c`: added `ZwCreateFile`/`NtCreateFile` binding
  routed through `fs_common_open` with the caller's `CreateDisposition`
  (native-backend path delegates to `native_nt_IoCreateFileEx`).

`VALIDAÇÃO` — `/tmp/opencode/fix_xchg_native.log` logs
`[LOCK_RANGE_GUEST] #16 rip=0x0000000142D5002F
ea=0xFFFFF80000FCA5E0 ... value=0xFFFFF800019EA100`, the spin disappears, and
the next gap is the unbound `nt!ZwCreateFile` (`0xFFFFF80000738390`).  With the
binding added, the pinned native run `/tmp/opencode/fix_zwcreate_native.log`
completes with:
- `[NATIVE_DRIVER_ENTRY] ... status=0x00000000`;
- `driver_status=0x00000000 (STATUS_SUCCESS)`;
- `crashed=0`, `final_signal=none`;
- `[STUB_CALL_COUNTS] total=345 unique=32`;
- `[HOST_LEAK_AUDIT] modeled_regions=3 leaks=0` and
  `[HOST_LEAK_AUDIT_STACK] ... leaks=0`.

The driver exercised the modeled workflow (`[QSORT] count=473` and `count=11`,
file open/read/write/query/close) and handled absent-path `ZwCreateFile` probes
(`STATUS_OBJECT_NAME_NOT_FOUND`, `0xC0000034`).  Process `exit=4` is the
legacy strict `environment_milestones` gate (old D449-path milestones
`GS18`/`GS28`/`LOCKARRAY6`/`NT_STATE_WRITES` are not reached on this path), not
the driver status.

Important scope caveats (`OBSERVAÇÃO`):
- `STUB_CALL_NAMES` includes `PsCreateSystemThread`; the log records 4 calls
  at guest VA `0xFFFFF80000A46830` and 4 `SystemThread.KTHREAD`/`ETHREAD`
  pairs with 4 guest stacks.  The stub only enqueues a cooperative guest
  context; `LWK_SCHEDULE_SYSTEM_THREAD` was unset, so none were scheduled or
  executed in this run (`PsTerminateSystemThread` absent, no
  `SYSTEM_THREAD_SCHEDULER_*` markers).  The harness destroys the guest state
  as soon as `DriverEntry` returns; it does not model loaded-driver lifetime or
  worker-thread execution.  Thus `STATUS_SUCCESS` is the `DriverEntry` return
  value, not validation of the 4 post-load system threads.
- The native path enables targeted fast emulation by default
  (`fast_bulk_sse_enabled()` is true when `g_single_step_disabled`): the
  `0x9F800`/`0x9F961` copy/fill loops and `0x8E435` pattern-search helper are
  retired on the host with equivalent memory semantics.  No mutation/gap/status
  forcing envs were active (`manual semantic patches=0`, `force_zero=0`,
  `invert_zf_at_cmov=0`, `mut_route_r15_bit54=0`, `sgm_mutation=0`).

Target SHA-256 remains
`04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`.

### 8.27 Real TSC/clock validation and env-var semantics (2026-12-18)

`FATO` — the pins for TSC/clock are not required for the current functional
`STATUS_SUCCESS`: `/tmp/opencode/real_default_native.log` ran with only
`GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image
LWK_NO_SINGLE_STEP=1 LWK_NO_FAULT_ENTRY_LOG=1` (no `LWK_RDTSC_PIN`, no
`LWK_DETERMINISM_PROFILE`, no `LWK_DETERMINISM`, no kernel/base pins), used the
cached real kernel (`f231c783…`, build 28000.3779) with real host
`RDTSC`/clock, and ended `driver_status=0x00000000 (STATUS_SUCCESS)`,
`crashed=0`, `STUB_CALL_COUNTS total=345 unique=32`.

`FATO` — semantics: `LWK_RDTSC_PIN` is opt-in (native `PR_SET_TSC` trap or
post-retire TF rewrite) and replaces `RDTSC`/`RDTSCP` with a fixed value, used
to match `KERNEMUL_RDTSC_VALUE`; without it `RDTSC` executes natively.
`LWK_DETERMINISM_PROFILE` loads the deterministic clock/KUSER/build/cookie/CPU
profile and enables determinism itself; `LWK_DETERMINISM=1` is the default
fallback when no profile is set and is redundant when a profile is loaded.
`LWK_NO_FAULT_ENTRY_LOG` is log-only by presence (any value suppresses
`[FAULT_ENTRY]`). `LWK_NO_SINGLE_STEP=1` is the execution-mode switch (TF off).
Full details and scope caveats are in `docs/d449_investigation.md §35` and
`docs/determinism_notes.md §3.1`.

`VALIDAÇÃO single-step` — the same pinned input with
`LWK_TRACE_FROM_ENTRY=1` (no `LWK_NO_SINGLE_STEP`) in
`/tmp/opencode/fix_zwcreate_single_step.log` hit the 300 s timeout
(`exit=124`, ~172k log lines, 31 MB) without reaching a terminal.  It remained
in the TF-`PUSHFQ` virtualization path (`TF_POPFQ_PRE` /
`FLAGS_SLOT_ORIGIN` / `VIRTUALIZE` at guest RIP `0x142D3F939` /
`0x142D3F94E`, `rsp=0x60000007FD648`), logging
`materialized_value=0x282` / `0x202`.  This is an observed single-step
harness/path slowdown, not a native-execution fault; the native run is the
reference that completes with `STATUS_SUCCESS`.

### 8.28–8.30 Threads pós-DriverEntry (movido)

`NOTA` — a investigação das 4 system threads criadas por
`PsCreateSystemThread` (mapa das instâncias, contagem de blocos, desobfuscação
`griffin_fast`/`griffin_chain`, probe de scheduler, contratos de contexto e o
que falta no runtime pós-load) foi centralizada em
`docs/threads_investigation.md`.  O `DriverEntry` em si continua coberto por
§8.26–§8.27 acima; `STATUS_SUCCESS` segue sendo o retorno do `DriverEntry`, não
validação das threads pós-load.

`CORREÇÃO` — o wait do thread 0 é `WaitType=1` = `WaitAny`, não `WAIT_ALL`;
ver `docs/threads_investigation.md §2`.


### 8.31 v1.19 synthetic PFN database and post-entry bindings (2026-12-21)

`FATO` — the pending item in §8.22 for `MmPfnDatabase` is now implemented as a
generic page-table model, not a target-specific table. `src/nt/page_table.c`
registers `0xFFFFFA8000000000` in the address space and fills `_MMPFN`
entries (`pfn*0x30`) for every mapped frame with `PteAddress` (+0x08) and
`PteFrame` (+0x28) computed from the parent mapping/self-map; entries are
refreshed whenever `frame_for_key` adds a mapping, and the region is torn down
on reset/reconfigure. The temporary `LWK_PFN_DB_DIAG` block in the harness was
removed. `test_page_table` now checks the data-page PTE entry, the root PML4
self-map entry and `PteFrame` semantics.

`CORREÇÃO` — post-entry kernel contracts used by v1.19 (`ntkrnlmp.pdb` build
28000.3779 identities): independent-page helpers at RVAs `0xB3BA10`/
`0xB3BA2C`/`0x5121A0`/`0x208EF0`, image-verification callback registration at
`0x826110`/`0x826190`, process-exit synchronization at `0x957090`/`0xA6AB50`,
and `KeSetBasePriorityThread` at `0x3ED5E0` (KTHREAD `+0x220/+0x233/+0x285`,
EPROCESS `+0x90`, with 8/0/8 initial values). The independent-page allocator
returns page-aligned writable guest pages and tracks protection changes on
the address-space region.

`VALIDAÇÃO` — native v1.19 (`target_driver_newest.sys`, SHA
`17c3d7e4…db4c`, cached kernel `f231c783…`, `LWK_NT_MODE=image`,
`LWK_NO_SINGLE_STEP=1`, `LWK_POOL_DIRECT_MAP=1`,
`LWK_SCHEDULE_SYSTEM_THREAD=1`, `LWK_POST_DRIVER_ROUNDS=1`):
`out/v119_cleanh_20261221.log` reports `gate_seen=1 gate_error=0 status=0`,
`driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`,
`STUB_CALL_COUNTS total=664 unique=50`, `D449 reached=NO`, `exit=4`; five
pending threads run one round (`ran=5`), device `\Device\vgk_PLNOHACK` and
symlink `\??\vgk` are present. IOCTL `0x22C000` and the Wine `lwkdev` bridge
are validated in `proxy.md §84` (`out/v119_ipc_probe_20261221.log`,
`out/v119_wine_bridge_20261221.log`, `out/v119_wine_client_20261221.log`).
`ctest` 41/41 PASS, including the new PFN database assertion in
`tests/test_page_table.c`.

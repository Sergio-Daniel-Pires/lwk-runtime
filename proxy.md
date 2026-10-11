# proxy.md — LWK C365 / TF-#DB / KUSER

Build: `build/test_target_driver_entry_experimental`.
Default: `GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image`.

> Log cronologico antigo preservado em `/tmp/opencode/proxy-full-backup-*.md` e
> no git. A regressao do contrato GS (`0x4BE84`) e o inventario de hardcodes
> vivem em `docs/d449_investigation.md` e `docs/hardcoded_inventory.md`.

> Limpeza de artifacts legados (2026-10-09): captures/raw e relatórios gerados
> para as rotas 16M/30M e antigas 5M/10M foram removidos conforme solicitado.
> Os findings históricos abaixo permanecem como texto; seus caminhos `out/`,
> `callstack/` e `/tmp/opencode/` são provenance histórica, não arquivos vivos.
> O capture operacional atual é `out/2mi-artifacts/frame4-skip-10m/` (terminou
> em 4.8M antes do teto de 10M); o capture interno sem skip é
> `out/2mi-artifacts/capture/canonical-three-2m.rktrace`.
>
> Ferramenta sem RKTRACE para mapear profundidade/loops do frame 4:
> `docs/deep_frame_search.md` (modo `STEP`/`RUN` com HWBPs, contagem de
> iterações por hardware). Implementada como M0-M2 + M3a (ver secao final
> "Deep Frame Search implementado"), gated por `LWK_DEEPSEARCH=1`.
> Relatorio: `lwk-tools/deep_search_report.py`. Prova M0 standalone:
> `tests/test_deep_probe_engine.c`.

---

## 2026-10-11 — investigacao semi-automatica (allow-pairs + provenance + tracker)

Ferramentas:
- `lwk-tools/trace_provenance.py`: patch 01 (selecao inequivoca de ocorrencia,
  `--occurrence`/`--on-ambiguous`, `--at-idx`+`--at-rip` = AND) + **indice de RIP**
  (`.rips.idx64`). Backward num stream de 1 GB: 103s -> 8.4s.
- `lwk-tools/auto_provenance.py` (novo): orquestrador (design §8) + tracker `[INV]`/JSONL
  (design §16). `--self-test` PASS; 14 testes em `lwk-tools/tests/test_auto_provenance.py`.
- `tests/test_target_driver_entry_experimental.c`: `LWK_TRACE_ALLOW_PAIRS` (TF-in por
  regiao, inverso do ignore-pairs) + `LWK_TRACE_ALLOW_MAX`; opt-in.

Validado (FATO):
- allow par `0x142CBCA3C:0x142CBCA73`: RKTRACE com **58889/58889 records dentro de
  `[start,exit)`, 0 fora**; start presente, exit ausente (entry inclusivo/exit exclusivo).
- nao-regressao: default single-step (cap 200k) e `LWK_NO_SINGLE_STEP=1` -> C365,
  `crashed=0`; sem logs `ALLOW_` quando o env nao e setado.
- stream C365: slot `0x6000007FD708` = `EXTERNAL_MEM_INPUT` no forward (writer nativo);
  backward de `r15` no read -> `CALL 0x14022F833` + `EXTERNAL_MEM_INPUT 0x1400A3178`.
- orquestrador end-to-end C365 (hwwrite, run 4.21M steps/295s) -> PARTIAL, 1 edge, 1 gap:
  `HIT writer=0x14061A3E4 value=0xC0000365`, `EDGE r15 -> slot[0x6000007FD708]`,
  `GAP r15 origin: UNCAPTURED_WRITER`. `[HWWRITE] rip_writer` e o RIP **pos-store**
  (`0x14061A3E4`); a instrucao `mov [rsp+0x98],rsi` comeca em `0x14061A3DC` (bytes
  `4889B42498000000`). Artefatos `out/auto/c365.*`.
- `ctest`: 11/11 PASS; `lwk-tools/tests/test_analysis_tools.py`: 22 OK;
  `lwk-tools/tests/test_auto_provenance.py`: 14 OK.

Artefatos: `out/auto/c365-*.{explain,chain,summary}.*`, `/tmp/opencode/allow-*.log`,
`/tmp/opencode/allow-exit.rktrace`. Design: `docs/semi_auto_investigation_design.md`.

Ferramentas adicionais:
- `lwk-tools/region_equivalence.py` (patch 03): compara a 1a visita `[start,exit)` de dois
  RKTRACEs ou o entry contra um exec-probe nativo (no-step vs TF). `--self-test` PASS.
- Harness: `LWK_HWWRITE_SLOT_OFFSET`+`LWK_HWWRITE_AT_RIP` (watch relativo, patch 06) e
  `[BP_SLOTS]` (BreakpointManager, patch 04); orquestrador com `BreakpointBudget(4)` e
  BFS reaching-writer (patch 07: allow -> `triton_trace_semantics.py` -> `trace_provenance.py`
  -> EDGE/ROOT).

Validado (FATO):
- patch 06: `[HWWRITE_REL] at_rip=0x142CBCA40 rsp=0x60000007FC9F8 offset=0x98
  ea=0x60000007FCA90` + `[BP_SLOTS] used=2 free=2`.
- patch 03: no-step exec-probe == entry TF do allow (`match=True`); determinismo `match=True`.
- patch 07: `--rip 0x142CBCA71 --reg rax --region 0x142CBCA3C:0x142CBCA73` -> `EDGE rax <-
  add rax,0x10` -> `EDGE rax <- INPUT_REG` -> `ROOT` -> DONE (56s; reuso 0.67s).
- FATO: `.grfn1`/`.text` (writer C365 `0x14061A3DC`) nao sao single-stepped no default ->
  o watch relativo exige uma regiao allow; a cadeia C365 permanece PARTIAL (regiao do writer
  desconhecida).
- Testes: `test_auto_provenance.py` 20 OK; `test_region_equivalence.py` 11 OK.

---

## 0. Estado atual

OBJETIVO: **no-step == stepped** (mesmo terminal e mesmo estado). O no-step e a
referencia (C365); o stepped deve reproduzi-la. Investigar cada fronteira de
fault/emulacao e estado pendente; nao atribuir causalidade ao KUSER sem evidencia.

Referencia = **no-step** (`LWK_NO_SINGLE_STEP=1`): execucao nativa pura, sem
tracing/TF/#DB (`trace_active=0`, 0 `GUEST_DB_ENTER`).

```text
no-step (ref)   driver_status=0xC0000365  crashed=0  steps_captured=0
stepped cap 10399 pos-fix driver_status=0xC0000365 crashed=0 step=10398
stepped cap 10400 pos-fix driver_status=0xC0000365 crashed=0 step=10399
stepped cap 1M + 3 loop ignores driver_status=0xC0000365 crashed=0 step=998932
stepped cap 5M + 3 loop ignores driver_status=0xC0000365 crashed=0 step=4995703
```

O terminal agora coincide nos testes acima; igualdade completa de estado no-step
x stepped ainda nao foi comprovada.

Implementado no working tree (nao commitado):
- separacao `guest_rflags` x `tracer_step_enabled` (`src/runtime/debug_flags.c`,
  `include/runtime/debug_flags.h`), testada em `tests/test_debug_flags.c`.
- guest `#DB`: consome o TF na entrada (semantica `KiTrap01`); `UNHANDLED`
  (= `DISPATCH_UNSUPPORTED` = MODEL GAP) rearma o tracer e cai no resume normal.
- ignore-pairs com HWBP **on-demand** (1 slot por vez).
- logs `[VIRTUALIZE] kind=... from=.. to=..` (pushfq/popfq/ignore-region).

---

## 1. C365: origem e o que NAO e

FATO: `0xC0000365` = `STATUS_FAILED_DRIVER_ENTRY`, terminal limpo (`crashed=0`).
FATO: **nao e caminho de #DB** — o no-step entrega 0 `#DB` e ainda assim C365.
FATO: rota documentada `vgkbootstatus.dat -> E000006B -> E000006C -> E0000050
-> C0000365` (`archive/docs/olhar_depois/error_status.md`). No dispatch de log
aparecem juntos `RDX=0xE0000050` e `R9=0xC0000365`.
FATO: **nao** vem do stub `ZwQueryInformationFile` (VA `0xFFFFF80010734530`
ausente no no-step).
OBS de captura anterior: C365 foi observado como valor computado (sem immediate
literal `65 03 00 c0`) no bloco `.grfn1` em `0x14069D4EA`, e em `R9` nas chamadas
de log `0xFFFFF800107344F0` / `0xFFFFF800104E4950`. Esse escritor ainda não foi
ligado ao reaching value `[rsp+0x98]` do return RAX no F4-skip atual; ver §F4
10M abaixo antes de tratar `0x14069D4EA` como a origem desta ocorrência.
FATO: o `FILETIME` em `[rsp+0x80]` e o **KUSER SystemTime** (`KUSER+0x14`),
nao TickCount.

File ops (no-step): `IoCreateFileEx #1` (`...\Riot Vanguard\Logs\`, dir)
retorna `SUCCESS` no LWK vs `0xC000003A` no Windows — divergencia ambiental
concreta. Causa nao resolvida.

Causalidade NEGATIVA (nao reabrir sem novo dado):
- falhar opens `Logs` (`LWK_FILE_STUB_LOGS_ENOENT`) -> C365.
- variar conteudo do bootstatus (`LWK_BOOTSTATUS_HEX=70/70767076/00/2c`) -> C365.
- mutar SystemTime (`LWK_KUSER_FIXED_TIME`, `LWK_KUSER_TICK_FAST`) -> C365.
Ou seja: file stubs `Logs`, conteudo do bootstatus e o valor do tempo **nao**
sao o seletor do C365. (`E000006B/6C/50` sao logging da rota, nao o gate.)

---

## 2. TF / #DB state machine

Antes: `lwk_debug_flags_guest_restore()` removia `tracer_forced_mask` quando o
guest escrevia TF, e o escape `UNHANDLED_GUEST_DB` limpava TF fisico + ownership
sem rearmar. O guest passava a rodar nativo sem single-step: lacuna RKTRACE
(`seq=746916 0x14069D4EA` -> `seq=746917 0x1400DF0CF`, par
`0x14069D4EA->0x1400DF0CF`).

Depois:
- `guest_rflags` e autoritativo; `guest_restore` nao mexe no tracer.
- `tracer_step_enabled` independente; `resume = guest | (step?TF:0)`.
- `observe()` preserva o TF do guest (nao reconstroi removendo o mask).
- `#DB` guest consome o TF na entrada; `UNHANDLED` vira
  `[GUEST_DB_MODEL_GAP_CONTINUE]` e rearma o tracer.
- `redirect_guest_pointer_fault()` cria GPRs host temporarios e agenda restore
  no proximo `TRAP_TRACE`. O restore foi movido para antes do early-return de
  `trace_events_budget_reached()`; assim o teto nao abandona o redirect pendente.

Resultado historico **pre-fix do redirect** (focused 1M):

```text
base HEAD  /tmp/opencode/base-head-1m.rktrace  escape x63697, lacuna x3, C365 step 637391
fix        /tmp/opencode/fix-sep-final-1m.rktrace escape x0, MODEL_GAP x5, lacuna x0, C0000005 step 999740
```

1a divergencia base x fix: record 637367, no 1o `#DB` guest `0x142D57FD9`
(base preserva guest TF e para o tracer; fix consome TF e continua).

O `0xC0000005` acima era o valor default porque o DriverEntry nao retornava; nao
era terminal do driver nem desfecho aceito. Ver a correcao confirmada em §5.

---

## 3. KUSER reads

6 KUSER reads no run de 1M (bytes do driver; `next` = proximo boundary):

```text
rip            bytes     instr              KUSER+  width  next
0x142F7D0A4    4c8b0408  mov r8,[rax+rcx]   0x320   8      0x142F7D0A8
0x142F7D7F7    458b08    mov r9d,[r8]       0x004   4      0x142F7D7FA
0x142D82127    498b28    mov rbp,[r8]       0x320   8      0x142D8212A
0x142D82146    418b0e    mov ecx,[r14]      0x004   4      0x142D82149
0x142D821A2    4d8b00    mov r8,[r8]        0x320   8      0x142D821A5
0x142D8220C    458b06    mov r8d,[r14]      0x004   4      0x142D8220F
```

Na referencia no-step ha ~16 RIPs guest distintos (42 eventos), incluindo
`0x1400DF0CC` (x6), `0x14206B48D` (x11), `0x1404351E1`, `0x14046C9E2/D3A5`,
`0x1404DD564`, `0x141BA67E6`, `0x142BDCF0C`, `0x14231B25/0x14232264`.

### Investigacao do limiar (observacao pre-fix; nao causa confirmada)

1. Antes do fix do redirect, bisseccao `LWK_TRACE_MAX_STEPS` (3 loops skip):
   limpo <=10398, falha >=10399; o RIP no limite era `0x142F7D0A4`
   (`KUSER+0x320`). Isso apontou para KUSER, mas era correlacao com o ponto onde
   o tail nativo comecava, nao prova de que KUSER fosse a causa. **Pos-fix**, os
   caps 10399/10400 retornam C365; o limiar antigo era efeito do restore perdido.
2. FATO (2 runs, cap 10500): pular **apenas** a regiao 10300..10400
   (par `0x142F7CE6E:0x142F7D0B0`, `rearm_trap=1`, KUSER lido com TF off)
   **nao** corrige — as duas falham (`HOST_FAULT trapno=13`, `C0000005`).
   Ou seja, ha **outro gatilho depois do KUSER**.
   Artefatos: `/tmp/opencode/k10500-nopair.log`, `/tmp/opencode/k10500-pair.log`.
3. Skipar todos os 6 KUSERs no run pre-fix tambem nao eliminou a falha; essa
   comparacao estava contaminada pelo mesmo bug de restore pendente no teardown.
   Nao prova um segundo gatilho. Pos-fix, o run stepped 1M com os 3 loop ignores
   retorna C365 sem precisar skipar KUSER.

### Implementacao do fault de KUSER (o que pode influenciar)

- `src/nt/kuser_shared_data.c`: shadow `g_kuser_page`; fill em
  `runtime_fill_kuser_shared_data` (`0x004` TickCountMultiplier, `0x320`
  TickCount, `0x14` SystemTime); `register_kuser_region`
  (`LWK_REGION_KUSER`, host backing = `g_kuser_page`).
- `runtime_map_kuser_shared_data_low()` no startup do harness (linha ~9361).
- SEGV handler: `emulate_guest_memory_fault()` (linha 5216) — traduz
  `runtime_guest_to_host` -> `GUEST_REGION_KUSER`, loga `[KUSER_FAULT]` (5365),
  le o valor do shadow, escreve no registrador e avanca RIP.
- `redirect_guest_pointer_fault()` (5531) — troca regs guest por host backing e
  restaura so no proximo `TRAP_TRACE` (6078).
- `record_guest_register_escapes()` (5600); step points `0x2F7D0A4`/`0x2F7D7F7`
  (linha 2069).
- Envs: `LWK_KUSER_FIXED_TIME`, `LWK_KUSER_TICK_FAST`, `LWK_KUSER_FIXED_COOKIE`,
  `LWK_KUSER_DIAG`, `LWK_MUT_KUSER_320/004`.

### Confirmacoes KUSER (FATO)

- no-step = `0xC0000365` (`crashed=0`).
- KUSER pulado (TF off) ainda retorna o valor correto: o par **nao** pula a
  leitura, so desliga o TF; o fault handler roda. Novo log `[KUSER_EMU_RESULT]`
  (linha ~5519):
  ```text
  sem par   KUSER+0x320=0x881C93B6  KUSER+0x004=0x0FA00000
  com par   KUSER+0x320=0x881C9425  KUSER+0x004=0x0FA00000
  no-step   KUSER+0x320=0x881C948E  KUSER+0x004=0x0FA00000
  ```
  (TickCount varia so por uptime; multiplier constante.)
- `KUSER+0x320` e `KUSER+0x004` retornam os valores do shadow; TickCount varia
  por uptime e o multiplier e constante. O par so desliga TF, nao pula a leitura.
- O fault KUSER passa por `emulate_guest_memory_fault()` e retorna antes de
  `redirect_guest_pointer_fault()`; nao chama diretamente essa rotina.
- HWBP na instrucao imediatamente apos o KUSER nao dispara pos-`sigreturn`;
  end-RIP >=2 instrucoes depois (`0x142F7D0B0`) funciona. Artefato:
  `/tmp/opencode/od-end2-1m.log`.

### Ignore-pairs (HWBP)

FATO: agora armam o HWBP **on-demand** (1 slot por vez; validado nos 3 loops).
LIMITACAO: o HWBP nao dispara na **1a instrucao apos o fault de KUSER**
(pos-`sigreturn`); o end-RIP precisa ser >=2 instrucoes depois (ex.:
`0x142F7D0B0`). Sem isso a regiao nao sai e o TF fica off.

---

## 4. Referencia no-step x stepped (ABERTO)

O no-step e a referencia e termina em C365. Apos corrigir a restauracao de GPRs
host pendentes, o stepped tambem retorna C365 nos testes acima. Isso confirma o
erro de teardown, mas **nao prova igualdade completa de estado**: o handler de
guest `#DB` ainda pode continuar por MODEL GAP (`LWK_EXCEPTION_DISPATCH_UNSUPPORTED`).
Objetivo final continua sendo no-step == stepped em estado/terminal, sem lacuna.
Se a comparacao de estado ainda divergir, proximo candidato e a fronteira de
instrucao emulada (SIGSEGV -> emulate -> RIP advance) versus aposentadoria nativa.

---

## 5. Redirect temporario para host (causa do erro pos-cap confirmada)

`redirect_guest_pointer_fault()` (linha 5539) temporariamente troca GPRs guest
por host backing, salva os valores guest em `g_guest_register_restores` e arma TF
para restaurar no proximo `TRAP_TRACE`.

BUG confirmado: `trap_handler` chamava `trace_events_budget_reached()` antes do
bloco de restore. Apos o teto, `g_trace_events_stopped` fazia esse early-return
em todos os TRAPs subsequentes; os GPRs host nao eram restaurados. Um redirect
posterior podia entao levar HOST ptr a `ExFreePoolWithTag` -> `ASSERT_ARG_GUEST`.

FIX: restaurar GPRs pendentes imediatamente na entrada do `TRAP_TRACE`, **antes**
do budget check. Diagnostico opt-in `LWK_POINTER_REDIRECT_TRACE=1` emite
`[REG_REDIRECT_BEGIN]` e `[REG_REDIRECT_RESTORE_BEGIN/REG_REDIRECT_RESTORE]`.
`emulate_guest_memory_fault()` tambem tem `[VIRTUAL_RETIRE]` opt-in
(`LWK_VIRTUAL_RETIRE_TRACE=1`).

O fault de KUSER tratado por `emulate_guest_memory_fault()` retorna do SEGV
handler antes de chamar `redirect_guest_pointer_fault()`; KUSER nao e o redirect
que deixa esses GPRs pendentes. O redirect ocorre em faults posteriores de pool/
imagem durante o tail nativo.

Confirmacao:

```text
pre-fix cap 10399: C0000005 / HOST_FAULT
pos-fix cap 10399: C365, crashed=0
pos-fix cap 10400: C365, crashed=0
pos-fix 1M + 3 loop ignores: C365, crashed=0, step=998932
no-step pos-fix: C365, crashed=0
```

Artefatos: `/tmp/opencode/redirect-diag-10400.log` (redirect/restore depois do
limite), `/tmp/opencode/redirect-fixed-10399.log`,
`/tmp/opencode/redirect-fixed-10400.log`,
`/tmp/opencode/redirect-fix-skip3-1m.log`, `/tmp/opencode/redirect-fix-nostep.log`.

Iteracao menor adicional: 1M com 5 pares (3 canonicos + ciclo CB + fill)
termina C365, `crashed=0`, step=999409. Os pares `.riot1`, frame 14, frame 5 e
fill entraram/sairam (`rearm_trap=4`); o par CB nao foi alcancado nesse prefixo.
Collapse `/tmp/opencode/collapse-hotloops-1m.log`, `out/redirect-fix-hotloops-1m.summary.txt`:
maior repeat-sequence x35; call/ret opaque edges chegam a x65, sem novo ciclo
dominante >100 nesse prefixo.

Run longo (5 pares, sem RKTRACE para reduzir I/O):
`/tmp/opencode/redirect-fix-30m.log`, `LWK_TRACE_MAX_STEPS=30000000`.
Resultado: cap em step=29976770, tail nativo retorna C365, crashed=0, sem
`GUEST_PTR_VIOLATION`/`HOST_FAULT`. `[STUB_CALL_COUNTS] total=24 unique=8`.
`[TRACE_IGNORE_COUNTERS] rearm_trap=454`: pares `.riot1`, frame 14, frame 5 e
fill entraram uma vez cada; ciclo CB `0x142CB7560:0x142CB7B4C` entrou 450 vezes.
Sem RKTRACE, contagem total de loops nao pode ser obtida; apenas os ignores sao
contados.

### Prefixo 5M e loops

Run pos-fix, 3 ignores canonicos (frame 5/14 e `.riot1`):
`/tmp/opencode/redirect-fix-5m.rktrace` + `.log`.
Resultado: `TRACE_EVENT_LIMIT events=5000000 step=4995703`, tail nativo retorna
C365, `crashed=0`; nenhum `GUEST_PTR_VIOLATION`/`HOST_FAULT`.

Collapse: `out/redirect-fix-5m.summary.txt` / `.calltree.txt`. Loops/repeticoes
mais visiveis que os 3 ignores:

```text
0x142CB7569 JE -> 0x142CB7B4C          x1650
0x142CB7B47 JMP -> 0x142CB7560         x1584  (ciclo 0x142CB7560..0x142CB7B4C)
0x142DA1341 JMP RAX -> 0x142D3F932     x1505
0x142D3F956 JNE -> 0x14301B3CE         x1505
0x14301B5E3 JMP RAX -> 0x142D9EC66    x1439
```

Sequencias completas colapsadas ficaram abaixo de x50 (maior x35); as arestas
acima mostram ciclos quentes que o colapsador separa em ocorrencias/frames.
Investigar/rotular esses ciclos antes de adicionar novos ignore-pairs.

---

## SOP: capturar entradas/resultados de stub rapidamente

Objetivo: nome, args e resultado dos stubs sem GDB.

Regra de ouro: **nao usar GDB** neste alvo. O harness instala `perf_event_open`
(`PERF_TYPE_BREAKPOINT`, `F_SETSIG`) e um `trap_handler` que aborta em
`[SIGNAL_STACK_BUG]` quando o GDB entrega SIGTRAP na thread errada. O no-step
nativo roda em ~1.5s; o custo era o GDB.

Procedimento:

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_NO_SINGLE_STEP=1 LWK_DUMP_STUB_TRACE=1 LWK_DUMP_FINAL_TRACE=1 \
  ./build/test_target_driver_entry_experimental
```

- `LWK_DUMP_STUB_TRACE=1` -> `runtime_trace_dump_recent(512)` (flight recorder).
- `LWK_DUMP_FINAL_TRACE=1` -> `trace_ring_dump(1000)` (`STUB_ENTER/EXIT`).
- Complementar com `[RTLPC_STUB_ENTRY/RESULT]` e `[GUEST_API_DISPATCH_REGS]`.
- Contar `[STUB_CALL_COUNTS] total/unique`.

Reconciliacao: as 3 fontes nao sao o mesmo conjunto (o contador
`runtime_trace_stub_call` conta so alguns stubs; o ring reusa IDs, ex.
`ZwFlushBuffersFile` emite `STUB_ZWCLOSE`; o recorder pega args/resultado).

Pegadinhas: `log_mute(1)` suprime `LOG_DEBUG` durante o run; sem
`LWK_SCENARIO_VGK_FIXTURE` os dumps de bootstatus nao disparam; `g_dfg_enabled=0`
fixo. Path/`Disposition`/`CreateOptions` do `IoCreateFileEx` nao saem sem
remover o `log_mute`.

Inventario no-step (`total=24 unique=8`, ELAPSED=1.53):

```text
IoCreateFileEx x3, ZwClose x3, ZwReadFile x1, ZwWriteFile x7,
ZwFlushBuffersFile x7, KeRegisterBugCheckReasonCallback x1,
KeDeregisterBugCheckReasonCallback x1, RtlPcToFileHeader x1
```

---

## Artefatos

```text
pre-fix stepped  /tmp/opencode/fix-sep-final-1m.rktrace / .log
pre-fix cap tests /tmp/opencode/cap10398-nork.log, cap10399-nork.log,
                  /tmp/opencode/c10400-nopair.log, c10400-pair.log
redirect diag    /tmp/opencode/redirect-diag-10400.log
post-fix caps    /tmp/opencode/redirect-fixed-10399.log,
                  /tmp/opencode/redirect-fixed-10400.log
post-fix 1M      /tmp/opencode/redirect-fix-skip3-1m.log
post-fix no-step /tmp/opencode/redirect-fix-nostep.log
post-fix 1M hot  /tmp/opencode/redirect-fix-hotloops-1m.log / .rktrace
collapse 1M hot  out/redirect-fix-hotloops-1m.summary.txt / .calltree.txt
30M background   /tmp/opencode/redirect-fix-30m.log (tmux redirect-fix-30m)
post-fix 5M      /tmp/opencode/redirect-fix-5m.rktrace / .log
collapse 5M      out/redirect-fix-5m.summary.txt / .calltree.txt
HWBP on-demand   /tmp/opencode/od-loops-1m.log, od-end2-1m.log
```

## Proximos passos (iterar ate no-step == stepped)

1. Comparar no-step e stepped em estado/fluxo; C365 terminal igual ainda nao
   prova equivalencia completa.
2. Auditar outras emulacoes que avancam RIP (`emulate_guest_memory_fault`,
   PUSHFQ/POPFQ, stubs) e seus boundaries se a comparacao divergir.
3. Reabrir o MODEL GAP de guest `#DB` se for necessario para equivalencia total.
4. So reabrir C365/file-ops/tempo com um dado novo (testes causais atuais
   foram negativos).

---

## Collapse tool: load era o gargalo (fix 2026-10-07)

Fato medido: `lwk-tools/collapse_jumps_callstack.py` gastava ~50s/1M steps no
carregamento (fases model/output eram <3s). Perfil (`cProfile`, 1M hotloops):

```text
_record_state_from_mapping  13.4s/1M  (monta tuple de 18 regs por step via dict)
rktrace.decode_record       13.2s/1M  (monta dict de 16 GPRs por step + copia)
wrapper collapse __iter__    4.2s/1M  (dict(item.regs) redundante + tuple)
```

Causa: o reader generico materializa estado completo de registradores para
TODO step, mas o modelo de control-flow so precisa de opcode/rip por step e
regs apenas nas instrucoes de controle (e no writer imediato de um JCC).

Correcao (nao altera saidas):
- `lwk-tools/rktrace.py`: novo `iter_rktrace_light()` + `LightStep`, decoder V2
  linear dict-free que mantem um list de 16 GPRs e so aloca o tuple exposto.
  V1 cai no reader generico.
- `collapse_jumps_callstack.py`: `RKTraceReader` usa `iter_rktrace_light` e
  monta `Trace64Record.state` direto de `gprs + (rip, logical)`.

Resultado medido (1M hotloops, `--no-rounds`):

```text
antes: load=50.45s total=52.55s
depois: load=10.49s total=11.10s   (~4.7x)
rounds on: load=12.94s total=13.59s
```

Verificacao: `events.csv frames.csv unique_edges.csv blocks.csv calltree.txt
summary.txt flow.txt` byte-identicos ao run antigo; self-test PASS; 12 testes
em `lwk-tools/tests/test_analysis_tools.py` PASS (novo teste do light iterator).

## Collapse tool: remocao de saidas visuais e do --light

As saidas graphml/dot/cytoscape/yed ninguem consome. Removidas do main e as
funcoes mortas (`write_yed_graphml`, `write_cytoscape_*`, `write_flat_dot`,
`write_context_dot`, `build_graph_index`, `GraphIndex`, helpers `_yed_*`,
`qn`, `dot_id`, `stable_*`, `block_short_label`, `flow_edge_label`,
`collect_graph_*`) e imports (`html`, `xml.etree.ElementTree`).
`--light` foi eliminado: o modo normal ja e leve. Saidas mantidas:
`events.csv`, `frames.csv`, `unique_edges.csv`, `blocks.csv`, `calltree.txt`,
`summary.txt`, `flow.txt`, `events_calltree.txt`, `blocks.txt`,
`calltree_verbose.txt`, e `rounds.json`/`rounds.md` quando rounds ativo.


## 30M collapse: OOM, nao era lentidao (2026-10-07)

O collapse 30M (`out/redirect-fix-30m-fast`, `--no-rounds`) foi morto por OOM
(`EXIT:137`) apos ~8 min, RSS ~4.2GB, box de ~5.9GB.

Fato medido (scan streaming do reader, sem retencao): o RKTRACE 30M tem
densidade de controle ~1% ate 10M steps, mas sobe para ~34% depois de ~20M:

```text
steps  0-10M : ~105k controle
steps 10-15M: ~760k
steps 15-20M: ~1.13M
steps 20-30M: ~3.4M
total 30M   : ~5.37M candidatos de controle
```

O reader linear consome so ~15MB e le 30M em 225s (7.5us/step). O gargalo e
reter ~5.4M `Event` (~950B cada => ~5GB) para o modelo. Nao e mais O(n^2); e
limite de memoria da maquina. Opcoes: box com mais RAM, prefixo limitado, ou
reduzir o footprint por Event.

## Collapse 30M: modo chunked + workers (2026-10-07/08)

O 30M nao cabe em memoria (5.37M eventos de controle ~5GB). Solucao implementada
em `lwk-tools/collapse_jumps_callstack.py`:

- `iter_control_events()`: gerador streaming (nao retem eventos).
- `--chunk-events N`: processa N eventos por chunk, grava `prefixo.cNNNN.*` e
  concatena em `prefixo.*`. Memoria limitada (~N x 950B).
- `--workers K`: divide os blocos V2 do RKTRACE (cada bloco comeca com FULL) em
  K faixas contiguas, roda K subprocessos em paralelo e concatena.
  `lwk-tools/rktrace.py` ganhou `_iter_rktrace_v2_light(start_offset,end_offset)`.

Medido:
```text
single in-memory        OOM (EXIT 137) ~8min, RSS 4.2GB
chunked 1 worker        ~26min (morto), RSS ~450MB
chunked 4 workers       wall 11:00, maxRSS 2.4GB, exit 0
```

Resultado `out/redirect-fix-30m-par.*`: 5,371,554 eventos; events_calltree.txt
69.5MB/456k linhas (59,194 marcadores REPEAT); events.csv 2.5GB; calltree.txt
312MB; flow.txt 98.9MB. Frames reiniciam por chunk/worker (secoes ROOT
consecutivas; ultimo frame do chunk fica `open_at_trace_end_or_tailjmp`).

Gargalo remanescente: particao por numero de blocos e desbalanceada (densidade
de controle ~1% no inicio e ~34% no fim). Ex. medido: w00 fez 1 chunk, w03 fez
17. `--workers 8` (oversubscribe, chunks menores) deve reduzir o tail.

## 30M loop analysis (out/ + callstack/redirect-fix-30m-par8.*, 2026-10-08)

Wall: par8 7:02 (maxRSS 1.26GB); par4 11:00; single ~26min; in-memory OOM.
Campos: 5,371,554 eventos; 72,029 frames (ids reiniciam por chunk/worker);
depth max=9; REPEAT markers=59,367 cobrindo 968,409 eventos no events_calltree.

Top loops por eventos cobertos (folding do events_calltree):
1. `0x142D32370` loop de copia de words u16 para `[rsp+0x80+rdx*2]`, ate
   `rdx==rcx`; back-edge `0x142D323EA`. ~28 bytes de instrucoes executadas;
   cobertura 451,560; 295 folds; max x128. `OBSERVED_VARIES x22415` e visitas
   ao Jcc num chunk, nao 224 mil voltas.
2. `0x142CBCA3C` mixer SIMD que transforma/escreve 64 bytes em 4 iteracoes
   de 16 bytes; back-edge `0x142CBCA71`, sai por RET `0x142CBCA73`.
   Corpo de 55 bytes; cobertura 396,918; 49,616 folds; max x4.
3. `0x142CBC951` mixer SIMD com constante, transforma/escreve 64 bytes em 4
   iteracoes; back-edge `0x142CBC98D`, sai por RET `0x142CBC98F`. Corpo de
   62 bytes; cobertura 24,760.
Ligacao semantica observada: `0x142D32370` copia 1KiB do inicio de `.text`
para `RSP+0x80`; o RDX do mixer `0x142CBCA3C` aponta para esse scratch e avanca
64B por chamada, enquanto R8 (janela `.riot1`) avanca 8B. O caller passa R9=F e
faz 15 chamadas (960B); uso dos 64B restantes ainda N/A. O mixer CBC opera no
mesmo estado RCX (`0x6000007FD180`) in-place. RKTRACE nao captura XMM/memoria;
proposito final/hash nao provado.
Estimativa estatica de registros que esses 3 pares tirariam de uma captura
30M: 12,738,166 (~42.46%). Logo os candidatos medidos ficam bem abaixo da meta
90%; faltam ~14.3M records para explicar antes de afirmar que ha pares
adicionais suficientes.
4. `0x142CBC9B4 call` recursivo (repeat len=1) (9,342).
5. familia `0x142D321D1` / `0x142D326E9` (mesmo shape je/jmp/jmp do #1) (5,544 / 3,072).
6. cadeia opaca `0x142DA107F` (CALL_RET_OPAQUE_JUMP + jmp indireto + jne) (2,828).

Frames persistentes (open no fim de chunk) por depth:
d1 0x142CBE151->0x142CB5E27; d2 0x142D43481->0x142CD1D41;
d3 0x142D444BC->0x142CB563E; d4 0x142D3A8FB->0x142D0C4C1;
d5 0x142D0B0D8->0x142D4A00F (bate com o gate do frame 5 do AGENTS);
d6 0x142D4AEC9->0x142C9C5BF; d7 0x142D4B52F->0x142C98197;
d8 0x142D2F8D2->0x142D26F33; d9 com 49 frames.
Histograma de depth: d4=46824, d3=11926, d2=5921, d1=3411, d6=3065, d5=750.

Observacao: os loops quentes (0x2D32370, 0x2CBCA3C, 0x2CBC951) NAO sao os
ignore-pairs canonicos (frame14 0x2D4AFA9, frame5 0x2D40488, .riot1
0x2DBE18D). Analise estatica em `docs/skipped_loops.md`; os candidatos a
ignore-pair ainda requerem validacao mecanica de entry/exit.

Arquivos human-readable movidos para `callstack/redirect-fix-30m-par8.*`;
CSV/summary permanecem em `out/redirect-fix-30m-par8.*`.

## Semantic samples dos tres loops (2026-10-08)

Ver `docs/skipped_loops.md` para os tres samples por loop. Achado novo:
`0x142D32370` copia 512 words u16 (1KiB) do inicio do `.text`
(`0x140001000`) para `RSP+0x80`; os valores dinamicos `0x5657`, `0x3CF0`,
`0xC28B` conferem com o PE. A rotina SIMD `0x142CBCA3C` consome esse scratch
em blocos de 64B, desliza a janela `.riot1` de 8 em 8 bytes e acumula no buffer
de 64B em `0x6000007FD180`. `0x142CBC951` transforma o mesmo buffer in-place
usando dados/constante no PE; o qword `0x9E3779B1` aparece duplicado em XMM0.
Limite: RKTRACE nao captura XMM nem memoria, entao os valores dos vetores e os
outputs intermediarios nao foram comparados; nao atribuir ainda um algoritmo
ou proposito final (ex. hash/integrity check) como fato.

## Capture unique-frame tail (completed, 2026-10-08)

Inspecao do tail e de `frames.csv`: o tail em seq ~29.995M ainda esta no
polling repetido `0x142CBC9B4 -> 0x142CBCA3A`; o ultimo target de frame que
ocorre uma vez esta em seq 12,799,617: `0x142D3C16D` (frame callsite
`0x142D1F974`, start seq 12,799,616). O RIP `0x142D33E6B`, que aparece no
frame do tail, se repete 3,107 vezes e nao serve de boundary unico.

Foi iniciada a captura em tmux `unique-tail-30m`, com exatamente um par:

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=30000000
LWK_TRACE_IGNORE_PAIRS=0x142CBE13D:0x142D3C16D
LWK_RKTRACE=/tmp/opencode/unique-tail-30m.rktrace
```

Resultado: parede ~32m40, `TRACE_EVENT_LIMIT events=30000000
step=29999999 rip=0x142CBCA73`, `driver_status=0xC0000365`, `crashed=0`,
`trace_lost=0`, `EXIT:4` (milestones estritos incompletos; sem fault).
Log: `/tmp/opencode/unique-tail-30m.log`. Boundary observado no log:
uma `[TRACE_IGNORE_ENTRY]` em `0x142CBE13D` e `IGNORE_EXIT actual=1` em
`0x142D3C16D`.
No-step, mesmo build/imagem: `driver_status=0xC0000365`, `crashed=0` (strict
milestones incompletos; sem fault).

Collapse do novo RKTRACE completado em tmux `collapse-unique-tail-30m`:
`--workers 8 --chunk-events 80000 --no-rounds`, EXIT 0; total 9,508,665
eventos de controle. Human-readable em `callstack/unique-tail-30m.*`; CSV e
summary em `out/unique-tail-30m.*`.

No `callstack/unique-tail-30m.events_calltree.txt`, maior REPEAT observado foi
x505 na mesma sequencia de tres transfers do loop D32370. Os tres corpos
estaticos (D32370, CBCA3C, CBC951) somam 23,432,798/30M records estimados
(78.11%) neste sufixo capturado; ver calculo e diferenca entre counters em
`docs/skipped_loops.md`.

TF count-only iniciado em tmux `count-only-image`: mesmo build/image,
`LWK_TRACE_FROM_ENTRY=1`, sem `LWK_RKTRACE`, sem max steps e sem ignores. Sem fd,
`rktrace_emit_pre()` nao grava records, mas o handler segue single-step e conta
`g_p33_step`. Esse processo ja iniciado nao imprime checkpoints e nao foi
interrompido. Foi adicionado `LWK_TRACE_COUNT_ONLY=1` com progresso default a
cada 1M para as proximas runs; smoke test com limite 2k mostrou checkpoints
1k/2k e `crashed=0`. Ultima checagem do run longo: 1h21m de CPU, log ~41MB,
processo ainda ativo sem total final. Log `/tmp/opencode/count-only-image.log`.

Atualizacao do callstack `unique-tail-30m`: 104,815 markers REPEAT; max `x505`
no ciclo D323EA -> D32373 -> D32379 (mesmo loop de copia `.text`). Contagens
no events.csv: D32373=2,626,304 (5,120 tomadas), CBCA40=438,420/CBCA73 RET=87,683,
CBC955=27,370/CBC98F RET=5,474. CFG estatico estima 23,432,798/30M records
(78.11%) nos tres corpos. Enderecos dos ignore-pairs antigos nao aparecem no
sufixo capturado. O TF count-only continua rodando sem produzir RKTRACE.

## 10M: ignore dos tres novos loops (2026-10-08)

Run stepped com quatro pares no mesmo `LWK_TRACE_IGNORE_PAIRS`:
prefixo unico `0x142CBE13D:0x142D3C16D` + D32370, CBCA3C, CBC951.
Boundary counts: prefixo 1/1; D32370 9,337/9,337; CBCA3C 155,164/155,164;
CBC951 9,692/9,692. `in_region_trap_trace=0`, `in_region_guest_db=0`,
`rearm_same_rip=0`; `rearm_trap=174,194`. Cap events=10M, `g_p33_step=9,825,806`,
tail RIP `0x142CBC9A9`; C365, `crashed=0`, `trace_lost=0`, EXIT 4 (strict
milestones incompletos). RKTRACE `/tmp/opencode/unique-tail-loops-10m.rktrace`
(439MB), log `/tmp/opencode/unique-tail-loops-10m.log`.

Collapse 10M: 4 workers, 80k events/chunk, EXIT 0; 1,087,984 control events.
Human-readable em `callstack/unique-tail-loops-10m.*`, dados em
`out/unique-tail-loops-10m.*`. Writers limitam display tree depth=512 e marcam
truncamento por causa dos RETs internos nao capturados pelos ignores; CSVs
inteiros permanecem disponiveis.

## 10M revisado com todos os pares (2026-10-08)

Run `unique-tail-all-skips-10m`: 9 pares (prefixo unico + 3 pares canonicos/
hotloops antigos + 3 loops novos). Boundary counts: prefixo 1/1; D32370
9,337/9,337; CBCA3C 155,164/155,164; CBC951 9,692/9,692; os cinco antigos
0/0 no sufixo. `TRACE_IGNORE_COUNTERS` sem trap interno, `rearm_trap=174,194`.
Cap de 10M events; `g_p33_step=9,825,806`; C365/crashed=0/trace_lost=0.
RKTRACE `/tmp/opencode/unique-tail-all-skips-10m.rktrace` (439MB), log
`/tmp/opencode/unique-tail-all-skips-10m.log`.

Collapse 4w concluido em ~2m48, EXIT 0, 1,087,984 control events. Tree/flow em
`callstack/unique-tail-all-skips-10m.*`, CSV/summary em `out/`. Como os ignores
dos mixers ocultam RETs, os writers marcam truncamento visual acima de depth
512; os frames/events CSV nao sao truncados.
Os 15 `ROOT frame` correspondem exatamente aos 15 chunks (w00=3, restantes=4
cada), nao a retorno ao root no guest. Depths artificiais surgem porque o pair
CBCA3C:CBCA73 omite os RETs de cada chamada CBCA3A; veja cadeia estatica e
explicacao em `docs/skipped_loops.md`.

Count-only anterior (`count-only-image`) continua vivo e nao foi encerrado:
3h17 de elapsed, log 41MB sem atualizacao recente nem total final. O novo modo
`LWK_TRACE_COUNT_ONLY=1` com checkpoint 1M foi compilado e smoke-testado, mas o
processo ja iniciado usa o binario/config antigos.

## Primeiro ciclo sustentado apos 600k no 30M

Consulta filtrada em `out/redirect-fix-30m-par.events.csv`: primeiros 2.000
eventos de controle com `idx >= 600000`, janela `606100..831577` (225,477
indices/steps entre eventos). Fonte: `/tmp/opencode/redirect-fix-30m.rktrace`,
run stepped image, `LWK_TRACE_MAX_STEPS=30000000`, cinco ignore-pairs antigos;
terminal observado C365, `crashed=0`, `trace_lost=0`, `steps_captured=29976770`.

Depois de setup/dispatch (frame/gate em `606413`, helper/export em `637266`,
reentrada em `684736`), a assinatura de 15 transfers comeca em
`idx=712269` (`0x142D87025 jmp rax -> 0x142D1365F`) e repete 35 vezes ate
`idx=805736` (`0x142D870DB jmp 0x142D86D6D`). No `idx=805859`, o mesmo `jmp rax`
muda para `0x142D21B93`, saindo do corredor; o fluxo seguinte inclui
`0x142D40E17` e chega a outro corredor. Isso e evidencia de 35 iteracoes e uma
saida observada, nao de infinitude.

Boundary candidato: start `0x142D86D6D` (destino do back-edge `0x142D870DB`) ate
exit `0x142D21B93` (destino de `0x142D87025` na saida, idx 805859). A validacao
mecanica em 1M abaixo passou. Analise e disassembly resumidos em
`docs/skipped_loops.md`.

### Boundary testado em 1M

Rodados no-step reference e stepped image 1M; o stepped reutilizou os cinco
ignore-pairs do capture e acrescentou `0x142D86D6D:0x142D21B93`. Entry e exit
do candidato ocorreram uma vez, exit `actual=1`; zero traps/#DB internos e
`rearm_same_rip=0`. Cap: `events=1000000 step=999331`, C365, `crashed=0`,
`trace_lost=0`. No-step: C365, `crashed=0`, steps 0.

RKTRACE pós-saída: `seq=712150 RIP=0x142D21BAD`, depois `0x142D40E07`,
`0x142D40E17` (branch tomado para `0x1431E9710`) e `seq=712269 RIP=0x142DA13A7`.
Isso valida mecanicamente o boundary e o progresso pós-loop. O skip esconde as
iterações internas; as 35 iterações vêm do trace original. Logs e captura em
`out/2mi-artifacts/boundary-test-1m/`.

## Cadeia de jumps após a saída (parcial)

Reaproveitando o mesmo no-step de referência (image/build iguais, C365,
`crashed=0`), os dois boundaries seguintes também passaram em traces de 1M/2M:

```text
0x142D94CB5 -> 0x142D81E7F  entry=1 exit=1 actual=1
0x142DA1341 -> 0x142D3F95C  entry=202 exit=202 no capture 2M
```

O 10M seguinte combinou esses dois com os 5 ignore-pairs iniciais, o boundary
`D86D6D:D21B93` e os três loops grandes já testados (`D32370:D324F1`,
`CBCA3C:CBCA73`, `CBC951:CBC98F`). Todos os três loops grandes tiveram entry/exit
balanceados (`6381/6381`, `107862/107862`, `6736/6736`); counters globais:
`in_region_trap_trace=0`, `in_region_guest_db=0`, `rearm_same_rip=0`. Captura
`/tmp/opencode/loop-chain-hotloops-10m.rktrace`, log correspondente: cap em
10M events / `steps=9860395`, tail RIP `0x142CBCA3C`, `crashed=0`,
`trace_lost=0`. Como o cap chegou antes do retorno do target, o C365 exibido
nesse log continua sendo o status fallback do harness, não prova de retorno
real em C365. Esse conjunto reduziu o percurso observado, mas ainda terminou
na região do mixer.

O disassembly do caller revelou um candidate a pular o frame completo do mixer:
`call 0x142CBC990` em `0x142CBCE0A`, seguido de `call 0x142CBC947` em
`0x142CBCE15`; o retorno da segunda chamada cai em `0x142CBCE1A`. Teste de 10M
com o par adicional `0x142CBCE0A:0x142CBCE1A` em tmux
`loop-chain-frame-10m`, RKTRACE `/tmp/opencode/loop-chain-frame-10m.rktrace`.
Validação completa do frame pair: 2.275 entradas e 2.275 saídas, todas com
`actual=1`. O run chegou ao cap de 10M (`steps=9944858`, tail
`0x142CBCE6A`), `crashed=0`, `trace_lost=0`; counters globais sem traps/#DB
internos e `rearm_same_rip=0` (`rearm_trap=37174`). Em relação ao capture de 10M
sem o pair de caller, o tail passou de `0x142CBCA3C` para `0x142CBCE6A`, após
2.275 execuções do frame encapsulado. C365 nesse run continua sendo status
fallback do harness no limite, não retorno real do target.

## Boundaries de frames inteiros 4/5/17/22

No capture canonical 2M, os frames atuais são:

```text
F4  callsite 0x142D3A8FB -> entry 0x142D0C4C1; open_at_trace_end_or_tailjmp
F5  callsite 0x142D0B0D8 -> entry 0x142D4A00F; open_at_trace_end_or_tailjmp
F17 callsite 0x142D4AEC9 -> entry 0x142C9C5BF; open_at_trace_end_or_tailjmp
F22 callsite 0x142D2F8D2 -> entry 0x142D26F33; open_at_trace_end_or_tailjmp
```

Pseudo-C histórico já existe em `/tmp/opencode/reducer-v25-1-5-4-17/`, mas vem
de `frame14-chain-baseline-semantic-all` e de uma run de 1M que crashou em
`C0000005` no step 830452. O F4 histórico tem o mesmo entry `D0C4C1`, então
serve como navegação parcial. Os pseudos históricos chamados F5 (`D5F385`) e
F17 (`140270933`) **não são** os F5/F17 atuais (`D4A00F` e `C9C5BF`). Conforme
orientação do usuário, a tentativa de gerar pseudo-C novo para F4/F5/F17 foi
cancelada e seus outputs parciais removidos.

Os frames 23–36 atuais não são 14 níveis aninhados: são 14 chamadas sequenciais
com o mesmo site e callee:

```text
0x142D62ABA call 0x142CB66EA
0x142CB85BB ret -> 0x142D62ABF
0x142D62ABF mov [rsp+0x1C8], rax
0x142D62AC6 add rsp, 0x60
0x142D62ACE jmp 0x142D24B84
```

O pair de child call `0x142D62ABA:0x142D62ABF`, acrescentado aos três pairs
canônicos, teve **16 entradas/16 saídas**, todas `actual=1`, zero traps/#DB
internos e `rearm_same_rip=0`; trace em
`out/2mi-artifacts/boundary-test-child-2m/`. Terminou no cap 2M
(`step=1998300`, tail `0x142D9F286`, sem crash/perda). Esse teste mantém visível
o store de RAX e o dispatch do caller.

**Pairs CALL→fall-through validados:**

| Frame | Pair | Run | Entrada/saída | Resultado após boundary |
|---|---|---|---|---|
| F4 | `0x142D3A8FB:0x142D3A900` | 1M | 1/1, `actual=1` | cap 1M, tail `0x1425BDC19`, sem crash/perda |
| F4 | mesmo pair | 2M | 1/1, `actual=1` | cap 2M, tail `0x14296B355`, sem crash/perda |
| F4 | mesmo pair | 4M | 1/1, `actual=1` | cap 4M, tail `0x14296B1C3`, sem crash/perda |
| F5 | `0x142D0B0D8:0x142D0B0DD` | 1M | 1/1, `actual=1` | cap 1M, tail `0x142DA0663`, sem crash/perda |
| F17 | `0x142D4AEC9:0x142D4AECE` | 1M | 1/1, `actual=1` | cap 1M, tail `0x142DAD928`, sem crash/perda |
| F22 | `0x142D2F8D2:0x142D2F8D7` | 2M | 1/1, `actual=1` | cap 2M, tail `0x142CBC9B9`, sem crash/perda |

O teste de F4 a 2M usou os três pairs canônicos mais o pair F4. Atingiu o
fall-through real; o corpo do callee executou com TF desligado. Isso pula no
trace o trabalho aninhado dentro do F4 e avança além do tail do capture
canônico de 2M, mas ainda terminou no limite, portanto `C0000365` é fallback do
harness, não retorno terminal comprovado. Os artefatos estão em
`out/2mi-artifacts/boundary-frame4-skip-2m/`.

O primeiro teste de F5 usou a saída truncada `0x142D0B0D`, portanto não informava
se o CALL retorna; seus artefatos foram removidos como inválidos. O rerun com o
endereço correto `0x142D0B0DD` passou: 1 entrada/1 saída (`actual=1`),
sem traps internos; cap 1M em `step=998771`, tail `0x142DA0663`,
`crashed=0`, `trace_lost=0`. Artefatos em
`out/2mi-artifacts/boundary-frame5-correct-1m/`.

Collapse dos dois traces de progresso, com o reader canônico e `--no-rounds`:
F4 2M = 8,631 control events / 42 frames; F5 1M = 6,988 control events /
14 frames. **Correção de escopo:** o ciclo de transfers no run F4-skip
(`0x140300802 → 0x142968D64 → ... → 0x14069FBA8 → 0x140300802`) ocorre depois
do fall-through de F4, pois o corpo de F4 estava com TF desligado. Portanto não
é evidência sobre loops internos a F4; é apenas navegação pós-F4. Relatórios em
`out/2mi-artifacts/callstack/frame4-skip-2m.*` e
`out/2mi-artifacts/callstack/frame5-correct-1m.*`.

### Loops dentro do subtree F4 (observados no trace sem skip de F4)

Para inspecionar o corpo, usei `canonical-three-2m` (três pairs canônicos,
**sem** pair F4). O F4 atual (`D3A8FB -> D0C4C1`) começa no step 591303; seus
descendentes incluem F5/F17/F22. O capture termina dentro de F22, então loops
fechados abaixo são observações locais desse prefixo, não um resumo do frame F4
completo.

Os ciclos condicionais maiores observados fecham com uma única decisão de saída:

| Frame descendente de F4 | Branch | Continua | Sai | Observação |
|---|---|---:|---:|---|
| 10, sob F5 | `0x142D5AF34` | 32 | 1 tomado para `0x1431F03FF` | saída observada |
| 16, sob F5 | `0x142D45020` | 20 | 1 tomado para `0x142FDA830` | saída observada |
| 20, sob F17 | `0x142D53244` | 30 | 1 tomado para `0x142FE8538` | saída observada |
| 20, sob F17 | `0x142D39C2B` | 22 | 1 tomado para `0x1430A0960` | saída observada |
| 16, sob F5 | `0x142D87025` | 35 para `0x142D1365F` | 1 para `0x142D21B93` | 35 voltas e exit observado |

Esses loops têm RSP constante por ocorrência; não há crescimento de stack nos
back-edges observados. Não parecem loops travados nesse prefixo: cada loop acima
alcança seu branch de saída. O par F4 também retorna `actual=1` nos testes
isolados, mas isso não substitui a inspeção interna mostrada pelo capture sem
skip.

**Loop aninhado em F22** (`frame 22`, sob F17/F5/F4): `0x142D3F956 jne` tem 370
visitas: 356 tomadas para `0x14301B3CE` e 14 fall-throughs para `0x142D3F95C`.
Nas 14 sequências concluídas, RDX inicia em zero e avança de um em um a cada
teste; o valor de saída varia entre `0xC` e `0x23`. Após a 14ª saída ainda há 17
iterações tomadas no último loop, cortadas pelo limite de 2M. O RSP fica
constante no loop. No código, `0x142D3F932` restaura flags de `[rsp+0xD8]`,
incrementa/salva RDX em `[rsp+0x118]`, e `0x142D3F956` testa o ZF restaurado.
Portanto, RDX crescente é um contador correlacionado com as voltas observadas;
não é prova de que o JNE compare diretamente RDX.

Classificação: OBS — os ciclos menores completam suas saídas; o loop F22 tem 14
saídas observadas e uma ocorrência parcial no cap. **Não há evidência de loop
infinito ou stack drift** nesse trecho. A semântica do trabalho processado ainda
não foi estabelecida. Fonte: `out/2mi-artifacts/callstack/canonical-three-2m.*`;
loop-counter sample derivado de `events.csv`.

Tentativa adicional de capture sem skip de F4, cap 2.2M, feita para fechar o
segmento final de F22 (`out/2mi-artifacts/f4-inner-loops-22m/`): o run não
registrou `TRACE_EVENT_LIMIT` nem status terminal. O log termina em uma série de
`FAULT_ENTRY` de page fault (`trapno=14`, `err=5`) no RIP `0x142DA1382`, com
`si_addr` avançando byte a byte em `0xFFFFF80010173517..`. É evidência de uma
sequência de faults no run single-step, não um exit normal do loop. O no-step
referencial do mesmo build/imagem termina limpo em C365. Mantive esse artefato
por ser diagnóstico relevante; não o conto como capture concluído nem como prova
de que o loop se completa/falha nativamente.

Continuação F4-skip em 4M, mesmos quatro ignore-pairs: cap
`events=4000000`, `steps_captured=3994909`, tail informado pelo limite
`0x14296B1C3`, `crashed=0`, `trace_lost=0`, C365 fallback do harness. O pair F4
teve 1/1 entrada/saída; os outros três pairs não foram alcançados
(`rearm_trap=1`). Collapse: 16,332 control events / 74 frames. No ciclo pós-F4,
os frames 29, 37, 55 e 62 executaram 75 back-edges cada; na última passagem
`RDX` mudou de `0x140300802` para `0x1403F7E4F`, que inicia outro prologue.
O frame 69 chegou a 51 back-edges e ainda apontava para `0x140300802` no cap.
`RSP` ficou constante por frame. Assim, os quatro ciclos completos são finitos;
o quinto está truncado pelo cap. Esse resultado é do fluxo **pós-F4**, não de
loops internos do callee. RKTRACE/log em
`out/2mi-artifacts/boundary-frame4-skip-4m/`; collapse em
`out/2mi-artifacts/callstack/frame4-skip-4m.*`.

### Run F4-skip, cap máximo 10M

Rodado com image/hybrid e os três pairs canônicos mais F4:
`0x142D3A8FB:0x142D3A900`. Referência no-step do mesmo build/image em
`out/2mi-artifacts/frame4-skip-10m/nostep.log`: C365, `crashed=0`, zero steps.
No stepped, F4 teve 1/1 entrada/saída (`actual=1`), `rearm_trap=1`; os três
pairs canônicos não foram alcançados. O run terminou antes do cap configurado
de 10M:

```text
driver_status=0xC0000365  crashed=0  trace_lost=0
steps_captured=4,802,734  trace_active=1  trace_done=0
TRACE_EVENT_LIMIT: ausente
```

Portanto C365 foi reportado sem evento de limite, em concordância com o no-step;
registro o resultado exatamente assim (sem inferir a partir dele um estado
completo do driver). RKTRACE/logs em `out/2mi-artifacts/frame4-skip-10m/`.
Health signals: `NT_KERNEL_PE mode=image`, `GS_GUEST_ALIAS` e
`HOST_LEAK_AUDIT leaks=0`.

### C365: retorno e proveniência observada

**Finding (2026-10-10) — a cadeia "monster" é o logger.** O site de log do C365
(`0x1400DF0CF`) está em `FUN_1400df087` (`.stub0`, 1758 bytes, **já analisado**),
que é um **logger WPP/ETW-like**: lê `SystemTime` (KUSER+0x14) via
`RtlTimeToTimeFields`, formata a mensagem e emite. Ele formata usando
**exatamente a cadeia que aparecia como "monster"**: `FUN_14005b950` (wrapper
bounded de wide-string → thunk `_vsnwprintf` `0x14008E9F4`) e `swprintf_s`
(thunk de import **`0x14008E9E8`**). O format string é **XOR-deobfuscado** em
runtime (`^ 0x7f2b6db6` etc.). No emit (`0x1400DF0D3`) **R9=C365**; a emissão é
`thunk_FUN_1401bc542(pwVar3,len,1)` ou uma APC (`KeInitializeApc`/
`KeInsertQueueApc`).

Runtime (FATO, `frame4-skip-10m.events.csv`): o frame 74 (`0x1400DF0CF`) tem
callsite `0x14022F833` e é **filho do frame 69** (`0x14005B950`); o
`call 0x14005b950` em `0x1400DF204` (frame 76) ocorre no **mesmo**
`FUN_1400df087`, logo depois (idx 4179902 → 4179904 emit R9=C365 → 4180157
formatter).

Consequência: a cadeia `0x14005B950 → _vsnwprintf` + `swprintf_s` **loga** o
C365 (é a maquinaria de log/format), mas **não o produz**. O escritor efetivo de
C365 permanece desconhecido. Isso também explica por que `0x14005B950` (x6) e
`0x14008E9E8` (x7) repetem: o driver loga vários eventos, cada um invocando os
formatters — não são uma função de 500k.

**Confirmação total (FATO, trace `frame4-skip-10m`):** `0x14005b950` é chamado
6×, **todas** de `0x1400DF204` (o logger); `0x14008e9e8` (`swprintf_s`) 7× — 6
de `0x1400DF5CB` (logger) e **1** de `0x140288481` (`.grfn1`, o artefato
push-ret do frame 22); `0x14008e9f4` (`_vsnwprintf`) 6×, todas de `0x14005B98E`
(dentro de `FUN_14005b950`). Logo a "monster" é a maquinaria de log/format.

**O que tem de "especial" (nada exótico):** o format string é XOR-recuperado para
`[%s] [%c] [%s]: %s`; a tabela de format-specifiers em `0x1400A3848` (`.rdata`)
tem `%X\n`, `%S\n`, `%s\n`, `%08x\n`. Eles **usam** o ntoskrnl: `_vsnwprintf` e
`swprintf_s` são thunks de import IAT; `FUN_14005b950` (116 B) só adiciona
bounds + NTSTATUS (`0xC000000D`). A emissão é IRQL-aware: escrita direta
(`thunk_FUN_1401bc542`) ou APC (`KeInitializeApc`/`KeInsertQueueApc`), gated por
`DAT_1400bcdb0`. É um logger de kernel endurecido com strings obfuscadas — parte
da camada anti-cheat geral, não algo específico do logger. O "tamanho 500k" era
**100% artefato de span**.

O log stepped emite `[NATIVE_DRIVER_ENTRY] ... status=0xC0000365`; no harness,
`native_return_gate_handler()` copia `raw[REG_RAX]` para
`g_native_context.return_status`, e `call_driver_entry_on_clean_stack()` usa esse
valor em `g_driver_status` (`tests/test_target_driver_entry_experimental.c`).
Como este run não tem `TRACE_EVENT_LIMIT`, C365 é o status retornado pela guest
DriverEntry, não o fallback do teto de captura.

No RKTRACE completo de 4.8M:

```text
seq=3596387 RIP=0x1400DF0CF  primeira aparição de R9=0xC0000365
seq=3596388 RIP=0x1400DF0D3  call IAT ZwWriteFile; R9 contém C365
seq=4763531 RIP=0x14061AF15  mov rax,[rsp+0x98] -> RAX=0xC0000365
                               EA da leitura=0x6000007FD708
NATIVE_DRIVER_ENTRY         return_status=0xC0000365
```

No collapse `frame4-skip-10m`, a leitura intermediária do mesmo EA em
`idx=4763399` ainda está no frame 76 (depth 20). O status em `idx=4763531`
está dentro do frame 81 (depth 21), filho de 76; frame 81 começou no CALL
`RIP=0x14022F833 -> 0x14061AD3B` em `idx=4763418` e segue aberto no fim do
capture. Ambos são fluxo pós-F4; não são o corpo do frame F4 ignorado.

R9=C365 no call de `ZwWriteFile` é um argumento de logging observado, não o
writer do status. O provenance focado no retorno (`--at-idx 4763532 --explain-reg
rax`) encontra o MOV em `0x14061AF15`. A janela maior
(`idx=1800000..4763550`; artefatos em
`out/2mi-artifacts/semantics/frame4-skip-10m-c365-from-1p8m/`) mostra que a
última escrita registrada para a EA `0x6000007FD708` é `mov [rax],r10` em
`RIP=0x1419B60D3`, `idx=2387611`, com valor `0xFE65EFEB0144F5A4`. Essa escrita
não explica o valor lido depois: no mesmo EA, `idx=4763399` lê
`0x00007FABA1831A25` e `idx=4763531` lê `0x00000000C0000365`; não há escrita
desse EA registrada entre a escrita de `idx=2387611` e essas leituras. O
provenance liga a leitura de retorno à expressão que alimenta aquela escrita
antiga, mas essa ligação contradiz os valores concretos posteriores. Portanto
ela **não** identifica a origem de C365: há uma mutação/escrita não representada
no semantic event stream, ou outra lacuna de modelagem/captura ainda não isolada.
O RKTRACE registra GPRs/flags/opcodes, não payloads de memória; os stores do
semantic JSONL são reconstruídos das instruções guest. Escritas de dispatcher,
stubs ou harness fora dessas instruções não ficam registradas por esse caminho.
O escritor efetivo de C365 permanece desconhecido; não atribuir a origem à
expressão MBA em `0x1419B5...`. Relatório de provenance amplo em
`/tmp/opencode/frame4-c365-rsp98-from-1p8m.*`; o relatório curto anterior em
`/tmp/opencode/frame4-c365-rsp98-origin.*` não tinha janela suficiente para
resolver a definição.

**OBSERVAÇÃO (2026-10-10; sem causalidade provada):** o collapse existente
`out/2mi-artifacts/callstack/frame4-skip-10m.*` coloca o load que retorna
`RAX=0xC0000365` (`0x14061AF15`, idx 4763531) dentro do frame 81, filho do
frame 76, enquanto a primeira ocorrência observada de `R9=C365` em
`0x1400DF0CF` é seguida pelo call de logging `ZwWriteFile`. REA estático indica
que `0x1400DF0CF` faz `mov [rbp-0x78],rax` antes do call indireto, mas isso não
explica o valor lido no frame 81. O frame 81/target `0x14061AD3B` é
path-dependent e não executa no caminho fiel no-step; não é produtor comprovado.
Assim, o parentesco frame 76→81 é navegação runtime, não prova de proveniência:
writer efetivo de C365 continua DESCONHECIDO. A reconciliação do “monstro” e
Evidence IDs REA estão em `docs/frame_full_analysis.md`, seção datada
2026-10-10.

O trace interno sem skip F4 tem `1,785,856` records e **não** contém C365 em
GPRs nem no semantic JSONL; termina no page-fault scan parcial de
`0x142DA1382`. O trace extra `frame4-skip-loop-pairs-10m` tem `928,768` records,
foi interrompido antes do status e também não contém C365 em GPRs. Portanto não
há provenance de C365 nesses dois prefixes. O provenance antigo em
`/tmp/opencode/c365-prov.explain.txt` usa outro TID (`4061615`) e outra janela
(110,201 eventos), então não o trato como reaching writer desta execução.

Collapse: 19.734 eventos de controle, 94 frames, 7.397 blocos em
`out/2mi-artifacts/callstack/frame4-skip-10m.*`. O ciclo já identificado como
pós-F4 aparece em seis ocorrências (frames 29, 37, 55, 62, 69, 76), cada uma
com 75 back-edges; em todas a última passagem troca RDX de `0x140300802` para
`0x1403F7E4F`, e RSP é constante por ocorrência. O fluxo então passa pelo frame
81 e alcança regiões seguintes antes do término reportado. Não há evidência de
que esses ciclos pós-F4 estejam travados.

### Conteúdo do trecho de 4.8M: SGM, loops e frames depth 4

- **SGM:** dois saltos alcançam `0x142E7CE6F`: step `591340` de
  `0x142D444D0` e step `629370` de `0x00000001432350B6` via `R10`. Não apareceu uma
  terceira entrada SGM nesse RKTRACE.
- **Loops com repeat >50:** a assinatura de 3 transferências citada acima é
  `x75` em seis contextos; a quarta assinatura é `x51` no frame 22, com ciclo
  `0x1403007C1 -> 0x1425BC0C0 -> 0x1425BFD0B -> 0x14030004BF ->
  0x142461EC8 -> 0x142465129`. No 52º `0x142465129`, o destino muda de
  `0x1403007C1` para `0x1403007DA`; o frame 22 depois retorna. Portanto o `x51`
  também tem saída observada. Foram **7 ocorrências de sequências >50** no
  collapse: seis x75 e uma x51.
- **Frames depth 4 reconstruídos no F4-skip:** frame 5
  (`0x142D52BE8 -> 0x142D4E7B3`) cobre 16.108 indices e fecha por RET; frame 10
  (`0x1400DAE64 -> 0x14005AA48`) cobre 4.163.163 indices e fica aberto no fim.
  Este segundo frame longo está pós-F4; o F4 original foi ignorado e não aparece
  na tabela depth 4 desse collapse. No capture sem skip `canonical-three-2m`, o
  F4 real começou no idx 591303 e permaneceu aberto ao cap, com ao menos
  1.406.939 indices observados.

Relatórios correspondentes: `frame4-skip-10m.summary.txt`, `.frames.csv`,
`.events.csv` em `out/2mi-artifacts/callstack/`.

O capture interno sem skip F4, cap 2.2M, permanece incompleto e separado:
o log contém 287 `FAULT_ENTRY` no RIP `0x142DA1382`, com `trapno=14 err=5` e
`si_addr` contíguos de `0xFFFFF80010173517` a `0xFFFFF80010173635`, mas sem
`TRACE_EVENT_LIMIT` ou terminal. Esse artefato fica em
`out/2mi-artifacts/f4-inner-loops-22m/` como prefixo incompleto.

**Comparação no-step nova:** `frame4-skip-10m/nostep.log` percorre o mesmo RIP
`0x142DA1382` 4.777 vezes, com `si_addr` byte-contíguo de
`0xFFFFF80010173517` a `0xFFFFF800101747BF`, e retorna C365 sem crash. O VA está
no range da imagem NT (`base=0xFFFFF80010000000`, RVA `0x173517..0x1747BF`). O
RVA cai em `.edata` do PE selecionado (`RVA 0x16B000`, file offset `0x16B000`);
os bytes começam `AlpcCreateSecuri...`, e a leitura final observada em
`0x1747BF` é `00`. O disassembly nesse RIP é `cmpb $0,(%r11); sete r12b`. Logo,
os 4.777 faults no-step seguem byte a byte pela área `.edata`; isso é compatível
com um parser/varredura de zero bytes no conteúdo de exports, não com o mesmo
endereço preso. A finalidade exata do percurso ainda não está estabelecida.
Como a mesma sequência aparece no-step e termina limpo em C365, não é evidência
de leak do tracer. O capture 10M com F4 ignorado não examina esse callee interno.

Os três pairs internos canônicos e os testes de frame acima não tiveram crash
nem perda. O no-step de referência continua sendo C365 sem crash; nos runs que
atingiram limite, C365 continua sendo resultado do harness no cap.

Próximos passos:

1. Mapear o contrato de leitura guest da `.edata` do NT em
   `0xFFFFF80010173517..0xFFFFF800101747BF`: o mesmo byte-scan falha via guest
   page fault em cada acesso no-step e stepped, mas faz progresso e termina.
   Depois identificar o consumidor da flag `R12B`/saída desse scan.
2. Tratar o ciclo `0x140300802..` apenas como fluxo pós-F4; não usá-lo para
   descrever o corpo F4. Em 10M as seis ocorrências completaram o ciclo de 75
   voltas e o fluxo seguiu ao frame 81.
3. Manter F17/F22 documentados como pairs locais mecanicamente validados. Não
   gerar pseudo-C novo para F4/F5/F17; os pseudos históricos continuam sendo
   apenas navegação (F5/F17 históricos são outros alvos).
4. Usar o reducer leve existente dos frames 22/36 em
   `out/2mi-artifacts/reducer-lite/canonical-three-2m-last-blocks-lite/` se
   surgir uma pergunta concreta sobre os loop-carries/consumers do tail.

O reducer full dos frames `22,36` bateu OOM em 86.72%; o retry estrutural
(`recovery_level=none`) foi concluído, conforme métricas da seção seguinte. O
count-only antigo foi encerrado por solicitação.

## Capture canônico 2M e análise dos blocos finais

O log antigo `fix-sep-skip3-2m.log` confirmou os parâmetros, mas o RKTRACE
referenciado por ele estava ausente; por isso foi feito um capture novo. Run:
`GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image`,
`LWK_TRACE_FROM_ENTRY=1`, `LWK_TRACE_MAX_STEPS=2000000`, somente os três pairs
canônicos frame14/frame5/.riot1. O no-step de referência foi reutilizado do
mesmo build/image (`out/2mi-artifacts/boundary-test-1m/loop-boundary-1m-nostep.log`, C365,
`crashed=0`).

Capture novo: `out/2mi-artifacts/capture/canonical-three-2m.rktrace` (RKTRACE V2). Resultado
stepped: cap `events=2000000`, `steps_captured=1998034`, tail RIP
`0x142DA0109`, C365 do harness no cap, `crashed=0`, `trace_lost=0`; os três
pairs tiveram entry/exit balanceados, counters `in_region_trap_trace=0`,
`in_region_guest_db=0`, `rearm_trap=3`, `rearm_same_rip=0`.

Outputs gerados:

```text
callstack: out/2mi-artifacts/callstack/canonical-three-2m.*
semantics: out/2mi-artifacts/semantics/canonical-three-2m-semantic/semantic_events.jsonl
reducer:   out/2mi-artifacts/reducer-lite/canonical-three-2m-last-blocks-lite/
```

Callstack: `17100` eventos de controle, `37` frames, `7631` blocos. Os últimos
blocos estão no frame ativo 22 (`D2F8D2 -> D26F33`, start idx 1030045, aberto no
fim). O último frame filho fechado é o frame 36 (`D62ABA -> CB66EA`, idx
1951318..1959842). Os blocos finais 7628–7630 são `D3F932 -> D3F956`,
`301B3CE -> 301B4FA` e `301B516 -> 301B5E3`; a última transferência vai de
`0x14301B5E3` para `0x142D9EC66`. O semantic block reducer foi iniciado para os
frames `22,36`, sem importar macro-catalogue de um Trace64 diferente.

Reducer full inicial (`recovery_level=full`) em
`out/2mi-artifacts/reducer-full-oom/canonical-three-2m-last-blocks/` foi morto pelo OOM killer em
86,72% do `local_worklist` (RSS ~3,4GB). Retry concluído em
`out/2mi-artifacts/reducer-lite/canonical-three-2m-last-blocks-lite/` com `--recovery-level none --no-macros`,
reutilizando o row spool; produz pseudo-C + MemorySSA dos frames, sem os passes
avançados de canonicalização/fingerprinting. Métricas principais:

```text
frame 22: 849,598 instructions observadas; 174,428 rows baixadas (676,263 de
          repeats omitidas); 2,889 dynamic blocks; 85,468 SemNodes alcançáveis;
          22,852 memdefs locais e 29,089 uses de memória.
frame 36: 8,524 instructions; 2,167 rows; 136 dynamic blocks; 1,660 SemNodes;
          463 memdefs locais e 684 uses.
```

O frame 22 tem 15 regiões de repetição estrutural; a maior contagem é x29
(corpos de 2,231 instructions, dois intervalos). A última região começa em
idx 1,962,276 e repete o corpo de 2,231 instructions 17 vezes; a ocorrência
final está truncada pelo cap 2M. `verification=STRUCTURAL_ONLY`: isto descreve
repetição observada, não prova equivalência semântica entre iterações. Pseudo-C
e census em `out/2mi-artifacts/reducer-lite/canonical-three-2m-last-blocks-lite/functions/` e
`metrics/frame_census.json`.

### Prelude e hipótese de thread/timeout

No primeiro capture 30M, até `idx=712269` há 3,809 eventos de controle e 863
RIPs de transferência distintos; os sites mais visitados tiveram x63/x62 hits,
sem um ciclo de milhões de records nesse prefixo. O primeiro corredor grande
surge depois, como descrito em `docs/skipped_loops.md`.

O PE importa estaticamente `KeInitializeTimer`, `KeSetTimer`, `IoQueueWorkItem`,
`ExInitializeRundownProtection` e `ExWaitForRundownProtectionRelease`, mas não
há dispatches observados para as guest VAs de timer/work-item nos logs 30M/10M;
o inventário dinâmico de stubs (8 nomes) também não inclui essas APIs. Não há
evidência nesses traces de helper thread/timeout/heartbeat ativo; isso não
descarta um caminho não executado ou resolução dinâmica.

### Copy/mixer que prepara os bytes

No 30M, `0x142D33E6B` chama `0x142CBD310` 3,107 vezes. Uma ocorrência em
idx 13,033,665 tem `RSP=0x6000007FCB30`, `RCX=0x6000007FCBB0` (`RSP+0x80`),
`RDX=0x400`, `R8=0x6000007FD180`; a seguinte usa `RAX=0x140001400` enquanto
mantém o mesmo scratch/contexto. Antes disso, `0x142D32370` copia 512 words
(1KiB) de `.text` começando em `0x140001000` para a scratch `RSP+0x80`.

Disassembly de `CBD310` mostra que ele usa `RCX` como origem e `RDX` como tamanho,
acrescenta os bytes ao buffer no contexto `R8+0x100`, com contador/capacidade em
`+0x200` e total em `+0x210`, e chama `CBCDAB` para processar chunks. Logo o
byte-copy observado alimenta um buffer/mixer com bytes do próprio `.text`; não
é evidência de cópia de string de usuário. O algoritmo/finalidade do mixer
continua hipótese, não fato. A rotina genérica `0x142CBD300` (`dest=RCX`,
`src=RDX`, `len=R8`, `rep movsb`) não teve chamada dinâmica encontrada nessa
captura.

---

## Deep Frame Search implementado (2026-10-10)

Ferramenta de descoberta de arvore de frames sem RKTRACE. Contrato corrigido em
`docs/deep_frame_search.md` (as 20 correcoes do desenho original). Gated por
`LWK_DEEPSEARCH=1`; quando ligada, os `LWK_TRACE_IGNORE_PAIRS` sao desativados e
nenhum RKTRACE e escrito.

### Evidencia M0 (FACT) — `tests/test_deep_probe_engine.c`

`./build/test_deep_probe_engine` PASS. Prova o mecanismo corrigido:

```text
loop_head: HWBP counting-only (sample_period=0, sem O_ASYNC/signal)
loop_exit: HWBP wake (sample_period=1, O_ASYNC, 1 SIGRT), le head_counter_fd
rounds = 1, 2, 10, 202, 1000000
  head_count == rounds, exit_signals == 1, unexpected == 0, traps_inside == 0
recursao depth=8: 8 return_hits, 8 RSPs distintos no mesmo return_rip
```

Isso valida as correcoes 1 (counting-only), 2 (ler o fd do head), 3 (iteracao =
execucao do head), 6 (identidade por RSP exato) e 16 (contagem em 1M).

### Evidencia M1/M2 (OBS) — driver

`GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image
 LWK_TRACE_FROM_ENTRY=1 LWK_DEEPSEARCH=1 LWK_DEEPSEARCH_STEP_DEPTH=3
 LWK_DEEPSEARCH_MAX_STEPS=800000 LWK_TRACE_MAX_STEPS=3000000`

```text
[DEEP_SUMMARY] nodes=93 max_depth=4 steps_stepped=643516 ... done=1 sp=4
[DEEP_NODE] sid=44 parent=43 depth=4 callsite=0x142D3A8FB
            entry=0x142D0C4C1 return=0x142D3A900
            status=RETURNED confidence=RUN_RETURN_CONFIRMED
```

O frame 4 conhecido (`0x142D3A8FB -> 0x142D0C4C1`) e descoberto em STEP,
elidido em RUN com HWBP de retorno e confirmado. `terminal=C0000365` (mesmo
terminal do no-step), `crashed=0`, `trace_records=0`, `events_lost=0`.

### Aprofundar o frame 4 (FACT/OBS)

A fronteira host dos stubs foi resolvida: a execucao host de bindings de import
(`GUEST_API_TRACE_MODE ... domain=HOST tf=OFF`) agora e transparente para a
Deep Search (retires host ignorados; STEP ressincroniza ao voltar ao guest).
Isso destrava o aprofundamento.

```text
STEP_DEPTH=4  -> descobre F5 (0x142D0B0D8 -> 0x142D4A00F, sid=47)
STEP_DEPTH=5  -> descobre o frame14 A/B como nos estaveis:
  sid=61 callsite=0x142D4AFA9 entry=0x142CB66EA visits=63 returns=63
  sid=62 callsite=0x142D4AFF2 entry=0x142D0AD98 visits=63 returns=63
                 rsp_mismatches=63
[DEEP_SUMMARY] nodes=62 max_depth=6 steps_stepped=607744 wall_ms=40648
               done=0 trace_records=0 unexpected=0
```

Os 63 visitantes do Head-A batem com `docs/project_findings.md`
("63 execucoes do Head-A"). O run acima foi limitado por
`LWK_TRACE_MAX_STEPS=2500000`, por isso `done=0`; o objetivo estrutural
(aprofundar o frame 4 ate o frame14) foi alcancado.

### Limitacoes observadas (HYPO)

- `return_rsp_mismatch` no lado B do frame14 (`0x142D4AFF2 -> 0x142D0AD98`,
  63/63 ocorrencias) com delta constante `0x230`: tail-dispatch/jmp sem
  restaurar RSP. O frame e fechado e o contador `rsp_mismatches` fica no
  `[DEEP_NODE]`; a identidade estrita nao fecha esse lado.
- Contagem de loop M3a (`[DEEP_LOOP]` por HWBP counting-only) ainda nao
  disparou no target: o F5 fica em STEP e o frame14 aparece como chamadas
  repetidas (63 A + 63 B), nao como um unico loop single-latch detectado.
  Validada no standalone (`tests/test_deep_probe_engine.c`, 1M exato).
- M3b/M3c (nested/multi-exit) e M4 (folding completo de trampolins) parciais.
- Replay nativo (`LWK_DEEPSEARCH_REPLAY`) ainda nao classifica
  `NATIVE_CONFIRMED`/`STEP_ONLY`.

### Uso

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_DEEPSEARCH=1 LWK_DEEPSEARCH_STEP_DEPTH=3 \
LWK_DEEPSEARCH_MAX_STEPS=800000 LWK_TRACE_MAX_STEPS=3000000 \
./build/test_target_driver_entry_experimental 2> /tmp/deep-f4.log
/root/.pyenv/versions/3.10.14/bin/python3.10 \
  lwk-tools/deep_search_report.py /tmp/deep-f4.log --out /tmp/deep-f4
```

Artefatos: `/tmp/opencode/deep-f4.log`, `/tmp/opencode/deep-sd4.log`,
`/tmp/opencode/deep-sd5b.log`, `/tmp/opencode/deep-smoke2.log`,
`/tmp/opencode/regress-1m.log`.

Config para aprofundar ate o frame14 (limitado por tempo):

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_DEEPSEARCH=1 LWK_DEEPSEARCH_STEP_DEPTH=5 \
LWK_DEEPSEARCH_MAX_STEPS=1500000 LWK_TRACE_MAX_STEPS=2500000 \
./build/test_target_driver_entry_experimental 2> /tmp/deep-sd5.log
```

## Gap do C365 via REA (2026-10-11)

Direcao atual: nao gerar mais RKTRACE; usar a investigacao existente e mandar o
REA (Ghidra estatico) analisar a lacuna do C365.

Target: `data/drivers/target_driver.sys` (`vgk.sys`), ImageBase `0x140000000`,
sha256 `04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`.
Provider REA: Ghidra `12.1.4` (Hopper e IDA **indisponiveis**: Hopper launcher
ausente; `REA_IDA_MCP_CONFIG` nao configurado).

FATO (bytes x runtime): as RVAs do fluxo C365 tem bytes x86-64 validos que batem
exatamente com o disassembly do runtime:

```text
0x14061AF15  .grfn1  48 8b 84 24 98 00 00 00  = mov rax,[rsp+0x98]   (leitura de retorno)
0x1419B60D3  .grfn1  4c 89 10                 = mov [rax],r10        (ultima escrita registrada)
0x1400DF0CF  .stub0  48 89 45 88              = mov [rbp-0x78],rax   (log; R9=C365)
```

FATO (lacuna estatica): essas RVAs estao **fora de qualquer funcao analisada**:

```text
resolve_containing_procedure 0x14061AF15 -> not_in_procedure
resolve_containing_procedure 0x1419B60D3 -> not_in_procedure
resolve_containing_procedure 0x14061AD3B -> not_in_procedure (entry do callsite 0x14022F833)
resolve_containing_procedure 0x142D4A00F -> not_in_procedure (F5, deep search)
resolve_containing_procedure 0x142CB66EA -> not_in_procedure (frame14 A)
resolve_containing_procedure 0x142DBE18D -> not_in_procedure (trampolim .riot1)
xrefs 0x14061AF15 -> []   xrefs 0x1419B60D3 -> []
inspect_native_instruction 0x14061AF15/0x1419B60D3/... -> status=undecodable
```

FATO (secoes): `.grfn1` (43.0 MB) e `.riot1` (6.4 MB) sao `CODE|EXEC|READ`
(chars `0x60300060`), mas o Ghidra so analisou **212** funcoes em `.grfn1` e
**5** em `.riot1` (de 1357 no total; `.text`=758, `.stub0`=342). As zonas do
C365/frame14 caem em vazios de ~7-11 MB entre funcoes. Nao ha caminho estatico
para elas: sao alcancadas apenas por dispatch computado do VM.

Leitura: a **lacuna do semantic stream** (escrita em `[rsp+0x98]` sem store
correspondente) e a **lacuna estatica** (Ghidra nao decodifica o handler)
coincidem: ambas sao o codigo virtualizado/dispatch-computado do driver. O
`.stub0` FUN_1400df087 (0xDF0CF) e analisado, mas e um wrapper de
`KUSER_SHARED_DATA+0x14` (timestamp) + `ZwWriteFile`; `R9=C365` ali e argumento
de log, consistente com a conclusao anterior (nao e o writer).

Consequencia: o REA, como esta, **nao decompoe o gap** porque o Ghidra nao cria
code units em `.grfn1`/`.riot1`. Para o REA analisar o gap, e preciso semear os
entrypoints observados no runtime (callsites/entradas ja levantados) num
disassembly do Ghidra (headless script) e reabrir via `analysis-database`.

### REA nao aceita project semeado (FATO, 2026-10-11)

O REA instala em `/root/.nvm/versions/node/v24.21.0/lib/node_modules/rea-agents`.
O provider Ghidra do REA roda:

```text
analyzeHeadless <proj> rea-project -import <snapshot>.sys -readOnly -deleteProject
  -postScript .../rea-agents/bridge/ghidra/ReaGhidraBridge.java <session>.json
```

Ou seja: bridge proprio, `-readOnly`, sem post-script do usuario, e o project e
descartado. `analysis-database` no REA so significa **`.hop` do Hopper**
(`dist/application/BinaryTargetResolver.js:48`); Hopper esta indisponivel neste
host. Portanto **nao ha como reabrir um project do Ghidra semeado dentro do
REA**. A alternativa valida e rodar o **mesmo motor Ghidra** headless.

### Seed de Ghidra headless (OBS, 2026-10-11)

Script `SeedDisasm.java` (em `/tmp/opencode/ghidra-scripts/`) + 194 enderecos
observados no runtime (`/tmp/opencode/rea-seeds.txt`, extraidos do
`deep-sd5b.log` + fluxo C365 + loop sites):

```text
analyzeHeadless /tmp/opencode/rea-seed-proj vgk \
  -import data/drivers/target_driver.sys \
  -scriptPath /tmp/opencode/ghidra-scripts \
  -postScript SeedDisasm.java /tmp/opencode/rea-seeds.txt /tmp/opencode/rea-seed-out.txt
```

Resultado: auto-analysis ~69s; **187 funcoes criadas**, 194 descompiladas;
256.584 bytes de codigo novos analisados (stub0=2, grfn1=4, riot1=188).
Saidas: `/tmp/opencode/rea-seed-out.txt` (4,9 MB), project em
`/tmp/opencode/rea-seed-proj/vgk.gpr`.

Leitura do gap (FATO/OBS):

- O codigo e **virtualizado + MBA-obfuscado**. Trampolins de 2 bytes:
  `FUN_142d4a00f` (F5) = `p = FUN_142d07aca(); (*p)();`;
  `FUN_142d0c4c1` (frame4) = `(*(code*)&UNK_142d3bff7)()`;
  `FUN_142d0ad98` (frame14 B) = `(*(code*)&UNK_142d53bae)()`.
- `FUN_142d07aca` (resolvedor) tem pcode invalido e branches irrecuperaveis;
  os bytes sao `eb ff` + `f0 48 8d 05 ...` + `48 8d 80 ...` + `ff e0`
  (calc de alvo + `jmp rax`).
- A funcao do C365 `FUN_14061ad3b` (contem `0x14061AF15`) tem **4167 bytes, 66
  parametros**, `UNRECOVERED_JUMPTABLE`, e corpo em MBA puro
  (`~(... & ...) * 2 + ...`). Nao ha semantica limpa a extrair.
- **FATO notavel:** o entry guest `0x142cbe13c` faz, a nivel de byte
  (`85 c0 / 3d 49 4e 49 d4`), `test eax,eax; je ret; cmp eax,0xD4494E49; je ret;
  ... jmp VM`. O proprio driver usa **`0xD4494E49` como sentinela** no dispatch.

Conclusao: a lacuna do C365 (e do frame14) e um **interpreter virtualizado**;
nem a analise automatica (Ghidra/REA) nem o seed produzem logica legivel. O
proximo ganho estatico exigiria recuperar o handler/dispatch table do VM
(threading dos trampolins), nao decompilar uma funcao. O caminho runtime
(semantic stream) permanece o unico com valores concretos; sem gerar novos
traces, o gap fica explicitamente classificado como MODEL GAP de VM.

## MBA rewriter Ghidra->rule bank (2026-10-11)

Direcao: usar o rule bank da anti-MBA para limpar o pseudocodigo do Ghidra
(sem RKTRACE novo). Ferramenta: `lwk-tools/mba_rewrite.py` (protótipo, parse do
C do Ghidra + regras algébricas + normalizador linear + partição).

Regras (todas ALGEBRAIC_PROVEN, sem trace):
  - De Morgan (cost-directed), XNOR, absorção, fator comum
  - MBA linear: 3x + 2~x -> x - 2 ; k*x + k*~x -> -k ; ~x = -x-1
  - partição de indicadores: XNOR(a,b)+(a&~b)+(b&~a) = ~0 ; XNOR+(a^b) = ~0
  - XOR cancel: (a^b)^b -> a ; X^( (S^X) ^ (X^X) ) -> S
  - (a|b)^(a&b) -> a^b ; a&(a^b) -> a&~b ; (a&~b)|(~a&b) -> a^b
  - rotate idiom -> ROL/ROR ; x-(x&y) -> x&~y ; x+x -> x<<1
  - MODINV/FNV factoring (portado de semantic_block_reducer.py: _fnv_small_multiplier,
    _modinv_coefficient_form) e return-opaque (condicao de `if` constante)

Resultado (Ghidra seed-all, 195 funcoes): tokens 253195 -> 222708 (+12.04%),
8s (apos memoizar o fold; antes >180s por explosao exponencial).
Frames do reducer:
  frame36 (0x142CB66EA): 4162 -> 4040
  frame22 (0x142D26F33): 254507 -> 233762 (-20745, ~8.2%)
  v_161: 52 tok -> 1  => 0xddbf65ab090538c5  (= -0x22409A54F6FAC73B; partição XNOR)

Limitacoes: é pós-processador do C (nao dentro do microcode como o D810/IDA);
~19% das linhas nao parseiam; MODINV/FNV factoring quase nao muda tokens (ganho
semantico). D810 é IDA-only; nao ha drop-in para Ghidra.

## Fix do round-trip vgkbootstatus.dat "pvpv" (2026-10-11)

Contexto: o driver (`vgk_verify_boot_status`) le `\??\C:\Windows\vgkbootstatus.dat`
1 byte e verifica um magic (RE: DWORD 'BGKV'=0x564B4742; arquivo observado começa
"pvpv"). O modelo LWK tinha gambiarras: `PERSISTENCE BRIDGE` (ecoava o log 0x1004
como bootstatus) e default fabricado de 52 bytes `[0]=0x2c`; e `ZwReadFile`/
`ZwWriteFile` ignoravam `ByteOffset` (write so anexava).

Correcao (`src/nt/file_stubs.c`):
- `fs_read_data`/`fs_write_data` agora honram `ByteOffset` (guest->host via
  `fs_resolve_byte_offset`); write em offset sobrescreve, read em offset le dali.
- removido o `PERSISTENCE BRIDGE` e o default 0x2c; read de handle desconhecido
  retorna 0 bytes.
- ao criar `vgkbootstatus`, pre-seeda a assinatura saudavel "pvpv" (modela o
  vgk_boot.sys que o LWK nao executa); overridable por `LWK_BOOTSTATUS_HEX`.

FATO: apos o fix, `ZwReadFile handle=0x1008 len=1 actual=1 hex=70` ('p');
antes retornava o 0x2c fabricado.

Verificacao antes/depois (cap 1M, `LWK_TRACE_FROM_ENTRY=1`):
  /tmp/opencode/c365-pvpv-before.rktrace (999968 rec, 43.6 MB)
  /tmp/opencode/c365-pvpv-after.rktrace  (999968 rec, 43.6 MB)
  compare_traces.py -> status=EXACT_MATCH, realignments=0.
  (compare_traces compara RIP+opcode, ou seja fluxo de controle.)

Conclusao: a correcao do pvpv e **data-only** (nao muda o fluxo). `driver_status`
continua `0xC0000365` nos dois lados -> confirma que o conteudo do bootstatus
**nao e o gate** do C365. `ctest` 100% (11/11).

LIMITACAO (NOTA para o futuro): modela-se so a assinatura "pvpv"; o vgk_boot.sys
real escreve um registro estruturado depois dela (`archive/docs/re_code_analysis.md`
4.3). `FS_FILE`/`FS_HANDLE` ainda nao modelam section objects, EOF/cache, nem
`FILE_OBJECT` completo (`archive/docs/STATE_SNAPSHOT.md` item 3).

## VM .grfn1: handler do evento E0000050 (2026-10-11)

Objetivo: localizar o handler do VM `.grfn1` que produz o `E0000050`
(`VGK_EVT_DRIVER_INIT_FAILURE`). Sem RKTRACE novo; reuso do seed do Ghidra
(`/tmp/opencode/rea-seed-proj2`) + traces existentes.

FATO (estatico): o imediato literal `0xE0000050` aparece **1x** em todo o
binario, em `0x140e687cf`, dentro de aritmetica MBA (`be ffffffff` +
`48 81 c6 50 00 00 e0` + `imul`) no handler `FUN_140e65b6a` (0x140e65b6a,
prologo `push r15..rbx; sub rsp,0x3a0`). `0xE000006B` idem 1x em
`0x141e0539b` (`mov edx,0xE000006B`) em `FUN_141def629`.

FATO (runtime): **o literal e codigo morto**. Nenhum trace capturado executa
`0x140e65b6a` nem `0x140e687cf` (busca do qword em todos os `.rktrace`).

FATO (runtime): o log real do evento `E0000050` ocorre em guest rip
`0x14018ad30` (`.grfn1`), chamando guest API `0xFFFFF800107344F0` com
`rcx=0x1004` (handle do log), `rdx=[rsp+0x190]=0xE0000050`,
`r8=0x1400A3848`, `r9=[rsp+0xc0]=0xC0000365`. Ver
`/tmp/opencode/ctx-14018ad30.out` (seq=4800071 em `frame4-skip.rktrace`).
Os dois valores sao carregados em `0x14018acec` (rdx) e `0x14018ace4` (r9).

FATO (runtime): `0xE0000050` esta no **arquivo de registradores do VM** em
`0x6000007fd9a0` (rsp do report `0x6000007fd810` + 0x190). O handler de opcode
executado imediatamente antes entra em `0x1413a0ca4` (prologo
`push r15..rbx; sub rsp,0x470`) via dispatcher `0x142364d6e` (`pop r14;
pop r15; jmp rcx`, op `ff e1`), vindo do handler `0x142364xxx`. Em
`0x1413a244e` (`mov rax,[rsp+rax+0x4b0]`, indice `[rsp+0x1d0]=0x130`) ele le
o slot `[rsp+0x130+0x4b0]=0x6000007fd9a0` = `0xE0000050` e o passa adiante.
Ver `/tmp/opencode/win-ad30.out` e `/tmp/opencode/two.out`.

FATO: o bloco de report inicia em `0x14018ac65` (`sub rsp,0x60`), disparado por
`jmp rax` do handler (`0x1413a39e4`). O canonical `0x14018ad36` e so o retorno
desse `call [0x1400a3090]`.

INFERENCE: o handler `0x1413a0ca4` faz **move/copia** do slot do reg-file; ele
nao e o escritor original de `0x6000007fd9a0`. O produtor real e um handler VM
anterior que grava esse slot; achar isso exige decodificar a ISA/bytecode do VM
(sem memoria no RKTRACE; nao ha `semantic_events` cobrindo a janela).

Artifacts: `/tmp/opencode/handler-1413a0ca4-out.txt` (handler, MBA rewriter:
tokens 2637->2287), `/tmp/opencode/handler-e65b6a-out.txt` (literal morto),
`/tmp/opencode/report-14018ac65-out.txt`, `/tmp/opencode/ctx-14018ad30.out`,
`/tmp/opencode/win-ad30.out`, `/tmp/opencode/two.out`,
`out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace`.

Limites: `.grfn1` e um interpretador VM; os "handlers" da tabela
`0x1402FFD35` (892) sao estagios de dispatch e as implementacoes reais sao
sub-funcoes (`0x1413a0ca4`, `0x140e65b6a`) encadeadas por `jmp rcx`/`jmp rax`.

### Verificacao por HWBP do E0000050 (2026-10-11, corrige conclusao so-trace)

Correcao de metodo: ausencia no `.rktrace` nao prova nao-execucao — blocos
grandes rodam nativos e o trace pula RIPs. Verificado com o HWBP de execucao
`LWK_EXEC_PROBE_RIP` (perf HW_BREAKPOINT_X, dispara mesmo fora do single-step).

FATO (HWBP): `LWK_EXEC_PROBE_RIP=0x140e687cf,...` -> `[EXEC_PROBE_TOTAL]
hits=0 completed=0 count=5`, `driver_status=0xC0000365`, `steps=4211147`. O
literal `0x140e687cf` **nao executa** (agora provado por HWBP, nao so trace).
Validacao do probe: `LWK_EXEC_PROBE_RIP=0x1413a0ca4,0x14018ac65,0x14018ad30`
-> hits=3 nos steps 4204063 / 4206553 / 4206583 (o ultimo com
`rdx=E0000050 r9=C0000365 rcx=0x1004`). Logs: `/tmp/opencode/probe-e687cf.log`,
`/tmp/opencode/probe-known.log`.

FATO (provenance por HW watch de escrita, `LWK_SLOT_WATCH_EA`, loga
`[STACK_STORE] dst_ea/dst_old/dst_new/rip`): o `E0000050` do log e um
**registrador virtual do VM** espalhado pelas spills do frame. Cadeia dos
escritores do slot:
  1. log le `[rsp+0x190]` = slot `0x6000007FD9A0`.
  2. 1o writer de `E0000050` nesse slot: `rip=0x142363FCB`
     (`mov %rdx,(%r10,%rcx,1)`), `rdx<-[rsp+0x298]`; step 4203105.
  3. `[rsp+0x298]`=`0x7FD618` escrito em `rip=0x142360684`
     (`mov %rax,0x298(%rsp)`), `rax<-mem[0x7FD988]` via
     `mov 0x1(%rax,%rdx,1),%rax` em `0x14236067F`; step 4199518.
  4. `0x7FD988` escrito em `rip=0x1401726A2` (`mov %rdx,0x118(%rsp)`, rdx ja
     `E0000050`); step 4199118.
  5. primeira aparicao de `E0000050` num GPR: seq=4763535 `rip=0x14061AF2D`
     (`mov %rax,[rsp+0x38]` -> rax), no handler `FUN_14061ad3b` (o mesmo do
     "gap do C365", 4167 bytes, MBA puro).

INFERENCE: nao existe materializacao por literal unico; `E0000050` (e
`C0000365`) nao tem imediato vivo no binario (buscas `E0000050`=1x morto,
`C0000365`=0x). O valor e produzido/transportado pela ISA do VM via o
reg-file/stack em `0x6000007Fxxxx`. Achar o ponto exato de materializacao
exige decodificar a ISA do VM (a cadeia de spills e longa). Aplicado em
`0x14061AD3B` (onde o valor entra em GPR pela primeira vez no trace).

Artifacts: `/tmp/opencode/probe-e687cf.log`, `/tmp/opencode/probe-known.log`,
`/tmp/opencode/slot-watch-9a0.log` (slot do log), `/tmp/opencode/slot-watch-7FD618.log`,
`/tmp/opencode/slot-watch-7FD988.log`, `/tmp/opencode/ctx-142360684.out`,
`/tmp/opencode/val-first-e50.out`. Env: `LWK_EXEC_PROBE_RIP`,
`LWK_SLOT_WATCH_EA`.

### Handler 0x14061AD3B via Ghidra+MBA (2026-10-11)

Alvo escolhido: o handler onde `E0000050` entra em GPR pela primeira vez no
trace. Decompilado (seed Ghidra, 4167 bytes) + `lwk-tools/mba_rewrite.py`
(678->606 tokens; De Morgan/fator comum/ROL). Assinatura: 66 parametros,
corpo em MBA puro com enderecamento indireto `&stack0x480 + (uint)(iVar24 * const)`
(iVar24=(int)unaff_R14), laco `do{}` com `UNRECOVERED_JUMPTABLE`.

FATO (trace, frame4-skip): entrada em `0x14061ad3b` seq 4763419 (rsp=0x7fd670),
vindo de `0x14022f833`. Em `0x14061af15` le `[rsp+0x98]=C0000365`
(`mov rax,[rsp+0x98]`), e em `0x14061af28` le `[rsp+0x38]=E0000050`
(`mov rax,[rsp+0x38]`); grava ambos em slots do VM reg-file via ponteiros
computados (`mov [rcx],rax`).

INFERENCE: `FUN_14061ad3b` e o **assembly/log-argument handler** do VM: ele
recebe o status (`[rsp+0x98]`) e o event id (`[rsp+0x38]`) ja prontos no
reg-file e os rearranja para o log. Nao e o ponto de materializacao; nem ha
literal `E0000050` no corpo.

FATO (tentativas): watch de escrita em `0x6000007FD6A8` ([rsp+0x38]) no run
default nao registra store de `E0000050` -> o caminho do frame4-skip
(diferente por causa dos loop-skips) nao e identico ao default neste ponto.

Leitura: a materializacao de `E0000050`/`C0000365` e decodificada pela ISA do
VM para a area de trabalho em `0x6000007Fxxxx` (constantes nao sao literais
vivos). Fechar isso exige rastrear o reg-file inteiro (semantica de memoria),
nao um unico handler.

Artifacts: `/tmp/opencode/slot-watch-7FD6A8.log`, `/tmp/opencode/seq-4763535.out`,
`/tmp/opencode/rea-seed-all-out.txt` (FUN_14061ad3b linhas 1378-1841).

## Janela E0000050 por 2 jmp pairs (2026-10-11)

Objetivo: trace <=1M contendo a janela do E0000050 (writer -> report -> log),
salto do resto via `LWK_TRACE_IGNORE_PAIRS`.

FATO (mecanica dos pares): o par so dispara se o `start` for um RIP
single-stepped. O callsite `0x14022F833` e um call host-bound (guest API) ->
nao e single-stepped -> nunca dispara. Start num `push` (`0x142CBE13C`) nao
dispara; start num CALL (`0x142CBE151`) dispara. 0x14018AD30 (log) TAMBEM e
single-stepped (dispara como start de par).

FATO (cadeia fiel, exec probe no run default, sem skip):
  `0x1401726A2@42133 -> 0x142360684@42533 -> 0x142363FCB@46120`
  `-> 0x1413A0CA4@4204063 -> 0x14018AC65@4206553 -> 0x14018AD30@4206583`
  (`rdx=E0000050 r9=C0000365 rcx=0x1004`). `0x14061AD3B` NAO e atingido
  (hits=0) -> era artefato do caminho com loop-skip.

FATO (janela E0000050 no run front-skipped, winE): ocorrencia especifica do
E0000050 em seq 4158489..4165954:
  src-store 0x1401726A2 (rdx=E0000050 r9=C0000365) -> writer-read 0x142360684
  -> writer-store 0x142363FCB (rdx=E0000050) -> report-handler 0x1413A0CA4
  -> report-block 0x14018AC65 -> log 0x14018AD30.

FATO (JANELA PRONTA): `winF` com
  LWK_TRACE_IGNORE_PAIRS=0x142CBE151:0x1427A7518,0x14018AD30:0x142CBE164
  LWK_TRACE_MAX_STEPS=1000000
  -> `steps_captured=8958`, rktrace 398 KB, driver_status=0xC0000365.
  `0x1427A7518` e late-only (primeira execucao no run front-skipped).
  Contem: src-store 0x1401726A2 (seq 1496), writer-read 0x142360684 (1896),
  writer-store 0x142363FCB (5483), report-handler 0x1413A0CA4 (6441),
  report-block 0x14018AC65 (8931), pre-log 0x14018AD2B (8960,
  rdx=E0000050 r9=C0000365). E0000050 entra em rdx em seq 1468
  (`0x1401B40ED`, `mov rdx,[rsp+0x178]`=mem 0x7FDC48); C365 em seq 1467
  (`0x1401B40DD`, `mov r9,[rsp+0x168]`=mem 0x7FDC38).

Artifacts: `/tmp/opencode/winF.rktrace` (janela 8958 steps),
`/tmp/opencode/winF.log`, `/tmp/opencode/winE.rktrace` (referencia front-skip,
4.17M), `/tmp/opencode/winE-seqs.out`, `/tmp/opencode/winE-anchor.out`,
`/tmp/opencode/winC.rktrace` (report window 2526 steps),
`/tmp/opencode/winC.log`, `/tmp/opencode/probe-all.log`, `/tmp/opencode/probe-handler.log`.

### Provenance dentro da janela winF (2026-10-11)

`winF` (8958 steps) gerou semantica OK (`/tmp/opencode/winF-sem`, 8961 eventos).
Provenance:
- `E0000050` entra em `rdx` em idx 1468 (`0x1401B40ED`); fonte `mov rdx,[rsp+0x178]`
  = mem `0x7FDC48` -> `EXTERNAL_MEM_INPUT missing_bytes=8`.
- slot `0x7FDC48`: `EXTERNAL_MEM_INPUT` (nenhum store dentro da janela).
- `C0000365` em `r9` em idx 1467 (`0x1401B40DD`, `mov r9,[rsp+0x168]` = `0x7FDC38`).

FATO: o **write** de `0x7FDC48` esta *antes* do inicio da janela (0x1427A7518).
Janela semantica de `winE` [4153000..4166000] idem: so o READ de `0x7FDC48`
(idx 4158460), sem store. Recuo mais fundo em `winE` (4138000) falha no Triton
(`x8664Cpu::disassembly() Failed`) num trecho nao decodificavel do VM.

FATO (path-dependencia): o `LWK_SLOT_WATCH_EA=0x6000007FDC48` acha um writer em
`0x14061AF35` (dentro de `0x14061AD3B`, step 4170066), mas esse handler NAO e
executado no caminho fiel nem no caminho winF. Ou seja, o **caminho muda com a
instrumentacao** (single-step vs front-skip nativo vs slot-watch). Isso e
consistente com a sensibilidade ambiental ja observada.

Artifacts: `/tmp/opencode/winF-sem/`, `/tmp/opencode/winE-sem/`,
`/tmp/opencode/winF-*.chain.txt`, `/tmp/opencode/winE-*.chain.txt`,
`/tmp/opencode/slot-7FDC48.log`.

## PLANOS A/B: achar o produtor do E0000050 (2026-10-11)

### Estado atual (base para os dois planos)

FATO (cadeia fiel, exec probe no run default SEM skip):
`0x1401726A2@42133 -> 0x142360684@42533 -> 0x142363FCB@46120 ->
0x1413A0CA4@4204063 -> 0x14018AC65@4206553 -> 0x14018AD30@4206583`
(`rdx=E0000050 r9=C0000365 rcx=0x1004`). `0x14061AD3B` NAO e atingido no run
fiel -> era artefato do caminho com loop-skip.

FATO (janela pronta `winF`, 2 jmp pairs):
```
LWK_TRACE_IGNORE_PAIRS=0x142CBE151:0x1427A7518,0x14018AD30:0x142CBE164
LWK_TRACE_MAX_STEPS=1000000
```
-> `steps_captured=8958`, `/tmp/opencode/winF.rktrace` (398 KB). Contem
src-store `0x1401726A2` (seq 1496), writer-read `0x142360684` (1896),
writer-store `0x142363FCB` (5483), report-handler `0x1413A0CA4` (6441),
report-block `0x14018AC65` (8931), pre-log `0x14018AD2B` (8960).

FATO (dentro do winF): `E0000050` entra em `rdx` em idx 1468
(`0x1401B40ED`, `mov rdx,[rsp+0x178]` = mem `0x60000007FDC48`); `C0000365` em
`r9` em idx 1467 (`0x1401B40DD`, `mov r9,[rsp+0x168]` = `0x60000007FDC38`).
O WRITE de `0x7FDC48` e ANTERIOR ao inicio da janela.

BLOQUEIO (comum aos dois): o writer de `0x7FDC48` cai (a) numa regiao que
ficou NATIVA (front-skip) e (b) num trecho que o Triton nao decodifica
(`x8664Cpu::disassembly(): Failed to disassemble`). Por isso "chutar slots" e
fraco: cada instrumentacao desloca o caminho.

### PLANO A - HWBP Slot Watch (walk iterativo do valor) - TESTE RAPIDO

Ideia: usar um HW watchpoint de ESCRITA (`perf_event` `HW_BREAKPOINT_W`) que
**dispara mesmo em regiao nativa** (ao contrario de single-step/software watch).
Andar o valor para tras, um store por vez, ate achar a materializacao.

Por que funciona: o HWBP de escrita observa MEMORIA independente de TF/single-
step; atravessa as regioes nativas que quebraram o trace e o Triton.

Gap do harness (IMPLEMENTAR, `tests/test_target_driver_entry_experimental.c`):
- `install_tf_slot_watchpoint` (~linha 4174) ja faz `HW_BREAKPOINT_W`, MAS o
  `tf_slot_hwbp_handler` (~4632) tem
  `if ((slot_value & LWK_X86_EFLAGS_TF) == 0) return;` -> ignora valores sem TF.
- `LWK_SLOT_WATCH_EA` (`stack_store_probe`, ~4892) e SOFTWARE (per-step): so ve
  stores em regioes single-stepped (por isso nao viu o write no front nativo).
- ACAO: (1) relaxar o gate (reportar QUALQUER valor); (2) expor
  `LWK_HWWRITE_EA=<addr>` + opcional `LWK_HWWRITE_STEP=<n>` (armar tarde, pra
  pegar o write da iteracao certa). No hit, logar: `rip` do writer, valor, e
  todos os regs (o handler ja imprime `raw[REG_*]` / `b[REG_*]`).

Algoritmo (walk backward):
1. DETERMINISMO: rodar 3x com o mesmo input; confirmar que o endereco de
   interesse (ex. `0x60000007FDC48`) e estavel nas 3.
2. Armar o HWBP de escrita em `A` num passo ANTES do read (ex.
   `LWK_HWWRITE_STEP` ~inicio da iteracao do E0000050). Primeiro hit = writer
   (`rip=W`, valor `V`).
3. Do writer `W`, ler a FONTE do store: registrador-fonte (se
   `mov [mem],reg`) ou memoria-fonte (se load-modify). Novo `A'` = essa fonte.
4. Repetir. Fim: `A'` nao e memoria (imediato/decodificacao) -> o valor e
   materializado por codigo, nao por outro slot -> ir para Plano B; ou `A'`
   estabiliza (loop reescreve o mesmo valor) -> usar a contagem pra pular.
Validar cada passo com 2-3 execucoes (mesmo `W`?).

Env/comando:
```
LWK_HWWRITE_EA=0x60000007FDC48 [LWK_HWWRITE_STEP=<n>] \
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
./build/test_target_driver_entry_experimental > /tmp/opencode/hwwrite-48.log 2>&1
```
Artefatos: `/tmp/opencode/hwwrite-*.log`; comparar com o writer acha-do pelo
software (`0x14061AF35`, ver abaixo).

FATO anterior (indicio, mas path-dependente): `LWK_SLOT_WATCH_EA=0x6000007FDC48`
achou writer `0x14061AF35` (dentro de `0x14061AD3B`, step 4170066) - MAS esse
handler nao executa no run fiel nem no winF. O HWBP de escrita deve reaparecer
ou discordar; a discordancia e diagnostico de divergencia de caminho.

Riscos: o handler do HWBP pode rodar em contexto host-bind (tf=OFF) -
verificar; `HW_BREAKPOINT_W` tem 4 slots (DR0-DR3) - ok, 1 por vez.

### PLANO B - Deep Search + block reducer (lento, confiavel)

Ideia: (1) enumerar TODOS os loops gigantes por HWBP *counting-only* (Deep
Search), (2) montar o `LWK_TRACE_IGNORE_PAIRS` COMPLETO, (3) capturar um trace
pequeno e fiel FORA dos loops, (4) reter UMA iteracao do loop que contem o
E0000050, (5) so entao reducer + provenance (sem chute de slot).

Como: `LWK_DEEPSEARCH=1` (HWBP counting-only no loop head; ver
`docs/deep_frame_search.md`). Estado: M0-M2 e M3a IMPLEMENTADOS; M3b (loops
aninhados), M3c (multi-exit/irreduzivel) e M4 (folding de trampolins) PARCIAIS.
`[DEEP_NODE]` da frame (callsite/entry/return/visits); `[DEEP_LOOP]` da a
contagem exata de iteracoes do loop head.

Passos:
1. Enumeration: rodar em `LWK_DEEPSEARCH_STEP_DEPTH` crescente (ex. 3,4,5,6...)
   com `LWK_DEEPSEARCH_MAX_STEPS`; coletar `[DEEP_NODE]`/`[DEEP_LOOP]`
   (head, back-edge, count). Tool: `lwk-tools/deep_search_report.py`.
2. Montar os pares canonicos `head:back-edge` (unir aos 3 ja conhecidos em
   `docs/skipped_loops.md`: `0x142D4AFA9:0x142CCBBDA`,
   `0x142D40488:0x142D1A7DE`, `0x142DBE18D:0x142CC3D7B`).
3. Trace confiavel: rodar com o conjunto COMPLETO; medir steps.
4. VALIDAR FIDELIDADE: terminal + estrategia por frame batendo com o run fiel
   (CUIDADO: skip nativo tambem diverge - foi assim que `0x14061AD3B` apareceu;
   exigir que os RIPs-chave fieis apareçam).
5. UMA iteracao: usar a contagem do passo 1 para pular N-1 voltas e
   single-steppar a ultima (a que contem E0000050) - isolar a ocorrencia certa
   (as ocorrencias cedo do writer escrevem OUTROS valores, FACT).
6. Analise: `lwk-tools/semantic_block_reducer.py` (semantica de bloco /
   MemorySSA) + `lwk-tools/trace_provenance.py` (valor). NOTA `AGENTS.md`: o
   reducer NAO e a ferramenta primaria de proveniencia; usar para entender o
   BLOCO que materializa E0000050 e seus inputs, e provenance para o valor.

Limites conhecidos: `LWK_TRACE_IGNORE_PAIRS` **nao pula execucao** (so desliga
TF; ver `docs/skipped_loops.md`); loop com bilhoes de it. continua caro -> o
counting-only do Deep Search e o que permite pular sem custo.

### DECISAO
Teste rapido = **Plano A** (HWBP walk por `0x7FDC48`). Se fechar a
materializacao (ou provar que ela vem de imediato/decodificacao, nao de outro
slot), decidir por B. Se A for inconclusivo/divergente, executar **Plano B**
(Deep Search completo -> trace fiel de 1 iteracao -> reducer+provenance).

Artifacts atuais: `/tmp/opencode/winF.rktrace`, `/tmp/opencode/winF.log`,
`/tmp/opencode/winF-sem/`, `/tmp/opencode/winE.rktrace`,
`/tmp/opencode/winE-seqs.out`, `/tmp/opencode/winE-anchor.out`,
`/tmp/opencode/slot-7FDC48.log`, `/tmp/opencode/probe-all.log`,
`/tmp/opencode/probe-handler.log`.

## REA / obfuscacao: Boundary Map M1 (2026-10-10)

Proposta de design em `docs/rea_obfuscation_design.md` (passes A: boundary,
B: dispatch, C: DSE/MBA). Prototipo estatico do Pass A:
`lwk-tools/rea_boundary_scan.py` + teste `lwk-tools/tests/test_rea_boundary_scan.py`.

FACT (medido em `data/drivers/target_driver.sys`, base 0x140000000):
- `.grfn1`: 3064 CALLEE_FRAME + 12 STATE_FRAME; `.riot1`: 2037 + 8;
  `.stub0`: 0. Total 5121 regioes, 5104 pareadas com epilogo exato.
- Cobertura: 64/64 (100%) dos `start_rip` observados (union de 21
  `stack_frame_regions.json`) mapeiam para o mapa estatico.
- `boundary_delta`: 64/64 identico ao observado (STATE_FRAME 0x218->0x220).
- Artefato: `/tmp/opencode/rea-boundary-map.json`; testes 12/12 OK.

Limites: so ordem canonica de push/pop; nao faz CFG (predecessor JMP nao
confirmado); STATE_FRAME por heuristica de pushfq+alloc.

PLANO B (Deep Search) concluido: nao existe conjunto de `LWK_TRACE_IGNORE_PAIRS`
que isole o produtor fiel de E0000050 - o caminho muda com a instrumentacao
(FACT). Relatorio: `/tmp/opencode/planB-findings.md`.

## PLANO A (HWBP Slot Watch) concluido (2026-10-10)

Harness: `LWK_HWWRITE_EA/_STEP/_DUMP_ALL/_VALUE` (perf HW_BREAKPOINT_W + ring drain)
em `tests/test_target_driver_entry_experimental.c` (clone do path TF; gate TF
intacto; SIGRTMIN+5). Findings: `/tmp/opencode/planA-findings.md`.

Walk backward do produtor de E0000050 (default run):
```
0x7FD9A0  <- writer 0x142363FCB (mov [r10+rcx],rdx; src [0x7FD618])   [SW probe, stepped]
0x7FD618  <- writer 0x142360684 (mov [rsp+0x298],rax; src [0x7FD988]) [native, HW watch]
0x7FD988  <- writer 0x1401726A2 (mov [rsp+0x118],rdx; rdx reg)        [native, HW watch]
0x7FD6A8  <- writer 0x14061A435 (FUN_14061AD3B): rax = MBA(mov eax,ecx;
             imul rax,[rsp+0x48]; add rax,rdx)                        [native, HW watch]
```
Report slot confirmado: `0x14018ACEC mov rdx,[rsp+0x190]` -> 0x6000007FD9A0.
`0x7FDC48` (winF) NUNCA recebe E0000050 no run fiel -> era especifico do winF.

FATO (determinismo): writer de materializacao 0x14061A43A/rsp 0x7FD670 estavel 3/3.
Fato: single-step e no-single-step concordam em frame/endereco; ambos terminam
0xC0000365 crashed=0. Run no-single-step nativo ~2 s.

CORRECAO (importante, a reconciliar): `FUN_14061AD3B` NAO e artefato de loop-skip
-- seus writers 0x14061AF28 / 0x14061A435 executam no run fiel (default). O
`hits=0` do exec-probe em `0x14061AD3B` deve ter sido no ENTRY da funcao (entrada
por salto em offset interno), nao no corpo. Pendente: reconciliar exec-probe
(entry) x HW watch (corpo).

CAVEAT do sensor: o HW write watch pega stores NATIVOS mas nao os TF
single-stepped (perdeu 0x142363FCB, que o probe software pegou). Os dois sao
complementares. Origem final do constante = codigo VM/MBA dentro de regiao
nativa nao-stepped -> decodificacao do ISA (Plano B).

Status planos: A CONCLUIDO; B CONCLUIDO. Relatorios: `/tmp/opencode/planA-findings.md`,
`/tmp/opencode/planB-findings.md`.

## Ghidra assets promovidos (2026-10-10)

Projeto Ghidra e scripts movidos de /tmp para persistencia:
- `lwk-tools/ghidra-projects/vgk-seed/`  (de rea-seed-proj2, 198M, gitignored)
- `lwk-tools/ghidra-projects/vgk-seed-1/` (de rea-seed-proj, 61M, gitignored)
- `lwk-tools/ghidra-scripts/{SeedDisasm,DecompileAddrs}.java` + README (tracked)
- `ghidra-projects/` adicionado ao `lwk-tools/.gitignore`.
Alvo: `data/drivers/target_driver.sys` (vgk.sys), base 0x140000000.

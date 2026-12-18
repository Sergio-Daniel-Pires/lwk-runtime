# Investigação das 4 system threads (pós-DriverEntry)

Escopo deste documento: o ciclo de vida das **4 system threads criadas por
`PsCreateSystemThread`** no alvo `target_driver.sys` e o que acontece depois que
`DriverEntry` retorna `STATUS_SUCCESS`.  O alinhamento do `DriverEntry` em si
continua em `docs/lwk_ke_alignment.md §8.26–§8.27` e `docs/d449_investigation.md
§35`; o mapa de blocos/desobfuscação das rotinas de thread ficou centralizado
aqui.

Alvo: `data/drivers/target_driver.sys`, SHA-256
`04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`,
imagem base `0x140000000`.

## 1. Estado atual (2026-12-18)

`FATO` — o run nativo de referência (`/tmp/opencode/fix_zwcreate_native.log` e
`/tmp/opencode/real_default_native.log`) termina com
`driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`, `D449 reached=NO`.
Isso é o retorno de `DriverEntry`.

`FATO` — nesse mesmo run, `PsCreateSystemThread` é chamado **4 vezes** e cria 4
pares `KTHREAD/ETHREAD` + 4 stacks guest.  O stub apenas enfileira as threads no
scheduler cooperativo; sem `LWK_SCHEDULE_SYSTEM_THREAD`, nenhuma é escalonada.
O harness nativo para no return gate e destrói o estado guest; não existe fase
de runtime pós-load do driver.

`OBSERVAÇÃO` — com `LWK_SCHEDULE_SYSTEM_THREAD=1` o scheduler chega a rodar
slices de algumas threads, mas o probe encontrou um fault aninhado em `rdmsr`
(`/tmp/opencode/threads_autorun2.log`).  A validação atual, portanto, cobre
**`DriverEntry`**, não a vida útil pós-load das threads, callbacks, device ou
IRPs.

`CORREÇÃO` — o probe nativo com scheduler
(`/tmp/opencode/post_probe8.log`, `LWK_SCHEDULE_SYSTEM_THREAD=1
LWK_NO_SINGLE_STEP=1 LWK_NO_FAULT_ENTRY_LOG=1 LWK_POST_DRIVER_ROUNDS=1`) inicia
as **4 threads** (`COOP_THREAD_START` índices 0..3) na fase pós-`DriverEntry`,
sem crash na fase pós-load.  Os threads 2 e 3 (Scan) chegam a
`KeWaitForSingleObject(&0x1400B3368, timeout)`; o snapshot pós-round mostra
`scan_tick=2`, `scan_flags=0x1000540`, estados de thread `1` e nenhum
`GUEST_API_UNMAPPED`.  Com timeouts reais no scheduler
(`/tmp/opencode/post_probe11.log`, `LWK_POST_DRIVER_ROUNDS=64`), os loops dos 3
threads temporizados continuam: thread 1 (LBR, 500 ms) a cada round, thread 3
(Scan cfg=1, 1,5 s) a cada ~3 rounds e thread 2 (Scan cfg=0, 30 s) a partir do
round 57; `scan_tick` chega a `0x17`, `pending=4`, `crashed=0`.  O thread 0
(Monitor) permanece bloqueado em `KeWaitForMultipleObjects(6, WaitAny)` porque
nenhum dos 6 KEVENTs foi sinalizado ainda (sem callbacks/timers que os
sinalizem neste estágio).

## 2. Mapa das 4 instâncias

`FATO` — `LWK_THREAD_CREATE_TRACE=1` (`/tmp/opencode/thread_create_trace.log`)
mostra exatamente 4 criações, com 3 `StartRoutine`s distintas.  Todas pedem
`DesiredAccess=0x1FFFFF` (`THREAD_ALL_ACCESS`) com `ProcessHandle=0` e
`ClientId=0`:

| # | caller guest | `StartRoutine` | rota/wrapper | `StartContext` | handle/slot | papel provável |
|---|---|---|---|---|---|---|
| 1 | `0x140179A3E` | `0x14004C3D4` | `.text` head → `.stub0` `0xDAEA9` | `0` | `0x1014` (fechado depois) | Monitor/heartbeat (`HIPÓTESE` forte) |
| 2 | `0x1401E3A64` | `0x14008379C` | `jmp .grfn1 0x1848E7` | `0x1400BF4D0` | slot `0x1400BF4F8` (`ctx+0x28`) → `0x1018` | LBR Monitor (`HIPÓTESE` preliminar) |
| 3 | `0x142148CE` | `0x140005D04` | `jmp .grfn1 0x2FDE1F` | `0x1400B3348` (igual ao slot do handle) | `0x1030` | ScanThread #1 (`FATO` de rotina; papel alta confiança) |
| 4 | `0x142148CE` | `0x140005D04` | mesma rotina | `0x1400B3358` | `0x1034` | ScanThread #2 (mesma rotina) |

`FATO` — as duas instâncias de Scan compartilham `StartRoutine=0x140005D04`;
os contextos são adjacentes (`0x1400B3348`/`0x1400B3358`) e ficam na mesma
região global do scan loop atual (`B3458`/`B3490`/`B36D8`/`B36E0`).  O head de
scan conhecido é `RVA 0x5D38` → `.stub0` `0xD19A5` (canary `0xA8DD9A92`).

`FATO` — chamadas 2–4 recebem `ObjectAttributes` não nulo no stack guest
(`0x6000007FD5D0`/`0x6000007FD5B0`); a chamada 1 recebe atributos nulos.

`CORREÇÃO` — o wait observado no thread 0 é
`KeWaitForMultipleObjects(Count=6, ObjectArray=0x60000009FFD88, WaitType=1)`.
Pela ABI do Windows e por `src/nt/sync_stubs.c:271`, **`WaitType=1` é
`WaitAny`**, não `WAIT_ALL` (`0` é `WaitAll`).  A anotação `WaitType=1/WAIT_ALL`
em `docs/lwk_ke_alignment.md §8.28`/`proxy.md §69` estava incorreta.

## 3. Rotinas: blocos, instruções e desobfuscação

### 3.1 Contagem nativa (`.riot0` + CFG)

`FATO` — contagem estática a partir da entrada real; o número entre parênteses
é o split linear do `block_sweep`, que inclui bytes mortos/sobrepostos:

| componente | código | blocos alcançáveis | instruções | estado |
|---|---|---:|---:|---|
| Monitor head | `.text` `0x4C3D4..0x4C413` | 1 | 13 | jmp → `.stub0` `0xDAEA9` |
| Monitor body | `.stub0` `0xDAEA9..0xDB3D4` | **63** (67 linear) | **301** (305 linear) | corpo nativo finito |
| Monitor tail | `.text` `0x4C6C7..0x4C6F3` | 1 | 11 | epílogo/cookie |
| LBR entry | `.grfn1` `0x1848E7..0x184B2A` | **2** | **7** | resolver `0x1FF392` → `0x12985D` |
| B2 state frame | `.grfn1` `0x12985D..0x129974` | **3** | **63** | fragmento; continua na VM |
| Scan start wrapper | `.text` `0x5D04` → `.grfn1` `0x2FDE1F..0x2FE0A6` | **2** | **7** | resolver `0x12FB49` → `0x172667` |
| VM_ENTER | `.grfn1` `0x172667..0x17278E` | **3** | **64** | fragmento; continua na VM |
| Scan loop head | `.text` `0x5D38..0x5D66` | 1 | 12 | jmp → `.stub0` `0xD19A5` |
| Scan loop body | `.stub0` `0xD19A5..0xD2646` | **174** (183 linear) | **729** (740 linear) | corpo nativo finito |
| Scan loop tail | `.text` `0x6427..0x6448` | 1 | 11 | epílogo |

Resumo nativo: **Monitor = 65 blocos**; **Scan loop = 176 blocos** (head +
body + tail); LBR e Scan têm 5 blocos locais de entrada/state frame antes da
VM `.grfn1`.

### 3.2 `griffin_fast` (suporte 1)

`FATO` — `lwk-tools/engineering/griffin_fast.py` foi estendido para
`bt/bts/btr/btc`, `bsf/bsr`, `cld/std` e `movsb/movsw/movsd/movsq` (forma
string, com `rsi`/`rdi`).  Regressão em
`lwk-tools/tests/test_griffin_fast_rules.py`.

`FATO` — corpora das threads depois do suporte:
- Monitor body: **67/67 blocos limpos**, `deobf_score=1.0`, 0,73 s
  (`/tmp/opencode/monitor_body_fast.json` e `.log`).
- Scan loop body: **183/183 blocos limpos**, `deobf_score=1.0`, 1,58 s
  (`/tmp/opencode/scan_loop_body_fast.json` e `.log`).
- Entradas e state frames `0x12985D`/`0x172667`: 0 gaps
  (`/tmp/opencode/thread_entry_fast.json`, `/tmp/opencode/thread_state_fast.json`).

### 3.3 `griffin_chain` (suporte 2)

`FATO` — novo tool canônico `lwk-tools/griffin_chain.py` resolve cadeias
estáticas `.grfn1`: `jmp`/`jcc`, constant folding de `lea`/`mov` nos trampolins
`EB FF -> push; lea; lea; jmp reg`, `call rel32` para tail-resolver constante, e
dispatch observado via `--dispatches` (`rip`/`actual_target` ou mapa
`{site: [targets]}`).  `jmp`/`call` indiretos sem alvo ficam em `frontiers`.
Testes: `lwk-tools/tests/test_griffin_chain.py` (9 testes, incluindo o PE real).

`OBSERVAÇÃO` — execução com `--entry 0x1401848E7 --entry 0x1402FDE1F`
(`/tmp/opencode/thread_chain_static.json`):

| entrada | blocos seguidos | instruções | caminho resolvido | frontier |
|---|---:|---:|---|---|
| `0x1401848E7` (LBR) | **21** | **9171** | `0x1401FF392 -> 0x14012985D` → `0x142B024B0` branch graph | `0x142B07197` (`jmp rcx`; blocos `0x142B04CE4`/`0x142B04CEB`) |
| `0x1402FDE1F` (Scan) | **18** | **9089** | `0x14012FB49 -> 0x140172667` → `0x1423600E8` branch graph | `0x142364D6E` (`jmp rcx`; blocos `0x1423624CD`/`0x1423624D7`) |

Total combinado: **39 blocos / 18260 instruções**, 51 arestas estáticas
seguidas (2 `CALL_TAIL_RESOLVER`, 15 `DIRECT_JMP`, 18 `DIRECT_JCC_TAKEN`, 16
`DIRECT_JCC_FALLTHROUGH`), 2 ramos podados e 4 registros de frontier em 2 sites.

`LIMITE` — esses 21/18 blocos são só o trecho estático até o primeiro
dispatch computado; **não são o total da rotina**.  Os blocos incluem entradas,
trampolins pequenos e caminhos alternativos do handler VM.  Para continuar além
dos frontiers é preciso fornecer alvos observados em runtime ou resolver o
bytecode/seletor.

`OBSERVAÇÃO` — o relatório do subagent LBR (`/tmp/opencode/subagent_lbr_report.md`)
encontrou 3 alvos observados para `0x142B07197` em execuções diferentes
(`/tmp/opencode/current-skip.jumps.log`): `0x1412866F9`, `0x141B30D67` e
`0x141D2C574` (todos `.grfn1`, mesmo prólogo de handler VM).  Alimentando esses
alvos em `griffin_chain.py --dispatches` (`/tmp/opencode/thread_chain_lbr_obs.json`),
a cadeia LBR expande para **80 blocos / 36570 ins**, 117 arestas seguidas
(6 `OBSERVED_JMP`, 19 `CALL_DIRECT`, 34 `DIRECT_JMP`, 29
`DIRECT_JCC_TAKEN`, 28 `DIRECT_JCC_FALLTHROUGH`) e novos frontiers:
`0x1412875C9` (`jmp rax`; observado `0x1402A0D13`), `0x141B31914` (`jmp r9`;
observado `0x140175C0A`) e `0x141D2FFA2` (`jmp rax`; observado `0x1403005CD`).
Expandir além disso (145/249/326/597 blocos) já mistura handlers VM
compartilhados com o frontier da Scan (`0x142364D6E`) e fluxos de `DriverEntry`;
não deve ser lido como cadeia LBR pura.

`OBSERVAÇÃO` — o relatório do subagent Scan
(`/tmp/opencode/subagent_scan_report.md`) confirma que o frontier `0x142364D6E`
vem dos blocos `0x1423624CD`/`0x1423624D7`; o lowering de `0x1423624CD` em
`/tmp/opencode/scan_frontier_fast2.json` produziu **744 outputs / 686
temporários / 0 gaps**, com `rcx = t263` dependente de 33 slots de stack + leaf
de memória indireta (`mem_rax_r8_0_64`): sem constante, tabela estática ou
próximo handler resolvível estaticamente.  Em `current-skip.jumps.log` e
`topology-jump.jumps.log` há 25 alvos únicos observados no mesmo sítio de
dispatch compartilhado (ex.: `0x1404C65B1`, `0x14022E014`, `0x1415E55B9`,
`0x1419B3CA0`), mas são de `DriverEntry`/outros fluxos, **não prova** do alvo
da ScanThread.

## 4. Evidência de execução (probe com scheduler)

`OBSERVAÇÃO` — com `LWK_SCHEDULE_SYSTEM_THREAD=1 LWK_SCHEDULER_TRACE=1`
(`/tmp/opencode/threads_autorun2.log`):

- thread 0 (`0x14004C3D4`, context 0) bloqueou em
  `KeWaitForMultipleObjects(6, ..., WaitType=1)` (WaitAny).  Antes da criação,
  `DriverEntry` chamou 6× `KeInitializeEvent` em
  `0x1400B4058/4080/40A8/40D0/40F8/4120`; o corpo monta o array dos 6 pointers.
- thread 1 (`0x14008379C`, context `0x1400BF4D0`) executou slices
  `ExAcquireSpinLockShared(0x1400B3AE8)` → `ExReleaseSpinLockShared` →
  `KeDelayExecutionThread`, depois yield; nenhum RDMSR/LBR apareceu nesses
  slices curtos.
- thread 2 (`0x140005D04`, context `0x1400B3348`) iniciou e morreu em
  `MSR_EXCEPTION rdmsr msr=0x0 rip=0x14023F952 dispatch=0` por limitação de
  fault aninhado do harness; o run normal sem scheduler não é afetado.
- thread 3 não recebeu slice antes do aborto do probe.

`LIMITE` — a atribuição Monitor × LBR ainda é preliminar; confirmação exige
slices maiores com nested fault corrigido e observação de MSRs/ring buffers
(`MSR 0x1DB`/`0x680`, tamanhos `0x5B8D80`/`0x57E40`) e timeouts/períodos.

### 4.1 Fase pós-DriverEntry e correções validadas (2026-12-18)

`CORREÇÃO` — `src/nt/system_stubs.c` (`PsCreateSystemThread`) passou a
publicar `*ThreadHandle` e `ClientId` antes de enfileirar a thread, sem rodar o
scheduler dentro do stub; `tests/test_target_driver_entry_experimental.c`
executa a fase opt-in `run_post_driver_phase()` depois de `DriverEntry`
retornar sucesso, com `log_mute(0)` e `LWK_POST_DRIVER_ROUNDS` (default 4).
O run canônico sem `LWK_SCHEDULE_SYSTEM_THREAD` continua parando no gate de
retorno.

`CORREÇÃO` — `lwk_guest_read` em `src/nt/amd64_unwind.c` agora cai para
`lwk_address_space_translate_read`; com isso o fault de `rdmsr msr=0` no
thread 2 (`0x14023F952`) encontra o handler `C_SPECIFIC` scope 20 →
`0x1401FC173` (`dispatch=1`), em vez de `dispatch=0`.

`CORREÇÃO` — o harness passou a emular `IN/OUT` privilegiados do kernel
guest (`opcodes 0xE4..0xE7/0xEC..0xEF`, portas não mapeadas = barramento
flutuante; `OUT` descartado), com log `[PRIV_IO]` limitado aos primeiros 8.
Em `/tmp/opencode/post_probe8.log` o thread 2 executou `in al/ax/eax, dx`
(`port=0x0455`, larguras 1/2/4) em `0x140242920`, `0x14027CAA0` e
`0x1402F72EA` e prosseguiu.

`CORREÇÃO` — `src/pe/import_registry.c`/`src/nt/system_stubs.c` ganharam stubs
`PsIsProtectedProcessLight` e `PsIsProtectedProcess` (retorno 0, como o modelo
do Arctic para processos não protegidos) e `ObReferenceProcessHandleTable`
(`EPROCESS+0x300`; o modelo de processos ainda não popula handle table, então
retorna 0 e o chamador pula a enumeração).  Como
`ObReferenceProcessHandleTable` não é exportado, foi adicionado
`lwk_guest_module_bind_internal_rva()` em
`src/nt/guest_module_registry.c`; o binding é feito por RVA `0x971D20` apenas
para a imagem 28000.3779 (`TimeDateStamp=0xF9310087`, confirmado pelo PDB
público: `nt!ObReferenceProcessHandleTable`).

`OBSERVAÇÃO` — em `post_probe9.log` (`LWK_POST_DRIVER_ROUNDS=4`, antes dos
timeouts): round 0 executa 4 slices (`ran=4`), rounds 1..3 executam 1 slice
(`ran=1`, thread 1/LBR via `KeDelayExecutionThread`); `scan_tick` ficava em 2.
Os threads 2/3 (Scan) ficavam bloqueados em `KeWaitForSingleObject` sem
deadline e o thread 0 (Monitor) em `KeWaitForMultipleObjects` sem eventos
sinalizados.

`CORREÇÃO` — semântica temporal de espera/delay:
- `include/runtime/scheduler.h`/`src/runtime/scheduler.c`: novo
  `lwk_scheduler_block_current_deadline(ready, ctx, deadline_ns)`, campo
  `wait_deadline_ns` por thread cooperativa; `lwk_scheduler_run()` promove
  `WAITING` para `READY` quando o predicado fica verdadeiro ou quando
  `CLOCK_MONOTONIC` alcança o deadline e, se não há thread `READY` mas há
  deadlines pendentes, dorme até o menor deadline (timed wait real, sem
  TSC/determinismo pinados).
- `src/nt/sync_stubs.c`: `timeout_deadline()` interpreta `Timeout` de
  `KeWaitForSingleObject`/`KeWaitForMultipleObjects` (negativo = relativo em
  100 ns; positivo = tempo absoluto NT; zero = timeout imediato) e
  `KeDelayExecutionThread` bloqueia pelo intervalo relativo/absoluto,
  retornando `STATUS_SUCCESS` no vencimento; waits expirados retornam
  `STATUS_TIMEOUT (0x00000102)`.
- `src/nt/timer_stubs.c`/`include/nt/timer_stubs.h`: timers ativos agora têm
  deadline monotônico (`KeSetTimer`/`KeSetTimerEx` relativo ou absoluto,
  one-shot ou periódico); `lwk_timer_poll_due()` sinaliza `SignalState=1` no
  vencimento, `KeCancelTimer` devolve `was_set` real da fila, e
  `lwk_scheduler_run()` considera `lwk_timer_next_deadline_ns()` ao dormir.
  `tests/test_sync_stubs.c` cobre timer one-shot de 50 ms, deadline ativo,
  disparo e `was_set` de `KeCancelTimer` (`/tmp/opencode/test_sync_stubs_goal2.log`).
- `test_sync_stubs` continua PASS.

`OBSERVAÇÃO` — probes com a semântica temporal:
- `/tmp/opencode/post_probe10.log` (`LWK_POST_DRIVER_ROUNDS=8`): `scan_tick`
  avança `0 → 2 → 3 → 4`; thread 3 (contexto `0x1400B3358`, cfg=1, 1,5 s)
  reexecuta o loop a cada ~3 rounds e thread 1 (LBR, 500 ms) a cada round,
  sem crash/unmapped.
- `/tmp/opencode/post_probe11.log` (`LWK_POST_DRIVER_ROUNDS=64`): após ~30 s
  reais o thread 2 (contexto `0x1400B3348`, cfg=0, 30 s) reexecuta o helper
  completo de enumeração de processos no round 57 (447 chamadas de API;
  `PsLookupProcessByProcessId`/`PsIsProtectedProcess*`/
  `ObReferenceProcessHandleTable`), `scan_tick` chega a `0x17`,
  `scan_flags=0x1000540`, `pending=4`, `crashed=0`,
  `driver_status=0x00000000`, `exit=4` (gate legado D449).
  O thread 0 (Monitor) continua em `WaitAny` infinito nos 6 KEVENTs: é o
  comportamento correto enquanto nenhum evento é sinalizado; para disparar os
  handlers 1..5 ainda faltam callbacks/timers/`NtTraceControl` do pós-load.
- `/tmp/opencode/post_probe12.log` (`LWK_POST_DRIVER_ROUNDS=8`, após a
  semântica de timers): mesmo padrão `ran=4/1/1/1/2/1/1/2`, 4 threads
  presentes (`state=1`), `pending=4`, `crashed=0`, `driver_status=0x0`,
  `STUB_CALL_COUNTS total=509 unique=35`, sem `GUEST_API_UNMAPPED`.

`OBSERVAÇÃO` — dispatch de eventos do Monitor (injeção opt-in
`LWK_POST_DRIVER_SIGNAL_EVENT=<índice|lista>`; harness sinaliza o KEVENT,
roda rounds e loga `[POST_DRIVER_MONITOR_EVENT]`).  Inicialmente
`NtTraceControl`/`ZwSetSystemInformation` eram stubs que retornavam
`STATUS_NOT_SUPPORTED` (`post_monitor1/23/4b/5.log`); depois a semântica foi
modelada (referência Kernemul + enum `ETWTRACECONTROLCODE` do phnt):

| evento | endereço | handler observado | resultado |
|---:|---|---|---|
| 0 | `0x1400B4058` | grava status `0xC00002FE` no evento, limpa o evento, chama `PsTerminateSystemThread(0xC00002FE)` | thread 0 `state=2`, `pending=3`, sem crash (`post_monitor0.log`) |
| 1 | `0x1400B4080` | `NtTraceControl(request=1)` → `STATUS_SUCCESS`; limpa evento | status `0` no evento, thread 0 volta ao wait, `pending=4` (`post_monitor123_success.log`) |
| 2 | `0x1400B40A8` | `NtTraceControl(request=2)` → `STATUS_SUCCESS`; limpa evento | idem (`post_monitor123_success.log`) |
| 3 | `0x1400B40D0` | `NtTraceControl(request=4)` → `STATUS_SUCCESS`; limpa evento | idem (`post_monitor123_success.log`) |
| 4 | `0x1400B40F8` | `NtTraceControl(request=0x2B)` devolve `MaximumPmcCounter=4` com `ReturnLength=4`; helper chama `ZwSetSystemInformation(class=0x1F)` duas vezes (buffers de 0x14 B, previews `0F0000000B56...` e `0E0000000400...`), ambos `STATUS_SUCCESS` | status `0`, thread 0 continua no wait, `pending=4` (`post_monitor4d.log`) |
| 5 | `0x1400B4120` | helper retorna `0xC00000AF` (`STATUS_ILLEGAL_FUNCTION`) | limpa evento, termina a thread com `0xC00000AF`, `pending=3` (`post_monitor5.log`) |

`FATO` — referência do contrato: `NtTraceControl` é o controle de ETW; código
1/2/4 = StartLogger/StopLogger/UpdateLogger (buffer `WMI_LOGGER_INFORMATION`);
0x2B=43 = `EtwMaxPmcCounter` (out ULONG + `ReturnLength=4`), e Kernemul modela
o controle como no-op retornando sucesso/`ReturnLength=0`.  No probe
`post_monitor4c.log` um `NtTraceControl(0x2B)` só com `ReturnLength=0` fez o
helper retornar `STATUS_INVALID_PARAMETER=0xC000000D`; com o ULONG e
`ReturnLength=4` ele seguiu para as duas chamadas de `ZwSetSystemInformation`
e terminou com sucesso.  `ZwSetSystemInformation` classe 0x1F =
`SystemPerformanceTraceInformation` (estruturas de profile/PMC do ETW).
Em todos os casos o KEVENT é limpo (`signal=0` no `final`) e não há
`GUEST_API_UNMAPPED`/crash.  Eventos 1–4 agora preservam a thread 0; eventos
0 e 5 ainda terminam a thread (0 é pedido de término; 5 depende de contexto
sintético/estado ainda não modelado).

`OBSERVAÇÃO` — callbacks registrados e anel de scan (diagnóstico opt-in
`LWK_POST_DRIVER_INVOKE_CALLBACKS=1`; API `lwk_kernel_callbacks_invoke_kind`
em `src/nt/kernel_callbacks.c`): counts `process_legacy=1 process_ex=1
thread=1 image=1 object=1 registry=1` (`post_callbacks14.log`).
- kind 6 (processo legado) com processo sintético: retorna 0, seta
  `B36D8` de `0x540` para `0xD40` (bit `0x800`), sem escrita no anel.
- kind 1 (processo Ex) com `vgc.exe` sintético: percorre queries/classificador/
  attach/lock, retorna 0; kind 2 (thread) retorna ETHREAD sintético
  `0xFFFF9000002DA000`; kind 3 (load image, `loader.exe`, pid 12) consulta
  EPROCESS `0xFFFF9000002AE000` e adquire/solta `B3AE8`; nenhum escreve no
  anel.
- o anel `0x1400B36E8` permanece `used=0` antes, depois dos callbacks e após
  os rounds; varredura de ponteiros em `0x1400AF000..0x1400C4000` não acha
  ocorrência dos processos sintéticos nem de `0xFFFF9000002AE000`.
  Ou seja: o **produtor** do anel ainda não foi encontrado; a invocação
  sintética atual exercita só flags/logs, não a inserção.
- `LWK_POST_DRIVER_INJECT_RING=1` injeta 2 slots sintéticos (`type=7
  vgc.exe reason=0x122`, `type=6 VALORANT reason=0x1FDF`) no anel; o scan lê
  `used=2` e percorre código real do scan. Progressão dos probes:
  - `post_ringinject7.log`: parou em `ZwQueryObject` (`0xFFFFF8001073A110`,
    RVA `0x73A110`); antes já exigiu `PsGetProcessPeb`,
    `PsGetProcessExitProcessCalled`, `ObOpenObjectByPointer` e
    `ZwQueryVirtualMemory` (devolve `MEMORY_BASIC_INFORMATION` aproximado via
    regiões do address space).
  - `post_ringinject8.log`: com `ZwQueryObject` (classe 0 =
    `ObjectBasicInformation`, handle `0x103C`, len `56`) parou em
    `ZwCreateSection` (`0xFFFFF8001073A850`).
  - `post_ringinject9.log`: com `ZwCreateSection` (cria seção de imagem via
    `MmCreateSection`, arquivo `0x1040`, tamanho `0x1F8000`, handle `0x1044`)
    parou em `ZwMapViewOfSection` (`0xFFFFF8001073A410`).
  - `post_ringinject10.log`: com `ZwMapViewOfSection`/`ZwUnmapViewOfSection`
    (view base `0xFFFF9000002DB000`, tamanho `0x1F8000`; depois
    `ZwUnmapViewOfSection` e `ZwClose` dos handles `0x1044`/`0x1040`) o loop
    de scan completa os rounds injetados sem `GUEST_API_UNMAPPED`/crash:
    `pending=4`, `scan_tick=2`, `scan1_ctx/scan2_ctx` preservados, `exit=4`
    (gate legado), `STUB_CALL_COUNTS total=566 unique=46`.
  Observação: class=0 em `ZwQueryObject` foi só o primeiro uso observado;
  classes 1/2/4 também já estão implementadas no stub (name/type/handle flags).
  O produtor natural do anel (`used=2` veio de injeção) continua pendente.

`OBSERVAÇÃO` — callbacks e produtor do anel (probes adicionais):
- `post_callbacks15.log` (`LWK_POST_DRIVER_INVOKE_CALLBACKS=1`,
  `LWK_MODEL_PROCESS_OVERRIDE=vgc.exe`, `LWK_POST_DRIVER_CALLBACK_PID=164`):
  kind 3 (load image `loader.exe`) localiza o EPROCESS modelo `0xFFFF9000002D4000`
  (pid 164/vgc.exe), executa attach/classificador/lock-read `B3AE8`, mas o anel
  continua `used=0` (`flags=0xD40`).  O harness ganhou
  `LWK_POST_DRIVER_CALLBACK_PID`, `LWK_POST_DRIVER_CALLBACK_IMAGE` e
  `LWK_POST_DRIVER_CALLBACK_ALL_IMAGES` para variar esses diagnósticos.
- `FATO` estático no build atual (`.stub0`): o helper de **insert/remove** do
  anel compartilhado tem canary `0xB030D75D` em `0x14010D0F1` (grava canary em
  `0x1400B36B4`), escolhe processo (`lock B3AE8`/`ring B36E8`) ou thread
  (`lock B3EF0`/`ring B3AF0`) por `sil==1`, faz lock, varre 32 slots por
  `[slot+0x10]` (EPROCESS), e no modo de inserção escreve `type`, `reason`,
  `init` (via call), `EPROCESS` e timestamp de `KUSER_SHARED_DATA+0x14`
  (`0x14010D2AD..0x14010D339`).  Já o helper observado nos callbacks
  (`0x14010D6AA..0x14010D783`) é somente **lookup read-only** (lê ring sob
  `B3AE8`, compara `[slot+0x10]` e devolve type/reason), o que explica o lock
  sem escrita nos probes.

`FATO` — caller/caminho de inserção localizado no build atual:
- wrapper `.text` `0x14007EE10` → corpo `.stub0 0x14010D0EE`/canary
  `0x14010D0F1`.
- chamadas ao wrapper: `0x1400D9304` e `0x1400D934F` na função
  `.text 0x14000D1D8`→`.stub0 0x1400D91AE` (canary `0x2A94E45A`; recebe
  ParentId/ProcessId/Create, usa `PsLookupProcessByProcessId`, trata saída) e
  `0x14010E871` / `0x14010EE95` na função `.text 0x14008046E`→`.stub0
  0x14010E7C6` (canary `0xCC5DBC6C`). Esta última chama
  `0x140080028`→corpo `0x14010E3B0` e
  `0x14007FDC0`→corpo `0x14010DF55` (`vgk_classify_process`) e, quando aceita,
  insere com seletor de ring `r9b=2` em `0x14010E871` (lock `B3EF0`/ring
  `B3AF0`) e `r9d=1` em `0x14010EE95` (lock `B3AE8`/ring `B36E8`).
- O anel secundário `0x1400B3AF0` **já está naturalmente populado** antes dos
  callbacks (`post_callbacks17.log`): 4 slots (`used=4`), types 2/4/5/3,
  reason `0x102`, EPROCESS `0xFFFF9000002AF000`/`2B0000`/`2B3000`/`2B4000`,
  timestamp `0x01DD8F...`; permanece igual após callbacks/rounds.  O anel
  `0x1400B36E8` (consumido pelo Scan) segue `used=0` naturalmente.
- O classificador `0x14010DF55` exige base de imagem com `MZ`+`e_lfanew`+`PE`
  (`0x14007A03C`→`0x140108A88`, tipo `RtlImageNtHeader`), o marcador
  `"RIOT"` em `image_base+0xE`, e chama `ZwQueryInformationProcess(class=37
  ProcessImageInformation)`, `SeLocateProcessImageName` e `IoCreateFileEx`.
  Stubs novos: `ZwQueryInformationProcess` (classes 0/7/26/27/30/31/37) e
  `SeLocateProcessImageName`; o diagnóstico ganhou
  `LWK_SYNTH_PROCESS_RIOT_HEADER=1` e `LWK_POST_DRIVER_PROBE_CLASSIFY=1`.
- Em `post_classify_probe7.log`, após o header sintético `RIOT`, as chamadas
  novas são resolvidas sem `GUEST_API_UNMAPPED`, mas o classificador ainda
  retorna false no probe direto: o callback é chamado via
  `lwk_guest_call_msabi` na stack host e `IoCreateFileEx` recebe
  `OBJECT_ATTRIBUTES` em endereço host → `[FS_CONTRACT] FS_PATH_ERROR
  object_attributes_unreadable`.  Próximo teste deve executar o callback na
  guest stack (thread cooperativa) ou aceitar ponteiros host-stack nos
  parsers de FS/objeto.

`FATO` — guest stack + imagem sintética no FS + assinatura CI (2026-12-18):
- `lwk_guest_call_msabi` agora executa a chamada na guest stack quando
  `call->rsp != 0` (`lwk_msabi_call_on_stack` em `src/nt/amd64_unwind.c`);
  `lwk_kernel_callbacks_invoke_kind` e `post_driver_probe_classify` alocam
  guest stacks (`LWK_GUEST_STACK`) e passam o `rsp` de guest.  A partir de
  `post_classify_probe8.log` o `IoCreateFileEx` lê o `OBJECT_ATTRIBUTES`
  normalmente, sem `FS_PATH_ERROR object_attributes_unreadable`.
- O diagnóstico registra uma imagem `vgc.exe` sintética de `0x2000` bytes com
  header `MZ/PE` e marcador `"RIOT"` em `image_base+0xE` nos dois caminhos
  usados pelo loader/classificador (`\SystemRoot\System32\vgc.exe` e
  `\Device\HarddiskVolume1\Windows\System32\vgc.exe`).  O FS ganhou o estado
  modelado de assinatura (`signature_valid` em `LWK_FS_NODE`;
  `lwk_fs_set_signature_valid_utf8` / `lwk_fs_object_signature_valid`).
- `CiValidateFileObject` consulta esse estado: para arquivo marcado válido
  retorna `STATUS_SUCCESS` (respeitando override), calcula SHA-256 do conteúdo
  do nó via OpenSSL e preenche `digest`/`digest_size=32`/
  `digest_identifier=32`; arquivo não marcado continua
  `STATUS_INVALID_IMAGE_HASH`.  `test_ci_stubs` foi estendido (hash válido,
  tamanho/identificador do digest e caso negativo) e retorna `PASS`.
- Em `post_classify_probe13.log` (`LWK_DEV_LOG=1`) o classificador percorre:
  `0x140108C45` (`0x14007A4B4`) → `ZwQueryInformationProcess(37)` →
  `SeLocateProcessImageName` → `IoCreateFileEx` → resolve `CiValidateFileObject`
  em `ci.dll` (`ZwQuerySystemInformation(0x4D)` + `strcmp`) →
  `ObReferenceObjectByHandle` → `CiValidateFileObject` (observado
  `signature=valid -> STATUS_SUCCESS`) → `ObfDereferenceObject` → `ZwClose`.
  Ainda assim `0x1400781D8` (chamado em `0x1401090D5`; corpo `.grfn1
  0x14024FF2C`) retorna `AL=0`, o fallback `0x14007963C` (`.grfn1
  0x14029A9D1`) também retorna falso, e `0x14007FDC0` continua `rax=0`; o anel
  `B36E8` segue vazio.  Próximo bloqueio: contrato pós-CI de `0x1400781D8` e do
  fallback `0x14007963C` (campos de `policy_info`/digest/`signing_time` ou
  estado adicional).

## 5. Callers, contextos e contratos observados

`OBSERVAÇÃO` — consolidado do trace de criação e do relatório transversal
`/tmp/opencode/subagent_contract_report.md` (tudo estático/log até onde
indicado):

- **Antes da thread 1:** `KeInitializeSpinLock(0x1400B3668/0x1400B3670)`,
  `KeIpiGenericCall`, alloc `0x278`, `KeInitializeGuardedMutex(0x1400B4010)` e
  6× `KeInitializeEvent` (`0x1400B4058..0x1400B4120`, Type=0, State=0).
- **Corpo da thread 0 / Monitor (observação do subagent Monitor,
  `/tmp/opencode/subagent_monitor_report.md`):** a rotina ignora `rcx`
  (compatível com `StartContext=0`) e é um **dispatcher orientado a eventos**,
  não um heartbeat periódico:
  - `0xDAEA9` monta o array com os 6 KEVENTs; `KeWaitForMultipleObjects(6,
    WaitType=1 [WaitAny], KernelMode, Alertable=0, Timeout=NULL)` bloqueia sem
    timeout ou timer próprio.
  - índice `0` → `PsTerminateSystemThread(status)`; índices `1..3` →
    `NtTraceControl` com `RequestCode=1/2/4` e buffer em `[evento+0x20]`;
    índice `4` → retry/helper `0x14004D514`/`0x14004D614`/`0x14004D3D0`;
    índice `5` → helper `0x14004C6F4`.
  - struct do evento: `KEVENT +0x00..0x17`, `NTSTATUS +0x1C`, ponteiro de
    contexto `+0x20`; o corpo **não inicializa `+0x20`** (quem sinaliza/popula
    vem do pós-load, ainda não observado).
  - os helpers são thunks para `.grfn1` (`0x4D514 -> 0x140179B36`,
    `0x4D614 -> 0x140218332`, `0x4D3D0 -> 0x140254E17`, `0x4C6F4 ->
    0x1402669CE`), ainda sem semântica resolvida; `NtTraceControl` não está em
    `src/pe/import_registry.c`.
- **Corpo das threads de Scan (observação do subagent Scan,
  `/tmp/opencode/subagent_scan_report.md`):** o loop `.stub0`
  `0xD19A5..0xD2646` (head `0x140005D38`, tail `0x140006427..0x140006447`)
  calcula o timeout **uma única vez** no entry a partir de `[context+8]`:
  `r15 != 0` → `-15.000.000` (1,5 s) e `r15 == 0` → `-300.000.000` (30 s),
  guardando em `[rsp+0x58]` e marcando `[rsp+0x40] = (r15 == 1)`.  O loop não
  recalcula esse valor.
  - Por iteração: consulta `_KTIMER 0x1400B3FB0` (candidata
    `KeReadStateTimer`/`KeCancelTimer`, ainda não resolvida), latch
    `0x1400B36C6`, `ExAcquireSpinLockShared(0x1400B3AE8)`, copia 0x400 bytes
    do ring `0x1400B36E8` (32 slots × `0x20`), processa slots com
    `PsGetProcessImageFileName`, libera o lock, varre tipos `7` (`vgc.exe`) e
    `6` (`VALORANT-Win64-Shipping.exe`) com helpers/latches `B33E8/B33EC/B33F0`
    e bits de detecção em `B36D8`, aplica o caminho de processo obsoleto
    (120 s + `ObOpenObjectByPointer` + candidata `ZwTerminateProcess` +
    `ZwClose`), chama `ObfDereferenceObject`, checks periódicos, `rdtsc` XOR em
    `B3F10`, incrementa `B36E0`, e espera em
    `KeWaitForSingleObject(&0x1400B3368, timeout)`; retorno de timeout volta ao
    loop, retorno 0 chama candidata `PsTerminateSystemThread`.
  - APIs confirmadas por descritor/chamada: `ExAcquire/ReleaseSpinLockShared`,
    `PsGetProcessImageFileName`, `ZwClose`, `ObfDereferenceObject`,
    `KeWaitForSingleObject`; `ObOpenObjectByPointer`/`ZwTerminateProcess` e
    `KeReadStateTimer`/`KeCancelTimer`/`PsTerminateSystemThread` ainda têm
    nomes/assinaturas a confirmar.  O timer `0x1400B3FB0` é inicializado com
    `KeInitializeTimer`/`KeSetTimer(DueTime=-180 s, Dpc=0)`.
  - os dois contextos `0x1400B3348`/`0x1400B3358` têm `+0` como slot do handle
    e `+8` como valor que escolhe o timeout.  Os snapshots da fase pós-load
    confirmam `scan1_ctx=0x1030` em `B3348` com `B3350=0` (cfg=0 → 30 s) e
    `scan2_ctx=0x1034` em `B3358` com `B3360=1` (cfg=1 → 1,5 s); os ciclos
    observados em `post_probe11.log` batem com esses períodos.  `0x1400B3458`/
    `0x1400B3490` não aparecem referenciados diretamente no corpo atual; podem
    estar em helpers `.grfn1`.
- **Depois da thread 1:** `ObReferenceObjectByHandle(0x1014, 0x1FFFFF, ...)` →
  `ZwClose(0x1014)`; `KeInitializeSpinLock(0x1400BF4D0)`; alloc `0x1000` +
  `IoAllocateMdl` + `MmBuildMdlForNonPagedPool`; 1024× `RtlRandomEx`.
- **Depois da thread 2:** `IoCreateDevice` (device guest
  `0xFFFF9000002AB000`), `IoRegisterShutdownNotification`,
  `IoCreateSymbolicLink`; buffers/locks LBR (`0x1400C2FE8`, `0x1400C35E0`,
  `0x1400C3610`, allocs `0x5B8D80`/`0x57E40`); probe de MSR `0x1DB`; registro de
  callbacks (`PsSetCreateProcessNotifyRoutine(Ex)`,
  `PsSetCreateThreadNotifyRoutine`, `PsSetLoadImageNotifyRoutine`,
  `ObRegisterCallbacks`, `CmRegisterCallbackEx`, `ExCreateCallback`/
  `ExRegisterCallback`).
- **LBR init/rings (observação do subagent LBR):** bloco
  `0x140096CF0..0x140097008` faz probe de vendor por CPUID; no host
  `AuthenticAMD` seguiu o caminho AMD e `RDMSR 0x1DB` em `0x140096E44` gerou
  `#GP` (`status=0xC00000BB`), tratado por `C_SPECIFIC scope=3 ->
  0x140096E55`, que zera o byte de vendor `0x1400C3558`.  O probe anterior em
  `.stub0` usa MSR `0x1D9` (`0x1400D002D`/`0x1400D0067`/`0x1400D0069`/
  `0x1400D00C1`).  Ring 1: `0x5B8D80` bytes (`0x249F0` entradas de `0x28`,
  ponteiro `0x7000104CC920`); Ring 2: `0x57E40` bytes (`0x3A98` entradas de
  `0x18`, ponteiro `0x700010A856A0`); depois `ZwQuerySystemInformation(0x67)`.
  As slices da thread 1 só mostraram `ExAcquire/ReleaseSpinLockShared(0x1400B3AE8)`
  e `KeDelayExecutionThread` com intervalo de **500 ms** (`-5.000.000` em
  unidades de 100 ns); ainda não houve acesso observado aos rings/MSR dentro da
  thread, e o contexto `0x1400BF4D0` só teve lock em `+0` e handle slot `+0x28`
  observados.  A atribuição LBR é portanto forte por inferência, não provada
  por dataflow estático.
- **Antes das threads 3/4:** scan de módulos via
  `ZwQuerySystemInformation(0x4D)`/`qsort`/`strcmp`; ambas usam
  `ObjectAttributes=0x60000007FD5B0`; depois há ciclos de `ZwCreateFile`
  falhando (`0xC0000034`) e escrita de log.
- **Section:** há uma chamada `ZwOpenSection` (access `0xF001F`), nenhum
  `ZwCreateSection` no trace; no LWK atual `ZwOpenSection` sempre retorna
  `STATUS_OBJECT_NAME_NOT_FOUND`.

`HINT DO USUÁRIO / EXTERNO` — `gobbledygook` é o nome usado por
pesquisadores para representar o identificador aleatório/ofuscado do objeto de
dispositivo (`\Device\gobbledygook`) criado pelo driver no kernel para o canal
de **memória compartilhada kernel↔`vgc.exe`**.  A sequência descrita pela
comunidade é: `IoCreateDevice` com esse nome ofuscado →
`MmAllocatePagesForMdl` → `MmMapLockedPagesSpecifyCache` (mapeamento no kernel)
→ criação do objeto de seção (`g_SectionObject`, via `ZwCreateSection`); o
processo em usermode conecta-se à seção compartilhada para trocar telemetria e
dados de verificação de integridade.  Portanto, o literal
`\Device\gobbledygook` no PE **não é contradição** com os nomes
`\Device\vgk_PLZNOHACK`/`\Device\vgk_DRIVER` de outras análises: é o
identificador ofuscado/placeholder do mesmo canal de comunicação.

`FATO local` — o PE analisado contém o UTF-16 `\Device\gobbledygook` em VA
`0x1400A0480` (raw file `0x9fa80`).  O PE importa
`MmMapLockedPagesSpecifyCache` (IAT `0x1400A3278`),
`MmUnmapLockedPages` (`0xA3280`), `MmAllocatePagesForMdl` (`0xA3288`),
`MmFreePagesFromMdl` (`0xA3290`) e `IoFreeMdl` (`0xA3298`); há também
`IoCreateDevice`, `IoRegisterShutdownNotification` e `IoCreateSymbolicLink`
chamados no fluxo principal.  No trace principal há **uma** chamada
`ZwOpenSection` (acesso `0xF001F`), mas **nenhum `ZwCreateSection`/
`NtCreateSection` observado**; o PE atual também não lista
`ZwCreateSection`/`NtCreateSection` em imports diretos.  O mapa histórico
(`archive/docs/vgk_driver_re_analysis.md`) lista wrappers/obfuscados
`ZwCreateSection`/`ZwOpenSection`/`ZwMapViewOfSection` e os globais
`g_SectionObject`/`g_SharedMemState`, mas com RVAs de um build antigo — não
devem ser aplicados sem reverificação no build atual.

`PENDENTE` — o caminho de memória compartilhada ainda não está modelado nem
validado no LWK:
- `MmAllocatePagesForMdl` em `src/nt/ntoskrnl_stubs.c` devolve `TotalBytes`
  como se fosse ponteiro, não um MDL real; `MmMapLockedPagesSpecifyCache`
  espera um MDL (`mdl_runtime_get_mapped_system_va`); `MmUnmapLockedPages`/
  `MmFreePagesFromMdl` são no-op.
- `ZwOpenSection` (`src/nt/file_stubs.c`) sempre retorna
  `STATUS_OBJECT_NAME_NOT_FOUND`; não há binding/modelo de `ZwCreateSection` e
  `IoCreateSymbolicLink` não registra namespace.  Isso pode inclusive estar
  mascarando o fallback do driver para criar a seção.
- O nome exato de runtime (`\Device\gobbledygook` literal ou string
  gerada/decodificada), o nome/tamanho da seção (`vgk_shared_133`/`0x133`/outro)
  e o caminho `vgc.exe` → `MapViewOfSection`/IOCTL continuam **hipóteses a
  confirmar** por leitura read-only das `UNICODE_STRING`s em
  `IoCreateDevice`/`IoCreateSymbolicLink`/`ZwOpenSection` e pelo trace de
  `ZwCreateSection`/`MmAllocatePagesForMdl`.  A interface de IOCTLs
  (`0x22C000..0x22C17C`) e a RC4 key (`RVA 0x98260`) continuam externas e não
  validadas localmente.

### 5.1 Triagem de alegações externas (post UnKnoWnCheaTs, 2026-02-15)

`FONTE NÃO CONFIÁVEL` — o post se apresenta como análise WinDbg+IDA, mas o
próprio tópico tem respostas apontando erros conceituais/geração por LLM
(inclusive sobre PatchGuard e SSDT hooks).  Use apenas como lista de pistas;
não importar offsets, chaves ou conclusões sem confrontar com o PE atual.

| alegação do post | status no alvo atual | evidência |
|---|---|---|
| 4 system threads, 3 rotinas (Monitor, Scan×2, LBR) | estrutura corroborada; RVAs antigos **não** batem | atuais: `0x4C3D4`, `0x8379C`, `0x5D04` (não `0x470C4`, `0x635C`, `0x88FC8`); vários offsets do post caem em `INT3`/meio de instrução/memória |
| LBR AMD MSR `0x1DB`, Intel `0x680`; rings `0x5B8D80`/`0x57E40`, entradas `0x28`/`0x18` | **corroborado localmente** (estrutura/tamanhos) | subagent LBR `/tmp/opencode/subagent_lbr_report.md`; imports/stubs e probe AMD |
| Device `\Device\gobbledygook` + `MmAllocatePagesForMdl` → `MmMapLockedPagesSpecifyCache` → seção compartilhada | **parcial**: string UTF-16 e imports MDL/mapa existem; fluxo da seção no build atual ainda não observado | PE `0x1400A0480`; imports `0xA3278`/`0xA3288`; `ZwOpenSection` 1×; sem `ZwCreateSection` observado |
| `g_SectionObject = 0x133` seria o handle | **provável erro**: `0x133` aparece como `section_size.QuadPart` no pseudocódigo histórico, não como handle | `archive/docs/vgk_driver_re_analysis.md §4.4`; handle/objeto real pendente |
| 7 callbacks (processo×2, imagem, thread, registry, OB×2) | registro de alto nível **compatível** com o trace atual; execução em runtime não observada | `PsSetCreateProcessNotifyRoutine(Ex)`, thread/image, `ObRegisterCallbacks`, `CmRegisterCallbackEx`, `ExCreateCallback`/`ExRegisterCallback` |
| 7 cópias NAL e strings BCrypt | strings/imports **presentes**; contagem exata e comportamento não verificados | 8 ocorrências de cada string NAL no raw; imports BCrypt de `cng.sys` |
| RC4 key 130 bytes em RVA `0x98260` | **refutado no PE atual** | bytes em `0x98260` são código (`d9 6e 44 8b ...`), não a key listada; a sequência publicada não existe no raw atual |
| IOCTLs `0x22C000..0x22C17C` (55), handler `0x53694`, whitelist `0x7A68C`, RC4/validador | **não verificado** no build atual; vários RVAs caem em lixo/meio de instrução | requer REA/runtime local; não implementar com base no post |
| SSDT hooks exatamente 2 (`NtMapViewOfSection`/`NtProtectVirtualMemory`) e claims de PatchGuard | **não verificado e contestado** no próprio tópico | comentário de 0AVX afirma mais hooks e contesta a explicação de PatchGuard; não usar como fato |
| Scan 1.5 s / 30 s e `SCAN_INTERVAL_MS 500` | **pendente/inconsistente** no post | único intervalo observado localmente foi 500 ms na slice LBR; períodos das scans ainda não medidos |

## 6. O que o Windows faz depois que `DriverEntry` retorna `STATUS_SUCCESS`

Não existe uma segunda função única chamada "PosDriverEntry" ou "pós-mount" para
qualquer driver WDM.  O que existe é a passagem do **loader/DriverEntry** para o
**runtime pós-load** do kernel/I/O manager, com fases assíncronas:

1. **Handoff do loader/I/O manager.** O loader verifica o retorno; em sucesso
   mantém a imagem carregada e o `DRIVER_OBJECT` registrado.  O `DriverEntry`
   não é chamado de novo.  Para drivers PnP, `DriverObject->AddDevice` pode ser
   chamado depois, quando o PnP manager enumerar o dispositivo; para driver
   legado com `IoCreateDevice` no próprio `DriverEntry`, não há
   necessariamente essa chamada.  `DriverUnload` só é chamado no unload, não no
   sucesso do `DriverEntry`.
2. **Threads de sistema criadas.** Os objetos `KTHREAD`/`ETHREAD` criados por
   `PsCreateSystemThread` ficam executáveis e podem começar a rodar assim que o
   scheduler os escolher — em SMP, potencialmente ainda durante/logo após o
   `DriverEntry`.  Fechar o handle em `DriverEntry` não termina a thread; o
   objeto continua até `PsTerminateSystemThread`/término natural.
3. **Exposição de device/symbolic link e IRPs.** `IoCreateDevice` +
   `IoCreateSymbolicLink` tornam o device acessível no namespace.  Um cliente
   em user mode (`vgc.exe`) abre o symlink e envia IRPs: `IRP_MJ_CREATE`,
   `IRP_MJ_DEVICE_CONTROL` (`DeviceIoControl`/IOCTL),
   `IRP_MJ_CLEANUP`/`IRP_MJ_CLOSE`, possivelmente `READ`/`WRITE`.
4. **Callbacks e notificações.** Rotinas registradas em `DriverEntry`
   (`PsSetCreateProcessNotifyRoutine(Ex)`, `PsSetCreateThreadNotifyRoutine`,
   `PsSetLoadImageNotifyRoutine`, `ObRegisterCallbacks`, `CmRegisterCallbackEx`,
   `ExCreateCallback`/`ExRegisterCallback`) passam a ser chamadas em eventos
   futuros de processo/thread/imagem/registro/objeto.  Elas não executam como
   continuação do `DriverEntry`.
5. **Trabalho assíncrono do kernel.** Timers (`KeSetTimer`/`KeSetTimerEx`),
   DPCs (`KeInsertQueueDpc`), work items (`IoQueueWorkItem`), APCs
   (`KeInsertQueueApc`) e waits/eventos (`KeWaitForMultipleObjects`,
   `KeDelayExecutionThread`) evoluem com o tempo e podem acordar as threads.
6. **Shutdown e unload.** Em shutdown, um device registrado com
   `IoRegisterShutdownNotification` recebe `IRP_MJ_SHUTDOWN` (ou o equivalente
   de notificação de shutdown).  Em parada/unload dinâmico, o kernel chama
   `DriverObject->DriverUnload` se existir; o driver deve desmontar threads,
   callbacks, device/symlink, locks, MDLs e pools.
7. **Falha no DriverEntry.** Se o retorno for insuficiência, o loader não mantém
   o driver carregado; a limpeza de recursos parcialmente criados é
   responsabilidade do driver/loader conforme o caminho.

### 6.1 O que o LWK já cobre e o que falta

| fase pós-`DriverEntry` | Windows | LWK hoje | Lacuna |
|---|---|---|---|
| Retorno do `DriverEntry` | verifica `NTSTATUS` | `STATUS_SUCCESS` observado; gate nativo | coberto |
| Iniciar as 4 system threads | scheduler executa `StartRoutine` | opt-in `LWK_SCHEDULE_SYSTEM_THREAD=1` roda as 4 threads após o retorno; handle/ClientId publicados antes do enqueue; run normal para no gate | coberto na fase opt-in |
| Device/symlink + IRPs | expõe e despacha `CREATE`/`DEVICE_CONTROL`/`CLOSE` | stubs de device/symlink e `dispatch_irp` genérico existem para outros fixtures; não integrados ao runtime do alvo | falta montar runtime pós-load do alvo e cliente/simulação de IRPs |
| Memória compartilhada / section nomeada | `MmAllocatePagesForMdl` → `MmMapLockedPagesSpecifyCache` → `ZwCreateSection`/`ZwOpenSection` → `vgc.exe` mapeia a seção | `MmAllocatePagesForMdl` devolve `TotalBytes` (não MDL); `MmMapLockedPagesSpecifyCache` espera MDL; `ZwOpenSection` sempre `NOT_FOUND`; sem `ZwCreateSection`; `IoCreateSymbolicLink` não registra namespace | falta contrato real de MDL/section/namespace e do canal compartilhado |
| Callbacks | invoca notificações/filtros | callbacks registrados são invocados no diagnóstico opt-in (`lwk_kernel_callbacks_invoke_kind`): kind 6 liga `B36D8 |= 0x800`; kinds 1/2/3 rodam sem crash; nenhum popula o anel de scan (`used=0`) | falta o produtor real do anel e as condições/objetos reais que disparam os callbacks; `NtTraceControl`/`ZwSetSystemInformation` retornam `STATUS_NOT_SUPPORTED` |
| Waits/timeouts/delay | bloqueia até evento/timeout; delay dorme o intervalo | `KeWaitForSingleObject`/`MultipleObjects` interpretam timeout relativo/absoluto/zero e retornam `STATUS_TIMEOUT=0x102`; `KeDelayExecutionThread` bloqueia e retorna `STATUS_SUCCESS`; scheduler dorme até o menor deadline | coberto (probes 10/11: loops 1,5 s / 30 s / 500 ms ciclando) |
| Timers/DPC/APC/work item | due time, DPC/APC/work queues | timers one-shot/periódicos têm deadline e sinalizam no vencimento via scheduler (`lwk_timer_poll_due`); `KeCancelTimer`/`KeReadStateTimer` coerentes; `KeInsertQueueDpc`/`KeInsertQueueApc`/`IoQueueWorkItem` ainda mínimos/no-op | falta executar DPC/APC/work item e testes de fila |
| Shutdown | `IRP_MJ_SHUTDOWN` no device registrado | `IoRegisterShutdownNotification` só marca flag/loga | falta disparo de shutdown no runtime pós-load |
| Unload | chama `DriverUnload` | `driver_runtime_unload` genérico chama `DriverUnload`; harness nativo do alvo não chega lá | falta validar cleanup/unload do alvo após pós-load |

`RESPOSTA` — sim, há um **pós-driver-mount/runtime** que hoje não está sendo
executado no harness do alvo no run padrão.  O `STATUS_SUCCESS` valida apenas o
retorno do `DriverEntry`; as 4 threads, callbacks, device/IRPs, timers e
shutdown são fases pós-load distintas.  A fase opt-in de threads, waits com
timeout/delay e bindings internos já está implementada e validada (probe11);
antes de conectar `vgc.exe`, o caminho natural é:
(1) corrigir a ordem de `PsCreateSystemThread`, (2) criar uma fase de runtime
pós-retorno que rode o scheduler das 4 threads com waits/eventos/delays
corretos, (3) integrar device/IRP/IOCTL e callbacks, (4) modelar timers/APC e
shutdown, e só então validar o handshake com `vgc.exe`.

## 7. Lacunas e prioridades

`PENDENTE` — prioridades antes de `vgc.exe`:

1. **P0** — preservar o baseline atual (`STATUS_SUCCESS`, `D449 reached=NO`,
   `crashed=0`; 4 threads só escalonam com `LWK_SCHEDULE_SYSTEM_THREAD=1`) e
   registrar snapshots read-only dos contextos/KEVENTs/glóbulos/device.
2. **P1** — `PsCreateSystemThread` corrigido: publica handle/ClientId antes do
   enqueue e não roda mais o scheduler dentro do stub; o run canônico sem
   scheduler continua parando no gate de retorno.
3. **P2** — parcialmente coberto: timeouts relativos/absolutos de
   `KeWaitForSingleObject`/`KeWaitForMultipleObjects` retornam
   `STATUS_TIMEOUT=0x102`, `KeDelayExecutionThread` dorme o intervalo, o
   scheduler dorme até o menor deadline de wait/timer e timers one-shot/
   periódicos sinalizam no vencimento; loops Scan 1,5 s/30 s e LBR 500 ms
   ciclam sem crash em `post_probe11.log`/`post_probe12.log`.  Falta executar
   DPC/APC/work item e event wakeup vindo de callbacks.
4. **P3** — corrigido: `lwk_guest_read` cai para address-space translation;
   `IN/OUT` privilegiados são emulados; `rdmsr msr=0`/`0x4B564D00`/`0x1DB`
   encontram `C_SPECIFIC`/handler e o thread 2 prossegue até o loop.
5. **P4** — locks cooperativos em uso; Monitor e Scan compartilham mailbox
   `0x1400B36B4/B36B8` com valores distintos.  `NtTraceControl` modelado:
   sucesso, `ReturnLength=0` no caso geral (Kernemul), queries
   42/43 (`EtwMaxLoggers`/`EtwMaxPmcCounter`) preenchem ULONG e
   `ReturnLength=4`; `ZwSetSystemInformation(class=0x1F
   SystemPerformanceTraceInformation)` aceita os buffers de 0x14 B.  Com isso
   eventos 1–4 do Monitor retornam `STATUS_SUCCESS` e a thread 0 permanece no
   wait (`pending=4`); evento 5 ainda retorna `0xC00000AF`
   (`STATUS_ILLEGAL_FUNCTION`) e termina a thread — falta modelar o contexto
   real de `[evento+0x20]`/estado que o helper espera.  Falta também uma fonte
   real que sinalize os 6 KEVENTs de `0x1400B4058..B4120`.
6. **P5** — parcial: `lwk_kernel_callbacks_invoke_kind` invoca kinds 6/1/2/3
   sem crash; kind 6 liga `B36D8 |= 0x800`, mas o anel `0x1400B36E8`
   continua vazio (`used=0`).  Produtor localizado: wrapper `0x14007EE10` e
   call sites `0x1400D9304`/`0x1400D934F` (processo legado/exit) e
   `0x14010E871`/`0x14010EE95` (classificador/inserção em `0x14010E7C6`).
   `B3AF0` (anel secundário/thread) já tem 4 slots naturais antes dos
   callbacks; `B36E8` (processo, consumido pelo Scan) segue vazio.  O
   classificador exige `MZ/PE` + `"RIOT"` em `image_base+0xE` e usa
   `ZwQueryInformationProcess`/`SeLocateProcessImageName`/`IoCreateFileEx`;
   os stubs e a guest stack foram adicionados, o arquivo sintético `vgc.exe`
   é registrado no FS e marcado com assinatura válida, e `CiValidateFileObject`
   retorna `STATUS_SUCCESS` (SHA-256/32/32) em `post_classify_probe13.log`.
   Ainda assim `0x1400781D8` e o fallback `0x14007963C` retornam falso; falta
   determinar o contrato pós-CI desses dois caminhos e observar a inserção
   natural em `B36E8`.  Com injeção opt-in `LWK_POST_DRIVER_INJECT_RING=1`, o
   consumidor do anel foi validado até o fim (`post_ringinject10.log`): slots
   7/6 passam por `IoCreateFileEx` → `ZwCreateSection` →
   `ZwMapViewOfSection` → `ZwUnmapViewOfSection` → `ZwClose`, sem
   crash/unmapped, atualizando `scan_tick`/flags e mantendo `pending=4`.
   Ainda falta exercitar a branch de slot obsoleto/idade (120 s).
7. **P6** — namespace de device/symbolic-link + dispatch IRP do alvo + memória
   compartilhada/section nomeada (`MmAllocatePagesForMdl` real, MDL/mapa
   coerente, `ZwCreateSection`/`ZwOpenSection`) + APC.
8. **P7** — só então validar protocolo IOCTL/RC4/handshake reportado, sem
   otimizar por `STATUS_SUCCESS` ou `D449`.

## 8. Artefatos e reprodução

- `/tmp/opencode/thread_create_trace.log` — 4 chamadas e contextos/handles.
- `/tmp/opencode/threads_autorun2.log` — probe com scheduler (estado inicial).
- `/tmp/opencode/post_probe8.log` — 1 round pós-DriverEntry: 4 threads
  iniciadas, `scan_tick=2`, `scan_flags=0x1000540`, sem crash/unmapped; IN/OUT
  privilegiados e `ObReferenceProcessHandleTable` em uso.
- `/tmp/opencode/post_probe10.log` — 8 rounds: `scan_tick` 0→4, thread 3
  (cfg=1, 1,5 s) e thread 1 (LBR, 500 ms) ciclando.
- `/tmp/opencode/post_probe11.log` — 64 rounds (~32 s): thread 2 (cfg=0, 30 s)
  reexecuta enumeração completa no round 57; `scan_tick=0x17`,
  `pending=4`, `crashed=0`, `driver_status=0x00000000`.
- `/tmp/opencode/post_probe12.log` — 8 rounds após a semântica de timers:
  mesmos ciclos, `pending=4`, `crashed=0`, sem unmapped.
- `/tmp/opencode/post_monitor0.log`, `post_monitor1.log`,
  `post_monitor23.log`, `post_monitor4b.log`, `post_monitor5.log` — dispatch
  inicial dos eventos 0–5 (stubs ainda `STATUS_NOT_SUPPORTED`; ver tabela em §4.1).
- `post_monitor4c.log` — `NtTraceControl(0x2B)` com `ReturnLength=0` →
  helper retorna `STATUS_INVALID_PARAMETER=0xC000000D`.
- `post_monitor4d.log` — `NtTraceControl(0x2B)` com `MaximumPmcCounter=4`/
  `ReturnLength=4` → duas chamadas `ZwSetSystemInformation(0x1F)` com buffers
  de 20 B aceitas, status `0`, thread 0 viva.
- `/tmp/opencode/post_monitor123_success.log` — eventos 1/2/3 com
  `NtTraceControl(1/2/4)` retornando sucesso: status `0`, `pending=4`, thread 0
  `state=1`.
- `/tmp/opencode/post_classify_probe8.log` — após guest stack no callback, o
  `IoCreateFileEx` do classificador deixa de falhar em
  `object_attributes_unreadable` e abre o `OBJECT_ATTRIBUTES` em memória guest.
- `/tmp/opencode/post_classify_probe11.log` (`LWK_DEV_LOG=1`) e
  `post_classify_probe13.log` — imagem `vgc.exe` sintética no FS com
  `RIOT`/assinatura marcada; `CiValidateFileObject` retorna
  `signature=valid -> STATUS_SUCCESS` com SHA-256/32/32; `0x1400781D8`,
  fallback `0x14007963C` e `0x14007FDC0` ainda retornam falso, `B36E8` vazio.
- `tests/test_ci_stubs.c` — testes adicionados para FS `signature_valid`,
  SHA-256 digest, `digest_size/identifier=32`, caso unsigned
  (`STATUS_INVALID_IMAGE_HASH`) e caminho inexistente; `test_ci_stubs` `PASS`.
- `canon_etw.summary.txt` — regressão canônica após mudanças de
  `NtTraceControl`/`ZwSetSystemInformation`: `driver_status=STATUS_SUCCESS`,
  `crashed=0`, `D449 reached=NO`, `STUB_CALL_COUNTS total=345 unique=32`.  A
  cópia completa dos artefatos principais está em `out/postdriver_evidence/`.
- `/tmp/opencode/post_callbacks14.log`, `post_callbacks15.log` — invocação dos
  callbacks registrados (kinds 6/1/2/3): kind 6 liga `B36D8 |= 0x800`, anel
  permanece `used=0`; `post_callbacks15` usa override de processo `vgc.exe`
  (pid 164) e ainda não escreve no anel.
- Cópia persistente dos relatórios/json/PDB e logs gzipados selecionados:
  `out/postdriver_evidence/` (ignorado pelo git; `goal_default_native2` fica
  como `goal_default_native2.summary.txt`).
- `/tmp/opencode/post_ringinject7.log` — injeção de 2 slots no anel
  (`used=2`), scan entra no código real e para em `ZwQueryObject`
  (`0xFFFFF8001073A110`); antes passou por `PsGetProcessPeb`,
  `PsGetProcessExitProcessCalled`, `ObOpenObjectByPointer`,
  `ZwQueryVirtualMemory`.
- `/tmp/opencode/post_ringinject8.log`, `post_ringinject9.log`,
  `post_ringinject10.log` — progressão com os stubs novos de
  `ZwQueryObject`/`ZwCreateSection`/`ZwMapViewOfSection`/
  `ZwUnmapViewOfSection`; o `10` completa os rounds injetados sem
  unmapped/crash (`pending=4`, `scan_tick=2`, `STUB_CALL_COUNTS total=566
  unique=46`, `exit=4`).
- `/tmp/opencode/goal_default_native.log` e `goal_default_native2.log` —
  regressão canônica sem `LWK_SCHEDULE_SYSTEM_THREAD` (antes/depois dos
  timers): `driver_status=0x00000000`, `crashed=0`, `D449 reached=NO`,
  `STUB_CALL_COUNTS total=345 unique=32`.
- `/tmp/opencode/test_sync_stubs_goal2.log` — `test_sync_stubs` PASS após a
  semântica de timeout/delay/timer.
- `/tmp/opencode/monitor_body_fast.json` / `.log` — Monitor 67/67 limpo.
- `/tmp/opencode/scan_loop_body_fast.json` / `.log` — Scan 183/183 limpo.
- `/tmp/opencode/thread_chain_static.json` — chain LBR/Scan + frontiers.
- `/tmp/opencode/thread_chain_lbr_obs.json` — chain LBR com 3 alvos observados
  para `0x142B07197` (80 blocos/36570 ins).
- `/tmp/opencode/current-skip.jumps.log` — jumps observados usados como alvos
  LBR (`0x142B07197` → `0x1412866F9`/`0x141B30D67`/`0x141D2C574`).
- `/tmp/opencode/subagent_scan_report.md` — análise Scan (loop, timeout
  `context+8`, APIs/ring/B3368) e lowering `0x1423624CD`.
- `/tmp/opencode/scan_frontier_fast2.json` — lowering do bloco
  `0x1423624CD` (744 outputs, 0 gaps).
- `/tmp/opencode/subagent_monitor_report.md` — análise Monitor (dispatcher de
  6 eventos, `NtTraceControl`, helpers `.grfn1`).
- `/tmp/opencode/subagent_lbr_report.md` — análise LBR (MSRs/rings/500 ms).
- `/tmp/opencode/subagent_contract_report.md` — contrato transversal
  callers/contextos/`vgc.exe` (hipóteses externas separadas).
- Reproduzir chain:
  ```text
  PYTHONPATH=/tmp/opencode/pydeps /root/.pyenv/versions/3.10.14/bin/python3.10 \
    lwk-tools/griffin_chain.py data/drivers/target_driver.sys \
    --entry 0x1401848E7 --entry 0x1402FDE1F \
    --json-out /tmp/opencode/thread_chain_static.json
  ```
- Reproduzir lowering do corpo Monitor/Scan:
  ```text
  PYTHONPATH=/tmp/opencode/pydeps .venv-griffin/bin/python \
    lwk-tools/engineering/griffin_fast.py --corpus /tmp/opencode/monitor_body_corpus.json \
    --limit 1000 --out /tmp/opencode/monitor_body_fast.json
  ```
- Reproduzir probe pós-DriverEntry curto (timeouts reais):
  ```text
  GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
    LWK_NO_SINGLE_STEP=1 LWK_NO_FAULT_ENTRY_LOG=1 \
    LWK_SCHEDULE_SYSTEM_THREAD=1 LWK_SCHEDULER_TRACE=1 \
    LWK_POST_DRIVER_ROUNDS=8 \
    ./build-opt/test_target_driver_entry_experimental
  ```
- Regressão canônica (sem scheduler; para no gate de retorno):
  ```text
  GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
    LWK_NO_SINGLE_STEP=1 ./build-opt/test_target_driver_entry_experimental
  ```

## 9. Referências históricas

- `docs/lwk_ke_alignment.md §8.26–§8.27` — `STATUS_SUCCESS` e escopo do run.
- `docs/d449_investigation.md §35` — retorno do `DriverEntry` vs pós-load.
- `proxy.md §67–§72` — cronologia do estado atual (inclui fase pós-DriverEntry,
  waits/timeouts/timers e loops das 4 threads).
- `archive/docs/vgk_driver_re_analysis.md`,
  `archive/docs/olhar_depois/thread_wait.md` — análise histórica das rotinas e
  waits (endereços históricos não coincidem com o build atual).

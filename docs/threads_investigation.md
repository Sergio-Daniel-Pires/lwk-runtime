# Investigação das 4 system threads (pós-DriverEntry)

## Atualização v1.19: modelo completo e 5 threads (2026-12-21)

`FATO` — depois de implementar a PFN database sintética genérica
(`MmPfnDatabase` em `0xFFFFFA8000000000`) e os contratos de pós-entrada da
v1.19 (`MmAllocateIndependentPages*`, `MmSetPageProtection`,
`SeRegisterImageVerificationCallback`, `PsAcquireProcessExitSynchronization`,
`KeSetBasePriorityThread`), o caminho nativo de `target_driver_newest.sys`
avança além do antigo bloqueio `E0000175`/`C0000365`. O run
`out/v119_cleanh_20261221.log` registra `POST_DRIVER_PHASE_START status=0
pending=5 threads=5`, `POST_DRIVER_ROUND index=0 ran=5 pending=5`, e lista os
5 starts (`0x14018B4E8`, `0x1400BABA4`, `0x14017BA18`, `0x140009A94` duas
vezes); o device `\Device\vgk_PLNOHACK` e o symlink `\??\vgk` existem após
os rounds. A observação antiga de “uma system thread” abaixo refere-se ao
caminho que parava antes desses modelos; não vale mais para o run atual.

`VALIDAÇÃO` — IOCTL v1.19 `0x22C000` pelo servidor IPC do harness com
`LWK_MODEL_PROCESS_OVERRIDE=vgc.exe`/`LWK_SYNTH_PROCESS_RIOT_HEADER=1`:
OPEN `0`, IOCTL `0`, `info=493`; CLOSE `0xC0000002` (major 2 ausente).
Wine 11.23 com `lwkdev` builtin + prefixo descartável de `S00`:
`lwkdev_client.exe \\.\vgk 0x22C000 AAAAAAAA 493` → `ok=1 bytes=493`, bytes
idênticos ao harness. Artefatos: `out/v119_ipc_probe_20261221.log`,
`out/v119_wine_bridge_20261221.log`, `out/v119_wine_client_20261221.log`.
Limite: `vgc.exe` real continua no erro 206 do serviço Vanguard.

## v1.19: um worker logger no DriverEntry (2026-12-20)

`OBSERVAÇÃO` — com `LWK_SCHEDULE_SYSTEM_THREAD=1`,
`LWK_SCHEDULER_TRACE=1`, `LWK_THREAD_CREATE_TRACE=1`,
`LWK_POST_DRIVER_ROUNDS=64`, `LWK_NO_SINGLE_STEP=1` e
`LWK_POOL_DIRECT_MAP=1`, o alvo `target_driver_newest.sys` (v1.19) termina
`driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`, mas cria **uma**
system thread em `PsCreateSystemThread`
(`start_routine=0x14018B4E8`, `context=0x700007016EE0`, handle `0x1008`);
`[POST_DRIVER_PHASE_START] status=0x00000000 mode=1 pending=1 threads=1
rounds=64` e todos os 64 rounds registram `ran=1 pending=1`
(`out/v119_threads64_20261220.log`).

`FATO` — o PE v1.19 tem um único callsite direto de
`PsCreateSystemThread` (`.text 0x14017F123`, helper `0x14017F0C8`, IAT
`0x1A8358`), chamado por `0x14017E5D8` (registro de worker) com índice 0 a
partir de `0x14018BFF8`; o contexto de `0x14017E494` tem 0x20 slots
(`0x18BE50` é outro caminho de registro com índice no input), mas o
DriverEntry não o chama para os índices 1..3. As 4 threads conhecidas
(Monitor/LBR/Scan×2) são do v1.18. A tentativa com o kernel alternativo
19041.7940 criou o mesmo worker 0 e terminou `exit=139` ao chamar o VA
`0xFFFFF80010511758` sem binding (`out/v119_k19041_threads64_20261220.log`).

## Atualização: comparação da tag e callbacks (2026-12-20)

`OBSERVAÇÃO` — a tag `NT_STATUS` (`e6abd53`) foi recompilada e executada
nativamente com `target_driver.sys` e kernel cache `f231c783…`. Em
`out/v118_ntstatus_tag_threads64_20261220.log`, os quatro índices de
`COOP_THREAD_START` aparecem, `scan_tick` vai de `2` a `0x17`, e após 64
rounds permanecem `pending=4`, `threads=4`, `crashed=0` e
`driver_status=0`. O Monitor aguardava eventos; não se prova execução infinita.

`OBSERVAÇÃO` — no commit `d778c4a`, duas execuções nativas sem pins nem
scheduler retornaram `0xC0000365`, `crashed=0`, com 84 chamadas a stubs
(`out/v118_native_preflight{,_repeat}_20261220.log`). Com
`LWK_EXCREATE_NAMED_OPEN_CREATES=1` apenas como A/B, o retorno observado foi
`0` com 343 chamadas (`out/v118_ab_legacy_callback_native.log`). O harness
da tag ligado ao runtime novo continuou em `0xC0000365`, isolando a diferença
no runtime (`out/v118_ab_old_harness_native.log`).

`FATO` — o diagnóstico em `out/v118_callback_diag_native.log` mostra duas
tentativas de abrir `\Callback\542875F90F9B47F497B64BA219CACF69` e uma de
abrir `\Callback\PowerState`, todas com `Create=FALSE` e ausentes no modelo.
`PowerState` é um callback de sistema documentado pela Microsoft. O nome
`5428...` consta como string UTF-16 no `ntoskrnl.exe` cache `f231c783…`; uma
[investigação externa](https://github.com/0xcpu/ExecutiveCallbackObjects/tree/master/542875F90F9B47F497B64BA219CACF69)
documenta sua criação pelo kernel Windows build 19018, não pela build cache
28000.3779. Sua presença no boot da build cache é portanto **hipótese**, não
confirmada diretamente no Windows.

`OBSERVAÇÃO` — com os nomes de sistema modelados, o run final com o kernel
28000.3779 padrão, `LWK_NO_SINGLE_STEP=1`, sem pins, mutações ou scheduler,
registrou `gate_seen=1 gate_error=0`, `driver_status=0`, `crashed=0`,
`STUB_CALL_COUNTS total=343 unique=32` e `process_exit=4` (milestone legado):
`out/v118_final_default28000_native_20261220.log`.
Após modelar os callbacks de sistema, o run nativo com scheduler e 64 rounds
(`out/v118_system_callback_threads64_20261220.log`) retorna `0` e chega a
`scan_tick=0x17`, mas inicia **3**, não 4 threads. A thread Monitor está
ausente. A associação da thread ausente com o callback `5428...` é hipótese,
refutada como causa suficiente pelo A/B com
`LWK_EXCREATE_NAMED_OPEN_CREATES=1`: também produz 3 threads e status `0`
(`out/v118_legacy_callback_threads64_20261220.log`). Outro A/B com
`LWK_IPI_LEGACY=1` também produziu 3
(`out/v118_ipi_legacy_threads64_20261220.log`). Na primeira divergência antes
da inicialização do Monitor, os runs leem `KUSER+0x260` (build): tag `19045`
versus runtime atual `28000`, que corresponde ao kernel `f231c783…`. A
causalidade da build permanece hipótese em teste; não usar um pin de build como
correção para um ambiente de kernel diferente.

`OBSERVAÇÃO` — o A/B com `LWK_BUILD_NUMBER=19045` e demais condições do run
anterior iguais retorna `0`, inicia os quatro índices e termina 64 rounds com
`pending=4`, `threads=4`, `scan_tick=0x17`, `crashed=0`
(`out/v118_build19045_ab_threads64_20261220.log`). Isso confirma que o valor
da build causa a diferença observada nessa configuração, mas é somente um
experimento: a imagem de kernel continua sendo a build 28000.3779.
Com `LWK_BUILD_NUMBER` ausente, o mesmo runtime informa 28000 e inicia três
threads; não se deve forçar 19045 para simular uma quarta.

`OBSERVAÇÃO` — imagem alternativa Windows 10
`10.0.19041.7940`, SHA-256 `d2d660f0919b6e1f2cd8e31ca97e78ba720132393b6f63585ededbaa5340b9cd`,
baixada do Microsoft Symbol Server em
`out/kernel-19041-7940/ntoskrnl.exe`, sem `LWK_BUILD_NUMBER`: o primeiro run
retornou `DriverEntry=0` e iniciou três threads antes de faultar no alvo interno
`nt+0x673CEC` (`out/v118_kernel19041_threads64_20261220.log`,
`process_exit=139`). O PDB correspondente, RSDS
`91D0DC35-E73A-CA63-040B-E3D2B7C9940A`, age 1, identifica
`ObReferenceProcessHandleTable` em `PAGE:0xA6CEC`; `PAGE` inicia em RVA
`0x5CD000`, logo `0x673CEC`. Foi adicionado binding específico com checagem
de identidade.

`OBSERVAÇÃO` — a repetição após o binding, sem pin de build ou mutação, em
`out/v118_kernel19041_bound_threads64_20261220.log`, registra
`gate_seen=1 gate_error=0 status=0`, `COOP_THREAD_START` para os índices 0–3,
`pending=4`, `threads=4`, `scan_tick=0x17` após 64 rounds, e
`driver_status=0`, `crashed=0`, `process_exit=4` (gate legado de milestones).
O kernel foi selecionado explicitamente como configuração Windows 10, não
como substituição do kernel padrão 28000. A observação é limitada aos 64
rounds: a thread Monitor aguarda eventos, enquanto as demais têm waits
temporizados; não se prova que executam infinitamente. Para reproduzir:

```sh
GS_VARIANT=windows_minimal \
LWK_TARGET_DRIVER_PATH="$PWD/data/drivers/target_driver.sys" \
LWK_NTOSKRNL_PATH="$PWD/out/kernel-19041-7940/ntoskrnl.exe" \
LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_NO_SINGLE_STEP=1 LWK_NO_FAULT_ENTRY_LOG=1 \
LWK_SCHEDULE_SYSTEM_THREAD=1 LWK_SCHEDULER_TRACE=1 \
LWK_POST_DRIVER_ROUNDS=64 LWK_POST_DRIVER_TRACE_LOOPS=1 \
./build-opt/test_target_driver_entry_experimental
```

`VALIDAÇÃO` — build completo, `ctest --test-dir build-opt --output-on-failure
--timeout 60` (41/41 PASS), e `./build-opt/test_cpu_callbacks` (PASS). O
kernel e o PDB em `out/` não são versionados; o kernel foi baixado de
`https://msdl.microsoft.com/download/symbols/ntoskrnl.exe/39584DE71045000/ntoskrnl.exe`
e o SHA-256 verificado conforme acima.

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
| 5 | `0x1400B4120` | helper `0x14004C6F4` → `.grfn1 0x1402669CE`: com `[0x1400B4160]==0` retorna `0xC00000AF`; após o evento 4 preencher `[0x1400B4160]=0xFFFFF80010AD9F30` e instalar `0x14004D36C` em `HalPrivateDispatchTable+0x248` (`0xFFFFF80010E00A38`), restaura o ponteiro original e retorna `0` (`event4_then5.log`) | standalone: limpa evento, termina thread com `0xC00000AF`, `pending=3`; após evento 4: status `0`, `pending=4` (`post_monitor5.log`, `event4_then5.log`) |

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
`GUEST_API_UNMAPPED`/crash.  Eventos 1–4 preservam a thread 0.  Evento 0 é o
pedido de término.  `FATO` (deobf/`sa_event5_report.md`, 2026-12-18): o
evento 5 é o **par de desinstalação** do hook HAL PMC do evento 4; o
`0xC00000AF` standalone é guarda intencional, não falta de contexto:
- o handler 5 (`0x1400DB2E3..0x1400DB336`) chama `0x14004C6F4` → `.grfn1
  0x1402669CE`, grava o status em `[event+0x1c]`, limpa o KEVENT e chama
  `PsTerminateSystemThread` se o status for negativo;
- o argumento de contexto `[event+0x20]` **não é lido** nem no caminho de
  falha nem no de sucesso (rastro de 41.721/87.015 passos); pode ser NULL;
- a condição real é `[0x1400B4160] != 0`: standalone é `0`; depois do evento 4
  vale `0xFFFFF80010AD9F30` (ponteiro original salvo do
  `HalPrivateDispatchTable+0x248`, onde o evento 4 instalou o hook
  `0x14004D36C`).  Primeira divergência entre os traces: leitura de
  `0x1400B4160` no passo 14.554; `0` → `0x1402FFF3D` (falha), valor do evento 4
  → `0x1405B2709` (sucesso); no sucesso o `xchg` em `0x1401F9F07` restaura
  `0xFFFFF80010AD9F30` em `0xFFFFF80010E00A38` e retorna `0` (passo 87.015).
- Evidence: `/tmp/opencode/sa_event5_report.md`; logs
  `/tmp/opencode/sa_event5/event4_then5.log`,
  `/tmp/opencode/sa_event5/event5_only_base.log`,
  `/tmp/opencode/sa_event5/event4_only_base.log`, RKTRACE
  `/tmp/opencode/sa_event5/event5_after4.rktrace` (238.739 registros) e
  verificação no build atual `/tmp/opencode/event45_verify.log`
  (`LWK_POST_DRIVER_SIGNAL_EVENT=4,5`, `rounds=3`: eventos 4/5 com
  `status=0`, `pending=4`, `driver_status=0`, `crashed=0`, `exit=4`).
- Fontes naturais dos 6 KEVENTs ainda **não observadas** nos 20 logs
  pós-DriverEntry nem por xrefs diretos (os signalers calculam o alvo em código
  virtualizado); mapeamento por contrato em `sa_event5_report.md §5`:
  evento 0 = shutdown/stop; 1–3 = `NtTraceControl` 1/2/4 (start/stop/update
  ETW com `WMI_LOGGER_INFORMATION`); 4 = enable/instalação do hook PMC HAL;
  5 = disable/restauração (sempre após 4).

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

`FATO` — contrato real de `0x1400781D8`/classificador e fix de CI/CNG
(2026-12-18, `sa_classifier_report.md`, `sa_classifier_impl_report.md`):
- `0x1400781D8` não falhava só pelo `CiValidateFileObject`: ele revalida
  `PolicyInfo` 48 B + `CertChainInfo`/`CertChainMember[]` com DERs reais,
  faz `strcmp` do `issuerName` do último membro contra 16 roots hard-coded,
  importa a chave RSA pública do root (`BCryptImportKeyPair`/`RSAPUBLICBLOB`,
  blob 539 B) e verifica com `BCryptVerifySignature` a assinatura PKCS#1
  v1.5/SHA-384 do certificado intermediário.
- Lacunas anteriores: `LWK_CI_POLICY_INFO` tinha 40 B (Windows usa 48 B:
  `certChainInfo +0x10`, `revocation +0x18`, `notBefore +0x20`,
  `notAfter +0x28`); `CiValidateFileObject` não populava cadeia; CNG não
  aceitava `"RSA"`, não retinha o blob importado e `BCryptVerifySignature`
  retornava `STATUS_NOT_SUPPORTED`.
- Correção implementada (`include/nt/ci_stubs.h`, `src/nt/ci_stubs.c`,
  `src/nt/cng_stubs.c`, `tests/fixtures/vgc_chain_fixture.h`,
  `tests/test_ci_stubs.c`): `PolicyInfo` 48 B; cadeia modelada persistente
  (leaf Riot `cert1.der` + intermediário DigiCert `cert0.der`, 2 membros,
  `CALG_SHA_256=0x800c`, `digest_size=32`); `digest_identifier=0x800c`,
  `signing_time` e `NotBefore/After` preenchidos; CNG aceita RSA, retém o
  blob e faz `RSA_verify` real via OpenSSL (overrides preservados). A cadeia
  é fixture modelada de vgc assinado; parsing Authenticode arbitrário continua
  pendente.
- Prova: `test_ci_stubs`, `test_cng_verify_modes`, `test_stub_override` PASS;
  probe `classifier_fix_probe.log`: `fn=0x14007fdc0` retorna `rax=1`,
  `out0=7` (type 7), `out10=0x122` (code 0x122) para `synth_vgc`;
  `driver_status=0`, `crashed=0`, `exit=4`.
- Correção de premissa: `0x14007963C` **não** é chamado quando
  `0x1400781D8` retorna falso; `0x14007A4B4` retorna falso diretamente.
  `0x14007963C` só aparece em falhas anteriores do precheck. `0x140080028` é
  helper separado de dedup/thread-ring (`0x1400B3AF0`), não o classificador
  de `vgc.exe`.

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
   wait (`pending=4`).  Evento 5 standalone retorna `0xC00000AF` porque
   `[0x1400B4160]==0` (`0xC00000AF` é guarda intencional do helper 5; o
   contexto `[event+0x20]` não é lido).  Após o evento 4 (que instala o hook
   HAL PMC `0x14004D36C` e salva `0xFFFFF80010AD9F30` em `0x1400B4160`),
   `LWK_POST_DRIVER_SIGNAL_EVENT=4,5` faz o evento 5 restaurar o ponteiro e
   retornar `0`, mantendo `pending=4` (`event4_then5.log`,
   `sa_event5_report.md`).  Falta localizar/observar uma fonte **natural** que
   sinalize os 6 KEVENTs de `0x1400B4058..B4120` (nenhuma observada nos 20
   logs pós-DriverEntry; signalers calculam alvos em código virtualizado).
6. **P5** — concluído em 2026-12-19 para o caminho principal: classificador
   corrigido (PolicyInfo 48 B + cadeia de certificados real + CNG RSA verify)
   retorna `AL=1/type=7/code=0x122` para `vgc.exe`; callback real de load-image
   (`kind=3`) executa o classificador/insert do alvo e preenche o anel
   `B36E8` naturalmente (`used=1`, slot type 7/reason 0x122/EPROCESS
   `0x70001219FAA0`, `callbacks_natural.log`); `B3AF0` mantém `used=4`.
   Permanecem: branch de slot obsoleto/idade (120 s) e o protocolo completo
   dos demais IOCTLs/RC4 (o `0x22C000` já foi validado até o handler real e
   pelo bridge Wine, ver §10).
7. **P6** — em grande parte coberto em 2026-12-19: namespace de
   device/symbolic-link (`\Device\vgk_PLNOHACK`/`\??\vgk`), dispatch IRP guest
   (CREATE/DEVICE_CONTROL/CLOSE), MDL/páginas reais, seções nomeadas com
   abertura/views coerentes aliases e `driver_runtime` open/close foram
   implementados e testados; o harness expõe `LWK_POST_DRIVER_IPC_SOCKET` e o
   bridge Wine `lwkdev` (protocolo `lwk_ipc_proto.h`) comunicou ponta a ponta
   com o device/IOCTL `0x22C000` real do alvo (§10). Permanecem: DPC/APC/work
   items executáveis, shutdown IRP/cleanup/unload validados no alvo, parsing
   Authenticode arbitrário (hoje fixture modelada), nomes/handles de seção
   específicos do VGK e acesso `ZwQueryObject` de SECTION.
8. **P7** — parcial: o IOCTL `0x22C000` foi validado no alvo (input>=8,
   output=493, `STATUS_SUCCESS`, `info=493`) e pelo bridge Wine; protocolo
   completo/RC4 dos demais códigos `0x22Cxxx`, whitelist/validador e handshake
   real do `vgc.exe` ainda precisam ser capturados e validados sem otimizar
   por `STATUS_SUCCESS`/`D449`.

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

## 10. Device/symbolic-link e IRP/IOCTL (2026-12-18)

`CORREÇÃO` — biblioteca de dispositivo/namespace e IRP guest:

- `src/driver/device.c`/`include/driver/device.h`: nomes de device e links
  simbólicos (`\DosDevices\x`, `\??\x`, `\\.\x` canonicalizados para `\??\x`),
  lookup por nome sem diferenciar caixa, remoção em `IoDeleteDevice` com
  metadados guest, e `device_read_guest_unicode_string()` para ler
  `UNICODE_STRING` guest (stack/objeto).
- `src/nt/ntoskrnl_stubs.c`: `IoCreateDevice` registra `DeviceName` quando
  presente; `IoCreateSymbolicLink` registra o link e o alvo (em vez de no-op);
  `IoDeleteDevice`/`IoDeleteSymbolicLink` removem do namespace; `IofCompleteRequest`
  resolve IRP guest VA para o estado privado host.
- `src/driver/irp.c`/`include/driver/irp.h`: `irp_create_guest()` e
  `irp_create_guest_device_control()` (METHOD_BUFFERED) alocam IRP/IO_STACK/
  system buffer no guest (VAs guest nos campos), com `irp_get_guest_va`,
  `irp_resolve_pointer` e `irp_get_current_stack_location`.
- `src/driver/dispatch.c`: `dispatch_handler_is_guest()` cobre handlers em
  módulos guest (não só endereços `>= 0xFFFF9000...`); IRP guest é passado por
  guest VA; `lwk_guest_call_msabi` executa o handler guest. Limite: ainda usa
  stack host (`rsp=0`); se o handler passar ponteiros de stack a APIs, precisa
  de guest stack.
- `src/driver/driver_runtime.c`: IOCTL usa IRP guest quando `DeviceObjectGuest`
  e handler guest; novos `driver_runtime_device_open/close` despacham
  `IRP_MJ_CREATE`/`IRP_MJ_CLOSE` resolvendo o namespace (ou `DevicePath=NULL`).

`FATO` — provas unitárias: `test_device_namespace` e `test_irp_guest_dispatch`
PASS (`/tmp/opencode/sa_test_device_namespace.log`,
`/tmp/opencode/sa_test_irp_guest_dispatch.log`); regressão de IRP/dispatch/
runtime/api PASS. Diagnóstico opt-in adicionado ao harness:
`LWK_POST_DRIVER_DUMP_DEVICE=1` imprime namespace, symlinks, `DeviceObject`
(host/guest), `DRIVER_OBJECT` e `MajorFunction[]` com RVAs;
`LWK_POST_DRIVER_PROBE_IOCTL=<code>` (+ `LWK_POST_DRIVER_PROBE_MAJOR`) cria IRP
guest e despacha ao handler real do alvo.

`FATO` — evidência atual do alvo (logs já existentes): `IoCreateDevice`
recebeu `DriverObject=0xFFFF900000007000`, `DeviceName=0x60000007FD518`,
`DeviceType=0x22`, ret `0x140287381`; `DeviceObject` guest
`0xFFFF9000002AB000`; `IoRegisterShutdownNotification` ret `0x140204866`
(`Flags=0x800`); `IoCreateSymbolicLink` recebeu `rcx=0x60000007FD590` (link),
`rdx=0x60000007FD518` (device), ret `0x142A0974`
(`/tmp/opencode/post_classify_probe11.log:37272-37290` e `:56421`).

`FATO` — dump de runtime capturado em `device_ns_probe.log`
(`LWK_POST_DRIVER_DUMP_DEVICE=1`, 2026-12-18):
- `devices=1 links=1`; device registrado no namespace:
  `name=\Device\vgk_PLZNOHACK`, guest `0xFFFF9000002AB000`
  (`type=0x3`, `flags=0x0`, `device_type=0x0` **antes do fix de
  `IoCreateDevice` armazenar `DeviceType`; passou a `0x22` no follow-up**,
  `characteristics=0x100`, `extension=(nil)`; guest view `flags=0x804`).
- symlink registrado: `link=\??\vgk` → `target=\Device\vgk_PLZNOHACK`.
- `DRIVER_OBJECT`: host/guest `0xFFFF900000007000`, `type=4`, `size=0x150`,
  `DeviceObject=0xFFFF9000002AB000`, `DriverUnload=0x14004A7AC`.
- `MajorFunction[]`: `major=0x00` (CREATE) → `0x14005702C` (RVA `0x5702C`);
  `major=0x0E` (DEVICE_CONTROL) → `0x1400556F8` (RVA `0x556F8`);
  `major=0x10` → `0x14005A484` (RVA `0x5A484`).  O literal UTF-16
  `\Device\gobbledygook` em RVA `0xA0480` existe no PE, mas o nome de runtime
  efetivamente registrado pelo stub `IoCreateDevice` é
  `\Device\vgk_PLZNOHACK` (medido no dump).
- Probe `LWK_POST_DRIVER_PROBE_IOCTL=0x22C000` (`METHOD_BUFFERED`, input 19 B,
  output 256 B) chamou o handler real `0x1400556F8` e obteve
  `dispatch=0xC0000022` (`STATUS_ACCESS_DENIED`), `io=0xC0000022`, `info=0`,
  `finalize=0`; o handler executou `PsGetProcessImageFileName`/lock/imagem do
  chamador antes de negar acesso.  O log está em
  `/tmp/opencode/device_ns_probe.log` (e cópia comprimida em
  `out/postdriver_evidence/device_ns_probe.log.gz`).
- Estático no build atual: árvore de decisão de IOCTL em `.stub0`
  `0xDBB8E..0xDD24E` com 22 códigos `0x22C000..0x22C178` (lista no relatório
  `/tmp/opencode/sa_device_ioctl_report.md`); offsets externos antigos
  (`0x53694`, `0x112D1F`, `0x572A4`, `0x7A68C`) não são código válido no build
  atual. `0x53CB8` é prólogo de função válido chamado pelo wrapper
  `0x14009F560`, mas ainda não provado como `MajorFunction[IRP_MJ_DEVICE_CONTROL]`.
  Próximo passo: modelar a identidade/contexto de chamador esperado pelo
  handler (`vgc.exe`/EPROCESS/FileObject) ou probe CREATE/CLOSE para destravar
  o `STATUS_ACCESS_DENIED` do IOCTL alvo.

`FATO` — follow-up CREATE/IOCTL (2026-12-18, evidência
`/tmp/opencode/device_fix_probe2.log`, `sa_device_ioctl_report.md §7`):
- Causas raiz: o CREATE `0xC0000010` vinha de `IrpSp->FileObject`/
  `OriginalFileObject` nulos, `RequestorMode=KernelMode`, parâmetros/flags de
  CREATE ausentes e `DeviceType=0` (stub `IoCreateDevice` não salvava o tipo);
  o IOCTL `0xC0000022` vinha do check do EPROCESS chamador contra o anel
  `B36E8` sob lock `B3AE8`: o processo corrente do harness era o EPROCESS
  `0xFFFF90000000D000` (PID 4 `"System"`) e o anel estava vazio.
- Correções de biblioteca: `IoCreateDevice` salva `DeviceType` (0x22);
  `LWK_DEVICE_FILE_OBJECT` + `device_file_object_create/destroy` em
  `include/driver/device.h`/`src/driver/device.c`; `dispatch_irp` preserva
  `IrpSp->FileObject` fornecido pelo chamador; testes
  `test_device_namespace`/`test_irp_guest_dispatch` estendidos e PASS.
- No probe diagnóstico (`LWK_POST_DRIVER_PROBE_IOCTL=0x22C000`): o processo
  sintético/modelo `vgc.exe` (`0xFFFF9000002D4000`, PID 164) é bindado no
  thread/KTHREAD e um slot sintético (`type=7`, `reason=0x122`, EPROCESS
  `0x2D4000`) é inserido em `B36E8` para o probe (restaurado depois — isto é
  injeção diagnóstica, não produtor natural). Um FILE_OBJECT de device é
  criado; `RequestorMode=UserMode`, flags/parâmetros de CREATE, `UserIosb` e
  CREATE antes do IOCTL são montados.
- Resultado: CREATE (`tag=open`, major 0x00) → `dispatch=0x0`, `io=0x0`,
  `info=0`; IOCTL `0x22C000` (`tag=ioctl`, major 0x0E) **passou pelo check do
  anel** e chegou ao handler, retornando
  `dispatch=0xC0000004 (STATUS_INFO_LENGTH_MISMATCH)`, `io=0xC0000004`,
  `info=8`, bytes de saída `9A383DBA14E5039F` para o payload dummy de 19 B.
  Isso ainda é validação de comprimento/protocolo do handler real, não sucesso
  do protocolo.
- Pendências do track: descobrir o payload/RC4 esperado para `0x22C000` (e
  códigos `0x22Cxxx`); produtor natural do anel `B36E8`; dispatch guest ainda
  em host stack (avisos de ponteiro host em `w16_format_preview`/FS);
  seção nomeada/MDL + transporte IPC Wine↔LWK.

`FATO` — protocolo do IOCTL `0x22C000` decodificado (2026-12-18,
`sa_ioctl_protocol_report.md`, matrizes em `ioctl_matrix_{in,out}.log.gz`):
- `InputBufferLength` precisa ser `>= 8` (0..7 → `0xC000000D`; conteúdo é
  ignorado para este código; 8+ → passa).
- `OutputBufferLength` precisa ser **exatamente 493 (`0x1ED`)**; outros
  valores (8..492, 496/512/600/1024) retornam `0xC0000004`
  (`STATUS_INFO_LENGTH_MISMATCH`). Com 493: `STATUS_SUCCESS`,
  `IoStatus.Information=493`.
- O `info=8` nas falhas é só o header de 8 bytes: o wrapper externo lê
  `RDTSC` em `0x1400DD49B`, escreve `SystemBuffer[0..7]` e soma +8 em
  `IoStatus.Information` em `0x1400DD6CC`; em sucesso `info=493 = 8 + 485`.
- Os bytes `0..7` são `RDTSC ^ RC4_keystream[0..7]`; o wrapper copia o estado
  RC4 runtime de 258 bytes de RVA `0xB3530` (`0x1400B3530`, S[256]+i+j) e faz
  PRGA XOR sobre `OutputBufferLength` bytes (`0x1400DD5FF..0x1400DD6C6`).
  O RVA antigo `0x98260` não vale para este build. Bytes `8..492` são o
  payload de 485 bytes (hipótese estrutural: `uint32_t count` + 5×97 bytes de
  disk IDs; nos traces atuais os primeiros bytes escritos são zero).
- Caminho do handler: `0x22C000` → leaf `0x1400DBC0B` → `0x140058208` (jmp
  `0x14018A39A`), argumentos `rcx=SystemBuffer+8`,
  `edx=OutputBufferLength-8`, `r8=&IRP->IoStatus`, `r9d=0x22C000`; outros
  códigos da árvore têm handlers próprios (lista no relatório; não assumir 493
  para os demais). `0x22C018` foi verificado como `STATUS_NOT_IMPLEMENTED`.
- Harness ganhou `LWK_POST_DRIVER_PROBE_OUTPUT_LEN` (buffer de saída até
  4096); verificado no build atual em `/tmp/opencode/ioctl_493.log`
  (`LWK_POST_DRIVER_PROBE_IOCTL=0x22C000`, `..._OUTPUT_LEN=493`):
  CREATE `tag=open` → `dispatch=0 io=0 info=0`; IOCTL `tag=ioctl` →
  `dispatch=0x00000000`, `io=0x00000000`, `info=493`, `finalize=0`, primeiros
  32 bytes `DE59774EEBDF039F3DC0D041F11A1F32789E4FCFB2A35CCFE9AF34CF161D6BC9`
  (RDTSC^RC4 + payload); `driver_status=0x00000000`, `crashed=0`, `exit=4`.
  Evidência comprimida em `out/postdriver_evidence/ioctl_493.log.gz`.

`FATO` — servidor IPC no harness do alvo + validação Python (2026-12-19):
- O harness ganhou `LWK_POST_DRIVER_IPC_SOCKET=<path>` (modo servidor AF_UNIX,
  protocolo `lwk_ipc_proto.h`: OPEN/IOCTL/CLOSE/PING) e
  `LWK_POST_DRIVER_IPC_MAX_REQUESTS=<n>`; antes de servir ele modela o
  processo/imagem `vgc.exe` disparando os callbacks reais registrados
  (`post_driver_invoke_callbacks`), preenchendo `B36E8` naturalmente
  (`used=1`), e vincula o contexto ao EPROCESS `vgc.exe` para o handler.
- Cliente Python (`/tmp/opencode/test_ipc_client.py`) com o alvo real
  (`target_ipc_harness.log`, `target_ipc_client.log`):
  `OPEN status=0x0 handle=1`; `IOCTL 0x22C000` com input 8 B/output 493 B →
  `status=0x0 bytes_returned=493 output_len=493`; primeiros bytes
  `96d15aaf7edc039f3dc0d041f11a1f32789e4fcfb2a35ccfe9af34cf161d6bc9`;
  `CLOSE` chamou major 0x02, que o alvo não registra (`MajorFunction[2]=NULL`)
  → `0xC0000002` (não afeta o resultado do IOCTL); `driver_status=0`,
  `crashed=0`, `exit=4`. O log do servidor mostra `POST_DRIVER_IPC_LISTEN`,
  `POST_DRIVER_DEVICE_IOCTL_RESULT tag=ipc-ioctl ... info=493` e
  `POST_DRIVER_IPC_DONE served=3`.
- **Ponta a ponta Wine → LWK alvo validado** (2026-12-19,
  `target_wine2_harness.log` e `wine_vgk_client2.log`):
  - prefixo descartável `lwkdev-vgk-test` (snapshot btrfs CoW de `S04`,
    removido depois), serviço `lwkdev` (`lwkdev.sys` builtin via
    `WINEDLLPATH`), `LWK_DEVICE_NAME=\Device\vgk_PLNOHACK`,
    `LWK_LINK_NAME=\DosDevices\vgk`, socket
    `/mnt/lwk/bridge/lwkdev/lwk-vgk.sock`.
  - cliente Wine: `lwkdev_client.exe \\.\vgk 0x22C000 AAAAAAAA 493`:
    `CreateFileA(\\.\vgk) ok handle=0x3C`;
    `DeviceIoControl(0x0022C000) ok=1 err=0 bytes=493`; primeiros bytes
    `32 FE 24 AA B2 DD 03 9F 3D C0 D0 41 F1 1A 1F 32 78 9E 4F CF B2 A3 5C
    CF E9 AF 34 CF 16 1D 6B C9 53 ...` (RDTSC^RC4 + payload do handler real).
  - no harness alvo: `B36E8 used=1` via callback real; `tag=ipc-open` CREATE
    `0x0`; `tag=ipc-ioctl` major `0x0E` code `0x0022C000` input 9 B output 493
    B → `dispatch=0x0`, `io=0x0`, `info=493`; bytes do servidor
    `32FE24AAB2DD039F3DC0D041F11A1F32789E4FCFB2A35CCFE9AF34CF161D6BC9` batem
    com o cliente Wine; `tag=ipc-close` major `0x02` devolve `0xC0000002`
    (major sem handler no alvo, não afeta o IOCTL); `POST_DRIVER_IPC_DONE
    served=3`; `driver_status=0`, `crashed=0`, `exit=4`.
  - Observação: o `lwk_ipc_server` genérico continua baseado em
    `driver_runtime_load` (validado com `sioctl.sys`); o alvo `vgk.sys`
    empacotado é carregado pelo harness customizado, que agora expõe o
    mesmo protocolo `lwk_ipc_proto.h` via `LWK_POST_DRIVER_IPC_SOCKET`.
  - Evidências comprimidas: `out/postdriver_evidence/target_wine2_harness.log.gz`,
    `out/postdriver_evidence/wine_vgk_client2.log`,
    `out/postdriver_evidence/target_ipc_harness.log.gz`. Prefixo
    `lwkdev-vgk-test` e socket temporário removidos após o teste.
- Regressão canônica final (2026-12-19, `canon_final.summary.txt`):
  `driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`,
  `D449 reached=NO`, `STUB_CALL_COUNTS total=345 unique=32`,
  `HOST_LEAK_AUDIT leaks=0`, `exit=4`. `ctest` 39/40 PASS; a única falha é
  `debug_flags` pré-existente (`tests/test_debug_flags.c:21`), arquivo não
  alterado por este trabalho.

## 11. Loops pós-load, branch stale 120 s e filas DPC/APC/work-item (2026-12-19)

Diagnósticos opt-in adicionados (default inalterado):

| env | efeito |
|---|---|
| `LWK_POST_DRIVER_TRACE_LOOPS=1` | imprime `[LOOP_TRACE]` em `ExAcquire/ReleaseSpinLockShared` e `KeDelayExecutionThread` durante slices de guest thread; imprime `[POST_DRIVER_LBR_STATE]`/`[DIFF]` por round (contexto `0x1400BF4D0`, descritores `0x1400C2FD0..0x1400C3630`, lock `B3AE8`), anel de scan por round e `[POST_DRIVER_TRAP_STATE]` |
| `LWK_POST_DRIVER_INJECT_RING=1` + `LWK_POST_DRIVER_INJECT_RING_AGE_MS=<ms>[,<ms>]` / `..._TIMESTAMP=<hex>[,<hex>]` / `..._FLAGS=<hex>[,<hex>]` | injeta timestamps/idade e flags (`+0x0c`) configuráveis nos 2 slots de `0x1400B36E8`; sem os novos envs mantém `flags=0x18`, `stamp=0` |
| `LWK_POST_DRIVER_PROBE_QUEUE=1` (liga `LWK_QUEUE_DIAG=1`) | enfileira um DPC, um APC e um work item com callbacks host reais que argumentam e sinalizam os eventos 1/2/3 do Monitor; imprime execução/retorno e resumo de eventos |

`OBSERVAÇÃO` — **LBR (thread 1, `0x14008379C`, ctx `0x1400BF4D0`)** em
`/tmp/opencode/sa_loops_lbr12.log` (12 rounds, `LWK_SCHEDULER_TRACE=1`,
`LWK_POST_DRIVER_TRACE_LOOPS=1`): `[LOOP_TRACE]` registrou exatamente **12**
`KeDelayExecutionThread` com `interval=0x600000DFFC70`, `ticks=-5000000`
(500 ms), cada um precedido do par `ExAcquireSpinLockShared(0x1400B3AE8)` /
`ExReleaseSpinLockShared(0x1400B3AE8, old_irql=0)`; 105 pares de lock no
total (inclui as duas Scan threads compartilhando `B3AE8` e `B3EF0`). Os
snapshots `[POST_DRIVER_LBR_STATE]` (before/after/rounds 0..11) mostraram
estado coerente e constante: `ctx00=0`, `ctx20=0x7000004C90E0`,
`ctx28=0x1018`, `ring1=0x7000104CC920`, `ring2=0x700010A856A0`,
`count1=0x249F0`, `entry1=0x28`, `count2=0x3A98`, `entry2=0x18`,
locks/vendor `0`, sem nenhum `[LBR_DIFF]`; `pending=4`, 4 threads `state=1`,
`crashed=0`, `driver_status=0x0`, sem `GUEST_API_UNMAPPED`. Isso valida o
ciclo repetido de 500 ms e a coerência do contexto/descritores; a atribuição
LBR continua apoiada em 500 ms + proximidade da inicialização, pois este
caminho observado não acessa MSR/rings dentro do slice.

`FATO` — **branch stale 120 s da Scan** (`0x1400D2064..0x1400D2224`):
`test dword [rdi+0xc],0x10000; je 0x1400D2224`, depois
`now = qword [0xFFFFF78000000014]` (SystemTime/100 ns) − `[rdi+0x18]` e
`cmp rax,0x47868C00` (120 s), `jl` pula o bloco. Quando entra: chama
`PsGetProcessImageFileName(EPROCESS)` (log `0xE0000169`), depois
`ObOpenObjectByPointer(EPROCESS, 0x200, NULL, 0x1FFFFF, NULL, 0, &handle)`;
se `NT_SUCCESS`, chama o alvo XOR-IAT de `0x1400D21F6` com
`(handle, 0xC0000022)` — confirmado em runtime como `ZwTerminateProcess` —
e em seguida `ZwClose(handle)`; por fim `ObfDereferenceObject(EPROCESS)`.

`OBSERVAÇÃO` — **fresco vs stale no scan real** (3 rounds; ambos com
`flags=0x10018`, ou seja bit `0x10000` ligado, 2 slots:
`vgc.exe`/`0x122` e `VALORANT`/`0x1FDF`):
- fresco `/tmp/opencode/sa_loops_scan_fresh.log`
  (`AGE_MS=1000`, `stamp=now−1 s`): `[POST_DRIVER_TRAP_STATE] hit=0 delta=0`;
  `scan_tick=2`, `scan_flags=0x1000540`, `pending=4`, anel `B36E8 used=2`
  inalterado, `crashed=0`, `total=571 unique=46`. O scan ainda chama
  `ObOpenObjectByPointer` em outro sítio (`0x1401FB412`, `rdx=0`), sem o
  branch stale.
- stale `/tmp/opencode/sa_loops_scan_stale.log` (`AGE_MS=121000`,
  `stamp=now−121 s`): **4 hits** em `ZwTerminateProcess`
  (`delta=4`, `arg0=handle`, `arg1=0xC0000022`), porque as 2 Scan threads
  (ctx `B3348`/`B3358`) percorrem os mesmos 2 slots no round 0. Sequência
  exata observada por slot: `ObOpenObjectByPointer` no sítio
  `0x1400D2199` (`rcx=EPROCESS`, `rdx=0x200`, `r9=0x1FFFFF`) cria
  `handle=0x1038/0x1040/0x1044/0x1048`; `ZwTerminateProcess(handle,
  0xC0000022)` no sítio `0x1400D21F9` cai no trap stub (retorna
  `0xC0000022` e registra trap); `ZwClose(handle)` fecha o mesmo handle
  (`FS_CONTRACT ... status=0`); `ObfDereferenceObject` segue no sítio
  `0x1400D2224`. Estado final: `scan_tick=2`, `scan_flags=0x1000540`,
  `pending=4`, 4 threads `state=1`, anel `B36E8 used=2` **sem remoção do
  slot**, `crashed=0`, `driver_status=0x0`, sem unmapped,
  `total=587 unique=46`. Default sem os envs novos
  (`/tmp/opencode/sa_loops_ring_default.log`): `flags=0x18`, `stamp=0`,
  `trap delta=0`, `scan_tick=2`, `pending=4`, `total=563 unique=46`.

`CORREÇÃO` — **DPC/APC/work-item executáveis**: `src/nt/timer_stubs.c`
(`KeInitializeDpc`/`KeInsertQueueDpc`), `src/nt/sync_stubs.c`
(`KeInitializeApc`/`KeInsertQueueApc`) e `src/nt/system_stubs.c`
(`IoAllocate/Initialize/QueueWorkItem`) agora registram o objeto, rejeitam
enqueue duplicado (DPC/APC), enfileiram um host item no scheduler
cooperativo e executam o callback no round seguinte: código guest via
`lwk_exec_translate` + `lwk_guest_call_msabi` em guest stack própria, ou
callback host `ms_abi` em teste unitário; DPC recebe
`(Dpc, context, arg1, arg2)`, APC `NormalRoutine(NormalContext, arg1, arg2)`
e work item `(DeviceObject, Context)`. Logs `[DPC_*]`/`[APC_*]`/
`[WORK_ITEM_*]` só com `LWK_QUEUE_DIAG`.

`FATO` — validação:
- `tests/test_sync_stubs.c` estendido: DPC/APC/work host callbacks com
  argumentos exatos, rejeição de duplicado, requeue de DPC, e callback
  guest real via módulo PE fixture executado em `lwk_guest_call_msabi`;
  `PASS` em `/tmp/opencode/sa_loops_test_sync.log`.
- harness `/tmp/opencode/sa_loops_queue2.log` (`LWK_POST_DRIVER_PROBE_QUEUE=1`,
  4 rounds): `phase=enqueue ... dpc_queued=1 dpc_dup=0 apc_queued=1
  apc_dup=0 work_queued=1`; os 3 callbacks executam com `args_ok=1`
  (`[DPC_EXECUTE]`, `[APC_EXECUTE]`, `[WORK_ITEM_EXECUTE]`); o resumo mostra
  `event1/2/3_signal=0` e `event1/2/3_status=0x00000000` (o Monitor acordou,
  consumiu e tratou os 3 eventos), `pending=4`, `scan_tick=2`,
  `scan_flags=0x1000540`, `crashed=0`, `driver_status=0x0`.
- regressão canônica sem scheduler (`/tmp/opencode/sa_loops_canonical2.log`,
  `LWK_NO_FAULT_ENTRY_LOG=1`): `driver_status=0x00000000 (STATUS_SUCCESS)`,
  `crashed=0`, `D449 reached=NO`, `STUB_CALL_COUNTS total=345 unique=32`,
  `HOST_LEAK_AUDIT leaks=0`, `exit=4`.

Reprodução curta:
```text
# LBR (12 rounds)
LWK_SCHEDULE_SYSTEM_THREAD=1 LWK_SCHEDULER_TRACE=1 \
LWK_POST_DRIVER_ROUNDS=12 LWK_POST_DRIVER_TRACE_LOOPS=1 \
./build-opt/test_target_driver_entry_experimental

# Scan stale (trocar AGE_MS=1000 para fresco)
LWK_SCHEDULE_SYSTEM_THREAD=1 LWK_POST_DRIVER_ROUNDS=3 \
LWK_POST_DRIVER_TRACE_LOOPS=1 LWK_POST_DRIVER_INJECT_RING=1 \
LWK_POST_DRIVER_INJECT_RING_AGE_MS=121000 \
LWK_POST_DRIVER_INJECT_RING_FLAGS=0x10018 \
./build-opt/test_target_driver_entry_experimental

# DPC/APC/work-item
LWK_SCHEDULE_SYSTEM_THREAD=1 LWK_POST_DRIVER_ROUNDS=4 \
LWK_POST_DRIVER_PROBE_QUEUE=1 ./build-opt/test_target_driver_entry_experimental
```

## 12. Polimento final: Authenticode real, loops/filas, IOCTL matrix/RC4, guest stack, shutdown/unload (2026-12-19)

`FATO` — **Authenticode/PE real (`src/nt/ci_stubs.c`)**: para arquivos com
`signature_valid`, `CiValidateFileObject` agora parseia primeiro a tabela de
certificado PE (`WIN_CERTIFICATE`/PKCS#7 SignedData) via OpenSSL:
- extrai a cadeia do signer (subject/issuer CN, DER, tamanho, SHA-256 do DER,
  validade `NotBefore`/`NotAfter` FILETIME e algoritmo de digest do signer);
- calcula o digest Authenticode do PE (headers sem CheckSum/entrada de
  security directory, seções raw em ordem de arquivo e overlay antes do
  certificado), com fallback de SHA-256 cru para imagens sem tabela;
- popula `PolicyInfo` (48 B)/`CertChainInfo`/`CertChainMember` e o buffer de
  cadeia dinâmico (mínimo `0x2000`, cresce para cadeias maiores; até 16
  membros);
- expõe `lwk_ci_set_authenticode_pkcs7()` e o hook diagnóstico
  `LWK_CI_AUTHENTICODE_PKCS7=<path>` (precedência: tabela PE → override →
  fixture modelada das duas certs reais `cert0.der`/`cert1.der`).
Testes: `test_ci_stubs` PASS (`real_vgc_pkcs7=checked`),
`test_cng_verify_modes` PASS, `test_stub_override` PASS. Probe no alvo com o
PKCS#7 real do `vgc.exe` (`authenticode_real_probe.log`):
`[CI_AUTHENTICODE] source=override_pkcs7 certs=2 signer_alg=0x800c
file_alg=0x800c file_digest_size=32`; membros `Riot Games, Inc.` /
`DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1` e
`DigiCert Trusted Root G4`; `0x14007FDC0` retorna `rax=1`, `out0=7`,
`out10=0x122`; `driver_status=0x00000000`, `crashed=0`, `D449 reached=NO`.
Limitações registradas no relatório: o probe ainda usa imagem sintética
`0x2000` + PKCS#7 real via override (não o PE completo de 190 MB); PKCS#7
malformado cai no fallback modelado para preservar o comportamento do alvo.

`FATO`/`OBSERVAÇÃO` — **loops pós-load, stale 120 s e DPC/APC/work-item**:
enviroments diagnósticos opt-in (default inalterado):
`LWK_POST_DRIVER_TRACE_LOOPS=1` (log `[LOOP_TRACE]` em
`ExAcquire/ReleaseSpinLockShared`/`KeDelayExecutionThread` +
`[POST_DRIVER_LBR_STATE]`/`[DIFF]`),
`LWK_POST_DRIVER_INJECT_RING=1` + `..._AGE_MS`/`..._TIMESTAMP`/`..._FLAGS`
(timestamps/idade/flags por slot de `0x1400B36E8`), e
`LWK_POST_DRIVER_PROBE_QUEUE=1` (enfileira DPC/APC/work-item reais).
- LBR (thread 1, `0x14008379C`): 12 rounds mostraram 12
  `KeDelayExecutionThread(ticks=-5000000)` (500 ms), cada um após o par de
  spinlock `0x1400B3AE8` (105 pares no total com as Scan threads em
  `B3AE8`/`B3EF0`), snapshots `[POST_DRIVER_LBR_STATE]` constantes e nenhum
  diff; `pending=4`, 4 threads `state=1`, `crashed=0`, sem
  `GUEST_API_UNMAPPED` (`sa_loops_lbr12.log`). A atribuição LBR continua
  inferencial (sem MSR/rings observados no slice).
- Branch stale 120 s da Scan (`0x1400D2064..0x1400D2224`): confirmado
  `test dword [rdi+0xc],0x10000`; `now = [0xFFFFF78000000014]`;
  `now - [rdi+0x18] >= 0x47868C00` (120 s). Fresco (`AGE_MS=1000`): 0 traps,
  anel `B36E8 used=2` inalterado. Stale (`AGE_MS=121000`, `FLAGS=0x10018`):
  4 hits em `ZwTerminateProcess(handle, 0xC0000022)` (2 Scan threads × 2
  slots), com `ObOpenObjectByPointer` criando handles
  `0x1038/0x1040/0x1044/0x1048`, `ZwClose` fechando os mesmos handles e
  `ObfDereferenceObject`; `scan_tick=2`, `scan_flags=0x1000540`, `pending=4`,
  anel `used=2` sem remoção do slot, `crashed=0` (`sa_loops_scan_stale.log`).
- DPC/APC/work-item: `KeInitializeDpc`/`KeInsertQueueDpc` (`timer_stubs.c`),
  `KeInitializeApc`/`KeInsertQueueApc` (`sync_stubs.c`) e
  `IoAllocate/Initialize/QueueWorkItem` (`system_stubs.c`) registram,
  rejeitam enqueue duplicado (DPC/APC), enfileiram no scheduler cooperativo e
  executam o callback no round seguinte; callback guest via
  `lwk_exec_translate` + `lwk_guest_call_msabi` em guest stack própria, ou
  host `ms_abi` nos testes. `test_sync_stubs` PASS; probe
  `LWK_POST_DRIVER_PROBE_QUEUE=1` executou os 3 callbacks com `args_ok=1`,
  eventos 1/2/3 sinalizados/consumidos com `status=0`, `pending=4`,
  `crashed=0` (`sa_loops_queue2.log`). Regressão canônica do track:
  `driver_status=0x0`, `crashed=0`, `D449 reached=NO`, `total=345 unique=32`,
  `leaks=0`, `exit=4`.

`FATO` — **guest-stack dispatch e matrix IOCTL 0x22Cxxx**:
- `src/driver/dispatch.c`: handler guest agora roda em `LWK_GUEST_STACK` novo
  por dispatch (`lwk_guest_stack_create_owned(..., 0x49525044, 0, 0x100000)`,
  `rsp` 16-byte call-site alignado, preflight `DISPATCH_IRP`), com destroy em
  todos os caminhos de retorno/erro; caminho host e sincronização/completion
  inalterados. `tests/irp/test_irp_guest_dispatch.c` ganhou probe de RSP,
  alinhamento, stack guest fora da host, liberação e não-leak de regiões
  (2 dispatches), além de corrigir `PE_IMAGE` estático do fixture; PASS em
  todos os 19 testes de dispatch/IRP/device/runtime.
- Matrix runtime dos 22 códigos `0x22Cxxx` via servidor IPC do harness
  (`LWK_POST_DRIVER_IPC_SOCKET`, `LWK_SYNTH_PROCESS_RIOT_HEADER=1`,
  `ROUNDS=0`): dispatcher externo exige input>=8 e output>=8
  (`0xC000000D`/`Information=8` ou 0), decrypta todo o input com RC4 estado
  runtime `0x1400B3530` antes do handler (ponteiro `+8`/len-8), depois escreve
  header RDTSC de 8 B, soma 8 ao `Information` e RC4-encripta o output com o
  mesmo estado. Contratos observados: `0x22C000`=out 493; `0x22C02C`=out 72;
  `0x22C054`=out 9 (payload len 1); `0x22C090`=out 12 (payload 4);
  `0x22C094`=input 10 + output 9 + payload byte `0xEE`; `0x22C138`=out 12
  (payload 4); `0x22C164`=out 9; `0x22C178`=out 16; variável
  `0x22C0F0` (`info=out_len`) e `0x22C168` (input>=12 encriptado, out>=16,
  `info=out_len`); header-only `0x22C01C`/`0x22C058` (input>=13)/`0x22C114`
  (`info=8`); `0x22C018`=`STATUS_NOT_IMPLEMENTED` (`0xC0000002`);
  `0x22C030` exige out 72 mas retorna `0xC0000034`; `0x22C0E8`/`0x22C0EC`/
  `0x22C16C` retornam `0xC000000D` em todo o grid testado (input não
  resolvido); `0x22C110`/`0x22C118` retornam `0xC00000F0` (e
  `0xC000A013` em input=12); `0x22C140`/`0x22C144` continuam sem sucesso no
  grid amplo. Caveat observado: sessões IPC muito longas (~200–260 requests)
  esgotam regiões do address-space e retornam `0xC000009A` no dispatch antes
  do handler; o teste unitário confirma que a stack guest de dispatch é
  liberada a cada chamada, então o matrix foi dividido em sessões frescas.
- `0x22C000` decode: `rc4_state.bin` (258 B, `i=j=0`, permutação válida) em
  `0x1400B3530` + saída fresca de 493 B → plaintext header
  `0x00003194a5e24761` + payload de 485 B todo zero (`count=0`, nenhuma
  entrada de disco neste ambiente); ciphertext antigo decripta com o mesmo
  estado e também payload zero. Artefatos: `sa_ioctl_matrix_report.md`,
  `out/postdriver_evidence/ioctl_matrix/`.

`CORREÇÃO` — **shutdown/unload e `debug_flags`**:
- `tests/test_debug_flags.c` foi alinhado ao contrato atual: enquanto o
  tracer possui TF, `guest_restore(0x346)` mantém a imagem guest em `0x246` e
  `resume=0x346`; `iret_restore`/`observe` idem, e o bit de TF do tracer não
  aparece no guest. `test_debug_flags` PASS.
- `IoRegisterShutdownNotification`/`IoUnregisterShutdownNotification`
  registram/removem o device guest no registry de shutdown
  (`device_register/unregister_shutdown_notification`, flag
  `DO_SHUTDOWN_REGISTERED=0x800`); `device_namespace_reset` limpa o registry
  antes de destruir devices; `device_destroy` também descarta entradas stale.
  `driver_runtime_shutdown()` entrega `IRP_MJ_SHUTDOWN` (major 0x10) aos
  devices registrados (ou ao device fallback com `0x800`) via o dispatcher
  real e grava `Stages.ShutdownStatus`; `driver_runtime_unload()` chama
  `DriverUnload` guest em guest stack (`lwk_guest_call_msabi`, rcx=driver
  guest) e limpa notificações/estado.
- `tests/test_device_namespace.c` estendido cobre registro, flag, dispatch
  `IRP_MJ_SHUTDOWN`, unregister, destroy e unload; PASS.
- Probe no alvo real (`LWK_POST_DRIVER_PROBE_SHUTDOWN=1`,
  `shutdown_lifecycle.log`): device registrado `0xFFFF9000002AB000`,
  `notifications=1`, handler real `0x14005A484` executado até escrita via
  `ZwWriteFile`/`ZwClose`, `[POST_DRIVER_LIFECYCLE] shutdown=0x00000000
  stage=0x00000000 valid=1 notifications=1`, `driver_status=0x0`,
  `crashed=0`, `D449 reached=NO`, `exit=4`. O probe anterior
  `LWK_POST_DRIVER_PROBE_MAJOR=0x10` já confirmou `dispatch=0 io=0 info=0`
  (`shutdown_probe.log.gz`).
- Probe de unload no alvo (`LWK_POST_DRIVER_PROBE_UNLOAD=1`): na primeira
  execução (`unload_lifecycle_timeout.log.gz`) o guest
  `DriverUnload=0x14004A7AC` sinalizou os eventos de parada e terminou as 4
  threads (`COOP_THREAD_START`: index 0 Monitor `0x2a8000`, 1 LBR `0x2aa000`,
  2/3 Scan `0x2d7000/0x2d9000`), mas `KeDelayExecutionThread` chamava
  `lwk_scheduler_run()`, que dormia em `scheduler_sleep_until_ns()` até o
  deadline de um timer ativo (~130 s) mesmo sem threads vivas, estourando
  `timeout 180`. `CORREÇÃO` em `src/runtime/scheduler.c`: o scheduler não
  dorme em deadline de timer quando não há threads vivas nem host work; novo
  teste em `test_sync_stubs` (timer 500 ms + `lwk_scheduler_run()` retorna em
  <100 ms) PASS. Prova no alvo (`unload_fix.log`):
  `[POST_DRIVER_LIFECYCLE] unload loaded=0 device=(nil) stage=0x00000000
  valid=1 devices=0 shutdown_notifications=0`, `driver_status=0x00000000`,
  `crashed=0`, `D449 reached=NO`, `STUB_CALL_COUNTS total=371 unique=36`,
  `exit=4`; o unload real completa e o runtime fica limpo.
- `ctest --test-dir build-opt --output-on-failure -j2`: **40/40 PASS**
  (`ctest_final2.log`), incluindo `debug_flags`, Auth/CI, DPC/APC/work,
  device/shutdown, guest-stack e o novo regressivo do timer ocioso.

`FATO`/`LIMITAÇÃO` — **KEVENTs naturais e seção compartilhada do alvo**:
- `LWK_EVENT_SIGNAL_TRACE=1` foi adicionado a `KeSetEvent` (`sync_stubs.c`)
  para logar evento Monitor 0..5, caller guest RIP/RSP (via
  `g_host_binding_top` fraco), host RA, increment/wait e estado anterior;
  semântica preservada e teste em `test_sync_stubs` PASS. Em 5 probes do alvo
  (DriverEntry, loops, callbacks/ring natural, scan de imagens, shutdown major
  0x10, IOCTL `0x22C000`) houve **0** `[EVENT_SIGNAL_TRACE]`. No caminho de
  **unload** real (`DriverUnload=0x14004A7AC`, `unload_lifecycle.log`,
  confirmado com `LWK_EVENT_SIGNAL_TRACE=1` em `unload_event_trace.log`),
  porém, observou-se
  `[EVENT_SIGNAL_TRACE] event=0x00000001400B4058 monitor_event=0
  increment=0 wait=0 previous_state=0 host_caller_rip=0x14018F3C4`
  (retorno/stack `0x14018F3C4`; `guest_caller_rip=0` nesse caminho direto) —
  o KEVENT 0 do Monitor (`0x1400B4058`) — seguido de `KeReadStateEvent`,
  `KeDelayExecutionThread`, `KeWaitForMultipleObjects(6, WaitAny)` do thread
  Monitor, `KeResetEvent(0x1400B4058)` e `PsTerminateSystemThread(0xC00002FE)`.
  Também foi sinalizado `KeSetEvent(0x1400B3368, increment=0)` (trace
  `monitor_event=-1 host_caller_rip=0x14028925E`) antes de
  `IoUnregisterShutdownNotification`/`IoDeleteDevice`. Logo, o evento 0 tem
  signaler natural no unload; eventos 1..5 continuam sem signaler natural
  observado nos caminhos exercitados, e nenhum sinal sintético foi adicionado.
  O trace só via `KeSetEvent` cobre chamadas pela API modelada (não escritas
  diretas em `SignalState`). Após a correção do scheduler (timer ocioso), o
  unload real prossegue e completa (`unload_fix.log`).
- `LWK_OPEN_SECTION_TRACE=1` no DriverEntry real: única chamada é
  `ZwOpenSection` para o path runtime `\Device\vgk_CHEATINGBAD`
  (`access=0xF001F`, `OBJECT_ATTRIBUTES Length=0x30 Root=0 Flags=0x240`),
  retornando `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`) sem fallback
  `ZwCreateSection` nomeado. O nome não está plaintext no PE (o PE só contém
  `\Device\gobbledygook` em RVA `0xA0480`).
- Com a seção pré-criada em harness descartável (`/tmp`, não commitado), o
  alvo abre `handle=0x1010`, chama `ObReferenceObjectByHandle(...,
  MmSectionObjectType)`, lê `OBJECT_HEADER.Flags` em `body-0x15`, chama
  `ZwMakeTemporaryObject` e `ZwClose`, e termina com
  `driver_status=0x00000000`, `crashed=0`; não mapeia a seção nomeada nos
  caminhos exercitados. Seções posteriores são imagens sem nome
  (`ZwCreateSection`/`ZwMapViewOfSection`/`ZwUnmapViewOfSection`, size
  `0x1F8000`).
- Modelo/implementação: prefixo `OBJECT_HEADER` de 0x30 B em seções (body =
  base+0x30; TypeIndex/InfoMask/Flags em body-0x18/-0x16/-0x15;
  `PointerCount=1`), stub `ZwMakeTemporaryObject` (marca temporary,
  desvincula o nome para novos opens e mantém handles/views) e binding em
  `src/pe/import_registry.c` + teste `test_import_registry` e
  `test_section_target_shared_channel_pattern` em `test_file_api` (open
  ausente → NOT_FOUND; create/open normalizado; header; temporary; view
  coerente; close). Pendências: nomes relativos com `RootDirectory`/aliases
  de sessão e confirmar em qual caminho não exercitado o mapeamento
  compartilhado ocorre. O `vgc.exe` real está presente no ambiente
  (`/mnt/lwk/shared/vgk-test/vgc.exe` e instalado em `S04`, SHA-256
  `7ea899e59a4cc0ffc2678f6bcf09b75ed6d86506b691cc0201793fd7d3264a20`), mas
  não foi exercitado nesse track. Evidência: `sa_natural_report.md` e logs
  `sa_natural_*.log.gz`.

`OBSERVAÇÃO` — **vgc.exe real sob Wine com o bridge lwkdev** (2026-12-19,
prefixo descartável `lwkdev-vgc-test` clonado de `S04`, removido depois):
- harness alvo com `LWK_POST_DRIVER_IPC_SOCKET` +
  `LWK_SYNTH_PROCESS_RIOT_HEADER=1` (`device=\Device\vgk_PLZNOHACK`,
  `B36E8 used=1`); serviço `lwkdev` RUNNING com
  `LWK_DEVICE_NAME=\Device\vgk_PLZNOHACK`, `LWK_LINK_NAME=\DosDevices\vgk`.
- `lwkdev_client.exe \\.\vgk 0x22C000 AAAAAAAA 493`: `CreateFileA ok`,
  `DeviceIoControl ok=1 err=0 bytes=493`; bytes `722D90C1...` (e em outra
  execução `C20B3EC9...`) batem com
  `[POST_DRIVER_DEVICE_IOCTL_RESULT] tag=ipc-ioctl ... info=493` do handler
  real `0x1400556F8`; OPEN/CREATE `0x0`, CLOSE major 0x02 `0xC0000002`
  (não registrado no alvo).
- `vgc.exe --verbose` real (S04) retornou `rc=26 (0x1A)` e não gerou nenhum
  IPC adicional no harness. Trace `WINEDEBUG=+file` mostrou leitura/verificação
  de `C:\Program Files\Riot Vanguard\vgk.sys` e criação de log/serviço, sem
  `CreateFileW(\\.\vgk)`. Também foi testado alias do serviço `vgk` carregando
  `lwkdev.sys` (`sc query vgk` → RUNNING; `lwkdev_client` continua OK 493):
  `vgc.exe --verbose` permaneceu `rc=26` sem IPC. Também foi testado
  `sc start vgc` em prefixo descartável `lwkdev-vgc-svc-test` (clone de `S04`)
  com o serviço `vgk` apontando para `lwkdev.sys` e RUNNING: `lwkdev_client`
  continuou `ok=1 bytes=493` (bytes `5ACF7BF8...` batendo com o harness), mas
  `sc start vgc` retornou `rc=29` e `sc query vgc` ficou `STOPPED/1077` sem
  IPC do `vgc.exe`.
- Instrumentação adicional: em clone descartável com `tbs.dll` (`tbs=n`) e
  `spc_decode.dll`/registro OID, o trace `+file,+crypt` mostrou
  `CryptDecodeObjectEx` para OID `1.3.6.1.4.1.311.2.1.4` carregando
  `spc_decode.dll` e retornando 0 quando havia payload DER trailing; corrigido
  em `lwk-tools/wine_bridge/spc_decode.c` (commit `3eb0b15`), o retorno mudou
  de `vgc_rc=114` para `vgc_rc=26`. No clone com `vgk` service apontando para
  `lwkdev.sys` RUNNING + `spc_decode` corrigido, `lwkdev_client` continuou
  `ok=1 bytes=493` (`36E9CDCA...`), `vgc.exe --verbose` permaneceu `rc=26`, e
  `sc start vgc` retornou `rc=29` com `WIN32_EXIT_CODE=1` e
  `SERVICE_EXIT_CODE=206 (0xCE)` — o erro de serviço já conhecido do
  `vgc.exe` — sem nenhum IPC do `vgc.exe`; o trace mostra leitura/verificação
  de `vgk.sys` e `OpenServiceW/QueryServiceConfigW(vgk)`, mas nenhum
  `CreateFileW(\\.\vgk)`. Evidência em `out/postdriver_evidence/vgc_real/`
  (`vgc_full3_run.log`, `vgc_spcfix_run.log`, `vgc_full2_trace.log.gz`).
- Busca de signalers naturais dos eventos 1..5 no caminho IOCTL: harness alvo
  com `LWK_EVENT_SIGNAL_TRACE=1` + matrix de 20 códigos `0x22Cxxx` retornou os
  status esperados (`ioctl_event_probe.log`) e **0** linhas
  `[EVENT_SIGNAL_TRACE]` (`target_vgc_full3_eventtrace.log.gz`). Eventos 1..5
  não têm signaler natural nesse caminho; o evento 0 só foi visto no unload.
  Evidência completa em `out/postdriver_evidence/vgc_real/` (inclui
  `target_vgc_svc.log.gz`, `vgc_service_run.log`, `vgc_full2_run.log`,
  `vgc_full2_trace.log.gz`). O caminho de serviço/device do `vgc.exe` real
  permanece bloqueado no erro 206 do próprio Vanguard; os prefixos temporários
  foram removidos e `S04`/`lwk-riot` ficaram intactos.

`FATO` — regressão canônica final pós-integração e pós-fix do scheduler
(2026-12-19, `canon_polish2.log`, `canon_polish2.summary.txt`):
`driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`, `D449 reached=NO`,
`STUB_CALL_COUNTS total=345 unique=32`, `HOST_LEAK_AUDIT leaks=0`, `exit=4`;
`ctest` **40/40 PASS** incluindo `debug_flags`. `target_driver.sys` SHA-256
permanece `04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`.

## 13. Fecho do track KEVENTs (2026-12-19)

`FATO` — o track dos KEVENTs do Monitor fica fechado com este balanço:

- **Evento 0 (`0x1400B4058`)**: signaler natural observado no unload real
  (`DriverUnload=0x14004A7AC`):
  `[EVENT_SIGNAL_TRACE] event=0x1400B4058 monitor_event=0 increment=0 wait=0
  previous_state=0 host_caller_rip=0x14018F3C4`; em seguida o Monitor chama
  `KeReadStateEvent`, `KeWaitForMultipleObjects(6, WaitAny)`,
  `KeResetEvent(0x1400B4058)` e `PsTerminateSystemThread(0xC00002FE)`.
  O `KeSetEvent(0x1400B3368, monitor_event=-1)` antes do teardown também é
  natural. Evidência: `out/postdriver_evidence/unload_event_trace.log.gz`.
- **Eventos 1..5**: handlers/validação sintética já registrados nas seções
  anteriores (`events 1..3` → `NtTraceControl` RequestCode 1/2/4 com contexto
  `[event+0x20]`; `event 4` instala o hook HAL PMC em
  `HalPrivateDispatchTable+0x248` e salva o original em `[0x1400B4160]`;
  `event 5` restaura o ponteiro; `4,5` em sequência fecham com status `0` e
  thread viva). Nenhum signaler natural de 1..5 foi observado nos caminhos
  exercitados:
  - DriverEntry + scheduler (64 rounds), scan/ring e shutdown/unload;
  - matrix IOCTL dos 22 códigos `0x22Cxxx`, incluindo agora
    **`0x22C094`** (in=10/out=9, payload encriptado `0xEE`) e **`0x22C168`**
    (in=16/out=16, input encriptado), ambos com status `0` e **0**
    linhas `[EVENT_SIGNAL_TRACE]` (`ioctl_enc_eventtrace.log`);
  - callbacks de processo/thread/load-image (incluindo load-image de
    `vgc.exe` e `VALORANT-Win64-Shipping.exe`), Ob pre/post (8 invocações),
    Cm (12 classes) e Ex (`\Callback\PowerState`, 37 invocações): todos com
    **0** `[EVENT_SIGNAL_TRACE]`.
- **Diagnóstico opt-in adicionado**: `lwk_kernel_callbacks_invoke_ob`,
  `lwk_kernel_callbacks_invoke_cm` e `lwk_kernel_callbacks_invoke_ex` em
  `src/nt/kernel_callbacks.c`/`include/nt/kernel_callbacks.h`, snapshot de
  `OB_CALLBACK_REGISTRATION` no `ObRegisterCallbacks` e `[KERNEL_CALLBACK_DIAG]`
  com `LWK_CALLBACK_DIAG=1`; no harness,
  `LWK_POST_DRIVER_CALLBACK_MATRIX`, `LWK_POST_DRIVER_INVOKE_EXT_CALLBACKS` e
  `LWK_POST_DRIVER_INVOKE_EX_CALLBACKS` (nenhum default alterado). O
  `LWK_EVENT_SIGNAL_TRACE=1` continua opt-in e só observa chamadas via
  `KeSetEvent` modelado; escritas diretas em `SignalState` não seriam vistas.
- **Limitações assumidas no fecho**: o `vgc.exe` real continua bloqueado no
  erro `206 (0xCE)` do serviço Vanguard sob Wine; `0x22C0E8`/`0x22C0EC`/
  `0x22C16C`/`0x22C140`/`0x22C144` seguem input-gated/unresolved. O fecho
  operacional é: evento 0 com signaler natural provado; eventos 1..5
  validados pelo dispatch sintético, sem signaler natural observado e sem
  sinal sintético adicionado ao caminho natural.
- **Avanço pós-fecho (2026-12-19)**: bindings `PsGetProcessExitStatus` e
  `PsGetThreadExitStatus` adicionados em `src/pe/import_registry.c`/
  `src/nt/system_stubs.c` (status `STATUS_PENDING`); a matriz completa de
  callbacks de processo/thread/load-image (incluindo `pid=16`/VALORANT e os
  8 nomes de imagem) terminou sem crash e com **0** `EVENT_SIGNAL_TRACE`
  (`process_thread_image_callbacks_full.log.gz`). `0x22C16C` exige
  `OutputBufferLength >= 8+0x6a40`; com `out=0x6a48` retorna
  `0xC0000287` (`STATUS_REINITIALIZATION_NEEDED`) porque o descritor
  `0x1400bcf68`/`0x1400bcf70` está com alvo resolvido nulo no dump runtime
  (`0x1400bcf88 ^ 0x1400bcf78 == 0`), sem `EVENT_SIGNAL_TRACE`. Para
  `0x22C140`, o probe diferido (`LWK_EXEC_PROBE_DEFER=1`, após
  `CPUID_HWBP_RELEASE`) capturou RKTRACE de 118k passos em
  `0x140059d0c`: o handler lê qwords em `input+0`/`input+8` (e depois
  `input+0x10`); payload zerado retorna `0xC000000D`, payload aleatório
  retorna `0xC0000141` (`STATUS_INVALID_ADDRESS`). Evidência nova em
  `out/postdriver_evidence/kevent_closure/`.
- **Novo avanço (2026-12-19) — contrato de `0x22C0E8`/`0x22C0EC` e negativo de
  KEVENT**: em `0x22C0EC`, `word0=4` ou `5` é aceito (`byte2=0` devolve
  `STATUS_SUCCESS`, `info=4096`, payload de saída zero; `byte2=1` devolve
  `STATUS_SUCCESS`, `info=16`, payload de 8 B no `SystemBuffer` compartilhado).
  Em `0x22C0E8`, `word0=4/5` com `byte2=0` chega ao caminho de log e devolve
  `0xC000003E` (`STATUS_DATA_ERROR`), em vez de `0xC000000D`. Outros valores
  testados de `word0`/`byte2`/tail retornam `0xC000000D`. Dois RKTRACEs
  deferidos do handler `0x140058b34` (~672k passos cada, `word0=4`,
  `byte2=0/1`) mostram leitura apenas de `input+0` (word) e `input+2`
  (byte), **0 escritas** na faixa dos KEVENTs do Monitor
  `0x1400B4058..0x1400B413F`, **0** `EVENT_SIGNAL_TRACE`; as únicas escritas de
  imagem antes do wrapper são a mailbox de canário
  `0x1400B36B4/B36B8`. Logo, `0x22C0EC` (heartbeat/consulta com seletor 4/5)
  não é signaler natural dos eventos 1..5. Artefatos:
  `fuzz0e8_results.jsonl.gz`, `fuzz0ec_results.jsonl.gz`,
  `fuzz0ecb2_results.jsonl.gz`, `trace_22c0ec_sel4_flag0.log.gz`,
  `trace_22c0ec_sel4_flag1.log.gz`, `trace_22c0ec_event_scan.txt`.
- **Novo avanço (2026-12-19) — `0x22C140`/`0x22C144` e watchpoint de escrita
  direta no unload**: 62 casos pareados de `0x22C140`/`0x22C144` (31 cada,
  candidatos A/B ambos não nulos) retornam todos `0xC0000141` com **0**
  `EVENT_SIGNAL_TRACE` (`fuzz140pairs_results.jsonl.gz`). Para cobrir escritas
  diretas em `SignalState` (não vistas por `EVENT_SIGNAL_TRACE`), um hardware
  write-watchpoint (`LWK_HWWRITE_EA`, 8 bytes em `event+0` cobrindo
  `SignalState` em `+4`) foi armado na entrada do `DriverUnload` real
  (`0x14004A7AC`) via exec probe diferido (`LWK_EXEC_PROBE_DEFER=1`,
  `LWK_HWWRITE_ARM_AT_PROBE=1`) após a liberação do `CPUID_HWBP`; no controle
  positivo do evento 0 o watch registrou `hits=2` (escritas do caminho
  modelado `KeSetEvent`/`KeResetEvent`, valores `0x0000000100060000` e
  `0x0000000000060000`) junto de `EVENT_SIGNAL_TRACE` para
  `0x1400B4058`. Nos runs separados dos eventos 1..5 o watch ficou
  `armed=1` com **hits=0**, `driver_status=0x00000000`, `crashed=0`, unload
  completo — nenhuma escrita direta em `SignalState` e nenhum signaler
  natural no caminho de unload. Limitação: o watch foi armado após o
  `DriverEntry` (fase de unload/lifecycle); a fase de rounds pós-load continua
  coberta por `EVENT_SIGNAL_TRACE` negativo e pelo scan estático de xrefs.
  Artefatos: `watch_event_unload_summary.txt`, `watch_ev0..5_unload.log.gz`.
- **Evidência**: `out/postdriver_evidence/kevent_closure/` (`README.txt`,
  `ioctl_enc_eventtrace.log`, `ex_callbacks_eventtrace.log.gz`,
  `ob_cm_callbacks.log.gz`, `process_thread_callbacks_eventtrace.log.gz`,
  `img_vgc_eventtrace.log.gz`, `img_val_eventtrace.log.gz`) e
  `out/postdriver_evidence/unload_event_trace.log.gz`.

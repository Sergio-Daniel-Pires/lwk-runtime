# SOP — rastrear quem produz um status terminal

Este SOP transforma o terminal observado (`0xC000007A`, `0xC0000022`,
`0xC0000365`, ...) numa cadeia verificável até o **input de ambiente/modelo**
que seleciona o caminho.  Regra: o status terminal é **observado, nunca
critério de sucesso**; a correção é no ambiente/modelo, não no valor, no
`mov` do status, no destino do salto ou na tabela de imports.

## 1. O que registrar primeiro (o "quem deu o erro")

```bash
lwk-tools/terminal_origin.py /tmp/opencode/<run>.rktrace \
  --pe data/drivers/target_driver.sys --status 0xC000007A \
  --json /tmp/opencode/<run>-origin.json
```

Esse registro diffável (`docs/terminal_status_matrix.md` §7) dá:

- `status`/`carrier` no dispatch final (`0x18AD30` por padrão, `r9`);
- `handler_of_producer`: bloco `.grfn1` onde o status foi materializado;
- `handler_at_dispatch`: bloco `.grfn1` imediatamente antes do dispatch.

Se o terminal é escolhido por **seleção de handler** (um dispatch indireto
antes do dispatch final), procure no RKTRACE a instrução de decisão que escolhe
entre os alvos (ex.: `test cl,bl; cmovne r8,rax`), não apenas o `jmp rax`.
Anote:

1. RIP da decisão e o registrador/flag que decide (`bl`, `r8`, `rdx`, ...);
2. o valor desse registrador/flag nos dois runtimes (LWK × KE);
3. o escritor anterior do registrador e, se for leitura de pilha/memória,
   o endereço do slot e a última store que o escreveu.

O RKTRACE tem registradores por passo (`iter_rktrace_light` em
`lwk-tools/rktrace.py`); uma janela curta pode ser percorrida com Capstone para
disassemblar só os RIPs observados.  Para uma cadeia simbólica mais longa,
gerar `semantic_events.jsonl` de uma janela com
`lwk-tools/triton_trace_semantics.py` e usar
`lwk-tools/trace_provenance.py --at-rip <rva> --explain-reg <reg>` ou
`--explain-slot <offset>`; para uma instrução guest `cmp/test` específica,
`--at-rip` + a flag/registrador consumido costuma fechar antes do cap.

### 1.1 Exemplo C7A: onde nasce a seleção

```text
terminal r9=0xC000007A @ 0x18AD30
  <- handler 0x16CBB04 (bloco .grfn1 que calcula o status)
  <- seleção em 0xFF5683/0xFF5685:
       0xFF54B9  mov r14,[rsp+0x3c0]
       0xFF54C1  test r14b,r14b        ; LWK r14=0  | KE r14=0x00186529B8A00401
       0xFF54C4  sete bl
       0xFF5683  test cl,bl            ; LWK cl=1, bl=0 -> ZF=1
       0xFF5685  cmovne r8,rax         ; LWK não toma 0x30082F (C7A); KE toma 0x300857 (C22)
```

Em LWK `[rsp+0x3c0]=0` vem de `[rsp+0x628]`, escrito com `rax=0` em
`0x1401772DE` — retorno da chamada `call 0x14007409C` em `0x1401772D9`.
Dentro de `0x14007409C`, `call 0x14008D138` em `0x1401026A9` retorna `0` e
`0x1401026F8` (`je 0x140107450`) zera `AL`.

### 1.2 Exemplo C22: rota/handler do KE e transporte por slots (2026-12-17)

Depois das correções de classe 77/`ci.dll`/`cng.sys` e PE backing, o LWK
passou a selecionar o mesmo handler C22 do KE.  O mesmo procedimento dá:

- `terminal_origin.py` em `/tmp/opencode/c22-origin-scanignore.rktrace`
  (`/tmp/opencode/c22-origin-scanignore.json`): `status=0xC0000022`,
  `carrier=r9`, `dispatch=0x18AD30 @ 10634172`, `carrier_first=0xE85785 @
  8581721`, `handler_of_producer=0x2AB3B7` (11.365 instr) e
  `handler_at_dispatch=0x22001F` (49.416 instr).
- seletor: `0xFF54B9 mov r14,[rsp+0x3c0]` com `r14=[rsp+0x3c0]=
  0x00330606F583D501` (byte baixo 1, não-zero), `0xFF5683 test cl,bl`
  (`rcx=1`), `0xFF5685 cmovne r8,rax` com ZF=0 escolhe `rax=0x140300857`
  (não `r8=0x14030082F`); `0xFF90DD jmp rax` vai para
  `0x140300857 -> 0x14272F8A8` (handler C22), a mesma sequência
  `0xFF90DD -> 0x300857 -> 0x272F8A8` do stream KE.
- transporte: `0xE8577A mov rax,[rsp+0x220]` (slot `0x7FD340`) →
  `0xE85782 mov r9,rax` põe `C22` em `r9`; `0x20C798 mov r9,[rsp+0x1c0]`
  (slot `0x7FD7B0`) repõe `C22` em `r9`; `0x18ACE4 mov r9,[rsp+0xc0]`
  leva ao dispatch `0x18AD30` (`r9=0xC0000022`).  Os watches ancorados em
  `0x14272F8A8` detectam os stores explícitos `0xE871BD`/`0xBD3920`
  (slot `0x7FD7B0`), `0xE841DC` (slot `0x7FD340`, após `0xE841D9 mov
  rax,[rax]` ler `0x7FD7C8`) e `0x1424AD45C` (slot `0x7FD7C8`,
  `r11=C0000022`); os operandos MBA do `add` que gerou `r11=C22` em
  `0x24ACD39` não foram desdobrados além do bloco.
- comparação com o C22 histórico do KE (`docs/grfn1_f4skip_coverage.md`):
  mesmo `0x20C798`/`[rsp+0x1c0]`→`r9`, mesmo veredito do packer; os 9
  imediatos `0xC0000022` do binário têm 0 execuções no trace LWK e nenhum
  stub retorna `C22` (FS/eventos `status=0x00000000`).  O C22 atual é a
  mesma classe de veredito na rota C22, não nova falha de API/ambiente.

`NOTA` — para a captura single-step chegar ao dispatch, o helper de
varredura de bytes `0x8E2A8..0x8E3DE` foi ignorado como quinto par
(`0x14008E2A8:0x14008E3DE`); sem ele o teto de 20M eventos parava em
`0x14008E301`.  O helper executa nativamente, sem `rdtsc`/`pushfq`/stub;
native probes e trace terminam iguais em `C0000022`/`crashed=0`.

## 2. Achar o primeiro ponto de valor diferente (LWK × KE)

Fluxo vs valor: quando os dois streams executam os mesmos RVAs, o sintoma deixa
de ser um desalinhamento e passa a ser um **valor** diferente.  Para não perder
tempo em implementações equivalentes de helpers (ex.: `memset` escolhendo
SSE × ERMS por feature de CPU), compare a partir de uma âncora RVA comum:

1. Escolha uma âncora comum (entrada da função, chamada de import, RVA do
   milestone). Ex.: `0x8D138`, `0x1026A9`, `0x1026AE`, `0xFF54B9`.
2. Extraia as duas sequências de RVA a partir da âncora:
   - LWK: `lwk-tools/rktrace_slice.py` ou uma varredura
     `iter_rktrace_light(trace)` a partir do `seq` da âncora;
   - KE: `out/ke-reference/keA.rva.bin` (uint64 LE) a partir do índice da
     âncora (ou `.kchunk`/`KERNEMUL_CHUNK_DUMP_RVA` para janela).
3. Compare RVA a RVA e relance no primeiro índice divergente:

```python
# esqueleto mínimo; os dois lados são RVAs relativos à base do driver
for i in range(min(len(a), len(b))):
    if a[i] != b[i]:
        print(i, hex(a[i]), hex(b[i]))
        break
```

`lwk-tools/trace_rip_diff.py --a <lwk-slice> --b <ke-slice>` faz o mesmo para
streams suportados; `subsequence_align.py` serve quando um lado é parcial
(`LWK_TRACE_IGNORE_PAIRS`) e `chunk_verify.py` quando se compara por chunks.
Sempre ancorar em RVA, nunca no índice absoluto (há offsets de boot/loader e
instrumentação diferentes).

### 2.1 Separar detours de implementação de divergência semântica

Se o primeiro hit for um helper de biblioteca (ex.: `memset` em `0x9F900`,
`test byte [rip+...],2` escolhendo SSE × ERMS), **não** é a causa: os dois
lados fazem o mesmo trabalho e rejuntam.  Localize o rejoin (ex.: retorno em
`0xE0EE6`) e continue a comparação a partir dele.  Registre o detour como
artefato conhecido, não como bug de ambiente.

### 2.2 No ponto divergente, leia o input do lado ausente

Para um `jmp reg`/`cmov`/`jcc` divergente:

1. disassemble a instrução e as anteriores imediatas (Capstone sobre o PE, a
   partir do RVA, nunca em offset de arquivo);
2. decodifique o valor do registrador decisor no RKTRACE;
3. siga o escritor para trás: em geral o salto é derivado de uma chamada de
   import (`call qword [rip+disp]` → IAT) ou de uma leitura de ambiente
   (`KUSER`, GS/KPCR, objeto, pool);
4. resolva o slot IAT pelo PE (`pe_symbols.py`/tabela de imports) e confira os
   argumentos (`rcx,rdx,r8,r9`) e o retorno (`rax` no passo seguinte à chamada);
5. para o KE, se faltar registro/memória, rode um dump cirúrgico:

```bash
# dentro de /root/workplace/kernemul/run-lwkernel
KERNEMUL_VCPUS=1 KERNEMUL_DETERMINISM=1 \
KERNEMUL_RDTSC_VALUE=0x186529B8A004E0 \
KERNEMUL_IMAGE_BASE=0x140000000 \
KERNEMUL_RIP_TRACE=1 \
KERNEMUL_CHUNK_DUMP_RVA=<rva> KERNEMUL_CHUNK_DUMP_STEPS=<n> \
KERNEMUL_CHUNK_DUMP_REGS=1 KERNEMUL_CHUNK_STOP_AFTER_DUMP=1 \
/root/workplace/kernemul/build-x64/kernemul target_driver.sys
```

`KERNEMUL_RIP_TRACE=1` é obrigatório: sem ele o hook que arma o dump por RVA
não é instalado.  O dump mostra a instrução em `<rva>` e os GPRs **antes** de
executá-la.

### 2.3 Exemplo C7A: do `jmp rdx` ao contrato de ambiente

- `0x14008D138` chama `ZwQuerySystemInformation(SystemModuleInformationEx=77)`
  e devolve o `ImageBase` do módulo cujo basename bate com `rcx`
  (`rcx = 0` devolve o primeiro módulo, `ntoskrnl.exe`).
- O primeiro desvio LWK×KE dentro de `0x8D138` é `0x28712D2 jmp rdx`:
  - LWK: `rdx = 0x141B4E87F` (alvo alternativo)
  - KE:  `rdx = 0x140300500 -> 0x1402652120`
- A origem do `rdx` está na resposta de `ZwQuerySystemInformation(77)`:
  `call [rip-0x1d9056]` em `0x27C278`, retorno em `0x27C27E`.
  - LWK (antes): `rax = 0xC00000BB` (`STATUS_NOT_SUPPORTED`) e
    `*ReturnLength = 0`, porque `src/nt/system_stubs.c` não modelava a classe.
  - KE: `rax = 0xC0000004` (`STATUS_INFO_LENGTH_MISMATCH`) e
    `*ReturnLength = 12 * 0x140 + 2 = 0xF02`.
- Contrato KE/Kernemul (`nt_sysinfo_ops.cpp`):
  `required = count * 0x140 + sizeof(uint16_t)`; escreve `ReturnLength`;
  `length < required` → `STATUS_INFO_LENGTH_MISMATCH`; senão preenche uma
  corrente de entradas `RTL_PROCESS_MODULE_INFORMATION_EX`
  (`NextOffset = 0x140`, cada uma com `BaseInfo.FullPathName` e
  `OffsetToFileName`) seguida de `uint16_t` zero.

Correções de ambiente aplicadas a partir dessa cadeia:

| input de ambiente | antes no LWK | modelo correto |
|---|---|---|
| `ZwQuerySystemInformation(SystemModuleInformationEx=77)` | `STATUS_NOT_SUPPORTED` | `INFO_LENGTH_MISMATCH` + `ReturnLength`, e corrente `RTL_PROCESS_MODULE_INFORMATION_EX` |
| lista de módulos carregados | só `ntoskrnl.exe` e `vgk.sys` (este duplicado) | inclui os módulos de sistema que o driver procura por nome: `ci.dll` e `cng.sys`; sem duplicata de `vgk.sys` |
| caminho de módulo (`FullPathName`) | `\SystemRoot\system32\<name>` para todos | `.sys` em `\SystemRoot\System32\drivers\`, `.dll`/`.exe` em `\SystemRoot\System32\` |
| backing dos módulos `ci.dll`/`cng.sys` | só entrada nome/base/tamanho no registro | PE real carregado na base guest (`pe_load_at_guest_base` + relocations), com file-image stub do path; o driver valida o header em `0x7CDA0` e resolve exports por `0x7D58C`/`0x7D1B4`/`0x10B46D` |
| export chamado dinamicamente pelo driver (ex.: `KeInitializeEvent`, VA `ntoskrnl+0x46ED30`) | VA não executável na imagem guest-backed (`GUEST_API_UNMAPPED`) | stub de ambiente + binding export VA → host (`lwk_guest_module_bind_export`; `import_registry_bind_guest_exports` liga todos os exports modelados) |
| exports de callback (`ExCreateCallback`, `ExRegisterCallback`, `ExUnregisterCallback`, `ExNotifyCallback`) | `ExCreateCallback` em `ntoskrnl+0xAF6DA0` sem stub → `[GUEST_API_UNMAPPED]` | modelo de `_CALLBACK_OBJECT` (0x38: `'Call'`, lista self em +0x10/+0x18, `AllowMultipleCallbacks` em +0x20), registro nome→objeto e registro/remoção de callbacks (`src/nt/kernel_callbacks.c`) |
| `int 0x20` em `0x14000109D` | `#GP(SI_KERNEL, trapno=13, err=0x102)` no Linux | `emulate_guest_software_interrupt`: vetor >=32 é interrupção; consome `CD imm8` (`RIP += 2`), sem handler (equivalente ao Unicorn/KE) |
| `DbgPrompt` (`ntoskrnl+0x632CD0`) | VA sem stub (`GUEST_API_UNMAPPED`) | stub retorna `0` bytes (breakpoint não tratado no KE) |
| `KeSetEvent`/`KeResetEvent`/`KeClearEvent`/`KeReadStateEvent` (+ wait/delay) | exports em `ntoskrnl`, chamados após `ZwWriteFile` | estado `_DISPATCHER_HEADER.SignalState` em +4, retorno do estado anterior no set/reset/clear e consumo de evento synchronization Type=1 no wait (`src/nt/sync_stubs.c`) |
| `PsSetCreateProcessNotifyRoutine` (legado, `ntoskrnl+0x815650`) | VA sem stub (`GUEST_API_UNMAPPED`) após `PsSetCreateProcessNotifyRoutineEx` | callback kind 6 no registro de callbacks (`kernel_callbacks.c`), com set/remove |
| `KeCancelTimer` (+ initialize/set/read state/Ex, `ntoskrnl+0x2A7AB0`) | VA sem stub | `_KTIMER` modelado (`src/nt/timer_stubs.c`): DueTime +0x18, Dpc +0x30, Period +0x3C; set devolve estado anterior, cancel limpa e devolve was_set, read-state lê SignalState |
| `strcmp` import sobre string no stack guest identity-mapped | `ASSERT_HOST_PTR` abortava (`class=STACK`) | `ptr_is_host_addressable()` aceita endereço identity-mapped de região viva (stack/imagem), mantendo o bloqueio para VA guest decoupled |

O helper `0x8D138` é chamado três vezes por `0x7409C`: `rcx=0` (primeiro
módulo → `ntoskrnl.exe`), `"ci.dll"` (helper `0x6DFA8`, construído por XOR
`0x482ADC761B20048E ^ 0x482AB01A7F0E6DED` em `0xF91F8..0xF9229`) e
`"cng.sys"` (helper `0x6A35C`, `0x4859C9695169038E ^ 0x482AB01A7F0E6DED` em
`0xF350E..0xF3546`).  Os cinco call sites diretos a `0x8D138` no alvo são
`0x1026A9` (`rcx=0`), `0xF922F` (`ci.dll`), `0xF3546` (`cng.sys`),
`0x10AD59` (`ci.dll`) e `0xD1316` (`rcx=0`).

## 3. Corrigir, validar, repetir

1. Corrija o **modelo** no ponto de ambiente (stub, lista de módulos, campo de
   objeto, leitura de KUSER/GS/KPCR), nunca o valor do terminal.
2. Adicione um teste unitário que fixe o contrato (exemplo:
   `tests/test_system_stubs.c` cobre `SystemModuleInformationEx`: probe com
   `NULL`, `ReturnLength`, corrente `NextOffset=0x140`, cauda zero e buffer
   curto; `tests/test_address_space_registry.c` cobre o alias identity-mapped).
3. Rebuild e rerode o mesmo run.
4. Verifique que:
   - o primeiro desvio RVA mudou de ponto (e/ou a decisão `0xFF5685` mudou de
     valor do lado certo);
   - a seleção de handler resultante é consequência desse input (não foi
     escrita à mão);
   - rode também a referência nativa: `LWK_NO_SINGLE_STEP=1` (sem TF) e exija
     `crashed=0`, sem leak/falha nativa;
   - registre o status final apenas como observado (`driver_status=...`).
5. Se o caminho corrigido revelar outro input de ambiente ausente, repita a
   partir do passo 2.

## 4. Extrapolação: checklist rápido para um terminal novo

- [ ] `terminal_origin.py` → status, carrier, dispatch, `handler_of_producer`.
- [ ] achar a seleção de handler/rota (branch ou dispatch indireto) e seu
      registrador/flag decisor;
- [ ] achar o escritor do registrador/slot; se vier de chamada, identificar
      função e argumentos;
- [ ] se a função é import/stub, resolver o símbolo pelo PE e inspecionar
      o modelo LWK (`src/nt/*_stubs.c`, `src/pe/import_registry.c`) contra a
      referência (Kernemul source / dump KE);
- [ ] se o endereço de entrada vem de um **export resolvido dinamicamente**
      pelo próprio driver (ex.: queda em VA `ntoskrnl+RVA` com
      `[GUEST_API_UNMAPPED]`), não basta o módulo estar no registro: a imagem
      guest-backed é data-only; adicione/valide o stub e o binding export VA →
      host (`lwk_guest_module_bind_export`, `import_registry_bind_guest_exports`)
      e confira o layout do objeto (`_DISPATCHER_HEADER`, etc.) contra
      `kernemul/src/kernel/win/`;
- [ ] se o input é memória, classificar a região (stack/pool/imagem/objeto/
      KUSER/GS) e comparar o campo/valor com o KE na mesma âncora RVA;
- [ ] se a leitura é de uma imagem de módulo de sistema, confirmar que a base
      tem backing PE real na address space (não apenas registro nome/base);
      validar `MZ`/NT headers/export table no RVA antes de suspeitar do driver;
- [ ] ignorar detours de implementação de helpers (rejuntar e continuar);
- [ ] corrigir o modelo, teste unitário, rebuild;
- [ ] rerodar single-step e `LWK_NO_SINGLE_STEP=1`; confirmar que o primeiro
      desvio mudou e que o status final é registrado como observado.

### 4.1 Ficha mínima de um gate (estender o catálogo)

Todo gate novo — status/handler, rota, ambiente ou mudança de corredor — deve
ser registrado em `docs/error_gates_catalog.md` com a mesma ficha: ID/status
observado(s); RIP(s) e encoding/condição (`cmp`/`test`/`bt`/`cmov`/`jmp`);
alvo true/false; registradores/flags nos dois runtimes na mesma ocorrência;
writer imediato → slot/EA → folha (`CONST`, `VM-STATE`, `IMAGE`,
`STUB-RESULT`, `KUSER/TSC/CPUID`, `DESCONHECIDO`); ponto de
materialização/transporte do status; mutação causal (o que muda e qual
terminal observado); evidência (capítulo/log/trace/JSON) e limites do que
ficou não provado.  Já catalogados: `G-C7A-C22` (`0xFF5685`, seleção de
handler), `G-C365` (`0x142ADE689`, produtor C365 × bloco alternativo),
`G-C365-DISPATCH` (`0x1423C3162`, delta de realocação), `G-N2` (`0x165945C`,
`DriverSection`), `G-D449-ROUTE` (`0x142E7D5F9/0x142E7D64D/0x142E7D651`,
bit54/bit59 → selector → dispatch) e `G-D449-STATUS` (encoder/transporte do
status).  A §3 do catálogo separa candidatos/exclusões que **não** devem ser
promovidos a gate de erro (N5 aberto, `0x1425BD780`, `0x2CC3D75`,
`0x2D3204C`, `0xC0000258`, formatter estático, literal C7A morto e
`0xC00000BB`/`0xC0000004` de API).

## 5. Comandos úteis / artefatos

```text
lwk-tools/terminal_origin.py <rktrace> --pe data/drivers/target_driver.sys \
  --status <status> --json <out.json>
lwk-tools/rktrace_slice.py <in.rktrace> <out.rktrace> --start <seq> --end <seq>
lwk-tools/trace_rip_diff.py --a <lwk-rva-stream> --b <ke-rva-stream>
lwk-tools/subsequence_align.py <partial.txt> <full.bin> --start <idx>
lwk-tools/env_contract_audit.py scan --schema lwk-tools/windows_env_schema.json \
  --profile win10_22h2_x64 --objects <env.json> --trace <run.rktrace> \
  --start-seq <a> --end-seq <b>
lwk-tools/run_pinned.sh pins|lwk|ke|compare
# Para runs de validação com varredura byte a byte da imagem do kernel:
# acrescentar LWK_NO_FAULT_ENTRY_LOG=1 (suprime só o [FAULT_ENTRY] repetitivo)
```

Para descobrir **quais exports o driver resolve dinamicamente** antes mesmo de
chamá-los, use `LWK_STRCMP_TRACE=1`: o stub de `strcmp` do resolver imprime
`[STRCMP_TRACE] a="<nome pedido>" b="<export do módulo>" ret=<cmp>`. Os valores
únicos de `a` são a lista de pedidos (no run do `target_driver.sys`, 233 nomes,
dos quais 161 não estão no `import_registry` do LWK).  Compare essa lista com
`src/pe/import_registry.c` e com `lwk-tools/pe_symbols.py <ntoskrnl> --list`;
qualquer VA que chegue em `[GUEST_API_UNMAPPED]` pode ser resolvido por
`VA - base_do_módulo = RVA` + tabela de exports (`ntoskrnl.exe` aqui é
`0xFFFFF80010000000`).  A mesma técnica vale para mapear um status terminal:
primeiro o terminal (`terminal_origin.py`), depois o chamador/export que o
seleciona, depois o input de ambiente/modelo que o alimentou.

Para o C7A atual, os captures de referência são:
`/tmp/opencode/c7a-14m.rktrace` (pré-correção),
`/tmp/opencode/c7a-fix-14m.rktrace` (após modelar classe 77),
`/tmp/opencode/c7a-env-14m.rktrace` (após módulos `ci.dll`/`cng.sys`,
abortado por `strcmp`), e os runs de validação em
`/tmp/opencode/c7a-env2.../env4-14m`, `c7a-nostep*.log` e
`c7a-single-final.*`.
Validação nativa final (`LWK_NO_SINGLE_STEP=1 LWK_NO_FAULT_ENTRY_LOG=1`):
`/tmp/opencode/c7a-nostep7.log` fecha em
`driver_status=0xC0000022 (STATUS_ACCESS_DENIED)`, `crashed=0`,
`final_signal=none` — mesmo terminal observado do KE, sem forçar status.
Validação single-step final (`LWK_TRACE_FROM_ENTRY=1`,
`LWK_TRACE_MAX_STEPS=14000000`, pares de ignore, `LWK_NO_FAULT_ENTRY_LOG=1`):
`/tmp/opencode/c7a-single-final.log` /
`/tmp/opencode/c7a-single-final.rktrace` — trace atinge o teto em
`step=13475729` (`TRACE_EVENT_LIMIT`, no loop de varredura) e a execução
segue até `driver_status=0xC0000022`, `crashed=0`, `trace_done=1`,
`final_signal=none`; `[NT_KERNEL_PE] mode=image`, `[HOST_LEAK_AUDIT]
modeled_regions=3 leaks=0`, `image_execution host_backing_leaks_total=0`.
O stream KE de referência é `out/ke-reference/keA.rva.bin`; dumps KE
cirúrgicos foram gerados com
`KERNEMUL_RIP_TRACE=1 KERNEMUL_CHUNK_DUMP_RVA=...` (ver §2.2).

Para o C22 atual (pós-§8.19), o capture completo é
`/tmp/opencode/c22-origin-scanignore.rktrace` (+ `.log` e `.json`); probes
nativos: `/tmp/opencode/c22-native-probe{,2}.log`; watches de slots:
`/tmp/opencode/c22-slot-watch{2,3,4}.log`; estatísticas de RVAs/registradores:
`/tmp/opencode/c22-trace-stats.txt`.  A captura `/tmp/opencode/c22-origin-20m.*`
parou antes do dispatch no helper de varredura (`TRACE_EVENT_LIMIT events=20000000
step=18974646 rip=0x14008E301`) e não deve ser usada para o registro terminal.

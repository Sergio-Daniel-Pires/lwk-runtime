# Investigação C365 (nova)

Data: 2026-10-06. Build: `build/test_target_driver_entry_experimental`.
HEAD: `85bc823` (milestone: fix do contrato GS, `0x4BE84` eliminado).

> Nota de limpeza: o conteúdo anterior do `proxy.md` (divergência stepped/no-step
> e o fault `0x4BE84`) já está preservado em
> `docs/d449_investigation.md` §"Regressão Do Campo GS E Fix Permanente (2026-10-06)"
> e em `docs/hardcoded_inventory.md`. Este arquivo foi reescrito para a
> investigação do `C365`. O relatório antigo do reducer continua no git (HEAD).

---

## 1. Estado terminal (FATO)

```text
stepped (LWK_TRACE_FROM_ENTRY=1, cap 1M):
  driver_status=0xC0000365 crashed=0 steps_captured=637391
no-step (LWK_NO_SINGLE_STEP=1):
  driver_status=0xC0000365 crashed=0 steps_captured=0
0x4BE84: 0 ocorrências (eliminado)
```

`0xC0000365` = `STATUS_FAILED_DRIVER_ENTRY`.

---

## 2. `C365` NÃO é o caminho de #DB (FATO)

Contagem nos dois runs (mesmo build):

```text
                 stepped   no-step
GUEST_DB_ENTER     63694        0
GUEST_TF_0_TO_1        1        0
```

O **no-step entrega zero #DB** e ainda assim termina em `C365`. Logo o `C365` é a
**falha do DriverEntry**, independente do single-step e do #DB. (A hipótese
anterior "C365 vem do #DB" está descartada.)

---

## 3. Origem documentada do C365 e validação no no-step

A investigação anterior em `archive/docs/olhar_depois/error_status.md` já
documenta o caminho:

```text
vgkbootstatus.dat -> E000006B -> E000006C -> E0000050 -> C0000365
```

O documento classifica `E0000050` como evento privado de falha de inicialização
e `C0000365` como o NTSTATUS final. Também documenta `E000006B` imediatamente
após a leitura do bootstatus (payload observado `"1"`), `E000006C` como
diagnóstico secundário e experimento em que alterar o texto de `6C` não mudou
C365. A semântica exata do probe/estado do arquivo permanece como hipótese
nesse documento; a **rota de origem** está documentada.

O no-step atual (`/tmp/opencode/c365-no-step-watch.log`) corrobora a cadeia de
eventos/retorno: há `E000006B`, `E000006C` e `E0000050` nos contextos de logging,
e no dispatch de logging aparecem juntos `RDX=0xE0000050` e `R9=0xC0000365`:

```text
GUEST_API_DISPATCH_REGS guest_va=0xFFFFF800107344F0
  rdx=0x00000000E0000050 r9=0x00000000C0000365
GUEST_API_DISPATCH_REGS guest_va=0xFFFFF800104E4950
  rdx=0x00000000E0000050 r9=0x00000000C0000365
```

O mesmo run loga duas chamadas ao formatter do driver:

```text
[C0000365_TRACE] _vsnwprintf fmt='%X?' first_arg=0xc0000365
                  buf=0x700000019800 count=2047 caller=0x14005b993
 [C0000365_TRACE] _vsnwprintf fmt='%X?' first_arg=0xc0000365
                  buf=0x70000001a0d0 count=2047 caller=0x14005b993
```

O `caller=0x14005b993` é o return site da chamada em `0x14005b98e`. Isso
confirma a propagação/formatação do status na rota atual. O estado do
`vgkbootstatus.dat` que dispara essa falha deve ser validado contra o finding
anterior, em vez de reabrir a origem como desconhecida.

O candidato antigo `ZwQueryInformationFile` (`0xFFFFF80010734530`) **não foi
executado** no no-step atual; não atribuir a ele o C365 só porque um fallback
histórico do stub podia retornar esse valor. A atribuição antiga no fim de
`docs/d449_investigation.md` está marcada como histórica/obsoleta; o documento
será corrigido para apontar a rota de evento já registrada.

---

## 4. Ponto de TF: `popf` em `0x142D57FD0` (FATO)

Snippet (driver ofuscado):

```asm
142d57fc9: push QWORD PTR [rsp+0x1a0]   ; empilha o candidato a flags
142d57fd0: popf                          ; carrega flags
142d57fd1: mov rdx,QWORD PTR [rsp+0xf8]
```

Valor efetivamente carregado (HWBP `.gdb` no-step vs run stepped):

```text
no-step (gdb hbreak 0x142d57fd0):
  [C365_POPF] rsp=0x6000007fd658  [rsp]=0x246        (TF=0)

stepped (RKTRACE seq 637364 + audit):
  [GUEST_FLAGS_RESTORE] source=POPFQ rsp=0x6000007FD658 flags=0x346   (TF=1)
  [GUEST_TF_0_TO_1] reason=guest_restore rip=0x142D57FD1 step=637361
```

Diferença exata: `0x100` (TF). O mesmo `popf` carrega **sem TF** no nativo e
**com TF** no stepped.

### 4.1 Código do harness (simulação de flags) (FATO)

**PUSHFQ é virtualizado** (a instrução é substituída; materializa `guest_rflags`
sem o TF do tracer) — `tests/test_target_driver_entry_experimental.c`:

```c
static int virtualize_pushfq(greg_t* raw, const GPR_SNAPSHOT* current) {
    ...
    const uint8_t* op = (const uint8_t*)(uintptr_t)current->rip;
    unsigned width = 0;
    if (op[0] == 0x9C) width = 8;
    else if (op[0] == 0x66 && op[1] == 0x9C) width = 2;
    else return 0;

    uintptr_t new_rsp = (uintptr_t)raw[REG_RSP] - width;
    uint64_t flags = lwk_debug_flags_guest_visible(&g_debug_flags);
    flags &= ~(X86_EFLAGS_RF | X86_EFLAGS_VM);
    ...
    memcpy((void*)new_rsp, &flags, sizeof(flags));
    raw[REG_RSP] = (greg_t)new_rsp;
    raw[REG_RIP] += (greg_t)(width == 2 ? 2 : 1);
    return 1;
}
```

**POPFQ NÃO é virtualizado** — não existe `virtualize_popfq`. O `popf` real
executa e o harness só observa e aplica o valor lido do stack
(`observe_guest_debug_flags`):

```c
    if (g_pending_popfq_width) {
        uint64_t restored = 0;
        memcpy(&restored, (const void*)g_pending_popfq_rsp, g_pending_popfq_width);
        ...
        lwk_debug_flags_guest_restore(&g_debug_flags, restored);
        ...
    }
    ...
    unsigned pop_width = instruction[0] == 0x66 && instruction[1] == 0x9D ? 2 :
                         instruction[0] == 0x9D ? 8 : 0;
    if (pop_width) {
        g_pending_popfq_rsp = (uintptr_t)raw[REG_RSP];
        g_pending_popfq_width = pop_width;
        ...
        return;
    }
```

`lwk_debug_flags_guest_restore` (`src/runtime/debug_flags.c`) é quem entrega a
posse do TF ao guest:

```c
void lwk_debug_flags_guest_restore(LWK_DEBUG_FLAGS_STATE* state, uint64_t guest_rflags) {
    uint64_t old_guest = state->guest_rflags;
    state->guest_rflags = guest_rflags;
    /* A guest-written TF is no longer tracer-owned. */
    if (guest_rflags & LWK_X86_EFLAGS_TF)
        state->tracer_forced_mask &= ~LWK_X86_EFLAGS_TF;
    state->physical_rflags = lwk_debug_flags_resume(state);
    audit_guest_tf_transition("guest_restore", old_guest, state->guest_rflags,
                              state->physical_rflags, state->tracer_forced_mask);
}
```

Assimetria: `PUSHFQ` esconde o TF do tracer; `POPFQ` aceita o valor do stack e,
se tiver TF, o guest passa a ser dono do TF.

---

## 5. Cadeia de writers até o `popf` (FATO, do RKTRACE stepped)

O `popf` lê `[rsp+0x1a0]` = `0x6000007FD800`. Quem escreveu esse slot:

```text
[STACK_STORE] kind=MOV rip=0x143044180 dst_ea=0x60000007FD800
              dst_new=0x0000000000000346 src_value=0x346 step=637350
```

Snippet do trampolim/epílogo ofuscado:

```asm
143044180: mov [rsp+r9+0x28], r15     ; r9=0x1a0 -> slot 0x7FD800 = r15 (0x346)
143044185: mov [rsp+rdx+0x28], r10
14304418a: mov [rsp+r11+0x28], rsi
14304418f: mov [rsp+rdi+0x28], rbx
143044194: pop rbx / pop rdi / pop rsi / pop r14 / pop r15
14304419b: jmp r8
```

`r15 = 0x346` é carregado logo antes:

```asm
143044100: imul edx,eax,0x2ef109a8
143044106: mov r15,QWORD PTR [rsp+rdx+0x28]   ; rdx=0xf8 -> r15 = [rsp+0x120]
14304410b: imul r9d,eax,0xe362c5e0
```

No RKTRACE:

```text
seq=637329 rip=0x143044106 ... rdx=0xf8 r15=0x0
seq=637330 rip=0x14304410b ... r15=0x346     <- r15 = [rsp+0x120]
```

Ou seja, o TF já está em `[rsp+0x120]` (`0x6000007FD758`) antes de virar `r15`.

---

## 6. Registradores no `push` (FATO, HWBP `.gdb` no-step)

```text
[C365_PUSH] rip=0x142d57fc9 rflags=0x10246 rsp=0x6000007fd660
  rax=0x3d733a83 rcx=0x42 rdx=0xf8 rsi=0x0 rdi=0xfffff80010d23888
  r8=0x142d57fc9 r9=0x1a0 r10=0x6000007fd8c0 r11=0x1e0 r12=0x140000000
  r13=0x7fffffffe1b0 r14=0x0 r15=0x0
  [rsp+0x1a0]=0x246
```

Notas: `rdi=0xfffff80010d23888` (o `PcValue` do campo de lock GS via
`MODULE_RUNTIME`), `r12=0x140000000` (base da imagem), `r9=0x1a0` (offset do slot).

---

## 7. Método HWBP (FATO)

O HWBP usado é `.gdb` com `hbreak *<addr>` + `commands`, rodado por
`gdb -q -batch -x <script> <bin>` (padrão de `lwk-tools/find_step_divergence.py`).
**Não** é o `TF_SLOT_HWBP` (perf_event) do harness.

Padrão que funciona (não setar `handle SIGTRAP`; usar `LWK_SINGLE_STEP 0`):

```gdb
set pagination off
set confirm off
set breakpoint pending on
set environment GS_VARIANT windows_minimal
set environment LWK_ADDRESS_MODE hybrid
set environment LWK_NT_MODE image
set environment LWK_SINGLE_STEP 0
set environment LWK_STACK_BASE 0x600000000000
start
handle SIGSEGV nostop noprint pass
handle SIGBUS nostop noprint pass
hbreak *0x142d57fc9
commands
silent
printf "[C365_PUSH] rip=%p rflags=0x%lx rsp=0x%lx ...\n", $pc,$eflags,$rsp,...
continue
end
continue
```

Observação: no modo stepped o gdb intercepta o SIGTRAP do tracer e o programa
morre; por isso o `hbreak` sob gdb foi usado no no-step. Os dados do stepped
vêm do RKTRACE/`[GUEST_*]`.

---

## 8. Pontos em aberto (FATO/OBSERVAÇÃO)

- O writer de `0x346` no slot-fonte `0x60000007FD758` **não** foi capturado pelo
  `stack_store_probe` (`LWK_SLOT_WATCH_EA`) entre o step 637179 (`0x20E`) e o
  step 637351 (`0x346`). O probe só decodifica MOV/PUSH/POP; um store SSE ou o
  `memcpy` da virtualização de `PUSHFQ` não aparecem.
- `GUEST_DB_ENTER` no stepped (63694) é artefato do tracer; não muda o terminal.

---

## 9. Artefatos

```text
/tmp/opencode/c365.rktrace                         (stepped, 748069 records)
/tmp/opencode/c365.log                             (stepped)
/tmp/opencode/c365-vtf.log                         (LWK_VIRTUALIZE_GUEST_TF=1)
/tmp/opencode/c365-tf-nostep.gdb / c365-tf-nostep.log   (gdb HWBP no-step)
/tmp/opencode/c365-tf-stepped.gdb                  (gdb HWBP; stepped morre no SIGTRAP)
/tmp/opencode/slotwatch.log / slotwatch2.log       (LWK_SLOT_WATCH_EA)
/tmp/opencode/milestone-stepped.log / milestone-nostep.log
```

## 10. Classificação

```text
FATO: stepped e no-step terminam em C365 (STATUS_FAILED_DRIVER_ENTRY).
FATO: 0x4BE84 eliminado; writer 0x142CCC351 ainda não alcançado.
FATO: no-step entrega 0 #DB; stepped entrega 63694; ambos C365.
FATO: C365 não vem do stub ZwQueryInformationFile (VA ausente; backend emulado).
FATO: popf em 0x142D57FD0 carrega 0x246 (nativo) vs 0x346 (stepped); difere só em TF.
FATO: cadeia [rsp+0x120] -> r15 (0x143044106) -> slot 0x7FD800 (0x143044180)
      -> push (0x142D57FC9) -> popf (0x142D57FD0).
OBSERVAÇÃO: o TF em [rsp+0x120] surge no stepped; writer não capturado pelo probe.
HIPÓTESE (usuário): TF do tracer vazando para o estado do guest.
NÃO É FIX: LWK_TRACE_HIDE_TF_PUSHFQ=0; LWK_MUT_CONT_BASE; virtualizar o TF do guest.
```

---

## 11. Virtualização POPFQ implementada (opt-in) — 2026-10-06

Implementado o plano de `archive/docs/popfq_tf_virtualization.md`:

- `virtualize_popfq` + `virtualize_flags_instruction`
  (`tests/test_target_driver_entry_experimental.c`).
- Política de ownership `lwk_debug_flags_apply_guest_flags`
  (`src/runtime/debug_flags.c` + `include/runtime/debug_flags.h`), testada em
  `tests/test_debug_flags.c` (`build/test_debug_flags` PASSA).
- Fallback observado e `IRETQ` também aplicam a política.
- **Opt-in**: `LWK_POPFQ_VIRTUALIZE=1` e `LWK_POPFQ_OWNERSHIP=1` (default OFF),
  para não alterar o run de referência.

Resultados:

```text
default / A/B OFF (LWK_POPFQ_VIRTUALIZE=0 LWK_POPFQ_OWNERSHIP=0):
  driver_status=0xC0000365 crashed=0 steps_captured=637391   (igual a 85bc823)

feature ON (LWK_POPFQ_VIRTUALIZE=1):
  [POPFQ_VIRTUALIZE] rip=0x142D57FD0 popped=0x346 applied=0x246 stripped_tf=256
  [GUEST_TF_0_TO_1] count=0
  driver_status=0xC0000005 crashed=1 steps_captured=999799 (limite de eventos)
  com cap 3M: idem, step=2998872 crashed=1
```

FATO: no teste da feature ON, `0x142D57FD0` aplicou `0x246` em vez de `0x346`.
FATO: o run feature-ON de 12M não terminou dentro do cap; portanto não prova
equivalência semântica com no-step nem que o stepped adotou o caminho nativo.
OBSERVAÇÃO: a regra condicional não distingue TF intencional do guest de TF
vazado apenas pelo estado local de ownership.

Correção: o "loop de fault em `0x142DC07F0`" (`si_addr=0xFFFFF8001017xxxx`) NÃO
é divergência nova — `0x142DC07F0` está em `.riot1`
(`0x142C8B000..0x142DCD000`), entre os trampolins `CALL_RET_OPAQUE_JUMP`
(`0x142DC0446/0792/07FE`). As 4777 iterações também aparecem na captura de
referência em `0x142CC3D75 jne 0x143084000 [OBSERVED_VARIES x4777]`, conforme
`lwk-tools/out/lwk-16mi-new.flow.txt`; logo esse laço não é, por si, prova de
falha ou de equivalência entre os runs. O stepped feature-ON com cap 2M e três
pares atingiu `TRACE_EVENT_LIMIT` e depois abortou em `ExFreePoolWithTag` por
`ASSERT_ARG_GUEST` (ponteiro host); esse abort não é um endpoint válido para a
bisseção atual.

Artefatos: `/tmp/opencode/popfq-default.log`, `popfq-ab-old.log`,
`popfq-step.log` (feature ON), `popfq-fix3m.log`, `popfq-fix12m.log`,
`popfq-nostep.log`.

---

## 12. Plano de investigação: C365 no no-step e progresso stepped

### Perguntas operacionais

1. Por que a execução nativa termina em `0xC0000365` (`crashed=0`)? Identificar
   o caller/condição que escolhe esse status e qual estado ambiental o antecede;
   não tratar o status como fault nem tentar forçá-lo a zero.
2. Qual é a primeira fronteira em que prefixo single-step seguido de tail nativo
   altera o resultado? Testar a hipótese de bisseção **inversa** somente se os
   endpoints mostrarem uma transição monotônica classificável.
3. No stepped com `LWK_POPFQ_VIRTUALIZE=1`, avançar em prefixos exponenciais
   `1M, 2M, 4M, 8M, 16M, 32M` (ou cap experimental explícito). Em cada captura,
   detectar sequências repetidas com mais de 50 ocorrências (destacar `>100`),
   classificar frame/loop e aplicar `LWK_TRACE_IGNORE_PAIRS` aos loops grandes
   fora do alvo da rodada. Esses pares desativam TF na região; não pulam as
   instruções.

### Fase A — Referência no-step (primeiro)

Usar o run completo mais recente com os parâmetros canônicos e código runtime
inalterado; reutilizar `/tmp/opencode/ref-nostep.log` se a identidade do binário
for a mesma. Caso contrário, repetir primeiro o no-step e registrar log novo.
Não colocar `LWK_TRACE_MAX_STEPS`: a referência é `LWK_NO_SINGLE_STEP=1`.

Registrar, no mínimo:

```text
NT_KERNEL_PE mode=image
driver_status / crashed / final_signal
GS18, GS28, LOCKARRAY6, RtlPcToFileHeader, NT_PE, NT_STATE_WRITES, D449
caller e writer observados do 0xC0000365
```

Baseline já observado: `/tmp/opencode/ref-nostep.log` terminou em
`driver_status=0xC0000365 crashed=0 steps_captured=0`. `C365` é terminal limpo,
portanto o critério de fault do SOP de bisseção não se satisfaz nesse endpoint.

### Fase B — causa do C365 nativo

A **origem documentada** não está em branco: `archive/docs/olhar_depois/error_status.md`
atribui o terminal à rota de falha de init associada a
`vgkbootstatus.dat -> E000006B -> E000006C -> E0000050 -> C0000365`. O no-step
atual confirma `E000006B/6C/50` nos contexts e confirma `RDX=E0000050,
R9=C0000365` no dispatch de logging. Portanto a pergunta agora é validar a
mesma rota/condição de bootstatus nesta execução e explicar por que ela escolhe
falha de init — não redescobrir se há uma origem conhecida.

O fallback de `ZwQueryInformationFile` é um candidato histórico, mas não foi
executado no no-step atual (`guest_va=0xFFFFF80010734530` ausente). Não confundir
o stub que pode sintetizar C365 em outras entradas com a origem observada do
terminal atual. Manter separados:

```text
terminal STATUS_FAILED_DRIVER_ENTRY (C365, sem crash)
fault do harness/guest (crashed=1, RIP e si_addr)
```

#### Evidência recém-confirmada no no-step

Run diagnóstico (mudança de parâmetro: `LWK_WATCH_C365=1`), artefato
`/tmp/opencode/c365-no-step-watch.log`:

```text
driver_status=0xC0000365 crashed=0 trace_active=0 trace_done=0 steps_captured=0
[C0000365_TRACE] fmt='%X?' first_arg=0xc0000365 caller=0x14005b993
```

A linha aparece duas vezes. O caller é o retorno da chamada em `0x14005B98E`.
Isso prova que o driver passa `0xC0000365` ao seu formatter/log. A origem
anterior está documentada como a rota de bootstatus/E0000050 e é corroborada
pelos argumentos de logging desta execução. Na mesma execução a lista
`[GUEST_API_EXEC]` não contém `guest_va=0xFFFFF80010734530` (`ZwQueryInformationFile`);
assim, a alegação histórica no fim de `docs/d449_investigation.md` de que o
terminal vem desse stub está contrariada pela observação atual e não é premissa.

Milestones do mesmo no-step: `NT_PE=YES`, `RtlPcToFileHeader returned=YES`,
`GS18/GS28/LOCKARRAY6=NO`, `NT_STATE_WRITES=NO`, `D449=NO` (valor terminal
`0xC0000365`). As leituras `GS*=NO` são observações do milestone logger neste
modo; não inferir que o guest não executou esses RIPs sem confirmar a cobertura
do logger no no-step.

Tentativa GDB ad hoc não alcançou o caller: o inferior parou em `SIGTRAP` antes
dele. Os scripts/logs descartáveis foram removidos. Os probes subsequentes usam
o fluxo canônico `lwk-tools/find_step_divergence.py`, sem criar outra variante.

### Fase C — avaliar bisseção inversa

`lwk-tools/bisect_leak.sh --inverse` procura um intervalo onde N pequeno é OK e
um prefixo stepped maior passa a CRASH. Antes da bisseção, validar dois
endpoints no mesmo build, mesmos pares de loops e mesma configuração
`LWK_POPFQ_VIRTUALIZE`:

```text
N baixo: cleanup_complete=1, crashed=0
N alto:  cleanup_complete=1, crashed=1
```

Usar o script apenas se essa transição existir e for monotônica. `C365` versus
outro NTSTATUS, por si só, **não** define CRASH/OK para o script. O no-step é
`crashed=0`, e o stepped feature-ON de 1M termina em fail-fast sem
`cleanup_complete=1`; por isso ainda não há endpoints válidos para
`--inverse`. O prefixo 1M mostra apenas que o stepped atingiu outro erro antes
de chegar ao evento C365. Se os endpoints não forem classificáveis, usar o
comparador GDB canônico em checkpoints e registrar a divergência de estado; não
transformar `TRACE_EVENT_LIMIT`, assert ou outro NTSTATUS em “resolução” do C365.

### Fase D — escada stepped exponencial

Começar com o no-step já classificado. Executar feature ON, mantendo constantes
imagem, variantes e demais flags; aumentar `LWK_TRACE_MAX_STEPS` em degraus
`1000000, 2000000, 4000000, 8000000, 16000000, 32000000`. Registrar cada run
em log/RKTRACE próprios sob `/tmp/opencode/`. Se já houver captura longa, só
reutilizar se build, `LWK_POPFQ_VIRTUALIZE`, `LWK_TRACE_IGNORE_PAIRS` e mode
forem compatíveis. Reutilizar os loops documentados até aparecer um loop novo:

```text
frame 14: 0x142D4AFA9:0x142CCBBDA
LOOP GRANDE/companheiro: 0x142D40488:0x142D1A7DE
.riot1 observado no POPFQ A/B: 0x142DBE18D:0x142CC3D7B
```

Para cada captura, processar o RKTRACE com `tools/collapse_jumps_callstack.py`;
registrar `[REPEAT xN]`, sequência/índices, bloco/frame e contagem. Se `N>50`
(prioridade máxima para `N>100`) e esse loop não for o objeto investigado,
validar o par START:END pelos boundaries observados e adicioná-lo aos pares do
próximo prefixo. Não assumir que a contagem reduzida de control events equivale
a steps; registrar ambas.

Continuar até ocorrer um destes resultados classificáveis:

```text
execução termina (cleanup_complete=1): registrar NTSTATUS/crashed e milestones
fault real do guest/harness: registrar RIP, si_addr, trap/error code e estado
novo loop grande: validar boundary, acrescentar ignore e retomar com +1M
cap/assert/timeout: classificar como run truncado/incompleto, não como terminal
```

### Estado desta rodada

```text
no-step de referência: /tmp/opencode/ref-nostep.log
  C365, crashed=0; o binário é o mesmo compilado às 16:52 antes desse run.
no-step com watch: /tmp/opencode/c365-no-step-watch.log
  C365 formatado 2x por _vsnwprintf; E000006B/6C/50 aparecem no mesmo caminho.
GDB ad hoc descartado e limpo: parou num SIGTRAP anterior ao caller;
substituído pelo fluxo canônico de `lwk-tools/find_step_divergence.py`.
stepped POPFQ+loops: /tmp/opencode/fix-skip3.log
  os três HWBPs dispararam; cap de eventos 2M foi atingido; o tail nativo
  terminou em ASSERT_ARG_GUEST de ExFreePoolWithTag (ponteiro host).
collapse desse stepped: /tmp/opencode/collapse/popfq-skip.*
  repetição .riot1 identificada; os próximos prefixos avançam 1M por rodada.
stepped prefixo 1M (feature ON, três pares): /tmp/opencode/c365-step-1m.log
  cap em step=998916, depois ASSERT_ARG_GUEST de ExFreePoolWithTag; sem C365/E0050.
collapse: /tmp/opencode/collapse/c365-step-1m.*
  [REPEAT x62] idx=28988 (62-round fold; manter porque pode ser causal para o status);
  [REPEAT x64] idx=808380 (sequence dentro da call frame 16);
  [REPEAT x119] idx=902546, fill explícito de 239 bytes em 0x142C9C693..6A4.
stepped prefixo 2M (feature ON, x119 fill ignorado): /tmp/opencode/c365-step-2m.log
  cap em step=1998804, depois o mesmo ASSERT_ARG_GUEST em ExFreePoolWithTag;
  sem C365/E0050 antes do cap.
collapse: /tmp/opencode/collapse/c365-step-2m.*
  mantém x62; confirma x64; novo [REPEAT x61] idx=1046400 com
  `jne 0x142D3F956 -> 0x14301B3CE` observado 428 vezes.
stepped prefixo 3M: /tmp/opencode/c365-step-3m.log
  o runtime aceita no máximo 4 pares; deste comando, só #0..#3 foram
  configurados (frame 14, frame 5, .riot1, fill x119). x64 e x61 NÃO foram
  ignorados. O run atingiu cap=3M e voltou ao mesmo ASSERT_ARG_GUEST.
collapse: /tmp/opencode/collapse/c365-step-3m.*
  x61 cresceu para [REPEAT x146] (sequence len=42, idx=1046400); não apareceu
  outro REPEAT >50 novo. C365/E0000050 continuam ausentes antes do cap.
stepped prefixo 4M: /tmp/opencode/c365-step-4m.log
  com frame 5/14, .riot1 e x61 configurados, atingiu cap=4M em
  step=3990577 rip=0x142CB756F; tail nativo abortou novamente no
  `ExFreePoolWithTag` por ponteiro HOST. Foram 205 entradas observadas no head
  x61 `0x142DA107F`; esse ignore removeu o REPEAT x61 da captura colapsada. Não
  houve C365/E0000050 no log antes do cap.
collapse: `/tmp/opencode/collapse/c365-step-4m.*`
  ainda mostra x62, x64 e x119 (>50); o x61 está TF-off. x119 é fill explícito
  curto; x64 fica candidato de otimização; x62 permanece protegido como possível
  caminho causal do status.
stepped prefixo 5M: `/tmp/opencode/c365-step-5m.log`
  cap em step=4986445 e o mesmo ASSERT_ARG_GUEST no tail nativo; sem C365/E0050.
collapse: `/tmp/opencode/collapse/c365-step-5m.*`
  seguem x62, x64, x119; nenhum REPEAT >50 adicional. O x61 segue TF-off.
stepped prefixo 6M: `/tmp/opencode/c365-step-6m.log`
  cap=6M e o mesmo ASSERT_ARG_GUEST no tail nativo; sem C365/E0000050.
  x61 teve 202 entradas observadas; aparecem faults em `0x142CB7281` com TF
  ativo fora da região ignorada.
GDB canônico (janela 630k..638k): `/tmp/opencode/c365-divergence-630-638.log`
  confirmed=false; últimos checkpoints sondados iguais. Janela 650k..700k:
  timeout aos 180s após 8 probes, sem resultado final; não há finding confirmado.
GDB canônico 638k..650k: `/tmp/opencode/c365-divergence-638-650.log`, sem
divergência confirmada na janela sondada.
GDB canônico 650k..655k: `/tmp/opencode/c365-divergence-650-655.log`, candidato
local `0x142D1E5A3`: no-step `RFLAGS=0x10202`, trace `logical=0x212` (diferença
AF=0x10); o `test rax,rax` em `0x142D1E5AE` sobrescreve flags antes do consumer.
`confirmed=false`: transiente, não atribuir a causa do C365.
GDB canônico 655k..660k: `/tmp/opencode/c365-divergence-655-660.log`, candidato
`0x142FB91C3` e estados posteriores diferentes, mas `previous_three_equal=false`
e `confirmed=false`; ocorrência/identidade de ponteiro host ainda precisa ser
realinhada.
run longo existente: `/tmp/opencode/frame14-unlimited-skip.log` tem
`steps_captured=22317363`, `crashed=0`, status `0xC0000258`; mostra somente o
ignore do frame 14 (`TRACE_IGNORE_PAIR #0`). Não comprova feature POPFQ ON nem
configuração dos quatro pares atuais; é um artefato de ~22.3M, mas não uma run
comparável deste ramo.
run de 7M: `/tmp/opencode/c365-step-7m.log` atingiu cap em
`step=6981302 rip=0x142D32C1A`; tail nativo voltou ao assert de `ExFreePoolWithTag`.
Não registrou C365/E0000050 antes do cap.
stub-call counts em runs completos com POPFQ feature OFF: no-step e stepped
default concordam (`total=24 unique=8`). O feature-ON 30M ainda não terminou;
não há contagem final de stubs dessa variante.
run stepped 30M sem arquivo RKTRACE: sessão tmux `c365_step30m_v2`, log
`/tmp/opencode/c365-step-30m-x53-no-rktrace.log`. Configurado com
`LWK_TRACE_FROM_ENTRY=1`, `LWK_TRACE_MAX_STEPS=30000000`,
`LWK_POPFQ_VIRTUALIZE=1`, quatro ignores (frame 5/14, `.riot1`, loop x53
`0x142CB727C:0x142CB7291`) e `LWK_RKTRACE` unset.

Verificado no log: `trace_from_entry=1`, `trace_max_steps=30000000`,
`no_single_step=0`, sem `[RKTRACE] path=`; os três primeiros HWBPs já dispararam.
Às 21:21 o log tinha ~6.1 MB; ainda sem terminal/C365/E0000050 nem entry do
loop x53. A 50 s por 1M, estimativa nominal é ~25 min total (aprox. 19 min
restantes naquele horário); sem I/O de RKTRACE e com regiões TF-off o tempo real
pode ser menor.
```

Limite do harness: `TRACE_IGNORE_MAX_PAIRS=4`. Para prefixos posteriores,
priorizar os pares frame 5/14, `.riot1` e o loop x61
`0x142DA107F:0x142D3F95C` (head/back-edge e fall-through do `JNE`
disassemblados); deixar o fill x119 em single-step, pois custa poucas instruções.
Manter x62 sem ignore por enquanto: é o fold de 62 rounds potencialmente
relacionado à decisão de init/C365. O call/frame x64 (`0x142D4ACF6` até o RET
`0x142D4AD71`) é candidato validado pelo calltree, mas fica fora deste conjunto
de quatro; seus 64 repeats ficam registrados para uma rodada posterior. O
runtime truncou a lista para quatro pares; conferir `[TRACE_IGNORE_PAIR]` em todo
run e não assumir que os pares 5+ foram ativados.

Após cada degrau exponencial, colapsar o RKTRACE e revisar loops `>50` antes de
avançar. Usar
`lwk-tools/find_step_divergence.py` para checkpoints; a janela 650k..700k foi
grande demais para 180s, então subdividi-la. Até aqui, GDB só produziu candidatos
não confirmados. Não classificar C365 ausente num run truncado como resolução.
Os prefixos 1M--7M não chegaram aos eventos E0000050/C365; o erro
`ExFreePoolWithTag` veio do tail nativo após cada cap.

### Probe de performance sem arquivo RKTRACE

O código confirma que faz sentido remover o arquivo sem remover TF:

```text
rktrace_open(): sem LWK_RKTRACE retorna sem abrir fd
rktrace_emit_pre(): sem fd retorna; não altera g_trace_active nem TF
LWK_TRACE_FROM_ENTRY=1 + no_single_step=0: ativa o tracing/TF do harness
```

Logo, para o run longo, manter `LWK_TRACE_FROM_ENTRY=1`, não definir
`LWK_NO_SINGLE_STEP`/`LWK_SINGLE_STEP=0`, e deixar `LWK_RKTRACE` unset. O log
`c365-step-30m-x53-no-rktrace.log` confirma `no_single_step=0`. `LWK_TRACE_MAX_STEPS=30M`
mantém TF até o cap; ao alcançá-lo, o harness limpa TF e o tail passa a nativo,
o que deve ser considerado ao classificar o terminal.

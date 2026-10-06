# Investigação: Divergência Stepped vs No-Step e o Fault `0x4BE84`

Data: 2026-10-06
Build: `build/test_target_driver_entry_experimental` (mtime 2026-10-06 01:42)
Estado do working tree: muitas mudanças não commitadas (P0.0 guest stack,
`module_runtime`, `physical_memory`, `processor_control_region`). HEAD = `8272e9a`.

> Observação de processo: o `proxy.md` no working tree estava com 0 bytes, mas o
> HEAD tem 1165 linhas (relatório do reducer). O conteúdo do HEAD foi salvo em
> `/tmp/opencode/proxy-head.md` e este arquivo foi reescrito com o relatório
> atual (tópico diferente). Nada foi perdido: o relatório do reducer continua no
> git.

---

## 1. Objetivo

Confirmar e explicar por que:

- o run **stepped** morre com `STATUS_ACCESS_VIOLATION` lendo/executando
  `0x4BE84`;
- o run **sem single-step** (`LWK_NO_SINGLE_STEP=1`) termina em `D449` sem crash;
- e o que isso diz sobre o vazamento de TF / divergência induzida pelo tracer.

---

## 2. Reprodução (FATO)

Comandos exatos (executados a partir da raiz do repositório):

```bash
# stepped
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=1000000 \
  LWK_RKTRACE=/tmp/opencode/lwk-tfleak-stepped.rktrace \
  ./build/test_target_driver_entry_experimental \
  > /tmp/opencode/lwk-tfleak-stepped.log 2>&1

# no-step (referência)
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_NO_SINGLE_STEP=1 \
  ./build/test_target_driver_entry_experimental \
  > /tmp/opencode/lwk-tfleak-nostep.log 2>&1
```

Resultado (FATO):

```text
stepped:
  [CONT_BASE_READ] rip=0x142CBE173 context=0x142C29000 base=0x0
                   offset=0x4BE84 target=0x4BE84
  [FAULT_ENTRY] signal=11 si_addr=0x4be84
  driver_status=0xC0000005 (STATUS_ACCESS_VIOLATION)
  crashed=1 steps_captured=694809
  [CONTINUATION_CONTRACT] reads=1 writes=0 ... base=0 target=0x4BE84 valid=NO

no-step:
  [NATIVE_DRIVER_ENTRY] entry=0x142CBE13C guest_rsp=0x6000007FDFD8
                        gate_seen=1 gate_error=0 status=0xD4494E49
  driver_status=0xD4494E49 (STATUS_UNKNOWN)
  crashed=0 steps_captured=0
  [CONTINUATION_CONTRACT] reads=0 writes=0 ... valid=YES
```

O sintoma do usuário está **confirmado** e é reprodutível.

---

## 3. Cadeia terminal (FATO, do RKTRACE + disassembly)

No RKTRACE stepped (694816 registros), o consumidor é alcançado **uma vez**:

```text
seq 694799  0x142d43950   (ret)
seq 694800  0x142cbe156
...
seq 694811  0x142cbe173   <-- consumidor
seq 694815  0x142cbe17e   (jmp *rax)  -> si_addr=0x4be84
```

`0x142CCC351` (writer conhecido do `CONTINUATION_BASE`) **não aparece nenhuma vez**
no RKTRACE stepped (`writer_0x142CCC351_count=0`). Ou seja, o caminho de setup
não é percorrido no run stepped atual.

Disassembly do consumidor (`data/drivers/target_driver.sys`):

```asm
142cbe14e  mov  r8, rbx                 ; rbx = 0x142CBE0C0 (wrapper)
142cbe151  callq 0x142cb5e27           ; dispatcher: jmp 0x142d43471
142cbe156  add  rsp,0x20
...
142cbe160  test eax,eax
142cbe162  je   0x142cbe180            ; EAX == 0      -> ret (D449 path)
142cbe164  cmp  eax,0xd4494e49
142cbe169  je   0x142cbe180            ; EAX == D449   -> ret
142cbe16b  movslq 0x28(rbx),rax        ; context = wrapper + signext([wrapper+0x28])
142cbe16f  lea  (rax,rbx,1),rax
142cbe173  mov  0x10(rax),rax          ; CONTINUATION_BASE = [context+0x10]
142cbe177  mov  0x5c(rbx),ebx          ; CONTINUATION_OFFSET
142cbe17a  add  rbx,rax
142cbe17d  pop  rbx
142cbe17e  jmpq *rax                   ; target = base + offset = 0x4BE84
```

Disassembly do writer (bloco de setup):

```asm
142ccc32c  mov  0x98(rsp),r12          ; R12 = imagem base (0x140000000)
...
142ccc351  mov  r12,0x10(rsi)          ; [context+0x10] = R12
142ccc355  mov  rcx,0x40(rsi)
```

**Conclusão da cadeia (FATO):** o consumidor só desvia para a continuação quando
o status retornado pelo dispatcher (`call 0x142cb5e27`) é diferente de `0` e de
`0xD4494E49`. No run stepped esse status difere; por isso o guest executa
`jmp 0x4BE84`. No run no-step a mesma rotina termina em `D449`/`0` e retorna
normalmente (o consumidor nem é alcançado: `reads=0`).

O driver é ofuscado (control-flow flattening / `riot1`): o dispatcher é uma
máquina de estados feita de `jmp` + `pushfq`/`popfq`/`jcc`, por isso é muito
sensível a flags.

---

## 4. Bisseção de `LWK_TRACE_MAX_STEPS` (FATO)

`LWK_TRACE_MAX_STEPS=N` single-steppa as primeiras `N` instruções e depois roda o
restante nativamente. Resultado determinístico e reprodutível:

```text
N=1        OK   (D449, crashed=0)
N=10       OK
N=100      OK
N=1000     OK
N=10000    OK
N=10398    OK   (D449, crashed=0, steps_captured=10398)   [repetido 2x]
N=10399    CRASH (segfault bruto, rc=139)                  [repetido 2x]
N=10400+   CRASH
N=...      CRASH
N=690000   CRASH (fault no tail nativo em 0x4BE84)
N=1000000  CRASH (handler captura, crashed=1, steps=694809)
```

Interpretação (OBSERVAÇÃO): existe uma instrução por volta do step **10399**
cujo single-step altera de forma persistente o estado do guest; a partir daí a
execução (stepped ou o tail nativo pós-cap) converge para o dispatch inválido.

Instrução na fronteira (do `[TRACE_MAX_STOP]`/`[TRACE_EVENT_LIMIT]`):

```text
N=10398: [TRACE_MAX_STOP] step=10398 first_native_rip=0x142F7D0A4
N=10399: [TRACE_EVENT_LIMIT] events=10399 step=10398 rip=0x142F7D0B0

142f7d0a4  mov r8,[rax+rcx]     ; guest_ea=0xFFFFF78000000320 (KUSER_SHARED_DATA+0x320)
```

Eventos nos dois lados (mesma leitura KUSER, só muda `trace_active`):

```text
N=10398 (OK)   [KUSER_STEP] ... [FAULT_ENTRY] ... trace_active=0
               [KUSER_FAULT #1] rip=0x142F7D0A4 guest_ea=0xFFFFF78000000320
N=10399 (CRASH)[KUSER_STEP] ... [FAULT_ENTRY] ... trace_active=1
               [KUSER_FAULT #1] rip=0x142F7D0A4 guest_ea=0xFFFFF78000000320
               [TRACE_EVENT_LIMIT] ... [KUSER_FAULT #2] ...
```

**CUIDADO / ressalva (Hipótese):** o limite cair exatamente numa leitura KUSER
pode ser artefato da transição do cap (o `LWK_TRACE_MAX_STEPS` desliga TF e passa
a nativo), não a causa raiz. O modelo KUSER (`src/nt/kuser_shared_data.c`,
`apply_kuser_mutations`) é antigo e estável; o próprio usuário aponta isso. Não
tratar o KUSER como culpado sem mais evidência.

---

## 5. A/B de TF / flags no run stepped completo (FATO)

Mesmo run (cap 1M), variando só as alavancas de TF:

```text
baseline (defaults)                 -> crashed=1  steps=694809  ACCESS_VIOLATION
LWK_GUEST_DB_RETURN=0               -> crashed=1  steps=694809  ACCESS_VIOLATION
LWK_DIAG_CLEAR_ESCAPED_GUEST_TF=1   -> crashed=1  steps=694809  ACCESS_VIOLATION
LWK_TRACE_HIDE_TF_PUSHFQ=0          -> crashed=0  steps=606104  D449  (!)
```

`LWK_TRACE_HIDE_TF_PUSHFQ=0` (desliga a virtualização de `PUSHFQ`) faz o crash
desaparecer. **MAS** isso não é correção: com a virtualização desligada o guest
enxerga o TF físico no `pushfq`, o `popfq` restaura TF arquitetural e a sequência
de traps muda (o tracer passa a tratar traps de TF guest-owned), alterando o
fluxo por acidente. Serve só como evidência de que a divergência está ligada ao
tratamento de `PUSHFQ`/flags.

Medição adicional (FATO): com `LWK_PUSHFQ_EMU_TRACE=1` no run stepped, todas as
21 virtualizações de `PUSHFQ` têm `guest_matches_native=1`
(`/tmp/opencode/pushfq-emu.log`). Ou seja, `virtualize_pushfq` está materializando
`physical & ~tracer_mask` corretamente; não há staleness óbvia de `guest_rflags`
naquele ponto.

Também (FATO): os runs atuais **não** emitem
`[UNHANDLED_GUEST_DB_ESCAPE]` e não têm nenhum `GUEST_DB_*`. O caminho de TF
escapando historicamente documentado **não está ativo** nesta regressão.

---

## 6. Cruzamento com a investigação existente

- `docs/project_findings.md` §"PUSHFQ E Escape Do TF Do Tracer": o harness
  virtualiza todo `PUSHFQ` guest via `lwk_debug_flags_guest_visible()`,
  removendo `TF`/`RF`/`VM` da imagem empilhada. Isso está implementado e ativo.
- `docs/d449_investigation.md` §"Step-Out HWBP E Ownership De `#DB`": correções
  de ownership de `#DB`, fail-closed do step-out, e a nota de que `PcValue`
  derivado do objeto + identidade de módulo são gaps ambientais independentes do
  writer de `CONTINUATION_BASE`.
- `docs/contracts/continuation_context.md`: contrato formal. `0x4BE84` é offset,
  nunca alvo absoluto; base zero viola o contrato quando o consumidor é
  alcançado. O writer conhecido é `0x142CCC351`. Não reparar com
  `LWK_MUT_CONT_BASE`.
- `docs/singlestep_investigation.md`: histórico da stack `LWK_REGION_STACK`, do
  writer `0x142CCC351` e do P0.0 (guest stack nativa). A migração P0.0 está
  ativa neste build (guest stack em `0x600000000000`, `entry=0x142CBE13C`).
- `docs/leak_bisection_sop.md`: SOP de leak. O caso atual é o **inverso** do SOP
  (stepped faulta, nativo não), então a leitura "single-step induz a
  divergência" é a correta, não "nativo reproduz o leak".

Fatos históricos relevantes: em runs stepped antigos (ex.:
`/tmp/lwk-canonical-boot-1m.log`, stack host `0x7FED...`) o writer
`0x142CCC351` executava e o run chegava a 1M passos com `D449` e `crashed=0`. O
run stepped atual (guest stack `0x600000000000`) não executa o writer. Isso
aponta para regressão introduzida nas mudanças não commitadas (P0.0 guest
stack / module_runtime), não para o KUSER.

---

## 7. Hipóteses (ranqueadas)

- **H1 (principal):** o single-step altera o fluxo de controle do guest. O
  tracer, por instrução, muda um valor/flags que a máquina de estados ofuscada
  observa, e o dispatcher retorna um status `∉ {0, D449}`, forçando a
  continuação com `base=0`. É uma divergência *induzida pelo harness*, não um
  valor de entrada ausente.
- **H2:** a fronteira em `0x2F7D0A4` (KUSER) é artefato da transição do cap.
  KUSER é antigo e estável. Precisa de confirmação independente.
- **H3:** `LWK_TRACE_HIDE_TF_PUSHFQ=0` "resolve" por mudar a sequência de traps,
  não por corrigir semântica. Não aplicar como fix.
- **H4:** a regressão veio das mudanças não commitadas do P0.0 (guest stack
  arquitetural) / module_runtime, que trocaram `RSP` host por VA guest fixa
  (`0x600000000000`) e alteraram o ambiente observado pelo driver.

---

## 8. Próximos experimentos concretos (para o agente com contexto)

1. Achar a **primeira divergência real** stepped vs nativo, não via cap. Sugestão:
   `tools/find_step_divergence.py` com o RKTRACE stepped atual e sonda no-step,
   numa janela em torno de `seq 10000..11000` (fronteira do cap) e também em
   torno de `seq 694700..694816` (fim). Ver `docs/singlestep_investigation.md`
   §"Uso Canônico De `find_step_divergence.py`".
2. Comparar o RKTRACE stepped atual com um RKTRACE stepped **saudável** que
   execute o writer `0x142CCC351` sob a mesma guest stack. Existe algum?
   (os antigos usam stack host). Se não existir, gerar um com o build imediatamente
   anterior à migração P0.0 e comparar.
3. Confirmar/refutar H2: rodar `LWK_TRACE_MAX_STEPS=10398`/`10399` com
   `LWK_MUT_KUSER_320`/`LWK_MUT_KUSER_004` fixos e ver se a fronteira muda; e
   instrumentar o valor efetivamente carregado em R8 na leitura KUSER em ambos os
   modos (o `[KUSER_VALUE]` só imprime quando a instrução foi traced).
4. Se H4: bisseccionar via `git stash`/checkout do conjunto não commitado
   (guest stack vs host stack) mantendo o resto, para localizar a mudança que
   reintroduziu a divergência.
5. Não usar `LWK_MUT_CONT_BASE`, não otimizar para `STATUS_SUCCESS`.

---

## 9. Artefatos

```text
/tmp/opencode/lwk-tfleak-stepped.log
/tmp/opencode/lwk-tfleak-stepped.rktrace        (694816 records)
/tmp/opencode/lwk-tfleak-nostep.log
/tmp/opencode/scan-n10398.log                   (OK)
/tmp/opencode/scan-n10399.log                   (CRASH)
/tmp/opencode/scan_n.sh                         (script de varredura de N)
/tmp/opencode/find_cont.py                      (varredura do RKTRACE)
/tmp/opencode/full-baseline.log
/tmp/opencode/full-tf-hide-off.log              (D449, crashed=0)
/tmp/opencode/full-db-return-off.log
/tmp/opencode/full-diag-clear-tf.log
/tmp/opencode/pushfq-emu.log                    (21 PUSHFQ_EMU, 0 mismatch)
/tmp/opencode/ab-*.log                          (A/B cap=200000)
/tmp/opencode/proxy-head.md                     (proxy.md original do HEAD)
```

## 10. Classificação

```text
FATO:    A/B stepped crasha / no-step D449.
FATO:    writer 0x142CCC351 ausente no RKTRACE stepped atual.
FATO:    consumidor 0x142CBE173 desvia só quando EAX do dispatcher != {0,D449}.
FATO:    bisseção determinística N=10398 OK / N=10399 CRASH.
FATO:    HIDE_TF_PUSHFQ=0 remove o crash no run stepped completo.
FATO:    run atual não tem UNHANDLED_GUEST_DB_ESCAPE nem GUEST_DB.
HIPÓTESE:H1 single-step induz a divergência de fluxo.
HIPÓTESE:H2 fronteira KUSER é artefato do cap.
HIPÓTESE:H4 regressão vem do P0.0 guest stack / module_runtime não commitado.
NÃO É FIX: LWK_TRACE_HIDE_TF_PUSHFQ=0; LWK_MUT_CONT_BASE.
```

---

## 11. CAUSA RAIZ LOCALIZADA: Objeto de Lock GS fora do módulo (2026-10-06)

### 11.1 KUSER descartado (FATO)

Mutação/fixação do KUSER não muda absolutamente nada:

```text
LKUSER baseline      -> crashed=1 steps=694809  KUSER[0x320]=0x879B9D5E
LWK_MUT_KUSER_320=0  -> crashed=1 steps=694809  KUSER[0x320]=0x0
LWK_MUT_KUSER_004=0  -> crashed=1 steps=694809  KUSER[0x320]=0x879B9D6F
LWK_KUSER_FIXED_TIME -> crashed=1 steps=694809  KUSER[0x320]=0x38400
```

E os runs saudáveis (Sep 14) têm exatamente o mesmo
`[KUSER_STEP] rip=image+0x2F7D0A4` / `[KUSER_FAULT]` com os mesmos
`RAX/R10/R14`. Logo KUSER **não é** a condição de desvio.

### 11.2 Primeira divergência arquitetural GOOD × BAD (FATO)

Comparando o milestone GS no **mesmo RIP** (`0x142D5F381`, `step=621206`),
lendo `[GS28 + 0x68]`:

```text
GOOD (Sep14 canonical-boot):
  [GS_DERIVED_ACCESS] step=621206 root=0xFFFFF800000007F0 offset=0x068
      rip=0x142D5F381 ... value=0xFFFFF80010100000
  [GS_KPCR_LOCK_ARRAY] ... lock=0xFFFFF80010100000
  [ENV_MILESTONE] LOCKARRAY6 value=0xFFFFF80010100000
  [RTLPC_STUB_RESULT] pc=0xFFFFF80010100008 module_base=0xFFFFF80010000000
  [CONT_BASE_WRITE] rip=0x142CCC351 new=0x140000000

BAD (atual stepped):
  [GS_DERIVED_ACCESS] step=621206 root=0xFFFFF800000007F0 offset=0x068
      rip=0x142D5F381 ... value=0xFFFF900000300000
  [LOCK_QUEUE_TARGET] queue=6 guest=0xFFFF900000300000 source=MODELED
  [GS_KPCR_LOCK_ARRAY] ... lock=0xFFFF900000300000
  [RTLPC_STUB_RESULT] pc=0xFFFF900000300008 module_base=0x0
  (writer 0x142CCC351 ausente)
```

Ou seja, a **primeira divergência** entre o build saudável e o atual é o valor
do campo GS `[GS28+0x68]`: aponta para `0xFFFFF80010100000` (dentro do módulo
kernel `0xFFFFF80010000000`) no GOOD, e para `0xFFFF900000300000` (objeto
`OBJECT` fora de qualquer módulo) no BAD.

### 11.3 A mudança que causou isso (FATO)

O HEAD (commit `8272e9a`) tinha:

```c
static const uint64_t g_nt_kernel_data_guest = UINT64_C(0xFFFFF80010100000);
static void register_gs_nonpaged_lock_alias(void) { ... }   // alias sobre a imagem
```

As mudanças **não commitadas** removeram `register_gs_nonpaged_lock_alias` e
adicionaram:

```c
static void materialize_gs_nonpaged_lock_object(void) {
    ...
    const uint64_t guest = UINT64_C(0xFFFF900000300000);   // <-- regressão
    g_gs_nonpaged_lock_page = mmap(...);
    guest_ptr_register_region(guest, 0x1000, ...);
    lwk_address_space_register(guest, ..., LWK_REGION_OBJECT, ...);
    g_gs_nonpaged_lock_guest = guest;
}
```

`git log -S 'FFFF900000300000'` / `-S 'materialize_gs_nonpaged_lock_object'`
**não retorna commit algum**: é código puramente não commitado.

Isso viola o contrato congelado em `docs/d449_investigation.md`
§"Contrato De Identidade Do `PcValue` GS-Derivado (2026-10-05)":

```text
Windows field VA -> Windows module RVA -> guest field VA -> guest PcValue
guest PcValue belongs to the registered guest module
RtlPcToFileHeader resolves through the normal module registry
```

A própria doc diz explicitamente que `0xFFFF900000300000` **não é um contrato
válido** ("Quando o campo apontava para a página modelada independente
`0xFFFF900000300000`, ... a resolução normal em `RtlPcToFileHeader` retornava
zero. Isso não é um contrato válido para esse consumer").

### 11.4 O fix ingênuo falha (FATO)

Override temporário do endereço do lock para o RVA de módulo:

```text
LWK_GS_LOCK_GUEST=0xFFFFF80010D23880 -> warning: nonpaged lock guest registration failed
LWK_GS_LOCK_GUEST=0xFFFFF80010100000 -> warning: nonpaged lock guest registration failed
```

`lwk_address_space_register(..., LWK_REGION_OBJECT, ...)` no range da imagem
kernel **falha** (conflito com a região da imagem). O run então crasha cedo
(`steps=621206`) com lock object indisponível. Isso confirma a advertência da
doc: **não criar alias `OBJECT` sobre a imagem**. O fix correto deve reusar o
backing da imagem registrada (rebase na imagem, tornando o campo gravável),
como descrito na doc, e não registrar uma página `OBJECT` nova.

### 11.5 Ressalva crítica: o lock object é necessário mas não é o único fator

O run **no-step atual** usa o MESMO lock object `0xFFFF900000300000`, obtém o
MESMO `RtlPcToFileHeader(pc=0xFFFF900000300008) = 0`, e mesmo assim termina
`D449` saudável:

```text
no-step:
  [LOCK_QUEUE_TARGET] guest=0xFFFF900000300000
  [RTLPC_STUB_RESULT] pc=0xFFFF900000300008 module_base=0x0
  [ENV_MILESTONE] D449 reached=YES
  crashed=0
```

Portanto:

```text
lock object regression = NECESSÁRIA para o corredor stepped atual,
                         mas NÃO suficiente sozinha
stepped vs no-step     = interação adicional induzida pelo single-step
                         (nativo tolera RtlPc=0; stepped chega ao consumer)
```

A regressão de lock object explica a mudança **Sep-14 → atual** (o stepped
deixou de executar o writer). A diferença **stepped → nativo no build atual**
continua sendo a interação do tracer, ainda não reduzida a uma instrução única
(a fronteira N=10398/10399 é artefato do cap, ver §11.1).

### 11.6 Próximo passo concreto para o agente com contexto

1. Reimplementar o rebase do campo GS na imagem do kernel (o fix de 05/10 que
   não está mais no working tree): `guest field VA = ntoskrnl guest base +
   0xD23880`, `guest PcValue = base + 0xD23888`, sem `LWK_REGION_OBJECT` novo,
   garantindo `writable=YES` no backing da imagem.
2. Rodar stepped e no-step e exigir: `[RTLPC_STUB_RESULT] module_base=
   0xFFFFF80010000000`, `[CONT_BASE_WRITE] new=0x140000000`, `crashed=0`.
3. Só então reavaliar a interação stepped/nativo. Não usar `LWK_MUT_CONT_BASE`,
   não usar `LWK_TRACE_HIDE_TF_PUSHFQ=0`, não mutar KUSER.

### 11.7 Artefatos desta fase

```text
/tmp/opencode/kuser-baseline.log / kuser-fixed-time.log
/tmp/opencode/kuser-mut320-zero.log / kuser-mut004-zero.log
/tmp/opencode/fix-lock-kernelD23880.log
/tmp/opencode/fix-lock-kernel100000.log
/tmp/lwk-canonical-boot-1m.log        (GOOD Sep-14)
/tmp/opencode/lwk-tfleak-stepped.log  (BAD stepped)
/tmp/opencode/lwk-tfleak-nostep.log   (no-step, mesmo lock, saudável)
```

> A edição temporária `LWK_GS_LOCK_GUEST` foi revertida; o working tree voltou ao
> estado original desta seção (apenas `proxy.md` alterado).

### 11.8 FIX APLICADO (2026-10-06)

Fix permanente aplicado em `tests/test_target_driver_entry_experimental.c`:
o campo de lock GS agora é ligado via `lwk_module_runtime_bind_profile`
(módulo `ntoskrnl.exe`, `field_rva=0xD23880`, `pc_value_delta=8`,
`writable_size=0x1000`, `INITIAL_ZERO`), que promove a página de imagem a
writable e valida o registry. `materialize_gs_nonpaged_lock_object` usa o
`field_guest_va` do binding; `0xFFFF900000300000` fica só como fallback
não-image.

Resultado:

```text
[LOCK_QUEUE_TARGET] guest=0xFFFFF80010D23880 pc_value=0xFFFFF80010D23888
                    source=MODULE_RUNTIME
[RTLPC_STUB_RESULT] pc=0xFFFFF80010D23888 module_base=0xFFFFF80010000000
stepped:  crashed=0 driver_status=0xC0000365 steps=637391
no-step:  crashed=0 driver_status=0xC0000365
crash em 0x4BE84: ELIMINADO
writer 0x142CCC351: ainda não alcançado (próximo gap)
```

Testes: `guest_resources`, `module_runtime`, `processor_control_region`,
`kernel_boot_state`, `physical_memory` passam.

Documentação canônica (não-proxy):
- `docs/d449_investigation.md` §"Regressão Do Campo GS E Fix Permanente".
- `docs/hardcoded_inventory.md` (inventário de hardcoded + snippets dinâmicos).

Artefatos: `/tmp/opencode/final-stepped.log`, `/tmp/opencode/final-nostep.log`.

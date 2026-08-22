d# Fidelity Runtime Report

## Objetivo

Separar a identidade de VA guest/kernel do host backing e validar se a
state-machine do driver depende de address fidelity. Os modos atuais sao:

```text
native  = comportamento legado/raw fallback
hybrid  = guest identity com fallback controlado
strict  = guest identity sem raw fallback permitido
```

`native` continua sendo o default. `strict` ainda nao e
`STRICT_FIDELITY_READY`; neste momento ele representa policy enforcement mais
infraestrutura parcial de fidelity.

## Estado Atual

```text
STRICT_POLICY_READY                  PASS
REGION_REGISTRY_READY                PASS
POOL_GUEST_IDENTITY_READY            PASS
POOL_LIFETIME_READY                  PASS
IMPORT_GUEST_IDENTITY_READY          PASS
CODE_MAP_UNIT_READY                  PASS
LEAK_AUDIT_READY                     PASS
FAULT_TRANSLATOR_PROBE_READY         PASS
FAULT_TRANSLATOR_REGISTER_PRESERVING PASS (probe operands)
TARGET_POINTER_ESCAPE_OBSERVED       PASS (register state)
TARGET_MEMORY_FIDELITY_EXERCISED     PASS (hybrid/strict KUSER + pool)
TARGET_KUSER_FIDELITY_EXERCISED      PASS (2 dynamic canonical loads)
TARGET_CODE_FIDELITY_EXERCISED       PASS (GUEST_CODE_STUB map dispatch)
OBJECT_BUFFER_IDENTITY               PENDING
RIP_RELATIVE_IDENTITY                PENDING
RETURN_ADDRESS_IDENTITY              PENDING
STRICT_FIDELITY_READY                PENDING
```

## Commits Principais

```text
b1d113e  cleanup deterministico do harness
63157c3  registry central guest VA/host backing
ef4046b  identidade guest da IMAGE
70ca7d8  imports guest VA -> host code stubs
e727aea  KUSER no guest address space
805869b  pool com guest address
aed8214  lifetime por allocation e unregister no free
0fd9380  strict host-pointer leak policy
7d75d72  metricas de address-space no target
f698394  routing de reads/writes pelo registry
e2b80e8  probe de faults guest de memoria
8257908  teste negativo de pool unregister
7c35db9  metricas de code-map dispatch
839ea18  producer/first-use de pointers guest
785d343  remove KUSER rewriting em hybrid/strict
1905c75  producer/first-use de import guest stubs
6777143 feat(runtime): preserve guest registers across translated memory faults
479f505 feat(runtime): track guest pointer escape lifecycle
 d2271ed test(e2e): log canonical KUSER translated faults
ab4d584 feat(runtime): emulate provenance-observed KUSER compares
dc803a2 test(e2e): export single-step jump logs for callstack collapse
bd412ee analyze(trace64): compare reconstructed historical calltree with native
pending analyze(trace64): align actual-next-RIP edge sequences and landmarks
```

Commits de documentacao posteriores registram os milestones no proprio
`proxy.md`/`TODO_HARDENING.md`.

## Infraestrutura Fechada

- Registry central com guest base, host backing, tamanho, permissoes, classe,
  owner e generation.
- Rejeicao de overlaps e lookup guest/host.
- Traducoes separadas para read, write e execute.
- Metricas de sucesso, fault, raw fallback, code dispatch e invalid execute.
- Modos `native`, `hybrid` e `strict`.
- Policy `LWK_STRICT_LEAK_POLICY=trap|log`, com `trap` como default.
- IMAGE com identidade guest, host backing e secoes `IMAGE_CODE`/`IMAGE_DATA`.
- Imports de codigo com VA guest e map para stubs host.
- KUSER registrada como `KUSER` read-only.
- Pool com VA guest, backing separado em `hybrid/strict` e unregister no free.
- Eventos de provenance com producer, guest VA, host backing, primeiro uso e
  estado ativo/inativo depois do lifetime.
- Cleanup do harness deterministico, sem trap residual ou TF leftover.

## Testes Dedicados

```text
test_address_space_registry       PASS
test_pool_stubs                   PASS
test_import_pointer_identity      PASS
test_address_space_mode           PASS
test_ntcrt_stubs                  PASS
test_pe_loader                    PASS
```

Cobertura relevante:

- Registry: registration, overlap, permissions, generation, translation,
  first-use e unregister.
- Pool: allocation, free, multiplas allocations e use-after-unregister.
- Imports: `85` leituras explicitas dos slots IAT.
- Code map: execute valido, dispatch modelado e destino guest invalido.

## Probe E2E De Pool

Em `native`, o pool pode continuar identity-mapped. Em `hybrid/strict`, o
fixed mapping nao e usado, forcando o guest VA a atravessar o backing e o
fault translator.

Resultado de `hybrid/strict`:

```text
regions=101
reads=3
writes=3
execs=0
raw_reads=0
raw_writes=0
raw_execs=0
```

O probe preservou nos tres modos:

```text
driver_status=0xD4494E49
candidate_value[1]=0x4009215EC8DC5300
candidate_value[2]=0x00808156314E6ACC
cleanup_complete=1
final_signal=none
```

Provenance observado:

```text
producer=ExAllocatePoolWithTag
guest=0x0000700000010000
host=<backing host em hybrid/strict>
first_use=1
access=WRITE
```

O probe cobre operands base, displacement e indexado, e confirma que o guest
register usado como EA permanece inalterado. Instrucoes nao suportadas devem
falhar de forma controlada em `strict`; o contador
`legacy_register_rewrite_fallbacks` fica separado e foi zero neste probe.
Isso e um probe E2E real do harness, mas ainda nao prova que o fluxo interno
do DriverEntry use o namespace guest.

## KUSER

`native` preserva o patch legado por compatibilidade. Em `hybrid/strict`, o
patch de referencias KUSER foi desativado; a VA canonica permanece registrada.

Os tres modos continuam com status, candidatos e cleanup iguais. O target,
contudo, reporta:

```text
producer=KUSER_SHARED_DATA
state=ESCAPED destination=R8
first_use=0
```

Conclusao: a remocao do patch esta validada sem divergencia. KUSER agora
escapa para estado de registrador do target, mas ainda nao foi dereferenciada
nessa janela.

O run atual nao emitiu `[KUSER_FAULT]`; o pointer escapou, mas nao houve
dereference KUSER nessa janela. O harness legado registrava `[KUSER_READ]`
quando o redirect antigo era acionado; o caminho atual agora emite
`[KUSER_FAULT]` com RIP, access, width, guest EA, host EA e source register
quando uma fault canonica realmente ocorrer.

### Provenance Historico Do KUSER

Os logs historicos `status_prov_baseline.log`/`status_audit_probe.log` provam
que o target ja atravessou KUSER em runs anteriores. Correlacao com o
disassembly:

```text
offset 0x0014  RIP image+0x63b433   4d 8b 36       mov r14,[r14]
offset 0x0030  RIP image+0x181fb5e   66 39 38       cmp [rax],di
offset 0x0032  RIP image+0x181fb5e   66 39 38       cmp [rax],di
offset 0x0034  RIP image+0x181fb5e   66 39 38       cmp [rax],di
offset 0x0036  RIP image+0x181fb5e   66 39 38       cmp [rax],di
offset 0x0038  RIP image+0x181fb5e   66 39 38       cmp [rax],di
offset 0x026c  RIP image+0x821cba    45 8b 1c 02    mov r11d,[r10+rax]
offset 0x0260  RIP image+0x821ccb   44 8b 10       mov r10d,[rax]
offset 0x0270  RIP image+0x24d0d1c   39 08          cmp [rax],ecx
```

O decoder de fault agora suporta tambem os reads de `CMP` e atualiza CF, PF,
AF, ZF, SF e OF. Os runs atuais continuam sem `[KUSER_FAULT]`, mas a lacuna
de instrucao observada no provenance historico foi eliminada.

## Jump Logs E Comparacao De Runs

O harness agora aceita:

```text
LWK_JUMP_LOG=/tmp/jumps-native.log
```

Durante o single-step, cada transferencia de controle observada e exportada
no formato aceito por `collapse_jumps_callstack_v2.py`:

```text
Jump from <src> to <mnem> <target>
  rax:... rdx:... rcx:... r8:... r9:... r10:... r11:...
```

Runs recentes:

```text
mode    steps_captured  raw jump lines  guest edges
native  230255          720658          167
hybrid  230255          816534          167
strict  230255          819151          167
```

As linhas brutas incluem transfers para runtime/host, que naturalmente mudam
entre processos. Filtrando source guest, mantendo targets guest ou registrador,
a sequencia normalizada de `src,mnemonic,target` foi identica entre native,
hybrid e strict. Isso confirma que a trajetoria guest observada ainda nao
diverge.

O colapso completo do native foi gerado com sucesso. O script v2 excedeu a
memoria ao colapsar diretamente os logs hybrid/strict, que sao maiores por
transfers host; a comparacao guest normalizada foi feita diretamente no raw
output. Um output historico colapsado equivalente nao esta presente no
workspace atual para uma comparacao automatica adicional.

### Reconstrucao Do Historico Trace64

O arquivo canonico foi processado com o parser v9 original usando Python
`3.10.14` e Triton x64:

```text
input=steps_full_trace.trace64
control_events=3035
frames=12
historical_trace_steps=678955
```

Artefatos reconstruidos:

```text
/tmp/opencode/collapsed-historical.events.csv
/tmp/opencode/collapsed-historical.events_calltree.txt
/tmp/opencode/collapsed-historical.calltree.txt
/tmp/opencode/collapsed-historical.summary.txt
```

O summary historico inicia no caminho:

```text
host -> image+0x2CBE13C
image+0x2CBE151 -> image+0x2CB5E27
image+0x2CB5E27 -> image+0x2D43471
image+0x2D43481 -> image+0x2CD1D41
```

O native atual inicia no caminho:

```text
image+0x2E8129F -> image+0x2E812AF
image+0x2E8176A -> image+0x2E8177A
image+0x2E816C5 -> image+0x2E816D5
image+0x2E817C4 -> image+0x2E817D4
image+0x2E8171F -> image+0x2E81734
```

Comparacao de edges guest normalizados (`src,mnemonic,actual_next_rip`), usando
o native atual colapsado e o trace historico. Para JCC foi usado o destino
real observado no proximo RIP, e nao o branch target estatico:

```text
historical unique guest edges=518
native unique guest edges=151
common normalized edges=135
static-target comparison (invalid for JCC): historical-only=383,
native-only=16; these numbers are superseded by actual-next-RIP alignment.
```

Essa primeira comparacao estava incorreta para JCC porque usava o target
estatico. Com `actual_next_rip`, o alinhamento correto e:

```text
historical guest control edges = 3034
native guest control edges     = 172
native sequence exact slice    = historical[2862:3034]
prefix mismatches inside slice = 0
```

Portanto nao existe divergencia entre os 172 edges observados no native e o
historico. O run atual inicia diretamente num suffix avancado do trace
historico; o historico e mais completo, pois contem os 2862 edges anteriores.

### Trace Completo Entry -> Return

Com `LWK_TRACE_FROM_ENTRY=1`, `LWK_TRACE_MAX_STEPS=4000000` e
`LWK_JUMP_LOG`, o harness agora captura a chamada inteira do `DriverEntry` ate
o retorno no clean stack:

```text
trace_start=0x142CBE13C
steps_captured ~= 874k
guest control edges = 3034
historical control edges = 3034
native/hybrid/strict control-flow sequences = identicas ao historico, 3034/3034
first edge = image+0x2CBE151 -> image+0x2CB5E27
last edge = image+0x2CBE181 -> return to host
crashed=0, cleanup_complete=1
```

O `trace_active=1` no relatório final nao indica que o entry ficou preso: o
cleanup desliga a flag depois que `driver_context_entry` já recebeu o retorno
de `DriverEntry`. O fluxo de controle guest completo está, portanto,
reproduzido nos três modos e coincide integralmente com o `trace64` na
projecao de edges. Isso nao prova igualdade de cada instrucao, registradores,
memoria ou operandos; portanto ainda nao prova que um dereference KUSER
historico foi executado no run atual.

### KUSER Single-Step Points

O `steps_full.log` foi filtrado por `FFFFF780` e os acessos reais foram
recalculados a partir dos operandos e registradores de cada `STEP`. Os dois
RIPs KUSER dinamicos foram capturados diretamente no single-step atual, uma
vez em cada modo:

```text
image+0x2F7D0A4  mov r8,[rax+rcx]    EA=0xFFFFF78000000320  hits=1
image+0x2F7D7F7  mov r9d,[r8]        EA=0xFFFFF78000000004  hits=1
```

No baseline, os valores observados apos os loads foram `R8=0x75695CCC` e
`R9D=0x0FA00000`, respectivamente. Os cinco offsets antigos eram uma
correlacao de provenance nao dinamica e nao devem ser usados como pontos KUSER.

### SGM E Terminal

- SGM1 caller `image+0x2D444D0` nao aparece no run atual; ele esta antes do
  inicio da janela atual.
- SGM2 caller `image+0x2D2B075 -> image+0x2E7CE6F` aparece nos tres modos,
  com `RAX=RDX=0xD4494E49`.
- O terminal conhecido `image+0x2D5A490` continua fora do trace; o run atual
  chega a `image+0x2D5A47D`, mas nao ao terminal final.

Conclusao: o atual nao diverge dentro do suffix comparavel. Ele e uma janela
mais avancada/curta do mesmo fluxo historico, nao uma execucao que cobre o
prefixo que leva aos loads KUSER. Os RIPs historicos KUSER continuam fora da
janela atual, antes ou em outro segmento do trace.

## Imports E Code Map

O teste dedicado confirma:

```text
guest code stub -> host modeled function  PASS
invalid guest code -> NULL + metric      PASS
explicit IAT reads=85                    PASS
```

No target principal, `import_guest_stub` aparece como producer, mas os stubs
permanecem sem primeiro uso:

```text
execs=0
modeled_dispatches=0
invalid_execs=0
first_use=0
```

Conclusao: a IAT guest foi materializada e o code map funciona isoladamente,
mas o target ainda nao demonstrou `call/jmp` por uma VA guest.

O target agora exercita o lookup/dispatch do primeiro `GUEST_CODE_STUB` em
`hybrid/strict`:

```text
guest_va=0xFFFFF80010000100
execs=1
modeled_dispatches=1
invalid_execs=1
```

Isso valida o caminho de code map modelado, mas ainda nao prova uma instrucao
guest `call/jmp` executada pela CPU nem cobre `GUEST_CODE_IMAGE`.

## Fault Translation

O handler Linux identifica read/write pelo bit de erro x86, consulta o
registry e encontra o host backing. O caminho de probe funciona e nao produz
raw fallback.

Escopo atual:

```text
probe translation                  PASS
register-preserving translation    PASS (supported probe operands)
unsupported instruction strict     FAIL-CLOSED REQUIRED
```

O decoder atual cobre loads/stores comuns com base, displacement e SIB/index,
incluindo byte/word/dword/qword e stores imediatos. O caminho legacy permanece
somente como fallback diagnosticamente contabilizado para instrucoes fora do
escopo. Em `strict`, esse fallback deve ser convertido para falha controlada
antes da promocao de fidelity completa.

## Findings

1. O registry e o translator funcionam quando recebem uma VA guest real.
2. Pool e o primeiro caminho com `reads > 0` e `writes > 0` em hybrid/strict.
3. O probe de pool manteve `raw_reads=0` e `raw_writes=0`.
4. O target pode terminar com `D4494E49` sem atravessar o namespace guest.
5. KUSER e imports escapam para registradores do target, mas ainda tem
   `first_use=0` nessa janela.
7. O code map unitario incrementa execute/dispatch metrics corretamente.
8. `iat_reads_total=0` e lacuna do harness; o teste dedicado fez 85 leituras.
9. O lifecycle agora distingue `PRODUCED`, `ESCAPED`, `FIRST_USE` e
   `RELEASED`; adicionar regioes sem first-use aumentaria estrutura, nao evidencia de
   fidelity. O gargalo atual e escape/consumo no fluxo real.

## Pendencias Prioritarias

1. Completar o fail-closed de instrucoes nao suportadas em `strict` e adicionar
   logs temporarios de RIP, EA guest, host EA, source register e width.
2. Instrumentar o primeiro escape da IAT, KUSER, IMAGE e pool para distinguir
   pointer sobrescrito, convertido para host ou simplesmente nao usado.
3. Fazer o target executar uma leitura KUSER canonica e validar
    `guest_to_host_reads > 0` com classe `KUSER`. PASS em `hybrid/strict`;
    native permanece no caminho legado.
4. Fazer o target atravessar `GUEST_CODE_STUB` ou `GUEST_CODE_IMAGE` e validar
    `execs > 0` e `modeled_dispatches > 0`. PASS para `GUEST_CODE_STUB` em
    `hybrid/strict`; `GUEST_CODE_IMAGE` continua pendente.
5. Corrigir a observabilidade de IAT para separar direct read, value escape e
   guest-code execute.
6. Migrar DEVICE_OBJECT, IRP, MDL, buffers e callbacks somente depois de
   memoria e codigo serem exercitados no target.
7. Implementar identidade de RIP-relative LEA, return address e call/pop.
8. Gerar manifesto E2E e suffix real de 1000-2000 single-steps.
9. Corrigir o blocker de build completo pre-existente:
   `undefined reference to lwk_state_watch_set_image`.

## Ordem Recomendada

```text
1. register-preserving fault translation
2. guest pointer escape/first-use no fluxo real
3. KUSER canonical access no target
4. guest code map no target
5. memory/code metrics E2E
6. OBJECT/IRP/MDL/buffers/callbacks
7. RIP-relative, return address e call/pop
8. observabilidade final e trace longo
9. STRICT_FIDELITY_READY
```

## Guardrail

Depois de qualquer commit que aumente `reads`, `writes`, `execs` ou
`modeled_dispatches` no target, executar imediatamente os tres modos:

```text
native
hybrid
strict
```

Comparar antes de continuar:

```text
driver_status
candidate_value[1..N]
cmov_gates
selector path
primeira divergencia de state/control-flow
```

Se qualquer valor mudar, parar a migracao seguinte e investigar o primeiro
evento divergente. Nao promover `strict` para `STRICT_FIDELITY_READY` apenas
porque `D4494E49` continua igual.

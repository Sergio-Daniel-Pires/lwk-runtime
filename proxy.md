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
TARGET_CODE_MAP_DISPATCH_EXERCISED   PASS (GUEST_CODE_STUB modeled dispatch)
TARGET_GUEST_CODE_STUB_CPU_EXEC      PASS (guest strcmp -> host target)
TARGET_IAT_INVOCATION                PENDING (full target iat_reads=0)
IMPORT_SEED_SNAPSHOT                 PASS (85 guest-visible static IAT seeds)
IMAGE_EXTERNAL_CONTROL_CENSUS        PASS (unknown guest exits=0)
TARGET_GUEST_CODE_IMAGE_EXEC         PASS (IMAGE_CODE ret + map lookup)
TARGET_GUEST_CODE_IMAGE_DIVERGENT_BASE PASS
IMAGE_ALIAS_IDENTITY_PROBE            PASS (LEA/CALL-POP/CALL-RSP-RET)
IMAGE_EXEC_ALIAS_FULL_TARGET          PASS (guest RIP, 3034/3034 edges)
STRICT_IMAGE_ALIAS_RUNTIME_GATE       PASS (raw/rewrite/host-rip/image-leak zero)
STRICT_UNSUPPORTED_FAIL_CLOSED        PASS (negative XCHG memory test)
GUEST_FAULT_CLASSIFICATION            PASS (read/write/exec/unknown counters)
ENTRY_OBJECT_POINTER_PROVENANCE       PASS (guest DriverObject + RegistryPath)
ENTRY_ARGUMENT_HOST_LEAK_GATE          PASS (object/buffer backing zero)
TARGET_HOST_BACKING_LEAK_GATE          PASS (target window zero)
TARGET_SINGLE_STEP_MEMORY_AUDIT        PASS (supported decoder: external R/W=0)
TARGET_CODE_FIDELITY_EXERCISED       PENDING
OBJECT_BUFFER_IDENTITY               PENDING
RIP_RELATIVE_IDENTITY                PASS_BY_EXEC_ALIAS (legacy path FAIL_KNOWN)
RETURN_ADDRESS_IDENTITY              PASS_BY_EXEC_ALIAS
RETURN_ADDRESS_AS_DATA               PASS (594 guest observations, 0 host)
RETURN_ADDRESS_EXEC_ALIAS            PASS_BY_EXEC_ALIAS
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

Historico da instrumentacao: em runs parciais anteriores, o pointer escapava
para `R8` sem first-use observado. Esse bloco nao descreve o checkpoint atual.

Estado atual do trace completo:

```text
producer=KUSER_SHARED_DATA
dynamic_points=2
first_use=confirmed
guest_to_host_reads=3 (hybrid/strict)
```

Os pontos canonicos dinamicos sao:

```text
image+0x2F7D0A4 -> 0xFFFFF78000000320 -> R8=0x75695CCC
image+0x2F7D7F7 -> 0xFFFFF78000000004 -> R9D=0x0FA00000
```

O patch legado continua sendo comportamento de compatibilidade em `native`.
Em `hybrid/strict`, os loads canonicos sao traduzidos pelo registry sem
alterar a guest EA mantida nos registradores.

O harness continua emitindo `[KUSER_FAULT]` quando a traducao fault-driven e
acionada, com RIP, access, width, guest EA, host EA e source register.
O redirect legado para o shadow host permanece restrito a `native`; em
`hybrid/strict` ele foi bloqueado para que os dois loads usem emulacao
register-preserving e nao deixem o backing KUSER em `RCX/R12` ou outro GPR.

### IMAGE com bases divergentes

Com `LWK_FORCE_IMAGE_DIVERGENT_BASE=1`, a IMAGE manteve a identidade guest
preferida enquanto o backing executavel foi alocado em endereco host diferente:

```text
guest_base=0x0000000140000000
host_base=0x00007FA0CBDA0000  (exemplo)
guest image VA=0x0000000142CBE181
host target =0x00007FA0CEA5E181
```

O `ret` CPU-level da IMAGE retornou `1` em `hybrid` e `strict`, com
`raw_execs=0` e `exec_faults=0`. No target completo, os `3034` edges guest
normalizados permaneceram iguais ao histórico/native até o retorno externo;
somente o alvo final do `ret` pertence ao caller host. Isso fecha o execute-map
divergente, mas ainda nao prova identidade guest para valores RIP-relative ou
return addresses observados pelo driver.

### Observabilidade de return address

No target completo divergente, a instrumentacao contou `2979` pushes de return
address e `2981` reads por `ret`, com `D4494E49`, `crashed=0` e `raw_execs=0`.
Isso fecha a observabilidade basica; ainda nao demonstra
`read/compare/arithmetic/escape` de um return address pelo codigo guest.

### RIP-relative: leak reproduzido

O probe controlado `lea rax,[rip+1]; ret` em uma IMAGE divergente retornou o
backing host (`result_host=host_base+8`) em vez de `guest_base+8`. Portanto o
milestone nao esta apenas pendente: o leak foi reproduzido diretamente. Uma
rewrite global de resultados RIP-relative nao e segura, pois o target atual
usa esses valores para acessar o backing Linux; a correção precisa distinguir
valor guest-observável de ponteiro interno de execução.

Um probe separado com o mesmo backing compartilhado mapeado em host e guest
confirmou a alternativa de alias: `LEA`, `CALL/POP` e `CALL -> [RSP] -> RET`
retornaram exclusivamente VAs guest (`pass=1`). Isso ainda nao foi integrado
ao `DriverEntry`, pois o harness atual instala breakpoints e decodifica o trace
assumindo RIP no host backing.

O modo opt-in `LWK_IMAGE_EXEC_ALIAS=1` foi integrado ao `DriverEntry`. O loader
usa um memfd compartilhado, mantendo `host_backing` para o runtime e mapeando
o mesmo conteudo no `guest_base`; `entry_point`, breakpoints e single-step
passam a operar no guest RIP. No full run `strict` divergente:

```text
guest RIPs=678955
host backing RIPs=0
host image pointer leaks=0
raw_reads=0 raw_writes=0 raw_execs=0
legacy rewrites=0
strict_image_runtime_gate=PASS
driver_status=0xD4494E49 crashed=0 cleanup_complete=1
guest control edges=3034
```

As relocations agora calculam delta usando `guest_base - preferred_base`; no
caso alias/preferred o delta observado foi `0`, independente do host alias.

O target tambem recebeu observabilidade dos argumentos de entrada. No full
run, `DriverObject` e `RegistryPath` foram observados como guest pointers na
entrada (`entry_pointer_observations=2`), com `host_entry_backing_leaks=0`.
`RegistryPath.Buffer` nao foi observado em registradores. O decoder atual nao
identificou loads/stores diretos nos ranges dos dois objetos
(`entry_object_accesses=0`); isso nao prova que chamadas importadas nao os
consumam, apenas que o proprio IMAGE nao fez um acesso decodificado a esses
ranges nesta janela.

O gate global do target usa os backings registrados, incluindo IMAGE, imports,
objects e buffers. O snapshot feito imediatamente apos `DriverEntry` foi
`target_host_backing_leaks=0`; contagens posteriores podem incluir plumbing de
cleanup/probes do processo e nao sao usadas para o acceptance do guest.

O single-step agora audita operandos de memoria de cada instrucao guest no
trace completo. Em `hybrid/strict`, o decoder suportado contou
`reads=75840`, `writes=59683`, `external_reads=0` e `external_writes=0`.
Accessos `GS`/KPCR modelados e stack sao classificados separadamente; isso nao
afirma cobertura de todos os opcodes x86 ainda nao suportados pelo decoder.

### Seeds de imports e saídas de controle

Antes do primeiro breakpoint do `DriverEntry`, o harness exporta os imports
resolvidos em formato guest-visible. Com `LWK_IMPORT_SEEDS_TSV=PATH`, o mesmo
snapshot e salvo em TSV com `slot_guest`, `slot_rva`, `target_guest` e
`host_target`. O run atual produziu `85` seeds `STATIC_IAT`.

O census do single-step filtrando sources dentro da IMAGE guest encontrou:

```text
guest control transfers = 3034
exact import-target controls = 0
unknown external CALL/JMP = 0
full DriverEntry iat_reads_total = 0
```

O teste negativo `XCHG [RAX],RCX`, fora do decoder suportado, falha em
`strict` dentro de subprocesso controlado: `pass=1`, sem raw access, dynamic
mapping ou register rewrite.

Assim, a chamada CPU-level de `strcmp` continua sendo um probe dedicado, nao
uma invocacao da IAT pelo caminho real do `DriverEntry`. Provenance de valores
de imports copiados para LUT/cache ou usados como dados ainda requer o scan
de todos os registradores e loads, nao apenas dos control transfers.

### Provenance Antiga Depreciada

Os cinco offsets abaixo vieram de correlacao de provenance nao dinamica e nao
devem ser tratados como acessos KUSER:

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

O decoder ainda suporta reads de `CMP` e atualiza CF, PF, AF, ZF, SF e OF,
mas esses offsets nao pertencem aos pontos dinamicos fechados acima.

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

Comparacao parcial antiga de edges guest normalizados
(`src,mnemonic,actual_next_rip`), usando uma janela native que nao iniciava no
entry. Para JCC foi usado o destino real observado no proximo RIP, e nao o
branch target estatico. Essa tabela e mantida apenas como historico:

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

Essa analise foi supersedida pelo trace completo Entry->Return abaixo, que
compara `3034/3034` edges em todos os modos.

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
memoria ou operandos; os dois loads KUSER dinamicos foram validados
separadamente no `steps_full.log` e no single-step atual.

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

Os comentarios historicos sobre uma janela que excluia o SGM1 e o terminal nao
se aplicam ao trace atual. O run `DriverEntry -> Return` captura `3034/3034`
edges de controle guest, incluindo os caminhos SGM observados, e chega ao
retorno externo com `D4494E49`. A equivalencia continua sendo somente de
control-flow; data-state e identidade de ponteiros permanecem gates separados.

## Imports E Code Map

O teste dedicado confirma:

```text
guest code stub -> host modeled function  PASS
invalid guest code -> NULL + metric      PASS
explicit IAT reads=85                    PASS
```

No target principal, a identidade guest de imports e o dispatch do primeiro
`GUEST_CODE_STUB` sao exercitados em `hybrid/strict`:

```text
execs=5
modeled_dispatches=5
invalid_execs=1
IAT CPU-level guest call/jmp=1
```

Conclusao: o code map modelado, o `call` CPU-level do stub e o `ret` CPU-level
da `GUEST_CODE_IMAGE` foram exercitados. O teste divergente adicional prova o
lookup guest->host quando as bases diferem.

O target agora exercita o lookup/dispatch do primeiro `GUEST_CODE_STUB` em
`hybrid/strict`:

```text
guest_map_lookup=0xFFFFF80010000100
cpu_guest_call=0xFFFFF80010000A00 -> host strcmp
cpu_result=1
image_code_lookup=0x0000000142CBE181 -> host same address
image_code_ret=returned
execs=4
modeled_dispatches=4
invalid_execs=1
```

Isso valida o caminho modelado, um `call` CPU-level por guest VA para
`GUEST_CODE_STUB` e um `ret` real de `GUEST_CODE_IMAGE`, inclusive com bases
divergentes. A alias executavel compartilhada foi validada separadamente; sua
integracao no target completo foi validada no full run (`guest RIPs=678955`,
`host backing RIPs=0`).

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
4. O target continua terminando com `D4494E49` mesmo com os dois loads KUSER
   canonicos traduzidos em `hybrid/strict`.
5. KUSER tem first-use dinamico confirmado; `GUEST_CODE_STUB` tem `call`
   CPU-level confirmado e `GUEST_CODE_IMAGE` tem lookup/`ret` confirmado.
6. O code map incrementa execute/dispatch metrics e redireciona o RIP guest
   para o host target modelado sem alterar o retorno.
7. `iat_reads_total=0` e lacuna do harness; o teste dedicado fez 85 leituras.
8. O lifecycle agora distingue `PRODUCED`, `ESCAPED`, `FIRST_USE` e
   `RELEASED`; adicionar regioes sem first-use aumentaria estrutura, nao evidencia de
   fidelity. O gargalo atual e escape/consumo no fluxo real.

## Pendencias Prioritarias

1. Completar fail-closed de instrucoes nao suportadas em `strict`, sem raw
   fallback, legacy rewrite ou dynamic mapping silencioso.
2. Comparar checkpoints de registradores, RFLAGS e state slots por landmark
   entre historical/native/hybrid/strict; control-flow ja esta `3034/3034`.
3. Expandir auditoria de IAT para separar direct read, value escape e execute
   guest; o stub CPU-level ja foi validado.
4. Migrar `DEVICE_OBJECT`, IRP, MDL, buffers e callbacks somente quando forem
   observados no caminho do target; os argumentos atuais do entry ja possuem
   guest identity.
5. Diferenciar `GUEST_ACCESS_VIOLATION` de `GUEST_EXEC_FAULT` e preservar RIP/EA
   em targets inexistentes.
6. Corrigir o blocker de build completo pre-existente:
   `undefined reference to lwk_state_watch_set_image`.
7. Expandir o auditor de memoria para opcodes nao cobertos pelo decoder atual.

## Ordem Recomendada

```text
1. strict fail-closed para instrucoes nao suportadas
2. checkpoints de data-state e RFLAGS por landmark
3. auditoria adicional de IAT e fault classification
4. OBJECT/IRP/MDL/buffers somente se observados
5. STRICT_FIDELITY_READY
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

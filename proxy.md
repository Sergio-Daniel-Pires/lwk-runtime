# Checkpoint Address Modes

## Resultado Dos Testes

Commit: `2d34068 feat(runtime): add address mode policy scaffolding`.

Testes unitarios aprovados:

```text
native:
  address-mode=native
  raw fallback=enabled
  import guest identity=disabled

hybrid:
  address-mode=hybrid
  raw fallback=enabled
  import guest identity=enabled

strict:
  address-mode=strict
  raw fallback=disabled
  import guest identity=enabled
```

`test_import_pointer_identity` tambem passou, cobrindo imports normais e delay
imports.

O `test_target_driver_entry_experimental` foi executado nos tres modos antes e
depois da correcao de lifecycle:

```text
native  -> DRIVER_EXECUTION_PASS / HARNESS_E2E_PASS
hybrid  -> DRIVER_EXECUTION_PASS / HARNESS_E2E_PASS
strict  -> DRIVER_EXECUTION_PASS / HARNESS_E2E_PASS
```

Nos tres:

```text
driver_status   = 0xD4494E49
crashed         = 0
candidate       = capturado
exit_code       = 0
final_signal    = none
cleanup_complete= 1
```

O cleanup agora bloqueia traps pendentes, limpa TF antes de entrar em libc,
desarma watchpoint/breakpoints e restaura handlers em ordem deterministica.
O resultado nao e teste negativo de address fidelity. `hybrid` e `strict` ainda
sao principalmente policy modes; IMAGE, KUSER, pool, objects, buffers e code
targets ainda nao formam um namespace guest completo.

Foram feitas duas repeticoes de cada modo. Status, writes, branches, ZF, CMOV e
candidatos permaneceram iguais; `reg_changes` variou dentro do proprio modo.
Logo, os deltas entre modos nao podem ser interpretados sem controlar a
variancia intra-modo.

O trace ring existente foi usado para exportar o sufixo em
`out/address_modes/*.final.trace`. O ring produziu 11 eventos nesta execucao,
nao 1000-2000 instrucoes; uma janela de single-step ainda precisa ser adicionada
se o suffix completo for necessario.

O teste `test_import_pointer_identity` fez 85 leituras explicitas dos slots IAT
e todas coincidiram com `VisibleValue`. Portanto `iat_reads_total=0` do
harness continua sendo uma lacuna de observabilidade, nao prova de que o
driver nao usa IAT.

O build completo continua com blocker pre-existente no backend Linux:

```text
undefined reference to `lwk_state_watch_set_image`
```

## O Que Falta No TODO_HARDENING

### E2E E Observabilidade

- Adicionar manifesto fixo e mais repeticoes para determinar variancia residual.
- Exportar 1000-2000 single-steps finais, alem dos eventos do trace ring.
- Corrigir a observabilidade dinamica de IAT para validar `iat_reads_total`.
- Fixar manifesto com hash do driver, image base, entry, instrumentacao,
  breakpoints/watchpoints, env e limites.
- Adicionar metricas de regioes, traducoes, raw fallback, leaks, faults e code
  dispatches.

### Registry E Regioes

- Criar registry central guest VA/host backing com tamanho, permissoes, classe,
  owner, lifetime e generation.
- Rejeitar overlaps incoerentes, detectar use-after-unregister e contar faults.
- Fazer `hybrid` registrar regioes semanticas e contabilizar fallback explicito.
- Fazer `strict` exigir regioes registradas para cada acesso.

### IMAGE E Code Map

- Migrar IMAGE primeiro, separando `.text` como `IMAGE_CODE` e dados como
  `IMAGE_DATA`.
- Preservar `guest_base + RVA` em ponteiros visiveis ao driver.
- Auditar leaks de `RIP`-relative `LEA`, return address e call/pop.
- Implementar `GUEST_CODE_IMAGE`, `GUEST_CODE_STUB` e
  `INVALID_GUEST_CODE`.
- Fazer IAT retornar guest VA e traduzir somente no dispatch.

### KUSER, Pool E Objetos

- Registrar KUSER no registry unificado, sem patch para endereco host.
- Separar guest pool de host backing e invalidar regioes no free.
- Migrar DEVICE_OBJECT, IRP, MDL, buffers e callbacks guest-visible.
- Classificar pointers como `IMAGE_CODE`, `IMAGE_DATA`, `KERNEL_EXPORT`,
  `KUSER`, `POOL`, `OBJECT`, `STACK`, `BUFFER` ou `UNKNOWN`.

### Fault Translation E Strict Fidelity

- Implementar traducao fault-driven de read/write sem alterar o registrador
  guest.
- Implementar execute map para imagem e stubs modelados.
- Preservar guest RIP/EA em faults invalidos.
- Adicionar `LWK_STRICT_LEAK_POLICY=trap|log`, com `trap` como default.
- Detectar `HOST_POINTER_LEAK` por provenance, nao apenas por faixa numerica.
- Manter separadas as labels `STRICT_POLICY_READY` e
  `STRICT_FIDELITY_READY`.

## Proximo Commit Recomendado

1. `feat(runtime): add guest address-space registry`
2. `feat(pe): preserve guest image address identity`
3. `feat(pe): map guest import addresses to host code stubs`
4. `refactor(nt): route KUSER accesses through guest address space`

## Milestones Implementados Depois Do Checkpoint

Commits adicionais:

```text
b1d113e fix(harness): make experimental driver cleanup deterministic
63157c3 feat(runtime): add guest address-space registry
ef4046b feat(pe): preserve guest image address identity
70ca7d8 feat(pe): map guest import addresses to host code stubs
e727aea refactor(nt): route KUSER accesses through guest address space
805869b feat(nt): add guest-addressed pool allocations
aed8214 feat(nt): track pool region lifetimes
0fd9380 feat(runtime): audit host pointer leaks in strict mode
7d75d72 feat(runtime): expose address-space execution metrics
fb1fd26 docs: record address-space runtime metrics
 f698394 feat(runtime): route registered guest accesses through registry
e2b80e8 feat(runtime): exercise guest memory faults
8257908 test(nt): verify pool unregister on free
7c35db9 test(pe): assert code map dispatch metrics
839ea18 feat(runtime): trace guest pointer producers and first use
785d343 refactor(nt): stop KUSER rewriting in fidelity modes
pending feat(pe): trace guest import stub first use
```

Estado funcional atual:

- cleanup do harness: `exit_code=0`, `final_signal=none`,
  `cleanup_complete=1` nos tres modos;
- registry: lookup guest/host, permissoes, generation, overlap rejection,
  faults e translation metrics cobertos por teste unitario;
- IMAGE: guest base separado de host backing e secoes registradas como
  `IMAGE_CODE`/`IMAGE_DATA` em `hybrid/strict`;
- imports: IAT guest-visible em `hybrid/strict`, code map de stubs executaveis,
  lookup valido/invalido testado;
- KUSER: regiao canonica read-only registrada, com API de traducao;
- pool: cada allocation guest registrado como `POOL/RW` e removido no free;
- hybrid/strict: probe E2E de POOL atravessa fault e registra `reads=2`,
  `writes=2`, sem raw fallback; o handler Linux ainda reescreve registradores
  para repetir a instrução.
- leaks: policy `LWK_STRICT_LEAK_POLICY=trap|log` e raw fallback read metrics.
- pool lifetime negativo: allocation registrada desaparece do registry após
  `ExFreePoolWithTag`.
- code map: teste dedicado valida execute translation, dispatch modelado e
  execute guest inválido nas métricas.
- pointer provenance: o relatório E2E mostra producer, guest VA, backing host,
  primeiro uso e estado ativo/inativo após lifetime.
- KUSER: patch de referências desativado em `hybrid/strict`; o canário mantém
  status/candidatos, mas `first_use=0`, portanto o target ainda não consumiu a
  região nessa janela.
- imports: producers `import_guest_stub` agora aparecem no relatório; os
  stubs são registrados, porém permanecem `first_use=0` e o target tem
  `execs=0`, confirmando que o code map ainda não é atravessado.

O target continua produzindo `D4494E49` nos tres modos. Isso ainda nao testa
address fidelity completa: o codigo continua executando no backing host, o
handler Linux ainda pode reescrever referencias KUSER quando o mapping canonico
falha, e objetos/buffers/lifetimes ainda nao foram migrados.

O tradutor central agora consulta regioes registradas antes do caminho legacy
para reads/writes. O probe E2E de pool em `hybrid/strict` elevou as metricas
para `reads=2`, `writes=2`, sem raw fallback; o fluxo interno do driver ainda
nao entrega VAs guest ao tradutor.

## Pendencias Prioritarias

1. Completar diagnosticos e manifesto E2E, incluindo metricas no relatorio do
   target e uma janela final de 1000-2000 single-steps; o trace ring atual
   exporta apenas 11 eventos neste fluxo.
2. Corrigir `iat_reads_total=0`: 85 leituras explicitas dos slots IAT passaram,
   mas a instrumentacao dinamica do harness ainda nao registrou uma leitura.
3. Completar IMAGE/code fidelity para `RIP`-relative LEA, return addresses,
   call/pop e code map de imagem, nao apenas stubs.
4. Remover patch/redirect KUSER e preservar guest EA no acesso fault-driven.
5. Integrar fault-driven read/write no fluxo real do driver sem modificar
    registradores guest.
6. Migrar DEVICE_OBJECT, IRP, MDL, buffers e callbacks guest-visible.
7. Completar IMAGE/code execute map no fluxo real, incluindo RIP-relative
   LEA, return addresses e call/pop.
8. Promover somente depois `STRICT_POLICY_READY` para
    `STRICT_FIDELITY_READY`.

## Metricas Apos O Registry

O target agora imprime `address_space` no relatorio. Nos runs recentes:

```text
native:
  regions=1
  reads=0 writes=0 execs=0
  modeled_dispatches=0 invalid_execs=0

hybrid/strict target driver (sem probe):
  regions=100
  reads=0 writes=0 execs=0
  modeled_dispatches=0 invalid_execs=0
```

As regioes em `hybrid/strict` incluem IMAGE, imports, KUSER e pool. O probe
separado demonstra que o handler consegue atravessar uma POOL guest, mas o
target ainda continua executando no backing host. Isso e evidencia da lacuna
de integração fault-driven, nao evidencia de que guest VA nao importa.

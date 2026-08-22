# LWK Architectural Hardening Roadmap
## Inspired by QEMU/Wine maturity patterns

### PHASE 1: FOUNDATION (DONE)
- [x] Border formal guest↔host: ptr_classify, ASSERT_HOST_PTR, ASSERT_GUEST_TRANSLATED
- [x] CRT isolation: runtime_*_safe wrappers, wired into stubs
- [x] Fail-fast: ptr_die() signal-safe crash on violation
- [x] Calling convention firewall: ASSERT_ARG_TRANSLATED/GUEST
- [x] Object liveness: ASSERT_OBJECT_LIVE via handle table
- [x] All fprintf/printf gateados, vsprintf_s guest→host fix
- [x] Pointer provenance: IMAGE/POOL/STACK/KUSER/HOST/LIBC/LOW32/UNKNOWN

### PHASE 2: ABI & STACK INTEGRITY
- [x] ABI integrity: snapshot nonvolatile regs before/after stub
- [x] ASSERT_STACK_ALIGNED() — 16-byte boundary
- [x] Structural shadow-space/redzone validation without guest-memory dereference
- [x] Guest stack hardening API: frame provenance and canaries
- [x] Stack ownership tracking API (guest frame vs host frame)

### PHASE 2A: KERNEL ENVIRONMENT PARITY (NOW PRIORITY)
- [x] Model `ZwQuerySystemInformation(0x67)` Code Integrity/HVCI state
- [x] Model `ZwQuerySystemInformation(0xDD)` VSM/VBS state
- [x] Model `ZwQuerySystemInformation(0xB7)` SecureBoot policy state
- [x] Add deterministic `PsCreateSystemThread` creation and handle semantics
- [x] Add configurable `KdDebuggerNotPresent`, `KdEnteredDebugger`, `KdChangeOption`, and `PsGetProcessDebugPort`
- [x] Add deterministic CPUID/MSR/LBR environment model before adding guesses
- [x] Add explicit CNG signature modes and trace result provenance
- [x] Add deterministic callback registration models
- [x] Static fingerprint XOR-IAT and protocol-specific IOCTL candidates
- [x] Run environment-dimension matrix against first `STATUS_D4494E49`

### PHASE 3: LIFETIME & FUZZING
- [x] Object ownership enum: BORROWED/OWNED/PINNED/TEMP/COPIED
- [x] Stub fuzzing framework (CRT, CNG, UNICODE_STRING, IRP paths)
- [x] ASSERT_OWNED / ASSERT_BORROWED
- [x] Double-free detection in pool allocator
- [x] Fuzz inputs: LOW32 ptr, freed ptr, NULL, misaligned, unterminated strings

### PHASE 4: SIGNAL-SAFE DEBUGGER
- [ ] Full signal-safe crash handler (pure write(), no fprintf/malloc)
- [ ] safe_hex/safe_dec/safe_str formatters in crash path
- [ ] Guest stack classifier in crash dump
- [ ] ABI_CROSS tracing in trace_ring

### PHASE 5: ADVANCED (FUTURE)
- [ ] Separate guest stack from host stack
- [ ] Deterministic replay
- [ ] Full IRQL model
- [ ] APC/DPC support
- [ ] Scheduler/runtime parallelism

### NOT IN SCOPE (DEFERRED)
- [ ] Deterministic replay engine
- [ ] Full scheduler emulation
- [ ] Hypervisor-level isolation
- [ ] WOW64 compatibility layer

### COMPLETED (Phase 1)
- ✓ Pointer provenance: ptr_classify, ASSERT_HOST_PTR, ASSERT_GUEST_TRANSLATED
- ✓ CRT isolation: runtime_*_safe wrappers wired into ntcrt_stubs
- ✓ Calling convention firewall: ASSERT_ARG_TRANSLATED/GUEST
- ✓ Object liveness: ASSERT_OBJECT_LIVE
- ✓ All fprintf/printf gateados (DbgPrint, BCrypt, ntoskrnl_stubs, dispatch)
- ✓ vsprintf_s: guest→host translation before libc vsnprintf
- ✓ CRT stubs audit: all verified, only vsprintf_s had libc leak
- ✓ post-KeDereg single-step window with anti-analysis bypass
- ✓ trace_ring: central event stream, signal-safe dump
- ✓ Loader bounds: IAT, reloc, image-range checks
- ✓ Guest ptr API: guest_ptr_read/string/wstring/write

## GUEST VA / HOST BACKING FIDELITY ROADMAP

Motivacao: um endereco visivel ao guest nao pode ser substituido por um
endereco de backing host quando o driver faz aritmetica, hashing, MBA,
comparacao ou dispatch com esse valor. A traducao deve ocorrer no acesso, nao
na identidade do valor mantido em registradores ou estruturas guest.

Contrato de modos:

```text
native  = comportamento atual/compatibilidade; guest e host podem coincidir
hybrid  = guest VA preservada para regioes semanticas; scratch pode ser nativo
strict  = todo valor guest-visible usa namespace guest; backing nunca escapa
```

Configuracao planejada:

```text
LWK_ADDRESS_MODE=native|hybrid|strict
```

### TIER 0: CONTRATO E OBSERVABILIDADE

- [x] Registrar o problema como risco de fidelity, nao apenas de dereferencia.
- [ ] Definir `guest VA`, `host backing`, `guest region`, `guest code map` e
      `host pointer leak` como termos canonicos.
- [x] Criar API unica de consulta do modo e manter compatibilidade controlada
      com `LWK_IMPORT_ADDRESS_MODE`.
- [ ] Emitir diagnostics com guest address, backing, region, permissao, RIP e
       contexto sempre que uma traducao falhar ou um host pointer escapar.
- [ ] Adicionar matriz de compatibilidade por modo ao CI.
- [ ] Separar explicitamente os resultados `DRIVER_EXECUTION_PASS` e
       `HARNESS_E2E_FAIL` no relatorio do target driver.
- [ ] Fixar o baseline de execucao em `out/steps_full_trace.trace64` (678955
       eventos); tratar `analysis_v23`, `dispatch_loop_v24` e `selector_v29`
       como artefatos derivados, nao como baselines de execucao.
- [ ] Criar manifesto de reproducao com hash do driver, image base, entry,
       trace start/stop, instrumentacao, modo raw/decoded e limites.
- [ ] Expor contadores: `guest_regions_registered`,
       `guest_to_host_translations`, `raw_fallback_reads`,
       `raw_fallback_writes`, `raw_fallback_execs`, `host_pointer_leaks`,
       `guest_read_faults`, `guest_write_faults`, `guest_exec_faults` e
       `modeled_code_dispatches`.

Acceptance: o mesmo objeto deve reportar guest VA e backing host separadamente,
e o modo selecionado deve ser deterministico antes do primeiro DriverEntry.

### TIER 1: REGISTRY CENTRAL E MODOS

- [x] Implementar `LWK_ADDRESS_MODE` central em vez de flags independentes.
- [x] Fazer `native` preservar o comportamento legado atual.
- [ ] Fazer `hybrid` preservar VA de IMAGE, IMPORT, KUSER, POOL e OBJECT, mas
      permitir host mappings explicitamente marcados como scratch.
- [x] Fazer `strict` negar raw fallback no caminho legado atual.
- [ ] Fazer `strict` exigir `GuestRegion` registrada para cada acesso guest
      depois que o registry de regioes estiver completo.
- [x] Impedir `LWK_POOL_LEGACY_HOST_ADDR` de escapar um host pointer em
      `strict`.
- [x] Registrar `guest_base`, `size`, `host_base`, `perms`, `kind`, `owner` e
      `generation` em um registry unico; lifetime por recurso ainda falta.
- [x] Fazer o tradutor central consultar regioes registradas antes do caminho
      legacy; fault-driven execute ainda falta.
- [x] Implementar auditoria inicial `HOST_POINTER_LEAK` e
      `HOST_BACKING_LEAK` com severidade configuravel.
- [x] Adicionar `LWK_STRICT_LEAK_POLICY=trap|log`, com `trap` como default de
      correctness e `log` como modo de migracao/diagnostico.
- [x] Adicionar teste inicial do seletor `native/hybrid/strict` e do alias
      legado `guest-lazy -> hybrid`.
- [ ] Testar que `base + offset` preserva o valor guest antes da traducao.

Acceptance: um teste deve provar que `guest_base + offset` continua identico
em registrador e so o load recebe `host_base + offset`.

### TIER 2: ALLOCATIONS E REGIOES SEMANTICAS

- [x] Migrar IMAGE primeiro: registrar base guest, RVA, tamanho, backing e
      permissoes de code/data; materializacao de ponteiros ainda falta.
- [x] Registrar cada allocation guest do pool como `POOL/RW` e fazer unregister
       no free; objects/buffers ainda faltam.
- [ ] Validar lifetime de `POOL` em E2E e adicionar teste negativo de
       use-after-free via registry.
- [x] Registrar KUSER como uma `GuestRegion` comum; o handler Linux ainda usa
      patch/redirect quando o mapping canonico nao esta disponivel.
- [ ] Registrar image, stack, pool, object, device, IRP, MDL e runtime buffers
      com permissoes e lifetime explicitos.
- [x] Remover a necessidade de reescrever referencias KUSER para ponteiros host
        nos dois loads canonicos observados em `hybrid/strict`.
- [ ] Definir politica para ponteiros de stack: identity somente em `native`;
       frame registrado ou diagnostico explicito nos outros modos.
- [ ] Classificar cada regiao/pointer como `IMAGE_CODE`, `IMAGE_DATA`,
       `KERNEL_EXPORT`, `KUSER`, `POOL`, `OBJECT`, `STACK`, `BUFFER` ou
       `UNKNOWN`.

Acceptance: pool, KUSER e objetos podem ser lidos por guest VA em `strict`
mesmo quando seus backings estao em enderecos host diferentes.

### TIER 3: MODULES, IMPORTS E CODE MAP

- [ ] Mapear imagem guest VA -> backing code/data por RVA.
- [x] Separar code map de imports em `GUEST_CODE_STUB`; o target agora valida
      dispatch valido e invalido em `hybrid/strict`.
- [ ] Completar `GUEST_CODE_IMAGE` e a cobertura integral de `INVALID_GUEST_CODE`.
- [x] Registrar imports virtualizados como regioes executaveis e manter lookup
      guest -> host stub.
- [ ] Completar code map em `GUEST_CODE_IMAGE`, `GUEST_CODE_STUB` e
       `INVALID_GUEST_CODE` para todos os destinos.
- [ ] Fazer IAT conter guest-visible addresses em `hybrid/strict`, incluindo
      imports de dados quando houver aritmetica sobre eles.
- [ ] Manter registry guest import -> host stub -> DLL/symbol/kind.
 - [x] Resolver `call/jmp guest VA` por code map sem alterar o registrador guest
       para o stub CPU-level exercitado; generalizar para todos os imports ainda
       requer cobertura adicional.
- [x] Auditar `guest IAT -> host C function pointer` como leak em
      `hybrid/strict`.
- [ ] Integrar delay imports e resolver XOR/IAT com a mesma identidade guest.

Acceptance: `mov rax,[IAT]; sub rax,module_base` produz o RVA guest esperado,
enquanto `call rax` chega ao stub host correto.

### TIER 4: FAULT-DRIVEN TRANSLATION

  - [x] Exercitar fault handler para acessos `POOL` guest não mapeados no
       target; o conjunto suportado traduz o acesso sem reescrever a guest EA.
 - [x] Emular no probe loads/stores guest com base, displacement e SIB/index,
       preservando o registrador EA; instruções fora do escopo ainda precisam
       de fail-closed obrigatório em `strict`.
  - [x] Distinguir `PRODUCED`, `ESCAPED`, `FIRST_USE` e `RELEASED` para pointers
        guest; KUSER/imports escapam no target.
  - [x] Adicionar log de fault KUSER com guest EA, host EA, RIP, width e acesso;
        capturar os dois loads canonicos dinamicos em `image+0x2F7D0A4` e
        `image+0x2F7D7F7`.
  - [x] Suportar reads de `CMP` no decoder de fault, incluindo flags
        aritmeticas; provenance antiga nao dinamica foi descartada.
 - [x] Exportar transfers de controle do single-step em formato compativel com
       `collapse_jumps_callstack_v2.py` e comparar edges guest entre modos.
 - [x] Reconstruir o calltree historico a partir de `steps_full_trace.trace64`
       com Python 3.10/Triton e localizar divergencia de root/control-flow.
 - [x] Registrar producer, guest/backing e primeiro uso das pointers guest
       para diagnosticar escapes que ainda não chegam ao target.
  - [x] Desativar patch de referências KUSER em `hybrid/strict`; os dois
        loads canonicos agora sao observados no target (`hits=1` cada).
   - [x] Registrar imports guest-stub como producers; o target valida dispatch
         modelado e `call` CPU-level por guest VA (`IAT CPU-level guest call/jmp=1`).
  - [x] Implementar tradução/emulação sem reescrever o registrador que contém
        a guest EA para o conjunto de instruções suportado pelo probe.
  - [x] Fazer instruções não suportadas falharem sem legacy rewrite em
        `strict`; teste negativo `XCHG [RAX],RCX` retorna controlled failure.
  - [x] Implementar execute map modelado para `GUEST_CODE_STUB` e validar
        `execs=1`, `modeled_dispatches=1` e `invalid_execs=1` no target.
  - [x] Observar `call` CPU-level para guest `strcmp` stub, redirecionar o RIP
        guest para o host target e retornar com resultado `1`.
  - [x] Implementar e validar execute map para `GUEST_CODE_IMAGE` com `ret`
        CPU-level e lookup `IMAGE_CODE` (`execs=4`, `modeled_dispatches=4` em
        `hybrid/strict`).
  - [x] Validar `GUEST_CODE_IMAGE` quando guest e host bases divergirem;
        target completo preservou `3034` edges guest normalizados.
  - [x] Validar materializacao `RIP-relative` com bases divergentes via alias;
        Probe `lea rax,[rip+1]` reproduz `host_base+8` onde o guest espera
        `guest_base+8` no caminho legado, enquanto o alias retorna `guest_base+8`.
  - [x] Validar alias executavel compartilhado em probe isolado:
        `LEA`, `CALL/POP` e `CALL -> [RSP] -> RET` preservam guest VA.
  - [x] Integrar alias executavel ao `DriverEntry` sem quebrar breakpoints,
        trace RIP e relocations (`LWK_IMAGE_EXEC_ALIAS=1`, guest RIPs e
        `guest == preferred` relocation delta).
  - [x] Full target `strict` com alias: `3034` guest edges, `host_rips=0`,
        `host_image_pointer_leaks=0`, raw/rewrite fallbacks zero.
  - [x] Dar guest identity a `DriverObject`, `RegistryPath` e
        `RegistryPath.Buffer` usando backing compartilhado; full target observa
        dois argumentos guest e registra zero host object/buffer leaks.
  - [x] Ativar gate de host object/buffer backing para o full target.
  - [x] Gate target global sobre backings registrados: zero leaks no retorno do
        `DriverEntry` (`strict/hybrid` com alias).
  - [x] Auditar reads/writes por single-step no conjunto de opcodes suportado;
        full target registrou `external_reads=0` e `external_writes=0` nos
        dois modos com alias.
  - [x] Exportar snapshot pre-`DriverEntry` dos `85` seeds guest-visible da
        IAT e fazer census de saídas IMAGE->non-IMAGE; nenhum `CALL/JMP` guest
        externo foi observado no full trace.
  - [ ] Propagar seeds de imports por cópias, LUT/cache, aritmetica e dados até
        usos DATA/CONTROL.
  - [ ] Completar cobertura do auditor para opcodes de memoria ainda fora do
        decoder suportado.
  - [x] Bloquear o redirect KUSER legado em `hybrid/strict`; os faults canonicos
        agora passam pelo emulador register-preserving e o target mantém zero
        `target_host_backing_leaks`.
   - [x] Instrumentar pushes/reads e observar return addresses usados como
         dados; full target teve `594` valores guest e `0` host.
   - [ ] Classificar compare/arithmetic/escape de return address além da leitura.
- [ ] Diferenciar `GUEST_ACCESS_VIOLATION` de `GUEST_EXEC_FAULT`.
 - [x] Classificar faults observados como guest read/write/exec/unknown;
       permission-negative tests para cada region continuam pendentes.
- [ ] Para target inexistente, falhar com guest RIP/EA preservados; nao criar
      dynamic region silenciosa.
- [ ] Integrar SEH/VEH quando aplicavel e fallback diagnostico no Linux.

Acceptance: `mov rax, guest_base; add rax, offset; mov rcx,[rax]` preserva
`RAX=guest_base+offset` e traduz apenas o load; `jmp` preserva o target guest
no diagnostic e usa o code map quando existente.

### TIER 5: STRICT FIDELITY E MIGRACAO

- [ ] Rodar o target driver em `strict` sem patches de endereco KUSER/IMPORT.
- [ ] Eliminar host pointers guest-visible de IAT, pool, objects, modules e
      callbacks.
- [ ] Comparar trace native/hybrid/strict por identidade semantica e primeiro
       ponto de divergencia.
- [ ] Provar que a igualdade `native == hybrid == strict == D449`, quando
       ocorrer antes da migracao das regioes semanticas, nao e evidencia contra
       a hipotese de address fidelity.
- [ ] Reexecutar os slices de `out/` com addresses guest preservados.
- [ ] Integrar findings de pointer arithmetic ao roadmap de fidelity Windows.
- [ ] Tornar `strict` o modo de investigacao recomendado e manter `native`
      apenas para testes de compatibilidade/performance.

Acceptance: o target pode executar o caminho relevante em `strict` sem
`HOST_POINTER_LEAK`, e qualquer target inexistente falha de forma explicita.

### VALIDACAO E2E E LIFECYCLE

- [x] Corrigir o `SIGTRAP` de cleanup/watchpoint leftover do harness.
- [x] Reexecutar cada modo com o mesmo driver, hash, entry, instrumentacao e
      manifesto de ambiente.
- [x] Exigir exit code zero e cleanup limpo para marcar o lifecycle como
      aprovado; E2E semantico completo ainda nao.
- [ ] Validar separadamente execucao do DriverEntry, lifecycle do harness,
      imports, regioes, code dispatch, leaks e faults.
- [ ] Comparar traces por invariantes semanticos, nao por enderecos host que
      mudam a cada processo.
- [x] Registrar `DRIVER_EXECUTION_PASS` quando o DriverEntry chega ao relatorio
      sem crash e `HARNESS_E2E_FAIL` quando o processo termina por signal,
      cleanup incompleto ou exit code nao-zero.

### DEPENDENCIAS E ORDEM

```text
TIER 0 -> TIER 1 -> TIER 2 -> TIER 3 -> TIER 4 -> TIER 5
```

Nao implementar fault-driven translation antes do registry/lifetime e do
diagnostic de leaks. Nao chamar `hybrid/strict` de validos enquanto IAT,
pool ou KUSER ainda reescreverem guest VA para host VA.

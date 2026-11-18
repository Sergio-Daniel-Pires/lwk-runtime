# proxy.md — estado atual do LWK (2026-11-18)

Documento consolidado.  O histórico completo (FS NT, N2, N5, auditor V2, SSE,
`FullDllName`, PDB/fases) está nos commits `30020ec`…`92b2a52` e em
`docs/project_findings.md`, `docs/d449_investigation.md`,
`docs/lwk_copy_and_loader_contracts.md`, `docs/lwk_fs_inventory.md` e
`docs/lwk_missing_inventory.md`.

**Escopo desta versão:** rodada de auditoria independente do resolver PE e das
APIs NT já implementadas (commit `876e7a9`), mais o estado canônico do alvo.

**Terminal é observado, não critério de sucesso:** o alvo termina em
`0xC000007A` (STATUS_PROCEDURE_NOT_FOUND).  A origem está identificada (§3);
o *motivo* da falha de resolução continua aberto (§7).

---

## 1. Run canônico (build final da auditoria)

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=1500000 \
LWK_TRACE_IGNORE_PAIRS=0x142D3A8FB:0x142D3A900,0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D75 \
LWK_RKTRACE=/tmp/opencode/audit2-1.5m.rktrace \
LWK_ENV_SNAPSHOT=/tmp/opencode/audit2-env.json \
./build-opt/test_target_driver_entry_experimental
```

```text
N2  0x165933C -> 0x30046F            (679.439)
Z   0xD59863                         (1.215.177)
N5  0xD5A7F0 -> 0xCC63E5             (1.218.989 / 1.218.990)
crashed=0  steps=1.499.697  driver_status=0xC000007A (STATUS_PROCEDURE_NOT_FOUND)
[SSE_MEMORY_EMULATIONS] count=1569   [PRIV_REG_EMULATIONS] count=1
snapshot: 74 campos, 24 comparados, 0 mismatches
```

Referência sem single-step (`LWK_NO_SINGLE_STEP=1`): mesmo terminal, mesmas
`SSE=1569`/`PRIV_REG=1`, `crashed=0` — sem leak de execução nativa.

Comprimento real do run: `steps_captured=13.617.952` (medido com
`LWK_TRACE_COUNT_ONLY=1` e os mesmos ignore-pairs).  A janela de 1,5M cobre só
o começo; o que acontece depois do teto **não** está em nenhum RKTRACE de 1,5M.

Estado do FS no alvo: cria `...\Logs\` (diretório), escreve o log
(40/190/172 bytes em offsets 0/40/230) e cria/escreve
`\??\C:\Windows\vgkbootstatus.dat` (1 byte).  35 chamadas de stub, 7 nomes
(`RtlPcToFileHeader`, `IoCreateFileEx`, `ZwClose`, `ZwWriteFile`,
`ZwFlushBuffersFile`, `KeRegisterBugCheckReasonCallback`,
`KeDeregisterBugCheckReasonCallback`).  Sinais de saúde do run:
`[NT_KERNEL_PE] ... mode=image`, `[GS_GUEST_ALIAS]`,
`[HOST_LEAK_AUDIT] modeled_regions=3 leaks=0`, snapshot com 0 mismatches.

---

## 2. Auditoria: defeitos reais corrigidos (commit `876e7a9`)

| # | arquivo | defeito | evidência |
|---|---|---|---|
| 1 | `src/pe/import_audit.c` | `[IAT-DATA]` lia `*(void**)reg->Address` de um export de dados de **1 byte** (`KeNumberProcessors`) | ASan: `global-buffer-overflow`, READ de 8 bytes num objeto de 1 byte (`import_audit.c:485`) |
| 2 | `src/pe/pe_reloc.c` | load/store de 8 bytes em destino 4-alinhado | UBSan: `load of misaligned address ... requires 8 byte alignment` (`pe_reloc.c:173`) |
| 3 | `src/pe/pe_exports.c` | ordinal livre (`RVA 0`) era reportado como export válido em `base+0`; nome lido sem limite; forwarder sem alvo | `test_pe_import_contract` |
| 4 | `src/pe/import_audit.c` | import por ordinal era **silenciosamente ignorado** (IAT ficava com o `IMAGE_ORDINAL64` bruto) | ordinal 42 no teste: agora conta, lista `#42` e grava o trap |
| 5 | `src/pe/import_registry.c` | “módulo desconhecido” e “símbolo ausente em módulo conhecido” eram a mesma resposta | `import_registry_has_module()` + `MissingModules` |
| 6 | `include/nt/ntdef.h` | `STATUS_PROCEDURE_NOT_FOUND` valia `0xC000007F`, que é **`STATUS_DISK_FULL`** | `test_ntstatus`; com o valor antigo o build falha por `case` duplicado no decoder |
| 7 | `src/nt/ntstatus_decode.c` | status de arquivo e `PROCEDURE_NOT_FOUND` saíam como `STATUS_UNKNOWN` | agora imprime `(STATUS_PROCEDURE_NOT_FOUND)` |
| 8 | `src/nt/fs_core.c` / `file_stubs.c` | read de 0 bytes com buffer nulo; read de diretório; truncar sem direito de escrita; IOSB publicado duas vezes | `test_fs_core`, `test_file_api` |

Contratos novos no FS (testados): share verificado **nos dois sentidos**,
cursor síncrono avançando em duas leituras, buffer guest parcialmente mapeado
recusado antes de qualquer cópia, `FILE_OVERWRITE*`/`SUPERSEDE` sem escrita →
`STATUS_ACCESS_DENIED`, read de diretório → `STATUS_INVALID_DEVICE_REQUEST`.

---

## 3. Origem do `0xC000007A`

### 3.1 O que é fato

1. `FATO` — existe **exatamente um** `mov eax,0xC000007A` no `.text` do alvo:
   `VA 0x14007CC9E` (RVA `0x7CC9E`).  O código em volta é um **walker de
   tabela de exports**:
   - lê `NumberOfNames` (`+0x18`), `AddressOfFunctions` (`+0x1C`) e
     `AddressOfNames` (`+0x20`) do diretório;
   - percorre os nomes, calcula o comprimento e chama o comparador
     `0x14007B964`;
   - o bloco de falha `0x14007CC9D` é alcançado quando o ponteiro do
     diretório é nulo **ou** o laço de nomes termina sem match.
2. `FATO` — o LWK **não podia** produzir esse valor.  O único ponto que
   retornava `STATUS_PROCEDURE_NOT_FOUND` era `kernel_callbacks.c`
   (`PsRemove{CreateThread,LoadImage,BugCheckReason}NotifyRoutine` quando a
   rotina não está registrada), e valia `0xC000007F`.  Nenhum stub retorna
   `0xC000007A`.
3. `FATO` — a resolução dinâmica é feita **pelo próprio driver**: ele importa
   `RtlPcToFileHeader`, chama uma vez com `pc=0xFFFFF80010D23888` e recebe
   `module_base=0xFFFFF80010000000` do registro de módulos guest; a partir daí
   caminha os exports em memória guest.
4. `FATO` — `MmGetSystemRoutineAddress` **não existe** no runtime e **não está
   entre os 85 imports** do alvo (`ntoskrnl.exe` 75, `cng.sys` 9, `HAL.dll` 1,
   0 ordinais).  Não pode ser a origem.
5. `OBSERVAÇÃO` — o valor é produzido **depois** da janela de 1,5M: nenhum dos
   1.499.829 registros tem `rax` com low32 `0xC000007A` (varredura comparando
   32 bits); o run completo tem 13.617.952 passos.

### 3.2 Por que o status **continua** `0xC000007A`

Achar o `mov` identificou o **produtor**, não a **causa**.  O que mudou:

| antes | depois |
|---|---|
| log: `driver_status=0xC000007A (STATUS_UNKNOWN)` | log: `driver_status=0xC000007A (STATUS_PROCEDURE_NOT_FOUND)` |

- O **número nunca mudou** e não deveria mudar: `0xC000007A` é o valor correto
  de `STATUS_PROCEDURE_NOT_FOUND`, e quem o devolve é o driver.
- O que estava errado era o **nosso** lado: o decoder não conhecia o código
  (daí `STATUS_UNKNOWN`) e o `ntdef.h` dava ao *mesmo nome* o valor
  `0xC000007F` (que é `STATUS_DISK_FULL`).  Corrigir o `ntdef.h` **não** altera
  esta execução, porque o único consumidor desse macro
  (`PsRemove*NotifyRoutine`) não é chamado aqui.
- O `mov` é o ponto de **retorno da falha**: enquanto o lookup não encontrar a
  rotina, o driver sai por ali de novo.  Para o status mudar é preciso mudar o
  **resultado do lookup** — não o `mov`, não a tabela de imports do LWK e não o
  valor do status.
- Corolário: se um dia o status mudar sem que o lookup mude, isso é sinal de
  manipulação, não de progresso.

`FATO` (medido depois) — o KE **também falha**, mas em `0xC0000022`
(STATUS_ACCESS_DENIED), e **nunca executa** esse resolver (§10).  Então o
critério de alinhamento não é "o LWK chegar em 0xC000007A" nem "chegar em
sucesso": é chegar no **mesmo caminho e no mesmo status do KE** — o que hoje
não acontece, pelos dois lados.

### 3.3 Classificação

- `FATO` — o valor é produzido por código guest do driver.
- `HIPÓTESE BEM FUNDAMENTADA` — vem de resolução dinâmica que falhou (mesmo
  padrão do exemplo `KernelRuntimeImport`).
- `NÃO PROVADO` — qual símbolo ele procura.  Também não está provado que o
  loader/import table do LWK esteja errado; os 85 imports estão resolvidos e o
  único status do loader para símbolo ausente é o trap de import.

### 3.4 Referências externas

- `KernelRuntimeImport` retorna `STATUS_PROCEDURE_NOT_FOUND` de `DriverEntry`
  quando a rotina resolvida dinamicamente é nula (driver produz o status sem
  falha de loader).
- ReactOS `ldrutils.c` retorna o mesmo status quando a imagem não oferece a
  tabela/rotina pedida.
- `MmGetSystemRoutineAddress` retorna **NULL** (não o status) quando não
  encontra; se o status aparece depois dela, alguém converteu o NULL.
- Vanguard issue #87: um `vgk.sys` real falhou com `ERROR_PROC_NOT_FOUND` por
  depender de `HalpDmaGetIommuInterface`, rotina privada do HAL não exportada
  naquela build.  Mostra que a dependência existe em algumas versões; **não**
  prova que seja o mesmo símbolo aqui (binário diferente).

---

## 4. Rota no palco Z/N5 — depende do layout do build

Quatro execuções, todas com `both`, caminho real, os mesmos ignore-pairs, 1,5M:

| build | fonte | diretório | 1.215.177 | N5 |
|---|---|---|---|---|
| A `fs-final` | `b02dfef` | árvore principal | `0xD59863` (Z) → `0xD5A7F0` | `0xCC63E5` @ 1.218.990 |
| B `audit` | `b02dfef` + FS/PE da auditoria | árvore principal | `0x170B710` | `0xCC63E5` @ 1.218.497 |
| C `base` | **`b02dfef` limpo** | worktree `/tmp/opencode/wt-base` | `0x170B710` | `0xCC63E5` |
| D final | auditoria + correções | árvore principal | `0xD59863` (Z) → `0xD5A7F0` | `0xCC63E5` @ 1.218.990 |

O par decisivo é **A vs C**: mesmo commit, mesma flag, mesma entrada; muda só o
diretório de build.  O destino é o mesmo nos quatro.

`FATO` — o gate deriva o alvo de um salto de um hash em `.riot1`
(`0x1FCE2A5`), e o hash cobre endereços determinados pelo linker (offset de
`IoCreateFileEx`: `0x31920` no build A, `0x31450` no build C).  Duas execuções do
mesmo binário (ASLR diferente) dão a mesma rota; as 22 linhas de
`[FS_CONTRACT]` e as 35 chamadas de stub são idênticas em A e B.

Consequências:

- “Z→N5 igual ao KE” **não** é invariante nem critério de aceitação.
- O que se mantém como evidência: destino `0xCC63E5`, N2 `0x30046F`,
  `crashed=0`, `HOST_LEAK_AUDIT leaks=0`, snapshot 0 mismatches.
- Nada foi reintroduzido para forçar a rota; `LWK_FILE_PATH_LEGACY=1` continua
  apenas como regressão histórica.

---

## 5. Resolver de exports/imports: o que existe

- `pe_lookup_export()` devolve resultado classificado e a string do forwarder:
  `PE_EXPORT_FOUND` / `PE_EXPORT_NOT_FOUND` (inclui ordinal livre) /
  `PE_EXPORT_IS_FORWARDER` (`NTDLL.RtlFoo`) / `PE_EXPORT_INVALID_IMAGE`.
- `lwk_guest_module_lookup_export()`: `0` achado, `1` forwarder, `-1` export
  ausente, `-2` módulo ausente, `-3` imagem inválida.
- Forwarders são **detectados e não seguidos** por nenhuma camada; o chamador
  recebe `guest_va=0` e `lwk_import_resolve_address` não trata como resolvido
  (usa o stub).  Sem recursão, não há ciclo a proteger — limitação registrada.
- Import por ordinal: registry é indexado por nome, então ordinal é contado
  (`OrdinalImports`), listado como `#N` e o slot recebe
  `runtime_unresolved_import_trap`.
- Categorias `IMPORT_RESOLVED_REAL` / `IMPORT_STUB_*` / `IMPORT_UNRESOLVED` /
  `IMPORT_BLOCKER` continuam distintas, com teste.
- `MmGetSystemRoutineAddress`: ausente (não usada pelo alvo).

---

## 6. Testes

- **33 CTest** — novos: `pe_import_contract` (export nome/ordinal/buraco/
  forwarder/imagem inválida; módulo ausente vs export ausente; ordinal com
  trap) e `ntstatus` (valor + decodificação).
- **542 testes Python** (`PYTHONPATH=lwk-tools`, 2 skip).
- `test_windows_driver_entry_contract`: PASS.
- ASan+UBSan limpos em FS/PE/CRT/string/reloc/status.  Os cinco testes nativos
  de unwind (`amd64_unwind`, `deep_probe_engine`, `guest_resources`,
  `native_guest_stack`, `native_nested`) não são ASan-compatíveis porque leem a
  pilha real do processo como pilha guest — falha pré-existente, fora dos
  arquivos alterados.

---

## 7. Aberto

1. **Qual símbolo o driver não encontra.**  Próximo passo concreto: trace com
   teto ≈13,7M (≈600 MB, ~10 min) e leitura dos nomes comparados em `0x7CC2A`
   (`[rsi]` + `r12`); alternativa é um `LWK_BP_RVA` genérico no harness para
   dump no `0x7CC9D` (instrumentação de diagnóstico, não correção de contrato).
   - Se o símbolo **não** existir nos exports da imagem modelada → dependência
     real do driver (caso do issue #87): registrar, não “consertar”.
   - Se existir e o walk falhar → nosso bug (diretório de exports do guest
     ilegível/ inválido), e aí sim há contrato a corrigir.
2. Snapshot KE por fase só tem registradores (`complete=false`).
3. PDB do alvo ausente; schema segue `partial_known_offsets`.
4. Forwarders não são seguidos (§5).
5. IRP/MDL/ECP/oplock/reparse fora do escopo síncrono.
6. Capture parcial (ignore-pairs) não pode ser lido como `NOT_ACCESSED`.

---

## 8. Avisos

- **Não** forçar `STATUS_SUCCESS`/`0xD4494E49`; e não “consertar” o terminal
  mexendo no `mov`, no status ou no destino do salto.
- **Não** tratar `Z→N5` como invariante: compare destino, chamadas e
  `[FS_CONTRACT]`, não o caminho do gate.
- **Não** usar `LWK_FILE_PATH_LEGACY=1` como desculpa: o caminho real alcança
  `0xCC63E5`.
- **Não** tratar offsets públicos como verdade do binário alvo; use o PDB com
  identidade.
- **Não** promover `STATUS_PROCEDURE_NOT_FOUND = 0xC000007F`: `0x7F` é
  `STATUS_DISK_FULL`.

---

## 9. Artefatos e commits

```text
/tmp/opencode/audit2-1.5m.rktrace     run canônico (build final)
/tmp/opencode/audit2-1.5m.log
/tmp/opencode/audit2-env.json         snapshot (74 campos, 0 mismatches)
/tmp/opencode/audit2-nostep.log       referência sem single-step
/tmp/opencode/audit-1.5m.rktrace      build B (rota 0x170B710)
/tmp/opencode/base-1.25m.rktrace      build C (b02dfef em worktree)
/tmp/opencode/count-ignore.log        run completo: 13.617.952 passos
```

- `876e7a9` — pe/fs: auditoria de contrato; correção de
  `STATUS_PROCEDURE_NOT_FOUND`.
- `92b2a52` — FS NT e terminal observado (seção 12 da versão anterior).
- `b02dfef` — núcleo de FS NT, string span, CR/DR.

---

## 10. O KE nunca executa o resolver de exports (FATO, 2026-11-18)

Varredura do stream completo do Kernemul
(`/tmp/opencode/cmp/km-full.rva.bin`, 376.882.424 instruções, entradas u64)
contra os RVAs do caminho de resolução dinâmica:

| RVA | papel | ocorrências no KE |
|---|---|---:|
| `0x18AD30` | dispatch final | 1 (índice 376.821.508) |
| `0xD59863` (Z) | rejoin do split #1 | 2 (183.016.569; 376.357.550) |
| `0xD5A7F0` (N5) | split #2 | 2 (183.020.381; 376.361.362) |
| `0xCC63E5` | destino do N5 | 1 (183.020.382) |
| `0xAEB247` | desvio do LWK no N5 | 0 |
| `0x7C9DC` | **resolver de exports** | **0** |
| `0x7C900` | wrapper (tail, monta a string) | **0** |
| `0x7C99E` | chamada do wrapper ao resolver | **0** |
| `0x7CC9E` | `mov eax,0xC000007A` | **0** |
| `0x7CB18` / `0x7CC34` | laço de nomes / cálculo de comprimento | **0** |

O KE executa, na mesma vizinhança, 236 iterações de um bloco de 29 RVAs
(`0x7CDA0..0x7CE1A`) que é um **probe de cabeçalho PE**
(`cmp WORD PTR [rdx],0x5A4D`, checagem "MZ"), não o resolver.

**Terminal do KE**: `target_driver.sys returned, status=0xC0000022`
(STATUS_ACCESS_DENIED), de `/tmp/opencode/cmp/km-full.out`.  Ou seja: os dois
ambientes falham, mas com status **diferentes** — `0xC0000022` no KE e
`0xC000007A` no LWK.  O KE também mostra o mesmo comportamento de FS (mesmas
escritas de log e o `vgkbootstatus.dat` criado/escrito duas vezes), então o FS
não é o que separa os desfechos.

**Nome por nome**: o KE chama o thunk de `strcmp` do driver (`0x8E9C0`, IAT
`0xA3078`) **2.479 vezes**, sempre a partir do mesmo ponto do stream executado
(`0x10B182`), com pares do tipo
`strcmp('PsThreadType','RtlAddAccessFilterAce')` no log do Kernemul.  Esses
nomes não existem como string no arquivo do driver (estão cifrados) e não são
imports — a comparação é feita pelo driver em runtime.

`OBSERVAÇÃO` — `0x10B182` está numa região com **instruções sobrepostas**
(anti-disassembly): os RVAs do stream não coincidem com a decodificação linear
do arquivo (ex.: `0x10B187`, endereço de retorno observado, cai no meio do
encoding de `0x10B182`).  Portanto não se pode concluir a estrutura dessa
rotina só pela desmontagem linear; o que é fato é que o KE faz as comparações
por um caminho de código diferente do resolver `0x7C9DC`.

Consequência: o driver tem **pelo menos dois caminhos de resolução por nome**;
o KE usa o de `0x10B182` (2.479 `strcmp`), o LWK usa o de `0x7C9DC` (0 no KE).
A divergência é a *seleção* entre eles — feita pela camada de proteção — e não
o valor do status.

Consequência: o `0xC000007A` **não é um ponto onde o KE se desalinha** — o KE
não entra no caminho que o produz, em nenhuma das 376,9M instruções (incluindo
as ~61k posteriores ao dispatch).  A divergência é *anterior*: algum input de
ambiente faz o LWK selecionar a resolução dinâmica que o KE nunca faz.

### 10.1 Quem chama o `mov` (análise estática)

- O `mov` está no bloco de falha `0x7CC9D`, alcançado por **dois** desvios
  internos: `test rbx,rbx; je 0x7CC9D` (sem diretório/base) e
  `cmp edi,[rbx+0x18]; jge 0x7CC9D` (laço de nomes esgotado).
- O resolver `0x7C9DC` tem **um único chamador direto**: `0x7C99E`, dentro do
  wrapper que termina em `0x7C900` (monta a string, aceita sintaxe
  `#<ordinal>` — `cmp BYTE PTR [rbx],0x23` — e chama o resolver via
  `call r14` indireto).
- O wrapper **não tem referência estática**: nenhum `e8/e9`, nenhum `lea`
  rip-relativo e nenhum ponteiro absoluto para `0x7C900`/`0x7C9DC` no arquivo.
  Ele é alcançado pelo dispatch da camada de proteção, não por chamada direta —
  é por isso que "quem chama" não fecha estaticamente.
- O wrapper só chega ao resolver se o `call r14` (lookup de módulo) devolver
  não-nulo (`test rax,rax; je`).  Logo, no LWK o módulo foi encontrado e o
  **nome** não estava na tabela de exports que ele percorreu.

### 10.2 Contexto de virtualização

A camada `.riot1`/`.grfn1`, o hash de endereços no gate Z/N5 (§4) e o despacho
indireto do wrapper são compatíveis com a ofuscação por virtualização descrita
na literatura (RE//verse 2026 — taxonomia de ofuscador real com demonstração em
`vgk.sys`; `libgriffin`; Loki).  `HIPÓTESE`, não fato: ainda não identificamos
formalmente VPC, bytecode ou handlers.  O que é `FATO`: o caminho que produz
`0xC000007A` é código guest do driver e o KE nunca o executa.

### 10.3 Próximo passo (medível)

1. Stream completo do LWK (≈13,6M, sem ignore-pairs) e
   `lwk-tools/subsequence_align.py` contra `km-full.rva.bin` a partir do
   dispatch: a primeira sequência LWK-only que leva ao resolver `0x7C9DC` é a
   divergência a investigar.
2. Comparar a contagem do probe `0x7CDA0` (KE = 236) com a do LWK: se diferir,
   o input que muda a seleção está antes dele.
3. Só depois decidir se o símbolo ausente é dependência real do driver (caso
   issue #87) ou falha do nosso walk (diretório de exports ilegível no guest).
4. Usar o **terminal do KE (`0xC0000022`)** como critério de alinhamento, além
   do dispatch `0x18AD30`: o LWK teria de chegar ao mesmo status que o KE, e
   hoje chega a `0xC000007A` por um caminho que o KE nunca executa.

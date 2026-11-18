# LWK — Relatório de contrato ambiental (2026-11-17)

**Escopo:** estado atual do contrato de ambiente entregue ao `DriverEntry`, do
auditor V2, do split N2 e do bloqueio N5.  `0xC0000365`/`0xD4494E49` continuam
sendo o **terminal observado**, não um critério de sucesso.

Este arquivo substitui o índice antigo.  O índice anterior está preservado em
`/tmp/opencode/proxy-before-env-report.md` e no git
(`51c449f^:proxy.md`).

Classificação: `FATO` (medido), `OBSERVAÇÃO` (medido com limite),
`HIPÓTESE` (não provado), `BLOQUEIO` (impede o próximo passo).

---

## 0. Sumário executivo

1. `FATO` — N2 (`0x165933C`) explicado e corrigido:
   `DriverObject->DriverSection` era NULL no LWK e não-NULL no KE; o teste
   `0x16593F7` + `cmovne 0x165945C` escolhia `0xD59863` no LWK e `0x30046F` no
   KE.  Com o campo preenchido, o LWK executa o estágio do KE e rejunta em
   `0xD59863`.
2. `FATO` — o P2 foi isolado por A/B: preencher `DllBase`, `EntryPoint`,
   `SizeOfImage`, self-links, `DriverName` e `DriverInit` **passa** em 1,5M;
   `BaseDllName` (e `short`) **passa**; o `FullDllName` completo
   (`\SystemRoot\System32\drivers\vgk.sys`) **crasha** em `0x9F6D2` no
   large-copy do caller `0x189A55`.  O arena guest funciona (`DriverName` é um
   buffer guest); o defeito é o **caminho completo/stack slot** do
   loader-entry, não o campo em si.
3. `FATO` — o auditor V2 usa o catálogo de 21 estruturas e três perfis
   (`win10_22h2_x64`, `win11_24h2_x64`, `win11_25h2_x64`), reporta **toda
   leitura** de ambiente e transforma ponteiro não nulo para objeto zerado em
   mismatch com os campos obrigatórios nomeados.
4. `FATO` — o snapshot real `pre_driver_entry` agora fecha com **1 mismatch**:
   `KLDR.FullDllName`.  `DllBase`, `EntryPoint`, `SizeOfImage`, `LoadCount`,
   `KLDR.BaseDllName`, `DriverExtension->DriverObject`, `DriverName` e
   `DriverInit` casam.
5. `OBSERVAÇÃO` — N5 (`0xD5A7F0`: LWK `0xAEB247` vs KE `0xCC63E5`) continua.
   O scan de 137k instruções compartilhadas até o N5 **não encontrou leitura de
   `DRIVER_OBJECT`/`KLDR`/`DRIVER_EXTENSION`**; a diferença deve vir do estado
   produzido no estágio N2 (nomes/pool/mixer) ou de um contexto copiado para a
   pilha, não de um campo lido diretamente no trecho compartilhado.
6. `FATO` — a cadeia N2 continua verde no run de 1,5M
   (`0x165933C -> 0x30046F -> 0xD59863`), `crashed=0`; N5 e N7 não mudaram com
   o P2 parcial.
7. `BLOQUEIO` — os dois nomes da LDR crasham; o decode de nome do loader e o
   arena `0x700000...` precisam ser modelados antes de reativar esse contrato.
8. `BLOQUEIO` — não há snapshot por fase do Kernemul; o diff usa o fixture KE e
   o dump `[KCHUNK_STEP]`, não um snapshot real `N2_entry`/`N5_entry`.
9. `BLOQUEIO` — os layouts são públicos (Win10/11), não extraídos do PDB do
   `ntoskrnl.exe` alvo; build desconhecido não pode herdar offsets.
10. `FATO` — SMC global negativo no prefixo executado do Kernemul
    (376.882.424 instruções, `mismatches=0`); o LWK só diverge em 6 janelas do
    breakpoint `CANDIDATE_READ_RVA = 0x2E7E50A`.

---

## 1. Artefatos canônicos

| item | caminho |
|---|---|
| harness | `build-opt/test_target_driver_entry_experimental` |
| captura LWK | `out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace` (4.804.644 records) |
| stream KE | `/tmp/opencode/cmp/km-full.rva.bin` (376.882.424 RVAs) |
| dump KE por passo | `/tmp/opencode/cmp/ke-dump2.out` (900k linhas, 182.4M..183.3M) |
| flow digest KE | `/tmp/opencode/cmp/km-full.kchunk` (92.013 chunks) |
| schema V2 | `lwk-tools/windows_env_schema.json` (21 objetos, 3 perfis) |
| seed/plano | `lwk-tools/windows_env_schema_v2_seed.json`, `lwk-tools/lwk_env_contract_patch_plan.md` |
| auditor | `lwk-tools/env_contract_audit.py` |
| snapshot LWK final | `/tmp/opencode/lwk-env3.json` |
| run final (DriverName/DriverInit) | `/tmp/opencode/ldr5-1.5m.rktrace` / `.log` |
| run P2 mínimo | `/tmp/opencode/ldr3-1.5m.rktrace` / `.log` |
| run N2 + back-pointer | `/tmp/opencode/ldr2-1.5m.rktrace` / `.log` |
| run crash dos nomes | `/tmp/opencode/ldr-1.5m.rktrace` / `.log` |

Build/perfil padrão:

```text
GS_VARIANT=windows_minimal
LWK_ADDRESS_MODE=hybrid
LWK_NT_MODE=image
```

---

## 2. N2 — causa e correção

### 2.1 Cadeia (FATO)

Dump KE por passo, janela `182.4M..183.3M`:

```text
0x1658A28  mov rcx,[rsp+rcx+0x4A0]     ; rcx = DriverObject
0x1658A38  lea r8,[rcx+r8]             ; &DriverObject->DriverSection (+0x28)
0x16593E1  mov rax,[rsp+0x128]
0x16593E9  mov r8,[rax]                ; r8 = DriverSection
0x16593F7  test r8,r8                  ; ZF = (DriverSection == 0)
0x165940C  sete r14b
0x1659448  test r13b,r14b              ; r13b = [rsp+0x90] = 1
0x165945C  cmovne rdx,[rsp+0x268]
0x1659465  mov [rsp+0x280],rdx
```

| lado | `DriverObject` | `[+0x28]` | ZF | teste | `rdx` |
|---|---|---|---:|---:|---|
| KE | `0xFFFFF80004CC4038` | `0xFFFFF80004CC2000` | 0 | 1 | `0x14030046F` |
| LWK antes | `0xFFFF900000002000` | `0x0` | 1 | 0 | `0x140D59863` |
| LWK depois | `0xFFFF900000002000` | `0xFFFF900000001000` | 0 | 1 | `0x14030046F` |

`FATO` — o handler é gravado como VA da base preferida e recebe o delta em
`0x1659417` (`add r8,r12`): KE `r12 = 0xFFFFF7FEC19D2000`, LWK `0`.  O delta
não é a causa da seleção; o teste de `DriverSection` é.

### 2.2 Correção e validação

O harness chamava `dispatch_initialize(&driver)` (zera) e nunca setava
`DriverSection`.  O runtime já tinha `lwk_driver_entry_build_guest_objects` e
`lwk_driver_entry_link_driver_object`; o harness passou a usá-los.

Run `ldr5-1.5m` (DriverSection + LDR parcial + DriverName + DriverInit):

```text
[ENTRY_LOADER_PROFILE] section=0xFFFF900000001000 extension=0xFFFF900000001100
0x165933C -> 0x30046F -> 0x18695D2
0xD59863 rejoin idx 683.936
0xAEB247 N5 idx 687.749
0xCC63E5 N7 idx 762.747
driver_status=0xC0000365  crashed=0  steps=1.499.671
```

Alinhamento por subsequência: rejoin Z no cursor KE `183.016.569` (+606.060
nativo).  O no-step termina `crashed=0`, `leaks=0`.

---

## 3. Auditor V2

### 3.1 Schema versionado (FATO)

`lwk-tools/windows_env_schema.json` = catálogo de 21 estruturas + perfis:

| estrutura | Win10 22H2 | Win11 24H2 | Win11 25H2 |
|---|---:|---:|---:|
| `DRIVER_OBJECT` | 0x150 | 0x150 (PDB) | 0x150 (PDB) |
| `DRIVER_EXTENSION` | 0x28 | 0x58 | 0x28 |
| `KLDR_DATA_TABLE_ENTRY` | 0xA0 | 0xA0 | 0xA0 |
| `KUSER_SHARED_DATA` | 0x720 | 0xA80 | 0xA80 |
| `KPCR` | 0x178 | 0x178 | confirmar PDB |

Correções aplicadas:

- `KLDR` com `SectionPointer +0x70`, `CheckSum +0x78`, `CoverageSection +0x80`,
  `LoadedImports +0x88`, `SizeOfImageNotRounded +0x98`, `TimeDateStamp +0x9C`.
- `DRIVER_EXTENSION` Win10/25H2 `0x28` (`Count +0x10`, `ServiceKeyName +0x18`);
  Win11 24H2 `0x58` com os seis ponteiros extras.  Perfis não se herdam.
- `KPCR.Irql +0x50` (real) e `KPCR_MODEL.Irql +0x24` (harness) separados, com
  overlap declarado.
- `KUSER` `KSYSTEM_TIME` de 12 bytes; `TickCount`/`TickCountQuad` com
  `overlay_group` declarado.
- `validate-schema` rejeita overlap sem `overlaps`/`alias`/`overlay_group`.

```text
schema-ok profile=win10_22h2_x64 objects=21
schema-ok profile=win11_24h2_x64 objects=21
schema-ok profile=win11_25h2_x64 objects=21
```

### 3.2 Scan: todas as leituras (FATO)

O default imprime cada `[ENV_READ]`, com ou sem cadeia de controle:

```text
[ENV_READ] seq=182541240 rva=0x16593E9 DRIVER_OBJECT.DriverSection width=8 value=0xFFFFF80004CC2000
  test ... sink 0x165933C jmp (indirect)
  causal=unproven (candidate)
[ENV_READ_SUMMARY] environment_reads=1 control_candidates=1
```

Sem cadeia:

```text
[ENV_READ] seq=... KUSER_SHARED_DATA.NtSystemRoot width=4 value=<not_a_direct_load>
  control=none
```

`--no-control` desliga a anotação.  `field_path` não atravessa ponteiro;
GS/FS, access attributes, RMW e `cmp [mem],imm` são suportados; valor só é
inventado para carga direta.

### 3.3 Diff: objeto zerado e campos (FATO)

```text
[ENV_CONTRACT] KLDR_DATA_TABLE_ENTRY
  !! +0x00 *           ZEROED_REQUIRED_OBJECT      LWK=zero-filled  KE=content present
  !! +0x30 DllBase     REQUIRED_FIELD_UNINITIALIZED LWK=NULL  KE=0xFFFFF800019D2000
  !! +0x38 EntryPoint  REQUIRED_FIELD_UNINITIALIZED LWK=NULL  KE=0xFFFFF8000469013C
  !! +0x40 SizeOfImage REQUIRED_FIELD_UNINITIALIZED LWK=NULL  KE=0x32EE000
  !! +0x48 FullDllName REQUIRED_FIELD_UNINITIALIZED LWK=NULL  KE='\SystemRoot\System32\drivers\vgk.sys'
  !! +0x58 BaseDllName REQUIRED_FIELD_UNINITIALIZED LWK=NULL  KE='vgk.sys'
```

`MajorFunction[0..27]` elemento a elemento; `UNICODE_STRING` por texto;
`LIST_ENTRY` por links; `KSYSTEM_TIME` por LowPart/High1Time; voláteis como
`VOLATILE_DIFFERENT`; `DriverExtension->DriverObject` casa por identidade
lógica.

### 3.4 Snapshot real do LWK (FATO)

```text
LWK_ENV_SNAPSHOT=/tmp/opencode/lwk-env3.json \
  ./build-opt/test_target_driver_entry_experimental
[ENV_SNAPSHOT] wrote /tmp/opencode/lwk-env3.json
```

Diff real, após P2 parcial + DriverName + DriverInit:

```text
[ENV_CONTRACT_SUMMARY] fields=67 mismatches=1
[ENV_MISMATCH] KLDR_DATA_TABLE_ENTRY.FullDllName DIFFERENT LWK='' KE='\SystemRoot\System32\drivers\vgk.sys'
```

`DllBase`, `EntryPoint`, `SizeOfImage`, `LoadCount`,
`DriverExtension->DriverObject`, `DriverName` e `DriverInit` casam.

### 3.5 Contratos genéricos de runtime (Patches 1–6)

Implementados em `docs/guest_translation_contract.md`:

- **`lwk_translate_status_t`** em `guest_ptr_result_t` (`status` append):
  `OK`, `UNMAPPED`, `OUT_OF_BOUNDS`, `PERMISSION_DENIED`,
  `ADDRESS_CLASS_MISMATCH`, `OVERFLOW`, `INTERNAL_ERROR`.  O tradutor checa
  overflow, offset/intervalo e permissão antes de traduzir; `fail_reason`
  continua só para log.
- **`LWK_GUEST_UNICODE_STRING64`** (16 bytes, Buffer guest em +0x8) com
  `lwk_guest_unicode_string_build/validate`: buffer guest, terminador
  opcional, `Length <= MaximumLength`, `Length` par, Buffer nulo com Length>0
  rejeitado, string vazia válida.
- **Regiões:** teste de geração diferente na reutilização de `guest_base` e
  rejeição de registro com overflow de `base+size`.
- Novo teste `tests/test_guest_translation_contract.c` (CTest
  `guest_translation_contract`) cobre os três patches; o run de 1,5M continua
  `crashed=0` e N2/N5 inalterados.
- **Patch 4:** `lwk_snapshot_capture()` genérico (`runtime_snapshot.h/.c`):
  regiões por `generation`, JSON com `capture.complete`/`consistent`/
  `unknown[]`, conteúdo copiado com verificação de geração e `rename` atômico.
  Teste `tests/test_runtime_snapshot.c` (CTest `runtime_snapshot`).
- **Patch 5:** auditor com `coverage` (OBSERVED/NOT_OBSERVED/CAPTURE_GAP/
  UNKNOWN_REGION) separada de `comparison` (EQUAL/DIFFERENT/
  VOLATILE_DIFFERENT/UNKNOWN/NOT_COMPARABLE), `compare_value()` recursivo e
  `[ENV_COVERAGE]` com `modeled/observed/compared/equal/different/unknown/
  capture_gap`.  Saída atual do snapshot real: `modeled=39 observed=24
  compared=24 equal=22 different=2 unknown=15`.
- **Patch 6:** `target`/`binary_identity`/`layout_status`/`provenance` no
  schema; `validate-schema --identity`/`--require-identity`; `pdb_identity.py`
  extrai SHA-256/TimeDateStamp/RSDS GUID+Age (`target_driver.sys`:
  `04a449c0...c28dc188`, GUID `CA05EB3C-BFE5-47D0-90F3-68E2D95C03D0`, age 1).
  A extração de tipos do PDB (DIA/WinDbg) continua externa.

---

## 4. P2 — A/B do conteúdo da LDR (FATO)

| variante (`LWK_LDR_NAMES`) | resultado |
|---|---|
| só ponteiros + self-links (`DllBase`, `EntryPoint`, `SizeOfImage`, `LoadCount`) | **passa** 1,5M, C365, `crashed=0`; N2/N5 inalterados |
| + `DriverName` (buffer guest `\Driver\vgk`) | **passa** 1,5M |
| + `DriverInit` (`image.guest_entry_point`) | **passa** 1,5M |
| + `BaseDllName` = `vgk.sys` (`base`/`base_only`) | **passa** 720k; default atual |
| + `FullDllName` = `vgk.sys` (`short`) | **passa** 720k |
| + `FullDllName` = `\SystemRoot\...\vgk.sys` (`full`/`both`) | **crasha** em `0x9F6D2` (697.640) |

Crash:

```text
crash: signal=11 rip=0x14009F6D2 fault=0xFFFF9FAA36B98150
rsi/r12 = 0x142CBE13C (entry)   rcx = 0x700000017320
rdx = 0xFFFF1FFFFE9E30           rbx/r14 = 0xFFFFF80004CC4038
```

`FATO` — no mesmo ponto (`0x189AE1`) o KE copia 92 bytes (`r8=0x5C`) de
`0xFFFFF80004CC1000` (seção/pool) para `0xFFFFF80004CDE2E0`; o LWK copia 72
bytes (`r8=0x48`) do `FullDllName` (`0xFFFF900000001150`) para
`0x700000017320`.  O `0x48` é exatamente `Length` do path completo.  O
large-copy do `memmove` (`0x9F640`) corrompe/usa um slot de comprimento que no
KE aponta para a seção; com path curto (`short`) o large-copy não é usado e
passa.  `DriverName` prova que um buffer guest funciona; o bloqueio é o
**slot/frame do path completo** no caller `0x189A55`, não o arena.

---

## 5. N5 — estado (OBSERVAÇÃO)

- LWK: `0xD5A7F0` idx 687.748, `rax = 0x140AEB247`; KE: seq 183.158.229,
  `rax = 0xFFFFF800026983E5` (RVA `0xCC63E5`).
- Scan do trecho compartilhado `183.020.382..183.158.230`:
  `environment_reads=0`.
- Scan dos 8k imediatamente antes do N5: 0 leituras de
  `DRIVER_OBJECT`/`KLDR`/`DRIVER_EXTENSION`.
- `HIPÓTESE`: o N5 consome o **estado produzido no estágio N2** (nomes/pool/
  mixer) ou um contexto copiado para a pilha, não um campo lido no trecho
  compartilhado.  O próximo teste é reativar os nomes da LDR (ou corrigir o
  decode/arena) e ver se o N5 muda.

---

## 6. SMC e contagens (FATO)

- `flow_check` no prefixo KE: 376.882.424 instruções, 92.013 chunks,
  `mismatches=0`.  Controle positivo: 1 byte alterado em `0x165933C` ->
  exatamente 1 chunk falha.
- Checagem literal LWK: 4.804.644 records vs imagem carregada -> 6 mismatches,
  todos em `0x2E7E4FE..0x2E7E50A`, causados pelo breakpoint `0xCC` em
  `CANDIDATE_READ_RVA = 0x2E7E50A`; nenhum byte inexplicado.
- N4: 3.813 instruções idênticas (`25.458..29.270`).
- N3: 610.556 = 610.432 `.grfn1` + 88 `.text` + 36 `.stub0`; 47.459 RVAs
  distintos (47.460 incluindo o rejoin).
- N6: `9.631 = 2.759 + 6.872`; o “epílogo” de 3.519 é a 11ª passagem parcial
  (`tail == body[:3519]`).

---

## 7. Bloqueios

1. **`FullDllName` completo.**  `BaseDllName`/`short` passam; o path completo
   crasha no large-copy do `memmove` (`0x9F6D2`).  No KE o mesmo ponto copia 92
   bytes de uma seção (`0x4CC1000`); no LWK copia os 72 bytes do path.  O
   bloqueio é o slot/frame do caller `0x189A55` (comprimento/fonte), não o
   campo `UNICODE_STRING` nem o arena.
2. **N5.**  Sem leitura de objeto no trecho compartilhado; o estado do estágio
   N2 (nomes/pool/mixer) é o suspeito.  Depende do item 1.
3. **Snapshot KE por fase.**  Só existe o dump contínuo de 900k e o
   `km-full.rva.bin`; faltam `pre_driver_entry`, `N2_entry`, `N2_rejoin`,
   `N5_entry`, `N5_rejoin` com `run_id`/`phase`.
4. **PDB alvo.**  Layouts públicos; o PDB do `ntoskrnl.exe` modelado
   (GUID+Age) ainda não gera o schema.  Build desconhecido não pode herdar
   offsets.
5. **Cobertura/UNKNOWN.**  O scan reporta toda leitura **reconhecida**;
   leituras fora de regiões modeladas ainda não viram `UNKNOWN_OBJECT_READ` com
   bytes/callsite.  O inventário `observed/modeled/unknown` não é emitido.
6. **Blind spots de ignore-pair.**  O LWK não traça as regiões TF-off; capture
   parcial não pode ser lido como `NOT_ACCESSED`.
7. **Diff genérico.**  Structs/unions aninhados além de `UNICODE_STRING`,
   `LIST_ENTRY` e `KSYSTEM_TIME` ainda são `UNKNOWN`; falta o comparador
   recursivo do catálogo completo.
8. **KUSER/KPCR no snapshot LWK.**  O snapshot cobre
   `DRIVER_OBJECT`/`KLDR`/`DRIVER_EXTENSION`; `KUSER`/`KPCR`/`KPRCB` ainda não
   são exportados.

---

## 8. O que implementar no LWK

Ordem por retorno:

1. **`FullDllName` completo (P2).**  Modelar o slot/frame do caller
   `0x189A55` (92 bytes da seção no KE vs 72 do path no LWK) e a fonte
   seção/pool; `BaseDllName`/`short` já passam.  Sem isso, o N5 fica sem o
   estado do estágio N2.
2. **`RegistryPath` (feito).**  O harness usava `...\Services\TargetDriver`;
   agora usa `...\Services\vgk`, como o runtime/KE.  A/B de 1,5M verde
   (`ldr6`): `crashed=0`, N2/N5 inalterados.  Falta apenas o snapshot desse
   objeto para o diff (não incluído no `LWK_ENV_SNAPSHOT`).
3. **KPRCB/thread graph.**  `KPRCB.CurrentThread +0x08`, `KTHREAD`/`ETHREAD`/
   `EPROCESS`, GS base por CPU.  O harness usa o perfil mínimo; o runtime já
   tem `kernel_execution_context`.
4. **`PsLoadedModuleList`/links.**  Ligar a `KLDR` à lista real de módulos e
   validar `Flink/Blink` com `CONTAINING_RECORD`.
5. **Snapshot KE por fase.**  Exportar raízes/campos vivos em
   `pre_driver_entry`, `N2_entry`, `N2_rejoin`, `N5_entry`, `N5_rejoin` com o
   mesmo `run_id`/`phase`.
6. **PDB → schema.**  Identificar `ntoskrnl.exe` (hash, timestamp, RSDS
   GUID+Age) e gerar offsets privados; anotar o LWK por cima.  Sem PDB,
   `layout_status=partial_known_offsets`.
7. **Diff recursivo/cobertura.**  Structs/unions genéricos,
   `UNKNOWN_OBJECT_READ` com bytes/callsite, contadores
   `observed/modeled/unknown`.
8. **KUSER/KPCR no snapshot.**  Exportar `KUSER`/`KPCR`/`KPRCB` e comparar
   formato/coerência de tempo, não igualdade byte a byte.

---

## 9. Reprodução

Auditor:

```text
lwk-tools/env_contract_audit.py validate-schema \
  --schema lwk-tools/windows_env_schema.json --profile win10_22h2_x64

lwk-tools/env_contract_audit.py diff \
  --schema lwk-tools/windows_env_schema.json \
  --lwk /tmp/opencode/lwk-env3.json \
  --ke lwk-tools/tests/fixtures/env_n2_ke.json

lwk-tools/env_contract_audit.py scan \
  --schema lwk-tools/windows_env_schema.json \
  --objects lwk-tools/tests/fixtures/env_n2_ke.json \
  --ke-dump /tmp/opencode/cmp/ke-dump2.out \
  --start-seq 182540900 --end-seq 182544000 --window 3000
```

Run N2/P2 (1,5M):

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=1500000 \
LWK_TRACE_IGNORE_PAIRS=0x142D3A8FB:0x142D3A900,0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D75 \
LWK_RKTRACE=/tmp/opencode/ldr5-1.5m.rktrace \
./build-opt/test_target_driver_entry_experimental
```

Snapshot LWK:

```text
... LWK_TRACE_MAX_STEPS=1000 \
LWK_ENV_SNAPSHOT=/tmp/opencode/lwk-env3.json \
./build-opt/test_target_driver_entry_experimental
```

Testes do auditor:

```text
/root/.pyenv/versions/3.10.14/bin/python3.10 -m pytest -q \
  lwk-tools/tests/test_env_contract_audit.py
```

---

## 10. Testes e commits

- 23 testes do auditor passando: `validate-schema` dos 3 perfis, `KLDR` 0xA0,
  `KPCR.Irql +0x50`, overlay do `TickCount`, all-read, campos obrigatórios do
  objeto zerado, arrays/strings, GS/FS, access attributes.
- `test_windows_driver_entry_contract`, `test_address_space_registry`,
  `test_guest_translation_contract` e `test_runtime_snapshot` passam.
- `test_pdb_identity` confere SHA/RSDS do PE alvo.
- Submódulo `lwk-tools`: `f91b8e7` (schema/perfis/all-read), `f3f1b21`
  (campos obrigatórios), `847db23`/`e2d0084` (docs).
- Raiz: `51c449f` (LDR parcial/DriverName/DriverInit), `b0a20be`
  (back-pointer/snapshot), `847db23`/`e2d0084` (docs).

---

## 11. Avisos

- **Não forçar** `STATUS_SUCCESS`/`0xD4494E49`; o terminal é observado.
- **Não** reintroduzir os nomes da LDR sem resolver o decode/arena; o crash é
  determinístico em `0x9F6D2`.
- **Não** tratar os offsets públicos como verdade do binário alvo; use o PDB.
- **Não** comparar timestamps voláteis byte a byte; `KSYSTEM_TIME` volátil é
  `VOLATILE_DIFFERENT`.
- **Não** ler capture LWK parcial como `NOT_ACCESSED`; ignore-pairs são blind
  spots.
- **Não** usar `KPCR_MODEL` como se fosse o `KPCR` real; são tipos separados.
- **Não** preencher `DriverUnload`/`MajorFunction[]` com endereços artificiais;
  são campos do driver/I/O manager, não do loader.

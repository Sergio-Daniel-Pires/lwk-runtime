# LWK — Relatório de contrato ambiental (2026-11-18)

**Escopo:** estado atual do contrato de ambiente entregue ao `DriverEntry`, do
auditor V2, do split N2 e do bloqueio N5.  O **terminal é observado**, não um
critério de sucesso: antes `0xC0000365`/`0xD4494E49`, depois do FS NT
`0xC000007A` (STATUS_PROCEDURE_NOT_FOUND); ver §12.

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
2. `FATO` — o crash do `FullDllName` **não era estado do guest**: o
   `emulate_guest_memory_fault()` do harness não decodificava cargas SSE
   (`movups`), que é o caminho large-copy do `memmove` da CRT (`0x9F640`) para
   `Length > 0x20`.  O fault `0xFFFF9FAA36B98150` é exatamente
   `src + (host_dst - dst)` — a tradução do source com a base da região de
   destino.  Com o decodificador `guest_memory_operand`, `full`/`both` passam
   (`[SSE_MEMORY_EMULATIONS] count=1569` no run de 1,5M com o FS NT).
3. `FATO` — `FullDllName` completo muda um branch **real** em `0x186E691`
   (683.936): `base_only` vai para `0xD59863`; `both` segue a rota de
   1.215.177.  O KE tem o nome completo; `both` é o default fiel.
4. `FATO` — o auditor V2 usa o catálogo de 23 estruturas (agora com `EPROCESS`
   e `PS_LOADED_MODULE_LIST`) e três perfis; reporta toda leitura de ambiente,
   separa `coverage` de `comparison` e trata objeto opcional capturado em um
   lado como `CAPTURE_GAP`, não mismatch.
5. `FATO` — o snapshot real `pre_driver_entry` fecha com **0 mismatches**
   (74 campos; `modeled=46 observed=24 compared=24 equal=24 different=0`).
   Inclui `KUSER_SHARED_DATA`, `KPCR`, `KPRCB`, `KTHREAD`, `ETHREAD`,
   `EPROCESS` e `PS_LOADED_MODULE_LIST`.
6. `FATO` — N5 **resolvido**: `0xD5A7F0` idx 1.218.989 → `0xCC63E5`
   (idêntico ao KE).  `0xAEB247` não ocorre mais em 1,5M.
7. `FATO` — cadeia canônica: N2 `0x165933C → 0x30046F` (679.439), Z
   `0xD59863` (1.215.177), N5 → `0xCC63E5` (1.218.990), `crashed=0`,
   `driver_status=0xC000007A` (STATUS_PROCEDURE_NOT_FOUND), 1.499.697 passos.
8. `FATO` — o FS foi substituído por um núcleo NT (`fs_core`) com 6
   disposições, share/access, offset/EOF, query e lifetime.  O caminho real é o
   default (`LWK_FILE_PATH_LEGACY=0`); com ele o run reproduz Z→N5 e
   `0xCC63E5`.  O desvio `0x170B710` era artefato do modelo antigo.
9. `FATO` — `PsLoadedModuleList` real com `Flink/Blink` bidirecionais
   (`modules=2`) e grafo `KPCR→KPRCB→CurrentThread→KTHREAD→EPROCESS`
   (`current_thread=ok`), reutilizando o construtor existente.
10. `FATO` — SMC global negativo no prefixo Kernemul (376.882.424 instruções,
    `mismatches=0`); o LWK só diverge em 6 janelas do breakpoint
    `CANDIDATE_READ_RVA = 0x2E7E50A`.
11. `FATO` — primitivas genéricas novas, cada uma com teste: decode de operando
    de memória (GPR/SSE/EA), cópia guest↔guest com status tipado,
    `LIST_ENTRY`, lifetime do loader, FS com backing de imagem, PDB MSF/TPI e
    fases do KE.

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

`OBSERVAÇÃO` — este é o run **histórico** `ldr5-1.5m` (LDR parcial).  O run
atual, com `both` e o FS NT, está em §5/§12: N5 → `0xCC63E5`, terminal
`0xC000007A`.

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

## 4. P2 — `FullDllName`, SSE, FS e o branch `0x186E691` (FATO)

| variante (`LWK_LDR_NAMES`) | resultado |
|---|---|
| ponteiros + self-links | **passa** 1,5M |
| + `DriverName` / `DriverInit` | **passa** 1,5M |
| + `BaseDllName` = `vgk.sys` | **passa** 1,5M |
| + `FullDllName` completo (`both`, default) | **passa** 1,5M |

Crash anterior (explicado): `rip=0x14009F6D2`, `movups xmm0,[rcx+rdx]` com
`rcx=0x700000017320`, `rdx=0xFFFF1FFFFE9E30`, `r8=0x48`:

```text
src = 0xFFFF900000001150
delta(host) da região de destino = 0xFAA36B97000
si_addr = src + delta = 0xFFFF9FAA36B98150   (observado)
```

O emulador não conhecia `0F 10` (carga SSE) e devolvia 0.  O decodificador
`guest_memory_operand` cobre a família e o run reporta até
`[SSE_MEMORY_EMULATIONS] count=1569`.

Com `both`, a rota é a do KE:

```text
683.935 0x186E691
683.936 0x12901C8 (rota de 1.215.177)
```

### 4.1 FS NT e o caminho real

O caminho agora é lido por `UNICODE_STRING.Length` e resolvido pelo namespace
NT declarado.  O driver cria `...\Logs\` (diretório), escreve o log
(40/190/172/86 bytes) e cria/escreve `\??\C:\Windows\vgkbootstatus.dat`.
Com esse modelo, a rota Z→N5 é idêntica à do KE; `LWK_FILE_PATH_LEGACY=1` fica
apenas como regressão histórica.

Dois gaps do harness apareceram nesse caminho e foram corrigidos:

1. o formatador wide substituía strings guest pequenas por `<bad-str>`
   (`runtime_guest_wstring_span` usa a extensão real da região);
2. o packer executa `mov rax,cr0` (`rip=0x140127941`), privilegiado em ring 3;
   `privileged_register` decodifica `0F 20/21/22/23` e o handler aplica sobre
   CR0/CR3/CR4 modelados (`[PRIV_REG_EMULATIONS] count=1`).

---

## 5. N5 — resolvido (FATO)

```text
LWK (both, 1,5M)  N5 0xD5A7F0 @ 1.218.989 -> 0xCC63E5
LWK (base_only)   N5 0xD5A7F0 @   687.748 -> 0xAEB247   (rota não-fiel)
KE                N5 0xD5A7F0 @ 183.158.229 -> 0xCC63E5
```

O `0xAEB247` não ocorre no run fiel.  A causa era o conteúdo da LDR: o branch
`0x186E691` seleciona a rota do estágio N2 a partir do nome completo.  Não foi
preciso alterar o gate nem injetar destino.

`OBSERVAÇÃO` — o scan do trecho compartilhado até N5 continua com 0 leituras de
`DRIVER_OBJECT`/`KLDR`/`DRIVER_EXTENSION`; o efeito vem do estado/rota, não de
um campo lido no gate.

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

1. **Terminal observado mudou com o FS.**  Com o FS NT, o run de 1,5M termina
   em `driver_status=0xC000007A` (STATUS_PROCEDURE_NOT_FOUND), `crashed=0`,
   1.499.697 passos, N5 → `0xCC63E5`.  É um resultado observado; a causa
   (provável resolução de import/procedimento) ainda não foi isolada.
2. **Snapshot KE por fase com memória.**  O dump `[KCHUNK_STEP]` só tem
   registradores; `ke_phase_snapshot.py` declara `registers_only` e
   `complete=false`.
3. **PDB alvo.**  `pdb_types.py` (MSF+TPI) e `--pdb-types` existem, mas o PDB do
   binário alvo não está disponível; o schema segue `partial_known_offsets`.
4. **IRP/MDL/ECP/oplock/reparse.**  Fora do escopo do FS síncrono; não
   implementados de propósito.
5. **Blind spots de ignore-pair.**  Capture parcial não pode ser lido como
   `NOT_ACCESSED`.

---

## 8. Implementado nesta rodada

1. **`FullDllName`/SSE.**  Decodificador de operando de memória com SSE
   (`0F 10/28/6F/7F`, `movsd`, `movss`), usado pelo emulador de fault.
2. **Cópia genérica.**  `lwk_guest_memmove` com status tipado
   (`SOURCE_*`, `DEST_*`, `LENGTH_OVERFLOW`), 72/92/128 + overlap.
3. **Loader.**  `both` default; lifetime dos buffers; validação de
   `UNICODE_STRING` completa (`test_loader_objects`).
4. **`PsLoadedModuleList`.**  `lwk_list_*` + `lwk_driver_entry_build_module_list`;
   3 módulos sintéticos no teste, 2 reais no harness.
5. **KPRCB/thread graph.**  `lwk_kernel_execution_context_attach()` na KPCR do
   harness; `KTHREAD`/`ETHREAD`/`EPROCESS` no snapshot.
6. **Snapshot.**  `KUSER_SHARED_DATA`/`KPCR`/`KPRCB`/`KTHREAD`/`ETHREAD`/
   `EPROCESS`/`PS_LOADED_MODULE_LIST`; diff 0 mismatches.
7. **FS NT.**  `fs_core` com node/open/handle, 6 disposições, share,
   access, offset/EOF, query e lifetime; backend de memória e imagem RO;
   caminho real por default; pre-seed e backing de imagem opt-in; `LEGACY=1`
   só como regressão histórica.
8. **Harness.**  `runtime_guest_wstring_span` (fim do `<bad-str>`) e
   `privileged_register` (CR/DR) com testes.
8. **PDB.**  `pdb_types.py` (MSF 7.0 + TPI) e `--pdb-types` com
   `layout_status=pdb_documented` exigindo identidade.
9. **Fases do KE.**  `ke_phase_snapshot.py` (`entry` ausente vira `unknown[]`).
10. **Cobertura.**  `[ENV_UNKNOWN_READ]` + `[ENV_SCAN_COVERAGE]`.

### 8.1 Próximo passo

1. Evidência de qual resultado de arquivo o driver consome em `0x186E691`
   (status/`Information`/bytes) para decidir o modelo de FS canônico.
2. PDB alvo + identidade.
3. Dump de memória do KE por fase.

---

## 9. Reprodução

Auditor:

```text
lwk-tools/env_contract_audit.py validate-schema \
  --schema lwk-tools/windows_env_schema.json --profile win10_22h2_x64

lwk-tools/env_contract_audit.py diff \
  --schema lwk-tools/windows_env_schema.json \
  --lwk /tmp/opencode/canon-legacy-env.json \
  --ke lwk-tools/tests/fixtures/env_n2_ke.json

lwk-tools/env_contract_audit.py scan \
  --schema lwk-tools/windows_env_schema.json \
  --objects lwk-tools/tests/fixtures/env_n2_ke.json \
  --ke-dump /tmp/opencode/cmp/ke-dump2.out \
  --start-seq 182540900 --end-seq 182544000 --window 3000
```

Run canônico (1,5M; `both`, FS no modelo de comparação):

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=1500000 \
LWK_TRACE_IGNORE_PAIRS=0x142D3A8FB:0x142D3A900,0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D75 \
LWK_RKTRACE=/tmp/opencode/fs-final-1.5m.rktrace \
LWK_ENV_SNAPSHOT=/tmp/opencode/fs-final-env.json \
./build-opt/test_target_driver_entry_experimental
```

Variantes de FS (A/B):

```text
LWK_FILE_PATH_LEGACY=1              # rota Z -> N5 -> 0xCC63E5 (KE)
(nada)                             # caminho real -> 0x170B710 -> 0xCC63E5
LWK_FILE_IMAGE_BACKING=1           # backing das imagens carregadas
LWK_FILE_BOOTSTATUS_PRESEED=1      # assinatura 'pvpv'
```

Fases do KE:

```text
lwk-tools/ke_phase_snapshot.py --dump /tmp/opencode/cmp/ke-dump2.out \
  --default-phases --out /tmp/opencode/ke-phases.json
```

Testes:

```text
ctest --test-dir build-opt --output-on-failure \
  -R "guest_memory_operand|guest_copy|list_entry|loader_objects|file_image|runtime_snapshot|guest_translation_contract|address_space_registry"
/root/.pyenv/versions/3.10.14/bin/python3.10 -m pytest -q \
  lwk-tools/tests/test_env_contract_audit.py lwk-tools/tests/test_pdb_identity.py \
  lwk-tools/tests/test_pdb_types.py lwk-tools/tests/test_ke_phase_snapshot.py
```

---

## 10. Testes e commits

- CTest: `address_space_registry`, `guest_translation_contract`,
  `runtime_snapshot`, `guest_memory_operand`, `guest_copy`, `list_entry`,
  `loader_objects`, `file_image`, `file_names`, `fs_core`, `file_api`,
  `crt_strings`, `privileged_register` — todos passam (31 no total).
- `test_windows_driver_entry_contract`: PASS.
- Python: 25 testes do auditor + `pdb_identity` + `pdb_types` (4) +
  `ke_phase_snapshot` (3).
- 1,5M canônico (`both`, caminho real): `crashed=0`, 1.499.697 passos,
  N2 `0x30046F`, Z `0xD59863`, N5 → `0xCC63E5`, snapshot 0 mismatches,
  terminal `0xC000007A`.
- Commits: `30020ec`, `28e6cf4`, `cf3daa8`, `9ade95c`, `e12dba7` (SSE,
  cópia, list, thread graph, snapshot) e `b02dfef` (FS NT, string span, CR).

---

## 11. Avisos

- **Não forçar** `STATUS_SUCCESS`/`0xD4494E49`; o terminal é observado.
- **Não** tratar o crash do `FullDllName` como estado do guest: era cobertura do
  emulador (SSE).
- **Não** usar `LWK_FILE_PATH_LEGACY=1` como desculpa: com o FS NT o default
  (`0`, caminho real) reproduz a rota do KE; o modo antigo é só regressão
  histórica.
- **Não** tratar os offsets públicos como verdade do binário alvo; use o PDB
  com identidade.
- **Não** comparar timestamps voláteis byte a byte; `KSYSTEM_TIME` volátil é
  `VOLATILE_DIFFERENT`.
- **Não** ler capture LWK parcial como `NOT_ACCESSED`; ignore-pairs são blind
  spots.
- **Não** usar `KPCR_MODEL` como se fosse o `KPCR` real; são tipos separados.
- **Não** preencher `DriverUnload`/`MajorFunction[]` com endereços artificiais.

---

## 12. FS NT — entrega completa (2026-11-18, commit `b02dfef`)

Esta seção registra a saída integral da rodada que transformou o FS emulado em
um núcleo NT pequeno e testável.

### 12.1 Resposta à pergunta: já existia `FILE_OBJECT`/tabela guest?

Sim, mas eram **duas fontes de verdade**.  O Object Manager guardava
`handle → FILE_OBJECT*` e o FS guardava `handle → FS_HANDLE*` (conteúdo +
cursor), com `fs_open_or_create()` alheio à disposition.  Não era "só um handle
sintético no backing": era um modelo duplicado e incoerente.  Agora existe uma
única tabela:

```text
handle → LWK_FILE_OPEN → LWK_FS_NODE → backend (memory / image RO)
```

O `FILE_OBJECT` guest é um descritor modelado; `ObReferenceObjectByHandle`
devolve o **VA guest** dele (antes devolvia ponteiro host) e
`ObfDereferenceObject` libera a mesma referência.

### 12.2 FS-0 — inventário

`docs/lwk_fs_inventory.md` classifica os 10 problemas: 7 `CONFIRMED`, 1
`ALREADY_FIXED` (#3), 1 `PARTIAL` (#5) e 1 `CONFIRMED` histórico (#6).  Nenhum
comportamento foi removido sem verificar a revisão atual.

### 12.3 FS-1…FS-9 — o que foi implementado

| patch | entrega |
|---|---|
| FS-1 | node / open / handle distintos; uma tabela; refcount; cleanup; fechar não apaga conteúdo; duplo close → `INVALID_HANDLE` |
| FS-2 | `file_names`: `OBJECT_ATTRIBUTES`/`UNICODE_STRING` lidos por `Length` (sem NUL/16 KiB), aliases declarados, `RootDirectory`, normalização, `..` sem escape, ASCII ci |
| FS-3 | `lwk_fs_open`: 6 disposições + `Information`, `GENERIC_*` expandido, share nas duas direções, opções validadas, transação (nada trunca antes do handle) |
| FS-4 | `lwk_fs_read`: offset explícito, cursor síncrono, `FILE_USE_FILE_POINTER_POSITION`, `END_OF_FILE`, overflow |
| FS-5 | `lwk_fs_write`: overwrite, extensão, buraco **zerado**, append, falha de alocação não corrompe |
| FS-6 | query real (Basic/Standard/Name/Position/NetworkOpen), close/flush pelo Object Manager |
| FS-7 | backends `read_at/write_at/get_size/flush/destroy`; imagem RO dos **bytes brutos** (`host_backing`), mounts/aliases explícitos |
| FS-8 | `[FS_CONTRACT]` por operação, categorias `FS_PATH/OBJECT/ACCESS/BACKEND/GUEST_MEMORY/UNSUPPORTED` |
| FS-9 | 7 cenários ponta a ponta com estruturas guest |

### 12.4 Dois bugs reais que os testes acharam (ASan)

1. `lwk_guest_unicode_string_build` escrevia `host[count] = 0` mesmo com
   `nul_terminate=0` → **heap-buffer-overflow de 2 bytes** em
   `driver_entry_env.c:386`.
2. O backend de memória não zerava a lacuna criada por escrita além do EOF
   (`realloc` não zera) → leitura de buraco retornava lixo.

### 12.5 Dois gaps do harness que o FS coerente expôs

1. **`<bad-str>` em caminhos reais.**  O formatador wide exigia 16 KiB
   contíguos e substituía buffers pequenos de kernel.  O driver abria
   literalmente `<bad-str><bad-str>\Logs\`.  `runtime_guest_wstring_span()`
   usa a extensão real da região; agora os caminhos chegam intactos.
2. **`mov rax,cr0`.**  O packer executa leitura de CR em `0x140127941`; em
   ring 3 isso é `#GP` e o run morria com `fault=0`.  `privileged_register`
   decodifica `0F 20/21/22/23` (CR/DR e `LOCK`→CR8) e o handler aplica sobre
   CR0/CR3/CR4 modelados.

### 12.6 Resultado no alvo — 1,5M, caminho real (default)

```text
N2  0x165933C -> 0x30046F            (679.439)
Z   0xD59863                         (1.215.177)
N5  0xD5A7F0 -> 0xCC63E5             (1.218.989 / 1.218.990)
crashed=0  steps=1.499.697  driver_status=0xC000007A
[SSE_MEMORY_EMULATIONS] count=1569   [PRIV_REG_EMULATIONS] count=1
snapshot: 74 campos, 0 mismatches
```

O driver agora cria `...\Logs\` (diretório), escreve o log
(40/190/172/86 bytes) e cria/escreve `\??\C:\Windows\vgkbootstatus.dat`.
**A rota Z→N5 é a mesma do KE com `LWK_FILE_PATH_LEGACY=0`.**  O desvio
`0x170B710` que apareceu antes era artefato do modelo antigo (diretório
inválido e EOF inexistente), não do caminho real.  `LEGACY=1` ficou só como
regressão histórica.

O terminal mudou de `0xC0000365` para **`0xC000007A`
(STATUS_PROCEDURE_NOT_FOUND)** — registrado como observação; a causa provável é
resolução de import/procedimento e ainda não foi isolada.

### 12.7 Testes

- **31 CTest** (novos: `file_names`, `fs_core`, `file_api`, `file_image`,
  `crt_strings`, `privileged_register`).
- **33 Python** (auditor, PDB, fases, identidade).
- `test_windows_driver_entry_contract`: PASS.
- Todos os testes de FS também passam sob `-fsanitize=address`; foi assim que
  os dois bugs de memória apareceram.  O `build-asan` foi removido no fim.

Cenários do `file_api`: arquivo inexistente → `OBJECT_NAME_NOT_FOUND`;
`FILE_OPEN_IF` → `FILE_CREATED`; persistência após close; offset write/read;
dois handles com posições independentes; `SHARING_VIOLATION`; handle inválido,
acesso negado e buffer guest somente-leitura (sem escrita); query de
nome/tamanho/posição por estruturas guest.

### 12.8 Deliberadamente fora de escopo

IRP/MDL/pipeline assíncrono, NTFS/reparse/oplocks/ECP, backend POSIX/host,
case folding Unicode além de ASCII e `ZwQueryDirectoryObject` completo.

### 12.9 Commit

- `b02dfef` — fs: NT file core (FS-1..FS-9), string span and CR emulation.
- Documentos: `docs/lwk_fs_inventory.md` (novo),
  `docs/lwk_copy_and_loader_contracts.md` §4, `docs/lwk_missing_inventory.md`
  §2, e este `proxy.md`.

# Contratos de cópia, loader e ambiente (2026-11-18)

Este documento fecha o ciclo aberto em `docs/lwk_missing_inventory.md` §1.1.  A
conclusão anterior ("o bloqueio é o slot/frame do caller `0x189A55`") era
**hipótese**.  A investigação mostrou duas causas independentes e ambas
verificáveis:

1. o emulador de faults do harness não decodificava **cargas SSE** (`movups`),
   que é exatamente o caminho large-copy do `memmove` da CRT do packer;
2. o conteúdo da LDR (`FullDllName`) muda um **branch real** em `0x186E691`, e
   `base_only` era uma simplificação não-fiel do ambiente.

Nenhuma das duas foi corrigida "forçando" `[rsp+0x88]`/`[rsp+0xC8]`.

## 1. Causa A — carga SSE no emulador de fault

`0x9F640` é o `memmove` interno do driver:

```text
0x9F643  cmp r8,0x8        jb  short path
0x9F649  cmp r8,0x10       jbe 16-byte path
0x9F660  cmp r8,0x20       ja  large-copy path
0x9F666  movups xmm0,[rdx]
0x9F6D2  movups xmm0,[rcx+rdx]      <- large-copy load
```

O `emulate_guest_memory_fault()` reconhecia stores SSE (`0F 11`, `0F 29`) mas
não as cargas (`0F 10`, `0F 28`, `0F 6F`).  Para `Length > 0x20` a instrução que
falha é `movups xmm0,[src]`, o emulador devolvia 0, o fault era entregue ao
processo e o run morria em `0x9F6D2`.

Prova numérica do fault:

```text
src=0xFFFF900000001150  dst=0x700000017320
delta da região de destino = 0xFAA36B97000
si_addr = src + delta = 0xFFFF9FAA36B98150   (observado)
```

Ou seja, o endereço de fault é a tradução do *source* feita com a base da região
de *destino*: o emulador nunca chegou a copiar porque não conhecia a instrução.

Correção: `include/nt/guest_memory_operand.h` + `src/nt/guest_memory_operand.c`
decodificam a memória da instrução (GPR, movzx/movsx, cmp, imediato, cmpxchg e
SSE) em um único lugar testável; o harness usa esse decodificador para
classificar/validar as cargas e stores SSE.  Contador de saúde:
`[SSE_MEMORY_EMULATIONS] count=826` no run de 1,5M.

## 2. Causa B — o nome da LDR seleciona um branch real

Com `LWK_LDR_NAMES=base_only` (default anterior), LWK e KE divergiam em
`0x186E691`:

```text
índice 683.935  LWK/KE: 0x186E691
índice 683.936  base_only: 0xD59863 (Z)
                both/full:  0x12901C8
```

O branch lê o nome publicado pelo loader.  O KE tem o caminho completo, então o
modelo fiel é `both` (Base + Full).  `base_only` era um caminho alternativo que
"executava", mas não reproduzia o ambiente.

Com `LWK_LDR_NAMES=both` (novo default):

| nó | LWK antes (`base_only`) | LWK agora (`both`) | KE |
|---|---|---|---|
| N2 `0x165933C` | `0x30046F` | `0x30046F` | `0x30046F` |
| N2 rejoin `0xD59863` | idx 683.936 | idx 1.215.177 | observado |
| N5 `0xD5A7F0` | idx 687.748 → `0xAEB247` | idx 1.218.989 → **`0xCC63E5`** | `0xCC63E5` |
| N7 `0xCC63E5` | idx 762.747 (outra rota) | idx 1.218.990 (= alvo do N5) | seq 183.158.230 |

O `0xAEB247` não ocorre mais em 1,5M.  O alvo do N5 agora é idêntico ao KE.

## 3. Causa C — o FS abria o caminho `"?"`

`IoCreateFileEx` lia o `UNICODE_STRING` com `guest_ptr_wstring()`, que pede
`GUEST_STRING_MAX_BOUND` (16 KiB) e falha para qualquer buffer curto.  O
fallback que preenchia `path` estava **dentro** do bloco
`if (file_stub_diag_enabled())`; sem `LWK_FILE_STUB_DIAG=1` o modelo abria
literalmente `"?"`.  Consequência: `ZwReadFile` de qualquer arquivo real
retornava 0 bytes, e o backing da imagem nunca era consultado.

Correção: ler exatamente `UNICODE_STRING.Length` bytes com a tradução tipada, e
preencher o caminho em todos os caminhos.  `IoStatusBlock`/`FileHandle` passam a
ser escritos por `fs_store_u64()` (VA guest ou host), em vez de dereferência
crua.

## 4. Filesystem NT (FS-0…FS-9)

O FS em memória foi substituído por um núcleo NT pequeno e testável; o
detalhamento e o inventário de cada problema estão em
`docs/lwk_fs_inventory.md`.  Resumo:

- `IoCreateFileEx`/`ZwOpenFile`/`ZwReadFile`/`ZwWriteFile`/
  `ZwQueryInformationFile`/`ZwClose`/`ZwFlushBuffersFile` são adapters
  finos; a semântica vive em `src/nt/fs_core.c`.
- uma única tabela de handles (Object Manager) e uma única identidade de
  abertura (`LWK_FILE_OPEN` → `LWK_FS_NODE` → backend);
- 6 disposições, `ShareAccess` nos dois sentidos, `GENERIC_*` expandido,
  opções desconhecidas → `STATUS_NOT_SUPPORTED`;
- leitura/escrita com offset, cursor síncrono, `END_OF_FILE`, lacuna zerada,
  append e rollback;
- query real para `FileBasicInformation`, `FileStandardInformation`,
  `FileNameInformation`, `FilePositionInformation`,
  `FileNetworkOpenInformation`;
- backend de imagem somente leitura, servido dos bytes brutos do arquivo
  (`image.host_backing`), nunca da imagem relocada.

### 4.1 Caminho real é o default (`LWK_FILE_PATH_LEGACY=0`)

`LWK_FILE_PATH_LEGACY` **não existe mais no código** (removido na reescrita do
FS, `b02dfef`); era um cenário de regressão histórica.  O único caminho
implementado lê exatamente `UNICODE_STRING.Length` e resolve o caminho pelo
namespace NT declarado (`\SystemRoot`, `\??\C:`, `\DosDevices\C:`), sem
substituição textual arbitrária.

Resultado com o núcleo NT completo (1,5M, default), no build em que o palco
tomou a rota Z:

```text
N2 0x165933C -> 0x30046F           (679.439)
Z  0xD59863                        (1.215.177)
N5 0xD5A7F0 -> 0xCC63E5            (1.218.989 / 1.218.990)
crashed=0  steps=1.499.697  driver_status=0xC000007A
```

O destino N5 (`0xCC63E5`) é o mesmo do KE.  O **trajeto** do palco
(`0xD5A7F0` ou `0x170B710`) **não** é invariante: o mesmo commit `b02dfef`
reconstruído em outro diretório toma `0x170B710` e chega no mesmo destino; o
gate deriva o alvo de um hash sobre endereços determinados pelo linker
(`proxy.md` §13.5).  Portanto não use `Z→N5` como critério de aceitação.

`LEGACY=1` continua disponível, mas não é usado no run canônico.

### 4.2 Formatação de strings e registradores privilegiados

Dois gaps do harness apareceram quando o FS passou a validar caminhos:

1. **`<bad-str>` em caminhos reais.**  O formatador wide recusava qualquer
   string guest que não coubesse em 16 KiB contíguos na região e substituía o
   argumento por `<bad-str>`.  Buffers pequenos de kernel (o caso normal)
   caíam nisso, e o driver abria literalmente
   `<bad-str><bad-str>\Logs\`.  `runtime_guest_wstring_span()` usa a extensão
   real da região; o formatador agora escreve o texto contado.
2. **`mov rax,cr0`.**  O packer executa leitura de CR (anti-VM/debug).  Em
   ring 3 isso é `#GP`; o emulador não conhecia a instrução e o run morria com
   `rip=0x140127941`, `fault=0`, `rcx=0`.  O decodificador
   `privileged_register` cobre `0F 20/21/22/23` (CR/DR, incluindo `LOCK` para
   CR8) e o handler aplica o movimento sobre CR0/CR3/CR4 modelados.

## 5. Primitivas genéricas e testes

| contrato | arquivo | teste |
|---|---|---|
| decode de operando de memória (GPR/SSE/EA/imediato) | `src/nt/guest_memory_operand.c` | `tests/test_guest_memory_operand.c` |
| cópia guest↔guest com status tipado | `src/nt/guest_copy.c` | `tests/test_guest_copy.c` |
| `LIST_ENTRY` guest (insert/remove/validate) | `src/nt/list_entry.c` | `tests/test_list_entry.c` |
| LDR lifetime, `UNICODE_STRING` completo, `PsLoadedModuleList` | `src/driver/driver_entry_env.c` | `tests/test_loader_objects.c` |
| FS com backing de imagem | `src/nt/file_stubs.c` | `tests/test_file_image.c` |
| tipos privados do PDB | `lwk-tools/pdb_types.py` | `lwk-tools/tests/test_pdb_types.py` |
| fases do KE | `lwk-tools/ke_phase_snapshot.py` | `lwk-tools/tests/test_ke_phase_snapshot.py` |

### 5.1 Cópia: 72/92/128 e sobreposição

`lwk_guest_memmove(dst, src, len)` executa a cópia real entre regiões distintas
(é o caso do `memmove` do packer) e classifica a falha:

```text
OK
SOURCE_UNMAPPED / SOURCE_OUT_OF_BOUNDS / SOURCE_PERMISSION_DENIED
DEST_UNMAPPED   / DEST_OUT_OF_BOUNDS   / DEST_PERMISSION_DENIED
LENGTH_OVERFLOW / INVALID_ARGUMENT
```

`test_guest_copy` cobre 72/92/128 bytes, `dst=src+8`, `dst=src-8`, região de
destino somente-leitura, fonte não mapeada, fim de região, overflow e
round-trip host↔guest.

### 5.2 Estrutura vs tradução vs cópia

O relatório separa três classes, e cada uma tem teste próprio:

| classe | exemplo | resultado |
|---|---|---|
| falha de tradução | ponteiro guest não mapeado | `SOURCE_UNMAPPED`, `LIST_UNMAPPED`, `UNMAPPED_BUFFER` |
| falha de cópia | destino RO, fim de região, overflow | `DEST_PERMISSION_DENIED`, `DEST_OUT_OF_BOUNDS`, `LENGTH_OVERFLOW` |
| inconsistência de estrutura | `Length > MaximumLength`, `Blink` errado, ciclo | `INVALID_LENGTH`, `CORRUPT`, `TOO_LONG` |

Nenhum desses caminhos devolve "NULL genérico": o chamador sabe o que falhou.

### 5.3 Loader e `PsLoadedModuleList`

`lwk_driver_entry_build_module_list()` monta a lista sobre a `KLDR` do driver
(reutilizando o bloco já publicado) e cria blocos para os demais módulos.  Ela é
validada com `lwk_list_validate()` (Flink/Blink exatos, terminação na head,
limite de entradas).  O harness registra duas entradas (`ntoskrnl.exe`,
`vgk.sys`) e o snapshot expõe `PS_LOADED_MODULE_LIST` com `Flink`, `Blink`,
`Count` e os módulos.

`tests/test_list_entry.c` exercita três módulos sintéticos, remoção do meio,
re-inserção na head, corrupção de `Blink` e o limite de entradas.

### 5.4 Snapshot do ambiente no harness

O snapshot `LWK_ENV_SNAPSHOT` agora contém, além de `DRIVER_OBJECT`,
`DRIVER_EXTENSION` e `KLDR_DATA_TABLE_ENTRY`:

- `KUSER_SHARED_DATA` (root, build, versão, tick, cookie, features);
- `KPCR` (`Self`, `CurrentPrcb`, `Used_Self`, `Irql`, versões);
- `KPRCB` (`CurrentThread`, `Number`);
- `KTHREAD` (stacks), `ETHREAD` (`Cid`, `ThreadListEntry`), `EPROCESS` (`DirectoryTableBase`);
- `PS_LOADED_MODULE_LIST`.

O grafo é construído com `lwk_kernel_execution_context_attach()`, que reutiliza
o construtor existente de KTHREAD/ETHREAD/EPROCESS e escreve
`KPRCB.CurrentThread` na KPCR que o harness já possui (sem criar uma segunda
KPCR):

```text
[THREAD_GRAPH] kpcr=0xFFFFF80000000000 kprcb=0xFFFFF80000000180
               kthread=0xFFFF900000006000 ethread=0xFFFF900000007000
               eprocess=0xFFFF900000008000 current_thread=ok
```

Diff real `pre_driver_entry` × KE:

```text
[ENV_CONTRACT_SUMMARY] fields=74 mismatches=0
[ENV_COVERAGE] modeled_fields=46 observed_fields=24 compared_fields=24
               equal_fields=24 different_fields=0 unknown_fields=15
               capture_gap_fields=7 not_observed_fields=0
```

Os `capture_gap_fields=7` são os objetos opcionais capturados só no lado LWK
(KUSER/KPCR/KPRCB/KTHREAD/ETHREAD/EPROCESS/PsLoadedModuleList); não são
mismatches.

### 5.5 Fases do KE

`ke_phase_snapshot.py` lê `[KCHUNK_STEP]` e emite um timeline por RVA, com
`capture.complete=false` e `memory_observation=registers_only`.  No dump de
900k linhas:

```text
n2_gate   seq 182543860 0x165933C -> 0x30046F
n2_rejoin seq 183154417 0xD59863  -> 0xD59865   (delta 610557)
n5_gate   seq 183158229 0xD5A7F0  -> 0xCC63E5   (delta 3812)
n5_rejoin seq 183158230 0xCC63E5  -> 0xCC63E7
```

`entry` não aparece no recorte e é reportado em `unknown[]` — a ferramenta nunca
inventa memória que o trace não contém.

### 5.6 PDB

`pdb_types.py` lê MSF 7.0 + stream TPI e devolve `size`, `fields[].offset/size`
e a procedência `pdb:tpi`.  `env_contract_audit.py --pdb-types` aplica o layout
e marca `layout_status=pdb_documented`; sem `identity` a validação falha, para
que um PDB de outra build não reescreva offsets silenciosamente.

## 6. O que continua aberto

- `KUSER`/`KPCR`/`KPRCB` do KE por fase: o dump só tem registradores; o lado KE
  permanece `registers_only` até existir um dump de memória.
- Cobertura de leituras de objetos não modelados: o scanner agora emite
  `[ENV_UNKNOWN_READ]` e `[ENV_SCAN_COVERAGE]`, mas a janela do trace limita o
  que é observado.
- Offsets privados reais: o PDB alvo não está disponível; o schema continua
  `partial_known_offsets` até uma extração com identidade.
- IRQL em `KPCR+0x50`: o harness sincroniza `+0x24` (modelo) e o snapshot lê
  `+0x50`; em `PASSIVE_LEVEL` ambos são 0, mas a sincronização contínua é
  trabalho futuro.

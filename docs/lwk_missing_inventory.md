# Inventário do que falta no LWK (atualizado 2026-11-18)

Complementa `proxy.md` e `docs/lwk_copy_and_loader_contracts.md`.  Cada linha é
`OK` (implementado e com teste/execução), `PARCIAL`, `PENDENTE` (sem evidência
de acesso) ou `BLOQUEADO`.

## 1. Loader e módulos

| item | status | evidência |
|---|---|---|
| `DriverObject->DriverSection` não nulo | OK | N2 `0x165933C → 0x30046F`. |
| `KLDR.DllBase`/`EntryPoint`/`SizeOfImage`/`LoadCount` | OK | self-links; diff 0 mismatches. |
| `KLDR.BaseDllName` = `vgk.sys` | OK | `test_loader_objects`. |
| `KLDR.FullDllName` = `\SystemRoot\System32\drivers\vgk.sys` | **OK** | default `both`; was blocked by a missing SSE load in the fault emulator, not by the guest state. |
| `KLDR` na `PsLoadedModuleList` | OK | `lwk_driver_entry_build_module_list`; `[PS_LOADED_MODULE_LIST] modules=2 links=bidirectional`; `test_list_entry` (3 módulos). |
| `DriverName`/`DriverInit`/`RegistryPath`/extension back-pointer | OK | diff 0 mismatches. |

### 1.1 `FullDllName`: causa real

`0x9F640` é o `memmove` do packer; para `Length > 0x20` ele usa
`movups xmm0,[src]` (SSE).  O `emulate_guest_memory_fault()` só conhecia stores
SSE, então recusava a carga e o processo morria em `0x9F6D2`.  A correção é o
decodificador `guest_memory_operand` (`[SSE_MEMORY_EMULATIONS] count=826`).

Com o nome completo, o branch `0x186E691` muda legitimamente: `base_only` ia
para `0xD59863` em 683.936; `both` segue para o palco de 1.215.177 e alcança
`0xCC63E5`.  O trajeto dentro desse palco (`0xD5A7F0` vs `0x170B710`) depende
do layout do build do harness, não da LDR nem do FS (`proxy.md` §13.5).

## 1.2 Resolver PE, exports e imports

| item | status | evidência |
|---|---|---|
| Export por nome / ordinal | OK | `pe_lookup_export`; `test_pe_import_contract`. |
| Ordinal livre (`RVA 0`) não é export | OK | antes devolvia `base+0`; teste cobre o buraco. |
| Forwarder reconhecido e não executado | OK (limitado) | `PE_EXPORT_IS_FORWARDER` + string; nenhuma camada segue o forwarder. |
| Nome truncado / tabela malformada | OK | leitura limitada à imagem; `INVALID_IMAGE`/`NOT_FOUND` distintos. |
| Módulo ausente vs export ausente | OK | `lwk_guest_module_lookup_export` (`-2` vs `-1`) e `import_registry_has_module`. |
| Import por ordinal | OK (trap) | contado, listado como `#N`, IAT recebe `runtime_unresolved_import_trap`. |
| `MmGetSystemRoutineAddress` | **AUSENTE** (não usada) | não implementada e não importada pelo alvo; a resolução dinâmica do alvo é feita por ele mesmo via `RtlPcToFileHeader` + walk de exports. |
| Categorias do registry distintas | OK | `resolved_real`/`stub_*`/`unresolved`/`blocker` com teste. |

## 2. Driver, I/O, FS e PnP

| item | status | nota |
|---|---|---|
| `DeviceObject`, `MajorFunction`, `DriverUnload` | PENDENTE | 0 no harness; só preencher sob acesso real. |
| FS NT (create/open/read/write/query/close/flush) | **OK** | núcleo em `src/nt/fs_core.c` + adapters; 6 disposições, share, access, offset, EOF, query, lifetime.  Ver `docs/lwk_fs_inventory.md`. |
| Caminho NT | **OK** | lê `UNICODE_STRING.Length`, resolve aliases declarados, `RootDirectory`, `..` sem escape; sem substituição `<bad-str>`. |
| Backend de imagem | **OK** | somente leitura, bytes brutos do arquivo; opt-in `LWK_FILE_IMAGE_BACKING=1`. |
| `vgkbootstatus.dat` pre-seed | OK (opt-in) | `LWK_FILE_BOOTSTATUS_PRESEED=1`; o driver escreve a assinatura ele mesmo quando o FS permite. |
| `FILE_OBJECT`/handles | **OK** | tabela única do Object Manager; `ObReferenceObjectByHandle` devolve VA guest, não host. |
| IRP/IO_STACK/MDL/ECP/oplock/reparse | NÃO SUPORTADO | fora do escopo declarado; APIs síncronas apenas. |
| `ZwQueryDirectoryObject` | PARCIAL | namespace separado e mínimo. |

### 2.1 Observação do run com o FS NT

Com o FS coerente, o driver cria `...\Logs\` (diretório), escreve o log e
cria/escreve `\??\C:\Windows\vgkbootstatus.dat`.  A rota muda em relação ao
modelo antigo (`"?"`); o terminal observado em 1,5M é registrado em
`proxy.md` §7/§8 — não é mascarado.

## 3. CPU, thread e GS

| item | status | nota |
|---|---|---|
| `KPCR` real (`Self`, `CurrentPrcb`, `Irql +0x50`) | OK | exportado no snapshot. |
| `KPRCB.CurrentThread` | OK | `lwk_kernel_execution_context_attach` escreve na KPCR do harness. |
| `KTHREAD`/`ETHREAD`/`EPROCESS` | OK | construtor existente reutilizado; `[THREAD_GRAPH] current_thread=ok`. |
| IRQL contínuo em `+0x50` | PARCIAL | sync em `+0x24` (modelo); em PASSIVE ambos 0. |

## 4. KUSER_SHARED_DATA

| item | status | nota |
|---|---|---|
| `NtSystemRoot`, build, versão, `TickCount`, `Cookie`, `ProcessorFeatures` | OK | exportados no snapshot. |
| valores voláteis iguais ao KE | N/A | comparados como `VOLATILE_DIFFERENT`. |

## 5. Memória, pool e seções

| item | status | nota |
|---|---|---|
| alocador guest / geração / overflow | OK | `test_guest_translation_contract`. |
| cópia guest↔guest tipada | OK | `test_guest_copy` (72/92/128, overlap, RO, EOF, overflow). |
| pool tags/lifetime | PARCIAL | sem semântica completa de pool. |
| seções/file-backed images | OK (opt-in) | backing da imagem; sem objeto `SECTION`. |
| high-VA/DBT | BLOQUEADO | mantém o caminho de user space. |

## 6. Object Manager, registry

| item | status | nota |
|---|---|---|
| `OBJECT_HEADER`/handles | PARCIAL | handle table existe; headers mínimos. |
| registry/service key | PARCIAL | `RegistryPath` alinhado; conteúdo não modelado. |

## 7. Tempo e sincronização

| item | status |
|---|---|
| RDTSC/QPC | PARCIAL (pinado) |
| timers/eventos/mutex | PENDENTE |

## 8. Instrumentação e cobertura

| item | status | nota |
|---|---|---|
| snapshot LWK `pre_driver_entry` | OK | 74 campos, 0 mismatches. |
| snapshot KE por fase | OK (registers_only) | `ke_phase_snapshot.py`; `entry` ausente no recorte vira `unknown[]`. |
| `KUSER`/`KPCR`/`KPRCB` no snapshot | OK | exportados. |
| PDB → schema | PARCIAL | `pdb_types.py` (MSF+TPI) e `--pdb-types`; falta o PDB alvo com identidade. |
| `UNKNOWN_OBJECT_READ` | OK | `[ENV_UNKNOWN_READ]` + `[ENV_SCAN_COVERAGE]`. |
| ignore-pair blind spots | OBSERVAÇÃO | captura parcial ≠ `NOT_ACCESSED`. |

## 9. N2/N5 (resultado)

```text
N2  0x165933C -> 0x30046F                     (igual ao KE)
Z   0xD59863  @ 1.215.177
N5  0xD5A7F0  @ 1.218.989 -> 0xCC63E5         (igual ao KE)
N7  0xCC63E5  @ 1.218.990
terminal: driver_status=0xC0000365, crashed=0, steps=1.499.723
```

`0xD4494E49` continua sendo um resultado observado, não um alvo.

## 10. Ordem restante

1. Evidência de conteúdo do `vgkbootstatus.dat` no KE para decidir o pre-seed.
2. PDB alvo + identidade para substituir `partial_known_offsets`.
3. Dump de memória do KE por fase (hoje só registradores).
4. Objetos de I/O (`DEVICE_OBJECT`, IRP) somente se houver leitura observada.

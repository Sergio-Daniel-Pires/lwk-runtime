# Inventário do que falta no LWK (2026-11-18)

Este documento lista os contratos de ambiente ainda ausentes ou parciais no
LWK, com evidência, bloqueio e próximo teste.  Ele complementa `proxy.md` e
`docs/guest_translation_contract.md`; não substitui RKTRACE/Kernemul.

Legenda: `OK` (implementado e validado), `PARCIAL` (parte do contrato),
`BLOQUEADO` (evidência de crash/limite), `PENDENTE` (não implementado).

## 1. Loader e módulos

| item | status | evidência / bloqueio |
|---|---|---|
| `DriverObject->DriverSection` não nulo | OK | N2; `0x16593C` agora vai para `0x30046F`. |
| `KLDR.DllBase`/`EntryPoint`/`SizeOfImage` | OK | self-links, `LoadCount=1`; 1,5M verde. |
| `KLDR.BaseDllName` = `vgk.sys` | OK | `LWK_LDR_NAMES=base_only` passa 720k/1,5M. |
| `KLDR.FullDllName` = `\SystemRoot\System32\drivers\vgk.sys` | **BLOQUEADO** | `full`/`both`/`full_only` crasham em `0x9F6D2` (697.640); `base`/`base_only`/`short` passam. O `short` (`vgk.sys` nos dois) também passa: o crash é do **caminho completo/large-copy**, não do campo. |
| `KLDR` na `PsLoadedModuleList` | PENDENTE | só self-loop em `InLoadOrderLinks`; falta lista real e `CONTAINING_RECORD`. |
| `DriverName` = `\Driver\vgk` | OK | buffer guest; A/B 1,5M verde. |
| `DriverInit` = entry VA | OK | A/B 1,5M verde. |
| `RegistryPath` = `...\Services\vgk` | OK | A/B 1,5M verde; falta snapshot do objeto para o diff. |
| `DriverExtension->DriverObject` | OK | back-pointer compartilhado; diff casa. |
| `DriverExtension` extra (Win11 24H2) | PARCIAL | schema tem os offsets; runtime/harness alocam bloco zerado. |

### 1.1 FullDllName: evidência do bloqueio

A/B a 720k, `LWK_LDR_NAMES`:

```text
full       crash 697.640  0xC0000005
both       crash 697.640
full_only  crash 697.640
base       ok    719.968  0xC0000365
base_only  ok    719.968
short      ok    719.953   (FullDllName=BaseDllName="vgk.sys")
```

Cadeia do crash: `0x189AE1 call 0x9F640` com `rcx=0x700000017320` (destino no
arena), `rdx=0xFFFF900000001150` (buffer do `FullDllName`) e `rsi=0x142CBE13C`
(entry).  `0x9F640` é o `memmove` (`rcx=dest`, `rdx=src`, `r8=len`); o caminho
`r8 > 0x20` faz `sub rdx,rcx` e `movups [rcx+rdx]`.  O crash em `0x9F6D2`
acontece no large-copy, com o comprimento/estado vindo de `[rsp+0x88]` do
chamador `0x189A55`.  `short` não entra no large-copy, então passa.

`HIPÓTESE`: o packer usa o caminho completo para uma cópia/abertura de arquivo
ou hash de módulo; o slot de comprimento `[rsp+0x88]`/`[rsp+0xC8]` não tem o
valor que o Windows tem nesse ponto (o `[rsp+0xC8]` observado é um ponteiro de
código `0x140189A55`).  O próximo teste é um watch/scan em `[rsp+0x88]` e no
caller `0x189A55` antes do `call 0x9F640`, e um A/B de caminho curto vs longo
com o mesmo comprimento de bytes.

## 2. Driver, I/O e PnP

| item | status | nota |
|---|---|---|
| `DeviceObject` | PENDENTE | 0 no harness; `IoCreateDevice`/`device_create` existem no runtime. |
| `MajorFunction[]`/`DriverUnload` | PARCIAL | harness zero; runtime tem default dispatch.  Não preencher artificialmente. |
| `FAST_IO_DISPATCH`/`FS_FILTER_CALLBACKS` | PENDENTE | só se o driver acessar. |
| `IRP`/`IO_STACK_LOCATION`/`MDL`/`FILE_OBJECT` | PENDENTE | tipos no catálogo; instâncias só sob acesso real. |
| `RegistryPath`/`ServiceKeyName` | PARCIAL | path alinhado; `ServiceKeyName` vazio. |

## 3. CPU, thread e GS

| item | status | nota |
|---|---|---|
| `KPCR` real (`0x178`, `Irql +0x50`) | PARCIAL | schema tem; harness usa `KPCR_MODEL` (`Irql +0x24`). |
| `KPRCB.CurrentThread +0x08` | PENDENTE (harness) | runtime `kernel_execution_context` constrói KTHREAD/ETHREAD/EPROCESS; harness não usa. |
| `KTHREAD`/`ETHREAD`/`EPROCESS` | PENDENTE (harness) | grafo real ausente; TLS do host. |
| `GS_BASE` por CPU / KPRCB embutido em `KPCR+0x180` | PARCIAL | `gs:[0x188]`/`CurrentThread` precisa do KPRCB real. |
| `PreviousMode`, IRQL, stack switch | PARCIAL | IRQL modelado; stack guest vs host ainda simplificado. |

## 4. KUSER_SHARED_DATA

| item | status | nota |
|---|---|---|
| `NtSystemRoot` | OK | `C:\Windows` modelado e lido pela cadeia N6. |
| `SystemTime`/`InterruptTime`/`TickCount` (`KSYSTEM_TIME`) | PARCIAL | modelados/pinados; valores voláteis, não iguais ao KE. |
| `ProcessorFeatures`/`NtBuildNumber`/`NtMajorVersion`/`KdDebuggerEnabled` | PARCIAL | schema tem; harness preenche só parte. |
| `Cookie`/`SharedDataFlags`/`QpcFrequency` | PENDENTE | schema tem; não instanciados. |

## 5. Memória, pool, seções e páginas

| item | status | nota |
|---|---|---|
| alocador guest / geração / overflow | OK | `lwk_guest_kernel_alloc`, `address_space_register`, testes. |
| pool tags/lifetime/`POOL_HEADER` | PARENTE | alocação modelada; sem semântica completa de pool. |
| seções/file-backed images | PENDENTE | o caminho do `FullDllName` sugere leitura de arquivo/seção. |
| permissões/NX/alias | PARCIAL | `address_space` tem R/W/X; falta coerência com o PE. |
| high-VA/DBT do guest | BLOQUEADO | §16.4/§16.5; sem tradutor high-VA o LWK mantém o caminho de user space. |

## 6. Object Manager, registry e FS

| item | status | nota |
|---|---|---|
| `OBJECT_HEADER`/handles/tokens | PENDENTE | tipos no catálogo; só sob acesso real. |
| registry keys/service key | PARCIAL | `RegistryPath` alinhado; conteúdo/keys não modelados. |
| `IoCreateFileEx`/`ZwReadFile`/FS | **BLOQUEADO** | o crash do `FullDllName` cai no `memmove` do caller `0x189A55`; pode ser cópia de path/arquivo.  Modelar FS/arquivo é o próximo contrato. |

## 7. Tempo, relógios e sincronização

| item | status | nota |
|---|---|---|
| RDTSC/QPC/timers | PARCIAL | RDTSC pinado; QPC/timers não têm semântica completa. |
| eventos/mutex/timers | PENDENTE | stubs existem; sem scheduler real. |

## 8. Instrumentação e cobertura

| item | status | nota |
|---|---|---|
| snapshot LWK `pre_driver_entry` | OK | `LWK_ENV_SNAPSHOT`; regiões `DRIVER_OBJECT`/`KLDR`/`DRIVER_EXTENSION`. |
| snapshot KE por fase | PENDENTE | falta `pre_driver_entry`/`N2_entry`/`N2_rejoin`/`N5_entry`/`N5_rejoin`. |
| snapshot KUSER/KPCR/KPRCB | PENDENTE | ainda não exportados. |
| PDB → schema | PARCIAL | identidade SHA/RSDS via `pdb_identity.py`; tipos privados faltam. |
| cobertura `UNKNOWN_OBJECT_READ` | PARENTE | scan reporta leituras reconhecidas; regiões não modeladas ainda não viram issue. |
| ignore-pair blind spots | OBSERVAÇÃO | capture LWK parcial não é `NOT_ACCESSED`. |

## 9. N5 e o estado do estágio N2

- `FATO`: N2 resolvido; N5 continua (`0xD5A7F0`: LWK `0xAEB247`, KE
  `0xCC63E5`).  Scan do trecho compartilhado até N5: 0 leituras de
  `DRIVER_OBJECT`/`KLDR`/`DRIVER_EXTENSION`.
- `HIPÓTESE`: N5 consome o estado do estágio N2 (nomes/pool/mixer) ou um
  contexto copiado para a pilha.  O `FullDllName` completo é o suspeito
  principal: o A/B mostra que o large-copy do path é o único ponto que crasha;
  `BaseDllName`/`short` passam e não mudam N5.
- Próximo teste: rodar com `LWK_LDR_NAMES=short`/`base_only` em 1,5M e comparar
  N2/N5/N7; se N5 não mudar, instrumentar `[rsp+0x88]`/`[rsp+0xC8]` no caller
  `0x189A55` e o decode do path.

## 10. Ordem de implementação

1. **`FullDllName` large-copy** (caller `0x189A55`): identificar o comprimento
   correto e o destino; é o bloqueio mais próximo do N5.
2. **FS/arquivo**: se o path for usado para abrir/ler a imagem, modelar
   `IoCreateFileEx`/`ZwReadFile` com o backing da imagem carregada.
3. **KPRCB/thread graph** no harness: `CurrentThread`, `KTHREAD`/`ETHREAD`/
   `EPROCESS`, GS/KPCR real.
4. **`PsLoadedModuleList`** e links da `KLDR`.
5. **KUSER/KPCR/KPRCB no snapshot** e snapshot KE por fase.
6. **PDB tipos privados** (DIA/WinDbg) para substituir offsets públicos.
7. **Cobertura de leituras não modeladas** e relatório `observed/modeled/unknown`.

## 11. Critério de aceite

- Todo campo que o KE lê aparece como `MODELED`/`MISSING`/`DIFFERENT`/`UNKNOWN`,
  independentemente de influenciar um `JMP`.
- O preflight detecta objeto ausente, zerado, ponteiro inválido e campo não
  inicializado antes do `DriverEntry`.
- N2 continua verde; N5 só muda com evidência de estado, nunca com destino
  injetado.

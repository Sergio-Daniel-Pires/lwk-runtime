# Inventário do filesystem NT do LWK (FS-0)

Este documento classifica cada problema identificado na especificação FS-0
contra a revisão **anterior** à reescrita (`e12dba7`) e registra o que foi
substituído.  Depois dele, o modelo é:

```text
IoCreateFileEx / ZwOpenFile / ZwReadFile / ZwWriteFile
ZwQueryInformationFile / ZwClose / ZwFlushBuffersFile
                     |
             guest adapter (file_stubs.c)
             - valida OBJECT_ATTRIBUTES/UNICODE_STRING
             - traduz buffers e IO_STATUS_BLOCK
                     |
             NT file core (fs_core.c)
             - path identity, disposition, share/access
             - offset, EOF, query layouts, lifetime
                     |
             Object Manager (object_manager.c)
             - handle table única, referências
                     |
             backend (memory / image RO)
```

## Classificação

| # | problema (FS-0) | estado anterior | decisão |
|---|---|---|---|
| 1 | `g_fs_handles[256]` e `g_handle_table` separados | **CONFIRMED** — `FS_HANDLE` indexado por handle + tabela do Object Manager | removido; `LWK_FILE_OPEN` é a única identidade e vive só na tabela do Object Manager |
| 2 | `IoCreateFileEx` ignora a disposition (`fs_open_or_create`) | **CONFIRMED** | `lwk_fs_open` implementa as 6 disposições e `Information` |
| 3 | `ZwReadFile` fabrica bytes para handle inválido | **ALREADY_FIXED** antes desta rodada (o `else actual=0` já tinha substituído o preenchimento `0x2c`) | mantido: handle inválido → `STATUS_INVALID_HANDLE`, sem cópia |
| 4 | `ZwReadFile` retorna `STATUS_SUCCESS` para operação inválida | **CONFIRMED** — arquivo vazio/EOF devolvia SUCCESS+0 | `STATUS_END_OF_FILE` para offset ≥ tamanho com comprimento > 0 |
| 5 | `ZwReadFile` ignora `ByteOffset` | **PARTIAL** — lia o LARGE_INTEGER, mas não o sentinela `FILE_USE_FILE_POINTER_POSITION` nem atualizava a posição em leitura explícita | offset explícito, cursor síncrono e sentinela implementados |
| 6 | `ZwWriteFile` só faz append | **CONFIRMED** historicamente; a revisão imediatamente anterior já aceitava offset, mas o armazenamento ainda permitia lacunas não zeradas | `lwk_fs_write` por offset, lacuna zerada, append só com `FILE_APPEND_DATA` sem `FILE_WRITE_DATA` |
| 7 | `ZwOpenFile` cria `FILE_OBJECT` sem abrir arquivo | **CONFIRMED** | chama o mesmo `lwk_fs_open` |
| 8 | `ZwQueryInformationFile` devolve nome `?`/zeros | **CONFIRMED** | classes 4/5/9/14/34 consultam o node/open real |
| 9 | `ZwClose` devolve sucesso para handle inexistente | **CONFIRMED** — `lwk_object_table_close_handle` não tem retorno e o stub devolvia sucesso | `STATUS_INVALID_HANDLE` quando não está na tabela; fechar duas vezes não é idempotente |
| 10 | Comportamentos por nome/número de handle (`g_vgk_log_handle`, `g_vgk_bootstatus_handle`) | **CONFIRMED** | removidos.  Restam apenas dois knobs explícitos e documentados: preenchimento `pvpv` (`LWK_FILE_BOOTSTATUS_PRESEED`) e os experimentos `LWK_FILE_STUB_*_ENOENT` |

## O que foi corrigido junto (bugs reais encontrados pelos testes novos)

1. **Overflow de 2 bytes em `lwk_guest_unicode_string_build`.**  Com
   `nul_terminate=0` o buffer tem exatamente `count` unidades, mas o código
   escrevia `host[count] = 0`.  O ASan apontou
   `heap-buffer-overflow ... driver_entry_env.c:386`; corrigido para escrever o
   terminador só quando há espaço.
2. **Lacuna de escrita não zerada.**  `realloc` não zera; o buraco entre o fim
   lógico e o offset de escrita (e a cauda recém-alocada) continha lixo.  O
   teste de "buraco" passou a falhar sob ASan e foi corrigido no backend de
   memória.
3. **`UNICODE_STRING` lido com bound fixo de 16 KiB.**  O caminho caía em
   `goto` sem preencher `path` fora do bloco de diagnóstico; o modelo abria
   `"?"`.  Agora lê exatamente `Length` bytes.
4. **`IoStatusBlock`/`FileHandle` escritos por dereferência crua.**  Passam por
   `fs_store_u64`, que aceita VA guest (contrato) e mantém o fallback host.
5. **`ObReferenceObjectByHandle` devolvia ponteiro host.**  Agora devolve o VA
   guest do `FILE_OBJECT` modelado e `ObfDereferenceObject` libera a referência
   correspondente.

## Contratos implementados

### Abertura

- 6 disposições: `SUPERSEDE`, `OPEN`, `CREATE`, `OPEN_IF`, `OVERWRITE`,
  `OVERWRITE_IF`, com `Information` = `FILE_SUPERSEDED/OPENED/CREATED/OVERWRITTEN`.
- `GENERIC_READ`/`GENERIC_WRITE`/`GENERIC_ALL` expandidos para direitos de
  arquivo + `SYNCHRONIZE`.
- `ShareAccess` verificado nas duas direções; violação →
  `STATUS_SHARING_VIOLATION`.
- `FILE_DIRECTORY_FILE`/`FILE_NON_DIRECTORY_FILE` coerentes com o node;
  `FILE_SYNCHRONOUS_IO_*` exige `SYNCHRONIZE`.
- Opções não implementadas são recusadas com `STATUS_NOT_SUPPORTED` e
  registradas em `FS_UNSUPPORTED_CONTRACT`.

### Leitura/escrita

- Offset explícito (`LARGE_INTEGER` guest), cursor síncrono e
  `FILE_USE_FILE_POINTER_POSITION`.
- `NULL` ByteOffset em abertura não síncrona → `STATUS_INVALID_PARAMETER`.
- Leitura: `actual = min(requested, size - offset)`; offset ≥ EOF com
  comprimento > 0 → `STATUS_END_OF_FILE`; comprimento 0 → SUCCESS.
- Escrita: overwrite, extensão, buraco zerado, append, overflow verificado,
  falha de alocação não altera tamanho/conteúdo.
- Backend de imagem é somente leitura: abrir com escrita → `STATUS_ACCESS_DENIED`;
  qualquer escrita que chegue ao backend → `STATUS_MEDIA_WRITE_PROTECTED`.

### Query

`FileBasicInformation` (0x28), `FileStandardInformation` (0x18),
`FileNameInformation` (tamanho real + texto), `FilePositionInformation` (cursor
real) e `FileNetworkOpenInformation` (0x38).  Classe desconhecida →
`STATUS_INVALID_INFO_CLASS`; buffer curto → `STATUS_INFO_LENGTH_MISMATCH` (ou
`STATUS_BUFFER_OVERFLOW` para o nome parcial).

### Lifetime

- Handle, abertura e node são distintos; dois handles têm posições
  independentes.
- Fechar um handle não apaga o conteúdo; reabrir lê os mesmos bytes.
- Handle fechado → `STATUS_INVALID_HANDLE`; duplo close não é idempotente.
- `ObReferenceObjectByHandle`/`ObfDereferenceObject` usam o mesmo contador.

## Deliberadamente fora de escopo

- IRP/IO_STACK_LOCATION/MDL e o pipeline assíncrono do I/O Manager.
- NTFS (alocação, atributos estendidos, reparse points, oplocks, ECPs,
  seções cacheadas).
- Um backend POSIX/host: nenhum caminho NT é convertido em caminho Linux.
- Case folding Unicode completo: a comparação é ASCII case-insensitive;
  o restante é comparado exatamente (limitação registrada).
- `ZwQueryDirectoryObject` continua um namespace separado e mínimo.

## Limitações do modelo (declaradas)

- **Namespace plano.** O store é uma tabela de nós por caminho canônico; não há
  árvore de diretórios. Um `create` não exige que o diretório pai exista, e
  `ZwQueryDirectoryObject` continua um namespace separado.  Isso é uma
  simplificação do *store*, não do contrato: abertura, share, acesso, offsets,
  EOF e queries usam as regras NT.
- **Posição com offset explícito.** O contrato adotado é o documentado: o
  offset explícito posiciona a transferência e **não** move o cursor; o cursor
  (`FilePositionInformation`) avança apenas quando `ByteOffset` é NULL (ou
  `FILE_USE_FILE_POINTER_POSITION`) numa abertura síncrona.  Está testado nas
  duas direções (`test_file_api`).
- **`FILE_APPEND_DATA`.** O append ocorre quando a abertura tem
  `FILE_APPEND_DATA` sem `FILE_WRITE_DATA`; a posição usada é o tamanho atual.
  Escritas normais continuam por offset.
- **Sem I/O assíncrono.** `ByteOffset` NULL numa abertura não síncrona é
  `STATUS_INVALID_PARAMETER`; não há cursor implícito inventado.

## Correções de contrato da auditoria

A auditoria independente do código (posterior ao commit `b02dfef`) encontrou e
corrigiu:

1. **Leitura de comprimento zero com buffer nulo.** `lwk_fs_read` checava o
   destino antes do comprimento; o adapter passa `NULL` quando `Length == 0`,
   então um read de 0 bytes devolvia `STATUS_INVALID_PARAMETER`.  Agora
   `requested == 0` é `STATUS_SUCCESS` com 0 bytes.
2. **Leitura de diretório.** A checagem de `ops == NULL` vinha antes da de
   diretório e devolvia `STATUS_INVALID_PARAMETER`; o contrato é
   `STATUS_INVALID_DEVICE_REQUEST`.
3. **Truncar sem direito de escrita.** `FILE_OVERWRITE`/`FILE_OVERWRITE_IF`/
   `FILE_SUPERSEDE` exigem `FILE_WRITE_DATA`/`FILE_APPEND_DATA`; antes um open
   somente leitura truncava o arquivo.
4. **`ZwQueryInformationFile` publicava o `IO_STATUS_BLOCK` duas vezes** quando
   havia falha (status de sucesso com `Information` e depois status de erro).
   Agora há uma publicação por chamada.
5. **Share nos dois sentidos** ganhou teste explícito: a abertura nova precisa
   permitir, no seu `ShareAccess`, o acesso já concedido à abertura anterior.

## Resultado no alvo (1,5M, caminho real)

```text
driver_status=0xC000007A (STATUS_PROCEDURE_NOT_FOUND)  crashed=0
steps=1.499.697
N2 0x165933C -> 0x30046F   Z 0xD59863   N5 0xD5A7F0 -> 0xCC63E5
[SSE_MEMORY_EMULATIONS] count=1569   [PRIV_REG_EMULATIONS] count=1
```

A rota é a mesma do KE.  O terminal mudou de `0xC0000365` para `0xC000007A`
(observação, não alvo); a causa provável é resolução de
import/procedimento e fica registrada em `proxy.md` §7.

## Testes

| teste | cobre |
|---|---|
| `test_file_names` | alias declarado, normalização, `..` sem escape, RootDirectory, leitura contada (sem NUL), estrutura inválida |
| `test_fs_core` | 6 disposições, share, access, offset, EOF, buraco, append, 5 classes de query, diretório, imagem RO, lifetime |
| `test_file_api` | 7 cenários ponta a ponta com `OBJECT_ATTRIBUTES`/`UNICODE_STRING`/handle/`IO_STATUS_BLOCK` guest |
| `test_file_image` | leitura do backing, `END_OF_FILE`, aliases, escrita negada |

Todos rodam também sob `-fsanitize=address` (`build-asan/`); foi assim que os
dois bugs de memória acima apareceram.

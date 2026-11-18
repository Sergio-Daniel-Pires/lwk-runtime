# Guest translation, snapshots and auditor coverage (2026-11-18)

Implementação dos Patches 1–6 do plano de contrato ambiental.  O runtime ganhou
contratos genéricos e testáveis; o auditor ganhou cobertura separada de
equivalência.  A extração de tipos privados do PDB continua externa: a
identidade PE/PDB já é capturada, mas os offsets ainda são públicos
(`layout_status=partial_known_offsets`).

## 1. Classificação tipada da tradução (Patch 1)

`guest_ptr_result_t` ganhou `status` (campo append; ABI compatível):

```c
typedef enum {
    LWK_TRANSLATE_OK = 0,
    LWK_TRANSLATE_UNMAPPED,
    LWK_TRANSLATE_OUT_OF_BOUNDS,
    LWK_TRANSLATE_PERMISSION_DENIED,
    LWK_TRANSLATE_ADDRESS_CLASS_MISMATCH,
    LWK_TRANSLATE_OVERFLOW,
    LWK_TRANSLATE_INTERNAL_ERROR
} lwk_translate_status_t;
```

Precedência em `runtime_guest_to_host()`:

1. `guest_va + length` estoura 64 bits → `OVERFLOW`.
2. `guest_va == 0` → `UNMAPPED`.
3. região registrada: offset/intervalo fora → `OUT_OF_BOUNDS`; permissão
   ausente → `PERMISSION_DENIED`; tradução falhou com permissão presente →
   `INTERNAL_ERROR`.
4. fallback estrito sem região → `UNMAPPED`.
5. endereço de classe incompatível (host backing, inteiro pequeno, VA
   truncado) → `ADDRESS_CLASS_MISMATCH`.
6. sem região → `UNMAPPED`.

`fail_reason` continua para log; o código não decide por string.
`lwk_translate_status_name()` dá o nome estável.  A primeira consulta é o
registro de regiões; as faixas numéricas são fallback legado só em `native`.

## 2. `UNICODE_STRING` guest (Patch 2)

```c
typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t ReservedPadding;
    uint64_t Buffer;              /* guest VA */
} LWK_GUEST_UNICODE_STRING64;
```

`_Static_assert` garante 16 bytes e `Buffer` em +0x8.  API:

```c
int lwk_guest_unicode_string_build(LWK_GUEST_UNICODE_STRING64* out,
                                   LWK_GUEST_OBJECT* storage,
                                   const uint16_t* units, size_t count,
                                   int nul_terminate);
lwk_string_status_t lwk_guest_unicode_string_validate(
    const LWK_GUEST_UNICODE_STRING64* in,
    const uint16_t** units, size_t* count);
```

O builder aloca buffer guest, copia UTF-16, adiciona terminador opcional,
preenche `Length` (sem terminador), `MaximumLength` (capacidade) e `Buffer`.
O validator rejeita `Length > MaximumLength`, `Length` ímpar, `Buffer` nulo com
`Length > 0` e buffer não traduzível.  String vazia com `Buffer=NULL` é
válida; terminador não é exigido.  `LWK_STRING_INVALID_ENCODING` fica para uma
checagem textual de surrogate (fora desta etapa).

## 3. Regiões: identidade e overflow (Patch 3)

`LwkGuestRegion` já tinha `owner_id`/`generation`; o teste confirma geração
diferente ao reutilizar `guest_base` após `unregister`.
`lwk_address_space_register` rejeita `size > UINT64_MAX - guest_base` e
sobreposição.  O alocador existente não foi substituído.

## 4. Snapshot genérico (Patch 4)

`include/nt/runtime_snapshot.h` / `src/nt/runtime_snapshot.c`:

```c
typedef struct {
    const char* run_id;
    const char* phase;
    uint64_t sequence;
    bool capture_complete;
} lwk_snapshot_context_t;

int lwk_snapshot_capture(const lwk_snapshot_context_t* context,
                         const uint64_t* region_ids, size_t region_count,
                         const char* output_path);
```

- `region_ids` são `LwkGuestRegion.generation`; `NULL`/0 captura todas.
- O JSON separa `capture.complete`, `regions[].consistent` e `unknown[]`; um
  id ausente vira `unknown` e torna a captura incompleta.
- O conteúdo é copiado para um buffer e a geração é verificada antes/depois;
  região >1 MiB vira `content_omitted` e `complete=false`.
- O arquivo é escrito em `<path>.tmp.<pid>`, `fsync`, e `rename` atômico.
- `objects` fica vazio nesta camada; objetos tipados são responsabilidade do
  consumidor/auditor.

## 5. Auditor: cobertura e comparação recursiva (Patch 5)

`env_contract_audit.py` agora separa:

- `coverage`: `OBSERVED`, `NOT_OBSERVED`, `CAPTURE_GAP`, `UNKNOWN_REGION`.
- `comparison`: `EQUAL`, `DIFFERENT`, `VOLATILE_DIFFERENT`, `UNKNOWN`,
  `NOT_COMPARABLE`.

`compare_value(type_spec, left, right, context)` cobre escalares, `ptr`,
`ptr_array`, `UNICODE_STRING`, `KSYSTEM_TIME`, `utf16_fixed` e arrays; unions
sem discriminante retornam `UNKNOWN`, nunca um membro arbitrário.

`diff` emite `[ENV_COVERAGE]` e o JSON `{"rows": ..., "coverage": ...}` com
`modeled_fields`, `observed_fields`, `compared_fields`, `equal_fields`,
`different_fields`, `volatile_fields`, `unknown_fields`,
`capture_gap_fields`, `not_observed_fields`.

## 6. Identidade PE/PDB e proveniência (Patch 6)

- O schema tem `target` (`arch`, `profile`, `layout_status`, `provenance`,
  `binary_identity`) e metadados por perfil.  `binary_identity` nulo é
  permitido **somente** com `layout_status=partial_known_offsets` (ou
  `public_layout`/`unestablished`).
- `validate-schema` rejeita arquitetura desconhecida, perfil desconhecido,
  campo que ultrapassa `size` da estrutura (salvo `flexible`) e identidade nula
  declarada como confirmada.  `--identity <json>` compara SHA-256/timestamp/
  RSDS; `--require-identity` falha se não houver identidade.
- `lwk-tools/pdb_identity.py` extrai SHA-256, `TimeDateStamp` e RSDS
  GUID+Age do PE (`target_driver.sys`: SHA
  `04a449c0...c28dc188`, GUID `CA05EB3C-BFE5-47D0-90F3-68E2D95C03D0`,
  age 1).
- O que falta é a **extração de tipos** do PDB (DIA/WinDbg `dt`); a identidade
  já está registrada e pode ser usada para recusar um PDB/perfil incompatível.

## 7. Testes

- `tests/test_guest_translation_contract.c` — Patches 1–3: limites,
  overflow, permissão, unmapped, round-trip, strings e geração.
- `tests/test_runtime_snapshot.c` — Patch 4: captura selecionada, mudança entre
  snapshots, id desconhecido, arquivo temporário ausente.
- `tests/test_env_contract_audit.py` — 23 testes: N2, zeroed, arrays, strings,
  perfis, cobertura, `compare_value`, identidade/limites.
- `tests/test_pdb_identity.py` — SHA/RSDS do PE.
- `test_windows_driver_entry_contract`, `test_address_space_registry` e
  `test_guest_translation_contract` passam.

## 8. O que permanece

- Extração de tipos privados do PDB alvo (DIA/WinDbg) para substituir
  `layout_status=partial_known_offsets`.
- `KUSER`/`KPCR`/`KPRCB` no snapshot do harness.
- O bloqueio funcional do N5 (`0xD5A7F0`): o estado do estágio N2 (nomes da
  LDR/pool/mixer) ainda é o suspeito; ver `proxy.md` §7.  `BaseDllName` já
  passa; o `FullDllName` completo crasha no large-copy do caller `0x189A55`
  (72 bytes do path no LWK vs 92 bytes de uma seção no KE).

## 9. Arquivos

| arquivo | mudança |
|---|---|
| `include/nt/guest_ptr.h` | enum, `status`, `lwk_translate_status_name` |
| `src/nt/guest_ptr.c` | classificação tipada, bounds/permissão antes da tradução |
| `include/driver/driver_entry_env.h` | `LWK_GUEST_UNICODE_STRING64`, builder/validator |
| `src/driver/driver_entry_env.c` | implementação do builder/validator |
| `include/nt/runtime_snapshot.h` | API de snapshot genérico |
| `src/nt/runtime_snapshot.c` | captura JSON atômica por região |
| `tests/test_guest_translation_contract.c` | Patches 1–3 |
| `tests/test_runtime_snapshot.c` | Patch 4 |
| `lwk-tools/env_contract_audit.py` | cobertura, `compare_value`, P6 |
| `lwk-tools/windows_env_schema.json` | `target`/`binary_identity`/perfis |
| `lwk-tools/pdb_identity.py` | SHA/RSDS do PE |
| `lwk-tools/tests/test_env_contract_audit.py` | 23 testes |
| `lwk-tools/tests/test_pdb_identity.py` | identidade PE/PDB |

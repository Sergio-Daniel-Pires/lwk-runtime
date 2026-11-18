# Guest translation and UNICODE_STRING contract (2026-11-18)

Implementação dos Patches 1–3 do plano de contrato ambiental: classificação
tipada de tradução, `UNICODE_STRING` guest e identidade/overflow de regiões.
Os Patches 4–6 (snapshot genérico, diff recursivo/cobertura, PDB) permanecem
como próximo passo.

## 1. Classificação tipada da tradução (Patch 1)

`guest_ptr_result_t` ganhou `status` (campo append; ABI compatível) e o enum:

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

`fail_reason` continua existindo para log, mas o código não deve decidir por
string. `lwk_translate_status_name()` fornece o nome estável.

O tradutor não depende de `guest_va >= 0xFFFF800000000000`: a primeira consulta
é o registro de regiões; as faixas numéricas são fallback legado apenas em
modo `native`.

## 2. `UNICODE_STRING` guest (Patch 2)

Layout explícito de 16 bytes, independente de `wchar_t` do host:

```c
typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t ReservedPadding;
    uint64_t Buffer;              /* guest VA */
} LWK_GUEST_UNICODE_STRING64;
```

`_Static_assert` garante `sizeof == 16` e `Buffer == 8`.

API em `include/driver/driver_entry_env.h` / `src/driver/driver_entry_env.c`:

```c
int lwk_guest_unicode_string_build(LWK_GUEST_UNICODE_STRING64* out,
                                   LWK_GUEST_OBJECT* storage,
                                   const uint16_t* units, size_t count,
                                   int nul_terminate);
lwk_string_status_t lwk_guest_unicode_string_validate(
    const LWK_GUEST_UNICODE_STRING64* in,
    const uint16_t** units,
    size_t* count);
```

- O builder aloca o buffer com `lwk_guest_kernel_alloc`, copia os code units,
  adiciona terminador opcional de 2 bytes, preenche `Length` (sem terminador),
  `MaximumLength` (capacidade) e `Buffer` (guest VA).
- `validate` lê o descriptor, rejeita `Length > MaximumLength`, `Length` ímpar,
  `Buffer` nulo com `Length > 0` e buffer não traduzível.  String vazia com
  `Buffer=NULL` é válida; o contrato não exige terminador.
- A validação é estrutural (descriptor/buffer).  `LWK_STRING_INVALID_ENCODING`
  fica reservado para uma checagem textual de surrogate, que não é requisito
  desta etapa.

## 3. Regiões: identidade e overflow (Patch 3)

O registro já tinha `owner_id` e `generation`; o teste novo confirma que
reutilizar o mesmo `guest_base` após `unregister` produz geração diferente.
`lwk_address_space_register` rejeita `size > UINT64_MAX - guest_base` e
sobreposição.  O alocador `lwk_guest_kernel_alloc` já valida alinhamento e
overflow do cursor; não foi substituído.

## 4. Testes

`tests/test_guest_translation_contract.c` (novo, CTest
`guest_translation_contract`):

- primeiro byte, último byte, intervalo que ultrapassa o fim;
- endereço não mapeado, overflow de `va+length`;
- escrita em região read-only;
- guest → host → guest;
- `UNICODE_STRING` ASCII, vazia com/sem buffer, `Length` ímpar,
  `Length > MaximumLength`, `Buffer` nulo com `Length > 0`;
- geração diferente na reutilização e registro com overflow rejeitado.

`tests/test_address_space_registry.c` e
`tests/test_windows_driver_entry_contract.c` continuam passando.

## 5. O que falta

- **Patch 4:** snapshot genérico por região/fase, com estado
  `conhecido/desconhecido/não capturado` separado e escrita atômica.
- **Patch 5:** diff recursivo (`compare_value(type_spec, left, right)`) e
  contadores `modeled/observed/compared/equal/different/unknown/capture_gap`.
- **Patch 6:** identidade PE/PDB (SHA-256, timestamp, RSDS GUID+Age) e
  `layout_status`/`provenance` no schema; rejeitar perfil incompatível.
- **KUSER/KPCR no snapshot** e o decode de nome do loader-entry (bloqueio N5)
  continuam no relatório do `proxy.md`.

## 6. Arquivos

| arquivo | mudança |
|---|---|
| `include/nt/guest_ptr.h` | enum, `status`, `lwk_translate_status_name` |
| `src/nt/guest_ptr.c` | classificação tipada, bounds/permissão antes da tradução |
| `include/driver/driver_entry_env.h` | `LWK_GUEST_UNICODE_STRING64`, builder/validator |
| `src/driver/driver_entry_env.c` | implementação do builder/validator |
| `tests/test_guest_translation_contract.c` | 20+ asserções dos Patches 1–3 |
| `CMakeLists.txt` | target/CTest `guest_translation_contract` |

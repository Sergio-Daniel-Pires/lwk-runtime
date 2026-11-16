# Referência LWK até o security cookie (e o que o lado Windows precisa cobrir)

Artefato: `lwk-f4skip-633k.rktrace` (raiz do projeto)

```text
base            0x140000000
records         633.700   (619 blocos)
último seq      633.699  -> RVA 0x5A550
tamanho         27,7 MB
driver_status   0xC0000365    crashed=0    steps_captured=633.695
```

Parâmetros da captura:

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=633700 \
LWK_TRACE_IGNORE_PAIRS=0x142D3A8FB:0x142D3A900   # SÓ o frame 4
LWK_RKTRACE=lwk-f4skip-633k.rktrace
./build-opt/test_target_driver_entry_experimental
```

## O ponto exato que a captura alcança

O trace termina dentro de `__security_init_cookie`, no `.text`:

```text
633692  0x5A534  75 22                jne 0x5A558        (cookie == default)
633693  0x5A536  0F 31                rdtsc              <- init
633694  0x5A538  48 C1 E2 20          shl rdx,32
633695  0x5A53C  48 8D 0D F5 4C 05 00 lea rcx,[0x1400AF238]
633696  0x5A543  48 0B C2             or rax,rdx
633697  0x5A546  48 33 C1             xor rax,rcx        (cookie = tsc ^ &cookie)
633698  0x5A549  48 89 05 E8 4C 05 00 mov [0x1400AF238],rax
633699  0x5A550  66 44 89 05 ...     mov [0x1400AF23E],r8w
```

Ou seja: a referência LWK cobre o **frame 4 pulado** e vai até a **gravação do
cookie**, incluindo o ramo `0x5A534` (que só é tomado quando o cookie ainda é
o default `0x2B992DDFA232`).

## O que o lado Windows tem que fazer

Para comparar **até esse ponto**, a captura Windows precisa **conter o mesmo
trecho**: `.text` `0x5A518..0x5A570` (init do cookie) — não basta parar antes.

Estado atual: `real-800k.htrace` **não chega lá**. Os 800.000 records cobrem
RVA `0x2CB1FEF..0x32C2EF0` (100% `.riot1`), então a captura termina antes de o
CRT executar `__security_init_cookie`. Consequência:

- a comparação LWK × Windows **até o cookie** exige uma captura Windows maior
  (ou uma captura que inclua explicitamente o `.text` `0x5A5xx`);
- até que essa captura exista, a comparação só pode ser:
  - **posicional** (mesma sequência de instruções por RVA, quando os dois
    traces cobrem o mesmo trecho), e
  - **semântica** no ponto do cookie (valor de `[0x1400AF238]`, `~cookie` em
    `0xAF240`, registradores no `0x5A534`).

## Como verificar se uma captura Windows cobre o ponto

```text
python3 - <<'PY'
import sys; sys.path.insert(0,'lwk-tools')
from validate_htrace import iter_records
base = 0xFFFFF802A31EC000          # base do real-800k.htrace
lo, hi = base + 0x5A518, base + 0x5A570
hit = sum(1 for r in iter_records('real-800k.htrace') if lo <= r['rip'] < hi)
print('records no trecho do cookie:', hit)
PY
```

`hit == 0` significa que a captura não serve para comparar o cookie; é preciso
regravar com mais records/até o `.text`.

## Comparação

Com as duas capturas cobrindo o trecho:

```text
python3 lwk-tools/compare_traces.py \
  --lwk-rktrace lwk-f4skip-633k.rktrace \
  --htrace real-<nova>.htrace \
  --lwk-base 0x140000000 --htrace-base 0xFFFFF802A31EC000
```

Critério de sucesso até o cookie: a sequência de RVAs alinha até `0x5A550` e,
no `0x5A534`, os dois lados tomam o **mesmo** ramo (com o cookie default
`0x2B992DDFA232`, o `jne` não é tomado).

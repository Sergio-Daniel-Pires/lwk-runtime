# `.riot1` — seletor de modo de cópia (`r12 = X mod 6`)

Registro do primeiro desvio de fluxo com os kernels fixados (chunk 9281,
`docs/lwk_ke_alignment.md` §8.8).  Não é estado da VM: `r12` escolhe **a
largura de uma cópia de memória**.

## 1. O bloco que calcula o modo

O valor vem de um índice MBA sobre o frame, que carrega um dividendo; `div 6`
deixa o resto em `edx`, e uma cadeia de `cmov` entrega o resto em `r12`.

```c
/* 0x30DF8DD .. 0x30DFA37 — hash de frame (MBA) */
uint32_t a   = *(uint32_t *)(rsp + 0x218);      /* semente A */
uint32_t b   = *(uint32_t *)(rsp + 0x128);      /* semente B */
uint32_t c   = *(uint32_t *)(rsp + 0x1e0);      /* semente C */
uint32_t h   = ((a & b) & c) * 0x1C746407u;
h = ~(h + r8d) & edx;                           /* edx = dword [rsp+0x38] */
h = ~h;
h = h * r11d;
h = h + esi + r8d;
uint32_t idx = h * 0xE10A1AD0u;                 /* imul eax, ecx, 0xE10A1AD0 */
uint64_t slot = *(uint64_t *)(rsp + idx + 0xd0);/* rax = [rsp + rax + 0xd0] */

/* 0x2D12DF6 .. 0x2D12E05 — divisão */
uint32_t dividend = *(uint32_t *)(rsp + 0x70);  /* eax */
uint32_t divisor  = *(uint32_t *)(rsp + 0x1c8); /* ecx  (medido: 6) */
uint32_t rem      = dividend % divisor;         /* div ecx -> edx */
*(uint64_t *)(rsp + 0x128) = rem;               /* guarda o resto */

/* 0x2D31DDB .. 0x2D31DE8 — seleção obfuscada (cmov) */
uint32_t cand = *(uint32_t *)(rsp + 0x48);
uint32_t mode = cand;
if (ZF_from_test_dx_0xc00) mode = edi;          /* cmove r12d, edi */
if (edi == 0)              mode = cand;         /* test edi,edi; cmove */
r12 = mode;                                     /* 0..5 */
```

Medido nos dois lados (chunk 9281, passo 1854):

| | dividendo | `% 6` | caso |
|---|---:|---:|---|
| LWK | `0x235A890C` = 593.135.884 | **4** | qword |
| KE | `0x449C074D` = 1.151.076.173 | **5** | `rep movsb` |

## 2. O switch

```c
switch (r12) {                    /* 0x2D31F25 em diante */
case 3:  goto copy_dword;         /* 0x2D32663: shr ecx,2 */
case 5:  goto copy_byte;          /* 0x2D3254B: rep movsb */
case 4:  goto copy_qword;         /* 0x2D3215C: shr ecx,3 */
default: goto copy_byte_default;  /* 0x2D31D01: rep movsb + mov [rsp+0x20],r12d */
}
```

Todos escrevem no **mesmo destino** (`[rsp+0x80]`), a partir da **mesma fonte**
(`rax`), com o tamanho em `[rsp+0x28]` — muda só o caminho.

## 3. Os dois sucessores que divergiram

```c
/* caso 5 — escolhido pelo KE (0x2D3254B) */
src = rax;
dst = (uint8_t *)(rsp + 0x80);
len = *(uint64_t *)(rsp + 0x28);
memcpy_byte(dst, src, len);          /* rep movsb */
*(uint32_t *)(rsp + 0x20) = 5;       /* registra o modo */
goto 0x2D31D74;                      /* continuação comum */

/* caso 4 — escolhido pelo LWK (0x2D3215C) */
n   = ecx >> 3;                      /* número de qwords */
rdx = 0;
r10 = *(uint64_t *)(rsp + 0x30);
if (rcx == rdx) goto 0x2D3289E;      /* nada a copiar */
goto 0x2D322B7;                      /* laço de cópia por qword */
```

## 4. Leitura

- `FATO` — o `jne`/`je` que diverge troca **estratégia de cópia**, não dado.
- `FATO` — a mutação que forçou `r12=5` no KE **não mudou o terminal**
  (`0xC0000022`), e no LWK o caminho também segue.
- `HIPÓTESE` — a escolha depende da classe de alinhamento/tamanho, que difere
  entre os ambientes porque os endereços diferem (base do módulo
  `0x140000000` × `0xFFFFF800019DB000`; pools `0x7000…` × `0xFFFFF800…`).
- `HIPÓTESE` — o resultado da cópia converge na continuação comum
  (`0x2D31D74`); o fluxo, não (os laços têm contagens de instrução diferentes).

Fechar as hipóteses exige comparar **memória** no ponto de convergência — o
domínio que os checkpoints CV1 ainda não têm (`CPU_RAW`/`MEMORY` = UNKNOWN).

## 5. Como reproduzir

```text
# desvio
python3.10 lwk-tools/chunk_verify.py <lwk>.lchunk <ke>.kchunk \
  --flow-only --allow-profile-mismatch
python3.10 lwk-tools/chunk_divergence_dump.py --trace <run>.rktrace \
  --map <run>.map.json --chunk 9281 --kchunk <ke>.kchunk --km-dump <dump>.err

# modo de cópia
python3.10 lwk-tools/triton_trace_semantics.py --trace <run>.rktrace \
  --start-idx 38064000 --end-idx 38071000 --outdir out/<prov> --jobs 1
python3.10 lwk-tools/trace_provenance.py out/<prov>/semantic_events.jsonl \
  --out-prefix out/<prov>/r12 --at-idx 38067060 --explain-reg r12
```

# SOP — verificação de divergência LWK × Kernemul (chunk → valor → causa)

Este é o procedimento canônico para responder "onde o LWK e o KE divergem, e
por quê" sem chutar, sem forçar terminal e sem script de ocasião.  Ele existe
porque os dois primeiros casos reais (`0xFF90DD`, `0x2CC3D75`) mostraram que o
comparador de fluxo acha a **primeira consequência**, não a causa.

Todas as ferramentas citadas são canônicas e vivem em `lwk-tools/`.  Nada aqui
pede código novo; o único knob novo é `LWK_MUT_REG_AT` no harness (§7).

---

## 0. Pré-requisitos (a parte que já custou caro)

1. **Mesma imagem de kernel nos dois lados.** O LWK imprime
   `[NT_KERNEL_PE] ... path=...`; o KE imprime
   `mapped ntoskrnl.exe at 0x...-0x... (size 0x...)`.  Compare **hash e
   tamanho**.  Exporte sempre
   `LWK_NTOSKRNL_PATH=<fs_x86_64 do KE>/Windows/System32/ntoskrnl.exe`:
   `LWK_NT_MODE=image` sozinho segue `current.json`, que muda quando um kernel
   novo é baixado (2026-11-25: `71be168d…` -> `182020eb…`, 445 diffs no 1M).  Kernels diferentes mudam qualquer byte que o guest leia do
   kernel e fabricam divergências que não são de modelo
   (`docs/lwk_ke_alignment.md` §8.7: alinhar o kernel moveu o primeiro desvio
   de 8,2M para 38M de instruções).
2. **Mesmo driver** (md5) e mesmo `fs_x86_64` de partida.  O fs é persistente
   entre execuções do KE: cada run deixa arquivos diferentes e muda a
   numeração de passos.  Para repetir uma janela por índice, use uma cópia
   limpa do fs.
3. **Mesmo conjunto de opções do emissor**: `insn`, 4096, `9C,9D`, mesmo
   `IMAGE_SIZE`, e `WRITES`/`CTRL` quando forem comparados.
4. **KE precisa de `KERNEMUL_RIP_TRACE=1`.** Sem ele o hook que alimenta o
   emissor não é instalado: não há `.kchunk` nem dump.

## 1. Captura

> Use `lwk-tools/run_pinned.sh lwk <outdir> [steps]` e
> `lwk-tools/run_pinned.sh ke <outdir>`: o runner aplica a tabela de pins
> (kernel sha256, TSC, relógio, pilha, KPCR, fila do lock, pool, namespaces) e
> falha antes de rodar se o kernel não for o esperado.

LWK (sem ignore-pairs, senão o primeiro mismatch é buraco de instrumentação):

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_RKTRACE=out/<run>.rktrace \
LWK_CHUNK_OUT=out/<run>.lchunk LWK_CHUNK_KIND=insn LWK_CHUNK_EVERY=4096 \
LWK_CHUNK_IGNORE_OPCODES=9C,9D LWK_CHUNK_IMAGE_SIZE=0x32EE000 \
LWK_CHUNK_BASE=0x140000000 ./build-opt/test_target_driver_entry_experimental
```

KE:

```text
KERNEMUL_VCPUS=1 KERNEMUL_DETERMINISM=1 KERNEMUL_RDTSC_VALUE=0x186529B8A004E0 \
KERNEMUL_RIP_TRACE=1 KERNEMUL_CHUNK_OUT=out/<ke>.kchunk \
KERNEMUL_CHUNK_KIND=insn KERNEMUL_CHUNK_EVERY=4096 \
KERNEMUL_CHUNK_IGNORE_OPCODES=9C,9D KERNEMUL_CHUNK_IMAGE_SIZE=0x32EE000 \
./build-x64/kernemul target_driver.sys
```

## 2. Comparação de fluxo

```text
python3.10 lwk-tools/chunk_verify.py <lwk>.lchunk <ke>.kchunk \
  --flow-only --allow-profile-mismatch --lookahead 64
```

- `Status: ALIGNED` → nada a fazer.
- `DIVERGED` → anote `Aligned`, `First mismatch: chunk K`, `First divergent
  RVA`.  Comece a investigação **no chunk K**, nunca no RVA, porque o chunk é
  a unidade que os dois emissores compartilham.

## 3. Janela do KE para o chunk K (um rerun)

```text
python3.10 lwk-tools/rktrace_chunk_map.py <run>.rktrace <run>.map.json \
  --limit-steps $(( (K+8)*4096 ))

python3.10 lwk-tools/chunk_divergence_dump.py --plan --chunk K \
  --trace <run>.rktrace --map <run>.map.json --kchunk <ke>.kchunk \
  --kernemul-dir /root/workplace/kernemul \
  --kernemul-bin build-x64/kernemul \
  --extra-env KERNEMUL_VCPUS=1,KERNEMUL_DETERMINISM=1,KERNEMUL_RDTSC_VALUE=0x186529B8A004E0
```

> `--plan` já emite `RIP_TRACE`, `IMAGE_SIZE`, `DUMP_TEXT`, `STOP_AFTER_DUMP` e
> o argumento da imagem (antes não emitia — `docs/lwk_ke_alignment.md` §8.5).
> Não rode `--plan` sem conferir isso no header do `.kchunk`.

Se a numeração puder ter derivado (fs mexido), abra a janela: use
`DUMP_FROM = first_seq(K) - 100000` e `DUMP_STEPS = 250000`; o analisador
ancora.

## 4. Nomear a instrução

```text
python3.10 lwk-tools/chunk_divergence_dump.py \
  --trace <run>.rktrace --map <run>.map.json --chunk K \
  --kchunk <ke>.kchunk --km-dump <dump>.err --context 8
```

Saída: `[DIFF]` com o RVA e os registradores dos dois lados.  **Registradores
diferentes não são a divergência** — o critério é o RVA/sucessor.

## 5. Classificar antes de explicar

Perguntas, nesta ordem:

1. O sucessor muda por **condição** (jcc/cmov) ou por **alvo indireto**?
2. A condição depende de flags?  Quais bits?  (`rflags L` × `rflags K`)
3. A flag é de CPU ou **sintetizada** pela VM?  Procure no bloco o padrão
   `shl rX,6; or rax,rX; or r9,rax` (é assim que o packer monta imagem de
   flags).
4. Se for flag de CPU: ela veio de `pushfq`/`popfq`?  Nesse caso ligue/desligue
   o TF só naquele bloco (`LWK_TRACE_IGNORE_PAIRS=0x<start>:0x<exit>`) e veja
   se o destino muda.  Se não mudar, **não é** vazamento do harness.
5. Compare a **distribuição** do branch nos dois streams (contagem de
   ocorrências por sucessor).  Se as proporções são parecidas, é uma iteração
   divergente, não inversão sistemática.

## 6. Causa: janela semântica + provenance

Janela reduzida (nunca o trace inteiro — 470M eventos dariam centenas de GB):

```text
python3.10 lwk-tools/triton_trace_semantics.py --trace <run>.rktrace \
  --start-idx <raw_start-2000> --end-idx <raw_end+2000> \
  --outdir out/<run>-prov-K --jobs 1 --progress-every 1000
```

Depois:

```text
python3.10 lwk-tools/trace_provenance.py out/<run>-prov-K/semantic_events.jsonl \
  --out-prefix out/<run>-prov-K/<alvo> \
  --at-rip 0x<VA-da-instrução> --explain-reg <reg>
# ou --explain-slot <offset-de-rsp>   (sem 0x, é RSP+offset no instante alvo)
```

Leia `<alvo>.chain.txt` (cadeia) e `<alvo>.explain.txt` (árvore).  Folhas
`EXTERNAL_MEM_INPUT`/`INPUT_REG` com `PREWINDOW`/`TRACE_BOUNDARY_ROOT` dizem
que a causa está antes da janela: estenda a janela para trás ou pare e
registre (não invente a causa).

## 7. Provar causalidade (mutação)

Regra: mute o lado que você **não** está investigando, ou mute os dois em runs
separados; sempre com escopo (chunk/ocorrência) e sempre medindo o efeito no
`chunk_verify`.

KE (oráculo), por chunk:

```text
KERNEMUL_MUTATIONS="force_flag:0x<RVA>:0x<mask>:0x<value>:chunk=<K>"
```

LWK (knob genérico, `LWK_MUT_REG_AT`):

```text
LWK_MUT_REG_AT=<rva-hex>:<REG>:<value-hex>[:<occurrence>]
# exemplo: LWK_MUT_REG_AT=2D3204C:R12:5:1
```

Semântica: aplica na N-ésima execução do RVA (default 1), **antes** do
snapshot do passo, então guest e trace veem o valor.  O log
`[MUTATION] reg_at applied ... step=` diz onde caiu; se o `step` não for o do
chunk investigado, ajuste a ocorrência.

Dois caminhos de entrega, um único contador de ocorrência:

| contexto | caminho | evidência |
|---|---|---|
| single-step global (`g_single_step_disabled=0`) | handler de passo | `[MUT_REG_AT_PATH] mode=single_step`, `via=single_step` |
| `LWK_TRACE_ALLOW_PAIRS` e RVA **dentro** de uma região | handler de passo | idem |
| `LWK_NO_SINGLE_STEP=1`, ou RVA **fora** das regiões | execute HWBP nativo (`HW_BREAKPOINT_X`, `perf_event_open`) | `[MUT_REG_AT_HWBP_SETUP] ... mode=native`, `via=hwbp` |

O caminho nativo é armado antes da entrada no guest, ocupa um dos 4 slots de
debug (`owner=mut_reg_at`, liberado na aplicação e no cleanup) e não mexe no
TF.  Em run nativo `step=0` (o contador de passos não avança): use só para
provar causalidade de valor, não para localizar a instrução no trace.  Como
exatamente um caminho fica armado por run, a execução N não é contada duas
vezes.

Critério de sucesso: `chunk_verify` passa do chunk K para K+n.  Se o terminal
não muda, o branch **não** é a causa do status — registre isso, porque é a
informação mais útil do teste.

## 8. Registrar

- `docs/lwk_ke_alignment.md`: seção nova com números, tabela dos dois lados,
  classificação (FATO/OBSERVAÇÃO), e o que fica aberto.
- `proxy.md` §3.2 (estado atual) e §7 (aberto).
- Artefatos caros em `out/` (nunca `/tmp`): `.rktrace`, `.lchunk`, `.kchunk`,
  dumps, janelas semânticas, provenances.  `out/` é ignorado pelo git.
- Commit nos dois repos na ordem: `lwk-tools` primeiro, depois o pai.

## 9. Armadilhas conhecidas

| sintoma | causa |
|---|---|
| primeiro mismatch no chunk 144 | buraco de `LWK_TRACE_IGNORE_PAIRS` — captura parcial |
| `--plan` gera comando que não escreve nada | falta `RIP_TRACE`/`IMAGE_SIZE`/`DUMP_TEXT` (corrigido em §8.5) |
| dump vazio com `DUMP_FROM` | numeração do KE mudou (fs persistente) — use janela larga |
| divergência que "some" ao trocar o kernel | assimetria de ambiente, não de modelo |
| regs diferentes desde o início do chunk | endereços de stack/módulo diferem por construção; compare semântica, não bruto |
| allow-pair muda tudo | execução nativa não reproduz o single-step (200k passos × 470M) |

## 10. Onde isto está referenciado

- `AGENTS.md` → "Investigation Order" aponta para este SOP.
- `docs/chunk_verifier_comparison.md` → detalhes do `chunk_verify` e do
  `chunk_divergence_dump`.
- `docs/lwk_ke_alignment.md` → mapa de divergências e casos resolvidos.

---

## Anexo A — exemplo real completo (chunk 9281, `r12 = X mod 6`)

Serve como gabarito do §5/§6: o desvio não era flag, era **modo de cópia**.
Detalhes e tabela de casos em `docs/riot1_copy_modes.md`.

Seletor (bloco anterior ao branch):

```c
/* 0x30DF8DD..0x30DFA37: hash MBA sobre o frame */
uint32_t h = ((*(u32*)(rsp+0x218) & *(u32*)(rsp+0x128)) & *(u32*)(rsp+0x1e0))
           * 0x1C746407u;
h = ~(h + r8d) & *(u32*)(rsp+0x38);
h = ~h;
h = h * r11d + esi + r8d;
uint64_t slot = *(u64*)(rsp + (h * 0xE10A1AD0u) + 0xd0);

/* 0x2D12DF6: divisão que produz o índice */
uint32_t dividend = *(u32*)(rsp + 0x70);
uint32_t divisor  = *(u32*)(rsp + 0x1c8);   /* 6 */
uint32_t rem      = dividend % divisor;
*(u64*)(rsp + 0x128) = rem;

/* 0x2D31DDB: cmov obfuscado entrega o resto em r12 (0..5) */
```

Sucessores medidos:

```c
/* caso 5 (KE): 0x2D3254B */
memcpy_byte((u8*)(rsp+0x80), (u8*)rax, *(u64*)(rsp+0x28)); /* rep movsb */
*(u32*)(rsp+0x20) = 5; goto 0x2D31D74;

/* caso 4 (LWK): 0x2D3215C */
n = ecx >> 3; rdx = 0; r10 = *(u64*)(rsp+0x30);
if (rcx == rdx) goto 0x2D3289E; else goto 0x2D322B7;  /* laço de qword */
```

Números: dividendo LWK `0x235A890C` (mod 6 = 4) × KE `0x449C074D` (mod 6 = 5);
caso 4 = qword × caso 5 = `rep movsb`; mesmo destino, mesma fonte, mesmo
tamanho.  Mutação `force_flag:0x2D3204C:...` no KE alinhou 3 chunks e **não**
mudou o terminal — sinal de que a escolha é estratégia, não semântica.

Lição para o próximo caso: antes de caçar a raiz de um índice, olhe **o que o
switch faz com ele**.  Se todos os casos convergem no mesmo efeito, o desvio é
ruído de caminho e a pergunta certa passa a ser "por que a classe mudou"
(alinhamento/tamanho/ambiente), não "por que o valor mudou".

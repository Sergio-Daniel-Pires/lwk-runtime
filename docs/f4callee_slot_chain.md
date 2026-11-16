# Cadeia do slot do chunk 165 (F4 callee → `[rsp+0x2E0]` → `jmp rax`)

Status: observação experimental, 2026-11-16.  Complementa
`proxy.md §0.1` e `docs/chunk_verifier_comparison.md` ("Chunk 165").

## Resumo

O alvo divergente do `jmp rax` (RVA `0x165933C`) não é calculado no trecho
traçado: ele vem de um **slot de stack** escrito **dentro do callee do F4**
(os ~181M steps executados com TF desligado e fora do RKTRACE).

## O slot

```text
leitura (chunk 165, índice 247 do chunk; kept 676.087):
  RVA 0x216D3C5   mov rax,[rsp+0x268]
  LWK  rsp=0x6000007FD120  -> slot 0x6000007FD388
  KM   rsp=0xFFFFF80004CD6040 -> slot 0xFFFFF80004CD62A8

valor lido:
  LWK 0x2ABA93E073ED4779
  KM  0x7FACBBE173ED4679      (XOR = 0x5516280100000100)
```

Esse valor é depois gravado em `[rsp+0x280]` e compõe o `rax` do `jmp` no
step 3595 do chunk.

## Writer: está no callee, não no trecho traçado

- Scan do stream inteiro (7.621.156 steps traçados) por stores no slot
  `0x6000007FD388`: **8 stores**, todas em kept `6,33M..7,57M`, isto é,
  **depois** da leitura (reuso posterior do slot).
- Scan de `push`/`push imm`/`call` nos chunks 120..166: **nenhum** hit.
- Conclusão: o writer ocorre no callee do F4 (`prev_rip=0x142D3A8FB`).

## Watch de escrita (LWK) dentro do callee

```text
LWK_HWWRITE_EA=0x6000007FD388 LWK_HWWRITE_STEP=1 LWK_HWWRITE_DUMP_ALL=1
  [HWWRITE] ... prev_rip=0x0000000142D3A8FB step=591300  (entrada do callee)
  4096 hits (cap do log) — o slot é reescrito continuamente
```

Writers observados (RVAs em `.riot1`) e forma da store:

```text
0x2FBA38C   and rdx,[rsp+0x618] ; mov [rsp+0x2E0],rdx      (rsp=0x6000007FD0A8)
0x2FBB2DB   not qword [rsp+0x2E8] ; ... mov [rsp+0x2E0],r10
0x2FBC7D0   ... mov [rsp+0x2E0],r10
0x2FBD826   ...
0x2FBEE31   ...
0x2DBE89D   mov [rsp+0x108],0        (zera o slot nas últimas iterações)
```

Valores gravados são hashes MBA de endereços (não ponteiros):

```text
0xFFFF89ACEF00258F  0x765310FFDA70  0xFFAAF44BC81AFF80
0xFFD9344C1DFE8980  0x40000076DAB8  ...
```

O cap de 4096 hits do log esconde a **última** escrita. Para pegá-la use o
filtro por valor (roda antes do cap):

```text
LWK_HWWRITE_EA=0x6000007FD388 LWK_HWWRITE_STEP=1 LWK_HWWRITE_DUMP_ALL=1 \
LWK_HWWRITE_VALUE=0x2ABA93E073ED4779
```

**Cuidado com o ambiente:** o valor do slot depende do RDTSC. Num run com
`LWK_STUB_OVERRIDE=rdtsc:...` o slot é escrito 279.331 vezes e **nenhuma** com
`0x2ABA93E073ED4779` (o valor pinado gera outro estado). Ou seja: o filtro tem
que rodar no **mesmo ambiente** do trace que se está analisando — aqui, **sem
pin** (o `f4fix.rktrace` foi capturado sem pin).

## Classificação preliminar

`STACK_ADDRESS` propagado por MBA — o callee deriva a entrada de tabela de
hashes do próprio `rsp` (o experimento de mover o stack confirma a
sensibilidade). Não há evidência de teste de bit alto nesse caminho: o censo de
`shr r64,47` mostrou que o site dominante opera sobre escalares ofuscados.

Falta: o **último** writer exato (RIP + 16 registradores) para fechar a
classificação e decidir a correção.

## Reprodução

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=20000000 \
LWK_TRACE_IGNORE_PAIRS=0x142D3A8FB:0x142D3A900,0x142D4AFA9:0x142CCBBDA,\
0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D7B \
LWK_HWWRITE_EA=0x6000007FD388 LWK_HWWRITE_STEP=1 \
LWK_HWWRITE_DUMP_ALL=1 LWK_HWWRITE_VALUE=0x2ABA93E073ED4779 \
./build-opt/test_target_driver_entry_experimental
```

## Janela da escrita (2026-11-16, lossless)

Chunk watch no slot (`LWK_CHUNK_WATCH=slot:0x6000007FD388:8`, `EVERY=64`)
mostra o valor `7947ED73E093BA2A` (LE de `0x2ABA93E073ED4779`) aparecendo
entre:

```text
chunk 10534  first_seq 674176  watch 0700000000000000
chunk 10535  first_seq 674240  watch 7947ED73E093BA2A   <- já com o valor
```

Ou seja, a escrita está em `[674.176, 674.240)` e o valor persiste até a leitura
em `676.087`. Com o HWBP armado em `674.170` e cap em `674.250`, os 1.145 hits
caem **todos no mesmo step traçado (674.225)**: a escrita acontece dentro de uma
região com TF desligado, no meio de uma rajada de stores.

Limite atual: o log registra o valor **lido da memória** (pré-store) para as
stores que o decoder não cobre — e `decoded=35` de `1145`. As stores dominantes
são SSE (`66 0F 7F 04 01` = `movdqa [rcx+rax], xmm0`), então o valor final
(`0x2ABA...`) não aparece como `value=` no log. Próximo passo: decodificar
`0F 7F`/`0F 11` e ler o XMM de origem no ucontext para identificar a store
exata e o dado que ela transporta.

## Se o writer for uma cadeia MBA pesada: usar as ferramentas de `lwk-tools/`

Não decodificar MBA na mão. Ordem recomendada quando o writer for identificado:

1. **Proveniência concreta (runtime)** —
   `trace_provenance.py --at-rip <RVA_writer> --explain-reg <reg>` ou
   `--explain-slot <EA>` sobre `semantic_events.jsonl` (gerado por
   `triton_trace_semantics.py`). Responde "quem escreveu este registrador/slot".
2. **Expansão simbólica do slot/região** — `griffin_slot_expansion.py`
   (S/Q/L/U), `griffin_predicate_provenance.py` (folhas exatas do predicado),
   `griffin_semantic_dag.py` (DAG tipado → visão C única),
   `griffin_region_composition.py` (pseudocódigo antes/depois).
3. **Redução com prova** — `griffin_semantic_reduce.py` (largura/alias/MBA),
   `griffin_memory_model.py` + `griffin_golden_path_smt.py` para consultas
   SemIR/Z3.
4. **Censo estrutural** (sem prova semântica) — `griffin_macro_census.py`,
   `griffin_region_metrics.py`, `griffin_semantic_triage.py`.
5. **Bloco longo** — `griffin_long_block_chunks.py` +
   `griffin_chunk_state_bridge.py` para baixar blocos longos em pedaços e
   costurar por registrador/slot.

Regra do AGENTS: `semantic_block_reducer.py` é para semântica de bloco, **não**
para proveniência — para writer, usar `trace_provenance.py`/Griffin.

## Validação independente dos domínios novos (2026-11-16)

- **WRITES ponta a ponta:** no único chunk com `wlog` completo (LWK chunk 149,
  49 writes), o digest recomputado em Python bateu exato com o `writes64` do
  emitter C (`0x30BF241B77AA77E4`). Serialização `(EA→RVA, width, value)` + FNV
  corretos.
- **MEMORY (watch):** no `dom2.lchunk`, o slot aparece `0700000000000000` no
  chunk 10534 e `7947ED73E093BA2A` (`0x2ABA93E073ED4779` LE) no 10535 —
  exatamente a janela `[674176, 674240)` achada de forma independente no
  RKTRACE. O capture lê memória real.
- **Paridade C↔Python:** 5 chunks / 1.704 writes, 0 divergências (achou e
  corrigiu um bug real: máscara `(1ULL<<64)-1` → 0 em store de 64 bits).
- **Limite:** com `WRITE_LOG=256` (máximo) **nenhum** chunk tem log completo —
  todo chunk tem >256 writes. O digest continua válido (cobre tudo), mas a
  verificação fina só é possível em chunks leves.
- **Defeitos:** `.kchunk` com a última linha truncada no `STOP_AFTER_DUMP`
  (`_Exit` sem flush); e o cap do `wlog` impede recomputar o digest em código
  write-heavy.
- **Comparação com todas as domínios:** FLOW → primeira divergência no chunk
  165; MEMORY → MATCH já no chunk 0; CPU/WRITES → divergem no chunk 0 por
  valores de ambiente (stack/base/hashes), não por código. Ou seja, sem um
  filtro de "valor derivado de ambiente consumido por controle de fluxo", os
  domínios crus não servem de sinal causal — daí o domínio `CTRL_TARGETS`.

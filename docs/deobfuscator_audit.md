# Auditoria estática do desofuscador LWK (Fase 1)

Data: 2026-11-03. Escopo: leitura de `lwk-tools/`. Nenhum driver, Triton, trace
ou reducer foi executado. Evidências são `arquivo:linha` de leitura direta.

Classificação: FATO = visto no código; OBSERVAÇÃO = comportamento não executado;
HIPÓTESE = inferência a testar.

## 1. Inventário relevante

| arquivo | linhas | papel |
|---|---:|---|
| `semantic_block_reducer.py` | 16.017 | reducer principal: IR (`SemanticIR`), MemorySSA, FactDB, ponto fixo, emissão |
| `semantic_block_reducer_v24_testing.py` | 16.105 | cópia de teste do reducer (não auditada em detalhe) |
| `apply_pe_patches.py` | 6.153 | detectores V23 (macros, `discover_indirect_target_mba`), importado pelo reducer |
| `mba_rewrite.py` | 976 | reescritor de expressões C em texto (Ghidra), 64 bits |
| `semantic_fact_engine.py` | 223 | biblioteca de fatos com nível de prova e conflitos |
| `griffin_cmov_selector.py` | 179 | modelo fixo do seletor CMOV em `0x142ADE65F..0x142ADE68D` |
| `v_bit60_slice.py` | 408 | fatia conservadora de dependência de bits em DAG de proveniência |
| `trace_provenance*.py` | 1.433 / 957 | proveniência de registradores e slots |
| `triton_trace_semantics.py` | 771 | extração semântica via Triton (não executada aqui) |
| `tests/test_analysis_tools.py` | — | único teste que importa `mba_rewrite` |

## 2. Respostas às oito perguntas

### IR tipada
**Existe.** `SemanticIR` (`semantic_block_reducer.py:2351`) tem nós `SemNode`
(`:610`) com `op`, `width`, `args`, `proof` e `value_kind`. Constantes e
entradas são deduplicadas por `(width, valor, proof)` (`:2946`, `:2957`).
Larguras são explícitas: `MASK64 if width >= 64 else (1 << width) - 1`
(`:2947`, `:3024`).

Operações de largura existem como nós: `ZEXT`, `SEXT`, `TRUNC8/16/32/64`
(`:210`, `:3031`). Há uma regra de identidade para `ZEXT`/`TRUNC` que só dispara
quando a largura do filho é igual à do resultado (`:3031-3033`).

**Limitação.** A largura é um inteiro por nó; não há modelo de largura
intermediária com truncamento implícito de operações de 32 bits. Ver §4.

### SSA
**Parcial, só por frame.** A docstring declara SSA versionada para memória local
ao frame (`semantic_block_reducer.py:12-14`). Os valores de registradores são
nós imutáveis do grafo, o que é SSA de fato dentro do bloco reduzido.

### MemorySSA
**Existe, por frame.** Classe `MemorySSA` (`semantic_block_reducer.py:10012`) com
`MemoryDef`/`MemoryUse` (`:737`, `:748`). Stores e loads são associados ao
MemoryDef alcançante quando único. Há bloqueio explícito quando a versão de
memória difere (`BLOCKED_DIFFERENT_MEMORYSSA_VERSION`, `:7890`) e quando não há
identidade (`BLOCKED_NO_MEMORYSSA_IDENTITY`, `:7893`).

**Limitação declarada:** stores de frame-local não são raízes observáveis
automaticamente (`:13-14`). Não há MemorySSA global entre frames; isso é
coerente com a Fase 4 do plano.

### FLAGS preservadas
**Existe, por bit arquitetural.** O reducer tem:
- `_flag_projection(ir, flags_id, bit, meta)` (`:8285`), que projeta um bit de
  FLAGS a partir do produtor e registra gaps em `flag_projection_gaps`
  (`:8404`, `:8425`, `FLAG_PROJECTION_NOT_MODELED`).
- `_condition_predicate(ir, flags_id, condition, meta)` (`:8434`), que monta o
  predicado booleano por bits (`_predicate_flag_bits`, `:8232`).
- Canonização de PUSHFQ/POPFQ para `SAVE_FLAGS`/`RESTORE_FLAGS` (`:8191-8215`).
- Projeção por bit com `BIT_TEST_PREDICATE` (`:8356`) e bit-test booleano
  (`BIT_TEST_BOOL`, `:2070`).
- Regra de TEST: CF=OF=0 (`docstring :30-31`).

Para o seletor, `setae bl` após `bt r8,0x39` deveria produzir
`BIT_TEST_PREDICATE`. Não verifiquei por execução que isso acontece.

**Gap conhecido:** o modelo de escrita parcial de registrador (`setae bl`,
`mov r9d,edx`) não foi encontrado como regra explícita. `grep partial` mostra
só `_canonicalize_low8` (`:4392`) e `LOW8_XOR` (`:4415`). Isto é HIPÓTESE: a
escrita de byte baixo é tratada por nomes de registrador (`exact_reg_for_width`,
`:843`) e `reg_width` (`:832`), não por composição com o valor anterior.

### MBA simplificada
**Dois mecanismos, sem ligação entre si.**

1. `mba_rewrite.py` (texto C, Ghidra). Regras em `:10-24`: constantes,
   identidades, De Morgan, `(a|b)+(a&b)->a+b`, absorção, `MASKED_COMPLEMENT_XOR`,
   `NEG`, `LEA`, `sel(c,a,a)->a`. Toda a aritmética é `MASK64` (`:35`).
   **Não modela largura de 32 bits, `movzx`, nem o `imul r32`** de
   `0xEBDB3B`. **Só é importado por `tests/test_analysis_tools.py:16`**; o
   reducer não o usa.

2. Regras do reducer (`semantic_block_reducer.py`): `make` com regras
   algébricas (`:3074-3092`), `CANCEL` (`:2992`),
   `MODINV`/`AFFINE`/SiMBA (`_modinv_coefficient_form` `:734`,
   `_fnv_small_multiplier` `:725`, `_signed_w` `:720`). Cobrem multiplicação por
   constante inversível de 64 bits, não o caso de 32 bits com extensão.

Nenhum dos dois tem um teste dedicado ao padrão
`imul r32; movzx; and ~0xFF; or`.

### Ponto fixo
**Existe, com orçamento.** `max_rounds = min(3, V22_GLOBAL_REWRITE_ROUNDS)`
(`:9188`), com sinal de memória por rodada (`_memory_guard`, `:9193`), e
`fixed_point_converged`/`fixed_point_budget_exhausted` registrados (`:9340-9346`).
A reescrita local é um worklist dirigido (`_directed_local_rewrite_worklist`,
docstring `:9196-9200`). O orçamento é fixo em 3 rodadas globais; não há limite
de instruções ou de nós por consulta, só o `MemoryBudget` de RSS/cgroup
(`:296`, `:380`).

**Observação:** o limite de 3 rodadas é um teto de ponto fixo global, não
um critério de parada por equivalência.

### CFG e alvos indiretos
**Existe.** Dispatch é registrado como `dispatch_record` (`:13247`) com classes
`ENCODED_DIRECT_VALIDATED`, `ENCODED_DIRECT_VALIDATION_MISMATCH`,
`ENCODED_DIRECT_UNVALIDATED`, `COMPUTED_DISPATCH` (`:13286-13295`). Alvos
indiretos são preservados como candidatos com o alvo observado (`docstring
:23-24`). Há resolvedor `IndirectTargetResolver` (`semantic_fact_engine.py:187`)
e fatos com `ResolvedTarget` (`:178`).

Para o wrapper `0x2CBE13C`, a classificação `ENCODED_DIRECT_*` depende de
`_dispatch_base_offset_info` (`:3982`). **Não verifiquei** se esse caminho
resolve `jmp [rip+d]` (thunk de IAT, ver `archive/proxy-2026-11-03.md` §1.15) como alvo
estático. Isso é o primeiro ponto a testar na Fase 3.

### Validação semântica
**Existe em três níveis, mas com cobertura parcial.**
- Autotestes internos do reducer (ex.: `:14066`, `:14620`, `:15105`), com
  asserts sobre `MODCONST_RSP`, `BLOCKED_DIFFERENT_MEMORYSSA_VERSION` e POP/PUSH.
- `griffin_cmov_selector.py` tem `_self_test` (`:144`) que valida os dois
  constantes do seletor contra o byte-code (`decode_selector_window`, `:78`,
  com validação de opcode, `:85-100`).
- `tests/test_analysis_tools.py` cobre `_modinv_coefficient_form`, POP/PUSH e
  `mba_rewrite`.

**Não há teste de equivalência** entre expressão original e simplificada
contra valores amostrados ou SMT. `ALGEBRAIC_PROVEN` é uma etiqueta; a prova é
por regra, não por verificação externa.

## 3. Ressalvas aos casos da Fase 1 do plano

**Caso Seletor (`0x2ADE485`–`0x2ADE689`).** O plano escreve
`take_cmov = ((low8(r9) AND bl) != 0)`. O código de referência
(`griffin_cmov_selector.py`, `condition_bytes` `:103`) usa
`r9b = !bit60(V)`, derivado de `bt r9,0x3c` / `setae`, não `low8(r9)`.
Para o teste de FLAGS, a expressão correta é a do código, não a do plano. O
plano deve ser corrigido antes da Fase 2.

**Caso MBA (`0xEBDB3B`).** A expressão esperada do plano,
`(rsi & ~0xFF) | (uint8_t)(r14d * -29)`, é coerente com o disassembly
registrado em `archive/proxy-2026-11-03.md` §1.14. Mas o reducer não tem regra para `imul r32`
seguido de `movzx` nem para o truncamento de 32 bits. A ausência de regra é
FATO por leitura; que o reducer falhe nesse caso é HIPÓTESE. Além disso, a
região não foi executada no LWK (`archive/proxy-2026-11-03.md` §1.14), então o teste é só estático.

**Caso D449 (`0x2CBE13C`).** Sem observação de runtime nova. O alvo estático
depende da resolução de thunk de IAT, e o runtime já foi verificado como
equivalente ao disco nessa RVA, exceto `0x32C2EF0` (ver `docs/packer_verification.md`).

## 4. Lacunas reais (ordenadas por impacto na pergunta)

1. **Largura de 32 bits com extensão.** Nenhuma regra modela
   `op r32 → zext64` como nó com truncamento implícito. Impacta o caso MBA.
2. **Escrita parcial de registrador.** Composição de byte baixo com o valor
   anterior não tem regra explícita. Impacta FLAGS via `setae bl` / `or bl,cl`.
3. **`mba_rewrite.py` fora do pipeline.** Ferramenta independente; não é
   candidata a ser o ponto de correção sem comparação com o reducer.
4. **Sem verificação de equivalência.** Nenhum teste compara a expressão
   simplificada com amostras do trace ou com SMT.
5. **Resolução de thunk de IAT.** Não verificada no caminho `ENCODED_DIRECT`.

## 5. Recomendação para a Fase 2

- Não criar pipeline novo: os três casos já cabem no reducer e em
  `griffin_cmov_selector.py`.
- Corrigir a expressão do seletor no plano para `bt`/`setae` antes de qualquer teste.
- Para MBA, o primeiro teste é unitário: uma expressão de 32 bits com
  `movzx` contra a forma de 64 bits, rodada pelo reducer sem trace. Só se
  falhar, avaliar regra nova.
- Para D449, o primeiro teste é verificar se `_dispatch_base_offset_info`
  resolve `jmp [rip+d]` para a IAT. Não executar driver.

## 6. Itens não verificados nesta fase

- Não rodei `tests/` nem os self-tests (`--self-test`).
- Não li `apply_pe_patches.py` linha a linha; apenas o uso de
  `discover_indirect_target_mba` pelo reducer.
- Não li `trace_provenance*.py`, `triton_trace_semantics.py` nem
  `semantic_block_reducer_v24_testing.py` em detalhe.
- `semantic_block_reducer.py` tem 16 mil linhas; a leitura foi por
  busca de símbolos e trechos, não integral.

## 7. Fase 2 — casos de teste (2026-11-03)

Manifesto: `out/deobfuscator_cases.json` (SHA-256 verificado `04a449c0…c28dc188`).
Nenhuma análise de trace ou execução de driver.

| caso | resultado | evidência |
|---|---|---|
| Seletor `0x2ADE485` | **PASS** (existente) | `tests/test_griffin_cmov_selector.py`: 10 testes OK contra os bytes do driver |
| MBA `0xEBDB3B` (largura) | **PASS** para a forma correta; controle negativo rejeitado | `tests/test_lowbyte_mba_width.py`: 3 testes OK, 2000 amostras |
| D449 `0x2CBE13C` | **Observação**: sem salto indireto nessa janela | decode estático (pefile + capstone) |

Detalhes:

- **Seletor**: nenhuma falha. A expressão correta é a do código (`r9b = !bit60(V)`),
  não a do plano (`low8(r9)`).
- **MBA**: o `SemanticIR` constrói `MUL w32 → TRUNC8 → ZEXT64 → OR` com as larguras
  corretas. Avaliei o grafo por nó, com a largura declarada, contra
  `(rsi & ~0xFF) | ((r14d * 0xFFFFFFE3) & 0xFF)`: zero divergências em 2000 amostras.
  Sem o `TRUNC8`, há divergência, então o teste discrimina. **Isso verifica o grafo
  montado à mão, não as reescritas do reducer.** Não há regra de reescrita a
  corrigir: o caso não falhou.
- **`mba_rewrite.py`** não processa a expressão: `simplify_rhs` devolve `None` para
  `(uint8_t)`, porque `uint8_t` não está em `CTYPES`. Ferramenta fora do caminho.
- **D449**: o `0x2CBE13C` é o wrapper de entrada `.riot1`. Salva `rbx/rcx/rdx/r8/r9`,
  faz `call 0x142CB5E27`, restaura e compara o retorno com `0xD4494E49`. Não há
  salto indireto nos primeiros 48 bytes. O salto indireto de IAT (`0x32C2EF0`,
  `archive/proxy-2026-11-03.md` §1.15) é outro RVA. **Correção ao plano**: o caso D449 não testa o
  salto indireto.
  **Destino já conhecido, não reinvestigar**: `0x142CB5E27` é um forwarder
  `jmp 0x142D43471` (bootstrap VM), e `init()` retorna `EAX=1`. Registrado em
  `docs/c365_investigation.md` (linhas 25, 726, 757, 1344),
  `docs/griffin_architecture_validation.md` (34–35) e `docs/d449_investigation.md`
  (98–99, 2000). O fluxo do wrapper é uma entrada VM, não um salto indireto novo.

Pendente: o caso D449 ainda não tem teste em `tests/`.

Arquivos novos (no submódulo `lwk-tools`, não commitados): `tests/test_lowbyte_mba_width.py`.
Manifesto em `out/` (ignorado pelo git).

## Inventario confirmado das ferramentas de deobf (2026-11-17)

Fonte: lista canonica do `AGENTS.md` (secao Tools) + inspecao do codigo
(`__main__`, registro de regras, inputs).  "Toca o PE" significa escrever bytes
no binario; todas as outras ferramentas sao read-only.

| ferramenta | papel | entrada | saida | toca o PE | prova | usar nos loops? |
|---|---|---|---|---|---|---|
| `apply_pe_patches.py` (v23) | **aplicador de regras** (G1-G5, M1-M4, V18-V23) | PE + `.trace64`/`.rktrace`/`.htrace` ou `--jumps`+`--steps` | PE patchado (ou nada com `--dry-run`) + `report.json` | **sim, salvo `--dry-run`** | `STATIC_PROVEN`/`ALGEBRAIC_PROVEN` via `semantic_fact_engine`; trace-only fica report-only salvo `--allow-trace-constprop-patches` | **sim** (`--dry-run` por slice) |
| `semantic_fact_engine.py` | banco de fatos + resolucao de alvo indireto | fatos do patcher/phase15i | snapshot de fatos | nao | `FactKind`/`ProofLevel`/`EvidenceClass` | interno ao patcher |
| `mba_rewrite.py` | reescritor de expressoes C (Ghidra) | bloco `=== FUNC` de pseudocodigo C | C reescrito + relatorio | nao | regras ALGEBRAIC_PROVEN | nao (nao temos C do Ghidra para `.grfn1`; prototipo standalone) |
| `griffin_semantic_reduce.py` | reducoes width/alias/MBA com prova | `pseudo_u64` de um summary Griffin | relatorio de reducoes | nao | Z3 (quando disponivel) | nao (faltam summaries para essas cadeias) |
| `semantic_block_reducer.py` | pseudo-C/IR/MemorySSA read-only | trace64/eventos semanticos/control events | pseudo-C/IR | nao | prova por caminho observado | nao (cadeias `jmp`-based -> 0 frames; e o usuario nao quer o pseudo-C completo) |
| `griffin_semantic_dag.py` | SemIR DAG -> C legivel | `semantic_nodes` de um summary | C | nao | derivado | so com summary |
| `griffin_region_composition.py` | composicao simbolica por caminho | CFG + summaries + `--path` | funcao simbolica | nao | predicado de caminho | so com CFG/summaries |
| `griffin_macro_census.py` | censo estrutural de byte-folds | pseudocodigo | relatorio de forma | nao | forma apenas | opcional |
| `griffin_stress_*` | CFG/summaries `.grfn1` | PE + selecao | CFG/summaries | nao | lowerer estatico | para gerar summaries |
| `rea_boundary_scan.py` | mapa de fronteiras (Pass A) | PE | `boundary-map.json` | nao | `STRUCTURAL_*` | sim, para delimitar regiao |
| `rea_dispatch_map.py` | mapa de dispatch (Pass B) | PE + dispatches | `dispatch-map.json` | nao | `STATIC_RESOLVED`/`OBSERVED_AT_RUNTIME` | sim, para thunks |
| `triton_trace_semantics.py` | semantica por instrucao | rktrace/trace64 | `semantic_events.jsonl` | nao | Triton vs trace | sim, para valores |
| `trace_provenance.py` | proveniencia | eventos semanticos | cadeia/summary | nao | backward slice | sim, para "de onde veio" |
| `normalized_semantic_events.py`, `semantic_events_compact.py` | normalizacao/compactacao | trace | eventos | nao | — | plumbing |

`FATO`: so o `apply_pe_patches.py` aplica regras; os demais sao analise/relatorio.
`FATO`: `semantic_block_reducer_v24_testing.py` e uma variante de teste do
reducer; nao usar no lugar do canonico.

### Decisao para os loops

- **Referencia de desobfuscacao:** `apply_pe_patches.py --dry-run` por slice
  (`lwk-tools/rktrace_slice.py`), com `--trace64 <slice.rktrace>` e
  `--verify structural`.  O JSON e o ledger de regras por endereco; nada e
  escrito no `.sys`.
- **Valores:** `triton_trace_semantics.py` + `trace_provenance.py`
  (`--at-rip ... --explain-reg/--explain-slot`).
- **Estrutura:** `rea_boundary_scan.py`/`rea_dispatch_map.py`.
- **Nao usar nestas cadeias:** `mba_rewrite` (precisa de C do Ghidra),
  `griffin_semantic_reduce` (precisa de summary Griffin) e
  `semantic_block_reducer` (pseudo-C read-only, 0 frames para cadeias `jmp`).

### Regras aplicadas por slice de loop (2026-11-17)

Slices extraidos do capture canonico; cada linha e um run `--dry-run` separado.
O `0x2CD1D42` (`INDIRECT_JMP_CANONICALIZE`) aparece em todos porque e o site
anti-disassembly `EB FF` do `.riot1`, nao uma regra do loop.

| loop | slice (seq) | aplicadas | regras principais |
|---|---|---:|---|
| G7 | 665716..672587 | 33 | CALL_RET_OPAQUE 7, JMP_CHAIN 2, DEAD_OVERWRITE 8, DEAD_TEST 6, DEMORGAN_ROTATE 5 |
| G1 | 1234337..1241513 | 51 | CALL_RET_OPAQUE 12, JMP_CHAIN 7, DEAD_TEST 12, DEAD_OVERWRITE 10, DEMORGAN_ROTATE 4 |
| G4 | 20320..29003 | 52 | DEMORGAN_NOT_ROTATE 12, CALL_RET_OPAQUE 9, DEAD_TEST 8, DEMORGAN_ROTATE 7, DEAD_OVERWRITE 5 |
| G5 | 836061..842666 | 17 | CALL_RET_OPAQUE 4, DEAD_OVERWRITE 3, DEAD_TEST 3, DEMORGAN_NOT_ROTATE 2 |
| G6 | 1202452..1212328 | 37 | CALL_RET_OPAQUE 8, DEAD_TEST 7, DEAD_OVERWRITE 6, DEAD_DEF 5, DEMORGAN_ROTATE 4 |
| K1 | 775503..784402 | 30 | CALL_RET_OPAQUE 7, DEAD_TEST 6, DEAD_OVERWRITE 5, DEMORGAN_ROTATE 3 |
| S1 | 4780345..4780462 | 3 | CALL_RET_OPAQUE 1, INDIRECT_JMP 1, BOOLEAN_NETWORK 1 |
| S2 | 4780357..4780474 | 3 | CALL_RET_OPAQUE 1, INDIRECT_JMP 1, BOOLEAN_NETWORK 1 |
| R1 | 557314..595343 | 118 | DEMORGAN_NOT_ROTATE 24, CALL_RET_OPAQUE 22, DEAD_TEST 19, DEAD_OVERWRITE 17, DEMORGAN_ROTATE 14, DIRECT_CALL_THUNK 1, TEST_JCC 1 |

`FATO` (G7): as 7 chamadas entram em stubs `RET` e foram resolvidas para
`0x206DF6A`, `0x2ABC26C`, `0x206B43E`, `0x2ABFC9F`, `0x2ABEEBE`, `0x2ABFCD1`,
`0x2ABCA23`; as 2 cadeias de JMP colapsam para `0x2ABCA23`; 30 escritas
`mov rax,imm` sao mortas; 6 `test x,0` sao mortos; 5 rotacoes De Morgan + 1
NOT/rotate; 1 rede booleana colapsada.  Detalhe completo em
`/tmp/opencode/deobf-g7.json` (e `g7.deobf-report.json`).

## Implementacao 2026-11-17: Griffin no `apply_pe_patches.py`

Implementados os itens 1-5 do plano:

1. `--griffin-summaries DIR` + `--griffin-cfg CFG/PATH`: ingestao de fatos
   Griffin no `SemanticFactEngine`.
2. `--semantic-findings JSON`: mesmo schema do reducer
   (`width_specializations`, `phase_boundaries`), registrado no report.
3. Summaries gerados para os blocos observados de cada loop
   (`griffin_stress_trace_path.py` -> cfg/selection -> `griffin_stress_summarize_sample.py`).
4. `mba_rewrite` conectado: as expressoes provadas dos summaries passam por
   `simplify_rhs` (report-only) e o report registra `base_tokens/best_tokens`.
5. Composicao: `griffin_edge_recovery.py` + `griffin_region_composition.py` no
   caminho observado; onde o lowerer de 1024 instrucoes bloqueia, o caminho
   canonico e `griffin_long_block_chunks.py` + `griffin_chunk_state_bridge.py`.

### Ingestao

- `register_definitions` com `proof` em `STATIC_PROVEN`/`ALGEBRAIC_PROVEN`
  viram `FactKind.EXPR` (subject `reg@rip`); se a expressao for literal, tambem
  `FactKind.CONST`.
- `memory_definitions` com endereco/valor constantes viram `MEM_CONST`.
- Se o terminador do bloco (`--griffin-cfg`) for `jmp/call <reg>` e o
  registrador tiver constante provada, vira `TARGET` para `jmp@<rip>` — a mesma
  subject que o `IndirectTargetResolver` consulta.
- `physical_patches_authorized` agora conta apenas `TARGET` com
  `STATIC_PROVEN`/`ALGEBRAIC_PROVEN` (`SemanticFactEngine.can_authorize_patch`);
  trace-only continua report-only.
- `mba_rewrite` roda sobre as expressoes provadas e registra a reducao de
  tokens (report-only).

### Resultados

Round 5k (5.000 summaries): **2.050 EXPR, 1.048 CONST, 67 TARGET, 0 MEM**;
`ALGEBRAIC_PROVEN` 1.962 / `STATIC_PROVEN` 88.

Por loop (summaries do caminho observado; `target=0` porque a cadeia nao prova
o registrador de dispatch):

| loop | blocos | summaries | expr | const | target | mba_simplified | regras aplicadas |
|---|---:|---:|---:|---:|---:|---:|---:|
| G1 | 47 | 47 | 1 | 0 | 0 | 1 | 51 |
| G4 | 39 | 39 | 1 | 0 | 0 | 0 | 52 |
| G5 | 20 | 20 | 3 | 3 | 0 | 0 | 17 |
| G6 | 2.123 | 10 | 0 | 0 | 0 | 0 | 37 |
| K1 | 37 | 37 | 0 | 0 | 0 | 0 | 30 |
| S1 | 10 | 10 | 1 | 1 | 0 | 0 | 3 |
| S2 | 13 | 13 | 1 | 1 | 0 | 0 | 3 |
| R1 | 133 | 113 | 3 | 1 | 0 | 0 | 118 |
| G7 | 30 | 30 | 2 | 1 | 0 | 1 | 33 |

`FATO` (G1/G7): o `mba_rewrite` reduziu uma expressao em cada
(`r14@0x1419A2048` e `r13@0x142ABC35F`, 12 -> 9 tokens; a forma reduzida esta
em `mba_examples` no report).  `FATO`: nenhum loop observado tem `TARGET`
provado; por isso `physical_patches_authorized=0` em todos.  Onde o fato
estatico existe (round 5k), o `TARGET` e criado (67) — o mecanismo funciona; o
que falta e prova cross-block do dispatch, nao plumbing.

### Composicao (G7)

```text
caminho completo: 30 blocos / 6.872 instrucoes
  -> COMPOSITION_BLOCKED (lowerer canonico: max_instructions 1..1024)
chunked: 7 chunks de 1024 + chunk_state_bridge (420 bridges, 1 no alcancavel)
prefixo de 662 instrucoes (9 blocos)
  -> COMPOSED_SYMBOLIC_PATH_PREFIX, 3.564 chars de pseudo-C com slot_* explicitos
griffin_semantic_reduce no chunk_00: 6 targets, 0 provados
```

`OBS`: a composicao completa do chain precisa do caminho de chunks; o prefixo
de 662 instrucoes ja produz uma funcao simbolica legivel (entradas `slot_*`,
condicoes de caminho e expressoes MBA), que e o pseudo-C canonico possivel hoje.

Testes: `lwk-tools/tests/test_apply_pe_patches_griffin.py` (3 passed) cobre
`_griffin_const`, ingestao com `TARGET` provado e `--semantic-findings`.

### Analise das saidas (2026-11-17)

**Por que `target=0` nos loops.** Os summaries dos caminhos observados falham
exatamente nos blocos que importam:

```text
G7 0x14206B43E (KUSER scan)   2.434 instrucoes -> BLOCK_LOWERING_ERROR
G7 0x142ABCA23 (dispatch)     2.126 instrucoes -> BLOCK_LOWERING_ERROR
   "block exceeds instruction unit budget"
```

Erros por loop: G1 2, G4 2, G5 2, G6 1, K1 2, R1 9, S1 0, S2 0, G7 2.  O
dispatch e o scan KUSER caem nesses blocos grandes; os blocos pequenos que
baixam nao contem o `jmp`/a leitura.  Logo `target=0` nao e falta de fato
estatico — e o limite de 1.024 instrucoes do lowerer por bloco.  O caminho
correto e `griffin_long_block_chunks.py` **dentro** do bloco, nao mais
summaries de bloco inteiro.

**Validacao dos 67 `TARGET` do round 5k contra o runtime.**  Quatro desses
`jmp` aparecem no capture canonico; todos os quatro batem:

```text
jmp 0x140190172 -> estatico 0x140172667 | runtime 0x140172668
jmp 0x14011C432 -> estatico 0x14012C312 | runtime 0x14012C313
jmp 0x140270944 -> estatico 0x140172667 | runtime 0x140172668
jmp 0x14023685A -> estatico 0x14019DF30 | runtime 0x14019DF31
```

O `+1` e o `PUSHFQ` virtualizado pelo harness (o alvo estatico e o endereco do
`pushfq`; o RKTRACE retoma na instrucao seguinte).  `FATO`: 4/4 corretos; os
outros 63 nao sao executados no caminho canonico.  Os 67 `TARGET` sao fatos
estaticos utilizaveis.

**Prefixo G7 (662 instrucoes, `COMPOSED_SYMBOLIC_PATH_PREFIX`).**  O pseudo-C
mostra o miolo MBA:

```text
v_85  = rol(slot_p90, 0xA) + 0x900263DBA1E77E3F
v_101 = (rol(v_85,0x20) >> 7) | 0xFF57FFF5EBFFFF7F
v_127 = mistura MBA de 3 slots (slot_pA0/pC0/p70) com v_104/v_110
v_1063 = low32(v_127) * 0x5F90C098
v_1169 = v_127 * 0xB0CD2FA80EB7DE69
v_1174 = frame_boundary_load64(low32(v_127) * 0x12EEF8)
slot_m5C0_v1 = low32(v_127) * 0x8D6CCDD8
CALL 0x14206B437 (helper do NtSystemRoot)
```

`constant_predicates_proven=2` (os `TEST x,0` viram constantes e os branches
opacos sao elididos), `direct_jumps_hidden=4`, `shared_value_reuses=20`.
O helper `0x206B43E` (2.434 instrucoes) e o bloco que nao baixou.

**Chunks, bridge e reduce.**  7 chunks de 1.024 instrucoes; o bridge produziu
**420 bridges, mas `bridged_nodes=0`** e so 1 no alcancavel — o estado entre
chunks nao foi conectado.  `griffin_semantic_reduce` no chunk_00: 6 targets
`MISSING` (os IDs nao estao definidos no arquivo; nao e falta de Z3 — o
`.venv-griffin` tem Z3 4.16).  Ou seja: a composicao completa exige (a) chunk
lowering com state bridge resolvido e (b) alimentar o reduce com as definicoes
`pseudo_u64` do summary, nao com o pseudocodigo do chunk isolado.

**`mba_rewrite`.**  Reduziu 1 expressao em G1 (`r14@0x1419A2048`, 12 -> 9
tokens) e 1 em G7 (`r13@0x142ABC35F`, 12 -> 9); as demais nao tinham
degeneracao algebrica.  O formato reduzido e `const * (slot | const)`.

**Anomalia G6.**  O path tem 2.123 blocos, mas so 10 summaries: cada iteracao
do `rep stosb` (mesmo entry `0x14009FA75`) vira um bloco de 1 instrucao.  O
summarizer deduplica; para composicao e preciso segmentar/deduplicar `rep`
antes de montar o CFG.

### Cruzamentos com a analise externa de mixers/G1/.edata (2026-11-17)

`FATO` (este capture): a iteracao G1 tem **659 stores** (631 `mov` + 16 `push`
+ 12 `call`) sobre **221 EAs distintos**; a analise historica do cone C365
reporta 609 stores/192 EAs.  Mesmo regime, numeros diferentes por
captura/iteracao — nao contradiz.

`FATO` (este capture): `0x2DA1382` (varredura `.edata`), `0x2CBCA3C` /
`0x2CBC951` (mixers), `0x2D32370` (copia u16) e `0x2D86D6D` (corredor) tem
**0 hits** no capture canonico de 4,8M.  Eles pertencem ao outro caminho
(30M/KE, `.riot1`), nao a cadeia `.grfn1`.  Confirma a separacao "duas
maquinas": o capture canonico e a cadeia `.grfn1`; o processamento de imagem
`.riot1` e outro caminho e nao deve ser alinhado como se fosse o mesmo
algoritmo.

`OBS` (estrutural): a cobertura semantica existente do mixer CBCA3C
(`out/auto/cbca3c_142cbca3c.sem/instruction_coverage.md`) tem exatamente
`movdqu` 742, `pshufd` 742, `paddq` 740, `pxor` 371, `pmuludq` 370 — consistente
com a formula de acumulacao reportada externamente.  Validacao numerica (P0)
nao foi feita e nao entra nesta rodada.

`FATO` (terminal): o stepped do 4,8M termina com `steps_captured=4.802.734`,
`trace_done=0`, `trace_active=1`, `driver_status=0xC0000365` e **sem**
`TRACE_EVENT_LIMIT`.  Nao e fallback de cap; e uma referencia terminal mais
forte que os runs 2M/10M/30M que retornam C365 no limite.

`OBS` (vocabulario): o prefixo G7 (662 instrucoes) mostra
acumular/misturar/derivar endereco/chamar o helper KUSER; G1/G4/G5 sao corpos
de dispatch/MBA com estado persistente.  Nao ha prova de que sejam
"unpackers" — ate haver escrita seguida de execucao, chamar de estagios de
dispatch/MBA.

# Recuperação local de regiões Griffin — rodada 1.21

Data: 2026-11-03. PE `data/drivers/target_driver.sys`, SHA-256
`04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`.
Resultados estruturados: `out/deobfuscator_local/region_results.json`.
Teste/adaptador limitado aos casos: `lwk-tools/tests/test_griffin_region_recovery.py`.

## Histórico consolidado

- **1.20:** Capstone→rows→`lower_rows()` e DAG MBA validados na janela
  `0x140EBDB2A..0x140EBDB3D`, com 2.000 vetores; EAX/AL parcial validado.
  FLAGS eram parciais; boundaries e hits de trace não provam funções/saídas.
  Medidas completas ficam no histórico `archive/proxy-2026-11-03.md`; o handoff atual fica em `proxy.md`.
- **1.22:** Auditoria de capacidades mostrou que várias lacunas eram de
  integração: MemorySSA local, partial writes, SHL, projeções de FLAGS e
  PUSHFQ/POPFQ já existiam; `SAL→SHL` e SBB B2 com CF=0 podiam reutilizar
  semântica existente. RCL/RCR e SBB genérico não tinham lowering simbólico.
  Triton concreto não equivale a expressão simbólica. A auditoria estática geral
  do código segue em `docs/deobfuscator_audit.md`.

Sem driver, trace novo, Triton, solver ou scanner global. A RKTRACE existente
`out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace` foi consultada por
índices/blocos para B1/B2 e C. `lower_rows()` recebeu rows locais; não foi criada
IR global. Os limites foram 1.024 instruções, 20.000 nós, 512 MiB e 30 s; maior
lowering medido: 220 nós, 0,125 s (processo abaixo de 512 MiB).

## Atualização 2026-12-10 — começo inteiro até big_block_obf_1

15 blocos (24.588 B), 5.894 insns, 12.540 nós, apenas 3 `UNRESOLVED` (todas no
hidden jump `0x142D30ECD`: `cbw`, `cwde`, `cmc`). O big obf de 12.222 B baixa
com zero `UNRESOLVED`. Tabela em `docs/d449_investigation.md §25`.

## Atualização 2026-12-10 — R14 do gate resolvido

`trace_provenance --backward` em `0x142E7D621` resolve `R14` em 29 nós
(`COMPLETE`, `cap_hit=0`): `imul` de dois `imul` com `movabs` e um `not/and/not`
sobre `[rsp+0x6b0]`, `[rsp+0x750]` e `[rsp+0x758]`. O `[rsp+0x750]` é o mesmo
EA gravado por `0x142D444C1`, então AL e BL compartilham o slot de retorno do
helper. Detalhe em `docs/d449_investigation.md §24`.

## Atualização 2026-12-10 — cauda do R8 em forma fechada

Bloco `0x142E7EF92..0x142E7EFB0` (5 insns, 26 nós, 0 `UNRESOLVED`):
`R8 = 0xDC5738802E42BD99*r9 + rcx + rax (mod 2^64)`; o trace em 0x142E7EFA6
grava `0x864DAB8CD1EBE168`, igual ao avaliado. Detalhe em
`docs/d449_investigation.md §23`.

## Atualização 2026-12-10 — gate do SGM#1 em forma fechada

Bloco `0x142E7D5F2..0x142E7D659` (20 insns, 69 nós, 0 `UNRESOLVED`) baixa para:

```c
selector = (DL && !BL) ? 0x1CBC2A5D * (uint32)r9 : 0xED166D16 * (uint32)r9;
```

`selector_proof.py` avalia os dois ramos com o `r9d` do trace e confirma o valor
gravado (`0xDEDD9`). Detalhe em `docs/d449_investigation.md §22`.

## Atualização 2026-12-10 — dependência do R8/gate do SGM

`sgm_dependency.py` cruza a dependência estática do store da cauda
(`0x142E7EFA6`, `[rsp+0x280]`) com o gate `bt r15, 0x36` (bit 54). Depois de
corrigir `producer_ids` (os termos afins estavam só em metadata), a base
estrutural é a mesma dos dois lados:

| conjunto | membros |
|---|---|
| shared | `frame_input_+0x28`, `+0xc8`, `+0xd0`, `+0x1c0` |
| tail_only | `mem_input_2097` (leitura não resolvida) |
| gate_only | `mem_input_439` (leitura não resolvida) |

`--assert-contract` falha se a interseção deixar de ser exatamente esses 4
slots. Detalhe e limites em `docs/d449_investigation.md §20`.

## Atualização 2026-12-10 — SGM#1/#2 sem instruções opacas

Probe linear com `lwk-tools/engineering/sgm_probe.py`:

| bloco | bytes | instruções | nós IR | UNRESOLVED |
|---|---:|---:|---:|---:|
| SGM#1 `0x142E7CE6F` | 2048 | 443 | 1194 | **0** |
| SGM#2 `0x142E81102` | 1024 | 183 | 363 | **0** |

SGM#2 tinha só um `nop` não modelado; `NOP` agora é lowering válido. Isso é
recoverabilidade instrução-a-instrução, não prova de CFG/saída. Artefatos:
`out/engineering/sgm_probe_142e7ce6f.json` e `sgm_probe_142e81102.json`.

## Atualização 2026-12-09 — carry/rotate lowering

`lower_rows()` passou a representar **RCL, RCR, SBB e ADC** como operações
estruturadas (com o nó de FLAGS como carry-in), em vez de `UNRESOLVED`.
Efeito medido nos blocos `.grfn1` já recuperados:

| bloco | instruções | `UNRESOLVED` | ops estruturadas |
|---|---:|---:|---|
| B1 | 35 | **0** | RCL 1, RCR 1, SBB 1 |
| B2 | 63 | **0** | RCL 2, RCR 1 |

Artefato: `out/engineering/grfn1_carry_rotate.json`.  Em seguida, o CF foi
projetado: B1 tem **3 nós de CF** e B2 **5** (`SBB_CF_PREDICATE` e
`BIT_TEST_PREDICATE` para RCL/RCR de contagem constante), com
`out/engineering/grfn1_cf_projection.json`.  Em seguida, **ZF/SF/PF** também
foram projetados (`ZERO_TEST_PREDICATE`, `SIGN_TEST_PREDICATE`,
`PARITY_LOW8_PREDICATE`) para os 3/4 nós `FLAGS_CARRY` de B1/B2
(`out/engineering/grfn1_flags_projection.json`, `check_flags_rest.py` OK).
Restam OF/AF explícitos como unknown; B1 segue `AMBIGUOUS_CFG` por
limites/overlap e B2 `PARTIAL` para o restante do estado.

## Resultados por caso

| Caso | Instruções loweradas/decodificadas | Blocos | Inputs externos | Outputs recuperados | Predicados | Targets | Status |
|---|---:|---:|---|---|---|---|---|
| A — FLAGS | 18 loweradas; 94 no caminho decodificado | 1 caminho linear | V, R8, RDX, R10; slots RSP de saída | R9B, BL, R8/slot de dispatch e ZF | Sim, equivalência do predicado validada | ponteiro selecionado é expressão, não VA constante | `RESOLVED` para predicado e seletor local |
| B1 — menor span | 35 instruções contidas | 1 decode linear, CFG não provado | GPRs, RFLAGS, stack/memória desconhecida | stores stack identificados; AL/CL/EAX parciais | TEST/CMP locais, operações carry não loweradas | nenhum branch interno decodificado | `AMBIGUOUS_CFG` |
| B2 — STATE_FRAME | 63 estáticas; 62 observadas/loweradas | caminho observado; CFG completo não reconstruído | GPRs, FLAGS, memória RSP | transformação parcial e salto direto observado | alguns produtores TEST/branch; carry/rotate opacos | `0x142B024B0` no caminho capturado | `PARTIAL` |
| C — trampoline | 5 instruções no decode sobreposto | 1 sequência | RAX de entrada para o push | RAX/next RIP constante; RSP−8 e `[RSP−8]` | nenhum | `0x140172667` provado por LEAs | `RESOLVED` |
| D — composição | C + boundary consumidor | aresta entre duas regiões | RSP/GPRs e memória do consumidor permanecem parcialmente externos | estado de dispatch substituído; body consumidor não composto | — | C → entry `0x140172667` | `PARTIAL` |

### A — FLAGS e CMOV

Bytes reais confirmam um caminho linear entre `0x142ADE47C` e `0x142ADE689`,
sem branch/call intermediário. O audit de reaching definitions confirma que a
saída BL do `OR` não é sobrescrita antes do `TEST` final; R9B é definido por
`MOV R9D,EDX` em `0x142ADE5E3`; nenhum writer de FLAGS fica entre o `TEST` em
`0x142ADE67B` e `CMOVNE` em `0x142ADE689`.

```c
r9b = !bit60(V);                         // BT/SETAE + MOVs
cl  = (low8(RDX_before_test) == 0);       // TEST/SETE
bl  = !bit57(R8_before_bt) | cl;         // BT/SETAE/OR
condition = (r9b & bl) != 0;             // TEST BL,R9B; ZF = !condition
r8_after = condition
    ? (0x3f69d99618406682 * R10) mod 2^64
    : (0x0388864bd092592e * R10) mod 2^64;
[rsp+0x98]  = r9b;
[rsp+0x380] = r8_after;
```

As rows reais do recorte foram baixadas pelo `lower_rows()` (56 nós). O DAG da
saída contém `BIT_TEST_PREDICATE`, `ZERO_TEST_PREDICATE` e `SELECT`. O teste
compara o resultado do DAG com o modelo canônico `griffin_cmov_selector.next_block`
em 2.000 entradas determinísticas, incluindo bordas. Isso valida o predicado e
a seleção local; não afirma equivalência de todo o bloco `.grfn1` nem transforma
os valores armazenados em targets constantes. O ponteiro é salvo para despacho
posterior; o `next_rip` subsequente permanece desconhecido neste escopo.

O capture frame4-skip-10m não contém RIPs da janela A. Evidência dinâmica para
`V` e o modelo vem da captura `rearm-d` já documentada; a validação de lowering
é independente dessa observação.

### B1 — menor `exit-entry` (156 bytes)

Boundary: `0x1401BD75C..0x1401BD7F8`, classe `STATE_FRAME`, confiança
`POPFQ_FOUND`. O span tem 156 bytes por `exit-entry`; a extração byte-a-byte
comporta 157 bytes se contar também o byte no endereço de exit. Decode linear
estritamente contido no span: 35 instruções, nenhum branch/call. Isso não prova
uma unidade de controle: a instrução iniciada em `0x1401BD7F7` é `SBB AL,0x9D`
e cruza o exit; decodificar começando no endereço de exit `0x1401BD7F8` produz
`POPFQ`. O trace existente percorreu duas vezes o caminho começando em
`entry+1`, executou a SBB sobreposta e seguiu para `0x1401BD7F9`; portanto a
presença do marcador `POPFQ_FOUND` não é prova de exit/restore nesse caminho.

Lowering do caminho linear contido: 147 nós, 5 instruções unresolved (`PUSHFQ`,
`RCL`, `SBB`, `SAL`, `RCR`) e 12 stores com identidade/alias desconhecido.
Recupera loads/stores stack-relative, mas não uma função simbólica integral.

```c
// Parcial: offsets são relativos ao RSP corrente da região.
[rsp+0x58]  = LOAD64([rsp+0x218]);
[rsp+0x220] = LOAD64([rsp+0x220]);
// Stores de GPR também ocorrem em +0x158,+0x130,+0x68,+0x1B0,
// +0x190,+0xA8,+0xB0,+0x70,+0x40,+0x128.
AL/CL/EAX/ECX = UNKNOWN_AFTER(CARRY/ROTATE/SBB/SAL);
next_rip = UNKNOWN;
```

Inputs: GPRs usados pelo corpo, RFLAGS de entrada e versões desconhecidas da
memória stack. Entry byte `pushfq` é assinatura estática, mas o trace começa em
`entry+1`; logo entry não é provada como RIP executada. Status
`AMBIGUOUS_CFG` é sobre a coerência dos limites/decode, embora a semântica
parcial do trecho lowerado seja válida sob esse decode.

### B2 — `STATE_FRAME` de 276 bytes

Boundary `0x14012985D..0x140129971`, `POPFQ_FOUND`. A RKTRACE existente fornece
62 instruções consecutivas no caminho observado, índices 2.387.671–2.387.732,
com 62 RIPs únicos. O dispatch anterior chega a `entry+1` (`0x14012985E`), não
à entry. O caminho retorna ao loop local e termina em `JMP rel32` em
`0x14012996E`, cujo target decodificado é `0x142B024B0`. O limite `0x140129971`
cai dentro da codificação desse JMP. Decode linear alternativo encontra um
`CALL` em `0x14012996B`; não é o caminho capturado. Portanto os 62 RIPs validam
um caminho, não cobrem o CFG estático nem provam os boundaries.

As 62 rows observadas passam em `lower_rows()` (220 nós). Stores stack-relative
e parte das condições são representados; nove operações de carry/rotate/shift
ficam unresolved e 18 stores têm memória/alias desconhecidos. O destino direto
do JMP é recuperável para o caminho observado; os outputs simbólicos completos
de `STATE_OUT = F(STATE_IN, ...)` permanecem `PARTIAL`.

```c
// Modelo parcial do caminho observado; não exclui os outros decodes/caminhos.
state_after_observed_ops = LOWERED_PARTIAL(state_before, rsp_memory);
if (observed_branch_conditions) goto observed_loop_or_join;
goto 0x142B024B0;  // JMP rel32 em 0x14012996E
```

### C e D — target e composição

No endereço `0x140190161`, os bytes `EB FF` são um trampoline sobreposto para
`0x140190162`. Nesse offset, a sequência é `PUSH RAX; LEA RAX,[RIP+disp32];
LEA RAX,[RAX+disp32]; JMP RAX`. O folding usa somente bytes e RIP:

```text
RAX1 = 0x14019016B + sign_extend(0x2C417393) = 0x16C5A74FE
RAX2 = RAX1 - 0x2C434E97               = 0x140172667
JMP RAX2
```

O `JMP RAX` foi observado no capture, mas a execução do destino não; a igualdade
do target é prova estática do cálculo, não observação do body. O boundary map
identifica `0x140172667..0x140172AF1` como `STATE_FRAME`. Para a composição
limitada, o producer fornece `next_rip=0x140172667`, `RAX_entry=0x140172667`,
`RSP_entry=RSP_before−8` e `[RSP_entry]=RAX_before`. Outros GPRs passam pelo
trampoline sem alteração. O consumidor não foi observado neste capture e as
versões de memória stack/body não estão provadas; composição do estado do
dispatch é concreta, composição da transformação do consumidor é `PARTIAL`.

## Comparação e lacunas

- Maior redução demonstrada: A — o trecho aritmético/booleano e a CMOV tornam-se
  um seletor de duas expressões modulares e um predicado de três inputs; o teste
  de equivalência cobre 2.000 vetores. Não declaramos redução percentual de IR,
  pois não há baseline de IR x86 genérica comparável.
- Inputs externos remanescentes: A: V/R8/RDX/R10; B1: GPRs/RFLAGS/stack-memory;
  B2: estado de entrada e versões de memória não resolvidas; C: apenas o valor
  anterior de RAX é salvo no stack; D herda as incertezas do consumidor.
- FLAGS recuperadas: A recupera CF→SETAE, ZF→SETE e o ZF do TEST consumido por
  CMOVNE. B1/B2 são parciais por operações de carry/rotate não suportadas.
- Predicado demonstrado: o seletor A. Predicados locais B1/B2 não demonstram
  equivalência universal do caminho ou dos boundaries.
- Targets indiretos comprovados: um cálculo estático, C → `0x140172667`; não
  foi observado o RIP de destino no capture consultado.
- Operações que mais bloqueiam lowering: RCL/RCR, SBB com carry e SAL variável;
  memória stack sem alias/version também bloqueia composição.
- Código analisado: A, 18 instruções selecionadas e 94 no intervalo de reaching
  definitions; B1, 35 instruções contidas; B2, 62 observadas/63 lineares; C, 5
  instruções no decode sobreposto. Sem trace semântico novo, o maior caminho
  lowerado foi B2 com 62 instruções e 220 nós.
- Dependem de dado dinâmico: ocorrência/caminho de B1/B2 e o uso do trampoline;
  semântica universal dos outros caminhos, alias de stack e execução do destino
  continuam sem demonstração.
- Próxima melhoria de maior impacto: modelar e testar, em escopo local, as
  operações de carry/rotate/shift usadas por B1/B2; não ampliar frontend antes
  de confirmar qual dessas operações libera dependências downstream.

## Rodada 1.23 — integração incremental (2026-11-03)

Atualiza o mesmo conjunto de casos e JSON; preserva acima o baseline histórico
1.21. PE SHA-256 e commits permanecem `04a449c0...dc188`, runtime repo
`b3c0b69a5543b0730b3113c04b2808332c8a86c0`, `lwk-tools`
`9d6640cf1023208bc9cb9dad4dcdfd2a55eeab53`. Sem driver, trace novo, Triton,
CFG/MemorySSA global ou análise fora de A/B1/B2. A captura B2 foi lida
seletivamente. Execução limitada por `timeout 30s` e `prlimit` (512 MiB address
space/RSS, 30 s CPU); análise final: 0,607 s, pico RSS 79,14 MiB, máximo 62
instruções e 220 nós, abaixo de 80% de todos os limites.

### Comparativo por região

| Métrica | B1 baseline | B1 atual | Delta | B2 baseline | B2 atual | Delta |
|---|---:|---:|---:|---:|---:|---:|
| Instruções | 35 | 35 | 0 | 62 | 62 | 0 |
| Nós IR | 147 | 136 | −11 | 220 | 214 | −6 |
| unresolved | 5 | 3 | −2 | 9 | 3 | −6 |
| Stores sem identidade | 12 | 0 | −12 | 18 | 0 | −18 |
| Stores explícitos com slot simbólico | NOT_MEASURED | 12/12 | — | NOT_MEASURED | 18/18 | — |
| Slots normalizados distintos (acessos load/store) | NOT_MEASURED | 13 | — | NOT_MEASURED | 19 | — |
| Definições FRAME_LOCAL versionadas | NOT_MEASURED | 13¹ | — | NOT_MEASURED | 18 | — |
| Loads associados a uma única definição anterior | NOT_MEASURED | 1 | — | NOT_MEASURED | 1 | — |
| Loads live-on-entry | NOT_MEASURED | 1 | — | NOT_MEASURED | 2 | — |
| Stores com alias ainda desconhecido | NOT_MEASURED | 0/12 | — | NOT_MEASURED | 0/18 | — |
| Expressões de store `COMPLETE` | NOT_MEASURED | 11/13¹ | — | NOT_MEASURED | 16/18 | — |
| Outputs com dependência de memória externa (`PARTIAL`) | NOT_MEASURED | 1 | — | NOT_MEASURED | 2 | — |
| Outputs dependentes de FLAGS desconhecidas | NOT_MEASURED | 1¹ | — | NOT_MEASURED | 0 | — |

¹ B1 inclui um store implícito de 8 bytes do `PUSHFQ`; os 12 stores explícitos
mais esse store dão 13 MemoryDefs. A expressão guardada é marcada
`UNKNOWN_FLAGS`, não completa. `COMPLETE` aqui significa apenas que o DAG do
valor de um store não alcança `UNRESOLVED`, `UNKNOWN_INPUT`, `MEM_INPUT` ou
`UNKNOWN_FLAGS`; não significa que a região, CFG ou transformação integral seja
completa. Inputs `INPUT` são variáveis simbólicas explícitas e não degradam esse
status.

**Slot não é EA nem prova de versão.** Cada identidade é
`STACK_SLOT(RSP_ENTRY, offset, width)`, calculada do operando `[rsp+disp]` e da
variação constante conhecida de RSP. Não fabricamos EA/pre-RSP. Todos os stores
explícitos têm identidade sintática/offset normalizado; o MemorySSA local cria
defs byte-versionadas. Só um load em cada caso encontra uma única reaching def;
os demais continuam inputs de memória live-on-entry. Indexação ou alteração
desconhecida de RSP preserva `UNKNOWN_ALIAS` (nenhuma ocorreu nestas rows).

### Integrações e efeito nos outputs

- `SAL` é mapeado para o nó de valor `SHL` sem trocar o mnemônico original. Os
  três valores agora são representados com sua largura e count operand; FLAGS
  continuam sujeitas ao comportamento já existente de `FLAGS_SHIFT`.
- No B2 `SBB EAX,R10D` em RVA `0x1298C9`, `last_flags` vem do `TEST CL,3` em
  `0x1298C6`. `_known_flag_bits` prova `CF=0`, sem writer intermediário; só essa
  ocorrência reutiliza `SUB` para o valor. A saída de FLAGS após SBB permanece
  `UNKNOWN_FLAGS`. B1 SBB não foi convertido.
- `PUSHFQ` mantém o `SAVE_FLAGS` e ganha um store implícito em slot `RSP_ENTRY−8`;
  seu fallback não é mais contabilizado como instrução unsupported. Não se
  afirma valor concreto para RFLAGS de entrada.
- `CLC`/`STC` não geram unresolved de valor. O state edge mantém FLAGS
  anteriores exceto CF e anota CF=0/1; os outros bits continuam como estado
  preservado (ou desconhecido se já eram desconhecidos). Isso não descarta o
  efeito fora dos consumidores do caminho examinado.
- Restam três ocorrências unresolved por lowering: em B1, RCL, RCR e SBB; em
  B2, três RCL/RCR. Em B1 os três outputs semânticos restantes são RCL/RCR/SBB e
  continuam contaminando AL/CL/EAX/ECX candidatos a live-out. B2 mantém três
  RCL/RCR; os Jcc e o target rel32 observado não dependem delas, mas GPRs do
  estado de saída seguem parciais.
- Não foram provados outputs completos de toda a região: B1 permanece
  `AMBIGUOUS_CFG`; B2 `PARTIAL_OBSERVED_PATH`; boundary não é promovido a exit.
  Counts de store DAGs acima são a medida disponível, não uma prova de liveness
  depois do boundary.

### Seletor A e dispatcher

O documento existente confirma em uma ocorrência runtime o store em
`0x142ADE68D`, load do mesmo EA em `0x142AE0ABC`, `ADD R8,RDX` em
`0x142AE0F32` e `JMP R8` em `0x142AE0F4F`. Os dois destinos associados às arms
do seletor são `0x140E65B6A` (true) e `0x14182F006` (false). Isso permanece
`RUNTIME_OBSERVED`: o arquivo de sequência/provenance entre store e load não
está disponível, então não se excluem writers intermediários. Também falta o
slice de proveniência de `RDX` no ADD final. A forma candidata fica
`loaded_or_rewritten_selected_pointer + RDX_at_0x142AE0F32`; não há expressão
universal de target recuperada e não se equipara esse RDX ao RDX usado antes no
seletor.

### Testes e limites

Baseline, antes das mudanças: `tests.test_griffin_region_recovery` — 4 OK;
reducer self-test — PASS. Após as mudanças, os mesmos 4 testes e o self-test
passaram. Os testes B1/B2 agora verificam explicitamente slots, ausencia de EA
fabricado, counts de MemorySSA, SAL, CF-zero restrito ao SBB B2, e PUSHFQ.
Falhas intermediárias durante a edição foram expectativas antigas do teste
(que exigiam SAL/PUSHFQ unresolved) e uma expectativa de nó SUB anterior à
normalização para AFFINE; ambas foram corrigidas e o teste final passou.

Lacuna mínima seguinte: prover simbolicamente os live-outs alcançados por
RCL/RCR, e o SBB B1 dependente de carry. Só essa evidência justificará operadores
novos; não implementar semântica x86 genérica nesta rodada.

JSON estruturado atualizado no mesmo caminho: `out/deobfuscator_local/region_results.json`.
Teste ampliado no mesmo caminho: `lwk-tools/tests/test_griffin_region_recovery.py`.

Validação final (Python 3.10.14, comandos sob `timeout 30s` + `prlimit`):

```text
python -m unittest tests.test_griffin_region_recovery -v  # 4 OK
python semantic_block_reducer.py --self-test             # PASS
```

## Rodada 1.24 — slices de dependência e continuação (2026-11-03)

Investigação read-only nos mesmos casos/artifacts; PE hash validado. Não houve
patch de semântica. Foram lidas somente janelas indexadas da RKTRACE existente
(PRE_STATE, até seq 4.804.644) e 128 instruções estáticas a partir do target
B2. Etapa consolidada: 0,375 s, pico RSS 33,38 MiB, sob 512 MiB/30 s. O JSON
existente preserva 1.23 e agora contém `round_1_24`, inventário de writes,
live-outs e cadeias por operação.

### B1/B2 — slices de dependência, outputs e consumidores

O JSON lista os writes observados: 35 instruções B1 e 62 B2 (59 instruções com
algum write explícito de registrador/FLAGS/store no inventário). Isso não
equivale a todas as saídas serem live-outs; são candidatos e consumidores
observados do caminho.

| Região/operação | Cadeia demonstrada | Classificação |
|---|---|---|
| B1 `RCL CL,CL` @ `0x1401BD7C0` | CF→`SBB AL,AL` @ `7C2`; efeito em RCX é sobrescrito pela `LEA RCX` @ `0x1401BD838` antes do store `[rsp+0xb0]` @ `0x142838977`. | `DEAD_ON_OBSERVED_PATH`. |
| B1 `SBB AL,AL` @ `0x1401BD7C2` | AL chega como operando a `TEST R9,RAX` @ `0x1401BD861`, mas `JAE` @ `0x1401BD864` testa CF=0 do TEST. RAX é sobrescrito no bloco seguinte antes de read. | `DEAD_ON_OBSERVED_PATH` para os consumidores observados. |
| B1 `RCR CL,1` @ `0x1401BD7F5` | CL/CF seguem para `SBB AL,0x9d` no decode sobreposto @ `7F7` e `ADD ECX,-0xa` @ `7F9`; `LEA RCX` @ `838` redefine RCX antes do store. | `DEAD_ON_OBSERVED_PATH`; overlap SBB fora do lowering B1. |
| B2 `RCR ECX,1` @ `0x1401298E4` | ECX/CF→`RCL CL`→`SHR/SAL`→`RCL EAX`→operando de TEST. Porém TEST @ `964` limpa CF e JAE @ `967` consome apenas CF. | `DEAD_ON_OBSERVED_PATH` quanto à decisão/outputs observados. |
| B2 `RCL CL,1` @ `0x1401298E6` | CL/CF→SHR/SAL→count do RCL EAX→operando de TEST; a decisão JAE independe do valor. | `DEAD_ON_OBSERVED_PATH` quanto à decisão/outputs observados. |
| B2 `RCL EAX,CL` @ `0x140129923` | EAX→operando de TEST; TEST limpa CF, logo JAE é constante-tomado. AL→R8B @ `925` é sobrescrito por MOVABS R8 @ `945`; RAX no destino é sobrescrito antes de read. | `DEAD_ON_OBSERVED_PATH`; não é live-out do destino observado. |

Verificação decisiva: bytes em `0x140129964` são `49 85 C2` (`TEST R10,RAX`),
imediatamente seguidos em `0x140129967` por `73 F4` (`JAE`). Não há instrução
intermediária. TEST define CF=0; JAE testa `!CF`, portanto sua condição é
constante verdadeira e independe dos operandos do TEST. O próximo RIP observado
`0x14012995D` confirma o ramo tomado. O lowering representa a condição do JCC
como constante 1. B1 tem o mesmo padrão TEST→JAE; AL é sobrescrito no destino
antes de read. Também verificamos o slot B1: store idx 4763934 e load idx
4764512 usam EA `0x6000007FD378`; a LEA anterior já pôs `RCX=0x140000000`, valor
observado no store e após o load (idx 4764513). Portanto o load real não consome
valor das rotações. Nenhuma das seis operações tem consumidor efetivo comprovado
nos caminhos observados.

### Continuação B2

Bytes/Capstone e RKTRACE confirmam `JMP rel32` em `0x14012996E` para
`0x142B024B0`; o RIP de destino aparece na captura existente (idx 2387733), logo
é `TRACE_OBSERVED`, não mera alcançabilidade estática. Foram decodificadas
exatamente 128 instruções estáticas no destino, sem expansão de CFG. No caminho
observado, RAX vindo de B2 é substituído por `MOV RAX,[RSP+0x600]` em
`0x142B024CB` antes de uma leitura; o primeiro read após esse write é
`MOV RDX,RAX` @ `0x142B024D3`. RCX de B2 é substituído por `LEA RCX,[RIP-...]`
@ `0x14012993B` antes do salto. O primeiro read observado de RCX no destino é
`MOV R11,RCX` @ `0x142B02710`, idx 2387891. Assim, não há carry-tainted EAX/ECX
passado como esse estado de entrada ao destino nesse caminho. Além disso, o JAE
antes do salto é constante-tomado pelo CF=0 do TEST; os rotates não controlam a
decisão observada. Não generalizar a conclusão a caminhos alternativos.

### Seletor A → dispatcher

Permanece `RUNTIME_OBSERVED`, sem expressão universal demonstrada. O caso
documentado usa seqs aproximadamente 5.666.956–5.669.428; os arquivos
`rearm-d`/`p20` citados não estão disponíveis e a RKTRACE canônica local termina
em seq 4.804.644. Há igualdade do EA observado `0x6000007FD7F8` e do valor no
store/load em registro histórico, mas não sequência reutilizável para excluir
clobbers entre eles. O valor/proveniência de RDX no `ADD R8,RDX` também não tem
reaching-writer slice disponível; a anotação histórica sobre o resultado não
substitui essa prova. Status de clobber: `INSUFFICIENT_EVIDENCE`; target:
`UNKNOWN` (targets true/false documentados `0x140E65B6A`/`0x14182F006`).

### Ranking sem implementação nesta rodada

1. **Não implementar RCL/RCR por causa do JAE B2:** o salto já é resolvido como
   verdadeiro pelo TEST que o precede; as dependências nos operandos não mudam
   essa decisão e os GPRs são eliminados antes do primeiro uso no destino.
2. **Não implementar RCL/RCR B1:** o slot posterior foi encontrado, mas sua
   reaching value é `0x140000000`, independente das rotações.
3. **SBB AL,AL B1:** sem consumidor efetivo demonstrado no caminho observado;
   não implementar até surgir outro output dependente.

Nenhuma implementação foi feita. B1 segue `AMBIGUOUS_CFG`; caminhos alternativos
continuam sem prova all-path; A dispatcher `RUNTIME_OBSERVED`. Inventário e
status detalhados foram acrescentados em
`out/deobfuscator_local/region_results.json`; os testes existentes não foram
alterados nesta investigação.

### Rodada 1.25 — composição local e raízes (concluída com limitações)

Somente RKTRACE existente, bytes PE e rows locais; sem driver, trace novo ou
CFG global. Os índices abaixo são observações de uma execução, não prova de
todos os decodes/caminhos.

| Edge | Simplificação e successor observado | Primeira decisão posterior e raízes locais |
|---|---|---|
| B1: TEST/JAE → `0x142838964` | `TEST` idx 4763921 limpa CF; `JAE` idx 4763922 é true. O caminho observado vai por `0x1401BD85A` → `0x1401BD86B` → `0x142838964`. ZF/SF/PF/OF do TEST não são lidos antes do primeiro writer `SUB RSP,0x538` idx 4763933. | `JE` idx 4765396 (`0x14283A270`) lê ZF do `SHR RDX,32` idx 4765362, cujo input foi `RDX=RAX | LOAD64([RSP+0x20])`. Row slice (5 instruções, 11 nós, 0 unresolved) produz `HIGH32_ZERO_GUARD(OR(INPUT RAX, MEM_INPUT stack-slot))`. Valores observados: RAX=`0x7f506a541cc6b231`, load `[RSP+0x20]`=`5`; guarda false, successor fall-through idx 4765397; `DIV [RSP+0x20]` e JMP para `0x14283A281` idx 4765400 são observados. RAX de entrada da continuação já havia sido substituído por load stack em idx 4763940; o DAG anterior que gera RAX e a versão do slot permanecem parcialmente simbólicos. |
| B2: TEST/JAE → `0x142B024B0` | `TEST` idx 2387729 limpa CF; `JAE` idx 2387730 é true. Sucessor `0x14012995D` → JMP rel32 idx 2387732 → target idx 2387733. ZF/SF/PF/OF do TEST não são lidos antes do primeiro writer `SUB RSP,0x570` idx 2387741. O `JO` do decode alternativo não é executado. | `JE` idx 2388379 (`0x142B02F8B`) lê ZF do `SHR RDX,32` idx 2388365, após `RDX=RAX | R15`. Row slice (4 instruções, 11 nós, 0 unresolved) produz `HIGH32_ZERO_GUARD(OR(INPUT RAX, INPUT R15))`. R15 veio de `[RDX+RCX]` idx 2388338: EA observado `0x1401A3910`; bytes PE nesse VA são qword `0x10B`, igual ao valor trace observado em R15. Como `0x10B` não tem bits altos, a guarda reduz para `HIGH32_ZERO(RAX_slice)`. RAX no slice é `0xD5D8478E22F76525`, então JE é false; successor XOR/DIV observado e JMP para `0x142B02F99` idx 2388383. O RAX carregado inicialmente de `[RSP+0x600]` é sobrescrito por `MOVZX EAX,R14B` idx 2388319 antes deste slice; portanto não é raiz desta decisão. |

**Pseudocódigo funcional recuperado, limitado a estas decisões:**

```c
// Caminhos observados; os predicados posteriores são simbólicos, não constantes.
if (true) {                         // TEST→JAE em B1/B2: CF=0
    state = observed_successor;
}
// B1: JE iff high32(RAX_slice | stack_input_rsp20) == 0; observado false.
// B2: JE iff high32(RAX_slice) == 0; R15=0x10B no image/trace observado; false.
```

As seis operações carry/rotate não chegam a esses predicados: B1 RAX é refeito
por load de stack antes do uso; B2 a cadeia do segundo JE é refeita a partir de
R14B/R12/RDI/R15 e memória do target. Raízes locais demonstradas: B1 inclui um
`MEM_INPUT` de stack e RAX já calculado; B2 o slice reduz a RAX calculado (R15
é constante baixa no image observado). **Não** foi provado um conjunto mínimo
de raízes de função: os DAGs anteriores e as versões de memória não foram
compostos até um resultado terminal, e o boundary B1 segue `AMBIGUOUS_CFG`.

Expansão verificável do slice B2 (aritmética mod `2^64`; snapshots intermediários,
não uma expressão universal do frame):

```text
r14b = low8(R14D_pre & EDX_pre)       // AND R14D,EDX @ 0x142B02E3A
rdi1 = RDI_pre * R12                 // IMUL @ 0x142B02E40
rax1 = zext(r14b) * R12 + rdi1       // MOVZX/IMUL/ADD @ 0x...2E44..2E4C
r15_1 = R15_pre * R12                // IMUL @ 0x142B02E5C
rax_slice = rax1 + r15_1             // ADD @ 0x142B02E60 = 0xD5D8478E22F76525
JE = (high32(rax_slice | 0x10B) == 0) // false in trace; equals high32(rax_slice)==0
```

Os leaves `R14D_pre`, `EDX_pre`, `RDI_pre`, `R15_pre`, `R12` ainda precisam de
slicing até a entrada do target; logo são dependências locais identificadas,
não raízes mínimas finais. A leitura `[RDX+RCX]` de `0x1401A3910` é outra raiz
de memória eliminada da guarda após provar que seu valor observado coincide
com o qword estático `0x10B`.

Uma tentativa de lower do prefixo B2 inteiro até o segundo JE (647 rows) excedeu
o orçamento configurado de 20.000 nós (31.132 nós; 12,052 s), então não foi usada
como evidência final. Os slices compactos de decisão acima ficaram em 11 nós
cada. Resultado 1.25: edges observados e predicados locais recuperados; nenhuma
semântica RCL/RCR/SBB adicionada, nenhum ramo alternativo promovido e nenhuma
alegação de pseudocódigo completo.

## Rodada 1.26.3 — versões, efeito pós-DIV e seleção bounded

Usa os mesmos eventos semânticos B1/B2 e o mesmo `target_driver.sys` verificado
por SHA-256 `04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`;
sem nova execução do `.sys`. Detalhes de perfil W3 e artifacts estão em
`archive/proxy-2026-11-03.md` § Griffin 1.26.3; resultados completos do benchmark sob
`/tmp/opencode/griffin1263-w3*.json`.

### R15: reaching definition depende do ponto de uso

No idx 2388326 (`ADD RAX,R15`), o reaching writer de R15 é o `IMUL R15,R12`
idx 2388325 (`0x142B02E5C`), cujo valor `0x42210700705E1EE5` coincide com o input
R15 do ADD. Para o guard idx 2388379, o reaching writer é outro: `MOV
R15,[RDX+RCX]` idx 2388338 (`0x142B02E9C`), valor observado `0x10B`. Portanto
não é válido ligar o ADD ao R15 do guard apenas pelo nome do registrador. A
versão anterior contribui para RAX=`0xD5D8478E22F76525`; a load posterior
contribui para o guard.

### DIV: quociente sobrescrito; resto continua propagando

Os eventos confirmam quociente `0x00CD08E5AF97755A` e resto `0x47` em idx
2388381. RAX é sobrescrito por `IMUL EAX,R13D,0x59FFD47` idx 2388384 antes do
próximo read idx 2388385, cujo input RAX é `1`. Para RDX, idx 2388399 executa
`AND R12,RDX` com R12=0 e RDX=`0x47`; o resultado de destino é 0, não há write
registrado para R12, e RDX não é modificado.

O resto não é descartável no trecho observado: `MOV R15,RDX` idx 2388400 copia
`0x47`; `AND R11,RDX` idx 2388406 escreve R11=`0x47`; `AND RAX,RDX` idx 2388412
escreve RAX=`0x47`. Pela ISA, o AND de idx 2388399 produz ZF=1, CF=OF=SF=0,
PF=1, AF indefinida; os eventos semânticos consultados não têm campos de
FLAGS pre/post. O primeiro writer posterior de FLAGS no caminho é `AND RAX,R15`
idx 2388403, antes dos efeitos de dados acima; não foi observado consumidor de
branch para aquelas flags. A inferência limitada é: operação localmente neutra
para R12 nesse estado, sem efeito duradouro de FLAGS conhecido, mas resto vivo
e propagado em registradores depois.

### API de seleção e evidência parcial

`trace_provenance.select_observed_guard_rows()` agora centraliza a seleção por
`(RIP, idx, TID, operand_reg)`, com writer de FLAGS, reaching writers
versionados, rows de eventos semânticos, memory/input roots e unresolved
frontiers. B1 seleciona idx 4765353/54/55/5362/5396; B2 seleciona idx
2388338/8362/8363/8365/8379. Os dois retornam `PARTIAL_OBSERVED_PATH` e duas
fronteiras unresolved: memory value e upstream RAX writer não expandido. A API
não resolve a proveniência de memória e não prova CFG all-path. A decodificação
Capstone para rows do reducer continua no chamador, portanto ainda não é um
frontend geral.

O W3 mede separadamente leitor/índice, seleção/provenance, adaptação/decode,
lowering, slice e serialização para B1/B2. Nas repetições quentes, seleção
automática ficou em 0,291–0,309 ms; pipeline automático total em 38,563 ms (B1)
e 40,877 ms (B2), com 5 rows e slices de 4/5 nós. Status permanece parcial.
O controle manual reproduz as listas da 1.26.1: 5 rows B1 e 4 B2. A seleção
automática acrescenta a row do load de R15 em B2 (12 em vez de 11 nós IR).
Diferenças de tempo não são speedup atribuível à seleção: há variação visível no
lowering, e a provenance/metadata não é equivalente ao controle manual. Nenhuma
otimização de `lower_rows()` foi aplicada.

## Rodada 1.26.4 — stress/profile read-only do pipeline

Data: 2026-11-03. Sem alteração de código nesta rodada, sem execução do driver,
Triton ou trace novo. PE conferido: SHA-256
`04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`. Foram
reutilizados `region_results.json`, `boundary.json`, RKTRACE frame4 e eventos
semânticos B1/B2, com seus `.idx64`/`.regs.idx64`. Execuções locais usaram os
helpers já existentes em `tests/test_griffin_region_recovery.py` e o
`lower_rows()` canônico; não houve API, adapter, reducer ou instrumentação
criados. Os JSON brutos estão em `/tmp/opencode/griffin1264-progressions.json`,
`/tmp/opencode/griffin1264-selector95.json` e
`/tmp/opencode/griffin1264-selector94.json` (o último é intermediário e não
incluía a instrução terminal completa; usar `selector95.json`). Peak RSS combinado
foi 82.820 KiB, máximo 245 nós (<16.000 cutoff; 20.000 hard cap), 95 instruções.
Não houve OS page-cache flush. Três lowering runs por caso; a primeira está
separada e as outras duas são “warm” no mesmo processo. `lower_rows()` não
expõe timers internos para IR construction, MemorySSA, rewrites/interner e DCE;
essas fases só têm tempo agregado e contadores. A seleção de roots abaixo usa
MemoryDef values e control/effect nodes como candidatos, não prova de todos os
live-outs.

### Artefatos completos antes/depois

Para não deixar a evidência só em tabelas/resumos, foi materializado o bundle
`/tmp/opencode/griffin1264-before-after.md` (SHA-256
`014bcab213d554b599d22dcfe71965804542193a001e385ed6b0448acaeb38d0`). Em cada
caso ele contém o disassembly **com bytes/RIP realmente entregue** ao helper,
seguido da saída textual literal do `PseudoCPrinter` para todos os valores de
MemoryDef e nodes de control/effect escolhidos como candidate roots. Portanto
`AFTER` não é pseudocódigo editado para leitura. Roots continuam candidatos, não
prova de live-outs completos. Para a MBA, o bundle mostra assembly e referência,
mas marca `UNSUPPORTED_STATIC_INPUT`: não foi fabricado um AFTER do reducer.

Recortes representativos, copiados do bundle:

```asm
; MBA A — PE bytes (cinco instruções; inclui OR iniciado em RVA EBDB3B)
0x140ebdb2a: imul eax, r14d, -0x1d
0x140ebdb2e: movzx eax, al
0x140ebdb31: mov rcx, rsi
0x140ebdb34: and rcx, 0xffffffffffffff00
0x140ebdb3b: or rcx, rax

; Selector B — arm de multiplicação e saída escolhida
0x142ade65f: movabs rdx, 0x3f69d99618406682
0x142ade669: imul rdx, r10
0x142ade66d: movabs r8, 0x388864bd092592e
0x142ade677: imul r8, r10
0x142ade67b: test r9b, bl
0x142ade689: cmovne r8, rdx
0x142ade68d: mov qword ptr [rsp + 0x380], r8
```

O output real de 18 rows do store terminal é:

```text
select(AFFINE(in_r10), AFFINE(in_r10),
       not_bool(ZERO_TEST8((low8(...BIT_TEST...) & low8(...)) == 0)))
```

Os `...` acima são abreviação apenas deste parágrafo; o bundle contém a string
literal completa. A forma selecionada é compatível com o finding e o teste
2.000-vetores. No full 95 rows, o pseudo literal do mesmo store ainda é um
`SELECT` com `AFFINE` e refs temporárias `v_N`; essa janela não recebeu teste
diferencial.

```asm
; B1 — tail do boundary; os bytes em 0x...7F7 têm decode sobreposto
0x1401bd7c0: rcl cl, cl
0x1401bd7c2: sbb al, al
0x1401bd7f1: sal eax, cl
0x1401bd7f5: rcr cl, 1

; B2 — decisão final observada
0x140129964: test r10, rax
0x140129967: jae 0x14012995d
0x14012995d: jmp 0x14012996e
0x14012996e: jmp 0x142b024b0

; Trampoline C, decode começando em entry+1 após EB FF
0x140190162: push rax
0x140190164: lea rax, [rip + 0x2c417393]
0x14019016b: lea rax, [rax - 0x2c434e97]
0x140190172: jmp rax
```

E os pseudocódigos correspondentes, sem reparo manual:

```text
B1 control candidate: save_flags(); saved_entry_rflags; frame_boundary_load64(0)
B2: jcc(0x14012995D, 1); jump(0x14012996E); jump(0x142B024B0)
C reducer: jump(UNRESOLVED_ADDRESS(missing_architectural_next_rip)
              + 0xFFFFFFFFD3BCB169)
E consumer prefix: jcc(0x140172777, 1); jcc(0x1401727FE, 0);
                    call(UNRESOLVED_ADDRESS, ...)
```

B1/B2/E têm também os outputs de MemoryDef escritos individualmente no bundle
(slot/versão, idx, RIP, op e expressão), incluindo as expressões que chegam a
`UNRESOLVED`. E é somente o prefixo estático de 64 instruções, não execução do
dispatcher. O arquivo `griffin1264-progressions.json` contém os disassemblies e
contadores por janela; `griffin1264-selector95.json` registra o caso full-selector.

### Matriz de capacidade e custo

| Região | Instruções/rows | Nós IR | Roots candidatos / slice | Unresolved | Lowering warm | RSS combinado | Resultado |
|---|---:|---:|---:|---:|---:|---:|---|
| MBA `0x140EBDB2A..B3D` | 5 instruções documentadas; 0 rows aceitas | — | — | — | não executado | — | `UNSUPPORTED_STATIC_INPUT`: falta bytes/Capstone→rows; o DAG de largura existente foi montado manualmente, não prova lowering |
| Selector A, 18 rows selecionadas | 18 | 54 | SELECT slice 36 | 0 | 40,8 ms | 82.516 KiB no processo comparável | `MATCH` local: teste existente compara 2.000 vetores; não é equivalência de todo bloco |
| Selector A, caminho linear completo | 95 (inclui store `0x142ADE68D`) | 249 | 31 MemoryDefs; slice de outputs 145 | 0 | 97,5 ms | 82.484 KiB | `PARTIAL`: SELECT/FLAGS sem gaps, mas pseudo expandido/ruidoso e quatro loads live-on-entry; full-window não foi diferencialmente testado |
| B1, boundary estático | 35 | 136 | 13 MemoryDef roots; 15 alcançáveis | 3 (RCL/RCR/SBB) | 110,3 ms | 82.820 KiB combinado | `PARTIAL / AMBIGUOUS_CFG`; 1 load reaching-def, 1 live-on-entry; stores unknown=0 |
| B2, path observado | 62 | 214 | 21 roots candidatos; 27 alcançáveis | 3 ocorrências RCL/RCR | 141,7 ms | 82.820 KiB combinado | `PARTIAL_OBSERVED_PATH`; 1 load reaching-def, 2 live-on-entry; TEST→JAE constante e JMP observado |
| Trampoline C | 4 instruções estáticas sobrepostas | 6 | jump slice 4 | 0 `UNRESOLVED`, mas `UNRESOLVED_ADDRESS` | 42,5 ms | processo acima | Lowering não reproduz o target; folding independente calcula `0x140172667` |
| Consumer dispatcher E, prefixo estático | 64 | 245 | 22 roots; 43 alcançáveis | 3 | 205,0 ms | 82.820 KiB combinado | `UNRESOLVED_RUNTIME_UNOBSERVED`; 2 loads resolvidos, 3 live-on-entry; fixed-point budget esgotado |

“Nós elimináveis” é apenas `total - alcançável` a partir dos roots candidatos
escolhidos; não significa redução garantida de assembly nem DCE global. O
decode anterior de 94 instruções do selector terminava em `0x142ADE689`: o bound
`0x142ADE691` cortava o store de 8 bytes iniciado em `0x142ADE68D`. A medição
completa ampliou o fim até `0x142ADE695`.

### Comparação semântica e saída real

- **MBA:** assembly documentado em `archive/proxy-2026-11-03.md` §1.18:
  `imul eax,r14d,-0x1d; movzx eax,al; mov rcx,rsi; and rcx,~0xff; or rcx,rax`;
  referência `(RSI & ~0xff) | ((uint8_t)(R14D * -29))`. O reducer recebe rows
  semânticas; `test_lowbyte_mba_width.py` valida IR manual, não lifting da
  região. Sem pseudo do reducer: `UNSUPPORTED`, não falha algébrica comprovada.
- **Selector A, 18 rows:** pseudo real do root é um `SELECT` com arms `AFFINE`
  e predicado `BIT_TEST`/`ZERO_TEST`. `_eval_semir` compara com
  `griffin_cmov_selector.next_block` em 2.000 vetores; `MATCH` do slice local.
- **Selector A, 95 rows:** pseudo real do store `[rsp+0x380]` é
  `SELECT(AFFINE(in_r14), AFFINE(in_r14), …)` com bits/ZERO_TEST; não foi
  embelezado. Nenhum teste diferencial do full window; `PARTIAL`, quatro loads
  live-on-entry e sem equivalência universal alegada.
- **B1:** 35 instruções em `0x1401BD75C..0x1401BD7F8`, como §B1. Lowering
  representa 13 MemoryDefs e deixa RCL/RCR/SBB unresolved. O pseudo dos roots
  começa por `save_flags()`, `saved_entry_rflags` e `frame_boundary_load64(0)`;
  não é uma função reconstruída. Guard posterior independente continua
  `HIGH32_ZERO_GUARD(OR(RAX, MEM_INPUT([RSP+0x20])))`, com valor da memória
  unresolved.
- **B2:** 62 instruções da RKTRACE existente. Pseudo efetivo de controle contém
  `JCC(0x14012995D, 1)`, `JUMP(0x14012996E)`, `JUMP(0x142B024B0)`; guard posterior
  é `HIGH32_ZERO_GUARD(RAX | R15)`. Três unresolved de rotate e outputs parciais;
  o resto DIV continua vivo conforme §1.26.3.
- **Trampoline C:** `push rax; lea rax,[rip+0x2c417393]; lea
  rax,[rax-0x2c434e97]; jmp rax`. Pseudo do reducer:
  `jump(UNRESOLVED_ADDRESS(missing_architectural_next_rip) + 0xFFFFFFFFD3BCB169)`;
  portanto diverge do target estático calculado externamente. Consumer não foi
  executado nesse trace.
- **Consumer E:** prefixo estático de 64 instruções de
  `0x140172667..0x140172AF1`; mistura stack, MBA byte, FLAGS, dois branches e
  CALL. Pseudo real inclui `JCC(0x140172777,1)`, `JCC(0x1401727FE,0)` e
  `CALL(UNRESOLVED_ADDRESS, …)`. É descriptor estrutural de prefixo linear, não
  caminho runtime; fixed-point esgotou budget.

### Progressão e interpretação de escala

Prefixos B1/B2 de 8, 16, 32 e comprimento completo preservam ordem e instruções
inteiras; não são boundaries semânticos independentes nem provas CFG.

| Região | N | Nós | Nós/N | unresolved | alcançáveis pelos outputs candidatos | Lowering warm mediano |
|---|---:|---:|---:|---:|---:|---:|
| B1 | 8 | 19 | 2,38 | 0 | 5 | 42,5 ms |
| B1 | 16 | 62 | 3,88 | 0 | 8 | 119,0 ms |
| B1 | 32 | 121 | 3,78 | 2 | 15 | 138,7 ms |
| B1 | 35 | 136 | 3,89 | 3 | 15 | 110,3 ms |
| B2 | 8 | 18 | 2,25 | 0 | 3 | 38,7 ms |
| B2 | 16 | 44 | 2,75 | 0 | 5 | 54,9 ms |
| B2 | 32 | 129 | 4,03 | 2 | 10 | 118,4 ms |
| B2 | 62 | 214 | 3,45 | 3 | 27 | 141,7 ms |

Os prefixes mudam em 32 instruções, quando incluem rotate/carry sem lowering e
FLAGS UNKNOWN. Não há explosão até 64; tempo não cresce monotonicamente (B1
32→35 e B2 32→62), então não extrapolar tendência. Não rodados P5/P6: não há
sequência válida até 128/256 instruções demonstrada sem atravessar controle ou
boundary. Eventos B1 existentes terminam em erro de decode após idx 4769999;
não foram rerodados.

### Gargalos e recomendações

`lower_rows()` domina o wall (≈39–205 ms em janelas 8–64; ≈98 ms no selector
95); slice/impressão/serialização, em geral, ficam abaixo de 8 ms combinados.
E64 esgota fixed-point com 245 nós. RSS máximo combinado ≈82 MiB; sem pressão
perto de 512 MiB. Não há profiling interno para atribuir custo a construção IR,
MemorySSA, rewrites/interner ou DCE; qualquer atribuição específica seria
hipótese. Estes workloads não expõem cache hit/miss. Macro catalog externo não
foi passado (`macro_specs=[]`; zero `MACRO_*` nodes).

1. **Profiling por subfase** antes de otimizar: E64 reproduz 205 ms e budget de
   fixed-point; adicionar medição temporária sem mudar semântica. Risco baixo.
2. **Integração RIP-relative LEA/JMP:** C calcula estaticamente
   `0x140172667`, mas o lowering emite `UNRESOLVED_ADDRESS`. Teste mínimo de
   address/overlap; risco semântico alto em bases e decodes sobrepostos.
3. **Entrada bytes→rows só para MBA conhecida:** zero rows chegam ao reducer;
   teste focado em `imul32→movzx→and/or` antes de qualquer frontend genérico.
   Risco em efeitos Capstone/partial writes.
4. **Roots/liveness de stores locais:** relatar outputs candidatos sem
   transformá-los em live-outs completos; risco de eliminar efeitos de memória.
5. **Legibilidade do pseudo:** selector full tem 249 nós e expressão expandida;
   compartilhamento de DAG ajudaria, mas precisa preservar width e inputs.

Correção semântica vem antes de performance: preservar FLAGS e partial writes do
selector, manter `AMBIGUOUS_CFG`/`PARTIAL_OBSERVED_PATH`, e não inferir execução
do consumer.

### Conclusão

1. Melhor redução: selector A de 18 rows, `MATCH` em 2.000 vetores para o slice.
   Full 95-row mantém SELECT, mas sem teste diferencial e com pseudo ruidoso.
2. Pior capacidade: MBA `0x140EBDB2A..3D`, barrada antes do reducer por falta de
   bytes→rows; é lacuna de integração, não falha algébrica demonstrada.
3. Maior tempo: `lower_rows()` agregado, 205 ms em E64; subpasso dominante
   desconhecido. Maior RSS ≈82 MiB, sem gargalo de memória evidenciado.
4. Subutilizados: MemorySSA é local e memória dinâmica falta nas rows estáticas;
   macro catalog não aplicado; cache counters não expostos nesses workloads.
5. Maior retorno: medir subfases e corrigir/validar integração de target C antes
   de refatoração maior.
6. Prontidão: **não** para aplicar cegamente em regiões maiores. Até 95 rows os
   casos terminam nos limites, mas E64 sinaliza fixed-point budget e os roots
   não provam outputs completos.
7. Próximo patch mínimo após aprovação: escolher um teste de integração focado
   bytes→row→lowering para MBA **ou** teste do target C; não otimizar reducer
   nesta rodada.

Região F não selecionada: candidatos grandes já documentados (`.grfn1`, frame
   22, reducer-lite e consumer `0x140172667`) não oferecem uma sequência única
bounded com assembly, memória, branch/dispatcher e finding comparável sem
reutilizar output global ou atravessar decodes alternativos. E64 já fornece
stress estático de dispatcher; não foi criado benchmark artificial.

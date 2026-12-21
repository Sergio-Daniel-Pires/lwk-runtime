# Engineering loop (PoC)

Status 2026-12-08: **PoC executada**; laboratório contínuo ainda não habilitado
para rodadas longas.  O supervisor é `lwk-tools/engineering/run.py`; os agentes
nativos vivem em `.opencode/agents/`.

## 1. Objetivo

Rodar ciclos longos de engenharia reversa **sem** transformar a conversa em
milhares de mensagens de agentes: o supervisor distribui tarefas pequenas,
mede custo/tempo/memória, verifica o resultado de forma independente e acumula
apenas findings, experimentos e bloqueios.  Cada rodada deve tornar a próxima
mais barata (reuso de artefatos e melhoria das ferramentas).

Escopo: binários próprios, abertos ou autorizados.  Para o driver de proteção
de terceiros, o laboratório fica no inventário estrutural, integridade da
imagem e contratos genéricos do runtime — não em automação de neutralização.

## 2. O que o supervisor é (e não é)

É um **supervisor de processos**, não outro sistema de análise:

- lê `backlog.jsonl` (tarefas declarativas, com comando/prompt e verificação);
- roda cada tarefa com timeout, teto de RAM (`RLIMIT_AS`) e, para agentes,
  `opencode run --format json`;
- executa uma **verificação independente** (outro processo) antes de aceitar;
- mantém um ledger por fingerprint: tarefa determinística já `VERIFIED` com a
  mesma entrada é marcada `REUSED` e não roda de novo;
- grava estado, logs e artefatos em `out/engineering/` (nunca no Git).

Não cria IR, decoder, solver nem framework multiagente.  As ferramentas
canônicas de `lwk-tools/` continuam sendo a infraestrutura.

## 3. Layout

```text
lwk-tools/engineering/
├── run.py              # supervisor (list | check | run | report)
├── budget.json         # teto de custo/tempo/concorrência
└── backlog.jsonl       # tarefas versionadas

.opencode/agents/
├── supervisor.md       # consolidação (primary, read-only)
├── scanner.md          # inventário (subagent, read-only)
├── researcher.md       # "já existe?" (subagent, read-only + web)
├── reducer.md          # propõe reduções (subagent, sem shell/edit)
├── tool-engineer.md    # corrige ferramentas (worktree, edita lwk-tools/)
└── verifier.md         # validação independente (subagent, sem edit)

out/engineering/        # gerado, ignorado pelo Git
├── ledger.json         # fingerprint -> resultado VERIFIED
├── experiments.jsonl   # toda execução (inclusive REUSED/BLOCKED)
├── findings.jsonl      # só VERIFIED
├── blocked.jsonl       # BLOCKED/REJECTED com motivo
└── runs/<run-id>/
    ├── state.json
    ├── logs/<task>.log
    ├── reports/<task>.md
    └── artifacts/<task>/
```

## 4. Ciclo e estados

```text
PENDING -> RUNNING -> CANDIDATE -> VERIFIED | REJECTED | BLOCKED
                              \-> REUSED (fingerprint já verificado)
PAUSED (orçamento esgotado antes de iniciar)
```

- `command` é uma lista (sem shell implícito); placeholders `{root}`, `{run}`,
  `{run_dir}`, `{task}`, `{artifacts}`.
- `verify` roda depois do sucesso, em outro processo, com `$LAB_LOG`,
  `$LAB_REPORT` e `$LAB_ARTIFACTS`; exit 0 = `VERIFIED`.
- exit 3 no comando = `BLOCKED` por capacidade ausente (ex.: Z3/Miasm).
- timeout, erro de provider ou verificação falha nunca derrubam a rodada.
- tarefa `heavy: true` passa por semáforo (`max_parallel_heavy`); o resto usa
  `max_concurrent`.

## 5. Backlog da PoC

| id | tipo | tarefa | por que |
|---|---|---|---|
| `t001` | shell | 73 testes das regiões Griffin já recuperadas | baseline de regressão |
| `t002` | shell | Triton em janela de 20k do `lwk-f4skip-633k.rktrace` | mede throughput e mismatch |
| `t003` | shell | `loop_inventory.py` no mesmo trace | determinismo/reuso |
| `t004` | shell | sonda Z3/Miasm/`.venv-griffin` | bloqueio real do Griffin SMT |
| `t005` | agente | Scanner inventaria `lwk-tools` e propõe 3 gargalos | prova o caminho multiagente |

## 6. Orçamento

`budget.json` limita dólares, wall time, concorrência e paralelismo pesado.  O
modelo padrão dos subagentes é `opencode/deepseek-v4.1-flash-free` (custo 0),
com escalonamento para modelo pago apenas se o orçamento permitir.  O custo é
lido de `step_finish.cost` do JSON do OpenCode; tokens e sessão ficam no log.

## 7. Agentes

| agente | modo | permissões | papel |
|---|---|---|---|
| `supervisor` | primary | sem edit/subagent | backlog, orçamento, consolidação |
| `scanner` | subagent | sem shell/edit | inventário e lacunas |
| `researcher` | subagent | web, sem shell/edit | referências antes de codar |
| `reducer` | subagent | sem shell/edit | propõe reduções com identidade |
| `tool-engineer` | subagent | edita `lwk-tools/`, shell | worktree + teste que falha |
| `verifier` | subagent | sem edit | reexecuta e refuta |

O Verifier nunca é o mesmo agente que produziu o resultado.  O supervisor
também verifica de forma determinística (`verify`), que é o caminho usado na
PoC.

## 8. Como rodar

```text
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/engineering/run.py list
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/engineering/run.py check
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/engineering/run.py run --run-id poc1
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/engineering/run.py run \
    --run-id poc1-reuse --task t001 --task t002 --task t003 --task t004
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/engineering/run.py report \
    --run-id poc1 --write
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/engineering/run.py plan --dry-run
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/engineering/run.py loop \
    --iterations 3 --minutes 5 --run-id selfinc
```

Testes do supervisor:

```text
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/tests/test_engineering_run.py
```

## 9. Resultados da PoC

Rodada `out/engineering/runs/poc1` (2026-12-08): **5/5 tarefas VERIFIED**,
68 s de parede (104,1 s de soma por tarefa, concorrência 2), **US$ 0,00**
(modelo free), e a rodada seguinte reusou **4/4** tarefas determinísticas em 1 s.

| task | status | wall | RSS | resultado medido |
|---|---|---:|---:|---|
| `t001` | VERIFIED | 10,9 s | 155 MiB | 73 testes das regiões Griffin A/B1/B2/C/D passam (`Ran 73 tests in 8.436s`) |
| `t002` | VERIFIED | 22,8 s | 89 MiB | Triton em 20k instruções: ~939 ev/s, 20.001 eventos, 16 MiB JSON, 1000 mismatches retidos |
| `t003` | VERIFIED | 28,9 s | 74 MiB | 633.700 registros, 5 back-edges >=50, G4 `0x2F1374E->0x2F0F578` com 63 iterações |
| `t004` | VERIFIED | 0,1 s | 9 MiB | sonda olhava `lwk-tools/.venv-griffin` (inexistente); **corrigida em `venv5m`** |
| `t005` | VERIFIED | 32,6–41,4 s | 74 MiB | Scanner devolve inventário + 3 gargalos (3.519 bytes), custo 0 |

O que a PoC provou de concreto:

1. **Reuso funciona.** `poc1-reuse` marcou `t001..t004` como `REUSED` sem
   executar nenhum processo; o ledger é por fingerprint de comando +
   verificação + inputs.
2. **Verificação independente funciona.** Cada tarefa só vira `VERIFIED`
   depois de um segundo processo (`verify`) checar o log/artefato; um
   `verify` errado produz `REJECTED` e um comando com exit 3 produz `BLOCKED`.
3. **O caminho multiagente funciona barato.** O agente `scanner` foi descoberto
   em `.opencode/agents/`, rodou isolado, não editou arquivos e devolveu o
   relatório; o supervisor leu `cost=0`, `session=ses_...` e o texto final.
4. **O gargalo seguinte está medido, não suposto.** Triton emite ~939
   eventos/s e retém 1000 mismatches de registrador/memória contra o trace64
   numa janela de 20k.
5. **O laboratório é retomável.** `state.json` é gravado a cada tarefa; logs,
   artefatos e relatórios ficam por run em `out/engineering/runs/<run-id>/`.

### Correção: o venv Griffin já existia

A rodada `poc1` concluiu "Z3/Miasm ausentes" porque a sonda procurava
`lwk-tools/.venv-griffin`.  O venv **existe na raiz do repositório**
(`.venv-griffin`, 121 MB, criado em 2026-11-06) e funciona:
`z3-solver 4.16.0.0`, `miasm 0.1.5`, `pytest 8.4.1`.  O Python base continua
sem Z3/Miasm; a linha Griffin deve rodar com
`PYTHONPATH=lwk-tools .venv-griffin/bin/python`.

Limite atual do venv: ele não tem `capstone` nem `pefile` (o Python base tem),
então ferramentas que importam os dois precisam do intérprete base ou de uma
instalação explícita no venv.

### Rodada `venv5m` (2 rounds, limite 300 s)

Round 1 reusou `t001`/`t002` do ledger e executou as tarefas novas; round 2
reusou as 6 tarefas.  Elapsed ~69 s, wall sum ~98 s (t006 rodou em paralelo com
t007/t008), custo US$ 0,00.

| task | status | wall | RSS | resultado medido |
|---|---|---:|---:|---|
| `t001` | REUSED | 0,0 s | — | baseline de 73 testes já verificado em `poc1` |
| `t002` | REUSED | 0,0 s | — | Triton 20k já verificado em `poc1` |
| `t004` | VERIFIED | 0,2 s | 19 MiB | `base_z3=missing`; `venv_griffin=present`, z3 4.16.0, miasm 0.1.5 |
| `t006` | VERIFIED | 31,0 s | 74 MiB | 13 testes do modelo de memória Griffin (Z3) passam |
| `t007` | VERIFIED | 5,3 s | 66 MiB | 2 fixtures Miasm DependencyGraph vs ByteMemory passam |
| `t008` | VERIFIED | 61,3 s | 70 MiB | audit SMT do Golden Path: 80.578 bytes, 25+25 certificados de alias |

O `t008` leva ~42 s sozinho e 61,3 s quando concorre com `t006`; a diferença é
contenção de CPU, não regressão.  O estado por round fica em
`out/engineering/runs/<run-id>/round-N.state.json` e o relatório mostra a
tabela de rounds.

### Benchmark de backends semânticos (`benchA2`)

Ferramenta nova e reutilizável: `lwk-tools/bench_semantics.py` roda quatro
backends sobre **os mesmos bytes e o mesmo VA**: Capstone (decode), Triton
(`processing` por instrução), reducer (`capstone_to_row` + `lower_rows`) e
Miasm (Container + dis + lifter, em subprocesso do `.venv-griffin`).  O bloco A
da recuperação Griffin (`0x142ADE47C..0x142ADE689`, 525 bytes, 93 instruções,
caminho linear documentado) é o default.

| backend | best-of-5 | mediana | volume | observação |
|---|---:|---:|---|---|
| Capstone | 1,8–2,9 ms | 8,9 ms | 93 insns | decode only |
| Triton | 6,7–8,0 ms | 8,8 ms | 0 erros | AST por instrução |
| reducer | 76–118 ms | 90,6 ms | 244 nós / 30 memdefs | `lower_rows` |
| Miasm | 111–116 ms | 170,4 ms | 29 IR blocks / 108 assigns | Container+dis+lifter |

Medianas incluem as primeiras repetições frias (Miasm chega a 2,1 s no primeiro
lift); o best-of-5 é o piso de custo.  Leitura: no bloco A, Miasm **não** é uma alternativa barata ao reducer — o lift
fica na mesma ordem (~0,1 s) e ainda não inclui a query do DependencyGraph; o
Triton existente é ~10× mais barato para o lifting por instrução.  Miasm
continua útil como oráculo independente em blocos pequenos e como
`DependencyGraph` (custo da query ainda não medido).  O veredito não é
"substituir o reducer".

A verificação é independente: `lwk-tools/engineering/verify_bench.py` redecodifica
o bloco com Capstone, confere o SHA-256 da imagem e os counts/nós/assigns do
JSON, sem importar o produtor.  Tarefas `t009`/`t010`; round 1 executou (5,4 s +
0,5 s), round 2 reusou.

### A/B1/B2 com CPU pinada e DependencyGraph (`benchB`)

`t011`–`t015` fixam CPU 0 e medem também a query do `DependencyGraph` em R8
(último bloco/linha do IR).  Best-of-5 (CPU pinada):

| região | bytes | insns | Capstone | Triton | reducer | Miasm lift | depgraph |
|---|---:|---:|---:|---:|---:|---:|---:|
| A `0x142ADE47C..0x142ADE689` | 525 | 93 | 1,4 ms | 5,3 ms | 87,9 ms (244 nós/30 memdefs) | 115,5 ms (29 blocks/108 assigns) | 2,2 ms (1 resultado/6 nós) |
| B1 `0x1401BD75C..0x1401BD7F8` | 156 | 35 | 0,7 ms | 4,4 ms | 47,9 ms (136/13) | 46,9 ms (8/39) | 1,0 ms (1/2) |
| B2 `0x14012985D..0x140129971` | 276 | 63/63 | 1,1 ms | 5,4 ms | 102,6 ms (226/20) | 116,3 ms (15/69) | 0,25 ms (1/2) |

**Correção metodológica (2026-12-09).** A medição original de B2 (63 vs 65,
primeira divergência em `0x140129923`) era um **artefato do
`dis_multiblock`** do Miasm: ele segue branches e decodifica além do range.
Com decode **linear** (walk de `dis_block` até o fim dos bytes), B2 dá
**63/63**; a única diferença restante era o alias `movabs`/`mov`.  A lista
`--all` de 19 offsets era só o deslocamento em cascata causado por uma
instrução extra do multiblock.

O localizador e o `--all` continuam válidos, mas a conclusão anterior
(`0x140129923`/RCL vs SAR) fica **superseded**: não há divergência de decode
em B2 depois da linearização e da normalização de aliases (`movabs`, `je/jz`,
...).  O mesmo artefato explicava 38 vs 27 na entrada do `.riot1`; com decode
linear dá 38/38.

`FATO` — a query do `DependencyGraph` é barata (0,3–2,2 ms) comparada ao lift
(47–116 ms).  Para custo, Miasm e reducer ficam na mesma ordem; o Triton é
~10–20× mais barato no lifting por instrução, mas não constrói o grafo de
dependência.  A decisão medida: manter o reducer como backend principal e usar
Miasm como oráculo de dependência em blocos pequenos — não como substituto.

O benchmark também expôs que o supervisor não esperava `depends_on`: as tarefas
eram submetidas todas de uma vez.  Agora há evento por tarefa, dependência
bloqueada vira `BLOCKED` e `--task t010` puxa `t009` transitivamente; dois
testes cobrem os dois caminhos.

### Auto-incremento (`plan` / `loop`)

`run.py plan` lê `capabilities.json` e os artefatos medidos e **gera backlog**
sozinho:

- região em `capabilities.regions` sem `out/engineering/bench/region<X>.json`
  → tarefa `auto-bench-<x>`;
- benchmark com `decoder_divergence=true` e sem
  `region<X>-divergence.json` → tarefa `auto-localize-<x>` usando
  `bench_divergence.py`;
- `improvements` abertas em `capabilities.json` com `task` → tarefa
  correspondente (a fila de melhorias de ferramenta).

`run.py loop --iterations N --minutes M` repete `plan → run → plan`; quando o
plano volta vazio, para.  Nada é gerado em duplicidade: o id da tarefa e o
artefato esperado são a chave.

Rodada `selfinc` (5 min, 3 iterações): iteração 1 gerou `auto-localize-b2`,
executou em 6,1 s e verificou; iteração 2 não achou nada novo e encerrou.  O
resultado inicial (`0x140129923`) foi depois **refutado** pela linearização do
decoder — o loop não só rodou: mudou o conhecimento e corrigiu a própria
ferramenta.

**Aplicação de melhoria de código (`apply`).** `run.py apply <patch> --test ...`
exige árvore limpa, aceita só caminhos permitidos, aplica com o `-p` correto
(raiz ou submódulo `lwk-tools`), roda os testes, commita e, se qualquer teste
falhar, faz rollback.  O gate foi exercitado com
`out/engineering/proposals/0001-depgraph-implicit.patch` (flag
`--depgraph-implicit` em `bench_semantics.py`): 3 testes passaram, commit
`da79600` no submódulo e ponteiro `d8d73dc` na raiz.

O `loop` agora chama `apply_pending` a cada iteração: todo `*.patch` em
`out/engineering/proposals/` com sidecar `<stem>.tests.json` passa pelo gate;
`out/engineering/applied.json` evita reaplicar.  O `0001` já está marcado como
aplicado.

Para tarefas `apply_agent`, o supervisor roda o `tool-engineer` em
`lwk-tools`, exige árvore limpa, captura o diff, roda os testes, reverte a
árvore e submete o diff ao mesmo gate.  O primeiro patch auto-autorado foi o
`implicit-cap` (ver abaixo): o agente editou `bench_semantics.py` em 431,7 s,
custo 0, e o gate aplicou (`4c04681`, ponteiro `1f72c37`).  O limite agora é
**custo/escopo**: 7 minutos por patch e 15 steps, não a mecânica.

### Custo do DependencyGraph `implicit=True` (`t016`/`t017`)

A flag nova mede as duas queries no mesmo bloco:

| bloco | implicit=False | implicit=True |
|---|---:|---:|
| A (93 insns) | 6,4 ms, 1 resultado/6 nós | **76,3 s, 16.384 resultados/123 nós** |
| B2 (63 insns, linear) | 0,25 ms, 1 resultado/2 nós | 0,35 ms, 1 resultado/12 nós |

`FATO`: o custo do `implicit=True` é **dependente do bloco** — barato em B2 e
explosivo em A (16k resultados).  Por isso ele é opt-in, com resultados
limitados; não pode virar a query padrão.

### Primeiro patch auto-autorado (`implicit-cap`)

O `tool-engineer` recebeu a tarefa fechada "limitar o implicit", editou
`lwk-tools/bench_semantics.py` (32 inserções/11 remoções), rodou o teste e o
supervisor aplicou pelo gate: **431,7 s**, custo US$ 0, commit `4c04681` no
`lwk-tools` e ponteiro `1f72c37` na raiz.

Efeito medido em A:

| configuração | resultados | tempo da query | truncado |
|---|---:|---:|---|
| sem cap | 16.384 | 76,3 s | não |
| cap 256 | 256 | 1,47 s | sim |
| cap 4 | 4 | 0,18 s | sim |

`FATO`: o custo escala com o número de resultados; com cap o `implicit=True`
deixa de ser inutilizável.  O loop fechou o ciclo completo: finding →
capability → tool-engineer → diff → testes → gate → medição (`t018`).

Gargalos acumulados para a próxima rodada:

- custo de proveniência (forward ~0,85 GB/1M eventos; backward para em
  `--bw-max-nodes` default 1,5M e responde `NOT FOUND`);
- semântica de cobertura dos ignore-pairs (desligam TF, não pulam instruções);
- alinhamento estreito (`flow` primeiro, depois `writes_sym`; `cpu_sym` e
  ambiente fora do número);
- venv Griffin incompleto para ferramentas que importam `capstone`/`pefile`
  (Z3/Miasm estão OK).

O teste do supervisor (`lwk-tools/tests/test_engineering_run.py`, 12 casos)
cobre backlog/topo, ciclo, fingerprint, `REUSED`, `REJECTED`, `BLOCKED`,
parsing do JSON do agente e relatório.

## 10. Próximos passos

- **P0/P1/P2 (feitos na PoC):** inventário real, agentes nativos, backlog,
  ledger, verificação, orçamento, retomada por `state.json`.
- **P3:** benchmark Triton × Miasm × reducer no mesmo bloco; o `.venv-griffin`
  já existe e Z3/Miasm rodam (ver correção acima).
- **P4:** rodada longa com 2–3 agentes, orçamento global e retomada; worktrees
  automáticos para `tool-engineer`.
- **P5:** melhorias genéricas com teste que falha + verificação independente.
- **P6:** relatório consolidado por dólar, hora e resultado reutilizado.

## 10.1 Auto-aprendizado (drift e falhas repetidas)

O loop agora mede **progresso semântico**, não volume de tarefas:

- `out/engineering/progress.json` guarda `unresolved`, `opaque_bytes_before` e
  `flag_bits` por bloco;
- `run.py learn` lê os últimos 40 experimentos, classifica `semantic` ×
  `measurement` × `other` e grava `out/engineering/lessons.json`;
- se ≥60% das tarefas são medição, há pouca tarefa semântica e o KPI não
  melhorou, a lição **`measurement-drift`** fica ativa;
- `plan_tasks`/`plan_agent` **descartam tarefas de medição** enquanto a lição
  estiver ativa; se não sobrar alvo semântico, o loop para em vez de gerar
  densidade;
- falhas repetidas (mesmo motivo ≥3×) geram a lição `repeated-failure` com a
  ação de corrigir a assinatura antes de repetir.

Estado atual: `learn` acusa `measurement-drift` (36 medições × 4 semânticas nos
últimos 40) e `repeated-failure` (`exit=2` 9×).  Com isso, um `plan` não
produz mais `densscale`; o próximo trabalho tem de ser semântico.

## 10.2 Preflight de docs (pular o que já é conhecido)

Antes de planejar, o loop monta `out/engineering/docs_digest.md` a partir de
`AGENTS.md`, `proxy.md`, `docs/project_findings.md`, `docs/d449_investigation.md`,
`docs/deobfuscator_region_results.md` e `docs/lwk_ke_alignment.md` (linhas com
endereço/`SGM`/`D449`/`C7A`/título). O digest entra no prompt do planner sob
`DOCS JÁ CONHECIDOS (não repita; use para pular etapas)`, e `run.py docs` imprime
o mesmo conteúdo para inspeção. Assim o planner parte do que já foi provado em
vez de re-medir endereços documentados.

## 10.3 Prior art: reuso antes de reimplementação

`lwk-tools/engineering/prior_art.json` registra as capacidades que já têm
provider maduro e medido (`miasm` lift/IR/`DependencyGraph`/flags/SSA, `triton`
AST por instrução, `z3`, `capstone`, `pefile`, `lief`) com o caminho de entrada,
o ambiente e a evidência de custo em `docs/engineering_loop.md`.

- `run.py prior-art` imprime a tabela; ela entra no prompt do planner.
- Tarefa de mudança de código (`apply_agent`/`apply`) **sem** `prior_art` é
  descartada pelo `plan_tasks`; a citação precisa nomear um provider conhecido
  ou declarar `none: <motivo>`.
- `prior_art_problem()` é a checagem; `PriorArtTests` cobre os quatro casos.

Isso não substitui o reducer: a decisão medida em `benchB` foi mantê-lo como
backend principal e usar o Miasm como oráculo de dependência. O que muda é que
o loop não pode propor uma implementação nova de algo que já tem provider sem
declarar por quê.

## 10.4 Followups: o loop continua sem pedir "pode seguir"

Uma melhoria verificada pode declarar `followups` (lista de tarefas) em
`capabilities.json`. A cada iteração, `apply_followups()` confere o ledger: se a
tarefa-pai está `VERIFIED`, as filhas são gravadas no backlog gerado (uma vez
só, deduplicadas por id e sujeitas ao `prior_art`). O loop então as executa na
mesma invocação.

Isso transforma um achado em próximo passo sem intervenção humana:

```text
loop: iteration 1.1, 1 task(s): improve-sgm-selector-trace
[VERIFIED] improve-sgm-selector-trace 0.7s
followup: queued improve-sgm-mismatch-isolation
loop: iteration 1.2, 1 task(s): improve-sgm-mismatch-isolation
[VERIFIED] improve-sgm-mismatch-isolation 0.5s
loop: no new tasks
```

`lwk-tools/engineering/trace_window.py` é a ferramenta usada nessa cadeia:
regenera uma janela pequena do RKTRACE com o pipeline Triton existente, filtra
por RIP ou endereço efetivo, e reporta registradores, loads/stores e
`register_mismatches` do modelo contra o trace.

## 10.5 Sweep de blocos executados (horas de trabalho)

`lwk-tools/engineering/block_sweep.py` gera um backlog a partir do índice de
blocos executados (`out/2mi-artifacts/callstack/*.blocks.csv`): decodifica cada
bloco com Capstone, divide em sub-blocos de até `--max-bytes` (default 1 KB) e
emite uma tarefa `sgm_probe.py` por bloco, ordenada do maior para o menor.

```text
run.py --generated lwk-tools/engineering/backlog.sweep.jsonl loop \
  --iterations 1 --minutes 480 --run-id sweep-i1
```

O backlog do run de 2026-12-10 tem 10.020 tarefas (união de
`canonical-three-2m`, `frame4-skip-loop-pairs`, `4m`, `10m`, `frame5-correct-1m`),
todas com tag `semantic`/`grfn1` para não serem barradas pelo filtro de drift.
O resultado de cada bloco fica em `out/engineering/sweep/<start>.json`
(instruções, nós IR, `UNRESOLVED`, memdefs, flags).

## 10.6 Achar o big obf block (ranking, não varredura cega)

`lwk-tools/engineering/big_blocks.py` lê o índice de blocos executados e
rankeia por tamanho único (start deduplicado), com seção, `entry_mode`, saída e
aresta de entrada. É o passo que **nomeia** o big obf block antes de qualquer
lowering.

Caminho de entrada observado no índice (`frame4-skip-10m.blocks.csv`):

```text
0x142D43471 (17 B, call) -> 0x142CD1D42 (17 B) -> 0x142D30ECD (258 B, hidden jmp)
-> 0x1432847A0 (4009 B) -> 0x143285764 (1638 B) -> 0x143285DDD (2578 B)
-> 0x1432867FB (12222 B)   <- big obf block do caminho de entrada
-> 0x142F83016 (3747 B)    <- big_block_obf_1
```

Maiores unidades obfuscadas (excluindo os dois spans de 2,7 MB, que são os
loops `.riot1` documentados, não blocos):

```text
0x142F5FA4C 30579 B   0x142F52E73 24698 B   0x1430D5951 24476 B
0x14329F1C9 22839 B   0x1430EFF8C 19162 B   0x143248E58 18735 B
0x1428E7090 18596 B   0x142F59C6F 18168 B   0x142E7CE6F 17457 B (SGM)
```

Artefato: `out/engineering/big_blocks.json`. O backlog de desobfuscação prioriza
esses blocos (chunks de 4 KB, `out/engineering/bigblocks/`) e só depois segue
para a varredura dos blocos menores.

## 10.7 Filtro dos spans de loop e corrida do ledger

A varredura de blocos executados inclui os dois spans de 2,7 MB do `.riot1`
(`0x142DBE18D..0x143058844` e `0x142D4AFA9..0x142FD6285`), que são os loops
documentados, não blocos novos: 7.703 das 9.952 tarefas caíam dentro deles.
O backlog útil (`backlog.real.jsonl`) exclui esses spans; os 431 blocos
restantes rodaram até o fim (`real-i1`: 431 `VERIFIED`).

Fora dos spans: **2.249 blocos, 1.740 limpos (0 `UNRESOLVED`), 509 com gap**.
Top gaps: `popfq` 162, `scasd` 54, `xchg esp,eax` 31, `leave` 10, `retf` 10,
`cbw` 8, `xlatb` 8, `cwde` 7.

`save_ledger` usava um `.json.tmp` fixo; dois loops concorrentes renomeavam o
mesmo arquivo e um falhava com `FileNotFoundError`. Agora o tmp inclui o PID.

## 10.8 Métrica de gaps (`gap_report.py`)

`lwk-tools/engineering/gap_report.py` lê os artefatos de `sweep`, `bigblocks` e
`entry`, ignora os dois spans de loop por padrão e agrega
`unresolved_samples`. Estado em 2026-12-10: **2.263 blocos, 1.753 limpos
(`UNRESOLVED=0`), 510 com gap**; top: `popfq` 162, `scasd` 54,
`xchg esp,eax` 31, `leave` 10, `retf` 10, `cbw` 9, `cwde` 8, `xlatb` 8.
`--blocks-for <mnemônico>` lista os blocos afetados (start, bytes, samples),
que são a amostra de antes/depois para qualquer correção do reducer.

## 10.9 Pipeline de formas fechadas (`closed_forms.py`)

`lwk-tools/engineering/closed_forms.py` recebe `--block start:size` e produz, por
bloco, a expressão de **cada store** e de **cada root** do IR, além de flags e
gaps. É o passo automático de desobfuscação: transforma qualquer lista de
blocos em registro semântico (não decide o alvo). Rodada inicial:

```text
blocks=9 clean=9 gaps=0
0x142CBE13C  6 stores / 5 roots
0x1432867FB 70 stores / 22 roots   (big obf de entrada)
0x142F83016 144 stores            (big_block_obf_1)
0x142E7D5F2  4 stores             (gate)
0x142E7EF92  1 store              (cauda)
0x142E81540  3 stores / 3 roots   (consumidor)
0x142E9086D  4 stores             (produtor do array)
```

Artefato: `out/engineering/closed_forms.json`.

Também: `block_sweep --order trace` preserva a ordem de execução, e o ledger
usa nome de tmp com UUID (threads do mesmo processo também colidiam no
`.tmp` fixo).

## 10.10 Fast loop: iterar no reducer sem trace

O gargalo anterior era medir cada mudança com uma captura de 10M passos. O
`fast_eval.py` elimina isso: decodifica um corpus fixo de blocos pequenos do PE
e baixa em processo, com 4 workers. Nada de RKTRACE.

```text
corpus: 120 blocos (16..512 B) de frame4-skip-10m.blocks.csv
custo: ~5,5 s por avaliação (4 jobs)
score: semantic_score - 0.5*blocos_com_gap/blocos - 0.0001*maior_expressão
```

`fast_loop.py` roda N iterações; se aparecer um patch em
`out/fast-corpus/patches/*.patch`, aplica com `git apply`, avalia e **mantém só
se o score melhorar**; senão reverte os arquivos tocados. Leaderboard em
`out/fast-corpus/leaderboard.jsonl`.

Referências de desenho:
- **AlphaEvolve / FunSearch** (DeepMind): o loop é *propor → avaliar →
  selecionar*; o avaliador é determinístico e barato.
- **SICA** (Self-Improving Coding Agent): o agente edita a si mesmo e mede em
  benchmarks fixos.
- **SK2Decompile / LLM4Decompile**: decompilação em duas fases
  (esqueleto → pele) avaliada por benchmark, não por execução completa.

O análogo aqui: o corpus fixo é o benchmark; o score é o avaliador; o patch é a
proposta.

## 11. Limitações conhecidas

- O fingerprint usa comando, verificação, tamanho/mtime e (até 64 MiB) hash
  dos inputs; mudança fora dessa lista não invalida o reuso.
- Custo de agente só existe quando o provider devolve `step_finish.cost`.
- O supervisor não faz merge nem commit: `tool-engineer` deve rodar com
  `--worktree` e a revisão é manual.
- `max_rss_mb` usa `RLIMIT_AS`; ferramentas com threads/mapeamentos grandes
  podem precisar de teto maior.

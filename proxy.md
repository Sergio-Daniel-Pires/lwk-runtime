# Relatorio V22.6: Gargalo Do Reducer

## Resultado

 O processamento do Frame 4 nao trava em um dos passes globais MBA. Ele trava
 no primeiro `local_worklist`, antes de chegar aos passes globais:

 ```text
 semantic_recovery_pipeline
   -> round 1
     -> local_worklist_pre_domain
       -> _directed_local_rewrite_worklist
         -> _canonicalize_xor_parity
           -> _rewrite_node
             -> rewrite_batch
               -> users_index
 ```

 Backtrace capturado no processo real:

 ```text
 semantic_block_reducer.py:2324  users_index
 semantic_block_reducer.py:2377  rewrite_batch
 semantic_block_reducer.py:2506  _rewrite_node
 semantic_block_reducer.py:5781  _canonicalize_xor_parity
 semantic_block_reducer.py:6323  _apply_local_rewrite_family
 semantic_block_reducer.py:6449  _directed_local_rewrite_worklist
 semantic_block_reducer.py:8748  local_worklist_pre_domain
 ```

 Condicoes observadas:

 ```text
 frame: 4
 nodes antes da recuperacao: 34.111
 CPU: aproximadamente 74%
 RSS: aproximadamente 226 MiB
 ```

 O processo esta executando recomputacao de grafo, nao esperando I/O nem em
 deadlock.

## Causa Confirmada

 `_canonicalize_xor_parity()` cria novos nos durante a normalizacao:

 ```python
 replacement = ir.make("XOR", ...)
 replacement = ir.make("NOT", ...)
 ```

 `SemanticIR.add()` invalida sempre o indice reverso:

 ```python
 self._users_index = None
 ```

 O mesmo rewrite chama `_rewrite_node()`, que chama `rewrite_batch()`. Este
 reconstrui imediatamente o indice inteiro:

 ```python
 users = self.users_index()
 ```

 A sequencia efetiva para cada rewrite e:

 ```text
 ir.make()
   -> _users_index = None
 rewrite_batch()
   -> users_index()
       -> varre todos os nos e arestas do grafo
 ```

 Isso se repete para cada rewrite de XOR/paridade. O custo efetivo deixa de
 ser linear e se aproxima de:

 ```text
 quantidade de rewrites locais x tamanho total do grafo
 ```

 em vez de um unico scan do grafo.

## Por Que A Worklist Reintroduz O Custo Global

 A worklist usa uma transacao:

 ```python
 with ir.rewrite_transaction(...):
 ```

 Entretanto, `ir.make()` nao respeita o estado da transacao e invalida
 `_users_index` mesmo durante uma mutacao controlada.

 O fluxo passa a ser:

 ```text
 cria no de substituicao
 -> invalida users index
 -> chama rewrite_batch
 -> reconstrui users index inteiro
 -> continua a worklist
 -> repete
 ```

## Ordem Real Das Fases

 A contagem anterior de exatamente 11 passes globais estava imprecisa. Um
 round completo executa as seguintes fases:

### Estruturais

 1. `addr_pc_v22`
 2. `width_views_v22`
 3. `partitions_v22`
 4. `low8`
 5. `shifts`
 6. `partitions_post_local_v22`

### Worklists

 7. `local_worklist_pre_domain`
 8. `local_worklist_post_domain`
 9. `local_worklist_post_rotate`
 10. `local_worklist_post_predicates`

### Domain/MBA

 11. `affine`
 12. `complementary_masks`
 13. `semilinear_masks`
 14. `affine_boolean_bank`
 15. `linear_mba_signature`
 16. `affine_complements`
 17. `modinv_scale`
 18. `scalar_coefficient_partition`
 19. `late_affine`
 20. `linear_mba_signature_late`

### Rotate, predicados e relatorios

 21. `dynamic_rotate`
 22. `post_affine_demorgan_rotate`
 23. `bool_roots`
 24. `domains`
 25. `small_booleans`

 O Frame 4 nao chega a `affine`, `linear_mba_signature` ou `modinv_scale` na
 execucao que foi perfilada.

## Evidencia Anterior

 Uma execucao anterior do Frame 6 mostrou um segundo problema posterior, em:

 ```text
 _byte_fold_chain_candidates
   -> ir.fingerprint
   -> fingerprint.visit
 ```

Esse problema existe em uma fase posterior, mas nao e o bloqueio atual da
V22.6 no Frame 4.

## Metricas Dos Frames

 O lowering da V22.6 chegou a estes tamanhos antes da recuperacao:

 ```text
 Frame 4: 27.531 rows, 34.111 nodes, 3.162 uses
 Frame 17: 47.789 rows, 59.608 nodes, 6.135 uses
 ```

 No baseline V22.5 com 12 rounds, o grafo cresceu para:

 ```text
 Frame 4: 175.406 nodes, 11 clusters, 122 fingerprints, 108 roots
 Frame 17: 222.986 nodes, 24 clusters, 255 fingerprints, 227 roots
 ```

 O Frame 17 nao foi perfilado ate o mesmo ponto nesta rodada, mas sofre do
 mesmo mecanismo e parte de um grafo aproximadamente 1,75 vezes maior que o
 Frame 4. A correcao do indice deve ser validada nos dois frames; nao se deve
 concluir sobre o custo dos passes MBA antes de a worklist conseguir terminar.

## Artefatos Da Medicao

 ```text
 /tmp/opencode/v26-frame4-canonical-r1.log
 /tmp/opencode/v26-gdb-stack.txt
 /tmp/opencode/reducer-v22-5-rounds12-frame4-17.log
 /tmp/opencode/frame6-structural-digest-v2.log
 ```

 O perfil foi executado com:

 ```text
 --trace64 steps_full_trace.trace64
 --semantic-events /tmp/opencode/frame14-chain-baseline-semantic-all/semantic_events.jsonl
 --events-csv /tmp/opencode/frame14-chain-baseline-rip.events.csv
 --frames 4
 --no-macros
 --recovery-level canonical
 --stop-after canonical
 --max-rss-mb 0
 ```

 O log de lowering confirmou os `34.111 nodes` do Frame 4, mas nao emitiu a
 linha `[V22 RSS] ... stage=canonical`; o backtrace foi coletado enquanto a
 primeira worklist ainda estava executando.

## Invariante Do Indice

 Nao e seguro apenas remover a invalidacao de `_users_index`. O indice precisa
 continuar incluindo os edges criados durante a transacao.

 Quando `ir.make()` cria um novo no com argumentos existentes, o indice deve
 refletir:

 ```text
 cada argumento existente -> novo no
 ```

 Quando `rewrite_batch()` substitui um no, ele tambem precisa manter:

 ```text
 argumento antigo -> remover usuario antigo
 argumento novo -> adicionar usuario novo
 no substituido -> manter referencia tombstone para o novo no
 ```

 A implementacao atual ja faz essas atualizacoes dentro de `rewrite_batch`, mas
 perde a oportunidade de preservar o indice porque `add()` o invalida antes.

## Correcao Minima Esperada

 Dentro de `SemanticIR.add()`:

 ```text
 se _users_index nao existe:
     continuar sem construir indice
 se a transacao esta ativa:
     adicionar cada edge argumento -> novo no incrementalmente
     nao definir _users_index = None
 caso contrario:
     manter a invalidacao atual
 ```

 O novo no normalmente ainda nao tem usuarios no momento da criacao. O ponto
 essencial e registrar os argumentos do novo no quando o indice ja estiver
 materializado, para que um rewrite posterior de um desses argumentos alcance
 tambem o novo no.

## Criterios De Validacao

 Depois da correcao, a validacao deve exigir:

 1. `--self-test` passa.
 2. `py_compile` passa.
 3. Frame 4 com `V22_GLOBAL_REWRITE_ROUNDS=1` ultrapassa
    `local_worklist_pre_domain` e emite metricas de canonical.
 4. Frame 4 termina sem crescimento anormal de RSS.
 5. Frame 17 tambem ultrapassa a primeira worklist.
 6. `assert_consistent()` nao encontra edge faltante nem indice reverso stale.
 7. O resultado semantico permanece equivalente: mesmas raizes vivas,
    mesmas regras de rewrite e mesmos proofs; a mudanca deve ser apenas de
    manutencao do indice.

 Apos isso, adicionar timing por pass sera util para medir o custo real dos
 passes `affine`, `linear_mba_signature` e `modinv_scale`. Antes da correcao,
 qualquer timing desses passes seria inconclusivo porque a primeira worklist
 domina a execucao.

## Conclusao

O gargalo confirmado e:

```text
_canonicalize_xor_parity
  -> _rewrite_node
    -> rewrite_batch
      -> users_index
```

A causa e a reconstrucao completa de `_users_index` apos cada novo no criado
durante a worklist. Os passes globais MBA nao sao os responsaveis pelo
travamento observado; eles ainda precisam ser medidos depois dessa correcao,
mas atualmente nem sao alcancados no Frame 4.

# Benchmark V22.7

Arquivo medido:

```text
lwk-tools/semantic_block_reducer_v22_7_reverse_index_fixed.py
```

 Validacoes locais:

 ```text
 py_compile: PASS
 --self-test: PASS
 V22.7 incremental-reverse-index self-test: PASS
 ```

 Parametros comuns:

 ```text
 V22_GLOBAL_REWRITE_ROUNDS=1
 --no-macros
 --recovery-level canonical
 --stop-after canonical
 --max-rss-mb 0
 ```

 ### Frame 4 Sem Limite Local

 A correcao do V22.7 eliminou o rebuild completo do `users_index` apos cada
 rewrite, mas a execucao ainda nao terminou de forma aceitavel. Depois de
 aproximadamente 14 minutos:

 ```text
 lowering: 34.111 nodes, 215.940 KiB RSS
 processo: aproximadamente 2.320.080 KiB RSS
 CPU: aproximadamente 58%
 stage: ainda local_worklist_pre_domain
 ```

 Backtrace nesse ponto:

 ```text
 semantic_block_reducer_v22_7_reverse_index_fixed.py:6467  live_parents
 semantic_block_reducer_v22_7_reverse_index_fixed.py:6554  _directed_local_rewrite_worklist
 semantic_block_reducer_v22_7_reverse_index_fixed.py:8853  local_worklist_pre_domain
 ```

 Artefatos:

 ```text
 /tmp/opencode/v227-bench-frame4.log
 /tmp/opencode/v227-f4-gdb-stack.txt
 /tmp/opencode/v227-f4-gdb-stack-14m.txt
 ```

 A execucao foi encerrada depois da segunda amostragem para evitar continuar
 consumindo memoria. O problema nao e mais `users_index()` reconstruindo o
 grafo inteiro; e a navegacao pelos usuarios vivos e tombstones.

 ### Frame 4 Com Orcamento De 1.000 Passos

 Com `V22_LOCAL_REWRITE_MAX_STEPS=1000`, a fase canonical terminou:

 ```text
 lowering: 34.111 nodes, 217.752 KiB RSS
 canonical: 43.894 nodes, 327.492 KiB RSS
 roots: 108
 status: V22 STOP frame=4 stage=canonical
 ```

 O round ficou explicitamente limitado:

 ```text
 fixed_point_budget: 1
 fixed_point_budget_exhausted: true
 fixed_point_converged: false
 ```

 O limite evita a explosao completa, mas nao representa convergencia. O grafo
 adicionou aproximadamente 9.783 nodes durante a recuperacao canonical.

 Metricas observadas no round limitado:

 ```text
 affine: aproximadamente 0,68 s, 4.385 changes
 affine_boolean_bank: aproximadamente 0,80 s, +2.470 nodes
 linear_mba_signature: aproximadamente 1,46 s, +4.822 nodes
 affine_complements: aproximadamente 0,45 s
 dynamic_rotate: aproximadamente 0,46 s
 ```

 Essas fases domain/MBA sao caras, mas nao explicam os 14 minutos do caso sem
 limite. O atraso dominante continua dentro da primeira worklist.

 Artefatos:

 ```text
 /tmp/opencode/v227-bench-frame4-budget.log
 /tmp/opencode/v227-bench-frame4-budget/ir/fixed_point_diagnostics.json
 /tmp/opencode/v227-bench-frame4-budget/ir/semantic_recovery.json
 ```

 Os JSONs de recovery foram escritos parcialmente porque a execucao atingiu o
 stop de canonical enquanto ainda materializava a superficie de diagnosticos;
 as linhas `[V22 RSS]` e o checkpoint sao as metricas confiaveis do stage.

 ### Frame 17 Com Orcamento De 1.000 Passos

 O mesmo benchmark no Frame 17 terminou a fase canonical:

 ```text
 lowering: 59.608 nodes, 319.496 KiB RSS
 canonical: 81.961 nodes, 537.448 KiB RSS
 roots: 227
 status: V22 STOP frame=17 stage=canonical
 ```

 O Frame 17 adicionou aproximadamente 22.353 nodes, contra 9.783 no Frame 4,
 e chegou a aproximadamente 1,64 vezes o tamanho canonical do Frame 4.

 Artefato:

 ```text
 /tmp/opencode/v227-bench-frame17-budget.log
 ```

 ## Gargalo V22.7 Confirmado

 O ponto quente agora e:

 ```text
 _directed_local_rewrite_worklist
   -> live_parents
     -> _resolve_live_rewrite_node
 ```

 `live_parents()` faz, para cada usuario de um no:

 ```text
 tuple(users.get(nid, ()))
 -> _resolve_live_rewrite_node(user)
 -> segue a cadeia TOMBSTONE ate o no vivo
 ```

 Esse trabalho e executado antes e depois de cada rewrite:

 ```text
 parents_before = live_parents(live)
 ... rewrite_batch(...)
 parents_to_dirty = parents_before | live_parents(current)
 ```

 O `rewrite_batch()` preserva cada no antigo como `TOMBSTONE` e adiciona o
 edge `novo -> antigo` no reverse index. Consequentemente, o indice cresce com
 todos os nos mortos, e `live_parents()` precisa visitar e resolver esses
 tombstones repetidamente.

 `_resolve_live_rewrite_node()` nao faz path compression. Se uma cadeia de
 substituicoes cresce, cada consulta percorre a cadeia inteira. Alem disso,
 `live_parents()` materializa um novo `set` e uma nova `tuple` a cada consulta.

 O custo atual e portanto dominado por:

 ```text
 numero de rewrites
 x usuarios historicos/tombstones visitados
 x comprimento medio da cadeia TOMBSTONE
 ```

 Isso explica simultaneamente o alto CPU, o crescimento de RSS e o fato de o
 processo permanecer na primeira worklist mesmo depois de o rebuild global do
 indice ter sido eliminado.

 ## Proximas Correcoes Recomendadas

 1. Fazer path compression em `_resolve_live_rewrite_node()` quando uma cadeia
    TOMBSTONE for resolvida, atualizando o `args[0]` dos tombstones visitados.
 2. Evitar inserir tombstones no conjunto de pais logicos usado por
    `live_parents()`, mantendo-os apenas para provenance/lookup.
 3. Manter um mapa direto `replacement_of[old] = new` separado do reverse index
    de usuarios vivos.
 4. Fazer `live_parents()` consultar apenas usuarios nao tombstone, ou filtrar
    esses usuarios no momento da manutencao incremental do indice.
 5. Evitar a segunda chamada completa a `live_parents(current)` quando o
    replacement ja herdou exatamente os pais calculados em `parents_before`.

A primeira correcao a testar deve ser path compression mais filtragem de
tombstones. Nao aumentar `V22_LOCAL_REWRITE_MAX_STEPS` antes disso: o
benchmark mostra que o limite apenas posterga a explosao do grafo.

## Diagnostico Abrangente V22.7

Foi executado `cProfile` nos Frames 4 e 17 com:

```text
V22_GLOBAL_REWRITE_ROUNDS=1
V22_LOCAL_REWRITE_MAX_STEPS=1000
--no-macros
--recovery-level full
--stop-after render
```

 Artefatos:

 ```text
 /tmp/opencode/v227-profile-f4.pstats
 /tmp/opencode/v227-profile-f4.log
 /tmp/opencode/v227-profile-f17.pstats
 /tmp/opencode/v227-profile-f17.log
 ```

 A limitacao de 1.000 passos foi usada somente para permitir que o perfil
 cobrisse todas as fases. O benchmark sem limite ja confirmou que a worklist
 explode antes de convergir.

### Resumo De Escala

 ```text
                         Frame 4       Frame 17       Razao
 cProfile total          95,9 s        176,3 s        1,84x
 lowering nodes          34.111        59.608         1,75x
 canonical nodes         43.894        81.961         1,87x
 function calls          70,6 M        135,2 M        1,92x
 ```

 O Frame 17 nao apenas possui mais nos; varias fases fazem trabalho
 superlinear em listas, ordenacoes, fingerprints ou candidatos MBA.

### Gargalo P0: Worklist Sem Limite

 Confirmado por duas amostras GDB no Frame 4 sem limite:

 ```text
 _directed_local_rewrite_worklist
   -> live_parents
     -> _resolve_live_rewrite_node
 ```

 O processo chegou a aproximadamente `2,32 GiB RSS` depois de 14 minutos e
 ainda estava na `local_worklist_pre_domain`. O limite de 1.000 passos evita a
 explosao e permite terminar, mas deixa:

 ```text
 Frame 4: 34.111 -> 43.894 nodes
 Frame 17: 59.608 -> 81.961 nodes
 ```

 Este continua sendo o gargalo bloqueante e deve ser corrigido primeiro.

### Gargalo P1: Reindexacao E Chave Semantica

 Mesmo com o reverse index incremental, o benchmark limitado mediu:

 ```text
                             Frame 4       Frame 17
 _reindex_semantic_ir        5,41 s        9,46 s
 semantic_key                6,19 s        8,83 s
 assert_consistent           3,13 s        5,97 s
 ```

 `_reindex_semantic_ir()` recalcula simultaneamente caches de interning,
 chaves semanticas e reverse edges ao final das transacoes. O custo aparece
 cinco vezes no perfil. `semantic_key()` foi chamado aproximadamente:

 ```text
 Frame 4: 406.659 chamadas
 Frame 17: 736.740 chamadas
 ```

 A manutencao incremental do `users_index` corrigiu o rebuild por rewrite, mas
 nao elimina o custo dos commits de transacao nem das chaves locais.

 `assert_consistent()` tambem faz uma segunda construcao completa de
 `expected_users` para comparar o indice. Isso e correto para verificacao, mas
 caro demais para ocorrer quatro vezes em uma execucao normal se nao houver
 modo diagnostico explicito.

### Gargalo P1: MBA E Criacao De Nos

 Principais custos acumulados:

 ```text
 _canonicalize_linear_mba_signature
   Frame 4: 4,21 s
   Frame 17: 9,41 s

 _canonicalize_modinv_scale
   Frame 4: 4,27 s
   Frame 17: 7,62 s

 SemanticIR.make
   Frame 4: 4,19 s
   Frame 17: 8,85 s
 ```

 O custo interno inclui:

 ```text
 _mba_scaled_coeff_cost
 _signed_width
 _fnv_small_multiplier
 _modular_multiplier
 pow()
 ```

 A assinatura MBA tardia e o `modinv_scale` percorrem muitos AFFINE nodes e
 testam candidatos repetidamente. O Frame 17 escala pior que o tamanho do
 grafo nessa parte: linear MBA sobe de `4,21 s` para `9,41 s`, cerca de `2,24x`.

 O problema nao e apenas tempo: `affine_boolean_bank` e as assinaturas MBA
 criam muitos nos intermediarios. No Frame 4 limitado, `linear_mba_signature`
 e `affine_boolean_bank` foram responsaveis por grande parte do crescimento
 de `34.111` para `43.894` nodes.

### Gargalo P1: Fingerprints E Hashing

 ```text
 _fast_seed_fingerprints
   Frame 4: 4,18 s
   Frame 17: 7,62 s

 _hash64_parts
   Frame 4: 2,74 s
   Frame 17: 5,05 s
 ```

 O Frame 17 possui `255 fingerprints` contra `122` no Frame 4. A fase percorre
 subgrafos compartilhados e recalcula hashes estruturais. Ela nao e a causa da
 explosao da worklist, mas e um gargalo independente que permanece depois da
 correcao dos tombstones.

### Gargalo P2: Lowering E Leitura Do Row Spool

 ```text
 lower_rows
   Frame 4: 20,55 s
   Frame 17: 35,42 s

 spool_frame_rows
   Frame 4: 9,86 s
   Frame 17: 13,97 s

 JSON loads / row decoding
   Frame 4: aproximadamente 4,96 s
   Frame 17: aproximadamente 8,29 s
 ```

 Esse custo acontece antes da recuperacao semantica. Inclui leitura de JSONL,
 parsing de linhas, `next()` no row spool e normalizacao das instrucoes. Nao e
 corrigido por mudancas na worklist.

### Gargalo P2: Serializacao De Saida

 ```text
 json.dump total
   Frame 4: 14,58 s
   Frame 17: 28,19 s

 sorted() durante serializacao/relatorios
   Frame 4: 9,31 s cumulativos
   Frame 17: 17,74 s cumulativos

 JSON encoder de dicts/lists
   Frame 4: aproximadamente 16,69 s cumulativos
   Frame 17: aproximadamente 31,92 s cumulativos
 ```

 A saida JSON e uma parcela grande do tempo total do benchmark. Ela inclui
 diagnosticos completos, provenance, fingerprints e listas de candidatos. O
 custo e quase 1,93x maior no Frame 17.

### Gargalo P2: Garbage Collection

 ```text
 gc.collect
   Frame 4: 2,18 s
   Frame 17: 4,44 s
 ```

 O custo e consequencia do grande numero de dicionarios/listas temporarios
 criados por JSON, fingerprints, candidatos MBA e relatorios. Nao e o gargalo
 raiz, mas cresce junto com a memoria e agrava a latencia.

## Ordem Global De Correcoes

 1. Corrigir tombstone chains: path compression e pais vivos separados do
    reverse index historico.
 2. Reduzir ou desativar `assert_consistent()` fora de modo diagnostico.
 3. Evitar commits/reindexacoes repetidos entre worklists e passes que nao
    mudaram o grafo.
 4. Cachear `semantic_key()` por epoch/local payload, invalidando apenas nos
    afetados.
 5. Limitar ou adiar `linear_mba_signature_late` e `modinv_scale` quando o
    grafo ja ultrapassar o limite de recurso.
 6. Reutilizar fingerprints e hashes entre passes/frame quando a subarvore nao
    mudou.
 7. Separar modo benchmark de modo full-report para nao serializar todos os
    diagnosticos durante cada medicao.
 8. Otimizar row spool e JSON somente depois das correcoes de grafo; esses
    custos sao reais, mas nao impedem a convergencia.

## Conclusao Do Diagnostico Completo

 O V22.7 nao tem um unico gargalo. O quadro completo e:

 ```text
 P0  worklist sem limite: live_parents + tombstone resolution + crescimento
 P1  commits: _reindex_semantic_ir + semantic_key + assert_consistent
 P1  domain: linear MBA + modinv + criacao de nos
 P1  templates: fingerprints + hashing
 P2  entrada: lowering + row spool + JSON loads
 P2  saida: json.dump + sorted + relatorios
 P2  memoria: gc.collect causado pelos objetos temporarios
 ```

Os itens P1/P2 foram medidos com a worklist limitada a 1.000 passos. O item
P0 foi medido sem limite e domina a execucao real. Portanto, aumentar o limite
ou corrigir apenas o proximo ponto individual nao resolve o problema global;
a correcao deve tratar a cadeia de tombstones e, em seguida, reduzir os
rescans/reindexacoes e os passes domain que geram novos nos.

## Avaliacao Da Cadeia De Jumps E Calls

 A sequencia apresentada esta dinamicamente coerente. A aparente inversao vem
 do fato de o relatorio misturar:

 ```text
 alvo literal do call
 destino efetivo apos ret/jmp opaco
 entrada do bloco seguinte
 terminador do bloco seguinte
 ```

 Esses campos nao representam a mesma aresta.

 ### Cadeia Reconstruida

 ```text
 #8452   142F86AAF  call 142F86ABF
         142F86ABF  ret
         142F86AC1  jmp 142F86B11
         entrada efetiva seguinte: 142F86B11

 #8769   142F87073  jmp rax
         RAX = 142F79E86
         entrada efetiva seguinte: 142F79E86

 #9224   142F7A6E0  call 142F7A6F0
         142F7A6F0  ret
         142F7A6F2  jmp 142F7BA6B
         entrada efetiva seguinte: 142F7BA6B

 #11400  142F7E160  call 142F7E175
         142F7E175  ret
         142F7E177  jmp 142F7A6F7
         entrada efetiva seguinte: 142F7A6F7

 #12654  142F7BA69  jmp rdx
         RDX = 142F5E817
         entrada efetiva seguinte: 142F5E817

 #13210  142F5F30F  call 142F5F324
         142F5F324  ret
         142F5F326  jmp 142F67225
         entrada efetiva seguinte: 142F67225
 ```

 ### Blocos Efetivos

 O calltree normalizado divide os blocos desta forma:

 ```text
 BLOCK 142F83F32 .. 142F86AAF
   END 142F86AAF  OPAQUE_CHAIN 0x142F86ABF -> 142F86B11

 BLOCK 142F86B11 .. 142F87073
   END 142F87073  JMP rax -> 142F79E86

 BLOCK 142F79E86 .. 142F7A6E0
   END 142F7A6E0  OPAQUE_CHAIN 0x142F7A6F0 -> 142F7BA6B

 BLOCK 142F7BA6B .. 142F7E160
   END 142F7E160  OPAQUE_CHAIN 0x142F7E175 -> 142F7A6F7

 BLOCK 142F7A6F7 .. 142F7BA69
   END 142F7BA69  JMP rdx -> 142F5E817

 BLOCK 142F5E817 .. 142F5F30F
   END 142F5F30F  OPAQUE_CHAIN 0x142F5F324 -> 142F67225
 ```

 Portanto, a ordem de entradas realmente observada e:

 ```text
 142F86B11
   -> 142F79E86
   -> 142F7BA6B
   -> 142F7A6F7
   -> 142F5E817
   -> 142F67225
 ```

 O salto de `142F7E160` para `142F7A6F7` parece retroceder no endereco, mas
 nao e inconsistencia. `142F7A6F7` e uma nova entrada de bloco dentro da regiao
 maior que comeca em `142F7A6E0`; o fluxo volta para essa continuacao interna
 depois do trampoline `142F7E175`.

 ### Interpretacao Dos `call`

 Os quatro `call` nao devem ser tratados como chamadas normais cujo callee
 seja o bloco mostrado no campo `target`:

 ```text
 CALL_RET_OPAQUE_JUMP
 ```

 significa que o alvo literal e um trampoline/ret ou uma cadeia opaca curta,
 e que o destino arquitetural relevante para a proxima entrada e o `jmp`
 observado depois dele. Assim:

 ```text
 call 142F7A6F0 != entrada 142F7A6F0 como funcao semantica
 call 142F7E175 != entrada 142F7E175 como funcao semantica
 ```

 O trace confirma isso diretamente:

 ```text
 142F7A6E0 -> 142F7A6F0: ret -> 142F7A6F2: jmp 142F7BA6B
 142F7E160 -> 142F7E175: ret -> 142F7E177: jmp 142F7A6F7
 142F5F30F -> 142F5F324: ret -> 142F5F326: jmp 142F67225
 ```

 ### Interpretacao Dos `next_branch`

 No item `#8769`:

 ```text
 jmp rax -> 142F79E86
 entry=142F79E86
 next_branch=#9224@142F7A6E0
 ```

 `next_branch` nao e o destino do `jmp`. Ele e o proximo terminador encontrado
 depois de executar o bloco iniciado em `142F79E86`.

 O mesmo vale para `#12654`:

 ```text
 jmp rdx -> 142F5E817
 entry=142F5E817
 next_branch=#13210@142F5F30F
 ```

 Isso significa apenas:

 ```text
 jmp rdx
   -> entra em 142F5E817
   -> executa o bloco ate 142F5F30F
   -> encontra o proximo call
 ```

 ### Conclusao

 Nao ha, nesta cadeia, uma ordem de entradas/saidas inconsistente. O formato
 correto para analise e separar:

 ```text
 branch_rip
 literal_target
 trampoline_exit
 effective_block_entry
 next_block_terminator
 ```

 Os dados suportam a seguinte cadeia dinâmica:

 ```text
 #8452  opaque call/ret chain -> 142F86B11
 #8769  indirect jmp rax       -> 142F79E86
 #9224  opaque call/ret chain -> 142F7BA6B
 #11400 opaque call/ret chain -> 142F7A6F7
 #12654 indirect jmp rdx       -> 142F5E817
 #13210 opaque call/ret chain -> 142F67225
 ```

 Artefatos usados:

 ```text
 /root/workplace/lwk-runtime/steps_full.log
 /tmp/opencode/frame14-chain-baseline-rip.calltree.txt
 /tmp/opencode/frame14-chain-baseline-rip.flow.txt
  /tmp/opencode/natural-canonical-callstack.flow.txt
  ```

  ### Correcao do events_calltree

  A investigacao confirmou que `events.csv`, `flow.txt`, `blocks.csv` e
  `unique_edges.csv` preservavam as transferencias `#20889` e `#20890`:

  ```text
  #20889 0x142F5FA4A jmp rdx        -> 0x142D68E51
  #20890 0x142D68E51 jmp 0x1430F50DC -> 0x1430F50DC
  ```

  A omissao ocorria somente no `events_calltree`: o filtro estrutural incluia
  jumps indiretos e condicionais, mas nao `DIRECT_JMP`. O filtro e o resumo de
  sequencias foram corrigidos em `lwk-tools/collapse_jumps_callstack.py` para
  incluir `DIRECT_JMP`. Validacao: Python 3.10.14, `py_compile` e
  `--self-test` passaram. Nenhum trace foi rerun; os artefatos existentes ja
  provam a cadeia observada.

# V23 Performance: Gargalo Do `const_value` E Fim Do Travamento Do Frame 4

## Sintoma

Em `semantic_block_reducer_v23_fixed.py`, o Frame 4 nao terminava: ficava
preso na recuperacao semantica apos o lowering. Uma execucao ficou mais de
`50` minutos sem emitir `canonical`, com `~0,97 GiB` RSS e `~98%` de CPU.

## Diagnostico

Backtrace GDB e progresso instrumentado mostraram:

```text
semantic_recovery_pipeline
  -> _affine_term
    -> _const_node_value
      -> SemanticIR.const_value
```

Apos a primeira fase do worklist, o grafo crescia de `34.111` para `581.060`
nodes. O loop `affine_relations` processava os primeiros ~35k nodes a ~7k/s e
depois caia para ~27 nodes/s, projetando `~5,3 h`.

Um `cProfile` de `515 s` confirmou:

```text
const_value          2.567.238 chamadas  158,7 s tottime
dict.get           218.824.284 chamadas   57,8 s
set.add            166.995.125 chamadas   26,4 s
```

`const_value` re-percorria cadeias `TOMBSTONE` de ~65-85 saltos por chamada.
`resolve_live_node` ja mantinha `_replacement_of` com path compression, mas
`const_value` ignorava esse indice e seguia `node.args[0]` manualmente. Como o
`_affine_term` itera todos os nodes (incluindo tombstones), o custo era
praticamente quadratico.

## Correcao Aplicada

Em `SemanticIR.const_value`, resolver o alias `TOMBSTONE` por
`resolve_live_node` (O(1) amortizado, com path compression) antes de tratar
`CANCEL`/`PTR_TO_INT`:

```text
se node.op == "TOMBSTONE" ou ident em _replacement_of:
    ident = resolve_live_node(ident)
depois percorrer apenas CANCEL/PTR_TO_INT
```

Otimizacoes seguras adicionais na mesma iteracao:

- fast path em `resolve_live_node` para node vivo sem alias;
- fast path em `_unwrap_boolean_alias` para node nao-alias;
- `_initial_local_rewriters` retorna bitmask `int` (evita criacao de objetos
  `IntFlag` por `|=`);
- fast path em `semantic_payload_key` para nodes sem op/keys especiais;
- early-out em `_canonicalize_xor_parity` quando o node ja e a cadeia
  XOR esquerda-ascendente canonica.

## Resultado

```text
antes:  nao terminava em > 50 min; loop affine projetado em ~5,3 h
depois: Frame 4 completo em 3:36,8 de parede
        V22 STOP frame=4 stage=canonical nodes=581386 roots=108
        Maximum resident set size ~ 1,59 GB
```

O loop `affine_relations` caiu de `~5,3 h` (projetado) para `~18 s`, e a
execucao passou a completar. A contagem de nodes/roots e identica a execucao
anterior quando forcada a terminar, entao nao houve mudanca semantica.
Validacao: `py_compile` e `--self-test` (`V23 live-rewrite-graph`) passam.

## Medicao De ETA

Foi adicionado `EtaProgress` em `semantic_block_reducer_v23_fixed.py`:

- `[V23 PROGRESS]` a cada `V23_PROGRESS_SECS` (default 5 s);
- `V23_PROGRESS=0` desliga;
- reporta `done`, `total`, `percent`, `elapsed_s`, `rate_per_s` e `eta_s`;
- instrumenta o worklist local e o loop `affine_relations`.

## Observacao Pre-Existente

`ir/semantic_recovery.json` do Frame 4 termina sem a chave de fechamento
externa (falha de `json.load`). Isso ja ocorre no artefato
`/tmp/opencode/v227-bench-frame4-budget/ir/semantic_recovery.json`, anterior a
estas mudancas; nao e regressao das correcoes acima.

# Callstack Do Run De Referencia StepOut14

O run de referencia e a captura que ignora o loop de 202 iteracoes do frame 14
(`LWK_TRACE_IGNORE_START_RIP=0x142D4A00F`,
`LWK_TRACE_IGNORE_EXIT_RIP=0x142D4A96D`):

```text
/tmp/opencode/frame14-stepout-new.rktrace
```

Callstack gerado para todos os frames disponiveis:

```text
/tmp/opencode/stepout14-allframes.calltree.txt
/tmp/opencode/stepout14-allframes.flow.txt
/tmp/opencode/stepout14-allframes.blocks.txt
/tmp/opencode/stepout14-allframes.summary.txt
/tmp/opencode/stepout14-allframes.events.csv
```

O resumo contem 20 frames (`1..20`), todos presentes, incluindo `frame 14`
(`idx=739849..745073`, `0x14024D302 -> 0x140221456`). Contagens de topo:
`CALL=20`, `RET=14`, `INDIRECT_JMP_RESOLVED=224`, `DIRECT_JMP=185`,
`CALL_RET_TRAMPOLINE=715`.

> Correcao posterior: o run de referencia indicado para o callstack passou a
> ser o "cookie stepout", `/tmp/opencode/mut-cookie-stepout-5a534.rktrace`.
> O novo callstack esta em `/tmp/opencode/cookie14-allframes.*` (20 frames,
> `DIRECT_JMP=409`) e o block reducer com `--frames all` roda em
> `/tmp/opencode/cookie14-allframes-reducer`.

# Otimizacao Do Gerador De `semantic_events.jsonl`

Ferramenta: `lwk-tools/triton_trace_semantics.py`.

## Baseline

Com `reset-interval=512`, entrada `mut-cookie-stepout-5a534.rktrace`:

```text
sequencial, json stdlib, sem cache de registradores:  ~1.810 eventos/s
```

O maior custo por evento no perfil era `TritonContext.processing` (~16%),
seguido de construcao de dicionarios/`fmt` e `json.dumps`.

## Correcoes

1. Serializacao com `orjson` (disponivel no ambiente), escrevendo bytes. Saida
   verificada identica ao `json` (20001/20001 objetos iguais).
2. Cache dos handles de registrador por contexto (`ctx.registers.X` uma vez por
   contexto, em vez de `getattr` por registrador por step).
3. `--max-symbolic-exprs` default `0`. O campo `symbolic_exprs` nao e usado por
   nenhum consumidor a jusante, e os ids `ref!N` dependem da fase do contexto
   Triton, o que quebrava o determinismo entre chunks.
4. Paralelismo por processos (`--jobs`), dividindo o RKTRACE em blocos
   (cada bloco comeca com FULL, entao pode-se comecar a decodificar em qualquer
   fronteira). Adicionados `rktrace.block_index()` e
   `rktrace.iter_records_from_offset()`.
5. Alinhamento dos chunks ao `reset_interval`: cada worker comeca em
   `inicio + k*512`, de modo que a fase de reset do `TritonContext` coincide com
   a execucao sequencial. Sem isso o campo `validation` divergia
   (~0,45% dos eventos). Com alinhamento, paralelo == sequencial
   (`30001/30001` identicos).

## Resultado

```text
sequencial otimizado (orjson + cache):     ~2.250 eventos/s  (~+24%)
paralelo 4 jobs (100k eventos):  100.001 em 17,3 s  ~5.800 eventos/s
projecao 830k:                    ~2,4 min (antes ~7,7 min seq.)
```

Uso:

```text
/root/.pyenv/versions/3.10.14/bin/python3.10 triton_trace_semantics.py \
  --trace /tmp/opencode/mut-cookie-stepout-5a534.rktrace \
  --outdir /tmp/opencode/<novo-semantic> \
  --jobs 4
```

`--jobs 0` (default) usa automaticamente ate 4 processos para `.rktrace`;
`.trace64` permanece sequencial (sem indice de blocos).

# Correcao De Recursao No Reducer (`_mba_atom_surface_cost`)

O reducer com `--frames all` crashou no Frame 2 com `RecursionError`:

```text
_mba_atom_surface_cost -> node.args[0] (COPY/CANCEL/TOMBSTONE) ... 987 niveis
```

A funcao foi convertida para um laco iterativo com deteccao de ciclo. Isso
permite atravessar cadeias de alias muito longas acumuladas pelo worklist no
grafo de ~1M nodes. Correcao minima, sem mudanca semantica: o custo de superficie
retornado e o mesmo (0/1/2/3/4/7) para as mesmas classes de node.

# Canonicalizacao Dos Tools

Os tools melhorados passaram a ser canonicos em `lwk-tools/`:

```text
semantic_block_reducer.py   <- antigo semantic_block_reducer_v23_fixed.py
                               (o V22.6 antigo foi para
                               archive/tools/semantic_block_reducer_v22_6.py)
triton_trace_semantics.py   <- editado in-place (orjson + --jobs)
rktrace.py                  <- editado in-place (block_index,
                               iter_records_from_offset)
collapse_jumps_callstack.py <- editado in-place (DIRECT_JMP no calltree)
```

`lwk-tools/README.md` foi atualizado; nao ha mais variantes versionadas em
`lwk-tools/`. Validacao do reducer canonico: `py_compile` e
`V23 live-rewrite-graph self-test: PASS`.

# Limpeza E Regeneracao Do Run De Referencia (StepOut14)

Descobertas:

1. A tentativa anterior usou a semantics `mut-cookie-stepout-5a534-semantic`,
   que era **parcial** (`idx 0..166456`); por isso o reducer `--frames all`
   falhava no frame 3 sem rows.
2. O `mut-cookie-stepout-5a525` era um **teste pontual de mutacao** do JCC do
   security cookie (`[MUTATION_SETUP] security-cookie JCC offset=0x5A525`), nao
   o run correto. A forma correta e **stepout14 puro, sem mutacao de JCC**.

## Comparacao De Jumps (garantia)

Foi gerado um RKTRACE novo sem mutacao:

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=1000000 \
LWK_TRACE_IGNORE_START_RIP=0x142D4A00F \
LWK_TRACE_IGNORE_EXIT_RIP=0x142D4A96D \
LWK_RKTRACE=/tmp/opencode/stepout14.rktrace \
./build/test_target_driver_entry_experimental
```

Resultado: `steps_captured=830452`, `mode=image`.

Comparacao apenas das transferencias de controle
(`cookie14-allframes.events.csv` = 5a525 mutado vs `stepout14.events.csv`):

```text
5a525: 3827 eventos   stepout14: 3828 eventos
identicos ate o evento #2894
divergencia em 0x14005A525 je (JCC do cookie mutado):
  5a525   -> 0x14005A569 ret
  stepout -> 0x14005A534 jne 0x14005A558
```

Como esperado, a mutacao altera o JCC do cookie; os runs **nao** sao iguais.
A referencia correta adotada e `stepout14.rktrace`.

## Acao

```text
deletado: 56 rktraces antigos + 6 dirs de semantic_events (~4,1 GB),
          a semantics 5a525 antiga (1,8 GB) e o par mutado 5a525
mantido:  /tmp/opencode/stepout14.rktrace  (830452 steps, sem mutacao)
gerado:   /tmp/opencode/semantic-stepout14/semantic_events.jsonl
          840290 eventos em 149 s, jobs=3, RSS ~107 MB
gerado:   /tmp/opencode/stepout14.*  (20 frames, DIRECT_JMP=185,
          frame 14 idx=739849..745073)
```

Reducer canonico `--frames all` com a semantics correta:

```text
/tmp/opencode/stepout14-reducer/   (log: stepout14-reducer.log)
```

O frame 2 tem 71494 rows lowered; o run tem ETA por fase via `[V23 PROGRESS]`.

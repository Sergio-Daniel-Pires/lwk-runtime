# Topologia do caminho cookie -> dispatch (LWK x Kernemul)

Complementa `docs/frame_topology.md`; **não substitui** aquele documento, que
continua sendo a árvore de frames da captura `frame4-skip-10m`.  Aqui a unidade
não é o frame e sim o **fluxo**: como o caminho do `__security_init_cookie`
(`0x5A518`) até o dispatch do status (`0x18AD30`) se decompõe nas duas execuções,
onde elas coincidem, onde cada lado entra num bloco que o outro não executa e
onde rejuntam.

Método, artefatos e comandos: `docs/lwk_ke_alignment.md`.  Regra de leitura: a
comparação é **RVA contra RVA**; flags e registradores não são comparáveis
(`docs/determinism_notes.md`).  Buracos no stream LWK são execução nativa
(ignore pairs), não ausência de código.

## 1. Fontes

| lado | artefato | tamanho |
|---|---|---:|
| LWK | `lwk-cookie-to-Z.txt` (extraído de `out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace`) | 4.166.386 RVAs |
| Kernemul | `km-full.rva.bin` (`KERNEMUL_CHUNK_DUMP_BIN`) | 376.882.424 RVAs |
| Kernemul | `km-full.kchunk` (`KERNEMUL_CHUNK_OUT`, flow64 por 4.096 passos) | 92.013 chunks |

Âncoras: cookie `0x5A518` em LWK 0 / KE 182.360.256; dispatch `0x18AD30` em
LWK 4.166.385 / KE 376.821.508.

## 2. Desenho

```text
LWK  idx        KE idx          nó
-----------------------------------------------------------------------------
0               182.360.256     cookie 0x5A518
0..25.457       182.360.256     N1  prefixo compartilhado, 25.458 instr
25.458          182.406.013     N2  split #1: 0x165933C jmp rax
     |               |
     | 0xD59863      | 0x30046F -> 0x18695D2
     |               | N3  detour KE: 610.556 instr
     |               |     47.460 RVAs distintos; 0x3005AF x46 (período 7.481)
     |               |
25.459          183.016.569     N4  rejoin Z = 0xD59863, 3.812 instr iguais
29.270          183.020.381     N5  split #2: 0xD5A7F0 jmp rax
     |               |
     | 0xAEB247      | 0xCC63E5
     | N6  detour   |
     | LWK 74.998   |
     | 9.631 RVAs   |
     | 0x300087 x11 |
     |               |
104.269         183.020.382     N7  rejoin 0xCC63E5
104.269..558.036 183.020.382..  N8  trecho compartilhado com buracos de laço
                                  (maiores: +85.878, +37.776, +21.673, +10.884)
558.037         183.630.398     N9  LWK chama memset 0x9F93B; KE só ~2,3M depois
4.129.733..4.130.168            N10 bloco só-LWK de 436 instr (0x61AD3B)
4.158.882..4.158.899            N11 cauda só-LWK de 18 instr (0x176687)
4.158.900       376.814.022     N12 9 instr + 1 buraco KE + 7.477 instr
4.166.385       376.821.508     N13 dispatch 0x18AD30
```

## 3. Nós

### N1 — prefixo compartilhado (25.458 instruções)

`FATO`: do cookie até o `jmp rax` em `0x165933C` os dois streams são idênticos,
incluindo o próprio `jmp` (LWK 25.457 = KE 182.406.012 = `0x165933C`).  Antes
disso só há buracos de execução nativa: +1, +4.297, +1, +1, +15.999 instruções
que só o KE executa.

### N2/N3 — split #1 e o detour do Kernemul

`FATO`: em `0x165933C` (`jmp rax`) o alvo difere.  LWK vai direto para
`0xD59863` (entrada de função, prologue `push r15..rbx; sub rsp,0x588`).  O KE
vai para `0x30046F` (thunk `jmp 0x18695D2`) e executa **610.556** instruções
antes de chegar em `0xD59863`.

Composição do detour (KE 182.406.013..183.016.568):

```text
610.433 .grfn1 + 88 .text + 36 .stub0
47.460 RVAs distintos
0x3005AF (e 0x28FBB38) aparecem 46 vezes, com período de 7.481 instruções
1 alocação de pool: 0xE0EB1 em detour+12.099
0x9F900/0x9F93B: memset (0x9F93B em detour+12.125; mesmo usado depois pelo LWK)
```

`FATO`: apenas **66 dos 47.460** RVAs distintos do detour (0,1%) aparecem em
algum ponto da captura LWK.  Não é reordenação de código compartilhado: é um
estágio de VM que o lado LWK não executa nesse ponto.

### N3.1 — semantica do detour do KE

`FATO` (dump de 900k steps com os 16 GPRs, run pinado; 46 hits de `0x3005AF`
em `182.4M..183.3M`): a cadeia de 7.481 instrucoes e executada **46 vezes** com
sequencia de RVAs identica.  Por iteracao:

- 1.761 acessos a memoria (1.045 leituras + 716 stores), **todos** na faixa
  `0xFFFFF80004CD60E0..0x4CDE2E4` (218 enderecos fixos: o frame do contexto da
  VM e um bloco de pool);
- 631 dos 716 valores de store sao iguais entre as iteracoes 0 e 1; 85 mudam
  (ponteiros/hashes);
- o mixer SIMD de 64 bytes `0x2CBCA3C..0x2CBCA73` (o `CBCA3C` do
  `docs/skipped_loops.md`) roda ~56 vezes por iteracao;
- **nenhum** acesso a KUSER (`0x206B48D` = 0 hits).

Contraste com o LWK (N6.1): mesmo template (cadeia straight-line MBA, ~700
stores, estado pequeno que evolui), mas o LWK roda 11 iteracoes **na pilha** e
inclui o scan de `NtSystemRoot`; o KE roda 46 iteracoes sobre o **frame de pool**
e nao faz esse scan.  Sao ramos diferentes do mesmo gerador de handlers.

### N2.1 — causa do split #1 (resolvida em 2026-11-17)

`FATO` (KE, dump de 900k steps): o packer lê `DRIVER_OBJECT->DriverSection`
antes do `jmp rax` e usa o resultado para escolher o handler.

```text
0x1658A28  mov rcx,[rsp+rcx+0x4A0]         ; rcx = DriverObject
0x1658A38  lea r8,[rcx+r8]                 ; r8 = &DriverObject->DriverSection (+0x28)
0x16593E1  mov rax,[rsp+0x128]             ; rax = &DriverSection
0x16593E9  mov r8,[rax]                    ; r8 = DriverSection
0x16593F7  test r8,r8                      ; ZF = (DriverSection == 0)
0x165940C  sete r14b                       ; r14b = ZF
0x1659448  test r13b,r14b                  ; r13b = [rsp+0x90] (=1)
0x165945C  cmovne rdx,[rsp+0x268]          ; ZF=0 -> rdx = [rsp+0x268]
0x1659465  mov [rsp+0x280],rdx             ; handler escolhido
```

- **KE**: `DriverObject = 0xFFFFF80004CC4038`, `DriverSection = 0xFFFFF80004CC2000`
  (log do Kernemul: `driver object ... (section=0xFFFFF80004CC2000)`).  O campo
  não é nulo → ZF=0 → `r14b=0` → `test r13b,r14b` = 0 → ZF=1 → o `cmovne` não
  dispara e `rdx` mantém o handler default `0x14030046F`.
- **LWK**: o harness canônico chamava `dispatch_initialize(&driver)` (que zera o
  objeto) e definia `DriverStart`/`DriverSize`, mas nunca `DriverSection`; o
  campo era **0**.  ZF=1 → `r14b=1` → `test r13b,r14b` = 1 → ZF=0 → o `cmovne`
  dispara e `rdx = [rsp+0x268] = 0x140D59863`.

`FATO` (representação do alvo): os dois lados gravam o **VA na base preferida**
(`0x14030046F` / `0x140D59863`) e só depois somam o delta de relocação
(`r12`): KE `r12 = 0xFFFFF7FEC19D2000`, LWK `r12 = 0`, em `0x1659417`
(`add r8,r12`).  Isso confirma o modelo "delta no contexto" descrito nas
Griffin Notes, mas **a seleção do handler não vem do delta**: vem do teste de
`DriverSection`.

`CORREÇÃO` (`tests/test_target_driver_entry_experimental.c`): alocar os objetos
de loader do módulo `vgk.sys` com `lwk_driver_entry_build_guest_objects` e
definir `driver.DriverSection` / `driver.DriverExtension` antes de
`setup_guest_entry_arguments`.  O runtime já tinha o caminho canônico
(`dispatch_initialize_guest_loader_profile`), mas o harness experimental não o
usava.  Log novo: `[ENTRY_LOADER_PROFILE] section=0xFFFF900000001000
extension=0xFFFF900000001100`.

`VALIDAÇÃO` (run de 1,5M, mesmos ignore pairs do capture):

```text
cookie 0x5A518 ................ idx 633.686
jmp rax 0x165933C ............. idx 679.439  r8=0xFFFF900000001000 (não nulo)
0x30046F ...................... idx 679.440  (mesmo handler do KE)
0x18695D2 ..................... idx 679.441
0xD59863 (rejoin Z) ........... idx 683.936
0xAEB247 (detour N6) .......... idx 687.749  (split #2 ainda LWK-only)
0xCC63E5 (rejoin N7) .......... idx 762.747
```

Alinhamento por subsequência: o rejoin Z cai no cursor KE **183.016.569**
(buraco nativo de **+606.060**; o LWK executa o estágio com TF desligado nos
ignore pairs).  O run no-step de referência termina `crashed=0`, `leaks=0`,
`driver_status=0xC0000365`, como antes.

`OBSERVAÇÃO`: o **split #2** (`0xD5A7F0`: LWK `0xAEB247` vs KE `0xCC63E5`)
**permanece**.  A causa do #1 não explica o #2: o estado na saída do estágio
(seção LDR ainda zerada, pool/tempo) ainda difere.  O próximo passo é repetir
esta cadeia no `0xD5A7F0`.

### N4 — rejoin Z

`FATO`: os dois lados executam `0xD59863` e as **3.813** instruções seguintes
casam uma a uma (até `0xD5A7F0`, inclusive).  Z não é coincidência de RVA.
(Os 3.812 anteriores vinham de contar `25.459..29.270`; o intervalo exato é
`25.458..29.270` = 3.813 nos dois lados.)

### N5/N6 — split #2 e o detour do LWK

`FATO`: em `0xD5A7F0` (`jmp rax`) o KE vai direto para `0xCC63E5`; o LWK vai
para `0xAEB247` e executa **74.998** instruções (9.631 RVAs distintos, todos
`.grfn1`; `0x300087` aparece 11 vezes com período de 6.872) até entrar no mesmo
`0xCC63E5`.
O `0xAEB247` não aparece em nenhum ponto do stream KE.

### N6.1 — semântica do bloco que se repete

`FATO` (estrutura): o detour N6 é **10 iterações completas + 1 parcial** de uma
cadeia de **6.872 instruções**, com sequência de RVAs **byte-a-byte idêntica**
em todas as iterações (prólogo de 2.759 e epílogo de 3.519 fora da cadeia;
9.631 RVAs distintos no detour). A cadeia é straight-line: 6.872 RVAs
distintos, um único `jmp rax` (volta para `0x300087`), 15 `jmp rel32` e 7
`call`. Perfil MBA: `mov` 2.139, `and` 1.257, `not` 1.250, `imul` 672,
`add` 539, `movabs` 268, `lea` 201, `cmovne` 96.

`FATO` (semântica): dentro da cadeia há **um** acesso a KUSER:
`0x206B48D cmp word ptr [rcx], di` com `rcx` andando
`KUSER+0x30, +0x32, ..., +0x44`. Os 11 valores lidos são
`43 3A 5C 57 69 6E 64 6F 77 73 00` = **`C:\Windows\0`** (UTF-16), e o ZF é 0
nas 10 primeiras palavras e 1 na 11ª. Ou seja: a cadeia percorre
`NtSystemRoot` (`KUSER_SHARED_DATA+0x30`) um caractere por iteração,
testando cada palavra contra zero. É o fingerprint de ambiente do packer.

`FATO` (estado): a cadeia faz 680 stores por iteração, todas na pilha; 654
valores são iguais entre a iteração 0 e a 1 e **26 mudam** (o estado que
evolui: ponteiro `KUSER+0x30 -> +0x32 -> ...`, contadores e hashes). Não há
branch dependente de dado dentro da cadeia — só `cmov`/`setcc`; o fluxo é fixo
e só o dado muda.

`FATO` (KE): o lado KE não executa esse check (`0x206B48D` tem 0 ocorrências
nas 376,9M instruções). O detour dele é da **mesma família**, mas outro bloco:
46 iterações de 7.481 instruções straight-line (mesmo perfil MBA: `mov` 2.299,
`and` 1.410, `not` 1.391, `imul` 735, `add` 574, `movabs` 336, `cmovne` 114),
entrada por tabela em `0x3005AF` (458 entradas), **sem** acesso a KUSER e sem
`cmp word [mem], reg`.

`NOTA` (leitura do RKTRACE): para instruções emuladas por fault (KUSER), as
flags lógicas aparecem um registro depois; o ZF do `cmp` está em `seq+2`, não
em `seq+1`.

### N7 — rejoin #2

`FATO`: LWK 104.269 = `0xCC63E5` = KE 183.020.382.  O KE chega lá direto;
o LWK chega 74.998 instruções depois.  É o espelho do split #1: mesmo destino,
um lado paga um estágio de VM que o outro não paga.

### N8 — trecho compartilhado

Do rejoin até o LWK 558.036 os streams seguem juntos, com buracos de laço do
lado KE (o LWK roda esses laços nativamente).  Maiores buracos medidos:
`+85.878`, `+37.776`, `+21.673`, `+10.884`; os de `+1` são as bordas dos
ignore pairs.

### N9 — ordem de chamada de helper

`FATO`: em LWK 558.037 o LWK chama `0x9F93B` (corpo do `memset` `.text`;
`0x9F900` é a entrada).  O cursor KE em 183.630.398 segue em `.grfn1`
(`0x280364`, `0x2803E1`, `0x1BCDEB`, ...) e só alcança `0x9F93B` cerca de
2,3M instruções depois.  A rotina existe dos dois lados (o KE também a executa
em 182.418.138, dentro do detour do split #1); o que difere é **quando** ela é
chamada.

### N10/N11 — blocos só-LWK

`FATO`: 436 instruções em `0x61AD3B` (bloco `.grfn1`: `mov [rsp+0xB8],rdx;
imul eax,r14d,...`) e 18 instruções em `0x176687` (`mov [rsp+0x238],rax;
add rsp,0x40; jmp 0x1B40B9`) não existem em nenhum ponto do resto do stream KE.
São os únicos trechos, além do detour N6, em que o LWK executa código que o KE
não executa.

### N12/N13 — cauda e dispatch

`FATO`: a cauda **fecha alinhada**.  LWK 4.158.900..4.158.908 = KE
376.814.022..376.814.030 (9 instruções), um único buraco KE de 1 instrução,
e LWK 4.158.909..4.166.385 = KE 376.814.032..376.821.508 (7.477 instruções).
Somando, as 7.486 instruções finais do lado LWK casam: as duas linhas chegam ao
dispatch `0x18AD30` juntas.  A leitura anterior de que a cauda "converge só
intermitentemente" vinha de um teste sem `--skip-partial`, que parava nas 18
instruções do N11.

## 4. Diferença real x artefato

| observação | classificação |
|---|---|
| N2/N3: `jmp rax` escolhe handler diferente (`0xD59863` vs `0x30046F`) | **real** (estado de VM) |
| N5/N6: `jmp rax` escolhe handler diferente (`0xCC63E5` vs `0xAEB247`) | **real** (estado de VM) |
| N8: buracos de +1 nas bordas dos ignore pairs | artefato de captura |
| N8: buracos grandes (+85.878 etc.) = laços rodados nativos no LWK | artefato de captura |
| N9: `0x9F93B` em posições diferentes | ordem de chamada (mesma rotina) |
| `0x9FA75 rep stosb` repetido 2.016 vezes | artefato de single-step; o KE também registra por iteração |
| `0x176687` (18 instr) / `0x61AD3B` (436 instr) | código que só o LWK executa |
| cauda até o dispatch | alinhada (7.486/7.486 instruções LWK + 1 instrução só-KE no meio) |

`FATO` (presença, ordem ignorada): **98,2%** das instruções da cauda LWK
(4.061.663 / 4.137.115 depois do split #2) existem em algum ponto do resto do
stream KE.  Os dois lados não vão para código disjunto: executam quase o mesmo
conjunto de instruções, em ordem diferente.

## 5. Criação em runtime

### 5.1 Objetos de pool

`FATO` (call sites diretos `call [rip+disp]`, 14 de alloc + 29 de free
escaneados; só três são executados):

| site | LWK | Kernemul |
|---|---:|---:|
| `0xE0EB1` `ExAllocatePoolWithTag` | 7 | 22 |
| `0x6932` `ExFreePoolWithTag` | 0 | 16 |
| `0xE1000` `ExFreePoolWithTag` | 0 | 6 |

Os dois lados criam objetos de pool, mas o KE cria mais e libera; o LWK, no
trecho traçado, não executa os sites de free medidos.  O primeiro alloc do KE
está dentro do detour do split #1; o primeiro do LWK vem depois do detour dele
(LWK 179.871).

`RESSALVA`: a contagem cobre sites diretos no stream traçado.  Um free dentro de
um ignore pair (execução nativa) não apareceria; o 0 do LWK é uma afirmação
sobre a captura, não prova de que o LWK nunca libera.

### 5.2 Código gerado em runtime (SMC): negativo global

O primeiro passo do algoritmo de Debray/Patel ("Reverse Engineering
Self-Modifying Code: Unpacker Extraction", WCRE 2010) — uma instrução executada
foi escrita depois do load? — pode ser respondido para o run inteiro com os
artefatos existentes, porque o emitter do Kernemul já calcula um `flow64` por
chunk sobre a janela fixa de 15 bytes em RIP, `(rva, length=15, bytes)`.

`lwk-tools/flow_check.c` recalcula esse digest a partir da **imagem carregada**
(seções do arquivo + as 500 relocações DIR64) e compara:

```text
$ ./flow_check km-full.rva.bin km-full.kchunk target_driver.sys 0xFFFFF800019D2000
image: base=0x140000000 size=0x32ee000 sections=16 relocs64=500
chunks=92013 steps=376882424 mismatches=0 short_windows=0
```

`FATO`: nenhuma das 376.882.424 instruções do prefixo dumpado difere da imagem
carregada.  O mesmo vale para o par `smc-full.rva.bin` + `smc-full.kchunk`
gerado por um único run.  **Não há código automodificado sendo executado no
prefixo dumpado do Kernemul**; o packer executa código da imagem o tempo todo.

Teste focal em `0xE85782` (hipótese de SMC levantada a partir de um disassembly
`ror [rax-0x77],0x84`): a qword no RVA é `0x894CD1F749C18949` tanto na imagem
carregada (idx 0) quanto imediatamente antes da execução (idx 374.869.755) —
os mesmos bytes `49 89 C1 49 F7 D1 4C 89` (`mov r9,rax; not r9;
mov [rsp+0x3F8],r9`) do arquivo; nenhuma DIR64 cobre a janela.  O disassembly
estranho vinha de decodificar em offset que não é início de instrução.

## 6. Limites

- O teste de subsequência prova que *o que o LWK traçou* aparece em ordem no
  KE; o interior dos laços nativos não é comparado, só o fecho de cada buraco.
- Índices de dois runs Kernemul diferentes não são comparáveis sem âncora de
  RVA: o comprimento total varia (376.882.424 x 377.020.283) com a
  instrumentação.
- A causa de X continua aberta: o alvo do `jmp rax` vem de um slot de stack
  escrito no callee do frame 4 (ver `docs/f4callee_slot_chain.md`); o que este
  documento acrescenta é que o lado KE, ao contrário do LWK, paga um estágio de
  610.556 instruções (com alloc e memset) antes de rejuntar.

## 7. Reprodução

```text
lwk-tools/subsequence_align.py lwk-cookie-to-Z.txt km-full.rva.bin \
  --start 182360256 --end 376821508 --window 4000000 --resync
```

Saída esperada: cinco buracos, split #1, `+610556` no rejoin, e
`DIVERGENCE ... 0xAEB247` no índice 29.271.  Retomando em 104.270 aparece o
rejoin em `0xCC63E5`.

```text
cc -O2 -o flow_check lwk-tools/flow_check.c
./flow_check km-full.rva.bin km-full.kchunk data/drivers/target_driver.sys \
  0xFFFFF800019D2000
```

Saída esperada: `chunks=92013 steps=376882424 mismatches=0`.

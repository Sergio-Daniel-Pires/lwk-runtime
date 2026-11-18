# Skipped loops / regioes ignoradas via `LWK_TRACE_IGNORE_PAIRS`

Este documento descreve os loops que **removemos do trace** com
`LWK_TRACE_IGNORE_PAIRS`, o pseudo-bloco (ou descricao de alto nivel) de cada
um, e responde diretamente: **da para pular ou nao?**

Convencao de evidencia: `FACT` (medido/validado), `OBS` (observado),
`HYPO` (hipotese), `N/A` (sem pseudo-bloco reconstruido).

> Limpeza de artifacts legados (2026-10-09): captures e relatórios gerados das
> rotas 16M/30M e de antigos prefixos 5M/10M foram removidos para manter o
> frame4-skip atual como referência operacional. Os números/pseudo-blocos
> abaixo são findings históricos registrados; caminhos antigos em `out/`,
> `callstack/` e `/tmp/opencode/` não implicam que os arquivos ainda existam.
> Artefatos atuais: `out/2mi-artifacts/frame4-skip-10m/` e
> `out/2mi-artifacts/capture/canonical-three-2m.rktrace`.

## Indice de loops (2026-11-17)

Este indice cobre **os dois casos**: os pares ignorados (historico) e os loops
que **permanecem** no trace (medidos agora).  A distincao esta na coluna
"status" da tabela de historicos.

Levantamento por back-edge no capture canonico
(`out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace`, 4.804.644 records):
loop = salto tomado cujo destino e menor que o proprio RIP; agrupando por
`(source, target)` e medindo a distancia entre ocorrencias sucessivas saem
iteracoes e corpo.  Filtro deste indice: **>= 6 ocorrencias** e **corpo mediano
<= 50.000 instrucoes**.

### Presentes no capture canonico (medidos agora)

| # | loop | entrada -> back-edge | iters | corpo | cobertura | secao |
|---|---|---|---:|---:|---:|---|
| G1 | ciclo VM indireto | `0x296C9A5` -> `0x69BE77` (`jmp rdx`) / `0x69FBA8` -> `0x300802` | 456 | 7.177 | 68,1% | `.grfn1` |
| G4 | cadeia 8.684 | `0x2F1374E` -> `0x2F0F578` (+4 back-edges) | 63 | 8.684 | 11,4% | `.grfn1` |
| G5 | cadeia 6.606 | `0x25C01A6` -> `0x25BEFA2` (+2) | 52 | 6.606 | 7,2% | `.grfn1` |
| G6 | fase copia/mix 9.877 | `0x225F57` -> `0x1EFA21` (+12) | 12 | 9.877 | 2,5% | `.grfn1` |
| G7 | cadeia dispatch 6.872 (NtSystemRoot) | `0x2ABFC9D` -> `0x300087` (`jmp rax`) (+2) | 11 | 6.872 | 1,4% | `.grfn1` |
| G2 | memset SIMD 64 B | `0x9F961` -> `0x9F977` (`jne`) | 158 | 7 | 0,02% | `.text` |
| G3 | comparacao de words | `0xDF2AB` -> `0xDF2CB` (`jb`) | 118 | 8 | 0,02% | `.text` |

`FATO`: a desobfuscacao por slice (regras aplicadas por loop) esta em
`docs/deobfuscator_audit.md` (secao "Implementacao 2026-11-17"), com os
cruzamentos com a analise externa (G1 659/221 stores/EAs, mixers `.riot1` fora
deste capture, terminal sem `TRACE_EVENT_LIMIT`).  A **uniao**
desses sete corpos cobre **~91,9%** do capture (a soma
`iters x corpo` da ~90,7% porque conta corpos repetidos).  "Iters" e o numero
de back-edges tomados; quando o ciclo tem varios
back-edges (G1, G4, G5, G6, G7) todos tem o mesmo periodo — sao pontos de saida
do mesmo corpo, nao loops diferentes.

### Historicos (nao alcancados por este capture)

Estes enderecos tem **0 ocorrencias** no capture canonico de 4,8M; os numeros
citados nas secoes seguintes sao do run de 30M (outro conjunto de ignore pairs,
portanto outro caminho):

| loop | endereco | status |
|---|---|---|
| frame 14 A/B | `0x2D4AFA9:0x2CCBBDA` | ignorado por par (0 hits, por construcao) |
| frame 5 LOOP GRANDE | `0x2D40488:0x2D1A7DE` | ignorado por par |
| `.riot1` trampoline | `0x2DBE18D` -> `0x2CC3D75` | ignorado por par |
| copia u16 | `0x2D32370` -> `0x2D323EA` | historico (30M) |
| mixer SIMD | `0x2CBCA3C` -> `0x2CBCA71` | historico |
| mixer SIMD com constante | `0x2CBC951` -> `0x2CBC98D` | historico |
| caller dos mixers | `0x2CBC9B4`, `0x2CBCE0A:0x2CBCE1A` | historico |
| corredor `0x2D86D6D` | `0x2D86D6D` -> `0x2D21B93` | historico |
| corredor `0x2DA1341` | `0x2DA1341`, `0x2D3F95C` | historico |

`FATO`: 0 hits para todos esses enderecos no capture atual.  Nao e falha do
levantamento: o capture de 4,8M segue outro caminho (os runs de 30M usavam
outro conjunto de ignore pairs), entao esses loops nao sao alcancados nele.
Quem quiser reverificar os numeros historicos precisa reproduzir a configuracao
do run de 30M.

## Inventario e disassembly dos loops medidos (2026-11-17)

Snippets estaticos do PE (`data/drivers/target_driver.sys`, base
`0x140000000`), entrada e back-edge de cada regiao do indice acima.

```text
G1  0x69BE77  push r15; push r14; push r13; push r12; push rsi; push rdi
    0x300802  jmp 0x142968d64; jmp 0x14276fe58; ...        (tabela de thunks)
    0x296C9A5 jmp rdx                                      (dispatch indireto)
    corpo 7.177 instr.; 456 iteracoes; 68,1% do capture

G4  0x2F0F578 movabs rax,0xA889E2EB63EA7349; movabs rax,0x1EDC94FC9B46A588; ...
    0x2D68E9C jmp 0x143064D30; jmp 0x142EF0B3A; ...        (tabela de thunks)
    0x2F1374E jmp 0x142F0F578
    corpo 8.684 instr.; 63 iteracoes; 11,4%

G5  0x25BEFA2 movabs rax,0x49ACAC145BB4CAED; movabs rax,0x718961C4BB5F2B9C; ...
    0x3004BF  jmp 0x142461EC8; jmp 0x14104EF63; ...        (tabela de thunks)
    0x25C01A6 jmp 0x1425BEFA2
    corpo 6.606 instr.; 52 iteracoes; 7,1%

G6  0x1EFA21  mov rax,[rsp+0x48]; movups xmm1,[rax+0x10]; jmp 0x1401BDCCB
    0x120AA5  mov rax,[rsp+0x48]; movups xmm1,[rax+0x50]; jmp 0x14029C6DE
    0x225F57  jmp 0x1401EFA21
    corpo 9.877 instr.; 12 iteracoes; 2,5%  (copia/mix SIMD)

G7  0x300087  jmp 0x14206A798; jmp 0x142275B58; ...        (tabela de thunks)
    0x2ABFC9D jmp rax
    corpo 6.872 instr.; 11 iteracoes; 1,6%
    semantica: percorre KUSER+0x30 (NtSystemRoot) 2 bytes por iteracao
               -> "C:\Windows\0" (ver N6.1 em frame_topology_cookie_dispatch.md)
    irmao KE: 46 x 7.481, frame de pool, mixer CBCA3C ~56x/iteracao, sem KUSER
               (ver N3.1 no mesmo doc)

G2  0x9F961   movaps [rcx],xmm0; movaps [rcx+0x10],xmm0; add rcx,0x40;
              dec r8; ...
    0x9F977   jne 0x14009F961
    memset SIMD de 64 bytes por iteracao; 158 back-edges (varias chamadas)

G3  0xDF2AB   cmp word [rdi+rcx*2],r12w; jmp 0x1400DF2B5;
              je 0x1400DF2D1; inc rcx; ...
    0xDF2CB   jb 0x1400DF2AB
    comparacao de words de 16 bits; 118 back-edges
```

`OBS`: os corpos G1/G4/G5/G6/G7 sao todos do mesmo formato — cadeia
straight-line de ~7-10k instrucoes com perfil MBA, entrada por tabela de
thunks e retorno por `jmp`/`jmp rax`.  Nao sao "loops de espera"; sao estagios
do unpacker.  G2/G3 sao os unicos loops pequenos de verdade (.text).

## Fora do filtro principal (2026-11-17)

O indice acima usa `>= 6` iteracoes e corpo `<= 50k`.  Expandindo o censo para
**todas** as ocorrencias (`>= 2`) e **qualquer** tamanho de corpo:

| grupo | linhas | uniao coberta | % do capture |
|---|---:|---:|---:|
| principal (`>=6`, corpo `<=50k`) | 28 | 4.416.607 | 91,92% |
| 2-5 iteracoes, corpo `<=50k` | 11 | 135.467 | 2,82% |
| corpo `>50k` | 23 | 4.792.654 | 99,75% |
| todos | 62 | 4.792.654 | 99,75% |

"Uniao" marca os indices de instrucao cobertos por todas as ocorrencias de
todos os back-edges do grupo; nao e `iters x corpo` (que conta o mesmo corpo
varias vezes).  Sobram ~0,25% (11.990 instrucoes) fora de qualquer corpo de
back-edge — preambulo/epilogo.

`FATO`: os loops "principais" ja explicam 91,92% do capture.  O grupo de corpo
`>50k` cobre 99,75% porque e o **ciclo externo** que contem os demais; nao
some as duas fracoes.

### 2-5 iteracoes (loops pequenos que o filtro descartava)

| loop | entrada -> back-edge | iters | corpo | forma |
|---|---|---:|---:|---|
| cadeia 8.900 | `0x28EB94F` (tabela `0x3005FF`) -> `0x28EBA61` | 3-4 | 8.900 | cadeia MBA; mesmo template de G4/G5/G7 |
| walker de ponteiro | `0x1A9D77` -> `0x1EE933` | 3 | 118 | avanca `[rsp+0xE8]` em 0x10 com PUSHFQ/POPFQ |
| walker variante | `0x120C13` -> `0x2A4F52` | 3 | 118 | idem, avanca `[rsp+0x58]` em 0x20 |
| anti-disassembly | `0x1BD85A` -> `0x1BD864` | 2 | 5.186 | header cai em `int 0x66`; back-edge `jae` |
| anti-disassembly | `0x2674F7` -> `0x267501` | 2 | 6.960 | header cai em `hlt`; back-edge `jae` |
| trampolim `.riot1` | `0x2E81696` -> `0x2E8177C` | 2 | 38.030 | movabs seeds + `jmp` de volta; 2 passadas |

```text
0x28EB94F  movabs rax,0xCCE57748909BF6A7; movabs rax,0x62D16F4BC518F716;
           test rax,0; call 0x1428EB979; je 0x1428EB97A
0x28EBA61  jmp 0x1428EB94F
0x1A9D77   push [rsp+0x198]; popfq; mov rdx,[rsp+0xE8]; add rdx,0x10;
           mov [rsp+0x140],rdx; pushfq; pop [rsp+0x1B8]
0x1EE933   jmp 0x1401A9D77
0x120C13   push [rsp+0x1B8]; popfq; mov rcx,[rsp+0x58]; add rcx,0x20; ...
0x2E81696  movabs rax,0x9642EAEDF7424F11; movabs rax,0xE7DD83841FF25800; ...
0x2E8177C  jmp 0x142E81696
```

`OBS`: os dois walkers de 118 instrucoes sao o **stepper do contexto da VM** —
salvam/restauram flags e avancam um ponteiro em 0x10/0x20.  Eles rodam 3 vezes
cada (nao entram no filtro principal).  Os de 5.186/6.960 tem header em cima de
codigo sobreposto (`int 0x66`, `hlt`); nao tratar o header estatico como
instrucao real.

### Corpo `> 50k`: o ciclo externo e os falsos positivos

| transicao | iters | periodo (p10/med/p90) | leitura |
|---|---:|---|---|
| `0x2389737 -> 0x2389147` (`jmp`) | 6 | 583.452 / 583.516 / 638.599 | **ciclo externo real** (~583k, estavel) |
| `0x172781 -> 0x172777` (`jae`) | 5 | 27.683 / 873.386 / 2.384.427 | loop de topo data-dependente |
| `0x19E049 -> 0x19E03F` (`jae`) | 4 | 5.251 / 105.708 / 1.666.040 | loop de topo data-dependente |
| `0xE0EB1 -> 0x9F93B` | 7 | 392.940 / 583.516 / 638.606 | **falso positivo**: alloc -> memset, 1x por ciclo |
| `0xDF0D3 -> 0x9F93B` | 5 | 583.452 / 583.488 / 638.942 | **falso positivo**: log -> memset |
| `0x22F833 -> 0xDF0CF` | 3 | 583.452 / 583.484 / 583.516 | **falso positivo**: ZwWriteFile -> formatador de log |

```text
0x2389147  movabs rax,0x393F7ECDDC752E23; movabs rax,0xC77F5CF4C5BB7641; ...
0x2389737  jmp 0x142389147
0x172777   jmp 0x140172788; ... test r8,rdx; jae 0x140172777;
           jo 0x1401727FE; call 0x19C00EED2
0x19E03F   jmp 0x14019E050; jle 0x14019E08D; add ebx,edx; test r11,r8;
           jae 0x14019E03F; jo 0x14019E089; call 0x14003A79A
```

`FATO`: o ciclo externo de ~583k instrucoes (6 iteracoes, periodo estavel) e o
nivel superior do unpacker; os loops G1/G4/G5/G6/G7 estao **dentro** dele.
`OBS`: as transicoes marcadas "falso positivo" nao sao back-edges de loop; sao
o mesmo par (call -> helper) repetido uma vez por ciclo externo.  O mesmo vale
para os pares `0x...->0x9F93B` — o detector de back-edge os ve porque o destino
e menor que a origem, mas eles nao fecham laco.

`OBS`: os dois loops de topo `jae` tem periodo que varia de ~5k a ~2,4M — sao o
dispatch principal data-dependente do unpacker, nao um laco de corpo fixo.
Nao usar `iters x corpo` para estimar cobertura deles.

## Como o "skip" funciona (FACT)

`LWK_TRACE_IGNORE_PAIRS` **nao pula execucao**. Ele so desliga TF
(single-step) sobre a regiao delimitada por `entrada:saida`. As instrucoes da
regiao continuam rodando **nativamente**, mas nao geram records no RKTRACE
(sem `#DB`/PRE_STATE por step). Efeitos medidos:

- A regiao some do trace (e o run fica muito mais rapido).
- O estado (registradores/memoria) **continua evoluindo** normalmente.
- Qualquer efeito/bug *dentro* da regiao fica **invisivel** no trace.

Isto e diferente de "pular a execucao". `LWK_RKTRACE` so controla o arquivo de
captura; `LWK_TRACE_IGNORE_PAIRS` so mexe em TF. Nenhum dos dois pula o loop.

Par canonico completo (com o `.riot1`, ver `AGENTS.md`):

```text
LWK_TRACE_IGNORE_PAIRS=0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D7B
```

## Loop 1 - frame 14 A/B (FACT parcial)

- Ignore pair: `0x142D4AFA9:0x142CCBBDA`.
- Frame/depth: frame 14, depth 7 (no callstack pos-skip).
- Entrada/HEAD_A: `0x142D4AFA9`. Saida: `0x142CCBBDA` (fall-through apos o
  `jbe` em `0x142CCBBD4`).
- Pseudo-bloco preservado do calltree histórico 16M (os artifacts de captura/
  collapse foram removidos em 2026-10-09; finding textual retido),
  `[REPEAT x201] sequence len=5 idx=759974..819786`:

```text
loop_frame14:
  ; back-edge (HEAD_A)
  0x142CC30B8  jmp   0x142D4AFA9
  0x142D4AFA9  call  0x142CB66EA     ; A: subframe de validacao, ret 0x142CB85BB
  0x142D4AFAE  jmp   0x142D4AFF2
  0x142D4AFF2  call  0x142D0AD98     ; B: subframe de estado/mixer
  0x142D4AFF7  jmp   rax             ; -> continuation 0x142CC3013 (ou sai)
  ; exit: fall-through 0x142CCBBDA
```

- OBS: 201 repeticoes do par A/B no run 16mi; HEAD_A e back-edge com 202 hits.
- OBS: o `jmp` do back-edge (`0x142CC30B8`) e **direto** e cai em `0x142D4AFA9`.
- Skip validado mecanicamente: 1 entrada, 1 saida, 0 traps internos
  (`docs/project_findings.md`, "Step-Out Frame14 Validado").
- OBS: **nao e o terminal** do frame 14; depois do loop o caminho segue para
  codigo nativo (`0xFFFFF8001045E050`) e o resultado muda (`0xC0000258`).

## Loop 2 - frame 5 "LOOP GRANDE" (FACT parcial)

- Ignore pair: `0x142D40488:0x142D1A7DE`.
- Frame/depth: frame 5, depth 5. Gate do frame 5: `0x142D0B0D8 -> 0x142D4A00F`
  (ninho ao frame 14).
- Pseudo-bloco preservado do flow histórico 16M (artifact removido em
  2026-10-09; finding textual retido):

```text
loop_frame5:
  0x142D40488  jmp   0x142D4BEC8     ; back-edge / inicio de cada par A/B
  0x142D4BEC8  call  0x142CB66EA     ; A (mesmo alvo A do frame 14)
  0x142D4BECD  jmp   0x142D4BF28
  0x142D4BF28  call  0x142D5DBBC     ; B
  ; apos o ultimo B:
  0x142D403EB  ret   ->  0x142D4BF2D -> 0x142D1A7DE   ; saida
```

- OBS: 248 pares A/B; janela `idx 765798..7683659`.
- `0x142D4ACF6` e codigo posterior; **nao** usar como saida do loop local.
- Skip: boundary mecanico validado (duas entradas, dois HWBPs no boundary),
  mas o **efeito semantico de remover o loop ainda precisa comparacao de
  estado** (`docs/project_findings.md`, "Callstack Pos-Frame14 E Novo Loop
  Grande").

## Loop 3 - `.riot1` trampoline (OBS)

- Ignore pair: `0x142DBE18D:0x142CC3D7B`.
- Entrada/back-edge: `0x142DBE18D`. Corpo: `0x142DC0446..0x143084168`.
- Saida: branch `jne 0x142CC3D75` (fall-through `0x142CC3D7B`).
- Pseudo-bloco: **N/A** (nao reconstruido; so conhecemos entry/body/exit).
- OBS: `[REPEAT x137]` no collapse 1M feature-ON; ~5237 iteracoes a 12M.
- OBS: aparece no caminho que diverge **antes** do frame 14
  (`LWK_POPFQ_VIRTUALIZE=1` e qualquer caminho que diverge antes do frame 14).

## Loops de dispatch do unpacker (nao pulados; 2026-11-17)

Diferentes dos loops 1-3, estes **nao** estao em `LWK_TRACE_IGNORE_PAIRS`: sao
as cadeias de handlers que o unpacker executa entre dois `jmp rax` e que
apareceram no alinhamento cookie->dispatch (`docs/lwk_ke_alignment.md`,
`docs/frame_topology_cookie_dispatch.md`).  Sao o caso tipico de "codigo grande
= loop": a cadeia tem ~7k instrucoes, mas o custo real vem do numero de
iteracoes.

| cadeia | entrada | iteracoes | instrucoes/iteracao | RVAs distintos |
|---|---|---:|---:|---:|
| KE split#1 | `0x30046F -> 0x18695D2` (tabela em `0x3005AF`, 458 thunks) | 46 | 7.481 | 47.459 |
| LWK split#2 | `0xAEB247` (tabela em `0x300087`, 64 thunks) | 10+1 | 6.872 | 9.631 |

`FATO`: as sequencias de RVAs das iteracoes sao **identicas** (comparacao
exata), ou seja o fluxo e fixo e so o dado muda; ambas sao straight-line
(~7k instrucoes; `mov`/`and`/`not`/`imul`/`add`/`movabs`/`cmovne`), com um
unico `jmp rax` de retorno para a tabela.

`FATO` (semantica da cadeia LWK): um acesso a KUSER por iteracao,
`0x206B48D cmp word ptr [rcx], di`, com `rcx = KUSER+0x30+2k`.  Os 11 valores
lidos sao `43 3A 5C 57 69 6E 64 6F 77 73 00` = **`C:\Windows\0`** (UTF-16);
ZF=0 nas 10 primeiras palavras e 1 na 11a.  Ou seja, a cadeia percorre
`NtSystemRoot` (`KUSER_SHARED_DATA+0x30`) um caractere por iteracao.

`OBS`: a cadeia KE **nao** acessa KUSER (`0x206B48D` = 0 hits em 376,9M
instrucoes; nenhum `movabs` perto de KUSER no corpo), entao e outro ramo do
mesmo gerador de handlers.

`RESSALVA`: "pular" estas cadeias nao e possivel sem perder o estado que elas
produzem (680 stores/iteracao na pilha no lado LWK; 26 valores mudam entre
iteracoes).  Nao adicionar a `LWK_TRACE_IGNORE_PAIRS` sem um A/B de estado.

## Tabela resumo

| Loop | Ignore pair | Frame/depth | Pseudo-bloco | Pular? |
|---|---|---|---|---|
| frame 14 A/B | `0x142D4AFA9:0x142CCBBDA` | F14/d7 | sim (5 instr.) | sim (nao terminal) |
| frame 5 LOOP GRANDE | `0x142D40488:0x142D1A7DE` | F5/d5 | sim (A/B + saida) | sim, ver ressalva de estado |
| `.riot1` trampoline | `0x142DBE18D:0x142CC3D7B` | N/A (pre-F14) | N/A | sim (so ruido de trace) |

## Confirmacao no trace de 30M (FACT)

No `callstack/redirect-fix-30m-par8.events_calltree.txt` (5.371.554 eventos
de controle), os enderecos das regioes ignoradas **nao aparecem**:

```text
0x142CCBBDA   0   0x142D40488  0   0x142D1A7DE  0
0x142DC0446   0   0x143084168  0   0x142CC3D75  0
0x142D4AFA9   1   0x142DBE18D  1   (so a linha de fronteira)
```

Ou seja: as tres regioes foram de fato removidas do trace de 30M.

## Loops que permanecem no 30M (nao ignorados)

Estes disputam o trace porque **nao** estao nos ignore-pairs. Numeros do
folding do `events_calltree` (eventos cobertos):

| Endereco base | Forma | Cobertura | Folds |
|---|---|---|---|
| `0x142D32370` | copia de words de 16 bits; back-edge `0x142D323EA` | 451.560 | 295 |
| `0x142CBCA3C` | transformacao SIMD de 64 bytes; back-edge `0x142CBCA71` | 396.918 | 49.616 |
| `0x142CBC951` | transformacao SIMD de 64 bytes; back-edge `0x142CBC98D` | 24.760 | 3.095 |
| `0x142CBC9B4` | `call 0x142CBCA3A` (recursivo, len=1) | 9.342 | 3.105 |
| `0x142D321D1` | mesmo shape de `0x142D32370` | 5.544 | 15 |
| `0x142D326E9` | mesmo shape de `0x142D32370` | 3.072 | 4 |
| `0x142DA107F` | cadeia `CALL_RET_OPAQUE_JUMP` + `jmp` indireto + `jne` | 2.828 | 17 |

## Analise estatica dos novos candidatos

Disassembly consultado em `data/drivers/target_driver.sys`, PE com image base
`0x140000000`; os tres loops estao na secao `.riot1`. As contagens de folding
acima sao dinamicas; o codigo abaixo e a analise estatica dos bytes no PE.

### `0x142D32370:0x142D324F1` — copia de words de 16 bits

```asm
142D32370  cmp    rcx, rdx
142D32373  je     142D324F1
142D32379  jmp    142D323DB
142D323DB  movzx  edi, word ptr [rsi + rdx*2]
142D323DF  mov    word ptr [rsp + rdx*2 + 0x80], di
142D323E7  inc    rdx
142D323EA  jmp    142D32370
```

Pseudo-code:

```text
while (rdx != rcx) {
    value = zero_extend(*(uint16_t *)(rsi + 2*rdx));
    *(uint16_t *)(rsp + 0x80 + 2*rdx) = value;
    rdx++;
}
// exit at 0x142D324F1
```

Conclusao estatica: **nao e spin/wait**; e um loop de copia para a stack, com
`rcx` como limite e `rdx` como indice. O caminho executado ocupa 28 bytes de
instrucoes (3+6+2 + 4+8+3+2). O intervalo de enderecos entre o head e o fim do
back-edge tem 124 bytes, mas o JMP salta um gap de 96 bytes entre os dois
blocos; esse gap nao e executado por esta volta.

### `0x142CBCA3C:0x142CBCA73` — mixer SIMD de 64 bytes

```asm
142CBCA3A  xor    eax, eax                 ; init anterior ao par
142CBCA3C  cmp    rax, 0x40
142CBCA40  je     142CBCA73
142CBCA42  movdqu xmm0, [rdx + rax]
142CBCA47  movdqu xmm1, [r8 + rax]
142CBCA4D  pxor   xmm1, xmm0
142CBCA51  pshufd xmm2, xmm1, 0xF5
142CBCA56  pshufd xmm0, xmm0, 0x4E
142CBCA5B  paddq  xmm0, [rcx + rax]
142CBCA60  pmuludq xmm2, xmm1
142CBCA64  paddq  xmm0, xmm2
142CBCA68  movdqa [rcx + rax], xmm0
142CBCA6D  add    rax, 0x10
142CBCA71  jmp    142CBCA3C
142CBCA73  ret
```

Pseudo-code de alto nivel:

```text
rax = 0
do {
    a = loadu128(rdx + rax)
    b = loadu128(r8  + rax)
    mixed = shuffle/xor/mul/add(a, b, *(u128 *)(rcx + rax))
    store_aligned128(rcx + rax, mixed)
    rax += 16
} while (rax != 64)
return
```

Conclusao estatica: transforma/escreve 64 bytes em 4 iteracoes de 16 bytes;
nao e polling. O intervalo `0x142CBCA3C..0x142CBCA73` mede 55 bytes, incluindo
compare, corpo SIMD e back-edge. O `xor eax,eax` no endereco `0x142CBCA3A`
fica fora do candidato proposto.

### `0x142CBC951:0x142CBC98F` — mixer SIMD com constante

```asm
142CBC947  xor    eax, eax                 ; init anterior ao par
142CBC949  movdqa xmm0, [rip + 0x2B8F]    ; constante em 0x142CBF4E0
142CBC951  cmp    rax, 0x40
142CBC955  je     142CBC98F
142CBC957  movdqa xmm1, [rcx + rax]
142CBC95C  movdqu xmm2, [rdx + rax]
142CBC961  pxor   xmm2, xmm1
142CBC965  psrlq  xmm1, 0x2F
142CBC96A  pxor   xmm1, xmm2
142CBC96E  pshufd xmm2, xmm1, 0xF5
142CBC973  pmuludq xmm1, xmm0
142CBC977  pmuludq xmm2, xmm0
142CBC97B  psllq  xmm2, 0x20
142CBC980  paddq  xmm2, xmm1
142CBC984  movdqa [rcx + rax], xmm2
142CBC989  add    rax, 0x10
142CBC98D  jmp    142CBC951
142CBC98F  ret
```

Pseudo-code de alto nivel:

```text
rax = 0
constant = load128(0x142CBF4E0)
do {
    a = load_aligned128(rcx + rax)
    b = loadu128(rdx + rax)
    mixed = shift/xor/shuffle/mul/add(a, b, constant)
    store_aligned128(rcx + rax, mixed)
    rax += 16
} while (rax != 64)
return
```

Conclusao estatica: mistura e reescreve 64 bytes em 4 iteracoes; nao e spin.
O loop ocupa 62 bytes antes do `ret` de saida (mais 1 byte para o proprio RET).

## Uso semantico observado no RKTRACE 30M

O RKTRACE guarda GPRs, RIP/opcode e flags, mas **nao guarda XMM nem snapshots
de memoria**. Portanto os exemplos SIMD abaixo mostram enderecos, offsets e
estado de controle; nao permitem comparar os vetores carregados/produzidos.
Os samples usam `seq` do RKTRACE, nao `g_p33_step`.

### 1. Copia `0x142D32370` — 3 amostras

O PE confirma que `RSI=0x140001000` e o inicio da secao `.text`. `RCX=0x200`
define 512 words (0x400 bytes), e `RSP=0x6000007FCB30` faz o destino com offset
0x80 ser `0x6000007FCBB0`.

| seq / ponto | RDX (indice seguinte) | RDI (word lido na volta anterior) | Origem da word |
|---|---:|---:|---|
| 13029935, primeira iteracao concluida | 1 | `0x5657` | `0x140001000` |
| 13031720, meio do loop | `0x100` | `0x3CF0` | `0x1400011FE` |
| 13033512, condicao de saida tomada | `0x200` | `0xC28B` | `0x1400013FE` |

Os tres valores batem com os bytes estaticos do PE (little-endian) e mudam
conforme o indice. **Aprendizado:** nao e uma copia generica de buffer externo;
este caminho copia 1KB do inicio do proprio `.text` para uma scratch buffer da
stack. O trace mostra a word corrente em RDI; nao mostra os stores diretamente.
Isso sugere preparar bytes do proprio codigo como dados para processamento
posterior; integridade/identificacao e uma hipotese de proposito, nao fato.
Ligacao dinamica observada: o destino calculado `RSP+0x80 = 0x6000007FCBB0`
coincide com o RDX do primeiro sample do mixer seguinte. Portanto a scratch
produzida aqui e consumida pelo loop `0x142CBCA3C`.

### 2. Mixer `0x142CBCA3C` — 3 chamadas consecutivas

Samples nos checks iniciais da funcao (todas com `RAX=0`):

| seq | RCX: estado de saida | RDX: bloco de entrada | R8: janela `.riot1` | RSI no caller |
|---|---|---|---|---:|
| 13033755 | `0x6000007FD180` | `0x6000007FCBB0` | `0x142CBF200` | `0xE` |
| 13033820 | `0x6000007FD180` | `0x6000007FCBF0` (+0x40) | `0x142CBF208` (+8) | `0xD` |
| 13033885 | `0x6000007FD180` | `0x6000007FCC30` (+0x80) | `0x142CBF210` (+0x10) | `0xC` |

Cada chamada faz quatro passos SIMD de 16 bytes (`RAX=0,10,20,30`) sobre um
bloco de 64 bytes e atualiza o mesmo buffer de estado em RCX. O RDX avanca
64 bytes por chamada; R8 avanca 8, logo as janelas de 64 bytes em `.riot1`
se sobrepoem. O RSI do caller decresce nos exemplos. **Aprendizado:** isto
parece um processamento por blocos da scratch de 1KB, misturado com uma
sequencia/janela da secao `.riot1`, acumulando no mesmo estado de 64 bytes.
E uma inferencia forte sobre o fluxo de dados, nao prova do proposito final
(hash, validacao, etc.).

Disassembly do caller `0x142CBC990` confirma a orquestracao: inicializa
`RSI=R9`, usa RCX como estado, RDX como ponteiro de entrada e R8 como ponteiro
da janela; por chamada incrementa RDX em `0x40` e R8 em `8`, decrementando RSI.
Com R9 dinamico `0xF`, o caller faz 15 chamadas (RSI passa E,D,C,...,0 antes
do decremento final com borrow). Esses samples cobrem 3 dos blocos: 15 x 64B
sao 960 bytes da scratch de 1KiB; o uso dos 64 bytes finais nao esta
estabelecido por estes samples.

### 3. Mixer `0x142CBC951` — 3 chamadas

Nas tres chamadas observadas, os enderecos base permanecem iguais:
`RCX=0x6000007FD180` (estado atualizado in-place), `RDX=0x142CBF280` (dados
constantes no PE) e `XMM0` vem de `0x142CBF4E0`. O caller muda `R10`:

| seq inicial | RAX | RCX | RDX | R10 do caller |
|---|---:|---|---|---:|
| 13038904 | `0` | `0x6000007FD180` | `0x142CBF280` | `0x400` |
| 13044230 | `0` | `0x6000007FD180` | `0x142CBF280` | `0x800` |
| 13049556 | `0` | `0x6000007FD180` | `0x142CBF280` | `0xC00` |

Dentro da primeira chamada, checks seguintes mostram `RAX=0x10,0x20,0x30` e
os mesmos enderecos base; em `RAX=0x40` sai do loop.

O constante estatico em `0x142CBF4E0` e o qword `0x000000009E3779B1` duplicado
nas duas lanes de XMM0. Isso e compativel com um mixer multiplicativo; **nao
identifica sozinho um algoritmo conhecido**. **Aprendizado:** os ponteiros e
constantes sao repetidos entre chamadas, mas o estado RCX e sobrescrito em
cada chamada. Como o trace nao captura XMM/memoria, nao podemos afirmar se os
resultados vetoriais sao iguais ou diferentes. E observavel que a mesma
transformacao e reaplicada ao mesmo endereco de estado enquanto R10 do caller
avanca em `0x400`; o callee estatico nao usa R10, portanto esse valor e contexto
do caller, nao evidencia do algoritmo.

## Pseudo-blocos resumidos

```text
; 0x142D32370: copia de words para stack
0x142D32370  cmp    rcx,rdx
0x142D32373  je   0x142D324F1     ; saida condicional
0x142D32379  jmp  0x142D323DB
0x142D323DB  movzx  edi,word ptr [rsi+rdx*2]
0x142D323DF  mov    word ptr [rsp+rdx*2+0x80],di
0x142D323E7  inc    rdx
0x142D323EA  jmp  0x142D32370     ; back-edge
```

```text
; 0x142CBCA3C: mixer SIMD de 64 bytes
0x142CBCA3C  cmp    rax,0x40
0x142CBCA40  je   0x142CBCA73     ; saida condicional
             ; 4 x 16-byte SIMD transform/store
0x142CBCA6D  add    rax,0x10
0x142CBCA71  jmp  0x142CBCA3C     ; back-edge
```

OBS: nenhum destes coincide com os ignore-pairs canonicos; o trace de 30M
expoe loops de processamento novos nas familias `0x142D32xxx` e
`0x142CBCxxx`.

### Novos candidatos a ignore-pair (identificados no RKTRACE 30M)

Estes sao os **novos** candidatos, identificados diretamente no
`callstack/redirect-fix-30m-par8.events_calltree.txt`. Os enderecos de saida sao
os targets observados nos eventos de branch/RET; foram depois testados juntos
no capture stepped de 10M descrito abaixo.

1. **Loop de copia u16 em `0x142D32370`**, candidato:
   `0x142D32370:0x142D324F1`

   ```text
   entry 0x142D32370 (chega pelo jmp em 0x142D32319)
     0x142D32373  je   0x142D324F1   ; taken = saida observada
     0x142D32379  jmp  0x142D323DB
     ...
     0x142D323EA  jmp  0x142D32370   ; back-edge
   exit 0x142D324F1
   ```

   Evidencia: repeats de ate `x128`, sequencia de 12 eventos (4 voltas do
   corpo de 3 branches); 451.560 eventos cobertos pelo folding em 295 markers.
   A anotacao `[OBSERVED_VARIES x22415]` e 22.415 visitas ao Jcc no chunk que
   produziu aquele perfil — nao 224 mil voltas. Dividindo a cobertura dobrada
   por 3 transfers/volta, sao aproximadamente 150.520 voltas representadas.
   **Tamanho estimado:** ~28 bytes de instrucoes executadas por volta: 3 bytes
   ate o JE, JE near de 6 bytes, JMP curto de 2 bytes, ~15 bytes no bloco em
   `0x142D323DB`, e back-edge curto de 2 bytes. O envelope de enderecos
   `0x142D32370..0x142D323EC` e 0x7C=124 bytes; 0x60=96 bytes entre os blocos
   sao saltados pelo JMP e nao pertencem ao caminho executado deste loop.
   No CSV ha 1.411.515 visitas ao JE, 2.751 tomadas. Pelo CFG estatico, isso
   estima 9.866.850 records RKTRACE dentro do par (~32,89% do cap 30M).

2. **Loop mixer SIMD em `0x142CBCA3C`**, candidato:
   `0x142CBCA3C:0x142CBCA73`

   ```text
   entry 0x142CBCA3C
     0x142CBCA40  je   0x142CBCA73   ; sai para o RET
     ...
     0x142CBCA71  jmp  0x142CBCA3C   ; back-edge
   exit 0x142CBCA73 (ret)
   ```

   Evidencia: repeats `x4` em chamadas repetidas da funcao; 396.918 eventos
   cobertos / 49.616 markers. A funcao e chamada em `0x142CBC9B4` e entra no
   alvo `0x142CBCA3A`; o candidato comeca no head do loop, nao no caller.
   **Tamanho estimado:** 0x37=55 bytes (`0x142CBCA3C..0x142CBCA73`). O JE
   (`74 31`) e o JMP back-edge (`EB C9`) medem 2 bytes cada; o restante e o
   teste inicial e o corpo linear entre eles.
   O CSV tem 248.095 JE e 49.619 RET: 49.619 chamadas x 54 instrucoes antes
   do RET = 2.679.426 records (~8,93% do cap 30M).

3. **Loop mixer SIMD com constante em `0x142CBC951`**, candidato:
   `0x142CBC951:0x142CBC98F`

   ```text
   entry 0x142CBC951
     0x142CBC955  je   0x142CBC98F   ; sai para o RET
     ...
     0x142CBC98D  jmp  0x142CBC951   ; back-edge
   exit 0x142CBC98F (ret)
   ```

   Evidencia: 24.760 eventos cobertos / 3.095 markers; aparece dentro da
   funcao chamada em `0x142CBCE15`, cujo alvo e `0x142CBC947`.
   **Tamanho estimado:** 0x3E=62 bytes antes do RET de saida
   (`0x142CBC951..0x142CBC98F`): 4 bytes ate o JE, JE curto de 2 bytes, ~54
   bytes de corpo linear e JMP back-edge curto de 2 bytes.
   O CSV tem 15.475 JE e 3.095 RET: 3.095 chamadas x 62 instrucoes antes
   do RET = 191.890 records (~0,64% do cap 30M).

### Quanto do 30M estes candidatos cobrem?

Usando as contagens de branch/RET no `out/redirect-fix-30m-par8.events.csv`
mais a sequencia estatica do PE, estimamos os **records RKTRACE dentro dos
intervalos propostos**. O denominator e o cap de 30M records, nao o numero de
events de controle:

| Candidato | Records estimados | Percentual do cap 30M |
|---|---:|---:|
| `0x142D32370:0x142D324F1` | 9.866.850 | 32,89% |
| `0x142CBCA3C:0x142CBCA73` | 2.679.426 | 8,93% |
| `0x142CBC951:0x142CBC98F` | 191.890 | 0,64% |
| **Total** | **12.738.166** | **42,46%** |

Detalhe do calculo: o loop D32370 tem 1.411.515 avaliacoes do JE, sendo 2.751
saidas tomadas; `7*(1.411.515-2.751) + 2*2.751 = 9.866.850`. Os outros dois
sao fixos: 49.619 chamadas x 54 records e 3.095 chamadas x 62 records.

Isto e uma estimativa baseada no CFG estatico e nas contagens do trace; os
pares ainda precisam do teste mecanico de boundary antes de uso canonico. Nao
inclui os pares antigos: eles ja estavam ignorados e por isso estao ausentes
deste RKTRACE. As variantes menores (`0x142D321D1`, `0x142D326E9`) acrescentam
aproximadamente 0,07 ponto percentual pelo folding: o conjunto conhecido fica
em torno de **42,5%**, nao 90%. Para chegar a 90% ainda seria preciso explicar
mais **~14,3M records** com outros loops grandes. O callstack atual nao prova
que existem tais pares adicionais; a conclusao correta e que os candidatos
identificados ate aqui nao bastam para a meta de 90%.

**Decisao:** teste mecanico combinado de 10M passou para os tres: cada par teve
entrada/saida correspondentes; `in_region_trap_trace=0`,
`in_region_guest_db=0`, `rearm_same_rip=0`, `crashed=0`. Isso valida as
fronteiras para este caminho/run, nao prova que o efeito semantico dos corpos
seja irrelevante. `LWK_TRACE_IGNORE_PAIRS` deixa as instrucoes rodarem
nativamente; so remove a visibilidade single-step.

## Teste de fronteiras e callstack do 10M

### Teste inicial de 10M (prefixo unico + 3 loops)

Run stepped com um unico valor `LWK_TRACE_IGNORE_PAIRS` contendo a fronteira
initial unica e os tres candidatos:

```text
0x142CBE13D:0x142D3C16D,
0x142D32370:0x142D324F1,
0x142CBCA3C:0x142CBCA73,
0x142CBC951:0x142CBC98F
```

Resultado (`/tmp/opencode/unique-tail-loops-10m.log`):

| Par | Entradas | Saidas |
|---|---:|---:|
| prefixo ate o frame unico | 1 | 1 |
| D32370 copy | 9.337 | 9.337 |
| CBCA3C SIMD | 155.164 | 155.164 |
| CBC951 SIMD | 9.692 | 9.692 |

`TRACE_IGNORE_COUNTERS`: zero `in_region_trap_trace`, zero
`in_region_guest_db`, zero `rearm_same_rip`; `rearm_trap=174.194` (soma dos
exits). O cap reportou `events=10.000.000`, `g_p33_step=9.825.806`, RIP
`0x142CBC9A9`; `driver_status=0xC0000365`, `crashed=0`, `trace_lost=0`.
No-step reference: C365, `crashed=0`.

Importante: os 174.194 pares de entrada/saida sao eventos de boundary, **nao**
numero de instrucoes ignoradas. O collapse do RKTRACE 10M registrou 1.087.984
eventos de controle. Os arquivos
human-readable estao em `callstack/unique-tail-loops-10m.*`; CSVs em
`out/unique-tail-loops-10m.*`.

O target destes pares faz returns dentro da regiao ignorada nao aparecerem no
trace; por isso o frame reconstruido pode ficar artificialmente profundo. Para
nao abortar o collapse, os tres writers de calltree limitam a exibicao em depth
512 e imprimem `nested frames truncated`; `frames.csv` e os eventos/CSV completos
continuam disponiveis. Isso e truncamento de apresentacao, nao do trace.

### Porque ha 15 `ROOT frame` e profundidade artificial

Os **15 `ROOT frame` sao fronteiras de chunk**, nao 15 retornos do target: o
collapse criou 15 partes (w00=3, w01=4, w02=4, w03=4) e cada parte chama
`reconstruct_stack()` com uma stack nova. Os textos foram concatenados em ordem.

O depth 512 tambem nao e prova de 512 chamadas reais aninhadas. A cadeia
estatica observada e curta e repetitiva:

```text
0x142D33E6B  call [rsp+0x4F0] -> 0x142CBD310
0x142CBD3B0  call 0x142CBCDAB
0x142CBCE0A  call 0x142CBC990
0x142CBC9B4  call 0x142CBCA3A   ; repetido pelo loop de CBC990
0x142CBCA73  ret                ; boundary do ignore-pair CBCA3C:CBCA73
```

`CBC990` chama `CBCA3A` em loop (ajusta RDX +0x40/R8 +8 por chamada); cada
chamada deveria voltar pelo RET `0x142CBCA73`. Como o ignore-pair termina nesse
RET, o handler apanha o boundary antes da instrucao e o RKTRACE nao grava o
evento RET. O reconstrutor ve o CALL sem o RET correspondente, deixa o frame
aberto e aninha a proxima chamada. O mesmo risco existe no par CBC951:CBC98F.
Logo os milhares de frames profundos sao **artefato do callstack por returns
omitidos**, nao necessariamente recursao real do guest. No 10M houve 27 avisos
de display truncado; `frames.csv` conserva as linhas/frame ids completos, mas
seus `closed_by=open_at_trace_end_or_tailjmp` precisam ser interpretados com
esta ressalva.

### Teste revisado de 10M (todos os pares discutidos)

Foi rodado outro capture com **9 pares**: o prefixo ate o RIP unico, os tres
pairs canonicos frame14/frame5/.riot1, os dois hotloops adicionais do antigo
30M, e os tres novos loops D32370/CBCA3C/CBC951. Resultado:

| Par | Entradas | Saidas |
|---|---:|---:|
| prefixo `CBE13D:D3C16D` | 1 | 1 |
| frame14 `D4AFA9:CCBBDA` | 0 | 0 |
| frame5 `D40488:D1A7DE` | 0 | 0 |
| `.riot1` `DBE18D:CC3D7B` | 0 | 0 |
| hotloop `CB7560:CB7B4C` | 0 | 0 |
| hotloop `C9C693:C9C6A4` | 0 | 0 |
| copy `D32370:D324F1` | 9.337 | 9.337 |
| SIMD `CBCA3C:CBCA73` | 155.164 | 155.164 |
| SIMD `CBC951:CBC98F` | 9.692 | 9.692 |

Os cinco pares antigos nao foram acionados no sufixo; o prefixo unico ja
desliga TF ate a entrada do frame unico, e esses RIPs nao reaparecem depois
dessa fronteira nesse caminho. Os tres novos pares tiveram entry/exit
correspondentes. Contadores: `in_region_trap_trace=0`,
`in_region_guest_db=0`, `rearm_same_rip=0`; `rearm_trap=174194`.

Resultado do target: `TRACE_EVENT_LIMIT events=10000000 step=9825806`, tail
`RIP=0x142CBC9A9`, `driver_status=0xC0000365`, `crashed=0`, `trace_lost=0`.
RKTRACE: `/tmp/opencode/unique-tail-all-skips-10m.rktrace`; log:
`/tmp/opencode/unique-tail-all-skips-10m.log`. Collapse completou com 4 workers
e chunks de 80k: 1.087.984 eventos de controle, EXIT 0. Human-readable em
`callstack/unique-tail-all-skips-10m.*`; CSV/summary em
`out/unique-tail-all-skips-10m.*`. O event tree tem 132 markers REPEAT, max
x256; as visualizacoes de arvore truncam nesting acima de depth 512 porque os
RET internos dos ignores nao aparecem no RKTRACE (os CSVs/frames permanecem
completos).

## Primeiro corredor de repeticao apos 600k (30M, OBS)

Consulta filtrada dos primeiros **2.000 eventos de controle** com `idx >= 600000`
em `out/redirect-fix-30m-par.events.csv` (sem despejar o CSV inteiro): a janela
vai de `idx=606100` a `idx=831577`, ou ~225.5k instructions RKTRACE. A captura
fonte foi `/tmp/opencode/redirect-fix-30m.rktrace`, run image stepped com os
cinco ignore-pairs existentes e cap 30M; terminou `steps_captured=29976770`,
`driver_status=0xC0000365`, `crashed=0`, `trace_lost=0`.

Achado observado na janela:

```text
idx 606413: call 0x142D0B0D8 -> 0x142D4A00F (entrada de frame/gate)
idx 637266: caminho de RtlPcToFileHeader / export
idx 684736: nova chamada 0x142D3E442 -> 0x142D4A00F
idx 712146: jmp 0x142D870DB -> 0x142D86D6D (back-edge/candidato a cabeca)
idx 712269: jmp rax em 0x142D87025 -> 0x142D1365F
```

Entre o primeiro `0x142D87025 -> 0x142D1365F` (`idx=712269`) e a mudanca de
destino, a assinatura ordenada de 15 transfers repete **35 vezes**, ate
`idx=805736` (`0x142D870DB -> 0x142D86D6D`). O salto seguinte em
`0x142D87025`, `idx=805859`, muda o destino para `0x142D21B93`; em seguida o
fluxo passa por `0x142D21BAD`, `0x142D40E17` e segue para outro corredor. Assim,
o trace mostra um ciclo sustentado com **35 iteracoes observadas e uma saida**,
nao prova de loop infinito.

Disassembly do PE confirma o back-edge e a decisao dinamica:

```asm
142D87025  jmp rax                 ; 35 vezes -> 142D1365F; depois -> 142D21B93
142D8707A  jmp 142D86DDF           ; ramo JS interno (nao tomado nesta amostra)
142D870DB  jmp 142D86D6D           ; volta ao corpo
```

Portanto, para desenhar a regiao de repeticao, o melhor candidato inicial e
`0x142D86D6D`, com fim no destino terminal `0x142D21B93` (alcancado pelo
`jmp rax` em `0x142D87025`, idx 805859). **Isto e um candidato de boundary, ainda
nao testado mecanicamente como ignore-pair.** O trecho anterior a ~712k e setup/
dispatch; o corredor repetitivo comeca depois, e o fluxo entra em outra fase
apos a saida observada. A janela isolada nao nomeia semanticamente tres estagios
internos distintos; ela prova a repeticao da assinatura de controle.

### Validacao mecanica do boundary candidato (FACT)

Foi testado em run stepped de 1M com os cinco pairs do run original mais
`0x142D86D6D:0x142D21B93`; no-step foi executado como referencia. Artefatos:

```text
out/2mi-artifacts/boundary-test-1m/loop-boundary-1m-nostep.log
out/2mi-artifacts/boundary-test-1m/loop-boundary-1m-stepped.log
out/2mi-artifacts/boundary-test-1m/loop-boundary-1m.rktrace
```

Resultado do stepped:

```text
TRACE_IGNORE_ENTRY       rip=0x142D86D6D -> 0x142D21B93 (uma entrada)
VIRTUALIZE IGNORE_EXIT   0x142D86D6D -> 0x142D21B93 actual=1 (uma saida)
in_region_trap_trace=0   in_region_guest_db=0   rearm_same_rip=0
TRACE_EVENT_LIMIT        events=1,000,000 step=999,331
driver_status=C0000365  crashed=0   trace_lost=0
```

O RKTRACE V2 comprova que a execucao segue apos o boundary: `seq=712150` em
`0x142D21BAD` (RAX ainda contem `0x142D21B93`), depois `0x142D40E07`,
`0x142D40E17` com branch tomado para `0x1431E9710`, e `seq=712269` em
`0x142DA13A7`. O no-step tambem terminou `C0000365`, `crashed=0`, sem steps
capturados. Portanto, **o par e mecanicamente valido para este caminho** e a
saida observada chega ao corredor seguinte. Como o TF fica desligado dentro do
par, este teste nao reconta as iteracoes internas: as 35 repeticoes continuam
sendo a observacao do capture original, nao uma medicao feita durante o skip.

### Cadeia de boundaries pós-loop (OBS + FACT)

Os dois pares que levam do ciclo de ~712k ao mixer seguinte passaram em
captures focados:

```text
0x142D94CB5:0x142D81E7F  uma entrada/saida; actual=1
0x142DA1341:0x142D3F95C  202 entradas/saidas em cap 2M
```

O segundo par cobre uma repeticao por entrada: no trace de 30M o trio
`0x142DA1341 -> 0x142D3F932`, `0x142D3F956 jne 0x14301B3CE` e
`0x14301B5E3 -> 0x142D9EC66` aparece 4.777/4.777/4.575 vezes. O `JNE` cai no
fall-through `0x142D3F95C` em outras 202 ocorrencias; o pair test mostrou que o
boundary e alcancado em cada instancia do corredor no caminho LWK observado.
Disassembly confirma `0x142D3F95C` como `jmp 0x14313626C`, o proximo bloco apos
`0x142D3F956`.

Capture combinado de 10M com 11 pares (cinco iniciais, os dois boundaries novos
e D32370/CBCA3C/CBC951): os tres loops grandes tiveram boundaries balanceados
`6381/6381`, `107862/107862`, `6736/6736`; zero traps/#DB internos e
`rearm_same_rip=0`. Terminou no cap (`events=10000000`,
`steps_captured=9860395`, tail `0x142CBCA3C`, `crashed=0`, `trace_lost=0`), ainda
dentro do corredor do mixer. Portanto o C365 desse log e o valor fallback no
cap, nao prova do retorno terminal do driver.

Novo candidato para pular um frame completo de processamento (ainda em teste):

```text
0x142CBCE0A:0x142CBCE1A
```

Static disassembly: `CE0A call CBC990`; o caller retoma em `CE0F`, chama
`CBC947` em `CE15`, e retoma em `CE1A`. `CBC990` faz 15 chamadas ao mixer
`CBCA3A` por frame; o par proposto inclui as duas chamadas e o retorno ao caller.
Teste de 10M concluido em tmux `loop-chain-frame-10m`; logs e trace em
`/tmp/opencode/loop-chain-frame-10m-stepped.log` e
`/tmp/opencode/loop-chain-frame-10m.rktrace`. O pair teve 2.275 entry/exit
balanceados, todos `actual=1`. Counters globais: zero traps/#DB internos,
`rearm_same_rip=0`, `rearm_trap=37174`; o stepped chegou ao cap de 10M
(`steps=9944858`, tail `0x142CBCE6A`), `crashed=0`, `trace_lost=0`. O cap parou
depois da execucao do frame, mas antes do retorno real do target; o C365 do log
e o fallback do harness no limite.

### Capture canonico de 2M para blocos finais (OBS)

O log historico `fix-sep-skip3-2m.log` descrevia os parametros corretos, mas o
RKTRACE citado nele estava ausente. Foi gerada uma captura nova com
`GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image`,
`LWK_TRACE_FROM_ENTRY=1`, cap 2M e **somente** os tres pairs canonicos frame14,
frame5 e `.riot1`. RKTRACE V2:
`out/2mi-artifacts/capture/canonical-three-2m.rktrace`. O no-step de referencia e
`out/2mi-artifacts/boundary-test-1m/loop-boundary-1m-nostep.log` (C365, sem crash).

Stepped: `events=2,000,000`, `steps_captured=1,998,034`, tail RIP
`0x142DA0109`, `crashed=0`, `trace_lost=0`; os tres pairs tiveram boundary
balanceado, sem trap/#DB interno nem `rearm_same_rip`. O C365 do log ocorre ao
atingir o limite de captura e nao prova que o target retornou nesse ponto.

Collapse em `out/2mi-artifacts/callstack/canonical-three-2m.*`: `17,100` eventos de
controle, `37` frames e `7,631` blocos. A cauda esta no frame ativo 22
(`0x142D2F8D2 -> 0x142D26F33`, idx `1030045..1998241`); o frame filho final e
36 (`0x142D62ABA -> 0x142CB66EA`, idx `1951318..1959842`, retornou). Os blocos
7628–7630 formam `0x142D3F932 -> 0x142D3F956 JNE -> 0x14301B3CE ->
0x14301B516 -> 0x142D9EC66`, ainda dentro do corredor repetitivo.

Semantica completa em
`out/2mi-artifacts/semantics/canonical-three-2m-semantic/semantic_events.jsonl`. O semantic
block reducer full (`recovery_level=full`) foi encerrado pelo OOM killer em
86,72% do local worklist, RSS ~3,4GB. O retry em
`out/2mi-artifacts/reducer-lite/canonical-three-2m-last-blocks-lite/` terminou com
`--recovery-level none --no-macros`, reutilizando o row spool. Ele gera IR
lowered, MemorySSA e pseudo-C, mas nao executa os passes avancados de
recovery/canonicalizacao. Findings estruturais:

```text
frame 22: 849598 instructions observadas; 174428 rows lowered;
          676263 rows de repeats omitidas; 2889 dynamic blocks;
          85468 SemNodes alcancaveis; 22852 memdefs; 29089 memory uses.
frame 36: 8524 instructions; 2167 rows; 136 blocks;
          1660 SemNodes; 463 memdefs; 684 memory uses.
frame 22: 15 repeat regions; maior repeat_count x29; frame 36: uma regiao x5.
```

O ultimo frame ativo e o frame 22 (`0x142D2F8D2 -> 0x142D26F33`). O filho 36
(`0x142D62ABA -> 0x142CB66EA`) retornou. A ultima regiao estrutural em frame22
comeca no idx 1962276 e repete um corpo de 2231 instructions x17; a ultima
ocorrencia e parcial porque o capture corta em 2M. A reducao marca essas regioes
`STRUCTURAL_ONLY`, portanto nao prova semantica identica entre iteracoes.

### Prelude e copy/mixer

Consulta ao CSV do primeiro 30M antes de `idx=712269`: `3809` eventos de
controle, `863` RIPs de transferencia unicos; sites mais visitados x63/x62.
Nao aparece um loop de escala de milhoes nesse prefixo. O primeiro corredor
recorrente observado comeca perto de `712146..712269` e vai ate a saida em
`805859`; depois ha outros corredores repetitivos, incluindo DA1341.

No 30M, `0x142D33E6B` chama `0x142CBD310` 3107 vezes. Amostra em idx 13033665:
`RSP=0x6000007FCB30`, `RCX=0x6000007FCBB0 (=RSP+0x80)`, `RDX=0x400`,
`R8=0x6000007FD180`, `RAX=0x140001000`. Na chamada seguinte, RAX passa a
`0x140001400`; o tamanho continua 1KiB e o scratch/contexto sao os mesmos. O
`0x142D32370` anterior copia 512 WORDs de `.text` (`0x140001000 + offset`)
para a scratch `RSP+0x80`.

O disassembly de `0x142CBD310` usa RCX como origem, RDX como length e R8 como
contexto: acumula os bytes em `context+0x100`, mantém current length em `+0x200`
e total em `+0x210`, e chama `0x142CBCDAB` para processar chunks. Isso prova o
caminho `.text -> stack scratch -> context/mixer`; nao prova um algoritmo/hash
especifico nem uma copia semantica de string. `0x142CBD300` e um helper generico
`rep movsb` (`dest=RCX`, `src=RDX`, `len=R8`), mas nao encontrei CALL dinamico
para ele nesse CSV.

### Timer, wait e thread auxiliar

FATO estatico: a IAT importa `KeInitializeTimer`, `KeSetTimer`, `IoQueueWorkItem`
e rundown APIs. O inventario dinamico de stubs observado no no-step/30M tem
`24` chamadas/`8` nomes, restrito a file operations, bugcheck callbacks e
`RtlPcToFileHeader`; nao inclui timer/work-item/thread. Tambem nao encontrei
dispatches nos logs para os guest targets IAT de `KeSetTimer`/`IoQueueWorkItem`,
nem import estatico de `PsCreateSystemThread`, `KeWaitForSingleObject` ou
`KeDelayExecutionThread`. Conclusao segura: **nenhum uso dinamico desses APIs foi
observado nos captures consultados**; imports estaticos deixam aberta a
possibilidade de caminho ainda nao executado/resolvido dinamicamente.

### Frames 4/5/17/22 e pair do child frame (OBS + FACT)

No callstack canonical 2M, frames 4, 5, 17 e 22 aparecem
`open_at_trace_end_or_tailjmp`: `D3A8FB->D0C4C1`, `D0B0D08->D4A00F`,
`D4AEC9->C9C5BF` e `D2F8D2->D26F33`. Esse estado descreve o capture cortado no
limite, nao prova que os CALLs nao retornem. O pair CALL->fall-through de F22 foi
testado em capture separado e retornou. O reducer gerou pseudos atuais so para
F22/F36; a pedido do usuario, nenhum pseudo novo foi gerado para F4/F5/F17.

Ha pseudos historicos em `/tmp/opencode/reducer-v25-1-5-4-17/`, mas sao de uma
run `frame14-chain-baseline` de 1M que crashou em `C0000005` no step 830452.
O F4 historico tem o mesmo entry `D0C4C1`, portanto pode orientar a leitura do
prefixo comum; os pseudos rotulados F5 (`D5F385`) e F17 (`140270933`) nao sao os
F5/F17 atuais (`D4A00F` e `C9C5BF`). IDs de frame nao identificam a mesma funcao
entre captures.

Frames 23–36 no capture canonical 2M sao chamadas sequenciais repetidas pelo
mesmo callsite, nao 14 frames simultaneamente empilhados:

```text
0x142D62ABA call 0x142CB66EA
0x142CB85BB ret -> 0x142D62ABF
0x142D62ABF mov [rsp+0x1C8],rax
0x142D62AC6 add rsp,0x60
0x142D62ACE jmp 0x142D24B84
```

O pair mais estreito `0x142D62ABA:0x142D62ABF` foi testado com os tres pairs
canonicos: 16 entradas/16 saidas, todas `actual=1`, sem traps/#DB internos,
`rearm_same_rip=0`; cap 2M, tail `0x142D9F286`, `crashed=0`, `trace_lost=0`.
Trace e log em `out/2mi-artifacts/boundary-test-child-2m/`; ele pula cada child
call mantendo visivel o store de RAX e o dispatch do caller.

Tambem foi testado o **frame 22 inteiro**, como o usuario sugeriu, com o pair
preciso CALL -> endereco de retorno:

```text
0x142D2F8D2  call 0x142D26F33
0x142D2F8D7  jmp rax       ; return address / endereco de saida do pair
```

Par `0x142D2F8D2:0x142D2F8D7`, com os tres pairs canonicos: uma entrada e uma
saida (`actual=1`), zero traps/#DB internos, `rearm_same_rip=0`; o run continuou
ate o cap de 2M, tail `0x142CBC9B9`, `crashed=0`, `trace_lost=0`. Artefatos em
`out/2mi-artifacts/boundary-test-frame22-call-2m/`. Assim, o CALL do frame22
retornou ao fall-through durante o teste, e o par pode esconder o corpo inteiro
do callee sem adivinhar outro exit. O C365 ainda e o status do harness no cap,
nao prova do retorno final do target.

### CALL→fall-through dos frames 4, 5 e 17 (FACT/OBS)

Os frames abertos no capture 2M foram testados usando o endereço de retorno
imediato do CALL como saída. Esses testes são independentes; cada um acrescenta
um único pair aos três pairs canônicos.

| Frame | Pair CALL→fall-through | Resultado |
|---|---|---|
| F4 | `0x142D3A8FB:0x142D3A900` | entrada/saída 1/1 (`actual=1`) em 1M e 2M |
| F5 | `0x142D0B0D8:0x142D0B0DD` | entrada/saída 1/1 (`actual=1`) com endereço correto |
| F17 | `0x142D4AEC9:0x142D4AECE` | entrada/saída 1/1 (`actual=1`) em 1M |

F4 1M e F17 1M chegaram aos caps respectivos sem crash nem perda; F4 terminou
com tail `0x1425BDC19` e F17 com tail `0x142DAD928`. Artefatos:
`out/2mi-artifacts/boundary-frame4-1m/` e
`out/2mi-artifacts/boundary-frame17-1m/`.

O F4 foi também testado em capture 2M com os três pairs canônicos mais
`0x142D3A8FB:0x142D3A900`. O pair teve uma entrada e saída (`actual=1`), sem
traps internos; a execução continuou ao cap 2M, tail `0x14296B355`,
`crashed=0`, `trace_lost=0`. Artefatos:
`out/2mi-artifacts/boundary-frame4-skip-2m/`. Como o corpo do callee executa
nativamente durante o TF-off, esse pair remove o subtree do F4 do trace e
avança além do tail do capture canônico 2M; o status no limite continua sendo
C365 fallback, não retorno terminal comprovado.

Continuação 4M com os mesmos quatro pairs: F4 novamente teve 1/1 entrada/saída;
nenhum dos três pairs canônicos restantes foi alcançado (`rearm_trap=1`). Cap
`events=4000000`, `steps_captured=3994909`, tail de limite `0x14296B1C3`, sem
crash/perda, C365 fallback. Collapse produziu 16.332 eventos de controle e 74
frames. **Correção de escopo:** o ciclo `0x140300802 -> 0x142968D64 ->
0x14069BE77 -> 0x14069FBA8 -> 0x140300802` foi visto depois do retorno de F4,
porque o pair F4 manteve o corpo com TF desligado. Nos frames 29, 37, 55 e 62
houve 75 back-edges cada; na última passagem `RDX` mudou de `0x140300802` para
`0x1403F7E4F`, início de outro prologue. O frame 69 mostra 51 back-edges e
continua apontando para `0x140300802` no cap. `RSP` é constante por frame.
Logo, os quatro ciclos completos são finitos; o quinto está truncado. Isso é
fluxo pós-F4, não evidência sobre loops internos a F4. O frame ativo no limite
é `0x1400DF204 -> 0x14005B950`, também pós-F4. Artefatos em
`out/2mi-artifacts/boundary-frame4-skip-4m/` e
`out/2mi-artifacts/callstack/frame4-skip-4m.*`.

### Capture F4-skip com cap máximo de 10M

Stepped image/hybrid com os três pairs canônicos mais F4, e no-step de
referência no mesmo build/image. O no-step terminou C365, `crashed=0`, zero
steps (`out/2mi-artifacts/frame4-skip-10m/nostep.log`). No stepped, o pair F4
teve 1/1 entrada/saída (`actual=1`), `rearm_trap=1`; os outros três pairs não
foram alcançados. O run terminou antes do cap de 10M:

```text
driver_status=C0000365  crashed=0  trace_lost=0
steps_captured=4,802,734  trace_active=1  trace_done=0
sem TRACE_EVENT_LIMIT
```

C365 foi reportado sem evento de limite e concorda com o no-step; `trace_done`
ficou em zero, então registro o terminal como observado sem inferir estado
completo do driver. Log e RKTRACE em
`out/2mi-artifacts/frame4-skip-10m/`.

Collapse: 19.734 eventos de controle, 94 frames, 7.397 blocos em
`out/2mi-artifacts/callstack/frame4-skip-10m.*`. O ciclo pós-F4 aparece em seis
contextos (frames 29, 37, 55, 62, 69, 76), com 75 back-edges por ocorrência; em
cada final RDX troca `0x140300802` por `0x1403F7E4F`. O RSP permanece constante
por ocorrência e o fluxo passa para o frame 81. Isso confirma que o ciclo é
finito nesses contextos pós-F4; não descreve o callee F4, que estava com TF
desligado.

Health signals: kernel `mode=image`, `GS_GUEST_ALIAS` presente e
`HOST_LEAK_AUDIT leaks=0`.

#### O que há nesses 4.8M steps

- **SGM:** duas entradas em `0x142E7CE6F`, nos steps `591340` (`jmp` em
  `0x142D444D0`) e `629370` (`jmp r10` em `0x00000001432350B6`). Nenhuma
  terceira entrada foi observada.
- **Sequências `REPEAT >50`:** seis ocorrências `x75` da mesma assinatura de
  dispatcher, nos frames 29, 37, 55, 62, 69 e 76; mais uma sequência `x51` no
  frame 22. Todas têm saída observada: nas x75 o último `jmp rdx` troca o
  destino para `0x1403F7E4F`; no x51, o 52º `jmp rdx` troca de
  `0x14030007C1` para `0x14030007DA`, e o frame 22 retorna depois. Não foram
  observados ciclos `>50` adicionais no summary.
- **Frames ao depth 4:** o collapse do F4-skip tem dois: frame 5
  (`0x142D52BE8 -> 0x142D4E7B3`), 16.108 indices, fechado por RET; frame 10
  (`0x1400DAE64 -> 0x14005AA48`), 4.163.163 indices, aberto ao fim. Esse frame
  10 é pós-F4; o próprio F4 está omitido por TF-off. No capture sem skip
  `canonical-three-2m`, o F4 real começou no idx 591303 e permaneceu aberto ao
  cap (ao menos 1.406.939 indices observados).

Fontes: `frame4-skip-10m.summary.txt`, `.frames.csv`, `.events.csv` sob
`out/2mi-artifacts/callstack/`; `canonical-three-2m.frames.csv` para o F4
interno.

O teste inicial de F5 usou a saída truncada `0x142D0B0D` (faltou o `D` final),
então não valida o boundary; seus artefatos inválidos foram removidos. O rerun
correto `0x142D0B0D8:0x142D0B0DD` teve uma entrada e uma saída
(`actual=1`), sem crash/perda; terminou no cap 1M, tail `0x142DA0663`. Artefatos
em `out/2mi-artifacts/boundary-frame5-correct-1m/`.

Collapse com a ferramenta canônica (`--no-rounds`) produziu 8.631 eventos de
controle/42 frames para F4-skip 2M e 6.988 eventos/14 frames para F5 1M. Os
relatórios pós-F4 estão em `out/2mi-artifacts/callstack/frame4-skip-2m.*` e
`out/2mi-artifacts/callstack/frame5-correct-1m.*`; não os usar para inferir o
comportamento interno do F4.

### Loops dentro do subtree F4 (capture sem ignore de F4)

Para inspecionar o corpo, a fonte é o capture `canonical-three-2m` (três pairs
canônicos, sem pair F4). F4 (`0x142D3A8FB -> 0x142D0C4C1`) começa no step
591303; F5, F17 e F22 são descendentes. A captura termina dentro de F22, então
as contagens abaixo descrevem loops locais observados nesse prefixo, não todo o
frame F4.

Os ciclos condicionais completos observados terminam com uma única decisão de
saída:

| Descendente de F4 | Branch | Fall-through | Saída tomada |
|---|---|---:|---|
| frame 10, sob F5 | `0x142D5AF34` | 32 | 1 para `0x1431F03FF` |
| frame 16, sob F5 | `0x142D45020` | 20 | 1 para `0x142FDA830` |
| frame 20, sob F17 | `0x142D53244` | 30 | 1 para `0x142FE8538` |
| frame 20, sob F17 | `0x142D39C2B` | 22 | 1 para `0x1430A0960` |
| frame 16, sob F5 | `0x142D87025` | 35 para `0x142D1365F` | 1 para `0x142D21B93` |

RSP permanece constante em cada um desses ciclos. Cada branch observou seu
exit; não há evidência de stack drift nem de loop travado nesse prefixo.

O loop aninhado em frame 22 (`0x142D3F956 jne`) tem 370 visitas: 356 tomadas
para `0x14301B3CE` e 14 fall-throughs para `0x142D3F95C`. Nos 14 segmentos
completos, RDX começa em zero e sobe de um em um até o valor associado à saída
(entre `0xC` e `0x23`). Restam 17 branches tomados no último segmento, que é
cortado pelo limite de 2M. O RSP permanece constante dentro do loop.

Static disassembly ajuda a limitar a conclusão: `0x142D3F932` restaura flags de
`[rsp+0xD8]`, incrementa RDX e salva em `[rsp+0x118]`; `0x142D3F956` testa o ZF
restaurado. Portanto, a progressão de RDX acompanha as iterações, mas não prova
que o JNE compare diretamente esse contador. Evidência: os eventos e frames em
`out/2mi-artifacts/callstack/canonical-three-2m.*`, mais o disassembly do PE.
Classificação: OBS — ciclos finitos com saídas observadas, mais um segmento
parcial no limite; finalidade semântica do trabalho ainda não estabelecida.

### Capture interno adicional (incompleto; faults observados)

Um capture sem skip de F4 foi tentado com cap de 2.2M para observar a saída do
último segmento F22 (`out/2mi-artifacts/f4-inner-loops-22m/`). Não houve
`TRACE_EVENT_LIMIT` nem status terminal no log. O capture é incompleto e mostra
287 `FAULT_ENTRY` (`trapno=14`, `err=5`) no RIP `0x142DA1382`, com `si_addr`
contíguos de `0xFFFFF80010173517` a `0xFFFFF80010173635`.

Comparação do no-step do mesmo build/imagem (`frame4-skip-10m/nostep.log`): o
mesmo RIP aparece 4.777 vezes e lê endereços byte-contíguos de
`0xFFFFF80010173517` a `0xFFFFF800101747BF`, antes do C365 limpo. Esse VA está
dentro da imagem NT em `0xFFFFF80010000000` (RVA `0x173517..0x1747BF`) e cai na
seção `.edata` do PE selecionado (RVA/file offset de início `0x16B000`). Os
bytes iniciais são `AlpcCreateSecuri...`; o byte na última EA observada
`0x1747BF` é `00`. O PE mostra em `0x142DA1382` `cmpb $0,(%r11); sete r12b`.
Logo, os faults avançam byte a byte pelo conteúdo `.edata`, compatível com uma
varredura/parser de zero bytes. Não é o mesmo acesso preso nem leak exclusivo de
single-step; a finalidade semântica exata permanece aberta. O capture de 2.2M
fica preservado como diagnóstico incompleto.

### Próxima etapa

O frame4-skip de 10M já foi executado; para a pergunta sobre internals, o
próximo passo é identificar os bytes/região guest lidos pelo loop em
`0x142DA1382`. A sequência de page faults avança em bytes também no no-step, e o
ciclo do capture F4-skip é pós-F4. Os pseudos históricos em
`/tmp/opencode/reducer-v25-1-5-4-17/` são de outra captura/alvos e servem apenas
como referência de navegação; não foi gerado pseudo-C novo para F4/F5/F17.

## Organizacao dos artefatos

- Human-readable em `callstack/`: `redirect-fix-30m-par8.events_calltree.txt`,
  `.calltree.txt`, `.flow.txt`, `.blocks.txt`, `.calltree_verbose.txt`.
- CSVs e summary em `out/`: `.events.csv`, `.frames.csv`, `.blocks.csv`,
  `.unique_edges.csv`, `.summary.txt`.

## Da para pular ou nao?

Resposta curta: **da para pular (ignorar no trace) e e seguro para alcancar o
resto do fluxo, mas "pular" nao significa "sem efeito".**

1. FACT: `LWK_TRACE_IGNORE_PAIRS` so desliga TF; a CPU executa o loop
   nativamente. Entao o estado continua correto, mas sem visibilidade.
2. OBS/FACT: os tres loops **nao sao o terminal D449**; com os tres pares o run
   chega alem deles sem crash. Eles sao ruido de trace (milhoes de steps), nao
   a causa do status terminal. Logo, para a investigacao atual (contrato de
   modulo / D449) sao seguros de depriorizar.
3. Ressalva (HYPO nao descartada): o loop 2 (frame 5) tem validacao apenas
   mecanica; o efeito de estado de remove-lo ainda **nao** foi comparado. Se um
   dia a investigacao precisar do estado *dentro* desses loops, e preciso rodar
   com TF ligado (sem ignore) e comparar entry-vs-saida.
4. Regra pratica: use os ignore-pairs para navegar/atacar o resto; nao use o
   trace ignorado para afirmar que o loop "nao afeta" nada. Se o terminal
   mudar de valor, reavalie com os loops visiveis.

## Captura `unique-tail-30m`: novos repeats e cobertura

Esta captura usa o unico ignore-pair da entrada ate o ultimo frame de RIP
unico, depois captura mais 30M steps. O RKTRACE terminou em
`steps_captured=29,999,999`; o collapse produziu 9.508.665 eventos de controle.
No `events_calltree`, a sequencia de maior fator e novamente o corpo
`D323EA -> D32373 -> D32379`, agora com `[REPEAT x505]` em alguns trechos. Isso
e o mesmo loop de copia u16, nao um novo corpo de loop. Os antigos enderecos de
frame14/frame5/.riot1 nao aparecem no suffix capturado; a parte inicial ficou
fora do RKTRACE pelo ignore-pair.

Contagem estatica-dinamica dos tres corpos no novo cap de 30M:

| Loop | Contagem observada | Records calculados | % de 30M |
|---|---:|---:|---:|
| D32370 | 2.626.304 JE, 5.120 tomadas | 18.358.528 | 61,20% |
| CBCA3C | 87.683 RET (15 x 54 por chamada) | 4.734.882 | 15,78% |
| CBC951 | 5.474 RET (62 por chamada) | 339.388 | 1,13% |
| **Total** | | **23.432.798** | **78,11%** |

Assim, estes tres corpos explicam ~78,1% dos 30M records deste run, usando o
CFG estatico confirmado e as contagens do CSV completo. Sobram ~6,57M records
(21,9%); outros loops/prefixo nao classificados podem aumentar a fracao, mas
nao ha evidencia aqui para dizer que alcancam os 90%. A proxima fonte para
reduzir incerteza e a contagem TF-only abaixo, nao extrapolar os fatores `xN`
do folding.

## TF-only count (em andamento)

Run em andamento `count-only-image`: `LWK_TRACE_FROM_ENTRY=1`, sem
`LWK_RKTRACE`, sem `LWK_TRACE_MAX_STEPS` e sem ignore-pairs. Conta instrucoes
via `g_p33_step` sem gerar RKTRACE. Como foi iniciado antes do modo silencioso,
continua emitindo diagnosticos PUSHFQ/POPFQ; nao foi interrompido. Na ultima
checagem: 1h21m de CPU, processo ainda rodando, log ~41MB e sem resultado
terminal/progresso de step impresso.

Para proximas contagens, foi adicionado o modo silencioso:

```text
LWK_TRACE_FROM_ENTRY=1
LWK_TRACE_COUNT_ONLY=1
LWK_TRACE_COUNT_PROGRESS_EVERY=1000000   # opcional; default 1M
# sem LWK_RKTRACE e sem LWK_TRACE_MAX_STEPS para contar ate o fim natural
```

Ele desliga a escrita RKTRACE e os logs por instrucao de virtualizacao/auditoria,
mas mantem TF e imprime `[TRACE_COUNT_PROGRESS] steps=...` a cada intervalo.
Smoke test com intervalo e limite de 1.000 steps mostrou checkpoints em 1.000
e 2.000; terminou em C365, `crashed=0`, `steps_captured=2000`.
Log da contagem em andamento: `/tmp/opencode/count-only-image.log`, tmux
`count-only-image`; a contagem final ainda nao esta disponivel.

## Handoff: slices, snippets e pseudo-C (2026-11-17)

Secao de transferencia para o outro agente.  Tudo abaixo foi medido no
`out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace` (4.804.644 records) e
no PE `data/drivers/target_driver.sys` (SHA-256
`04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`).

### Slices dos loops (deobf por `--dry-run`)

Slices reais em `/tmp/opencode/slice-<loop>.rktrace` e `g7.slice.rktrace`; cada
linha foi um run independente de `apply_pe_patches.py --dry-run --trace64 <slice>`.

| loop | seq start..end | instr | regras aplicadas | contagem |
|---|---|---:|---:|---|
| G1 | 1.234.337..1.241.513 | 7.177 | CALL_RET_OPAQUE 12, JMP_CHAIN 7, DEAD_TEST 12, DEAD_OVERWRITE 10, DEMORGAN_ROTATE 4 | 51 |
| G4 | 20.320..29.003 | 8.684 | DEMORGAN_NOT 12, CALL_RET_OPAQUE 9, DEAD_TEST 8, DEMORGAN_ROTATE 7, DEAD_OVERWRITE 5 | 52 |
| G5 | 836.061..842.666 | 6.606 | CALL_RET_OPAQUE 4, DEAD_OVERWRITE 3, DEAD_TEST 3, DEMORGAN_NOT 2 | 17 |
| G6 | 1.202.452..1.212.328 | 9.877 | CALL_RET_OPAQUE 8, DEAD_TEST 7, DEAD_OVERWRITE 6, DEAD_DEF 5, DEMORGAN_ROTATE 4 | 37 |
| K1 | 775.503..784.402 | 8.900 | CALL_RET_OPAQUE 7, DEAD_TEST 6, DEAD_OVERWRITE 5, DEMORGAN_ROTATE 3 | 30 |
| S1 | 4.780.345..4.780.462 | 118 | CALL_RET_OPAQUE 1, INDIRECT_JMP 1, BOOLEAN_NETWORK 1 | 3 |
| S2 | 4.780.357..4.780.474 | 118 | CALL_RET_OPAQUE 1, INDIRECT_JMP 1, BOOLEAN_NETWORK 1 | 3 |
| R1 | 557.314..595.343 | 38.030 | DEMORGAN_NOT 24, CALL_RET_OPAQUE 22, DEAD_TEST 19, DEAD_OVERWRITE 17, DEMORGAN_ROTATE 14, THUNK 1, TEST_JCC 1 | 118 |
| G7 | 665.716..672.587 | 6.872 | CALL_RET_OPAQUE 7, JMP_CHAIN 2, DEAD_OVERWRITE 8, DEAD_TEST 6, DEMORGAN_ROTATE 5 | 33 |

`FATO` (G7): as 7 chamadas resolvem para `0x206DF6A`, `0x2ABC26C`,
`0x206B43E`, `0x2ABFC9F`, `0x2ABEEBE`, `0x2ABFCD1`, `0x2ABCA23`; as 2 cadeias
de JMP colapsam em `0x2ABCA23`; 30 `mov rax,imm` e 6 `test x,0` mortos; 5
rotacoes De Morgan + 1 NOT/rotate; 1 rede booleana.  O `0x2CD1D42` que aparece
em todo slice e o site `EB FF` do `.riot1`, nao regra do loop.

Comando (reproduzir):

```text
lwk-tools/rktrace_slice.py <trace> /tmp/slice.rktrace --start <seq> --end <seq>
apply_pe_patches.py --input data/drivers/target_driver.sys \
  --output /tmp/x.sys --trace64 /tmp/slice.rktrace --force --dry-run \
  --verify structural --report /tmp/report.json
```

### Snippets de entrada/back-edge

```text
G1 0x69BE77  push r15; push r14; push r13; push r12; push rsi; push rdi
   0x296C9A5 jmp rdx
G4 0x2F0F578 movabs rax,0xA889E2EB63EA7349; ...
   0x2F1374E jmp 0x142F0F578
G5 0x25BEFA2 movabs rax,0x49ACAC145BB4CAED; ...
   0x25C01A6 jmp 0x1425BEFA2
G6 0x1EFA21  mov rax,[rsp+0x48]; movups xmm1,[rax+0x10]; jmp 0x1401BDCCB
   0x225F57  jmp 0x1401EFA21
G7 0x300087  jmp 0x14206A798; jmp 0x142275B58; ...   (tabela de thunks)
   0x2ABFC9D jmp rax
S1 0x1A9D77  push [rsp+0x198]; popfq; mov rdx,[rsp+0xE8]; add rdx,0x10;
              mov [rsp+0x140],rdx; pushfq; pop [rsp+0x1B8]
   0x1EE933  jmp 0x1401A9D77
S2 0x120C13  push [rsp+0x1B8]; popfq; mov rcx,[rsp+0x58]; add rcx,0x20; ...
R1 0x2E81696 movabs rax,0x9642EAEDF7424F11; ...
   0x2E8177C jmp 0x142E81696
```

### Pseudo-C (Griffin, path-scoped)

**G7 prefixo de 662 instrucoes (9 blocos)** —
`/tmp/opencode/g7.prefix/g7_prefix_pseudocode.c`, status
`COMPOSED_SYMBOLIC_PATH_PREFIX`:

```c
v_85  = rol(slot_p90, 0xA) + 0x900263DBA1E77E3F;
v_101 = (rol(v_85,0x20) >> 7) | 0xFF57FFF5EBFFFF7F;
v_104 = v_101 * 0x73855F224F956C63;
v_110 = v_101 * 0x8C7AA0DDB06A939D;
v_127 = blend MBA de slot_pA0/pC0/p70 com v_104/v_110;   /* fanout 6 */
v_953 = slot_m5C0_v1;
v_1063 = low32(v_127) * 0x5F90C098;
v_1169 = v_127 * 0xB0CD2FA80EB7DE69;
v_1174 = frame_boundary_load64(low32(v_127) * 0x12EEF8);
slot_m5C0_v1 = low32(v_127) * 0x8D6CCDD8;
CALL 0x14206B437 (v_1174, v_1063, v_953, v_1169);
```

Metricas: `constant_predicates_proven=2`, `opaque_constant_branches_elided=2`,
`direct_jumps_hidden=4`, `shared_value_reuses=20`.

**Bloco KUSER `0x14206B43E` (2.434 instr) chunked** (3 chunks 1024/1024/386;
`/tmp/opencode/g7big-14206b43e.chunks/`): 135/68/29 nos `ALGEBRAIC_PROVEN` e
1/3/6 `STATIC_PROVEN`; `register_definitions` so 1 ALGEBRAIC no chunk 0.  O
chunk 1 nao renderiza (sem root de RETURN); o chunk 2 tem root CALL em
`0x14206DF4E` com expressao `XNOR(...) + ...` (nao e o `cmp`).

**Bloco dispatch `0x142ABCA23` (2.126 instr) chunked** (1024/1024/78;
`/tmp/opencode/g7big-142abca23.chunks/`): 121/126/12 `ALGEBRAIC_PROVEN`;
ultimo chunk com root CALL em `0x142ABEEA2` e expressao
`call(cmovcc(slot_p2A8, ...), ...)`.

**Bridge (corrigido):** o `bridged_nodes=0` anterior era o root default
`0:1394`; com o root do ultimo chunk:

```text
KUSER   --root 2:570 -> bridged_nodes=12 reachable=194 bridges=157 unresolved=0
dispatch--root 2:130 -> bridged_nodes=10 reachable=196 bridges=83  unresolved=0
```

**Reduce:** o `MISSING` era o default de targets nao materializados no
`pseudo_u64`.  Com `--targets 85,101,104,110,127,953,1063,1169` e
`.venv-griffin` (Z3 4.16): 8 targets, **0 provados**.  As expressoes sao
grandes; nao houve degeneracao algebrica provada.

**G6 dedupe:** `rep stosb` em `0x14009FA75` repete 2.016 vezes; o path tem
2.123 blocos, que deduplicam para **57** (`repeat_count=2015` no bloco).  O
summarizer ja gera 10 summaries unicos; o cfg para composicao deve usar o path
deduplicado (`/tmp/opencode/g6.path.dedup.json`).

### P0-P5 (status e bloqueios)

| id | trabalho | status | evidencia/artefato |
|---|---|---|---|
| P0 | validar numericamente as formulas SIMD com snapshots de 64 B | **BLOQUEADO** | RKTRACE nao carrega XMM; `out/auto/cbca3c_142cbca3c.sem` tem 0 memory accesses e GPR-only.  Precisa de probe/captura com XMM. |
| P1 | rastrear o estado dos mixers ate o primeiro uso fora dos chunks | **BLOQUEADO** | `/tmp/opencode/rearm-d.rktrace` e `gated.rktrace` ausentes; o stream KE tem a mixer em 182,4M mas sem valores de memoria. |
| P2 | reduzir G1 a transicao de estado e ligar ao V | **PARCIAL** | G1 659 stores/221 EAs (vs 609/192 historico); periodo 7.177; nesta ocorrencia os EAs vao de `0x6000007FCCD8` a `0x6000007FD5A0` e **nao** tocam os slots de V (`0x6000007FD558..DA30`, frame acima).  A ligacao e estrutural, nao deste frame. |
| P3 | consumidores de `R12B` apos `0x142DA1382` | **BLOQUEADO** | `0x2DA1382` tem 0 hits no capture canonico (pertence ao caminho 30M/KE). |
| P4 | comparar bytes executados em `0xE85782` com a imagem pos-reloc | **FEITO** | qword `0x894CD1F749C18949` igual no load (idx 0) e antes da execucao (idx 374.869.755); sem DIR64 na janela; SMC rejeitado naquele ponto. |
| P5 | interseccao das 500 DIR64 com as regioes processadas pelos mixers | **FEITO (positivo)** | 500 DIR64: 493 `.rdata`, 5 `.data`, **1 `.text` em RVA `0x104E`** (dentro do bloco de 1 KiB copiado de `0x140001000`) e **1 `.riot1` em `0x2CC1500`**. |

`FATO` (P5): o qword em `0x104E` e `0x140001058` no arquivo; LWK carrega
`0x140001058` (delta 0) e Kernemul carrega `0xFFFFF800019D3058` (delta
`0xFFFFF800019D2000 - 0x140000000`).  O qword em `0x2CC1500` e `0x1432C2EF0`;
KE carrega `0xFFFFF80004C94EF0`.  **As entradas dos mixers nao sao byte a byte
iguais entre LWK e Windows** — a relocacao basta para produzir estado diferente,
independente do caminho.

### Por que cada bloqueio (detalhado)

**P0 — validar numericamente as formulas SIMD.** O bloqueio nao e execucao: o
stream do Kernemul executa `0x2CBCA3C` **230.335 vezes** (primeiro hit em
`0x2518624` = 38.879.780) e `0x2CBC951` **14.365 vezes** (primeiro em
`0x2519045`).  O capture LWK canonico nao executa nenhum dos dois (0 hits).
O bloqueio e **captura de estado**: o RKTRACE V2 carrega GPR/flags/RIP/opcode,
**nao carrega XMM**; o `out/auto/cbca3c_...sem` tem `memory accesses: 0` e os
eventos sao GPR-only.  As duas lanes de 64 bits do mixer vivem em `XMM0/XMM1`
(as instrucoes sao `movdqu/pshufd/paddq/pmuludq/pxor`), entao sem XMM nao ha
como comparar `S_i` antes/depois.  Unblock concreto: o fork do Kernemul imprime
GPR no `[KCHUNK_STEP]`; adicionar `xmm0..xmm15` ao dump (patch pequeno, ja
temos o fonte/build) e rodar uma janela focada em `0x2CBCA3C` (o KE chega em
~1,5 min) para pegar `S`, `D` e `A` de uma iteracao.  Alternativa LWK: probe
de XMM no harness, que hoje so imprime GPR.

**P1 — primeiro uso do estado dos mixers fora dos chunks.** Bloqueio de
**artefato**: os caminhos que ligam o mixer ao consumidor estao no capture de
30M/`rearm-d`, e `/tmp/opencode/rearm-d.rktrace`/`gated.rktrace` nao existem
mais.  O stream KE tem o mixer (230k hits) mas so RVAs; o `.kchunk` tem GPR nos
limites, nao os 64 bytes do estado.  Unblock concreto: rodar o KE com
`KERNEMUL_CHUNK_WATCH=<nome>:<contexto+0x100>:<size>` (e `+0x200`, `+0x210`)
mais `CHUNK_WRITE_LOG`, numa janela que comece no mixer e va ate o primeiro uso;
o contexto sai dos GPR do mixer (`R8/RDX` no dump).  Sem isso, o "primeiro uso"
continua sem evidencia.

**P2 — G1 -> V.** `FATO` deste capture: dos 508 stores nos slots de V
(`D950/D628/D860/D890/D8D0/DA30/D558`), **0** caem dentro de uma janela de
iteracao do G1 (7.177 passos antes de um back-edge `0x296C9A5`).  Os stores
desses slots sao do **G7**: `seq 666.199` (`0x206B009`, `D950=0x1C0`),
`seq 668.868` (`0x206E10E`, `D950=1`), `seq 671.808` (`0x2ABF008`,
`D860=0x140300087`, a base da tabela), repetindo a cada iteracao de 6.872.  O
primeiro store em `D950` e antes do G7 (`seq 652.455`, `0x2051188`,
`0xA654F1609C195D55`).  O G1 escreve em `0x6000007FCCD8..D5A0`, um frame
**abaixo** dos slots de V.  Logo, neste capture o elo `G1 -> V` **nao** e
direto; o elo observado e `G7 -> slots de V`.  O `V=0xC100A6610404379E` do
C365 nao aparece aqui.  O bloqueio e o capture historico (`rearm-d`), onde o
frame do G1 que alimenta V tem outro layout; sem ele, `G1 -> V` fica como
HIPOTESE baseada no periodo, nao como fato.

**P3 — consumidores de R12B apos `0x142DA1382`.** O `0x2DA1382` tem 0 hits no
capture LWK canonico, mas o stream KE o executa **3.415 vezes** (primeiro em
`0x15F3685` = 22.999.685), junto com `0x2DA1341` (3.415).  O bloqueio e
**instrumentacao do consumidor**: o dump por passo do KE imprime GPR (incluindo
`r12` no nosso patch de 16 GPRs), entao uma janela focada em `0x2DA1382` mostra
`R12B` e os usos seguintes; o que falta e o dump dessa janela, nao o dado.
Alternativa LWK: reproduzir o `rearm-d` (30M) que tem a varredura.

**P4 — bytes de `0xE85782`.** Nao esta bloqueado: o qword e
`0x894CD1F749C18949` no load (idx 0) e antes da execucao (idx 374.869.755);
nenhuma DIR64 cobre a janela; o `ror [rax-0x77],0x84` era decodificacao
sobreposta.  SMC rejeitado naquele ponto.

**P5 — interseccao DIR64 x mixers.** Nao esta bloqueado: 500 DIR64 = 493
`.rdata`, 5 `.data`, **1 `.text` em `0x104E`** e **1 `.riot1` em `0x2CC1500`**.
O qword em `0x104E` e `0x140001058`; LWK carrega igual (delta 0) e o KE carrega
`0xFFFFF800019D3058`.  Em `0x2CC1500`: `0x1432C2EF0` vs `0xFFFFF80004C94EF0`.
Como o bloco de 1 KiB copiado de `0x140001000` contem `0x104E`, as entradas do
mixer **nao** sao byte a byte iguais entre LWK e Windows.  Falta apenas
confirmar se a janela deslizante da `.riot1` cobre `0x2CC1500`; a parte
`.text` ja e suficiente para o achado.

### Cuidados para o outro agente

- **Duas maquinas:** o capture canonico de 4,8M e a cadeia `.grfn1`.  Os
  mixers, a copia u16, o corredor `0x2D86D6D` e a varredura `.edata`
  (`0x2DA1382`) tem **0 hits** nele; sao do caminho 30M/KE (`.riot1`).  Nao
  alinhar os dois corredores como o mesmo algoritmo.
- **Terminal:** o stepped de 4,8M termina `steps_captured=4.802.734`,
  `trace_done=0`, `trace_active=1`, `driver_status=0xC0000365`, **sem**
  `TRACE_EVENT_LIMIT`.  Nao e fallback de cap; e mais forte que os runs
  2M/10M/30M que retornam C365 no limite.
- **Callstack:** os ignore-pairs terminados em `RET` escondem retornos; a
  profundidade de frames do collapse nao prova recursao.
- **Back-edge:** saltos para tras podem ser chamadas a helpers; o indice marca
  "falso positivo" para `alloc->memset`, `log->memset` e `ZwWriteFile->log`.
- **G1/G4/G5** sao corpos de dispatch/MBA com estado persistente; chamar de
  "unpacker" ainda exige escrita seguida de execucao (o SMC global continua
  negativo no prefixo dumpado do Kernemul).

## N2 resolvido: `DriverObject->DriverSection` (2026-11-17)

Esta e a causa do primeiro `jmp rax` divergente (`0x165933C`), medida no dump
por passo do Kernemul e validada com uma correcao no harness LWK.

### Cadeia (KE, dump de 900k; LWK, capture canonico)

```text
0x1658A28  mov rcx,[rsp+rcx+0x4A0]     ; rcx = DriverObject
0x1658A38  lea r8,[rcx+r8]             ; r8 = &DriverObject->DriverSection (0x28)
0x16593E1  mov rax,[rsp+0x128]         ; rax = &DriverSection
0x16593E9  mov r8,[rax]                ; r8 = DriverSection
0x16593F7  test r8,r8                  ; ZF = (DriverSection == 0)
0x165940C  sete r14b                   ; r14b = ZF
0x1659448  test r13b,r14b              ; r13b = byte [rsp+0x90] = 1
0x165945C  cmovne rdx,[rsp+0x268]      ; ZF=0 -> rdx = [rsp+0x268]
0x1659465  mov [rsp+0x280],rdx         ; handler escolhido
```

| lado | DriverObject | `[+0x28]` | ZF | `test r13b,r14b` | `rdx` final |
|---|---|---|---:|---:|---|
| KE | `0xFFFFF80004CC4038` | `0xFFFFF80004CC2000` | 0 | 1 | `0x14030046F` (default) |
| LWK antes | `0xFFFF900000002000` | `0x0` | 1 | 0 | `0x140D59863` (`[rsp+0x268]`) |
| LWK depois | `0xFFFF900000002000` | `0xFFFF900000001000` | 0 | 1 | `0x14030046F` |

O Kernemul imprime a identidade no log:
`driver object for target_driver.sys at 0xFFFFF80004CC4038
(section=0xFFFFF80004CC2000, registry path at 0xFFFFF80004CC6000)`.

### Por que o LWK zerava o campo

O harness experimental chama `dispatch_initialize(&driver)` (que faz
`memset`) e define `DriverStart`/`DriverSize`, mas nunca `DriverSection`.  O
runtime ja tinha o caminho correto:

```c
lwk_driver_entry_build_guest_objects("vgk.sys", &objects);
driver.DriverSection   = (PVOID)(uintptr_t)objects.driver_section.guest_va;
driver.DriverExtension = (PVOID)(uintptr_t)objects.driver_extension.guest_va;
```

### Validacao (run de 1,5M, ignore pairs canonicos)

```text
[ENTRY_LOADER_PROFILE] section=0xFFFF900000001000 extension=0xFFFF900000001100
0x165933C jmp rax  ->  0x30046F  ->  0x18695D2   (mesmo caminho do KE)
0xD59863 rejoin    no cursor KE 183.016.569 (+606.060 nativo)
0xAEB247 split #2  permanece; 0xCC63E5 rejoin em 762.747 (indice LWK)
driver_status=0xC0000365  crashed=0  leaks=0
```

### O que falta

O split #2 (`0xD5A7F0`: LWK `0xAEB247` vs KE `0xCC63E5`) **nao** foi explicado
pelo #1.  O estado na saida do estagio ainda difere (secao LDR zerada, pool e
tempo).  O proximo passo e aplicar a mesma cadeia no `0xD5A7F0`: achar o
`cmov`/slot que decide o handler e comparar o campo de ambiente com o KE.

## Loop de nomes de export (`0x7CB18..0x7CC56`) — existe, mas **não executa**

`FACT` (2026-11-18) — o resolver de exports do driver em `.text`
(`0x7C9DC`) contém um laço real sobre `NumberOfNames`:

```text
0x7CB18  laço: lê [rsi] (RVA do nome), strlen, chama 0x7B964, compara com rbp
0x7CC25  cmp edi,[rbx+0x18]      ; NumberOfNames
0x7CC28  jge 0x7CC9D             ; esgotou -> STATUS_PROCEDURE_NOT_FOUND
0x7CC4D  inc edi ; add rsi,4 ; volta
```

`FACT` — **nenhum** stream completo o executa: 0 ocorrências de `0x7CB18`,
`0x7CC2A`, `0x7CC34`, `0x7CC43` e `0x7CC9E` no LWK de 13,4M instruções e no
Kernelmul de 376,9M.  O mesmo vale para o wrapper `0x7C900` e o `mov` de falha.

Portanto ele **não** entra no índice de loops pulados (não é um loop ignorado:
é código não executado neste caminho).  Se um dia aparecer num capture, o par a
considerar é `0x7CC4D -> 0x7CB18` (back-edge), com iterações = `NumberOfNames`
do módulo percorrido.

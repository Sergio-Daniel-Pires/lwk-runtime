# C365 investigation — findings, artifacts, commands

Status: **investigação aberta** (seletor não isolado). Runtime (LWK/RKTRACE/HWBP) é a
autoridade; REA/Ghidra é oráculo estático. Claims em FATO / OBSERVAÇÃO / HIPÓTESE.

> **Correções (v2).** (a) "`.grfn1` roda nativo" está **errado**: `.grfn1` é 98.85% do
> RKTRACE; o que não é traçado é a função do writer. (b) "arquivo de registradores da
> VM" era **inferência não provada**; o índice calculado pode ser hash. (c) "CPUID" era
> sobre **bytes `0F A2`** no driver + o CPUID do **host** (KVM), não uma execução
> observada do guest.

Alvo: `driver_status = 0xC0000365` do `build-opt/test_target_driver_entry_experimental`.

---

## 1. Findings

### 1.1 Terminal e contrato do wrapper (FATO)

- `0xC0000365` = **`STATUS_FAILED_DRIVER_ENTRY`** ("driver failed its initialization
  call"). Terminal limpo: `crashed=0`. Não é caminho de #DB (o `LWK_NO_SINGLE_STEP=1`
  entrega C365 com 0 `#DB`).
- Wrapper de entrada em `0x142CBE13C` (`.riot1`):
  ```
  eax = init();            ; call 0x142cb5e27 -> jmp 0x142d43471 (VM)
  if (eax == 0) return eax;
  if (eax == 0xD4494E49) return eax;   ; sentinela de "sucesso"
  ... VM continuation; jmp rax
  ```
  Ou seja: **`0xD4494E49` é tratado como sucesso**; C365 não é, e segue pela
  continuação da VM até virar o terminal.

### 1.2 Rota de log (FATO, reproduzida)

`\??\C:\Windows\vgkbootstatus.dat` criado (disp=3) → `ZwReadFile len=1` = `0x70`
('p'), conteúdo LWK = `pvpv` (4 bytes).

Sequência de `[SWPRINTF_ARG4]`:
```
vgk
1.18.2-25+20260501.225940 ; Fri May  1 23:00:12 2026
10 ; 105553116266496 ; 17469601961186708069
1                     (E000006B payload)
                      (E000006C payload)
C0000365              (E0000050 payload)
C0000365
```
No dispatch de log: `rdx=0xE0000050, r9=0xC0000365` em `0xFFFFF800107344F0` e
`0xFFFFF800104E4950`.

### 1.3 Cadeia de valor do C365 (FATO, HW write-watch)

```
terminal C365
  <- 0x14061AF15  mov rax,[rsp+0x98]        (frame 81; grava [[rsp+0xc0]])
  <- 0x14061A3DC  mov [rsp+0x98],rsi        ; rsi = [rsp+0x98]*rdx + r15, rdx=0 -> rsi=r15
  <- 0x14061A3C6  imul r15,rdi              ; r15=1 -> r15=rdi ; 0x14061A3BE rdi=[rsp+0x278]
  <- 0x140619EE7  mov [rsp+0x278],r11       ; r11=[rsp+rax+0x480], rax=0x148 (0x140619E4D)
  <- 0x1413F7AE8  mov [[rsp+0x68]],rax      ; rax=[rsp+0x40]*[rsp+0x98]+[rsp+0x1e8]
                                            ; [rsp+0x40]=0 -> rax=[rsp+0x1e8]=C365
  <- 0x1413F5611  mov [rsp+0x1e8],rcx       ; rcx=0xC0000365, r11=0xFFFFFFFF (and no-op)
  <- 0x1413F55F2  mov rcx,[rsp+rcx*1+0x400] ; ecx=(r13d*0xef43cee0)&0xffffffff=0x1E0
                                            ; -> [rsp+0x5E0]=0x6000007FDCD0
  <- 0x1402277FD  mov [rsp+0x220],rax       ; rax = retorno de call 0x140284cca
  <- 0x140284CCA  VM dispatcher (push rbx; sub rsp,0x30; jmp -> call 0x14019e24f; jmp rax)
```
Cada "hop" é uma **cópia** (MBA `a*b+c` degenerando quando um fator é 0) via o
**arquivo de registradores da VM** `[rsp+0x400 + i*8]`, com índice **computado**
(`(r13d * const) & 0xffffffff`). Não há literal `0xC0000365` em `.grfn1`
(0 ocorrências de `65 03 00 c0`).

**Provenance exato de uma ocorrência de C365 (OBSERVAÇÃO, RKTRACE/semantics de
`c365so3`, TID 325933):** a leitura em `0x14024EE10` (idx 25898) obteve
`0xC0000365` de EA `0x6000007FDCD0`. Na mesma captura, o reaching store desse
slot foi `0x1402277FD` (idx 19940), `mov [rsp+0x220],rax`, com `rax=C365`.
Seguindo `rax` nessa ocorrência, a slice dá:

```text
rax=C365 @0x1402277FD
 <- mov rax,[rsp+0x1A0] @0x14024CCD1 (idx 19922)
 <- mov rax,[rsp+0x210] @0x141EED988 (idx 19847)
 <- slot [rsp+0x210] escrito por rcx @0x141EECA1C (idx 18959)
 <- rcx: movabs 0x88E70B8FC609CE39; imul rcx,rbp; imul rcx,rax; add rcx,r8
```

As slices dos operandos continuam em `c365-cause-slot210.explain.txt` e
`c365-op-rcx-{imul-rax,imul-rbp,add-r8}.chain.txt`, sob `/tmp/opencode/`.
**Cuidado com a chamada:** no evento idx 25898, esse C365 é o `rax` **antes** de
`call 0x14005ADF0`; o call retorna `0x55AD5D54CB80`, e o store seguinte em
`0x14024EE1D` grava esse ponteiro. Portanto essa ocorrência prova provenance
para o valor C365 no argumento/pre-call `rax`, mas não prova sozinha que seja o
mesmo dynamic write-watch hit que propagou o C365 terminal. É necessário manter
o alinhamento por ocorrência/índice ao ligar esta slice à cadeia terminal.

### 1.4 Nenhuma API de kernel falha (FATO)

8 stubs únicos chamados:
`RtlPcToFileHeader, IoCreateFileEx, ZwClose, ZwWriteFile, ZwFlushBuffersFile,
KeRegisterBugCheckReasonCallback, ZwReadFile, KeDeregisterBugCheckReasonCallback`.
Não são chamados `BCrypt*`, `PsCreateSystemThread`, `ObReferenceObjectByHandle`,
`ZwOpenKey/ZwQueryValueKey`, `ZwOpenDirectoryObject/ZwQueryDirectoryObject`. A falha
**não** é uma API stub retornando erro.

### 1.5 Causalidade negativa (FATO)

Conteúdo do bootstatus → sempre C365:
`pvpv` (default), `70`, `70767076`, `7076707600000000`, e 64 bytes de `pvpv`+zeros.
`IoCreateFileEx ...\Riot Vanguard\Logs\` retorna **SUCCESS** no LWK vs `0xC000003A`
no Windows (divergência ambiental concreta, mas não seletor). `SystemTime`/file stubs
já descartados no histórico `archive/proxy-2026-11-03.md` §1.

### 1.6 C365 não é o codebook D449 (FATO)

`status = 0x5949B3F7 * (0x7BFFFEAF | seed5)` (codebook de 32 estados; D449 ↔
selector5=0x0D) **não contém** `0xC0000365`. O terminal da imagem usa outro
caminho/codificador que o do mock.

### 1.7 Gaps ambientais (OBSERVAÇÃO / HIPÓTESE)

- **CPUID não virtualizado (OBSERVAÇÃO)**: o harness não intercepta `cpuid` e
  `lwk_cpuid()` nunca é chamado; o guest executa `cpuid` nativo. O host é **KVM**
  (`hypervisor` bit=1; `CPUID.0x40000000` = `KVMKVMKVM`; vendor `AuthenticAMD`).
- **Campo de versão logado (OBSERVAÇÃO)**: `0xF2707E6D00004A65` tem a metade baixa
  correta (`0x4A65` = 19045 = `NtBuildNumber`), mas a alta é lixo em vez de
  `NtProductType=1` do modelo KUSER. Candidato a gap de modelagem.

---

## 2. Por que a análise semi-automática só chegou até aqui

O sistema (`auto_provenance.py` + `trace_provenance.py` + `region_equivalence.py`)
foi projetado para resolver um valor **dentro de uma região capturada**, via
`semantic_events.jsonl` (Triton) + `trace_provenance --explain-reg/--explain-slot`.
As primitivas são:

| primitiva | requisito | aplica ao C365? |
|---|---|---|
| `allow` (TF-in-região) | `start:exit` válidos | **desnecessário** — o write-watch não precisa de região; o exception directory do PE do PE ofuscado não serve |
| `trace_provenance` | `semantic_events.jsonl` da região | **parcial** — `.grfn1` É traçado, mas a função do writer não |
| `hwwrite` (write-watch) | EA de um **slot de memória** | **parcial** — só 1 hop por run; não vê registradores |
| `execprobe` | endereço executado | **parcial** — dump pontual, sem cadeia |

Consequência: o valor C365 é produzido/propagado pela VM em `.grfn1`.

> **CORREÇÃO (importante).** A afirmação anterior de que "`.grfn1` roda nativo / não
> entra no RKTRACE" está **errada**. Medição no capture atual
> (`/tmp/opencode/c365-cpuid.rktrace`, 4.213.055 registros):
> `.grfn1` = **98.85%**, `.riot1` = 1.0%, `.text` = 0.09%, `.stub0` = 0.06%.
> O RKTRACE **cobre `.grfn1`**. O que **não** entra é a **função específica do writer**
> (`0x14061A3DC`, região `< 0x14061AD30`): 0 registros, enquanto o read `0x14061AF15`
> (≥ `0x14061AD30`) tem 1. Há um corte em ~`0x14061AD30` (entry do frame 81 =
> `0x14061AD3B`); a região do writer roda com **TF desligado** (o `hwwrite`, sendo
> watchpoint de hardware, captura o store mesmo sem TF). **Por que aquela função roda
> sem TF, ainda não isolado** — é o pré-requisito que falta para a semântica do site.

Sobrou o `hwwrite`, que:
1. resolve **um** slot de memória por execução (~4.2M passos / ~5 min, single-step);
2. **não observa registradores** (x86 tem 4 slots de endereço, sem watch de registrador);
3. e o "slot" aqui é um array de stack acessado por **índice computado**
   (`[rsp + (r13d*0xef43cee0) + 0x400]`). **Ressalva**: eu chamei isso de "arquivo de
   registradores da VM" por inferência; o multiplicador `0xef43cee0` **não** gera
   índices pequenos em geral (só o `r13d=0xE3A49929` observado caiu em `0x1E0`), então
   ou é um **hash** (e assistir slot é inútil) ou eu li a instrução errado por causa da
   obfuscação. Não confirmado.

**Resposta direta (corrigida)**: a ferramenta está certa. O "bloqueio" era **meu
pré-requisito inventado** (exigir região/semântica do site). O **write-watch** resolve o
writer **sem região e sem TF**. O único limite *real* é que o x86 não observa
registrador (só slot de memória) e o índice do slot pode ser calculado/hashed. O
`auto_provenance.py` consegue dirigir `hwwrite`, mas cada hop é um run caro.

### 2.1 Por que não achamos os inputs e quem escreve de fato

- A **função do writer não é traçada** (TF off ali) → a semântica/provenance não vê o
  site. **Não é bloqueio**: o write-watch (hardware) captura o store mesmo sem TF. Não
  perseguir "TF-off" nem região.
- O writer de cada hop é **outra cópia**; o índice do "slot" é calculado e pode ser
  hashed → não há aresta de dado estável para seguir.
- o exception directory do PE (Exception Directory do PE) **não cobre** `0x61A3DC`/`0x61AF15`/`0x619EE7`
  → **irrelevante**: não usar metadados de PE obfuscado como guia.
- O valor é de 32 bits em slots de 64 bits, então o store capturado é o último antes da
  leitura, não a origem.
- Custo: cada hop = 1 run completo de ~4.2M passos single-step (~5 min) → poucos hops.

---

### 2.2 Desvio meu (allow-pairs) — funciona, mas era desnecessário

> **Isto foi um desvio, não o método.** O **HWBP write-watch** (ferramenta canônica)
> observa a escrita **sem região, sem path, sem TF** — nunca foi preciso uma região.
> Eu é que introduzi esse pré-requisito. Ver §7.1 (assumptions erradas) e §8.
> Registro abaixo só porque foi executado e o resultado é válido.

Não depender de metadados do PE (o exception directory do PE foi beco sem saída). Se algum dia uma região
for realmente necessária, `start:exit` deve vir do **fluxo**, não do PE.

- `LWK_TRACE_ALLOW_PAIRS=0x14061A3DC:0x14061A3E4` (só o writer) →
  `[ALLOW_ENTRY] ... tf_after=1`, `[ALLOW_EXIT] ... tf_after=0`, e o RKTRACE tem
  **1 record exatamente no writer** (`0x14061A3DC`). **O writer É capturável**; o
  "TF desligado" era irrelevante (o start HWBP liga o TF).
- Região do fluxo `0x140619E4D:0x14061A3E4` → **297 instruções** (reta, 1 visita),
  RKTRACE com os 4 RIPs-chave (`0x140619E4D`, `0x140619EE7`, `0x14061A3C6`,
  `0x14061A3DC`).
- Pipeline completo: `triton_trace_semantics.py` → `semantic_events.jsonl`;
  `trace_provenance.py --at-rip 0x14061A3DC --explain-reg r15`:
  ```
  #11 IMUL rip=0x14061A3C6  r15 <- imul r15, rdi
    #10 MOV  rip=0x14061A3BE  rdi <- [rsp+0x278]
      #8 MEM_READ 0x6000007FD8E8
        #6 MOV  rip=0x140619E4D  r11 <- [rsp+rax+0x480]
          #3 EXTERNAL_MEM_INPUT 0x6000007FDC38   <- escrito ANTES da região
  ```
  → o pipeline semi-auto **funciona** (útil para registradores, que o write-watch não
  observa). **Mas não era o caminho**: o write-watch resolve o mesmo sem região.

Writers observados (via `hwwrite`, 1 por run):
```
[rsp+0x278]  0x6000007FD8E8 <- 0x140619EE7 (rsp=0x6000007FD670)   (na região)
VM slot      0x6000007FDC38 <- 0x1413F7AEB (rsp=0x6000007FD6F0)   step=3586739
[rsp+0x1e8]  0x6000007FD8D8 <- 0x1413F5619 (rsp=0x6000007FD6F0)   step=3586739
VM slot      0x6000007FDCD0 <- 0x140227805 (rsp=0x6000007FDAB0)   step=3586739
```
Os três writers de slot da VM estão **no mesmo step (3586739)** → é aí que o valor
entra no "registrador da VM". O valor só é *lido* depois (`0x140619E4D`, ~step 4.17M).

Expansão para o writer do slot (`0x1413F55F2:0x1413F7B10`): o write `0x1413F7AE8`
**é capturado** (1 record), mas o exit `0x1413F7B10` **não é atingido** (626.977
records, 223 páginas) — a região contém o loop do dispatcher da VM. Precisa de um
exit melhor (o `ret` real da função) ou capturar só a janela do write.

### 2.3 Ferramenta corrigida — hop automático (patch 09)

O bloqueio de §2 era um **bug do orquestrador**, não do alvo. Corrigido em
`lwk-tools/auto_provenance.py`:

- **Bug**: `resolve_hwwrite` chamava `classify_writer(ins=None, kind="mem")` → **sempre
  `IN_FRAME`** (falso sucesso) e parava no 1º hop. Agora ausência de decode é
  `UNRESOLVED_DECODE` (**nunca** `IN_FRAME`), com teste de regressão.
- **Decoder existente**: `decode_writer_at()` usa **Capstone** (5.0.7), com fallback
  **Triton** (já dependência do repo). Decodifica a instrução que **termina** em
  `post_rip` a partir dos 32 bytes de `[HWWRITE_CODE]` (memória viva = bytes executados).
- **Decoder ≠ classificador**: `classify_access()` → `STORE_FROM_REG`, `STORE_IMM`,
  `LOAD_FROM_MEM`, `MEM_COPY`, `RMW`, `POP_RET`, `PUSH`, `CALL`, `LEA`, `IN_FRAME`,
  `UNKNOWN`, `UNRESOLVED_DECODE`.
- **Hop**: `STORE_FROM_REG` enfileira o registrador-fonte (`allow` + `trace_provenance`);
  `STACK_LOAD` enfileira um `hwwrite` **relativo** do slot (design §6.3).
- **`RegionResolver`**: descoberta automática do `start` da região — `--region` explícito →
  **cache de região validada** (`proven_regions.json`). Cada candidato é hipótese:
  `resolve_allow` itera e só aceita com **confirmação dinâmica** (`[ALLOW_ENTRY]` + writer na
  região); o válido vai para o cache. **Sem heurística de seção/metadado** — a seção não
  importa e metadado de PE obfuscado não é guia.
- **Âncora de execução (harness)**: `LWK_HWWRITE_ANCHOR_RIP` arma um **HWBP de execução
  nativo**; no hit, o handler captura `RSP`, calcula `ea = rsp + off` e instala o
  **HWBP_WRITE** (`[HWWRITE_ANCHOR_ARM]`/`[HWWRITE_ANCHOR]`), **sem TF**. Resolve o hop de
  slot (o trap de TF em `at_rip` não arma na região com TF off).
- **Diferenciador temporal/valor**: `LWK_HWWRITE_CONSUMER_RIP` arma uma **âncora de execução no
  consumidor**; no hit loga `[HWWRITE_CONSUMER] value=<lido> hits=<n>`; o tool escolhe a
  escrita que **alcança** a leitura (última com `hit <= n`, valor confere) — `DIFFERENTIATE`.
- **Guard rails**: `--max-hops`, `--max-branch`, `NO_PROGRESS`, `SELF_WATCH`, `FAN_OUT`,
  `VALUE_MISMATCH`, `RMW_UNSUPPORTED`, `UNSUPPORTED_ACCESS`, `UNRESOLVED_DECODE`,
  `REGION_NOT_ENTERED`, `HARNESS_INPUT`, `ANCHOR_NOT_ENTERED`, `WATCH_NOT_ARMED`,
  `WATCH_ARMED_NO_HITS`, `WRITER_BEFORE_ANCHOR`. **Não** usar `HW_BREAKPOINT_R` isolado
  (Linux/x86 só aceita W, X, R|W).
- **hwwrite nativo** por padrão (watch HWBP dispara com TF off): ~2 s/run em vez de ~5 min.

**FATO (cadeia automática end-to-end)**: sem `--region` e sem single-step global, o driver
vai do terminal até uma função nova: `mov [rsp+0x98],rsi` (STORE_FROM_REG) → `rsi`:
`add rsi,r15` → `imul rsi,rdx` → `mov rsi,[rsp+0x98]` (STACK_LOAD) → hop de slot ancorado →
`mov [rsp+0x98],rdi` → `rdi`: `mov rdi,[rsp+rcx+0x480]` (slot da VM, computado) → watch no
slot com **âncora do consumidor** → `mov [rsp+0x208],rax` @`0x14024EE25`. Resultado:
**`PARTIAL edges=7 gaps=1`** (para em `rax`, um **writer novo sem região conhecida**).

**Diferenciador temporal + valor (âncora do consumidor)**: o slot `0x6000007FDCB8` tem
**35–200 writers** por run (sem filtro); o filtro por valor estreita para ~2, e a **âncora de
execução no consumidor** (`LWK_HWWRITE_CONSUMER_RIP`) registra o **valor lido** e o **nº de
escritas** até a leitura, então o tool escolhe a escrita que **alcança** a leitura:
```
DIFFERENTIATE consumer value=0x5634D677FB60 hits=159 -> reaching hit=159 writer=0x14024EE25 (match=True)
```
O `rsp` é **estável** entre runs (`0x6000007FD670` nas 5 runs medidas); o que muda é o
**valor** (ponteiro de heap/host, ASLR) — por isso o diferenciador tem de ser *da mesma run*.

**Próximo passo da cadeia:** resolver a definição de `rax` no writer `0x14024EE25`;
não é necessário encontrar uma nova região antes de reconhecer o hit do writer. A
associação RIP → frame deve usar os intervalos/resultados de frame existentes.

**Correção de leitura do estado (FATO):** o agente anterior parou em `0x14024EE25`
porque tratou `STORE_FROM_REG` como se a continuação exigisse descobrir uma nova região
para `rax`. O writer foi encontrado pela escrita no slot observado; a instrução é
`mov [rsp+0x208],rax`. Seu destino é calculável a partir do `rsp` registrado no hit
(`0x6000007FDAB0 + 0x208 = 0x6000007FDCB8`), isto é, o mesmo slot cuja escrita foi
selecionada pelo diferenciador do consumidor. Isso **não** revela de onde veio o valor
de `rax`: para seguir a origem é necessário resolver a definição de `rax` no writer
(proveniência de registrador ou observação equivalente). A tentativa anterior de
buscar uma região/âncora antes de fazer esse cruzamento foi um desvio; não prova que
o RIP esteja fora dos frames conhecidos.

**Validação do guard de semantics (FATO, 2026-10-12):** a cadeia anterior já havia
chamado `trace_provenance --at-rip 0x14024EE25 --explain-reg rax`, mas reutilizou
`semantic_events.jsonl` de `0x140619E4D:0x14061A3EC`, que não cobre o RIP. O cache
local também associava incorretamente `0x14024EE25` àquela região. `auto_provenance`
agora valida o intervalo `[start, exit)` e a presença do RIP no JSONL antes de usar
semantics em cache; a leitura do JSONL é streaming.

**Regiões de frame vindas do Deep Search (FATO, 2026-10-12):** `auto_provenance`
agora aceita `--deep-tree <tree.json>` e deriva candidatos de `allow` dos frames
cujo intervalo dirigido `[entry, return)` contém o RIP-alvo (fonte `DEEP`,
ordenada pelo menor span). Isso substitui a pipeline pesada
(`RKTRACE completo -> semantics completo -> provenance`) por provenance **na
granularidade do frame**: captura só a região do frame, reduz a semantics e roda
`trace_provenance`. `load_deep_frames`/`deep_region_candidates` estão cobertos
por 39 testes e pelo `--self-test` (16 grupos).

**Step-over de calls (FATO, 2026-10-12):** novo modo opt-in
`LWK_TRACE_ALLOW_STEP_OVER=1` no harness. Dentro de uma região `allow`, ele
single-steppa **só as instruções do próprio frame** e roda os callees nativos:
ao ver um `call` retirado, lê o endereço de retorno de `[rsp]`, arma um HWBP de
execução nele (`TRACE_ALLOW_RETURN_SIGNAL = SIGRTMIN+12`), limpa TF, e religa TF
no retorno. O default (sem o env) é idêntico ao anterior. Custo: **1 HWBP extra**
enquanto um callee roda — contabilizado no `BreakpointBudget` do
`auto_provenance` (`allow_step_over`, além de `allow_exec`).

Efeito (FATO, `/tmp/opencode/c365-stepover.log` e `/tmp/opencode/stepover44.log`):

| candidato (entry) | passos antes | passos com step-over |
|---|---:|---:|
| `sid=253` `0x140171CF4` | 2.000.004 | 35 |
| `sid=119` `0x14008E9E8` | 3.790.420 | 366.312 |
| `sid=44` `0x14005B354` | 2M+ | 200 |

**Frame correto e cadeia (FATO):** o frame que contém `0x14024EE25` é o
`sid=202` (`entry=0x14005ADF0`, `return=0x140278429`). Com step-over, sua captura
(36.144 passos) **contém** o RIP e a provenance fecha dois elos reais:

```text
rax @0x14024EE25 <- call 0x14005adf0   (writer 0x14024EE18)   [CALL]
[rsp+0x220]      <- r9                 (writer 0x1413F6A2A)   [STORE_FROM_REG]
```

Isto confirma a hipótese anterior: `rax` no store é o retorno do `call` em
`0x14024EE18`. A região `[0x14005ADF0, 0x140278429)` funciona porque, após o
frame 202 retornar, o single-step continua no **caller** (`0x14024EE1D ...`) até
`RIP == return`, capturando também `0x14024EE25`.

Cadeia completa registrada (`/tmp/opencode/c365-stepover/c365-so.chain.json`):

```text
rax @0x14024EE25 <- call 0x14005adf0      (writer 0x14024EE18)  [CALL]
rax @0x14024EE18 <- mov rax, [rsp+0x220]  (writer 0x14024EE10)  [STACK_LOAD]
[rsp+0x220]      <- r9                    (writer 0x1413F6A22)  [STORE_FROM_REG]
r9 @0x1413F6A22  = UNRESOLVED (gap)
```

**Caveat (FATO):** o elo `0x14024EE10` explica o `rax` de **entrada** do call
(argumento), não o valor armazenado — o armazenado é o **retorno** do call. O
`trace_provenance --on-ambiguous last` continua pela definição anterior de `rax`.
Então "rax = r9" vale para o `rax` argumento, não para o valor final do store.

**`r9` é MBA, não call (FATO, 2026-10-12):** o writer `0x1413F6A22` é
`mov [rsp+0x328], r9` e os bytes imediatamente anteriores (`[HWWRITE_CODE]`,
`code=...4c898c2428030000...`) decodificam para:

```asm
0x1413f6a1c  not r9
0x1413f6a1f  and r9, r8
0x1413f6a22  mov qword ptr [rsp + 0x328], r9   ; writer (post-rip 0x1413F6A2A)
```

Ou seja, o `r9` armazenado é **computado por MBA** (`~r9 & r8`), não retorno de
call. É exatamente o caso "provenance para resolver MBA" — o alvo do
frame-provenance.

**Bug do índice `.idx64` (FATO, 2026-10-12):** o hop de `r9` retornava
`trace_provenance rc=1`. Causa: a região foi recapturada com o **mesmo `start` e
`exit` diferente**, reusando o mesmo diretório de captura (o `tag` só usava o
`start`), então o índice lateral `semantic_events.jsonl.idx64` ficava **stale**
e o `trace_provenance` lia offsets errados (`JSONDecodeError`). Com o índice
removido, `--at-rip 0x1413F6A22 --explain-reg r9` resolve normalmente.
Corrigido em `auto_provenance.py`: o `tag` agora inclui os **dois** endpoints e
os `*.idx64` são apagados quando a semantics é (re)gerada. Teste:
`test_recapture_drops_stale_index_sidecars`.

**Cadeia resolvida (FATO):** com a correção, o run `c365so3`
(`/tmp/opencode/c365-so3/c365so3.chain.json`, `--max-depth 24 --max-hops 40`)
fechou **25 elos** saindo de `rax @0x14024EE25` por toda a cadeia MBA do `r9`
(`0x1413F6A22 -> ... -> 0x1413F6353`), terminando em `imul rax, rdi` no limite
de `--max-depth`. O gap final é **limite de profundidade**, não um writer
desconhecido.

**Por que `0x1413F6A2A` não aparece no Deep Search depth 86 (OBSERVAÇÃO):**

- `0x1413F6A2A` está em `.grfn1` (`0x14011c000-0x142c28a00`), a mesma seção de
  `0x14024EE25`.
- 0 ocorrências de `0x1413F6A2A` no log `/tmp/opencode/deep-d1000.log`; **nenhum**
  frame tem `entry`/`callsite`/`return` em `0x1413F6xxxx`.
- A árvore cobre `.grfn1` (176 frames no bucket `0x141000000`), mas só 2 frames em
  `0x141300000-0x141400000` (ambos perto de `0x1413A...`, depth 84).
- A busca terminou `done=0`, `sp=87`, `max_depth=86`, `returned=442/529` — o guest
  terminou com a pilha 87 funda; a fronteira ficou aberta.

**`STEP_DEPTH=500` não muda nada (FATO, 2026-10-12):** rodando de novo com
`LWK_DEEPSEARCH_STEP_DEPTH=500` (e `DF_MAX_DEPTH` elevado de 96 para 512 em
`tests/test_target_driver_entry_experimental.c`) o resultado é **idêntico**:
`nodes=529 max_depth=86 returned=442 steps_stepped=4204707 done=0`, mesmo
`state_hash=0x754F96993B506112`; 0 ocorrências de `0x1413F6xxxx`
(`/tmp/opencode/deep-d500.log`). Como a pilha real do guest tem 86 de
profundidade, `STEP_DEPTH` (500 ou 1000) não altera a árvore.

**Reprodução (FATO, 2026-10-14):** `LWK_DEEPSEARCH_STEP_DEPTH=1000` re-executado
do zero com o binário atual. Resultado **idêntico** ao acima, campo a campo:

```text
[DEEP_SUMMARY] nodes=529 max_depth=86 returned=442 elided=0 guardrail=0
steps_stepped=4204707 loops_counted=0 loop_iterations_total=0
wall_ms=297538 trace_records=0 events_lost=0 unexpected=0 done=0 sp=87
[DEEP_FIDELITY] status=0xC0000365 terminal_rip=0xFFFFF80010C2FE60
rax=0x00000000BD18D21C rsp=0x00006000007FD7F8 guest_rflags=0x0000000000000206
state_hash=0x754F96993B506112
search_status=INCOMPLETE reasons=done_flag_not_set,nonreturned_frames
static_frames=529 max_depth=86 loops=0 unreturned=87
```

Mesma árvore: `nodes=529`, `max_depth=86`, `returned=442/529`, `sp=87`,
`state_hash=0x754F96993B506112`. Artefatos: `/tmp/opencode/deep-d1000.log`,
`/tmp/opencode/deep-d1000/{tree.json,report.txt}` (exit=1 por `search_status=
INCOMPLETE`, como documentado no §13 da SOP).

**Correção da conclusão anterior:** a ausência de `0x1413F6A2A` nos campos
`entry`/`callsite`/`return` **não demonstra que a instrução não foi executada**.
Deep Search é um **rastreador de chamadas**, não um mapa de cobertura de RIPs nem
uma ferramenta de provenance de registradores. No caminho `STEP`,
`deep_search_on_retired()` abre um nó somente quando `df_classify()` retorna
`DF_XFER_CALL` (`tests/test_target_driver_entry_experimental.c`, perto das linhas
7612–7616); JMPs diretos/indiretos não abrem nós. `[DEEP_NODE]` registra os
limites/counters do frame, não os RIPs executados. Portanto `grep` sem hits e
`entry/return` sem sobreposição são insuficientes para concluir que o site foi
perdido pelo run.

O `STEP_DEPTH=500` reproduziu a mesma **árvore de chamadas** do run anterior; isso
não prova presença nem ausência do RIP `0x1413F6A22` durante a execução. Os
artefatos confirmam separadamente que `allow+step-over` capturou esse RIP e que a
provenance nessa semantics encontrou o reaching writer `and r9,r8` em
`0x1413F6A1F`. O run `c365so3` continuou a cadeia, mas terminou no limite
configurado (`--max-depth 24`) em `0x1413F6353`; a origem final ainda não está
estabelecida. **Por que o Deep Search não apresenta um nó específico para o site
não é uma falha demonstrada:** essa saída não representa nós por instrução.

Próximo passo correto para perguntar se o RIP foi executado no run Deep Search:
usar instrumentação de execução focalizada (p.ex. probe/registro de RIP no mesmo
run), não inferir cobertura pela árvore. Para a origem de `r9`, continuar a
provenance a partir do limite observado, distinguindo reaching-writer chains de
uma origem/raiz comprovada.

**Correção (FATO, 2026-10-12):** `entry`/`return` do Deep Search **não** são o
range de código do frame — são o RIP de entrada e o RIP de retorno. Exemplo: o
frame `sid=253` tem `entry=0x140171CF4`, `stepped=6`, e já chama o filho `254` em
`callsite=0x140171D44`; o `return=0x14025AEF3` está no **caller**. Logo
`entry <= RIP < return` é uma **sobreposição de endereços**, não prova de que o
frame executa o RIP. Os 5 frames que "contêm" `0x14024EE25` são coincidência de
faixa (todos na mesma linhagem, `44<98<119<202<253`).

Além disso, `LWK_TRACE_ALLOW_PAIRS=START:EXIT` single-steppa **tudo** de START até
`RIP == EXIT`, **incluindo callees** (não é "só o frame"). Evidência da execução
focada (`/tmp/opencode/c365-deep-rax3.log`): candidato `253`
(`0x140171CF4`) → 2.000.004 passos e `TARGET_NOT_IN_SEMANTICS`; candidato `119`
(`0x14008E9E8`) → 3.790.420 passos e `TRACE_BOUNDARY` (semantics rc=1). O
resultado é que a seleção por faixa `[entry,return)` é **fraca**; o frame que
realmente executa o RIP precisa de sinal de runtime (cadeia de chamadas no RIP,
p.ex. exec-probe com RSP/retornos), não do intervalo `entry..return`.

39/39 testes passam em `lwk-tools/tests/test_auto_provenance.py`. Execução focada
após a mudança, com `--ea 0x6000007FD708 --value 0xC0000365`, gravada em
`/tmp/opencode/c365-auto-v2`: chegou ao writer `0x14024EE25` (`edges=7`) e rejeitou
a região antiga com `UNCAPTURED_WRITER`, terminando `PARTIAL`. Isso elimina a falsa
consulta, mas **a origem real de `rax` continua desconhecida**: ainda precisamos
fornecer/descobrir uma região dinâmica que contenha e capture esse RIP. Não usar o
cache antigo nem o frame 81 como substituto.

**Teste de associação RIP → frame/seção (resultados existentes; Deep Search não foi
reexecutada):** cruzamento feito com `docs/frame_topology.md` e
`out/2mi-artifacts/callstack/frame4-skip-10m.frames.csv`.

| RIP testado | Frame(s) | Seção | Base do mapeamento |
|---|---:|---|---|
| `0x14061AD3B` | 81 | `.grfn1` | Entry do handler C365; o frame contém a leitura `0x14061AF15`. |
| `0x14011CA6B` | 44 | `.grfn1` | Entry do frame que contém o store MBA `0x1419B60D3`. |
| `0x1400DF0CF` | 27, 60, 67, 74 | `.stub0` | Mesmo site de log, observado em quatro frames/ocorrências. |

Esse teste demonstra o cruzamento para RIPs cobertos pelo mapa. **Não atribuir ainda**
frames aos writers `0x140619EE7`, `0x141D5B64B` e `0x14024EE25`: eles não aparecem como
eventos na captura CSV citada. A associação exige localizar esses RIPs nos resultados
de execução/frame já existentes, não comparar numericamente endereços de código com
índices temporais.

**Observações**: o resolver só aceita candidato com **confirmação dinâmica**; a fonte confiável
é o cache de região validada. `entered=0` = **`REGION_NOT_ENTERED` com motivo indeterminado**
(não prova mid-instruction). Probe nativo: só `0x14061A3DC` (writer) e `0x140619E4D` (block
entry, `writer − 0x58F`) dispararam.

## 3. Por que a hipótese do hypervisor é fraca

1. **CPUID não foi observado executando**: 0 opcodes `0F A2` em 4.21M registros
   single-step (`.riot1` é single-stepped) e 6 sites `.grfn1` testados por exec-probe
   **não dispararam**. Os 248 `0F A2` em `.grfn1` são provavelmente **dados**
   (obfuscação), não `cpuid` executado.
2. **Gap ≠ causa**: o fato de o LWK não virtualizar CPUID é real, mas não há evidência
   de que o driver leia CPUID neste caminho.
3. O terminal é um `STATUS_FAILED_DRIVER_ENTRY` **específico**, sem erro de API e sem
   relação observável com CPUID.
4. Qualquer host KVM expõe o bit de hypervisor; isso por si não explica um branch.

Conclusão: **CPUID leak = gap ambiental confirmado; CPUID-como-seletor = hipótese não
confirmada, com evidência contrária.**

---

## 4. Artefatos gerados

Logs (em `/tmp/opencode/`):
```
c365-nostep-dump.log      no-step + LWK_DUMP_SWPRINTF=1 (rota E000*, SWPRINTF_ARG4)
c365-filediag.log         no-step + LWK_FILE_STUB_DIAG=1 (file ops, bootstatus)
c365-stubnames.log        no-step + [STUB_CALL_NAMES] (8 stubs unicos)
c365-mock.log             A/B mock/synthetic (crashed=1, C0000005)
c365-cpuid.log            single-step cap 1.2M + [CPUID_EXEC]
c365-cpuid-full.log       single-step full (4.21M) + [CPUID_EXEC] + RKTRACE
c365-cpuid.rktrace        RKTRACE full (149 MB, 3.7M rec, 0 cpuid)
c365-probe.log            exec-probe r15 antes/depois do bloco do writer
c365-probe2.log           exec-probe rax/r11 no load do VM reg
c365-mba.log              exec-probe + dump de slots do MBA
c365-hop.log              exec-probe rcx/r11 no and
c365-slot278.log          hwwrite [rsp+0x278]
c365-vmreg41.log          hwwrite VM reg (rax=0x148)
c365-slot1e8.log          hwwrite [rsp+0x1e8]
c365-vm60.log             hwwrite VM reg 60
c365-cpuidprobe.log       exec-probe nos sites 0F A2
```
Artefatos de análise (em `out/`):
```
out/auto/c365.{chain.json,chain.md,progress.jsonl}
out/auto/c365-read-slot98.{explain.txt,summary.txt,frontier.json}
out/auto/c365-read-reg-r15.{chain.txt,explain.txt,summary.txt}
out/auto/c365_142cbca3c.{rktrace,sem/semantic_events.jsonl,capture_env.json}
out/auto/cbca3c.{chain.json,chain.md,progress.jsonl}
out/auto/cbca3c_142cbca71.prov.{chain.txt,explain.txt}
out/auto/cbca3c_142cbca3c.{rktrace,sem/}
```
Rascunhos: `/tmp/opencode/cpuid.c`, `/tmp/opencode/nt-exports.txt`.

Harness: diagnósticos aditivos adicionados (`[STUB_CALL_NAMES]`, `[CPUID_EXEC]`,
`LWK_EXEC_PROBE_DUMP_RSP`) — ver §6.

---

## 5. Comandos executados

Build:
```bash
cmake --build build --target test_target_driver_entry_experimental -j"$(nproc)"
```

Runs base:
```bash
# no-step + dump de logs do driver
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_NO_SINGLE_STEP=1 LWK_DUMP_SWPRINTF=1 \
  ./build-opt/test_target_driver_entry_experimental

# file ops + bootstatus
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_NO_SINGLE_STEP=1 LWK_FILE_STUB_DIAG=1 \
  ./build-opt/test_target_driver_entry_experimental

# mutações do bootstatus
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_NO_SINGLE_STEP=1 LWK_BOOTSTATUS_HEX=<hex> \
  ./build-opt/test_target_driver_entry_experimental

# A/B mock/synthetic
GS_VARIANT=windows_minimal LWK_MOCK_NTOSKRNL=1 LWK_NT_MODE=synthetic \
  LWK_NO_SINGLE_STEP=1 ./build-opt/test_target_driver_entry_experimental
```

Single-step + CPUID log + RKTRACE:
```bash
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_RKTRACE=/tmp/opencode/c365-cpuid.rktrace \
  ./build-opt/test_target_driver_entry_experimental
```

Exec-probe (com dump de slots):
```bash
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_NO_SINGLE_STEP=1 \
  LWK_EXEC_PROBE_RIP=0x1413F7AE8 \
  LWK_EXEC_PROBE_DUMP_RSP=0x40,0x98,0x68,0x1e8,0xa8,0xa0 \
  ./build-opt/test_target_driver_entry_experimental
```

HW write-watch (1 hop por run):
```bash
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
  LWK_HWWRITE_EA=0x6000007FD8D8 LWK_HWWRITE_VALUE=0xC0000365 \
  ./build-opt/test_target_driver_entry_experimental
```

Estático:
```bash
objdump -d -M intel --start-address=0x140619EA0 --stop-address=0x140619F30 \
  data/drivers/target_driver.sys
objdump -d -M intel --start-address=0x142CBE13C --stop-address=0x142CBE1C0 \
  data/drivers/target_driver.sys
```
(PE parsing em Python para o exception directory do PE, seções e busca de imediatos/`0F A2`.)

Ferramentas:
```bash
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/auto_provenance.py \
  --rip 0x142CBCA71 --reg rax --region 0x142CBCA3C:0x142CBCA73 \
  --inv-id cbca3c --out-dir out/auto --allow-max 2000 --trace-max-steps 5000
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/region_equivalence.py \
  --a /tmp/opencode/allow-exit3.rktrace --region 0x142CBCA3C:0x142CBCA73 \
  --probe-log /tmp/opencode/native-probe.log
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/trace_provenance.py \
  out/2mi-artifacts/semantics/frame4-skip-10m-c365-origin-window/semantic_events.jsonl \
  --at-rip 0x14061AF15 --explain-slot 98 --out-prefix out/auto/c365-read-slot98
```

Host CPUID:
```bash
grep -m1 -o hypervisor /proc/cpuinfo ; systemd-detect-virt
gcc -o /tmp/opencode/cpuid /tmp/opencode/cpuid.c && /tmp/opencode/cpuid
```

---

## 6. Diagnósticos de harness adicionados (aditivos)

- `[STUB_CALL_NAMES]` — `runtime_trace_stub_name_at()` em `src/nt/runtime_trace.c` +
  loop no sumário do harness. Lista os stubs únicos chamados.
- `[CPUID_EXEC]` — no `trap_handler`, quando `g_prev_rip` aponta para `0F A2`,
  loga `leaf/sub -> eax/ebx/ecx/edx` (só dispara em `.riot1`, que é single-stepped).
- `LWK_EXEC_PROBE_DUMP_RSP=off1,off2,...` — dump de slots `[rsp+off]` no exec-probe.

Todos opt-in; o default permanece inalterado (não-regressão: C365, `crashed=0`).

---

## 7. Assumptions — certas e erradas

### 7.1 Erradas (minhas)

1. **"`.grfn1` roda nativo / não entra no RKTRACE"** — ERRADA. `.grfn1` é **98,85%
   do RKTRACE** (4.164.607 de 4.213.055). O não traçado era só a função do writer,
   não a seção.
2. **"o writer precisa de uma região capturável (`allow-pairs`) para ser analisado"**
   — ERRADA. O **HWBP write-watch** observa a escrita **sem região, sem path, sem
   TF**; foi assim que o writer `0x14061A3DC` foi achado (com TF desligado). Eu
   **inventei** um requisito que a ferramenta não tem — foi o desvio que me travou.
3. **"o exception directory do PE do PE dá as fronteiras de função"** — ERRADA/inútil. O PE é ofuscado;
   o exception directory do PE não cobre os sites (`.grfn1`). **Não usar metadados do PE como guia.**
4. **"hipótese do hypervisor / CPUID"** — FRACA. `0F A2` são **bytes** (provavelmente
   dados), **0 execuções** observadas; `lwk_cpuid` **nunca é chamado**.
5. **"arquivo de registradores da VM em `[rsp+0x400+i*8]`"** — **inferência não
   provada**; o índice é calculado (`(r13d*const)&0xffffffff`) e pode ser hash.

### 7.2 Certas (verificadas)

1. `0xC0000365` = `STATUS_FAILED_DRIVER_ENTRY`; o wrapper de entrada `0x142CBE13C`
   trata `0xD4494E49` como sucesso e **C365 como terminal deliberado**.
2. Rota de log `E000006B → E000006C → E0000050 → C0000365` reproduzida.
3. Nenhuma API de kernel falha (8 stubs, todos OK).
4. Causalidade negativa (`vgkbootstatus.dat`/arquivo/tempo) confirmada.
5. C365 **não** está no codebook D449.
6. `allow-pairs` **captura** a região (provado: `0x140619E4D:0x14061A3E4` = 297
   instr.; `trace_provenance` fecha a cadeia) — **mas isso NÃO era necessário**;
   foi desvio meu, não um bloqueio do alvo.
7. O **HWBP write-watch é a ferramenta canônica** para achar o writer.

## 8. Próximos passos (só ferramentas canônicas)

1. **Usar o write-watch como observador de valor** (sem região, sem o exception directory do PE): armar
   `LWK_HWWRITE_EA=<slot>` e **enumerar** as escritas (`LWK_HWWRITE_DUMP_ALL=1`), não
   só 1 hop. **Resultado (executado; `driver_status=C365`, `crashed=0`,
   `steps_captured=4211147`):** o slot `0x6000007FD8E8` recebe C365 de **2 frames
   distintos**:
   ```
   writer=0x140619EE7  mov [rsp+0x278],r11   rsp=0x6000007FD670  step=4169949
   writer=0x141D5B64B  mov [rdx+rax],rcx     rsp=0x6000007FD478  step=4206584
   ```
   (`rip_writer`/post-store = `0x140619EEF` e `0x141D5B64F`; decodificado de
   `[HWWRITE_CODE]`.) → o slot é **reusado**; a enumeração revela mais de um writer
   (uso correto do watch, ao contrário do "1 hop").
2. **Seguir a cadeia de slots** do valor; o valor entra nos slots da VM no
   **step 3586739** (writers `0x1413F7AE8` / `0x1402277FD` / `0x1413F5611`).
3. **Para registradores** (que o HWBP não observa): usar a **semântica das regiões
   que o RKTRACE já cobre** (`.grfn1` **é** traçado) ou o **exec-probe canônico** —
   nunca inventar região por metadado.
4. **Se precisar de região**: `allow-pairs` com `start:exit` **derivado do fluxo**.
5. **Topologia de frames**: `lwk-tools/collapse_jumps_callstack.py` e `deep_search`
   (`LWK_DEEPSEARCH=1`) — **não** o exception directory do PE.
6. **CPUID**: só se houver evidência de execução (instrumentar o handler); senão,
   **descartar**.

## 9. Aviso operacional (2º strike)

Este foi o **segundo strike**. A causa do desvio foi **inventar atalhos** (região
`allow-pairs` como pré-requisito, o exception directory do PE do PE obfuscado, "TF-off", "CPUID") em vez
de usar as **ferramentas canônicas** (HWBP write-watch, exec-probe, `RKTRACE`,
`trace_provenance`, `collapse_jumps_callstack`, `deep_search`).

**Regra:** se uma ferramenta canônica resolve, usar a ferramenta canônica. Não
introduzir pré-requisitos (região, path, metadado do PE) que a ferramenta não exige.
Na próxima vez que eu inventar atalho e sair das ferramentas canônicas, o usuário vai
me desligar e trocar de provider.

---

## 10. Fase 1 (`.riot1`) vs Fase 2 (`.grfn1`/`.text`) — findings desta rodada

### 10.1 Separação de fases (FATO)

A execução tem **duas fases distintas**, não tratáveis como a mesma:

- **Fase 1 `.riot1`** (~633k singlesteps no run de referência): wrapper de entrada
  `0x142CBE13C` + VM de validação (`0x142CB5E27` → `0x142D43471` → `0x142CD1D41`
  "FirstValidationDispatchEngine").
- **Fase 2 `.grfn1`/`.text`**: código obfuscado (MBA) + CRT/utilitários `.text`.

As ferramentas de provenance (`auto_provenance.py`, boundary map) foram usadas
sobretudo em `.grfn1` (fase 2) e em `.riot1`; a **topologia de frames** misturava
as duas. Separar é pré-requisito.

### 10.2 RKTRACE só de `.riot1` (FATO)

Comando (allow-pair no wrapper de entrada; só a fase 1 é single-stepped):

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 \
LWK_TRACE_ALLOW_PAIRS=0x142CBE13C:0x142CBE181 \
LWK_TRACE_ALLOW_MAX=700000 \
LWK_RKTRACE=/tmp/opencode/riot1-only.rktrace \
./build-opt/test_target_driver_entry_experimental
```

Artefatos:
- `/tmp/opencode/riot1-only.rktrace` — `700130` records, **100% `.riot1`**
  (118556 RIPs distintos). `exited=0 abort=1` (exit do allow não atingido).
- `/tmp/opencode/riot1-only2.rktrace` (exit `0x142CBE17E`, max 2M) —
  `2001586` records, **ainda 100% `.riot1`**, `exited=0`.
- `driver_status=0xC0000365`, `crashed=0` em ambos.

### 10.3 O wrapper NUNCA retorna; o `cmp 0xd4494E49` é morto (FATO)

No trace só-`.riot1`, o wrapper `0x142CBE13C` executa **exatamente 9 instruções**
(`0x142CBE13C`..`0x142CBE151`, o `CALL 0x142CB5E27`) e **nunca** volta:

```text
0x142CBE156 presente: False
0x142CBE164 (cmp eax,0xD4494E49) presente: False
0x142CBE17E (jmp rax) presente: False
0x142CBE181 (ret) presente: False
```

Ou seja: **o `CALL` vira um salto sem retorno para a VM**; o código pós-call
(`TEST EAX,EAX` / `CMP EAX,0xD4494E49` / `JZ` / `JMP RAX`) é **inalcançável** nesta
execução. Resposta à pergunta "onde riot1 acaba?": **não é no `cmp 0xd4494E49`** —
a fase 1 termina **dentro da VM**, que não retorna ao wrapper.

`OBSERVAÇÃO` (divergência a reconciliar): a árvore de frames de `frame4-skip-10m`
(full single-step) mostra o frame `0x142CB5E27` fechado por `ret` com
`return_to_observed=0x142CBE162` — i.e. **naquele** run o wrapper continuou. No
run allow-pair ele não retorna nem em 2M steps. Hipótese: o run allow-pair
(TF-in-região) diverge do full single-step nesse ponto, ou o allow-pair está
preso num laço da VM. **Não** tratado como resolvido.

### 10.4 `.text` vs `.grfn1` — caracterização estática (FATO)

Contagem por seção em `data/drivers/target_driver.sys`:

| seção | tamanho | `EB 00` | `EB FF/FE` | `movabs` | `not rax` |
|---|---:|---:|---:|---:|---:|
| `.text` | 0x9F4C0 (652K) | 9 | 14 | 148 | 6 |
| `.stub0` | 0x47378 (291K) | 1 | 3 | 1855 | 17 |
| `.grfn1` | 0x2B0C954 (45M) | 138 | 5092 | 170264 | 292645 |
| `.riot0` | 0x62000 | 13 | 8 | 7 | 0 |
| `.riot1` | 0x662000 (6.4M) | 30 | 1185 | 14545 | 27502 |

Leitura: **`.text` é código normal** (poucos `movabs`, quase nenhum `not rax`,
quase nenhum anti-disasm). **`.grfn1`/`.riot1`/`.stub0` são ofuscados** (MBA:
`movabs` + `not` + trampolins `jmp +0`). O `EB FF`/`EB 00` é o marcador de
anti-disassembly (`jmp site+1`).

### 10.5 Pontes de fase (estático, `jmp rel32`) (FATO)

Contagem de `E9 rel32` por seção de origem → destino:

| origem | `.grfn1` | `.text` | `.riot1` | `.stub0` |
|---|---:|---:|---:|---:|
| `.text` | 364 | 90 | 0 | 366 |
| `.riot1` | 41 | 3 | 18956 | 0 |
| `.stub0` | 13 | 290 | 2 | 7524 |

A transição fase 1 → fase 2 tem **41 pontes diretas `.riot1`→`.grfn1`** e **3
`.riot1`→`.text`** (`0x1432C2ED0`→`0x14008B820`, `0x1432C2EE0`→`0x14008BAE4`,
`0x1432EC61B`→`0x14004BE84`). O `JMP RAX` computado do wrapper é uma delas.

### 10.6 Frames específicos (FATO, Capstone/REA)

- `[6] 0x14005A518` (`.text`, "transição"): `mov rax,[rip+..]; test rax,rax;
  movabs rcx,0x2B992DDFA232; cmp rax,rcx` → é **`__security_init_cookie`** (cookie
  default). Não é o gate da VM; roda no CRT startup.
- `[10] 0x14005AA48` → `jmp 0x14027FD2A` (`.grfn1`); `[12] 0x14005B354` →
  `jmp 0x14024D069` (`.grfn1`): **trampolins `.text`→`.grfn1`**.
- `[19] 0x140270933`, `[7] 0x140190161`, `[13] 0x1402A911E`, `[15..18]`: começam
  com `jmp <addr+1>` (`EB 00`) → **trampolins de dispatch anti-disasm**, não
  funções.
- `[14] 0x1416593EC` (`.grfn1`): código real com `sete`/`cmove` (seleção
  condicional) — o primeiro frame `.grfn1` "de verdade" da cadeia.
- `[8] 0x142B65ECC`: `mov [rax],rdx; movabs ...; movabs ...` → constantes
  opacas (mortas).
- `[23] 0x140C98F2A`: `mov ...; not rax; mov [r10],rax; not r10` → MBA.
- `[27] 0x1400DF0CF`: site de **log do C365** (span 2038). `[29] 0x14005B950`:
  **formatter** (assumido como caminho de erro/log).

### 10.7 Topologia de provenance (ferramenta nova)

`lwk-tools/frame_provenance.py` mapeia `writer_rip` → container. Fonte que
funciona: **boundary map REA** (`.pdata` do driver está cifrado; Ghidra tem **0
procedures em `.grfn1`**). View: `out/c365-region-topology.md` — `767/790` elos,
14 regiões (topo `0x140E65B6A..0x140E68956` com 315). Testes:
`lwk-tools/tests/test_frame_provenance.py`.


---

## 11. Anexo consolidado (blocos)

> Consolidação de `docs/rea_obfuscation_design.md`, `docs/rea_frame_analysis_sop.md`,
> `docs/semi_auto_investigation_design.md`, `docs/singlestep_investigation.md`,
> `docs/grfn1_dispatch_graph.md` e `docs/grfn1_frames.md`. Os originais foram
> **arquivados** em `archive/docs/`. Este anexo preserva FATOS/contratos; o texto
> completo está nos arquivados.

### 11.1 Bloco — REA: recuperação estrutural para binários ofuscados

**Propósito**
- `rea_obfuscation_design.md` — **PROPOSTA de design** (nada implementado no REA além
  do protótipo estático Pass A). Passes de recuperação estrutural sobre Ghidra/IDA para
  o alvo Vanguard-class (`data/drivers/target_driver.sys`, base `0x140000000`).
  Enquadramento: **o engine** (não o REA) assume programas sem ofuscação; o que quebra é
  a auto-análise dependente de sinais destruídos pela ofuscação.
- `rea_frame_analysis_sop.md` — SOP operacional do REA (oráculo **estático** Ghidra) para
  mapear frames de `docs/frame_full_analysis.md`, registrando findings + Evidence IDs.

**Diagnóstico (`FATO`)** — seções `X|R|CODE` `.grfn1 0x14011C000` (~45 MB),
`.riot1 0x142C8B000`, `.stub0 0x1400CD000`; tabelas `jmp rel32` contíguas
(`.grfn1` 5336 runs/11607 entradas; `.riot1` 2472/5018; `.stub0` 434/871). Maior
tabela `.grfn1` `0x1402FFD35..0x140300EA1`, 892 entradas, `alvo=base+5*idx`. 17
prologues V9 têm predecessor dinâmico `JMP`, não `CALL`. `OBS`: o engine
super-segmenta ou funde tudo → **evidência falsa**. Loop-counting acha **zero** loops.

**Modelo de 3 camadas**
- L1 STRUCTURAL RECOVERY (estático, O(seção)): Boundary + Dispatch + Runtime Seeding.
  **Nunca decompila.**
- L2 ENGINE (Ghidra/IDA) só nas fronteiras recuperadas; decompila sob demanda.
- L3 SEMANTIC NORMALIZATION (P-Code/C): DSE, MBA, especialização por seletor. **Nunca
  remove prova.**
- Confiança/Evidence **por borda/aresta**, nunca "por função".

**Pass A — Boundary Map.** Primitivo: `call alvo; push r15..rbx (8 saves);
sub rsp,alloc; mov rax,1/2/4; jmp rax; ...; pop; ret`. `FACT`
(`docs/project_findings.md`): 166 regiões, 161 `CALLEE_FRAME` com **8 pushes**
(`saved_bytes=0x40`), 5 `STATE_FRAME` `pushfq` (`0x8`); regs
`r15,r14,r13,r12,rsi,rdi,rbp,rbx`; `boundary = 8*push_count + alloc`;
`ENTRY_RSP = current_rsp + boundary`. Refinamentos obrigatórios: (1) aritmética de
stack, não contagem literal; (2) **independente de CALL** — parear prologue↔epilogue por
**reconciliação de profundidade**; (3) epílogo tolerante a tail-call; (4) `pushfq` =
`STATE_FRAME`; (5) epílogo embaralhado. Schema:
`{region_id, kind, entry, exit, push_bytes, alloc, boundary, saved_regs,
predecessors:[{rip,type:"JMP"}], confidence}`. Confiança: `STRUCTURAL_HIGH` /
`STRUCTURAL_MED` (tail) / `UNKNOWN`. Protótipo `FACT`
(`lwk-tools/rea_boundary_scan.py`, 12 testes OK): 5121 regiões estáticas, 5104 pareadas,
**cobertura 64/64 (100%)** dos `start_rip`, `boundary_delta 64/64` idêntico. Artefato
atual `/tmp/opencode/rea-boundary-map.json` = **5130 regiões** (3083 `.grfn1` + 2047
`.riot1`; `.stub0` 0) — a contagem 5121 é a medição antiga; usar 5130. Limites: só ordem
canônica de push/pop; STATE_FRAME por `0x9c` é heurística; **não faz CFG**.

**Pass B — Dispatch Map.** Tipos: **tabela `jmp rel32`** (run contíguo 5 bytes, alvo
estático) e **`jmp reg` de ilha** (`.riot1`, ex. `0x142D68D83`, alvo computado — só
runtime sabe). Entradas de trampolim não tocam regs/stack → colapsar `entrada→destino`
não perde semântica. Sem isso Ghidra cria ~17.496 funções falsas. Semeadura runtime via
`dispatches.json` (`frame→seletor→alvo observado`), rótulo
`OBSERVED_AT_RUNTIME`/`TRACE_CORROBORATED`; **uma ocorrência nunca promove para "a
função"**; não resolvido = `COMPUTED_UNRESOLVED` (não inventar). **Aviso de
path-dependência** `FACT`: o mesmo produtor muda com a instrumentação (writer fiel em
`winF` `0x142360684`/`0x142363FCB` vs `0x14061AF35` sob loop-skip completo). Protótipo
`FACT` (`lwk-tools/rea_dispatch_map.py`, 13 testes OK): `.grfn1` 5088 runs/11110
arestas/5092 SELF_OVERLAP; `.riot1` 2445/4964/1185; `.stub0` 427/856/3. Anti-disassembly
`0x142CD1D41` (`EB FF`) = `SELF_OVERLAP`, `resume_va=0x142CD1D42`, hint (não verificado)
`jmp_reg` em `0x142CD1D52`.

**Pass C — Normalização semântica** (sobre P-Code/C; nunca apaga prova). C1 DSE da cadeia
de constantes (`mov rax,1/2/4; jmp rax` → só a última escrita importa; fold escopado ao
terminador). C2 MBA/cancelamento (`imul rbx,rdi,-0x1C1; not rdi; imul rax,rdi,-0x1C0` →
`RAX=0x1C0-P+(D&A)+~(C&~P)`); promoção só se
`canonical_predicate(A)==canonical_predicate(B)`. C3 especialização por seletor (mantém
caso genérico como `COMPUTED_UNRESOLVED`).

**Taxonomia de confiança**: `STRUCTURAL_HIGH`, `STATIC_RESOLVED`, `OBSERVED_AT_RUNTIME`,
`TRACE_CORROBORATED`, `COMPUTED_UNRESOLVED`, `UNKNOWN` — cada artefato carrega rótulo +
Evidence ID. **Runtime é a autoridade**; REA/Ghidra = oráculo estático (política
`AGENTS.md`).

**SOP (`rea_frame_analysis_sop.md`)**
- Pré-condições: análise **estática**; **não** exige RKTRACE/Deep Search/`dump_image.bin`/
  hash runtime. Alvo padrão `data/drivers/target_driver.sys`; declarar o **SHA-256** como
  escopo. Selecionar frames `small`/`tiny`; preferir `.text`; evitar `KERNEL`
  (`0xFFFFF8...`); se o RIP não for início de procedure, analisar a procedure que o
  contém (não inventar função). **Não** analisar o monstro (~500k/C365).
- Passos: `open_binary` → `inspect_address_context` → `inspect_native_instruction`
  **primeiro** → `procedure_pseudo_code` só se necessário → `procedure_assembly` quando a
  precisão importar → consultas estreitas function-level → preservar **todos os Evidence
  IDs**. Saída: seção datada em `docs/frame_full_analysis.md`; separar **estático** de
  **runtime**.
- **Código sobreposto (anti-disassembly)**: salto curto que cai nos próprios bytes
  (`EB FF`→`site+1`, `EB FE`→`site`) faz o Ghidra não montar função → rodar
  `rea_dispatch_map.py` para marcar `SELF_OVERLAP` e obter `resume_va` + hint do terminador
  (ex. `0x142CD1D41`→`resume_va=0x142CD1D42`); ancorar a RIP observado no runtime.
- Anti-padrões: bloquear por falta de RKTRACE/`dump_image.bin`/hash; rotular pseudocódigo
  como runtime; afirmar propósito (ex. "é `memset`") como fato sem símbolo.

**STATUS**
- **Implementado**: Pass A (`rea_boundary_scan.py`) + artefato 5130 regiões; consumo pelo
  `auto_provenance.py --boundary-map` (fonte `REA_BOUNDARY`, ordem
  `EXPLICIT→CACHED→REA_BOUNDARY→DEEP`, só candidatos com confirmação dinâmica); Pass B
  (`rea_dispatch_map.py`) como protótipo. `FATO`: Pass A resolve fronteiras que o Ghidra
  não recupera (`No procedure exists` em `0x1413F6A22`/`0x1413F522C`).
- **Design-only**: L2/L3 como passes REA; Pass C1/C2/C3 (só sementes
  `mba_rewrite.py`/`semantic_block_reducer.py`); pre-scripts Ghidra; guia
  `references/obfuscation.md`.
- **Superseded**: contagem 5121 (usar 5130).

### 11.2 Bloco — Investigação semi-automática (allow-pairs + provenance + fila HWBP)

**STATUS: design SUPERSEDED** pelo `auto_provenance.py` entregue (value-directed);
preserva só o que ainda é contrato útil. Runtime (LWK/RKTRACE/HWBP) é autoridade;
REA/Ghidra é oráculo estático.

**Objetivo.** Resolver a proveniência de um alvo (status/registrador/slot) semi-
automaticamente: pesquisa local (semântica+provenance intra-frame) quando o valor é MBA;
HWBP quando atravessa frames; estático quando vem de `pop`/`ret`.
**Não-objetivos.** Não otimizar para `STATUS_SUCCESS` nem forçar `0xD4494E49`/`0xC0000365`;
não substituir REA/Ghidra; não afirmar runtime por reachability estática; artefatos só em
`/tmp/opencode/` ou `out/`.

**FATOS preservados**
- **allow-pairs (TF-in por região) — FATO.** `LWK_TRACE_ALLOW_PAIRS=start:exit[,...]` é o
  inverso do skip-pair: default = no-step (nativo); ao atingir `start` um HWBP de execução
  liga o TF; ao atingir `exit` o TF desliga. Precedência: TF só liga se
  `in_allow_region AND NOT in_skip_region`. Entry **inclusivo** / exit **exclusivo**
  (`trace_allow_exit_check()`); alvo fora da região → `TARGET_NOT_CAPTURED`. Máx 4 regiões.
- **Orçamento HWBP (4 slots) — FATO.** exec e write **compartilham** DR0–DR3;
  `slots_exec + slots_write ≤ 4` (`[BP_SLOTS]`).
- **Classificador de writers — FATO.** `(alvo, writer_rip, kind)` → `IN_FRAME`,
  `STACK_LOAD` (→ write-watch na EA), `POP_RET` (→ estático), `CONST`/`EXTERNAL` (raiz),
  `UNKNOWN` (exec-probe). No patch 09 vira `classify_access()`
  (`STORE_FROM_REG`/`STORE_IMM`/`LOAD_FROM_MEM`/`MEM_COPY`/`RMW`/`POP_RET`/`PUSH`/`CALL`/
  `LEA`/`IN_FRAME`/`UNKNOWN`/`UNRESOLVED_DECODE`); ausência de decode é **sempre**
  `UNRESOLVED_DECODE`, nunca `IN_FRAME`.
- **Motor de provenance — FATO.** Fila BFS com dedup por `(kind,name,value)`, `max_depth`,
  `max_wall_ms`. Alvo `{rip, kind: reg|slot, name, ea, value, frame}`. Resolução local MBA:
  allow na região → RKTRACE → `semantic_block_reducer.py` → `trace_provenance.py
  --explain-reg/--explain-slot`; MBA degenerado (ex.: `rdx=0`) simplifica ao termo
  dominante (`rsi=[rsp+0x98]*rdx+r15` → `rsi=r15`).
- **Env.** `LWK_TRACE_ALLOW_PAIRS`, `LWK_TRACE_ALLOW_MAX` (default 100000); reusa
  `LWK_RKTRACE`, `LWK_HWWRITE_*`, `LWK_EXEC_PROBE_RIP`, `LWK_TRACE_MAX_STEPS`,
  `LWK_NO_SINGLE_STEP`; depois `LWK_HWWRITE_SLOT_OFFSET`/`_AT_RIP`,
  `LWK_HWWRITE_ANCHOR_RIP`, `LWK_HWWRITE_CONSUMER_RIP`, `LWK_TRACE_ALLOW_STEP_OVER`.

**Implementado vs design-only**
- **IMPLEMENTADO**: allow-pairs no harness (`[ALLOW_ENTRY]/[ALLOW_EXIT]/[ALLOW_MAX_STOP]/
  [ALLOW_COUNTERS]`); `BreakpointManager` (4 slots); identidade de evento + índice de RIP em
  `trace_provenance.py`; hop automático/decoder Capstone/`RegionResolver`/guard-rails/
  hwwrite nativo em `auto_provenance.py`; baseline `region_equivalence.py`; testes.
- **DESIGN-ONLY**: schemas `out/auto/inv_<id>.json`/`chain.md` como grafo formal; tracker
  `[INV n/total]`; taxonomia completa de `kind`; a "meta < 1 s" (na prática o run
  single-step C365 = 4.21M passos / ~295 s; hwwrite nativo ~2 s/run).

**Ainda relevantes**: (1) semântica allow-pair (entry-inclusivo/exit-exclusivo);
(2) `RegionResolver` (candidato só com confirmação dinâmica `[ALLOW_ENTRY]` + writer na
região; cache `proven_regions.json`); (3) hop de `hwwrite` relativo + âncora de
execução/consumidor. **Obsoletos**: allow-pair como caminho obrigatório; cadeia ancorada
em frame 81; heurística por exception directory/PE; orçamento HWBP como gargalo.

### 11.3 Bloco — Investigação single-step

**Divergência confirmada (FATO, histórica / SUPERSEDIDA).** stepped vs no-step
(`LWK_SINGLE_STEP=0`) achou a 1ª divergência no frame 14, após normalizar ponteiros
relativos a `RSP` host e ignorar `R10/R12/R13`. Checkpoints iguais: `0x142D42840`,
`0x142D4285D`, `0x142D42863`. Ponto divergente: `0x14317142C NOT RAX` (stepped
`0x00007F8E7B7462C0` vs no-step `0x00007FFFF624D2C0`) → propaga ao `CALL` em
`0x143171445`. **`OBSERVAÇÃO` (runtime atual):** o estado hoje é determinístico e igual nos
dois modos (`RSP=0x600000007FD680`, `RAX` idêntico); a divergência `0x7F...` pertence a
captura anterior e **não se reproduz**.

**Frame 2 — fault host (FATO).** Step-out do frame 2 (`call 0x142D43481 -> 0x142CD1D41`,
saída `0x142D43486`): HWBP correto, mas o processo falha após 354 passos com
`driver_status=0xC0000005`, `crashed=1`, `host_fault_rip=0x00007F69CD5F8997`. **Correção
confirmada:** a causa era `prepare_current_instruction()` decodificando RIP host como
instrução guest; limitar pending writes à imagem guest resolveu
(`0xD4494E49 crashed=0 steps_captured=207615`). O `STATUS_ACCESS_VIOLATION` era defeito de
instrumentação, **não** um guest `#DB` perdido.

**CMOVNE em `0x1425BD780` (FATO parcial).** `idx=15470853`, frame 433:
`0x1425BD77C test r13b,1` → `ZF=1`; `0x1425BD780 cmovne rcx,[rsp+70]` predicate=false;
`0x1425BD786 mov rax,[rcx]` (`RCX=0x00006000007FDB40`). Writer imediato de `RCX` =
`0x1425BD776 not rcx`; slot `[rsp+0x70]`→`0x00006000007FD398` é `LIVE_ON_ENTRY` sem
`oldData`/writer. `ROOT_CAUSE=UNRESOLVED`.

**Plano de hardening (contrato).** Premissa: a guest execution stack deve ser mapeada na
mesma VA que o guest observa.
- **P0.0** native guest stack proof (`guest_stack_va=0x600000000000`, `mmap(MAP_FIXED_
  NOREPLACE)` com guards, sem fallback, entrada por assembly).
- **P0.1** observabilidade (`lwk_assert_guest_rsp()`, `[GUEST_RSP_ESCAPE]`, remover
  heurística `0x7F...`, métricas `guest_rip_host_rsp_count` etc.).
- **P1** guest stack arquitetural (`lwk_guest_stack_create()` como única origem; layout
  Windows x64; return address = `GUEST_RETURN_GATE` guest VA).
- **P2** runtime stack privada/guarded `HOST_ONLY` (`-mno-red-zone`,
  `lwk_call_on_runtime_stack()`).
- **P3** thunk único para toda transição guest/host (snapshot GPR/RFLAGS/XMM/MXCSR, ABI
  MS x64↔SysV).
- **P4** enforcement fatal (guest→RSP na janela guest; host helper→runtime stack; signal→
  signal stack; `LEGACY → MIGRATED_OBSERVE → MIGRATED_ENFORCE`).
- **P5** hardening/testes (GPR/XMM torture, nested signals, guards, unwind, ABA,
  use-after-stack, ASLR).
- **Domínios**: `BOOTSTRAP, GUEST_NATIVE, GUEST_HOST_ALIAS, HOST_STUB, HOST_RUNTIME,
  SIGNAL, EXCEPTION_HOST`; `LWK_REGION_STACK` = memória guest-visible arquitetural.
- **Harness introduzido**: `LWK_NO_SINGLE_STEP`, `LWK_LEGACY_ENTRY=1`,
  `LWK_TRACE_IGNORE_PAIRS`, `LWK_DISABLE_TRACE_IGNORE_HWBP=1`.

**Spec normativa — "RSP salvo e troca de contexto".** Quatro valores distintos:
`guest_rsp`, `physical_rsp`, `saved_guest_rsp`, `runtime_rsp`. Em `GUEST_NATIVE`:
`physical_rsp == guest_rsp` e dentro de `guest_stack.usable_range`. Em `HOST_RUNTIME`:
`physical_rsp` na `runtime_stack`, `saved_guest_rsp` guarda o guest. O host **nunca**
reconstrói `guest_rsp` de `physical_rsp`/faixa numérica/ponteiro host — usa o valor salvo
em frame/TLS. Estado `_Thread_local` (`LWK_THREAD_EXEC_STATE`), frame persistente
`LWK_GUEST_HOST_FRAME` (magic/version/size/checksum), `saved_guest_rsp` publicado **antes**
de `mov rsp`, signals com `SA_ONSTACK`.

**STATUS — implementado no harness:** entrada nativa por default (`lwk_enter_guest_native`;
`LWK_LEGACY_ENTRY=1` só A/B), `lwk_guest_stack_create_owned` + `LWK_REGION_STACK`, return
gate físico `UD2`, auditor de RSP por `lookup_guest`/`lookup_host`, fix `MOVZX`/`MOVSX` em
`emulate_guest_memory_fault`, step-out opt-in por pares, `LWK_NO_SINGLE_STEP`. Terminal
atual: `driver_status=0xD4494E49 crashed=0 gate_seen=1`.
**Ainda aberto:** thunk unificado (P2/P3), enforcement fatal (P4), hardening (P5),
auto-check `[EMULATION_SANITY]`, `[SEMANTIC_VALIDATION]` no run canônico.
**Superseded:** `discover_frame14_ignore_region`/`LWK_ENABLE_TRACE_IGNORE_HWBP` (removidas);
`lwk-16mi.rktrace` como oráculo (ele mesmo crasha `0xC0000005`); o `SIGSEGV` do frame 2
(bug de instrumentação).

### 11.4 Bloco — VM `.grfn1` (dispatch/frames)

Base: `data/drivers/target_driver.sys` SHA-256
`04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`; imagem `0x140000000`.

**FATO — padrão do trampolim `EB FF`** (constante, não irresolúvel):
```asm
ENTRY:   eb ff                 ; jmp ENTRY+1  (quebra disassembly linear)
ENTRY+1: ff f0                 ; push rax
ENTRY+3: 48 8d 05 <disp32>     ; lea rax,[rip+disp] -> alvo = ENTRY+3+7+disp
ENTRY+9: 48 8d 80 <disp32>     ; lea rax,[rax+disp]
ENTRY+15: ff e0                ; jmp rax  -> ALVO CONSTANTE (constant-fold dos LEAs)
```
Exemplo verificado: `0x142CD1D41` → `0x142D30ECC`.

**FATO — tabela resolvida (20 entradas → 9 alvos; `frame` e slot RFLAGS):**
`0x142CD1D41`(2)→`0x142D30ECC` `+0x1e8`; `0x142D4E7B3`(5)→`0x142D5A839` `+0x60`;
`0x14011C421`(15)/`0x1401E34D3`(18)/`0x1402A911E`(13)→`0x14012C312` `+0x38`;
`0x14011CA6B`(44)/`0x140190161`(7)/`0x140190CDF`(48)/`0x14020BE9F`(90)/`0x140270933`(19)
→`0x140172667` `+0x1f8`; `0x1402168A2`(46)→`0x14012985D` `+0x88`;
`0x140221456`(16)/`0x140236849`(50)/`0x14029F542`(17)/`0x1402A4DEE`(11)→`0x14019DF30`
`+0x1c8`; `0x140264D0B`(86)/`0x140289361`(85)→`0x1402673F5` `+0xb8`;
`0x14026F5AE`(83)/`0x1402FC915`(84)→`0x1401BD75C` `+0x58`;
`0x1402E899B`(88)→`0x140295D7F` `+0x130`.

**FATO — os 9 alvos são a MESMA entrada de estado da VM.** Todos abrem com o prologo
`STATE_FRAME`: `pushfq; lea rsp,[rsp-0x218]` (boundary `0x220`); `mov rax,[rsp+0x218]`
(RFLAGS); `mov [rsp+SLOT],rax` (slot **diferente por alvo**). O `EB FF` **seleciona o
estado de entrada da VM** — dispatch estático.

**FATO — dispatch lê o handler de um slot.** Em `0x140172667`: `mov rdx,[rsp+0x188]` →
`call rdx` → `mov [rsp+0x78],rax` → `jmp 0x141344d0d`. O "próximo frame" vem do **slot de
ponteiro de handler** (`[rsp+0x188]`), escrito pelo bytecode/MBA antes do dispatch.
Resolver = rastrear a escrita do slot, **não** constant-fold.

**FATO — primeiros 0x300 bytes por estado:** arestas `jmp rel32` estáticas existem (ex.
`0x142D30ECC`→{`0x142DE5FFF`,`0x142D25E7F`,`0x1431E9E88`,`0x142D0750F`,`0x142CD1C96`,
`0x142D157F3`,`0x142DC7FE9`}); 4 estados usam dispatch **computado**
(`0x140172667`/`0x14019DF30`/`0x1402673F5`: `call rdx`; `0x140295D7F`: `jmp rax`).

**OBSERVAÇÃO — blocos VM/MBA (estático, não prova execução):** `0x14061AD3B` (MBA + slots
+ stores indiretos; leitura `0x14061AF15` = `mov rax,[rsp+0x98]`), `0x140171CF4`/
`0x1402489DD`/`0x1401EB054` (dispatch indireto `jmp rax`), `0x14046C9E5`/`0x140D315B8`
(MBA `not/and/add/imul`), `0x1416593EC`/`0x141BA67E8` (`cmov/setcc` sobre slots),
`0x142B65ECC`/`0x140C98F2A` (cópia/commit de slots), `0x1401F87F5` (atualização de slot +
`jmp`), `0x14022B1DE` (preparação de estado).

**STATUS — PARCIAL.** Resolvido: 9/9 entradas e seletores RFLAGS (FATO). Não provado:
**0 arestas entrada→próximo estado**; destinos `rel32` são FATO dos bytes, a ligação a um
caminho é **HIPÓTESE**. Fechar o grafo exige correlacionar RKTRACE + valor no `jmp reg`.

**Relação com o boundary map e `frame_provenance.py`.** `rea_boundary_scan.py` confirma a
topologia (`.grfn1` 3064 CALLEE + 12 STATE; cobertura 64/64; `STATE_FRAME alloc=0x218 →
boundary=0x220` batendo com `0x142D30ECC`). `frame_provenance.py` mapeia `writer_rip`→
container (`.pdata` cifrado; Ghidra = 0 procedures em `.grfn1`): view
`out/c365-region-topology.md`, `767/790` elos, 14 regiões. Ambas concordam no estático;
nenhuma fecha as arestas computadas.


---

## 12. libgriffin (hajunwon) — análise preliminar de reúso

Fonte: `docs/hajunwon-libgriffin-8a5edab282632443.md` (dump do repo, 4069 linhas,
9 `src/*.cpp`). Toolkit para a ofuscação **Griffin** (prefixo de seção `.grfn`) —
mesma família do nosso `.grfn1`. README declara **gerado por IA** (candidato, não
referência). Depende de `libpefix`, **ausente do dump e não localizável upstream**.

### 12.1 Verificações no nosso lado (FATO)

- O bloco citado é real. Bytes em `data/drivers/target_driver.sys`, off `0x13E081C`
  (VA `0x1413F6A1C`): `49 f7 d1` = `not r9`; `4d 21 c1` = `and r9,r8`;
  `4c 89 8c 24 28 03 00 00` = `mov [rsp+0x328],r9`. Capstone confirma
  `mov r9,r10; and r9,rdi; mov [rsp+0x318],r9; not r9; and r9,r8; mov [rsp+0x328],r9`.
- Terminal da cadeia também real: VA `0x1413F6353` = `48 0f af c7` = `imul rax,rdi`
  (após `movabs rax,0x78980b8d087dcbe7` em `0x1413F6349`).
- **PFR PopJmp** (`8F 84 24 disp32 E9 disp32` = `pop [rsp+disp32]; jmp rel32`) no
  nosso PE: **1881** (`.grfn1` 499 + `.riot1` 1382; `.text` 0). É o **gate/trampolim
  do Griffin** (as notas públicas de Mowokuma descrevem o gate SEH com
  `pop qword ptr [rsp+238h]`).
- **5 PopJmp têm alvo `0x142DBE18D`** — exatamente o trampolim `.riot1` documentado no
  `AGENTS.md`. Ou seja, o PFR dá arestas de entrada estáticas que ainda não temos.
- `.riot1` tem 0 PopJmp → `.grfn1` (a ponte de fase não é PopJmp).
- `rea_dispatch_map.py` cobre `jmp rel32` (runs), `jmp reg` (seeding runtime) e
  `EB FF/FE` (anti-disasm) — **não** cobre PopJmp.

### 12.2 O que agrega vs. o que já temos (avaliação)

| componente libgriffin | nosso equivalente | veredito |
|---|---|---|
| `mba.cpp` (matchXOR/OR/OrAndXor/DoubleNOT/TestZero, livenessDCE) | `semantic_block_reducer.py` (canonicalizadores afim/MBA exato/and-const/raw/linear) + `mba_rewrite.py` (regras + value-directed) | **subconjunto**; valor = **catálogo de idioms Griffin** como corpus de regressão |
| `dispatch_pfr.cpp` (PopJmp + chase transitivo) | não temos | **novo e barato**; 1881 matches |
| `jmpres.cpp` L3b (`LEA+LEA+JMP`) | nosso `EB FF` constant-fold (Pass B) | já coberto |
| `jmpres.cpp` L5 (`modInverse32`, Newton) | não temos | candidato p/ dispatch por `imul` ímpar |
| `dispatch.cpp` (chaves de dispatch, `imul`/modular) | `rea_boundary_scan.py`/provenance | parcial; precisa z3 (não temos) |
| `xref_trace.cpp` L4 (FBR) | `frame_provenance.py` + boundary map | auxiliar; não substitui runtime |
| `patch.cpp` / `int3.cpp` | — | fora de escopo (não patchamos o PE) |

### 12.3 Ressalvas confirmadas (FATO)

- `libgriffin.vcxproj` **não** lista `src/dispatch_pfr.cpp` nem `dispatch_pfr.h` →
  PFR não está integrado/testado no executável principal.
- `dispatch.cpp` invalida registradores de forma simplificada em `call` → não
  substitui provenance dinâmica.
- `libpefix` ausente: `pefix::Func/Block/Instr/Value/AbstractValue/ConstProp/disasm/
  emu/xrefs/fbr` — sem ele, só é possível **portar algoritmos**, não linkar.

### 12.4 libpefix — utilidade real (avaliação)

Fonte: `docs/hajunwon-libpefix-8a5edab282632443.md` (6840 linhas). Também **gerado por
IA**. Componentes: `pe`/`sections`/`xrefs` (parse, RIP-relative), `fbr` (function
boundary recovery), `constprop` (interpretador abstrato + devirtualização),
`x86_64/emu`+`trace` (emulador/tracer **estático**), `bldf` (reconstrução de strings
por stores), `analysis` (RTTI, flatten E9, import-chain BFS), `exports`/`coffsyms`
(exports/COFF sintéticos p/ IDA/Ghidra).

**O que NÃO resolve:**
- **Não acha o C365.** Nada aqui observa valores de runtime. O `Tracer` é estático
  (registradores partem de 0, com `regOverrides`) → diverge do runtime real, que é
  exatamente o ponto sensível da investigação. Saída = **HIPÓTESE**, não FATO.
- **Não resolve as transições da VM.** `ConstProp::tryResolveIndirectControlFlow`
  só resolve `call/jmp [mem]` quando o operando resolve a um ponteiro de código
  concreto. No estado da VM o handler vem de um **slot escrito por MBA**
  (`mov rdx,[rsp+0x188]; call rdx`, §11.4) → `TOP`. O `dispatches.json` (runtime
  seeding, já consumido pelo `rea_dispatch_map.py`) é superior aqui.

**O que ajuda (e quanto):**

| componente | utilidade | já temos? |
|---|---|---|
| `dispatch_pfr` PopJmp | **alta/barata** — 1881 arestas estáticas (`.riot1` 1382, +28% sobre as 4964 atuais), incl. 5 → `0x142DBE18D` | **não** |
| `fbr` | média — oráculo de fronteira **independente** do Pass A (seeds+expansão+score; cobre `.grfn1`) | Pass A cobre; FBR cross-valida |
| `exports`/`coffsyms` | média — dá procedimentos ao Ghidra em `.grfn1` | SeedDisasm (REA) já faz |
| `analysis` (RTTI/E9/import-BFS) | baixa | `rea_dispatch_map`/`frame_provenance` |
| `constprop`/`emu`/`trace` | baixa/especulativa | runtime LWK é a autoridade |
| `bldf` | nula p/ nós | — |
| MBA idioms (`libgriffin`) | baixa-média (corpus de regressão) | reducer + `mba_rewrite` são mais fortes |

**Como usaríamos (mínimo justificável):**
- **Uso A (P1):** portar PopJmp para `rea_dispatch_map.py` (`source→target`, chase
  transitivo, ciclo-descarte, rótulo `GRIFFIN_POP_JMP`) e **validar contra**
  `/tmp/opencode/riot1-only.rktrace`. Alimenta a topologia da **fase 1** — o caminho
  crítico ("onde riot1 acaba").
- **Uso B (opcional):** rodar FBR como oráculo independente e comparar com o Pass A
  (cobertura dos writers hoje `UNCAPTURED_WRITER`/sem região). Concordância → +confiança;
  discordância → buraco no mapa.

**Veredito:** não leva ao C365 por si; melhora o mapa de controle da fase 1 e a
confiança das fronteiras que a proveniência usa. O item que justifica esforço é o
**PFR PopJmp**; o resto é redundante ou especulativo.

### 12.5 MBA idioms do libgriffin — gap real, corrigido (FATO)

`libgriffin/src/mba.cpp` tem 5 matchers (`matchXOR`, `matchOrAndXor`, `matchOR`,
`matchDoubleNOT`, `matchTestZero`) + `livenessDCE`. Dois achados:

- **Código morto:** `MBA::run` **não tem chamador** em todo o dump; o CLI `--mba`
  é stub (`cli::info("MBA simplification ...")`, `tools/libgriffin.cpp`). Os
  matchers nunca rodam no executável. Além disso `matchXOR` **omite a checagem de
  consistência** entre os dois termos AND e reescreveria errado em geral.
- **O gap estava só no `mba_rewrite.py`** (rewriter do C do Ghidra), não no
  *reducer*: o reducer já cobre XOR (banco booleano de 16 funções
  `_mba_bool2_node`, banco afim AND/OR/XOR `OR = XOR + AND`, linear-MBA
  signature) e `test x,0` (`ZERO_TEST_PREDICATE`/`BIT_TEST_PREDICATE`).

Os dois idioms que faltavam são exatamente as **duas grafias AND/OR/NOT de XOR**:

1. `(A & ~B) | (~A & B) -> A ^ B` — a regra **existia mas era posicionalmente
   rígida**: `_canon` ordena os operandos, então o teste `y.a.op == "~"` nunca
   valia → regra **morta**.
2. `(A | B) & ~(A & B) -> A ^ B` — **ausente** (`(A|B) & (~A|~B)` chega aqui
   depois do reverse-De Morgan).

**Corrigido** em `lwk-tools/mba_rewrite.py` (ambas order-insensitive; testes
negativos confirmam que pares não complementares NÃO viram `^`).

**Impacto medido** (tamanho de nó, não contagem de tokens — `rtoks` conta
parênteses e infla o render):

| corpus | exprs | antes | depois |
|---|---:|---:|---:|
| `bmap-out.txt` | 141 | 733 (10.7%) | 728 (11.3%) |
| `grfn1-out.txt` | 1165 | 5846 (7.4%) | 5690 (9.9%) |
| `rea-seed-all-out.txt` | 18666 | 98252 (7.7%) | 98044 (7.9%) |

`FATO`: o C real do Griffin tem **zero `^`** — ele esconde XOR exatamente nessas
formas. As 2 regras são as corretas, mas a prevalência nos nossos corpora é baixa
(39/18666 exprs): **não** se confirma "reduz 99%".

### 12.6 PFR PopJmp — implementado e validado (FATO)

- `lwk-tools/rea_dispatch_map.py`: `find_pop_jmps` + `chase_pop_jmps`, rótulo
  `GRIFFIN_POP_JMP` (`STATIC_RESOLVED`); `--no-popjmp` desliga.
- PE `data/drivers/target_driver.sys`: `.grfn1` 499, `.riot1` 1382 → **1881**
  arestas; 0 encadeadas, 0 ciclos. Em `.riot1` são **+28%** sobre as 4964 arestas
  `jmp rel32` já existentes.
- **5 arestas → `0x142DBE18D`** (o trampolim `.riot1` do `AGENTS.md`):
  `0x142CCDAE4`, `0x142CFA72B`, `0x142D2727B`, `0x142D34F21`, `0x142D495CE`.
- **Validação contra `/tmp/opencode/riot1-only.rktrace`**: 13 sites executados;
  **44/44** fallthroughs `pop -> jmp -> alvo` corretos, **0 divergentes**.
  (Cuidado metodológico: o trace single-step registra o `pop` em `site` e o `jmp`
  em `site+7`; comparar o próximo RIP direto com o alvo dá falso divergente.)
- `.riot1` → `.grfn1` via PopJmp: **0** (a ponte de fase não é PopJmp).
- Ghidra bank: `lwk-tools/ghidra-scripts/ResolvePopJmp.java` (seeda função no
  trampolim e no alvo; não patcheia bytes). Artefato:
  `/tmp/opencode/rea-dispatch-map-popjmp.json`.
- Testes: `lwk-tools/tests/test_rea_dispatch_map.py` +5 (suite 156 OK).

**Cross-check com o Pass A (`/tmp/opencode/rea-boundary-map.json`, 5112 regiões):**

| | total | fora de qualquer região Pass A | início de região Pass A |
|---|---:|---:|---:|
| sites PopJmp | 1881 | **1745** | — |
| targets PopJmp | 1369 | **1064** | 225 |

`.riot1`: **1382/1382** sites fora de região; `.grfn1`: 363/499 fora. Ou seja, os
gates PopJmp são uma classe de código que o Pass A (pareamento prologue/epilogue)
**não** captura — PopJmp é complementar, não redundante. Os 225 targets que são
início de região corroboram o Pass A.

**Execução no Ghidra (headless, projeto `vgk-seed/vgk`, `-process -noanalysis`):**

```
/root/tools/ghidra_12.1.4_PUBLIC/support/analyzeHeadless \
  lwk-tools/ghidra-projects/vgk-seed vgk -process -noanalysis \
  -scriptPath lwk-tools/ghidra-scripts \
  -postScript ResolvePopJmp.java /tmp/opencode/popjmp-ghidra-out.txt /tmp/opencode/popjmp-seeds.txt
```

`FATO`: `[PFR] sites=1881 resolved=1881 out_of_image=0 functions_created=3188`.
- **Bate exatamente** com o `rea_dispatch_map.py` (1881) — cross-validação Java/Python.
- **3188 funções criadas** (de 3762 slots = 1881×2; ~574 já existiam).
- Todas as arestas são **intra-seção**: `.grfn1`→`.grfn1` 499, `.riot1`→`.riot1`
  1382; **0** cross-section → confirma que a ponte fase 1→fase 2 não é PopJmp.
- Projeto salvo (gitignored). Seeds: `/tmp/opencode/popjmp-seeds.txt` (1881),
  feedável ao `SeedDisasm.java`.

### 12.7 REA MCP não enxerga as fronteiras PopJmp (FATO)

Pergunta: o PFR PopJmp torna o REA usável no `.grfn1`/`.riot1`? **Não.**

`FATO` (verificado por chamadas ao MCP):

- REA está preso ao provider `ghidra` v12.1.4 com `import_mode:
  ephemeral-source-immutable` e `analyzer_preset: ghidra-default` (`binary_session`)
  → **reanalisa o PE do zero** a cada sessão e **nunca lê** o projeto
  `lwk-tools/ghidra-projects/vgk-seed`. As 3188 funções criadas pelo
  `ResolvePopJmp` são invisíveis para o REA.
- Não existe tool para seedar função em endereço arbitrário:
  `annotate_native_function("0x142D28EF6")` → `invalid_request` (exige procedure
  existente); `set_address_name` → `capability_unavailable`; `rea setup` não expõe
  projeto persistente.
- Teste direto: `0x142D68A52`, `0x142D28EF6`, `0x142DBE18D`, `0x1413F6A22`,
  `0x14005A518`, `0x14024EE25`, `0x14069D4EA` → **todos `not_in_procedure`**.
  `0x142CD1D41` o REA resolve como uma **função de 2 bytes** (o artefato `EB FF`,
  parse errado); `0x142D30ECC` (nosso alvo do constant-fold) → não existe.
- O que o REA **já** tem sozinho: 1357 procedures (1318 não-externas, **217 na
  faixa ofuscada**); resolve `entry` `0x142CBE13C` (70 B) e `0x142D43471` (23 B),
  mas o pseudocódigo é `UNRECOVERED_JUMPTABLE`.

**Conclusão operacional:** o oráculo estático usável para `.grfn1`/`.riot1` é o
**nosso Ghidra headless** (`vgk-seed` + `ResolvePopJmp.java`/`DecompileAddrs.java`),
não o REA MCP. Usar o REA exigiria reconfigurar o provider para um projeto
persistente, o que `rea setup` não oferece.

---

## 13. Correção do §10.3 + primeiros produtores observados (nativo)

### 13.1 O wrapper RETORNA em execução nativa (FATO) — corrige §10.3

`LWK_EXEC_PROBE_RIP=0x142CBE156,0x142CBE164,0x142CBE17E,0x142CBE181` com
`LWK_NO_SINGLE_STEP=1` (nativo; `driver_status=0xC0000365 crashed=0`):

```
[EXEC_PROBE] index=0 hit=1 rip=0x142CBE156 rax=0x0000000000000001 ... step=0
[EXEC_PROBE] index=1 hit=2 rip=0x142CBE164 rax=0x0000000000000001 ...
[EXEC_PROBE] index=2 hit=3 rip=0x142CBE17E rax=0x000000014004BE84 ...
[EXEC_PROBE] index=3 rip=0x142CBE181  (nunca atingido)
```

- **`init()` (`call 0x142CB5E27`) retorna `EAX = 1`** — não `0`, não `0xD4494E49`.
- Logo o wrapper **não** pega o `ret` de sucesso (`0x142CBE181`) e faz
  `jmp rax` → **`0x14004BE84`** (`.text`).
- `0x14004BE84` é um trampolim: `jmp 0x14019147B` (`.grfn1`), que abre com
  `mov [rsp+8],rcx`.
- **Correção:** o §10.3 ("o wrapper nunca retorna; o `cmp` é morto") vale **só** para
  o run allow-pair (TF-in-região). Em execução **nativa** o wrapper retorna e a
  transição de fase `.riot1 → .text → .grfn1` acontece. O run allow-pair **diverge**
  do nativo aqui.

### 13.2 Onde o C365 aparece pela primeira vez num registrador (FATO)

Varredura de `/tmp/opencode/c365-cpuid.rktrace` (4.213.055 records, PRE_STATE):

```
step=3004799 rip=0x1400DF0CF  r9=0xC0000365   (1ª aparição)
step=3588315 rip=0x1400DF0CF  r9=0xC0000365
step=4171944 rip=0x14061AF1D  rax=0xC0000365
...
```

- A 1ª aparição é **`r9` no callee `0x1400DF0CF`** (o site de log do C365, `.stub0`),
  no **step 3.004.799**.
- O chamador é `0x14022F833`: `ff 15 3f 39 e7 ff` = `call QWORD PTR [0x1400A3178]`.
  `[0x1400A3178] = 0xCC748` (RVA → `INIT`, tabela de nomes de import) → é um **call
  via IAT/VM**.
- Entre o `call` (step 3004798, `rsp=0x6000007FCF40`) e o callee (step 3004799,
  `rsp=0x6000007FD5E0`) o **RSP salta +0x6A0** e `r9` vai de `0` para `C365` **sem
  instrução registrada** → o produtor roda numa **troca de contexto/VM** (o "TF off"
  do §2.1). `r9` é o 4º argumento (MS x64).

### 13.3 C365 não tem literal e não está no codebook D449 (FATO, aritmético)

- `0xC0000365` (4B e 8B LE): **0 ocorrências** em qualquer seção do driver → o valor é
  **computado**. (`0xD4494E49` tem literal: `.grfn1 0x1402202ED` e `.riot1
  0x142CBE165` — o `cmp` do wrapper.)
- `C365 · K⁻¹ mod 2^32 = 0xBAEB7483` com `K=0x5949B3F7`; como `X & 0x7BFFFEAF ≠
  0x7BFFFEAF` (e o mesmo para `0xF6FFBFF7`, `0x7FFFFFBF`, `0xC0000000`), **C365 não é
  `K·(B|seed)`** → usa outro codificador/caminho. Consistente com §1.6.

### 13.4 O "produtor" do step 3004799 é a escrita do bootstatus (FATO)

Parse do import directory de `data/drivers/target_driver.sys`:

```
import dir rva=0xcc000 (off 0xb7a00)
  *** IAT slot 0xa3178 = ntoskrnl.exe!ZwWriteFile
```

Portanto `0x14022F833` = `call [IAT:ZwWriteFile]` e `0x1400DF0CF` é o **stub guest
de ZwWriteFile** (`.stub0`); o salto de `RSP` (+0x6A0) é a transição guest→host
(HOST_RUNTIME, cf. §11.3). `r9=C365` no stub é o **`ApcContext`** (4º arg) da escrita
do `vgkbootstatus.dat` — consistente com §1.2. **Não é o produtor do valor**; é o
primeiro *uso* registrado.

`OBSERVAÇÃO` (a reconciliar): o record imediatamente anterior (`0x14022F833`,
`call [ZwWriteFile]`) mostra `r9=0`, e nada entre `0x14022F804` e o `call` escreve
`r9`. Como um `call` não altera `r9`, a mudança `0→C365` com a troca de pilha indica
ou (a) um **gap de registro na transição guest→host** (a região do stub roda com TF
off), ou (b) efeito de reconstrução de estado do harness. Não promover a produtor sem
confirmar.

### 13.5 CORREÇÃO de §13.4 (o valor NÃO é o `ApcContext` de ZwWriteFile)

`FATO` (exec-probe nativo):

```
rip=0x14022F7F4 (mov r9,[rsp+0x1b0])  r9=0x0   [rsp+0x1B0]=0x0 [rsp+0xD8]=0x0 [rsp+0x1F8]=0x1004
rip=0x14022F833 (call [ZwWriteFile])  r9=0x0   [rsp+0x1B0]=0x0
```

- No `call [IAT:ZwWriteFile]` (`0x14022F833`), **`r9=0`** e o slot `[rsp+0x1b0]`
  (fonte do `mov r9`) é **0**. Logo **C365 NÃO é o `ApcContext`** daquela chamada —
  a leitura da §13.4 estava **errada**.
- `0x1400DF0CF` **não** é o stub de ZwWriteFile: é o **logger** `FUN_1400df087`
  (`.stub0`), que abre lendo `KUSER_SHARED_DATA` (`movabs rax,0xfffff78000000014;
  mov rax,[rax]` = `SystemTime`) para formatar timestamp. `r9=C365` ali é o **4º
  argumento do logger** → é o driver **registrando o próprio status**, não recebendo-o.
- O salto do trace `0x14022F833 (call [ZwWriteFile]) → 0x1400DF0CF (logger)` atravessa
  a região do stub (TF off / pilha host) sem records — o `0x14022F839` (retorno do
  `call`) e o logger **não são atingidos no run nativo** (probe sem hit). Ou seja, o
  run single-step (`c365-cpuid.rktrace`) **diverge do nativo aqui**.

**Leitura correta:** C365 é o **status que o driver computa e registra**; o primeiro
ponto *registrado* é o argumento do logger. O produtor continua sendo o que escreve o
valor antes disso (ainda não localizado).

### 13.6 Confirmação machine-checked do gap (FATO, 2026-10-13)

Artefatos (allow-pair do frame 7: `LWK_TRACE_ALLOW_PAIRS=0x140190161:0x142CBE181`,
`LWK_TRACE_ALLOW_MAX=10000000`; capture `/tmp/opencode/frame7-allow-10m.rktrace`):

- semantics: `/tmp/opencode/frame7-sem/semantic_events.jsonl` (4.100.000 records,
  `--start-idx 1 --end-idx 4100000`; o tail completo tem um record que o decoder
  do Triton não disassembla — ver `proxy.md` 2026-10-13).
- provenance backward: `/tmp/opencode/frame7-r9-c365.*`.

Alvo: `--at-idx 2962680` — o 1º C365 do subtree (`r9` no pre-state de
`0x1400DF0D3`, o logger `FUN_1400df087`). É o **frame 67** do capture completo
(`callsite=0x14022F833`, `target=0x1400DF0CF`, `start_idx=3.596.386`;
`3.596.386 − 633.706 = 2.962.680`).

Resultado (`nodes=3`, `cap_hit=0`):

```text
#2 CALL   value=00000000C0000365 idx=2962678 rip=000000014022F833
          r9 <- call qword ptr [rip - 0x18c6c1]
  #0 EXTERNAL_MEM_INPUT value=UNKNOWN idx=2962678 rip=0x14022F833
          memory input 00000001400A3178 size=8
  #1 INPUT_REG value=UNKNOWN idx=2962678 rip=0x14022F833
          T413748 rsp boundary
```

- `FATO`: a última instrução traçada que altera `r9` para `0xC0000365` é o record
  `idx=2962678` em `0x14022F833` (`call [IAT 0x1400A3178]` = `ZwWriteFile`); o
  record seguinte (`idx=2962679`) já é o logger em `0x1400DF0CF`, com `r9=C365`.
  Não há nenhum record intermediário — exatamente o salto descrito no §13.5.
- `FATO`: as dependências do nó são o **read externo do slot IAT**
  (`0x1400A3178`, valor `UNKNOWN`) e o **boundary do `RSP`**. O tool não encontra
  nenhuma instrução traçada que **compute** o valor.
- Consequência: isto **confirma de forma machine-checked** o "gap de registro na
  transição guest→host" do §13.5 — o produtor não está no stream de instruções
  traçado (é a região do stub/host com TF off).
- `RESSALVA`: este capture é TF-em-região (allow-pair); §13.1 e §13.5 mostram que
  esse caminho **diverge do nativo** no wrapper/logger. O resultado descreve o run
  single-stepped, não o nativo.

### 13.7 Fechamento dos 536 slots do C365 — o cone NÃO reduz (FATO, 2026-10-14)

Método: captura do frame 7 (`frame7-all.rktrace`), cortada em janelas contíguas
de ~1,5M events (`cut-r{1,4}`), caminhada **de trás pra frente** (`r3+r4` → `r2`
→ `r1` → prefixo), com `trace_provenance.py --forward --explain-addr ...
--slot-cache` (cache entre janelas, agora canônico) e `--at-idx` no fim de cada
janela.

Os **536 EAs** que a proveniência do C365 do `idx 5.671.044` deixa como raízes de
memória (`/tmp/opencode/slot-eas.txt`) fecham assim:

| | dos 536 | |
|---|---:|---|
| **1 writer único** (`MEM_WRITE`) | **154** | explicados |
| **`MEM_RANGE_MERGE`** | **372** | os 8 bytes vêm de **≥2 escritas** — sem writer único |
| **`EXTERNAL_MEM_INPUT`** | **10** | raiz fora de toda captura |

`FATO` (não converge): perseguir as byte-origens dos `MERGE` **gera novos
merges** — o cache foi de 150 → 208 → 271 → 323 EAs resolvidos, mas dos **536
originais** só 150 → 153 → 154. A árvore **expande**; não fecha.

`FATO` (os 10 `EXTERNAL_MEM_INPUT`, valor e 1ª leitura): **nenhum é KUSER**.

| EA | seção | 1ª leitura (idx / rip) | valor |
|---|---|---|---|
| `0x1400A3090` | `.rdata` (**IAT `ZwClose`**) | 5.030.549 / `0x14088A4B7` | `FFFFF800107344F0` (ponteiro nt resolvido) |
| `0x1400BCDB0` | `.data` | 3.045.155 / `0x1412B731F` | `0x1004` |
| `0x14025D108` | `.grfn1` (dados) | 3.039.229 / `0x14204E017` | `0x10B` |
| `0x14025D110` | `.grfn1` | 3.039.540 / `0x14204E578` | `0x10B` |
| `0x14025D2E8` | `.grfn1` | 3.039.375 / `0x14204E2C4` | `0x1` |
| `0x14025EA28` | `.grfn1` | 3.039.710 / `0x14204E8B2` | `1AE637D3882C6130` |
| `0x14025EA30` | `.grfn1` | 3.041.543 / `0x1420506A9` | `9D152B9A470A9AB3` |
| `0x14025EA38` | `.grfn1` | 3.041.547 / `0x1420506C5` | `AE55AA4770A81DA2` |
| `0x14025EA40` | `.grfn1` | 3.041.551 / `0x1420506E1` | `6A88031AAAF9553A` |
| `0x14025EA48` | `.grfn1` | 3.041.553 / `0x1420506EA` | `000589BC09020358` |

`FATO` (verificação no PE): lendo os bytes de cada EA na **imagem em disco**
(`data/drivers/target_driver.sys`, VA→RVA→offset **respeitando o `rawsz`**),
**8 dos 10** batem **byte-a-byte** com o valor observado — `.grfn1` (raw-backed,
`rawsz≥vsize`): `1AE637D3882C6130`, `9D152B9A470A9AB3`, `AE55AA4770A81DA2`,
`6A88031AAAF9553A`, `000589BC09020358`, `0x10B`, `0x10B`, `0x1`.

`CORREÇÃO` (o 10º, `0x1400BCDB0`): **não** é constante do PE. RVA `0xBCDB0` está
**fora** da parte raw-backed do `.data` (`rawsz=0x4400` → raw só cobre
RVA `0xAF000..0xB3400`) → o esperado ali é **zero** (virtual não-inicializada), e
o observado é `0x1004` → foi **escrito em runtime**, pelo init do driver, no
**prefixo não capturado**. Uma leitura anterior que reportou
"esperado = `0x0e4ada2285e7e294`" estava errada: o mapa VA→offset ignorava o
`rawsz` e caiu no raw do `.stub0`. Não é mapeamento errado: o RVA é legítimo em
`.data`, e este é o **único dos 10** em seção **gravável/zero-filled** — e o único
que não é constante de imagem.

`FATO` (flags de seção): `.grfn1` = `0x60300060` (R|X|CODE|IDATA, **sem W**) e
`.rdata` = `0x40500040` (R|IDATA, **sem W**) → **read-only**; `.data` =
`0xC0500040` (**com W**). Logo **9 dos 10** não podem ser escritos pelo guest:
o valor só pode vir do que está mapeado (imagem, e o loader no caso da IAT).

`CONSEQUÊNCIA`: a fronteira externa do cone do C365 são **constantes da própria
imagem** (8/10, read-only) + **um campo de runtime** `.data` (escrito no prefixo)
+ um ponteiro de IAT — **não** entrada de runtime de usuário. Somado ao leaf
`movabs` do §13.6, é o que sustenta a leitura de que o C365 é **constante de
compilação codificada em MBA**.

`OBSERVAÇÃO` ("como evitar com uma raiz?"): **não existe conjunto pequeno de
raízes.** 154/536 têm writer único; 372/536 são multi-escrita por construção;
10/536 são constantes de imagem. O C365 é valor **computado sobre estado largo**
— não há ponto único de corte.

`FATO` (limite da janela: o prefixo não foi obtido). Tentando capturar os frames
1–6 (`.riot1` + `__security_init_cookie`) com `LWK_TRACE_FROM_ENTRY=1`, o
`0x140190161` (entrada do frame 7) **não aparece** em 2M steps, com ou sem os
`LWK_TRACE_IGNORE_PAIRS` documentados: com TF ligado desde a entrada o caminho
**diverge** (§13.1 — o wrapper só retorna em execução nativa). Logo os `MERGE`
não foram fechados no prefixo e a captura correta ainda é a do `frame4-skip-10m`
(que roda o `.riot1` nativo).

### 13.8 Constantes, "flags" e o handle — inventário para pesquisa externa (2026-10-14)

Esta seção é auto-contida de propósito: catalogar **o que** cada raiz externa do
cone do C365 é, **como** é lida/usada, e **o que** ainda não sabemos — para
pesquisa cruzada com o material do `libgriffin`.

#### (a) As 10 raízes externas — seção, flags, valor

| EA | seção | write? | valor observado | o que é |
|---|---|---|---|---|
| `0x1400A3090` | `.rdata` (IAT `ZwClose`) | **R** (loader patcheia) | `FFFFF800107344F0` | import resolvido |
| `0x1400BCDB0` | `.data` | **W** | `0x1004` | **handle de arquivo** (ver (c)) |
| `0x14025D108` | `.grfn1` | **R** | `0x10B` | `OptionalHeader.Magic` (PE32) |
| `0x14025D110` | `.grfn1` | **R** | `0x10B` | idem |
| `0x14025D2E8` | `.grfn1` | **R** | `0x1` | contador/booleano |
| `0x14025EA28` | `.grfn1` | **R** | `1AE637D3882C6130` | blob (entropia alta) |
| `0x14025EA30` | `.grfn1` | **R** | `9D152B9A470A9AB3` | blob |
| `0x14025EA38` | `.grfn1` | **R** | `AE55AA4770A81DA2` | blob |
| `0x14025EA40` | `.grfn1` | **R** | `6A88031AAAF9553A` | blob |
| `0x14025EA48` | `.grfn1` | **R** | `000589BC09020358` | blob |

`FATO` (flags de seção): `.grfn1` = `0x60300060` (R|X|CODE|IDATA, **sem W**),
`.rdata` = `0x40500040` (R|IDATA, **sem W**), `.data` = `0xC0500040` (**com W**).
Logo **9/10 não podem ser escritos pelo guest** — o valor só pode vir do que está
mapeado (imagem; o loader, na IAT). O `CDB0` é o único em seção gravável.

`FATO` (PE): os 8 de `.grfn1` batem **byte-a-byte** com a data inicial do PE
(respeitando `rawsz`). Os 5 blobs (`1AE6…`, `9D15…`, `AE55…`, `6A88…`,
`0005…`) e os dois `0x10B` e o `0x1` são **a própria imagem**.

#### (b) `0x1004` — onde aparece, como é lido/usado

`FATO` (grep decodificado no `frame7-all.rktrace`, 5.671.936 records):
- **5.440** records com algum GPR == `0x1004` (`rdx` 1148, `r9` 934, `r13` 784,
  `r14` 520, `r15` 486, `r8` 480, …). 1ª: `seq 39.475`, `rax`, rip `0x14216A1A0`.
- Top RIPs: `0x14296BD4E` / `0x14296BD51` (68× cada) — contexto **MBA ofuscado**
  (`not rcx` / `mov rbx,rcx` / `add rax,0x3` / `scas`), sem compare de flag legível.
- No prefixo (`prefix.rktrace`, 2M): só **39**.
- **380 stores** com `new=0x1004` nos events; os EAs de destino são **slots de
  pilha** `0x6000007Fxxxx` (top: `…FD2A0` 24×, `…FCFE0` 22×, `…FD260` 20×) **e**
  `0x1400BCDB0` (**18×**) — ou seja, o valor é **escrito de volta** na global.

`HIPÓTESE` (inicial, agora refutada como "flags de proteção"): `0x1004` =
`MEM_COMMIT (0x1000) | PAGE_READWRITE (0x4)`.

#### (c) `FATO` decisivo: `0x1004` é o **Handle** de `ZwWriteFile`

No log do harness, o stub recebe esse valor no **1º argumento**:

```text
[GUEST_API_DISPATCH_REGS] guest_va=0xFFFFF80010734410 host_target=0x563befcc725f \
    rcx=0x0000000000001004 rdx=0 ... stack0=0x000000014022F839
[GUEST_API_EXEC] kind=stub guest_va=0xFFFFF80010734410
```

`stack0 = 0x14022F839` é **o retorno do `call [IAT ZwWriteFile]` em `0x14022F833`**
(§13.5). Em `ZwWriteFile(Handle, Event, ApcRoutine, ApcContext, IoStatusBlock,
Buffer, Length, ByteOffset, Key)`, `rcx` é o **`Handle`**.

`CONSEQUÊNCIA`: `0x1004` é o **handle do arquivo** de log/bootstatus, e
`0x1400BCDB0` é a **global que guarda esse handle** — criado no **init**
(prefixo não capturado), por isso a leitura em `idx 3.045.155` não tem write
rastreado antes. Isso **fecha** o `CDB0`: não é constante nem mapeamento errado —
é **estado de I/O** do driver.

#### (d) O que mandar pesquisar (griffin / material externo)

1. Os 5 blobs de `.grfn1` (`1AE637D3882C6130`, `9D152B9A470A9AB3`,
   `AE55AA4770A81DA2`, `6A88031AAAF9553A`, `000589BC09020358`) — aparecem no
   `libgriffin`/`libpefix` como tabela de decodificação? São a "codebook"
   escondida do MBA?
2. A sequência `0x10B` / `0x1` / blobs em `.grfn1` — padrão de **cabeçalho PE
   embutido** (magic + contadores) usado pelo ofuscador?
3. O par `0x1004` (= `MEM_COMMIT|PAGE_READWRITE`) — é coincidência com um handle
   `0x1004`, ou o handle foi alocado com essas flags (i.e., o valor vazou das
   flags para o handle)?
4. A constante do `imul` (`0xD940361D`) e as vizinhas (`0xAC9C3798`,
   `0x389AFFF8`) — estão em alguma tabela pública do griffin?

### 13.9 TF re-arm no host binding — defeito de completude e correção opt-in (harness)

`FATO` (defeito): nos *host bindings* o harness **limpa TF de propósito**
(`EFL &= ~0x100`, hint `HOST_BINDING_ATOMIC`) porque com TF on cada instrução de
libc daria SIGTRAP, e o ramo que **religa** TF só existe para `!host_binding`
(`hint=GUEST_SINGLE_STEP`). O próprio caminho de binding **não** religa TF.
Consequência medida: depois do `call [IAT ZwWriteFile]` (`0x14022F833`) o RKTRACE
pula **15.667 instruções** até o 1º `0x1400DF0CF`; no trecho pós-call,
baseline (frame-7 allow-pair) = 1.206.352 records vs. **3.212.806** no run com
TF forçado no retorno → **≈2,0M instruções (≈62%) fora do baseline**. No run do
frame 7, `[GUEST_API_TRACE_MODE]` = 121, todos `tf=OFF`. TF só volta por
gatilhos **incidentais** (entrada em allow-region, host-swap single-step,
guest pointer-redirect/restore, single-step-after-bp) — nenhum é "no retorno do
stub", então o tamanho do buraco é não-determinístico e, em princípio, ilimitado.

`FATO` (correção, opt-in): no ramo `host_binding` do `GUEST_API_FAULT`, após
limpar TF, armar um HWBP de execução no **endereço de retorno do guest**
(`stack_word = [rsp]` no fault) reusando o mecanismo de step-over já existente
(`open_allow_return_hwbp` + `trace_allow_return_handler`, que religa TF e emite
o pre-state do retorno). O handler de entrada de allow-region tinha ainda um
segundo defeito (`if (g_trace_allow_active >= 0) return;` — a região #0, frame 7,
nunca sai e engolia a região #1), agora contornado por esse caminho.

`FATO` (política, testada): `lwk_tf_rearm_after_host_binding(tf_before,
guest_return_is_guest, return_watch_busy, hwbp_slots_free)` em
`include/runtime/debug_flags.h` + `src/runtime/debug_flags.c`. Regra: **só
re-arma se TF existia antes** (guest ou tracer) **e** o retorno é endereço guest
**e** não há watch ativo **e** há slot de HWBP livre. Exaustivo: das 16
combinações, exatamente `(1,1,0,livre)` → 1. Testes:
`tests/test_debug_flags.c` (`tf_rearm_policy_cases()` + tabela-verdade),
`ctest -R debug_flags` passa.

`FATO` (efeito medido, frame 7): `crashed=0`, `driver_status=0xC0000365`
(inalterado), `steps_captured` **4.169.030 → 7.194.482** (+3.025.452), com 116
bindings religados; o buraco de 15.667 instruções pós-`ZwWriteFile` some. No run
**nativo** (`LWK_NO_SINGLE_STEP=1`) o rearm não liga nada (`GUEST_API_REARM=0`),
ou seja, a política contém a variante que ligaria TF incondicionalmente.

`FATO` (consequência para a investigação): com o trace completo, o 1º
`r9=C0000365` deixa de ser o logger `0x1400DF0CF` e passa a ser uma **carga de
stack**: `seq=5.672.061 0x1402E9ED2 mov r9,[rsp+0x1D8]`. O produtor é
`0x140E67863 imul eax,r15d,0xD940361D` (ver `docs/frame_topology.md`, seção do
MBA do C365). Esses passos estavam no buraco TF-off antes do rearm.

`CORREÇÃO (FATO, código atual)`: o rearm está **obrigatório** no harness
(`tests/test_target_driver_entry_experimental.c` ~9216-9252, sem env); o
opt-in `LWK_MUT_REARM_HOST_RET=1` citado numa versão anterior **não existe** no
build atual. Reprodução confirmada: run `rearm-d`
(`LWK_TRACE_ALLOW_PAIRS=0x140190161:0x142CBE181`) → `steps_captured=7.193.746`,
`crashed=0`, `driver_status=0xC0000365`, `[GUEST_API_REARM]` ativo.

`FATO` (ferramenta): `triton_trace_semantics.py` agora **tolera** um record cujo
opcode o decoder do Triton não disassembla (`[SKIP_UNDECODABLE]`, pula só o
evento daquele passo, mantendo o pareamento pre/post) — antes abortava a extração
inteira. No trace corrigido tolerou exatamente 2 records, que são a **mesma
instrução** (`rip=0x1402674B9`, `idx 6.931.746` e `6.938.706`), logo o skip é
determinístico e seguro. Artefato: `/tmp/opencode/rearm-sem/semantic_events.jsonl`.

### 13.10 E0000050 — handler/reg-file (fatos preservados)

`FATO` (estático): o imediato literal `0xE0000050` aparece **1× em todo o
binário**, em `0x140E687CF` (dentro de `FUN_140E65B6A`, aritmética MBA);
`0xE000006B` idem 1× em `0x141E0539B` (`mov edx,0xE000006B`).

`FATO` (HWBP — corrige conclusão só-trace): `LWK_EXEC_PROBE_RIP=0x140E687CF`
(hw breakpoint de execução, dispara mesmo fora do single-step) → `hits=0`. O
literal é **código morto**, provado por HWBP; ausência no RKTRACE sozinha não
provaria (blocos nativos pulam RIPs). Probe de validação
(`0x1413A0CA4,0x14018AC65,0x14018AD30`) → hits=3.

`FATO` (runtime): o log real do evento `E0000050` ocorre em guest RIP
`0x14018AD30` (`.grfn1`, `call [IAT 0x1400A3090]` = `ZwClose`) com
`rdx=[rsp+0x190]=0xE0000050`, `r9=[rsp+0xc0]=C0000365`, `rcx=0x1004`. O valor
está no **reg-file da VM** em `0x6000007FD9A0`; cadeia de writers (HW write-watch):
`0x142363FCB` ← `[rsp+0x298]=0x7FD618` ← `0x142360684` ← mem `0x7FD988` ←
`0x1401726A2`. O `0xE0000050`/`C0000365` **não têm imediato vivo** (`E0000050`=1×
morto, `C0000365`=0×): são produzidos/transportados pela ISA do VM via o reg-file
em `0x6000007Fxxxx`.

`FATO` (path-dependência): **não existe** conjunto de `LWK_TRACE_IGNORE_PAIRS`
que isole o produtor fiel de `E0000050` — o mesmo produtor muda com a
instrumentação (winF `0x142360684`/`0x142363FCB` vs `0x14061AF35` sob loop-skip).
O HW write-watch pega stores **nativos** mas não os TF single-stepped (ex.: perdeu
`0x142363FCB`, que o probe software pegou); os dois sensores são complementares.
Relatórios: `/tmp/opencode/planA-findings.md`, `/tmp/opencode/planB-findings.md`.

`CONCLUSÃO`: fechar a materialização exige decodificar a ISA/bytecode do VM
(threading dos trampolins), não decompilar uma função. O caminho runtime
(semantic stream + HW watch) permanece o único com valores concretos.

`FATO` (assets estáticos promovidos para persistência): projeto Ghidra e
scripts saíram de `/tmp` para `lwk-tools/ghidra-projects/vgk-seed{,-1}/`
(gitignored) e `lwk-tools/ghidra-scripts/{SeedDisasm,DecompileAddrs,ResolvePopJmp}.java`
(tracked). Alvo: `data/drivers/target_driver.sys`, base `0x140000000`.

### 13.11 Falsificação: injetar `r9` no stub `ZwWriteFile` (FATO)

`FATO` (código): `ZwWriteFile()` em `src/nt/file_stubs.c` é
`__attribute__((ms_abi))` — roda no mesmo ABI do guest — e **retorna sempre
`STATUS_SUCCESS`** (não C365). Patch opt-in `LWK_MUT_ZWWRITE_R9=<hex>` pina um
valor em `r9` via asm imediatamente antes do `return STATUS_SUCCESS` (env ausente
→ nenhum asm).

`FATO` (run nativo, `LWK_NO_SINGLE_STEP=1`): a injeção **funciona** (o valor
chega ao retorno `0x14022F839` do `call`), mas **não muda o terminal**
(`0xC0000365` nos dois) e o sentinela não reaparece em nenhum outro ponto do log
→ **não repassa** para o status. No nativo, os probes `0x1400DF0CF`,
`0x1400DF0D3` e a leitura terminal `0x14061AF15` têm **0 hits** — confirma o
§13.5 (o nativo não passa pelo logger).

## 14. P20 — por que o driver entra no bloco que constrói o C365 (FATO, 2026-10-14)

Contexto: o produtor do C365 é `FUN_140E65B6A` (`0x140E67863 imul eax,r15d,
0xD940361D`). Até aqui sabíamos **como** os bits são construídos; este passo
investiga **por que** esse bloco é selecionado.

Stream: `rearm-d` (allow-pair), janelas semânticas
`/tmp/opencode/p20/wide` (`5.640.000..5.667.700`) e `/tmp/opencode/p20/sem`.

### 14.1 A entrada do produtor é um next-block pointer no workspace (FATO)

```
5666956  0x142ADE68D  mov [rsp+0x380], r8        ; write EA 0x6000007FD7F8 = 0x140E65B6A
5669107  0x142AE0ABC  mov r13,[rsp+0x380]        ; read  EA 0x6000007FD7F8 = 0x140E65B6A
5669417  0x142AE0F32  add r8, rdx                ; r8 = 0x140E65B6A  (rdx-5)
5669428  0x142AE0F4F  jmp r8                      ; -> FUN_140E65B6A (tail dispatch)
```

`CORREÇÃO` de uma nota anterior: o slot é **`0x6000007FD7F8`** (não `0x7FD7E0`);
com rsp local `0x7FD478`, é `[rsp+0x380]`.

### 14.2 O seletor é um `cmovne` (control dependency) (FATO)

```
5666948  0x142ADE65F  movabs rdx, 0x3F69D99618406682
5666949  0x142ADE669  imul   rdx, r10          -> rdx = 0x140E65B6A   (alvo TRUE)
5666950  0x142ADE66D  movabs r8,  0x0388864BD092592E
5666951  0x142ADE677  imul   r8,  r10          -> r8  = 0x14182F006  (alvo FALSE)
5666952  0x142ADE67B  test   r9b, bl           -> ZF = 0   (r9b & bl != 0)
5666955  0x142ADE689  cmovne r8, rdx           -> r8 = 0x140E65B6A
5666956  0x142ADE68D  mov    [rsp+0x380], r8   -> next block = 0x140E65B6A
```

- Inputs do teste: `r9b = 0x01` (`mov r9d,edx` @ `0x142ADE5E3`), `bl = 0x01`
  (`or bl,cl` @ `0x142ADE492`) → `0x01 & 0x01 = 0x01 ≠ 0` → ZF=0 → **0x140E65B6A**.
- Os dois alvos são **blocos `.grfn1` com o mesmo prólogo**
  (`push r15..rbx; sub rsp,0x3a0`):
  `0x140E65B6A` (verdadeiro) e `0x14182F006` (falso).

`LEITURA`: existe uma **decisão de controle** que escolhe entre dois blocos VM a
partir de `(r9b & bl) != 0`. Isto é a primeira **condição de seleção** ligada ao
bloco produtor do C365. A **semântica** da condição (de onde vêm `bl`/`cl` e
`r9`/`edx`, e o que o outro bloco faz) ainda **não** foi recuperada.

### 14.3 Próximo

1. Recuperar a origem de `bl` (`or bl,cl`) e de `r9`/`edx` (`mov r9d,edx`) — os
   **inputs da condição**.
2. Determinar o que o bloco alternativo `0x14182F006` faz e se ele também produz
   status: se os dois caminhos convergem ou divergem no status final.
3. Só então ligar a condição ao ambiente do Windows (a pergunta "por que o
   DriverEntry falha").

`LIMITE`: a cadeia `next-block pointer` → `jmp` foi verificada por EAs e valores
na mesma ocorrência; a condição é um `cmovne` **observado**, não uma
reconstrução simbólica da dependência.

## 15. Predicado do seletor, mutação causal e limite do watch (2026-10-15)

Procedimento: `docs/grfn1_investigation_sop.md`. Região: `rearm-d` (allow-pair
`0x140190161:0x142CBE181`, seq 0 em `0x140190161`, 7.193.746 steps) — subtree do
frame 7 (`docs/frame_topology.md`); contém o produtor em ~5,67M. Diverge do nativo.

### 15.1 Terminal e ramo no nativo (FATO, no-step `LWK_NO_SINGLE_STEP=1`)

- `0x142ADE689` (`cmovne r8,rdx`) executa com ZF=0, `r9=1`; o store em
  `0x142ADE68D` e o `jmp r8` em `0x142AE0F4F` levam a `0x140E65B6A` (produtor).
- `0x14182F006` **nunca** é executado no nativo.
- Terminal: `driver_status=0xC0000365`, `crashed=0`, `steps=0` (run no-step).

### 15.2 Predicado corrigido (FATO, `objdump` + RKTRACE)

A entrada anterior (§14.2) estava incompleta. O `bl` não vem só de `or bl,cl`:

```
142ADE47C  bt   r9, 0x3c          ; CF = bit60(r9)
142ADE481  setae r11b             ; r11b = !bit60(r9)
142ADE534  mov  edx, r11d         ; edx = !bit60(V)      (seq 5666896)
142ADE5E3  mov  r9d, edx          ; r9 = !bit60(V)       (seq 5666928)
142ADE485  test dl, dl
142ADE487  sete cl                ; cl = (dl == 0)  -> 1 (dl=0 observado)
142ADE48A  bt   r8, 0x39          ; CF = bit57(r8)
142ADE48F  setae bl               ; bl = !bit57(r8)
142ADE492  or   bl, cl            ; bl = 1 (cl=1)
142ADE67B  test r9b, bl           ; ZF = (r9b & bl) == 0
142ADE689  cmovne r8, rdx         ; toma produtor se ZF=0
```

- `V = [0x6000007FD950]` (`mov r8,[rsp+rcx+0x3c8]` em `142ADE284`, `mov r9,r8`
  em `142ADE29E`; `rsp=0x6000007FD478`). Valor no uso: `C100A6610404379E`.
- **Efeito líquido:** o produtor é tomado se `bit60(V) == 0`. Com `bit60(V)=1`
  o caminho vai a `0x14182F006`.
- **CORREÇÃO (2026-10-18, trace semântico `rearm-d`, `/tmp/opencode/p20/wide`):**
  a leitura de um bit só acima está **incompleta**. O `sete cl` (idx 5666864,
  `0x142ADE487`) executa **antes** de `mov edx,r11d` (idx 5666896,
  `0x142ADE534`); logo `cl` **não** deriva de `!bit60(V)`, e sim de
  `(low8(rdx) == 0)`. No caso observado `!bit57(r8) = 0`, então foi o termo `cl`
  que forneceu o `1` de `bl`. Predicado exato: **protótipo tomado sse
  `!bit60(V) && (!bit57(r8) || low8(rdx) == 0)`**. Modelo verificável:
  `lwk-tools/griffin_cmov_selector.py`
  (teste `lwk-tools/tests/test_griffin_cmov_selector.py`, 10 casos).
- Não há semântica conhecida para `bit60(V)` (FATO: só o valor; o significado é
  HIPÓTESE).

### 15.3 Mutação causal (FATO, nativo)

`LWK_EXEC_PROBE_FLIP_ZF_RIP=0x142ADE689` inverte ZF no contexto do sinal do probe.

| run | caminho | terminal |
|---|---|---|
| baseline | `0x142ADE689 → 0x142ADE68D → 0x140E65B6A` | `0xC0000365` |
| flip ZF | `0x142ADE689 (zf 0→1) → 0x142ADE68D → 0x14182F006` | `0xC0000005` |

Leitura: o ramo **determina** o terminal. A AV no bloco `0x14182F006` pode ser
falha do driver ou gap do modelo LWK. **HIPÓTESE**, não investigada.

### 15.4 Watch de escrita (HWBP) — método corrigido e limite

Erros corrigidos neste ciclo:
- EA com 13 dígitos (`0x60000007F…`) era erro de transcrição; o correto é
  `0x6000007FD…` (12 dígitos). Corrigido em 44 ocorrências nos docs.
- Arme falhava por `region=UNKNOWN` antes do stack ser registrado; agora arma no
  primeiro hit do exec-probe (`LWK_HWWRITE_ARM_AT_PROBE=1`), com tradução linear
  do stack como fallback.

Limite confirmado com controle:
- `0x6000007FD9D8` (slot de status, escrito pelo driver em `0x140E6872F`):
  27 hits, todos de harness/libc (`rip` `0x55…`/`0x7F87…`). **Nenhum** store do
  driver (`rip` `0x14…`).
- `0x6000007FD950` (slot V): 4 hits em 7,19M passos, nenhum do driver.
- Logo, o miss de V **não** prova que o driver não o escreve.

### 15.5 Próximo

1. Explicar o RAX no writer `0x141224457` com `trace_provenance.py` na semântica
   focal já existente, sem novo trace global.
2. Relacionar o valor de V às dependências do predicado e confirmar o último
   writer de ZF.
3. Só classificar folhas ambientais se o slice focal apontar para elas; não
   expandir automaticamente o cone MBA.
4. Investigar a AV `0xC0000005` do ramo `0x14182F006` (é do driver ou do modelo?).

### 15.6 Writer de V achado (FATO, scan semântico `4.240.000..4.380.000`, `rearm-d`)

```
4277729  0x141220D99  lea rsi,[rsp+r8]           ; rsp = 0x6000007FD478
4277730  0x141220D9D  add rsi,0x4d8              ; rsi = 0x6000007FD950 (= rsp+0x4d8)
4277731  0x141220DA4  mov [rsp+0x270],rsi        ; slot 0x6000007FD5D8 = V
4279089  0x14122259E  mov [rsp+0x2c0],r10        ; slot 0x6000007FD628 = C100A6610404379E
4279168  0x1412226CA  mov [rsp+0x270],rcx        ; slot 0x6000007FD5D8 = not(V)
4279162/4279165  ...  rcx = not(V) via rcx=(rsp+0x4d8+...)*rdx (MBA)
4280787  0x141224444  mov rdx,[rsp+0x270]
4280790  0x141224457  mov [rdx],rax              ; ESCRITA EM V = C100A6610404379E
```

- O **endereço** V é um slot da frame da VM (`rsp+0x4d8`), não um ponteiro de
  ambiente. FATO.
- O **valor** é uma cadeia MBA (AND/NOT/ADD/IMUL) sobre slots da frame:
  `[rsp+0x1f0]`, `[rsp+0x158]`, `[rsp+0x210]` e os slots
  `0x6000007FD860/D890/D8D0/DA30` (sem writer na janela `4.24M..4.38M`).
  Ou seja, o valor depende de estado da VM escrito antes.
- Dimensão do `bit60`: continua **não** classificado (HIPÓTESE: MBA de constantes
  e estado da VM; a folha ambiental ainda não apareceu).
- Próximo: scan para trás dos slots acima (`docs/grfn1_investigation_sop.md`).

### 15.7 Scan para trás concluído (OBSERVAÇÃO, 2026-10-15)

`/tmp/opencode/p21/back2/summary.txt` registra janelas contíguas de 140k desde
`4.240.000` até `600.000` (cgroup `MemoryMax=3G`, sem swap, Python 3.10,
`jobs=2`). Foram coletadas escritas nos slots `7FD628`, `7FD5D8`, `7FD860`,
`7FD890`, `7FD8D0`, `7FDA30` e `7FD558`.

O resultado **não fecha** a origem de `V`: mostra writers repetidos em blocos/ciclos
da VM, não uma única definição dominante. Os slots `7FD860/890/8D0/DA30/7558`
precisam ser ligados ao seu próprio reaching writer e depois classificados em
folhas. Não inferir constância do `bit60` pelo valor repetido em uma ocorrência.

O SOP ajudou operacionalmente: a topologia escolheu o frame 7 e `rearm-d` (a
captura curta não chegava ao seletor); a verificação de seq/EA delimitou a busca;
o scan para trás localizou o store de `V` sem fazer HWBP, cujo teste-controle
mostrou não capturar stores do driver; a mutação nativa separou efeito causal do
predicado da semântica desconhecida do ramo alternativo. Procedimento atualizado
em `docs/grfn1_investigation_sop.md`.

### 15.8 Provenance focal de RAX e ligação ao seletor (FATO observado, 2026-10-15)

Foi reutilizada a semântica pré-existente de
`/tmp/opencode/p21/back/w_4240000/semantic_events.jsonl` (gerada de
`/tmp/opencode/rearm-d.rktrace`, faixa `4.240.000..4.380.000`) e a janela
`/tmp/opencode/p20/wide/semantic_events.jsonl` para o seletor. Não foi criada
captura nova. `chain-slice.rktrace` não está presente nesta máquina; não foi
substituído silenciosamente pelo `frame7-all.rktrace`.

Comando focal (Python 3.10.14; cgroup `MemoryMax=1800M`, `MemorySwapMax=0`):

```text
lwk-tools/trace_provenance.py /tmp/opencode/p21/back/w_4240000/semantic_events.jsonl \
  --at-idx 4280790 --at-rip 0x141224457 --explain-reg rax \
  --max-depth 12 --max-nodes 120 --max-leaf-visits 200 \
  --out-prefix /tmp/opencode/v4280790/prov/rax
```

Resultado: 140.001 eventos, `target_idx=4280790`, TID `495495`, 1.280 nodes,
`cap_hit=0`; o output está em `/tmp/opencode/v4280790/prov/`. No próprio
`rearm-d.rktrace` (PRE_STATE), idx `4.280.790`, RIP `0x141224457`:
`RAX=0xC100A6610404379E`, `RDX=0x6000007FD950`. O reaching definition imediata
é `idx 4.280.789`, `0x14122444F mov rax,[rsp+0x2c0]`; a semântica focal segue o
slot até `idx 4.279.089`, `0x14122259E mov [rsp+0x2c0],r10`, e então para uma
expressão MBA com raízes de fronteira/leituras desconhecidas. **Origem ambiental
de RAX não fechada.** Isso é suficiente para fechar o hop de RAX, sem expandir
as 158 folhas do slice mais amplo iniciado em outra captura.

O slice antigo `/tmp/opencode/cut-r3-c365.*` foi explicitamente excluído como
prova desse hop: sua semântica vem de `/tmp/opencode/frame7-all.rktrace`, TID
`451059`, não de `rearm-d` (TID `495495`). Embora endereços/valores coincidam,
não importamos reaching-writers entre essas capturas.

Ligação ao seletor, no mesmo `rearm-d` e TID `495495` (janela existente
`p20/wide`):

```
5666624  0x142ADE03F  mov rax,[rsp+0x4d8]   EA 0x6000007FD950 = C100A6610404379E
5666862  0x142ADE47C  bt r9,0x3c            r9=V; bit60(V)=0, CF=0
5666863  0x142ADE481  setae r11b            resultado=1
5666896  0x142ADE534  mov edx,r11d          edx=1
5666928  0x142ADE5E3  mov r9d,edx           r9=1
5666866  0x142ADE48A  bt r8,0x39            r8=024624211200BA9B; CF=1
5666867  0x142ADE48F  setae bl              bl=0
5666864  0x142ADE485  test dl,dl            dl=0; ZF=1
5666865  0x142ADE487  sete cl               cl=1
5666868  0x142ADE492  or bl,cl              bl=1
5666952  0x142ADE67B  test r9b,bl           1 & 1; ZF=0 (último writer de ZF)
5666955  0x142ADE689  cmovne r8,rdx         consome ZF=0; escolhe 0x140E65B6A
```

Confirmação independente de ocorrência/registradores via RKTRACE e semântica:
`/tmp/opencode/p20/wide/semantic_events.jsonl`; resultados da provenance focal
de `r9` e `rbx` em `/tmp/opencode/v4280790/prov/selector-{r9,rbx}.*`. **Conclusão
observada:** o valor carregado de V participa do predicado por `BT`/`SETAE` e
alimenta `r9b`; o último writer de ZF é `TEST r9b,bl`, não `OR bl,cl`.

Limite da provenance: `SETAE r11b` grava `1` quando o pre-state de `r11b` já é
`1`; o JSON semântico não reporta essa escrita de mesmo valor em
`changed_regs`. Por isso o grafo isolado de `r9` pode apontar a definição anterior
de `r11`; esse hop foi confirmado pelo encoding, CF derivado do valor do BT e
pre-states do RKTRACE, não pelo grafo sozinho. Flags do RKTRACE são zero/não
capturadas; o CF/ZF acima são derivados da ISA e dos operandos concretos.

### 15.9 Recuo focal de RAX: origem ainda não ambientalmente classificada (2026-10-15)

Para não encerrar a análise na fronteira do slice inicial, foram geradas janelas
semânticas contíguas adicionais do mesmo `/tmp/opencode/rearm-d.rktrace`, TID
`495495`: `2.660.000..2.800.000`, `2.800.000..2.940.000`,
`2.940.000..3.080.000`, `3.030.000..3.170.000`,
`3.820.000..3.960.000`, `3.960.000..4.100.000` e
`4.100.000..4.240.000`. Os outputs estão sob
`/tmp/opencode/v4280790/sem/`; provenance focada sob
`/tmp/opencode/v4280790/prov/`, sempre com `MemoryMax=1800M` e sem swap.

O recuo confirmou estes hops no mesmo trace:

```text
idx 4.280.789  load [rsp+0x2c0] -> V = 0xC100A6610404379E
idx 4.279.089  writer do slot [rsp+0x2c0]
idx 4.274.357  read 0 em EA 0x6000007FD900
idx 3.035.194  0x140CCAF33 grava RDX=0 em EA 0x6000007FD900
idx 3.035.193  RDX vem de [rsp+0x1c8] = EA 0x6000007FD678
idx 3.033.452  zero é produzido por AND r9d,0x63
idx 3.030.638  R8=0x76EE55CEBA3A1431 é carregado de EA 0x6000007FD708
```

O zero em `7FD900` é, portanto, uma store observada no caminho MBA, não um
zero de inicialização presumido. A proveniência focal de `RDX` chega a
`0x76EE55CEBA3A1431` e a uma raiz de memória em `7FD708`; a cadeia também
contém outros estados intermediários de frame. Uma leitura desse valor ocorre
em `0x140218A18`, dentro de `.grfn1` (bytes observados por `objdump`), logo esse
operando é dado/imagem embutido, não uma API ambiental.

O valor `0xFFFF900000002000` também foi rastreado em outra cadeia de cópias e
lido em `0x6000007FDF80` no `idx 2.976.412`. Essa cadeia de cópias **não** foi
ligada ao cálculo em `[rsp+0x2c0]`. **Porém**, na expansão completa de §15.11 o
mesmo valor aparece **dentro** do cone de V, lido em `0x6000007FD8D0`
(`idx 4.278.304`, `rip 0x14122194C`) e somado em `0x14122196A` — ver a correção
em §15.11. Ou seja: pertence ao cone de V, mas influência sobre o bit 60 não foi
demonstrada (os A/Bs de relocação mantiveram V igual).

Conclusão: conhecemos o reaching definition imediato de V e parte da cadeia
anterior (incluindo o zero gravado/lido em `7FD900` e inputs MBA), mas não
fechamos a expressão até suas raízes nem demonstramos por que ela resulta neste
valor. Tampouco demonstramos que o zero em `7FD900` determine o bit 60: ele é um
antecedente observado numa trilha parcial, não uma causa seletora estabelecida.
A causa do valor/bit de V continua **aberta**. Artefatos principais:

```text
/tmp/opencode/v4280790/prov/rax-contiguous.*
/tmp/opencode/v4280790/prov/input-7fd708.*
/tmp/opencode/v4280790/prov/slot-7fd900-3960000.*
/tmp/opencode/v4280790/prov/slot-7fd920-forward.*
/tmp/opencode/v4280790/prov/slot-7fdb40-forward.*
/tmp/opencode/v4280790/prov/slot-7fdf30-forward.*
/tmp/opencode/v4280790/prov/slot-7fdf80-2660000-forward.*
```

### 15.10 HWBP no stack guest e A/B do arena (descritor)

O `HW_BREAKPOINT_W` canônico foi armado com a EA guest `0x6000007FDF80`
(`LWK_HWWRITE_EA`); o harness traduziu a EA para o backing host. Neste Linux, o
stack guest foi registrado em `0x600000000000` com mapeamento host na mesma VA;
`0x141...` identifica o módulo/código guest, não todas as VAs guest. O primeiro
setup do watch, antes do stack existir, falhou com `region=UNKNOWN`; armado no
probe de entrada `0x142CBE13C`, funcionou.

FATOS observados no `rearm-d` (TID `495495`) e reproduzidos por HWBP no no-step.
O slice semântico `1..1.476.411` **contém esses writers**; o scan canônico
`--value 0xFFFF900000002000` produziu os `WRITE-HIT`s abaixo:

```text
idx 1       RBX=0xFFFF900000002000 -> INPUT_REG (fronteira anterior ao trace)
idx 19      0x1401726AE: [rsp+0x1C0] = RBX -> EA 0x6000007FDF40
idx 6078    0x1404C7AB1: [RAX+RCX] = R15 -> EA 0x6000007FDF00
idx 7576    0x142B6268C: [rsp+0x140] = RAX -> EA 0x6000007FD9E8
            RAX veio do frame slot [rsp+0x4D8+0x180] = 0x7FDF00
idx 8575    0x142B6389B: [rsp+0x3E0] = R8 -> EA 0x6000007FDC88
            R8 = R11*[rsp+0x140] + R12*[rsp+0xE8]; no HWBP: R11=1, R12=0
idx 10958   0x142B65F37: [R13] = RAX -> EA 0x6000007FDF80
            RAX veio de [rsp+0x3E0] (EA 0x6000007FDC88)
idx 2976412 mov rax,[r11]: lê 0x6000007FDF80 em 0x14047E724
```

HWBP independente observou o store guest em `0x142B65F37` (RIP pós-store
`0x142B65F3B`, `RAX=0xFFFF900000002000`, `R13=0x6000007FDF80`). Watchpoints
focados nos slots fonte viram stores em `0x142B6389B` (`[rsp+0x3E0]`),
`0x142B6268C` (`[rsp+0x140]`) e `0x1404C7AB1` (`[rax+rcx]`, fonte `R15`). No
probe em `0x142B62667`, `[rsp+0x70]=0x180`; portanto o load dinâmico seguinte
endereça `[rsp+0x658]`, que contém o valor copiado para `[rsp+0x140]`. O slice
confirma tanto esse store em `0x7FDF80` (`idx 10.958`) quanto o store anterior
em `0x7FDF00` (`idx 6.078`). A cadeia dos writers dentro do slice está fechada;
somente a origem de `RBX` antes de `idx 1` permanece fora do trace.

Classificação do ponteiro: é o endereço guest do descritor `UNICODE_STRING`
de `DriverEntry.RegistryPath`, não o próprio `V`. O harness monta o descritor e
buffer em `setup_guest_entry_arguments()`; a entrada observada passa o
descritor em `RDX` e depois ele aparece como argumento de
`RtlDuplicateUnicodeString` (`RCX=3`).

Este resultado é independente da cadeia de V acima. Contrafactual focal de endereço, no-step, com probe em
`0x141224457`: mover `LWK_GUEST_OBJECT_ARENA_BASE` do default para
`0xFFFF900010000000` e `0xFFFFA00000000000` mudou o descritor observado,
respectivamente, para `0xFFFF900010002000` e `0xFFFFA00000002000`; em ambos,
`RAX` no writer de `V` permaneceu **exatamente**
`0xC100A6610404379E` (bit 60 = 0), e o terminal continuou C365 com
`crashed=0`. Portanto, as relocações testadas do arena/ponteiro **não alteraram
V**. Isso é relevante porque §15.11 mostra que o valor do descritor **é** lido e
somado dentro do cone de V (`0x7FD8D0`, `idx 4.278.304` → `add rdx,rcx`,
`idx 4.278.308`): logo ele pertence ao cone, mas essas relocações não mudaram o
valor final de V nem seu bit 60. A contribuição do descritor ao bit 60 continua
não demonstrada (possivelmente mascarada pela mistura).

O stepped focal `LWK_TRACE_FROM_ENTRY=1`, cap 20.000, também capturou o store
em `0x142B65F37` (passo 19.998), sem crash; é prefixo capped, não comparação
completa de estado. Slice/provenance e logs:

```text
/tmp/opencode/v4280790/sem/w_1/                       # idx 1..1.476.411
/tmp/opencode/v4280790/prov/scan-ffff900000002000-w1.*
/tmp/opencode/v4280790/prov/init-rbx-idx1.*
/tmp/opencode/hwbp-slot-nostep.log
/tmp/opencode/hwbp-srcslot-nostep.log
/tmp/opencode/hwbp-root3-nostep.log
/tmp/opencode/hwbp-root4-nostep.log
/tmp/opencode/hwbp-slot-stepped-20k.log
/tmp/opencode/vprobe-baseline-nostep.log
/tmp/opencode/vprobe-arena-shift-nostep.log
/tmp/opencode/vprobe-arena-high-nostep.log
```

Próximo foco: continuar a provenance do cálculo que grava V, fechar seus inputs
MBA/raízes anteriores e testar quais inputs alteram especificamente o bit 60.
O zero em `0x7FD900` e os estados `0x7FD678`/`0x7FD708` são antecedentes
observados na trilha parcial, não causas seletoras estabelecidas. A causa do
valor/bit de V continua **aberta**. Ver a correção de §15.11 sobre o descritor
`0xFFFF900000002000`, que **aparece** no cone de V (mas sem sensibilidade
demonstrada).

### 15.11 Estado factual da cadeia de V e limites de ferramenta (2026-10-15)

Correções factuais após auditoria dos artefatos (`grep` em `docs/` e nos logs,
leitura de `prov/*.leaves.txt`/`explain.txt`):

- **Bit 60 de `V` = 0** (nibble alto `0xC` = `1100`). A descrição anterior com
  `bit60=1` estava errada; o `BT r9,0x3c` de §15.8 produz `CF=0` coerente com
  isso.
- **HWBP nunca foi armado no slot de V.** Todos os `[HWWRITE_REQUEST]` dos logs
  usaram apenas `0x7FD9E8`, `0x7FDC88`, `0x7FDF00` e `0x7FDF80`, todos com
  filtro `value=0xFFFF900000002000`. Não existe watch em `0x6000007FD950` nem
  filtro `0xC100A6610404379E` em `docs/` ou nos logs.
- **HWBP não é a ferramenta do que falta.** O trecho não resolvido de V é
  computação em registrador (MBA), não um store; um watch de escrita só
  re-observa o writer já conhecido `0x141224457` ou stores que a provenance já
  mostra. Ele não vê o `imul/shr/not/and`.

Onde a provenance de V **de fato** parou (FATO, `prov/rax-contiguous.*`, sobre
`v4280790/sem/w_4100000` + `p21/back/w_4240000`, idx `4.100.000..4.280.790`):

```text
idx 4.280.789  rax <- [rsp+0x2c0] EA 0x6000007FD628 = C100A6610404379E
idx 4.279.089  [rsp+0x2c0] <- r10; r10 = sub/add/and/not/xor + imul/shr
               (misturador 0x1412224E0..0x14122259E)
```

A cadeia do zero (`prov/store-7fd900-rdx.*`) é data-dependent, não constante:

```text
idx 3.035.194  0x140CCAF33 grava rdx em 0x6000007FD900
idx 3.035.193  rdx <- [rsp+0x1c8] EA 0x6000007FD678
idx 3.033.452  r9d <- and r9d,0x63
idx 3.033.448  r8 <- shr r8,0x21; depois not r8d
idx 3.030.638  r8 <- [rsp+0x478] EA 0x6000007FD928
               origem: 0x6000007FD708 = 0x76EE55CEBA3A1431 (INPUT na borda)
```

Conferência ISA: `0x76EE55CEBA3A1431 >> 0x21 = 0x3B772AE7`; `NOT` (32b)
`= 0xC488D518`; `0xC488D518 & 0x63 = 0` porque `0x18 & 0x63 = 0`. Logo o zero
sai de um teste de bits do valor externo, coerente com a ISA.

**Por que a provenance "parou":** `prov/rax-contiguous` rodou com o default
`--max-nodes=400`; a árvore de explicação saturou (`leaves ... visited=200`),
então o MBA **não foi expandido**, não é que ele seja irredutível. Reexecução
com expansão (`prov/v-mba-full.*`, `--max-depth 200 --max-nodes 5000000
--max-leaf-visits 1000000`, mesmos dois arquivos) deu
`leaf_count=201 const_count=1656 visited=105065`, `warnings=0`.

**Correção importante — o descritor ESTÁ no cone de V.** Na expansão completa,
`0xFFFF900000002000` aparece como `EXTERNAL_MEM_INPUT` em `0x6000007FD8D0`,
`idx 4.278.304`, `rip 0x14122194C` (`mov rcx,[rsp+rcx+0x4d8]`), e é **somado**
ao resultado em `idx 4.278.308`, `rip 0x14122196A` (`add rdx,rcx`). Portanto a
frase anterior de que a cadeia do descritor é "separada" de V estava errada:
o valor é lido e usado na mistura que termina em V.

Isso **não** prova que o descritor determine o bit 60: (a) a folha é
`EXTERNAL_MEM_INPUT` (writer não rastreado dentro da janela); (b) o A/B de
relocação do arena mudou o descritor e manteve `V=0xC100A6610404379E` idêntico.
Ou seja, pertinência ao cone ≠ sensibilidade. A contribuição do descritor ao
valor final (e ao bit 60) pode estar mascarada pela própria mistura
(`not/and/shl/imul`), e isso não foi resolvido aqui.

Sanidade da análise (faz sentido?): as instruções do `explain` batem com o
`objdump` de `0x141221900..0x1412219xx` (ex.: `movabs rcx,0x94c28dfd7f1e4a0f`
em `0x141221930`, `imul ecx,ebp,-0xb` em `0x141221910`, `add rdx,rcx` em
`0x14122196A`), e `warnings=0`. Porém a redução **não é estreita**: 201 raízes
incluem 124 `EXTERNAL_MEM_INPUT`, 65 `OBSERVED_MEM_CHANGE` e 8 `INPUT_REG`;
21+21+21 mudanças vêm de escritas de 1 byte em `0x7FD4xx` por `0x14069D119/
D48E/D4A3` e 21+21+21 de `0x14069E254/E289/E294` em `0x7FCFxx`. Muitas dessas
são falhas de rastreio dentro da janela (raízes sem writer atribuído), não
necessariamente dependências reais de V — por isso a redução não fecha a causa.

Artefatos desta seção:

```text
/tmp/opencode/v4280790/prov/rax-contiguous.{explain,leaves,frontier.json,summary}.*
/tmp/opencode/v4280790/prov/v-mba-full.{explain,leaves,frontier.json,summary,run.log}
/tmp/opencode/v4280790/prov/store-7fd900-rdx.*
/tmp/opencode/v4280790/prov/input-7fd708.*
/tmp/opencode/p21/back2/                # janelas contíguas 600k..4.24M
```

### 15.12 Relevância do descritor e famílias de raízes do cone de V (2026-10-15)

Relevância do `0xFFFF900000002000` ("FFF9"): **nenhuma demonstrada acima das
outras raízes.** Ele é **1 de 201** raízes; o único traço que o distingue é
histórico (aparece no log como descritor `RegistryPath`, por isso foi notado
antes). A provenance não o coloca em posição especial, e o único teste direto
sobre ele (A/B de relocação do arena, §15.10) deu **negativo**: mudou o valor e
`V=0xC100A6610404379E` ficou idêntico. Não há motivo baseado em evidência para
seguir o FFF9 em vez das outras 200 raízes.

Composição das 201 raízes de `prov/v-mba-full.leaves.txt`:

```text
124  EXTERNAL_MEM_INPUT
 65  OBSERVED_MEM_CHANGE
  8  INPUT_REG
  4  MEM_READ
```

**Famílias repetidas (mesmo RIP).** Agrupando por RIP, a maior parte do cone são
padrões periódicos, não dependências únicas:

```text
21x EXTERNAL_MEM_INPUT  0x14069D119  21 EAs 1 byte 0x7FD4D8..0x7FD4EC (passo +1)
21x EXTERNAL_MEM_INPUT  0x14069D48E  21 EAs 1 byte 0x7FD4A3..0x7FD568
21x EXTERNAL_MEM_INPUT  0x14069D4A3  21 EAs 1 byte 0x700000018587..0x70000001859B
15x EXTERNAL_MEM_INPUT  0x14069D26D  15 EAs 1 byte 0x7FD4AE..0x7FD59A
21x OBSERVED_MEM_CHANGE 0x14069E254  sempre 0x7FCF90
21x OBSERVED_MEM_CHANGE 0x14069E289  sempre 0x7FCF80
21x OBSERVED_MEM_CHANGE 0x14069E294  sempre 0x7FCF88
```

Fato estrutural medido: **todas as famílias de 21 ocorrências têm passo de índice
exatamente `7177`** (o de 15 tem passo `7177` com buracos de `21531 = 3×7177`).
Ou seja, o cone de V é dominado por um **laço de período ~7177 passos** que itera
~21 vezes na janela `4.100.000..4.248.000`, escrevendo um byte por iteração em
slots `0x7FD4xx`/`0x7000000185xx` e reescrevendo o estado `0x7FCF80/88/90`
(`0x7FCF90` alterna `0520483270A31504` ↔ `0520483070A31504`).

Leitura: esses 126/201 (6×21) são artefato de rastreio de um laço, não entradas
únicas de V. As folhas são `EXTERNAL_MEM_INPUT` (`size=1`, `missing_bytes=1`) ou
`OBSERVED_MEM_CHANGE` porque o tool não ligou writer a essas escritas de 1 byte /
mudanças. Portanto a redução de V inclui ruído de laço; caracterizar cada família
é pré-requisito para escolher o que atacar.

Artefato de dados desta seção: agrupamento derivado de
`/tmp/opencode/v4280790/prov/v-mba-full.leaves.txt`.

### 15.13 Comportamento das famílias de raízes (2026-10-15)

As sete famílias repetidas de §15.12 não são entradas únicas: são operações de
um mesmo laço de mistura byte-a-byte, com período `7177` e ~21 iterações, sobre
a frame guest. Estáticas conferidas por `objdump`:

```text
0x14069D119  movzx eax, byte ptr [r14]        ; lê 1 byte (r14 = [rsp+0x80])
             add al, r11b ; mov byte ptr [rcx], al   ; RMW de byte
0x14069D26D  movzx ecx, byte ptr [rcx]        ; lê 1 byte
0x14069D48E  movzx r8d, byte ptr [r12]        ; lê 1 byte
0x14069D4A3  movzx r9d, byte ptr [rcx]        ; lê 1 byte; depois not/and (mix booleano de byte)
0x14069E254  mov rax, qword ptr [rsp+0x190]   ; lê 8 bytes (cauda do laço)
0x14069E289  mov rax, qword ptr [rsp+0x180]
0x14069E294  mov rsi, qword ptr [rsp+0x188]
```

A cauda do laço (`0x14069E220..0x14069E2AD`) é mistura de bits clássica:
`movabs 0x5555555555555555` (máscara de bits alternados) e
`movabs 0xaaaaaaaaaaaaaaab` (inverso modular de 3) com `imul/not/and/add` sobre
os slots `[rsp+0x1e8]`, `[rsp+0x190]`, `[rsp+0x180]`, `[rsp+0x188]`, `[rsp+0x1f0]`.
O `0x14069D26D` tem `call 0x14069d2a1`/`jmp 0x14069ca85` na vizinhança, característico
de laço/interpretador.

Comportamento por família:

- **Bytes (1 byte/iteração), ponteiro móvel na frame.** `0x14069D119` lê
  `0x7FD4D8..0x7FD4EC` (21 bytes contíguos); `0x14069D48E` lê
  `0x7FD4A3..0x7FD568`; `0x14069D4A3` lê `0x700000018587..0x70000001859B`;
  `0x14069D26D` lê `0x7FD4AE..0x7FD59A`. Confirmado no `explain`: o mesmo
  `EXTERNAL_MEM_INPUT` de `0x14069D119` (`#296479`, `0x7FD4EC` = `0x7A`) é
  reusado por `0x14069D278` (`movzx r8d,[rax]`) e por `0x14069D130`/`0x14069D13B`
  (`add al,r11b`; `mov [rcx],al`) — ou seja, leitura de byte, mistura e escrita
  de byte do mesmo buffer.
- **Words (8 bytes), cauda do laço.** `0x14069E254/E289/E294` leem slots de 8
  bytes da frame e alimentam os `imul` com as máscaras acima; são as mudanças
  observadas em `0x7FCF80/88/90` (estado reescrito por iteração).
- **Regulares, mas incompletas.** `0x14069D26D` aparece 15× (não 21×): faltam 6
  ciclos (buracos de `21531 = 3×7177`), coerente com ramo tomado em só parte das
  iterações.

Leitura: as famílias são o **corpo de um laço de mistura byte-a-byte** que
produz/atualiza os slots da frame consumidos depois pela mistura de V em
`0x14122xxx`. Elas aparecem como raízes porque o tracker não ligou writer às
operações de 1 byte (`missing_bytes=1`) nem às mudanças de 8 bytes
(`OBSERVED_MEM_CHANGE`). Portanto: não são 126 dependências distintas de V, mas
~2 padrões de laço repetidos.

Implicação factual para a escolha de alvo: atacar uma família de byte
(0x14069D119/D48E/D4A3/D26D) ou a família de word (0x14069E254/E289/E294) é
atacar o mesmo laço; e como o período é `7177` e a contagem `21`, há duas rotas
de teste possíveis — sensibilidade ao **conteúdo** dos bytes (mutar a fonte do
byte) ou ao **número de iterações** (forçar/curto-circuitar o laço).

### 15.14 Janela do laço por faixa, estático+dinâmico e continuidade (2026-10-15)

Reprodução **sem captura nova**, reusando `rearm-d.rktrace` por faixa (decisão do
usuário):

```text
triton_trace_semantics.py --trace /tmp/opencode/rearm-d.rktrace \
  --start-idx 4104000 --end-idx 4119000 --jobs 2
  -> out/loop7177/sem2/semantic_events.jsonl
```

Fatos medidos nessa janela:

- **Uma iteração = 7177 instruções**, todas com RIP distinto (código
  straight-line), de `idx 4.104.507` a `idx 4.111.683`; a ocorrência seguinte
  começa em `4.111.684` (passo `7177` confirmado, `0x14069D119` em `4.104.507` e
  `4.111.684`).
- **609 stores, 192 EAs distintos**, nas regiões `0x6000007FCxxx`,
  `0x6000007FDxxx` e `0x7000000185xx`.
- Caminho: `0x14069Bxxx..0x14069Fxxx` → `jmp rdx` (`0x14069FBA8`) →
  `0x14296Cxxx` → `jmp rdx` (`0x14296C9A5`) → volta. É um ciclo de dispatch
  (VM), não um back-edge único.
- Listagem dinâmica da iteração: `out/loop7177/iter1.ins.txt`
  (`idx rip ins [ST[ea]]`).
- **Continuidade (o "bate com a saída"):** comparando o último store de cada
  `(EA,size)` na iteração `k` com a primeira leitura do mesmo `(EA,size)` na
  iteração `k+1` (antes de qualquer novo store), **95 de 95 fronteiras batem**
  (0 diff). Ex.: `0x7FD040 = 0x7FD4D9` e `0x7FCE78 = 0x700000018588` no fim da
  iteração, lidos iguais no início da seguinte — confirma o **avanço de
  ponteiro por iteração**. O estado de saída da iteração reproduz exatamente a
  entrada da próxima.

Estático casado com o dinâmico:

- Disassembly dos RIPs exatos executados:
  `out/loop7177/iter1.disasm.A.txt` (`0x14069BE77..0x14069FC00`) e
  `out/loop7177/iter1.disasm.B.txt` (`0x14296C000..0x14296CA00`).
- **REA/Ghidra não pode decompilar `.grfn1`:** `list_procedures` = 0 e
  `analyze_function`/`annotate_native_function` em `0x14069D119` retornam
  `not_in_procedure`. Logo não há pseudo-C do decompilador para esse laço; a
  forma canonicalizada depende do `semantic_block_reducer.py`.
- `semantic_block_reducer.py` exige `--trace64` (default
  `out/steps_full_trace.trace64`, ausente nesta máquina) e por isso **não foi
  executado** para esta janela. Não há, no pipeline canônico, `rktrace → pseudo-C`
  direto.

Limite: a transcrição C-like canonicalizada do bloco de 7177 instruções continua
**não produzida**; o que existe é a listagem dinâmica (fiel por construção) e a
disassembly estática correspondente.

### 15.15 Redutor aceita rktrace/htrace/trace64 e gera o pseudo-C do laço (2026-10-15)

Extensão dos tools canônicos para eliminar a dependência exclusiva de `.trace64`
(demanda explícita): qualquer traço every-step aceito deve rodar o redutor.

Mudanças (código):

- `lwk-tools/collapse_jumps_callstack.py`: novo `reader_for_path(path)` que
  escolhe o reader por **magic** (`TRAC`/`RKTR`/`HTRC`) e, na falta, por sufixo;
  `iter_control_events`/`load_trace64_events` passam a `reader_cls=None` com
  auto-detecção. Os readers `RKTraceReader`/`HTraceReader` já existiam.
- `lwk-tools/apply_pe_patches.py`: `_iter_trace64_steps` refatorado em
  `_iter_records_steps`; novos `_iter_rktrace_records`/`_iter_htrace_records`
  (mapeando GPR por nome, pois `apply_pe_patches.GPRS` tem ordem diferente);
  `_iter_step_records` despacha `.trace64`/`.rktrace`/`.htrace`.
- `lwk-tools/semantic_block_reducer.py`: `--trace64` agora aceita os três
  formatos (help atualizado); mensagem de erro não fala mais só "Trace64".

Verificação (FATO): `reader_for_path` classifica `rearm-d.rktrace` → `RKTraceReader`
e `real-800k.htrace` → `HTraceReader`; ambos carregam control events e steps
(disassembly via Triton). O redutor ingeriu o `rktrace` e reconstruiu
`control_events=30128`, `thread_aware_frames=309`.

Pseudo-C do laço gerado (FATO):

```text
semantic_block_reducer.py \
  --trace64 /tmp/opencode/rearm-d.rktrace \
  --semantic-events out/loop7177/sem2/semantic_events.jsonl \
  --image data/drivers/target_driver.sys \
  --out-dir out/loop7177/reduceN \
  --no-macros --no-fold-repeats --frames 120 \
  --recovery-level none --stop-after render
  -> EXIT=0
  -> functions/fn_000000014005DCD8_frame120.c   (238 KB, pseudo-C)
  -> audit/fn_000000014005DCD8_frame120_audit.c (56 KB)
  -> INDEX.md + ir/*
```

Detalhes de uso descobertos (FATO/observação):

- O frame que cobre `idx 4.104.507` é **frame 120** (o último aberto na pilha do
  TID 495495); o laço de 7177 é uma **região de repeat**, então `--no-fold-repeats`
  é obrigatório (com folding o spool devolve 0 rows).
- `INDEX.md`: frame 120 `observed=582950 lowered=15001`; **4262 ops → 183
  compact statements**, 11 predicados, 4 indirect jmp, 4 stack-frame owners,
  89 boundary accesses.
- Por que demora: o custo é a canonicalização MBA, não o número de rows. O laço é
  **XOR-patológico** (`--recovery-level full/templates` chega a ~1,12M nós com
  ~700k XOR / ~350k TOMBSTONE e >2,5 GB, morrendo por cap). `--recovery-level
  none` pula o fecho caro e renderiza.
- `REA/Ghidra` continua **não** servindo para `.grfn1` (`list_procedures`=0;
  `not_in_procedure`), então o pseudo-C tem que vir do redutor/trilha dinâmica.

Artefatos: `out/loop7177/{sem,sem2,iter1.ins.txt,iter1.disasm.*,reduceN}`.

### 15.16 Verificação do pseudo-C do frame 120 (2026-10-15)

Arquivo: `out/loop7177/reduceN/functions/fn_000000014005DCD8_frame120.c`
(1996 linhas; audit em `audit/…_audit.c`, 228 linhas). Entrada = frame 120
(`entry=0x14005DCD8`), que contém o laço (o laço mora em `0x14069xxxx`).

**Localização/cobertura — confere**

- Rips no render vão de `0x14069CA4D..0x14069FA80` e `0x14296C5AE`; o último
  statement é `DISPATCH_OBSERVED(v_16829); actual_target=0x14069BE77` → volta à
  entrada do laço. É o laço de 7177, não outra coisa.
- Cabeçalho: `observed_instructions=582950 rows_lowered=15001`, igual à janela.

**Estrutura (FATO)**

```text
183 compact statements  (de 201 candidatos)   shared_values_materialized=1784
11 CALL_OBSERVED + 11 returns   4 DISPATCH_OBSERVED (indirect)
2 STORE   28 BASE_OFFSET_LOAD   11 predicados (todos constantes; 11 elididos)
unresolved_roots=0
```

**Fidelidade — provas**

- Audit: 191 `TRACE_CORROBORATED` / 23 `TRACE_ONLY`; render: 166 / 17. Ou seja,
  a maioria dos statement casou com o traço; 17 são apenas observados (não
  provados algebricamente).

**Bate com a saída (checagem concreta)**

```text
rip 0x14069CCBE  traço: mov [rsp+0x154],eax  (EA 0x7FCF54)
                 render: slot_p154_v1 = slot_p48 * 0x1C8468E0        [casa]
rip 0x14069D4E0  traço: mov byte [rdx],cl    (EA 0x70000001864F)
                 render: STORE(mem_0x70000001864F, slot_p768 ^ [rcx]) [EA idêntica]
                 iteração seguinte: STORE(mem_0x700000018650, …)      [avanço +1 byte]
rip 0x14069D4A7  traço: mov [rsp+0x218],r9   (EA 0x7FD018)
                 render: slot_p218_v2 = [rcx]                        [TRACE_ONLY, casa]
```

Os dois únicos `STORE` externos são em `0x70000001864F`/`0x700000018650`, a mesma
região `0x7000000185xx` das famílias de §15.12–15.13; o avanço de +1 byte por
iteração é o mesmo já visto na continuidade.

**Ressalvas (FATO/observação)**

- `validation_mismatches=79` nós alcançáveis com `MISMATCH`. Na origem,
  **1265 de 15001 rows** do `semantic_events.jsonl` têm `registers_ok=false`
  (1244) e/ou `flags_ok=false` (131): o modelo semântico de entrada **não é
  autoconsistente** nesses rows, e a incerteza propaga para o render.
- `printer_cutoff_hits=42`: 42 expressões foram truncadas pelo cap de render
  (aparecem como `v_ident` não expandido).
- Os 4 dispatches indiretos têm `mismatch_status=NOT_COMPARABLE` (não há alvo
  constante para validar).
- O pseudo-C é **observed path**, não compilável, e não devolve um escalar
  único — é a trilha da frame; o "bate com a saída" escalar continua sendo a
  continuidade entre iterações de §15.14.

### 15.17 As outras raízes do cone de V não formam família redutível (2026-10-15)

Pergunta: e as raízes que **não** são o laço de 7177 — dá para reduzir igual?

Classificação de `v-mba-full.leaves.txt` (janela `4.100.000..4.280.790`, 201
raízes):

```text
141  laço de 7177         (6 famílias×21 + 0x14069D26D×15)
 60  outras:
     8  INPUT_REG          (borda de janela, idx 4.100.000)
    46  EXTERNAL_MEM_INPUT
     4  MEM_READ           (valor UNKNOWN)
     2  OBSERVED_MEM_CHANGE
```

As "outras" não são um laço: são a **fronteira da janela**. Por EA:

```text
28  pre-window (idx 4.100.008..4.104.726), EAs 0x7FD2xx..0x7FD4xx
 8  INPUT_REG da borda
14  acima-da-frame/caller (idx 4.274.356..4.278.304), EAs 0x7FD8xx..0x7FDAxx
    (inclui 0x7FD900=0 e 0x7FD8D0=descritor)
 6  slots de frame mid-window (0x7FD270,0x7FD2E0,0x7FD230,0x7FCF50,0x7FCF48...)
 1  endereço de imagem 0x1400BCDB0 (leitura estática → constante)
 4  MEM_READ UNKNOWN
```

**Teste de redução (FATO):** recuando o início da janela de `4.100.000` para
`3.820.000` (`w_3820000+w_3960000+w_4100000+p21/back/w_4240000`, 460.794
eventos, `prov/v-mba-wide.*`):

```text
total leaves: 201 -> 426      loop-family: 141 -> 371
outras:         60 ->  55     (só 5 resolvidas)
```

Ou seja, estender a janela **não reduz as outras** — expõe ~230 raízes a mais do
**mesmo laço** (que passa a dominar 371/426 = 87%). Das 55 restantes na janela
larga: 52 RIPS distintos, **51 são singles** (nenhum laço); o único "4×" era o
próprio INPUT_REG de borda. Não há família canônica a reduzir.

Motivo: `frame 120` começa em `idx 3.673.802`, então os slots lidos já estavam
escritos **antes** de 4.100.000; alguns vêm de muito longe (ex. `0x7FD8D0` =
descritor, cadeia em `idx 10.958`; `0x7FD900` = 0 em `idx 3.035.194`).

Conclusão: o laço reduz (canonicalização); as outras 60 **não** têm estrutura de
laço e só saem por **encadeamento de janela** (frontier chaining), com cadeias
que chegam a `idx ~11k`. Não é o mesmo mecanismo. Artefatos:
`prov/v-mba-full.*`, `prov/v-mba-wide.*`.

### 15.18 Agrupamento das raízes não-laço: ponteiro host chega ao cone de V (2026-10-15/16)

Encadeamento feito: gerada a fatia que faltava até o início da `frame 120`
(`w_3673802`, `idx 3.673.802..3.820.000`) e rodada provenance sobre
`w_3673802+w_3820000+w_3960000+w_4100000+p21/back/w_4240000` (`prov/v-mba-chain.*`,
606.993 eventos). Resultado: **não reduz** as não-laço (`other` 55 → 58); só
expõe mais iterações do laço (`loop 371 → 460`, total 518). Confirma que as
não-laço são **fronteira de pilha**, não família.

Agrupamento das raízes não-laço (janela chain, por valor; 4 `MEM_READ` UNKNOWN
excluídos):

```text
ZEROS (7)              0x7FD260,0x7FD360,0x1400BCEC0(image),0x7FD230,
                       0x7FD900,0x7FDA20,0x7FD868
SMALL semântico (9)    0x54,0x0F,0x202,0x01,0x4C,0x54,0x1004,0x34,0x0A
                       (flags/contagem/tipo; 0x1000004E também aparece em
                        r12/r13 no probe do writer de V)
ESPECIAIS
  HOST (4)             0x00007FFFE521E9D0 @0x7FD8E8/@0x7FD9D0
                       0x0000561043961892 @0x7FD298/@0x7FD3B0
  IMAGE (3)            0x140006924 @0x7FD2C0/@0x7FD290 ; 0x1400A3810 @0x7FDA30
  THREAD_ENV (1)       0x0000700000018550 @0x7FD2D0
  GUEST_ARENA (1)      0xFFFF900000002000 @0x7FD8D0 (descritor RegistryPath)
  GUEST_STACK ptrs     0x6000007FD540 (estado)
WIDE/STATE (~18)       valores misturados 64-bit (0x0200332021380A7C,
                       0x4ED1CADD67432C01, 0x0042000057E685B0, ...)
UNKNOWN_VALUE (4)      MEM_READ sem valor
```

**Achado relevante (FATO): ponteiro host dentro do cone de V.** Os valores
`0x00007FFFE521E9D0` (2×) e `0x0000561043961892` (2×) são **endereços de host
Linux** (faixa `0x7FFF...`/`0x5610...`), não VAs guest. O primeiro aparece **184
vezes** nos `[HOST_FAULT_CONTEXT]` do `/tmp/opencode/rearm-d.log`; o próprio
harness reporta `[HOST_LEAK_AUDIT] modeled_regions=3 leaks=0`, mas a auditoria só
cobre regiões modeladas — a pilha guest contém esses ponteiros de host, e dois
deles alimentam a computação que produz V (0x7FD8E8 e 0x7FD9D0).

**KUSER:** não há nenhuma raiz em `KUSER_SHARED_DATA` (`0xFFFFF780...`) nem em
`KPCR` (`0xFFFFF80000000000`). Os objetos especiais presentes são: descritor de
arena, ponteiro de thread-env, constantes de imagem e os ponteiros host acima.

Artefatos: `prov/v-mba-chain.*`, `sem/w_3673802/`.

### 15.19 Os 4 `MEM_READ` UNKNOWN: 2 são imports NT, 2 são leituras de pilha (2026-10-16)

Não são zero. No semântico vêm `old=UNKNOWN, new=UNKNOWN, inferred=True` — o
formato every-step não carrega payload de memória, então leitura de endereço não
escrito na janela fica UNKNOWN. São reais: alimentam a expressão de V.

**Dois são `call qword ptr [rip+disp]` via IAT** (o valor lido é o ponteiro do
import; o harness intercepta e o trace segue linear, por isso `next_rip` é
`rip+tamanho`, não o alvo):

```text
idx 3.673.824  call [0x1400A30C0]  -> RVA 0xCC528 -> ntoskrnl!ExAllocatePoolWithTag
               uso: 0x1400E0EB7 mov rbx, rax        (guarda o ponteiro de pool)
idx 4.256.805  call [0x1400A3178]  -> RVA 0xCC748 -> ntoskrnl!ZwWriteFile
               uso: 0x14022F839 mov [rsp+0x98], rax (guarda o NTSTATUS)
```

Resolução estática: o slot de IAT em `.rdata` guarda (on-disk) o RVA do
`IMAGE_IMPORT_BY_NAME`; `objdump -p` confirma `0xcc528 = ExAllocatePoolWithTag`,
`0xcc748 = ZwWriteFile`. `trace_provenance.py` **não tem `--image`** (só
`semantic_block_reducer.py` tem); a resolução foi feita pela tabela de imports
do próprio PE — a mesma informação que `--image` daria.

Evidência bruta:

```text
semântico: mem <EA> size=8 access=read old=UNKNOWN new=UNKNOWN inferred=True
           (não há payload de memória no RKTRACE)

objdump -s .rdata:
  0x1400A30C0: 28 c5 0c 00 00 00 00 00   -> RVA 0xCC528
  0x1400A3178: 48 c7 0c 00 00 00 00 00   -> RVA 0xCC748

objdump -D (na RVA alvo, seção INIT):
  0x1400CC528: cf 00 "ExAllocatePoolWithTag"
  0x1400CC748: 4f 0c "ZwWriteFile"   (e 0x1400CC540: 1276 "KeInitializeSpinLock")

objdump -p (Import Table):
  cc528   207  ExAllocatePoolWithTag
  cc540  1276  KeInitializeSpinLock
  cc748  3151  ZwWriteFile
```

(O alvo do `call [rip+disp]` é `rip+len+disp`; `next_rip` no semântico é o
**fall-through** `rip+len`, não o alvo, porque o harness resolve o import e não
entra no stub.)

**Dois são leituras de pilha** (endereço não escrito dentro da janela):

```text
idx 4.274.249  0x140296803  push qword ptr [rsp+0x228]   EA 0x7FD438
idx 4.274.380  0x141BA5AEC  or   r11, qword ptr [rsp+0x798] EA 0x7FD938
```

Continuam UNKNOWN: exigem os bytes de memória (HWBP de leitura) ou estender a
janela até o writer dos slots. Nenhum formato do pipeline carrega memória por
passo, então leituras fora-de-janela sempre saem UNKNOWN.

Artefatos: `prov/v-mba-chain.leaves.txt` (linhas `MEM_READ value=UNKNOWN`),
`sem/w_3673802/semantic_events.jsonl`, `sem/../p21/back/w_4240000/semantic_events.jsonl`,
e `data/drivers/target_driver.sys` (tabela de imports).

### 15.20 Contaminação host→guest: ponteiro host no estado guest (2026-10-16)

Investigação focalizada a partir das 4 raízes não-laço com aparência de host.
**FATO central:** os dois valores estão no **estado gravado no RKTRACE**
(registrador/memória), não só em diagnóstico.

**H1 — classificação (código + log).**

- `0x00007FFFE521E9D0` = **stack do host**: o próprio log mostra `rsp` do host em
  `0x00007FFFE516DBB8` (`[GUEST_API_DISPATCH_REGS]`) e o `[HOST_FAULT_CONTEXT]`
  dumpa `stack=00007F99AC34C0E0:...`.
- `0x0000561043961892` = **PIE do host**: alvos host no log são `0x5610439xxxxx`
  (`host_target=0x56104393b8bc`).
- `src/nt/guest_ptr.c`: a faixa legada de stack `0x7FF0..0x8000` só é aceita em
  `LWK_ADDRESS_MODE_NATIVE` (guard `if (lwk_address_mode()!=NATIVE) return
  GUEST_REGION_UNKNOWN` na linha ~121). Os runs usam `hybrid` ⇒ **não** cai em
  pass-through de stack.
- **Porém** `guest_ptr_detect_host_leak()` (linha ~425) ignora
  **incondicionalmente** `0x7F0000000000..0x800000000000` como "stack legítima"
  ⇒ um ponteiro de stack do host **nunca** é sinalizado, em qualquer modo. É o
  gap de auditoria (`leaks=0` não cobre essa faixa).
- O harness tem noção de host backing: `[HOST_BACKING_POINTER] rip=...
  value=0x00007F999ABAE140 guest_base=0x0000700000017140 class=4` (16×). Mas
  `0x7FFFE521E9D0` **não** aparece nessa auditoria (é skipado pela faixa).

**H3 — primeira entrada no estado guest (FATO, RKTRACE no-step).**

```text
0x7FFFE521E9D0:
  idx 1     PRE_STATE de r13 já = 0x7FFFE521E9D0  (1º registro do trace)
  idx 44    0x14017271D  mov qword ptr [rsp+0x88], r13  -> EA 0x60000007FDE08
            (primeira gravação do valor host na pilha guest)
  depois    pop r13 (idx 4.274.337), mov rdx,[rsp+0x4d8] (idx 3.032.814), ...
0x561043961892:
  idx 6648  r10 = 0x561043961892 logo após `call [0x1400A30F0]`
            = ntoskrnl!RtlDuplicateUnicodeString (IAT RVA 0xCC5B6)
            (o valor host entra no registrador pela via do call de import)
```

**Verificação no registro bruto (`iter_rktrace_light`, FATO):**

```text
seq 1     rip 0x140190162  r13=0x7FFFE521E9D0  r10=0x142CBE13C  rsp=0x6000007FDFA8
seq 44    rip 0x14017271D  r13=0x7FFFE521E9D0  r10=0x142CBE13C  rsp=0x6000007FDD80
seq 6648  rip 0x140294DEE  r13=0x7FFFE521E9D0  r10=0xDB2ECE84AF952A0A (pré-call)
```

Os valores de **registrador** são observados (RKTRACE PRE_STATE). O valor
`0x561043961892` em `r10` aparece **depois** do call (`seq 6648` → próximo
registro). O `@state` do `seq 1` também traz `r12=0x00005610438F7700` (PIE do
host), outro candidato não listado antes.

**Atenção — origem fora do trace.** No `seq 1`, `rsp` já é guest
(`0x6000007FDFA8`) e `r13` já é host. Logo o valor já estava no contexto guest
**antes** do primeiro registro do trace (o trace começa no breakpoint de início,
não no entry). A origem desse seed não é observável nesta captura. Portanto
`seq 1` **não** é um `GUEST_WRITE` dentro do trace; é um valor **herdado**
(`PRE_TRACE_INHERITED`). O `seq 44` é a primeira **propagação** pelo guest
(cópia `r13 → [rsp+0x88]`).

**H2 — escritores dos 4 slots (memória: `VALUE_UNVERIFIED`).**

Os valores de memória no semântico vêm com `inferred=True` (o RKTRACE não tem
payload de memória). Logo o conteúdo dos slots abaixo **não** é observado; só os
escritores (EA/rip/índice) foram observados, pela sequência de `changed_regs` e
`memory` do semântico.

```text
0x7FD8E8  escrito em sem/w_3030000 (2×, inferred)  lido idx 4.274.356
0x7FD9D0  escrito em sem/w_1 (3×, inferred)        lido idx 4.274.926
0x7FD298  escrito em sem/w_4240000 (13×) e w_3030000 (1×), inferred
0x7FD3B0  escrito em sem/w_3030000 (1×, inferred)
```

**H4 — redirect/restore.** `REG_REDIRECT_BEGIN/RESTORE` **não existem** no
source atual (0 matches). `lwk_execution_transition()` existe
(`src/runtime/execution_domain.c`, chamado em `src/driver/driver_runtime.c:205`
`BOOTSTRAP→GUEST_NATIVE` e `:225` `GUEST_NATIVE→HOST_RESUME`), mas o log tem
**0** linhas de transição ⇒ a sequência redirect→restore não é auditável pelo log.

**No-step.** `rearm-d` é `no_single_step=1` (referência nativa) ⇒ o achado **não**
é artefato de TF/rearm.

**H5 — causalidade.** Não demonstrada: os dois EAs host estão no cone de V
(§15.18), mas não há prova de que determinem o bit 60 de V.

Classificação (corrigida):

- `seq 1` (`r13`, `r12`): `PRE_TRACE_INHERITED` — valor host já no contexto guest
  antes do trace; origem fora desta captura.
- `seq 44` (`mov [rsp+0x88], r13`): `GUEST_WRITE` que **propaga** o valor herdado
  para a pilha guest (EA `0x60000007FDE08`).
- `seq 6648` (`call RtlDuplicateUnicodeString` → `r10=0x561043961892`):
  valor host observado no registro logo após o call; a travessia
  instrução-a-instrução não foi confirmada.
- Memória dos 4 slots de H2: `VALUE_UNVERIFIED`.
- Causalidade sobre o bit 60: não demonstrada.

Falta: (i) origem do seed antes do `seq 1` (exige captura desde o início do
harness), (ii) confirmar se o retorno do import preenche `r10` com valor host
(stub/fault path), (iii) causalidade.

### 15.21 Retorno observado dos imports do §15.19 (2026-10-16)

Leitura direta dos registros brutos do `rearm-d.rktrace` (`iter_rktrace_light`,
registro = estado PRE do próximo passo, portanto `rax` pós-call):

```text
seq 3.673.825  (pós call ExAllocatePoolWithTag)  rax = 0x700000018610
               (pool de guest, mesmo bloco de 0x700000018550 — NÃO é ponteiro host)
seq 4.256.806  (pós call ZwWriteFile)            rax = 0x0 (STATUS_SUCCESS)
```

Consequências:

- Os dois "UNKNOWN" de IAT deixam de ser desconhecidos: são retornos observados
  de stubs. O pool é guest; o status é sucesso.
- O grupo "THREAD_ENV" do §15.18 (`0x700000018550`) é pool de guest alocado pelo
  stub, não contaminação. Só os ponteiros `0x7FFF...` e `0x5610...` seguem como
  candidatos host.
- Os 2 `MEM_READ` de pilha (`0x7FD438`, `0x7FD938`) continuam sem valor.

Avaliação do grupo de raízes não-laço: são fronteira de janela, não família
redutível (§15.17). Encadear mais janelas rendeu pouco (5 e depois 3 raízes).
O próximo passo com retorno de informação é teste de sensibilidade do bit 60
às poucas entradas candidatas, não catalogar mais raízes.

### 15.22 Teste de sensibilidade: entradas host no cone de V e o bit 60 (2026-10-17)

Feito conforme SOP §6 (mutação = experimento, não correção; mesma lista de probes
em todas as execuções; comparação com baseline). Hook de teste novo:
`LWK_EXEC_PROBE_SET_REG=rip:reg=valor` ou `rip:reg^=valor`, `;`-separado, aplicado
ao `ucontext` do probe (mesmo mecanismo do `LWK_EXEC_PROBE_FLIP_ZF_RIP`), desligado
por padrão. Arquivo: `tests/test_target_driver_entry_experimental.c` (aditivo).
Modo: nativo (`LWK_NO_SINGLE_STEP=1`), `GS_VARIANT=windows_minimal`,
`LWK_ADDRESS_MODE=hybrid`, `LWK_NT_MODE=image`.

Probes (cadeia de 3, ordem de execução):

```text
0x141BA5A96  após  mov rdx,[rsp+0x748]  (slot host 0x7FD8E8)
0x141BA663D  após  mov rax,[rsp+rax+0x6a0] (slot host 0x7FD9D0)
0x141224457  writer de V (lê rax = V)
```

Erro corrigido durante o teste: `0x141BA663C` estava no meio da instrução
`mov rax,[rsp+rax+0x6a0]` (8 bytes, `0x141BA6635..0x141BA663C`); o probe nunca
disparava e bloqueava a cadeia. A próxima instrução real é `0x141BA663D`.

Resultados (`out/mut_c365/*/run.log`):

```text
run            mutação                               V (rax em 0x141224457)   terminal
base           —                                     0xC100A6610404379E       0xC0000365  crashed=0
A_rdx_bit60    rdx ^= 1<<60 em 0x141BA5A96           0xC100A6610404379E       0xC0000365  crashed=0
B_rdx_zero     rdx = 0 em 0x141BA5A96                0xC100A6610404379E       0xC0000365  crashed=0
C_rax_bit60    rax ^= 1<<60 em 0x141BA663D           0xC100A6610404379E       0xC0000365  crashed=0
D_rax_zero     rax = 0 em 0x141BA663D                0xC100A6610404379E       0xC0000365  crashed=0
positive       rax ^= 1<<60 em 0x141224457 (writer)  0xD100A6610404379E       0xC0000005  crashed=1  (52.380 FAULT_ENTRY)
```

Leitura (FATO, escopo limitado):

- **Controle positivo válido:** inverter só o bit 60 de `V` no writer muda o
  terminal de C365 para AV (`0xC0000005`), com o mesmo terminal do flip de ZF
  do §15.3. Logo o bit 60 de `V` **determina** o terminal nesta execução.
- **Os dois valores host testados não mudam `V`.** Zerar ou inverter o bit 60 do
  valor de `0x7FD8E8` (via `rdx`) e de `0x7FD9D0` (via `rax`) mantém `V` e o
  terminal idênticos à baseline. Logo, nesses dois pontos de carga, esses
  ponteiros host **não** determinam `V`/bit 60.
- **Evidência de host:** o valor de `rax` em `0x141BA663D` muda entre execuções
  (`0x00007FFC56615B50` no base, `0x00007FFC55702240` no A, `0x00007FFFD519E2A0`
  no B): ASLR do processo, comportamento de endereço host, não de dado guest.

Limites explícitos (não fechar H5 com isso):

- Só dois pontos de carga foram testados. Não testados: `0x7FD298`, `0x7FD3B0`,
  os demais usos de `0x7FD8E8` e a cadeia de propagação do `seq 44`.
- Perturbação de uma entrada por vez; não exclui dependência combinada.
- O controle positivo mostra que o bit 60 importa; não prova que o AV seja
  consequência só do ramo do seletor (o valor mutado também é lido por outros
  consumidores). Trata-se de observação de terminal, não de correção.
- Não é correção: nenhum comportamento do runtime foi alterado.

Próximo passo: repetir o painel para as demais entradas candidatas (uma por
execução, mesma cadeia de probes), e só então decidir sobre H3 (origem do seed
antes do `seq 1`).

Artefatos: `out/mut_c365/` (`run_mut.sh`, runs acima, `positive_V_bit60/`,
`single_*` removidos após o erro de probe).

### 15.23 Lacuna principal: função bit-a-bit de `V[60]` (2026-10-17)

O objetivo correto não é apenas mutar possíveis entradas: é obter uma função
reproduzível do valor escrito em `V`, com suas variáveis ligadas às raízes
semânticas. **A composição simbólica de raízes até `V` agora está emitida** em
`out/bit60_function/V_BIT60_roots_to_V.pseudo.c`; a avaliação factual do baseline
continua limitada pelas cargas marcadas `VALUE_UNVERIFIED` abaixo.

O que existe hoje:

- O grafo `prov/v-mba-full.*` acompanha a provenance de `RAX=V` em uma ocorrência
  concreta: 363.307 nós, 201 folhas e valores observados/inferidos. Ele é um DAG
  de reaching-dataflow, não uma função simbólica parametrizada pelas folhas.
- A cadeia conhecida do valor é o writer `0x14122259E` → slot `0x7FD628` → load
  `0x14122444F` → `V` em `0x141224457`. A expressão MBA intermediária usa
  `AND/NOT/ADD/IMUL` e dados de frame/estado da VM.
- A função do consumidor já está fechada: `b60 = (V >> 60) & 1`; em
  `0x142ADE47C`, `BT r9,0x3c` põe `b60` em CF, e `SETAE` produz `!b60`.
- A função de produção agora está representada por SSA bit-vector `V_FROM_ROOTS`
  e retorna `{V,b60}`. Ela é específica ao caminho observado, com seletores
  `CMOV` congelados no lado tomado nesta execução; não é a função para caminhos
  alternativos. Não foi calculada tabela de derivadas/essencialidade de cada
  root.

Importante para o método: testar apenas `root[60]` não basta. Em `ADD` e `IMUL`
com largura fixa, bits inferiores podem alterar o bit 60 via carry/produtos;
`AND/NOT/SHR` também podem mascarar ou deslocar a influência. Os testes de §15.22
são intervenções concretas em pontos de carga, não substituem a função.

**Plano original (histórico; composição concluída no adendo final abaixo):**

1. Usar o DAG existente para delimitar exatamente a cadeia viva até o write
   `0x14122259E`; transformar as instruções dessa cadeia em SSA/bit-vectors com
   largura arquitetural correta (`32` vs `64`, extensão e aritmética módulo
   `2^w`). Preservar predicados/seletores do caminho como inputs explícitos.
2. Definir inputs simbólicos por identidade de raiz (RIP/idx/EA/width), nunca
   congelar o valor observado como constante. Marcar os inputs como
   `TRACE_OBSERVED`, `MEMORY_VALUE_INFERRED` ou `BOUNDARY_UNKNOWN`; em particular,
   `0x7FD438` e `0x7FD938` não podem receber valor factual sem bytes/writer.
3. Extrair `b60 = extract(60, V)` e simplificar/provar a função bit-a-bit. Para
   roots demasiadamente numerosos, primeiro reduzir ao cone de bits de saída
   (incluindo carry de ADD/MUL); não descartar uma raiz só por não afetar o bit
   homônimo.
4. Validar a expressão na ocorrência baseline contra `V` e `b60`; em seguida,
   comparar avaliação simbólica antes/depois das mutações já feitas e de novas
   mutations nos consumidores identificados. Para cada root, registrar se a
   derivada/intervenção é zero naquele contexto, condicional, ou não avaliada.
5. Só depois atribuir semântica: host pointer, imagem, pool, estado de laço,
   flags/contador ou unknown. Para roots de laço, identificar primeiro o output
   semântico da iteração que entra na expressão, não enumerar os 141 eventos
   repetidos como inputs independentes.

**Escopo do resultado final:** expressão parametrizada + larguras/procedência de
cada root estão emitidas. Avaliação numérica factual e contribuição individual
seguem abertas porque loads UNKNOWN não podem ser preenchidos nem tratados como
zero; os negativos de §15.22 continuam restritos às mutações executadas.

#### Recorte de demanda de bits (2026-10-17; intermediário supersedido)

Os números e limites desta subseção descrevem a primeira versão conservadora
do slice. Foram supersedidos pelo recuo semântico até as raízes no adendo final:
em particular, ela não propagava corretamente shift counts variáveis nem
tratava loads `UNKNOWN` como fronteiras simbólicas.

Foi adicionado `lwk-tools/v_bit60_slice.py`, aplicado ao DAG já exportado
`out/bit60_function/v-mba-full-nodes.json` (`target nid=363306`, load final
`RAX=V`). O backward slice visita os 105.065 nós do cone e emite o DAG completo
com dependências fechadas; 41.716 nós têm demanda não-zero. Separa as 201 folhas
das 1.656 constantes e marca 93
folhas como **candidatas estruturais** a influenciar `V[60]`; 108 folhas ficam
fora da demanda conservadora calculada. O JSON inclui o DAG recortado, cada
instrução/dependência, máscara de bits demandada, transferência e roots em
`out/bit60_function/v-bit60-candidates.json`.

No recorte, as 93 candidatas se dividem em 89 `EXTERNAL_MEM_INPUT`, 3 `MEM_READ`
com valor `UNKNOWN` e 1 `INPUT_REG` (`RBX` na fronteira da janela). Há uma
família explícita de 63 roots do laço (21 ocorrências cada em
`0x14069D119`, `0x14069D48E`, `0x14069D4A3`); as demais 30 são roots fora dessa
família. “Candidate” significa que o backward transfer conservador encontra
um caminho de bits, não que uma raiz varie independentemente ou altere V em
execução.

Transferências usadas: posição idêntica para operações bitwise; shifts
constantes deslocam a demanda; ADD/SUB/LEA/IMUL propagam conservadoramente
demanda para operandos de bits inferiores por carry/produtos; condições e
operações sem modelo são over-approx. Larguras são lidas do operando de destino
quando disponíveis; fallback de 64 bits está explicitado. Portanto esse recorte
responde “o DAG observado tem um caminho estrutural?” — **não** prova
essencialidade semântica. Em particular, os 93 não são 93 causas: incluem
raízes de laço repetidas e raízes que podem cancelar/ser mascaradas em MBA. Os
negativos experimentais dos ponteiros host continuam valendo apenas nos pontos
mutados (§15.22), embora apareçam no cone candidato.

O teste desta versão inicial não basta como validação final. Consulte o adendo
final para o modelo de shifts, flags, chamadas e fronteiras de memória usado no
artefato atual.

#### Pseudo-C e simplificação local do MBA (2026-10-17; primeiro recorte)

O DAG foi também renderizado em SSA-like pseudo-C em
`out/bit60_function/V_BIT60_FUNCTION.pseudo.c` (105.065 nós). Ele é uma
transcrição anotada do caminho observado, **não** um programa C executável nem
uma função parametrizada validada: flags/seletores e algumas leituras externas
permanecem `semantic_*`/raízes, e as anotações `observed=` não são substituições
de constantes. A renderização é útil para rastrear a cadeia; não usar o arquivo
inteiro como prova de semântica das raízes.

Foi possível fechar simbolicamente o último MBA no writer `0x14122259E`. Defina
`A=n_359800` (entrada `RDI` do bloco final, observado `C100A6610404379E`),
`B=n_359804` (produto em `RSI`, observado zero) e `C=n_359808` (produto em
`R11`, observado zero). Todas as operações abaixo são `u64`, módulo `2^64`,
com `~` limitado a 64 bits. A sequência do pseudo-C equivale a:

```c
u64 x = (~B) & C;                 // AND rsi,r11 após NOT de B
u64 q = (~B) & (~A);              // AND rax,rdi após NOTs
u64 V = -2*(A & B)
       + 3*(A & (~C))
       + 3*x
       + 2*q + 2;                 // tudo em u64
u64 b60 = (V >> 60) & 1;
```

Derivação: `LEA [r9+r9*2]` forma `3*(A&~C)`; `LEA [r9+rdx*2]` acrescenta
`2*~(A&B)`; o par `x - 2*~x` reduz a `3*x+2`; o último `-2*~q` acrescenta
`2*q+2`. Substituindo `2*~y = -2*y-2` obtém-se a forma acima. A identidade foi
comparada com a sequência de instruções em 100.000 triplas `u64` pseudoaleatórias
e reproduz o ponto concreto avaliado pelo DAG: `A=C100A6610404379E, B=C=0`
resulta em `V=C100A6610404379E`, portanto `b60=0`. Isto valida a álgebra deste
bloco e os valores anotados no DAG, não os bytes UNKNOWN dos loads nem os
writers/valores semânticos de A/B/C em outras execuções.

Leitura do DAG: as anotações numéricas para `B` e `C` são zero, mas suas cargas
de memória são `UNKNOWN`; portanto esses zeros não são valores de memória
verificados. A redução `B=C=0 => V=A` é avaliação do caminho modelado, não uma
conclusão factual sobre bytes carregados. Isso ainda não classifica A: sua
expressão anterior (incluindo o produto e o AND de `0x1412224CC`) tem raízes
anteriores, e `B`/`C` são produtos construídos de operandos que incluem leituras
`UNKNOWN` (`0x7FD450`, `0x7FD558`). Os slots `0x7FD438` e `0x7FD938` seguem sem
valor/writer factual. Não se conclui independência geral de B/C: zero anotado
no DAG não equivale a função constante zero.

#### Recursão abaixo de A/B/C (progresso; roots ainda abertos)

O recuo dos três operandos já chegou ao sub-bloco `0x141220A24..0x141220B11`.
Para explicitar a forma sem inventar valor de memória, nomeie `T` o valor carregado
em `R10` de `[rsp+0x588]` (`idx=4277527`, observado `0x460000314D845D0D`),
`RDI0=0x57C30C8B64400A02` e `RSI0=0xF00904E00CC5A084`. Então a cadeia de
instruções dá:

```c
u32 p = ((~(u32)T) >> 24) & 5;
u32 q = (u32)T & 0x10001;
u64 M550_writer = (u64)p * q;       // store inferred em [rsp+0x1e8] = [0x7FD550]
u32 t = (u32)(T >> 15) & 3;
u64 M450_writer = t;                 // store inferred em [rsp+0x248] = [0x7FD450]
u64 B = RSI0 * M450_read;            // read em 0x7FD450: VALUE_UNVERIFIED

u32 r = (u32)(~(u32)(T >> 48)) & 0x401;
u32 s = (u32)(T >> 20) & 0x82001;
u64 M558_writer = (u64)r * s;        // store inferred em [rsp+0x1f0] = [0x7FD558]
u64 C = 0x0044121AB80962FE * M558_read; // read em 0x7FD558: VALUE_UNVERIFIED
```

As stores são eventos semânticos inferidos, não payload bruto dos bytes. O valor
concreto de `T` dá `p=0`, `q=1`, `t=0`, `r=1`, `s=0`; portanto os três
store-sources são zero. Os loads posteriores continuam marcados
`VALUE_UNVERIFIED`, mas têm reaching stores nos mesmos EAs, mesmo TID e sem
overwrite registrado entre store e load. Sob o fluxo sequencial do guest, isso
explica operacionalmente os produtos `B=C=0`; preservamos a marca UNKNOWN porque
o formato não capturou diretamente os bytes lidos.

O outro ramo de `A` é, no ponto `0x1412224E0..0x1412224E9`,
`A = RDI0 * M550_read + ((~(K2 * D & M390_read)) & (K1 * D))` em `u64`, com
`K1=0xA550ECB7C09E7986`, `K2=0xF67E875947F08C4D`, `D` carregado de `[0x7FD458]`
(`0xB053CFE808F1EEB5`), e `M550_read`/`M390_read` marcados não verificados
conforme suas leituras. `M550_read` e `M450_read` são slots diferentes; não
fundir esses inputs. O reaching writer de `0x7FD550` é zero. O writer de
`0x7FD390` é `~(K3*D)` com `K3=0x9F6615646E2D18A7`, valor
`0xFFFFFFFEBFFB4FEC`; não é uma constante externa.

Naquele ponto da investigação, A/B/C ainda eram fronteiras intermediárias. A
composição completa até raízes descrita a seguir supersede esta observação; as
leituras continuam simbólicas/UNKNOWN e não foram igualadas às stores inferidas.

#### Composição final `roots -> V` (2026-10-17)

O caminho foi então expandido até inputs terminais, com larguras x86 e
aritmética módulo `2^w`, variável shifts com máscara arquitetural de count,
`LEA` base/index/scale, stack pointer updates (`PUSH/POP/CALL/RET`) e os dois
flags/`SETcc` que chegam ao slice modelados explicitamente. Para cada
`MEM_READ` cujo valor capturado é `UNKNOWN`, o valor lido tornou-se uma variável
raiz independente: o eventual reaching-writer continua anotado no JSON, mas não
é igualado à store sem bytes observados. `CALL` de retorno e `POP` sem fonte de
memória representada também viram inputs terminais com valor observado anotado,
nunca constantes substituídas.

Artefatos finais, gerados do DAG existente `out/bit60_function/v-mba-full-nodes.json`
(`target nid=363306`, baseline `V=C100A6610404379E`):

- `out/bit60_function/V_BIT60_roots_to_V.pseudo.c`: função compilável como C
  após typedefs padrão, `V_FROM_ROOTS(...) -> {V,b60}`, SSA fechado de 40.778
  definições e 592 parâmetros raiz.
- `out/bit60_function/v-bit60-roots-to-v.json`: DAG fechado, máscaras,
  instrução/width de cada definição e manifesto dos 592 roots.
- `lwk-tools/v_bit60_slice.py`: gerador canônico; sua semântica foi estendida
  para cortar loads UNKNOWN, shifts variáveis, flags, call returns e updates de
  stack. 12 testes unitários passam.

Inventário dos 592 roots que alcançam estruturalmente `V[60]`: 524 loads de
memória `VALUE_UNVERIFIED`; 64 `EXTERNAL_MEM_INPUT` com valor de trace anotado
mas mantidos simbólicos; dois destinos `POP` com valor de registrador observado
e bytes-fonte sem provenance; um `RSP` inicial; e um retorno de `CALL` observado.
O conjunto é conservador: cada root aparece no SSA funcional, mas ainda não há
prova de que cada um seja semanticamente essencial após cancelamentos MBA.
Os 524 loads desconhecidos não podem ser preenchidos por zeros ou stores
inferidas; são parâmetros do resultado, não lacunas escondidas.

Validação estrutural: 40.778/40.778 definições SSA fechadas, todos os `n_ID`
referenciados definidos, zero `semantic_*`/intrinsics opacos na função e
compilação C bem-sucedida. A identidade local final `V(A,B,C)` de §15.23 foi
verificada contra 100.000 triplas aleatórias. Uma tentativa de ground-evaluation
com os 524 UNKNOWN arbitrariamente em zero produz `V=21AAD4F961F7DEF9`, não o
baseline: isso **não** valida nem refuta a função para o baseline; demonstra que
esses zeros não são uma substituição autorizada para os valores ausentes. A
avaliação factual completa requer os valores reais desses loads. Os seletores
CMOV permanecem fixos no caminho observado, portanto a função não generaliza a
rotas alternativas.

Este é o deliverable de redução `roots -> V`; identificar quais roots alteram
`V[60]` semanticamente e recuperar bytes/writers UNKNOWN são etapas distintas,
ainda pendentes. Não usar os 592 como 592 causas comprovadas.

#### Esclarecimento sobre `B=C=0` e determinismo de `A` (2026-10-17)

**Observação:** `B=n_359804=0` e `C=n_359808=0` são resultados pós-IMUL
observados no trace, logo são zero como valores entregues ao MBA final nesta
ocorrência; substituindo-os, `V=A`. Isso corresponde ao padrão já documentado em
§1 (MBA `a*b+c` que degenera quando um fator é zero) e ao zero data-dependent de
§15.11. Não prova que `B` e `C` sejam funções constantes zero nem, isoladamente,
que os operandos lidos eram zero: `B=RSI0*M450_read` e `C=K*M558_read`.

Há evidência adicional de reaching-store no mesmo trace: `T` produz os
store-sources zero; `idx=4277536` grava zero em `0x7FD550`, `4277567` em
`0x7FD558`, e `4277578` em `0x7FD450`. Os loads consumidores ocorrem nos mesmos
EAs em `4279036/4279041/4279039`, no mesmo TID e sem outra store intermediária
nesses slots. Pelo fluxo sequencial modelado, isso explica o padrão zero. Ainda
assim, os eventos de load dizem `old=UNKNOWN` e os de store `inferred=True`: os
bytes não foram capturados diretamente; preservamos os loads como
`VALUE_UNVERIFIED`.

**Refinamento pela observação dos resultados das instruções consumidoras:** não
precisamos preencher os loads para fechar A nesta ocorrência. Em `idx=4279031`,
`AND rcx,[rsp+0x28]` lê `0x7FD390` (bytes ainda `UNKNOWN`), mas o estado pós-
instrução observado é `rcx=0x3EFF599EBBFB4860`. O outro operando é
`0x3EFF599FFBFFC871 = K2*D`; portanto o valor consumido da memória, mascarado
por esse operando, é conhecido exatamente:
`K2*D & M390_read = 0x3EFF599EBBFB4860`. O complemento seguido de AND com
`K1*D=0xEF9EF76B1C2C7FBE` produz `0xC100A6610404379E`, exatamente `n_359791`.
O writer inferido de `0x7FD390` era `0xFFFFFFFEBFFB4FEC`; mascarado pelo mesmo
`K2*D`, também produz `0x3EFF599EBBFB4860`. Isso corrobora a consistência dos
bits consumidos com o writer, mas não valida o conteúdo lido nem seus 40 bits
fora do mask.
Em seguida, o outro somando de A (`idx=4279036`, IMUL do `0x7FD550`) tem resultado
pós-instrução observado zero (`n_359799`), e `idx=4279037` soma-o a `n_359791`.
Assim, **A nesta execução está explicado e fechado como
`0 + 0xC100A6610404379E`**; o valor integral dos bytes de `0x7FD390` e `0x7FD550`
continua `VALUE_UNVERIFIED`. O que foi observado é o resultado relevante após
as operações, não o conteúdo integral dessas regiões.

O padrão de writer permite uma forma determinística compacta, condicionada ao
fluxo store→load do mesmo TID/frame. O writer de `0x7FD390` é
`M390_writer=~(K3*D)`, `K3=0x9F6615646E2D18A7`; o de `0x7FD550` é zero porque
`p=((~(u32)T)>>24)&5=0`. Logo:

```c
A(D) = (~((K2*D) & ~(K3*D))) & (K1*D)   // u64, módulo 2^64
D    = 0xB053CFE808F1EEB5
A    = 0xC100A6610404379E
```

As operações são a função determinística deste caminho quando `D`/`T` e os
reaching stores são fixos. No trace, tanto a store inferida quanto o AND
pós-load corroboram os bits de `M390` consumidos. O pseudo-C de roots, por
conservadorismo, deixa `M390_read` e `M550_read` independentes; portanto permite
combinações incompatíveis com esses reaching stores. A sensibilidade anterior
que forçava `root 359798` de 0 para 1 é uma dessas combinações: ela viola a store
zero em `0x7FD550` sem overwrite observado e não é um contrafactual válido deste
caminho. Isso fecha A para esta ocorrência; não prova que `A(D)` seja constante
para outros `D` ou outras rotas.

Há também limites algébricos úteis, sem promover UNKNOWN a fatos: como
`RDI0=0x57C30C8B64400A02` tem `v2=1`, `RDI0*M550_read=0 mod 2^64` admite dois
valores para o load (`0` ou `2^63`); ambos mantêm o somando zero. O valor do
produto observado, portanto, não autoriza dizer que a leitura era zero. Para
`0x7FD390`, o AND observado fixa os bits selecionados pelo mask de 24 bits;
os outros 40 bits do load não são determinados por esse consumidor. Isso explica
como A pode estar fechado nesta ocorrência sem recuperar os bytes completos.

O mesmo raciocínio se aplica aos dois produtos finais: `RSI0=...A084` tem
`v2=2`, então `RSI0*M450_read=0` permite quatro valores de load (múltiplos de
`2^62`); `K_C=...62FE` tem `v2=1`, então `K_C*M558_read=0` permite dois
(`0` ou `2^63`). Para o upstream `idx=4276167`, o multiplicando observado
`0x875EE9A70917B660` tem `v2=5`; seu produto observado zero com o load
`0x7FD1A8` permite 32 valores (múltiplos de `2^59`). São conjuntos de soluções
das equações modulares impostas pelos resultados observados, não recuperações
dos bytes nem autorização para substituir UNKNOWN no pseudo-C.

As sensitividades artificiais do harness anterior (por exemplo, `root 359798`
zero→um) não preservavam o resultado de IMUL observado e não são intervenções
runtime admissíveis para este trace; além disso, zerar todos os UNKNOWN não
reproduz o estado baseline. Corrigindo a conclusão: `A` é um valor concreto
determinado para esta ocorrência pelo estado pós-instrução observado; não foi
provado constante entre execuções, nem previsível apenas dos roots de memória
sem resolver seus valores/resultados relevantes. `B=C=0` também são resultados
observados dos IMULs consumidores, não prova de que os loads `0x7FD450` e
`0x7FD558` eram zero como bytes comprovados. O resultado operacional é mais
forte: B/C foram observados zero nesta ocorrência e as stores reaching também
escrevem zero, sem overwrite registrado; são estados determinados deste caminho,
mas não constantes para outras entradas/execuções.

#### Continuação dos testes de sensibilidade (2026-10-17)

Foi continuado o painel, sempre perturbando um valor de registrador **depois do
load** no ponto indicado, com probe final em `0x141224457` para observar `V`.
Runs no-step: `out/mut_c365/remaining/*/run.log`.

```text
run             mutação no consumer                     V no writer       terminal / crash
pie_base        —                                        C100A6610404379E  C0000365 / 0
pie_zero        0x1423854E1: rcx = 0                    C100A6610404379E  C0000365 / 0
pie_bit60       0x1423854E1: rcx ^= 1<<60               C100A6610404379E  C0000365 / 0
pie2_base       —                                        C100A6610404379E  C0000365 / 0
pie2_zero       0x1411B22AF: r8 = 0                     C100A6610404379E  C0000365 / 0
pie2_bit60      0x1411B22AF: r8 ^= 1<<60                C100A6610404379E  C0000365 / 0
seed_base       —                                        C100A6610404379E  C0000365 / 0
seed_r13_zero   0x14017271D: r13 = 0 antes da store     C100A6610404379E  C0000365 / 0
seed_entry_base —                                        C100A6610404379E  C0000365 / 0
seed_entry_r13_zero 0x140190162: r13 = 0 no 1º RIP      C100A6610404379E  C0000365 / 0
```

Os pontos correspondem aos loads documentados:

```text
0x1423854D9  mov rcx,[rsp+0x530]       EA 0x6000007FD298 = 0x561043961892
0x1411B22A7  mov r8,[rsp+rax+0x358]    EA 0x6000007FD3B0 = 0x561043961892
0x14017271D  mov [rsp+0x88],r13        propaga o seed host para EA 0x7FDE08
```

Os probes de mutation foram nos RIPs seguintes aos loads (`0x1423854E1`,
`0x1411B22AF`) e no RIP da store de `r13`, antes da instrução executar. Os logs
confirmam o valor anterior/depois da mutation e todos alcançaram o writer de V.
Assim, neste caminho e nestes pontos, zerar ou inverter o bit 60 dos dois loads
de `0x5610…`, e zerar `r13` tanto no primeiro RIP (`0x140190162`) quanto antes
da cópia para a pilha guest, não altera `V` nem o terminal. Isso **não** exclui
outras ocorrências/consumidores, dependência combinada ou dependência dos demais
bits em outras rotas.

**Regressão stepped/no-step:** o baseline stepped, com a mesma cadeia de probes
para os pontos host e o writer, terminou `driver_status=0xC0000365`,
`crashed=0`, `steps_captured=4.397.449`; os cinco probes dispararam, incluindo
`V=0xC100A6610404379E` em `0x141224457`. RKTRACE:
`/tmp/opencode/bit60-host-stepped-4m4.rktrace`; log:
`out/mut_c365/remaining/stepped_base.log`. O baseline no-step dos painéis
terminou igualmente em C365, `crashed=0`.

**Restante da investigação de bit 60 (prioridade):**

1. Fechar por bytes ou writer-window os `MEM_READ` sem valor em `0x7FD438` e
   `0x7FD938`; qualquer mutation antes disso seria de valor presumido.
2. Localizar os outros consumers de `0x7FD8E8`/`0x7FD9D0` e testar no load
   concreto, sem converter inferências de memória em valores observados.
3. Priorizar os roots de estado/laço que ainda chegam ao MBA de V; testar os
   outputs candidatos um de cada vez e, se necessário, pares com justificativa
   de dependência. O descritor `0x7FD8D0` já teve A/B de relocação negativo,
   mas não mutation direta no seu consumer.
4. Não ampliar o slice completo: encerrar cada root com mutação aplicada,
   leitura de V no writer e controle baseline pareado. Causalidade combinada
   permanece aberta até teste específico.

**ATUALIZAÇÃO (2026-10-19): a origem do termo `low8(rdx)` do predicado.**

O termo `cl = (low8(rdx) == 0)` de §15.2 **não** é um valor do driver: no LWK ele é
estado privado do harness que chega ao guest pelo registrador de retorno de um stub
`void`.

Cadeia provada (detalhe em `archive/proxy-2026-11-03.md` §1.4–§1.5):

```text
test dl,dl           0x2ADE485
  <- 0x25AEF3        mov [rsp+0x170],rax          (ultima escrita antes do leitor)
     <- 0x104E851/0x104E859   mov rbx,[rsp+0x1e0] ; shl rbx,8
        <- 0x104DCC9  mov [rsp+0x1e0],rax
           <- 0x104BD2F  mov [rsp+0x150],r11  = [rsp+rax+0x458]
              <- 0x16F608 mov [rsp+0x198],rax    = retorno de 0x14005ADF0 (.text)
                 <- call [IAT 0xA3088] = ExFreePoolWithTag (stub do harness)
```

E o valor é `&g_ring[idx]`: `trace_ring_put` faz `e = &g_ring[idx];
memset(e, 0, sizeof(*e));` e `memset` devolve `e` em `rax`; como `trace_ring_put` é
`void` e é a última chamada do `TRACE_STUB_EXIT` do stub (também `void`), o cursor do
ring escapa. Medido: os seis `rax` observados caem dentro de `g_ring` (`nm`:
`0x4B0D600`) e são múltiplos exatos de 64 (`sizeof(trace_event_t) = 64`).

Consequências para §15.2:

- `V` (`[0x6000007FD950]`) continua sendo o que alimenta `r9`/bit60 — isso **não** muda.
- O termo `cl` passa a ser **dependente da instrumentação**: como `g_ring` tem 4096
  entradas de 64 bytes, o índice do ring decide o byte baixo. O predicado deixa de ser
  reprodutível se a quantidade de eventos de trace variar.
- Não é um problema de tradução (não há VA de guest correspondente); é **isolamento**
  host→guest. Não corrigir traduzindo, e não escolher o retorno para satisfazer o
  `cmovne`.
- A pergunta "qual é o valor de retorno correto de um stub `void`" é mal formada:
  `ExFreePoolWithTag` retorna `VOID` e `RAX` é volátil na ABI x64. Separa-se
  **isolamento** (invariante, obrigatório) de **fidelidade** (empírica, contra a
  implementação Win10 de referência).

Plano e critérios: `archive/proxy-2026-11-03.md` §1.11 (P0–P4; plano histórico).

**Atualizacao 2026-10-19 — resultado observado apos o call gate e origem local do `…01`:**

O finding acima descreve o binario LWK anterior ao gate e nao deve ser lido como
estado do binario atual. Com o gate de `ExFreePoolWithTag`, mediu-se no LWK
`RAX=0x140006924` antes/depois da chamada e `RDX=0x140006900` no teste
`0x142ADE485`. O terminal continuou `0xC0000365`; isso nao e criterio para esta
frente.

No Kernemul, a captura `/tmp/opencode/kernemul-one-source.log` observou:

```text
0x2ADE37B pre: RAX=0x000007FFFB2F074F RDX=0xFFFFF80004D0F8B0
0x2ADE380 pre: RAX=0xFFFFF80001A11901
0x2ADE485 pre: RDX=0xFFFFF80001A11901
```

Assim, `0xFFFFF80001A11901` ja e o resultado do load em `0x2ADE37B` e chega ao
teste sem um incremento observado depois. O EA calculado nessa ocorrencia e
`0xFFFFF80004D0F8B0`; o `+1` no operando `[rax+rdx*2+1]` e deslocamento de endereco,
nao prova de soma ao valor.

**Busca do writer Kernemul (atualizacao 2026-10-19):** os watches iniciais foram
armados no guest VA, mas o backend Unicorn usa/reporta o backing fisico. No load,
`/tmp/opencode/kernemul-map-v1.log` observou a traducao
`VA 0xFFFFF80004D0F8B0 -> PA 0x10AD6E8B0`; um watch no PA em
`/tmp/opencode/kernemul-physwatch-v1.log` capturou acessos guest. O run
`/tmp/opencode/kernemul-lastwriter-v1.log` registrou para o load no indice
`308979256` uma ultima callback marcada como escrita no indice `308979054`, RIP
`0xFFFFF80001C65EF3`, RAX `0xFFFFF80001A11901`, RDX `0x1000006D` e RSP
`0xFFFFF80004D0F740`. Essa callback do run 4-vCPU nao identifica um writer: nao
capturamos nela os bytes da instrucao em runtime nem validamos a associacao do
indice global.

**Writer confirmado em diagnostico serial (1 vCPU):**
`/tmp/opencode/kernemul-writer-serial-v2.log` observou load em
`VA=0xFFFFF80004CD68B0`, `PA=0x10AD358B0`, e callback de escrita no indice
`308979054`, 202 instrucoes antes do load em `308979256`. Estado do callback:
`RIP=0xFFFFF80001C2CEF3`, `RSP=0xFFFFF80004CD6740`,
`RAX=0xFFFFF800019D8901`. A captura de bytes em runtime da janela de 990 passos,
`/tmp/opencode/kernemul-load-window-v1.log`, mostra nesse RIP
`48 89 84 24 70 01 00 00` = `mov qword ptr [rsp+0x170],rax`. O destino calculado
`RSP+0x170` e exatamente `0xFFFFF80004CD68B0`, o VA que o load le depois; o valor
`...8901` ja estava em RAX antes do store. Portanto o writer do slot esta
identificado para essa ocorrencia serial.

**Origem do `+1` confirmada na mesma configuracao serial:**
`/tmp/opencode/kernemul-target-value-proof-v1.log` rastreou os valores a partir do
retorno do wrapper no RVA `0x6938` (idx `308971340`). Em idx `308973026`, RIP
`0xFFFFF8000288FB3B`, o estado pre-instrucao era `RCX=0xFFFFF800019D8900`,
`RAX=1`. A captura leu os bytes runtime `48 09 C1` (`or rcx,rax`). No RIP seguinte,
`0xFFFFF8000288FB3E`, `RCX` ja era `0xFFFFF800019D8901`. Logo, o `or rcx,rax` e a
instrucao observada que introduz o bit baixo `1`; o valor resultante e armazenado
no slot e lido no alvo em idx `308979256`. O snapshot
`/tmp/opencode/kernemul-bisect-mid2.log` mediu o qword do slot como zero no retorno
do wrapper nessa ocorrencia.

Isso identifica o mecanismo, mas nao o significado semantico de `RAX=1` (por
exemplo, nao prova que seja um sinal de sucesso). O layout VA/PA mudou em relacao
ao run 4-vCPU; nao extrapolar os RIPs ou o caminho para a execucao 4-vCPU sem
correlacao propria.

**Contrafactual stepped no LWK (2026-10-19):** o probe opt-in
`LWK_EXEC_PROBE_INC_LOAD_BYTE_RIP=0x142ADE37B` incrementa apenas o byte na EA
calculada para `[RAX+RDX*2+1]`, imediatamente antes do load. Não altera `RDX`,
flags nem o seletor diretamente.

Baseline `/tmp/opencode/lwk-byte-stepped-baseline.log`:

```text
EA=0x6000007FD990, byte de origem=0x00
load -> RAX=0x140006900
0x142ADE485: RDX=0x140006900 (DL=0)
0x142ADE689: ZF=0; cmovne seleciona o produtor 0x140E65B6A
terminal observado: 0xC0000365, crashed=0, steps_captured=7193546
```

Contrafactual `/tmp/opencode/lwk-byte-mutated-follow.log`:

```text
mesma EA, byte 0x00 -> 0x01
load -> RAX=0x140006901
0x142ADE485: RDX=0x140006901 (DL=1)
0x142ADE689: ZF=1; cmovne deixa R8=0x14182F006
0x142AE0F4F: dispatch por R8
0x14182F006: primeiro RIP do ramo alternativo atingido
```

O primeiro follow-up `/tmp/opencode/lwk-byte-mutated-follow.log` encerrou após o
sétimo probe. Um segundo run continuou até o terminal em
`/tmp/opencode/lwk-byte-mutated-terminal.log`:

```text
driver_status=0xC0000005 (STATUS_ACCESS_VIOLATION)
crashed=1, steps_captured=5703868
última falha: #GP (trapno=13, err=0, si_addr=NULL) em RIP 0x140127941,
que decodifica como `mov rax, cr0`; o RIP anterior 0x140127940 é `popfq`.
Antes houve guest API fault em VA 0xFFFFF800104B6290, despachado ao stub e
retornado ao driver em 0x1402439C4; a causalidade com o #GP não está provada.
```

Logo, o terminal observado com o byte mutado **não foi C365**; foi `0xC0000005`.
Evidência causal occurrence-scoped: alterar o byte da origem de `00` para `01`
muda o resultado do load e a decisão tomada por `cmovne`, alcança o ramo
alternativo e termina nesse AV nesta execução. Isso não identifica quem escreveu
o byte, não demonstra que o AV seja causado exclusivamente por ele, não demonstra
fidelidade ao Windows e não autoriza copiar `…01` como correção.

O no-step baseline `/tmp/opencode/lwk-byte-v2-nostep-baseline.log` não atingiu
os probes: permaneceu no corredor de falhas/repetição antes do ponto-alvo e foi
interrompido sem terminal. A referência no-step para esta ocorrência permanece
pendente. A mutação opt-in está implementada em
`tests/test_target_driver_entry_experimental.c`; o A/B Kernemul
`/tmp/opencode/kernemul-byte-ab.log` permanece separado e pendente de leitura.
Os snapshots Kernemul continuam one-shot; a correlação dessa ocorrência com o
free específico permanece aberta.

**Experimento pedido: forçar `RAX=1` no `or` Kernemul (LWK, concluído sem hit):**
run `/tmp/opencode/lwk-mut-or-rax1-v1.log` usa o probe existente
`LWK_EXEC_PROBE_SET_REG=0x140EBDB3B:rax=1` antes do `or rcx,rax` no RVA
`0xEBDB3B`, com probes subsequentes para observar o resultado e o caminho do
driver. É uma mutação diagnóstica para tentar avançar a execução, não uma correção
ambiental nem uma hipótese já comprovada. O no-step terminou com
`0xC0000365`, `crashed=0`, `steps_captured=7193462`; o probe no OR não teve hit e,
portanto, a mutação não foi aplicada. O stepped real separado em
`/tmp/opencode/lwk-mut-or-rax1-stepped-v1.log` usou
`LWK_TRACE_FROM_ENTRY=1`, `no_single_step=0` e os três loops em
`LWK_TRACE_IGNORE_PAIRS`; terminou com `0xC0000365`, `crashed=0`,
`steps_captured=7993402`, também sem hit no OR. Como os probes são sequenciais, os
probes subsequentes não foram armados. O teste não alcançou o ponto de aplicação
em nenhum modo: isso não é evidência de `RAX=0`. A mutação permanece apenas
diagnóstica. O teste conhecido do byte `00 -> 01` já atingiu o ramo alternativo e
terminou em `0xC0000005`; não o tratar como solução. Avançar exige uma hipótese
ambiental concreta em ponto realmente alcançado, sem forçar status ou ramo.

**Probes do RVA correspondente no LWK (observação, não equivalência semântica):**
os logs `/tmp/opencode/lwk-ebdb3b-stepped.log` e
`/tmp/opencode/lwk-ebdb3b-nostep.log` não tiveram hit em `0x140EBDB34..48`;
ambos usaram `LWK_TRACE_ALLOW_PAIRS`, que força `no_single_step=1`, então o
primeiro nome de arquivo está incorreto quanto ao modo. O no-step terminou
`0xC0000365`, `crashed=0`, `steps_captured=7193462`. O RVA `0xEBDB3B` não foi
observado nesse caminho; isso não significa que o RAX equivalente seja zero.
No consumidor LWK `0x142ADE37B`, o RAX pré-load é endereço-base e o qword carregado
é `0x140006900`. O watchpoint em
`/tmp/opencode/lwk-slotwriter-nearload-v1.log` armou no passo 5,665,400 e não viu
stores no EA `0x6000007FD990` até o load no passo 5,665,519. Uma captura filtrada
posterior falhou ao armar antes do mapeamento; a repetição correta, armando em
`STEP=1`, está em `/tmp/opencode/lwk-slotwriter-value-v2.log`. Na repetição, o
watchpoint foi armado no passo 1, mas não registrou stores cujo qword pós-store
fosse `0x140006900` até `steps_captured=7193626`. Isso só exclui stores
correspondentes depois do armamento neste run; o valor pode ter sido preparado
antes do primeiro passo observado ou por uma origem não coberta pelo watchpoint.
Nenhum desses resultados identifica ainda o writer ambiental do qword.

**Atualização: stack slot reutilizado, writer ainda não identificado.**
No run ancorado `/tmp/opencode/lwk-slotwriter-entry-anchor-v2.log`, o endereço
calculado em `DriverEntry` foi `0x6000007FD990`, e o conteúdo antes de armar o
watchpoint era zero. O consumidor leu `0x140006900` após 449 traps de escrita
HW; nenhum desses traps reportou esse valor. No stepped
`/tmp/opencode/lwk-slotwatch-stepped-v1.log`, `LWK_SLOT_WATCH_EA` registrou
diversas escritas guest na mesma EA, incluindo valores temporários e ponteiros,
confirmando que ela é reutilizada como stack slot. O último store registrado
foi `PUSH_REG` em `0x142D4A013`, passo 685043, com `0x7FFE81CC4080`; o probe
atingiu o consumidor em `0x142ADE37B` apenas no passo 7993402, com
`0x140006900`. Não há store correspondente registrado entre esses pontos.

Limitação: o stepped run tinha limite de 8M e `LWK_TRACE_IGNORE_PAIRS` (que
desliga TF nos trechos ignorados); o probe de stores só observa instruções
guest single-stepped/decodeáveis. Portanto, a lacuna não prova escrita fora do
guest, nem identifica um writer ambiental. O avanço correto é capturar a
transição na janela final sem ignorar o trecho que a contém ou instrumentar
stores através do caminho nativo/emulado, sem forçar `...00`/`...01`.

## 16. Post-mortem do dispatch C365 (2026-11-07)

Esta seção consolida o caminho que fechou o primeiro elo causal e registra por
que ele demorou. Ela não muda o terminal observado (`0xC0000365`); explica o
`jmp` que escolhe o caminho.

### 16.1 Cadeia observada

O primeiro controle divergente é:

```text
0x1423C3162  jmp *%rax
```

O slot vem de `0x1423C3113 mov 0x8(%rsp),%r8`. Valores:

```text
LWK:      0x1402FFE25 -> 0x1423315F4
Kernemul: 0x140300BB8 -> 0x1429E72D1
```

O writer efetivo do slot, capturado com anchor nativo + consumer, é:

```text
0x1423C7B35  mov %rdx,0x8(%rsp)
```

O write anterior é `0x1423C67B3`. A diferença está em `r9`, que vem de `r10`
(escrito em `0x1423C671D`) e é carregado de `[rsp+0xc0]` em
`0x1423C66AE`. O slot `[rsp+0xc0]` é escrito em `0x1423C2958` a partir de
`entry_rsp+0x150`.

A montante, o valor passa por:

```text
0x1419B5F85  mov %r12,(%rax)     ; escreve entry_rsp+0x150
0x1419B5D2A  mov 0x130(%rsp),%r12
0x1419B3FC5  mov %rax,0x130(%rsp)
0x1419B3FBD  mov 0x378(%rsp,%rax,1),%rax
```

O último salto é herdado do caller: o slot `entry_rsp+0xc0` já está zero no
entry do LWK. A raiz é:

```text
0x14017276C  mov %r10,0xc0(%rsp)
rsp = 0x6000007FD5C0  ->  [0x60000007FD680]
```

com:

```text
r10 = runtime_base - preferred_base
    = 0xFFFFF800019D2000 - 0x140000000
    = 0xFFFFF7FEC19D2000   (Kernemul)
    = 0                       (LWK, preferred base)
```

O padrão que gera esse delta aparece 12 vezes no `.grfn1`:
`lea imagebase; movabs 0x140000000; sub`. Portanto o dispatch não depende de
uma flag arbitrária; depende do **estado de realocação da imagem**.

### 16.2 Por que demorou

1. **Comparávamos valores antes de comparar controle.** `0x1EB0BD` mudava
   `rax`, mas os dois runtimes iam para o mesmo RVA `0x269596`. O primeiro
   desvio real só aparecia em `0x1423C3162`.
2. **Investigávamos o tag block antes do gate.** `0xEBDB3B` é downstream; o
   caminho só chega lá se o `jmp *%rax` escolher o handler do Kernemul.
3. **Watch absoluto sem âncora falhava.** `LWK_HWWRITE_EA` no começo imprime
   `guest->host translation failed`; o stack ainda não está traduzido. Armar
   num execute-HWBP na entrada do frame resolve.
4. **Watch sem consumer não escolhia o último write.** O mesmo EA é reutilizado
   por vários frames; sem `hits=N` e sem comparar `rsp`, qualquer hit parece
   candidato.
5. **Candidatos estáticos enganavam.** Os stores candidatos
   `0x1423C13CD/2471/263E` não eram o writer efetivo; o valor passou por um
   store indireto `mov %r12,(%rax)` em outro frame.
6. **O RKTRACE já tinha os registradores.** Muitas idas ao Kernemul poderiam
   ter sido substituídas por consultas ao `gated.rktrace` em RIPs exatos.
7. **A folha era ambiental.** O valor final era delta de realocação, não um
   input de flags; sem classificar a folha, a busca por “o valor que falta” não
   teria fim.

### 16.3 Caminho mais rápido (reutilizável)

```text
1. Ache o primeiro RIP de controle divergente (jmp/call/jcc), não o primeiro valor.
2. Leia o slot do dispatch no RKTRACE (RIP exato + rsp da ocorrência).
3. Calcule o offset relativo à entrada do frame.
4. Arme anchor nativo + write watch relativo + consumer no load.
5. Escolha o último hit (hits=N); rip_writer é pós-instrução.
6. Compare o mesmo RVA nos dois runtimes com KERNEMUL_REGS_AT.
7. Repita para o slot de origem; pare na folha (CONST/VM-STATE/imagem/stub/KUSER).
8. Só então classifique a folha como ambiental.
```

O procedimento detalhado, com flags e falhas comuns, está em
`docs/grfn1_investigation_sop.md §7.1–7.3`.

### 16.4 O que continua aberto

- O perfil correto: o Windows real carrega `target_driver` em VA de kernel ou na
  base preferida `0x140000000`? Essa resposta decide se o caminho LWK é
  modelagem ou comportamento esperado.
- O A/B de zerar o delta no Kernemul quebra antes do dispatch
  (`status=0xC8A3A02EBDA61285`, `0x23C3118` não atingido); o delta também
  alimenta cálculos de ponteiro. Não usar isso como correção.
- O tag `0xEBDB3B` continua a jusante; só deve ser investigado depois de
  decidir o perfil de carregamento.

### 16.5 Base correta do Windows e limite do rebase (2026-11-07)

O `real-800k.htrace` identifica a base do `target_driver` no Windows:

```text
Windows target base = 0xFFFFF802A31EC000
preferred base      = 0x140000000
delta               = 0xFFFFF801631EC000
```

O `LWK_IMAGE_EXEC_BASE` foi um experimento de isolamento e foi removido; não é
o comportamento correto e não deve virar default. Resultados negativos:

```text
0x180000000       delta=0x40000000       dispatch rax=0x1802FFE25
0x7802A31EC000    low 47 bits Windows   dispatch rax=0x...2FFE25
0x10000000000     root reached          dispatch not reached
0x700000000000    fails early            guest pool probe
```

Todos os rebase representáveis em user space mantêm o slot relativo do LWK
(`0x2FFE25`); não aparecem `0x300BB8`. Injetar o delta Kernemul em
`0x14017276C` no LWK preferido termina em `0xC0000005` antes do dispatch,
porque o delta também é usado em aritmética de ponteiro.

Portanto a correção não é um knob nem um delta artificial: é carregar o alvo
com identidade guest de kernel (`0xFFFFF802A31EC000` ou outro VA de kernel
equivalente), aplicar as relocações DIR64 e executar com semântica de RIP
guest (LEA/CALL/RET/ponteiros). Essa camada high-VA ainda não existe no LWK;
sem ela, qualquer execução nativa em user space mantém o caminho LWK.

Pré-requisito de loader já corrigido: `pe_apply_relocations()` foi endurecido
para validar a tabela inteira antes de aplicar, rejeitar tipo não suportado,
alvo fora da imagem, duplicata, ausência de tabela/`RELOCS_STRIPPED` com delta
não-zero, e para ser idempotente no mesmo delta. `test_pe_loader` valida as 500
entradas DIR64 do alvo. Isso não substitui o tradutor; remove uma fonte de
falha silenciosa antes dele.

### 16.6 Fixture da Etapa A/B — executor nativo traduzido

Foi criada uma fixture isolada em `tests/test_translated_exec.c` (CTest
`translated_exec`). Ela traduz um basic block para um code cache host baixo e
executa x86-64 real, sem tocar no executor nativo do harness.

Cobertura inicial:

```text
aritmética + FLAGS
LEA [RIP+disp] com RIP guest 0xFFFFF802A31EC000
JMP rel32
Jcc rel8 (taken/fallthrough)
EB FF / decodificação no byte alcançado
instrução não suportada -> falha explícita
```

Resultados observados:

```text
arith direct == translated
flags direct == translated (0x246)
high-VA LEA translated = 0xFFFFF802A31EC081
direct LEA diverge (host RIP)
Jcc taken/fallthrough = guest targets
unsupported rejected
```

O contrato da Etapa A/B está provado em escala pequena: o cache baixo executa
nativamente, mas `LEA`/RIP-relative calcula o VA guest.

A Etapa C/D também tem fixture em `tests/test_translated_context.c` (CTest
`translated_context`): GPRs/flags em contexto guest, `r15` como guest `rsp`,
stack guest separada, CALL/RET, Jcc, JMP RAX indireto e load/store
`[RIP+disp]` traduzidos de EA guest para backing host. Resultados:

```text
CALL/RET result=0x10, RSP balanceado
Jcc taken=2, fallthrough=1
JMP RAX target=0x2A
guest load=0x12345678
guest store=0xAABBCCDD
```

O Checkpoint 1 da Etapa F usa bytes reais do `.grfn1`: o bloco
`RVA 0x172748..0x172774` é lido do PE, executado no cache baixo com RIP guest
`0xFFFFF802A31EC000` e produz:

```text
r10        = 0xFFFFF801631EC000
[rsp+0xC0] = 0xFFFFF801631EC000
[rsp]      = 0xDEADBEEF
```

Isso é o bias Windows calculado pela execução traduzida, não um valor
injetado. A E0 básica também foi validada na mesma fixture: guest → host
binding → guest com contexto explícito, stack host privada (C), stack guest
separada, `RCX/RDX/R8/R9` marshalled, `R11/RBX/R12` sentinela preservados,
retorno em `RAX` e RSP balanceado (`bridge result=0x1A`, `calls=1`).

E1 ABI inicial também está coberto com funções `ms_abi` reais:
0/4/5/7/10 argumentos, shadow space/stack args gerados pelo compilador e
sentinel de `R11` preservado (`0xA0/0x0A/0x0F/0x1C/0x37`).

Ainda faltam: integração com `LWK_AMD64_CONTEXT` real, imports NT, SEH,
stack high-VA, XMM6–XMM15, callbacks/reentrada, cobertura geral de opcodes e
o restante do `DriverEntry`/`.grfn1`. Nenhuma dessas fixtures altera o
executor nativo.

## 17. Correção ambiental: `DriverObject->DriverSection` (2026-11-17)

Esta seção registra a correção ambiental que muda o **primeiro** split do
caminho cookie→dispatch (`0x165933C`).  Ela **não** é o dispatch C365 de §16
(`0x1423C3162`) e **não** substitui a conclusão de §16.1/§16.5 sobre o delta de
realocação naquele site.  Ela entra no baseline do C365 porque altera o estado
que chega ao dispatch; o terminal observado continua sendo medido, não forçado.

### 17.1 Cadeia observada (FATO)

Dump por passo do Kernemul (900k steps, janela 182.4M..183.3M):

```text
0x1658A28  mov rcx,[rsp+rcx+0x4A0]     ; rcx = DriverObject
0x1658A38  lea r8,[rcx+r8]             ; r8 = &DriverObject->DriverSection (+0x28)
0x16593E1  mov rax,[rsp+0x128]         ; rax = &DriverSection
0x16593E9  mov r8,[rax]                ; r8 = DriverSection
0x16593F7  test r8,r8                  ; ZF = (DriverSection == 0)
0x165940C  sete r14b                   ; r14b = ZF
0x1659448  test r13b,r14b              ; r13b = byte [rsp+0x90] = 1
0x165945C  cmovne rdx,[rsp+0x268]      ; ZF=0 -> rdx = [rsp+0x268]
0x1659465  mov [rsp+0x280],rdx         ; handler escolhido
```

| lado | `DriverObject` | `[+0x28]` | ZF | `test r13b,r14b` | `rdx` final |
|---|---|---|---:|---:|---|
| KE | `0xFFFFF80004CC4038` | `0xFFFFF80004CC2000` | 0 | 1 | `0x14030046F` (default) |
| LWK antes | `0xFFFF900000002000` | `0x0` | 1 | 0 | `0x140D59863` (`[rsp+0x268]`) |
| LWK depois | `0xFFFF900000002000` | `0xFFFF900000001000` | 0 | 1 | `0x14030046F` |

O Kernemul imprime a identidade no log:
`driver object for target_driver.sys at 0xFFFFF80004CC4038
(section=0xFFFFF80004CC2000, registry path at 0xFFFFF80004CC6000)`.

`FATO` (representação do alvo): o handler é gravado como VA da base preferida
(`0x14030046F` / `0x140D59863`) e só depois recebe o delta de relocação
(`r12`): KE `0xFFFFF7FEC19D2000`, LWK `0`, em `0x1659417` (`add r8,r12`).
O delta é o mesmo mecanismo de §16.1, mas a **seleção** do handler neste site
não depende dele; depende do teste de `DriverSection`.

### 17.2 Correção (FATO)

O harness experimental chamava `dispatch_initialize(&driver)` (que zera o
objeto) e definia `DriverStart`/`DriverSize`, mas nunca `DriverSection`.  O
runtime já tinha o caminho canônico:

```c
lwk_driver_entry_build_guest_objects("vgk.sys", &objects);
driver.DriverSection   = (PVOID)(uintptr_t)objects.driver_section.guest_va;
driver.DriverExtension = (PVOID)(uintptr_t)objects.driver_extension.guest_va;
```

A correção em `tests/test_target_driver_entry_experimental.c` aloca os objetos
de loader do módulo `vgk.sys` antes de `setup_guest_entry_arguments` e loga
`[ENTRY_LOADER_PROFILE] section=... extension=...`.

### 17.3 Validação (FATO, run de 1,5M)

```text
[ENTRY_LOADER_PROFILE] section=0xFFFF900000001000 extension=0xFFFF900000001100
cookie 0x5A518 ................ idx 633.686
0x165933C jmp rax ............. idx 679.439  r8=0xFFFF900000001000
0x30046F ...................... idx 679.440  (handler do KE)
0x18695D2 ..................... idx 679.441
0xD59863 (rejoin Z) ........... idx 683.936
0xAEB247 (detour N6) .......... idx 687.749  (split #2 ainda LWK-only)
0xCC63E5 (rejoin N7) .......... idx 762.747
```

Alinhamento por subsequência: o rejoin Z cai no cursor KE **183.016.569**
(buraco nativo de **+606.060**; o LWK executa o estágio com TF desligado nos
ignore pairs).  O run no-step de referência termina `crashed=0`, `leaks=0`,
`driver_status=0xC0000365`.

### 17.4 Relação com o dispatch C365 (OBSERVAÇÃO)

- O site corrigido (`0x165933C`) é anterior e distinto do dispatch C365 de §16
  (`0x1423C3162`).  A causa daquele `jmp` continua sendo a folha de delta em
  `0x14017276C` (§16.1/§16.5); esta seção não a reabre.
- A correção muda o caminho e o estado que entram no restante da execução.  O
  terminal C365 **não** foi remedido neste run de 1,5M; o A/B correto é uma
  captura completa com a correção e o mesmo leitor de `0x1423C3162`.
- O objeto de seção do LWK é zero-preenchido; o do KE é um
  `LDR_DATA_TABLE_ENTRY` real.  O **split #2** (`0xD5A7F0`: LWK `0xAEB247` vs
  KE `0xCC63E5`) permanece e é o próximo lugar para procurar o campo de
  ambiente que ainda difere.
- O protótipo `lwk-tools/env_contract_audit.py` reproduz esta cadeia a partir
  de snapshots e de um dump `[KCHUNK_STEP]`; ver `docs/env_contract_audit.md`
  para o método, o inventário do que ainda falta e os limites.
- O harness agora liga `DriverExtension->DriverObject` e exporta o snapshot
  com `LWK_ENV_SNAPSHOT`; o auditor real confirma `DriverSection`/`KLDR`
  zerados e `DriverName`/`DriverInit` ausentes.  Preencher o conteúdo da LDR
  entry (DllBase/EntryPoint/nomes/links) foi tentado e causou SIGSEGV em
  `0x9F6D2` (fonte `0xFFFF9FAA36B98150`, `rsi/r12=0x142CBE13C`,
  `rcx=0x700000017320`); o preenchimento foi revertido e o caminho N2 segue
  verde.  O próximo contrato é o decode de nome/entry do loader, não só o
  ponteiro.
- O auditor V2 adota o catálogo versionado (Win10 22H2 default, Win11 24H2 e
  25H2) e reporta toda leitura de ambiente, com a cadeia de controle apenas
  como anotação.  Correções de layout incluídas: `KLDR` 0xA0, `_DRIVER_EXTENSION`
  0x28/0x58, `KPCR.Irql +0x50`, `KUSER` 0x720/0xA80 com `KSYSTEM_TIME` e o
  overlay `TickCount`/`TickCountQuad`.  Ver `docs/env_contract_audit.md`.
- Atualização 2026-11-17 (P2): o preenchimento mínimo da LDR
  (`DllBase`/`EntryPoint`/`SizeOfImage`/self-links), `DriverName` e
  `DriverInit` passam em 1,5M (`crashed=0`; N2/N5 inalterados).  Somente
  `FullDllName`/`BaseDllName` crasham em `0x9F6D2`; o snapshot real fica com
  **2 mismatches** (os dois nomes da LDR).  `DriverName` (buffer guest) passa,
  então o defeito é o decode de nome do loader-entry, não o arena em geral.
- `RegistryPath` do harness alinhado para `...\Services\vgk` (runtime/KE); A/B
  de 1,5M verde (`ldr6`, `crashed=0`), N2/N5 inalterados.

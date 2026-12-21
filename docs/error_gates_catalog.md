# Catálogo de gates de erro

Estado: 2026-12-18.  Este documento reúne os **gates de erro** já medidos nos
documentos do projeto: o controle (`cmov*`, `jcc`, `jmp reg`, seleção de
handler) que escolhe entre rotas/status de erro, e o ponto de
materialização/transporte do status associado.  A regra continua a mesma:
terminal é **observado**, nunca critério de sucesso; gate de mutação não é
correção.

Escopo:

- **gate de status/rota**: seleção de handler, próximo bloco, corredor ou
  tabela que leva a um status/produtor de status (C365, C7A/C22, D449) ou a um
  ramo alternativo;
- **gate de ambiente**: teste de campo de objeto/estado que muda a rota antes
  do gate terminal (N2);
- **ponto de materialização/encoder**: onde o valor do status é calculado ou
  carregado depois do gate (não é necessariamente um branch);
- **excluídos**: gates de divergência de valor/cópia, gates estáticos sem
  execução observada e artefatos de modo de captura ficam na §3 para não serem
  confundidos com gates de erro terminal.

Fontes canônicas: `docs/terminal_status_matrix.md`,
`docs/terminal_error_source_sop.md`, `docs/c365_investigation.md`,
`docs/lwk_ke_alignment.md`, `docs/d449_investigation.md`,
`docs/frame_topology_cookie_dispatch.md`, `docs/env_contract_audit.md`,
`docs/grfn1_f4skip_coverage.md` e `docs/grfn1_investigation_sop.md`.

## 1. Ficha para um gate novo

Todo gate novo deve ser registrado com os campos abaixo (o mesmo checklist
está referenciado em `docs/terminal_error_source_sop.md §4.1`):

```text
ID / status(s) observado(s):
gate: RVA da(s) instrução(ões) + opcode/encoding + condição (cmp/test/bt/cmov/jmp)
alvos: true -> RVA/handler; false -> RVA/handler
valores decisores: regs/flags no LWK e no KE na mesma ocorrência
cadeia de input: writer imediato -> slot/EA -> folha (CONST/VM-STATE/IMAGE/
                 STUB-RESULT/KUSER-TSC-CPUID/DESCONHECIDO)
produtor/transporte do status: instrução que materializa + slot + carrier no dispatch
mutação causal: probe/flip/mutação, valor antes/depois e terminal observado
evidência: capítulo do doc + log/rktrace/semantic_events/JSON
limites: o que não foi provado (MBA, folha, outro runtime, falso positivo)
```

Campos PRE_STATE do RKTRACE vêm antes da instrução; portanto uma mudança de
registrador observada no record `i` foi produzida pelo record anterior.  Em
HWBP/write-watch, o `rip_writer` é pós-instrução: o store real é a instrução
anterior (`docs/grfn1_investigation_sop.md §7.1`).

## 2. Gates catalogados

### 2.1 `G-C7A-C22` — `0xFF5685 cmovne r8,rax` (seleção de handler C7A × C22)

**Status:** `0xC000007A` (C7A, `STATUS_PROCEDURE_NOT_FOUND`) ou `0xC0000022`
(C22, `STATUS_ACCESS_DENIED`).

**Decisão:** depois do prólogo da rotina de despacho:

```text
0xFF54B9  mov r14,[rsp+0x3c0]
0xFF54C1  test r14b,r14b
0xFF54C4  sete bl
...
0xFF5683  test cl,bl
0xFF5685  cmovne r8,rax          ; r8/rax carregam os dois alvos de handler
0xFF5689  mov [rsp+0x3d0],r8
...
0xFF90DD  jmp rax                ; re-deriva o alvo e salta para a tabela
```

Os dois alvos são entradas `jmp rel32` de 5 bytes em `.grfn1`:

| valor em `0xFF5685` | entrada | handler | resultado observado |
|---|---|---|---|
| `r8/rax = 0x14030082F` | `0x30082F` → `jmp 0x141689510` | `0x141689510 … 0x27381B → 0x16CBB04` | handler de 3.334 instr; `0x16CE597 imul ecx,ecx,0xA1AE6366` (`0x05D130405B19CEE3 → 0xC000007A`) → C7A |
| `r8/rax = 0x140300857` | `0x300857` → `jmp 0x14272F8A8` | `0x14272F8A8` (RVA `0x272F8A8`) | handler C22; `0x20C798 mov r9,[rsp+0x1c0]` → `0xC0000022` |

**Valores decisores `FATO`:**

- **LWK antigo (C7A, pré-§8.19):** `r14=[rsp+0x3c0]=0`; `test r14b,r14b` dá
  ZF=1 e `sete bl` deixa `bl=1`; `[rsp+0x5d8]` tem bit60=0 (`bt r8,0x3c`),
  `setae al=1`, `and bl,al=1`, `xor bl,1` zera `bl`; `cl=1`; em `0xFF5683
  test cl,bl` ZF=1; `cmovne` não toma e `r8` permanece `0x14030082F` → C7A.
- **KE e LWK pós-§8.19:** `r14=[rsp+0x3c0]` é não-zero (low byte 1; KE
  `0x00186529B8A00401`, LWK atual `0x00330606F583D501`); `sete bl=0`; o
  `and/xor` deixa `bl=1`; `cl=1`; em `0xFF5683` ZF=0; `cmovne r8,rax` toma
  `rax=0x140300857` → handler C22.
- O KE mostra a mesma sequência de tabela em `out/ke-reference/keA.rva.bin`:
  `0xFF90DD -> 0x300857 -> 0x272F8A8` (índices `303062017..303062019`); dumps
  KE de `0xFF54B9` confirmam `r14b != 0`.

**Cadeia de input:** `[rsp+0x3c0]` vem de `[rsp+0x628]`, escrito com `rax=0`
em `0x1401772DE` (retorno de `call 0x14007409C` em `0x1401772D9`); dentro de
`0x14007409C`, `call 0x14008D138` em `0x1401026A9` retorna `0` e
`0x1401026F8 je 0x140107450` zera `AL`.  O contrato ambiental (`§8.19`):
`0x8D138` usa `ZwQuerySystemInformation(SystemModuleInformationEx=77)`,
`ci.dll`/`cng.sys`, validação PE em `0x7CDA0`/`0x7D1B4` e exports
dinâmicos.  A falha antiga da classe 77 era `STATUS_NOT_SUPPORTED (0xC00000BB)`
no LWK contra `STATUS_INFO_LENGTH_MISMATCH (0xC0000004)` no KE; isso é input
de API do gate, não terminal.

**Evidência:** `docs/lwk_ke_alignment.md §8.18–§8.20`;
`docs/terminal_error_source_sop.md §1.1–§1.2`;
`docs/terminal_status_matrix.md §7.1.1`; `docs/grfn1_f4skip_coverage.md`
(seção do C22 histórico).  Validação LWK atual: single-step com ignore do
helper de scan `0x8E2A8..0x8E3DE` fecha `0xC0000022`, `crashed=0`;
`LWK_NO_SINGLE_STEP=1` idem.

`OBSERVAÇÃO (2026-12-18)` — após as correções ambientais de XCHG/SIB e do
binding `ZwCreateFile` (§8.26), o run nativo pinned não percorre mais o
terminal C22/C7A: termina em `driver_status=0x00000000 (STATUS_SUCCESS)`,
`crashed=0`, `STUB_CALL_COUNTS total=345 unique=32`.  O gate e o registro
acima continuam válidos para o ambiente histórico pré-correção.

---

### 2.2 `G-C365` — `0x142ADE689 cmovne r8,rdx` (produtor C365 × bloco alternativo)

**Status:** `0xC0000365` (`STATUS_FAILED_DRIVER_ENTRY`) no caminho tomado;
o flip do gate alcança `0xC0000005` (`STATUS_ACCESS_VIOLATION`).

**Decisão (LWK/C365 histórico, `rearm-d`):**

```text
0x142ADE65F  movabs rdx,0x3F69D99618406682
0x142ADE669  imul   rdx,r10              -> rdx = 0x140E65B6A (alvo TRUE)
0x142ADE66D  movabs r8,0x0388864BD092592E
0x142ADE677  imul   r8,r10               -> r8  = 0x14182F006 (alvo FALSE)
0x142ADE67B  test   r9b,bl               -> decisão
0x142ADE689  cmovne r8,rdx               -> r8 = 0x140E65B6A se ZF=0
0x142ADE68D  mov    [rsp+0x380],r8       -> próximo bloco (EA 0x6000007FD7F8)
...
0x142AE0ABC  mov    r13,[rsp+0x380]
0x142AE0F32  add    r8,rdx
0x142AE0F4F  jmp    r8                   -> 0x140E65B6A
```

**Valores decisores `FATO` (`docs/c365_investigation.md §14–§15`):**
predicado tomado sse `!bit60(V) && (!bit57(r8) || low8(rdx) == 0)`, com
`V = [0x6000007FD950]` (`rsp+0x4d8`, valor observado `C100A6610404379E`) e
`r9b = !bit60(V)`; `cl` é `(low8(RDX_before_test) == 0)` e
`bl = !bit57(r8) | cl`.  No baseline observado `r9b=1`, `bl=1`, `ZF=0`;
`cmovne` escolhe `0x140E65B6A`.  Modelo verificável:
`lwk-tools/griffin_cmov_selector.py` e
`lwk-tools/tests/test_griffin_cmov_selector.py` (10 casos).

**Produtor do status (`FATO` parcial):** o bloco alvo `FUN_140E65B6A` contém
`0x140E67863 imul eax,r15d,0xD940361D`; com `r15d=0xA1425FE9`:
`(0xA1425FE9 * 0xD940361D) mod 2^32 = 0xC0000365` (o inverso
`0xF63E3C35` reduz o alvo), e o store `0x140E6872F` grava `C365` em
`0x6000007FD9D8`; o consumidor `0x1402E9ED2 mov r9,[rsp+0x1d8]` transporta
o valor.  A expressão MBA do produtor e a classificação da folha de `V`
permanecem parciais (`§9.1` de `docs/grfn1_investigation_sop.md`).

**Mutação causal (`OBSERVAÇÃO`, não correção):** `LWK_EXEC_PROBE_FLIP_ZF_RIP=
0x142ADE689` muda `zf 0→1`; o caminho vai para `0x14182F006` (bloco `.grfn1`
com o mesmo prólogo `push×8; sub rsp,0x3a0`), executa e termina em
`driver_status=0xC0000005`, `crashed=1` (`#GP trapno=13 err=0 si_addr=NULL` em
`0x140127941 mov rax,cr0`, anterior `0x140127940 popfq`).  A mutação do byte
`00→01` na origem do load em `0x142ADE37B` produz o mesmo desfecho
(`0x142ADE485 RDX=...01` → `0x142ADE689 ZF=1` → `0x14182F006`).  A
causalidade do `#GP` com o fault de stub anterior (`VA 0xFFFFF800104B6290`
retornando em `0x1402439C4`) não está provada; o ramo alternativo não é uma
correção.

**Evidência:** `docs/c365_investigation.md §14–§15`;
`docs/grfn1_investigation_sop.md §6,§8–§9.1`;
`docs/griffin_architecture_validation.md` P11/P20/P21;
`docs/deobfuscator_region_results.md` (Seletor A).

---

### 2.3 `G-C365-DISPATCH` — `0x1423C3162 jmp *%rax` (delta de realocação no slot)

**Papel:** gate de caminho/handler do C365 histórico, distinto de `G-C365`
(§2.2); **não** é o produtor do status.

```text
0x1423C3113  mov 0x8(%rsp),%r8       ; lê o alvo do dispatch
0x1423C3162  jmp *%rax               ; primeiro controle divergente LWK×KE
```

| runtime | valor do slot `[rsp+8]` | alvo do `jmp` |
|---|---|---|
| LWK | `0x1402FFE25` | `0x1423315F4` |
| Kernemul | `0x140300BB8` | `0x1429E72D1` |

**Cadeia de input (`FATO`):** writer efetivo `0x1423C7B35 mov %rdx,0x8(%rsp)`
(o write anterior é `0x1423C67B3`); `r9` vem de `r10` (escrito em
`0x1423C671D`) e é carregado de `[rsp+0xc0]` em `0x1423C66AE`; o slot
`[rsp+0xc0]` vem de `0x1423C2958` a partir de `entry_rsp+0x150`; a raiz é
`0x14017276C mov %r10,0xc0(%rsp)` com
`r10 = runtime_base - preferred_base`:

```text
Kernemul: 0xFFFFF800019D2000 - 0x140000000 = 0xFFFFF7FEC19D2000
LWK:      0x140000000 - 0x140000000 = 0
```

O padrão `lea imagebase; movabs 0x140000000; sub` aparece 12 vezes no
`.grfn1`.  É estado de realocação, não flag/constante; o perfil correto
(VA kernel vs base preferida) e a camada high-VA seguem registrados como
questão aberta/histórica em `docs/c365_investigation.md §16.4–§16.5` (A/B de
zerar delta no KE quebra em `status=0xC8A3A02EBDA61285`; não usar como
correção).

**Evidência:** `docs/c365_investigation.md §16`;
`docs/grfn1_investigation_sop.md §7.1–§7.3`;
`docs/project_findings.md` ("C365 dispatch root", 2026-11-07);
`lwk-tools/` anchors `LWK_HWWRITE_ANCHOR_RIP=0x1423C105C`,
`LWK_HWWRITE_SLOT_OFFSET=-0x720`, `LWK_HWWRITE_CONSUMER_RIP=0x1423C3113`.

---

### 2.4 `G-N2` — `0x165945C cmovne rdx,[rsp+0x268]` (campo `DriverSection`)

**Papel:** gate de ambiente que muda a rota antes dos gates terminais; não
produz status terminal por si.

```text
0x16593E9  mov  r8,[rax]                  ; r8 = DriverObject->DriverSection
0x16593F7  test r8,r8
0x165940C  sete r14b
0x1659448  test r13b,r14b                 ; r13b = 1
0x165945C  cmovne rdx,[rsp+0x268]
0x1659465  mov  [rsp+0x280],rdx           ; handler escolhido
0x165933C  jmp  rax                       ; split N2
```

| lado | `DriverSection` (`[+0x28]`) | `test r13b,r14b` | `rdx` final | caminho |
|---|---:|---|---|---|
| KE | `0xFFFFF80004CC2000` (não nulo) | `cmovne` não tomado | `0x14030046F` (default) | handler KE `0x30046F` |
| LWK antes | `0` | `cmovne` tomado | `[rsp+0x268]=0x140D59863` | `0xD59863` (split #1) |
| LWK depois | `0xFFFF900000001000` (não nulo) | `cmovne` não tomado | `0x14030046F` | `0x30046F`; rejoin `Z=0xD59863` |

A representação do alvo é VA na base preferida; o delta de relocação é
somado depois em `0x1659417 add r8,r12` (KE `0xFFFFF7FEC19D2000`, LWK `0`).
Correção: `lwk_driver_entry_build_guest_objects("vgk.sys", &objects)` +
`driver.DriverSection`/`DriverExtension` antes de
`setup_guest_entry_arguments`; validação a 1,5M: `0x165933C -> 0x30046F
-> 0x18695D2 -> 0xD59863`, `crashed=0`, `leaks=0`, `driver_status=0xC0000365`
(terminal histórico observado).  O split #2 (`N5`, `0xD5A7F0`) permanece em
outro lugar (ver §3).

**Evidência:** `docs/frame_topology_cookie_dispatch.md §N2.1`;
`docs/c365_investigation.md §17`; `docs/lwk_ke_alignment.md §3.1`;
`docs/env_contract_audit.md` (fixtures `env_n2_*`, auditor só marca
`causal=unproven` como candidato).

---

### 2.5 `G-D449-ROUTE` — `0x142E7D5F9/0x142E7D64D/0x142E7D651` (rota D449 × rota alternativa)

**Status:** `0xD4494E49` (sentinel/status aceito pelo wrapper; não classificar
genericamente como “erro” — `docs/d449_investigation.md` mantém a semântica
NTSTATUS aberta).  No caminho alternativo observado por mutação, o run
termina em `STATUS_ACCESS_VIOLATION` (`C0000005`) antes de um status final
medido.

**Bloco do gate:** `0x142E7D5F2..0x142E7D659` (20 instruções, 69 nós IR,
4 MemoryDefs, **0 `UNRESOLVED`**), desobfuscado em
`docs/d449_investigation.md §22`; a cauda do R8 em `0x142E7EF92..0x142E7EFB0`
(5 insns, 26 nós, 0 `UNRESOLVED`) está em `§23`; a cadeia de R14/R15 está em
`§24` e no `docs/deobfuscator_region_results.md`.

```c
/* 0x142E7D5F2..0x142E7D659 */
uint32_t r9d = (uint32_t)r9;
bool cond = (DL != 0) && (BL == 0);
uint32_t selector = cond ? (0x1CBC2A5D * r9d)     /* cmovne não tomado */
                        : (0xED166D16 * r9d);     /* cmovne tomado     */
store64(rsp + 0x638, selector);                   /* 0x142E7D651       */
```

Entradas locais:

```text
0x142E7D5F9  bt r15,0x36 -> setae dl        ; DL = !bit54(R15)
0x142E7D601  mov rax,[rsp+rcx+0x688]        ; AL = valor de [rsp+0x128] em 0x142D444C1
0x142E7D61C  test eax,eax
0x142E7D61E  setne al
0x142E7D621  bt r14,0x3b -> setae bl        ; BL = !bit59(R14)
0x142E7D629  and bl,al  (presente no SGM#1; ausente no SGM#2)
0x142E7D62B  xor bl,1
0x142E7D64B  test dl,bl
0x142E7D64D  cmovnz rcx,rax
0x142E7D651  mov [rsp+0x638],rcx
```

**Valores `FATO`:** com `r9d=0x0E57B1AD`,
`0x1CBC2A5D*r9d = 0x000DEDD9` e `0xED166D16*r9d = 0x000DEDDE`; os dois
selectores chegam ao consumidor `0x142E81554` (`mov rbx,[rsp+0x638]`) e ao
dispatch `0x142E81693 jmp r9` (reaching def `0x142E7D651`, `PROVEN`).  No
trace/modelo documentado, `BL` e `DL` variam entre SGM#1 e SGM#2;
o caminho `DEDDE` é observado em `docs/d449_investigation.md §2/§6` como
`SGM#1 -> target 0x142D68DDE -> bloco 0x14304A724 -> corredor
0x14304A724..0x14304DD2F -> D4494E49`, enquanto `DEDD9` vai para
`0x142D5A47D` (`SGM#2` no mesmo relato).  O estado de entrada do gate tem
dois writers distintos de `[rsp+0x7C8]`/`S0[0x140]` (`0x142D782C6` no SGM#1,
`0x14304BE96` no SGM#2); `R15.bit54` é preparado pela cadeia
`0x142E7D2AD..0x142E7D2F2 and r15,rax` e compartilha os quatro slots de
entrada do SGM (`+0x28,+0xc8,+0xd0,+0x1c0`).

**`OBSERVAÇÃO` de consistência (não ignorar):** `docs/d449_investigation.md
§21` registra que, na janela canônica `frame4-skip-10m`, `0x142D444C1` gravou
`1`, o `and bl,al` deixou `BL=0` e `test dl,bl` foi falso, dando
`selector=0xDEDD9`; o modelo Triton da mesma janela tinha `slot=0`/`BL=1` e
dava `0xDEDDE`.  A §21 conclui que é preciso reconciliar qual caminho é o do
run de referência antes de atribuir D449 ao `and bl,al`.  O gate local, a
forma de `selector` e a prova numérica dos dois ramos estão `RESOLVED`; a
atribuição de qual SGM/captura materializa D449 permanece `OBSERVAÇÃO/ABERTA`.

**Mutação causal do gate:** `LWK_MUT_ROUTE_R15_BIT54=1` aplica
`R15.bit54=1` antes de `0x142E7D5F9` (preserva `BT -> SETAE -> TEST -> CMOV`);
resultado `CMOV#1: DEDD9 -> 0x142D68DD9`, `CMOV#2: DEDD9 -> 0x142D5A47D`,
`steps_captured=42092`, run termina em `STATUS_ACCESS_VIOLATION`, RIP host
`0x561E7F7E0B36`, fault `0x4BE84`, `ALTERNATE_CORRIDOR_REACHED: PROVEN`,
`ALTERNATE_FINAL_STATUS: NOT_OBSERVED`,
`D449_RELOCATION_AFTER_ALTERNATE_ROUTE: NOT_OBSERVED`.  O flip antigo de ZF
no `cmov` (`LWK_INVERT_ZF_AT_CMOV=1`) mudava `DEDDE→DEDD9` mas não preservava
a sequência arquitetural; por isso `ROUTE_SWITCH_VIA_R15_BIT54: PROVEN` é a
prova causal correta (`§28`).

**Evidência:** `docs/d449_investigation.md §6A,§22,§24,§28,§32`;
`docs/deobfuscator_region_results.md` ("gate do SGM#1 em forma fechada",
"R14 do gate", "cauda do R8"); `docs/hardcoded_inventory.md`
(`CMOV_GATE_ABS=0x142E7D64D`, `ROUTE_R15_BT_ABS=0x142E7D5F9`,
`SELECTOR_STORE_ABS=0x142E7D651`, `DISPATCHER_ABS=0x142E81693`).

### 2.6 `G-D449-STATUS` — encoder/transporte de `0xD4494E49`

**Papel:** não é um gate de branch; é o ponto de codificação/materialização
do status que o route gate seleciona.  Registrar em separado evita atribuir
ao `cmov` o valor que ele apenas escolhe.

- **Codebook de 5 bits (`D449_STATUS_ENCODER_5BIT`):** sob máscara fixa
  `0x7BFFFEAF` o status é um codebook de 32 valores; `selector5 = bit(seed,4)
  | bit(seed,6)<<1 | bit(seed,8)<<2 | bit(seed,26)<<3 | bit(seed,31)<<4`;
  `status = STATUS_ENCODE_5BIT(selector5)`.  Para D449: `selector5=0x0D`,
  `status=0xD4494E49`; inverso modular `0x5B76FDC7`.  No SGM#1 observado,
  `selectors alcançáveis = {4,5,12,13}` mapeiam para
  `63AE0ED9`, `F8494E49`, `3FAE0ED9`, `D4494E49` (respectivamente); no SGM#2
  `{2,10}` e `selector 13` é impossível.  O mixer `0x142E7D9C9` é
  `MASKED_AFFINE_STATE_MERGE` (não um produtor fixo de D449).
- **Produtor observado no corredor:** `0x14304DD2F imul ecx,r8d,0xFA92D35B`
  com `0xA1AECA2B * 0xFA92D35B mod 2^32 = 0xD4494E49` (`OBSERVED`, não prova
  de primeiro produtor); store final `0x142E81605 mov [rdi],r9`; a cauda
  `0x142E7EFA6` re-materializa/transporta `[rsp+0x280]` via
  `0xDC5738802E42BD99*r9 + rcx + rax` (provado numericamente em `§23`); o
  terminal `0x142D5A490` carrega `[rsp+0xC0]` em `RAX` e o wrapper
  `0x142CBE164 cmp eax,D4494E49` aceita o sentinel.
- **Outros status/selectores do mesmo encoder:** `selector 4 -> 63AE0ED9`,
  `5 -> F8494E49`, `12 -> 3FAE0ED9` são status do codebook sob o caminho
  observado; não são gates de branch adicionais.

**Evidência:** `docs/d449_investigation.md §18–§20,§22–§24`;
`docs/project_findings.md` (resumo mínimo D449 e equação
`A1AECA2B * FA92D35B = D4494E49`).

## 3. Candidatos, parciais e exclusões (não promover sem prova)

| caso | onde está nos docs | classificação / limite |
|---|---|---|
| `N5` (`0xD5A7F0 jmp rax`, LWK `0xAEB247` vs KE `0xCC63E5`) | `docs/frame_topology_cookie_dispatch.md §N5/N6`, `docs/env_contract_audit.md` | **gate de rota em aberto, não de status terminal**.  O LWK executa um detour de 74.998 instr com scan de `KUSER_SHARED_DATA+0x30` (`NtSystemRoot`); o KE não.  A causa do split #2 não foi fechada e o audit marca a cadeia de controle como candidata (`causal=unproven`). |
| `0x1425BD780 cmovne rcx,[rsp+70]` (frame 433) | `docs/c365_investigation.md §11.3` | **parcial**: `0x1425BD77C test r13b,1` ZF=1, predicate=false; writer de RCX `0x1425BD776 not rcx`; slot `[rsp+0x70]` `LIVE_ON_ENTRY` sem oldData/writer; `ROOT_CAUSE=UNRESOLVED`.  Não há ligação causal ao terminal C365; não listar como gate de erro fechado. |
| `0x2CC3D75 jne` (chunk 1996) | `proxy.md §3.2`, `docs/lwk_ke_alignment.md §6/§8.7` | **gate de valor/fluxo LWK×KE, não de status terminal**: ZF vem de `popfq`/flags sintetizadas; a divergência era kernel build diferente (`'C'` vs `0x00` em `ntoskrnl`); com kernel alinhado o alinhamento sobe para chunk 9281.  O terminal observado permanece C7A/C22, não é escolhido por esse `jne`. |
| `0x2D3204C cmp r12d,5` (chunk 9281) | `proxy.md §3.2`, `docs/riot1_copy_modes.md` | **seletor de largura de cópia** (dword/qword/`rep movsb`), não de erro; `r12 = (V/0x04000000) mod 6`, base do buffer é ambiente; mutação/teste não muda terminal. |
| `0xC0000258` em run nativo completo | `docs/leak_bisection_sop.md §Conceitos`, `docs/project_findings.md` ("Callstack pós-frame14") | **artefato de modo de captura**: run completo `trace_done=0` retorna C0000258; run cortado/single-step pode retornar D449/crash.  Classificar por `crashed=`, não é gate de status.  O loop frame14/LOOP GRANDE não é o terminal. |
| `FUN_14005B950` (`0x14005B950`, 116 bytes; wrapper wide formatter) | `docs/frame_full_analysis.md` (fila frame 76), `docs/frame_topology.md` | **gate estático de retorno de erro/aviso** entre `0`, `0x80000005` (overflow) e `0xC000000D` (parâmetro inválido) após limite `count-1 <= 0x7ffffffe`; só REA estático, sem execução terminal demonstrada; não promover a gate terminal. |
| `0x7CC9D` / `0x7CC9E mov eax,0xC000007A` (resolver `.text`) | `docs/lwk_ke_alignment.md §7.2/§10`, `docs/skipped_loops.md` (linha `0x7CC28 jge 0x7CC9D`) | **gate estático morto no caminho observado**: em `0x7C9DC` as saídas para `0x7CC9D` vêm de `test rbx,rbx; je` e `cmp edi,[rbx+0x18]; jge` (esgotou nomes); o literal `0x7CC9E` tem 0 execuções em 13,4M LWK e 376,9M KE.  O C7A observado nasce em `.grfn1` (`0x16CE597`), não aqui. |
| `0xC00000BB` vs `0xC0000004` (classe 77) e `0x28712D2 jmp rdx` | `docs/terminal_error_source_sop.md §2.3`, `docs/lwk_ke_alignment.md §8.19` | **retorno de API/ambiente que alimenta `G-C7A-C22`**, não terminal: `ZwQuerySystemInformation(SystemModuleInformationEx=77)` devolvia `0xC00000BB` no LWK antigo e `0xC0000004` no KE; branch `0x28712D2 jmp rdx` dentro de `0x8D138` mudava a rota até `[rsp+0x3c0]`. |
| `0xC0000005` fora do flip de `G-C365` | `docs/c365_investigation.md §11.3/§15.3`, `docs/leak_bisection_sop.md`, `docs/d449_investigation.md §28` | **ocorrência de crash/fault de instrumentação ou mutação**, não gate estável: aparece como terminal do flip `G-C365`, de falhas de provenance/allow-pair e do corredor alternativo D449; não há um seletor único de `0xC0000005` documentado. |

## 4. Resumo operacional

```text
status final / rota
  G-C7A-C22  0xFF5685 cmovne                 -> 0x30082F/C7A | 0x300857/C22
  G-C365     0x142ADE689 cmovne              -> 0x140E65B6A/C365 | 0x14182F006/C0000005(flip)
  G-C365-DISPATCH 0x1423C3162 jmp *%rax      -> delta de realocação [rsp+8]
  G-N2       0x165945C cmovne                -> DriverSection 0x0/non-null -> handler N2
  G-D449-ROUTE 0x142E7D5F9..0x142E7D651      -> DEDD9/DEDDE -> 0x142E81693 jmp r9
  G-D449-STATUS 0x14304DD2F / encoder 5bit   -> D4494E49 (status transportado)
```

Para novo caso: seguir `docs/terminal_error_source_sop.md`, preencher a ficha
da §1, anexar o registro `terminal_origin.py` (se houver dispatch terminal) e
comparar o gate no mesmo RVA LWK×KE com o RVA/KERNEMUL dump; só então
classificar a folha e propor correção de ambiente/modelo.

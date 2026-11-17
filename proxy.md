# proxy.md — LWK C365 / TF-#DB / KUSER

Build: `build-opt/test_target_driver_entry_experimental`.
Default: `GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image`.

> **Este arquivo é um índice curto de estado, não o log cronológico.** O log
> histórico completo está preservado no git e em
> `/tmp/opencode/proxy-full-backup-*.md`. As conclusões permanentes foram
> consolidadas nos documentos canônicos de `docs/` (tabela abaixo); logs de
> execução, capacidades de ferramenta e investigações parciais foram removidos
> deste arquivo de propósito (ver AGENTS.md).

---

## 0. Estado atual

- Objetivo: **no-step == stepped** (mesmo terminal e mesmo estado). A referência
  é o no-step nativo (`LWK_NO_SINGLE_STEP=1`), que termina em
  `driver_status=0xC0000365` (`STATUS_FAILED_DRIVER_ENTRY`), `crashed=0`.
- O terminal coincide nos testes; igualdade **completa de estado** ainda não foi
  provada.
- C365 **não** é caminho de `#DB` (no-step entrega 0 `#DB`). Causas ambientais
  rejeitadas: conteúdo do bootstatus, valor do tempo (KUSER SystemTime/TickCount)
  e falha de opens `Logs` — todos terminam em C365 mesmo variando.
- `0xD4494E49`/`0xC0000365` são um **estado terminal observado**, não o alvo a
  forçar. Ver `docs/d449_investigation.md` e `docs/c365_investigation.md`.
- **Milestones de entrada (capture `frame4-skip-10m`):**
  1. `0x140191510` (`.grfn1`) chama `0x14005A518` (`.text`,
     `__security_init_cookie`, cookie default `0x2B992DDFA232`); o frame do
     cookie retorna (`span=18`, `ret`), sem fault registrado.
  2. A execução então entra em `.grfn1` em `0x140190161` (frame 7,
     `start_idx=633707`). A captura segue por milhões de passos sem crash até
     encerrar; o frame aparece `OPEN` porque não houve retorno observado.
  3. O run termina limpo: `crashed=0`, `final_signal=none`,
     `driver_status=0xC0000365`, `trace_done=0`, `steps_captured=4,802,734` de
     `10,000,000`. Portanto passou pelo cookie e entrou em `.grfn1` sem erro de
     execução; isso **não** afirma que `.grfn1` retornou nem que o status do
     driver foi sucesso. Fonte: `docs/frame_topology.md` (frames 6–7 e terminal
     do capture).
- **Kernemul no Linux (2026-11-17):** roda até o status real do `DriverEntry`:
  `thread 168 returned, status=0xC0000022`, determinístico com
  `KERNEMUL_RDTSC_VALUE=0x186529B8A004E0` (o hook de RIP não muda o caminho; o
  pin de RDTSC muda, porque o packer semeia o estado da VM com ele). O driver
  loga o próprio status antes de retornar (`[-] [E0000050]: C0000022`), e o
  retorno coincide. O LWK loga `C0000365` no mesmo ponto e o `driver_status` do
  harness é o retorno literal de `g_driver_entry` → é divergência real de
  status, não de camada de relatório. Com `KERNEMUL_FLAG_ORACLE` o Kernemul
  falha em `0x18F2A1` (`r8=[rsp+0x68]=0x64000000A5`); sem oracle o mesmo RVA e o
  mesmo `rsp` executam com `r8=0xFFFFF80004CDE1F8` (contexto válido) → o oracle
  força decisões do LWK sem o estado correspondente. Matriz de runs, correções
  de instrumentação e artefatos: `docs/grfn1_f4skip_coverage.md`.
- **Origem do payload `E0000050` (2026-11-17):** no Kernemul **nada do
  ambiente devolve `C0000022`** — 0 hits nos 7 pontos do modelo que podem negar
  acesso (`[ACCESS_DENIED]`), nenhum retorno `C0000022` entre 2639 `[STUB_RET]`,
  nenhuma chamada BCrypt, e não existe mapeamento errno→NTSTATUS (o FS guest é
  em memória). O valor chega ao log pelo mesmo slot que o LWK documenta: no
  `RVA 0x18AD30` (o `call [IAT]` do log) `r9=0xC0000022` e `[rsp+0xc0]` idem; o
  `r9` é carregado pelo thunk `RVA 0x20C798 = mov r9,[rsp+0x1c0]`. Ou seja: é
  veredito materializado pela VM do packer e transportado pela pilha, não
  retorno de API. Fechar o último elo exige stream decodificado de `.grfn1`
  (ou watch de XMM), não pattern matching — detalhes e artefatos em
  `docs/grfn1_f4skip_coverage.md`.
- **Alinhamento real LWK × Kernemul no dispatch (2026-11-17):** comparando a
  *sequência de instruções* (não índice de chunk) da janela final, o sufixo
  comum terminando em `0x18AD30` é de **7.486 instruções**; a diferença
  imediatamente anterior é de **instância de thunk**, não de lógica
  (LWK `0x1B40FD..0x1B411C` vs KE `0x2AAD7E..0x2AADA3`, rejuntando em
  `0x2489DD` e seguindo idênticos). A única diferença de 1 instrução dentro do
  trecho alinhado é `0x172667` (`pushfq`), que o Kernemul registra e o harness
  LWK virtualiza. Alegação anterior de "caminho igual até Z" fica **corrigida**:
  vale só para essa janela local. O alinhamento global foi medido depois (ver a
  entrada "Mapa do alinhamento cookie→dispatch" abaixo): há dois splits com
  rejoin e a cauda fecha alinhada; o que não está provado é a *causa* do
  split #1. Detalhes: `docs/grfn1_f4skip_coverage.md` e
  `docs/frame_topology_cookie_dispatch.md`.
- **Mapa do alinhamento cookie→dispatch (2026-11-17):** alinhamento por
  **subsequência** (`lwk-tools/subsequence_align.py`) entre a capture (com
  buracos de execução nativa) e o stream completo do KE (`km-full.rva.bin`,
  376.882.424 RVAs):
  - idênticos por **25.458** instruções após o cookie, até o próprio `jmp`;
  - **split #1, X = `0x165933C` (`jmp rax`)**: LWK → `0xD59863`; o KE →
    `0x30046F` e paga **610.556** instruções (47.459 RVAs distintos no detour,
    47.460 incluindo o rejoin; laço de 7.481 ×46, 1 alloc em `0xE0EB1`, memset
    `0x9F900`) antes de rejuntar. **Causa resolvida em 2026-11-17**:
    `DriverObject->DriverSection` era NULL no LWK e não-NULL no KE; o teste em
    `0x16593F7`/`cmovne` em `0x165945C` escolhia o handler (ver abaixo);
  - **Z = `0xD59863`**: re-junção real (as **3.813** instruções seguintes
    idênticas);
  - **split #2 = `0xD5A7F0` (`jmp rax`)**: LWK → `0xAEB247` e paga **74.998**
    instruções (9.631 RVAs, laço de 6.872 ×11) até **rejuntar em `0xCC63E5`**,
    que é para onde o KE foi direto.  A conclusão anterior de "sem rejunte"
    estava errada: o teste parava no primeiro mismatch;
  - **cauda**: **98,2%** das instruções da cauda LWK existem em algum ponto do
    resto do KE; os únicos trechos só-LWK são 436 instr em `0x61AD3B` e 18 em
    `0x176687`; as **7.486** instruções finais do lado LWK alinham até o dispatch
    `0x18AD30` (a leitura anterior de "converge só intermitentemente" vinha do
    teste sem `--skip-partial`);
  - **criação em runtime**: nos sites diretos de `ExAllocatePoolWithTag` /
    `ExFreePoolWithTag`, o LWK faz **7 alloc / 0 free** e o KE **22 alloc /
    22 free** no trecho cookie→dispatch;
  - **código gerado em runtime: negativo global** — `lwk-tools/flow_check.c`
    recalcula o `flow64` (janela de 15 B em RIP) a partir da imagem carregada
    (arquivo + 500 DIR64) e bate em **376.882.424 / 376.882.424** instruções,
    `mismatches=0`; o teste focal em `0xE85782` também mostra bytes idênticos ao
    arquivo antes da execução (hipótese de SMC ali rejeitada);
  - **semântica do bloco repetido (2026-11-17)**: o detour LWK é 10+1
    iterações idênticas de uma cadeia straight-line de 6.872 instruções
    (MBA: `mov`/`and`/`not`/`imul`/`movabs`/`cmovne`), com 680 stores/iteração
    na pilha (26 valores mudam). A cadeia percorre
    `KUSER_SHARED_DATA+0x30` = `NtSystemRoot` de 2 em 2 bytes, testando cada
    palavra contra zero: os 11 valores são `43 3A 5C 57 69 6E 64 6F 77 73 00`
    = **`C:\Windows\0`**. O KE não executa esse check (`0x206B48D` = 0 hits);
    o detour dele é 46 × uma cadeia de 7.481 instruções, mesmo perfil MBA e
    **sem** KUSER;
  - **causa de X resolvida (2026-11-17)**: o packer lê
    `DRIVER_OBJECT->DriverSection` (+0x28) em `0x16593E9`; o harness canônico
    zerava o campo.  Correção: `lwk_driver_entry_build_guest_objects("vgk.sys")`
    + `driver.DriverSection`/`DriverExtension` antes de
    `setup_guest_entry_arguments`.  No run de 1,5M o `jmp` agora vai para
    `0x30046F` (mesmo handler do KE) e rejunta em `0xD59863` no cursor KE
    `183.016.569`; no-step segue `crashed=0`, `leaks=0`, C365.  O split #2
    (`0xD5A7F0`, LWK `0xAEB247` vs KE `0xCC63E5`) **permanece**.
  - **Environment contract audit v2 (2026-11-17):** `lwk-tools/env_contract_audit.py`
    reproduz o N2 (`DriverSection` NULL vs não-NULL) e rejeita o caso seguinte:
    ponteiro não-nulo para `KLDR_DATA_TABLE_ENTRY`/`DRIVER_EXTENSION` **zerado**
    vira `ZEROED_REQUIRED_OBJECT` (não `MATCH`).  O schema é o catálogo
    versionado de 21 estruturas com perfis `win10_22h2_x64` (default),
    `win11_24h2_x64` e `win11_25h2_x64`: `KLDR` 0xA0, `DRIVER_EXTENSION`
    0x28/0x58, `KPCR.Irql +0x50`, `KUSER` 0x720/0xA80 com `KSYSTEM_TIME` e
    overlay `TickCount`/`TickCountQuad`.  `MajorFunction[]` elemento a elemento;
    `UNICODE_STRING` por texto; `LIST_ENTRY`/`KSYSTEM_TIME` compostos.
    O `scan` reporta **toda leitura** de ambiente; a cadeia de controle é
    opcional (`causal=unproven`, `--no-control`), com GS/FS e access attributes.
    Inventário e limites em `docs/env_contract_audit.md`.
    O harness agora liga `DriverExtension->DriverObject` e exporta o snapshot
    (`LWK_ENV_SNAPSHOT`); o diff real acusa `DriverSection`/`KLDR` zerados.
    Preencher o conteúdo da LDR entry (DllBase/EntryPoint/nomes/links) foi
    tentado e crashou em `0x9F6D2` (fonte `0xFFFF9FAA36B98150`, entry
    `0x142CBE13C`, destino `0x700000017320`); foi revertido — N2 segue
    `0x30046F -> 0xD59863`, 1.5M, `crashed=0`.  O próximo contrato é o decode
    de nome/entry do loader, não só o ponteiro.
  Detalhes: `docs/lwk_ke_alignment.md` (método/números) e
  `docs/frame_topology_cookie_dispatch.md` (topologia do fluxo).
- **Timeline C365 / seletor (2026-10-15; `rearm-d`, TID 495495):**
  - **Cadeia observada de V:** `0x140CCAF33` grava zero em
    `0x6000007FD900` (`idx 3.035.194`); esse zero é lido em `idx 4.274.357`.
    Um cálculo MBA grava em `[rsp+0x2c0]` (`idx 4.279.089`); no evento seguinte
    `0x141224457` grava `V=0xC100A6610404379E` em `0x6000007FD950`
    (`idx 4.280.790`). **Bit 60 de V = 0.** O writer do valor foi reduzido nesta
    ocorrência: B=C=0 e `A(D)=C100A6610404379E` para o D observado. Ainda estão
    abertas a essencialidade dos roots e a generalização para outras execuções;
    ver `docs/c365_investigation.md §15.23`.
  - **Seleção:** `BT r9,0x3c` (`idx 5.666.862`) produz `CF=0`; `SETAE` produz
    1; `TEST r9b,bl` (`idx 5.666.952`) deixa `ZF=0`; `CMOVNE`
    (`idx 5.666.955`) escolhe `0x140E65B6A`, caminho que termina em C365.
    Inverter ZF escolhe `0x14182F006` e termina em `0xC0000005`.
  - **Limite/conclusão:** a expansão completa do MBA (`prov/v-mba-full.*`,
    `leaf_count=201 const_count=1656 warnings=0`) mostra que o valor do
    descritor `0xFFFF900000002000` **está no cone de V**: é lido em
    `0x6000007FD8D0` (`idx 4.278.304`, `0x14122194C`) e somado em
    `0x14122196A`. Porém os A/Bs de relocação do arena mantiveram
    `V=0xC100A6610404379E` idêntico — pertinência ao cone ≠ sensibilidade ao
    bit 60. A redução **não é estreita** (124 `EXTERNAL_MEM_INPUT`, 65
    `OBSERVED_MEM_CHANGE`, muitos escritos de 1 byte por `0x14069Dxxx/
    0x14069Exxx` em `0x7FD4xx`/`0x7FCFxx`), indício de raízes não rastreadas.
    O writer de V foi reduzido para este baseline; a contribuição causal dos
    roots ao bit seletor continua aberta. Detalhes da trilha e dos limites:
    `docs/c365_investigation.md §15.8–15.11, §15.23`.
  - **Famílias de raízes (§15.12–15.13):** das 201 raízes do cone de V, as
    maiores são laços: 6 famílias × 21 ocorrências com **passo de índice
    exatamente `7177`** — bytes em `0x7FD4xx`/`0x7000000185xx`
    (`0x14069D119/D48E/D4A3`) e words `0x7FCF80/88/90`
    (`0x14069E254/E289/E294`); `0x14069D26D` aparece 15×. São o corpo de um
    **laço de mistura byte-a-byte** (máscaras `0x5555...`/`0xaaaa...ab`), não
    126 dependências distintas. O `FFFF9` é 1/201 e não se destaca (A/B
    negativo). **Causa do bit 60 ainda aberta.**
  - **Laço das 126 raízes (§15.14):** janela reusando `rearm-d.rktrace` por
    faixa (`--start-idx 4104000 --end-idx 4119000`, sem captura nova). Uma
    iteração = **7177 instruções** straight-line (`idx 4.104.507..4.111.683`),
    609 stores / 192 EAs; ciclo de dispatch `0x14069Bxxx→jmp rdx→0x14296Cxxx→
    jmp rdx`. **Continuidade 95/95 OK** entre o fim de uma iteração e o início
    da seguinte (o estado de saída reproduz a entrada; ponteiro avança por
    iteração). Estático: REA/Ghidra **não** tem funções em `.grfn1`
    (`not_in_procedure`) → sem pseudo-C do decompilador; disassembly dos RIPs em
    `out/loop7177/iter1.disasm.{A,B}.txt`. O
    `semantic_block_reducer.py` exige `--trace64` (ausente) e não foi rodado.
  - **Capacidade + pseudo-C (§15.15):** os tools canônicos agora aceitam
    `.trace64`/`.rktrace`/`.htrace` (`collapse_jumps_callstack.reader_for_path`
    + adaptadores em `apply_pe_patches`; reducer auto-detecta). O redutor rodou
    do `rearm-d.rktrace` e gerou o pseudo-C do laço:
    `out/loop7177/reduceN/functions/fn_000000014005DCD8_frame120.c`
    (frame 120, `--no-fold-repeats --recovery-level none`), 15001 rows → 183
    compact statements. O laço é XOR-patológico: `--recovery-level full` estoura
    (>1,1M nós, >2,5 GB).
  - **Verificação do pseudo-C (§15.16):** cobre o laço (último statement
    `DISPATCH_OBSERVED … actual_target=0x14069BE77`); 183 statements, 166
    `TRACE_CORROBORATED` / 17 `TRACE_ONLY`; checagens por rip casam (ex.
    `0x14069D4E0` → `STORE(mem_0x70000001864F, …)`). Ressalvas:
    `validation_mismatches=79` (origem: 1265/15001 rows com `registers_ok=false`)
    e `printer_cutoff_hits=42` (42 expressões truncadas).
  - **Outras raízes (§15.17):** das 201 raízes de V, **141 são o laço**; as 60
    restantes **não** formam família redutível (52 rips, 51 singles) — são a
    fronteira da janela (8 INPUT_REG + 28 pre-window + 14 caller + 6 slots + 1
    constante de imagem + 4 MEM_READ UNKNOWN). Recuar a janela a 3.820.000 só
    resolveu 5 e expôs +230 raízes do **mesmo laço** (426 total, 371 do laço).
    Reduzir as 60 exige *frontier chaining* (algumas cadeias voltam a idx ~11k).
  - **Agrupamento + ponteiro host (§15.18):** encadear até o início da frame 120
    não reduz (55→58); as não-laço são fronteira. Grupos: 7 zeros, 9 valores
    pequenos (flags/tipo, incl. `0x1000004E`), ~18 estados 64-bit, 4 `MEM_READ`
    UNKNOWN, e especiais: descritor de arena, thread-env, imagem. **Sem KUSER.**
    Achado: **ponteiro de host** `0x7FFFE521E9D0`/`0x561043961892` dentro da
    pilha guest alimenta o cone de V (`leaks=0` do harness só cobre regiões
    modeladas).
  - **Os 4 `MEM_READ` UNKNOWN (§15.19):** não são zero; 2 são `call [IAT]` =
    `ExAllocatePoolWithTag` (uso `mov rbx,rax`) e `ZwWriteFile` (uso
    `mov [rsp+0x98],rax`), resolvidos pela tabela de imports (o provenance não
    tem `--image`); 2 são leituras de pilha (`0x7FD438`, `0x7FD938`) sem bytes.
  - **Sensibilidade do bit 60 (§15.22):** painel SOP §6 com hook novo
    `LWK_EXEC_PROBE_SET_REG`. Zerar/inverter bit 60 dos dois valores host
    (`0x7FD8E8` via rdx, `0x7FD9D0` via rax) **não** muda `V` nem o terminal.
    Controle positivo: inverter bit 60 de `V` no writer -> AV `0xC0000005`
    (crashed=1). Logo o bit 60 importa; os dois host não decidem `V` nesses
    pontos. Continuação: zerar/inverter bit60 nos loads de `0x7FD298`/`0x7FD3B0`
    também não muda `V`; zerar `r13` na entrada e antes de sua cópia à stack
    guest tampouco. Baseline stepped alcançou os cinco probes + writer (`4.397.449`
    steps, C365, `crashed=0`). Pendentes: `0x7FD438`/`0x7FD938` sem valor de
    memória observado, outros consumers dos slots host e inputs de estado/laço.
  - **Função roots→V (§15.23):** concluída a composição para o caminho observado.
    `out/bit60_function/V_BIT60_roots_to_V.pseudo.c` define
    `V_FROM_ROOTS(...) -> {V,b60}` com 40.778 SSA defs e 592 roots; o manifesto
    detalhado está em `out/bit60_function/v-bit60-roots-to-v.json`. Roots:
    524 loads UNKNOWN, 64 external memory inputs (anotados, ainda simbólicos),
    2 POP values, RSP inicial e 1 retorno de CALL. C compila sem intrinsics
    opacos; 12 testes passam. Os 524 loads permanecem `VALUE_UNVERIFIED`, logo
    avaliação factual do baseline e essencialidade individual seguem abertas.
    A/B/C final do MBA também consta em §15.23; os antigos contadores 93/201 são
    resultado intermediário supersedido, não a raiz final. Função específica ao
    caminho observado (seletores CMOV tomados); não generalizar a rotas distintas.
    Refinamento: A nesta ocorrência fecha com estados pós-instrução observados:
    `K2*D & M390_read=3EFF599EBBFB4860` no AND de idx 4279031; o complemento
    mascarado por `K1*D` dá `C100A6610404379E`; o outro produto (M550, idx
    4279036) é observado zero. Os bytes dos loads 7FD390/7FD550 continuam
    VALUE_UNVERIFIED. B/C são resultados zero observados; stores de zero nos
    mesmos EAs precedem os loads sem overwrite registrado — o padrão fator-zero/
    MBA já documentado em §§1,15.11. Os bytes seguem não verificados. A está
    fechado também pela função compacta condicionada aos reaching stores:
    `A(D)=(~((K2*D)&~(K3*D)))&(K1*D)`, D=`B053CFE808F1EEB5`, resultado
    `C100A6610404379E`. A sensibilidade anterior root 359798 0→1 ignorava a
    store zero sem overwrite e não é contrafactual válido deste caminho. Não foi
    provada constância para outros D/rotas. Detalhes e ressalvas em §15.23.
  - **Contaminação host→guest (§15.20):** no RKTRACE **no-step** (`rearm-d`), `r13`
    já é `0x7FFFE521E9D0` (stack do host) no **seq 1**, com `rsp` já guest — valor
    herdado de antes do trace (origem não observada). O guest propaga para a
    pilha no **seq 44** (`0x14017271D mov [rsp+0x88],r13` → `0x7FDE08`). Valores
    de memória dos slots são `VALUE_UNVERIFIED` (semântico `inferred=True`);
    `0x561043961892` (PIE host) entra em `r10` no **idx 6648** após
    `call RtlDuplicateUnicodeString`. Gap de código: `guest_ptr_detect_host_leak`
    ignora `0x7F..0x80` como "stack legítima" (incondicional), enquanto
    `classify_guest_address` só aceita essa faixa em `NATIVE` (runs usam
    `hybrid`). `REG_REDIRECT_*` não existem no source; `lwk_execution_transition`
    existe mas não é logado (0 linhas). Causalidade sobre o bit 60: **não
    demonstrada**.
  - **Correções factuais (§15.11):** bit 60 de V = **0** (não 1); HWBP **nunca**
    foi armado no slot de V (`0x6000007FD950`) — só em `0x7FD9E8/0x7FDC88/
    0x7FDF00/0x7FDF80`, todos filtrando `0xFFFF900000002000`. HWBP observa
    store em endereço, não a computação de registrador, então não é a
    ferramenta do trecho que falta (MBA). O `prov/rax-contiguous` parou por cap
    (`--max-nodes=400` default): o MBA em `0x14122xxx` não foi expandido; a
    expansão correta é `prov/v-mba-full.*` sobre `idx 4.100.000..4.280.790`
    (`w_4100000` + `p21/back/w_4240000`). Janelas contíguas em
    `/tmp/opencode/p21/back2/` (`w_600000`..`w_4100000`).

Sinais de saúde esperados no run canônico: `[NT_KERNEL_PE] ... mode=image`,
`[MODULE_IDENTITY]`, `[GS_GUEST_ALIAS]`, `[HOST_LEAK_AUDIT] ... leaks=0`,
`[STUB_CALL_COUNTS] total=<n> unique=<n>`, `driver_status=0x...`, `crashed=0`.

### Estado desta rodada (2026-11-16)

- **Cookie: bug do Kernemul, LWK certo.** O loader do KE rebaseava o
  `__security_cookie` MSVC (`cookie + delta`), um valor opaco; removido →
  **chunk 154 alinhou**. O cookie é `rdtsc ^ (image_base + 0xAF238)`
  (base/tempo-dependente por construção).
- **`LWK_RDTSC_PIN=<v>`** (e `LWK_STUB_OVERRIDE="rdtsc:0x..."`, que vence):
  reescreve `RAX/RDX` depois de cada `0F 31` traçado; deixa o trace LWK
  reproduzível. **Não** resolve o chunk 165 (hipótese do TSC refutada).
- **`LWK_STUB_OVERRIDE`** (tabela genérica, `src/nt/stub_override.c`,
  `docs/stub_overrides.md`): `Nome:valor;...`, aplicada por
  `lwk_stub_override_status()`. Primeiro adotante `BCryptVerifySignature`;
  `rdtsc` também é atendido pela tabela.
- **`LWK_IMAGE_BASE` / `KERNEMUL_IMAGE_BASE`** (teste de base) e **fix de
  fidelidade**: ao relocalizar, o LWK agora reescreve o `ImageBase` no header
  mapeado (Windows/KE fazem). Diagnóstico:
  `[IMAGE_RELOCATION_IDENTITY] ... applied=1 header_image_base=...`.
- **Custo por step** (medido): piso ~30 µs (trap); chunk +1,7 µs; rktrace
  +3,7 µs; auditoria D449 só 7%. O subagent de perf reduziu o handler de
  46.630 → 13.280 ciclos/step (~1,7x wall) com mudanças neutras.
- **Chunk verifier: domínio CTRL_TARGETS** (`docs/chunk_domains.md` §4).
  `ctargets64`/`ctlog`/`ct_skipped` saem dos dois emissores
  (`LWK_CHUNK_CTRL`, `KERNEMUL_CHUNK_CTRL`, `*_CTRL_LOG`, `*_CTRL_STACK/THUNK/POOL`)
  e registram os alvos de transferências **indiretas** como
  `(ordinal, classe, alvo)`, com alvo em RVA quando cai na imagem. O comparador
  tem `CTRL=MATCH/MISMATCH/UNKNOWN`, `--ctrl-only`, `--ctrl-ignore-region`
  (por lado) e `--normalize-ctrl-rva` (padrão), e classifica a primeira
  transferência divergente em `CODE_TARGET_DIVERGENCE` / `ENVIRONMENT_TARGET` /
  `UNREAD_TARGET`. FATO (700k steps LWK × KE, `lwk-ctrl700.lchunk` vs
  `km-ctrl.kchunk`): a comparação crua para no chunk 0 (`CPU_RAW`, stack/pool),
  `FLOW` e `CTRL` casam; `--ctrl-only` reporta a primeira divergência
  **comportamental** no chunk 155 (`jmp` em RVA `0x32C2EF0`, alvo pool/kernel,
  `ENVIRONMENT_TARGET`) e, com as regiões de placement ignoradas, alinha
  171/171 chunks (`LEFT_EXHAUSTED`). Paridade C↔Python: 45 testes, incluindo um
  chunk sintético.
- **Chunk verifier: domínios MEMORY e WRITES** (`docs/chunk_domains.md`).
  `watch` e `writes64`/`wlog` agora saem dos dois emissores
  (`LWK_CHUNK_WRITES`, `KERNEMUL_CHUNK_WRITES`, `*_WRITE_LOG`) e o comparador
  compara MATCH/MISMATCH/UNKNOWN, localiza o primeiro byte do `watch` e a
  primeira escrita divergente, aceita `--normalize-memory-rva`,
  `--writes-only` e `--writes-ignore-region`. FLOW permaneceu idêntico
  (12M: `2929/2928/LEFT_EXHAUSTED`). FATO: `MEMORY MATCH` entre LWK e
  Kernemul no header MZ; a primeira escrita divergente é stack
  (`ENVIRONMENT_ADDRESS_DEPENDENT`). Paridade C↔Python: 5 chunks / 1.704
  escritas, 0 divergências; o teste pegou um bug real (`1ULL << 64` no mask
  de 64 bits, corrigido nos dois emissores).

---

## 0.1 PROBLEMA ABERTO — chunk 165: a VM escolhe outro handler (`jmp rax`)

**Sintoma.** Comparação F4-skip LWK × Kernemul (`--flow-only`): 165 chunks
alinhados, 164 byte-idênticos; divergência no **chunk 165**, step **3595**
dentro do chunk (step global 679.435 do stream traçado).

**A instrução.** `FF E0` (`jmp rax`) em **RVA `0x165933C`** (base LWK
`0x140000000`). Tudo até ali é byte-idêntico, inclusive todas as branches
condicionais — não houve divergência de fluxo antes; só o **valor** de `rax`.

```text
LWK : rax = 0x140D59863       -> salta para RVA 0xD59863 (prologo 41 57 41 56 ...)
KM  : rax = 0xFFFFF80001CD246F -> salta para RVA 0x30046F (thunk E9 5E 91 56 01)
                                  que vai para 0x18695D2 (prologo ... 48 81 EC D0 06)
```

Os dois alvos são handlers válidos; a VM escolheu continuações diferentes.

**Como o valor é construído (dump do KE vs trace do LWK).** No step 915 os
**dois** lados têm a mesma entrada de tabela `rax = 0x14030046F` (ponteiro de
*preferred base*). O lookup `mov rax,[rsp+rax+0x4A0]` (índice `0xB0` nos dois)
devolve a primeira divergência de **valor**, no step 917:

```text
LWK : 0x2ABA93E073ED4779
KM  : 0x7FACBBE173ED4679
```

Esse valor vai para `[rsp+0x280]` e depois compõe o `rax` do `jmp`. É tabela
construída em runtime, não conteúdo do arquivo.

**De onde o valor vem (2026-11-16, rastreado).** A cadeia recua até uma
**leitura de slot de stack** no step 247 do mesmo chunk:

```text
idx 245-247  mov rax,[rsp+0x268]
  LWK rsp=0x6000007FD120 -> slot 0x6000007FD388
  KM  rsp=0xFFFFF80004CD6040 -> slot 0xFFFFF80004CD62A8
  LWK rax=0x12000017F88A8   KM rax=0xFFFFE8000E683608
idx 248      ... rax = 0x2ABA93E073ED4779 (LWK) | 0x7FACBBE173ED4679 (KM)
```

E **não existe writer no trecho traçado**:

- scan do stream inteiro (7.621.156 steps traçados): só 8 stores no slot
  `0x6000007FD388`, todas em kept index `6,33M..7,57M` (reutilizações
  **posteriores** à leitura em 679.435);
- scan de `push`/`push imm`/`call` nos chunks 120..166: nenhum hit.

Conclusão: o slot foi escrito **dentro do callee do F4** (~181M steps com TF
desligado, fora do RKTRACE), ou no setup pré-trace. É por isso que o fluxo dos
chunks 0..164 é idêntico e só o *valor* chega diferente. O alvo da investigação
passa a ser o estado herdado do callee, não o `jmp` nem a tabela.

Tentativa de furar a invisibilidade com watch de escrita:

- LWK `LWK_HWWRITE_EA=0x6000007FD388` — com `arm_step=0` falha
  (`[HWWRITE_SETUP] ... stack=[0x0,+0x0)`), porque arma antes da guest stack
  existir; precisa de `LWK_HWWRITE_STEP=1` (arma no primeiro trap).
- KE `KERNEMUL_MEM_WRITE_WATCH=0xFFFFF80004CD62A8` — arma
  (`[MEM_WATCH_ARM] hook=...`) mas **zero acessos**, e o log mostra
  `physical_alias=unavailable_or_identical` (a página ainda não existia no
  momento do arm); falta armar tardiamente (gatilho por RVA) para o hook valer.

**Achieving writer dentro do callee (LWK, 2026-11-16).** Com
`LWK_HWWRITE_STEP=1` o HWBP de escrita pegou o callee inteiro
(`prev_rip=0x142D3A8FB`, `step=591300`): **4096 hits** (cap do log) no slot
`0x6000007FD388`, com writers em RVAs do `.riot1`, por exemplo:

```text
0x2FBA38C  and rdx,[rsp+0x618]; mov [rsp+0x2E0],rdx   (rsp=0x6000007FD0A8)
0x2FBB2DB  48 F7 94 24 E8 02 00 00 (not qword [rsp+0x2E8]) ...
0x2FBC7D0  ... mov [rsp+0x2E0],r10
0x2FBD826  ...
0x2FBEE31  ...
0x2DBE89D  mov [rsp+0x108],0        (zera o slot nas últimas iterações)
```

Valores gravados são hashes MBA derivados de endereços
(`0xFFFF89ACEF00258F`, `0x765310FFDA70`, `0xFFAAF44BC81AFF80`,
`0xFFD9344C1DFE8980`, `0x40000076DAB8`, ...), e o slot é reescrito muitas
vezes. O cap de 4096 hits do log impede ver a última escrita; usar
`LWK_HWWRITE_VALUE=<valor>` (o filtro roda **antes** do cap) para pegar
exatamente o writer do valor final `0x2ABA93E073ED4779`.

Classificação preliminar: **`STACK_ADDRESS` misturado por MBA** — o callee
constrói a entrada da tabela a partir de hashes de `rsp` (e o teste de mover o
stack confirma a sensibilidade), não de um bit alto de endereço.

**Trace completo de escritas do slot (279.331 hits, sem cap).** Distribuição:

```text
279.275 escritas do próprio callee (guest, .riot1/MBA), step congelado 591300
     56 escritas de um STUB DE HOST, step 667432
        writer host 0x55D4...  prev_rip/modeled 0xFFFFF80010564300
        valores tipo 0x1CF66D4068323025, 0x30252D7568323025, ...
```

A chamada ao endereço modelado `0xFFFFF80010564300` gera
`[FAULT_ENTRY] si_addr=0xfffff80010564300 err=0x5` — o harness captura o exec
fault e despacha o stub de host, que então **escreve 56 vezes no slot**.

Nenhum dos valores observados é o que o trace lê depois
(`0x2ABA93E073ED4779`), o que indica que a **última** escrita foi por um
caminho de **alias/backing** (host escrevendo via ponteiro de host), invisível
ao HWBP armado no VA guest. Próximo passo: resolver qual import/export é
`0xFFFFF80010564300` e inspecionar as escritas desse stub em memória guest —
a divergência pode estar na API, não no packer.

**Descartado (com artefato):**

| hipótese | teste | resultado |
|---|---|---|
| breakpoint `0xCC` do harness em `0x2E7E50A` | BP removido (`docs/d449_investigation.md`) | chunk 153 passou; não é |
| KE rebaseando `__security_cookie` | rebase removido | chunk 154 passou; não é |
| RDTSC como semente | `LWK_RDTSC_PIN=0x186529B8A004E0` | **mesma** divergência, mesmo alvo; não é |
| image base / delta (KE) | KE em `0x140000000` vs `0xFFFFF800019D2000` | **47.604/47.604 chunks com `flow64` idêntico** |
| delta ≠ 0 igual nos dois | LWK `LWK_IMAGE_BASE=0x200000000` (delta `0xC0000000`, reloc `applied=1`, header reescrito) | **muda** o caminho (`0xD5A0F9` → `0xD59ACA`) mas **não converge** com o KE |
| HTRACE do Windows tem o slot | `real-800k.htrace` | 800k records, RVA `0x2CB1FEF..0x32C2EF0`, **100% `.riot1`**, nunca chega em `0x1658F17` |

**O que já se sabe que importa:**

- **Stack é um input do packer (confirmado nos DOIS lados), mas não é o único.**
  LWK com `LWK_STACK_BASE=0x500000000000` muda o caminho do próprio LWK no
  chunk 175 (LWK×LWK). No KE, o knob novo `KERNEMUL_STACK_BASE=0x600000000000`
  mantém chunks 0..164 idênticos e muda o despacho **dentro** do chunk 165: o
  `jmp rax` cai no seq `181.738.365` (baseline: `181.740.419`) e vai para
  **RVA `0x165833B`**, contra `0x30046F` (KE default) e `0xD59863` (LWK).
  Três ambientes → três handlers ⇒ o despacho depende de mais de um input.
  Alinhar exatamente é inviável por construção: LWK usa stack de 8 MB
  (`rsp = topo - 0x28`, `0x6000007FFFD8`), o KE usa 64 KB (máx 1 MB,
  `topo = base + size - 0x100`) e o packer faz hash do `rsp` **completo**.
  Knobs novos no KE: `KERNEMUL_STACK_BASE` e
  `KERNEMUL_CHUNK_STOP_AFTER_DUMP` (para no fim da janela de dump; o teste
  ficou em ~4,5 min em vez de 9).
- **KUSER.** O packer lê KUSER em VA de kernel (`0xFFFFF78000000320`,
  `0xFFFFF78000000004`) e o LWK **já emula isso no fault**
  (`[KUSER_FAULT]` → `[KUSER_EMU_RESULT]`), com guest VA
  `0xFFFFF78000000000` e host em user space. É o único caso hoje de região com
  VA de kernel desacoplado do host.
- **Censo de `shr r64,47` (execução no F4-skip): 566 no total.** O site
  dominante, `0x296AB2F` (456×), opera sobre valores tipo
  `0x8801090283C41245` (parte alta fixa, nibbles baixos variando) — são
  **escalares ofuscados**, não ponteiros; ali o `shr 47` faz parte da
  aritmética MBA, não é teste kernel-vs-user. O segundo site, `0x214C5B9`
  (64×), vê `bit47=1` (valores `0xFFFF9...`). Estático: 358 sites no `.grfn1`.
  Conclusão: **não** há evidência de que o packer decida por "endereço de
  kernel" nos caminhos dominantes.

**A restrição física.** O guest executa nativamente; o CPU usa o VA calculado
direto nas page tables do processo. Em Linux x86-64 `TASK_SIZE_MAX =
0x7ffffffff000`, então `0xFFFFF800...` não é mapeável (`mmap` → `ENOMEM`;
`LWK_IMAGE_BASE`/`LWK_STACK_BASE` nesse VA falham com `ENOMEM`). Só dá para
apresentar VA de kernel ao guest onde o acesso é **emulado** (KUSER); imagem e
stack são dereferenciadas nativamente o tempo todo.

**Pergunta para outros agentes.** Como alinhar um runtime nativo com um mundo
de kernel quando: (a) `rsp` é registrador real e o packer faz hash dele;
(b) a imagem é executada nativamente; (c) o estado da VM é construído em
runtime a partir de hashes desse ambiente (a tabela do step 917)? Procurar
prior art de "address-space illusion" para valores **reportados** (vs.
dereferenciados) e formas de o estado derivado de `rsp` coincidir. Ideia em
avaliação: layout de kernel modelado (`KERNEL_BASE + offset`, como o KUSER)
com fault tratado como erro recuperável — serve para o que só é lido, não para
o que é dereferenciado.

**Reprodução rápida (10 s; não precisa tracejar 7,8M steps):**

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=679600 \
LWK_TRACE_IGNORE_PAIRS=0x142D3A8FB:0x142D3A900,0x142D4AFA9:0x142CCBBDA,\
0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D7B \
LWK_STUB_OVERRIDE=rdtsc:0x186529B8A004E0 \
LWK_CHUNK_OUT=/tmp/opencode/cmp/probe.lchunk LWK_CHUNK_KIND=insn \
LWK_CHUNK_EVERY=4096 LWK_CHUNK_IGNORE_OPCODES=9C,9D \
./build-opt/test_target_driver_entry_experimental
```

Comparar `chunk 165.last_rva` (referência base preferida: `0xD5A0F9`). Para a
instrução exata, `LWK_CHUNK_EVERY=64` +
`lwk-tools/chunk_divergence_dump.py --plan --chunk 165`.

**Artefatos.** `f4fix.rktrace`/`f4fix.lchunk` (LWK base preferida),
`pin.lchunk` (LWK com RDTSC pin), `mutfast*.lchunk` (LWK em `0x200000000`),
`km-f4skip-f.kchunk` (KE em `0xFFFFF800019D2000`), `km-base0.kchunk` (KE em
`0x140000000`), `km-165b.err` (dump step-a-step do chunk 165 do KE).

---

## 1. Onde está cada coisa (índice canônico)

| Tópico | Documento |
|---|---|
| C365 (produtor, cone, TF/host-binding, P20/P21) | `docs/c365_investigation.md` (§1–§15) |
| SOP para novas investigações `.grfn1` (topologia → região → seletor → folha → mutação) | `docs/grfn1_investigation_sop.md` |
| D449 (magic, contrato GS, inventário de hardcodes) | `docs/d449_investigation.md` |
| Árvore de frames / OPEN / slot do C365 / MBA | `docs/frame_topology.md` |
| Loops ignorados e candidatos (`LWK_TRACE_IGNORE_PAIRS`) | `docs/skipped_loops.md` |
| Deep Frame Search (HWBP, sem RKTRACE) | `docs/deep_frame_search.md` |
| Validar arquitetura Griffin + mapa de contexto (`VM_ENTER`, Ghidra) | `docs/griffin_architecture_validation.md` |
| Provenance/MBA e ferramenta `auto_provenance.py` | `docs/provenance_mba_improvements.md` |
| Frames × REA/Ghidra (Evidence IDs) | `docs/frame_full_analysis.md`, `docs/frame_functional_map.md` |
| Ambiente/harness e próximos passos | `docs/project_findings.md` |
| HTRACE × RKTRACE (alinhamento Windows) | `docs/trace_htrace_rktrace_comparison.md` |
| SOP de bisseção de leak (single-step) | `docs/leak_bisection_sop.md` |
| SOP de captura de stubs (sem GDB) | `docs/project_findings.md` ("SOP: capturar entradas/resultados de stub") |
| **Alinhamento LWK × Kernemul (método por subsequência, mapa X/X+Y/Z, modos de trace e tempos)** | `docs/lwk_ke_alignment.md` |
| **Topologia do caminho cookie→dispatch (nós, splits, rejoins, criação em runtime)** | `docs/frame_topology_cookie_dispatch.md` |
| Determinismo (flags/registradores vs RVA; fontes: tempo/KUSER/ponteiros de host) | `docs/determinism_notes.md` |
| Chunk verifier (domínios, WRITES/CTRL, normalização) | `docs/chunk_domains.md`, `docs/chunk_verifier_comparison.md`, `docs/chunk_verifier_roadmap.md` |
| KUSER (`TickCount`/`TickCountMultiplier`, reads) | `archive/docs/kuser_region.md`, `archive/docs/kuser_shared_data_provenance_analysis.md` |
| Contrato de continuação (`0x4BE84`) | `archive/docs/continuation_context.md` |

---

## 2. Findings permanentes (resumo)

C365 / VM:
- O wrapper `.riot1` (`0x142CBE13C`) **retorna** em execução nativa (`init()`
  → `EAX=1` → `jmp rax 0x14004BE84`); o `cmp 0xD4494E49` é morto no run
  allow-pair, que **diverge** do nativo. Ver `docs/c365_investigation.md §13.1`.
- O produtor do C365 foi localizado com o trace completo (TF religado no host
  binding): `0x140E67863 imul eax,r15d,0xD940361D` → `r9=[rsp+0x1D8]`
  (`0x1402E9ED2`). O caminho é uma expressão **MBA dirigida por constante**
  (leaf `movabs`), mas "C365 é constante" é **HIPÓTESE** — o cone **não fecha**.
  Ver `docs/frame_topology.md` e `docs/c365_investigation.md §13`.
- Os 536 EAs-raiz do C365: 154 com writer único, 372 `MEM_RANGE_MERGE`,
  10 `EXTERNAL_MEM_INPUT` (9 read-only: 8 blobs/`.grfn1` + 1 IAT; 1 gravável
  `.data` `0x1400BCDB0` = **handle** de log, não constante). Perseguir byte-origens
  de MERGE **gera novos MERGE** — o cone não reduz. `docs/c365_investigation.md §13.7/§13.8`.
- `E0000050`/`C0000365` vêm da **ISA da VM** via reg-file `0x6000007Fxxxx`; o
  literal `0xE0000050` é código morto (provado por HWBP). `docs/c365_investigation.md §13.10`.
- `.grfn1`/`.riot1` são um interpretador virtualizado + MBA; nem Ghidra/REA nem
  o seed produzem lógica legível. REA MCP reanalisa do zero e **não lê** projeto
  Ghidra semeado. `docs/c365_investigation.md §11.1–§11.4, §12.7`.

Harness (TF / single-step):
- `guest_rflags` × `tracer_step_enabled` separados; guest `#DB` consome TF na
  entrada; `UNHANDLED` rearma o tracer (`MODEL GAP`); redirect temporário
  host→guest restaura GPRs pendentes **antes** do budget check (corrigiu o
  `0xC0000005` pós-cap). `docs/project_findings.md` ("Guest `#DB` / Separação").
- Em host bindings o harness limpa TF e, sem correção, **não religa ali** (buraco
  de milhares a milhões de instruções fora do RKTRACE). **CORREÇÃO (FATO, código
  atual):** o rearm é **obrigatório** em `tests/test_target_driver_entry_experimental.c`
  (sem env) — `lwk_tf_rearm_after_host_binding` + `[GUEST_API_REARM]`; o env
  opt-in `LWK_MUT_REARM_HOST_RET` citado antes **não existe** no build atual
  (a reprodução `rearm-d` confirma: `steps=7.193.746`). `docs/c365_investigation.md §13.9`.
- `triton_trace_semantics.py` tolera record não-disassemblável
  (`[SKIP_UNDECODABLE]`) em vez de abortar. `docs/c365_investigation.md §13.9`.

Ambiente / ferramentas:
- `docs/trace_htrace_rktrace_comparison.md` — bases: RKTRACE `0x140000000`,
  HTRACE `0xFFFFF802A31EC000`.
- Ferramentas canônicas listadas em `AGENTS.md` (`collapse_jumps_callstack.py`,
  `trace_provenance.py`, `auto_provenance.py`, `frame_provenance.py`,
  `semantic_block_reducer.py`, `rktrace.py`, `compare_traces.py`,
  `bisect_leak.sh`, `rea_*.py`).

---

## 2b. Ciclo Griffin: F0–F5 + P6–P11 (arquitetura e contexto)

Doc canônico: `docs/griffin_architecture_validation.md` (§1 fatos estáticos,
§2 útil/não-útil, §3 plano, §4b resultados F0–F5, §6 REA, §7 resultados P6–P11).
Runtime é autoridade; Ghidra/REA é estático.

### Resultado em uma linha
O ciclo saiu de "o Ghidra decompila `.grfn1`" para **uma região com efeito de
entrada conhecido, resumo de efeitos e uma equivalência de expressão verificada**
— mas **ainda não** uma região reconstruída em C com equivalência de **estado**.

### Resultados (F0–F5, 2026-10-14)

- **F0** (baseline): reproduz o estático — **5130 regiões** de frame e **1881**
  arestas PopJmp.
- **F1**: os "blocos pequenos com retorno" **não são blocos** — são trampolins
  `EB FF`; o frame 7 (`0x140190161`) e o frame 48 (`0x140190CDF`) const-foldam
  para **`0x140172667`** = candidato a **`VM_ENTER`** (16 GPRs em slots
  não-sequenciais). 12 entradas STATE_FRAME; layouts **distintos** entre elas
  (caveat, não promover a mapa único). **`0x140172667` não é traçado** (roda
  nativo/TF-off) — só observável por semântica ou HW watch.
- **F2** (**rebaixado** para OBSERVAÇÃO): `0x140E6872F` grava C365 no EA
  `0x6000007FD9D8`; `0x1402E9ED2` lê o **mesmo EA** e valor (idx 5.671.904 →
  5.672.061). Mas as bases de RSP são **diferentes** (`0x6000007FD460` vs
  `0x6000007FD800`), então prova **transporte de valor numa área compartilhada
  da VM**, não persistência de um registrador virtual (ver §7 P7).
- **F3** (parcial): campo do status = `[rsp+0x1d8]` (EA `0x6000007FD9D8`);
  event id = `0x6000007FDA60`. **Não** nomear campo pelo registrador físico.
- **F4** (parcial): Ghidra headless semeado (`vgk-seed`) decompila
  `FUN_140172667`/`FUN_140E65B6A`; `mba_rewrite` reduz ~16% dos tokens;
  P-code geral + prova SMT ainda **não existem**.
- **F5**: **1453** arestas `EB FF` resolvidas por const-fold
  (`STATIC_CONSTPROP`/`TAIL_DISPATCH`); **18/30** alvos `.grfn1` do doc agora
  resolvidos. **HIPÓTESE rebaixada**: convergir para as 12 entradas STATE_FRAME é
  o que foi demonstrado; "tabela seletora de estado" ainda **não** está provado
  (pode ser rede de forwarders). Além disso P6 mostrou que as 12 entradas têm
  **layouts e saídas distintos**.
- **REA**: **não contribuiu**. Só serve para `.text`/`.stub0`/imports; em
  `.grfn1`/`.riot1` dá `not_in_procedure`/`undecodable` e não lê o projeto Ghidra
  semeado. O F4 saiu do **Ghidra headless nosso**.

### Resultados (P6–P11, 2026-10-14) — recuperação semântica

Escopo: **parar de ampliar inventário**; alvo em uma região observável.

- **P6 — ContextBase (estático).** As 12 entradas `STATE_FRAME` têm o mesmo
  `context_base_delta = -0x210` e salvam 14 GPRs, mas **layouts e saídas
  distintos** (`rcx` → `+0xf0/+0x1b0/+0x140/+0x1b8` conforme a entrada; `jmp`
  para alvos diferentes). **Conclusão:** contexto **por classe de entrada**, não
  universal. `FATO` (corrigido): as 12 têm `count=0` no RKTRACE, **mas 3 delas
  executam** no run nativo (probe HWBP `hits=3`) — `count=0` era falso negativo.
- **P7 — continuidade interblocos (OBSERVAÇÃO).** Mesmo EA absoluto
  `0x6000007FD9D8` escrito/lido, mas com bases de RSP diferentes → **workspace
  físico compartilhado** da VM, **não** provado registrador virtual persistente.
- **P8 — P-code (implementado).** `ExportPcode.java` (Raw e High → JSONL com
  `origin_rip` por op). `FUN_140E65B6A` = **6473 ops High**. O `INT_MULT` do
  produtor sai com largura correta (`INT_MULT(4,4)→4` + `INT_ZEXT→8`).
- **P9/P10 — resumo de efeitos (implementado).** `griffin_block_summary.py`:
  `FUN_140E65B6A` = 2407 ops / 17 loads / 26 stores / 2 calls / 39 branches / 1
  ret; `FUN_140172667` = 4066 ops e contém o **dispatcher** `CALL 0x142364D6E`.
- **P11 — equivalência de largura (verificado).**
  `(0xA1425FE9 × 0xD940361D) mod 2³² = 0xC0000365` ✅; o mesmo produto em 64 bits
  dá `0x88d9b5fac0000365` ❌ → tratar `IMUL EAX,…` como 64 bits invalida a prova.

### Implementado (tools/artefatos deste ciclo)

- `lwk-tools/griffin_region_classify.py` — `--candidates`, `--scan-enter`,
  `--constfold-edges` (F5), `--entry-effect` (P6), `--self-test`.
- `lwk-tools/griffin_block_summary.py` — resumo `loads/stores/calls/branches/
  ret` por região (P9/P10), com `--json-out`.
- `lwk-tools/ghidra-scripts/ExportPcode.java` — export Raw/High P-code (P8).
- Testes: `lwk-tools/tests/test_griffin_region_classify.py` +
  `test_griffin_block_summary.py` (**7/7 OK**).
- Artefatos: `/tmp/opencode/f0..f4/`, `/tmp/opencode/f1/constfold.json` (1453
  arestas), `/tmp/opencode/p6/ee_state.json` (efeito de entrada), `/tmp/opencode/p8/`
  (`high.jsonl` 1,6 MB / `raw.jsonl` 56 MB), `/tmp/opencode/p8/high.summary.json`,
  `/tmp/opencode/p15/sem/` (janela de P14/P15).
- `docs/griffin_architecture_validation.md §7` (detalhe) e `proxy §2b` (este).

### P12 — produtor↔consumidor: a diferença `0x3A0` (FATO, 2026-10-14)

Ordem revisada: **P12 feito**. Causa do `0x3A0` = **epílogo do próprio produtor**:

```
140E65B6A  push r15..rbx ; sub rsp,0x3A0     (frame do produtor)
140E6894F  add rsp,0x3A0 ; pop rbx..r15 ; jmp rdx   <-- tail DISPATCH (não é call)
1402E9E6D  sub rsp,0x40                       (bloco seguinte, mesmo frame lógico)
```

RSP (RKTRACE): `0x7FD460` constante no bloco produtor até `5672036`; `add rsp,0x3A0`
→ `0x7FD800`; pops → `0x7FD840`; `jmp rdx` mantém `0x7FD840`; consumidor
`sub rsp,0x40` → `0x7FD800`, lê `[rsp+0x1d8]=0x6000007FD9D8`.

**Base correta = `0x6000007FD840`** (RSP no tail-dispatch, = RSP de entrada do
produtor). Normalizando por ela o campo é `+0x198`. Logo:
- `+0x578` (produtor) e `+0x1d8` (consumidor) são **dois offsets espúrios** do
  mesmo endereço absoluto — não dois campos de contexto;
- a comunicação é **entre blocos do mesmo frame lógico** via área compartilhada,
  **não** prova de registrador virtual (reforça o rebaixamento de F2).

### Correções aplicadas (2026-10-14)

- **`count=0` no RKTRACE ≠ não-execução.** Probe HWBP no run nativo:
  `[EXEC_PROBE_TOTAL] hits=3 completed=3 count=12` → **3 das 12** entradas
  executam (`0x14012985D/0x14012C312/0x140172667`). A ligação `12 entradas →
  produtor C365` **não** está demonstrada; `context_class` do produtor fica
  **UNKNOWN**.
- **High `STORE` ≠ inventário físico.** `griffin_block_summary.py` agora separa
  Raw/High/INDIRECT: `FUN_140E65B6A` High = 26 stores + **7 INDIRECT**, mas
  **Raw = 2201 stores / 3201 loads**. Contar só High subestima ~85×.
- **P11** é validação de largura/semântica do produtor — **não** equivalência de
  bloco (rótulo corrigido).
- **P15 seed:** `K=0xD940361D` é ímpar ⇒ `K⁻¹=0xF63E3C35`; o único input que
  produz C365 é `r15d=0xA1425FE9` → alvo de provenance bem menor.

### P13–P16 (feito, 2026-10-14)

- **P13 — entrada do contexto:** `FUN_140E65B6A` entra em seq 5.669.429 com
  `rsp=0x6000007FD840` (= base de P12) por **tail-dispatch `.grfn1`
  `0x142AE0F4F jmp r8`** (após `add rsp,0x388; pop…`). **Nenhuma** das 12
  STATE_FRAME prepara o contexto → `context_class = UNKNOWN` (mantido).
- **P14 — MemorySSA focalizada:** campo de status EA `0x7FD9D8` = `base+0x198`:
  escrito por `0x142AE0A6F` (upstream, `D419…`) e lido pelo próprio produtor em
  `0x140E65F92` via `[rsp+0x578]` (mesmo EA); depois escrito com C365 por
  `0x140E6872F` e lido por `0x1402E9ED2`. Campo **reutilizado** (reescrita), não
  registrador virtual por bloco.
- **P15 — expressão de `R15D=0xA1425FE9` (caminho observado):**
  `movabs rcx,0x231459EEEBD97217`; `or r9,r10` → `r9=0xFF7FFFFFBFFFFDFF`;
  `imul rcx,r9` → `0xEDC16BB3A1425FE9`; `r15d = low32` → `0xA1425FE9`.
- **P16 — primeiro C da fatia (verificado):** `status = (low32(r9·0x231459EEEBD97217)) · 0xD940361D`;
  confere (`w=0xEDC16BB3A1425FE9`, `source=0xA1425FE9`, `status=0xC0000365`), EA
  `base+0x198` e `next = jmp rdx → 0x1402E9E6D`. **Limite**: vale no caminho
  observado (2 inputs); expressão geral de `r9` e condição de seleção abertas.

### P17–P21 (feito, 2026-10-14)

- **P17 — ponte de memória (FATO):** `[rsp+0x160]` (EA `0x6000007FD5C0`)
  escrito por `0x140E65FD4` (val `EDC16BB3A1425FE9`, w=8) e lido em
  `0x140E6785B` **sem write intermediário** → reaching definition fechada.
- **P18 — simplificação modular (FATO):** `COMB = 0xEBD97217·0xD940361D mod 2³²
  = 0x9A72C69B`; `status = OR_low32 · COMB`; `inv(COMB)=0xCA3CAF93`. (identidade
  dos 32 bits de saída; não autoriza apagar as operações originais.)
- **P19 — o `OR` (parcial):** `r9=movabs 0xBF7FFB7FBB7FF9E7`; `r10=not r10`
  (`0x5634048A85E2B5BC`); `OR_low32=0xBFFFFDFF` (bits 9/30 zerados). Padrão
  compatível com máscara booleana, **não** provado constante → parametrizar.
- **P20 — seletor do `jmp r8` (RESOLVIDO):** o produtor é entrado por um
  **next-block pointer** no workspace `[rsp+0x380]` (EA `0x6000007FD7F8`),
  escrito por `0x142ADE68D` e lido em `0x142AE0ABC` → `jmp r8` (`0x142AE0F4F`).
  A escolha é um **`cmovne`** (`0x142ADE689`): `(r9b & bl) != 0` →
  `0x140E65B6A`, senão `0x14182F006` (os dois são blocos `.grfn1` com o mesmo
  prólogo `push×8; sub rsp,0x3a0`). Semântica da condição ainda aberta.
  Detalhe em `docs/c365_investigation.md §14`.
- **P21 — transporte interblocos (FATO parcial):** `ws.status` (+0x198) escrito
  em `0x140E6872F`, tail-dispatch, lido em `0x1402E9ED2` como 4º argumento.
  C parcial parametrizado emitido. Rótulo corrigido: equivalência **de valores
  na execução observada**, não de todos os efeitos.

### Próximo passo (prioridade)

Duas frentes: **legibilidade Griffin** (P19: provar/refutar que
`r9_before|r10_before` é a máscara `0xBFFFFDFF`) e **causa do C365** (P20
**resolvido** no mecanismo: falta a **semântica da condição** — origem de `bl`/`cl`
(`or bl,cl` @`0x142ADE492`) e de `r9`/`edx` (`mov r9d,edx` @`0x142ADE5E3`) — e o
que o bloco alternativo `0x14182F006` faz). **Bloqueado**: nomear campos
`GriffinContext` (base só comprovada neste caminho/campo). Sem fork do Ghidra.

Detalhe em `docs/griffin_architecture_validation.md §8–§11`.

### C365 — atualização 2026-10-15

- **Causalidade:** flip de ZF no nativo em `0x142ADE689` escolhe `0x14182F006`
  e termina em `0xC0000005`; baseline escolhe `0x140E65B6A` e termina em
  `0xC0000365`. Ainda não sabemos se a AV alternativa é falha do driver ou gap
  do modelo.
- **Writer de V:** scan semântico no `rearm-d`, janela `4.240.000..4.380.000`,
  achou `0x141224457 mov [rdx],rax` (idx 4.280.790), gravando
  `0xC100A6610404379E` em `0x6000007FD950`. `V=rsp+0x4d8`: endereço em slot da
  frame; o valor deriva de MBA e estado anterior da VM, não foi ligado a folha
  ambiental.
- **Como o SOP ajudou:** a topologia identificou o subtree do frame 7 e a captura
  `rearm-d` que cobre o seletor; a checagem da janela/índices tornou possível
  buscar para trás sem supor que o RKTRACE cobria tudo. A mutação nativa separou
  causalidade do seletor de semântica do ramo. O teste-controle de HWBP mostrou
  que o watch não vê stores do driver, evitando tratar um miss como prova.
- **Próximo:** continuar a provenance do cálculo que grava V em
  `0x6000007FD950`, fechar os inputs MBA/raízes anteriores e então testar quais
  inputs afetam especificamente o bit 60. O zero em `0x6000007FD900` é um
  antecedente observado, mas sua sensibilidade ao bit ainda não foi provada.
  Summaries e caveats em §15.8–15.9.
  A provenance focal atual está em `/tmp/opencode/v4280790/prov/` (semânticas
  reusadas de `rearm-d`, cgroup `MemoryMax=1800M`, sem OOM). Detalhe e limites em
  `docs/c365_investigation.md §15` e
  `docs/grfn1_investigation_sop.md`.

---

## 3. Runs e artefatos de referência

- Run canônico / focado / unlimited: ver `AGENTS.md`.
- Captura operacional: `out/2mi-artifacts/frame4-skip-10m/` (stepped)
  e `out/2mi-artifacts/capture/canonical-three-2m.rktrace`.
- Trace com TF religado (contém o produtor): `rearm-b.rktrace`; reprodução
  `2026-10-14`: `/tmp/opencode/rearm-d.rktrace` (allow-pair
  `0x140190161:0x142CBE181`, `steps=7.193.746`); slice standalone
  `chain-slice.rktrace` (seq 4.200.000..5.672.300), chain em
  `/tmp/opencode/chain1d8.*` (`--at-idx 5672061 --explain-slot 1D8`).
- F0–F5 (2026-10-14): artefatos em `/tmp/opencode/f0..f4/`; doc
  `docs/griffin_architecture_validation.md`. Classificador:
  `lwk-tools/griffin_region_classify.py`.
- Collapse/semantics/reducer: `out/2mi-artifacts/{callstack,semantics,reducer-lite}/`.
- Deep Search: `lwk-tools/deep_search_report.py` + `docs/deep_frame_search.md`.
- OOM: o `trace_provenance.py` estoura acima de ~4M events; usar janelas
  `--start-idx/--end-idx` com `--slot-cache` (ver `AGENTS.md`, "Run Times").

---

## 4. Removido deste arquivo (proposital)

O log cronológico abaixo foi removido porque (a) já está consolidado nos docs
canônicos acima, ou (b) era investigação parcial/superseded. O conteúdo está
preservado em `/tmp/opencode/proxy-full-backup-*.md` e no histórico git:
- perf do collapse (`iter_rktrace_light`), remoção de saídas visuais, OOM/chunked
  do 30M → detalhe de implementação de ferramenta;
- leitura de KUSER + `[KUSER_EMU_RESULT]` + limiar → `archive/docs/kuser_region.md`;
- SOP de captura de stubs → `docs/project_findings.md`;
- análise de loops do 30M, unique-tail, 10M revisado, cadeia de boundaries,
  frames 4/5/17/22, subtree F4/F22, prelude/copy/mixer → `docs/skipped_loops.md`;
- Deep Frame Search M0–M2 → `docs/deep_frame_search.md`;
- correções do `frame_topology` / árvore anotada / OPEN=fronteira de kernel →
  `docs/frame_topology.md`;
- REA/MBA, Boundary Map, `mba_rewrite` → `docs/c365_investigation.md §11–§12` e
  `docs/provenance_mba_improvements.md`;
- `pvpv` (fix data-only) → `docs/c365_investigation.md §12`;
- cadeia E0000050 / planos A/B → `docs/c365_investigation.md §13.10`;
- delta de RKTRACE (premissa **falsificada**) → removido, não reproduzir.

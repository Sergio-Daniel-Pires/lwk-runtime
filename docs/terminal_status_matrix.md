# Matriz de terminais: `0xC0000365`, `0xC000007A`, `0xC0000022`

Comparação das três fontes de terminal observadas no alvo, para rastrear **que
tipo de erro** cada uma representa e **o que cada uma valida**.  Regra geral do
projeto: o terminal é **observado**, nunca critério de sucesso.

## 1. Os três terminais

| | **C365** | **C7A** | **C22** |
|---|---|---|---|
| código | `0xC0000365` | `0xC000007A` | `0xC0000022` |
| nome | `STATUS_FAILED_DRIVER_ENTRY` | `STATUS_PROCEDURE_NOT_FOUND` | `STATUS_ACCESS_DENIED` |
| ambiente | LWK (builds **pré-FS NT**) | LWK (**pré-correção §8.19**) | **KE** (referência) + **LWK atual** (pós-§8.19) |
| evidência | `docs/c365_investigation.md`; cadeia de valor + log | RKTRACE 13,4M; `r9` no dispatch `0x18AD30` (idx 13.383.892) | KE: `km-full.out`/`keA.log`; LWK atual: `c22-origin-scanignore.rktrace`/`.json` + `c22-native-probe{,2}.log` |
| carreador | `r9` no **dispatch de log** (`rdx=0xE0000050, r9=0xC0000365`); o dispatch final não foi amostrado | `r9` no **dispatch final** (`rax=0x30666F0F`, `r12=0x142CBE13C`) | `r9` no dispatch `0x18AD30`; LWK atual `0x18ACE4 mov r9,[rsp+0xc0]` (slot `C22`); KE só RVA/snapshot `[rsp+0xc0]` |
| onde nasce | `.grfn1`, sem literal: cópia via arquivo de registradores da VM, índice `(r13d*0xef43cee0)&0xffffffff` | `.grfn1` `0x16CE597` (`imul ecx,ecx,0xA1AE6366`: `0x05D130405B19CEE3` → C7A) | `.grfn1` veredito do packer; LWK atual `r11=C22` (`0x24ACD39`) → slots `0x7FD7C8`/`0x7FD340`/`0x7FD7B0` → `0x20C798 mov r9,[rsp+0x1c0]`; KE histórico até `[rsp+0x1c0]` |
| passos | 1.499.671 (run `ldr5-1.5m`) | 1.499.697 (1,5M) / 13.617.952 (completo) | KE 376.882.424 (stream); LWK atual `steps_captured=10.892.917` (`records=10.695.084`, helper de scan nativo) |
| âncoras | N2→`0x30046F`, Z, N5 | N2→`0x30046F`, Z, N5, `0xCC63E5`, dispatch | KE Z (183.016.569), N5, `0xCC63E5`, dispatch (376.821.508 / `keA` 376.730.937); LWK atual N2 679439, Z 1215177, N5 1218989, dispatch 10634172 |
| `crashed` | 0 | 0 | KE n/a (retornou normalmente); LWK atual 0 (`final_signal=none`) |

`FATO` — C365 e C7A **não são retornos de API nem falhas de loader**: são
valores que o próprio driver calcula na camada ofuscada (`.grfn1`) e leva em
`r9`.  C365 não tem literal em `.grfn1`; C7A tem o literal em `.text` mas ele
**nunca executa** (0 ocorrências nos dois streams).

## 2. O que cada um valida

| terminal | o que valida | o que **não** valida |
|---|---|---|
| **C365** | o LWK (pré-FS) chegava ao fim do `DriverEntry` com um status escolhido pela VM; o caminho de log/bootstatus funcionava | nada sobre o FS NT, nada sobre alinhamento com o KE |
| **C7A** | o LWK atual chega ao dispatch `0x18AD30` com `r9` = status escolhido, após entrar num handler `.grfn1` (`0x16CBB04`, 3.334 instr) que o KE não executa | que a resolução dinâmica falhou (o resolver não roda), que o loader esteja errado, que o FS esteja errado |
| **C22** | que o LWK atual, após §8.19, alcança o mesmo handler C22 (`0x300857 -> 0x272F8A8`), o mesmo `0x20C798 mov r9,[rsp+0x1c0]` e o mesmo dispatch/status `r9=0xC0000022` do KE, sem literal/imediato de C22 executado nem stub/API retornando C22 | que C22 seja o resultado "correto" para este ambiente; que o KE seja fiel ao Windows; que a cadeia MBA do veredito esteja desobfuscada |

## 3. Tipos de erro (taxonomia) e como cada um se detecta

| tipo | assinatura | validação | exemplos |
|---|---|---|---|
| **E-loader** | import não resolvido / `runtime_unresolved_import_trap` | `[STUB_CALL_COUNTS]`, IAT, `MissingModules` | nunca observado como terminal |
| **E-env-field** | campo do ambiente ausente/errado muda um branch | valor do campo + branch no trace | `DriverSection` (N2), `FullDllName` |
| **E-env-coverage** | instrução/registrador não emulado | fault handler + contador de emulação | SSE (`1569`), CR0 (`PRIV_REG=1`) |
| **E-env-path** | string/caminho modelado errado | `[FS_CONTRACT]` + retorno da API | `<bad-str>` nos caminhos |
| **E-driver-dep** | driver resolve/valida e escolhe falhar | status escolhido + ponto de produção | **C365**, **C7A** |
| **E-vm-selection** | handler diferente entre ambientes | presença/ausência de bloco no stream | `0x16CBB04` (LWK-only) vs `0x10B182`+`strcmp` (KE-only) |

## 4. Regras de validação (o que conta como progresso)

1. **C365 → C7A não é progresso por si.**  Os dois são falhas *escolhidas*; a
   mudança só vale se o caminho mudou por um contrato corrigido e documentado.
2. **C7A → C22 só vale se o caminho casar**: mesma seleção de handler, mesmas
   contagens de `strcmp`/probes/FS.  Terminal igual sozinho é coincidência.
   `OBSERVAÇÃO` (2026-12-17) — o C22 atual casa seleção de handler
   (`0xFF5685 -> 0x300857 -> 0x272F8A8`), `0x20C798`/slot e dispatch com o KE;
   `0x7CDA0` 236 = 236, mas `0x8E9C0` 2.428 no LWK contra 2.479 no `keA`
   (51 de diferença registrados; não foi usado para forçar status).
3. **Sucesso (`0x0` ou `0xD4494E49`) não é alvo.**  O wrapper trata
   `0xD4494E49` como sucesso; forçá-lo é manipulação.
4. **Regressão** = perder N2/Z/N5/`0xCC63E5`/dispatch, ou mudar contagem de
   stubs/FS sem explicação.
5. **Nunca** "consertar" terminal mexendo no valor, no `mov`, no destino do
   salto ou na tabela de imports sem evidência.
6. Quando LWK e KE estiverem **alinhados**, o desalinhamento deixa de existir
   como sintoma: a busca passa a ser por **valor** (registrador, memória,
   status), nunca por "onde o trace difere" (`docs/lwk_ke_alignment.md` §7.4).

## 5. Lacunas desta comparação

- **KE sem registradores no dispatch / C22 atual já medido no LWK**: o LWK
  atual tem registro completo (`/tmp/opencode/c22-origin-scanignore.json`,
  `status=0xC0000022`, `r9`, dispatch `0x18AD30@10634172`,
  `handler_of_producer=0x2AB3B7`, `handler_at_dispatch=0x22001F`).  No KE só
  há stream de RVAs (`keA.rva.bin`) e dumps cirúrgicos (`0xFF54B9`/`0xFF5685`);
  o `ke_phase_snapshot.py` só cobre 4 fases iniciais (`registers_only`).  Para
  fechar o KE no dispatch, capturar uma janela de registradores em torno de
  `376.821.508` (ou `376.730.937` no `keA`).
- **C365 não é mais reproduzível** no build atual: o knob de caminho legado foi
  removido junto com o FS NT (§6).  C365 é uma fonte **histórica**.
- Os três terminais são do mesmo binário do driver; nenhum deles prova
  equivalência semântica com Windows — só comportamento do ambiente modelado.

## 6. Correção documental

`LWK_FILE_PATH_LEGACY` **não existe mais no código**: foi removido na
reescrita do FS (`b02dfef`).  Menções a ele em `proxy.md` e em
`docs/lwk_copy_and_loader_contracts.md` são **históricas** e não descrevem um
knob disponível.  O caminho real é o único implementado.

## 7. Registro rastreável (bytecode) por terminal

A taxonomia da §3 é útil para nomear, mas para **trackear** o que importa é um
registro diffável, extraído da própria captura.  Ferramenta:

```text
lwk-tools/terminal_origin.py <rktrace> --pe data/drivers/target_driver.sys \
  --status 0xC000007A --json /tmp/opencode/origin-c7a.json
```

Campos do registro (todos vêm do trace; nada é injetado):

| campo | significado |
|---|---|
| `status`, `carrier` | valor e registrador no **dispatch** (default `0x18AD30`, `r9`) |
| `dispatch` | `(índice, RVA)` do dispatch |
| `carrier_first` | primeira vez que o carrier contém o status |
| `writes` | últimas mudanças do carrier **até o dispatch** (`índice, RVA, reg, opcode, from, to`) |
| `handler_of_producer` | bloco `.grfn1` que contém o `carrier_first` |
| `handler_at_dispatch` | último bloco `.grfn1` antes do dispatch |
| `handler_after` | primeiro bloco `.grfn1` depois do dispatch |
| `anchors` | N2, Z, N5, `0xCC63E5` |

### 7.1 As duas linhas medidas

| campo | **C365** (`frame4-skip`, 4,8M) | **C7A** (`full-14m`, 13,4M) | **C22** (KE) |
|---|---|---|---|
| `status` | `0xC0000365` | `0xC000007A` | `0xC0000022` |
| `carrier` | `r9` | `r9` | não medido |
| `dispatch` | `0x18AD30` @ 4.800.071 | `0x18AD30` @ 13.383.892 | `0x18AD30` @ 376.821.508 (só RVA) |
| `carrier_first` | `0xDF0CF` @ 3.596.387 (**`.stub0`**) | `0x24EE08` @ 12.598.399 (**`.grfn1`**) | — |
| `handler_of_producer` | — (primeiro valor fora de `.grfn1`) | `0x27381B`, 9.337 instr `[12.589.065..12.598.401]` | — |
| `handler_at_dispatch` | `0x125BCC`, 37.220 instr | `0x125BCC`, 55.770 instr | — |

`FATO` — os dois terminais do LWK convergem para o **mesmo bloco de dispatch**
(`0x125BCC`) e entregam o status em `r9`.  O que muda é **de onde o `r9`
recebeu o valor**: `.stub0` no C365, `.grfn1` no C7A.  Essa é a assinatura de
bytecode do terminal — e ela é diffável.

Blocos exclusivos (do `docs/lwk_ke_alignment.md` §7): o LWK executa
`0x16CBB04` (3.334 instr) que o KE não executa; o KE executa
`0x10B182`+`strcmp` (2.479) e `0x7CDA0` (236) que o LWK não executa.

### 7.1.1 C22 atual (LWK pós-§8.19): registro medido

`FATO` — com o ambiente corrigido, o registro do C22 no LWK foi medido pela
mesma ferramenta (`/tmp/opencode/c22-origin-scanignore.json`):

| campo | valor |
|---|---|
| `status` / `carrier` | `0xC0000022` / `r9` |
| `records` | `10.695.084` (captura `c22-origin-scanignore.rktrace`; helper de scan `0x8E2A8..0x8E3DE` nativo) |
| `dispatch` | `0x18AD30` @ `10634172` (`0x18ACE4 mov r9,[rsp+0xc0]` carrega `C22`) |
| `carrier_first` | `0xE85785` @ `8581721` (`0xE8577A mov rax,[rsp+0x220]` → `0xE85782 mov r9,rax`) |
| `handler_of_producer` | `0x2AB3B7`, 11.365 instr `[8.572.549..8.583.913]` |
| `handler_at_dispatch` | `0x22001F`, 49.416 instr `[10.622.958..10.672.373]` |
| `anchors` | N2 `679439`, Z `1215177`, N5 `1218989` |

`FATO` — rota e transporte: em `0xFF5685`, `cmovne r8,rax` escolhe
`rax=0x140300857` (`r14=[rsp+0x3c0]=0x00330606F583D501`, ZF=0); `0xFF90DD
jmp rax` → `0x300857` → `0x14272F8A8` (handler C22), a mesma sequência do
`keA.rva.bin` (`0xFF90DD -> 0x300857 -> 0x272F8A8`).  O status passa por
`0x20C798 mov r9,[rsp+0x1c0]` (slot `0x7FD7B0`, escrito em
`0xE871BD`/`0xBD3920`) e pela cadeia `0x7FD7C8` → `0x7FD340` (`0xE841DC`,
após `0xE841D9 mov rax,[rax]` ler `0x7FD7C8`) → `0xE85782`; o store no slot
`0x7FD7C8` é `0x1424AD45C mov [r12],r11` (`r11=0xC0000022`, primeira
ocorrência de `r11=C22` em `0x24ACD39 add r11,rdi`; operandos MBA não
desdobrados além do bloco).  O KE histórico (`docs/grfn1_f4skip_coverage.md`)
já mostrava o mesmo `0x20C798`/`[rsp+0x1c0]`, o mesmo carrier `r9` no
dispatch e o mesmo veredito do packer sem API/stub/imediato de C22; no trace
LWK os 9 imediatos `0xC0000022` têm 0 execuções e os 7 stubs retornam
`status=0x00000000`.  Detalhes completos em `docs/lwk_ke_alignment.md
§8.20` e `docs/terminal_error_source_sop.md §1.2`.

### 7.1.2 `STATUS_SUCCESS` ambiental (LWK pós-§8.26, 2026-12-18)

`FATO` — after fixing the XCHG/SIB decoder bug and binding `ZwCreateFile`, the
pinned native target reaches `[NATIVE_DRIVER_ENTRY] ... status=0x00000000` and
`driver_status=0x00000000 (STATUS_SUCCESS)` with `crashed=0`,
`final_signal=none`, `STUB_CALL_COUNTS total=345 unique=32` and
`HOST_LEAK_AUDIT ... leaks=0` (`/tmp/opencode/fix_zwcreate_native.log`).  The
driver executed its full modelled workflow (`qsort` count 473 and 11, file
open/read/write/query/close, absent-path `ZwCreateFile` probes returning
`0xC0000034`).  The harness `exit=4` is the legacy strict
`environment_milestones` gate, not the guest status.  Target SHA-256 remains
`04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`.
Single-step (`/tmp/opencode/fix_zwcreate_single_step.log`) timed out at 300 s
(`exit=124`) in the TF-`PUSHFQ` virtualization loop at
`0x142D3F939`/`0x142D3F94E`; native is the reference result.  The same native
path without `LWK_RDTSC_PIN`/`LWK_DETERMINISM*`/kernel-base pins also ends in
`STATUS_SUCCESS` (`/tmp/opencode/real_default_native.log`, real host
`RDTSC`/clock).
Details: `docs/lwk_ke_alignment.md §8.26–§8.27`, `docs/d449_investigation.md §35`.

`OBSERVAÇÃO` — the earlier C22 investigation remains valid for the historical
pre-fix environment; the current path no longer produces C22.

`LIMITE` — this is the `DriverEntry` return value only.  The target called
`PsCreateSystemThread` 4 times (4 KTHREAD/ETHREAD pairs and 4 guest stacks),
but `LWK_SCHEDULE_SYSTEM_THREAD` was unset so none of the 4 threads was
scheduled; the harness stops when `DriverEntry` returns.  In native mode the
targeted fast paths for `0x9F800`/`0x9F961` and `0x8E435` are also active by
default; no mutation/status-forcing knobs were set.

### 7.2 Como usar num diff

1. Rodar a ferramenta nas duas capturas (`--json`).
2. Comparar nesta ordem de significado:
   - `status` diferente → decisão diferente; não é bug por si (§4).
   - `dispatch` diferente → ponto de decisão diferente.
   - `handler_at_dispatch` diferente → o caminho até o dispatch mudou.
   - `handler_of_producer` diferente → o valor nasceu em outro bloco; **é aqui
     que se procura o motivo**.
   - `carrier_first` diferente com mesmo `handler_of_producer` → mesmo bloco,
     entrada diferente (dado/flag).
   - `writes` diferente com todo o resto igual → diferença de valor, não de
     fluxo.
3. Guardar o JSON ao lado do trace; o diff é textual e não depende de prosa.

### 7.3 Exemplo de registro (C7A, campos principais)

```json
{
  "records": 13414871,
  "status": "0xC000007A",
  "carrier": "r9",
  "dispatch": {"index": 13383892, "rva": "0x18AD30"},
  "carrier_first": {"index": 12598399, "rva": "0x24EE08"},
  "handler_of_producer": {"entry_rva": "0x27381B", "instructions": 9337,
                          "start_index": 12589065, "end_index": 12598401},
  "handler_at_dispatch": {"entry_rva": "0x125BCC", "instructions": 55770,
                          "start_index": 13347382, "end_index": 13403151},
  "anchors": {"N2": 679439, "Z": 1215177, "N5": 1218989,
              "N5_destination": 1218990}
}
```

Custo: ~5 min para 13,4M de registros (uma passada), ~1,5 min para 4,8M.

### 7.4 Limites

- **C22 tem registro LWK, mas o stream do KE só tem RVAs**: o C22 atual
  preenche `status/carrier/dispatch/carrier_first/handler_*` em
  `c22-origin-scanignore.json`; o KE só tem RVAs (`keA.rva.bin`) e dumps
  cirúrgicos.  Para fechar o KE no dispatch, capturar uma janela de
  registradores em `376.821.508` (o `ke_phase_snapshot.py` só cobre 4 fases
  iniciais, `registers_only`).
- O `handler_of_producer` do C365 fica vazio porque o primeiro `r9=C365`
  aparece em `.stub0`; a cadeia manual até `.grfn1` está em
  `docs/c365_investigation.md`.  A ferramenta para no primeiro valor do
  carrier — seguir entre registradores é o próximo incremento, se necessário.
- A ferramenta assume PRE_STATE (regs na entrada da instrução) e base
  `0x140000000` (driver); ambos são parâmetros (`--base`, `--dispatch`).

## 8. Verificação reutilizável (quem produz o terminal)

O procedimento para sair do status terminal até o input de ambiente/modelo que
seleciona o caminho está em `docs/terminal_error_source_sop.md`: registro do
terminal (`terminal_origin.py`), cadeia decisor→escritor→registrador/slot,
comparação LWK×KE ancorada em RVA, dump cirúrgico do KE e correção do modelo
com teste unitário (sem forçar o status).  O caso C7A (classe 77,
`ci.dll`/`cng.sys` e alias identity-mapped no `strcmp`) é o exemplo trabalhado.
O C22 atual (pós-§8.19), agora na mesma rota/handler do KE, está registrado em
`docs/lwk_ke_alignment.md §8.20` e `docs/terminal_error_source_sop.md §1.2`:
`0xFF5685 -> 0x300857 -> 0x272F8A8`, `0x20C798 mov r9,[rsp+0x1c0]` e o mesmo
`r9=0xC0000022` no dispatch `0x18AD30`.

## 9. Catálogo de gates de erro

O catálogo consolidado — condição, alvos true/false, valores LWK×KE, cadeia
de input/slot, materialização/transporte do status, mutação causal, evidência
e limites — está em `docs/error_gates_catalog.md`.  Ele estende a verificação
para os casos já documentados:

- `G-C7A-C22`: `0xFF5685 cmovne r8,rax` → `0x30082F` (C7A) ou `0x300857`
  (C22); seleção observada em LWK antigo × KE/LWK pós-§8.19;
- `G-C365`: `0x142ADE689 cmovne r8,rdx` → `0x140E65B6A` (produtor C365) ou
  `0x14182F006` (flip ZF/byte → `0xC0000005`, crash);
- `G-C365-DISPATCH`: `0x1423C3162 jmp *%rax`, slot `[rsp+8]` com
  `runtime_base - preferred_base`;
- `G-N2`: `0x165945C cmovne rdx,[rsp+0x268]` a partir de
  `DriverObject->DriverSection` (`0x165933C jmp rax`);
- `G-D449-ROUTE`: `0x142E7D5F9`/`0x142E7D64D`/`0x142E7D651` — bit54/bit59 →
  selector `DEDD9`/`DEDDE` → `0x142E81693 jmp r9`;
- `G-D449-STATUS`: `D449_STATUS_ENCODER_5BIT`/`0x14304DD2F` →
  `0xD4494E49` e transporte até o wrapper.

A §3 do catálogo lista os candidatos/exclusões que não devem ser confundidos
com gates de erro terminal (N5 aberto, `0x1425BD780` parcial,
`0x2CC3D75`/`0x2D3204C` de fluxo/cópia, `0xC0000258` de modo de captura,
wrapper estático `FUN_14005B950`, literal C7A morto em `0x7CC9E`, e os
retornos de API `0xC00000BB`/`0xC0000004`).

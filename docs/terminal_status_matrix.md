# Matriz de terminais: `0xC0000365`, `0xC000007A`, `0xC0000022`

Comparação das três fontes de terminal observadas no alvo, para rastrear **que
tipo de erro** cada uma representa e **o que cada uma valida**.  Regra geral do
projeto: o terminal é **observado**, nunca critério de sucesso.

## 1. Os três terminais

| | **C365** | **C7A** | **C22** |
|---|---|---|---|
| código | `0xC0000365` | `0xC000007A` | `0xC0000022` |
| nome | `STATUS_FAILED_DRIVER_ENTRY` | `STATUS_PROCEDURE_NOT_FOUND` | `STATUS_ACCESS_DENIED` |
| ambiente | LWK (builds **pré-FS NT**) | LWK (**atual**) | **KE** (referência) |
| evidência | `docs/c365_investigation.md`; cadeia de valor + log | RKTRACE 13,4M; `r9` no dispatch `0x18AD30` (idx 13.383.892) | `km-full.out`: `target_driver.sys returned, status=0xC0000022` |
| carreador | `r9` no **dispatch de log** (`rdx=0xE0000050, r9=0xC0000365`); o dispatch final não foi amostrado | `r9` no **dispatch final** (`rax=0x30666F0F`, `r12=0x142CBE13C`) | **não medido** (sem registradores do KE no dispatch) |
| onde nasce | `.grfn1`, sem literal: cópia via arquivo de registradores da VM, índice `(r13d*0xef43cee0)&0xffffffff` | `.grfn1` `0x16CE597` (`imul ecx,ecx,0xA1AE6366`: `0x05D130405B19CEE3` → C7A) | desconhecido (só o retorno no log) |
| passos | 1.499.671 (run `ldr5-1.5m`) | 1.499.697 (1,5M) / 13.617.952 (completo) | 376.882.424 (stream completo) |
| âncoras | N2→`0x30046F`, Z, N5 | N2→`0x30046F`, Z, N5, `0xCC63E5`, dispatch | Z (183.016.569), N5, `0xCC63E5`, dispatch (376.821.508) |
| `crashed` | 0 | 0 | n/a (o KE retornou normalmente) |

`FATO` — C365 e C7A **não são retornos de API nem falhas de loader**: são
valores que o próprio driver calcula na camada ofuscada (`.grfn1`) e leva em
`r9`.  C365 não tem literal em `.grfn1`; C7A tem o literal em `.text` mas ele
**nunca executa** (0 ocorrências nos dois streams).

## 2. O que cada um valida

| terminal | o que valida | o que **não** valida |
|---|---|---|
| **C365** | o LWK (pré-FS) chegava ao fim do `DriverEntry` com um status escolhido pela VM; o caminho de log/bootstatus funcionava | nada sobre o FS NT, nada sobre alinhamento com o KE |
| **C7A** | o LWK atual chega ao dispatch `0x18AD30` com `r9` = status escolhido, após entrar num handler `.grfn1` (`0x16CBB04`, 3.334 instr) que o KE não executa | que a resolução dinâmica falhou (o resolver não roda), que o loader esteja errado, que o FS esteja errado |
| **C22** | que o KE (referência, não Windows real) leva o mesmo driver ao mesmo dispatch com outro status, após 2.479 `strcmp` e 236 probes de cabeçalho PE | que C22 seja o resultado "correto" para este ambiente; que o KE seja fiel ao Windows |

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

- **C22 sem valor**: não há registradores do KE no dispatch (o
  `ke_phase_snapshot.py` só tem 4 fases iniciais, `registers_only`).  Para
  fechar, capturar uma janela de registradores do KE em torno de
  `376.821.508`.
- **C365 não é mais reproduzível** no build atual: o knob de caminho legado foi
  removido junto com o FS NT (§6).  C365 é uma fonte **histórica**.
- Os três terminais são do mesmo binário do driver; nenhum deles prova
  equivalência semântica com Windows — só comportamento do ambiente modelado.

## 6. Correção documental

`LWK_FILE_PATH_LEGACY` **não existe mais no código**: foi removido na
reescrita do FS (`b02dfef`).  Menções a ele em `proxy.md` e em
`docs/lwk_copy_and_loader_contracts.md` são **históricas** e não descrevem um
knob disponível.  O caminho real é o único implementado.

# proxy.md — estado atual do LWK (2026-11-18) Documento consolidado.  O histórico completo (FS NT, N2, N5, auditor V2, SSE, `FullDllName`, PDB/fases) está nos commits `30020ec`…`92b2a52` e em `docs/project_findings.md`, `docs/d449_investigation.md`, `docs/lwk_copy_and_loader_contracts.md`, `docs/lwk_fs_inventory.md` e `docs/lwk_missing_inventory.md`. **Escopo desta versão:** rodada de auditoria independente do resolver PE e das APIs NT já implementadas (commit `876e7a9`), mais o estado canônico do alvo. **Terminal é observado, não critério de sucesso:** o alvo termina em `0xC000007A` (STATUS_PROCEDURE_NOT_FOUND).  A origem está identificada (§3); o *motivo* da falha de resolução continua aberto (§7). --- ## 1. Run canônico (build final da auditoria) ```text GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \ LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=1500000 \ LWK_TRACE_IGNORE_PAIRS=0x142D3A8FB:0x142D3A900,0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D75 \ LWK_RKTRACE=/tmp/opencode/audit2-1.5m.rktrace \ LWK_ENV_SNAPSHOT=/tmp/opencode/audit2-env.json \ ./build-opt/test_target_driver_entry_experimental ``` ```text N2  0x165933C -> 0x30046F            (679.439) Z   0xD59863                         (1.215.177) N5  0xD5A7F0 -> 0xCC63E5             (1.218.989 / 1.218.990) crashed=0  steps=1.499.697  driver_status=0xC000007A (STATUS_PROCEDURE_NOT_FOUND) [SSE_MEMORY_EMULATIONS] count=1569   [PRIV_REG_EMULATIONS] count=1 snapshot: 74 campos, 24 comparados, 0 mismatches ``` Referência sem single-step (`LWK_NO_SINGLE_STEP=1`): mesmo terminal, mesmas `SSE=1569`/`PRIV_REG=1`, `crashed=0` — sem leak de execução nativa. Comprimento real do run: `steps_captured=13.617.952` (medido com `LWK_TRACE_COUNT_ONLY=1` e os mesmos ignore-pairs).  A janela de 1,5M cobre só o começo; o que acontece depois do teto **não** está em nenhum RKTRACE de 1,5M. Estado do FS no alvo: cria `...\Logs\` (diretório), escreve o log (40/190/172 bytes em offsets 0/40/230) e cria/escreve `\??\C:\Windows\vgkbootstatus.dat` (1 byte).  35 chamadas de stub, 7 nomes (`RtlPcToFileHeader`, `IoCreateFileEx`, `ZwClose`, `ZwWriteFile`, `ZwFlushBuffersFile`, `KeRegisterBugCheckReasonCallback`, `KeDeregisterBugCheckReasonCallback`).  Sinais de saúde do run: `[NT_KERNEL_PE] ... mode=image`, `[GS_GUEST_ALIAS]`, `[HOST_LEAK_AUDIT] modeled_regions=3 leaks=0`, snapshot com 0 mismatches. --- ## 2. Auditoria: defeitos reais corrigidos (commit `876e7a9`) | # | arquivo | defeito | evidência | |---|---|---|---| | 1 | `src/pe/import_audit.c` | `[IAT-DATA]` lia `*(void**)reg->Address` de um export de dados de **1 byte** (`KeNumberProcessors`) | ASan: `global-buffer-overflow`, READ de 8 bytes num objeto de 1 byte (`import_audit.c:485`) | | 2 | `src/pe/pe_reloc.c` | load/store de 8 bytes em destino 4-alinhado | UBSan: `load of misaligned address ... requires 8 byte alignment` (`pe_reloc.c:173`) | | 3 | `src/pe/pe_exports.c` | ordinal livre (`RVA 0`) era reportado como export válido em `base+0`; nome lido sem limite; forwarder sem alvo | `test_pe_import_contract` | | 4 | `src/pe/import_audit.c` | import por ordinal era **silenciosamente ignorado** (IAT ficava com o `IMAGE_ORDINAL64` bruto) | ordinal 42 no teste: agora conta, lista `#42` e grava o trap | | 5 | `src/pe/import_registry.c` | “módulo desconhecido” e “símbolo ausente em módulo conhecido” eram a mesma resposta | `import_registry_has_module()` + `MissingModules` | | 6 | `include/nt/ntdef.h` | `STATUS_PROCEDURE_NOT_FOUND` valia `0xC000007F`, que é **`STATUS_DISK_FULL`** | `test_ntstatus`; com o valor antigo o build falha por `case` duplicado no decoder | | 7 | `src/nt/ntstatus_decode.c` | status de arquivo e `PROCEDURE_NOT_FOUND` saíam como `STATUS_UNKNOWN` | agora imprime `(STATUS_PROCEDURE_NOT_FOUND)` | | 8 | `src/nt/fs_core.c` / `file_stubs.c` | read de 0 bytes com buffer nulo; read de diretório; truncar sem direito de escrita; IOSB publicado duas vezes | `test_fs_core`, `test_file_api` | Contratos novos no FS (testados): share verificado **nos dois sentidos**, cursor síncrono avançando em duas leituras, buffer guest parcialmente mapeado recusado antes de qualquer cópia, `FILE_OVERWRITE*`/`SUPERSEDE` sem escrita → `STATUS_ACCESS_DENIED`, read de diretório → `STATUS_INVALID_DEVICE_REQUEST`. --- ## 3. Origem do `0xC000007A` (medida com captura completa) ### 3.1 O que é fato 1. **O valor não é constante literal em `.text`.**  Ele é *calculado* pela camada ofuscada em `.grfn1`: ```text idx 12.591.403  0x16CE597  imul ecx,ecx,0xA1AE6366 ecx 0x05D130405B19CEE3 -> 0xC000007A idx 12.592.350  0x16CF654  segunda materialização (r8) ``` 2. **O `mov eax,0xC000007A` de `.text` (`0x7CC9E`) não é executado** — nem pelo LWK nem pelo KE (0 ocorrências em 13,4M e 376,9M instruções).  Ele fica no resolver `0x7C9DC`, que também não executa em nenhum dos dois.  Era um falso positivo da rodada anterior. 3. **O LWK executa um bloco de 3.334 instruções em `.grfn1`** (`0x16CBB04`, idx 12.589.068..12.592.401) que o KE **nunca** executa (0 de 3.334; 0 também nos 2.000 RVAs do LWK imediatamente anteriores).  É nesse bloco que o status aparece. 4. **Os dois runs chegam ao mesmo dispatch** `0x18AD30`, mas com status diferentes: LWK `r9=0xC000007A` (`rax=0x30666F0F`, `r12=0x142CBE13C`), KE `0xC0000022` (STATUS_ACCESS_DENIED). 5. O status viaja em **r9**, não em `rax`, até o dispatch. 6. **A decisão é um índice de tabela.**  Em `0xFF90DD` (`jmp rax`) os dois runs executam a mesma instrução mas escolhem entradas diferentes de uma tabela de stubs `jmp rel32` em `.grfn1`: LWK `0x30082F` → `0x141689510`; KE `0x300857` → `0x14272F8A8` (oito entradas depois).  O handler do LWK leva ao bloco que calcula o C7A.  O KE foi executado com dump de registradores por RVA: no `jmp rax` os dois restauram os mesmos objetos (`rdi`=driver object, `rbx`/`rsi`=RegistryPath, `rcx=0x42`) e diferem em `r8` e no alvo; o alvo já está em `rax` **antes** do bloco `0xFF90A1`, que só o re-deriva por MBA. Detalhes em `docs/lwk_ke_alignment.md` §8. ### 3.2 Por que o status continua `0xC000007A` | antes | depois | |---|---| | `driver_status=0xC000007A (STATUS_UNKNOWN)` | `driver_status=0xC000007A (STATUS_PROCEDURE_NOT_FOUND)` | - O **número nunca mudou**, e não deveria: quem o produz é a camada de proteção do driver, não o LWK.  O que estava errado do nosso lado era só o **nome** (decoder) e o valor do *nosso* macro `STATUS_PROCEDURE_NOT_FOUND` (`0x7F`, que é `STATUS_DISK_FULL` → corrigido para `0x7A`).  Esse macro só é usado por `PsRemove*NotifyRoutine`, que este run não chama. - O valor é **decidido** pela seleção de handler da VM; enquanto essa seleção não mudar, o status não muda.  Mudar o status sem mudar a seleção seria manipulação, não progresso. ### 3.3 Classificação - `FATO` — o valor é produzido por código guest (`.grfn1`) por aritmética ofuscada (MBA), não por `mov` literal nem por retorno de stub. - `FATO` — os dois ambientes falham: LWK `0xC000007A`, KE `0xC0000022`. - `HIPÓTESE` (sustentada pela medida) — o dispatcher da proteção seleciona handlers diferentes: o KE faz 2.479 `strcmp` e 236 probes de cabeçalho PE; o LWK faz zero dos dois e entra no handler que calcula o status.  Ver `docs/lwk_ke_alignment.md` §7. - `NÃO PROVADO` — qual condição/símbolo esse handler avalia, e se o caminho do KE (ACCESS_DENIED) é o "correto" para este ambiente. ### 3.4 Referências externas - `KernelRuntimeImport` retorna `STATUS_PROCEDURE_NOT_FOUND` de `DriverEntry` quando a rotina resolvida dinamicamente é nula (driver produz o status sem falha de loader). - ReactOS `ldrutils.c` retorna o mesmo status quando a imagem não oferece a tabela/rotina pedida. - `MmGetSystemRoutineAddress` retorna **NULL** (não o status) quando não encontra; se o status aparece depois dela, alguém converteu o NULL. - Vanguard issue #87: um `vgk.sys` real falhou com `ERROR_PROC_NOT_FOUND` por depender de `HalpDmaGetIommuInterface`, rotina privada do HAL não exportada naquela build.  Mostra que a dependência existe em algumas versões; **não** prova que seja o mesmo símbolo aqui (binário diferente). --- ## 3.2 Primeiro desvio de fluxo com captura completa (chunk 1996) `FATO` — o run completo sem `LWK_TRACE_IGNORE_PAIRS` terminou em `driver_status=0xC000007A`, `crashed=0`, `steps_captured=470.298.439`.  Com ele o `chunk_verify` alinha **1.996 chunks / 8.175.616 instruções** de fluxo idêntico ao KE e para no chunk 1996 (antes parava no 144, por buraco de instrumentação — §3.1 de `docs/lwk_ke_alignment.md` §8.3). O passo exato (`rktrace_chunk_map.py` + `chunk_divergence_dump.py`, um rerun do KE): ```text chunk 1996, step 2686:  0x2CC3D75  jne 0x143084000 LWK  rflags=0x286 (ZF=0)  → 0x3084000   (salta) KE   rflags=0xC6  (ZF=1)  → 0x2CC3D7B  (cai) ``` `FATO` — o ZF vem do `popfq` em `0x2CC3D58` (`push [rsp+0xa0]` / `popfq`), que restaura um slot de flags salvo pelo guest: `mov [rax],r9` em `0x2DC0733`, com `r9` = flags.  Nos dois lados o valor gravado difere **só no IF** (LWK `0x286`, KE `0x86`), mas o valor **lido** difere no IF e no ZF (LWK `0x286`, KE `0xC6`). `OBSERVAÇÃO` — as flags já divergem no início do chunk (663 de 2.687 passos com flags semânticas diferentes, `idx=0`: LWK `0x207`, KE `0x86`).  O desvio em `0x2CC3D75` é a primeira vez que uma diferença de valor **muda o fluxo**; a origem dessa diferença não é localizável com FLOW apenas, porque os checkpoints CV1 não têm domínio de CPU (`CPU_RAW`/`CPU_SYMBOLIC` = UNKNOWN). `FATO` — o ZF daquele `jne` **não é flag de CPU nem vazamento do TF**: o valor de flags é sintetizado pela própria VM (`shl r15,6; or rax,r15; or r9,rax` em `0x2DC0703..0x2DC0716`), com o bit 6 vindo de um booleano do frame (`mov r15,[rsp+0x280]` em `0x2DC00CB`) e o bit 9 (IF) do slot salvo — IF é a diferença de modelagem conhecida e o `jne` não a usa. Testes (só flags de ambiente, sem mudar código): | teste | resultado | |---|---| | TF **off** sobre o bloco (`LWK_TRACE_IGNORE_PAIRS=0x142CC3D4C:0x142CC3D7B`) | salta igual: 4.575/4.777 para `0x3084000` — não é o `popfq` virtualizado | | KE, stream completo | 4.668/4.876 para `0x3084000` — distribuição equivalente (~95,7%) | | mutação `force_flag:0x2CC3D75:0x40:0x0:chunk=1996` (FORÇA ZF=0) | alinhamento vai de 1996 → **1999**; próxima divergência `0x2DBF224` | | allow-pair (`LWK_TRACE_ALLOW_PAIRS`) | 200.117 passos, terminal `0xC000007A`, bloco nunca executado — nativo não reproduz o single-step | Leitura: é um único passo, numa única iteração, onde o booleano calculado pelo guest difere — não inversão sistemática nem artefato do TF. **Causa encontrada (§8.7 do `docs/lwk_ke_alignment.md`).** Mini provenance canônico (`triton_trace_semantics` em janela + `trace_provenance --explain-slot 370`): o booleano é `sete` de `cmp byte [rax],0`, com `rax = [rsp+0x370]` apontando para dentro da imagem do kernel — LWK lê `'C'` (RVA `0x16EEC2`), KE lê `0x00` (RVA `0x15BD46`).  E os dois rodam **builds diferentes** de `ntoskrnl.exe` (TimeDateStamp `0x85C858F3` × `0x5ADFD5D6`, SizeOfImage `0x1459000` × `0x1450000`). Teste: rodando o KE com o mesmo kernel do LWK, o `chunk_verify` alinha **9.281 chunks (38.014.976 instruções)** em vez de 1.996, e o primeiro desvio passa para o chunk 9281 — mesmo terminal `0xC0000022`.  O kernel do KE foi restaurado depois. **Chunk 9281 (kernels fixados).** `cmp r12d,5` em `0x2D3204C`: LWK `r12=4` (cai), KE `r12=5` (salta para `0x2D3254B`).  `r12` é o **resto de `div ecx` com `ecx=6`** em `0x2D12E03`: dividendo `0x235A890C` (mod 6 = 4) no LWK e `0x449C074D` (mod 6 = 5) no KE.  O `trace_provenance --explain-reg r12` resolve o slice inteiro (503 nós, sem frontier): `r12 ← cmove ← [rsp+0x48] ← div ← [rsp+0x70] ← cadeia MBA ← leituras `PREWINDOW`.  Ou seja, mais uma divergência de **valor** que só apareceu como fluxo; a causa fica antes da janela. `FATO` — o switch que consome `r12` **não é estado da VM**: é a **largura de uma cópia de memória**.  `3` = dword (`shr ecx,2`), `4` = qword (`shr ecx,3`), `5`/default = `rep movsb`, todos de `rax` para `[rsp+0x80]` com o tamanho em `[rsp+0x28]`.  LWK escolheu qword, KE escolheu byte — mesmo dado, caminho diferente.  Pseudo-C completo em `docs/riot1_copy_modes.md` e no Anexo A do `docs/lwk_ke_comparison_sop.md`. `FATO` — o desvio **re-alinha a cada iteração**: os dois chegam a `0x2D32B74` (LWK +912 passos, KE +1032), executam **1428 instruções idênticas** e divergem de novo no mesmo `cmp`.  O `chunk_verify` não recupera porque re-alinha por índice de chunk e a fase desliza 120 instruções por volta (§8.9). `FATO` — a raiz do índice: `r12` sai de `buffer[r11 + index*4 + 0x90]`, com `index = V / 0x04000000`.  LWK `V=0x51CE5931` → índice 20, base do buffer `0x142C29000` (dentro da imagem); KE `V=0x4478E32B` → índice 17, base `0xFFFFF80004604000` (pool).  Base é ambiente; índice é valor (§8.10). --- ## 4. Rota no palco Z/N5 — depende do layout do build Quatro execuções, todas com `both`, caminho real, os mesmos ignore-pairs, 1,5M: | build | fonte | diretório | 1.215.177 | N5 | |---|---|---|---|---| | A `fs-final` | `b02dfef` | árvore principal | `0xD59863` (Z) → `0xD5A7F0` | `0xCC63E5` @ 1.218.990 | | B `audit` | `b02dfef` + FS/PE da auditoria | árvore principal | `0x170B710` | `0xCC63E5` @ 1.218.497 | | C `base` | **`b02dfef` limpo** | worktree `/tmp/opencode/wt-base` | `0x170B710` | `0xCC63E5` | | D final | auditoria + correções | árvore principal | `0xD59863` (Z) → `0xD5A7F0` | `0xCC63E5` @ 1.218.990 | O par decisivo é **A vs C**: mesmo commit, mesma flag, mesma entrada; muda só o diretório de build.  O destino é o mesmo nos quatro. `FATO` — o gate deriva o alvo de um salto de um hash em `.riot1` (`0x1FCE2A5`), e o hash cobre endereços determinados pelo linker (offset de `IoCreateFileEx`: `0x31920` no build A, `0x31450` no build C).  Duas execuções do mesmo binário (ASLR diferente) dão a mesma rota; as 22 linhas de `[FS_CONTRACT]` e as 35 chamadas de stub são idênticas em A e B. Consequências: - “Z→N5 igual ao KE” **não** é invariante nem critério de aceitação. - O que se mantém como evidência: destino `0xCC63E5`, N2 `0x30046F`, `crashed=0`, `HOST_LEAK_AUDIT leaks=0`, snapshot 0 mismatches. - Nada foi reintroduzido para forçar a rota.  O knob de caminho legado (`LWK_FILE_PATH_LEGACY`) **não existe mais no código** (removido em `b02dfef`); ver `docs/terminal_status_matrix.md` §6. --- ## 5. Resolver de exports/imports: o que existe - `pe_lookup_export()` devolve resultado classificado e a string do forwarder: `PE_EXPORT_FOUND` / `PE_EXPORT_NOT_FOUND` (inclui ordinal livre) / `PE_EXPORT_IS_FORWARDER` (`NTDLL.RtlFoo`) / `PE_EXPORT_INVALID_IMAGE`. - `lwk_guest_module_lookup_export()`: `0` achado, `1` forwarder, `-1` export ausente, `-2` módulo ausente, `-3` imagem inválida. - Forwarders são **detectados e não seguidos** por nenhuma camada; o chamador recebe `guest_va=0` e `lwk_import_resolve_address` não trata como resolvido (usa o stub).  Sem recursão, não há ciclo a proteger — limitação registrada. - Import por ordinal: registry é indexado por nome, então ordinal é contado (`OrdinalImports`), listado como `#N` e o slot recebe `runtime_unresolved_import_trap`. - Categorias `IMPORT_RESOLVED_REAL` / `IMPORT_STUB_*` / `IMPORT_UNRESOLVED` / `IMPORT_BLOCKER` continuam distintas, com teste. - `MmGetSystemRoutineAddress`: ausente (não usada pelo alvo). --- ## 6. Testes - **33 CTest** — novos: `pe_import_contract` (export nome/ordinal/buraco/ forwarder/imagem inválida; módulo ausente vs export ausente; ordinal com trap) e `ntstatus` (valor + decodificação). - **542 testes Python** (`PYTHONPATH=lwk-tools`, 2 skip). - `test_windows_driver_entry_contract`: PASS. - ASan+UBSan limpos em FS/PE/CRT/string/reloc/status.  Os cinco testes nativos de unwind (`amd64_unwind`, `deep_probe_engine`, `guest_resources`, `native_guest_stack`, `native_nested`) não são ASan-compatíveis porque leem a pilha real do processo como pilha guest — falha pré-existente, fora dos arquivos alterados. --- ## 7. Aberto 1. **Seleção de handler.**  O LWK entra em `0x16CBB04` (`.grfn1`, 3.334 instruções) por `jmp` em `0x27382A`; falta o dispatcher indireto (`jmp rax`, data-driven) que escolheu esse handler.  Como os dois runs já chegam ao mesmo dispatch, a comparação tem de ser **por valor** (índice/ ponteiro do handler), não por presença de RVA. 2. **Causa do ZF em `0x2CC3D75`.**  Resolvida como assimetria de ambiente (§3.2/§8.7): os dois lados rodavam builds diferentes de `ntoskrnl.exe`. Com a imagem alinhada, a primeira divergência vai para o **chunk 9281**. 3. **Chunk 9281.**  `r12 = dividendo mod 6`: LWK `4`, KE `5`.  O slice do `trace_provenance` termina em leituras `PREWINDOW`; falta decidir se estendemos a janela para trás ou implementamos o domínio de CPU/memória nos checkpoints (que resolveria este caso e o anterior de uma vez). 2. **Registradores do KE no dispatch.**  Só existe o RVA (`376.821.508`); sem eles não se compara `r9` (C7A vs C22) no mesmo ponto.  `ke_phase_snapshot` tem apenas 4 fases iniciais (`registers_only`). 3. Captura do retorno: teto ≥ 20M (ou `LWK_RKTRACE_RAW_BIN`); com 14M faltam ~200k instruções finais no arquivo. 4. PDB do alvo ausente; schema segue `partial_known_offsets`. 5. Forwarders de export não são seguidos (§5). 6. IRP/MDL/ECP/oplock/reparse fora do escopo síncrono. 7. Capture parcial (ignore-pairs) não pode ser lido como `NOT_ACCESSED`. Os três terminais observados e as regras de validação estão em `docs/terminal_status_matrix.md`. ## 8. Avisos - **Não** forçar `STATUS_SUCCESS`/`0xD4494E49`; e não “consertar” o terminal mexendo no `mov`, no status ou no destino do salto. - **Não** tratar `Z→N5` como invariante: compare destino, chamadas e `[FS_CONTRACT]`, não o caminho do gate. - **Não** usar `LWK_FILE_PATH_LEGACY=1` como desculpa: o caminho real alcança `0xCC63E5`. - **Não** tratar offsets públicos como verdade do binário alvo; use o PDB com identidade. - **Não** promover `STATUS_PROCEDURE_NOT_FOUND = 0xC000007F`: `0x7F` é `STATUS_DISK_FULL`. --- ## 9. Artefatos e commits `FATO` — as capturas caras que antes viviam em `/tmp/opencode` foram movidas para `out/` (que é ignorado pelo git), porque `/tmp` não sobrevive a reboot. ```text out/nopairs-470m/full-nopairs.rktrace   run COMPLETO do LWK, sem ignore-pairs 470.298.439 passos, 17,43 GB, driver_status=0xC000007A out/nopairs-470m/full-nopairs.lchunk    CV1 do mesmo run (insn/4096, 9C,9D, +WRITES/CTRL) out/nopairs-470m/full-nopairs.map.json  chunk -> record (até chunk 2026) out/nopairs-470m/full-nopairs.blocks.npy índice de blocos (459.122) out/ke-reference/keA.rva.bin            stream do Kernemul (376.791.844 u64) out/ke-reference/keA.kchunk             chunks do KE (91.991 chunks) out/ke-reference/keD.log, keE.log       registradores em 0xFF90DD / 0xFF90A1 out/ke-reference/keB.log, keC.log       janelas por índice (não reprodutíveis) ``` Dumps da divergência do chunk 1996: ```text out/nopairs-470m/slice-1996.txt         slice estático + traço dos dois lados out/nopairs-470m/tests/lwk-tfoff.*      TF off sobre o bloco (raw RVAs + log) out/nopairs-470m/tests/lwk-allow.*      allow-pair (raw RVAs + log) out/ke-reference/ke-mut.kchunk          KE com force_flag ZF=0 no chunk 1996 out/ke-reference/ke-lwkernel.kchunk     KE rodando com o ntoskrnl.exe do LWK out/ke-reference/ke-lwkernel.log        terminal + base mapeada do kernel out/nopairs-470m/prov-1996/             janela semântica do chunk (7.000 eventos, trace_provenance --explain-slot 370)
## Atualização v1.18 / callback (2026-12-20)

`OBSERVAÇÃO` — a tag `NT_STATUS` retorna `0` nativamente; o commit posterior
`d778c4a` retornou `0xC0000365` duas vezes. A/B isolou a mudança de
`ExCreateCallback`. O callback de sistema `\Callback\PowerState` estava
ausente; com ele modelado, o v1.18 voltou a retornar `0`
(`out/v118_final_default28000_native_20261220.log`, sem pins, `crashed=0`),
mas só três threads
iniciaram. O A/B com build 19045 devolveu quatro, mas não é configuração
coerente com o kernel 28000. Um teste separado com kernel Windows
`10.0.19041.7940` autêntico e binding interno validado por PDB retornou
`0`, iniciou quatro threads e terminou 64 rounds com `pending=4`,
`scan_tick=0x17`, `crashed=0`
(`out/v118_kernel19041_bound_threads64_20261220.log`). O callback `5428...`
consta no kernel cache e sua criação é documentada externamente em outra
build; existência no boot da build cache ainda não foi confirmada. Ver
`docs/threads_investigation.md`, atualização
2026-12-20, e os logs persistentes em `out/`.

out/nopairs-470m/tests/ke-1996d.err     dump do KE com registradores (200k passos)
out/nopairs-470m/tests/ctx1996.txt      saída do chunk_divergence_dump (contexto 2700)
```

O clone do Kernemul também saiu de `/tmp`: o fork (branch `lwk-rip-trace`,
`ec66a3c`) agora é `/root/workplace/kernemul`, com `build-x64/kernemul` e
`fs_x86_64/`. O clone upstream que existia em `/root/workplace/kernemul` foi
removido.

```text
/tmp/opencode/audit2-1.5m.rktrace     run canônico de 1,5M
/tmp/opencode/audit2-1.5m.log
/tmp/opencode/audit2-env.json         snapshot (74 campos, 0 mismatches)
/tmp/opencode/audit2-nostep.log       referência sem single-step
/tmp/opencode/cmp/km-full.rva.bin     stream do Kernemul (376,9M, u64 LE)
/tmp/opencode/count-ignore.log        contagem completa: 13.617.952 passos
```

Capturas antigas (builds A/B/C, `lwk-400m`, `ldr*`, `names-*`, slices) foram
removidas de `/tmp` em 2026-11-18, e o `full-14m.rktrace` em 2026-11-19; os
números delas continuam registrados abaixo e em `docs/lwk_ke_alignment.md` §7.

- `00b20eb` — docs: KE nunca executa o resolver; terminal do KE.
- `876e7a9` — pe/fs: auditoria de contrato; correção de
  `STATUS_PROCEDURE_NOT_FOUND`.
- `92b2a52` — FS NT e terminal observado.
- `b02dfef` — núcleo de FS NT, string span, CR/DR.

---

## 10. O KE nunca executa o resolver de exports (FATO, 2026-11-18)

Varredura do stream completo do Kernemul
(`/tmp/opencode/cmp/km-full.rva.bin`, 376.882.424 instruções, entradas u64)
contra os RVAs do caminho de resolução dinâmica:

| RVA | papel | no KE | no LWK |
|---|---|---:|---:|
| `0x18AD30` | dispatch final | 1 (índice 376.821.508) | 1 (13.383.892) |
| `0xD59863` (Z) | rejoin do split #1 | 2 (183.016.569; 376.357.550) | 1 |
| `0xD5A7F0` (N5) | split #2 | 2 (183.020.381; 376.361.362) | 1 |
| `0xCC63E5` | destino do N5 | 1 (183.020.382) | 1 |
| `0xAEB247` | desvio do LWK no N5 | 0 | **0** |
| `0x7C9DC` | **resolver de exports** | **0** | **0** |
| `0x7C900` | wrapper (tail, monta a string) | **0** | **0** |
| `0x7C99E` | chamada do wrapper ao resolver | **0** | **0** |
| `0x7CC9E` | `mov eax,0xC000007A` | **0** | **0** |
| `0x7CB18` / `0x7CC34` | laço de nomes / cálculo de comprimento | **0** | **0** |

O KE executa, na mesma vizinhança, 236 iterações de um bloco de 29 RVAs
(`0x7CDA0..0x7CE1A`) que é um **probe de cabeçalho PE**
(`cmp WORD PTR [rdx],0x5A4D`, checagem "MZ"), não o resolver.

**Terminal do KE**: `target_driver.sys returned, status=0xC0000022`
(STATUS_ACCESS_DENIED), de `/tmp/opencode/cmp/km-full.out`.  Ou seja: os dois
ambientes falham, mas com status **diferentes** — `0xC0000022` no KE e
`0xC000007A` no LWK.  O KE também mostra o mesmo comportamento de FS (mesmas
escritas de log e o `vgkbootstatus.dat` criado/escrito duas vezes), então o FS
não é o que separa os desfechos.

**Nome por nome**: o KE chama o thunk de `strcmp` do driver (`0x8E9C0`, IAT
`0xA3078`) **2.479 vezes**, sempre a partir do mesmo ponto do stream executado
(`0x10B182`), com pares do tipo
`strcmp('PsThreadType','RtlAddAccessFilterAce')` no log do Kernemul.  Esses
nomes não existem como string no arquivo do driver (estão cifrados) e não são
imports — a comparação é feita pelo driver em runtime.

`OBSERVAÇÃO` — `0x10B182` está numa região com **instruções sobrepostas**
(anti-disassembly): os RVAs do stream não coincidem com a decodificação linear
do arquivo (ex.: `0x10B187`, endereço de retorno observado, cai no meio do
encoding de `0x10B182`).  Portanto não se pode concluir a estrutura dessa
rotina só pela desmontagem linear; o que é fato é que o KE faz as comparações
por um caminho de código diferente do resolver `0x7C9DC`.

Consequência: o driver tem **pelo menos dois caminhos de resolução por nome**;
o KE usa o de `0x10B182` (2.479 `strcmp`), o LWK usa o de `0x7C9DC` (0 no KE).
A divergência é a *seleção* entre eles — feita pela camada de proteção — e não
o valor do status.

Consequência: o `0xC000007A` **não é um ponto onde o KE se desalinha** — o KE
não entra no caminho que o produz, em nenhuma das 376,9M instruções (incluindo
as ~61k posteriores ao dispatch).  A divergência é *anterior*: algum input de
ambiente faz o LWK selecionar a resolução dinâmica que o KE nunca faz.

### 10.1 Quem chama o `mov` (análise estática)

- O `mov` está no bloco de falha `0x7CC9D`, alcançado por **dois** desvios
  internos: `test rbx,rbx; je 0x7CC9D` (sem diretório/base) e
  `cmp edi,[rbx+0x18]; jge 0x7CC9D` (laço de nomes esgotado).
- O resolver `0x7C9DC` tem **um único chamador direto**: `0x7C99E`, dentro do
  wrapper que termina em `0x7C900` (monta a string, aceita sintaxe
  `#<ordinal>` — `cmp BYTE PTR [rbx],0x23` — e chama o resolver via
  `call r14` indireto).
- O wrapper **não tem referência estática**: nenhum `e8/e9`, nenhum `lea`
  rip-relativo e nenhum ponteiro absoluto para `0x7C900`/`0x7C9DC` no arquivo.
  Ele é alcançado pelo dispatch da camada de proteção, não por chamada direta —
  é por isso que "quem chama" não fecha estaticamente.
- O wrapper só chega ao resolver se o `call r14` (lookup de módulo) devolver
  não-nulo (`test rax,rax; je`).  Logo, no LWK o módulo foi encontrado e o
  **nome** não estava na tabela de exports que ele percorreu.

### 10.2 Contexto de virtualização

A camada `.riot1`/`.grfn1`, o hash de endereços no gate Z/N5 (§4) e o despacho
indireto do wrapper são compatíveis com a ofuscação por virtualização descrita
na literatura (RE//verse 2026 — taxonomia de ofuscador real com demonstração em
`vgk.sys`; `libgriffin`; Loki).  `HIPÓTESE`, não fato: ainda não identificamos
formalmente VPC, bytecode ou handlers.  O que é `FATO`: o caminho que produz
`0xC000007A` é código guest do driver e o KE nunca o executa.

### 10.3 Próximo passo (medível)

1. **Feito**: com a captura completa (13,4M) a divergência foi localizada — o
   LWK entra em `0x16CBB04` (`.grfn1`) no idx 12.589.068 e executa 3.334
   instruções que o KE não executa, incluindo o cálculo de `0xC000007A`
   (`docs/lwk_ke_alignment.md` §7).
2. Falta a **seleção**: encontrar o dispatcher indireto que escolheu esse
   handler (o LWK chega nele por `jmp 0x16CBB04` em `0x27382A`, precedido do
   `ret` de uma função `.text` com cookie em `0x5B1xx`).  O dispatcher é
   data-driven (`.grfn1`, `jmp rax`), então a comparação tem de ser de
   **valores** (o índice/handler nos dois lados), não de presença de RVA.
3. Usar o **terminal do KE (`0xC0000022`)** como critério de alinhamento: o LWK
   teria de chegar ao mesmo status, e hoje chega a `0xC000007A`.
4. Capturar o retorno com teto ≥ 20M (ou `LWK_RKTRACE_RAW_BIN`): com 14M faltam
   ~200k instruções finais no arquivo.

---

## 11. Escrita em slot de pilha por stub: descartada com dado (2026-11-19)

Pergunta: o driver lê `[rsp+0x68]` em `0x3287DFF` (chunk 13, ~3.300 instruções)
e encontra um valor tipo ponteiro (`0xFFFFA9..`/`0xFFFFAA..`, muda por execução);
no KE o mesmo slot tem `-1`.

Instrumento novo, env-gated (default off), em
`tests/test_target_driver_entry_experimental.c`:

- `LWK_STUB_STACK_TRACE=1` — no despacho de API do guest com host binding,
  salva `guest_va`, `rsp` e 512 bytes de pilha (`[rsp, rsp+0x200)`) e, no
  primeiro trap de passo seguinte, imprime cada qword alterado como
  `[STUB_STACK_DIFF] stub=… off=… ea=… old=… new=…` (1 flush por stub, ≤64
  palavras). Resumo: `[STUB_STACK_SUMMARY] captures=… stubs_with_writes=…`.
- `LWK_STACK_WATCH_EA=<ea>` — vigia um único qword por *estado* a cada passo e
  imprime `[STACK_WATCH] step=… ea=… old=… new=… rip=… prev_rip=… rsp=…`
  (≤16 linhas). É o que atribui o escritor quando o store não é observável pelo
  watchpoint de escrita.

`FATO` — nenhum stub escreveu `0x6000007FD790` antes da leitura. No run de 1M
o primeiro despacho de stub em pilha guest ocorre em `step≈1870`+
(`guest_va=0xFFFFF800102F01F0`, EA `0x7FD7C8`) e o primeiro
`[STUB_STACK_DIFF]` naquele slot só aparece muito depois
(`stub=0xFFFFF800102A7110 off=0x098`), ou seja, depois da leitura em `step=3366`.

`FATO` — a escrita é código guest de `.riot1`:

```text
step=298   prev_rip=0x3284AEC  mov [rsp+0x68],rbp   (rsp=0x60000007FD728)
           0x0000000000000000 -> 0xFFFF9FFFFF80230F
step=1869  prev_rip=0x32866FB  mov [rsp+0x68],rcx  com 0x32866F0: mov rcx,[rsp+0x80]
           0x32866F8: not rcx                          (rsp=0x60000007FD728)
           0xFFFF9FFFFF80230F -> 0xFFFFAA78272874BF
step=3366  0x3287DFF  mov rax,[rsp+0x68]   <- le exatamente esse valor
```

`FATO` — o valor é um spill invertido da própria VM: `slot = ~[rsp+0x80]`, e
`[rsp+0x80]` contém um ponteiro de objeto **do host** (a faixa `0x55…`, a mesma
de `rdi`/`r15` em DriverEntry).  Por isso o valor "muda por execução": é o
complemento de um endereço dependente de ASLR, não um ponteiro canônico
(`0xFFFFA9..` não é canônico).

`OBSERVAÇÃO` — o watchpoint de escrita por perf (`LWK_HWWRITE_EA`) armado no
probe de entrada (step 0) não registrou nenhum hit dentro da janela traçada;
todos os hits reportam `step=999744`.  `HIPÓTESE`: com TF ligado o #DB de
single-step e o #DB do breakpoint de dados caem na mesma instrução e o sample
de perf se perde.  Para atribuir escritor dentro de região single-stepped,
usar `LWK_STACK_WATCH_EA` (estado), não `LWK_HWWRITE_EA`.

Artefatos (`/tmp/opencode`): `stackwatch.log` + `stackwatch-1m.rktrace`
(1M, `LWK_STACK_WATCH_EA=0x6000007FD790`), `stubtrace.log` (1M com
`LWK_STUB_STACK_TRACE=1`, 202 capturas/4186 diffs), `stubtrace4.log`
(probe de EA em `0x142CBE13C`/`0x143287DFF`), `stubtrace-nostep.log`
(referência `LWK_NO_SINGLE_STEP=1`, `crashed=0`).

## 12. Causa: registrador de host na entrada do guest (corrigido, 2026-11-19)

`FATO` — subindo a cadeia com `LWK_STACK_WATCH_EA` (um nível por run), o
escritor original do slot é a própria entrada do guest:

```text
step 72  0x2D30F94  mov [rsp+0x98],r15     r15=0x562B8AC86B40  <- ponteiro HOST
seq 0               rbx/rdi/r15 já eram 0x56… na entrada do DriverEntry
```

`CAUSA` — `lwk_enter_guest_native` salvava os callee-saved do host no contexto
(para o retorno) mas não zerava os registradores vivos antes do `jmp`.  O guest
começava com endereços de host em RBX/RDI/R15 (RDI era o próprio
`&g_native_context`), o `RtlCaptureContext` do packer os copiava para um
CONTEXT na pilha, e daí vinham `0xB7` (LWK) vs `0xF7` (KE) no chunk 13.

`CORREÇÃO` — `14f8990`: zerar RBX/RBP/RDI/RSI/R12–R15 antes de entrar no guest
(o contexto salvo mantém os valores do host para o retorno).  Contrato: só
RAX/RCX/RDX/R8/R9/R11/RSP são definidos na entrada.

`VERIFICAÇÃO` — o writer do step 72 desaparece; o wlog do chunk 13 passa a
`0xF7`/`0x00` e `writes_sym64` do chunk 13 fica **igual ao KE**
(`0xE406EA2280BC4316`).

`FATO` — com isso, dois runs LWK ainda divergiam no chunk 40 por
`KUSER_SHARED_DATA+0x320` (`TickCount`, lido em `0x2F7D0A4`): delta constante
`0x4016` = tempo entre runs.  Com `LWK_DETERMINISM=1` +
`LWK_RDTSC_PIN=0x186529B8A004E0` os dois runs ficam **idênticos nos 400
chunks** (flow/cpu_sym/writes_sym).  O KE equivalente é
`KERNEMUL_DETERMINISM=1` + `KERNEMUL_RDTSC_VALUE`.

Detalhes em `docs/lwk_ke_alignment.md` §8.11–§8.12 e
`docs/chunk_domains.md` (reprodutibilidade).

`FATO` — o `[HOST_LEAK_AUDIT]` não cobria a pilha do guest (só 3 páginas GS).
Foi adicionado `audit_guest_stack_host_leaks()` (chamado em
`destroy_driver_stack()`), que varre a pilha e reporta qwords que caem em
mappings do processo mas não resolvem para região guest:
`[HOST_LEAK_AUDIT_STACK] bytes=0x7FE000 leaks=N source=stub_frames`.

Com a guarda: **96** vazamentos antes da correção → **80** depois (os 16
extras eram os spills dos registradores de entrada).  Os 80 restantes são
frames de host deixados pelos **stubs que rodam na pilha do guest**
(`0x55…C44/C20/C42/C37`, determinísticos), em espaço morto abaixo do `rsp` do
chamador — mesma classe de contrato, ainda aberta: a correção exigiria um
trampolim de upcall para pilha de host.  Até 1M o alvo não leu nenhum deles.

Artefatos: `out/scrub/` (1M com a correção: `lwk.lchunk`, `lwk-b/e/f.lchunk`,
`lwk-noss.log`), `out/domblk/` (par pré-correção), `out/mutr15/` (tentativa de
mutação na entrada), `out/leakguard/{post,neg}.log` (guarda: 80 vs 96).

## 13. Log de escrita, classe única e ambiente (2026-11-19)

`FATO` — o log de escrita não era autoritativo: `decode_store` só modelava
`MOV r/m`, `push reg` e `call rel32`.  Foram adicionados, nos dois emissores,
`decode_other_store` (SSE stores `0F 11/13/17/29/7F/D6`, `push [mem]` FF /6,
`pop [mem]` 8F /0), registrados como **opacos** (EA/largura reais, valor 0).
Também faltava a **chamada** da contagem de `rep movs/stos` (commit anterior
ficou pela metade): corrigido, `writes_block` 100 = 100 e contagem por chunk
idêntica nos 3904 chunks.

`FATO` — classe única de memória privada: o KE aloca objetos e stacks no mesmo
pool, então "objeto" e "stack" não são separáveis por faixa do lado dele.  A
comparação usa classe 2 para pilha/pool/objetos dos dois lados.

`FATO` — o `+0x200` (`0x202` vs `0x82`) era o `pushfq`: o LWK empilha a imagem
lógica (TF mascarado), o KE empilhava as flags emuladas sem IF.  Threads de
kernel do KE agora começam com IF=1 (`add65a1`), restando só `0x80` (SF).

`FATO` — o SF restante era geométrico: a pilha do KE em `0xFFFFF800…` (bit 63
= 1) faz `sub rsp, N` setar SF.  Com `KERNEMUL_STACK_BASE=0x600000000000`
(mesma base do LWK), o alinhamento sobe de 58,3% para **75,7%** e
`value_class` cai de 631 para 11.

| configuração (1M, mesmos parâmetros) | `flow` | `writes_sym` |
|---|---:|---:|
| entry scrub apenas | 3904 | 2173 (55,7%) |
| + decoder + classe única | 3904 | 2176 (55,7%) |
| + KE IF=1 | 3904 | 2277 (58,3%) |
| + pilha pinada nos dois lados | **3904** | **2955 (75,7%)** |
| + topo de pilha igual (`0x6000007EE000` no KE) | 3904 | 3028 (77,6%) |
| + entrada sem registrador sujo (`dc4214a`) | 3904 | 3041 (77,9%) |
| + mesmo kernel nos dois lados (`kernemul/run-lwkernel`) | 3904 | 3284 (84,1%) |
| **+ mesmo RSP inicial (`KERNEMUL_STACK_BASE=0x6000007EE0E0`)** | **3904** | **3405 (87,2%)** |

Receita completa de ambiente (kernel, TSC, relógio, base de módulo, base de
pilha, classe privada) em `docs/lwk_ke_alignment.md` §8.13.  Os 938 chunks
restantes diferem em escalares derivados de endereços de objeto/pool, que
ainda caem em faixas diferentes nos dois runtimes.

Artefatos: `out/uni/` (par com decoder+classe), `out/uni2/` (KE com IF=1),
`out/uni3/` (KE com pilha pinada).

## 14. Taxonomia do resíduo (2026-11-19)

Depois de alinhar kernel + TSC + base/topo de pilha + registradores de entrada,
restam **620 chunks** (15,9%) em `writes_sym`, todos de valor:

| classe | chunks | causa |
|---|---:|---|
| escalar grande/médio | 564 | valor ofuscado pelo packer a partir de endereço |
| escalar pequeno | 43 | flags PF/AF e tamanhos derivados de endereço |
| `class_6_vs_2` | 6 | fila do `KPCR.LockArray`: LWK `KPCR+0x7F0`, KE no pool |
| `module_payload` | 3 | ponteiro de dispatch vindo do estado da VM |
| demais | 4 | objeto/valor ofuscado |

Primeiro divergente (chunk 2, RVA `0x3284E74`): `RegistryPath & ~DriverObject`
— o packer mistura os dois argumentos, que cada runtime coloca em endereços
próprios.  Não é bug.

Bugs de harness encontrados nesta rodada: `rep movs` sem contagem, stores SSE
fora do log, `r10` sujo na entrada e `KPCR.LockArray` apontando para um RVA
obsoleto (`0xD23880` → `nt!NonPagedPoolLock` em `0xFCA5C8`).  Tudo corrigido.

Detalhe completo em `docs/chunk_verifier_comparison.md` (§ "2026-11-19:
LWK × KE em 1M — taxonomia das diferenças de valor").

## 15. Janela de 3M (2026-11-20)

Par `out/deep3m2/`: 11.710 chunks, `flow` 100%, `writes_sym` 87,4%, taxa de
divergência constante (12,8% antes de 3904, 12,5% depois).  O **chunk 9281**
(seletor de modo do memcpy) agora casa — era artefato de kernel diferente.
Primeiro divergente depois de 3904: chunk 3913 (valor ofuscado de pilha).

Custo por passo medido: LWK 20,5 µs vs KE 3,6 µs (KE ~5,7x mais rápido; o LWK
paga um trap por instrução).  O par de 3M roda em ~70 s.

## 16. 99,1% no 1M (2026-11-20)

O resíduo caiu de 499 para **35 chunks** ao alinhar três coisas que apareceram
nos *deltas* dos valores divergentes: uptime do KUSER (1 h no LWK vs 0 no KE),
base do kernel (`0xFFFFF80010000000` vs `0xFFFFF80000000000`, que vaza em
valores mascarados) e o endereço da fila do `KPCR.LockArray`.  Perfil de tempo
versionado em `tests/profiles/determinism-ke.json`; receita completa em
`docs/chunk_verifier_comparison.md`.

Progressão do dia: 55,7% → 58,3% (IF) → 75,7% (pilha) → 77,9% (RSP sujo) →
84,1% (kernel) → 87,2% (RSP) → 94,6% (tempo) → 98,7% (base do kernel) →
**99,1%** (fila do lock).  `flow` 100% em todas as janelas até 12M.

## 17. 12M com a receita final: 99,9% (2026-11-20)

`out/deep12m2/` vs `out/deep12m/`: 46.838 chunks, `flow` **100%**,
`writes_sym` **99,9%** (35 divergentes).  Todos os 35 estão entre os chunks 2 e
2746; do 2747 ao 46838 (44.092 chunks, ~11,3M instruções) os valores são
idênticos.  Composição: 24 escalares dos objetos de argumento, 7
flags/tamanhos, 3 valores ofuscados de pilha, 1 identidade de objeto.

## 18. 24M: primeira divergência nova no chunk 59531 (2026-11-21)

93.593 chunks: `flow` **100%**, `writes_sym` 98,01%.  Zero divergências entre
os chunks 3904 e 46837; a primeira nova é o chunk **59531** (passo ~15,24M), um
*tamanho* de pilha (`0x346` vs `0x246`, Δ `0x100`) escrito por código guest em
RVA `0x31845F0`.  Cascata a partir do chunk 86.474 (~22,1M, ~18% de densidade),
sempre em valores — nenhum desvio de fluxo.

## 19. Vazamento de TF no 24M: mecanismo (2026-11-23)

A divergência de 15,24M vem da checagem anti-tamper `MZ` (`0x2D54E45`), que faz
`pushfq; pop [rsp+0xD0]` e guarda as flags no estado da VM: no passo 15.236.131
o LWK grava `0x346` e o KE `0x246` (Δ = TF).  O `pushfq` de `0x2D54E50` **não**
aparece entre as 27.092 virtualizações do run nem em nenhum
`[FLAGS_SLOT_ORIGIN]` — executou fora da virtualização e o guest viu o RFLAGS
físico.  Mascarar TF no caminho do IRET não resolveu (revertido).  Instrumentos
novos: `LWK_REGDUMP_RVA` e `LWK_STEPDUMP_FROM/TO`.

## 20. TF por padrão e o allow-pair (2026-11-23)

A regra "TF que o guest não tinha é do tracer" agora é **padrão**
(`LWK_POPFQ_OWNERSHIP=0` desativa).  1M: `flow` 100%, `writes` 3869/3904
(99,10%) — sem regressão.  O caminho do vazamento é o thunk de flags do packer
(`pushfq`/`pop [slot]` em `0x2D1C9C0`, `push [rsp+0x40]; popfq` em `0x2D1C9D8`)
e o valor `0x346` já está na memória dele.  `LWK_POPFQ_VIRTUALIZE=1` muda o
fluxo do anti-trace (267 chunks) e não serve.  `LWK_TRACE_ALLOW_PAIRS` arma mas
aborta neste alvo (`entered=0 abort=1`), então a comparação por chunk continua
exigindo single-step.

## 21. Resíduo do 24M: anti-trace do packer × TF no Kernemul (2026-11-23)

O packer arma TF de propósito (`pushfq` salva 0x297, slot vira 0x346, `popfq`
restaura, `#DB` com `DR6.BS` — log do LWK no passo 637.578).  O Kernemul remove
TF por decisão de backend (`src/emu/x86/whp.cpp:148`), então grava 0x246.  Não é
vazamento do harness nem divergência de código: é fidelidade de emulação.  Fecha
a explicação dos 1.829 chunks do 24M (flow 100% nos dois).

## 22. TF corrigido: retomada de fault emulado (2026-11-23)

`OBSOLETO` §21: o `0x346` **era** vazamento do harness.  O `cmp word [rax]`
em `0x2D14BE5` falha e o handler emula; a retomada em `0x2D14BEA` é um
`pushfq` que executava nativo com o TF do tracer, porque o caminho do SIGSEGV
não chamava `virtualize_resume_sensitive_instruction()`.  Corrigido: a
retomada de fault emulado agora passa pela mesma virtualização do caminho de
trap, e a virtualização observa os flags físicos antes de montar a imagem.

`FATO`: 645k → 0 stores na pilha com TF (antes 4); `pushfq` em `0x2D14BEA`
materializa `0x246`.  1M: flow 100%, writes 3874/3904 (99,23%; antes 99,10%).
3M: flow 100%, writes 11680/11710 (99,74%; receita antiga 87,4%).  Resíduo de
30 chunks é a família de pilha de `docs/lwk_ke_alignment.md §8.11`, sem
nenhum diff com forma de TF.  Run de referência sem single-step: `crashed=0`.

Rede de segurança permanente: `[PUSHFQ_TF_SCRUB]` remove o TF do tracer de
qualquer `pushfq` nativo aposentado antes de o valor virar estado do guest
(contagem 0 no run saudável).  A/B isolando a rede (`LWK_TRACE_HIDE_TF_PUSHFQ=0`,
todo `pushfq` nativo): 99,23% com rede vs 79,79% sem.

## 23. 24M depois do fix de TF (2026-11-23)

`out/tffix24m/lwk.lchunk` (93.670 chunks, `crashed=0`, `0xC000007A`) ×
`out/deep24m/ke.kchunk`: `flow` 93.593/93.593 = 100%, `writes_sym`
91.736/93.593 = **98,016%**.  Sumiram 7 chunks: 2490, 2492, 2734, 2745, 2746
(imagem `0x346`) e 59531, 59532 (`0x346` vs `0x246`, xor `0x100`).  Nenhum xor
`0x100` restante.

`CORREÇÃO` — a cascata de 1.827 chunks a partir de 86.474 **não** era TF (a
atribuição anterior estava errada): o primeiro valor divergente é o ponteiro de
poço `0x700000010040` (LWK) vs `0xFFFFF800019E3000` (KE).  É a família de
layout de poço de `docs/lwk_ke_alignment.md §8.13/§8.14`, que exige mover
alocações de um dos runtimes.  Entre 2.747 e 86.473 não há divergência alguma.

## 24. SOP: família de 86.474 é endereço de alocação de pool (2026-11-23)

Janela do KE no chunk 86.474 (`out/tffix24m/ke-dump-86474.err`): em
`0x2D4ACF6` (`call [rsp+0x48]`) o stub `ExAllocatePoolWithTag(flags=0x42,
size=24832, tag='Stub')` devolve `0xFFFFF800019E3000` no KE e
`0x700000010040` no LWK; o `push rax` em `0x2D21D7D` grava em `0x7FD8E0` e o
`mov [rsp+0xD8],rax` em `0x2D0FB03` em `0x7FD798`.  Mesmo call site, mesmo
tamanho (`0x6100`), mesma ordem de alocação; só o endereço difere.

`CLASSIFICAÇÃO` — `ENVIRONMENT_TARGET` (layout do alocador), não código: flow
idêntico e nenhuma condição/flag envolvida.  O pool do KE já consumiu
`0x582FC0` antes (KPCR/objetos do runtime).

`A/B DO KNOB (2026-11-23) — REFUTADO`: `out/pool24m`
(`LWK_POOL_GUEST_BASE=0xFFFFF80001460000` + `LWK_POOL_HEADER_SIZE=0x582FC0`)
alinha as duas primeiras alocações (`0xFFFFF800019E2FC0`, `0xFFFFF800019E3000`)
mas derruba `writes_sym` de 98,016% para 72,896% (25.367 chunks; 23.515 novos a
partir do 2747; `0x1B999` -> `0x1B9B4`).  O 1M reproduz (445 vs 30).  `flow`
100% e mesmos passos: o deslocamento muda estado derivado do layout antes do
alvo.  Knob rejeitado; default mantido em 98,016%.

`INVÁLIDO (2026-11-25)` — este A/B foi refeito e o resultado abaixo **não se
sustenta**.  Naquele dia o cache de kernels ganhou uma entrada nova
(`182020eb…`, `current.json` atualizado às 14:05) e `LWK_NT_MODE=image` sem
`LWK_NTOSKRNL_PATH` passou a usar **outro ntoskrnl** que o do KE
(`71be168d…`).  Com o kernel pinado no arquivo do KE, o mesmo knob dá
**exatamente as 30 divergências do baseline** no 1M.  Ver a seção
"Kernel pin" abaixo.

`REGRA NOVA` — pinar `LWK_NTOSKRNL_PATH` no ntoskrnl do KE em toda comparação:
o `current.json` do cache mudou em 2026-11-25 14:05 (`182020eb…`), e sem o pin
o LWK rodou com kernel diferente (`nt+0x1B4` = `0x1B9B4` vs `0x1B999`),
produzindo 445 diffs no 1M e 25.367 no 24M.  Com o pin: baseline 30, knob de
pool 30, delta=0 30.

`KNOB + KERNEL PINADO (2026-11-25)`: `out/poolpin24m` = 98,021% (1.852 chunks;
baseline 1.857), 1M com 30 diffs.  O ponteiro de pool em 86.474 passa a bater
(`0xFFFFF800019E3000`); o que sobra no chunk é `0x6100`/`'Stub'` (size/tag da
chamada) no KE vs `0x142D4ACFA` (retorno do `call [rsp+0x48]`) no LWK — estado
de registradores/pilha em volta do stub de import.  Knob fica fora da receita
(ganho de 5 chunks); próximo contrato é o do stub de import.

## 25. 24M em 99,253%: redirect de import + fila do lock (2026-11-25)

Baseline 1.857 chunks (98,016%) -> **699 (99,253%)**, com kernel pinado
(`71be168d…`) e knob de pool.  Correções: (a) **import redirect só altera
RAX** — o harness guarda/restaura `rcx/rdx/r8/r9/r10/r11` no retorno do stub
(o KE faz o mesmo; dump seq 22175540 com `rcx=0x200, rdx=0x6100, r8='Stub'
idênticos antes/depois); (b) **KPCR.LockArray aponta a fila `0xFCA5C0`**, não o
lock `0xFCA5C8` — o guest faz `mov rcx,[lock_array+0x68]; add rcx,8`, então o
default do campo estava `+8` alto.  1M: 6 diffs (99,85%); 3M: 6 (99,95%).

Resíduo: 5 chunks de layout do `KernelExecutionContext` (`0xFFFF9000…` vs os
objetos do KE em `0xFFFFF800019…`) + 1 de relógio (`0x20978F` vs `0x186529`) +
693 chunks de cascata de ofuscação a partir de 86.474.  `flow` 100%,
`crashed=0`, `0xC000007A`.  Artefatos: `out/final24m`, `out/final3m`,
`out/lock1m`, `out/redir1m`, `out/redir24m`.

## 26. Runner canônico com todos os pins (2026-11-25)

`lwk-tools/run_pinned.sh` centraliza a tabela de pins validada:
`pins`, `lwk <outdir> [steps]`, `ke <outdir>`, `compare <lwk> <ke>`.  Ele
checa o `sha256` do kernel (`71be168d…`) antes de cada lado e aplica:
`LWK_NTOSKRNL_PATH`, `LWK_RDTSC_PIN`/`KERNEMUL_RDTSC_VALUE`
(`0x186529B8A004E0`), perfil de determinismo, `LWK_NT_GUEST_BASE`
(`0xFFFFF80000000000`), `LWK_KPCR_GUEST_BASE`=`LWK_GS_GUEST_BASE`
(`0xFFFFF800019D1000`), `LWK_GS_LOCK_QUEUE_OFFSET=0x8E80`,
`LWK_STACK_BASE=0x600000000000`/`KERNEMUL_STACK_BASE=0x6000007EE0E0`,
`LWK_POOL_GUEST_BASE=0xFFFFF80001460000` + header `0x582FC0`, namespaces de
import (`0xFFFFF8001F000000`/`0xFFFFF8002F000000`) e o emissor
`insn/256/9C,9D/0x32EE000/writes/write_log=256`.  Overrides por variável de
ambiente.  Testado com smoke runs dos dois lados.

## 27. Sonda pós-24M: ignore-pairs não comparam o terminal (2026-11-25)

`out/post24m` (LWK, 3 pares de ignore, 999k passos, completa, `0xC000007A`) vs
`out/post24m/ke2` (KE, mesmos pares, `KERNEMUL_TRACE_PAIR_MAX=0`, 1,47M chunks,
`0xC0000022`): FLOW alinha 2.757 chunks e diverge no 2.757 (RVA `0x3058898`).
Com TF off nos trechos ignorados o LWK perde o pin de RDTSC e a virtualização
de `pushfq`, e o packer anti-trace muda de caminho — a sonda mostra que o
terminal é alcançável, mas não o compara.  Comparar o fluxo final exige TF on
em ~398M passos (~5h).  O default `KERNEMUL_TRACE_PAIR_MAX=8.4M` truncava o par
frame-14; usar `0` quando o par precisar ir até o exit.

## 28. Custo do terminal: 376M passos, não é loop (2026-11-26)

`out/full/ke` (KE completo, sem pares) = 1.554.912 chunks / ~398M instruções,
`status=0xC0000022`.  Os 3 pares de ignore cobrem só ~22M (loops anti-trace); os
~376M restantes são trabalho funcional do packer, sem par `start:exit` que os
pule — o packer revisita os RVAs, então um par não expressa "pular N
instruções".  `LWK_TRACE_MAX_STEPS` conta eventos: `out/post24m` parou em
`events=1000000` (998.974 guardados) e `out/ign3m` em `events=3000000`
(2.997.261), ainda dentro do packer (`0x2D9FBDD`).  Traçar o terminal com
fidelidade = ~376M single-step (~4,5h); a fase nativa chega ao mesmo
`0xC000007A` (`crashed=0`), mas sem fluxo comparável.

## 29. Disco: 3 processos seguravam logs deletados de 52-62 GB (2026-11-26)

`df` estava em 100%. O espaço não estava em `out/` (23G) nem em `/root`
(94G): três `test_target_driver_entry_experimental` sobreviventes dos smokes do
backend Unicorn continuavam escrevendo em `out/uc-smoke/run.log` **já
deletado** (o loop de auditoria pós-run).  `lsof +L1` mostrava 62,6G + 54,9G +
52,1G abertos por esses PIDs.  Matar os três liberou ~200G (`df`: 167G usados,
205G livres).

Remediação: o backend Unicorn agora faz `_exit` depois de imprimir o terminal
(commit 5380bab), então o loop não pode mais rodar; e a regra de higiene no
AGENTS manda checar `lsof +L1` antes de culpar a árvore.  `out/` foi podado de
23G para 18G removendo os runs exploratórios (`post24m`, `full`, `ign1`,
`ign3m`, `redir24m`, `poolpin24m`, `pool24m`, `tffix24m`, `tffix`); os números
medidos continuam em `docs/lwk_ke_alignment.md` / `docs/chunk_verifier_comparison.md`.

## 30. Engineering loop: PoC com supervisor + agentes nativos (2026-12-08)

PoC do laboratório contínuo em `lwk-tools/engineering/run.py` +
`.opencode/agents/*.md`; desenho, estados e limitações em
`docs/engineering_loop.md`.  O supervisor é um **supervisor de processos**:
backlog JSONL, orçamento (`budget.json`), timeout/`RLIMIT_AS`, verificação
independente em outro processo, ledger por fingerprint (reuso) e estado
retomável em `out/engineering/runs/<run-id>/state.json`.  Nada de IR/decoder/
solver novo; as ferramentas canônicas continuam sendo a infraestrutura.

Rodada `poc1`: **5/5 VERIFIED**, 68 s de parede, **US$ 0,00** com
`opencode/deepseek-v4.1-flash-free`.  Medições: regiões Griffin já
desobfuscadas 73 testes/10,9 s; Triton 20k instruções 22,8 s (~939 ev/s,
89 MiB, 1000 mismatches retidos); `loop_inventory` 633.700 registros/28,9 s
(G4 63 iterações); Scanner 32,6–41,4 s/74 MiB devolvendo inventário + 3
gargalos.  A rodada `poc1-reuse` reusou **4/4** tarefas determinísticas em 1 s.

**Correção (rodada `venv5m`, 2026-12-08):** a sonda de `poc1` procurou
`lwk-tools/.venv-griffin` e concluiu "venv ausente".  O venv existe na **raiz**
(`.venv-griffin`, 121 MB) e funciona: z3 4.16.0.0, miasm 0.1.5, pytest 8.4.1;
o Python base é que não tem Z3/Miasm.  `venv5m` (2 rounds, limite 300 s)
executou `t004` 0,2 s/19 MiB (sonda corrigida), `t006` 31,0 s/74 MiB (13
testes do modelo de memória), `t007` 5,3 s/66 MiB (2 fixtures Miasm) e `t008`
61,3 s/70 MiB (audit SMT do Golden Path, 80.578 bytes, 25+25 certificados);
round 2 reusou as 6 tarefas.  Elapsed ~69 s, wall sum ~98 s (t006 em paralelo),
US$ 0,00.

Consequência: o próximo gargalo é medido, não suposto — (a) custo de
proveniência em traces grandes; (b) ignore-pairs desligam TF, não pulam
instruções; (c) alinhamento restrito a `flow`/`writes_sym`; (d) benchmark
Triton × Miasm × reducer ainda não rodado (o venv já está disponível).  Próximo
passo: rodar esse benchmark e um ciclo longo com 2–3 agentes e worktree para
`tool-engineer`.

O projeto LWK e o Kernemul também foram vetorizados no Qdrant (`memoria`,
2026-12-08): arquitetura, contratos, runs/pins, resultados 1M/3M/24M, tools e
achados do KE ficam recuperáveis por busca semântica.

## 31. Benchmark de backends semânticos no bloco A (2026-12-08)

`lwk-tools/bench_semantics.py` compara Capstone, Triton, reducer e Miasm sobre
os mesmos bytes/VA (bloco A Griffin `0x142ADE47C..0x142ADE689`, 525 bytes, 93
instruções).  Best-of-5: Capstone 1,8–2,9 ms; Triton 6,7–8,0 ms; reducer
76–118 ms (244 nós/30 memdefs; mediana 90,6 ms); Miasm 111–116 ms (29 IR
blocks/108 assigns; mediana 170,4 ms; 2,1 s no primeiro lift frio).  `FATO` medido: no bloco A o lift Miasm
não é mais barato que o reducer e é ~10× o Triton; ele continua como oráculo
independente em blocos pequenos, e a query do `DependencyGraph` ainda não foi
medida.  A verificação é independente (`engineering/verify_bench.py`
redecodifica o bloco e confere hash/counts/nós/assigns); `benchA2` round 2
reusou `t009`/`t010`.

O experimento também corrigiu o supervisor: `depends_on` não era respeitado
(todas as tarefas eram submetidas juntas).  Agora há evento por tarefa,
dependência com status não-sucesso bloqueia o consumidor e `--task` puxa as
dependências transitivas; 14 testes cobrem o ciclo.

## 32. A/B1/B2 pinados: depgraph barato, Miasm não substitui o reducer (2026-12-09)

`t011`–`t015` (run `benchB`, 2 rounds, CPU 0, best-of-5) medem A/B1/B2 com a
query do `DependencyGraph` em R8.  A: Capstone 1,4 ms, Triton 5,3 ms, reducer
87,9 ms (244 nós/30 memdefs), Miasm lift 115,5 ms (29 blocks/108 assigns),
depgraph 2,2 ms (1 resultado/6 nós).  B1 (35 insns, SBB sobreposto): os quatro
concordam em 35; Miasm 46,9 ms vs reducer 47,9 ms; depgraph 1,0 ms.  B2
(276 bytes): Capstone/Triton/reducer 63 insns, **Miasm 65** —
`decoder_divergence=true`, reproduzido pelo verificador independente; a causa
provável é o `JMP rel32`/decode alternativo (HIPÓTESE).  Reducer 102,6 ms
(226 nós/20 memdefs), Miasm 116,3 ms, depgraph 0,3 ms.

`FATO`: a query do DependencyGraph é barata (0,3–2,2 ms) e o lift domina; Miasm
e reducer ficam na mesma ordem de custo, e o Triton é ~10–20× mais barato no
lifting.  Decisão: reducer continua principal; Miasm é oráculo de dependência
em bloco pequeno, não substituto.  O `--task t014` puxou `t011` pela dependência
(round 2 reusou as 5 tarefas), exercitando o gate de `depends_on`.

## 33. Load alto: o log do próprio promtail chegou a 977 MB (2026-12-09)

Sintoma: load average 29–36 com 4 vCPUs, swap em 2,5 GB e a máquina travando.
Não havia `test_target`/benchmark rodando. O `top` mostrava `promtail` ~28%,
`dockerd` ~25% e muitos `runc init` transitórios.

Causa: o container **promtail** tinha o próprio `*-json.log` em **977 MB** com
~674 mil linhas `entry ... has timestamp too old` (o Loki rejeitava entradas
antigas do `fastmakers-empty-app-1`; cada rejeição virava log no stderr do
promtail). O `docker logs` desse container falhava com
`invalid character 'l' after object key:value pair`, e o dockerd gastava CPU
lendo/escrevendo o arquivo. O `runc init` dos healthchecks ficava lento sob
contenção, inflando o load.

Remediação (sem tocar em sessões do usuário):
- `docker stop promtail; truncate -s 0 <promtail-json.log>; docker start promtail`
  → log voltou a ~74 KB, sem novos `timestamp too old`;
- dois processos `opencode` **parados** (`Tl`, 51 e 19 dias, 0 RSS) foram
  mortos; não havia trabalho em andamento.

Medido: load 29 → 13,8 (caindo), swap 2,5 GB → 1,17 GB, RAM livre 664 MB →
1,54 GB, tarefas 379 → 308.  O cgroup pai do Docker está em **2,5 vCPU / 4 GiB**
(`docker-host-guard`), com 188k períodos throttled; os containers usam ~1 core
no total e não são o gargalo principal.  Os maiores consumidores restantes são
as sessões OpenCode (6 TUIs, ~1,7 GB RSS, algumas de 4–12 dias) e o
code-server (~460 MB + watchers).  Fechar TUIs destacadas é a maior economia de
RAM, mas é decisão do usuário.

## 34. Loop auto-incremental: plan gera e executa a próxima tarefa (2026-12-09)

`run.py plan` lê `lwk-tools/engineering/capabilities.json` + artefatos e gera
backlog em `backlog.generated.jsonl`: região sem benchmark → `auto-bench-<x>`;
benchmark com `decoder_divergence=true` e sem localizador →
`auto-localize-<x>`; `improvements` abertas com `task` → tarefa da fila.
`run.py loop --iterations N --minutes M` repete `plan → run → plan` e para
quando não há tarefa nova.

Rodada `selfinc` (5 min): iteração 1 gerou `auto-localize-b2`, rodou em 6,1 s e
verificou; iteração 2 não achou nada novo.  O localizador novo
(`lwk-tools/bench_divergence.py`) mostrou que a primeira divergência de B2 é em
`0x140129923` (`rcl eax, cl` no Capstone vs `SAR AL, 0x1` em `0x140129921` no
Miasm), **antes** do `JMP rel32` do exit — a hipótese de que o JMP causava as
duas instruções extras está refutada como causa inicial.

`FATO`: o loop agora muda o conhecimento sozinho (planeja, executa, verifica e
pode corrigir uma hipótese).  `LIMITAÇÃO`: aplicar melhorias de **código**
ainda é manual; `auto-apply` está registrado como melhoria aberta em
`capabilities.json` (árvore limpa + testes + rollback).

## 35. `apply` com gate e custo do implicit=True (2026-12-09)

`run.py apply <patch> --test ...` aplica patches atrás de árvore limpa, paths
permitidos, testes e rollback; em submódulo commita também o ponteiro.  O gate
foi exercitado com `out/engineering/proposals/0001-depgraph-implicit.patch`
(flag `--depgraph-implicit` no `bench_semantics.py`): 3 testes OK, commit
`da79600` no `lwk-tools` e ponteiro `d8d73dc` na raiz.

Medições `t016`/`t017`: no bloco A, `implicit=True` custa **76,3 s, 16.384
resultados/123 nós** vs 6,4 ms/1 resultado/6 nós com `implicit=False`; em B2 é
barato (1,76 ms/1 resultado/12 nós vs 0,37 ms).  `FATO`: o custo do implicit é
dependente do bloco e explosivo em A — fica opt-in, não query padrão.  O loop
auto-incremental já gera/roda/verifica experimentos e o knowledge mudou (B2
localizado antes do JMP); a aplicação de código agora tem gate e o `loop` chama `apply_pending` a cada
iteração para patches com sidecar de testes, registrando em `applied.json`;
falta apenas o tool-engineer autorar os patches.

## 36. Primeiro patch auto-autorado e aplicado pelo loop (2026-12-09)

O `tool-engineer` (modelo free) recebeu a tarefa `implicit-cap` e editou
`bench_semantics.py` (32+/11-, flag `--depgraph-max-results`, cap com
`itertools.islice`, `depgraph_implicit_truncated`).  O supervisor rodou o
agente em `lwk-tools`, capturou o diff, rodou os testes, reverteu a árvore e
aplicou pelo gate: **431,7 s**, custo US$ 0, commit `4c04681` no `lwk-tools` e
ponteiro `1f72c37` na raiz.

Efeito em A: sem cap 16.384 resultados/76,3 s; cap 256 1,47 s; cap 4 0,18 s
(`t018`).  `FATO`: o custo escala com o número de resultados.  O ciclo
finding → capability → agente → diff → testes → gate → medição fechou sem
intervenção manual; o limite agora é custo/escopo do agente (~7 min/patch),
não a mecânica.

## 37. Correção: B2 63x65 era artefato do `dis_multiblock` (2026-12-09)

O `bench_divergence` reportou B2 63 (Capstone) vs 65 (Miasm) e primeira
divergência em `0x140129923`. A causa não era o bloco: o Miasm usava
`dis_multiblock`, que **segue branches** e decodifica além do range. Trocando
por decode linear (`dis_block` em ordem de endereço), B2 dá **63/63**; a única
diferença era o alias `movabs`/`mov`. Com normalização de aliases
(`movabs`, `je`/`jz`, `sete`/`setz`, ...) o bloco fecha com `agreement=true` e
zero divergências; o mesmo artefato explicava `.riot1` 38 vs 27 (linear: 38/38).

`FATO`: a conclusão anterior de RCL/SAR em `0x140129923` está superseded; não
há divergência de decode em B2. `bench_semantics` também passou a montar um
`AsmCFG` linear, então B2 mede 63 insns (15 IR blocks/69 assigns) em vez de
65/73. Tasks de sufixo do loop (`early-half`, `late-half`, etc.) estavam
perseguindo o artefato; o valor delas foi expor a limitação da ferramenta.

## 38. Primeiro ganho semântico real: RCL/RCR/SBB em B1/B2 (2026-12-09)

A rodada de 7h foi de medição, não de desobfuscação (falha de alvo do loop).
O primeiro avanço semântico veio depois: `lower_rows()` agora mapeia
`rcl`/`rcr`/`sbb`/`adc` no `ARITH` e injeta o nó de FLAGS como carry-in.
Medido: **B1 35 insns, 0 UNRESOLVED** (RCL 1/RCR 1/SBB 1) e **B2 63 insns,
0 UNRESOLVED** (RCL 2/RCR 1); antes os três ops eram `UNRESOLVED`.
Artefato `out/engineering/grfn1_carry_rotate.json`.  Limite: os **outputs de
CF/FLAGS** continuam simbólicos; B1 segue `AMBIGUOUS_CFG` e B2 `PARTIAL`.
73 testes da recuperação de regiões passam com as novas expectativas.

## 39. Limites identificados e corrigidos pelo loop (2026-12-09)

- `griffin_cluster_cfg.py` usava `parse_int` sem definição → **28 tarefas**
  morriam com `NameError` e não mediam nada. Helper adicionado; o caso
  `0x14307CE00..0x14307CE80` agora mede 29/29.
- Planner endurecido: rejeita input inexistente, região > 8 KB, start/end fora
  de `0x140000000..0x1432EE000`, start ≥ end e par incompleto. 13 dos 691
  planos antigos seriam rejeitados; 23 testes do supervisor passam.
- `0x14306A000..0x14306A800` **não é divergência**: depois do epílogo
  `pop r15; jmp rdx` vêm 1 byte de padding + UNWIND_INFO (padrão 293× em
  `.riot1`). Capstone para no `0x07` inválido; Miasm decodifica dados. O
  `bench_divergence` ganhou `--stop-at-terminal` (opt-in): 16/16.
- `bench_semantics` mantém decode linear sem parar em jmp interno
  (`0x14307CE00` volta a 29/29).

## 41. Auto-aprendizado: drift de medição e falhas repetidas (2026-12-10)

`run.py learn` cria `out/engineering/lessons.json` a partir dos últimos 40
experimentos: classifica semantic/measurement/other, compara o KPI
(`progress.json`: unresolved, opaque_bytes_before, flag_bits) e ativa
`measurement-drift` quando a maioria é medição, há pouca tarefa semântica e o
KPI não melhorou. `plan_tasks` e `plan_agent` descartam tarefas de medição
enquanto a lição estiver ativa; sem alvo semântico, o loop para em vez de
gerar densidade. Falha repetida (mesmo motivo ≥3×) vira `repeated-failure`.

Medido no histórico atual: `measurement-drift` ativo (36 medições × 4
semânticas) e `repeated-failure` (`exit=2` 9×).  O `long-iter` que estava
gerando densscale foi interrompido; 26 testes do supervisor passam.

## 42. SGM#1/#2: heads lower with 0 UNRESOLVED (2026-12-10)

`lwk-tools/engineering/sgm_probe.py` decodifica um range linear e baixa com o
reducer. SGM#1 `0x142E7CE6F..+0x800` (443 insns/2048 B) → 1194 nós, **0
UNRESOLVED**; SGM#2 `0x142E81102..+0x400` (183 insns/1024 B) → 363 nós, **0
UNRESOLVED** (o único gap era `nop`, agora lowering NOP). Isto é
recoverabilidade instrução-a-instrução, não CFG/saída; é o primeiro passo
semântico no SGM.

## 43. SGM: dependência do R8/gate e prior-art no loop (2026-12-10)

FATO estático (`out/engineering/sgm_dependency.json`): o store da cauda do SGM
`[rsp+0x280]` e o gate `bt r15, 0x36` (bit 54) compartilham **exatamente** os
quatro slots de entrada `frame_input_+0x28/+0xc8/+0xd0/+0x1c0`. O tail tem
ainda `mem_input_2097` e o gate `mem_input_439` (leituras não resolvidas por
alias conservador). A fórmula observada `R8 = C*R9+RCX+RAX` é a cauda de uma
expressão cuja base são esses slots, não estado ambiente.

Correção: `dependency_slice`/`_subgraph_nodes` ignoravam os termos afins em
metadata (`terms`/`commutative_normal_form`), perdendo o coeficiente
`0xDC5738802E42BD99`; `producer_ids()` corrige isso e `ProducerIdsTests` fixa.

Loop: `run.py docs` monta o digest das docs e o injeta no prompt do planner;
`run.py prior-art` injeta o registro de providers (`miasm`/`triton`/`z3`/
`capstone`/`pefile`/`lief`). Tarefa de código sem citação de prior art é
descartada. Testes: 31 do supervisor, 74 de regiões.

## 44. Primeiro ciclo do loop com alvo semântico (2026-12-10)

`run.py loop --iterations 1 --minutes 8 --run-id sgm-contract-i1`:

```text
docs: digest 11892 chars
learn: measurement-drift, no-semantic-target, repeated-failure
loop: iteration 1.1, 1 task(s): improve-sgm-gate-contract
[VERIFIED] improve-sgm-gate-contract 6.8s
loop: no new tasks
```

O planner agora produz **um alvo semântico** (contrato gate/R8 do SGM) a partir
de `capabilities.json`; o loop executou `sgm_dependency.py --bytes 0x2200
--assert-contract` e verificou `contract ok`. Depois disso não gerou densidade:
parou. Log em
`out/engineering/runs/sgm-contract-i1-i1-b1/logs/improve-sgm-gate-contract.log`.

## 45. SGM#1: slot=1 no trace, 0 no Triton (2026-12-10)

Janela 591250–592250 do RKTRACE canônico regenerada com
`triton_trace_semantics.py`. FATO: `0x142D444C1` grava 1 em
`0x6000007FDDB8`; `0x142E7D601` lê o **mesmo** EA = 1; o gate tem
`R15=0xFFBFF6DEA13723AC` (bit54=0) e `R14=0x8050B10122D087B9` (bit59=0), logo
`DL=1`, `BL=0`, `test dl,bl` falso e selector `0xDEDD9`. O evento em
`0x142E7D601` registra `rax: triton=0/trace=1`: o "AL=0" documentado é valor do
modelo Triton, não do trace. Detalhe em `docs/d449_investigation.md §21`.

## 46. Loop continua sozinho via followups (2026-12-10)

`capabilities.json` agora aceita `followups` por melhoria. `apply_followups()`
enfileira as filhas quando o pai está `VERIFIED` (uma vez, com `prior_art`), e
o loop as executa na mesma invocação. Cadeia real:

```text
1.1 improve-sgm-selector-trace VERIFIED 0.7s
followup: queued improve-sgm-mismatch-isolation
1.2 improve-sgm-mismatch-isolation VERIFIED 0.5s
loop: no new tasks
```

Ferramenta: `lwk-tools/engineering/trace_window.py` (janela RKTRACE via
`triton_trace_semantics.py`, filtro por RIP/EA, regs, loads/stores e
`register_mismatches`). Artefatos: `out/engineering/sgm_selector_trace.json`,
`out/engineering/sgm_mismatch_trace.json`.

## 47. Gate do SGM#1 em forma fechada (2026-12-10)

Bloco `0x142E7D5F2..0x142E7D659` (20 insns, 69 nós, 0 `UNRESOLVED`):
`selector = (DL && !BL) ? 0x1CBC2A5D*(uint32)r9 : 0xED166D16*(uint32)r9`.
Com `r9d=0x0E57B1AD` os ramos dão `0xDEDD9` e `0xDEDDE`; o trace gravou
`0xDEDD9` (branch 0). `selector_proof.py` faz a prova numérica e o loop rodou a
cadeia pseudocódigo → prova sozinho (`sgm-block-i1`).

## 48. Cauda do SGM em forma fechada (2026-12-10)

Bloco `0x142E7EF92..0x142E7EFB0` (5 insns, 26 nós, 0 `UNRESOLVED`):
`R8 = 0xDC5738802E42BD99*r9 + rcx + rax`. Com `r9=0xFFFFFFF7AA2FE3E9`,
`rcx=0x3FF85F9FBBAC88EB`, `rax=0x85F11076644B1D3C` dá `0x864DAB8CD1EBE168`,
igual ao store observado em 0x142E7EFA6. A cadeia trace → pseudocódigo → prova
rodou sozinha (`sgm-tail-i1`/`i2`). O printer afim agora emite `+`/`-`.

## 49. R14 do gate resolvido até o frame (2026-12-10)

`trace_provenance --backward --at-rip 0x142E7D621 --explain-reg R14` na janela
591338-591770: 29 nós, `COMPLETE`, `cap_hit=0`. R14 = dois `imul` com `movabs`
+ um `not/and/not` sobre `[rsp+0x6b0]`, `[rsp+0x750]` e `[rsp+0x758]`. O
`[rsp+0x750]` (EA 0x6000007FDDB8) é o mesmo slot que `0x142D444C1` gravou, logo
AL e BL do gate compartilham o retorno do helper. Cadeia do loop:
`improve-sgm-r14-window` → `improve-sgm-r14-provenance` (VERIFIED em `sgm-r14-i3`).

## 50. Big obf blocks identificados; sweep priorizado (2026-12-10)

`big_blocks.py` rankeia os blocos executados por tamanho único. Caminho de
entrada: `0x142D43471` (call) → `0x142CD1D42` → `0x142D30ECD` (258 B) →
`0x1432847A0` (4009 B) → `0x143285764` (1638 B) → `0x143285DDD` (2578 B) →
**`0x1432867FB` (12222 B)** → `0x142F83016` (3747 B, `big_block_obf_1`).
Maiores unidades: `0x142F5FA4C` (30579 B), `0x142F52E73` (24698 B),
`0x1430D5951` (24476 B), `0x14329F1C9` (22839 B), SGM `0x142E7CE6F` (17457 B).
Os spans de 2,7 MB são os loops `.riot1` documentados, não blocos.
Artefato: `out/engineering/big_blocks.json`. Backlog prioriza esses blocos e
depois segue para os 9,8k blocos menores (`run-id big-i1`).

## 51. Começo inteiro mapeado até big_block_obf_1 (2026-12-10)

Entry `0x142CBE13C` → `0x142F83016` em 15 blocos: 5.894 insns, 12.540 nós,
**3 `UNRESOLVED`** (só no hidden jump `0x142D30ECD`: `cbw`, `cwde`, `cmc`). O
big obf `0x1432867FB` (12.222 B, 3.238 insns) e `big_block_obf_1` baixam com
zero. Artefatos `out/engineering/entry/`. Tabela em `§25`.

## 52. Sweep útil: spans de loop filtrados (2026-12-10)

7.703 das 9.952 tarefas caíam dentro dos dois spans `.riot1` de 2,7 MB
(loops documentados). Filtrados, os 431 blocos restantes rodaram
(`real-i1`: 431 VERIFIED). Fora dos spans: 2.249 blocos, 1.740 com
`UNRESOLVED=0`, 509 com gap; top: `popfq` 162, `scasd` 54, `xchg esp,eax` 31,
`leave` 10, `retf` 10, `cbw` 8, `xlatb` 8, `cwde` 7. `save_ledger` agora usa
tmp por PID (corrida entre loops concorrentes).

## 53. Gaps: popfq/cbw/xchg fechados (2026-12-10)

Reducer agora modela `popfq`/`popfd` (sem `UNRESOLVED` órfão ao lado do
`RESTORE_FLAGS`), `cbw`/`cwde`/`cdqe` (`SEXT`) e `xchg r32,r32` (duas saídas
`COPY`, invalida stack quando `rsp` participa). Medição nos 509 blocos com gap,
fora dos spans de loop: **185 fixos**, limpos 1.753 → **1.938**; restantes 325
(`scasd` 54, `leave` 10, `retf` 10, `xlatb` 8...). `0x142D30ECD` foi de 3 para
**0**. Testes: 77 regiões + 34 supervisor.

## 54. leave modelado; restam 318 com gap (2026-12-10)

`leave` agora escreve `rsp = rbp` e busca o `rbp` salvo no push rastreado (ou
MemorySSA de `[rsp]`). Fechou 7 blocos. Estado: 2.263 blocos, **1.945 limpos,
318 com gap**. Restantes: `scasd` 54, `retf` 10, `xlatb` 8, `int1` 7, `cli` 7,
`iretd` 7, `sti` 6, `int 0x48` 6, `lahf` 6. Auditoria rápida: `scasd` em
`0x1422AB97F` é o **start real** do bloco e decodifica em código plausível —
não é desync no início; parte dos gaps é instrução de string/sistema real.
Testes: 78 regiões + 34 supervisor.

## 55. SGM completo: 54 chunks, 6 gaps (2026-12-11)

`sgm-full-i1` cobriu `0x142E7CE6F..0x142E8129F`: 54 chunks, 9.852 insns, 48
limpos, 6 gaps (`invd`, `scasd`, `movsb`, `loopne`, `fisttp`, `enter`). O chunk
`0x142E7FCB4` gerou 239k nós IR (blow-up, 0 gaps) — investigar. Fora do SGM:
~318 gaps, dominados por string/sistema (`scasd` 54, `retf` 10, `xlatb` 8).

## 56. Fast loop para melhorar o reducer (2026-12-13)

`fast_eval.py` avalia 120 blocos pequenos em ~5,5 s (4 workers), sem trace.
`fast_loop.py` aplica patches de `out/fast-corpus/patches/`, mantém se o score
melhorar e reverte caso contrário; leaderboard em
`out/fast-corpus/leaderboard.jsonl`. Score = semantic − penalidade de gaps −
tamanho de expressão. Desenho baseado em AlphaEvolve/FunSearch (propor →
avaliar → selecionar), SICA (auto-edição com benchmark) e SK2Decompile
(esqueleto → pele). Auditoria: só 3 ferramentas sem referência;
`differential_provenance.py` foi para `archive/tools/`.

## 57. Fast loop aceitou o primeiro patch (2026-12-14)

`fast_loop.py` aplicou `0001-cwd-rdtsc.patch`, avaliou **0.5378 → 0.5429** e
manteve. O patch modela `cwd/cdq/cqo` (RDX = máscara de sinal de RAX via ASHR) e
`rdtsc` (inputs de timestamp, não op não suportada). Blocos com gap no corpus:
5 → 4; `unresolved_total` 8 → 6; maior expressão 108 → 99.

## 58. Fast loop aceitou bswap/lahf (2026-12-14)

`fast_loop` aplicou `0002-bswap-lahf.patch`: **0.5429 → 0.5554 KEEP**.
`bswap` é montado por bytes exatos; `lahf` empacota CF/PF/ZF/SF das projeções de
flags e deixa AF como input de 1 bit explícito. Corpus de 120 blocos: gaps
3 → 1 (resta só o bloco SSE: `movaps`/`xorps`/`movdqa`). Testes 78 + 34.

## 59. SSE 128-bit fechado; corpus 0 gaps (2026-12-15)

Reducer agora tem `xmm0..xmm15` de 128 bits (read/write/width) e modela
`movaps/movups/movdqa/movdqu` (COPY) e `xorps/xorpd/pxor` (XOR), com load/store
de 16 bytes em largura 128. Fast-loop aceitou `0003-sse.patch`:
**0.5554 → 0.5595 KEEP**; `unresolved_blocks` 1 → **0** no corpus de 120
blocos. Testes: 79 regiões + 34 supervisor.

## 60. Foco Griffin (.grfn1): 140/235 gap blocks fechados (2026-12-15)

Reducer ganhou ops de string/sistema (`lods/scas/stos/movs/cmps` com DF como
input explícito), `xlatb`, `in/out`, `cli/sti/std/cld`, `int/retf/iret` e
`lock cmpxchg` (SELECT no acumulador/destino). `fast_eval --section .grfn1`
monta corpus Griffin: 200 blocos, 0 `UNRESOLVED`, score 0.5754.
Re-baixando os 235 blocos com gap do `.grfn1`: **140 fechados, 95 restantes**
(FPU `fmul/fadd/fimul/ficom/fcmovbe`, `paddw`, `loopne`, `enter`).
Testes 79 + 34.

## 61. Cadeia de ambiente do C7A: módulo → PE → exports dinâmicos (2026-12-16/17)

`0x14008D138` é um resolvedor de base de módulo via
`ZwQuerySystemInformation(SystemModuleInformationEx=77)`.  O LWK não modelava a
classe 77 (`STATUS_NOT_SUPPORTED`); agora devolve `ReturnLength`, corrente
`RTL_PROCESS_MODULE_INFORMATION_EX` (`NextOffset=0x140`), caminhos por classe
(`.sys` em `drivers\`) e cauda `uint16_t` zero.  A lista de módulos passou a
conter `ci.dll` e `cng.sys` nas bases `0xFFFFF80020000000`/`0xFFFFF80021000000`
(sem duplicar `vgk.sys`), com as imagens PE reais mapeadas em cada base
(`pe_load_at_guest_base` + relocations) e file-image stubs.

O driver valida cada imagem via `0x7CDA0` (`RtlImageNtHeaderEx`), resolve o
diretório de export via `0x7D1B4` + `0x7D58C`/`0x10B46D` e chama exports
dinamicamente; `import_registry_bind_guest_exports` liga todos os exports
modelados de ntoskrnl/cng/HAL aos stubs.  Foram corrigidos também:
`ASSERT_HOST_PTR` para aliases identity-mapped, `safe_str_ptr`/`safe_wstr_ptr`
com span real da região, `KeInitializeEvent`/`KeSetEvent`/eventos,
`ExCreateCallback`/`ExRegisterCallback`/`ExUnregisterCallback`/
`ExNotifyCallback`, `int 0x20` (vetor >=32 ignorado como no Unicorn/KE),
`DbgPrompt` (retorna 0 bytes), `PsSetCreateProcessNotifyRoutine` legado,
`KeCancelTimer`/timers e a emulação de `CMP r/m8,r8`/`CMP r8,r/m8` para as
varreduras do kernel.

Registro reutilizável do método: `docs/terminal_error_source_sop.md`; detalhes
e artefatos por run: `docs/lwk_ke_alignment.md §8.19`.  Validação nativa final (`LWK_NO_SINGLE_STEP=1 LWK_NO_FAULT_ENTRY_LOG=1`):
`/tmp/opencode/c7a-nostep7.log` termina em `driver_status=0xC0000022`
(STATUS_ACCESS_DENIED), `crashed=0`, `final_signal=none`, com
`[NATIVE_DRIVER_ENTRY] ... status=0xC0000022` e
`image_execution ... host_backing_leaks_total=0`; o status é observado do
fluxo corrigido (não escrito pelo harness).
Validação single-step final (`LWK_TRACE_FROM_ENTRY=1`,
`LWK_TRACE_MAX_STEPS=14000000`, ignore pairs, `LWK_NO_FAULT_ENTRY_LOG=1`):
`/tmp/opencode/c7a-single-final.log` para o trace no teto em
`step=13475729` (`TRACE_EVENT_LIMIT`) e conclui com `driver_status=0xC0000022`,
`crashed=0`, `trace_done=1`, `final_signal=none`; artefato rktrace:
`/tmp/opencode/c7a-single-final.rktrace`.

## 62. Origem do C22 atual: mesma rota/handler do KE e cadeia de slots (2026-12-17)

Continuação de §61: com o ambiente corrigido (`SystemModuleInformationEx`,
`ci.dll`/`cng.sys`, PE backing, exports dinâmicos), o alvo LWK chega ao
terminal `0xC0000022` e executa a mesma seleção de handler C22 do KE.  Para o
trace single-step alcançar o dispatch foi acrescentado um ignore par para o
helper de varredura de bytes `0x8E2A8..0x8E3DE` (executa nativamente, sem
`rdtsc`/`pushfq`/stub); a captura `/tmp/opencode/c22-origin-20m.*` parou no
teto de 20M eventos em `step=18974646`/`0x14008E301`, antes do dispatch.  A
captura `/tmp/opencode/c22-origin-scanignore.rktrace` (466.845.701 bytes,
`steps_captured=10892917`, `driver_status=0xC0000022`, `crashed=0`,
`final_signal=none`) chega ao terminal; `terminal_origin.py`
(`/tmp/opencode/c22-origin-scanignore.json`) devolve `status=0xC0000022`,
`carrier=r9`, `dispatch=0x18AD30 @ 10634172`,
`carrier_first=0xE85785 @ 8581721`, `handler_of_producer=0x2AB3B7` (11.365
instr, `[8572549..8583913]`) e `handler_at_dispatch=0x22001F` (49.416 instr,
`[10622958..10672373]`).

`FATO` — o seletor em `0xFF5685` agora tem `r14=[rsp+0x3c0]=
0x00330606F583D501` (byte baixo 1, não-zero), `rcx=1`, `ZF=0`; `cmovne
r8,rax` escolhe `rax=0x140300857` (não `r8=0x14030082F`), e `0xFF90DD jmp rax`
vai para `0x300857 -> 0x14272F8A8` (handler C22), a mesma sequência do stream
KE (`keA.rva.bin`, índices 303062017..303062019) e do dump KE de §8.18.  No
trace LWK, `0x30082F`, `0x16CBB04` e `0x16CE597` (rota C7A) têm 0 ocorrências;
`0x7CDA0` 236× (igual ao KE) e `0x8E9C0` 2.428× (KE 2.479; observação).

`FATO` — cadeia de transporte medida no trace/probes/watches
(`/tmp/opencode/c22-native-probe{,2}.log`, `c22-slot-watch{2,3,4}.log`):
`0xE8577A mov rax,[rsp+0x220]` (slot `0x7FD340`) → `0xE85782 mov r9,rax`
(índice 8581721, `carrier_first`) → `0x20C798 mov r9,[rsp+0x1c0]` (slot
`0x7FD7B0`, em `0x20C7A0` `r9=C0000022`) → `0x18ACE4 mov r9,[rsp+0xc0]` →
dispatch `0x18AD30` (`r9=0xC0000022`, `rsp=0x7FD0D0`).  Stores nativos no
handler C22: `0xE871BD`/`0xBD3920` no slot `0x7FD7B0`; `0xE841DC` no slot
`0x7FD340` após `0xE841D9 mov rax,[rax]` ler `0x7FD7C8` (ponteiro decodificado
por `0xE841D6 not rax` de `[rsp+0xa8]=0xFFFF9FFFFF802837`); e
`0x1424AD45C mov [r12],r11` no slot `0x7FD7C8` com `r11=0xC0000022` (primeira
ocorrência de `r11=C22` no trace em `0x24ACD39 add r11,rdi`, índice 8579824;
operandos MBA não desdobrados além do bloco).

`FATO` — comparação com o C22 histórico (`docs/grfn1_f4skip_coverage.md`): o
KE de referência já mostrava o mesmo `0x20C798`/`[rsp+0x1c0]`→`r9`, o mesmo
carrier `r9` no dispatch e o mesmo veredito do packer sem API/stub retornando
C22; os 9 imediatos `0xC0000022` do binário continuam com 0 execuções no
trace LWK e os 7 stubs retornam `status=0x00000000`.  O C22 atual é o mesmo
veredito do packer, agora alcançado pela mesma rota do KE; não é novo erro de
API/ambiente nem prova fidelidade ao Windows real.  Validação nativa
(`LWK_NO_SINGLE_STEP=1`, `c7a-nostep7.log` e probes) e single-step com ignore
do scan terminam em `driver_status=0xC0000022`, `crashed=0`,
`final_signal=none`; leaks canônicos zero.  Documentação detalhada:
`docs/lwk_ke_alignment.md §8.20`, `docs/terminal_status_matrix.md §7.1.1`,
`docs/terminal_error_source_sop.md §1.2`.

## 63. Catálogo de gates de erro (2026-12-17)

O levantamento nos docs consolidou em `docs/error_gates_catalog.md` os gates
que selecionam rotas/status de erro:

- `G-C7A-C22`: `0xFF5685 cmovne r8,rax` — `0x30082F` (C7A, `0xC000007A`) vs
  `0x300857` (C22, `0xC0000022`); input `r14=[rsp+0x3c0]`/`cl/bl`; LWK antigo
  `r14=0` → C7A; KE/LWK pós-§8.19 `r14b!=0` → C22.
- `G-C365`: `0x142ADE689 cmovne r8,rdx` (`test r9b,bl` em `0x142ADE67B`) —
  alvo `0x140E65B6A` (produtor C365: `0x140E67863 imul eax,r15d,0xD940361D`,
  `0xA1425FE9*0xD940361D mod 2^32=0xC0000365`, store `0x140E6872F`) vs
  `0x14182F006` (flip ZF/byte `00→01` em `0x142ADE37B` → `0xC0000005`,
  `crashed=1`, `#GP` em `0x140127941 mov rax,cr0`).  Predicado corrigido:
  `!bit60(V) && (!bit57(r8) || low8(rdx)==0)`, modelo
  `lwk-tools/griffin_cmov_selector.py`.
- `G-C365-DISPATCH`: `0x1423C3162 jmp *%rax` — slot `[rsp+8]` lido em
  `0x1423C3113`, writer efetivo `0x1423C7B35`; LWK `0x1402FFE25→0x1423315F4`
  vs KE `0x140300BB8→0x1429E72D1`; raiz `0x14017276C mov %r10,0xc0(%rsp)` com
  `r10=runtime_base-preferred_base` (KE `0xFFFFF7FEC19D2000`, LWK `0`).
- `G-N2`: `0x165945C cmovne rdx,[rsp+0x268]` — teste de
  `DriverObject->DriverSection` em `0x16593F7`/`0x165940C`; KE/LWK depois
  não-nulo → handler `0x14030046F`; LWK antes nulo → `0x140D59863`; corrigido
  com `lwk_driver_entry_build_guest_objects` + `DriverSection`/`DriverExtension`.
- `G-D449-ROUTE`: `0x142E7D5F2..0x142E7D659` desobfuscado (20 insns, 0
  `UNRESOLVED`), `0x142E7D5F9 bt r15,0x36` (bit54) → DL e
  `0x142E7D621 bt r14,0x3b` (bit59) → BL; `0x142E7D64B test dl,bl` /
  `0x142E7D64D cmovnz`; store `0x142E7D651 [rsp+0x638]`;
  `cond=(DL!=0)&&(BL==0)` → `0x1CBC2A5D*r9d=0xDEDD9` senão
  `0xED166D16*r9d=0xDEDDE`; dispatch `0x142E81693 jmp r9`.  Evidência
  desobfuscada em `docs/d449_investigation.md §22`; mutação
  `LWK_MUT_ROUTE_R15_BIT54=1` em `0x142E7D5F9` seleciona `DEDD9`/alvo
  `0x142D5A47D` (rota alternativa, `ALTERNATE_FINAL_STATUS: NOT_OBSERVED`);
  `§21` registra pendência de reconciliação do `BL`/selector SGM#1 no trace
  canônico (`DEDD9`) contra o modelo (`DEDDE`).
- `G-D449-STATUS`: codebook `D449_STATUS_ENCODER_5BIT` (máscara `0x7BFFFEAF`,
  bits `{4,6,8,26,31}`, `selector5=0x0D → 0xD4494E49`; selectors 4/5/12/13 →
  `63AE0ED9`/`F8494E49`/`3FAE0ED9`/`D4494E49`) e produtor observado
  `0x14304DD2F imul ecx,r8d,0xFA92D35B` (`0xA1AECA2B*0xFA92D35B=0xD4494E49`),
  store `0x142E81605`, tail `0x142E7EFA6` e wrapper `0x142CBE164`.

Excluídos/candidatos (não tratados como gate terminal):
`0xD5A7F0`/N5 em aberto (scan `NtSystemRoot`, causa não fechada),
`0x1425BD780` parcial (`ROOT_CAUSE=UNRESOLVED`), `0x2CC3D75` e `0x2D3204C`
(gates de flags/cópia, não de status), `0xC0000258` (artefato de run nativo
completo `trace_done=0`), `FUN_14005B950` (wrapper estático de retorno
`0x80000005`/`0xC000000D`), literal C7A morto `0x7CC9E` (0 execuções) e
retornos de API `0xC00000BB`/`0xC0000004` (alimentam `G-C7A-C22`, não são
terminal).  O método/ficha para novos casos está em
`docs/terminal_error_source_sop.md §4.1` e `docs/error_gates_catalog.md §1`;
a matriz aponta o catálogo em `docs/terminal_status_matrix.md §9`.

### 8.21 CR3 modeling fix: MmGetPhysicalAddress scan exits at n=493 (2026-12-17)

`FATO` — the loop-carried value compared against `MmGetPhysicalAddress` at
`0x14E941D` originates from the guest `CR3` read at `0x1402F921C`
(`mov rbx,cr3` -> stored at `[rsp+0xd0]` = `0x7FD480`), loaded by the
obfuscated helper at `0x14138009E` (`0x138026E`) and decoded by the selector
to the expected `MmGetPhysicalAddress` return.  The LWK privileged-register
model in `tests/test_target_driver_entry_experimental.c` hardcoded `cr[3] =
0x1000`, while LWK EPROCESS DTB / `KeCapturePersistentThreadState` and the
Kernemul MMU use `0x100000000` (Kernemul `phys_base`/`pml4_pa`).  This made the
LWK expected value `0x1000` and the loop miss the `n=493` return
`0x100000000`.

`CORREÇÃO` — set `cr[3] = 0x100000000` in
`tests/test_target_driver_entry_experimental.c`.  With the diagnostic
original-header target (`target_driver.sys` restored to stripped
`04a449c0...` afterwards), `/tmp/opencode/testcr3.log` (`LWK_NO_SINGLE_STEP=1
LWK_NO_FAULT_ENTRY_LOG=1 LWK_MM_PA_TRACE=1`, pinned env) now reports
`MM_PA_TRACE ... pml4=493 ret=0x100000000` followed immediately by the next
kernel stub (`0xFFFFF8000086B2F0`), with no `pml4=494..511` calls.  The
driver then advances through the post-scan path and terminates at
`0xC0000005` (`crash: signal=11 rip=0x1400DFAC7 fault=0xFFFFF6FB7DBEDF68`),
a new observed terminal caused by the missing guest PTE self-map mapping, not
the old C365 loop failure.  Canonical stripped target remains `0xC0000022`
(header exception-directory issue still open).


## 64. Kernel page-table model (2026-12-17)

Implemented clean-room synthetic kernel page tables in
`include/nt/page_table.h` + `src/nt/page_table.c`, replacing the ad-hoc
self-map mapping.  Self-map index `0x1ED`/`PteBase 0xFFFFF68000000000`,
per-CR3 root frame `CR3 >> 12`, lazy PTE generation from registered regions,
stable frames in pinned physical runs, read/write of table aliases,
`MmGetPhysicalAddress`/`MmIsAddressValid`/`MmGetPhysicalMemoryRanges` routed
through the model, plus `TEST` memory instruction emulation and CR3/DTB
contract log.  Harness physical run corrected to pinned
`0x100000000..0x200000000` (`base_pfn=0x100000, page_count=0x100000`).
`tests/test_page_table.c` passes (`ctest -R page_table`).  Native
original-header run `/tmp/opencode/pt_native1.log` now ends cleanly at
`driver_status=0xC0000365`, `crashed=0`, `total=58 unique=13` stubs, with
`[PAGE_TABLE] ... contract=YES` and `[PRIV_REG_CONTRACT] ... match=YES`;
canonical stripped target `/tmp/opencode/pt_stripped_native.log` remains
`0xC0000022`, `crashed=0`.  Single-step original-header
`/tmp/opencode/pt_orig_trace4m.log` hit the 4M event budget at
`0x142DBF108` and ended `0xC0000022` without crash (observed divergence from
native reference).  Details: `docs/lwk_ke_alignment.md §8.22`.

`PENDENTE` — PFN database sintético e realocação dos imediatos de
`MiGetPteAddress` ficam como melhoria conhecida (não implementados); o C365
atual do original-header usa o mesmo logger/status (`0x1400DF0CC` ->
`0x1400DF0D9`, `E0000050`/`C0000365`) mas com mais progresso: 58 chamadas/13
stubs, incluindo `PsCreateSystemThread`/`ObReferenceObjectByHandle`, contra 8
stubs no C365 histórico.

## 65. Canonical stripped C22 fixed via exception-directory recovery (2026-12-17)

The canonical stripped target's PE header data directory 3 points to invalid
`.pdata` (`0xC4000`/`0x25F8`); `pe_validate_exception_directory()` in
`src/pe/pe_loader.c` rejects it and `pe_resolve_exception_directory()` recovers
the valid sorted table from non-exec `.riot0` (`0x2C29128`/`0x41AA8`), logging
`[PE_EXCEPTION_DIRECTORY] recovered ...`.  `amd64_unwind.c` uses the resolver.
`test_amd64_unwind` adds an invalid-header/non-exec recovery fixture and passes.
Canonical stripped native run `/tmp/opencode/pt_stripped_excdir3.log` now
shows `DBGPROMPT_EXCEPTION ... dispatch=1` (was `-1`), native entry status
`0xC0000365`, `driver_status=0xC0000365`, `crashed=0`, `total=58 unique=13`,
matching the original-header path.  Synthetic PFN database remains pending.

## 66. CPUID leak and ntoskrnl object-type globals (2026-12-18)

`FATO` — the earlier native `C0000022` was a CPUID environment leak when one
of the four perf-hwbp slots was unavailable (`native_probe2.log`:
`index=3 rip=0x140290E29 errno=28`, `total=34 unique=9`).  With four slots
armed (`native_ci4.log`), `[CPUID_EMU] hwbp` supplies the modeled RaptorLake
values and the target passes the early C22 path.  Single-step trap handling
now also rewrites completed `0F A2` results from `lwk_cpuid_raptorlake`
(`[CPUID_EMU] trace`), so the trace no longer records host AMD CPUID values.

`FATO` — the subsequent `0xC0000005` at `rip=0x141A771F0 fault=0x2C` was a
null dereference of ntoskrnl `PsProcessType` (`RVA 0xFC1B98`): the image global
is zero because ntoskrnl boot did not run.  `native_latebp.log` entry
`rax=0xFFFFF80000FC1B98`; PDB resolution of all exported/non-exported globals is
in `docs/lwk_ke_alignment.md §8.24`.  `src/nt/kernel_runtime.c` now creates
minimal `_OBJECT_TYPE` records for `PsProcessType`, `PsThreadType`,
`IoFileObjectType`, `ExEventObjectType`, `MmSectionObjectType` and seeds
`PsNtosImageBase`, `KeTimeIncrement`, `ExpTickCountMultiplier`, callback/DDB
list heads and locks.  `test_kernel_runtime_globals` PASS.

`VALIDAÇÃO` — `/tmp/opencode/native_globals.log` reaches the 41-process
`NtQuerySystemInformation(SystemProcessInformation)`/`PsLookupProcessByProcessId`
path with `STUB_CALL_COUNTS total=135 unique=30`, then hits a separate harness
gap: `0x14010D320` executes `movabs rax,[0xfffff78000000014]` (opcode A1),
which the fault decoder lacked.  Added A0-A3 `moffs64` handling; validation is
in `/tmp/opencode/native_run3.log`.  Target SHA-256 remains `04a449c0...`.

## 67. XCHG/SIB fix, `ZwCreateFile` binding and `STATUS_SUCCESS` (2026-12-18)

`FATO` — after `moffs64`, the pinned native target reached a spin at
`0x142F72BFA` because `[rsp+0x118]` held a host backing pointer instead of the
guest self-pointer `0xFFFFF800019EA168`.  The writer was
`0x1402D5002F xchg qword ptr [rax+0x20], rcx` with
`RAX=0xFFFFF80000FCA5C0`, `RCX=0xFFFFF800019EA100`, writing to
`nt+0xFCA5E0`.  XCHG (`0x86`/`0x87`) was missing from the fault emulator, so
`redirect_guest_pointer_fault()` translated both address and data-pointer
registers to host backing pointers and let the native instruction store the
host pointer into the kernel global.

`CORREÇÃO` — added XCHG emulation (including byte-register handling) to
`tests/test_target_driver_entry_experimental.c`, fixed the SIB index/base test
in `src/nt/guest_memory_operand.c` and the harness, added SIB regression tests
(`test_guest_memory_operand` PASS), and bound `ZwCreateFile`/`NtCreateFile` in
`src/pe/import_registry.c` through `fs_common_open` in `src/nt/file_stubs.c`.
`/tmp/opencode/fix_xchg_native.log` now logs guest pointer
`0xFFFFF800019EA100` at `0x142D5002F`, and the next gap is unbound
`nt!ZwCreateFile` (`0xFFFFF80000738390`).

`VALIDAÇÃO` — pinned native `/tmp/opencode/fix_zwcreate_native.log` ends with
`[NATIVE_DRIVER_ENTRY] ... status=0x00000000`,
`driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`,
`final_signal=none`, `STUB_CALL_COUNTS total=345 unique=32`, and
`HOST_LEAK_AUDIT ... leaks=0`.  The driver ran `qsort` (473 and 11), file
open/read/write/query/close, and handled absent-path `ZwCreateFile` probes
(`0xC0000034`).  The process `exit=4` is only the legacy strict
`environment_milestones` gate (D449-path milestones not reached here), not the
driver status.

Scope caveats: `PsCreateSystemThread` was called 4 times and created 4
KTHREAD/ETHREAD pairs + 4 guest stacks, but `LWK_SCHEDULE_SYSTEM_THREAD` was
unset so the cooperative scheduler never ran them; the harness stops when
`DriverEntry` returns (no post-load lifetime).  Also, in native mode the
targeted fast paths for `0x9F800`/`0x9F961` SSE copy/fill and `0x8E435` pattern
search are active by default; no mutation/status-forcing envs were set.
Target SHA-256 remains `04a449c0...`.  The same input in
single-step (`/tmp/opencode/fix_zwcreate_single_step.log`) timed out at 300 s
(`exit=124`) while looping in the TF-`PUSHFQ` virtualization path at
`0x142D3F939`/`0x142D3F94E`; native is the reference run for the
`STATUS_SUCCESS` result.  Details in `docs/lwk_ke_alignment.md §8.26`.

## 68. STATUS_SUCCESS com TSC/tempo reais e semântica dos envs (2026-12-18)

`FATO` — o run sem os pins de tempo/TSC (`/tmp/opencode/real_default_native.log`:
`GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image
LWK_NO_SINGLE_STEP=1 LWK_NO_FAULT_ENTRY_LOG=1`, sem `LWK_RDTSC_PIN`,
`LWK_DETERMINISM_PROFILE`, `LWK_DETERMINISM`, `LWK_NTOSKRNL_PATH` nem bases)
também termina em `driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`,
`STUB_CALL_COUNTS total=345 unique=32`, com o kernel real do cache
(`f231c783…`, build 28000.3779) e `RDTSC`/relógio reais do host.

`FATO` — `LWK_RDTSC_PIN` emula/reescreve `RDTSC` (`0F31`/`RDTSCP`) para uma
constante via `PR_SET_TSC` quando nativo; é opt-in e existe para igualar
`KERNEMUL_RDTSC_VALUE` na comparação. `LWK_DETERMINISM_PROFILE` (opt-in) fixa
KUSER/SystemTime/BootTime/TickCount/QPC/build/cookie/CPU count pelo JSON
(`determinism-ke.json` = base `0x01DC000000000000`, tick_base 0, incremento
10000); `LWK_DETERMINISM=1` é o fallback default sem profile (e redundante com
profile). `LWK_NO_FAULT_ENTRY_LOG` só suprime o `[FAULT_ENTRY]` por presença;
`LWK_NO_SINGLE_STEP=1` é modo de execução (sem TF), não input ambiental.
Nenhum deles é necessário para o `STATUS_SUCCESS` atual; são para comparação
reprodutível LWK×KE.

Limites: os 4 `PsCreateSystemThread` criam 4 pares KTHREAD/ETHREAD + stacks,
mas não são escalonados sem `LWK_SCHEDULE_SYSTEM_THREAD`; o harness para no
retorno do `DriverEntry`. Fast-paths nativos `0x9F800`/`0x9F961`/`0x8E435`
seguem ativos. Documentado em `docs/d449_investigation.md §35` e
`docs/determinism_notes.md §3.1`.

## 69. Análise preliminar das 4 system threads (2026-12-18)

`FATO` — com `LWK_THREAD_CREATE_TRACE=1` (`/tmp/opencode/thread_create_trace.log`)
as 4 chamadas a `PsCreateSystemThread` atuais usam 3 rotinas distintas:
1. `0x14004C3D4` (context 0, handle `0x1014`) — wrapper `.text` → `.stub0`
   `0xDAEA9`; candidata a **MonitorThread**;
2. `0x14008379C` (context `0x1400BF4D0`, handle `0x1018`) — wrapper
   `.grfn1` `0x1848E7`; candidata a **LBR Monitor**;
3/4. `0x140005D04` (contexts `0x1400B3348`/`0x1400B3358`, handles
   `0x1030`/`0x1034`) — mesma rotina, candidatas a **ScanThread #1/#2**.
As duas chamadas de scan compartilham a rotina e ficam na região dos globais
do scan loop atual (`B3458`/`B3490`/`B36D8`/`B36E0`); o head de scan conhecido
é `RVA 0x5D38` → body `.stub0` `0xD19A5` (canary `0xA8DD9A92`).

`OBSERVAÇÃO` — probe `LWK_SCHEDULE_SYSTEM_THREAD=1` (`/tmp/opencode/threads_autorun2.log`):
thread 0 bloqueia em `KeWaitForMultipleObjects(6, WaitType=1)` (`WaitAny`;
corrigido: `1=WaitAny`, `0=WaitAll`) sobre 6 KEVENTs
(`B4058..B4120`, inicializados por 6 `KeInitializeEvent` antes da criação);
thread 1 executa slices `ExAcquireSpinLockShared(B3AE8)` →
`ExReleaseSpinLockShared(B3AE8)` → `KeDelayExecutionThread`; thread 2 inicia e
morre em `rdmsr msr=0 rip=0x14023F952` por limitação de fault aninhado
(`dispatch=0`) do harness. O run normal sem scheduler retorna
`STATUS_SUCCESS`, `crashed=0`; a atribuição Monitor × LBR ainda é preliminar.
Detalhes: `docs/threads_investigation.md`.

`FATO` — contagem de blocos e primeira passada de desobfuscação: Monitor
`.stub0` body `0xDAEA9..0xDB3D4` tem **63 blocos/301 ins** (67 segmentos
lineares); Scan loop body `0xD19A5..0xD2646` tem **174 blocos/729 ins** (183
lineares); LBR entry `0x1848E7` tem 2 blocos locais/7 ins e resolve para B2
`0x12985D` (3 blocos/63 ins); Scan start `0x2FDE1F` tem 2/7 e resolve para
VM_ENTER `0x172667` (3/64). `griffin_fast` já baixou Monitor (61/67 limpos;
gaps `bts/bsf/bsr/btr`) e Scan loop (169/183 limpos; gaps `bts/bsf/movsd`) em
0.76 s/1.39 s; entradas e state frames baixaram com 0 gaps. Artefatos em
`/tmp/opencode/monitor_body_fast.json` e `/tmp/opencode/scan_loop_body_fast.json`.
Detalhes: `docs/threads_investigation.md §3`.

## 70. Suporte 1/2: gaps de lowering e resolvedor de cadeia `.grfn1` (2026-12-18)

`FATO` — suporte 1: `lwk-tools/engineering/griffin_fast.py` ganhou
`bt/bts/btr/btc`, `bsf/bsr`, `cld/std` e `movsb/movsw/movsd/movsq` (forma
string; atualiza `rsi`/`rdi`). Testes: `lwk-tools/tests/test_griffin_fast_rules.py`
(26 passando). Corpora agora **67/67** Monitor (0.73 s) e **183/183** Scan loop
(1.58 s), ambos `deobf_score=1.0`, em `/tmp/opencode/monitor_body_fast.log` e
`/tmp/opencode/scan_loop_body_fast.log`.

`FATO` — suporte 2: novo `lwk-tools/griffin_chain.py` (testes em
`lwk-tools/tests/test_griffin_chain.py`, 9 casos, incluindo o PE real) resolve
cadeias `.grfn1`: `jmp`/`jcc`, constant folding de `lea`/`mov` para os
trampolins `EB FF -> push; lea; lea; jmp reg`, `call rel32` para tail-resolver
constante, e dispatch observado via `--dispatches` (`rip`/`actual_target` ou
mapa `{site: [targets]}`). Frontiers `jmp reg` sem alvo permanecem explícitas.
No alvo (`/tmp/opencode/thread_chain_static.json`): entrada `0x1401848E7` →
`0x1401FF392 -> 0x14012985D` → `0x142B024B0`, **21 blocos/9171 ins**, frontier
`0x142B07197` (`jmp rcx`); entrada `0x1402FDE1F` → `0x14012FB49 ->
0x140172667` → `0x1423600E8`, **18 blocos/9089 ins**, frontier `0x142364D6E`
(`jmp rcx`). Total combinado: 39 blocos/18260 ins, 51 arestas estáticas
seguidas (2 `CALL_TAIL_RESOLVER`, 15 `DIRECT_JMP`, 18 `DIRECT_JCC_TAKEN`, 16
`DIRECT_JCC_FALLTHROUGH`), 2 ramos podados e 4 registros de frontier. São
blocos estáticos, não prova de alcance em runtime; alimentar os dois alvos
observados de `jmp rcx` estende a mesma cadeia como `OBSERVED_AT_RUNTIME`.
Detalhes: `docs/threads_investigation.md §3.3`.

## 71. Doc dedicado das threads e lifecycle pós-DriverEntry (2026-12-18)

`FATO` — a investigação das 4 system threads foi centralizada em
`docs/threads_investigation.md` (escopo separado do alinhamento do
`DriverEntry`). O doc consolida mapa das 4 instâncias, contagens nativas
(Monitor 65, Scan loop 176), `griffin_fast`/`griffin_chain`, probe de scheduler,
contextos/callers, hipóteses de interface `vgc.exe` e o contrato pós-load.
`CORREÇÃO` — `KeWaitForMultipleObjects(..., WaitType=1)` é `WaitAny`, não
`WAIT_ALL`.

`FATO` — o `STATUS_SUCCESS` cobre apenas o retorno do `DriverEntry`; o Windows
tem lifecycle pós-load (threads escalonáveis, device/symlink + IRPs,
callbacks, timers/DPC/APC/work items, shutdown e unload). O LWK normal ainda
para no return gate; falta a fase de runtime pós-load do alvo. Detalhes:
`docs/threads_investigation.md §6–§7`.

`OBSERVAÇÃO` — o subagent LBR (`/tmp/opencode/subagent_lbr_report.md`) ligou os
MSRs `0x1D9`/`0x1DB`, os rings `0x5B8D80`/`0x57E40`, o delay de 500 ms e 3
alvos observados para `0x142B07197`; a cadeia LBR expandida em
`/tmp/opencode/thread_chain_lbr_obs.json` tem 80 blocos/36570 ins e frontiers
`0x1412875C9`/`0x141B31914`/`0x141D2FFA2`.  A atribuição LBR continua
inferencial (sem acesso observado a MSR/ring dentro da thread).
Detalhes: `docs/threads_investigation.md §3.3/§5`.

`HINT` — `gobbledygook` é o nome usado pela comunidade para o identificador
aleatório/ofuscado do device de memória compartilhada (`\Device\gobbledygook`)
usado pelo driver para falar com `vgc.exe` (`IoCreateDevice` →
`MmAllocatePagesForMdl` → `MmMapLockedPagesSpecifyCache` → seção/
`ZwCreateSection`).  O PE local tem o UTF-16 em `0x1400A0480`; os imports de
MDL/mapa existem, mas o LWK ainda devolve `TotalBytes` em
`MmAllocatePagesForMdl`, não modela `ZwCreateSection` e faz `ZwOpenSection`
retornar `NOT_FOUND`.  Detalhes: `docs/threads_investigation.md §5/§6.1`.

`TRIAGEM` — post externo UnKnoWnCheaTs (2026-02-15) é fonte não confiável
(comentários apontam erros/LLM): RVAs de threads e offsets não batem com o PE
atual; a RC4 key publicada para RVA `0x98260` é refutada no build atual (bytes
de código); LBR MSR/rings e device `gobbledygook` são as partes corroboradas
localmente; IOCTLs/SSDT/PatchGuard/section handle `0x133` ficam como
hipóteses/pendências.  Tabela completa: `docs/threads_investigation.md §5.1`.

`OBSERVAÇÃO` — o subagent Monitor (`/tmp/opencode/subagent_monitor_report.md`)
mostrou que a rotina `0x14004C3D4` é um dispatcher de 6 eventos
(`WaitAny` infinito): índice 0 termina a thread, 1–3 chamam `NtTraceControl`
(códigos 1/2/4), 4–5 chamam helpers `.grfn1`; não há timer/heartbeat nem
lock/MSR no corpo.  `NtTraceControl` não está em `src/nt/import_registry.c` e
os helpers `0x4D514/4D614/4D3D0/4C6F4` ainda não têm semântica resolvida.
Detalhes: `docs/threads_investigation.md §5/§7`.

`OBSERVAÇÃO` — o subagent Scan (`/tmp/opencode/subagent_scan_report.md`)
mostrou que o loop `0xD19A5..0xD2646` calcula o timeout uma vez em
`[context+8]`: `r15 != 0` → 1,5 s, `r15 == 0` → 30 s (sem prova dos valores
dos dois contextos); usa ring `B36E8` (32×`0x20`) sob lock `B3AE8`, evento
`B3368`, timer `B3FB0`, e termina por wait/timeout.  O frontier
`0x142364D6E` vem de `0x1423624CD` (744 outputs, 0 gaps em
`/tmp/opencode/scan_frontier_fast2.json`), com `rcx` dependente de 33 slots +
memória indireta; os 25 alvos observados em jumps logs são do dispatcher
compartilhado, não prova da ScanThread.  Detalhes:
`docs/threads_investigation.md §3.3/§5`.

## 72. Pós-DriverEntry: threads cooperativas, timeouts reais e bindings internos (2026-12-18)

`FATO` — a fase opt-in `LWK_SCHEDULE_SYSTEM_THREAD=1` agora inicia as 4
threads após `DriverEntry` retornar `STATUS_SUCCESS` (`run_post_driver_phase` em
`tests/test_target_driver_entry_experimental.c`, `log_mute(0)`, rounds via
`LWK_POST_DRIVER_ROUNDS`).  A ordem `PsCreateSystemThread` foi corrigida
(publica handle/ClientId antes de enfileirar; não executa scheduler dentro do
stub) e `lwk_guest_read` cai para tradução de address space (unwind de
exceções em stacks de thread).  O run canônico sem scheduler permanece no gate
de retorno.

`CORREÇÃO` — harness passou a emular `IN/OUT` privilegiados (`0xE4..0xE7`,
`0xEC..0xEF`, porta não mapeada = `0xFF`; `OUT` descartado, log limitado) e
ganhou stubs `PsIsProtectedProcessLight`/`PsIsProtectedProcess` (retorno 0).
`ObReferenceProcessHandleTable` não é exportado: foi adicionado
`lwk_guest_module_bind_internal_rva()` e binding por RVA `0x971D20` apenas para
a imagem `f231c783...` (28000.3779, `TimeDateStamp=0xF9310087`, confirmado por
PDB público `nt!ObReferenceProcessHandleTable`).  O stub retorna
`EPROCESS+0x300` (hoje 0 no modelo, então o caller pula enumeração de handles).

`CORREÇÃO` — waits com deadline real: `src/runtime/scheduler.c/.h` ganhou
`lwk_scheduler_block_current_deadline()`/`wait_deadline_ns` (dorme em
`CLOCK_MONOTONIC` até o menor deadline de wait ou timer quando não há thread
READY); `src/nt/sync_stubs.c` interpreta timeout negativo (relativo 100 ns),
positivo (absoluto NT) e zero em `KeWaitForSingleObject`/
`KeWaitForMultipleObjects` (retornando `STATUS_TIMEOUT=0x102` no vencimento) e
bloqueia `KeDelayExecutionThread` até o intervalo (retorno `STATUS_SUCCESS`).
`src/nt/timer_stubs.c` passou a acompanhar deadlines de timers one-shot/
periódicos (`lwk_timer_poll_due`/`lwk_timer_next_deadline_ns`), sinalizando
`SignalState=1` no vencimento; `test_sync_stubs` cobre timer one-shot de 50 ms e
`KeCancelTimer` (PASS).

`OBSERVAÇÃO` — evidência: `/tmp/opencode/post_probe10.log` (8 rounds:
`scan_tick` 0→4, thread 3/1,5 s e thread 1/500 ms ciclando),
`/tmp/opencode/post_probe11.log` (64 rounds, ~32 s: thread 2/30 s reexecuta o
helper de enumeração completo no round 57; `scan_tick=0x17`,
`scan_flags=0x1000540`, `pending=4`, `crashed=0`,
`driver_status=0x00000000`) e `/tmp/opencode/post_probe12.log` (8 rounds após
timers: mesmos ciclos, `pending=4`, `crashed=0`).  Thread 0 (Monitor) está
bloqueado em `WaitAny` sobre 6 KEVENTs sem sinalização (correto; faltam
callbacks/DPC/`NtTraceControl` para seus handlers).  Detalhes:
`docs/threads_investigation.md §4.1`.

## 73. Monitor (eventos 0–5), callbacks e anel de scan vazio (2026-12-18)

`FATO` — dispatch do Monitor via injeção opt-in
`LWK_POST_DRIVER_SIGNAL_EVENT=<índice|lista>` (`post_monitor0.log`,
`post_monitor1.log`, `post_monitor23.log`, `post_monitor4b.log`,
`post_monitor5.log`): evento 0 → `PsTerminateSystemThread(0xC00002FE)`
(thread 0 `state=2`, `pending=3`); eventos 1–3 → `NtTraceControl` com
`RequestCode=1/2/4`, status `0xC00000BB` gravado no evento, evento limpo,
thread 0 volta ao `WaitAny` (`pending=4`); evento 4 → helper chama
`NtTraceControl(request=0x2B)` e `ZwSetSystemInformation(class=0x1F)`,
ambos `STATUS_NOT_SUPPORTED`, thread termina com `0xC00000BB`; evento 5 →
helper retorna `0xC00000AF` e a thread termina com esse status.  Em todos os
casos sem crash/`GUEST_API_UNMAPPED`.  `NtTraceControl` e
`ZwSetSystemInformation` foram adicionados a `system_stubs.c`/
`import_registry.c` retornando `STATUS_NOT_SUPPORTED`; a semântica real
(buffers/estruturas) continua pendente.

`FATO` — callbacks registrados: `lwk_kernel_callbacks_invoke_kind` e
diagnóstico `LWK_POST_DRIVER_INVOKE_CALLBACKS=1` invocam kinds 6/1/2/3
(counters `process_legacy=1 process_ex=1 thread=1 image=1 object=1
registry=1` em `post_callbacks14.log`).  Kind 6 (processo legado) seta
`B36D8` de `0x540` para `0xD40` (bit `0x800`); kinds 1/2/3 executam seus
caminhos (queries, attach, lock `B3AE8`, EPROCESS/ETHREAD sintéticos) e
retornam sem crash.  O anel `0x1400B36E8` permanece `used=0` antes/depois
dos callbacks e dos rounds; varredura `0x1400AF000..0x1400C4000` não acha
os ponteiros sintéticos.  Portanto o produtor real do anel ainda não foi
identificado.

`OBSERVAÇÃO` — `LWK_POST_DRIVER_INJECT_RING=1` injeta 2 slots sintéticos
(`type=7 vgc.exe reason=0x122`; `type=6 VALORANT reason=0x1FDF`), o scan lê
`used=2` e entra no código real do consumidor
(`/tmp/opencode/post_ringinject7.log`).  O caminho exigiu stubs de
`PsGetProcessPeb`, `PsGetProcessExitProcessCalled`, `ObOpenObjectByPointer`
(handle via object table) e `ZwQueryVirtualMemory` (`MEMORY_BASIC_INFORMATION`
aproximado) e parou em `ZwQueryObject` (`0xFFFFF8001073A110`, RVA
`0x73A110`).  Artefato/log em `/tmp/opencode/post_ringinject7.log`
(9,8 MB, exit=139).  Também observado: imports/calls BCrypt (cng.sys) são
17 chamadas de stub durante `DriverEntry` (nenhuma após o início do
pós-driver nos probes atuais).

`FATO` — após adicionar os stubs do caminho de scan, o consumidor do anel foi
validado com slots injetados:
- `ZwQueryObject` (handle `0x103C`, `class=0`/`ObjectBasicInformation`,
  `len=56`) retorna `STATUS_SUCCESS`; classes 1/2/4 e buffer curto/
  `ReturnLength` também modelados (`src/nt/system_stubs.c`).
- `ZwCreateSection` cria seção de imagem via `MmCreateSection` (arquivo
  `0x1040`, tamanho `0x1F8000`, handle `0x1044`); `ZwMapViewOfSection` mapeia
  a view em `0xFFFF9000002DB000` com `0x1F8000` bytes;
  `ZwUnmapViewOfSection` e `ZwClose` de `0x1044`/`0x1040` retornam sucesso.
- `/tmp/opencode/post_ringinject10.log`: rounds injetados completam sem
  `GUEST_API_UNMAPPED`/crash, `pending=4`, `scan_tick=2`, `scan_flags=0x1000540`,
  `exit=4` (gate legado), `STUB_CALL_COUNTS total=566 unique=46`.
- `post_ringinject8.log`/`9.log` registram os passos intermediários
  (`ZwCreateSection`/`ZwMapViewOfSection` ainda ausentes).  A branch de slot
  obsoleto/idade (120 s) e o produtor natural do anel seguem pendentes.

`OBSERVAÇÃO` — callbacks/produtor do anel: `post_callbacks15.log` (override
`LWK_MODEL_PROCESS_OVERRIDE=vgc.exe`, callback PID 164) mostra kind 3
localizando EPROCESS `0xFFFF9000002D4000`, fazendo attach/lock `B3AE8`, mas o
anel continua `used=0`.  Estaticamente no `.stub0` atual, o helper de
insert/remove (canary `0xB030D75D`) fica em `0x14010D0F1..0x14010D339`
(seleciona process/thread ring, lock `B3AE8`/`B3EF0`, escreve slot com
type/reason/init/EPROCESS/timestamp), enquanto o lock observado nos callbacks
(`0x14010D6AA..0x14010D783`) é lookup read-only (compara `[slot+0x10]` e
devolve type/reason).  Caller/caminho de inserção ainda não foi localizado.
Harness ganhou `LWK_POST_DRIVER_CALLBACK_PID`, `..._IMAGE` e
`..._ALL_IMAGES`.  Evidências principais copiadas para
`out/postdriver_evidence/` (ignorado pelo git).

`FATO` — `NtTraceControl`/`ZwSetSystemInformation` atualizados (2026-12-18):
`NtTraceControl` retorna `STATUS_SUCCESS` e `ReturnLength=0` no caso geral
(como Kernemul), e para `0x2A`/`0x2B` (`EtwMaxLoggers`/`EtwMaxPmcCounter`)
escreve o ULONG de saída e `ReturnLength=4`; `ZwSetSystemInformation`
classe `0x1F` (`SystemPerformanceTraceInformation`) aceita buffers de 20 B.
Evidência: `/tmp/opencode/post_monitor123_success.log` (eventos 1/2/3 →
`status=0`, `pending=4`, thread 0 `state=1`) e
`/tmp/opencode/post_monitor4d.log` (evento 4: `EtwMaxPmcCounter=4` → duas
chamadas `ZwSetSystemInformation(0x1F)` com previews
`0F0000000B56...`/`0E0000000400...` → `status=0`, `pending=4`, thread viva).
`post_monitor4c.log` mostra que `ReturnLength=0` em `0x2B` leva o helper a
`STATUS_INVALID_PARAMETER=0xC000000D`.  Evento 5 continua retornando
`STATUS_ILLEGAL_FUNCTION=0xC00000AF` (contexto sintético ainda não modelado).
Regressão canônica: `canon_etw.summary.txt` com `driver_status=STATUS_SUCCESS`,
`crashed=0`, `D449 reached=NO`, `STUB_CALL_COUNTS total=345 unique=32`.
Cópias gzipadas em `out/postdriver_evidence/`.

## 74. Vanguard usermode/Wine: kernel 5.15 SUD, setup rc=0 e status 0 (2026-12-18)

`FATO` — o host está em `Linux 5.15.0-139-generic`; no container
`lwk-wine-noble` (WineHQ Staging 11.23) `PR_SET_SYSCALL_USER_DISPATCH`
funciona e o Wine intercepta os stubs `syscall` próprios do `vgc.exe` em
`.riot1` (`handle_syscall_opcode` para `0x3f`, `0x3a`, `0x36`, `0x18`, `0x1e`,
`0x08`, `0x4b`). Evidência: `/tmp/opencode/vgc-newkernel-seh.log`.

`FATO` — `installer.exe` (prefixo isolado) e `setup.exe` (clone limpo de `S00`
e prefixo principal `lwk-riot`) completam com rc=0; instalam `Program Files\Riot
Vanguard` (`vgc.exe`, `vgk.sys`, `vgrl.dll`, `vgtray.exe`, `vgm.exe`,
`uninstall.exe`, `log-uploader.exe`, `vgc.ico`, `Logs/`), serviços `vgc`/`vgk`,
`Software\vgk`, Run `vgtray.exe` e Uninstall. Snapshot `S04` criado do prefixo
principal (ato do ambiente `/mnt/lwk`, fora deste repo). Riot Client
`144.0.4.5436` descobre `1.19.4.11`, carrega `vgrl.dll` pelo registry e passa a
reportar `vanguard dependency status: 0`, `combinedPatchState: 3`,
`launchable: 1` (log
`.../Riot Client Logs/2026-12-18T19-54-36_248_Riot Client.log`); API local
`/vanguard/v1/status` → `UpToDate 1.19.4.11`, per-product `league_of_legends`
→ `restartRequired false/NEW_INSTALL`. Evidências:
`out/vanguard_setup_evidence.txt`.

`OBSERVAÇÃO` — `vgc.exe --verbose` reproduzível: prefixo sem Vanguard (clone de
`S00`) → rc=114 (0x72) em ~82 s, sem stdout/log; prefixo com Vanguard (`S04`)
→ rc=26 (0x1A) em ~41–45 s, gera logs `vgc_*.log`, inicia `vgtray.exe` e falha
ao registrar o serviço `vgc` (`sc query vgc` → STOPPED, WIN32_EXIT_CODE 1077).
Arquivos: `out/vanguard-rc114.result.txt`, `out/vgc-noinstall.result.txt`,
`out/vgc-installed.result.txt`, `/tmp/opencode/vgc-rc-trace.log`.

`OBSERVAÇÃO` — trace `+process,+seh` mostra o que ainda falta no Wine/LWK:
(i) `services.exe` tenta auto-start de `vgk` e o ntoskrnl do Wine falha
`ZwLoadDriver` com `d4494e49` (SCM 317) — o `vgk.sys` é responsabilidade do LWK;
(ii) fixmes/stubs do Wine: `Tbsi_GetDeviceInfo`, `NtQuerySystemInformation
SystemCodeIntegrityInformation`, `get_firmware_info` ACPI `41435049` (x2),
`CryptDecodeObjectEx` sem decoder para OID Authenticode
`1.3.6.1.4.1.311.2.1.4` (`CRYPT_E_ASN1_LARGE`) em `vgc.exe` (198551888 B) e
`vgk.sys` (149955840 B); (iii) `vgc` não inicia como serviço e a ponte
device/IOCTL `\Device\vgk` LWK↔Wine ainda não existe. Detalhes em
`docs/lol_wine_env.md §6`; `vgc.exe` original intacto.

`FATO` — produtor do anel de scan localizado no `.stub0` (2026-12-18):
wrapper `0x14007EE10` → helper insert/remove `0x14010D0EE`/`0x14010D0F1`;
callers `0x1400D9304/0x1400D934F` (função `0x14000D1D8`→`0x1400D91AE`, canary
`0x2A94E45A`) e `0x14010E871/0x14010EE95` (função `0x14008046E`→`0x14010E7C6`,
canary `0xCC5DBC6C`).  `B3AF0` (anel secundário) já tem 4 slots naturais
antes dos callbacks (`post_callbacks17.log`); `B36E8` (process ring do Scan)
segue 0.  O classificador `0x14010DF55` exige `MZ/PE` + `"RIOT"` em
`image_base+0xE`, chama `ZwQueryInformationProcess(class=37)`,
`SeLocateProcessImageName` e `IoCreateFileEx`; os dois primeiros stubs foram
adicionados (`src/nt/system_stubs.c`, `include/nt/system_stubs.h`,
`src/pe/import_registry.c`).  `post_classify_probe7.log`: sem unmapped, mas o
classificador ainda retorna false no probe direto porque `IoCreateFileEx`
recebe `OBJECT_ATTRIBUTES` em host stack (`FS_PATH_ERROR:
object_attributes_unreadable`); próximo passo é executar em guest stack ou
aceitar host pointers no parser de FS.  Harness ganhou
`LWK_POST_DRIVER_PROBE_CLASSIFY=1`, `LWK_SYNTH_PROCESS_RIOT_HEADER=1` e dump
opcional `LWK_POST_DRIVER_DUMP_RANGE`.  Evidências em
`out/postdriver_evidence/` (`post_classify_probe7.log.gz`,
`post_callbacks17/18.log.gz`).

`FATO` — modelo de assinatura FS/CI + guest stack no classificador
(2026-12-18): callbacks/classificador executam em guest stack
(`lwk_msabi_call_on_stack`), o `IoCreateFileEx` do classificador abre o
`OBJECT_ATTRIBUTES` guest sem `object_attributes_unreadable`; imagem sintética
`vgc.exe` `RIOT` registrada no FS e marcada com `signature_valid`;
`CiValidateFileObject` retorna `STATUS_SUCCESS` com SHA-256/32/32 em
`post_classify_probe13.log` (`LWK_DEV_LOG=1`), mas `0x1400781D8` e o fallback
`0x14007963C` ainda retornam falso e `B36E8` permanece vazio.  `test_ci_stubs`
estendido (hash/negativo) retorna `PASS`.  Evidências em
`out/postdriver_evidence/` e `/tmp/opencode/post_classify_probe{8,11,13}.log`.

## 75. Ponte Wine-side: device `\Device\vgk`, TBS e decoder Authenticode (2026-12-18)

`FATO` — criados e validados artefatos Wine-side em `/mnt/lwk/bridge` (fontes
em `lwk-tools/wine_bridge/`):
- `vgk_proxy.sys`: driver PE mínimo do Wine carregado como serviço `vgk`
  (STATE=RUNNING; substitui o `ZwLoadDriver ... d4494e49` quando usado como
  `vgk.sys` em prefixo de teste), cria `\Device\vgk` e `\DosDevices\vgk`,
  despacha CREATE/CLOSE/CLEANUP/DEVICE_CONTROL; `vgk_client.exe` em Wine:
  `CreateFile(\\.\vgk) ok` e `DeviceIoControl(0x0022E000) ok=1 ret=4
  out=0x56474B21`.
- `tbs.dll`: `Tbsi_GetDeviceInfo` retorna `TBS_SUCCESS` (TPM 2.0) e grava
  `C:\tbs_proxy.log`; `vgc.exe --verbose` chamou duas vezes e o fixme TBS
  sumiu.
- `spc_decode.dll`: decoder do OID `1.3.6.1.4.1.311.2.1.4`
  (`SPC_INDIRECT_DATA_OBJID`) registrado no crypt32 do Wine em
  `EncodingType 1\CryptDllDecodeObjectEx`; `decode_test.exe` sobre o
  `SpcIndirectDataContent` do `vgk.sys` original: `decode1 ok=1 outsz=1306888
  Data.oid=1.3.6.1.4.1.311.2.1.15 val=1306729 alg=2.16.840.1.101.3.4.2.1
  params=2 digest=32`.
- `vgk_proxy.sys` com `VERSIONINFO` original + assinatura de teste faz o
  `vgc.exe` chegar a `StartServiceCtrlDispatcherW` e abrir `vgk`
  (`QueryServiceConfigW` vê `vgk.sys`), mas o serviço ainda sai com
  `SetServiceStatus(STOPPED, win32Exit=1, serviceSpecificExit=206)`; `sc start
  vgc` retorna 1053. Variações `Start=0/2/3`, `ErrorControl=1` e cadeia
  self-signed/fake Riot-DigiCert mantiveram 206. Evidências:
  `out/vanguard_bridge_evidence.txt`, `/mnt/lwk/bridge/README.md`. Prefixos
  temporários removidos; `S04`/`lwk-riot` intactos com PE originais.

## 76. Ponte genérica builtin PE+Unixlib no winedevice (2026-12-18)

`FATO` — implementada a forma genérica pedida: `lwkdev.sys` (PE builtin) roda no
`winedevice.exe` **stock** do Wine 11.23 usando `WINEDLLPATH`, cria o device
configurado e encaminha `IRP_MJ_CREATE/CLEANUP/CLOSE/DEVICE_CONTROL`
(METHOD_BUFFERED e METHOD_NEITHER) via `lwkdev.so` (`__wine_unix_call`) e
socket Unix para `build-opt/lwk_ipc_server`. O daemon LWK carrega o driver com
`driver_runtime_load()` e atende `IOCTL` chamando
`driver_runtime_device_io_control()`; não há código/IOCTL/payload do VGK no
lado Wine. Fontes: `lwk-tools/lwkdev/`, protocolo `include/lwk_ipc_proto.h`,
daemon `src/tools/lwk_ipc_server.c`.

Validação ponta a ponta com `data/drivers/sioctl.sys`:
- `WINEDLLPATH=/mnt/lwk/bridge/lwkdev/lib/wine`, prefixo descartável clone de
  `S04` com cópia PE em `system32\drivers\lwkdev.sys` e serviço `lwkdev`
  (Start=3, Type=1);
- `wine sc start lwkdev` rc=0, log `Loaded ...lwkdev.sys ...: builtin`,
  `lwkdev: loaded device=\Device\lwktest link=\DosDevices\lwktest`,
  `wine sc query lwkdev` → `STATE 4 RUNNING`;
- `lwkdev_client.exe` em `\\.\lwktest` chamou IOCTL `0x9C402408` →
  `ok=1 err=0 bytes=38`, output `This String is from Device Driver !!!\x00`;
- no mesmo request o `lwk_ipc_server` executou
  `Invoking driver dispatch: MajorFunction=14 Handler=0x140005250` e
  `dispatch: 0x00000000, io: 0x00000000, bytes: 38 (req=1 finalized=1)` —
  a resposta veio do dispatch real do driver no LWK, não do Wine.
- `src/pe/pe_loader.c` passou a inicializar o cookie `/GS` padrão
  `0x2B992DDFA232` antes do `DriverEntry` (sem isso `sioctl.sys` truncava em
  `__security_init_cookie`/`int 0x29`); `test_driver_runtime_api` volta a
  passar (`rc=0`, `PASS` em IOCTL/bytes/unload).

Evidência: `out/lwkdev_bridge_evidence.txt`; artefatos operacionais em
`/mnt/lwk/bridge/lwkdev/`. Prefixo de teste removido; `S04`/`lwk-riot` intactos.
Referências arquiteturais: `winebth.sys` (Wine, driver PE+Unixlib sobre BlueZ),
PipeASIO/WineASIO (PE+Unixlib independentes da árvore Wine), `wineusb.sys` e o
protótipo WDM `ul_drv.sys` de Pavel Pisa; o antigo `vgk_proxy.c` fica marcado
como sonda descartada.

## 77. Pós-DriverEntry: classificador natural, ring B36E8, IOCTL alvo e bridge Wine (2026-12-18/19)

`FATO` — thread 0/evento 5 desobfuscado e validado: o helper 5
(`0x14004C6F4` → `.grfn1 0x1402669CE`) retorna `0xC00000AF` standalone porque
`[0x1400B4160] == 0`; o argumento `[evento+0x20]` não é lido. O evento 4
instala o hook HAL PMC `0x14004D36C` em `HalPrivateDispatchTable+0x248`
(`0xFFFFF80010E00A38`) e salva `0xFFFFF80010AD9F30` em `B4160`; o evento 5
restaura o ponteiro e retorna `0`. `LWK_POST_DRIVER_SIGNAL_EVENT=4,5`
(`rounds=3`) valida ambos `status=0`, `pending=4`, `driver_status=0`,
`crashed=0` (`event45_verify.log`; `sa_event5_report.md`). Fontes naturais
dos 6 KEVENTs ainda não observadas nos logs.

`FATO` — classificador/CI/CNG: `PolicyInfo` agora 48 B; `CiValidateFileObject`
popula cadeia modelada persistente (leaf Riot `cert1.der` + intermediário
DigiCert `cert0.der`, 2 membros, SHA-256/0x800c); CNG aceita RSA, retém
`RSAPUBLICBLOB` e faz `RSA_verify` PKCS#1 v1.5 real via OpenSSL. Prova:
`0x14007FDC0` retorna `rax=1`, `type=7`, `code=0x122` para `synth_vgc`
(`classifier_fix_probe.log`); testes `test_ci_stubs`, `test_cng_verify_modes`,
`test_stub_override` PASS. Correção: `0x14007963C` não é chamado quando
`0x1400781D8` falha; `0x140080028` é helper separado de dedup/thread-ring.

`FATO` — inserção natural em `B36E8`: com o callback real de load-image
(`kind=3`) e processo/imagem `vgc.exe` sintéticos, o classifier/insert do
alvo grava slot type 7/reason `0x122`/EPROCESS `0x70001219FAA0`
(`q0=0x0000000100000007`, `q1=0x0000002000000122`); `used=0 → 1` sem
`LWK_POST_DRIVER_INJECT_RING`, mantido após rounds; `B3AF0` `used=4`,
`pending=4`, `crashed=0` (`callbacks_natural.log`).

`FATO` — device/IRP/IOCTL do alvo: device runtime `\Device\vgk_PLNOHACK`
(`device_type=0x22`), link `\??\vgk`, `MajorFunction[0]=0x14005702C`,
`[0x0E]=0x1400556F8`, `[0x10]=0x14005A484`. Biblioteca ganhou namespace de
device/symlink, IRP guest METHOD_BUFFERED, FILE_OBJECT de device, dispatch
guest e `IoCreateDevice` salvando `DeviceType`; MDL real/páginas e seções
nomeadas com views aliases foram implementados (`test_device_namespace`,
`test_irp_guest_dispatch`, `test_runtime_mdl_helpers`, `test_file_api` PASS).
IOCTL `0x22C000`: input >=8 (conteúdo ignorado), output exatamente 493;
com 493 retorna `STATUS_SUCCESS`, `info=493` e bytes
`RDTSC^RC4 + payload 485 B` (estado RC4 runtime em RVA `0xB3530`); harness
`LWK_POST_DRIVER_PROBE_OUTPUT_LEN=493` confirmou
`dispatch=0 io=0 info=493` (`ioctl_493.log`).

`FATO` — ponte Wine: harness alvo ganhou `LWK_POST_DRIVER_IPC_SOCKET`
(protocolo `lwk_ipc_proto.h`, modelo vgc via callback/classificador real) e
foi validado ponta a ponta com `lwkdev.sys`/`lwkdev.so` (submodule commit
`fc8da8a`, commitado/pushado em `origin/main`): `wine lwkdev_client.exe
\\.\vgk 0x22C000 AAAAAAAA 493` → `CreateFileA ok`, `DeviceIoControl ok=1
err=0 bytes=493`, bytes `32FE24AA...` idênticos ao servidor; log do harness:
`tag=ipc-open` ok, `tag=ipc-ioctl dispatch=0 io=0 info=493`,
`POST_DRIVER_IPC_DONE served=3`, `driver_status=0`, `crashed=0`
(`target_wine2_harness.log`, `wine_vgk_client2.log`). O `lwk_ipc_server`
genérico via `driver_runtime_load` continua validado com `sioctl.sys`; o alvo
empacotado é servido pelo modo IPC do harness. Prefixo descartável
`lwkdev-vgk-test` e socket temporário removidos. Regressão canônica final
(2026-12-19, `canon_final.summary.txt`): `driver_status=0x00000000`,
`crashed=0`, `D449 reached=NO`, `STUB_CALL_COUNTS total=345 unique=32`,
`HOST_LEAK_AUDIT leaks=0`, `exit=4`. `ctest` 39/40 PASS; única falha é
`debug_flags` pré-existente (`test_debug_flags.c:21`), não tocada por este
conjunto.

## 78. `lwkdev` conectado ao IOCTL/MDL do LWK — métodos diretos (2026-12-19)

`FATO` — o `lwkdev.sys` passou a encaminhar também `METHOD_IN_DIRECT` e
`METHOD_OUT_DIRECT`: entrada em `IRP->AssociatedIrp.SystemBuffer`, saída direta
em `((MDL *)IRP->MdlAddress)->MappedSystemVa` (fallback `IRP->UserBuffer`). O
protocolo IPC não mudou; o `driver_runtime_device_io_control()` do LWK monta o
IRP/MDL real para o driver. `lwkdev.c`/README atualizados em
`lwk-tools/lwkdev/`.

Validado ponta a ponta com `data/drivers/sioctl.sys` no `winedevice.exe` stock
(prefixo descartável clone `S04`, serviço `lwkdev`, `\Device\lwktest` via
`LWK_DEVICE_NAME`): cliente Wine em `\\.\lwktest`:
- `0x9C402408` (`METHOD_BUFFERED`) → `ok=1 bytes=38`, `This String is from Device Driver !!!`
- `0x9C402401` (`METHOD_IN_DIRECT`) → `ok=1 bytes=128` (128 bytes zero, comportamento do handler)
- `0x9C402406` (`METHOD_OUT_DIRECT`) → `ok=1 bytes=38`, mesma string
- `0x9C40240F` (`METHOD_NEITHER`) → `ok=1 bytes=38`, mesma string

No `lwk_ipc_server` (`LWK_DEV_LOG=1`): `IOCTL 0x9C402406
(method=METHOD_OUT_DIRECT, input=11, output=128)` → `dispatch: 0x00000000,
io: 0x00000000, bytes: 38 (req=3 finalized=1)`; idem `METHOD_IN_DIRECT` →
`bytes: 128`. Hashes: `lwkdev.sys` `c1b55173…57bbd`, `lwkdev.so`
`b62f79da…f6b8b`. Evidência em `out/lwkdev_bridge_evidence.txt §7` e logs
`/tmp/opencode/lwkdev-mdl-*.log`.

`OBSERVAÇÃO` — a conexão com o endpoint real do alvo
(`\Device\vgk_PLZNOHACK` via `LWK_POST_DRIVER_IPC_SOCKET`, `\\.\vgk`,
IOCTL `0x22C000`, 493 bytes) já está registrada em `proxy.md §77`/commit
`85cedae`; este acréscimo habilita o caminho MDL/direto para os drivers que o
usarem. `S04`/`lwk-riot` intactos; prefixo de teste removido após o teste.

## 79. Polimento final pós-DriverEntry: Auth real, loops/filas, IOCTL matrix/RC4, guest stack, shut down/unload (2026-12-19)

`FATO` — **Authenticode real:** `CiValidateFileObject` parseia tabela
`WIN_CERTIFICATE`/PKCS#7 do PE via OpenSSL (cadeia de signer com CNs, DERs,
validade, SHA-256 do DER e algoritmo do digest), calcula o digest Authenticode
do PE (headers sem CheckSum/security dir + seções raw + overlay antes do
cert), popula `PolicyInfo` 48 B/`CertChainInfo` dinâmico e mantém fallback
modelado para imagens sem cert; API `lwk_ci_set_authenticode_pkcs7()` e hook
`LWK_CI_AUTHENTICODE_PKCS7`. Testes `test_ci_stubs` (`real_vgc_pkcs7=checked`),
`test_cng_verify_modes`, `test_stub_override` PASS. Probe alvo com PKCS#7 real
do `vgc.exe`: `0x14007FDC0` retorna `rax=1/out0=7/out10=0x122`,
`driver_status=0`, `crashed=0`, `D449 reached=NO`
(`authenticode_real_probe.log.gz`).

`FATO`/`OBSERVAÇÃO` — **loops, stale 120 s e DPC/APC/work:** enroscados
diagnósticos opt-in `LWK_POST_DRIVER_TRACE_LOOPS=1`,
`LWK_POST_DRIVER_INJECT_RING=1` (`AGE_MS`/`TIMESTAMP`/`FLAGS`) e
`LWK_POST_DRIVER_PROBE_QUEUE=1`. LBR 500 ms validado em 12 rounds (12 delays
de `-5000000` ticks, 105 pares de lock `B3AE8`, snapshots constantes, sem
diff/crash; atribuição LBR ainda inferencial). Branch stale 120 s confirmado
(`0x47868C00` = 120 s; flag `0x10000`): fresco 0 traps; stale gera 4 hits
`ZwTerminateProcess(handle,0xC0000022)` via `ObOpenObjectByPointer`/`ZwClose`/
`ObfDereferenceObject`, sem remover slots, `pending=4`, `crashed=0`. DPC/APC/
work-items agora executam callbacks guest (guest stack) ou host no scheduler;
`test_sync_stubs` PASS e probe executou os 3 callbacks com eventos 1/2/3
sinalizados/consumidos, `pending=4`, `crashed=0`. Relatório:
`out/postdriver_evidence/sa_loops_report.md`; logs `sa_loops_*.log.gz`.

`FATO` — **guest stack + IOCTL matrix/RC4:** `dispatch_irp` aloca uma
`LWK_GUEST_STACK` nova por dispatch guest (1 MiB, preflight, RSP 16-byte
alinhado, destroy em todo retorno; teste de alinhamento/limpeza/regiões PASS
em `test_irp_guest_dispatch`). Matrix dos 22 códigos `0x22Cxxx` no alvo via
servidor IPC: input>=8/output>=8, input RC4-decryptado e output header RDTSC
8 B + payload RC4-encryptado com estado runtime em `0x1400B3530`; contratos
exatos: `0x22C000`=493, `0x22C02C`=72, `0x22C054`=9, `0x22C090`=12,
`0x22C094`=in10/out9/payload `0xEE`, `0x22C138`=12, `0x22C164`=9,
`0x22C178`=16; variáveis `0x22C0F0` e `0x22C168` (in>=12/out>=16);
header-only `0x22C01C`/`0x22C058` (in>=13)/`0x22C114`; `0x22C018` =
`NOT_IMPLEMENTED`; `0x22C030` out72 → `OBJECT_NAME_NOT_FOUND`;
`0x22C0E8`/`0x22C0EC`/`0x22C16C`/`0x22C110`/`0x22C118`/`0x22C140`/
`0x22C144` permanecem input-gated/unresolved (detalhes no relatório). Decode
de `0x22C000`: header plaintext `0x00003194a5e24761` + 485 B payload todo
zero (`count=0`), estado RC4 258 B válido (`i=j=0`). Caveat: sessões IPC
longas (~200–260 requests) esgotam regiões do address-space antes do handler
(`0xC000009A`); stack de dispatch não vaza no teste unitário. Evidência:
`out/postdriver_evidence/sa_ioctl_matrix_report.md` e
`out/postdriver_evidence/ioctl_matrix/`.

`FATO` — **shutdown/unload + debug_flags:** `test_debug_flags` alinhado ao
contrato de TF do tracer (PASS). `IoRegister/UnregisterShutdownNotification`
agora mantêm registry de devices (flag `0x800`); `driver_runtime_shutdown`
entrega `IRP_MJ_SHUTDOWN` ao device registrado e grava estágio;
`driver_runtime_unload` executa `DriverUnload` guest em guest stack e limpa
o estado; `test_device_namespace` PASS. No alvo real,
`LWK_POST_DRIVER_PROBE_SHUTDOWN=1` executou o handler `0x14005A484` via
device registrado `0xFFFF9000002AB000` (`notifications=1`,
`shutdown=0x00000000 valid=1`, `driver_status=0`, `crashed=0`, `D449 NO`).
`LWK_POST_DRIVER_PROBE_UNLOAD=1` executou o guest `DriverUnload=0x14004A7AC`
em guest stack; inicialmente `KeDelayExecutionThread` dormia em
`scheduler_sleep_until_ns()` até um timer ativo (~130 s) mesmo com as 4
threads já terminadas (`unload_lifecycle_timeout.log.gz`/`unload_sched_timeout.log.gz`).
`CORREÇÃO` em `src/runtime/scheduler.c`: não dormir em timer quando não há
threads vivas nem host work; novo teste em `test_sync_stubs` PASS. Prova no
alvo (`unload_fix.log`): `[POST_DRIVER_LIFECYCLE] unload loaded=0
device=(nil) stage=0x00000000 valid=1 devices=0 shutdown_notifications=0`,
`driver_status=0`, `crashed=0`, `D449 NO`, `STUB_CALL_COUNTS total=371
unique=36`, `exit=4`. `ctest` **40/40 PASS**.

`FATO`/`LIMITAÇÃO` — **KEVENTs naturais e seção compartilhada do alvo**:
- Instrumentação opt-in `LWK_EVENT_SIGNAL_TRACE=1` em `KeSetEvent`
  (`src/nt/sync_stubs.c`): loga índice do evento 0..5, caller guest RIP/RSP
  (via `g_host_binding_top` fraco), host RA, increment/wait e estado anterior,
  máximo 4096 linhas, sem alterar a semântica; teste em `test_sync_stubs`
  PASS. Em 5 probes do alvo (DriverEntry, scheduler loops, callbacks/ring
  natural, varredura de imagens, shutdown major 0x10, IOCTL `0x22C000`) houve
  **0** linhas `[EVENT_SIGNAL_TRACE]`. No caminho de **unload** real
  (`DriverUnload=0x14004A7AC`, `unload_lifecycle.log`, confirmado com
  `LWK_EVENT_SIGNAL_TRACE=1` em `unload_event_trace.log`) foi observado
  `[EVENT_SIGNAL_TRACE] event=0x1400B4058 monitor_event=0 increment=0 wait=0
  previous_state=0 host_caller_rip=0x14018F3C4` (KEVENT 0 do Monitor),
  seguido de `KeReadStateEvent`, `KeWaitForMultipleObjects(6)` do Monitor,
  `KeResetEvent(0x1400B4058)` e `PsTerminateSystemThread(0xC00002FE)`, além de
  `KeSetEvent(0x1400B3368, monitor_event=-1 host_caller_rip=0x14028925E)`
  antes de `IoUnregisterShutdownNotification`/`IoDeleteDevice`. Eventos 1..5
  continuam sem signaler natural observado nos caminhos exercitados; nenhum
  sinal sintético foi adicionado. O trace só vê chamadas via API modelada
  `KeSetEvent` (não escritas diretas em `SignalState`).
- Fluxo de seção do alvo (`LWK_OPEN_SECTION_TRACE=1`): DriverEntry chama
  `ZwOpenSection` uma vez para o path runtime `\Device\vgk_CHEATINGBAD`
  (`DesiredAccess=0xF001F`, `OBJECT_ATTRIBUTES Length=0x30 Root=0 Flags=0x240`);
  sem a seção o retorno é `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`) e não
  há fallback `ZwCreateSection` nomeado. O nome é decodificado em runtime (não
  está plaintext no PE; o PE só contém `\Device\gobbledygook` em RVA `0xA0480`).
  Com a seção pré-criada (harness descartável em `/tmp`), o alvo abre
  `handle=0x1010`, chama `ObReferenceObjectByHandle(..., MmSectionObjectType)`,
  lê `OBJECT_HEADER.Flags` em `body-0x15`, chama `ZwMakeTemporaryObject` e
  `ZwClose`; não mapeia essa seção nomeada em DriverEntry/loops/callbacks/
  IOCTL `0x22C000` exercitados. Seções posteriores são imagens sem nome
  (`ZwCreateSection`/`ZwMapViewOfSection`/`ZwUnmapViewOfSection`, tamanho
  `0x1F8000`).
- Modelo: `src/nt/system_stubs.c` ganhou prefixo `OBJECT_HEADER` de 0x30 B
  para seções (body = base+0x30; TypeIndex/InfoMask/Flags em body-0x18/-0x16/
  -0x15; `PointerCount=1`), `ZwMakeTemporaryObject` (marca temporary e
  desvincula o nome para novos opens, mantendo handles/views), traces de OA/
  create/open e binding em `src/pe/import_registry.c` + declaração em
  `include/nt/system_stubs.h`; `test_import_registry` cobre o binding e
  `test_file_api` cobre o padrão da seção alvo (open ausente → NOT_FOUND,
  create/open normalizado, header, temporary, map view coerente, close).
  Pendências: resolução de nomes relativos com `RootDirectory` não nulo/
  aliases de sessão e confirmar em qual caminho não exercitado o mapeamento
  compartilhado ocorre. O `vgc.exe` real está presente no ambiente
  (`/mnt/lwk/shared/vgk-test/vgc.exe`, SHA-256 `7ea899e5…64a20`), mas não foi
  exercitado nesse track. Evidência: `sa_natural_report.md`,
  `sa_natural_section_base.log.gz`, `sa_natural_probe_b.log.gz`,
  `sa_natural_probe_d.log.gz`, `sa_natural_section_precreate5.log.gz`.

`OBSERVAÇÃO` — **vgc.exe real sob Wine + bridge lwkdev (2026-12-19):** em
prefixo descartável clone de `S04` (removido depois), com harness alvo IPC
(`LWK_SYNTH_PROCESS_RIOT_HEADER=1`, `device=\Device\vgk_PLZNOHACK`,
`B36E8 used=1`) e serviço `lwkdev` RUNNING:
`lwkdev_client \\.\vgk 0x22C000` → `CreateFileA ok`, `DeviceIoControl ok=1
err=0 bytes=493`, bytes `722D90C1…` iguais aos do handler real `0x1400556F8`
(`tag=ipc-ioctl dispatch=0 io=0 info=493`); OPEN `0x0`, CLOSE `0xC0000002`.
`vgc.exe --verbose` real (S04) retorna `rc=26` e não gera IPC adicional; trace
`WINEDEBUG=+file` lê/verifica `C:\Program Files\Riot Vanguard\vgk.sys` e cria
log/serviço, sem `CreateFileW(\\.\vgk)`. Alias do serviço `vgk` carregando
`lwkdev.sys` (`sc query vgk` RUNNING, cliente 493) também manteve
`vgc.exe --verbose` `rc=26` sem IPC; no prefixo descartável
`lwkdev-vgc-svc-test`, `sc start vgc` retornou `rc=29` e `sc query vgc` ficou
`STOPPED/1077` sem IPC (cliente bridge continuou `ok=1 bytes=493`, bytes
`5ACF7BF8...` iguais ao harness). Instrumentação `+file,+crypt` mostrou que
`CryptDecodeObjectEx` do OID `1.3.6.1.4.1.311.2.1.4` falhava com payload DER
trailing; corrigido `wine_bridge/spc_decode.c` (`3eb0b15`), `vgc_rc` mudou de
114 para 26. Com `vgk` service -> `lwkdev.sys` RUNNING + `spc_decode`
corrigido: cliente bridge OK (`36E9CDCA...`, 493 B), `vgc --verbose` rc=26,
`sc start vgc` rc=29 com `SERVICE_EXIT_CODE=206 (0xCE)`, ainda sem IPC do
`vgc.exe` (lê/verifica `vgk.sys` e consulta serviço `vgk`, sem
`CreateFileW(\\.\vgk)`). Matrix de 20 códigos IOCTL com
`LWK_EVENT_SIGNAL_TRACE=1` teve 0 linhas de evento (eventos 1..5 sem signaler
natural nesse caminho; evento 0 só no unload). O bridge Wine↔LWK device/IOCTL
está provado pelo cliente; o handshake nativo do `vgc.exe` real permanece no
erro 206 do Vanguard (limitação; prefixos temporários removidos,
`S04`/`lwk-riot` intactos). Evidência: `out/postdriver_evidence/vgc_real/`.

`FATO` — regressão canônica final após a integração e o fix do scheduler:
`driver_status=0x00000000`, `crashed=0`, `D449 reached=NO`,
`STUB_CALL_COUNTS total=345 unique=32`, `HOST_LEAK_AUDIT leaks=0`, `exit=4`
(`out/postdriver_evidence/canon_polish2.log.gz`/`canon_polish2.summary.txt`);
`ctest` 40/40 PASS. `target_driver.sys` SHA-256 inalterado
`04a449c0…8dc188`.

## 80. Fecho do track KEVENTs (2026-12-19)

`FATO` — track KEVENT fechado: evento 0 (`0x1400B4058`) tem signaler natural
no unload real (`host_caller_rip=0x14018F3C4`, seguido de
`KeResetEvent`/`PsTerminateSystemThread(0xC00002FE)`, evidência
`out/postdriver_evidence/unload_event_trace.log.gz`). Eventos 1..5 foram
validados apenas pelo dispatch sintético (`LWK_POST_DRIVER_SIGNAL_EVENT`:
1..3 `NtTraceControl` 1/2/4; 4/5 par HAL PMC `0x1400B4160` +
`HalPrivateDispatchTable+0x248`, sequência `4,5` status `0`, thread viva).
Nenhum signaler natural de 1..5 foi observado; a busca negativa agora cobre
os 22 códigos IOCTL `0x22Cxxx` (incluindo os encriptados/input-gated testáveis
`0x22C094` e `0x22C168`, ambos status `0`, 0 `EVENT_SIGNAL_TRACE`), load-image
callbacks de `vgc.exe` e `VALORANT-Win64-Shipping.exe`, Ob pre/post (8), Cm
(12 classes) e Ex (`\Callback\PowerState`, 37), todos com 0
`[EVENT_SIGNAL_TRACE]`. Foram adicionados diagnósticos opt-in
`lwk_kernel_callbacks_invoke_ob/cm/ex` +
`LWK_POST_DRIVER_CALLBACK_MATRIX`/`LWK_POST_DRIVER_INVOKE_EXT_CALLBACKS`/
`LWK_POST_DRIVER_INVOKE_EX_CALLBACKS` (defaults inalterados). Limitações do
fecho: `vgc.exe` real bloqueado no erro `206 (0xCE)`; handlers
`0x22C0E8/0x22C0EC/0x22C16C/0x22C140/0x22C144` input-gated/unresolved.
Avanço pós-fecho (2026-12-19): bindings `PsGetProcessExitStatus`/
`PsGetThreadExitStatus` e matriz completa de callbacks de processo/thread/
imagem sem crash (0 `EVENT_SIGNAL_TRACE`); `0x22C16C` out>=0x6a48 retorna
`0xC0000287` (`STATUS_REINITIALIZATION_NEEDED`, descritor
`0x1400bcf68`/`0x1400bcf70` com alvo nulo); `0x22C140` lê qwords em
`input+0/+8` e retorna `0xC000000D` com zeros e `0xC0000141` com payload
aleatório (RKTRACE via `LWK_EXEC_PROBE_DEFER=1`). O trace cobre `KeSetEvent`
modelado, não escritas diretas em `SignalState`. Avanço seguinte
(2026-12-19): contrato de `0x22C0EC` resolvido em parte (`word0=4/5` aceito;
`byte2=0` → `info=4096` payload zero, `byte2=1` → `info=16` payload 8 B;
`0x22C0E8` com `word0=4/5` → `0xC000003E` via log); RKTRACE de
`0x140058b34` com `word0=4`, `byte2=0/1` (672k passos) confirma 0 escritas nos
KEVENTs `0x1400B4058..0x1400B413F` e 0 `EVENT_SIGNAL_TRACE` — `0x22C0EC` não
é signaler natural dos eventos 1..5. Evidência:
`out/postdriver_evidence/kevent_closure/` (`trace_22c0ec_event_scan.txt`,
`trace_22c0ec_sel4_flag0/1.log.gz`, `fuzz0e8_results.jsonl.gz`,
`fuzz0ec_results.jsonl.gz`, `fuzz0ecb2_results.jsonl.gz`). Avanço final
(2026-12-19): fuzz pareado de `0x22C140`/`0x22C144` (62 casos, 31 cada) retorna
sempre `0xC0000141` com 0 `EVENT_SIGNAL_TRACE`; hardware write-watchpoint
armado no `DriverUnload` `0x14004A7AC` (via exec probe diferido pós-
`CPUID_HWBP_RELEASE`) mostra no evento 0 o controle positivo `hits=2` do
caminho `KeSetEvent`/`KeResetEvent` e **hits=0** para cada um dos eventos 1..5
(`driver_status=0x0`, `crashed=0`) — sem escritas diretas em `SignalState` no
unload. Evidência: `fuzz140pairs_results.jsonl.gz`,
`watch_event_unload_summary.txt`, `watch_ev0..5_unload.log.gz`.

## 81. A/B nativo x ignore `.riot1` (2026-12-19)

`FATO`: o AV nativo 1.18.2 com `LWK_RDTSC_PIN` é um trap de `RDTSCP` do host
VDSO, não evidência contra o loop. `KeSetTimer` chama `clock_gettime` pelo
VDSO; o no-step arma `PR_SET_TSC(PR_TSC_SIGSEGV)`, mas
`emulate_rdtsc_pin()` só aceita RIP guest. Fault em `vdso+0xBB6` (`RDTSCP`,
trap 13) termina `0xC0000005`. Single-step com ignore não arma o `prctl`,
passa pelo mesmo `KeSetTimer` e termina `0xC0000022`. Comparação e artefatos
detalhados em `docs/project_findings.md §81`; registros em
`/tmp/opencode/tfwhy118_regs.log`.

### 81.1. Correção de isolamento TSC (2026-12-19)

Implementado isolamento TSC com tokens por frame/contexto (não pilha TLS),
necessário para yields `ucontext` no mesmo TID. Host bindings suspendem
`PR_SET_TSC`, callbacks `lwk_guest_call_msabi()` entram em GUEST, scheduler e
relógio deep-search entram em HOST, e retorno por fault/`siglongjmp` desarma
antes de relatório/cleanup. Fallback de host binding sem trampoline falha
fechado com pin nativo. `test_tsc_control` cobre RDTSCP/clock host com GS guest,
RDTSCP guest fixado, restauração do modo TSC original, dois ucontexts
intercalados e o relógio do scheduler. Data-HWBPs podem sinalizar escritas host
no backing monitorado; handlers agora descartam RIPs fora de regiões guest
executáveis e `state` watchpoint é associado à TID. `address_space_registry`
cobre a classificação guest-exec. Build e testes `amd64_unwind`,
`address_space_registry` e `tsc_control` passaram. O run
`/tmp/opencode/tfloop118_nostep_final2_tsc.log` percorreu dois host-binding
trampolines, mas parou antes de `KeSetTimer` num fault guest em
`RIP=0x142DA2258`, `EA=0x86`; não valida timer end-to-end. Veja
`docs/project_findings.md §81.1` para limites.

## 82. v1.19: tabela `.riot0`, alocações table-driven e decrypt (2026-12-20)

`FATO` — a tabela de registros da v1.19 está em `.riot0`, RVA `0x6EEC034`, com
13 registros não nulos `(start_rva,size)`: ponteiro `P_i = base+0x6EEC038+i*0x80`
aponta para `size` e `start_rva` está em `[P_i-4]`. O 13º registro é
`(0x5BC908, 0x676C6F8)`; `0x676C6F8` (~103,4 MiB) é `size` table-driven, e o
registro termina em `0x6D29000` (início de `.riot0`). Após o registro 12,
`P_13=0x146EEC6B8` tem `[P_13-4]=[P_13]=0` (candidato a terminador; a região
seguinte tem pares de 8 bytes `(0x01C18240,0x40)`, ... que não são registros
da mesma tabela). A sequência observada de pools é
`0x1A4A00,0x1000,0xA930,0x3E5C,0x41A8,0x3400,0x15800,0x39F880,0x676C6F8`;
os 4 pequenos (`0x1C0,0xEC,0x28,0x250`) são filtrados por
`0x7018919 cmp rdx,0xee0; ja` no wrapper `0x70188F6`.

`FATO` — avanço do ponteiro no trace: `0x71D1B91 imul edx,ecx,0x1c439f80` dá
`0x80`; `0x71D1BB7 add rax,rdx` soma ao ponteiro atual `0x146EEC038` e
`0x71D1BBA` grava `0x146EEC0B8` em `[rsp+0xf8]`; o consumer `0x792B0BF` carrega
`0x146EEC0B8`, `0x792B18F`/`0x792B193` leem `(0x1A6000,0x1000)` em `[P-4]`/`[P]`
e `0x79291BD call [rsp+0x168]` chama `0x70188F6`. O decrypt é o helper
`0x7006ECD` (`.riot1`), laço byte a byte chamado por `0x71D1DDF`; após o
retorno, o fluxo encadeia `0x71D1F68 → 0x71CB3DC → 0x8B12BF0 → 0x792B0BA →
0x7928C8D → wrapper → stub`, sem back-edge condicional simples. A condição de
término não é observada em runtime (o run nativo de 5 min fica no decrypt do
registro 12); `HIPÓTESE` = registro 13 nulo. Ver `docs/skipped_loops.md`
(subseção de 2026-12-20) para a tabela completa, somas e evidências.

`FATO` — divergência v1.18 × v1.19 em
`out/v118_v119_stub_compare_determ_20261220.txt`: dispatches #1–#4 são
`RtlPcToFileHeader`, `ExAllocatePoolWithTag`, `ExAllocatePoolWithTag`,
`ExAllocatePoolWithTag`, com tamanhos v1.18 `0x6100,0x1000,0x150` e v1.19
`0x6148,0x1000,0x321E68`; no #5 a v1.18 segue para `RtlDuplicateUnicodeString`
enquanto a v1.19 inicia a sequência table-driven (`0x1A4A00`). Últimos
dispatches mapeados por IAT nesses logs: `ExFreePoolWithTag` em ambos (#2601
v1.18, #2885 v1.19); a lista não equivale a `STUB_CALL_COUNTS`.

`OBSERVAÇÃO` (inventário 2026-12-20) — a única captura de 700M existente é
`out/v118_groundtruth_700m_20261220.rktrace` (27,0 GB; log 406.419 linhas),
terminada por timeout em `p33_step=647.736.509` sem terminal nem topologia; o
último trecho fica num ciclo de `HOST_FAULT_CONTEXT` em `0x1407D2DCE` /
`0x1429E6C4E` após `ExAllocatePoolWithTag 0x9830`. A tentativa v1.19 de 700M
falhou nos fidelity probes (`crashed=1`, `steps_captured=0`, rktrace só com
cabeçalho de 84 B) e o log `v119_groundtruth_700m_noprobes_*` visto pelo JSON
de comparação (97,8 MB / 618.630 linhas) não está mais em `out/`; não há
topologia v1.19 de 700M. Topologia v1.19 real = 40M
(`out/v119_40m_full_topology`, `out/v119_40m_tail_topology`); as árvores
`out/deep-tree-*` são de logs Deep Search de 2026-12-19.

`FATO` — o `C0000005` da tentativa v1.19 de 700M é o probe de pré-entrada
`image_base+0x2CBE181`: na v1.18 esse RVA é `c3 ret`, na v1.19 é código
ofuscado em `.grfn1` (SIGSEGV em `0x142CBE295`). O probe independe de
single-step e só é pulado com `LWK_SKIP_TARGET_FIDELITY_PROBES=1`; os runs
nativos v1.19 com o probe pulado não dão `C0000005` e param por timeout em
`0x676C6F8`.

## 83. v1.19: divergência, probe seguro e conclusão com pool direct map (2026-12-20)

`FATO` — a primeira diferença de argumento entre v1.18 e v1.19 no ambiente
determinístico é `ExAllocatePoolWithTag(0x6100)` × `(0x6148)` no 2º dispatch;
o #3 é `0x1000` nos dois, o #4 é `0x150` × `0x321E68`, e no #5 a v1.18 vai
para `RtlDuplicateUnicodeString` enquanto a v1.19 executa a tabela `.riot0`
(13 registros, 9 alocações >0xEE0) antes do mesmo fluxo. O alinhamento Deep
Search (`out/deep-tree-compare-118-119`) coincide até v1.18 d468 × v1.19 d469,
com KUSER/lock-array/pool-base/RDTSC iguais e só RSP diferindo em 0x30; a
partir de K3 (`0x150` × `0x321E68`) a v1.19 insere os frames do wrapper VM e
entra no estágio table-driven.

`FATO` — sem `LWK_POOL_DIRECT_MAP=1` no modo nativo híbrido, cada acesso ao
pool vira fault; o estágio da v1.19 decripta 0x6CDCEAC bytes (~114MB) para
pool, e o run de 5min não termina (o stub de `0x676C6F8`, 108.447.480 B,
retorna em ~180s e fica em código guest até o timeout). Com
`LWK_POOL_DIRECT_MAP=1` (knob de `d778c4a`; `/proc/<pid>/maps` confirma
`700000000000-70001c010000 rw-p`), o run nativo sem pins de TSC/kernel
termina em <300s com
`[NATIVE_DRIVER_ENTRY] ... gate_seen=1 gate_error=0 status=0x00000000`,
`driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`,
`STUB_CALL_COUNTS total=32 unique=15`, `D449 reached=NO`, `exit=4` (gate
legado): `out/v119_native_directmap_20261220.log`.

`CORREÇÃO` — `exercise_target_guest_image_cpu()` agora lê o primeiro byte do
alvo `0x2CBE181` via `lwk_address_space_translate_exec` e só executa o probe
se for `0xC3` (`ret`). v1.18 continua `returned=1`
(`out/v118_probe_guard_check_20261220.log`); v1.19 registra
`[TARGET_GUEST_IMAGE_CPU_SKIP] ... first_byte=0x89 expected_ret=0xC3`
(`out/v119_probe_guard_check_20261220.log`) e alcança o DriverEntry.

`VALIDAÇÃO` — repetição nativa sem `LWK_SKIP_TARGET_FIDELITY_PROBES` e sem
pins de TSC/determinismo, só com `LWK_POOL_DIRECT_MAP=1`
(`out/v119_native_directmap_noprobe_flag_20261220.log`): o probe pula
(`first_byte=0x89`), o DriverEntry chega a
`[NATIVE_DRIVER_ENTRY] ... status=0x00000000`,
`driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`,
`STUB_CALL_COUNTS total=32 unique=15`, `exit=4`.

`OBSERVAÇÃO` — com `LWK_SCHEDULE_SYSTEM_THREAD=1`,
`LWK_SCHEDULER_TRACE=1`, `LWK_THREAD_CREATE_TRACE=1` e
`LWK_POST_DRIVER_ROUNDS=64` (`out/v119_threads64_20261220.log`), a v1.19
retorna `status=0` e cria apenas **uma** system thread
(`start_routine=0x14018B4E8`, `context=0x700007016EE0`); o pós-DriverEntry
fica `pending=1 threads=1`, com `ran=1 pending=1` nos 64 rounds. O PE v1.19
tem um único callsite direto de `PsCreateSystemThread` (`.text 0x14017F123`
via `0x14017F0C8`), e o contexto tem 0x20 slots; as 4 threads
(Monitor/LBR/Scan×2) são do fluxo v1.18. Ver
`docs/threads_investigation.md` (seção v1.19).


## 84. v1.19: PFN database genérica, stubs de ambiente e validação IOCTL/Wine (2026-12-21)

`FATO` — o alvo `data/drivers/target_driver_newest.sys` (v1.19 / Vanguard
1.19.4.11, SHA-256 `17c3d7e4ee337864cedfc0766a15603456235dc51b5474889a9a1f575b78db4c`)
passou a completar o `DriverEntry` e o pós-load sem falhas no caminho nativo:
`[NATIVE_DRIVER_ENTRY] entry=0x140705A47C gate_seen=1 gate_error=0
status=0x00000000`, `driver_status=0x00000000`, `crashed=0`,
`STUB_CALL_COUNTS total=664 unique=50`, `D449 reached=NO`, `exit=4`
(gate legado de milestones). Artefato:
`out/v119_cleanh_20261221.log`. Flags:
`GS_VARIANT=windows_minimal LWK_TARGET_DRIVER_PATH=$PWD/data/drivers/target_driver_newest.sys
LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image LWK_NO_SINGLE_STEP=1
LWK_NO_FAULT_ENTRY_LOG=1 LWK_POOL_DIRECT_MAP=1 LWK_SCHEDULE_SYSTEM_THREAD=1
LWK_POST_DRIVER_ROUNDS=1 LWK_POST_DRIVER_DUMP_DEVICE=1
./build-opt/test_target_driver_entry_experimental`.

`CORREÇÃO` (modelos genéricos, sem patch hardcoded por RVA de alvo):
- **PFN database sintética genérica** em `src/nt/page_table.c`: região
  `0xFFFFFA8000000000` registrada no address space; cada frame mapeado recebe
  `_MMPFN` em `pfn_db + pfn*0x30` com `PteAddress` (+0x08) e `PteFrame`
  (+0x28) derivados da página pai/self-map, atualizada em `add_mapping` e
  desmontada em reset/reconfigure. O bloco diagnóstico `LWK_PFN_DB_DIAG`
  (4 entradas hardcoded no harness) foi removido; `test_page_table` ganhou
  `test_pfn_database_entries` (PASS).
- **Stubs ntoskrnl build 28000.3779** (RVAs confirmados pelo PDB
  `out/postdriver_evidence/ntkrnlmp.pdb`, SHA compatível): `MmAllocateIndependentPages`
  0xB3BA10, `MmAllocateIndependentPagesEx` 0xB3BA2C, `MmSetPageProtection`
  0x5121A0, `MmFreeIndependentPages` 0x208EF0;
  `SeRegisterImageVerificationCallback` 0x826110 e
  `SeUnregisterImageVerificationCallback` 0x826190 (validações e alocação de
  handle no address space); `PsAcquireProcessExitSynchronization` 0x957090 e
  `PsReleaseProcessExitSynchronization` 0xA6AB50; `KeSetBasePriorityThread`
  0x3ED5E0 com campos `KTHREAD.BasePriority/Saturation` e
  `EPROCESS.BasePriority` inicializados como no kernel (8/0/8).
  `lwk_address_space_set_permissions` permite o contrato de proteção das
  páginas independentes.
- O caminho de PFN DB resolve a leitura da entrada `_MMPFN` sem forçar status
  nem rota; a regra continua sem pins de RDTSC/determinismo no run funcional.

`VALIDAÇÃO` — `ctest --test-dir build-opt --output-on-failure --timeout 60`:
**41/41 PASS**. Pós-load v1.19 no run nativo: `POST_DRIVER_PHASE_START ...
pending=5 threads=5`, `POST_DRIVER_ROUND index=0 ran=5 pending=5`, device
`\Device\vgk_PLNOHACK`, symlink `\??\vgk`, `MajorFunction[0]=0x14010F9AC`,
`[0x0E]=0x14010DE0C`, `[0x10]=0x140132AB0`
(`out/v119_cleanh_20261221.log`).

IOCTL `0x22C000` no v1.19 via servidor IPC do harness:
`LWK_POST_DRIVER_IPC_SOCKET=... LWK_POST_DRIVER_IPC_MAX_REQUESTS=3
LWK_MODEL_PROCESS_OVERRIDE=vgc.exe LWK_SYNTH_PROCESS_RIOT_HEADER=1` →
OPEN `0x00000000`; IOCTL `dispatch=0 io=0 info=493` bytes
`0EEBB1E6CB17029F3DC0D041F11A1F32789E4FCFB2A35CCFE9AF34CF161D6BC9`
(timestamp do run; header RDTSC+RC4 varia por execução); CLOSE `0xC0000002`
(handler major 2 inexistente no alvo). Evidência:
`out/v119_ipc_probe_20261221.log`, `out/v119_ipc_client_20261221.log`.

Ponta a ponta Wine 11.23 → `lwkdev` → LWK v1.19: prefixo descartável clone
btrfs de `S00`, `lwkdev.sys` builtin via `WINEDLLPATH`, serviço `lwkdev`
RUNNING, cliente `lwkdev_client.exe \\.\vgk 0x22C000 AAAAAAAA 493`:
`CreateFileA ok handle=0x3C`, `DeviceIoControl ok=1 err=0 bytes=493`,
bytes `0EEBB1E6CB17029F3DC0D041F11A1F32789E4FCFB2A35CCFE9AF34CF161D6BC9`
idênticos aos do harness; `driver_status=0`, `crashed=0`, `served=3`.
Evidência: `out/v119_wine_bridge_20261221.log`,
`out/v119_wine_client_20261221.log`. O prefixo descartável e o socket foram
removidos após o teste; `S04`/`lwk-riot` permanecem intactos. Nota
operacional: o container `lwk-wine-noble` acumulava zumbis de testes antigos
(1731 zumbis, `docker` pids.max=2048) e foi reiniciado para liberar PIDs antes
da validação; sem isso os forks Wine falham com `Cannot fork`/`Not enough
memory`.

`LIMITAÇÃO` — o `vgc.exe` real sob Wine continua preso no erro 206 (0xCE) do
serviço Vanguard; os bytes deste fecho validam o device/IOCTL modelado e a
ponte Wine↔LWK, não o handshake usermode completo do Vanguard. Os ZIPs
devirtualizados em `out/be_careful/` foram apenas inspecionados estaticamente
(leitura), sem execução de binários.

## v1.19: bit 24 — cadeia da thread 3 e desofuscacao (2026-12-21)

`FATO` — probes nativos (`out/v119_probe_caller.log`) em sequencia:
`0x1405BD9F7` (`rax=0x1D72DD58`, `rcx=0x1401BCB90`, `rdi=0x140009A94`,
`r14=3`) -> `0x1402784F1` -> `0x14187DD54` (`rax=0x14187DD54`,
`rsp=0x6000015FFAE8`, `[rsp+0x220]=0x1405BD9FC`). A thread e a index 3
(`start=0x140009A94`, `context=0x1401BCB90`).

`FATO` — desofuscacao da entrada: `0x140009A94` -> `0x140231D8D` ->
`0x140231E1B` (C: `tail_ret = sub_1405BD98E(in_rbx)`) -> `0x1405BD98E`
(`rbx=rcx; jmp 0x1405BD9F7`) -> `0x1405BD9F7: call 0x14054E24B` ->
`0x14054E24C: push rax; lea rax,[rip+0x2140B609];
lea rax,[rax-0x216E136D]; jmp rax` -> alvo estatico `0x1402784F1`
(VM entry `.grfn1`: `pushfq; lea rsp,[rsp-0x210]`). O probe completo
`out/v119_probe_chain3.log` confirma em sequencia `0x1405BD9F7 ->
0x1402784F1 -> 0x14187DD54 -> 0x142E0096E -> 0x142DD9111 -> 0x142DD9241`;
`0x14187DC80` nao foi atingido (`out/v119_probe_chain2.log`), logo nao e o
predecessor; `0x1405BD9FC` e o retorno empilhado (`jmp rax`), nao observado
em execucao. O bloco
`0x14187DD54` reproduz o inicio do C devirtualizado Tier2 de
`sub_1405BD98E` (`g_dword_1401E1CC4/C8=0xa8dd9a92`, `r13=0`, `r15=1`,
`frame+0x90=1` em `0x14187E1FF`); `auto_provenance` prova `frame+0x180`
(propagado de `frame+0x90`) com root `CONST 0x1` (`out/auto/e1368_180/`).
O C parcial (`status=partial`) mostra bits
5/19/20 de E1368 (`0x20`/`0x80000`/`0x100000`), mas nao representa o ramo
`a1 != 0` da thread 3 ate o bit 24; o bit 24 continua no bloco nativo
`0x142DD9111`/`0x142DD9241` (`bts ... 0x18`), selecionado por
`0x142E0096E` com `x=frame+0xE0=1` (`x%10 != 0`).

`FATO` - origem de `frame+0xE0=1` fechada:
`frame+0x90` (const 1) -> `frame+0x180` (`0x141860821`, root `CONST 0x1`)
-> `frame+0x120` (probe `0x1418560A9`, `r8=0x180`; store `0x141856193`)
-> `frame+0x140` (probe `0x141846DD0`, `rsi=0x120`; store `0x141846F0E`)
-> `frame+0x150` (`0x141826D05..0x14182704A`) -> `frame+0xE0`
(probe `0x144AA5264`, `r11=0x150`; store `0x144AA5467`) -> seletor
`0x142E0096E` (`x=1`) -> bit 24. Em `0x142DD9241` o token ativo era
`g_dword_1401E1CC4=0xCFF84CC6` e `E1368=0x8` antes do `bts`; o caminho
executou checks anti-debug/anti-VM (`KdChangeOption`, `KUSER+0x2D4`,
`rdmsr 0`/`0x4B564D00`, `KeQueryPerformanceCounter`, porta `0x455`). O C
parcial sugere que o check de `msr 0x0` (`sub_14000278C` ->
`0x1405B34BB`/`0x1405B35DA`) e a proxima prova causal. O v1.18 tem 4
threads (index 3 = Scan `0x140005D04`, sem `0x140009A94`) e `0x1401E1368`
em `.grfn1`; a cadeia acima e v1.19.

`OBSERVACAO` — Deep Search agora filtra stubs host-bound
(`df_is_host_bound_stub`) e o run `out/deep119d_postdriver.log` mostra o
frame `sid=96 callsite=0x142DD923D entry=0x140244F8B return=0x142DD9241`
(`0x140244F8B` = `push rbx; popfq; ret`); 122 nos, status 0, 198.996
passos stepados, ainda `INCOMPLETE` por `nonreturned_frames`/`elided_subtrees`.

`FATO` (2026-12-21) — o consumidor do estado do driver no `vgc` esta no IOCTL
`0x22C00C`: limpar somente bit 24 (`LWK_TEST_CLEAR_E1368_MASK=0x01000000`)
deixa `vgc` `RUNNING` (`out/v119_clear24_ipc.log`, log
`vgc_2026-12-21_16-45-47.log` decriptado em
`/tmp/opencode/vgc_clear24_dec.log`, com `58: 0` e sem `128: 0x1000000`).
Dump completo dos IOCTLs (`LWK_DUMP_IOCTL_HEX=1`, `out/hex_normal.log` vs
`out/hex_clear24.log`): `0x22C000` (493 B), `0x22C028` (16 B) e `0x22C034`
(8 B) diferem somente nos bytes de timestamp/RDTSC (6 bytes baixos); o
`0x22C00C` (12 B) difere tambem nos ultimos 4 bytes: `3D C0 D0 40`
(little-endian `0x40D0C03D`) com `E1368=0x01000000` vs `3D C0 D0 41`
(`0x41D0C03D`) com `E1368=0`; a diferenca e exatamente `0x01000000` (bit 24).
Forcar o ultimo byte para `0x41` no run normal (`LWK_OVERRIDE_22C00C_LAST=0x41`,
mantendo `E1368=0x01000000`) manteve `vgc` `STATE 4 RUNNING`
(`out/hex_ov41_normal.log`, `[TEST_OVERRIDE_22C00C_LAST] before=0x40
after=0x41`); e forcar `0x40` com bit 24 limpo
(`out/hex_ov40_clear24.log`, `before=0x41 after=0x40`) voltou a
`STOPPED/128`. O `vgc` le o bit 24 do estado retornado em `0x22C00C` e o
trata como fatal/erro; nao se sabe ainda se o bit 24 e erro real ou se o
worker/caminho de inicializacao deveria te-lo limpado antes.

`FATO` (2026-12-21) — testes causais de ambiente nao mudaram o bit 24:
`KdDebuggerEnabled=1`, `KdDebuggerNotPresent=0`, combo, `CPUID_STRIP_HV=0`,
`MSR_P5_MC_ADDR_VALUE=0`, `PORT455_VALUE=0`, `CR4=0x1406F0/0x1506F0`,
`DR7=0x400`, `QPC=0` e `QPC=0x100000000` mantiveram
`E1368=0x01000000` (`out/causal_kd_enabled.log`,
`out/causal_cpuid_hv0.log`, `out/causal_msr0_ok.log`,
`out/causal3_port455_zero.log`, `out/causal3_cr4_smep.log`,
`out/causal3_dr7_400.log`, `out/causal3_qpc_1e8.log`).
`LWK_KDCHANGE_STATUS=0` e `LWK_MSR_KVM_WALL_CLOCK_VALUE=0` quebram o
`DriverEntry` com `0xC0000022` (`out/causal_kdchange0.log`,
`out/causal_kvmclock_ok.log`). `LWK_POST_DRIVER_ROUNDS=4` e `8` tambem
mantiveram `E1368=0x01000000` (`out/rounds4.log`, `out/rounds8.log`), logo
o bit 24 nao e apenas inicio transitorio de poucos rounds.

`OBSERVACAO` — VGC devirt: `0x22C00C` e wrapper `sub_5651A8E4C`, chamado em
`grfn_sub_564F3452F` (`vgc_devirt_only.c:157418`); esse caminho chama
`0x22C014` via `sub_564EE48EB` e le campos PEB/TEB em `sub_5655C4E17`.
`0x22C000` (493 B) e `sub_5655B050A`/`grfn_sub_565140D02`;
`0x22C004`/`0x22C02C`/`0x22C030` sao `sub_564E37CFD`/`sub_564F2F616`/
`sub_565152411`. O proximo passo e achar a condicao de alto nivel que
seta bit 24 na thread index 3 (bloco VM `0x142DD9111`/`0x142DD9241`; C
reconstruido nao tem `|= 0x1000000`) e comparar com um log real de Windows
quando disponivel.

## v1.19: stack Wine + LWK + Vanguard operacional (workaround temporário do bit 24)

`FATO` (2026-12-21) — com o bit 24 limpo no host
(`LWK_TEST_CLEAR_E1368_MASK=0x01000000`), o `vgc.exe` real no Wine chega a
`STATE 4 RUNNING` e `SERVICE_EXIT_CODE 0`. O fluxo de IOCTLs no handler real
do `vgk.sys` no LWK é `0x22C000` (493 B), `0x22C028` (16 B), `0x22C00C` (12 B,
últimos 4 bytes `0x41D0C03D`) e `0x22C034` (8 B). Evidência de prefixo limpo
clonado do `S04`: `out/v119_clean2_client.log`, `out/v119_clean2_harness.log`.
O token proxy mínimo (só `GetTokenInformation` para `S-1-5-18`, sem `sleep`)
também deixou o `vgc` `RUNNING` em `out/v119_clean3_client.log`.

`FATO` (2026-12-21) — comparação boot vs manual no mesmo fluxo:
`sc start vgc` manual chega a `STATE 4 RUNNING`; com `vgc Start=2` e o boot do
Wine (`wine cmd /c ver` sem `sc start vgc`) o `vgc` também sobe sozinho e faz
os IOCTLs (`out/v119_boot_client.log`, `out/v119_boot_harness.log`). Logo, com
o workaround do bit 24, o `vgc` não está rejeitando o start fora do boot; os
timeouts de `sc query` logo após o boot são do `services.exe` ocupado.

`OBSERVAÇÃO` — infraestrutura operacional adicionada em
`lwk-tools/lwkdev/` (`lwk-vgk-host.sh`, `lwk-vanguard.sh`,
`lwk-vanguard.service`) e `lwk-tools/wine_bridge/advapi32_proxy.c` +
`advapi32.def`; `lwk-wine-env.sh`/`lwk-env-start`/`lwk-wine` agora exportam
`WINEDLLPATH`, `WINEDLLOVERRIDES` e variáveis `LWK_*` do bridge. O prefixo
mantém o `vgk.sys` original e usa o alias builtin `vgk.sys=b` para carregar o
`lwkdev` genérico no serviço `vgk`. Tutorial atualizado em
`docs/valorant_linux_install.md`.

`FATO` (2026-12-21) — fecho de engenharia do stack temporário:
`lwk-vanguard.service` habilitado e validado em dois ciclos frios (container
removido/re criado pelo `lwk-env-start` e `systemctl stop/start`), com `vgk` e
`vgc` em `RUNNING` (`out/v119_systemd_retry.log`). `install.sh` executou o
fluxo completo com `install_rc=0` (`out/v119_install_sh.log`). O Riot Client
real abriu a UI em `:99`, reconheceu Vanguard 1.19.4.11 com dependency status
0 e restartRequired=false (`out/v119_riot_test.log`, `out/v119_riot_ui.png`);
o patchline `league_of_legends.live` ficou `NeedsRepair`/`launchable: 0` por
`DependencyResourceMissing`, sem relacao com o serviço Vanguard. O tutorial
`docs/valorant_linux_install.md` foi reescrito separando uso rápido (1 linha),
instalação from-scratch comentada, troubleshooting e explicação técnica.

## Atualização 2026-12-22: `0x22C1B8` validado após fix de `rep movsb`

`FATO` — o `rep movsb` do handler `0x22C1B8` copiava `K[0]` repetido porque
`restore_redirected_guest_registers()` no harness restaurava `RSI`/`RDI` sem
o delta das string instructions. Corrigido em
`tests/test_target_driver_entry_experimental.c`, o replay do payload original
no host principal vivo (fixed binary) retorna `STATUS_SUCCESS`/`info=8`,
output `466E16FD26A1039F`, e grava
`[i] [100001B4]: 30 ; 3 ; 0x1` + `[!] [B00001B3]: 17` — os campos que faltavam
e que a referência 1.19.4-11 mostra (`docs/vgc_log_fields.md` §5.6,
`out/v119_c1b8_live_replay_success_20261222.log`,
`out/v119_vgk_mainhost_post_22c1b8_success_20261222.txt`). O disparo real
coincidiu com o launch de produto do Riot Client (~9 s após
`product-launcher: Launch starting`), provável product spawner/`vgrl.dll`
(`HIPÓTESE` de processo; correlação observada). Reiniciar o `vgc` depois do
sucesso manteve o log em 9 registros parando em `90`; a fase pós-`90` do
`vgc` e a sequência `vgk` que inclui `E0000055` seguem lacunas separadas.

## Atualização 2026-12-22: modelo de disco por `/sys/block` promovido a default

`FATO` — o modelo de disco do LWK agora deriva do Linux (`/sys/block`):
neste host só há `sda` (`QEMU HARDDISK`, `2.5+`, `drive-scsi0`, bus SCSI
`0x01`, 838860800 setores), então só `PhysicalDrive0` é registrado e os
IOCTLs respondem de acordo com o barramento do host (ATA pass-through em
disco SCSI → `STATUS_INVALID_PARAMETER 0xC000000D`; storage property com o
descritor de 76 bytes do host). Sem nenhum toggle de força, o run
`/tmp/opencode/hostdisk_default1.console` reproduziu a sequência exata da
família `E` da referência `09-02-23` (`194/54/55/57/5A/195` com contagens
`1/1/8/4/5/8`) e manteve `driver_status=0x00000000`, `pending=5 threads=5`,
`crashed=0`; `B0000002` continua ausente e não pertence ao caminho de
disco. Os toggles de força/override foram removidos
(`docs/vgc_log_fields.md §5.8`, `out/v119_hostdisk_default_20261222.txt`).

## Atualização 2026-12-22: runtime normalizado, Lutris público e archive 0.2.0

`FATO` — o runtime default entrou em `build-opt/lwk-runtime` sem flags
obrigatórias: `./build-opt/lwk-runtime <driver.sys> [--ipc-socket PATH]`
(native por default, híbrido, imagem ntoskrnl em cache/download, profile
`windows_minimal`, processo modelo `vgc.exe`, backing de imagem e pool
direct-map; single-step é opt-in via `LWK_SINGLE_STEP=1`/`LWK_TRACE_FROM_ENTRY=1`,
`LWK_NO_SINGLE_STEP=1` legado continua aceito). O run default sem env foi
registrado em `/tmp/opencode/lwk_runtime_default_run2.log`:
`driver_status=0x00000000`, `pending=5 threads=5`, `crashed=0`,
`STUB_CALL_COUNTS total=803 unique=53`, `HOST_LEAK_AUDIT leaks=0`.

`FATO` — fluxo público Lutris 0.2.0 publicado em
`https://lwk.regios.com.br/lwk/valorant-linux.yml` (engine em
`https://lwk.regios.com.br/lwk/lwk-engine-0.2.0-x86_64.tar.xz`), tutorial em
`docs/valorant_linux_install.md` e
`https://lwk.regios.com.br/docs/valorant_linux_install`. O YAML executa
`prepare`, `install-riot`, `post-install` e `health`; o Launch roda `play`.
Na primeira execução o Lutris pede autorização uma vez para
`cap_perfmon+ep` no runtime extraído (CAP_PERFMON via `pkexec`), necessário
para os breakpoints de CPU; o `vgc` oficial é iniciado sob demanda depois de
`vgk` RUNNING, com até 6 tentativas nesta máquina sem GPU.

`FATO` — teste Lutris headless (`test_lutris_valorant.sh`, Xvfb :98, usuário
não-root `debugger`, `perf_event_paranoid=4`, prefixo S04 com Client/Vanguard
oficiais, HOME descartável com cache de ntoskrnl copiado) terminou com
`RESULT ok=1`: `Health` imprimiu `Driver vgk.sys rodou no LWK (IPC ativo)`,
`Ponte LWK <-> Wine respondendo (IOCTL 0x22C000)` e
`Serviços vgk e vgc RUNNING`; `Launch` abriu `RiotClientServices.exe` (UI em
`/tmp/opencode/lutris-valorant-shots/06_riot_client.png`; na UI o Riot Client
mostrou indisponibilidade do servidor de atualização / Cloudflare 403 no
ambiente). Login e partida seguem `NOT_CHECKED`. A página pública passou em
`lint.mjs` (`0 FAIL, 0 WARN`) e `inspect.mjs` (`0 FAIL`, 3 warnings de
estilo). SHA-256 final do archive: `2e47a13da24575397ae6ac73830795da0e261d283f482377676960976f1b6632`.

`FATO` — o teste de `install-riot` em prefixo vazio
(`/tmp/opencode/lwk-clean-install/game/prefix`) encontrou e corrigiu um bug
no launcher: `installer=$(fetch_installer)` capturava também as mensagens de
`say` no stdout, então o `wine` tentava abrir um caminho multi-linha e saía
53. O fix redireciona os `say` do `fetch_installer` para stderr. Após o fix,
o setup oficial de 73 MB foi baixado e executado; o instalador parou na
janela “Servidor de atualização indisponível” porque os endpoints da Riot
(`sgp.pvp.net`) respondem Cloudflare 403 para este IP do laboratório
(`/tmp/opencode/lwk-clean-install/game/logs/riot-install.log`). A instalação
oficial em prefixo vazio ficou bloqueada por essa rede externa, não pelo
script; `stage-test` continua passando.

`DECISÃO` — o bit 24 foi retirado do escopo desta entrega a pedido do
usuário (timebox de 30 min). O workaround interno
`LWK_BIT24_CLEAR_MASK=0x01000000` (opt-out `0`) permanece. A tentativa
estática sem RKTRACE está em `out/v119_bit24_static/` e mostrou a fronteira
`JMP_UNRESOLVED` em `0x1466A361C`; o ZIP de devirt em `out/be_careful/`
contém o C v1.19, mas sem a escrita do bit 24.

## Atualização 2026-12-22: teste limpo com WARP netns e limpeza do repo

`FATO` — com o `ip netns exec lwk-wine` (WARP nativo do laboratório, fora do
tutorial público), o 403 da Cloudflare para o IP direto desapareceu e o
instalador oficial da Riot instalou o Riot Client 144.0.0 em prefixo vazio
(`/tmp/opencode/lwk-clean-install/game/prefix`). O pacote completo do fluxo
Lutris (Health/Launch) foi validado no prefixo S04; a imagem pública da tela
de login do Riot Client (`riot-client.png`) foi gerada no teste WARP e
publicada, sem mencionar o workaround no tutorial.

`OBSERVAÇÃO` — o `LeagueofLegendsInstaller_live.br.exe` com
`--headless --install-flow --skip-to-install` instala somente o Riot Client;
`--product-install-patchline=live` não dispara a instalação de League/Vanguard
sem login/interação na UI do Riot Client. Logo o `install-riot` em prefixo
vazio ainda falha na verificação de Vanguard; o fluxo ponta a ponta validado
usa o prefixo S04. O instalador oficial via UI foi testado até a tela de
seleção — o botão Instalar foi clicado — e o Riot Client abriu a tela de login
sob WARP.

`FATO` — o repositório foi limpo: `lwk-tools` commitado (`e977003`), runtime
normalizado commitado (`b405bfa`) e as remoções staged de docs internos +
`proxy.md` + ponteiro do submódulo entram no commit de limpeza do repo.

## Fechamento E2E 2026-12-22 (engine 0.2.1/Vanguard CDN)

`FATO` — engine 0.2.1 (`sha256 786c0e2f...`, 385 MB) inclui Wine i386
(syswow64 863 arquivos no prefixo limpo) e o `install-riot` instala o Riot
Client oficial + setup oficial do Vanguard baixado da CDN da Riot; setup do
Vanguard retornou rc=0 (`vgc.exe` 190M, `vgk.sys` 144M). Scripts E2E
adicionados em `lwk-tools/lwkdev/lutris/e2e-test.sh` e
`e2e-lutris-gui.sh`. `e2e-test.sh --with-play` passou (`E2E_SCRIPT_RC=0`,
logs `/tmp/opencode/e2e-run1/e2e-logs/e2e.log`) incluindo Health e
`vgc.exe`/`RiotClientServices.exe` no play. `e2e-lutris-gui.sh` passou
(`GUI_E2E_RC=0`; Health 488s, Launch/RiotClient 91s, vgc RUNNING; imagens
`750x516` em `/tmp/opencode/e2e-lutris-shots/`, docs/site atualizados com
engine 0.2.1). Limitações mantidas: bit 24 no workaround interno, login e
partida online NOT_CHECKED.

## Atualização 2026-12-23: Unicorn e runtime sem `fs_x86_64`

`FATO` — o backend Unicorn opt-in (`build-unicorn/lwk-runtime`,
`LWK_CPU_BACKEND=unicorn`, `-DLWK_WITH_UNICORN=ON`) alcançou
`driver_status=0x00000000 (unicorn)` com `fs_x86_64` mascarado por tmpfs:
`uc-eng-final-only-ci-cng.log` (`target_driver.sys` sha256 `04a449c0…`,
imports=5294, unmapped=19, crashed=0), `uc-eng-final-all-wine.log`
(imports=5294) e `uc-case-final2-ntdll.log` (imports=5287, crashed=0).
Referência completa com fs: `uc-allimports-new.log` (status 0, imports=5454).

`FATO` — a dependência de arquivos proprietários de `fs_x86_64` foi
substituída por shims PE open-source gerados por
`lwk-tools/lwkdev/lutris/gen_support_modules.py` em
`share/lwk/system32`: `ci.dll` (10 exports) e `cng.sys` (9 exports BCrypt).
O runtime resolve o root pelo `/proc/self/exe` e prefere
`share/lwk/system32` sobre `lib/wine/x86_64-windows`.  O `cng.sys` do Wine
exporta BCrypt por **forwarders** (EAT apontando para `.edata`), que o alvo
rejeita com `STATUS_PROCEDURE_NOT_FOUND (0xC000007A)`; os shims têm EAT
apontando para `.text` executável e tabelas de export ordenadas.

`FATO` — mutação no `target_driver.sys`: remover `ci.dll` faz fault em
`rip=0x14007CDDE` lendo `0xFFFFF80020000000`; remover `cng.sys` faz fault no
mesmo RIP lendo `0xFFFFF80021000000` (`STATUS_ACCESS_VIOLATION`); o par de
shims gerados sem nenhum outro módulo de suporte já atinge status 0.

`FATO` — Vanguard real (`data/drivers/target_driver_newest.sys`, sha256
`17c3d7e4…`, 149,955,840 bytes, nativo, `fs_x86_64` mascarado): o conjunto
mínimo é `ci.dll` + `cng.sys` gerados + `ntdll.dll` do Wine registrado como
`\SystemRoot\System32\ntdll.dll`.  `vgk-final-min.log` (runtime final
`build-opt/lwk-runtime` sha256 `52916b32…`, apenas esses 3 arquivos no engine
root) atingiu `[NATIVE_DRIVER_ENTRY] ... status=0x00000000` e
`[POST_DRIVER_IPC_LISTEN] ...` (`ipc=true`, 185.97s).  Mutação: apenas
`ntdll.dll` (`vgk-A-ntdll.log`) passou (status 0, ipc=true, 221.52s);
apenas `win32k.sys` (`vgk-B-win32k.log`) falhou; `ntdll.dll` + `win32k.sys`
(`vgk-C-files.log`, 224.06s) e todos os arquivos Wine disponíveis
(`vgk-wine.log`, status 0, ipc=true, 172.5s) passaram.  Assim
`fltmgr`, `ndis`, `tbs`, `tdi`, `win32k`, `hal`, `kd` e `wdfldr` não são
declarados pelo runtime final.

`FATO` — corrigido `MmFreeIndependentPages` (`src/nt/ntoskrnl_stubs.c`) para
liberar via `lwk_guest_kernel_free` (arena guest); o `free()` direto causava
`free(): invalid pointer` no caminho de erro quando o `ntdll.dll` faltava.

`FATO` — testes `lwk-tools/tests/test_lutris_installer.py`: 15 passed
(inclui o gerador determinístico de shims, sem forwarders).

`FATO` — engine 0.2.3 reconstruído e publicado: archive
`lwk-engine-0.2.3-x86_64.tar.xz` / alias `lwk-engine-x86_64.tar.xz`
`sha256 b48a3d55dee09ab32ba9baa8dd5bb2c650ef7ac1c2e1bd1865dc81310000b4aa`
(403,442,596 bytes) em `/var/www/lwk/lwk/`, na raiz local e no GitHub Release
`v0.2.3` (latest) com `lwk-engine-x86_64.tar.xz{,.sha256}`; runtime no archive
`sha256 52916b32…`, shims `ci.dll 9e536093…` / `cng.sys 620f3ecb…`.
Gist atualizado com `lwk-valorant` sha256 `093c1d66…`; `lwk-tools` commit
`24b3cf8`; main público `d1f4c0f` (runtime + exemplos + ponteiro do
submódulo).

## Atualização v1.19 / backend Unicorn (2026-12-23)

`FATO` — com `LWK_CPU_BACKEND=unicorn`, `target_driver_newest.sys` (Vanguard
v1.19, sha256 `17c3d7e4…`, `fs_x86_64` mascarado por tmpfs, engine com apenas
`ci.dll`/`cng.sys` gerados + `ntdll.dll`) passou a terminar em
`driver_status=0x00000000 (unicorn)`, `crashed=0`, `imports=6020`,
`unmapped=22`, 11 `[CPUID_EMU]` e 3 `[QSORT]`
(`/tmp/opencode/uc-final-valid.log`, 104 s).  A sequência de 6030 eventos de
API (incluindo callbacks nativos aninhados e reordenando o log pós-chamada do
`[UNICORN_IMPORT]`) alinha 1:1 com a referência nativa
`/tmp/opencode/vgk-final-min.log` até o gate de retorno.  É o retorno de
`DriverEntry` (gate `0x670000000000`), não validação pós-load/threads.

Causa do `0xC0000365` anterior: `uc_map_regions` pré-mapeava os 512 MB
inteiros do arena de objetos do kernel (`lwk_guest_kernel_arena_info`) no
Unicorn.  Quando `lwk_section_map_view` alocava um VA no arena e o
re-registrava com o backing do arquivo (`rec->data + offset`), o Unicorn
continuava com o mapeamento antigo do arena (páginas zeradas).  O guest lia
zeros do view, não executava o parse/`qsort` de 265 entradas e chamava
`MmUnmapViewInSystemSpace` cedo, terminando em `0xC0000365`.  Correção em
`src/tools/lwk_runtime.c`: mapear apenas as regiões registradas/lazy pelo
`host_base` atual, sem pré-mapear o arena inteiro.  Com isso o log mostra
`[MM_MAP_VIEW]` → `[QSORT] base=0x7000078ede80 count=265 width=16` →
`[MM_UNMAP_VIEW]`.

Segundo gargalo: após o import 5579 (`ExFreePoolWithTag`), o passe `.grfn1`
pós-retorno executava computação pura/ARX-sponge longa que o TCG levava >200 s
sem chegar ao próximo import.  Foi adicionada continuação híbrida no
fast-loop nativo: quando o gatilho `0x14020A186` (retorno do stub
`ExFreePoolWithTag`, validado pelos bytes do site v1.19) dispara, o bloco roda
nativo e a cada fault de acesso a KUSER/ntoskrnl/import o Unicorn executa só a
instrução de fronteira (com os hooks de modelo) e volta ao nativo até a
próxima chamada importada.  Gatilhos padrão habilitados no fast mode,
desligáveis com `LWK_UC_NATIVE_FAST=0`; endereços sobrescrevíveis por
`LWK_UC_NATIVE_FAST_RIP`/`LWK_UC_NATIVE_FAST_CONT_RIP`.

`FATO` — sem regressão no alvo antigo: `target_driver.sys` com o mesmo build
e os gatilhos v1.19 desativados pelos bytes do site terminou em
`driver_status=0x00000000 (unicorn)`, `crashed=0`, `imports=5540`, 44 s
(`/tmp/opencode/uc-old-target-check.log`).  `build-unicorn` e `build-opt`
reconstruídos.

## Refatoração modular do `lwk_runtime.c` (2026-12-23)

Baseline preservado em `a0a037f` / tag `pre-runtime-refactor-20261223`.
Extraídos do arquivo principal (sem tocar nos itens incertos do ponto 4 do
inventário):

- `src/runtime/engine_files.c` + `include/runtime/engine_files.h`: resolução de
  arquivos/shim do engine, leitura de arquivo host e registro de imagem;
- `src/runtime/target_profile.c` + `include/runtime/target_profile.h`: perfil de
  RVAs do alvo (+ remoção dos campos/funções SGM);
- `src/tools/unicorn_backend.c` + `include/runtime/unicorn_backend.h`: backend
  Unicorn completo;
- `src/tools/lwk_post_driver.c`: fase pós-`DriverEntry` e probes/IPC;
- `src/tools/lwk_runtime_internal.h`: ponte interna mínima do executável;
- `win32_veh_handler` movido para `src/nt/platform/platform_win32.c`.

Removidos gates legados de investigação: `[ENV_MILESTONE]`,
`print_continuation_contract`/`LWK_REQUIRE_CONTINUATION_CONTRACT` e toda a
mutação SGM (`LWK_MUT_SGM*`, breakpoint SGM1).  `env_snapshot_write` foi
mantido: é o produtor documentado do `LWK_ENV_SNAPSHOT` usado por
`lwk-tools/env_contract_audit.py` e `lwk-tools/ke_phase_snapshot.py`.
`audit_guest_stack_host_leaks` também foi mantido: emite
`[HOST_LEAK_AUDIT_STACK]`, sinal de saúde documentado em
`docs/lwk_ke_alignment.md`.

O backend Unicorn agora retorna ao harness comum após o gate de `DriverEntry`,
em vez de `_exit`: a fase pós-driver roda também no modo Unicorn.  Validação
`/tmp/opencode/uc-refactor-valid.log` (101 s, `LWK_CPU_BACKEND=unicorn`,
`fs_x86_64` mascarado): `driver_status=0x00000000 (unicorn)`, `crashed=0`,
`imports=6020`, 11 `[CPUID_EMU]`, 3 `[QSORT]`,
`[POST_DRIVER_PHASE_START] pending=5 threads=5`,
`[POST_DRIVER_ROUND] ran=5`, `[POST_DRIVER_PHASE_END] ran_total=5`,
`driver_status=0x00000000 (STATUS_SUCCESS)` e `rc=0`.
`[SSE_MEMORY_EMULATIONS] count=0` no run Unicorn; os bytes de v1.19 em
`0x8E435/0x9F800/0x9F961` também não são os loops antigos do alvo v1.18.
`build-unicorn` e `build-opt` reconstruídos; 5 testes CTest selecionados PASS.

## Refatoração adicional (2026-12-23, continuação)

- `lwk_runtime.c`: 20.657 → **13.857 linhas**. Saíram também:
  `lwk_deep_search.c`, `lwk_target_probes.c`, `lwk_mutations.c`,
  `runtime/env_snapshot.c`, `runtime/guest_leak_audit.c`.
- Criado `src/runtime/support_modules.c` + `include/runtime/support_modules.h`:
  tabela declarativa (`ci.dll`, `cng.sys`, `ntdll.dll`, `ntoskrnl.exe`),
  resolução dinâmica enviando variável explícita → system32/fs_system32 →
  engine `share/lwk/system32` → Wheel/Wine embutido → cache para ntoskrnl;
  sem caminhos fixos de máquina. `file_stubs.c` consulta o registry sob
  demanda no `fs_common_open`; `ci/cng` são carregados e registrados no boot,
  `ntdll`/`ntoskrnl` só quando o guest abre; missing é logado
  (`[SUPPORT_MODULE_MISSING]`) e fica ausente.
- Removido o fast-path `emulate_bulk_sse_loop` (+ `fast_bulk_sse_enabled`,
  `fault_set_dec_zero_flags` e chamada no handler de fault).
- Validação Unicorn pós-refatoração (`/tmp/opencode/uc-final-refactor2.log`,
  `fs_x86_64` mascarado): `rc=0`, `driver_status=0x00000000 (unicorn)` e
  `(STATUS_SUCCESS)`, `crashed=0`, `imports=6020`, 11 `[CPUID_EMU]`, 3
  `[QSORT]`, `POST_DRIVER_ROUND ran=5`, 5 threads listadas,
  `SSE_MEMORY_EMULATIONS count=0`. `build-unicorn`/`build-opt` e 5 CTest PASS.

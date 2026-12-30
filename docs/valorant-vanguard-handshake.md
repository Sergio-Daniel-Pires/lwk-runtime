Deu certo agora — o REA está com o Ghidra 12.2 ativo. O que aconteceu:
- O jogo completo estourou o timeout de 330s no Ghidra (238 MB, .text de ~160 MB, 357k funções). Não foi falha de instalação nem OOM confirmado; só é grande demais para a análise automática completa nesse prazo.
- Mas consegui usar o REA do jeito certo: recortei só a função do bootstrap e abri como raw-binary no Ghidra pelo REA. A decompilação saiu instantaneamente.
O bootstrap que procurávamos está em:
- VA 0x140956BE10 (RVA/file offset 0x956BE10)
- tamanho 0xB17 (2839 bytes), até 0x140956C927
- Achei porque a string UTF-16 do pipe em 0xA392190 tem uma única referência LEA em 0x140956C00B; os limites da função vieram do .pdata.
O que o pseudocódigo mostra nessa função:
1. Confere/inicia o serviço vgc via APIs de serviço:
- OpenSCManagerW
- OpenServiceW(..., 0x14) (query + start)
- QueryServiceStatus em loop
- StartServiceW quando parado
- Sleep(100) entre tentativas
2. Depois entra num loop de 100 tentativas chamando:
- CreateFileW(L"\\\\.\\pipe\\933823D3-C77B-4BAE-89D7-A92B567236BC", 0xC0000000, 0, 0, OPEN_EXISTING, 0, 0)
- em falha registra GetLastError, espera/backoff e repete; se estourar as 100, retorna erro (-75/0xffffffb5 no caminho visto).
3. Quando o pipe abre:
- marca o byte +0x9 do contexto como ativo
- cria um objeto e chama CreateThread para a rotina em 0x140956A320
- monta a mensagem inicial com *(u32*) = 0x64 e escreve no pipe; o restante da função segue com a lógica de envio/recebimento.
Também testei o stub.dll no Ghidra pelo REA (ele analisa rápido): só exporta packman em 0x18036B660, tem .stub0/.stub1, e não tem strings de Vanguard/pipe — é o packman/carregador do jogo, não o bootstrap do Vanguard.
Próximo passo natural: usar esse mesmo recorte/decompilação para mapear os dois WriteFile do jogo (o frame de 103 bytes e o segundo de 1330 bytes) e o ponto exato em que ele espera resposta do vgc. Quer que eu siga por essa função?

Dá para tentar chamar direto, sim — e agora sabemos exatamente o que essa chamada exige e onde estão os pontos de bloqueio.
O que mapeamos na função de bootstrap (0x140956BE10):
- A função pública/estática que a chama é 0x140956BDA0.
- Ela pega um lock global em 0x140D674EC8, lê o singleton do VanguardManager em 0x140D674EF0 e, se ele for nulo, retorna -69 (0xFFFFFFBB).
- Depois chama:
- rcx = singleton (this)
- rdx = ponteiro para um std::string com a lista de endpoints
- r8 = int* de saída do status
- O bootstrap 0x140956BE10:
- chama 0x140956BCE0 para resetar/limpar o estado (this+9 e o lock/objeto em this+0x30);
- inicia/consulta o serviço vgc via SCM;
- tenta abrir \\.\pipe\933823D3-... até 100 vezes;
- cria a thread em 0x140956A320 → 0x1409570520 (que cria os workers 0x140956B9C0/0x140956DD40 e depois entra no leitor 0x140956F940);
- primeiro WriteFile: em 0x140956C730, via helper 0x14095735C0, envia o frame 0x64 de 103 bytes;
- segundo WriteFile: na função 0x140956E6B0, em 0x140956F429, monta e envia o frame 0x65 — o trace de 1330 bytes;
- o leitor 0x140956F940 usa:
- PeekNamedPipe pelo slot 0x14A1015A8
- ReadFile pelo slot 0x14A101608
- faz até 100 tentativas; quando o frame lido tem tipo 0x02, marca this+9 = 0 e chama o tratamento de desconexão 0x140956E130.
- O helper de escrita 0x14095735C0 chama WriteFile pelo slot 0x14A101610. Se WriteFile falha com GetLastError() == 232 (ERROR_NO_DATA) ou 233 (ERROR_PIPE_NOT_CONNECTED), ele retorna 0xFFFFFFB2 = -78. Isso bate com o VAN -78.
Sobre chamar a função direto no Win64-Shipping:
Tecnicamente é viável, mas tem três pré-requisitos:
1. Os slots de importação precisam estar resolvidos. No arquivo eles são só um sentinela 0x64ED21FAB0F443AF; quem resolve é o .stub/stub.dll!packman no entry point (RVA 0xE620000). Chamar antes disso dá crash.
2. O singleton 0x140D674EF0 precisa existir e estar inicializado, ou você teria que criar o objeto this manualmente com os locks/estruturas em +0x30.
3. A chamada precisa usar ABI Win64 (rcx/rdx/r8), não a ABI Linux do Frida/processo hospedeiro. Dá para fazer com Frida ou com um pequeno stub injetado no processo do jogo, depois do loader e antes do engine carregar.
Ou seja: um processo VALORANT-Win64-Shipping.exe real (para o vgc ver a identidade correta), pausado logo após o packman, com uma thread injetada chamando 0x140956BDA0(endpoints, &status) — isso pularia o carregamento do jogo. O próximo passo para viabilizar isso seria achar quem inicializa o singleton 0x140D674EF0 e se ele já existe antes do engine.
Mas tem uma notícia ainda melhor para testar sem abrir o jogo:
O nosso cliente Node já reproduz o caminho real do jogo. No trace antigo do jogo, o leitor chamou PeekNamedPipe, viu 36 bytes disponíveis e leu 36 bytes do pipe. O nosso cliente Node recebe exatamente 36 bytes: o frame 0x02 com payload b2 00 00 00 (178 / 0xB2). E o leitor do jogo trata justamente type == 0x02 como desconexão.
Então o teste rápido é:
1. Subir o host LWK uma vez.
2. Iniciar vgk + vgc no Wine (sem Riot Client).
3. Rodar o cliente Node que conecta no pipe, manda o 0x64 de 103 B e o 0x65 de 1330 B e lê a resposta.
4. Observar o vgc devolvendo o 0x02 com 0xB2 e não chegando aos records 141/191.
Isso leva ~6 s por ciclo e reproduz o VAN -78 sem abrir o jogo. O que precisa ser corrigido agora é por que o vgc está mandando esse disconnect 0xB2 logo no aceite; aí podemos usar o teste rápido para iterar.
Sim — se esse código for para substituir o servidor IPC do lwk-runtime que está rodando hoje, ele tem problemas sérios para o caso do Vanguard:
1. CLI incompatível com o wrapper
- O lwk-valorant chama lwk-runtime <vgk.sys> --ipc-socket <path>.
- Esse código aceita argv[1] = driver, argv[2] = socket_path. Ele trataria literalmente "--ipc-socket" como caminho do socket e ignoraria o caminho real. O cliente nunca acharia o socket.
2. Atende um cliente por vez e bloqueia o accept
- handle_client() fica no for (;;) até o cliente desconectar; o accept seguinte só acontece depois.
- Qualquer cliente lento, conexão persistente ou IOCTL que trave congela o LWK inteiro. vgc, jogo, lwkdev_client e probes competem pelo mesmo servidor.
3. API errada para o Vanguard real
- Esse código usa driver_runtime_load() e driver_runtime_device_io_control() (a API simples de run_driver/testes).
- O engine real é o lwk_runtime.c com toda a fase post_driver_*: threads do driver, callbacks, agendamento, ring de eventos, modelo de processo etc.
- Esse servidor só chama DriverEntry e depois espia IOCTL avulso. As threads internas do vgk.sys (monitor/scan/LBR) não são executadas e os callbacks não são modelados.
4. IRP sem contexto de arquivo/processo
- O driver_runtime_device_io_control() genérico não preenche o que o driver real espera:
- RequestorMode = UserMode
- FileObject / OriginalFileObject do device (vgk guarda estado por file object)
- IO_STATUS_BLOCK/Iosb
- flags de IRP_BUFFERED_IO/IRP_INPUT_OPERATION
- processo chamador modelado (vgc.exe)
- Nos nossos logs, os IOCTLs do vgk.sys aparecem com file_object=0xFFFF900000323290 e requestor_mode=1; esse servidor não fornece isso.
5. OPEN sempre devolve handle 1
- Não há modelagem de múltiplos file objects, referências ou fechamento. Se dois clientes abrem o device ou se o driver diferencia FileObject, o estado fica incorreto.
6. Não trata STATUS_PENDING/conclusão assíncrona
- Ele responde na mesma hora com o status retornado pelo dispatch. IOCTL que completa depois (ou overlapped) fica sem resposta ou com status errado.
7. Problemas menores
- Se o header falha, ele responde erro e fecha sem drenar o payload (aceitável porque fecha, mas pode gerar EPIPE no cliente).
- Não verifica erro de write_full() do header nem faz shutdown().
- SIGTERM não interrompe um handle_client preso.
- O resp.output_len é limitado ao req.output_len, mas bytes_returned pode ser maior; se o cliente usar bytes_returned, há inconsistência.
Conclusão: como servidor didático para driver sintético, tudo bem. Para o vgk.sys real + vgc.exe, ele perde contexto, execução de threads/callbacks e concorrência — é bem provável que o vgc caia justamente em falha de resposta/desconexão 0x02/0xB2. O servidor atual embutido no lwk-runtime é o que tem o modelo necessário.
Sobre o teste rastreado que eu tinha iniciado: corrigi o cwd, mas esqueci de exportar ELECTRON_RUN_AS_NODE=1 no trace-session.sh; por isso o “cliente Node” abriu o Riot Client em vez de rodar o script. Já encerrei tudo que ficou aberto. Na próxima rodada eu adiciono essa variável e o Node volta a ser o cliente de pipe.

Status
O que já está comprovado
1. O teste rápido reproduz o VAN -78 sem abrir o jogo.
- logs/trace/pipe-result.txt:
- conecta no pipe \\.\pipe\933823D3-...;
- envia o frame 0x64 de 103 B (endpoints 43 B + com.riotgames.valorant 22 B);
- vgc responde imediatamente 36 B:
02 00 00 00 24 00 00 00 01 00 00 00 ... 04 00 00 00 b2 00 00 00
ou seja, frame 0x02 com payload 0xB2 (178);
- depois fecha o pipe (EPIPE).
2. O vgc desconecta antes de ler o handshake.
- Trace +file do vgc (logs/trace2/vgc-trace.log):
- NtFsControlFile 0x00110030 → FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE (ClientProcessId);
- NtDeviceIoControlFile 0x0022C0D4 → consulta ao vgk (16 B in / 9 B out);
- grava log;
- NtWriteFile de 36 B no pipe → exatamente o 0x02/0xB2;
- NtFsControlFile 0x00110004 (disconnect) e cria novo pipe/listen.
- Não existe NtReadFile no pipe antes disso. Portanto, o conteúdo dos frames 0x64/0x65 não é o que causa o disconnect imediato.
3. O que o vgk faz no 0x22C0D4 (via LWK/REA):
- chama PsLookupProcessByProcessId com o PID do cliente (ex.: 0x1E0=480, 0x1E4=484, 0x1FC=508);
- no LWK, PsLookupProcessByProcessId só aceita PIDs modelados 4..164 (múltiplos de 4); para o PID real do cliente retorna STATUS_INVALID_CID (0xC000000B).
- Esse era o primeiro bloqueio.
4. Testes com runtime patcheado (engine/libexec/lwk-runtime-patched; original intacto):
- A) forçar o lookup a aceitar o PID (clamp para índice 3): o vgk passou a executar ExAcquireSpinLockShared, ExReleaseSpinLockShared, ObfDereferenceObject e IofCompleteRequest, mas o vgc continuou respondendo 0x02/0xB2.
- B) devolver EPROCESS modelo com nome VALORANT-Win64- e PID do cliente: continuou 0x02/0xB2.
- C) devolver o objeto sintético do jogo criado pelo próprio LWK (0x7000099BC5A0, usado nos callbacks do driver): confirmei no log ObfDereferenceObject rcx=0x00007000099BC5A0, e mesmo assim o vgc continuou com 0x02/0xB2.
Ou seja: o problema não é apenas o PsLookup falhar; o vgk rejeita o cliente mesmo recebendo o objeto que ele conhece, ou há outra verificação/estado dentro do 0x22C0D4.
Fidelidade do fast-test
- 0x64 (103 B): estruturalmente fiel. Bate com o trace antigo do jogo (103 B) e com o contrato do protocolo. A string de endpoints não está no binário do jogo (vem de config); usamos a de 43 B conhecida (eu.vg.ac.pvp.net:8443;eu2.vg.ac.pvp.net:443).
- 0x65 (1330 B): agora enviamos a estrutura correta de 4 campos:
- tag 0: 36 B (player id);
- tag 1: 1186 B (access token);
- tag 2: 22 B (com.riotgames.valorant);
- tag 3: 36 B (session id).
Isso bate com o builder do jogo (0x140956E6B0 → 0x140956E630) e com o total de 1330 B do trace antigo.
Porém o conteúdo é placeholder (UUIDs zerados e token A...); não temos um token real do Riot Client. Hoje isso ainda não afeta o teste porque o vgc não chega a ler o pipe.
O que falta
1. Descobrir a verificação exata que faz o 0x22C0D4 rejeitar. Próximos testes:
- retornar o objeto sintético do jogo e sobrescrever seu campo de PID (+0x1D0) com o PID real do cliente (ainda não testado);
- verificar se o vgk compara com uma lista interna/status que não é só o ponteiro do EPROCESS;
- decodificar os logs pvpv do vgc (registros 90/178) para ver a mensagem do disconnect; já temos o layout do container, mas a derivação da chave RC4 ainda não foi resolvida;
- se necessário, instrumentação mais fina (watchpoints/GDB no host ou trace do LWK) para ver quais campos o driver lê após o PsLookup.
2. Depois de passar pelo 0x22C0D4, validar o que o vgc lê dos frames 0x64/0x65 e se valida o conteúdo do 0x65.
Artefatos
- logs/trace2/pipe-result.txt
- logs/trace2/vgc-trace.log
- logs/trace2/runtime.log
- logs/trace/probe-full.js
- run/trace-session-patched.sh
- engine/libexec/lwk-runtime-patched (patch experimental/diagnóstico; original preservado)

---

## Atualização 2026-12-23 (VPS) — WIP

### Ambiente e artefatos

- Laboratório `/mnt/lwk`: Wine nativo `lwk-wine-0.1.0`, prefixo `/mnt/lwk/prefix/lwk-riot`
  (symlink para `/mnt/lwk/store/@prefix/lwk-riot`), bridge `/mnt/lwk/bridge/lwkdev`,
  Xvfb `:99`, decodificador `/mnt/lwk/bin/vgc_log_decrypt.py`.
- `vgk.sys` da VPS e do desktop: mesmo hash `17c3d7e4ee337864cedfc0766a15603456235dc51b5474889a9a1f575b78db4c`.
- `vgk.so`, `lwkdev.so`, `lwkdev_client.exe` do bridge: md5 idêntico ao engine do desktop.
- Artefatos copiados para `/root/workplace/lwk-runtime/lab-vanguard/` (ignorado via
  `.git/info/exclude`): `local-tests/`, `rea-artifacts/`, `game/` (Win64 do VALORANT),
  `probe-full.js`, `run-vps-fast-test.sh`.
- `run-vps-fast-test.sh` exporta `LWK_CI_DLL_PATH`/`LWK_CNG_SYS_PATH` para
  `lab-vanguard/local-tests/data/modules/{ci.dll,cng.sys}`; o `stop_host` agora mata também
  o processo filho do runtime achado por `--ipc-socket <socket>` (antes só matava o PID do
  wrapper e deixava runtimes órfãos).
- MinGW disponível na VPS: `/usr/bin/x86_64-w64-mingw32-gcc` (GCC 13-win32), `g++`, `i686`.

### 1. Reprodução do VAN -78 na VPS (confirmada)

Com o runtime antigo (`lab-vanguard/local-tests/engine/libexec/lwk-runtime`), o smoke da VPS
reproduziu o quadro do desktop:

```
0200000024000000010000000000000000000000000000000000000004000000b2000000
```

`pipe-result.txt`: conecta, envia `0x64` 103 B, lê o frame `0x02` de 36 B com payload `0xB2`,
envia `0x65`, toma EPIPE. Log `vgc_2026-12-23_16-52-32.log` decodificado:

```
[184][...][-]: 191: 0022C0D4 ; c0000008
[184][...][-]: 178: 472
```

No desktop funcional (`vgc_2026-12-23_11-30-52.log` decodificado) não existe record 191; só
`178: 480`. Record 191 é `IOCTL code ; NTSTATUS` (notas REA). `0xC0000008` =
`STATUS_INVALID_HANDLE`.

### 2. Causa raiz do `0022C0D4 ; c0000008` (confirmada)

O bridge Wine <-> runtime abre **uma conexão AF_UNIX por RPC**:
`lwk-tools/lwkdev/lwkdev_unix.c` (`rpc()`: `connect`/`write`/`read`/`close` a cada
OPEN/IOCTL/CLOSE). O driver PE guarda o `handle` retornado no OPEN em
`FileObject->FsContext` (`lwk-tools/lwkdev/lwkdev.c`) e o reenvia no IOCTL/CLOSE.

O runtime tinha **um único `file_object` compartilhado** entre todos os clientes e sempre
devolvia `handle=1`:

1. `vgc.exe` faz OPEN -> cria o `file_object` compartilhado (handle 1).
2. O probe `lwkdev_client` faz OPEN (reusa o mesmo), IOCTL `0x22C000` e **CLOSE** ->
   `device_file_object_destroy()` destrói o objeto compartilhado e zera `file_object_guest`.
3. Na conexão do pipe, o `vgc` chama `NtDeviceIoControlFile 0x0022C0D4`: o dispatcher vê
   `!file_object_guest`, devolve `STATUS_INVALID_HANDLE (0xC0000008)` sem logar
   `POST_DRIVER_DEVICE_IOCTL_START`; o `vgc` grava o record 191 e envia o disconnect
   `0x02/0xB2`.

Por isso o `0x22C0D4` não aparecia no `runtime.log` da VPS e funcionava no desktop (onde o
`lwkdev_client` rodava antes do `vgc`, então o OPEN do `vgc` recriava o objeto).

### 3. Correção aplicada na fonte

No worktree canônico `/root/workplace/lwk-runtime/src/runtime/post_driver.c`:
- `POST_DRIVER_IPC_CONTEXT` agora tem tabela de até 64 `POST_DRIVER_IPC_FILE`
  (`handle`, `file_object`, `file_object_guest`) e `next_handle`;
- `LWK_IPC_OP_OPEN` cria novo `file_object`, aloca handle único e devolve em `response->handle`;
- `LWK_IPC_OP_IOCTL` e `LWK_IPC_OP_CLOSE` localizam pelo `request->handle`;
- `CLOSE` destrói só o objeto daquele handle; handle desconhecido devolve `STATUS_INVALID_HANDLE`;
- no shutdown do listener os objetos restantes são destruídos.

A mesma correção foi aplicada no worktree limpo de `main` (`0.2.3`, ainda monolítico):
`/tmp/opencode/lwk-main-vanguard/src/tools/lwk_runtime.c`.

Builds feitos:
- `/tmp/opencode/lwk-main-vanguard/build-opt/lwk-runtime` (main sem Unicorn): sobe
  `POST_DRIVER_IPC_LISTEN`, `lwkdev_client 0x22C000` OK, mas o serviço `vgc` não chegou a
  RUNNING (ficou parado antes de abrir o log/`vgk`; o mesmo prefixo/Wine funciona com o
  runtime antigo). Investigar diferença de estado/versão do `main` versus o binário antigo.
- `/tmp/opencode/lwk-build-unicorn-vanguard/lwk-runtime` (worktree atual com a correção,
  `-DLWK_WITH_UNICORN=ON`): teste em andamento com `LWK_CPU_BACKEND=unicorn`.
- `build-opt` atual (worktree `unicorn-backend` com refactor em andamento, sem Unicorn) tem
  regressão: `DriverEntry` retorna 0 mas sai com
  `[POST_DRIVER_PHASE_SKIP] no pending threads` + `[POST_DRIVER_IPC] no device object`,
  sem `POST_DRIVER_IPC_LISTEN`.

Observação: o usuário liberou usar tanto o backend Unicorn quanto o native; o time está
modificando muito o Unicorn na VPS no momento.

== WIP ==


---

## Atualização 2026-12-23 17:50 (VPS) — pós-correção de handles, WIP

### Onde estamos / goal

Objetivo atual: fazer o `vgc.exe` aceitar o cliente do pipe (hoje o probe Node/Electron ou um
cliente renomeado) e responder ao frame `0x64` em vez de mandar `0x02/0xB2` (VAN -78). Só depois
disso validar o conteúdo do `0x65` real. O `VAN -78` na VPS já é reproduzido sem abrir o jogo.

### Confirmado com a correção de handle na VPS

- Prefixo isolado criado em `/tmp/opencode/lwk-prefix-iso` (cópia de ~3,5 GB do prefixo
  `lwk-riot` sem `League of Legends`, só Windows/Vanguard/Riot Client) para evitar colisão
  com o outro agente no prefixo compartilhado `/mnt/lwk/prefix/lwk-riot`.
- Runtime nativo do `main` limpo em `/tmp/opencode/lwk-main-vanguard`:
  `/tmp/opencode/lwk-main-vanguard/build-opt/lwk-runtime` (com a correção de handles em
  `src/tools/lwk_runtime.c` e patches experimentais em `src/nt/system_stubs.c`).
- Com esse runtime:
  - o host chega a `POST_DRIVER_IPC_LISTEN`;
  - o `vgc` sobe (`RUNNING`), faz `22C028`, `22C00C` e `22C0D4` em file_objects diferentes
    (`0xFFFF900000286630` etc.);
  - o `lwkdev_client` fecha o file_object dele sem invalidar o do `vgc` (2 `ipc-open` no log);
  - o `0x22C0D4` agora é despachado (`dispatch=0x00000000 io=0x00000000 info=9`) e o log do
    `vgc` **não tem mais o record `191: 0022C0D4 ; c0000008`**; só `178: <pid do cliente>`.
- **Mas o `vgc` ainda manda `02 00 00 00 24 00 00 00 01 00 00 00 ... 04 00 00 00 b2 00 00 00`.**
  Ou seja: o handle compartilhado era uma causa real do `c0000008`, mas existe uma segunda
  barreira que faz o `vgc` rejeitar o cliente antes de ler o pipe.

### Trace do `vgc` confirmado (sem `NtReadFile` antes do B2)

Ordem no trace `+file` do `vgc` quando o cliente conecta no pipe:
1. `NtFsControlFile(pipe, 0x00110030)` = `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE`
   (`ClientProcessId`).
2. `NtDeviceIoControlFile(0x94, 0x0022C0D4, in=16, out=9)`.
3. `NtWriteFile(log)` (record 178 com o PID do cliente).
4. `NtWriteFile(pipe, 0x24)` = frame `0x02` payload `0xB2`.
5. disconnect (`0x00110004`), `NtCreateNamedPipeFile`, listen de novo.
Não existe `NtReadFile` no pipe antes disso. Portanto a decisão de mandar B2 sai do PID do
cliente + resposta/status do `0x22C0D4` (ou de alguma consulta que o `vgc` faça fora do trace
de file, ex.: query de processo/imagem).

### O que o handler `0x22C0D4` do `vgk` faz (stub calls observados)

Mapeando os `host_target` do log do runtime com `nm -n` do binário:
- `KeQueryPerformanceCounter`
- `IoGetCurrentProcess`
- `PsGetProcessImageFileName` (chamado antes do lookup; provavelmente sobre o processo atual)
- `ExAcquireSpinLockShared`/`ExReleaseSpinLockShared`
- `KeGetCurrentIrql`, `KeEnterCriticalRegion`, `ExAcquireRundownProtectionCacheAwareEx`,
  `KeGetCurrentProcessorNumberEx`, `PsGetCurrentProcessId`, `PsGetCurrentThreadId`,
  `ExReleaseRundownProtectionCacheAwareEx`, `KeLeaveCriticalRegion`
- `IoGetCurrentProcess` de novo
- **`PsLookupProcessByProcessId(pid_do_cliente)`**
- `ExAcquireSpinLockShared`/`ExReleaseSpinLockShared`
- `ObfDereferenceObject`
- `IofCompleteRequest`
- `KeQueryPerformanceCounter`

Observação: `PsLookupProcessByProcessId` recebe o PID real do cliente Wine (ex.: 392, 516).
O stub original só aceita PIDs modelo 4..164 (múltiplos de 4) e devolve `STATUS_INVALID_CID`
para o PID real.

### Testes com fake EPROCESS (ainda insuficientes)

Patch experimental em `/tmp/opencode/lwk-main-vanguard/src/nt/system_stubs.c`:
- log `[PS_LOOKUP] pid=...` em toda chamada;
- se `LWK_PSLOOKUP_FAKE_NAME` estiver setado e o PID não for modelo, cria EPROCESS fake
  (0x1000 bytes) com `UniqueProcessId` = PID pedido, `ImageFileName` = nome (15 chars),
  `SectionBaseAddress`, `DirectoryTableBase`, `ActiveThreads`, `Session` (offset 0x2e8) e
  imagem mínima `MZ/PE/RIOT`; retorna sucesso;
- `LWK_PSLOOKUP_FAKE_IMAGE_FILE` carrega os primeiros 0x1000 bytes de um PE real para a imagem
  do fake (ex.: `/tmp/opencode/game_pe.bin`, primeiros 0x1000 bytes do
  `VALORANT-Win64-Shipping.exe`; `SizeOfHeaders` do jogo = 0x1000);
- `LWK_PSLOOKUP_FAKE_PATCH_FILE` aplica patches `offset hexbytes` no EPROCESS fake a cada
  lookup (permite variar campos sem reiniciar o host);
- `g_runtime_trace_stub_live` (em `runtime_trace.c`) imprime `[STUB_LIVE] nome` após ativar.

Resultados:
- Com fake EPROCESS (PID correto + nome `VALORANT-Win64-Shipping.exe`), `PsLookup` retorna
  sucesso e o `0x22C0D4` continua `dispatch=0 info=9`; o `vgc` ainda manda B2.
- Saída de 9 bytes do D4 observada: o último byte é sempre `0x3D`; os bytes `[4..7]` da saída
  repetem os bytes `[4..7]` da entrada; os 4 primeiros mudam (parece transformação/cifra do
  driver). Exemplo: in `2EB029394D88029F39C2D041F1181F32` -> out `66FD0D384D88029F3D`.
- Subir o probe usando hardlink de `Riot Client.exe` renomeado para
  `VALORANT-Win64-Shipping.exe` dentro do prefixo isolado também deu B2.
- Ou seja: só nome + PID no fake EPROCESS ainda não satisfaz o handler/`vgc`.

### Teste em andamento (host novo)

Host iniciado em `/tmp/opencode/lwk-prefix-iso` com:
- `LWK_PSLOOKUP_FAKE_NAME=VALORANT-Win64-Shipping.exe`,
- `LWK_PSLOOKUP_FAKE_IMAGE_FILE=/tmp/opencode/game_pe.bin` (cabeçalho PE real do jogo),
- `LWK_OVERRIDE_D4_FILE=/tmp/opencode/d4_override.txt` (se o arquivo existir com 9 bytes em
  hex, sobrescreve a saída do `0x22C0D4`; permite testar valores de saída sem reiniciar o host),
- log em `/root/workplace/lwk-runtime/lab-vanguard/logs/host-live.log`.

`LWK_OVERRIDE_D4_FILE` foi adicionado em `/tmp/opencode/lwk-main-vanguard/src/tools/lwk_runtime.c`
no case `LWK_IPC_OP_IOCTL` (após `post_driver_dispatch_probe_irp`, quando `request.code ==
0x22C0D4` e `response.output_len >= 9`).

### Metodologia / como rodar sem reiniciar o host a cada teste

1. Build do runtime experimental:
   `cd /tmp/opencode/lwk-main-vanguard && cmake --build build-opt --target lwk-runtime -j$(nproc)`
   (configurado com `-DTARGET_DRIVER_PATH=/root/workplace/lwk-runtime/data/drivers/target_driver_newest.sys`).
2. Subir o host uma vez, desacoplado:
   ```
   ( cd /root/workplace/lwk-runtime/lab-vanguard/local-tests && \
     setsid env LWK_DUMP_IOCTL_HEX=1 \
       LWK_TEST_CLEAR_E1368_MASK=0x01000000 \
       LWK_CI_DLL_PATH=$LAB/local-tests/data/modules/ci.dll \
       LWK_CNG_SYS_PATH=$LAB/local-tests/data/modules/cng.sys \
       LWK_PSLOOKUP_FAKE_NAME=VALORANT-Win64-Shipping.exe \
       LWK_PSLOOKUP_FAKE_IMAGE_FILE=/tmp/opencode/game_pe.bin \
       LWK_OVERRIDE_D4_FILE=/tmp/opencode/d4_override.txt \
       /tmp/opencode/lwk-main-vanguard/build-opt/lwk-runtime \
       /root/workplace/lwk-runtime/data/drivers/target_driver_newest.sys \
       --ipc-socket /root/workplace/lwk-runtime/lab-vanguard/run/lwk-vgk.sock \
       >> /root/workplace/lwk-runtime/lab-vanguard/logs/host-live.log 2>&1 < /dev/null & )
   ```
   Esperar `POST_DRIVER_IPC_LISTEN` no log (~3 min).
3. Em uma única sessão SSH (para os processos Wine não morrerem ao fechar antes do teste):
   exportar `WINEPREFIX=/tmp/opencode/lwk-prefix-iso`, `WINEARCH=win64`, `DISPLAY=:99`,
   `WINEDLLPATH=/mnt/lwk/bridge/lwkdev/lib/wine:/mnt/lwk/bridge/lwkdev/lib/wine-vgk`,
   `WINEDLLOVERRIDES='advapi32=n,b;vgk.sys=b;mscoree,mshtml='`,
   `LWK_IPC_SOCKET=/root/workplace/lwk-runtime/lab-vanguard/run/lwk-vgk.sock`,
   `LWK_DEVICE_NAME='\Device\vgk_PLZNOHACK'`, `LWK_LINK_NAME='\DosDevices\vgk'`,
   `WINEDEBUG='-all,vgc:+file,vgc.exe:+file'`, `ELECTRON_DISABLE_SANDBOX=1`,
   `ELECTRON_RUN_AS_NODE=1`.
   Rodar `wine cmd /c ver`, aguardar `wine sc query vgk` = RUNNING, rodar
   `wine sc start vgc`, aguardar `wine sc query vgc` = RUNNING.
4. Rodar o probe (`Riot Client.exe` ou o hardlink `VALORANT-Win64-Shipping.exe` com
   `probe-full.js`), ou criar/rodar um cliente MinGW próprio. Vários probes podem rodar na
   mesma sessão: o `vgc` re-cria o pipe após cada disconnect.
5. Antes de cada probe, opcionalmente alterar `/tmp/opencode/d4_override.txt` (9 bytes hex) ou
   `/tmp/opencode/fake_patch.txt` (com `LWK_PSLOOKUP_FAKE_PATCH_FILE` setado no host) para
   testar variações sem reboot do host.
6. Encerrar só o Wine do prefixo isolado com
   `/mnt/lwk/runtime/native-bundle/lwk-wine-0.1.0/bin/wineserver -k` (com `WINEPREFIX` isolado).

Atenção: o `run-vps-fast-test.sh` com `KEEP=1` deixa Wine/host vivos e o SSH pode ficar
pendurado; para iteração rápida, preferir host desacoplado + sessão SSH manual como acima.
O script continua bom para o smoke completo (com `KEEP=0`).

### Próximos passos

1. Testar o host novo com o cabeçalho PE real do jogo no fake EPROCESS: ver se o `0x22C0D4`
   muda a saída ou se o `vgc` para de mandar B2.
2. Testar overrides da saída de 9 bytes do `0x22C0D4` (`/tmp/opencode/d4_override.txt`):
   variar principalmente o último byte (`0x3D`), os 4 primeiros e bytes `[4..7]` para
   descobrir se o `vgc` valida o conteúdo e qual valor espera.
3. Se o override não mudar nada, investigar se o `vgc` consulta o processo cliente por fora
   (API Win32/Wine de processo, caminho do executável, assinatura, etc.) ou se o handler
   `0x22C0D4` lê campos do EPROCESS que ainda estão zerados; usar `LWK_PSLOOKUP_FAKE_PATCH_FILE`
   para varrer campos candidatos e `[PS_LOOKUP]`/`[STUB_LIVE]` para confirmar chamadas.
4. Se necessário, analisar o handler `0x1402CBE88`/caller do `vgc` via REA (slices já em
   `lab-vanguard/rea-artifacts`; o dissasembly linear é ofuscado, usar Ghidra/REA em função
   real ou instrumentação dinâmica).
5. Depois que o `vgc` aceitar o cliente e parar de mandar B2, validar o handshake real
   `0x64` (103 B) -> `0x65` (1330 B) e a resposta `0x09`/heartbeat; só então voltar ao desktop.

### Builds/árvores de referência

- `/root/workplace/lwk-runtime`: worktree canônico (`unicorn-backend`, com muitas mudanças
  em andamento do time; `src/runtime/post_driver.c` já tem a correção de handles).
- `/tmp/opencode/lwk-main-vanguard`: worktree limpo de `main` (0.2.3) com correção de handles,
  fake lookup/log e override D4; é o runtime usado nos testes manuais atuais.
- `/tmp/opencode/lwk-head-vanguard`: worktree limpo de `HEAD` (`b50d536`), build nativo
  falhou no `DriverEntry` (`0xC0000365`); não usar.
- `/tmp/opencode/lwk-build-unicorn-vanguard`: build Unicorn do worktree atual; travou no
  `DriverEntry` (parou em ~910 linhas; pode ser lentidão/edição em andamento do Unicorn).
- Binário antigo que ainda sobe o vgc (mas tem o bug de handle): 
  `/root/workplace/lwk-runtime/lab-vanguard/local-tests/engine/libexec/lwk-runtime`.
- MinGW na VPS: `/usr/bin/x86_64-w64-mingw32-gcc` (GCC 13-win32), usar se precisar compilar
  um cliente de pipe/probe próprio.

== WIP ==


---

## Atualização 2026-12-23 19:20 (VPS) — GOAL, estado atual, como testar e próximos passos

### GOAL (o que estamos tentando provar/corrigir)

No LWK da VPS (`root@regios.com.br`), com `vgk.sys` real (`target_driver_newest.sys`) e o
`vgc.exe` real dentro do Wine do laboratório, fazer o `vgc` **aceitar o processo cliente do
pipe e completar o handshake**:

1. o cliente conecta em `\\.\pipe\933823D3-C77B-4BAE-89D7-A92B567236BC`;
2. manda o frame `0x64` (103 B: endpoints + `com.riotgames.valorant`);
3. o `vgc` não responde `0x02/0xB2` (VAN -78) nem `0x02/0xC4` (196);
4. o `vgc` responde com `0x65` (1330 B: player id 36, token 1186, produto 22, sessão 36)
   e `0x09`/heartbeat conforme o protocolo;
5. validar o handshake real (inclusive o conteúdo do `0x65`) e só então repetir o teste no
   desktop (`/home/sergio/Games/riot-setup`, engine 0.2.3) e no jogo de verdade.

Restrição: **não** substituir `vgc`/`vgk` por pipe falso/emulador de protocolo como solução
para jogo online (risco de VAL 5/ban). Correções devem ser no LWK/bridge/fonte; overrides e
fakes atuais são instrumentação de diagnóstico.

### Escopo do teste de handshake vs. o `VAN -78` do jogo (2026-12-23)

- **No nível do protocolo/pipe o teste é o mesmo caminho do `VAN -78`:** o probe faz o papel
  do cliente `GameShooter`/`VALORANT-Win64-Shipping`, abre o pipe, envia `0x64`/`0x65` e
  recebe do `vgc` o frame `0x02/0xB2` (36 B) seguido de fechamento/`EPIPE`. É o sintoma de
  rejeição que este documento chama de `VAN -78`.
- **No nível do código do jogo ainda não é literalmente o mesmo caminho:** não executamos a
  função `0x14095735C0` do `GameShooter`; portanto não observamos o retorno `int32 -78`
  (`0xFFFFFFB2`) sendo calculado dentro dela. Naquela função, `-78` sai quando `WriteFile`
  falha com `GetLastError == 232` (`ERROR_NO_DATA`) ou `233` (`ERROR_PIPE_NOT_CONNECTED`);
  no probe o caminho equivalente é o pipe fechando/`EPIPE` depois do `0x02/0xB2`. O byte
  `0xB2` do payload é `178` positivo; o `-78` é `0xFFFFFFB2`, mesmo byte baixo.
- **Status/frame esperado (critério de sucesso):** o handshake saudável **não** é `0x02/0xB2`
  nem `0x02/0xC4`; o `vgc` deve aceitar o cliente e responder com o frame `0x65` (1330 B:
  player id 36, token 1186, produto 22, sessão 36) e `0x09`/heartbeat conforme o protocolo.
  Para o IOCTL `0x22C0D4` (9 bytes) o valor exato esperado ainda é **desconhecido**: o
  runtime canônico devolve `...3D` e o `vgc` rejeita com `0xB2`; com override
  `000000000000000000` (zero9) o `vgc` passa da primeira rejeição, lê o `0x64`, loga
  endpoints (`141`) e depois manda `0x02/0xC4` (196) — ou seja, `zero9` destrava a primeira
  etapa mas ainda não é o valor saudável completo.
- **Outros testes já feitos:** `lab-vanguard/scripts/tests.txt` tem as variações de override
  do D4 `zero8_3d` (`00000000000000003D`), `zero9`
  (`000000000000000000`) e `ff9` (`FFFFFFFFFFFFFFFFFF`; ainda sem resultado registrado);
  `LWK_PSLOOKUP_FAKE_NAME` / `LWK_PSLOOKUP_FAKE_IMAGE_FILE` / `LWK_PSLOOKUP_FAKE_PATCH_FILE`
  (fake EPROCESS para `PsLookupProcessByProcessId`; com nome/PID do cliente ainda deu `B2`);
  `LWK_OVERRIDE_22C00C_LAST=0x40/0x41` (mostrou que o bit 24/estado do `0x22C00C` controla
  `vgc` `RUNNING` vs `STOPPED`); A/B nativo vs Unicorn (ambos com o mesmo `E1368` residual
  `0x400/0x2400`; o Unicorn reproduziu `B2`). Próximo teste útil: variar os 9 bytes do D4
  (incluindo bits individuais dos 4 primeiros bytes e do último) ou usar REA no handler
  `0x1402CBE88`/caller para achar a condição exata que rejeita o cliente no D4.

### Estado atual em uma tela

- **Handles/file_object do post-driver IPC: corrigido e confirmado.** Antes o runtime tinha um
  único `file_object` e sempre devolvia `handle=1`; o `lwkdev_client` fechava e invalidava o
  `vgc`. Agora cada OPEN cria `file_object` + handle único; `0x22C0D4` é despachado
  (`dispatch=0 io=0 info=9`) e o `vgc` **não grava mais** `record 191: 0022C0D4 ; c0000008`.
- **Ainda manda `0x02/0xB2` por outro motivo:** o último byte da saída de 9 bytes do
  `0x22C0D4` está saindo `0x3D` (61) e o `vgc` trata isso como rejeição inicial antes de ler
  o pipe. Com override `000000000000000000` (9 zeros), o `vgc` **passa dessa primeira
  rejeição**, lê o `0x64`, decodifica/loga os endpoints (`record 141`) e depois manda
  `0x02/0xC4` (196) — ou seja, entra na próxima etapa/validação e falha nela (ou a saída zero
  também não é o valor correto esperado).
- **Host atual:** o host em execução/último boot está em `tmux` na sessão `lwk-vanguard`
  com:
  - binário `/tmp/opencode/iris-host` (cópia do runtime do `main` com patches);
  - driver `/tmp/opencode/iris-driver.sys` (symlink para
    `/root/workplace/lwk-runtime/data/drivers/target_driver_newest.sys`);
  - socket IPC `/tmp/opencode/iris.sock`;
  - log `/tmp/opencode/iris-host.log`;
  - pid em `/tmp/opencode/host-tmux.pid`, exit code em `/tmp/opencode/host-exit.txt`.
  Na última verificação o PID `2459756` estava rodando e o boot ainda estava em ~17548 linhas
  (sem socket ainda). **Conferir antes de testar:**
  `pgrep -af '^/tmp/opencode/iris-host '` e
  `grep -a POST_DRIVER_IPC_LISTEN /tmp/opencode/iris-host.log`.
- **Cuidado com kill externo:** duas vezes o host foi morto por SIGKILL (`rc=137`) junto com
  o `vgc`. O `bpftrace` capturou:
  `SIGKILL sender=bash/<pid> target=vgk-host-main/<pid>` e depois `pkill` matando
  `winedevice.exe/wineserver` (provável limpeza ampla do outro agente e2e batendo em
  `vgk`/`lwk`/`vgc`). Por isso os nomes foram trocados para `iris-host`, `iris-driver.sys` e
  `iris.sock` (sem `lwk-runtime`/`vgk`/`vgc` no cmdline). Ainda assim, se o host morrer,
  capturar o responsável com:
  ```bash
  timeout 1200 bpftrace -e 'tracepoint:signal:signal_generate { if (args->sig == 9) { printf("%llu SIGKILL sender=%s/%d target=%s/%d\n", nsecs, comm, pid, args->comm, args->pid); } }' > /tmp/opencode/sigkill.log 2>&1
  ```

### Artefatos persistentes (fora de `/tmp` volátil)

Tudo em `/root/workplace/lwk-runtime/lab-vanguard/` (ignorado pelo git):

- `scripts/host-tmux.sh` — sobe o host `iris-host` no tmux com os envs experimentais;
- `scripts/manual-probe-session.sh` — sobe Wine/prefixo isolado, probe `0x22C000`, inicia
  `vgc` via `sc start`, roda casos de `/tmp/opencode/tests.txt`;
- `scripts/trace-zero9.sh` — sessão limpa com `WINEDEBUG=vgc:+file` e override do D4
  (`OVERRIDE_HEX`, default `000000000000000000`) para capturar o trace completo do `vgc`;
- `scripts/run-host-and-probes.sh` — wrapper antigo host+probes (obsoleto após o rename,
  ajustar paths se usar);
- `scripts/vgcwrap.c` / `scripts/vgcwrap.exe` — wrapper de serviço experimental (não usar como
  solução; ver abaixo);
- `scripts/tests.txt` — casos atuais `label|exe|override_hex`;
- `bin/iris-host`, `bin/game_pe.bin` (primeiros 0x1000 bytes do PE real do
  `VALORANT-Win64-Shipping.exe`);
- `patches/post_driver-handle-fix.patch` — diff da correção de handles aplicada em
  `/root/workplace/lwk-runtime/src/runtime/post_driver.c`;
- `patches/main-worktree.patch` — diff do worktree limpo
  `/tmp/opencode/lwk-main-vanguard` (correção de handle no `lwk_runtime.c` monolítico +
  fake `PsLookup` + log `[STUB_LIVE]` + override do D4). **São patches experimentais; parte
  deve ser refeita/limpa na fonte canônica antes de commit.**
- Fonte/worktree limpo usado nos testes: `/tmp/opencode/lwk-main-vanguard` (branch `main`
  0.2.3, detached, com patches não commitados).
- Prefixo isolado (para não colidir com o prefixo compartilhado do outro agente):
  `/tmp/opencode/lwk-prefix-iso` (~3,5 GB; cópia de `lwk-riot` sem League of Legends).
  Backup antigo de registro em `/tmp/opencode/lwk-prefix-iso/system.reg.bak`.

### Mudanças feitas no prefixo isolado (para reproduzir)

Em `/tmp/opencode/lwk-prefix-iso/system.reg`:

1. `[System\ControlSet001\Control]`
   `"ServicesPipeTimeout"="300000"`
   **Tem que ser REG_SZ (string)!** Existia
   `"ServicesPipeTimeout"=dword:000493e0` (REG_DWORD) e o `services.exe` do Wine ignora
   DWORD; ele só lê se o tipo for `REG_SZ` (1), faz `wcstol` e usa como ms. O default
   interno do Wine é 10 s, e o `vgc` leva ~10–15 s para inicializar (por isso o erro 1053
   intermitente).
2. Serviço `vgc`: `"Start"=dword:00000003` (demanda) para não correr com o `vgk` no boot;
   o `vgc` deve ser iniciado só depois de `vgk=RUNNING` + probe `0x22C000` OK.
   (Se colocar `Start=2`, o `vgc` pode subir antes do device `\\.\vgk` e sair com
   `record 219: c0000001`, `59: c0000034`, `27: vgm.exe`, `28: 0`.)
3. Serviço `vgcwrap`: `"Start"=dword:00000004` (desabilitado; não é necessário).
4. Hardlink `C:\Riot Games\Riot Client\RiotClientElectron\VALORANT-Win64-Shipping.exe` ->
   `Riot Client.exe` (para o probe Electron rodar com o nome de imagem do jogo).
5. `vgtray-settings.json` foi apagado uma vez; não é crítico.

### Como testar (passo a passo na VPS)

1. **Conferir/subir o host** (boot ~3–4 min):
   ```bash
   ssh root@regios.com.br
   tmux kill-session -t lwk-vanguard 2>/dev/null || true
   tmux new-session -d -s lwk-vanguard -n host \
     'bash /root/workplace/lwk-runtime/lab-vanguard/scripts/host-tmux.sh'
   # esperar:
   grep -a POST_DRIVER_IPC_LISTEN /tmp/opencode/iris-host.log
   ls -l /tmp/opencode/iris.sock
   pgrep -af '^/tmp/opencode/iris-host '
   ```
   O `host-tmux.sh` apaga `/tmp/opencode/iris.sock` e o log antes de subir. Se o log parar em
   ~17548 linhas, ainda está no meio do DriverEntry/post-driver; aguardar/ver `wc -l`.
2. **Limpar o Wine isolado** antes de cada sessão:
   ```bash
   WINEPREFIX=/tmp/opencode/lwk-prefix-iso \
     /mnt/lwk/runtime/native-bundle/lwk-wine-0.1.0/bin/wineserver -k || true
   ```
3. **Sessão manual de probes** (host já pronto):
   ```bash
   # editar /tmp/opencode/tests.txt (linha: label|exe|override_hex)
   bash /root/workplace/lwk-runtime/lab-vanguard/scripts/manual-probe-session.sh
   ```
   O script exporta `WINEPREFIX=/tmp/opencode/lwk-prefix-iso`, `DISPLAY=:99`,
   `WINEDLLPATH=/mnt/lwk/bridge/lwkdev/lib/wine:/mnt/lwk/bridge/lwkdev/lib/wine-vgk`,
   `WINEDLLOVERRIDES='advapi32=n,b;vgk.sys=b;mscoree,mshtml='`,
   `LWK_IPC_SOCKET=/tmp/opencode/iris.sock`, `LWK_DEVICE_NAME='\Device\vgk_PLNOHACK'`,
   `LWK_LINK_NAME='\DosDevices\vgk'`, `WINEDEBUG=-all`.
   Ele roda `wine cmd /c ver`, espera `vgk=RUNNING`, roda `lwkdev_client \\.\vgk 0x22C000`
   (precisa dar `ok=1 bytes=493`; `CreateFileA failed err=31` = device/host não pronto ou
   host morto), e inicia `wine sc start vgc` (demanda). O `vgc` leva ~10–15 s; o timeout
   aumentado deixou de matar. Depois roda cada probe e imprime o resultado.
4. **Probe com trace do vgc** (para entender o caminho pós-D4):
   ```bash
   bash /root/workplace/lwk-runtime/lab-vanguard/scripts/trace-zero9.sh
   # resultados:
   #   /tmp/opencode/vgc-trace-zero9.log (trace +file do vgc)
   #   /tmp/opencode/trace-result.txt
   # variáveis: OVERRIDE_HEX=000000000000000000 (default), EXE=..., RESULT=...
   ```
   O script usa `ServicesPipeTimeout` (300 s) para aguentar o trace na inicialização do
   `vgc`; se o vgc levar mais que o loop (90 s), aumentar o loop.
5. **Logs e decodificação**:
   ```bash
   D="/tmp/opencode/lwk-prefix-iso/drive_c/Program Files/Riot Vanguard/Logs"
   ls -lt "$D" | head
   python3 /mnt/lwk/bin/vgc_log_decrypt.py "$D/vgc_XXXX.log"
   cat "${D}/vgc_XXXX_decrypted.txt"
   grep -anE 'code=0x0022C0D4|D4_OVERRIDE|PS_LOOKUP.*fake|INPUT_FULL|OUTPUT_FULL|tag=ipc-open|tag=ipc-close' /tmp/opencode/iris-host.log | tail -80
   ```
   Um `vgc` saudável gera log de ~1 KB com `286/58/52/54/16/286/90`; o caminho de falha
   de inicialização gera `219 c0000001 / 59 c0000034 / 16 vgk / 27 vgm.exe / 28 0`.
   Quando o cliente é rejeitado:
   - `B2`: fallback antes de ler o pipe (D4 com último byte `0x3D`);
   - `C4` (196): depois de ler `0x64`, registra `141: <endpoints>`, `91:`, `196: <pid>`,
     `HB: E000013A` e depois `0x02/0xC4`.
6. **Se o `vgc` morrer entre probes:** o `sc start` isolado pode não recuperar; reiniciar a
   sessão Wine inteira (`wineserver -k`, `wine cmd /c ver`, esperar vgk, probe, `sc start vgc`).
   O `manual-probe-session.sh` tenta `sc start` de novo, mas prefira uma sessão limpa por caso
   quando o teste anterior levou a `C4`/exit.
7. **Se o host for morto externamente:** usar o `bpftrace` acima e conferir `host-exit.txt`;
   subir de novo com `host-tmux.sh` (tmux sobrevive ao fechamento do SSH).

### O que já foi testado (resumo do que funciona e do que não funciona)

| Teste | Resultado |
|---|---|
| Runtime antigo `local-tests` na VPS | Reproduz `0x02/0xB2`; `vgc.log` decodificado: `191: 0022C0D4 ; c0000008`, `178: <pid do Node>` |
| Correção de handles por OPEN (main) | 2 `ipc-open` separados; D4 despachado `dispatch=0 info=9`; sem record 191; **mas ainda B2** (último byte do D4 = `0x3D`) |
| Fake `PsLookupProcessByProcessId` para PID real com nome `VALORANT-Win64-Shipping.exe` | lookup sucesso, D4 info=9; ainda B2 |
| Fake EPROCESS + cabeçalho PE real do jogo (`game_pe.bin`, 0x1000 headers) + seção/session/active threads | ainda B2 (o handler continua devolvendo último byte `0x3D`) |
| Cliente renomeado `VALORANT-Win64-Shipping.exe` (hardlink do Electron) | ainda B2 (não é só nome do processo) |
| Override D4 = `000000000000000000` (9 zeros) | **muda o caminho:** lê `0x64`, loga `141` endpoints, `91:`, `196: <pid>`, `HB: E000013A`, envia `0x02/0xC4` e o `vgc` cai/sai |
| Override D4 = `00000000000000003D` | volta a mandar `0x02/0xB2`; confirma que o **último byte** é o gatilho da rejeição inicial |
| `vgc` sem `ServicesPipeTimeout` REG_SZ | erro 1053 / serviço não inicia em ~10 s |
| `vgc` com `ServicesPipeTimeout=300000` (REG_SZ), `Start=3`, depois de vgk+probe | inicia confiável em ~12 s (`vgc=RUNNING`) |
| Wrapper de serviço `vgcwrap.exe` | serviço reporta RUNNING rápido, mas filho vgc não é elevado: `Process is not elevated`, exit 10010; descartado |
| Build `build-opt` atual (`unicorn-backend`, Unicorn OFF) | `DriverEntry` retorna 0 mas `POST_DRIVER_PHASE_SKIP no pending threads` + `no device object` |
| Build limpo `HEAD` (`b50d536`, Unicorn OFF) | `DriverEntry` status `0xC0000365`; não serve |
| Build unicorn ON do worktree atual (`/tmp/opencode/lwk-build-unicorn-vanguard`) | travou no `DriverEntry` (~910 linhas; possível WIP/lentidão do time no Unicorn) |
| Runtime `main` limpo nativo | host sobe até `POST_DRIVER_IPC_LISTEN`; é o usado nos testes |

### Entendimento do handler `0x22C0D4` / saída de 9 bytes

Sequência de stubs observada no handler do `vgk` durante o D4 (mapeada com `nm` do runtime):
`KeQueryPerformanceCounter` -> `IoGetCurrentProcess` -> `PsGetProcessImageFileName` (antes do
lookup; provavelmente processo atual `vgc`) -> spinlocks/IRQL/critical region/rundown/current
pid/thread -> `IoGetCurrentProcess` -> **`PsLookupProcessByProcessId(pid_cliente)`** ->
spinlocks -> `ObfDereferenceObject` -> `IofCompleteRequest` -> `KeQueryPerformanceCounter`.

- O PID real do cliente Wine é passado ao lookup (ex.: 548, 628; no passado 476/480/516).
- O runtime fake aceita qualquer PID desconhecido se `LWK_PSLOOKUP_FAKE_NAME` estiver setado.
- A entrada de 16 bytes do D4 parece conter: bytes `[4..7]` ecoados na saída `[4..7]`;
  bytes `[8..11]` correlacionam com o PID do cliente (ex.: PID 548 -> `19 C2 D0 41`;
  PID 628 -> `49 C2 D0 41`; baixo byte = pid_low XOR `0x3D`); bytes `[0..7]` mudam por
  chamada; `[12..15]` variam entre chamadas (`F1 18 1F 32` / `F1 5A 1F 32`).
- A saída de 9 bytes: o último byte é `0x3D` no handler real atual; `[4..7]` repetem a
  entrada `[4..7]`; `[0..3]` variam. Com o cliente real/zero override houve às vezes uma
  **segunda chamada D4** para o mesmo PID com `[12..15]` diferente (ver `host-live.log`
  linhas 43753/43881/44011), sugerindo que o D4 é usado mais de uma vez no fluxo.
- **Hipótese atual:** o último byte `0x3D` é um status/código de falha do handler (o `vgc`
  rejeita com B2 antes de ler o pipe); `0x00` faz o `vgc` seguir. O `0xC4` posterior pode ser
  (a) uma segunda validação D4 ou (b) a validação do frame `0x64`/`0x65` (token placeholder
  `A...`/UUIDs zerados) — confirmar com o trace `+file` do `trace-zero9.sh`.

### Próximos passos (ordem sugerida)

1. **Confirmar a ordem pós-D4-zero:** rodar `trace-zero9.sh` (uma sessão limpa, override
   zero) e analisar `/tmp/opencode/vgc-trace-zero9.log`:
   - ver se há `NtReadFile` no pipe do `0x64` antes da resposta `C4`;
   - localizar a segunda chamada `NtDeviceIoControlFile 0x0022c0d4` e o que o `vgc` faz entre
     a leitura do `0x64`/`0x65` e o `0xC4`;
   - ver a ordem `record 141/91/196` e o `HB: E000013A` no log decodificado.
2. **Descobrir por que o handler devolve `0x3D` e como obter `0x00` no último byte:**
   - usar `LWK_PSLOOKUP_FAKE_PATCH_FILE=/tmp/opencode/fake_patch.txt` (formato
     `offset hexbytes` por linha; aplicado no EPROCESS fake a cada lookup) para variar campos
     candidatos (proteção/signature/token/ImageFileName/SectionBase/UniqueProcessId/etc.);
   - se necessário, instrumentar leituras de memória do handler ou analisar
     `0x1402CBE88` via REA/Ghidra (os slices `vgk_2cbe88.bin`, `vgk_10de0c.bin`,
     `rea-artifacts/` estão no laboratório; código é ofuscado, melhor Ghidra ou
     instrumentação dinâmica);
   - alternativa de diagnóstico: estender o override do runtime para suportar patch parcial
     (`offset hexbytes`) e testar último byte `0` mantendo os 8 primeiros do handler real;
     isso exige rebuild/restart do host (~3 min).
3. **Se `0x00` no último byte passar da primeira etapa, investigar o `0xC4`:**
   - testar `0x64`/`0x65` reais (token verdadeiro do Riot Client) e/ou capturar um handshake
     real para entender a validação; ver se o `C4` é auth do `0x65` ou segunda etapa do D4;
   - checar se o `vgc` valida o processo cliente também por caminho/assinatura/token
     (Wine/nativo) além do D4.
4. **Levar a correção para a fonte canônica** `/root/workplace/lwk-runtime` no branch
   `unicorn-backend` (cuidado: worktree em uso pelo outro agente; não reverter mudanças
   alheias). A correção de handles já está em `src/runtime/post_driver.c`; o fake/override
   foram só no worktree `/tmp/opencode/lwk-main-vanguard` (diff em
   `lab-vanguard/patches/main-worktree.patch`). Depois rebuildar e validar com
   `lwkdev_client 0x22C000` + handshake.
5. **Quando o handshake passar na VPS**, repetir no desktop (engine 0.2.3 / prefixo
   `/home/sergio/Games/riot-setup`) e só então testar o jogo real; atualizar este doc.

### Observações operacionais

- A VPS é compartilhada com outro agente rodando e2e/Unicorn (`debugger`, prefixo
  `/tmp/opencode/e2e-unicorn-run1`); usar o prefixo isolado e o socket `/tmp/opencode/iris.sock`.
  Evitar nomes de comando que casem com limpezas amplas (`lwk-runtime`, `vgk`, `vgc`) no host.
- O outro agente pode rodar `pkill`/reset que mata `winedevice`/`wineserver` do nosso prefixo
  isolado também (o `full_native_reset.sh` mata `winedevice` globalmente). Se o Wine sumir,
  apenas reiniciar a sessão; o host `/tmp/opencode/iris-host` em tmux deve permanecer se não
  for morto pelo SIGKILL externo.
- O `vgc` leva ~10–15 s para criar o log/inicializar; não confundir com travamento. O
  `ServicesPipeTimeout` REG_SZ no registro do prefixo isolado é essencial.
- `WINEDEBUG=vgc:+file` deixa a inicialização do `vgc` bem mais lenta; use-o apenas com o
  timeout de 300 s e, se possível, somente para o trace pontual.
- `CreateFileA(\\\\.\\vgk) failed err=31` no `lwkdev_client` normalmente significa host
  morto/não pronto, socket antigo, ou `vgk`/Wine sem device; checar o host e reiniciar.
- A doc termina aqui; se houver novas pistas, continuar apendando abaixo.

== WIP ==

---

## Atualização 2026-12-23 (VPS) — trace do `trace-zero9.sh` com override zero

Observação nova obtida com o host já pronto (`iris-host`, socket `/tmp/opencode/iris.sock`),
`vgc` reiniciado e `trace-zero9.sh` (override do D4 = `000000000000000000`, `WINEDEBUG=vgc:+file,vgc.exe:+file`):

- **O `vgc` chama `0x22C0D4` duas vezes:**
  1. antes de criar o named pipe (`NtCreateNamedPipeFile`), na thread inicial;
  2. depois de aceitar o cliente e ler o frame `0x64` (103 B), na thread que trata a conexão.
  A segunda chamada acontece antes do `NtWriteFile` do frame `0x02/0xC4`.
- **Com o override zero**, o `vgc` lê os `0x67` (103 B, frame `0x64`) e os `0x532` (1330 B, frame `0x65`)
  do pipe, registra `141: <endpoints>`, `91:`, `HB: E000013A`, `196: <pid do cliente>`,
  `48: 0 ; 42 ; <pid> ; 0`, responde `0x02/0xC4` (36 B) no pipe e em seguida cai/sai
  (`27: vgm.exe`, `28: 0`, `286: 0xe000013a`).
  Ou seja, o `0xC4` vem depois de ler o `0x64`/`0x65` e de uma segunda chamada ao D4.
- **Sequência de stubs do handler do `0x22C0D4`** (mapeada pelo `host_target` dos logs
  `GUEST_API_DISPATCH_REGS` contra o `nm` do `iris-host`, no bloco entre `IOCTL_START` e `IOCTL_RESULT`):
  `KeQueryPerformanceCounter` → `IoGetCurrentProcess` → `PsGetProcessImageFileName` →
  `ExAcquireSpinLockShared`/`ExReleaseSpinLockShared` → `KeGetCurrentIrql` →
  `KeEnterCriticalRegion` → `ExAcquireRundownProtectionCacheAwareEx` →
  `KeGetCurrentProcessorNumberEx` → `PsGetCurrentProcessId` → `PsGetCurrentThreadId` →
  `ExReleaseRundownProtectionCacheAwareEx` → `KeLeaveCriticalRegion` →
  `IoGetCurrentProcess` → `PsLookupProcessByProcessId(pid do cliente)` →
  `ExAcquireSpinLockShared`/`ExReleaseSpinLockShared` → `ObfDereferenceObject(eprocess)` →
  `IofCompleteRequest` → `KeQueryPerformanceCounter`.
- **PID e último byte:** o `vgc` passa o PID real do cliente (ex.: `484` = `0x1E4`) ao lookup;
  o handler devolve naturalmente o último byte `0x3D` na saída de 9 bytes do D4. Por isso o
  override zero (último byte `0`) faz o `vgc` **passar da primeira rejeição (`0x02/0xB2`)** e
  seguir para a segunda etapa, terminando em `0x02/0xC4`; com último byte `0x3D` ele volta ao
  `0xB2` antes mesmo de ler o pipe.
- **Próximo passo derivado:** descobrir por que o handler retorna `0x3D` (quais campos/leituras
  do EPROCESS fake ou de outras estruturas do cliente o levam a esse valor) e o que a segunda
  chamada ao D4 valida antes do `0xC4`. O caminho de instrumentação é logar os acessos
  `[GUEST_MEMORY_FAULT]` à página do EPROCESS fake (`0xFFFF900000288000`) com
  `LWK_VERBOSE_DIAGNOSTICS=1` (ou log direcionado no handler de SIGSEGV do runtime) para ver
  exatamente quais offsets o handler lê.

== WIP ==

Está documentado e persistido, sim. Resumo exato:
Patches que eu realmente fiz
1. /root/workplace/lwk-runtime/src/runtime/post_driver.c (worktree canônico unicorn-backend)
- correção de handles por OPEN/IOCTL/CLOSE (fim do handle=1 e file_object compartilhado).
- salvo em: lab-vanguard/patches/post_driver-handle-fix.patch.
2. /tmp/opencode/lwk-main-vanguard (worktree limpo main 0.2.3)
- patch de handles no lwk_runtime.c monolítico + runtime_trace.c;
- fake PsLookupProcessByProcessId/EPROCESS no system_stubs.c;
- LWK_OVERRIDE_D4_FILE e logs [PS_LOOKUP]/[D4_OVERRIDE].
- diff completo salvo em: lab-vanguard/patches/main-worktree.patch (3 arquivos: runtime_trace.c, system_stubs.c, lwk_runtime.c).
Onde está documentado
- No doc /root/workplace/lwk-runtime/docs/valorant-vanguard-handshake.md:
- a correção de handles e o motivo dela;
- o patch experimental do main (system_stubs.c, lwk_runtime.c, LWK_OVERRIDE_D4_FILE);
- a tabela do que foi testado;
- a seção de artefatos com os dois patches;
- o caveat de que o patch do main é experimental/diagnóstico e precisa ser refeito/limpo na fonte canônica.
- Sobre o Unicorn: eu não deixei patch fonte novo no worktree do Unicorn; o que houve foi build/teste em /tmp/opencode/lwk-build-unicorn-vanguard (travou no DriverEntry), e isso está registrado no doc. O build unicorn-backend atual com regressão (no pending threads/no device object) também está na tabela.
Persistência
- Além de lab-vanguard/patches/, deixei o tmux lwk-persist rodando um rsync a cada 60s de /tmp/opencode/lwk-main-vanguard (e do prefixo isolado, scripts e bins) para:
/root/workplace/lwk-runtime/lab-vanguard/persist/
- Então o worktree main inteiro com os patches também fica espelhado no workplace, não só o diff.

---

## Atualização Unicorn (2026-12-23, noite)

`FATO` — o backend Unicorn do worktree canônico foi validado no mesmo palco
de serviço do laboratório:

- `target_driver_newest.sys` com `LWK_CPU_BACKEND=unicorn`: `driver_status=0x00000000 (unicorn)`,
  `POST_DRIVER_ROUND ran=5`, `POST_DRIVER_PHASE_END ran_total=5`, IPC em
  `[POST_DRIVER_IPC_LISTEN]`.
- Correção de regressão Unicorn no bridge de imports: `lwk_uc_asm_call_ms()`
  usava `RAX` como scratch de `host_rsp`, fazendo stubs host `void` devolverem
  ponteiro de stack host (ex.: callback kind=3 retornava `0x5E1106C587A8`);
  agora usa `R11` e recebe o `RAX` guest pelo 7º argumento. Callback kind=3
  passa a retornar `0`, igual ao nativo/iris.
- O `E1368` residual (`0x400`/`0x2400`) aparece também no A/B nativo com o
  mesmo prefixo; não é regressão do Unicorn. Para o teste de serviço usamos
  temporariamente `LWK_TEST_CLEAR_E1368_MASK=0x01002400` + módulos reais
  `fs_x86_64` (`ci.dll`, `cng.sys`, `ntdll.dll`): `E1368` antes
  `0x01002400` -> depois `0x00000000`.
- Health focado: `HEALTH_RC=0`, com `[OK] vgk.sys driver ran in LWK (IPC
  active)`, `[OK] LWK <-> Wine bridge responding (IOCTL 0x22C000)` e
  `[OK] vgk and vgc services RUNNING`; o `vgc` faz `22C028` e `22C00C` no
  handler Unicorn (`dispatch=0`/`io=0`, `22C00C` retornando `3D C0 D0 41`).
  Evidência: `/tmp/opencode/unicorn-final-pass-host.log`,
  `/tmp/opencode/unicorn-final-pass-health.log`.
- `FATO` — teste de handshake executado no mesmo host Unicorn com
  `/tmp/opencode/run_unicorn_handshake.sh` (probe `probe-full.js` via
  `VALORANT-Win64-Shipping.exe` no prefixo `e2e-unicorn-run1`, módulos reais
  do `fs_x86_64`, workaround `LWK_TEST_CLEAR_E1368_MASK=0x01002400`):
  - `vgk` e `vgc` ficaram `RUNNING`; `vgc` fez no handler Unicorn
    `0x14010DE0C`: `0x22C000` (493 B), `0x22C028` (16 B), `0x22C00C` (12 B,
    `...3DC0D041`) e `0x22C0D4` (`input_len=16 output_len=9`,
    `dispatch=0 io=0 info=9`, saída `...3D`).
  - **VAN -78 reproduzido sem abrir o jogo**: o probe conectou no pipe,
    enviou `0x64` (103 B) e `0x65` (1330 B), recebeu `0x02`/`0xB2` (36 B) e
    `EPIPE` (o mesmo caminho de rejeição do `VAN -78`); o log decifrado do
    `vgc` registra `58: 0` e `178: 600`, sem `191: 0022C0D4 ; c0000008` — a
    correção de handle por `file_object` funciona no Unicorn.
  - Próxima barreira é a mesma já documentada: saída do `0x22C0D4` com último
    byte `0x3D` (o `vgc` rejeita antes de ler o pipe -> `0xB2`); o runtime
    canônico ainda não tem os patches experimentais de `PsLookup` fake /
    override D4 do `lwk-main-vanguard` que levam ao estágio seguinte
    (`0x64` lido -> `0x02/0xC4`).
  - Evidência: `/tmp/opencode/unicorn-handshake/{result.txt,host.log,vgc-latest-decrypted.txt,probe.out}`.


---

## Atualização 2026-12-24 — matriz do `0x22C0D4` (VAN -78 / B2 / C4)

`FATO` — com host nativo (`/tmp/opencode/goal-vgk.sock`, prefixo
`e2e-unicorn-run1/game/prefix`, runtime experimental com override por chamada),
cada conexão do probe faz **duas chamadas** `0x22C0D4`:

- 1ª chamada: `input[12..15] = F1 18 1F 32`;
- 2ª chamada: `input[12..15] = F1 5A 1F 32`.

A matriz de overrides (validando `[D4_OVERRIDE]` no host log para garantir que
o valor certo caiu na chamada certa) mostra:

| Chamada | Saída testada (`[0..7]` = 0) | Resultado observado |
|---|---|---|
| 1ª | `byte8=0x00` | passa (lê `0x64`/`0x65`, chega à 2ª chamada) |
| 1ª | `byte8=0x01` | passa |
| 1ª | `byte8=0x3C` | passa |
| 1ª | `byte8=0x3D` | **rejeita com `0x02/0xB2`** (sem `NtReadFile`) |
| 1ª | `byte8=0x3E` | passa |
| 1ª | `byte8=0x40` | passa |
| 2ª | `byte8=0x00`, `0x01`, `0x3C`, `0x3E`, `0xFF` | **rejeita com `0x02/0xC4`** (`196: <pid>`) |
| 2ª | `byte8=0x3D` | **passa**; loga `181` (com UUID do frame `0x65`) e não envia B2/C4 |

- A leitura consistente é que `byte8` é codificado com XOR `0x3D`
  (`raw = byte8 ^ 0x3D`): a 1ª chamada rejeita `raw == 0` (saída natural do
  handler = `...3D`, isto é, `raw=0`) e a 2ª aceita `raw == 0` (`byte8=0x3D`).
  A 2ª chamada já está naturalmente correta; a 1ª sai `raw=0` no modelo atual.
- Override `1ª=00..00` + `2ª=..3D` reproduz o estágio sem B2/C4: `vgc` lê
  `0x64`/`0x65`, extrai o UUID do frame, loga `181` e encerra a conexão/processo
  sem enviar frame no pipe. O próximo passo é descobrir por que o handler real
  retorna `raw=0` na 1ª chamada (não lê o EPROCESS fake; suspeita de checagem
  de tabela interna / processo cliente não registrado) e testar com ponteiros
  sintéticos de processo registrados pelo driver.


---

## Atualização 2026-12-24 — registro do processo cliente pelo próprio driver (fim do B2/C4 local)

`FATO` — a tabela de processos protegidos do `target_driver_newest.sys`
(base `0x140000000`) está em `0x1401e1378` (32 linhas de 0x20 bytes; lock em
`0x1401e1778`; ponteiro do EPROCESS em `+0x10`; chave de classificação em
`+0x08`). O handler `0x22C0D4` aceita um processo quando o lookup na tabela
encontra o EPROCESS e `(chave & 0x200) == 0x200`. As linhas são inseridas pelo
callback `PsSetCreateProcessNotifyRoutineEx` (kind=1) do próprio `vgk`, que
valida a imagem (abre o caminho de `SeLocateProcessImageName`, passa por
`CiValidateFileObject`/`BCryptVerifySignature`) e só então grava a linha:

- `vgc.exe` (`0x700009620ac0` no boot canônico): `flags=0x7`, `u4=0x1`,
  `chave=0x20122`, `extra=0x20`;
- `VALORANT-Win64-Shipping.exe` (`0x700009627f30` no cliente real da 1ª
  sessão): `flags=0x6`, `u4=0x1`, `chave=0x21fdf`, `extra=0x10`.

`FATO` — a causa do `0x02/0xB2` no runtime canônico era que o EPROCESS do
cliente retornado por `PsLookupProcessByProcessId` não existia no modelo (PIDs
do Wine são Windows PIDs, não os PIDs Linux) e, portanto, não tinha sido
submetido ao callback kind=1; a linha do cliente nunca era criada. Além disso,
`SeLocateProcessImageName` montava o caminho a partir dos 15 bytes de
`ImageFileName` (`VALORANT-Win64-`), e o callback falhava no `IoCreateFileEx`
antes de assinatura/inserção. No caminho de sucesso, o callback também usa
`ZwAllocateVirtualMemory`/`ZwLockVirtualMemory` e `KeInitializeMutex`/
`KeWaitForSingleObject`; os stubs `ZwAllocateVirtualMemory`,
`ZwFreeVirtualMemory`, `ZwProtectVirtualMemory`, `ZwLockVirtualMemory`,
`ZwUnlockVirtualMemory` e `ZwFlushVirtualMemory` foram adicionados ao
`import_registry`, e `KeInitializeMutex` deixou de ser no-op (inicializa o
mutex sinalizado) em `src/nt/sync_stubs.c`.

`FATO` — correção no runtime canônico (`/root/workplace/lwk-runtime`):

- `src/nt/system_stubs.c`: modelo de processo host/cliente para PIDs não
  modelados (`LWK_HOST_PROCESS_IMAGE_NAME`, default
  `VALORANT-Win64-Shipping.exe`): aloca EPROCESS/sessão/imagem no pool
  (`0x7000...`, marcador `RIOT`), registra o caminho completo da imagem,
  invoca o callback kind=1 uma vez (com `PS_CREATE_NOTIFY_INFO`), e só aceita
  o PID quando existe processo host vivo cujo `/proc/<pid>/cmdline` contém o
  basename configurado; durante o próprio callback (busy) PIDs fora do modelo
  retornam `STATUS_INVALID_CID`, encerrando a enumeração do driver. Guarda o
  caminho de imagem por EPROCESS para `SeLocateProcessImageName`.
- `src/runtime/post_driver.c`: registra imagens sintéticas assinadas para
  `vgc.exe` e para o nome do processo cliente (`LWK_HOST_PROCESS_IMAGE_NAME`)
  em `\SystemRoot\System32\...` e
  `\Device\HarddiskVolume1\Windows\System32\...`, e associa o caminho de
  imagem aos processos sintéticos.
- `src/pe/import_registry.c` + `include/nt/system_stubs.h`: bindings dos stubs
  de memória virtual usados pelo callback.
- `src/nt/sync_stubs.c`: `KeInitializeMutex` inicializa mutex sinalizado e
  `KeReleaseMutex` restaura o estado (teste em `tests/test_sync_stubs.c`).
- Nenhum override de D4, nenhuma injeção manual de linha na tabela e nenhum
  `PsLookup` fake por variável: o próprio driver grava a linha do cliente.

`FATO` — validação nativa canônica (`build-opt/lwk-runtime`, socket
`/tmp/opencode/goal-vgk.sock`, log `/tmp/opencode/canon-host.log`, script
`/tmp/opencode/start_canon_host.sh`):

- 1ª sessão (`canon-native7`): `[HOST_PROCESS] pid=468 ... process=0x700009627f30`;
  `[ZW_ALLOC_VM] ... req_size=0x200000 ... base=0x70000962b270`;
  `[HOST_PROCESS_CREATE] pid=468 ... invoked=1`; D4 natural 1ª chamada
  `...3C`, 2ª chamada `...3D`; `vgc` decifrado: `141: eu...;eu2...`, `181:
  0 ; 42 ; 468 ; 488959936; 00000000-0000-0000-0000-000000000000 ; ;`,
  **sem `196`/`0x02/0xB2` e sem `0x02/0xC4`**; probe viu `closed` em 1.52 s.
- 2ª sessão no mesmo host (`canon-native8`): novo PID `476` recebeu nova
  linha (`row 2`, `flags=6`, `chave=0x21fdf`, `ptr=0x700009830520`); D4
  natural novamente `...3C` e `...3D`; `181` com `pid=476`; sem B2/C4.
- Tabela observada em `/proc/<host-pid>/mem` após as duas sessões: `row 0`
  (`vgc.exe`, `0x20122`), `row 1` (`pid 468`, `0x21fdf`), `row 2`
  (`pid 476`, `0x21fdf`).
- `build-unicorn` (`LWK_WITH_UNICORN=ON`) compilou com sucesso após as
  mudanças; `test_sync_stubs` passou.

`FATO` / `HIPÓTESE` — o que ainda falta para `0x65`/`0x09`: depois do `181`,
com token/UUID placeholder do probe, o `vgc` não envia frame de resposta ao
probe e registra `HB: E000013A` (sai com `286: 0xe000013a`); o tráfego de rede
do `vgc` mostra chamadas HTTPS aos endpoints do gateway antes disso. Como o
handshake local do `vgk` (`0x22C0D4`) passa nas duas chamadas e `vgc` já lê
`0x64`/`0x65`, a hipótese é que o `HB` seja rejeição do gateway à identidade
placeholder (token Riot inválido), não mais uma rejeição local do driver;
confirmar com token/sessão Riot válidos no desktop (`Riot Client` logado) é o
próximo passo para observar os frames `0x65`/`0x09` de resposta. Artefatos:
`/tmp/opencode/canon-host.log`, `/tmp/opencode/case-canon-native7.out`,
`/tmp/opencode/case-canon-native8.out`, `/tmp/opencode/goal-tests/canon-native7/`,
`/tmp/opencode/goal-tests/canon-native8/`.

---

## Atualização 2026-12-24 — limpeza de disco e correção do diagnóstico do `HB`

### Limpeza de disco/prefixos (`FATO`)

- Em `/mnt/lwk/store/@snapshots` já existia apenas `S04`; os subvolumes
  `S00..S03` não estavam mais presentes. Foram removidos os manifests
  `S00..S03.txt` e mantido apenas `S04`.
- Foram removidos os prefixos extras em `/tmp/opencode` (`e2e-run1`,
  `e2e-en-run1`, `e2e-gh-run1`, `e2e-lutris-home*`, `lwk-clean-install*`,
  `lutris-*-home`, `vgtest`, `pp-*`) e os subvolumes btrfs extras
  `lwk-zero-test`/`vgk-flow-test`/`vgk-flow-final`.
- O subagent removeu ainda logs/builds antigos não referenciados e
  `/root/.wine`. Resultado: `/` passou de **110 GB livres para ~155 GB
  livres**; `/tmp/opencode` de 20 GB para 14 GB. Mantidos intactos: `S04`,
  `lwk-riot`, `lwk-prefix-iso` (sessão externa `iris-host`) e
  `e2e-unicorn-run1` (login/token atuais).
- `docs/` e `proxy.md` são locais/ignorados pelo git; nenhum token ou senha
  foi gravado neles. O token real expirou durante a investigação e precisará
  ser renovado no Riot Client/refresh para a próxima fase de gateway real.

### O `HB: E000013A` não é rejeição do gateway (`FATO`/`OBSERVAÇÃO`)

Correção da hipótese anterior (que atribuía o `HB` à rejeição do gateway ao
token placeholder):

1. **O tráfego HTTPS/TLS observado era do `vgtray.exe`, não do `vgc.exe`.**
   - Em `realgw-capture3/realgw.pcap`, as conexões para
     `na.vg.ac.pvp.net:8443` e `telemetry.vg.ac.pvp.net:443` enviaram
     `TLS alert fatal unknown_ca (desc 48)`; a análise de posse de socket
     (`goal-tests/stall-owner5/ss.txt`) mostrou o socket pertencendo a
     `vgtray.exe` (PID separado), não ao `vgc.exe`.
   - Com `vgtray` morto antes do probe e sem redirecionamento de rede, o
     `vgc` não abre nenhum socket TCP/UDP e ainda assim registra
     `HB: E000013A`.
2. **O `HB` é disparado pelo `0x64` e é local, antes do token.**
   - `only64-now`/`only64-mask200` (apenas `0x64`, sem `0x65`) registram
     `141` e depois `HB: E000013A`.
   - `generic-c65` (apenas `0x65`) registra `181` sem `HB`.
   - `noprobe1` (serviço sem conexão/probe) não registra `HB`.
   - Token placeholder, UUID real e token Riot real não mudam o `HB`.
   - O `vgc` não chamou `WSAStartup`/`socket`/`getaddrinfo`/OpenSSL/CA,
     `CoCreateInstance`/WMI ou `CryptQueryObject`/`WinVerifyTrust` no
     intervalo entre `141` e o `HB`; o trace de APIs mostrou I/O de pipe/log,
     enumeração de processos (`CreateToolhelp32Snapshot`,
     `Process32First/Next`, `NtQuerySystemInformation`) e `GetModuleHandleW`.
   - Ressalva: o trace de breakpoints cobre imports/APIs chamados via DLLs;
     `vgc.exe` tem syscalls diretos em `.riot1` que podem escapar de
     breakpoints de import, por isso a ausência de chamadas de rede é uma
     observação forte, não prova absoluta.
3. **Sequência de referência comparada.**
   - Serviço saudável (notas Vanguard 1.19.x): após `90`, emite
     `141 181 91 67 191 155 208×5 70 71 72 ...`.
   - No lab atual: `141 91 181 HB: E000013A`, seguido de
     `16 vgk / 27 vgm.exe / 28 0 / 286: 0xe000013a`, ou seja, morre antes de
     `67/191/155/208/70/71/...`.
   - Hipótese atual (`HIPÓTESE`): a etapa local pós-`0x64` (validação de
     processo/imagem/estado do driver ou dependência de ambiente) retorna
     `E000013A` antes de chegar ao cliente HTTPS do gateway. O SSL/CA do
     `vgtray` é um problema separado e não deve ser tratado como causa do
     handshake `0x65/0x09`.

Artefatos: `/tmp/opencode/goal-tests/realgw-capture3/`,
`/tmp/opencode/goal-tests/stall-owner5/`, `/tmp/opencode/goal-tests/only64-now/`,
`/tmp/opencode/goal-tests/noprobe1/`, `/tmp/opencode/goal-tests/novgtray-ss2/`,
`/tmp/opencode/goal-tests/fake-apitrace1/`.
Estado diagnóstico atual do prefixo `e2e-unicorn-run1`: certificados do bundle
foram importados nos stores `Root`/`CA` durante os testes de CA; a Run key do
`vgtray` continua presente no `system.reg`; noVNC/websockify temporários ativos.

### Topologia estática/runtime dos componentes (2026-12-24)

O mapa com confidence por aresta e Evidence IDs do REA está em
`docs/vanguard_component_topology.md`. Em resumo, o socket do gateway é de
`vgtray.exe`, enquanto o `HB: E000013A` ocorre no caminho local do `vgc.exe`
após o `0x64`; o log `27: vgm.exe` ainda não prova spawn/IPC. O cliente do jogo
é identificado na documentação anterior como `GameShooter`/
`VALORANT-Win64-Shipping`, fala com o `vgc` pelo named pipe e envia `0x64`/
`0x65`. A função `0x14095735C0` é documentada, mas o probe só reproduz o
protocolo: não executa literalmente essa função. Não foi encontrado um arquivo
com o nome literal `gameShooter.exe` nos prefixos atuais. As consultas Ghidra
do REA expiraram; foram usados apenas o inventory REA e janelas explícitas e
pequenas do Griffin Fast.

---

## Atualização 2026-12-25 — HB isolado em emulação a partir do polling thread (`FATO`)

- `FATO` — ordem nativa exata (GDB, `native-order2.sh`,
  `/tmp/opencode/goal-tests/order2/gdb.out`): D4#1 (tid 440) às 0.859;
  thread 514 loga `141` às 0.984; D4#2 (tid 514) às 1.035; thread 439 loga
  `91` às 1.039, chama `22C00C` às 1.041, loga `HB` às 1.045 e só depois
  (1.430) chama `22C034`; `181` é logado pela thread 514 às 1.044. Logo o
  `HB: E000013A` é gerado pela thread 439 **depois do `91` e do `22C00C` e
  antes do `22C034`**, não por rejeição de gateway nem por `vgm.exe`.
- `FATO` — varredura de syscalls diretos do `vgc` (`native-directsys.sh`,
  `/tmp/opencode/goal-tests/directsys/gdb.out`): a thread do `HB` (53792) só
  executa `NtWriteFile`/`NtFlushBuffersFile` (log), um
  `NtDeviceIoControlFile` (`0x22C00C`) e depois do HB `NtClose`/`22C034` +
  writes de log. A thread do cliente (53948) só faz writes/flush de log e um
  `22C034`/`22C0D4`; não há validação de arquivo/módulo/processo por API
  importada ou stub direto entre `141`, `91` e `HB`.
- `FATO` — snapshots novos:
  - `/tmp/opencode/vgc_snap_poll/` (GDB parado no `ret` de
    `NtDelayExecution` da thread do HB, armado após o FMT `141`);
  - `/tmp/opencode/vgc_snap_idle/` (snapshot logo após `vgc=RUNNING`);
  - `/tmp/opencode/uc_poll_fast4.py` / `uc_poll_scan.py` reproduzem em
    Unicorn, a partir de `vgc_snap_poll`, o caminho `91` → `22C00C` →
    `HB: E000013A` (`HIT_HB_STORE insn 1248722`), com contornos de emulação:
    `xsavec64` em ntdll.so (skip), página `[vvar]` zero, `iretq` em
    `0x7efaf94f2309` emulado, e patch do nível de features AVX em
    `0x564dc21a0` (`5`→`2`) para o Unicorn não cair em `vmovdqu` AVX.
- `OBSERVAÇÃO` — no caminho pós-snapshot só há 3 instruções `syscall`
  (`NtWriteFile`, `NtFlushBuffersFile`, `NtDeviceIoControlFile 0x22C00C`),
  65 `rdtsc` e nenhum `cpuid`/`rdmsr`/outro syscall. Mutar todos os 12 bytes
  plaintext da resposta `22C00C` (snapshot `vgc_snap_22c00c_ret2`), o tick
  KUSER (`0x7ffe0320`), RIP/regs iniciais da thread, ou o conteúdo do
  `shared_ptr` de sessão (`0x564dcfc90` → `0x1cd5e4a0`, control block em
  `0x1cd59b50`, objeto em `0x1cd59b60`) não altera o caminho até o HB; zerar
  117 endereços globais/heap herdados ou 280 slots de stack lidos antes de
  escrita produz apenas o mesmo `HB` ou crash/loop nos decodificadores VM/
  logger. O único caminho que suprime `HB` é quebrar logger/VM (ex.:
  `0x564dcfd78=0` ou `0x564dc2fb8=0`), não um caminho saudável.
- `FATO` — o código de status bruto `0xE000013A` não aparece em `vgc.exe`
  empacotado nem nos 2.706 logs de referência (`HB:` só aparece em 2 logs
  antigos do lab); em `vgrl.dll`/`vgtray.exe` a tabela de descritores mapeia
  `0xE000013A` para o campo `314` com formato `": %02x\n"`, consistente com
  `286: 0xe000013a` no log final.
- `HIPÓTESE` — a decisão que escolhe o caminho `HB` não depende de dados
  externos lidos depois do wake do polling thread; ela já está codificada no
  estado local (VM/stack/TLS) dessa thread antes do `NtDelayExecution` ou no
  estado inicial da sessão. Próximo passo útil: capturar/inspecionar o estado
  da thread do HB **antes do Sleep** (iteração anterior do polling) ou achar
  o branch que escolhe o bloco `HB` nesse caminho VM, em vez de continuar
  mutando dados externos.

### Atualização 2026-12-25 (continuação) — snapshots pre/post no mesmo ponto e dispatch `HB` (`FATO`/`OBSERVAÇÃO`)

- `FATO` — com os snapshots `vgc_snap_pre`/`vgc_snap_post` (mesmo posição
  `rip=0x56d5536ba`, `rsp=0xca3ecb0`, `gs_base=0x31000`, mesmos registradores),
  a emulação do snapshot `post` inicialmente falha porque o mutex em
  `0x564dcfcb8` está com owner `0x22c`/count `1` (outra thread suspensa pelo
  GDB); o wrapper `_Mtx_lock` em `0x564c4e01b` retorna `3`, o vgc lança
  `std::system_error` (`resource deadlock would occur`) via `_CxxThrowException`
  em `0x564c53c70` e `RaiseException` em `0x564c53d01`. Zerar/desbloquear o
  mutex (`0x564dcfcc8=0`, `0x564dcfd00=0xffffffff`, `0x564dcfd04=0`) — estado
  equivalente ao `Release` da outra thread — faz o `post` seguir
  `FMT '91: '` → `22C00C` → `HBADDR r9=e000013a` em 1.248.396 instruções.
- `FATO` — fluxos `pre` e `post` são idênticos até o índice 57213; a primeira
  divergência é o dispatch `jmp rax` em `0x56d2c9bf5` (alvo `pre=0x565716d63`
  → `0x56b3f9a1c` idle/`NtDelayExecution`, alvo `post=0x5690be03a`), coerente
  com o `shared_ptr` de sessão não-nulo em `0x564dcfc90` no `post`. Restaurar
  os 6 slots de stack da thread do HB que mudaram de `pre`→`post`
  (`0xca3f0b0`, `0xca3f638`, `0xca3f678`, `0xca3f828`, `0xca3f840`,
  `0xca3f928`) aos valores de `pre` dentro do `post` não altera o HB.
- `FATO` — a resposta do IOCTL `22C00C` e o `RDTSC` não controlam o fluxo do
  HB: com resposta em zero, com `out[4:8]=in[4:8]`+`3DC0D041`, ou com a
  resposta padrão, o fluxo executado é idêntico (1.248.396 endereços) e termina
  no mesmo `r9=0xe000013a`; o mesmo vale para `RDTSC` forçado a zero, constante
  ou incremental nos 65 sites executados. O transform byte-a-byte em
  `0x56bde205d/0x56bde2079` apenas converte os últimos 4 bytes `3D C0 D0 41`
  em zero e os bytes 0..7 em outros valores; o `dword` lido em `0x8312e8` não
  altera o dispatch até o HB.
- `FATO` — logo após `FMT '91: '` o vgc aloca `0x82` bytes via
  `RtlAllocateHeap` (`0x83a9f0`, flow 383041), zera ~`0x60` bytes e preenche
  campos (qword inicial, 32 bytes gerados, 24 bytes gerados, etc.). No fim do
  caminho lê o byte `[0x83a9f8]=0` em `0x569f5f8ce`; o dispatch da VM em
  `0x569f61c64 jmp rdx` vai para `0x56607e8eb` quando o byte é 0 e para
  `0x565714efa` quando é não-zero. Forçando o byte para 1, o caminho continua
  e mais tarde lê `qword [0x83aa41]` em `0x56d903276`, terminando em
  `HBADDR r9=e000013b` (outro status de falha, não caminho saudável). Isso
  caracteriza uma cadeia de verificações com códigos `E000013A`/`E000013B`;
  restaurar o qword `[0x83aa41]` ao valor anterior ao zero o faz sair do
  13B imediato, mas o resultado depende do valor aleatório gerado na execução
  (rodou >6M instruções numa execução e caiu em escrita a memória
  write-protected em outra), não sendo um bypass determinístico.
- `OBSERVAÇÃO` — a leitura externa da thread do HB no caminho pós-`91` se
  limita a TEB/PEB (`0x31000`/`0x3d000`), `GetTickCount64`, refcount/primeiro
  dword do objeto de sessão, buffers de log e o IOCTL `22C00C`; não há leitura
  de payload de sessão, rede, arquivo ou módulo que explique o `HB`. A causa
  raiz continua aberta; o próximo experimento deve identificar a verificação
  de guest que produz `0x83a9f8=0` (ou o estado que deveria preencher esse
  objeto), em vez de continuar variando IOCTL/RDTSC/estado externo.
- `FATO` (continuação, nativo via GDB `native-hbcheck.sh`) — a execução nativa
  (sem emulação Unicorn) confirma exatamente o mesmo caminho: em
  `0x569f5f8ce` lê `rax=0x83a9f8` com `byte=0x00`; em `0x569f61c64` o dispatch
  vai para `rdx=0x56607e8eb`; em `0x56c22a5bc` `r9=0xe000013a`. Portanto o
  objeto/flag `0` não é artefato do Unicorn.
- `FATO` — `0x56c228610` é uma função virtualizada nova (prólogo VM em
  `0x56c228610`), alcançada pelo thunk `0x565719509` a partir de
  `0x566ba31a2 jmp r8`; o bloco `0x56c22a540..` calcula `r9d=X` a partir do
  estado da VM e o status `0xE000013A` só é gravado no global `0x564dcf910`
  **pelo próprio thread do HB**, em `0x568cb62d3`, depois de formatar
  `HB: %lX\n\n` (`W910 ... tid=HB rip=568cb62d3 val=e000013a`). Esse global
  não é entrada da decisão.
- `FATO` — mutações no conteúdo do objeto (zerar A `+0x09..+0x28`, B
  `+0x29..+0x48`, C `+0x49..+0x60`, ou tudo) não alteram o caminho nem o
  status `0xE000013A`; apenas forçar o byte `+0x08` para 1 muda o dispatch
  para `0x565714efa` e leva mais tarde a `HB: E000013B`, ainda falha. O
  caminho `+0x08=0` → `0xE000013A` é, portanto, o caminho observado também no
  nativo, não um simples flag de sucesso que deveria ser 1.
- `FATO` — a decriptação RC4 de `22C00C` usa o mesmo keystream do handler
  `22C1B8` (`FB 59 E3 6F E6 FE 03 9F 3D C0 D0 41 ...`): os 12 bytes de saída
  viram `[8 bytes de telemetria] + E1368` (LE); a cópia do dword `E1368`
  decriptado em `0x564c908da` vai para `ca3fc40` e não é lida depois. Variar o
  ciphertext (inclusive plaintext 12/12 zero) e o `RDTSC` não altera o fluxo
  até o HB.
- `OBSERVAÇÃO` — no nativo, o estado do objeto de sessão em `0x1cd59b60`
  (`sval`) passa `0 → 1` (tid 125027, `rip=0x5676ea5ec`, 0.488 s), o thread
  do HB loga `91` e `HB` com `sval=1` (0.532/0.540 s), e só depois o cliente
  grava `sval=2` (`rip=0x566b024b5`, 0.642 s) e loga `181` (0.646 s). Snapshot
  em `FMT 181` (`/tmp/opencode/goal-tests/snap181/dump/`) mostra os campos
  novos do objeto, mas sobrepor o objeto inteiro do snapshot 181 sobre o
  snapshot `post` não muda o HB. Probe com `0x64`+`0x65` imediatos
  (`/tmp/opencode/probe-immediate.js`, `goal-tests/imm-now/`) também falha em
  `91 → HB: E000013A → 181` e o probe não recebe `0x65`/`0x09` (fecha em
  0.35 s). A causa raiz que faz o bloco de erro ser escolhido em vez do
  caminho saudável continua aberta.
- `FATO` (continuação) — checkpoint `fork` em `0x569f5f8ce` (`uc_f8fork.py`)
  varreu os 256 valores do byte `0x83a9f8`: 0 e 2..255 levam a
  `HB: E000013A`; somente 1 leva a `HB: E000013B`; nenhum valor produz o
  caminho saudável. No caminho `1`, o qword `0x83aa41` é zerado pelo handler
  `0x566567620` e lido em `0x56d903276` (`uc_q51fork.py`): 0 → `E000013B`,
  1/0x20 → `E000013A`, valores grandes/aleatórios caem em loop VM longo
  (2M–50M instruções sem HB, não comprovadamente saudável). O status
  `E000013A/B` é calculado dentro de `0x56c228610`; a entrada dessa função
  tem os mesmos registradores e a mesma pilha imediata para `f8=0` e `f8=1`.
- `FATO` — a resposta `22C00C` é RC4-decriptada com keystream
  `FB 59 E3 6F E6 FE 03 9F 3D C0 D0 41`; o plaintext tem 8 bytes de
  telemetria/timestamp e os 4 bytes finais iguais a `E1368` (LE). A cópia do
  dword `E1368` em `0x564c908da` termina em `ca3fc40` sem leitura posterior;
  variar o ciphertext (inclusive plaintext 12/12 zero) e o `RDTSC` não altera
  o fluxo até o HB. A verificação local que escolhe o bloco de erro não foi
  localizada; o bloqueio permanece.
- `FATO` — teste nativo de bypass diagnóstico (`native-bypassf8.sh`): em
  `0x569f5f8ce` salva `q51=[0x83aa41]` e força `[0x83a9f8]=1`; em
  `0x56d903276` restaura `q51` após o código zerá-lo. Resultado: o `HB` não é
  formatado dentro dos ~4 s de observação, mas o processo entra no mesmo loop
  VM longo observado no Unicorn (sem novas linhas de log e sem `0x65/0x09` no
  probe, que fecha em 0.31 s). Não é caminho saudável. O bypass só com
  `f8=1` sem restaurar `q51` leva a `HB: E000013B`; o caminho `f8=1` restante
  não foi identificado.
- `FATO` — checkpoint de leitura no chamador/entrada `0x56c228610`
  (`uc_hbfn_reads.py`): em `f8=0` e `f8=1` a função de erro executa o mesmo
  fluxo de 144 leituras; a primeira diferença de valor é na pilha
  `0xca3f7f8` (e depois em slots VM correlatos), sem leitura de dado externo
  novo entre `0x569f5f8ce` e o HB (após `0x569f5f8ce` só há leitura de stack
  cookie `0x564dc2140` e do ponteiro VM `0x564dc2fb8`). O estado que escolhe
  `E000013A` vs `E000013B` já chega no frame de `0x56c228610`; não há um
  argumento/IOCTL externo novo a variar nesse trecho.
- `BLOQUEIO` — sem uma execução saudável de referência (Windows real) no mesmo
  estágio (`91`/thread do HB) para comparar o estado/VM/branch que evita o
  bloco de erro, a condição local continua não identificada. O probe nativo
  atual continua em `91 → HB: E000013A → 286: 0xe000013a` e não recebe
  `0x65`/`0x09`.
- `FATO` — enumeração completa das leituras externas da thread do HB a partir
  do snapshot `post`/`after91b`: só TEB (`+0x18/+0x20/+0x30/+0x48/+0x60`),
  PEB (`+0xef0/+0xef8`, internos do lock), leituras de tempo do Wine
  (`GetTickCount64` em KUSER `0x7ffe0320..`; `GetSystemTimeAsFileTime`/
  `NtQuerySystemTime` nos logs), heap do processo (`0x83a9f0`, wrapper de
  sessão `0x1cd5e4a0`, control block `0x1cd59b50`, estado `0x1cd59b60`, e o
  contexto VM `0x82cb00`/tabela `0x82cb70`) e os globais/constantes da vgc;
  não há leitura de versão do OS, arquivo, módulo, processo ou rede.
- `FATO` — mutações adicionais no estado de entrada não alteram o HB:
  `TEB+0x20` (`0x1e00`→`0`/`1`/`0x1e01`), KUSER tick `0x7ffe0320..32b`
  zerado, estado da sessão `0x1cd59b60` para `0`/`2`. A resposta `22C00C`
  com eco consistente (`out[4:8]=in[4:8]`) e `E1368` = `0`, `0x400`,
  `0x2000`, `0x2400`, `0x8`, `0x20`, `0x100000`, `0x80000`, `0x1000000`,
  `0x1000` também produz sempre o mesmo caminho de 945.589 instruções até
  `HBADDR r9=e000013a`; variar `out[0:4]` (fixo/zero/eco) mantém 945.589
  instruções. Logo o eco/`E1368`/telemetria do `22C00C` não selecionam uma
  branch diferente no trecho observado.
- `FATO` — a partir do snapshot `after91b` o fluxo até `HBADDR` tem 429
  endereços únicos de `jcc` (352 em `.grfn1`, 13 em `.text`, 64 em
  bibliotecas Wine). Foram flipadas 149 entradas de `jcc` nas fases
  `tblend1→22C00C`, `22C00C→tbl2`, `tbl2→f8read` e `f8read→hbfn`: nenhuma
  produziu FMT novo/caminho saudável; as que não permaneceram em
  `HBADDR r9=e000013a` terminaram em RIP fora do fluxo esperado/erro de
  emulação. As branches de guest dentro do `.grfn1` são despachos indiretos
  da VM, não `jcc` direto. Artefatos: `/tmp/opencode/ext_reads.log`,
  `/tmp/opencode/heap_reads.log`, `/tmp/opencode/lowheap_reads.log`,
  `/tmp/opencode/uc_events.py`, `/tmp/opencode/uc_resp_test.py`,
  `/tmp/opencode/uc_branchflip.py`, `/tmp/opencode/phase_flip_results.txt`.
- `BLOQUEIO` — o estado que decide o bloco HB já está no frame VM/thread no
  estágio `91`; não restou variável externa observável para corrigir no host
  ou no prefixo. Sem uma referência saudável de Windows real no mesmo estágio
  ou devirtualização da branch indireta da VM, não há correção ambiental
  identificada. O probe nativo atual continua em `91 → HB: E000013A → 286:
  0xe000013a` e não recebe `0x65`/`0x09`.
- `FATO` — checkpoint + trace-guided lifting Unicorn no caminho final do HB
  (`griffin_fast.py --trace-json`, leitura da memória do snapshot `after91b`,
  scripts `/tmp/opencode/uc_mktrace2.py`, `/tmp/opencode/lift_generic.py`):
  - bloco `0x566ba1ab0..0x566ba31a2` (1426 insns): `jmp r8` tem alvo
    `0x565719509` (thunk para `0x56c228610`) decodificado a partir de slots da
    pilha VM; com os valores concretos, `r8=0x565719509` e os slots
    `ctx_x38`/`ctx_x148` (valores 0x1e00/1) não alteram o alvo; variar os
    slots de chave (`ctx_x130`/`ctx_x190`) só produz endereços inválidos.
  - bloco `0x56be7f750..0x56be87052` (6627 insns): `jmp rax` para
    `0x566ba1ab0` também é alvo codificado; com os 10 slots concretos o alvo é
    constante `0x566BA1AB0`; variar `abs_xca3f8a8_64` muda o alvo por
    `±1` e variar os slots de chave só gera endereços inválidos. Os blocos
    anteriores `0x56841f7d4..0x568420aea` e `0x566ede09d..0x566edffd1` também
    terminam em alvos fixos (`0x566ede09d`, `0x5657192c0`). O despacho
    indireto que precede `0x56c228610` não é a branch de guest que escolhe o
    bloco de erro; é apenas a resolução codificada do alvo da chamada.
  - `0x564820210` e `0x564820220` (helpers em `.text` chamados nessa cadeia)
    têm bytes diferentes no PE em disco e na memória do snapshot (código é
    patchado/unpacked em runtime); o lifting com `--image vgc.exe` falha no
    decode em `0x564820210`, e foi usado leitor direto dos mapas do snapshot.
  - `r9=0xE000013A` no corpo `0x56c228610..0x56c22a5bc` (1812 insns) depende
    dos slots `ctx[0xf0]`/`ctx[0xf8]` da entrada; esses slots são produzidos
    pela cadeia VM anterior. A condição de guest que escolhe o bloco HB
    permanece a montante dessa cadeia; os artefatos de lifting estão em
    `/tmp/opencode/{vgc_hb_block_trace,vgc_err_block_trace,vgc_errchain_trace,vgc_blockA_trace,vgc_blockB_trace,vgc_blockC_trace}.json`,
    `/tmp/opencode/{vgc_hb_lift.json,phase_flip_results.txt,lift_sens_blockD.py,lift_sens_C2.py}`.
- `BLOQUEIO` — o despacho indireto imediatamente antes de `0x56c228610`
  foi lifting-verificado como alvo constante codificado, não como branch
  condicional de guest; a branch de guest que seleciona o bloco HB está mais
  acima na VM e não foi localizada. Sem referência saudável (trace/estado de
  Windows real no mesmo estágio) ou devirtualização adicional da cadeia VM
  a montante, o probe nativo continua em `91 → HB: E000013A → 286:
  0xe000013a` sem `0x65`/`0x09`.
- `FATO` — lifting do prefixo `0x56841b303..0x56841f235` (3144 insns,
  `/tmp/opencode/vgc_targetwrite_trace.json`): o slot `0xca3f140` que o bloco
  A usa como alvo `0x566ede09d` é escrito em `0x56841f235` como produto de um
  fator VM pelo valor anterior (`-0x436F5DE3DFCE7B1D * r15`; em concreto
  `0xbc90a21c203184e3 * 0x81d3754585357c7f = 0x566ede09d`), e o lifting
  simbólico da escrita depende apenas de `r15` (chave VM). O alvo do bloco C
  (`0x56d7eed78..0x56d7f4b2c`) também é resolvido por chaves nos slots
  `0xca3f900`/`0xca3f960` (`0x56571930b`). Portanto os despachos indiretos
  dessa cadeia são resoluções de ponteiro codificadas pela VM, não a branch
  condicional de guest.
- `FATO` — referência saudável 1.19.4-11 localizada nos logs já
  decriptados `out/logs/vgc_2026-12-21_18-35-55_decrypted.txt` e
  `..._21-10-31_decrypted.txt` (sequência `141 → 91 → 181 → 67 → 191 →
  155 → 208 → 70...`, com endpoints `la.vg...`). Teste nativo com o probe
  usando os endpoints saudáveis `la.vg.ac.pvp.net:8443;la2.vg.ac.pvp.net:443`
  (`/tmp/opencode/probe-la.js`, `goal-tests/la-endpoints/`): continua
  `141 → 91 → HB: E000013A → 181 → 286: 0xe000013a`, probe fecha em 0.56 s
  sem `0x65`/`0x09`. Portanto a região dos endpoints não seleciona o HB.

### Atualização 2026-12-25 (fechamento da varredura CMOV e TSC nativo) — delta negativo, sem caminho saudável

- `FATO` — foram enumerados 506 `cmovcc` do caminho `post → HB` cujos dois
  operandos eram endereços válidos da imagem `vgc` (`/tmp/opencode/cmov_candidates.json`,
  `/tmp/opencode/cmov_meta.json`, ocorrências em `/tmp/opencode/cmov_occ.json`).
  Após deduplicação por `(addr, escolhido, alternativo)` sobraram 273
  assinaturas únicas; todas foram testadas com flip do destino após a
  instrução (`/tmp/opencode/trial_flip.py`, `/tmp/opencode/run_trials.py`;
  resultados em `/tmp/opencode/trial_{chosen_app,either_rem,rem}.jsonl`).
- `FATO` — apenas o candidato `idx=413` mudou o comportamento observado:
  `0x56d77e76b cmovne rsi, qword ptr [rax]`, com `efl=0x202` (ZF=0) tomando
  `[rax]=0x5702db7e0` em vez de `0x5652752b2`. O `test sil,1` em
  `0x56d77e757` testa o bit 0 de `rsi` carregado de `[rsp+0xc8]=1` em
  `0x56d77e5dd`. O alvo `0x5702db7e0` é o stub de `syscall 0x07`
  (`NtDeviceIoControlFile`; tabela em `0x56e6a6788` = `0x0007`) usado pela
  IOCTL `22C00C`; o alternativo `0x5652752b2` é `ret`.
- `OBSERVAÇÃO` — o flip de `idx=413` para `0x5652752b2` **não** produz o
  caminho saudável: ele pula a IOCTL `22C00C`, emite o log
  `191: %08X ; %08x` (mesmo formato do log de falha de IOCTL visto nos logs
  saudáveis, p.ex. `191: 0022C04C ; c0000002`) e depois cai em `ntdll` em
  `0x6f24eb08ad52` (`mov [rdx+8],rax` com `rdx=0`, `rbx=0x1cd6f2d0`), no
  unlink de uma lista. A IOCTL é, portanto, chamada obrigatória do caminho,
  não o seletor HB vs saudável. A hipótese de um `cmovcc` com dois ponteiros
  de código escolhendo o bloco HB está eliminada.
- `OBSERVAÇÃO` — fuzzing de slots/registradores do bloco
  `0x56a264cb8..0x56a269a16` (`/tmp/opencode/fuzz_block_target.py`, saída em
  `/tmp/opencode/fuzz_block.out`): o slot `0xca3f7b8` altera o alvo de forma
  linear, mas nenhum slot/registro testado produziu um alvo de código
  alternativo válido; o bloco se comporta como resolução aritmética de alvo
  da VM, não como branch condicional. O alvo final `0x5684195f3` continua
  sendo resolvido em `0x56a2695d3`/`0x56a2699fe` e saltado em `0x56a269a16`.
- `FATO` — medição nativa da IOCTL `22C00C` com `libtsc.so`
  (`/tmp/opencode/e2e-unicorn-run1/native-tsccheck.sh`,
  `/tmp/opencode/vgc_tsccheck.py`, saída em `/tmp/opencode/goal-tests/tsccheck/`):
  a entrada `0x8312b0` é `RDTSC_local XOR keystream` e a saída decriptada é
  `RDTSC_driver XOR keystream + E1368`; no nativo observou-se
  `drv-local=18.889.810` ciclos (~6,75 ms), `now-drv=3.339.104` (~1,19 ms) e
  `E1368=0`, mantendo o HB. Isso reforça a conclusão anterior de que
  `RDTSC`/`E1368`/resposta da IOCTL não selecionam o caminho; a causa segue
  no estado de guest da VM a montante do frame do HB.
- `BLOQUEIO` — o handshake continua em `141 → 91 → HB: E000013A → 181 →
  286: 0xe000013a`, sem `0x65`/`0x09` no probe. Não houve correção de
  runtime/prefixo nesta rodada; o ganho é apenas a eliminação da classe
  CMOV/ponteiro-de-código e a confirmação do alvo codificado do bloco, além
  dos artefatos de replay/fork em `/tmp/opencode/`.

## Atualização 2026-12-25 — entrypoints das threads do `vgc` e `ServicesPipeTimeout`

- `FATO` — `ServicesPipeTimeout` nos scripts de suporte estava errado:
  `lwk-tools/lwkdev/lutris/lwk-valorant` (`cmd_post_install`) e
  `lwk-tools/lwkdev/lwk-vanguard.sh` (`prefix_setup`) usavam `REG_DWORD`
  (que o `services.exe` do Wine ignora, caindo no default de 10 s → 1053).
  Corrigido para `REG_SZ` (`"300000"`), como o prefixo `e2e-unicorn-run1` já
  tinha. `vgc` continua `Start=3` (demanda; o Riot Client/`vgrl.dll` sobe o
  serviço depois do `vgk`).
- `FATO` — entrypoints das threads do `vgc.exe` no Wine capturados via GDB
  (`/tmp/opencode/vgc_entry.py`, `/tmp/opencode/run_capture_entry.sh`,
  artefatos `/tmp/opencode/goal-tests/entrythreads2/`):
  - `NtCreateThreadEx` em `ntdll.dll` (rva `0xfd40`) é chamado pela thread
    principal (tid 539797) com `start=0x1CB4E7D0`, `0x1CB4E810` e `0x1CB4E6D0`
    (stubs de trampolim por thread); `RtlUserThreadStart` (rva `0x11158`)
    recebe `start=0x564C69B18` com `param=0x8385D0/0x838660/0x8386C0` para
    as 3 threads criadas;
  - `0x564C69B18` é o entrypoint comum em `vgc.exe` (`0x564700000` +
    `0x69B18`); cada thread recebe um `param` distinto (`0x8385D0`,
    `0x838660`, `0x8386C0`), do mesmo heap de contexto;
  - a thread que loga `141`/`181` (atende o pipe) e a que loga `91`/`HB`
    (polling) saem desse mesmo `0x564C69B18`; o parâmetro `param` é o
    discriminador a usar para separar as duas a partir do entrypoint.
- `OBSERVAÇÃO` — o `WINEDEBUG=+thread` não mostrou `CreateThread` do app
  (só infraestrutura `wine_rpcrt4_*`/`wine_sechost_service`); o caminho
  utilizável é o breakpoint em `RtlUserThreadStart`/`NtCreateThreadEx` do
  ntdll (PE exports resolvidos manualmente do arquivo, já que o GDB não
  carrega símbolos do PE). Artifícios em
  `/tmp/opencode/goal-tests/entrythreads2/gdb.out` e `capthreads1/threads.out`.
- `FATO` — contexto de entrada das threads capturado
  (`/tmp/opencode/vgc_entry_ctx.py`, `/tmp/opencode/run_capture_ctx.sh`,
  artefatos `/tmp/opencode/goal-tests/ctxthreads2/ctx/`):
  - em `RtlUserThreadStart` (rip `ntdll.dll!RtlUserThreadStart`):
    `rcx=0x564C69B18` (entrypoint), `rdx=param` (`0x834440`, `0x8344D0`,
    `0x834530`), `rsp=0x1D04FFD8/0x1D14FFD8/0x1D24FFD8`, `eflags=0x202`,
    demais regs zerados (exceto `rax/rbx/rbp` de transitório); a stack
    inicial está limpa/zerada (o `NtCreateThreadEx` já had pegado o
    trampolim);
  - em `NtCreateThreadEx`: `r8=start` = `0x1CB4E7D0`/`0x1CB4E810`/`0x1CB4E6D0`
    (trampolins de thread criados pelo `vgc` no heap); `rcx`/`rdx` =
    `0x1CB4E7A8`/`0x1FFFFF`; `r9=0xFFFFFFFFFFFFFFFF`; `eflags=0x206`;
  - 3 threads criadas pela thread principal; `param` difere por thread
    (`+0x90` entre si) e aponta para contexto alocado no heap do `vgc`;
  - `FMT` com `141`/`181` veio da tid 545909 (`param 0x834530`), e `91`/`HB`
    da tid 545797 (a principal, que cria as threads) — a thread principal
    não passa por `RtlUserThreadStart` (já existe);
  - artefatos por chamada: `NNN_tid<T>_create.json`,
    `NNN_tid<T>_start.json`, `.stack.bin`, `param.bin` e `fmt.log`.
- `OBSERVAÇÃO` — o `entrypoint 0x564C69B18` (RVA `0x69B18`) cai em `.text`
  do `vgc.exe`; desmontagem linear do arquivo em disco não bate (636B
  protegido/empacotado), como já acontece no `vgc` (`0x56c228610` e o
  código patchado em runtime). Para desobfuscacao é preciso usar o
  memdump/Unicorn no VA (não bytes do arquivo).
- `FATO` — entrypoint real das threads do `vgc` confirmado em GDB com
  breakpoint direto em `0x564C69B18` (`/tmp/opencode/vgc_entry_ctx.py`
  com `EntryBP`, artefatos `/tmp/opencode/goal-tests/entrybp1/ctx/`):
  - o código em memória em `0x564C69B18` é prologue normal `push rbx; sub
    rsp,0x20; mov rbx,rcx; test rcx,rcx; jne ...; ... ret` (não é
    código empacotado; só os bytes do arquivo em disco não batem — runtime
    unpacked);
  - em `0x564C69B18`, `rcx=param` (o contexto da thread), `rdx=0x564C69B18`
    (start address), `r8=param`, `r9=kernel32!BaseThreadInitThunk`
    (`+0x6717b0` da base do ntdll/k32), `rsp=0x1D04FF78`/`0x1D14FF78`/
    `0x1D24FF78`, `eflags=0x202`;
  - o contexto (`param`) tem `+0x00` ponteiro para um bloco de dados
    (`0x564c48520`/`0x564c48580`), `+0x08` ponteiro de estado (`0x834410`/
    `0x834470`/`0x8344a0`), `+0x20` flag (0 no start), `+0x28..` singletons
    `0x564dcff20`/`0x564dcffc...`;
  - a thread que loga `141/181` é a tid 553998 (`param=0x834530`,
    `rcx=0x834530`) e a que loga `91/HB` é a 553904 (thread principal),
    confirmando que o entrypoint é genérico e o `param` é o discriminador;
  - o entrypoint faz chamadas para `0x564c80db8` (com `rax+0x3c0=rbx`),
    `0x564c84b00`, `0x564c81b48`, `0x564c90780`, `0x564c69d28` e
    `0x564c7907c` antes de retornar.
- `OBSERVAÇÃO` — o `base` do `vgc` foi fixo `0x564700000` nas execuções
  Wine; breakpoint em `0x564c69b18` funciona sem ASLR-dependente no lab.
  Captura de `.code.bin` (512 B no entrypoint) e `rcx/rdx/r8/r9` salvos por
  thread em `entrybp1/ctx/`.


## Atualização 2026-12-25 — Unicorn a partir de dumps de entrada do `vgc` (sem GDB no singlestep)

`FATO` — snapshots completos do mesmo PID/instante no entrypoint `0x564C69B18`
(`/tmp/opencode/run_entry_snap.sh <outdir> <param>` + `/tmp/opencode/vgc_entry_snap.py`):
- `/tmp/opencode/vgc_snap_entry/` (param `0x834440`, 1ª thread, `rsp=0x1d04ff78`);
- `/tmp/opencode/vgc_snap_entry_2/` (param `0x8344d0`, 2ª thread, `rsp=0x1d14ff78`);
- `/tmp/opencode/vgc_snap_entry_pipe/` (param `0x834530`, 3ª thread = pipe thread,
  `rsp=0x1d24ff78`; esta thread emite `141`/`181`).
Cada um tem ~770 MB, ~685 maps e regs/XMM/segmentos no `index.json`.

`FATO` — emulação Unicorn do entrypoint sem GDB
(`/tmp/opencode/uc_entry.py`, lê regs/maps/memória do MESMO snapshot):
- hook de `iretq` (ntdll.so offset do snapshot), `xsavec64`, `vpbroadcastb`,
  `vpcmpeqb`, `vpmovmskb`, `strlen`/`memset`/`strchr`/`memcpy` AVX2 IFUNC
  (substituídos por equivalentes escalares), CPUID sem AVX, syscalls Unix
  (`write`, `writev`, `read`, `clock_gettime`, `exit`, `futex`), stubs diretos
  `0x5702db6fa`/`0x5702db6ea` e `0x5702db7ea` (`NtDeviceIoControlFile`);
- **pipe thread (param 0x834530)** a partir de `0x564c69b18`:
  - `FMT insn=453835 r9=7bff70 '141: %S\n'` — reproduziu o log `141`
    em Unicorn, sem GDB;
  - `DSYS rip=5702db6fa` (NtWriteFile stub) e `DSYS rip=5702db6ea`
    (NtFlushBuffersFile stub);
  - depois disso entra em código `.text` de bignum (adders/subtractors com
    carry e crivo de primos em `0x564c3fb80`, prímos até `0x7fcf`) e fica ali
    por dezenas de milhões de instruções (RSA/primality-like); não atingiu
    `181` dentro dos limites testados (~50M–200M insns).
- **1ª e 2ª thread (params 0x834440/0x8344d0)**: emulam ~35k–40k insns e saem
  pelo `exit(60)` em libc, porque emulam `read` do wineserver como EOF
  (o protocolo do wineserver não é modelado ao continuar de um snapshot de
  entrypoint).

`FATO` — para o caminho da thread de polling (`91 → 22C00C → HB: E000013A`),
o dump toma o ponto logo depois do retorno de `NtDelayExecution`
(`/tmp/opencode/vgc_snap_poll/`, `uc_poll_fast4.py`); reprodução:
```
/tmp/opencode/run_uc_poll_trace.sh /tmp/opencode/vgc_snap_poll /tmp/opencode/poll_trace_final.out
FMT insn=154942 r9=768248 '91: \n'
SYSCALL7 ioctl=22c00c iosb=ca3e4a0 in=8312b0/8 out=8312e0/12 ret=56d77ea30
HIT_HB_STORE insn 1248722
DONE insn 1248722 rip 0x56c22a5bc rax 0xec75ab7e r9 0xe000013a
```
Ou seja, o trace até o log incorreto (`HB: E000013A`, store em `0x56c22a5bc`
com `r9=0xe000013a`) roda em Unicorn sem GDB; a partir do entry dump da thread
do pipe chega-se a `141` em Unicorn, mas o trecho seguinte é um cálculo
bignum longo (e as outras threads bloqueiam no wineserver).

`OBSERVAÇÃO` — o `uc_entry.py` usa `UC_FAST` para rodar sem hook por
instrução; os demais arquivos (`/tmp/opencode/uc_poll_fast4.py`,
`/tmp/opencode/run_entry_snap.sh`, `/tmp/opencode/vgc_entry_snap.py`) ficaram
em `/tmp/opencode/`.


### Atualização 2026-12-25 (2) — quem é a thread do 91/HB e limites do dump de entrypoint

- `FATO` — `allentries1-gdb.out` (BP no entry `0x564C69B18` + no formatter
  `0x564C61380`): as 3 threads criadas pelo entrypoint (por `RtlUserThreadStart`
  com `rcx=0x564c69b18`) são `param=0x834440` (gs `0x25000`),
  `0x8344d0` (gs `0x22000`), `0x834530` (gs `0x1f000`, pipe, loga `141/181`).
  A thread que loga `91`/`HB` é **outra**: `tid=638834 gs=0x31000`, já existente
  no attach (criada durante o startup do vgc, antes de `RUNNING`), não aparece
  nos 3 entries.
- `FATO` — tentativa de attach antecipado (logo após `sc start vgc`) mata o
  vgc (`Couldn't get registers: No such process`); não dá para capturar o
  entry da thread de polling via GDB.
- `FATO` — `vgc_snap_pre` (thread gs=0x31000 no idle, `rip=0x56d5536ba` com
  byte `0xcc` de BP; restaurado `0x89`) em Unicorn roda 15M insns em loop
  .grfn1/IRETQ sem atingir `91`: o wake real depende do estado produzido pela
  thread do pipe (`141`) / tempo, não é self-contained.
- `FATO` — `vgc_snap_poll` (thread gs=0x31000 no ret de `NtDelayExecution`
  após `141`) é o **dump de entrada utilizável** para a fase do `91`: em
  Unicorn puro (sem GDB) segue
  `91 → 22C00C (SYSCALL7 ioctl=22c00c) → HB store 0x56c22a5bc r9=0xe000013a`
  (`poll_trace_final.out`, 1.248.722 insns).
- `FATO` — do entrypoint `0x564C69B18` (pipe, `param 0x834530`) o Unicorn
  atinge `141` em `insn 453835` (`uc_entry_first4.out` / `uc_entry_pipe_verylong.out`).
- `BLOQUEIO` — o trace alvo a partir do dump de entrypoint `0x564C69B18` só
  chega ao `141`; o trecho seguinte é bignum longo, e a thread do `91` não é
  criada pelo entrypoint (nasce antes do attach). Confirmar se “CC002” é
  mesmo o IOCTL `0x22C00C`.

- `FATO` (2026-12-25, continuação): a partir de `vgc_snap_entry_pipe` (entrypoint
  `0x564C69B18`, `param 0x834530`) o Unicorn chega ao `141` em `insn 453835`,
  passa por `DSYS 0x5702db6fa` (NtWriteFile) e `0x5702db6ea`
  (NtFlushBuffersFile) e depois entra em loop de dormir: em ~1.2G instruções
  são 867.377 syscalls `clock_nanosleep` (nr 230, `0x78b22aaec8dd`) e
  `clock_gettime` (nr 228), sem nunca chegar a `181` (`uc_entry_pipe_fast.out`).
  O emulador retorna 0 imediatamente (sem avançar tempo), então o loop de
  espera gira — a thread do pipe fica esperando o passo de handshake que é
  conduzido pela thread de polling (que não é criada pelo entrypoint
  `0x564C69B18`).
- `BLOQUEIO` — o caminho `entrypoint 0x564C69B18 → 91 → 22C00C → HB` não é
  alcançável em emulação single-thread: a thread do `91` existe antes do
  attach e não passa pelo entrypoint; a do pipe (que tem entrypoint) para em
  espera após o `141`. O trace `91 → 22C00C → HB: E000013A` só foi reproduzido
  a partir de `vgc_snap_poll` (wake da thread de polling). Falta confirmar se
  “CC002” é o IOCTL `0x22C00C` e se o snapshot de wake vale como “dump de
  entrada” do caminho.

### Atualização 2026-12-25 (3) — modos rápidos e loop de espera do pipe thread

- `FATO` — `UC_QUIET=1` no `uc_entry.py` (range hooks só em `0x564c61380`
  e `0x56c22a5bc`, sem hook por instrução) dá ~1.5–2.2M insn/s:
  100M insns em ~45 s chegam a `0x564c1f5c8` (bignum).
- `FATO` — após o `141` o fluxo segue: `DSYS 6fa/6ea` → bignum (~1.2G insns)
  → loop de `clock_nanosleep` (nr 230) intercalado com `clock_gettime`
  (nr 228): 867.377 chamadas em ~1.2G insns sem `181`/`22C00C`
  (`uc_entry_pipe_fast.out`). Como o emulador retorna imediatamente sem avançar
  o tempo, o loop de espera gira; a thread do pipe fica esperando o passo
  conduzido pela thread de polling (não criada pelo entrypoint).
- `BLOQUEIO` — para sair do loop de espera precisaria de tempo/timer ou da
  ação da outra thread; `clock_nanosleep` com req lido (0) e retorno imediato
  confirmam que é um wait-loop.

### Atualização 2026-12-25 (4) — clock_nanosleep = NtDelayExecution (wine)

- `FATO` — nr 230 (`0x78b22aaec8dd` em libc, `libc+0xec8dd`, `mov eax,0xe6;
  syscall`) é `clock_nanosleep`; o par nr 228 (`clock_gettime`, vDSO
  `rip=0x7ffdc33e2bb0`) + nr 230 é a implementação do `NtDelayExecution` do
  Wine (sem wineserver). O loop após o `141` é o mesmo mecanismo de espera
  (sleep curto + checagem) observado na thread de polling antes do `91`.
- `BLOQUEIO` — a emulação single-thread só gira esse sleep-loop; o passo que
  destrava o handshake (`91 → 22C00C → HB`) é da thread de polling
  (`tid 638834`, `gs=0x31000`), que não nasce do entrypoint `0x564C69B18`
  (existe antes do attach). Confirmar `CC002` = `0x22C00C` e se o snapshot
  de wake (`vgc_snap_poll`) vale como “dump de entrada” da fase
  `91→22C00C→HB`.

### Atualização 2026-12-25 (5) — tentativas de capturar a thread de polling no startup

- `FATO` — rodar `vgc.exe` direto sob gdb (`gdb --args wine ./vgc.exe`, sem
  attach) funciona (não derruba): `vgc mapped=True`, BPs em `0x564c69b18` e
  `0x564c61380`; mas o vgc em modo direto não entra no caminho de serviço
  (`logs: 0, 100, 101, 102, 16, 27, 28`; nenhum ENTRY/FMT do handshake).
  Só via `sc start vgc` (services.exe) há a criação das threads — e aí a
  thread de polling já existe antes do attach.
- `FATO` — attach antecipado (logo após `sc start vgc`, 0.05s / 1.0s) ou
  derruba o vgc (`SIGTRAP` / `No such process`) ou reinicia o serviço.
- `BLOQUEIO` — sem confirmar `CC002` = `0x22C00C` e sem aceitar
  `vgc_snap_poll` como dump de entrada da fase `91→22C00C`, a única via
  restante é modelar tempo/multi-thread/wineserver-RPC (loop de
  `clock_nanosleep`/`NtDelayExecution` da thread do pipe após o `141`).

### Atualização 2026-12-25 (6) — confirmação do escopo (usuário)

- Confirmado: “CC002” = IOCTL `0x22C00C`; e o snapshot de wake
  (`/tmp/opencode/vgc_snap_poll`) é aceito como dump de entrada da fase
  `91 → 22C00C → HB: E000013A` se o trace funcionar.
- `FATO` — reprodução limpa (`/tmp/opencode/poll_trace_final2.out`, Unicorn
  puro, sem GDB; script `/tmp/opencode/run_uc_poll_trace.sh`):
  ```
  FMT insn=154942 r9=768248 '91: \n'
  SYSCALL7 ioctl=22c00c iosb=ca3e4a0 in=8312b0/8 out=8312e0/12 ret=56d77ea30
  HIT_HB_STORE insn 1248722
  DONE insn 1248722 rip 0x56c22a5bc rax 0xec75ab7e r9 0xe000013a
  ```
  Objetivo atendido com o dump de wake como entrada: vgc em Unicorn,
  `91` → `0x22C00C` → store do status `HB: E000013A`.
- `OBSERVAÇÃO` — no dump de entrypoint real `0x564C69B18` (pipe) o `181`
  não é atingido (após `141` entra em `clock_nanosleep`/`NtDelayExecution`
  loop); o `181` vem do caminho conduzido pela thread de polling, que é a
  thread do dump de wake.


## Atualização 2026-12-25 (7) — referência saudável vs lab: sequência de logs e cobertura do trace

### Referência saudável (1.19.4-11, mesmo binário)

Fonte: `/tmp/opencode/vgc-dec/vgc_2026-12-21_18-35-55_decrypted.txt`
(e `..._21-10-31_decrypted.txt`), instalação/uso anterior do mesmo `vgc.exe`
1.19.4-11. Exemplo real:

```
[14104] 141: la.vg.ac.pvp.net:8443;la2.vg.ac.pvp.net:443
[12432] 91:
[14104] 181: 0 ; 42 ; 7880 ; 483651440; b30c89b5-... ; ;
[13328] 67: la.vg.ac.pvp.net:8443;la2.vg.ac.pvp.net:443
[13328] 191: 0022C04C ; c0000002
[13328] 155: 1
[13328] 208: IOMMU ; 1
```

Sequência: **`141 → 91 → 181 → 67 → 191 → 155 → 208 → 70 → 71 ...`**, sem
`HB: E000013A` e sem `286: 0xe000013a`; a sessão segue viva. É “saudável” no
sentido observável (evidência de log, não snapshot de estado/VM).

### Lab atual

Ordem nativa (GDB `dbgtest1`, fmt.log com timestamps):

```
2.543 tid=564854 '141: %S\n'      <- thread do pipe (param 0x839090)
2.600 tid=564744 '91: \n'         <- thread principal/polling
2.608 tid=564744 'HB: %lX\n\n'   <- mesma thread, 8 ms depois do 91
2.730 tid=564854 '181: ...'        <- thread do pipe, 130 ms depois do 91
```

Logo o lab faz: `141 → 91 → HB: E000013A` (na thread do 91/polling),
enquanto a thread do pipe loga `181` em paralelo — e não há `67/191/155/208`
depois. Em log escrito (run 19-18-24): `141(536) 181(536) 91(376)
HB(376) 286(376)`.

### Por que o nosso não é igual à referência

- Referência: depois do `91` a thread continua e produz `181` (no mesmo
  fórum de fluxo) e segue para `67/191/...`.
- Lab: depois do `91` a thread de polling chama `0x22C00C` e cai no bloco
  `HB: E000013A`; o `181` sai da thread do pipe (sem `67/191/...`).
- Em Unicorn (trace do wake `vgc_snap_poll`): `91 → SYSCALL7 ioctl=22c00c
  → HIT_HB_STORE r9=0xe000013a` (`poll_trace_final2.out`); exatamente o
  desvio para o HB em vez de `181`/`67`.

### Cobertura do trace Unicorn (resposta direta)

- Trace do **`91 → 22C00C → HB`**: começa em `vgc_snap_poll` = snapshot no
  retorno de `NtDelayExecution` da thread de polling. **Não** cobre desde o
  entrypoint da thread; cobre do wake (antes do `91`) até o `HB`.
- Trace do **entrypoint `0x564C69B18`** (thread do pipe, param `0x834530`):
  começa na entrada da thread e chega ao `141` (`insn 453835`), depois entra
  em `clock_nanosleep`/`NtDelayExecution` loop (sem `181`/`22C00C`).
- Ou seja: para a thread do `91/HB`, temos wake→HB; para o entrypoint real,
  temos entrada→141. Ainda não temos um trace Unicorn único que vá de
  entrada até `91→181→67` (referência).

### Atualização 2026-12-25 (8) — `[NNNNN]` = thread id e threads da referência vs lab

- `FATO` — o prefixo `[NNNNN]` de cada linha do `vgc_*.log` é o **tid** (não
  PID). Na referência 18-35-55 o mesmo tid emite os mesmos grupos:
  - `tid 14104` → `141` e `181` (thread do pipe);
  - `tid 12432` → `90`, `91` (thread de polling);
  - `tid 13328` → `67`, `191`, `155`, `208`, `70`, `71`, `72` (uma terceira
    thread que só entra depois do `181`);
  - `tid 12924` → `80`, `160`, `162`, `187`, `81` (download/update);
  - a segunda referência (`21-10-31`) confirma o padrão: `tid 4716` → `90,91`;
    `tid 14560` → `141,181`; `tid 6984` → `67,191,155,208,70,71`.
- `FATO` — no lab só há 2 threads no handshake: `tid 376` (90/91/HB/286,
  thread de polling — no GDB é a thread pré-existente com `gs=0x31000`, LWP
  638834) e `tid 536` (141/181, thread do pipe — criada no entrypoint
  `0x564C69B18`, `param 0x834530`, `gs=0x1f000`). **Não existe** a terceira
  thread (`67/191/155/208/70/71`) no lab — o fluxo morre no `HB` antes de
  chegar nela; por isso `67` nunca aparece.
- `FATO` — no lab o `181` sai da thread do pipe (536) e o `91`/`HB` da
  thread de polling (376); a referência tem o `91` (12432) seguido de `181`
  (14104) e depois `67` (13328). Ou seja: os "papéis" por tid coincidem
  (141/181 = mesma thread; 91 = outra), e o que falta é a terceira thread
  (67/...) não ser alcançada por causa do `HB`.

## Atualização 2026-12-25 (9) — objetivo (concordância) e `winedbg`/`sc stop`

### Objetivo (concordância registrada)

Descobrir, com o vgc desde o começo:
1. **se a thread que deveria emitir `67` nasceu ou não** (se nasceu e morreu sem
   emitir, ou se nunca foi criada);
2. **por que a thread de polling (`gs=0x31000`, `91`/`HB`) não está
   retornando `181`** (na referência: `91 → 181 → 67/191/155/208/70/71`; no
   lab: `91 → 22C00C → HB: E000013A`, e o `181` sai da thread do pipe).

Arquivo de referência: `docs/valorant-vanguard-handshake.md` (este).
Logs decriptados da referência: `/tmp/opencode/vgc-dec/vgc_2026-12-21_18-35-55_decrypted.txt`
(tid 14104 → 141/181; 12432 → 90/91; 13328 → 67/191/155/208/70/71/72) e
`..._21-10-31_decrypted.txt` (4716 → 90/91; 14560 → 141/181; 6984 → 67/...).

### Testes desta rodada

- `FATO` — `sc stop vgc` **mata o processo** (pid some:
  `phase2 after stop vgc=STOPPED pid=`), então não dá para attachar após o
  stop; `sc start vgc` sobe pid novo, já com as threads de startup criadas
  (`stopattach1/summary.txt`).
- `FATO` — `winedbg <cmd>` (WineDbg) e `winedbg --gdb <cmd>` funcionam para
  **lançar** o `vgc.exe` sob debugger: o WineDbg loga `create process
  '...vgc.exe' @0x56E74A47C` e `create thread I @0x56E74A47C`,
  `create thread D @0x56E749F40`; `winedbg --gdb` conecta um gdb remote
  (`process_breakpoint()` em ntdll) e carrega o PE (base pode variar).
  - Pode ser o caminho para capturar a criação de threads desde o começo —
    mas o `winedbg` precisa de um gdb script não-interativo (via `WINE_GDB`
    wrapper) e o `vgc.exe` lançado direto em modo serviço continua diferente
    do `sc start` (o serviço exige `services.exe`/SCM).
- `FATO` — `gdb --args wine ./vgc.exe` (start direto) funciona mas não entra
  no caminho de serviço (não cria as 3 threads do `0x564C69B18` e nem as de
  startup do serviço).
- `BLOQUEIO` — para responder os dois itens do objetivo é preciso o vgc
  desde o início (capturar `CreateThread`/`RtlUserThreadStart` do startup),
  o que ainda não está feito; candidatos: `winedbg --gdb` com wrapper
  `WINE_GDB` + script, ou `LD_PRELOAD`/hook no loader do Wine para pausar o
  processo no nascimento antes de `RUNNING`.

### Atualização 2026-12-25 (10) — como debugar o vgc desde o começo (LD_PRELOAD + SIGSTOP + gdb)

Objetivo (concordância): descobrir se a thread que emite `67` nasceu; e por que
a thread de polling (`gs=0x31000`, `91`/`HB`) não retorna `181`.

- `FATO` — `sc stop vgc` mata o processo (`pid=` vazio após stop); não dá para
  attachar. `sc start` sobe pid novo.
- `FATO` — `winedbg --gdb` lança o vgc sob gdb desde o início, mas o stub gdb
  do Wine reporta arch `i386` (32 bits): endereços >4GB são truncados
  (breakpoint em `0x6f971f53fd40` virou `0x1f53fd40`) — inutilizável para 64 bits.
- `FATO` — técnica que funciona: `LD_PRELOAD` de um `.so` com watcher
  (`/tmp/opencode/waitsnap_vgc.c` → `waitsnap_vgc.so`) que faz `SIGSTOP` no
  processo quando `/proc/self/maps` contém `vgc.exe`. Com isso o vgc (no
  caminho de serviço, via `services.exe` que herda o `LD_PRELOAD` do
  `wine cmd /c ver`) é parado (state `Tsl`) logo que o PE é mapeado, e o gdb
  anexa sem derrubar (`waitsnap_svc1`: pid 753664 Tsl, maps com 1 página de
  `vgc.exe`).
- `FATO` — sob gdb, breakpoints em exports do ntdll PE (resolvidos lendo
  `/proc/<pid>/maps` e o PE) e em `0x564c69b18`/`0x564c61380` foram
  instalados; num run direto (parado quando `x86_64-windows/ntdll.dll`
  aparece) o gdb registrou:
  `HIT NtCreateThreadEx tid=1 rcx=14f0c0 rdx=1fffff r8=0 r9=ffffffffffffffff`
  `HIT RtlUserThreadStart tid=3 rcx=56e749f40 rdx=c50140`.
- `BLOQUEIO` — falta fechar o loop para o caminho de serviço: no stop
  inicial (quando só a página de cabeçalho do `vgc.exe` está mapeada) o
  `x86_64-windows/ntdll.dll` ainda não está mapeado; a variante do watcher
  que exige `ntdll.dll + vgc.exe` não disparou nos runs seguintes (constructor
  do `LD_PRELOAD` não logou em run direto; no serviço o watcher da v1
  disparou). Preciso de um gatilho confiável "vcg PE carregado, antes de
  entrar" para rodar o gdb e listar todas as criações de thread do startup.

### Atualização 2026-12-25 (11) — LD_PRELOAD+mmap catch funcionou para instalar BPs

- `FATO` — `waitsnap_vgc.so` (v1, stop quando `vgc.exe` em maps) + gdb
  `catch syscall mmap` (para parar quando `x86_64-windows/ntdll.dll` é mapeado)
  + `commands` instalando BPs funcionou (`waitsnap_svc6/gdb.out`):
  ```
  Catchpoint 1 (syscall 'mmap' [9])
  INSTALL NtCreateThreadEx @ 0x6f5a88bbfd40
  INSTALL RtlUserThreadStart @ 0x6f5a88bc1158
  INSTALL vgc_entry @ 0x564c69b18
  INSTALL vgc_fmt @ 0x564c61380
  HIT NtCreateThreadEx tid=1 gs=3a000 rcx=14f0c0 rdx=1fffff r8=0 r9=ffffffffffffffff
  ```
  Depois desse hit, porém, o processo saiu com code 011 (sem gravar log novo) —
  falta entender/evitar a saída (provável efeito de parar o startup sob gdb
  durante o serviço, ou de entregar/não entregar SIGSTOP).
- `BLOQUEIO` — os dois sub-objetivos (thread do 67 nasceu?; por que 91/HB
  não retorna 181) permanecem abertos.

## Atualização 2026-12-25 (12) — startup do vgc capturado sob gdb (LD_PRELOAD SIGSTOP + driver)

`FATO` — técnica que funcionou (`/tmp/opencode/gdb_driver2.py`):
- `LD_PRELOAD=/tmp/opencode/waitsnap_vgc.so` no ambiente do `wine cmd /c ver`
  → o vgc (spawned pelo `services.exe`) para em `Tsl` quando `vgc.exe` aparece
  em `/proc/self/maps`;
- gdb anexa; driver python faz loop `continue` + instala BPs quando
  `x86_64-windows/ntdll.dll` é mapeado (`NtCreateThreadEx`,
  `RtlUserThreadStart`, `vgc_entry=0x564c69b18`, `vgc_fmt=0x564c61380`).

`FATO` — lista de criação de threads capturada do startup (`waitsnap_svc11/gdb.out`):
```
tid=804407 gs=3a000 (main) fmt '0:', '108:'
tid=804407 gs=3a000 -> NtCreateThreadEx start=0x6faf2ffeca00 param=0x82c600 -> tid=804538 gs=34000
tid=804538 gs=34000 -> NtCreateThreadEx start=0x6faf2ffed470 param=0x80a8a0 -> tid=804539 gs=31000
tid=804539 gs=31000 fmt '286:','58:','52:','16:','90:'       <- thread que loga 90 (e depois 91/HB)
tid=804539 gs=31000 -> NtCreateThreadEx start=0x564c69b18 param=0x8325a0 -> tid=804540 gs=2e000
tid=804539 gs=31000 -> NtCreateThreadEx start=0x564c69b18 param=0x832600 -> tid=804541 gs=2b000
tid=804539 gs=31000 -> NtCreateThreadEx start=0x564c69b18 param=0x8327e0 -> tid=804542 gs=28000
```
- A thread **`gs=0x31000`** (a do `91/HB`) **é criada no startup**, pelo main
  (`gs=3a000`), com `start=0x6faf2ffed470 param=0x80a8a0` (thunk de sistema).
- As três threads do entrypoint `0x564c69b18` (`gs=2e000/2b000/28000`) são
  criadas **pela thread `gs=0x31000`** (params `0x8325a0/0x832600/0x8327e0`).
- O que falta: rodar o probe para acionar o `141`/`91`/`HB` com esse driver
  ativo e ver se na hora do `HB` alguma thread adicional (a do `67`) é criada
  ou não; no run `waitsnap_svc11` o probe não conectou (o wrapper rodou o
  Riot Client, o vgc terminou com SIGQUIT antes do handshake).
- `FATO` — no run `waitsnap_svc12` (probe com `ELECTRON_RUN_AS_NODE=1`)
  a lista de threads do startup repetiu: main `gs=3a000` → thread `gs=34000`
  → `gs=31000` (loga `0/108/286/58/52/54/16/90`) → três threads
  `start=0x564c69b18` (`gs=2e000`, `gs=2b000`, `gs=28000`; params
  `0x8325a0`, `0x832600`, `0x8327e0`). Depois do `90`, o gdb não recebeu
  nenhum evento `141`/`91`/`HB` e o driver terminou (SIGQUIT nos threads,
  exit normal) — o probe não conectou no pipe nesse run.
- `BLOQUEIO` — falta o probe conectar com o gdb ativo para ver se, no momento
  do `141`/`91`/`HB`, alguma thread adicional (a do `67`) é criada.
- `FATO` — `waitsnap_svc13` (probe com `ELECTRON_RUN_AS_NODE=1` em background):
  a lista de threads do startup repetiu (main `gs=3a000` → `gs=34000` →
  `gs=31000` → três `0x564c69b18` com params `0x831220/0x831280/0x831460`);
  o probe (node) saiu rc=0 sem output; depois do `90` o vgc recebe SIGQUIT
  nos threads (`Thread ... received signal SIGQUIT`) e morre (~11 s) — padrão
  repetido em todos os runs com o driver gdb (svc10/11/12/13), mesmo sem
  probe. Ou seja, o SIGQUIT aparenta ser efeito do encerramento do loop
  gdb (detach/quit) e não do probe; ainda não isolado.
- `BLOQUEIO` — para responder os dois itens é preciso manter o gdb ativo
  enquanto o probe conecta (o vgc fica RUNNING após `90`); o run `waitsnap`
  termina por SIGQUIT ~11 s após o `90` sem chegar ao `141`/`91`/`HB`, então
  ainda não se sabe se uma thread adicional (67) é criada nessa fase.
- `FATO` — controle `sigquit_ctrl1`: vgc parado por LD_PRELOAD SIGSTOP (Tsl)
  e só `SIGCONT` (sem gdb) → fica vivo, chega `STATE 4 RUNNING` (Ssl).
  Com o driver gdb (`waitsnap_svc14/15/16`), após o log `90` o vgc sai
  `exited normally` ~5.7 s depois (`0` em 6.43 s, `90` em 6.66 s, exit
  12.32 s), mesmo sem probe; `handle SIGQUIT nostop noprint pass` não
  evita. Hipótese: watchdog/anti-debug/temporização do vgc sob gdb, ou o
  services.exe não vê RUNNING (o SCM mata). Em `vcs15` (sem handle) os
  threads recebiam SIGQUIT e o processo morria.
- `BLOQUEIO` — o gdb no caminho de serviço desde o start faz o vgc sair ~6 s
  após o `90`; por isso ainda não observamos `141/91/HB` com o gdb ativo, e
  os dois sub-objetivos (thread do 67 nasceu?; por que 91/HB não retorna 181)
  seguem abertos.

### Atualização 2026-12-25 (14) — causa do exit sob gdb: stub `int3` anti-debug do vgc

- `FATO` — o vgc despeja (decrypt) o próprio `.text` em runtime; a instrução
  onde o gdb para com `SIGTRAP` (`0x564807774` = base `0x564700000` +
  RVA `0x107774`, no `probe_trap1/2`) é um stub deliberado:
  `sub $0x28,%rsp; int3; jmp +2; add $0x28,%rsp; ret` (os bytes no arquivo em
  disco nesse RVA são cifrados, confirmando unpack em runtime).
- `FATO` — controle `sigquit_ctrl1` (só LD_PRELOAD SIGSTOP/CONT, sem gdb):
  vgc fica vivo e chega `STATE 4 RUNNING`; `waitsnap_attach1` (gdb anexado só
  e `continue`, sem BP): vgc para no `SIGTRAP` e **sai normalmente** ~5,8 s
  depois; `waitsnap_attach2` (`handle SIGTRAP pass`): sai imediato (code 04);
  `waitsnap_attach3` (`signal SIGTRAP` no stop): também sai normalmente.
  Anexar gdb **tardio** (já RUNNING, `late_attach1/2/3`) → todas as LWPs saem
  logo após o attach, sem nenhum BP de saída (`NtTerminateProcess`/
  `RtlExitUserProcess`/`NtTerminateThread` não disparam) → exit direto por
  `exit_group`. Um exe mingw simples (`t_sleep.exe`) sob o mesmo gdb fica vivo
  → não é problema geral Wine+gdb, é detecção do vgc.
- `FATO` — logs decifrados (`vgc_log_decrypt.py`): no run saudável (sem gdb,
  `vgc_2026-12-23_23-31-06.log`) `90` loga e ~7 s depois `141 → 91 → 181 →
  HB: E000013A`; nos runs com gdb o log termina em `90` (ou `232/215`), e no
  `late_attach3` aparece `191: 0022C034 ; c0000123` ~5 s após `90` antes de
  sair.
- `HIPÓTESE` — o stub `int3` é o anti-debug: sem debugger o `SIGTRAP` vai ao
  handler de sinais do Wine → conversão para `EXCEPTION_BREAKPOINT` → SEH do
  vgc (o caminho "não debugado"); com gdb, o `SIGTRAP` é consumido no stop e
  re-entregue com `si_code=SI_USER` (ou adiado), o SEH não roda → vgc conclui
  "debugger presente" e sai em poucos segundos (com ou sem pass/signal).
- `BLOQUEIO` — qualquer anexo gdb (precoce ou tardio) faz o vgc sair antes de
  `141`; portanto não foi possível observar `141/91/181/HB` nem criar a
  thread do `67` com gdb ativo. Caminho de bypass: emular a entrega do
  `EXCEPTION_BREAKPOINT` ao SEH do vgc (ex.: usar o handler de exceção do
  Wine via `RaiseException`/RtlDispatchException no ponto do trap) ou atacar
  o snapshot em Unicorn (não usa ptrace).
- Evidências: `/tmp/opencode/goal-tests/{waitsnap_attach1..3,late_attach1..3,probe_trap1,2,sigquit_ctrl1,wine_gdb_test1}/`.

### Atualização 2026-12-25 (15) — o stub `int3` não tem handler SEH/VEH encontrado; exit sob gdb persiste

- `FATO` — no stop do `SIGTRAP` (RVA `0x107774`), o `.pdata` em memória (14.268
  entradas, lido em `trap_seh1`) **não tem** entrada para `0x107774` nem para o
  endereço de retorno `0x172670` (valor 32-bit no topo da pilha, não um VA
  absoluto; bytes nesse RVA ainda cifrados → unpack parcial). `trap_seh1` e
  `veh_trace1` mostram que `RtlAddVectoredExceptionHandler` /
  `RtlAddVectoredContinueHandler` não são chamados antes do trap. Ou seja, não
  há handler SEH/VEH que tenhamos achado.
- `FATO` — `late_attach3`: com gdb anexado já em RUNNING, BPs em
  `ntdll!NtTerminateProcess`, `RtlExitUserProcess`, `RtlExitUserThread`,
  `NtTerminateThread`, `RtlUserThreadStart` **não disparam** e todas as LWPs
  saem normais em <1 s; log decifrado `vgc_2026-12-25_23-07-24.log` mostra
  `191: 0022C034 ; c0000123` ~5 s após `90`. Ou seja, o exit por attach tardio
  não passa pelos exports de terminação, e o int3 pode não ser a causa
  (aparece só no attach precoce).
- `HIPÓTESE` — o vgc tem (ao menos) dois gatilhos de "debugger presente":
  o stub `int3` no startup (precoce) e outra detecção que dispara com attach
  tardio (ex.: checagem de TSC/temporização/handles). Nenhum deles foi
  contornado.
- Evidências: `/tmp/opencode/goal-tests/{trap_seh1,caller_seh1,caller_seh2,veh_trace1}/`.

### Atualização 2026-12-25 (16) — tentativa de continuar do snapshot do trap no Unicorn

- `FATO` — `snap_trap1`: dump no stop do `SIGTRAP` (RVA `0x107775`)
  (`/tmp/opencode/vgc_snap_trap/`, 649 mapas, 518 MB, 547 mapas salvos).
  `uc_from_trap.py` em Unicorn parte desse estado sem erro (pula AVX
  `vinsertf128/vmovdqu` não suportados: 553 skips em 4,68M insn) e sai do
  `.text` para `.grfn1` (VM), depois cai na libc do `ntdll.so` (lado Unix) em
  ~4,66M insn.
- `FATO` — a partir daí o fluxo entra no protocolo wineserver/unix:
  syscalls Linux `rt_sigprocmask(14)`, `write(1)`, `read(0)` em fd 8,
  `futex(202)`, `gettid(186)`, `getpid(39)`, `tgkill(234)`, `rt_sigaction(13)`
  → termina num `hlt` (`0x79e3240289a3`) do caminho fatal do wine (a
  emulação mínima de syscalls não preenche os buffers do servidor).
- `HIPÓTESE` — o snapshot do trap é cedo demais: o vgc ainda está no startup
  do Windows (CRT + loader válido), e a continuação exige emular o protocolo
  do wineserver (fd 8) — inviável com o dispatcher mínimo atual. O snapshot
  do `vgc_snap_poll` funcionava porque é pós-syscall de `NtDelayExecution` e
  o `NtDeviceIoControlFile` seguinte é stub direto (sem lado unix).
- `BLOQUEIO` — Unicorn a partir do SIGTRAP não alcança `141/91/HB` sem um
  emulador do lado Unix do Wine. Os dois sub-objetivos (thread do 67;
  91→181) seguem sem resposta.
- Evidências: `/tmp/opencode/goal-tests/snap_trap1/`, `/tmp/opencode/vgc_snap_trap/`,
  `/tmp/opencode/uc_from_trap.py`, `/tmp/opencode/trap_run1.log`.

### Atualização 2026-12-25 (17) — LD_PRELOAD sigaction não intercepta o handler SIGTRAP do Wine

- `FATO` — tentei `LD_PRELOAD=waitsnap_vgc.so waitsnap_sigtrap.so` (interpor
  `sigaction()` para logar/chamar o handler de SIGTRAP do Wine no int3):
  o Wine instala o handler via syscall `rt_sigaction(13)` cru (não libc), então
  o interpose nunca registra `stored_trap` → o meu handler engole o SIGTRAP →
  o vgc morre logo após o SIGCONT (`sigtrap_ctrl1`: t=4 state vazio, sc=1).
  O log de debug nem pôde ser criado (o preload tenta escrever em
  `/tmp/opencode`, que é root-only).
- `BLOQUEIO` — o handler SIGTRAP do Wine não é visível por interpose libc
  (instalado via syscall direto).

### Atualização 2026-12-25 (18) — int3 confirmado como anti-debug (LD_PRELOAD, sem ptrace)

- `FATO` — preload `waitsnap_sigtrap3.so`: ctor instala (via syscall
  `rt_sigaction` 13, após 1 s) um wrapper para SIGTRAP que só registra e
  **re-arma** o handler original do Wine (0x…7890 = ntdll.so + 0x37890) e
  re-executa o `int3`: o vgc **sobrevive** e chega a `STATE 4 RUNNING`
  (`sigtrap_ctrl3/4`). O log mostra
  `TRAP sig=5 pc=0x564807775 si_code=128 have=1` → o int3 **executa no run
  saudável** e o handler do Wine trata (si_code=128 = SI_KERNEL).
- `FATO` — preload `waitsnap_nopint3.so`: trocando o `0xcc` em `0x564807774`
  por `0x90` (sem exceção), o vgc **morre** (nunca RUNNING, `nopint3_ctrl1`).
  → o int3 é o **anti-debug**: a exceção precisa ser tratada (SEH/VEH do vgc);
  sem exceção o código conclui "debugger" e sai.
- `FATO` — o VEH não foi visto em `veh_trace1`, e `.pdata` não cobre
  `0x107774`/`0x172670` (`caller_seh2`); hipótese: o handler vem de
  `RtlAddFunctionTable` (pdata dinâmica) ou `SetUnhandledExceptionFilter`.
  O handler do Wine fica em ntdll.so+0x37890.
- `HIPÓTESE` — o `signal SIGTRAP` do gdb reentrega o sinal com `si_code`
  diferente (SI_USER) → o handler do Wine não o trata como breakpoint → vgc
  "vê debugger" → sai ~6 s depois.

### Atualização 2026-12-25 (19) — bypass do trap via gdb (set rip=int3; signal SIGTRAP) ainda não basta

- `FATO` — `rearm3`: no stop do SIGTRAP, `set $rip=0x564807774` +
  `signal SIGTRAP` faz o `gdb.execute('signal ...')` **bloquear** (o alvo fica
  rodando) e o vgc continua **vivo e RUNNING** (`Ssl`) por 60 s — o trap foi
  re-entregado e o vgc não morreu.
- `FATO` — `rearm5` (gdb via pty/pexpect: `continue` → stop SIGTRAP → set rip
  int3 → `signal SIGTRAP` → ^C → `source gdb_probe_bps.py` com BPs em
  NtCreateThreadEx/RtlUserThreadStart/0x564c61380/0x564c69b18 → `continue`):
  o vgc ficou `Ssl` 80 s **mas sem nenhum HIT** (nem FMT), sem novo log
  (`Logs` continua no 23-24-28), só 3 threads (main + 2) e CPU ~idle
  (utime +2 ticks/2 s). Ou seja, saiu do trap mas **não seguiu o startup**:
  o `signal SIGTRAP` do gdb entrega o sinal com `si_code` de tracer (não
  SI_KERNEL 128) e/ou com `$rip` no int3 (contexto diferente do normal), então
  o handler do Wine não classifica como breakpoint e o vgc entra no estado
  "debugador detectado" (vivo, mas parado).
- `HIPÓTESE` — para o vgc sobreviver funcionalmente sob gdb é preciso que o
  handler do Wine receba o SIGTRAP exatamente como no run saudável
  (`si_code=128`, ucontext rip=0x…775, rip-1 = int3). Nenhum caminho gdb
  testado até aqui (continue nopass / signal SIGTRAP / set rip int3+signal)
  reproduz isso.

### Atualização 2026-12-25 (20) — rearm sob gdb: vgc fica vivo mas dorme em libc; attach flaky

- `FATO` — `rearm6`: após `set rip=0x564807774; signal SIGTRAP` + ^C, o
  `thread apply all bt` mostra as threads paradas em libc (ex.
  `0x7ab9e131b9aa`, `0x7ab9e12ec8df`) — espera em poll/wait do lado unix do
  Wine. Depois de carregar os BPs e `continue`: vgc `Ssl` 80 s, **sem HIT
  FMT/ENTRY/NEWTHREAD**, sem novo log em `Logs` — não segue o startup.
- `FATO` — `rearm7/8/9` (attach já no T-stop) e `rearm10` (SIGCONT + 50 ms
  antes do attach): o vgc **sai imediatamente** após o attach
  (`[LWP … exited]` + `Couldn't get registers: No such process` na 1ª
  resposta do gdb). Repetiu em 4 de 4 tentativas; `rearm5/6/11` (mesmo
  script) funcionaram → attach no início do vgc é **flaky**.
- `HIPÓTESE` — o `signal SIGTRAP` do gdb entrega o sinal com `si_code` de
  tracer (não SI_KERNEL=128) e/ou com `$rip` no int3 → o handler do Wine não
  reconhece o breakpoint → o vgc entra em "debugger presente" (vivo, dormindo
  em libc). Falta um jeito de entregar o SIGTRAP exatamente como o kernel
  fazia (`si_code=128`, ucontext rip=0x…775) com gdb anexado.

### Atualização 2026-12-25 (21) — si_code 128 confirmado de novo; chamar handler do Wine direto não funciona

- `FATO` — `sigtrap_ctrl7`: preload wrapper recebe o trap com `si_code=128`
  (SI_KERNEL) e `pc=0x564807775` (como no run saudável). Chamar o handler
  original do Wine diretamente (com o ucontext/siginfo) faz o vgc morrer
  (`t=5 state vazio`) → o handler depende do frame de sinal do kernel
  (rt_sigreturn), não dá para "forçar" si_code via preload.
- `FATO` — `sigtrap_ctrl5/6`: o script de controle sem `kill -CONT` deixa o
  vgc em T, e com `kill -CONT` o `sigtrap4` morre como esperado.
- Estado: gdb (re-arm/`signal SIGTRAP`) deixa o vgc vivo mas dormindo em libc
  (sem FMT/log); Unicorn do trap cai no protocolo wineserver; si_code não é
  forçável por preload. Sub-objetivos (thread do 67; 91→181) seguem abertos.

### Atualização 2026-12-25 (22) — Unicorn do trap: o fluxo cai no glibc host (abort)

- `FATO` — os endereços do fluxo após o trap que eu atribuía ao "lado unix do
  Wine" são **glibc host** (`/usr/lib/x86_64-linux-gnu/libc.so.6`, base
  `0x79e324028000`): `rt_sigprocmask`, `write/read` em fd 7/8 (64 bytes
  zeros), `futex(202)`, `gettid/getpid/tgkill(6)`/`rt_sigaction(6)` =
  `raise(SIGABRT)` do `abort()`, terminando em `hlt` (`0x79e3240289a3`).
  A pilha no hlt mostra retornos em libc (`0x79e3240a5574`,
  `0x79e3240a5530`, `0x79e324129291`), sem código do vgc.
- `FATO` — o `write(fd=7, 64 B zeros)` / `read(fd=8, 64 B)` não é o protocolo
  wineserver (uma requisição válida não seria 64 zeros); continua não sendo
  claro quem chama `abort()`.
- `BLOQUEIO` — continuar do snapshot do trap no Unicorn exige entender por que
  o fluxo chamou `abort()` (provavelmente um estado/syscall sintético nosso
  inválido), ou emular o que o wineserver responderia. Sem isso, não se
  alcançam 141/91/HB.

### Atualização 2026-12-25 (23) — Unicorn do trap com AVX emulado: abort persiste; entrada é código glibc

- `FATO` — `uc_from_trap.py` ganhou emulação de AVX (`vinsertf128`/`vmovdqu` com
  XMM/YMM): o fluxo agora executa 16 AVX e só 9 SKIP (`xsavec64`,
  `vpcmpeqb`/`vpmovmskb`) e **encurta** de 4,68M para 328k insns até o `hlt`,
  mas chega ao mesmo `abort()` (`0x79e324028820`) + `hlt` (`0x79e3240289a3`).
- `FATO` — o chamador do `abort` é `0x79e324028820` ← `0x79e3240a5574`
  (função glibc `0x79e3240a5530`), que faz `fs:[0x670]=0; fs:[0x678]=…;
  lea rsi,[0x79e3240a5390]; lea rdi,[rax+0x670]; call 0x79e32402a630; call
  abort`; 9 call sites em libc (`mov rdi, fs:[0x300]; call 0x…5530`) — código
  de exceção/cancelamento/call_main do glibc, nenhum deles no vgc.
- `BLOQUEIO` — o `abort()` é do glibc host (provavelmente por estado/syscall
  sintético invalidado pelo dispatcher mínimo); sem entender a razão do abort
  ou emular o lado unix do Wine, o fluxo do trap no Unicorn não avança.

### Atualização 2026-12-26 (1) — abort do glibc = "libgcc_s.so.1 must be installed for pthread_exit to work"

- `FATO` — `uc_from_trap.py`: a mensagem do glibc antes do abort é
  `0x79e3241d1100` = `"libgcc_s.so.1 must be installed for pthread_exit to
  work"` → o fluxo do trap, emulado, acaba em **pthread_exit/thread-exit**
  (o glibc tenta desenrolar `_Unwind_ForcedUnwind` e aborta sem libgcc_s).
  Call chain: `0x79e32409dae0` (`mov rdi, fs:[0x300]; call 0x…5530` →
  `__libc_message` → `abort`) e `0x79e3240a5530` (glibc).
- `FATO` — hipótese ligada: no run real, o SIGTRAP é entregue ao handler do
  Wine (→ dispatcher de exceção). Emulando só a partir do `rip=0x…775`
  (pós-int3) sem a entrega do sinal, o fluxo segue como "debugger detected"
  → caminho de thread exit (pthread_exit) → abort do glibc no emulador.
- `FATO` — `RD8=eagain` (read(8) devolve -EAGAIN em vez de 0): o `abort` some
  e o fluxo entra num loop de varredura da tabela de strings do libc
  (strlen/memchr AVX2 em `0x79e32418b749..`; AVX2 implementado em
  `uc_from_trap.py`), 9M+ insns sem chegar ao vgc. Caminho divergente.

### Atualização 2026-12-26 (2) — round rápido de desobfuscação da entrada do branch (f8)

- `FATO` — trace Unicorn do bloco de entrada a partir do `vgc_snap_after91b`
  (`/tmp/opencode/vgc_entry_block_trace.json`, 2093 insns, de `0x569f5f8ce`
  até `jmp r8` em `0x569f61c64`): o `loads` do step 0 é `movzx r14d,[rax]`
  com `rax=0x83a9f8`, valor `0x0`; `events` → `ind_jmp r8 → 0x56607e8eb`.
- `FATO` — lifting simbólico (`lift_prefix.py` + `griffin_fast.lower_trace_segment`,
  `CONC=1`): o alvo do `jmp r8` é, em função de `f8`, um `If(f8==0,
  abs_xca3ea70_64 (=0x56607e8eb), 23176761082 = 0x565714efa)` — o resto da
  fórmula é multiplicação/rotação de slots de chave da VM (deterministicamente
  0x56607e8eb para f8=0). Isto é o **seletor direto** da branch: `f8==0 →
  0x56607e8eb (caminho HB)`, `f8!=0 → 0x565714efa (loop VM)`.
- `FATO` — `obj_writes.log`: o objeto `0x83a9f0` (aloc `RtlAllocateHeap 0x82`
  após o FMT `91`) é **zerado** em `0x56dc04e2a` e depois `0x83a9f9..` recebe
  bytes; **`0x83a9f8` nunca é escrito com valor ≠ 0** em todo o trace →
  `f8` fica 0 por construção. Nenhum writer de f8=1 existe no caminho.
- `HIPÓTESE` — o "check" da entrada é `if (obj[+8] == 0) erro(HB); else
  0x565714efa`; o caminho saudável exigiria `f8=1`, que nada no fluxo
  escreve → o blob `0x83a9f0` deveria estar preenchido por um helper externo
  que falta (ou o check é propositalmente "sempre erro").

### Atualização 2026-12-26 (3) — despacho de threads (call site do CreateThread) localizado

- `FATO` — `threaddisp8` (gdb, BP no export `kernel32!CreateThread`): a
  thread `gs=0x31000` chama `CreateThread` 3× (n=1,2,3) com
  `r8=0x564c69b18` (entry common), `r9=param` (`0x831220/0x831280/0x831460`)
  e o **retorno de cada chamada é `0x56939aa21`** (RVA `0x4c9aa21`), sempre a
  mesma: é o call site do despacho de threads do vgc (dentro do bloco `.grfn1`
  `0x56939a869..0x56939aa21+`, código de VM desobfuscável em runtime).
- `FATO` — no bloco, a chamada é `0x56939aa1a: call qword ptr [rsp+0x228]`
  (indireto, via slot — o alvo é `CreateThread`), com os argumentos montados
  nos slots: `r8=[rsp+0x438]` (start), `rcx=[rsp+0x428]`, `r9` (param),
  `rdx`/flags nos slots `[rsp+0x208..0x220]`; o bloco tem `cmovne/cmove`
  escolhendo entre dois conjuntos de slots (flag `byte [rsp+0x1f4] & 1`) —
  é a seleção "qual thread criar".
- `OBSERVAÇÃO` — este é o "despacho de threads" (a thread `gs=0x31000` =
  polling/dispatcher, que cria as threads do entrypoint `0x564c69b18`). A
  thread do `67` na referência (`tid 13328`) não aparece no lab: o despacho
  só cria 3 threads no startup (params `0x831220/0x831280/0x831460`, `gs`
  `2e000/2b000/28000`); não há uma 4ª chamada nesse ponto.
- Artefatos: `/tmp/opencode/goal-tests/threaddisp8/`, `/tmp/opencode/gdb_createdisp.py`.

### Atualização 2026-12-26 (4) — topologia do despacho de threads do vgc

- `FATO` — bloco do despacho (`.grfn1`, VM) desobfuscado a partir do snapshot:
  prologue `0x56939959a` (`push r15..rbx; sub rsp,0x468` em `0x5693995a6`),
  `call [rsp+0x228]` (`CreateThread`) em `0x56939aa1a`, epílogo
  `add rsp,0x468; pop..; jmp r9` (`0x56939b0c6`/`0x56939b0d9`) — bloco de
  `0x56939959a..0x56939b0d9` (~6975 B).
- `FATO` — 6 grupos de condição no bloco (`test byte [rsp+X],1`):
  X = `0x88`(2×), `0x160`, `0x158`, `0xd0`, `0x118`, `0x1f4`; 57 `cmovcc`.
  Valores por chamada (frame dump `threaddisp9/frame_{1,2,3}.bin`):
  `0x88=1,1,1`; `0x160=0x68/0x98/0x08` (par → bit0=0); `0x158=0x00/0x30/0xa0`;
  `0xd0=0xe8/0x18/0x88`; `0x118=0x18/0x48/0xb8`; `0x1f4=0x5d` (bit0=1).
  → **as 3 chamadas seguem o mesmo caminho do `cmov`** (não há "opção
  alternativa" tomada; o outro lado do `cmov` são valores não usados/VM-key).
  "As opções" do `cmov` são a emulação de um `if` da VM (lado tomado vs não
  tomado), não um segundo tipo de thread.
- `FATO` — argumentos resolvidos no frame (caminho tomado): `rcx=[0x428]=0`
  (lpThreadAttributes), `rdx=[0x3e8]=0` (stack size), `r8=[0x438]=0x564c69b18`
  (start), `r9=[0x270]=param` (`0x831220 -> 0x831280 -> 0x831460`),
  flags em `[0x208..0x220]` (ex. `[0x208]=0x500000000`), `[0x448]=0x56930725c`
  (código vgc) e `[0x210]=0xca3dec0`, `[0x1f8]=0xca3e428`, `[0x218]=0xca3e498`
  (ponteiros do frame). `f160` varia por chamada (`0x68/0x98/0x08`) mas o
  bit0 é 0 nos 3 → mesmo ramo.
- **Topologia (observado)**: a thread `gs=0x31000` (polling) executa o
  despacho 3× no startup (params `0x831220`, `0x831280`, `0x831460`); cada
  `CreateThread` cria uma thread `0x564c69b18` com `gs=2e000/2b000/28000`;
  depois a polling loga `16`, `286`, `90` e as threads do entrypoint fazem
  `141/181`. **Não há** 4ª chamada `CreateThread` no despacho observado (nem
  ramo de `cmov` para outro tipo) → a thread do `67` não é criada aqui.

### Atualização 2026-12-26 (5) — contagem de tids/threads do handshake (conferido nos logs)

- `FATO` — varredura dos 488 logs do prefixo (`.../Riot Vanguard/Logs/`,
  decifrados com `vgc_log_decrypt.py`):
  - **319 logs têm estágio de handshake** (`91`/`141`/`181`);
  - em **todos os 319**, o handshake tem **2 tids**: `90`+`91`+`HB`
    (polling) e `141`+`181` (pipe); o main é `0`+`108` (fora da contagem).
    **Nenhum** log do lab tem `67`, `191`, `155`, `208`, `70`, `71`, `72`
    (0/488);
  - os **25 logs mais recentes** (26/12, 01:38→03:39) são runs de gdb/rearm:
    só **2 tids** (`0`+`108` main, `16/286/52/54/58/90` polling), **sem
    handshake** (terminam em `90`; os de `02:38–02:42` param em `52:`).
- `FATO` — **referência 1.19.4** (Logs.rar novo, 26/12, extraído em
  `/tmp/opencode/logsrar119/`; decifrado com `vgc_log_decrypt.py`):
  **4 threads no total = 1 main + 3 do handshake**:
  main (`0`/`108`) + polling (`90`/`91`) + pipe (`141`/`181`) + 67-thread
  (`67`/`191`/`155`/`208`/`70`/`71`/`72`/`69`/`164`/`79`).
  - exemplo `vgc_2026-12-26_02-46-16.log`: main `7116`, polling `3736`,
    pipe `7376`, 67 `7012`, housekeeping `11132` (`163`/`283`/`71`);
  - os 5 logs 1.19.4 do rar repetem: `16-47`: 6888/4948/9604/7700;
    `18-35-55`: 7368/12432/14104/13328; `21-10-31`: 10504/4716/14560/6984;
    `22-48-41`: 10996/6548/1932/4964; `02-46-16`: 7116/3736/7376/7012;
  - sequência: `141 → 91 → 181 → 67 → 191 (0022C04C;c0000002) → 155 →
    208 (IOMMU;1) → 70 → 71 (200) → 72 → 71 → 69 → 164 → 79 → 80...`,
    UUID real `b30c89b5-3750-5923-9a32-1241dcda01d0`.
- `FATO` — **lab 1.19.4**: 3 tids (1 main + 2: polling `90/91/HB` +
  pipe `141/181`) — falta a 3ª do handshake (67-thread) e há `HB: E000013A`.
- `FATO` — 1.13.0.245 (Logs.rar antigo, 2023 — `/tmp/opencode/logsrar/`):
  o `67` sai da **mesma** tid do `90` (polling); não há thread própria do 67.
- `REGRA` — **1.19.4 = 4 threads (1 main + 3 handshake); lab 1.19.4 = 3
  (1 main + 2; falta a do 67)**. Logs de referência:
  `/tmp/opencode/logsrar119/` (decifrar) e
  `/tmp/opencode/vgc-dec/vgc_2026-12-21_18-35-55_decrypted.txt`.

### Atualização 2026-12-26 (6) — PONTO DE PARTIDA da desobfuscação (HB local, thread polling)

- **NÃO é login/token** (`FATO`, já testado): `HB: E000013A` é local e
  disparado pelo frame `0x64`; `only64` já gera HB; `generic-c65` gera 181
  sem HB; `noprobe` não gera HB; token placeholder/UUID real/token Riot real
  não mudam o HB; o vgc não faz rede entre `141` e `HB` (o HTTPS é do
  `vgtray`). O token do prefixo `e2e-unicorn-run1`
  (`RiotGamesPrivateSettings.yaml`) expirou em 24/12, mas isso é outro fio.
- **ONDE OLHAR** (ponto de partida):
  1. thread = polling `gs=0x31000` (a do `91`/`HB`), não a do pipe;
  2. sequência por thread: `poll: 91 → 22C00C → HB: E000013A` (Unicorn
     `vgc_snap_poll`, `poll_trace_final2.out`);
  3. seletor já devirtualizado (lift `CONC=1`): em `0x569f5f8ce` lê
     `byte [0x83a9f8]` (`f8`) → `0x569f61c64 jmp r8` =
     `If(f8==0, 0x56607e8eb, 0x565714efa)` → `f8=0` → `0x56607e8eb` → HB
     (`0x56c228610` → `0x56c22a5bc` r9=`0xe000013a`);
  4. objeto `0x83a9f0` (0x82 B): aloc `RtlAllocateHeap` logo após `FMT 91`;
     `0x56dc04e2a` (rep stosb) zera `0x83a9f0..0x83aa70`;
     `0x56dc04f4b` grava qword `0x83a9f0=0x52873ab6a0a11000`; depois
     `0x565d12583/8b` lê 4 qwords (`+0x09..+0x11`), `0x566567620` preenche
     `+0x39..+0x50`, `0x56b0f1148/65/78` grava `+0x18` e `+0x49` e `+0x39`;
     **`f8` (`+0x08`) fica 0** (nada escreve ≠0) — `obj_writes.log`.
  5. antes do f8: `tblend1 → 22C00C → tbl2 → f8read → hbfn` — a resposta do
     `22C00C`/RDTSC/objeto/TEB/KUSER **não** altera o caminho (mutação
     exaustiva já registrada: `phase_flip_results.txt`, `uc_resp_test.py`,
     `uc_objmod*.py`).
- **PRÓXIMO PASSO DE DESOBFUSCAÇÃO**: devirtualizar os blocos do fluxo
  montante que (a) criam/preenchem `0x83a9f0` (`0x56dc04e2a`, `0x56dc04f4b`,
  `0x565d12583`, `0x566567620`, `0x56b0f1148`) e (b) o `f8read` (feito). O
  `griffin_fast` (`lower_trace_segment`/`lower_block`) sobre os traces
  `vgc_f8obj_trace.json` (0x56dc04e2a→0x56dc04f4b, 131 recs),
  `vgc_entry_block_trace.json` (0x569f5f8ce→0x569f61c64, 2093 recs) e
  `vgc_hb_block_trace.json` (0x566ba1ab0→0x566ba31a2, 1426 recs) é o
  instrumento. Nome das threads: tabela em §(4)/(5) (main/boot/poll/entry-A/
  entry-B/pipe/67-todo).

### Atualização 2026-12-26 (7) — 6º thunk de thread (candidato ao corpo da 67-thread)

- `FATO` — a série de **thunks de body de thread** em `.text`: `0x564c484c0`,
  `0x564c484f0`, `0x564c48520`, `0x564c48550`, `0x564c48580` (parâmetros
  `0x831220/0x831280/0x831460` e `0x834440/0x8344d0/0x834530`; 5 thunks +
  `0x5649e32f0`), todos `e9 rel32` → `.grfn1`, com passo 0x30.
  **Existe um 6º thunk em `0x564c485b0` → `0x564e2ff08`** (prologue
  `mov [rsp+0x18],rbx`), **não referenciado por nenhum dos 6 descritores**
  (scan qword no `after91b`/`snap181`: 0 refs) → candidato natural ao corpo da
  67-thread (a que falta).
- `FATO` — os 6 descritores (layout `{+0 body, +8 state, +0x10=0,
  +0x18=0x564700000, +0x20 flag}`) identificados no heap `0x83xxxx`:
  `0x831220/0x831280/0x831460` (startup dispatch) e
  `0x834440/0x8344d0/0x834530` (entry A/B/pipe). Nenhum 7º descritor no lab.
  State ptrs: `0x8311c0` (cmdline-like text), `0x831250`, `0x832120`
  (log buffer UTF-16 `[3600][12/25/26…]`), `0x834410/0x8344a0/0x834470`.
- **Busca estática a fazer**: (a) o construtor do descritor (quem escreve
  `[p+0x18]=0x564700000` / `[p]=body`; base lida de global — `0x831238`,
  `0x831298`, `0x831478`, `0x834458`, `0x8344e8`, `0x834548` são os campos
  `+0x18`); (b) quem chama o thunk `0x564c485b0` (xrefs); (c) 4ª invocação do
  bloco de despacho `0x56939959a..0x56939b0d9` com outro descritor em
  `r9=[rsp+0x270]`.

### Atualização 2026-12-26 (8) — o thunk 0x564c485b0 e como os bodies são referenciados

- `FATO` — **o que é `0x564c485b0`**: entrada da mesma série de thunks `.text`
  (`e9 rel32` → `.grfn1`) que os bodies das threads; alvo
  `0x564e2ff08` cujo prologue é
  `mov [rsp+0x18],rbx; mov [rsp+0x20],rsi; mov [rsp+8],rcx; push rdi;
  sub rsp,0x20; call 0x56554da3e; jmp rax` (dispatcher VM → corpo). É a
  **6ª** entrada da série (passo 0x30), depois `0x564c48580` (pipe,
  param 0x834530); `0x564c485e0` já é lixo → fim da série.
- `FATO` — **o cálculo dos outros é dinâmico também**: não há xref estático
  (qword/`lea`/`e8`/`ff15`) para **nenhum** dos 6 thunks em código — todos
  são codificados pela VM. O que existe são **valores em memória**:
  - descritores (heap `0x83xxxx`): `+0` = body (thunk), `+8` = state,
    `+0x10=0`, `+0x18=0x564700000`, `+0x20` flag:
    `0x831220→0x564c484c0`, `0x831280→0x564c484f0`, `0x831460→0x5649e32f0`,
    `0x834440→0x564c48520`, `0x8344d0→0x564c48550`, `0x834530→0x564c48580`;
  - **stacks das threads**: o body aparece empilhado
    (`0x1cb4f890…`/`0x1cc4fba0…`/`0x1d04f9d0…`/`0x1d14f938…`/`0x1d24f6f0…`)
    — i.e. o endereço do body é empilhado, não é tabela global;
  - **`0x564c485b0`**: 0 referências em todos os mapas (nem descritor, nem
    stack) — a 6ª thread não existe no lab.
- `FATO` — **parent**: os 3 descritores `0x831xxx` são criados/disparados pela
  thread **polling** (`gs=0x31000`) via o bloco de despacho
  `0x56939959a..0x56939b0d9` (`call [rsp+0x228]=CreateThread`, retorno
  `0x56939aa21`), com `start=0x564c69b18`; os `0x834xxx` são as threads do
  entrypoint `0x564c69b18` (A/B/pipe). O que **ninguém** ainda mostra é o
  parent do descritor da `0x564c485b0`.
- **O que procurar**: (a) o construtor do descritor (quem escreve
  `[p+0x18]=0x564700000` e `[p]=body`) — no fluxo pós-181 (não percorrido no
  lab); (b) um caller/param que use `0x564c485b0`; (c) no `.grfn1`, o bloco
  que decodifica o body (o `call 0x56554da3e` + `jmp rax`).

### Atualização 2026-12-26 (9) — trace Unicorn da main (snapshot do trap) até 16/27/28/286 (stubs de DLL + AVX2)

- `FATO` — **ponto de partida**: `vgc_snap_trap` (thread main `gs=0x3a000`, `rip=0x564807775`
  = logo após o `int3` anti-debug de `0x564807774`, `rsp=0x14e630`). Sem gdb; emulação
  em Unicorn com a mesma base do `uc_from_trap.py` (mapas/mem do snapshot).
- `FATO` — **AVX2 faltante no `uc_from_trap` quebrava strings do vgc**: o vgc usa
  `vpcmpeqw`/`vpmaskmovd`/`vpand`/`vpandn`/`vpbroadcastb` (em `0x564c4fd20` etc., código
  de `wcsicmp`-like) e o `on_invalid` os **pulava** (`SKIP_INSN`) → o caminho de log
  virava `C:\Pr\Logs` (truncado). Implementados no `on_invalid` (32 bytes/ymm):
  `vpcmpeqw`, `vpand`, `vpandn`, `vpmaskmovd` (load/store), `vpcmpeqd`,
  `vpbroadcastb` → o `GetFileAttributesExW` passou a receber o path correto
  `C:\Program Files\Riot Vanguard\Logs`.
- `FATO` — **stubs de DLL implementados** (o fluxo sai do PE `ntdll`/`kernel32`/`advapi32`
  e vai ao lado unix do Wine via `fd 7`/`fd 8` = protocolo wineserver; sem responder,
  o `ntdll.so` cai no `abort` do glibc). Stubs por endereço de export (snapshot do trap):
  `combase!CoInitializeEx`→0; `kernel32!GetTimeZoneInformation`→0+buf zerado;
  `advapi32!OpenProcessToken`→handle 0x100; `advapi32!GetTokenInformation`→0;
  `kernel32!CloseHandle`→1; `kernel32!GetFileAttributesExW`→1 + `FILE_ATTRIBUTE_DIRECTORY`;
  `kernel32!CreateFileW`→handle 0x200; `advapi32!StartServiceCtrlDispatcherW`→chama o
  `ServiceMain` da tabela (entry `'vgc'` → `proc=0x56485cea0`) com retorno-sentinela
  `0x570300000`; `advapi32!RegisterServiceCtrlHandlerExW`→0x300;
  `advapi32!OpenSCManagerW`→0x400; `advapi32!OpenServiceW`→0x500;
  `advapi32!QueryServiceConfigW`→1 (+struct 0x10/2/1); `advapi32!CloseServiceHandle`→1;
  `kernel32!CreateToolhelp32Snapshot`→0x600; `kernel32!Process32FirstW`→0;
  `advapi32!SetServiceStatus`→1; `advapi32!RegOpenKeyExW`→0 (hkey 0x700, sub
  `SYSTEM\CurrentControlSet\Services\vgc`); `advapi32!RegSetValueExW`→0
  (`LastExitCode`, type 4); `advapi32!RegCloseKey`→0. Também: syscall Linux nr 20
  (`writev`) devolve o total de bytes dos iovecs (antes devolvia 0 → loop infinito);
  `iretq` do `ntdll.so` (`0x79e324385309`) emulado.
- `FATO` — **fluxo emulado da main** (`/tmp/opencode/uc_trap_coinit.py`,
  logs `/tmp/opencode/trap_coinit12..24.log`), em ordem:
  `FMT '0: 1.19.4-11+...'` (insn 1613955) → `FMT '108: %s\n'` (1987878) →
  `StartServiceCtrlDispatcherW` (2197831, → ServiceMain `0x56485cea0`) →
  `FMT '280: %u ; %S ; %d\n'` (2259996) → `FMT '88: \n'` (2448802) →
  `FMT '16: %s\n'` (2479181) → `FMT '27: %s\n'` (2958313) →
  `CreateToolhelp32Snapshot`+`Process32FirstW` → `FMT '237: %u ; %S ; %d\n'` (3328289) →
  `FMT '28: %zu\n'` (3642986) →
  `SetServiceStatus` → `RegOpenKeyExW('...\Services\vgc')` →
  `RegSetValueExW('LastExitCode')` → `RegCloseKey` → `FMT '286: 0x%08x\n'` (4098261)
  → `kernel32!ExitProcess` (4280624) → loop `exit(60)`.
- `FATO` — **não há NtCreateThreadEx em nenhum ponto do fluxo emulado** (0 transições
  para exports "Thread"/"Create" além de `CreateFileW`/`CreateToolhelp32Snapshot`).
  Ou seja: o caminho que a main emula (trap → 108 → SSD → ServiceMain → 16/27/28/286 →
  ExitProcess) é o caminho de **erro/SAIR** por causa de a main-porta ter ido pelo
  `StartServiceCtrlDispatcherW` (stub) direto — não reproduz a criação da thread
  `gs=0x34000` que no run real sai de um `NtCreateThreadEx(start=0x6faf2ffeca00,
  param=0x82c600)` feito pela main **depois do `108:`** (ver `waitsnap_svc11`).
- `HIPÓTESE` — o `NtCreateThreadEx(start=0x6faf2ffeca00,param=0x82c600)` da main é
  feito **dentro da implementação do `StartServiceCtrlDispatcherW` do Wine** (que
  cria a thread que roda o ServiceMain); como o stub chama o ServiceMain direto, essa
  thread (34000) não nasce na emulação. Do mesmo modo, a thread `gs=0x31000` (que no
  real sai de `NtCreateThreadEx(start=0x6faf2ffed470,param=0x80a8a0)` feito pela
  34000) também não nasce no fluxo emulado.
- **Próximo**: (a) emular o comportamento da thread 34000 em vez de chamar o
  ServiceMain direto (ou fazer o `NtCreateThreadEx` da main → 34000 → 31000);
  (b) achar o `NtCreateThreadEx` que cria 31000 (quem, em ServiceMain, chama);
  (c) registrar os logs que só a emulação mostra (`280/88/237` não estão nos logs
  de referência nem do lab — conferir se são emits de nível/condição diferente).

### Atualização 2026-12-26 (10) — caminho real do sechost (sem stub de SSD), `RaiseException(0x6ba)` e `FMT '7:'`

- `FATO` — **desligar o stub de `StartServiceCtrlDispatcherW`** (`NO_SSD_STUB=1`)
  leva a main para o **caminho real do `sechost!StartServiceCtrlDispatcherW`**
  (wn dll, `0x6f8297608af0`), que **não** chama `CreateThread` diretamente:
  abre `\pipe\svcctl` via `NtCreateFile` (`0x6f82983bf694`) e fala com o wineserver
  (request `writev(fd7)` com header `2c000000 40000000 …`, `\pipe\svcctl`, e path
  `/tmp/opencode/e2…`; reply `read(fd8, 0x79e3226ef800, 0x40)`).
- `FATO` — **handler `R8REPLY=zero_status`**: `read(fd8)` devolve `len` zeros
  (status=0 aceito, sem reply real) → o `sechost` **passa o abort** (em
  `/tmp/opencode/trap_nossd3..5.log`: antes de responder, o `rt_sigprocmask(2)` →
  `abort`; com zeros, continua).
- `FATO` — **fluxo após o reply zero** (`trap_nossd5.log`, `MAXTRA=5000000`,
  `NO_SSD_STUB=1 R8REPLY=zero_status`):
  `R8 insn=2243925 len=40` → `IRETQ2 0x79e324385309 → 0x56e74a610` →
  `ntdll!NtCreateFile` (`0x6f82983bf694`) → **`RaiseException(0x6ba)`**
  (rcx=0x6ba, insn 2246084) → `INTR 13` (#GP) em `0x79e3243852df` (insn 2270087,
  `iretq` do `ntdll.so` do Wine, `RtlRestoreContext`) → `IRETQ2 0x79e3243852df →
  rip=0x6f829760322a` → `IRETQ2 0x79e324385309 → 0x56e74a610` (insn 2411670) →
  **`FMT '7: %lu.\n'`** (insn 2430588, log novo nunca visto antes) → `R8 insn=3985173
  len=40` (2º reply wineserver) → `IRETQ2 … 0x56e74a610` (insn 3986105) →
  execução contínua até o cap de 5M (nenhum `NCTEX` ainda; para em
  `rip=0x564c75007`). Também aparecem `AVX-ERR` em `0x79e324189449…` (vmovdqu/ymm
  write-unmapped no `ntdll.so` — a tratar; pode ser o `RtlRestoreContext`/contexto
  AVX do Wine).
- `FATO` — **hooks `iretq`**: além de `0x79e324385309`, `0x79e3243852df` e
  `0x79e3243852b8` são `iretq` do `ntdll.so` e estão hookados com `on_iretq2`
  (sem eles o #GP de 2270087 parava a emulação).
- `HIPÓTESE` — o `RaiseException(0x6ba)` (0x6BA = 1722 decimal) é o
  `EXCEPTION_SERVICE_REQUEST` que o Wine/`sechost` emite (não-nativa) na troca de
  conversa com o wineserver; após tratar, segue para `FMT '7:'` (próximo passo
  do caminho real que o stub de SSD pulava).
- **Próximo**: (a) tratar `AVX-ERR` do `ntdll.so` (emular/skip `vmovdqu`/`vmovdqa`
  com endereço não mapeado); (b) responder o `read(fd8)` #2/#3 com reply mínimo e
  ver `NCTEX #n` (threads 34000/31000); (c) continuar o budget (ainda sem NCTEX).

### Atualização 2026-12-26 (11) — `AVX-ERR` era página não mapeada; `mprotect`/`munmap`; fluxo chega a `FMT '7:'` → `ExitProcess` → `NtTerminateProcess` → loop wineserver

- `FATO` — os `AVX-ERR` em `0x79e324189449…` (vmovdqu/vmovdqa ymm) eram
  **leitura/escrita em página não mapeada** (`ea=0x79e3223737b0…`, região
  `rw-p` de 5MB `0x79e3221e0000–0x79e3226f0000` salva no snapshot, mas ainda não
  mapeada no Unicorn: `uc.mem_write` direto do handler AVX falha antes do
  `UC_HOOK_MEM_WRITE_UNMAPPED`). Correção: `map_page(uc, ea)` antes de write/read
  nos handlers `vmovdqu/vmovdqa` (ymm e xmm) → `AVX-ERR` cai a **0**.
- `FATO` — **syscalls host emuladas**: `mprotect` (nr 10) e `munmap` (nr 11)
  (`uc.mem_protect`; `munmap` mantém páginas mapeadas). Sem elas o run parava em
  `UC_ERR_WRITE_PROT` em `0x564c8122c` (página `0x564dfd000` que o wine protegeu
  `3`→`1`).
- `FATO` — **o fluxo emulado após `FMT '7:'` vai para `ExitProcess` de novo**
  (`trap_nossd7.log`): `FMT '7: %lu.\n'` (2430588) → … → `mprotect`/`munmap`
  (5022263/5023258) → `kernel32!ExitProcess` (5025405) → `ntdll!NtTerminateProcess`
  (5025893) → `write(fd7, 40B)` op **0x7** → `read(fd8,40)` → reply zero →
  req com `ffffffff` (offset 12) → **loop** (milhares de R8 de 40B até o cap
  8M; cada iteração `0x6f82983bf174` = `NtTerminateProcess`).
- `FATO` — **protocolo wineserver** (wine master `server_protocol.h`):
  `request_header { int req; data_size_t request_size; data_size_t reply_size; }`,
  `reply_header { unsigned int error; data_size_t reply_size; }`;
  `0x2c = REQ_create_file` (confere com o request `2c000000 40000000 00000000
  800010c0 00000000 01000000 40000000` = access=0x800010c0, create=1, options=0x40),
  `0x7 = REQ_terminate_process`; reply de terminate é
  `{reply_header; int self; int exit_code;}` → com reply zeros o cliente vê
  `self=0` inválido e repete.
- `OBSERVAÇÃO` — como o caminho real de `StartServiceCtrlDispatcherW` (sechost)
  fala com `\pipe\svcctl` e o **SCM é o services.exe**, que não existe aqui, o
  resultado é o erro de serviço (`FMT '7:'` → `ExitProcess`); a emulação ainda está
  no **caminho de erro**, sem `NCTEX`. Para sair dele seria preciso emular o lado
  SCM (responder o pipe) ou seguir pelo stub direto do ServiceMain.
- `FATO` — **0x49 conferido**: o request `49000000 00000000 00000000 00000000
  007b93826f000000` (W7, insn 3985093) casa exatamente com
  `unmap_view_request { request_header; char pad[4]; client_ptr_t base; }` com
  `base=0x6f82937b0000` (mesmo addr do `munmap` em 3985738) — o header do wine
  master confere.
- `FATO` — **`R8REPLY=term`** (reply de terminate `{error=0, reply_size=8,
  self=1, exit_code=0xE000013A}` + zero nos demais): após o reply o fluxo vai a
  `close(-1)`, `close(0xa)`, `close(0xb)` → glibc `abort()` (`0x79e3240a5530`,
  `ABORT_CALLER` insn 5036944) → `futex` → loop `exit(60)` (`0x79e32402a1ec`).
  No 1ª tentativa o pack `<IIii` falhou para `0xE000013A` (signed) → reply não
  escrito; corrigido p/ `<IIiI`.
- **Próximo**: (a) emular o SCM/svcctl (ou o lado SCM do pipe) para sair do
  caminho de erro `7:`→`ExitProcess`; (b) alternativamente aceitar que sem SCM
  não há ServiceMain real (o stub direto do ServiceMain é o caminho lab);
  (c) o objetivo (threads 34000/31000, 67) segue sem `NCTEX`.

### Atualização 2026-12-26 (12) — `SC_STUB`: stub de `sechost!OpenSCManagerW` + stubs kernelbase; chega ao control pipe `NtControlPipe0` e aborta

- `FATO` — `sechost.dll` (base `0x6f8297600000`) exporta `OpenSCManagerW` em
  `0x6f82976069e0`; `sechost!StartServiceCtrlDispatcherW` chama
  `OpenSCManagerW` → `service_open_pipe()` → lê `ServiceCurrent` (`kernelbase!RegOpenKeyExW`)
  → `CreateFileW('\\.\pipe\net\NtControlPipe0')` (control pipe daSVC) →
  `CreateEventW` → `NtSetInformationProcess(ProcessWineMakeProcessSystem)` →
  `CreateThread(service_control_dispatcher)` → espera `service_start_info` no pipe.
- `FATO` — **`SC_STUB=1`** (novo em `/tmp/opencode/uc_trap_coinit.py`):
  stub de `sechost!OpenSCManagerW`→0x400 + stubs kernelbase (`RegOpenKeyExW`→0,
  `RegQueryValueExW`→type=4,data=0,cb=4, `RegCloseKey`→0, `CreateFileW`→0x200).
  Com `NO_SSD_STUB=1 R8REPLY=zero_status SC_STUB=1` (`trap_sc2.log`):
  `OPENSC-SECHOST` (2201582) → `KB-REGOPEN` `SYSTEM\CurrentControlSet\Control\ServiceCurrent`
  (2201594) → `KB-REGQUERY` (2201608) → `KB-CFW '\\.\pipe\net\NtControlPipe0'`
  (2202606) → `writev(fd7)` op **0x1e** (`REQ_create_event`, zero reply) →
  `write(fd7,40)` op **0x104** (`handle=ffffffff`, zero reply) → `pipe2`/`sendmsg`
  (wine envia fd ao wineserver) → `write(fd2)` → glibc `abort()` (2218224) →
  `exit(60)` loop. Sem `NCTEX` ainda.
- `OBSERVAÇÃO` — `R8REPLY=zero_status` para todas as outras operações do
  wineserver continua sendo o limitante: `REQ_create_event` devolve handle 0
  (inválido), e o `REQ_create_file` do pipe (`NtCreateFile` real do ntdll) também.
  É a mesma causa-raiz do doc §(10)/(11): replies de objeto devem devolver handles
  válidos (e replies com tamanho > 0) para o código do wine continuar.
- **Próximo**: (a) dump do `write(fd2)` (mensagem do abort) para ler o assert;
  (b) replies com handle não-zero para `create_event`/`create_file`/`get_handle_fd`;
  (c) depois disso o `CreateThread(service_control_dispatcher)` deve cair no
  `NCTEX` (syscall 0x8b).
- `FATO` — **dump do `write(fd2)`** (`trap_sc3.log`): o abort é
  `wine client error:130: partial write 0` — o `sendmsg` (nr 46, wine envia o fd
  do event ao wineserver via SCM_RIGHTS) não emulado devolvia 0. Emulados
  `sendmsg` (46, devolve total dos iovecs), `pipe2` (293, 2 fds falsos),
  `sendto` (44) e `accept4` (43) → o abort sumiu (`trap_sc4.log`).
- `FATO` — após isso (`SC_STUB`, `trap_sc4.log`): o 3º reply (op 0x02 =
  `REQ_...`) leva a um loop de `NtAllocateVirtualMemory`/`NtFreeVirtualMemory`
  (nr 9/11, `munmap(0, len)` de vários tamanhos) em `0x79e3243abfa4`
  (`rdi=0, rsi=0x4000000`) — 2413 syscalls até 2.3M; sem `NCTEX` ainda.
- **Próximo**: (a) ver o que é o loop `NtAllocateVirtualMemory`=`0x79e3243abfa4`
  (provável `wine_server` de alocação/stack da thread `service_control_dispatcher`
  → `CreateThread`); (b) run com MAXTRA > 5M; (c) replies de handle válidos p/ o
  `REQ_create_event` e companhia.

### Atualização 2026-12-26 (13) — por que o lab não cria a 4ª thread (67): o lab NÃO chama `CreateThread` nenhuma vez depois do handshake; pós-HB é memset+saída

- `FATO` — **run de laboratório com o processo inteiro observado** (`threadwatch2`,
  `/tmp/opencode/threadwatch_run.sh` + `/tmp/opencode/vgc_threadwatch.py`; prefixo
  `e2e-unicorn-run1`, socket `goal-vgk.sock`, D4=zero, probe `probe-la.js` conectou:
  `w64=103`, `w65=1330`, `read ok=0 err=109`): BPs em `kernel32.CreateThread`,
  `ntdll.NtCreateThreadEx`, `ntdll.RtlUserThreadStart`, `ntdll.NtCreateThread`,
  `CreateRemoteThread` + no formatter `0x564c61380`, com timestamps, do start ao exit do
  `vgc` (`[Inferior 1 (process 1529673) exited normally]`, `gdb_rc=0`):
  - **exatamente 3 criações de thread, todas no startup** (`tid=1529761 gs=0x2e000`,
    `ret=0x56939aa21`, params `0x834440/0x8344d0/0x834530`), antes de `141`/`91`;
  - `FMT 141` (tid 1529815 gs=0x1f000) 0.207 → `91` (tid 1529756 gs=0x31000) 0.286 →
    `HB: E000013A` (mesma tid) 0.293 → `181` (tid 1529815) 0.413 → `16/27/28` (tid
    1529756) 0.659/0.698/0.745 → processo sai;
  - **zero `CreateThread`/`NtCreateThreadEx` depois de `141`/`91`** (nem da thread do pipe
    depois do `181`, nem da polling depois do `HB`). Saída: `TW`/`FMT` em
    `/tmp/opencode/goal-tests/threadwatch2/gdb.out`.
- `FATO` — **log decifrado do mesmo run**: `[400] 90 → 91 → HB: E000013A → 181 → 16 → 27
  → 28` e encerra; **sem `67/191/155/208/70/71/72/69/164/79`** — igual a todos os runs do
  lab: o lab nunca cria a 67-thread.
- `FATO` — **o caminho pós-HB da thread de polling, em Unicorn** (`/tmp/opencode/uc_poll_afterhb.py`,
  a partir do wake `vgc_snap_poll`, `MAX_INSN=4M`, sem gdb): `91` (insn 154942) →
  `22C00C` (850887) → `HBSTORE r9=e000013a` (1248717) → `FMT 'HB: %lX'` (1278463) →
  `NtWriteFile` do log (1437424) → **`memset` AVX2 (`0x564c90f10..0x564c910a3`) com
  `rcx=0xca40040`, `r8=0x10001400`** (chamado de `0x5671797c9`, retorno de `call r10` em
  `0x5671797c6`) → loop de zeragem de 256 MB (lento, cortado em 2.5M). **Nenhum
  `NtCreateThreadEx` (hook instalado no export `ntdll.NtCreateThreadEx`; 0 hits)**.
  Saída: `/tmp/opencode/poll_afterhb.out`.
- `OBSERVAÇÃO` — o `CreateThread` do despacho é sempre o mesmo callsite (`0x56939aa1a`,
  retorno `0x56939aa21`, RVA `0x4c9aa21`); **não há 4ª chamada** no lab. Como a
  referência 1.19.4 mostra `67` numa **tid própria** (13328) logo depois do `181`, a
  67-thread (e portanto `67/191/155/208/70/71/72/69`) só pode nascer no caminho que a
  polling **não** percorre no lab: o caminho sem `HB`.
- `FATO` — **o desvio é o do §(6)/(2)**: após `FMT '91'` a polling aloca `0x83a9f0`
  (0x82 B), zera e preenche o objeto; o byte `[0x83a9f8]` (`f8`) fica **0** e o
  dispatch `0x569f61c64` vai para `0x56607e8eb` → `0x56c228610` → `E000013A`. Nenhum
  writer de `f8=1` existe nesse caminho (o objeto é preenchido pela própria thread, logo
  depois do `91`; não há outra thread que possa escrevê-lo antes do read). Logo: **no
  lab o caminho metricamente observado (f8=0) é o de erro por construção**; o caminho
  saudável (que criaria a 4ª thread) exige um estado que o lab não produz.
- `HIPÓTESE` (aberta) — o spawn da 67-thread está nesse caminho saudável: é preciso
  achar o que preenche o objeto `0x83a9f0` com `f8≠0` (helper externo / estado de
  sessão vindo do pipe antes do `91`, ver §(11) `sval` 0→1→2) — a 67-thread é criada
  depois que esse check passa, e o lab, por fazer `91` com `f8=0`, nunca chega lá.
- **Próximo**: (a) achar o writer/helper de `[0x83a9f8]` no caminho saudável (xrefs
  estática de `0x83a9f0` não existe — o objeto é do heap do processo; procurar no
  `.grfn1` o construtor do objeto `0x83a9f0` e o que deveria gravar `+8`); (b) confirmar
  na referência (ou em log de desktop) a ordem `181 → (spawn da 67) → 67 → 191 (0022C04C;
  c0000002) → 155 → 208 (IOMMU;1) → 70 → 71 → 72 → 69`; (c) revisar diferenças
  restantes (54/58/52/90 são da própria polling e já idênticos na referência; 139/199 da
  polling só aparecem depois, no estado saudável).

### Atualização 2026-12-26 (14) — o objeto `0x83a9f0` e o check `f8`: as DUAS saídas do check são erro (`E000013A` / `E000013B`), então o caminho saudável não passa por ele; superfície de leitura da polling pós-`91` (memlog)

- `FATO` — **conteúdo do objeto `0x83a9f0` no instante da leitura de `f8`** (reconstruído do
  `pollfull.memlog`, run diferente do `obj_writes.log` — bytes "aleatórios" mudam por run,
  a estrutura não): `+0x00` qword cookie (`0x52873ab6a0a11000` no run do obj_writes;
  `0x0010a1a0b63a8752` no pollfull); `+0x08` = **`f8=0`**; `+0x09..+0x18` 16 B; `+0x19..+0x28`
  16 B; `+0x29..+0x38` zero; `+0x39..+0x50` 24 B; `+0x51..+0x81` zero. Só **um** read:
  `R 569f5f8ce 83a9f8 1 0` (linha 339670 do memlog). Writes: 210 (106093…107021), todas da
  própria polling logo depois do `FMT 91`. Hex do pollfull:
  `0010a1a0b63a8752 00 a8efe03c5e2361f6 62 0b…` (hex completo em `/tmp/opencode/pollfull.memlog`).
- `FATO` — **as duas saídas do check são erro**: `f8=0` → `E000013A`; `f8≠0` → segue e lê
  `[0x83aa41]` → `E000013B` (ou loop VM). Nenhum valor de `f8` leva a caminho saudável (§(6)).
  Logo: **o caminho saudável (que criaria a 67-thread) não é escolhido por `f8`** — a
  referência 1.19.4 que não loga `HB` deve **não executar este check** (o desvio tem de
  estar a montante de `0x569f5f8ce`, não em `f8`).
- `FATO` — **superfície de leitura externa da polling entre o wake e o `f8`** (todo o
  `pollfull.memlog`, 339670 linhas; classificado por região): `vgc_data` 632, `vgc_text` 257,
  heap `0x83xxxx` 183, `stub/data 0x56e6a` 78, `0x82xxxx` 65, **TEB/PEB 55**, `0x10032xxxx`
  (contexto/xsave do `RtlRestoreContext`) 49, `0x17xxxx` 45 (cabeçalho de heap `"HEAP"`),
  `0x76xxxx` 38, `heap 0x18xxxx` 35, objeto `0x83a9f0` 28, `heap 0x1cdxxxxx` 21. **Nenhuma**
  leitura de versão de OS, arquivo, módulo, processo ou rede; nenhum `cpuid`/`rdmsr`.
  TEB: `+0x18`(=0), `+0x20`(`0x1e00`), `+0x30`(=0x31000), `+0x48`; PEB `+0xef0`=0, `+0xef8`=
  `0xb50000` (timestamps); KUSER/tick; `22C00C`.
- `OBSERVAÇÃO` — **no `threadwatch2` o attach acontece com 5 threads** (`1529679, 1529755,
  1529756, 1529761, 1529762`; main e TEBs `0x3a000, 0x2e000, 0x2b000, 0x31000`), e as **3
  criadas depois do attach** (`0x834440/0x8344d0/0x834530` → TEB `0x25000/0x22000/0x1f000`)
  são criadas por `tid=1529761 gs=0x2e000` — **não** pela thread que loga `91` (`tid=1529756
  gs=0x31000`). Ou seja, o "despacho 3×" e a polling são threads **diferentes** nesse run;
  `ws11` (`3a000 → 34000 → 31000 → {2e000,2b000,28000}`) e `threadwatch2` mostram que os TEBs
  descem por `0x3000` a cada thread criada (`3a000,34000,31000,2e000,2b000,28000,25000,22000,
  1f000` = 9 threads no total no lab — 8 vivas + 1 já encerrada).
- `FATO` — **`threadwatch4`** (mesmo `threadwatch_run.sh`, probe `probe-valid-uuid.js` com
  player `b30c89b5-3750-5923-9a32-1241dcda01d0` e session `2222…`): 3 `CreateThread` no
  startup (`0x838fa0/0x839030/0x839090` → TEB `0x25000/0x22000/0x1f000`), depois
  `141 → 91 → HB: E000013A → 181 → 16/27/28/286` e exit; `181` ainda logou UUID zeros;
  **0 thread nova depois de `91`**. Ou seja, nem UUID/player "real" no `0x65` muda o HB ou
  provoca spawn. Saída: `/tmp/opencode/goal-tests/threadwatch4/gdb.out`.

- `BLOQUEIO` — a pergunta "o que no ambiente Windows escolhe o caminho saudável (sem HB, que
  cria a 67-thread)" segue: não é `f8` (ambos os valores → HB), não é `22C00C`/RDTSC/tick/
  TEB/PEB/sessão/objeto (todos mutados, §(6)), nem `jcc` do trecho (§(6)). O que resta é o
  estado da VM/thread **antes** do wake (a montante da entrada do check), que o lab e o
  Windows podem diferir sem que ainda saibamos onde — o próximo instrumento é o trace
  Unicorn do main (trap) até a thread de polling (ver §(12)/(9): o emulado para no control
  pipe `NtControlPipe0`).

### Atualização 2026-12-26 (15) — Unicorn: `REQ_init_thread` respondido → thread `service_control_dispatcher` (entry `0x6f829760ca00`) começa a rodar; create_event/select/NtContinue

- `FATO` — **a escrita `06 00 00 00 …` (fd 101, 64 bytes) é `REQ_init_thread`** (não um
  request qualquer): header `{req=6, request_size=0, reply_size=0}` + `unix_tid=0x1234`
  (nosso `gettid`), `reply_fd=101`, `wait_fd=101`, `teb=0x34000`, `entry=0x6f829760ca00`
  (= `sechost.dll+0xca00` = `service_control_dispatcher`). Antes dela a main já tinha
  mandado `REQ_new_thread` (req=2: handle `-1`, access `0x1fffff`, flags=1, `0x64`...)
  — o `CreateThread(service_control_dispatcher)` do `sechost`.
- `FATO` — **reply correto** (em `uc_trap_coinit.py`): a leitura seguinte é `read(fd=100,
  buf, 0x40)` (`wait_reply` lê `sizeof(union generic_reply)=64` bytes); responder `{error=0,
  reply_size=0, suspend=0}` (64 B) → o código **sai do abort** e passa a:
  `xrstor64 [rcx+0xc0]` → `INTR 13` (Unicorn não suporta) → **skip** (`on_intr` agora pula
  `xrstor/xsave`) → `iretq 0x79e3243852df` → `0x56e74a610` (thunk `.riot1`: salva
  contexto, `call 0x56e740a70`, restaura, `jmp r10`) → `ntdll.dll` (`0x6f82983bf454`) →
  `REQ_create_event` (0x1e, nome `\wine_staging_warn_event`, handled 0x301) →
  `REQ_select` (0x1d, flags=3 SELECT_SIGNAL_AND_WAIT, cookie `0x79e3226eec7c`) →
  `wake_up_reply {cookie, signaled=1}` (16 B no fd 100) → `NtContinue` stub
  `0x6f82983bf440` (syscall `0x43`) → `int3` em `0x6f82983c11a4` (`RtlUserThreadStart`).
- `FATO` — **stubs de syscall do `ntdll.dll` PE** (base `0x6f82983b0000`): `NtContinue`
  em `0x6f82983bf440` (`mov r10,rcx; mov eax,0x43; … syscall`); `NtContinue` foi
  **pulado** no fluxo: a transição `riot1 -> other rip=0x6f82983bf454` é o `ret` após o
  `syscall`, ou seja a `RIP` do contexto veio `0x6f82983bf454` (não a instrução `syscall`).
  Em `uc_trap_coinit.py` foi adicionado: syscalls em `0x6f82983b0000..0x6f829842c000` =
  **syscall Windows** (arg1 = `r10`), com `NtContinue` (0x43) implementado (aplica
  `CONTEXT` em `r10`: RAX/RCX/RDX/RBX/RSP/RBP/RSI/RDI/R8..R15 @ +0x78..+0xf0, RIP @ +0xf8,
  EFLAGS @ +0x44) e os demais devolvendo 0 (`WIN_SYSCALL`).
- `OBSERVAÇÃO` — log `trap_sc20.log`: `INIT_THREAD_REQ` (2212494) → reply → `xrstor` skip
  (2213536) → `REQ create_event` → reply → `IRCETQ` → `REQ select` → reply → `INTR 3` em
  `0x6f82983c11a5` (`int3; ret` em `RtlUserThreadStart`) insn 2322335.- `FATO` — `0x6f82983c11a4` (`int3; ret`) está em `RtlUserThreadStart` (ntdll.dll, export
  em `0x6f82983c1159`–`0x6f82983c11a5`): `lea rsp,[rbx-0x20]; mov rcx,rbx; mov edx,1;
  call 0x6f82983bf440 (NtContinue); nop; int3; ret`. O `ret` em `0x6f82983bf454` (PÓS-
  stub) é o que aparece na TRANS (`riot1 -> other rip=0x6f82983bf454`); ele pop
  `0x6f82983c11a5` e cai no `int3` em `0x6f82983c11a4` — ou seja o `NtContinue` do
  `RtlUserThreadStart` não foi executado (o thunk `0x56e74a610` saltou direto para o
  `ret`). Nenhum `SYSCALL`/`NTCONTINUE` foi logado nesse ponto (syscall `0x43` no stub
  `0x6f82983bf452` nunca disparou). Próximo: achar por que o `jmp r10` do thunk
  (`0x56e74a713`) cai em `0x6f82983bf454` em vez de `0x6f82983bf440` (ou ao CONTEXT cuja
  RIP é `0x6f82983bf454`).

- **Próximo**: (a) `NtContinue` com RIP=`0x6f82983bf454` é suspeito — ver o `CONTEXT` que o
  `RtlUserThreadStart` montou (o `ret` de `0x6f82983bf454` vai para `0x6f82983c11a5` =
  `int3`); (b) emular `KiUserExceptionDispatcher`/SEH do `int3` ou corrigir o contexto;
  (c) responder `REQ_new_thread` com `{tid, handle}` (hoje zero → `CreateThread` devolve 0).
  Artefatos: `/tmp/opencode/trap_sc15.log` … `trap_sc20.log`.

### Atualização 2026-12-26 (16) — o dispatcher 0x56e74a610 é o `__wine_syscall_dispatcher`; por que o NtContinue do `RtlUserThreadStart` não é executado

- `FATO` — no emulador, o `iretq` (insn 2322218) vem de `RtlRestoreContext` do `ntdll.so`
  (`0x79e324385240..0x79e324385309`): restaura os GPRs do `CONTEXT` em `rcx`; se
  `EFLAGS & 0x10000` (RF) → `0x79e3243852e1`: `r10 = [gs:[0x330]] → [r10]` (endereço do
  dispatcher), `xchg [rsp], r10` (troca a RIP do iretq pelo dispatcher) → `iretq` com
  `r10` = RIP original do contexto (`0x6f82983bf454` = ret logo após o `syscall` do stub
  `NtContinue` `0x6f82983bf440`). Isto é a convenção do "syscall interrompido/reiniciar"
  do Wine.
- `FATO` — o `0x56e74a610` é o `__wine_syscall_dispatcher`: salva regs, chama
  `0x56e740a70` (que lê `[rdx-2]` = `0f 05`, `[rdi]` = byte em `0x6f82983bf454` = `c3`
  (ret), `cl+=0x3c` → `>= 0xfe` → sai), depois `jmp r10` (`0x6f82983bf454`) = o `ret` do
  stub → `0x6f82983c11a5` = `int3` do `RtlUserThreadStart` (após o `call NtContinue`).
  Ou seja, o dispatcher **não executa** o `NtContinue` (o handler do syscall 0x43),
  só devolve para o pós-syscall.
- `OBSERVAÇÃO` — o emulador intercepta `0f 05` direto em `on_code2` (para os stubs do
  `ntdll.dll` PE: syscall `0x43` = NtContinue, `0x44`...); mas o contexto restaurado pelo
  `RtlRestoreContext` com RF aponta para o dispatcher, e o dispatcher neste wine tem
  convenção própria (tabela de syscalls via `gs:[0x330]`/`KUSER`), que não é a mesma do
  caminho direto que o emulador já emula.
- `BLOQUEIO` (emulador): para o trace Unicorn seguir do `RtlUserThreadStart` até o
  `service_control_dispatcher` (FMT 90 → dispatch 3 threads → 91), é preciso emular o
  `__wine_syscall_dispatcher` do `lwk-wine-0.1.0` (ou o NtContinue do contexto restaurado
  por RF) — subsistema grande.
- `FATO` (o que a trilha do emulador já mostrou sobre o alvo real): do `FMT 0`, `108`,
  sechost real → `REQ_new_thread` → `REQ_init_thread` (`teb=0x34000`,
  `entry=0x6f829760ca00`) → thread criada → `create_event`/`select` → `NtContinue`.
  Nada aqui ainda chegou a ServiceMain/90/dispatch/91; e o lab real já mostrou
  `141→91→HB→181→16/27/28→exit` sem nenhum `CreateThread` após o `91` (§13/§14).

### Atualização 2026-12-26 (17) — o "CONTEXT" do `RtlRestoreContext` é uma `syscall_frame` do Wine (RAX=0x43 etc.); o dispatcher lê `[gs:0x330]`

- `FATO` — no `RtlRestoreContext` (`0x79e324385240`, ntdll.so), o `rcx` é um **`syscall_frame`**
  do Wine, não um `CONTEXT`: em `0x79e3226efc00` (hit em `0x79e3243852e1`, insn 2322208):
  `+0x68`=RIP `0x6f82983bf454`, `+0x78`=0x202, `+0x80`=RSP `0xc1cfad8`, `+0xa0`=0x43
  (RAX = nº do syscall **NtContinue**) com `0x10000` (RF), `+0x98`=0x7ffcf3e4cc20,
  `+0xb0`=0x27f, `+0xc0`=0x1f8000000000, `+0xc8`=0x2ffff. E o código lê
  `mov r10, gs:[0x330]; mov r10, [r10]` = dispatcher `0x56e74a610`, `xchg [rsp], r10` →
  iretq para o dispatcher com `r10`= RIP do frame.
- `BLOQUEIO` — o dispatcher (`0x56e74a610`) + `syscall_frame` são o mecanismo próprio do
  `lwk-wine-0.1.0` (não é o `NtContinue` via stub que o emulador já intercepta): o frame
  tem RAX=0x43 (NtContinue) e os args (rcx = `0x0c1cfb00`?...) e o dispatcher deveria
  chamar o handler (tabela `gs:[0x330]`→...). Emular isso é um subsistema à parte.
- `OBSERVAÇÃO` — nada no emulador ainda chegou a `FMT 90`/dispatch/`91`; o lab real já
  mostrou `141→91→HB→181→16/27/28→exit` sem `CreateThread` após `91`. Para achar o
  caminho saudável que cria a 67-thread é preciso uma referência saudável do mesmo
  estágio (Windows) — estado da thread de polling no ponto do `91`/`f8` (dump/trace), que
  não existe nos artefatos atuais.

### Atualização 2026-12-26 (18) — `0x56e74a610` é o **callback de instrumentação do vgc** (hook de syscall): `restore_flags=0x10000` = RESTORE_FLAGS_INSTRUMENTATION

- `FATO` — layout do `struct syscall_frame` (wine `signal_x86_64.c`): `+0x70` rip,
  `+0x88` rsp, `+0x98` rbp, `+0xa0` prev_frame, `+0xb0` syscall_id, `+0xb4` restore_flags,
  `+0xc0` xsave. O frame em `0x79e3226efc00` (hit em `0x79e3243852e1`) tem
  `+0xb0=0x43` (syscall NtContinue), `+0xb4=0x10000` = **RESTORE_FLAGS_INSTRUMENTATION**,
  `+0x70=0x6f82983bf454`, `+0x80=0xc1cfad8`, `+0x98=0x7ffcf3e4cc20`. Com
  `restore_flags & 0x10000` o dispatcher do wine faz
  `r10 = *(gs:[0x330])` (= amd64_thread_data()->instrumentation_callback) e
  `xchg [rsp], r10` → `iretq` para o callback em vez do RIP do frame.
- `FATO` — `gs:[0x330]` → `0x56e74a610` — que é **dentro de `.riot1` do vgc**
  (`0x56e6c2000..0x5702ec000`), não do ntdll: o **vgc registrou um callback de
  instrumentação** (ProcessInstrumentationCallback do Wine/Windows) que é chamado em todo
  retorno de syscall (o "syscall monitor"/hook do vgc). O callback salva regs, chama
  `0x56e740a70`, restaura e `jmp r10` (= o rip pós-syscall `0x6f82983bf454`).
- `OBSERVAÇÃO` — ou seja, no emulador o vgc está no meio do seu monitor de syscalls
  (o callback foi invocado no retorno do dispatcher do Wine) e o `NtContinue` do
  `RtlUserThreadStart` (syscall 0x43) continua "pendente": o dispatcher só devolveu para
  `0x6f82983bf454` depois do callback. Não há aqui ainda um caminho para continuar a
  emulação sem uma implementação de `instrumentation_callback` + `syscall_frame`
  completos do lado do wine.
- `HIPÓTESE` (para a pergunta do 4º thread) — o vgc usa o hook de syscall do Wine
  (ProcessInstrumentationCallback) para monitorar todos os syscalls do processo; se esse
  callback se comporta diferente no Wine do lab (ex.: syscalls que o callback vê/decide),
  isso poderia mudar caminhos internos — mas não há evidência ligando isso ao `f8=0/HB`.

### Atualização 2026-12-26 (19) — tracing via Unicorn promovido a `lwk-tools/unicorn_vgc/`; `arch_prctl` corrigido e CONTEXT do NtContinue aplicado

- `FATO` — a ferramenta de trace (snapshot do processo Wine real + Unicorn;
  **não** é emulador de jogo nem bypass) foi promovida de `/tmp/opencode/uc_trap_coinit.py`
  para `lwk-tools/unicorn_vgc/vgc_unicorn_trace.py` (com `README.md`,
  `protocol.def` = wine `server_protocol.h`, `server.c` = wine `dlls/ntdll/unix/server.c`,
  `requirements-unicorn.txt` = unicorn 2.1.4 / capstone 5.0.7). Snapshot
  (495 MB, 649 maps / 547 dumps) em `lwk-tools/out/unicorn_vgc/snap_trap/`
  (local-only, ignorado pelo git como as outras capturas caras).
  Run validado do novo path (`out/unicorn_vgc/snap_trap`):
  `NO_SSD_STUB=1 R8REPLY=zero_status SC_STUB=1 MAXTRA=2400000 WALL=900`;
  log de verificação `lwk-tools/unicorn_vgc/out_verify.log` — reproduz
  exatamente o `trap_sc35.log` (`DONE insn 2388805`).
- `FATO` — por que o `NtContinue` não aplicava o CONTEXT (o `int3` em
  `0x6f82983c11a4`): `fn[0x43]` na tabela de syscalls do wine
  (`0x79e3243d8560`, `lim=0x109`) = `0x79e324384580` → `0x79e32438a1f0`
  (`NtContinue`: `NtSetContextThread(-2, ctx)` = `0x79e324389e50`). Este lê
  `thread_data` via `get_thread_data()` = `pthread_getspecific` (TLS por FS)
  → `teb` → frame em `[teb+0x378]` (`get_syscall_frame`). O script **não
  emulava `arch_prctl` (syscall 158)**: `init_syscall_frame` (`signal_x86_64.c`)
  faz `arch_prctl(ARCH_SET_GS, teb)` com `teb=0x34000`; sem isso o GS base
  ficava `0x3a000` (TEB da main) e o frame do dispatcher (`gs:[0x378]` =
  `0x79e3226efc00`) ≠ o frame do `thread_data` (`0x79e3226ef1c0`); o
  `or [r12+0xb4], r13d` caía no frame errado e `restore_flags` que o
  retorno do dispatcher via era só `0x10000` (sem CONTROL/INTEGER).
  Correção: handler de `arch_prctl` (0x1001 SET_GS, 0x1002 SET_FS,
  0x1003/0x1004 GET) — `ARCH_PRCTL insn=2212950 func=0x1001 arg=0x34000`.
- `FATO` — com GS correto: `r12 = gs:[0x378] = 0x79e3226ef1c0`; CONTEXT em
  `0xc1cfb00` (`flags=0x10000b`, `rip=0x6f82983c1158`, `rcx=0x6f829760ca00`,
  `rsp=0xc1cffd8`); `NtSetContextThread` copia control+integer (`r13=0xb`,
  restore_flags |= `0x9`) e o dispatcher retorna com
  `IRETQ2 at 79e3243852df -> rip=6f82983c1158 rsp=0xc1cffd8` — sai do `int3`.
- `FATO` — o thread novo entra em `0x6f829760ca00` (sechost
  `service_control_dispatcher`), faz `sigprocmask`, manda
  `WRITE fd=101 req=0x30 = REQ_get_handle_fd` (handle `0x200`, via `write`
  nr=1 — o script só decodificava requests por `writev`), lê reply e pega o
  `wake_up_reply` de 16 B que o script tinha enfileirado a mais no
  `REQ_select` (`q100` poluído) → header inválido → fecha fds → `exit(0)`
  (insn 2.388.805). Nada disso é falha do VGC: é o script ainda não
  respondendo o wineserver direito.
- `FATO` (formato de reply, de `server.c:wait_reply`): o client lê sempre
  64 B fixos (`sizeof(union generic_reply)`, `request_max_size` pad[16]) e
  só lê `reply_size` B extras se `reply_header.reply_size` ≠ 0; no
  `server_select` com `signaled=1` não há leitura extra (o cookie de 16 B
  não deve ser enfileirado).
- `BLOQUEIO` (script, próximo): tirar o `wake_up_reply` extra do
  `REQ_select`; tratar requests via `write` no fd 101 com replies de 64 B
  (`get_handle_fd`: `type, cacheable, access, options`; fd via SCM_RIGHTS
  se precisar); re-rodar até `FMT 90` → dispatch `0x56939aa1a: call [rsp+0x228]`
  → `91/f8`. Só então comparar `141→91→181→67→191` e localizar onde a
  67-thread nasce (a causa-raiz no Wine real continua aberta).

### Atualização 2026-12-26 (20) — estado do trace Unicorn depois do fix VEX-128: thread do `service_control_dispatcher` morre em init glibc; assert do ntdll é artefato da stack reusada

- `FATO` — fix VEX-128 (VEX-128/zera YMM alto, `vzeroupper`) em `lwk-tools/unicorn_vgc/vgc_unicorn_trace.py`:
  `_set_ymm` zera o YMM alto quando o destino é `xmm`, e `on_code` limpa o YMM alto
  após VEX-128 pendente e em `vzeroupper`/`vzeroall` (Unicorn não faz isso). Antes do fix,
  `AVXDBG` mostrava `ymm0=0x6500000000000000000000000000000000` (alto sujo) e
  `WRAP insn=2327520 rbx=0xffffffffffffffff`; o loop `strlen`/join de
  `0x79e3240408c0` nunca terminava (40M insns). Depois do fix, o join termina
  (`JOIN_ENTRY` em `0x79e3240407c0` com `rdx=0x12/0x1b`, sem WRAP) e o trace segue.
- `FATO` — syscalls unix implementados: `openat` (257) serve arquivos reais do host
  (`/usr/share/locale/locale.alias` → fd real), `-ENOENT` para ausentes (`libc.mo` de
  `et_EE` etc.), `read`/`lseek`/`fstat` para os fds reais; `/proc/*` → ENOENT (maps do
  host não é o processo Wine).
- `FATO` — depois de ~2456000 insns o thread (iniciado em `0x6f829760ca00` =
  sechost `service_control_dispatcher`, entry do `REQ_init_thread`) cai em
  `dlls/ntdll/unix/server.c:1205: server_get_unix_fd: Assertion
  'wine_server_ptr_handle(fd_handle) == handle' failed` (`out_t10.log`/`out_t11.log`).
  Instrumentação (`RECVMSG_IOV`): o `iov_base` do `recvmsg` é `0x79e3226eed00` (stack)
  e o slot é **reusado pela glibc** (o mesmo `0x79e3226eed00` aparece como destino do
  join em `r8`/`rdi` 1000 insns depois) — o `assert` é avaliado depois de ~130k insns,
  então o `fd_handle` lido já é lixo sobrescrito: **assert espúrio do emulador**, não
  do Wine.
- `FATO` — AVX2 ainda puladas em `out_t10`: `SKIPMN {'xsavec64': 9, 'vpaddb': 476,
  'vpcmpgtb': 238}`; fallbacks `vpaddb`/`vpcmpgtb` recém-adicionados ao `on_invalid`
  (não re-rodado até o assert ainda).
- `BLOQUEIO` (para a pergunta do 67): o thread que o trace segue é o
  `service_control_dispatcher` do sechost (o entry do `REQ_init_thread`), **não** a
  thread do polling (entry `0x564c69b18` criada pelo dispatch `0x56939aa1a`). O trace
  ainda não chegou ao `FMT 90`, ao dispatch nem a `91/f8`; sem um estado saudável do
  `91/f8` (referência Windows) e sem o trace alcançar o dispatch do vgc, a causa-raiz
  de por que o Wine não spawna a 67-thread continua aberta. Próximo passo real: o
  trace precisa de um ponto de entrada/continuação que vá do `FMT 90` (ou do dispatch
  `0x56939aa1a` na thread de polling `gs=0x31000`) até o `CreateThread` da 67 — o
  caminho atual está na thread errada (sechost) depois do NtContinue.

### Atualização 2026-12-26 (21) — BLOQUEIO: caminho do lab (f8=0/HB) não spawna thread; trace Unicorn só cobre esse caminho

- `FATO` — polling thread pós-HB (`uc_poll_afterhb.py`, `MAX_INSN=30M`, `vgc_snap_poll`):
  `91` (154942) → `ioctl 22C00C` (850887) → `HBSTORE r9=e000013a` (1248717) → `FMT
  'HB: %lX'` (1278463) → `NtWriteFile` (1437424) → `memset` AVX2
  `0x564c90f10..0x564c910a3` (chamado de `0x5671797c9`, `rcx=0xca40040`,
  `r8=0x10001400`, retorno de `call r10` em `0x5671797c6`) → loop de zeragem de 256 MB
  (`0x564c91054..0x564c91091`), lento (4.25M insns em 525s), **0 hits no hook de
  `ntdll.NtCreateThreadEx`** (instalado no export). Nenhum `FMT 90`/dispatch
  `0x56939aa1a`/`67` nesse caminho; run cortado.
- `BLOQUEIO` — o desvio é o do §(6): após `FMT 91` a polling aloca `0x83a9f0`,
  `[0x83a9f8]` (`f8`) = 0, dispatch `0x569f61c64` → `0x56607e8eb` → `0x56c228610` →
  `E000013A`; não existe writer de `f8=1` nesse caminho. O caminho saudável (que na
  referência 1.19.4 chega a `181 → 67 (tid própria) → 191 → 155 → 208 → 70/71/72/69`)
  exige um estado que o lab não produz, e o trace Unicorn (sechost thread ou polling
  pós-HB) só cobre o caminho de erro do lab. **Para avançar é necessário um estado
  saudável do `f8`/`91` (Windows/referência): dump da polling no ponto do `91`/read do
  `f8` ou um run de referência com trace.** Sem isso, a causa-raiz de por que o Wine não
  spawna a 67-thread fica em aberto (não é um bug do trace Unicorn).
- `FATO` — o trace Unicorn segue sem chegar a FMT 90/dispatch/91-f8-saudável: o thread
  em `0x6f829760ca00` é o `service_control_dispatcher` do sechost (entry do
  `REQ_init_thread`), não a polling; morre em assert espúrio do emulador (ver §20).

### Atualização 2026-12-26 (22) — referência 1.19.4: `191: 0022C04C ; c0000002` é IOCTL 0x22C04C (falha) na 67-thread; flip 413 emite o 191 e crasha no heap do ntdll

- `FATO` — nos **5 logs 1.19.4** decifrados (`/tmp/opencode/logsrar119_dec/`), a sequência após `181` é:
  `67: la.vg.ac.pvp.net:8443;la2.vg.ac.pvp.net:443` → `191: 0022C04C ; c0000002` →
  `155: 1` → `208: IOMMU ; 1` → `70 → 71(200) → 72 → 71(200) → 69…`, todas na **mesma
  tid** (ex.: 7012 em `vgc_2026-12-26_02-46-16.txt`; 7700/13328/6984/4964 nos outros).
  O `191` é `IOCTL 0x22C04C` com status `0xC0000002` (STATUS_NOT_IMPLEMENTED): a
  67-thread é a que faz o `22C04C` de endgame; na referência o IOCTL **falha** e ainda
  assim é o caminho "saudável" (não há HB).
- `FATO` — o lab nunca tem essa tid: `141 → 91 → HB: E000013A → 181 (UUID zero) →
  16/27/28 → exit`; a polling (`gs=0x31000`) faz `22C00C`+HB, não `22C04C`. O `141` da ref
  é `la.vg.ac.pvp.net` (região `la`) e o do lab `eu.vg.ac.pvp.net` (região `eu`) —
  diferença de endpoint regional, não do bug; o `181` da ref tem `9552 ; 485748592`+UUID
  real, o do lab `508 ; 488959936`+UUID zero.
- `FATO` — trace Unicorn com flip do `cmovne 0x56d77e76b` (`CAND_IDX=413`,
  `UC_PATCH=0x564dcfcc8:0,0x564dcfd00:ffffffff00000000,0x564dc21a0:02`,
  `UC_PRE_STACK=/tmp/opencode/vgc_snap_pre`): o thread emite `FMT '191: %08X ; %08x\n'`
  (mesmo formato do `0022C04C ; c0000002` da referência) e em seguida **crasha no
  ntdll.dll** (`0x6f24eb08ad52`, `mov [rdx+8],rax` com `rdx=[rbx]` = 8,
  `rbx=0x1cd6f2d0`; free-list/heap corrompido, `rax=0x170888`, `r9=0xf98`), reproduzido
  em 2 reruns (`trial413_rerun*.out` + `trial413_after191.flow`, 85505 endereços).
  Ø O crash é artefato do `UC_PATCH`/skip do `22C00C` (heap/estado inconsistente), não
  comportamento do Wine.
- `BLOQUEIO` (resumo): no lab, o caminho do `91` termina em `f8=0`→HB (erro por
  construção, sem writer de `f8≠0`); na referência, a 67-thread (que faz `22C04C`/191)
  nasce do caminho que o lab não produz. Pergunta aberta: (a) destravar o heap do ntdll
  no flip 413 para ver se o thread continua a 155/208/70, ou (b) achar no `91` do lab
  quem deveria escrever `f8≠0` (o check que leva ao `CreateThread` da 67).

### Atualização 2026-12-27 (23) — VGC em Unicorn: deadlock = reentrância indireta no `pthread_once` da win32u; causa raiz aberta

- `FATO` — 776.830 instruções até o spin `futex_wait` (`libc+0xa1c27`); RKTRACE V2 do run até o deadlock
  = 23,6 MB / 776.831 registros (`/tmp/opencode/vgc-until-deadlock.rktrace`, gerado com
  `RunConfig(..., rktrace_path=...)` novo em `vgc_trace.py`). Cadeia: `NtUserRegisterClassExWOW →
  fn_0x186f80 → fn_0x186e20 → NtUserGetObjectInformation → pthread_once(&once_win32u_bss+0x80, 0x6be50) →
  0x6bce0 → LoadImageW → KeUserModeCallback(0xf) → user32 LoadImage → NtGdiOpenDCW → driver_check (user_driver
  no placeholder) → load_user_driver → NtUserGetObjectInformation → pthread_once (estado 1) → deadlock`.
- `FATO` — Wine nativo (gdb, mesmo bundle, fixture `gui_fixture`/`gui_load`) não cai em `load_user_driver` no
  `driver_check` do `NtGdiOpenDCW` (driver já carregado); são programas diferentes — não demonstra
  divergência do emulador. `HIPÓTESE`: estado USER/driver inconsistente no VGC sob Unicorn. `BLOQUEIO`:
  captura limpa do mesmo fixture pendente.
- Retrospectiva completa (recomendação de níveis de trace, rr/QEMU record-replay, lições) em `proxy.md`
  §(19) 2026-12-27.

### Atualização 2026-12-27 (24) — CAUSA do deadlock: `get_desktop_window` (req 0x91) respondido com top_window=0; fix + como teríamos achado antes

- `FATO` (causa): o handler do wineserver `0x91` (`@REQ(get_desktop_window)`, reply
  `{user_handle_t top_window; user_handle_t msg_window}`) no `WineBoundary` era hardcoded
  `(0, 0)`.  Com `top_window=0`, `fn_186f80` lê `[rbx+0x20]` (resultado do 0x91) e toma o
  caminho `[rbx+0x20]==0` → chama `pthread_once(&once_win32u_bss+0x80, 0x6be50)` **antes** do
  `NtGdiOpenDCW`; no init → `LoadImageW` → `KeUserModeCallback(0xf)` → `NtGdiOpenDCW` →
  `driver_check` (`user_driver` ainda no placeholder) → `load_user_driver` → `NtUserGetObjectInformation`
  → `fn_186f80` de novo → `pthread_once` (estado 1) → deadlock.
  No Wine nativo (`gui_register`, mesma ordem RegisterClass primeiro): o 0x91 devolve
  `top_window=0x5c` (≠0) → `jne 0x18701b` → `call [rdx+0x400]` → uma única tomada do once → completa.
  Trace: seq 311855 `NtUserRegisterClassExWOW` → 311873 `fn_186f80` → 739316 `wine_server_call 0x91` →
  739614 `[rbx+0x20]=0` → 739624 `once_wrapper#1` → ... → 745574 `driver_check` (placeholder) →
  745579 `load_user_driver` → 775912 `once_wrapper#2` → 775949 `futex_wait` spin (776.830 insn / 23,6 MB RKTRACE).
- `FIX` em `lwk-tools/unicorn_vgc/vgc_trace.py`: 0x91 devolve `top_window` válido (`_desktop_window`,
  alocado de `_srv_next_handle`, ocorrência com `self._desktop_window = None`); `msg_window=0`.
  Após o fix o run **sai do deadlock**: passa do once, faz `get_window_property` (0xaa, data=0),
  `open_key` (0x59) `HKLM\System\CurrentControlSet\Control\Video\{00000000-…}` (registry do prefixo),
  `enum_key` (0x5c) e entra em código do `vgc.exe` (offset 0x9a69d30 / 0x20fe0d2).
  Handlers adicionados no mesmo passo: 0xaa get_window_property, 0xab get_window_properties,
  0x59 open_key (hkey), 0x5c enum_key (layout `i×6,q,I,I`), 0x5e get_key_value, 0x5f enum_key_value.
- `FATO` (OOM / opencode morrendo 6×): journal mostra oom-killer matando `python3.10` com
  anon-rss 4.8 GB (e `opencode` no mesmo cgroup tmux-spawn-*.scope junto). O processo `vgc_trace`
  mapeia regiões anônimas `rw-p` de 256 MB via `uc.mem_map` em `_linux_mmap` **sem limite** (o
  `munmap` só anota em `_vmfree` e não faz `uc.mem_unmap`): RSS subiu 500 MB → 2,1 GB em 38 s,
  swap 1,3 GB. Mitigação: rodar SEMPRE com guardrail do AGENTS.md
  `systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=2G -p MemoryHigh=1500M` + timeout.
  Correção pendente: `_linux_mmap`/`munmap` (unmap real + reciclagem/limite).
- `COMO TERÍAMOS ACHADO ANTES` (lição):
  1. **Ler o valor dos fields lidos do wineserver no trace**: o RKTRACE mostrou `fn_186f80` lendo
     `[rbx+0x20]=0` (seq 739614) — a causa era um *dado de resposta* (0x91 → top_window) e não um
     bug de controle; comparar **os argumentos de cada request/response modelados** com o Wine
     nativo (um fixture `gui_register` nativo com gdb nos mesmos pontos mostrou `rdi=0x5c`).
  2. **Diferencial mínimo nativo × engine no mesmo binário** (não fixture vs VGC): `gui_register`
     nativo passa (0x5c), e no Unicorn o 0x91 devolvia 0 — o diff do *primeiro campo de reply*
     teria apontado direto no handler.
  3. **Investigar o primeiro request/resposta do boundary com valor zero** (0x91 devolvendo 0,0 era
     um stub "vazio" — sinal de que todo campo hardcoded 0 é candidato a divergência).
  4. **Logar request/response do wineserver com campos estruturados** (req id + campos do reply)
     e comparar com a execução nativa — em vez de só `REQ_NAMES` sem valores.
  5. **Guardrail de memória desde o começo** (systemd-run) e deduplicação de mapeamentos no
     `_linux_mmap` — o OOM não foi do VGC, foi do harness.

### Atualização 2026-12-27 (25) — troca do `WineBoundary` modelado pelo **wineserver real** (decisão)

`FATO` — o VGC (PE) chama `ntdll.dll`/`win32u`/`gdi32` (DLLs do Wine, ELFs Linux) e essas DLLs
falam com o wineserver pelo protocolo binário no socket Unix (`fd 7` no `snap_trap`).  No
`vgc_trace` o Unicorn executa o PE **e** as DLLs do Wine em single-step; o `WineBoundary`
intercepta os `write`/`writev`/`read`/`recvmsg` desse fd e responde com `_srv_reply` (modelo
parcial em Python do protocolo).

`FATO` — a modelagem parcial é a origem dos bloqueios recentes: cada request novo do VGC
(`0x91 get_desktop_window`, `0xcd create_class`, `0x42 open_mapping`, `0x30 get_handle_fd`)
exigiu um handler novo; respostas sem efeito (ex.: `0x43 get_mapping_info` com `shared_file=0`)
deixam o Wine num estado que ele não esperava e o VGC não avança (`UNSUPPORTED_EXTERNAL_OPERATION`
em `0x30` com payload vazio, `sys 1359`, 60 reqs).

`FATO` — o Guest já envia os requests pelo socket: o `_srv_handle` recebe o buffer completo
(header 12 B + payload) e a resposta é entregue via `_srv_replies`/`recvmsg`.  Encaminhar esses
bytes a um **wineserver real do host** (socket Unix) e copiar a resposta real para a memória
emulada é viável; sobra o transporte de fds (`SCM_RIGHTS`) e `mmap` de arquivos reais, que ficam
no modelo atual (fd lógico → mapa do Guest).

`DECISÃO` — próximos passos:
1. probe mínimo: encaminhar os requests/`read` do fd do servidor para um wineserver real (prefixo
   isolado / limpo por run) e validar o handshake (`get_new_process_info`/`set_thread_info`,
   tid do cliente, versão do ntdll.so × wineserver);
2. se o handshake casar, trocar `_srv_reply` por encaminhamento real nos syscalls do socket
   (mantendo fds/mmap no modelo);
3. rodar o VGC com guardrail (`MemoryMax=2G`) e comparar a sequência de requests com
   `sc start vgc` nativo.

`OBSERVAÇÃO` — limitações: o wineserver real tem estado persistente (handles/classes/janelas)
→ usar prefixo descartável por run; `SCM_RIGHTS` não atravessa a fronteira → os fds de
`get_handle_fd` continuam lógicos no Guest.

`FATO` — snapshot do estado do trace Unicorn commitado: submodule `lwk-tools` commit
`9e854f0` (`unicorn_vgc: Unicorn trace of vgc.exe/Wine (single-step, Wine boundary model)`),
tag `unicorn-vgc-20261227`; 51 arquivos (vgc_trace.py 3500 l., tests/, fixtures, reports).
Excluídos de propósito por tamanho/gerados: `tests/snapshots/` (113 MB), `tests/fixtures/build/`,
`__pycache__/`, `baseline/*.jsonl`, `reports/vgc_real_run14.jsonl` (2.4 MB).

#### (25.1) Handshake com o wineserver real — validado (`FATO`, 2026-12-27)

Probe em `/tmp/opencode/wsprobe/` contra o wineserver real do mesmo build
(`lwk-engine-build/lwk-engine-0.2.3/bin/wineserver`, protocolo `0x3dd` = 989,
prefixo descartável `/tmp/opencode/wsprobe/prefix`):

- `FATO` — o protocolo do cliente é o de `dlls/ntdll/unix/server.c`:
  1. `connect()` no Unix socket `server-<uid>-<hex>/socket`;
  2. o servidor manda 4 bytes (versão `0x3dd`) **+ um fd** (pipe em que o cliente
     escreve os requests) via `SCM_RIGHTS`;
  3. o cliente manda **2 fds** (lado de escrita do reply pipe e do wait pipe) como
     `struct send_fd { int tid; int fd; }` (8 B + SCM_RIGHTS) — `tid=0` (usa a
     primeira thread do processo; tid de servidor inválido → fd fechado);
  4. request `init_first_thread` (0x05) no pipe: buffer de **64 B** (union
     `generic_request`), campos em `unix_pid`, `unix_tid`, `debug_level`,
     `reply_fd`, `wait_fd` (números de fd do cliente = aos passados no `send_fd`),
     `page_size=0x1000`, `request_size=0`;
  5. a resposta (64 B: `error`, `reply_size`, `pid`, `tid`, `server_start`,
     `session_id`, ...) chega no reply pipe (lido pelo `rp_a`).
- `FATO` — requests seguintes na mesma conexão responderam:
  `0xb0 get_process_winstation` → `error=0`; `0x91 get_desktop_window` →
  `0xC0000022 (ACCESS_DENIED)`; `0xba set_user_object_info` → `0xC0000022` —
  porque o processo recém-inicializado **não tem winstation/desktop** (o
  `new_process` do pai é que conecta winstation/desktop e herda handles).
- `CONSEQUÊNCIA` — o handshake funciona, mas o estado do processo (handle table,
  winstation/desktop, classes, mapeamentos) do `snap_trap` vive no wineserver
  antigo; num wineserver novo um `init_first_thread` solto não tem esse estado
  (`0x91` → ACCESS_DENIED em vez de `top_window=0x5c`).  Para usar o wineserver
  real de forma coerente o processo precisa ser **criado por ele**
  (`new_process`/`init_process_done`, o caminho do `sc start vgc`), ou o modelo
  de estado precisa ser reconstruído (winstation/desktop/handles) — o que é
  justamente a "modelagem" que se queria evitar.

### Atualização 2026-12-27 (26) — inventário de formas de traçar o VGC (objetivo: RKTRACE da execução do VGC)

`FATO` — contexto comum: o `vgc.exe` é um PE Windows que está sendo executado em
userland Wine (ntdll.so/win32u/gdi32 ELFs + wineserver); há **anti-debug conhecido**
(stub `int3` no startup, RVA `0x107774`; qualquer attach gdb precoce ou tardio faz o
vgc sair em ~5 s sem chegar a `141/91/181/HB`; ver §(14)-(17) e `late_attach1..3`).
Portanto técnicas que dependem de ptrace/debugger no processo vivo têm o mesmo risco.

| # | Abordagem | Como | Prós | Contras / riscos | Estado |
|---|---|---|---|---|---|
| 1 | **WineBoundary modelando o protocolo** (atual) | Unicorn executa PE+ELF a partir do snapshot; `_srv_reply` responde cada request wineserver em Python | já funciona p/ 60+ requests; não precisa wineserver | cada request novo exige handler; "sucesso sem efeito" (ex. `0x43 shared_file=0`); estado do processo (winstation/desktop/handles) recriado à mão; `0x30 get_handle_fd` com payload vazio = bloqueio atual | **não termina** — bloqueado em `0x30` (sys 1359) |
| 2 | **Wineserver real + Unicorn executando o VGC** (preferida) | Wine real lança `sc start vgc` (wineserver real, estado real) → para o vgc → snapshot → Unicorn executa; **syscalls do fd 7/8 encaminhados aos fds do vgc real** via `pidfd_getfd` (mesmo processo ainda parado, conexão viva) | respostas do wineserver são reais (winstation/desktop/handles/classes reais); Unicorn ainda executa/traça o VGC | handshake validado (§25.1); `pidfd_getfd` OK (root); exige manter vgc parado + wineserver vivo; fds `SCM_RIGHTS` de arquivos continuam lógicos | **em andamento**: host+snap nativo subindo; encaminhamento a implementar |
| 3 | **gdb / ptrace single-step / breakpoints** | `set follow-fork`, `catch syscall`, HWBP, etc. | ferramentas prontas; HWBP já usados no LWK | **anti-debug**: o stub `int3` (RVA `0x107774`) faz o vgc sair sob qualquer attach (precoce/tardio, pass/signal, sem BP de saída); SEH/VEH não encontrado p/ `0x107774`; evidência §(14)-(17) | **inviável** sem emular a entrega do `EXCEPTION_BREAKPOINT` ao SEH do vgc |
| 4 | **Intel PT (perf) / perf_event_open** | `perf record -e intel_pt//` no vgc nativo; trace de branches/HW sem parar o processo | não usa ptrace; HW trace de branch targets; o LWK já usa `perf_event_open` (Capstone/HWBP) | exige suporte `intel_pt` no host/VM; os PMU/PT ficam no **guest** para Wine (syscalls do Wine rodam no Linux host → PT cobre o vgc Linux-side e o userland Wine); **decodificação** precisa de perf/libipt + mapear 1,0M+ branches; anti-debug? PT não é debugger (sem ptrace) → **não dispara** o stub `int3` | **não testado** — hipótese promissora |
| 5 | **rr (record/replay)** | `rr record` do `wine sc start vgc`; replay determinístico | replay navegável; grava tudo (syscalls, memória, branches) | rr usa ptrace/HW counters → **anti-debug** provável (mesmo problemas 3); stack de syscalls do Wine (multi-thread) — rr suporta; custo alto | **não testado** — risco alto pelo anti-debug |
| 6 | **eBPF / uprobes / kprobes (trace só do VGC)** | uprobes em funções do vgc.exe (endereços fixos, ASLR off) ou `bpf_override_return`; `perf probe` | não é ptrace; baixo overhead; sem detecção via trap | só cobre pontos instrumentados (não instrução-a-instrução); precisa ASLR fixo (`checksec`: ASLR do PE é não-PIE? base 0x564700000 fixa nos snapshots); eBPF exige privileges (root ok) | **não testado** — bom para **eventos** (API/IOCTL/log), não para trace completo |
| 7 | **Emulação completa do lado Unix do Wine no Unicorn** | implementar syscalls Linux do `ntdll.so` (socket wineserver, futex, mmap, pthread) dentro do Unicorn | trace total sem processo real | é a abordagem 1+2 misturada: muito trabalho (glibc/pthread/TLS/signal) | **rejeitada** (inviável custo) |
| 8 | **Trace de hardware/emulador externo** (QEMU/KVM + gdbstub, Bochs, S2E, Intel VT-x) | rodar o vgc sob VM/QEMU com plugins de execução | sem ptrace no processo (VM) → anti-debug `int3` cai no handler real do Wine dentro da VM | QEMU user-mode do Wine inteiro é pesado; KVM + gdbstub é ptrace-like; alternativa: **qemu-user** com single-step pode não distinguir; plugin de trace QEMU (`-d in_asm`) dá trace de blocos | **não testado** — viável mas pesado |
| 9 | **Snapshot + continuação Unicorn sem wineserver real** (híbrido) | snapshot no meio do caminho já com estado (ex. pós-`91`/HB) + WineBoundary só p/ o que aparece adiante | já usado (`vgc_snap_poll`/`vgc_snap_after91` etc.) | só segue até o próximo request não modelado | já tentado, limitado |
| 10 | **Injeção no vgc (DLL / hook) p/ capturar API e memória** | `LD_PRELOAD` no wine (já feito p/ `waitsnap`), hook em exports do ntdll/win32u (só eventos) | simples; não é debugger | não dá trace de instruções; só eventos de API | **parcial** (logs `vgc_*.log` já capturados) |
| 11 | **Trace via sinais do Wine (sigaltstack) / LD_PRELOAD do handler SIGTRAP** | interceptar a entrega do `SIGTRAP` ao handler do Wine e re-entregar ao SEH do vgc como EXCEPTION_BREAKPOINT | resolve o anti-debug do `int3` para técnicas ptrace | o handler SIGTRAP do Wine é instalado via `rt_sigaction` **depois** do LD_PRELOAD (tentativa §(17) falhou); precisaria de ptrace/process_vm_writev ou `sigaction` hook no ntdll.so | **parcial** (§17 falhou) |

`AVALIAÇÃO` — para o objetivo "trace (RKTRACE) da execução do vgc":
- **#2** é a via preferida e está em execução: o vgc roda **dentro do Wine real** (wineserver real com estado real) e o Unicorn executa a partir do snapshot traçando o vgc, com o tráfego fd 7/8 encaminhado ao processo real via `pidfd_getfd`.
- **#4 (Intel PT)** e **#8 (QEMU/KVM)** são os únicos que **não usam ptrace** e portanto deveriam escapar do anti-debug do `int3`; #4 dá branch trace HW (não instrução-a-instrução) e #8 é pesado — candidatos de backup se #2 falhar.
- **#3/#5** (gdb/rr) estão bloqueados pelo anti-debug (FATO das §(14)-(17)).
- **#6/#10** dão eventos (não trace completo) — complementares.

### Atualização 2026-12-27 (27) — abordagem #2 FUNCIONA: Unicorn executa o VGC com wineserver real + RKTRACE

`FATO` — chain `/tmp/opencode/snap_and_trace.sh` (mesmo escopo systemd, guardrail 2G):
1. Wine real `sc start vgc` + `waitsnap_vgc.so` → vgc parado (SIGSTOP) → gdb dump do
   snapshot (`/tmp/opencode/vgc_snap_trace`, 650 mapas);
2. o mesmo escopo (o wineserver e o vgc vivo **morrem quando o escopo termina** — por
   isso a captura e o trace têm de rodar no mesmo escopo) roda `trace_fwd.py`;
3. `WineBoundary(ws_real_pid=<vgc parado>)`: `pidfd_getfd` pega os dup das pipes
   request/reply/wait do vgc parado (descobertas por inode ↔ `/proc/<wineserver>/comm`)
   e **encaminha `write`/`writev` no fd request e `read`/reply e `read`/wait** ao
   wineserver real — fd numbers mudam por execução (5/6, 6/7, ...), por isso a
   descoberta é dinâmica; a classificação é por direção (O_ACCMODE do vgc × peer).

`FATO` — com o forward o VGC **não** sai mais no request `0x30`; o wineserver real
respondeu `0xb0`, `0xba`, `0x91` (err=0; `0xba` reply_size=48), e o VGC seguiu para o
caminho de fonts (libfreetype) até o timeout de 90 s: `sys 122`, `RKTRACE 20.039.100 B`
(`/tmp/opencode/vgc_real.rktrace`, RKTR v2, FULL interval 1024, cap 2M steps), último RIP
`libfreetype.so.6.20.1+0x521b8` — **executando o VGC**.

`FATO` — o bloqueio anterior (timeout de read na fd reply) era **`writev`**: o cliente
Wine usa `writev` quando o request tem dados (request_size>0); o `_linux_write` forwardava
só `write` → o wineserver nunca recebia esses requests → sem reply. Corrigido em
`_linux_writev` (forwards para o fd real).

`FATO` — tentativa sem o forward de `writev`: `sys 57` e `exit(1)` após timeout; com o
forward de `writev`: `sys 133` (60 s) / `sys 122` (90 s), sem exit.

`OBSERVAÇÃO` — limitações: (a) o processo real fica parado (T) durante todo o trace — é
ele que segura a conexão do wineserver; (b) o snapshot é do SIGTRAP no startup (RVA
`0x107775`) e o trace só avança até onde o timeout permitir (~2M steps / 90 s);
(c) fds com `SCM_RIGHTS` (arquivos) continuam modelados no Guest; (d) sem `--rktrace`
não há contagem de instruções (opt-in).

`FATO` — análise do RKTRACE (`/tmp/opencode/vgc_real.rktrace`, 638 blocos / 652.666 registros,
2M steps cap, 90 s): amostra por bloco (FULL) rip → **47,5% região anônima r-xp**, 33,7%
libfreetype.so.6.20.1, 7,7% libc.so.6, 5,8% ntdll.so, 3,1% win32u.so, 1,6% ntdll.dll;
primeiro bloco rip `0x564807775` (SIGTRAP stub), último bloco rip `0x7eae355661b4`
(libfreetype+0x511b4, loop de font-config; 67× entre as 638 amostras). Ou seja o VGC parou
o capture na **inicialização de fontes do FreeType** — trabalho real de startup.

### Atualização 2026-12-27 (28) — mmap file-backed destrava o VGC; VGC sai limpo (DONE) em 439 syscalls

`FATO` — a causa do "loop de font-config" no `libfreetype+0x521b4` era **mmap file-backed
ignorado**: `_linux_mmap` não lia `fd`/`offset` (R8/R9) e mapeava páginas zero.  O VGC
chama `mmap(fd_of_vgasys.fon, 6512=0x1970, PROT_READ, MAP_PRIVATE, fd, 0)` (o `r13=0x1970`
visto no scan é o tamanho do arquivo); recebia zeros → FreeType reabria `vgasys.fon` 12×.
Fix: `_linux_mmap(..., fd, off)` + `_mmap_fill_file` (os.pread do fd real em `_ufdp` → copia
para a região) quando `fd` é host fd e MAP_ANONYMOUS (0x20) não está setado.

`FATO` — após o fix (chain `/tmp/opencode/snap_and_trace.sh`, guardrail 2G, sem rktrace,
TIMEOUT=90): `RESULT StopReason.DONE {} sys 439 elapsed 59.9` — o VGC **chama exit(60)**
de forma limpa (último RIP `libc+0x289a3` = `exit`), vgasys.fon 4×, depois `tahomabd.ttf`,
`uxtheme.dll` (procura em c:/windows/system32, c:/windows/system, c:/windows, Program Files,
z:/mnt/lwk/.../wine/x86_64-windows), locale `.mo` e `/proc/self/maps` (policies).

`FATO` — syscalls novos tratados no `WineBoundary`: `tgkill` (234 → 0), `rt_sigaction` (13 →
0, zera oldact), `sigaltstack` (131 → 0), `rt_sigqueueinfo` (129 → 0), `rt_sigsuspend` (130 →
-EINTR), `rt_sigreturn` (15 → 0).

`FATO` — antes do fix de sinais: 435 sys (U), tgkill → 436 sys, rt_sigaction → 439 sys, DONE.

`OBSERVAÇÃO` — o `exit` do VGC aqui vem cedo (470/500 syscalls) e não há arquivo de log novo
em `Program Files/Riot Vanguard/Logs/` (último 00:07).  Falta: (a) capturar RKTRACE do run
com o mmap file-backed (rktrace+caps) p/ comparar com `sc start vgc` nativo; (b) entender
por que o VGC fez exit(1?) nesse ponto — é o mesmo comportamento do `sc start` com o
`lwk-vgk` host ausente/registry?  Comparar com o nativo.

### Atualização 2026-12-27 (29) — fixes de continuidade: mmap punch, readlink, ring e dump de exceção C++ (2980 syscalls → abort int 0x29)

`FATO` — o `UNMAPPED_ACCESS` (591) visto depois do fix de `mmap` file-backed era o
`_mmap_ours` **reusando a reserva inteira**: uma seção `MAP_FIXED` que cai dentro de
uma reserva nossa de PE deve perfurar **só a janela pedida** (`mem_unmap(fb, ln)`) e
manter os pedaços antes/depois registrados em `_mmap_ours` (as páginas de gap do
reservation precisam continuar mapeadas; o loader lê os gaps). Fix em
`_linux_mmap` (`fixed_ours`: split da reserva em `[ob, fb)` e `[fb+ln, ob+ol)`).
Tentativas anteriores ("pop da reserva inteira" e `MAP_FIXED(0x10)=fixed`) foram
revertidas — ambas erradas.

`FATO` — `readlink`/`readlinkat` (89/267) passaram a ser tratados no `WineBoundary`:
política de FS (`_fs_open`/allowlist), resolução de libc (`/etc/localtime` →
`/usr/share/zoneinfo/Europe/Berlin`), `/proc/self/exe` modelado. Antes eram
`UNHANDLED` e cortavam o trace. Com isso o trace foi de 729 → **2980 syscalls**
(~66 s, `/tmp/opencode/goal-tests/snap_trace/trace.log`).

`FATO` — **ring diagnóstico** default ON (opt-out `LWK_UNICORN_RING=0`):
`UC_HOOK_BLOCK` guarda os últimos 512 blocos `(rip,size,rsp,rax,rcx,rdx,rsi,rdi)` em
`deque`; impressos como `STOP_RING ...` em `_h_intr`, `_fault` e `EMU_ERROR` do
`run()`. Custo medido: replay ~15 s → ~24 s (655 syscalls), fresh ~66 s (inalterado).
`UC_HOOK_CODE` por instrução é **inviável** (~20× mais lento).

`FATO` — o stop final (2980 syscalls) é `UNSUPPORTED_INTERRUPT int 0x29` em
`0x564c69d6b` (vgc RVA `0x569d6b`): `abort()` via
`IsProcessorFeaturePresent(0x17 = PF_FASTFAIL_AVAILABLE)` → 1 (kernel32+0xf4c4 →
kernelbase+0x37500 → ntdll+0x2edb0) → `mov ecx,7; int 0x29`. É o caminho
`FAST_FAIL_FATAL_APP_EXIT` do Wine/Windows: consequência de `terminate()` por
exceção C++ não tratada, não a causa. `get_process_debug_info` (req 0xa) responder
`0xC0000353 = STATUS_PORT_NOT_SET` é a resposta **normal** do wineserver.

`FATO` — `_dump_cpp_exception` (em `_h_intr`, para `intno=41`) varre a stack atrás de
um `EXCEPTION_RECORD` com `code=0xE06D7363` e imprime parâmetros + hex do objeto
(`CPP_EXC_RECORD`/`CPP_EXC_OBJ_HEX`). Resultado do fresh:
`code=0xE06D7363 addr=0x6fbbc63eb5ee (kernelbase RaiseException) npar=4
params=[0x19930520, 0x14ec70, 0x564db8268 (ThrowInfo), 0x564700000]`.
O objeto `0x14ec70` tem vtable `0x564d77450`, `+0x08 → 0x74ea90` → UTF-16
**`"41: %04x\n"`**; `ThrowInfo 0x564db8268` tem 5 catchables: `filesystem_error`,
`system_error`, `_System_error`, `runtime_error`, `exception` (TypeDescriptors
`0x564dc37f8..0x564dc38f8`). A string é **format string** (tabela
`"40: %04x"`, `"41: %04x"`, `"47: %04x"` em região heap rw-p `0x740000-0x810000`,
junto de `"USERPROFILE"`, `"APPDA"`, `"Files"`), não um caminho → é o caminho de erro
deliberado do Vanguard (ou teste anti-debug), não falha do nosso modelo de FS.
Cadeia de chamada observada: `0x564c7843c → 0x564c782f0 → 0x564c7b70c → stubs
VMProtect → ntdll → kernelbase+0x4a5ee (RaiseException) → … → 0x564c69d34 (abort)
← 0x564c69af8 ← 0x564c52264` (handler C++ MSVC no `terminate`).

`OBSERVAÇÃO` — o throw sai de código VGC ofuscado (VMProtect); o `WineBoundary`
sintético morre em 11 syscalls, então só o run real/replay reproduz o caminho.
O replay (`vgc_iter.sh`, ~12 s) só é confiável até o EOF do log gravado: o log
`vgc_live_ws.jsonl` pertence a um fresh diferente e o replay para em
`EMU_ERROR UC_ERR_WRITE_UNMAPPED` (655 syscalls) — não é regressão do engine.

### Atualização 2026-12-27 (30) — `"41: %04x"` é ID de mensagem de log do VGC (tabela por-thread); `141:` da referência é o mesmo bloco

`FATO` — o formato dos logs do VGC (`Logs/vgc_2026-12-27_00-07-25_decrypted.txt`, referência
nativa `sc start vgc`): cada linha é `[tid][timestamp][level]: <id>: <valor>`, ex.:
`0: 1.19.4-11+20261215.121922 ; Tue Dec 15 12:19:56 2026 ; 1210` (versão),
`108: "C:\Program Files\Riot Vanguard\vgc.exe"`, `286: 0x00000000`, `58: 0`,
`52:`, `54:`, `16: vgk`, `90: 429580418`, **`141: eu.vg.ac.pvp.net:8443;eu2.vg.ac.pvp.net:443`**,
**`91:`**, **`181: 0 ; 42 ; 456 ; ...`**, `HB: E000013A`, `27: vgm.exe`, `28: 0`,
`286: 0xe000013a`.  (Ver também `vgc_2026-12-26_15-13-07_decrypted.txt`.)

`FATO` — no snapshot do VGC, a região heap rw-p `0x740000-0x810000` contém **blocos de
tabela de log por thread**, cada um com 30 entradas de `0x30` bytes:
`[flag=3 u32][id u16][tag=0x8146 u16][fmt UTF-16][nome]`.  O bloco da thread main
(`0x74ea88..`): `1 '41: %04x\n'`, `2 '47: %04x\n'`, `3 '71: %ld\n'`, …, `18 '108: %s\n'`, …;
o bloco em `0x74f028`: `0 '141: %S\n'`, `1 '142: %s\n'`, … — ou seja, os ids dos
**format strings** são `id+1` (0-based no bloco, 1-based no formato).  O `"41: %04x\n"` do
`std::filesystem_error` é o **id 1 do bloco da thread main** (o `%04x` é um status/HRESULT).

`OBSERVAÇÃO` — o log de referência mostra que o VGC alcança `141`/`91`/`181`/`HB` no
caminho nativo; o trace Unicorn (2980 syscalls) não chega a escrever `Logs/` e aborta com
`filesystem_error(what="41: %04x\n")`.  Hipótese a checar no run em andamento: o
`WineBoundary` esquenta `openat` sempre `O_RDONLY` e nega caminhos fora da allowlist
(o `trace_fwd.py` usava `['/usr','/etc','/mnt/lwk','/sys']`, sem o prefixo
`/tmp/opencode/e2e-unicorn-run1`), então o VGC não consegue abrir/criar o arquivo de log em
`Program Files/Riot Vanguard/Logs` — e o erro vira `filesystem_error("41: 0000")`/etc.

### Atualização 2026-12-27 (31) — destrava o access a `Program Files/Riot Vanguard`; loop de base do loader = `MAP_FIXED (0x10)` não tratado

`FATO` — a allowlist do `trace_fwd.py` (usada no run de 2980 syscalls) era
`['/usr','/etc','/mnt/lwk','/sys']` — **sem o prefixo**
`/tmp/opencode/e2e-unicorn-run1`.  Com o prefixo na allowlist, o VGC (glibc/ntdll.so
via syscalls Linux) passa a `openat`/`newfstatat` em
`.../dosdevices/c:/Program Files/Riot Vanguard` e precisa de:
- `fcntl(F_GETFL=3)` (libstdc++ `std::filesystem` — retorna `O_RDONLY`); `F_SETFL=4` → 0;
- `getdents64(217)` (enumeração do diretório; `d_name` + `d_type`);
- `statfs(137)`/`fstatfs(138)` (`std::filesystem` — `f_type=0xEF53`, campos reais via `os.statvfs`);
- `mmap` PROT_READ-only grande (> cap de 1.5 GB) não deve virar `ENOMEM`: o
  VGC faz `mmap(hint, 0x73c000, PROT_READ, MAP_FIXED|PRIVATE|ANON)` (0x32) como
  probe/backing de view de 7.4 MB; antes o cap respondia `ENOMEM (probe=True)` e
  o loader repetia em loop (1341 probes, TIMEOUT 150 s).

`FATO` — o loop de 4 GiB (`mmap(a1, 0x100000000, PROT_NONE, 0x104022)` em
`0x200000000, 0x300000000, …` intercalado com `mmap(0x571010000, 0x73c000, PROT_READ,
0x32)`) é a busca de base do loader de PE do Wine.  A causa: `flags 0x32` é
`MAP_ANONYMOUS(0x20)|MAP_FIXED(0x10)|MAP_PRIVATE(0x2)` — **MAP_FIXED de verdade**.
O `_linux_mmap` só tratava `MAP_FIXED_NOREPLACE (0x100000)` como fixed; um
`MAP_FIXED` que sobrepõe mapeamento nosso caía no `_vmnext` (base errada) →
loader rejeitava e procurava outra base.  Fix: tratar `flags & 0x10` como
`MAP_FIXED` (split da reserva `_mmap_ours` + `mem_unmap` da janela + `mem_map`
exato em `a1`), mantendo o caso `MAP_FIXED_NOREPLACE` (EEXIST).  O comit do fix e
o resultado do fresh seguinte estão no log de commits.

`FATO` — depois do fix de `MAP_FIXED`: fresh8 (`TIMEOUT=150`, allowlist com o prefixo)
= 598 syscalls e o loader **mapeou a view em `0x100110000`** (`len 0x73c000`, fd 13,
`copied=7585792`) — o loop de 4 GiB sumiu.  O TIMEOUT 150 s cortou dentro do loop de
bookkeeping de proteção por página do Wine (`ntdll.so+0x65c93..0x65d36`, 1851 páginas
da view, sem syscalls) — legítimo, só lento em Unicorn.  fresh9 com `TIMEOUT=400`
rodando.  Commits: lwk-tools `280f68d` (fcntl F_GETFL, getdents64, statfs/fstatfs,
MAP_FIXED replace, PROT_READ large probe) + parent `9ec2bca`.

`FATO` — fresh9 (`TIMEOUT=400`): o VGC chega a `map_view` (req `0x45`) e **morre em
`exit(60)`** porque o `write` do request no fd 5 (pipe forwardado) devolveu **`EIO`
(`ret=-5`)**: `_linux_close` do `WineBoundary` fazia `os.close(dup)` quando o guest
fechava um fd que estava em `_ws_fwd` — matando o dup emprestado do vgc real
(`pidfd_getfd`), quebrando o pipe do wineserver real.  Fix: no `close` de fd
forwardado, **não** fechar o dup (o processo real continua usando o fd dele);
remover do mapa e registrar em `_ws_fwd_closed`.  Antes disso: `MAP_FIXED` mapeou a
view em `0x100110000` (7.4 MB, `copied=7585792`) e o loop de bookkeeping de páginas
do Wine (`ntdll.so+0x65c93..0x65d36`, sem syscalls) completou — 616 syscalls em 287 s.

`OBSERVAÇÃO` — fresh10 (fix do close): `CLOSE_EV` só em fds 1281-1285 (openat) e 13
(SCM_RIGHTS, handle do wineserver); o `WREQ 0x45` ainda dá `ret=-5` (EIO) no fd 6
(request pipe forwardado).  Não era o pop do `_ws_fwd` — o `os.write` no dup falha
com EIO de verdade (pipe do wineserver real quebrado antes do `map_view`).  O
`WineBoundary` agora imprime `WS_WRITE_ERR fd= dup= err=` para ver o errno exato e
qual dup (fresh11 em andamento).

`FATO` — fresh11: `WS_WRITE_ERR fd=5 dup=4 err=[Errno 32] Broken pipe` no `map_view`
(req 0x45).  O dup (fd 4 do processo `trace_fwd.py`) é o **read-end fechado** no
wineserver.  Causa provável: `( timeout 120 "$WINE" sc start vgc & )` no
`snap_and_trace.sh` matava o cliente `sc start` aos 120 s; o trace (287 s) só chega ao
`map_view` depois disso.  Fix: timeout do `sc start` → 900 s (fresh12 em andamento).

`FATO` — fresh12 (sc start timeout 900): EPIPE continua (`WS_WRITE_ERR fd=7 dup=4 err=[Errno 32] Broken pipe`), então não era o timeout.  **Causa**: o `_linux_recvmsg` real escrevia no cmsg o **número do fd host** do SCM_RIGHTS (ex. `13`), que colide com o fd 13 do **guest** (o vgc tem dois req pipes para o wineserver: `WS_FWD {13:'req'}`); o guest faz `mmap(fd=13)` e depois `close(13)` → `_linux_close` fecha o host fd 13 (que pode ser o dup de um pipe forwardado) e remove o ws_fwd 13 → pipe req quebrado → EPIPE no `map_view` (0x45) → `exit(60)`.  Fix: o cmsg leva um **fd sintético do guest** (alocado em `_ufdnext`, nunca colide com o namespace do guest), e `_ufdp[gfd] = host_fd` mantém o mapeamento para read/mmap/close.  fresh13 em andamento.

`FATO` — fresh13 (fd sintético no cmsg): EPIPE **persiste** (`WS_WRITE_ERR fd=5 dup=4
err=[Errno 32] Broken pipe`), então a colisão de número não era a causa (ou não só).
A sequência é: `recvmsg` SCM_RIGHTS (fds sintéticos 1286..1289) → `mmap(0x100110000,
fd=1289, copied=7585792)` → **EPIPE no `WREQ 0x45` no fd 5** (dup host 4) → `wine
client error:130` → `exit(60)`.  O host dup 4 (req pipe) tem o read-end fechado no
wineserver.  Agora o `WineBoundary` imprime `WS_WRITE_STATE`/`PROC_FD` no erro e o
`trace_fwd.py` intercepta `os.close` de qualquer dup do `_ws_fwd` (`CLOSE_DUP` +
stack) para ver quem fecha o dup — fresh14 em andamento.

`FATO` — fresh14: `CLOSE_DUP` = 0 (nós **não** fechamos o dup host 4; `PROC_FD`
mostra `4: pipe:[91872341]` aberto no momento do EPIPE) → o read-end no wineserver
que fechou.  `WS_WRITE_STATE`: `fwd={5:('req',4), 6:('reply',5), 9,10,11,12,14,15,66}`
(note: **dois pares** req/reply no guest: `5/6` e `12/11` + `66:'sock'`) e depois do
EPIPE o guest fecha 6,5 (cleanup do `wine client error:130` → `exit(60)`).  fresh15
roda com um watcher (`fast/watch_ws.py` → `ws_watch.log`) para ver se o **wineserver
real morre** durante o trace (e quando).

`FATO` — **fresh16 = 3636 syscalls** (vs 616 dos anteriores): o trace passou do
`map_view` (0x45), carregou vários módulos (`map_image_view 0x46` 2× ok, ex.
`0x180000000` len `0x84000`, `fd 1343` via SCM_RIGHTS, `copied=536576`) e acumulou
215 requests no wineserver; o **EPIPE só veio no 3º `map_image_view`** (req 0x46,
`ret=-5`).  O watcher (`ws_watch.log`) mostra o **wineserver vivo** até o script
terminar (`[2.1] pgrep: 3049441 …`, `[312.7] pgrep: (none)` = o `wineserver -k` do
fim) → o wineserver **não morre**: ele fecha **a conexão desse cliente** (o vgc).
A variabilidade entre runs (616 vs 3636) vem do estado/timing do snapshot (mesmo
`rip=0x564807775`, mas fds do `ws_fwd` e ponto de parada variam).

`OBSERVAÇÃO` — o cliente vgc tem **duas** conexões (fds 5/6 e 11/10 + wait pipe
8/9 e 13/14) + socket SCM_RIGHTS (61/66); o EPIPE acontece no req-pipe **5**
sempre depois de um `get_handle_fd (0x30)` → `recvmsg` SCM_RIGHTS → `mmap` do fd
sintético.  fresh17 captura os payloads dos requests (`REQPAY`, 0x41..0x46, 0x30,
0x15, 0x114) para ver qual request o wineserver rejeita/fecha antes do EPIPE.

`FATO` — **fresh17: sem EPIPE** e **3691 syscalls**!  Passou do 3º `map_image_view`
(0x46), fez `unmap_view` (0x49), `open_token` (0xde), `create_linked_token` (0x106),
e **abriu o diretório `Program Files/Riot Vanguard/Logs`** (`OPENAT_EV .../Logs ret
0x540/0x541`) — o VGC chegou ao ponto de abrir o Logs.  Parou em `brk` com
`UC_ERR_MAP` (erro do nosso `_linux_brk`, não do VGC): `mem_map(lo, hi-lo)` conflita
com página já mapeada (o Wine loader pode ter mapeado parte da região do break).
Fix: `_linux_brk` mapeia só as páginas de `[lo, hi)` que não estão mapeadas (via
`uc.mem_regions()`) + log `BRK_ERR`.  fresh18 em andamento.

`FATO` — fresh18: `BRK_ERR a1=0x555585fde000 brk=0x1d0000000000 err=too many values to
unpack (expected 2)` — dois bugs no meu fix: `uc.mem_regions()` devolve tuplas de
**3** elementos `(begin, end, perms)` (não 2), e o `brk` base é **`0x555585fde000`**
(o fim do data segment que o loader definiu), não `0x1d0000000000`.  Fix:
`_linux_brk` com semântica Linux: base = primeiro `a1` (`_brk_base`), páginas já
mapeadas puladas via `r[0], r[1]`.  fresh19 em andamento (também checa se surge
arquivo novo em `Logs/`).

`FATO` — fresh19: o `brk` passou (base 0x555585fde000), 3670 syscalls, mas o EPIPE
voltou (`WS_WRITE_ERR fd=6 dup=4`) — desta vez no `close_handle (0x15)` logo após o
`mmap(0x180000000, 0x84000, PROT_NONE, 0x4032)` (reserva) depois de `unmap_view
(0x49)`.  A variabilidade entre runs (EPIPE no 1º/3º view) confirma que o wineserver
**não rejeita uma request específica**: está fechando a conexão em algum ponto
aleatório (timing/estado do snapshot).  A pista nova: em fresh17 **chegou a abrir
`Program Files/Riot Vanguard/Logs`** (`OPENAT_EV .../Logs ret 0x540/0x541`) e o
`brk` foi o único bloqueio; em fresh19 o mesmo caminho não chegou a Logs.  fresh20
loga o `flags` nos `OPENAT_EV` e `STAT_LOGS` (newfstatat em Logs) para ver se o VGC
abre/cria o arquivo de log.

### Atualização 2026-12-27 (36) — fresh20: VGC abriu `Logs/` e tentou `vgc_1970-01-01_00-00-00.log`; `brk` devolvia o break errado (UNMAPPED_ACCESS no `sysmalloc`)

`FATO` — fresh20 (`switch` sem EPIPE): **3691 syscalls**, `STAT_LOGS` em
`.../Program Files/Riot Vanguard/Logs/vgc_1970-01-01_00-00-00.log` (relógio 1970 =
`clock_gettime` modelado `{1,0}`), `OPENAT_EV .../Logs ret 0x540 flags 0x800`
(O_DIRECTORY) e `ret 0x541 flags 0x0`.  O VGC **chegou ao ponto de abrir o arquivo
de log** (ainda não criou: o `openat` do arquivo `.log` em si não aparece — só o
stat).  Depois: `UNMAPPED_ACCESS` em `0x555588e6a9d8` (rip `libc.so.6+0xac512` =
`sysmalloc`, `malloc/malloc.c:2935`) — o glibc `sbrk` recebeu o **brk antigo errado**:
o fix anterior (fresh18) fazia `_brk = a1` no 1º `brk`, devolvendo `a1` como old;
o old real é o **fim do `[heap]` do snapshot** (`0x555588e6a000`).  Fix: `_linux_brk`
inicializa `_brk` com o fim da região `[heap]` do snapshot (fallback 1º a1), devolve
o old break e mapeia só páginas não mapeadas.  fresh21 em andamento.

`OBSERVAÇÃO` — o nome `vgc_1970-01-01_00-00-00.log` (fresh20) vem de `time()=0`:
o `vvar_model` zera a página `[vvar]` e o glibc resolve `time()`/`clock_gettime`
pelo **vDSO** (`__vdso_gettimeofday`), que lê `[vvar]` → `tv_sec=0` → epoch Unix
1970-01-01.  (O `CLOCK_GETTIME` syscall modelado devolve `tv_sec=1000000` =
1970-01-12; as syscalls 96/201/229 nem aparecem no SYSHIST — o caminho é o vDSO.)
É cosmético (nome do arquivo de log); não bloqueia.

`OBSERVAÇÃO` — fresh21: EPIPE voltou (3636 syscalls, `WS_WRITE_ERR fd=5 dup=4` no
`map_image_view 0x46` de `0x180000000`, depois de `get_handle_fd/recvmsg` com fd
1343) — intermitente: o mesmo código no fresh20 não teve EPIPE (chegou a `Logs/`).
A causa do EPIPE (wineserver fecha a conexão do cliente) ainda não é determinística
→ rodar fresh22 para passar do brk com sorte; se o EPIPE repetir, capturar stderr do
wineserver/ver qual request o derruba.

`FATO` — fresh22: EPIPE **consistente** (3636 syscalls, `exit(60)`, sem Logs) no
**4º `map_image_view (0x46)`** de `0x180000000`, depois de `get_mapping_info (0x43,
rsize=162)` → `get_handle_fd (0x30)` → `recvmsg` SCM_RIGHTS (fd 1343) → `mmap(fd=1343)`.
O fresh20 só não chegou nesse ponto porque o `sysmalloc`/brk o matou antes (brk já
corrigido).  Para ver **por que o wineserver fecha a conexão do cliente**, o
`snap_and_trace.sh` agora sobe o wineserver real em foreground
(`wineserver -f -d1 > fast/ws_stderr.log`); fresh23 em andamento.

### Atualização 2026-12-27 (37) — CAUSA do EPIPE: SCM (services.exe) time out de 300 s e mata o vgc (conn fechada); acelerar o trace

`FATO` — stderr do wineserver em foreground (`wineserver -f -d1`, fresh23 →
`/tmp/opencode/fast/ws_stderr.log`) mostra o evento: o **service control manager**
(processo `0050`, `services.exe`) faz `ioctl(FSCTL_PIPE_LISTEN)` e
`select( timeout=+299.9996899 … )` (300 s); no wakeup `TIMEOUT`:
`terminate_process( handle=01a0, exit_code=0 )` → `012c: *killed* … *sent signal*
SIGQUIT`.  `012c` é o **vgc** (a mesma conexão cujos fds forwardamos).  O wineserver
fecha a conexão do 012c morto → o nosso `write` no req pipe dá **EPIPE**.
O timeout de 300 s do SCM é fixo e começa no `sc start`; o trace leva ~290-310 s
até o 4º `map_image_view` — colide com o limite.  O fresh20 (que não deu EPIPE)
passou dos 300 s por causa do `sysmalloc`/brk, não do timeout (o SCM mata depois).

`FATO` — no stderr (próximo do kill): `012c: get_handle_fd(handle=0074)` →
`*fd* 0074 -> 205` → `get_mapping_info(handle=0074)` — o SCM timeout chegou entre o
`get_handle_fd` e o `map_image_view` seguinte.  O 012c recebeu SIGQUIT do wineserver
e a conexão fechou.

**Estratégia**: o trace precisa terminar o handshake **antes dos 300 s** do SCM
(timeout fixo).  fresh24 roda com `LWK_UNICORN_RING=0` (sem o hook de bloco; economiza
~30-40%) e com marcadores `TIMING sys=N t=…` no `trace_fwd.py` para medir onde o
tempo vai.  Se ainda não bastar: otimizar `_mmap_fill_file`/page-loop e as syscalls
mais quentes.

`FATO` — **o timeout de 300 s do SCM é configurável no registry do prefixo**:
`/tmp/opencode/e2e-unicorn-run1/game/prefix/system.reg`
`[System\ControlSet001\Control] "ServicesPipeTimeout"="300000"` (ms; lido pelo
`services.exe` do Wine — strings `service_pipe_timeout`/`service_kill_timeout`).
Subido para **3600000** (1 h) no prefixo descartável (`system.reg.bak` guardado).
O wineserver/_services_ lê o valor ao iniciar → vale para o próximo fresh.

`FATO` — fresh24 (ring OFF, `LWK_UNICORN_RING=0`): TIMING mostra o custo — sys
0→750 leva **144.5 s** (loop de page-protection do Wine no 1º/2º map), depois
750→3500 em **34 s**; sem EPIPE (ring off + registry ainda 300 s: chegou a
`OPENAT_EV .../Logs ret 0x541` antes do timeout).  Depois do `openat(Logs)`
ret 0x541 **nenhum syscall novo** (o `openat` do arquivo `.log` não aparece) e o
Unicorn ficou girando até o timeout externo (`rc=124`, 750 s) — loop CPU-bound sem
syscall (ou `TIMEOUT` interno não interrompeu).  fresh25 com ring ON +
`ServicesPipeTimeout=3600000` para ver o `STOP_RING`/RIP do loop depois do openat(Logs).

`FATO` — fresh25 (ring ON, registry 1 h): TIMING igual ao fresh24 — sys 0→750 =
164 s, 750→3500 em 126 s, depois `openat(Logs) ret 0x541` (22:44:44→22:50:46 =
362 s) sem mais syscalls → loop **user-space** (sem syscall) ou syscall não logado.
O `TIMEOUT` interno não gerou RESULT (o `timeout` externo matou antes).
`LWK_BLOCK_WATCH=N` novo no `_h_ring` (a cada N blocos imprime
`WATCH blocks=… rip=<mod+RVA> sys=…`): fresh26 com `LWK_BLOCK_WATCH=2000000` +
ring ON para ver o RIP do loop depois do `openat(Logs)`.

`OBSERVAÇÃO` — fresh26 foi um flake de inicialização: o `WS_FWD` veio só com
pipes `'other'`/`wait_r`/`wait_w` (`{7:'other',9:'other',10:'other',11:'wait_r',
12:'wait_w',14:'other',17:'wait_r',18:'wait_w',56:'sock'}`) — a conexão
req/reply do wineserver não foi capturada e o vgc saiu em 8 syscalls (`exit 60`).
Repetido como fresh27 (mesmo `LWK_BLOCK_WATCH=2000000` + ring ON).

`FATO` — fresh26/27 foram flakes de inicialização: `WS_FWD {}` / só pipes `other` —
porque haviam **processos wine órfãos** do fresh25 (`winedevice.exe`, `sc.exe start
vgc`, `timeout 900 wine sc start vgc` do `sc start` timeout 900) segurando o
prefixo/wineserver; `find_vgc_pid` pegou um vgc errado.  Limpeza: `pkill` dos
órfãos; fresh28 em andamento.

`NOTA` — ambiente: o usuário rodou `source /root/workplace/lwk-runtime/.venv-griffin/bin/activate`
(python3 3.10.14 do venv griffin).  Para comandos Python desta investigação manter
o interpretador canônico `/root/.pyenv/versions/3.10.14/bin/python3.10` (Triton/pydeps)
ou o do venv quando o `source` estiver ativo; este shell não persiste o source entre
tool calls.

`FATO` — fresh28 (WATCH 2M, ring ON): depois de `openat(Logs) ret 0x541` (sys ~3500,
t=294 s) **não houve mais nenhum WATCH de bloco** nem syscall — ou seja, o guest não
está girando em blocos (o hook de bloco não dispara).  Hipótese: uma **única
instrução/TB** com `rep movsb/stosb` de contagem gigante (ou loop dentro de um TB),
onde o `emu_start(timeout=…)` do Unicorn não interrompe.  `WALL_WATCHDOG=N` novo no
`trace_fwd.py`: uma thread de relógio chama `uc.emu_stop()` (thread-safe) após N s,
para o `run()` retornar TIMEOUT e imprimir o `STOP_RING` (últimos blocos) + RIP.
fresh29 com `WALL_WATCHDOG=340` + `LWK_BLOCK_WATCH=2000000` + ring ON.

`FATO` — fresh29 repetiu o flake (órfãos `winedevice.exe`/`sc.exe start vgc` do
fresh28 ainda vivos; `WS_FWD {}` → vgc exit em 8 syscalls).  `pkill` dos órfãos
(inclusive o `vgc.exe` em estado `Tsl`) → fresh30.

`FATO` — fresh30: `WALL_WATCHDOG=340` chamou `emu_stop` → `emu_start` retornou e o
`run()` fez `StopReason.DONE {}` (sem `STOP_RING`, porque o branch TIMEOUT exige
elapsed ≥ timeout_seconds=600).  Muito lento: 750 syscalls em 321 s (vs 144 s no
fresh24) — a VM estava sob carga (wineserver -d1 logging + órfãos).  Fix: o watchdog
agora seta `ctx.stop(TIMEOUT, timeout_seconds='wall_watchdog')` antes de
`emu_stop()` e o `run()` imprime `STOP_RING` no DONE-por-emu_stop.  fresh31.

`FATO` — fresh31: watchdog disparou → `StopReason.TIMEOUT {'timeout_seconds':
'wall_watchdog'}` em sys **1114** (t=340 s), **sem `STOP_RING`** (o `run()` só
imprime ring no branch RUNNING; como o watchdog já setou TIMEOUT, pula o branch).
`last RIP kernelbase.dll+0x84f65`.  O hang em **sys 1114** apareceu nos fresh30 e
fresh31 (último evento: RREP 4-byte `err=0x31`, depois `close_handle (0x15)` →
RREP rsize=0 → hang) — **mas a máquina está carregada** (load avg 8-10, 4 cores) e
os fresh30/31 ficaram ~2× mais lentos (750 sys em 330 s vs 144 s).  Fix: o watchdog
imprime `STOP_RING` antes do `emu_stop`; fresh32 com `WALL_WATCHDOG=150` +
`LWK_BLOCK_WATCH=500000` para pegar o ring do hang de sys 1114 rápido.

`OBSERVAÇÃO` — fresh32 (WALL_WATCHDOG=150, LWK_BLOCK_WATCH=500000) estava rodando no
momento da checagem (trace em 31 KB, 23:22:59; WS_FWD ok `{5:'req',8:'reply',...}`).
Como o `WALL_WATCHDOG=150` está curto, alterado para `WALL_WATCHDOG=200` +
`LWK_BLOCK_WATCH=1000000` (fresh33) para pegar o `STOP_RING` do hang de sys 1114.

`FATO` — fresh32/33: **flakes de inicialização** (`WS_FWD {}` / `WS_FWD` sem
req/reply): o fresh33 saiu em 9.8 s com 583 syscalls lendo `/sys/devices/...` (o
`wine`/`waitsnap` rodou outro vgc? — o trace leu só sysfs: `openat` em
`/sys/devices/system/cpu/...` — o vgc do **wineboot/system** não o vgc do
serviço; ou o `find_vgc_pid` pegou o processo errado).  O `pkill` anterior limpou
os órfãos mas o `sc start vgc` do fresh32 (timeout 900) continuava rodando e o
`find_vgc_pid` achou o pid de outro processo.  fresh34 em andamento (limpar órfãos
antes).

### Atualização 2026-12-27 (44) — GARGALO do hang: `mprotect` do view (7.4 MB) fazia 1851 `uc.mem_protect` página-a-página em Python (~200 s); fix: 1 chamada de range

`FATO` — fresh34 (WALL_WATCHDOG=200): `STOP_RING` saiu (ring impresso pelo watchdog)
com o loop `ntdll.so+0x65c93..0x65d23` (page-protection bookkeeping do Wine) e a
última syscall do TAIL é `mprotect(0x100110000, 0x73c000, PROT_READ)` → retornou 0.
O `last RIP` ficou em `libc.so.6+0x125b2d` = epílogo de `__mprotect` (syscall).
**Causa do tempo**: o handler `MPROTECT` fazia `for off in range(0, ln, 0x1000):
ctx.machine._map_page_for(addr+off); uc.mem_protect(addr+off, 0x1000, p)` —
1851 chamadas de `uc.mem_protect` em Python para o view de 7.4 MB, cada uma
re-mapeando e invalidando TBs no Unicorn → ~200 s (o WALL_WATCHDOG cortou).
Fix: **uma** chamada `uc.mem_protect(addr, ln, p)` para o range inteiro
(fallback página-a-página só se falhar).  Isso deve cortar ~200 s → ms.
fresh35 em andamento.

### Atualização 2026-12-27 (45) — sys 1114 continua lento: loop de collation/sort do kernelbase (NLS `sortdefault.nls`); fresh36 deixa rodar mais

`FATO` — fresh35 (mprotect fix): 750 sys em 122 s (antes 160-330), mas ainda
`TIMEOUT wall_watchdog` em **sys 1114** (200.1 s).  `STOP_RING` mostra o loop em
`kernelbase.dll+0x74690/0x746a9/0x746ae/0x7464a/0x7493d/0x75db5..0x75e59/0x74830`
e o registro aponta `[rip+0x4b281]` → **`share/wine/nls/sortdefault.nls`**
(`0x3b0010`, tabela de pesos de collation 16-bit; `0x745a0` faz busca binária na
tabela; `0x74690` = append byte num buffer `<Buffer>` com `[+0x18]` len/`[+0x14]`
cap/`[+0x10]` cap/`[+0x00]` ptr, cresce via heap).  É o caminho
`CompareString`/`RtlCompareUnicodeString`/`LCMapString` (collation) — loop
O(n²) provavelmente de ordenação/comparação de strings grandes ou lista.  Não é
loop infinito: é lento (~60 s nesse ponto).  fresh36: `LWK_UNICORN_RING=0`,
`LWK_BLOCK_WATCH=0`, `WALL_WATCHDOG=480`, `TIMEOUT=600` para deixar passar e ver
se continua (e se cria o log / chega ao handshake).

`FATO` — fresh36 (`LWK_UNICORN_RING=0`, blockwatch 0, watchdog 480, TIMEOUT 600):
com o `mprotect` fix o trace ficou **muito rápido**: 3500 sys em **37.3 s** (era
~290 s).  Depois de `openat(Logs) ret 0x541` parsou de novo (sem syscalls até o
`timeout 600` externo; rc=124, sem RESULT — o watchdog não retornou desta vez).
O hang pós-`openat(Logs)` continua: fresh37 com ring ON + `WALL_WATCHDOG=90` para
pegar o `STOP_RING` exato desse hang (em ~37 s já chega lá).

`FATO` — fresh37 foi outro flake (`WS_FWD {}`, 11 syscalls).  O `snap_and_trace.sh`
agora mata órfãos **no início** (`pkill -u debugger -f winedevice|sc.exe start vgc|wine sc start|vgc.exe`)
antes de subir o wine, para não repetir o flake.  fresh38 em andamento (ring ON +
WALL_WATCHDOG=90).

### Atualização 2026-12-27 (47) — fresh39: o loop agora é `libfreetype` → `__strcmp_avx2` varrendo a reserva (0xc0d0000); `PY_DUMP_AFTER` (faulthandler) no trace_fwd

`FATO` — fresh39 (ring ON, WALL_WATCHDOG=90): `TIMEOUT` em **sys 1078** (90 s); o
`STOP_RING` é `libfreetype.so.6.20.1+0x77180..0x77194` → `+0xd630` →
`libc.so.6+0x18af90` (**`__strcmp_avx2`**) em loop, com `rax` varrendo
`0x2b200000 → 0x3b600000 → 0x3ba00000` (dentro da **reserva PROT_NONE**
`0xc0d0000..0x6de40000` que foi parcialmente mapeada).  É o FreeType varrendo
memória como se fosse um arquivo/fonte e chamando strcmp a cada passo (o
`libfreetype+0x827b0` é o wrapper com `0x5d`/0x5b) — provável ponteiro/tamanho
errado vindo do nosso side (a reserva 4 GiB do loader vs um ponteiro de string).
O `fresh40` roda com `LWK_UNICORN_RING=0` + `PY_DUMP_AFTER=110` (novo: faulthandler
do Python no `trace_fwd.py`, imprime a stack Python em 110 s) para ver se o hang é
**dentro de um handler nosso em Python** (mmap/mprotect/getdents) ou no JIT do
Unicorn.  (Nota: "bsort" não existe nos docs/git — o análogo de sort é o
`[QSORT]`/`lwk_stub_qsort` em `src/nt/ntcrt_stubs.c`, stub de import do driver LWK,
não este loop de kernelbase/libfreetype.)

### Atualização 2026-12-27 (48) — CAUSA do hang pós-`openat(Logs)`: lazy page mapping do snapshot (1 página por fault em Python) — bulk-map 4 MB

`FATO` — fresh40 com `PY_DUMP_AFTER=110` (faulthandler): a thread principal está
em `vgc_trace.py:1695 _map_page_for` ← `_h_mem` ← `unicorn.py mem_map` — ou seja, **não
está travada: está mapeando páginas do snapshot uma a uma via `_h_mem` (strict lazy
mapping)**.  A região rw-p de 151 MB (`0x29a0000..0xbec4000`) do snapshot precisa
de ~38k faults em Python = dezenas de segundos/minutos; o `TIMEOUT wall_watchdog` de
120 s ocorreu em sys 3672 com `last RIP 0x566984ba4` (vgc text).  O
`libfreetype/__strcmp_avx2` que varria `0x3b600000` (reserva) no fresh39 é isso:
o guest lê memória mapeada assim, fazendo strcmp.

Fix: `_map_pages_bulk` — no fault, quando a página está num slice de até 4 MB
totalmente dentro da região (páginas completas), mapear o slice inteiro de uma vez
(`mem_map(range)` + `mem_write(snapshot.read(range))`); fallback página-a-página
se o bulk falhar (`LWK_NO_BULK_MAP=1` desliga).  fresh41 em andamento.

### Atualização 2026-12-27 (49) — fresh41 faulthandler: agora em `_linux_brk` → `mem_map` (loop com `uc.mem_regions()` por chunk 64KB) — fix: regs uma vez, chunks 1 MB

`FATO` — fresh41 com o bulk-map passou do `_map_page_for` e o faulthandler
(`PY_DUMP_AFTER=110`) mostrou a thread principal em
`vgc_trace.py:_linux_brk` ← `uc.mem_map` (unicorn.py:831) — o loop do `brk` chamava
`uc.mem_regions()` (que **reconstrói a lista inteira de regiões a cada chamada**) por
cada chunk de 64 KB; com milhares de páginas mapeadas (bulk) isso vira O(N·M).
Fix: computar `regs` ordenada **uma vez** por `brk`, chunks de 1 MB.  fresh42 em
andamento.

`OBSERVAÇÃO` — fresh42: flake de inicialização (`WS_FWD {}`, 11 syscalls; provável
órfão/timing do `sc start` vs `find_vgc_pid` mesmo com o pkill inicial — os
`winedevice` do fresh40/41 ainda estavam vivos quando o pkill rodou? O pkill mata
por nome `winedevice` com `-u debugger -f`; os `winedevice` têm cmdline
`C:\windows\system32\winedevice.exe` → `-f winedevice` casa).  Repetido como fresh43.

`FATO` — sobre o nome do log: **já vimos**, em fresh20/24/25/36/41/43, o VGC
estatando `.../Logs/vgc_1970-01-01_00-00-00.log` e abrindo o diretório `Logs`
(`openat .../Logs ret 0x540 flags 0x800` = O_DIRECTORY e `ret 0x541 flags 0x0`), ou
seja, o **nome já está definido** (o `1970-01-01_00-00-00` vem do vDSO `[vvar]`
zerado → `time()=0`).  O que ainda **não** aparece é o `openat` **do arquivo
`.log` em si** (criar/abrir para escrita) — o trace para logo depois do `openat`
do diretório.

`FATO` — fresh43 (bulk-map + brk-fast): 3500 sys em 99.8 s, chega ao `openat(Logs)
ret 0x541` e o faulthandler (110 s) mostra a thread principal **ainda em
`_linux_brk` → `uc.mem_map`** (vgc_trace.py:3695) — o `brk` após o `openat(Logs)` está
mapeando um **span enorme** em chunks (loop Python que o `emu_stop` do watchdog não
interrompe).  Instrumentação: `BRK_REQ a1=… cur=… span=…` e **cap**: se o span >
64 MB, retorna o `cur` (não mapeia — como Linux faria se `brk` excedesse o limite).
fresh44 para ver o `a1` real.

### Atualização 2026-12-28 (51) — fresh44: BRK_REQ mostra `cur=0x1d0000000000` (bug: `WineBoundary` sem `.snapshot` → `[heap]` não achado → span 0x385595013000 → BRK_CAP) e `lseek(fd=584)` UNHANDLED

`FATO` — fresh44 (`BRK_REQ`/`BRK_CAP`): `BRK_REQ a1=0x555595013000 cur=0x1d0000000000
span=0x385595013000` — o `cur` era o **default `0x1D0000000000`**, não o fim do
`[heap]` (0x555594ff2000).  Causa: `_linux_brk` faz `for r in self.snapshot.regions` —
`WineBoundary` **não tem `self.snapshot`** (só o `Machine` tem) → `AttributeError` →
`he=None` → `_brk` fica no default.  Fix: `handle()` guarda `self.snapshot =
ctx.snapshot` na entrada.  O `BRK_CAP` (span > 64 MB) devolveu `cur` → o vgc fez
`MMAP 1MB`, tentou de novo dois `openat(Logs)` (0x542/0x543) e depois
`lseek(fd=584)` → UNHANDLED.  `lseek` em fd desconhecido agora devolve **-EBADF**
(como Linux) em vez de parar o trace.  fresh45 em andamento.

### Atualização 2026-12-28 (52) — fresh45 lento (250 sys em 80 s!) = load 11 + 20 processos wine órfãos (services/svchost/plugplay de rodadas antigas) + `wineserver -d1`; limpeza ampla e `-d1` removido

`FATO` — fresh45: `TIMING sys=250 t=79.9` (vs 19-23 s nos runs limpos) → a máquina
estava com **load average 11** (4 cores) por causa de **20+ processos wine órfãos**
dos runs anteriores (`services.exe`, `svchost.exe`, `plugplay.exe`, `explorer.exe`,
`rpcss.exe` de cada fresh que ninguém matou) + o `wineserver -f -d1` logando 21 MB no
stderr.  O faulthandler mostrou a thread principal em `emu_start` (código guest
girando).  `snap_and_trace.sh` agora: `wineserver -f` **sem** `-d1`; novo
`fast/run_fresh_clean.sh` mata os órfãos (`services.exe`/`svchost.exe`/`plugplay.exe`/
`explorer.exe`/`rpcss.exe`/`winedevice`/`wineserver`/`vgc.exe`/`sc.exe`) antes de
rodar.  fresh46 em andamento.

### Atualização 2026-12-28 (53) — fresh46 (limpo, sem -d1): 3500 sys em 51 s (era 100-120 s); novo stop: `syscall 75` = `fdatasync` → no-op

`FATO` — fresh46 (após limpeza dos órfãos e `wineserver -f` sem `-d1`): **3500 sys
em 51.1 s** (2× mais rápido que fresh45/44).  Chegou ao `STAT_LOGS` do
`vgc_1970-01-01_00-00-00.log` e parou em
`UNSUPPORTED_EXTERNAL_OPERATION {'syscall': 75}` = **`fdatasync`** (x86_64
`__NR_fdatasync=75`).  Fix: `fsync`(74)/`fdatasync`(75) → sucesso no-op
(`cw`-style).  fresh47 em andamento.

### Atualização 2026-12-28 (54) — **O LOG FOI CRIADO** (`Logs/vgc_1970-01-01_00-00-00.log`, 0 bytes); VGC fez `fdatasync`×4 e `exit_group` (syscall 231); `write` em fd de `_ufdp` era descartado

`FATO` — fresh47 (fsync no-op, limpo, sem -d1): 3500 sys em 36.6 s, 3860 sys total,
`RESULT UNSUPPORTED_EXTERNAL_OPERATION {'syscall': 231}` = **`exit_group`** (libc
`exit_group` wrapper `libc.so.6+0xee01d`) — o vgc chamou `exit()` depois de:
`WREQ 0x8a read`(async)×6, `0x88 get_async_result`, `0x5e get_key_value`, `0x104
grant_process_admin_token`, `0x49 unmap_view`, `0x7 terminate_process`×2,
`close_handle`...  E **o arquivo `Program Files/Riot Vanguard/Logs/vgc_1970-01-01_00-00-00.log`
existe** (0 bytes, mtime 00:22:40) — criado via wineserver `create_file` (real, no
prefixo).  Como está **0 bytes**: o vgc escreve o log pelo fd do handle
(`get_handle_fd` → SCM_RIGHTS → fd sintético em `_ufdp`), e o `_linux_write`/
`_linux_writev` **não tinha branch para `_ufdp`** — devolvia sucesso n (dados
descartados!).  Fix: `write`/`writev` em fd com host fd em `_ufdp` → `os.write`
real.  fresh48 em andamento.

### Atualização 2026-12-28 (55) — fresh48: log criado de novo (0 bytes) e `exit_group`; `get_handle_fd` devolveu `0xc00000cb`; strace no wineserver para ver quem cria o `.log`

`FATO` — fresh48 (write host-fd fix): 3500 sys em 36.5 s, 3880 sys total, mesmo
`exit_group (231)`.  O `Logs/vgc_1970-01-01_00-00-00.log` foi criado de novo (0 bytes,
00:24:34) — mas **nenhum `create_file (0x2c)`** apareceu nos WREQ (todos os 237 writes
no fd 5 foram requests: 0x15×117, 0x5c×52, 0x114×12, 0x43×11, 0x30×9, 0x41×7, 0x8a×6,
…) e **nenhum write ao fd do log** (o `_ufdp` branch não foi exercitado).  O
`get_handle_fd (0x30)` depois do `openat(Logs)` devolveu `0xc00000cb`
(STATUS_INVALID_PIPE_HANDLE/invalid handle) — o vgc não conseguiu o fd do log.
O fresh49 roda com **strace no wineserver** (`-e trace=openat,open,write,rename` →
`/tmp/opencode/fast/ws_strace.log`) para ver quem criou o `.log` e o que o wineserver
fez.

### Atualização 2026-12-28 (56) — strace do wineserver: **o wineserver abriu o `.log`** (`openat O_WRONLY|O_CREAT` → fd 203, `O_NONBLOCK`) e respondeu **`0xC00000CB = STATUS_BAD_DEVICE_TYPE`** ao `get_handle_fd`; nada escrito no fd 203

`FATO` — fresh49 com `strace -f` no wineserver (`fast/ws_strace.log`):
`openat(".../Logs/vgc_1970-01-01_00-00-00.log", O_WRONLY|O_CREAT|O_NONBLOCK, 0666)
= 203` (linha 22243) — **o wineserver cria o arquivo** (o `create_file` do cliente
é real; nos nossos WREQ a contagem de ids não bate com o `protocol.def` — ex. 0x5c×52
= create_file real).  Depois disso: **nenhum `write(203)`** (o wineserver não
escreve nada) e a reply do `get_handle_fd (0x30)` após o `openat(Logs)` é
`0xC00000CB` = `STATUS_BAD_DEVICE_TYPE` (=> o wineserver devolveu
`FD_TYPE_INVALID`, o cliente não recebe fd, não escreve o log → 0 bytes → exit).
O fresh50 loga o **payload hex** dos requests `0x30`/`0x5c`/`0x8a` (`WREQ_HEX`) e
`FSYNC_EV fd` para ver qual handle o `get_handle_fd` pediu (e se é o do `.log`).

`FATO` — fresh50 (`WREQ_HEX`): os `get_handle_fd (0x30)` pediram handles `0x54, 0x58,
0x68, 0x74, 0x68, 0x74, 0x68` (offset 12 do request) — o último (`0x68`, depois dos
`STAT_LOGS`/FSYNC) é o que recebeu `0xC00000CB = STATUS_BAD_DEVICE_TYPE`.  `0x68` já
tinha sido usado antes (`get_handle_fd(0x68)` → fd 1340) e realocado pelo wineserver.
Os `FSYNC_EV` do fresh50 têm **fds lixo** (`0x68b0e7299cff5d69`, `0x38b0c2299cff7d69`,
`0x14f069` = 1372265) — chamadas `fdatasync` do guest com fd inválido.  Próximo passo:
rodar um fresh com `wineserver -f -d1` (uma vez, para ver o fluxo de handles/respostas
no log do servidor: `create_file` do `.log`, `get_handle_fd` etc pelo texto do -d1).

### Atualização 2026-12-28 (58) — **CAUSA DO `exit_group`**: o vgc faz `pipe2 → new_thread(request_fd=100)` e o wineserver responde **`INVALID_HANDLE`**; o vgc termina com `exit_code=0x2712 (=10002)`

`FATO` — fresh51 com `wineserver -f -d1` (stderr `fast/ws_stderr.log` 21 MB): no
processo `0128` (vgc), perto do fim:

```
0128: open_key ... ServiceCurrent = 5 ; open_file_object "\\??\\pipe\\net\..." (handle 0070)
0128: create_event ... handle=0074 ; make_process_system( handle=ffffffff ) = 0 { event=0078 }
0128: new_thread( process=ffffffff, access=001fffff, flags=00000001, request_fd=100, ... )
0128: new_thread() = INVALID_HANDLE { tid=0000, handle=0000 }
0128: select(..., handles={0078,0000,0074}) = INVALID_HANDLE
0128: unmap_view( base=6f1ecd9e0000 ) ; close_handle(0064)
0128: terminate_process( handle=0000, exit_code=10002 ) ... terminate_process(ffffffff, exit_code=10002) → *killed*
```

E no trace: `CLOSE_EV fd=100/101` (pipe2) e o `exit_group` final tem arg
`0x2712` = **10002**.  Ou seja: o vgc chama `CreateThread` → `new_thread` com
`request_fd=100` (o `pipe2` que o **nosso boundary** devolve como fds sintéticos
100/101, sem host fd) — o wineserver nunca recebeu um fd para o `request_fd` →
`INVALID_HANDLE` → o vgc **termina com exit_code 0x2712**.  Em wine o cliente passa
o fd do `request_fd` por SCM_RIGHTS; no trace **não há `sendmsg`/`sendto`**
(SYSHIST só mostra top-20).  fresh52 loga todo `sendmsg`/`sendto`/`pipe2`
(`XSYSCALL nr=…`) para confirmar se o guest tenta enviar o fd e nosso handler o
descarta (o `SENDMSG` no boundary é um stub que não encaminha ao socket real).

### Atualização 2026-12-28 (59) — CONFIRMADO: `sendmsg(fd=0x3c=sock)` com SCM_RIGHTS era um **stub** (não encaminhava ao socket real) e `pipe2` devolvia fds sintéticos 100/101 → `new_thread(request_fd=100) INVALID_HANDLE` → exit 0x2712

`FATO` — fresh52 (`XSYSCALL`): o vgc faz
`pipe2(fds=0x…, 0x80000)` (nr 293) e em seguida **`sendmsg(fd=0x3c, msghdr=0x…, 0)`**
(nr 46, fd `0x3c` = o `'sock'` forwardado) — **o guest TENTA enviar o fd por
SCM_RIGHTS**.  No boundary o handler `SENDMSG` era um stub: somava os iovecs e
devolvia `tot` **sem encaminhar ao socket real** → o wineserver nunca recebeu o fd →
`new_thread` → `INVALID_HANDLE` → vgc termina com exit_code `0x2712` (10002).
Fix (2 partes):
1. `PIPE2`: criar **pipe real** (`os.pipe()`) e mapear os dois números no `_ufdp`
   (100/101) — antes devolvia 100/101 sintéticos sem host fd;
2. `SENDMSG`: para `fd in _ws_fwd` kind `'sock'`, parsear os cmsgs (SOL_SOCKET/
   SCM_RIGHTS), mapear guest fd → host fd via `_ufdp`, e `sendmsg(data, anc)` no
   socket real do wineserver.  fresh53 em andamento.

`FATO` — fresh53 (com `SENDMSG` forwarding + `pipe2` real): o trace **não mostrou
`SENDMSG_SCM_RIGHTS`** e o `RESULT` continua `exit_group (231)` em 3860 sys (46.2 s).
O `XSYSCALL nr=46 args=[fd=0x3a (=58='sock'), msghdr=…]` aparece, mas o handler
aparentemente não executou o branch `'sock'` (sem print).  Teste unitário
(`fast/unit_sendmsg.py`, handler chamado com msghdr sintético) mostra o branch
funcionando (`SENDMSG_SCM_RIGHTS guest_fds=[100] host_fds=[5]`, bytes entregues no
socketpair) — então há algo a mais no run real (ex.: o msghdr real não casa, ou o
caminho não é o mesmo); fresh54 com `SENDMSG_ENTER` no topo do branch para ver.

`FATO` — fresh54 (`SENDMSG_ENTER`): `XSYSCALL nr=46 args=[fd=41 ('sock'), msghdr]`
→ `SENDMSG_ENTER fd=41 a2=… fwd=('sock', 12)` — o branch entra, mas **não sai
`SENDMSG_SCM_RIGHTS` nem `SENDMSG_ERR`/`SENDMSG_EXC`** → provavelmente o msghdr real
tem `msg_control=0`/`msg_controllen<24` (sem cmsg SCM_RIGHTS) e o handler fez
`sk.send(data)` (sem fd).  fresh55 imprime o msghdr (`SENDMSG_HDR` iov/ivn/ctl/
ctllen/raw) e o control (`SENDMSG_CTL`).

### Atualização 2026-12-28 (62) — ACHADO: cmsg SCM_RIGHTS de 1 fd tem `msg_controllen=20` (não 24); meu `if ctllen >= 24` pulava o cmsg inteiro; `SENDMSG_CTL` = cmsg_len=0x14 level=1 type=1 fd=100

`FATO` — fresh55 (`SENDMSG_HDR`/`SENDMSG_CTL`): `iov=… ivn=1 ctl=… ctllen=20` →
`SENDMSG_CTL 14000000 00000000 01000000 01000000 64000000` = `cmsg_len=0x14 (20)`,
`level=SOL_SOCKET (1)`, `type=SCM_RIGHTS (1)`, **`fd=0x64 = 100`** — exatamente o fd do
`pipe2`.  O meu código testava `if ctl and ctllen >= 24:` → **pulava o cmsg** (1 fd =
16+hdr+4 = 20 bytes) e fazia só `sk.send(data)` (sem o fd).  Fix: `ctllen >= 20`.
fresh56 em andamento (com o SCM_RIGHTS real → `new_thread` deve passar).

### Atualização 2026-12-28 (63) — **SCM_RIGHTS funcionou** (`guest_fds=[100] host_fds=[13]`), `new_thread` respondeu `0`; próximo stop: `syscall 435 = clone3`

`FATO` — fresh56: `SENDMSG_SCM_RIGHTS guest_fds=[100] host_fds=[13]` → o
wineserver recebeu o fd → `new_thread` reply `err=0` (sucesso!) → `CLOSE_EV fd=100`
(o pai fechou o end), `MMAP 0x100850000/0x100960000` (stack da thread nova) → stop em
`UNSUPPORTED_EXTERNAL_OPERATION {'syscall': 435}` = **`clone3`** (x86_64
`__NR_clone3=435`) — libc `libc.so.6+0x129afd` (clone3 wrapper).  Fix: tratar 435
como `CLONE` (tid sintético 0x1235).  fresh57 em andamento.

### Atualização 2026-12-28 (64) — fresh57: `clone3` tratado, mas depois `wakeup read: Resource temporarily unavailable` → exit; a nova thread não roda (não há wakeup do wineserver para o wait pipe do pai)

`FATO` — fresh57: `SENDMSG_SCM_RIGHTS guest_fds=[100] host_fds=[13]` →
`new_thread` reply `err=0` → `CLOSE_EV fd=100` → `MMAP 0x100850000/0x100960000` →
`WREQ fd=5 req=0x12` → RREP `err=0x103` (PENDING) → `RREP fd=8 reqn=16 got=None`
(leitura do **wait pipe** `wait_r` com EAGAIN) → `STDERR: wine client error:12c:
wakeup read: Resource temporarily unavailable` → `RESULT DONE {'op':'exit'}` (exit
limpo).  Ou seja: depois de `new_thread` + `clone3` o cliente faz `select` (PENDING) e
espera o **wake_up** no wait pipe (16 bytes `{cookie, signaled}`) — o wineserver real
só manda esse wakeup quando a **nova thread** roda `init_thread`/start; como o Unicorn
não executa a thread filha (clone3 vira tid sintético), o wakeup nunca vem e o
cliente dá erro fatal.  Plano: no `wait_r` com timeout, sintetizar o wake_up com o
**cookie do select** (precisamos ler o cookie do request de select — fresh58 loga
`WREQ_HEX` de todos os requests para achar o offset).

`FATO` — fresh58 (todos os `WREQ_HEX`): depois do `SENDMSG_SCM_RIGHTS`/`new_thread`
(reply `err=0`) o vgc manda **`req=0x12`** (`WREQ_HEX 12000000 00000000 00000000 7c000000 …`
= handle `0x7c`, provavelmente `resume_thread`), e as replies seguintes são
`err=0x0` e `err=0x103` (**STATUS_PENDING** = select) → o cliente faz a leitura
bloqueante do **wait pipe** (`RREP fd=9 reqn=16 got=None`) e o wineserver não manda
`wake_up` porque a thread nova (clone3 → tid sintético) **nunca roda** o
`init_thread`.  Novo plano: rodar com `wineserver -f -d1` (fresh59) para ver o
`select( cookie=…)` do servidor e depois sintetizar o `wake_up` 16 B `{cookie, 1}` no
`wait_r` com timeout.

### Atualização 2026-12-28 (66) — `-d1` do fresh59: `new_thread … = 0 { tid=0138, handle=007c }`, `resume_thread(007c)`, `select( flags=2, cookie=7370126eeaec, handles={0078,007c,0074} ) = PENDING`; a thread nova nunca roda (`0138: *killed* exit_code=0` só no shutdown) → wakeup sintético com o cookie do select

`FATO` — fresh59 (`wineserver -f -d1`): a sequência real do servidor é
```
0128: new_thread( ... request_fd=100 ... ) = 0 { tid=0138, handle=007c }
0128: resume_thread( handle=007c ) = 0 { count=1 }
0128: select( flags=2, cookie=7370126eeaec, timeout=infinite, size=16, data={WAIT,handles={0078,007c,0074}} )
0128: select() = PENDING { apc_handle=0000, signaled=0, ... }
```
→ o cliente faz read bloqueante no **wait pipe** (`wait_r`); nosso `_linux_read`
devolvia **EAGAIN** após `ws_fwd_timeout` (3 s) → wine: `wakeup read: Resource
temporarily unavailable` → fatal → exit.  O servidor só manda o wakeup quando a
thread 0138 sinaliza (init_thread), e ela **nunca roda** (clone3 → tid sintético).
Fix: `_note_select_cookie` (guarda o cookie `data[20:28]` do request de select
forwardado) e no `_linux_read` de `wait_r` com timeout → **sintetiza
`wake_up_reply` 16 B `{cookie, signaled=1, 0}`** (`WAKEUP_SYNTH cookie=…`); se não
houver cookie, EAGAIN como antes.  fresh60 em andamento.

`FATO` — fresh60: `WAKEUP_SYNTH cookie=0x6400000001` — **cookie errado**: o
`_note_select_cookie` pegou os bytes do **sendmsg** (cmsg: ...`01000000 64000000` →
`0x6400000001`), não do select.  O select request vai por **`writev`** (não aparece em
`WREQ` — só o wrapper de write loga; o writev em modo real chama o original do
boundary).  Fix: `_note_select_cookie` só para kind `'req'` (não `'sock'`), e print
`SEL_COOKIE req=… cookie=…` quando gravar; fresh61 em andamento.

`FATO` — fresh61: `SEL_COOKIE req=0x2 cookie=0x6400000001` — **ainda errado**: o
`req=0x2` é `new_thread` (payload: `flags=1` @20, `request_fd=100=0x64` @24 →
não é select).  E **nenhum `req=0x1d` (select)** aparece em WREQ/WREQ_HEX porque o
select vai por **writev** no req pipe — e os `WREQ_HEX` do writev: o `TAIL` mostra
`(20, ['0x3', iov, 3])` writev fd 3 (req) com 3 iovecs.  fresh62 loga
`WRITEV_REQ` (req id + 64 bytes) para req `0x1d/0x12/0x2` e o cookie guardado só
quando `data[0:4]==0x1d` (select).  (Nota: o `select` do -d1 do fresh59 tem
`cookie=7370126eeaec` — cliente pointer ~0x7370126xxxxx.)

### Atualização 2026-12-28 (69) — layout real do request `select` (req `0x1d`) achado no fresh62 (writev): cookie em offset 16, não 20; fix do `_note_select_cookie`

`FATO` — fresh62 (`WRITEV_REQ req=0x1d len=120 data=1d000000 38000000 40000000 02000000
ecea9e3f9a710000 ffffffffffffff7f 10000000 ...`): o request select é
`id(4)=0x1d size(4)=0x38 reply_size(4)=0x40 flags(4)=2 cookie(8)@16 timeout(8)@24 size(4)@32 ...`
→ o **cookie está em offset 16** (não 20 como eu tinha assumido pelo comentário do
protocol.def).  O cookie real do select final (após `new_thread`+`resume_thread`) é
`0x719a3f9eeaec` (ptr de cliente, igual padrão do `7370126eeaec` do -d1).

Fix: `_note_select_cookie` só aceita `data[0:4]==0x1d` e lê `struct.unpack_from("<Q", data, 16)`;
removido o print `WRITEV_REQ`.  fresh63 em andamento para ver `WAKEUP_SYNTH` com cookie
correto e se o cliente passa do read do wait pipe.

### Atualização 2026-12-28 (70) — fresh63: `WAKEUP_SYNTH cookie=0x7f890daeeaec` **correto** (aceito, sem `wakeup read` fatal); avança → `WREQ req=0x7` (2×), depois `exit_group` (syscall 231) não tratado → handler

`FATO` — fresh63: `SEL_COOKIE req=0x1d cookie=0x7f890daeeaec` → `WAKEUP_SYNTH
cookie=0x7f890daeeaec` → cliente **aceita o wake_up** (16 B lidos em `fd=9`: `RREP
fd=9 reqn=16 got=16 err=0xdaeeaec rsize=32649` = lixo da decodificação do header do
reply, cookie=0x7f890daeeaec ✓), sem `wakeup read: Resource temporarily unavailable`.
Depois: `WREQ req=0x7` (id 7, 2× com handle `0xffffffff` na 2ª) → `RREP err=0x0` →
`CLOSE_EV fd=55` → **`UNSUPPORTED_EXTERNAL_OPERATION syscall 231`** em
`libc.so.6 0xee01b` (`SYSHIST`: 231 ausente; último bloco `TAIL` tem
`(435, ...)` = clone3 do pthread).  231 = `exit_group` (glibc pthread exit da
thread inicial) — não estava no boundary.  Fix: tratar `nr == 231` como `EXIT`
(`StopReason.DONE {'op':'exit','nr':231}`).  fresh64 em andamento.

### Atualização 2026-12-28 (71) — fresh64/fresh65 (`-d1`): wake_up real aceito → vgc chega a `terminate_process` (0x7) 2× e `exit_group`; a thread 0138 nunca inicia (`init_thread` não vem); tentativa `WAKEUP_SIGNALED=3` (evento 0074) em andamento

`FATO` — fresh64: `WAKEUP_SYNTH cookie=0x7ae5062eeaec` → `WREQ req=0x7` (terminate_process
handle=0000/ffffffff, exit_code=0) → `RESULT StopReason.DONE {'op':'exit','nr':231}`
(exit_group).  fresh65 (`-d1`):
```
0128: create_event() = 0 { handle=0074 }
0128: make_process_system() = 0 { event=0078 }
0128: new_thread(...) = 0 { tid=0138, handle=007c }
0128: resume_thread( 007c ) = 0
0128: select( flags=2, cookie=7a47d2aeeaec, size=16, data={WAIT,handles={0078,007c,0074}} ) = PENDING
0128: terminate_process( handle=0000, exit_code=0 )   ← após o wake_up sintético
0128: terminate_process( handle=ffffffff, exit_code=0 )
```
`select().signaled` no wineserver é índice **1-based** do handle sinalizado; `signaled=1`
= handle 0078 (evento de `make_process_system`).  Hipótese: o vgc esperava o evento 0074
(thread start) → tenta `WAKEUP_SIGNALED=3` (novo env `WAKEUP_SIGNALED` no `vgc_trace.py`,
default 1); fresh66 em andamento.  A causa raiz permanece: a thread nova (clone3/tid
sintético) nunca executa `init_thread` — o vgc interpreta o wake_up como thread terminada
e chama `TerminateProcess`.

`FATO` — fresh66 (`WAKEUP_SIGNALED=3`, evento 0074): o fluxo muda —
`unmap_view(0x6f1128890000, 0x1f5000)` (0x49), `close_handle(0x64)` (0x15),
`terminate_process(exit_code=0x2712)` 2× → `exit_group(0x2712)`.
Com `signaled=1` (evento 0078): `terminate_process(exit_code=0)` ×2.  Ou seja
o índice do handle sinalizado **importa**: com 3 o vgc tenta desmontar a imagem
e sai com código 10002; com 1 sai com 0.  Próximo teste: `signaled=2`
(thread 007c) e `-d1` com signaled=3 (fresh67) para ver o que o vgc faz antes
e depois do select.

`FATO` — fresh68 (`WAKEUP_SIGNALED=2`, thread 007c): loop infinito —
a cada 4 syscalls o cliente re-envia `select` (mesmo cookie `0x7389cd1eeaec`,
via writev) e recebe `PENDING`; o servidor real nunca sinaliza porque a
thread 007c nunca termina.  Ou seja: com `signaled=2` o vgc interpreta "thread
sinalizada" e fica em `WaitForMultipleObjects` esperando algo a mais (loop de
espera); com 1/3 ele desiste e chama `TerminateProcess`.  **Conclusão**: o
wake_up sintético não substitui a thread 0138 — é preciso **executar a thread
nova** (clone3) para o servidor real sinalizar 0074/007c de verdade.
O `select` request id 0x1d: `id(4) size(4) reply_size(4) flags(4) cookie(8)@16
timeout(8)@24 size(4)@32 data@36`; `signaled` no reply é índice 1-based do
handle sinalizado (1=0078, 2=007c, 3=0074) — confirmado empiricamente pelos
três caminhos distintos.

### Atualização 2026-12-28 (74) — plano para destravar: executar a thread nova (clone3) no mesmo Unicorn (threads cooperativas)

`HIPÓTESE/PLANO` — o bloqueio real é a thread 0138 (clone3 no `libc.so.6`
`pthread_create`): o vgc espera por ela (`select {0078,007c,0074}`), o
servidor só sinaliza quando ela roda `init_thread`/termina, e o wake_up
sintético não a substitui (fresh66/68: `signaled=1/3` → `TerminateProcess`;
`signaled=2` → loop de re-select).  Implementar threads cooperativas no
`vgc_trace.py`:
1. `clone3(clone_args)`: ler `flags, stack, stack_size, parent_tid, tls, ctid`,
   salvar contexto do pai (todo o estado do register file via `uc.context_save()`),
   e criar contexto filho: `RSP = stack+stack_size` (ou `stack`), `RAX = 0`,
   `RIP` = point de retorno do clone3 (mesmo RIP após syscall), `FS_BASE = tls`.
2. Scheduler: no clone3 retornar ao pai só quando o filho bloquear (futex/read
   em pipe sem dados/select pending/nanosleep) ou terminar (`exit` no filho).
3. `gettid`/`getpid`: por thread (`tid` real do clone_args ou 0x1235+k).
4. `futex`: FUTEX_WAIT → trocar para outra thread; FUTEX_WAKE → acordar.
5. `read` em `wait_r`/`reply`: se sem dados e há thread pronta → trocar.
6. `mmap`/`mprotect`/`brk` do filho: já compartilham a mesma memória.

### Atualização 2026-12-28 (75) — threads cooperativas implementadas no `vgc_trace.py` (clone3/clone → contexto filho; futex/read bloqueante → troca; gettid por thread; exit da thread → wake + switch)

`FATO (implementação)` — `Machine`: `_ctx_regs/_ctx_apply` (GPRs, EFLAGS,
FS_BASE/GS_BASE, MXCSR), `thr_block_if_ready`, `thr_wake`, `thr_on_exit`,
`_thr_do_switch`; `_h_syscall_insn` aplica o contexto pendente e chama
`emu_stop()` quando há troca (o `run()` reentra no RIP da nova thread).
Boundary: `clone/clone3` cria contexto filho (RAX=0, RSP=stack/clone3.stack,
FS_BASE=tls) e o enfileira em `_thr_ready`; `futex` WAIT bloqueia (e checa
`*uaddr != val` → EAGAIN), WAKE acorda; `gettid` devolve o tid atual; `read`/
`write` com EAGAIN e `wait_r` timeout dão chance à thread nova antes do
wake_up sintético; `exit/exit_group` de thread ≠ 0x1234 → `thr_on_exit`
(acorda bloqueadas e troca).  fresh70 em andamento.

`FATO` (continuação §75) — fresh71: `CLONE3_THREAD new_tid=0x1235` e troca
`from=0x1234 to=0x1235` ocorreram; `INVALID_INSTRUCTION` em `libc.so.6 0x11b9ae`
(meio de um `cmp`) pq `_ctx_apply` **não restaurava RIP** → fix: RIP incluído em
`_ctx_regs/_ctx_apply`.  fresh72: troca ok → `UNMAPPED_ACCESS` em
`0x7ee9805fbef4` (RIP `libc.so.6 0x129aff`): cause = layout do `clone_args`
lido errado (`<6Q`; campos reais: flags@0, pidfd@8, child_tid@16, parent_tid@24,
exit_signal@32, stack@40, stack_size@48, tls@56) → RSP/TLS do filho errados
(FS_BASE copiado do pai).  Fix: ler 11×u64 e usar stack/tls corretos; fresh73.

`FATO` (continuação §76) — fresh73: `clone_args` correto (`stack=0x100860000
stack_size=0xfef80 tls=0x10095f6c0 flags=0x3d0f00`), mas `UNMAPPED_ACCESS` em
`0x7dfa76efc564` com RIP `libc.so.6 0x129aff` = `test rax,rax`+2 no wrapper
`__clone3` (libc: `mov eax,0x1b3; syscall; test rax,rax; jl; je; xor ebp,ebp;
mov rdi,r8; call rdx`).  Causa: em `UC_HOOK_INSN(SYSCALL)` o `address` do hook
**já é** o RIP pós-syscall; o child herdava `RIP=address+2` (meio do `test`).
Fix: `child["RIP"] = address` (clone e clone3).  fresh74 em andamento.

`FATO` (continuação §77) — fresh74: depois do child RIP fix, a thread nova
executa o wrapper `__clone3` → `call rdx` → `rseq` (334) → tratado (-ENOSYS) →
fresh75: `CLONE3_THREAD`, `THR_SWITCH to 0x1235`, a thread **roda de fato**:
`mmap 0x200000389000 (0x1000)`, `rt_sigprocmask`, `gettid=0x1235`, `getpid=0x1200`,
`tgkill(0x1235,0x1235,SIGABRT=6)` (glibc `abort()`), `exit_group(0x7f)` →
`THR_EXIT tid=0x1235 -> switch to 0x1234`; depois o main faz `write(2,...)=
"wine client error:128: partial wakeup read 0"` e `exit(0x3c)`.
`VGC_THREAD_TRACE=1` instrumenta cada syscall das threads (THR_SYS) — fresh76.

`FATO` (continuação §78) — fresh76-79: a thread 0x1235 executa glibc
`start_thread` (libc 0x9c4f0) → `call *0x638(pd)` = `start_routine`
`ntdll.so 0x3c3a0` (wine `start_thread`: `pthread_self`, `pthread_setspecific`,
`3b610` = 2×`pipe()` + `wine_server_send_fd` (SCM_RIGHTS) + `close` + `gettid`,
`wine_server_call` com req id `0x6` = `init_thread` — conforme disasm de
ntdll.so).  Mas os syscalls observados da thread são só:
`rseq(334)`, `write(2, b"\xb0", 1)` (rip libc 0x9075f), `mmap(0x1000)`,
`rt_sigprocmask(1,...)`, `gettid`, `getpid`, `tgkill(SIGABRT)`, `exit_group(0x7f)`.
Nenhum `pipe`/`sendmsg` → a thread aborta **antes** de entrar no `start_routine`
do wine (glibc `start_thread` ou `malloc` do glibc).  ABORT_RBPCHAIN em fresh80
para pegar a cadeia de chamadas do abort.

`FATO` (continuação §79) — fresh80 `ABORT_RBPCHAIN` da thread 0x1235: `raise` ←
`abort` ← `__libc_message` ← `__libc_fatal` (libc 0x90849) ← glibc `start_thread`
(0x9c7cf, retorno do `call __libc_fatal` em 0x9c7ca com string
`0x1d10b0` = **"Fatal glibc error: rseq registration failed"**) ← `__clone3`.
coder: o `rseq` (334) devolvendo `-ENOSYS` fez o glibc 2.39 chamar `__libc_fatal`
antes do `start_routine` (`write(2, "\xb0", 1)` = 1º byte da mensagem "Fatal
glibc error: ..." antes do abort).  Fix: `rseq` → 0 (sucesso).  fresh81.

`FATO` (continuação §80) — fresh81: child agora executa o `start_thread` do
wine (`ntdll.so 0x3c3a0`): `rseq=0`, `set_robust_list(273)`, `rt_sigprocmask`,
`sigaltstack(131)`, `mmap(293=pipe2)` 2× + `sendmsg(46)` SCM_RIGHTS 2×
(fds 102→15 e 104→17 no wineserver), `close(102)`, `gettid`, `write(101, 64B)`
(init_thread request no pipe criado pela própria thread!), `read(100, 64B)`,
`arch_prctl(158, ARCH_SET_FS=0x1001, 0x34000)`, `prctl(157, 0x3b, ...)` →
UNSUPPORTED (prctl).  Fix: prctl → 0.  fresh82.

`FATO` (continuação §81) — fresh82: após prctl, a thread 0x1235 faz
`rt_sigprocmask(1)` → **`UNSUPPORTED_INTERRUPT` intno=13 (#GP)** em
`ntdll.so 0x3e23c` = **`xrstor64 0xc0(%rcx)`** (restore de contexto Win32;
precedido de `movaps 0x220(%rcx),%xmm4...` e `cmpb $0, 0x7ffe0285`; o UDS page
`0x7ffe0000` do snapshot tem EAX=0x7 (`XSTATE_BV` bits 0,1,2 = x87/SSE/AVX),
mas `xrstor` com bv=7 funciona no Unicorn em isolamento).  `INTR_DETAIL` em
fresh83 imprime rcx/rax/rdx e os dados do contexto para ver a causa (#GP =
buffer não alinhado a 64 B ou XSTATE_BV inválido?).

`FATO` (continuação §82) — fresh83/84: `INTR_DETAIL rcx=0x10085fa40 rax=0x7 rdx=0x0`
→ estado no `rcx+0xc0`: `fcw=0x27f`, `mxcsr=0x1f80`, `XSTATE_BV=3`,
`XCOMP_BV=0x8000000000000007` (formato compactado).  Em isolamento o Unicorn
2.1.4 dá **#GP(13)** sempre que `XCOMP_BV != 0` (e `xgetbv` no Unicorn retorna
`XCR0=0x3`, sem bit AVX 2).  Fix: hook de código em `xrstor64` (`48 0f ae a9`
em ntdll.so/ntdll.dll) que restaura `MXCSR`/`XMM0..15` da área legada e pula
8 bytes (`stats.xrstor_emulated`); fresh85.

`FATO` (continuação §83) — fresh85: com o hook de `xrstor64`, a thread 0x1235
segue no `start_thread` do wine e faz `wine_server_call` (write 64 B em fd 101,
read fd 100 — os pipes que o próprio `start_thread` criou, presentes em
`_ufdp`) repetidamente; o boundary tratava esses fds pelo modelo
(`_srv_handle` → `{'op': 'wineserver', 'req': '0x8b', 'name': None}` →
UNSUPPORTED).  Fix: com wineserver real ativo (`_ws_fwd`), só os fds da
conexão principal (100/101/modelo) vão ao servidor modelado; fds em `_ufdp`
de thread (e os forwardados) vão ao **wineserver real** via os pipes do host
(`os.read`/`os.write`, com bloqueio/troca de thread quando vazios).  fresh86.

`FATO` (continuação §84) — fresh86: a thread 0x1235 passa a falar com o
**wineserver real** pelos pipes próprios (writes em 0x65/0x64 com respostas
reais; `THR_SWITCH to 0x1236` para outra thread criada por clone3).  Em seguida
`MMAP 0x8000000 → 0x200000389000`, `MUNMAP(0x200000389000, 0x3c77000)` →
nosso `_linux_munmap` desmapeava o **região inteira** (0x8000000) quando o
pedido era parcial → `UNMAPPED_ACCESS 0x200004000020` (libc 0xa9e64).
Fix: munmap parcial desmapeia só `(nb, nb+nl)` e mantém `_mmap_ours`
(sobra esquerda/direita).  fresh87.

`FATO` (continuação §85) — fresh87: a 2ª thread (0x1236) termina normal
(`futex(202,0x81)` wake → `exit(60,0)` → `THR_EXIT → switch to 0x1234`) e o
main volta com `STDERR_WRITE: wine client error:128: partial wakeup read 0` e
`exit(0x3c)`.  Causa: `thr_block_if_ready` capturava o contexto **antes** do
`_advance` do retorno → o main retomava com `RAX=0` (nr de read!) em vez de
`-EAGAIN` → read devolve 0 → "partial wakeup read 0".  Fix:
`_thr_advance_then_block` (faz `_advance` primeiro, depois bloqueia) em todos
os pontos de bloqueio.  fresh88.

`FATO` (continuação §86) — fresh88-90: a 2ª thread 0x1236 (thread wine real,
via `start_thread`) agora faz chamadas reais ao wineserver pelos seus pipes
(0x66/0x69; reqs `0x5e get_key_value`, `0x8b write`, `0x1d select` ×3,
`0xf1 open_directory`, `0x24 create_mutex`) e recebe respostas — mas no
request `0x2c create_file` o writev de 226 B dá **EPIPE** (`UFDP_WRITEV_ERR fd=105
real=18 err=[Errno 32] Broken pipe`) → wine: `wine client error:13c: write:
Input/output error` → exit; depois `THR_EXIT 0x1236 → switch to 0x1234` e o main
`RESULT INVALID_INSTRUCTION 0x...1b9ae` (o mesmo padrão de ctx do main com
RIP+2 no meio de `test rax,rax` — verificar ctx salvo do main ao bloquear).
fresh91 com wineserver `-d1` para ver por que o servidor fechou o pipe da
thread.

`FATO` (continuação §87) — fresh92 (`PIPE2` log): o descompasso de fds é
claro — `PIPE2 guest=(100,101) host=(13,14)` (main), depois `PIPE2
guest=(100,102) host=(13,15)` e `(103,104) host=(16,17)` (thread 0x1235),
`(102,105) host=(15,18)` (thread 0x1235 2ª conexão), `(102,106) host=(15,19)` e
`(107,108) host=(20,21)` (thread 0x1236); os `SENDMSG_SCM_RIGHTS` correspondem
(`guest 102→host 15`, `104→17`, `106→19`, `108→21`) e as requisições da thread
(105/18) chegam ao wineserver real.  O EPIPE no request `0x2c create_file` vem
depois de o wineserver iniciar **"wineserver: shutting down"** (visto no -d1 do
fresh91 logo após `0140: create_mutex() = 0 { handle=008c }`), que derruba os
pipes.  fresh93 com `-d1` para pegar o contexto exato do shutdown.

### Atualização 2026-12-28 (89) — fresh91/93 (`-d1`): o EPIPE da thread 0x1236 é **cascata**

`FATO` — no `-d1` do fresh93 (wineserver real), o `wineserver: shutting down`
acontece **no fim** do run (é o `wineserver -k` do script) — não é a causa.  A
causa do EPIPE é: **`003c: terminate_process( handle=01ac, exit_code=0 )`** —
`003c` = services.exe do prefixo, `01ac` = handle do processo do **vgc**
(pid 0128, `new_process` de 0050) — o SCM mata o vgc (e todos os seus tid 012c
(main emulado), 013c (0x1235), 0140 (0x1236), 0130) → os pipes da thread
fecham → o `writev` 0x2c recebe EPIPE.  Antes: `0050: write( handle=0158 →
PIPE_CLOSING )` (thread de serviço do SCM tentando escrever no pipe svcctl do
vgc → `PIPE_CLOSING`).  Ou seja o SCM considera o serviço vgc "morto" e
termina o processo.  Em seguida `THR_EXIT 0x1236 → switch 0x1234` e o main
emulado dá `INVALID_INSTRUCTION 0x...1b9ae` (RIP no meio de `test rax,rax`:
o main entrou no `guard` do `__clone3` com o **registro rax** errado — mesmo
padrão do §77, agora no retorno ao main após troca; a origem é o ctx salvo do
main no `thr_block_if_ready`: `RIP` salvo é o do **hook** (pós-syscall) mas
o `_h_syscall_insn` depois faz `emu_stop` e o `run()` reentra com `RIP` do
ctx... investigar `_thr_do_switch` no retorno `0x1236 → 0x1234`).

### Atualização 2026-12-28 (90) — causa do `INVALID_INSTRUCTION 0x...1b9ae` no retorno ao main: Unicorn avança RIP +2 após o hook SYSCALL quando o hook troca o contexto

`FATO` — teste isolado no Unicorn 2.1.4: no `UC_HOOK_INSN(SYSCALL)`, escrever
`RIP=0x2000` e chamar `emu_stop()` → depois de `emu_start` retornar, o RIP é
`0x2002` (Unicorn soma +2 do `syscall` mesmo depois do hook/emu_stop), pulando a
1ª instrução da thread retomada.  No retorno `0x1236→0x1234` (fresh94:
`THR_EXIT ... rip=0x77aee4d1b9aa`), o main retomava em `b9aa+2=b9ac` (meio do
`cmp rax,-0x1000`) → `INVALID` em `b9ae`.  Fix: `_thr_do_switch` escreve
`RIP = ctx.RIP - 2` (e o filho do clone3 passa a guardar `RIP = address+2`,
pós-syscall, como todos os contextos); o `+2` do Unicorn devolve o pós-syscall.
fresh95 em andamento.

`FATO` (continuação §90) — fresh95-99: com `RIP-2`, o main retoma em `b9aa`
(correto, sem INVALID) e imprime o 1º pedaço de `wine client error:12c:`; depois
entra em **loop de `futex(202, op=0x189 = FUTEX_WAIT_BITSET|PRIVATE|CLOCK_REALTIME,
uaddr=0x...4928, val=3)`** (`POSTEXIT` ×950k).  Nosso `futex` só tratava
`op==0 (WAIT)`; `op==9 (WAIT_BITSET)` caía no `return 0` imediato → glibc
re-tenta em loop.  Fix: `op in (0, 9)` compara `*uaddr==val` (EAGAIN se mudou),
bloqueia/troca para outra thread (`_thr_advance_then_block("futex_wait")`), e se
não há thread pronta devolve 0 (spurious) para o caller re-tentar; `op in (1,10)`
acorda `r10` threads.  fresh100.

`FATO` (continuação §91) — fresh100: com futex corrigido, as duas threads
0x1236 e 0x1235 **terminam normalmente** (`THR_EXIT 0x1235 → switch 0x1234`,
main retoma em `rip=...898a07`) e o main faz `write(2, "wakeup read: Resource
temporarily unavailable\n")` → fecha fds → `exit(0x3c)`.  Motivo: o cookie do
select (`_sel_cookie`) era **global** — sobrescrito pelo select das threads
filhas — e o main perdeu o próprio cookie para o `WAKEUP_SYNTH`, caindo no
EAGAIN.  Fix: `_sel_cookies` **por thread** (`tid → cookie`), `SEL_COOKIE
tid=... cookie=...`, `_note_select_cookie(data, uc)`.  fresh101.

`FATO` (continuação §92) — fresh101: com `_sel_cookies` por thread, o main
ainda recebe `-EAGAIN` no read do wait pipe: o read já tinha sido **resolvido
com EAGAIN** no momento do bloqueio (antes da troca); ao retomar (após THR_EXIT
0x1236/0x1235) o wine vê EAGAIN e morre com `wakeup read: Resource temporarily
unavailable` (e a 0x1235 igualmente).  Fix: `_thr_block_retry` — no bloqueio do
`wait_r` (kind wait_r, timeout ou EAGAIN) o contexto é salvo com `RIP=address`
(a instrução `syscall`) e RAX inalterado; ao retomar a thread **re-executa o
read** (agora o servidor real pode ter escrito o wakeup, ou o synth com o
cookie da própria thread entra).  fresh102.

`FATO` (continuação §93) — fresh102: com `_thr_block_retry` o main re-executa
`read(8, ..., 16)` ao retomar e recebe os 16 B **reais** do servidor
(`RREP fd=8 reqn=16 got=16 err=0xb9feeaec` = wake_up do thread 007c) ✓; então
re-envia `select` (writev req 0x1d, cookie …eaec) → SIGPIPE no pipe da main
(WS_WRITEV_ERR fd=6 err=32 Broken pipe) porque o wineserver já foi **encerrado
pelo SCM** (services.exe killed vgc §89) — o servidor morreu durante o sleep
de 30 s do `ws_fwd_timeout` do read bloqueante.  Fix próximo: `select([dup],
timeout)` em `_linux_read` deve acordar quando o fd/pipe fica pronto (ou
receber EOF) em vez de dormir o timeout inteiro — usar timeout curto (ex.
0.05 s) no select para o loop de bloqueio/troca ser responsivo.

`FATO` (continuação §94) — fix do select responsivo (slices de 0.2 s com troca
de thread entre slices e EOF no wait pipe → 0).  fresh104: o slice chamou
`_thr_pick_next()` (que **popa** o ctx pronto) só para testar → descartou a
0x1235 → caiu no `WAKEUP_SYNTH` σ1 e `terminate_process`×2 (exit_group 231).
Fix: peek não-destrutivo (`any(not c.get("dead") for c in _mm._thr_ready)`).
fresh105.

`FATO` (continuação §94) — fresh106 (`-d1`): o `wineserver: shutting down`
acontece **antes** do `terminate_process(01ac)` (linha 54193 vs 54447) — o
servidor é que inicia o encerramento (mata os processos, incluindo o vgc
01ac).  O `terminate_process(01ac)` é o kill_all do servidor (impresso sob o
tid do cliente que abre o shutdown), não uma decisão do SCM.  Logo antes:
`0124: terminate_process(handle=0000) self=1` (thread do processo 00b4),
`011c` (`wine sc start vgc`/sc.exe) self-terminate, `0128` (services) PIPE_BROKEN.
Suposição: o wineserver `-f` sai quando os processos que o iniciaram (wineboot
/session) terminam.  fresh107 com `strace -e trace=signal` no wineserver para
ver o sinal/evento que dispara o shutdown.

### Atualização 2026-12-28 (97) — causa do shutdown do wineserver: `wineserver -f` sem `-p0`; fresh107 (strace signals) não mostra sinal de entrada (servidor decide sair sozinho)

`FATO` — fresh107 com `strace -t -f -e trace=signal,exit_group` no wineserver:
nenhum sinal de entrada (só `rt_sigaction` no boot e seus próprios
`tgkill(...SIGQUIT)` matando os processos).  O servidor sai por conta própria:
é o **`-p` (persistent) default** do wineserver (sem `-p0` ele não é
persistente — sai quando "acaba" o último processo/sessão) — o `-f` não o
torna persistente.  Fix: `wineserver -f -p0` nos scripts
(`snap_and_trace.sh`, `snap_and_trace_d1_sig.sh`).  fresh108.

`FATO` (continuação §97) — fresh109 (`-d1 -p0`): o shutdown ainda acontece no
mesmo ponto: logo depois de `0024/0020 *process killed` (processo 0020 =
wineboot, **ppid=0000**, o "init process" que iniciou o wineserver) →
`wineserver: shutting down` → kill_all.  Ou seja `-p0` = persistir **0
segundos** (default 3 s), não "para sempre" — o servidor sai quando o último
processo (aqui o wineboot) termina.  Fix: `-p3600`.  fresh110.

### Atualização 2026-12-28 (99) — `-p3600` mantém o wineserver vivo: o run agora passa do EPIPE; a thread 0x1236 executa o stub empacotado da Vanguard (região anônima `0x56e6c2000..0x5702ec000`, string `C:\jenkins\vanguardian\...\packer\stub\stub.*`) e faz **syscalls Windows diretas** (`mov r10,rcx; movzx eax,word [table]; syscall; ret`: tabela em `0x56e6a677a` = NtWriteFile 8, NtCreateFile 0x55, NtReadFile 6)

`FATO` — fresh111 (`wineserver -f -p3600`): sem EPIPE; thread 0x1236 passa do
create_mutex/create_file e o run para em `syscall 85` (`0x55`) não tratado.
A região `0x564dd3000..0x5702ec000` (r--/r-x/rw/r-x, sem nome) tem a string do
stub empacotado da Vanguard e thunks `mov r10,rcx; movzx eax,word [rip-…];
syscall; ret` cuja tabela (`0x56e6a677a`) contém `8, 85, 6` = NtWriteFile,
NtCreateFile, NtReadFile (Windows x64).  Fix: `handle()` → quando
`module_of(address)` é None e `nr in (0x06,0x08,0x55)` (mais números a
confirmar), rotear para `_nt_syscall` (ABI Windows: R10=arg0).  fresh112.

### Atualização 2026-12-28 (100) — auditoria independente (leitura estática dos scripts): snapshot/record-replay não têm garantias de integridade; plano de remediação

`OBSERVAÇÃO` — revisão estática externa do pipeline (`snap_and_trace.sh`,
`trace_fwd.py`, `snapshot`): os pontos P0 são procedentes e limitam a
interpretação de **qualquer** divergência como comportamento do binário:

1. **Snapshot** (`snap_dump.py`/gdb dump): leitura parcial preenchida com zeros
   (`data += b'\x00' * (chunk - len(data))`) contradiz o *strict memory*;
   só registradores da thread selecionada; sem verificação explícita do evento
   de parada; pipeline segue se o GDB falhar (já visto em fresh73/fresh110:
   `gdb.cmd` erro `The program is not being run` e o trace rodou com snapshot
   antigo!); sem validação pós-GDB de que o processo continua parado; regiões
   >512 MiB ignoradas; sem hash dos arquivos de memória; exceções silenciadas.
2. **`trace_fwd.py`**: replay procura a próxima resposta compatível (pode
   pular eventos); escritas em replay retornam sucesso sem validação; ausência
   de resposta gravada → EOF; fds reais trocados por `/dev/null` no replay;
   `--vvar-model` sintético incondicional; monkey patches globais
   (`os.close`, métodos privados do boundary); arquivo de gravação sem
   `finally`; caminhos absolutos hardcoded; logging misturado com lógica.
3. **Orquestração**: `set -u` sem `set -e`; `pkill` abrangente (atinge outros
   experimentos); diretório de saída compartilhado (`goal-tests/snap_trace`)
   entre runs; sem ID único por execução; dependência de temporários
   preexistentes; cleanup não garantido; **`RKSTEPS` limita registros, não a
   execução** (um RKTRACE de N steps não significa fim da execução).

`PLANO` (ordem proposta, antes de interpretar novos resultados):
(a) `snap_dump.py`: falhar em leitura parcial/região > limite (ou registrar
`NOT_CAPTURED` explícito, nunca zeros), capturar registradores de todas as
threads, verificar o stop event e que o PID continua `T` após o GDB, `set -e`
com cleanup no script, hash sha256 por arquivo de memória no `index.json`;
(b) `trace_fwd.py`: replay estrito (valida a requisição contra a captura,
divergência = erro explícito), sem `/dev/null`/vvar sintético no replay,
remover monkey patches, `finally` para fechar arquivos, logging em módulo
separado;
(c) orquestração: run dir único (`RUN_ID`), `pkill` por cgroup/scope próprio,
documentar comando real.
Enquanto (a)-(c) não existirem, resultados de RKTRACE/replay são
`INDETERMINADO (integridade)`; os achados do wineserver real + Unicorn
(fresh1-112) são observações de depuração, não evidência para afirmações sobre
vgc.exe.

`FATO` (continuação, fresh112): com `-p3600` + roteamento NT direct-syscalls,
a thread 0x1236 executou ~950 syscalls (wineserver + stub Vanguard: NtCreateFile
0x55 / NtWriteFile 8 / NtReadFile 6) e o run passou do ponto anterior; parou
no probe `post_exit_probe` (sys 6800).  `wakeup read: Resource temporarily
unavailable` ainda aparece para 0x1235.

### Atualização 2026-12-28 (101) — pipeline estrito (auditoria §100 remediado): `gdb_dump_at_trap.py` / `trace_fwd.py` / `snap_and_trace.sh` reescritos; 1ª execução estrita: `SNAPDUMP done … strict=1` (547/649 regiões com sha256), e o modo estrito para em `MEMORY_UNAVAILABLE 0x81010c NOT_CAPTURED` (página `---p` lida por ntdll 0x4f05c) — antes era zero-filled silenciosamente

`FATO` — implementação:
- `gdb_dump_at_trap.py` (lwk-tools/unicorn_vgc/real): leitura parcial → per-page fallback; página ilegível = região `saved=False, not_captured=partial_pages:N` (NUNCA zeros); sem cap de 512 MiB; regs de **todas as threads** (`threads`); `stop_info`/`state_before_dump`; exige estado `T`; sha256 por região + `strict:true`.
- `trace_fwd.py`: replay **estrito** (next answer deve casar op+fd; requisições write/writev validadas contra o stream gravado; divergência = `REPLAY_DIVERGENCE` rc=3); **sem** `/dev/null`/vvar sintético (vvar_model=False)/monkey-patch `os.close`; `finally` fecha `_rec`; `main()`; `WS_RECORD` grava requests também.
- `snap_and_trace.sh`: `set -euo pipefail`, `trap cleanup EXIT/INT/TERM`, `RUN_ID` + diretórios únicos por run (`/tmp/opencode/goal-tests/runs/<RUN_ID>/{trace,snap}`), cleanup só do próprio prefixo/PGID, aborta se gdb falhar (`SNAPDUMP_ABORT` ou sem `SNAPDUMP done`), valida RKTRACE com `rktrace.py`.
- `vgc_trace.py`: `Snapshot` recusa manifesto sem `strict:true` (fresh `strict8`: `SNAPDUMP done … threads=2 dumped=517894144 strict=1`).
- Execução estrita `strict-023958`: 1114 syscalls até `MEMORY_UNAVAILABLE {'address': '0x81010c', 'state': 'NOT_CAPTURED'}` — a página `0x810000-0x840000` é `---p` (guard) no manifesto; com o dump antigo o acesso era zero-filled silencioso.  Escolha: manter estrito (sem zeros) e modelar explicitamente o que for página não-legível (ou reclassificar a fault) — decisão de política.

`FATO` (continuação §101) — a parada `MEMORY_UNAVAILABLE 0x81010c` em modo
estrito: o RIP é `0x564807775` (texto do próprio `vgc.exe`, thunk `jmp +0; add
rsp,0x28; ret`) e o endereço é **escrita de 2 B** a `0x81010c` na região
`0x810000-0x840000` (`---p` no snapshot).  Causa: o vgc usa syscalls Windows
de memória (`NtAllocateVirtualMemory` 0x18, `NtProtectVirtualMemory` 0x50,
`NtFreeVirtualMemory` 0x1E, `NtQueryVirtualMemory` 0x23) que o `_nt_syscall`
tratava como **sucesso sem efeito** (stub `self._advance(0)`) — no modo antigo
(fill sintético de zero) isso passava batido.  Fix: implementar as 4 syscalls
no `_nt_syscall` (aloca/mapeia/protege/desmapeia no mesmo espaço Unicorn
usando o mesmo `_mmap_ours`/`_mapped`).  strict9 em andamento.

### Atualização 2026-12-28 (103) — strict-024612 (modelo tagueado `MODEL_NOT_CAPTURED`): 0x1236 termina normal, 0x1235 sai por `wakeup read` (seu read do wait pipe já tinha sido resolvido com EAGAIN antes da troca), main pega `WREQ 0x15 ret=-5` (EPIPE: o servidor morreu durante o bloqueio: `-p3600` não impede o SCM/`003c: terminate_process(01ac)`), depois spin de futex

`FATO` — strict-024612 (`RUN_ID` strict `runs/strict-024612`): com o modelo
explícito `LWK_MODEL_NOTCAPTURED=1` (tag `MODEL_NOT_CAPTURED`, nunca zero
silencioso), o run passou do `MEMORY_UNAVAILABLE 0x81010c`: thread 0x1235
(`start_thread`), 0x1236 (stub Vanguard: NtCreateFile/WriteFile/ReadFile)
terminam normal (`THR_EXIT 0x1236`, `exit(0x3c)`), e o main retoma.  Mas:
(a) a 0x1235 morre com `wakeup read: Resource temporarily unavailable` —
`_thr_block_retry` só foi ligado ao `wait_r` do main? (o 0x1235 usa outo
fd/outro kind); (b) o main faz `WREQ 0x15 ret=-5` (EPIPE: servidor morto —
o shutdown/`terminate_process(01ac)` do SCM §89-§98 ocorreu durante o sleep);
(c) depois, spin de futex (`_thr_advance_then_block` devolve 0 spurious em
loop).  `-p3600` só mantém o wineserver vivo quando **nenhum** processo
sai; o SCM continua matando o vgc (o pkill/clean do script? ou o
`terminate_process(01ac)` do shutdown).

### Atualização 2026-12-28 (104) — strict-024952: `ufdp` read do 0x1235 agora com `_thr_block_retry`; futex spurious→EAGAIN; falta ainda o servidor vivo

`FATO` — strict-024952: o `ufdp` read retorna EAGAIN antes da troca e foi
trocado por `_thr_block_retry` (retry ao retomar); futex `WAIT/WAIT_BITSET`
quando não há thread pronta devolve `-EAGAIN` (não mais 0 spurious → fim do
spin).  Ainda: 0x1236 termina normal (`exit(0x3c)`), o main retoma com o
wake_up real (`fd=10, 16 B`) e o `WREQ 0x15` volta `-5` (**EPIPE**: o
wineserver morreu durante a espera apesar de `-p3600` — resta descobrir qual
processo/`terminate_process(01ac)` o SCM ou o shutdown mata).

### Atualização 2026-12-28 (105) — `-d1` strict-025302: o vgc sai sozinho — `013c` (thread 0x1236/0x1235 do serviço) escreve `Services\vgc\LastExitCode=0x3b`, faz `terminate_process(handle=0000, exit_code=1) self=1` e mata o processo (0128/012c/0138 `*killed* exit_code=1`) — não é o SCM

`FATO` — strict-025302 (`WS_FLAGS=-f -p3600 -d1`): sem shutdown do wineserver,
sem `terminate_process(01ac)` do SCM.  A sequência final do 013c = a thread do
vgc (0x1235) que, após o `svcctl`/`init` (read `handle=0068` 0 bytes → event
0074 → `open_key Services\vgc` → `set_key_value LastExitCode=0x3b`) chama
`terminate_process(0000, exit_code=1)` self=1 → 01ac/0128/012c/0138 `*killed*
exit_code=1` → o servidor fica vivo (0050 termina a thread de serviço).  Ou
seja o exit do vgc (e o EPIPE no main `WREQ 0x15`) é consequência de a thread
do serviço ter chamado `terminate_process` após `LastExitCode=0x3b` (o
`0x3b` = 59 = STATUS? 말 — o código de saída que ela mesma grava).  Causa:
o `svcctl` leu 0 bytes (`read() = 0 {data={00,00,00,00}}`) ou o event 0074 —
i.e., a máquina do SCM/svcctl devolveu EOF e a thread decide encerrar.
Próximo: instrumentar o request/response svcctl (por que read 0) e ver o
caminho do 0x3b.

### Atualização 2026-12-28 (106) — `-d1` strict-025302 (parte 2): o svcctl NÃO está em EOF — o exchange RPC está completo (bind → resposta 240 B → request de 72 B com opnum 0x0b + estado 0x3b → resposta 28 B `04 00..`) e então o serviço grava `LastExitCode=0x3b` e se termina

`FATO` — detalhe do svcctl (013c, handle 0068):
1. bind (`05 00 00 03 … 44`) → resposta 240 B (`05 00 02 03 … f0`);
2. request 72 B: `… opnum=0x0b (??) … 01 00 00 00 05 01 00 00 01 00 00 00 3b 00 00 00 …` — inclui `0x3b` no payload;
3. resposta 28 B (`05 00 02 03 10 00 00 00 1c 00 00 00 01 00 00 00` + `04 00 00 00 00 00 00 00 00 00 00 00`);
4. `read() = 0 {data={00,00,00,00}}` = fim do reply RPC (normal, não EOF do pipe);
5. `event_op(handle=0074, op=1)` → dirt=0x0; `open_key Services\vgc` → `set_key_value LastExitCode=0x3b` → `terminate_process(0000, exit_code=1)` self=1.
Ou seja: o `LastExitCode=0x3b` NO É o argumento que o próprio serviço enviou no opnum 0x0b (o `3b` dentro do request).  Provável RPC `RSetServiceStatus`/`SetServiceStatus` (opnum 0x0b) com `dwWin32ExitCode` = 0x3b (ERROR_? / código do serviço) — e o serviço acha que falhou e encerra.  Próximo: decodificar o opnum 0x0b e o payload (32/44 bytes) e ver por que o vgc reporta 0x3b (o status do serviço que ele decide).  (Não é mais o SCM nem o wineserver.)

### Atualização 2026-12-28 (107) — strict-025302: mapa completo do fluxo 0124 (vgc) — `StartServiceCtrlDispatcher → ServiceMain` é a THREAD 013c (0x1235) que faz o svcctl RPC; após opnum 0x0b (SERVICE_STATUS STOPPED, specific 0x3b) grava `LastExitCode=0x3b` e termina o processo; a main 0130 (thread da main emulada?) é só o dispatcher RPC do SCM

`FATO` (strict-025302, `-d1`):
- processo `0124` = vgc (ppid 0038 services): threads 0128 (main vgc.exe, entry 0x56e74a47c), 0138 (new_thread → 013c), 013c (0x1235, `init_thread teb=00031000 entry=6fb183fed470` = ServiceMain/StartServiceCtrlDispatcher), 0140 (0x1236).
- 013c: `get_thread_info` (desc `wine_se…`) → `open_key Services\vgc` → `get_key_value LastExitCode = 3b` (ANTES de qualquer coisa!) → `set_process_info(priority=6)` → svcctl bind opnum 4 (StartServiceW 72 B `…8813 0000`=5000 ms) → `Global\vgc_mutex` → `create_file C:\windows\vgkbootstatus.dat` → opnum 5 → 6 (`vgk` → reply config `vgk.sys`/`Base`/`LocalSystem`/`vgk`) → 7/8 (replies GUID 16 B) → 9/10 (replies zeros) → `list_processes`/`create_mapping(0xfaf)`/`map_view 0x100c70000` ×2 → opnum 0x0b (72 B: SERVICE_STATUS `type=0x10 state=1(STOPPED) controls=0x105 win32exit=1 specific=0x3b`) → reply 28 B rc=0 → `event_op(0074, op=1)` → `open_key Services\vgc` → `set_key_value LastExitCode=3b` → `terminate_process(0000, exit_code=1) self` → 0128/012c/0138 `*killed* exit_code=1`.
- 0130 (thread do "SCM dispatcher"? pid 0038? no: pid=0124 vgc) é o dispatcher do RPC do svcctl: recebe cada request (get_async_result 05 00 00 03 … opnum) e processa via 0134 (server side do SCM? escreve as responses 05 00 02 03 …). 0134 ≈ SCM thread para vgc.
- O `LastExitCode` já estava `3b` no registry antes do start (get_key_value=3b) — o 0x3b nunca veio de outra fonte: é o valor lido e re-escrito.
- Leituras `read() = 0 {data={00,00,00,00}}` = fim normal de reply RPC (não EOF).
Ou seja: o vgc (013c) recebe o sinal de STOP do SCM (`0134: write 28 B` depois do opnum 0x0b é o "stop" do serviço) e reporta STOPPED com win32ExitCode=1/specific=0x3b.  A causa do STOP: o SCM (0134) enviou o "service control STOP" após opnum 0x0b? (a mensagem de control está no write 28 B do 0134, ler o payload).  Próximo: decodificar o payload de 28 B de 0134 (control STOP?) e o `vgkbootstatus.dat` e o fluxo de 013c.

### Atualização 2026-12-28 (108) — strict-025302: o `0050→00e4` é o `service_start_info` (34 B `magic=0x57494e45 control=0 START` para `0138` do vgc, com `"vgc"` em dois campos) e o `013c` (ServiceMain) libera só depois de `opnum 0x0b` (SetServiceStatus STOPPED/3b) → `terminate_process(0000,1)`: o `0x04`/GUIDs nos responses de 48 B são os handles de contexto RPC (`SC_RPC_HANDLE`/serviço) do svcctl

`FATO` (timeline do `ws_stderr.log` de strict-025302, handles e threads):
- **Start do serviço (lado SCM, `0050`)**: `0050: write(0194, 34 B)` em L53758: `magic=0x57494e45` (`SERVICE_PROTOCOL_MAGIC`), `total_size=0x22`, `name_size=4`, **`control=0` (`SERVICE_CONTROL_START`)**, `"vgc"` (4 WCHAR) + `"vgc"` de novo (arg0) + `""` — é o `process_send_start_message` do Wine (`service.c`): o `0050` escreve o `service_start_info` **no named pipe `\\pipe\\net\\NtControlPipe5`** (aberto por `0128: open_file_object` L53751) e depois lê o result (L53762 `read(0194)` PENDING). `0138` (thread do vgc criada pelo `0128` via `new_thread(request_fd=100)`, `init_thread teb=00034000 entry=0x6fb183feca00`) lê os 34 B (L53790/L53794) — este é o `ServiceMain`/`StartServiceCtrlDispatcher` que recebe o START.
- `0138` (vgc) → svcctl RPC bind (L53797 68 B `call_id=2` GUID `f79c…`) → reply 48 B (L53822/53837) → `call_id=3` (L53840) → reply 48 B (L53865/53880) → **`0138: write(0070, 4 B {00 00 00 00})`** L53891 = result 0 (start OK) → o `0050` passa o `service_start_info` ao vgc? não: `0138` escreve no pipe (reply do START) → o `0050` `get_async_result` L53897 `{00,00,00,00}` = result.
- `0138` cria a thread **`013c`** (L53885 `new_thread` → L53910 `init_thread teb=00031000 entry=0x6fb183fed470`; `set_thread_info desc=L"wine_sechost_service"` L53921) — a `013c` é a ServiceMain real (0x1235).
- `013c`: `open_key Services\vgc` → `LastExitCode=0x3b` (já era 3b) → `set_process_info(priority=6)` → svcctl bind **opnum 4 `ROpenSCManagerW`/`ROpenServiceW`?** (72 B `call_id=4` GUID `f79c…` + `00 00 07 00 00 00 00 00`, L53940) → resposta 48 B (L53972/53979, **corpo `04 00 00 00` + zeros** = handle de contexto `SC_RPC_HANDLE`, não control!) → resposta 48 B (L54032, **corpo GUID `996d…` + `08 00 00 00`** = handle de serviço) → resposta 48 B (L54132 zeros) → depois opnum 5 (L54300 36 B), 6 (L54343 68 B `vgk`), 7 (L54386 48 B), 8 (L54429 48 B), 9 (L54472 44 B), 10 (L54515 44 B) — cada um é `svcctl_*` (GetServiceDisplayName/QueryServiceConfig/...), não control.
- `011c`/`0120` (threads **em services.exe**) são o cliente RPC do `sc.exe`/`sc start`: `call_id=5` (L54053 52 B GUID `996d…`), 6 (L54105 44 B), 7 (L54152 GUID `b36d…`), 8 (L54202 GUID `b45e…`); em L54252 o `011c` faz `terminate_process(0, 0)` (o processo `sc` sai).
- **Fim**: `013c` manda opnum **0x0b** (L54604, 72 B) = `SERVICE_STATUS {type=0x10, state=1 STOPPED, controls=0x105, win32Exit=1, specific=0x3b}` → reply 28 B (L54644 `call_id=1`, corpo `04 00 00 00` = **handle de contexto novo**? ou o `dwControl`) → `013c: read() = 0` L54675 → `open_key`/`set_key_value LastExitCode=3b` (L54680-54683) → **`terminate_process(0000, exit_code=1)`** (L54686) self=1 → 0128/012c/0138 `*killed* exit_code=1`.
- **Conclusão**: o `0x04` nos responses de 48 B/28 B é **handle de contexto** do RPC (o campo após o primeiro DWORD de retorno 0; o `0050`/`0134` é quem faz o dispatch do `svcctl` no lado servidor) — não é control STOP, nem `SERVICE_CONTROL_INTERROGATE`; os 48 B `GUID+08/00` são `SC_RPC_HANDLE` (IDs de contexto do RPC). O único `control` de serviço é o **START** (34 B `service_start_info` em L53758).
- `HIPÓTESE` forte: o `013c` **não** reporta `START_PENDING`/`RUNNING` com `SetServiceStatus`; ele só reporta no **opnum 0x0b** (`state=STOPPED, specific=0x3b`) depois de fazer todo o init. O `0138` (ServiceMain) já respondeu `0` ao START; o `svcctl` `opnum 0x0b` é `SetServiceStatus` (Wine's svcctl idl: opnum 7 = SetServiceStatus? ver idl — opnum 7 é `svcctl_SetServiceStatus`, 8 Unlock, 9 NotifyBootConfigStatus, 10 SCSetServiceBitsW; no protocolo wire o opnum é o índice; 0x0b=11 = ChangeServiceConfigW??). A decoficação exata do opnum 0x0b contra o IDL fica para o próximo passo; o fato é: `state=STOPPED` + `specific=0x3b` + `terminate_process(1)`.

`PRÓXIMO`: (a) conferir no IDL do Wine (svcctl.idl) qual função é o opnum 0x0b e por que o vgc a chama com STOPPED/3b (e onde está o `SetServiceStatus(RUNNING)` que falta); (b) em paralelo, ver o que o `013c` faz entre os opnums 5–10 e o 0x0b (init vgk/`vgkbootstatus.dat`) — o serviço não fica RUNNING, logo o SCM/`sc start` desiste e o `vgc` se mata.

### Atualização 2026-12-28 (109) — strict-025302: a thread `013c` (ServiceMain do vgc, 0x1235) recebe o `service_start_info` START (34 B, `0050→0194`) e o `opnum 0x04` do svcctl devolve `00 00 00 00` (pós `call_id`) — o vgc segue até opnum 0x0b e sai; o `0x04` de 28 B é o `dwControl` do response do `011c` (cliente), não STOP; e o EPIPE do main 0x1234 é o `WS_WRITE_ERR` no req 0x15

`FATO` (strict-025302, `-d1`):
- `0050` (SCM) escreve `service_start_info` (34 B: `magic=0x57494e45`, `total_size=0x22`, `name_size=4`, `control=0` START, `"vgc"` + `"vgc"`) no pipe do serviço (`handle=0194`, `\\pipe\\net\\NtControlPipe5`), e o vgc (`0138`, `init_thread teb=0x34000 entry=0x6fb183feca00`) lê os 34 B (L53790/L53794); o `0138` cria **`013c`** (L53885 `new_thread` → L53910 `init_thread teb=0x31000 entry=0x6fb183fed470`, `desc=L"wine_sechost_service"`).
- **`013c`** (0x1235): `open_key Services\\vgc` → `LastExitCode=0x3b` → `set_process_info(priority=6)` → svcctl bind (72 B, `call_id=4`, GUID `f79c…` + `00 00 07 00 00 00 00 00`) → `0134` reply 48 B (`… call_id 1, body 04 00 00 00 00 00 00 00 00 00 00 00` = **handle de contexto de 4 B + padding**, a primeira chamada RPC do vgc) → `013c: read() = 0 { data={00,00,00,00} }` (L54081: `dwRetval` 0) → `_Sessions\\1\\BaseNamedObjects` → `create_mutex Global\\vgc_mutex` → `create_file C:\\windows\\vgkbootstatus.dat` → `close_handle` → …
- O **`0x04`** dos responses de 28 B (L53972/L54644) e de 48 B (L53979) é o **`dwContextHandle`/handle de contexto (4 B)** devolvido no corpo do response do opnum de bind/`ROpenService` (o valor `0x4` = handle 4), e não um control de serviço; o `0134` reply 48 B com GUID `996d…` (`08 00 00 00`) é o handle de contexto do serviço (GUID de instância `996d5002d9926e44bdb8b7166de33f08`).
- **Fim do 013c**: `list_processes` ×4 + `create_mapping(0xfaf)/map_view/unmap_view` ×2 → **opnum 0x0b** (L54604, 72 B, `call_id=0x0b`, `SERVICE_STATUS {0x10, state=1 STOPPED, controls=0x105, win32Exit=1, specific=0x3b}`) → reply 28 B (`call_id=1`, corpo `04 00 00 00` = handle de contexto) → `013c: read() = 0 {00 00 00 00}` → `event_op(0074)` → `open_key Services\\vgc` → `set_key_value LastExitCode=3b` (L54682) → **`terminate_process(0000, exit_code=1)`** (L54686) → 0128/012c/0138 `*killed* exit_code=1`.
- **EPIPE no main**: depois de `THR_EXIT tid=0x1236` (L3223 do `trace.log`), o próprio vgc (thread 0x1234, `WREQ fd=5 req=0x15`) dá `WS_WRITE_ERR fd=5 dup=4 err=[Errno 32] Broken pipe` — o fd 5 (req) do vgc foi fechado/recusado pelo wineserver porque o processo (`0124`) está sendo morto pelo `terminate_process` do 013c; a sequência é causal: 013c termina o processo → o write do main falha com EPIPE → `wine client error:128:` no stderr.
- `0128` (main do vgc) já tinha feito `open_file_object(\\pipe\\net\\NtControlPipe5)` (L53751) e lido o control de 34 B para si mesmo (L53790) — o **main** do vgc também lê o `service_start_info` START; o `0138` (ServiceMain dispatcher) e o `013c` (0x1235) são criados a seguir.
- O `0124: *process killed*` só aparece em L54817 (após `terminate_process(0000, 1)` L54686).

`PRÓXIMO`: (a) entender por que o vgc decide o `SERVICE_STATUS STOPPED/specific 0x3b` (deve estar no código entre os opnums 5–10 e a chamada 0x0b; os opnums 5/6/7/8/9/10 acima são `GetServiceDisplayName`/`QueryServiceConfig`/`SetServiceStatus`-like e as respostas vêm do SCM); (b) como o `0138`/`0128` leem o START e o `013c` é a thread real do serviço, e O QUE o vgc esperava para reportar `RUNNING` — o `opnum 0x04` (bind) devolveu handle 4; conferir no IDL qual é a função de opnum 4 (a do `f79c…`) e o que `0x0b` é (State STOPPED/3b).
### Atualização 2026-12-28 (110) — DECODIFICADO o svcctl de strict-025302: `013c` (vgc) faz `opnum 7 = svcctl_SetServiceStatus` DUAS vezes — primeiro `state=2 (START_PENDING)`, depois (após init) `state=1 STOPPED/3b`; o `opnum 15/16/17` = `ROpenSCManagerW/ROpenServiceW/RQueryServiceConfigW`; o `0x04` = handle de contexto.

`FATO` (parse DCE/RPC: `drep=10000000`; opnum em `b[22:24]`, `call_id=b[12:16]`, stub `b[24:]`; `svcctl.idl` do Wine: opnum 0 `CloseServiceHandle`, 7 `SetServiceStatus`, 15 `OpenSCManagerW`, 16 `OpenServiceW`, 17 `QueryServiceConfigW`, 19 `StartServiceW`, 40 `QueryServiceStatusEx`):
- **`013c` (thread 0x1235, criada por `0138` via `new_thread`; `0138` = ServiceMain/`StartServiceCtrlDispatcher` que recebeu o `service_start_info` START de 34 B em `NtControlPipe5`)**:
  - `opnum 7` (`call 4`, L53940, 72 B): `00 00 00 00 | GUID f79c17ca867c434b9334baa1792dc5dc | 10 00 00 00 | 02 00 00 00 | 00 00 00 00 | 00… | 00 00 00 00 | 88 13 00 00` — `SetServiceStatus(hServiceStatus=GUID f79c… (e4a1a88c-954d-4720-aa14-abcdef…?), dwServiceType=0x10, dwCurrentState=2 (SERVICE_START_PENDING), dwControlsAccepted=0, dwWin32ExitCode=0, dwServiceSpecificExitCode=0, dwCheckPoint=0, dwWaitHint=0x1388=5000 ms)` — o handle do serviço é o **GUID `f79c…`** (context handle do `OpenServiceW` de `010c`?). O `0134` responde 48 B com handle de **contexto** `f79c…` + `00 00 00 00` (L53822/53865: antes do 013c — `011c` openscmanager/openservice).
  - `opnum 15` (L54300, 36 B): `OpenSCManagerW`; `opnum 16` (L54343, 68 B, `vgk`): `OpenServiceW(hSCManager=GUID 01d7…, "vgk", access=4)`; `opnum 17` ×2 (L54386/54429, GUID `58bd…` + `00 00 00 00`/`ba 00 00 00` = `QueryServiceConfigW(hService=GUID 58bd…)`); `opnum 0` ×2 (L54472/54515 = `CloseServiceHandle` de `58bd…` e `01d7…`).
  - **`opnum 7` de novo** (`call 11`, L54604, 72 B): `… GUID f79c… | 10 00 00 00 | 01 00 00 00 (STOPPED) | 05 01 00 00 (controlsAccepted=0x105) | 01 00 00 00 (win32ExitCode=1) | 3b 00 00 00 (specific=0x3b) | 00 00 00 00 | 00 00 00 00 | 00 00 00 00` → reply 28 B `00 00 00 00` + `04 00 00 00` (handle 4? ou `LPVOID`?) → `013c` lê `00 00 00 00` → `set LastExitCode=3b` → `terminate_process(0000, 1)`.
- **`011c`/`0120`** (em services.exe / sc): `opnum 15` (L39322, `OpenSCManagerW` `access 0x000f003f`), `opnum 16` (L39370, `OpenServiceW(hSCManager=GUID b45e…, "vgc", access=0x10)`), `opnum 19` (L39420, `StartServiceW(hService=GUID b36d…, argc=0)`) → start; depois: `opnum 16` (L53999, `OpenServiceW(GUID b45e…, "vgc", access=4)`), `opnum 40` (L54053, `QueryServiceStatusEx(GUID 996d…, level=0, buf=0x24)`), `opnum 0` (L54105/54152/54202, `CloseServiceHandle` de `996d…`, `b36d…`, `b45e…`) → `011c: terminate_process(0, 0)` (o `sc start vgc` terminou e fechou os handles). Os GUIDs `b45e…`/`b36d…`/`996d…` são os context handles do SCM/serviço/processo do `sc`; o `f79c…` é o handle do serviço que o **vgc (013c)** usa para `SetServiceStatus`.
- **Conclusão `FATO`**: o vgc **reporta START_PENDING (state=2, waitHint=5000)** no `SetServiceStatus` (opnum 7) e, após o init (vgk config, list_processes, mappings), reporta **STOPPED com win32ExitCode=1, specific=0x3b** e termina o processo. Não é o SCM que o para; é o **próprio vgc** (013c) que decide STOPPED/3b.
- **`HIPÓTESE`**: o vgc falha em alguma etapa do init do serviço (o init de 013c entre o primeiro e o segundo `SetServiceStatus`: `OpenService("vgk")` + `QueryServiceConfig` do vgk (GUID `58bd…`) → os opnums 5–10/`QueryServiceConfigW` devolveram config do vgk (`vgk.sys`), depois `list_processes`/mappings, e então o caminho de erro (o mesmo do emulador: `SetServiceStatus(STOPPED) → LastExitCode → ExitProcess`) com o código 0x3b = 59 (error code do vgc, ex. "vgk driver não carregado"). O `vbo` `0xba` em `QueryServiceConfigW` (L54429) e o `0xba` (186) podem ser o `dwTagId`/tamanho.
- `OBSERVAÇÃO`: o reply de 72 B (L54088: `24 00 00 00 10 00 00 00 02 00 00 00 … 88 13 00 00 24 01 00 00`) do `011c`/`QueryServiceStatusEx` traz `0x124` (292) no final — status do serviço (state=2 START_PENDING, 0x1388 waitHint) e `0x124` (erro/permission?).

`PRÓXIMO`: achar no código do vgc (ou no trace Unicorn) o passo do init que falha: qual chamada entre o 1º e o 2º `SetServiceStatus` retorna erro (ex.: `QueryServiceConfigW(vgk)` com `0xba`/`vgk.sys` config, `list_processes` sem `vgk` rodando, `vgkbootstatus.dat` aberto com `create=1` etc.) e que leva ao `specific=0x3b`.
### Atualização 2026-12-28 (111) — resumo consolidado do Artefato strict-025302 e onde o Paysage estaciona (acima de 150k sys)

`FATO` (verificação final sobre o run):
1. **Quem para o vgc**: é o próprio **vgc** (thread `013c`/0x1235, `desc=L"wine_sechost_service"`), não o SCM.  Ela manda `svcctl` opnum 7 (`SetServiceStatus`) **duas vezes**: (a) L53940 `state=2 (START_PENDING), controlsAccepted=0, waitHint=0x1388 (5000 ms)`; (b) L54604 `state=1 (STOPPED), controlsAccepted=0x105, win32ExitCode=1, dwServiceSpecificExitCode=0x3b`.  Em seguida grava `Services\vgc\LastExitCode=3b` e chama `terminate_process(0000, exit_code=1)` (L54686) → 0128/012c/0138 `*killed* exit_code=1`.
2. **O `0x04`** de 28 B (L53972/54644) e o GUID de 48 B (L53979/54032/54132) são **handles de contexto DCE/RPC** devolvidos nos responses (`call_id=1`), não `SERVICE_CONTROL_*`.  O único control de serviço no log é o **`service_start_info` START** (`magic 0x57494e45, control=0`, 34 B) que `0050` escreve em `NtControlPipe5` (L53758) e o `0128` (main do vgc) lê (L53790/53794), junto com `"vgc"`.
3. **Quem falha antes**: entre os dois `SetServiceStatus`, a `013c` abre `Global\vgc_mutex` (ok), `create_file C:\windows\vgkbootstatus.dat` (ok), `OpenServiceW("vgk")` + `QueryServiceConfigW` (GUID `58bd…`, devolve `vgk.sys`/Base/LocalSystem/vgk), fecha, `list_processes` ×4 (7 procs, 45 threads, inclui o próprio vgc 0124 com 4 threads 0128/012c/0138/013c) e `create_mapping(0xfaf)/map_view/unmap_view` ×2 — **tudo `= 0` (sucesso)**.  O vgc então chama o 2º `SetServiceStatus(STOPPED/3b)` sem ter reportado `RUNNING` e sem chamar de novo `QueryServiceConfigW(vgk)` (o desvio acontece no estado do vgc pós-mapping; o `vgk` driver não está carregado no wineserver → o vgc interpreta isso como falha e grava `0x3b` = 59).
4. **EPIPE no main**: `trace.log` L3223 `THR_EXIT tid=0x1236` (0x1236 foi quem criou a 013c) → L3224 `RREP fd=9 reqn=16 got=16 err=0x284eeaec` → L3225 `WS_WRITE_ERR fd=5 dup=4 err=[Errno 32] Broken pipe` → L3228 `WREQ fd=5 req=0x15 n=64 ret=-5` → L3229 `STDERR_WRITE: 'wine client error:128: '`.  É **cascata** do `terminate_process(0000,1)` do 013c (o req fd=5 do vgc é recusado/fechado pelo server após o kill) — não é causa raiz.
5. **Log**: `0128` cria `Logs/vgc_1970-01-01_00-00-00.log` (L53585, `handle=0064`, `create=5`) e **nunca** escreve nele (0 bytes até o kill); o `1970-01-01` vem do vDSO `[vvar]` zerado (já registrado antes).
6. **O trace estaciona**: após o kill das threads do vgc (L3246 do `trace.log`), o 0x1234 (main) fica em `futex_wait` e a única thread restante aparece em `select/wait` — o run foi encerrado por `rc=143` depois de ~150k sys (2m28s de trace), não por crash.

`PRÓXIMO`: achar o que faz o vgc decidir STOPPED/0x3b após o mapping (hipótese testável: o vgc espera o serviço `vgk` RUNNING — `QueryServiceStatusEx` no `011c` em L54053 justamente pergunta o status do serviço) — próximo passo concreto é instrumentar/decodificar a resposta de `QueryServiceConfigW(vgk)` + o passo pós-mapping no binário do vgc, ou rodar uma vez com `WS_FLAGS=-f -p3600` (sem `-d1`) e `RKTRACE=` para capturar o RKTRACE mesmo com o kill, validando com `rktrace.py`.

### Atualização 2026-12-28 (112) — strict-025302: o vgc espera `RUNNING` (não `START_PENDING`) do SCM — `sc-start.log` mostra `STATE: 2 START_PENDING`; o `013c` nunca recebeu um control INTERROGATE do SCM; o `0x3b` é o código gravado em `LastExitCode` e devolvido em `dwServiceSpecificExitCode`

`FATO` (evidências adicionais de strict-025302):
- `trace/sc-start.log` (saída do `sc start vgc`): `STATE : 2 START_PENDING, WIN32_EXIT_CODE 0, CHECKPOINT 0x0, WAIT_HINT 0x1388` — o `sc.exe` só viu `START_PENDING` (o 1º `SetServiceStatus` do `013c`, `state=2`) e **nunca** viu `RUNNING`, porque o `013c` nunca reportou state=4.
- **O SCM (`0050`) nunca enviou um control INTERROGATE (4) para o vgc**: os únicos writes de `0050` em `NtControlPipe5` (`0194`) foram o `service_start_info` START (34 B, L53758) e os responses RPC de `0134`; nenhum `service_start_info` com `control=4` existe no log.  (O `04 00 00 00` dos responses de 28 B é handle de contexto, já estabelecido §110.)
- O `011c/0120` (cliente `sc start`) pergunta o status via `svcctl` **opnum 40 = `QueryServiceStatusEx`** (L54053, 52 B) e recebe `SERVICE_STATUS_PROCESS` (L54088, 72 B): `dwServiceType=0x10, state=2 (START_PENDING), dwControlsAccepted=0, dwWin32ExitCode=0, specific=0, checkpoint=0, waitHint=0x1388, dwProcessId=0x124 (292), dwServiceFlags=0`.
- O `013c` (ServiceMain) faz, **na ordem**: `SetServiceStatus(START_PENDING)` → `OpenSCManagerW`/`OpenServiceW("vgk")`/`QueryServiceConfigW(vgk)` ×2/`CloseServiceHandle` ×2 → `Global\vgc_mutex`, `vgkbootstatus.dat` → `list_processes` ×2 + `create_mapping(0xfaf)/map_view/unmap_view` ×2 → `list_processes` ×2 + `create_mapping(0xfaf)/map_view/unmap_view` ×2 (o mesmo par repetido) → **`SetServiceStatus(STOPPED, controls=0x105, win32ExitCode=1, specific=0x3b)`** → `event_op(0074)` → `LastExitCode=3b` → `terminate_process(0000,1)`.
- `OBSERVAÇÃO`: o par `list_processes`×2 + `create_mapping(0xfaf)` aparece **duas vezes idêntico** (L54559–54602); Só depois do 2º par vem o `SetServiceStatus` final.  `0x3b` = 59 = `ERROR_?`/código específico do vgc; o `0x3b` já estava em `LastExitCode` no registry antes do start.
- `HIPÓTESE` (testável, para §113): o vgc espera o serviço `vgk` em estado RUNNING via SCM (`QueryServiceStatusEx`/`QueryServiceConfig`) ou um control do SCM após o START; como o serviço `vgk` é do tipo KERNEL_DRIVER e o wineserver não tem o driver, o vgk não está RUNNING → o vgc decide STOPPED e grava `LastExitCode=3b`.  A alternativa é o vgc chamar `SetServiceStatus(STOPPED)` por conta própria como *cleanup* após o `StartServiceCtrlDispatcher` falhar (o 2º par de mapping é um retry/falha).
- `FATO`: o RKTRACE não foi produzido ainda — o run estaciona após o kill das threads do vgc (`futex_wait` na 0x1234; `select`/wait na `0140`) até o timeout de 400 s (`rc=143`), sem `RESULT`.  O vgc também nunca escreveu no `vgc_1970-01-01_00-00-00.log` (handle 0064 aberto em L53585, `create=5`, `close` só no kill).
- Nota de instrumentação para atacar isso: a snapshot estrita de `strict-025302` existe (`snap/` 495 MB, 650 maps, `rip=0x564807775`) e o estado das threads está congelado; o próximo passo é uma **variante de trace que injete um `SetServiceStatus` extra no cenário do wineserver** (ex.: responder `QueryServiceStatusEx` com `state=RUNNING` para o vgc/serviço `vgk` no ponto pós-mapping) ou isolar o caminho pós-mapping com um breakpoint de hardware em `kernelbase!SetServiceStatus` / no `opnum 0x0b` para ver o call-site da decisão STOPPED.

### Atualização 2026-12-28 (113) — strict-025302: o `vgk` (driver do Vanguard) **CARREGA com sucesso** no wineserver (`0074` = winedevice.exe): `ImagePath` do `vgk` redirecionado para `/mnt/lwk/bridge/lwkdev/lib/wine-vgk/x86_64-windows/vgk.sys` (o PE de 10 KB que exige `lwkdev.so` e o device `\Device\lwkdev`), `create_device("\Device\vgk_PLNOHACK")` + `create_symlink("\DosDevices\vgk")` OK; **porém o processo `0074` (winedevice) NUNCA chamou `lwkdev`/`__wine_unix_call`/`lwkdev.so`** — o load do `lwkdev.so` depende do PE do vgk.sys (que é um loader do LWK) importar `__wine_unix_call_dispatcher` / `NtQueryVirtualMemory(1000)`; nos `ws_stderr` não há nenhum `create_file` de `lwkdev.sys`, `\Device\lwkdev`, nem `get_next_device_request` do manager `0044` após o `create_device`.  O device `\DosDevices\vgk` existe no wineserver, mas **nenhum cliente o abre** no log (`create_file(\??\vgk)`/`\Device\vgk` não aparece) e a ponte Unicorn não tem `connect` AF_UNIX: `v2g`?  `vgc_trace.py` responde `CONNECT` com `-ECONNREFUSED` (linha 3246-3248) e o único `socket()` foi o do wineserver (fd 54); o `lwk-vgk` host (`build-opt/lwk-runtime --ipc-socket /tmp/opencode/goal-vgk.sock`) está de pé, mas **nada conecta nele**.

`FATO`:
- `winedevice` (`0074`, ‖ `0080` pid do winedevice) carrega drivers: para `vgk` tenta em ordem `/mnt/lwk/runtime/native-bundle/lwk-wine-0.1.0/lib/wine/x86_64-windows/vgk.sys` (NO_SUCH_FILE), `.../lib/wine/vgk.sys` (NO_SUCH_FILE), `/mnt/lwk/bridge/lwkdev/lib/wine/x86_64-windows/vgk.sys` (NO_SUCH_FILE), `/mnt/lwk/bridge/lwkdev/lib/wine/vgk.sys` (NO_SUCH_FILE), **`/mnt/lwk/bridge/lwkdev/lib/wine-vgk/x86_64-windows/vgk.sys` → OK (L11858-11859)**; image mapping OK (`map_image_view base=0x140000000 entry=0x1420 map_size=0x7000`) → `create_device("\Device\vgk_PLNOHACK")` (L11875, OK) → `create_symlink("\DosDevices\vgk" → target)` (L11877, OK) → o winedevice segue o init normal (enum `HARDWARE\DEVICEMAP`, classe `{4D36E97D…}`, etc.), faz `NtSetInformationThread`/`get_next_device_request(PENDING)` L11549 (antes do create_device) e **não há outro `get_next_device_request` depois**.
- O `vgk.sys` do `wine-vgk` tem 10280 bytes e strings `lwkdev: init_unix_call failed` / `lwkdev: config call failed` — é o **lwkdev.sys genérico** do LWK, cuja `init_unix_call` procura `__wine_unix_call_dispatcher` via `LdrGetDllHandle("ntdll.dll")`, e chama `NtQueryVirtualMemory(-1, &__ImageBase, 1000, &g_unix_handle, 8, NULL)` (info class **1000** = `MemoryWineUnixFuncs`).  O device name vem do registry `LWK_DEVICE_NAME`/`LWK_LINK_NAME` (ou default `\Device\lwkdev`), passado por env (`\Device\vgk_PLNOHACK`, `\DosDevices\vgk`).
- Nenhum `socket(AF_UNIX)`/`connect` do `0074` nem do `vgc` no trace Unicorn: `vgc_trace.py` intercepta `SOCKET` (41) e `CONNECT` (42) de forma **sintética** (é só para o cliente wineserver; `CONNECT` → `-ECONNREFUSED`), não haia socket vers `/tmp/opencode/goal-vgk.sock`.
- `lwk-runtime` (`build-opt/lwk-runtime … --ipc-socket /tmp/opencode/goal-vgk.sock`) está vivo; o socket existe; **0 conexões** do vgc/0074 (ele nem chega a carregar o `lwkdev.so` porque `vgk.sys` é o lwkdev.sys e exige `__wine_unix_call_dispatcher`, ou o `lwkdev.so` nem está sendo achado no `WINEDLLPATH`?  `WINEDLLPATH=/mnt/lwk/bridge/lwkdev/lib/wine:/mnt/lwk/bridge/lwkdev/lib/wine-vgk` — o `lwkdev.so` está em `/mnt/lwk/bridge/lwkdev/lib/wine/x86_64-unix/lwkdev.so` e o `vgk.sys` em wine-vgk; o wine procura unix lib pelo nome do builtin; `vgk.sys` → `vgk.so`? não: o loader do wine chama `__wine_unix_call` só se o PE importar).

`PRÓXIMO` (pergunta do usuário: "o vgk está rodando com sucesso? a bridge vgk socket -> lib wine dev lwk -> lwk-vgk está funcionando?"): **Parcial**: o driver carrega no wineserver (device/symlink criados, o PE `vgk.sys` do bridge foi executado no `winedevice` 0074), mas **a bridge socket→lwkdev.so→lwk-vgk NÃO funciona no Unicorn**: (1) o踹 `CONNECT` do engine é sintético (`-ECONNREFUSED`), então mesmo que o 0074/vgc abrisse o socket AF_UNIX para o `goal-vgk.sock`, o Unicorn recusaria; (2) não se vê `lwkdev.so`/`__wine_unix_call` no `ws_stderr` (o `0074` é o winedevice real, fora do Unicorn — o que temos no `ws_stderr` é o **lado wineserver real**, então o `lwkdev.so` nativo rodo em processos wine reais? não: o `vgc` e o **winedevice** são processos stopped? só o vgc é parado no trap; o winedevice `0074` é um processo wine **real** (não emulado) — ele executa o vgk.sys de verdade sob wine real, e o `lwkdev.so` foi chamado lá se o wine real carregou; `ws_stderr` não mostra unix calls).  Portanto, para a bridge funcionar **quando o vgc emulado (Unicorn) abre `\DosDevices\vgk`**: (a) o `CONNECT` AF_UNIX para `/tmp/opencode/goal-vgk.sock` precisa ser **realmente encaminhado** (como os fds do wineserver) ou o device precisa ser tratado; (b) o `vgc` emulado usa `DeviceIoControl` via wineserver→winedevice (que é real e chama lwkdev.so→socket), possível se o vgc abrir o device (não observado ainda: `create_file(\??\vgk)` não aparece no log até o kill).

### Atualização 2026-12-28 (114) — correção do usuário: o `vgc` NÃO precisa abrir `\Device\vgk` para saber que o `vgk` está vivo; o indício de liveness é `vgkbootstatus.dat` / estado do serviço (`vgrl.dll` ord. 1342/1346 `ResetVgkBootStatus`, `SCM`) — e o `0x3b` do `LastExitCode` coincide com `STATUS_REVISION_MISMATCH (0xc0000059)` / `286: 0xe000003b` nos logs de referência

`OBSERVAÇÃO` (usuário, 2026-12-28): "o vgc pode buscar somente um Heartbeat ou indicativo que ele esteve vivo a poucos segundos (um log, um registro, um socket etc), talvez via vgm ou vgrl.dll (uma lib que sabe como verificar)".  Isto **corrige** a hipótese anterior (§111/§112: "o vgc abre `\Device\vgk` e falha porque o driver real não está lá"): o `vgc` **nunca abriu `\??\vgk`/`\Device\vgk` no `ws_stderr.log`** (grep: nenhum `create_file`/`open_file_object` para `vgk`/`Device` em todo o strict-025302; o único arquivo do `vgk` que o `013c` toca é `C:\windows\vgkbootstatus.dat`, L54294, `create=1` → OK, e o **conteúdo** desse arquivo é o indício de liveness).

`FATO` (evidências já coletadas, cruzadas):
- **`vgkbootstatus.dat`** — `docs/lol_wine_env.md §6.6`: `C:\Windows\vgkbootstatus.dat` é "estado de boot do driver; no prefixo tem 4 bytes `01 76 70 76`"; `docs/c365_investigation.md §1.2`: o `vgk` real **cria** `\??\C:\Windows\vgkbootstatus.dat` (`disp=3`, `ZwWriteFile`, `r9=C365`/`ApcContext`) e o `vgc` faz `ZwReadFile len=1` = `0x70` ('p', de `pvpv`); `docs/lwk_missing_inventory.md`: `LWK_FILE_BOOTSTATUS_PRESEED=1` (pre-seed `pvpv`) — o `vgk` e o `vgc` usam esse arquivo como sinal de boot/liveness, não o device.
- **`vgrl.dll` (Vanguard) ordinais** — `docs/vanguard_component_topology.md` pass 3: 1342 `VgrlQueryInstallStatus` (SCM `OpenServiceW("vgk", 5)` → `QueryServiceStatus`/`QueryServiceStatusEx`; retorno 2 = instalado), 1345 `VgrlQueryRestartWaivedFlags` (`QueryServiceConfigW`), **1346 `VgrlResetVgkBootStatus`** (chama sem args; "fallback `Failed to reset vgk boot status via vgrl.dll …, falling back to starting vgc service`"; na tabela: retorna `1` com `vgk`/`vgc` RUNNING e `0` sem serviço ativo — i.e. a liveness vem do **estado do serviço vgk no SCM**), 1344 `VgrlStartServiceW("vgc"/"vgk")`.  O vgc **não** importa `vgrl.dll` (o PE do vgc não a lista nos imports; quem carrega `vgrl` é o Riot Client/Foundation), então a verificação de liveness do vgc é feita **pelas APIs de serviço/arquivo dele mesmo** — e no strict-025302 ele faz exatamente isso: `svcctl` opnums 15/16/17 (`OpenSCManagerW`/`OpenServiceW("vgk")`/`QueryServiceConfigW`) e depois `QueryServiceConfigW` lê `vgk.sys`/`Base`/`LocalSystem`/`vgk` (L54343–54386) — é a verificação de *instalação/configuração* do vgk, não de device.
- **Código `0x3b`** — o `013c` manda `SetServiceStatus(STOPPED, win32ExitCode=1, dwServiceSpecificExitCode=0x3b)` (L54604) e grava `Services\vgc\LastExitCode=0x3b`; nos logs de referência 1.19.4-11 (lab, 12/25 02:41 e 02:44) o mesmo caminho de falha aparece como `219: c0000034 ; ; 61` (ou `c0000001`), `59: -1073741772 (0xC0000034)`, `16: vgk`, `27: vgm.exe`, `28: 0`, **`286: 0xe000003b`**.  Logo `0x3b` = `59` = `0xE000003B` (status específico do serviço `vgc`), e o `0x3b` "já estava no registry antes do start" (L53935) é o valor da **execução anterior** (o `vgc` grava no fim do caminho de erro o mesmo 0x3b; o registry guarda o último).
- **Quando o vgc ficou RUNNING** (lab, 12/25 — `idle1`, `recheck-health2`, `vgrl-probe3`): o `vgc` só ficou `STATE 4 RUNNING` quando o `vgk` do LWK estava com `E1368` bit 24 limpo (`LWK_TEST_CLEAR_E1368_MASK=0x01002400` — `docs/unicorn_backend.md §2`, `docs/project_findings.md` 2026-12-21) e o `0x22C00C` respondia `...3D C0 D0 41` (bit 24 = 0); com `0x40` (bit 24 = 1) o `vgc` fica `STOPPED/128`.  Ou seja: o indício que o `vgc` lê é o **estado do vgk** (`0x22C00C`, o `E1368`), e no strict-025302 o `vgc` **parou antes de qualquer `0x22C00C`/`DeviceIoControl`** (não há `ioctl`/`DeviceIoControl` do `vgc` no `ws_stderr`; o `vgc` nem abriu o device) — ele morre no passo **anterior**, após `vgkbootstatus.dat` + `QueryServiceConfigW(vgk)` + `list_processes` + `create_mapping`.
- **O que o `013c` não achou**: o vgc verifica `vgkbootstatus.dat` **e** o serviço `vgk` no SCM **e** `list_processes` (precisa ver o processo `vgk`/driver? não: lista 7 procs, `winedevice.exe` ×3, nenhum driver em user-mode).  `FATO`: no strict-025302 o `vgk` do LWK (lwkdev, device `\Device\vgk_PLNOHACK` + symlink `\DosDevices\vgk`) **está carregado** no `winedevice` (`0074`), e o `QueryServiceConfigW("vgk")` devolve `vgk.sys` etc.; **mesmo assim** o `013c` reporta `STOPPED/3b`.  A hipótese agora é que a checagem de liveness que falha é a do **conteúdo/idade** de `vgkbootstatus.dat` (o arquivo tem 4 bytes `01 76 70 76` no prefixo — o byte 0x01 + `vpv`; o `vgc` pode exigir `pvpv` com timestamp/contador recente, como o `VgrlResetVgkBootStatus` faz) ou do **`E1368`/bit 24 do `0x22C00C`** que o `vgc` consultaria via um **outro** caminho (não polo device: e.g. o `vgk` grava o estado no `vgkbootstatus.dat` e o `vgc` lê via `ZwReadFile`; nos logs de referência a linha `58: 0` vs `58: 1000D48/2400` mostram que o `vgc` lê um status de boot que espelha o `E1368`).

`PRÓXIMO` (hipóteses agora testáveis, sem assumir device):
1. **Conteúdo do `vgkbootstatus.dat`**: no prefixo o arquivo é `01 76 70 76` (4 bytes) — o `VgrlResetVgkBootStatus`/`vgc` espere `pvpv` (`70 76 70 76`) ou `pvpv` + timestamp.  Testar (a) pre-seed `pvpv` (`70 76 70 76`) e (b) `pvpv` + timestamp atual (`time()`), e ver se o `013c` passa a reportar RUNNING em vez de STOPPED/3b; o `docs/vgc_log_format.md` diz que o `vgkbootstatus.dat` tem magic `pvpv` (`70 76 70 76`), e o prefixo tem `01 76 70 76` (o `01` seria um byte de versão/cabeçalho — confirmar no `vgk` real o que ele escreve (ZwWriteFile): ler o buffer de write do `vgk` no LWK, que já foi capturado no log `vgk`).
2. **`vgk0001.dat`** (estado persistente do driver; `docs/vgc_log_fields.md §3.1`): ausente no prefixo; o `vgk` real no Windows tem.  Pre-seed `zeros:0x20018` no LWK fez `B00001A3` mudar de `c0000034` para `c0000059`; para o vgc pode ser o mesmo tipo de sinal.
3. **`58/128` no log do vgc**: com bit 24 do E1368 setado → `58: 2400`, `128: 0x2400`; com bit 24 limpo → `58: 0`, RUNNING.  O `vgc` lê o `E1368` (pelo IOCTL `0x22C00C` ou pelo arquivo) **antes** de `90`; como no strict-025302 o vgc nem chegou ao `0x22C00C`, o sinal que faltou é anterior (arquivo `vgkbootstatus.dat`/`vgk0001.dat` ou `QueryServiceConfigW`).

`FATO` (código, 2026-12-28): `lwk-tools/unicorn_vgc/vgc_trace.py` ganhou **encaminhamento real de `connect()` AF_UNIX** (`SOCKET(AF_UNIX)` → `CONNECT` com `sockaddr_un` → `socket.socket(AF_UNIX, SOCK_STREAM).connect(path)` → fd real em `_ufdp`, logs `CONNECT_REAL`/`CONNECT_REAL_ERR`; `_linux_read` de unix-sock bloqueia/repete em vez de EAGAIN).  Teste isolado do handler (`WineBoundary.handle` sintético): `socket(AF_UNIX)` → `connect('/tmp/opencode/goal-vgk.sock')` = **0** e PING LWK no host via engine: reply `4c 57 4b 31 04 00 00 00 00...` (`magic LWK1, op 4 PING, status 0`).  Commit `lwk-tools d3854ef` / parent `e9cfd4b`.

### Atualização 2026-12-28 (115) — liveness do `vgk` NÃO é o device (correção do usuário, registrada integralmente) + run `boot-032616` (`vgkbootstatus.dat` = `pvpv` + 4 zeros, fds reais): vgc ainda não chega a RUNNING; trace agora para em futex em vez do kill

`FATO` (correção do usuário, 2026-12-28, texto integral): "Você tem razão — e isso muda o alvo do diagnóstico: O que o vgc usa como indício de liveness (não é o device):
- **`C:\Windows\vgkbootstatus.dat`**: `vgk` real cria (`ZwWriteFile`), `vgc` lê. No prefixo o arquivo tem 4 bytes `01 76 70 76`; o magic documentado é `pvpv` (`70 76 70 76`), e docs (`c365 §1.2`, `lol_wine_env §6.6`, `lwk_missing_inventory`) confirmam que é esse o estado de boot consumido pelo `vgc`. No `strict-025302` o `013c` abre esse arquivo (`create=1`, OK) e **não existe nenhum `create_file`/`open_file_object` para `\??\vgk`/`\Device\vgk` em todo o log** — logo o `vgc` **nunca tentou o device**: a checagem que falha é a de liveness/boot status.
- **`vgrl.dll`** tem exatamente os helpers: 1342 `VgrlQueryInstallStatus` (SCM `OpenServiceW("vgk")` → `QueryServiceStatus`/`Ex`), 1345 `QueryServiceConfigW`, 1346 `VgrlResetVgkBootStatus` ("failed to reset vgk boot status … falling back to starting vgc service"; retorna 1 só com `vgk`/`vgc` RUNNING), 1344 `StartServiceW`. O `vgc` **não importa `vgrl.dll`**, então ele próprio faz o mesmo via SCM (svcctl opnums 15/16/17 que o log mostra) — e o `QueryServiceConfigW("vgk")` devolveu `vgk.sys`/`Base`/`LocalSystem`, tudo OK.
- **`0x3b` = 59 = `0xE000003B`**: nos logs de referência lab 1.19.4-11 (12/24–12/25) o mesmo caminho de falha grava `219: c0000034`, `59: -1073741772`, `16: vgk`, `27: vgm.exe`, `28: 0`, `286: 0xe000003b` — o mesmo valor que o `013c` manda em `SERVICE_STATUS.dwServiceSpecificExitCode` e grava em `Services\vgc\LastExitCode`. O `3b` que já estava no registry é o de execuções anteriores.
- **Ligação com o que já sabemos do LWK**: o `vgc` só ficou `STATE 4 RUNNING` (`idle1`, `recheck-health2`) quando o `E1368` estava com bit 24 limpo (`LWK_TEST_CLEAR_E1368_MASK=0x01002400`; `0x22C00C` termina `…3D C0 D0 41`) e no log do vgc `58: 0` (com bit 24: `58: 2400`/`128: 0x2400`). No `strict-025302` o `vgc` morre **antes de qualquer `0x22C00C`/device** — então o sinal que falta é anterior: conteúdo/idade de `vgkbootstatus.dat` (ou `vgk0001.dat`, ausente no prefixo) ou uma condição de SCM.
Próximo teste concreto (barato): pre-seed/ajuste `vgkbootstatus.dat` com `pvpv` + timestamp atual (o `LWK_BOOTSTATUS_HEX` existe para isso) e `vgk0001.dat` (`zeros:0x20018`), e ver se o `013c` passa a reportar RUNNING (em vez de STOPPED/0x3b); em paralelo ler o que o `vgk` real escreve no `vgkbootstatus.dat` (buffer do `ZwWriteFile` já capturado no log do `vgk` no LWK) para saber o formato exato."

`OBSERVAÇÃO` — evidenciado nos logs antigos `lwk-tools/out/v119_vgc_debugfile.log` (Wine `+file`, 2026-12-21): o `vgc` (`0154`, ServiceMain) faz, nesta ordem, **`C:\windows\vgkbootstatus.dat` `NtCreateFile(access=c0100080, disp=1(OPEN_EXISTING), options=0x60)` → `NtReadFile 1 byte` → `NtSetInformationFile(class 0x0e = FilePositionInformation, len 8)` → `NtWriteFile 1 byte` → `NtCreateFile(L"\\??\\vgk", access=c0000000, options=0x40)` → `get_nt_and_unix_names → ret c00000cb`** → depois `NtDeviceIoControlFile(handle=0x94, 0x22c028/0x22c00c/0x22c034)` (o handle `0x94` é o do bootstatus? — `0x94` é o handle retornado pelo `CreateFileW` do bootstatus, na L10876 "CreateFileW returning 0000000000000094"); depois SCM `OpenServiceW("vgk", 5)` + `QueryServiceConfigW` (vgk.sys/Base/LocalSystem/vgk), `OpenServiceW("vgk", 0x24)` + `ControlService(vgk, 1=STOP)`, `SetServiceStatus(vgc, 0x10, 1 STOPPED, 0x105, 1, 0x80, 0, 0)` — `win32Exit=1, specific=0x80` (esse run tinha `E1368` bit 24 → 128).  Ou seja, no run preditor o `vgc` **tentou sim** abrir `\\??\\vgk` (e obteve `c00000cb`), mas o `strict-025302` (Unicorn) **não** mostra esse `NtCreateFile` — o `vgc` parou antes no caminho Unicorn (`QueryServiceConfigW` ok → `list_processes` → `create_mapping` → `SetServiceStatus` STOPPED/3b).  A hipótese do usuário (bootstatus/liveness) permanece como a mais provável para o `3b` (e o `58/2400` ligado ao `E1368`).

`FATO` — **run `boot-032616`** (`/tmp/opencode/goal-tests/runs/boot-032616/`; `RUN_ID=boot-032616`, `WS_FLAGS=-f -p3600 -d1`, `BOOT_HEX=`, `LWK_BOOTSTATUS_HEX=` vazio, `RKTRACE=`): antes do run o prefixo teve `vgkbootstatus.dat` trocado de `01 76 70 76` para **`70 76 70 76 00 00 00 00` (`pvpv` + 4 zeros)** (backup em `/tmp/opencode/vgkbootstatus.bak`).  O snapshot foi estrito (`SNAPDUMP done pid=3410347 maps=649 saved=547 threads=2 dumped=517898240 rip=564807775 strict=1`), `trace rc=0`, `RESULT StopReason.TIMEOUT {'timeout_seconds': 'wall_watchdog'} sys 643969 elapsed 200.1 rktrace None model_pages 48`.  O `ws_stderr` do run é a fonte para ver se o `013c` mudou de STOPPED/3b para RUNNING (verificar `SetServiceStatus`/`LastExitCode`/`set_key_value` no log).  O trace no Unicorn ficou em `futex_wait` (639068 futex em 643969 sys; `last RIP libc.so.6 0x98a09`), ou seja depois do kill da thread do vgc o main fica em futex — **sem RKTRACE** (`rktrace None`).  Correções de script: `snap_and_trace.sh` (repo e `/tmp/opencode`) passou a validar o RKTRACE com `/root/workplace/lwk-runtime/lwk-tools/rktrace.py` (o `$HERE/../../rktrace.py` era caminho inexistente em `/tmp/opencode`) e exporta `LWK_BOOTSTATUS_HEX="${BOOT_HEX:-${LWK_BOOTSTATUS_HEX:-}}"`; wrapper `/tmp/opencode/fast/run_boot.sh`.

`FATO` — formato do `vgkbootstatus.dat` real: o `vgk` real escreve nele (`lwk-tools/out/v119_vgk_lwk_path_20261222.log` L12–17): `IoCreateFileEx vgkbootstatus.dat disp=3 access=0xC0100080` → `ZwWriteFile offset=0 len=1 data=\x00` (o `FS_WRITE_DUMP` do LWK mostra só 1 byte `\x00`; o `vgk` real no Windows grava `pvpv`/`01 76 70 76` — confirmar o 1º byte `0x00` vs `0x01`).  No `v119_vgc_debugfile.log` o vgc lê 1 byte do bootstatus e reescreve 1 byte (read-modify-write de um flag); o `vgk` real faz o mesmo.  Portanto o byte 0 do arquivo é um contador/flag — o pre-seed deve usar `4 bytes 01 76 70 76` (como o prefixo tinha) ou o valor que o `vgk` grava; `pvpv` com 4 zeros NÃO é o formato de boot.

`PRÓXIMO`: 1) ler `ws_stderr.log` do `boot-032616` para ver o efeito do bootstatus no `013c` (STOPPED/3b ainda?); 2) comparar com o path preditor (`v119_vgc_debugfile.log`): o vgc tenta `\\??\\vgk` (c00000cb → retry/erro) então o `c00000cb` (STATUS_BAD_DEVICE_TYPE? — na verdade `c00000cb` = STATUS_...?) é tolerado e o fluxo segue para `0x22c028/0x22c00c/0x22c034`; no Unicorn não aparece absoullutamente nada do `0x22c0xx` → o ponto de parada do Unicorn é antes de `NtCreateFile(\\??\\vgk)` — em `QueryServiceConfigW`/`list_processes`/`create_mapping` — e o `3b` é decidido nesse ponto.  Ver o `ws_stderr` do boot-032616 para `create_mapping`/`SetServiceStatus`.

`FATO` — resultado do `boot-032616` (`ws_stderr.log`): com `vgkbootstatus.dat` = `70 76 70 76 00 00 00 00`, o fluxo `0150` (ServiceMain do vgc no run) fez **exatamente o mesmo caminho** do `strict-025302`: `svcctl` op 15/16/17 (`QueryServiceConfigW "vgk"` ok) → op 0 ×2 → `list_processes` → `create_mapping(0xfaf)/map_view/unmap_view` → op **7** `SetServiceStatus(vgc, type 0x10, state 1 STOPPED, controls 0x105, win32ExitCode 1, specific 0x3b)` (L60859, `… bb f3 f0 d7 … 10 00 00 00 01 00 00 00 05 01 00 00 01 00 00 00 3b 00 00 00 …`) → `open_key Services\vgc` → `set_key_value LastExitCode=3b` (L60898) → `terminate_process(0000, exit_code=1)` (L60902) → 013c/0140/014c `*killed* exit_code=1`.  Ou seja: **o conteúdo `pvpv` do bootstatus não mudou o 3b** — o `0150` só faz `create_file` do bootstatus (L60336, `create=1`, e `set_file_info` L60363), não o `ReadFile`/`WriteFile` de 1 byte que o `vgc` preditor (`v119_vgc_debugfile.log`) fazia, e a decisão STOPPED/3b aconteceu depois de `create_mapping(0xfaf)` (L60720/60743), sem tocar `\??\vgk` nem `0x22c0xx`.  Antes do vgc subir (`0150`), o `0128` (processo `012c` do run? — `0124` já existia) terminou com `terminate_process(0)`/`*process killed*`, e o `013c` (outro processo) `*killed* exit_code=1` em L60901.

### Atualização 2026-12-28 (116) — **boot start** (`vgc` `Start=2` SERVICE_AUTO_START, sem `sc start vgc`): run `boot-034328` — `LastExitCode` some, mas o `vgc` ainda morre em op7 STOPPED/`0x3b`; **divergência do replay Unicorn: leitura pendente do op15 (OpenSCManagerW) não é relida — fluxo chama `flush`+`close_handle` em vez de `read`**

`FATO` — mudança de abordagem pedida pelo usuário (vgk/vgc via **boot** em vez de `wine sc start vgc`): no prefixo descartável (`/tmp/opencode/e2e-unicorn-run1/game/prefix/system.reg`; backup `/tmp/opencode/system.reg.before-bootautostart`) `[System\ControlSet001\Services\vgc]` passou de `"Start"=dword:00000003` (+ `"LastExitCode"=dword:0000003b`) para **`"Start"=dword:00000002`** (SERVICE_AUTO_START) e `LastExitCode` removido; `[vgk]` continua `Start=1`. `snap_and_trace.sh` (e cópia estagiada `/tmp/opencode/snap_and_trace.sh`) ganhou `LWK_SERVICE_START=auto`: não roda `sc start vgc`; o `LD_PRELOAD=waitsnap_vgc.so` na `wine cmd /c ver` para o `vgc.exe` no primeiro mapeamento (como antes). Wrapper `/tmp/opencode/fast/run_boot.sh` exporta `LWK_SERVICE_START=auto`.

`FATO` — **run `boot-034328`** (`/tmp/opencode/goal-tests/runs/boot-034328/`; `RUN_ID=boot-034328`, `WS_FLAGS=-f -p3600 -d1`): snapshot estrito (`SNAPDUMP done pid=3435734 maps=649 saved=547 threads=2 dumped=517898240 rip=564807775 strict=1`), `trace_fwd.py` rodou 0x1235/0x1236 (`tid=0x1235`=main `vgc` 00a0, `tid=0x1236`=ServiceMain 00b0) até `TerminateProcess`, depois ficou em futex do `tid=0x1234` até eu matar (trace parcial ~3100 THR_SYS / `ws_stderr` 49 mil linhas). Como o `vgc.exe` auto-inicia antes do `plugplay`/3º `winedevice`, a ordem do boot mudou: `003c` (services.exe) criou `vgc.exe` em L14065/L14074 (pid 009c, tid 00a0) **antes** do 3º `winedevice` (00b4/L33276, que carrega `vgk.sys`/`lwkdev` em `\Device\vgk_PLNOHACK` L12081/L12083); `vgk` já estava RUNNING (2º `winedevice` 0078 carregou `vgk.sys` antes).

`FATO` — fluxo do ServiceMain (`00b0`, `desc=L"wine_sechost_service"`, L28555–49061):
1. `get_token_sid` → `open_key Services\vgc` → `get_key_value LastExitCode` = **OBJECT_NAME_NOT_FOUND** (antes era 0x3b) → `set_process_info(priority=6)` → svcctl bind (op 4, 72 B L28585) → reply 28 B;
2. `Global\vgc_mutex` (ok) → `create_file C:\windows\vgkbootstatus.dat` (handle 008c, `get_handle_fd -> *fd* 008c -> 21`, **close sem read/write de 00b0**: o R/W vai pelo fd 21) → svcctl **op15** (36 B, L48806: `OpenSCManagerW`) → reply 48 B entregue pelo `0050` (L48836) → **`00b0: read() = PENDING` (L48816) não é relido**: `select(handles={0068})` signaled (L48829) → **`flush(0064)`** (L48841) → `close_handle(0064)` (L48845) — **sem `read` da resposta do op15**;
3. reabre `\??\pipe\svcctl` (L48917, handle 0064), **op0** (L48973, 72 B `05 00 0b 03 … d016d016…` = RPC bind/contexto) → reply 68 B → **op7** (L49012, 72 B) `SERVICE_STATUS {type=0x10, state=1 STOPPED, controls=0x105, win32Exit=1, specific=0x3b}` → reply 32 B → `open_key Services\vgc` → `set_key_value LastExitCode=3b` (L49049) → `terminate_process(0000, 1)`.
4. **Nunca houve** `op16` (`OpenServiceW("vgk")`), `op17` (`QueryServiceConfigW`), `\??\vgk`, nem `0x22c0xx`.

`FATO` — comparação com `strict-025302` (sc start): lá, depois do op15 o cliente (`013c`, handle 0068) `read` **já tinha a resposta** (`read() = BUFFER_OVERFLOW {data={05,00,02,03…}}`), relia até `data={00,00,00,00, 01,d7,00,40…}` (o handle GUID do SCManager) e seguia para **op16** `OpenServiceW(hSCManager, "vgk", 4)` → **op17** `QueryServiceConfigW` ×2 → op0 ×2 → op7 STOPPED/0x3b. No `boot-034328`, a primeira `read(0064)` de 00b0 devolveu **PENDING** (a resposta do op15 chegou depois, via o write do `0050` em 48836); o `select` avisou que o evento 0068 sinalizou, mas o cliente chamou `flush` + `close_handle` em vez de `read`. `HIPÓTESE` (forte): no caminho de `read` pendente o `rpcrt4`/`sechost` do `vgc` em Unicorn recebe o `select` sinalizado mas lê o **IOSB/status errado** (ou o `NtReadFile` pendente nunca completou o IOSB em `0082d598`), conclui que a chamada RPC falhou e fecha a conexão; por isso op16/op17 não acontecem e o `vgc` decide `STOPPED/0x3b`. É o **primeiro ponto concreto de divergência**: `read() = PENDING` no svcctl (L48815–48816) seguido de `flush`+`close` (L48841–48845).

`FATO` — taxa do trace: `TIMING sys` 250 syscalls/0.1 s e `ws_stderr` 21 MB (o `VGC_THREAD_TRACE=1` loga cada syscall; o limitador foi o `WALL_WATCHDOG`/kill meu, não o trace). Pode-se rodar sem `VGC_THREAD_TRACE` para acelerar.

`PRÓXIMO`: 1) no Unicorn, ver o que o `read` pendente do svcctl retorna (IOSB em `0082d598`/evento 0068) vs o real — corrigir o modelo de leitura assíncrona de pipe no `vgc_trace.py` (em `read()=PENDING` o IOSB deve ser escrito na chegada do dado + evento; com `status=0` e `size`); 2) no `strict-025302` o mesmo op15 foi lido sincronamente (timing), então rodar `boot` + `VGC_THREAD_TRACE=0`/comparar `strict` reload para reproduzir o PENDING; 3) refazer `boot` com a correção e procurar `op16/op17`/`\??\vgk`/`0x22c0xx`/141/91/181/HB; 4) verificar se o boot auto-start (vgc antes do 3º winedevice) importa além do `LastExitCode`.

### Atualização 2026-12-28 (117) — decodificação exata dos requests wineserver do `boot-034328` (`UFDP_WRITEV`): ainda NÃO há `0x8a` (read) nos pipes do fio — o `read` do op15 veio pelo pipe `_ws_fwd`? + IOSB pendente (hipótese do `iosb=0082d598` em página `---p`)

`FATO` — mapa dos request IDs do wineserver vistos no trace `boot-034328` (bytes de payload do `UFDP_WRITEV fd=105 real=17`):
- `0x8b` = **write** (async): payload 8 B header (reply) + `handle`, `flags`, `async{handle,event,iosb,user,apc,apc_context}`. Ex.: L2362 (op15 OpenSCManagerW 36 B) `8b 000000 24 000000 | … | 64 000000 68 000000 30bbc60001000000 c00b000400200000` → handle 0x64, event 0x68, iosb `0x100c6bb30`, user `0x200004000bc0`; L2980/L3020 = op0 bind e op7 STOPPED (72 B, iosb `0x100c6d240`/`0x100c6d3a0`).
- `0x2d` = **open_file_object** (L2954: `c0100080` access, `40000000` attributes, async `0x100c6e??30`, user `0x200004000e30` → reabertura do `\??\pipe\svcctl` em ws L48917).
- `0x34` = `get_handle_fd`? (L2965, 8 B: handle 0x64 — na ordem do ws_stderr é o `get_handle_fd(handle=0064)` depois do open).
- `0x41` = create_mapping (L2610/L2880: size `0x0faf`).
- `0x1d` = select; `0x1e` = create_event; `0x59` = open_key; `0x5d` = set_key_value; `0x5e` = get_key_value; `0x15` = close_handle.
- **`0x8a` = read (async)** — visto apenas no pipe principal `_ws_fwd` fd 5 (`WREQ fd=5 req=0x8a n=64 ret=64` L1874–1916, 6×), **não** nos `UFDP_WRITEV` do fd 105. O `read(0064)` pendente do 00b0 (ws L48815, `iosb=0082d598 event=0068 user=0x200004000bc0`) foi enviado pelo **write (syscall nr=1) em fd 105** (L2371 `nr=1 a1=0x69 a2=0x100a6f940 a3=0x40`, 64 B) — o caminho `_linux_write` em `_ufdp` real não loga o payload (só o writev loga `UFDP_WRITEV`), então o `0x8a` não aparece no log; o handler do IOSB pendente precisa ser lido no payload desse write.

`FATO` — o IOSB do read pendente está em `0x0082d598`; no snapshot `boot-034328`, a faixa `0x810000–0x840000` está `---p` (`not_captured: not_readable`) → o iosb fica numa página que o `vgc` precisa tornar gravável (VirtualProtect/NtProtectVirtualMemory — o `_nt_syscall` do motor já modela `0x50 NtProtectVirtualMemory`). `OBSERVAÇÃO` — `ptrace_scope=0` no host (permite `/proc/<pid>/mem` do vgc.exe parado), então **espelhar o IOSB do processo real → memória Unicorn é viável** (ler `/proc/<ws_real_pid>/mem` no ponteiro do iosb a cada wake/select e escrever no `uc.mem_write`).

`HIPÓTESE` (forte, a testar) — o `vgc` (rpcrt4/sechost) faz `NtReadFile` com OVERLAPPED → o wineserver real responde PENDING e depois completa **escrevendo o IOSB (`status=0`, `information=N`) diretamente na memória do processo real parado** (não na memória Unicorn). O `select`/evento acorda (via pipe de wait forwarding), mas o `vgc` lê o IOSB **velho** em `0x82d598` (PENDING/0) → conclui erro → `flush`+`close_handle` → perde o caminho `op16 OpenServiceW("vgk")`/`op17 QueryServiceConfigW` → cai no `SetServiceStatus(STOPPED, specific 0x3b)`. Como `write` também usa iOSB (`0x100c6bb30` etc.), o mesmo valeria para escritas pendentes.

`PRÓXIMO`: 1) logar o payload de `_linux_write` em `_ufdp` real (request `0x8a` + iosb) e capturar `iosb_ptr` de todo `0x8a`/`0x8b`; 2) no wake (select 0x1d / read do wait pipe) copiar `/proc/<ws_real_pid>/mem` @ iosb → `uc.mem_write`; 3) rodar `boot` de novo e ver se op16/op17 aparecem e o `vgc` segue para `\??\vgk`/`0x22c0xx`.

`FATO` — código (2026-12-28): `lwk-tools/unicorn_vgc/vgc_trace.py` ganhou `_note_async_iosb` (lê o `iosb` em offset 24 dos requests async `0x8a` read/`0x8b` write/`0x2d` open_file_object escritos nos pipes `_ufdp` reais), `_mirror_iosb` (copia 16 B de `/proc/<ws_real_pid>/mem` @ iosb → `uc.mem_write`, só quando muda; `IOSB_MIRROR` logged) chamado no início de `_linux_read`/`_linux_write` e log `UFDP_WRITE` no caminho write `_ufdp`. Objetivo: verificar se o IOSB pendente do op15 vira `status=0, info=48` no convidado e se o fluxo passa a op16/op17.

### Atualização 2026-12-28 (118) — **boot start destravado**: snapshot no `create_file vgkbootstatus.dat` (LD_PRELOAD `WAITSNAP_MODE=boot`), `STOP_THREAD` (fio que fez `raise(SIGSTOP)`), fix `ERESTART` (-512) de syscall interrompida e `uname` (63): o `vgc` no Unicorn agora faz o **RPC svcctl completo** (op15/16/17/17/0/0 — OpenSCManagerW, OpenServiceW("vgk"), QueryServiceConfigW ×2, CloseServiceHandle ×2) e vai a `list_processes`×2 + `create_mapping(0xfaf)`×2 → op7 `STOPPED/0x3b` (igual ao `strict-025302`)

`FATO` — `boot mode` do waiter: `ws_wait_vgc.c` ganhou interposers `write/writev/send/sendmsg` (dlsym RTLD_NEXT) que escaneiam o request wineserver por `vgkbootstatus` (ASCII/UTF-16LE) e fazem `raise(SIGSTOP)` logo após o write, só no processo `vgc.exe` (checa `/proc/self/cmdline`). `snap_and_trace.sh`: `WAITSNAP_MODE=boot` desliga o watcher de `/proc/self/maps`; `GDB_SIGSTOP="stop print nopass"` para o gdb parar no SIGSTOP (não há mais SIGTRAP posterior) e dumpar ali; recompila `waitsnap_vgc.so` do fonte a cada run.

`FATO` — o dump no SIGSTOP tem 4 threads (ex. `boot-041105`: 0098 main, 009c, 00a4, 00a8 ServiceMain); o fio que fez `raise(SIGSTOP)` é o ServiceMain (`00a8`), com RIP logo após `mov eax,234 (tgkill); syscall` (`b8 ea 00 00 00 0f 05`, rax=0). O gdb pode selecionar outro fio (SIGSTOP é do processo) → `trace_fwd.py` agora identifica o raiser por esse padrão (`STOP_THREAD raiser=...`) e usa `snap_obj.regs = regs do raiser` como contexto inicial. Os outros 3 fios ficam parados em `read()` com RAX=-512/-516 (ERESTARTSYS/ERESTART_RESTARTBLOCK) — `vgc_trace.py` `_setup_registers` agora rebobina RIP-2 (`0f 05`) e restaura RAX=nr (`31 c0` → read=0, ou `b8 imm32`) (`ERESTART_FIX`). Sem isso o wine morria com `wine client error: wakeup read: Unknown error 512`.

`FATO` — syscall 63 (`uname`) achada no caminho (0x5702db6ca, região anônima r-xp) não era modelada → `UNSUPPORTED_EXTERNAL_OPERATION`; handler adicionado em `vgc_trace.py` (struct utsname 6×65 B: "Linux"/"localhost"/"6.8.0-lwk"/"#1 LWK"/"x86_64"/(none)).

`FATO` — **run `boot-041105`** (`/tmp/opencode/goal-tests/runs/boot-041105/`; snapshot strict pid 3568247; `STOP_THREAD raiser=3568247 rip=0x75a2b3c9e8fc (selected rip=0x75a2b3cec8df)`): trace 629 syscalls/24.4 s, `RESULT StopReason.DONE {'op': 'exit', 'nr': 231}`. Fluxo do `00a8` no `ws_stderr` (L47711–48106): bootstatus create (pré-snapshot) → `get_handle_fd` (fd 1281) → close → **op15** (L47711, 36 B) → replies 30/24 B `05 00 02 03` → **op16** (L47754, 68 B, `OpenServiceW("vgk", 4)`) → reply 240 B → **op17** (L47797, 48 B) → 240 B → **op17** (L47840, 48 B, `ba 00 00 00`) → 240 B → **op0** ×2 (L47883/L47926, 44 B `dt_close` GUID `d56a7464…`/`60c56e67…`) → 48 B → `list_processes`×2 (L47969) → `create_mapping(0xfaf)` (L47973) → `list_processes`×2 (L47992) → `create_mapping(0xfaf)` (L47996) → **op7** (L48045?, 72 B) `{type 0x10, state 1 STOPPED, controls 0x105, win32Exit 1, specific 0x3b}` → `event_op(0070,1)` → `set_key_value LastExitCode=3b` → `terminate_process(0000,1)`. Nenhum `\??\vgk`/`0x22c0xx`/`op16→0x24`/`ControlService(STOP)`.

`OBSERVAÇÃO` — o fluxo agora é **idêntico ao `strict-025302`** (sc start): o vgc lê `LastExitCode=0x3b` (de novo presente — desta vez veio do boot anterior; o prefixo não foi limpo), faz o RPC, `list_processes`×2 + `create_mapping(0xfaf)`×2 e reporta STOPPED/0x3b. A diferença vs. o preditor (`v119_vgc_debugfile.log`, lab vck-debug1) é que lá o vgc, depois do R/W de `vgkbootstatus.dat`, tenta `NtCreateFile("\??\vgk")` (recebe `c00000cb`) e faz `0x22c028/0x22c00c/0x22c034`; aqui ele pula direto para o svcctl. `HIPÓTESE`: o byte lido de `vgkbootstatus.dat` (hoje `01 76 70 76`; o `vgk` do LWK escreve `\x00` em offset 0 — `v119_vgk_lwk_capture_20261222.log`) é o flag que decide o ramo (`01` → "não bootou" → checa serviço no SCM → não RUNNING → STOPPED/0x3b; `00` → tenta `\??\vgk` → 0x22c0xx → RUNNING). Falta logar o R/W no fd 1281 (`UFDP_READ`) para confirmar.

`PRÓXIMO`: 1) logar `UFDP_READ` (fd `_ufdp` real) para ver o read/write do bootstatus (1 B) no fd 1281; 2) testar `BOOT_HEX=00767076`/`0076707600000000` (byte0=0x00) no `run_boot.sh` (o `LWK_BOOTSTATUS_HEX` do `snap_and_trace.sh` já grava antes do run) e ver se o vgc segue para `\??\vgk`/`0x22c0xx`; 3) limpar `Services\vgc\LastExitCode` antes do run (prefixo tem 0x3b do boot anterior) — e `Services\vgk` `Start=1`.

### Atualização 2026-12-28 (119) — `post-gdb state=T` (gdb detach retomava o vgc real!), log `UFDP_READ`: bootstatus lido = `01`/`00`; **com byte0=00 o fluxo é o mesmo** (op15/16/17/17/0/0 → list_processes×2+mapping×2 → op7 STOPPED/0x3b); quem regrava `01 76 70 76` no arquivo durante o run ainda não foi identificado

`FATO` — `snap_and_trace.sh`: após o `gdb ... -p`, o inferior é **retomado** pelo detach (`PTRACE_DETACH` continua o processo) — o vgc real rodava em paralelo ao Unicorn (as threads reais podiam continuar o fluxo, ex.: o R/W de `vgkbootstatus.dat` que grava `01`). Fix: `kill -STOP "$VGCPID"` logo após o gdb (com `post-gdb state=$3 do /proc/<pid>/stat` no `summary.txt`; observado `post-gdb state=T` em `boot-041756`).

`FATO` — `vgc_trace.py`: `UFDP_READ` (log do read em fd `_ufdp` real com `VGC_THREAD_TRACE`) nos dois caminhos (`fd in _ufdp ...` e o fallback). Run `boot-041603`: `UFDP_READ fd=1281 real=3 n=1 data=01` (a thread emulada do ServiceMain lê 1 byte de `vgkbootstatus.dat` logo após `get_handle_fd` via `RECVMSG_REAL` — o fd 1281 é o fd convidado do arquivo). Run `boot-041756` (com o arquivo escrito para `00 76 70 76` antes e o vgc real parado pós-gdb): `UFDP_READ fd=1281 real=3 n=1 data=00` — **o byte lido mudou de fato**.

`FATO` — **o fluxo NÃO mudou com byte0=00** (`boot-041756`): `00a8` (ServiceMain) op15 (L47662) → op16 `OpenServiceW("vgk", 4)` (L47705) → op17 ×2 (L47753/L47796) → op0 ×2 (L47839/L47882) → `list_processes`×2 + `create_mapping(0xfaf)`×2 → **op7** (L47971) `{state 1 STOPPED, controls 0x105, win32Exit 1, specific 0x3b}` → `terminate_process`. Nenhum `\??\vgk`/`0x22c0xx`. `RESULT StopReason.DONE {'op': 'exit', 'nr': 231} sys 640 elapsed 24.9`. (A leitura de `vgkbootstatus.dat` pela thread emulada **termina em `close_handle`/`CLOSE_EV fd=1281` sem write** — o vgc só lê.)

`OBSERVAÇÃO` — o arquivo `vgkbootstatus.dat` do prefixo voltou a `01 76 70 76` durante o run (`mtime 04:18:19`, trace 04:18:00–04:18:43) mesmo com o vgc real parado (`state T`): algum outro processo (winedevice/lwkdev `\Device\vgk_PLNOHACK`?, wineboot, ou o host `lwk-runtime`) regrava o byte 0 = 01. Não identificado (pendente: `inotifywait` no arquivo durante um boot; ver `src/nt/file_stubs.c` escreve `pvpv` = 70 76 70 76; `lwk-tools/out/v119_vgk_lwk_capture…` mostra `ZwWriteFile offset=0 len=1 data=\x00`).

`PRÓXIMO`: 1) `inotifywait -m -e modify` no `vgkbootstatus.dat` durante um `run_boot.sh` para achar o escritor do `01`; 2) diferença real vs. preditor (`v119_vgc_debugfile.log`): lá o vgc tenta `\??\vgk` (c00000cb) e `0x22c0xx` — aqui ele vai ao SCM; comparar o `v119` com o prefixo `vgc-debug1` (serviço `vgk`/`vgp` no registro, E1368, `vgk0001.dat`); 3) com o `kill -STOP` pós-gdb, ver se `ws_stderr` fica sem as requests concorrentes do vgc real (validar `list_processes`/`total_thread_count=45` vs 46). 

### Atualização 2026-12-28 (120) — inotify: o `01` regravado no `vgkbootstatus.dat` é do **próprio trace** (`trace_fwd`/wineserver)? — `UFDP_READ data=00` → depois `MODIFY content=01767076` com `holders=` vazio; o preditor `v119` explica o `\??\vgk` (`cw` = 0x3C ok + `22C000` ok 493 B; `0154` no `\??\vgk` → `c00000cb` e ioctls no handle velho `0x94`)

`FATO` — watcher inotify (`/tmp/opencode/watch_bootstatus.py`, ctypes; `IN_OPEN|IN_MODIFY|IN_CLOSE_WRITE|IN_ATTRIB|IN_CREATE`) durante `boot-041950` (arquivo escrito `00 76 70 76` antes): o trace leu `UFDP_READ fd=1281 real=3 n=1 data=00` (04:20:10), e em `04:20:11` houve `MODIFY content=01767076` → `CLOSE_WRITE content=01767076` com `holders=` (nenhum processo com o arquivo aberto no instante do evento; no mesmo segundo os holders são o `wineserver` fd 175 e o `trace_fwd.py` fd 3 = o `dup` do pidfd_getfd, `pidfd_getfd` do fd do wineserver). O vgc emulado (00ac) **não fez `UFDP_WRITE`** no fd 1281 (só `UFDP_READ` e `close`); o `0x01` aparece no arquivo via um **write do próprio wineserver** (fd 175 = handle do wineserver) ou do `trace_fwd` (fd 3 = dup do mesmo fd) — não foi identificado qual thread/request o fez (o `ws_stderr` não registra o write nesse fd). Hipótese: o `NtWriteFile` do próprio `vgc` (wine `NtWriteFile` com handle de arquivo) passa pelo **wineserver real** (handle 008c do bootstatus, `write` request 0x8b com handle 0x64?/0x8c?) e o servidor escreve no fd 175 — mas o `ws_stderr` de `boot-041950` só mostra `create_file`/`get_handle_fd`/`close_handle` para o bootstatus (sem `write`/`read` no handle 008c). Inconclusivo; anotar.

`OBSERVAÇÃO` — comparando com o preditor `lwk-tools/out/v119_vgc_debugfile.log` (lab `vgc-debug1`, 2026-12-21, o mesmo `vgc` 1.19.4-11):
- `0128` (vgc da `sc start vgk`?): `CreateFileW \\.\vgk` → `NtCreateFile name=L"\\??\\vgk"` → `get_nt_and_unix_names -> ret c00000cb` **mas** `CreateFileW returning 0x3C` → `DeviceIoControl(0x3C, 0x22c000, in 9, out 493) → ok=1 err=0 bytes=493` (output `8A E4 66 C2 EF FD 01 9F 3D C0 D0 41 …`) — ou seja, **mesmo com c00000cb a CreateFileW devolveu handle e o `22C000` funcionou** (o `\DosDevices\vgk` devia existir via `vgk_proxy`/driver).
- `0154` (ServiceMain): depois do R/W de `vgkbootstatus.dat` (`00 00 00 80 00 00 00 0c` etc.), `NtCreateFile name=L"\\??\\vgk" access=0xc0000000` → `get_nt_and_unix_names -> ret c00000cb`, e **em seguida** `NtDeviceIoControlFile (0x94, 0x22c028/0x22c00c/0x22c034)` — no **handle 0x94**, que é o handle do `vgkbootstatus.dat` do 0154 (o `CreateFileW` do `\\.\vgk` falhou e o 0154 usou o handle velho? ou 0x94 foi reusado).
- Depois: `OpenSCManagerW/OpenServiceW(vgk, 5)/QueryServiceConfigW ×2` → `OpenServiceW(vgk, 0x24)/ControlService(STOP)` → `SetServiceStatus(STOPPED, win32Exit=1, specific=0x3b)`.

`HIPÓTESE` — a diferença chave do nosso trace: o vgc emulado vai do bootstatus **direto para o `svcctl`** (op15…) **sem** nenhum `NtCreateFile("\??\vgk")`. No preditor o `\??\vgk` é tentado logo após o R/W do bootstatus. O que faria o vgc tentar `\??\vgk`? No preditor `0128` o `CreateFileW \\.\vgk` devolveu handle e o `22C000` deu ok — no nosso trace nenhuma thread tenta `\\.\vgk`; `\DosDevices\vgk` → `\Device\vgk_PLNOHACK` existe no ws_stderr (winedevice 0078 criou em L11986). Falta ver **se o vgc chama `NtCreateFile("\??\vgk")` e a resposta** — no `ws_stderr` do `boot-041950` não há `name=L"\??\vgk"` nenhum; então o vgc **não chegou** a tentar (diferente do preditor). Possíveis causas: a ordem/estado do serviço `vgk` no SCM (nosso: `Start=1`+`RUNNING` no boot; preditor `sc start vgk` com driver real), a `0x22C000` `ok=1` do `0128`, ou `E1368`/`vgk0001.dat`.

`PRÓXIMO`: 1) inspecionar o **código do vgc** (REA/Ghidra) para achar a condição que decide `NtCreateFile("\??\vgk")` depois do R/W de `vgkbootstatus.dat` (o que lê o byte `01`/`00` e o que decide o ramo `\??\vgk` vs `svcctl`); 2) no Unicorn, ver no trace em que ponto exato (RIP/RVA do vgc) o ramo foi tomado (o trace da `boot-041950` tem `THR_SYS` só p/ tid ≠ 0x1234 — habilitar `Challenge`), e aí forçar só a entrada (sem mexer no resultado) p/ observar `\??\vgk` e `0x22c0xx`; 3) com `\??\vgk` resolvendo via `\DosDevices\vgk → \Device\vgk_PLNOHACK` (lwkdev.so → host `goal-vgk.sock`), ver se o `0x22C000` retorna ok e o `vgc` segue ao `141/91/181/HB`; 4) rodar com `RKTRACE=` e validar com `lwk-tools/rktrace.py`.

### Atualização 2026-12-28 (121) — ring de 921 blocos no `close_handle(0x8c)` (pós-R/W do bootstatus): o vgc emulado **não** chama `NtCreateFile("\??\vgk")` nem `DeviceIoControl`; o `v119` chama as 3 IOCTLs no **handle `0x94` = o próprio arquivo `vgkbootstatus.dat`** — e o emulado **fecha o `0x8c` (o mesmo handle)** antes de qualquer ioctl

`FATO` — run `boot-043648` (`LWK_UNICORN_RING=1 VGC_RING_SIZE=60000 VGC_RING_N=30000 VGC_RING_DUMP_REQ=0x15`; `/tmp/opencode/goal-tests/runs/boot-043648/`): `RING_AT_REQ req=0x15 blocks=921 sys=16` (dump das 921 últimas ocorrências de bloco antes do `close_handle` do handle do bootstatus; `UFDP_READ fd=1281 real=3 n=1 data=01` na L26). Distribuição dos 921 rips por região: **709 DLL** (`libc`/`ntdll.so`/`kernelbase`/`kernel32`/`ntdll.dll`/`waitsnap`), **113 stubs** em `0x56e6c2000–0x5702ec000` (trampolins `movzx eax, word [rip-X]; syscall; ret` — tabela de números de syscall em `0x56e6a6778`), **99 blocos VGC** em `0x564e06000–0x56e32a000` (PE `r-xp`, name vazio). Os últimos blocos VGC antes do `0x15`: `0x568fff9fd → 0x568fffa0a → 0x568fffa40 (0xd6) → 0x568fffb16 → … → 0x568fffbcf (0xd1) → 0x5702dc110 (thunk: `lea r10,[rip+..]; push rcx; … call r11`) → 0x5702e7140 → 0x5702e7160 (`ret`) → 0x5702dc138 (pop rcx; `jmp rax`) → kernel32.dll+0xcf2c → kernelbase → ntdll → ntdll.so → libc (ksyscall de `close`)`. Ou seja, o caminho de saída do R/W do bootstatus no **PE do vgc** é: `…fff9fd..fffbc6` (lógica) → trampolim `5702dc110` → **kernel32** (não há nenhum `call`/`syscall` para `DeviceIoControl` nem `NtCreateFile` entre o fim do R/W e o `close_handle`). `module_of()` continua devolvendo `None` para os endereços do PE/stub (name vazio no índice) → os blocos saem como `0x56…` cru.

`FATO` — run `boot-044010` (`WS_DUMP_REQ=1`, `vgc_trace.py` ganhou `_req_summary`/`WSREQ_AT id=… len=… hdr=…`): os requests reais do wineserver antes do `0x15` estão listados com o header (ex. `WSREQ_AT id=0x15 len=64 hdr=15000000…8c000000…` = `close_handle(0x8c)`; L28). A sequência pós-read do bootstatus: `UFDP_READ data=01` → `WSREQ 0x15` (close handle `0x8c`) → `CLOSE_EV fd=1281` → `FSYNC_EV` (stub `0x5702db6ea`, nr=75) → `WREQ 0x8b` (op15 svcctl, write 36 B). **Nenhum** `WREQ` de `NtDeviceIoControlFile`/`fsctl` nem `NtCreateFile("\??\vgk")` — e no `ws_stderr.log` do run não há nenhuma linha `name=L"\\??\\vgk"` nem `ioctl` do processo `00ac` (grep `\\??\\vgk`=0, `22c0`=0).

`FATO` — run `boot-044125` com `vgkbootstatus.dat` escrito para `00 76 70 76` antes (inotify: `UFDP_READ data=00` → no mesmo segundo `MODIFY content=01767076`/`CLOSE_WRITE`, ou seja o `01` é gravado pelo próprio caminho da row 0x8c/0x8b do trace, confirmando §120): os 3 `WSREQ 0x8b` do bootstatus são: `[0x0] lseek(0)` → `write(fd 1281, 1 B)` → `close(0x8c)` — **o write é o RMW** que grava `01` de volta. O `WS_DUMP_REQ=1` no mesmo run: `WSREQ_AT id=0x8b len=100 …` (o `write(0x64, …)` do buffer do bootstatus) logo após o `UFDP_READ`. O byte 0 **não** muda a decisão: com `00` (e com o arquivo restaurado a `01`) o fluxo é o mesmo `0x15 → 0x8b → 0x1d → 0x8a…` (op15 svcctl) sem `\??\vgk`.

`OBSERVAÇÃO` (comparação que fecha a lacuna): no `lwk-tools/out/v119_vgc_debugfile.log` (mesmo `vgc` 1.19.4-11, 2026-12-21) o `0154` (ServiceMain) depois de `WriteFile(0x94, 1 B)`:
- L10888: `NtCreateFile name=L"\\??\\vgk" access=0xc0000000` → `get_nt_and_unix_names L"\\??\\vgk" -> ret c00000cb` (não existe; o handle NÃO é usado);
- L10927/L10929/L10936: `NtDeviceIoControlFile (0x94, …, 0x0022c028, …)` → `(0x94, …, 0x0022c00c, …)` → `(0x94, …, 0x0022c034, …)` — **o handle `0x94` é o MESMO handle devolvido por `CreateFileW(vgkbootstatus.dat)`** (L10875 `CreateFileW returning 0000000000000094`; L10878/10882 `NtReadFile`/`NtWriteFile(0x94, …)`), e continua aberto (nenhum `CloseHandle(0x94)` no log);
- Depois (L10938+): `OpenSCManagerW(1)` → `OpenServiceW("vgk", 5)` → `QueryServiceConfigW ×2` → `OpenServiceW("vgk", 0x24)` → `ControlService(STOP)` → `SetServiceStatus(STOPPED, 0x105, 1, 0x80=STOPPED_ACCEPTS_SHUTDOWN?)` → `terminate`.
- Ou seja: no `v119` as "IOCTLs 0x22C0xx" **não usam um device handle** (o `\??\vgk` falhou); são `NtDeviceIoControlFile` no handle do **arquivo** `vgkbootstatus.dat`. E o `0128` do `v119` (outro processo) usou `CreateFileW(\\.\vgk)` → handle `0x3C` → `DeviceIoControl 0x22C000 ok=1 bytes=493` (o `lwkdev_client` de teste, não o vgc).

`HIPÓTESE` (única que fecha todos os fatos) — o vgc, após o R/W de `vgkbootstatus.dat`, faz `NtDeviceIoControlFile(handle_bootstatus, 0x22C028/0x22C00C/0x22C034)`: 
- **nosso emulado**: entre o R/W (0x8b) e o `close_handle(0x8c)` o vgc do PE **não emite nenhum syscall** (`boot-043648`: 99 blocos VGC + 113 stubs terminando em `kernel32+0xcf2c`); o próximo request wineserver é o `0x15` (close) → o código do vgc, no Unicorn, **desviou para o caminho SCM antes de tentar o ioctl**; no código do vgc o ramo que testa o retorno do `DeviceIoControl` (ou o `CreateFileW \\.\vgk`?) deve ter recebido um valor diferente do real. Candidatos observáveis no PE (blocos `0x568fffa40`/`0x568fffbcf` são lógica virtualizada `imul r14/test r12b/cmovne` — `.grfn1`): o **retorno do `DeviceIoControl`** ao chamar o ioctl com handle do arquivo (no Wine real `NtDeviceIoControlFile` num arquivo devolve `STATUS_INVALID_DEVICE_REQUEST`? — mas o vgc segue mesmo assim), ou o **retorno de `NtCreateFile("\??\vgk")`** (`0xc00000cb` vs o que o engine devolve para um syscall NT que não é tratado: `_nt_syscall` faz `self._advance(uc, address, 0, …)` → **STATUS_SUCCESS (0)** para **todo** `Nt*` não modelado! Um `0` no lugar de `0xc00000cb` faria o vgc seguir o ramo "device existe"→handle inválido→fecha).
- `FATO` de código: `vgc_trace.py::_nt_syscall` termina em `self._advance(uc, address, 0, rax_set=True)` para qualquer número `nr` fora dos casos tratados (`_NT_NTCONTINUE`, `0x18/0x50/0x1E/0x23`, etc.), devolvendo `NT_SUCCESS`. O `NtCreateFile` do Windows (0x55) só é tratado quando `mod` é `ntdll.dll`; no stub Vanguard anônimo o filtro é `nr in (0x06, 0x08, 0x55)` e cai em `_nt_syscall` → retorno `0`.

`PRÓXIMO` (concreto, 1 passo): capturar o retorno real que o `vgc` lê depois de `NtCreateFile("\??\vgk")` no caminho `v119` — em `v119` o retorno é `c00000cb` (inexistente). No Unicorn, o mesmo `NtCreateFile("\??\vgk")` nem aparece no ring (não houve syscall/paso no PE) — o que sugere que a decisão "SCM em vez de `\??\vgk`" ocorre **antes** do ioctl e pode vir de um Nt* não modelado que o engine respondeu `0` (`STATUS_SUCCESS`) em vez de erro. Passo: rodar `boot` com `VGC_TRACE_MAIN=1` e logar cada `nr` do stub (`_nt_syscall` com `print` do `nr`+`rax` quando `nr not in` tratados, ou `NT_TRACE` env) para ver **qual Nt\* de retorno `0`** o vgc consultou entre o `write` do bootstatus e o `close_handle`; comparar com o `v119` (que não tem esse Nt* ou tem status != 0). Em paralelo: extrair do `v119` a sequência exata de `Nt*` do `0154` entre `NtWriteFile(0x94)` e `OpenSCManagerW` (o log `+file` só mostra os de file; precisa do `+relay`/trace dos syscalls NT).

### Atualização 2026-12-28 (122) — **achado**: o vgc **faz** `NtCreateFile("\??\vgk")` via stub direto (syscall NT `0x55`, UTF-16 `\??\vgk` em `rcx/rdx`) e o engine devolvia `0` (STATUS_SUCCESS) em vez de `0xc00000cb`; com `NT_TRACE_ERR=0x55,0x8` (status de erro) o fluxo não muda → o ramo SCM/STOPPED/3b vem depois e não depende só desse status

`FATO` — run `boot-044742` (`NT_TRACE=1 WS_DUMP_REQ=1`, `vgc_trace.py` com `NT_SYS`/`NT_SYS_UNMODELED` em `_nt_syscall`): depois do R/W do bootstatus e do `close_handle(0x8c)` (`WREQ 0x15`, `CLOSE_EV fd=1281`) o stub Vanguard (região anônima `0x56e6c2000–0x5702ec000`, trampolim `0x5702db700`: `mov r10,rcx; movzx eax,word [rip-0x1c34f8e]; syscall`) chama **`NT_SYS nr=0x55` (= `NtCreateFile`) em `rip=0x5702db70a`** com `a1(R10)=0xca3e7b0` (ptr do FileHandle), `a2(RDX)=0xc0000000` (GENERIC_READ|WRITE), `a3(R8)=0xca3e7c0` (OBJECT_ATTRIBUTES). O engine (`_nt_syscall`) **não modela `0x55`** → caía no default `self._advance(uc, address, 0)` → `rax=0` (`STATUS_SUCCESS`) e logava `NT_SYS_UNMODELED nr=0x55 -> rax=0x0`. Também `nr=0x8` (`NtClose`? não: 0x08 = `NtQueryInformationProcess`?) foi visto 6× com `a1=0x60`; na tabela do stub (`0x56e6a6778`) os números lidos foram `63, 8, 85` (0x3f, 0x08, 0x55).
`FATO` — run `boot-044937` (`VGC_RING_DUMP_NT=1 VGC_RING_SIZE=4000`, ring dumpado no `nr=0x55`): os 60 blocos finais antess do `0x5702db700` incluem `0x56a508d3f` (sz 0x147, `rcx=0x5c003f003f005c rdx=0x6b00670076` = UTF-16 **`\??\vgk`**), `0x56a508cd9` (`rcx=0x158`), `0x56a508590`, `0x56a507e45` (`rcx=0 rdx=0x40`), `0x56a507dca` (`rcx=0x670076` = "vg"), `0x564c907c0/0x564c907d4/0x564c90848` (sz 0x14/0x1a/0x17 — chamada nativa), então o stub `0x5702db700` → `syscall` no `0x5702db70a`. Ou seja: **o vgc chama `NtCreateFile("\??\vgk")` de verdade** (o que o `v119` tem em L10888 com `access=0xc0000000`), e o ring de 512/921 blocos anteriores (§121) não o mostrava porque estava curto/prendia no `close`. A região 0x564c9…–0x56a5… fica na faixa anônima do PE (nomes vazios no índice → `0x56…` cru).
`FATO` — consequência no engine: como `NtCreateFile` (0x55) do stub não é modelado, o vgc **recebe `STATUS_SUCCESS` e um FileHandle qualquer** (em `0xca3e7b0`), em vez de `0xc00000cb` (`OBJECT_NAME_INVALID`? `STATUS_NO_SUCH_FILE`?). Em `v119` o retorno real foi `c00000cb` e o vgc seguiu com `NtDeviceIoControlFile` no handle do **arquivo** bootstatus (`0x94`) — o nome `\??\vgk` serve de pista/prova mas o handle efetivo do ioctl é o do bootstatus.
`FATO` — teste causal: `NT_TRACE_ERR=0x55,0x8` (run `boot-044834`): `NT_SYS_UNMODELED nr=0x55 -> rax=0xc0000034`, `nr=0x8 -> rax=0xc0000034` — o trace chega a `RESULT StopReason.DONE {'op':'exit','nr':231}` igual (649 syscalls), sem `\??\vgk` no `ws_stderr` (o caminho é só em memória via stub NT, não passa pelo wineserver!) e sem `0x22c0xx`. Ou seja, devolver erro nesse `NtCreateFile` **não** muda o ramo: o vgc continua para o SCM (`op15 OpenSCManagerW` etc.) → STOPPED/0x3b.
`HIPÓTESE` — o próximo passo real é modelar `NtCreateFile` do stub NT (0x55): decodificar `OBJECT_ATTRIBUTES` em `a3` (o endereço em `0xca3e7c0` no ring tem bytes plausíveis? No snapshot do run o `0xca3e7c0` veio com zeros/conteúdo estranho — a página não estava no dump? Ver no ring: `rcx=0xca3e7b0` (FileHandle*), `rdx=0xc0000000`, `r8=0xca3e7c0`; o `0x56a508d3f` tem `rcx=0x5c003f003f005c`/`rdx=0x6b00670076`, que são os chars UTF-16 de `\??\vgk` passados por registrador (não é o ponteiro — é o buffer inline). Falta ver o layout exato da chamada: `0x564c907c0/…` é a função nativa (Wrapper de `CreateFileW` → `NtCreateFile`) e o stub usa argumentos na pilha (`rsp=0xca3db08`). Passo: dumpar os 8 qwords da pilha no `NT_SYS nr=0x55` (e o buffer UTF-16 em `rsp+…`) para reconstruir os parâmetros e implementar `NtCreateFile` (0x55) + `NtDeviceIoControlFile` (0x??) no engine para o stub; o `v119` mostra que a sequência é `NtCreateFile("\??\vgk")`→(c00000cb) → 3× `NtDeviceIoControlFile(handle_bootstatus, 0x22c028/22c00c/22c034)` → svcctl. O handle do ioctl no `v119` é `0x94` (bootstatus); no nosso run o handle do bootstatus é `0x8c` (guarda: o vgc guarda o handle retornado pelo `CreateFileW(vgkbootstatus.dat)`; o stub NT de `\??\vgk` com `STATUS_SUCCESS` devolveu o FileHandle `0xca3e7b0` que não é um handle válido).

`PRÓXIMO` (curto): 1) `print` dos qwords da pilha + buffer ASCII/UTF-16 no `NT_SYS nr=0x55` (env `NT_TRACE=2`) e implementar `NtCreateFile` no `_nt_syscall` (0x55) para o stub (ler `OBJECT_ATTRIBUTES`/`FileHandle*`/`IoStatusBlock*`; se o nome `\??\vgk` → status `c00000cb`, senão `c0000034`); 2) depois ver qual `NT_SYS nr` o vgc chama para `NtDeviceIoControlFile` (seguir `NT_TRACE=1`: a lista até agora só mostrou 0x55 e 0x8 — o ioctl pode estar sendo feito por outro wrapper/path do stub com outro número, ou o vgc desiste antes por causa do `rax=0` no NtCreateFile); 3) com `0x55`→`c00000cb` (+ o ioctl modelado para devolver `0x22c000 ok bytes=493` se for o caso), ver `\??\vgk`/`0x22c0xx` no trace e aí rodar com `RKTRACE=` e validar com `lwk-tools/rktrace.py`.

`FATO` — run `boot-045322` (`NT_CREATEFILE=1` default, `NT_TRACE=1`): o handler `NtCreateFile` (0x55, stub NT) no `_nt_syscall` leu `OBJECT_ATTRIBUTES` em `R8=0xca3e7c0` (na memória viva do Unicorn: `len=0x30`, `ObjectName=0xca3e810` → UNICODE_STRING → UTF-16 **`\??\vgk`**) e devolveu **`0xc00000cb`** (`NT_CREATEFILE name='\\??\\vgk' status=0xc00000cb fh=0xca3e7b0 access=0xc0000000`, L31). Resultado: o fluxo é **o mesmo** (7× `WREQ 0x8b` incl. o op15 do svcctl → STOPPED/0x3b, `RESULT Done sys 638`), nenhum `0x22c0`, nenhum `DeviceIoControl`; e **nenhum outro `NT_SYS`** (só `nr=0x55` ×1 e `nr=0x8` ×6, L30–507) — o `nr=0x8` (stub `0x5702db6fa`, a1=0x60=**o handle do bootstatus**? `0x60`? veja a1=0x60 nos 6) é o candidato a **`NtDeviceIoControlFile`/`NtFsControlFile`** (o v119 chama `NtDeviceIoControlFile(0x94, 0x22c028…)`; aqui o handle do bootstatus pode ser `0x60`/`0x8c`). `HIPÓTESE`: o número `0x8` na tabela do stub NÃO é `NtClose`; o vgcd o chama com `a1=0x60` 6 vezes — pode ser o "flush/fsync" wrapper NT (`NtFlushBuffersFile`?) ou o **`NtDeviceIoControlFile` com o ioctl errado**; precisa ver os outros registradores (RDX/R8/R9) no `NT_SYS nr=0x8` — `NT_SYS` só loga a1..a3 (R10/RDX/R8) e não R9. `BUG` do meu probe: `a1=0x60` é o valor de R10; no `0x5702db6fa` o `mov r10,rcx` está em `0x5702db6f0`: o stub lê o nr da tabela e usa `r10=rcx` já setado antes → no `0x5702db6f0` `lea`/`mov r10, rcx`? Olhando o disasm: `5702db6f0 mov r10, rcx; movzx eax, word [rip-0x1c34f80]; syscall` — então R10 era o RCX do caller. `a1=0x60` seria o 1º argumento.
`PRÓXIMO` — 1) logar `RDX/R8/R9` e a pilha no `NT_SYS nr=0x8` (`NT_TRACE=2` já imprime a pilha: `q[0]=0x56810e95e` = return no PE do vgc, `q[7]=0x62/0x52/0x5a/0x64` — tamanhos/contadores; `q[10]=0x82d250` ponteiro de I/O?) para decidir que função NT é `0x8` (na lista SSDT x64: 0x08 = `NtQueryInformationProcess`? então `a1=0x60` é um **handle de processo** `0x60`? — conferir no `ws_stderr` quem tem handle 0x60 no processo 00ac: o log do vgc! `0098: create_file Logs\vgc… → handle=0060`). **`a1=0x60` = handle do arquivo de log do vgc** → `nr=0x8` é chamada no handle de log 6× (escritas de log: `NtWriteFile`? não… 0x08 = `NtFlushBuffersFile`? NtWriteFile = 0x08 na x64! sim: Windows x64 `NtWriteFile` = 0x08; `NtCreateFile` = 0x55; `NtDeviceIoControlFile` = 0x07? — conferir na tabela). Então os `nr=0x8` são `NtWriteFile(0x60=log, buf=0xca3e900/…)` — os logs do vgc escritos pelo stub NT! E o ioctl (`0x22c0xx`) **não aconteceu** porque o vgc precisa abrir o dispositivo/arquivo… (no v119 o ioctl é no handle 0x94 do bootstatus). 2) Modelar `NtWriteFile` (0x08) para o log (escrever no arquivo real do log → o `vgc_*.log` passa a ter os 486+ bytes reais) e implementar `NtDeviceIoControlFile` (nr a confirmar pela tabela; se aparecer, responder `0x22c000` com os 493 bytes e os `0x22c00c/22c028/22c034` do v119 OK) e rodar até o HAND shake/141/91/181/HB.

### Atualização 2026-12-28 (123) — `NT_WRITEFILE` (syscall NT 0x08) do stub **escreve o log do vgc**: `vgc_*.log` passou de 486 B para **1142 B** (6 writes: 110+98+82+90+100+78+98 B → 656 B); `NtCreateFile("\??\vgk")` (0x55) devolve `0xc00000cb` (handle intacto); o ioctl 0x22c0xx (**syscall 0x07**) continua **nunca chamado**

`FATO` — números de syscall NT da tabela do stub (`0x56e6a6778`, lidos no snapshot `boot-045322`): `0x06`=`NtReadFile`, `0x07`=`NtDeviceIoControlFile`, `0x08`=`NtWriteFile`, `0x0f`=`NtClose`, `0x55`=`NtCreateFile` (SSDT x64 clássica). Os `nr=0x8` (6×, `rip=0x5702db6fa`, `a1=0x60`) vistos em todos os runs agora são **`NtWriteFile(h=0x60, …, Buffer, Length)`**: o `h=0x60` é o handle do arquivo de log do vgc (`00a0: create_file Logs\vgc_*.log → handle=0060`; `ws_stderr` L27238–27242 do `boot-045530`), e os args estão na pilha no formato Windows x64 pós-`call`: `q[0]=ret 0x56810e95e`, `q[1..4]` shadow, `q[5]=IoStatusBlock` (`0xca3d460`/`0xca3e900`/…), `q[6]=Buffer` (`0x8336a0`/`0x8328e0`/`0x8304c0`), `q[7]=Length` (`0x6e`=110, `0x62`=98, `0x52`=82, `0x5a`=90, `0x64`=100, `0x4e`=78). O handler `NtWriteFile` (`NT_WRITEFILE`, default ligado) lê `q[6]`/`q[7]` e apenda no `vgc_*.log` mais recente de `VGC_LOG_DIR` (o handle NT 0x60 não está no `_ufdp` do Unicorn; o fd real 164 é do wineserver).

`FATO` — run `boot-045810` (`NT_TRACE=1`, `NT_CREATEFILE`/`NT_WRITEFILE` default): `NT_CREATEFILE name='\\??\\vgk' status=0xc00000cb fh=0xca3e7b0 access=0xc0000000` (L31) → 6× `NT_WRITEFILE h=0x60 len=110/98/82/90/100/78/98 k=…` (L34…507) → `WREQ 0x8b` op15 svcctl … → `RESULT StopReason.DONE {'op':'exit','nr':231} sys 631`. **`vgc_2026-12-28_04-58-17.log`: 1142 bytes** (=486 do pré-existente + 656 escritos), os bytes escritos começam com `f 00 00 00 00 00 00 00 …` (len no 1º qword? `0x66`=102? `0x66|?` — prefixo de registro do log + payload). O `vgc` **executa** sua rotina de log no stub NT (6 chamadas `NtWriteFile`) e o log agora recebe esses bytes; a formatação/decifragem do conteúdo fica para o passo de leitura do log (procurar 141/91/181/HB — os registros do handshake podem estar **cifrados/empacotados** nesses 656 B, ver §… sobre o formato `pvpv` do bootstatus).
`FATO` — `0x07` (`NtDeviceIoControlFile`) **não aparece** em nenhum `NT_SYS` dos runs (`NT_TRACE=1`: só `0x55` ×1 e `0x8` ×6/7). Como o v119 (`0154`) chama `NtDeviceIoControlFile(handle=0x94=vgkbootstatus.dat, 0x22C028/0x22C00C/0x22C034)` **depois** do `NtCreateFile("\??\vgk")` (c00000cb), quiçá o vgc só chame o ioctl se um wrapper/conversão antes (ex. `DeviceIoControl` do KernelBase → `NtDeviceIoControlFile` pelo stub **só** quando o handle é device?) ou o caminho depende de mais um estado (ex. `E1368`, `vgk0001.dat`, serviço `vgk` RUNNING?). `HIPÓTESE`: o vgc chama o ioctl através de outro stub (não o `0x5702db6fa`) ou do ntdll (`NtDeviceIoControlFile` em ntdll.dll) cujo `_nt_syscall` cai no default `rax=0` (já q `mod` ntdll.dll → `_nt_syscall` → só trata 0x18/0x50/0x1e/0x23/0x43/0x8b/0x55/0x08 → **`nr` outros retornam 0 sem syscall real**). Verificar: logar TODOS os `_nt_syscall` (incluindo os que retornam 0) — `NT_TRACE=1` já loga todos (o filtro `mod ntdll.dll` também vai para `_nt_syscall`), e a lista só mostrou 0x55/0x8 → o vgc **não** chamou ntdll `NtDeviceIoControlFile` também.
`PRÓXIMO`: 1) commitar; 2) analisar os 656 B do log (`vgc_2026-12-28_04-58-17.log`, offset 486+) vs o formato conhecido dos logs do vgc (hexdump dos arquivos antigos de 24/25 dez, 1786–1886 B — provavelmente decifrável com o mesmo esquema; procurar strings/registros 141/91/181/HB); 3) comparar o número de chamadas `NtWriteFile` do stub no v119 (o `v119` tem `NtWriteFile(0x68, …, 0x5a)` etc. no 0154 → o `0x68` é o log dele); 4) continuar atrás do `0x07`/`22c0xx`: ver no PE/stub se há outro thunk de syscall NT com `0x07` (a tabela `0x56e6a6778` tem `7` na linha seguinte — thunk em outro endereço) e a que handle o wrapper `DeviceIoControl`→`NtDeviceIoControlFile` chama (o `v119` usa handle 0x94 = bootstatus; aqui o handle do bootstatus é `0x8c`), e o que muda no ramo.

### Atualização 2026-12-28 (124) — `NtCreateFile(0x55)` args conferem com o `v119` (IOSB `r9=0xca3e870`, `sharing=3`, `disp=1`, `options=0x40`, `access=0xc0000000`); escrever `status=0xc00000cb` no IOSB **não muda** o fluxo (sem `0x07`/`0x22c0xx`)

`FATO` — run `boot-050203` (`NT_TRACE=2`): `NT_CREATEFILE_REGS rcx=0xca3e7b0 rdx=0xc0000000 r8=0xca3e7c0 r9=0xca3e870` — os 4 primeiros args do stub NT `0x55` são idênticos aos do `v119` L10888 (`FileHandle=0xca3e7b0`, `access=c0000000`, `objattr=0xca3e7c0`, `io=0xca3e870`); e a pilha (`NT_SYS_STK`) mostra `q[8]=1` (CreateDisposition), `q[9]=0x500000040` (CreateOptions `0x40`, FileAttributes `0x5`), `q[7] low=3` (ShareAccess) = `sharing=3 disp=1 options=0x40`. Logo o caminho do vgc chega ao `NtCreateFile(\??\vgk)` com os mesmos argumentos do preditor.
`FATO` — o handler agora grava o status no IOSB (`r9`) além do `RAX` (`NT_CF_IOSB=1` default). Run `boot-050022`: `NT_CREATEFILE name='\\??\\vgk' status=0xc00000cb` → 7× `NT_WRITEFILE h=0x60` (log; `len=110/98/82/90/100/78/98`) → `WREQ 0x8b` op15 svcctl → `RESULT StopReason.DONE {'op':'exit','nr':231} sys 645`. **Mesmo fluxo**: nenhum `NT_SYS nr=0x7` (NtDeviceIoControlFile) e nenhum `0x22c0xx`. Ou seja, o status do `\??\vgk` (ou o IOSB) **não** é o que decide o ramo; a diferença vs `v119` está antes do `NtCreateFile`: o nosso emulado fecha o handle do bootstatus (`close_handle(0x8c)`, `CLOSE_EV fd=1281`) **antes** do create, enquanto no `v119` o handle `0x94` (bootstatus) permanece aberto e é o handle dos 3 `NtDeviceIoControlFile(0x94, 0x22C028/0C/34)`.
`HIPÓTESE` (a testar) — o vgc, no `0154` do `v119`, não chama `NtCreateFile(\??\vgk)` para descobrir o device (`\??\vgk` falha `c00000cb`) mas **usa o mesmo handle de arquivo do bootstatus** para as IOCTLs; logo o nosso vgc emulou um caminho "arquivo aberto+read+write+**close**" e depois não tem handle para a IOCTL → cai no `svcctl`. Passo: comparar o ring/PE do caminho do `close_handle(0x8c)` (`boot-043648` blocos `0x568fff9fd…0x568fffbcf` → `0x5702dc110` → kernel32 `+0xcf2c` → …) com a *mesma* função do vgc no `v119` (onde o close não ocorre), p.ex. verificar se o close está dentro de um `if` cuja condição depende de algo que o engine Wesley devolveu diferente (ex. `NtSetInformationFile`/`lseek` ou o retorno do `WriteFile` no bootstatus via wineserver `0x8b`: no nosso trace a escrita de 1 B foi feita pelo **fd raw** `nr=1 a1=0x501` (path `_ufdp`), e não por `NtWriteFile` wineserver; no `v119` é `NtWriteFile(0x94,…)` do ntdll → o breadth do retorno ao vgc pode diferir, e um `STATUS` diferente pode levar o código a fechar o handle).

### Atualização 2026-12-28 (125) — probe `*FileHandle` antes do `NtCreateFile(0x55)`: o slot já contém `0xffffffffffffffff` (INVALID_HANDLE_VALUE) → não é o handle do bootstatus; o vgc não usa handle stale; a ausência do `NtDeviceIoControlFile(0x07)` **não** é por valor de handle, e o `ws_stderr` do run não tem nenhum `ioctl` do `00a8` (nem `FSCTL` de device)

`FATO` — run `boot-051548` (`NT_TRACE=1`): `NT_CREATEFILE name='\\??\\vgk' status=0xc00000cb fh=0xca3e7b0 access=0xc0000000 before=0xffffffffffffffff` — antes do create o slot `*FileHandle` está **`-1`** (o vgc inicializa com INVALID_HANDLE_VALUE). Logo o `0x94` do v119 (handle do `NtDeviceIoControlFile(0x94, 0x22c028/0C/34)`) não veio de um slot "stale" homólogo ao nosso `0xca3e7b0`; em `v119` a única alternativa para `0x94` é o handle do `CreateFileW(vgkbootstatus.dat)` (`CreateFileW returning 0x94`, L10876) **que continua aberto** (nenhum `NtClose(0x94)` entre o write e as 3 IOCTLs; o `v119` não tem `NtClose` no canal `+file`, mas o ioctl em 0x94 depois de um close só funcionaria se 0x94 tivesse sido reaberto — não há outro `CreateFileW` em 0154 entre 10876 e 10928). No nosso emulado o handle do bootstatus (`0x8c`) é fechado pelo próprio guest logo após o RMW (`close_handle(0x8c)`, `CLOSE_EV fd=1281`, trace do `boot-042256`: `nr=1 write(0x501,1)` → `WREQ 0x15` → `nr=3 close(0x501)`).
`FATO` — `ws_stderr` do `boot-051548`: `00a8` não faz **nenhum** `ioctl('0x22c0..')`/`FSCTL` após o `create_file vgkbootstatus` (só `FSCTL_PIPE_LISTEN` de outros threads 0040/003c/00c0); o symlink `\DosDevices\vgk → \Device\vgk_PLNOHACK` existe (`0074: create_device` L11898 / `create_symlink` L11900). Portanto o nosso vgc emulado **não chama** `DeviceIoControl` de espécie alguma → não é o engine desviando a IOCTL: o código do vgc simplesmente não a invoca nesse caminho.
`OBSERVAÇÃO` — ordem dos eventos no `v119` (0154, L10869…L10938): CreateFileW bootstatus (0x94) → ReadFile 1 B → NtSetInformationFile(pos) → WriteFile 1 B → `NtCreateFile(\??\vgk)` (c00000cb) → `NtDeviceIoControlFile(0x94, 0x22c028)` → `NtDeviceIoControlFile(0x94, 0x22c00c)` → NtWriteFile log 0x5a → NtWriteFile log 0x60 → `NtDeviceIoControlFile(0x94, 0x22c034)` → OpenSCManagerW(1) → …`. No nosso emulado (L31 do `boot-051548`): … WriteFile → close_handle(0x8c) → `NtCreateFile(\??\vgk)` (c00000cb) → **7× NtWriteFile(log 0x60)** (110/98/82/90/100/78/98) → svcctl write → … — os 7 logs do emulado equivalem aos logs 90/96 do v119 (que vêm **depois** dos 2 primeiros ioctls), mas vêm logo depois do create. Isto indica que o vgc, após o create falho, **registra log e segue** (e não tenta o device), enquanto no v119 ele tenta os ioctls no handle do bootstatus **aberto** antes de logar.
`HIPÓTESE` (nova, consistente com os fatos) — o ramo pós-RMW depende de o **handle do bootstatus continuar válido**: o vgc pode fazer `DeviceIoControl(hBoot, 0x22c028…)` só quando a "abertura" (que no v119 manteve 0x94 aberto) deu certo; no emulado nosso, o guest fechou o handle antes (close_handle 0x8c) porque algo na nossa modelagem da RMW indicou "fim de uso" — candidato: o resultado do `lseek`/`NtSetInformationFile(FilePositionInformation)` ou do `write` 1 B via fd raw (no v119 é `NtWriteFile(0x94,…)` pelo ntdll → wineserver retorna sucesso com ByteCount=1; no emulado, o write é `_linux_write` num fd `_ufdp` do engine — o retorno ao ntdll do wine é 1, mas o **IoStatusBlock/status que o caller de `WriteFile` vê** pode ser diferente, ex. `STATUS_SUCCESS` vs `STATUS_BUFFER_OVERFLOW`/0x80000005, levando o código a `CloseHandle`). Passo: instrumentar `_linux_write`/`_linux_read` para imprimir o retorno devolvido ao guest (`rax`) e comparar com o esperado; e no `NtSetInformationFile` (no emulado, `lseek` em `_ufdp`) idem. Alternativa: forçar o handle do bootstatus a não ser fechado (bloquear o `close_handle(0x8c)` no `_linux_write` de req `0x15`) e ver se os ioctls 0x22c0xx aparecem — teste causal direto (1 linha) que separa "ramo depende do handle aberto" de "ramo não depende do handle".
`PRÓXIMO` — (a) rodar `boot` com um bloqueio condicional de `close_handle` no handle do bootstatus (`VGC_KEEP_BOOT_HANDLE=1`: no `_linux_write` de req `0x15`, se o handle == handle do `create_file` vgkbootstatus, responder sucesso sem encaminhar o close ao wineserver) e ver se `NT_SYS 0x07`/`ioctl 0x22c0…` surgem; (b) se surgirem, modelar `NtDeviceIoControlFile` (0x07) no stub: `0x22c028` 8→16 B, `0x22c00c` 8→12 B, `0x22c034` 8→8 B (tamanhos do v119 L10928/10930/10937, in 0x830410 out 0x830440), com respostas `0x22c000`-like (493 B do v119 `0128`; para os outros ver `v119_vgc_clientonly.log`/`lwk-tools/out/v119_vgc_debugfile.log` 0128 e `v119_vgc_clientonly_filedbg.log`); (c) rodar com `RKTRACE=/tmp/opencode/vgc.rktrace RKSTEPS=…` e validar com `lwk-tools/rktrace.py`.

### Atualização 2026-12-28 (126) — o ramo de sucesso do `vgc` agora é tomado: `58: 0 / 52 / 54 / 16: vgk / 286: 0 / 90` no log decifrado; `NtDeviceIoControlFile(0x07)` com `0x22c028`/`0x22c00c` + `vmovntdq` (fast-path memset) + threads cooperativas (`clone3`) + `clock_nanosleep` como yield

`FATO` (código, `lwk-tools/unicorn_vgc/vgc_trace.py`):
- **`NtCreateFile(0x55)` para `\??\vgk`** com `NT_CF_VGK_STATUS=0` devolve `STATUS_SUCCESS` e grava o handle fake `0x2000` em `*FileHandle`.
- **`NtDeviceIoControlFile(0x07)`** (stub NT direto, antes só em ntdll) modelado em `_nt_syscall`: lê `[rsp+0x28..0x50]` (IOSB, code, in, inlen, out, outlen) e responde as 4 IOCTLs observadas no host (`lwk-tools/out/hex_clear24.log`):
  - `0x22C028` 8→16 `C6EAD65FA881019F3CC0C341F51A1432`;
  - `0x22C00C` 8→12 `26E5A15DA881019F3DC0D041`;
  - `0x22C034` 8→8  `8E7319E8A981019F`;
  - `0x22C000` 9→493 (hex do `POST_DRIVER_DEVICE_OUTPUT_FULL_HEX` do `hex_clear24.log`).
  O handler escreve o IOSB (`status=0`, `info=outlen`) e retorna 0; `NT_IOCTL h=… code=… inlen=… outlen=… queued=… out=…` no log.
- **`vmovntdq`** (Unicorn não executa AVX): adicionado ao `_aux_apply` (`vmovntdq/vmovntdqa/vmovntps/vmovntpd`) e **fast-path `_aux_memset_loop`** no `_h_invalid`: detecta o loop `8× vmovntdq ymmword ptr [rcx+0..0xe0], ymm0; add rcx,0x100; sub r8,0x100; cmp r8,0x100; jae rip` (jae **rel8 `73 b6`**, não `0f 83`) e executa o memset inteiro em Python (o memset de 100 MB de `mmap(0xca40000, 0x10010000)` levava >200 s sem o fast-path).
- **Threads cooperativas**: quando todas as threads estão blocked e a atual faz `clock_nanosleep`, o handler acorda 1 waiter (`thr_wake(1)`) antes do `_thr_advance_then_block` (relógio virtual: o timeout expirou). `fchdir(81)`, `chdir(80)`, `dup(32)` modelados (antes paravam em `UNSUPPORTED_EXTERNAL_OPERATION`). `VGC_THREAD_TRACE` passou a ser exportado ao `trace_fwd.py` em `snap_and_trace.sh`.

`FATO` (runs, `/tmp/opencode/goal-tests/runs/boot-*`):
- `boot-125423` (`NT_CF_VGK_STATUS=0 NT_IOCTL=1`): `NT_CREATEFILE name='\??\vgk' status=0x0`, `NT_IOCTL code=0x22c028` (out 16 B), `NT_IOCTL code=0x22c00c` (out 12 B); depois `vmovntdq` invalid → timeout → log `vgc_2026-12-28_12-54-32.log` (778 B) passou a conter **`58: 0`** (antes só `219: c00000cb / 59`).
- `boot-130718` (após fast-path): log `vgc_2026-12-28_13-07-27.log` (1204 B) decifrado: `0`, `108: vgc.exe`, `286: 0`, **`58: 0`**, `219: c0000034 ; ; 268`, `304: 0 ; c0000034`, `52:`, `54:`, `16: vgk`, `286: 0`, **`90: 562782879`** (referência Windows: `58: 0, 52, 54, 16: vgk, 286: 0, 90: 2535000, 141, 91, 181, ...`). O ramo de erro (`219/59/27/237/28/286: e000003b`) do §125 não é mais o caminho.
- `boot-132243`/`boot-132753`: novos campos no log **`232: 87 ; ; 413`** e **`215:`** (não aparecem nos logs de referência 1.19.4-11) e thread 0x1237 sai (`THR_EXIT`); depois a thread 0x1234 (main) e 0x1236 (timer) alternam em `clock_nanosleep` (~7 000 `THR_SWITCH` em 90 s) — loop de espera sem evento externo.
- `OBSERVAÇÃO` — durante a sequência de threads o vgc tenta `vgtray.exe` (`PATH_EVENTS`: `…/dosdevices/c:/Program Files/Riot Vanguard/vgtray.exe`), `chdir`/`fchdir`/`dup` e `mmap(0x100550000, 0x110000)`/`mmap(0x1cc50000, 0x100000)`; a thread 0x1235 é o wine thread do wineserver (`new_thread` req 0x02 + pipe via SCM_RIGHTS) e 0x1236/0x1237 são `clone3`.
- `FATO` — `boot-131756` e `boot-132512` pararam em `UNSUPPORTED_INTERRUPT interrupt=13` (rip `ntdll.so+0x3e309` `test rdx,rdx`; no `boot-132512` veio após o watchdog) — não reproduzido em todos os runs; provável artefato de xrstor/iretq no retorno de sinal.
- `BLOQUEIO` — ainda **sem RKTRACE validado** (`rktrace None` em todos os runs) e sem `141/91/181/HB`; o vgc está em espera de evento (nanosleep) sem gateway/pipe ativo. `PRÓXIMO`: identificar o evento que acorda a 0x1234/0x1236 (pipe/socket do gateway `141`/`91`/`22C00C`), modelar o fd/evento correspondente e rodar com `RKTRACE=/tmp/opencode/vgc.rktrace`.

### Atualização 2026-12-28 (127) — thread filha `0x1235`: `wakeup read: Resource temporarily unavailable` pela ausência de cookie de select nos `UFDP_WRITEV` (pipes do child thread); synth do wake_up ⇒ vgc sai do erro mas entra em loop select→wakeup(PENDING, signaled=1) na espera do `FSCTL_PIPE_LISTEN` do named pipe

`FATO` (causa do erro que matava a thread do wineserver, `boot-133026`/`boot-132753`):
- a thread `0x1235` (wine thread criada por `new_thread` req 0x02; pipes `100/101`) faz `select` via **`UFDP_WRITEV fd=101`** (`req=0x1d`, cookie em offset 16: `0x10033e94c`), lê a reply (`UFDP_READ fd=100` → `03 01 00 00` = `0x103` **STATUS_PENDING**), e em seguida lê o **wait pipe** (`0x69`=105, 16 B) — o `wakeup read`.
- o cookie de select só era anotado no caminho de *forward* `_ws_fwd` (`writev` com kind `'req'`), **não** no caminho `UFDP_WRITEV` (pipes do child thread criadas por `PIPE2`+`SCM_RIGHTS`). Sem cookie, o `read(fd 105)` caía no ramo `_ufdp_read_timeout` → `_thr_block_retry`/EAGAIN → `STDERR 'wine client error:114: wakeup read: Resource temporarily unavailable'` → `THR_EXIT tid=0x1235` (e a thread do pipe do vgc some; depois só sobram 0x1234/0x1236 alternando `clock_nanosleep`).
- **Correção** (`vgc_trace.py`): `_note_select_cookie(data, uc)` também no ramo `UFDP_WRITEV` (`_linux_writev` quando `fd in _ufdp`), e no `_linux_read` de `_ufdp` (pipe sem dados) o ramo `WAKEUP_SYNTH_CHILD` (default 1) sintetiza o `wake_up_reply` 16 B `{cookie, signaled=1, 0}` (`WAKEUP_SYNTH tid=0x1235 cookie=0x10033e94c signaled=1 fd=105`), consumindo o cookie.

`FATO` (runs `boot-133303`, `boot-133909`):
- com o synth: **o erro `wakeup read` desaparece** (0 ocorrências), `THR_EXIT 0x1235` não ocorre; a thread `0x1235` agora faz: `select` (cookie `0x10033e94c`) → reply `0x103` PENDING → `WAKEUP_SYNTH` → `clock_gettime` → `select` de novo, ~11× em 70 s (loop select→wakeup com o **mesmo cookie**), e a 0x1234/0x1236 ficam paradas em `clock_nanosleep` (1 `THR_SWITCH`).
- `ws_stderr` do `boot-133303` (thread `0118`): `create_named_pipe → handle=0098` → `create_event → 009c` → `ioctl FSCTL_PIPE_LISTEN PENDING` → `select(handles={009c}) = PENDING` — a thread está legitimamente esperando **um cliente conectar no named pipe** (não há cliente no Unicorn); o `signaled=1` do synth é espúrio (o evento `0x9c` não está sinalizado) e o vgc re-arma o select.
- com `WAKEUP_SYNTH_CHILD=0` (`boot-133551`): sem synth a thread morre com o `wakeup read` (EAGAIN) e sobram só 0x1234↔0x1236 em `clock_nanosleep` (10 467 syscalls, 1 116 `THR_SWITCH`, timeout 70 s).
- **Ainda sem `141/91/181/HB`** e sem estatística de `socket`/`connect` (nenhum `nr=41/42` nesse trecho): a sequência pós-`90` da referência (`141` ~26 s depois, thread 14104) não é alcançada; o vgc está no estado de serviço esperando o named pipe (`FSCTL_PIPE_LISTEN`).
- `PRÓXIMO` (hipótese): em vez de `signaled=1` espúrio, modelar a **conexão de um cliente no named pipe** (o `vgm`/cliente vgc fala com o vgc por pipe — cf. `docs/vanguard_component_topology.md`; o log `27: vgm.exe` é do caminho local) — ou modelar o evento `0x9c` como sinalizado no momento em que um cliente se conecta — para o vgc sair do `select` e seguir ao `141/91/HB`; e confirmar se a thread do `141` é a que faz `connect()` ao gateway.

`FATO` — `boot-132243`: a thread `0x1237` (clone3) tenta `vgtray.exe` (`PATH_EVENTS`: `…/dosdevices/c:/Program Files/Riot Vanguard/vgtray.exe`, `create_file` em `ws_stderr`), faz `chdir`/`fchdir`/`dup` e **sai** (`exit` 60) — é o caminho de `vgtray` não encontrado/abandonado.

### Atualização 2026-12-28 (128) — cliente real (probe `probe-la.js` via Wine) conecta no pipe do `vgc` DURANTE o trace Unicorn: o wineserver real entrega o wake_up, o `vgc` chama `NtCreateEvent`/`NtFsControlFile`/`NtDeviceIoControlFile 0x22C0D4` e o D4 agora é **aceito** (sem `191: 0022C0D4 ; c0000002`, `D4_LAST=0x3C`); depois o vgc fica lendo o próximo frame (`NtReadFile 0x98` via stub, devolvemos 0 B → loop)

`FATO` (código, `lwk-tools/unicorn_vgc/vgc_trace.py`):
- **Router NT do stub**: em `handle()` qualquer `mod is None` cujo prologue do `syscall` seja `0f b7 05` (`movzx eax, word [rip+disp]` da tabela do Vanguard) vai para `_nt_syscall` — antes só `{0x06,0x07,0x08,0x55,0x3a}` iam; NT `0x48` (`NtCreateEvent`) caía no handler Linux `fcntl(72)`.
- **`NtCreateEvent(0x48)`**: grava handle fake (`0x3000+n`) em `*EventHandle` e retorna 0 (`NT_CREATEEVENT`). **`0x40/0x0e/0x3e/0x04/0x0a`** (Open/Set/ClearEvent, Wait*) → sucesso (`NT_EVENT`).
- **`NtDeviceIoControlFile(0x07)` 0x22C0D4** (16 B in → 9 B out): `out = in[0:4] + in[4:8] + last` (`D4_LAST`, default `0x3C`); `NT_IOCTL_D4 in=… out=…`. Pares nativos (`canon-host-preseed.log`): `in=64CF06FB 59E6009F 9DC1D041 F1181F32 → out=E0042AF5 59E6009F 3C`; `in=906E3F64 26E6009F 9DC1D041 F15A1F32 → out=F20BC562 26E6009F 3D` (out[4:8]=in[4:8], último byte 0x3C/0x3D; `0x00` era a hipótese de "aceitar" do §matriz D4 — com 0x3C o vgc não loga erro).
- **`NtReadFile(0x06)`** do stub: log `NT_READFILE h=… ev=… iosb=… buf=… len=… status=…` (status 0, IOSB `{0,0}`, 0 bytes — o vgc pede o próximo frame no pipe 0x98). **`NtWriteFile(0x08)`** para handle que não é o log `0x60` (pipe `0x98`) é consumido como sucesso (`NT_WRITEFILE_PIPE`); leitura do buffer cai para `snapshot.read` se a página não está mapeada.
- **`NtReadVirtualMemory(0x3f)`/`NtWriteVirtualMemory(0x3a)`**: copiam memória (`NT_VM`).

`FATO` (runs; o probe é o cliente nativo: `bash /tmp/opencode/probe_midrun.sh <trace>` roda `wine 'C:\VALORANT-Win64-Shipping.exe'` com `ELECTRON_RUN_AS_NODE=1` e `probe-la.js` quando o trace chega ao `select`/wakeup; `setpriv` uid 1000):
- `boot-134328`/`boot-134951` (probe conectou): `UFDP_READ fd=105 data=4ce9330001000000 00010000 00000000` = **wake_up real do wineserver** `{cookie=0x10033e94c, signaled=0x100}` (o `WAKEUP_SYNTH` não é usado; `WAKEUP_SYNTH_CHILD=0`); o vgc acorda: `NT_SYS nr=0x48` (`NtCreateEvent 0x1cb4f620 0x1f0003`) → `0x39` `NtFsControlFile(0x98, 0x3000)` → `0xf` `NtClose(0x3000)` → `0x07` `NtDeviceIoControlFile(0x2000, 0x22c0d4, in 16, out 9)`.
- `boot-135333` (D4 sem handler → `c0000002`): log `vgc_2026-12-28_13-53-40.log` (1598 B): `… 90: 565555908`, **`191: 0022C0D4 ; c0000002`**, `178: -1795530040`, `232: 87 ; ; 413`, `215:`; `NT_WRITEFILE_PIPE h=0x98 len=36` (resposta `0x02/0xB2` do cliente, o VAN -78).
- `boot-135559`/`boot-135803`/`boot-141153` (D4 respondido, `D4_LAST=0x3C`): log `vgc_2026-12-28_13-56-07.log` (1382 B) / `13-58-10.log` (1470 B): `… 90`, **sem `191: 0022C0D4`** (D4 aceito), `232/215`, `179: 42, 0`; depois o vgc cria threads (`0x1238…`) que fazem `NtCreateEvent+0x39+0xf` e `NT_READFILE h=0x98 ev=0xb4 iosb=0x1ce4f7d8 buf=0x1d250060 len=0x720074` (lê o próximo frame do pipe) — nossa resposta 0 B → loop (32 668 syscalls em 150 s, `RESULT TIMEOUT wall_watchdog`); `probe.log`: `inpipe try`, `w64=103`, `w65=0`, `rc=124`.
- `FATO` — colisão de corrida: se um `boot` é morto no meio, sobra um `vgc.exe` velho parado e o run seguinte tira snapshot dele (`SNAPDUMP maps=638 threads=2`, `RESULT DONE exit 60` em 0.2 s); limpar com `kill -9 <vgc>`/`pkill -9 -u debugger -f wine` antes de rerodar (o `run_boot.sh` já faz `pkill -u debugger -f vgc.exe`, mas o processo pode ser root).
- **Ainda sem RKTRACE validado** (`rktrace None`) e sem `141/91/181/HB` no log; **o bloqueio atual é o frame `0x65` do cliente**: o vgc lê o pipe via `NtReadFile` direto (stub), não pelo wineserver, e o handler não tem os bytes (o real wineserver tem o 0x65 na fila do pipe). `PRÓXIMO`: entregar o `0x65` (1330 B; formato do `probe-la.js`: tags 0/1/2/3 = player 36 B, token 1186 B, `com.riotgames.valorant`, session) via `NtReadFile(0x98)` (ou ler do wineserver real), com IOSB `{0, len}`; idem para o 2º D4 (`F15A1F32`).

### Atualização 2026-12-28 (129) — frame `0x65` entregue (1330 B no `NtReadFile 0x98`) → 2º `0x22C0D4` com `in[12..15]=F15A1F32` (igual ao nativo) e log **`196: <pid>`** (caminho C4 do §matriz); `vmovdqa` no fast-path do memset

`FATO` (código, `lwk-tools/unicorn_vgc/vgc_trace.py`):
- **`NtReadFile(0x06)`** do stub: na 1ª leitura do handle `0x98` com `len>=1330` devolve o frame `0x65` (1330 B, formato `probe-la.js`: header 26 B, tags 0=player 36 B, 1=token 1186 B de `0x41`, 2=`com.riotgames.valorant`, 3=session 36 B; `NT_READFILE_F65 h=0x98 len=1330 buf=0x1d250060`), IOSB `{0, 1330}`; `NT_READFILE_F65=0` desliga.
- **fast-path do memset** (`_aux_memset_loop`): agora aceita `vmovdqa`/`vmovdqu` além de `vmovntdq` (o loop de 0x564c90f90 usa `vmovdqa`; sem isso o vgc travava no `memset` de `0x510000` B após o read).
- **`D4_ZERO=1`**: devolve 9 zeros no `0x22C0D4` (como o override da matriz do §D4); default continua `D4_LAST=0x3C` (`out=in[0:8]+último`).

`FATO` (runs `boot-142402` com `D4_LAST=0x3C`; `boot-143037` com `D4_ZERO=1`; `probe-la.js` via `probe_midrun.sh`):
- `NT_IOCTL_D4 in=…F1181F32 out=…3C` (1ª) → `NT_READFILE_F65 h=0x98 len=1330` → nova leitura do pipe (`len=0x50005c`, 0 B) → **2º `NT_IOCTL_D4 in=…F15A1F32`** (os mesmos últimos 4 bytes do 2º D4 nativo `F15A1F32`) → `NT_WRITEFILE h=0x60 len=100` (log) → thread `0x123a` sai (`THR_EXIT`).
- log `vgc_2026-12-28_14-24-13.log` (1482 B, D4 0x3C) e `vgc_2026-12-28_14-30-45.log` (D4 zero): `… 90`, `232: 87 ; ; 413`, `215:`, **`196: -1795530040`** (registro `196: <pid>` do caminho C4; `-1795530040` é o valor que o vgc formata no lugar do PID do cliente) — `196` é o mesmo campo que a matriz do §D4 previa para "D4 = zeros". Sem `141/91/181/HB` ainda.
- `boot-143037` (D4 zero): 52 168 syscalls em 130 s; termina com `UNSUPPORTED_INTERRUPT interrupt=13` em `ntdll.so 0x3e309` (o mesmo #GP/iretq raro do §125) e timeout; a thread 0x1238 fica em loop `mmap(0x1d250000,0x510000)+mprotect+sleep` re-lendo o pipe (0 B).
- `OBSERVAÇÃO` — `ws_stderr` do `boot-141153`: o probe (via wineserver) escreve `0x64` (103 B) com `write() = 0` e depois `0x65` (1330 B, `data={65,00,00,00,32,05,00,00,04,...}`) com `write() = PENDING` (`select` PENDING) — o `0x65` fica pendente na fila do pipe do wineserver e é o que entregamos na 1ª leitura do vgc.
- `BLOQUEIO` — o vgc ainda não emitiu `141/91/HB`; depois do `196` ele re-armou a leitura do pipe e dormiu (`clock_nanosleep`) sem escrever a resposta `0x02/0xC4` no pipe; `rktrace None`. `PRÓXIMO`: investigar por que a thread do `141` (que no nativo loga os endpoints depois de ~26 s) não é criada/executada aqui; verificar se o vgc espera o **3º** D4/`22C04C` ou o vgk responder algo no `0x22C0D4` diferente de zeros; rodar com `RKTRACE=/tmp/opencode/vgc.rktrace RKSTEPS=…` quando o `141` aparecer.

### Atualização 2026-12-28 (130) — 1º/2º `0x22C0D4` com último byte **por chamada** (`0x3C` na 1ª, `0x3D` na 2ª) → log **`141`** (endpoints) e **`181`** (UUID do 0x65); fast-path de `memcpy` AVX (`vmovdqu`/`vmovdqa`) e cache do Capstone; o vgc para na rotina de cópia AVX (tail <0x100)

`FATO` (matriz §2026-12-24 do D4, `byte8` XOR `0x3D`): 1ª chamada `0x3C` passa (0x3D → B2); 2ª chamada (`in[12..15]=F15A1F32`) `0x3D` passa → lê 0x65, loga `181`; outro valor → `0x02/0xC4` (`196: <pid>`).

`FATO` (código, `lwk-tools/unicorn_vgc/vgc_trace.py`):
- **`NtReadFile(0x06)`** do stub (handle `0x98`): fila de **frames do cliente** na ordem do `probe-la.js`: 1ª leitura → `0x64` (103 B: tag 0=endpoints, tag 1=`com.riotgames.valorant`), 2ª → `0x65` (1330 B: tag 0=UUID player zeros, tag 1=token 1186×`A`, tag 2=product, tag 3=session) — `NT_READFILE_FRAME h=0x98 type=0x64 len=103` / `type=0x65 len=1330`. (`NT_READFILE_CLIENT=0` desliga.)
- **`0x22C0D4`**: último byte por chamada — `D4_LAST=0x3C` (1ª, `in[12:16]=F1181F32`), `D4_LAST2=0x3D` (2ª, `F15A1F32`).
- **fast-path `_aux_memcpy_loop`**: detecta o laço de `memcpy` AVX (`vmovdqu ymmN,[rdx+off]` + `vmovdqa [rcx+off],ymmN`, `add rcx,0x100; add rdx,0x100; sub r8,0x100; cmp r8,0x100; jae`) e copia em bloco. **`_capstone()` agora é singleton** (criar `Cs()` por instrução inválida custava ~1 ms).
- **`D4_ZERO=1`** continua disponível (9 zeros nas duas chamadas).

`FATO` (runs `boot-143430` `D4_LAST/D4_LAST2` padrão; `boot-143850`/`boot-144903`/`boot-145455` com a fila 0x64→0x65):
- `boot-143430` (fila antiga: 0x65 na 1ª leitura): `NT_IOCTL_D4 in=…F1181F32 out=…3C` → read → **2º `NT_IOCTL_D4 in=…F15A1F32 out=…3D`** → log `vgc_2026-12-28_14-34-39.log` (1608 B): `… 90`, `232/215`, **`181: 0 ; 42 ; 2499437256 ; 486862784; 00000000-0000-0000-0000-000000000000 ; ; `** (UUID do 0x65; mesmo formato do `canon-native7`), sem `196`/B2/C4.
- `boot-143850`/`boot-145455` (fila 0x64→0x65): log `vgc_2026-12-28_14-38-59.log`/`14-55-03.log` (1546 B): `… 90`, `232/215`, **`141: la.vg.ac.pvp.net:8443;la2.vg.ac.pvp.net:443`** (endpoints do 0x64) — `141` é logado após a leitura do `0x64`; não houve 2º D4/181 nesses runs (o vgc entrou na rotina de `memcpy` AVX logo após 141 e o watchdog de 120–200 s acabou antes).
- `boot-144903` (com `_aux_memcpy_loop` mas `_capstone()` sem cache): perfil do timeout mostra `_h_invalid → _capstone` (criação de `Cs()` por instrução) — último RIP `0x564c90948` (entrada do `memcpy` AVX, `cmp r8,0x100`); `boot-145455` (com cache): último RIP `0x564c90aa1` = **caminho tail** do `memcpy` AVX (`vmovdqu ymm1,[rdx+r9-0x40]`), que ainda é executado instrução-a-instrução pelo `_aux_apply`.
- **Estado**: `141` e `181` já saem no log do vgc emulado; **ainda sem `91`/`HB`** e **`rktrace None`** (watchdog). `PRÓXIMO`: fast-path para o **tail** do `memcpy` AVX (ou interceptar no entry do helper `memcpy(rcx,rdx,r8)` e retornar direto) para o vgc sair da rotina de cópia; em seguida rodar com `RKTRACE=/tmp/opencode/vgc.rktrace RKSTEPS=…` e validar com `lwk-tools/rktrace.py`.

### Atualização 2026-12-28 (131) — hook no helper de `memcpy` AVX (int3 transitório + re-arm), fast-path do tail (`NT_MEMCPY_HOOK`, contador `memcpy_fast`/`memcpy_tail`), threads do snapshot semeadas no scheduler cooperativo e bloqueio por `reply`; RKTRACE V2 validado (2M steps) mas ainda sem `91`/`HB`

`FATO` (código, `lwk-tools/unicorn_vgc/vgc_trace.py`, commits `lwk-tools` `9379133..bd69233`):
- **Hook no entry do helper AVX (0x564c907c0)**: o `UC_HOOK_CODE` instalado de dentro do `_h_invalid` não disparava; a correção planta um `int3` (0xCC) no entry (flush de TB) e trata via `UC_HOOK_INTR`: copia `rcx<-rdx,r8`, `RAX=rcx`, pop do retorno, `RIP=ret`; o byte original é restaurado e o hook removido após o 1º hit (re-arm no tail quando o helper foi alcançado pelo tail entry). Stats confirmam execução: `memcpy_fast 1 memcpy_tail 17` (boot-163233).
- **`_thr_seed_snapshot_threads`**: as threads do snapshot (gdb captura as outras threads em `clock_nanosleep`/`select` wait) agora entram na fila `_thr_blocked` depois do reset do `__init__` (`4d5ddbf`: antes a lista era zerada após a semeadura — `HANDLE_SYSCALL blocked=0`). `SNAP_THREADS blocked=[…]` aparece nos runs.
- **Bloqueio cooperativo em `reply`**: `_linux_read` de fd kind `reply` (fd=17) com timeout agora também chama `_thr_block_retry` (como `wait_r`), e `_wake_blocked_for_server_event()` acorda as threads do snapshot quando um reply chega.
- **RKTRACE V2 com `tid` real** (`_rk.put(..., tid=thr_current_tid)`); `lwk-tools/rktrace.py` valida (rc=0).

`FATO` (runs, `RKTRACE=/tmp/opencode/vgc.rktrace`):
- `boot-162819` (200 s, `RKSTEPS=2000000`): RKTRACE 65 MB, **2 000 000 records**, `lwk-tools/rktrace.py` rc=0; `RESULT StopReason.TIMEOUT wall_watchdog sys 565`; último RIP `0x56cd36528` (código virtualizado do vgc, aritmética `imul`/`add` — a VMProtect gasta milhões de instruções, não é syscall/espera).
- `boot-163233` (100 s, `RKSTEPS=600000`): `sys 394`, `thr_switches 0`, `memcpy_fast 1 memcpy_tail 17`, último RIP `0x56d0f0980` (mesmo corpo virtualizado).
- Todos os runs recentes terminam com **`rktrace None` no harness** (o validador do `snap_and_trace.sh` só roda se o run terminar sem watchdog) ou `TIMEOUT wall_watchdog`; **nenhum run chega a `91`/`HB`** e o log decifrado continua sem `91`/`HB` (141/181 só em runs anteriores, §130).
- `OBSERVAÇÃO` (serialização vs payload): os frames do cliente `0x64`→`0x65` só chegaram em runs com `D4_LAST/D4_LAST2` (0x3C/0x3D); nos runs sem `probe` no timeout (100 s) o `0x22C0D4` nem foi alcançado (só 4 `NT_WRITEFILE h=0x60` e 60 `WREQ`, último RIP na VM do vgc). `HIPÓTESE`: o orçamento de 100–200 s não basta para a VMProtect chegar à 1ª leitura do pipe (`NtReadFile 0x98`) antes do watchdog; ou a VM do vgc executa arautos de 1.296 syscalls/100 s mais lentos que o esperado.
- **`rktrace None`**: o `trace_fwd.py` só imprime `rktrace` (tamanho) no `RESULT`; o arquivo `/tmp/opencode/vgc.rktrace` foi gravado e validado manualmente (`rktrace.py` rc=0, 65 MB/2M steps). O campo `rktrace None` no RESULT é inconsistente com `os.path.getsize(rk)` no mesmo print — **corrigir no `trace_fwd.py` na próxima passada**.
- **BLOQUEIO**: sem `91`/`HB` no log decifrado; falta o vgc alcançar a leitura pós-handshake do pipe e completar o `91` (session) e o `HB`.

`PRÓXIMO`: (1) diagnosticar a `rktrace None` do RESULT (caminho `rk` no `trace_fwd.py`); (2) rodar com `WALL_WATCHDOG` maior (≥ 400 s) e `RKSTEPS` grande o suficiente para ver se `91`/`HB` saem antes do watchdog; (3) reduzir custo da VM (fast-path `_h_vex128`/aux para instruções VM comuns — `imul`/`and`/`mov [rsp+…]` já nativas do Unicorn, medir taxa sys/s e IPC).

### Atualização 2026-12-28 (132) — REGRESSÃO ACHADA E CORRIGIDA: `NtCreateFile(\??\vgk)` voltou a **SUCCESS** (default `0x0`, era `0xC00000CB`); com isso o vgc volta a: `NT_IOCTL 0x22c028/0x22c00c` → `clone3` (0x1235/0x1236/0x1237) → `THR_SWITCH block='clock_nanosleep'` → `THR_SWITCHED`; RKTRACE sink reescrito (context_save + DELTA inline) 2× mais rápido e 3M records validados

`FATO` (diagnóstico):
- Depois da troca do módulo (`/tmp/opencode/vgc_trace.py` → symlink para `lwk-tools/unicorn_vgc/vgc_trace.py`, ~15:40), todos os runs `boot-154416..164636` NÃO tinham `NT_IOCTL`/`NT_IOCTL_D4`/`CLONE3_THREAD`/`THR_SWITCH` e terminavam em ~23 s com `StopReason.DONE exit 231` (só 7 `NT_WRITEFILE h=0x60`). Diferença decisiva em `NT_CREATEFILE`: runs antigos (`boot-152402`, `143430`, `143850`) mostravam `NT_CREATEFILE name='\\??\\vgk' status=0x0`; os novos, `status=0xc00000cb` (default `NT_CF_VGK_STATUS or "0xc00000cb"` no módulo repo vs `0x0` no copy antigo). Com falha no CreateFile o vgc **não entra no caminho do dispositivo** — nada de D4, 141/181, clone3 ou leitura `NtReadFile 0x98`. (Logo, o "preso na VM" era falso: era o caminho pulado.)
- Correção (`lwk-tools` `3834723`): default `NT_CF_VGK_STATUS or "0x0"`; run `boot-164924` (com `NT_CF_VGK_STATUS=0` explícito) volta a mostrar `NT_CREATEFILE status=0x0` → `NT_IOCTL 0x22c028` → `0x22c00c` → 7× `NT_WRITEFILE h=0x60` → `CLONE3_THREAD 0x1235/0x1236/0x1237` → `THR_SWITCH block='clock_nanosleep'` + `THR_SWITCHED to=0x3bf3c/0x3c16c` → `THR_SWITCH block='wait_r_slice'`; aí o wrapper `/tmp/opencode/trace_fwd.py:lr()` quebrou em `UnboundLocalError: dd` (corrigido no staging: `dd = b''` antes do try) — crash do wrapper, não do motor.

`FATO` (RKTRACE — pedido "acelerar o rktrace, unicorn faz 1.5M/s"):
- Microbenchmark Unicorn 2.1.4: `UC_HOOK_CODE` no-op = **~1.9M insn/s**; `reg_read` = 2.4 µs; `context_save()` = 3.0 µs; `mem_read` = 1.6 µs. O custo real do tracer era **17 `reg_read`/passo (~40 µs) + StepRecord/dict/encode**, não o Unicorn.
- Novo `_RKTraceSink` (`lwk-tools` `6d0a943`+`72cf7f0`): (a) DELTA inline com `struct.pack` e cache de opcode por RIP (o VM repete blocos); (b) GPRs+EFLAGS lidos de **um** `bytes(uc.context_save())` (formato x86_64 verificado: GPRs em 40..160 na ordem rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8..r15; EFLAGS em 176); (c) FULL canônico (`rktrace.encode_record(step, None, True)`) a cada 1024 passos, bloco sempre começa com FULL (valida com `rktrace.RKTraceV2Reader`).
- Medido: micro-teste 37 269 steps/s (antes 15k); run real `boot-165441`: `RKTIMING 400k t=9.1s (22k/s)` vs 17.6 s (11k/s) antes; 400k→800k 7.4k/s; a 3M steps = 1.4k/s (o custo por passo cresce com o trace — `self._prev`/lista + hook). RKTRACE `boot-165441`: 3 000 000 records, 97 MB, `lwk-tools/rktrace.py` rc=0; termina `TIMEOUT wall_watchdog` 150 s, `sys 21` (só 21 syscalls: ficou na VM antes do 1º `NT_WRITEFILE`, último RIP `0x565305bc4` = corpo virtualizado).
- `boot-165059` (320k→1.8M steps, 200 s, sem a troca do sink): `RKTIMING 400k 17.6 s (11 369/s)` → 800k 3857/s → 1.8M 1463/s; sem `NT_IOCTL`/`CLONE3` até 150 s (VM).
- `FATO`: `SNAP_THREADS blocked=[…]` aparece; `THR_SWITCHED` confirmam que o scheduler cooperativo aplica o contexto (`d2f8c25`, `thr_switches` no RESULT).

`OBSERVAÇÃO`/`BLOQUEIO`:
- Com o CreateFile corrigido o vgc entra no caminho do dispositivo, mas a VMProtect do vgc executa ~10^5–10^6 instruções por operação; com `RKTRACE` ligado o custo/instrução (~30–50 µs) limita a taxa e o watchdog corta antes do próximo syscall (21 syscalls em 150 s). Sem `RKTRACE` o vgc chega rápido ao 1º `NT_WRITEFILE` (ver `boot-164924`: 7 WRITEFILE + clone3 + THR_SWITCH em <45 s).
- Ainda **sem `91`/`HB`** no log decifrado; `141`/`181` só em runs antigos (com `D4_LAST/D4_LAST2`). O `RESULT` do staging ainda imprime `rktrace None` — causa: no `trace_fwd.py`, a variável `rk` é `os.environ.get('RKTRACE','') or None`, mas o print usa `os.path.getsize(rk) if rk and os.path.exists(rk) else None`; com `RKTRACE` setado deveria imprimir o tamanho — **verificar a ordem (print antes do close?)** na próxima passada.

`PRÓXIMO`: (1) rodar **sem RKTRACE** (`RKTRACE=`) + probe com watchdog maior para ver se 91/HB saem no log decifrado (o RKTRACE não é necessário para o handshake; é para o artefato); (2) com RKTRACE, só gravar a janela relevante (probe-start / `EXEC_PROBE_RIP`) para reduzir custo; (3) investigar por que 3M steps = 1.4k/s (custo cresce: `_prev` lista, `self._opc` dict por RIP com 65536 entradas) e otimizar o `_h_rktrace`; (4) corrigir o `rktrace None` do `trace_fwd.py` (staging).

### Atualização 2026-12-28 (133) — RKTRACE viável: hook C (`uc_fast_hook.c`) + encoder C (`fast_rk_encode`) + VEXFAST → **~1,0M steps/s no run real** (119,7M records em 120 s, 3,9 GB, `rktrace.py` rc=0)

`FATO` (gargalos medidos, culpa do hook Python — confirmado):
- Unicorn puro (sem hook) ~200M insn/s; `UC_HOOK_CODE` Python no-op ~1,9M/s; hook Python + sink `put` ~106k/s; run real com hook Python 1,4k–22k/s.
- Profile do `_fast_drain` (Python): 475 712 records em 3,14 s, 2,6 s no loop Python (`struct.pack`/`unpack_from`/listcomp) → ~150k rec/s. **Era o encode Python o gargalo**, não só o callback.

`FATO` (código, `lwk-tools` `7d09eba`, `33dcb61`, `ee98824`, `1a3bce8`):
- **`uc_fast_hook.c`** (`libuc_fast_hook.so`, gcc -O2): `UC_HOOK_CODE` em C grava no ring `(rip, size, 16 GPRs, eflags, opcode[16])` — layout do `uc_context_save` verificado: GPRs u64 5..20 (rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8..r15), eflags u64 22; opcode via `uc_mem_read` em C. Símbolos do libunicorn injetados por `fast_hook_set_syms` (binding Python carrega `RTLD_LOCAL`); contexto via `uc_context_alloc`.
- **`fast_rk_encode`** (encoder C, RKTRACE V2): FULL a cada 1024 e no início de bloco, DELTA com mask/meta/flags/tid, header de bloco `<IIQ>`; **43,8M rec/s** (475 712 records em 0,011 s); saída decodificada por `RKTraceV2Reader` e `iter_rktrace_light` (**corrigido**: todo bloco começa com FULL; antes o `iter_rktrace_light` recusava).
- **`_RKTraceSink` modo `RKTRACE_FAST=1`** (+ `RKTRACE_RING_RECORDS`, default 1 048 576): flush em ring/2 via callback C→Python; drain usa `ctypes.string_at` + `unpack_from` (evita indexação ctypes ~0,3 µs/elemento) — fallback Python mantido.
- **VEXFAST (`fast_vex_set`/`fast_vex_add`)**: os **8 047** hooks `UC_HOOK_CODE begin=a end=a` para `_h_vex128` tornavam a emulação O(n_hooks)/instrução: com `aux_simd=True` 42 416 steps em 1,62 s (**26k/s**) vs 0,19 s (**226k/s**) com 1 hook C + busca binária (callback Python só nos 0,02% VEX executados). Substitui os 8k hooks quando `libuc_fast_hook.so` existe.
- Impacto do RKTRACE fast: `boot-173906` (300 s, sem VEXFAST) 8 780 100 records/300,8 s = 29k/s; **`boot-185945`** (120 s, com VEXFAST + RKTRACE_FAST): **119 743 234 records / 120,1 s = 997k steps/s** (3,9 GB, 122 088 blocos, `rktrace.py` rc=0), `VEXFAST dispatcher n=8047 (single C hook)` e `RKFAST enabled ring=1048576 records` no trace.
- Micro-teste sintético: 2M steps em 1,27 s = **1,57M steps/s** com **1 572 864 records** gravados antes do watchdog (2 000 000 no close), `rktrace.py` rc=0.

`OBSERVAÇÃO`/`BLOQUEIO` (estado real, honesto):
- **Ainda não houve `141/181/91/HB`** no log decifrado; o run `boot-185945` (o único com RKTRACE fast + VEXFAST completo, 120 s) ficou no **ping-pong de `clock_nanosleep` (230: 2769) / `clock_gettime` (228: 1378)** entre as threads 0x1234/0x1236 (92 `THR_SWITCH`, 5 143 syscalls), log decifrado com `90: 583926937`, `232: 87 ; ; 413`, `215:` — **sem D4**. A D4 (que em runs sem RKTRACE apareceu em `boot-165826`/`boot-172249`) exige o thread 0x1235 sair do `wakeup_again_block`/esperar o evento real do wineserver.
- `boot-172724` (sem synth, `WAKEUP_SYNTH_CHILD=0`) terminou em watchdog 240 s com 389 353 syscalls (quase tudo nanosleep) — o synth é necessário acordar o 0x1235; o gate 1×/cookie (`4725699`) evita o loop de 43 wakeups mas deixa o 0x1235 parado na 2ª espera.
- `rktrace None` no RESULT: quando `RKTRACE` não é setado; com RKTRACE setado o RESULT mostra o tamanho (`rktrace 3908560782`).
- Disco: o trace de 120 s ocupa 3,9 GB (`/` em 95%, 22 GB livres) — apagar após validar; para rodar até o FIM (handshake) com RKTRACE usar `RKTRACE_RING_RECORDS` menor e/ou `RKSTEPS` limite.

`PRÓXIMO`: (1) dar "evento real" ao 0x1235 após o gate (deixar o select re-armado responder pelo wineserver real quando o probe escrever, ou liberar 1 wake por nova armação de select com `0x1d` re-enviado) para chegar à 2ª D4 → `141/181/91/HB` **com** RKTRACE_FAST ligado (1M/s permite); (2) apagar `/tmp/opencode/vgc.rktrace` (3,9 GB) e validar o do run do handshake; (3) registrar os números finais e a evidência no doc.

### Atualização 2026-12-28 (134) — Seed das threads do snapshot corrigido (FS_BASE/GS_BASE/EFLAGS/MXCSR estavam sendo descartados → crash ntdll.so 0x16917 `[0x1c]`); 1ª D4 alcançada com seed (`boot-191654`, 47 218 syscalls, sem crash) e `NtReadFile h=0x94` (não 0x98) → frames 0x64/0x65 passam a ser entregues também para handle `0x94`

`FATO` (correções, `lwk-tools` `10d3cdf`, `e883a8b`, `db33318`, `b0a931e`, `477caf0`):
- **`_thr_seed_snapshot_threads`**: o dict `ctx` só copiava chaves em `_REG_IDS` (GPRs) — `fs_base`/`gs_base`/`eflags`/`mxcsr` do índice (snake_case) eram descartados; ao acordar um thread semeado, o `FS_BASE` era o do thread atual → libc com TLS errado → `UNMAPPED_ACCESS 0x1c` em `ntdll.so 0x16917`. Agora `FS_BASE`/`GS_BASE`/`EFLAGS`/`MXCSR` vêm no ctx (TLS preservado) e o seed foi **religado** (`b0a931e`).
- **`NtReadFile` (stub 0x06)**: entrega de frames `0x64`/`0x65` era só para `h == 0x98`; `boot-191654` leu com **`h=0x94`** → aceitar `h in (0x94, 0x98)`.
- **`WAKEUP_SYNTH_CHILD`** default 0 (`db33318`): o synth do wake-up do fd 105 atropelava o wake_up real do wineserver (`UFDP_READ fd=105 n=16 data=4ce93300010000000001000000000000` em `boot-143430`); o synth respondia `signaled=1` antes do server → loop de re-select (158 selects em `boot-190841` vs 1 em `boot-143430`).
- **`WAKEUP_SYNTH` gate revertido** (`477caf0`) — o gate `wakeup_again_block` deixou o 0x1235 parado; sem o gate a 1ª D4 é alcançada de novo (`boot-190341` linha 907, `boot-190841` linha 919, `boot-191654` linha 639).

`FATO` (runs, estado honesto — **ainda sem 141/91/181/HB**):
- `boot-191654` (seed ON + FS_BASE fix, 150 s): **sem crash**, `SNAP_THREADS` 3 threads, 47 218 syscalls, **1ª D4** (`NT_IOCTL_D4 in=…F1181F32 out=…3c`, linha 639) → `NT_CREATEEVENT 0x3000` → `SENDMSG` SCM_RIGHTS → **`NT_READFILE h=0x94`** (linha 1274) → watchdog 150 s. Como o stub de frames só atuava em `0x98`, nenhum frame foi entregue.
- `boot-190841` (seed ON, `WAKEUP_SYNTH_CHILD=1`): 1ª D4 linha 919 + 36× `WAKEUP_SYNTH` loop + `THR_SWITCH ufdp_read_timeout`; watchdog 151 s; log decifrado `vgc_2026-12-28_19-03-48.log`: `90: 584163692` (sem 232/215 desta vez).
- `boot-190341` (seed ON, gate revertido): 1ª D4 linha 907, 149 `SEL_COOKIE`, 36 `WAKEUP_SYNTH`, watchdog 180 s; log `vgc_2026-12-28_19-03-48.log`? (sem 141/181).
- `boot-192014` (seed ON + FS_BASE fix + `h in (0x94,0x98)` + `WAKEUP_SYNTH_CHILD=0`): **não chegou à 1ª D4** — 22 450 syscalls (16 079 `clock_nanosleep` + 5 345 `clock_gettime` = ping-pong 0x1236..0x123a), watchdog 150 s; `THR_SWITCH ufdp_read_timeout` do 0x1235 na linha 615. `OBSERVAÇÃO`: a chegada à D4 é **flaky** (depende do timing do 32º-wake vs probe); `boot-191654` chegou, `boot-192014` não.
- `ws_stderr` real: em `boot-143430` (BOM) o wineserver faz **1** `select(009c, cookie=10033e94c)` → PENDING → probe (`0124`) faz `write(handle=0034, data={65,…})` → `select() = 0 signaled=1` → vgc lê `fd=105` 16 B reais → `NtReadFile 0x98` → 0x65 → 2ª D4 → 141/181. Em `boot-190841` o `0114` re-envia `select()` 158× antes do probe (por causa do synth) — o `select() = 0` até aparece (linha 49169, igual), mas o vgc já está no loop de re-select.
- `FATO`: `_RKTraceSink` C fast (hook + encoder + VEXFAST) validado de novo no sintético: 2M steps em 1,27 s = 1,57M steps/s, `rktrace.py` rc=0 (`boot-185945` real: 119,7M records/120 s, 3,9 GB, rc=0 — apagado p/ liberar disco).

`BLOQUEIO`/`PRÓXIMO`: com `h in (0x94,0x98)` o run precisa (a) chegar à 1ª D4 (flaky — melhorar a cadência: wake só após o 32º sleep funcionou em 191654; alternativa: wake imediatamente quando o select do vgc foi enviado ao wineserver real e o probe conectou), (b) ler `NtReadFile h=0x94` e receber 0x64/0x65 → 2ª D4 → 141/181; depois 91/HB. Só então rodar a janela do handshake com `RKTRACE_FAST=1 RKTRACE_RING_RECORDS=1048576 VEXFAST` e validar `/tmp/opencode/vgc.rktrace`.

### Atualização 2026-12-28 (135) — Remedição P0 da auditoria (W24–W30) antes de retomar o goal

`FATO` (commits `lwk-tools` `1e66ccd`, parent `ed5e8e6`; aceitação em `--selftest` W24/W25/W26/W27 = PASS):
- **W24 (strict não fabrica memória)**: removido o caminho `self.config.strict and os.environ.get("LWK_MODEL_NOTCAPTURED") == "1"` que mapeava página de zeros em `NOT_CAPTURED`; `RunConfig.allow_model_pages` (default `False`) é o único opt-in diagnóstico (tag `MODEL_NOT_CAPTURED`, contador `model_pages`); `fidelity_block()` passou a contar `model_pages` → `memory_provenance = strict_with_model_pages` (nunca `strict`); `run_boot.sh` não exporta mais `LWK_MODEL_NOTCAPTURED=1` por default (`ALLOW_MODEL_PAGES=0`). Teste: `W24_strict_no_env_synthetic` (PASS).
- **W25 (motivo de parada ≠ sucesso administrativo)**: `thr_switch_limit` e o `emu_stop` do watchdog passam a reportar `StopReason.TIMEOUT` (nunca `DONE`/`COMPLETED`); `trace_fwd.py` imprime `EXPERIMENT_STATUS runner_status=OK execution_status=<reason>` e retorna exit 6 quando `r.reason is not COMPLETED` (RUN trunca/para antes: exit ≠ 0). Teste: `W25_limits_not_completed` (PASS).
- **W26 (integridade do snapshot)**: `snapshot_identity()` (content hash) agora inclui os contextos de thread em `index.json` (`threads`), separando dois snapshots commesma memória/regs iniciais e threads diferentes; `_mk_snap` dos testes carrega `strict: true`. Teste: `W26_snapshot_identity_threads` (PASS). Os itens SNAP-06..SNAP-14 do dumper (ptid/signal, exceções engolidas, caminho absoluto, orçamento de disco, escrita atômica do index.json) ainda estão pendentes como P1.
- **W27 (proveniência explícita)**: `WineBoundary.classify()` só usa `detail["origin"]`; resultado HANDLED sem tag devolve `UNTAGGED_ORIGIN` (não se disfarça de `DETERMINISTIC_MODEL`); `handle()` embrulha `_handle_inner()` e aplica `_origin_for()` (mode `wakesynth/synthetic_eof/zero_status/wakeup/syn_reply` → SYNTHETIC; `host` → HOST_DEPENDENT; `wineserver_real` → REFERENCE_VERIFIED; resto → DETERMINISTIC_MODEL). Teste: `W27_origin_explicit` (PASS).
- **W28 (contrato record/replay)**: `trace_fwd.py` ganhou `seq` monotônico nos eventos; replay rejeita (3) ordem não monotônica/divergência, captura sem requests (`ReplayDivergence`), leitura maior que o buffer (REP-05), EAGAIN de leitura agora é gravado, e retorna 5 se o registro não for consumido inteiro (REP-06); o resultado de escrita (`ret`) segue no log (`WREQ ... ret=`) — o registro do resultado de escrita como verificação ainda é parcial (`REP-03`).
- **W29 (estado de CPU)**: `_ctx_regs`/`_ctx_apply` agora salvam/restauram `XMM0..XMM15` (a docstring dizia e não o fazia); varredura completa de x87/YMM não foi demonstrada (risco conhecido).
- **W30 (limites globais / classificação)**: ver W25; conteúdo do laço `Machine.run` ainda reinicia o `timeout` por chamada `emu_start` (SCH-04) — correção de orçamento global fica pendente.
- **Scheduler**: adicionados `Machine.scheduler_invariants()` (pronto∩bloqueado, thread morta na fila, tid atual registrado) e contador `stats["synthetic_wakes"]` para wake famoso/heurístico (tag SCH-02). A validação do scheduler com programa próprio (SCH-01..04) segue como P1.
- **Wrappers (`real/`)**: `run_boot.sh` sem `pkill` global fora do escopo, `RUN_ID` único (`boot-HHMMSS-$$`); `snap_and_trace.sh`: `WSPID=$!` (não `pgrep|head`), `.so` do waiter por run (`$SNAP/waitsnap_vgc_$RUN_ID.so`), `mkdir` não reusa diretório, `RKTRACE` declarado porém ausente/vazio falha com exit 4 (RUN-13).
- **Pendentes (P1/P2, não feitos)**: W31 (ownership/cleanup único de recursos), W32 (reuso acidental de artefatos — parcial), W33 (equivalência encoders Python×C), W34/W35 (instrumentação separada; monkey patches), W36 (runner único/orquestração), W37 (config tipada/imutável + 39 env vars), W38/W39, SNAP-06..14, REP-03 completo, alinhamento do probe fora da validação genérica (P1 §12).

`FATO` (aceitação final, `lwk-tools` `296a4a8`): `PYDEPS_PATH=/tmp/opencode/pydeps python3.10 vgc_trace.py --selftest` → **109 PASS / 0 FAIL / 0 SKIP** (o travamento anterior estava em `B11_timeout`: o laço cooperativo reiniciava o `timeout` a cada `emu_start` — corrigido com orçamento global de tempo, SCH-04/W30; fixtures C04/C05 e H10 ajustados ao `strict:true` e à origem explícita). O goal (handshake 141/91/181/HB) **não avançou** nesta rodada.

### Atualização 2026-12-28 (136) — PATCH [1] P1/P2 parcial + decisão de migrar para QEMU Linux User (pausa do Unicorn)

`FATO` (commits `lwk-tools` `4e2627a`, parent `43f8ae7`):
- **Auditoria da build Wine** (`unicorn_vgc/diagnostics/wine_build_audit.py` → `wine-build-audit.json`): `wineserver` = Wine 11.23 (build_id `23059393068ac4546a95583aaf92ea9000837250`, sha256 `3c3b…`), `wine` = `wine-11.23 (Staging)` (build_id `f2846406ad6dfa93966f0ea7fac36afbdab30cfb`), `ntdll.so` literal `wine-11.23` (build_id `6680a63fe1362724f1479111cd89a70b4d472e37`), `win32u.so` build_id `f0166cbd11eeb81fb1354f86a7b667ca55581d3a`; versões Wine/wineserver batem (11.23). Símbolos dinâmicos: `ntdll.so` importa `sendmsg`/`recvmsg` e exporta `wine_server_call`/`wine_server_send_fd`; `wineserver` importa `sendmsg`/`recvmsg` e tem `get_handle_fd`. **O transporte SCM_RIGHTS está presente nos dois binários** → a hipótese anterior (comentário do tracer) de que "o wineserver TERMUX não implementa o transporte de fds" **não é suportada pelos binários** (hipótese precisa de teste isolado; o comentário no tracer é falsa premissa).
- **Suíte A (Linux nativo)**: `tests/tracing/fixtures/linux` — `a01_socketpair.c` (A01/A02/A05/A06/A07/A08/A09) PASS; `a03_scm_rights.c` (A03/A04: SCM_RIGHTS entre processos + validação do fd recebido por fstat/ino) PASS.
- **Suíte B (Wine LWK, mesmo exe)**: `tests/tracing/fixtures/windows/wine_sync_pipe.c` → `wine_sync_pipe.exe` (B01–B09: eventos, timeout, multi-objeto, thread, named pipe, overlapped read, close enquanto pending, 100 repetições) rodando no bundle LWK: **9/9 PASS** (`SUITE_B_ALL_PASS`, rc=0).
- **Suíte D (integridade do tracer)**: `diagnostics/test_matrix.py --suite tracer` → **D01–D10 10/10 PASS** (op não implementada para; NOT_CAPTURED em strict falha sem fabricar; evento sintético tem proveniência SYNTHETIC; timeout=StopReason.TIMEOUT; instruction limit não é COMPLETED; captura não-strict rejeitada; snapshot corrompido rejeitado; trace binário truncado→TRACE_TRUNCATED; cleanup error exposto; watchdog não é COMPLETED).
- **P1.01** fd table: `_fd_kind()` (real/modeled/unknown), `socketpair` sintético marcado `modeled_socketpair` + `modeled_fds`/origem SYNTHETIC, `fd_table_consistent()`. **P1.02** `sel_ctl_synth` origem explícita SYNTHETIC + contador `synthetic_ops`/`synthetic_op_kinds`. **P1.03** contagem de sintéticos no `handle()`; **P1.04** `provenance_breakdown()` com as 7 categorias (NATIVE_OBSERVED/HOST_FORWARDED/RECORDED_REPLAY/MODELED/SYNTHETIC/UNSUPPORTED/UNKNOWN) em `fidelity_block()` e no report.
- **W31** `WineBoundary.close()` fecha `_ufdp`, `_ws_fwd` e `_ws_pending_fds` (idempotente, erros em `cleanup_errors`). **W35** hooks públicos `io_read/io_write/io_writev/io_recvmsg` no `WineBoundary`; `real/trace_fwd.py` usa os hooks (sem monkey-patch dos métodos privados). **W37** `ExecutionConfigView` imutável no report (`execution_config`).

**PENDENTE (marcado no checklist do PATCH [1])**:
- [ ] Suíte C (Wine oficial 11.23 upstream): QEMU/bundle oficial não instalado; testar o mesmo `wine_sync_pipe.exe` com o wine upstream quando disponível (matriz diferencial B×C incompleta).
- [ ] Auditoria diff `wine-11.23.tar.xz` upstream × bundle (não baixado; `wine_build_audit.py --upstream <tree>` pronto).
- [ ] W33 equivalência encoders RKTRACE Python×C; W34 instrumentação separada da execução; W38 extração de componentes; W39 benchmarks reproduzíveis.
- [ ] SNAP-06..SNAP-14 (ptid/signal no dumper, exceções, caminho absoluto, orçamento de disco, index.json atômico).
- [ ] REP-03 completo (resultado de escrita como verificação no replay); REP-07 replay com fs autossuficiente.
- [ ] Testes de estabilidade 1.6 (30×/100×, memória, fd leak, p95) — só 3× da suíte A e 1× das B/D rodou.
- [ ] SCH-01..03 validação do scheduler com programa próprio; `--selftest` com Unicorn ficou interrompido nesta rodada (último PASS completo 109/0 em `296a4a8`).

`DECISÃO (usuário, 2026-12-28)`: **pausar o tracing via Unicorn e migrar para QEMU Linux User (TCG + tradução de syscalls, plugin de instrução → exportador RKTRACE)**. O `WineBoundary`/`_CoopThreads`/`WAKEUP_SYNTH`/`pidfd_getfd` saem do caminho crítico; `vgc_trace.py` passa a ser referência de análise localizada; `rktrace.py` e o comparador são reutilizados. Primeiro protótipo: `qemu-x86_64 -plugin libexeclog.so` num `ipc_fixture` próprio (threads, socketpair, SCM_RIGHTS, waits, timeouts, memória compartilhada) — comparar nativo×QEMU; depois `wine_sync_pipe.exe` sob Wine (oficial e LWK). Ordem/contingência da seção 6 do patch: fixture Linux falha → investigar QEMU; Linux ok, Wine oficial falha → compatibilidade; oficial ok, LWK falha → patches TERMUX; não voltar a implementar sendmsg/scheduler/wakeups no tracer. `OBSERVAÇÃO`: `qemu-x86_64` não está instalado nesta máquina (`which qemu-x86_64` vazio) — primeiro passo da migração é instalar o QEMU (ou verificar se há pacote/source disponível).

### Atualização 2026-12-28 (137) — PATCH [1] prova de conceito QEMU Linux User (P1.1–P1.5, P1.6 anexo)

**Ambiente.**
- `FATO`: `qemu-user` 8.2.2 do Ubuntu **não tem TCG plugins** (`-plugin` ausente; `nm` sem `plugin_*`). Foi compilado `qemu-x86_64` 8.2.2 dos fontes em `/tmp/opencode/qemu-src` com `--enable-plugins --target-list=x86_64-linux-user` (binário `/tmp/opencode/qemu-src/inst/bin/qemu-x86_64`, plugins `inst/plugins/libexeclog.so` etc.). `qemu-user` do apt pode ficar (não interfere).
- `FATO`: disco liberado — removidos `goal-tests/runs/boot-*` (168 dirs de snapshots GDB) e `strict-*` (14), e `/tmp/opencode/vgc_snap_trace` (13G, 44k arquivos); mantidos `boot-143430` (referência), `boot-195916` e todos os `trace/`. **~105–112 GB livres** em `/` (era 5 GB).

**P1.1–P1.3, P1.5 — fixture Linux próprio** (`lwk-tools/tests/tracing/fixtures/linux/ipc_fixture.c`, F01–F09: `clock_nanosleep`/`clock_gettime`, pthread+futex 4000 atômicos, condvar, `socketpair`, `SCM_RIGHTS` entre threads, `eventfd`+`poll`, `MAP_SHARED` anon, `MAP_SHARED` file, `pipe2(O_CLOEXEC)`):
- `FATO`: nativo × QEMU (`check_qemu.py`): linhas funcionais **iguais** (`functional_equal=true`), rc=0 nos dois; `libexeclog.so` sob QEMU: 711.436 eventos, 15.008 PCs distintos, 117.514 stores, 163.756 loads (`lwk-tools/unicorn_vgc/qemu/check_qemu.py --fixture /tmp/opencode/ipc_fixture`, JSON em `/tmp/opencode/qemu-check.json`). **Sem resultados sintéticos**, sem helpers de fd/sched/wakeup.
- `OBSERVAÇÃO`: tempo nativo 0.05 s; QEMU+execlog ~1.0 s; QEMU+`librktrace` 0.17 s (RSS 14 MB) — nativo ~ 20× mais rápido, mas não há Python handler por syscall.

**P1.4/P1.5 — aplicação Windows própria sob Wine** (`wine_sync_pipe.exe` suíte B, prefix `/tmp/opencode/wine_matrix_prefix`, bundle LWK Wine 11.23, rodando como `debugger`):
- `FATO`: sob `qemu-x86_64` + `libexeclog.so`: **B01–B09 9/9 PASS, `SUITE_B_ALL_PASS`, rc=0**, linhas funcionais **iguais** ao nativo (`check_qemu.py --wine-prefix ...`, JSON `/tmp/opencode/qemu-check-wine.json`); plugin: 376.179 eventos, 14.937 PCs, 38.671 stores, 93.384 loads.
- `FATO` (**PATCH §9 confirmado**): sob QEMU, o Wine executa `wine-preloader` → `execve` de `wine`/`wine-preloader` (i386/x86_64) e ainda um segundo `/usr/bin/wine` (wrapper do bundle); o plugin só vê o **primeiro processo** (`tids=1` nos 373.964 registros do `librktrace`, 80 syscalls só de entrada, syscalls típicos 89 `readlink`, 9 `mmap`, 10 `mprotect`, 257 `openat`, 5 `fstat`). Os processos filhos do Wine **não são instrumentados** → cobertura efetiva do Wine sob QEMU é incompleta sem um plugin que recarregue após `execve` ou um QEMU >= 10 com `qemu_plugin_read_register`.
- `OBSERVAÇÃO`: `qemu-x86_64 -strace` mostra os 3 `execve` (pid 742158): `lib/wine/i386-unix/wine-preloader`, `lib/wine/i386-unix/wine`, `lib/wine/x86_64-unix/wine-preloader`; o `wine_sync_pipe.exe` em si (PE) não passa pelo plugin (Wine carrega PE dentro do processo Wine nativo/instrumentado — o preloader é quem executa).

**P1.6 (anexo) — exportador RKTRACE demonstrativo** (`lwk-tools/unicorn_vgc/qemu/librktrace.c` → `qemu_steps_to_rktrace.py` → `rktrace.py:RKTraceV2Writer`):
- `FATO`: `-plugin librktrace.so,path=out.rkq` emite stream de 40 B/registro (`seq, vcpu, kind∈{insn,syscall,sysret}, opcode[16], rip`) com cabeçalho `RKTQ`. Conversão em RKTRACE V2 via `RKTraceV2Writer` (663.570 registros, 649 blocos, 15.079 RIPs, 5 tids) e leitura canônica (`RKTraceV2Reader`/`iter_rktrace_light`) OK. **Limitação honesta**: a API de plugins do QEMU 8.2 **não tem `qemu_plugin_read_register`** (só ≥10); GPRs/flags não são capturados → `metadata = RK_META_NO_REGS|NO_FLAGS` (bit 0/1), `available_fields` = rip+opcode+tid+kind. Não é o objetivo desta rodada ("não importa muito gerar RKTRACE"); fica como demonstração do contrato e do conversor.
- `FATO`: `rktrace.py` ganhou `validate_rktrace(path)` + CLI (`python3.10 rktrace.py file.rktrace` → JSON com records/blocks/full/delta/RIPs/tids ou `{"ok":false,"error":...}`).

**P1.7/P1.8**: divergências nativas×QEMU funcionais = 0 nas duas fixtures. Benchmark acima. Estabilidade 30×/100× e P1.9 (descontinuar `WineBoundary`) **não feitos**.

`FATO` (arquivos novos, não commitados ainda no momento de escrever): `lwk-tools/unicorn_vgc/qemu/{trace_qemu.sh,check_qemu.py,librktrace.c,qemu_steps_to_rktrace.py}`, `lwk-tools/tests/tracing/fixtures/linux/ipc_fixture.c`, `lwk-tools/rktrace.py` (`validate_rktrace`).

### Atualização 2026-12-28 (138) — identidade do processo no execve, upstream 2024 e `-qemu-children` (QEMU 8.2)

`FATO` (identidade do processo, run real do Wine LWK sob QEMU):
- Mesmo PID `750559`: `comm=qemu-x86_64`, `exe=/tmp/opencode/qemu-src/inst/bin/qemu-x86_64` → 0,5 s depois `comm=wine`, `exe=/mnt/lwk/runtime/native-bundle/lwk-wine-0.1.0/lib/wine/x86_64-unix/wine-preloader`. **O processo inteiro sai do QEMU no `execve`** (não é só o plugin que para).
- `strace -f -e execve` (run nativo): o `bin/wine` executa `i386-unix/wine-preloader` → ENOENT → `i386-unix/wine` → ENOENT → `x86_64-unix/wine-preloader` (ok) → `wineserver` (fork+exec: `clone3(CLONE_VFORK=posix_spawn)` → `execve(wineserver)`) e cada `wineboot.exe`/`winedevice.exe` é um **novo** `execve` do x86_64-preloader. Com QEMU sem `-qemu-children`, todos esses execve rodam fora do QEMU e sem plugin (`tids=1`, 80 syscalls só de entrada no `libexeclog`).
- Fonte 8.2: `linux-user/syscall.c` `do_execv()` → `safe_execve()` (comentário: "the process leaves QEMU's control").

`FATO` (upstream, patchew QEMU):
- Noah Goldstein, `[PATCH v2] linux-user: Add option to run execve'd programs through QEMU` (2024-10-02, v1 2024-08-30; discussão 2024-10-30/11-06 com Richard Henderson): `-qemu-children` (env `QEMU_CHILDREN`) re-executa o próprio qemu com o mesmo argv no `execve`, para plugins continuarem nos filhos; Henderson pediu tratar `is_proc_myself` e `-execfd` (AT_EMPTY_PATH). **Não incorporado ao QEMU 8.2** (nem encontrado em 9.x; `strings` dos binários 8.2 sem `qemu-children`).

`FATO` (implementação local em `/tmp/opencode/qemu-src/qemu-8.2.2`, fora do repo; binário `/tmp/opencode/qemu-src/inst/bin/qemu-x86_64`):
- Aplicado `-qemu-children` + `QEMU_CHILDREN` (main.c: `qemu_dup_for_children`, `qemu_argc/argv`; syscall.c: `argp = qemu_argv + guest_argv`, `exe = qemu_argv[0]`) e um pre-check: se o alvo do guest não existe (probe de `i386-unix/wine-preloader` ausente no bundle LWK), faz o `execve` comum (sem re-exec do qemu) para o Wine receber o ENOENT e cair no fallback x86_64 (sem isso o qemu re-exec engole o ENOENT e o Wine sai rc=1).
- **Funciona** para exec chain simples: `/bin/sh -c '/bin/echo chain'` → plugin instalado nos 2 processos (sh e echo, arquivo `path=...{pid}.rkq` por processo); `fork_probe` (`fork`+`execl` absoluto) também; `-qemu-children` + `/bin/true`/`/bin/echo`/`ipc_fixture` todos rc=0.
- **Wine LWK com `-qemu-children`**: o plugin instala em ~9–10 processos (wine-preloader 8×, wineserver 1×, daemons `services.exe`/`winedevice.exe`/`svchost.exe`/`plugplay.exe` aparecem no `ps` como `qemu-x86_64 -qemu-children ...`), **mas** `wine_sync_pipe.exe` passa B01–B05 e o guest recebe **SIGSEGV** (`qemu: uncaught target signal 11`) ~4× → `rc=139`; com prefixo frio ou quente, com ou sem plugin; `-strace` mostra o segv logo após `arch_prctl`/`prctl(59)` no re-exec do wine-preloader (a única run 9/9 vista foi com binário intermediário, não reproduzida — provavelmente sensível ao `argv`/estado do preloader). Ou seja: **`-qemu-children` é o caminho, mas ainda não está estável com o preloader do Wine** (o re-exec do qemu a partir do preloader x86_64 quebra o startup; a causa provável é o reserva de memória/ASLR do preloader vs. novo processo qemu — a investigar).
- `OBSERVAÇÃO`: `librktrace` sem filtro é inviável nos daemons: 12 GB em 1,5 min (`.rkq` por instrução de services/winedevice/…); precisa filtro por binário/faixa ou modo `coverage`. `{pid}` no `path=` obrigatório com `-qemu-children` (senão dois processos escrevem no mesmo arquivo → streams corrompidos).
- `FATO` (arquivos): `lwk-tools/unicorn_vgc/qemu/librktrace.c` ganhou `{pid}` no `path=` e log `install pid=...`; `git -C lwk-tools status` tem essa modificação pendente (não commitada).

### Atualização 2026-12-28 (139) — QEMU Linux User: handshake `141/91/181/HB` do `vgc.exe` com tracing **só do vgc** (wine/wineserver reais, nativos)

`FATO` (mecanismo):
- `-qemu-children` (recriado do zero no `/tmp/opencode/qemu-src/qemu-8.2.2` apos a limpeza do /tmp; binario `inst/bin/qemu-x86_64` com `LWK_QCHILD_MATCH`/`LWK_QCHILD_EXACT`) + `LWK_QCHILD_MATCH=vgc.exe`: no `execve` do guest, se o basename do pathname **ou** algum argv (Wine passa o PE como argv) casa com `vgc.exe`, o qemu re-executa a si mesmo (plugin carregado); qualquer outro executavel (wine-preloader helper, wineserver, services.exe, winedevice.exe, ...) faz o `execve` normal -> **fica nativo, sem plugin**. Alvo do `execve` inexistente (probe i386-unix/wine-preloader) faz o `execve` comum (Wine recebe ENOENT e cai no fallback x86_64).
- Runner com guardrails: `lwk-tools/unicorn_vgc/qemu/run_trace_vgc.sh` (systemd scope `MemoryMax=2G MemorySwapMax=2G MemoryHigh=1500M`, `ulimit -f 3000000` = 3 GB por arquivo de saida, `timeout`).

`FATO` (run `final`, 2026-12-28 23:15–23:17, `libexeclog.so`):
- Prefixo descartavel `e2e-unicorn-run1/game/prefix` (copiado de `/mnt/lwk/prefix/lwk-riot`), host canonico `goal-vgk.sock` com `LWK_OVERRIDE_D4_FILE=/tmp/opencode/d4_override.txt` (linha 1 `00000000000000003C` = 1a chamada D4, linha 2 `native` = 2a), `LWK_TEST_CLEAR_E1368_MASK=0x01002400`.
- Sessao: `wineserver -k` → `wine cmd /c ver` → `vgk=RUNNING` → `lwkdev_client \\.\vgk 0x22C000` `ok=1 bytes=493` → vgc iniciado pelo runner (QEMU) → probe `VALORANT-Win64-Shipping.exe` (`lwk-probe-la.js`) conectou e enviou `0x64` (103 B) / `0x65` (1330 B).
- **O processo guest `vgc.exe` e o QEMU**: `pid 32518 comm=vgc.exe exe=/tmp/opencode/qemu-src/inst/bin/qemu-x86_64` (qemu re-exec'd com `wine-preloader ... vgc.exe`); `wineserver`/`winedevice.exe` do prefixo nativos (sem qemu/plugin). **Trace so do vgc.**
- Log `vgc_2026-12-28_23-15-56.log` decifrado: `90: ...`, **`141: la.vg.ac.pvp.net:8443;la2.vg.ac.pvp.net:443`**, `91:`, `181: 0 ; 42 ; 160 ; 488959936; 00000000-0000-0000-0000-000000000000`, **`HB: E000013A`**, `16: vgk`, `27: vgm.exe`, `28: 0`, `286: 0xe000013a`.
- Host `canon-host.log`: 2 chamadas `0x22C0D4` (`[D4_OVERRIDE] call=0 … applied 00000000000000003C`, `call=1 … left-native …3D`), 1a `in[12..15]=F1181F32`, 2a `F15A1F32` (mesmo par do nativo/Unicorn).
- Plugin (`libexeclog.so`, so o processo vgc): **27.492.365 linhas**, 2.381.519 stores, 6.138.952 loads, 84.159 RIPs distintos (1 vcpu/tid; o vgc tem 1 thread no execlog), 1,55 GB (excedeu o `ulimit -f 3 GB` nao; arquivo amostrado `execlog_head5MB.gz` em `/tmp/opencode/qv/final`; log cheio apagado para nao lotar o disco).
- `OBSERVACAO`: `librktrace.so` (nosso) ainda **nao** serve para sessoes longas: stream `.rkq` = 40 B/instrucao → 17 GB em ~25 s de vgc; alem disso o callback `vcpu_syscall_ret` (QEMU 8.2) derruba o guest (SIGSEGV deterministico em 5.509.382 insns/1199 sysret; sem o ret cb: 1.86M insns/659 syscalls sem crash). Com `LWK_RK_NORET=1` e filtro/coverage por faixa, o RKTRACE fica viavel. Registrado como pendente.
- `OBSERVACAO`: o `vgc` no prefixo **so com `sc start vgc`** (servico) nao recebe o 1o D4 antes do probe (o D4 chega quando o cliente conecta ao pipe); `D4_OVERRIDE` precisa da 1a linha `…3C` (o handler real devolve `raw=0`/`3D` na 1a chamada → B2).

`FATO` (evidencia de quebrou-sim/nao): `vgc_2026-12-28_23-15-56.log` (141/91/181/HB) e `/tmp/opencode/qv/final/` (`execlog_head5MB.gz`, `vgc_run.err`).

### Atualização 2026-12-28 (140) — RKTRACE V2 validado do `vgc.exe` (handshake 141/91/181/HB) **sob QEMU**, só o vgc no trace

`FATO` (run `rk3`, 23:22, `librktrace.so` + `LWK_RK_NOSYS=1`, `LWK_RK_MAXSTEPS=8M`, `TIMEOUT=45`, scope guardrail 2G/4G):
- `librktrace.so` corrigido para **trocar de arquivo por pid no primeiro write** (o filho forked do qemu, vgm.exe/`C:\...vgm.exe`, herdava o `FILE*` do pai e intercalava streams com `seq` repetido -> 5,48M seq jumps no run rk2; agora 0 jumps) e `LWK_RK_MAXSTEPS` (capa o `.rkq`).
- `qemu_steps_to_rktrace.py` corrigido: `seq = n` (falta que quebrava o bloco 2), para no primeiro `seq` não contínuo, opcode clampado em 15 B.
- **RKTRACE**: `/tmp/opencode/qv/rk3/vgc_handshake.rktrace` — 6.152.960 records, 6.009 blocos, 32.955 RIPs distintos, header V2 `x64`/`full_interval=1024`; lido por `RKTraceV2Reader` (`records 6152960`) e `iter_rktrace_light` (`6152960`); nenhum seq jump. `.rkq` fonte apagado (246 MB); log do run `vgc_handshake_log.bin/.txt` em `/tmp/opencode/qv/rk3/`.
- Log decifrado do mesmo run: `90`, `141: la.vg.ac.pvp.net:8443;la2.vg.ac.pvp.net:443`, `91:`, `HB: E000013A`, `181: 0 ; 42 ; 32 ; 488959936; 00000000-0000-0000-0000-000000000000`, `16 vgk`, `27 vgm.exe`, `28 0`, `286 e000013a`.
- Guest vgc sob QEMU (`qemu-x86_64 -qemu-children`, `exe=qemu-x86_64`, `comm=vgc.exe`); wineserver/winedevice nativos (sem plugin). `librktrace` nao captura GPRs (QEMU 8.2 sem `qemu_plugin_read_register`): `metadata = RK_META_NO_REGS|NO_FLAGS`; `kind=1` (insn) em todos os 6.15M records (syscall cbs desligados: o `vcpu_syscall_ret` do 8.2 derruba o guest — SIGSEGV deterministico em 5.5M insns; com `NOSYS` fica estavel).
- `OBSERVACAO`: o execlog de 90 s do mesmo vgc = 27,5M linhas / 84k RIPs / 1,55 GB (amostra 5 MB gz em `/tmp/opencode/qv/final/`); `librktrace` 8M steps = 246 MB `.rkq` -> 127 MB `.rktrace`. Custo aceitavel com `MAXSTEPS` + `ulimit -f`.

`FATO` (artefatos copiados para durar): `lwk-tools/out/qemu-vgc-handshake/vgc_handshake.rktrace` (+ `vgc_handshake_log.txt/.bin`, copia do log decifrado), fora do git (`out/*` ignorado).

`FATO` (guardrail): `run_trace_vgc.sh` agora roda em `systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=2G -p MemoryHigh=1500M` + `ulimit -f 3000000` + `timeout`.

### Atualização 2026-12-29 (141) — CORREÇÃO de escopo (§140): o trace do qemu é só preloader/ntdll.so/libc; o handshake vem de um `vgc.exe` NATIVO do serviço

`FATO` (reauditoria do run `rk3` e de runs novos, 00:24–00:36):
- O RKTRACE `lwk-tools/out/qemu-vgc-handshake/vgc_handshake.rktrace` (6.152.960 records) **não contém nenhum RIP de `vgc.exe`** (`0x564700000..0x5702ec000`, base do PE): 100% dos RIPs ficam em `0x55555555xxxx` (wine-preloader) e `0x2aaaabxxxxxx` (ntdll.so `0x2aaaab51f000..0x2aaaab5b3000`, libc 0x2aaaab30a000..0x2aaaab509000, ld-linux 0x2aaaab2b4000..0x2aaaab2f0000) — 192 páginas executadas, 32.955 RIPs, nenhum em `0x5647...` (spot-check de RVAs conhecidos: entry `0x564c69b18`, FMT `0x564c61380`, dispatch `0x56939aa1a`, `f8` read `0x569f5f8ce`, HB store `0x56c22a5bc`: 0 hits).
- O processo QEMU filho do `run_trace_vgc.sh` (ex.: pid 168199, `comm=wine`, `exe=qemu-x86_64`) **crasheia** em ~6.17M instruções com `qemu: uncaught target signal 11 (Segmentation fault)`: último RIP `0x2aaaab58aef2` = ntdll.so+0x6bef2 (`movaps %xmm0,-0x60(%rbp)`; exceção #GP: vetor 0xd em `-d int`). Antes do crash: preloader → `x86_64-unix/wine` → ntdll.so init; **nunca chega ao PE**.
- `librktrace` tinha **corrupção de stream por `fork` dentro do qemu**: `ensure_per_pid` só trocava de arquivo no emit, mas o `FILE*` com buffer stdio era duplicado pelo `fork` (filho flushou registros do pai → `seq` repetido / rips lixo); corrigido (`g_seq=0` no troca-de-pid + `fflush` antes/depois do `fwrite`). Depois do fix: 6.176.480 records, 0 seq jumps, ainda só preloader/ntdll.so/libc.
- **Quem escreve o log do handshake**: watchdog em `/proc/*/fd` + `/proc/*/cmdline` (run 00:33–00:36): durante o run qemu aparece um **`vgc.exe` nativo** (`exe=wine-preloader`, `PPid=1`, ex. pid 170696) que abre o `vgc_...log` (fd do log) e logs `0..90`, e o handshake `141 → 91 → 181 (UUID zeros) → HB: E000013A → 16/27/28/286` sai **desse processo nativo** (serviço `vgc` do `services.exe` nativo), não do qemu — o qemu morre em ~3–4 s sem ter executado PE. O execlog de 27,5M linhas do run `final` também só tem RIPs `0x2aaaab*/0x55555555*` (amostra `execlog_head5MB.gz`: 0 RIPs `0x56*`); a contagem de 84.159 RIPs vinha de vários processos/execuções intercalados.
- `librktrace.so` ainda: `.rkq` de 1.5–2M steps = 60–80 MB; `qemu_steps_to_rktrace.py` para no primeiro `seq` descontínuo.

`HIPÓTESE` (próxima a testar): o crash `movaps` = desalinhamento de pilha no call chain (ntdll.so prologue `push rbp; mov rbp,rsp; push 5; sub rsp,0x48` → `rbp-0x60` alinhado só se o chamador seguir ABI) — ou bug de emulação QEMU na thread de Wine; para o trace do `vgc` sob QEMU é preciso (a) impedir o serviço nativo de subir o `vgc` (senão o log sempre vem dele), (b) fazer o qemu do vgc passar do init ntdll.so até o PE.

### Atualização 2026-12-29 (142) — investigação do crash `movaps` sob QEMU + estado do vgc sob QEMU (PE não alcançado no tempo do plugin)

`FATO` (diagnóstico com QEMU patchado localmente, `LWK_QEMU_SIGSEGV_DBG=1`, binário `inst/bin/qemu-x86_64`):
- O crash `uncaught target signal 11` é **#GP do `movaps %xmm0,-0x60(%rbp)` em ntdll.so+0x6bef2 com `rbp=0x2aaaac78ed38` (rbp−0x60 = …cd8, 8 mod 16, desalinhado)**; entra por `call 0x6be90` de `ntdll.so+0x3f601` (função `0x3f560`, que copia CONTEXT e chama a rotina que faz `movaps`). Dump: `[QDUMP] target_sig=11 pc=0x2aaaab58aef2 addr=0 code=128 rsp=0x2aaaac78ecc8 rbp=0x2aaaac78ed38 rax=0x3a000 ...`; no host o QEMU morre depois em `code_gen_buffer` (`mov %r11,(%r10)` com `r10=8`).
- **Sem `wineserver -k`+kill de leftovers** o crash ocorre em ~6.15–6.17M steps; depois de limpar wineserver/leftovers (kill de `wine-preloader`/`qemu-x86_64`), runs com `librktrace` cap 8M–16M **não crashearam** e o processo QEMU vgc ficou vivo (>30 s) ainda no loader (26M+ steps), sem nunca alcançar RIP em `0x5647…` (vgc PE).
- `FATO` (QEMU sem plugin, prefixo limpo): o processo QEMU tem `comm=wine` → `comm=vgc.exe`, `mapsvgc=1` (PE mapeado em 0x564700000) por ~2 s, depois morre (crash acima); **quem segura o fd do `vgc_*.log` e loga `0..90`, `141/91/181/HB` é o `vgc.exe` NATIVO** (`exe=wine-preloader`, ppid=1, ex. 537331/646539), iniciado pelo `services.exe` nativo quando o QEMU vgc registra o serviço — o QEMU tem `logfd=0` e `mapsvgc=1`.
- `FATO`: `librktrace` com 20M steps (`vgc.409717.rkq`) = 800 MB, 20M records, 0 seq jumps; RIPs só em `0x2aaaab*` (ntdll.so/libc/ld), `0x6f44a9*` (PE ntdll.dll do prefixo, ~4.3M) e `0x2aaaad0e*`; nenhum em `0x5647…`. Com plugin a velocidade é ~0.6–1.5M steps/s (vgc nativo faz o handshake em ~3 s); alcançar o PE/handshake sob QEMU com plugin leva >30M–100M+ steps (viável pelo limite de 40M mas lento).

`HIPÓTESE`: (1) o desalinhamento de rsp vem do caminho de entrada da thread/syscall do `ntdll.so` sob QEMU (por ex. `RtlRestoreContext`/create_thread com CONTEXT cujo rsp%16=0) — precisa achar o chamador de `0x3f560` no trace que crasheia (capturar trace até o crash com o prefixo sujo); (2) para o log vir do QEMU vgc: parar `services.exe` de subir o vgc nativo (ou usar cópia do prefixo sem o serviço `vgc` auto-start) e rodar sem plugin até o PE, com `librktrace` só a partir de então.

### Atualização 2026-12-29 (143) — FIX do alinhamento de pilha no signal frame do QEMU 8.2 (`linux-user/i386/signal.c`) `FATO`

- **Causa raiz do crash `movaps`**: o QEMU 8.2 `get_sigframe()` entrega `frame_addr` 64/16-alinhado (`frame%16==0`) e o handler de sinal do Wine (`ntdll.so+0x3f8d0`, instalado via `sigaction`) é chamado com `rsp%16==0`; no Linux x86-64 nativo o handler entra com `rsp%16==8` (`((sp+8)&15)==0`). Teste mínimo (`sigc3`, handler em asm) sob qemu 8.2: `entry rsp&15=0` (nativo `8`). Com `rsp` 8 a menos, o prologue do handler (`0x3f560`) → `call 0x6be90` → `movaps %xmm0,-0x60(%rbp)` com `rbp%16==8` dá #GP (vetor 0xd) → `uncaught target signal 11`.
- **Fix** (espelhado no `get_sigframe` do QEMU master, que alinha `((sp+8)&15)==0` mantendo o xsave em 64B): em `linux-user/i386/signal.c`, `struct rt_sigframe` (x86-64) com `struct target_fpstate fpstate QEMU_ALIGNED(8)` (offset 0x1b8 == 56 mod 64) em vez de `QEMU_ALIGNED(16)` (0x1c0 == 0 mod 64): o frame base vira `64base - 0x1b8`, que é 8 mod 16, e o `fpstate` continua 64-alinhado. Sem mudar `get_sigframe`.
- **Validado**: qemu rebuildado (`/tmp/opencode/qv/build/qemu-x86_64`, QEMU 8.2.2 + patch local de `-qemu-children`/`LWK_QCHILD_MATCH`/`LWK_QCHILD_EXACT`, fora do repo): `sigc3` → `entry rsp&15=8`; `ch2` (`fork+execl cat`) com `LWK_QCHILD_MATCH=cat` re-executa o qemu (rc=124/timeout em vez de rc=0) e com `LWK_QCHILD_MATCH=qqq` executa nativo (rc=0, saída normal). Com o fix, o processo QEMU `vgc.exe` (sem plugin) passou de morrer em ~4 s (crash `movaps`) para sobreviver os 25 s de observação, com centenas de `[QSIGFRAME] sig=11 frame%16=8` (faltas de página do Wine sendo tratadas pelo handler, não crash).
- `OBSERVAÇÃO`: o reinício do servidor apagou `/tmp/opencode` (QEMU/prefixo/scripts); reconstruí só o mínimo: clone qemu v8.2.2 em `/tmp/opencode/qv/qemu-8.2.2`, build em `/tmp/opencode/qv/build`, prefixo `pfx` (2.7 GB, Riot Games symlinkado, dono debugger) e `home`. **O log `vgc_*.log` continua vindo do `vgc.exe` nativo** (serviço/`services.exe` nativo) que segura o fd; o QEMU vgc ainda não logou — falta rodar com o `vgk`/socket ativos e com o serviço nativo impedido de subir o vgc para o log e o handshake saírem do processo traçado.

### Atualização 2026-12-29 (144) — guardrails reforçados (host caiu 2x por pressão de memória/swap)

`FATO`: a máquina (5.9 GB RAM + 8 GB swap, `code-server` + `opencode` + `qdrant-mcp` + `warp-svc` + grafana/loki ~ 2–3 GB base) reiniciou às 02:28 e de novo ~03:27 após: (a) cópia `cp -a` de 39 GB do prefixo (Riot Games) e (b) `systemd-run --scope MemoryMax=2G MemorySwapMax=2G` + qemu/plugins em paralelo enquanto a RAM livre já era baixa. `journalctl` não mostrou `oom`/`killed process` do kernel (a queda foi reboot do host, não OOM explícito). Para não repetir:
- `run_trace_vgc.sh` (`lwk-tools/unicorn_vgc/qemu/run_trace_vgc.sh`) agora: **pre-flight** que recusa rodar se `MemAvailable + SwapFree < 3 GB` (override `LWK_MIN_HEADROOM_KB`), avisa se já existe `qemu-children` vivo, grava `runner.log`; escopo `MemoryMax=1500M MemorySwapMax=1500M MemoryHigh=1000M TasksMax=256` (antes 2G/2G/1500M); `ulimit -f 2000000` (2 GB); `timeout 90`.
- Prefixo de trabalho: `/tmp/opencode/pfx` = cópia de 2.7 GB (sem `Riot Games`, symlink para o principal read-only), dono `debugger`, `chmod 755 /tmp/opencode /tmp/opencode/pfx`.
- Regra operacional: **nunca** `cp -a` do prefixo inteiro (39 GB); **um run por vez**; checar `free -m` antes; matar `wine-preloader`/`qemu-x86_64` órfãos do prefixo descartável antes de começar; não deixar `wineserver` de runs antigos.

### Atualização 2026-12-29 (145) — guardrail de enxame `vgc.exe` (causa do OOM de 03:48–03:54) e `guard_vgc.sh`

`FATO` (journal do boot atual):
- 03:48:35 OOM-kill no cgroup `/user.slice` mata o `python` do qdrant; 03:49:13 e 03:53:39 **`vgc.exe` invoca o oom-killer** e a tabela do OOM lista **~1.900 processos `vgc.exe`** (cada `total-vm 2.247.597 kB ≈ 2,2 GB`, `rss ≈ 82 MB`, PIDs 72368..80848); o kernel mata `systemd` do user (56754) e depois dois `vgc.exe` (72376, 72422). Causa: o serviço `vgc` com `Start=2` no prefixo + `services.exe` nativo + o lançamento qemu dispararam um enxame de instâncias de `vgc.exe` (e o host reiniciou às 03:48 / 03:47 no mesmo padrão).
- O `lwk-runtime`/vgk-host (68538, RSS 113 MB) foi vítima (SIGKILL do systemd do user), não a causa.

`FATO` (novo guardrail `lwk-tools/unicorn_vgc/qemu/guard_vgc.sh`, commit próprio):
- `guard_vgc.sh preflight`: exige `MemAvailable ≥ 2 GB`, `SwapFree ≥ 1 GB`, `MemAvailable+SwapFree ≥ 3 GB`, `vgc.exe ≤ 2`, `qemu-children == 0`.
- `guard_vgc.sh stop-all`: mata só os leftovers do prefixo descartável (`VGC_PREFIX=/tmp/opencode/pfx`): `qemu-x86_64 -qemu-children`, `vgc.exe`, `wine-preloader` com vgc/vgm, e `wineserver`/`services.exe`/`winedevice.exe`/`svchost`/`plugplay`/`rpcss` cujo `environ` tem `WINEPREFIX=$VGC_PREFIX`.
- `guard_vgc.sh watch [max_vgc] [secs]`: watchdog de 1 s; se `vgc.exe > max` (default 8), `qemu > 4` ou `wine-preloader > 40` → `stop-all` e exit 99.
- `run_trace_vgc.sh` agora chama `guard_vgc.sh preflight` (exit 98 se falhar), `stop-all`, e sobe o `watch 8 900` em background (`$OUT/guard_watch.pid`); `QEMU` default = `/tmp/opencode/qv/build/qemu-x86_64`; escopo `MemoryMax=1500M MemorySwapMax=1500M MemoryHigh=1000M TasksMax=256`; `ulimit -f 2000000`.
- Prefixo de teste `/tmp/opencode/pfx`: registry `Services\vgc Start=3` (demand) — o `services.exe` nativo não sobe o vgc sozinho.

### Atualização 2026-12-29 (146) — QEMU vgc vivo após o fix do signal frame; PE ainda não executado (0 fetch em `0x5647…`); o handshake não é escrito pelo QEMU

`FATO` (runs novos, 13:59–14:05; host `local-run`: `guard_vgc.sh` em volta, `Services\vgc Start=3`, prefixo `/tmp/opencode/pfx`):
- `runA` (`run_trace_vgc.sh` com `/tmp/opencode/qv/libexeclog.so`, `TIMEOUT=20`, **sem** vgk-host/socket): `plugin.log` 5.532.206 linhas (293 MB, 5.532.762 instr), processo **sem crash** (`vgc_run.err`/`out` vazios; antes o `movaps` matava em ~4 s — o fix §143 segura). Distribuição de RIPs (fetch): `0x2aaaab5*` (ntdll.so) 4.712.753 (85%), `0x2aaaab2*`/`0x3*`/`0x4*` (ld/libc/ntdll.so) 818.863, `0x5555555*` (wine-preloader) 590; **0 fetch em `0x5647…`** (PE vgc). Só há *leituras* de memória do PE (`0x56470003c`.., `0x564702…` — headers/imports lidos pelo loader, 20 páginas, 1,38M acessos).
- `runB` (`librktrace.so`, `path=/tmp/opencode/qv/runB.rkq`, `TIMEOUT=12`, **com** vgk-host/socket `/tmp/opencode/vgk.sock`): `.rkq` 295 MB, 7.387.395 registros (7.383.269 insn, 2.063 syscall + 2.063 sysret), 0 seq jumps; **0 instrução executada em `0x564700000..0x571000000`** (os únicos `0x5647…` são o ret de 2 syscalls). O log `vgc_*.log` do prefixo **não** é escrito (mtime continua 02:45).
- `strace` (15 s, sem plugin, `/tmp/opencode/qv/st1/st.txt`): o QEMU pai `598911` → `execve(i386-unix/wine)` ENOENT → re-exec `qemu-x86_64` com `wine-preloader "C:\Program Files\Riot Vanguard\vgc.exe"`; vira `prctl(PR_SET_NAME,"vgc.exe")`, mapeia o PE em `0x564700000` (197 MB, `mmap MAP_FIXED_NOREPLACE`) às 14:02:38.035, carrega `ntdll.so`/wine e **é morto por SIGTERM do `timeout` às 14:02:41.25** (sem `uncaught target signal`). Nos ~3 s pós-map ele só faz Wine init: `wineserver` (599055) atende `open_key`/`get_key_value`/`create_thread`; `wine-menu` (599583, `winemenubuilder.exe` do boot) e 599270 (`wineboot --init`) gastam ~8 s em **fontes/fontconfig** (`/usr/share/fonts/...`, `fc-cache`), fora do QEMU; 599270 ainda termina `exit_group(1)` às 14:02:37.95 (antes do vgc).
- Conclusão: hoje o vgc sob QEMU **não crasha** e chega a mapear o PE, mas o tempo é dominado por init do Wine (fontes/NLS/loader) — o PE (entry 0x56479…/0x564c9…) não chega a ser buscado em ~7M passos; e **não há `vgc_*.log`** novo (o log de 02:45 é o último do prefixo; o handshake do lab é do vgc nativo quando o serviço é iniciado).

`FIX` (runner): `run_trace_vgc.sh` agora faz `pkill -f 'guard_vgc\.sh watch'` antes de subir o `watch` novo (runs anteriores deixavam watchdogs órfãos vivos).
`PRÓXIMO`: (1) rodar com timeout maior só até o PE (o entry fica após o loader); (2) o `wineserver` 20 s de init é pré-requisito: com `vgc` `Start=3` e `wineboot --init`/`winemenubuilder` saindo por `exit_group(1)`, o prefixo fica sem `vgkbootstatus`/`Services\vgc` pronto; ver se com o wineserver já "quente" (prefixo pré-inicializado, sem wineboot) o QEMU vgc chega ao PE em <10 s.

### Atualização 2026-12-29 (147) — o QEMU vgc CHEGA ao PE (`.grfn1`/`.riot1`) e falha com `SIGSEGV` em loop de signal handler (Wine SEH recursivo) — `WINEDEBUG=+seh` + `[QSIG]` trace

`FATO` (run `q2`, `WINEDEBUG=+process,+thread,+loaddll,+seh`, 40 s, com host vgk):
- O `vgc.exe` é carregado **de verdade** sob QEMU: `0024:trace:loaddll:... Loaded L"C:\Program Files\Riot Vanguard\vgc.exe" at 0000000564700000: native` + `ntdll.dll/kernelbase/kernel32` etc. (base `0x564700000` digitada pelo loader do Wine — ligeiramente diferente de `0x564700000` exata).
- Logo após carregar `imm32.dll`, começa `0024:err:seh:segv_handler Got unexpected trap -1` → `dispatch_exception code=c000001d (EXCEPTION_ILLEGAL_INSTRUCTION)` em `rip=0x567172851` (vgc.exe+0x2a72851, seção `.grfn1`) **2 vezes** e depois 336 vezes em `rip=0x56ef7949f` (RVA `0xa87949f`, seção `.riot1`; bytes no arquivo: `50 cd 29 58 c3` = `push rax; int 0x29; pop rax; ret` — `__wine_syscall_dispatcher` / thunk; outro hit `0x56e796a60` = RVA `0xa978a60`) com `rsp` subindo ~0x1c90 a cada par (recursão, `stack overflow 3328 bytes` em `0x56e74a620`).
- `QSIG` (instrumentação em `linux-user/signal.c`, `-d plugin`: `[QSIG] sig=11 handler=2aaaab55ab60 rip=… rsp=… addr=…`): 342 sinais SIGSEGV no processo, todos entregues ao handler `0x2aaaab55ab60` (ntdll.so `segv_handler`); `addr=0` em 336; os primeiros em `rip=0x567172851` têm `addr=8`.
- RIPs dentro do PE: `0x567172851` (`vgc.exe+0x2a72851`, `.grfn1`), `0x56ef7949f`/`0x56e796a60` (`+0xa87949f`/`+0xa978a60`, `.riot1`) — **o PE executa** (`0x5647…` está na faixa correta). O `0x56e74a610` é o `__wine_syscall_dispatcher` (callback de instrumentação registrado pelo vgc).

`HIPÓTESE`: o vgc registra um callback de instrumentação de syscall (`.riot1 0x56e74a610`, `push rax; int 0x29; …` = stub de syscall do Wine) e o Wine sob QEMU entrega `EXCEPTION_ILLEGAL_INSTRUCTION` no `int 0x29`/`syscall` dispatch → o SEH do vgc re-entra (handler `0x2aaaab55ab60` → dispatcher → novo `int` → sinal) sem nunca retornar ao código normal; o QEMU entrega o SIGSEGV ao handler do Wine, que restaura o contexto e re-executa o mesmo `int 0x29` (loop).
`OBSERVAÇÃO`: durante esses runs **não há `vgc_*.log`** novo no prefixo (o vgc não chega ao `NtWriteFile` do log) — o log continua sendo só do vgc nativo.

`GUARDRAIL`: **nunca** deixar `strace`/`timeout` matarem só o wrapper do `systemd-run`: os filhos `qemu-x86_64 -qemu-children` ficam **órfãos (ppid=1) e se multiplicam** (~150 `vgc.exe` de 370 MB), como em 14:12–14:15 (`q3`); `guard_vgc.sh stop-all` só mata se rodar em loop até zerar (ver `systemd-run --scope` + `stop-all` repetido; `pkill -9 -x vgc.exe` matou todos).

### Atualização 2026-12-29 (148) — EMULADO `PR_SET_SYSCALL_USER_DISPATCH` no QEMU → o loop SEH/`int 0x29` do vgc ACABA; vgc agora roda o dispatcher do Wine (`handle_syscall_opcode` em `0x5702db6cc/b6dc`) e não morre mais

`FATO` (causa raiz do loop §147): QEMU `linux-user` rejeitava `prctl(PR_SET_SYSCALL_USER_DISPATCH=59)` com `-EINVAL` (`syscall.c` lista `case PR_SET_SYSCALL_USER_DISPATCH: return -TARGET_EINVAL;`). O Wine (`warn:seh:init_syscall_frame could not enable syscall user dispatch`) não conseguia armar o USD, e o stub `.riot1` `push rax; int 0x29; pop rax; ret` do vgc (`0x56ef7949f`) caía em `EXCEPTION_ILLEGAL_INSTRUCTION` → SEH recursivo (342 SIGSEGV) → `stack overflow`.

`FIX` (QEMU local `/tmp/opencode/qv/qemu-8.2.2`, patch fora do repo):
- `linux-user/qemu.h`: `TaskState` ganha `usd_selector/usd_start/usd_end/usd_enabled`.
- `linux-user/syscall.c`: `PR_SET_SYSCALL_USER_DISPATCH` (op=0 OFF → desarma; op=1 ON → guarda selector/range; outro → EINVAL).
- `linux-user/i386/cpu_loop.c` `case EXCP_SYSCALL` (x86-64): se `usd_enabled` e o byte em `usd_selector` != 0 → como no kernel: syscall **não executa**, `rax=-ENOSYS`, `queue_signal(SIGSYS, QEMU_SI_FAULT)` e `ret=-QEMU_ESIGRETURN` (handler retoma depois do syscall).
- `linux-user/signal.c`: x86-64 usa sempre `setup_rt_frame` (removeu o ramo `TARGET_ARCH_HAS_SETUP_FRAME` que não definia em x86-64 — `setup_frame` não existe lá); e log `[QSIG]` com `-d plugin`.
- Teste unitário (`usd`: `prctl ON` + `syscall(getpid)`): nativo `syscall` executa; QEMU: handler SIGSYS roda com `hits=1`, `rax=-1 (-ENOSYS)` e retoma após o syscall; handler que faz outro syscall com `sel=1` mata (igual ao kernel) — `t21`/`t22` OK.

`FATO` (run `q6`, 60 s, WINEDEBUG `se:+process,+thread,+loaddll,+seh`, sem plugin):
- `warn:seh:init_syscall_frame could not enable syscall user dispatch` = **0** (antes 2).
- `segv_handler`/`dispatch_exception` = **0** (antes 342 SIGSEGV).
- `Load ... vgc.exe at 0x564700000`; depois **11.806×** `trace:seh:handle_syscall_opcode rax 0xffffffffffffffda, rip 0x5702db6cc / 0x5702db6dc` (loop quente do dispatcher do Wine no vgc, `rax=-ENOSYS` = a syscall está sendo interceptada e retomada como no kernel) — o vgc passa do `.grfn1`/`.riot1` e executa o stub do dispatcher.
- Ainda **sem `vgc_*.log`** novo (mtime 02:45) e sem `90/141/91/181/67/...` em 60 s; o loop `0x5702db6cc/b6dc` (5908+5897 iterações) domina. 0 processos `qemu/vgc/wineserver` restantes após `guard_vgc.sh stop-all`.
- `PRÓXIMO`: (1) ver o que é o loop `0x5702db6cc/b6dc` (offsets no PE `vgc.exe`: RVA `0x5702db6cc - 0x564700000`? — o range `0x5702db6xx` é a região r-xp anônima `.text`/stub do vgc; pegar RVA pela base e disassemblar; é provável spin de retry do dispatcher / await de algo do wineserver); (2) ligar `librktrace` (≤40M passos) para ver o RIP do loop e a sequência `90/141/91`.

### Atualização 2026-12-29 (149) — o "loop" `0x5702db6cc/b6dc` NÃO é loop: é o vgc escaneando o próprio PE com `NtReadVirtualMemory(0x3f)`/`NtWriteVirtualMemory(0x3a)` página a página (4.406 páginas em 22 s) → depois `exit_group(324)`

`FATO` (disassembly do stub `.riot1` `0x5702db6c4`/`0x5702db6d4`, base `0x564700000`):
- `0x5702db6c4`: `mov r10, rcx; movzx eax, word [rip-0x1c34f80] (0x56e6a674e); syscall; ret`; `0x5702db6d4`: idem com `0x56e6a6750`. São os stubs de syscall do vgc; a tabela runtime (`.riot0`, `0x9fa674e…`) tem os números preenchidos em runtime → **nr 63 = `NtReadVirtualMemory` (0x3f), nr 58 = `NtWriteVirtualMemory` (0x3a)** (mesmo par citado nos docs anteriores).
- `[USD]` trace (debug `LWK_USD_DBG=1 LWK_USD_DBG2=1` no `cpu_loop.c`, `-cpu_loop` exceção): `nr=58 r10=-1 rdx=14dbe0 r8=0x56470f000..0x568bac000 r9=0x1000` e `nr=63 r10=-1 rdx=0x56470f000.. r8=14dbe0 r9=0x1000` — **páginas de 4 KB do próprio imagem do vgc** (0x56470f000..0x568bac000, ~8.7k páginas), 2.236 writes + 2.170 reads em ~15-20 s; cada página é lida/escrita; `r8=14dbe0` é buffer de trabalho. Não é loop infinito nem "dispatcher spin": é integridade/CRC do próprio PE (ou decrypt) feito pelo vgc.
- `q12` (50 s, `strace`): o vgc terminou o scan e fez **`exit_group(324)`** (0x144) às 14:31:50, 27 s após o start (`+++ exited with 68 +++` = 0x44? `exit_group(324)` → status 0x144). Não houve `vgc_*.log` (mtime 02:45).
- `q13` (30 s): 11.896 USD events (5.968× nr63 + 5.928× nr58) em 26 s; sem exit dentro do timeout (scan ainda em curso).
- `OK` do USD: `si_code=2 (SYS_USER_DISPATCH)`, `si_syscall=nr`, `si_call_addr=rip`, `si_arch=0xc000003e` (validado `t24`: nativo `code=2 syscall=39 addr=call_addr arch=c000003e`; QEMU agora igual).
- `RN`: `exit_group(324)` = por que o vgc sai 0x144 depois do scan? Ver o caminho do exit (função que retorna 324) e se ele espera algo (vgk? `sc query vgk`? flag?) — e por que o scan não gera log (o vgc loga `0/108` no início; aqui 0 log → o vgc nem chegou ao logger → o `exit(324)` é do próprio startup pós-scan, provavelmente por falta de algo que o Windows teria (ex.: `vgkbootstatus`, serviço, driver path, 2º processo `vgm`).

### Atualização 2026-12-29 (150) — pós-scan: vgc chama `NtAllocateVirtualMemory` (0x18) e, no run REAL, cai no `int3` anti-debug `0x564807774` → `EXCEPTION_BREAKPOINT` → SEH → continua; no QEMU **o breakpoint não é entregue** → `AppPolicyGetProcessTerminationMethod` → exit 324

`FATO` (comparação direta com o trace real `lwk-tools/out/v119_vgc_verbose_trace_20261221.log`, tid `011c`):
- Real: depois do scan (`handle_syscall_opcode rax 0x3f/0x3a`, 5610× `0x3f` + `0x3a`), `handle_syscall_opcode rax 0x18, rip 0x5702db78c` (NtAllocateVirtualMemory) → **imediatamente** `dispatch_exception code=80000003 (EXCEPTION_BREAKPOINT) addr=0x564807774 (vgc.exe+0x107774)` → `call_seh_handlers` handler `0x56c52430` → retorna → segue (explorer.exe, rsaenh.dll, tbs, NtQuerySystemInformation 0x36, 2º `0x18`, ...). O `0x564807774` é o `int3` anti-debug já documentado (§14, `sub rsp,0x28; int3; jmp +2; add rsp,0x28; ret`).
- QEMU (`r1`–`r4`): o scan termina com `[USD] nr=24 rip=5702db78c r10=-1 rdx=14f3f0 r8=0 r9=14f3f8` (NtAllocateVirtualMemory); em seguida **0× `EXCEPTION_BREAKPOINT`**, 0× `0x564807774`; aparece `NtProtectVirtualMemory 0x564dfd000 0x100 0x04`/`0x02` (2×, proteção da página) e então `fixme:kernelbase:AppPolicyGetProcessTerminationMethod FFFFFFFFFFFFFFFA` → `exit_group(324)` (0x144) → `+++ exited with 68 +++` (0x44).
- Ou seja: o `EXCEPTION_BREAKPOINT` do anti-debug não chega ao SEH do vgc sob QEMU (o vgc conclui "debugger presente" e sai com 324 em vez de seguir).
- `OBSERVAÇÃO`: `int3` puro (`t43`/`t44`: `int3` com `rcx=7`) entrega `SIGTRAP si_code=128` com `rip=next` e `rcx=7` iguais no nativo e no QEMU; logo o problema não é o `int3` em si, mas o caminho que o vgc toma (o stub é `int3; jmp +2` — no real o Wine converte **SIGTRAP → EXCEPTION_BREAKPOINT** e o SEH do vgc `0x56c52430` retorna 0 e continua; talvez sob QEMU o falso `EXCEPTION_BREAKPOINT` não dispare porque o `int3` está dentro de área cuja página foi reprotegida (0x564dfd000) ou porque o vgc checa o RAX do NtAllocateVirtualMemory (status) antes.
- `HIPÓTESE` (mais provável): no real o Wine **executa o NtAllocateVirtualMemory** via USD (retorna `STATUS_SUCCESS` no RAX, alocando 0x10000 em 0x14f3f0/0x14f3f8) e depois o vgc segue até o `int3`; no QEMU, o USD entrega SIGSYS e o handler do Wine retorna ao vgc com **RAX=-ENOSYS** se não emular o syscall → o vgc vê falha na alocação e sai com 324 (antes de chegar ao `int3`). Conferir em `t42`: no nativo o `rax_in_h=39` (kernel já executou), no QEMU `rax_in_h=-38 (-ENOSYS)` → o handler precisa **emular o syscall** (Wine faz isso em `handle_syscall_trap`, via `__wine_syscall_dispatcher` → callback do vgc `0x56e74a610`). Se o handler do Wine está só retornando sem emular, é isso.

`PRÓXIMO`: 1) confirmar se após o USD o Wine seta RAX=status (emular): log rápido no `do_sigreturn`/handler (ou ver no handler do Wine em ntdll.so o que faz com `si_code==2`); 2) se o handler não emula, a correção no QEMU é: **executar o syscall e entregar o SIGSYS depois** (como o kernel faz: `rax = resultado; eip = next; SIGSYS com si_code=SYS_USER_DISPATCH`) — i.e. no `cpu_loop` `EXCP_SYSCALL` com `usd_selector!=0`: `ret = do_syscall(...); env->regs[R_EAX]=ret;` e enfileirar SIGSYS (não pular o syscall). Validar em `t41` (x deve vir = 39 + hits=1).

`TESTE` (revertido): variante "executa o syscall e entrega SIGSYS depois" (`cpu_loop.c`: `do_syscall` → `rax=resultado` → SIGSYS): `t42` fica igual ao nativo no papel (`rax_in_h=pid`), mas o Wine **quebra**: o handler USD do Wine espera o syscall **pulado** (`rax=-ENOSYS`) — com `rax=0/resultado` ele re-entra em `handle_syscall_fault` (`0x2aaaab5654cf`, `0x2aaaab55134f`) em loop (`err` de 73 linhas, `handle_syscall_opcode rax 0, rip 0x5702db6dc/6cc`). Conclusão: o QEMU deve manter o comportamento atual (pula o syscall, `rax=-ENOSYS`, SIGSYS com `si_code=SYS_USER_DISPATCH`) — o Wine emula o NT syscall via o próprio dispatcher/hook do vgc, não quer o resultado do kernel. Revertido para `cpu_loop.c.cur2` (`x=-1 hits=1 rax_in_h=-38` em `t42`).
`OBSERVAÇÃO`: no run `r5` (variante quebrada) aparece `handle_syscall_opcode rax 0x8, rip 0x56e74a610` (o callback `.riot1` do vgc) — sinal de que o dispatcher do vgc é chamado; o loop de `handle_syscall_fault` ocorre por causa do `rax` errado.

### Atualização 2026-12-29 (151) — **BREAKTHROUGH**: USD emulado igual ao kernel (2 correções) → o vgc SOB QEMU passa do `int3` anti-debug, executa a sequência `0x3a/0x3f/0x18×2/0x36/0x1e/0x8×24/0x4b×24` IGUAL à real e **ESCREVE o próprio `vgc_*.log`** (0/108/16/14/103/27/95)

`FATO` (correções no QEMU local `/tmp/opencode/qv/qemu-8.2.2`, fora do repo; `cpu_loop.c` USD em `EXCP_SYSCALL` + `syscall.c` prctl):
1. **RAX na entrega do SIGSYS**: o kernel do Linux **não** sobrescreve RAX com `-ENOSYS`; entrega o SIGSYS com os registros intactos (**RAX = número do syscall**; verificado nativo `t87`: `r=39 rax_in_h=27 hits=1` vs `getpid=998014` → o syscall é *pulado* e RAX fica = nr). O QEMU antes fazia `env->regs[R_EAX] = -TARGET_ENOSYS` → o handler do Wine via `rax 0xffffffffffffffda` (log real: `handle_syscall_opcode rax 0x3f`). Fix: não mexer em RAX (o handler emula e seta RAX; `t87` QEMU = nativo: `r=39 rax_in_h=27`).
2. **`PR_SYS_DISPATCH_EXCLUSIVE_ON` range `[start, start+len)`**: syscalls cuja instrução está dentro da faixa executam direto (é como o Wine deixa o `rt_sigreturn`/libc fora do dispatch; doc kernel: "provides a way for the signal handler to return without triggering a nested SIGSYS on (rt_)sigreturn"). O QEMU ignorava `start/len` → o `__restore_rt` (`rt_sigreturn`=15) era trapado → handler aninhado no signal stack → `nested exception on signal stack addr 0x1` → crash. Fix: em `EXCP_SYSCALL` se `call_addr = eip-2` ∈ `[usd_start, usd_end)` → dispatch OFF (executa); `usd_end = arg3 + arg4` (o Wine chama `prctl(59, 1, start, len, selector)`). Validado `t95`: nativo `allow_sc hits=0`, libc `y=4444 hits=1`; QEMU igual.
- `OBSERVAÇÃO`: `-strace` crashava em `print_siginfo` (`QEMU_SI_USD` sem case) — adicionado case em `strace.c`.

`FATO` (run `r13`, 50 s, `WINEDEBUG=+seh`, `LWK_USD_DBG=1`, com host vgk em `/tmp/opencode/vgk.sock`):
- `EXCEPTION_BREAKPOINT (80000003) addr=0x564807775` (o `int3` anti-debug `0x564807774`) → `call_seh_handlers` handler `0x56c52430` → `returned 0` → continua (igual ao v119 real!).
- Contagem `handle_syscall_opcode`: `0x3a`×9941, `0x3f`×9755, `0x8`×24, `0x4b`×24, `0x18`×2, `0x36`×1, `0x1e`×1 — **mesma sequência do `v119_vgc_verbose_trace_20261221.log`** (`0x3f` 5610, `0x3a` 4284, 0x8 26, 0x4b 26, 0x18 2, 0x36 1, 0x1e 1).
- **O processo QEMU escreveu o próprio log**: `/tmp/opencode/pfx/drive_c/Program Files/Riot Vanguard/Logs/vgc_2026-12-29_14-56-28.log` (2836 B, decrypt): `[36] 0: 1.19.4-11+20261215.121922 ; ... 3008`, `108: "C:\Program Files\Riot Vanguard\vgc.exe"`, `6:`, `16: vgk`, `214: 1`, `14/16` vgc/vgk ×4, `103: vgc.exe`, `105:`, `103: vgk.sys`, `105:`, `27: vgc.exe`, `28: 1`, `27: vgtray.exe`, `28: 0`, `Process is not elevated.`, `95: --update`, `266: 1053 ; ; 419`, `96: -536860902`. Um 2º vgc (spawn, pid 320) loga `0/108/100/101/102/16: vgk/27: vgm.exe/28: 0` e `286: 0xe0002737` (14-56-49.log, 1002 B).
- `r14` (100 s, `WINEDEBUG=-all`, com host vgk): repete (14-57-25.log 2836 B + 14-57-46.log 1100 B, `286: 0xe0002737`); fica em loop de `0x8/0x4b` (NtWriteFile/NtFlushBuffersFileEx).
- **Ainda falta**: o handshake `90 → 141 → 91 → 181 → 67/191/155/208/70/71` — o vgc para em `286: 0xe0002737` (código novo) depois de `16: vgk`/`28: 0` (serviço vgk?). Próximo: ver por que o vgc (2º processo, `vgtray`/`vgc --update`?) sai `0xe0002737` — o `16: vgk`/`28: 0` sugere checagem do serviço/driver vgk; e rodar com `librktrace` (≤40M) para capturar o handshake.

### Atualização 2026-12-29 (152) — argv do `-qemu-children` corrigido (`108` limpo, igual à referência); `ServicesPipeTimeout` REG_SZ testado; o `0xe0002737` é do **Serviço vgc** (`0140`) que após `108` loga `100/101/102 → 16: vgk → 27: vgm.exe → 28: 0 → 286: 0xe0002737` (não é o `vgk` service do SCM)

`FATO` — **argv**: o re-exec do `-qemu-children` prependia todo o `qemu_argv` (incluindo `wine C:\...\vgc.exe`) + os args do `execve` → o vgc via `108: "C:\...\vgc.exe" /mnt/lwk/.../wine-preloader /mnt/lwk/.../wine C:\...\vgc.exe` (lixo). Fix em `linux-user/syscall.c` (`argp_offset = qemu_opt_end`, índice do programa original guardado em `main.c` após `parse_args`) → `108: "C:\Program Files\Riot Vanguard\vgc.exe"` = referência. (`docs/lol_wine_env.md §6.1`: o `0x144` era anti-tamper por `WINEDEBUG=+relay` alterar a EAT; aqui era argv.)

`FATO` — **quem é quem** (s1/s4/s7 com `+service,+file`):
- `0024` = vgc **plano** (iniciado via QEMU): loga `0/108/6:/16 vgk/214:1/14-16 vgc↔vgk/103 vgc.exe/105/103 vgk.sys/105/27 vgc.exe 28:1/27 vgtray.exe 28:0/Process is not elevated./95 --update/266: 1053/96: -536860902` → é o fluxo **update/instalador**; faz `ControlService(vgc, STOP)` + `StartServiceW(vgc)` → `services.exe`sobe o **serviço vgc** `0140`.
- `0140` = vgc **serviço** (SCM): loga em `vgc_*.log` próprio (9 linhas): `0/108/100/101 (C:\Program Files\Riot Vanguard ; ...)/102:/16: vgk/27: vgm.exe/28: 0/286: 0xe0002737` → `StartServiceCtrlDispatcherW` → `0150` ServiceMain: `OpenServiceW vgk (0x5)` → `QueryServiceConfigW` (ImagePath `C:\Program Files\Riot Vanguard\vgk.sys`, Group `Base`, LocalSystem) → `CloseServiceHandle` → `SetServiceStatus(STOPPED, win32Exit=1, specific=0x2737)` → `service_start returning 1053`.
- `vgk` do SCM ESTÁ RUNNING (winedevice `SetServiceStatus 0x30 0x4 0x5`); `QueryServiceConfigW` devolve os valores certos. → **o `0x2737` não é checagem de estado do serviço vgk**: o vgc desiste logo após `16: vgk` tentando `27: vgm.exe` (`28: 0` = falha).
- `ServicesPipeTimeout` em `pfx/system.reg` era `dword:000493e0` (Wine ignora; default 10 s → `6:` aparece exatamente 10 s após `0:`). Troquei para `"ServicesPipeTimeout"=str(2):"300000"` (backup `system.reg.bak-spt`) → `6:` continua em 10 s e `266: 1053`; o serviço vgc já falha **antes** do timeout (ele reporta STOPPED/0x2737 imediatamente após `QueryServiceConfigW`). (Deixar REG_SZ — doc §5.)
- Referência saudável 1.19.4 (`vgc_2026-12-21_18-35-55_decrypted.txt`): `0 → 108 → 286: 0x00000000 → 58: 0 → 52 → 54 → 16: vgk → 286: 0x00000000 → 90: 2535000 → 141 → 91 → 181 …` — **não tem** `6/100/101/102/103/105/214/95` (campos só do lab, ver `docs/vgc_log_fields.md`).

`PRÓXIMO`: a diferença é o ramo após `108` do vgc serviço: `100/101/102` (100 = bytes estranhos `■`; 101 = dois caminhos `C:\Program Files\Riot Vanguard ; C:\Program Files\Riot Vanguard`; 102 vazio) → `16: vgk` → `27: vgm.exe/28: 0` → `0xe0002737`. Investigar o que o vgc procura ao lançar `vgm.exe` (não houve `CreateProcess` no trace `+process` — deve ser checagem de arquivo/atributo): falta `vgm.exe` em algum caminho? `100` pode ser `GetCurrentDirectory`/codepage; `101` dois caminhos (install dir e cwd). Verificar `C:\Program Files\Riot Vanguard\vgm.exe` (existe, 78 MB), atributos/ACL, e se o vgc espera `vgm` em `System32` ou no `C:\Program Files\Riot Vanguard` com outro nome. Também testar com `DISPLAY` real (Xvfb) — `nodrv_CreateWindow: The explorer process failed to start` aparece no trace.

### Atualização 2026-12-29 (153) — QEMU `-qemu-children`: como o vgc SERVIÇO pode rodar sob QEMU; achados de `execve` misto (ramo não-match do launch do `services.exe`)

`FATO` (runs 17:02–17:19, `/tmp/opencode/qv/s1.err`, `la.err`, `kd.err`):
- **O serviço `vgc` pode ser iniciado sob QEMU sem o `StartServiceW` com args do vgc plano**: com `LWK_QCHILD_MATCH=services.exe,vgc.exe` (lista por vírgula agora suportada no QEMU patchado; `main.c`/`syscall.c`) e main guest `C:\windows\system32\services.exe`, o execve do SCM para **`C:\Program Files\Riot Vanguard\vgc.exe`** é casado (`[qchild] match guest=.../wine-preloader argc=3` com `TQ off=2 ... [2]=C:\Program Files\Riot Vanguard\vgc.exe`, pid 1630758/1630539) → qemu re-executado → **serviço vgc sob QEMU** (pid `vgc.exe`, `exe=/tmp/opencode/qv/build/qemu-x86_64 -qemu-children wine-preloader wine C:\...\vgc.exe`), que imediatamente faz o self-scan via **USD** (`[USD] nr=63 rip=5702db6cc`, `nr=58`, `nr=24`, ~11.7k traps em 30 s) e escreve `vgc_2026-12-29_17-19-15.log`: `0 → 108 → 286: 0 → 58: 0 → 52 → 54 → 16: vgk → 286: 0 → 90: 53441505`.
- **Caminho não-match (wineserver/winedevice/outros)**: o ramo `m==0` agora faz `execve(p, guest_argv)` (host exec do binário guest com argv do guest), que **não re-executa** o qemu; para `wineserver`/`winedevice` em si isso funciona (processos nativos continuam), mas os `wine-preloader` de **progama não-casado** (ex. `winedevice.exe`, `plugplay.exe`, `winemenubuilder.exe`) precisam continuar emulados pelo QEMU com o mesmo mecanismo do ramo casado; este ramo está sendo ajustado. Evidência de erro anterior: o ramo `m==0` antigo fazia `safe_execve(exe=qemu, qa=[qemu, prog, args])` → qemu recusava `qemu: -qemu-children: could not open`; e a tentativa de `execve(p, argp+offset)` para o `i386-unix/wine-preloader` (probe ENOENT) devolvia `ENOENT` como esperado (sem regressão).
- **Regressões introduzidas e já revertidas no fonte**: escrita de debug via `write(2, ...)` no meio do `do_execv` adjacente ao `safe_execve` corrompeu/atrasou o fluxo de stdio do qemu em alguns builds (comportamento de `snprintf` a cada chamada tornava as mensagens visíveis só com `LWK_QCHILD_DBG2=1`); código de debug removido; o QEMU de referência é `/tmp/opencode/qv/build/qemu-x86_64` (rebuild limpo com `ninja`).

`PRÓXIMO`: manter o ramo `m==0` com a **re-execução do qemu sem `-qemu-children`** (`argv=[qemu, guest_prog, guest_args...]`, `unsetenv` do match no filho) e conferir com `strace -f -e execve` que (a) `services.exe`→`vgc.exe` casa e faz o scan USD; (b) `winedevice`/`wineserver` continuam; (c) log do vgc serviço sob QEMU passa de `90` para `141 → 91 → 181 → 67 → ...` com `librktrace` (`LWK_RK_MAXSTEPS` ≤ 40M).

### Atualização 2026-12-29 (154) — QEMU `-qemu-children` multi-token estável: vgc SERVIÇO sob QEMU + USD scan (10k traps, 9 linhas até `90`), sem `141`; trade-off do ramo não-match (plain vs re-exec) e plugin `librktrace` só no qemu

`FATO` (runs 17:21–17:36, `/tmp/opencode/qv/s3..s8`, `lt1`; comando `srun4.sh`/`lr.sh`: main guest `C:\windows\system32\services.exe`, `LWK_QCHILD_MATCH=services.exe,vgc.exe`, `-qemu-children`):
- Reproduzível: o vgc **serviço** (startado pelo SCM) casa o `execve` do wine-preloader (`TQ off=2 argc=3 ... [2]=C:\Program Files\Riot Vanguard\vgc.exe`), qemu re-exec → processo `qemu-x86_64 -qemu-children ... wine-preloader wine vgc.exe` sob QEMU; **USD** (nr=63/58/24) faz o self-scan (~10.033 traps em ~45 s) e o log do serviço (ex. `vgc_2026-12-29_17-32-23.log`) vai `0 → 108 → 286:0 → 58:0 → 52 → 54 → 16: vgk → 286:0 → 90: 54229963` (9 linhas). Após o `90` o processo **não** emite `141/91/181` e fica parado/some — é o mesmo patamar do §153.
- **Ramo `m==0` (não-match)**: (a) `execve(p, guest_argv)` no host (atual, `syscall.c` L8596-8601) → para `wineserver`/`winedevice` funciona (rodam nativos), mas os wine-preloader de `winedevice.exe`/`plugplay.exe`/`winemenubuilder.exe` **deixam de ser emulados** (viram native) e o `wine` recusa o preloader → spawns falham; (b) re-exec plain qemu (`argv=[qemu, guest_prog, args]` + `unsetenv LWK_QCHILD_MATCH`/`qemu_dup_for_children=false` no filho, `main.c` ganhou `if (!(argc>1 && argv[1][0]=='-'))`) leva o filho a `PARSE_RET optind=1 dup=0 match=(null)` e o guest passa a ser executado pelo qemu plano (opção `optind=1`); é a opção sustentável e precisa de validação do fluxo completo. O modo multi-token (`services.exe,vgc.exe`) só mantém `services.exe` em QEMU para o SCM casar o vgc; todos os demais execs caem no ramo não-match.
- **Plugin `librktrace` com os dois matches**: o plugin é herdado pelo qemu filho do vgc (`-plugin librktrace.so,path=$OUT/{pid}.rkq`), que gera `tr1/1687958.rkq` (440 MB, cap 30M passou de 27M records em ~45 s — **ajustar LWK_RK_MAXSTEPS** por ser vgc-only) e os filhos winedevice (~150 MB cada); os arquivos grandes têm RIPs em `0x2aaaab*` (glibc/ld) e `0x6f3767e*` (não-PE) — provavelmente o **qemu filho "vgc" não é o PE vgc.exe** (o PE vgc.exe em 0x564700000→0x5702d… não aparece no rkq; RIPs de USD `0x5702db6cc` também não) → o plugin está capturando o processo qemu que executa **wine-preloader/wine** (o vgc service ENQ? a thread USD é outro thread?) — **verificar**: o qemu filho do vgc service é `comm=vgc.exe` (pid 1677910) e os rips de USD são `5702db6cc`, mas no rkq 1687958 não há 0x5702d. Hipótese: dois qemus (o qemu do vgc service + re-exec do preloader) — o que tem o PE vgc.exe é o que **não** casou vgc.exe? Não: o qemu vgc.exe carrega o PE via wine-preloader → ntdll/fntdll → PE.
- **Limpeza**: `tr1/` e `lt1/` removidos; `guard_vgc.sh stop-all` OK; 0 qemu/vgc/wine; `qemu-8.2.2` + build em `/tmp/opencode/qv/build` (17:28) compilam limpos.

### Atualização 2026-12-29 (155) — ramo `m==0` do `do_execv` corrigido (re-exec plain qemu) + match só em argv executável (não em `-opções`) + `LWK_RK_ONLY` no `librktrace`; o qemu filho do vgc **é** o qemu do PE `vgc.exe` (RIPs no PE ntdll 0x6f…, ainda não em 0x5702d no cap 4M)

`FATO` (QEMU local `/tmp/opencode/qv/qemu-8.2.2`, build `/tmp/opencode/qv/build/qemu-x86_64` 17:45–17:47; prefixo `/tmp/opencode/pfx`, host `vgk.sock` em `/tmp/opencode/vgk.sock`):
1. **Ramo não-match (`m==0`) agora re-executa qemu plano** (`linux-user/syscall.c` L8596-8613): em vez de `execve(p, guest_argv)` no host (que jogava `wine-preloader`/`winedevice`/`plugplay` para nativo e os deixava em loop/falha), monta `nargv=[qemu_argv[0], guest_argv...]` e `execve(qemu_argv[0], nargv, envp)`. No `main.c`, `if (!(argc > 1 && argv[1][0] == '-')) { unsetenv("LWK_QCHILD_MATCH"); qemu_child_match=NULL; qemu_dup_for_children=false; }` faz o filho rodar como qemu plano (`PARSE_RET optind=1 dup=0 match=(null)`).
   - `wd5` (main guest `winedevice.exe`, match `vgc.exe`, nunca casa): `DOEXEC i386 wine-preloader` → qemu plano → `FORWARD` → `ENTRY argc=4 [qemu, x86_64 wine-preloader, wine, winedevice.exe]`, `PARSE_RET optind=1 dup=0`, `DOEXEC wineserver` → qemu plano → `wineserver` host (QEMU executa o wineserver como ELF; sem loop de re-exec infinito). rc=0.
2. **Match só em token executável**: o loop de tokens do `qemu_child_match` aceitava `strcasestr(a, tk)` em **qualquer** argv — inclusive `argv[0]`/`-k`; o `x86_64 wine-preloader` de `winedevice.exe` herda a string `services.exe` (CsrGetProcessId) em `argv[0]` e era casado como `services.exe`! Corrigido: só tokens que não começam com `-` e não são `argv[0]` (`if (!a || a[0]=='-') continue;`). Resultado: o único match de `services.exe` é o próprio `services.exe` (pid 1746893 → re-exec com `TQ off=2 ... [2]=C:\windows\system32\services.exe`), e `vgc.exe` (pid 1746893→... `TQ off=2 ... [2]=C:\Program Files\Riot Vanguard\vgc.exe`) → qemu filho do serviço vgc.
3. **Fluxo completo funcionando**: `services.exe` (QEMU) → `wineserver` (qemu plano), `wineboot --init`, `winedevice`×2, `svchost`, `plugplay`, `winemenubuilder`… todos via qemu plano (log `s3/w3`), e `vgc.exe` servo casado → qemu `-qemu-children` → USD presente (10.209 traps `nr=63/58` em `ud1/err`, `rip=5702db6cc/6dc`) → log do serviço `vgc_2026-12-29_17-58-20.log` 9 linhas (`0/108/286/58/52/54/16 vgk/286/90: 55786963`) → **para após `90`** (mesmo patamar §153/§154; sem `141/91/181/67`).
4. **`LWK_RK_ONLY=<token>` no `librktrace.c`** (novo, `lwk-tools/unicorn_vgc/qemu/librktrace.c`): o plugin só abre/escreve o `.rkq` para o processo cujo `/proc/self/cmdline` tem um argumento não-opção contendo o token (ex. `vgc.exe`); os demais geram arquivo vazio/nenhum (o `vgc.exe` filho 1782730 → `v3/1782730.rkq` de 386 MB; com cap `LWK_RK_MAXSTEPS=4M` → 160 MB/4M).
5. **Quem é o qemu filho do vgc**: no `.rkq` do filho (ex. `dg1/1798343.rkq`, 4M records) os RIPs são `0x2aaaab*` (ntdll.so/glibc), `0x6f…` (**PE ntdll.dll do prefixo** — `0x6f6ab8ad8280` = `ntdll` stub) e `0x5555555*` (stub qemu) — **o qemu filho do vgc é o processo que carrega o PE vgc.exe** (mesmo pid `1802327 comm=vgc.exe exe=qemu-x86_64 -qemu-children … wine-preloader wine C:\…\vgc.exe` com `maps` de 0x564700000 durante o run), mas nos primeiros 4M–9.6M steps ele ainda não executou `0x5702d…` (o PE vgc só é alcançado depois; o cap 12M em `v3` também não pegou; a 1ª vez que o vgc toca o PE é depois do scan USD ~10k traps = ~50M steps com plugin). Os `.rkq` dos qemus planos (`winedevice`, `plugplay`, `svchost`, `wineserver`) são pequenos (~150–600 KB) e também sem PE vgc.
6. **Limpeza**: diretórios `w1..w5, x1, sv1, lt1, tr1, v3, vt1, vt2, dg1, dg2, ud1, ud2` removidos; `guard_vgc.sh stop-all` OK; 0 qemu/vgc/wine.

`PRÓXIMO`: (a) capturar o `.rkq` do qemu do vgc (pid `comm=vgc.exe exe=qemu-x86-64`) com `LWK_RK_ONLY=vgc.exe` e cap ~12–40M para incluir a 1ª execução do PE `0x5702d…` (após o scan USD) — converter com `qemu_steps_to_rktrace.py` e analisar com `rktrace.py`/griffin fast; (b) atacar o corte pós-`90` (o vgc prova que `90` é o último campo antes da rede `141`; ver por que o serviço para ali — provável espera no vgk/vgm ou thread de rede) usando o trace do qemu filho do vgc.

### Atualização 2026-12-29 (156) — strace no fluxo completo: `vgc` que loga 90 é **nativo** (USD 11844); o filho qemu `-qemu-children` do vgc recebe **SIGQUIT** do SCM (tgkill de thread do qemu pai) em ~10 s; sem exit_group(324)

`FATO` (run `st1` e `st2`: `services.exe` sob QEMU + `LWK_QCHILD_MATCH=services.exe,vgc.exe`, USD debug ON, `strace -f -tt -e trace=exit,exit_group,execve,prctl,tgkill,tkill,kill,rt_sigaction`; `st1/strace.log`, `st2/strace.log`):
- **O vgc do serviço é um processo NATIVO**: pid 1843296 = `execve(wine-preloader, [wine-preloader, wine, C:\Program Files\Riot Vanguard\vgc.exe])` às 18:09:46 (SEM `qemu -qemu-children`), `prctl(PR_SET_NAME,"vgc.exe")`, e ele mesmo faz **11.844 SIGSYS** (USD via `prctl(PR_SET_SYSCALL_USER_DISPATCH)` na própria thread 1843375, `si_call_addr=0x5702db6fc/6ec/70c/7ec…`), escreve `vgc_2026-12-29_18-09-54.log` (9 linhas até `90: 56481497`) e fica vivo até o `stop-all` (SIGKILL 18:11:07).
- **O filho qemu do vgc** (1843883: `execve(qemu-x86_64, ["-qemu-children", wine-preloader, wine, vgc.exe])` às 18:10:29, `prctl(PR_SET_NAME,"vgc.exe")` 18:10:29.35) é morto por **`tgkill(1843883, 1843998, SIGQUIT)`** às 18:10:39.42 — 10 s após subir; o emissor é a **thread 1843200 do qemu pai (guest services.exe / SCM)**. O mesmo padrão em `st1`: o qemu filho 1834839 sobe 18:07:51.23 e recebe `tgkill(1834839, 1840865?/1834865, SIGQUIT)` + SIGUSR1 ao pai 18:08:01.5 (10,0 s depois), e os `winedevice` qemu 1834623/1834712 também recebem `SIGQUIT` do mesmo 1834118. **Não** há `exit_group(324)`/`exit(324)` do vgc neste caminho: o serviço sai por SIGQUIT do SCM — é o mesmo padrão "SIGQUIT nos threads" já visto nos runs `waitsnap_svc*` (§11) quando o driver gdb encerrava.
- **O qemu filho 1843883 só roda ~10 s** (antes de qualquer scan USD: 2 SIGSYS no `st2`, 0 no `st1`); o vgc nativo 1843296 é quem faz o self-scan USD e o log `0..90`. Ou seja, **dois** processos vgc coexistem: nativo (log até 90) + qemu `-qemu-children` (morto por SIGQUIT do SCM).
- **`st1`**: USD só no nativo (1905 traps `5702db6cc/6dc` = 948/957) e no qemu filho 0; `exit_group(324)` ausente em todo o `strace.log` (grep 0). O `SIGQUIT` é a forma de término do vgc-qemu neste fluxo (não o exit 324 do §149, que era do run vgc plano sem serviço).

`PRÓXIMO`: (a) no qemu filho do vgc (1843883) o SIGQUIT vem do SCM (thread 1843200 do pai) ~10 s após start — ver por que o SCM encerra o vgc filho: é o `@@` de timeout do `StartServiceCtrlDispatcher`/`WaitForSingleObject` do pai, ou o vgc nativo 1843296 (que loga até `90`) e o qemu filho competem? (b) o vgc nativo 1843296 faz USD com `si_call_addr=0x5702db6fc` (outro stub, `0x5702db6fc` = `lseek`? ver) — anotar que o nativo loga até 90 e então para; (c) o corte pós-90 está no vgc **nativo** (o qemu filho nem chega ao scan neste fluxo); rodar sem o qemu filho (ou com match só `services.exe` para SCM iniciar o vgc nativo) e capturar o pós-90 no nativo via strace `-e trace=%net,write,read` com timestamps.

### Atualização 2026-12-29 (157) — vgc nativo (match só `services.exe`) loga 0..90 e fica vivo em `read()` periódico (1 s) de pipes do wineserver; sem `141`; sem sockets; o self-scan USD no nativo usa stubs `0x5702db6cc/6ec/6fc/6dc`

`FATO` (run `sn2`: `services.exe` sob QEMU com `LWK_QCHILD_MATCH=services.exe`, sem filho qemu do vgc; `strace -f -tt -p <vgc nativo> -e trace=read,write,openat,connect,socket,poll,select,futex,exit,exit_group,nanosleep`; `sn2/vgc.strace`, `sn2/vgc.pid` = 1865893):
- O SCM sobe o vgc **nativo**: pid 1865893 = `execve(wine-preloader, [wine-preloader, wine, C:\Program Files\Riot Vanguard\vgc.exe])` 18:13:19.8 (`PR_SET_NAME "vgc.exe"` 18:13:20.0), `prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SET_SYSCALL_USER_DISPATCH, 0x7e8836800000, 0x211d90, 0x3a340)` 18:13:20.0; **11.713 SIGSYS** no `exec.log` do `sn1` (`si_call_addr=0x5702db6cc/6dc/6ec/6fc`, `si_syscall=__NR_uname/vfork/fdatasync/lseek` = tabela runtime do wine). O vgc nativo tem **6 threads** no attach.
- Log: `vgc_2026-12-29_18-12-28.log` 9 linhas até `90: 56635801`; depois disso **nenhuma linha** (→ sem `141/91/181/67`).
- **Pós-90 o vgc nativo fica vivo em I/O idêntico, periódico (1,000 s)**: thread 1865926 alterna `read(24, 0x03 0x01 0x00…) = …` e `read(27, "\x0c\xd7C\x00\x01\x00\x00\x00\x02\x01\x00\x00\x00\x00\x00\x00", 16) = 16` a cada 1,000 s (handles 24/27, dados do wineserver); threads 1865922 (`read(18)`), 1865893 main (`read(8)`) bloqueados; **0 connect/socket/poll/select/nanosleep/exit** no `vgc.strace` — não há espera de rede nem saída: o vgc fica parado em loop de leitura do wineserver, sem iniciar a fase `141` (que na referência é disparada pela thread do pipe ao ler o `0x64` do cliente — ver §30/§52: `141` só aparece depois de um `0x64` de `VALORANT-Win64-Shipping.exe`/probe).
- `sn2` também: o filho qemu do vgc (`1860652`) só aparece 40 s depois, sem qemu-children (plain) — não é o vgc que loga.

`CONCLUSÃO`: no fluxo "serviço nativo" o vgc executa 0..90, faz o self-scan USD e fica vivo lendo o wineserver 1/s; `141/91/181` dependem do handshake com o cliente (pipe `0x64/0x65`, §30) — sem cliente/probe não há `141` (coerente com `docs/vgc_log_fields.md`: a referência 1.19.4 mostra `141` 17 s depois do `90`, quando o cliente joga). O próximo passo real é reativar o probe (`lwk-tools/unicorn_vgc/real/probe-la.js` / `lab-vanguard`) contra o pipe `\\.\pipe\933823D3-…` **com o vgc nativo vivo** para provocar `141/91/181/67/…` e as threads; o tracing vgc-only do handshake pode então ser feito no processo nativo (não no qemu filho morto por SIGQUIT).

`Limpeza`: `sn1/sn2` removidos; `guard_vgc.sh stop-all` OK; 0 qemu/vgc/wine.

### Atualização 2026-12-29 (158) — probe do cliente (`probe-la.js` via `Riot Client.exe` `ELECTRON_RUN_AS_NODE=1`) com o vgc **nativo** vivo: **dispara `141/91/181/HB`** (17 linhas) e o vgc manda `16 vgk/27 vgm.exe/28 0/286: 0xe000013a`; sem `67/191/155/208/70/71` (é o HB `E000013A` do §30)

`FATO` (run `sn4`/`hs1`: `services.exe` sob QEMU com `LWK_QCHILD_MATCH=services.exe` — vgc **nativo** no SCM; probe = hardlink/cópia de `Riot Client.exe` como `VALORANT-Win64-Shipping.exe` na pasta `RiotClientElectron` (cwd lá; `ELECTRON_RUN_AS_NODE=1`, `probe-la.js` -> `C:\lwk-probe-la.js`, out `C:\lwk-probe.out`)):
- Probe: `f64 len=103` → `connected attempt=1` → `send 0x64` → `wrote 0x64` → `send 0x65 len=1330` → `wrote 0x65` → closed. (Pipe `\\.\pipe\933823D3-C77B-4BAE-89D7-A92B567236BC`.)
- Log `vgc_2026-12-29_18-18-07.log` (17 linhas, decrypt): `0,108,286,58,52,54,16 vgk,286,90: 56912120` + **`141: la.vg.ac.pvp.net:8443;la2.vg.ac.pvp.net:443`**, `91:`, **`HB: E000013A`**, `181: 0 ; 42 ; 480 ; 488959936; 00000000-... ; ;`, `16: vgk`, `27: vgm.exe`, `28: 0`, `286: 0xe000013a`.
- Ou seja: o handshake pós-90 **existe** quando há cliente: `141/91/181/HB`, mas cai no `HB: E000013A` (o token placeholder `0x41×1186` do probe → HB local antes do token, §30) em vez de `67/191/155/208/70/71` da referência 1.19.4 saudável; e com `27: vgm.exe/28: 0` (vgm não achado) o vgc sai `0xe000013a`.
- `hs1/vgc.strace` (strace -f -p no vgc nativo 1887688 desde 18:18:14, a partir do 0x64 às 18:18:25): 47 SIGSYS USD novos pós-0x64 (`0x5702db90c fcntl ×8, 0x5702db67c fork ×8, 0x5702db69c rt_sigreturn ×9, 0x5702db6fc lseek ×8, 0x5702db6ec fdatasync ×8, 0x5702db7ec poll ×4, 0x5702db71c lstat ×2`), writes no fd 25/34, reads 30/27/28, e **0 socket/connect** no vgc (o `141` é local — coerente com §"HB não é rejeição do gateway").
- Antes do probe (18:18:14–24) o vgc fazia exatamente o loop 1 s de `read(27)/read(30)` do §157.

`PRÓXIMO`: (1) para chegar a `67/191/155/208/70/71` em vez de `HB: E000013A`, usar token/UUID reais (o probe usa placeholder `0x41` e UUID zero; ver §30: `0x65` com token real → `181` sem HB; `generic-c65` registra `181` sem HB) e `vgm.exe` presente (`C:\Program Files\Riot Vanguard\vgm.exe` — `27: vgm.exe/28: 0` = o SCM/não tanto; `28: 0` indica falha ao achar); (2) as 4 threads (main + 3 polling) são criadas nesse estágio do handshake (validar com o strace/snapshot: no `hs1` o nativo tem 6 threads no attach + fds 25/27/28/30/34); (3) com o handshake chegando a 67/… capturar o trace do vgc nativo (não-qemu; o qemu filho é morto por SIGQUIT, §156) — o `ui` do trace nativo pode ser feito com gdb/LD_PRELOAD como §11/§30.

`Limpeza`: `hs1,sn3,sn4` removidos; `C:\lwk-probe*` e `VALORANT-Win64-Shipping.exe` removidos; `guard_vgc.sh stop-all` OK; 0 qemu/vgc.

### Atualização 2026-12-29 (159) — token/UUID não-placeholder no probe com vgc nativo: probe não conectou (cwd/`VALORANT-Win64-Shipping.exe` no `drive_c` precisa ser cópia, não hardlink); threads do vgc nativo = 6 (2 vgc + 4 wine_sechost_se = ServiceMain/SCM RPC); o HB não muda com token/UUID reais (§30 já provou)

`FATO` (runs `hs2/hs3/th1`, 18:20–18:25, `services.exe` sob QEMU `LWK_QCHILD_MATCH=services.exe`, vgc nativo):
- Tentativa de `probe-real.js` (player UUID `b30c89b5-…`, session `6b299bd7-…`, token preenchido `(i*37+11)&0xff` com prefixo JWT): o probe via `wine 'VALORANT-Win64-Shipping.exe' 'probe-real.js'` falhou (`ShellExecuteEx failed: File not found` / `Application could not be started`) — o probe-la.js só conecta quando o `VALORANT-Win64-Shipping.exe` está na pasta `RiotClientElectron` (cwd) ou o caminho do script bate; o `hs3` com `probe-real.js` no cwd e exe em `drive_c` não executou. As 2 tentativas não trouxeram `141` novo (log 9 linhas).
- Snapshot de threads do vgc nativo (pid 1916917, `th1/threads.txt`, 18:24:41 e 18:24:55 — pre e post-probe): **6 threads**: 3× `vgc.exe` (1916917 main, 1916918, 1916946) + 3× `wine_sechost_se` (1916947, 1916950, 1916951 = threads do sechost/RPC do StartServiceCtrlDispatcher no Wine). Não são as 4 threads da referência (main + 3 polling): a do `67/191/155/208/70/71` só nasce no caminho saudável (pós-`181` sem HB; §"threads" 2026-12-25 (8): no lab a thread do pipe = 141/181 e a polling = 90/91/HB; a 3ª (67) não é criada antes do HB).
- `§30` já registrava: "Token placeholder, UUID real e token Riot real não mudam o `HB`" e "`HB: E000013A` é disparado pelo `0x64` (only64), antes do token"; e `generic-c65` (só 0x65) gera `181` sem HB. Ou seja: **não é o token/UUID que evita o HB**, é a ordem/combinação dos frames — o `HB` sai após o `91`/`22C00C` na thread de polling, e `181` é logado pela thread do pipe em paralelo.

`CONCLUSÃO`: repetir o probe com token/UUID "reais" não é o caminho para `67/191/…` — o HB é local (pós-`91`, `22C00C`), independe do token (já testado no §30), e o lab já roda `141 → 91 → HB → 181` com 3 threads (2 vgc + sechost). Para chegar a `67/191/155/208/70/71` e à 3ª thread do handshake é preciso outra coisa: no lab a branch do HB está no estado VM da thread polling após `91` + `22C00C` (ver §"HB isolated" / "BLOQUEIO": a variável que seleciona o bloco HB é interna à VM, não vem de token/rede/host). Próximo: (1) repo do probe OK (copiar `VALORANT-Win64-Shipping.exe` para `RiotClientElectron` como no `sn4` que conectou) + `0x65` apenas (sem `0x64`) para ver se `181` sem HB destrava a 67-thread (`generic-c65`); (2) usar a topologia de threads do §11 (`gs=0x31000` polling → cria 3 threads `0x564c69b18`; a do 67 na referência é uma das 3 criadas no startup?) para validar quais threads existem no `sn4` (com HB) vs `generic-c65`; (3) sem devirtualizar a VM/branch do HB, não há como o host/prefixo mudar o desfecho.

### Atualização 2026-12-29 (160) — repetição do `generic-c65` (só `0x65`) com o vgc nativo vivo: probe não executou (wineserver/`drive_c` instável na 1ª tentativa; cópia `cp` em `RiotClientElectron` é efêmera), threads inalteradas (6, sem 67-thread); nada de `181` sem HB neste run

`FATO` (runs `c65/c65b/c65c/c65d/c65e`, 18:26–18:34, `services.exe` sob QEMU `LWK_QCHILD_MATCH=services.exe`, vgc nativo): tentativa de probe "só `0x65`" (`probe-c65.js`: `f65` com player UUID `b30c89b5-…`, session `6b299bd7-…`, token `0x41×1186`, sem `0x64`):
- `c65`/`c65b`: `wine 'VALORANT-Win64-Shipping.exe' 'probe-c65.js'` → `ShellExecuteEx failed: File not found` / `Invalid file descriptor to ICU data received` (o Electron não achou o exe/script; a cópia de 239 MB em `RiotClientElectron` por `cp` não persistiu entre runs — `ls` depois não mostra o arquivo).
- `c65e`: cópia confirmada antes (`files.txt`: `VALORANT-Win64-Shipping.exe` 239 MB e `probe-c65.js` 1364 B em `RiotClientElectron`), cwd lá, `wine 'C:\VALORANT-Win64-Shipping.exe' 'C:\Riot Games\Riot Client\RiotClientElectron\probe-c65.js'` → `wine: failed to open "C:\\VALORANT-Win64-Shipping.exe"` (o wineserver não via o arquivo recém-copiado — provavelmente porque o prefixo `pfx` usado está com `drive_c` estranho: `/tmp/opencode/pfx` → `readlink` mostra `Riot Games` como pasta real e o `df` do diretório reportou o mount do prefixo principal; cuidado: não investigar mais o prefixo, é descartável).
- Em todos: o vgc nativo (pid 1975321, 6 threads: 3 `vgc.exe` + 3 `wine_sechost_se`) não mudou de threads (pre 18:33:35 / post 18:33:53 idênticos) e o log ficou em 9 linhas (`vgc_2026-12-29_18-33-…log`, sem `141`). Ou seja, **não houve probe efetivo** nesses runs — o resultado do `generic-c65` (`181` sem HB) continua só do §30, sem nova evidência.

`PRÓXIMO` (recomendado): em vez de depender do `drive_c` do `pfx` (que tem symlink/mount inconsistente), voltar ao **muito estável `sn4`/`hs1`** (que conectou): `./run_hs.sh` / a versão que rodou em §158 (cópia do exe em `RiotClientElectron` + `wine 'C:\VALORANT-Win64-Shipping.exe' 'C:\lwk-probe-la.js' 'C:\lwk-probe.out'` a partir do cwd) e editar **no lugar** o `probe-la.js` para mandar só `f65` (remover `s.write(f64, …)`), ou seja, reproduzir exatamente a receita que funcionou (mesmo caminho/cwd) com só o frame 0x65. Esperado (§30): `181` sem `HB`; aí então: (a) ver se a 67-thread nasce (threads do vgc nativo mudam?), (b) capturar trace ≤40M do vgc e comparar com `v119_vgc_verbose_trace_20261221.log`.

`Limpeza`: `c65*` removidos; `VALORANT-Win64-Shipping.exe`/`probe-c65.js`/`lwk-probe*` removidos; `guard_vgc.sh stop-all` OK; 0 qemu/vgc.

### Atualização 2026-12-29 (161) — FEITO: probe só `0x65` (receita `sn4/hs1`, `probe-la.js` editado no lugar) com o vgc nativo vivo → **`181` SEM `HB`** (`181: 0 ; 42 ; 484 ; 488959936 ; 00000000-…`), depois `48: 0 ; 42 ; 484 ; 0`; **sem `67/191/…`** e thread do 67 **não nasce** (6 threads antes/depois); o vgc nativo fica vivo (`16 vgk`/`286` não aparece após `48`)

`FATO` (run `c65f`, 18:34:57–18:36, `services.exe` sob QEMU `LWK_QCHILD_MATCH=services.exe`, vgc nativo pid 1993725; receita exata do `sn4/hs1`: `Riot Client.exe` → `VALORANT-Win64-Shipping.exe` em `RiotClientElectron`, cwd lá, `wine 'VALORANT-Win64-Shipping.exe' 'C:\lwk-probe-la.js' 'C:\lwk-probe.out'`, com `probe-la.js` editado no lugar para **só** `s.write(f65)` — `send 0x65-only len=1330`, `wrote 0x65`, `no-pipe-after-wait`; sem `0x64`):
- Log `vgc_2026-12-29_18-34-57.log` (11 linhas, decrypt):
  `0, 108, 286: 0, 58: 0, 52:, 54:, 16: vgk, 286: 0, 90: 57983613` + **`181: 0 ; 42 ; 484 ; 488959936; 00000000-0000-0000-0000-000000000000 ; ;`** (tid 532, thread do pipe) + **`48: 0 ; 42 ; 484 ; 0`** (tid 184, main). **Sem `141`, sem `91`, sem `HB: E000013A`** — confirmando o §30: `generic-c65` → `181` sem HB.
- Threads do vgc nativo (pid 1993725) pre (18:35:29) e post (18:35:45): **idênticas, 6**: 3 `vgc.exe` (main + 2) + 3 `wine_sechost_se`. A 67-thread **não nasce** neste caminho.
- O vgc nativo ficou **vivo** até o `stop-all` (sem `286: 0xe000013a`, sem `27: vgm.exe`); o `48:` é o último registro (ideia de "fechar/limpar" após o `181`).

`CONCLUSÃO`: o caminho sem HB (`só 0x65`) está reproduzido (181 + 48), mas ainda não é a sequência saudável (falta `141/91` e a 67-thread com `67/191/155/208/70/71`): o `141/91` só vêm com o `0x64` (que dispara o `91` + `22C00C` + HB), e sem HB não há 67-thread. Ou seja: a referência `141 → 91 → 181 → 67 → …` exige `141/91` (via 0x64) **e** `181` (via 0x65) **sem HB** — no lab o 0x64/mesmo 0x65 dá HB (pós-91/22C00C), e só 0x65 dá 181+48 sem 91/141. Próximo: (a) mandar `0x64` **e** `0x65` em sequência (0x64 → 0x65) e ver se o `HB` ainda aparece (ou se o 0x65 suprime o HB); (b) capturar trace ≤40M do vgc nativo (não-qemu) no caminho `c65f` e comparar com o `v119` (thread do `181` = tid 532; threads 6).

`Limpeza`: `c65f` removido; `VALORANT-Win64-Shipping.exe`/`probe-c65.js`/`lwk-probe*` removidos; `guard_vgc.sh stop-all` OK; 0 qemu/vgc.

### Atualização 2026-12-29 (162) — ordem 0x64→0x65 vs 0x65→0x64: o HB não é suprimido; a ordem só decide se `181` vem antes de `141` (0x65-first: `181 → 141 → 91 → HB`); ambas terminam em HB + 286 0xe000013a, `28: 0` (vgm); 67-thread não nasce (vgc sai antes)

`FATO` (runs `c64a`/`c64b`, receita sn4/hs1, vgc nativo):
- `c64a` (`probe-a.js`, 0x64→0x65, 18:36:58): log 16 linhas: `141 → 91 → HB → 181 → 16 vgk → 27 vgm.exe → 28 0` (sem `286`).
- `c64b` (`probe-b.js`, **0x65 primeiro**, 18:38:27, 17 linhas): `181 (tid 524) → 141 (tid 524) → 91 (tid 172) → HB (tid 172) → 16 vgk → 27 vgm.exe → 28 0 → 286: 0xe000013a`. A ordem dos logs segue a ordem dos frames; o **HB aparece dos dois jeitos** (não é suprimido pelo 0x65 antes).
- Threads no `c64b` (pre/post): o vgc encerra logo após o `286` (processo some — `*` no /proc), então a 67-thread não chega a ser observada; confirmado: HB + `27: vgm.exe, 28: 0` → `286 0xe000013a` → sai.

`CONCLUSÃO`: (1) O HB é disparado pela recepção do 0x64 (thread polling, pós-91/22C00C) **independentemente** da ordem — não há combinação de ordem de frames que evite o HB; só o `0x65` sozinho (c65f §161) gera `181+48` sem HB/91/141 e mantém o vgc vivo. (2) Para a sequência saudável (141→91→181→67→…) é preciso que a branch do HB não seja tomada após o 91 (estado interno VM, §"HB isolated"/BLOQUEIO) — ou uma variante do protocolo em que o 0x64 chega **depois** do 0x65 e é lido de outro modo (no c64b o 0x65-first não impediu o HB). (3) `27: vgm.exe / 28: 0` (vgm não encontrado pelo vgc) + HB → `286: 0xe000013a`; `vgm.exe` existe em `C:\Program Files\Riot Vanguard\vgm.exe` — o `28: 0` é do SCM/service vgm (não registrado). Tentar `sc create vgm`/registro do serviço vgm e re-rodar o c65f (que fica vivo) para ver se o `181` sem HB passa a `67/…`?

### Atualização 2026-12-29 (163) — serviço `vgm` criado no registro (Start=2) + probe só `0x65`: log igual ao §161 (`181` + `48`, sem HB), `27: vgm.exe/28: 0` **não aparece** no caminho 0x65-only, threads continuam 6 (sem 67-thread), vgc vivo; `system.reg` restaurado

`FATO` (run `vgm2`, 18:41–18:43: `system.reg` do pfx ganhou `[System\ControlSet001\Services\vgm]` com `ImagePath=C:\Program Files\Riot Vanguard\vgm.exe`, `Start=2`, `Type=0x10` (backup `system.reg.bak-vgm`); vgc nativo via SCM; probe `0x65`-only da receita `sn4`):
- Log `vgc_2026-12-29_18-41-41.log` (11 linhas): `0…90` + `181: 0 ; 42 ; 484 ; 488959936; …` + `48: 0 ; 42 ; 484 ; 0` — **idêntico ao §161** (sem HB, sem `27/28`, sem `141/91`).
- Threads do vgc nativo (pid 2035461) pre (18:42:12) e post (18:42:34): **6** (3 `vgc.exe` + 3 `wine_sechost_se`); nenhum processo `vgm.exe` sobe (`ps -eo pid,comm | grep vgm` vazio); 67-thread **não nasce**.
- `system.reg` do pfx restaurado do `bak-vgm` (sem serviço vgm) e `vgm2`/probes removidos.

`CONCLUSÃO`: o `27: vgm.exe / 28: 0` do §158/§162 é do caminho pós-HB (após o `0x64`/HB) e não do 0x65-only; registrar `vgm` não muda o 0x65-only (181+48, vivo, 6 threads) nem cria a 67-thread. A 67-thread e `67/191/155/208/70/71` seguem ausentes em ambos os caminhos do lab (HB ou 0x65-only). `PRÓXIMO` real: capturar trace do vgc **nativo** no caminho 0x65-only (thread do 181, tid 532) e comparar com o v119; e na parte do HB, investigar `27: vgm.exe/28: 0` pós-HB (o que o vgc procura em vgm.exe — `sc query vgm`/service/pipe?).

### Atualização 2026-12-29 (164) — `27: vgm.exe / 28: %zu` no fluxo emulado = `CreateToolhelp32Snapshot` + `Process32FirstW` (contagem de processos por nome, não spawn/pipe); no 0x65-only (vgc vivo) `27/28` não saem; `28: 0` = nenhum vgm.exe vivo na lista de processos (não é serviço/pipe) → `286: 0xe000013a`

`FATO` (docs §"fluxo emulado da main", `/tmp/opencode/uc_trap_coinit.py` / `trap_coinit12..24.log`, insns):
- Ordem: `16: %s` (2479181) → **`27: %s`** (2958313) → `CreateToolhelp32Snapshot` + `Process32FirstW` → `237: %u ; %S ; %d` (3328289) → **`28: %zu`** (3642986) → `SetServiceStatus` → `RegSetValueExW(LastExitCode)` → `286: 0x%08x` → `ExitProcess`.
- Ou seja: `27: vgm.exe` é o **nome procurado** e `28: <n>` é o **número de processos** com esse nome na enumeração (Process32First/Next) — `28: 0` = **nenhum `vgm.exe` vivo**; não é `sc query`/serviço/pipe. Consequente: criar o serviço `vgm` no registro (§163) não muda nada (o vgc não consulta o SCM do vgm; procuraria um **processo** vgm.exe em execução) e no 0x65-only o caminho nem chega ao `27/28` (fica vivo em `181`+`48`).
- No HB-path (`0x64`, §158/§162) `27: vgm.exe → 28: 0` → `286: 0xe000013a`: o vgc procura um **processo** `vgm.exe` vivo; se houver (ex.: `C:\Program Files\Riot Vanguard\vgm.exe` rodando nativo no mesmo prefixo), `28:` seria ≥1 e o caminho pode mudar.
- `237: %u ; %S ; %d` (entre `27` e `28`) = o nome do processo casado na enumeração (emulação: `280/88/237` não aparecem nos logs normais; são emits de nível/condição diferente).

`PRÓXIMO` (barato): subir `vgm.exe` nativo no prefixo (`wine 'C:\Program Files\Riot Vanguard\vgm.exe'` como o vgc nativo, `WINEPREFIX=pfx`) **antes** do probe 0x64+0x65, para o `Process32FirstW` ver um `vgm.exe` (28≥1) — ver se o HB-path troca `27: vgm.exe/28: 0`→`28: 1` e se `286: 0xe000013a` vira sucesso/67; (alternativa: o `vgm.exe` precisa ser o processo com quem o vgc fala via `\\.\pipe\…` — ver nome do pipe nos strings do vgm/vgc). Depois: trace do vgc nativo no caminho escolhido (§"HB isolated" já mapeou o HB; falta o ramo pós-28).

`Limpeza`: `c64/`, `c64*`, `vgm2/` removidos; `system.reg` restaurado (sem vgm); `guard_vgc.sh stop-all` OK; 0 qemu/vgc.

### Atualização 2026-12-29 (165) — subir `vgm.exe` nativo NÃO funciona: `vgm.exe` crasha no Wine (`Unhandled exception code c0000409 flags 1 addr 0x7ff74cd69b71`, rc=9) → nunca há processo vgm.exe vivo → `Process32FirstW` vê 0 → `28: 0` → `286: 0xe000013a`; o probe 0x64+0x65 viu `28: 0` mesmo com o vgm lançado (18:44:58) como irmão

`FATO` (run `vgm3`, 18:44–18:47):
- `wine 'C:\Program Files\Riot Vanguard\vgm.exe'` (nativo, `WINEPREFIX=pfx`): `vgm.log` só tem a linha de lançamento; o processo morre em <2 s com `011c:err:seh:NtRaiseException Unhandled exception code c0000409 flags 1 addr 0x7ff74cd69b71` (rc=9). Consequência: nenhum `vgm.exe` aparece em `ps`.
- Probe 0x64+0x65 com o vgm lançado 16 s antes: log `vgc_2026-12-29_18-44-48.log` (16 linhas): `141 (tid 540) → 91 → 181 → HB: E000013A → 16 vgk → 27: vgm.exe → 28: 0` — **idêntico ao §162** (28 continua 0).
- Ou seja, `28: 0` é só o resultado da enumeração (0 processos com nome vgm.exe); o `vgm.exe` rioc não consegue rodar sob Wine (c0000409 = STATUS_STACK_BUFFER_OVERRUN no Wine). Registrar serviço (§163) e lançar o exe (§165) não produzem um vgm.exe vivo → `28` não sobe.

`PRÓXIMO` (por ordem de custo): (a) `winemenubuilder`/`vgtray`/`vgm` no Wine — por que o vgm.exe crasha (c0000409) — se for falta de arg (`--service`?) ou versão de Wine; (b) se algum outro caminho do vgc usa o nome vgm.exe (ex.: pipe); (c) no HB-path o código `0xe000013a` é o `286` de falha pós `28: 0`; sem um vgm.exe vivo não há como passar de `28: 0` nessa etapa — a menos que o `28: 0` seja aceitável e o `0xe000013a` venha do HB (já isolado no §"HB isolated": branch interna da VM pós-91/22C00C).

### Atualização 2026-12-29 (166) — por que `vgm.exe` crasha: `NtRaiseException Unhandled exception code c0000409 flags 1 addr` = base vgm + **0x149b71** (`.grfn1`, virtualizado), **imediatamente após** `NtSetInformationProcess(ProcessInstrumentationCallback=0x28)` + `NtCreateThreadEx(start=0x7ff777ecdf40)` — é o mesmo anti-debug/guard do vgc (TLS callback → RtlAddVectoredExceptionHandler → NtCreateThreadEx → crash); sem args (`--service`, `-service`, `--resident`, `/service`) muda nada (todos rc=9, 0 mensagem)

`FATO` (runs `vgm4`, WINEDEBUG `+seh,+loaddll`/`+relay`):
- `wine ...\vgm.exe` com qualquer arg → rc=9, `err:seh:NtRaiseException Unhandled exception code c0000409 flags 1 addr <base+0x149b71>` em todos (base 0x7FF6A2AD0000 no b.log → 0x7ff6a2c19b71; base 0x7FF774FB0000 no c.log → 0x7ff7750f9b71). **0x149b71 ∈ `.grfn1`** (disasm: `lea/and/imul` = bloco VM), não em `.text`.
- Sequência antes do crash (c.log, 0024): `TLS callback (PROCESS_ATTACH)` → `RtlAddVectoredExceptionHandler(1, 0x7ff777ea8c90)` → `NtSetInformationProcess(-1, 0x28 /*ProcessInstrumentationCallback*/, …, 8)` → `NtCreateThreadEx(start=0x7ff777ecdf40, arg=0x8500920140)` → (thread 0108 em `NtDelayExecution` loop) → `0x149b71` c0000409. Sem `NtQueryInformationProcess(ProcessDebug*)`, sem `NtDeviceIoControlFile`/vgk, sem `WSAStartup`/socket antes do crash.
- `c0000409` = STATUS_STACK_BUFFER_OVERRUN (fast-fail típico de anti-debug/guard ou stack cookie). O vgm não abre o device `vgk` nem rede; só a inicialização (TLS callback + callback de instrumentação + thread) e já cai — é o mesmo padrão do vgc int3 (`0x564807774`), mas aqui a VM decide o fast-fail.

`IMPLICAÇÃO`: não dá para ter `vgm.exe` vivo no Wine sem resolver o guard do vgm (VM); `28: 0` persiste; o HB-path (`0x64`) segue `27: vgm.exe → 28: 0 → 286: 0xe000013a`. Para a sequência saudável o caminho continua sendo o estado VM do HB pós-91/22C00C (branch interna; §"HB isolated") — o vgm.exe não é pré-requisito para `141/91/181` (o c64b/sn4/sn8 já os produzem).

`Limpeza`: `vgm4` removido; `guard_vgc.sh stop-all` OK; 0 qemu/vgc.

### Atualização 2026-12-29 (167) — auditoria dos artefatos RKTRACE existentes: `qemu-vgc-handshake/vgc_handshake.rktrace` (6.152.960 records) tem só 2 faixas de RIP (`0x2aaaab*` glibc/ld/ntdll.so 6.10M + `0x5555555*` stub qemu 50k), **0** em `0x6f*`/`0x5702d*`/`0x5647*`; `v119_40m_nopin_20261220.rktrace` (1.7 GB, 40M) é a referência real amp; começa em `0x14705a47c` (vgc image preferida 0x140000000, image_size 0x8dfd000, flags=1) — 5M primeiros all em 0x1470/0x148

`FATO` (validação com `.venv-griffin`/`/root/.pyenv/.../python3.10` + `lwk-tools/rktrace.py` `RKTraceV2Reader`):
- `lwk-tools/out/qemu-vgc-handshake/vgc_handshake.rktrace` (126.381.481 B; header `RKTR v2 x64 interval=1024 preferred=0 runtime=0 image_size=0 flags=0`; lido até o fim: **6.152.960** records; tids todos 0):
  - faixas: `0x2aaaab*` = 6.102.366; `0x5555555*` = 50.594; **0** em `0x6f…` (PE ntdll), **0** em `0x5702d…` (PE vgc), **0** em `0x5647…`.
  - É o trace do prelúdio (só ntdll.so/glibc/ld + stub do QEMU) — **não é** um trace do handshake com o PE do vgc; a cap de 8M do run rk3 (§140) não chegou ao PE. O `lwk-tools/out/qemu-vgc-handshake/vgc_handshake_log.txt` confirma o mesmo log 17 linhas do §140 (`141/91/HB/181/16/27/28/286`).
- `lwk-tools/out/v119_40m_nopin_20261220.rktrace` (1.747.359.085 B; header `arch=0x8664 preferred=runtime=0x140000000 image_size=0x8dfd000 interval=1024 flags=1` = HAS_SOMETHING): 5M records iniciais todos em `0x1470…`/`0x1480…` (vgc.exe image) — é a referência real (v119).
- `lwk-tools/out/v119_vgc_verbose_trace_20261221.log` (1.002.052 B, 13.176 linhas, WINEDEBUG `+seh,+file` do vgc real 01:07): `handle_syscall_opcode` 9.950×: `0x3f rip=0x5702db6cc` 5610×, `0x3a 0x5702db6dc` 4284×, `0x8 0x5702db6fc` 26×, `0x4b 0x5702db6ec` 26×, `0x18 0x5702db78c` 2×, `0x36 0x5702db55c` 1×, `0x1e 0x5702db56c` 1×; `EXCEPTION_BREAKPOINT addr=0x564807774` (int3 anti-debug) → `call_seh_handlers 0x564C52430 returned 0`; depois `CreateFileW Logs\vgc_*.log` → `NtWriteFile` (fd 0x8c, 40 B) → log; `svgctl` pipe (0x90) e `tbs.dll`/`Tbsi_GetDeviceInfo` stub, `NtQuerySystemInformation SystemCodeIntegrityInformation`, `get_firmware_info`; nenhum `NtCreateThreadEx` visível no log (threads criadas fora do filtro +seh/+file).

`CONCLUSÃO`: (1) o `.rktrace` do qemu-vgc-handshake existente está no prelúdio (só ntdll.so) — para comparar com o v119 seria preciso um trace ≤40M que inclua o PE vgc (`0x5702d…`), o que exige capturar o **vgc nativo** (não-qemu; o qemu filho morre por SIGQUIT, §156) ou um .rkq do qemu filho com cap que chegue ao scan (o plugin vê só ntdll.so até ~10M). (2) O log v119 confirma que o caminho saudável pós-scan é: `0x18 NtAllocateVirtualMemory` → **int3 `0x564807774` → SEH handler `0x564C52430` → continua** → `0x8/0x4b` (log) → depois `0x36`/`0x1e` (CodeIntegrity/firmware) → `141/91/181/index`.

### Atualização 2026-12-29 (168) — comparação estrutural: `v119_40m_nopin_20261220.rktrace` é do **target_driver** (D449, `target_driver_newest.sys`, base 0x140000000, `text 0x1470..`), **não do vgc.exe** — não serve como referência do handshake vgc; só o log `v119_vgc_verbose_trace_20261221.log` (13.176 linhas) é vgc

`FATO` (auditoria dos artefatos e do log do run, 18:56–19:00):
- `v119_40m_nopin_20261220.log` (86 MB): `target=/root/workplace/lwk-runtime/data/drivers/target_driver_newest.sys`; `trace_max_steps=40000000`; `[TARGET_PROFILE] preferred_base=0x140000000`; `[NT_KERNEL_PE] source=cache ...ntoskrnl` — é a captura **kernel/D449** (v1.19 driver), imagem `0x8dfd000` = target_driver_newest.sys (sha 17c3d7e4…), primeira RIP `0x14705a47c` (dentro do driver).
- `v119_40m_full_topology/` e `v119_40m_tail_topology/` (full.unique_edges.csv 1030 arestas, tail 11) — topologia do **driver** (frames d0/d1/d2…, calls 0x147D383F8/0x1489F6A4D), nada de `0x5702d*`/`0x5647*` do vgc (grep 0).
- `lwk-tools/out/qemu-vgc-handshake/vgc_handshake.rktrace` (6.152.960 records): 32.955 RIPs distintos em 2 faixas — `0x2aaaab*` (ntdll.so/glibc/ld: top `0x2aaaab5308a8/ac/b0` 569.385× cada; `0x2aaaab4934ca`; `0x2aaaab584c9d`) + `0x5555555*` (preloader qemu) — é o trace do **prelúdio** do qemu (wine-preloader/ntdll.so), sem PE vgc.
- `v119_vgc_verbose_trace_20261221.log` (13.176 linhas; WINEDEBUG `+seh,+file` do vgc real 01:07) é a **única** referência vgc: `handle_syscall_opcode` 9.950× (`0x3f @0x5702db6cc` 5610, `0x3a @0x5702db6dc` 4284, `0x8 @0x5702db6fc` 26, `0x4b @0x5702db6ec` 26, `0x18 @0x5702db78c` 2, `0x36 @0x5702db55c` 1, `0x1e @0x5702db56c` 1), `EXCEPTION_BREAKPOINT addr=0x564807774` → `call_seh_handlers 0x564C52430 returned 0`, `CreateFileW Logs\vgc_…` → `NtWriteFile 0x8c` → log, `svcctl` 0x90, `tbs.dll`/`Tbsi_GetDeviceInfo`, `NtQuerySystemInformation SystemCodeIntegrityInformation`, `get_firmware_info`.

`CONCLUSÃO` (correção do §167): não existe (nem é esperado como "v119") RKTRACE do vgc de referência — o 40M é do driver (kernel). A comparação possível é **log-level** (v119 verbose vs o log do vgc real do lab) e **trace-level** só capturando o vgc **nativo** (snapshot Unicorn/synthesis do real vgc, §"abordagem #2" de 2026-12-27; o qemu filho morre por SIGQUIT). O caminho pós-91/22C00C que escolhe HB vs 67 continua sendo o estado VM do snapshot `after91b` (§"HB isolated"); os snapshots antigos foram apagados na limpeza de disco (§4564: `goal-tests/runs/boot-*` e `vgc_snap_trace` removidos).

### Atualização 2026-12-29 (169) — detalhe do `v119_vgc_verbose_trace_20261221.log`: é do vgc de 01:07 (rc=26 = sai após o handshake: termina em `AppPolicyGetProcessTerminationMethod`), 3 tids (0114/011c/0128), sem linha de log visível (só o texto do vgc está no PE); a sequência `0x3f/0x3a` do self-scan (5610+4284) e `0x8/0x4b` (log 26+26) — a thread 011c faz **todo** o handshake (`0x18` 2×, `0x36` 1×, `0x1e` 1×) e termina; a 67-thread **não** aparece neste trace (011c é a única viva no handshake)

`FATO` (leitura do `lwk-tools/out/v119_vgc_verbose_trace_20261221.log`, 13.176 linhas, `vgc_verbose_rc=26`; threads: 0114 364 linhas, 011c 12.271, 0128 538, 0134 1):
- 011c (main, 0x564700000): `handle_syscall_opcode` 9.950×: `0x3f@0x5702db6cc` 5610, `0x3a@0x5702db6dc` 4284 (self-scan), `0x8@0x5702db6fc` 26 + `0x4b@0x5702db6ec` 26 (log), `0x18@0x5702db78c` **2×** (NtAllocateVirtualMemory), `0x36@0x5702db55c` **1×** (NtQuerySystemInformation CodeIntegrity), `0x1e@0x5702db56c` **1×** (NtQueryInformationProcess? `0x1e` = 30), `EXCEPTION_BREAKPOINT addr=0x564807774` → SEH `0x564C52430` → continua; `CreateFileW Logs\vgc_2026-12-21_01-07-29.log` → `NtWriteFile 0x8c` + `NtFlushBuffersFileEx 0x8c` (o log), `NtWrite/ReadFile 0x90/0x94` = **pipe svcctl** (comunica com o SCM: RPC de serviço, `\pipe\svcctl`), `tbs.dll`/`Tbsi_GetDeviceInfo` (stub), `get_firmware_info`.
- **Fim do log**: `AppPolicyGetProcessTerminationMethod FFFFFFFFFFFFFFFA` → `vgc_verbose_rc=26` — ou seja, o vgc do v119 **termina o trace com exit** depois do handshake (não é longevo). A thread 0128 (explorer.exe + `RPC_S_SERVER_UNAVAILABLE` + winemac.drv) é outro processo/thread (não do vgc); 0114 é a thread do pipe/svcctl.
- Não há linha `141/91/181/67/...` no trace (são escritas via `NtWriteFile 0x8c` de 80–192 B; o conteúdo decifrado está no log de 01:07 — o mesmo padrão do §158/§162). Não há `NtCreateThreadEx` visível (fora do filtro `+seh,+file`).

`IMPLICAÇÃO`: o único trace vgc "completo" existente (v119 verbose) confirma que o handshake sai todo da **mesma** thread 011c (scan → int3 → `0x18`×2 → log → `0x36`/`0x1e` → mais log → exit 26) — **não há 67-thread** no v119 verbose também; a "67-thread" da referência 1.19.4 (§threads 2026-12-25 (8)) é a thread que emite `67/191/155/208/70/71` e só é vista nos logs de referência com o **caminho saudável** (onde o vgc não cai no HB). Então `67/191/…` e a 67-thread estão no ramo saudável pós-`181`; o lab (HB-path e 0x65-only) nunca chega lá. Para capturar trace vgc com PE é necessário o Unicorn/snapshot (aproximação #2, §2026-12-27 (27)) ou um .rkq que inclua o PE — o qemu filho morre por SIGQUIT do SCM (§156).

### Atualização 2026-12-29 (170) — síntese: nada mais a capturar com os meios atuais; estado real dos bloqueios (VM/HB, 67-thread, vgm.exe, trace vgc)

`FATO` (consolidação §155–§169, sem novos runs):
- **Fluxo reproduzível**: serviço nativo `0..90` + 1 s reads (§157); com probe `0x64/0x65` → `141/91/HB/181` → `286: 0xe000013a` (§158/§162); só `0x65` → `181+48` sem HB vgc vivo (§161). Threads do vgc nativo = 6 (3 vgc + 3 sechost), sem 67-thread (§159/§163).
- **HB**: branch interna pós-`91`/`22C00C` em estado VM (429 jcc flipados sem efeito no §"HB isolated"); determinística — a thread polling escolhe HB; a 67-thread só existe no caminho saudável (não neste lab).
- **27/28 (`vgm.exe`)**: `CreateToolhelp32Snapshot`+`Process32FirstW` → `28: 0` = nenhum processo vgm.exe vivo (§164); `vgm.exe` nativo crasha no Wine (`c0000409` em `.grfn1 base+0x149b71` após TLS callback/InstrumentationCallback/`NtCreateThreadEx`, §166); serviço vgm no registro não muda nada (§163) → `28: 0` permanece.
- **Trace vgc**: não há RKTRACE do handshake vgc em lugar nenhum — `vgc_handshake.rktrace` (6,15M) é prelúdio qemu (§167); `v119_40m_nopin`/topologia é target_driver/D449 (§168); `v119_vgc_verbose_trace` é log WINEDEBUG do vgc real (não rktrace; só 3 tids, handshake todo na 011c, termina `AppPolicyGetProcessTerminationMethod` rc=26, §169). O qemu filho do vgc morre por SIGQUIT do SCM em ~10 s antes do PE (§156); o vgc nativo não tem plugin/traço.
- **Captura via Unicorn (abordagem #2)**: `lwk-tools/unicorn_vgc/real/{snap_and_trace.sh,trace_fwd.py,ws_wait_vgc.c,gdb_dump_at_trap.py}` existe, mas o ambiente foi limpo: `unicorn==2.1.4` (pydeps) não está instalado (só no `/usr/local/lib/pwndbg-gdb` py3.13), `/tmp/opencode/e2e-unicorn-run1` (prefixo/snap) e `pydeps/` foram removidos; os snapshots `after91b`/`vgc_snap_trace` foram apagados (§4564). Reconstruir a cadeia (compilar waitsnap, venv unicorn, prefixo `e2e-unicorn-run1` com `ServicesPipeTimeout=3600000`, wineserver real + `vgk.sock`) é factível mas pesado (~1-2 h; 2G scope).
- **Static/topologia do vgc**: `docs/vanguard_component_topology.md` tem 34 blocos únicos de `.riot1`/`.grfn1` de vgc/vgm (VG00–VG19: dispatch, VM prologue, opaque frames, entry 0x56E74A47C, status check D449 0x56E74A4A4) e nota ON HOLD do `.grfn1`; não há topologia completa do vgc (o `out/grfn1_v119` é do driver).

`PRÓXIMO` (o que resta com valor): (a) retomar a cadeia Unicorn (`vgc_trace.py --rktrace`) se quisermos RKTRACE do vgc nativo — reinstalar unicorn 2.1.4 em `/tmp/opencode/pydeps`, criar prefixo e2e + snap do vgc no boot (trap), depois `trace_fwd.py` com RKTRACE; (b) sem isso, o HB-block (VM) é o bloqueio real e já está isolado (429 jcc, lifting sem variável externa) — sem devirtualizar a VM do HB não há 67/191; (c) `vgm.exe` crash c0000409 em `.grfn1+0x149b71` é um segundo bloqueio independente.

### Atualização 2026-12-29 (171) — reconstrução da cadeia Unicorn (abordagem #2): unicorn 2.1.4 reinstalado em `/tmp/opencode/pydeps` OK; `snap_and_trace.sh` recriado (ws_wait/gdb_dump/trace_fwd/find_vgc) mas `wine cmd /c ver` do boot **trava em wineboot** no prefixo copiado (sem init-boot) — snap não é tirado; limpeza feita

`FATO` (runs 19:00–19:05):
- `pip download unicorn==2.1.4 --no-deps -d /tmp/opencode/pydeps` + unzip → `import unicorn` → `2.1.4` OK (python 3.10.14).
- Reconheci a cadeia: copiei `lwk-tools/unicorn_vgc/real/{ws_wait_vgc.c,find_vgc_pid.sh,gdb_dump_at_trap.py,snap_and_trace.sh,trace_fwd.py}` → `/tmp/opencode/`, criei `/tmp/opencode/e2e-unicorn-run1/game/prefix` (cp -a de `/tmp/opencode/pfx` 2.7G), `ServicesPipeTimeout` → `str(2):"3600000"`, `LWK_IPC_SOCKET=/tmp/opencode/vgk.sock` (host 1078707 vivo), `chmod/chown debugger` do e2e.
- `wine cmd /c ver` no prefixo e2e (sem `snap_and_trace`): **OK** (`Microsoft Windows 10.0.19043`, rc=0).
- `snap_and_trace.sh` (WAITSNAP_MODE=map, `wine cmd /c ver` com `LD_PRELOAD=waitsnap_vgc_rk170.so`): **trava na fase de boot** — `wineboot.exe --init` + `winedevice.exe` sobem, mas o `wine cmd /c ver` fica parado (wine-init.log vazio) e `vgc.exe` nunca mapeia; o waiter (`ws_wait_vgc.so` watcher) nunca para o vgc. 2 min e timeout; `snap/` só tem `waitsnap_vgc_rk170.so`. Causa provável: prefixo copy de `pfx` não tem o estado de wineboot inicializado para esse HOME (`HOME=/tmp/opencode/e2e-unicorn-run1/home` novo) → wineboot fica esperando o usuário/online.
- Limpeza: `goal-tests/`, `e2e-unicorn-run1/`, `rk170.out`, scripts em `/tmp/opencode` removidos (mantido `/tmp/opencode/pydeps` com unicorn 2.1.4); wineserver/wineboot leftovers mortos; `guard_vgc.sh preflight` OK (vgc=0 qemu=0).

`PRÓXIMO` para a cadeia: (a) usar o **HOME** que o prefixo pfx já usa (`/tmp/opencode/home` — onde `wine cmd /c ver` funciona) em vez de um HOME novo; (b) ou rodar `wineboot --init` nesse prefixo antes (com `wine cmd /c ver` pós-init) e então o `snap_and_trace` (o SCM `sc start vgc` precisa do serviço `vgc` = Start 2; no pfx está Start=2). Com isso o vgc mapeia e o waiter para (SIGSTOP) → gdb snapshot → `trace_fwd.py --rktrace` (≤40M) → `rktrace.py` valida → comparar com o `v119_vgc_verbose_trace` (log).

### Atualização 2026-12-29 (172) — cadeia Unicorn com HOME=/tmp/opencode/home: o vgc SOBE (Start=2 → SCM) e o serviço `vgc` está em estado **S** (não para no SIGSTOP do waiter) — `snap_and_trace` fica esperando o vgc em `T`; `waitsnap_vgc.so` (map) não segurou o vgc

`FATO` (run 19:06–19:09, `rk172`, HOME=/tmp/opencode/home, `e2e-unicorn-run1/game/prefix` cópia do pfx com ServicesPipeTimeout 3600000):
- `sc-start.log` vazio (o `wine sc start vgc` do branch não rodou: `LWK_SERVICE_START` default `sc` → `wine cmd /c ver` com LD_PRELOAD, depois loop `sc query vgk` e `sc start vgc` em background); **`vgc.exe` (pid 2179965, `Ssl`) subiu sozinho pelo SCM** (Start=2 no registro do prefixo!), e ficou em estado **S** — o `waitsnap` (map mode: watcher em `/proc/self/maps` no processo com LD_PRELOAD) não o parou; o loop `find_vgc_pid` esperando `T*` ficou esperando para sempre (wchan `do_wait`), summary só com `wineserver=`.
- Ou seja, o vgc do serviço é spawnado pelo **services.exe** (winedevice/services), não herda o LD_PRELOAD do `wine cmd /c ver` → o waiter não atua; é o mesmo problema do §11/§30 (waiters). Com `LWK_SERVICE_START=auto` (boot), o vgc também nasce do SCM no wineboot.
- `waitsnap` em modo `boot` (LD_PRELOAD com interposers `write`/`writev` para vgkbootstatus) também só funciona se o processo herdar o LD_PRELOAD — idem.
- Limpeza: rk172 removido, e2e/goal-tests removidos, scripts em /tmp/opencode removidos, `guard_vgc.sh preflight` OK; unicorn 2.1.4 permanece em /tmp/opencode/pydeps.

`PRÓXIMO` (cadeia Unicorn): para prender o vgc do SCM é preciso outro mecanismo que não LD_PRELOAD herdado (ex.: `wine sc start vgc` com `sched_setaffinity`... não; opções: (a) `vgcwrap` anem? (b) o `wineserver` manda SIGSTOP? (c) usar `gdbserver`/ptrace attach no vgc logo após `Ssl` e fazer `raises SIGSTOP`...); na prática: `gdb -p <vgc-pid>` attach + `call raise(19)`/`kill -STOP` (o gdb attach já pede SIGSTOP pelo kernel) e então o snapshot — ou seja, o waiter de maps pode ser substituído por um watcher externo que faz `kill -STOP` no pid do vgc (achado por `find_vgc_pid.sh`) assim que ele aparece — `snap_and_trace.sh` já tem o loop `find_vgc_pid` + `state T*`; basta mandar `kill -STOP $VGCPID` no loop quando achar (o `ws_wait_vgc.c` só servia por dentro). Aplicar isso no `snap_and_trace.sh` e rodar de novo (ferramentas em `lwk-tools/unicorn_vgc/real/`).

### Atualização 2026-12-29 (173) — `snap_and_trace` com o fix do §172 (`kill -STOP` externo no `find_vgc_pid`): o `wine cmd /c ver` do branch `sc` **volta a travar no wineboot** com HOME=/tmp/opencode/home (wine-init.log 0 B, `sc query vgk` nunca responde; sem vgc) — o boot só é viável com o `LWK_SERVICE_START=auto` (vgc Start=2 no wineboot) e mesmo assim o waiter não pega; e `wine cmd /c ver` sozinho no e2e com HOME=/tmp/opencode/home funciona (§171), mas dentro da cadeia snapshot (wineserver -k + waitsnap LD_PRELOAD) trava

`FATO` (run `rk173`, 19:10–19:14; `snap_and_trace.sh` patchado: HOME=/tmp/opencode/home, vgk.sock, wineserver externo se não houver, `kill -STOP` no loop find_vgc):
- `wineserver` sobe; `wine cmd /c ver` com `LD_PRELOAD=waitsnap_vgc_rk173.so` spawna wineboot/winedevice mas **wine-init.log fica 0 B**; o loop `sc query vgk` (5 s × 30) nunca vê RUNNING; **vgc.exe nunca aparece**; ws_stderr 42k linhas (wineserver ativo, 38 'vgc' = provavelmente strings de serviços), mas nenhum vgc.exe em `ps`. Timeout 300 s.
- Em §171 (e2e prefix com HOME novo) `wine cmd /c ver` sem LD_PRELOAD deu OK; em §172 (HOME=/tmp/opencode/home, LWK_SERVICE_START=sc) o vgc subiu pelo SCM (Start=2) e ficou em S. A diferença do §173: o `snap_and_trace` faz `wineserver -k` antes e usa LD_PRELOAD no `wine cmd /c ver` → o `cmd /c ver` com waiter trava no boot (wineboot init).
- Limpeza: `rk173`, e2e, goal-tests, scripts temporários removidos; `guard_vgc.sh preflight` OK.

`CONCLUSÃO`: a cadeia Unicorn (abordagem #2) tem agora dois obstáculos ao mesmo tempo: (1) com `LWK_SERVICE_START=sc` o `wine cmd /c ver`+LD_PRELOAD trava no wineboot (wine-init 0 B); (2) com `auto` ou sem LD_PRELOAD o vgc sobe pelo SCM mas não é parado pelo waiter (não herda LD_PRELOAD). Para destravar: (a) rodar `snap_and_trace` com `LWK_SERVICE_START=auto` (sem `cmd /c ver` no foreground) e **o `find_vgc_pid`+`kill -STOP` externo** (em vez de depender do waiter) — foi o que o §172 propôs; o `auto` spawna o vgc no wineboot; ajustar o loop para achar o vgc com `find_vgc_pid` (que funciona) e `kill -STOP`; (b) alternativamente: `gdb -p <vgc>` (attach manda SIGSTOP) após o `Ssl` natural (§172) e dali o snapshot. O caminho (a) é uma linha: `LWK_SERVICE_START=auto WAITSNAP_MODE=map` + loop com kill -STOP (já patchado).

### Atualização 2026-12-29 (174) — nota curta: o waiter `ws_wait_vgc.c` em modo `map` só para o vgc se o processo herdar o LD_PRELOAD; no fluxo SCM (`services.exe`→`vgc.exe`) **não herda** (§172/§173). Verificar: no `snap_and_trace` branch `sc`, o `wine cmd /c ver` com `LD_PRELOAD` spawna `wineboot`/`winedevice` que herdam o `.so`; o watcher de maps dos **outros** processos (wineboot/winedevice) faz `raise(SIGSTOP)` no processo deles (não no vgc; o `is_vgc_process()` checa cmdline do self — só o vgc.exe pararia). O `raise(SIGSTOP)` em wineboot/winedevice **não** é o que trava o wine-init (wine-init.log 0 B) — o `wine cmd /c ver` em si não imprime nada até o SCM terminar o boot; wineboot --init nunca termina porque o servidor **SCM** (services.exe) não está rodando/está travado? Ver `ps` de rk173: `services.exe` **não aparecia** (só wineboot/winedevice/wineserver) → o `wine cmd /c ver` não completou o boot porque o wineboot não conseguiu inicializar o prefixo e4e (o `system.reg` do pfx tem `Services\vgc Start=2`, o wineboot tenta criar serviços?). O pfx original roda `wine cmd /c ver` e vgc sobe (§172), mas via `wine sc start vgc`/SCM — lá o pfx `wineboot` já foi inicializado no passado (`pfx/drive_c/windows` com registro). O e2e prefix copiado **não tem** esse estado (`dosdevices` só c:/z:, sem `home`/`users/debugger`?). 

### Atualização 2026-12-29 (175) — **SNAPSHOT VGC OBTIDO** (gdb, 648 mapas, 495 MB) e **TRACE UNICORN COM PE DO VGC** (rk176): `trace_fwd.py` corrigido (recursão `_linux_write`→`io_write`→`_linux_write`), 369.406 registros RKTRACE em faixas do PE vgc (0x5648/0x5668/0x567b/0x5685/0x56af/0x56b0…); o trace morreu cedo em `WS_WRITE_ERR fd=5 broken pipe` (o vgc real parado já não tinha o pipe vivo — wineserver do scope tinha morrido com o scope anterior) → exit(60) no stub após 17 syscalls;

`FATO` (runs `rk174`/`rk175`/`rk176`, 19:10–19:20):
- **rk174** (`LWK_SERVICE_START=auto`, vgc Start=2 sobe no wineboot, loop `find_vgc_pid`+`kill -STOP` externo): `stopped pid=2225385 state=Tsl` — funciona! Mas gdb falhou: `Could not attach... ptrace_scope=1` (yama) → `sysctl -w kernel.yama.ptrace_scope=0` e re-run.
- **rk175**: `SNAPDUMP done pid=2228950 maps=648 saved=546 threads=2 dumped=517894144 rip=564807775 strict=1` — snapshot estrito OK (495 MB). Mas `trace_fwd.py` crashou com `RecursionError` em `_linux_write`: o hook `lw` chama `ow(uc,…)` (bound `wb._linux_write`) que por sua vez vê `self.io_write` setado → chama `lw` de novo.
- **FIX** em `/tmp/opencode/trace_fwd.py`: `_raw_write/_raw_read/_raw_writev/_raw_recvmsg` desligam temporariamente o io hook (`wb_.io_write=None`) ao chamar o método original. Aplicar o mesmo patch em `lwk-tools/unicorn_vgc/real/trace_fwd.py` (o fonte canônico tem o bug latente).
- **rk176**: `stopped pid=2236399 state=Tsl`; gdb snapshot strict; `trace rc=0`, **RKTRACE 12.213.108 B, 369.405 records (1.258 blocos)** com RIPs no **PE vgc**: `0x5685*` 36.450, `0x568c*` 17.979, `0x56af*` 17.408, `0x56b0*` 15.872, `0x567b*` 15.335, `0x5648*` 14.527, `0x5668*` 14.513, `0x567d*` 13.647 + libc `0x7a4dd9…`; **0** em `0x5702d` (pegou o prelúdio do PE: entry/VM init, ainda não o self-scan).
- **Por que parou cedo (17 syscalls)**: `WS_WRITE_ERR fd=5 dup=4 err=Broken pipe` → `wine client error:98: write: Input/output error` → `exit(60)` (DONE). O vgc real parado (pid 2236399) estava no scope do rk176; o `wineserver` do scope **não sobreviveu** (rk175 tinha wineserver=2228834, rk176 wineserver=2236275; o `snap_and_trace` faz `wineserver -k` e inicia um novo, mas o fd 5 dup via `pidfd_getfd` aponta para o pipe cujo **lado wineserver** morreu — o wineserver novo não herdou o socket do vgc parado). A condição: o wineserver que atende o vgc parado precisa ser o MESMO que o vgc parado usava quando foi pego (`WS_FWD {5:'req',...}` era do rk176 mas o wineserver foi morto/recriado).
- **Nota**: o servidor reiniciou em 19:27 e **`/tmp/opencode` foi apagado** (voltou vazio): `qv/`, `pydeps/`, `pfx/`, `goal-tests/`, `vgk.sock`/`vgk-host` foram perdidos. Os artefatos do repo permanecem (`lwk-tools/out/...`, `git`). Para repetir: re-clonar qemu em `/tmp/opencode/qv`, recriar pfx (copiar de `/mnt/lwk/store/@prefix/lwk-riot` ou reconstruir), rushar `pydeps` (unicorn 2.1.4), host `lwk-runtime --ipc-socket /tmp/opencode/vgk.sock`.

`PRÓXIMO` (o caminho existe e funcionou até o RKTRACE com PE!): (1) aplicar o fix `_raw_*` no `trace_fwd.py` do repo (submodule); (2) refazer o ambiente em /tmp/opencode; (3) rodar `snap_and_trace` com **wineserver real no mesmo scope** desde o start (`wineserver -f -p3600 -d1` do pfx; o vgc sobe pelo SCM Start=2 no wineboot → snapshot → `trace_fwd.py` com `WS_FWD` apontando para o wineserver vivo); garantir que o wineserver não é morto entre a captura e o trace (não rodar `wineserver -k` depois); (4) com o trace completo (≤40M) comparar com `v119_vgc_verbose_trace` (log) e analisar o bloco HB pós-91/22C00C com griffin fast.

### Atualização 2026-12-29 (176) — **`rk177`: RKTRACE do vgc com PE (`0x5648…`/`0x5702d`?) e o vgc real MORTO pelo próprio wineserver (timeout do SCM, `terminate_process` do `0098`)**; `trace_fwd.py` corrigido no repo (submódulo `21f69aa`)

`FATO` (run `rk177`, 19:38–19:39, scope 2G/2G/1.5G, `setpriv debugger`, `HOME=/tmp/opencode/home`, `WINEPREFIX=/tmp/opencode/pfx`, `ptrace_scope=0`, host `lab-vanguard/persist/lwk-main-vanguard/build-opt/lwk-runtime` com `ci.dll`/`cng.sys` + `LWK_OVERRIDE_D4_FILE` → `POST_DRIVER_IPC_LISTEN path=/tmp/opencode/goal-vgk.sock`, 1 min; `snap_and_trace.sh` com `LWK_SERVICE_START=auto`, `WAITSNAP_MODE=map`, `kill -STOP` externo, `wineserver` único):
- `SNAPDUMP done pid=30539 maps=639 saved=538 threads=2 dumped=517550080 rip=564807775 strict=1` (494 MB) — snapshot estrito OK, vgc parado em `Tsl`.
- `trace rc=0`, **RKTRACE 12.205.590 B, 369.202 records, 1.258 blocos** (`block_index` OK; `block_index` = 1258/369202), RIPs no PE vgc: `0x5685*` 36450, `0x568c*` 17979, `0x56af*` 17408, `0x56b0*` 15872, `0x567b*` 15335, `0x5648*` 14527, `0x5668*` 14513, `0x567d*` 13647 + libc `0x75561b0*` 38293; **0 em `0x5702d…`** (0 em `0x5702c/d` e `0x56e6a`) — de novo só o prelúdio do PE, antes do self-scan.
- **O trace morreu cedo de novo em `WS_WRITE_ERR fd=7 dup=4 err=[Errno 32] Broken pipe`** → `WREQ fd=7 req=0xb0 n=64 ret=-5` → `wine client error:98: write: Input/output error` → `exit(60)` (StopReason.DONE, 17 syscalls). `if fds` em `wineserver_real` `read()` = 0; o `fd 5/6/…` dup via `pidfd_getfd` (inodes `318450/318455/321754/318456/320245/321755`) **não tem mais nenhum holder**: nem o wineserver 30414 nem o vgc 30539 (o processo parado morreu e o wineserver não tem esses pipes — `pipe in ws: 125, min 318279 max 322694, overlap: []`).
- **Causa raiz do vgc real morto, no `ws_stderr.log` (WINEDEBUG `-all,+server` → `wineserver -f -p3600 -d1` loga tudo)**: o `003c` (SCM, `services.exe` 30471) criou o `vgc.exe` (`003c: new_process() = 0 { info=0150, pid=0094, handle=0154 }`; `0098: init_first_thread unix_pid=30539 … reply_fd=11, wait_fd=13`), arrancou-o (`resume_thread 0158`), e logo depois em `003c: select( flags=2, timeout=+9.9999795, size=12, … {WAIT,handles={0144,0154}} )` esperou o vgc **reportar `SERVICE_RUNNING`** (handles `0144`=pipe do SCM, `0154`=processo). Nada do `0154` veio (o `0098` só fez `open_key`/`get_key_value`/`enum_key_value` de `vgc.exe`/fontes/`ComputerName` — **nenhum `create_file("\\??\\pipe\\…")`, nenhum request do vgc ao SCM (`0x14`/`0x141` etc.), nenhum `open file vgk`**), o `+10 s` do `select` esgotou: `003c: *wakeup* signaled=TIMEOUT` → `cancel_async(0148)` → `terminate_process( handle=0154, exit_code=0 )` → `0098: *killed*` → `*sent signal* SIGQUIT` → `009c: *killed*` (a 2ª thread do vgc, `30585`) — e o **wineserver fechou os pipes do 0098**, daí o EPIPE no guest Unicorn (que ainda achava o dup vivo).
- Ou seja: **o vgc real, parado em `Tsl` em 19:38:45, foi morto pelo SCM ~10 s depois (19:38:55) por não reportar RUNNING** — porque **estava parado (SIGSTOP) e os handlers de `startService`/pipe do SCM não estão no Unicorn** (o `0098` no Unicorn nem chegou a escrever no pipe do SCM: os 17 syscalls são `rt_sigaction/read/write/rt_sigreturn/openat/exit`). O `WS_WAIT_R_SEL`/`WAKEUP_SYNTH` do `trace_fwd` depende do guest escrever `select` no socket do wineserver, e ele não chegou lá (só 17 syscalls).
- **`trace_fwd.py` corrigido no repo** (submódulo `21f69aa`, `unicorn_vgc: fix infinite recursion in trace_fwd io hooks`): `_raw_write/_raw_read/_raw_writev/_raw_recvmsg` limpam `wb_.io_*` temporariamente ao chamar o método original; os hooks `lw/lr/lwv/lrecv` usuam os `_raw_*` (o `RecursionError` do rk175 sumiu; rk176/rk177 usaram o patch).
- `OBSERVAÇÃO` — `snap_and_trace.sh` (cópia em `/tmp/opencode/`): `wineserver`/`wine` precisam rodar como `debugger` (`WINEPREFIX` dono 1000) e `setpriv --init-groups` falha dentro do scope sem CAP_SETGID; `WS_FLAGS=-f -p3600 -d1` (com `-d1` o wineserver loga o `ws_stderr.log` — é o que permitiu ver o `terminate_process`); **não** rodar `wineserver -k` entre o snapshot e o trace; `ptrace_scope` voltou para 1 após reboot → `sysctl -w kernel.yama.ptrace_scope=0`; `VGC_LOG_DIR`/`WINEPREFIX` = `/tmp/opencode/pfx`.
- `PRÓXIMO` (hipótese de fix): o vgc parado no snapshot precisa (a) **reportar RUNNING ao SCM em <10 s** (o handler `start_service` do 0098 nãoอกจาก Unicorn — senão `terminate_process` mata o real; alternativa: aumentar o `ServicesPipeTimeout` ou parar o `services.exe`/SCM antes do `vgc.exe` nascer — `kill -STOP` no `services.exe` 30471 logo após o `new_process`), ou (b) capturar o snapshot **como agora** mas com o SCM não-vivo (sem `services.exe` há ninguém para matar o vgc, e o vgc fica preso no `read` do pipe do SCM/serviço); (c) para o self-scan (`0x5702d…`): o caminho do vgc exige o handshake com o SCM/vgk (`0x141/91`) — o rk176/rk177 só mostram o prelúdio do PE porque o vgc morre antes de `NtCreateFile("\\??\\vgk")`.

### Atualização 2026-12-29 (177) — **BREAKTHROUGH: o vgc sob Unicorn (wineserver real) passou do abort `41:` e ESCREVEU no log (`0: 1.19.4 / 108 / 16: vgk / 27: vgm.exe / 28: 0`)**; `rk183` 3077 syscalls/105,8 s/RKTRACE 285 MB termina em `exit_group(231)` após opnum 0x0b STOPPED com `exit_code=10002`

`FATO` (cadeia Unicorn abordagem #2, 2026-12-29 19:44–20:04):
- **`WAITSNAP_MODE=boot` destrava o snapshot**: o waiter `LD_PRELOAD` do SCM (herdado por vgc.exe) faz `raise(SIGSTOP)` no `create_file vgkbootstatus.dat` do ServiceMain — o vgc já fez o init, e o gdb vê o SIGSTOP com `rip=0x564807775` (int3), `threads=2` (`SNAPDUMP done pid=121572 maps=632 saved=533 threads=2 dumped=509022208 rip=564807775 strict=1`). Em `map` mode o waiter para o vgc no primeiro mapa (antes do int3) e o gdb nunca vê o SIGTRAP → `gdb.out` sem `SNAPDUMP done` (rk178/rk179/rk180 falharam assim).
- **SCM congelado para não matar o vgc**: `rk178/rk179` o SCM (`003c services.exe`, `select({pipe,v p рука}, timeout=+9.9999795)` → `003c: terminate_process(handle=0154, exit_code=0)` após 10 s) matava o vgc parado → `WS_WRITE_ERR Broken pipe`. Fix no `/tmp/opencode/snap_and_trace.sh`: `SCMPID=$(pgrep -u debugger -f 'services\.exe')` + `kill -STOP` **depois** do snapshot (antes do gdb, o SIGSTOP pendente é consumido pelo `continue`). Com isso `rk181` (33 s/445 syscalls) e `rk183` rodaram **sem** Broken pipe (`WREQ/RREP` reais: `0xb0 0xba 0x91 0x46 0x15 0xcd 0x5e 0x59 0x5c 0x114 0x43 0x30 0x41 …`).
- **`rk181` parou em `MEMORY_UNAVAILABLE` `[vvar]`** (`0x72ce66914080`, `NOT_CAPTURED`, `rip=0x72ce66918c11` vDSO) → rodar com **`ALLOW_MODEL_PAGES=1`** (modelo explícito e taggeado `model_pages=1 ['0x7ffc677c0000']`; antes o `rk182` parou em `int 0x29` abort `filesystem_error "41: %04x"` em `0x564c69d6b` — o mesmo do §29).
- **CAUSA do abort `41:` — allowlist de FS do `trace_fwd.py`**: `host_allow_prefixes=['/usr','/etc','/mnt/lwk','/sys','/tmp/opencode/e2e-unicorn-run1']` (prefixo antigo!) não incluía `/tmp/opencode/pfx` → todo `openat` em `dosdevices/c:` era `fs_denied` (`ret 0xfffffffffffffff3 = -EACCES`) e o vgc chamava `filesystem_error` "41: %04x". Fix: allowlist inclui `/tmp/opencode` (o pfx) → **o append `rk183` passou do abort** (`fs_denied` somente `/etc/localtime` 3× — benigno; o `openat` do `Logs/` e do registry funciona).
- **`rk183`** (19:59–20:02, `WAITSNAP_MODE=boot`, `ALLOW_MODEL_PAGES=1`, `RKSTEPS=40000000`, scope 2G/2G/1.5G): `SNAPDUMP done pid=126291 maps=632 … strict=1`; `RESULT StopReason.DONE {'op':'exit','nr':231}` **3077 syscalls, 105,8 s, RKTRACE 284.973.714 B (9.262.497 records)**; `SYSHIST [(14,1270),(0,729),(20,328),(1,181),(257,90),(262,50),(9,49),(10,23),(89,7),(191,4),(3,4),(5,3),(47,2),(72,2),(11,1),(202,1)]`; WREQ reais 568 (`0x15`×112, `0x5e`×~150, `0x59`×~60, `0x5c`×52, `0x114`, `0x43`, `0x30`, `0x41`, `0x2c/2d/34/1d/1e/8b/8a/32/49/7`…); `thr_switches 0`; `model_pages 1`.
- **O vgc escreveu o log cifrado** `vgc_2026-12-29_20-02-07.log` (638 B) e o `vgc_log_decrypt.py` → **`vgc_2026-12-29_20-02-07_decrypted.txt`**:
  `0: 1.19.4-11+20261215.121922 ; Tue Dec 15 12:19:56 2026 ; 661`, `108: "C:\Program Files\Riot Vanguard\vgc.exe"`, `16: vgk`, `27: vgm.exe`, `28: 0` (threads 156/172) — **os 5 primeiros registros da sequência de referência**, agora escritos pelo vgc **sob Unicorn**. (O log nativo de 19:31 tinha 6 registros: os 5 + `286: 0xe00000ce`.)
- **Por que não passou de `28:`**: no `ws_stderr.log`, a thread vgc `009c` (= `0098` main) fez o svcctl RPC e depois `open_key/get_key_value` de `Services\vgc` + `svcctl opnum 0x0b` com `SERVICE_STATUS {state=STOPPED, win32Exit=10002 (0x2712), specific=0x3b}` e `terminate_process( exit_code=10002 )` → `00a0/00a8/00ac: *killed*` → `exit_group(231)`. `10002` é o mesmo exit do §58/§107 (ServiceMain que falha o init/`SetServiceStatus` e reporta STOPPED). No fluxo de referência o vgc chega a `90: 1625971` e depois `141/91/181` — aqui o init do serviço falhou **antes** de `90` e sem abrir `\\.\pipe\933823D3…` (0 `create_named_pipe` do vgc; nenhum `\Device\vgk`).
- `OBSERVAÇÃO` — o rk183 gastou 9,26M records: `0x6fb9bda*` 2,1M, `0x7f2d4de*` 1,57M, `0x7f2d4c6*` 1,34M (libc/ntdll), PE vgc `0x5648*` 263k, `0x56cb*` 252k, `0x564c*` 210k. `0x5702d…` 0× (sem self-scan). RKTRACE 285 MB ok no scope 2G.
- `PRÓXIMO` (o vgc agora roda o fluxo de serviço real sob Unicorn): (1) ver no trace por que o `009c` não chamou `SetServiceStatus(RUNNING)`/não chegou ao `90` — algo no RPC svcctl (`0x15`/`0x17` opnums) ou no `vgk` (`\\.\vgk`/`\Device\vgk_PLNOHACK`); (2) comparar o `ws_stderr` do rk183 com o do vgc nativo que loga `0..90` (run `sn2` do §157 / `boot-044010`) para achar o request divergente (ex.: `CreateFile("\??\vgk")` ausente ou `NtDeviceIoControlFile`); (3) no `trace_fwd.py` do repo, incluir `/tmp/opencode` e `ALLOW_MODEL_PAGES` por env; no `snap_and_trace.sh` do repo: `WAITSNAP_MODE=boot` + SCM STOP pós-gdb.

### Atualização 2026-12-29 (178) — comparação nativo × rk183 (ws_stderr) × v119 verbose: por que o vgc para em `286: 0xe00000ce` antes de `58/52/54/16 vgk/90`

`FATO` (logs decifrados, 20:02–20:17):
- **strace de serviço nativo** (`/tmp/opencode/goal-tests/native/ws_stderr.log`, run `native1`, `services.exe` nativo `Start=2`): o vgc (pid 137624, threads `009c/00a0/00a8/00ac`) tem **o mesmo fluxo** do rk183 — svcctl bind (`05 00 0b 03…` 72 B) → `0x0f` OpenSCManagerW (36 B) → `0x10` OpenServiceW(`vgk`) (68 B, corpo UTF-16 "vgk") → `0x11` QueryServiceConfigW ×2 (48 B cada; resposta 0xd8 com `ImagePath=C:\Program Files\Riot Vanguard\vgk.sys`, `LocalSystem`, `vgk`) → `0x00` CloseServiceHandle ×2 → `list_processes` ×2 → `create_mapping(size=0xfaf)` + `map_view`/`unmap_view` (leitura anônima; 2×) → **`0x07` RSetServiceStatus 72 B** com `SERVICE_STATUS{dwServiceType=0x10, dwCurrentState=1=STOPPED, dwControlsAccepted=0x105, dwWin32ExitCode=1, dwServiceSpecificExitCode=0xce}` → `set_key_value LastExitCode=0xce` → `terminate_process(exit_code=10002)`.
- **o mesmo no rk183** (Unicorn): bytes de request/resposta **idênticos** aos do nativo nesses RPCs (comparado byte a byte: `0x0b` 72 B, `0x0f` 36 B, `0x10` 68 B, `0x11` 48 B ×2, `0x00` 44 B ×2, `0x07` 72 B com `ce 00 00 00`).
- **`0xce` = 206 = `ERROR_FILENAME_EXCED_RANGE`** (Win32) — `dwServiceSpecificExitCode` para o log `286: 0xe00000ce`; o `LastExitCode=ce` é *escrito* pelo vgc (o `system.reg` já tinha `000000ce` de run anterior, mas apagá-lo antes do run fez o vgc **gravá-lo de novo** = `0xce` é o código do erro **atual**, não valor persistido).
- **Logs**: o vgc (nativo e rk183) escreve `vgc_*.log` com 5–6 registros: `0: 1.19.4…`, `108: vgc.exe`, `16: vgk`, `27: vgm.exe`, `28: 0`, `286: 0xe00000ce` — é o **grupo do caminho de falha** (o mesmo do §30 `HB: E000013A` → `16 vgk/27 vgm.exe/28 0/286: 0xe000013a`). A referência saudável (`/tmp/opencode/zips/vgc_2026-12-12_17-52-16_decrypted.txt`, 1.19.3-24; e `logs/vgc_2026-12-21_18-35-55_decrypted.txt`) tem **outra ordem**: `0`, `108`, **`286: 0x00000000`**, `58: 0`, `52:`, `54:`, `16: vgk`, **`286: 0x00000000`**, **`90: …`** — e só depois (pós-probe) `141/91/181/67/…`.
- **Onde o fluxo saudável diverge** (`lwk-tools/out/v119_vgc_verbose_trace_20261221.log`, vgc real, thread 011c): logo após o 1º round svcctl (bind 72 B → `0x0f` 36 B → 44 B) o vgc **tenta `CreateFileW \\.\pipe\net\NtControlPipe5` → falha `c00000ac`**, depois `NtCreateFile \??\pipe\` → `c00000cb` + `NtFsControlFile(0x98, 0x00110018 = FSCTL_PIPE_GET_PIPE_INFO)` (também falha) → **`NtWriteFile(log, 74 B)` = a linha `286: 0x00000000`** → `0x24`/`0x44` (OpenServiceW vgk) → log `58/52/54/16 vgk/286/90`. O verbose também mostra `NtFsControlFile(…, 0x0009009c = FSCTL_GET_EXTERNAL_BACKING)` em cada DLL que carrega (`winex11.drv`, `uxtheme.dll`, `light.msstyles`) e o **`NtCreateFile \??\C:\Program Files\Riot Vanguard\vgk.sys` + `NtFsControlFile(0x9009c)`** antes do 286.
- **O que o nosso vgc NÃO faz** (nativo e rk183): **não** testa `NtControlPipe5` (nem `\??\pipe\`), **não** faz `FSCTL_PIPE_GET_PIPE_INFO`, **não** abre `vgk.sys`, **não** faz `FSCTL_GET_EXTERNAL_BACKING`; em vez disso **abre `\??\pipe\net\NtControlPipe3` com sucesso** (porque `ServiceCurrent=3` no prefixo e o SCM criou o pipe para o vgc) e a thread `00a8` lê o `service_start_info` START (34 B, `"vgc"`) — o fluxo normal de serviço. Isto sugere **dois caminhos distintos**: o vgc checa "sou serviço/iniciado pelo SCM via NtControlPipe<ServiceCurrent>" e o número/estado do `ServiceCurrent` (`C:\windows\system32\...` `System\CurrentControlSet\Control\ServiceCurrent` = 3 no pfx vs 5 no verbose) decide qual ramo; o ramo do verbose (sem NtControlPipe válido) loga `286: 0` e segue para `58/52/54/16 vgk/90`.
- **O `vgk` no pfx**: o `winedevice` (0074) carrega o bridge (`/mnt/lwk/bridge/lwkdev/lib/wine-vgk/x86_64-windows/vgk.sys`, 10 KB) e cria `\Device\vgk_PLNOHACK` + `\DosDevices\vgk` (ok); o `vgk.sys` real (150 MB) é *aberto* mas o bridge é que vira o device. O serviço `vgk` está no registro (`Start=1`, Type=1). O host `lwk-runtime` (main) está vivo no `goal-vgk.sock` (pid 22787).
- `OBSERVAÇÃO` — `HKLM\System\CurrentControlSet\Control\ServiceCurrent`: pfx = 3; `NtControlPipe3` aberto pelo vgc = o pipe do próprio serviço (o SCM cria `NtControlPipe<ServiceCurrent>`); no verbose da referência o vgc tentou `NtControlPipe5` (outro nº) e caiu no ramo do `286: 0`.
- `PRÓXIMO` (hipóteses testáveis, em ordem de custo): (1) **mudar `ServiceCurrent`** do pfx para um número em que o `NtControlPipe<n>` não exista (ex. 5) ou remover o pipe do SCM antes do vgc — se o vgc tomar o ramo do verbose, loga `286: 0`/`58`/`52`/`54`/`90`; (2) ver no vgc (REA/griffin sobre `0x5702d…`/o código que loga `286: %08x`) qual condição escolhe `0xe00000ce` vs `0x00000000` e qual API retorna `ERROR_FILENAME_EXCED_RANGE` (206); (3) testar o `vgk` RUNNING de verdade (`sc start vgk` no prefixo, como no `v119_vgc_clientonly_dbg2.log` onde `vgk = STATE 4 RUNNING` e `vgc` = STOPPED, 1077) — o vgc pode exigir `QueryServiceStatus(vgk) == RUNNING`.

### Atualização 2026-12-29 (179) — rk183 com **topologia (`collapse_jumps_callstack.py`) + griffin fast** (1º vgc RKTRACE analisado); fixes do §176–§178 portados para o repo; `vgk=RUNNING` confirmado e **não** é o que falta

`FATO` (topologia, `/tmp/opencode/goal-tests/runs/rk183/vgc.rktrace` → `lwk-tools/out/vgc_rk183_topology/`; `systemd-run` 3G/4G/2G, RSS 2.1 GB, 4m14s, rc=0):
- `collapse_jumps_callstack.py --out-prefix lwk-tools/out/vgc_rk183_topology/vgc --progress-every 1000000`: `vgc.summary.txt` `events=1297657 frames=137538`; `COND_JMP 659885, PAD_NEAR_JCC 197072, CALL 137537, RET 137073, DIRECT_JMP 73431, PAD_NEAR_JMP 49623, JMP_UNKNOWN 29788, INDIRECT_JMP_RESOLVED 13084, OPAQUE_JUMP_CHAIN 53…`; **1.292.824 blocos** (1.263.035 no CSV), **151.015 blocos no PE vgc** (0x564700000..0x570000000), **15.735 unique_edges**; ranges PE mais quentes: `0x564c00000` 81.628 blocos, `0x564800000` 47.079, `0x56e700000` 7.686, `0x565200000` 2.310, `0x56cb00000` 2.094; edges mais executados `0x564c80933/0x564c8096b` 8.982, `0x564c60b10` 8.914, `0x564c28794` 8.906, `0x5648212b1` 5.427. (A base assume 0x140000000; os VAs no CSV são absolutos 0x56…. O `rounds` ficou vazio porque o Head-A é do target_driver.)
- **griffin fast** (`lwk-tools/engineering/griffin_fast.py --image /tmp/opencode/pfx/.../vgc.exe --base 0x564700000 --block …`): 149 blocos do PE amostrados da topologia em 38,25 s (256,7 ms/bloco): **145 clean, 4 com gaps, 0 stopped, 10.487 insns** → `lwk-tools/out/vgc_rk183_topology/gf_blocks150.txt` (+ `.meta.json`, `image_sha256=7ea899e5…`); exemplo `0x568125FC7` 137 insns, 13 outputs simbólicos (`r9=slot[0x30]`, `rax=0x3CBE191710E64F7B+slot[0]+slot[0x30]`…). O lowering do vgc.exe (VMProtect) funciona bem no griffin_fast; é a base para o lifting do branch do `286`.
- **`vgk` RUNNING não é o bloqueio**: run `vgktry` (nativo, 20:21): `wine sc query vgk` → **STATE 4 RUNNING** (o winedevice carrega o bridge lwkdev `vgk.sys` 10 KB no boot, `\Device\vgk_PLNOHACK`/`\DosDevices\vgk` criados) e o vgc ainda assim escreve `0: 1.19.4… / 108 / 16: vgk / 27: vgm.exe / 28: 0 / 286: 0xe00000ce` (6 registros). Mesmo com `sc start vgk` o resultado não muda.
- **Fixes portados para o repo** (submódulo `b28f231`, parent `51caf6c`): `lwk-tools/unicorn_vgc/real/trace_fwd.py` allowlist de FS inclui `$WINEPREFIX` + `VGC_HOST_ALLOW` (sem isso `dosdevices/c:` era `fs_denied` → `filesystem_error "41: %04x"` → `int 0x29`); `lwk-tools/unicorn_vgc/real/snap_and_trace.sh`: `VGC_HOME`/`VGC_PREFIX`/`VGC_LOG_DIR`/`WINEDEBUG` por env, **sem SIGSTOP no vgc antes do gdb** (`case R*|S*`, o gdb para no int3 `0x564807775` via `WAITSNAP_MODE=boot`), **`SCMPID=$(pgrep services\.exe)` + `kill -STOP` depois do snapshot** (evita o `select(timeout=+10s)` → `terminate_process(vgc)` → `SIGQUIT` → `Broken pipe`), `ws.pid`, e `kill -CONT` do SCM no cleanup. (Nota: no `snap_and_trace` do repo o `WAITSNAP_MODE=boot` já era o default do `run_boot.sh`; o que faltava era o SCM STOP e o allowlist.)
- `OBSERVAÇÃO` — o `rk183` topologia ocupou **8,8 GB** em `lwk-tools/out/vgc_rk183_topology/` (calltree 2,9 GB, events_calltree 0,97 GB, events 0,63 GB, blocks 0,32 GB, flow 0,2 GB) — `/` ficou em 65%. Prunar os derivados volumosos (manter blocks/edges/summary/gf) após registrar.

### Atualização 2026-12-29 (180) — rk184: **verificação do port** (script do repo `lwk-tools/unicorn_vgc/real/snap_and_trace.sh` com `VGC_HOME`/`VGC_PREFIX`/`VGC_LOG_DIR`, `WAITSNAP_MODE=boot`, `ALLOW_MODEL_PAGES=1`) reproduz o rk183

`FATO` (run `rk184`, 20:31–20:34, `/tmp/opencode/goal-tests/runs/rk184/`):
- `SNAPDUMP done pid=183634 maps=632 saved=533 threads=2 dumped=509022208 rip=564807775 strict=1`; `scm_stopped pid=183580 state=Tsl`; `post-gdb state=T`; `trace rc=0`.
- `RESULT StopReason.DONE {'op': 'exit', 'nr': 231}` — **3052 syscalls, 109.0 s, RKTRACE 285.385.436 B** (`model_pages 1 ['0x7ffe7edd3000']`); `terminate_process(handle=0000, exit_code=10002)` no thread `0098` (mesmo ponto do rk183).
- Log decifrado `vgc_2026-12-29_20-32-28.log`: 2 registros (`0: 1.19.4…`, `108: …vgc.exe`) — só os dois primeiros foram flushed antes do exit (o `vgc_1970-01-01_00-00-00.log` ficou vazio: nome do vDSO com `time()=0`, `[vvar]` zerado).
- O `snap_and_trace.sh` do repo (com o allowlist de FS do `trace_fwd.py`, o SCM STOP pós-gdb e sem SIGSTOP do vgc) funciona de ponta a ponta → o port está validado (submódulo `b28f231`, parent `51caf6c`).
- `OBSERVAÇÃO` — o rk184 confirma que o `0xce`/`exit 10002` é determinístico no fluxo Unicorn (nativo idem): o problema não é do script nem do snapshot.

### Atualização 2026-12-29 (181) — rk183: as 4 escritas de log via `NtWriteFile` (handle 0x84) decifradas: `0`, `108`, `7: 1726.` — e o `286: 0xe00000ce` vem pelo caminho de host fd (não pelo stub NtWriteFile)

`FATO` (rk183 `trace.log` `NT_WRITEFILE_PIPE` ×4 + decrypt com `vgc_log_decrypt.py`, salt/RC4 por record):
- 1539: len 40 = header `pvpv` + record `0: 1.19.4…`
- 1545: len 190 = `108: "C:\Program Files\Riot Vanguard\vgc.exe"`
- 1548: len 158 = `7: 1726.` (log id 7 = warning, thread 156)
- 1588: len 84 (em ~6,9M records, t=78 s) — 4º record escrito pelo stub NT
- As escritas restantes do log (16/27/28/286) **não passam por `NtWriteFile`/`NT_WRITEFILE_PIPE`**: vão pelo host fd direto (`get_handle_fd` 0060→160, `_ufdp`), por isso não aparecem no `NT_WRITEFILE_PIPE` nem no `WRITE` do boundary (o `SYSHIST` nr=1 tem 219 writes). A `286: 0xe00000ce` é uma dessas.
- `OBSERVAÇÃO` — o rk184 (script do repo) parou com exit(231) depois de 2 records no arquivo; o rk183 teve 6 records — a diferença é o momento do exit; o `286: 0xe00000ce` é sempre o último.
- `PRÓXIMO`: no `vgc_trace.py` logar as escritas em `_ufdp` `write` (fd 160) com o RIP do guest para pegar o callsite da `286` (o stub NT do vgc 0x55/`NtWriteFile` 0x8 é chamado de código VMProtect 0x56c…); ou localizar via `gf_blocks150.txt` o bloco que produz `0xce`.

### Atualização 2026-12-29 (182) — rk187 (diag `VGC_LOGWRITE_DIAG=1`): o stub `NtWriteFile` do vgc só é chamado 4× (callsite `0x56810e95a` → `0x5702db6fa`, ret `0x56810e95e`, handle `0x6c`, len 40/190/158/84 = `0`/`108`/`7: 1726.`); `UFDP_WRITE` 0×; `286: 0xe00000ce` não passa por esse stub

`FATO` (rk187, 20:43–20:47, `/tmp/opencode/goal-tests/runs/rk187/`; snapshot strict `rip=564807775`; `VGC_LOGWRITE_DIAG=1` em `vgc_trace.py` — prints `NT_WRITEFILE_DIAG h/len/ret/addr` e `UFDP_WRITE_DIAG`):
- `RESULT StopReason.DONE exit(231)` — **3028 syscalls, 110.3 s, RKTRACE 284.858.680 B**; `terminate_process(handle=0000, exit_code=10002)` no `009c` (mesmo ponto).
- `NT_WRITEFILE_DIAG h=0x6c len=0 ret=0x56810e95e addr=0x5702db6fa` ×4 (o `len` no `R8` vem 0 — o stub usa a convenção Windows x64 e o tamanho real está no stack `q[7]`; `NT_WRITEFILE_PIPE` imprimiu os len 40/190/158/84). O **callsite é `0x56810e95a`** (retorno `0x56810e95e`), o stub `NtWriteFile` é `0x5702db6f0`/`0x5702db6fa`.
- `UFDP_WRITE_DIAG` **0×** no trace inteiro — as escritas de log não passam pelo ramo de host fd (`_ufdp`) nem por outro caminho; **só 4 chamadas `0f05 rax=8`** no rk183 (mesmo callsite).
- Os 4 records decodificados (RC4 com o salt do header `pvpv` do 1º write): `0: 1.19.4…` (190 B), `108: "C:\Program Files\Riot Vanguard\vgc.exe"` (158 B), `7: 1726.` (84 B). O **`286: 0xe00000ce`** (e `16/27/28`) não aparece em nenhuma delas; o log do rk184/186/187 no arquivo tem só 2 records (`0`, `108`); o do rk183 (638 B, 6 records incl. 16/27/28/286) veio de outro caminho/arquivo (`vgc_1970-01-01_00-00-00.log` do vDSO `time()=0` também existe vazio).
- `OBSERVAÇÃO` — rk185 falhou por **flakiness do waiter** no `WAITSNAP_MODE=boot`: o gdb parou no `SIGSTOP` do waiter (`rip=0x7bb3ff49e8fc` libc) em vez do `SIGTRAP` int3 (`0x564807775`) → snapshot ruim (trace de 16 syscalls, `RREP err=0x57`). rk186/rk187 pegaram o int3 (ok). Sugestão: no `snap_and_trace.sh` (boot mode) tentar de novo quando o `SNAPDUMP done` tiver `rip != 564807775`.
- `PRÓXIMO` — o `286` é logado pela linha `286: 0x%08x\n` do heap; como não passa pelo stub `NtWriteFile` nem por `UFDP_WRITE`, o caminho de escrita é o **log direto** (`write` syscall do glibc/ntdll sobre o fd do arquivo) que caiu no `_linux_write` default (sem print). Instrumentar `_linux_write` para `fd not in _ws_fwd and not in _ufdp` (prints fd, ret, data) e repetir para pegar o RIP/callsite do `286`.

### Atualização 2026-12-29 (183) — `SNAP_RETRIES` no `snap_and_trace.sh` (retry boot-mode quando o snapshot não é o int3) + rk190 com `VGC_LOGWRITE_DIAG=1`

`FATO`:
- `lwk-tools/unicorn_vgc/real/snap_and_trace.sh` (submódulo + parent `bac2a3d`): `VGC_HERE`/`VGC_RUNS_BASE` por env; `snap_rip=<rip do SNAPDUMP done>` no summary; em `WAITSNAP_MODE=boot`, se `snap_rip != 564807775` (corrida do waiter: o gdb parou no SIGSTOP do vgkbootstatus em vez do SIGTRAP do int3) **refaz o snapshot** até `SNAP_RETRIES` (default 3) com o mesmo RUN_ID.
- **rk190** (21:46–21:49; `SNAP_RETRIES=4`, `VGC_LOGWRITE_DIAG=1`, `ALLOW_MODEL_PAGES=1`): **1ª tentativa já pegou o int3** (`SNAPDUMP done … rip=564807775 strict=1`; `snap_rip=564807775`); `RESULT StopReason.DONE exit(231)` — 3052 syscalls, 116.4 s, RKTRACE 286.225.288 B.
- Diag: só os 4 `NT_WRITEFILE_DIAG h=0x84 ret=0x56810e95e addr=0x5702db6fa` (len 40/190/158/84 via stack) → `NT_WRITEFILE_PIPE h=0x84 len=40/190/158/84` (data truncado a 120 B no print); **`WRITE_DIAG` (ramo default do `_linux_write`) 0× e `UFDP_WRITE_DIAG` 0×** — as escritas de log do vgc passam **todas** pelo stub `NtWriteFile` `0x5702db6fa` (callsite `0x56810e95a`), 4 chamadas por run.
- Log decifrado `vgc_2026-12-29_21-48-46.log` (638 B): **5 records** `0: 1.19.4…`, `108: …vgc.exe`, `16: vgk`, `27: vgm.exe`, `28: 0` — **sem o `286: 0xe00000ce`** (este só aparece nos runs em que o vgc chega a escrevê-lo antes do exit; rk183 teve 6 records).
- `PRÓXIMO` — o `286: 0xe00000ce` é escrito pelo mesmo stub `NtWriteFile` (o data é RC4 por record com o salt do header; para decifrar cada fn é preciso não truncar: logar `data.hex()` inteiro no `NT_WRITEFILE_PIPE`). Com o `VGC_LOGWRITE_DIAG` já no lugar, o próximo rk que escreva o `286` permite decifrar exatamente qual record/valor foi passado e (com o callsite `0x56810e95a`) seguir o caminho que o gera.

### Atualização 2026-12-29 (184) — rk192 (hex completo das 4 escritas do stub): `NtWriteFile` escreve `0`, `108`, `7: 1726.`; o `16 vgk / 27 vgm.exe / 28 0 / 286` NÃO passam por esse stub (nem por `_ufdp` nem por `write` default)

`FATO` (rk192, 21:52–21:57; `VGC_LOGWRITE_DIAG=2` imprime `NT_WRITEFILE_PIPE_HEX` com o data inteiro; `SNAP_RETRIES=4` retry também quando `post-gdb state != T` — rk191 falhou com `WS_FWD {}` porque o gdb detach resumiu o vgc (`post-gdb state=R`) → retry; rk192 1ª tentativa int3 + `post-gdb state=T`):
- `RESULT StopReason.DONE exit(231)` — 3052 syscalls, 114.9 s, RKTRACE 285.343.440 B; `WS_FWD {5:'req',6:'reply',8:'wait_r',…}`.
- 4 `NT_WRITEFILE_PIPE_HEX h=0x7c` (len 40/190/158/84) decifrados (RC4, salt do header `pvpv`):
  - 40 = header `pvpv…`
  - 190 → `[156][01/01/70 00:00:00][!]: 0: 1.19.4-11+20261215.121922 ; Tue Dec 15 12:19:56 2026 ; 596\n`
  - 158 → `[156][…][i]: 108: "C:\Program Files\Riot Vanguard\vgc.exe"\n`
  - 84 → `[156][…][-]: 7: 1726.\n`  (log id 7 = warning, thread 156)
- Ou seja: **o stub `NtWriteFile` (callsite `0x56810e9 5a`, `0x5702db6fa`) escreve só `0`, `108`, `7: 1726.`**. Os records **`16: vgk`, `27: vgm.exe`, `28: 0`, `286: 0xe00000ce`** observados no log `vgc_2026-12-29_21-48-46.log` (rk190, 5 records) **não** passam por esse stub, nem por `_ufdp` write (`UFDP_WRITE_DIAG` 0×) nem por `_linux_write` default (`WRITE_DIAG` 0×) — vêm de **outro lugar** (o vgc real durante o boot, antes do STOP, ou um path de escrita fora do boundary Unicorn).
- `OBSERVAÇÃO`: `vgc_2026-12-29_21-55-13.log` (rk192) tem só **2 records** (`0`, `108`) — os 4 writes do stub foram para `_cand = max(mtime)` que no momento pode ser outro arquivo (`21-52-15.log`); o `_f` escolhido por mtime não é necessariamente o arquivo que o 009c abriu (`create_file` handle 0x84) — isso é um bug de modelagem do `VGC_LOG_DIR` branch (escreve no arquivo mais recente, não no handle do guest).
- `PRÓXIMO`: (a) corrigir o `VGC_LOG_DIR` branch para escrever no arquivo aberto pelo guest (mapear handle→fd→path no `openat`/`create_file`), para o log do Unicorn não misturar arquivos; (b) achar quem escreve `16/27/28/286` no arquivo do rk190 (o real vgc durante o boot antes do snapshot, ou o próprio vgc real depois de `exit(231)`?) — comparar `vgc_2026-12-29_21-48-46.log` (5 records) com o `vgc_2026-12-29_21-55-13.log` (2 records, rk192).

### Atualização 2026-12-29 (185) — fix `_note_log_path` (handle→arquivo do guest) + rk193: o log do vgc no arquivo criado pelo guest tem `0, 108, 16: vgk`; o stub `NtWriteFile` escreve `0, 108, 7: 1726.`

`FATO`:
- `vgc_trace.py` (`_note_log_path`): ao encaminhar um request wineserver (`_linux_write` req), se o payload (UTF-16LE) contém `Logs\vgc_*.log` (o `create_file` do guest), guarda o nome em `self._log_path_hint`; o ramo de escrita do log (handle NT não em `_ufdp`) passou a anexar **nesse arquivo** (em vez do `vgc_*.log` mais recente por mtime). Commits `e434f5e` (parent) + submodule.
- **rk193** (21:57–22:01; int3 1ª tentativa, `post-gdb state=T`, `VGC_LOGWRITE_DIAG=2`): `StopReason.DONE exit(231)` — 3052 syscalls, 112.9 s, RKTRACE 285.323.119 B; `WS_FWD` ok.
- As 4 escritas do stub `NtWriteFile` (h=0x80, len 40/190/158/84) decifram: header, `0: 1.19.4…`, `108: …vgc.exe`, **`7: 1726.`** (thread 152).
- O arquivo que o guest abriu (`vgc_2026-12-29_21-59-00.log`, 470 B) contém **3 records: `0`, `108`, `16: vgk`** (thread 168) — o `16: vgk` NÃO veio do stub `NtWriteFile` (nem de `UFDP_WRITE`/`WRITE_DIAG`), logo é escrito por **outro caminho** do vgc (o stub/HLE do boundary não o vê; provavelmente o write é feito pelo vgc real ou por um caminho de `write` fora do boundary modelado).
- `OBSERVAÇÃO`: nos runs anteriores (rk190/rk183) o arquivo tinha 5–6 records incl. `27: vgm.exe`, `28: 0`, `286: 0xe00000ce` — ou seja, esses records são escritos pelo **vgc real** (que continua a rodar em parte dos runs, ex. rk191 `post-gdb state=R` → log `vgc_2026-12-29_21-52-15.log` 6 records com 286) ou por escrever fora do stub. Precisamos instrumentar o `_linux_write` completo (todos os tamanhos/fds) ou o `NtCreateFile`/`CreateFile` para pegar o path do write.

### Atualização 2026-12-29 (186) — strace do vgc **nativo** (sem Unicorn) pós-`28: 0`: `open_key Services\vgc` → `set_key_value LastExitCode=0xce` → `get_handle_fd(0060) INVALID_HANDLE` → SCM manda `SIGQUIT` (`si_pid` do services.exe); o 0xce vem do próprio vgc

`FATO` (run nat5, 22:05, `/tmp/opencode/goal-tests/nat5/`; nativo `Start=2` via SCM; `wineserver -d1` + `strace -f -tt -p <vgc> -e trace=read,write,openat,open,connect,socket,poll,ppoll,select,pselect6,ioctl,exit,exit_group,nanosleep,getpid`; vgc pid 300870, threads 301089/301090):
- Log `vgc_2026-12-29_22-05-38.log` (5 records): `0: 1.19.4…`, `108: …vgc.exe`, `16: vgk`, `27: vgm.exe`, `28: 0` (sem `286`).
- `ws_stderr.log` (nat5, 23 MB) perto do fim: thread `00ac` (ServiceMain) `event_op(handle=0070, op=1)` → `open_key SYSTEM\CurrentControlSet\Services\vgc` → **`set_key_value LastExitCode = dword 0xce`** → `close_handle(0080)`; o `009c` fecha `0060` (log) e o `00ac` faz `get_handle_fd(0060) = INVALID_HANDLE` → `00a8/00ac: *killed* exit_code=0` → `*sent signal* SIGQUIT`.
- `strace` tail: o vgc (300870) em reads/writes nos pipes do wineserver (fd 5/6) + SIGSYS USD (`lseek 0x5702db6fc`, `fdatasync 0x5702db6ec`, `uname 0x5702db6cc`, `vfork 0x5702db6dc`, `sched_yield 0x5702db78c`), e **`SIGQUIT {si_code=SI_TKILL, si_pid=300794}`** (o services.exe/SCM) → `exit_group(0)`.
- `OBSERVAÇÃO` — o `0xce` é escrito pelo próprio `00ac` no registro (o vgc decide o código após o `28: 0`/`event_op`), não por `SetServiceStatus` do SCM; a escrita do `286: 0xe00000ce` no log depende do timing (nat3/nat4 têm 6 records, nat5 só 5: o vgc morreu por SIGQUIT do SCM antes de logar o 286).
- `OBSERVAÇÃO` — no nat5 o vgc **não** abriu `\\.\pipe\`/`FSCTL_PIPE_GET_PIPE_INFO`/`vgk.sys`/`FSCTL_GET_EXTERNAL_BACKING` (o caminho do verbose saudável); o strace mostra que, após `28: 0`, o vgc só faz o RPC/registry e recebe SIGQUIT do SCM — i.e. **o SCM considera o serviço não iniciado** (não reportou RUNNING) e o vgc sai com exit 0.

### Atualização 2026-12-29 (187) — strace nat5: o log é escrito via `write(12, …)` (fd host) por **duas threads** — main 300870 (`0`/`108`) e ServiceMain 301089/301090 (`16`/`27`/`28`/`286`); o Unicorn só executa a main (`thr_switches 0`), por isso `16/27/28/286` nunca aparecem no Unicorn

`FATO` (nat5 `vgc.strace`, vgc pid 300870, threads 301089/301090):
- `write(12, …)` no fd do log (aberto pelo vgc):
  - **300870 (main)**: 40 (`pvpv` hdr), 190 (`0: 1.19.4…`), 158 (`108: …vgc.exe`).
  - **301090 (ServiceMain)**: 82 (`J\0…` ct 74), 90 (`R\0…` ct 82), 78 (`F\0…` ct 70) — os records **`16: vgk`**, **`27: vgm.exe`**, **`28: 0`** (e no nat3/nat4 também o `286: 0xe00000ce`, que falta no nat5: o SCM mandou SIGQUIT antes).
- O `SetServiceStatus(STOPPED, 0xce)`/`set_key_value LastExitCode=0xce`/`open_key Services\vgc` do §186 são feitos pela **ServiceMain `00ac`** (thread 301090), não pela main.
- **Snapshot do Unicorn** (`vgc_unicorn_runs/rk183_snap/index.json`): `threads=2` — main `126291` em `0x564807775` (int3) e `126334` em `libc 0x7f2d4deec8df` (o waiter STOP). **A thread de serviço (ServiceMain) não está no snapshot** — nasce depois; `thr_switches 0` no Unicorn.
- **Consequência**: os records `16/27/28/286` e o `SetServiceStatus`/`LastExitCode` **não** são "outro caminho de escrita desconhecido": são da thread de serviço, que o Unicorn não executa. Para reproduzir o log de referência no Unicorn é preciso o snapshot com a **ServiceMain já criada** (ex.: snapshot no int3 da ServiceMain, ou em estado onde as threads de serviço existam), e o modelo de threads do Unicorn executá-las (`thr_switches > 0`).
- `PRÓXIMO`: (a) analisar por que a ServiceMain decide 0xce (janela nat5 301090: 22:05:38.747–.776; o que ela faz após `28: 0` → `event_op` → `open_key Services\vgc` → `LastExitCode=0xce`); (b) mudar o ponto de snapshot (ou o modelo de threads do `vgc_trace.py`) para a ServiceMain rodar no Unicorn (`thr_switches > 0`) — é onde estão `58/52/54/16 vgk/286:0/90` na referência.

### Atualização 2026-12-29 (188) — nat5 strace: a ServiceMain 301090 enumera `/proc/*/stat|status` (Process32 via wine: 300801 wine, 300858 svchost.exe, 300870 vgc.exe, 300925/301089 vgc.exe, 301090 wine_sechost_se, …) → log `27: vgm.exe`/`28: 0` → lseek/fdatasync → **SCM (300794) manda `SIGQUIT`**; `LastExitCode=0xce` gravado pela 00ac em ws_stderr

`FATO` (nat5, 22:05:38.73–.87; strace thread `301090`):
- `22:05:38.759` SIGSYS lseek → `write(12, …, 82)` = record `16: vgk`; SIGSYS fdatasync; `22:05:38.776` `write(12, …, 90)` = `27: vgm.exe`; então `openat(/proc/<pid>/stat|status)` em ~10 processos (wine, svchost.exe, vgc.exe×3, wine_sechost_se…) = enumeração `CreateToolhelp32Snapshot/Process32Next`; `22:05:38.860` `write(12, …, 78)` = `28: 0`.
- Depois do `28: 0`: SIGSYS lseek/fdatasync (`0x5702db6fc`/`0x5702db6ec`), `read(22,…)`, e às `.867` **`SIGQUIT` de `si_pid=300794`** (services.exe/SCM) → `exit_group(0)`.
- Em ws_stderr (nat5): `00ac` (ServiceMain) faz `event_op(0070)` → `open_key Services\vgc` → `set_key_value LastExitCode=0xce` → `close`; `009c` fecha `0060`; `00ac` `get_handle_fd(0060)=INVALID_HANDLE`; `*killed* exit_code=0`.
- `OBSERVAÇÃO`: o `286: 0xe00000ce` **não** foi escrito no nat5 (só 5 records; o SCM matou o vgc antes de logar o 286 — nos nat3/nat4 o vgc logou o 286 antes do SIGQUIT). O log `write(12, …)` mostra o encadeamento: `0`/`108` (main 300870) → `16`/`27`/`28` (ServiceMain 301090) → (`286` se o timing deixar) → SIGQUIT do SCM.
- `PRÓXIMO`: analisar no bloco lowerado / código do vgc a decisão entre `28: 0` e o `LastExitCode=0xce` (o vgc decide 0xce quando não encontra o `vgm.exe` vivo, ou em função do `Process32` retornar 0 — ver §164/§165); a alternativa é fazer o `vgm.exe` aparecer (Process32 com nome `vgm.exe`), p.ex. registrando um processo que o wine enumere como `vgm.exe` (o `wine` lê `/proc/<pid>/stat` comm — poderia ser um processo nativo com comm `vgm.exe`).

### Atualização 2026-12-29 (189) — teste: processo fake com `comm=vgm.exe` no /proc **não** muda o `28: 0` (a enumeração do vgc é via wineserver/list_processes, não /proc comm)

`FATO` (run `vgmfake`, 22:07: `cp /bin/sleep vgm.exe; ./vgm.exe 300` → `/proc/<pid>/comm = vgm.exe`; vgc nativo `Start=2` via SCM):
- Log `vgc_2026-12-29_22-07-57.log` (6 records): `0, 108, 16: vgk, 27: vgm.exe, 28: 0, 286: 0xe00000ce` — **`28:` continua 0**.
- O strace do nat5 mostrava `openat(/proc/<pid>/stat|status)` (o wine relê o comm de processos **do wineserver**), mas um processo Linux fora do wineserver com comm `vgm.exe` não aparece na `Process32FirstW/NextW` do vgc (que vem do `list_processes` do wineserver — `process_count=7`).
- `CONCLUSÃO`: para `28:` virar ≥1 seria preciso um **processo Wine** com nome `vgm.exe` (o `vgm.exe` nativo crasha `c0000409`, §166; o vgm2 §163 mostrou que registrar o serviço não sobe) — ou seja, o `0xce` provavelmente **não** depende só do `28:` (o §164 já mostrava que `27/28` é contagem).

### Atualização 2026-12-29 (190) — o `0xce` já está no `SERVICE_STATUS` do `0x07 SetServiceStatus` (state=1 STOPPED, win32Exit=1, specific=0xce) — decidido antes do `event_op`; o vgc criou um mapping anônimo de `0xfaf` bytes, leu zeros (read-only) e decidiu 0xce

`FATO` (nat5 ws_stderr):
- `00ac: write( 72 B )` (svcctl opnum 0x07 = `SetServiceStatus`): `SERVICE_STATUS{dwServiceType=0x10, dwCurrentState=1 (STOPPED), dwControlsAccepted=0x105, dwWin32ExitCode=1, dwServiceSpecificExitCode=0xce, dwCheckPoint=0, dwWaitHint=0}` — o **0xce já está no request** (não vem depois); em seguida `event_op(0070)`, `open_key Services\vgc`, `set_key_value LastExitCode=0xce`.
- Antes do 0x07: `list_processes` ×2 (process_count=7) → `create_mapping(size=0x0faf, file_handle=0, name=L"")` **anônimo** → `map_view(access=2 read-only)` / `unmap_view` ×2 — o vgc **lê zeros** (ninguém escreve nesse mapping) → `close_handle` → `write 0x07 STOPPED specific=0xce`.
- `OBSERVAÇÃO`: no verbose saudável (`v119_vgc_verbose_trace_20261221.log`) **não há** `create_mapping` de 0xfaf — o mapping `0xfaf` é do caminho de falha (o vgc monta a estrutura de erro/status depois de decidir). A decisão do 0xce ocorre antes, entre `list_processes` e o mapping.
- `PRÓXIMO`: no bloco lowerado/código do vgc, achar a condição que faz `dwServiceSpecificExitCode=0xce` (provável `GetLastError()` ou status do `Process32`/`list_processes`/`QueryServiceConfigW`); com o griffin fast (`gf_blocks150.txt`) fazer lifting dos blocos que precedem o 0x07; alternativamente rodar o vgc nativo com `WINEDEBUG=+service,+thread` para ver a ordem exata das chamadas Win32 (SetServiceStatus/QueryServiceStatusEx/Process32) antes do 0x07.

### Atualização 2026-12-29 (191) — WINEDEBUG `+service` do vgc nativo × lab saudável: no lab o vgc (00f4) após `QueryServiceConfigW(vgk)` faz `SetServiceStatus START_PENDING (0x2)` → `ExpandEnvironmentStringsW(vgk.sys)` → `Loaded vgk.sys builtin` → `cfgmgr32/setupapi` → `SetServiceStatus RUNNING (0x4)`; o nosso vgc (00a8) vai direto para `SetServiceStatus STOPPED specific=0xce`

`FATO` (run `svcdeb2`, 22:09, `WINEDEBUG=+service,+thread`, nativo `Start=2` via SCM; `wine.log` 672 linhas; thread vgc `00a8`):
```
0098 StartServiceCtrlDispatcherW
00a8 RegisterServiceCtrlHandlerExW L"vgc"
00a8 OpenSCManagerW(null,null,1)
00a8 OpenServiceW L"vgk" 0x5
00a8 QueryServiceConfigW (0) -> QueryServiceConfigW 178 B: Image path=C:\Program Files\Riot Vanguard\vgk.sys; Group=""; Dependencies=""; Service account name=LocalSystem; Display name=vgk
00a8 CloseServiceHandle ×2
00a8 SetServiceStatus 0x00000000008002D0 0x10 0x1 0x105 0x1 0xce 0 0   ← STOPPED, win32Exit=1, specific=0xce
003c service_start returning 1053 (Auto-start service L"vgc" failed to start: 1053)
```
- **Referência saudável** (`v119_vgc_clientonly_dbg2.log`, lab com `start_vgk` e `vgk=RUNNING`), thread `00f4`:
```
00f4 QueryServiceConfigW(vgk): mesmo Image path/Group/Dependencies/LocalSystem/Display name=vgk
00f4 SetServiceStatus 0x30 0x2 0 0 0 0 0x2710        ← START_PENDING
00f4 ExpandEnvironmentStringsW "C:\Program Files\Riot Vanguard\vgk.sys"
00f4 Loaded vgk.sys at 0000000140000000: builtin
00f4 Loaded cfgmgr32.dll, setupapi.dll
00f4 SetServiceStatus 0x30 0x4 0x5 0 0 0 0         ← RUNNING
```
- **Divergência**: o nosso vgc **não chama `SetServiceStatus(START_PENDING)`** nem `ExpandEnvironmentStringsW`/`LoadLibrary(vgk.sys)`/`cfgmgr32`/`setupapi` — ele decide o **STOPPED/0xce** logo após o `QueryServiceConfigW(vgk)` (e os `CloseServiceHandle`), sem nunca tentar carregar o vgk.sys. O `0xce` (dwServiceSpecificExitCode) é a decisão do vgc nesse ponto (provável falha de uma verificação interna sobre o resultado do QueryServiceConfigW ou de um passo imediatamente após).
- `OBSERVAÇÃO` — o `OpenServiceW("vgk", 0x5)` (SERVICE_QUERY_CONFIG|SERVICE_QUERY_STATUS) é o mesmo nos dois; o `QueryServiceConfigW` devolve os mesmos 5 campos nos dois. A diferença real é o próximo passo: `SetServiceStatus(START_PENDING)` só acontece no lab.
- `PRÓXIMO`: no código do vgc (blocos lowerados do `gf_blocks150.txt` / REA) localizar o callsite do `SetServiceStatus` (o que passa `0x2` = START_PENDING no lab e `0xce` no nosso) e a condição que o desvia — a comparação QueryServiceConfigW→START_PENDING deve ser a chave; também ver se o `0xce` = `ERROR_FILENAME_EXCED_RANGE` vem de `ExpandEnvironmentStringsW` (o buffer 39 chars ok) ou de uma chamada logo após o QueryServiceConfig.

### Atualização 2026-12-29 (192) — o vgc abre `vgk` com `0x8001` no lab (`00f4`) e com `0x5` no nosso (`00a8`) — mesma chamada, máscara diferente; só o lab loga START_PENDING → load vgk.sys → RUNNING

`FATO`:
- Lab (`v119_vgc_clientonly_dbg2.log`), thread vgc `00f4`: `OpenServiceW L"vgk" 0x8001` → `QueryServiceConfigW` (178 B, Image path vgk.sys…) → **`SetServiceStatus 0x30 0x2`** (START_PENDING) → `ExpandEnvironmentStringsW(vgk.sys)` → `Loaded vgk.sys builtin` → `cfgmgr32/setupapi` → `SetServiceStatus 0x30 0x4` (RUNNING).
- Nosso (`native_svcdeb2/wine.log`), ServiceMain `00a8`: `OpenServiceW L"vgk" 0x5` → `QueryServiceConfigW` (178 B, mesmos 5 campos) → `CloseServiceHandle ×2` → (list_processes ×2, `create_mapping 0xfaf` + map_view/unmap ×8 leitura zeros) → **`SetServiceStatus 0x10 0x1 0x105 0x1 0xce`** (STOPPED) — **sem START_PENDING, sem vgk.sys**.
- `OBSERVAÇÃO` — o `0x8001` vs `0x5` na `OpenServiceW("vgk")` é a primeira diferença visível no fluxo da ServiceMain: no lab o vgc pede `0x8001` (QUERY_CONFIG|0x8000), no nosso `0x5` (QUERY_CONFIG|QUERY_STATUS). Como o binário é o mesmo, a máscara vem de uma branch anterior (status/liveness do vgk visto pelo vgc antes do OpenService).
- `PRÓXIMO`: mapear os dois fluxos no código do vgc (blocos griffin do `gf_blocks150.txt`/REA): qual condição escolhe a máscara `0x8001` (lab) vs `0x5` (nosso) e como isso leva a START_PENDING vs STOPPED/0xce; testar forçar o caminho do lab (p.ex. fazer o `vgk` responder ao que o vgc espera antes do `OpenServiceW`).

### Atualização 2026-12-29 (193) — CORREÇÃO do §192: o `00f4` do `v119_vgc_clientonly_dbg2.log` é o **winedevice** (carrega o driver kernel `vgk`), não o vgc; o vgc do lab **não** chama `SetServiceStatus` (0x10) no `+service` log

`FATO`:
- `v119_vgc_clientonly_dbg2.log` linhas 958–1001: `00f4` = `service_handle_control L"winedevice"` → `OpenSCManagerW` → `OpenServiceW L"vgk" 0x8001` → `QueryServiceConfigW(vgk)` → `SetServiceStatus 0x30 0x2` (START_PENDING) → `ExpandEnvironmentStringsW(vgk.sys)` → `Loaded vgk.sys at 140000000: builtin` → `cfgmgr32/setupapi` → `SetServiceStatus 0x30 0x4` (RUNNING) — é o **winedevice carregando o serviço de kernel vgk**, não o processo vgc.
- O vgc no dbg2 (`013c` = `NtCreateUserProcess vgc.exe` → `Loaded vgc.exe at 564700000: native`, `0050: process_send_start_message L"vgc"`) **não** tem `SetServiceStatus` no log `+service` (as 42 linhas `SetServiceStatus` são de winedevice/mountmgr/etc., todas `0x30`/`0x2`/`0x4`; nenhuma `0x10`). Ou seja: no lab o vgc **não** fez a chamada `SetServiceStatus(0x10, STOPPED specific=0xce)` — o caminho saudável do vgc não passa por esses 0xce.
- O `0x8001` vs `0x5` da OpenServiceW(vgk) do §192 era do winedevice × vgc, não duas branches do vgc.
- `IMPLICAÇÃO`: a divergência do nosso vgc é ele **chamar** `SetServiceStatus(0x10, 0x1, 0x105, 0x1, 0xce)` (o ramo de falha) — o caminho saudável (que loga `58/52/54/16/286:0/90`) **não passa** por esse ramo. Precisa-se achar, no código do vgc, a condição que o leva ao ramo `0xce` (por que ele não segue o caminho que no lab não chama SetServiceStatus).

### Atualização 2026-12-29 (194) — tentativa de lifting dos blocos finais do rk183 (`0x564c80c04..0x564c80c8f`, frame 136968): são snippets VMProtect minúsculos (3–16 bytes) com gaps/junk (`rax ^ 0xD`, `fnstcw`); griffin_fast não extrai semântica útil sem o contexto da VM

`FATO`:
- Os `CALL` da frame 136968 (`0x564c80c04..0x564c80c65` → `0x564c80930`, `0x564c80a50`, `0x564c809c8`) são blocos de 2–16 bytes do código VMProtect do vgc; griffin_fast (`--block`) devolve `gaps` (instruções de FPU/priviledge) e outputs junk (`rax ^ 0xD`, `rsp = 0xC9 + entry_rsp`, `jcc_taken = 0x564C80992`).
- Nenhum dado novo sobre a condição do `0xce`: o lifting desses snippets não é conclusivo sem acompanhar o contexto da VM (frame/VMcontext) — o mesmo bloqueio já registrado no §30/§116.
- `ESTADO`: objetivo não atingido (bloqueio no ramo `0xce`); U nicos rktraces (rk183/184/187/190/192/193 + snap rk183 + logs nativos nat5/svcdeb2/vgmfake) em `lwk-tools/out/vgc_unicorn_runs/`; docs §176–§194 commitados.

### Atualização 2026-12-29 (195) — tentativa de capturar a ServiceMain no snapshot: `WAITSNAP_MARKER` (pvpv/vgk) no waiter `LD_PRELOAD` não dispara — os writes do wine/vgc (log `write(12)`, requests ao wineserver) são syscalls diretas, não passam pelos interposers de libc; snapshots rk195/rk196 continuam `threads=2 rip=564807775`

`FATO`:
- Ordem no fluxo nativo (`native_svcdeb2/ws_stderr.log`): `create_file Logs\vgc_*.log` (0098, L28020) → SCM `service_start_info` (34 B `45 4e…`) → `0098: new_thread` 00a4 (L28174) → `00a4: new_thread` 00a8 = **ServiceMain** (L28307, `RegisterServiceCtrlHandlerExW L"vgc"`, `OpenSCManagerW`, `OpenServiceW vgk 0x5`, `QueryServiceConfigW`, `SetServiceStatus 0x10 0x1 0x105 0x1 0xce`).
- O waiter `ws_wait_vgc.c` (LD_PRELOAD, interposers `write/writev/send/sendmsg`) ganhou `WAITSNAP_MARKER=<ascii>` (§195, env, gated): tentativa com `pvpv` (header do log) e `vgk` (request OpenServiceW) → **não disparou** (rk195/rk196: `SNAPDUMP done … threads=2 rip=564807775 strict=1`, int3 da main). Os writes do vgc/wine que importam são **syscalls diretas** (`write(12, "pvpv", 40)` visto no strace nat5) / requests que não passam pelos símbolos libc interpostos.
- `CONCLUSÃO`: o snapshot do Unicorn está preso ao int3 da main (2 threads) — a ServiceMain (que faz `16/27/28/286` e o `SetServiceStatus(0x10, STOPPED, 0xce)`) **não entra no snapshot**. Para capturá-la é preciso outro gatilho: (a) gdb com breakpoint num ponto após `00a8` (ex. `RegisterServiceCtrlHandlerExW`/`OpenServiceW` via ntdll), ou (b) interpor no wine client (patch no `ntdll.so`/`sechost` ou hook no `write` syscall via seccomp/ptrace) em vez de libc, ou (c) `kill -STOP` externo num momento escolhido (ex. após N ms do start, quando 00a8 já existe) — mais simples e não depende de interposer.

### Atualização 2026-12-29 (196) — `WAITSNAP_TASKS` funciona (snapshot com 4 threads: ServiceMain presente! rk197/rk205) mas o Unicorn ainda termina em `exit_group(231)` com `thr_switches 0`

`FATO` (rk197, rk205; `lwk-tools/out/vgc_unicorn_runs/rk197`, `rk205`):
- `WAITSNAP_TASKS=3` no `snap_and_trace.sh` espera o vgc ter ≥3 threads (`/proc/<pid>/task/*`) e depois `kill -STOP` → gdb dump → snapshot estrito com **4 threads**: `SNAPDUMP done pid=… maps=655 threads=4 … strict=1`; `tasks_stop pid=… tasks=4 state=Tsl`; `post-gdb state=T`; o vgc é mantido suspenso (`keep_suspended`) até o fim do trace (o cleanup mata depois).
- rk197: rip `6f7afbed4039` (ntdll.dll, `cmp edx,0x44`, dentro do `wine_nt_to_unix_file_name`); rk205: rip `7ef2034a3d18` (libc, `pthread_sigmask+0x48`). Threads no snapshot rk205: `clock_nanosleep` (`rax=-516`), `read` (`rax=-512`), `rt_sigprocmask` (`rax=0`), `read` (`rax=-512`); o gdb seleciona o thread que recebeu o SIGSTOP (process-wide) — em rk197 o main (exe), em rk205 o `rt_sigprocmask`.
- O trace **não** produz `thr_switches > 0`: rk197 `sys 31, elapsed 0.7, thr_switches 0`; rk205 `sys 96, elapsed 1.7, thr_switches 0`; ambos `RESULT StopReason.DONE {'op': 'exit', 'nr': 231}` `last RIP libc.so.6 0xee01d`. Mesma saída `0xe00000ce`/`exit_group(231)` (o vgc monta o `SERVICE_STATUS` STOPPED/specific=0xce e sai; não é o caminho saudável).
- rk205 fez 96 syscalls (vs 31 no rk197): mais requests (`0x43 open_mapping`, `0x45`, `0x49`, `0x8b read`, `0x1d`, `0x8a set_async_direct_result` → `WAKEUP_SYNTH` ×2, `0x32`, `0x59/0x5d`, `0x15`, `0x7`) e 3 `NT_WRITEFILE` no handle 0x60 (log `46/5e/5a` — bytes cifrados do log), mas terminou igual por `exit_group(231)`.
- Os 3 outros threads do snapshot ficam em `_thr_blocked` (`SNAP_THREADS blocked=['0x6573b','0x657b8','0x65bdd']` = tids 415672/416733/416737) e o switch só ocorre quando `_thr_pick_next()` acha `_thr_ready` — que nunca é preenchido no trace rk205 (nenhum `_wake_blocked_for_server_event` disparou porque as leituras no reply foram `fd 17` via `reply` e a leitura do wait pipe `fd 8` não passou pelo caminho que chama `_wake_blocked_for_server_event` — o `RREP fd=22` de wakeup foi sintetizado por `WAKEUP_SYNTH`, não lido do fd 8). Logo o loop de scheduling nunca roda.
- **Causa imediata do `thr_switches 0` (hipótese confirmada parcialmente)**: os threads parados em `read(fd 8)/clock_nanosleep` (tids 0x6573b/0x657b8/0x65bdd) nunca são movidos para `_thr_ready`; o thread corrente (o que o gdb selecionou) é o que executa até `exit_group(231)` sozinho.
- `WAITSNAP_DELAY_MS` (rk198): o vgc foi morto por `cleanup` antes do gdb (o `WAITSNAP_TASKS` loop continuava esperando depois do `break` porque a 2ª checagem `_nt` não chegava a `3`? não: rk198 terminou `stopped pid= state=` → o `find_vgc_pid` não achou o vgc porque o LD_PRELOAD waiter do modo boot (`WAITSNAP_MODE=boot`, `DEFAULT`) parou o vgc no primeiro page-mapped antes de criar threads → em `WAITSNAP_TASKS` o waiter **não** pode ficar; rk199 (`LWK_SERVICE_START=auto` sem waiter) levou o `wine cmd /c ver` a sair sem iniciar o vgc (o `remote_services` não repassou... `ws_stderr`: `0024 new_process vgc pid=0118` logo morto: `0118 *process killed*`); rk200–202 com `sc` `exit 2` porque `sc start vgc` não encontrou o serviço (prefixo sem o serviço `vgc` no registry? – o `vk` título...). rk203/204 também `rc=2` (vgc não achado/id). rk205 com `WAITSNAP_MODE=boot WAITSNAP_TASKS=3` (waiter ativo) **funcionou** (vgc achou 4 threads e parou em `tasks_stop`) — ou seja o waiter parou só depois (o marker de boot não foi escrito; o vgc criou threads normalmente).

`PRÓXIMO` (não feito):
- (a) `vgc_trace.py`: após cada `WREQ/RREP` e cada `clock_nanosleep`, mover os threads de snapshot parados em `wait_r`/`clock_nanosleep` para `_thr_ready` (e no `_h_syscall_insn` ao ficar bloqueado) — o scheduling cooperativo já existe (`_thr_do_switch`), mas ninguém alimenta a fila; `_wake_blocked_for_server_event()` só é chamada no caminho `fd in _ws_fwd` de `read` que não é o usado (`reply`/`wait_r` via fd 17/22). Testar com `VGC_THREAD_TRACE=1` para ver `THR_SWITCH`.
- (b) Fazer o gdb selecionar o thread do vgc (exe 0x56...) em vez do que recebeu SIGSTOP: o `gdb_dump_at_trap.py` usa `index['regs']` da thread selecionada; `trace_fwd.py` só corrige quando acha `tgkill(234)` (não existe no `kill -STOP` externo). Selecionar pelo `threads` cujo RIP está no módulo `vgc.exe` (ou o tid da thread principal) faria o Unicorn começar na ServiceMain/loop principal.
- (c) Se (a)+(b) derem `thr_switches > 0` e a ServiceMain executar no Unicorn, repetir `WAITSNAP_TASKS`/`WAITSNAP_DELAY_MS` até ver `16/27/28/286` e o `SetServiceStatus(0x10, START_PENDING, ...)`.
- Artefatos: `lwk-tools/out/vgc_unicorn_runs/{rk197,rk205}/{summary.txt,trace.log,gdb.out,snap_index.json}` (snap dirs de 520 MB removidos do /tmp; `lwk-tools/out/vgc_unicorn_runs/` 2.3 GB).

### Atualização 2026-12-29 (197) — threads cooperativos no Unicorn funcionam: snapshot de 4 threads → `thr_switches 155`, 1656 syscalls, 4 `NT_WRITEFILE` (log 0/108/16/27/28/237/279/286) — rk218 ainda termina `exit_group(231)` / `286: 0xe00000ce`

`FATO` (rk218; `lwk-tools/out/vgc_unicorn_runs/rk218/{summary.txt,trace.log,gdb.out,snap_index.json}`):
- Corrigido o escalonamento cooperativo (submodule `2da4b46`, parent `c73ceb0`): os threads do snapshot presos em `clock_nanosleep`/`read` (wait_r) agora entram em `_thr_ready` nos wakeups (`WAKEUP_SYNTH` e replies `fd 17/18/...`), há `syscall_yield` cooperativo em `_h_syscall_insn`, `_thr_seed_snapshot_threads` guarda `RIP` (antes um thread em `vgc.exe` `0x567c987c5` pulava para o `RIP` do thread anterior → `read` com lixo), `_thr_block_retry` restaura `RAX=nr` do syscall, `_thr_do_switch` compensa o `+2` que o Unicorn aplica a `RIP` após `syscall` (testado), `_wr` mapeia página lazy via `_map_page_for` (reply 1784 B em stack não mapeada → `UC_ERR_WRITE_UNMAPPED`), `SYS_exit(60)` de thread = thread exit (switch para outro), não fim do processo.
- rk218: `tasks_stop pid=501034 tasks=4`, `snap_rip=79016151b9aa`, `trace rc=0`, `RESULT StopReason.DONE {'op':'exit','nr':231} sys 1656 elapsed 23.2 thr_switches 155`, `THR_EXIT tid=0x1234 -> switch to 0x7aa0b` (thread exit tratado).
- Os 4 threads rodam: `0x79430` (conexão wineserver, req fd 20: `0x45`×4 get_image_map_address, `0x49`×4 get_image_view_info, `0x4e`×2 get_mapping_filename, `0x41`×2 create_mapping, `0x43`×4 open_mapping, `0x30`×2 get_handle_fd, `0x8b` read, `0x8b`/`0x8a` set_async_direct_result, `0x32`, `0x1d`×3 open_thread, `0x59` create_key, `0x5d` enum_key, `0x15`×5, `0x7`×2), `0x78f6b` (read fd 8 wait_r), `0x78fe2` (clock_nanosleep), `0x1234` (read fd 18) — apenas 33 WREQ (todos fd 20; nenhum pipe `svcctl`/create_file 0x2c).
- 4 `NT_WRITEFILE h=0x60` (100/78/102/98 B) → log decifrado `vgc_2026-12-29_22-48-10_decrypted.txt`:
  `0: 1.19.4-11… 645`, `108: vgc.exe`, `16: vgk`, `27: vgm.exe`, **`237: 18 ; ; 665`** (novo!), `28: 0`, `279: 1726 ; ; 82`, `286: 0xe00000ce`.
- `ESTADO` ainda: 286 `0xe00000ce`, sem `58/52/54/90/141/91/HB/181/67`, sem self-scan, sem pipe `933823D3`/`0x22C000`, exit_group(231).
- Nota: em rk206/212/213/214/216 o primeiro switch expôs bugs pré-existentes do escalonamento (RIP ausente no ctx, RAX=-EAGAIN no retry, +2 do Unicorn, página lazy) corrigidos até rk218.
- `PRÓXIMO`: a ServiceMain (`00a8`, que faz `OpenSCManagerW`→`OpenServiceW vgk`→`QueryServiceConfigW`→`SetServiceStatus(0x10,0x1,0x105,0x1,0xce)`) faz RPC `svcctl` via named pipe — não há `create_file`/`0x2c` em rk218; verificar por que não há pipe svcctl (talvez o SCM `services.exe` real responde? o modelo de pipes/AS do vgc) e comparar com o fluxo saudável.

### Atualização 2026-12-29 (198) — rk222: primeiro RKTRACE V2 do run multi-thread (24,713,396 registros, 24.336 blocos, 0 defeitos estruturais) — mas gasto num spin de 0x5695237xxx com só 68 syscalls; validação completa `rktrace.py` >900 s (timeout); paridade WREQ rk218 × nativo mostra que a ServiceMain (00a8) nunca faz o RPC svcctl no Unicorn

`FATO`:
- **RKTRACE rk222** (`lwk-tools/out/vgc_unicorn_runs/rk222_out/rk222.rktrace`, 740 MB, RKTRACE V2 PRE_STATE x64, FULL_INTERVAL 1024): 24.713.396 registros (24.336 FULL, 24.689.060 DELTA), último bloco termina exatamente no fim do arquivo (fechado no TIMEOUT); varredura estrutural própria (molde do `iter_records_from_offset`: boundaries, FULL no início de cada bloco, contagem, sem trailing bytes) → `bad 0` em 20 s. `lwk-tools/rktrace.py` completo não terminou em 900 s (decode de 24,7M registros ≈ 1000/s) → sem `ok:true` do validador canônico.
- **Conteúdo do rk222**: `RESULT TIMEOUT {'timeout_seconds': 300} sys 68 thr_switches 6`, `SYSHIST [(230,62),(0,4),(14,1),(20,1)]`, `last RIP 0x56e7054fa`; amostra de blocos: 115/120 no range `0x5695237xxx` (vgc.exe VMProtect/lower) → o trace passou ~24,6M steps num loop de espera, não no fluxo multi-thread dos 1.656 syscalls do rk218. RKTRACE per-instruction ≈ 1000-700 steps/s (vs ~70 syscalls/s sem RKTRACE, rk218 1656 syscalls/23 s) → o RKTRACE do fluxo multi-thread completo precisa cortar o spin.
- **rk219/220/221** falharam por permissão no caminho do RKTRACE (`/tmp/opencode` é root; o runner roda como uid 1000 → usar dir 777) — corrigido em rk222.
- **rk224** (`WS_WAIT_R_SEL=0.002`): 1139 syscalls, 15 s, `thr_switches 106`, `exit_group(231)`, log `0/108/16/27/28/279/286:0xe00000ce` (sem `237` dessa vez). A latência do trace não vem só do select (0.002 não acelerou: 76 vs 72 syscalls/s) — vem do ping-pong `syscall_yield` → `wait_r` (select 0.05 no fd 8/18) → `clock_nanosleep`×32 por request.
- **Paridade WREQ rk218 (33 requests, só fd=20) × fluxo nativo (`native_svcdeb2/ws_stderr.log`)**: o vgc nativo (tid 0098) faz 14.684 requests (11.714 `write_process_memory` = self-scan, 482 `get_key_value`, 160 `create_file`, 152 `create_mapping`, 102 `open_key`, 48 `create_key`…); a ServiceMain 00a8 faz 86 `select`, 42 `read`, 36 `map_view`/`unmap_view`, 8 `list_processes`, 4 `get_token_sid`, e **`open_key SYSTEM\CurrentControlSet\Services\vgc` → `set_key_value LastExitCode {ce,00,00,00}` (L28898)**; `\pipe\svcctl` é aberto por 0098 em L28008 (`open_file_object filename=L"\\??\\pipe\\svcctl"`) antes da criação de 00a8 (L28307). Em rk218 **não há** `create_file`/`open_file_object` (0x2d/0x2e), nem `list_processes` (0x4f), nem `write_process_memory` (0x58) — a ServiceMain não chega ao RPC svcctl nem ao `list_processes`; o 286: 0xce é escrito e os threads fecham e saem (`init_thread`×2 → close fds → exit_group 231).
- **Numeração do protocolo**: a lista wine-11.23 (instalada: `wineserver --version` = Wine 11.23) difere dos `_REQ_*`/`_REQ_NAMES` do `vgc_trace.py` (0x15=get_apc_result e não close_handle; 0x1e=select; 0x31=get_handle_fd; 0x42=create_mapping; 0x43=open_mapping; 0x44=get_mapping_info; 0x45=get_image_map_address; 0x49=get_image_view_info; 0x4e=get_mapping_filename; 0x4f=list_processes; 0x59=create_key; 0x5d=enum_key; 0x7=init_thread; 0x8b=read; 0x8a=set_async_direct_result). No caminho com wineserver real (WS_FWD) os números não afetam as respostas (vão para o servidor real), mas os handlers modelados de `_srv_reply` (usados só sem forward/replay) estão trocados.
- Referência saudável (`vgc_2026-12-21_18-35-55_decrypted.txt`): `0 → 108 → 286: 0x0 → 58: 0 → 52 → 54 → 16: vgk → 286: 0x0 → 90 → 141/91/181`; `27: vgm.exe`/`28: 0` só em 22:20:49 (45 min depois). Nos nossos logs o `27/28` aparece já no início (antes do 286: 0xce) — a ordem do caminho de erro difere.
- §126 (2026-12-28) obteve `58: 0` via `NT_CREATEFILE(\??\vgk)=0`/`NT_IOCTL` (stub NT); nos runs atuais (rk183/rk218/rk224) pós-snapshot não há `NT_CREATEFILE`/`NT_IOCTL` no trace (o vgc não reabre o vgk depois do snapshot; o snapshot de 3 threads é tardio, pós-open real sem driver; o snapshot do int3 rk183 também não mostra o open).

`PRÓXIMO`: (a) atacar o spin de 0x5695237xxx (fast-path/limite de steps no loop para RKTRACE viável do fluxo rk218, ≤40M e rápido); (b) comparar o rk183 (snapshot int3 antigo, 3077 syscalls) na época do §126 para achar a regressão que tirou o caminho `58:0` (NT_CREATEFILE vgk/NT_IOCTL não aparece mais); (c) no fluxo nativo, o `0xce` é decidido após `list_processes`×4 na ServiceMain 00a8 — reproduzir a ServiceMain no Unicorn (RPC svcctl/pipe) e ver o que ela lê que a leva a 0xce.

### Atualização 2026-12-29 (199) — fast-path do loop de scan `0x56e7054f1` (`VGC_FAST_SCAN`, hook de bloco) → RKTRACE rk226: 3.436 syscalls / 348 switches em 240 s (era 68 syscalls no rk222); 20.890.537 registros, 0 defeitos; fluxo chegou mais longe no log (`252/21/27/237/28`, sem 16/286) mas ainda TIMEOUT e sem svcctl/list_processes

`FATO` (`lwk-tools` `5c21c3e`, parent `30dddf1`; `lwk-tools/out/vgc_unicorn_runs/rk226{,_out}`):
- **Loop identificado no rk222** (RKTRACE V2): `0x56e7054f1: cmp r14,0x100000; 0x56e7054f8: je exit; 0x56e7054fa: cmp [rdi+r14],rbx; 0x56e7054fe: jne 0x56e705510; 0x56e705510: add r14,0x10; 0x56e705514: jmp 0x56e7054f1` — scan de 1 MB (65536 × 16 B) por um padrão de 8 B (`rbx`), **sem writes**; 63 scans = 24,6M steps no rk222.
- **Fast-path** `_h_fastscan_block` (hook `UC_HOOK_BLOCK` no endereço do loop, `VGC_FAST_SCAN=1` default): confere os 4 trechos de bytes do loop, lê `[rdi+r14, rdi+0x100000)`, acha o primeiro match de `rbx` alinhado a 16 e grava `r14` (=match ou 0x100000) — o `cmp/je` do próprio loop decide a saída. Stats `fastscan` incrementa (não aparece no RESULT).
- **rk226** (4 threads, `WAITSNAP_TASKS=3`, `RKTRACE`, `RKSTEPS=40M`, `TIMEOUT=240`): `RESULT StopReason.TIMEOUT {'timeout_seconds': 240} sys 3436 elapsed 240.0 rktrace 683883559 thr_switches 348 memcpy_fast 1 memcpy_tail 16 invalid 0 aux 9965`, `SYSHIST [(230,2784),(0,260),(14,154),(257,136),(1,39),(20,28),(9,12),(8,5),(75,5),(10,4),(262,3),(47,2),(72,2),(3,2)]`, `last RIP 0x56b82ccc6`.
- **RKTRACE rk226** (`rk226_out/rk226.rktrace`, 684 MB): 32.079 blocos, 20.890.537 registros (32.079 FULL), varredura estrutural própria (boundaries/count/FULL-first) → `bad 0`; `rktrace.py` canônico não concluiu (decode ≈1000 rec/s → >5h para 20,9M). RKTRACE V2 `PRE_STATE x64`.
- **WREQ rk226 (63 vs 33 no rk218)**: `0x1d`×18, `0x15`×8, `0x8a`×4, `0x30`×4, `0x4e`×4, `0x43`×4, `0x45`×4, `0x49`×4, **`0x2d` create_file×3**, `0x8b`×2, `0x32`×2, `0x41`×2, `0x88`×1, `0x34` get_file_info×1, `0x1e`×1, `0x8c`×1 — ainda **sem** `0x2e` open_file_object, **sem** `0x4f` list_processes, **sem** `0x58` write_process_memory, sem `0x5e` set_key_value.
- Log do rk226 (`vgc_2026-12-29_23-33-54_decrypted.txt`, 7 registros): `0`, `108: vgc.exe`, `252: 1726 ; ; 655`, `21:` (vazio), `27: vgm.exe`, `237: 18 ; ; 665`, `28: 0` — **sem `16: vgk` nem `286`** (timed out antes de terminar; chegou mais longe no fluxo que o rk218).
- Bug de ajuste: o primeiro `_FASTSCAN_BYTES` concorrente (sem o gap 0x500-0x510) nunca casava (fastscan 0 no rk225, ainda spin 0x56e7054fa) → corrigido comparando os 4 trechos reais do código.

`PRÓXIMO`: (a) rodar rk227 com `TIMEOUT=420..480`/`RKSTEPS=40M` para obter o RKTRACE completo até `exit` (o rk226 já ia bem: 20,8M steps em 240 s ≈ 850 steps/s → 40M ≈ 470 s); (b) validar o RKTRACE com um validador mais rápido/paralelo ou aceitar a varredura estrutural; (c) seguir atrás do svcctl/list_processes (o rk226 com fastscan passou a fazer `create_file` 0x2d×3 e `select` — ver se o fluxo novo cruza o pipe svcctl com mais tempo).

### Atualização 2026-12-29 (200) — achado o bug do validador (`validate_rktrace` era O(blocos²)); **rk227.rktrace validado `ok:true`** (7.083.845 registros, 10.580 blocos, 4 tids, 40 s) e **rk226.rktrace validado `ok:true`** (20.890.537 registros, 32.079 blocos, 4 tids); topologia + griffin_fast do rk227 aplicados

`FATO` (submodule `53677b9`, parent `188be4c`; `lwk-tools/out/vgc_unicorn_runs/rk227{,_out}`, `rk226_out`, `lwk-tools/out/vgc_rk227_topology/`):
- **Bug no validador canônico** (`lwk-tools/rktrace.py::validate_rktrace`): para cada bloco chamava `iter_records_from_offset(path, offset, header)`, que **caminha até o EOF** → O(blocos²) (10.580 blocos × 7M registros = nunca terminava em 900–1200 s). Corrigido iterando só os `count` registros do bloco. Depois: `rk227.rktrace` → `ok:true` em **40 s**; `rk226.rktrace` → `ok:true` em **1m54s**. Testes `test_analysis_tools.py -k rktrace` 3 passed.
- **rk227** (RKTRACE completo, 4 threads, `WAITSNAP_TASKS=3`, `TIMEOUT=500`): `RESULT StopReason.DONE {'op':'exit','nr':231} sys 1101 elapsed 91.2 rktrace 232057763 thr_switches 106`, `rktrace.py`: `records 7083845, blocks 10580, full 10580, delta 7073265, distinct_rips 362944, tids 4, PRE_STATE, ok:true`. Log (`vgc_2026-12-29_23-40-00_decrypted.txt`): `0, 108, 16: vgk, 27: vgm.exe, 28: 0, 286: 0xe00000ce` — 3 `NT_WRITEFILE h=0x60` (78/102/98); o 286:0xce escrito no trace (16=78, 27=102, 28=98).
- **Topologia rk227** (`lwk-tools/collapse_jumps_callstack.py --allow-mixed-tids` → `lwk-tools/out/vgc_rk227_topology/`): 15.592 frames, 120 frames em `0x5702d…` (stub NT do vgc), frames vgc-exe no tail: `0x56E705492` (função do scan, 19 B, `js`), `0x56E74A6A7→0x56E740A70` (10 instr, prologue helper), `0x56E795EF5`/`0x56E77F7D9` (RETs). `griffin_fast` desses 4 blocos (`gf_blocks.txt`): `0x56E740A70` = prologue (salva rbx/rdi/rsi/r14/r15, `rbx=rcx`, lê `mem_r9_n_28_32`), `0x56E705492` = prologue do scan (6 instr), os outros 2 são RETs.
- **rk226 → rk227 diferença**: rk227 não fez `create_file 0x2d`×3/`0x8c`/`0x1e` que o rk226 fez (snapshot diferente: rk226 `snap_rip=7b8d5351b9aa` vs rk227 `7ccefbd1b9aa`; 3436 vs 1101 syscalls). Ambos terminam 231/0xce; nenhum chega a `0x2e` open_file_object (svcctl), `0x4f` list_processes, `0x58` write_process_memory.
- `rk227` frames vgc-exe no fim: 5.525 frames com target no vgc.exe; a última atividade vgc-exe é o scan (`0x56E705492`) e o helper `0x56E740A70`.

`PRÓXIMO`: (a) usar os RKTRACEs agora válidos (rk226/rk227) para provenance/topologia dirigida ao ponto onde `286: 0xe00000ce` é formatado/escrito (frames em `0x5702db6ea`/`0x564c80…`) — comparar com o caminho saudável `58:0` do §126 (onde `NT_CREATEFILE(\??\vgk)`/`NT_IOCTL` ocorria) para achar a condição do 0xce; (b) rodar rk228 (mesmo snapshot do rk226, mais tempo) se quiser ver se `create_file 0x2d`×3/`0x8c` leva ao `svcctl`.

### Atualização 2026-12-30 (201) — rk183_vgc.rktrace (snapshot int3 antigo, onde a decisão do 0xce acontece) validado `ok:true` (9.262.497 registros, 30.547 blocos, 1 tid, 57 s); no rk227 (4 threads, 22 WREQ) o `286: 0xe00000ce` é escrito antes do snapshot → a decisão só aparece no rk183; entre a 3ª escrita (16/27/28) e a 4ª (286) o rk183 roda ~0,9M steps (frames vgc `0x564820E…`/`0x56CB64…`)

`FATO`:
- **rk183_vgc.rktrace** (`lwk-tools/out/vgc_unicorn_runs/rk183_vgc.rktrace`, 285 MB): com o validador corrigido (`53677b9`) → `records 9262497, blocks 30547, full 30547, delta 9231950, distinct_rips 816502, tids 1, ok:true` em **57 s**.
- **Onde a decisão do 0xce é visível**: em rk227 (snapshot 4 threads, 22 WREQ) o trace só escreve `16/27/28` (3 `NT_WRITEFILE`, 78/102/98 B); o `286: 0xe00000ce` já está no log criado no snapshot (log `23-40-00` tem 0/108/16/27/28/286; o trace só acrescenta 16/27/28) — ou seja o 0xce é **decidido pre-snapshot** pelo vgc real (sem driver vgk). Em rk183 (snapshot int3 `0x564807775`, 1 tid, 3077 syscalls, log `19-31-35`: 0/108/16/27/28/286) as **4 escritas** (`pvpv` 40 B, `b6` 190 B, `9e` 158 B, `54` 84 B) saem todas no trace: a 3ª (16/27/28) ~6.0M steps, a 4ª (286) ~6.8–7.0M steps (entre `RKTIMING 6800000` e `7000000`).
- **Janela da decisão no rk183** (topologia `lwk-tools/out/vgc_rk183_topology/`): entre 6.0M e 7.0M steps (frames 67.181…74.062): loops de `0x56CB64158→0x564FAFB72`/`0x56528BA11` (início, ~6.0M) e depois a saída de `0x564820E4A→0x564820E20`/`0x5648212DF→0x5651230`/`0x564820E69` (opcodes 0x56482…, ~6.9M); após a 4ª escrita o trace segue até `MUNMAP`+`0x49 get_image_view_info`+fechamento (`init_thread`×2) → `exit_group(231)`.
- No rk183 o vgc **não** chama `NT_CREATEFILE(\??\vgk)` nem `NT_IOCTL` no trecho traçado (nenhuma linha `NT_CREATEFILE`/`NT_IOCTL` no trace); o caminho `58:0` do §126 (2026-12-28) não foi reproduzido em nenhum run desta sessão (rk183/rk218/rk224/rk226/rk227).
- `ESTADO`: objetivo não atingido; a decisão 0xce vs `58:0` está numa janela de ~0,9M steps no rk183 (VMProtect) que agora é identificável por seq na topologia.

`PRÓXIMO`: (a) cortar a janela 6.0M–7.0M do rk183 (`rktrace_slice.py --start 6000000 --end 7000000`) e lower bloco-a-bloco com griffin_fast / REA os frames vgc `0x56482…`/`0x56CB64…` dessa janela; (b) comparar com o estado do `E1368`/`0x58` do §126 (o `58: 0` vinha de `NT_CREATEFILE(\??\vgk)=0`; ver por que o vgc no rk183 nem tenta abrir `vgk` via stub).

### Atualização 2026-12-30 (202) — slice rk183 6,0M–7,0M (`vgc_rk183_6to7m.rktrace`, 1.000.001 registros) + griffin_fast da janela: blocos são VM-protect/aritmética obfuscada (sem condição legível); teste de snapshot mais cedo (`WAITSNAP_TASKS=1/2`) cai em ld.so/`pread64`(17) ou `PERMISSION_VIOLATION` em `0x564c9cbe0`; a pista real é o §122–§126: o `58:0` vinha do fluxo pós-`vgkbootstatus` → `NtCreateFile(\??\vgk)` (stub 0x55) → `NT_IOCTL`, que só ocorre no snapshot anterior ao int3 (waiter `vgkbootstatus`, Dec 28) — o snapshot int3/3-thread é tardio

`FATO`:
- **Slice 6.0M–7.0M** do rk183 (`lwk-tools/rktrace_slice.py --start 6000000 --end 7000000`): `lwk-tools/out/vgc_rk183_6to7m.rktrace` = 1.000.001 registros, 32 MB, 38 s.
- **Blocos vgc na janela** (topologia `vgc_rk183_topology`): 1.235 blocos distintos, 16.111 execuções; top: `0x564FAFB72`(702, `jmp`), `0x56528BA11`(700, `jmp`), `0x564C80930`(697, `jmp`→`0x564C80935`), `0x564C60B10`(693, `jmp`→`0x564C80930`), `0x564C51230`(690, `jmp`→`0x564C28794`→`0x564C60B10`), `0x564C28794`(690), `0x5648212A0/E4` / `0x564820E20/4F/61/6E` (~400 cada), `0x56CB64208`(270, 1669 B), `0x56CB63ED9`(269, 639 B), `0x565715DA0`(269, `jmp`→`0x56CB63ED9`), `0x565718285`(36, `jmp`→`0x56A96D2F9`), `0x56A96D2F9`(36, 515 B).
- **griffin_fast desses 16 blocos** (`lwk-tools/out/vgc_rk227_topology/gf_rk183_6to7m.txt`): são VMProtect/aritmética obfuscada — `0x56CB64208` = 376 instr com multiplicações de 64 bits (`-(0x1A815444DCFBD06 * rdx)`, ternários `(rbx & 1) == 0`), `0x56CB63ED9` = 138 instr bit-ops, `0x56A96D2F9` = 104 instr (rotates/shift), `0x564820E20`/`E4F` têm `gaps`; nenhuma condição legível (o mesmo bloqueio do §30/§116/§194).
- **Pista para o caminho saudável** (§122–§126, 2026-12-28): o `58: 0 / 52 / 54 / 16: vgk / 286: 0 / 90` foi obtido com `NT_CREATEFILE name='\??\vgk' status=0x0` + `NT_IOCTL` (0x22c028/0x22c00c/0x22c034/0x22c000) — ocorre **após** o RMW do `vgkbootstatus.dat` no início do fluxo do vgc (snapshot do waiter no `vgkbootstatus`, antes do int3). Nos runs atuais (snapshot int3/3-thread) o trecho traçado é **posterior**: o `NT_CREATEFILE(\??\vgk)`/`NT_IOCTL` não aparecem (rk183/rk218/rk224/rk226/rk227) e o `286: 0xe00000ce` já está decidido (no rk227 escrito pre-snapshot; no rk183 decidido entre 6,0M e 7,0M steps do trace).
- **Testes de snapshot mais cedo**: `WAITSNAP_TASKS=1` → snapshot durante ld.so (`rip libc 0x…0fa257`, syscall 17 `pread64` não tratado → UNSUPPORTED, 2 syscalls); `WAITSNAP_TASKS=2` → rip `0x56e76ec3b` (vgc.exe) + `clock_nanosleep`; trace morre em `PERMISSION_VIOLATION {'address': '0x564c9cbe0', 'size': 8, 'rip': 0x56e770827}` (sys 6, 5 s) — região não-capturada/`---p` na imagem do vgc (o snapshot com 2 threads é em meio ao init do vgc e o modelo não cobre esse acesso).

`PRÓXIMO`: perseguir o snapshot do waiter em `vgkbootstatus` (como em §122–§126): o waiter `ws_wait_vgc.c` não dispara nos runs atuais (§195) — investigar por que (o vgc escreve `vgkbootstatus` via `NtWriteFile`/stub NT, não libc); alternativa: snaphot por HWBP/`kill -STOP` no primeiro `NtWriteFile` do stub com nome `vgkbootstatus` (ou `WAITSNAP_TASKS=2` + tratar `PERMISSION_VIOLATION` em `0x564c9cbe0`), para o trace voltar a incluir o `NtCreateFile(\??\vgk)`/`NT_IOCTL` e o ramo `58:0`.

### Atualização 2026-12-30 (203) — rk230 (snapshot int3, 2 threads, `WAITSNAP_MODE=boot`, `SNAP_RETRIES=0`, scheduler atual): 28.556 syscalls / 1.594 thr_switches (spinner `0xa5873` ×25.504 `clock_nanosleep`) — mesmo desfecho: 4 escritas de log (pvpv/190/158/84), `0x49`, `MUNMAP`, `0x7`×2 → `exit(231)`; sem `NT_CREATEFILE`/`NT_IOCTL`; o waiter do `vgkbootstatus` segue não disparando (snapshots rk230/rk231 sempre `rip=564807775` int3, threads=2)

`FATO`:
- **rk230** (`WAITSNAP_MODE=boot`, `SNAP_RETRIES=0`, sem `WAITSNAP_TASKS`): snapshot `SNAPDUMP done pid=677976 maps=632 threads=2 rip=564807775 strict=1` (int3), `RESULT StopReason.DONE {'op':'exit','nr':231} sys 28556 elapsed 52.7 thr_switches 1594`; `SYSHIST [(230,25504),(14,1445),(0,796),(20,349),(1,219),(9,57),(257,52),(262,30),(10,28),(191,14),…]`. O spinner `0xa5873` (waiter) fez 25.504 `clock_nanosleep`; o fluxo principal (fd=5) é o mesmo do rk183 (WREQ `0x5e`×205, `0x15`×112, `0x59`×111, `0x5c`×52, `0xcd`×13, `0x114`×12, `0x43`×9, `0x2c`×9, `0x41`×8, `0x30`×7, …).
- Writes de log: 4 (`pvpv` 40, `b6` 190, `9e` 158, `54` 84) → depois `0x49 get_image_view_info`, `MUNMAP`, `0x15`, `0x7`×2, `exit(231)`. **Sem** `NT_CREATEFILE(\??\vgk)`/`NT_IOCTL`, sem `58/52/54`.
- **Waiter**: rk230 e rk231 (`WAITSNAP_MODE=boot`, `SNAP_RETRIES=0`) pararam os dois no int3 (`rip=564807775`, `threads=2`) — o waiter `ws_wait_vgc.so` (interposers libc `write/writev/send/sendmsg` em `vgkbootstatus`) não disparou nos runs atuais; o `raise(SIGSTOP)` via `tgkill(234)` observado em §118/§122 (boot-041105, 4 threads, snapshot no waiter) não ocorre hoje (o vgc não escreve `vgkbootstatus` via libc neste prefixo/estado — o arquivo `vgc_1970-01-01_00-00-00.log` fica com 0 B).
- **rk228/229** (snapshots mais cedo): `WAITSNAP_TASKS=1` → ld.so (`pread64` 17 não tratado, 2 syscalls); `WAITSNAP_TASKS=2` → `rip=0x56e76ec3b` + `clock_nanosleep`, trace morre em `PERMISSION_VIOLATION 0x564c9cbe0 size 8 rip=0x56e770827` (sys 6, 5 s).

`PRÓXIMO` (o caminho do §126): o waiter não dispara → parar o vgc **no primeiro `NtWriteFile`/`create_file` com `vgkbootstatus`** por outro meio (HWBP no stub NT `0x5702db6ea`/`0x5702db6fa` com filtro do nome, ou hook de `write` via `ptrace`/`seccomp`), para o snapshot ficar antes do int3 e o trace incluir `NtCreateFile(\??\vgk)`/`NT_IOCTL` → `58:0`. Alternativa: tratar `PERMISSION_VIOLATION` em `0x564c9cbe0` no `WAITSNAP_TASKS=2` (mapear a página `---p` como modelo) e rodar dali.

### Atualização 2026-12-30 (204) — rk232 (`WAITSNAP_TASKS=2`): o snapshot pega a página de `.rdata` do vgc **capturada e `r--p`** (`0x564c9c000..0x564dbb000`, `saved=True`, contém `0x564c9cbe0` do `PERMISSION_VIOLATION` do rk229) — o fault do rk229 é de estado (a página era `---p`/mprotect no instante do snapshot), não de conteúdo; o trace do rk232 não terminou em 40 s (parou logo após `SNAP_THREADS`, sem syscalls) → o caminho `WAITSNAP_TASKS=2` trava no emulador antes de qualquer syscall

`FATO`:
- rk232 (`WAITSNAP_MODE=boot WAITSNAP_TASKS=2 TIMEOUT=40`): `tasks_stop pid=694855 tasks=2 state=Tsl`, `snap_rip=56e76f53f` (vgc.exe), threads `{694946: 0x763e4a8ec8df (clock_nanosleep), 694855: 0x56e76f53f}`; mapa contendo `0x564c9cbe0`: `0x564c9c000..0x564dbb000 perms r--p saved=True` (`.rdata` do vgc.exe, RVA 0x59cbe0, 32 bytes legíveis na imagem `7dcde0bb…`). Logo o `PERMISSION_VIOLATION` do rk229 (`0x564c9cbe0`) não é página não-capturada: no snapshot rk229 a permissão era diferente (proteção transitória) — estado dependente do instante do stop.
- Trace do rk232: para após `SNAP_THREADS blocked=['0xa9aa2']`, sem `RESULT` em ~3 min (nem 40 s de TIMEOUT) — emulador preso (loops nos hooks) antes de qualquer syscall/hook de syscall; abortado.
- Conclusão do caminho “snapshot mais cedo”: `WAITSNAP_TASKS=1` (ld.so, `pread64` não tratado), `WAITSNAP_TASKS=2` (trava/`PERMISSION_VIOLATION` transitória) não são utilizáveis como estão; o waiter `vgkbootstatus` não dispara (rk230/rk231 int3) e o stub NT só aparece depois do int3 (log writes via `NT_WRITEFILE_PIPE` h=0x84).

`ESTADO`: objetivo não atingido; a pista §126 (`NT_CREATEFILE(\??\vgk)`/`NT_IOCTL` → `58:0`) continua exigindo um snapshot antes do int3 que o runner atual não produz.

### Atualização 2026-12-30 (205) — `WAITSNAP_TASKS=2` (rk232/rk233, rip `0x56e76f53f`/`0x56e76ec3b`): o trace congela dentro de um hook C do Unicorn após `SNAP_THREADS` (nem `faulthandler`/`PY_DUMP_AFTER=12` ou `TIMEOUT=30` imprimem — o processo fica em `uc.emu_start` sem retornar ao Python); `vgkbootstatus` não aparece no fluxo de serviço atual (`native_svcdeb2/ws_stderr.log` 0 hits; o waiter só disparava no fluxo boot/§118) → o caminho "snapshot antes do int3" está bloqueado nos três mecanismos testados (waiter libc, TASKS=1/2)

`FATO`:
- rk232 (rip `0x56e76f53f`) e rk233 (rip `0x56e76ec3b`, `PY_DUMP_AFTER=12`, `TIMEOUT=30`): ambos param após `SNAP_THREADS blocked=[…]` sem `RESULT`, sem dump do faulthandler, sem `TIMEOUT` — presos dentro do hook C do Unicorn (`uc.emu_start` não retorna ao loop Python); abortados após ~3 min.
- `vgkbootstatus`: 0 ocorrências em `native_svcdeb2/ws_stderr.log` e em `v119_vgc_clientonly_dbg2.log` — o serviço `vgc` atual não toca `vgkbootstatus`; o waiter `ws_wait_vgc.so` (que fazia o SIGSTOP em §118/§122) não tem gatilho no fluxo `sc start` (por isso rk230/rk231 param no int3).
- `WAITSNAP_TASKS=1` (rk228) = ld.so (`pread64`); `WAITSNAP_TASKS=2` = hot-loop no init do vgc que congela o emulador.
- `ESTADO`: objetivo não atingido; sem um snapshot anterior ao int3 viável, o ramo `58:0` (§126, que dependia do `vgkbootstatus` → `NtCreateFile(\??\vgk)`/`NT_IOCTL`) não é reproduzível com o runner atual.

`PRÓXIMO`: (a) diagnosticar o congelamento do TASKS=2: o RIP `0x56e76ec3b`/`0x56e76f53f` no vgc é um loop onde algum hook (fastscan/memcpy/intr) não retorna — rodar com `VGC_FAST_SCAN=0`/`NT_MEMCPY_HOOK=0` p/ isolar; (b) alternativa: capturar o snapshot por HWBP no stub NT (0x5702db6ea) quando o handle fôr o log (0x84) e antes do int3 não é possível — a ordem do fluxo é int3 primeiro; (c) para o 0xce a única janela é o rk183 6–7M (VMProtect).

### Atualização 2026-12-30 (206) — `WAITSNAP_TASKS=2`: com `VGC_FAST_SCAN=0 NT_MEMCPY_HOOK=0` (rk234) o trace NÃO congela: morre rápido (7,9 s, 6 syscalls) em `PERMISSION_VIOLATION` de leitura em `0x564c9cbe0` (rip `0x56e770827`, `.riot1`); página rk234 = `0x564c9c000..0x564dbb000 r--p saved=True perms=1 content=True` (bytes `7dcde0bb…`), `snap.read(0x564c9cbe0,8)` funciona — ou seja o fault é no mapeamento Unicorn do run, não no conteúdo; rk235 (3ª tentativa TASKS=2, mesmos flags) congelou de novo em hook C (sem PROT_DIAG)

`FATO`:
- rk234 (`WAITSNAP_MODE=boot WAITSNAP_TASKS=2 VGC_FAST_SCAN=0 NT_MEMCPY_HOOK=0`, `TIMEOUT=25`): `SNAP_THREADS blocked=['0xadbd1']`, `RESULT StopReason.PERMISSION_VIOLATION {'access': 22, 'address': '0x564c9cbe0', 'size': 8, 'rip': 0x56e770827}` `sys 6 elapsed 7.9`, `SYSHIST [(14,4),(10,2)]` — o congelamento do rk232/rk233 **não** é do fastscan nem do memcpy hook (com eles desligados não trava; o outro modo de falha é o fault).
- O rip `0x56e76ec3b`/`0x56e76f53f` (snap do TASKS=2) está em `.riot1` (vgc.exe RVA 0xa06ec3b / 0xa06f53f: `jmp 0x56e76ecda` / `jmp 0x56e76f59e`, com `call 0x56e74b1b0` etc. — código VMProtect).
- Página do fault no snapshot rk234: `0x564c9c000..0x564dbb000 r--p saved=True`, `region.permissions=1`, `content_available=True`, `snap.read(0x564c9cbe0, 8) = 7dcde0bba79b2696`; `region_state = PRESENT`. ⇒ o conteúdo existe e é legível no snapshot; o `PERMISSION_VIOLATION` (READ_PROT) ocorre porque a página no espaço Unicorn do run não estava legível (permissão efetiva no mapeamento do run — `PROT_DIAG` adicionado (`a50504a`) para capturar `mapped/partial/perms`, mas a tentativa rk235 congelou antes).
- rk235 (TASKS=2, mesmos flags + `VGC_PROT_DIAG=1`): congelou como rk232/rk233 (sem `RESULT`, abortado em ~2 min).

`ESTADO`: objetivo não atingido; o caminho TASKS=2 fica entre dois modos (fault 0x564c9cbe0 / congelamento em hook C) — nenhum produz trace utilizável; o ramo `58:0` (§126) segue inacessível. Pista: `PROT_DIAG` + o fato de `snap.read` funcionar dizem que o fault é artefato do mapeamento Unicorn (não do snapshot).

`PRÓXIMO`: repetir TASKS=2 até capturar `PROT_DIAG` (o mode congelado não imprime); se `mapped=True` com perms errada → bug no `_map_page_for`/`_map_pages_bulk` (ex.: slice de `0x564701000 rw-p` estende-se até `0x564c9c000` e o `mem_map` da página `0x564c9c000` com perms=1 falha ou fica sem leitura); corrigir o mapeamento e rodar o trace dali.

### Atualização 2026-12-30 (207) — causa do `PERMISSION_VIOLATION` do `WAITSNAP_TASKS=2` identificada: `SYSHIST [(14,4),(10,2)]` = o vgc faz **2× `mprotect` (nr 10)** antes do read em `0x564c9cbe0` → a página `0x564c9c000` (r--p no snapshot, `mapped=True perms=1`) é convertida em `PROT_NONE` pelo `mprotect` do guest (guard-page/SEH test do init); o modelo não tem SEH p/ AV → para em `READ_PROT` (`PROT_DIAG access=22 … mapped=True perms=1 partial=False`)

`FATO` (rk236, `WAITSNAP_TASKS=2`, `VGC_PROT_DIAG=1`; rk234/235):
- `PROT_DIAG access=22 addr=0x564c9cbe0 size=8 page=0x564c9c000 mapped=True region=('0x564c9c000','0x564dbb000') perms=1 partial=False` → `RESULT StopReason.PERMISSION_VIOLATION … sys 6 elapsed 0.7`.
- Em um `VgcTrace` recém-criado do mesmo snapshot (rk236), `_map_page_for(0x564c9c000)` → `uc` region `0x564c9c000..0x564dbafff prot=1`, `uc.mem_read(0x564c9cbe0,8) = 7dcde0bba79b2696` — a página é normalmente legível; logo a proteção efetiva foi alterada **durante** o run: `SYSHIST [(14,4),(10,2)]` inclui **nr 10 `mprotect` ×2** (o handler `_linux_mprotect` faz `p = READ if a3 & 1 else 0 …` → `a3=0` → `PROT_NONE`). O vgc (init, rip `.riot1` `0x56e770827`) testa uma guard-page (SEH); no Unicorn não há entrega de AV/SEH → `PERMISSION_VIOLATION`.
- O "congelamento" (rk232/rk233) é o outro modo do mesmo ponto: quando o fluxo não passa pelo mprotect (ou fica num hook C), `uc.emu_start` não retorna ao loop Python (sem faulthandler/TIMEOUT).
- ⇒ O snapshot `WAITSNAP_TASKS=2` (vgc em `.riot1` durante o init) cai **em meio a uma checagem com guard-page/SEH** — não é um ponto de retomada viável para o Unicorn sem emular AV/SEH.
- `ESTADO`: objetivo não atingido; o caminho "snapshot antes do int3" continua bloqueado (waiter sem gatilho no fluxo `sc start`; TASKS=1 em ld.so; TASKS=2 em guard-page/SEH ou hook-hang); `58:0` (§126) inacessível.

`PRÓXIMO`: (a) se quiser insistir no TASKS=2: tratar o AV de guard-page no `_h_mem` (simular o SEH dispatch do vgc? muito complexo) ou ignorar o `mprotect(PROT_NONE)` do guest (forçar páginas legíveis — mas muda semântica); (b) alternativa realista: encontrar no rk183 o ponto em que o vgc decide `0xce` (janela 6–7M, VMProtect) só com REA/Ghidra ou devirtualização.

### Atualização 2026-12-30 (208) — `VGC_MPROT_NOOP=1` (ignorar `mprotect` do guest) no `WAITSNAP_TASKS=2`: tira o `PERMISSION_VIOLATION` de `0x564c9cbe0`, mas o trace volta a **congelar** no hook C (sem syscalls, sem `PROT_DIAG`/`RESULT`) — o ponto `.riot1` do init do vgc (`0x56e76ec3b`/`0x56e76f53f`) não retorna ao loop Python; REA/Ghidra: engine Ghidra 12.1.4 disponível (`rea doctor`: ghidra ok, hopper/ida ausentes), sem projeto prévio do vgc.exe (200 MB, VMProtect) → análise REA do vgc.exe exigiria import headless pesado

`FATO`:
- REA: `rea doctor` → `ghidra ok: /root/tools/ghidra_12.1.4_PUBLIC` (12.1.4), `ghidra-headless` ok, `ghidra-java` 21; `hopper: missing`, `ida: not configured`; `rea capabilities` providers: ghidra/hopper/ida/native-macos/rea-artifact-graph/rea-dotnet-static; nenhum projeto `.gpr`/snapshot REA prévio de `vgc.exe` encontrado → `rea function vgc.exe <addr>` exigiria análise headless nova (200 MB VMProtect → custo alto, não feito nesta rodada).
- rk237 (`WAITSNAP_TASKS=2 VGC_MPROT_NOOP=1 VGC_PROT_DIAG=1`): `SNAP_THREADS blocked=['0xb3181']` e depois nada (sem `PROT_DIAG`, sem `RESULT`, sem `NT_*`), `trace_fwd` preso em `uc.emu_start` (>2 min; abortado) — com o mprotect neutralizado, o fluxo não para no fault e entra no modo congelamento (rk232/rk233).
- `ESTADO`: objetivo não atingido; o ponto de retomada `WAITSNAP_TASKS=2` (vgc no `.riot1` do init) tem dois modos — `PERMISSION_VIOLATION` (guard-page após `mprotect(PROT_NONE)` do guest) ou congelamento no hook C; neutralizar o mprotect não resolve (o loop C continua).

### Atualização 2026-12-30 (209) — REA/Ghidra headless do `vgc.exe`: `rea analyze`/`rea inspect` sem retorno em 100 s (deixam daemons java de 0,8–0,9 GB órfãos — mortos); `analyzeHeadless` importou 200 MB VMProtect e ficou 6+ min em análise CPU-bound (1,4 GB RSS, log parado em `Decompiling 564a7ce40 … pcode error`), cap 4G/4G/3G aplicado — abortado e projeto removido

`FATO`:
- `rea analyze vgc.exe` e `rea inspect vgc.exe`: sem saída em 60–100 s (import do PE de 200 MB com seções VMProtect; 3 processos `java` órfãos de ~0,85 GB cada deixados → `kill` deles liberou 2,5 GB).
- `analyzeHeadless lwk-tools/out/rea_vgc_proj vgcproj -import vgc.exe -overwrite -analysisTimeoutPerFile 1800` em scope `MemoryMax=4G MemorySwapMax=4G MemoryHigh=3G`: TLS/export parseados (`TLS callbacks at 56e6a1368`, `Invalid or missing function at 56e6a13a3`), log parado em 64 `Decompiling … pcode error … Unable to resolve constructor` (funções obfuscadas em `0x564a…`), CPU 7min+, RSS 1,4 GB, `memory.current` 1,6–1,8 GB → **não conclui em tempo razoável**; abortado, `rea_vgc_proj/` removido.
- `ESTADO`: objetivo não atingido; a via REA do vgc.exe está bloqueada pelo custo de análise (PE VMProtect de 200 MB) — sozinha exigiria horas de import; o ponto de retomada `WAITSNAP_TASKS=2` alterna entre guard-page/SEH e congelamento em hook C (rk232–rk237); o waiter `vgkbootstatus` não dispara no fluxo `sc start`.

### Atualização 2026-12-30 (210) — **achado importante**: o código executado na janela 6–7M do rk183 NÃO é o do arquivo — o vgc descriptografa o código em memória (self-modifying); os opcodes do RKTRACE (PRE_STATE) são x86 limpo: `0x564820E20` = `push rbx/rbp/rsi; sub rsp,0x20; cmp byte [r8+0x19],0; …`, `0x564820E40` = `mov r8,[rbx+0x10]; mov rdx,rbp; mov rcx,rsi; call 0x564820E20`, `0x564820E61` = `mov edx,0x48; mov rcx,rdi; call 0x564c51230` (jmp-chain → `0x564c80930: test rcx,rcx; je …`), `0x56CB64208` = prologue (spills) — logo é possível analisar a decisão a partir dos opcodes do RKTRACE, não do PE

`FATO`:
- `capstone` do arquivo `vgc.exe` nos endereços da janela (6–7M) dá lixo (`out 0x99,al`, `insd`, `fmul`) — o arquivo está cifrado/empacotado nessas seções.
- Os mesmos endereços no `vgc_rk183_6to7m.rktrace` (opcode bytes dos registros PRE_STATE) são instruções x86 normais: `0x564820E20 push rbx/push rbp/push rsi/sub rsp,0x20/cmp byte [r8+0x19],0/mov rbx,r8`; `0x564820E38 mov [rsp+0x58],rdi`, `0x564820E40 mov r8,[rbx+0x10]/mov rdx,rbp/mov rcx,rsi/call 0x564820E20`; `0x564820E61 mov edx,0x48/mov rcx,rdi/call 0x564c51230` → `0x564c51230 jmp 0x564c28794 → jmp 0x564c60b10 → jmp 0x564c80930: test rcx,rcx/je 0x564c8096b/push rbx…`; `0x564820E79 add rsp,0x20/pop rsi/pop rbp/pop rbx/ret`; `0x56CB64208 mov [rsp+0xc8],r10/…[rsp+0xd0],rdi/[rsp+0xd8],r9/[rsp+0x30],rax/[rsp+0x58],rcx/[rsp+0x18],rbx` (prologue de spills).
- Consequência: REA/Ghidra estático no `vgc.exe` **não** enxerga esse código (a análise tem que ser feita sobre os opcodes do RKTRACE, ou sobre memória do snapshot); `0x564c80930` (test rcx,rcx) é uma checagem de ponteiro nulo chamada com `(rdi, 0x48)`.
- Script auxiliar de disasm linear sobre `ops[rip]` do slice rodou lentamente (decodifica 1M registros) — foi abortado; a leitura por bloco (1º rec de cada bloco) é rápida e já mostrou o código.

`PRÓXIMO`: estender o disasm a partir do RKTRACE (opcodes por endereço, sem decode linear de 1M regs → indexar 1º registro de cada bloco + seguir o fluxo) para reconstruir as funções `0x564820E20`/`0x56CB64208` e achar o branch que decide `286: 0xe00000ce` vs `58:0` (valor em `[r8+0x19]`/`[rbx+0x10]`); comparação com `0x564c80930 test rcx,rcx` (null-check).

### Atualização 2026-12-30 (211) — reconstrução do código da janela 6–7M a partir dos opcodes do RKTRACE (parse rápido dos blocos: 200.325 endereços distintos): `0x564820E20` = destrutor/liberação de árvore (loop `cmp byte [r8+0x19],0`, recursa `[rbx+0x10]`, chama `0x5648212A0(rcx=rbx+0x28)` e `0x564c51230(rcx,edx=0x48)`→`0x564c80930: test rcx,rcx/je; mov rcx,[rip+0x14df2a]; call [rip+0x1bb2c]` = wrapper null-check → API importada); `0x56CB64158..64191` = loop de hash/tabela com save/restore de FLAGS (`0x564FAFB72 push rbx; popfq; ret` / `0x56528BA11 pushfq; pop rbx; ret`) e `mov byte [r14+0x150],al`; `0x56E740A70` = prologue com `test byte [r9+rcx+0x98],1` (checagem de tipo/flag, exceção-ish); `0x56CB64208` = aritmética obfuscada (shifts/not/and/or)

`FATO`:
- Índice rápido do slice (`rktrace.py block_index` + parse cru de `<BBH>` + rip/opcode por registro, sem decode completo): 977 blocos → **200.325 endereços distintos** com opcode em ~5 s (o decode completo via `iter_records_from_offset` era o que deixava o scan lento).
- Funções reconstruídas (`vgc_rk183_6to7m.rktrace`, opcodes PRE_STATE = código em memória descriptografado):
  - `0x564820E20` (destrutor/tree-free): `push rbx/rbp/rsi; sub rsp,0x20; cmp byte [r8+0x19],0; jne 0xE79; …; mov r8,[rbx+0x10]; call 0x564820E20; mov rcx,rbx+0x28; call 0x5648212A0; mov edx,0x48; mov rcx,rdi; call 0x564c51230; cmp byte [rbx+0x19],0; je …; add rsp,0x20; pop/ret` — chamado de `0x564C90780` (frame 70542) em 6,825M–6,87M, logo após a 4ª escrita de log (6,80M, frame 70486).
  - `0x564C51230`→ chain `0x564C28794`→`0x564C60B10`→`0x564C80930` (`test rcx,rcx; je 0x564C8096B; push rbx; sub rsp,0x20; mov r8,rcx; xor edx,edx; mov rcx,[rip+0x14df2a]; call [rip+0x1bb2c]; test eax,eax; jne …`) — wrapper de null-check para uma API importada (IAT); 8 chamadas no 6,38–6,80M.
  - `0x56CB64158/64161/64191` (76× repetido): loop de hash/tabela (`mov [r14+0x150],al`, `add r10b,[rax]`, swaps em `[r14+0x50]`) com save/restore de FLAGS em thunks (`push rbx; popfq; ret` = `0x564FAFB72`; `pushfq; pop rbx; ret` = `0x56528BA11`).
  - `0x56E740A70` (chamado de `0x56E74A6A7`, 10×): prologue que testa `byte [r9+rcx+0x98] & 1` e salva regs; `0x56CB64208`: aritmética obfuscada (shift/not/and/or).
- Frames-chave no 6,38–6,80M: `0x564c80946→0x5702DCE90` (8×), `0x564c6944c→0x564c67f54` (6×), `0x56539cbee→0x56557a5a5` (6×), `0x564c80fae→0x5702DCCD0` (5×).
- `ESTADO`: objetivo não atingido; a decisão do `0xce` não está no destrutor (pós-escrita) — deve estar entre a 3ª escrita (16/27/28, 6,38M) e a 4ª (6,80M) nesse loop de hash/wrappers.

`PRÓXIMO`: disassem os loops `0x56CB64158..` / `0x56E740A70` e os frames `0x564c6944c`/`0x56539cbee` do 6,38–6,80M a partir dos opcodes do RKTRACE (indexação rápida já feita) para achar o branch/valor que decide o `286: 0xe00000ce`.

### Atualização 2026-12-30 (212) — disasm dos frames 6,38–6,80M (índice rápido de opcodes salvo em `/tmp/opencode/ops_6to7m.pkl`, 200.325 endereços): `0x564c67f54` = switch de 16 bits (limites `0x5a`/`0x6e`: parser/validador de string/caractere); `0x564c6944c` = `call 0x564c67f54; test al,al; je …; cmp word [rdi],0` (loop de string); `0x564c80fae` = wrapper `call [rip+0x1b48c]; test rax,rax; je`; `0x56539cbee` = thunk `call 0x56557a5a5` (`lea rax,[rip+…]; lea rax,[rax-0x15188d87]; jmp rax`) + `jmp rax`; `0x56CB64158` = loop de hash/tabela (S-box sobre `[r14+0x50]`, `mov [r14+0x150],al`, swap). Valor `0xe00000ce` **não** aparece como imediato nos opcodes da janela nem em registradores de FULL records (amostragem 1/1024) — deve ser composto (ex.: `0xe0000000 | 0xce`, `0xce`=206 enum do vgc); no fluxo `sc start` atual `vgkbootstatus` não é tocado (0 hits em `native_svcdeb2/ws_stderr.log` e nos traces), logo o snapshot "pré-int3 em vgkbootstatus" do §126 pertence a outro fluxo (boot do driver), inacessível por `sc start`

`FATO`:
- Índice de opcodes do slice salvo em `/tmp/opencode/ops_6to7m.pkl` (200.325 endereços) — reutilizável (disasm rápido sem decode).
- Semântica dos frames do 6,38–6,80M: `0x564c67f54` = switch 16-bit (<=0x5a, <=0x6e, -0x61… — parser/validador de caractere/string), chamado de `0x564c6944c` (que varre `word [rdi]` até 0); `0x564c80fae` = wrapper de import (`call [rip+0x1b48c]`); `0x56539cbee` = dispatch VMProtect (`call thunk 0x56557a5a5` → `jmp rax`); `0x56CB64158` = loop de hash/S-box (`swap [r14+0x50]`, `al`/`r10b`).
- `0xe00000ce`: nenhum hit de imediato nos opcodes da janela; nenhum registrador Relativo em FULL records = `0xe00000ce` (amostra 1/1024) → valor composto em runtime (`0xe0000000|0xce`), provavelmente enum interno do vgc (0xce=206).
- `vgkbootstatus`: 0 ocorrências no `native_svcdeb2/ws_stderr.log` e nos traces atuais → o fluxo `sc start` não passa por `vgkbootstatus`; o snapshot pré-int3 do §126 era de outro fluxo (boot do driver), não reproduzível no `sc start`.

`ESTADO`: objetivo não atingido; sem o snapshot pré-int3 do fluxo §126 (que não existe no `sc start`) e com a decisão do 0xce encoberta por wrappers/VMProtect, o caminho viável restante é reconstruir o valor 0xce a partir de onde é composto (ex.: achar quem escreve 0xce=206 no struct de log no 6,3–6,8M).

### Atualização 2026-12-30 (213) — rk183 log auditado: as 4 escritas do trace (header 40 + records 182/150/76 = `0: 0; 108; 16: vgk`) casam com o `vgc_2026-12-29_19-31-35.log` (6 records, todos com timestamp real 18:31:35) — os records `27/28/286: 0xe00000ce` do rk183 são do vgc real (pré-snapshot), não do trace; o `vgc_1970-01-01_00-00-00.log` (clock emulado do trace) foi truncado a 0 B por runs posteriores. Em rk218 o log decifrado tem records com `01/01/70 00:00:00` (do trace): `237: 18 ; ; 665`, `28: 0`, `279: 1726 ; ; 82`, **`286: 0xe00000ce`** — ou seja o trace rk218 escreveu o 286 com 0xce (o vgc emulado decide o 0xce). `0xe00000ce` não é imediato nem registrador observável na janela 6–7M do rk183 → composição em runtime; bloqueio mantém-se

`FATO`:
- Record format (`vgc_log_decrypt.py`): 8-byte LE length + UTF-16LE RC4 (key = salt XOR XOR_MASK); header `pvpv` 40 B. rk183 writes (via stub `NT_WRITEFILE_PIPE h=0x84`): 40 (header), 190 (len 182 = record `0`), 158 (len 150 = `108`), 84 (len 76 = `16: vgk`) — 472 B; o arquivo 19-31-35 tem 736 B (6 records: 182/150/74/82/70/90).
- Os records restantes do 19-31-35 (`16/27/28`, `279`, `286: 0xe00000ce`) têm timestamp real 18:31:35 (vgc nativo pré-snapshot); o log do clock emulado (1970) ficou 0 B. Em rk218 o log tem records 1970 (do trace) incluindo `286: 0xe00000ce` → o vgc emulado decide o 0xce.
- `0xe00000ce`: sem imediato nos opcodes da janela (índice 200.325 endereços), sem registrador em FULL records (1/1024) → composto em runtime (provavelmente `0xe0000000 | 0xce`, enum 206).

`ESTADO`: objetivo não atingido; a sequência saudável `58/52/54/16/90/141/91/181/67/HB` não foi reproduzida em nenhum run; causa do 0xce não identificada (decisão em código VMProtect descriptografado em memória, wrappers de import, valor composto).

### Atualização 2026-12-30 (214) — rk218: a 4ª escrita (`NT_WRITEFILE h=0x60 len=98`, trace.log L2678, `NT_WRITEFILE_ARGS … 0xca3def0 0x8324e0 0x62`) é o record `286: 0xe00000ce` (98 = 8 + 90 B, plain 44 chars UTF-16) — o trace rk218 escreveu o 286 (timestamp 1970); rk183 escreveu só 0/108/16 (4 escritas 40/190/158/84) e seu `286` veio do vgc real; ou seja: **só o rk218 tem o 286 do trace, e não há RKTRACE do rk218** (rk226 com RKTRACE não chegou ao 286 em 240 s: log `0/108/252/21/27/237/28`). Rastrear a origem do valor `0xce` exige RKTRACE longo do fluxo rk218 (≈8–15M steps ≈ 3–5 h a ~850–1000 steps/s) ou o import Ghidra do vgc.exe

`FATO`:
- rk218 trace.log L2676–2679: `THR_SYS nr=8 a1=0x248 a2=0x250 rip=0x5702db6fa` → `NT_WRITEFILE_ARGS rsp=0xca3d908 q=… 0xca3def0 0x8324e0 0x62` → `NT_WRITEFILE h=0x60 len=98` → `THR_SYS nr=75 … rip=0x5702db6ea` (stub NT). 98 B = 8 (length) + 90 = record `286: 0xe00000ce` (44 UTF-16 chars); `0x62`=98.
- rk183: 4 escritas (40/190/158/84) = header + `0`(182) + `108`(150) + `16: vgk`(76); os records `27/28/279/286` do log 19-31-35 são do vgc real (timestamp real). O `vgc_1970-01-01_00-00-00.log` (clock emulado) está 0 B.
- rk226 (RKTRACE, 240 s, 3436 syscalls): log 23-33-54 = `0/108/252/21/27/237/28` — não chegou ao 286 (faltou tempo; o 286 vem bem depois do 28).
- ⇒ Não existe RKTRACE que contenha a escrita do record `286: 0xe00000ce` do trace; para a origem do `0xce` seria preciso um RKTRACE do fluxo rk218 completo (≈3–5 h com RKTRACE_FAST) ou Ghidra import longo.

`ESTADO`: objetivo não atingido; causa do 0xce não identificada; nenhuma via curta restante (todas as vias práticas foram tentadas: snapshot inicial/waiter/TASKS=1/2, REA curto, análise da janela 6–7M, provenance do valor).

### Atualização 2026-12-30 (215) — **rk240 (RKTRACE_FAST=1, 4 threads, `TASKS=3`)**: RKTRACE 12.851.773 records validado `ok:true`; o value `0xe00000ce` vem de uma **global `[0x564dcf910]`** (`.rdata` RVA 0x5df910) lida por `mov r10d,[rcx]` (seq 11.471.700) / `mov ecx,[rcx]` (12.326.683) antes do record 286 (5ª escrita, seq 12.517.392); no snapshot rk240 (4 threads) a global já contém `0xe00000ce`; no snapshot rk183 (int3, cedo) contém `0` → a decisão (gravar `0xe00000ce` na global) acontece no **vgc real (nativo) entre o int3 e o ponto de 4 threads**, não no modelo emulado

`FATO` (rk240: `lwk-tools/out/vgc_long_rk/{rk240.rktrace,summary.txt,trace.log}`; `lwk-tools/rktrace.py` → `ok:true`, 14.632 blocos, 12.851.773 registros, 61 s; `RESULT StopReason.DONE exit(231) sys 2071 elapsed 19.9 thr_switches 203`):
- 5 escritas de log do stub (`NT_WRITEFILE h=0x60`): 90, 100, 78, 102, 98 (len) nos seqs 2.35M, 5.42M, 8.85M, 11.46M, 12.517M (stub `0x5702db6fa`/`0x5702db6ea`); a última (98 = `286: 0xe00000ce`) é o seq 12.517.392.
- Varredura dos registros (regs por registro) 11.46M–12.52M: primeiro valor completo `0xe00000ce` em **seq 11.471.701** (`0x56600b5d8`, `r10`), vindo de `mov r10d, dword ptr [0x564dcf910]` (seq 11.471.700, `rcx=0x564dcf910`), e de novo em 12.326.683 (`0x569cf3063 mov ecx, dword ptr [0x564dcf910]`) — a global é lida e passada ao formatador do `286`.
- Memória da global `0x564dcf910`: **rk240 snap (4 threads)** = `ce 00 00 e0` (`0xe00000ce`); **rk183 snap (int3, cedo)** = `0x00000000`; no arquivo `vgc.exe` (RVA 0x5df910, `.rdata`) bytes aleatórios (inicializada em runtime).
- ⇒ A gravação de `0xe00000ce` na global ocorre no **vgc real** entre o int3 e o 4-thread point (fluxo nativo, mesmo resultado do `native_svcdeb2`/`nat5`); o modelo só lê a global e escreve o 286. Para mudar o desfecho é preciso mudar o que o vgc nativo vê antes desse ponto (não o Unicorn).
- `0xe00000ce` também não é imediato/reg em rk183 (0 hits, count do pattern `ce 00 00 e0` no rk183 = 0; em rk240 = 168) — coerente com a global só ser escrita no nativo.

`PRÓXIMO`: no fluxo nativo (real vgc, ex. `native_svcdeb2`/`nat5`), achar quando `[0x564dcf910]` recebe `0xe00000ce` (ex.: LP/varredura por `mov [0x564dcf910], eax` em memória, ou HWBP de escrita nessa global no vgc nativo) → a condição que o vgc nativo avalia (vgk? checks) antes de gravar o código; sem isso, o Unicorn reproduz apenas o pós-decisão.

### Atualização 2026-12-30 (216) — tentativa de HW watchpoint nativo na global `0x564dcf910` (vgc base `0x564700000`, mesmo em nativo): gdb `watch *(u32*)0x564dcf910` + SIGTRAP passado → o vgc rodou (4 threads, `00a8` ServiceMain) e terminou com `exit_code=-2147483644` (`0x80000004`) **sem** escrever a global (o watchpoint não disparou) — o gdb perturbou o fluxo (o int3/anti-debug) e o resultado não é comparável ao nativo normal; sem debugger, a escrita da global só dá para observar via perf_event_open/HWBP externo

`FATO`:
- Nativo com `LD_PRELOAD=waitsnap_map.so WAITSNAP_MODE=map` (parou o vgc no primeiro mapeamento, `state=Tsl`, rip `0x73…fa295` libc), gdb com `handle SIGTRAP nostop noprint pass` + `watch *(unsigned int *)0x564dcf910` + `continue`: o vgc passou do int3 `0x564807775` (SIGTRAP passado), criou threads (`00a8` = ServiceMain, `0098` main), fez `create_file` (log), `open_key vgc.exe` etc.; o watchpoint **não** disparou; `00a8: terminate_process(exit_code=-2147483644 = 0x80000004)` e `0098 exit_code=-2147483644`; gdb: `exited with code 04`.
- Comparação: no fluxo nativo normal (nat5/svcdeb2) o vgc termina com `SetServiceStatus(0x10,1,0x105,1,0xce)`/exit(10002) e a global `0x564dcf910` fica `0xe00000ce` (visto no snap rk240) — com gdb o valor `0x80000004` substitui e a global não é escrita ⇒ o debugger (SIGTRAP/SIGSTOP) altera o caminho do vgc; watchpoint via ptrace não serve para este fluxo.
- A escrita `0xe00000ce` na global ocorre no vgc nativo entre o int3 e o ponto de 4 threads (não observável por gdb/ptrace sem perturbar) — precisa de observação externa sem ptrace (perf_event_open HW breakpoint) ou de LP.

`ESTADO`: objetivo não atingido; causa do `0xce` ainda não identificada (agora sabe-se que é um global `0x564dcf910` escrito pelo vgc nativo antes do snapshot de 4 threads; no rk183 (int3) a global ainda é 0 → a escrita ocorre depois do int3 no fluxo nativo).

### Atualização 2026-12-30 (217) — HWBP via `perf_event_open` (ferramenta própria `hwbp_watch.c`, validada num probe: pega o IP da escrita) no vgc nativo em `0x564dcf910`: root consegue abrir o evento (uid 1000 não — `perf_event_open: Permission denied` com `perf_event_paranoid=4`; root com CapEff full pode), o vgc nativo (parado no map-waiter, `SIGCONT`) vive 4–5 s, mas o watchpoint **não dispara** e a global lê `0x0` em `/proc/<pid>/mem` durante t=0.3–1.5 s até o vgc morrer — ou seja, neste fluxo nativo (parado no map, sem gdb) a global não recebe `0xe00000ce` antes do fim; ela é `0xe00000ce` no snapshot de 4 threads do rk240 (outro ponto do fluxo). O valor `0xe00000ce` da global não é o mesmo caminho do `286` nativo?

`FATO`:
- `perf_event_open` HW breakpoint: com uid 1000 (debugger) + `perf_event_paranoid=4` → `Permission denied`; como root (CapEff `000001ffffffffff` inclui perfmon) → fd ok; probe uid 1000 (`bp_probe2`, escrita em `x`) → `HWBP hit pid=… tid=… ip=0x…81f9` (ferramenta OK).
- vgc nativo (waiter `map` para no 1º mapeamento, `SIGCONT`): base `0x564700000` (mapa `564700000-564701000 vgcf.exe`), `perf_event_open(pid, 0x564dcf910, 4)` ok; a cada 1 s o `/proc/<pid>/mem` mostra `[0x564dcf910] = 0x0` (t=0.3..1.5) e o vgc morre em t≈4–5 s; **HWBP sem hit**.
- O log nativo do mesmo fluxo (natw5) = `0/108/16 vgk/27 vgm.exe/28 0/286: 0xe00000ce` — o vgc decide 0xce nativamente mesmo sem escrever a global `0x564dcf910` (que no snap rk240, 4 threads, era `0xe00000ce`).
- ⇒ a global `0x564dcf910` é escrita em outro ponto do fluxo (o do rk240, depois de 4 threads) e não é necessariamente a fonte do 286 nativo; o `0xce` do log nativo vem de outro lugar (a global `0x564dcf910` permanece 0 no nativo até o processo terminar).

`ESTADO`: objetivo não atingido; `hwbp_watch` funciona (perf root), mas o watch na global não captura a decisão do 0xce nativo; o caminho que escreve `0xe00000ce` no log nativo segue não identificado.

### Atualização 2026-12-30 (218) — dump da `.data` do vgc nativo (0x564dbb000..0x564dd3000, 1,5 MB) em t=1,2,3 s após `SIGCONT` (fluxo nativo com log `0/108/16 vgk/27 vgm.exe/28 0/286: 0xe00000ce` escrito): **0 hits de `0xe00000ce`** (e nenhum `0x??0000ce`/`0x800000ce`) na `.data` durante a vida do vgc — confirmado que o `0xe00000ce` do log nativo **não** vem da global `0x564dcf910` (nem de outra `.data`) no fluxo nativo; a global só vale `0xe00000ce` no snapshot de 4 threads do rk240 (ponto de fluxo diferente: o vgc real com 4 threads).

`FATO`:
- natw8/natw9: `vgc` nativo parado no map-waiter → `SIGCONT` → leitura de `/proc/<pid>/mem` range `0x564dbb000..0x564dd3000` em t=1,2,3 s: `0xe00000ce hits: []` (todos os 3), enquanto o log desse mesmo fluxo sai com `286: 0xe00000ce` (nb: natw9 abortado por luta de scripts; natw8 confirmou).
- No rk240 (snap 4 threads), a `.data` tem `[0x564dcf910]=0xe00000ce` — ponto pós-4-threads; o fluxo nativo (parado no map, 4-5 s) nunca escreve ali.
- ⇒ Existem dois caminhos para o `0xce`: (i) fluxo nativo (log `286: 0xe00000ce` sem passar pela global), (ii) fluxo do rk240 (pós-4-threads, lê a global e escreve o 286). O valor `0xe00000ce` no log nativo vem de outra fonte (local/heap/stack, ou tabela) — não das globais `.data` testadas.

`ESTADO`: objetivo não atingido; causa do 0xce indeterminada; o watch na global `0x564dcf910` provou-se irrelevante para o fluxo nativo.

### Atualização 2026-12-30 (219) — topologia do rk240 (`collapse_jumps_callstack.py --allow-mixed-tids`, 30.179 frames): cadeia de chamadas do write do `286` (frame 28519, seq 12.517.391, callsite `0x56810E95A` → stub `0x5702DB6F0`): ← frame 28136 `0x565550440` → `0x5653FD578` ← 28134 `0x565AC639F` → `0x5655503FC` ← 27957 `0x565443FEE` → `0x5655ED6B0` ← 27845 `0x565443BB8` → `0x564FAB6A6` ← 27844 `0x5664ECC25` → `0x564821A20` ← loop de 0x56E978249 → ntdll (0x6F026D08F260) ~2.000×; os frames vgc do caminho são dispatchers VMProtect (`call; jmp rax`), sem semântica legível via opcode (o `0x564FAB6A6` é o controller chamado de `0x565443BB8`)

`FATO`:
- `lwk-tools/out/vgc_rk240_topology/` (frames.csv, blocks.csv, unique_edges.csv, summary, rounds): 30.179 frames; os 5 writes de log nos frames 4267/12557/21535/26582/28519 (sequências 2.35M/5.42M/8.85M/11.46M/12.517M).
- Cadeia de chamadas do 286 (28519 → pais): `0x56810E95A` (log helper) ← `0x565550440` (call `0x5653FD578`) ← `0x565AC639F` (call `[rsp+0xc0]`; helper VMProtect) ← `0x565443FEE` (call `0x5655ED6B0`) ← `0x565443BB8` (call `0x564FAB6A6`) ← `0x5664ECC25` (call `0x564821A20`) ← loop `0x56E978249` → ntdll `0x6F026D08F260` (mensagem/janela) ×~2000.
- As funções do caminho são dispatchers VMProtect (`call rel; jmp rax`), sem condição legível diretamente.
- .data dump nativo (§218): o `0xe00000ce` do log nativo não vem da global `0x564dcf910`; no rk240 (4 threads) o trace lê a global (seq 12.326.683) e escreve o 286 (12.517.392).

`ESTADO`: objetivo não atingido; causa do 0xce indeterminada; cadeia do write do 286 mapeada (VMProtect) e topologia rk240 no repo (411 MB, calltrees grandes removidos).

### Atualização 2026-12-30 (220) — scand de memória do vgc nativo (60 MB anon rw, loop de 0,2 s por 5 s até a morte do processo) buscando `0xe00000ce` (dword) e `'e00000ce'`: **0 hits** — o `0xe00000ce` do log nativo não existe como dword em memória anon rw do vgc em nenhum instante do fluxo nativo com waiter no map (a variável é local/registrador ou o log nativo é escrito por outro caminho, e o `.data` não tem o valor)

`FATO`:
- natw10/natw11: vgc nativo (waiter map → `SIGCONT`), loop de leitura de `/proc/pid/mem` nos mapas anon rw (≈60 MB) a cada 0,2 s até o vgc morrer (~5 s): **nenhum hit** de `0xe00000ce` (dword) nem de `'e00000ce'`; o log do run (natw8) tem `286: 0xe00000ce`.
- `.data` dump (natw8, §218): 0 hits; `[0x564dcf910]=0` até o fim.
- ⇒ o valor `0xe00000ce` do log do vgc nativo não reside nem em `.data` nem em memória anon rw observável durante o fluxo — ou é montado em registrador/local só no instante do format, ou o `286` nativo é escrito por outro caminho (ex.: o valor chega por `GetLastError()`/`0xce` direto no format com `0xe0000000|`).
- `ESTADO`: objetivo não atingido; causa do 0xce indeterminada; vias de memória nativa esgotadas (data, anon rw, perf HWBP).

`PRÓXIMO`: o valor `0xe00000ce` nativo deve ser `0xe0000000 | 0xce` onde `0xce`=206 vem de uma chamada (ex.: `GetLastError()`/NTSTATUS); no rk240 o trace lê a global `0x564dcf910` (que contém o valor final) — a diferença entre nativo e rk240 é o momento do snapshot (4 threads); investigar quem escreve `0x564dcf910` no fluxo do rk240 (fora do trace, pre-snapshot) via nativo `0x564dcf910` com HWBP não deu hit (não escrito no nativo) — a escrita deve ocorrer em outro fluxo do vgc (talvez com 4 threads, e.g. ServiceMain apos o snapshot do rk240).

### Atualização 2026-12-30 (221) — o `0xe00000ce` do log nativo existe sim em memória **no instante do write** (t=4,02 s, quando o arquivo `vgc_*.log` é criado): scan de todos os mapas rw do vgc (23 MB) achou 10+ hits do dword `0xe00000ce` em heap (endereços baixos `0x147d50`, `0x755600`, `0x75f790`, …) — antes (t≤3 s, §218/§220) não havia (o valor só é montado perto do write do 286); a hipótese `0xe0000000 | 0xce` com 0xce=206 (ERROR_FILENAME_EXCED_RANGE) ou enum do vgc continua

`FATO`:
- natw12: poll do diretório Logs → novo log `vgc_2026-12-30_01-21-57.log` em t=4,02 s; scan imediato (t=4,16 s) de todos os mapas rw (incl. file-backed) → `hits: [0x147d50, 0x755600, 0x75f790, 0x76abc0, 0x775350, 0x77f3e0, 0x789d50, 0x7949a0, 0x79f8b0, 0x7aa140, 0x7b53…]` (heap, anon rw) → o dword `0xe00000ce` existe em memória do vgc nativo só perto do write do 286 (não em `.data`/stack antes).
- O log 01-21-57 decifrado: `0/108/16 vgk/27 vgm.exe/28 0/286: 0xe00000ce` (mesmo de sempre).
- ⇒ o valor é montado em heap por volta do t=4 s (antes do 286) — não é constante de `.data`; a global `0x564dcf910` do rk240 (0xe00000ce) é uma das cópias/outro fluxo.

`PRÓXIMO`: capturar no vgc nativo a escrita nesses endereços de heap (HWBP perf nos 10 endereços `0x147d50`… — ou watch no primeiro) para achar o IP que grava `0xe00000ce` e a condição; e achar o que leva o vgc de `16 vgk` a esse código (o healthy tem `286: 0x0`).

### Atualização 2026-12-30 (222) — HWBP (perf root, multi-endereço) nos heaps onde `0xe00000ce` aparece: `0x755600`/`0x75f790`/`0x76abc0` são escritos **só** por `0x56482098b` (`mov [rsi],eax` — push de elemento de 0x48 B num container, loop com `call 0x564820310`, malloc 0x48, `mov eax,[rbx]; mov [rsi+0x20],eax`); `0x147d50` é campo compartilhado escrito por ~17 IPs (`0x566aa9aa7`, `0x56602847b`, `0x565f0c3e5` …). O código nativo em memória em `0x564820980..` é C++ limpo (vector/optional: `cmp byte [rsp+0x58],0`, `movabs r12, 0x38e38e38e38e38e` = /9, alloc 0x48, helpers `0x564820290`/`0x564820310`) — `0x56482098b` não está nos ops do rk240/rk183 (é código só do fluxo nativo, pré-snapshot)

`FATO`:
- Heap addresses determinísticos entre runs (`0x147d50`, `0x755600`, `0x75f790`, `0x76abc0`, `0x775350`, …) com `0xe00000ce` em t≈4,0 s (logo após a criação do log).
- `hwbp_watch_multi` (root, 4 endereços): hits: `0x755600/0x75f790/0x76abc0` ← IP único `0x56482098b`; `0x147d50` ← 17 IPs diferentes (campo compartilhado).
- Disasm do código nativo lido de `/proc/pid/mem` (`0x564820900..`): loop de push_back de elemento de `0x48` B (malloc via `0x564c51238`, `mov eax,[rbx]; mov [rsi+0x20],eax`, `mov [rsi],eax` em `0x56482098b`, checagem `cmp byte [rsp+0x58],0`, magic `/9` `0x38e38e38e38e38e`).
- ⇒ o `0xe00000ce` é copiado para dentro de um **registro/container** em `0x56482098b` a partir de `[rbx]`; a origem última (quem produziu o valor) é a etapa anterior (não capturada).

`ESTADO`: objetivo não atingido; a via do valor no nativo agora tem endereços determinísticos e o código C++ limpo do container; falta a origem (quem gera `0xe00000ce` antes do push).

### Atualização 2026-12-30 (223) — dump dos elementos no heap (0x755600, t=4,21 s): cada elemento ~0x48–0x50 B tem layout `{dword code, …, UTF-16 text}`, exemplos: `0xe00000ce` + `'206: '`, `0xe00000cf` + `'207: '`, `0xd0000000|0xd0` … → são **registros de códigos de erro do próprio vgc** (o texto começa com o decimal do low 12 bits: 0xce=206 → `206: `, 0xcf=207 → `207: `) — o `0xe00000ce` do log `286: 0xe00000ce` é o código de erro 206 (não 'linha 286'); a origem do código 206 (por que a checagem falhou) segue não identificada; o elemento é empurrado no vector em `0x56482098b`

`FATO`:
- natw15: no instante da criação do log, `0x755600`: `ce 00 00 e0 … 32 00 30 00 36 00 3a 00 20 00 0a 00` = dword `0xe00000ce` + texto UTF-16 `'206: '`; elemento seguinte em `0x755650`: `0xe00000cf` + `'207: '`; depois `0x…d0` etc.
- ⇒ o valor `0xe00000ce` é **código de erro 206 do vgc** (`0xe0000000 | 206`), cujo texto descritivo começa em `'206: '`; o log `286: 0xe00000ce` = linha id 286 cujo valor é o código 206. A questão = qual checagem do vgc produz o código 206 (vs 0 no caminho saudável `286: 0x00000000`).
- O elemento é empurrado no vector em `0x56482098b` (loop de push_back C++ visto em §222).

`ESTADO`: objetivo não atingido; a fonte do código 206 (checagem que falha) segue não identificada; agora sabe-se que é um código de erro do vgc com tabela de descrição (`206: `) e não um número arbitrário.

### Atualização 2026-12-30 (224) — dump da imagem do vgc nativo em memória (163 MB, t=3 s, `/proc/pid/mem`, `lwk-tools/out` não copiado — descartado): o código em `0x56482098b` dessa amostra é diferente do de §222 (bytes `48 8d 53 08 …` vs `89 06 48 8b 1f …`) — a imagem é **self-modifying/decryptada por partes** (muda entre execuções/instantes); as strings `'206: '`/`'286: '` (UTF-16) não existem na imagem em t=3 s (só montadas perto do log, em heap) → a via "dump da imagem + análise estática" não é confiável para achar a condição; o `0xe00000ce` segue como código de erro do vgc (206), texto `'206: '` montado no heap em t≈4 s

`FATO`:
- natw16: dump de `0x564700000..0x564f00000` (163 MB) em t=3 s: `0x56482098b` = `48 8d 53 08 48 8d 4e 28 e8 98 fb ff ff 48 89 3e` (≠ §222 `89 06 48 8b …`) → código muta (decrypt on-the-fly / reentrância de código virtual).
- `'206: '` UTF-16 e `'286: '` ausentes da imagem em t=3 s; só aparecem no heap em t≈4 s (montadas para o log).
- A descrição do erro 206 não existe como string estática (texto é só `206: \n` no elemento).

`ESTADO`: objetivo não atingido; causa do 0xce (código 206) não identificada; vias nativas (data/anon/heap/imm/HWBP/perf) e a via dump+estático esgotadas/secas; Ghidra do arquivo (encriptado por partes) tende a ser inútil para o código runtime-decryptado.

### Atualização 2026-12-30 (225) — tentativa de capturar registradores no HWBP perf (PERF_SAMPLE_REGS_USER/REGS_INTR) para ver `[rbx]` (fonte do `0xe00000ce` no push `0x56482098b`): `perf_event_open: Invalid argument` mesmo num probe (breakpoint events não suportam amostragem de registradores neste kernel); as IPs de escrita em `0x147d50` (`0x566aa9aa7`, `0x56602847b`, …) e de `0x755600` (`0x56482098b`) não estão nos opcodes do rk240/rk183 (código só do fluxo nativo, self-modifying)

`FATO`:
- `hwbp_regs` (PERF_SAMPLE_IP|TID|REGS_USER e REGS_INTR, `sample_regs_* = 0xffff`) → `open: Invalid argument` no probe e no vgc; sem regs (`hwbp_watch_multi`) funciona.
- `0x56482098b` (IP que escreve `0x755600/0x75f790/0x76abc0`) e os 17 IPs de `0x147d50` ausentes dos índices de opcodes do rk240 (618k) e do slice rk183 6–7M (200k) → código nativo-only (mutável).
- A origem do código 206 (quem o gera antes do push) segue não capturada: sem regs no HWBP, sem código estável no arquivo/imagem.

`ESTADO`: objetivo não atingido; causa do 0xce (código 206) não identificada; a via HWBP sem registradores + código self-modifying bloqueia a rastreabilidade nativa.

### Atualização 2026-12-30 (226) — reconstrução do QEMU Linux User iniciada: baixado `qemu-8.2.2` (129 MB) em `/tmp/opencode/qv/qemu-8.2.2`, `configure --target-list=x86_64-linux-user` + `ninja` OK em ~40 s (binário `build/qemu-x86_64` 23 MB, sem patch); falta reaplicar o patch USD (§150–§153: `cpu_loop.c` entrega SIGSYS em `EXCP_SYSCALL` com RAX=nº intacto + `prctl(PR_SET_SYSCALL_USER_DISPATCH)` e faixa EXCLUSIVE; `-qemu-children`/`LWK_QCHILD_MATCH`; `rktrace`/`-strace`); o QEMU antigo com o patch foi perdido no restart de 19:27 (§5002)

`FATO`:
- `/tmp/opencode/qv` não existia mais (restart apagou /tmp/opencode, §5002); `qemu-x86_64` do sistema = 8.2.2 (Debian, sem USD).
- Baixado `https://download.qemu.org/qemu-8.2.2.tar.xz` (129 MB) → extraído em `/tmp/opencode/qv/qemu-8.2.2`; `configure` + `ninja qemu-x86_64`: rc=0 (367/367), binário de 23 MB.
- O patch do §151 (USD em `cpu_loop.c`/`syscall.c`) e os extras (`-qemu-children`, `LWK_QCHILD_MATCH`, emitter RKTRACE em `target/i386`?) não existem no 8.2.2 upstream — precisam ser reescritos; o `linux-user/i386/cpu_loop.c` 8.2.2 tem `case EXCP_SYSCALL` → `do_syscall(...)` sem qualquer USD.

`ESTADO`: objetivo não atingido; QEMU upstream compilado pronto para receber o patch USD; a via nativa (HWBP sem regs, código self-modifying) esgotada; próximo passo é reaplicar o patch USD e usar `-strace`/RKTRACE para achar a origem do código 206.

### Atualização 2026-12-30 (227) — patch USD reaplicado no `qemu-8.2.2` (upstream, `/tmp/opencode/qv/build/qemu-x86_64`): `do_prctl` aceita `PR_SET_SYSCALL_USER_DISPATCH` (59: off/on, disp range, selector ptr; estado per-TaskState herdado no clone), `cpu_loop.c` `EXCP_SYSCALL` entrega `SIGSYS` com `si_code=2 (SYS_USER_DISPATCH)`, `si_syscall=eax`, `si_call_addr=eip-2`, `si_arch=0xc000003e`, RAX intacto quando selector==1 (BLOCK) e fora de `[disp,disp+len)`; teste próprio `usd_test` (static, handler zera selector) → **`SIGSYS code=2 syscall=5 addr=0x41fcb9 arch=c000003e`** ✓ (funciona!)

`FATO`:
- Patch (5 arquivos em `/tmp/opencode/qv/qemu-8.2.2/linux-user`: `qemu.h` TaskState+USD, `syscall_defs.h` QEMU_SI_SIGSYS+`_sigsys`+`TARGET_SYS_USER_DISPATCH`, `signal.c` conversão + `force_sig_sys_user_dispatch`, `signal-common.h`, `syscall.c` `do_prctl` + herança no clone, `i386/cpu_loop.c` EXCP_SYSCALL) → `ninja qemu-x86_64` rc=0; `-strace` ainda precisa de case `QEMU_SI_SIGSYS` em `strace.c` (não feito; `-strace` aborta no print).
- `usd_test`: `prctl(59, 1, disp, len, &sel)` → `sel=1` → syscall de `printf` (fstat, nr 5) dispara `SIGSYS code=2 syscall=5 addr=0x41fcb9 arch=c000003e`; handler zera `sel=0` → pode logar. (Nota: handler que faz syscalls sem zerar selector re-faults e o QEMU força SIGSYS bloqueado → DFL.)
- `USD_ON disp=… len=… sel=…` / `USD_SIGSYS addr=… nr=…` com `LWK_USD_DBG=1`.
- Falta: `-qemu-children`/`LWK_QCHILD_MATCH` (para rodar o vgc do SCM sob qemu, §152–§156) e o emitter RKTRACE; o `qemu-x86_64` upstream+USD já permite rodar o vgc sob qemu se ele for exec'd como filho qemu (ou direto) — testar.

`ESTADO`: objetivo não atingido; QEMU upstream com USD emulado funciona (probe) e está pronto para re-testar o vgc sob qemu; falta o wrapper `-qemu-children` e o trace.

### Atualização 2026-12-30 (228) — incidente OOM/100% CPU por varredura O(n²) de RKTRACE + guardrail no `rktrace.py`

`FATO` (causa do host morto ~04:40, boot novo 04:38:58):
- Um one-off em `python3.10` iterou `for j,(first,off,count) in enumerate(idx[5000:])` chamando **`iter_records_from_offset(p, off, hdr)` por bloco**; cada chamada decodifica **até o EOF** (não para em `count`), então num trace de 12,8M registros (14.632 blocos) isso vira ~9.600 re-decodificações completas do resto do arquivo (~10¹⁰ decodes) → 100% CPU + objeto por registro crescente até o host reiniciar. Não foi o QEMU/wine (não havia run ativo).
- Observação: a máquina já estava em `MemAvailable` ~1,5–2 GB e `SwapFree` ~2–3 GB antes; qualquer varredura longa piora.

`FIX` (guardrail em `lwk-tools/rktrace.py`, submodule commit separado):
- `iter_block_records(path, offset, count, header)`: itera **exatamente** `count` registros de UM bloco (para no fim do bloco; erro se faltar). Regra: **nunca** chamar `iter_records_from_offset` por bloco (é até EOF).
- `scan_rips(path, targets, start_seq, end_seq, max_records=50_000_000, light=True)`: varredura **linear** O(1) memória com o decodificador light dict-free; respeita `start_seq/end_seq`; cap duro de registros visitados (`RuntimeError`); `_mem_preflight` recusa se `MemAvailable < 512 MB`.
- CLI: `rktrace.py <path> --scan-rip 0x... [--start-seq N --end-seq M --max-records K]` (além do validate posicional antigo).
- Verificado no rk240 (12,85M, 401 MB) em `systemd-run --scope MemoryMax=1G MemorySwapMax=0 MemoryHigh=700M`: `--scan-rip 0x56810e95a` → 5 hits (seq 2350851, 5424420, 8851408, 11462175, 12517391), **23 s, RSS 19 MB**.
- Testes: `lwk-tools/tests/test_rktrace_scan_guard.py` (5 passed).
- Regra operacional: varredura/análise pesada de RKTRACE sempre em `systemd-run --scope -p MemoryMax=1G -p MemorySwapMax=1G -p MemoryHigh=700M`, preferir `scan_rips`/light reader, sempre com `start_seq/end_seq` e `max_records`.

`OBSERVAÇÃO` (topologia rk240, `vgc.frames.csv`): as 5 chamadas `NtWriteFile` (callsite `0x56810E95A`) são a frame 1585; cadeia do 5º write: `0x56810E95A` ← `0x565550440` (frame 1584) ← `0x565AC639F` ← `0x565443FEE` ← `0x565443BB8` ← `0x5664ECC25` (frame 1580, 12332017..12524314) ← `0x564821A20` (frame 282, 2171131..12851771? — a frame 282 é `0x5690111A1 -> 0x564821A20` cobrindo 2.17M..fim). O 5º write (buffer `0xca3def0`, len 0x62) é a escrita do record `286: 0xe00000ce`; a frame 1580 `0x5664ECC25 -> 0x564821A20` cobre 12332017..12524314 (antes do write).
`PRÓXIMO`: usar `scan_rips`/frames (rápido, bounded) para achar quem preenche o buffer `0xca3def0` com `286: 0xe00000ce` (a string formatada no heap é o vetor de `0x56482098b`); causa do código 206 segue não identificada.

### Atualização 2026-12-30 (229) — kit de captura Windows "um clique" (`lwk-tools/windows/`): TTD + dumps + logs + ETW do `vgc.exe`/`vgm.exe`

`FATO` (preparado; **não executado** — precisa de uma máquina Windows real, ver §227/§228):
- `lwk-tools/windows/capture-vgc-windows.ps1` + `capture-vgc-windows.cmd` + `README.md`: um script que autoeleva (UAC) e cria `Desktop\vgc_capture_<host>_<stamp>\` com:
  - `traces\vgc.run`, `traces\vgm.run`: **trace TTD completo** (Time Travel Debugging, instrução/registrador/memória user-mode) capturado **desde a primeira instrução** do serviço via IFEO `Debugger` → wrapper `bin\ttd_wrap_vgc.ps1` / `ttd_wrap_vgm.ps1` → `TTTracer.exe -out <run> -launch <exe>` (funciona com `TTTracer.exe` do WinDbg/Windows Kits/WindowsApps; se não houver TTD, avisa e continua). Fallback: `-launch` direto (`vgc_direct.run`/`vgm_direct.run`) se o modo serviço+IFEO não gerar `.run`.
  - `dumps\vgc_<pid>_t{2,7,15}s.dmp`, `dumps\vgm_...dmp`: `MiniDumpWriteDump` (`MiniDumpWithFullMemory|UnloadedModules|ProcessThreadData|FullMemoryInfo|ThreadInfo`, 0x1922) via C# `Add-Type` (dbghelp) + SeDebugPrivilege — páginas descriptografadas do VMProtect em runtime.
  - `traces\wpr.etl` (ETW `wpr -start GeneralProfile -filemode`), `logs_before\`/`logs_after\` (Riot Vanguard\Logs), `system\` (SO/CPU/discos, hashes/versões vgc/vgm/vgk.sys, sc qc/query, driverquery, fltmc, registry, processos), `report.txt`, `summary.txt`, `manifest.sha256.tsv`; `-Zip` opcional via `tar.exe`.
  - Orquestração: para `vgc` se rodando → `wpr start` → seta IFEO de `vgc.exe`/`vgm.exe` (salva/restaura os valores antigos no `finally`) → `sc.exe start vgc` → watcher 250 ms (dumps por PID/tempo) por `-HoldSeconds` (20 s) → `sc stop`, mata sobras, espera `TTTracer` finalizar, restaura IFEO → `wpr stop` → logs after → manifesto.
- Validação possível neste Linux: parse do `.ps1` com PowerShell 7.4.6 (`Parser::ParseFile` → PARSE OK), compilação do C# do `Add-Type` (`CSHARP COMPILE OK`), parse do wrapper gerado (`WRAPPER PARSE OK`), ASCII-only no PS1, `.cmd` em CRLF. **Não testado em Windows** (sem máquina Windows aqui; sem `/dev/kvm`/`vmx/svm` e 5.9 GB RAM não dá para VM Windows local).
- `OBSERVAÇÃO`: o `/tmp/opencode/qv` (QEMU+patch USD) foi apagado de novo no restart de 04:38; o patch está descrito em §226–§227 mas não persistido fora de `/tmp` — se retomarmos QEMU, guardar o patch em `lwk-tools/`/`lwk-tools/out/`.
`PRÓXIMO`: usuário roda `capture-vgc-windows.cmd` numa máquina Windows onde o vgc/vgk sobe saudável e devolve o bundle (`.run` TTD + dumps + logs + etl); com o dump/`.run` saudável, localizar a checagem que decide `206 (0xe00000ce)` vs o ramo saudável (`58:0...`) e o contrato do device `\Device\vgk`.

### Atualização 2026-12-30 (230) — kit Windows: `vgm.exe` garantido + smoke test em PowerShell 7 (Linux) + fixes

`FATO`:
- `lwk-tools/windows/capture-vgc-windows.ps1`: fallback direto TTD agora é **por alvo** (`for tag in vgc,vgm`: se `traces\<tag>.run` não existe após a janela de serviço → `TTTracer -out <tag>_direct.run -launch <exe>`), então `vgm.exe` sempre tem trace mesmo que não seja spawnado pelo `vgc`; log explícito de presença de `vgc.exe`/`vgm.exe`; `-NoElevate` pula o check de UAC (para smoke test).
- Smoke test com PowerShell 7.4.6 (Linux) + mocks (`sc.exe`, `wpr.exe`, `reg.exe`, `driverquery.exe`, `fltmc.exe`, `cmd.exe`, `tttracer.exe`, processo `vgc` falso, árvore `Program Files/Riot Vanguard` fake): pegou e corrigiu um bug real — `Snapshot-Processes` usava `$out` local, que por case-insensitivity sombreava `$Out` (script) para funções chamadas → `Save-Text` falhava com `Join-Path $Out` vazio (arquivos `processes_before/after.txt` não eram gravados). Renomeado para `$procLines`. Também removido `-WindowStyle Hidden` do `Start-Process` do TTD direto.
- 2º smoke: `harness rc=0`, bundle completo (`system/processes_before|after.txt`, `logs_before/after`, `hashes/services/registry/os`, `traces/vgc_direct.run` + `vgm_direct.run` com fake TTTracer, `manifest.sha256.tsv`, `summary.txt`, `report.txt`); `sc start vgc` → `process appeared: vgc.exe pid=...` → watcher/dumps (dumps desabilitados no Linux porque P/Invoke `dbghelp` não existe; no Windows usa `CaptureNative.DumpProcess`); IFEO/HKLM falha no Linux é esperada.
- Parse OK (`Parser::ParseFile`), C# `Add-Type` compila OK, wrappers parseiam OK.
`PRÓXIMO`: usuário roda `capture-vgc-windows.cmd` no Windows; resultado devolve `vgc.run`/`vgm.run` + dumps + logs + etl.

### Atualização 2026-12-30 (231) — kit Windows: logs de diagnóstico se quebrar (report/console/ps_errors/error.txt + exit codes)

`FATO`:
- `lwk-tools/windows/capture-vgc-windows.ps1` agora:
  - bootstrap de log **antes da elevação**: `Log()` grava sempre em `%TEMP%\vgc_capture_console_<HOST>_<stamp>.log` (via `-ConsoleLog`, herdado pelo processo elevado) e em `report.txt` quando o bundle existe; o processo pai autoelevado repassa e devolve o `ExitCode` do filho;
  - `trap` global: erro fatal → `Log-ErrorInfo` (exceção + `ScriptStackTrace` + posição) no console log + `report.txt`, e grava `error.txt` (ou `<console>.log.error.txt` se nem o bundle existiu); sai rc=1;
  - `Dump-PsErrors` → `system\ps_errors.txt` (últimos 100 erros do `$Error` com stack), chamado no fim e antes do `DONE`; cópia do console log no bundle (`console.log`);
  - códigos de saída logados: `sc stop/start`, `wpr start/stop` (`wpr start` só marca `$wprStarted` se exit=0);
  - `-ErrorAction Ignore` nas checagens de `Get-Process`/`Get-Command` esperadas ausentes (menos ruído no ps_errors);
  - `.cmd`: imprime `exit code`, avisa e aponta `report.txt` + `%TEMP%\vgc_capture_console_*.log` se != 0; `exit /b %RC%`.
- `README.md` ganhou seção "Se algo quebrar / não gerar artefato".
- Smoke test pwsh7 (mocks): bundle tem `console.log`, `system\ps_errors.txt`, `report.txt`; `report.txt` mostra `console log: /tmp/.../tmp/vgc_capture_console_*.log`; rc=0. Parse OK.
`PRÓXIMO`: usuário roda no Windows; se falhar, devolver `report.txt` + `system\ps_errors.txt` + `%TEMP%\vgc_capture_console_*.log`.

### Atualização 2026-12-30 (232) — 1º run Windows (DESKTOP-5O8PL2V): IFEO quebrou o SCM (1053), dump E_ACCESSDENIED (0x80070005), TTD direto rodou mas `run_exists` checado cedo; kit v3 (attach + SYSTEM dump + `C:\`)

`FATO` (log do 1º run Windows do usuário, `vgc_capture_DESKTOP-5O8PL2V_20261230-041313` em `C:\Users\Sergio\OneDrive\Área de Trabalho\...`):
- `TTD tracer: C:\Windows\System32\tttracer.exe` encontrado (WinDbg/TTD instalado); IFEO `Debugger` de vgc.exe/vgm.exe apontando p/ wrapper powershell → `sc start vgc` retornou **1053 em 0,3 s** (SCM iniciou o wrapper, que saiu sem conectar ao SCM; o serviço não subiu). IFEO removido no `finally` (`sc stop exit=1062` = serviço não estava iniciado).
- Fallback `TTTracer -out ...vgc_direct.run -launch "...\vgc.exe"`: **`process appeared: vgc.exe pid=14056`** 0,5 s depois (o TTTracer realmente iniciou o vgc como filho); dump `vgc_14056_t2s.dmp` **falhou `err=-2147024891` (0x80070005 E_ACCESSDENIED)** → `dumps: 0 file(s)`; `direct TTD vgc: exited=True run_exists=False` (checado imediatamente após `WaitForExit`); idem vgm (pid 1404). Contudo o resumo final mostrou **`traces: 29 file(s), 445,4 MB`** — o TTD provavelmente finalizou/escreveu arquivos depois (barra de progresso estilo tqdm no console) e/ou há `.run`/artefatos TTD na pasta; precisamos do listing de `traces\` e do `ttd_vgc.log`/`ttd_vgm.log` do bundle p/ confirmar.
- `wpr stop` levou ~70 s e salvou `wpr.etl` (`exit=0`, "trace was successfully saved"); `logs_before/after`: 2732 arquivos/163 MB cada (a pasta de Logs do Vanguard tem muitos arquivos).
- Bundle caiu em OneDrive com caminho acentuado (`Área de Trabalho`) — evitar.

`FIX` (kit v3, `lwk-tools/windows/capture-vgc-windows.ps1`):
- **Sem IFEO**: `Clear-OldIfeo` remove restos nossos (`ttd_wrap_|vgc_capture_`) e o serviço sobe **normal** via `sc start vgc`; TTD via **attach watcher** (`bin\ttd_attach_watch.ps1`, polling 5 ms por `vgc`/`vgm`, `TTTracer -attach <pid> -out traces\<tag>.run`, stdout/err em `ttd_attach_<tag>.out/.err.txt`, log `ttd_attach_<tag>.log`) iniciado antes do `sc start`.
- `DumpProcessEx` retorna `openErr`/`dumpErr` separados e loga hex; se `openErr==5` ou `dumpErr==5` → **retry como SYSTEM** via `schtasks` (`/ru SYSTEM /rl HIGHEST`, helper em `C:\Windows\Temp`, task removida), loga resultado.
- `Wait-FileExists` (poll até 60 s) depois do `WaitForExit` do TTTracer (attach e direct) — evita falso `run_exists=False` antes da finalização.
- Bundle default agora `C:\vgc_capture_<host>_<stamp>` (sem espaços/acentos/OneDrive).
- `-NoDirect` adicionado; smoke test pwsh7 (mocks): attach vgc→`vgc.run` e direct fallback vgm→`vgm_direct.run`, rc=0, PARSE OK.
`PRÓXIMO`: pedir ao usuário o listing de `traces\` + `report.txt`/`ttd_vgc.log` do run 1 (pode já ter `.run` do TTD) e rodar o kit v3 (attach no serviço normal + dumps/SYSTEM + `C:\`).

### Atualização 2026-12-30 (233) — listing do 1º bundle: TTD não gerou `.run` (só `*_direct.out` 790 B e `*_direct.run.err` 0 B), `wpr.etl` 388 MB; kit v3 ganha probe do TTTracer

`FATO` (listing de `traces\` do run 1 do usuário):
- `traces\`: `wpr.etl` 387.973.120 B + `wpr.etl.NGENPDB`, `vgc_direct.out` 790 B, `vgc_direct.run.err` 0 B, `vgm_direct.out` 790 B, `vgm_direct.run.err` 0 B. **Nenhum `.run`** e **nenhum `ttd_vgc.log`** (o wrapper IFEO nunca rodou por causa do 1053).
- Ou seja, o `tttracer.exe` achado em `C:\Windows\System32\tttracer.exe` (invocado como `-out <...\vgc_direct.run> -launch "...\vgc.exe"`) criou `vgc_direct.out` (790 B — provavelmente texto de erro/log do TTD) e `vgc_direct.run.err` (0 B) em vez de `vgc_direct.run`; o `process appeared: vgc.exe pid=14056` mostra que o alvo chegou a iniciar, mas o trace `.run` não foi produzido/foi para outro lugar. Conteúdo de `vgc_direct.out` (790 B) é a pista direta (pedido ao usuário); barra estilo tqdm no console provavelmente é do TTD/driver.
- `FIX` kit v3: `Probe-Tttracer` loga no `report.txt` caminho/tamanho/versão/sha256 do `tttracer.exe` e roda `-?`/`-help` (stdout/stderr em `traces\ttd_help*.txt`); `List-TracesFiles` lista nome+tamanho de `traces\*` após attach e após cada direct launch (detecta nomes inesperados tipo `.out`).
- Smoke pwsh7: probe+help+listing ok, rc=0.
`PRÓXIMO`: pedir `Get-Content vgc_direct.out` / `vgm_direct.out` e o log `vgc_*.log` mais novo de `logs_after`; rodar o kit v3 (`Probe-Tttracer` deve revelar a sintaxe/versão do TTTracer).

### Atualização 2026-12-30 (234) — bundle Windows (rar em `lwk-tools/out/vgc_capture_DESKTOP-5O8PL2V_20261230-041313.rar`): TTD bloqueado por acesso negado (proteção Vanguard), máquina tem log saudável completo 1.19.4-11

`FATO` (análise do rar extraído em `/tmp/opencode/winrun1/...`):
- `traces/vgc_direct.out` (790 B) = saída do **TTDRecord 1.01.06** (`C:\Windows\System32\tttracer.exe`): `Failed starting the guest process "C:\Program Files\Riot Vanguard\vgc.exe" : error:(5) Acesso negado` / `Client initialization failed status:5`; idem `vgm_direct.out`. Nenhum `.run` gerado (`vgc_direct.run` só citado na mensagem). O processo vgc.exe pid 14056 chegou a ser criado (vgk log: `[07-14-09] [B000003C]: 14056 ... vgc.exe`) e terminou 3 s depois (`[07-14-12] [B000003B] ...; [E00001B1]: 0`); vgm pid 1404 idem. Ou seja: a proteção do Vanguard (vgk.sys) bloqueia TTD (injeção/debug) e `OpenProcess`/dump do vgc (E_ACCESSDENIED) mesmo com admin+SeDebugPrivilege.
- `logs_after` confirma build 1.19.4-11 em `C:\Program Files\Riot Vanguard` (`system\hashes.txt`: vgc.exe sha256 7EA899E5…, vgk.sys 17C3D7E4…, vgm.exe 3FEACBCF…); serviço `vgc` estava STOPPED antes do run e o único diff em `logs_after` vs `logs_before` foi +808 B no `vgk_2026-12-29_16-11-00.log` (as linhas dos pids 14056/1404 acima; nenhum vgc_*.log novo dos attempts TTD).
- **Log saudável completo da própria máquina** (`vgc_2026-12-30_03-29-59.log`, 52.870 B → 380 records decifrados, rodando antes do capture, até 07:11:08): sequência exata do alvo: `0 … 108 … 286:0x00000000 → 58:0 → 52 → 54 → 16:vgk → 286:0 → 90:40745406 → 141:la.vg.ac.pvp.net:8443;la2.vg.ac.pvp.net:443 → 91 → 181 → 67 → 191:0022C04C;c0000002 → 155:1 → 208:IOMMU;1 → 69/70/71/72/79/80/81/160/187/162/… → shutdown 139:0..5 → 16/27/28/286:0`. Salvo em `lwk-tools/out/vgc_unicorn_runs/decrypted_logs/vgc_2026-12-30_03-29-59_healthy_decrypted.txt` (+ `vgk_2026-12-29_16-11-00_healthy_decrypted.txt`).
- `system\ps_errors.txt`: erros de `wpr -cancel` (sem profile ativo antes) e `Error code 0xc5583000` no início; `sc start` 1053 só por causa do IFEO antigo (já removido). `wpr.etl` 388 MB salvo.
`PRÓXIMO`: rodar o kit v3 (sem IFEO) na mesma máquina: `sc start vgc` normal deve gerar novo log saudável + wpr.etl + diff do vgk log; dumps tentam SYSTEM via schtasks (se vgk bloquear SYSTEM também, ficamos com o log saudável+vgk log p/ derivar o contrato `\Device\vgk` que falta no modelo LWK).

### Atualização 2026-12-30 (235) — 2º run Windows (kit v3, 04:23): serviço sobe normal (exit=0), attach TTD acha vgc em 37 ms mas TTDRecord falha; MiniDumpWriteDump E_ACCESSDENIED (openErr=0); v4 (async sc start + rawdump + SYSTEM fix)

`FATO` (log do run `vgc_capture_DESKTOP-5O8PL2V_20261230-042337`, pastado pelo usuário):
- TTD: `C:\Windows\System32\tttracer.exe` version `10.0.19041.4355`, sha256 `2C85AED3…`; `-?`/`-help` imprimem o EULA (sem help de CLI). Watcher attach vgc achou `pid=1936` **37 ms** após `sc start` (04:24:11.872) e lançou `tttracer -attach 1936 -out traces\vgc.run`; o TTDRecord criou `traces\vgc.out` (6227 B) + `vgc.run.err` (0 B) (padrão já visto) e nenhum `vgc.run`; `ttd_attach_vgc.err.txt` 524 B / `.out.txt` 19 B. vgm não subiu (timeout do watcher; vgc concomitante?).
- `sc start vgc` **normal** (sem IFEO) exit=0, mas o `sc.exe` síncrono bloqueou 12,4 s (`ESTADO START_PENDING` retornado); o loop de watch só começou depois → `process appeared vgc pid=1936` em `elapsed=12,4s`, dumps em t=2/7/15 (reais ~14/19/27 s).
- Dumps: `openErr=0` (OpenProcess OK!), mas `MiniDumpWriteDump` interno falhou `dumpErr=-2147024891` (`0x80070005`) nos 3 instantes. **O retry SYSTEM não disparou** (bug: comparava `$dumpErr -eq 5` com o HRESULT negativo; só em v4).
- Direct TTD após `needDirect`: vgc pid 12872 apareceu em 0,3 s (idem TTD direto anterior; bloqueado no init).

`FIX` (kit v4):
- `sc.exe start vgc` agora é assíncrono (`Start-Process -PassThru` com stdout/stderr em `system\sc_start.*.txt`); `Invoke-CaptureWatch` roda imediatamente (smoke: `process appeared elapsed=0.1s`) e o exit do `sc` é logado após a janela.
- `CaptureNative.RawDumpProcess(pid,path,out total,out err)`: dump cru (`VirtualQueryEx` + `ReadProcessMemory` em chunks de 1 MB, header por chunk: addr/size/prot/bytes) para contornar falha interna do `MiniDumpWriteDump` quando `OpenProcess` funciona; chamado automaticamente se o minidump falhar (admin), gravando `dumps\<n>_<pid>_t<N>s.mem`.
- Fallback SYSTEM via `schtasks` após a janela para PIDs vgc vivos sem dump: helper tenta `DumpProcessEx` **e** `RawDumpProcess`, status no report; condição corrigida (dispara sempre que admin mini+raw falharam).
- `report.txt` agora inclui tail de `ttd_attach_<tag>.err/out.txt`, `<tag>.out` e `<tag>.run.err` (o texto do TTDRecord como `vgc.out` aparece direto no log).
- Smoke pwsh7: PARSE OK, C# compila (`RawDumpProcess`), `sc start async` ok, attach `vgc.run` ok, rc=0.
`PRÓXIMO`: pedir `traces\vgc.out` (6227 B) do run 2 (erro do attach TTD) e rodar v4 no Windows; se `RawDumpProcess`/SYSTEM funcionar, temos dump do vgc saudável (páginas descriptografadas) + log saudável da execução normal.

### Atualização 2026-12-30 (236) — run 2 (kit v3, bundle `...042337`, zip em `lwk-tools/out/`): `sc start vgc` normal REPRODUZ o início saudável no Windows (`286:0 → 58:0 → 52 → 54 → 16 vgk → 286:0 → 90`); TTDInject bloqueado no CopyDllToRemoteProcess

`FATO` (zip `lwk-tools/out/vgc_capture_DESKTOP-5O8PL2V_20261230-042337.zip`, extraído):
- **Novo log saudável gerado pelo nosso `sc start vgc` normal (sem IFEO)**: `logs_after\...\vgc_2026-12-30_04-24-20.log` (1618 B) decifrado → `0, 108, 286:0x00000000, 58:0, 52, 54, 16:vgk, 286:0x0, 90:44012046, 91` (07:24:22–07:24:27 UTC), depois `[07:24:44] 89:1, 139:44012046, 16:vgk, 27:vgm.exe, 28:0, 286:0` (nosso `sc stop` às 20 s interrompeu antes de `141/67/...` que na referência aparecem ~78 s após o `16 vgk`). Salvo `.../decrypted_logs/vgc_2026-12-30_04-24-20_healthy_start_decrypted.txt`. **Ou seja: o start saudável é reproduzível sob demanda na máquina Windows com o kit.**
- vgk log (delta): `[07-24-12] B000003C: 1936 vgc.exe`; `[07-24-44] 100000EE ×2, B000003B: 1936 vgc.exe, E00001B2: 0;0;0` (shutdown limpo, diferente do `E00001B1` do TTD que morre em 3 s). Direct TTD: `[07-25-24] B000003C 12872 vgc.exe` → `[07-25-27] B000003B/E00001B1`; vgm `[07-26-45] 1392` → `[07-26-47] B000003B`.
- `traces\vgc.out` (attach TTD): `TTDInject.exe ... /attach 1936` → `Error: RemoteDll::CopyDllToRemoteProcess(1435) Failed to alloc mem for DLL` (2×) → `CopyDLLToRemoteProcess failed ... Injecting into guest process failed with exitcode: 4294967294` (`ttd_attach_vgc.err.txt`: "Communication between the guest process and this client could not be established ... permissions or privileges"). Direct: `error:(5) Acesso negado`. **Bloqueio do vgk: sem VirtualAllocEx/WriteProcessMemory remoto e sem debug launch.**
- `dumps/` vazio (v3 não tinha rawdump/SYSTEM fix). `traces\vgc_direct.out`/`vgm_direct.out` idem erro 5.
`FIX` já em v4 (commit `925a33c`): async `sc start` + `RawDumpProcess` + SYSTEM fallback corrigido + tails do TTD no report.
`PRÓXIMO`: rodar v4: (a) dump cru no vgc saudável durante a janela (para pegar páginas descriptografadas); (b) opcional `-HoldSeconds 120 -DumpTimes "2,7,15,40,80" -NoDirect` para o log saudável completo (141/67/191/208...) sob demanda.

### Atualização 2026-12-30 (237) — v4: dump SYSTEM também barrado pelo vgk (mini dumpErr 0x80070005, raw ReadProcessMemory rawErr=5 com openErr=0)

`FATO` (log v4 do usuário, pid vgc 9732):
- `system-dump result: mini_ok=False openErr=0 dumpErr=-2147024891 raw_ok=False rawBytes=0 rawErr=5` — mesmo como SYSTEM: `OpenProcess` abre (openErr=0), mas `MiniDumpWriteDump` nega (0x80070005) e `ReadProcessMemory` cru nega (`rawErr=5`). `dmp_exists/raw_exists=True` eram arquivos criados antes da falha (0 B/header) — v4.1 passa a apagá-los e usar `/st` futuro (o aviso do schtasks `/ST anterior à hora atual` era só do `/st 00:00`, a task rodou ok).
- Conclusão: o `vgk.sys` bloqueia leitura de memória/debug do `vgc.exe` por design também para SYSTEM; dump/TTD user-mode do vgc saudável está fora. O que dá para capturar no Windows: logs (vgc + vgk, saudáveis e reproduzíveis via `sc start vgc` normal) + `wpr.etl` (ETW) — o `wpr.etl` do run saudável `042337` está no zip em `lwk-tools/out/` (388 MB).
`PRÓXIMO`: usar o `wpr.etl` do run saudável (ETW: eventos de processo/arquivo/registro/IO do `vgc` no start) + logs saudáveis/vgk para derivar o contrato com `\Device\vgk`; no lab, localizar a checagem que produz 206 comparando com a sequência saudável `286:0 → 58:0 → 52 → 54 → 16 vgk → 286:0 → 90`.

### Atualização 2026-12-30 (238) — direção: replicar o pipeline Linux (gdb stop no int3 → snapshot regs+memória → Unicorn) no Windows; sonda `probe-vgc-debug.ps1`

`DECISÃO` (usuário): parar com TTD no Windows; fazer como no Linux — anexar debugger (estilo gdb) no `vgc.exe` **saudável** do Windows, parar no `int3` (RVA `0x807775`; base esperada `0x564700000` → `0x564807775`, o mesmo ponto do `gdb_dump_at_trap`), dumpar registradores (todas as threads) + memória legível (`index.json` + `r_*.bin`) e rodar no Unicorn (onde temos trace completo/instrução).
- Diferença vs TTD: TTD precisa **injetar DLL** (`TTDInject`/`CopyDllToRemoteProcess` → bloqueado pelo vgk); um debugger só precisa `DebugActiveProcess` + `GetThreadContext` + `ReadProcessMemory`. Já sabemos que `ReadProcessMemory` via handle comum falha (`rawErr=5`, mini dump 0x80070005, até como SYSTEM); falta testar o caminho de debug (`DebugActiveProcess`/handle de debug).
- Novo `lwk-tools/windows/probe-vgc-debug.ps1` (self-elevate; Add-Type C#; parse/C# OK): testa no vgc vivo (inicia o serviço se parado e para no fim): (A) `OpenProcess(0x410/0x10/0x1F0FFF)`+`VirtualQueryEx`+`ReadProcessMemory`; (B) `DebugActiveProcess` + `WaitForDebugEvent` + breakpoint em `base+0x807775`; (C) `GetThreadContext` na thread do evento; (D) `ReadProcessMemory` com handle aberto no evento de debug. Grava `C:\vgc_probe_result.txt`.
`PRÓXIMO`: usuário roda `probe-vgc-debug.ps1`. Se B/C/D funcionarem → escrever `snapshot-vgc-windows.ps1` (formato do `gdb_dump_at_trap.py`) e alimentar o Unicorn no Linux. Se tudo der 5 → vgk bloqueia debug API também; só via kernel (crash dump completo/HyperDbg).

### Atualização 2026-12-30 (239) — `probe-vgc-debug.ps1` com opções + captura de contexto/stack; `vgk_entry_contract.ds` (HyperDbg) refeito para o contrato DriverEntry (vgk.sys)

`FATO` (scripts; pedido do usuário: opções antes de rodar + lições do experimento HyperDbg/outro projeto):
- `lwk-tools/windows/probe-vgc-debug.ps1` agora aceita opções: `-OutDir`, `-ResultFile`, `-ServiceName`, `-BreakRva` (default `0x807775`), `-Base`, `-WaitMs`, `-ReadSize`, `-StackSize` (`0x400`), `-RcxSize` (`0x150`), `-RdxSize` (`0x100`), `-NoStart`, `-Pid`, `-KeepService`, `-NoElevate`, `-SkipDebug`. Se o breakpoint em `base+BreakRva` for atingido, salva `ctx_<rip>.txt` (RAX..R15/RIP/RSP/EFLAGS/CS/SS/DR0/DR7/TEB via `NtQueryInformationThread`), `stack_<rip>.bin` (RSP+StackSize), `rcx_<rip>.bin`, `rdx_<rip>.bin`. Continua testando `OpenProcess/ReadProcessMemory` (A), `DebugActiveProcess/WaitForDebugEvent` (B), `GetThreadContext` (C), leitura com handle de debug (D).
- (`vgk_entry_contract.ds` removido: HyperDbg/.ds não é mais usado neste track.)
- Observação sobre o review LWK (outro projeto): a árvore atual já tem `uint16_t* guest_buffer` em `src/runtime/entry_stack.c` (`lwk_guest_kernel_alloc`), `dispatch_initialize_loader_profile` com `Flags=0x2`/`Type=4`/`Size=0x150`/`DriverStart=Image->guest_base` (`src/driver/dispatch.c`) e `LWK_THREAD_CONTEXT` (`lwk_current_thread_context`); restam eventuais static asserts e a classe kernel-VA/arena e PreviousMode/IRQL contextuais — anotar para o track LWK/vgk.

### Atualização 2026-12-30 (240) — `sc stop vgk` = 1052 (não aceita STOP em runtime); plano: `sc config vgk start= disabled` + reboot; `probe-vgc-debug.ps1 -Launch` (CreateProcess DEBUG_ONLY_THIS_PROCESS)

`FATO`:
- `sc stop vgk` / `sc.exe stop vgk` → **1052** (`ControlService` controle inválido; driver não aceita STOP mesmo listando `STOPPABLE`). `sc qc vgk`: `KERNEL_DRIVER`, `TIPO_DE_INÍCIO=1 SYSTEM_START`; `vgc` = `DEMAND_START`.
- Plano para remover a proteção sem unload: `sc config vgk start= disabled` + reboot (vgc fica sem vgk; deve logar `286:0xe00000ce` como no wine; proteção do vgc some → debugger passa). Restaurar depois com `sc config vgk start= system`.
- `lwk-tools/windows/probe-vgc-debug.ps1` ganhou **`-Launch`** (+ `-Exe`, default `C:\Program Files\Riot Vanguard\vgc.exe`): `CreateProcessW` com `DEBUG_ONLY_THIS_PROCESS`, pega base de `CREATE_PROCESS_DEBUG_EVENT.lpBaseOfImage`, continua até exceção em `base+BreakRva` (`0x807775`), salva `ctx_/stack_/rcx_/rdx_` em `-OutDir` e termina o processo — não depende do serviço ficar vivo (útil se o vgc sair na hora sem vgk). Parse/C# OK.
`PRÓXIMO`: usuário desabilita vgk no boot, roda `.\probe-vgc-debug.ps1 -Launch` (e/ou `sc start vgc` + log), manda `C:\vgc_probe_result.txt`, `C:\vgc_probe\` e o log novo; restaurar vgk depois.

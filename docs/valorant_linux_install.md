# Manual de instalação do Valorant/LoL no Linux com LWK v1.19 + Wine

Data: 2026-12-21. Este manual descreve o ambiente separado em `/mnt/lwk`
(Wine para Riot Client/League/Valorant usermode), o runtime **LWK** no
repositório `lwk-runtime` para carregar o `vgk.sys` real (v1.19.4.11) e a
ponte genérica `lwkdev` entre os dois. O LWK é o kernel runtime; o Wine não
carrega o `vgk.sys` no caminho final.

> **Escopo validado neste fecho:** `DriverEntry` da v1.19 retorna
> `STATUS_SUCCESS`; as threads pós-load, device/symlink e IOCTL `0x22C000`
> foram exercitados; a ponte Wine `lwkdev` recebeu `bytes=493` do handler real
> da v1.19. O `vgc.exe` real sob Wine ainda para no erro `206 (0xCE)` do
> serviço Vanguard; portanto o jogo completo/login online ainda não é
> declarado funcional. Não há promessa de contorno do anti-cheat.

## 1. Arquitetura

```text
Riot Client / vgc.exe / Valorant usermode
        │  (Wine 11.23, prefixo /mnt/lwk/prefix/lwk-riot)
        │  CreateFile(\\.\vgk) + DeviceIoControl(0x22C000)
        ▼
lwkdev.sys + lwkdev.so (Wine builtin, WINEDLLPATH)
        │  AF_UNIX: include/lwk_ipc_proto.h
        ▼
LWK runtime (lwk-runtime) ── carrega ── vgk.sys v1.19.4.11
   DriverEntry + threads + device \Device\vgk_PLNOHACK + symlink \??\vgk
```

Componentes:

- **LWK** (`/root/workplace/lwk-runtime`): runtime NT próprio, `ntoskrnl.exe`
  real em modo imagem (`LWK_NT_MODE=image`), page tables sintéticas, PFN
  database sintética, stubs de ambiente/callbacks.
- **Alvo kernel v1.19**: `data/drivers/target_driver_newest.sys`, SHA-256
  `17c3d7e4ee337864cedfc0766a15603456235dc51b5474889a9a1f575b78db4c`
  (Vanguard 1.19.4.11). Groundtruth anterior v1.18:
  `data/drivers/target_driver.sys`, SHA-256
  `04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`.
- **Wine 11.23**: container `lwk-wine-noble` (Ubuntu 24.04, WineHQ Staging
  11.23), prefixo/snapshots em `/mnt/lwk/store` (Btrfs 64 GB).
- **Rede**: container `lwk-warp-proxy` (Cloudflare WARP) é necessário neste
  host porque o IP do datacenter recebe HTTP 403 em endpoints Riot.

## 2. Pré-requisitos do host

Ambiente de referência: Ubuntu com Docker, Btrfs, Xvfb, xdotool, ImageMagick,
7zip, MinGW `x86_64-w64-mingw32-gcc`, Python 3.10 do pyenv
(`/root/.pyenv/versions/3.10.14/bin/python3.10`).

```bash
apt-get update
apt-get install -y btrfs-progs xdotool imagemagick p7zip-full \
                   xvfb x11-utils docker.io mingw-w64
```

Imagens Docker já construídas em `/mnt/lwk/runtime` e `/mnt/lwk/network`:

- `lwk-wine-noble:11.23-1`
- `lwk-warp:ubuntu24.04-1`

O armazenamento do prefixo fica em `/mnt/lwk/store.btrfs`, montado em
`/mnt/lwk/store`:

```text
/mnt/lwk/store.btrfs /mnt/lwk/store btrfs loop,nofail,noatime 0 0
```

## 3. Subir o ambiente Wine e instalar Riot/Vanguard

Os wrappers ficam em `/mnt/lwk/bin`:

```bash
/mnt/lwk/bin/lwk-env-start      # Xvfb :99 + WARP + container Wine 11.23
/mnt/lwk/bin/lwk-wine 'cmd /c ver'
/mnt/lwk/bin/lwk-wine 'C:\Riot Games\Riot Client\RiotClientServices.exe'
/mnt/lwk/bin/lwk-wine-stop      # para/Wine e reinicia container para limpar zumbis
```

Fluxo reproduzível (detalhes e hashes em `docs/lol_wine_env.md` e
`/mnt/lwk/README.md`):

1. Prefixo limpo (`S00`): `wineboot --init` no container Wine 11.23, com
   `WINEARCH=win64`, `ELECTRON_DISABLE_SANDBOX=1`,
   `WINEDLLOVERRIDES=mscoree,mshtml=`.
2. Instalar Riot Client 144.0.4.5436 com
   `/mnt/lwk/installers/LeagueofLegendsInstaller_live.br.exe`
   (`--headless --install-flow --skip-to-install --locale=pt_BR --region=BR
   --product-install-patchline=live --disable-elevation`) e manter
   `hardware-acceleration: false` em `RiotClientSettings.yaml` (Xvfb/llvmpipe).
3. Instalar League of Legends pela UI do Riot Client no Xvfb (`:99`) e criar o
   snapshot correspondente (`S02`).
4. No host com kernel >= 5.15 (SUD funcional), instalar Vanguard 1.19.4.11:
   `/mnt/lwk/drivers/vgk/vanguard-1.19.4.11-setup.exe` (SHA-256
   `1b5a8d6c245d8125ae1834c6c7f357b7e949bedf23bfe465bdc60d39e393ed5d`).
   O setup/installer deve terminar `rc=0` e criar `vgc.exe`, `vgk.sys`,
   `vgrl.dll`, `vgtray.exe`, serviços `vgc`/`vgk` e chaves `Software\vgk`.
   O Riot Client passa a reportar Vanguard `1.19.4.11` com
   `vanguard dependency status: 0` / `launchable: 1`.
5. Em cada teste descartável, use clone/snapshot Btrfs do prefixo e remova o
   clone depois; não altere `lwk-riot`/`S04` ao validar a ponte.

Operação de pincel: `installer.exe` em clone de `S00` instala os arquivos e
serviços; `vgc.exe` real sob Wine sem o LWK retorna `rc=26 (0x1A)` quando o
Vanguard está instalado e para no serviço com `SERVICE_EXIT_CODE=206 (0xCE)`.
Isso é limitação do serviço usermode no Wine, não do `vgk.sys` no LWK.

## 4. Compilar e validar o LWK v1.19

```bash
cd /root/workplace/lwk-runtime
/root/.pyenv/versions/3.10.14/bin/python3.10 --version
cmake --build build-opt --target test_target_driver_entry_experimental -j2
ctest --test-dir build-opt --output-on-failure --timeout 60
```

Run nativo funcional (modo imagem, sem single-step, sem pins de TSC/clock):

```bash
GS_VARIANT=windows_minimal \
LWK_TARGET_DRIVER_PATH=/root/workplace/lwk-runtime/data/drivers/target_driver_newest.sys \
LWK_ADDRESS_MODE=hybrid \
LWK_NT_MODE=image \
LWK_NO_SINGLE_STEP=1 \
LWK_NO_FAULT_ENTRY_LOG=1 \
LWK_POOL_DIRECT_MAP=1 \
LWK_SCHEDULE_SYSTEM_THREAD=1 \
LWK_POST_DRIVER_ROUNDS=1 \
LWK_POST_DRIVER_DUMP_DEVICE=1 \
./build-opt/test_target_driver_entry_experimental \
  > out/v119_cleanh_20261221.log 2>&1
```

Resultado observado (2026-12-21, `out/v119_cleanh_20261221.log`):

```text
[NATIVE_DRIVER_ENTRY] ... gate_seen=1 gate_error=0 status=0x00000000
[POST_DRIVER_PHASE_START] status=0x00000000 pending=5 threads=5
[POST_DRIVER_ROUND] index=0 ran=5 pending=5
[POST_DRIVER_DEVICE] ... name=\Device\vgk_PLNOHACK device_type=0x22
[POST_DRIVER_SYMLINK] ... link=\??\vgk target=\Device\vgk_PLNOHACK
driver_status=0x00000000 (STATUS_SUCCESS)
crashed=0
[STUB_CALL_COUNTS] total=664 unique=50
[ENV_MILESTONE] D449 reached=NO value=0x00000000
exit=4   # gate legado de milestones (não é o status do convidado)
```

Contratos de modelo relevantes (em `src/nt/` e `src/runtime/`):

- `page_table.c`: page tables x64 sintéticas + `_MMPFN` database sintética em
  `0xFFFFFA8000000000` (`PteAddress` +0x08, `PteFrame` +0x28), atualizada para
  todo frame mapeado.
- `ntoskrnl_stubs.c` / `kernel_callbacks.c` / `system_stubs.c`: stubs de
  `MmAllocateIndependentPages*`, `MmSetPageProtection`,
  `SeRegisterImageVerificationCallback`, `PsAcquireProcessExitSynchronization`,
  `KeSetBasePriorityThread`, etc. As RVAs são do PDB correspondente à build
  `28000.3779` (`f231c783…`); trocar o kernel exige reverificar as identidades.

## 5. Validar device/symlink/IOCTL v1.19 sem Wine

Para exercitar o dispatch real do driver no harness, usando o servidor IPC
AF_UNIX embutido e o modelo de processo `vgc.exe`:

```bash
LWK_POST_DRIVER_IPC_SOCKET=/tmp/lwk-v119.sock \
LWK_POST_DRIVER_IPC_MAX_REQUESTS=3 \
LWK_MODEL_PROCESS_OVERRIDE=vgc.exe \
LWK_SYNTH_PROCESS_RIOT_HEADER=1 \
<run nativo acima>
```

Cliente mínimo (Python 3.10; protocolo em `include/lwk_ipc_proto.h`):
OPEN (`op=1`), IOCTL (`op=2`, `code=0x22C000`, input >= 8 bytes, output 493) e
CLOSE (`op=3`). Resultado esperado do handler v1.19:

```text
[POST_DRIVER_DEVICE_IOCTL_RESULT] tag=ipc-open major=0x00 dispatch=0x00000000 io=0x00000000
[POST_DRIVER_DEVICE_IOCTL_RESULT] tag=ipc-ioctl major=0x0E dispatch=0x00000000 io=0x00000000 info=493
[POST_DRIVER_DEVICE_IOCTL_RESULT] tag=ipc-close major=0x02 dispatch=0xC0000002 io=0xC0000002
[POST_DRIVER_IPC_DONE] served=3
```

O CLOSE retorna `0xC0000002` porque o alvo não registra handler para major 2;
não afeta o IOCTL. Evidências: `out/v119_ipc_probe_20261221.log` e
`out/v119_ipc_client_20261221.log`.

## 6. Ponte Wine ↔ LWK com `lwkdev` (validada com v1.19)

Artefatos já compilados em `/mnt/lwk/bridge/lwkdev`:
`lib/wine/x86_64-windows/lwkdev.sys`, `lib/wine/x86_64-unix/lwkdev.so`,
`lwkdev_client.exe`. Fontes no repositório em `lwk-tools/lwkdev/`.

Crie um prefixo descartável (não use `lwk-riot` para teste destrutivo):

```bash
TEST=/mnt/lwk/store/@prefix/lwkdev-v119-test
btrfs subvolume snapshot /mnt/lwk/store/@snapshots/S00 "$TEST"
cp /mnt/lwk/bridge/lwkdev/lib/wine/x86_64-windows/lwkdev.sys \
   "$TEST/drive_c/windows/system32/drivers/lwkdev.sys"
```

Registre o serviço no prefixo (via container Wine):

```bash
docker exec -e WINEPREFIX="$TEST" -e WINEARCH=win64 lwk-wine-noble sh -lc '
  W=/opt/wine-staging/bin/wine
  $W reg add "HKLM\\System\\ControlSet001\\Services\\lwkdev" /v DisplayName /t REG_SZ /d "LWK device bridge" /f
  $W reg add "HKLM\\System\\ControlSet001\\Services\\lwkdev" /v ErrorControl /t REG_DWORD /d 1 /f
  $W reg add "HKLM\\System\\ControlSet001\\Services\\lwkdev" /v ImagePath /t REG_SZ /d "C:\\windows\\system32\\drivers\\lwkdev.sys" /f
  $W reg add "HKLM\\System\\ControlSet001\\Services\\lwkdev" /v ObjectName /t REG_SZ /d "LocalSystem" /f
  $W reg add "HKLM\\System\\ControlSet001\\Services\\lwkdev" /v Start /t REG_DWORD /d 3 /f
  $W reg add "HKLM\\System\\ControlSet001\\Services\\lwkdev" /v Type /t REG_DWORD /d 1 /f
'
```

Suba o harness LWK v1.19 como servidor IPC em
`/mnt/lwk/bridge/lwkdev/lwk-v119.sock` (use `LWK_POST_DRIVER_IPC_MAX_REQUESTS=3`
e os modelos `vgc.exe`/Riot header) e, no container, rode:

```bash
docker exec \
  -e WINEPREFIX="$TEST" -e WINEARCH=win64 -e WINEDEBUG=-all \
  -e WINEDLLPATH=/mnt/lwk/bridge/lwkdev/lib/wine \
  -e LWK_IPC_SOCKET=/mnt/lwk/bridge/lwkdev/lwk-v119.sock \
  -e 'LWK_DEVICE_NAME=\Device\vgk_PLNOHACK' \
  -e 'LWK_LINK_NAME=\DosDevices\vgk' \
  lwk-wine-noble sh -lc '
    W=/opt/wine-staging/bin/wine
    $W sc start lwkdev; echo start_rc=$?
    $W sc query lwkdev
    $W /mnt/lwk/bridge/lwkdev/lwkdev_client.exe "\\\\.\\vgk" 0x22C000 AAAAAAAA 493
    echo client_rc=$?
    $W sc stop lwkdev || true
    $W wineserver -k || true
  '
```

Saída esperada (validada em `out/v119_wine_client_20261221.log` e
`out/v119_wine_bridge_20261221.log`):

```text
SERVICE_NAME: lwkdev ... STATE : 4 RUNNING
start_rc=0
CreateFileA(\\.\vgk) ok handle=000000000000003C
DeviceIoControl(0x0022C000) ok=1 err=0 bytes=493
output hex: 0E EB B1 E6 CB 17 02 9F 3D C0 D0 41 F1 1A 1F 32 ...
client_rc=0
```

No harness, os bytes de `tag=ipc-ioctl` devem ser idênticos aos do cliente
Wine (`info=493`, `served=3`). Depois do teste remova o prefixo descartável
e o socket:

```bash
btrfs subvolume delete "$TEST"
rm -f /mnt/lwk/bridge/lwkdev/lwk-v119.sock
```

### Cuidado operacional: zumbis de testes Wine

O container `lwk-wine-noble` usa `sleep infinity` como PID 1, que não faz
reap de processos; testes antigos acumularam milhares de zumbis e o limite
agregado `pids.max=2048` do cgroup pai quase esgotou, causando
`Cannot fork`/`Not enough memory`. Antes de uma bateria de testes, verifique:

```bash
docker top lwk-wine-noble -eo pid,ppid,stat,comm | head
```

Se houver centenas de `Z`, pare sessões Wine antigas e reinicie o container
(`docker restart lwk-wine-noble`) — o armazenamento `/mnt/lwk` é preservado.
Depois do restart, inicie um prefixo descartável novo; não rode `wineboot`
concorrente em vários prefixos no mesmo container.

## 7. Limitações e próximos passos

- `vgc.exe` real (serviço Vanguard no Wine) continua retornando
  `SERVICE_EXIT_CODE=206 (0xCE)` e não gera `CreateFile(\\.\vgk)`/IOCTL no
  fluxo observado. O canal device/IOCTL e o bridge `lwkdev` estão validados
  independentemente; o handshake usermode completo do Vanguard permanece
  pendente.
- O `DriverEntry` v1.19 e os rounds pós-load exercitados não provam execução
  infinita das threads nem entrada em partida real; o cap de rounds e o
  `exit=4` (gate legado de `D449`) são limites do harness.
- `D449`/`STATUS_SUCCESS` não são forçados por patch; os modelos devem
  continuar genéricos (PFN database, stubs por identidade de build/PDB).
- Não executar os binários/ZIPs devirtualizados de origem externa em
  `out/be_careful/`; foram apenas referência estática.

## 8. Referências internas

- `docs/lol_wine_env.md` — ambiente `/mnt/lwk` e histórico do Riot/LoL/Wine.
- `docs/threads_investigation.md` — threads pós-load, callbacks, event carry,
  validação IOCTL/Wine.
- `docs/lwk_ke_alignment.md §8.31` — PFN database e bindings v1.19.
- `proxy.md §84` — fecho 2026-12-21 com hashes, flags e artefatos.
- `/mnt/lwk/README.md` — operação do ambiente separado (snapshots, wrappers).
- `lwk-tools/lwkdev/README.md` — detalhes da ponte PE+Unixlib.

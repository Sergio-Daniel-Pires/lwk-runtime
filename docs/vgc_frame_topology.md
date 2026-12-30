# Topologia dos frames (vgc.exe — rk240)

Fonte: `lwk-tools/out/vgc_rk240_topology/vgc.frames.csv` (30.179 frames;
colunas `frame_id,parent_frame_id,depth,callsite,target,start_idx,end_idx,ret_src,return_to_observed,closed_by`).
Capture: `lwk-tools/out/vgc_long_rk/rk240.rktrace` (12.851.773 records, 14.632 blocos, 618.263 RIPs
distintos, 1 tid 4660). PE: `C:\Program Files\Riot Vanguard\vgc.exe`
(sha256 `7ea899e59a4cc0ffc2678f6bcf09b75ed6d86506b691cc0201793fd7d3264a20`, 198.551.888 B,
base `0x564700000`, guest VA `0x564700000..0x5704B750`, build 1.19.4-11+20261215.121922).
Gerado por `lwk-tools/collapse_jumps_callstack.py` a partir do RKTRACE (ver `collapse.log`, `vgc.blocks.csv`, `vgc.unique_edges.csv`, `vgc.summary.txt`, `vgc.rounds.*`).
Não confundir com `docs/frame_topology.md` (target_driver frame4-skip-10m).

Regra de leitura: **span = end_idx − start_idx**. Frames `open_at_trace_end_or_tailjmp`
têm `end_idx = 12851771` (fim da captura, **1639 frames**), então o span é **artefato** (não é
duração). O frame 0 é o root (`parent=-1`, callsite/target zero). Callsites/targets são
endereços runtime (base `0x564700000`; endereços em `0x6F026..`/`0x77DC8..` são wine/ntdll).

## Contagens gerais

- frames: **30179** (root 0 + 30178); callsites únicos: 1025; targets únicos: 728
- profundidade máxima: **1645** (cadeias longas do VMProtect/registro de log)
- frames fechados por `ret`: 28539; abertos no fim: 1639; `root`: 1

Distribuição de profundidade (buckets de 100):

| depth | frames |
|---:|---:|
| 0–99 | 1105 |
| 100–199 | 1210 |
| 200–299 | 2108 |
| 300–399 | 2444 |
| 400–499 | 2703 |
| 500–599 | 1244 |
| 600–699 | 1991 |
| 700–799 | 2474 |
| 800–899 | 2671 |
| 900–999 | 1252 |
| 1000–1099 | 1253 |
| 1100–1199 | 1833 |
| 1200–1299 | 1206 |
| 1300–1399 | 1206 |
| 1400–1499 | 2114 |
| 1500–1599 | 1932 |
| 1600–1699 | 1433 |

## Módulos dos targets

| módulo (alvo) | frames |
|---|---:|
| 0x77DC8.. (ntdll/win32u) | 17804 |
| vgc.exe | 9795 |
| 0x6F026.. (ntdll.so/wine) | 2574 |
| other | 5 |
| (zero/root) | 1 |

Faixas observadas: `vgc.exe` `0x5647xxxxx..0x5704xxxxx`; `0x6F026B/C/D..` = ntdll.so/wine;
`0x77DC8D..` = ntdll/win32u do wine; 5 frames em `0x7FFE44..` (loader).

## Frames de topo (parent_frame_id = 0)

| frame | depth | callsite | target | start_idx | end_idx | closed_by |
|---:|---:|---|---|---:|---:|---|
| 1 | 1 | `000077DC8DD1B9B9` | `000077DC8DC983A0` | 5 | 20 | ret |
| 2 | 1 | `000077DC8DB7F32B` | `000077DC8DB4F220` | 61 | 91 | ret |
| 3 | 1 | `000000056E74A6A7` | `000000056E740A70` | 199 | 277 | ret |
| 4 | 1 | `00006F026BC09238` | `00006F026BEF63F0` | 317 | 513 | ret |
| 8 | 1 | `00006F026BC0934A` | `00006F026BC09930` | 536 | 585 | ret |
| 10 | 1 | `00006F026BBF513C` | `00006F026BEF63F0` | 607 | 803 | ret |
| 14 | 1 | `00006F026BBF5277` | `00006F026BBF4C80` | 824 | 12851771 | open_at_trace_end_or_tailjmp |

## Callsites/targets mais frequentes

| count | callsite | target | módulo |
|---:|---|---|---|
| 1604 | `000000056E74A6A7` | `000000056E740A70` | vgc.exe |
| 1569 | `000077DC8DCEC8E5` | `000077DC8DC983A0` | 0x77DC8.. (ntdll/win32u) |
| 1569 | `000000056F7F4694` | `000000056E705492` | vgc.exe |
| 1569 | `000000056F7F473E` | `000000056E795EF5` | vgc.exe |
| 1569 | `000000056F7F474F` | `000000056E77F7D9` | vgc.exe |
| 1569 | `000000056E978249` | `00006F026D08F260` | 0x6F026.. (ntdll.so/wine) |
| 1569 | `00006F026D08F278` | `000077DC8DB80388` | 0x77DC8.. (ntdll/win32u) |
| 1569 | `000077DC8DB80197` | `000077DC8DB91760` | 0x77DC8.. (ntdll/win32u) |
| 1569 | `000077DC8DB91809` | `000077DC8DB4EEA0` | 0x77DC8.. (ntdll/win32u) |
| 1569 | `000077DC8DCF9802` | `000077DC8DCEC820` | 0x77DC8.. (ntdll/win32u) |
| 1569 | `000077DC8DCEC8C4` | `000077DC8DC98320` | 0x77DC8.. (ntdll/win32u) |
| 636 | `000077DC8DC60D83` | `000077DC8DC286B0` | 0x77DC8.. (ntdll/win32u) |
| 476 | `000077DC8DC48814` | `000077DC8DC28600` | 0x77DC8.. (ntdll/win32u) |
| 428 | `000000056CB64158` | `0000000564FAFB72` | vgc.exe |
| 428 | `000000056CB64161` | `000000056528BA11` | vgc.exe |
| 428 | `000000056CB64191` | `0000000564FAFB72` | vgc.exe |
| 428 | `000000056CB64201` | `000000056528BA11` | vgc.exe |
| 244 | `000077DC8DC69C97` | `000077DC8DC5EFF0` | 0x77DC8.. (ntdll/win32u) |
| 244 | `000077DC8DC6A5C9` | `000077DC8DC60D40` | 0x77DC8.. (ntdll/win32u) |
| 244 | `000077DC8DC6946B` | `000077DC8DC28590` | 0x77DC8.. (ntdll/win32u) |

## As 5 escritas de log (`callsite 0x56810E95A -> 0x5702DB6F0`)

Todas as 5 escritas do `NtWriteFile` do log (records 0/108/16/27/28/286) saem do mesmo
callsite `0x56810E95A`, alvo `0x5702DB6F0` (thunk/stub NT_WRITEFILE, ver `trace.log`:
`NT_WRITEFILE_ARGS ... q=0x56810e95e`). O 5º write (seq `12517391..12517395`) é o record
`286: 0xe00000ce` (buffer `0xca3def0`, len 0x62).

| # | frame | depth | start_idx | end_idx |
|---:|---:|---:|---:|---:|
| 1 | 4267 | 288 | 2350851 | 2350855 |
| 2 | 12557 | 682 | 5424420 | 5424424 |
| 3 | 21535 | 1138 | 8851408 | 8851412 |
| 4 | 26582 | 1484 | 11462175 | 11462179 |
| 5 | 28519 | 1585 | 12517391 | 12517395 |

### Cadeia do 5º write (frame 28519, inner → outer; 10 primeiros)

```
f28519 d1585 000000056810E95A -> 00000005702DB6F0  idx 12517391..12517395  ret
f28136 d1584 0000000565550440 -> 00000005653FD578  idx 12457150..12519225  ret
f28134 d1583 0000000565AC639F -> 00000005655503FC  idx 12453493..12519498  ret
f27957 d1582 0000000565443FEE -> 00000005655ED6B0  idx 12373468..12519539  ret
f27845 d1581 0000000565443BB8 -> 0000000564FAB6A6  idx 12332039..12521512  ret
f27844 d1580 00000005664ECC25 -> 0000000564821A20  idx 12332017..12524314  ret
f27800 d1579 000000056E978249 -> 00006F026D08F260  idx 12145814..12537565  ret
f27789 d1578 000000056E978249 -> 00006F026D08F260  idx 12139198..12851771  open_at_trace_end_or_tailjmp
f27778 d1577 000000056E978249 -> 00006F026D08F260  idx 12132582..12851771  open_at_trace_end_or_tailjmp
f27767 d1576 000000056E978249 -> 00006F026D08F260  idx 12125966..12851771  open_at_trace_end_or_tailjmp
```

Frames relevantes nessa cadeia: `f27844 d1580` `0x5664ECC25 -> 0x564821A20` cobre
`12332017..12524314` (antes do write); `f27845 d1581` `0x565443BB8 -> 0x564FAB6A6`
(`12332039..12521512`); `f27957 d1582` `0x565443FEE -> 0x5655ED6B0` (`12373468..12519539`);
`f28134 d1583` `0x565AC639F -> 0x5655503FC` (`12453493..12519498`); `f28136 d1584`
`0x565550440 -> 0x5653FD578` (`12457150..12519225`); `f28519 d1585` `0x56810E95A -> 0x5702DB6F0`
(`12517391..12517395`). No 1º write (frame 4267, depth 288) a cadeia até o topo tem 289 frames
(`f3626 d282 0x5690111A1 -> 0x564821A20`, `f3625 d281 0x5657118D6 -> 0x564E753C5`,
`f3623 d280 0x5679C1030 -> 0x56571161F`, ...).

## Maiores spans (frames fechados por `ret`)

| frame | depth | callsite | target | span (idx) |
|---:|---:|---|---|---:|
| 27800 | 1579 | `000000056E978249` | `00006F026D08F260` | 391751 |
| 20878 | 1132 | `000000056E978249` | `00006F026D08F260` | 334182 |
| 25862 | 1480 | `0000000565443BB8` | `0000000564FAB6A6` | 193675 |
| 27844 | 1580 | `00000005664ECC25` | `0000000564821A20` | 192297 |
| 11852 | 678 | `0000000565443BB8` | `0000000564FAB6A6` | 191527 |
| 27845 | 1581 | `0000000565443BB8` | `0000000564FAB6A6` | 189473 |
| 3627 | 283 | `0000000565443BB8` | `0000000564FAB6A6` | 186218 |
| 25860 | 1479 | `0000000565473B7A` | `00000005655DD62B` | 183863 |
| 20951 | 1133 | `00000005675D5BE5` | `0000000564821A20` | 168283 |
| 20952 | 1134 | `0000000565443BB8` | `0000000564FAB6A6` | 164092 |
| 25997 | 1481 | `0000000565443FEE` | `00000005655ED6B0` | 149298 |
| 11987 | 679 | `0000000565443FEE` | `00000005655ED6B0` | 147199 |

## Blocos e desobfuscados

- `vgc_rk240_topology/vgc.blocks.csv` (70 MB): blocos dinâmicos, colunas
  `block_id,name,frame_id,depth,start,end,entry_mode,entry_confidence,incoming_idx,incoming_src,incoming_kind,exit_idx,exit_src,exit_mnem,exit_op,exit_kind,exit_target,segments,internal_bridges,exact_block_ids`.
- `vgc_rk227_topology/`: `vgc.blocks.txt`, `vgc.calltree.txt`, `vgc.calltree_verbose.txt`,
  `vgc.events.csv`, `vgc.events_calltree.txt`, `vgc.flow.txt`, `vgc.summary.txt`, `vgc.frames.csv`,
  `gf_blocks.txt`, `gf_rk183_6to7m.txt`.
- `vgc_rk183_topology/`: `vgc.blocks.csv` (320 MB), `vgc.summary.txt`, `gf_blocks150.txt`
  (149 blocos desobfuscados, `gf_blocks150.meta.json`: `deobf_score=0.9732`, `clean=145/149`).
- Exemplos de VAs desobfuscados em `gf_blocks150.txt`: `0x565B6E081` (`rax = mem_rdx_n_0_32 + eax`),
  `0x56590829B` (condição `(mem[rdx+0x7d] bit7) || (rbx bit7)`), `0x568125FC7` (137 insn, VMProtect).

## Reproduzir

```text
# validar o RKTRACE
/root/.pyenv/versions/3.10.14/bin/python3.10 lwk-tools/rktrace.py lwk-tools/out/vgc_long_rk/rk240.rktrace
# regenerar topologia (ver lwk-tools/collapse_jumps_callstack.py --help)
# blocos desobfuscados: lwk-tools/engineering/griffin_fast.py
```

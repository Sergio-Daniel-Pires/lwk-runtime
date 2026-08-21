# Ultimo Output: Diff Dos Tres Modos

Foram gerados diffs normalizados em:

```text
out/address_modes/native-vs-hybrid.normalized.diff
out/address_modes/native-vs-strict.normalized.diff
```

Campos invariantes nos tres runs:

```text
driver_status       = 0xD4494E49
steps_captured      = 230149
writes              = 23728
branches            = 38299
zf_writes           = 68831
cmov_gates          = 2
iat_reads_total     = 0
candidate_value[1]  = 0x4009215EC8DC5300
candidate_value[2]  = 0x00808156314E6ACC
import identities   = 85
```

`reg_changes` variou:

```text
native = 130282
hybrid = 130084
strict = 130112
```

Tambem variaram a ordem/uso dos imports e valores de state derivados de
ponteiros/backings host. Isso ainda nao prova diferenca semantica causada pelos
modos, porque foram execucoes separadas com ASLR, stack e seeds potencialmente
diferentes. O controle necessario e repetir o mesmo modo para medir variacao
intra-modo antes de atribuir qualquer delta ao address mode.

Os logs atuais possuem aproximadamente 351-353 linhas e nao contem steps
individuais. Ainda nao existe diff das ultimas 1000 instrucoes. Para isso, o
harness precisa emitir uma janela circular dos steps finais ou captura raw
limitada ao sufixo da execucao.

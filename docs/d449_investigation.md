# Investigação do magic `0xD4494E49`

> **ESTADO ATUAL (2026-12-18): ver também §35 no final — o target retorna
> `STATUS_SUCCESS` no ambiente modelado; `D449 reached=NO`.**
> **Ver as seções P0..P7 no final deste arquivo.**
> As seções acima são o histórico evolutivo; quando houver conflito, a consolidação final vale.
>
> A tabela normativa de claims esta consolidada na secao final deste arquivo.
> Claims marcados `OBSOLETE` ou `INFERENCE` nao sao premissas.

## Objetivo

Rastrear a origem/proveniência do valor:

```text
0xD4494E49
```

Esse valor aparece como retorno final do caminho analisado:

```text
RAX/EAX = 00000000D4494E49
```

e depois é salvo pelo host em:

```asm
00007FF60F571F62 | mov dword ptr [rbp+3D9C0], eax
```

---

## Wrapper principal encontrado

O wrapper relevante está em:

```asm
0000000142CBE13C | push rbx
0000000142CBE13D | push rcx
0000000142CBE13E | push rdx
0000000142CBE13F | push r8
0000000142CBE141 | push r9
0000000142CBE143 | sub rsp,20
0000000142CBE147 | lea rbx,[142CBE0C0]
0000000142CBE14E | mov r8,rbx
0000000142CBE151 | call 142CB5E27
0000000142CBE156 | add rsp,20
0000000142CBE15A | pop r9
0000000142CBE15C | pop r8
0000000142CBE15E | pop rdx
0000000142CBE15F | pop rcx
0000000142CBE160 | test eax,eax
0000000142CBE162 | je 142CBE180
0000000142CBE164 | cmp eax,D4494E49
0000000142CBE169 | je 142CBE180
0000000142CBE16B | movsxd rax,dword ptr [rbx+28]
0000000142CBE16F | lea rax,[rax+rbx]
0000000142CBE173 | mov rax,qword ptr [rax+10]
0000000142CBE177 | mov ebx,dword ptr [rbx+5C]
0000000142CBE17A | add rax,rbx
0000000142CBE17D | pop rbx
0000000142CBE17E | jmp rax
0000000142CBE180 | pop rbx
0000000142CBE181 | ret
```

Interpretação:

```c
rbx = 0x142CBE0C0;
r8 = rbx;

eax = call_142CB5E27();

if (eax == 0)
    return eax;

if (eax == 0xD4494E49)
    return eax;

// senão calcula destino alternativo e faz jmp
jmp computed_target;
```

Conclusão local da ocorrência:

```text
O wrapper aceita explicitamente EAX == 0 ou EAX == D4494E49.
```

Logo `D4494E49` não é um crash aleatório; é um sentinel/status esperado por esse wrapper.

---

## Cadeia dinâmica até o produtor

Caminho observado:

```text
142CBE151 call 142CB5E27
142CB5E27 jmp  142D43471
142D43471 call 142CD1D41
142D43486 jmp  rax
           rax = 142D5A490
```

Portanto:

```text
142D5A490 é um bloco dinâmico alcançado via dispatcher/jmp rax.
```

---

## Confirmação de dependência KUSER_SHARED_DATA

Durante a execução, o blob tentou acessar endereços kernel-side de `KUSER_SHARED_DATA`:

```text
FFFFF78000000320
FFFFF78000000004
```

No x64dbg, esses acessos geraram exceptions `C0000005`.

Teste manual feito:

```text
FFFFF78000000320 -> 000000007FFE0320
FFFFF78000000004 -> 000000007FFE0004
```

Depois dessa tradução manual, o fluxo passou das exceptions, chegou em `142D5A490` e retornou com:

```text
RAX = 00000000D4494E49
```

Conclusão:

```text
O harness precisa traduzir KUSER_SHARED_DATA kernel-side para user-side:
FFFFF78000000000 + offset -> 000000007FFE0000 + offset
```

Esse finding também apareceu no trace com acessos a `FFFFF78000000320` e `FFFFF78000000004`.

---

## Bloco `142D5A490`: o valor já estava pronto

Em `142D5A490`, foi observado que o valor não é calculado ali. Ele já está pronto na stack.

Trecho relevante:

```asm
142D5A4EB | mov rdi, qword ptr [rsp+210]
142D5A4F3 | mov r14, qword ptr [rsp+180]
142D5A4FB | mov rax, qword ptr [rsp+C0]
142D5A503 | mov rdx, qword ptr [rsp+58]
```

Run confirmado:

```text
RSP = 0000008713DC17F0

[RSP + 0xC0]  = 0000008713DC18B0 = 00000000D4494E49
[RSP + 0x210] = 0000008713DC1A00 = 00000000D4494E49
```

Conclusão:

```text
142D5A490 apenas carrega o magic da stack.
Algum writer anterior escreveu D4494E49, mas a origem semântica global
permanece aberta; a consolidação P0-P7 fecha apenas as LIVE_ON_ENTRY roots
como fronteira efetiva e classifica o caso como TERMINAL_MODEL_GAP.
```

---

## Por que usamos `142D43471 - 0x1D8`

Inicialmente a gente precisava armar um watchpoint antes de chegar em `142D5A490`.

O problema: o endereço absoluto da stack mudava a cada execução.

Foram medidos pares de `RSP` no mesmo run:

```text
471: 0000004CB71C1C08
490: 0000004CB71C1970

471: 000000B2EA9C1D98
490: 000000B2EA9C1B00

471: 0000009F68BC2158
490: 0000009F68BC1EC0

471: 000000653A9C2048
490: 000000653A9C1DB0
```

Em todos os casos:

```text
RSP_at_142D5A490 = RSP_at_142D43471 - 0x298
```

Sabíamos que o slot do magic para `RAX` em `142D5A490` era:

```text
slot_magic_rax = RSP_at_142D5A490 + 0xC0
```

Substituindo:

```text
slot_magic_rax = (RSP_at_142D43471 - 0x298) + 0xC0
slot_magic_rax = RSP_at_142D43471 - 0x1D8
```

Por isso, quando parado em `142D43471`, a fórmula correta para o slot futuro é:

```text
slot_magic_rax = RSP - 0x1D8
```

Exemplo do run usado:

```text
RSP em 142D43471 = 000000D9109C1DC8

slot_magic_rax = 000000D9109C1DC8 - 0x1D8
               = 000000D9109C1BF0
```

Então foi colocado hardware breakpoint write/dword em:

```text
000000D9109C1BF0
```

---

## Mutação do slot `000000D9109C1BF0`

O slot final rastreado foi:

```text
slot = 000000D9109C1BF0
```

Esse slot depois seria lido em `142D5A4FB` como `[rsp+C0]`.

A sequência de writes observada foi:

```text
1) 142D30FC3:
   [slot] = 0000000142C8A000

2) 142F86B9F:
   [slot] = 6201A506CF9BD529

3) 142F5F40F:
   [slot] = 000000000000004F

4) 143068626:
   [slot] = 000000D9109C1D60

5) 1430686A5:
   [slot] = 0000000000000000

6) 1430686BB:
   [slot] = 0000000000000000

7) 1430686CE:
   [slot] = 0000000000000000

8) 142F138CD:
   [slot] = 0000000142CBE0C0

9) 142D780A8:
   [slot] = 0000000140000000

10) 14304B226:
    [slot] = 0000000142CBE0C0

11) 142E81605:
    [slot] = 00000000D4494E49
```

Interpretação:

```text
O slot não é uma variável simples de status.
Ele é usado como estado temporário/obfuscado e recebe vários valores semânticos:
- image_base: 140000000
- contexto wrapper: 142CBE0C0
- ponteiros de stack
- zero
- valores hash-like
- finalmente D4494E49
```

---

## Write final do magic

O write final encontrado foi:

```asm
0000000142E81605 | 4C:890F | mov qword ptr [rdi], r9
```

No momento:

```text
RDI = 000000D9109C1BF0
R9  = 00000000D4494E49
```

Logo:

```text
[000000D9109C1BF0] = 00000000D4494E49
```

Esse é o primeiro ponto concreto onde vimos o magic sendo escrito no slot que depois será carregado em `RAX`.

Conclusão:

```text
O produtor imediato do magic no slot final é:
142E81605 | mov [rdi], r9

Nesse ponto:
rdi aponta para o slot final
r9 contém D4494E49
```

---

## Pontos para comentar no x64dbg

### `142CBE151`

```text
calls obfuscated producer; return EAX accepted if 0 or D4494E49
```

### `142CBE164`

```text
checks magic success/sentinel D4494E49
```

### `142D5A4FB`

```text
loads final magic value from prepared stack slot [rsp+C0] into RAX
```

### `142E81605`

```text
writes final magic D4494E49 into slot later loaded by 142D5A4FB
```

---

## Estado atual da investigação

Já sabemos:

```text
Wrapper:
142CBE151 -> retorna para 142CBE156 com EAX=D4494E49

Restore final:
142D5A4FB carrega RAX de [rsp+C0]

Slot final:
slot = RSP_at_142D5A490 + C0

No run rastreado:
slot = D9109C1BF0

Write final:
142E81605 escreve R9 em [RDI]

No write final:
RDI = D9109C1BF0
R9  = D4494E49
```

A pergunta agora reduziu para:

```text
Como R9 virou D4494E49 antes de 142E81605?
```

Secundariamente:

```text
Como RDI virou o endereço do slot final D9109C1BF0?
```

Mas o principal é `R9`.

---

## Próximos passos

### Passo 1 — breakpoint em `142E81605`

Colocar breakpoint em:

```text
142E81605
```

Quando bater, verificar:

```text
R9
RDI
RSP
umas instruções antes
```

Esperado:

```text
R9  = D4494E49
RDI = slot final
```

### Passo 2 — rastrear proveniência de `R9`

A partir de `142E81605`, olhar instruções imediatamente anteriores:

```asm
142E815F9 | mov r8, rax
142E815FC | not r8
142E815FF | mov rsi, r14
142E81602 | and rsi, rbx
142E81605 | mov [rdi], r9
142E81608 | mov r9, rax
142E8160B | and r9, rsi
...
```

Atenção: `142E81608 | mov r9, rax` vem depois do write, então não explica o valor usado em `142E81605`.

Precisamos olhar para o último writer de `R9` antes de `142E81605`.

### Passo 3 — possível estratégia

No próximo run:

1. Parar em `142E81605`.
2. Confirmar `R9 = D4494E49`.
3. Fazer trace backwards manual limitado pelo bloco ou usar trace log a partir de um ponto anterior.
4. Procurar a última instrução anterior que escreveu em `R9`.

Possíveis instruções para observar:

```asm
mov r9, ...
lea r9, ...
and r9, ...
or r9, ...
xor r9, ...
add r9, ...
sub r9, ...
imul r9, ...
not r9
cmov* r9, ...
pop r9
```

### Passo 4 — melhorar o harness

No harness, adicionar ring/provenance para registradores:

```text
Quando R9 mudar:
- prev_rip
- instrução
- old_r9
- new_r9
- RSP/RAX/RBX/RCX/RDX/R8/R10/R11
```

E condição especial:

```text
if (new_r9 == 0xD4494E49)
    dump trace ring
```

Isso evitaria repetir centenas de F9 no x64dbg.

---

## Resumo mínimo para retomada

```text
1. Wrapper aceita EAX==0 ou EAX==D4494E49.
2. 142D5A490 não calcula o valor; ele carrega [rsp+C0] em RAX.
3. Em 142D5A490:
   [rsp+C0] = D4494E49.
4. Para achar o slot antes, medimos:
   RSP_490 = RSP_471 - 0x298.
5. Então:
   slot_magic = RSP_471 - 0x1D8.
6. No run rastreado:
   RSP_471 = D9109C1DC8
   slot_magic = D9109C1BF0.
7. Watchpoint em D9109C1BF0 mostrou vários writes.
8. Write final:
   142E81605 | mov [rdi], r9
   rdi = D9109C1BF0
   r9  = D4494E49.
9. Próxima pergunta:
   quem colocou D4494E49 em R9 antes de 142E81605?

---

## Atualização — origem aritmética do `D4494E49` antes de `[rsp+280]`

Depois de rastrear `R9` antes de `142E81605`, a cadeia foi refinada:

```text
142E81605 escreve R9 no slot final.
R9 já continha D4494E49.
R9 foi derivado de RCX em 142E81189–142E8119B.
RCX recebeu D4494E49 em 142E81102 via [rsp+280].
[rsp+280] foi escrito antes por 142E7EFA6.
```

### Produção de `ECX = D4494E49` em `142E81102`

Trecho:

```asm
142E810FB | imul ecx, r8d, A32125DB
142E81102 | and ecx, dword ptr [rsp+280]
142E81109 | imul rcx, rdx
```

No run observado:

```text
antes de 142E81102:
ECX = FFFFFFFF
[rsp+280] = D4494E49

após 142E81102:
ECX = D4494E49

em 142E81109:
RDX = 1
RCX continua D4494E49
```

Conclusão:

```text
142E81102 não calcula semanticamente o magic.
Ele apenas deixa passar o candidato já preparado em [rsp+280].
```

### Conversão de `RCX = D4494E49` para `R9 = D4494E49`

Trecho:

```asm
142E81189 | mov rdx, rcx
142E8118C | not rdx
142E8118F | and rcx, r9
142E81192 | not r9
142E81195 | and r9, rdx
142E81198 | not r9
142E8119B | add r9, rcx
```

No run observado:

```text
em 142E81189:
RCX = D4494E49
R9  = 0

após 142E8118F:
RCX = 0

após 142E81195:
R9 = FFFFFFFF2BB6B1B6

após 142E81198:
R9 = D4494E49

após 142E8119B:
R9 = D4494E49
```

Conclusão:

```text
O produtor imediato de R9=D4494E49 é 142E81198 | not r9.
Mas a origem semântica anterior é RCX=D4494E49, produzido por [rsp+280].
```

---

## Relação de stack para rastrear `[rsp+280]` e `[rsp+E8]`

Foi medida a relação entre os frames:

```text
RSP_490  = RSP_471  - 0x298
RSP_1102 = RSP_490  - 0x688
RSP_1102 = RSP_471  - 0x920
```

Logo, quando parado em `142D43471`, os slots futuros de `142E81102` / `142E810A6` são:

```text
slot_candidate = [rsp+280] em 142E81102
               = RSP_471 - 0x920 + 0x280
               = RSP_471 - 0x6A0

slot_flag      = [rsp+E8] em 142E810A6
               = RSP_471 - 0x920 + 0xE8
               = RSP_471 - 0x838
```

Uso correto:

```text
Se parado em 142D43471:
  slot_candidate = RSP - 0x6A0
  slot_flag      = RSP - 0x838

Se parado em 142E81102:
  slot_candidate = RSP + 0x280
  slot_flag      = RSP + 0xE8
```

Atenção:

```text
Endereços absolutos de stack mudam a cada run.
Não reutilizar endereços absolutos sem recalcular pelo RSP do run atual.
```

---

## Write de `[rsp+280] = D4494E49`

O write real do candidato foi encontrado em:

```asm
142E7EFA6 | mov qword ptr [rsp+280], r8
```

No run que bateu no write correto:

```text
RSP = 000000075FBC1598
[RSP+280] = 000000075FBC1818
R8  = 00000000D4494E49
```

Logo:

```text
142E7EFA6 escreve o candidato D4494E49 no slot que depois será lido por 142E81102.
```

### Bloco aritmético que produz `R8 = D4494E49`

Trecho crítico:

```asm
142E7EF78 | mov r9, qword ptr [rsp+178]
142E7EF80 | and rdx, r9
142E7EF83 | not rdx
142E7EF86 | not r9
142E7EF89 | and r9, r15
142E7EF8C | not r9
142E7EF8F | and r9, rdx
142E7EF92 | mov r8, DC5738802E42BD99
142E7EF9C | imul r8, r9
142E7EFA0 | add r8, rcx
142E7EFA3 | add r8, rax
142E7EFA6 | mov [rsp+280], r8
```

Trace da ocorrência correta:

```text
cip=142E7EF78 | mov r9,[rsp+178]
  RAX=5C9763E297233F15
  RCX=4156859B08D83F8D
  RDX=8121BEC5C54CBF3F
  R8 =0
  R9 =4040
  RSI=8121BEC5C54CBF3F
  R15=7EDE413A3AB340C0

cip=142E7EF80 | and rdx,r9
  R9=0

cip=142E7EF83 | not rdx
  RDX=0

cip=142E7EF86 | not r9
  RDX=FFFFFFFFFFFFFFFF

cip=142E7EF89 | and r9,r15
  R9=FFFFFFFFFFFFFFFF

cip=142E7EF8C | not r9
  R9=7EDE413A3AB340C0

cip=142E7EF8F | and r9,rdx
  R9=8121BEC5C54CBF3F

cip=142E7EF92 | mov r8, DC5738802E42BD99

cip=142E7EF9C | imul r8,r9
  R8=62121683344DCFA7

cip=142E7EFA0 | add r8,rcx
  R8=A3689C1E3D260F34

cip=142E7EFA3 | add r8,rax
  R8=D4494E49

cip=142E7EFA6 | mov [rsp+280],r8
  R8=D4494E49
```

Interpretação aritmética:

```text
R9_final = RSI nesse caso específico.

R8 = 0xDC5738802E42BD99 * R9
R8 = R8 + RCX
R8 = R8 + RAX
R8 = D4494E49  (aritmética modulo 2^64)
```

Com os operandos observados:

```text
RAX = 5C9763E297233F15
RCX = 4156859B08D83F8D
RSI = 8121BEC5C54CBF3F
R9  = 8121BEC5C54CBF3F
```

Conclusão:

```text
D4494E49 não nasceu de uma constante direta nesse bloco.
Ele é o resultado de uma combinação aritmética ofuscada envolvendo RAX, RCX e RSI/R9.
```

Esses três valores grandes devem ser tratados como estados/acumuladores obfuscados, não como status legíveis. O próximo objetivo não é interpretar o número em si, mas rastrear a proveniência de RAX, RCX e RSI para descobrir quais leituras/predicados de ambiente alimentaram essa combinação.

---

## Interpretação atual: por que `D4494E49` e não `0`?

O wrapper aceita explicitamente dois retornos:

```text
0
D4494E49
```

No caminho observado, o blob preparou operandos tais que:

```text
0xDC5738802E42BD99 * RSI + RCX + RAX == D4494E49  (mod 2^64)
```

Portanto, a diferença entre retornar `0` e retornar `D4494E49` provavelmente não está no bloco final, mas nos valores anteriores de:

```text
RAX
RCX
RSI/R9
```

Hipótese de trabalho:

```text
Esses valores são accumulators/hash states de uma cadeia de predicados de ambiente.
Alguma diferença no ambiente/harness/stubs/KUSER_SHARED_DATA alimenta esses estados e faz a combinação final cair em D4494E49 em vez de 0.
```

Importante:

```text
O objetivo não é bypassar forçando R8=0.
O objetivo é descobrir qual predicado ambiental fez os acumuladores caírem na combinação D4494E49.
```

---

## Próximos passos a partir daqui

### Pergunta principal nova

```text
De onde vieram os operandos que produzem D4494E49?
```

Operandos-alvo na entrada do bloco `142E7EF78`:

```text
RAX = 5C9763E297233F15
RCX = 4156859B08D83F8D
RSI = 8121BEC5C54CBF3F
R15 = 7EDE413A3AB340C0
[rsp+178] = 0 nessa ocorrência
```

Prioridade sugerida:

```text
1. RAX — entra na soma final em 142E7EFA3.
2. RCX — entra na soma em 142E7EFA0.
3. RSI/R9 — multiplica a constante em 142E7EF9C.
```

Estratégia recomendada:

```text
1. Parar na ocorrência correta de 142E7EF78/142E7EFA6.
2. Confirmar que ela é a ocorrência correta por r8==D4494E49 em 142E7EFA6.
3. A partir daí, rastrear para trás a última escrita de RAX, RCX e RSI antes de 142E7EF78.
4. Se vierem de stack slots, converter esses slots para offsets relativos ao frame estável e colocar HWBP write filtrado.
5. Se vierem de leituras ambientais/stubs/KUSER_SHARED_DATA, investigar esse predicado como possível detector de “não kernel legítimo”.
```

Filtro útil para ocorrência correta:

```text
Break/trace em 142E7EFA6 com condição:
r8 == D4494E49
```

Quando bater:

```text
Salvar RAX, RCX, RSI, R9, R15, RSP, [rsp+178], [rsp+280].
```

# Investigação do magic `0xD4494E49` — estado atualizado

## Objetivo

Rastrear a origem/proveniência do valor:

```text
0xD4494E49
```

Esse valor aparece como retorno final do caminho analisado:

```text
RAX/EAX = 00000000D4494E49
```

e depois é salvo pelo host em:

```asm
00007FF60F571F62 | mov dword ptr [rbp+3D9C0], eax
```

---

# 1. Wrapper principal encontrado

Wrapper relevante:

```asm
0000000142CBE13C | push rbx
0000000142CBE13D | push rcx
0000000142CBE13E | push rdx
0000000142CBE13F | push r8
0000000142CBE141 | push r9
0000000142CBE143 | sub rsp,20
0000000142CBE147 | lea rbx,[142CBE0C0]
0000000142CBE14E | mov r8,rbx
0000000142CBE151 | call 142CB5E27
0000000142CBE156 | add rsp,20
0000000142CBE15A | pop r9
0000000142CBE15C | pop r8
0000000142CBE15E | pop rdx
0000000142CBE15F | pop rcx
0000000142CBE160 | test eax,eax
0000000142CBE162 | je 142CBE180
0000000142CBE164 | cmp eax,D4494E49
0000000142CBE169 | je 142CBE180
0000000142CBE16B | movsxd rax,dword ptr [rbx+28]
0000000142CBE16F | lea rax,[rax+rbx]
0000000142CBE173 | mov rax,qword ptr [rax+10]
0000000142CBE177 | mov ebx,dword ptr [rbx+5C]
0000000142CBE17A | add rax,rbx
0000000142CBE17D | pop rbx
0000000142CBE17E | jmp rax
0000000142CBE180 | pop rbx
0000000142CBE181 | ret
```

Interpretação:

```c
rbx = 0x142CBE0C0;
r8 = rbx;

eax = call_142CB5E27();

if (eax == 0)
    return eax;

if (eax == 0xD4494E49)
    return eax;

// senão calcula destino alternativo e faz jmp
jmp computed_target;
```

Conclusão:

```text
O wrapper aceita explicitamente EAX == 0 ou EAX == D4494E49.
```

Logo `D4494E49` não é crash aleatório; é um sentinel/status esperado pelo wrapper.

---

# 2. Cadeia dinâmica até o retorno final

Caminho observado:

```text
142CBE151 call 142CB5E27
142CB5E27 jmp  142D43471
142D43471 call 142CD1D41
142D43486 jmp  rax
           rax = 142D5A490
```

Portanto:

```text
142D5A490 é um bloco dinâmico alcançado via dispatcher/jmp rax.
```

---

# 3. Confirmação de dependência em KUSER_SHARED_DATA

Durante a execução, o blob tentou acessar endereços kernel-side de `KUSER_SHARED_DATA`:

```text
FFFFF78000000320
FFFFF78000000004
```

No x64dbg, esses acessos geraram exceptions `C0000005`.

Teste manual feito:

```text
FFFFF78000000320 -> 000000007FFE0320
FFFFF78000000004 -> 000000007FFE0004
```

Depois dessa tradução manual, o fluxo passou das exceptions, chegou em `142D5A490` e retornou com:

```text
RAX = 00000000D4494E49
```

Conclusão:

```text
O harness precisa traduzir KUSER_SHARED_DATA kernel-side para user-side:
FFFFF78000000000 + offset -> 000000007FFE0000 + offset
```

---

# 4. Bloco `142D5A490`: o valor já estava pronto

Em `142D5A490`, foi observado que o valor não é calculado ali. Ele já está pronto na stack.

Trecho relevante:

```asm
142D5A4EB | mov rdi, qword ptr [rsp+210]
142D5A4F3 | mov r14, qword ptr [rsp+180]
142D5A4FB | mov rax, qword ptr [rsp+C0]
142D5A503 | mov rdx, qword ptr [rsp+58]
```

Run confirmado:

```text
RSP = 0000008713DC17F0

[RSP + 0xC0]  = 0000008713DC18B0 = 00000000D4494E49
[RSP + 0x210] = 0000008713DC1A00 = 00000000D4494E49
```

Conclusão:

```text
142D5A490 apenas carrega o magic da stack.
O produtor real escreveu D4494E49 antes.
```

---

# 5. Por que usamos `142D43471 - 0x1D8`

Inicialmente a gente precisava armar um watchpoint antes de chegar em `142D5A490`.

O problema: o endereço absoluto da stack mudava a cada execução.

Foram medidos pares de `RSP` no mesmo run:

```text
471: 0000004CB71C1C08
490: 0000004CB71C1970

471: 000000B2EA9C1D98
490: 000000B2EA9C1B00

471: 0000009F68BC2158
490: 0000009F68BC1EC0

471: 000000653A9C2048
490: 000000653A9C1DB0
```

Em todos os casos:

```text
RSP_at_142D5A490 = RSP_at_142D43471 - 0x298
```

Sabíamos que o slot do magic para `RAX` em `142D5A490` era:

```text
slot_magic_rax = RSP_at_142D5A490 + 0xC0
```

Substituindo:

```text
slot_magic_rax = (RSP_at_142D43471 - 0x298) + 0xC0
slot_magic_rax = RSP_at_142D43471 - 0x1D8
```

Por isso, quando parado em `142D43471`, a fórmula correta para o slot futuro é:

```text
slot_magic_rax = RSP - 0x1D8
```

Exemplo do run usado:

```text
RSP em 142D43471 = 000000D9109C1DC8

slot_magic_rax = 000000D9109C1DC8 - 0x1D8
               = 000000D9109C1BF0
```

Foi colocado hardware breakpoint write/dword em:

```text
000000D9109C1BF0
```

---

# 6. Mutação do slot final `000000D9109C1BF0`

Esse slot depois seria lido em `142D5A4FB` como `[rsp+C0]`.

Sequência de writes observada:

```text
1) 142D30FC3:
   [slot] = 0000000142C8A000

2) 142F86B9F:
   [slot] = 6201A506CF9BD529

3) 142F5F40F:
   [slot] = 000000000000004F

4) 143068626:
   [slot] = 000000D9109C1D60

5) 1430686A5:
   [slot] = 0000000000000000

6) 1430686BB:
   [slot] = 0000000000000000

7) 1430686CE:
   [slot] = 0000000000000000

8) 142F138CD:
   [slot] = 0000000142CBE0C0

9) 142D780A8:
   [slot] = 0000000140000000

10) 14304B226:
    [slot] = 0000000142CBE0C0

11) 142E81605:
    [slot] = 00000000D4494E49
```

Interpretação:

```text
O slot não é uma variável simples de status.
Ele é usado como estado temporário/obfuscado e recebe vários valores semânticos:
- image_base: 140000000
- contexto wrapper: 142CBE0C0
- ponteiros de stack
- zero
- valores hash-like
- finalmente D4494E49
```

---

# 7. Write final no slot que será lido por `142D5A490`

O write final encontrado foi:

```asm
0000000142E81605 | 4C:890F | mov qword ptr [rdi], r9
```

No momento:

```text
RDI = 000000D9109C1BF0
R9  = 00000000D4494E49
```

Logo:

```text
[000000D9109C1BF0] = 00000000D4494E49
```

Esse é o ponto concreto onde o magic é escrito no slot que depois será carregado por `142D5A4FB`.

Conclusão:

```text
O produtor imediato do magic no slot final é:
142E81605 | mov [rdi], r9

Nesse ponto:
rdi aponta para o slot final
r9 contém D4494E49
```

---

# 8. Cadeia entre SGM output e write final

A cadeia conhecida depois do SGM é:

```text
142E7EFA6 escreve [rsp+280] = R8
↓
142E81102 consome [rsp+280]
↓
RCX vira D4494E49
↓
R9 vira D4494E49
↓
142E81605 escreve R9 no slot final
↓
142D5A490 lê [rsp+C0]
↓
wrapper recebe EAX = D4494E49
```

Ponto importante:

```asm
142E81102 | and ecx, dword ptr [rsp+280]
```

No run bom:

```text
ECX antes = FFFFFFFF
[rsp+280] = D4494E49
ECX depois = D4494E49
```

Depois, a sequência em torno de `142E81189–142E8119B` propaga/constrói `R9 = D4494E49`, que depois é usado em:

```asm
142E81605 | mov [rdi], r9
```

---

# 9. StatusGateMixer / SGM

Entrada principal do SGM:

```asm
0000000142E7CE6F | 41:57 | push r15 | StatusGateMixer
```

A cauda importante do SGM:

```asm
0000000142E7EF92 | 49:B8 99BD422E803857DC | mov r8,DC5738802E42BD99
0000000142E7EF9C | 4D:0FAFC1              | imul r8,r9
0000000142E7EFA0 | 49:01C8                | add r8,rcx
0000000142E7EFA3 | 49:01C0                | add r8,rax
0000000142E7EFA6 | 4C:898424 80020000     | mov qword ptr [rsp+280],r8
```

Fórmula:

```text
R8 = 0xDC5738802E42BD99 * R9 + RCX + RAX mod 2^64
```

---

# 10. Callers diretos do SGM

Busca de referências para `142E7CE6F` encontrou três jumps diretos no binário:

```asm
0000000142D444D0 | jmp 142E7CE6F
0000000142D2B075 | jmp 142E7CE6F
0000000142CFF61E | jmp 142E7CE6F
```

Mas, no caminho/run atual, só foram observadas duas execuções do SGM:

```text
SGM#1 = 142D444D0 -> 142E7CE6F
SGM#2 = 142D2B075 -> 142E7CE6F
```

O terceiro caller:

```text
142CFF61E -> 142E7CE6F
```

é referência estática existente no binário, mas não foi executada nesse caminho. Se ele fosse executado nessa run, haveria SGM#3.

---

# 11. SGM não é chamado por `call`, mas por `jmp`

Os wrappers entram no SGM com:

```asm
jmp 142E7CE6F
```

não com:

```asm
call 142E7CE6F
```

Isso explica por que, ao parar em:

```asm
142E7CE6F | push r15
```

o topo da stack não parecia um return address normal.

Conclusão:

```text
SGM participa de fluxo obfuscado/dispatcher/tail-jump.
Não é uma função C normal com call/ret convencional.
```

---

# 12. SGM#1

Caller/wrapper do SGM#1:

```asm
142D443F1 | sub rsp,60
...
142D444BC | call 142CB563E
142D444C1 | mov [rsp+128], rax
142D444C9 | add rsp,60
142D444D0 | jmp 142E7CE6F
```

Observação sobre “frame temporário”:

```text
142D443F1 faz sub rsp,60, abrindo 0x60 bytes temporários na stack.
Ele usa esse espaço para copiar/preparar valores.
Depois faz add rsp,60 antes de pular para o SGM.
Ou seja, ele prepara estado temporariamente, mas entra no SGM com o RSP restaurado.
```

Entrada do SGM#1 no `push r15`:

```text
RAX = 0000000000000000
RCX = 0000000142CBE0C0
RDX = 00000000000000CC
R8  = 0000000142CBE0C0
R9  = 0000000142C29000
R10 = 0000000142D443F1
```

`R10 = 142D443F1` é importante: ele aponta para o início do wrapper/callsite do SGM#1.

Cauda do SGM#1 em `142E7EFA6`:

```text
RAX = 6ADEA66DD14FB372
RBX = 80B13686AD02C4ED
RCX = 4BC6BDC9CBC210BC
RDX = FFFFFFFFFFFFFFFF
RBP = 7F4EC97952FD3B12
RSP = 00000058451C16D8
RSI = FFFFFFF34A226F34
RDI = 0090000208020400
R8  = 7EDE41365B279E42
R9  = FFFFFFF34A226F34
R10 = 7E4E413042200A00
R11 = 0000000000000000
R12 = FE6F77B0E6204AAD
R13 = 8121BEC5B505F1FF
R14 = 81B1BECBBCDF75BF
R15 = 0000000CB5DD90CB
RIP = 0000000142E7EFA6
```

Conclusão sobre SGM#1:

```text
SGM#1 não gera D4494E49.
Em 142E7EFA6, R8 = 7EDE41365B279E42.
```

---

# 13. SGM#2

Caller imediato observado:

```asm
142D2B075 | jmp 142E7CE6F
```

Antes de entrar no SGM#2, foi observado que `D4494E49` já estava vivo em registradores/estado:

```text
RAX = 00000000D4494E49
RDX = 00000000D4494E49
RCX = 0000000142CBE0C0
R8  = 0000000142CBE13C
R9  = 0000000000000000
```

Isso é um finding central:

```text
O SGM#2 recebe D4494E49 em RAX/RDX antes de sua cauda aritmética gerar D4494E49 de novo.
```

Cauda do SGM#2 em `142E7EFA6`:

```text
RAX = 05C9763E297233F15
RBX = 80B13686AD02C4ED
RCX = 4156859B08D83F8D
RDX = FFFFFFFFFFFFFFFF
RBP = 7F4EC97952FD3B12
RSP = 00000058451C16D8
RSI = 8121BEC5C54CBF3F
RDI = 0000000084000409
R8  = 00000000D4494E49
R9  = 8121BEC5C54CBF3F
R10 = 0000000040480A00
R11 = 0000000000000000
R12 = 80B13686694A8AA4
R13 = 81B1BEC73907F1F6
R14 = FFFFFFFFBFB7B5BF
R15 = 7EDE413A3AB340C0
RIP = 0000000142E7EFA6
```

Conclusão sobre SGM#2:

```text
SGM#2 é o hit que gera/materializa oficialmente D4494E49 em [rsp+280].
```

Na cauda:

```text
R8 = DC5738802E42BD99 * R9 + RCX + RAX mod 2^64
```

Com:

```text
R9  = 8121BEC5C54CBF3F
RCX = 4156859B08D83F8D
RAX = 05C9763E297233F15
```

resultado:

```text
R8 = 00000000D4494E49
```

---

# 14. Ponto importante: D49 já entra no SGM#2

Embora o SGM#2 gere/materialize `D4494E49` em `[rsp+280]`, ele não “descobre” esse valor do nada.

Na entrada do SGM#2:

```text
RAX = D4494E49
RDX = D4494E49
```

Na cauda do SGM#2:

```text
RAX = 05C9763E297233F15
RCX = 4156859B08D83F8D
R9  = 8121BEC5C54CBF3F
R8  = D4494E49
```

Conclusão corrigida:

```text
O SGM#2 recebe D4494E49 como parte do estado de entrada em RAX/RDX.
Dentro do SGM#2, RAX é destruído/transformado/carregado de outro lugar.
Na cauda, o SGM#2 calcula um novo R8 que também vira D4494E49.
```

Hipótese forte:

```text
D49 em RAX/RDX na entrada pode ser candidato/valor esperado/estado já vivo.
D49 em R8/[rsp+280] na saída é o valor recomputado/normalizado pelo SGM#2.
```

Portanto, existem duas perguntas diferentes:

```text
1. Quem colocou D4494E49 em RAX/RDX antes do SGM#2?
2. Como o SGM#2 transforma seu estado interno para recomputar D4494E49 em R8?
```

---

# 15. Trace novo antes do SGM#2: slot-array

Foi observado antes do SGM#2:

```asm
142E1CF22 | mov rax, qword ptr [rsp+118]
142E1CF2A | mov rax, qword ptr [rsp+rax+4C8]
142E1CF32 | mov qword ptr [rsp+260], rax
```

No run analisado:

```text
em 142E1CF22:
RAX recebe índice/offset, exemplo 0x150

em 142E1CF2A:
RAX = [rsp + rax + 0x4C8]
RAX vira D4494E49
```

Exemplo daquele momento:

```text
RSP = 57A49C0F48
index = 0x150
addr = RSP + 0x150 + 0x4C8
addr = RSP + 0x618
addr = 57A49C1560
[57A49C1560] = D4494E49
```

Correção importante:

```text
57A49C1560 é endereço efetivo daquele run/momento, não constante global.
O padrão estável é:
addr = rsp + index + 0x4C8
```

E também:

```text
142E1CF2A não escreve D49 em memória.
Ele lê D49 do slot-array para RAX.
```

Interpretação atual:

```text
Esse trace mostra que D4494E49 já circulava em um slot-array antes da entrada/cauda do SGM#2.
Isso não invalida o cálculo do SGM#2.
Mostra que D49 também existe como estado/candidato antes da recomputação oficial em [rsp+280].
```

---

# 16. Busca estática por constantes

Foi tentado procurar no x64dbg por constantes/immediates:

```text
D4494E49
8121BEC5C54CBF3F
7EDE413A3AB340C0
4156859B08D83F8D
05C9763E297233F15
```

Nada relevante foi encontrado.

A constante da fórmula do SGM apareceu:

```text
DC5738802E42BD99
```

em:

```asm
142E7EF92 | mov r8, DC5738802E42BD99
```

Observação sobre `Ctrl+B`:

```text
Buscar bytes do endereço absoluto 0000000142E7CE6F não encontra necessariamente os jumps,
porque jmp direto usa deslocamento relativo, não endereço absoluto completo.

Exemplo:
jmp 142E7CE6F normalmente vira E9 xx xx xx xx.
```

Observação sobre a busca da constante `DC5738802E42BD99`:

```text
Buscar só os bytes do immediate:
99 BD 42 2E 80 38 57 DC

pode cair no meio da instrução, em 142E7EF94, aparecendo como cdq.
O início correto da instrução é 142E7EF92:

49 B8 99 BD 42 2E 80 38 57 DC
mov r8, DC5738802E42BD99
```

Conclusão da busca estática:

```text
D4494E49 e os operands finais não parecem estar como constantes diretas no binário.
A constante fixa conhecida é a constante multiplicativa do SGM:
DC5738802E42BD99.
```

---

# 17. Estado atual corrigido

Já sabemos:

```text
1. Wrapper aceita EAX == 0 ou EAX == D4494E49.

2. 142D5A490 não calcula o valor; ele carrega [rsp+C0] em RAX.

3. O slot final foi rastreado por:
   slot_magic = RSP_at_142D43471 - 0x1D8.

4. O write final no slot lido por 142D5A490 é:
   142E81605 | mov [rdi], r9
   com rdi = slot_final
   e r9 = D4494E49.

5. Antes de 142E81605, o D49 vem da cadeia:
   SGM#2 -> [rsp+280] -> 142E81102 -> RCX/R9 -> 142E81605.

6. O SGM tem três callers diretos no binário:
   142D444D0
   142D2B075
   142CFF61E

7. Na run atual, só dois foram executados:
   SGM#1 = 142D444D0
   SGM#2 = 142D2B075

8. SGM#1 não gera D49:
   em 142E7EFA6, R8 = 7EDE41365B279E42.

9. SGM#2 gera/materializa D49:
   em 142E7EFA6, R8 = 00000000D4494E49.

10. O SGM#2 entra com D49 em RAX/RDX, mas na cauda RAX já virou outro valor:
    entrada: RAX/RDX = D4494E49
    cauda:   RAX = 05C9763E297233F15

11. Portanto, D49 existe antes do SGM#2 como estado/candidato, e o SGM#2 recomputa/materializa D49 oficialmente em [rsp+280].
```

---

# 18. Perguntas abertas

## Pergunta A — origem pré-SGM#2 de D49

```text
Quem colocou D4494E49 em RAX/RDX antes do jmp 142D2B075 -> 142E7CE6F?
```

Ponto relacionado já visto:

```asm
142E1CF2A | mov rax, [rsp+rax+4C8]
```

Esse load trouxe `D4494E49` de um slot-array para `RAX`.

A pergunta vira:

```text
Quem escreveu D4494E49 nesse slot-array antes de 142E1CF2A?
```

## Pergunta B — operands finais dentro do SGM#2

Na cauda do SGM#2, os operands que geram D49 são:

```text
R9  = 8121BEC5C54CBF3F
RCX = 4156859B08D83F8D
RAX = 05C9763E297233F15
```

Pergunta:

```text
Dentro do SGM#2, quais instruções produzem esses três valores antes de 142E7EF92?
```

Especialmente:

```text
R15 = 7EDE413A3AB340C0
R9  = 8121BEC5C54CBF3F
```

pois:

```text
R9 = ~R15
```

Então há forte chance de `R9` ter sido produzido por uma operação tipo `not`/máscara envolvendo `R15`.

---

# 19. Próximos passos recomendados

## Passo 1 — não repetir o que já foi feito

Não precisa refazer:

```text
- procurar callers diretos do SGM
- registrar entrada do SGM#1
- registrar entrada do SGM#2
- provar que SGM#1 não gera D49
- provar que SGM#2 gera D49
- procurar D49 como constant direta
```

Tudo isso já está feito.

## Passo 2 — rastrear o D49 que entra em RAX/RDX antes do SGM#2

Alvo:

```asm
142E1CF2A | mov rax, [rsp+rax+4C8]
```

Quando esse load trouxer D49:

```text
addr = rsp + rax + 0x4C8
value = [addr] = D4494E49
```

Próximo passo:

```text
Colocar hardware breakpoint on write nesse addr do run atual.
Rerodar/voltar antes.
Descobrir quem escreveu D4494E49 nesse slot-array.
```

Importante:

```text
addr absoluto muda por run.
O padrão é rsp + index + 0x4C8, não um endereço fixo.
```

## Passo 3 — rastrear operands finais do SGM#2

Fazer Run Trace interno do SGM#2, de:

```text
142E7CE6F
```

até:

```text
142E7EFA6
```

Logar:

```text
{p:cip} {i:cip} rax={rax} rcx={rcx} r9={r9} r15={r15} r8={r8} rsp={rsp}
```

Procurar no trace a primeira aparição/última mudança antes da cauda para:

```text
r9  = 8121BEC5C54CBF3F
rcx = 4156859B08D83F8D
rax = 05C9763E297233F15
```

Prioridade:

```text
1. R9 = 8121BEC5C54CBF3F
2. RCX = 4156859B08D83F8D
3. RAX = 05C9763E297233F15
```

Começar por `R9`, porque:

```text
R15 = 7EDE413A3AB340C0
R9  = 8121BEC5C54CBF3F
R9  = ~R15
```

## Passo 4 — decidir qual linha de investigação vem primeiro

Existem duas linhas válidas:

```text
Linha 1:
Rastrear quem colocou D49 em RAX/RDX antes do SGM#2.

Linha 2:
Rastrear como o SGM#2 calcula os operands finais que recomputam D49.
```

Recomendação:

```text
Começar pela Linha 1 se o objetivo for saber de onde veio o D49 inicial/candidato.

Começar pela Linha 2 se o objetivo for entender o contrato interno do SGM#2 e por que a recomputação bate em D49.
```

No estado atual, a linha mais natural é:

```text
Rastrear o D49 pré-SGM#2 no slot-array de 142E1CF2A.
```

Porque isso explica por que `RAX/RDX = D4494E49` já entram no SGM#2.

---

# 20. Resumo mínimo para abrir novo chat

```text
Estamos rastreando o magic/status D4494E49.

O wrapper em 142CBE13C aceita EAX == 0 ou EAX == D4494E49.

142D5A490 não calcula o magic; ele lê [rsp+C0] para RAX.

O slot final foi rastreado por:
slot_magic = RSP_at_142D43471 - 0x1D8.

No run rastreado, o slot final era D9109C1BF0.

O write final nesse slot foi:
142E81605 | mov [rdi], r9
com rdi = slot_final
e r9 = D4494E49.

A cadeia antes disso:
SGM#2 em 142E7EFA6 escreve [rsp+280] = D4494E49.
Depois 142E81102 consome [rsp+280].
Depois o valor vira RCX/R9.
Depois 142E81605 escreve R9 no slot final.

SGM começa em:
142E7CE6F | push r15

Cauda relevante:
142E7EF92 mov r8, DC5738802E42BD99
142E7EF9C imul r8,r9
142E7EFA0 add r8,rcx
142E7EFA3 add r8,rax
142E7EFA6 mov [rsp+280],r8

Fórmula:
R8 = DC5738802E42BD99 * R9 + RCX + RAX mod 2^64

Callers diretos encontrados:
142D444D0 -> SGM
142D2B075 -> SGM
142CFF61E -> SGM

Na run atual só executaram:
SGM#1 = 142D444D0
SGM#2 = 142D2B075

SGM#1 não gera D49:
em 142E7EFA6, R8 = 7EDE41365B279E42.

SGM#2 gera/materializa D49:
em 142E7EFA6:
RAX = 05C9763E297233F15
RCX = 4156859B08D83F8D
R9  = 8121BEC5C54CBF3F
R8  = 00000000D4494E49

Detalhe importante:
SGM#2 já entra com D49 em RAX/RDX:
RAX = D4494E49
RDX = D4494E49
mas na cauda RAX virou 05C9763E297233F15.
Então D49 existe antes do SGM#2 como estado/candidato, e SGM#2 recomputa/materializa D49 em [rsp+280].

Trace antes do SGM#2 mostrou:
142E1CF22 mov rax, [rsp+118]
142E1CF2A mov rax, [rsp+rax+4C8]
Nesse load, RAX virou D4494E49.
Logo D49 foi lido de um slot-array:
addr = rsp + index + 0x4C8.
O endereço absoluto muda por run.

Busca estática:
D4494E49 e operands finais não aparecem como constantes diretas.
A constante DC5738802E42BD99 aparece no SGM.

Próximo passo:
rastrear quem escreveu D4494E49 no slot-array lido por 142E1CF2A,
ou rastrear dentro do SGM#2 quem produz:
R9  = 8121BEC5C54CBF3F
RCX = 4156859B08D83F8D
RAX = 05C9763E297233F15.
```

## Atualização — produtor pré-SGM2 de D449 em `14304DCED..14304DD5A`

Foi encontrado um bloco antes da entrada da SGM#2 que gera `D4494E49` em registradores, especialmente `RCX`, `R9` e `RDX`.

Trecho crítico:

```asm
14304DCD0 mov r8, [rsp+138]
14304DCD8 imul rax, r8
...
14304DD2F imul ecx, r8d, FA92D35B
14304DD36 imul rcx, qword ptr [rsp+D8]
14304DD3F mov r11, rcx
14304DD4E and r9, rcx
14304DD51 mov rdx, rax
14304DD54 and rdx, r9
No run observado:

R8  = 7E18C490A1AECA2B
R8D = A1AECA2B

A1AECA2B * FA92D35B mod 2^32 = D4494E49

Logo:

14304DD2F produz ECX = D4494E49

Em seguida:

14304DD36 mantém RCX = D4494E49

Isso indica que:

[rsp+D8] = 1

ou algum valor multiplicativo que preserva D4494E49.

Depois o valor é propagado:

14304DD4E:
R9 = D4494E49

14304DD54:
RDX = D4494E49

Conclusão:

Esse bloco é um produtor pré-SGM2 de D4494E49.

Antes, já sabíamos que a SGM#2 entrava com:
RAX = D4494E49
RDX = D4494E49

Agora temos um candidato forte para explicar pelo menos o RDX=D4494E49 antes de 142D2B061/142D2B075.

---

# CONSOLIDAÇÃO FINAL (P0..P3.2)

> Esta seção é o estado atual unificado. As seções acima são o histórico evolutivo.
> Quando houver conflito, esta seção é a que vale.

## 1. O que é o D4494E49

`D4494E49` é o **status/retorno de erro esperado pelo wrapper** `142CBE13C`.

```c
eax = call_142CB5E27();
if (eax == 0)              return eax;  // ok
if (eax == 0xD4494E49)     return eax;  // sentinel aceito
jmp computed_target;                     // outro caminho
```

O caminho de aceite `142CBE180 (pop rbx; ret)` **nunca é executado** no trace
(0 hits). Toda execução converge ao retorno de erro.

## 2. Caminho dinâmico canônico observado

```
wrapper 142CBE151 --call--> 142CB5E27 --jmp--> 142D43471 (bootstrap)
  142D43481 --call--> 142CD1D41  (FirstValidationDispatchEngine; trace começa aqui)
  142CD1D41 --jmp rax--> 142D30ECC  (dispatcher)
  ... loop dispatch 143065E12..142F13B71 (62x, transformador/acumulador de estado) ...
  SGM#1:  142D444D0 --jmp--> 142E7CE6F   (idx 644181, estado base)
  SGM#1 saída: 142E81693 jmp r9 -> 142D68DDE  (idx 648423)
  bloco de computação 14304A724 (idx 648424..652313)
     -> fabrica D4494E49 em 14304DD2F (idx 650428)
     -> 14304C41D jmp rdx -> 142D2AF96
  142D2AF96 prepara estado, 142D2B075 --jmp--> 142E7CE6F  (SGM#2, idx 674629)
  SGM#2 saída: 142E81693 jmp r9 -> 142D5A47D  (idx 678872)
  142D5A47D -> 142D5A48F ret -> 142D43486 jmp rax -> 142D5A490 (terminal, fora do trace)
  wrapper recebe EAX = D4494E49, cmp em 142CBE164
```

**O trace é um "meio cortado":** começa em 142CD1D41 (idx 0) e termina em
`142D43486 jmp rax` com `rax=142D5A490` (idx 678879). O `cmp eax,D4494E49` e o
`ret` final estão fora do trace.

## 3. Cadeia de valor (o "como" — resolvida e validada)

```
280648494CCB1BB2  gen1 mixer @142E7D9C9 (idx 644780): ~(~((0x842B0F0289533413*r9+r11)&r15))&rcx
  -> [rsp+5C0] (seed)
  -> PRODUCER_142E8 rol64 @647762 -> 0648494CCB1BB228   (rol64(280648.., 8) CONFIRMADO)
  -> [rsp+660/C8/138]
  -> MIXER_14304A8 ror64 @648495 -> 280648494CCB1BB2    (recirculação)
  -> FEFFFFFF7FFFFFBF @648497 (or)
  -> 81E73  imul rsi,r11 @648513  (rsi=1C123461E4F2EF6B)
  -> 7E18   imul r15,rsi @648543  (= -(81E73))
  -> A1AECA2B  (low32 de 7E18C490A1AECA2B)
  -> D449  imul ecx, r8d, 0xFA92D35B @650428   -> A1AECA2B * FA92D35B = D4494E49
  -> slot final [AADE3C1DB0] @142E81605 (mov [rdi], r9)
  -> load @142D5A490 [rsp+C0] -> cmp eax,D4494E49 @142CBE165
```

Aritmética final (confirmada):

```text
A1AECA2B * FA92D35B mod 2^32 = D4494E49
```

## 4. Byte-rotate como idioma central

- `rol64(280648494CCB1BB2, 8) = 0648494CCB1BB228` (round-trip da recirculação)
- ~33k instâncias de rol64/ror64(·,8) no trace inteiro (idioma de obfuscação do driver)
- Detectado por valor (2^-64 de coincidência), não por assinatura de RIP

## 5. Por que o caminho escolhe D449 (o "porquê" — P3.2)

O SGM roda **2x** com estados diferentes:

| | SGM#1 (142D444D0) | SGM#2 (142D2B075) |
|---|---|---|
| idx entrada | 644181 | 674629 |
| r8 (slot [rsp+848]) | 142CBE0C0 (blob base) | 142CBE13C (entry wrapper) |
| rax entrada | 0 (status ok) | D4494E49 (já o erro) |
| r15 no gate | 0xFFBFF6DEA13723AC | 0x33FF7F7EA9CEB195 |
| bit54(r15) (`bt ...,0x36`) | 0 | 1 |
| dl = ~bit54 | 1 | 0 |
| resultado do gate | rcx=DEDDE -> D449 | rcx=DEDD9 -> outro |

`142E7D64D` (`cmovnz rcx, rax`) é um gate downstream importante, mas não é
necessariamente o primeiro diferencial de controle:

```asm
dl = setnb(bt r15, 0x36)                      ; ~bit54(r15)
bl = (setnb(bt r14, 0x3B) & setnz(eax)) ^ 1
test dl, bl                                    ; ZF=0 => cmov MOVE (DEDDE)
cmovnz rcx, rax
```

- SGM#1: `dl=1, bl=1` → ZF=0 → move → `rcx=DEDDE` → bloco que fabrica D449
- SGM#2: `dl=0, bl=1` → ZF=1 → mantém → `rcx=DEDD9` → outro caminho

No Trace64 bruto, SGM#1 executa `setae bl @644632 -> and bl,al @644633 ->
xor bl,1 @644634`, enquanto SGM#2 executa `setae bl @675081 -> xor bl,1
@675083`. Portanto existe uma divergência anterior ao `test dl,bl`; a causa
desse desvio anterior ainda está em provenance, e `142E7D64B` deve ser tratado
como gate downstream, não como primeiro gate divergente.

`r8`, `rax` e `rdx` diferem entre as entradas observadas; portanto `r8` não pode
ser isolado como causa sem provenance. Alguns registradores permanecem iguais
em landmarks específicos, mas isso não prova identidade do estado completo.

Uma vez no caminho observado do bloco `14304DD` não há JCC comportamental
conhecido na sequência local que produz `D449` em `14304DD2F`. Isso não prova
que toda entrada em `142D68DDE` obrigatoriamente alcance a materialização:
`D449_CORRIDOR_COMMIT` continua `OBSERVED_ONLY` enquanto os exits locais não
forem fechados.

## 6. Conclusão semântica

## 6A. Atualização De Provenance E Níveis De Prova

Esta seção supersede a nomenclatura antiga que chamava `0x36` de “bit36”. O
deslocamento hexadecimal `0x36` é o **bit 54**.

### Route Gate

**CONFIRMED — divergência dinâmica do gate.**

| item | SGM#1 | SGM#2 | evidência |
|---|---:|---:|---|
| `bt r15,0x36` | `R15=FFBFF6DEA13723AC`, bit54=`0` | `R15=33FF7F7EA9CEB195`, bit54=`1` | idx `644623` / `675072` |
| `DL` após `setae` | `1` | `0` | `SGM*_DL_PROVENANCE.md` |
| `BL` | `1` | `1` | `SGM*_DL_PROVENANCE.md` |
| `test dl,bl` | verdadeiro | falso | idx `644639` / `675088` |

A escrita imediata de `R15` antes do gate é `and r15, rax` em
`0x142E7D2F2`, nos índices `644471` e `674920`. O valor de `RAX` foi preparado
por `0x142E7D2AD..0x142E7D2EC`. Isso fecha a provenance dinâmica imediata, mas
os artefatos atuais ainda não fornecem uma `MemorySSA` única para o registrador
`R15`; a origem semântica upstream continua **UNKNOWN**.

**STRONG/CORROBORATED — primeiro diferencial encontrado na cadeia de `R15`.**
O provenance direcionado (`out/prov_route_gate_sgm*.chain.txt`) e o relatório de
reaching definitions mostram o mesmo load `[rsp+0x7C8]` em
`0x142E7D29D`, mas com writers diferentes:

```text
SGM#1:
  idx 644451: load [rsp+0x7C8] = 0x4009215EC8DC5300
  reaching_def: idx 590994, writer 0x142D782C6

SGM#2:
  idx 674900: load [rsp+0x7C8] = 0x00808156314E6ACC
  reaching_def: idx 651983, writer 0x14304BE96
```

Esse load alimenta os shifts/not/ands que terminam em `R15.bit54`. É o melhor
candidato atual a `PRE_D449_ROUTE_CAUSE`, com prova `SINGLE_DEF` para o load em
cada execução. Ainda não é a root cause absoluta: os writers
`0x142D782C6` e `0x14304BE96` precisam ser comparados até a primeira entrada
semântica diferente.

O próximo nível de provenance já está delimitado:

```text
SGM#1 writer 0x142D782C6:
  rcx = load [rsp+0x50] @590993
  valor = ((const + rdx) * r14 + rax)  [cadeia @590707..590711]

SGM#2 writer 0x14304BE96:
  rax = ((const * rcx) + rdx) + r9  [cadeia @651977..651980]
```

Isso confirma que a diferença não é apenas um valor inicial de `R8`: os dois
writers usam famílias de operandos e expressões diferentes. A primeira entrada
semântica comum ainda não foi isolada; classificação permanece
`PRE_D449_ROUTE_CAUSE_FRONTIER`, não `ROOT_CAUSE`.

O slice direcionado existente para o lado SGM#1 fecha um trecho adicional do
writer:

```text
idx 590994 / 0x142D782C6
  store [rsp+0x7C8] = RCX
  RCX <- load [rsp+0x50] @590993 = 0x4009215EC8DC5300
  [rsp+0x50] <- RCX+RAX @590711
  RCX <- RCX+R14 @590710
  RCX <- RCX*RDX @590709
  RCX <- CONST+4 @590708
```

Em provenance de memória, `[rsp+0x50]` também tem writers anteriores em
`0x142D77CC5`, `0x142D77B1F`, `0x142D73B5A` e `0x142F1ADC3`; portanto o load
não é `LIVE_ON_ENTRY`, mas o slice ainda não isolou o primeiro input externo
ou estado comum. No lado SGM#2, o slice existente fecha:

```text
idx 651983 / 0x14304BE96
  RAX <- RAX+R9 @651980
  RAX <- RAX+RDX @651979
  RAX <- RAX*RCX @651978
  RAX <- CONST @651977
```

e mostra `R14 <- load [rsp+0x130] @651780`, com reaching writer em
`0x14304C5C0 @649078`. Os demais operandos (`RDX`, `R9`, e as entradas
efetivas de `RCX`) ainda não têm slice dirigido concluído neste conjunto de
artefatos. Classificação permanece `STRONG/CORROBORATED` para as cadeias
locais e `UNKNOWN` para a raiz semântica comum.

**CONFIRMED/UNKNOWN — `BL` é comum no valor final, mas não na forma local de
proveniência.** A consulta ao `test dl,bl` mostra:

```text
SGM#1: setae bl @644632 -> and bl,al @644633 -> xor bl,1 @644634 -> BL=1
        AL vem do load @644625, cujo slot é escrito por 0x142D444C1 @644200.
SGM#2: setae bl @675081 -> xor bl,1 @675083 -> BL=1
        flags vêm de bt r14,0x3B @675080.
```

O valor `BL=1` está confirmado nos dois gates. A dependência upstream comum ou
diferente de `BL`, incluindo a razão pela qual a sequência SGM#1 contém o
`and bl,al` e a SGM#2 não, permanece **UNKNOWN**; não deve ser reduzida a uma
suposta constante sem fechar essa provenance.

O slice local permite uma classificação mais precisa, sem fechar a raiz:

```text
SGM#1:
  test eax,eax @644629 -> setae bl @644632
  AL <- load [rsp+RCX+0x688] @644625 = 0
  writer desse load: 0x142D444C1 @644200
  and bl,al @644633 -> xor bl,1 @644634

SGM#2:
  bt r14,0x3B @675080 -> setae bl @675081
  xor bl,1 @675083
```

Finding: `EARLIEST_SGM_CONTROL_DIVERGENCE_CANDIDATE`, nível
`STRONG/CORROBORATED` para a forma local do produtor, mas `UNKNOWN` para o
predecessor que seleciona a forma. O primeiro predecessor a seguir é o writer
`0x142D444C1` do slot consumido como `AL` em SGM#1 e a cadeia de `R14` que
alcança `bt r14,0x3B` em SGM#2. Isso é prioritário sobre novas mutations de
entrada do SGM.

### Selector E Dispatch

**STRONG/CORROBORATED — o gate materializa selectors diferentes que chegam ao
computed dispatch.**

`0x142E7D651` grava o selector no slot `[rsp+0x638]`. O artefato
`out/analysis_v23/memory_use_reaching_defs.csv` registra:

```text
SGM#1: idx 648355, load [rsp+0x638] = 0xDEDDE, reaching_def=0x142E7D651
SGM#2: idx 678804, load [rsp+0x638] = 0xDEDD9, reaching_def=0x142E7D651
```

O dispatch observado é:

```text
SGM#1: idx 648444, 0x142E81693 jmp r9 -> 0x142D68DDE
SGM#2: idx 678893, 0x142E81693 jmp r9 -> 0x142D5A47D
```

Isso prova a cadeia dinâmica `gate -> selector -> target` no nível observado.
Ainda não prova que o bit54 isoladamente seja a única dependência do selector:
`BL`, flags e estado auxiliar também participam do gate.

### Initial D449 E Re-Materialização

**CONFIRMED — `0x142E7EFA6` é transporte/re-materialização distinta da
produção inicial.**

O mesmo writer aparece no reaching-def report para `[rsp+0x280]`:

```text
SGM#1: idx 648113, [rsp+0x280] = 0x759B5230, writer=0x142E7EFA6
SGM#2: idx 678562, [rsp+0x280] = 0xD4494E49, writer=0x142E7EFA6
```

O D449 inicial continua fechado em `0x14304DD2F` (idx `650428`), dentro do
corredor `0x142D68DDE -> 0x14304A724`. Portanto a afirmação segura é:

```text
SGM#1 route -> initial D449 production @14304DD2F
initial D449 -> state transport -> SGM#2
SGM#2 @142E7EFA6 -> [rsp+280] -> final slot -> terminal load
```

### Corridor Commit

**OBSERVED_ONLY — candidato a `D449_CORRIDOR_COMMIT`: `0x142D68DDE`.**

O grafo observado contém a aresta direta `0x142D68DDE -> 0x14304A724`, seguida
pela produção em `0x14304DD2F`. Ainda não foi provado por análise de todos os
exits locais que não exista uma saída alternativa antes da materialização;
portanto o nome operacional é seguro, mas o nível de commit permanece
`OBSERVED_ONLY`, não `CONFIRMED`.

### Post-Fold Bridge

**UNKNOWN — não há ainda uma aresta causal fechada do fold x62 ao route gate.**

`out/dispatch_loop_v24/LOOP_TAIL_DIFF.md` mostra que o tail altera a cadeia
`[rsp+0xDC0]`, com writer final `0x1430684EA` na rodada terminal, enquanto
`out/dispatch_loop_v24/LOOP_STATE_TRANSITIONS.csv` registra mudanças de `R9`,
`R8`, `R11` e slots no round 61. Esses artefatos demonstram estado pós-fold
mutável, mas não identificam ainda qual output alcança `R15`/`BL` no gate.

### Hipótese Rejeitada E Minimal Route State

O resultado dos mutations direcionados encerra a investigação ativa do contrato
de SGMs encadeados. O modelo `R8/RAX -> PASS/FAIL -> próximo SGM` é
`HYPOTHESIS_REJECTED: chained_SGM_pass_fail_contract`; mutations não devem mais
ser usadas para explorar esse modelo.

O estado mínimo atualmente sustentado é:

| estado | SGM#1 | SGM#2 | nível |
|---|---|---|---|
| writer de `[rsp+0x7C8]` | `0x142D782C6`, idx `590994` | `0x14304BE96`, idx `651983` | `STRONG/CORROBORATED` |
| valor carregado em `0x142E7D29D` | `0x4009215EC8DC5300` | `0x00808156314E6ACC` | `SINGLE_DEF` por run |
| `R15.bit54` | `0` | `1` | `CONFIRMED` |
| `DL` após `setae` | `1` | `0` | `CONFIRMED` |
| `BL` no `test dl,bl` | `1` | `1` | `CONFIRMED` |
| selector `[rsp+0x638]` | `0xDEDDE` | `0xDEDD9` | `STRONG/CORROBORATED` |
| target de `jmp r9` | `0x142D68DDE` | `0x142D5A47D` | `OBSERVED` |

Os writers não são apenas duas materializações do mesmo subgrafo:

```text
SGM#1 / 0x142D782C6:
  pseudo-v7 slot_p6B0_v4, expressão TRACE_CORROBORATED
  usa grupos incluindo slot_p20_v53, slot_p110_v45 e slot_p8_v79

SGM#2 / 0x14304BE96:
  pseudo-v5 slot_p630_v10, expressão TRACE_CORROBORATED
  usa slot_pB8_v46, slot_pC0_v48, slot_p80_v49 e t62637/t62641/t62694
```

Isso é evidência de `DISTINCT_WRITER_EXPRESSIONS`, mas ainda não localiza o
primeiro input/state semanticamente diferente. As versões simbólicas de slots
também variam entre pseudo-v5/v7; não devem ser tratadas como uma mesma versão
MemorySSA sem um artefato de ligação explícito.

### Divergência Anterior De BL

`out/dispatch_loop_v24/FIRST_DL_DIVERGENCE.md` confirma a divergência observada:

```text
SGM#1: setae bl -> and bl,al -> xor bl,1
SGM#2: setae bl -> xor bl,1
```

O `AL` usado no caminho SGM#1 vem do load em idx `644625`, com writer
`0x142D444C1` em idx `644200`; no SGM#2, a provenance local reporta `bt r14,
0x3B` em idx `675080` antes do `setae bl`. Isso torna a divergência um
`EARLIEST_SGM_CONTROL_DIVERGENCE_CANDIDATE`, nível `STRONG/CORROBORATED` para
a forma local, mas `UNKNOWN` quanto ao predecessor que seleciona o caminho.

Não há ainda prova de que o `and bl,al` seja escolhido por um branch único, nem
de que `AL` seja o primeiro estado upstream diferente. O próximo slice deve
seguir `0x142D444C1/idx 644200`, `R14.bit0x3B/idx 675080` e seus predicates,
sem voltar à hipótese rejeitada de short-circuit entre SGMs.

### Discrepância Entre Runs

Os valores de `R8` em `0x142E7EFA6` não devem ser misturados entre artefatos.
No trace usado nesta consolidação, o reaching-def report registra:

```text
SGM#1: idx 648113, [rsp+0x280] = 0x759B5230, writer=0x142E7EFA6
SGM#2: idx 678562, [rsp+0x280] = 0xD4494E49, writer=0x142E7EFA6
```

O valor `0x7EDE41365B279E42` aparece em documentação/artefato de outro run ou
landmark e não pode ser combinado com esses índices. A regra é registrar sempre
`source artifact + run/trace + idx`; a igualdade do writer RIP não torna os
valores intercambiáveis.

### Hipótese Experimental De SGMs Encadeados

**HYPOTHESIS_REJECTED: `chained_SGM_pass_fail_contract`.** Os mutations
direcionados por caller não produziram o comportamento previsto para SGMs
encadeados como `PASS/NEXT` versus `FAIL/TERMINAL`.

Existe infraestrutura de mutation em `experiments/` (`run_all_mutations.sh`,
`run_one_mutation.sh` e os arquivos `mut_*.env`/`combo_*.env`), portanto não é
correto dizer que a ferramenta não existe. Porém ela está desconectada do
checkout atual: o runner usa o caminho obsoleto `/root/lwk-runtime`, e o
harness/binário atual não consome `LWK_MUT_FIELD`, `LWK_MUT_VALUE` ou
`LWK_MUT_PAIRS`. Os únicos hooks vivos no harness são
`LWK_INVERT_ZF_AT_CMOV` e `LWK_FORCE_ZERO_PREDICATES`; as mutations existentes
de campos/combos não conseguem testar diretamente a entrada `R8`/`RAX` do SGM.

Resultado histórico: **mutation A/B estava inconclusivo por plumbing stale/
disconnected**. O plumbing foi reconectado abaixo; o resultado efetivo está
registrado a seguir.

### Mutation De Entrada Do SGM Reconectada

O harness atual agora aceita `LWK_MUT_SGM_R8`, `LWK_MUT_SGM_RAX` e
`LWK_MUT_SGM_OCCURRENCE`, aplicando o override no início observado do SGM
`0x142E7CE6F`. Os primeiros runs foram executados no primeiro occurrence:

```text
controle:       D4494E49, steps=229943
R8=0:           D4494E49, steps=230072, dispatcher=0x142D68DDE/0x142D5A47D
RAX=0:          D4494E49, steps=230072, dispatcher=0x142D68DDE/0x142D5A47D
```

Ambas as mutations foram confirmadas no log (`[MUTATION]`), não causaram
crash e preservaram os dois candidate values e o writer
`0x14304BE96`. Portanto, neste ponto, zerar `R8` ou `RAX` na entrada observada
não altera o resultado; isso é evidência negativa para essa mutation específica,
não prova de independência geral do SGM.

### Mutation Exata Por Caller SGM

Para separar os estágios, o harness agora identifica o SGM pelo `g_prev_rip`:

```text
SGM#1: 0x142D444D0 -> 0x142E7CE6F
SGM#2: 0x142D2B075 -> 0x142E7CE6F
```

Foram preparados os cenários solicitados:

```text
SGM#1: R8=0x142CBE13C, RAX=0xD4494E49
SGM#2: R8=0x142CBE0C0, RAX=0
```

O primeiro teste havia observado somente o entry do SGM#2 porque o trace
começava depois do caller do SGM#1. Isso foi corrigido com breakpoint no
caller `0x142D444D0`. Com o breakpoint, a execução correta foi:

```text
[MUTATION] SGM1 caller=0x142D444D0 R8=0x142CBE13C RAX=0xD4494E49
[SGM_ENTRY] occurrence=1 source=0x142D2B075 sgm=2
driver_status=0xD4494E49
```

O cenário solicitado de SGM#1 foi aplicado e **não impediu o SGM#2**. O SGM#2
foi alcançado normalmente. No teste independente do cenário SGM#2, a mutation
`R8=0x142CBE0C0, RAX=0` também foi aplicada e não houve SGM#3.

Conclusão: a hipótese específica de que `R8/RAX` na entrada codificam
diretamente `previous_status + canonical` e controlam uma cadeia de SGMs é
**REJECTED / NOT SUPPORTED**. Isso não demonstra que `R8`/`RAX` sejam
irrelevantes em toda a lógica; apenas elimina esse contrato arquitetural.

```text
D4494E49 não aparece como immediate direto conhecido e sua produção/propagação
observada ocorre em estado interno do SGM.

O caminho observado inclui:
  - estado SGM#1 e cadeia 280648->064849->280648
  - materialização aritmética D449 em 14304DD2F
  - [rsp+280] -> RCX/R9 -> 142E81605 -> slot final -> 142D5A490

Não está provado que os dois SGMs implementem um contrato genérico
PASS/NEXT versus STATUS/TERMINAL, nem que `D449` seja o resultado de erro do
I/O manager sem a camada terminal completa.
```

## 7. Limites Das Hipóteses Eliminadas

- Não foi encontrado `D4494E49` como immediate direto conhecido.
- Não há stub call diretamente na value-spine local conhecida.
- O SGM observado entra por `jmp`, não por uma chamada `call/ret` convencional.
- Não está provado que APIs, resultados externos, pool ou harness não tenham
  alimentado um slot que chega posteriormente ao gate.

## 8. Infraestrutura gerada

| Artefato | Local |
|---|---|
| Cadeia semântica completa | `out/d449_slicer_full/D449_FULL_CHAIN.semantic.md` |
| Relatórios P0/P1/P2 | `out/unresolved/` (39 arquivos) |
| Loop dispatch por iteração | `out/dispatch_loop/` (5 arquivos) |
| Mecanismo de decisão (P3.2) | `out/unresolved/D449_WHY_MECHANISM.md` |
| Log desofuscado v4 | `out/deobf/steps_deobf.log` (40,4% redução) |
| Pipeline Triton | `triton_trace_semantics.py` + `d449_slicer.py` |
| Deobfuscator v4 | `deobfuscate_trace.py` |
| Calltree/opaques | `collapse_jumps_callstack_v2.py` |

## 9. Próximos passos (provenance existente)

As lacunas prioritárias, sem regenerar trace ou pipeline, são:

1. Extrair dos artefatos de provenance a origem upstream de `R15` e `BL` nos
   dois índices do gate; aceitar `LIVE_ON_ENTRY`, `MIXED_DEF` ou input externo
   como fronteiras honestas.
2. Seguir a dependência do selector em `[rsp+0x638]` até `R9` no bloco
   `0x142E812B6..0x142E81693`, separando dependência comprovada de associação.
3. Fazer o grafo local de `0x142D68DDE -> 0x14304A724` para classificar o
   `D449_CORRIDOR_COMMIT` além de `OBSERVED_ONLY`.
4. Versionar a value-spine `280648 -> ... -> D449` por writer, slot, consumer e
   reaching definition.
5. Fechar o transporte `0x14304DD2F -> SGM#2` e produzir o minimal state delta
   SGM#1/SGM#2.

O terminal `0x142D5A490` e o `cmp` externo permanecem fora do trace atual. A
classificação de `D449` como failure `NTSTATUS` deve continuar separada da
 classificação da rota até haver essa confirmação.

## 10. Consulta DAG Do Estado De Rota E BL (P3.3)

Foi executada a consulta em lote sobre `out/triton_trace64_full/semantic_events.jsonl`
com `query_route_dependency_slices.py`. O analisador usa `orjson`, retém apenas os
campos necessários ao grafo e inclui dependências de `CF`/`ZF` para instruções
`setcc`.

Artefato:

```text
out/route_dependency_slices.txt
```

Resultados observados:

```text
route_sgm1: 294728 nós
route_sgm2: 328956 nós
bl_sgm1:    319980 nós
bl_sgm2:    340917 nós
```

O slice de `BL` agora alcança explicitamente os dois gates de carry e suas
entradas:

```text
SGM#1: 0x142E7D5F9 bt r15,0x36 -> 0x142E7D5FE setae dl
       0x142E7D621 bt r14,0x3B -> 0x142E7D626 setae bl
       0x142E7D601 load [rsp + rcx + 0x688] -> and bl,al -> xor bl,1

SGM#2: 0x142E7D5F9 bt r15,0x36 -> 0x142E7D5FE setae dl
       0x142E7D621 bt r14,0x3B -> 0x142E7D626 setae bl
       xor bl,1 -> test dl,bl
```

A interseção bruta de `route_sgm1`/`route_sgm2` contém todos os 294728 nós do
slice do SGM#1. Isso não pode ser classificado como `COMMON_ROUTE_STATE`:
os dois SGMs são ocorrências consecutivas no mesmo trace e o algoritmo de
reaching definitions permite que o slice do SGM#2 atravesse o estado produzido
pela ocorrência anterior. Portanto o resultado é evidência de alcance temporal,
não prova de estado comum entre execuções independentes.

Conclusão P3.3:

- A forma local de `BL` está confirmada nos eventos semânticos, incluindo a
  diferença `and bl,al` presente apenas no SGM#1.
- O predecessor imediato de `BL` é `R14.bit59` via `BT`, e o de `DL` é
  `R15.bit54` via `BT`; a entrada semântica dos dois gates está identificada.
- Ainda não há primeiro diferencial upstream válido entre SGMs, porque a
  interseção precisa ser normalizada por ocorrência/estado e não apenas por
  índice monotônico do trace.

## 11. P3.4: Slices Limitados Por Ocorrência

Foi implementada a consulta `query_route_occurrence_diff.py`, sem regenerar
qualquer artefato. Ela aplica os limites:

```text
SGM#1: entry=644181, gate=644623..644639
SGM#2: entry=674629, gate=675072..675088
```

Ao alcançar um writer anterior ao `SGM_ENTRY`, a expansão para e o resultado é
normalizado como `ENTRY_REG(...)` ou `ENTRY_FRAME_SLOT(...)`, mantendo valor,
writer externo, RIP, índice e prova dinâmica.

Artefatos produzidos:

```text
out/route_occurrence_diff.json
out/route_occurrence_diff.md
```

Os quatro slices ficaram compactos:

```text
DL_SGM1: 146 nós / 12 entry leaves
BL_SGM1: 174 nós / 12 entry leaves
DL_SGM2: 146 nós / 11 entry leaves
BL_SGM2: 174 nós / 11 entry leaves
```

O leaf solicitado para `[rsp+0x7C8]` foi recuperado exatamente:

```text
SGM#1: 4009215EC8DC5300
       writer 0x142D782C6 @ idx 590994

SGM#2: 00808156314E6ACC
       writer 0x14304BE96 @ idx 651983
```

Na tabela normalizada, os principais estados são:

```text
COMMON_EQUAL:
  frame_slot(+0x0)   = 0x142CBE0C0
  frame_slot(+0x6B0) = 0x142C8A000
  frame_slot(+0x758) = 0x142CBE13C
  ENTRY_REG(r12), ENTRY_REG(r13), ENTRY_REG(rbp)

COMMON_DIFFERENT:
  frame_slot(+0x7C8) = 4009215EC8DC5300 / 00808156314E6ACC
  frame_slot(+0x848) = 893E6181597232DC / 416251419DD9229B

ONLY_SGM1 / ONLY_SGM2:
  os demais slots externos associados aos respectivos frames/ocorrências.
```

O source-to-sink do selector também foi consultado por ocorrência:

```text
source: [rsp+0x638] writer 0x142E7D651
sink:   R9 consumido em 0x142E81693
SGM#1: dependency=true, 52 nós
SGM#2: dependency=true, 52 nós
```

### P3.4.1: Resultado Do Diff De Controle

O diff automático da sequência dinâmica de RIPs entre o início efetivo do SGM
(`0x142E7CE6F`) e `test dl,bl` não encontrou `FIRST_DIFFERENT_EDGE`:

```text
first_difference = None
and bl,al: SGM#1 = 1 ocorrência; SGM#2 = 1 ocorrência
```

Além disso, `semantic_events.jsonl` contém `0x142E7D629 | and bl,al` em ambas
as ocorrências, nos índices `644633` e `675082`. A indexação anterior baseada
somente em `changed_regs` ocultava esse writer no SGM#2 porque o valor observado
não mudou; a consulta P3.4 agora também considera `written_regs`.

Conclusão: a afirmação de que o trace atual executa `and bl,al` somente no
SGM#1 não é suportada pelos eventos Trace64 disponíveis. Neste artefato não há
divergência de caminho de controle antes de `test dl,bl`; há, contudo, a
diferença de dados em `frame_slot(+0x7C8)` e nos gates de `R15`/`R14` que deve
ser investigada como próximo diferencial semântico.

## 12. P1: Classificação Dos Stack Owners V9

Foi executada `classify_stack_owners.py` sobre `stack_frame_regions.json`,
`repeat_regions.json` e os predecessores dinâmicos de cada região em
`semantic_events.jsonl`.

Artefatos:

```text
out/stack_owner_classification.json
out/stack_owner_classification.md
```

Resultado dos 17 owners:

```text
REAL_CALL_FRAME:       0
INTERNAL_STACK_PHASE:  17
UNRESOLVED:             0
```

Todos os 17 prologues têm predecessor dinâmico `JMP`, não `CALL`, mesmo quando
o V9 encontrou epilogue compatível. Isso inclui:

```text
142E7CE6F @644203  <- jmp 142E7CE6F @644202
14304A724 @648446  <- jmp 14304A724 @648445
142E7CE6F @674652  <- jmp 142E7CE6F @674651
```

Além disso, as duas ocorrências de `142E7CE6F` compartilham o mesmo layout
`STACK_LAYOUT_12`; não são duas funções físicas independentes. O finding P1 é:

> As 17 regiões de stack identificadas pelo V9 são fases internas da ativação
> lógica observada, e não funções reais baseadas apenas em prologue/epilogue.

Isso não elimina chamadas reais fora das 17 regiões; apenas classifica os
owners enumerados pelo artefato V9 com autoridade dinâmica de entrada.

## 13. P2: Backbone Canônico De D449

Foi produzido um DAG limitado ao backbone observado no producer de
`0xD4494E49`:

```text
280648494CCB1BB2
  -> rol64/ror64
  -> MBA
  -> 7E18C490A1AECA2B
  -> low32 = A1AECA2B
  -> * FA92D35B
  -> D4494E49
```

Artefatos:

```text
out/d449_canonical_dag.json
out/d449_canonical_dag.md
```

O resultado é um backbone observado, não ainda o DAG mínimo completo: os
operandos laterais da MBA param na primeira fronteira de producer não
minimizada.

## 14. P5: Inventário De Loop-Carry

`extract_loop_carry.py` foi executado sobre as 62 regiões repetidas. O filtro
atual exige que o slot seja escrito em um round e que a primeira operação do
slot no round seguinte seja uma leitura.

```text
rounds = 62
width  = 8684
carries = 9821
```

Artefatos:

```text
out/loop_carry.json
out/loop_carry.md
```

Esses 9821 itens são um inventário bruto de estado carregado entre rounds,
não uma lista final de carries semanticamente mínimos. O refinamento aplicado
marca a janela do producer D449 e encontrou zero carries atravessando
`idx=650449`; portanto não é válido tratá-los como causas de D449.

## 15. P6/P7: Width Specializations E Hints

Foi auditado o artefato existente em
`pseudo-v9-frame3/ir/div_width_specializations.json` e não foi regenerado
nenhum trace.

```text
0x143285748: WIDTH_SPECIALIZATION_CANDIDATE
0x143285DC9: WIDTH_SPECIALIZATION_PROVEN
0x1432867EE: WIDTH_SPECIALIZATION_PROVEN
```

Nos dois casos `PROVEN`, o guard `high32(numerator | divisor) == 0`
justifica a equivalência entre `DIV32` e `DIV64`. Em `0x143285748`, a
correspondência entre o guard recuperado e os operandos da divisão ainda não
está provada.

O artefato `address_hints_loaded.json` está vazio. Portanto P7 não produziu
nenhum hint carregado ou evidência nova.

Artefatos da auditoria:

```text
out/width_hint_audit.json
out/width_hint_audit.md
```

## 16. P3/P4: Fronteiras Do Backbone E Interseção Com S0

Foi executado `analyze_d449_s0.py` sobre o DAG canônico e os artefatos V9 de
MemorySSA disponíveis.

```text
out/d449_s0_analysis.json
out/d449_s0_analysis.md
```

P3 não representa folhas globais de D449. Ele representa as fronteiras do
backbone canônico limitado:

```text
D449_CANONICAL_BACKBONE_FRONTIERS
├── D449_GEN1_SEED     STATE_FRONTIER / OBSERVED
└── MBA_OTHER_OPERANDS UNRESOLVED_OPERAND / UNKNOWN
```

`D449_GEN1_SEED` foi concretizado como:

```text
value:     280648494CCB1BB2
producer:  0x142E7D9C9 @ 644780, output RAX
expression: ~(~((0x842B0F0289533413 * R9 + R11) & R15)) & RCX
reaching def: 0x142E7D253 @ 644436, frame slot 0x58
```

O slice para no primeiro output observado do mixer; os operandos `R9`, `R11`,
`R15`, `RCX` e a definição anterior ainda não foram expandidos pelo DAG
compacto.

`MBA_OTHER_OPERANDS` foi decomposto apenas até as fronteiras disponíveis:

```text
mba_or_mask:          F6FFBFF77BFFFEAF  CONST / OBSERVED
mba_remaining_operands:                  UNKNOWN / NOT_MINIMIZED
```

Portanto a forma reduzida atualmente suportada é:

```c
d449 = F(D449_GEN1_SEED, MBA_OTHER_OPERANDS);
```

P4 confirmou os fatos estruturais do writer de `S0.field_0x140`:

```text
writer: 0x14304BE96 @ 651983
spill:  0x14304DB25 @ 650320
use:    0x14304DF48 @ 650577
```

Porém não encontrou interseção de identidade MemorySSA com os nós do DAG de
D449. A dependência do valor antigo de `S0.field_0x140` também permanece
`NOT_PROVEN`: isso significa que não foi demonstrado um read-modify-write,
não que sua ausência esteja provada por alias analysis completa. Logo a
causalidade D449/S0 permanece `NOT_PROVEN`.

## 17. Refinamento P5 E P8

O inventário de loop-carry agora também marca se um carry atravessa o índice do
producer D449 (`650449`). O resultado foi:

```text
9821 carries brutos
0 carries atravessando 650449
```

Assim, os carries observados nas 62 regiões repetidas não são evidência direta
de transporte loop-carried para o producer D449.

P8 foi consolidado como uma matriz de causalidade negativa/positiva:

```text
D449 sentinel/status no wrapper: PROVEN
backbone aritmético D449: OBSERVED + ALGEBRAIC_PROVEN
S0.field_0x140 mutação entre SGMs: PROVEN
interseção causal D449 <-> S0.field_0x140: NOT_PROVEN
carry loop atravessando D449: NOT_OBSERVED
address hints carregados: NONE
```

Conclusão final: os artefatos disponíveis explicam a materialização aritmética
de D449 e a mutação de S0 como fatos distintos, mas não sustentam a afirmação
de que `S0.field_0x140` seja a causa upstream de D449. O papel semântico mais
forte demonstrado para esse campo é `SGM_ROUTE_STATE` entre as ocorrências de
SGM, não `D449_CAUSE`.

## 18. P3.1-P3.5: Redução Bit-Directed Da Value-Spine

O antigo `SGM1_STATE_X` foi renomeado semanticamente para
`D449_GEN1_SEED`, pois o valor observado já tem producer concreto:

```text
D449_GEN1_SEED = 280648494CCB1BB2
producer       = 0x142E7D9C9 @ 644780
```

O mixer do producer é exatamente equivalente, em aritmética bitvector de 64
bits, a:

```c
A    = 0x842B0F0289533413 * r9 + r11;
seed = (A | ~r15) & rcx;
```

Para os valores registrados no hit:

```text
A       = 280648490C081112
~r15    = 0000000142CB5FA0
seed    = 280648494CCB1BB2
```

O par `rol64(..., 8)`/`ror64(..., 8)` posterior é `VALUE_IDENTITY`. A value
spine completa reduz-se a:

```c
uint32_t status =
    0x5949B3F7 * (0x7BFFFEAF | (uint32_t)seed);
```

As duas camadas de máscara permanecem distintas:

```text
GEN1 merge:   ~r15 = 0000000142CB5FA0, depois & rcx
final status: mba_or_mask = F6FFBFF77BFFFEAF
```

`F6FFBFF77BFFFEAF` é downstream da recirculação; não é um operando do mixer
`0x142E7D9C9`.

O multiplicador final é:

```text
0x5949B3F7 = -(0xE4F2EF6B * 0xFA92D35B) mod 2^32
```

Artefatos:

```text
reduce_d449_bit_slice.py
out/d449_bit_slice.json
out/d449_bit_slice.md
```

### Cinco Bits Relevantes

Como `0x7BFFFEAF` fixa 27 dos 32 bits, somente os bits
`{4, 6, 8, 26, 31}` de `seed` podem alterar o status. Para o D449 observado:

```text
seed[31,26,8,6,4] = 0,1,1,0,1
```

Na ocorrência atual, a dominância é:

```text
bit4  <- A.bit4
bit6  <- RCX força 0
bit8  <- ~r15 força 1
bit26 <- A.bit26
bit31 <- RCX força 0
```

Logo o provenance efetivo restante do acumulador afim é somente:

```text
A.bit4 e A.bit26
```

O próximo slice deve limitar `r9` e `r11` a `low27`, em vez de rastrear os
registradores de 64 bits inteiros.

### NONZERO_STATUS_COMMIT

Condicionada à máscara observada `0x7BFFFEAF`, a propriedade abaixo é
`ALGEBRAIC_PROVEN` no `OBSERVED_PATH`:

```text
status != 0
```

O motivo é que `0x5949B3F7` é ímpar e portanto invertível módulo `2^32`,
enquanto `0x7BFFFEAF | seed32` nunca pode ser zero. Isso não prova que todo
status nessa value-spine seja D449, mas prova o commit de status não-zero sob a
condição da máscara observada.

## 19. D449_STATUS_ENCODER_5BIT

Sob a máscara final fixa `0x7BFFFEAF`, o status é um codebook de exatamente
32 valores. O multiplicador `0x5949B3F7` é ímpar e portanto uma bijeção módulo
`2^32`; cada combinação dos cinco bits livres produz um status distinto.

```c
selector5 = bit(seed, 4)
          | (bit(seed, 6)  << 1)
          | (bit(seed, 8)  << 2)
          | (bit(seed, 26) << 3)
          | (bit(seed, 31) << 4);

status = STATUS_ENCODE_5BIT(selector5);
```

Para D449:

```text
selector5 = 0x0D
status    = D4494E49
```

O inverso modular é `0x5B76FDC7`, e:

```text
D4494E49 * 5B76FDC7 mod 2^32 = 7FFFFFBF
```

O codebook completo está em `out/d449_bit_slice.md` e no JSON correspondente.

### Auditoria Dos Dez Bits Do Merge

Os bits relevantes de `RCX` e `~R15` não são invariantes entre as duas
ocorrências observadas do mixer:

```text
idx 644801: RCX     [1,0,1,1,0], ~R15 [0,0,1,0,0]
idx 675250: RCX     [0,1,0,1,0], ~R15 [1,1,0,0,1]
```

Portanto ainda não é válido promover globalmente a condição para
`A.bit4 == 1 && A.bit26 == 1`. Essa redução é válida somente para o hit atual;
em geral permanecem cinco equações booleanas envolvendo `A`, `RCX` e `~R15`.

### Sinks Afins

O provenance seguinte foi reduzido para dois sinks, sem abrir árvores inteiras
de 64 bits:

```c
SINK_1 = bit4((0x13 * low5(r9) + low5(r11)) mod 32);
SINK_2 = bit26((0x1533413 * low27(r9) + low27(r11)) mod 2^27);
```

No hit atual:

```text
A5  = 0x12, A.bit4  = 1
A27 = 0x4081112, A.bit26 = 1
```

O nó canônico de análise é `D449_AFFINE_LOW27`; somente se ele não puder ser
simplificado deve-se abrir provenance individual para os dois sinks.

## 20. D449_GEN1_RESTRICTED_SELECTOR

O codebook global de 32 estados é restringido pelos dez bits observados do
merge em cada ocorrência. Para SGM#1:

```text
RCX     = [1,0,1,1,0]
~R15    = [0,0,1,0,0]
selectors alcançáveis = {4,5,12,13}
```

Assim, no corredor observado do SGM#1:

```c
selector5 = 4 + A.bit4 + 8*A.bit26;
D4494E49  <=> A.bit4 && A.bit26;
```

Esse finding é `ALGEBRAIC_PROVEN` com scope `OBSERVED_PATH`. Os outros três
selectors e seus status são:

```text
selector 4  -> 63AE0ED9
selector 5  -> F8494E49
selector 12 -> 3FAE0ED9
selector 13 -> D4494E49
```

Para SGM#2, os bits observados são:

```text
RCX     = [0,1,0,1,0]
~R15    = [1,1,0,0,1]
selectors alcançáveis = {2,10}
```

Logo `selector=13` é algebricamente impossível no segundo merge GEN1,
independentemente dos valores de `A`. Esse finding é
`D449_SELECTOR_EXCLUDED_SGM2_GEN1`, também com scope `OBSERVED_PATH`.

Isso confirma que `0x142E7D9C9` deve ser modelado como o macro genérico
`MASKED_AFFINE_STATE_MERGE`, e não como um produtor fixo de D449. A ocorrência
SGM#1 recebe a interpretação `D449_GEN1_SEED`; a ocorrência SGM#2 não é uma
reexecução equivalente do producer inicial de D449.

O provenance seguinte está restrito a dois sinks:

```c
A_BIT4  = bit4((0x13 * low5(r9) + low5(r11)) mod 32);
A_BIT26 = bit26((0x1533413 * low27(r9) + low27(r11)) mod 2^27);
P       = A_BIT4 && A_BIT26;
```

O nó combinado permanece `D449_AFFINE_LOW27`; primeiro deve-se tentar
simplificá-lo antes de separar `r9` e `r11`.

## 22. FRONTIER_LIFT E BOUNDARY IDENTITY

Foi executada uma rodada de lifting sobre o corte de `P`, sem abrir um novo
backward slice massivo:

```text
frontier_lift.py
out/d449_frontier_lift.json
out/d449_frontier_lift.md
```

A consulta reutiliza os últimos writers do corte e para em boundaries de
entrada, stack phase, post-fold ou estado desconhecido. O resultado comum dos
dois bundles inclui:

```text
SGM_ENTRY_FRAME_SLOT(+0x758)
STACK_PHASE_STATE(slot=88)
```

O slot `+0x758` também aparece como `COMMON_EQUAL` na consulta
occurrence-scoped do route gate:

```text
lift(CUT(P)) ∩ ROUTE_GATE_ENTRY_STATE
    = { ENTRY_FRAME_SLOT(+0x758) }
```

Isso é uma identidade arquitetural compartilhada entre o corte de status e o
estado de entrada do route gate. Não é evidência de que
`S0.field_0x140` cause D449; a separação causal P4 permanece `NOT_PROVEN`.

Não houve interseção direta entre as boundaries levantadas e a faixa final do
fold (`558712..567395`). Portanto a ligação direta
`FINAL_FOLD_OUTPUT -> SGM1_ENTRY_STATE` ainda não está provada. As demais
fronteiras comuns foram mantidas como `POST_FOLD_STATE(...)` ou
`UNKNOWN_EXTERNAL`, não promovidas a causa fundamental.

## 24. ROUTE_TO_D449: Provenance Do Gate

A investigação foi redirecionada do valor D449 para a decisão que entra no
corredor que o materializa:

```text
R15.bit54 = 0
    -> DL = 1
BL = 1
    -> test dl,bl != 0
    -> cmovnz / selector DEDDE
    -> jmp r9 -> 0x142D68DDE
    -> corredor 0x14304A724..0x14304DD2F
```

Para o SGM#1, o provenance existente do state word foi executado novamente com
`trace_provenance_v5_trace64.py`, no evento `0x142E7D29D`, limitado a
`RSP+0x7C8`:

```text
out/prov_route_root_sgm1.chain.txt
out/prov_route_root_sgm1.leaves.txt
out/prov_route_root_sgm1.summary.txt
```

A cadeia confirmada é:

```text
[rsp+0x7C8] = 4009215EC8DC5300
  <- store 0x142D782C6 @ 590994
  <- [rsp+0x50] @ 590993
  <- rcx + rax
  <- rcx + r14
  <- rcx * rdx
  <- 0xD1745D1745D1745C + 4
```

Esse é o state word certo para a pergunta de evitar D449. O provenance v5
retornou `383` leaves, incluindo inputs de registradores, constantes, loads de
memória externa e um `OBSERVED_MEM_CHANGE` em `idx=12925`. A normalização em
lote desses leaves está registrada na seção 25; ela reduz o conjunto a três
raízes agrupadas, mantendo os loads sem match direto como
`EXTERNAL_MEMORY_INPUT_SET` conservador.

O finding de controle, porém, está fechado no nível observado:

```text
ROUTE_TO_D449 = ([rsp+0x7C8] -> R15.bit54 -> DL) AND BL
BL = 1 no SGM#1
ROUTE_TO_D449 <=> R15.bit54 == 0
```

Para evitar esse corredor, a condição observada é `R15.bit54 == 1`, que é o
estado demonstrado pelo SGM#2 e leva ao selector `DEDD9`, não `DEDDE`.

Essa cadeia é distinta da value-spine que calcula `D4494E49`; não há motivo
para usar `A.bit4`, `A.bit26`, seed ou o codebook como a causa primária da
seleção de rota.

## 25. Normalização Dos Roots De S0.field_0x140@SGM1

Os `383` leaves do provenance não foram tratados como `383` causas. Foi feita
uma normalização em lote usando os artefatos MemorySSA existentes:

```text
normalize_route_roots.py
out/prov_route_root_sgm1.normalized.json
out/prov_route_root_sgm1.normalized.md
```

Resultado:

```text
raw leaves:        383
normalized roots:    3
```

Roots agrupados:

```text
DRIVER_INPUT
EXTERNAL_MEMORY_INPUT_SET   (364 leaves sem match MemorySSA direto)
MEMORYSSA_WRITER(frame=3, slot=1096, writer=12925)
```

O único `OBSERVED_MEM_CHANGE` foi resolvido:

```text
idx 12925
MemorySSA: frame=3, slot=1096, SINGLE_DEF
```

Portanto ele não permanece como root externo independente. Os `364` loads
externos continuam agrupados como um conjunto de leaves sem match direto no
MemorySSA deste recorte; isso é um `EXTERNAL_INPUT_SET` conservador, não uma
afirmação de que todos sejam efetivos após sensitivity/effective-input
filtering.

Finding atual da rota:

```text
S0.field_0x140@SGM1 = 4009215EC8DC5300
    -> R15.bit54 = 0
    -> DL = 1
    -> DEDDE
    -> 0x142D68DDE
    -> D449 corridor
```

Sob `BL=1`, `ROUTE_TO_D449` equivale a `R15.bit54 == 0`. A única pergunta
causal restante é qual subset efetivo de `EXTERNAL_MEMORY_INPUT_SET`,
`DRIVER_INPUT` e do writer MemorySSA de `slot=1096` determina o valor inicial
de `S0.field_0x140@SGM1`.

Finding atual:

> O corte semântico de `D449_SELECTED` alcança uma identidade de entrada
> `+0x758` compartilhada com o route gate, enquanto a ligação direta com a
> última rodada do fold permanece não provada. O resultado é uma relação de
> estado comum no boundary do SGM, não uma relação causal com
> `S0.field_0x140`.

## 23. Correção Do FRONTIER_LIFT

O resultado do lifting foi reinterpretado com duas separações necessárias:

```text
SHARED_CONTEXT_ANCHOR:
    ENTRY_FRAME_SLOT(+0x758)

DISCRIMINATIVE_BOUNDARIES:
    POST_FOLD_STATE(...)
    STACK_PHASE_STATE(slot=88)
```

`+0x758 = 0x142CBE13C` é `COMMON_EQUAL` entre SGM#1 e SGM#2. Portanto ele é
um `SHARED_SGM_CONTEXT_ANCHOR`, não um estado diferencial de decisão.

Também removemos a linguagem de dominador: o relatório agora chama o conjunto
de `COMMON_CAUSAL_ANCESTORS`; `causal_dominators` fica
`NOT_COMPUTED_FROM_FULL_DAG` até existir uma prova de que todo caminho causal
passa por cada item.

### Alias Do Slot 0x58

O lifting confirmou a identidade MemorySSA do `STACK_PHASE_STATE(slot=88)`:

```text
frame:     3
slot:      88 = 0x58
writer:    644436
use:       644780
```

Esse é o mesmo reaching definition documentado para o input do
`D449_GEN1_SEED`. O finding é uma identidade de boundary
`D449_GEN1_SEED_REACHING_DEF`, não ainda prova de que todos os bundles sejam
uma única state word dominante.

### Discriminative Route Comparison

Depois de remover o contexto comum, a comparação foi feita contra os route
boundaries variáveis conhecidos:

```text
route variable state: { ENTRY_FRAME_SLOT(+0x7C8), ENTRY_FRAME_SLOT(+0x848) }
variable route intersection: {}
```

Assim, o overlap atual é somente de contexto `+0x758`; não há interseção
demonstrada entre o corte diferencial de D449 e os candidatos diferenciais do
route gate.

### Pós-Fold Bridge

O intervalo entre o fim do fold (`567395`) e a entrada do SGM#1 (`644181`) foi
tratado como bridge. Nenhuma identidade de boundary do corte foi escrita
diretamente na faixa final `558712..567395`, mas isso é apenas
`NO_DIRECT_BOUNDARY_IDENTITY`; não é prova de ausência de influência do fold.
Uma ligação `FINAL_FOLD_STATE -> SGM1_ENTRY_STATE` ainda requer um resumo
forward da bridge.

## 21. SEMANTIC_CAUSAL_CUT(P)

Foi implementada uma consulta única sobre os artefatos atuais, em vez de
abrir investigações independentes para `r9`, `r11` ou `low27(...)`:

```text
semantic_causal_cut.py
out/d449_causal_cut.json
out/d449_causal_cut.md
```

O sink é:

```text
P = D449_SELECTED
demand(A) = 0x04000010
```

O grafo interno colapsa:

```text
P
 -> D449_STATUS_ENCODER_5BIT
 -> D449_AFFINE_LOW27
 -> A_BIT4 / A_BIT26
```

O corte mínimo conservador atual é:

```text
SGM1_AFFINE_INPUT_STATE
  affects: A.bit4, A.bit26

SGM1_MERGE_MASK_STATE
  affects: selector bits {4,6,8,26,31}
```

Essas fronteiras são agrupadas por papel semântico; os últimos writers
dinâmicos ficam preservados como evidência interna do relatório, mas não são
promovidos a causas finais como registradores temporários. Nenhum
`lowN(register)` aparece no cut final.

O resultado atual é deliberadamente:

```text
CONSERVATIVE_CUT_WITH_UNRESOLVED_FRONTIERS
```

Isso significa que o traversal unificado já aplica a máscara de demanda e os
macros conhecidos, mas os artefatos disponíveis ainda não fornecem uma
normalização única de MacroIR + facts + sensitivity para promover as duas
fronteiras a `LOOP_CARRY`, `STACK_PHASE_STATE`, `SGM_ENTRY_STATE` ou outra
categoria arquitetural mais específica. Portanto não há novo claim causal além
do finding `D449_GEN1_RESTRICTED_SELECTOR`.

## 26. Mutation Causal Do Gate

O harness existente já tinha a mutation de controle equivalente a forçar a
decisão no `cmov`: `LWK_INVERT_ZF_AT_CMOV=1`. Ela foi executada sem novo trace
pipeline ou alteração do driver.

Resultado observado:

```text
invert_zf_at_cmov = 1
CMOV: RAX=DEDDE, RCX=DEDD9, selected=DEDD9
slot_638 = DEDD9
dispatcher_target = 0x142D68DD9
```

No caminho limpo observado:

```text
selected = DEDDE
dispatcher_target = 0x142D68DDE
```

Portanto a mutation confirma causalmente o ponto de decisão do corredor:

```text
gate mutation
    -> DEDDE -> DEDD9
    -> 0x142D68DDE -> 0x142D68DD9
```

O harness sofreu `STATUS_ACCESS_VIOLATION` na rota alternativa antes de um
retorno final. Logo o finding suportado é:

```text
ROUTE_GATE_CAUSALITY: PROVEN
ALTERNATE_FINAL_STATUS_NON_D449: NOT_OBSERVED
```

Isso fixa o alvo de correção: modificar o estado que produz
`S0.field_0x140@SGM1`/`R15.bit54`, não a aritmética posterior de D449. A
normalização dos roots permanece a etapa para distinguir qual membro de
`DRIVER_INPUT`, `EXTERNAL_MEMORY_INPUT_SET` ou do writer MemorySSA de
`slot=1096` é efetivo.

## 27. Alcance Da Mutation: SGM2 E Possível SGM3

Foi comparado o harness limpo com a execução mutada. O resultado não deve ser
interpretado como “D449 desapareceu”: a mutation não alcançou uma execução
completa.

### Baseline Limpo

```text
CMOV#1: DEDDE -> 0x142D68DDE
CMOV#2: DEDD9 -> 0x142D5A47D
SGM entry: occurrence=1, source=0x142D2B075, sgm=2
driver_status: D4494E49
steps_captured: 230888
```

O baseline confirma SGM#2 e a materialização final de D449.

### Mutation Do Gate

```text
LWK_INVERT_ZF_AT_CMOV=1
CMOV#1: DEDD9 -> 0x142D68DD9
CMOV#2: não observado
SGM#2/#3: não observado
driver_status: STATUS_ACCESS_VIOLATION
steps_captured: 4055
```

A rota mutada caiu em `0x143248F62` logo depois do dispatch alternativo. Logo
não há evidência de que D449 tenha sido deslocado para SGM#2, SGM#3 ou uma
fase posterior; a execução mutada parou antes de qualquer dessas observações.
Também não é possível concluir que o status final seria não-D449.

O que foi provado é mais restrito e suficiente para localizar a decisão:

```text
mutation no gate
    -> DEDDE deixa de ser selecionado
    -> target muda para 0x142D68DD9
    -> corredor original de D449 não é alcançado neste run
    -> execução termina prematuramente por fault
```

Essa mutation foi aplicada no `ZF` do `CMOV`, não escrevendo diretamente
`R15.bit54`; ela é um counterfactual do efeito de controle. Portanto o próximo
teste, se necessário, deve preservar a rota alternativa o suficiente para
observar se existe uma rematerialização posterior de D449. Até lá, o finding
correto é `ROUTE_GATE_CAUSALITY=PROVEN` e `LATER_D449_RELOCATION=NOT_OBSERVED`.

## 28. Mutation Corrigida Do Route Gate

O teste anterior em `LWK_INVERT_ZF_AT_CMOV` era um mutation de flag aplicado no
gate downstream. Ele selecionava `DEDD9`, mas não preservava a sequência
arquitetural que produz esse selector. O procedimento correto usa o ponto
documentado de divergência, `0x142E7D5F9: bt r15,0x36`, e altera `R15.bit54`
antes da instrução durante o single-step. Assim, `BT -> SETAE -> TEST -> CMOV`
continua sendo executado normalmente.

Run corrigido com `LWK_MUT_ROUTE_R15_BIT54=1`:

```text
mutation: R15.bit54=1 antes de 0x142E7D5F9
CMOV#1: DEDD9 -> 0x142D68DD9
CMOV#2: DEDD9 -> 0x142D5A47D
steps_captured: 42092
```

O target `0x142D5A47D` é o target natural observado para DEDD9 no segundo
SGM, portanto o problema anterior de plumbing da mutation de `ZF` está
corrigido. O run ainda termina em `STATUS_ACCESS_VIOLATION`, com RIP host
`0x561E7F7E0B36` e fault `0x4BE84`, depois da rota alternativa. Portanto:

```text
ROUTE_SWITCH_VIA_R15_BIT54: PROVEN
ALTERNATE_CORRIDOR_REACHED: PROVEN
ALTERNATE_FINAL_STATUS: NOT_OBSERVED
D449_RELOCATION_AFTER_ALTERNATE_ROUTE: NOT_OBSERVED
```

### Separação Dos Próximos Problemas

O finding causal fecha a pergunta de controle, mas não a causa natural nem o
terminal alternativo:

```text
PROBLEMA_A_UPSTREAM_STATE
  DRIVER_INPUT / EXTERNAL_MEMORY_INPUT_SET /
  MEMORYSSA_WRITER(frame=3,slot=1096,writer=12925)
      -> S0.field_0x140@SGM1
      -> R15.bit54

PROBLEMA_B_ALTERNATE_CORRIDOR_SUPPORT
  0x142D68DD9
      -> código alternativo
      -> primeiro acesso/fault do harness
```

O Problema A é a causa upstream do D449 e deve ser atacado pelos roots
normalizados. O Problema B é um blocker de observabilidade: o fault mutado não
refuta o route switch, apenas impede classificar o status terminal da rota
alternativa. Os targets exatos devem permanecer distintos: `DEDD9` inicialmente
alcança `0x142D68DD9`, enquanto a ocorrência posterior natural de `DEDD9`
alcança `0x142D5A47D`.

## 29. Origem Do `0x4BE84` Na Rota Alternativa

O dispatch alternativo já estava documentado em `0x142CBE16B..0x142CBE17E`,
mas seus campos agora estão semanticamente resolvidos no run mutado:

```asm
0x142CBE16B  movsxd rax, dword ptr [rbx+0x28]
0x142CBE16F  lea    rax, [rax+rbx]
0x142CBE173  mov    rax, qword ptr [rax+0x10]
0x142CBE177  mov    ebx, dword ptr [rbx+0x5C]
0x142CBE17A  add    rax, rbx
0x142CBE17E  jmp    rax
```

Com `RBX=0x142CBE0C0`:

```text
[RBX+0x28] = 0xFFF6AF40 = -0x950C0
context = RBX - 0x950C0 = 0x142C29000
[context+0x10] = 0
[RBX+0x5C] = 0x4BE84
target = 0 + 0x4BE84 = 0x4BE84
```

O fault não nasce de um campo contendo “o endereço `0x4BE84`”. O valor é um
`CONTINUATION_OFFSET`; o campo ausente/zero é a base:

```text
CONTINUATION_CONTEXT_DISPLACEMENT = signext([RBX+0x28])
CONTINUATION_BASE                 = [context+0x10]
CONTINUATION_OFFSET               = [RBX+0x5C]
CONTINUATION_TARGET               = BASE + OFFSET
```

O valor `0xFFF6AF40` deve ser classificado por consumer e ocorrência. No
dispatch alternativo ele é `CONTINUATION_CONTEXT_DISPLACEMENT` e localiza a
estrutura em `0x142C29000`. Em outro consumer, os artefatos anteriores usam o
mesmo endereço `0x142CBE0E8` como `IMAGE_CONSTANT_BLOB_SEED` na value-spine de
D449. Isso é reutilização de bytes/estrutura na região obfuscada, não motivo
para substituir globalmente uma nomenclatura pela outra.

Findings:

```text
ALTERNATE_DISPATCH_FORMULA: PROVEN
CONTINUATION_CONTEXT: 0x142C29000
CONTINUATION_BASE: OBSERVED_ZERO
CONTINUATION_OFFSET: 0x4BE84
INVALID_TARGET_CAUSE: PROVEN_FOR_THIS_RUN
```

O próximo passo do Problema B é localizar o writer/owner de
`[0x142C29010]`, não mutar o offset `0x4BE84`. Se essa base for materializada
com uma VA válida no contexto correto, o target esperado será `base+0x4BE84`.

### Observacao Fresh (stepout14-fresh, sem mutacao)

O mesmo dispatch foi reobservado com a base **materializada** (nao zero):

```text
status = call 0x142CB5E27        = 0x44CB0020    ; != 0 e != 0xD4494E49
0x142CBE160 test eax,eax         -> je  0x142CBE180 NAO tomado
0x142CBE164 cmp eax,0xD4494E49   -> je  0x142CBE180 NAO tomado
[RBX+0x28] (0x142CBE0E8)         = 0xFFFFFFFFFFF6AF40
context = RBX + signext          = 0x142C29000
[0x142C29010] BASE               = 0x140000000    ; VALIDO (image base)
[RBX+0x5C]   OFFSET              = 0x4BE84
TARGET = BASE + OFFSET           = 0x14004BE84    ; valido
0x14004BE84 jmp 0x14019147B -> call 0x14005A518 (frame 9) -> call 0x140190161 (frame 10)
```

Conclusao: **nao** e a regressao `BASE=0 -> 0x4BE84`. A base foi materializada
com a image base e o alvo caiu na continuacao esperada `base+0x4BE84`
(`0x14004BE84`), levando a frame 9 (security cookie init) e frame 10.

Porem o writer da base continua nao localizado: on-disk `[0x142C29010] = 0`
(secao `.riot0`), sem relocation e sem store RIP-relativo para esse endereco no
trace. O valor so aparece via endereco computado `RBX + signext([RBX+0x28])`, e
o RKTRACE (PRE_STATE) nao registra stores. Estado atualizado:

```text
CONTINUATION_BASE: OBSERVED_IMAGE_BASE (0x140000000) neste run
WRITER_DE_[0x142C29010]: ainda NOT_PROVEN
```

### Contrato De Identidade Do `PcValue` GS-Derivado (2026-10-05)

O modelo de processor region não pode representar como objeto independente o
valor que este consumer transforma em `PcValue`. O fluxo observado é:

```text
LockArray[6].Lock field -> add 8 -> PcValue -> RtlPcToFileHeader(PcValue)
```

Quando o campo apontava para a página modelada independente
`0xFFFF900000300000`, o `PcValue` era `0xFFFF900000300008`. Esse endereço não
pertencia a um módulo registrado; portanto a resolução normal em
`RtlPcToFileHeader` retornava zero. Isso não é um contrato válido para esse
consumer, mesmo que uma página `OBJECT` separada seja apropriada para outros
locks.

O HTRACE fornece a identidade Windows do campo e do `PcValue`:

```text
Windows module base = 0xFFFFF80158A00000
Windows field VA    = 0xFFFFF80159723880
Windows PcValue     = 0xFFFFF80159723888
module RVA          = 0xD23888
```

No modo image, o harness agora rebases esse RVA na imagem guest registrada,
sem criar alias `OBJECT` sobre a imagem:

```text
guest field VA = ntoskrnl guest base + 0xD23880
guest PcValue  = ntoskrnl guest base + 0xD23888
```

O prefixo stepped de 2026-10-05 confirmou o contrato normal de registry:

```text
[GS_RTLPC_FIELD] guest=0xFFFFF80010D23880
pc_value=0xFFFFF80010D23888 rva=0x00D23880 writable=YES
[RTLPC_STUB_RESULT] pc=0xFFFFF80010D23888
module_base=0xFFFFF80010000000
```

Classificação:

```text
GS-derived PcValue module/RVA rebasing: PROVEN for this prefix
RtlPcToFileHeader normal registry resolution: PROVEN for this prefix
writer of [0x142C29010]: NOT_PROVEN
terminal behavior after the rebased PcValue: NOT_YET_VALIDATED
```

O RVA `0xD23888` é uma observação específica deste campo, não uma regra a
duplicar para futuros consumers. O contrato reutilizável é:

```text
Windows field VA -> Windows module RVA -> guest field VA -> guest PcValue
guest PcValue belongs to the registered guest module
RtlPcToFileHeader resolves through the normal module registry
```

Qualquer novo campo GS que alimente `RtlPcToFileHeader` deve ser descrito por
esse módulo+RVA no profile/contrato ambiental e validado contra o registry; não
deve receber uma VA absoluta Windows nem uma página `OBJECT` sem módulo.

## 30. Correção Do Root Normalizado E Corte Diferencial

A validação temporal do root normalizado mostrou que
`MEMORYSSA_WRITER(frame=3,slot=1096,writer=12925)` não é a definição do state
word consumido pelo SGM#1. O writer `12925` grava o endereço
`0x873FFE0738`, enquanto o load do SGM#1 em `0x142E7D29D` consome
`0x873FFE0D40`.

O provenance dinâmico occurrence-scoped fecha os writers corretos:

```text
SGM#1:
  load idx 644451 = 4009215EC8DC5300
  writer idx 590994 = 0x142D782C6
  state address = 0x873FFE0D40

SGM#2:
  load idx 674900 = 00808156314E6ACC
  writer idx 651983 = 0x14304BE96
  state address = 0x873FFE0D40
```

O MemorySSA disponível também não está temporalmente alinhado a essa
ocorrência: para o slot normalizado `0x7C8` ele aponta `582266/0x142F52C4C`
e `648308/0x142E81446`, enquanto o provenance dinâmico aponta
`590994/0x142D782C6` e `651983/0x14304BE96`. O slot `0x448`/writer `12925`
não pode ser promovido como causa semântica.

### Resultado Diferencial

Os artifacts `prov_route_gate_sgm1.leaves.txt` e
`prov_route_gate_sgm2.leaves.txt` têm `1149` leaves cada e os mesmos valores
por `(kind,rip)`. Portanto o corte atual não encontra um input externo que
difira diretamente entre SGM#1 e SGM#2.

O primeiro estado discriminativo comprovado é a troca de ownership/phase do
writer:

```text
COMMON_CONTEXT
  -> ContextBuilder_2D7801D / 0x142D782C6
  -> S0.field_0x140@SGM1 = 4009215EC8DC5300
  -> R15.bit54 = 0

POST_SGM1_STATE
  -> RuntimeStateTransition_304DB25 / 0x14304BE96
  -> S0.field_0x140@SGM2 = 00808156314E6ACC
  -> R15.bit54 = 1
```

Conclusão atual do Problema A:

```text
DISCRIMINATIVE_WRITERS: PROVEN
DISCRIMINATIVE_EXTERNAL_ROOT: NOT_FOUND_IN_CURRENT_DAG
MEMORYSSA_OCCURRENCE_ALIGNMENT: MODEL_GAP
NORMALIZED_WRITER_12925_AS_ROUTE_ROOT: REJECTED
```

A causa natural ainda não deve ser atribuída a `DRIVER_INPUT` ou aos `364`
external leaves: eles são comuns no corte disponível. O próximo artefato
necessário é a ligação semântica dos dois writers de fase aos estados
`ContextBuilder_2D7801D` e `RuntimeStateTransition_304DB25`, preservando
`(frame, EA, version, writer_idx, occurrence)`.

## 31. Semântica Direta Do Writer SGM#1

O writer `0x142D782C6@590994` não é uma constante nem um copy disfarçado.
O MacroIR gerado para `slot_p6B0_v4` mostra uma expressão MBA que combina,
entre outros termos, os valores já materializados em:

```text
slot_p20_v53
slot_p110_v45
slot_p8_v79
```

Esses termos são misturados com temporários `t688xx`/`t689xx` e constantes
modulares antes do store em `[rsp+0x688]`. Isso explica por que o valor
observado `4009215EC8DC5300` não deve ser tratado como expected value derivado
do SGM#2.

O resultado do corte atual é:

```text
WRITER_SEMANTICS: DIRECT_MBA_INPUTS_IDENTIFIED
BIT54_NATURAL_ROOT: NOT_CLOSED
NEXT_REQUIRED_CUT: bit-demand(R15.bit54) -> slot_p6B0_v4
```

## 32. Bit-Demand Global Do Gate SGM#1

Aplicando a demanda global ao caminho observado do gate, sem usar o word
inteiro como demanda, a sequência `shr/not/and` reduz-se a:

```text
R15.bit54@SGM1 = NOT(S0.field_0x140.bit62)
```

O valor escrito por `0x142D782C6@590994` é, no ponto de produção observado:

```text
S0.field_0x140 =
    0xD1745D1745D17460 * RDX
  + R14
  + RAX
  mod 2^64
```

Com os valores observados, o state word tem `bit62=1`, portanto o gate recebe
`R15.bit54=0`. A condição algébrica para o bit natural ser `1` é
`S0.field_0x140.bit62=0`.

Essa é a máscara de demanda a ser propagada no DAG semântico. A enumeração
bruta de leaves ainda não é um finding: ela precisa passar por colapso de
macros, aliases, MemorySSA e classificação de contexto antes de qualquer root
ser promovido.

## 33. Hipotese Do Bootstrap Nativo Do LWK

### Hipotese

`ASSUMPTION — NATIVE_BOOTSTRAP_ENTRY_STATE_MISMATCH`: o LWK pode estar
produzindo o valor zero no preparador do SGM1 porque inicia o PE diretamente a
partir de `makecontext`/`driver_context_entry`, sem reproduzir o estado de
entrada deixado por `PnpCallDriverEntry`/`IopLoadDriver`. Esta hipotese ainda
nao e um finding causal fechado.

### Como A Hipotese Foi Derivada

1. O HyperDbg observou no `DriverEntry` real `RAX=DriverEntry`,
   `R8=0x60893E0`, `R10=DriverEntry` e `R13=0xFFFFFFFF80002460`.
2. O LWK native chama `driver_context_entry` em um `ucontext` criado por
   `makecontext`; o codigo apenas registra `g_driver_entry`, `g_driver_object`
   e `g_registry_path` e chama o entry.
3. A chamada direta preserva os argumentos ABI, mas nao modela o caller kernel,
   o frame de `PnpCallDriverEntry` nem os registradores nao-ABI observados no
   breakpoint real.
4. A provenance do SGM1 mostra `AL=0` vindo de
   `0x142E7D601: mov rax,[rsp+rcx+0x688]`, com reaching writer em
   `0x142D444C1`.
5. No HyperDbg, o helper de `0x142D444BC` retorna `RAX=1`; no trace/provenance
   usado pelo LWK, o mesmo slot chega como zero.
6. Esse zero altera `and bl,al`, fazendo `BL=1`; com `DL=1`,
   `test dl,bl` produz `ZF=0`, selecionando `DEDDE`/`0x142D68DDE`.

O teste discriminante e inicializar apenas `RAX`, `R8`, `R10` e `R13` no
`DriverEntry` do LWK com os valores reais. Se o target mudar para
`0x142D68DD9`, a hipotese ganha suporte causal; se nao mudar, o proximo alvo
sera o frame/stack-state do caller, nao o reducer.

### Resultado Do Mock

O mock foi aplicado no LWK native com:

```text
RAX = 0x143DEA13C
R8  = 0x00000000060893E0
R10 = 0x143DEA13C
R13 = 0xFFFFFFFF80002460
```

Ele nao alterou o primeiro SGM1:

```text
SGM1 entry: R8=0x142CBE0C0 RAX=0
ZF=0 selector=0xDEDDE target=0x142D68DDE
```

Conclusao: `RAX/R8/R10/R13` no `DriverEntry`, isoladamente, nao explicam o
valor incorreto. A hipotese `NATIVE_BOOTSTRAP_ENTRY_STATE_MISMATCH` fica
`REJECTED_AS_SUFFICIENT_CAUSE`; a investigacao deve seguir o estado/fatos
produzidos entre o retorno do bootstrap e `0x142D444C1`, incluindo o frame
correspondente e os inputs ambientais que esse bloco consome.

### A/B Com Os Valores Windows Exatos

Foi repetido o teste no harness Linux, injetando os valores observados no
breakpoint Windows imediatamente antes do `swapcontext`:

```text
R8  = 0x00000000060893E0
RAX = 0xFFFFF802D18BA13C
R10 = 0xFFFFF802D18BA13C
R13 = 0xFFFFFFFF80002460
```

Baseline e perfil foram executados com a mesma janela de `700000` passos. A
injecao foi confirmada pelos quatro eventos `[ENTRY_MUTATION]`, mas os valores
nao sobreviveram ate o SGM: ambos chegaram a:

```text
SGM#1: R8=0x142CBE0C0 RAX=0
SGM#2: R8=0x142CBE13C RAX=0xD4494E49
```

Nos dois runs, os gates foram iguais e o status continuou
`0xD4494E49`. O `LWK_JUMP_LOG` produziu `161` saltos com origem no image em
cada execucao; os `161/161` coincidiram em origem, tipo e destino. As
diferencas restantes pertencem a saltos em codigo host e enderecos ASLR.

Resultado: este teste nao suporta efeito causal dos quatro registradores de
entrada no caminho observado. Ele tambem nao testa o estado intermediario
entre o bootstrap e os SGMs, onde os registradores sao reconstruidos.

### Comparacao Completa De Estado

Para nao limitar o A/B a saltos, o trace RAW foi ampliado para capturar ate
`400000` snapshots com registradores e flags. A base da stack foi fixada em
`0x600000000000` nos dois processos para remover a diferenca artificial de
ASLR da stack.

O primeiro valor divergente encontrado foi um load de memoria:

```text
> **2026-11-16 - candidate-read breakpoint removed.**  The software
> breakpoint installed at `candidate_read_rva = 0x2E7E50A` (the
> `[CANDIDATE]` capture site) was deleted from the harness.  It patched the
> guest byte with `0xCC` and stayed armed for millions of steps, so the byte
> leaked into chunk FLOW windows and produced a false chunk mismatch at chunk
> 153 of the F4-skip comparison.  The `[CANDIDATE]` capture still runs on the
> single-step trace path (`current.rip == g_candidate_bp.address`), so the
> report and the D449 evidence are unchanged; only the software patch is gone.

RIP        = 0x142E7E50A  (mov rdx,[rsp+rcx+0x688])
RCX        = 0x220
EA         = RSP+0x8A8
baseline   = 0x28755480
profile AB = 0x28756950
```

Os registradores escalares anteriores permanecem iguais entre os dois runs.
Assim, este e o proximo ponto de memoria observavel, mas nao foi atribuido aos
quatro registradores Windows: o valor vem do estado de memoria construído pelo
ambiente antes do load. E necessario tornar tambem os backings/allocations
anteriores deterministas antes de promover a diferenca como causal.

### Provenance Do Primeiro Load Divergente

A comparacao completa separa explicitamente endereco e conteudo:

```text
RIP       = 0x142E7E50A
instrucao = mov rdx,[rsp+rcx+0x688]
RCX       = 0x220  (igual nos dois runs)
RSP       = 0x6000007FE648  (igual nos dois runs)
EA        = 0x6000007FEEF0 = RSP+0x8A8  (igual nos dois runs)
RDX       = 0x28755480 vs 0x28756950  (diferente)
```

Portanto a divergencia nao esta em `RSP+RCX`: o calculo do endereco coincide.
Ela esta no QWORD armazenado nessa celula e retornado em `RDX`.

O stack-write trace mostra que a celula tem varios writers durante a execucao.
O primeiro writer observado para essa identidade de endereco e
`0x142CD1D42`, mas depois o mesmo slot e sobrescrito por ocorrencias como
`0x142F2F406`, `0x142F138CD` e `0x143068656`. Sem alinhar a ordem desses
writers com a ocorrencia exata do load `0x142E7E50A`, nenhum deles pode ser
promovido como reaching writer. A classificacao atual e:

```text
ADDRESS_PROVENANCE = same (RSP+0x8A8)
VALUE_PROVENANCE   = divergent stack state
REACHING_WRITER    = NOT_CLOSED
CAUSALITY          = OPEN
```

### Largura Dos Valores E Perfil Windows

O dump HyperDbg nao sustenta uma conversao global para `high32`:

```text
R8  = 0x00000000060893E0   (baixo por natureza neste dump)
RAX = 0xFFFFF802D18BA13C   (VA canonica de kernel)
R10 = 0xFFFFF802D18BA13C   (VA canonica de kernel)
R13 = 0xFFFFFFFF80002460   (valor canonico)
```

O mock anterior usou `0x143DEA13C` para `RAX/R10`, que e um VA do espaco
baixo do LWK e nao preserva a identidade canonica do ponteiro Windows. Esse
resultado nao pode ser usado para excluir uma divergencia de largura/identidade.

Foi adicionado `LWK_WINDOWS_ENTRY_PROFILE` ao backend Windows. Quando ativo,
ele registra `RCX`, `RDX`, `R8`, `R9`, `RAX`, `R10` e `R11` imediatamente antes
do trampoline chamar o `DriverEntry`. Esse perfil e uma instrumentacao do
envelope LWK; a captura do estado real continua sendo responsabilidade do
HyperDbg.

## 34. Findings Finais — Roots Efetivas Do Route Bit SGM#1

### Resultado

```text
RESULT: TERMINAL_MODEL_GAP
SCOPE: SGM#1 / writer 0x142D782C6 @ 590994
STATE_ADDRESS: 0x873FFE0D40
OBSERVED_STATE: 0x4009215EC8DC5300
```

### Effective Semantic Roots

Os únicos terminais que sobreviveram ao closure global, à demanda de
`S0.field_0x140.bit62` e à remoção de transporte, aliases de endereço e
constantes são os seguintes estados `LIVE_ON_ENTRY`:

| # | Identity | Value | First consumer |
|---:|---|---|---|
| 1 | `LIVE_ON_ENTRY[0x873FFE0590]` | `0x00000064000CC000` | `0x142F7A28D` |
| 2 | `LIVE_ON_ENTRY[0x873FFE0690]` | `0x0000019952DB4990` | `0x143285061` |
| 3 | `LIVE_ON_ENTRY[0x873FFE0698]` | `0x0000000000000003` | `0x143285371` |
| 4 | `LIVE_ON_ENTRY[0x873FFE06A0]` | `0x0000000000000006` | `0x143284AEC` |
| 5 | `LIVE_ON_ENTRY[0x873FFE06B0]` | `0x0000000000000003` | `0x143284C0F` |
| 6 | `LIVE_ON_ENTRY[0x873FFE07A0]` | `0x0000000000000038` | `0x1432850E2` |
| 7 | `LIVE_ON_ENTRY[0x873FFE07C8]` | `0x0000000000000003` | `0x143285268` |
| 8 | `LIVE_ON_ENTRY[0x873FFE07D0]` | `0x0000000000000004` | `0x143284B5C` |
| 9 | `LIVE_ON_ENTRY[0x873FFE0958]` | `0x00007FFCB235B44D` | `0x1432853D0` |
| 10 | `LIVE_ON_ENTRY[0x873FFE09A8]` | `0x0000019952DB0000` | `0x143284F4E` |
| 11 | `LIVE_ON_ENTRY[0x873FFE09B0]` | `0x0000000000000001` | `0x143284F3E` |
| 12 | `LIVE_ON_ENTRY[0x873FFE0A68]` | `0x00007FFCB2428C96` | `0x143285ECC` |
| 13 | `LIVE_ON_ENTRY(T8936.r12)` | `0x00000199530349B0` | `0x142D43477` |
| 14 | `LIVE_ON_ENTRY(T8936.r13)` | `0x0000000000000000` | `0x142D43475` |
| 15 | `LIVE_ON_ENTRY(T8936.r14)` | `0x0000000000000001` | `0x142D43473` |
| 16 | `LIVE_ON_ENTRY(T8936.r15)` | `0x0000019953034900` | `0x142D43471` |
| 17 | `LIVE_ON_ENTRY(T8936.rbp)` | `0x000000873FFE0F70` | `0x142D4347B` |
| 18 | `LIVE_ON_ENTRY(T8936.rdi)` | `0x0000000000000066` | `0x142D4347A` |
| 19 | `LIVE_ON_ENTRY(T8936.rsi)` | `0x0000000000000001` | `0x142D43479` |
| 20 | `LIVE_ON_ENTRY(T8936.rax)` | `0x000000873FFE0F60` | `0x142CD1D42` |

Cada root acima sobrevive à demanda de bits que alcança
`S0.field_0x140.bit62`; não são `RAX`, `RDX`, `R14`, slots, temporários ou
expressões MBA intermediárias.

### Corroboração No Trace64

O arquivo `steps_full_trace.trace64` foi lido pelo parser binário streaming,
sem converter o arquivo inteiro para texto. Ele contém `678955` eventos. Os
12 roots de memória aparecem com o endereço exato, o valor esperado no
`old-state` e exatamente uma ocorrência inicial desse valor. Os oito roots de
registradores aparecem no estado inicial do thread `T8936`, com os mesmos
valores da tabela.

Os consumidores de #2 a #12 têm um dígito `3` no endereço real do módulo:
`0x143...`. A tabela anterior escrevia `0x142...` nesses onze casos; isso era
um erro de transcrição, não uma divergência do trace.

O provenance classifica os 20 roots como `EXTERNAL_MEM_INPUT`/`INPUT_REG`:
não existe reaching writer anterior dentro da ocorrência analisada. Para os
roots de memória, o trace mostra depois usos concretos, por exemplo:

| Root | Primeiro uso posterior | Reaching writer observado |
|---|---|---|
| `0x873FFE0590` | `idx=9765 @ 0x142F7C44D` | `0x142F7A28D` |
| `0x873FFE0690` | `idx=1126 @ 0x143285A1D` | `0x143285061` |
| `0x873FFE0698` | `idx=941 @ 0x14328567A` | `0x143285371` |
| `0x873FFE06A0` | `idx=456 @ 0x143284D8C` | `0x143284AEC` |
| `0x873FFE06B0` | `idx=516 @ 0x143284E7F` | `0x143284C0F` |
| `0x873FFE07A0` | `idx=1113 @ 0x1432859E6` | `0x1432850E2` |
| `0x873FFE07C8` | `idx=1313 @ 0x143285DAC` | `0x143285268` |
| `0x873FFE07D0` | `idx=1294 @ 0x143285D34` | `0x143284B5C` |
| `0x873FFE0958` | `idx=1219 @ 0x143285B7E` | `0x1432853D0` |
| `0x873FFE09A8` | `idx=1890 @ 0x143286774` | `0x143284F4E` |
| `0x873FFE09B0` | `idx=1887 @ 0x143286761` | `0x143284F3E` |
| `0x873FFE0A68` | `idx=2663 @ 0x143287378` | `0x143285ECC` |

Esses writers são stores posteriores que substituem o valor inicial; não são
a origem dos roots. A origem continua sendo o estado pré-trace. Evidência:
`out/prov_writer_590994_full.leaves.txt` e
`out/analysis_v23/memory_use_reaching_defs.csv`.

### Teste Nativo Repetido

O driver agora possui logging opt-in para comparação com o trace:

```text
LWK_D49_RIP_LOG=1
```

Quando habilitado, `tests/test_target_driver_entry_experimental.c` imprime
`[D49_ROOT]` nos 20 RIPs, com os registradores de entrada e `RSP`. Nos 12
consumidores de memória também imprime `[D49_ROOT_MEMORY]` com o EA efetivo e
o valor observado. O EA deve ser comparado de forma relativa à stack, não pelo
endereço absoluto, porque o native runtime pode mudar a localização da stack.

Para o primeiro teste comparativo, usar `LWK_ADDRESS_MODE=native`: é o modo
default e o único com comportamento legado amplamente exercitado. `hybrid` e
`strict` devem ser rodados depois como comparações separadas, não misturados
com a baseline native. O objetivo das três execuções native é verificar
estabilidade dos RIPs, valores e offsets relativos; isso não transforma os
roots em inputs semânticos nem resolve o `TERMINAL_MODEL_GAP`.

### Resultado Das Três Execuções Native

Foram executadas três vezes, com `LWK_ADDRESS_MODE=native` e
`LWK_D49_RIP_LOG=1`. As três terminaram com `final_signal=none` e
`driver_status=0xD4494E49`.

- Os RIPs #2--#12 (`0x143...`) foram atingidos nas três execuções.
- O RIP #1 (`0x142F7A28D`) e os oito RIPs de `LIVE_ON_ENTRY` em registradores
  não foram atingidos nesse caminho native.
- O `RSP` e os EAs efetivos de stack mudaram entre execuções, como esperado.
- Os valores observados nos EAs native não são os valores `old-state` do
  `trace64`; portanto native não reproduz a entrada concreta do trace.
- O caminho de retorno e o status final foram estáveis, mas isso prova apenas
  estabilidade desse percurso native, não equivalência semântica com SGM#1.

Os primeiros logs (`d49-native-1.log` a `d49-native-3.log`) foram descartados
para comparacao porque foram produzidos antes da correcao do PRE-state. Os
logs validos sao `/tmp/opencode/d49-native-4.log`,
`/tmp/opencode/d49-native-5.log` e `/tmp/opencode/d49-native-6.log`.

### Comparacao De Valores Native Vs Trace64

Os resultados abaixo usam as tres execucoes validas posteriores a correcao do
logger para `PRE-state`: `/tmp/opencode/d49-native-4.log` a
`d49-native-6.log`. `rel` e o deslocamento do EA observado em relacao ao RSP
native; ele e mais comparavel entre runs do que o EA absoluto.

| Root | Trace64 | Native #1 | Native #2 | Native #3 | rel | Classificacao inicial |
|---|---:|---:|---:|---:|---:|---|
| `0x873FFE0590` | `0x64000CC000` | nao atingido | nao atingido | nao atingido | -- | caminho ausente |
| `0x873FFE0690` | `0x19952DB4990` | `0x3A` | `0x3A` | `0x3A` | `+0x58` | constante native, diferente do trace |
| `0x873FFE0698` | `0x3` | `0x0` | `0x0` | `0x0` | `+0x60` | constante native, diferente do trace |
| `0x873FFE06A0` | `0x6` | `0xFFFF809B738D163F` | `0xFFFF804E7135863F` | `0xFFFF80846DDB363F` | `+0x68` | ponteiro/stack variavel |
| `0x873FFE06B0` | `0x3` | `0x14F` | `0x14F` | `0x14F` | `+0x78` | constante native, diferente do trace |
| `0x873FFE07A0` | `0x38` | `0xFFFFFFFFFFFFFFF6` | `0xFFFFFFFFFFFFFFF6` | `0xFFFFFFFFFFFFFFF6` | `+0x168` | constante native, diferente do trace |
| `0x873FFE07C8` | `0x3` | `0x94000E09` | `0x94000E09` | `0x94000E09` | `+0x190` | constante native, diferente do trace |
| `0x873FFE07D0` | `0x4` | `0xBEF78` | `0xBEF78` | `0xBEF78` | `+0x198` | constante native, diferente do trace |
| `0x873FFE0958` | `0x7FFCB235B44D` | `0xFE9DBD1458A533D3` | `0xFE9DBD1458A533D3` | `0xFE9DBD1458A533D3` | `+0x320` | constante native, diferente do trace |
| `0x873FFE09A8` | `0x19952DB0000` | `0x12` | `0x12` | `0x12` | `+0x370` | constante native, diferente do trace |
| `0x873FFE09B0` | `0x1` | `0x7F648C72EE30` | `0x7FB18ECA7E30` | `0x7F7B9224CE30` | `+0x378` | ponteiro/stack variavel |
| `0x873FFE0A68` | `0x7FFCB2428C96` | `0xFFFFFFFEBD375FFF` | `0xFFFFFFFEBD375FFF` | `0xFFFFFFFEBD375FFF` | `+0x430` | constante native, diferente do trace |

Os roots #13--#20, que sao registradores `r12`, `r13`, `r14`, `r15`, `rbp`,
`rdi`, `rsi` e `rax,` nao foram atingidos nas tres execucoes native. Portanto,
nao ha ainda comparacao native para esses oito itens.

Esta tabela separa tres fatos: o valor do trace, a estabilidade do native e a
variacao causada pela stack. `constante native` significa apenas que o valor
foi identico nas tres execucoes; nao prova que foi criado pelo harness nem que
nao seja um valor stale. Para chamar algo de garbage ou input inicial ainda e
necessario observar o writer native anterior ao primeiro uso ou repetir com
uma mutacao controlada do slot.

### Collapsed Causal Expression

```text
S0.field_0x140.bit62 =
    bit62(
        0xD1745D1745D17460 * RDX
      + R14
      + RAX
      mod 2^64
    )

S0.field_0x140.bit62 = 1
R15.bit54 = NOT(S0.field_0x140.bit62) = 0
DL = 1
selector = DEDDE
```

### Causal Chain

```text
LIVE_ON_ENTRY roots #1..#20
    -> state construction
    -> ContextBuilder_2D7801D
    -> 0x142D782C6 @ 590994
    -> S0.field_0x140.bit62 = 1
    -> R15.bit54 = 0
    -> DEDDE
    -> D449 corridor
```

### Terminal Model Gap

```text
The current artifacts do not resolve these live-on-entry identities to:
    DRIVER_INPUT.<field>
    KUSER[+offset]
    API_RESULT(<symbol>)
    HARNESS_STATE.<field>
    IMAGE_STATE(<RVA>)

They have no authoritative reaching writer in the analyzed occurrence and
remain concrete external state at the boundary of the available model.

---

# Consolidated Normative Status

This section incorporates the former `magic_d49_claims.md`. It is the
authority for classifying D449 findings. `OBSOLETE` and `INFERENCE` claims are
not premises for new analysis.

| Claim | Status | Current evidence or limit |
|---|---|---|
| `D4494E49` is generically an error | `OBSOLETE` | The wrapper explicitly accepts it as a special return; NTSTATUS semantics remain open. |
| `D4494E49` is an observed status/sentinel | `PROVEN` | `cmp eax,D4494E49` and the observed value in the return chain. |
| The observed execution reaches `142D5A490` | `OBSERVED` | `142D43486 jmp rax` targets `142D5A490`; the outer return is outside some trace windows. |
| SGM#1 and SGM#2 differ only in `R8` | `OBSOLETE` | Their inputs, state slots and writers also differ. |
| SGM#1 and SGM#2 have different entry state | `PROVEN` | `R15.bit54`, `+0x7C8`, `+0x848` and other leaves differ. |
| SGM#2 is the original producer of D449 | `OBSOLETE` | D449 is already present at the relevant stack boundary; the initial semantic producer is unresolved. |
| SGM#2 rematerializes/transfers D449 | `PROVEN` | `142E7EFA6` writes `[rsp+0x280] = D4494E49`. |
| `14304DD2F` materializes D449 on the observed LWK path | `OBSERVED` | `A1AECA2B * FA92D35B mod 2^32 = D4494E49`; this is not proof of the first producer. |
| `R15.bit54` differs between SGMs | `PROVEN` | `bt r15,0x36` observes `0` in SGM#1 and `1` in SGM#2. |
| `R15.bit54=1` avoids the observed D449 corridor | `PROVEN` | Controlled mutation reaches the alternate `DEDD9`/`142D5A47D` corridor; terminal status remains unproven. |
| The selector reaches `jmp r9` | `PROVEN` | Reaching definitions exist for `[rsp+0x638]` and `142E81693`. |
| `BL=1` at both gates | `PROVEN` | The `test dl,bl` events and values are observed; the upstream source differs. |
| Environmental dependency survives to D449 | `INFERENCE` | KUSER/API/host dependencies are observed syntactically, but survival to D449 is not closed. |
| `S0.field_0x140` differs between SGMs | `PROVEN` | `4009215EC8DC5300` versus `00808156314E6ACC`. |
| The SGM state word has discriminative writers | `PROVEN` | `142D782C6@590994` and `14304BE96@651983` produce different values. |
| The x62 loop is the cause of D449 | `INFERENCE` | Temporal association exists; the cross-round causal leaves are not closed. |

`PROVEN` means directly supported by events, writers or provenance artifacts.
`OBSERVED` describes an occurrence without closed causality. `INFERENCE` is an
explicit hypothesis. `OBSOLETE` cannot be used as a new premise.

## Active ZF and Route-Gate Gap

The former `d49_zf_provenance_gap_report.md` is consolidated here. The local
control mechanism is closed:

```text
BT r15,0x36 -> SETAE -> BL/AL normalization -> TEST DL,BL -> ZF -> CMOV
```

The unresolved semantic question is why the state entering that gate differs:

```text
SGM#1: [rsp+0x7C8] = 0x4009215EC8DC5300, writer 142D782C6
SGM#2: [rsp+0x7C8] = 0x00808156314E6ACC, writer 14304BE96
```

The first unresolved frontier is `[rsp+0x7C8]`, not the final `ZF`. Its writers
use different expressions and operands. The remaining unknowns are the first
external inputs to those writers, the upstream sources of `RDX`, `R9`, `RCX`,
`R14` and `[rsp+0x50]`, and the predecessor that selects the different local
`BL` forms. MemorySSA supplies reaching definitions but not semantic meaning.

The next useful analysis is an occurrence-scoped diff of both writers, opened
recursively to external leaves, with partial-register handling, repeated-value
detection and cycle protection. Further CMOV mutation or entry-register mocks
are not the next step.

## Canonical Value Comparison

The former `d49_canonical_value_comparison.md` is consolidated here. Compare
logical identities, not raw addresses:

```text
same raw value       -> numerical equality
different raw value  -> not sufficient for semantic divergence
relocated image      -> normalize image base first
stack value          -> normalize RSP, EA and occurrence first
predicate source     -> compare source, reducer output and route sink
```

At `142F60402`, the trace/harness logical image value is
`0x142C8A000`, while the live kernel contains a relocated image address
`fffff802'97406000`. This is an identity match only after image-base
normalization. The native route baseline is:

```text
SGM#1 S0[0x140] = 0x4009215EC8DC5300, bit62=1, selector=0xDEDDE
SGM#2 S0[0x140] = 0x00808156314E6ACC, bit62=0, selector=0xDEDD9
dispatcher = 0x142D68DDE / 0x142D5A47D
status = 0xD4494E49
```

These values are occurrence-scoped harness observations, not universal live
kernel constants. The reducer observation `AL=0` and `[rsp+0x30]=1` at
`142F606E4` also proves that `[rsp+0x30]` alone does not explain the aggregate;
at least one earlier reducer input is already zero.

## KUSER Environment Model

The two observed external reads are part of one temporal normalizer:

```text
KUSER_SHARED_DATA + 0x320 -> TickCount -> [rsp+0x218]
KUSER_SHARED_DATA + 0x004 -> TickCountMultiplier
[rsp+0x218] * TickCountMultiplier -> temporal value -> MBA normalizer
```

The current LWK models these kernel-side addresses through the KUSER shadow/
guest mapping. The values are temporal environment inputs, not constants to be
copied into the D449 arithmetic. The chain is structurally closed; the next
question is which downstream state, if any, consumes the normalized result.

## Execucao Canônica Do Harness

O `test_target_driver_entry_experimental` deve ser validado com as três
condições ambientais juntas:

```text
GS_VARIANT=windows_minimal
LWK_ADDRESS_MODE=hybrid
LWK_MOCK_NTOSKRNL=1
```

Comando canônico:

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid \
LWK_MOCK_NTOSKRNL=1 ./build-opt/test_target_driver_entry_experimental
```

O artefato completo correspondente é:

```text
out/windows_guest_findings/lwk_corrected_gs_v3_ntmock.log
```

Nesse run, os checks internos do harness passam:

```text
GS18                 YES
GS28                 YES
LOCKARRAY6           YES
RTL_PC_TO_FILE_HEADER YES
NT_PE                YES
NT_STATE_WRITES      YES
D449                 YES (0xD4494E49)
environment_milestones=PASS strict=YES
```

Isso não significa `STATUS_SUCCESS`: significa que o ambiente modelado passou
os contratos instrumentados e chegou ao sentinel D449 esperado.

O trial com `GS:[0x18] = 0` não é uma baseline válida para a investigação:
ele termina antes dos consumers necessários, com
`environment_milestones=FAIL` e `driver_status=STATUS_ACCESS_VIOLATION`.

## HTRACE E O Campo De Continuação

Os registros HTRACE V1 disponíveis contêm RIP, registradores, flags, opcode e
metadados de execução, mas não registram EA/valor de cada acesso de memória.
Uma busca direcionada não encontra `0x142C29010` nem um writer explícito desse
campo no HTRACE. Portanto:

```text
PROVEN: o HTRACE permite comparar rota, registradores e flags
NOT_PROVEN: writer nativo de [0x142C29010]
NOT_PROVEN: que o zero observado seja a inicialização semântica correta
```

Uma hipótese intermediária foi descartada: `R9=0xFFFFF802A5DFD000` na chamada
Windows de `RtlPcToFileHeader` não é o contexto de continuação. Pela ABI, essa
rotina usa `RCX` para o `PcValue` e `RDX` para o `BaseOfImage`; `R9` é incidental
nessa ocorrência. O contexto do dispatch continua sendo o valor calculado no
driver, `RBX + signext([RBX+0x28]) = 0x142C29000`.

## Captura Natural Longa: Estado Atual

A captura natural sem o HWBP de ignore foi executada sem sobrescrever
registradores, com `LWK_NT_MODE=image`, até a região final do wrapper. O artefato
é `/tmp/opencode/natural-jcc-16m.log`.

Resultado observado:

```text
steps_captured=15273586
crash_rip=0x142CBE173
fault=0x1AFDA4439
crash_rax=0x1AFDA4429
driver_status=0xC0000005
```

No trace LWK legado de 16M (`lwk-16mi.rktrace`, removido na limpeza de
2026-10-09), a mesma rota contém os valores históricos:

```text
15285002  0x142D2B075  RAX=0xD4494E49
15289294  0x142D43950  RAX=0x44CB0020
15289301  0x142CBE162  RAX=0x44CB0020
15289303  0x142CBE169  RAX=0x44CB0020
```

Assim, o modo transparente corrigiu a interferência do mecanismo de ignore, mas
não fechou a divergência terminal. O fato confirmado agora é que o LWK natural
não alcança `0x142D43950` antes de entrar no caminho de continuação calculada e
falhar em `0x142CBE173`; a origem do operando do `cmp` em `0x142CBE162` ainda não
está provada. `0xD4494E49` continua sendo resultado observado, não critério de
sucesso nem valor a ser forçado.

Além da auditoria instrumentada, a normalização completa dos eventos LWK não
encontra nenhum store em todo o intervalo `.riot0`
`0x142C29000..0x142C8AFFF`, não apenas em `+0x10`. Isso não prova qual camada
deveria inicializar o campo, mas restringe a causa: o valor não é produzido pelo
caminho de stores observado do driver nesse run; deve ser modelado como input de
loader/ambiente ou obtido por uma rota que o run atual não alcança.

No LWK, `0x142C29000` coincide com o início da seção `.riot0` da imagem do
driver, e o conteúdo inicial de `+0x10` é zero tanto em
`data/drivers/target_driver.sys` quanto em `dump_image.bin`. Isso é uma
observação sobre a imagem inicial, não uma prova de ownership: ainda é preciso
determinar se o Windows preenche esse campo por loader, setup externo ou outro
consumer antes do dispatch.

## GS28 E O Objeto Apontado

O baseline Windows registra valores concretos diferentes do perfil sintético
original do harness:

```text
GS:[0x18] = 0xFFFFF80155894000
GS:[0x28] = 0xFFFFF80155894870
[GS+0x28+0x68] = 0xFFFFF80159723880
```

O valor em `GS+0x28+0x68` é um ponteiro para outro objeto; não é o próprio
conteúdo de estado. Antes dessa distinção, o LWK apenas apontava o campo para
`0xFFFFF80010100000`, a página sintética de dados do mock. Quando os endereços
Windows observados são usados, o LWK precisa registrar também o backing do
objeto apontado. Sem esse alias, a execução falha no primeiro store em
`0xFFFFF8015972388C`; com o alias, os stores de estado passam e a execução
retorna ao caminho que ainda termina no dispatch alternativo.

Isso fecha um gap ambiental real de modelagem de objeto, mas não resolve o
D449 nem autoriza preencher `CONTINUATION_BASE`:

```text
GS18/GS28/LOCKARRAY_OBJECT: modelo Windows observável
NT_STATE_OBJECT_BACKING: alias necessário quando o ponteiro Windows é usado
D449: ainda presente
CONTINUATION_BASE: ainda não resolvida
```

## Step-Out HWBP E Ownership De `#DB`

O step-out não é semanticamente equivalente ao trace completo apenas por
desligar o `TF` durante a região. O HWBP de saída rearmava `TF`, mas o estado
mantinha `g_guest_tf_before_instruction=1`; o próximo `SIGTRAP` podia então ser
classificado como `#DB` guest em vez de trap exclusivamente do tracer.

A correção mínima marca o trap rearmado pelo HWBP como tracer-owned:

```text
SIGRT exit: guest_tf_before=0, tracer_tf=1
next SIGTRAP: não chama GUEST_DB_ENTER
```

O artefato `/tmp/opencode/frame2-stepout-hwbp-fixed-1m.log` valida essa parte:

```text
driver_status=0xD4494E49
crashed=0
steps_captured=204461
```

Isso remove o crash do mecanismo de saída, mas não transforma o step-out em
trace completo. O corpo ignorado continua sem as entregas de `#DB` guest que o
run completo processa. No-trace e step-out pertencem ao corredor sem essas
entregas; alinhar o step-out ao run completo exige virtualizar os efeitos dos
`#DB` omitidos, não forçar o JCC ou seu `RAX`.

O fast-path agora é fail-closed: um `TRAP_TRACE` observado em
`TRACE_IGNORE_IN_REGION`, com o TF do tracer desligado, desarma o HWBP do epoch
e segue pelo caminho normal de `observe_guest_debug_flags()` e
`deliver_guest_db_and_return()`. A captura `/tmp/opencode/frame2-stepout-hwbp-failclosed-1m.log`
observou:

```text
in_region_trap_trace=1
in_region_guest_db=1
rearm_trap=0
rearm_same_rip=0
crashed=0
```

Isso confirma que o evento anteriormente perdido era guest-owned e não um trap
de saída do HWBP.

O `PcValue` derivado do mesmo objeto também foi testado contra a identidade de
módulo observada no HTRACE. A janela `0xFFFFF80158A00000` contém
`0xFFFFF80159723888` com delta `0xD23888`; registrá-la no mock, junto com um
alias do PE header, faz `RtlPcToFileHeader` retornar a base Windows esperada.
Esse ajuste não altera o resultado: o fluxo continua lendo
`[0x142C29010] = 0`, calculando `0x4BE84` e escapando para o dispatch inválido.
Logo, a identidade do módulo é um gap ambiental independente, não o writer de
`CONTINUATION_BASE` nem a causa direta do `D4494E49`.

## Regressão Do Campo GS E Fix Permanente (2026-10-06)

### Sintoma

Run stepped (`LWK_TRACE_FROM_ENTRY=1`, cap 1M) crashava em `0x4BE84`:

```text
[CONT_BASE_READ] rip=0x142CBE173 base=0x0 offset=0x4BE84 target=0x4BE84
[FAULT_ENTRY] si_addr=0x4be84
driver_status=0xC0000005 crashed=1 steps_captured=694809
```

Run no-step (`LWK_NO_SINGLE_STEP=1`) era saudável (`D449`, `crashed=0`).

### Causa (FATO)

Comparando o build saudável de referência (`/tmp/lwk-canonical-boot-1m.log`,
2026-09-14) com o atual, na **mesma instrução** (`0x142D5F381`, `step=621206`,
leitura de `[GS28+0x68]`):

```text
GOOD: value=0xFFFFF80010100000  (dentro do módulo kernel 0xFFFFF80010000000)
      -> RtlPcToFileHeader(0xFFFFF80010100008) = 0xFFFFF80010000000
      -> [CONT_BASE_WRITE] new=0x140000000

BAD:  value=0xFFFF900000300000  (página OBJECT fora de qualquer módulo)
      -> RtlPcToFileHeader(0xFFFF900000300008) = 0
      -> writer 0x142CCC351 ausente -> base=0 -> jmp 0x4BE84
```

A mudança é **não commitada**: `materialize_gs_nonpaged_lock_object`
(`tests/test_target_driver_entry_experimental.c`) modelava o lock nonpaged pool
em `0xFFFF900000300000`, substituindo o
`register_gs_nonpaged_lock_alias`/`g_nt_kernel_data_guest` do HEAD. Isso viola
o contrato de identidade do `PcValue` GS-derivado (§"Contrato De Identidade Do
`PcValue` GS-Derivado"): o `PcValue` deixa de pertencer a um módulo registrado.

O KUSER foi descartado como causa: mutar `KUSER[0x320]`/`[0x004]` ou fixar o
tempo não altera o crash; os runs saudáveis têm o mesmo `[KUSER_STEP]` no
mesmo RIP.

### Fix permanente

O caminho correto já existia no runtime e não estava sendo usado:
`lwk_module_runtime_bind_profile()` (`src/nt/module_runtime.c`) lê um
`LWK_MODULE_RUNTIME_BINDING` (módulo + RVA + delta), promove a página de
`IMAGE_DATA` a writable (`lwk_page_provider_promote` +
`lwk_address_space_promote_image_write`) e valida o registry.

No harness:

```c
LWK_MODULE_RUNTIME_BINDING binding = {0};
binding.valid = 1;
snprintf(binding.module_name, sizeof(binding.module_name), "%s", "ntoskrnl.exe");
binding.field_rva = 0x00D23880;              /* RVA Windows observado */
binding.pc_value_delta = 8;
binding.writable_size = 0x1000;
binding.initial_source = LWK_MODULE_RUNTIME_INITIAL_ZERO; /* KSPIN_LOCK unlocked */
lwk_kernel_profile_set_module_runtime(&binding);

/* materialize_gs_nonpaged_lock_object() */
LWK_MODULE_RUNTIME lock_runtime;
if (lwk_module_runtime_bind_profile(&lock_runtime) == STATUS_SUCCESS)
    g_gs_nonpaged_lock_guest = lock_runtime.field_guest_va;
```

Não usar `LWK_REGION_OBJECT` sobre a imagem (o registro falha por overlap) nem
VA absoluta (`0xFFFF900000300000`). `INITIAL_NONE` (preservar os bytes da
imagem) deixa o lock travado e o driver gira; `INITIAL_ZERO` é o correto para
um `KSPIN_LOCK`.

### Resultado

```text
[LOCK_QUEUE_TARGET] guest=0xFFFFF80010D23880 pc_value=0xFFFFF80010D23888
                    source=MODULE_RUNTIME
[RTLPC_STUB_RESULT] pc=0xFFFFF80010D23888 module_base=0xFFFFF80010000000
[ENV_MILESTONE] NT_PE reached=YES MZ=YES PE=YES
stepped:  driver_status=0xC0000365 crashed=0 steps=694809->637391
no-step:  driver_status=0xC0000365 crashed=0
```

Classificação:

```text
GS-derived PcValue module/RVA rebasing:      FIXED (MODULE_RUNTIME)
RtlPcToFileHeader normal registry:           FIXED (resolve 0xFFFFF80010000000)
stepped crash at 0x4BE84:                    ELIMINATED (crashed=0)
writer 0x142CCC351:                          STILL NOT REACHED (próximo gap)
terminal 0xC0000365:                         OBSERVED (DriverEntry terminal; event origin per current proxy §3)
```

**Correção de claim histórico:** a atribuição acima a `ZwQueryInformationFile`
é `OBSOLETE`, não premissa. A VA `0xFFFFF80010734530` não foi executada no
no-step atual. A origem anteriormente investigada está em
`archive/docs/olhar_depois/error_status.md`: a rota
`vgkbootstatus.dat -> E000006B -> E000006C -> E0000050 -> C0000365`. O no-step
atual corrobora `E000006B/6C/50` e `RDX=E0000050, R9=C0000365` no caminho de
logging. A causa da escolha do estado bootstatus no profile atual deve ser
validada contra esse finding existente, não tratada como origem desconhecida.
Veja `archive/proxy-2026-11-03.md` §3 para os artefatos e limites daquela captura. O writer de
`CONTINUATION_BASE` continua não sendo alcançado; esse é um gap separado do
status C365.

O inventário de valores hardcoded e o padrão de derivação estão em
`docs/hardcoded_inventory.md`.

# 20. Redução de dependência do SGM (2026-12-10)

**FATO (estático)** — artefato `out/engineering/sgm_dependency.json`, produzido
por `lwk-tools/engineering/sgm_dependency.py --bytes 0x2200`.

Baixando o corpo do SGM `0x142E7CE6F..+0x2200` (1905 instruções, 4115 nós,
0 `UNRESOLVED`), o store da cauda `[rsp+0x280]` em `0x142E7EFA6` tem como
únicos inputs estruturais:

```text
frame_input_+0x28    lido em 0x142E7CE82
frame_input_+0xc8    lido em 0x142E7CE8A
frame_input_+0xd0    lido em 0x142E7CE92
frame_input_+0x1c0   lido em 0x142E7CEB9
+ 45 constantes (coeficientes do normal form afim)
+ 1 leitura de memória não resolvida (mem_input_2097)
```

O gate `bt r15, 0x36` (bit 54) em `0x142E7D5F9` tem:

```text
os mesmos 4 frame slots
+ 12 constantes
+ 1 leitura não resolvida DIFERENTE (mem_input_439)
```

A interseção é **exatamente** os 4 slots de entrada:

```text
shared    = {+0x28, +0xc8, +0xd0, +0x1c0}
tail_only = mem_input_2097
gate_only = mem_input_439
```

Leitura: `R9`, `RCX` e `RAX` da fórmula observada
`R8 = 0xDC5738802E42BD99 * R9 + RCX + RAX` são valores **intermediários**; a
base real do R8 são quatro slots do frame de entrada. O gate do bit 54 e o R8
compartilham essa mesma base. Isso **não** prova que as leituras não resolvidas
dependem dos slots (são over-approximation conservadora por alias de memória) e
**não** decide o valor do bit.

**CORREÇÃO DE FERRAMENTA** — `dependency_slice`/`_subgraph_nodes` seguiam apenas
`node.args`; nós `AFFINE` guardam coeficientes e termos em
`metadata["terms"]`/`commutative_normal_form`, então a fatia perdia produtores
(por exemplo o coeficiente `0xDC5738802E42BD99`). `producer_ids()` agora inclui
essas arestas, e o teste `ProducerIdsTests` fixa o comportamento.

**Limite conhecido**: a janela é lowering linear, não CFG; e as leituras
`MEM_INPUT` são o ponto onde o modelo de memória não prova ausência de alias.

# 21. SGM#1 no trace canônico: o slot é 1, o zero é do modelo (2026-12-10)

**Método** — janela de 1000 registros do RKTRACE canônico
`out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace`, regenerada com o
pipeline existente:

```text
lwk-tools/triton_trace_semantics.py --start-idx 591250 --end-idx 592250 \
  --outdir /tmp/opencode/sgm1-window
```

Artefato: `/tmp/opencode/sgm1-window/semantic_events.jsonl`. O replay dos
`changed_regs` a partir do PRE_STATE reproduz exatamente `R15 =
0xFFBFF6DEA13723AC` no gate, o mesmo valor da tabela de route gate — é o
SGM#1 documentado.

**FATO — a cadeia de AL no trace:**

```text
idx 591338  0x142D444C1  mov [rsp+0x128], rax   EA 0x6000007FDDB8 = 1
idx 591763  0x142E7D601  mov rax, [rsp+rcx+0x688]  EA 0x6000007FDDB8 = 1
idx 591761  0x142E7D5F9  bt r15, 0x36          R15=0xFFBFF6DEA13723AC, CF=0 (bit54=0)
idx 591762  0x142E7D5FE  setae dl              DL=1
idx 591767  0x142E7D61C  test eax, eax          ZF=0 (eax=1)
idx 591768  0x142E7D61E  setne al              AL=1
idx 591769  0x142E7D621  bt r14, 0x3b          R14=0x8050B10122D087B9, CF=0 (bit59=0)
idx 591770  0x142E7D626  setae bl              BL=1
idx 591771  0x142E7D629  and bl, al            BL=1
idx 591772  0x142E7D62B  xor bl, 1             BL=0, ZF=1
idx 591777  0x142E7D64B  test dl, bl           DL=1, BL=0 -> ZF=1 (igual)
idx 591779  0x142E7D651  mov [rsp+0x638], rcx  EA 0x6000007FDCA0 = 0xDEDD9
```

Ou seja, no trace o slot escrito por `0x142D444C1` é **1** (o mesmo valor que o
HyperDbg reporta para o helper), o `and bl,al` propaga 1, o `xor bl,1` zera BL
e o `cmovne` **não** é tomado: o selector é `0xDEDD9`.

**FATO — o zero é do Triton, não do trace.** O próprio evento registra:

```text
idx 591763 validation: registers_ok=false
  register_mismatches: ["rax:triton=0000000000000000/trace=0000000000000001"]
```

A afirmação documentada de que "no trace/provenance usado pelo LWK o mesmo slot
chega como zero" é, portanto, o valor do **modelo Triton**; o trace observado
entrega 1. A divergência `triton=0/trace=1` é uma divergência de modelo de
memória nessa instrução, não um estado diferente do guest.

**Consequência para o route gate.** A tabela anterior (`SGM#1: DL=1, BL=1,
test dl,bl verdadeiro, selector 0xDEDDE`) descreve o caminho do modelo. No
trace canônico o caminho é `DL=1, BL=0, test falso, selector 0xDEDD9`. Antes de
atribuir D449 ao `and bl,al`, é preciso reconciliar qual dos dois caminhos é o
do run de referência: a diferença de 5 entre `0xDEDD9` e `0xDEDDE` vem de
`imul ecx, r9d, 0x1cbc2a5d` vs `imul eax, r9d, 0xed166d16`, e depende de o
`cmovne` ser tomado.

**Limite**: janela de 1000 registros; o PRE_STATE é o estado do início da
janela; a store em `0x142E7D651` é inferida do trace (`inferred=true`), mas
`trace` e `triton_store` concordam em `0xDEDD9`.

# 22. Bloco do gate do SGM#1 desobfuscado (2026-12-10)

**Bloco**: `0x142E7D5F2..0x142E7D659` (20 instruções, 69 nós IR, 4 definições
de memória, **0 `UNRESOLVED`**). É a cauda do gate que materializa o selector.

**Pseudocódigo do store `0x142E7D651`** (expressão canônica do reducer):

```c
uint32_t r9d = (uint32_t)r9;
bool cond = (DL != 0) && (BL == 0);
uint32_t selector = cond ? (0x1CBC2A5D * r9d)     /* cmovne não tomado */
                        : (0xED166D16 * r9d);     /* cmovne tomado     */
store64(rsp + 0x638, selector);
```

A expressão crua emitida por `sgm_probe.py`:

```text
select(zext32_to_32((482093661 * (low32(in_r9)))),
       zext32_to_32((317297386 * (-low32(in_r9)))),
       not_bool(ZERO_TEST8((low8(write_low8(in_rdx, not_bool(BIT_TEST(in_r15, 0x36))))
                            & low8((... ^ 0x1))) == 0)))
```

`482093661 = 0x1CBC2A5D`; `317297386 = 0x12E992EA = -0xED166D16 (signed)`.

**Prova numérica contra o trace** (`selector_proof.py`, janela de
`sgm_selector_trace.json`):

```text
r9d = 0x0E57B1AD
branch 0: 0x1CBC2A5D * r9d = 0x000DEDD9  <- observado
branch 1: 0xED166D16 * r9d = 0x000DEDDE
observed store = 0x000DEDD9
proved: selector is one constant multiple of r9d
```

Ou seja: o gate não é uma caixa preta; o selector é **um de dois múltiplos
constantes de `r9d`**, escolhido por `DL && !BL`. No trace canônico (`DL=1`,
`BL=0`) o valor é `0xDEDD9`, coerente com a §21.

**Reprodução**:

```text
python3.10 lwk-tools/engineering/sgm_probe.py --start 0x142E7D5F2 --bytes 0x67 \
  --store-rip 0x142E7D651
python3.10 lwk-tools/engineering/selector_proof.py --start 0x142E7D5F2 \
  --end 0x142E7D659 --store-rip 0x142E7D651 \
  --trace-window out/engineering/sgm_selector_trace.json
```

**Limites**: janela linear (o bloco é straight-line até o store); a condição é
lida do IR e confirmada pelo trace, não provada por SMT; `DL`/`BL` vêm do
caminho executado, não de todos os caminhos.

# 23. Cauda do SGM desobfuscada e provada (2026-12-10)

**Bloco**: `0x142E7EF92..0x142E7EFB0` (5 instruções, 26 nós IR, **0
`UNRESOLVED`**). É a cauda que grava `[rsp+0x280]`.

**Forma fechada** (termos do AFFINE canônico):

```c
uint64_t r8 = 0xDC5738802E42BD99 * r9 + rcx + rax;   /* mod 2^64 */
store64(rsp + 0x280, r8);
```

Pseudocódigo emitido:

```text
store 0x142e7efa6: (-2569522939208483431 * in_r9 + in_rcx + in_rax)
```

`-2569522939208483431 = 0xDC5738802E42BD99` como inteiro de 64 bits com sinal.

**Prova numérica** (`selector_proof.py`, `out/engineering/sgm_tail_trace.json`):

```text
r9  = 0xFFFFFFF7AA2FE3E9
rcx = 0x3FF85F9FBBAC88EB
rax = 0x85F11076644B1D3C
evaluated      = 0x864DAB8CD1EBE168
observed store = 0x864DAB8CD1EBE168
```

Esta é a confirmação do que a §9 registrava como fórmula observada: o valor não
é uma coincidência de um run; é a expressão afim exata do bloco.

**Reprodução**:

```text
python3.10 lwk-tools/engineering/trace_window.py \
  --trace out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace \
  --start-idx 593180 --end-idx 593240 --rips 0x142E7EFA6 \
  --out out/engineering/sgm_tail_trace.json
python3.10 lwk-tools/engineering/selector_proof.py \
  --start 0x142E7EF92 --end 0x142E7EFB0 --store-rip 0x142E7EFA6 \
  --trace-window out/engineering/sgm_tail_trace.json
```

**Correção de legibilidade**: o printer juntava termos afins com espaço
(`-2569... * in_r9 in_rcx in_rax`); agora junta com `+`/`-` explícitos. Testes
de região continuam passando (74).

**Limites**: janela linear; a expressão é provada para os valores do trace, não
para todo estado.

# 24. Cadeia do R14 no gate: RESOLVED até o frame (2026-12-10)

**Método** — janela `591338..591770` do RKTRACE canônico (433 eventos) e
`trace_provenance.py --backward --at-rip 0x142E7D621 --explain-reg R14`:

```text
backward: target_pos=431 nodes=29
budget_status=COMPLETE cap_hit=0
REG R14 node=28 status=RESOLVED
```

**Cadeia** (artefato `out/engineering/sgm_r14_prov.explain.txt`):

```text
R14 = imul r8, r9          @0x142E7D412 (idx 591663)
  R8 = imul r8, r9         @0x142E7D3ED
    R8 = movabs 0xB512186C75E5A52A
    R9 = imul r9, rax      @0x142E7D018
      R9 = movabs 0xA9542F8F43F8935A
      RAX = and rax, r10
        R10 = not/and/not sobre RDX e RSI
          RDX = [rsp+0x750]  (EA 0x6000007FDDB8 = 1)
          RSI = not [rsp+0x6b0]
          RCX = [rsp+0x758]  (0x142CBE13C)
```

**FATO — as duas metades do gate compartilham o mesmo slot.** O `[rsp+0x750]`
lido em `0x142E7CE8A` tem EA `0x6000007FDDB8`, exatamente o slot que
`0x142D444C1` gravou (`[rsp+0x128]` = retorno do helper = 1). Ou seja, o `AL`
do gate (`0x142E7D601`) e a cadeia que produz `BL` (`R14.bit59`) **não são
independentes**: ambos derivam do mesmo slot de retorno do helper. Isso corrige
a leitura anterior de que `AL` e `BL` eram entradas separadas.

**Reprodução**:

```text
python3.10 lwk-tools/engineering/run.py loop --iterations 1 --minutes 15 \
  --run-id sgm-r14-i3      # improve-sgm-r14-provenance -> VERIFIED
```

**Nota de rerun**: a primeira execução foi `REJECTED` porque o `verify` greps
`status=RESOLVED` no arquivo errado (`.summary.txt`; o status está em
`.explain.txt`). O `verify` foi corrigido e a tarefa re-executada; a linha
rejeitada foi removida do ledger para não contar como falha da análise.

**Limites**: 29 nós, sem cap; os valores dos imuls aparecem como `UNKNOWN` no
explain porque o evento não carrega o valor simbólico, mas a estrutura está
fechada e o trace do gate confirma `R14=0x8050B10122D087B9` (bit59=0).

# 25. Começo inteiro: entry → big_block_obf_1 (2026-12-10)

**Escopo**: do entry `0x142CBE13C` até `0x142F83016` (`big_block_obf_1`),
passando pelos blocos do índice de execução. 15 blocos, 24.588 bytes.

| bloco | bytes | insns | nós | `UNRESOLVED` | memdefs |
|---|---:|---:|---:|---:|---:|
| `0x142CBE13C` wrapper | 70 | 27 | 74 | 0 | 6 |
| `0x142CB5E27` | 1 | 0 | 1 | 0 | 0 |
| `0x142D43471` call | 17 | 9 | 21 | 0 | 8 |
| `0x142CD1D41` | 1 | 0 | 1 | 0 | 0 |
| `0x142CD1D42` | 17 | 3 | 9 | 0 | 1 |
| `0x142D30ECD` hidden jmp | 258 | 56 | 249 | **3** | 18 |
| `0x142D30FDF` | 1 | 0 | 1 | 0 | 0 |
| `0x1432847A0` | 4009 | 888 | 1601 | 0 | 149 |
| `0x14328574A` | 14 | 3 | 14 | 0 | 0 |
| `0x143285764` | 1638 | 335 | 683 | 0 | 52 |
| `0x143285DCB` | 9 | 3 | 13 | 0 | 0 |
| `0x143285DDD` | 2578 | 587 | 963 | 0 | 57 |
| `0x1432867F0` | 6 | 2 | 13 | 0 | 0 |
| **`0x1432867FB` big obf** | 12222 | 3238 | 6145 | 0 | 70 |
| `0x142F83016` big obf 1 | 3747 | 743 | 2752 | 0 | 144 |

Totais: **5.894 instruções, 12.540 nós, 3 `UNRESOLVED`**.

**Único gap do começo**: o bloco `0x142D30ECD` (hidden jump) tem três
instruções não modeladas:

```text
cbw   ; AX = sext8(AL)
cwde  ; EAX = sext16(AX)
cmc   ; CF = !CF
```

Todo o resto do caminho de entrada, incluindo o big obf de 12.222 bytes
(3.238 instruções) e o `big_block_obf_1`, baixa com zero `UNRESOLVED`.

**Artefatos**: `out/engineering/entry/0x<start>.json` (um por bloco, com
`stores` e expressões). Execução: `run-id entry-all-i1`, 15/15 `VERIFIED`.

**Próximo alvo semântico**: modelar `cbw`/`cwde`/`cdqe`/`cmc` para zerar o
último gap do começo.

# 26. Fechamento de gaps do sweep: popfq, cbw/cwde, xchg (2026-12-10)

Primeiro lote de mnemônicos modelados no reducer:

- `popfq`/`popfd`: não deixam mais um `UNRESOLVED` órfão ao lado do nó
  `RESTORE_FLAGS` que já existia. Eram **162 blocos**.
- `cbw`/`cwde`/`cdqe`: `SEXT` de `al`/`ax`/`eax` (o `read_reg_node` já entrega
  `TRUNC8/16/32`). Fecha o hidden jump `0x142D30ECD` (**3 → 0**).
- `xchg r32, r32` (inclui `xchg esp,eax`): duas saídas `COPY` explícitas; se
  `rsp` participa, `stack_delta` é invalidado. Eram **31 blocos**.

**Medição** (rebaixando os 509 blocos que tinham gap, fora dos spans de loop):

```text
antes:  2.249 blocos, 1.753 limpos, 509 com gap
depois: 2.263 blocos, 1.938 limpos, 325 com gap
fixos:  185 blocos
```

Gaps restantes (top): `scasd` 54, `leave` 10, `retf` 10, `xlatb` 8, `int1` 7,
`cli` 7, `iretd` 7, `sti` 6, `int 0x48` 6, `lahf` 6. Vários desses blocos
começam em decode sobreposto (ex.: `0x14069D277`, que começa no meio de um
`add`), então parte do número é artefato de fronteira, não lacuna semântica.

Testes: 77 de regiões (+3 novos: `cbw/cwde/cmc`, `xchg`, `popfq`) e 34 do
supervisor.

# 27. Corpo inteiro do SGM: 54 chunks, 6 gaps (2026-12-11)

O sweep anterior nunca chegou ao SGM (morreu nos chunks dos spans de loop). O
run `sgm-full-i1` processou `0x142E7CE6F..0x142E8129F`:

```text
54 chunks, 51.307 bytes, 9.852 instruções
48 chunks com UNRESOLVED = 0
6 gaps totais (no máximo 1 por chunk)
```

Gaps (todos instruções isoladas, provavelmente de fronteira/decodificação):

```text
invd, scasd, movsb, loopne 0x142e7f153, fisttp, enter -0x76b7
```

**Observação de performance**: o chunk `0x142E7FCB4` (1 KB) gerou **239.325
nós IR** com 0 gaps — um blow-up de lowering, não um erro semântico. Vale
investigar separadamente (provavelmente decode desincronizado dentro do span).

Fora do SGM, o estado global segue ~2.311 blocos, ~1.855 limpos, ~318 com gap
(dominados por `scasd`/`retf`/`xlatb`/`int`/`cli`/`sti`).

# 28. Consumidor e produtor do slot-array: localizados (2026-12-11)

Busca estática por operandos `[rsp+0x638]` (selector) e `[rsp+0x688]` (array)
na janela `0x142E7CE6F..0x142EA0000`:

**Consumidor do selector**
```text
0x142E81554  mov rbx, [rsp+0x638]     ; rbx = selector
0x142E8155C  add rbx, r11
0x142E8155F  imul rbx, [rsp+0xb0]     ; selector entra na MBA seguinte
0x142E94D4D  mov rdx, [rsp+0x638]
0x142E94D55  not rdx
0x142E94D60  mov [rax], rdx           ; ~selector gravado no ponteiro
```
Ou seja: o selector **não** é um `jmp` direto; ele alimenta outra computação MBA
(`0x142E81554`) e é invertido/gravado em memória (`0x142E94D4D..60`).

**Produtor do slot-array (`[rsp+index+0x688]`)**
```text
0x142E908CF  mov [rsp+0x688], rcx
0x142E908E0  mov [rsp+0x690], r15
0x142E908F6  mov [rsp+0x698], rcx
0x142E9090D  mov [rsp+0x6a0], rcx
```
As expressões canônicas mostram que cada elemento é um `select` controlado
pelo mesmo estado de flags `UNKNOWN_FLAGS_0x142E908BF`:
```text
[rsp+0x688] = select(in_rcx,  slot_p1C0, flags_142E908BF)
[rsp+0x690] = select(in_r15,  slot_p1F0, flags_142E908BF)
[rsp+0x698] = select(slot_p60, slot_pD0, flags_142E908BF)
[rsp+0x6a0] = select(in_rbx,  slot_p98, flags_142E908BF)
```
Os quatro blocos (`0x142E81540`, `0x142E94D3D`, `0x142E908BF`, `0x142E81554`)
baixam com **0 `UNRESOLVED`**.

**O que ainda falta para fechar o contrato**: o estado de flags
`0x142E908BF` que controla os quatro `select` do produtor, e o alvo do
ponteiro gravado em `0x142E94D60`.

## 28.1 Flags do produtor resolvidas (2026-12-12)

O estado `UNKNOWN_FLAGS_0x142E908BF` que controla os quatro `select` do
slot-array foi resolvido a partir de `0x142E9086D`:

```asm
0x142E9087B  mov  r8, [rsp+0x258]
0x142E90883  and  al, r8b
0x142E90886  xor  al, 1
0x142E9088B  mov  r8, [rsp+0x1e8]
0x142E90893  test r8b, al
```

Expressão canônica do store `[rsp+0x688]`:

```text
select(slot_p100, slot_p1C0,
       not_bool(ZERO_TEST8((low8(slot_p1E8) &
                            low8((write_low8(in_rax, (slot_p258 & ...)) ^ 1))) == 0)))
```

Em forma legível:

```text
cond = ([rsp+0x1e8] & (((AL & [rsp+0x258]) ^ 1))) != 0
[rsp+0x688] = cond ? [rsp+0x100] : [rsp+0x1c0]
```

Os quatro stores usam o mesmo `cond` (o mesmo `test`). Entradas: `[rsp+0x1e8]`,
`[rsp+0x258]` e `AL`. O `AL` é `INPUT` na janela porque o bloco começa em
`0x142E9086D` (antes dele há bytes de anti-disassembly); o upstream de `AL` é o
que resta desse elo.

## 28.2 Correção: o produtor estático não está no caminho (2026-12-13)

Checagem contra o índice de blocos executados (`frame4-skip-10m.blocks.csv`):

```text
0x142E908CF  store [rsp+0x688]   NÃO executado
0x142E92287  store [rsp+0x638]   NÃO executado
0x142E944A5  load  [rsp+0x688]   NÃO executado
0x142E94D4D  load  [rsp+0x638]   NÃO executado
0x142E81554  load  [rsp+0x638]   EXECUTADO
```

Portanto o bloco `0x142E908CF` é um produtor **estático alternativo**, não o do
run observado. O único consumidor confirmado no caminho é `0x142E81554`.

**Onde o array realmente vive**: no gate, `rsp` do SGM é `0x60000007FD668` e
`[rsp+0x688]` = `0x60000007FDE30`; o `rsp` do caller em `0x142D444C1` é
`0x60000007FDC90`. Logo:

```text
[sgm_rsp + 0x688] == [caller_rsp + 0x1A0]
```

O slot-array está no **frame do caller**, não no frame do SGM. Os reads dentro
do SGM são somente leitura; o produtor é o setup do frame, **antes** da entrada
do SGM.

**Tentativa de provenance**: janelas `589000..591400` e `591000..591400` com
`--explain-addr 0x60000007FDE30` retornam `target not found`. O frame foi
escrito muito antes; o write não está nessas janelas.

**Estado**: consumidor confirmado (`0x142E81554`); produtor do array segue
aberto, agora localizado no setup do frame do caller (bootstrap), não no SGM.

# 29. O que as fórmulas significam e de onde vêm os inputs (2026-12-13)

**O que são**: as duas formas fechadas são passos de **mixer/hash de estado**,
não um algoritmo nomeado. `selector` é uma transição linear condicional
(`y = (k1 ou k2) * x`) e a cauda é um passo multiplica-soma
(`y = k3*x + a + b`). Os coeficientes são ímpares, típicos de mixer; não são
primos FNV (`c64 mod 0x100000001B3 = 0x7EB7DA8971`) e não bateram com
constantes conhecidas.

**Inputs do gate (valores do trace)**
```text
r15 = [rsp+rax+0x688] = 0x4009215EC8DC5300   bit54=0 -> DL=1
r14 = 0x8050B10122D087B9                     bit59=0
AL  = 1 (slot do helper)                     -> BL=0
r9d = 0x0E57B1AD
```

**Inputs da cauda (valores do trace)**
```text
r9  = 0xFFFFFFF7AA2FE3E9
rcx = 0x3FF85F9FBBAC88EB
rax = 0x85F11076644B1D3C
```

**Ligação nova (redução de verdade)**: o `r9` da cauda foi resolvido em 210
nós (`out/engineering/sgm_r9_tail.explain.txt`) até o **mesmo slot-array**:

```text
0x142E7EFA6  R8 <- ... r9
0x142E7EF8C  r9 = not r9
0x142E7EF89  r9 = and r9, r15          ; 0x855D01C16 & r15 -> FFFFFFF7AA2FE3E9
0x142E7EF86  r9 = not r9
0x142E7EF78  r9 <- [rsp+0x178] = 0
0x142E7E8E9  [rsp+0xf8] <- rdx
0x142E7E685  rdx <- rbx
0x142E7E513  rbx <- rdx
0x142E7E502  rdx <- [rsp+rcx+0x688] = 0x60000007FDF10 (valor 0x855D01C16)
```

Portanto **gate e cauda consomem o mesmo slot-array**. O SGM é um mixer que
percorre os elementos de `[caller_rsp + ...]` e os dobra em `R8`; o gate escolhe
qual dos dois multiplicadores aplicar ao estado.

**Próxima redução**: resolver `rcx` e `rax` da cauda pelo mesmo caminho. Se os
três vierem do slot-array, a cauda vira `R8 = F(slot_array)` e o mixer fica
fechado.

## 35. STATUS_SUCCESS ambiental e semântica dos pins de tempo/TSC (2026-12-18)

`FATO` — depois das correções ambientais desta rodada (CPUID/HWBP, globais de
objeto/ntoskrnl, `moffs64`/KUSER, emulação XCHG + correção SIB e binding de
`ZwCreateFile`/`NtCreateFile`), o run pinned nativo
(`/tmp/opencode/fix_zwcreate_native.log`) termina em:

```text
[NATIVE_DRIVER_ENTRY] entry=0x0000000142CBE13C guest_rsp=0x00006000007FDFD8 gate=0x0000670000000000 gate_seen=1 gate_error=0 status=0x00000000
driver_status=0x00000000 (STATUS_SUCCESS)
crashed=0 trace_active=0 trace_done=0 trace_lost=0 steps_captured=0
[STUB_CALL_COUNTS] total=345 unique=32
[HOST_LEAK_AUDIT] modeled_regions=3 leaks=0
[ENV_MILESTONE] D449 reached=NO value=0x00000000
environment_milestones=FAIL strict=YES
exit=4
```

O `0` é o `RAX` real capturado no return gate do `DriverEntry`
(`gate_seen=1`, `gate_error=0`), não um valor injetado. O `exit=4` do processo
é só o gate legado `environment_milestones` (milestones do caminho D449), não o
status do driver. O target permanece com SHA-256
`04a449c0ff862b87d3f0c67201d2f9264d0965591b45feae30ba1eedc28dc188`.

`FATO` — a rota que produzia `D4494E49`/C22/C7A não é percorrida neste ambiente
modelado: `D449 reached=NO value=0x00000000`. As seções históricas de origem,
gate, encoder e cadeia de slots de D449 continuam válidas para os traces em que
aquela rota era selecionada; não são removidas nem promovidas a “causa única”.

`FATO` — **não é necessário** pinar TSC/relógio para o alvo chegar a
`STATUS_SUCCESS`. O run de dia a dia
`/tmp/opencode/real_default_native.log`, com apenas:

```text
GS_VARIANT=windows_minimal
LWK_ADDRESS_MODE=hybrid
LWK_NT_MODE=image
LWK_NO_SINGLE_STEP=1
LWK_NO_FAULT_ENTRY_LOG=1
./build-opt/test_target_driver_entry_experimental
```

(sem `LWK_RDTSC_PIN`, sem `LWK_DETERMINISM_PROFILE`, sem `LWK_DETERMINISM`, sem
`LWK_NTOSKRNL_PATH` e sem pins de base) também termina com:

```text
[NATIVE_DRIVER_ENTRY] ... gate_seen=1 gate_error=0 status=0x00000000
driver_status=0x00000000 (STATUS_SUCCESS)
crashed=0
[STUB_CALL_COUNTS] total=345 unique=32
D449 reached=NO value=0x00000000
exit=4
```

Esse run usou o kernel real do cache (`current.json`, sha `f231c783…`,
build `10.0.28000.3779`) em `guest=0xFFFFF80010000000`; não há linha
`[RDTSC_PIN_CONFIG]` nem `[RDTSC_PIN_NATIVE]`/`PR_SET_TSC`: o `RDTSC` executou
nativamente com o TSC real do host, e o relógio/KUSER vieram do host. Portanto
os pins de TSC/determinismo são para **reprodutibilidade/comparação LWK×KE**,
não uma dependência funcional do caminho atual.

### 35.1 O que cada variável desta config faz

- **`LWK_NO_SINGLE_STEP=1`** — modo de execução, não input de ambiente: desliga
  TF/single-step (limpa trace flag, usa execução nativa com faults/HWBP) e
  liga os traps nativos de CPUID e, se houver pin, de `RDTSC`. Sem ela o
  harness ainda entra no modo traçado legado; isso deveria idealmente ser
  invertido (nativo default, single-step opt-in), mas o default atual ainda
  não foi alterado.
- **`LWK_RDTSC_PIN=0x...`** — opt-in; com `LWK_NO_SINGLE_STEP=1`, arma
  `prctl(PR_SET_TSC, PR_TSC_SIGSEGV)` e emula/reescreve `RDTSC` (`0F 31`,
  e `RDTSCP` `0F 01 F9` com `RCX=0`) para o valor fixo `EDX:EAX` informado
  (no modo TF, reescreve após a instrução aposentada). O valor
  `0x186529B8A004E0` é o mesmo `KERNEMUL_RDTSC_VALUE` do `run_pinned.sh`; o
  pacote usa TSC como entropia/estado de VM, então fixar dos dois lados é
  necessário para comparar chunks/flags. Sem a variável, o `RDTSC` é real.
- **`LWK_DETERMINISM_PROFILE=...`** — opt-in; carrega o JSON
  (`tests/profiles/determinism-ke.json`) e ativa o perfil determinístico:
  `system_time_base_100ns = boot_time_100ns = 0x01DC000000000000`,
  `tick_base_ms=0`, `clock_increment_100ns=10000`, usado por
  `KeQuerySystemTimePrecise`, `KeQueryPerformanceCounter`,
  `ExSystemTimeToLocalTime`, `SystemTimeOfDayInformation`, KUSER
  (`SystemTime`/`InterruptTime`/`TickCount`/TimeZone/Qpc/build/cookie/processor
  count) e stubs de ambiente correspondentes. É o perfil que casa com os
  defaults do Kernemul para comparação.
- **`LWK_DETERMINISM=1`** — fallback opt-in quando **não** há profile: ativa os
  defaults internos (base `0x01DC000000000000` com 1 hora de uptime,
  `tick_base_ms=3600000`, pid 4, tid 372, 4 processadores, build 19045,
  cookie `0x12345678`, RNG determinístico). Quando `LWK_DETERMINISM_PROFILE`
  está presente, o profile já seta `enabled=1`; `LWK_DETERMINISM=1` é
  redundante (o `run_pinned.sh` mantém os dois). Sem ambos, os stubs usam
  relógio/KUSER reais do host.
- **`LWK_NO_FAULT_ENTRY_LOG=1`** — só log: por presença
  (`getenv(...) == NULL ? 1 : 0`; qualquer valor, inclusive `0`, desliga),
  suprime a linha `[FAULT_ENTRY]` por fault no handler de SIGSEGV. Não altera
  memória, registradores, fluxo nem status.

### 35.2 Limites e escopo do resultado

- `PsCreateSystemThread` foi chamado 4 vezes no run pinned e no run real
  (4 pares `SystemThread.KTHREAD/ETHREAD` + 4 stacks guest). O stub apenas
  enfileira no scheduler cooperativo; `LWK_SCHEDULE_SYSTEM_THREAD` não estava
  setado, então nenhuma das 4 threads foi escalonada/executada
  (`PsTerminateSystemThread` ausente, sem marcadores de scheduler). O harness
  inicia o `DriverEntry`, para no return gate e destrói o estado guest; não
  modela o driver carregado depois nem IRQs/dispatch. Logo, `STATUS_SUCCESS`
  aqui é o retorno do `DriverEntry`, não validação das 4 worker threads
  pós-load.  Investigação dedicada das 4 threads e das fases de runtime
  pós-load ausentes: `docs/threads_investigation.md`.
- Em modo nativo o harness ativa por default os fast-paths direcionados para
  os loops `0x9F800`/`0x9F961` (cópia/fill SSE) e o helper de busca `0x8E435`;
  eles reproduzem a semântica de memória em bloco, mas não constituem um
  emulador genérico instruction-by-instruction nessas regiões. Não havia
  mutações/forçamento ativos (`manual semantic patches=0`,
  `force_zero_predicates=0`, `sgm_mutation=0`, `invert_zf_at_cmov=0`,
  `mut_route_r15_bit54=0`, `KUSER byte rewriting=0`).
- A validação single-step do mesmo input pinned estourou timeout de 300 s
  (`exit=124`) no loop de virtualização de `PUSHFQ` em
  `0x142D3F939`/`0x142D3F94E`; o run nativo é a referência deste resultado.
  Detalhes em `docs/lwk_ke_alignment.md §8.26–§8.27`.

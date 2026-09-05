#!/usr/bin/env python3
"""
apply_pe_patches_v11_BOOLEAN_DATAFLOW_FIX.py

Patcher/desofuscador de PE com macros locais + validacao barata, guiado por DUAS fontes dinamicas:
  --jumps new_jumps.log      controle/branches/RFLAGS nos eventos
  --steps steps_full.log     uma linha por instrucao, estado ANTES da instrucao

Ideia da v10:
  nao cadastrar cada endereco manualmente quando a regra e geral.

Regras GENERALIZADAS aplicadas com --force:
  G1 DIRECT_CALL_THUNK_FLATTEN
     CALL A, onde A inicia uma cadeia de JMPs diretos, vira CALL destino_final.

  G2 DIRECT_JMP_CHAIN_FLATTEN
     JMP A -> JMP B -> ... vira JMP destino_final, ate onde couber no MESMO
     tamanho da instrucao original. Tambem pode pular blocos SPRAY provados mortos.

  G3 TEST_JCC_RESOLVE
     Jcc imediatamente apos TEST:
       - TEST sempre limpa CF/OF;
       - TEST reg,0 tambem fixa ZF=1,SF=0,PF=1.
     Se a condicao fica constante, Jcc vira JMP ou NOP. Se o caminho tomado cai
     em trampolines JMP, tenta ir ao alvo mais distante que ainda caiba.

  G4 CALL_RET_OPAQUE_JUMP
     CALL -> stub RET puro -> cadeia opaca observada no new_jumps.log vira JMP
     direto para o alvo logico. O steps_full.log confirma que o CALL realmente
     entrou no stub esperado no run.

  G5 DEAD_CONSTANT_SPRAY_TARGET
     Detecta blocos MOV-immediate spray e usa um indice RIP->successor para provar
     kills de registrador/FLAGS. O steps_full.log e lido UMA vez; nao existe mais
     a segunda varredura O(N*K) da v5.

  M1 MACRO_DEAD_OVERWRITE_RUN
     MOV R,A ; MOV R,B ; ... ; MOV R,Z  => NOPs ; MOV R,Z
     As escritas anteriores sao dead stores por identidade arquitetural. Quando
     Triton estiver disponivel, --verify auto tambem faz differential execution
     nos estados concretos observados daquele RIP.

  M2 MACRO_DEAD_TEST_ZERO
     TEST x,0 antes de JMP/CALL_RET pode virar NOP se o indice do trace provar que
     FLAGS sao sobrescritas antes de qualquer leitor no caminho observado.

  M3 MACRO_DEAD_DEF_BEFORE_OVERWRITE
     MOV R64,imm ; <write-only full overwrite de R64/R32> => NOP ; overwrite
     Ex.: MOV RAX,C ; IMUL EAX,R14D,K. Escrever EAX redefine RAX inteiro
     (zero-extension), e o IMUL de 3 operandos nao le o EAX/RAX anterior.
     A macro patcha apenas a definicao morta; a verificacao Triton inclui a
     instrucao-killer para comparar estados depois da reconvergencia local.

  M4 INDIRECT_TARGET_MBA
     Detecta uma familia de tail MBA que reconstrói um alvo de JMP indireto.
     Para o formato reconhecido, prova algebricamente:
         RAX_final = T | A
     onde T e o valor carregado de [rsp+slot] antes de NOT R10 e A e o RAX
     de entrada da rede. A reescrita fisica reduz a sub-rede
         R8=2D; RCX=~C&R10; R8-=RCX
     para
         R8=3D-R10
     preservando os live-outs; RCX/FLAGS intermediarios sao provados mortos
     pela cauda estrutural antes de qualquer uso. O report tambem registra o
     target observado e se A==0 em todas as ocorrencias do trace.

  M5 MACRO_BOOLEAN_XOR_*
     Generaliza a rede XOR de De Morgan da v9. Reconhece formas in-place e
     copy-in, e aceita misturas de NOT bytewise com XOR reg8,1 quando um
     interpretador abstrato prova que as entradas sao booleanos canonicos 0/1.
     As variantes reduzem redes de 8/9 instrucoes a MOV opcional + XOR r8,r8.

  M6 MACRO_CONTRADICTORY_SIGN_ZERO
     Reconhece o predicado impossivel:
         signbit(x) & (x == 0) == 0
     quando o sign-bit vem de SHR reg32,31 e o zero-test vem do mesmo TEST x,x.
     O AND final vira XOR dst8,dst8, preservando o byte resultado zero.

  M7 MACRO_BOOL_SCALE_MASK_IDENTITY
     Quando um byte provadamente booleano e zero-extendido, multiplicado por K
     e depois mascarado por M, remove AND low8,M se K.low8 ja for subconjunto
     de M. Exemplo observado: bool * 0x35; AND CL,0x3F -> AND redundante.

   M8 NEAR_NEG_COEFF_MBA (report-only)
      Identifica IMULs adjacentes com coeficientes signed negativos consecutivos
      (-K, -(K+1)) ou coeficientes complementares (+K, -K). A deteccao e
      estrutural; nao reescreve o bloco sem prova de live-outs, FLAGS e
      particoes booleanas complementares.

Analises report-only novas:
  - SMALL_BYTE_DOMAIN: reconhece encoders de dominio pequeno como
      (2*x)&0x0E, (x<<2)&4, (5*x)&7, ((-x^2)<<2)&0x1C.
  - PACKED_FIELD_EXTRACT: reconhece SHR/AND, SHR/TEST e BT+SETcc que extraem
    campos pequenos de uma word de status, sem reescrever codigo ja canonico.

Melhorias da v10:
  - lattice path-local de booleanos canonicos 0/1, com fatos all-hit por RIP;
  - XOR-MBA em variantes com XOR reg8,1 agora e reconhecido com prova de dominio;
  - redes XOR adjacentes propagam o fato booleano do resultado;
  - pequenos valores/bitfields passam a aparecer semanticamente no report.

Melhorias herdadas da v9:
  - o sampler de INDIRECT_TARGET_MBA reconhece LEA por estrutura, nao por uma
    string textual exata do disassembler;
  - o report separa verificacoes Triton passed/failed/no-samples/unavailable;
  - redes booleanas so sao reescritas com prova arquitetural + liveness local.

Patches ainda especificos porque exigem geracao de codigo, nao apenas retarget:
  - 142CD1D42: materializacao do target constante antes de JMP RAX.
  - 142E8B499: rede booleana NOT/AND reduzida algebricamente para qualquer input.

Seguranca:
  - nunca muda tamanho de regiao;
  - sempre verifica bytes do PE no site alterado;
  - --force NAO ignora mismatch de bytes;
  - regras dinamicas exigem steps_full.log + new_jumps.log do caminho observado;
  - blocos arithmetic/scratch que escrevem memoria NAO sao apagados so porque
    parecem ruidosos: precisam de prova de liveness/consumidor.

Uso:
  python apply_pe_patches_v11_BOOLEAN_DATAFLOW_FIX.py \
    --input data\\drivers\\target_driver_original.sys \
    --output data\\drivers\\target_driver.sys \
    --jumps new_jumps.log \
    --steps steps_full.log \
    --force --dry-run
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import time
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

MASK64 = (1 << 64) - 1
GPRS = ("rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp",
        "r8","r9","r10","r11","r12","r13","r14","r15")


class PatchError(RuntimeError):
    pass


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]
def sha256(b): return hashlib.sha256(b).hexdigest()
def fmt_bytes(b): return " ".join(f"{x:02X}" for x in b)
def fmt_addr(x): return "" if x is None else f"0x{x:016X}"
def fits_i8(x): return -128 <= x <= 127
def fits_i32(x): return -(1 << 31) <= x <= (1 << 31) - 1


# ---------------------------------------------------------------------------
# PE
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    @property
    def mapped_span(self): return max(self.virtual_size, self.raw_size)


@dataclass
class PEInfo:
    image_base: int
    size_of_image: int
    sections: list[Section]

    def rva_to_raw(self, rva: int, size: int = 1):
        first_raw = min((s.raw_offset for s in self.sections if s.raw_offset), default=0)
        if first_raw and 0 <= rva < first_raw and rva + size <= first_raw:
            return rva, Section("<headers>", 0, first_raw, 0, first_raw)
        for s in self.sections:
            if s.virtual_address <= rva < s.virtual_address + s.mapped_span:
                d = rva - s.virtual_address
                if d + size > s.raw_size:
                    raise PatchError(f"RVA 0x{rva:X} in {s.name} is not file-backed for size 0x{size:X}")
                return s.raw_offset + d, s
        raise PatchError(f"RVA 0x{rva:X} does not map to a PE section")

    def va_to_raw(self, va: int, size: int = 1):
        if va < self.image_base:
            raise PatchError(f"VA {fmt_addr(va)} below image base")
        rva = va - self.image_base
        raw, sec = self.rva_to_raw(rva, size)
        return raw, sec, rva

    def contains_va(self, va: int):
        return self.image_base <= va < self.image_base + self.size_of_image


def parse_pe(buf: bytes | bytearray):
    if len(buf) < 0x100 or buf[:2] != b"MZ": raise PatchError("not MZ")
    peoff = u32(buf, 0x3C)
    if buf[peoff:peoff+4] != b"PE\0\0": raise PatchError("bad PE signature")
    fh = peoff + 4
    nsec = u16(buf, fh + 2)
    szopt = u16(buf, fh + 16)
    opt = fh + 20
    magic = u16(buf, opt)
    if magic == 0x20B:
        ib = u64(buf, opt + 0x18)
        soi = u32(buf, opt + 0x38)
    elif magic == 0x10B:
        ib = u32(buf, opt + 0x1C)
        soi = u32(buf, opt + 0x38)
    else:
        raise PatchError(f"unsupported PE optional magic 0x{magic:X}")
    so = opt + szopt
    secs=[]
    for i in range(nsec):
        o=so+i*40
        name=bytes(buf[o:o+8]).split(b"\0",1)[0].decode("ascii",errors="replace") or f"sec{i}"
        secs.append(Section(name,u32(buf,o+12),u32(buf,o+8),u32(buf,o+20),u32(buf,o+16)))
    return PEInfo(ib,soi,secs)


# ---------------------------------------------------------------------------
# Instruction encoders/decoders we need (no external disassembler)
# ---------------------------------------------------------------------------

def decode_rel32_call_target(src: int, data: bytes):
    if len(data) >= 5 and data[0] == 0xE8:
        return (src + 5 + struct.unpack_from("<i", data, 1)[0]) & MASK64
    return None


def encode_rel32_call(src: int, dst: int):
    d = dst - (src + 5)
    if not fits_i32(d): raise PatchError(f"CALL rel32 out of range {fmt_addr(src)} -> {fmt_addr(dst)}")
    return b"\xE8" + struct.pack("<i", d)


def decode_direct_jmp(src: int, data: bytes):
    if len(data) >= 2 and data[0] == 0xEB:
        return (src + 2 + struct.unpack_from("<b", data, 1)[0]) & MASK64, 2
    if len(data) >= 5 and data[0] == 0xE9:
        return (src + 5 + struct.unpack_from("<i", data, 1)[0]) & MASK64, 5
    return None, 0


def encode_same_size_jmp(src: int, dst: int, size: int):
    if size == 2:
        d=dst-(src+2)
        return None if not fits_i8(d) else b"\xEB"+struct.pack("<b",d)
    if size == 5:
        d=dst-(src+5)
        return None if not fits_i32(d) else b"\xE9"+struct.pack("<i",d)
    return None


def decode_direct_jcc(src: int, data: bytes):
    if len(data) >= 2 and 0x70 <= data[0] <= 0x7F:
        return (src + 2 + struct.unpack_from("<b",data,1)[0]) & MASK64, 2
    if len(data) >= 6 and data[0] == 0x0F and 0x80 <= data[1] <= 0x8F:
        return (src + 6 + struct.unpack_from("<i",data,2)[0]) & MASK64, 6
    return None, 0


def encode_taken_jcc_as_jmp(src: int, dst: int, original_size: int):
    if original_size == 2:
        d=dst-(src+2)
        return None if not fits_i8(d) else b"\xEB"+struct.pack("<b",d)
    if original_size == 6:
        d=dst-(src+5)
        return None if not fits_i32(d) else b"\xE9"+struct.pack("<i",d)+b"\x90"
    return None


def read_pe_bytes(pe: PEInfo, work: bytearray, va: int, n: int):
    raw,_,_=pe.va_to_raw(va,n)
    return bytes(work[raw:raw+n])


def follow_direct_jmps(pe: PEInfo, work: bytearray, start: int, max_depth: int = 32):
    """Returns [start, next, ..., final]. final is first non-direct-JMP VA."""
    out=[start]
    seen={start}
    cur=start
    for _ in range(max_depth):
        if not pe.contains_va(cur): break
        try: data=read_pe_bytes(pe,work,cur,5)
        except PatchError: break
        nxt,sz=decode_direct_jmp(cur,data)
        if not sz or nxt is None or nxt in seen: break
        out.append(nxt); seen.add(nxt); cur=nxt
    return out


# ---------------------------------------------------------------------------
# Parse generic textual instructions from steps/jumps
# ---------------------------------------------------------------------------

DIRECT_CTRL_RE = re.compile(r"^\s*(?P<m>call|jmp|j[a-z]+)\s+(?:0x)?(?P<t>[0-9a-fA-F]{8,16})\b",re.I)
MOV_IMM_RE = re.compile(r"^\s*mov\s+(?P<r>r(?:ax|bx|cx|dx|si|di|bp|sp|8|9|10|11|12|13|14|15))\s*,\s*(?:0x)?(?P<v>[0-9a-fA-F]+)\s*$",re.I)
TEST_ZERO_RE = re.compile(r"^\s*test\s+[^,]+\s*,\s*(?:0x)?0+\s*$",re.I)
TEST_RE = re.compile(r"^\s*test\b",re.I)


def norm_hex(s: str | None):
    if not s: return None
    s=s.strip().replace("`","")
    if s.lower().startswith("0x"): s=s[2:]
    try: return int(s,16) & MASK64
    except ValueError: return None


def parse_direct_ctrl(ins: str):
    m=DIRECT_CTRL_RE.match(ins or "")
    if not m: return None,None
    return m.group("m").lower(), int(m.group("t"),16)


def mnemonic(ins: str):
    m=re.match(r"^\s*([a-zA-Z][a-zA-Z0-9]*)",ins or "")
    return m.group(1).lower() if m else ""


def is_control_ins(ins: str):
    m=mnemonic(ins)
    return m in {"call","ret","jmp"} or m.startswith("j")


# ---------------------------------------------------------------------------
# new_jumps.log knowledge
# ---------------------------------------------------------------------------

ADDR_RE=r"(?:0x)?[0-9A-Fa-f]{8,16}"
JUMP_LINE_RE=re.compile(rf"^\s*Jump\s+from\s+(?P<src>{ADDR_RE}).*?\sins=\[(?P<ins>[^]]*)\](?P<tail>.*)$",re.I)
JUMP_INS_RE=re.compile(rf"(?P<m>ret|call|jmp|j[a-z]+)\b(?:\s+(?P<op>[^\s]+))?",re.I)

@dataclass
class JumpEvent:
    idx:int; src:int; mnem:str; target:int | None; raw:str
    kind:str=""; chain_target:int | None=None; chain_id:int | None=None


def parse_jump_line(idx,line):
    m=JUMP_LINE_RE.match(line)
    if not m:return None
    src=norm_hex(m.group("src")); ins=(m.group("ins") or "").strip()
    im=JUMP_INS_RE.search(ins)
    if src is None or not im:return None
    mn=im.group("m").lower(); op=(im.group("op") or "").strip().rstrip(",")
    target=norm_hex(op)
    return JumpEvent(idx,src,mn,target,line.rstrip("\n"))


def initial_jump_kind(e):
    if e.mnem=="ret":return "RET"
    if e.mnem=="call":return "CALL" if e.target is not None else "CALL_INDIRECT"
    if e.mnem=="jmp":return "DIRECT_JMP" if e.target is not None else "INDIRECT_JMP"
    if e.mnem.startswith("j"):return "COND_JMP" if e.target is not None else "COND_JMP_UNKNOWN"
    return "UNKNOWN"


def mark_call_ret_chains(events):
    for e in events:e.kind=initial_jump_kind(e)
    for i,e in enumerate(events[:-1]):
        if e.kind=="CALL" and e.target is not None:
            n=events[i+1]
            if n.src==e.target and n.mnem=="ret":
                e.kind="PAD_CALL_RET"; n.kind="PAD_RET_FOR_CALL_RET"
    for e in events:
        if e.kind in {"DIRECT_JMP","COND_JMP"} and e.target is not None and abs(e.target-e.src)<=0x20:
            e.kind="PAD_NEAR_JMP" if e.mnem=="jmp" else "PAD_NEAR_JCC"
    i=0;n=len(events)
    while i<n:
        e=events[i]
        if e.kind!="PAD_CALL_RET": i+=1; continue
        j=i+1; real=None; real_idx=None; consumed=False
        while j<n:
            x=events[j]
            if x.kind=="PAD_RET_FOR_CALL_RET": consumed=True; j+=1; continue
            if x.kind in {"PAD_NEAR_JCC","PAD_NEAR_JMP","COND_JMP","DIRECT_JMP"} and x.target is not None:
                real=x.target; real_idx=j; consumed=True; j+=1; continue
            break
        if real is not None and consumed and real_idx is not None and real_idx!=i+1:
            e.kind="CALL_RET_TRAMPOLINE"; e.chain_target=real; e.chain_id=i
            for k in range(i+1,real_idx+1):events[k].chain_id=i
            i=real_idx+1
        else:i+=1


@dataclass
class JumpKnowledge:
    events:list[JumpEvent]
    call_chains:dict[int,tuple[int,int,int]]


def load_jumps(path:Path):
    ev=[]
    with path.open("r",errors="replace",encoding="utf-8") as f:
        for i,l in enumerate(f):
            x=parse_jump_line(i,l)
            if x:ev.append(x)
    mark_call_ret_chains(ev)
    obs=defaultdict(list)
    for e in ev:
        if e.kind=="CALL_RET_TRAMPOLINE" and e.target is not None and e.chain_target is not None:
            obs[e.src].append((e.target,e.chain_target))
    chains={}
    for src,vals in obs.items():
        u=sorted(set(vals))
        if len(u)==1: chains[src]=(u[0][0],u[0][1],len(vals))
    return JumpKnowledge(ev,chains)


# ---------------------------------------------------------------------------
# steps_full.log knowledge
# ---------------------------------------------------------------------------

STEP_FIELD_RE=re.compile(r'(?P<k>[A-Za-z_][A-Za-z0-9_]*)=(?P<v>"[^"]*"|\S+)')

@dataclass
class TraceState:
    regs:dict[str,int]=field(default_factory=dict)
    rflags:int | None=None


@dataclass
class Step:
    idx:int; rip:int; ins:str
    regs:dict[str,int]=field(default_factory=dict)
    slots:dict[int,int]=field(default_factory=dict)
    rflags:int | None=None


def parse_step(idx,line):
    if not line.lstrip().startswith("STEP"):return None
    f={}
    for m in STEP_FIELD_RE.finditer(line):
        v=m.group("v")
        if len(v)>=2 and v[0]=='"' and v[-1]=='"':v=v[1:-1]
        f[m.group("k")]=v
    rip=norm_hex(f.get("rip"))
    if rip is None:return None
    regs={}
    for r in GPRS:
        v=norm_hex(f.get(r))
        if v is not None:regs[r]=v
    slots={}
    for k,v in f.items():
        if len(k)>=2 and k[0].lower()=="s" and re.fullmatch(r"[0-9A-Fa-f]+",k[1:]):
            vv=norm_hex(v)
            if vv is not None:slots[int(k[1:],16)]=vv
    return Step(idx,rip,f.get("ins",""),regs,slots,norm_hex(f.get("rflags")))


def same_observed_state(a:Step,b:Step):
    # Compare only fields present in both records. This is used solely to prove
    # that a control transfer itself was state-neutral in the observed run.
    common=set(a.regs)&set(b.regs)
    if common and any(a.regs[r]!=b.regs[r] for r in common):return False
    common_s=set(a.slots)&set(b.slots)
    if common_s and any(a.slots[x]!=b.slots[x] for x in common_s):return False
    if a.rflags is not None and b.rflags is not None and a.rflags!=b.rflags:return False
    return True


@dataclass
class SprayBlock:
    start:int; reg:str; mov_count:int; final_imm:int; test_rip:int
    terminal_rip:int; successor:int; entry_prev:int; hits:int=1


@dataclass
class StepsKnowledge:
    total:int
    rip_hits:Counter
    transitions:Counter
    neutral_ok:Counter
    neutral_bad:Counter
    ins_by_rip:dict[int,Counter]
    pred_by_rip:dict[int,Counter]
    succ_by_rip:dict[int,Counter]
    spray_blocks:dict[int,SprayBlock]
    spray_ambiguous:set[int]
    samples_by_rip:dict[int,list[TraceState]]
    # Small all-hit value counters for semantic macro detection. Keys are
    # (RIP, canonical GPR). Unlike samples_by_rip these counters are not
    # truncated, so they can support claims such as "RAX was zero on every
    # observed hit" without retaining every full register state.
    semantic_values:dict[tuple[int,str],Counter]
    # Abstract boolean-domain proof collected along the observed trace path.
    # Counter[(rip,parent)] counts hits where the low 8-bit alias was proven
    # canonical 0/1 BEFORE executing RIP by instruction semantics, not by
    # looking at the concrete register value.
    bool_low8_hits:Counter

    def low8_bool_all(self,rip:int,parent:str):
        return self.rip_hits[rip] > 0 and self.bool_low8_hits[(rip,parent)] == self.rip_hits[rip]

    def one_ins(self,rip:int):
        c=self.ins_by_rip.get(rip)
        if not c or len(c)!=1:return None
        return next(iter(c))

    def transition_hits(self,a,b): return self.transitions[(a,b)]
    def all_hits_go(self,a,b): return self.rip_hits[a]>0 and self.transitions[(a,b)]==self.rip_hits[a]
    def neutral_all(self,a,b):
        n=self.transitions[(a,b)]
        return n>0 and self.neutral_ok[(a,b)]==n and self.neutral_bad[(a,b)]==0

    def unique_successor(self,rip:int):
        c=self.succ_by_rip.get(rip)
        if not c or len(c)!=1:return None
        dst,n=next(iter(c.items()))
        if n!=self.rip_hits[rip]:return None
        return dst



def _parse_int_token(tok:str):
    t=(tok or "").strip().lower()
    if not t:return None
    try:return int(t,0)
    except ValueError:
        try:return int(t,16)
        except ValueError:return None


def _abstract_bool_update(ins:str,bool_regs:set[str],bool_slots:set[int]):
    """Path-local abstract interpreter for canonical low-byte booleans.

    Tracks only the property "low8 is exactly 0 or 1". It never infers the
    property from concrete trace values. The state follows the actually observed
    instruction path; all-hit counters later make the use conservative when a
    RIP is reached with different abstract states on different occurrences.
    """
    mn,ops=_split_operands(ins)
    if not mn:return

    # Stack identity changes when RSP changes; offsets are no longer comparable.
    if mn in {"push","pop","call","ret","enter","leave"}:
        bool_slots.clear()
    if ops:
        da=_GPR_ALIASES.get(ops[0])
        if da is not None and da[0]=="rsp" and mn not in {"cmp","test","bt"}:
            bool_slots.clear()

    def parent8(op):
        a=_GPR_ALIASES.get(op)
        return None if a is None or a[1]!=8 or op in {"ah","bh","ch","dh"} else a[0]

    def parent32or64(op):
        a=_GPR_ALIASES.get(op)
        return None if a is None or a[1] not in (32,64) else a[0]

    def src_low8_bool(op):
        p=parent8(op)
        if p is not None:return p in bool_regs
        a=_GPR_ALIASES.get(op)
        if a is not None and a[1] in (32,64):return a[0] in bool_regs
        slot=_rsp_slot(op)
        return slot is not None and slot in bool_slots

    def set_reg(parent,val:bool):
        if parent is None:return
        if val:bool_regs.add(parent)
        else:bool_regs.discard(parent)

    # SETcc always materializes canonical 0/1 in a byte destination.
    if mn.startswith("set") and len(ops)==1:
        p=parent8(ops[0])
        if p is not None:
            set_reg(p,True);return
        slot=_rsp_slot(ops[0])
        if slot is not None:
            bool_slots.add(slot);return

    # MOV/MOVZX propagation, including byte scratch slots.
    if mn=="mov" and len(ops)==2:
        dst,src=ops
        slot=_rsp_slot(dst)
        if slot is not None:
            # A store overlapping the slot destroys the prior byte proof unless
            # it is exactly a byte-ish source whose low byte is known boolean.
            if src_low8_bool(src):bool_slots.add(slot)
            else:bool_slots.discard(slot)
            return
        p8=parent8(dst)
        if p8 is not None:
            imm=_parse_int_token(src)
            set_reg(p8, src_low8_bool(src) or (imm is not None and (imm&0xff) in (0,1)))
            return
        p=parent32or64(dst)
        if p is not None:
            imm=_parse_int_token(src)
            set_reg(p, src_low8_bool(src) or (imm is not None and (imm&0xff) in (0,1)))
            return

    if mn=="movzx" and len(ops)==2:
        p=parent32or64(ops[0])
        if p is not None:
            set_reg(p,src_low8_bool(ops[1]));return

    # SHR reg32,31 and SHR reg64,63 are canonical single-bit extractors.
    if mn=="shr" and len(ops)==2:
        a=_GPR_ALIASES.get(ops[0]); sh=_parse_int_token(ops[1])
        if a is not None:
            if (a[1]==32 and sh==31) or (a[1]==64 and sh==63):
                set_reg(a[0],True);return
            # Any other shift rewrites the low byte to a non-canonical domain.
            if a[1] in (8,16,32,64):set_reg(a[0],False);return

    # Explicit zeroing of a 32/64-bit register.
    if mn in {"xor","sub"} and len(ops)==2 and ops[0]==ops[1]:
        p=parent32or64(ops[0]) or parent8(ops[0])
        if p is not None:set_reg(p,True);return

    # Boolean byte algebra.
    if mn in {"and","or","xor"} and len(ops)==2:
        dp=parent8(ops[0])
        if dp is not None:
            imm=_parse_int_token(ops[1])
            # AND is special: if either input is canonical 0/1, the result
            # is necessarily 0/1. This matters heavily in predicate-reduction
            # code such as `and cl,[slot]` or `and cl,r9b`; v10 incorrectly
            # required *both* operands to already be boolean and lost the fact.
            if mn=="and":
                if (imm is not None and (imm&0xff) in (0,1)) or dp in bool_regs or src_low8_bool(ops[1]):
                    set_reg(dp,True);return
                set_reg(dp,False);return
            if mn=="xor" and imm is not None and (imm&0xff)==1:
                # Logical NOT only if the old value was canonical boolean.
                set_reg(dp,dp in bool_regs);return
            sp=parent8(ops[1])
            if sp is not None and dp in bool_regs and sp in bool_regs:
                set_reg(dp,True);return
            set_reg(dp,False);return

    if mn=="not" and len(ops)==1:
        p=parent8(ops[0])
        if p is not None:set_reg(p,False);return

    if mn in {"neg","inc","dec","add","sub","imul","mul","div","idiv","lea","popcnt","lzcnt","tzcnt"}:
        if ops:
            a=_GPR_ALIASES.get(ops[0])
            if a is not None:set_reg(a[0],False)
        if mn in {"mul","div","idiv"}:
            set_reg("rax",False);set_reg("rdx",False)
        return

    # Generic conservative invalidation for other explicit GPR destinations.
    if ops and mn not in {"test","cmp","bt","btc","btr","bts","push","call","jmp","nop"} and not mn.startswith("j"):
        a=_GPR_ALIASES.get(ops[0])
        if a is not None and ops[0] not in {"ah","bh","ch","dh"}:
            set_reg(a[0],False)


def load_steps(path:Path,jk:JumpKnowledge,max_samples_per_rip:int=64):
    """Single O(N) pass over steps_full.log.

    v5 re-opened the whole trace to validate spray successors. v10 instead builds
    a compact RIP->successor index here and every later query is O(path length),
    never O(number_of_steps * number_of_candidates).
    """
    rip_hits=Counter(); transitions=Counter(); neutral_ok=Counter(); neutral_bad=Counter()
    ins_by_rip=defaultdict(Counter); pred_by_rip=defaultdict(Counter); succ_by_rip=defaultdict(Counter)
    spray_obs=defaultdict(list); samples_by_rip=defaultdict(list)
    semantic_values=defaultdict(Counter)
    bool_low8_hits=Counter(); bool_regs=set(); bool_slots=set()
    total=0; prev=None; cand=None
    recent_steps=deque(maxlen=9); recent_bool_before=deque(maxlen=9)

    def reset_candidate():
        nonlocal cand
        cand=None

    def maybe_start(st:Step, prev_step:Step | None):
        nonlocal cand
        mm=MOV_IMM_RE.match(st.ins)
        if not mm:return
        # Prefer observed basic-block entries for spray detection.
        if prev_step is None or not is_control_ins(prev_step.ins):return
        cand={"start":st.rip,"reg":mm.group("r").lower(),"count":1,
              "final":int(mm.group("v"),16)&MASK64,"test":None,
              "entry_prev":prev_step.rip}

    with path.open("r",errors="replace",encoding="utf-8") as f:
        for idx,line in enumerate(f):
            st=parse_step(idx,line)
            if st is None:continue
            total+=1; rip_hits[st.rip]+=1; ins_by_rip[st.rip][st.ins]+=1
            # Record abstract boolean facts BEFORE executing this instruction.
            for _bp in bool_regs:
                bool_low8_hits[(st.rip,_bp)]+=1

            # Keep concrete samples only for instructions that may begin cheap
            # straight-line macros. This avoids retaining 678k full Step objects.
            # v11 additionally samples the local algebraic anchor used by
            # INDIRECT_TARGET_MBA.
            _smn,_sops=_split_operands(st.ins)
            _mba_anchor=(_smn=="lea" and len(_sops)==2 and _sops[0]=="r8" and
                         _bracket_expr(_sops[1]) in {"rdx+rdx","rdx+rdx*1","rdx*1+rdx"})
            if (MOV_IMM_RE.match(st.ins) or _mba_anchor) and len(samples_by_rip[st.rip])<max_samples_per_rip:
                samples_by_rip[st.rip].append(TraceState(dict(st.regs),st.rflags))

            # Keep start-state samples for register-only XOR-MBA networks.
            # We also retain the abstract bool set at each window start so a
            # recognized XOR result can feed the next boolean network.
            recent_steps.append(st); recent_bool_before.append(set(bool_regs))
            _matched_bool_outputs=[]
            for _wn in (8,9):
                if len(recent_steps) < _wn:continue
                _window=list(recent_steps)[-_wn:]
                _bwindow=list(recent_bool_before)[-_wn:]
                _bm=_match_boolean_xor_network_steps(_window)
                if _bm is not None:
                    _bstep=_window[0]
                    if len(samples_by_rip[_bstep.rip])<max_samples_per_rip:
                        samples_by_rip[_bstep.rip].append(TraceState(dict(_bstep.regs),_bstep.rflags))
                    _xp=_bm["copy_src_parent"] if _bm["copy_mode"] else _bm["dst_parent"]
                    if _xp in _bwindow[0] and _bm["src_parent"] in _bwindow[0]:
                        _matched_bool_outputs.append(_bm["dst_parent"])

            # All-hit counters for the semantic identity. These are deliberately
            # narrow patterns and therefore cheap even on very large traces.
            _mn=mnemonic(st.ins)
            if _mn=="not" and re.match(r"^\s*not\s+r10\s*$",st.ins,re.I):
                if "r10" in st.regs: semantic_values[(st.rip,"r10")][st.regs["r10"]]+=1
            if _mn=="and" and re.match(r"^\s*and\s+rcx\s*,\s*rax\s*$",st.ins,re.I):
                if "rax" in st.regs: semantic_values[(st.rip,"rax")][st.regs["rax"]]+=1
            if _mn=="jmp" and re.match(r"^\s*jmp\s+rax\s*$",st.ins,re.I):
                if "rax" in st.regs: semantic_values[(st.rip,"rax")][st.regs["rax"]]+=1

            if prev is not None:
                transitions[(prev.rip,st.rip)]+=1
                succ_by_rip[prev.rip][st.rip]+=1
                pred_by_rip[st.rip][(prev.rip,prev.ins)]+=1
                pm=mnemonic(prev.ins)
                if pm=="jmp" or (pm.startswith("j") and pm!="jmp"):
                    if same_observed_state(prev,st):neutral_ok[(prev.rip,st.rip)]+=1
                    else:neutral_bad[(prev.rip,st.rip)]+=1

            # Narrow spray recognizer used only for target canonicalization.
            if cand is None:
                maybe_start(st,prev)
            else:
                mm=MOV_IMM_RE.match(st.ins)
                if mm and cand["test"] is None and mm.group("r").lower()==cand["reg"]:
                    cand["count"]+=1; cand["final"]=int(mm.group("v"),16)&MASK64
                elif cand["count"]>=2 and cand["test"] is None and TEST_ZERO_RE.match(st.ins):
                    cand["test"]=st.rip
                elif cand["test"] is not None:
                    mn,tgt=parse_direct_ctrl(st.ins)
                    succ=None
                    if mn=="jmp" and tgt is not None: succ=tgt
                    elif mn=="call" and st.rip in jk.call_chains: succ=jk.call_chains[st.rip][1]
                    if succ is not None:
                        spray_obs[cand["start"]].append(SprayBlock(
                            cand["start"],cand["reg"],cand["count"],cand["final"],cand["test"],
                            st.rip,succ,cand["entry_prev"],1))
                    reset_candidate(); maybe_start(st,prev)
                else:
                    reset_candidate(); maybe_start(st,prev)
            # Advance the abstract boolean state after all pre-state consumers.
            _abstract_bool_update(st.ins,bool_regs,bool_slots)
            # Macro-level fact: every recognized XOR network maps two canonical
            # booleans to a canonical boolean, even when internal NOTs temporarily
            # leave the 0/1 domain. This lets adjacent XOR trees chain.
            for _outp in _matched_bool_outputs:bool_regs.add(_outp)
            prev=st

    blocks={}; ambiguous=set()
    for start,vals in spray_obs.items():
        sigs={(v.reg,v.mov_count,v.final_imm,v.test_rip,v.terminal_rip,v.successor) for v in vals}
        if len(sigs)!=1:
            ambiguous.add(start); continue
        v=vals[0]; v.hits=len(vals); blocks[start]=v
    return StepsKnowledge(total,rip_hits,transitions,neutral_ok,neutral_bad,
                          dict(ins_by_rip),dict(pred_by_rip),dict(succ_by_rip),
                          blocks,ambiguous,dict(samples_by_rip),dict(semantic_values),bool_low8_hits)


FLAG_FULL_KILL = {"test","cmp","and","or","xor","add","sub","neg"}
FLAG_READ_BEFORE_KILL_PREFIXES = ("cmov","set")
FLAG_READ_EXACT = {"adc","sbb","rcl","rcr","pushfq","lahf","jrcxz","jecxz","jcxz"}


def indexed_successor_kills(sk:StepsKnowledge,target:int,reg:str,max_steps:int=128):
    """Conservative path-local liveness check over the already-built trace index.

    No trace re-scan. Require the incoming spray register to be overwritten by
    MOV reg,imm before any control ambiguity, and old FLAGS to be killed before
    any flag reader. Returns False on any ambiguous observed successor.
    """
    cur=target; seen=set(); reg_killed=False; flags_killed=False
    for age in range(max_steps):
        if cur in seen:return False
        seen.add(cur)
        ins=sk.one_ins(cur)
        if ins is None:return False
        m=mnemonic(ins)

        if not reg_killed:
            mm=MOV_IMM_RE.match(ins)
            if mm and mm.group("r").lower()==reg:
                reg_killed=True
            else:
                # v7 intentionally only proves the very common immediate kill;
                # anything more complex belongs in the macro verifier.
                return False

        if not flags_killed:
            if m.startswith(FLAG_READ_BEFORE_KILL_PREFIXES) or m in FLAG_READ_EXACT or m in {"call","ret","syscall","sysret"}:
                return False
            if m.startswith("j") and m!="jmp":return False
            if m in FLAG_FULL_KILL:flags_killed=True

        if reg_killed and flags_killed:return True
        nxt=sk.unique_successor(cur)
        if nxt is None:return False
        cur=nxt
    return False


def build_spray_skip_map(sk:StepsKnowledge):
    # O(K * short_path), where K is number of spray candidates. No second O(N)
    # pass and, crucially, no O(N*K) loop.
    m={}
    for start,b in sk.spray_blocks.items():
        if indexed_successor_kills(sk,b.successor,b.reg):m[start]=b.successor
    return m


def resolve_skip_target(t:int,skip_map:dict[int,int],limit=64):
    seen=set(); cur=t
    for _ in range(limit):
        if cur in seen or cur not in skip_map:break
        seen.add(cur);cur=skip_map[cur]
    return cur


# ---------------------------------------------------------------------------
# Jcc constant conditions after TEST
# ---------------------------------------------------------------------------

TEST_ZERO_TAKEN={
    "je","jz","jae","jnb","jnc","jbe","jna","jge","jnl","jle","jng",
    "jns","jp","jpe","jno"
}
TEST_ZERO_NOT={
    "jne","jnz","ja","jnbe","jb","jc","jnae","jl","jnge","jg","jnle",
    "js","jnp","jpo","jo"
}
TEST_ANY_TAKEN={"jae","jnb","jnc","jno"}
TEST_ANY_NOT={"jb","jc","jnae","jo"}


def resolve_jcc_from_test(jcc:str,test_ins:str):
    jcc=jcc.lower()
    if TEST_ZERO_RE.match(test_ins):
        if jcc in TEST_ZERO_TAKEN:return True
        if jcc in TEST_ZERO_NOT:return False
    if TEST_RE.match(test_ins):
        if jcc in TEST_ANY_TAKEN:return True
        if jcc in TEST_ANY_NOT:return False
    return None


# ---------------------------------------------------------------------------
# Patcher model
# ---------------------------------------------------------------------------

@dataclass
class AppliedPatch:
    name:str;kind:str;confidence:str;va:int;rva:int;raw:int;section:str
    original:str;replacement:str;reason:str;trace_hits:int=0;observed_from:str=""

@dataclass
class SkippedPatch:
    name:str;kind:str;va:int;reason:str


class Patcher:
    def __init__(self,original:bytes,pe:PEInfo):
        self.original=original;self.work=bytearray(original);self.pe=pe
        self.applied=[];self.skipped=[];self.claimed=[]

    def overlaps(self,va:int,size:int):
        try:raw,_,_=self.pe.va_to_raw(va,size)
        except PatchError:return False
        a,b=raw,raw+size
        return any(max(a,x)<min(b,y) for x,y,_ in self.claimed)

    def _claim(self,raw,size,name):
        a,b=raw,raw+size
        for x,y,o in self.claimed:
            if max(a,x)<min(b,y):raise PatchError(f"patch overlap {name} with {o}")
        self.claimed.append((a,b,name))

    def apply(self,*,name,kind,confidence,va,expected,replacement,reason,trace_hits=0,observed_from=""):
        if len(expected)!=len(replacement):raise PatchError(f"{name}: size change rejected")
        raw,sec,rva=self.pe.va_to_raw(va,len(expected));found=bytes(self.work[raw:raw+len(expected)])
        if found!=expected:
            raise PatchError(f"{name}: byte mismatch at {fmt_addr(va)} expected={fmt_bytes(expected)} found={fmt_bytes(found)}")
        self._claim(raw,len(expected),name);self.work[raw:raw+len(expected)]=replacement
        self.applied.append(AppliedPatch(name,kind,confidence,va,rva,raw,sec.name,fmt_bytes(expected),fmt_bytes(replacement),reason,trace_hits,observed_from))

    def skip(self,name,kind,va,reason):self.skipped.append(SkippedPatch(name,kind,va,reason))


# ---------------------------------------------------------------------------
# Local macro finder + verifier
# ---------------------------------------------------------------------------

@dataclass
class MacroCandidate:
    name:str
    kind:str
    va:int
    end_va:int
    expected:bytes
    replacement:bytes
    proof:str
    # Optional wider window used only by the differential verifier. This lets
    # us patch a dead definition without claiming/rewriting the instruction
    # that kills it, while still comparing semantics *after* that killer.
    verify_expected:bytes | None=None
    verify_replacement:bytes | None=None
    # Optional live-out projection for differential verification. None means
    # compare all GPRs as in v7. This is needed for MBA rewrites where a
    # scratch register/FLAGS is structurally dead immediately after the macro.
    compare_regs:tuple[str,...] | None=None
    compare_flags:bool=True


@dataclass
class MacroVerifyResult:
    ok:bool
    mode:str
    samples:int
    reason:str


def _new_verify_summary():
    return {"attempted":0,"passed":0,"failed":0,"no_samples":0,"unavailable":0,"errors":0}


def _accum_verify(summary:dict,vr:MacroVerifyResult | None):
    if vr is None:return
    summary["attempted"]+=1
    if vr.ok:
        summary["passed"]+=1
    else:
        summary["failed"]+=1
        if vr.samples==0 and "no concrete trace samples" in (vr.reason or "").lower():
            summary["no_samples"]+=1
        if vr.mode=="triton-unavailable":summary["unavailable"]+=1
        if vr.mode in {"triton-error"}:summary["errors"]+=1


class TritonConcreteVerifier:
    """Tiny concrete differential runner for straight-line, register-only macros.

    This deliberately does NOT try to emulate the whole driver. It only answers:
      same concrete input registers -> same output registers/flags?
    for a local region. That is the useful STOKE-style idea without installing
    another framework. Memory/control-flow macros stay under structural/trace
    proofs until we have a concrete memory snapshot format for them.
    """
    def __init__(self):
        self.available=False; self.error=""
        try:
            from triton import ARCH, Instruction, TritonContext
            self.TritonContext=TritonContext; self.ARCH=ARCH; self.Instruction=Instruction
            self.available=True
        except Exception as e:
            self.error=f"{type(e).__name__}: {e}"

    def _run(self,code:bytes,va:int,state:TraceState):
        ctx=self.TritonContext(self.ARCH.X86_64)
        for r in GPRS:
            if r not in state.regs:
                raise RuntimeError(f"trace sample missing {r}")
            ctx.setConcreteRegisterValue(getattr(ctx.registers,r),state.regs[r]&MASK64)
        if state.rflags is not None:
            # Triton exposes EFLAGS on x86-64; low architectural flags are what
            # the instructions in our local macros can observe/update.
            try:ctx.setConcreteRegisterValue(ctx.registers.eflags,state.rflags&0xFFFFFFFF)
            except Exception:pass
        off=0
        while off<len(code):
            inst=self.Instruction()
            inst.setAddress((va+off)&MASK64)
            inst.setOpcode(code[off:off+16])
            try:
                ctx.setConcreteRegisterValue(ctx.registers.rip,(va+off)&MASK64)
            except Exception:
                pass
            ctx.processing(inst)
            size=int(inst.getSize())
            if size<=0 or off+size>len(code):
                raise RuntimeError(f"Triton failed to decode at +0x{off:X}")
            # Macro verifier v9 is intentionally straight-line only.
            dis=str(inst).lower()
            m=mnemonic(dis.split(':',1)[-1] if ':' in dis else dis)
            if m in {"call","ret","jmp"} or (m.startswith("j") and m!=""):
                raise RuntimeError(f"control-flow instruction inside straight-line macro: {dis}")
            off+=size
        out={r:ctx.getConcreteRegisterValue(getattr(ctx.registers,r))&MASK64 for r in GPRS}
        try:flags=ctx.getConcreteRegisterValue(ctx.registers.eflags)&0xFFFFFFFF
        except Exception:flags=None
        return out,flags

    def verify(self,c:MacroCandidate,samples:list[TraceState],limit:int):
        if not self.available:
            return MacroVerifyResult(False,"triton-unavailable",0,self.error or "Triton import failed")
        used=0
        try:
            vexp=c.verify_expected if c.verify_expected is not None else c.expected
            vrepl=c.verify_replacement if c.verify_replacement is not None else c.replacement
            if len(vexp)!=len(vrepl):
                raise RuntimeError("verification window size mismatch")
            for st in samples[:max(1,limit)]:
                a,af=self._run(vexp,c.va,st)
                b,bf=self._run(vrepl,c.va,st)
                used+=1
                regs=c.compare_regs if c.compare_regs is not None else GPRS
                diffs=[r for r in regs if a.get(r)!=b.get(r)]
                flags_bad=(c.compare_flags and af is not None and bf is not None and af!=bf)
                if diffs or flags_bad:
                    return MacroVerifyResult(False,"triton-concrete",used,
                                             f"output mismatch regs={diffs} flags={af!r}/{bf!r} compare_flags={c.compare_flags}")
        except Exception as e:
            return MacroVerifyResult(False,"triton-error",used,f"{type(e).__name__}: {e}")
        if used==0:
            return MacroVerifyResult(False,"triton-concrete",0,"no concrete trace samples for macro entry")
        return MacroVerifyResult(True,"triton-concrete",used,"all sampled concrete executions match")


# x86-64 GPR alias model used by dead-definition elimination. 32-bit GPR
# writes are full writes of the corresponding 64-bit register because the
# architecture zero-extends them. 16/8-bit writes are partial and do NOT kill
# the parent register.
_GPR_ALIASES = {
    "rax":("rax",64), "eax":("rax",32), "ax":("rax",16), "al":("rax",8), "ah":("rax",8),
    "rbx":("rbx",64), "ebx":("rbx",32), "bx":("rbx",16), "bl":("rbx",8), "bh":("rbx",8),
    "rcx":("rcx",64), "ecx":("rcx",32), "cx":("rcx",16), "cl":("rcx",8), "ch":("rcx",8),
    "rdx":("rdx",64), "edx":("rdx",32), "dx":("rdx",16), "dl":("rdx",8), "dh":("rdx",8),
    "rsi":("rsi",64), "esi":("rsi",32), "si":("rsi",16), "sil":("rsi",8),
    "rdi":("rdi",64), "edi":("rdi",32), "di":("rdi",16), "dil":("rdi",8),
    "rbp":("rbp",64), "ebp":("rbp",32), "bp":("rbp",16), "bpl":("rbp",8),
    "rsp":("rsp",64), "esp":("rsp",32), "sp":("rsp",16), "spl":("rsp",8),
}
for _n in range(8,16):
    _GPR_ALIASES[f"r{_n}"]=(f"r{_n}",64)
    _GPR_ALIASES[f"r{_n}d"]=(f"r{_n}",32)
    _GPR_ALIASES[f"r{_n}w"]=(f"r{_n}",16)
    _GPR_ALIASES[f"r{_n}b"]=(f"r{_n}",8)


def _split_operands(ins:str):
    """Return (mnemonic, operands) for the simple Intel syntax in steps_full."""
    m=re.match(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*(.*)$",ins or "")
    if not m:return "",[]
    mn=m.group(1).lower(); tail=m.group(2).strip()
    if not tail:return mn,[]
    # Intel memory expressions in our trace use '+'/'*', not comma-separated
    # addressing fields, so a plain comma split is sufficient for the patterns
    # intentionally recognized here.
    return mn,[x.strip().lower() for x in tail.split(",")]


def _signed_imm64(value:int):
    value &= MASK64
    return value - (1 << 64) if value & (1 << 63) else value


def discover_near_negative_coeff_mba(sk:StepsKnowledge):
    """Report adjacent signed IMUL coefficient pairs without patching them."""
    detections=[]
    for rip in sorted(sk.ins_by_rip):
        mn,ops=_split_operands(sk.one_ins(rip) or "")
        if mn != "imul" or len(ops) != 3:
            continue
        if sk.rip_hits[rip] <= 0:
            continue
        nxt=sk.unique_successor(rip)
        if nxt is None:
            continue
        nmn,nops=_split_operands(sk.one_ins(nxt) or "")
        if nmn != "imul" or len(nops) != 3 or sk.rip_hits[nxt] <= 0:
            continue
        a=_parse_int_token(ops[2]); b=_parse_int_token(nops[2])
        if a is None or b is None:
            continue
        a=_signed_imm64(a); b=_signed_imm64(b)
        relation=None
        if a < 0 and b < 0 and abs(abs(a)-abs(b)) == 1:
            relation="NEGATIVE_ADJACENT"
        elif a and b and a + b == 0:
            relation="SIGNED_COMPLEMENT"
        if relation is None:
            continue
        detections.append({
            "kind":"NEAR_NEG_COEFF_MBA",
            "relation":relation,
            "start":rip,
            "end":nxt,
            "dst_src_a":f"{ops[0]},{ops[1]}",
            "dst_src_b":f"{nops[0]},{nops[1]}",
            "coefficient_a":a,
            "coefficient_b":b,
            "coefficient_a_hex":f"0x{a & MASK64:016X}",
            "coefficient_b_hex":f"0x{b & MASK64:016X}",
            "hits_a":sk.rip_hits[rip],
            "hits_b":sk.rip_hits[nxt],
            "applied":False,
            "reason":"signed adjacent/complementary coefficients; boolean partition and live-out proof still required",
        })
    return detections



_LOW8_BY_PARENT = {
    "rax":"al", "rbx":"bl", "rcx":"cl", "rdx":"dl",
    "rsi":"sil", "rdi":"dil", "rbp":"bpl", "rsp":"spl",
    **{f"r{n}":f"r{n}b" for n in range(8,16)},
}
_REG32_BY_PARENT = {
    "rax":"eax", "rbx":"ebx", "rcx":"ecx", "rdx":"edx",
    "rsi":"esi", "rdi":"edi", "rbp":"ebp", "rsp":"esp",
    **{f"r{n}":f"r{n}d" for n in range(8,16)},
}
_REG8_CODE = {
    "al":0,"cl":1,"dl":2,"bl":3,"spl":4,"bpl":5,"sil":6,"dil":7,
    **{f"r{n}b":n for n in range(8,16)},
}


def _encode_logic_reg8_reg8(op:str,dst:str,src:str):
    """Encode AND/OR/XOR dst8,src8 (r/m8, r8 forms)."""
    opc={"and":0x20,"or":0x08,"xor":0x30}.get(op)
    if opc is None or dst not in _REG8_CODE or src not in _REG8_CODE:
        raise PatchError(f"unsupported 8-bit {op.upper()} operands {dst},{src}")
    d=_REG8_CODE[dst]; r=_REG8_CODE[src]
    rex=0x40 | (0x04 if r>=8 else 0) | (0x01 if d>=8 else 0)
    need_rex=(d>=4 or r>=4)
    modrm=0xC0 | ((r&7)<<3) | (d&7)
    return (bytes([rex]) if need_rex else b"") + bytes([opc,modrm])


def _encode_xor_reg8_reg8(dst:str,src:str):
    return _encode_logic_reg8_reg8("xor",dst,src)


def _encode_not_reg8(reg:str):
    """Encode NOT r/m8 (F6 /2), including REX for SPL/BPL/SIL/DIL/R8B+."""
    if reg not in _REG8_CODE:
        raise PatchError(f"unsupported 8-bit NOT operand {reg}")
    d=_REG8_CODE[reg]
    rex=0x40 | (0x01 if d>=8 else 0)
    need_rex=(d>=4)
    modrm=0xD0 | (d&7)
    return (bytes([rex]) if need_rex else b"") + bytes([0xF6,modrm])


def _replace_and_with_xor_same_encoding(code:bytes):
    """AND r8,r8 -> XOR same operands by changing only the opcode byte."""
    b=bytearray(code)
    i=0
    if b and 0x40 <= b[0] <= 0x4F:
        i=1
    if i>=len(b) or b[i] not in (0x20,0x22):
        return None
    b[i] = 0x30 if b[i]==0x20 else 0x32
    return bytes(b)


def _bool_comp_kind(parsed_item,reg8:str):
    mn,ops=parsed_item
    if mn=="not" and ops==[reg8]:return "not"
    if mn=="xor" and len(ops)==2 and ops[0]==reg8 and _parse_int_token(ops[1])==1:return "xor1"
    return None


def _apply_byte_comp(v:int,kind:str):
    return ((~v)&0xff) if kind=="not" else ((v^1)&0xff)


def _match_boolean_xor_network_steps(steps:list[Step]):
    """Recognize 8/9 instruction XOR-MBA families.

    8-insn in-place shape:
      mov tmp32,dst32
      COMP tmp8
      and dst8,src8
      COMP src8
      and src8,tmp8
      COMP src8
      COMP dst8
      and dst8,src8

    9-insn copy-in shape adds `mov dst32,x32` before the same network with
    tmp copied from x. COMP may be bitwise NOT or XOR reg8,1. XOR1 variants
    are accepted only under a separate canonical-boolean domain proof.
    """
    if len(steps) not in (8,9):return None
    parsed=[_split_operands(st.ins) for st in steps]
    copy_mode=(len(steps)==9)
    base=1 if copy_mode else 0
    copy_src_parent=None

    if copy_mode:
        mn,ops=parsed[0]
        if mn!="mov" or len(ops)!=2:return None
        da=_GPR_ALIASES.get(ops[0]); sa=_GPR_ALIASES.get(ops[1])
        if da is None or sa is None or da[1]!=32 or sa[1]!=32:return None
        dst_parent=da[0]; copy_src_parent=sa[0]
        if dst_parent==copy_src_parent:return None
        dst32=ops[0]; x32=ops[1]

        mn1,op1=parsed[1]
        if mn1!="mov" or len(op1)!=2:return None
        ta=_GPR_ALIASES.get(op1[0]); xa=_GPR_ALIASES.get(op1[1])
        if ta is None or xa is None or ta[1]!=32 or xa[1]!=32:return None
        tmp_parent=ta[0]
        if xa[0]!=copy_src_parent or tmp_parent in {dst_parent,copy_src_parent}:return None
        tmp32=op1[0]
    else:
        mn0,op0=parsed[0]
        if mn0!="mov" or len(op0)!=2:return None
        a0=_GPR_ALIASES.get(op0[0]); a1=_GPR_ALIASES.get(op0[1])
        if a0 is None or a1 is None or a0[1]!=32 or a1[1]!=32:return None
        tmp_parent,dst_parent=a0[0],a1[0]
        if tmp_parent==dst_parent:return None
        tmp32=op0[0]; dst32=op0[1]; x32=dst32

    tmp8=_LOW8_BY_PARENT[tmp_parent]; dst8=_LOW8_BY_PARENT[dst_parent]
    and1=parsed[base+2]
    if and1[0]!="and" or len(and1[1])!=2 or and1[1][0]!=dst8:return None
    src8=and1[1][1]
    sa=_GPR_ALIASES.get(src8)
    if sa is None or sa[1]!=8 or src8 in {"ah","bh","ch","dh"}:return None
    src_parent=sa[0]
    if src_parent in {tmp_parent,dst_parent} or (copy_mode and src_parent==copy_src_parent):return None

    comps=[
        _bool_comp_kind(parsed[base+1],tmp8),
        _bool_comp_kind(parsed[base+3],src8),
        _bool_comp_kind(parsed[base+5],src8),
        _bool_comp_kind(parsed[base+6],dst8),
    ]
    if any(x is None for x in comps):return None
    if parsed[base+4] != ("and",[src8,tmp8]):return None
    if parsed[base+7] != ("and",[dst8,src8]):return None

    # Truth-table proof for the canonical boolean domain. This also protects
    # mixed NOT/XOR1 variants from a mistaken syntactic generalization.
    for x in (0,1):
        for y in (0,1):
            dst=x;tmp=x;src=y
            tmp=_apply_byte_comp(tmp,comps[0])
            dst&=src
            src=_apply_byte_comp(src,comps[1])
            src&=tmp
            src=_apply_byte_comp(src,comps[2])
            dst=_apply_byte_comp(dst,comps[3])
            dst&=src
            if dst != (x^y):return None

    all_not=all(x=="not" for x in comps)
    return {
        "tmp_parent":tmp_parent,"dst_parent":dst_parent,"src_parent":src_parent,
        "tmp8":tmp8,"dst8":dst8,"src8":src8,"dst32":dst32,"x32":x32,
        "copy_src_parent":copy_src_parent,"copy_mode":copy_mode,
        "complements":tuple(comps),"requires_bool_domain":not all_not,
        "variant":("copy-demorgan-byte" if copy_mode and all_not else
                   "copy-bool-xor" if copy_mode else
                   "demorgan-byte" if all_not else "bool-xor")
    }


def _match_boolean_xor_demorgan_steps(steps:list[Step]):
    """Compatibility wrapper: v9's arbitrary-byte 8-insn De Morgan form."""
    m=_match_boolean_xor_network_steps(steps)
    return m if m is not None and m["variant"]=="demorgan-byte" else None


def _ins_mentions_parent(ins:str,parent:str):
    for tok in re.findall(r"\b[A-Za-z][A-Za-z0-9]*\b",ins or ""):
        a=_GPR_ALIASES.get(tok.lower())
        if a is not None and a[0]==parent:
            return True
    return False


def _ins_may_write_parent(ins:str,parent:str):
    mn,ops=_split_operands(ins)
    if not ops:return mn in {"mul","div","idiv","cpuid","rdtsc","rdtscp"} and parent in {"rax","rdx"}
    # Pure readers / flag writers do not write their GPR operands.
    if mn in {"test","cmp","bt","btc","btr","bts","push","call","jmp"} or mn.startswith("j"):
        return False
    dst_alias=_GPR_ALIASES.get(ops[0])
    if dst_alias is not None and dst_alias[0]==parent:
        return True
    if mn in {"mul","div","idiv","cpuid","rdtsc","rdtscp"} and parent in {"rax","rdx"}:
        return True
    return False


def _indexed_parent_dead_before_read(sk:StepsKnowledge,start:int,parent:str,max_steps:int=96):
    """Prove a parent GPR is fully killed before any observed read."""
    cur=start; seen=set()
    for _ in range(max_steps):
        if cur in seen:return False
        seen.add(cur)
        ins=sk.one_ins(cur)
        if ins is None:return False
        if _full_overwrite_parent_without_old_dest(ins)==parent:
            return True
        if _ins_mentions_parent(ins,parent):
            return False
        if is_control_ins(ins):return False
        cur=_sequential_successor(sk,cur)
        if cur is None:return False
    return False

def _sources_read_parent(ops:list[str],parent:str):
    """Whether any explicit source operand refers to any alias of parent GPR.

    This catches both direct sources (EAX) and address dependencies ([RAX+8]).
    We intentionally treat address-generation reads as real reads: removing a
    preceding definition could otherwise change which memory location is used.
    """
    for op in ops:
        for tok in re.findall(r"\b[A-Za-z][A-Za-z0-9]*\b",op):
            a=_GPR_ALIASES.get(tok.lower())
            if a is not None and a[0]==parent:
                return True
    return False


def _full_overwrite_parent_without_old_dest(ins:str):
    """Return the 64-bit parent GPR fully overwritten without reading old dest.

    Conservative by design. We only recognize instructions whose destination
    semantics are unambiguous from textual Intel syntax. Explicit source
    operands are checked for aliases of the same parent register, including
    address-generation dependencies such as [RAX+8].

    Important example:
        imul eax,r14d,0xf7e8f0
    is the 3-operand IMUL form: EAX is write-only, the source does not depend on
    RAX, and writing EAX zero-extends into RAX. Therefore a preceding
    MOV RAX,imm is dead.
    """
    mn,ops=_split_operands(ins)
    if not ops:return None
    dst=ops[0]
    alias=_GPR_ALIASES.get(dst)
    if alias is None:return None
    parent,width=alias
    if width not in (32,64):return None

    # Canonical zeroing idioms are semantically independent of the old value
    # even though the register appears textually as both operands.
    if mn in {"xor","sub"} and len(ops)==2 and ops[0]==ops[1]:
        return parent

    # Pure write-only destination forms. Reject if the source/address itself
    # depends on the old parent value (e.g. MOV EAX,EAX or LEA EAX,[RAX+1]).
    if mn in {"mov","lea","movzx","movsx","movsxd","lzcnt","tzcnt","popcnt"}:
        return None if _sources_read_parent(ops[1:],parent) else parent

    # Intel IMUL forms:
    #   imul r, r/m            -> reads old destination (2 operands), reject
    #   imul r, r/m, imm       -> destination is write-only, but source may
    #                             still alias destination, so check it.
    if mn=="imul" and len(ops)==3:
        return None if _sources_read_parent(ops[1:],parent) else parent

    return None


def _sequential_successor(sk:StepsKnowledge,rip:int):
    nxt=sk.unique_successor(rip)
    if nxt is None:return None
    d=nxt-rip
    if not (1<=d<=15):return None
    if is_control_ins(sk.one_ins(rip) or ""):return None
    return nxt


def _bracket_expr(op:str):
    m=re.search(r"\[([^\]]+)\]",op or "",re.I)
    if not m:return None
    return re.sub(r"\s+","",m.group(1).lower())


def _rsp_slot(op:str):
    e=_bracket_expr(op)
    if e is None:return None
    if e=="rsp":return 0
    m=re.fullmatch(r"rsp\+(?:0x)?([0-9a-f]+)",e,re.I)
    return None if not m else int(m.group(1),16)


def _ins_is(sk:StepsKnowledge,rip:int,mn:str,*ops_exact:str):
    ins=sk.one_ins(rip)
    if ins is None:return False
    m,ops=_split_operands(ins)
    if m!=mn or len(ops)!=len(ops_exact):return False
    return all(a==b for a,b in zip(ops,ops_exact))


def _ins_mov_reg_rsp_slot(sk:StepsKnowledge,rip:int,reg:str):
    ins=sk.one_ins(rip)
    if ins is None:return None
    mn,ops=_split_operands(ins)
    if mn!="mov" or len(ops)!=2 or ops[0]!=reg:return None
    return _rsp_slot(ops[1])


def _ins_mem_store_reg(sk:StepsKnowledge,rip:int,base_reg:str,src_reg:str):
    ins=sk.one_ins(rip)
    if ins is None:return False
    mn,ops=_split_operands(ins)
    return mn=="mov" and len(ops)==2 and _bracket_expr(ops[0])==base_reg and ops[1]==src_reg


def _ins_lea_expr(sk:StepsKnowledge,rip:int,dst:str,exprs:set[str]):
    ins=sk.one_ins(rip)
    if ins is None:return False
    mn,ops=_split_operands(ins)
    if mn!="lea" or len(ops)!=2 or ops[0]!=dst:return False
    e=_bracket_expr(ops[1])
    return e in exprs


def _ins_writes_parent_conservative(ins:str,parent:str):
    """Conservative textual destination check used only between INC RAX/JMP RAX."""
    mn,ops=_split_operands(ins)
    if not ops:return False
    if mn in {"mov","lea","movzx","movsx","movsxd","add","sub","and","or","xor","imul",
              "inc","dec","not","neg","pop","shl","shr","sar","rol","ror","rcl","rcr"}:
        a=_GPR_ALIASES.get(ops[0])
        return a is not None and a[0]==parent
    # Instructions with implicit RAX destinations make the target expression
    # unsafe to carry through to the final JMP.
    if mn in {"mul","div","idiv","lods","lodsb","lodsw","lodsd","lodsq","cpuid","rdtsc","rdtscp"}:
        return parent=="rax"
    return False


def _unique_indirect_reg_target_from_jumps(jk:JumpKnowledge,rip:int,reg:str):
    vals=[]
    pat=re.compile(rf"\b{re.escape(reg)}=([0-9A-Fa-f]{{1,16}})\b",re.I)
    for e in jk.events:
        if e.src!=rip or e.mnem!="jmp" or e.target is not None:continue
        m=pat.search(e.raw)
        if m:vals.append(int(m.group(1),16)&MASK64)
    u=sorted(set(vals))
    return (u[0],len(vals)) if len(u)==1 and vals else (None,len(vals))


@dataclass
class IndirectTargetMBADetection:
    start:int
    source_slot:int
    not_r10_rip:int
    mov_r9_rip:int
    q_slot:int
    and_a_rip:int
    store_ptr_slot:int
    store_rip:int
    simplify_start:int
    simplify_end:int
    restore_rcx_slot:int
    jmp_rip:int
    observed_target:int | None
    target_hits:int
    trace_a_zero_all:bool
    trace_a_values:list[str]
    trace_t_values:list[str]
    target_expr:str="T | A"
    simplified_trace_expr:str=""
    direct_edge_inplace:bool=False


def _counter_all_hits(sk:StepsKnowledge,rip:int,c:Counter):
    return bool(c) and sum(c.values())==sk.rip_hits[rip]


def discover_indirect_target_mba(sk:StepsKnowledge,jk:JumpKnowledge):
    """Recognize the semantic tail family without hard-coding any VA.

    Canonical variables:
      T = value loaded into R10 from [RSP+source_slot] before NOT R10
      E = ~T
      A = RAX at `and rcx,rax`
      Q = R9
      C = A & ~Q
      D = E & C

    Exact recognized MBA then computes:
      R8  = 2D - (E & ~C) = 3D - E
      R10 = (E & A & Q) + R8
      RDX = ~D
      RAX = R10 + 2*RDX + 1 = T | A

    The memory store through R8 happens before the R8 arithmetic live range and
    is deliberately kept outside the algebraic simplification.
    """
    out=[]
    for start in sorted(sk.ins_by_rip):
        source_slot=_ins_mov_reg_rsp_slot(sk,start,"r10")
        if source_slot is None:continue
        n1=_sequential_successor(sk,start)
        if n1 is None or not _ins_is(sk,n1,"not","r10"):continue

        # There may be one/few setup instructions (notably the load that defines
        # A/RAX) between NOT R10 and MOV R9,[rsp+...]. Permit them only if R10
        # is untouched and control remains straight-line.
        cur=_sequential_successor(sk,n1); mov_r9=None; q_slot=None
        for _ in range(6):
            if cur is None:break
            q=_ins_mov_reg_rsp_slot(sk,cur,"r9")
            if q is not None:
                mov_r9=cur;q_slot=q;break
            ins=sk.one_ins(cur) or ""
            if is_control_ins(ins) or re.search(r"\br10(?:d|w|b)?\b",ins,re.I):break
            cur=_sequential_successor(sk,cur)
        if mov_r9 is None:continue

        rips=[mov_r9]
        ok=True
        def take(pred):
            nonlocal ok
            if not ok:return None
            nr=_sequential_successor(sk,rips[-1])
            if nr is None or not pred(nr):ok=False;return None
            rips.append(nr);return nr

        take(lambda r:_ins_is(sk,r,"mov","rcx","r9"))
        take(lambda r:_ins_is(sk,r,"not","rcx"))
        and_a=take(lambda r:_ins_is(sk,r,"and","rcx","rax"))
        ptr_holder={"slot":None}
        def _mov_r8_ptr(r):
            q=_ins_mov_reg_rsp_slot(sk,r,"r8")
            if q is None:return False
            ptr_holder["slot"]=q;return True
        take(_mov_r8_ptr)
        store_rip=take(lambda r:_ins_mem_store_reg(sk,r,"r8","rdx"))
        take(lambda r:_ins_is(sk,r,"mov","rdx","r10"))
        take(lambda r:_ins_is(sk,r,"and","rdx","rcx"))
        simp_start=take(lambda r:_ins_lea_expr(sk,r,"r8",{"rdx+rdx","rdx+rdx*1"}))
        take(lambda r:_ins_is(sk,r,"not","rcx"))
        take(lambda r:_ins_is(sk,r,"and","rcx","r10"))
        take(lambda r:_ins_is(sk,r,"sub","r8","rcx"))
        simp_end=take(lambda r:_ins_is(sk,r,"and","r10","r9"))
        take(lambda r:_ins_is(sk,r,"and","r10","rax"))
        take(lambda r:_ins_is(sk,r,"add","r10","r8"))
        take(lambda r:_ins_is(sk,r,"not","rdx"))
        take(lambda r:_ins_lea_expr(sk,r,"rax",{"r10+rdx*2","rdx*2+r10"}))
        inc_rax=take(lambda r:_ins_is(sk,r,"inc","rax"))
        if not ok or None in {and_a,store_rip,simp_start,simp_end,inc_rax}:continue

        restore=_sequential_successor(sk,inc_rax)
        restore_slot=None
        if restore is not None:restore_slot=_ins_mov_reg_rsp_slot(sk,restore,"rcx")
        if restore_slot is None:continue

        # Carry RAX unchanged through the epilogue to a JMP RAX. Do not assume
        # a particular frame size or saved-register list.
        cur=_sequential_successor(sk,restore); jmp_rip=None
        for _ in range(24):
            if cur is None:break
            ins=sk.one_ins(cur) or ""
            mn,ops=_split_operands(ins)
            if mn=="jmp" and len(ops)==1 and ops[0]=="rax":
                jmp_rip=cur;break
            if is_control_ins(ins) or _ins_writes_parent_conservative(ins,"rax"):break
            cur=_sequential_successor(sk,cur)
        if jmp_rip is None:continue

        # The first instruction after the simplified sub-region is AND R10,R9:
        # this is a full FLAGS kill. RCX is not referenced by the exact tail and
        # is overwritten by MOV RCX,[rsp+slot] before the indirect jump. Thus the
        # physical 13->7 byte rewrite may intentionally leave RCX/FLAGS different
        # at simplify_end while preserving all observable live-outs.
        a_ctr=sk.semantic_values.get((and_a,"rax"),Counter())
        t_ctr=sk.semantic_values.get((n1,"r10"),Counter())
        j_ctr=sk.semantic_values.get((jmp_rip,"rax"),Counter())
        a_zero=_counter_all_hits(sk,and_a,a_ctr) and set(a_ctr)=={0}

        step_target=sk.unique_successor(jmp_rip)
        jump_target,jump_hits=_unique_indirect_reg_target_from_jumps(jk,jmp_rip,"rax")
        observed=step_target if step_target is not None else jump_target
        if step_target is not None and jump_target is not None and step_target!=jump_target:
            observed=None
        target_hits=sk.rip_hits[jmp_rip] if step_target is not None else jump_hits
        # If all JMP-RAX values were captured, require them to agree with the
        # successor before advertising a canonical observed edge.
        if observed is not None and j_ctr and _counter_all_hits(sk,jmp_rip,j_ctr):
            if set(j_ctr)!={observed}:observed=None

        trace_t=[fmt_addr(v) for v in sorted(t_ctr)]
        trace_a=[fmt_addr(v) for v in sorted(a_ctr)]
        simp_trace="T" if a_zero else ""
        direct_fit=(observed is not None and encode_same_size_jmp(jmp_rip,observed,2) is not None)
        out.append(IndirectTargetMBADetection(
            start=start,source_slot=source_slot,not_r10_rip=n1,mov_r9_rip=mov_r9,q_slot=q_slot,
            and_a_rip=and_a,store_ptr_slot=ptr_holder["slot"],store_rip=store_rip,
            simplify_start=simp_start,simplify_end=simp_end,restore_rcx_slot=restore_slot,
            jmp_rip=jmp_rip,observed_target=observed,target_hits=target_hits,
            trace_a_zero_all=a_zero,trace_a_values=trace_a,trace_t_values=trace_t,
            simplified_trace_expr=simp_trace,direct_edge_inplace=direct_fit))
    return out


def apply_macro_indirect_target_mba(p:Patcher,jk:JumpKnowledge,sk:StepsKnowledge,
                                    verify_mode:str,verify_samples:int,verifier:TritonConcreteVerifier):
    detections=discover_indirect_target_mba(sk,jk)
    applied=0; directized=0; verify_modes=Counter(); verify_summary=_new_verify_summary(); details=[]
    for d in detections:
        size=d.simplify_end-d.simplify_start
        if size<7:
            details.append({**asdict(d),"applied":False,"reason":"simplification window smaller than 7 bytes"})
            continue
        try:expected=read_pe_bytes(p.pe,p.work,d.simplify_start,size)
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"reason":str(e)});continue
        replacement=bytes.fromhex("4C 8D 04 52 4D 29 D0")+b"\x90"*(size-7)
        c=MacroCandidate(
            name=f"macro_indirect_target_mba_{d.start:016X}_{d.jmp_rip:016X}",
            kind="INDIRECT_TARGET_MBA",va=d.simplify_start,end_va=d.simplify_end,
            expected=expected,replacement=replacement,
            proof=("Algebraic identity: with E=~T, C=A&~Q and D=E&C, the original "
                   "R8=2*D-(E&~C). Since D and (E&~C) partition E, E&~C=E-D, "
                   "therefore R8=3*D-E. The replacement LEA R8,[RDX+RDX*2]; "
                   "SUB R8,R10 computes the same live R8. RCX is dead until its "
                   "later MOV-from-stack overwrite; FLAGS are killed immediately by AND R10,R9."),
            compare_regs=tuple(r for r in GPRS if r!="rcx"),compare_flags=False)
        if p.overlaps(c.va,len(c.expected)):
            details.append({**asdict(d),"applied":False,"reason":"patch overlap"});continue
        samples=sk.samples_by_rip.get(c.va,[]);vr=None
        if verify_mode in {"auto","triton"}:
            vr=verifier.verify(c,samples,verify_samples)
            verify_modes[vr.mode]+=1
            _accum_verify(verify_summary,vr)
            if verify_mode=="triton" and not vr.ok:
                p.skip(c.name,c.kind,c.va,f"Triton verification failed: {vr.reason}")
                details.append({**asdict(d),"applied":False,"reason":vr.reason});continue
        confidence="algebraically_proven_liveout_aware"
        reason=c.proof
        observed="steps_full.log structural pattern"
        if vr is not None and vr.ok:
            confidence+="_plus_triton"
            reason+=f" Triton projected-liveout validation passed on {vr.samples} observed state(s)."
            observed=f"steps_full.log ({vr.samples} Triton samples + all-hit semantic counters)"
        elif vr is not None and verify_mode=="auto":
            reason+=f" Triton unavailable/failed ({vr.reason}); algebraic/live-out proof retained."
        reason+=(f" Semantic detector proves final indirect target expression RAX_final=T|A, "
                 f"T=[rsp+0x{d.source_slot:X}] before NOT R10, A=RAX at {fmt_addr(d.and_a_rip)}.")
        if d.trace_a_zero_all:reason+=" Every observed A was zero, so the observed expression collapses to T."
        if d.observed_target is not None:reason+=f" Observed JMP target is {fmt_addr(d.observed_target)}."
        p.apply(name=c.name,kind=c.kind,confidence=confidence,va=c.va,expected=c.expected,
                replacement=c.replacement,reason=reason,trace_hits=sk.rip_hits[d.start],observed_from=observed)
        applied+=1

        # If the recovered edge happens to fit in the original 2-byte JMP RAX
        # footprint, expose it directly without touching any preceding effects.
        # The current Vanguard example is farther away and will be reported but
        # intentionally NOT expanded across neighboring bytes.
        edge_applied=False
        if d.observed_target is not None and d.direct_edge_inplace and not p.overlaps(d.jmp_rip,2):
            try:jexp=read_pe_bytes(p.pe,p.work,d.jmp_rip,2)
            except PatchError:jexp=b""
            if jexp==b"\xFF\xE0":
                jrepl=encode_same_size_jmp(d.jmp_rip,d.observed_target,2)
                if jrepl is not None:
                    p.apply(name=f"indirect_target_mba_edge_{d.jmp_rip:016X}",
                            kind="INDIRECT_JMP_CANONICALIZE",confidence="trace_unique_target_plus_mba_identity",
                            va=d.jmp_rip,expected=jexp,replacement=jrepl,
                            reason=(f"INDIRECT_TARGET_MBA proves the target expression; every observed JMP RAX "
                                    f"went to {fmt_addr(d.observed_target)}, which fits an in-place rel8 JMP."),
                            trace_hits=d.target_hits,observed_from="steps_full.log/new_jumps.log")
                    directized+=1;edge_applied=True
        details.append({**asdict(d),"applied":True,"edge_directized":edge_applied,
                        "verify":None if vr is None else asdict(vr)})
    return {"detections":len(detections),"applied":applied,"direct_edges":directized,
            "verify_modes":dict(verify_modes),"verify_summary":verify_summary,"details":details}



@dataclass
class BooleanXorDetection:
    start:int
    end:int
    tmp_parent:str
    dst_parent:str
    src_parent:str
    dst8:str
    src8:str
    variant:str
    requires_bool_domain:bool
    copy_src_parent:str | None=None
    copy_prefix_end:int | None=None


def discover_boolean_xor_networks(pe:PEInfo,work:bytearray,sk:StepsKnowledge):
    """Find exact XOR-MBA shapes and retain diagnostics for rejected matches.

    All-NOT De Morgan variants are exact for arbitrary bytes. v11 can preserve
    every mutated low-byte output (dst/src/tmp) and final logical flags, so they
    no longer require scratch-dead liveness. Mixed XOR1 variants still require
    canonical 0/1 inputs and the old projected-liveout proof.
    """
    out=[]; rejected=[]; covered=set(); syntactic=0
    for start in sorted(sk.ins_by_rip):
        if start in covered:continue
        found=None; found_rips=None
        for n in (9,8):
            rips=[start];cur=start;ok=True
            for _ in range(n-1):
                cur=_sequential_successor(sk,cur)
                if cur is None:ok=False;break
                rips.append(cur)
            if not ok:continue
            fake=[Step(i,r,sk.one_ins(r) or "") for i,r in enumerate(rips)]
            m=_match_boolean_xor_network_steps(fake)
            if m is None:continue
            syntactic+=1
            xparent=m["copy_src_parent"] if m["copy_mode"] else m["dst_parent"]
            if m["requires_bool_domain"]:
                xb=sk.low8_bool_all(start,xparent); yb=sk.low8_bool_all(start,m["src_parent"])
                if not xb or not yb:
                    rejected.append({"start":start,"variant":m["variant"],"reason":"bool_domain_not_proven",
                                     "x_parent":xparent,"x_bool_all":xb,"y_parent":m["src_parent"],"y_bool_all":yb})
                    continue
            found=m;found_rips=rips;break
        if found is None:continue
        end=_sequential_successor(sk,found_rips[-1])
        if end is None:
            rejected.append({"start":start,"variant":found["variant"],"reason":"no_sequential_end"});continue

        exact_all_not=found["variant"] in {"demorgan-byte","copy-demorgan-byte"}
        if not exact_all_not:
            tmp_dead=_indexed_parent_dead_before_read(sk,end,found["tmp_parent"])
            src_dead=_indexed_parent_dead_before_read(sk,end,found["src_parent"])
            fl_dead=indexed_flags_dead(sk,end)
            if not (tmp_dead and src_dead and fl_dead):
                rejected.append({"start":start,"variant":found["variant"],"reason":"projected_liveout_not_proven",
                                 "tmp_parent":found["tmp_parent"],"tmp_dead":tmp_dead,
                                 "src_parent":found["src_parent"],"src_dead":src_dead,"flags_dead":fl_dead})
                continue
        prefix_end=found_rips[1] if found["copy_mode"] else None
        out.append(BooleanXorDetection(
            start,end,found["tmp_parent"],found["dst_parent"],found["src_parent"],
            found["dst8"],found["src8"],found["variant"],found["requires_bool_domain"],
            found["copy_src_parent"],prefix_end))
        covered.update(found_rips)
    return out,rejected,syntactic

def discover_boolean_xor_demorgan(pe:PEInfo,work:bytearray,sk:StepsKnowledge):
    """Compatibility alias retained for external callers."""
    return discover_boolean_xor_networks(pe,work,sk)[0]


def apply_macro_boolean_xor_demorgan(p:Patcher,sk:StepsKnowledge,verify_mode:str,verify_samples:int,verifier:TritonConcreteVerifier):
    detections,rejected,syntactic=discover_boolean_xor_networks(p.pe,p.work,sk)
    applied=0; modes=Counter(); vsum=_new_verify_summary(); details=[]; kinds=Counter()
    for d in detections:
        size=d.end-d.start
        try:expected=read_pe_bytes(p.pe,p.work,d.start,size)
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"reason":str(e)});continue
        exact_all_not=d.variant in {"demorgan-byte","copy-demorgan-byte"}
        if exact_all_not:
            # Preserve *all* mutated architectural outputs, not merely dst:
            #   tmp = ~x, src = x|y, dst = x^y, FLAGS = logic(dst).
            # Keeping the initial MOV(s) gives us x in tmp while preserving the
            # 32-bit zero-extension behavior of the original network.
            first_next=_sequential_successor(sk,d.start)
            if first_next is None:
                details.append({**asdict(d),"applied":False,"reason":"cannot locate first macro successor"});continue
            if d.copy_prefix_end is not None:
                keep_end=_sequential_successor(sk,d.copy_prefix_end)
            else:
                keep_end=first_next
            if keep_end is None:
                details.append({**asdict(d),"applied":False,"reason":"cannot locate preserved MOV prefix end"});continue
            prefix=expected[:keep_end-d.start]
            tmp8=_LOW8_BY_PARENT[d.tmp_parent]
            core=(prefix
                  +_encode_xor_reg8_reg8(d.dst8,d.src8)
                  +_encode_logic_reg8_reg8("or",d.src8,tmp8)
                  +_encode_not_reg8(tmp8)
                  +_encode_logic_reg8_reg8("and",d.dst8,d.dst8))
        else:
            xor_code=_encode_xor_reg8_reg8(d.dst8,d.src8)
            if d.copy_prefix_end is not None:
                prefix_len=d.copy_prefix_end-d.start
                prefix=expected[:prefix_len]
                core=prefix+xor_code
            else:
                core=xor_code
        if len(core)>size:
            details.append({**asdict(d),"applied":False,"reason":"replacement larger than macro"});continue
        replacement=core+b"\x90"*(size-len(core))
        if d.variant=="demorgan-byte":kind="MACRO_BOOLEAN_XOR_DEMORGAN"
        elif d.variant=="copy-demorgan-byte":kind="MACRO_BOOLEAN_XOR_COPY_DEMORGAN"
        elif d.variant=="copy-bool-xor":kind="MACRO_BOOLEAN_XOR_COPY_BOOL"
        else:kind="MACRO_BOOLEAN_XOR_BOOL_NETWORK"
        domain=("arbitrary 8-bit inputs" if not d.requires_bool_domain else
                "canonical 0/1 inputs proven by path-local abstract boolean dataflow on every observed hit")
        if exact_all_not:
            proof=(f"Exact arbitrary-byte XOR-MBA identity ({d.variant}): dst={d.dst8}=x XOR y, "
                   f"src.low8=x OR y, tmp.low8=NOT x. Replacement preserves those low-byte outputs, "
                   f"the original 32-bit MOV zero-extension behavior, and final logical FLAGS.")
        else:
            proof=(f"XOR-MBA identity ({d.variant}): final {d.dst8}=x XOR y for {domain}. "
                   f"Scratch parents {d.tmp_parent}/{d.src_parent} are killed before any observed read; incoming FLAGS die before a reader.")
        c=MacroCandidate(
            name=f"macro_boolean_xor_{d.variant.replace('-','_')}_{d.start:016X}_{d.end:016X}",
            kind=kind,va=d.start,end_va=d.end,expected=expected,replacement=replacement,
            proof=proof,
            compare_regs=(None if exact_all_not else tuple(r for r in GPRS if r not in {d.tmp_parent,d.src_parent})),
            compare_flags=(True if exact_all_not else False))
        if p.overlaps(c.va,len(c.expected)):
            details.append({**asdict(d),"applied":False,"reason":"patch overlap"});continue
        vr=None
        if verify_mode in {"auto","triton"}:
            vr=verifier.verify(c,sk.samples_by_rip.get(c.va,[]),verify_samples)
            modes[vr.mode]+=1;_accum_verify(vsum,vr)
            if verify_mode=="triton" and not vr.ok:
                p.skip(c.name,c.kind,c.va,f"Triton verification failed: {vr.reason}")
                details.append({**asdict(d),"applied":False,"reason":vr.reason,"verify":asdict(vr)});continue
        confidence=("architectural_proof_liveout_aware" if not d.requires_bool_domain else
                    "boolean_abstract_domain_plus_algebraic_liveout_proof")
        reason=c.proof; observed="steps_full.log structural+liveness proof"
        if d.requires_bool_domain:observed+=" + abstract bool all-hit proof"
        if vr is not None and vr.ok:
            confidence+="_plus_triton"
            reason+=f" Triton projected-liveout validation passed on {vr.samples} observed state(s)."
            observed=f"steps_full.log ({vr.samples} Triton samples + structural/dataflow proof)"
        elif vr is not None and verify_mode=="auto":
            reason+=f" Triton unavailable/failed ({vr.reason}); structural/dataflow proof retained."
        p.apply(name=c.name,kind=c.kind,confidence=confidence,va=c.va,expected=c.expected,replacement=c.replacement,
                reason=reason,trace_hits=sk.rip_hits[c.va],observed_from=observed)
        applied+=1;kinds[kind]+=1
        details.append({**asdict(d),"applied":True,"kind":kind,"verify":None if vr is None else asdict(vr)})
    return {"syntactic_candidates":syntactic,"detections":len(detections),"applied":applied,"applied_kinds":dict(kinds),
            "rejected_candidates":rejected,
            "verify_modes":dict(modes),"verify_summary":vsum,"details":details}


@dataclass
class ContradictorySignZeroDetection:
    test_rip:int
    src_parent:str
    bool_parent:str
    sign_parent:str
    and_rip:int
    end:int


def _setcc_low8(ins:str,conds:set[str]):
    mn,ops=_split_operands(ins)
    if mn not in conds or len(ops)!=1:return None
    a=_GPR_ALIASES.get(ops[0])
    if a is None or a[1]!=8:return None
    return ops[0],a[0]


def discover_contradictory_sign_zero(sk:StepsKnowledge):
    """Find signbit(x) & (x==0), which is identically zero."""
    out=[]; claimed=set()
    for test_rip in sorted(sk.ins_by_rip):
        ins=sk.one_ins(test_rip) or ""
        mn,ops=_split_operands(ins)
        if mn!="test" or len(ops)!=2 or ops[0]!=ops[1]:continue
        src_alias=_GPR_ALIASES.get(ops[0])
        if src_alias is None or src_alias[1] not in (32,64):continue
        src_parent=src_alias[0]

        # SETE/SETZ must still observe flags from this TEST. Permit only
        # flag-neutral MOV/LEA/SETcc instructions before it.
        cur=_sequential_successor(sk,test_rip); bool8=None; bool_parent=None
        for _ in range(5):
            if cur is None:break
            ci=sk.one_ins(cur) or ""; cm=mnemonic(ci)
            z=_setcc_low8(ci,{"sete","setz"})
            if z is not None:
                bool8,bool_parent=z;break
            if cm.startswith("set") or cm in {"mov","lea","nop"}:
                cur=_sequential_successor(sk,cur);continue
            break
        if bool8 is None:continue

        # Find MOV sign32,src32 followed immediately by SHR sign32,31.
        cur=_sequential_successor(sk,cur); mov_sign=None; sign_parent=None; sign8=None
        for _ in range(5):
            if cur is None:break
            ci=sk.one_ins(cur) or ""; cm,cops=_split_operands(ci)
            if cm=="mov" and len(cops)==2:
                da=_GPR_ALIASES.get(cops[0]); sa=_GPR_ALIASES.get(cops[1])
                if da and sa and da[1]==32 and sa[0]==src_parent and sa[1]==32:
                    mov_sign=cur;sign_parent=da[0];sign8=_LOW8_BY_PARENT[sign_parent];break
            if _ins_may_write_parent(ci,src_parent):break
            cur=_sequential_successor(sk,cur)
        if mov_sign is None or sign_parent in {src_parent,bool_parent}:continue
        shr=_sequential_successor(sk,mov_sign)
        if shr is None:continue
        sm,sops=_split_operands(sk.one_ins(shr) or "")
        if sm!="shr" or len(sops)!=2 or sops[0]!=_REG32_BY_PARENT[sign_parent]:continue
        try:shift=int(sops[1],0)
        except ValueError:
            try:shift=int(sops[1],16)
            except ValueError:continue
        if shift!=31:continue

        # Carry both definitions forward unchanged until AND sign8,bool8.
        cur=_sequential_successor(sk,shr)
        for _ in range(128):
            if cur is None:break
            ci=sk.one_ins(cur) or ""; cm,cops=_split_operands(ci)
            if cm=="and" and cops==[sign8,bool8]:
                end=_sequential_successor(sk,cur)
                if end is not None and indexed_flags_dead(sk,end) and cur not in claimed:
                    out.append(ContradictorySignZeroDetection(test_rip,src_parent,bool_parent,sign_parent,cur,end));claimed.add(cur)
                break
            if _ins_may_write_parent(ci,sign_parent) or _ins_may_write_parent(ci,bool_parent):break
            if is_control_ins(ci):break
            cur=_sequential_successor(sk,cur)
    return out


def apply_macro_contradictory_sign_zero(p:Patcher,sk:StepsKnowledge):
    det=discover_contradictory_sign_zero(sk); applied=0; details=[]
    for d in det:
        size=d.end-d.and_rip
        try:expected=read_pe_bytes(p.pe,p.work,d.and_rip,size)
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"reason":str(e)});continue
        sign8=_LOW8_BY_PARENT[d.sign_parent]
        zero_code=_encode_xor_reg8_reg8(sign8,sign8)
        if len(zero_code)>size:
            details.append({**asdict(d),"applied":False,"reason":"zeroing XOR larger than original AND"});continue
        repl=zero_code+b"\x90"*(size-len(zero_code))
        if p.overlaps(d.and_rip,size):
            details.append({**asdict(d),"applied":False,"reason":"patch overlap"});continue
        reason=(f"Contradictory predicate: {d.sign_parent}.low8 is signbit({d.src_parent}) from SHR reg32,31, while "
                f"the other operand is ({d.src_parent}==0) from the same TEST. signbit(x)&(x==0) is always zero; "
                f"same-size XOR dst8,dst8 materializes zero. Incoming flags are proven dead before any reader.")
        p.apply(name=f"macro_contradictory_sign_zero_{d.and_rip:016X}",kind="MACRO_CONTRADICTORY_SIGN_ZERO",
                confidence="architectural_proof_plus_trace_liveness",va=d.and_rip,expected=expected,replacement=repl,
                reason=reason,trace_hits=sk.rip_hits[d.and_rip],observed_from="steps_full.log structural relation")
        applied+=1;details.append({**asdict(d),"applied":True})
    return {"detections":len(det),"applied":applied,"details":details}




def _indexed_flags_dead_local_arith(sk:StepsKnowledge,target:int,max_steps:int=96):
    """Like indexed_flags_dead, but accepts non-carry-consuming arithmetic
    writers whose resulting flags do not depend on the incoming flag state.
    Used only for local peepholes where we merely need to prove the removed
    instruction's flags cannot reach a reader.
    """
    cur=target;seen=set()
    independent={"test","cmp","and","or","xor","add","sub","neg","imul","mul","shl","shr","sar"}
    for _ in range(max_steps):
        if cur in seen:return False
        seen.add(cur)
        ins=sk.one_ins(cur)
        if ins is None:return False
        mn,ops=_split_operands(ins)
        if mn.startswith(FLAG_READ_BEFORE_KILL_PREFIXES) or mn in FLAG_READ_EXACT or mn in {"call","ret","syscall","sysret"}:
            return False
        if mn.startswith("j") and mn!="jmp":return False
        if mn in independent:
            if mn in {"shl","shr","sar"}:
                if len(ops)!=2 or (_parse_int_token(ops[1]) or 0)==0:
                    pass
                else:return True
            else:return True
        nxt=sk.unique_successor(cur)
        if nxt is None:return False
        cur=nxt
    return False


@dataclass
class BoolScaleMaskDetection:
    start:int
    source_parent:str
    tmp_parent:str
    dst_parent:str
    imm:int
    mask:int
    and_rip:int
    end:int


def discover_bool_scale_redundant_masks(sk:StepsKnowledge):
    """Find BOOL -> multiply constant -> low-byte AND that changes nothing.

    Example from the investigated block:
      movzx eax,cl
      imul  eax,eax,0x35
      mov   ecx,eax
      and   cl,0x3f
    If CL is canonical 0/1, the destination is 0 or 0x35 and the final mask is
    an identity because 0x35 & 0x3f == 0x35.
    """
    out=[]
    for start in sorted(sk.ins_by_rip):
        i0=sk.one_ins(start) or "";m0,o0=_split_operands(i0)
        if m0!="movzx" or len(o0)!=2:continue
        da=_GPR_ALIASES.get(o0[0]);sa=_GPR_ALIASES.get(o0[1])
        if da is None or da[1]!=32 or sa is None or sa[1]!=8 or o0[1] in {"ah","bh","ch","dh"}:continue
        tmp=da[0];src=sa[0]
        if not sk.low8_bool_all(start,src):continue
        r1=_sequential_successor(sk,start)
        if r1 is None:continue
        m1,o1=_split_operands(sk.one_ins(r1) or "")
        if m1!="imul" or len(o1)!=3 or o1[0]!=o0[0] or o1[1]!=o0[0]:continue
        imm=_parse_int_token(o1[2])
        if imm is None:continue
        r2=_sequential_successor(sk,r1)
        if r2 is None:continue
        m2,o2=_split_operands(sk.one_ins(r2) or "")
        if m2!="mov" or len(o2)!=2:continue
        d2=_GPR_ALIASES.get(o2[0]);s2=_GPR_ALIASES.get(o2[1])
        if d2 is None or d2[1]!=32 or s2 is None or s2[0]!=tmp or s2[1]!=32:continue
        dst=d2[0];dst8=_LOW8_BY_PARENT[dst]
        r3=_sequential_successor(sk,r2)
        if r3 is None:continue
        m3,o3=_split_operands(sk.one_ins(r3) or "")
        if m3!="and" or len(o3)!=2 or o3[0]!=dst8:continue
        mask=_parse_int_token(o3[1])
        if mask is None or not (0<=mask<=0xff):continue
        ilow=imm&0xff
        if (ilow & mask)!=ilow:continue
        end=_sequential_successor(sk,r3)
        if end is None or not _indexed_flags_dead_local_arith(sk,end):continue
        out.append(BoolScaleMaskDetection(start,src,tmp,dst,imm&MASK64,mask,r3,end))
    return out


def apply_macro_bool_scale_redundant_masks(p:Patcher,sk:StepsKnowledge):
    det=discover_bool_scale_redundant_masks(sk);applied=0;details=[]
    for d in det:
        size=d.end-d.and_rip
        try:expected=read_pe_bytes(p.pe,p.work,d.and_rip,size)
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"reason":str(e)});continue
        if p.overlaps(d.and_rip,size):
            details.append({**asdict(d),"applied":False,"reason":"patch overlap"});continue
        reason=(f"Abstract boolean proof: source low8 is canonical 0/1 on every observed path hit. "
                f"After multiply by 0x{d.imm:X}, destination is exactly 0 or 0x{d.imm:X}; "
                f"low byte 0x{d.imm&0xff:02X} is a subset of mask 0x{d.mask:02X}, so the AND is an identity. "
                f"AND flags are dead before any reader.")
        p.apply(name=f"macro_bool_scale_mask_identity_{d.and_rip:016X}",kind="MACRO_BOOL_SCALE_MASK_IDENTITY",
                confidence="algebraic_plus_abstract_bool_trace_liveness",va=d.and_rip,
                expected=expected,replacement=b"\x90"*size,reason=reason,
                trace_hits=sk.rip_hits[d.and_rip],observed_from="steps_full.log abstract boolean all-hit proof")
        applied+=1;details.append({**asdict(d),"applied":True})
    return {"detections":len(det),"applied":applied,"details":details}


@dataclass
class SmallByteDomainDetection:
    start:int
    end:int
    kind:str
    reg8:str
    expression:str
    outputs:list[int]


def _simple_lea_scale(expr:str):
    e=(expr or "").replace(" ","")
    m=re.fullmatch(r"([a-z0-9]+)\*([1248])",e)
    if m:return m.group(1),int(m.group(2))
    m=re.fullmatch(r"([a-z0-9]+)\+\1\*([1248])",e)
    if m:return m.group(1),1+int(m.group(2))
    m=re.fullmatch(r"([a-z0-9]+)\*([1248])\+\1",e)
    if m:return m.group(1),1+int(m.group(2))
    return None


def discover_small_byte_domains(sk:StepsKnowledge):
    """Report-only recognizer for tiny low-byte domains created by masks.

    These expressions are often already close to canonical machine code, so v10
    does not rewrite them merely for looking small. The report explains the
    encoded domain so later predicate/bitfield analysis can use it.
    """
    out=[];seen=set()
    rips=sorted(sk.ins_by_rip)
    for start in rips:
        # ADD r8,r8 ; AND r8,imm
        m0,o0=_split_operands(sk.one_ins(start) or "")
        r1=_sequential_successor(sk,start)
        if r1 is not None:
            m1,o1=_split_operands(sk.one_ins(r1) or "")
            if m0=="add" and len(o0)==2 and o0[0]==o0[1] and _GPR_ALIASES.get(o0[0],(None,None))[1]==8 \
               and m1=="and" and len(o1)==2 and o1[0]==o0[0]:
                mask=_parse_int_token(o1[1])
                if mask is not None and 0<=mask<=0xff:
                    vals=sorted({((2*x)&0xff)&mask for x in range(256)})
                    if len(vals)<=16:
                        end=_sequential_successor(sk,r1) or r1
                        k=(start,end,"double-mask")
                        if k not in seen:
                            out.append(SmallByteDomainDetection(start,end,"DOUBLE_MASK_LOWBYTE",o0[0],f"(2*x) & 0x{mask:02X}",vals));seen.add(k)
            if m0=="shl" and len(o0)==2 and _GPR_ALIASES.get(o0[0],(None,None))[1]==8 \
               and m1=="and" and len(o1)==2 and o1[0]==o0[0]:
                sh=_parse_int_token(o0[1]);mask=_parse_int_token(o1[1])
                if sh is not None and mask is not None and 0<=mask<=0xff:
                    vals=sorted({(((x<<sh)&0xff)&mask) for x in range(256)})
                    if len(vals)<=16:
                        end=_sequential_successor(sk,r1) or r1
                        k=(start,end,"shift-mask")
                        if k not in seen:
                            out.append(SmallByteDomainDetection(start,end,"SHIFT_MASK_LOWBYTE",o0[0],f"(x << {sh}) & 0x{mask:02X}",vals));seen.add(k)

        # LEA eax,[src*k] / [src+src*k] ; AND al,mask -- report low-byte domain.
        if m0=="lea" and len(o0)==2 and o0[0]=="eax" and r1 is not None:
            sc=_simple_lea_scale(_bracket_expr(o0[1]) or "")
            m1,o1=_split_operands(sk.one_ins(r1) or "")
            if sc and m1=="and" and len(o1)==2 and o1[0]=="al":
                mask=_parse_int_token(o1[1])
                if mask is not None and 0<=mask<=0xff:
                    src,scale=sc;vals=sorted({((scale*x)&0xff)&mask for x in range(256)})
                    if len(vals)<=16:
                        end=_sequential_successor(sk,r1) or r1
                        k=(start,end,"lea-mask")
                        if k not in seen:
                            out.append(SmallByteDomainDetection(start,end,"LEA_SCALE_MASK_LOWBYTE","al",f"({scale}*{src}.low8) & 0x{mask:02X}",vals));seen.add(k)

        # mov eax,src32 ; mul src8 ; neg al ; shl al,k ; and al,mask
        if m0=="mov" and len(o0)==2 and o0[0]=="eax":
            sa=_GPR_ALIASES.get(o0[1]);
            if sa is not None and sa[1]==32:
                rr=[];cur=start
                for _ in range(4):
                    cur=_sequential_successor(sk,cur)
                    if cur is None:break
                    rr.append(cur)
                if len(rr)==4:
                    p1=_split_operands(sk.one_ins(rr[0]) or "");p2=_split_operands(sk.one_ins(rr[1]) or "")
                    p3=_split_operands(sk.one_ins(rr[2]) or "");p4=_split_operands(sk.one_ins(rr[3]) or "")
                    src8=_LOW8_BY_PARENT[sa[0]]
                    if p1==("mul",[src8]) and p2==("neg",["al"]) and p3[0]=="shl" and p3[1] and p3[1][0]=="al" \
                       and p4[0]=="and" and p4[1] and p4[1][0]=="al":
                        sh=_parse_int_token(p3[1][1]) if len(p3[1])==2 else None
                        mask=_parse_int_token(p4[1][1]) if len(p4[1])==2 else None
                        if sh is not None and mask is not None and 0<=mask<=0xff:
                            vals=sorted({((((-(x*x))&0xff)<<sh)&0xff)&mask for x in range(256)})
                            if len(vals)<=16:
                                end=_sequential_successor(sk,rr[-1]) or rr[-1]
                                k=(start,end,"square-neg")
                                if k not in seen:
                                    out.append(SmallByteDomainDetection(start,end,"SQUARE_NEG_SHIFT_MASK","al",f"((-x^2 mod 256) << {sh}) & 0x{mask:02X}",vals));seen.add(k)
    return out


@dataclass
class PackedFieldDetection:
    start:int
    end:int
    source_parent:str
    dest_parent:str
    shift:int
    mask:int | None
    bit_lo:int
    bit_hi:int
    form:str


def discover_packed_field_extracts(sk:StepsKnowledge):
    """Report common SHR/AND and BT shapes that decode packed status words."""
    out=[]
    for start in sorted(sk.ins_by_rip):
        m0,o0=_split_operands(sk.one_ins(start) or "")
        if m0=="mov" and len(o0)==2:
            da=_GPR_ALIASES.get(o0[0]);sa=_GPR_ALIASES.get(o0[1])
            if da and sa and da[1]==64 and sa[1]==64 and da[0]!=sa[0]:
                r1=_sequential_successor(sk,start)
                if r1 is None:continue
                m1,o1=_split_operands(sk.one_ins(r1) or "")
                if m1!="shr" or len(o1)!=2 or o1[0]!=o0[0]:continue
                sh=_parse_int_token(o1[1])
                if sh is None or not (0<=sh<64):continue
                r2=_sequential_successor(sk,r1);mask=None;end=r2 or r1;hi=63;form="SHR"
                if r2 is not None:
                    m2,o2=_split_operands(sk.one_ins(r2) or "")
                    low8=_LOW8_BY_PARENT[da[0]]
                    if m2 in {"and","test"} and len(o2)==2 and o2[0]==low8:
                        mm=_parse_int_token(o2[1])
                        if mm is not None and 0<=mm<=0xff:
                            mask=mm;end=_sequential_successor(sk,r2) or r2;form="SHR_AND" if m2=="and" else "SHR_TEST"
                            if mm and (mm&(mm+1))==0:hi=sh+mm.bit_length()-1
                            else:hi=min(63,sh+7)
                    elif sh>=56:
                        hi=63
                if mask is not None or sh>=56:
                    out.append(PackedFieldDetection(start,end,sa[0],da[0],sh,mask,sh,hi,form))
        if m0=="bt" and len(o0)==2:
            sa=_GPR_ALIASES.get(o0[0]);bit=_parse_int_token(o0[1])
            if sa and sa[1] in (32,64) and bit is not None:
                r1=_sequential_successor(sk,start)
                if r1 is not None and mnemonic(sk.one_ins(r1) or "").startswith("set"):
                    out.append(PackedFieldDetection(start,_sequential_successor(sk,r1) or r1,sa[0],"flags",bit,None,bit,bit,"BT_SETCC"))
    return out


def discover_dead_overwrite_runs(pe:PEInfo,work:bytearray,sk:StepsKnowledge):
    """Find dead immediate definitions with two levels of proof.

    A) MOV R64,imm repeated consecutively:
         MOV R,A ; MOV R,B ; ... ; MOV R,Z
       keeps only the last MOV (v6 behavior).

    B) If the instruction immediately after that run fully overwrites the same
       architectural register without reading its old value, *all* MOVs in the
       run are dead:
         MOV RAX,C ; IMUL EAX,R14D,K  -> NOP ; IMUL EAX,R14D,K

       The patch itself covers only the MOV bytes. The optional Triton window
       extends through the killer so original/replacement states are compared
       after the overwrite, avoiding a false mismatch at the MOV boundary.
    """
    out=[]; covered=set()
    for start in sorted(sk.ins_by_rip):
        if start in covered:continue
        ins=sk.one_ins(start); mm=MOV_IMM_RE.match(ins or "")
        if not mm:continue
        reg=mm.group("r").lower(); rips=[start]; cur=start
        while True:
            nxt=_sequential_successor(sk,cur)
            if nxt is None:break
            ni=sk.one_ins(nxt); nm=MOV_IMM_RE.match(ni or "")
            if not nm or nm.group("r").lower()!=reg:break
            rips.append(nxt);cur=nxt

        after_run=_sequential_successor(sk,rips[-1])
        if after_run is None:continue
        after_ins=sk.one_ins(after_run) or ""
        killer_parent=_full_overwrite_parent_without_old_dest(after_ins)

        # MOV_IMM_RE currently matches only 64-bit destination names, so `reg`
        # is already the canonical parent (rax/rbx/.../r14/etc.).
        if killer_parent==reg:
            killer_end=_sequential_successor(sk,after_run)
            if killer_end is None:continue
            try:
                expected=read_pe_bytes(pe,work,start,after_run-start)
                verify_expected=read_pe_bytes(pe,work,start,killer_end-start)
            except PatchError:
                continue
            if not expected:continue
            replacement=b"\x90"*len(expected)
            verify_replacement=replacement+verify_expected[len(expected):]
            out.append(MacroCandidate(
                name=f"macro_dead_def_before_overwrite_{reg}_{start:016X}_{after_run:016X}",
                kind="MACRO_DEAD_DEF_BEFORE_OVERWRITE",va=start,end_va=after_run,
                expected=expected,replacement=replacement,
                proof=(f"{len(rips)} MOV {reg},imm definition(s) are dead: the next instruction "
                       f"'{after_ins}' fully overwrites {reg} without reading its old value. "
                       f"32-bit GPR destinations count as full 64-bit kills by x86-64 zero-extension."),
                verify_expected=verify_expected,verify_replacement=verify_replacement))
            covered.update(rips)
            continue

        if len(rips)<2:continue
        end=after_run
        try:expected=read_pe_bytes(pe,work,start,end-start)
        except PatchError:continue
        last_off=rips[-1]-start
        if last_off<=0 or last_off>=len(expected):continue
        replacement=b"\x90"*last_off+expected[last_off:]
        if replacement==expected:continue
        out.append(MacroCandidate(
            name=f"macro_dead_overwrite_{reg}_{start:016X}_{end:016X}",
            kind="MACRO_DEAD_OVERWRITE_RUN",va=start,end_va=end,
            expected=expected,replacement=replacement,
            proof=f"{len(rips)} consecutive MOV {reg},imm writes; only the last definition can reach the region exit. Earlier writes are dead."))
        covered.update(rips)
    return out


def indexed_flags_dead(sk:StepsKnowledge,target:int,max_steps:int=128):
    cur=target; seen=set()
    for _ in range(max_steps):
        if cur in seen:return False
        seen.add(cur)
        ins=sk.one_ins(cur)
        if ins is None:return False
        m=mnemonic(ins)
        if m.startswith(FLAG_READ_BEFORE_KILL_PREFIXES) or m in FLAG_READ_EXACT or m in {"call","ret","syscall","sysret"}:
            return False
        if m.startswith("j") and m!="jmp":return False
        if m in FLAG_FULL_KILL:return True
        nxt=sk.unique_successor(cur)
        if nxt is None:return False
        cur=nxt
    return False


def apply_macro_dead_overwrites(p:Patcher,sk:StepsKnowledge,verify_mode:str,verify_samples:int,verifier:TritonConcreteVerifier):
    candidates=discover_dead_overwrite_runs(p.pe,p.work,sk)
    applied=0; verified=Counter(); verify_summary=_new_verify_summary(); candidate_kinds=Counter(c.kind for c in candidates); applied_kinds=Counter()
    for c in candidates:
        if p.overlaps(c.va,len(c.expected)):continue
        samples=sk.samples_by_rip.get(c.va,[])
        vr=None
        if verify_mode in {"auto","triton"}:
            vr=verifier.verify(c,samples,verify_samples)
            _accum_verify(verify_summary,vr)
            if verify_mode=="triton" and not vr.ok:
                p.skip(c.name,c.kind,c.va,f"Triton verification failed: {vr.reason}")
                verified[vr.mode]+=1
                continue
        # Both macro families have architecture-level proofs independent of
        # concrete trace values. In auto mode Triton is an extra differential
        # check, not a dependency. For DEAD_DEF_BEFORE_OVERWRITE the verifier
        # runs through the killer instruction while the patch claims only the
        # dead MOV bytes.
        confidence="architectural_proof"
        observed=""
        reason=c.proof
        if vr is not None:
            verified[vr.mode]+=1
            if vr.ok:
                confidence="architectural_proof_plus_triton"
                observed=f"steps_full.log ({vr.samples} samples)"
                reason+=f" Triton concrete differential validation passed on {vr.samples} observed input state(s)."
            elif verify_mode=="auto":
                reason+=f" Triton unavailable/failed ({vr.reason}); structural proof retained."
        p.apply(name=c.name,kind=c.kind,confidence=confidence,va=c.va,
                expected=c.expected,replacement=c.replacement,reason=reason,
                trace_hits=sk.rip_hits[c.va],observed_from=observed)
        applied+=1; applied_kinds[c.kind]+=1
    return {"candidates":len(candidates),"applied":applied,
            "candidate_kinds":dict(candidate_kinds),"applied_kinds":dict(applied_kinds),
            "verify_modes":dict(verified),"verify_summary":verify_summary}


def apply_macro_dead_test_zero(p:Patcher,jk:JumpKnowledge,sk:StepsKnowledge,skip_map):
    """NOP TEST x,0 only when its sole purpose is flags that die before a read.

    Unlike v5, this does not re-scan steps_full.log. It follows the indexed,
    unique observed path from the following JMP/CALL_RET target.
    """
    count=0
    for rip in sorted(sk.ins_by_rip):
        ins=sk.one_ins(rip)
        if not TEST_ZERO_RE.match(ins or ""):continue
        next_rip=_sequential_successor(sk,rip)
        if next_rip is None:continue
        nins=sk.one_ins(next_rip); mn,tgt=parse_direct_ctrl(nins or "")
        target=None
        if mn=="jmp" and tgt is not None:target=tgt
        elif mn=="call" and next_rip in jk.call_chains:target=jk.call_chains[next_rip][1]
        if target is None:continue
        target=resolve_skip_target(target,skip_map)
        if not indexed_flags_dead(sk,target):continue
        size=next_rip-rip
        try:exp=read_pe_bytes(p.pe,p.work,rip,size)
        except PatchError:continue
        if p.overlaps(rip,size):continue
        p.apply(name=f"macro_dead_test_zero_{rip:016X}",kind="MACRO_DEAD_TEST_ZERO",
                confidence="trace_index_liveness",va=rip,expected=exp,replacement=b"\x90"*size,
                reason=f"TEST x,0 only produces FLAGS; indexed observed path reaches {fmt_addr(target)} and kills incoming FLAGS before any reader. No second trace scan.",
                trace_hits=sk.rip_hits[rip],observed_from="steps_full.log index")
        count+=1
    return count


# ---------------------------------------------------------------------------
# Generalized rules
# ---------------------------------------------------------------------------

def furthest_jmp_target_that_fits(patcher:Patcher,src:int,original_size:int,initial:int,skip_map):
    chain=follow_direct_jmps(patcher.pe,patcher.work,initial)
    candidates=[]
    for x in chain:
        candidates.append(x)
        sx=resolve_skip_target(x,skip_map)
        if sx!=x:candidates.append(sx)
    best=initial
    for x in candidates:
        if encode_same_size_jmp(src,x,original_size) is not None:best=x
    return best,chain


def apply_general_call_thunks(p:Patcher,sk:StepsKnowledge,skip_map):
    for src in sorted(sk.ins_by_rip):
        ins=sk.one_ins(src); mn,tgt=parse_direct_ctrl(ins or "")
        if mn!="call" or tgt is None:continue
        try:orig=read_pe_bytes(p.pe,p.work,src,5)
        except PatchError:continue
        if decode_rel32_call_target(src,orig)!=tgt:continue
        chain=follow_direct_jmps(p.pe,p.work,tgt)
        if len(chain)<2:continue
        final=resolve_skip_target(chain[-1],skip_map)
        if final==tgt:continue
        # steps validation: CALL entered the expected thunk; every executed JMP
        # hop that appears in the path is state-neutral.
        if not sk.all_hits_go(src,tgt):
            p.skip(f"g_call_thunk_{src:016X}","DIRECT_CALL_THUNK_FLATTEN",src,"steps: CALL does not always enter decoded target")
            continue
        bad=False
        for a,b in zip(chain,chain[1:]):
            if sk.transition_hits(a,b) and not sk.neutral_all(a,b):bad=True;break
        if bad:
            p.skip(f"g_call_thunk_{src:016X}","DIRECT_CALL_THUNK_FLATTEN",src,"steps: a JMP hop changed observed GPR/slot state")
            continue
        repl=encode_rel32_call(src,final)
        if repl==orig or p.overlaps(src,5):continue
        p.apply(name=f"g_call_thunk_{src:016X}_to_{final:016X}",kind="DIRECT_CALL_THUNK_FLATTEN",confidence="static_plus_steps",va=src,expected=orig,replacement=repl,
                reason=f"General rule: CALL target {fmt_addr(tgt)} is a pure direct-JMP chain; steps confirms the observed thunk path. CALL retargeted to {fmt_addr(final)} with identical return address.",trace_hits=sk.rip_hits[src],observed_from="steps_full.log")


def apply_general_jmp_chains(p:Patcher,sk:StepsKnowledge,skip_map):
    for src in sorted(sk.ins_by_rip):
        ins=sk.one_ins(src);mn,tgt=parse_direct_ctrl(ins or "")
        if mn!="jmp" or tgt is None:continue
        try:data=read_pe_bytes(p.pe,p.work,src,5)
        except PatchError:continue
        dec,size=decode_direct_jmp(src,data)
        if not size or dec!=tgt or p.overlaps(src,size):continue
        best,chain=furthest_jmp_target_that_fits(p,src,size,tgt,skip_map)
        if best==tgt:continue
        # Immediate JMP itself must be state-neutral in steps. Additional direct
        # JMP hops are checked when observed; spray skipping is proven by pattern.
        if not sk.neutral_all(src,tgt):
            p.skip(f"g_jmp_chain_{src:016X}","DIRECT_JMP_CHAIN_FLATTEN",src,"steps: source JMP changed observed state or transition missing")
            continue
        bad=False
        for a,b in zip(chain,chain[1:]):
            if sk.transition_hits(a,b) and not sk.neutral_all(a,b):bad=True;break
        if bad:
            p.skip(f"g_jmp_chain_{src:016X}","DIRECT_JMP_CHAIN_FLATTEN",src,"steps: intermediate JMP hop changed observed state")
            continue
        exp=data[:size];repl=encode_same_size_jmp(src,best,size)
        if repl is None or repl==exp:continue
        p.apply(name=f"g_jmp_chain_{src:016X}_to_{best:016X}",kind="DIRECT_JMP_CHAIN_FLATTEN",confidence="static_plus_steps",va=src,expected=exp,replacement=repl,
                reason=f"General rule: unconditional JMP chain/spray target canonicalized {fmt_addr(tgt)} -> {fmt_addr(best)}; same instruction size and steps-neutral control hops.",trace_hits=sk.rip_hits[src],observed_from="steps_full.log")


def apply_general_test_jcc(p:Patcher,sk:StepsKnowledge,skip_map):
    for src in sorted(sk.ins_by_rip):
        ins=sk.one_ins(src); jcc=mnemonic(ins or "")
        if not jcc.startswith("j") or jcc in {"jmp","jrcxz","jecxz","jcxz"}:continue
        preds=sk.pred_by_rip.get(src)
        if not preds:continue
        outcomes=set(); pred_desc=[]
        for (prip,pins),count in preds.items():
            out=resolve_jcc_from_test(jcc,pins)
            if out is None:outcomes.add(None)
            else:outcomes.add(out)
            pred_desc.append((prip,pins,count))
        if len(outcomes)!=1 or None in outcomes:continue
        taken=next(iter(outcomes))
        try:data=read_pe_bytes(p.pe,p.work,src,6)
        except PatchError:continue
        target,size=decode_direct_jcc(src,data)
        if not size or target is None or p.overlaps(src,size):continue
        fall=src+size; observed=target if taken else fall
        if not sk.all_hits_go(src,observed) or not sk.neutral_all(src,observed):
            p.skip(f"g_test_jcc_{src:016X}","TEST_JCC_RESOLVE",src,"steps outcome/state does not match statically resolved TEST condition")
            continue
        if taken:
            best=target
            chain=follow_direct_jmps(p.pe,p.work,target)
            candidates=[]
            for x in chain:
                candidates.append(x);sx=resolve_skip_target(x,skip_map)
                if sx!=x:candidates.append(sx)
            repl=None
            for x in candidates:
                r=encode_taken_jcc_as_jmp(src,x,size)
                if r is not None:best=x;repl=r
            if repl is None:continue
            reason=f"TEST fixes the condition of {jcc.upper()} to TAKEN; steps confirms every hit. Jcc replaced by unconditional JMP to canonical target {fmt_addr(best)} while preserving TEST flags."
        else:
            repl=b"\x90"*size
            reason=f"TEST fixes the condition of {jcc.upper()} to NOT-TAKEN; steps confirms every hit. Jcc replaced by same-size NOPs, preserving flags and fallthrough."
        exp=data[:size]
        if repl==exp:continue
        p.apply(name=f"g_test_jcc_{src:016X}_{'taken' if taken else 'fallthrough'}",kind="TEST_JCC_RESOLVE",confidence="architectural_proof_plus_steps",va=src,expected=exp,replacement=repl,reason=reason,trace_hits=sk.rip_hits[src],observed_from="steps_full.log")


def apply_call_ret_opaque(p:Patcher,jk:JumpKnowledge,sk:StepsKnowledge,skip_map,jumps_name,steps_name):
    for src,(stub,target,hits) in sorted(jk.call_chains.items()):
        name=f"call_ret_opaque_{src:016X}"
        try:orig=read_pe_bytes(p.pe,p.work,src,5)
        except PatchError as e:p.skip(name,"CALL_RET_OPAQUE_JUMP",src,str(e));continue
        if decode_rel32_call_target(src,orig)!=stub:
            p.skip(name,"CALL_RET_OPAQUE_JUMP",src,"PE CALL target differs from jumps trace");continue
        try:sb=read_pe_bytes(p.pe,p.work,stub,1)
        except PatchError as e:p.skip(name,"CALL_RET_OPAQUE_JUMP",src,str(e));continue
        if sb!=b"\xC3":p.skip(name,"CALL_RET_OPAQUE_JUMP",src,"stub is not plain RET (C3)");continue
        if not sk.all_hits_go(src,stub):
            p.skip(name,"CALL_RET_OPAQUE_JUMP",src,"steps does not confirm CALL -> RET stub for every observed hit");continue
        final=resolve_skip_target(target,skip_map)
        try:repl=encode_same_size_jmp(src,final,5)
        except Exception:repl=None
        if repl is None or p.overlaps(src,5):continue
        p.apply(name=f"call_ret_opaque_{src:016X}_to_{final:016X}",kind="CALL_RET_OPAQUE_JUMP",confidence="jumps_plus_steps_plus_static_stub",va=src,expected=orig,replacement=repl,
                reason=f"CALL enters a plain RET stub, then new_jumps resolves the opaque control chain to {fmt_addr(target)}; steps confirms CALL->stub. Canonical target after dead-spray folding is {fmt_addr(final)}. CALL/RET has net-zero RSP.",trace_hits=hits,observed_from=f"{jumps_name}+{steps_name}")


# ---------------------------------------------------------------------------
# Two still-specific algebraic/code-generation rewrites
# ---------------------------------------------------------------------------

def imm64_mov_rax(v):return b"\x48\xB8"+struct.pack("<Q",v&MASK64)

_DISPATCH_SRC=0x142CD1D42;_DISPATCH_TARGET=0x142D30ECC
_DISPATCH_EXPECTED=bytes.fromhex("FF F0 48 8D 05 90 39 F2 12 48 8D 80 F1 B7 13 ED FF E0")
_DISPATCH_REPL=(bytes.fromhex("FF F0")+b"\x48\x8D\x05"+struct.pack("<i",_DISPATCH_TARGET-(0x142CD1D44+7))+
                b"\xE9"+struct.pack("<i",_DISPATCH_TARGET-(0x142CD1D4B+5))+b"\x90"*4)
assert len(_DISPATCH_EXPECTED)==len(_DISPATCH_REPL)==18

_BOOL_SRC=0x142E8B499
_BOOL_EXPECTED=bytes.fromhex(
    "48 89 C6 4C 89 D2 48 21 DA 49 89 DB 49 89 D9 48 21 D8 48 F7 D3 48 21 DE "
    "48 F7 D6 48 F7 D2 48 21 F2 4C 21 D3 48 F7 D3 4D 89 C2")
_BOOL_REPL=bytes.fromhex(
    "49 89 DB 49 89 D9 4C 89 D6 48 09 DE 48 21 D8 4C 89 D2 48 31 DA 48 F7 D3 "
    "4C 21 D3 48 F7 D3 4D 89 C2 90 90 90 90 90 90 90 90 90")
assert len(_BOOL_EXPECTED)==len(_BOOL_REPL)==42


def apply_specific_codegen(p:Patcher):
    if not p.overlaps(_DISPATCH_SRC,18):
        p.apply(name="validation_dispatch_materialize_direct_target",kind="INDIRECT_JMP_CANONICALIZE",confidence="algebraically_proven",va=_DISPATCH_SRC,
                expected=_DISPATCH_EXPECTED,replacement=_DISPATCH_REPL,
                reason="Two LEAs deterministically produce RAX=0x142D30ECC; rewrite preserves PUSH/RSP, RAX, FLAGS and destination while exposing a direct CFG edge.")
    if not p.overlaps(_BOOL_SRC,42):
        p.apply(name="bitwise_copy_network_142E8B499",kind="BOOLEAN_NETWORK_CANONICALIZE",confidence="algebraically_proven",va=_BOOL_SRC,
                expected=_BOOL_EXPECTED,replacement=_BOOL_REPL,
                reason="Boolean identities collapse the NOT/AND network for arbitrary R10/RBX while preserving all live GPR results and the exact final FLAGS-producing AND.")


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_patch(x:AppliedPatch):
    print(f"[PATCH] {x.name}")
    print(f"        kind     {x.kind}")
    print(f"        VA       {fmt_addr(x.va)}")
    print(f"        RVA      0x{x.rva:X}")
    print(f"        raw      0x{x.raw:X} ({x.section})")
    print(f"        original {x.original}")
    print(f"        patched  {x.replacement}")
    if x.trace_hits:print(f"        hits     {x.trace_hits}")
    print(f"        reason   {x.reason}")


def main():
    ap=argparse.ArgumentParser(description="v11: generalized PE macro patcher with boolean-MBA canonicalization, indirect-target MBA detection, dead-def elimination, one-pass trace index, and optional Triton verification")
    ap.add_argument("--input",default="target_driver_original.sys")
    ap.add_argument("--output",default="target_driver.sys")
    ap.add_argument("--jumps",default="new_jumps.log")
    ap.add_argument("--steps",default="steps_full.log")
    ap.add_argument("--report",default="target_driver.patch_report.json")
    ap.add_argument("--force",action="store_true",help="enable trace/steps-derived generalized rewrites")
    ap.add_argument("--dry-run",action="store_true")
    ap.add_argument("--verify",choices=("auto","triton","structural","off"),default="auto",
                    help="macro verification: auto uses Triton when available; triton requires it; structural/off never require it")
    ap.add_argument("--verify-samples",type=int,default=16,
                    help="max concrete trace states per macro for Triton differential validation")
    args=ap.parse_args()

    src=Path(args.input);dst=Path(args.output);jp=Path(args.jumps);sp=Path(args.steps);rp=Path(args.report)
    if src.resolve()==dst.resolve():raise PatchError("input and output must differ")
    original=src.read_bytes();pe=parse_pe(original);p=Patcher(original,pe)
    print(f"[PE] input       {src}\n[PE] output      {dst}\n[PE] image base  {fmt_addr(pe.image_base)}\n[PE] image size  0x{pe.size_of_image:X}\n[PE] sections    {len(pe.sections)}\n[PE] sha256      {sha256(original)}\n")

    jk=None;sk=None;skip_map={};macro_stats=None;indirect_mba_stats=None;boolean_xor_stats=None;contradictory_stats=None;bool_scale_stats=None;near_coeff_stats=None;small_domain_stats=None;packed_field_stats=None;t_index=None;t_skip=None
    if args.force:
        if not jp.exists():raise PatchError(f"--force requires {jp}")
        if not sp.exists():raise PatchError(f"--force requires {sp}; v11 builds a one-pass trace index")
        jk=load_jumps(jp)
        print(f"[JUMPS] events={len(jk.events)} call-ret={len(jk.call_chains)} unique/{sum(v[2] for v in jk.call_chains.values())} hits")
        t0=time.perf_counter()
        sk=load_steps(sp,jk,max_samples_per_rip=max(1,args.verify_samples))
        t_index=time.perf_counter()-t0
        t1=time.perf_counter()
        skip_map=build_spray_skip_map(sk)
        t_skip=time.perf_counter()-t1
        print(f"[STEPS] steps={sk.total} unique-rips={len(sk.rip_hits)} transitions={len(sk.transitions)}")
        print(f"[STEPS] index-time={t_index:.3f}s spray-analysis={t_skip:.3f}s (no second trace scan)")
        print(f"[STEPS] constant-spray blocks={len(sk.spray_blocks)} ambiguous={len(sk.spray_ambiguous)} skippable={len(skip_map)}")
        if skip_map:
            print("[STEPS] sample dead-spray folds:")
            for a,b in list(sorted(skip_map.items()))[:12]:print(f"        {fmt_addr(a)} -> {fmt_addr(b)}")
        print()

        # Local peephole macros first. They physically remove dead instruction
        # bodies, while the branch rules below expose cleaner CFG edges.
        verifier=TritonConcreteVerifier()
        if args.verify=="triton" and not verifier.available:
            raise PatchError(f"--verify triton requested but Triton is unavailable: {verifier.error}")
        print(f"[VERIFY] mode={args.verify} triton={'yes' if verifier.available else 'no'}" + ("" if verifier.available else f" ({verifier.error})"))
        macro_stats=apply_macro_dead_overwrites(p,sk,args.verify,args.verify_samples,verifier)
        indirect_mba_stats=apply_macro_indirect_target_mba(p,jk,sk,args.verify,args.verify_samples,verifier)
        boolean_xor_stats=apply_macro_boolean_xor_demorgan(p,sk,args.verify,args.verify_samples,verifier)
        contradictory_stats=apply_macro_contradictory_sign_zero(p,sk)
        bool_scale_stats=apply_macro_bool_scale_redundant_masks(p,sk)
        near_coeff_det=discover_near_negative_coeff_mba(sk)
        near_coeff_stats={"detections":len(near_coeff_det),"details":near_coeff_det,"applied":0,
                          "policy":"report-only"}
        small_domain_det=discover_small_byte_domains(sk)
        small_domain_stats={"detections":len(small_domain_det),"details":[asdict(x) for x in small_domain_det]}
        packed_field_det=discover_packed_field_extracts(sk)
        packed_field_stats={"detections":len(packed_field_det),"details":[asdict(x) for x in packed_field_det]}
        dead_tests=apply_macro_dead_test_zero(p,jk,sk,skip_map)
        macro_stats["dead_test_zero_applied"]=dead_tests
        macro_stats["indirect_target_mba"]=indirect_mba_stats
        macro_stats["boolean_xor_networks"]=boolean_xor_stats
        macro_stats["contradictory_sign_zero"]=contradictory_stats
        macro_stats["bool_scale_mask_identity"]=bool_scale_stats
        macro_stats["near_negative_coeff_mba_report_only"]=near_coeff_stats
        macro_stats["small_byte_domains_report_only"]=small_domain_stats
        macro_stats["packed_field_extracts_report_only"]=packed_field_stats
        print(f"[MACRO] def/overwrite candidates={macro_stats['candidates']} applied={macro_stats['applied']} dead-test-zero={dead_tests}")
        print(f"[MACRO] indirect-target-MBA detections={indirect_mba_stats['detections']} applied={indirect_mba_stats['applied']} direct-edges={indirect_mba_stats['direct_edges']}")
        print(f"[MACRO] boolean-XOR detections={boolean_xor_stats['detections']} applied={boolean_xor_stats['applied']} contradictory-zero detections={contradictory_stats['detections']} applied={contradictory_stats['applied']}")
        print(f"[MACRO] bool-scale-mask detections={bool_scale_stats['detections']} applied={bool_scale_stats['applied']} small-byte-domains={small_domain_stats['detections']} packed-field-extracts={packed_field_stats['detections']}")
        print(f"[MACRO] near-negative-coeff-MBA detections={near_coeff_stats['detections']} applied=0 (report-only)")
        for d in near_coeff_det[:12]:
            print(f"        {fmt_addr(d['start'])}: {d['coefficient_a']} / {d['coefficient_b']} ({d['relation']})")
        if boolean_xor_stats.get("applied_kinds"):
            print("[MACRO] boolean-XOR by kind: "+", ".join(f"{k}={v}" for k,v in sorted(boolean_xor_stats["applied_kinds"].items())))
        for d in indirect_mba_stats.get("details",[]):
            if not d.get("applied"):continue
            target=d.get("observed_target")
            ttxt=fmt_addr(target) if target is not None else "<dynamic>"
            atrace=" A==0(all observed)" if d.get("trace_a_zero_all") else ""
            print(f"        {fmt_addr(d['start'])} -> jmp@{fmt_addr(d['jmp_rip'])} expr=T|A observed={ttxt}{atrace}")
        if macro_stats.get("applied_kinds"):
            print("[MACRO] by kind: "+", ".join(f"{k}={v}" for k,v in sorted(macro_stats["applied_kinds"].items())))
        if macro_stats.get("verify_modes"):
            print("[MACRO] verifier: "+", ".join(f"{k}={v}" for k,v in sorted(macro_stats["verify_modes"].items())))
        if macro_stats.get("verify_summary"):
            print("[MACRO] verify-summary: "+", ".join(f"{k}={v}" for k,v in macro_stats["verify_summary"].items()))
        if indirect_mba_stats and indirect_mba_stats.get("verify_summary"):
            print("[MACRO] indirect-MBA verify-summary: "+", ".join(f"{k}={v}" for k,v in indirect_mba_stats["verify_summary"].items()))
        if boolean_xor_stats and boolean_xor_stats.get("verify_summary"):
            print("[MACRO] boolean-XOR verify-summary: "+", ".join(f"{k}={v}" for k,v in boolean_xor_stats["verify_summary"].items()))
        print()

        # General control-flow rules. All use the already-indexed trace.
        apply_general_call_thunks(p,sk,skip_map)
        apply_general_test_jcc(p,sk,skip_map)
        apply_general_jmp_chains(p,sk,skip_map)
        apply_call_ret_opaque(p,jk,sk,skip_map,jp.name,sp.name)

    # Code-generation rules that are not mere generic retargets yet.
    apply_specific_codegen(p)

    print("[APPLIED]")
    for x in p.applied:print_patch(x)
    if not p.applied:print("  (none)")
    if p.skipped:
        print("\n[SKIPPED]")
        for x in p.skipped:print(f"  {x.kind:<28} {fmt_addr(x.va)} {x.name}: {x.reason}")

    kinds=Counter(x.kind for x in p.applied)
    outsha=sha256(p.work)
    print(f"\n[SUMMARY] applied={len(p.applied)} skipped={len(p.skipped)}")
    print("[SUMMARY] by kind: "+", ".join(f"{k}={v}" for k,v in sorted(kinds.items())))
    print(f"[SUMMARY] input  sha256={sha256(original)}")
    print(f"[SUMMARY] output sha256={outsha}")

    report={
        "version":"v11-boolean-dataflow-fix",
        "input":str(src),"output":str(dst),"jumps":str(jp),"steps":str(sp),
        "force":bool(args.force),"dry_run":bool(args.dry_run),"verify":args.verify,"verify_samples":args.verify_samples,"image_base":fmt_addr(pe.image_base),
        "input_sha256":sha256(original),"output_sha256":outsha,
        "jumps_stats":None if jk is None else {"events":len(jk.events),"call_ret_unique":len(jk.call_chains),"call_ret_hits":sum(v[2] for v in jk.call_chains.values())},
        "steps_stats":None if sk is None else {"steps":sk.total,"unique_rips":len(sk.rip_hits),"transitions":len(sk.transitions),"index_seconds":t_index,"spray_analysis_seconds":t_skip,"spray_blocks":len(sk.spray_blocks),"spray_ambiguous":len(sk.spray_ambiguous),"spray_skippable":len(skip_map),
                                                   "spray_skip_map":{f"0x{k:X}":f"0x{v:X}" for k,v in sorted(skip_map.items())}},
        "macro_stats":macro_stats,
        "indirect_target_mba_stats":indirect_mba_stats,
        "boolean_xor_stats":boolean_xor_stats,
        "contradictory_sign_zero_stats":contradictory_stats,
        "bool_scale_mask_stats":bool_scale_stats,
        "near_negative_coeff_mba_stats":near_coeff_stats,
        "small_byte_domain_stats":small_domain_stats,
        "packed_field_stats":packed_field_stats,
        "applied_count":len(p.applied),"skipped_count":len(p.skipped),
        "applied":[asdict(x) for x in p.applied],"skipped":[asdict(x) for x in p.skipped],
    }
    rp.parent.mkdir(parents=True,exist_ok=True);rp.write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(f"[REPORT] {rp}")
    if args.dry_run:print(f"[DRY-RUN] {dst} not written")
    else:
        dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(p.work);print(f"[WRITE] {dst}")
    return 0


if __name__=="__main__":
    raise SystemExit(main())

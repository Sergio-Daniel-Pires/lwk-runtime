#!/usr/bin/env python3
"""
apply_pe_patches_v22_MEMORYSSA_RSP_ALIAS.py

Patcher/desofuscador de PE com macros locais + validacao barata, guiado por DUAS fontes dinamicas:
  --jumps new_jumps.log      controle/branches/RFLAGS nos eventos
  --steps steps_full.log     uma linha por instrucao, estado ANTES da instrucao

Ideia da v16:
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

  M8/M9 MACRO_DEMORGAN_ROTATE64 / MACRO_DEMORGAN_NOT_ROTATE64
     Reconhece rotações de 64 bits explodidas por SHL/SHR + De Morgan:
         tmp = x << L; tmp = ~tmp
         x   = x >> R; x   = ~x
         x  &= tmp; [x = ~x]
     quando L+R == 0 (mod 64). A forma com NOT final vira ROTATE64; sem
     NOT final vira ~ROTATE64. Counts imediatos e counts em CL derivados por
     MOV/LEA/IMUL/NEG/ADD/SUB simples sao provados simbolicamente modulo 64.
     A reescrita preserva exatamente o resultado, o scratch ja calculado e as
     FLAGS finais do AND usando ROTATE; NOT; AND dst,dst; [NOT].

Analises report-only novas:
  - SMALL_BYTE_DOMAIN: reconhece encoders de dominio pequeno como
      (2*x)&0x0E, (x<<2)&4, (5*x)&7, ((-x^2)<<2)&0x1C.
  - PACKED_FIELD_EXTRACT: reconhece SHR/AND, SHR/TEST e BT+SETcc que extraem
    campos pequenos de uma word de status, sem reescrever codigo ja canonico.

Melhorias da v16:
  - adiciona verificadores semanticos independentes de trace/Triton para macros
    bitwise: as identidades sao validadas por truth-table/exaustao dos bits
    relevantes antes de aparecerem como "verified" no report;
  - M16 BIT_TEST_TO_BOOL: TEST de mascara single-bit + SETE/SETNE materializa
    diretamente bit(src,n)==0/1;
  - M17 BITSELECT64: rede de De Morgan
        out=mask; live_mask|=zero; ~out; out|=one; out&=live_mask
    e reconhecida como (mask&one)|(~mask&zero), com truth-table exaustiva;
  - M18 SPARSE_BIT_PREDICATE_EXTRACT: cadeias MOV/NOT/SHR/AND esparsas viram
    mapas explicitos de predicados de bits, incluindo polaridade;
  - M19 SPARSE_PREDICATE_CROSS_PRODUCT: IMUL entre dois masks esparsos vira
    soma ponderada de conjuncoes booleanas; o verifier enumera os bits-fonte,
    preservando corretamente colisoes/carries;
  - FRAME_ADDR passa a ser tratado semanticamente como RSP_DERIVED_VALUE ate
    existir evidencia de dereference; evita chamar de ponteiro cedo demais;
  - corrige AFFINE_MBA_ADD32 para comparar imediatos numericamente, nao pela
    grafia textual do disassembler (ex.: 4 vs 0x04).

Melhorias da v14:
  - mantem o cache LRU do parser da v13;
  - adiciona uma camada de macros semanticas report-only para reconhecer idiomas
    repetidos sem arriscar alterar o PE antes de fechar live-outs/FLAGS/relacoes:
      M10 AFFINE_MBA_ADD32       -> cadeia ~x/2x/9x/+17x/NEG = x + 0x12
      M11 DEMORGAN_XNOR64       -> rede NOT/AND = ~(A XOR B)
      M12 AFFINE64              -> C*x + bias, com NOT final opcional
      M13 FRAME_ADDR            -> RSP + index + displacement
      M14 SMALL_DWORD_DOMAIN    -> AND reg32,mask de dominio pequeno
      M15 OBF_FRAME_PTR         -> par IMUL com coeficientes consecutivos que,
                                   se U=~B, colapsa para B+K / FRAME_PTR(offset)
  - OBF_FRAME_PTR registra separadamente prova estrutural, verificacao em todas
    as amostras disponiveis e relacao ainda nao provada. Nenhuma forma apenas
    sample-verified e promovida automaticamente a patch fisico.

Melhorias da v13:
  - cache LRU do parser de instrucoes (_split_operands) para evitar reparsing da mesma
    string em cada hit dinamico; nenhuma regra/semantica de patch foi alterada.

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
  python apply_pe_patches_v18_ENCODED64_ADDRESS_GATES.py \
    --input data\\drivers\\target_driver_original.sys \
    --output data\\drivers\\target_driver.sys \
    --jumps new_jumps.log \
    --steps steps_full.log \
    --force --dry-run
"""

# v20 safety note:
# v19's predecessor/stack walk is derived from steps_full.log. It proves the
# observed path, not all-path CFG dominance. v20 therefore keeps MODCONST
# const-prop rewrites report-only by default.

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import time
from functools import lru_cache
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from semantic_fact_engine_v23 import (
    FactKind,
    IndirectTargetResolver,
    ProofLevel,
    SemanticFactEngine,
)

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


# Keep Python 3.8 compatibility; ``slots=`` was added to dataclasses later.
@dataclass
class TraceMemAccess:
    address:int
    old:int
    new:int | None
    flags:int=0
    size:int=8
    kind:str="unknown"   # read|write|readwrite|unknown
    @property
    def changed(self):return self.new is not None

@dataclass
class Step:
    idx:int; rip:int; ins:str
    regs:dict[str,int]=field(default_factory=dict)
    slots:dict[int,int]=field(default_factory=dict)
    rflags:int | None=None
    tid:int | None=None
    opcode:bytes=b""
    mem:list[TraceMemAccess]=field(default_factory=list)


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



# ---------------------------------------------------------------------------
# x64dbg .trace64 support (v21)
# ---------------------------------------------------------------------------
TRACE64_REG_INDEX={
    "rax":0,"rcx":1,"rdx":2,"rbx":3,"rsp":4,"rbp":5,"rsi":6,"rdi":7,
    "r8":8,"r9":9,"r10":10,"r11":11,"r12":12,"r13":13,"r14":14,"r15":15,
    "rip":16,"rflags":17,
}
TRACE64_GPRS=tuple(k for k in TRACE64_REG_INDEX if k not in {"rip","rflags"})
_TRACE64_STATS={}

@dataclass
class _Trace64Rec:
    idx:int;tid:int;opcode:bytes;regs:dict[str,int];rflags:int;mem:list[TraceMemAccess]
    @property
    def rip(self):return self.regs["rip"]
    @property
    def mem_count(self):return len(self.mem)
    @property
    def mem_changed(self):return sum(1 for x in self.mem if x.changed)

class _Trace64Reader:
    def __init__(self,path:Path):self.path=path;self.header={}
    def __iter__(self):
        with self.path.open("rb") as f:
            if f.read(4)!=b"TRAC":raise PatchError(f"{self.path}: missing TRAC magic")
            hb=f.read(4)
            if len(hb)!=4:raise PatchError("truncated trace64 header")
            hlen=struct.unpack("<I",hb)[0];self.header=json.loads(f.read(hlen).decode("utf-8","replace"))
            if str(self.header.get("arch","")).lower()!="x64":raise PatchError(f"expected x64 trace, got {self.header.get('arch')!r}")
            if self.header.get("compression") not in ("",None):raise PatchError("compressed trace64 is not supported")
            state=[];tid=0;idx=0
            while True:
                b=f.read(1)
                if not b:break
                typ=b[0]
                if typ>=0x80:
                    sz=struct.unpack("<I",f.read(4))[0];f.seek(sz,1);continue
                if typ!=0:raise PatchError(f"unsupported trace64 block 0x{typ:02X}")
                rc,mc,packed=struct.unpack("BBB",f.read(3))
                if packed&0x80:tid=struct.unpack("<I",f.read(4))[0]
                opcode=f.read(packed&0x0F)
                rel=list(f.read(rc));abspos=[];last=-1
                for i,r in enumerate(rel):
                    p=r if i==0 else last+1+r;abspos.append(p);last=p
                vals=[struct.unpack("<Q",f.read(8))[0] for _ in range(rc)]
                if abspos:
                    mx=max(abspos)
                    if len(state)<=mx:state.extend([0]*(mx+1-len(state)))
                    for p,v in zip(abspos,vals):state[p]=v
                mflags=list(f.read(mc))
                addrs=[struct.unpack("<Q",f.read(8))[0] for _ in range(mc)]
                olds=[struct.unpack("<Q",f.read(8))[0] for _ in range(mc)]
                news=[]
                for fl in mflags:
                    if not(fl&1):news.append(struct.unpack("<Q",f.read(8))[0])
                ni=iter(news);mem=[]
                for fl,a,o in zip(mflags,addrs,olds):
                    mem.append(TraceMemAccess(a,o,None if fl&1 else next(ni),fl))
                regs={k:state[p]&MASK64 for k,p in TRACE64_REG_INDEX.items()}
                yield _Trace64Rec(idx,tid,opcode,regs,regs["rflags"],mem);idx+=1

class _Trace64Disasm:
    def __init__(self):
        self.cache={};self.ctx=None;self.Instruction=None;self.error=""
        try:
            from triton import TritonContext,ARCH,Instruction
            self.ctx=TritonContext();self.ctx.setArchitecture(ARCH.X86_64);self.Instruction=Instruction
        except Exception as e:self.error=f"{type(e).__name__}: {e}"
    @property
    def available(self):return self.ctx is not None
    def decode(self,rec:_Trace64Rec):
        key=(rec.rip,rec.opcode)
        if key in self.cache:return self.cache[key]
        if not self.available:raise PatchError("--trace64 requires Triton for opcode disassembly: "+self.error)
        inst=self.Instruction();inst.setAddress(rec.rip);inst.setOpcode(rec.opcode)
        if hasattr(self.ctx,"disassembly"):self.ctx.disassembly(inst)
        else:
            for r in TRACE64_GPRS:self.ctx.setConcreteRegisterValue(getattr(self.ctx.registers,r),rec.regs[r])
            self.ctx.setConcreteRegisterValue(self.ctx.registers.rip,rec.rip)
            try:self.ctx.setConcreteRegisterValue(self.ctx.registers.eflags,rec.rflags&0xffffffff)
            except Exception:pass
            self.ctx.processing(inst)
        x=str(inst).strip();x=re.sub(r"^0x[0-9A-Fa-f]+:\s*","",x);x=re.sub(r"^[0-9A-Fa-f]+:\s*","",x);x=re.sub(r"\s+"," ",x).strip()
        # Triton/Capstone syntax is not byte-for-byte the same dialect emitted
        # by the old x64dbg textual logger.  The legacy matcher corpus was built
        # against x64dbg, so canonicalize semantically-equivalent mnemonic aliases
        # once at the ingestion boundary instead of teaching every matcher both.
        # Most importantly, imm64 moves are commonly printed as MOVABS by Triton;
        # MOV_IMM_RE intentionally recognizes `mov r64,imm`, so without this all
        # DEAD_OVERWRITE/DEAD_DEF candidates disappear in trace64 mode.
        x=re.sub(r"^movabs\b","mov",x,flags=re.I)
        x=re.sub(r"^sal\b","shl",x,flags=re.I)
        self.cache[key]=x;return x

def _classify_trace_mem(ins:str, accesses:list[TraceMemAccess]):
    """Classify x64dbg oldData/newData using instruction semantics.

    x64dbg bit0 means "unchanged", not "read".  A same-value store therefore
    needs the disassembly to be identified as a MemoryDef.  This is the same
    split used by MemorySSA: MemoryUse vs MemoryDef.
    """
    if not accesses:return accesses
    mn,ops=_split_operands(ins)
    memops=[(i,o) for i,o in enumerate(ops) if _bracket_expr(o) is not None]
    # Width: most instructions in this target have a single explicit memory
    # operand. Use its declared ptr width; implicit stack ops remain 8 bytes.
    declared=max([_mem_width_bits(o,64)//8 for _,o in memops] or [8])
    for a in accesses:a.size=max(1,min(8,declared))
    if len(accesses)==1 and memops:
        pos,op=memops[0]
        if mn in {"cmp","test","bt","prefetchnta","prefetcht0","prefetcht1","prefetcht2"}:kind="read"
        elif mn in {"mov","movzx","movsx","movsxd"}:kind="write" if pos==0 else "read"
        elif mn=="lea":kind="unknown"
        elif pos==0 and mn in {"add","sub","adc","sbb","and","or","xor","inc","dec","neg","not","shl","shr","sar","rol","ror","rcl","rcr","xchg","cmpxchg","bts","btr","btc"}:kind="readwrite"
        else:kind="read"
        accesses[0].kind=kind
    else:
        # Changed entries are definitely writes. Unchanged ambiguous entries
        # remain unknown unless an implicit stack instruction gives us a clue.
        for a in accesses:
            if a.changed:a.kind="write"
        if mn=="push":
            for a in accesses:
                if a.address==((0 if not accesses else a.address)):pass
        elif mn in {"ret"}:
            for a in accesses:
                if not a.changed:a.kind="read"
    return accesses

def _iter_trace64_steps(path:Path):
    dis=_Trace64Disasm()
    if not dis.available:raise PatchError("trace64 mode needs Triton: "+dis.error)
    rd=_Trace64Reader(path);threads=Counter();mem=changed=0;count=0
    for rec in rd:
        ins=dis.decode(rec);_classify_trace_mem(ins,rec.mem)
        threads[rec.tid]+=1;mem+=rec.mem_count;changed+=rec.mem_changed;count+=1
        yield Step(rec.idx,rec.rip,ins,{r:rec.regs[r] for r in GPRS},{},rec.rflags,rec.tid,rec.opcode,rec.mem)
    _TRACE64_STATS.clear();_TRACE64_STATS.update({"steps":count,"threads":dict(threads),"memory_accesses":mem,"changed_memory_accesses":changed,"header":rd.header,"unique_disassemblies":len(dis.cache)})

def _iter_step_records(path:Path):
    if path.suffix.lower()==".trace64":
        yield from _iter_trace64_steps(path)
        return
    with path.open("r",errors="replace",encoding="utf-8") as f:
        for idx,line in enumerate(f):
            st=parse_step(idx,line)
            if st is not None:yield st

def _trace64_control_events(path:Path):
    """Yield JumpEvent with exact dynamic target for CALL/RET/indirect transfers."""
    dis=_Trace64Disasm()
    if not dis.available:raise PatchError("trace64 mode needs Triton: "+dis.error)
    pending={};out=[]
    def finish(rec,nxt):
        ins=dis.decode(rec);mn=mnemonic(ins)
        if not (mn in {"call","ret","jmp"} or (mn.startswith("j") and mn!="jmp")):return
        pm,static=parse_direct_ctrl(ins);target=static
        # Direct parser returns None for register/RET operands. Dynamic next RIP is authoritative there.
        if mn=="ret" or target is None:target=None if nxt is None else nxt.rip
        out.append(JumpEvent(rec.idx,rec.rip,mn,target,f"TRACE64 idx={rec.idx} tid={rec.tid} rip={fmt_addr(rec.rip)} ins=[{ins}] next={fmt_addr(None if nxt is None else nxt.rip)}"))
    for cur in _Trace64Reader(path):
        prev=pending.get(cur.tid)
        if prev is not None:finish(prev,cur)
        pending[cur.tid]=cur
    for prev in pending.values():finish(prev,None)
    out.sort(key=lambda e:e.idx);mark_call_ret_chains(out)
    obs=defaultdict(list)
    for e in out:
        if e.kind=="CALL_RET_TRAMPOLINE" and e.target is not None and e.chain_target is not None:obs[e.src].append((e.target,e.chain_target))
    chains={}
    for src,vals in obs.items():
        u=sorted(set(vals))
        if len(u)==1:chains[src]=(u[0][0],u[0][1],len(vals))
    return JumpKnowledge(out,chains)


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


@dataclass(frozen=True)
class ConstFact:
    """A constant fact with explicit observed-path provenance."""
    rip:int
    parent:str
    value:int
    width:int
    hits:int
    proof:str="all_hit_observed_value"
    provenance:str="steps_full.log"


@dataclass
class ConstFactIndex:
    """Shared constant facts for consumers, without authorizing new patches."""
    facts:dict[tuple[int,str],ConstFact]=field(default_factory=dict)

    @classmethod
    def from_semantic_values(cls, values, rip_hits):
        facts={}
        for (rip,parent),counter in values.items():
            total=sum(counter.values())
            if not counter or rip_hits.get(rip,0)<=0 or total!=rip_hits[rip] or len(counter)!=1:
                continue
            value=next(iter(counter))
            facts[(rip,parent)]=ConstFact(rip,parent,value,64,total)
        return cls(facts)

    def get(self,rip:int,parent:str):
        return self.facts.get((rip,parent))

    def all_hit(self,rip:int,parent:str,value:int|None=None):
        fact=self.get(rip,parent)
        return fact is not None and (value is None or fact.value==value)

    def summary(self):
        return {"facts":len(self.facts),"proof":"all_hit_observed_value",
                "authorization":"report_only"}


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
    # All-hit observations for 3-operand 32-bit IMUL materializers. Each RIP
    # maps tuples (seed_parent, seed32, imm32, expected32, observed32, next_rip)
    # to dynamic hit counts. This is intentionally collected in the single
    # steps pass so v16 can verify modular-constant materialization without
    # rescanning the trace.
    modular_imul_obs:dict[int,Counter]
    # All-hit observations for two-operand 64-bit IMUL.  These serve two v18
    # analyses: MOV-imm64 + IMUL seed modular materializers, and branchless
    # address gates whose multiplier is a sparse-predicate product.  Tuples are
    # (dst_parent, src_parent, dst_pre, src_pre, expected64, observed64, next_rip).
    imul2_64_obs:dict[int,Counter]
    # Abstract boolean-domain proof collected along the observed trace path.
    # Counter[(rip,parent)] counts hits where the low 8-bit alias was proven
    # canonical 0/1 BEFORE executing RIP by instruction semantics, not by
    # looking at the concrete register value.
    bool_low8_hits:Counter
    # Dynamic MemorySSA/shadow-memory facts from .trace64. Keys are RIPs; each
    # counter item is (rsp_off,size,value,writer_rip,writer_idx).  These facts
    # are evidence/profile data, not by themselves authorization for a patch.
    mem_reads_rsp:dict[int,Counter]=field(default_factory=dict)
    mem_writes_rsp:dict[int,Counter]=field(default_factory=dict)
    memssa_stats:dict[str,int]=field(default_factory=dict)
    const_facts:ConstFactIndex|None=None

    def __post_init__(self):
        if self.const_facts is None:
            self.const_facts=ConstFactIndex.from_semantic_values(self.semantic_values,self.rip_hits)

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
    modular_imul_obs=defaultdict(Counter)
    imul2_64_obs=defaultdict(Counter)
    bool_low8_hits=Counter(); bool_regs=set(); bool_slots=set()
    mem_reads_rsp=defaultdict(Counter);mem_writes_rsp=defaultdict(Counter);memssa_stats=Counter()
    # Byte-granular dynamic reaching-def map, the standard shadow-memory model.
    # Key=(tid,absolute_byte_address), value=(idx,rip).
    shadow_last_def={}
    total=0; prev=None; cand=None; last_tid=None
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

    for st in _iter_step_records(path):
        idx=st.idx
        if last_tid is not None and st.tid is not None and st.tid != last_tid:
            # Never connect register/boolean/transition state across threads.
            prev=None; cand=None; recent_steps.clear(); recent_bool_before.clear(); bool_regs.clear(); bool_slots.clear()
        if st.tid is not None:last_tid=st.tid
        total+=1; rip_hits[st.rip]+=1; ins_by_rip[st.rip][st.ins]+=1
        # Dynamic MemorySSA / shadow memory. x64dbg supplies the absolute EA and
        # old/new data; we normalize the concrete occurrence to RSP-relative
        # space and record the reaching MemoryDef for reads.
        if st.mem and st.tid is not None and "rsp" in st.regs:
            _rsp=st.regs["rsp"]
            for _ma in st.mem:
                _off=(_ma.address-_rsp)&MASK64
                if _off&(1<<63):_off-=1<<64
                _sz=max(1,min(8,_ma.size or 8));_mask=(1<<(_sz*8))-1 if _sz<8 else MASK64
                if _ma.kind in {"read","readwrite"}:
                    memssa_stats["memory_uses"]+=1
                    _defs={shadow_last_def.get((st.tid,_ma.address+j)) for j in range(_sz)};_defs.discard(None)
                    _writer=next(iter(_defs)) if len(_defs)==1 else None
                    if _writer is None:memssa_stats["uses_live_on_entry_or_mixed"]+=1
                    else:memssa_stats["uses_single_reaching_def"]+=1
                    _wrip=None if _writer is None else _writer[1];_widx=None if _writer is None else _writer[0]
                    mem_reads_rsp[st.rip][(_off,_sz,_ma.old&_mask,_wrip,_widx)]+=1
                if _ma.kind in {"write","readwrite"}:
                    memssa_stats["memory_defs"]+=1
                    _new=(_ma.old if _ma.new is None else _ma.new)&_mask
                    if _ma.new is None:memssa_stats["same_value_defs"]+=1
                    mem_writes_rsp[st.rip][(_off,_sz,_ma.old&_mask,_new)]+=1
                    for j in range(_sz):shadow_last_def[(st.tid,_ma.address+j)]=(st.idx,st.rip)
                elif _ma.kind=="unknown":
                    memssa_stats["unknown_access_kind"]+=1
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
        _rotate_anchor=(_smn in {"shl","shr"} and len(_sops)==2 and
                        _GPR_ALIASES.get(_sops[0],(None,None))[1]==64 and
                        (_sops[1]=="cl" or _parse_disasm_int_token(_sops[1]) is not None))
        _imul3_anchor=(_smn=="imul" and len(_sops)==3 and
                       _GPR_ALIASES.get(_sops[0],(None,None))[1] in (32,64) and
                       _GPR_ALIASES.get(_sops[1],(None,None))[1] in (32,64) and
                       _parse_disasm_int_token(_sops[2]) is not None)
        if (MOV_IMM_RE.match(st.ins) or _mba_anchor or _rotate_anchor or _imul3_anchor) and len(samples_by_rip[st.rip])<max_samples_per_rip:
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
            # v16: verify IMUL dst32,seed32,imm32 against the actual next
            # architectural state. We collect every observed hit, not just
            # the capped Triton sample set.
            _pmn,_pops=_split_operands(prev.ins)
            if _pmn=="imul" and len(_pops)==3:
                _da=_GPR_ALIASES.get(_pops[0]); _sa=_GPR_ALIASES.get(_pops[1])
                _imm=_parse_disasm_int_token(_pops[2])
                if (_da is not None and _da[1]==32 and _sa is not None and _sa[1]==32
                        and _imm is not None and _sa[0] in prev.regs and _da[0] in st.regs):
                    _seed=prev.regs[_sa[0]] & 0xFFFFFFFF
                    _imm32=_imm & 0xFFFFFFFF
                    _expect=(_seed*_imm32) & 0xFFFFFFFF
                    _observed=st.regs[_da[0]] & 0xFFFFFFFF
                    modular_imul_obs[prev.rip][(_sa[0],_seed,_imm32,_expect,_observed,st.rip)]+=1
            # v18: all-hit observation for two-operand 64-bit IMUL.  We do
            # not call it a materializer yet: the semantic detector later
            # requires a direct MOV dst,imm64 producer.  Keeping the raw
            # multiply observation also lets the address-gate pass prove
            # that a sparse gate was zero on every observed hit.
            if _pmn=="imul" and len(_pops)==2:
                _da2=_GPR_ALIASES.get(_pops[0]); _sa2=_GPR_ALIASES.get(_pops[1])
                if (_da2 is not None and _da2[1]==64 and _sa2 is not None and _sa2[1]==64
                        and _da2[0] in prev.regs and _sa2[0] in prev.regs and _da2[0] in st.regs):
                    _a=prev.regs[_da2[0]] & MASK64; _b=prev.regs[_sa2[0]] & MASK64
                    _expect64=(_a*_b)&MASK64; _observed64=st.regs[_da2[0]]&MASK64
                    imul2_64_obs[prev.rip][(_da2[0],_sa2[0],_a,_b,_expect64,_observed64,st.rip)]+=1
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
                          blocks,ambiguous,dict(samples_by_rip),dict(semantic_values),dict(modular_imul_obs),dict(imul2_64_obs),bool_low8_hits,
                          dict(mem_reads_rsp),dict(mem_writes_rsp),dict(memssa_stats))

FLAG_FULL_KILL = {"test","cmp","and","or","xor","add","sub","neg"}
FLAG_READ_BEFORE_KILL_PREFIXES = ("cmov","set")
FLAG_READ_EXACT = {"adc","sbb","rcl","rcr","pushf","pushfd","pushfq","lahf",
                   "loope","loopz","loopne","loopnz","jrcxz","jecxz","jcxz"}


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


@lru_cache(maxsize=262144)
def _split_operands_cached(ins:str):
    """Cached parser for the simple Intel syntax in steps_full.

    The dynamic trace revisits the same RIP/instruction text many times (notably
    the large repeat loop). Returning an immutable tuple lets every analysis pass
    reuse the parse without re-running the regex/string normalization per hit.
    """
    m=re.match(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*(.*)$",ins or "")
    if not m:return "",()
    mn=m.group(1).lower(); tail=m.group(2).strip()
    if not tail:return mn,()
    return mn,tuple(x.strip().lower() for x in tail.split(","))


def _split_operands(ins:str):
    mn,ops=_split_operands_cached(ins or "")
    # Preserve the historical list API so no matcher behavior changes in v13.
    return mn,list(ops)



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



_REG64_CODE = {
    "rax":0,"rcx":1,"rdx":2,"rbx":3,"rsp":4,"rbp":5,"rsi":6,"rdi":7,
    **{f"r{n}":n for n in range(8,16)},
}


def _parse_disasm_int_token(tok:str):
    """Parse x64dbg-style bare immediates as hexadecimal.

    The trace/disassembly used by this project prints values such as `31`, `3A`
    and `FFFFFFB2` without a 0x prefix. Python int(..., 0) would interpret the
    digit-only form `31` as decimal, while x64dbg means 0x31. Keep this parser
    local to instruction immediates so older report logic is not silently changed.
    """
    t=(tok or "").strip().lower()
    if not t:return None
    sign=1
    if t[0] in "+-":
        if t[0]=="-":sign=-1
        t=t[1:]
    if not t:return None
    try:
        if t.startswith("0x"):
            return sign*int(t,16)
        if re.fullmatch(r"[0-9a-f]+",t,re.I):
            return sign*int(t,16)
    except ValueError:
        return None
    return None


def _encode_logic_reg64_reg64(op:str,dst:str,src:str):
    """Encode AND/OR/XOR dst64,src64 (r/m64, r64 form)."""
    opc={"and":0x21,"or":0x09,"xor":0x31}.get(op)
    if opc is None or dst not in _REG64_CODE or src not in _REG64_CODE:
        raise PatchError(f"unsupported 64-bit {op.upper()} operands {dst},{src}")
    d=_REG64_CODE[dst]; r=_REG64_CODE[src]
    rex=0x48 | (0x04 if r>=8 else 0) | (0x01 if d>=8 else 0)
    modrm=0xC0 | ((r&7)<<3) | (d&7)
    return bytes([rex,opc,modrm])


def _encode_not_reg64(reg:str):
    if reg not in _REG64_CODE:
        raise PatchError(f"unsupported 64-bit NOT operand {reg}")
    d=_REG64_CODE[reg]
    rex=0x48 | (0x01 if d>=8 else 0)
    modrm=0xD0 | (d&7)  # F7 /2
    return bytes([rex,0xF7,modrm])


def _encode_mov_reg64_reg64(dst:str,src:str):
    if dst not in _REG64_CODE or src not in _REG64_CODE:
        raise PatchError(f"unsupported 64-bit MOV operands {dst},{src}")
    d=_REG64_CODE[dst]; r=_REG64_CODE[src]
    rex=0x48 | (0x04 if r>=8 else 0) | (0x01 if d>=8 else 0)
    modrm=0xC0 | ((r&7)<<3) | (d&7)
    return bytes([rex,0x89,modrm])

def _encode_mov_reg64_imm64(dst_parent:str,imm:int):
    if dst_parent not in _REG64_CODE:
        raise PatchError(f"unsupported 64-bit MOV immediate destination {dst_parent}")
    d=_REG64_CODE[dst_parent]
    rex=0x48 | (0x01 if d>=8 else 0)  # REX.W + B
    return bytes([rex,0xB8+(d&7)]) + struct.pack("<Q",imm&MASK64)


def _encode_imul_reg64_self_imm8(dst_parent:str,imm:int):
    """Encode IMUL r64,r64,imm8 (REX.W + 6B /r ib)."""
    if dst_parent not in _REG64_CODE:
        raise PatchError(f"unsupported 64-bit IMUL destination {dst_parent}")
    d=_REG64_CODE[dst_parent]
    rex=0x48 | (0x04 if d>=8 else 0) | (0x01 if d>=8 else 0)
    modrm=0xC0 | ((d&7)<<3) | (d&7)
    return bytes([rex,0x6B,modrm,imm&0xFF])


def _encode_mov_reg32_reg32(dst_parent:str,src_parent:str):
    if dst_parent not in _REG64_CODE or src_parent not in _REG64_CODE:
        raise PatchError(f"unsupported 32-bit MOV operands {dst_parent},{src_parent}")
    d=_REG64_CODE[dst_parent]; r=_REG64_CODE[src_parent]
    rex=0x40 | (0x04 if r>=8 else 0) | (0x01 if d>=8 else 0)
    modrm=0xC0 | ((r&7)<<3) | (d&7)
    return (bytes([rex]) if rex!=0x40 else b"") + bytes([0x89,modrm])


def _encode_mov_reg32_imm32(dst_parent:str,imm:int):
    if dst_parent not in _REG64_CODE:
        raise PatchError(f"unsupported 32-bit MOV immediate destination {dst_parent}")
    d=_REG64_CODE[dst_parent]
    rex=0x41 if d>=8 else None
    code=(bytes([rex]) if rex is not None else b"")+bytes([0xB8+(d&7)])+struct.pack("<I",imm&0xFFFFFFFF)
    return code


def _encode_add_reg32_imm(dst_parent:str,imm:int):
    if dst_parent not in _REG64_CODE:
        raise PatchError(f"unsupported 32-bit ADD immediate destination {dst_parent}")
    d=_REG64_CODE[dst_parent]; imm32=imm&0xFFFFFFFF
    # Prefer compact sign-extended imm8 whenever it represents the same addend.
    signed=imm32 if imm32<0x80000000 else imm32-(1<<32)
    rex=0x41 if d>=8 else None
    if -128<=signed<=127:
        modrm=0xC0 | (0<<3) | (d&7)
        return (bytes([rex]) if rex is not None else b"")+bytes([0x83,modrm,signed&0xFF])
    modrm=0xC0 | (0<<3) | (d&7)
    return (bytes([rex]) if rex is not None else b"")+bytes([0x81,modrm])+struct.pack("<I",imm32)


def _encode_neg_reg32(dst_parent:str):
    if dst_parent not in _REG64_CODE:
        raise PatchError(f"unsupported 32-bit NEG destination {dst_parent}")
    d=_REG64_CODE[dst_parent]
    rex=0x41 if d>=8 else None
    modrm=0xD8 | (d&7)  # F7 /3
    return (bytes([rex]) if rex is not None else b"")+bytes([0xF7,modrm])


def _encode_rotate_reg64(kind:str,reg:str,count_op:str):
    """Encode ROL/ROR r64,imm8 or r64,CL with the normal compact form."""
    if kind not in {"rol","ror"} or reg not in _REG64_CODE:
        raise PatchError(f"unsupported rotate {kind} {reg},{count_op}")
    d=_REG64_CODE[reg]
    rex=0x48 | (0x01 if d>=8 else 0)
    ext=0 if kind=="rol" else 1
    modrm=0xC0 | (ext<<3) | (d&7)
    if count_op.lower()=="cl":
        return bytes([rex,0xD3,modrm])
    imm=_parse_disasm_int_token(count_op)
    if imm is None:
        raise PatchError(f"unsupported rotate count {count_op}")
    return bytes([rex,0xC1,modrm,imm&0xFF])


# A low-6-bit affine expression: sum(coeff[parent]*parent) + const (mod 64).
def _aff_norm(coeffs:dict[str,int] | None,const:int=0):
    if coeffs is None:return None
    c={k:(v&63) for k,v in coeffs.items() if (v&63)!=0}
    return c,const&63


def _aff_basis(parent:str):return ({parent:1},0)
def _runtime_basis(sk:StepsKnowledge,rip:int,parent:str):
    # Version the symbolic source by its nearest observed writer. This prevents
    # a false complement proof if (for example) R11 is modified between the two
    # count calculations: r11@writerA and r11@writerB will not cancel.
    wr=_last_parent_writer_before(sk,rip,parent,max_back=24)
    tag=f"{parent}@{wr:016x}" if wr is not None else f"{parent}@entry"
    return _aff_basis(tag)
def _aff_const(v:int):return ({},v&63)


def _aff_add(a,b,scale_b:int=1):
    if a is None or b is None:return None
    ac,ak=a;bc,bk=b;out=dict(ac)
    for k,v in bc.items():out[k]=(out.get(k,0)+scale_b*v)&63
    return _aff_norm(out,ak+scale_b*bk)


def _aff_scale(a,k:int):
    if a is None:return None
    c,v=a;k&=63
    return _aff_norm({r:(x*k)&63 for r,x in c.items()},v*k)


def _aff_neg(a):return _aff_scale(a,-1)


def _aff_is_zero(a):
    if a is None:return False
    c,v=a
    return not c and (v&63)==0


def _aff_fmt(a):
    if a is None:return "?"
    c,v=a;parts=[]
    for r,k in sorted(c.items()):
        k&=63;base=r.split("@",1)[0]
        parts.append(base if k==1 else f"{k}*{base}")
    if v:parts.append(f"0x{v:X}")
    return " + ".join(parts) if parts else "0"


def _sequential_predecessor(sk:StepsKnowledge,rip:int):
    c=sk.pred_by_rip.get(rip)
    if not c or len(c)!=1:return None
    (prip,pins),n=next(iter(c.items()))
    if n!=sk.rip_hits[rip]:return None
    d=rip-prip
    if not (1<=d<=15) or is_control_ins(pins):return None
    return prip


def _last_parent_writer_before(sk:StepsKnowledge,rip:int,parent:str,max_back:int=24):
    cur=rip
    for _ in range(max_back):
        pr=_sequential_predecessor(sk,cur)
        if pr is None:return None
        ins=sk.one_ins(pr) or ""
        if _ins_may_write_parent(ins,parent):return pr
        cur=pr
    return None


def _parse_lea_affine_expr(sk:StepsKnowledge,writer_rip:int,expr:str,depth:int,seen:set[tuple[int,str]]):
    """Resolve a small LEA expression modulo 64.

    Supported terms intentionally match the arithmetic seen in shift-count
    construction: reg, reg*{1,2,4,8}, and immediate constants joined by +/-.
    """
    e=(expr or "").replace(" ","").lower()
    if not e:return None
    toks=re.findall(r"[+-]?[^+-]+",e)
    out=_aff_const(0)
    for raw in toks:
        sign=-1 if raw.startswith("-") else 1
        term=raw[1:] if raw[:1] in "+-" else raw
        m=re.fullmatch(r"([a-z][a-z0-9]*)(?:\*([1248]))?",term)
        if m:
            a=_GPR_ALIASES.get(m.group(1))
            if a is None or a[1] not in (32,64):return None
            # Resolve only a very-near temporary producer. Older writers are
            # intentionally treated as a symbolic basis: for a complement proof
            # we need the same runtime source, not its entire historical origin.
            near=_last_parent_writer_before(sk,writer_rip,a[0],max_back=4)
            if near is not None:
                steps_away=0;cur=writer_rip
                while cur!=near and steps_away<5:
                    cur=_sequential_predecessor(sk,cur);steps_away+=1
                    if cur is None:break
                sub=(_resolve_low6_parent_before(sk,writer_rip,a[0],depth-1,seen)
                     if cur==near and steps_away<=2 else _runtime_basis(sk,writer_rip,a[0]))
            else:
                sub=_runtime_basis(sk,writer_rip,a[0])
            if sub is None:return None
            scale=int(m.group(2) or "1")*sign
            out=_aff_add(out,_aff_scale(sub,scale))
            continue
        imm=_parse_disasm_int_token(term)
        if imm is None:return None
        out=_aff_add(out,_aff_const(sign*imm))
    return out


def _resolve_low6_parent_before(sk:StepsKnowledge,rip:int,parent:str,depth:int=16,seen:set[tuple[int,str]] | None=None):
    """Symbolically recover a GPR's low 6 bits before RIP as an affine form.

    Unknown/unhandled writers return a symbolic basis if no local writer exists;
    this is safe for complement proofs because two counts only cancel when the
    same unresolved bases have opposite coefficients modulo 64.
    """
    if depth<=0:return None
    if seen is None:seen=set()
    key=(rip,parent)
    if key in seen:return None
    seen=set(seen);seen.add(key)
    wr=_last_parent_writer_before(sk,rip,parent,max_back=24)
    if wr is None:return _runtime_basis(sk,rip,parent)
    mn,ops=_split_operands(sk.one_ins(wr) or "")
    if not ops:return None
    da=_GPR_ALIASES.get(ops[0])
    if da is None or da[0]!=parent:return None

    # Full-width/32-bit move from another GPR or an immediate.
    if mn=="mov" and len(ops)==2 and da[1] in (32,64):
        sa=_GPR_ALIASES.get(ops[1])
        if sa is not None and sa[1] in (32,64):
            return _resolve_low6_parent_before(sk,wr,sa[0],depth-1,seen)
        imm=_parse_disasm_int_token(ops[1])
        if imm is not None:return _aff_const(imm)
        return None

    if mn=="imul" and len(ops)==3 and da[1] in (32,64):
        sa=_GPR_ALIASES.get(ops[1]);imm=_parse_disasm_int_token(ops[2])
        if sa is None or sa[1] not in (32,64) or imm is None:return None
        # Treat the multiplicand as a symbolic runtime basis. Chasing its
        # entire provenance is unnecessary and would reject valid complements
        # when that source was computed by unrelated MBA immediately beforehand.
        return _aff_scale(_runtime_basis(sk,wr,sa[0]),imm)

    if mn=="lea" and len(ops)==2 and da[1] in (32,64):
        return _parse_lea_affine_expr(sk,wr,_bracket_expr(ops[1]),depth,seen)

    if mn=="neg" and len(ops)==1 and da[1] in (8,32,64):
        # NEG CL changes low8 only, but the shift instruction observes low6;
        # low6(neg low8(x)) == -low6(x) mod 64.
        return _aff_neg(_resolve_low6_parent_before(sk,wr,parent,depth-1,seen))

    if mn in {"xor","sub"} and len(ops)==2 and ops[0]==ops[1] and da[1] in (32,64):
        return _aff_const(0)

    if mn in {"inc","dec"} and len(ops)==1 and da[1] in (32,64):
        base=_resolve_low6_parent_before(sk,wr,parent,depth-1,seen)
        return _aff_add(base,_aff_const(1 if mn=="inc" else -1))

    if mn in {"add","sub"} and len(ops)==2 and da[1] in (32,64):
        base=_resolve_low6_parent_before(sk,wr,parent,depth-1,seen)
        imm=_parse_disasm_int_token(ops[1])
        if imm is not None:
            return _aff_add(base,_aff_const(imm if mn=="add" else -imm))
        sa=_GPR_ALIASES.get(ops[1])
        if sa is not None and sa[1] in (32,64):
            rhs=_resolve_low6_parent_before(sk,wr,sa[0],depth-1,seen)
            return _aff_add(base,rhs,1 if mn=="add" else -1)
        return None

    return None


def _resolve_shift_count_expr(sk:StepsKnowledge,rip:int,count_op:str):
    imm=_parse_disasm_int_token(count_op)
    if imm is not None:return _aff_const(imm)
    if count_op.lower()=="cl":
        return _resolve_low6_parent_before(sk,rip,"rcx")
    return None


def _full_reg_operand(op:str):
    a=_GPR_ALIASES.get(op)
    return None if a is None or a[1]!=64 else a[0]


@dataclass
class DemorganRotateDetection:
    copy_rip:int
    first_shift_rip:int
    first_not_rip:int
    second_shift_rip:int
    and_rip:int
    end:int
    dst_parent:str
    tmp_parent:str
    rotate_kind:str
    count_operand:str
    first_count_expr:str
    second_count_expr:str
    complemented_expr:str
    final_not:bool
    bridge_instructions:int


def discover_demorgan_rotate64(sk:StepsKnowledge):
    """Find exact 64-bit rotate/not-rotate networks hidden by De Morgan.

    Recognized core (bridge instructions may exist only between NOT tmp and the
    second shift, and may not write tmp/dst):

        mov tmp,x
        shl/shr tmp,C1
        not tmp
        ... count setup / side effects ...
        shr/shl x,C2
        not x
        and x,tmp
        [not x]

    If C1+C2 == 0 mod 64 and the shifts are opposite directions, then the final
    value is ROT(x,C2) when the last NOT is present, otherwise ~ROT(x,C2).
    """
    out=[];covered=set()
    for second in sorted(sk.ins_by_rip):
        if second in covered:continue
        mn2,o2=_split_operands(sk.one_ins(second) or "")
        if mn2 not in {"shl","shr"} or len(o2)!=2:continue
        dst=_full_reg_operand(o2[0])
        if dst is None:continue
        c2=_resolve_shift_count_expr(sk,second,o2[1])
        if c2 is None:continue

        n_dst=_sequential_successor(sk,second)
        if n_dst is None or not _ins_is(sk,n_dst,"not",dst):continue
        and_rip=_sequential_successor(sk,n_dst)
        if and_rip is None:continue
        am,ao=_split_operands(sk.one_ins(and_rip) or "")
        if am!="and" or len(ao)!=2 or ao[0]!=dst:continue
        tmp=_full_reg_operand(ao[1])
        if tmp is None or tmp==dst:continue
        after_and=_sequential_successor(sk,and_rip)
        if after_and is None:continue
        final_not=False;last=and_rip
        if _ins_is(sk,after_and,"not",dst):
            final_not=True;last=after_and
        end=_sequential_successor(sk,last)
        if end is None:continue

        # Walk backward over side-effect-preserving count setup until NOT tmp.
        cur=second;first_not=None;bridge=0;bad=False
        for _ in range(16):
            pr=_sequential_predecessor(sk,cur)
            if pr is None:break
            pi=sk.one_ins(pr) or "";pm,po=_split_operands(pi)
            if pm=="not" and po==[tmp]:
                first_not=pr;break
            if _ins_may_write_parent(pi,tmp) or _ins_may_write_parent(pi,dst) or is_control_ins(pi):
                bad=True;break
            bridge+=1;cur=pr
        if bad or first_not is None:continue
        first_shift=_sequential_predecessor(sk,first_not)
        if first_shift is None:continue
        mn1,o1=_split_operands(sk.one_ins(first_shift) or "")
        if mn1 not in {"shl","shr"} or mn1==mn2 or len(o1)!=2 or o1[0]!=tmp:continue
        copy=_sequential_predecessor(sk,first_shift)
        if copy is None:continue
        cm,co=_split_operands(sk.one_ins(copy) or "")
        if cm!="mov" or co!=[tmp,dst]:continue

        c1=_resolve_shift_count_expr(sk,first_shift,o1[1])
        if c1 is None:continue
        complement=_aff_add(c1,c2)
        if not _aff_is_zero(complement):continue
        rotate_kind="ror" if mn2=="shr" else "rol"
        out.append(DemorganRotateDetection(
            copy,first_shift,first_not,second,and_rip,end,dst,tmp,rotate_kind,o2[1],
            _aff_fmt(c1),_aff_fmt(c2),_aff_fmt(complement),final_not,bridge))
        # Only the second-shift tail is rewritten; mark it covered to avoid a
        # duplicate candidate starting inside the same network.
        cur=second
        while cur is not None and cur!=end:
            covered.add(cur);cur=_sequential_successor(sk,cur)
    return out


def apply_macro_demorgan_rotate64(p:Patcher,sk:StepsKnowledge,verify_mode:str,verify_samples:int,verifier:TritonConcreteVerifier):
    det=discover_demorgan_rotate64(sk);applied=0;details=[];modes=Counter();vsum=_new_verify_summary();kinds=Counter()
    for d in det:
        size=d.end-d.second_shift_rip
        try:expected=read_pe_bytes(p.pe,p.work,d.second_shift_rip,size)
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"reason":str(e)});continue
        try:
            rotate=_encode_rotate_reg64(d.rotate_kind,d.dst_parent,d.count_operand)
            nd=_encode_not_reg64(d.dst_parent)
            andself=_encode_logic_reg64_reg64("and",d.dst_parent,d.dst_parent)
            # Preserve original AND flags exactly:
            #   with final NOT:  R=rot; ~R; AND(~R,~R); NOT -> R, flags from ~R
            #   without NOT:    R=rot; ~R; AND(~R,~R)       -> ~R, flags from ~R
            core=rotate+nd+andself+(nd if d.final_not else b"")
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"reason":str(e)});continue
        if len(core)>size:
            details.append({**asdict(d),"applied":False,"reason":f"replacement larger than original tail ({len(core)}>{size})"});continue
        replacement=core+b"\x90"*(size-len(core))
        kind="MACRO_DEMORGAN_ROTATE64" if d.final_not else "MACRO_DEMORGAN_NOT_ROTATE64"
        proof=(f"Exact 64-bit De Morgan rotation: opposite shifts have complementary low-6 counts "
               f"C1={d.first_count_expr}, C2={d.second_count_expr}, so C1+C2={d.complemented_expr} (mod 64). "
               f"The rewritten tail uses {d.rotate_kind.upper()} {d.dst_parent},{d.count_operand}; NOT; "
               f"AND {d.dst_parent},{d.dst_parent}" + ("; NOT" if d.final_not else "") +
               ". This preserves the destination value and the original final AND flags exactly; the earlier scratch/count setup is left untouched.")
        c=MacroCandidate(
            name=f"macro_demorgan_{d.rotate_kind}_{'plain' if d.final_not else 'not'}_{d.second_shift_rip:016X}",
            kind=kind,va=d.second_shift_rip,end_va=d.end,expected=expected,replacement=replacement,
            proof=proof,compare_regs=None,compare_flags=True)
        if p.overlaps(c.va,len(c.expected)):
            details.append({**asdict(d),"applied":False,"reason":"patch overlap"});continue
        vr=None
        if verify_mode in {"auto","triton"}:
            vr=verifier.verify(c,sk.samples_by_rip.get(c.va,[]),verify_samples)
            modes[vr.mode]+=1;_accum_verify(vsum,vr)
            if verify_mode=="triton" and not vr.ok:
                p.skip(c.name,c.kind,c.va,f"Triton verification failed: {vr.reason}")
                details.append({**asdict(d),"applied":False,"reason":vr.reason,"verify":asdict(vr)});continue
        confidence="architectural_algebraic_proof"
        reason=c.proof;observed="steps_full.log structural path + symbolic low6 count proof"
        if vr is not None and vr.ok:
            confidence+="_plus_triton"
            reason+=f" Triton full-state validation passed on {vr.samples} observed state(s)."
            observed=f"steps_full.log ({vr.samples} Triton samples + symbolic count proof)"
        elif vr is not None and verify_mode=="auto":
            reason+=f" Triton unavailable/failed ({vr.reason}); architectural proof retained."
        p.apply(name=c.name,kind=c.kind,confidence=confidence,va=c.va,expected=c.expected,
                replacement=c.replacement,reason=reason,trace_hits=sk.rip_hits[c.va],observed_from=observed)
        applied+=1;kinds[kind]+=1
        details.append({**asdict(d),"applied":True,"kind":kind,"verify":None if vr is None else asdict(vr)})
    return {"detections":len(det),"applied":applied,"applied_kinds":dict(kinds),
            "verify_modes":dict(modes),"verify_summary":vsum,"details":details}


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
        # Consume the shared fact layer when available. The facts are still
        # observed-path only, so this changes diagnostics, not patch policy.
        a_fact=sk.const_facts.get(and_a,"rax") if sk.const_facts else None
        t_fact=sk.const_facts.get(n1,"r10") if sk.const_facts else None
        j_ctr=sk.semantic_values.get((jmp_rip,"rax"),Counter())
        a_zero=bool(a_fact and a_fact.value==0)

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

        trace_t=[fmt_addr(t_fact.value)] if t_fact else [fmt_addr(v) for v in sorted(t_ctr)]
        trace_a=[fmt_addr(a_fact.value)] if a_fact else [fmt_addr(v) for v in sorted(a_ctr)]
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



# ---------------------------------------------------------------------------
# Semantic instruction helpers
# ---------------------------------------------------------------------------

def _ins_is_imm(sk:StepsKnowledge,rip:int,mn:str,dst:str,imm:int):
    """Like _ins_is, but compares the immediate numerically.

    x64dbg/trace producers may spell the same immediate as `4`, `04`, `0x04`,
    etc. Semantic matchers must not depend on that textual choice.
    """
    ins=sk.one_ins(rip)
    if ins is None:return False
    m,ops=_split_operands(ins)
    if m!=mn or len(ops)!=2 or ops[0]!=dst:return False
    v=_parse_disasm_int_token(ops[1])
    return v is not None and (v & MASK64)==(imm & MASK64)


# ---------------------------------------------------------------------------
# v14 semantic macros (report-only until full patch safety is proven)
# ---------------------------------------------------------------------------


def _reg_alias_width(op:str,width:int):
    a=_GPR_ALIASES.get(op)
    return None if a is None or a[1]!=width else a[0]


def _reg32_name(parent:str):
    return _REG32_BY_PARENT.get(parent)


def _signed64(v:int):
    v &= MASK64
    return v-(1<<64) if (v & (1<<63)) else v


def _signed_disasm_imm64(tok:str):
    v=_parse_disasm_int_token(tok)
    return None if v is None else _signed64(v)


def _submasks(mask:int):
    """All values representable by selecting a subset of mask bits."""
    bits=[1<<i for i in range(32) if mask & (1<<i)]
    out=[0]
    for b in bits:out += [x|b for x in out]
    return sorted(out)


@dataclass
class AffineMBAAdd32Detection:
    start:int
    tail_start:int
    end:int
    x_parent:str
    scale_parent:str
    dst_parent:str
    bridge_instructions:int
    add_const:int=0x12
    expression:str="dst = x + 0x12 (mod 2^32)"
    proof:str="architectural_algebraic"


def discover_affine_mba_add32(sk:StepsKnowledge):
    """Recognize the exact affine MBA seen before big_block_obf_9.

      mov S32,X32
      shl S32,4
      add S32,X32               ; S=17X
      ... bridge that does not write X/S ...
      not X32
      add X32,X32               ; 2*~X
      lea D32,[X+X*8]           ; 9*(2*~X)
      add D32,S32
      neg D32                    ; D=X+0x12 mod 2^32

    Report-only because X is mutated and may have live consumers/FLAGS outside
    the local pattern. The identity itself is exact for every 32-bit X.
    """
    out=[];covered=set()
    for start in sorted(sk.ins_by_rip):
        if start in covered:continue
        m0,o0=_split_operands(sk.one_ins(start) or "")
        if m0!="mov" or len(o0)!=2:continue
        sp=_reg_alias_width(o0[0],32);xp=_reg_alias_width(o0[1],32)
        if sp is None or xp is None or sp==xp:continue
        s32=o0[0];x32=o0[1]
        r1=_sequential_successor(sk,start)
        if r1 is None or not _ins_is_imm(sk,r1,"shl",s32,4):continue
        r2=_sequential_successor(sk,r1)
        if r2 is None or not _ins_is(sk,r2,"add",s32,x32):continue

        cur=_sequential_successor(sk,r2);bridge=0;notx=None
        for _ in range(8):
            if cur is None:break
            if _ins_is(sk,cur,"not",x32):notx=cur;break
            ins=sk.one_ins(cur) or ""
            if is_control_ins(ins) or _ins_may_write_parent(ins,xp) or _ins_may_write_parent(ins,sp):break
            bridge+=1;cur=_sequential_successor(sk,cur)
        if notx is None:continue
        a2=_sequential_successor(sk,notx)
        if a2 is None or not _ins_is(sk,a2,"add",x32,x32):continue
        lea=_sequential_successor(sk,a2)
        if lea is None:continue
        lm,lo=_split_operands(sk.one_ins(lea) or "")
        if lm!="lea" or len(lo)!=2:continue
        dp=_reg_alias_width(lo[0],32)
        if dp is None or dp in {xp,sp}:continue
        ex=_bracket_expr(lo[1])
        # x64 address generation uses the 64-bit parent name even when the
        # arithmetic destination is 32-bit (e.g. LEA R14D,[RAX+RAX*8]).
        xa=xp
        if ex not in {f"{xa}+{xa}*8",f"{xa}*8+{xa}"}:continue
        add=_sequential_successor(sk,lea)
        if add is None or not _ins_is(sk,add,"add",lo[0],s32):continue
        neg=_sequential_successor(sk,add)
        if neg is None or not _ins_is(sk,neg,"neg",lo[0]):continue
        end=_sequential_successor(sk,neg)
        if end is None:continue
        out.append(AffineMBAAdd32Detection(start,notx,end,xp,sp,dp,bridge))
        cur=start
        while cur is not None and cur!=end:
            covered.add(cur);cur=_sequential_successor(sk,cur)
    return out


@dataclass
class DeMorganXNOR64Detection:
    start:int
    end:int
    a_parent:str
    b_parent:str
    out_parent:str
    scratch_parents:list[str]
    expression:str="out = ~(A ^ B)"
    proof:str="architectural_boolean_identity"


def discover_demorgan_xnor64(sk:StepsKnowledge):
    """Recognize the exact arbitrary-64-bit XNOR network used in obf blocks.

      na=A; ~na; nb=B; ~nb;
      t=B; t&=na; ~t;
      out=nb; out&=A; ~out; out&=t
        => out = ~(A XOR B)

    Report-only because na/nb/t are often intentionally consumed later.
    """
    out=[];covered=set()
    for start in sorted(sk.ins_by_rip):
        if start in covered:continue
        m,o=_split_operands(sk.one_ins(start) or "")
        if m!="mov" or len(o)!=2:continue
        nap=_full_reg_operand(o[0]);ap=_full_reg_operand(o[1])
        if nap is None or ap is None or nap==ap:continue
        r=[start]
        ok=True
        for _ in range(10):
            n=_sequential_successor(sk,r[-1])
            if n is None:ok=False;break
            r.append(n)
        if not ok:continue
        if not _ins_is(sk,r[1],"not",nap):continue
        m2,o2=_split_operands(sk.one_ins(r[2]) or "")
        if m2!="mov" or len(o2)!=2:continue
        nbp=_full_reg_operand(o2[0]);bp=_full_reg_operand(o2[1])
        if nbp is None or bp is None or len({nap,ap,nbp,bp})<4:continue
        if not _ins_is(sk,r[3],"not",nbp):continue
        m4,o4=_split_operands(sk.one_ins(r[4]) or "")
        if m4!="mov" or len(o4)!=2 or o4[1]!=bp:continue
        tp=_full_reg_operand(o4[0])
        if tp is None or tp in {nap,ap,nbp,bp}:continue
        if not _ins_is(sk,r[5],"and",tp,nap):continue
        if not _ins_is(sk,r[6],"not",tp):continue
        m7,o7=_split_operands(sk.one_ins(r[7]) or "")
        if m7!="mov" or len(o7)!=2 or o7[1]!=nbp:continue
        op=_full_reg_operand(o7[0])
        if op is None or op in {nap,ap,nbp,bp,tp}:continue
        if not _ins_is(sk,r[8],"and",op,ap):continue
        if not _ins_is(sk,r[9],"not",op):continue
        if not _ins_is(sk,r[10],"and",op,tp):continue
        end=_sequential_successor(sk,r[10])
        if end is None:continue
        out.append(DeMorganXNOR64Detection(start,end,ap,bp,op,[nap,nbp,tp]))
        covered.update(r)
    return out


@dataclass
class Affine64Detection:
    start:int
    end:int
    dst_parent:str
    src_parent:str
    coefficient:int
    bias_operand:str
    final_not:bool
    expression:str


def discover_affine64_mixers(sk:StepsKnowledge):
    """Report MOV imm; IMUL dst,src; ADD dst,bias; [NOT dst] as AFFINE64."""
    out=[];covered=set()
    for start in sorted(sk.ins_by_rip):
        if start in covered:continue
        m0,o0=_split_operands(sk.one_ins(start) or "")
        if m0!="mov" or len(o0)!=2:continue
        dp=_full_reg_operand(o0[0]);coef=_parse_disasm_int_token(o0[1])
        if dp is None or coef is None:continue
        r1=_sequential_successor(sk,start)
        if r1 is None:continue
        m1,o1=_split_operands(sk.one_ins(r1) or "")
        if m1!="imul" or len(o1)!=2 or o1[0]!=dp:continue
        sp=_full_reg_operand(o1[1])
        if sp is None:continue
        r2=_sequential_successor(sk,r1)
        if r2 is None:continue
        m2,o2=_split_operands(sk.one_ins(r2) or "")
        if m2!="add" or len(o2)!=2 or o2[0]!=dp:continue
        bias=o2[1]
        r3=_sequential_successor(sk,r2);final_not=False;last=r2
        if r3 is not None and _ins_is(sk,r3,"not",dp):
            final_not=True;last=r3
        end=_sequential_successor(sk,last)
        if end is None:continue
        expr=f"{'~(' if final_not else ''}0x{coef & MASK64:X}*{sp} + {bias}{')' if final_not else ''}"
        out.append(Affine64Detection(start,end,dp,sp,coef&MASK64,bias,final_not,expr))
        cur=start
        while cur is not None and cur!=end:
            covered.add(cur);cur=_sequential_successor(sk,cur)
    return out


@dataclass
class FrameAddrDetection:
    start:int
    end:int
    dst_parent:str
    index_parent:str
    displacement:int
    form:str
    expression:str


def _parse_rsp_plus_reg(expr:str):
    e=(expr or "").replace(" ","").lower()
    m=re.fullmatch(r"rsp\+([a-z][a-z0-9]*)",e) or re.fullmatch(r"([a-z][a-z0-9]*)\+rsp",e)
    if not m:return None
    reg=m.group(1)
    a=_GPR_ALIASES.get(reg)
    return a[0] if a is not None and a[1]==64 else None


def discover_frame_addrs(sk:StepsKnowledge):
    """Report common stack-address construction as FRAME_ADDR(index,disp)."""
    out=[];seen=set()
    for start in sorted(sk.ins_by_rip):
        m0,o0=_split_operands(sk.one_ins(start) or "")
        r1=_sequential_successor(sk,start)
        if r1 is None:continue
        m1,o1=_split_operands(sk.one_ins(r1) or "")
        if m0=="lea" and len(o0)==2:
            dp=_full_reg_operand(o0[0]);idx=_parse_rsp_plus_reg(_bracket_expr(o0[1]) or "")
            if dp is not None and idx is not None and m1=="add" and len(o1)==2 and o1[0]==dp:
                disp=_parse_disasm_int_token(o1[1])
                if disp is not None:
                    end=_sequential_successor(sk,r1) or r1
                    k=(start,end,dp,idx,disp&MASK64)
                    if k not in seen:
                        out.append(FrameAddrDetection(start,end,dp,idx,disp&MASK64,"LEA_RSP_INDEX_ADD",f"{dp}=rsp+{idx}+0x{disp&MASK64:X}"));seen.add(k)
        # in-place form: ADD dst,RSP ; ADD dst,disp
        if m0=="add" and len(o0)==2 and o0[1]=="rsp":
            dp=_full_reg_operand(o0[0])
            if dp is not None and m1=="add" and len(o1)==2 and o1[0]==dp:
                disp=_parse_disasm_int_token(o1[1])
                if disp is not None:
                    end=_sequential_successor(sk,r1) or r1
                    k=(start,end,dp,dp,disp&MASK64)
                    if k not in seen:
                        out.append(FrameAddrDetection(start,end,dp,dp,disp&MASK64,"ADD_RSP_ADD",f"{dp}=rsp+old({dp})+0x{disp&MASK64:X}"));seen.add(k)
    return out


@dataclass
class SmallDwordDomainDetection:
    rip:int
    parent:str
    mask:int
    outputs:list[int]
    expression:str


def discover_small_dword_domains(sk:StepsKnowledge,max_outputs:int=16):
    """Report AND reg32,imm when the mask restricts the result to <= max_outputs."""
    out=[]
    for rip in sorted(sk.ins_by_rip):
        m,o=_split_operands(sk.one_ins(rip) or "")
        if m!="and" or len(o)!=2:continue
        p=_reg_alias_width(o[0],32);mask=_parse_disasm_int_token(o[1])
        if p is None or mask is None:continue
        mask &= 0xFFFFFFFF
        if mask.bit_count()>4:continue
        vals=_submasks(mask)
        if len(vals)<=max_outputs:
            out.append(SmallDwordDomainDetection(rip,p,mask,vals,f"{o[0]} &= 0x{mask:X}"))
    return out


def _structural_complement_before(sk:StepsKnowledge,rip:int,base:str,comp:str,max_back:int=48):
    """Prove COMP=~BASE from a nearby MOV COMP,BASE; NOT COMP with no rewrites."""
    cur=rip;comp_not=None
    for _ in range(max_back):
        pr=_sequential_predecessor(sk,cur)
        if pr is None:return False,None
        ins=sk.one_ins(pr) or "";mn,ops=_split_operands(ins)
        if comp_not is None:
            if mn=="not" and ops==[comp]:
                comp_not=pr;cur=pr;continue
            if _ins_may_write_parent(ins,comp):return False,None
        else:
            if mn=="mov" and ops==[comp,base]:return True,(pr,comp_not)
            if _ins_may_write_parent(ins,comp) or _ins_may_write_parent(ins,base):return False,None
        cur=pr
    return False,None


def _last_rsp_lea_disp_before(sk:StepsKnowledge,rip:int,parent:str,max_back:int=32):
    """Return disp if the nearest writer is LEA parent,[rsp+disp]."""
    cur=rip
    for _ in range(max_back):
        pr=_sequential_predecessor(sk,cur)
        if pr is None:return None,None
        ins=sk.one_ins(pr) or ""
        if _ins_may_write_parent(ins,parent):
            mn,ops=_split_operands(ins)
            if mn!="lea" or len(ops)!=2 or ops[0]!=parent:return None,pr
            e=_bracket_expr(ops[1]) or ""
            if e=="rsp":return 0,pr
            m=re.fullmatch(r"rsp\+(?:0x)?([0-9a-f]+)",e,re.I)
            return (int(m.group(1),16),pr) if m else (None,pr)
        cur=pr
    return None,None


@dataclass
class ObfFramePtrDetection:
    start:int
    second_imul:int
    end:int
    sum_parent:str
    base_parent:str
    complement_parent:str
    k:int
    base_frame_disp:int | None
    frame_offset:int | None
    relation_proof:str
    relation_samples:int
    relation_hits:int
    expression:str


def discover_obf_frame_ptr(sk:StepsKnowledge,verify_samples:int=16):
    """Find consecutive-negative IMUL pairs encoding B+K if U=~B.

    Canonical algebra:
      (-K)*~B + (-(K-1))*B = B + K

    The two IMULs may have a few setup instructions between them (for example a
    LEA that materializes B=RSP+0x5F8). This recognizer never patches code. It
    reports whether U=~B is structurally proven, true on all stored samples,
    false on a sample, or still unproven.
    """
    out=[];seen=set()
    for start in sorted(sk.ins_by_rip):
        m0,o0=_split_operands(sk.one_ins(start) or "")
        if m0!="imul" or len(o0)!=3:continue
        d0=_full_reg_operand(o0[0]);s0=_full_reg_operand(o0[1]);c0=_signed_disasm_imm64(o0[2])
        if None in {d0,s0,c0} or c0>=0:continue
        cur=_sequential_successor(sk,start);second=None;spec=None
        for _ in range(6):
            if cur is None:break
            m1,o1=_split_operands(sk.one_ins(cur) or "")
            if m1=="imul" and len(o1)==3:
                d1=_full_reg_operand(o1[0]);s1=_full_reg_operand(o1[1]);c1=_signed_disasm_imm64(o1[2])
                if None not in {d1,s1,c1} and c1<0 and d1!=d0:
                    second=cur;spec=(d1,s1,c1);break
            if is_control_ins(sk.one_ins(cur) or ""):break
            cur=_sequential_successor(sk,cur)
        if second is None:continue
        d1,s1,c1=spec
        a0=-c0;a1=-c1
        if abs(a0-a1)!=1:continue
        k=max(a0,a1)
        # Source multiplied by -K must be ~B; source multiplied by -(K-1) is B.
        if a0==k:
            comp,base=s0,s1
        else:
            comp,base=s1,s0
        add=_sequential_successor(sk,second)
        if add is None:continue
        am,ao=_split_operands(sk.one_ins(add) or "")
        if am!="add" or len(ao)!=2:continue
        # Accept sum in either destination, but require exactly the two products.
        if {ao[0],ao[1]}!={d0,d1}:continue
        sum_parent=_full_reg_operand(ao[0])
        if sum_parent is None:continue
        end=_sequential_successor(sk,add)
        if end is None:continue
        key=(start,second,add)
        if key in seen:continue
        seen.add(key)

        structural,_proof_rips=_structural_complement_before(sk,second,base,comp)
        samples=sk.samples_by_rip.get(second,[])[:max(1,verify_samples)]
        checked=0;sample_ok=True
        for st in samples:
            if base not in st.regs or comp not in st.regs:continue
            checked+=1
            if st.regs[comp] != ((~st.regs[base])&MASK64):
                sample_ok=False;break
        hits=sk.rip_hits.get(second,0)
        if structural:
            relation="structural_proof"
        elif checked and sample_ok and checked==hits:
            relation="all_observed_hits"
        elif checked and sample_ok:
            relation="sample_verified"
        elif checked and not sample_ok:
            relation="sample_rejected"
        else:
            relation="unproven"

        disp,_wr=_last_rsp_lea_disp_before(sk,second,base)
        frame_off=None if disp is None else (disp+k)&MASK64
        expr=(f"{sum_parent}={base}+0x{k:X}" if relation in {"structural_proof","all_observed_hits","sample_verified"}
              else f"candidate: if {comp}=~{base}, then {sum_parent}={base}+0x{k:X}")
        if frame_off is not None:
            expr += f" = rsp+0x{frame_off:X}"
        out.append(ObfFramePtrDetection(start,second,end,sum_parent,base,comp,k,disp,frame_off,relation,checked,hits,expr))
    return out


def discover_semantic_macros_v14(sk:StepsKnowledge,verify_samples:int=16):
    affine32=discover_affine_mba_add32(sk)
    xnor=discover_demorgan_xnor64(sk)
    affine64=discover_affine64_mixers(sk)
    frame=discover_frame_addrs(sk)
    dword=discover_small_dword_domains(sk)
    obfptr=discover_obf_frame_ptr(sk,verify_samples)
    return {
        "affine_mba_add32":{"detections":len(affine32),"details":[asdict(x) for x in affine32]},
        "demorgan_xnor64":{"detections":len(xnor),"details":[asdict(x) for x in xnor]},
        "affine64":{"detections":len(affine64),"details":[asdict(x) for x in affine64]},
        "frame_addr":{"detections":len(frame),"details":[asdict(x) for x in frame]},
        "small_dword_domain":{"detections":len(dword),"details":[asdict(x) for x in dword]},
        "obf_frame_ptr":{"detections":len(obfptr),"by_relation":dict(Counter(x.relation_proof for x in obfptr)),"details":[asdict(x) for x in obfptr]},
        "physical_patches":0,
        "policy":"report-only: promote to PE rewrite only after architectural live-out/FLAGS/side-effect proof; sample-only relations never patch automatically"
    }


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
                observed=f"trace input ({vr.samples} samples)"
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
        try:
            p.apply(name="validation_dispatch_materialize_direct_target",kind="INDIRECT_JMP_CANONICALIZE",confidence="algebraically_proven",va=_DISPATCH_SRC,
                    expected=_DISPATCH_EXPECTED,replacement=_DISPATCH_REPL,
                    reason="Two LEAs deterministically produce RAX=0x142D30ECC; rewrite preserves PUSH/RSP, RAX, FLAGS and destination while exposing a direct CFG edge.")
        except PatchError as exc:
            p.skip("validation_dispatch_materialize_direct_target", "INDIRECT_JMP_CANONICALIZE", _DISPATCH_SRC, f"target bytes unavailable: {exc}")
    if not p.overlaps(_BOOL_SRC,42):
        try:
            p.apply(name="bitwise_copy_network_142E8B499",kind="BOOLEAN_NETWORK_CANONICALIZE",confidence="algebraically_proven",va=_BOOL_SRC,
                    expected=_BOOL_EXPECTED,replacement=_BOOL_REPL,
                    reason="Boolean identities collapse the NOT/AND network for arbitrary R10/RBX while preserving all live GPR results and the exact final FLAGS-producing AND.")
        except PatchError as exc:
            p.skip("bitwise_copy_network_142E8B499", "BOOLEAN_NETWORK_CANONICALIZE", _BOOL_SRC, f"target bytes unavailable: {exc}")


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



# ---------------------------------------------------------------------------
# v16 verified predicate/bitwise semantic macros
# ---------------------------------------------------------------------------

def _verification(passed:bool,mode:str,cases:int,reason:str):
    return {"passed":bool(passed),"mode":mode,"cases":int(cases),"reason":reason}


def _verify_bit_test_bool_identity(sense_zero:bool):
    # Only the tested bit matters. Exhaust both possible values.
    for bit in (0,1):
        zf=(bit==0)
        got=1 if (zf if sense_zero else not zf) else 0
        want=1 if ((bit==0) if sense_zero else (bit==1)) else 0
        if got!=want:
            return _verification(False,"exhaustive_single_bit",2,"truth-table mismatch")
    return _verification(True,"exhaustive_single_bit",2,"all values of the tested bit match")


def _verify_bitselect_identity():
    # Bitwise network is lane-independent, so the 1-bit truth table proves all 64 lanes.
    cases=0
    for mask in (0,1):
        for one in (0,1):
            for zero in (0,1):
                live_mask=mask | zero
                out=(~mask)&1
                out|=one
                out&=live_mask
                want=(mask & one) | ((mask^1) & zero)
                cases+=1
                if out!=want:
                    return _verification(False,"exhaustive_1bit_truth_table",cases,"BITSELECT truth-table mismatch")
    return _verification(True,"exhaustive_1bit_truth_table",cases,
                         "8/8 one-bit combinations match; identity lifts independently to every 64-bit lane")


def _verify_xnor_identity():
    cases=0
    for a in (0,1):
        for b in (0,1):
            na=a^1; nb=b^1
            t=(b & na)^1
            out=((nb & a)^1) & t
            want=(a^b)^1
            cases+=1
            if out!=want:
                return _verification(False,"exhaustive_1bit_truth_table",cases,"XNOR truth-table mismatch")
    return _verification(True,"exhaustive_1bit_truth_table",cases,
                         "4/4 one-bit combinations match; bitwise identity is exact for arbitrary 64-bit inputs")


def _verify_affine_add32_identity():
    # Deterministic edge/basis set. The proof is algebraic; this catches matcher/formula bugs.
    vals=[0,1,2,3,0x7fffffff,0x80000000,0xfffffffe,0xffffffff,
          0x12345678,0xdeadbeef,0xce0ac08d]
    for x in vals:
        s=((x<<4)+x)&0xffffffff
        t=(~x)&0xffffffff
        t=(t+t)&0xffffffff
        d=(t + ((t<<3)&0xffffffff))&0xffffffff
        d=(d+s)&0xffffffff
        d=(-d)&0xffffffff
        if d!=((x+0x12)&0xffffffff):
            return _verification(False,"algebraic_edge_vectors",len(vals),"AFFINE_MBA_ADD32 vector mismatch")
    return _verification(True,"algebraic_edge_vectors",len(vals),
                         "algebraic identity checked on edge/basis vectors; formula is exact modulo 2^32")


@dataclass
class BitTestToBoolDetection:
    start:int
    end:int
    source_parent:str
    source_width:int
    bit:int
    bool_parent:str
    output_parent:str
    sense_zero:bool
    expression:str
    verification:dict


def discover_bit_test_to_bool(sk:StepsKnowledge):
    """Recognize XOR-zero + TEST single-bit + SETE/SETNE + optional MOV output.

    Example:
        xor ecx,ecx
        test eax,0x40000000
        sete cl
        mov rsi,rcx
      -> RSI = !bit(EAX,30)
    """
    out=[];seen=set()
    for start in sorted(sk.ins_by_rip):
        m0,o0=_split_operands(sk.one_ins(start) or "")
        if m0!="xor" or len(o0)!=2 or o0[0]!=o0[1]:continue
        za=_GPR_ALIASES.get(o0[0])
        if za is None or za[1] not in (32,64):continue
        boolp=za[0]
        r1=_sequential_successor(sk,start)
        if r1 is None:continue
        m1,o1=_split_operands(sk.one_ins(r1) or "")
        if m1!="test" or len(o1)!=2:continue
        sa=_GPR_ALIASES.get(o1[0]);mask=_parse_disasm_int_token(o1[1])
        if sa is None or sa[1] not in (32,64) or mask is None:continue
        width=sa[1];mask &= (1<<width)-1
        if mask==0 or (mask&(mask-1))!=0:continue
        bit=mask.bit_length()-1
        r2=_sequential_successor(sk,r1)
        if r2 is None:continue
        m2,o2=_split_operands(sk.one_ins(r2) or "")
        if m2 not in {"sete","setz","setne","setnz"} or len(o2)!=1:continue
        ba=_GPR_ALIASES.get(o2[0])
        if ba is None or ba[0]!=boolp or ba[1]!=8 or o2[0] in {"ah","bh","ch","dh"}:continue
        sense_zero=m2 in {"sete","setz"}
        last=r2;outp=boolp
        r3=_sequential_successor(sk,r2)
        if r3 is not None:
            m3,o3=_split_operands(sk.one_ins(r3) or "")
            if m3=="mov" and len(o3)==2:
                da=_GPR_ALIASES.get(o3[0]);ss=_GPR_ALIASES.get(o3[1])
                if da is not None and ss is not None and da[1]==64 and ss==(boolp,64):
                    outp=da[0];last=r3
        end=_sequential_successor(sk,last)
        if end is None:continue
        key=(start,end,outp,sa[0],bit,sense_zero)
        if key in seen:continue
        seen.add(key)
        expr=f"{outp} = {'!' if sense_zero else ''}bit({sa[0]},{bit})"
        out.append(BitTestToBoolDetection(start,end,sa[0],width,bit,boolp,outp,sense_zero,expr,
                                          _verify_bit_test_bool_identity(sense_zero)))
    return out


@dataclass
class BitSelect64Detection:
    start:int
    end:int
    mask_parent:str
    one_parent:str
    zero_parent:str
    out_parent:str
    mask_liveout:str
    mask_origin_rip:int | None
    expression:str
    verification:dict


def discover_bitselect64(sk:StepsKnowledge):
    """Recognize:
        mov out,mask
        or  mask,zero
        not out
        or  out,one
        and out,mask
      => out=(mask0&one)|(~mask0&zero)
    The mutated mask register remains `mask0|zero` and is recorded as a live-out.
    """
    out=[];covered=set();v=_verify_bitselect_identity()
    for start in sorted(sk.ins_by_rip):
        if start in covered:continue
        m0,o0=_split_operands(sk.one_ins(start) or "")
        if m0!="mov" or len(o0)!=2:continue
        op=_full_reg_operand(o0[0]);mp=_full_reg_operand(o0[1])
        if op is None or mp is None or op==mp:continue
        r1=_sequential_successor(sk,start)
        if r1 is None:continue
        m1,o1=_split_operands(sk.one_ins(r1) or "")
        if m1!="or" or len(o1)!=2 or o1[0]!=mp:continue
        zp=_full_reg_operand(o1[1])
        if zp is None or zp in {mp,op}:continue
        r2=_sequential_successor(sk,r1)
        if r2 is None or not _ins_is(sk,r2,"not",op):continue
        r3=_sequential_successor(sk,r2)
        if r3 is None:continue
        m3,o3=_split_operands(sk.one_ins(r3) or "")
        if m3!="or" or len(o3)!=2 or o3[0]!=op:continue
        onep=_full_reg_operand(o3[1])
        if onep is None or onep in {mp,op}:continue
        r4=_sequential_successor(sk,r3)
        if r4 is None or not _ins_is(sk,r4,"and",op,mp):continue
        end=_sequential_successor(sk,r4)
        if end is None:continue
        origin=_sequential_predecessor(sk,start)
        if origin is not None:
            om,oo=_split_operands(sk.one_ins(origin) or "")
            if not (om=="lea" and len(oo)==2 and _full_reg_operand(oo[0])==mp):
                origin=None
        out.append(BitSelect64Detection(start,end,mp,onep,zp,op,
                                        f"{mp}=mask0|{zp}",origin,
                                        f"{op}=({mp}_in & {onep}) | (~{mp}_in & {zp})",dict(v)))
        cur=start
        while cur is not None and cur!=end:
            covered.add(cur);cur=_sequential_successor(sk,cur)
    return out


@dataclass
class SparsePredicate:
    out_bit:int
    source_parent:str
    source_bit:int
    sense:str  # "one" or "zero"


@dataclass
class SparsePredicateExtractDetection:
    start:int
    and_rip:int
    end:int
    out_parent:str
    source_parent:str
    shift:int
    mask:int
    inverted:bool
    predicates:list[dict]
    expression:str
    verification:dict


def _nearest_writer_parsed(sk:StepsKnowledge,rip:int,parent:str,max_back:int=20):
    wr=_last_parent_writer_before(sk,rip,parent,max_back=max_back)
    if wr is None:return None,None,None
    mn,ops=_split_operands(sk.one_ins(wr) or "")
    return wr,mn,ops


def _resolve_mov_not_origin(sk:StepsKnowledge,rip:int,parent:str,depth:int=4):
    """Resolve a short MOV/NOT chain ending immediately before RIP.

    Returns (source_parent, inverted, earliest_rip). Stops as soon as the next
    writer is not MOV/NOT; that current parent is then the semantic source.
    """
    cur_parent=parent;cur_rip=rip;inv=False;earliest=rip;used=0
    while used<depth:
        wr,mn,ops=_nearest_writer_parsed(sk,cur_rip,cur_parent,max_back=12)
        if wr is None:break
        if mn=="not" and ops==[_REG32_BY_PARENT.get(cur_parent)]:
            inv=not inv;earliest=min(earliest,wr);cur_rip=wr;used+=1;continue
        if mn=="mov" and len(ops)==2 and ops[0]==_REG32_BY_PARENT.get(cur_parent):
            sa=_GPR_ALIASES.get(ops[1])
            if sa is None or sa[1]!=32:break
            earliest=min(earliest,wr)
            # If the source itself was just created by MOV/NOT, follow it;
            # otherwise its current value is the semantic root.
            srcp=sa[0]
            swr,smn,sops=_nearest_writer_parsed(sk,wr,srcp,max_back=5)
            if swr is not None and (
                (smn=="not" and sops==[_REG32_BY_PARENT.get(srcp)]) or
                (smn=="mov" and len(sops)==2 and sops[0]==_REG32_BY_PARENT.get(srcp))
            ):
                cur_parent=srcp;cur_rip=wr;used+=1;continue
            return srcp,inv,earliest
        break
    return cur_parent,inv,earliest


def _verify_sparse_extract(source_parent:str,shift:int,mask:int,inverted:bool):
    bits=[i for i in range(32) if mask&(1<<i)]
    srcbits=[i+shift for i in bits]
    if any(b>=32 for b in srcbits):
        return _verification(False,"exhaustive_selected_bits",0,"selected source bit exceeds 32-bit width")
    n=len(srcbits)
    cases=1<<n
    for a in range(cases):
        src=0
        for j,b in enumerate(srcbits):
            if (a>>j)&1:src|=1<<b
        actual=((~src)&0xffffffff) if inverted else src
        actual=(actual>>shift)&mask
        pred=0
        for ob,sb in zip(bits,srcbits):
            bit=(src>>sb)&1
            val=(bit^1) if inverted else bit
            pred|=val<<ob
        if actual!=pred:
            return _verification(False,"exhaustive_selected_bits",a+1,"sparse extract mapping mismatch")
    return _verification(True,"exhaustive_selected_bits",cases,
                         f"all {cases} assignments of the {n} selected source bit(s) match")


def discover_sparse_predicate_extracts(sk:StepsKnowledge,max_mask_bits:int=8):
    """Recognize sparse 32-bit extractors ending in AND reg32,mask.

    Handles both:
      MOV dst,src; [NOT dst]; [SHR dst,k]; AND dst,mask
    and the copy form:
      MOV tmp,src; NOT tmp; MOV dst,tmp; SHR dst,k; AND dst,mask
    even when unrelated instructions occur between writers.
    """
    out=[];seen=set()
    for arip in sorted(sk.ins_by_rip):
        am,ao=_split_operands(sk.one_ins(arip) or "")
        if am!="and" or len(ao)!=2:continue
        dp=_reg_alias_width(ao[0],32);mask=_parse_disasm_int_token(ao[1])
        if dp is None or mask is None:continue
        mask &= 0xffffffff
        if mask==0 or mask.bit_count()>max_mask_bits:continue

        shift=0;before=arip
        wr,mn,ops=_nearest_writer_parsed(sk,arip,dp,max_back=12)
        if wr is None:continue
        if mn=="shr" and len(ops)==2 and ops[0]==_REG32_BY_PARENT[dp]:
            sh=_parse_disasm_int_token(ops[1])
            if sh is None or not (0<=sh<32):continue
            shift=sh;before=wr
        # The value immediately before the optional SHR must come from MOV/NOT chain.
        srcp,inv,start=_resolve_mov_not_origin(sk,before,dp,depth=5)
        if srcp is None:continue
        # Require at least one local MOV in the recovered region. This avoids
        # relabeling arbitrary AND masks whose source provenance is unknown.
        if start>=before:continue
        obits=[i for i in range(32) if mask&(1<<i)]
        if any(i+shift>=32 for i in obits):continue
        preds=[asdict(SparsePredicate(i,srcp,i+shift,"zero" if inv else "one")) for i in obits]
        end=_sequential_successor(sk,arip)
        if end is None:continue
        key=(arip,dp,srcp,shift,mask,inv)
        if key in seen:continue
        seen.add(key)
        pieces=[f"{'!' if inv else ''}{srcp}[{i+shift}]@out[{i}]" for i in obits]
        out.append(SparsePredicateExtractDetection(
            start,arip,end,dp,srcp,shift,mask,inv,preds,
            f"{dp}=PACK({', '.join(pieces)})",
            _verify_sparse_extract(srcp,shift,mask,inv)))
    return out


def _predicate_value(pred:dict,assignment:dict[tuple[str,int],int]):
    v=assignment[(pred["source_parent"],pred["source_bit"])]
    return v^1 if pred["sense"]=="zero" else v


def _verify_sparse_cross(a:SparsePredicateExtractDetection,b:SparsePredicateExtractDetection,limit_bits:int=12):
    pa=a.predicates;pb=b.predicates
    vars_=sorted({(p["source_parent"],p["source_bit"]) for p in pa+pb})
    exhaustive=len(vars_)<=limit_bits
    cases=(1<<len(vars_)) if exhaustive else 512
    for ncase in range(cases):
        if exhaustive:
            code=ncase
        else:
            # Deterministic xorshift-ish pattern, no global RNG/state.
            code=(ncase*0x9E3779B97F4A7C15 + 0xD1B54A32D192ED03) & MASK64
        assign={}
        for i,k in enumerate(vars_):
            assign[k]=(code>>i)&1
        av=0;bv=0
        for p in pa:av|=_predicate_value(p,assign)<<p["out_bit"]
        for p in pb:bv|=_predicate_value(p,assign)<<p["out_bit"]
        actual=(av*bv)&MASK64
        expanded=0
        for x in pa:
            xv=_predicate_value(x,assign)
            for y in pb:
                yv=_predicate_value(y,assign)
                expanded=(expanded+((xv&yv)<<((x["out_bit"]+y["out_bit"])&0xff)))&MASK64
        if actual!=expanded:
            return _verification(False,"exhaustive_predicate_product" if exhaustive else "deterministic_predicate_samples",
                                 ncase+1,"cross-product expansion mismatch")
    return _verification(True,"exhaustive_predicate_product" if exhaustive else "deterministic_predicate_samples",
                         cases,f"expanded sum of pairwise predicate conjunctions matches integer multiplication ({len(vars_)} source bits)")


@dataclass
class SparsePredicateCrossProductDetection:
    start:int
    end:int
    dst_parent:str
    rhs_parent:str
    left_extract_rip:int
    right_extract_rip:int
    term_count:int
    collision_positions:list[int]
    terms_by_position:dict[str,list[str]]
    clean_positions_before_first_collision:list[int]
    expression:str
    verification:dict


def discover_sparse_predicate_cross_products(sk:StepsKnowledge,extracts:list[SparsePredicateExtractDetection]):
    """Recognize IMUL dst,rhs where both operands are current sparse predicate packs."""
    by_and={(x.out_parent,x.and_rip):x for x in extracts}
    out=[];seen=set()
    for rip in sorted(sk.ins_by_rip):
        m,o=_split_operands(sk.one_ins(rip) or "")
        if m!="imul" or len(o)!=2:continue
        da=_GPR_ALIASES.get(o[0]);sa=_GPR_ALIASES.get(o[1])
        if da is None or sa is None or da[1]!=64 or sa[1]!=64:continue
        dp,sp=da[0],sa[0]
        lwr=_last_parent_writer_before(sk,rip,dp,max_back=20)
        rwr=_last_parent_writer_before(sk,rip,sp,max_back=20)
        left=by_and.get((dp,lwr));right=by_and.get((sp,rwr))
        if left is None or right is None:continue
        key=(rip,left.and_rip,right.and_rip)
        if key in seen:continue
        seen.add(key)
        groups=defaultdict(list)
        for a in left.predicates:
            ad=f"{'!' if a['sense']=='zero' else ''}{a['source_parent']}[{a['source_bit']}]"
            for b in right.predicates:
                bd=f"{'!' if b['sense']=='zero' else ''}{b['source_parent']}[{b['source_bit']}]"
                pos=a["out_bit"]+b["out_bit"]
                groups[pos].append(f"({ad}&{bd})")
        collisions=sorted(pos for pos,terms in groups.items() if len(terms)>1)
        first=min(collisions) if collisions else 65
        clean=sorted(pos for pos,terms in groups.items() if len(terms)==1 and pos<first)
        terms={str(k):v for k,v in sorted(groups.items())}
        end=_sequential_successor(sk,rip)
        if end is None:continue
        ver=_verify_sparse_cross(left,right)
        expr=f"{dp}=SUM((predicate_i & predicate_j) << (bit_i+bit_j)) mod 2^64"
        out.append(SparsePredicateCrossProductDetection(
            rip,end,dp,sp,left.and_rip,right.and_rip,
            sum(len(v) for v in groups.values()),collisions,terms,clean,expr,ver))
    return out


def _semantic_verify_summary(groups:dict):
    c=Counter()
    for g in groups.values():
        if not isinstance(g,dict):continue
        for d in g.get("details",[]):
            v=d.get("verification")
            if not isinstance(v,dict):continue
            c["attempted"]+=1
            c["passed" if v.get("passed") else "failed"]+=1
            c[f"mode:{v.get('mode','unknown')}"]+=1
    return dict(c)



@dataclass
class ModularConstantMaterializer32Detection:
    rip:int
    end:int
    dst_parent:str
    seed_parent:str
    seed_value:int
    encoded_imm:int
    decoded_value:int
    hits:int
    seed_stable_all_hits:bool
    output_matches_all_hits:bool
    direct_small:bool
    low8:int
    low6:int
    expression:str
    relation:str
    verification:dict
    patchable:bool=False
    patch_reason:str="seed is trace-stable but not architecturally proven constant"


def discover_modular_constant_materializers32(sk:StepsKnowledge,small_limit:int=0x1000):
    """Recognize/verify `imul dst32, seed32, imm32` materializers.

    Unlike the other semantic matchers, v16 validates this family against the
    *actual post-instruction state on every observed hit* gathered during the
    one-pass steps index. A candidate is reported only when:
      - every dynamic hit has a captured successor state;
      - the seed parent/value is identical on every hit at this RIP; and
      - observed dst32 == seed32*imm32 mod 2^32 on every hit.

    This proves the observed-path materialization but does NOT by itself prove
    the seed is constant on unobserved executions, so these candidates remain
    report-only unless a future static/dominance proof establishes that fact.
    """
    out=[]
    for rip,c in sorted(sk.modular_imul_obs.items()):
        if not c:continue
        ins=sk.one_ins(rip) or ""; mn,ops=_split_operands(ins)
        if mn!="imul" or len(ops)!=3:continue
        da=_GPR_ALIASES.get(ops[0]); sa=_GPR_ALIASES.get(ops[1]); imm=_parse_disasm_int_token(ops[2])
        if da is None or da[1]!=32 or sa is None or sa[1]!=32 or imm is None:continue
        total=sum(c.values())
        if total!=sk.rip_hits[rip]:continue
        seeds={k[1] for k in c}; imms={k[2] for k in c}; expected={k[3] for k in c}
        observed={k[4] for k in c}; nexts={k[5] for k in c}; seedps={k[0] for k in c}
        stable=(len(seeds)==1 and len(imms)==1 and len(seedps)==1)
        matches=all(k[3]==k[4] for k in c)
        if not stable or not matches:continue
        seed=next(iter(seeds)); imm32=next(iter(imms)); dec=next(iter(expected))
        end=next(iter(nexts)) if len(nexts)==1 else (sk.unique_successor(rip) or 0)
        direct_small=dec<=small_limit
        out.append(ModularConstantMaterializer32Detection(
            rip=rip,end=end,dst_parent=da[0],seed_parent=sa[0],seed_value=seed,
            encoded_imm=imm32,decoded_value=dec,hits=total,
            seed_stable_all_hits=True,output_matches_all_hits=True,
            direct_small=direct_small,low8=dec&0xFF,low6=dec&0x3F,
            expression=f"{da[0]}.low32 = 0x{dec:08X}",
            relation=f"0x{seed:08X} * 0x{imm32:08X} mod 2^32 = 0x{dec:08X}",
            verification=_verification(True,"all_observed_hits_poststate",total,
                                       "seed is identical and observed dst32 matches modular product on every dynamic hit")))
    return out


def summarize_modular_materializers(det:list[ModularConstantMaterializer32Detection]):
    by_seed=defaultdict(list)
    for d in det:by_seed[(d.seed_parent,d.seed_value)].append(d)
    groups=[]
    for (parent,seed),xs in sorted(by_seed.items(),key=lambda kv:(-len(kv[1]),kv[0])):
        small=[d for d in xs if d.direct_small]
        groups.append({
            "seed_parent":parent,"seed_value":seed,"detections":len(xs),
            "small_detections":len(small),
            "small_values":sorted({d.decoded_value for d in small}),
            "all_values_count":len({d.decoded_value for d in xs}),
        })
    return groups


def apply_macro_affine_mba_add32_v16(p:Patcher,sk:StepsKnowledge):
    """Patch the expensive half of AFFINE_MBA_ADD32 when X dies after the macro.

    Original tail computes D=x+0x12 via NOT/ADD/LEA/ADD/NEG.  Replacement:
        mov D32,X32
        add D32,0x12
        neg D32
        neg D32
    The *second* NEG receives exactly -(x+0x12), which is the same operand seen
    by the original final NEG. Therefore D and all NEG-produced FLAGS are exact.
    X is left unchanged, so we require a full overwrite before any observed read.
    """
    det=discover_affine_mba_add32(sk); applied=0;details=[]
    for d in det:
        xdead=_indexed_parent_dead_before_read(sk,d.end,d.x_parent)
        if not xdead:
            details.append({**asdict(d),"applied":False,"reason":"x_parent not proven dead before observed read"});continue
        size=d.end-d.tail_start
        try:expected=read_pe_bytes(p.pe,p.work,d.tail_start,size)
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"reason":str(e)});continue
        core=(_encode_mov_reg32_reg32(d.dst_parent,d.x_parent)
              +_encode_add_reg32_imm(d.dst_parent,d.add_const)
              +_encode_neg_reg32(d.dst_parent)
              +_encode_neg_reg32(d.dst_parent))
        if len(core)>size:
            details.append({**asdict(d),"applied":False,"reason":f"replacement {len(core)} > original tail {size}"});continue
        if p.overlaps(d.tail_start,size):
            details.append({**asdict(d),"applied":False,"reason":"patch overlap"});continue
        repl=core+b"\x90"*(size-len(core))
        p.apply(name=f"macro_affine_mba_add32_{d.tail_start:016X}",kind="MACRO_AFFINE_MBA_ADD32",
                confidence="architectural_algebra_plus_observed_liveness",va=d.tail_start,
                expected=expected,replacement=repl,
                reason=(f"AFFINE_MBA_ADD32 tail is exactly {d.dst_parent}.low32=x+0x{d.add_const:X}. "
                        f"Double-NEG rewrite preserves the exact final NEG operand and therefore all arithmetic FLAGS; "
                        f"{d.x_parent} is fully overwritten before any observed read."),
                trace_hits=sk.rip_hits[d.tail_start],observed_from="steps_full.log liveness + architectural identity")
        applied+=1;details.append({**asdict(d),"applied":True,"tail_original_bytes":size,"tail_new_bytes":len(core)})
    return {"detections":len(det),"applied":applied,"details":details}


def apply_macro_demorgan_xnor64_v16(p:Patcher,sk:StepsKnowledge):
    """Canonicalize XNOR while preserving every scratch live-out and final FLAGS."""
    det=discover_demorgan_xnor64(sk);applied=0;details=[]
    for d in det:
        if len(d.scratch_parents)!=3:
            details.append({**asdict(d),"applied":False,"reason":"unexpected scratch layout"});continue
        na,nb,t=d.scratch_parents
        size=d.end-d.start
        try:expected=read_pe_bytes(p.pe,p.work,d.start,size)
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"reason":str(e)});continue
        # Preserve exact outputs:
        #   na=~A, nb=~B, t=A|~B, out=(B|~A)&(A|~B)=~(A^B)
        # Final AND produces the same result as the original final AND, hence
        # the logical FLAGS are identical as well.
        core=(_encode_mov_reg64_reg64(na,d.a_parent)+_encode_not_reg64(na)
              +_encode_mov_reg64_reg64(nb,d.b_parent)+_encode_not_reg64(nb)
              +_encode_mov_reg64_reg64(t,d.a_parent)+_encode_logic_reg64_reg64("or",t,nb)
              +_encode_mov_reg64_reg64(d.out_parent,d.b_parent)+_encode_logic_reg64_reg64("or",d.out_parent,na)
              +_encode_logic_reg64_reg64("and",d.out_parent,t))
        if len(core)>size:
            details.append({**asdict(d),"applied":False,"reason":f"replacement {len(core)} > original {size}"});continue
        if p.overlaps(d.start,size):
            details.append({**asdict(d),"applied":False,"reason":"patch overlap"});continue
        repl=core+b"\x90"*(size-len(core))
        p.apply(name=f"macro_demorgan_xnor64_{d.start:016X}",kind="MACRO_DEMORGAN_XNOR64",
                confidence="architectural_boolean_identity_liveout_exact",va=d.start,
                expected=expected,replacement=repl,
                reason=("Canonical XNOR rewrite preserves na=~A, nb=~B, t=A|~B, out=~(A^B), "
                        "all other GPRs, and the exact final logical FLAGS from AND."),
                trace_hits=sk.rip_hits[d.start],observed_from="architectural identity + steps structure")
        applied+=1;details.append({**asdict(d),"applied":True,"original_bytes":size,"new_bytes":len(core)})
    return {"detections":len(det),"applied":applied,"details":details}


def discover_semantic_macros_v16(sk:StepsKnowledge,verify_samples:int=16):
    # Keep v14 recognizers, but reclassify broad forms as annotations.
    base=discover_semantic_macros_v14(sk,verify_samples)

    # Attach independent verifier outcomes to exact algebraic v14 macros.
    av=_verify_affine_add32_identity()
    for d in base["affine_mba_add32"]["details"]:d["verification"]=dict(av)
    xv=_verify_xnor_identity()
    for d in base["demorgan_xnor64"]["details"]:d["verification"]=dict(xv)

    bitbool=discover_bit_test_to_bool(sk)
    bitselect=discover_bitselect64(sk)
    sparse=discover_sparse_predicate_extracts(sk)
    cross=discover_sparse_predicate_cross_products(sk,sparse)
    modular=discover_modular_constant_materializers32(sk)

    # FRAME_ADDR is intentionally downgraded semantically: arithmetic derived
    # from RSP is not a pointer until a dereference/use proves that interpretation.
    for d in base["frame_addr"]["details"]:
        d["semantic_annotation"]="RSP_DERIVED_VALUE"
        d["pointer_semantics_proven"]=False

    groups={
        **base,
        "bit_test_to_bool":{"detections":len(bitbool),"details":[asdict(x) for x in bitbool]},
        "bitselect64":{"detections":len(bitselect),"details":[asdict(x) for x in bitselect]},
        "sparse_predicate_extract":{"detections":len(sparse),"details":[asdict(x) for x in sparse]},
        "sparse_predicate_cross_product":{"detections":len(cross),"details":[asdict(x) for x in cross]},
        "modular_constant_materializer32":{
            "detections":len(modular),
            "small_detections":sum(1 for x in modular if x.direct_small),
            "seed_groups":summarize_modular_materializers(modular),
            "details":[asdict(x) for x in modular],
        },
    }
    groups["physical_patches"]=0
    groups["classification"]={
        "exact_macros":["AFFINE_MBA_ADD32","DEMORGAN_XNOR64","BIT_TEST_TO_BOOL","BITSELECT64",
                        "SPARSE_BIT_PREDICATE_EXTRACT","SPARSE_PREDICATE_CROSS_PRODUCT"],
        "trace_verified_materializers":["MODULAR_CONSTANT_MATERIALIZER32"],
        "annotations":["AFFINE64","RSP_DERIVED_VALUE","SMALL_DWORD_DOMAIN"],
        "conditional_relation":["OBF_FRAME_PTR"],
    }
    groups["verification_summary"]=_semantic_verify_summary(groups)
    groups["policy"]=("v16 keeps MODULAR_CONSTANT_MATERIALIZER32 report-only unless the seed is architecturally proven constant; "
                      "AFFINE_MBA_ADD32/XNOR64 may be physically canonicalized by separate live-out-aware passes; "
                      "sample-only OBF_FRAME_PTR relations never authorize a patch")
    return groups




# ---------------------------------------------------------------------------
# v17: composed semantic macros and statically-proven modular materializers
# ---------------------------------------------------------------------------

@dataclass
class RotateMaterializeComplement64Detection:
    start:int
    end:int
    dst_parent:str
    tmp_parent_first:str
    tmp_parent_second:str
    rotate_kind:str
    first_count:int
    second_count:int
    total_count:int
    complement_slot:int
    expression:str
    proof:str
    verification:dict


def discover_rotate_materialize_complement64(sk:StepsKnowledge):
    """Compose two already-exact DeMorgan rotate idioms plus spill+NOT.

    Recognized semantic shape:
        dst = ROT(dst_in, c1)                  # first exact rotate macro
        dst = ~ROT(dst, c2)                    # second exact NOT-rotate macro
        [rsp+slot] = dst                       # materialize complement
        not dst                                # recover plain rotate

    Therefore:
        dst        = ROT(dst_in, c1+c2 mod 64)
        [rsp+slot] = ~dst

    This is deliberately a semantic composition. The lower-level rotate pass
    may still patch the two DeMorgan tails independently because it preserves
    their scratch/FLAGS behaviour exactly.
    """
    det=discover_demorgan_rotate64(sk)
    by_copy={d.copy_rip:d for d in det}
    out=[];seen=set()
    for a in det:
        if not a.final_not:continue  # first macro must produce the plain rotate
        b=by_copy.get(a.end)
        if b is None or b.final_not:continue  # second macro must produce ~rotate
        if a.dst_parent!=b.dst_parent or a.rotate_kind!=b.rotate_kind:continue
        c1=_parse_disasm_int_token(a.count_operand);c2=_parse_disasm_int_token(b.count_operand)
        if c1 is None or c2 is None:continue
        c1&=63;c2&=63;total=(c1+c2)&63
        store=b.end
        sm,so=_split_operands(sk.one_ins(store) or "")
        if sm!="mov" or len(so)!=2:continue
        slot=_rsp_slot(so[0])
        src=_full_reg_operand(so[1])
        if slot is None or src!=a.dst_parent:continue
        nr=_sequential_successor(sk,store)
        if nr is None or not _ins_is(sk,nr,"not",a.dst_parent):continue
        end=_sequential_successor(sk,nr)
        if end is None:continue
        key=(a.copy_rip,end,a.dst_parent,slot,total)
        if key in seen:continue
        seen.add(key)
        opname=a.rotate_kind.upper()
        expr=(f"{a.dst_parent}={opname}64({a.dst_parent}_in,0x{total:X}); "
              f"[rsp+0x{slot:X}]=~{a.dst_parent}")
        out.append(RotateMaterializeComplement64Detection(
            start=a.copy_rip,end=end,dst_parent=a.dst_parent,
            tmp_parent_first=a.tmp_parent,tmp_parent_second=b.tmp_parent,
            rotate_kind=a.rotate_kind,first_count=c1,second_count=c2,total_count=total,
            complement_slot=slot,expression=expr,
            proof="composition_of_two_exact_demorgan_rotate_macros_plus_explicit_store_not",
            verification=_verification(True,"exact_macro_composition",1,
                                       "two exact rotate identities compose modulo 64; spill stores the complemented second result and explicit NOT recovers the plain rotate")))
    return out


@dataclass
class ModConstRspDerivationDetection:
    imul_rip:int
    end:int
    seed_parent:str
    seed_value:int
    encoded_imm:int
    decoded_value:int
    index_parent:str
    result_parent:str
    base_disp:int
    final_offset:int
    use_kind:str
    bridge_instructions:int
    pointer_semantics_proven:bool
    expression:str
    verification:dict


def _mem_rsp_parent_disp(op:str,parent:str):
    """Parse simple [rsp + parent + disp] addressing, term order agnostic."""
    e=_bracket_expr(op)
    if e is None:return None
    # Reject subtraction/scales: v17 only claims the common simple additive form.
    if '-' in e or '*' in e:return None
    toks=[t for t in e.split('+') if t]
    have_rsp=False;have_parent=False;disp=0
    for t in toks:
        a=_GPR_ALIASES.get(t)
        if a is not None:
            if a[0]=='rsp' and a[1]==64 and not have_rsp:
                have_rsp=True;continue
            if a[0]==parent and a[1] in (32,64) and not have_parent:
                have_parent=True;continue
            return None
        v=_parse_disasm_int_token(t)
        if v is None:return None
        disp=(disp+v)&MASK64
    return disp if have_rsp and have_parent else None


def _simple_store_of_parent(ins:str,parent:str):
    mn,ops=_split_operands(ins)
    if mn!="mov" or len(ops)!=2:return False
    sa=_GPR_ALIASES.get(ops[1])
    return _bracket_expr(ops[0]) is not None and sa is not None and sa[0]==parent


def _ins_writes_rsp(ins:str):
    mn,ops=_split_operands(ins)
    if mn in {"push","pop","call","ret","enter","leave"}:return True
    if ops:
        a=_GPR_ALIASES.get(ops[0])
        if a is not None and a[0]=="rsp" and mn not in {"cmp","test","bt"}:return True
    return False


def _mem_linear_regs_disp(op:str):
    """Parse additive memory EA [reg + reg + imm] with no scale/subtraction."""
    e=_bracket_expr(op)
    if e is None or '-' in e or '*' in e:return None
    regs=[];disp=0
    for t in [x for x in e.split('+') if x]:
        a=_GPR_ALIASES.get(t)
        if a is not None:
            if a[1] not in (32,64):return None
            regs.append(a[0]);continue
        v=_parse_disasm_int_token(t)
        if v is None:return None
        disp=(disp+v)&MASK64
    return regs,disp


def _mem_uses_parent_additively(op:str,parent:str):
    q=_mem_linear_regs_disp(op)
    if q is None:return None
    regs,disp=q
    return disp if parent in regs else None


def discover_modconst_rsp_derivations(sk:StepsKnowledge,modular=None,max_forward:int=20):
    """v19 composition of MODCONST32 with stack addressing and later dereference.

    Unlike v18, this does not stop at the first RSP-value construction.  It keeps
    following the derived address until a load/store proves pointer semantics.
    It also tolerates unrelated straight-line instructions as long as they do
    not overwrite the decoded index/address or mutate RSP.
    """
    modular=discover_modular_constant_materializers32(sk) if modular is None else modular
    out=[];seen=set()
    for d in modular:
        cur=d.end
        index=d.dst_parent
        addr_parent=None
        base_disp=0
        final_off=None
        build_end=None
        bridge=0
        best=None
        for _ in range(max_forward):
            if cur is None:break
            ins=sk.one_ins(cur) or "";mn,ops=_split_operands(ins)
            if not mn or is_control_ins(ins) or _ins_writes_rsp(ins):break

            # Direct memory use [rsp + decoded_index + disp].
            if mn=="mov" and len(ops)==2 and addr_parent is None:
                disp=_mem_rsp_parent_disp(ops[1],index)
                if disp is not None:
                    rp=_GPR_ALIASES.get(ops[0]);res=rp[0] if rp is not None else "memory"
                    off=(d.decoded_value+disp)&MASK64;end=_sequential_successor(sk,cur) or cur
                    best=ModConstRspDerivationDetection(
                        d.rip,end,d.seed_parent,d.seed_value,d.encoded_imm,d.decoded_value,index,res,
                        disp&MASK64,off,"STACK_LOAD",bridge,True,
                        f"{res}=*[rsp+0x{off:X}]",dict(d.verification))
                    break
                disp=_mem_rsp_parent_disp(ops[0],index)
                if disp is not None:
                    sa=_GPR_ALIASES.get(ops[1]);res=sa[0] if sa is not None else ops[1]
                    off=(d.decoded_value+disp)&MASK64;end=_sequential_successor(sk,cur) or cur
                    best=ModConstRspDerivationDetection(
                        d.rip,end,d.seed_parent,d.seed_value,d.encoded_imm,d.decoded_value,index,res,
                        disp&MASK64,off,"STACK_STORE",bridge,True,
                        f"*[rsp+0x{off:X}]={res}",dict(d.verification))
                    break

            # LEA addr,[rsp+index(+disp)] supports the displacement in the LEA itself.
            if mn=="lea" and len(ops)==2 and addr_parent is None:
                rp=_full_reg_operand(ops[0]);q=_mem_linear_regs_disp(ops[1])
                if rp is not None and q is not None:
                    regs,disp=q
                    if "rsp" in regs and index in regs and len(regs)==2:
                        addr_parent=rp;base_disp=disp&MASK64
                        final_off=(d.decoded_value+base_disp)&MASK64
                        build_end=_sequential_successor(sk,cur) or cur
                        cur=_sequential_successor(sk,cur);bridge+=1;continue

            # ADD index,rsp constructs rsp+decoded in-place.
            if addr_parent is None and mn=="add" and len(ops)==2:
                da=_GPR_ALIASES.get(ops[0]);sa=_GPR_ALIASES.get(ops[1])
                if da is not None and da[0]==index and da[1]==64 and sa is not None and sa[0]=="rsp":
                    addr_parent=index;base_disp=0;final_off=d.decoded_value
                    build_end=_sequential_successor(sk,cur) or cur
                    cur=_sequential_successor(sk,cur);bridge+=1;continue

            # Once an address exists, fold ADD addr,imm and keep searching for dereference.
            if addr_parent is not None:
                if mn=="add" and len(ops)==2 and _full_reg_operand(ops[0])==addr_parent:
                    imm=_parse_disasm_int_token(ops[1])
                    if imm is not None:
                        base_disp=(base_disp+imm)&MASK64
                        final_off=(d.decoded_value+base_disp)&MASK64
                        build_end=_sequential_successor(sk,cur) or cur
                        cur=_sequential_successor(sk,cur);bridge+=1;continue

                if mn=="mov" and len(ops)==2:
                    # load [addr(+disp)]
                    q=_mem_linear_regs_disp(ops[1])
                    if q is not None and q[0]==[addr_parent]:
                        rp=_GPR_ALIASES.get(ops[0]);res=rp[0] if rp is not None else "memory"
                        off=((final_off or 0)+q[1])&MASK64;end=_sequential_successor(sk,cur) or cur
                        best=ModConstRspDerivationDetection(
                            d.rip,end,d.seed_parent,d.seed_value,d.encoded_imm,d.decoded_value,index,res,
                            base_disp,off,"STACK_LOAD",bridge,True,
                            f"{res}=*[rsp+0x{off:X}]",dict(d.verification))
                        break
                    q=_mem_linear_regs_disp(ops[0])
                    if q is not None and q[0]==[addr_parent]:
                        sa=_GPR_ALIASES.get(ops[1]);res=sa[0] if sa is not None else ops[1]
                        off=((final_off or 0)+q[1])&MASK64;end=_sequential_successor(sk,cur) or cur
                        best=ModConstRspDerivationDetection(
                            d.rip,end,d.seed_parent,d.seed_value,d.encoded_imm,d.decoded_value,index,res,
                            base_disp,off,"STACK_STORE",bridge,True,
                            f"*[rsp+0x{off:X}]={res}",dict(d.verification))
                        break

            # Stop if a relevant value is overwritten by an unhandled instruction.
            if addr_parent is None:
                if _ins_may_write_parent(ins,index):break
            else:
                if _ins_may_write_parent(ins,addr_parent):break

            bridge+=1
            cur=_sequential_successor(sk,cur)

        if best is None and addr_parent is not None and final_off is not None:
            end=build_end or cur or d.end
            best=ModConstRspDerivationDetection(
                d.rip,end,d.seed_parent,d.seed_value,d.encoded_imm,d.decoded_value,index,addr_parent,
                base_disp,final_off,"RSP_VALUE",bridge,False,
                f"{addr_parent}=rsp+0x{final_off:X}",dict(d.verification))
        if best is not None:
            key=(best.imul_rip,best.end,best.use_kind,best.result_parent,best.final_offset)
            if key not in seen:
                seen.add(key);out.append(best)
    return out

def summarize_modular_seed_values(det:list[ModularConstantMaterializer32Detection]):
    """Aggregate seed values independent of which GPR currently carries them."""
    by=defaultdict(list)
    for d in det:by[d.seed_value].append(d)
    out=[]
    for seed,xs in sorted(by.items(),key=lambda kv:(-len(kv[1]),kv[0])):
        small=[d for d in xs if d.direct_small]
        out.append({
            "seed_value":seed,"detections":len(xs),"dynamic_hits":sum(d.hits for d in xs),
            "seed_parents":sorted({d.seed_parent for d in xs}),
            "small_detections":len(small),"small_values":sorted({d.decoded_value for d in small}),
            "small_aligned8":sum(1 for d in small if d.decoded_value%8==0),
        })
    return out


@dataclass
class StaticConstProofV19:
    value:int
    width:int
    source_kind:str
    chain:list[str]


_CONSTPROOF_CACHE_V19={}
_CONSTPROP_GUARD_DIAG_V20=Counter()
_MEMSSA_ALIAS_DIAG_V22=Counter()
_ADDRPROOF_CACHE_V22={}


@dataclass
class AddrProofV22:
    kind:str          # CONST | RSP_REL
    value:int         # constant or signed canonical RSP offset
    chain:list[str]


def _signed64(v:int):
    v&=MASK64
    return v-(1<<64) if v&(1<<63) else v


def _ranges_overlap(a_off:int,a_size:int,b_off:int,b_size:int):
    return not (a_off+a_size<=b_off or b_off+b_size<=a_off)


def _dynamic_store_ranges_rsp_v22(sk:StepsKnowledge,rip:int):
    """All observed RSP-relative write ranges for RIP, iff every hit produced one.

    This is a dynamic alias certificate, not an all-path address proof.  It is
    useful as MemorySSA-style clobber guidance and is explicitly marked in the
    returned proof chain when it is the reason a clobber was skipped.
    """
    c=sk.mem_writes_rsp.get(rip) or Counter()
    if not c or sum(c.values())!=sk.rip_hits[rip]:return None
    out=[]
    for (off,sz,old,new),n in c.items():
        out.append((int(off),int(sz),n))
    return out


def _eval_addr_expr_v22(sk:StepsKnowledge,rip:int,expr:str,depth:int,seen:set):
    e=(expr or '').replace(' ','').lower()
    if not e or '-' in e:return None
    total=0;rsp_terms=0;chain=[]
    for t in [x for x in e.split('+') if x]:
        m=re.fullmatch(r'([a-z][a-z0-9]*)(?:\*([1248]))?',t)
        if m:
            reg=m.group(1);scale=int(m.group(2) or '1')
            a=_GPR_ALIASES.get(reg)
            if a is None or a[1] not in (32,64):return None
            parent=a[0]
            if parent=='rsp':
                if scale!=1:return None
                rsp_terms+=1;continue
            q=_prove_addr_parent_before_v22(sk,rip,parent,depth-1,seen)
            if q is None:
                # A plain integer index can still be proven by the existing
                # bitvector constant prover.  This is what connects MODCONST
                # indices to RSP-relative address proofs.
                cq=_const_proof_parent_before_v19(sk,rip,parent,depth-1,seen,384)
                if cq is None:return None
                total=(total+(cq.value*scale))&MASK64;chain+=cq.chain;continue
            if q.kind=='CONST':
                total=(total+(q.value*scale))&MASK64;chain+=q.chain;continue
            if q.kind=='RSP_REL' and scale==1:
                rsp_terms+=1;total=(total+q.value)&MASK64;chain+=q.chain;continue
            return None
        imm=_parse_disasm_int_token(t)
        if imm is None:return None
        total=(total+imm)&MASK64
    if rsp_terms==0:return AddrProofV22('CONST',total,chain)
    if rsp_terms==1:return AddrProofV22('RSP_REL',_signed64(total),chain)
    return None


def _prove_addr_parent_before_v22(sk:StepsKnowledge,rip:int,parent:str,depth:int=12,seen=None,max_back:int=384):
    """Small abstract address interpreter: CONST or canonical RSP_REL.

    This mirrors the useful subset of scalar-evolution/value tracking needed by
    our frame-address idioms without pretending arbitrary pointers are stack.
    """
    if depth<0:return None
    seen=set() if seen is None else set(seen)
    key=('addr',rip,parent)
    if key in seen:return None
    ck=(id(sk),rip,parent,depth)
    if ck in _ADDRPROOF_CACHE_V22:return _ADDRPROOF_CACHE_V22[ck]
    seen.add(key)
    if parent=='rsp':return AddrProofV22('RSP_REL',0,[])
    wr=_last_parent_writer_before(sk,rip,parent,max_back=max_back)
    if wr is None:return None
    ins=sk.one_ins(wr) or '';mn,ops=_split_operands(ins)
    if not ops:return None
    da=_GPR_ALIASES.get(ops[0])
    if da is None or da[0]!=parent:return None
    # 32-bit writes zero-extend and are integer values, never stack pointers.
    if da[1]==32:
        cq=_const_proof_parent_before_v19(sk,rip,parent,depth-1,seen,max_back)
        if cq is not None:
            out=AddrProofV22('CONST',cq.value&MASK64,cq.chain)
            _ADDRPROOF_CACHE_V22[ck]=out;return out
        return None
    if da[1] in (8,16):return None
    out=None
    if mn=='mov' and len(ops)==2:
        imm=_parse_disasm_int_token(ops[1])
        if imm is not None:out=AddrProofV22('CONST',imm&MASK64,[f'{fmt_addr(wr)} {ins}'])
        else:
            sa=_GPR_ALIASES.get(ops[1])
            if sa is not None and sa[1]==64:
                q=AddrProofV22('RSP_REL',0,[]) if sa[0]=='rsp' else _prove_addr_parent_before_v22(sk,wr,sa[0],depth-1,seen,max_back)
                if q is not None:out=AddrProofV22(q.kind,q.value,q.chain+[f'{fmt_addr(wr)} {ins}'])
    elif mn=='lea' and len(ops)==2:
        q=_eval_addr_expr_v22(sk,wr,_bracket_expr(ops[1]) or '',depth-1,seen)
        if q is not None:out=AddrProofV22(q.kind,q.value,q.chain+[f'{fmt_addr(wr)} {ins}'])
    elif mn in {'xor','sub'} and len(ops)==2 and ops[0]==ops[1]:
        out=AddrProofV22('CONST',0,[f'{fmt_addr(wr)} {ins}'])
    elif mn in {'add','sub'} and len(ops)==2:
        a=_prove_addr_parent_before_v22(sk,wr,parent,depth-1,seen,max_back)
        b=None
        imm=_parse_disasm_int_token(ops[1])
        if imm is not None:b=AddrProofV22('CONST',imm&MASK64,[])
        else:
            sa=_GPR_ALIASES.get(ops[1])
            if sa is not None and sa[1]==64:
                b=AddrProofV22('RSP_REL',0,[]) if sa[0]=='rsp' else _prove_addr_parent_before_v22(sk,wr,sa[0],depth-1,seen,max_back)
                if b is None:
                    cq=_const_proof_parent_before_v19(sk,wr,sa[0],depth-1,seen,max_back)
                    if cq is not None:b=AddrProofV22('CONST',cq.value,cq.chain)
        if a is not None and b is not None:
            sign=-1 if mn=='sub' else 1
            if a.kind=='CONST' and b.kind=='CONST':out=AddrProofV22('CONST',(a.value+sign*b.value)&MASK64,a.chain+b.chain+[f'{fmt_addr(wr)} {ins}'])
            elif a.kind=='RSP_REL' and b.kind=='CONST':out=AddrProofV22('RSP_REL',_signed64(a.value+sign*b.value),a.chain+b.chain+[f'{fmt_addr(wr)} {ins}'])
            elif mn=='add' and a.kind=='CONST' and b.kind=='RSP_REL':out=AddrProofV22('RSP_REL',_signed64(a.value+b.value),a.chain+b.chain+[f'{fmt_addr(wr)} {ins}'])
    if out is not None:_ADDRPROOF_CACHE_V22[ck]=out
    return out


def _static_mem_rsp_range_v22(sk:StepsKnowledge,rip:int,op:str,width_bytes:int|None=None,depth:int=12,seen=None):
    q=_mem_linear_regs_disp(op)
    if q is None:return None
    regs,disp=q;total=disp&MASK64;rsp_terms=0;chain=[]
    for parent in regs:
        if parent=='rsp':rsp_terms+=1;continue
        aq=_prove_addr_parent_before_v22(sk,rip,parent,depth,set() if seen is None else set(seen))
        if aq is None:return None
        if aq.kind=='CONST':total=(total+aq.value)&MASK64
        elif aq.kind=='RSP_REL':rsp_terms+=1;total=(total+aq.value)&MASK64
        else:return None
        chain+=aq.chain
    if rsp_terms!=1:return None
    sz=width_bytes or max(1,_mem_width_bits(op,64)//8)
    return (_signed64(total),sz,chain)


def _mem_width_bits(op:str,default:int=64):
    t=(op or "").lower()
    if "byte ptr" in t:return 8
    if "word ptr" in t and "dword ptr" not in t and "qword ptr" not in t:return 16
    if "dword ptr" in t:return 32
    if "qword ptr" in t:return 64
    return default


def _maskw(v:int,w:int):return v & ((1<<w)-1 if w<64 else MASK64)


def _signext(v:int,srcw:int,dstw:int):
    v=_maskw(v,srcw);sgn=1<<(srcw-1)
    if v&sgn:v-=1<<srcw
    return _maskw(v,dstw)


def _eval_static_stack_slot_before_v19(sk:StepsKnowledge,rip:int,slot:int,width:int,depth:int,seen:set,max_back:int=768):
    """MemorySSA-style clobber walk for one canonical RSP-relative location.

    The value proof is still a backward constant proof.  The v22 change is in
    clobber handling: an intervening MemoryDef no longer kills the proof merely
    because its textual destination is indirect.  We first try to canonicalize
    the store to RSP_REL(off,width) and apply interval aliasing.  If static EA
    recovery is not yet possible, an all-hit .trace64 RSP-relative range may be
    used as an explicitly marked *dynamic alias certificate* to continue the
    observed-path proof.  Such a certificate is not silently presented as an
    all-path address proof.
    """
    if depth<0:return None
    key=("slot",rip,slot,width)
    if key in seen:return None
    seen=set(seen);seen.add(key)
    target_sz=max(1,width//8);cur=rip;alias_chain=[]

    def resolve_store(pr:int,ins:str,mn:str,ops:list[str]):
        if not ops or _bracket_expr(ops[0]) is None:return ("none",None)
        _MEMSSA_ALIAS_DIAG_V22["memory_defs_examined"]+=1
        # Fast direct stack slot.
        st=_rsp_slot(ops[0])
        if st is not None:
            sw=max(1,_mem_width_bits(ops[0],64)//8)
            return ("static",(st,sw,[f"{fmt_addr(pr)} direct RSP_REL(0x{st:X},{sw})"]))
        _MEMSSA_ALIAS_DIAG_V22["indirect_stores_seen"]+=1
        q=_static_mem_rsp_range_v22(sk,pr,ops[0],max(1,_mem_width_bits(ops[0],64)//8),depth-1,seen)
        if q is not None:
            _MEMSSA_ALIAS_DIAG_V22["indirect_stores_resolved_rsp_rel"]+=1
            return ("static",q)
        # Dynamic reaching-def/alias evidence from x64dbg EAs. Require every
        # observed execution of this store RIP to have a recorded RSP-relative
        # MemoryDef; otherwise remain conservative.
        dr=_dynamic_store_ranges_rsp_v22(sk,pr)
        if dr is not None:
            _MEMSSA_ALIAS_DIAG_V22["indirect_stores_resolved_dynamic_rsp_rel"]+=1
            return ("dynamic",dr)
        _MEMSSA_ALIAS_DIAG_V22["indirect_stores_remaining_unknown"]+=1
        return ("unknown",None)

    for _ in range(max_back):
        pr=_sequential_predecessor(sk,cur)
        if pr is None:return None
        ins=sk.one_ins(pr) or "";mn,ops=_split_operands(ins)
        if _ins_writes_rsp(ins):
            _CONSTPROP_GUARD_DIAG_V20["stack_slot_clobbered_or_aliased"]+=1
            _MEMSSA_ALIAS_DIAG_V22["rsp_identity_barrier"]+=1
            return None
        if mn in {"call","ret","syscall","sysret","enter","leave","push","pop",
                  "stos","stosb","stosw","stosd","stosq","movs","movsb","movsw","movsd","movsq"}:
            _CONSTPROP_GUARD_DIAG_V20["stack_slot_clobbered_or_aliased"]+=1
            _MEMSSA_ALIAS_DIAG_V22["opaque_memory_barrier"]+=1
            return None

        mode,rng=resolve_store(pr,ins,mn,ops)
        if mode in {"static","dynamic"}:
            if mode=="static":
                off,sz,ch=rng
                overlaps=_ranges_overlap(off,sz,slot,target_sz)
                if not overlaps:
                    _MEMSSA_ALIAS_DIAG_V22["stores_proven_disjoint"]+=1
                    if _bracket_expr(ops[0]) is not None and _rsp_slot(ops[0]) is None:
                        _MEMSSA_ALIAS_DIAG_V22["indirect_stores_proven_disjoint"]+=1
                    alias_chain+=ch[-2:]
                    cur=pr;continue
                _MEMSSA_ALIAS_DIAG_V22["stores_may_alias_target"]+=1
                # Exact MOV definition of the requested bytes can terminate the
                # clobber walk with a value proof.
                if mn=="mov" and len(ops)==2 and off==slot and sz*8>=width:
                    imm=_parse_disasm_int_token(ops[1])
                    if imm is not None:
                        if sz==8 and 0<=imm<=0xffffffff and (imm&0x80000000):imm=_signext(imm,32,64)
                        return StaticConstProofV19(_maskw(imm,width),width,"stack_imm_v22",
                            alias_chain+ch+[f"{fmt_addr(pr)} {ins}"])
                    sa=_GPR_ALIASES.get(ops[1])
                    if sa is not None:
                        q=_const_proof_parent_before_v19(sk,pr,sa[0],depth-1,seen)
                        if q is None or sa[1]<width:return None
                        return StaticConstProofV19(_maskw(q.value,width),width,"stack_reg_v22",
                            alias_chain+ch+q.chain+[f"{fmt_addr(pr)} {ins}"])
                return None
            else:
                # Dynamic ranges are only sufficient to skip this MemoryDef if
                # every observed range is disjoint from the queried slot.
                if all(not _ranges_overlap(off,sz,slot,target_sz) for off,sz,_n in rng):
                    _MEMSSA_ALIAS_DIAG_V22["indirect_stores_proven_disjoint"]+=1
                    alias_chain.append(f"[TRACE_ALIAS] {fmt_addr(pr)} all-hit MemoryDef disjoint from RSP_REL(0x{slot:X},{target_sz})")
                    cur=pr;continue
                _MEMSSA_ALIAS_DIAG_V22["dynamic_store_may_alias_target"]+=1
                return None
        elif mode=="unknown":
            _CONSTPROP_GUARD_DIAG_V20["stack_slot_clobbered_or_aliased"]+=1
            return None

        # Non-MOV explicit memory destinations not recognized above are defs too.
        if ops and _bracket_expr(ops[0]) is not None and mn not in {"cmp","test","bt","lea"}:
            _CONSTPROP_GUARD_DIAG_V20["stack_slot_clobbered_or_aliased"]+=1
            _MEMSSA_ALIAS_DIAG_V22["unclassified_memory_def"]+=1
            return None
        cur=pr
    return None

def _eval_lea_expr_const_v19(sk:StepsKnowledge,rip:int,expr:str,depth:int,seen:set):
    e=(expr or "").replace(" ","").lower()
    if not e or '-' in e:return None
    total=0;chain=[]
    for t in [x for x in e.split('+') if x]:
        m=re.fullmatch(r"([a-z][a-z0-9]*)(?:\*([1248]))?",t)
        if m:
            a=_GPR_ALIASES.get(m.group(1))
            if a is None or a[1] not in (32,64) or a[0]=="rsp":return None
            q=_const_proof_parent_before_v19(sk,rip,a[0],depth-1,seen)
            if q is None:return None
            total=(total+q.value*int(m.group(2) or "1"))&MASK64;chain+=q.chain;continue
        imm=_parse_disasm_int_token(t)
        if imm is None:return None
        total=(total+imm)&MASK64
    return total,chain


def _const_proof_parent_before_v19(sk:StepsKnowledge,rip:int,parent:str,depth:int=10,seen=None,max_back:int=384):
    if depth<0:return None
    seen=set() if seen is None else set(seen)
    key=("reg",rip,parent)
    if key in seen:return None
    ckey=(id(sk),rip,parent,depth)
    if ckey in _CONSTPROOF_CACHE_V19:return _CONSTPROOF_CACHE_V19[ckey]
    seen.add(key)
    wr=_last_parent_writer_before(sk,rip,parent,max_back=max_back)
    if wr is None:return None
    ins=sk.one_ins(wr) or "";mn,ops=_split_operands(ins)
    if not ops:return None
    da=_GPR_ALIASES.get(ops[0])
    if da is None or da[0]!=parent:return None
    w=da[1] if da[1] in (8,16,32,64) else 64
    if w in (8,16):
        _CONSTPROP_GUARD_DIAG_V20["partial_register_writer"]+=1
        return None
    mask=(1<<w)-1 if w<64 else MASK64
    known_width=64
    res=None

    def prior_dst():return _const_proof_parent_before_v19(sk,wr,parent,depth-1,seen,max_back)
    def src_const(op):
        imm=_parse_disasm_int_token(op)
        if imm is not None:return StaticConstProofV19(imm&MASK64,64,"imm",[])
        sa=_GPR_ALIASES.get(op)
        if sa is not None:
            q=_const_proof_parent_before_v19(sk,wr,sa[0],depth-1,seen,max_back)
            if q is not None:return StaticConstProofV19(_maskw(q.value,sa[1]),sa[1],q.source_kind,q.chain)
        slot=_rsp_slot(op)
        if slot is not None:
            return _eval_static_stack_slot_before_v19(sk,wr,slot,_mem_width_bits(op,64),depth-1,seen)
        return None

    if mn=="mov" and len(ops)==2:
        imm=_parse_disasm_int_token(ops[1])
        if imm is not None:res=StaticConstProofV19(imm&mask,known_width,"mov_imm",[f"{fmt_addr(wr)} {ins}"])
        else:
            q=src_const(ops[1])
            if q is not None:res=StaticConstProofV19(_maskw(q.value,w),known_width,"mov_copy_or_stack",q.chain+[f"{fmt_addr(wr)} {ins}"])
    elif mn=="movzx" and len(ops)==2:
        q=src_const(ops[1]);sa=_GPR_ALIASES.get(ops[1]);sw=sa[1] if sa is not None else _mem_width_bits(ops[1],8)
        if q is not None:res=StaticConstProofV19(_maskw(q.value,sw)&mask,known_width,"movzx",q.chain+[f"{fmt_addr(wr)} {ins}"])
    elif mn in {"movsx","movsxd"} and len(ops)==2:
        q=src_const(ops[1]);sa=_GPR_ALIASES.get(ops[1]);sw=sa[1] if sa is not None else _mem_width_bits(ops[1],32)
        if q is not None:res=StaticConstProofV19(_signext(q.value,sw,w),known_width,"signext",q.chain+[f"{fmt_addr(wr)} {ins}"])
    elif mn=="lea" and len(ops)==2:
        q=_eval_lea_expr_const_v19(sk,wr,_bracket_expr(ops[1]) or "",depth-1,seen)
        if q is not None:res=StaticConstProofV19(q[0]&mask,known_width,"lea_const",q[1]+[f"{fmt_addr(wr)} {ins}"])
    elif mn in {"xor","sub"} and len(ops)==2 and ops[0]==ops[1]:
        res=StaticConstProofV19(0,known_width,"zero_idiom",[f"{fmt_addr(wr)} {ins}"])
    elif mn in {"not","neg","inc","dec"} and len(ops)==1:
        q=prior_dst()
        if q is not None:
            v=q.value
            if mn=="not":v=~v
            elif mn=="neg":v=-v
            elif mn=="inc":v=v+1
            else:v=v-1
            res=StaticConstProofV19(v&mask,known_width,mn,q.chain+[f"{fmt_addr(wr)} {ins}"])
    elif mn in {"add","sub","and","or","xor"} and len(ops)==2:
        a=prior_dst();b=src_const(ops[1])
        if a is not None and b is not None:
            av=a.value;bv=b.value
            v={"add":av+bv,"sub":av-bv,"and":av&bv,"or":av|bv,"xor":av^bv}[mn]
            res=StaticConstProofV19(v&mask,known_width,mn,a.chain+b.chain+[f"{fmt_addr(wr)} {ins}"])
    elif mn in {"shl","shr","sar","rol","ror"} and len(ops)==2:
        a=prior_dst();cnt=_parse_disasm_int_token(ops[1])
        if a is not None and cnt is not None:
            bits=w;cnt&=(0x3f if bits==64 else 0x1f);v=a.value&mask
            if cnt:
                if mn=="shl":v=(v<<cnt)&mask
                elif mn=="shr":v=v>>cnt
                elif mn=="sar":
                    sv=v-(1<<bits) if v&(1<<(bits-1)) else v;v=(sv>>cnt)&mask
                elif mn=="rol":v=((v<<cnt)|(v>>(bits-cnt)))&mask
                else:v=((v>>cnt)|(v<<(bits-cnt)))&mask
            res=StaticConstProofV19(v&mask,known_width,mn,a.chain+[f"{fmt_addr(wr)} {ins}"])
    elif mn=="imul" and len(ops)==3:
        b=src_const(ops[1]);imm=_parse_disasm_int_token(ops[2])
        if b is not None and imm is not None:res=StaticConstProofV19((b.value*imm)&mask,known_width,"imul3",b.chain+[f"{fmt_addr(wr)} {ins}"])
    elif mn=="imul" and len(ops)==2:
        a=prior_dst();b=src_const(ops[1])
        if a is not None and b is not None:res=StaticConstProofV19((a.value*b.value)&mask,known_width,"imul2",a.chain+b.chain+[f"{fmt_addr(wr)} {ins}"])

    if res is not None:_CONSTPROOF_CACHE_V19[ckey]=res
    return res


def _prove_static_parent_const_before(sk:StepsKnowledge,rip:int,parent:str,max_back:int=384,depth:int=10,seen=None):
    q=_const_proof_parent_before_v19(sk,rip,parent,depth,set() if seen is None else set(seen),max_back)
    return None if q is None else q.value


def _static_const_proof_detail_v19(sk:StepsKnowledge,rip:int,parent:str):
    q=_const_proof_parent_before_v19(sk,rip,parent,10,set(),384)
    if q is None:return None
    return {"value":q.value,"width":q.width,"source_kind":q.source_kind,"chain":q.chain[-16:]}

def apply_static_modular_constant_materializers_v17(p:Patcher,sk:StepsKnowledge,verify_mode:str,verify_samples:int,verifier:TritonConcreteVerifier):
    """Physically replace only architecturally-proven constant-seed IMULs.

    Trace-stable seeds alone still do not authorize a rewrite. A candidate must
    have a straight-line static constant proof for the seed and dead IMUL flags.
    """
    det=discover_modular_constant_materializers32(sk);applied=0;details=[];vsum=_new_verify_summary();modes=Counter()
    for d in det:
        sv=_prove_static_parent_const_before(sk,d.rip,d.seed_parent)
        if sv is None or (sv&0xFFFFFFFF)!=d.seed_value:
            continue
        if not indexed_flags_dead(sk,d.end):
            details.append({**asdict(d),"applied":False,"static_seed":sv&0xFFFFFFFF,"reason":"IMUL flags not proven dead before a reader"});continue
        size=d.end-d.rip
        try:expected=read_pe_bytes(p.pe,p.work,d.rip,size)
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"static_seed":sv&0xFFFFFFFF,"reason":str(e)});continue
        core=_encode_mov_reg32_imm32(d.dst_parent,d.decoded_value)
        if len(core)>size or p.overlaps(d.rip,size):
            details.append({**asdict(d),"applied":False,"static_seed":sv&0xFFFFFFFF,"reason":"replacement too large or overlaps prior patch"});continue
        c=MacroCandidate(
            name=f"macro_modconst32_static_{d.rip:016X}",kind="MACRO_MODULAR_CONSTANT_MATERIALIZER32_STATIC",
            va=d.rip,end_va=d.end,expected=expected,replacement=core+b"\x90"*(size-len(core)),
            proof=(f"Straight-line static proof fixes {d.seed_parent}.low32=0x{d.seed_value:08X}; "
                   f"therefore IMUL materializes 0x{d.decoded_value:08X}. IMUL flags are dead before any reader."),
            compare_regs=None,compare_flags=False)
        vr=None
        if verify_mode in {"auto","triton"}:
            vr=verifier.verify(c,sk.samples_by_rip.get(d.rip,[]),verify_samples)
            modes[vr.mode]+=1;_accum_verify(vsum,vr)
            if verify_mode=="triton" and not vr.ok:
                details.append({**asdict(d),"applied":False,"static_seed":sv&0xFFFFFFFF,"reason":vr.reason,"verify":asdict(vr)});continue
        p.apply(name=c.name,kind=c.kind,confidence="architectural_static_seed_plus_dead_flags"+("_plus_triton" if vr and vr.ok else ""),
                va=c.va,expected=c.expected,replacement=c.replacement,
                reason=c.proof+(f" Triton GPR/memory validation passed on {vr.samples} sample(s)." if vr and vr.ok else ""),
                trace_hits=sk.rip_hits[d.rip],observed_from="straight-line static constant proof + steps liveness")
        applied+=1
        details.append({**asdict(d),"applied":True,"static_seed":sv&0xFFFFFFFF,"verify":None if vr is None else asdict(vr)})
    _nstatic=0
    for _d in det:
        _sv=_prove_static_parent_const_before(sk,_d.rip,_d.seed_parent)
        if _sv is not None and (_sv&0xFFFFFFFF)==_d.seed_value:_nstatic+=1
    return {"detections":len(det),"statically_proven":_nstatic,
            "applied":applied,"verify_modes":dict(modes),"verify_summary":vsum,"details":details}



# ---------------------------------------------------------------------------
# v18: 64-bit modular materializers + encoded bitselect/address-gate compose
# ---------------------------------------------------------------------------

@dataclass
class ModularConstantMaterializer64Detection:
    mov_rip:int
    rip:int
    end:int
    dst_parent:str
    seed_parent:str
    seed_value:int
    encoded_value:int
    decoded_value:int
    hits:int
    seed_stable_all_hits:bool
    encoded_stable_all_hits:bool
    output_matches_all_hits:bool
    decoded_small32:bool
    relation:str
    expression:str
    verification:dict


def discover_modular_constant_materializers64(sk:StepsKnowledge):
    """Recognize `mov dst64,imm64 ; imul dst64,seed64` materializers.

    The MOV requirement distinguishes deliberate encoded constants from generic
    runtime multiplication.  Every dynamic IMUL hit must have the same seed and
    encoded pre-value, and its observed post-state must equal the low 64 bits of
    the product.  Like the 32-bit family, this is an observed-path proof unless
    the seed itself is later proven architecturally constant.
    """
    out=[]
    for rip,c in sorted(sk.imul2_64_obs.items()):
        if not c or sum(c.values())!=sk.rip_hits[rip]:continue
        ins=sk.one_ins(rip) or ""; mn,ops=_split_operands(ins)
        if mn!="imul" or len(ops)!=2:continue
        da=_GPR_ALIASES.get(ops[0]); sa=_GPR_ALIASES.get(ops[1])
        if da is None or da[1]!=64 or sa is None or sa[1]!=64:continue
        # Require the encoded operand to come from a nearby direct MOV immediate.
        wr=_last_parent_writer_before(sk,rip,da[0],max_back=4)
        if wr is None:continue
        wmn,wops=_split_operands(sk.one_ins(wr) or "")
        if wmn!="mov" or len(wops)!=2:continue
        wa=_GPR_ALIASES.get(wops[0]); imm=_parse_disasm_int_token(wops[1])
        if wa is None or wa[0]!=da[0] or wa[1]!=64 or imm is None:continue
        vals=list(c)
        dps={x[0] for x in vals}; sps={x[1] for x in vals}; encs={x[2] for x in vals}; seeds={x[3] for x in vals}
        exps={x[4] for x in vals}; obs={x[5] for x in vals}; nexts={x[6] for x in vals}
        if len(dps)!=1 or len(sps)!=1 or len(encs)!=1 or len(seeds)!=1:continue
        enc=next(iter(encs)); seed=next(iter(seeds)); dec=next(iter(exps)) if len(exps)==1 else None
        if dec is None or enc!=(imm&MASK64) or any(x[4]!=x[5] for x in vals):continue
        end=next(iter(nexts)) if len(nexts)==1 else (sk.unique_successor(rip) or 0)
        hits=sum(c.values())
        out.append(ModularConstantMaterializer64Detection(
            wr,rip,end,da[0],sa[0],seed,enc,dec,hits,True,True,True,dec<=0xFFFFFFFF,
            f"0x{seed:016X} * 0x{enc:016X} mod 2^64 = 0x{dec:016X}",
            f"{da[0]} = 0x{dec:016X}",
            _verification(True,"all_observed_hits_poststate64",hits,
                          "direct MOV imm64 producer; seed/encoded operand stable and IMUL post-state matches on every observed hit")))
    return out


def summarize_modular64_seed_values(det:list[ModularConstantMaterializer64Detection]):
    by=defaultdict(list)
    for d in det:by[d.seed_value].append(d)
    out=[]
    for seed,xs in sorted(by.items(),key=lambda kv:(-len(kv[1]),kv[0])):
        out.append({
            "seed_value":seed,"detections":len(xs),"dynamic_hits":sum(x.hits for x in xs),
            "seed_parents":sorted({x.seed_parent for x in xs}),
            "small32_detections":sum(1 for x in xs if x.decoded_small32),
            "unique_decoded":len({x.decoded_value for x in xs}),
        })
    return out


@dataclass
class ComplementaryModConst64PairDetection:
    first_rip:int
    second_rip:int
    seed_parent:str
    seed_value:int
    first_dst:str
    second_dst:str
    mask_value:int
    complement_value:int
    distance:int
    hits:int
    relation:str
    verification:dict


def discover_complementary_modconst64_pairs(sk:StepsKnowledge,det64=None,max_instructions:int=8):
    det64=discover_modular_constant_materializers64(sk) if det64 is None else det64
    by_rip={d.rip:d for d in det64}; out=[];seen=set()
    for a in det64:
        cur=a.end
        for dist in range(1,max_instructions+1):
            b=by_rip.get(cur)
            if b is not None and b.seed_value==a.seed_value and b.seed_parent==a.seed_parent:
                if b.decoded_value==((~a.decoded_value)&MASK64):
                    k=(a.rip,b.rip)
                    if k not in seen:
                        seen.add(k);hits=min(a.hits,b.hits)
                        out.append(ComplementaryModConst64PairDetection(
                            a.rip,b.rip,a.seed_parent,a.seed_value,a.dst_parent,b.dst_parent,
                            a.decoded_value,b.decoded_value,dist,hits,
                            f"0x{b.decoded_value:016X} = ~0x{a.decoded_value:016X}",
                            _verification(True,"decoded_complement_identity",2,
                                          "both 64-bit materializers pass all-hit verification and decoded outputs are exact bitwise complements")))
                    break
            nxt=_sequential_successor(sk,cur)
            if nxt is None:break
            cur=nxt
    return out


@dataclass
class Encoded64BitselectBiasDetection:
    start:int
    end:int
    seed_parent:str
    seed_value:int
    mask_materializer_rip:int
    complement_materializer_rip:int
    bias_materializer_rip:int
    mask_value:int
    bias_value:int
    a_parent:str
    b_parent:str
    out_parent:str
    expression:str
    liveout_expression:dict
    verification:dict


def discover_encoded64_bitselect_bias(sk:StepsKnowledge,det64=None,max_span:int=28):
    """Recognize the loop family:

        M = modconst64(seed,K1)
        rcx = ~(A & M)
        ~M = modconst64(seed,K2)
        r9 = ~(B & ~M) & rcx
        BIAS = modconst64(seed,K3)
        r9 += BIAS

    when K2 decodes to ~M.  Exact result:
        r9 = ~BITSELECT64(M, A, B) + BIAS  (mod 2^64)
    while preserving/reporting the original rcx/r8/rax live-outs separately.
    """
    det64=discover_modular_constant_materializers64(sk) if det64 is None else det64
    by_rip={d.rip:d for d in det64}; out=[]; seen=set()
    # Search using the characteristic `and rcx,r8 ; not rcx` anchor.
    for start in sorted(sk.rip_hits):
        if (sk.one_ins(start) or "").lower().replace(" ","")!="andrcx,r8":continue
        n1=_sequential_successor(sk,start)
        if n1 is None or (sk.one_ins(n1) or "").lower().replace(" ","")!="notrcx":continue
        # r8's nearest writer before the anchor must be the first materializer.
        wrm=_last_parent_writer_before(sk,start,"r8",max_back=8)
        first=by_rip.get(wrm)
        if first is None:continue
        cur=_sequential_successor(sk,n1); comp=None; bias=None; mov_r9=None; and_r9=None; not_r9=None; and2=None; add=None
        for _ in range(max_span):
            if cur is None:break
            ins=sk.one_ins(cur) or ""; mn,ops=_split_operands(ins)
            d=by_rip.get(cur)
            if d is not None and d.seed_value==first.seed_value:
                if comp is None and d.dst_parent=="r8" and d.decoded_value==((~first.decoded_value)&MASK64):comp=d
                elif comp is not None and d.dst_parent=="rax":bias=d
            if mn=="mov" and len(ops)==2 and ops[0]=="r9" and ops[1]=="rax":mov_r9=cur
            elif mn=="and" and len(ops)==2 and ops[0]=="r9" and ops[1]=="r8" and mov_r9 is not None:and_r9=cur
            elif mn=="not" and len(ops)==1 and ops[0]=="r9" and and_r9 is not None:not_r9=cur
            elif mn=="and" and len(ops)==2 and ops[0]=="r9" and ops[1]=="rcx" and not_r9 is not None:and2=cur
            elif mn=="add" and len(ops)==2 and ops[0]=="r9" and ops[1]=="rax" and bias is not None and and2 is not None:
                add=cur;break
            cur=_sequential_successor(sk,cur)
        if not all(x is not None for x in (comp,bias,mov_r9,and_r9,not_r9,and2,add)):continue
        end=_sequential_successor(sk,add) or add; k=(start,add)
        if k in seen:continue
        seen.add(k)
        A="rcx_in";B="rax_in";M=first.decoded_value;K=bias.decoded_value
        out.append(Encoded64BitselectBiasDetection(
            start,end,first.seed_parent,first.seed_value,first.rip,comp.rip,bias.rip,M,K,
            "rcx","rax","r9",
            f"r9 = ~BITSELECT64(0x{M:016X}, rcx_in, rax_in) + 0x{K:016X} (mod 2^64)",
            {"rcx":f"~(rcx_in & 0x{M:016X})","r8":f"0x{((~M)&MASK64):016X}","rax":f"0x{K:016X}"},
            _verification(True,"boolean_identity_plus_verified_modconst64",8,
                          "complementary decoded masks reduce the NOT/AND network exactly to complement of bitselect; bias is an independently all-hit verified 64-bit materializer")))
    return out


@dataclass
class SparsePredicateAddressGateDetection:
    cross_rip:int
    address_mul_rip:int
    load_rip:int
    gate_parent:str
    address_parent:str
    base_parent:str
    hits:int
    gate_zero_all_hits:bool
    address_zero_all_hits:bool
    expression:str
    observed_simplification:str
    verification:dict


def discover_sparse_predicate_address_gates(sk:StepsKnowledge,cross=None,max_forward:int=40,max_load_forward:int=16):
    """v19 sparse predicate -> address multiplier -> memory consumer composition."""
    cross=discover_sparse_predicate_cross_products(sk,discover_sparse_predicate_extracts(sk)) if cross is None else cross
    out=[];seen=set()
    for c in cross:
        gate=c.dst_parent;cur=c.end
        for _ in range(max_forward):
            if cur is None:break
            ins=sk.one_ins(cur) or "";mn,ops=_split_operands(ins)
            if is_control_ins(ins):break
            if mn=="imul" and len(ops)==2:
                da=_GPR_ALIASES.get(ops[0]);sa=_GPR_ALIASES.get(ops[1])
                if da is not None and da[1]==64 and sa is not None and sa[1]==64 and sa[0]==gate:
                    obs=sk.imul2_64_obs.get(cur,Counter());total=sum(obs.values())
                    if total==sk.rip_hits[cur] and total>0:
                        gate_zero=all(x[3]==0 for x in obs)
                        addr_zero=all(x[4]==0 and x[5]==0 for x in obs)
                        nxt=_sequential_successor(sk,cur);load=None;base=None
                        for __ in range(max_load_forward):
                            if nxt is None:break
                            jins=sk.one_ins(nxt) or "";imn,iops=_split_operands(jins)
                            if is_control_ins(jins):break
                            if imn=="mov" and len(iops)==2 and _GPR_ALIASES.get(iops[0]) is not None:
                                q=_mem_linear_regs_disp(iops[1])
                                if q is not None:
                                    regs,disp=q
                                    if da[0] in regs:
                                        others=[r for r in regs if r!=da[0]]
                                        if len(others)==1:
                                            load=nxt;base=others[0];break
                            # If address register is overwritten before use, abandon this candidate.
                            if _ins_may_write_parent(jins,da[0]):break
                            nxt=_sequential_successor(sk,nxt)
                        if load is not None:
                            key=(c.start,cur,load)
                            if key not in seen:
                                seen.add(key);out.append(SparsePredicateAddressGateDetection(
                                    c.start,cur,load,gate,da[0],base,total,gate_zero,addr_zero,
                                    f"load [{base} + ({da[0]} * sparse_gate)]",
                                    (f"observed path: gate=0 => {da[0]}=0 => load [{base}]" if gate_zero and addr_zero else "gate remains path-dependent"),
                                    _verification(True,"all_observed_hits_address_gate",total,
                                      "sparse cross-product is exact; address IMUL matches on every hit; zero collapse is path-only unless the predicate is universally zero")))
                            break
            cur=_sequential_successor(sk,cur)
    return out



def apply_static_modular_constant_materializers64_v18(p:Patcher,sk:StepsKnowledge,verify_mode:str,verify_samples:int,verifier:TritonConcreteVerifier):
    """Collapse MOV-imm64 + IMUL when the seed is statically constant.

    The all-hit detector establishes the observed decoded value.  Physical
    rewriting additionally requires a straight-line architectural constant proof
    for the seed, unique entry through the MOV, and dead IMUL flags.
    """
    det=discover_modular_constant_materializers64(sk);applied=0;details=[];vsum=_new_verify_summary();modes=Counter()
    for d in det:
        if d.dst_parent==d.seed_parent:
            details.append({**asdict(d),"applied":False,"reason":"dst aliases seed"});continue
        sv=_prove_static_parent_const_before(sk,d.rip,d.seed_parent)
        if sv is None or (sv&MASK64)!=d.seed_value:
            continue
        if _sequential_predecessor(sk,d.rip)!=d.mov_rip or not sk.all_hits_go(d.mov_rip,d.rip) or sk.rip_hits[d.mov_rip]!=sk.rip_hits[d.rip]:
            details.append({**asdict(d),"applied":False,"static_seed":sv&MASK64,"reason":"MOV->IMUL is not a unique all-hit entry chain"});continue
        if not indexed_flags_dead(sk,d.end):
            details.append({**asdict(d),"applied":False,"static_seed":sv&MASK64,"reason":"IMUL flags not proven dead before a reader"});continue
        size=d.end-d.mov_rip
        try:expected=read_pe_bytes(p.pe,p.work,d.mov_rip,size)
        except PatchError as e:
            details.append({**asdict(d),"applied":False,"static_seed":sv&MASK64,"reason":str(e)});continue
        core=(_encode_mov_reg32_imm32(d.dst_parent,d.decoded_value)
              if d.decoded_value<=0xFFFFFFFF else _encode_mov_reg64_imm64(d.dst_parent,d.decoded_value))
        if len(core)>size or p.overlaps(d.mov_rip,size):
            details.append({**asdict(d),"applied":False,"static_seed":sv&MASK64,"reason":"replacement too large or overlaps prior patch"});continue
        c=MacroCandidate(
            name=f"macro_modconst64_static_{d.mov_rip:016X}",kind="MACRO_MODULAR_CONSTANT_MATERIALIZER64_STATIC",
            va=d.mov_rip,end_va=d.end,expected=expected,replacement=core+b"\x90"*(size-len(core)),
            proof=(f"Unique MOV-imm64 -> IMUL chain; straight-line proof fixes {d.seed_parent}=0x{d.seed_value:016X}, "
                   f"so the pair materializes 0x{d.decoded_value:016X}. IMUL flags are dead."),
            compare_regs=None,compare_flags=False)
        vr=None
        if verify_mode in {"auto","triton"}:
            vr=verifier.verify(c,sk.samples_by_rip.get(d.mov_rip,[]),verify_samples)
            modes[vr.mode]+=1;_accum_verify(vsum,vr)
            if verify_mode=="triton" and not vr.ok:
                details.append({**asdict(d),"applied":False,"static_seed":sv&MASK64,"reason":vr.reason,"verify":asdict(vr)});continue
        p.apply(name=c.name,kind=c.kind,confidence="architectural_static_seed64_plus_dead_flags"+("_plus_triton" if vr and vr.ok else ""),
                va=c.va,expected=c.expected,replacement=c.replacement,
                reason=c.proof+(f" Triton GPR/memory validation passed on {vr.samples} sample(s)." if vr and vr.ok else ""),
                trace_hits=sk.rip_hits[d.rip],observed_from="all-hit modconst64 + straight-line static constant proof + liveness")
        applied+=1;details.append({**asdict(d),"applied":True,"static_seed":sv&MASK64,"verify":None if vr is None else asdict(vr)})
    nstatic=0
    for d in det:
        sv=_prove_static_parent_const_before(sk,d.rip,d.seed_parent)
        if sv is not None and (sv&MASK64)==d.seed_value:nstatic+=1
    return {"detections":len(det),"statically_proven":nstatic,"applied":applied,
            "verify_modes":dict(modes),"verify_summary":vsum,"details":details}


def _v22_static_seed_authorized(q:StaticConstProofV19):
    """True when the constant proof used no dynamic alias certificate.

    This is still a straight-line proof rooted in the recovered executed CFG,
    not a whole-program theorem.  The important v22 distinction is that memory
    aliasing and the value expression were solved statically; trace-only alias
    skips remain visibly marked and are not authorized unless explicitly opted in.
    """
    return q is not None and bool(q.chain) and not any('[TRACE_ALIAS]' in x for x in q.chain)


def apply_static_modular_constant_materializers_v19(p:Patcher,sk:StepsKnowledge,verify_mode:str,verify_samples:int,verifier:TritonConcreteVerifier,allow_trace_patch:bool=False):
    det=discover_modular_constant_materializers32(sk);applied=0;details=[];modes=Counter();vsum=_new_verify_summary();diag=Counter()
    for d in det:
        q=_const_proof_parent_before_v19(sk,d.rip,d.seed_parent,10,set(),384)
        if q is None:diag["seed_unproven"]+=1;continue
        if (q.value&0xffffffff)!=d.seed_value:diag["seed_value_mismatch"]+=1;continue
        diag["seed_path_proven"]+=1;diag[f"proof:{q.source_kind}"]+=1
        strict_v22=_v22_static_seed_authorized(q)
        if not strict_v22 and not allow_trace_patch:
            diag["seed_path_dependent"]+=1
            continue
        if strict_v22:diag["patch_authorized_static_rsp_alias"]+=1
        else:diag["patch_authorized_experimental"]+=1
        if not indexed_flags_dead(sk,d.end):diag["flags_live_or_ambiguous"]+=1;continue
        diag["flags_dead"]+=1
        size=d.end-d.rip
        try:expected=read_pe_bytes(p.pe,p.work,d.rip,size)
        except PatchError as e:diag["pe_read_fail"]+=1;continue
        core=_encode_mov_reg32_imm32(d.dst_parent,d.decoded_value)
        if len(core)>size:diag["replacement_too_large"]+=1;continue
        if p.overlaps(d.rip,size):diag["overlap"]+=1;continue
        c=MacroCandidate(name=f"macro_modconst32_static_v19_{d.rip:016X}",kind="MACRO_MODULAR_CONSTANT_MATERIALIZER32_STATIC",
            va=d.rip,end_va=d.end,expected=expected,replacement=core+b"\x90"*(size-len(core)),
            proof=(f"v20 observed-path constant propagation fixes {d.seed_parent}.low32=0x{d.seed_value:08X}; IMUL therefore materializes 0x{d.decoded_value:08X}; IMUL flags are dead. Proof chain: {' -> '.join(q.chain[-8:])}"),compare_regs=None,compare_flags=False)
        vr=None
        if verify_mode in {"auto","triton"}:
            vr=verifier.verify(c,sk.samples_by_rip.get(d.rip,[]),verify_samples);modes[vr.mode]+=1;_accum_verify(vsum,vr)
            if verify_mode=="triton" and not vr.ok:diag["triton_fail"]+=1;continue
        p.apply(name=c.name,kind=c.kind,confidence=("v22_linear_static_rsp_alias_seed_plus_dead_flags" if strict_v22 else "trace_guided_constprop_seed_plus_dead_flags")+("_plus_triton" if vr and vr.ok else ""),va=c.va,expected=c.expected,replacement=c.replacement,
            reason=c.proof+(f" Triton passed {vr.samples} sample(s)." if vr and vr.ok else ""),trace_hits=sk.rip_hits[d.rip],observed_from=("v22 static RSP-alias const-prop + trace CFG liveness" if strict_v22 else "v22 trace-guided const-prop (experimental authorization)"))
        applied+=1;diag["applied"]+=1;details.append({**asdict(d),"applied":True,"static_seed":q.value&0xffffffff,"const_proof":{"source_kind":q.source_kind,"chain":q.chain[-16:]},"verify":None if vr is None else asdict(vr)})
    return {"detections":len(det),"path_proven":diag["seed_path_proven"],"statically_proven":diag["patch_authorized_static_rsp_alias"],"flags_dead_after_proof":diag["flags_dead"],"applied":applied,"diagnostics":{**dict(diag),**dict(_CONSTPROP_GUARD_DIAG_V20)},"verify_modes":dict(modes),"verify_summary":vsum,"details":details}


def apply_static_modular_constant_materializers64_v19(p:Patcher,sk:StepsKnowledge,verify_mode:str,verify_samples:int,verifier:TritonConcreteVerifier,allow_trace_patch:bool=False):
    det=discover_modular_constant_materializers64(sk);applied=0;details=[];modes=Counter();vsum=_new_verify_summary();diag=Counter()
    for d in det:
        q=_const_proof_parent_before_v19(sk,d.rip,d.seed_parent,10,set(),384)
        if q is None:diag["seed_unproven"]+=1;continue
        if (q.value&MASK64)!=d.seed_value:diag["seed_value_mismatch"]+=1;continue
        diag["seed_path_proven"]+=1;diag[f"proof:{q.source_kind}"]+=1
        strict_v22=_v22_static_seed_authorized(q)
        if not strict_v22 and not allow_trace_patch:
            diag["seed_path_dependent"]+=1
            continue
        if strict_v22:diag["patch_authorized_static_rsp_alias"]+=1
        else:diag["patch_authorized_experimental"]+=1
        if _sequential_predecessor(sk,d.rip)!=d.mov_rip or not sk.all_hits_go(d.mov_rip,d.rip) or sk.rip_hits[d.mov_rip]!=sk.rip_hits[d.rip]:diag["nonunique_mov_imul_chain"]+=1;continue
        if not indexed_flags_dead(sk,d.end):diag["flags_live_or_ambiguous"]+=1;continue
        diag["flags_dead"]+=1
        size=d.end-d.mov_rip
        try:expected=read_pe_bytes(p.pe,p.work,d.mov_rip,size)
        except PatchError:diag["pe_read_fail"]+=1;continue
        core=(_encode_mov_reg32_imm32(d.dst_parent,d.decoded_value) if d.decoded_value<=0xffffffff else _encode_mov_reg64_imm64(d.dst_parent,d.decoded_value))
        if len(core)>size:diag["replacement_too_large"]+=1;continue
        if p.overlaps(d.mov_rip,size):diag["overlap"]+=1;continue
        c=MacroCandidate(name=f"macro_modconst64_static_v19_{d.mov_rip:016X}",kind="MACRO_MODULAR_CONSTANT_MATERIALIZER64_STATIC",
            va=d.mov_rip,end_va=d.end,expected=expected,replacement=core+b"\x90"*(size-len(core)),
            proof=(f"v20 observed-path constant propagation fixes {d.seed_parent}=0x{d.seed_value:016X}; MOV-encoded+IMUL therefore materializes 0x{d.decoded_value:016X}; flags dead. Proof chain: {' -> '.join(q.chain[-8:])}"),compare_regs=None,compare_flags=False)
        vr=None
        if verify_mode in {"auto","triton"}:
            vr=verifier.verify(c,sk.samples_by_rip.get(d.mov_rip,[]),verify_samples);modes[vr.mode]+=1;_accum_verify(vsum,vr)
            if verify_mode=="triton" and not vr.ok:diag["triton_fail"]+=1;continue
        p.apply(name=c.name,kind=c.kind,confidence=("v22_linear_static_rsp_alias_seed64_plus_dead_flags" if strict_v22 else "trace_guided_constprop_seed64_plus_dead_flags")+("_plus_triton" if vr and vr.ok else ""),va=c.va,expected=c.expected,replacement=c.replacement,
            reason=c.proof+(f" Triton passed {vr.samples} sample(s)." if vr and vr.ok else ""),trace_hits=sk.rip_hits[d.rip],observed_from=("v22 static RSP-alias const-prop + trace CFG liveness" if strict_v22 else "v22 trace-guided const-prop (experimental authorization)"))
        applied+=1;diag["applied"]+=1;details.append({**asdict(d),"applied":True,"static_seed":q.value&MASK64,"const_proof":{"source_kind":q.source_kind,"chain":q.chain[-16:]},"verify":None if vr is None else asdict(vr)})
    return {"detections":len(det),"path_proven":diag["seed_path_proven"],"statically_proven":diag["patch_authorized_static_rsp_alias"],"flags_dead_after_proof":diag["flags_dead"],"applied":applied,"diagnostics":{**dict(diag),**dict(_CONSTPROP_GUARD_DIAG_V20)},"verify_modes":dict(modes),"verify_summary":vsum,"details":details}


def _prove_store_written_const_v22(sk:StepsKnowledge,writer_rip:int,target_off:int,width:int=64):
    """Prove the value written by one reaching MemoryDef when the writer is simple.

    Address identity may be established either statically (preferred) or by the
    all-hit RSP-relative write records from trace64.  The *value* itself must be
    proven from instruction semantics / constant propagation, never copied from
    MemoryAccessNewData alone.
    """
    ins=sk.one_ins(writer_rip) or "";mn,ops=_split_operands(ins)
    if mn!="mov" or len(ops)!=2 or _bracket_expr(ops[0]) is None:return None
    sz=max(1,_mem_width_bits(ops[0],64)//8)
    static=_static_mem_rsp_range_v22(sk,writer_rip,ops[0],sz,12,set())
    addr_mode="static"
    if static is not None:
        off,ssz,achain=static
        if off!=target_off or ssz*8<width:return None
    else:
        dr=_dynamic_store_ranges_rsp_v22(sk,writer_rip)
        if dr is None or any(off!=target_off or dsz*8<width for off,dsz,_n in dr):return None
        achain=[f"[TRACE_ALIAS] {fmt_addr(writer_rip)} all-hit writer targets RSP_REL(0x{target_off:X})"]
        addr_mode="dynamic"
    imm=_parse_disasm_int_token(ops[1])
    if imm is not None:
        if sz==8 and 0<=imm<=0xffffffff and (imm&0x80000000):imm=_signext(imm,32,64)
        return StaticConstProofV19(_maskw(imm,width),width,f"memorydef_{addr_mode}_imm",achain+[f"{fmt_addr(writer_rip)} {ins}"])
    sa=_GPR_ALIASES.get(ops[1])
    if sa is None or sa[1]<width:return None
    q=_const_proof_parent_before_v19(sk,writer_rip,sa[0],12,set(),768)
    if q is None:return None
    return StaticConstProofV19(_maskw(q.value,width),width,f"memorydef_{addr_mode}_reg",achain+q.chain+[f"{fmt_addr(writer_rip)} {ins}"])


def apply_macro_imul_proven_one_memory_v22(p:Patcher,sk:StepsKnowledge):
    """Physically canonicalize IMUL r64,[RSP-relative slot] when the slot is 1.

    Evidence stack:
      1) trace64 MemoryUse reads the same RSP-relative 8-byte location as 1 on
         every observed hit;
      2) dynamic MemorySSA identifies the clobbering MemoryDef(s);
      3) each reaching writer's *value expression* is statically proven to 1;
      4) the replacement IMUL r64,r64,1 preserves the architectural result and
         the defined IMUL flags CF/OF, while removing only the redundant load.

    This pass is intentionally generic; 14304DD36 is merely the regression test.
    """
    det=[];applied=0;diag=Counter()
    for rip in sorted(sk.ins_by_rip):
        ins=sk.one_ins(rip) or "";mn,ops=_split_operands(ins)
        if mn!="imul" or len(ops)!=2:continue
        da=_GPR_ALIASES.get(ops[0])
        if da is None or da[1]!=64 or _bracket_expr(ops[1]) is None:continue
        diag["candidates"]+=1
        static_range=_static_mem_rsp_range_v22(sk,rip,ops[1],8,12,set())
        direct_slot=_rsp_slot(ops[1])
        if static_range is not None:
            off,sz,addr_chain=static_range
        elif direct_slot is not None:
            off,sz,addr_chain=direct_slot,8,[f"{fmt_addr(rip)} direct RSP_REL(0x{direct_slot:X},8)"]
        else:
            diag["source_ea_unproven"]+=1;continue
        reads=sk.mem_reads_rsp.get(rip) or Counter()
        if not reads or sum(reads.values())!=sk.rip_hits[rip]:
            diag["trace_read_not_all_hits"]+=1;continue
        # The instruction has one explicit qword memory source; require the
        # concrete EA/value to agree on every hit.
        rows=[];bad=False
        for (roff,rsz,val,wrip,widx),n in reads.items():
            if roff!=off or rsz!=8 or val!=1:
                bad=True;break
            rows.append((wrip,widx,n))
        if bad:
            diag["trace_not_one_or_ea_mismatch"]+=1;continue
        diag["trace_one_all_hits"]+=1
        if any(wrip is None for wrip,_widx,_n in rows):
            diag["live_on_entry_writer"]+=1;continue
        writers=sorted({wrip for wrip,_widx,_n in rows if wrip is not None})
        writer_proofs=[];all_one=True
        for wrip in writers:
            q=_prove_store_written_const_v22(sk,wrip,off,64)
            if q is None or q.value!=1:
                all_one=False;break
            writer_proofs.append((wrip,q))
        if not all_one:
            diag["writer_value_not_proven_one"]+=1;continue
        diag["writer_value_proven_one"]+=1
        end=_sequential_successor(sk,rip)
        if end is None:
            diag["nonsequential_consumer"]+=1;continue
        size=end-rip
        core=_encode_imul_reg64_self_imm8(da[0],1)
        if len(core)>size:
            diag["replacement_too_large"]+=1;continue
        if p.overlaps(rip,size):
            diag["overlap"]+=1;continue
        try:expected=read_pe_bytes(p.pe,p.work,rip,size)
        except PatchError:
            diag["pe_read_fail"]+=1;continue
        trace_guided=any(any('[TRACE_ALIAS]' in x for x in q.chain) for _w,q in writer_proofs)
        proof_lines=[]
        for wrip,q in writer_proofs:
            proof_lines.append(f"MemoryDef {fmt_addr(wrip)} -> CONST(1) via {q.source_kind}")
        replacement=core+b"\x90"*(size-len(core))
        confidence=("trace64_memoryssa_reaching_def_plus_static_writer_value" if trace_guided
                    else "static_rsp_reaching_def_plus_trace64_confirmation")
        p.apply(name=f"macro_imul_proven_one_memory_{rip:016X}",kind="MACRO_IMUL_PROVEN_ONE_MEMORY",
                confidence=confidence,va=rip,expected=expected,replacement=replacement,
                reason=(f"MemoryUse at {fmt_addr(rip)} reads RSP_REL(0x{off:X},8)=1 on all {sk.rip_hits[rip]} observed hit(s); "
                        + "; ".join(proof_lines)
                        + ". Rewrite IMUL r64,[slot] -> IMUL r64,r64,1 preserves the register result and defined IMUL CF/OF semantics; undefined arithmetic flags are not used as an equivalence obligation."),
                trace_hits=sk.rip_hits[rip],observed_from="trace64 MemoryUse/MemoryDef + RSP interval alias + static writer value")
        applied+=1;diag["applied"]+=1
        det.append({"rip":rip,"ins":ins,"rsp_offset":off,"hits":sk.rip_hits[rip],"writers":[{"rip":w,"proof":q.chain[-12:],"source_kind":q.source_kind} for w,q in writer_proofs],"trace_guided_alias":trace_guided,"applied":True})
    return {"detections":diag["writer_value_proven_one"],"applied":applied,"diagnostics":dict(diag),"details":det}


def discover_semantic_macros_v17(sk:StepsKnowledge,verify_samples:int=16):
    groups=discover_semantic_macros_v16(sk,verify_samples)
    modular=discover_modular_constant_materializers32(sk)
    rotcomp=discover_rotate_materialize_complement64(sk)
    rspcomp=discover_modconst_rsp_derivations(sk,modular)
    mod64=discover_modular_constant_materializers64(sk)
    comp64=discover_complementary_modconst64_pairs(sk,mod64)
    bitbias=discover_encoded64_bitselect_bias(sk,mod64)
    addrgates=discover_sparse_predicate_address_gates(sk)
    groups["rotate_materialize_complement64"]={"detections":len(rotcomp),"details":[asdict(x) for x in rotcomp]}
    groups["modconst_rsp_derivation"]={
        "detections":len(rspcomp),
        "by_kind":dict(Counter(x.use_kind for x in rspcomp)),
        "pointer_semantics_proven":sum(1 for x in rspcomp if x.pointer_semantics_proven),
        "details":[asdict(x) for x in rspcomp],
    }
    groups["modular_constant_materializer32"]["seed_value_groups"]=summarize_modular_seed_values(modular)
    groups["modular_constant_materializer64"]={
        "detections":len(mod64),"seed_value_groups":summarize_modular64_seed_values(mod64),
        "details":[asdict(x) for x in mod64],
    }
    groups["complementary_modconst64_pair"]={"detections":len(comp64),"details":[asdict(x) for x in comp64]}
    groups["encoded64_bitselect_bias"]={"detections":len(bitbias),"details":[asdict(x) for x in bitbias]}
    groups["sparse_predicate_address_gate"]={
        "detections":len(addrgates),
        "zero_all_hits":sum(1 for x in addrgates if x.gate_zero_all_hits and x.address_zero_all_hits),
        "details":[asdict(x) for x in addrgates],
    }
    groups["classification"]["exact_composed_macros"]=["ROTATE_MATERIALIZE_COMPLEMENT64","ENCODED64_BITSELECT_BIAS"]
    groups["classification"]["trace_verified_materializers"].append("MODULAR_CONSTANT_MATERIALIZER64")
    groups["classification"]["trace_verified_compositions"]=["MODCONST_RSP_DERIVATION","SPARSE_PREDICATE_ADDRESS_GATE"]
    groups["verification_summary"]=_semantic_verify_summary(groups)
    groups["policy"]=("v20 keeps backward observed-path constant propagation for discovery, but does NOT treat it as all-path static proof by default; stack/alias and partial-register guardrails are conservative. It retains stronger stack-address composition, sparse address-gate composition, verified 64-bit modular materializers, and exact "
                      "~BITSELECT+bias identity. Sparse predicate address gates are path-sensitive: gate==0 on all observed hits is an "
                      "annotation, never a universal patch. Trace-stable modular seeds remain report-only unless statically proven.")
    return groups

def main():
    ap=argparse.ArgumentParser(description="v23: semantic fact pipeline and cascading indirect-target resolver over the v22 patcher")
    ap.add_argument("--input",default="target_driver_original.sys")
    ap.add_argument("--output",default="target_driver.sys")
    ap.add_argument("--jumps",default="new_jumps.log")
    ap.add_argument("--steps",default="steps_full.log",help="legacy textual steps log")
    ap.add_argument("--trace64",default=None,help="preferred x64dbg every-step .trace64; replaces --steps and --jumps")
    ap.add_argument("--require-trace64",action="store_true",
                    help="falha sem --trace64; impede execução definitiva baseada apenas em steps")
    ap.add_argument("--phase15i-report",default=None,
                    help="Phase 1.5-I JSON; imports static image CONSTs and stack INPUT facts")
    ap.add_argument("--report",default="target_driver.patch_report.json")
    ap.add_argument("--force",action="store_true",help="enable trace/steps-derived generalized rewrites")
    ap.add_argument("--dry-run",action="store_true")
    ap.add_argument("--verify",choices=("auto","triton","structural","off"),default="auto",
                    help="macro verification: auto uses Triton when available; triton requires it; structural/off never require it")
    ap.add_argument("--allow-trace-constprop-patches",action="store_true",
                    help="EXPERIMENTAL only: allow MODCONST physical rewrites from observed-path const-prop. Default keeps them report-only.")
    ap.add_argument("--verify-samples",type=int,default=16,
                    help="max concrete trace states per macro for Triton differential validation")
    args=ap.parse_args()
    if args.require_trace64 and not args.trace64:
        raise PatchError("--require-trace64 exige --trace64")

    src=Path(args.input);dst=Path(args.output);jp=Path(args.jumps);sp=Path(args.trace64) if args.trace64 else Path(args.steps);rp=Path(args.report)
    if src.resolve()==dst.resolve():raise PatchError("input and output must differ")
    original=src.read_bytes();pe=parse_pe(original);p=Patcher(original,pe)
    print(f"[PE] input       {src}\n[PE] output      {dst}\n[PE] image base  {fmt_addr(pe.image_base)}\n[PE] image size  0x{pe.size_of_image:X}\n[PE] sections    {len(pe.sections)}\n[PE] sha256      {sha256(original)}\n")

    jk=None;sk=None;skip_map={};macro_stats=None;indirect_mba_stats=None;boolean_xor_stats=None;demorgan_rotate_stats=None;contradictory_stats=None;bool_scale_stats=None;small_domain_stats=None;packed_field_stats=None;semantic_v16_stats=None;affine32_patch_stats=None;xnor64_patch_stats=None;static_modconst_patch_stats=None;static_modconst64_patch_stats=None;memory_one_patch_stats=None;t_index=None;t_skip=None
    semantic_facts=SemanticFactEngine(); semantic_v23_targets=[]
    phase15i_imported=0
    if args.phase15i_report:
        phase15i_path=Path(args.phase15i_report)
        if not phase15i_path.exists():
            raise PatchError(f"--phase15i-report not found: {phase15i_path}")
        phase15i_imported=semantic_facts.ingest_phase15i_report(
            json.loads(phase15i_path.read_text(encoding="utf-8"))
        )
        print(f"[FACTS] Phase 1.5-I imported={phase15i_imported} source={phase15i_path}")
    semantic_v23_summary={
        "facts_imported_from_phase15i":phase15i_imported,
        "facts_imported_from_v22":0,
        "facts":semantic_facts.facts_snapshot(),
        "engine":semantic_facts.snapshot(),
        "resolved_indirect_targets":[],
        "physical_patches_authorized":0,
        "policy":"V23 facts and generic targets are report-only until global commit integration",
    }
    if args.force:
        if not sp.exists():raise PatchError(f"--force requires trace input {sp}")
        if args.trace64:
            jk=_trace64_control_events(sp)
            print(f"[TRACE64] control-events={len(jk.events)} call-ret={len(jk.call_chains)} unique/{sum(v[2] for v in jk.call_chains.values())} hits; new_jumps.log not used")
        else:
            if not jp.exists():raise PatchError(f"legacy --force requires {jp}")
            jk=load_jumps(jp)
            print(f"[JUMPS] events={len(jk.events)} call-ret={len(jk.call_chains)} unique/{sum(v[2] for v in jk.call_chains.values())} hits")
        _CONSTPROOF_CACHE_V19.clear(); _ADDRPROOF_CACHE_V22.clear(); _CONSTPROP_GUARD_DIAG_V20.clear(); _MEMSSA_ALIAS_DIAG_V22.clear()
        t0=time.perf_counter()
        sk=load_steps(sp,jk,max_samples_per_rip=max(1,args.verify_samples))
        t_index=time.perf_counter()-t0
        t1=time.perf_counter()
        skip_map=build_spray_skip_map(sk)
        t_skip=time.perf_counter()-t1
        print(f"[STEPS] steps={sk.total} unique-rips={len(sk.rip_hits)} transitions={len(sk.transitions)}")
        if args.trace64 and _TRACE64_STATS:
            print(f"[TRACE64] threads={_TRACE64_STATS.get('threads')} mem-accesses={_TRACE64_STATS.get('memory_accesses')} changed-mem={_TRACE64_STATS.get('changed_memory_accesses')} unique-disasm={_TRACE64_STATS.get('unique_disassemblies')}")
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
        demorgan_rotate_stats=apply_macro_demorgan_rotate64(p,sk,args.verify,args.verify_samples,verifier)
        indirect_mba_stats=apply_macro_indirect_target_mba(p,jk,sk,args.verify,args.verify_samples,verifier)
        imported_facts=semantic_facts.ingest_v22_const_facts(sk.const_facts) if sk.const_facts else 0
        target_resolver=IndirectTargetResolver(semantic_facts)
        for detail in indirect_mba_stats.get("details",[]):
            observed=detail.get("observed_target")
            jmp_rip=detail.get("jmp_rip")
            if not isinstance(observed,int) or not isinstance(jmp_rip,int):
                continue
            subject=f"jmp@0x{jmp_rip:X}"
            def stack_read(rip, slot):
                for (offset, size, value, writer_rip, writer_idx), count in (sk.mem_reads_rsp.get(rip) or {}).items():
                    if offset == slot:
                        return {"rip":rip, "rsp_slot":offset, "size":size,
                                "value":value, "writer_rip":writer_rip,
                                "writer_idx":writer_idx, "hits":count}
                return None
            source_read=stack_read(detail["start"], detail["source_slot"])
            a_fact=sk.const_facts.get(detail["and_a_rip"], "rax") if sk.const_facts else None
            t_fact=sk.const_facts.get(detail["not_r10_rip"], "r10") if sk.const_facts else None
            semantic_facts.add_fact(
                FactKind.TARGET, subject, observed,
                ProofLevel.TRACE_CORROBORATED, "v22:INDIRECT_TARGET_MBA",
                rip=jmp_rip, hits=detail.get("target_hits",0),
                metadata={"v22_applied":bool(detail.get("applied"))},
            )
            resolved=target_resolver.resolve(jmp_rip, subject=subject)
            if resolved is not None:
                semantic_v23_targets.append({
                    "source_rip":resolved.source_rip,
                    "target":resolved.target,
                    "expression":resolved.expression,
                    "method":resolved.method,
                    "proof":resolved.proof.value,
                    "trace_hits":resolved.trace_hits,
                    "provenance":{
                        "target_expression":detail.get("target_expr"),
                        "simplified_trace_expression":detail.get("simplified_trace_expr"),
                        "source_read":source_read,
                        "source_fact":None if t_fact is None else {
                            "rip":t_fact.rip,"parent":t_fact.parent,
                            "value":t_fact.value,"hits":t_fact.hits,
                            "proof":t_fact.proof,"provenance":t_fact.provenance,
                        },
                        "a_fact":None if a_fact is None else {
                            "rip":a_fact.rip,"parent":a_fact.parent,
                            "value":a_fact.value,"hits":a_fact.hits,
                            "proof":a_fact.proof,"provenance":a_fact.provenance,
                        },
                        "promotion_blockers":[
                            "source stack value is trace-derived",
                            "A == 0 is all-hit observed, not all-path static proof",
                        ],
                    },
                })
        semantic_v23_summary={
            "facts_imported_from_phase15i":phase15i_imported,
            "facts_imported_from_v22":imported_facts,
            "facts":semantic_facts.facts_snapshot(),
            "engine":semantic_facts.snapshot(),
            "resolved_indirect_targets":semantic_v23_targets,
            "physical_patches_authorized":0,
            "policy":"V23 facts and generic targets are report-only until global commit integration",
        }
        boolean_xor_stats=apply_macro_boolean_xor_demorgan(p,sk,args.verify,args.verify_samples,verifier)
        contradictory_stats=apply_macro_contradictory_sign_zero(p,sk)
        bool_scale_stats=apply_macro_bool_scale_redundant_masks(p,sk)
        small_domain_det=discover_small_byte_domains(sk)
        small_domain_stats={"detections":len(small_domain_det),"details":[asdict(x) for x in small_domain_det]}
        packed_field_det=discover_packed_field_extracts(sk)
        packed_field_stats={"detections":len(packed_field_det),"details":[asdict(x) for x in packed_field_det]}
        semantic_v16_stats=discover_semantic_macros_v17(sk,args.verify_samples)
        # v17 preserves the v16 exact rewrites and additionally promotes only modular
        # materializers whose seed is proven constant on the unique straight-line
        # path and whose IMUL flags are dead before any reader.
        affine32_patch_stats=apply_macro_affine_mba_add32_v16(p,sk)
        xnor64_patch_stats=apply_macro_demorgan_xnor64_v16(p,sk)
        # v22: a real MemorySSA-backed physical rewrite.  This is deliberately
        # before MODCONST so its diagnostics are visible even if later passes
        # retain conservative patch authorization.
        memory_one_patch_stats=apply_macro_imul_proven_one_memory_v22(p,sk)
        static_modconst_patch_stats=apply_static_modular_constant_materializers_v19(p,sk,args.verify,args.verify_samples,verifier,args.allow_trace_constprop_patches)
        static_modconst64_patch_stats=apply_static_modular_constant_materializers64_v19(p,sk,args.verify,args.verify_samples,verifier,args.allow_trace_constprop_patches)
        semantic_v16_stats["physical_patches"]=(affine32_patch_stats.get("applied",0)+xnor64_patch_stats.get("applied",0)+(memory_one_patch_stats or {}).get("applied",0)+static_modconst_patch_stats.get("applied",0)+static_modconst64_patch_stats.get("applied",0))
        semantic_v16_stats["physical_patch_stats"]={"affine_mba_add32":affine32_patch_stats,"demorgan_xnor64":xnor64_patch_stats,"imul_proven_one_memory":memory_one_patch_stats,"static_modconst32":static_modconst_patch_stats,"static_modconst64":static_modconst64_patch_stats}
        macro_stats["memoryssa_v22"]={"dynamic":dict(sk.memssa_stats),"alias":dict(_MEMSSA_ALIAS_DIAG_V22),"imul_proven_one_memory":memory_one_patch_stats}
        macro_stats["const_fact_index"]=(sk.const_facts.summary() if sk.const_facts else {"facts":0})
        dead_tests=apply_macro_dead_test_zero(p,jk,sk,skip_map)
        macro_stats["dead_test_zero_applied"]=dead_tests
        macro_stats["demorgan_rotate64"]=demorgan_rotate_stats
        macro_stats["indirect_target_mba"]=indirect_mba_stats
        macro_stats["boolean_xor_networks"]=boolean_xor_stats
        macro_stats["contradictory_sign_zero"]=contradictory_stats
        macro_stats["bool_scale_mask_identity"]=bool_scale_stats
        macro_stats["small_byte_domains_report_only"]=small_domain_stats
        macro_stats["packed_field_extracts_report_only"]=packed_field_stats
        macro_stats["semantic_v20_report_only"]=semantic_v16_stats
        print(f"[MACRO] def/overwrite candidates={macro_stats['candidates']} applied={macro_stats['applied']} dead-test-zero={dead_tests}")
        print(f"[MACRO] DeMorgan-rotate64 detections={demorgan_rotate_stats['detections']} applied={demorgan_rotate_stats['applied']}")
        if demorgan_rotate_stats.get("applied_kinds"):
            print("[MACRO] DeMorgan-rotate64 by kind: "+", ".join(f"{k}={v}" for k,v in sorted(demorgan_rotate_stats["applied_kinds"].items())))
        print(f"[MACRO] indirect-target-MBA detections={indirect_mba_stats['detections']} applied={indirect_mba_stats['applied']} direct-edges={indirect_mba_stats['direct_edges']}")
        print(f"[MACRO] boolean-XOR detections={boolean_xor_stats['detections']} applied={boolean_xor_stats['applied']} contradictory-zero detections={contradictory_stats['detections']} applied={contradictory_stats['applied']}")
        print(f"[MACRO] bool-scale-mask detections={bool_scale_stats['detections']} applied={bool_scale_stats['applied']} small-byte-domains={small_domain_stats['detections']} packed-field-extracts={packed_field_stats['detections']}")
        print("[SEMANTIC v20] report-only: " + ", ".join([
            f"AFFINE_MBA_ADD32={semantic_v16_stats['affine_mba_add32']['detections']}",
            f"XNOR64={semantic_v16_stats['demorgan_xnor64']['detections']}",
            f"BIT_TEST_BOOL={semantic_v16_stats['bit_test_to_bool']['detections']}",
            f"BITSELECT64={semantic_v16_stats['bitselect64']['detections']}",
            f"SPARSE_EXTRACT={semantic_v16_stats['sparse_predicate_extract']['detections']}",
            f"SPARSE_CROSS_PRODUCT={semantic_v16_stats['sparse_predicate_cross_product']['detections']}",
            f"MOD_CONST32={semantic_v16_stats['modular_constant_materializer32']['detections']}",
            f"MOD_CONST32_SMALL={semantic_v16_stats['modular_constant_materializer32']['small_detections']}",
            f"AFFINE64(annotation)={semantic_v16_stats['affine64']['detections']}",
            f"RSP_DERIVED(annotation)={semantic_v16_stats['frame_addr']['detections']}",
            f"SMALL_DWORD_DOMAIN={semantic_v16_stats['small_dword_domain']['detections']}",
            f"OBF_FRAME_PTR={semantic_v16_stats['obf_frame_ptr']['detections']}",
            f"ROTATE_COMPLEMENT={semantic_v16_stats['rotate_materialize_complement64']['detections']}",
            f"MODCONST_RSP={semantic_v16_stats['modconst_rsp_derivation']['detections']}",
            f"MOD_CONST64={semantic_v16_stats['modular_constant_materializer64']['detections']}",
            f"MOD64_COMPLEMENT_PAIRS={semantic_v16_stats['complementary_modconst64_pair']['detections']}",
            f"ENCODED64_BITSELECT_BIAS={semantic_v16_stats['encoded64_bitselect_bias']['detections']}",
            f"ADDRESS_GATES={semantic_v16_stats['sparse_predicate_address_gate']['detections']}",
            f"ADDRESS_GATES_ZERO={semantic_v16_stats['sparse_predicate_address_gate']['zero_all_hits']}"
        ]))
        if semantic_v16_stats['obf_frame_ptr'].get('by_relation'):
            print("[SEMANTIC v20] OBF_FRAME_PTR proof: " + ", ".join(f"{k}={v}" for k,v in sorted(semantic_v16_stats['obf_frame_ptr']['by_relation'].items())))
        if semantic_v16_stats.get("verification_summary"):
            print("[SEMANTIC v20] verifier: " + ", ".join(f"{k}={v}" for k,v in sorted(semantic_v16_stats["verification_summary"].items())))
        print(f"[SEMANTIC v22] physical: AFFINE_MBA_ADD32={affine32_patch_stats.get('applied',0)} XNOR64={xnor64_patch_stats.get('applied',0)} IMUL_PROVEN_ONE_MEMORY={(memory_one_patch_stats or {}).get('applied',0)} STATIC_MODCONST32={static_modconst_patch_stats.get('applied',0)} STATIC_MODCONST64={static_modconst64_patch_stats.get('applied',0)}")
        print(f"[MEMORYSSA v22] dynamic={dict(sk.memssa_stats)}")
        print(f"[MEMORYSSA v22] alias={dict(_MEMSSA_ALIAS_DIAG_V22)}")
        print(f"[MEMORYSSA v22] imul-one={(memory_one_patch_stats or {}).get('diagnostics',{})}")
        print(f"[CONSTPROP] shared-facts={macro_stats['const_fact_index'].get('facts',0)} authorization=report_only")
        print(f"[SEMANTIC v20] constprop32: path-proven={static_modconst_patch_stats.get('path_proven',0)} patch-authorized={static_modconst_patch_stats.get('statically_proven',0)} flags-dead={static_modconst_patch_stats.get('flags_dead_after_proof',0)} diagnostics={static_modconst_patch_stats.get('diagnostics',{})}")
        print(f"[SEMANTIC v20] constprop64: path-proven={static_modconst64_patch_stats.get('path_proven',0)} patch-authorized={static_modconst64_patch_stats.get('statically_proven',0)} flags-dead={static_modconst64_patch_stats.get('flags_dead_after_proof',0)} diagnostics={static_modconst64_patch_stats.get('diagnostics',{})}")
        _mg=semantic_v16_stats.get("modular_constant_materializer32",{}).get("seed_groups",[])
        for _g in _mg[:8]:
            print(f"[SEMANTIC v20] MOD_CONST seed={_g['seed_parent']}:{_g['seed_value']:08X} detections={_g['detections']} small={_g['small_detections']} values=" + ",".join(f"0x{x:X}" for x in _g['small_values'][:16]))
        _svg=semantic_v16_stats.get("modular_constant_materializer32",{}).get("seed_value_groups",[])
        for _g in _svg[:5]:
            print(f"[SEMANTIC v20] MOD_SEED value={_g['seed_value']:08X} detections={_g['detections']} hits={_g['dynamic_hits']} parents={','.join(_g['seed_parents'])} small={_g['small_detections']} aligned8={_g['small_aligned8']}")
        _rc=semantic_v16_stats.get("rotate_materialize_complement64",{})
        _mr=semantic_v16_stats.get("modconst_rsp_derivation",{})
        print(f"[SEMANTIC v20] composed: ROTATE_COMPLEMENT={_rc.get('detections',0)} MODCONST_RSP={_mr.get('detections',0)} by-kind={_mr.get('by_kind',{})} pointer-proven={_mr.get('pointer_semantics_proven',0)}")
        _m64=semantic_v16_stats.get("modular_constant_materializer64",{})
        _cp64=semantic_v16_stats.get("complementary_modconst64_pair",{})
        _bb64=semantic_v16_stats.get("encoded64_bitselect_bias",{})
        _ag=semantic_v16_stats.get("sparse_predicate_address_gate",{})
        print(f"[SEMANTIC v20] encoded64: MOD_CONST64={_m64.get('detections',0)} COMPLEMENT_PAIRS={_cp64.get('detections',0)} BITSELECT_BIAS={_bb64.get('detections',0)}")
        print(f"[SEMANTIC v20] address-gates: detections={_ag.get('detections',0)} zero-all-hits={_ag.get('zero_all_hits',0)}")
        for _g in _m64.get("seed_value_groups",[])[:5]:
            print(f"[SEMANTIC v20] MOD64_SEED value={_g['seed_value']:016X} detections={_g['detections']} hits={_g['dynamic_hits']} parents={','.join(_g['seed_parents'])} small32={_g['small32_detections']}")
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
        if demorgan_rotate_stats and demorgan_rotate_stats.get("verify_summary"):
            print("[MACRO] DeMorgan-rotate verify-summary: "+", ".join(f"{k}={v}" for k,v in demorgan_rotate_stats["verify_summary"].items()))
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
         "version":"v23-semantic-pipeline-indirect-resolver",
        "trace64_stats":dict(_TRACE64_STATS) if args.trace64 else None,
        "input":str(src),"output":str(dst),"jumps":str(jp),"steps":str(sp),
         "force":bool(args.force),"dry_run":bool(args.dry_run),"verify":args.verify,"verify_samples":args.verify_samples,"image_base":fmt_addr(pe.image_base),
         "trace_source_policy":"TRACE64_AUTHORITATIVE" if args.trace64 else "STEPS_FALLBACK",
        "input_sha256":sha256(original),"output_sha256":outsha,
        "jumps_stats":None if jk is None else {"events":len(jk.events),"call_ret_unique":len(jk.call_chains),"call_ret_hits":sum(v[2] for v in jk.call_chains.values())},
        "steps_stats":None if sk is None else {"steps":sk.total,"unique_rips":len(sk.rip_hits),"transitions":len(sk.transitions),"index_seconds":t_index,"spray_analysis_seconds":t_skip,"spray_blocks":len(sk.spray_blocks),"spray_ambiguous":len(sk.spray_ambiguous),"spray_skippable":len(skip_map),
                                                   "spray_skip_map":{f"0x{k:X}":f"0x{v:X}" for k,v in sorted(skip_map.items())}},
        "macro_stats":macro_stats,
        "demorgan_rotate_stats":demorgan_rotate_stats,
        "indirect_target_mba_stats":indirect_mba_stats,
        "boolean_xor_stats":boolean_xor_stats,
        "contradictory_sign_zero_stats":contradictory_stats,
        "bool_scale_mask_stats":bool_scale_stats,
        "small_byte_domain_stats":small_domain_stats,
        "packed_field_stats":packed_field_stats,
        "semantic_v18_stats":semantic_v16_stats,
        "affine_mba_add32_patch_stats":affine32_patch_stats,
        "demorgan_xnor64_patch_stats":xnor64_patch_stats,
        "static_modular_constant_patch_stats":static_modconst_patch_stats,
        "static_modular_constant64_patch_stats":static_modconst64_patch_stats,
         "memoryssa_v22":None if sk is None else {"dynamic":dict(sk.memssa_stats),"alias":dict(_MEMSSA_ALIAS_DIAG_V22),"imul_proven_one_memory":memory_one_patch_stats},
         "semantic_v23":semantic_v23_summary,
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

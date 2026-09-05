#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
trace_provenance_v6_trace64.py

Provenance V6 para o pipeline .trace64, com replay memory-scaled e causalidade de segmento.

Entrada recomendada:
  semantic_events.jsonl produzido por triton_trace_semantics_v2_trace64.py

Base herdada da v5. Melhorias V6:
  - replay binário/JSON rápido com deduplicação O(threads), sem seen_events do trace inteiro;
  - WriteEvent/control históricos não são retidos: contadores + streaming de hits;
  - memória byte-a-byte usa uma célula packed (origin,value), não dois dicts paralelos;
  - sync de oldData preserva provenance dos bytes já corretos; só bytes faltantes/divergentes viram roots;
  - constantes são internadas por (RIP,value), preservando identidade estática sem duplicação dinâmica;
  - strings de instrução repetidas são internadas por RIP; Node/WriteEvent usam slots;
  - MEM_READ/MEM_WRITE GS/FS carregam dependência explícita do segmento quando observável;
  - dump JSON é streaming;
  - métricas de replay e RSS são emitidas para diagnosticar hotspots.

Compatibilidade herdada da v5:
  - memória é rastreada pelos EAs REAIS do .trace64, byte a byte;
  - writes parciais preservam os bytes não escritos;
  - RFLAGS é uma origem de dados real para CMOVcc/SETcc/Jcc/ADC/SBB/RCL/RCR;
  - TID faz parte do estado de registradores/flags;
  - não depende de s10/sD8/s660 etc.; --explain-slot converte RSP+offset no instante alvo;
  - OBSERVED_MEM_CHANGE agora significa divergência real contra oldData do trace,
    não simplesmente ausência de snapshot de stack.

Uso:
  python trace_provenance_v6_trace64.py out/triton_trace64/semantic_events.jsonl \
      --out-prefix out/prov_trace64 \
      --at-rip 142E7D64D --explain-reg rcx

  python trace_provenance_v6_trace64.py out/triton_trace64/semantic_events.jsonl \
      --out-prefix out/prov_addr --at-rip 142F136E1 --explain-slot 8B0
"""
from __future__ import annotations

import argparse,csv,json,re,sys,time,resource
from collections import defaultdict
from dataclasses import dataclass,field
from pathlib import Path
from typing import Optional, Iterable

try:
    import orjson as _orjson
except Exception:
    _orjson=None

def json_loads(line):
    return _orjson.loads(line) if _orjson is not None else json.loads(line)

def rss_kb():
    try:
        value=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # Linux reports KiB; macOS reports bytes. This tool is normally run on Linux.
        return int(value if sys.platform != 'darwin' else value//1024)
    except Exception:
        return -1

MASK64=(1<<64)-1
GPRS=("rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15")
FLAG_CONSUMERS_PREFIX=("cmov","set")
FLAG_CONSUMERS_EXACT={"adc","sbb","rcl","rcr","lahf","pushf","pushfd","pushfq"}
FLAG_NAMES=("cf","pf","af","zf","sf","of")


def parse_int(s):
    if s is None:return None
    if isinstance(s,int):return s&MASK64
    t=str(s).strip().replace("`","")
    if not t or t.upper()=="UNKNOWN":return None
    if t.lower().startswith("0x"):t=t[2:]
    try:return int(t,16)&MASK64
    except ValueError:return None
def fmt(x):return "UNKNOWN" if x is None else f"{x&MASK64:016X}"
def mnem(ins):
    m=re.match(r"\s*([A-Za-z][A-Za-z0-9]*)",ins or "")
    return m.group(1).lower() if m else ""
def split_ops(ins):
    m=re.match(r"\s*[A-Za-z][A-Za-z0-9]*\s*(.*)",ins or "")
    if not m or not m.group(1).strip():return []
    out=[];cur=[];depth=0
    for ch in m.group(1):
        if ch=='[':depth+=1
        elif ch==']':depth-=1
        if ch==',' and depth==0:out.append(''.join(cur).strip().lower());cur=[]
        else:cur.append(ch)
    if cur:out.append(''.join(cur).strip().lower())
    return out

REG_ALIASES={r:r for r in GPRS}
REG_ALIASES.update({
    "eax":"rax","ax":"rax","al":"rax","ah":"rax",
    "ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
    "ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx",
    "edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx",
    "esi":"rsi","si":"rsi","sil":"rsi",
    "edi":"rdi","di":"rdi","dil":"rdi",
    "ebp":"rbp","bp":"rbp","bpl":"rbp",
    "esp":"rsp","sp":"rsp","spl":"rsp",
})
for _i in range(8,16):
    _r=f"r{_i}"
    REG_ALIASES[f"r{_i}d"]=_r;REG_ALIASES[f"r{_i}w"]=_r;REG_ALIASES[f"r{_i}b"]=_r

def canonical_reg(name):
    n=(name or "").lower()
    return REG_ALIASES.get(n,n)

def segment_name_for_access(ev,ma):
    seg=str(ma.get('segment') or ma.get('seg') or '').lower()
    if seg in {'cs','ds','es','fs','gs','ss'}:return seg
    # Fallback to syntax only when the instruction names a segment explicitly.
    m=re.search(r"\b(cs|ds|es|fs|gs|ss)\s*:\s*\[",ev.get('ins','') or '',re.I)
    return m.group(1).lower() if m else None

def _dedupe_deps(deps: Iterable[int|None]):
    vals=tuple(d for d in deps if d is not None)
    if len(vals)<2:return vals
    if len(vals)==2:return vals if vals[0]!=vals[1] else vals[:1]
    out=[];seen=set()
    for d in vals:
        if d not in seen:
            seen.add(d);out.append(d)
    return tuple(out)


def flag_for_condition(mn):
    mn=mn.lower()
    if mn in {"cmovz","cmove","cmovnz","cmovne","setz","sete","setnz","setne"}:return "zf"
    if mn in {"cmovb","cmovc","cmovnae","setb","setc","setnae","sbb"}:return "cf"
    if mn in {"cmovae","cmovnc","cmovnb","setae","setnc","setnb","adc"}:return "cf"
    if mn in {"cmovp","cmovpe","setp","setpe"}:return "pf"
    if mn in {"cmovnp","cmovpo","setnp","setpo"}:return "pf"
    if mn in {"cmovs","sets"}:return "sf"
    if mn in {"cmovns","setns"}:return "sf"
    if mn in {"cmovo","seto"}:return "of"
    if mn in {"cmovno","setno"}:return "of"
    return None

def cmov_predicate(mn,flags,fallback=None):
    """Evaluate the x86 CMOV condition from the flags visible at the CMOV."""
    if not flags:return fallback
    f={k:int(bool(v)) for k,v in flags.items()}
    zf,cf,pf,sf,of=(f.get(k) for k in ("zf","cf","pf","sf","of"))
    conditions={
        "cmovz": zf==1, "cmove": zf==1, "cmovnz": zf==0, "cmovne": zf==0,
        "cmovb": cf==1, "cmovc": cf==1, "cmovnae": cf==1,
        "cmovae": cf==0, "cmovnc": cf==0, "cmovnb": cf==0,
        "cmovp": pf==1, "cmovpe": pf==1, "cmovnp": pf==0, "cmovpo": pf==0,
        "cmovs": sf==1, "cmovns": sf==0, "cmovo": of==1, "cmovno": of==0,
        "cmova": cf==0 and zf==0, "cmovnbe": cf==0 and zf==0,
        "cmovbe": cf==1 or zf==1, "cmovna": cf==1 or zf==1,
        "cmovg": zf==0 and sf==of, "cmovnle": zf==0 and sf==of,
        "cmovge": sf==of, "cmovnl": sf==of,
        "cmovl": sf!=of, "cmovnge": sf!=of,
        "cmovle": zf==1 or sf!=of, "cmovng": zf==1 or sf!=of,
    }
    return conditions.get(mn.lower(),fallback)

@dataclass(slots=True)
class Node:
    nid:int;kind:str;text:str;idx:int;rip:int|None;tid:int|None;ins:str;value:int|None;deps:tuple[int,...]=()
@dataclass(slots=True)
class WriteEvent:
    idx:int;rip:int;tid:int;ins:str;dest:str;value:int|None;node:int

class Prov:
    def __init__(self, capture_write_events=False):
        self.nodes=[];self.reg_origin={};self.reg_value={};self.flags_origin={};self.flags_value={};self.flag_origin={}
        self.segment_origin={};self.segment_value={}
        # One sparse cell per observed byte: packed=(origin_nid+1)<<8 | byte.
        # This preserves exact partial/overlapping provenance while halving the
        # dominant dict count of V5 (mem_origin + mem_value).
        self.mem_cell={}
        self.write_count=0;self.control_count=0;self.warning_count=0
        self.capture_write_events=bool(capture_write_events)
        self._const_cache={};self._ins_cache={}
        self._last_ev_obj=None;self._last_ev_meta=None
        self.memory_stats=defaultdict(int)
    def _event_meta(self,ev):
        if ev is None:return (-1,None,None,"")
        if ev is self._last_ev_obj:return self._last_ev_meta
        rip=parse_int(ev.get('rip'));ins=ev.get('ins','') or ''
        ik=(rip,ins)
        ins=self._ins_cache.setdefault(ik,ins)
        meta=(int(ev.get('idx',-1)),rip,ev.get('tid'),ins)
        self._last_ev_obj=ev;self._last_ev_meta=meta
        return meta
    def new(self,kind,text,ev,value,deps=()):
        idx,rip,tid,ins=self._event_meta(ev)
        n=Node(len(self.nodes),kind,text,idx,rip,tid,ins,value,_dedupe_deps(deps))
        self.nodes.append(n);return n.nid
    def c(self,v,ev):
        _,rip,_,_=self._event_meta(ev);v=parse_int(v)
        key=(rip,v)
        n=self._const_cache.get(key)
        if n is None:
            n=self.new("CONST",f"const {fmt(v)}",ev,v,());self._const_cache[key]=n
        return n
    @staticmethod
    def _pack_cell(origin,byte):return ((int(origin)+1)<<8)|(int(byte)&0xff)
    @staticmethod
    def _cell_origin(cell):return (cell>>8)-1
    @staticmethod
    def _cell_value(cell):return cell&0xff
    def _mem_origin(self,addr):
        cell=self.mem_cell.get(addr)
        return None if cell is None else self._cell_origin(cell)
    def _mem_value(self,addr):
        cell=self.mem_cell.get(addr)
        return None if cell is None else self._cell_value(cell)
    def _set_mem(self,addr,origin,byte):
        self.mem_cell[addr]=self._pack_cell(origin,byte)
    def _rk(self,tid,r):return (tid,r)
    def sync_reg(self,ev,r,v):
        r=canonical_reg(r);k=self._rk(ev['tid'],r);old=self.reg_value.get(k)
        if k not in self.reg_origin:
            n=self.new("INPUT_REG",f"T{ev['tid']} {r} input",ev,v);self.reg_origin[k]=n;self.reg_value[k]=v
        elif old!=v:
            n=self.new("OBSERVED_REG_CHANGE",f"T{ev['tid']} {r} {fmt(old)} -> {fmt(v)}",ev,v);self.reg_origin[k]=n;self.reg_value[k]=v
    def sync_flags(self,ev,v):
        tid=ev['tid'];old=self.flags_value.get(tid)
        if tid not in self.flags_origin:
            n=self.new("INPUT_RFLAGS",f"T{tid} RFLAGS input",ev,v);self.flags_origin[tid]=n;self.flags_value[tid]=v
            for name in FLAG_NAMES:
                self.flag_origin[(tid,name)]=self.new("INPUT_FLAG",f"T{tid} {name} input",ev,(v >> {"cf":0,"pf":2,"af":4,"zf":6,"sf":7,"of":11}[name]) & 1,(n,))
        elif old!=v:
            n=self.new("OBSERVED_RFLAGS_CHANGE",f"T{tid} RFLAGS {fmt(old)} -> {fmt(v)}",ev,v);self.flags_origin[tid]=n;self.flags_value[tid]=v
    def sync_pre(self,ev):
        for r,v in (ev.get('pre_regs') or {}).items():
            x=parse_int(v)
            if r in GPRS and x is not None:self.sync_reg(ev,r,x)
        rf=parse_int(ev.get('rflags_pre'))
        if rf is not None:self.sync_flags(ev,rf)
        # Segment state is an input boundary too; GS can affect memory meaning.
        for name,value in (ev.get('segments') or {}).items():
            value=parse_int(value)
            if value is None:continue
            key=(ev['tid'],name.lower());old=self.segment_value.get(key)
            if key not in self.segment_origin:
                kind='GS_ROOT' if name.lower()=='gs' else 'INPUT_SEGMENT'
                n=self.new(kind,f"T{ev['tid']} {name} segment input",ev,value)
            elif old!=value:
                n=self.new('OBSERVED_SEGMENT_CHANGE',f"T{ev['tid']} {name} {fmt(old)} -> {fmt(value)}",ev,value)
            else:
                continue
            self.segment_origin[key]=n;self.segment_value[key]=value
    def reg_node(self,ev,r):
        return self.reg_origin.get(self._rk(ev['tid'],canonical_reg(r)))
    def flags_node(self,ev):return self.flags_origin.get(ev['tid'])
    def flag_node(self,ev,name):
        n=self.flag_origin.get((ev['tid'],name))
        return n if n is not None else self.flags_node(ev)
    def sync_mem_old(self,ev,ma):
        ea=parse_int(ma.get('ea'));size=int(ma.get('size') or 0);old=parse_int(ma.get('old'))
        if ea is None or size<=0 or old is None:return
        missing=[];mismatch=[]
        for i in range(size):
            a=ea+i;b=(old>>(8*i))&0xff;cell=self.mem_cell.get(a)
            if cell is None:missing.append((a,b))
            elif self._cell_value(cell)!=b:mismatch.append((a,b))
        # V5 replaced the provenance of the *entire* access when one byte was
        # missing/divergent. V6 repairs only the affected bytes, preserving
        # exact writers for every byte that still agrees with trace oldData.
        if mismatch:
            n=self.new("OBSERVED_MEM_CHANGE",f"memory {fmt(ea)} size={size} differs in {len(mismatch)} byte(s) from prior tracked state",ev,old)
            for a,b in mismatch:self._set_mem(a,n,b)
            self.memory_stats['mismatch_bytes']+=len(mismatch)
            self.memory_stats['mismatch_accesses']+=1
        if missing:
            n=self.new("EXTERNAL_MEM_INPUT",f"memory input {fmt(ea)} size={size} missing_bytes={len(missing)}",ev,old)
            for a,b in missing:self._set_mem(a,n,b)
            self.memory_stats['external_bytes']+=len(missing)
            self.memory_stats['external_accesses']+=1
    def mem_read_node(self,ev,ma,already_synced=False):
        ea=parse_int(ma.get('ea'));size=int(ma.get('size') or 0);old=parse_int(ma.get('old'))
        if not already_synced:self.sync_mem_old(ev,ma)
        if ea is None or size<=0:return self.new("UNKNOWN_MEM_READ","unknown memory read",ev,old)
        deps=[]
        for i in range(size):
            n=self._mem_origin(ea+i)
            if n is not None:deps.append(n)
        seg=segment_name_for_access(ev,ma)
        if seg:
            sn=self.segment_origin.get((ev['tid'],seg))
            if sn is not None:deps.append(sn)
        return self.new("MEM_READ",f"read {fmt(ea)} size={size}"+(f" segment={seg.upper()}" if seg else ""),ev,old,deps)
    def input_deps(self,ev,mem_by_ea=None):
        deps=[]
        mem_by_ea=mem_by_ea or {}
        # Ordered semantic inputs from Triton.
        for x in ev.get('inputs') or []:
            if x.get('kind')=='reg':
                n=self.reg_node(ev,canonical_reg(x.get('name','')))
                if n is not None:deps.append(n)
            elif x.get('kind')=='imm':
                v=parse_int(x.get('value'))
                if v is not None:deps.append(self.c(v,ev))
            elif x.get('kind')=='mem':
                ea=x.get('ea');hit=mem_by_ea.get(str(ea)) or mem_by_ea.get(ea)
                if hit and hit.get('access') != 'write':
                    deps.append(self.mem_read_node(ev,hit,already_synced=True))
        # Some implicit inputs do not appear as explicit operands.
        explicit_regs={canonical_reg(x.get('name')) for x in ev.get('inputs',[]) if x.get('kind')=='reg'}
        for r0 in ev.get('read_regs') or []:
            r=canonical_reg(r0)
            if r not in explicit_regs:
                n=self.reg_node(ev,r)
                if n is not None:deps.append(n)
        mn=ev.get('mnem') or mnem(ev.get('ins',''))
        if mn.startswith(FLAG_CONSUMERS_PREFIX) or mn in FLAG_CONSUMERS_EXACT or (mn.startswith('j') and mn!='jmp'):
            fn=self.flag_node(ev,flag_for_condition(mn))
            if fn is not None:deps.append(fn)
        return list(_dedupe_deps(deps))
    def apply_event(self,ev):
        self.sync_pre(ev)
        read_mems=[];mem_by_ea={}
        # oldData is causal only for reads and RMW accesses. For a pure store
        # it is dead pre-state and must not create an external input.
        for ma in ev.get('memory') or []:
            if ma.get('access') == 'write':continue
            read_mems.append(ma);self.sync_mem_old(ev,ma)
            ea=ma.get('ea');mem_by_ea[ea]=ma;mem_by_ea[str(ea)]=ma
        deps=self.input_deps(ev,mem_by_ea);mn=ev.get('mnem') or mnem(ev.get('ins',''))
        stores=ev.get('stores') or [];rfpre=parse_int(ev.get('rflags_pre'));rfpost=parse_int(ev.get('rflags_post'))
        need_ops=mn.startswith('cmov') or bool(stores) or (rfpost is not None and rfpre!=rfpost and mn in {'bt','test'})
        ops=split_ops(ev.get('ins','')) if need_ops else []
        pred=ev.get('predicate_from_flags');current_writes=[]
        # Control decision is counted but not retained as an independent root.
        # Its node remains available when it participates in a dumped graph.
        if ev.get('is_control'):
            self.new("CONTROL_DECISION",f"{mn} next={ev.get('next_rip')} predicate={pred}",ev,parse_int(ev.get('next_rip')),deps)
            self.control_count+=1
        changed=ev.get('changed_regs') or {}
        # Register outputs: generic semantic node, but CMOV gets exact selected input semantics.
        for r,ch in changed.items():
            nv=parse_int(ch.get('new'));cr=canonical_reg(r)
            if mn.startswith('cmov') and len(ops)>=2 and cr in GPRS:
                oldn=self.reg_node(ev,cr)
                src=canonical_reg(ops[1].replace('qword ptr ','').replace('dword ptr ','').strip())
                srcn=self.reg_node(ev,src) if src in GPRS else None
                cmov_pred=cmov_predicate(mn,ev.get('flags_pre') or ev.get('flags_post'),pred)
                chosen=srcn if cmov_pred is True and srcn is not None else oldn
                ndeps=[x for x in (chosen,self.flags_node(ev)) if x is not None]
                n=self.new(mn.upper(),f"{cr}=select({cmov_pred}) {ops[1] if cmov_pred else ops[0]}",ev,nv,ndeps)
            else:
                n=self.new(mn.upper() or "REG_WRITE",f"{cr} <- {ev.get('ins','')}",ev,nv,deps)
            k=self._rk(ev['tid'],cr);self.reg_origin[k]=n;self.reg_value[k]=nv
            self.write_count+=1
            if self.capture_write_events:
                current_writes.append(WriteEvent(ev['idx'],parse_int(ev['rip']) or 0,ev['tid'],ev.get('ins',''),cr,nv,n))
        # RFLAGS output is explicit and can feed later CMOV/SET/Jcc.
        if rfpost is not None and rfpre!=rfpost:
            n=self.new("RFLAGS_WRITE",f"RFLAGS <- {ev.get('ins','')}",ev,rfpost,deps)
            self.flags_origin[ev['tid']]=n;self.flags_value[ev['tid']]=rfpost
            pre=ev.get('flags_pre') or {};post=ev.get('flags_post') or {}
            for name in FLAG_NAMES:
                pv=pre.get(name);nv=post.get(name)
                if pv is None or nv is None or int(bool(pv))==int(bool(nv)):continue
                text=f"{name.upper()} <- {ev.get('ins','')}"
                if mn=='bt' and len(ops)>=2:text=f"CF <- bit({ops[0]}, {ops[1]})"
                elif mn=='test' and len(ops)>=2 and name=='zf':text=f"ZF <- ({ops[0]} & {ops[1]}) == 0"
                fn=self.new("FLAG_WRITE",text,ev,int(bool(nv)),(n,*deps));self.flag_origin[(ev['tid'],name)]=fn
        # Concrete writes from trace64; packed byte-level origin handles partial/overlapping writes exactly.
        for ma in stores:
            ea=parse_int(ma.get('ea'));size=int(ma.get('size') or 0);new=parse_int(ma.get('new'))
            if new is None:new=parse_int(ma.get('old'))
            if ea is None or size<=0 or new is None:continue
            source=ops[1] if len(ops)>1 and '[' in ops[0] else "unknown"
            text=f"STORE_SOURCE {source} -> {fmt(ea)} size={size}"
            store_deps=list(deps)
            seg=segment_name_for_access(ev,ma)
            if seg:
                sn=self.segment_origin.get((ev['tid'],seg))
                if sn is not None:store_deps.append(sn)
            n=self.new("MEM_WRITE",text,ev,new,store_deps)
            for i in range(size):self._set_mem(ea+i,n,(new>>(8*i))&0xff)
            self.write_count+=1;self.memory_stats['written_bytes']+=size
            if self.capture_write_events:
                current_writes.append(WriteEvent(ev['idx'],parse_int(ev['rip']) or 0,ev['tid'],ev.get('ins',''),f"mem[{fmt(ea)}:{size}]",new,n))
        return current_writes
    def origin_reg(self,tid,r):return self.reg_origin.get(self._rk(tid,r))
    def origin_addr(self,addr,size=1):
        xs=list(_dedupe_deps(self._mem_origin(addr+i) for i in range(size)))
        if not xs:return None
        if len(xs)==1:return xs[0]
        return self.new("MEM_RANGE_MERGE",f"range {fmt(addr)} size={size} has {len(xs)} byte origins",None,None,xs)
    def tree(self,root,max_depth=35,max_nodes=400):
        lines=[];seen=set()
        def rec(nid,d):
            if len(lines)>=max_nodes:return
            if nid is None or nid<0 or nid>=len(self.nodes):return
            n=self.nodes[nid];pad='  '*d;lines.append(f"{pad}#{nid} {n.kind} value={fmt(n.value)} idx={n.idx} tid={n.tid} rip={fmt(n.rip)} :: {n.text} | {n.ins}")
            if d>=max_depth or nid in seen:return
            seen.add(nid)
            for x in n.deps:rec(x,d+1)
        rec(root,0);return '\n'.join(lines)
    def primary(self,nid):
        if nid is None or nid<0 or nid>=len(self.nodes):return None
        n=self.nodes[nid]
        if not n.deps:return None
        for d in n.deps:
            if self.nodes[d].value==n.value and self.nodes[d].kind not in {'CONST','INPUT_RFLAGS','RFLAGS_WRITE'}:return d
        return n.deps[0]
    def chain(self,root,limit=180):
        out=[];seen=set();n=root
        for _ in range(limit):
            if n is None or n in seen:break
            seen.add(n);x=self.nodes[n];side=[d for d in x.deps if d!=self.primary(n)]
            out.append(f"#{n} {x.kind:<20} value={fmt(x.value)} idx={x.idx} tid={x.tid} rip={fmt(x.rip)} :: {x.text}"+(" | side="+','.join('#'+str(z) for z in side[:8]) if side else ''))
            n=self.primary(n)
        return '\n'.join(out)
    def leaves(self,root,max_visits=50000):
        stack=[root];seen=set();leaves=[];const=[]
        while stack and len(seen)<max_visits:
            n=stack.pop()
            if n is None or n in seen or n<0 or n>=len(self.nodes):continue
            seen.add(n);x=self.nodes[n]
            if x.kind=='CONST':const.append(n);continue
            if not x.deps or x.kind.startswith(('INPUT_','EXTERNAL_','UNKNOWN_','OBSERVED_')):leaves.append(n);continue
            stack.extend(reversed(x.deps))
        lines=[f"leaf_count={len(leaves)} const_count={len(const)} visited={len(seen)}",""]
        for n in sorted(leaves,key=lambda z:self.nodes[z].idx):
            x=self.nodes[n];lines.append(f"#{n} {x.kind:<22} value={fmt(x.value)} idx={x.idx} tid={x.tid} rip={fmt(x.rip)} :: {x.text}")
        return '\n'.join(lines)


def write_nodes(path,prov):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=['nid','kind','value','idx','tid','rip','ins','text','deps']);w.writeheader()
        for n in prov.nodes:w.writerow({'nid':n.nid,'kind':n.kind,'value':fmt(n.value),'idx':n.idx,'tid':n.tid,'rip':fmt(n.rip),'ins':n.ins,'text':n.text,'deps':' '.join(map(str,n.deps))})

def write_nodes_json(path,prov):
    with path.open('w',encoding='utf-8') as f:
        f.write('{"schema":"provenance-v6","nodes":[\n')
        first=True
        for n in prov.nodes:
            if not first:f.write(',\n')
            first=False
            obj={'nid':n.nid,'kind':n.kind,'value':fmt(n.value),'idx':n.idx,
                 'tid':n.tid,'rip':fmt(n.rip),'ins':n.ins,'text':n.text,'deps':list(n.deps)}
            json.dump(obj,f,separators=(',',':'))
        f.write('\n]}\n')


FRONTIER_KINDS={'INPUT_REG','EXTERNAL_MEM_INPUT','OBSERVED_MEM_CHANGE','GS_ROOT'}

def frontier_class(kind):
    if kind == 'INPUT_REG': return 'TRACE_BOUNDARY_ROOT'
    if kind in {'EXTERNAL_MEM_INPUT','OBSERVED_MEM_CHANGE'}: return 'PREWINDOW_MEMORY_ROOT'
    if kind == 'GS_ROOT': return 'GS_ROOT'
    return 'UNKNOWN_EXTERNAL_ROOT'


def make_frontier_manifest(prov, roots, parsed, target_ev, args):
    reachable=set();pending=[n for _,n in roots if n is not None]
    # Include GS roots observed in the replay even when the selected value
    # happened not to dereference GS directly; they are chunk continuity data.
    pending.extend(node.nid for node in prov.nodes if node.kind=='GS_ROOT')
    while pending:
        nid=pending.pop()
        if nid is None or nid in reachable or not 0 <= nid < len(prov.nodes):continue
        reachable.add(nid);pending.extend(prov.nodes[nid].deps)
    frontier=[]
    for nid in sorted(reachable):
        node=prov.nodes[nid]
        if node.kind in FRONTIER_KINDS:
            frontier.append({'nid':nid,'kind':node.kind,'idx':node.idx,'tid':node.tid,
                             'rip':fmt(node.rip),'value':fmt(node.value),'text':node.text,
                             'classification':frontier_class(node.kind),
                             'continuation':'rerun_before_idx' if node.idx >= 0 else 'unobservable'})
    indices=[node.idx for node in prov.nodes if node.idx >= 0]
    return {'workflow':'AUTHORITATIVE_ROOT_CAPTURE_T8936','schema_version':1,
            'source':[str(Path(path)) for path in args.events_jsonl],'parsed_events':parsed,
            'target':{'rip':args.at_rip,'idx':None if target_ev is None else target_ev.get('idx'),'tid':args.tid},
            'chunk':{'id':args.chunk_id,'start_idx':args.chunk_start if args.chunk_start is not None else (min(indices) if indices else None),
                     'end_idx':args.chunk_end if args.chunk_end is not None else (max(indices) if indices else None)},
            'continuity':{'previous_chunk':args.previous_chunk,'next_chunk':args.continuity_out,
                          'replay_from_idx':min(indices) if indices else None,
             'replay_through_idx':None if target_ev is None else target_ev.get('idx'),
                           'state_is_authoritative':False,
                           'state_source':'observed_trace_only'},
            'frontier_count':len(frontier),'frontier':frontier,'root_count':len(roots)}


def run_self_test():
    p=Prov()
    def ev(idx,ins='mov rax, rbx',**kw):
        base={'idx':idx,'tid':1,'rip':f'{0x1000+idx:X}','ins':ins,'mnem':mnem(ins),
              'pre_regs':{},'rflags_pre':'202','rflags_post':'202','inputs':[],
              'read_regs':[],'memory':[],'stores':[],'changed_regs':{}}
        base.update(kw);return base
    # Partial memory initialization must preserve the writer of already-known bytes.
    e1=ev(1);w=p.new('MEM_WRITE','seed',e1,0xBBAA,());p._set_mem(0x2000,w,0xAA);p._set_mem(0x2001,w,0xBB)
    e2=ev(2);ma={'ea':'2000','size':4,'old':'4433BBAA','access':'read'};p.sync_mem_old(e2,ma)
    assert p._mem_origin(0x2000)==w and p._mem_origin(0x2001)==w
    ext=p._mem_origin(0x2002);assert ext is not None and ext==p._mem_origin(0x2003) and ext!=w
    # A mismatch repairs only the mismatching byte.
    e3=ev(3);ma2={'ea':'2000','size':2,'old':'CCAA','access':'read'};p.sync_mem_old(e3,ma2)
    assert p._mem_origin(0x2000)==w and p._mem_origin(0x2001)!=w
    # Segment dependence must be explicit on a GS read.
    e4=ev(4,ins='mov rax, qword ptr gs:[30]',segments={'gs':'FFFF800000000000'})
    p.sync_pre(e4);ma3={'ea':'3000','size':8,'old':'1','access':'read','segment':'gs'}
    r=p.mem_read_node(e4,ma3);gs=p.segment_origin[(1,'gs')]
    assert gs in p.nodes[r].deps
    # Constants at the same static RIP are interned, but different RIPs are distinct audit anchors.
    c1=p.c(5,e4);c2=p.c(5,e4);assert c1==c2
    e5=ev(5);c3=p.c(5,e5);assert c3!=c1
    # Subregister reads resolve to the canonical GPR root.
    e6=ev(6,pre_regs={'rax':'1234'});p.sync_pre(e6);assert p.reg_node(e6,'eax')==p.reg_node(e6,'rax')
    print('trace_provenance_v6 self-test: PASS')


def main():
    ap=argparse.ArgumentParser(description='Trace64 provenance over rich Triton semantic events')
    ap.add_argument('events_jsonl',nargs='*',help='one or more ordered semantic-event chunks')
    ap.add_argument('--out-prefix',default='out/prov_trace64')
    ap.add_argument('--value',action='append')
    ap.add_argument('--at-rip')
    ap.add_argument('--at-idx',type=int)
    ap.add_argument('--tid',type=int,default=None)
    ap.add_argument('--explain-reg',action='append')
    ap.add_argument('--explain-addr',action='append')
    ap.add_argument('--explain-size',type=int,default=8)
    ap.add_argument('--explain-slot',action='append',help='hex offset from RSP at target, e.g. 8B0 or 280')
    ap.add_argument('--dump-nodes',action='store_true')
    ap.add_argument('--max-depth',type=int,default=35);ap.add_argument('--max-nodes',type=int,default=400)
    ap.add_argument('--max-leaf-visits',type=int,default=50000)
    ap.add_argument('--frontier-manifest',help='JSON frontier output; defaults to <out-prefix>.frontier.json')
    ap.add_argument('--chunk-id',default=None);ap.add_argument('--chunk-start',type=int,default=None);ap.add_argument('--chunk-end',type=int,default=None)
    ap.add_argument('--previous-chunk',default=None);ap.add_argument('--continuity-out',default=None)
    ap.add_argument('--dedup-mode',choices=('ordered','exact','none'),default='ordered',help='ordered uses O(threads) high-water dedup for ordered/overlapping chunks; exact reproduces V5 set-based dedup')
    ap.add_argument('--progress-every',type=int,default=0,help='emit replay/RSS checkpoint every N accepted events')
    ap.add_argument('--self-test',action='store_true')
    args=ap.parse_args()
    if args.self_test:
        run_self_test();return
    if not args.events_jsonl:
        ap.error('events_jsonl is required unless --self-test is used')
    prefix=Path(args.out_prefix);prefix.parent.mkdir(parents=True,exist_ok=True)
    target_rip=parse_int(args.at_rip);target_vals={parse_int(x) for x in args.value or []};target_vals.discard(None)
    prov=Prov(capture_write_events=bool(target_vals));root_specs=[];expl=[];parsed=0;replayed=0;target_ev=None
    seen_events=set() if args.dedup_mode=='exact' else None;highwater={}
    hits_path=prefix.with_suffix('.hits.txt');hits_stream=hits_path.open('w',encoding='utf-8')
    t0=time.perf_counter();stop=False
    try:
        for events_path in args.events_jsonl:
            if stop:break
            with Path(events_path).open('rb') as f:
                for line in f:
                    if not line.strip():continue
                    ev=json_loads(line);parsed+=1
                    tid=ev.get('tid');idx=ev.get('idx')
                    if args.dedup_mode=='exact':
                        key=(tid,idx)
                        if key in seen_events:continue
                        seen_events.add(key)
                    elif args.dedup_mode=='ordered':
                        prev=highwater.get(tid)
                        if prev is not None and idx is not None and idx<=prev:continue
                        if idx is not None:highwater[tid]=idx
                    if args.tid is not None and tid!=args.tid:continue
                    replayed+=1
                    if args.progress_every and replayed%args.progress_every==0:
                        print(f'[V6 PROGRESS] replayed={replayed} parsed={parsed} nodes={len(prov.nodes)} mem_bytes={len(prov.mem_cell)} rss_kb={rss_kb()} elapsed={time.perf_counter()-t0:.2f}',flush=True)
                    rip=parse_int(ev.get('rip'))
                    is_target=(target_rip is not None and rip==target_rip) or (args.at_idx is not None and idx==args.at_idx)
                    if is_target:
                        prov.sync_pre(ev)
                        for ma in ev.get('memory') or []:
                            if ma.get('access') != 'write':prov.sync_mem_old(ev,ma)
                        target_ev=ev
                        for r in args.explain_reg or []:
                            n=prov.origin_reg(ev['tid'],canonical_reg(r));root_specs.append((f"REG {r} before idx={ev['idx']} rip={ev['rip']}",n));expl.append(f"REG {r} node={n}\n"+("NOT FOUND" if n is None else prov.tree(n,args.max_depth,args.max_nodes)))
                        for a in args.explain_addr or []:
                            aa=parse_int(a);n=None if aa is None else prov.origin_addr(aa,args.explain_size);root_specs.append((f"ADDR {a}",n));expl.append(f"ADDR {a} node={n}\n"+("NOT FOUND" if n is None else prov.tree(n,args.max_depth,args.max_nodes)))
                        rsp=parse_int((ev.get('pre_regs') or {}).get('rsp'))
                        for slot in args.explain_slot or []:
                            off=parse_int(slot);aa=None if rsp is None or off is None else (rsp+off)&MASK64;n=None if aa is None else prov.origin_addr(aa,args.explain_size)
                            root_specs.append((f"SLOT RSP+0x{slot} addr={fmt(aa)}",n));expl.append(f"SLOT RSP+0x{slot} addr={fmt(aa)} node={n}\n"+("NOT FOUND" if n is None else prov.tree(n,args.max_depth,args.max_nodes)))
                        stop=True;break
                    if target_vals:
                        for r,v in (ev.get('pre_regs') or {}).items():
                            x=parse_int(v)
                            if x in target_vals:hits_stream.write(f"STATE-HIT value={fmt(x)} idx={ev['idx']} tid={ev['tid']} rip={ev['rip']} reg={r} ins={ev.get('ins','')}\n")
                        for ma in ev.get('memory') or []:
                            x=parse_int(ma.get('old'))
                            if x in target_vals:hits_stream.write(f"MEM-HIT value={fmt(x)} idx={ev['idx']} tid={ev['tid']} rip={ev['rip']} ea={ma.get('ea')} access={ma.get('access')} ins={ev.get('ins','')}\n")
                    current_writes=prov.apply_event(ev)
                    if target_vals:
                        for w in current_writes:
                            if w.value in target_vals:hits_stream.write(f"WRITE-HIT value={fmt(w.value)} idx={w.idx} tid={w.tid} rip={fmt(w.rip)} dest={w.dest} node={w.node} ins={w.ins}\n")
    finally:
        hits_stream.close()
    if target_ev is None and (args.explain_reg or args.explain_addr or args.explain_slot):expl.append('TARGET NOT FOUND')
    (prefix.with_suffix('.explain.txt')).write_text('\n\n'.join(expl)+'\n' if expl else '',encoding='utf-8')
    chains=[];leaves=[]
    for label,n in root_specs:
        if n is None:continue
        chains.append(f"=== {label} root=#{n} ===\n{prov.chain(n)}")
        leaves.append(f"=== {label} root=#{n} ===\n{prov.leaves(n,args.max_leaf_visits)}")
    (prefix.with_suffix('.chain.txt')).write_text('\n\n'.join(chains)+'\n' if chains else '',encoding='utf-8')
    (prefix.with_suffix('.leaves.txt')).write_text('\n\n'.join(leaves)+'\n' if leaves else '',encoding='utf-8')
    if args.dump_nodes:
        write_nodes(prefix.with_suffix('.nodes.csv'),prov)
        write_nodes_json(prefix.with_suffix('.json'),prov)
    manifest_path=Path(args.frontier_manifest) if args.frontier_manifest else prefix.with_suffix('.frontier.json')
    manifest_path.parent.mkdir(parents=True,exist_ok=True)
    manifest_path.write_text(json.dumps(make_frontier_manifest(prov,root_specs,parsed,target_ev,args),indent=2)+'\n',encoding='utf-8')
    elapsed=time.perf_counter()-t0
    summary=(f"events_read={parsed}\nevents_replayed={replayed}\nnodes={len(prov.nodes)}\nwrites={prov.write_count}\ncontrol_nodes={prov.control_count}\nwarnings={prov.warning_count}\nmem_tracked_bytes={len(prov.mem_cell)}\nmem_external_bytes={prov.memory_stats['external_bytes']}\nmem_mismatch_bytes={prov.memory_stats['mismatch_bytes']}\nrss_kb={rss_kb()}\nelapsed_seconds={elapsed:.6f}\njson_backend={'orjson' if _orjson is not None else 'stdlib'}\ndedup_mode={args.dedup_mode}\nfrontier={manifest_path}\nversion=v6-trace64-authoritative-root-capture\n")
    (prefix.with_suffix('.summary.txt')).write_text(summary,encoding='utf-8')
    print(f"events={parsed} replayed={replayed} nodes={len(prov.nodes)} writes={prov.write_count} mem_bytes={len(prov.mem_cell)} rss_kb={rss_kb()} elapsed={elapsed:.2f}s")
    print(f"wrote {prefix.with_suffix('.summary.txt')} and {manifest_path}")
if __name__=='__main__':main()

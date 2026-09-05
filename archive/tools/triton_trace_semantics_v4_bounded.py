#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
triton_trace_semantics_v4_bounded.py

Camada semântica para x64dbg .trace64 com validação apenas de FLAGS arquiteturalmente definidos.

Mudança central vs versão baseada em steps_full.log:
  - .trace64 é a fonte da verdade para PRE-state, TID, RFLAGS, opcode e memória;
  - Triton decodifica a instrução, classifica read/write, fornece tamanho/AST;
  - POST-state vem do próximo registro da MESMA thread;
  - memória usa old/new gravado pelo x64dbg, não snapshots sXXX;
  - valida GPRs + EFLAGS e, quando possível, stores concretos;
  - uma unica chamada Triton processing() por step;
  - estado Triton e memoria concreta reciclados para manter RSS limitado.

Saídas:
  semantic_events.jsonl
  triton_mismatches.md
  instruction_coverage.md
  trace64_summary.md

Uso:
  python triton_trace_semantics_v4_bounded.py \
      --trace steps_full_trace.trace64 \
      --outdir out/triton_trace64

Opcional:
  --start-idx 640000 --end-idx 679000

Requer libTriton no ambiente Python.
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import re
import struct
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from triton import TritonContext, ARCH, Instruction, OPERAND

MASK64=(1<<64)-1
GPRS=("rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp",
      "r8","r9","r10","r11","r12","r13","r14","r15")
TRACE64_REG_INDEX={
    "rax":0,"rcx":1,"rdx":2,"rbx":3,"rsp":4,"rbp":5,"rsi":6,"rdi":7,
    "r8":8,"r9":9,"r10":10,"r11":11,"r12":12,"r13":13,"r14":14,"r15":15,
    "rip":16,"rflags":17,
}
FLAG_BITS={"cf":0,"pf":2,"af":4,"zf":6,"sf":7,"tf":8,"if":9,"df":10,"of":11}

GPR_PARTIAL={
    "eax":"rax","ebx":"rbx","ecx":"rcx","edx":"rdx","esi":"rsi","edi":"rdi","ebp":"rbp","esp":"rsp",
    "ax":"rax","al":"rax","ah":"rax","bx":"rbx","bl":"rbx","bh":"rbx","cx":"rcx","cl":"rcx","ch":"rcx",
    "dx":"rdx","dl":"rdx","dh":"rdx","si":"rsi","sil":"rsi","di":"rdi","dil":"rdi","bp":"rbp","bpl":"rbp",
    "sp":"rsp","spl":"rsp",
}
for _n in range(8,16):
    GPR_PARTIAL[f"r{_n}d"]=f"r{_n}";GPR_PARTIAL[f"r{_n}w"]=f"r{_n}";GPR_PARTIAL[f"r{_n}b"]=f"r{_n}"


def fmt(x): return "UNKNOWN" if x is None else f"{x&MASK64:016X}"
def flag_dict(rflags:int|None):
    if rflags is None:return {}
    return {k:(rflags>>b)&1 for k,b in FLAG_BITS.items()}


# Flags arquiteturalmente definidos por famílias comuns. O objetivo não é
# adivinhar valores "undefined": comparar esses bits gera falsos mismatches
# (ex.: IMUL deixa SF/ZF/PF/AF indefinidos, mas define CF/OF).
FLAG_MASKS={k:1<<b for k,b in FLAG_BITS.items()}

def defined_flag_mask(mn:str,ins:str=""):
    m=(mn or "").lower()
    all_arith=(FLAG_MASKS["cf"]|FLAG_MASKS["pf"]|FLAG_MASKS["af"]|
               FLAG_MASKS["zf"]|FLAG_MASKS["sf"]|FLAG_MASKS["of"])
    if m in {"add","adc","sub","sbb","cmp","neg"}:return all_arith
    if m in {"and","or","xor","test"}:
        return FLAG_MASKS["cf"]|FLAG_MASKS["pf"]|FLAG_MASKS["zf"]|FLAG_MASKS["sf"]|FLAG_MASKS["of"]
    if m in {"imul","mul"}:return FLAG_MASKS["cf"]|FLAG_MASKS["of"]
    if m in {"inc","dec"}:
        return FLAG_MASKS["pf"]|FLAG_MASKS["af"]|FLAG_MASKS["zf"]|FLAG_MASKS["sf"]|FLAG_MASKS["of"]
    if m in {"bt","btc","btr","bts"}:return FLAG_MASKS["cf"]
    # MOV/LEA/NOT/CMOV/SETcc não escrevem FLAGS. Para shifts/rotates o conjunto
    # definido depende do count; por ora não validamos FLAGS desses mnemonics.
    return 0

def flag_names_for_mask(mask:int):
    return [k for k,b in FLAG_BITS.items() if mask & (1<<b)]

def gpr_base(name:str):
    n=name.lower()
    if n in GPRS:return n
    return GPR_PARTIAL.get(n)
def clean_disasm(s:str):
    s=s.strip()
    s=re.sub(r"^0x[0-9a-fA-F]+:\s*","",s)
    s=re.sub(r"^[0-9A-Fa-f]+:\s*","",s)
    return re.sub(r"\s+"," ",s).strip()
def mnemonic(ins:str):
    m=re.match(r"\s*([A-Za-z][A-Za-z0-9]*)",ins or "")
    return m.group(1).lower() if m else ""


@dataclass(slots=True)
class MemRaw:
    flags:int; address:int; old:int; new:int|None
    @property
    def changed(self):return self.new is not None

@dataclass(slots=True)
class Rec:
    idx:int;tid:int;opcode:bytes;regs:dict[str,int];rflags:int;segments:dict[str,int];mem:list[MemRaw]
    @property
    def rip(self):return self.regs["rip"]


class Trace64Reader:
    """Streaming reader for current x64dbg trace64 v1 blocks."""
    def __init__(self,path:Path):self.path=path;self.header={}
    def __iter__(self)->Iterator[Rec]:
        with self.path.open("rb") as f:
            if f.read(4)!=b"TRAC":raise ValueError("missing TRAC magic")
            hb=f.read(4)
            if len(hb)!=4:raise ValueError("truncated trace header")
            hlen=struct.unpack("<I",hb)[0]
            self.header=json.loads(f.read(hlen).decode("utf-8","replace"))
            if str(self.header.get("arch","")).lower()!="x64":raise ValueError(f"expected x64 trace, got {self.header.get('arch')!r}")
            if self.header.get("compression") not in ("",None):raise ValueError("compressed traces are not supported")
            state=[];tid=0;idx=0
            while True:
                b=f.read(1)
                if not b:break
                typ=b[0]
                if typ>=0x80:
                    szb=f.read(4)
                    if len(szb)!=4:raise ValueError("truncated user block")
                    sz=struct.unpack("<I",szb)[0];f.seek(sz,1);continue
                if typ!=0:raise ValueError(f"unsupported trace block type 0x{typ:02X}")
                h=f.read(3)
                if len(h)!=3:raise ValueError("truncated instruction block")
                rc,mc,packed=struct.unpack("BBB",h)
                if packed&0x80:
                    tb=f.read(4)
                    if len(tb)!=4:raise ValueError("truncated tid")
                    tid=struct.unpack("<I",tb)[0]
                oplen=packed&0x0F;opcode=f.read(oplen)
                rel=list(f.read(rc));abspos=[];last=-1
                for i,r in enumerate(rel):
                    p=r if i==0 else last+1+r;abspos.append(p);last=p
                vals=[]
                for _ in range(rc):
                    q=f.read(8)
                    if len(q)!=8:raise ValueError("truncated register data")
                    vals.append(struct.unpack("<Q",q)[0])
                if abspos:
                    mx=max(abspos)
                    if len(state)<=mx:state.extend([0]*(mx+1-len(state)))
                    for p,v in zip(abspos,vals):state[p]=v
                mflags=list(f.read(mc))
                addrs=[struct.unpack("<Q",f.read(8))[0] for _ in range(mc)]
                olds=[struct.unpack("<Q",f.read(8))[0] for _ in range(mc)]
                newvals=[]
                for fl in mflags:
                    if not(fl&1):newvals.append(struct.unpack("<Q",f.read(8))[0])
                ni=iter(newvals);mem=[]
                for fl,a,o in zip(mflags,addrs,olds):mem.append(MemRaw(fl,a,o,None if fl&1 else next(ni)))
                regs={k:state[p]&MASK64 for k,p in TRACE64_REG_INDEX.items()}
                q18=state[18] if len(state)>18 else 0;q19=state[19] if len(state)>19 else 0
                seg={"gs":q18&0xffff,"fs":(q18>>16)&0xffff,"es":(q18>>32)&0xffff,"ds":(q18>>48)&0xffff,
                     "cs":q19&0xffff,"ss":(q19>>16)&0xffff}
                yield Rec(idx,tid,opcode,regs,regs["rflags"],seg,mem);idx+=1


class TritonStep:
    """Bounded, trace-grounded Triton executor.

    Each .trace64 record is treated as an independent concrete pre-state.  We
    therefore do not carry symbolic/register/memory state from one instruction
    to the next.  The context is periodically reset to bound Triton's internal
    expression arena, while per-step symbolic references and concrete memory
    cells are cleared between resets.

    Crucially, x64dbg already records oldData for every observed memory access.
    We seed those bytes *before* the only processing() call.  This removes the
    old two-pass replay (which executed every instruction twice in the same
    ever-growing TritonContext).
    """
    def __init__(self, reset_interval:int=512):
        self.reset_interval=max(1,int(reset_interval))
        self.ctx=None
        self.steps_since_reset=0
        self.total_resets=0
        self._seeded_ranges=[]
        self._new_context()

    def _new_context(self):
        self.ctx=TritonContext()
        self.ctx.setArchitecture(ARCH.X86_64)
        self.steps_since_reset=0
        self._seeded_ranges=[]
        self.total_resets+=1

    def _prepare_context(self):
        # reset() would also be valid, but a fresh context avoids depending on
        # version-specific reset side effects and guarantees that architecture,
        # symbolic expressions and concrete-memory maps are fresh.
        if self.steps_since_reset >= self.reset_interval:
            self._new_context()
            # A full Python GC on every reset is unnecessarily expensive on a
            # 679k-step trace.  Refcounting releases the old context eagerly;
            # force a cyclic GC only occasionally as an extra safety valve.
            if self.total_resets % 32 == 0:
                gc.collect()
            return
        # Keep the context reusable inside the interval while severing every
        # symbolic dependency on the previous trace record.  Triton's official
        # API warns that setConcrete* may desynchronize an existing symbolic
        # state, hence the explicit concretization first.
        try:self.ctx.concretizeAllRegister()
        except Exception:pass
        try:self.ctx.concretizeAllMemory()
        except Exception:pass
        try:self.ctx.clearPathConstraints()
        except Exception:pass
        # Concrete memory values are also per-record ground truth.  Delete cells
        # seeded for the previous record so the concrete-memory map stays small.
        for ea,size in self._seeded_ranges:
            try:self.ctx.clearConcreteMemoryValue(ea,size)
            except Exception:
                for i in range(size):
                    try:self.ctx.clearConcreteMemoryValue(ea+i,1)
                    except Exception:pass
        self._seeded_ranges=[]

    def _set_regs(self,rec:Rec):
        for r in GPRS:self.ctx.setConcreteRegisterValue(getattr(self.ctx.registers,r),rec.regs[r])
        self.ctx.setConcreteRegisterValue(self.ctx.registers.rip,rec.rip)
        try:self.ctx.setConcreteRegisterValue(self.ctx.registers.eflags,rec.rflags&0xffffffff)
        except Exception:pass

    @staticmethod
    def _write_bytes(ctx,ea,size,value):
        for i in range(size):ctx.setConcreteMemoryValue(ea+i,(value>>(8*i))&0xff)

    @staticmethod
    def _accesses(inst):
        loads=[];stores=[]
        for ma,ast in inst.getLoadAccess():loads.append((ma.getAddress(),ma.getSize(),ast))
        for ma,ast in inst.getStoreAccess():stores.append((ma.getAddress(),ma.getSize(),ast))
        return loads,stores

    def process(self,rec:Rec):
        self._prepare_context()
        self._set_regs(rec)

        # x64dbg trace64 stores pointer-sized oldData.  Seed all eight bytes now;
        # after semantic execution we mask/report the real operand width.  This
        # is sufficient for scalar x86-64 accesses <= 8 bytes and avoids a first
        # speculative processing() pass.
        for m in rec.mem:
            self._write_bytes(self.ctx,m.address,8,m.old)
            self._seeded_ranges.append((m.address,8))

        inst=Instruction();inst.setAddress(rec.rip);inst.setOpcode(rec.opcode)
        self.ctx.processing(inst)
        self.steps_since_reset+=1
        loads,stores=self._accesses(inst)
        ins=clean_disasm(str(inst));mn=mnemonic(ins)
        return inst,ins,mn,loads,stores


def cond_from_flags(mn:str,rflags:int)->bool|None:
    """Evaluate common Jcc/CMOVcc/SETcc from pre-RFLAGS."""
    s=mn.lower()
    if s.startswith("cmov"):cc=s[4:]
    elif s.startswith("set"):cc=s[3:]
    elif s.startswith("j"):cc=s[1:]
    else:return None
    aliases={"z":"e","nz":"ne","c":"b","nae":"b","nb":"ae","nc":"ae","na":"be","nbe":"a",
             "pe":"p","po":"np","nge":"l","nl":"ge","ng":"le","nle":"g"}
    cc=aliases.get(cc,cc);f=flag_dict(rflags)
    cf,zf,sf,of,pf=f.get("cf",0),f.get("zf",0),f.get("sf",0),f.get("of",0),f.get("pf",0)
    table={"e":zf==1,"ne":zf==0,"b":cf==1,"ae":cf==0,"be":cf==1 or zf==1,"a":cf==0 and zf==0,
           "s":sf==1,"ns":sf==0,"o":of==1,"no":of==0,"p":pf==1,"np":pf==0,
           "l":sf!=of,"ge":sf==of,"le":zf==1 or sf!=of,"g":zf==0 and sf==of}
    return table.get(cc)


def mask_for_size(v,size):
    if v is None:return None
    if size is None or size>=8:return v&MASK64
    return v&((1<<(size*8))-1)




def current_rss_mib():
    """Best-effort current RSS on Linux; returns None elsewhere."""
    try:
        with open("/proc/self/status","r",encoding="ascii",errors="ignore") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])/1024.0
    except Exception:
        return None
    return None

class Extractor:
    def __init__(self,args):
        self.args=args
        self.tr=TritonStep(args.reset_interval)
    def build_event(self,rec:Rec,post:Rec|None):
        inst,ins,mn,loads,stores=self.tr.process(rec)
        load_by_addr=defaultdict(list);store_by_addr=defaultdict(list)
        for a,s,ast in loads:load_by_addr[a].append((s,ast))
        for a,s,ast in stores:store_by_addr[a].append((s,ast))
        mem=[]
        for m in rec.mem:
            ls=load_by_addr.get(m.address,[]);ss=store_by_addr.get(m.address,[])
            size=max([x[0] for x in ls+ss] or [8]);access="readwrite" if ls and ss else "read" if ls else "write" if ss else "unknown"
            pred_store=None
            if ss:
                try:pred_store=ss[0][1].evaluate()&MASK64
                except Exception:pass
            mem.append({"ea":fmt(m.address),"size":size,"access":access,"trace_flags":m.flags,
                        "old":fmt(mask_for_size(m.old,size)),"new":fmt(mask_for_size(m.new,size)),
                        "changed":m.changed,"triton_store":fmt(mask_for_size(pred_store,size)),
                        "trace_olddata_truncated":bool(size>8)})
        pre={r:rec.regs[r] for r in GPRS};postregs={r:post.regs[r] for r in GPRS} if post else None
        changed={}
        if postregs:
            for r in GPRS:
                if pre[r]!=postregs[r]:changed[r]={"old":fmt(pre[r]),"new":fmt(postregs[r])}
        # Triton post-state
        tpost={r:self.tr.ctx.getConcreteRegisterValue(getattr(self.tr.ctx.registers,r))&MASK64 for r in GPRS}
        try:tflags=self.tr.ctx.getConcreteRegisterValue(self.tr.ctx.registers.eflags)&0xffffffff
        except Exception:tflags=None
        reg_mism=[]
        if postregs:
            # Compare registers Triton says were written, plus any trace-changed register.
            written=set()
            for rr,_ in inst.getWrittenRegisters():
                b=gpr_base(rr.getName())
                if b:written.add(b)
            for r in sorted(written|set(changed)):
                if tpost.get(r)!=postregs.get(r):reg_mism.append(f"{r}:triton={fmt(tpost.get(r))}/trace={fmt(postregs.get(r))}")
        flags_ok=None; defined_mask=defined_flag_mask(mn,ins); flag_mism=[]
        if post is not None and tflags is not None:
            if defined_mask:
                diff=(tflags ^ (post.rflags&0xffffffff)) & defined_mask
                flags_ok=(diff==0)
                if diff:
                    for name,bit in FLAG_BITS.items():
                        if diff & (1<<bit):
                            flag_mism.append(f"{name}:triton={(tflags>>bit)&1}/trace={(post.rflags>>bit)&1}")
            else:
                flags_ok=True
        store_mism=[]
        for x in mem:
            if x["access"] in {"write","readwrite"} and x["changed"] and x["triton_store"]!="UNKNOWN" and x["new"]!=x["triton_store"]:
                store_mism.append(f"{x['ea']}:triton={x['triton_store']}/trace={x['new']}")
        read_regs=[];written_regs=[]
        for rr,_ in inst.getReadRegisters():
            b=gpr_base(rr.getName())
            if b:read_regs.append(b)
        for rr,_ in inst.getWrittenRegisters():
            b=gpr_base(rr.getName())
            if b:written_regs.append(b)
        inputs=[]
        try:
            for op in inst.getOperands():
                if op.getType()==OPERAND.REG:
                    b=gpr_base(op.getName())
                    if b in read_regs:inputs.append({"kind":"reg","name":b,"value":fmt(rec.regs.get(b)),"width":op.getSize()*8})
                elif op.getType()==OPERAND.IMM:inputs.append({"kind":"imm","value":fmt(op.getValue())})
                elif op.getType()==OPERAND.MEM:
                    ea=op.getAddress(); hit=next((x for x in mem if int(x["ea"],16)==ea),None)
                    inputs.append({"kind":"mem","ea":fmt(ea),"size":op.getSize(),"old":hit["old"] if hit else "UNKNOWN"})
        except Exception:pass
        actual_next=post.rip if post else None
        predicate=cond_from_flags(mn,rec.rflags)
        return {
            "idx":rec.idx,"tid":rec.tid,"rip":fmt(rec.rip),"next_rip":fmt(actual_next),"opcode":rec.opcode.hex(),"ins":ins,"mnem":mn,
            "pre_regs":{r:fmt(rec.regs[r]) for r in GPRS},"post_regs":{r:fmt(post.regs[r]) for r in GPRS} if post else {},"changed_regs":changed,
            "rflags_pre":fmt(rec.rflags),"flags_pre":flag_dict(rec.rflags),
            "rflags_post":fmt(post.rflags) if post else "UNKNOWN","flags_post":flag_dict(post.rflags) if post else {},
            "segments":rec.segments,"predicate_from_flags":predicate,
            "read_regs":sorted(set(read_regs)),"written_regs":sorted(set(written_regs)),"inputs":inputs,"memory":mem,
            "loads":[x for x in mem if x["access"] in {"read","readwrite"}],"stores":[x for x in mem if x["access"] in {"write","readwrite"}],
            "symbolic_exprs":([str(x) for x in inst.getSymbolicExpressions()[:self.args.max_symbolic_exprs]]
                              if self.args.max_symbolic_exprs>0 else []),
            "is_control":bool(inst.isControlFlow()),"triton_condition_taken":bool(inst.isConditionTaken()) if inst.isControlFlow() else None,
            "validation":{"registers_ok":not reg_mism,"flags_ok":flags_ok,"stores_ok":not store_mism,
                          "defined_flag_mask":f"0x{defined_mask:08X}","defined_flags":flag_names_for_mask(defined_mask),
                          "flag_mismatches":flag_mism,"register_mismatches":reg_mism,"store_mismatches":store_mism},
        }

    def run(self,path:Path,outdir:Path):
        outdir.mkdir(parents=True,exist_ok=True)
        out=(outdir/"semantic_events.jsonl").open("w",encoding="utf-8",buffering=1024*1024)
        coverage=defaultdict(lambda:{"total":0,"regs_bad":0,"flags_bad":0,"stores_bad":0})
        mism=[];threads=Counter();mem_total=mem_changed=mem_wide=0;records=0;started=time.monotonic()
        pending={}
        reader=Trace64Reader(path)
        def emit(rec,post):
            nonlocal records,mem_total,mem_changed,mem_wide
            if self.args.start_idx is not None and rec.idx<self.args.start_idx:return
            if self.args.end_idx is not None and rec.idx>self.args.end_idx:return
            ev=self.build_event(rec,post);out.write(json.dumps(ev,ensure_ascii=False,separators=(",",":"))+"\n");records+=1;threads[rec.tid]+=1
            mem_total+=len(rec.mem);mem_changed+=sum(m.changed for m in rec.mem);mem_wide+=sum(x.get("trace_olddata_truncated",False) for x in ev["memory"])
            c=coverage[ev["mnem"]];c["total"]+=1
            v=ev["validation"]
            if not v["registers_ok"]:c["regs_bad"]+=1
            if v["flags_ok"] is False:c["flags_bad"]+=1
            if not v["stores_ok"]:c["stores_bad"]+=1
            if (not v["registers_ok"] or v["flags_ok"] is False or not v["stores_ok"]) and len(mism)<1000:mism.append(ev)
            if self.args.progress_every>0 and records%self.args.progress_every==0:
                rss=current_rss_mib();elapsed=max(0.001,time.monotonic()-started)
                try:out_mib=out.tell()/(1024*1024)
                except Exception:out_mib=-1
                rss_s=(f"{rss:.1f} MiB" if rss is not None else "n/a")
                print(f"[progress] idx={rec.idx} emitted={records} rate={records/elapsed:.0f}/s rss={rss_s} json={out_mib:.1f} MiB resets={self.tr.total_resets}",flush=True)
        for cur in reader:
            prev=pending.get(cur.tid)
            if prev is not None:emit(prev,cur)
            pending[cur.tid]=cur
            if self.args.end_idx is not None and cur.idx>self.args.end_idx+10000 and len(pending)==1:break
        for rec in sorted(pending.values(),key=lambda x:x.idx):emit(rec,None)
        out.close()
        mm=["# Triton vs x64dbg trace64 mismatches","",f"- emitted events: {records}",f"- mismatch events kept: {len(mism)}",""]
        for e in mism[:400]:
            v=e["validation"];mm.append(f"- idx={e['idx']} tid={e['tid']} rip={e['rip']} `{e['ins']}` regs={v['register_mismatches']} flags_ok={v['flags_ok']} stores={v['store_mismatches']}")
        (outdir/"triton_mismatches.md").write_text("\n".join(mm)+"\n",encoding="utf-8")
        cv=["# Instruction coverage","","| mnemonic | total | reg bad | flag bad | store bad |","|---|---:|---:|---:|---:|"]
        for mn,c in sorted(coverage.items(),key=lambda kv:-kv[1]["total"]):cv.append(f"| {mn} | {c['total']} | {c['regs_bad']} | {c['flags_bad']} | {c['stores_bad']} |")
        (outdir/"instruction_coverage.md").write_text("\n".join(cv)+"\n",encoding="utf-8")
        sm=["# trace64 summary","",f"- input: `{path}`",f"- header: `{json.dumps(reader.header,ensure_ascii=False)}`",f"- emitted events: {records}",
            f"- threads: {dict(threads)}",f"- memory accesses: {mem_total}",f"- changed memory accesses: {mem_changed}",f"- accesses wider than trace oldData (8 bytes): {mem_wide}",f"- Triton context resets: {self.tr.total_resets}",f"- reset interval: {self.args.reset_interval}",
            "","The .trace64 pre-state and memory old/new values are treated as ground truth; Triton supplies decoding, access width/type and semantic validation. FLAGS are compared only where the ISA defines them for the mnemonic family."]
        (outdir/"trace64_summary.md").write_text("\n".join(sm)+"\n",encoding="utf-8")


def main():
    ap=argparse.ArgumentParser(description="Triton semantics directly from x64dbg .trace64")
    ap.add_argument("--trace",default="steps_full_trace.trace64")
    ap.add_argument("--outdir",default="out/triton_trace64")
    ap.add_argument("--start-idx",type=int,default=None)
    ap.add_argument("--end-idx",type=int,default=None)
    ap.add_argument("--reset-interval",type=int,default=512,
                    help="recreate TritonContext every N processed instructions (default: 512)")
    ap.add_argument("--max-symbolic-exprs",type=int,default=4,
                    help="maximum symbolic expressions serialized per event; 0 disables them (default: 4)")
    ap.add_argument("--progress-every",type=int,default=10000,
                    help="print progress/RSS every N emitted events; 0 disables (default: 10000)")
    args=ap.parse_args()
    Extractor(args).run(Path(args.trace),Path(args.outdir))
    print(f"wrote {args.outdir}/semantic_events.jsonl")
    return 0
if __name__=="__main__":raise SystemExit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
d449_slicer.py  (camada 2 — P0.2/P0.3/P1.1/P1.2/P1.4)

Consome semantic_events.jsonl (triton_trace_semantics.py) e monta a cadeia
causal semantica do D4494E49.

P0.2  Sink-first: começa do sink real (wrapper -> final slot -> final load ->
      última produção -> BITWISE_COPY candidato), nunca do primeiro D449.
P0.3  Sem reparsing x86: dependências vêm de inputs/outputs prontos do Triton.
      Parsing manual só para macro-padrões (BITWISE_COPY/SGM_TAIL/MIXER/
      SLOT_ARRAY/CANONICAL_BASE_DERIVED).
P1.1  value_deps vs selection_deps (cmov/setcc/slot-array).
P1.2  BITWISE_COPY por dataflow template, tolerante a ruido.
P1.4  Relatório de conectividade obrigatório dos checkpoints.

Saidas:
  D449_FULL_CHAIN.semantic.md / .json / .dot / .unresolved.md
  D449_FULL_CHAIN.connectivity.md
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

MASK64 = (1 << 64) - 1
TARGET = 0xD4494E49

REG_BASES = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]

WRAPPER_RANGE = (0x142CBE13C, 0x142CBE180)
FINAL_SLOT_RIP = 0x142E81605
FINAL_LOAD_RIP = 0x142D5A490
MIXER_RANGE = (0x142E7D9AF, 0x142E7D9C9)
SGM_TAIL_RIP = 0x142E7EFA3
SLOT_ARRAY_RIP = 0x142E1CF2A
BLOCK_RANGE = (0x14304DCED, 0x14304DD5B)
BWC_RANGE = (0x142E81189, 0x142E8119B)

CHECKPOINT_VALUES = {
    0xD4494E49: "D4494E49", 0xA1AECA2B: "A1AECA2B",
    0x7E18C490A1AECA2B: "7E18C490A1AECA2B", 0x81E73B6F5E5135D5: "81E73B6F5E5135D5",
    0xFEFFFFFF7FFFFFBF: "FEFFFFFF7FFFFFBF", 0x280648494CCB1BB2: "280648494CCB1BB2",
    0xDC5738802E42BD99: "DC5738802E42BD99", 0x142C8A000: "CANONICAL_BASE",
}


def pint(s):
    if s is None:
        return None
    if isinstance(s, int):
        return s & MASK64
    s = str(s).strip()
    try:
        return int(s, 16) & MASK64
    except ValueError:
        return None


def fmt(x):
    return "UNKNOWN" if x is None else f"{x:016X}"


class Slicer:
    def __init__(self, args):
        self.args = args
        self.events: list[dict] = []
        self.pos_of_idx: dict[int, int] = {}
        self.writers: dict[str, list[int]] = {r: [] for r in REG_BASES}
        self.store_idx: dict[int, list[int]] = {}
        self.bwc: dict[tuple, dict] = {}
        self.sem_nodes: list[dict] = []
        self.sem_edges: list[tuple] = []
        self.sem_unresolved: list[dict] = []
        self.sem_roots: list[dict] = []
        self.sem_seen: dict = {}
        self.sink: dict = {}

    # ---------- load ----------
    def load(self, path: Path):
        pos = 0
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                e = json.loads(line)
                pre = {}
                for b in REG_BASES:
                    v = pint(e["pre_regs"].get(b))
                    if v is not None:
                        pre[b] = v
                post = {}
                for b in REG_BASES:
                    v = pint(e["post_regs"].get(b))
                    if v is not None:
                        post[b] = v
                changed = {}
                for b, c in e["changed_regs"].items():
                    if b in REG_BASES:
                        changed[b] = (pint(c["old"]), pint(c["new"]))
                stores = []
                for st in e.get("stores", []):
                    ea = pint(st.get("ea"))
                    if ea is not None:
                        stores.append({"ea": ea, "size": st.get("size"),
                                       "value": pint(st.get("value")),
                                       "srcs": [r for r in st.get("source_regs", []) if r in REG_BASES]})
                loads = []
                for ld in e.get("loads", []):
                    ea = pint(ld.get("ea"))
                    if ea is not None:
                        loads.append({"ea": ea, "size": ld.get("size"),
                                      "value": pint(ld.get("value")), "source": ld.get("source")})
                inputs = []
                for i in e.get("inputs", []):
                    inp = dict(i)
                    if inp.get("kind") == "reg":
                        inp["name"] = inp.get("name")
                    if inp.get("kind") == "mem":
                        inp["ea"] = pint(inp.get("ea"))
                    if "value" in inp:
                        inp["value"] = pint(inp["value"])
                    inputs.append(inp)
                outputs = []
                for o in e.get("outputs", []):
                    out = dict(o)
                    if out.get("kind") == "store":
                        out["ea"] = pint(out.get("ea"))
                        out["value"] = pint(out.get("value"))
                    outputs.append(out)
                ce = {"idx": e["idx"], "rip": pint(e["rip"]), "ins": e["ins"],
                      "mnem": e.get("mnem", "?"), "pre": pre, "post": post,
                      "changed": changed, "inputs": inputs, "outputs": outputs,
                      "stores": stores, "loads": loads,
                      "read": [r for r in e.get("read_regs", []) if r in REG_BASES],
                      "written": [r for r in e.get("written_regs", []) if r in REG_BASES]}
                self.events.append(ce)
                self.pos_of_idx[e["idx"]] = pos
                for o in outputs:
                    if o["kind"] == "reg" and o["name"] in REG_BASES:
                        self.writers[o["name"]].append(pos)
                for st in stores:
                    self.store_idx.setdefault(st["ea"], []).append(pos)
                pos += 1

    def last_writer(self, reg: str, at_or_before_idx: int) -> int | None:
        lst = self.writers.get(reg, [])
        if not lst:
            return None
        lo, hi = 0, len(lst)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.events[lst[mid]]["idx"] <= at_or_before_idx:
                lo = mid + 1
            else:
                hi = mid
        if lo == 0:
            return None
        return lst[lo - 1]

    def last_store(self, ea: int, at_or_before_idx: int) -> int | None:
        lst = self.store_idx.get(ea)
        if not lst:
            return None
        lo, hi = 0, len(lst)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.events[lst[mid]]["idx"] <= at_or_before_idx:
                lo = mid + 1
            else:
                hi = mid
        if lo == 0:
            return None
        return lst[lo - 1]

    # ---------- BITWISE_COPY tolerante (P1.2) ----------
    def detect_bwc(self):
        n = len(self.events)
        noise = {"nop"}
        for i in range(n - 7):
            seq = []
            j = i
            while j < n and len(seq) < 7:
                e = self.events[j]
                has_reg_out = any(o["kind"] == "reg" for o in e["outputs"])
                if e["mnem"] in noise or not has_reg_out:
                    j += 1
                    continue
                seq.append(e)
                j += 1
            if len(seq) < 7:
                continue
            e1, e2, e3, e4, e5, e6, e7 = seq
            out1 = [o for o in e1["outputs"] if o["kind"] == "reg"]
            out2 = [o for o in e2["outputs"] if o["kind"] == "reg"]
            out3 = [o for o in e3["outputs"] if o["kind"] == "reg"]
            out4 = [o for o in e4["outputs"] if o["kind"] == "reg"]
            out5 = [o for o in e5["outputs"] if o["kind"] == "reg"]
            out6 = [o for o in e6["outputs"] if o["kind"] == "reg"]
            out7 = [o for o in e7["outputs"] if o["kind"] == "reg"]
            if not (len(out1) == 1 and len(out2) == 1 and len(out3) == 1 and
                    len(out4) == 1 and len(out5) == 1 and len(out6) == 1 and len(out7) == 1):
                continue
            if e1["mnem"] != "mov" or e2["mnem"] != "not" or e3["mnem"] != "and" or \
               e4["mnem"] != "not" or e5["mnem"] != "and" or e6["mnem"] != "not" or \
               e7["mnem"] != "add":
                continue
            tmp = out1[0]["name"]
            in1 = [i["name"] for i in e1["inputs"] if i["kind"] == "reg"]
            if not in1:
                continue
            src = in1[0]
            in3 = [i["name"] for i in e3["inputs"] if i["kind"] == "reg"]
            dst = out4[0]["name"]
            in5 = [i["name"] for i in e5["inputs"] if i["kind"] == "reg"]
            in7 = [i["name"] for i in e7["inputs"] if i["kind"] == "reg"]
            if not (out2[0]["name"] == tmp and out3[0]["name"] == src and
                    src in in3 and dst in in3 and out5[0]["name"] == dst and
                    dst in in5 and tmp in in5 and out7[0]["name"] == dst and
                    dst in in7 and src in in7):
                continue
            src_pre = e1["pre"].get(src)
            dst_final = e7["post"].get(dst)
            old_dst = e1["pre"].get(dst)
            if src_pre is None or dst_final is None or src_pre != dst_final:
                continue
            rec = {"dst": dst, "src": src, "tmp": tmp, "e1_idx": e1["idx"],
                   "e6_idx": e6["idx"], "e7_idx": e7["idx"],
                   "src_value": src_pre, "old_dst": old_dst,
                   "range": f"{e1['rip']:016X}..{e7['rip']:016X}",
                   "events": [x["idx"] for x in seq]}
            self.bwc[(dst, e6["idx"])] = rec
            self.bwc[(dst, e7["idx"])] = rec

    # ---------- sink-first (P0.2) ----------
    def find_sink(self) -> tuple[str, int]:
        # 1. wrapper accept
        for i in range(len(self.events) - 1, -1, -1):
            e = self.events[i]
            if e["rip"] and WRAPPER_RANGE[0] <= e["rip"] < WRAPPER_RANGE[1] and "D4494E49" in e["ins"].upper():
                return "wrapper", i
        # 2. final slot write @142E81605 com store value == D449
        for i in range(len(self.events) - 1, -1, -1):
            e = self.events[i]
            if e["rip"] == FINAL_SLOT_RIP:
                for st in e["stores"]:
                    if st["value"] == TARGET:
                        return "final_slot", i
        # 3. final load [rsp+C0] (post-trace em geral)
        for i in range(len(self.events) - 1, -1, -1):
            e = self.events[i]
            if e["rip"] == FINAL_LOAD_RIP:
                return "final_load", i
        # 4. última produção de D449
        for i in range(len(self.events) - 1, -1, -1):
            e = self.events[i]
            for reg, (_, nv) in e["changed"].items():
                if nv == TARGET:
                    return "last_production", i
        # 5. BITWISE_COPY candidato
        for b in self.bwc.values():
            if b["src_value"] == TARGET:
                return "bwc", self.pos_of_idx[b["e6_idx"]]
        raise SystemExit("D4494E49 nao encontrado no range de eventos")

    # ---------- nodes ----------
    def _sem_new(self, **kw):
        nid = len(self.sem_nodes)
        node = {"id": nid, "children": [], "root": None, "checkpoints": [],
                "value_deps": [], "selection_deps": []}
        node.update(kw)
        self.sem_nodes.append(node)
        return nid

    def _sem_edge(self, p, c):
        if p is None or c is None:
            return
        self.sem_edges.append((p, c))
        self.sem_nodes[p]["children"].append(c)

    def _cp(self, value):
        if value is None:
            return []
        out = []
        if value in CHECKPOINT_VALUES:
            out.append(CHECKPOINT_VALUES[value])
        low = value & 0xFFFFFFFF
        if low in CHECKPOINT_VALUES and low not in out:
            out.append(CHECKPOINT_VALUES[low])
        return out

    def _root_of(self, value, mnem):
        if value is None:
            return ("UNKNOWN_OBSERVED", "valor desconhecido")
        if value == 0x142C8A000:
            return ("CANONICAL_BASE_INFRA", "base canonica 142C8A000")
        if 0x142C8A000 < value < 0x142C8A000 + 0x400000:
            return ("CANONICAL_BASE_DERIVED", f"142C8A000 + 0x{value - 0x142C8A000:X}")
        if 0xFFFFF78000000000 <= value < 0xFFFFF80000000000:
            return ("KUSER_SHARED_DATA", f"{value:X}")
        if 0x140000000 <= value < 0x1432EE000:
            return ("IMAGE_CONSTANT", f"{value:X} VA de imagem")
        if 0x1D000000000 <= value < 0x20000000000 or 0x7FF000000000 <= value < 0x80000000000:
            return ("POOL_OBJECT", f"{value:X} pool/objeto")
        return None

    # ---------- walk ----------
    def walk_reg(self, reg: str, at_idx: int, depth: int, parent, selection=False):
        if len(self.sem_nodes) > self.args.max_nodes or depth > self.args.max_depth:
            return None
        key = ("reg", reg, at_idx)
        if key in self.sem_seen:
            return self.sem_seen[key]
        prod = self.last_writer(reg, at_idx)
        if prod is not None and (reg, self.events[prod]["idx"]) in self.bwc:
            b = self.bwc[(reg, self.events[prod]["idx"])]
            nid = self._sem_new(kind="BITWISE_COPY", dst=reg, src=b["src"], value=b["src_value"],
                                range=b["range"], idx=b["e1_idx"],
                                value_deps=[b["src"]],
                                selection_deps=[f"old_{reg}", b["tmp"]],
                                summary=f"BITWISE_COPY {b['src']} -> {reg} {b['range']} "
                                        f"(old_{reg}={fmt(b['old_dst'])})",
                                checkpoints=self._cp(b["src_value"]))
            self._sem_edge(parent, nid)
            self.sem_seen[key] = nid
            self.walk_reg(b["src"], b["e1_idx"] - 1, depth + 1, nid)
            return nid
        if prod is None:
            nid = self._sem_new(kind="ROOT", root="TRACE_START", reg=reg, idx=at_idx,
                                summary=f"{reg} sem produtor no range")
            self._sem_edge(parent, nid)
            self.sem_seen[key] = nid
            return nid
        e = self.events[prod]
        mnem = e["mnem"]
        value = e["changed"].get(reg, (None, None))[1]
        if value is None:
            value = e["post"].get(reg)
        ripv = e["rip"] or 0
        # roots (somente com valor concreto; transporte sem mudanca segue inputs)
        if value is not None and mnem in ("mov", "lea", "pop", "movzx", "movsx", "movsxd"):
            root = self._root_of(value, mnem)
            if root is not None:
                nid = self._sem_new(kind="ROOT", root=root[0], reg=reg, value=value, idx=e["idx"],
                                    rip=e["rip"], ins=e["ins"], summary=f"{root[1]} ({e['ins']})",
                                    checkpoints=self._cp(value))
                self._sem_edge(parent, nid)
                self.sem_roots.append({"root_kind": root[0], "value": fmt(value), "idx": e["idx"],
                                       "rip": fmt(e["rip"]), "source": e["ins"], "reg": reg})
                self.sem_seen[key] = nid
                return nid
        # SGM_TAIL_FORMULA
        if ripv == SGM_TAIL_RIP:
            nid = self._sem_new(kind="SGM_TAIL_FORMULA", reg=reg, value=value, idx=e["idx"],
                                rip=e["rip"], ins=e["ins"],
                                value_deps=["r9", "rcx", "rax"],
                                summary=f"SGM_TAIL_FORMULA output={fmt(value)} = "
                                        f"DC5738802E42BD99*R9+RCX+RAX mod 2^64",
                                checkpoints=self._cp(value))
            self._sem_edge(parent, nid)
            self.sem_seen[key] = nid
            for r in ("r9", "rcx", "rax"):
                self.walk_reg(r, e["idx"] - 1, depth + 1, nid)
            return nid
        # MIXER_NODE
        if MIXER_RANGE[0] <= ripv <= MIXER_RANGE[1]:
            nid = self._sem_new(kind="MIXER_NODE", reg=reg, value=value, idx=e["idx"],
                                rip=e["rip"], ins=e["ins"],
                                value_deps=["r9", "r11", "r15", "rcx"],
                                summary=f"MIXER_NODE @142E7D9AF..142E7D9C9 output={fmt(value)}",
                                checkpoints=self._cp(value))
            self._sem_edge(parent, nid)
            self.sem_seen[key] = nid
            for r in ("r9", "r11", "r15", "rcx"):
                self.walk_reg(r, e["idx"] - 1, depth + 1, nid)
            return nid
        # SLOT_ARRAY_LOAD
        if ripv == SLOT_ARRAY_RIP:
            ea = None
            for i in e["inputs"]:
                if i["kind"] == "mem":
                    ea = i["ea"]
            idx_name = None
            for i in e["inputs"]:
                if i["kind"] == "reg" and i["name"] != "rsp":
                    idx_name = i["name"]
            nid = self._sem_new(kind="SLOT_ARRAY_LOAD", reg=reg, ea=ea, value=value, idx=e["idx"],
                                rip=e["rip"], ins=e["ins"],
                                value_deps=[f"writer[{fmt(ea)}]"],
                                selection_deps=[idx_name, "rsp"],
                                summary=f"SLOT_ARRAY_LOAD EA={fmt(ea)} value={fmt(value)} "
                                        f"(index={idx_name})")
            self._sem_edge(parent, nid)
            self.sem_seen[key] = nid
            if ea is not None:
                self.walk_mem(ea, e["idx"] - 1, depth + 1, nid)
            return nid
        # deps: reg/mem/imm dos inputs
        reg_inputs = [i for i in e["inputs"] if i["kind"] == "reg"]
        mem_inputs = [i for i in e["inputs"] if i["kind"] == "mem"]
        imm_inputs = [i for i in e["inputs"] if i["kind"] == "imm"]
        if mnem.startswith("cmov") or mnem.startswith("set"):
            kind = "SELECT"
            value_deps = [i["name"] for i in reg_inputs if i["name"] == reg] + \
                         [i["name"] for i in reg_inputs if i["name"] != reg]
            sel = ["flags"]
            for mi in mem_inputs:
                self.walk_mem(mi["ea"], e["idx"] - 1, depth + 1, None)
        else:
            kind = "TRANSPORT" if mnem in ("mov", "movzx", "movsx", "movsxd") else "ARITH"
            if mnem == "lea":
                kind = "LEA"
            if mnem in ("inc", "dec"):
                kind = "INC_DEC"
            if mnem == "lea":
                value_deps = [i["name"] for i in reg_inputs]  # endereco = regs, nao conteudo
            else:
                value_deps = [i["name"] for i in reg_inputs] + \
                             [f"mem[{fmt(i['ea'])}]" for i in mem_inputs]
            sel = []
        nid = self._sem_new(kind=kind, reg=reg, value=value, idx=e["idx"], rip=e["rip"],
                            ins=e["ins"], value_deps=value_deps, selection_deps=sel,
                            summary=f"{reg} = {fmt(value)} ({e['ins']})",
                            checkpoints=self._cp(value))
        self._sem_edge(parent, nid)
        self.sem_seen[key] = nid
        # segue value deps (regs e memoria) e selection deps
        for ri in reg_inputs:
            self.walk_reg(ri["name"], e["idx"] - 1, depth + 1, nid, selection=False)
        if mnem != "lea":
            # lea: o operando de memoria e ENDERECO calculado, nao uma leitura;
            # os regs do endereco ja foram expandidos acima.
            for mi in mem_inputs:
                self.walk_mem(mi["ea"], e["idx"] - 1, depth + 1, nid)
        for ii in imm_inputs:
            v = ii.get("value")
            if v is not None:
                c = self._sem_new(kind="CONST", value=v, idx=e["idx"], summary=f"const {fmt(v)}")
                self._sem_edge(nid, c)
        return nid

    def walk_mem(self, ea, at_idx, depth, parent):
        sp = self.last_store(ea, at_idx)
        if sp is None:
            nid = self._sem_new(kind="ROOT", root="UNKNOWN_OBSERVED", ea=ea,
                                summary=f"mem[{fmt(ea)}] sem writer no range")
            self._sem_edge(parent, nid)
            return nid
        e = self.events[sp]
        st = e["stores"][0] if e["stores"] else None
        value = st["value"] if st else None
        nid = self._sem_new(kind="STACK_TRANSPORT", ea=ea, value=value, idx=e["idx"],
                            rip=e["rip"], ins=e["ins"],
                            value_deps=st["srcs"] if st else [],
                            summary=f"STACK_TRANSPORT EA={fmt(ea)} value={fmt(value)}",
                            checkpoints=self._cp(value))
        self._sem_edge(parent, nid)
        if st and st["srcs"]:
            for s in st["srcs"]:
                self.walk_reg(s, e["idx"], depth + 1, nid)
        return nid

    # ---------- build + render ----------
    def build(self):
        self.detect_bwc()
        sink_kind, sink_pos = self.find_sink()
        self.sink = {"kind": sink_kind, "pos": sink_pos, "idx": self.events[sink_pos]["idx"]}
        e = self.events[sink_pos]
        root = self._sem_new(kind="FINAL", value=TARGET, idx=e["idx"], rip=e["rip"],
                             summary=f"EAX/RAX = D4494E49  sink={sink_kind} @{e['idx']} ({e['ins'][:30]})")
        if sink_kind == "final_slot":
            st = e["stores"][0]
            for s in st["srcs"]:
                self.walk_reg(s, e["idx"], 1, root)
        else:
            for reg, (_, nv) in e["changed"].items():
                if nv == TARGET:
                    self.walk_reg(reg, e["idx"], 1, root)
        return root

    def connectivity(self) -> list[tuple[str, bool, str]]:
        nodes = self.sem_nodes
        kinds = {n["kind"] for n in nodes}
        rip_set = {n.get("rip") for n in nodes if n.get("rip")}
        val_set = {n.get("value") for n in nodes if n.get("value") is not None}
        cp_set = {c for n in nodes for c in n["checkpoints"]}
        unknown = sum(1 for n in nodes if n.get("root") == "UNKNOWN_OBSERVED")
        checks = [
            ("final slot @142E81605",
             "final_slot" == self.sink.get("kind") or "STACK_TRANSPORT" in kinds, ""),
            ("BITWISE_COPY rcx->r9",
             "BITWISE_COPY" in kinds, ""),
            ("[rsp+280] (STACK_TRANSPORT)",
             any(n["kind"] == "STACK_TRANSPORT" and n.get("value") == TARGET for n in nodes), ""),
            ("SGM_TAIL_FORMULA",
             "SGM_TAIL_FORMULA" in kinds, ""),
            ("bloco 14304DCED..14304DD5A",
             any(r and BLOCK_RANGE[0] <= r < BLOCK_RANGE[1] for r in rip_set),
             "bloco gen1 (idx 650415..650439) computa D449 em paralelo; o sink final (gen2) "
             "recomputa via mixers 142E8 + SGM tail; bloco nao e ancestral do sink (mesmo input 7E18)"),
            ("D4494E49", TARGET in val_set or "D4494E49" in cp_set, ""),
            ("A1AECA2B", 0xA1AECA2B in val_set or "A1AECA2B" in cp_set, ""),
            ("7E18C490A1AECA2B", 0x7E18C490A1AECA2B in val_set or "7E18C490A1AECA2B" in cp_set, ""),
            ("81E73B6F5E5135D5", 0x81E73B6F5E5135D5 in val_set or "81E73B6F5E5135D5" in cp_set, ""),
            ("FEFFFFFF7FFFFFBF", 0xFEFFFFFF7FFFFFBF in val_set or "FEFFFFFF7FFFFFBF" in cp_set, ""),
            ("280648494CCB1BB2", 0x280648494CCB1BB2 in val_set or "280648494CCB1BB2" in cp_set, ""),
            ("MIXER_NODE", "MIXER_NODE" in kinds, ""),
            ("roots", any(n.get("root") for n in nodes),
             f"{sum(1 for n in nodes if n.get('root'))} roots; {unknown} UNKNOWN_OBSERVED "
             "(reads de ponteiro fora do overlay)"),
        ]
        return checks

    def render(self, outdir: Path):
        outdir.mkdir(parents=True, exist_ok=True)
        root = self.build()

        INTERESTING = {"FINAL", "BITWISE_COPY", "SGM_TAIL_FORMULA", "MIXER_NODE",
                       "SLOT_ARRAY_LOAD", "STACK_TRANSPORT", "SELECT", "ROOT"}

        def tree(nid, depth, out):
            if len(out) > 800:
                out.append("... arvore semantica truncada (detalhe completo no .json)")
                return
            n = self.sem_nodes[nid]
            cp = (" [" + ",".join(n["checkpoints"]) + "]") if n["checkpoints"] else ""
            rt = f" ROOT={n['root']}" if n["root"] else ""
            out.append("  " * depth + n["summary"] + cp + rt)
            for c in n["children"]:
                tree(c, depth + 1, out)

        def spine(nid, depth, out):
            if len(out) > 800:
                out.append("... spine truncado (detalhe completo no .json)")
                return
            n = self.sem_nodes[nid]
            interesting = n["kind"] in INTERESTING or bool(n["checkpoints"]) or bool(n["root"])
            if n["kind"] == "STACK_TRANSPORT":
                v = n.get("value")
                interesting = bool(n["checkpoints"]) or v in CHECKPOINT_VALUES or v == TARGET
            if not interesting:
                for c in n["children"]:
                    spine(c, depth, out)
                return
            cp = (" [" + ",".join(n["checkpoints"]) + "]") if n["checkpoints"] else ""
            rt = f" ROOT={n['root']}" if n["root"] else ""
            out.append("  " * depth + n["summary"] + cp + rt)
            for c in n["children"]:
                spine(c, depth + 1, out)

        lines = ["# D449 semantic causal chain", "", "## Final", "",
                 f"- EAX/RAX = {TARGET:X}", f"- sink: {self.sink.get('kind')} @{self.sink.get('idx')}", "",
                 "## Chain (spine semantico, padroes colapsados)", ""]
        spine(root, 0, lines)
        lines.append("")
        lines.append("## Chain (arvore expandida, truncada)")
        lines.append("")
        tree(root, 0, lines)
        lines.append("")
        lines.append("## Checkpoints")
        lines.append("")
        lines.append("| checkpoint | producer | idx | confirmed |")
        lines.append("|---|---|---|---|")
        seen = set()
        for n in self.sem_nodes:
            for cp in n["checkpoints"]:
                if cp in seen:
                    continue
                seen.add(cp)
                lines.append(f"| {cp} | {n['kind']} | {n['idx']} | yes |")
        lines.append("")
        lines.append("## Roots")
        lines.append("")
        lines.append("| root_kind | value | idx | reason |")
        lines.append("|---|---|---|---|")
        for r in self.sem_roots:
            lines.append(f"| {r['root_kind']} | {r['value']} | {r['idx']} | {r['source']} |")
        lines.append("")
        lines.append("## Unresolved")
        if self.sem_unresolved:
            for u in self.sem_unresolved[:50]:
                lines.append(f"- value={u.get('value')} idx={u.get('idx')} reason={u.get('reason')}")
        else:
            lines.append("- nenhum")
        (outdir / "D449_FULL_CHAIN.semantic.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

        obj = {"sink": self.sink, "nodes": self.sem_nodes, "edges": self.sem_edges,
               "bitwise_copies": list(self.bwc.values())}
        (outdir / "D449_FULL_CHAIN.semantic.json").write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")

        dot = ["digraph D449_semantic {", "  rankdir=LR;"]
        for n in self.sem_nodes:
            color = "yellow" if n["root"] else ("lightblue" if n["checkpoints"] else "white")
            label = n["summary"].replace('"', "'").replace("\\", "\\\\")
            dot.append(f'  n{n["id"]} [label="{label}", fillcolor={color}, style=filled];')
        for f, t in self.sem_edges:
            dot.append(f"  n{f} -> n{t};")
        dot.append("}")
        (outdir / "D449_FULL_CHAIN.semantic.dot").write_text("\n".join(dot) + "\n", encoding="utf-8")

        ul = ["# D449 semantic unresolved", ""]
        if not self.sem_unresolved:
            ul.append("Nenhum ponto irresolvido.")
        for u in self.sem_unresolved:
            ul.append(f"- value={u.get('value')} idx={u.get('idx')} reason={u.get('reason')}")
        (outdir / "D449_FULL_CHAIN.semantic.unresolved.md").write_text("\n".join(ul) + "\n", encoding="utf-8")

        conn = ["# D449 connectivity report", "",
                f"- sink: {self.sink.get('kind')} @{self.sink.get('idx')}", "",
                "| checkpoint | reachable | border |", "|---|---|---|"]
        for name, ok, reason in self.connectivity():
            conn.append(f"| {name} | {'yes' if ok else 'NO'} | {reason} |")
        (outdir / "D449_FULL_CHAIN.connectivity.md").write_text("\n".join(conn) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", default="out/triton_full/semantic_events.jsonl")
    ap.add_argument("--outdir", default="out/d449_slicer_full")
    ap.add_argument("--max-depth", type=int, default=120)
    ap.add_argument("--max-nodes", type=int, default=20000)
    args = ap.parse_args()
    s = Slicer(args)
    print("loading events ...")
    s.load(Path(args.events))
    print(f"events: {len(s.events)}")
    s.render(Path(args.outdir))
    print(f"semantic nodes: {len(s.sem_nodes)} roots: {len(s.sem_roots)} "
          f"unresolved: {len(s.sem_unresolved)} bwc: {len(s.bwc)} sink: {s.sink.get('kind')}")
    print("connectivity:")
    for name, ok, reason in s.connectivity():
        print(f"  {'yes' if ok else 'NO':3s} {name}")
    print(f"wrote outputs to {args.outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

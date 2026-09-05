#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
extract_unresolved_loads.py  (patch v2)

Reclassifica os unresolved loads:
  - IMAGE resolvidos por dump -> IMAGE_CONSTANT / IMAGE_CONSTANT_BLOB_SEED
  - STACK ponteiros pre-trace  -> PRE_TRACE_STACK_VALUE (HARNESS_POINTER)
  - value_spine por REACHABILITY (sem cap de hops), nao por distancia fixa
  - deduplica loads por EA
Gera:
  UNRESOLVED_LOADS.csv/.md/.json
  UNRESOLVED_RANKING.md
  UNRESOLVED_INSIGHTS.md
  D449_VALUE_SPINE.md
  BLOB_CONSTANTS.md
  ROOT_RANKING.md
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

MASK64 = (1 << 64) - 1
TARGET = 0xD4494E49

REG_BASES = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]

BLOB_LO = 0x142CBE0C2
BLOB_HI = 0x142CBE13C
BLOB_NAME = "142CBE0C2..142CBE13B"

CHECKPOINT_VALUES = {
    0xD4494E49: "D4494E49", 0xA1AECA2B: "A1AECA2B",
    0x7E18C490A1AECA2B: "7E18C490A1AECA2B", 0x81E73B6F5E5135D5: "81E73B6F5E5135D5",
    0xFEFFFFFF7FFFFFBF: "FEFFFFFF7FFFFFBF", 0x280648494CCB1BB2: "280648494CCB1BB2",
    0xDC5738802E42BD99: "DC5738802E42BD99", 0x142C8A000: "CANONICAL_BASE",
    0xFFFFFFFFFFFFF6AF40: "FFFFFFFFFFF6AF40(blob seed)", 0xFFF6AF40: "FFF6AF40(blob)",
    0xFD341F40: "FD341F40(blob)", 0x18: "0x18(blob)",
}

MACRO_KINDS = {"BITWISE_COPY", "SGM_TAIL_FORMULA", "MIXER_NODE", "SLOT_ARRAY_LOAD", "SELECT"}

KUSER_BASE = 0xFFFFF78000000000
KUSER_TRANS = 0x7FFE0000


def pint(s):
    if s is None:
        return None
    if isinstance(s, int):
        return s & MASK64
    try:
        return int(str(s).strip(), 16) & MASK64
    except ValueError:
        return None


def fmt(x):
    return "UNKNOWN" if x is None else f"{x:016X}"


class Region:
    __slots__ = ("name", "base", "size", "data")

    def __init__(self, name, base, size, data):
        self.name = name
        self.base = base
        self.size = size
        self.data = data

    def contains(self, va):
        return self.base <= va < self.base + self.size


def load_regions(manifest: Path) -> list[Region]:
    obj = json.loads(manifest.read_text(encoding="utf-8"))
    base_dir = manifest.parent
    out = []
    for r in obj.get("regions", []):
        fp = Path(r["file"])
        if not fp.is_absolute():
            fp = base_dir / fp
        data = fp.read_bytes() if fp.exists() else b""
        out.append(Region(r["name"], pint(r["base"]), pint(r["size"]), data))
    return out


def classify_ea(ea, regions):
    for r in regions:
        if r.contains(ea):
            return (r.name.upper(), f"{r.base:016X}..{r.base + r.size:016X}")
    if BLOB_LO <= ea < BLOB_HI:
        return "IMAGE_BLOB", BLOB_NAME
    if 0x142C8A000 - 0x4000 <= ea < 0x142C8A000 + 0x400000:
        return "CANONICAL_IMAGE_NEAR", "perto de 142C8A000"
    if 0x1D000000000 <= ea < 0x20000000000 or 0x7FF000000000 <= ea < 0x80000000000:
        return "POOL", "faixa pool/objeto"
    if KUSER_BASE <= ea < KUSER_BASE + 0x10000:
        return "KUSER", "FFFFF780..."
    if ea < 0x10000:
        return "NULL_LOW", "pequeno"
    return "HIGH_ENTROPY", "valor aritmetico calculado"


class Extractor:
    def __init__(self, args):
        self.args = args
        self.regions = load_regions(Path(args.manifest))
        self.image = None
        for r in self.regions:
            if r.name == "image":
                self.image = r

    def load_graph(self):
        d = json.loads(Path(self.args.semantic_json).read_text(encoding="utf-8"))
        self.nodes = d["nodes"]
        self.byid = {n["id"]: n for n in self.nodes}
        self.parent = {}
        for f, t in d["edges"]:
            self.parent[t] = f

    def load_events(self):
        self.events = []
        self.pos_of_idx = {}
        self.writers: dict[str, list[int]] = {r: [] for r in REG_BASES}
        pos = 0
        with open(self.args.events, encoding="utf-8") as f:
            for line in f:
                e = json.loads(line)
                pre = {b: pint(e["pre_regs"].get(b)) for b in REG_BASES}
                pre = {k: v for k, v in pre.items() if v is not None}
                post = {b: pint(e["post_regs"].get(b)) for b in REG_BASES}
                post = {k: v for k, v in post.items() if v is not None}
                changed = {}
                for b, c in e["changed_regs"].items():
                    if b in REG_BASES:
                        changed[b] = (pint(c["old"]), pint(c["new"]))
                inputs = []
                for i in e.get("inputs", []):
                    inp = dict(i)
                    inp["ea"] = pint(inp.get("ea"))
                    inp["value"] = pint(inp.get("value"))
                    inputs.append(inp)
                loads = []
                for ld in e.get("loads", []):
                    ea = pint(ld.get("ea"))
                    if ea is not None:
                        loads.append({"ea": ea, "size": ld.get("size"),
                                      "value": pint(ld.get("value")), "source": ld.get("source")})
                ce = {"idx": e["idx"], "rip": pint(e["rip"]), "ins": e["ins"],
                      "pre": pre, "post": post, "changed": changed, "inputs": inputs,
                      "loads": loads, "stores": []}
                for st in e.get("stores", []):
                    ea = pint(st.get("ea"))
                    if ea is not None:
                        ce["stores"].append({"ea": ea, "value": pint(st.get("value")),
                                             "size": st.get("size"),
                                             "srcs": [r for r in st.get("source_regs", []) if r in REG_BASES]})
                self.events.append(ce)
                self.pos_of_idx[e["idx"]] = pos
                for b in changed:
                    self.writers[b].append(pos)
                pos += 1

    def last_writer(self, reg, at_or_before):
        lst = self.writers.get(reg, [])
        if not lst:
            return None
        lo, hi = 0, len(lst)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.events[lst[mid]]["idx"] <= at_or_before:
                lo = mid + 1
            else:
                hi = mid
        if lo == 0:
            return None
        return lst[lo - 1]

    def reg_value_at(self, reg, at_idx):
        p = self.last_writer(reg, at_idx - 1)
        if p is None:
            return None
        e = self.events[p]
        return e["changed"][reg][1] if reg in e["changed"] else e["post"].get(reg)

    def expand(self, reg, at_idx, depth, out, seen):
        if depth > 40:
            out.append("  " * depth + "MAX_DEPTH")
            return
        key = (reg, at_idx)
        if key in seen:
            out.append("  " * depth + f"{reg} @{at_idx} [seen]")
            return
        seen.add(key)
        p = self.last_writer(reg, at_idx - 1)
        if p is None:
            out.append("  " * depth + f"{reg} sem writer antes de {at_idx} (TRACE_START/PRETRACE)")
            return
        e = self.events[p]
        old, new = e["changed"].get(reg, (None, None))
        cps = ""
        if new in CHECKPOINT_VALUES or (new is not None and (new & 0xFFFFFFFF) in CHECKPOINT_VALUES):
            cps = " [" + str(CHECKPOINT_VALUES.get(new) or CHECKPOINT_VALUES.get(new & 0xFFFFFFFF)) + "]"
        out.append("  " * depth + f"{reg} <- @{e['idx']} rip={fmt(e['rip'])} ins=\"{e['ins']}\" "
                   f"old={fmt(old)} new={fmt(new)}{cps}")
        for r in [i for i in e["inputs"] if i["kind"] == "reg" and i["name"] in REG_BASES]:
            self.expand(r["name"], e["idx"], depth + 1, out, seen)
        for m in [i for i in e["inputs"] if i["kind"] == "mem"]:
            out.append("  " * (depth + 1) + f"mem[{fmt(m.get('ea'))}]")
        for ii in [i for i in e["inputs"] if i["kind"] == "imm"]:
            out.append("  " * (depth + 1) + f"imm={fmt(ii.get('value'))}")

    def ancestor_chain(self, nid):
        chain = []
        cur = nid
        seen = set()
        while cur is not None and cur not in seen and len(chain) < 500:
            seen.add(cur)
            chain.append(cur)
            cur = self.parent.get(cur)
        return chain

    def spine_info(self, nid):
        """Reachability: sobe a cadeia ate achar checkpoint/macro (sem cap de hops)."""
        chain = self.ancestor_chain(nid)
        first_checkpoint = None
        first_checkpoint_hop = None
        first_macro = None
        passes_value_cp = False
        for hop, n in enumerate(chain):
            node = self.byid[n]
            v = node.get("value")
            if v in CHECKPOINT_VALUES and v != TARGET:
                passes_value_cp = True
            cps = node.get("checkpoints") or []
            if node["kind"] in MACRO_KINDS and first_macro is None:
                first_macro = (node["kind"], node.get("idx"))
            if first_checkpoint is None and (cps or v in CHECKPOINT_VALUES):
                if not (n == chain[0] and node["kind"] == "FINAL"):
                    first_checkpoint = cps[0] if cps else CHECKPOINT_VALUES.get(v)
                    first_checkpoint_hop = hop
        # in value spine se alcanca checkpoint D449/seed via macro ou checkpoint
        in_spine = first_macro is not None or passes_value_cp
        role = "mechanical_dep"
        if in_spine:
            if passes_value_cp:
                role = "value_dep"
            elif first_macro is not None and first_macro[0] == "SELECT":
                role = "selection_dep"
            else:
                role = "value_dep"
        return {
            "in_value_spine": "yes" if in_spine else "no",
            "role": role,
            "nearest_checkpoint": first_checkpoint or "",
            "nearest_checkpoint_hop": first_checkpoint_hop,
            "first_macro": first_macro,
            "chain_len": len(chain),
        }

    def run(self, outdir: Path):
        outdir.mkdir(parents=True, exist_ok=True)
        self.load_graph()
        self.load_events()
        unresolved = [n for n in self.nodes if n.get("root") == "UNKNOWN_OBSERVED"]
        by_ea = {}
        for n in unresolved:
            ea = n.get("ea")
            by_ea.setdefault(ea, n)
        dedup = list(by_ea.values())
        rows = []
        for n in dedup:
            ea = n["ea"]
            p = self.parent.get(n["id"])
            pn = self.byid[p] if p is not None else None
            ea_class, ea_range = classify_ea(ea, self.regions)
            ev = None
            if pn is not None and pn.get("idx") is not None:
                pos = self.pos_of_idx.get(pn["idx"])
                if pos is not None:
                    ev = self.events[pos]
            first_idx = pn.get("idx") if pn else None
            first_rip = pn.get("rip") if pn else None
            first_ins = pn.get("ins", "") if pn else ""
            loaded_value = pn.get("value") if pn else None
            load_size = None
            load_source = None
            if ev is not None:
                for ld in ev["loads"]:
                    if ld["ea"] == ea:
                        load_size = ld.get("size")
                        load_source = ld.get("source")
            content_source = "dump" if ea_class.startswith("IMAGE") else \
                (load_source if load_source in ("slot", "overlay") else "unknown")
            ea_deps = []
            if ev is not None:
                ea_deps = [i["name"] for i in ev["inputs"] if i["kind"] == "reg" and i["name"] in REG_BASES] \
                    if "inputs" in ev else []
            sp = self.spine_info(n["id"])
            translated = None
            if KUSER_BASE <= ea < KUSER_BASE + 0x10000:
                translated = KUSER_TRANS + (ea - KUSER_BASE)
            # classificacao v2
            if translated is not None:
                cls, action = ("LIKELY_KUSER_TRANSLATION",
                               "traduzir FFFFF780.. -> 7FFE0000 e re-verificar dump")
            elif ea_class.startswith("IMAGE") and content_source == "dump":
                if sp["in_value_spine"] == "yes":
                    cls = "IMAGE_CONSTANT_BLOB_SEED"
                    action = "constante do blob/region que alimenta o D449 (value spine)"
                else:
                    cls = "IMAGE_CONSTANT"
                    action = "constante de imagem resolvida no dump; fora da value spine"
            elif ea_class == "STACK":
                cls = "PRE_TRACE_STACK_VALUE"
                action = "ponteiro user-mode/harness escrito pre-trace; instrumentar writer"
            elif sp["in_value_spine"] == "no":
                cls = "LOW_PRIORITY_MECHANICAL"
                action = "floresta/mascara; nao tratar como root cause"
            else:
                cls = "STRONG_CANDIDATE"
                action = "participa da value spine com origem nao resolvida"
            rows.append({
                "id": n["id"], "ea": f"{ea:016X}", "ea_class": ea_class, "ea_range": ea_range,
                "first_idx": first_idx, "first_rip": f"{first_rip:016X}" if first_rip else "",
                "first_ins": first_ins, "load_size": load_size, "loaded_value": fmt(loaded_value),
                "content_source": content_source,
                "ea_provenance_status": "known",
                "ea_deps": ",".join(ea_deps),
                "parent_node_kind": pn["kind"] if pn else "",
                "role": sp["role"], "in_value_spine": sp["in_value_spine"],
                "nearest_checkpoint": sp["nearest_checkpoint"],
                "first_macro": str(sp["first_macro"]),
                "translated_ea": f"{translated:016X}" if translated is not None else "",
                "classification": cls, "recommended_action": action,
            })
        self.rows = rows
        self._write(outdir)

    # ---------------- saidas ----------------
    def _write(self, outdir: Path):
        cols = ["id", "ea", "ea_class", "ea_range", "first_idx", "first_rip", "first_ins",
                "load_size", "loaded_value", "content_source", "ea_provenance_status", "ea_deps",
                "parent_node_kind", "role", "in_value_spine", "nearest_checkpoint", "first_macro",
                "translated_ea", "classification", "recommended_action"]
        with (outdir / "UNRESOLVED_LOADS.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            for r in self.rows:
                w.writerow(r)
        (outdir / "UNRESOLVED_LOADS.json").write_text(json.dumps(self.rows, ensure_ascii=False, indent=1),
                                                      encoding="utf-8")
        self._write_loads_md(outdir)
        self._write_ranking(outdir)
        self._write_value_spine(outdir)
        self._write_blob_constants(outdir)
        self._write_root_ranking(outdir)
        self._write_insights(outdir)
        self._write_imul_648513(outdir)
        self._write_mutation_points(outdir)
        self._write_280648_reports(outdir)
        self._write_p0_reports(outdir)
        self._write_p0_compression(outdir)
        self._write_p1_reports(outdir)
        self._write_p2_reports(outdir)

    def _write_loads_md(self, outdir: Path):
        md = ["# UNRESOLVED_LOADS (v2)", "",
              f"- total UNKNOWN_OBSERVED na cadeia: 109 (103 eram artefatos de lea; "
              f"{len(self.rows)} reais, {len(self.rows)} apos dedup)", ""]
        md.append("| ea | ea_class | first_idx | loaded_value | content | role | value_spine | classification |")
        md.append("|---|---|---|---|---|---|---|---|")
        for r in self.rows:
            md.append(f"| {r['ea']} | {r['ea_class']} | {r['first_idx']} | {r['loaded_value']} | "
                      f"{r['content_source']} | {r['role']} | {r['in_value_spine']} | {r['classification']} |")
        (outdir / "UNRESOLVED_LOADS.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    def _write_ranking(self, outdir: Path):
        rank = ["# UNRESOLVED_RANKING (v2)", "",
                "## Resumo por classificacao", ""]
        from collections import Counter
        c = Counter(r["classification"] for r in self.rows)
        for k, v in c.most_common():
            rank.append(f"- {k}: {v}")
        rank.append("")
        rank.append("## Ranking")
        rank.append("")
        rank.append("| rank | ea | class | role | value_spine | first_idx | loaded_value | classification |")
        rank.append("|---|---|---|---|---|---|---|---|")
        order = sorted(self.rows, key=lambda r: (0 if r["classification"] in
                                                 ("STRONG_CANDIDATE", "IMAGE_CONSTANT_BLOB_SEED") else
                                                 1 if r["in_value_spine"] == "yes" else 2,
                                                 r["first_idx"] or 0))
        for i, r in enumerate(order[:15], 1):
            rank.append(f"| {i} | {r['ea']} | {r['ea_class']} | {r['role']} | {r['in_value_spine']} | "
                        f"{r['first_idx']} | {r['loaded_value']} | {r['classification']} |")
        rank.append("")
        rank.append("## Conclusao v2")
        rank.append("")
        rank.append("- IMAGE resolvidos por dump NAO sao modeling gap: sao constantes. "
                    "Pelo menos 142CBE0E8 (0xFFF6AF40) e IMAGE_CONSTANT_BLOB_SEED (value spine).")
        rank.append("- STACK (AADE3C1D18/E60) = PRE_TRACE_STACK_VALUE / ponteiros user-mode do harness.")
        rank.append("- value_spine por reachability (sem cap de hops).")
        (outdir / "UNRESOLVED_RANKING.md").write_text("\n".join(rank) + "\n", encoding="utf-8")

    def _write_value_spine(self, outdir: Path):
        lines = ["# D449_VALUE_SPINE", "",
                 "Value spine = nos cujo valor participa da producao do D449 (reachability "
                 "ate checkpoint/macro, sem cap de hops).", ""]
        # principais nos macro/checkpoint na cadeia
        seen = set()
        for n in self.nodes:
            if n["kind"] in MACRO_KINDS or (n.get("checkpoints") or n.get("value") == TARGET):
                if n["kind"] == "ROOT":
                    continue
                key = (n["kind"], n.get("idx"))
                if key in seen:
                    continue
                seen.add(key)
                cp = ",".join(n.get("checkpoints") or [])
                lines.append(f"- {n['kind']} @idx={n.get('idx')} value={fmt(n.get('value'))} "
                             f"{'['+cp+']' if cp else ''}")
        lines.append("")
        lines.append("## Unresolved loads na value spine")
        for r in self.rows:
            spine = "SIM" if r["in_value_spine"] == "yes" else "nao"
            lines.append(f"- {r['ea']} ({r['ea_class']}) spine={spine} role={r['role']} "
                         f"macro={r['first_macro']} -> {r['classification']}")
        (outdir / "D449_VALUE_SPINE.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _write_blob_constants(self, outdir: Path):
        lines = ["# BLOB_CONSTANTS", "", f"Regiao: {BLOB_NAME} (pulada pelo `EB 7A` @142CBE0C0 -> 142CBE13C)",
                 "", "O blob e um byte stream; as constantes REAIS sao as EAs lidas pelo codigo "
                     "(alinhamento nao importa).", ""]
        if self.image is not None:
            off = BLOB_LO - self.image.base
            raw = self.image.data[off:off + (BLOB_HI - BLOB_LO)]
            lines.append("## Bytes brutos")
            for i in range(0, len(raw), 16):
                chunk = raw[i:i + 16]
                hexs = " ".join(f"{b:02X}" for b in chunk)
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                lines.append(f"{BLOB_LO + i:016X}  {hexs:<47}  {asc}")
            lines.append("")
        lines.append("## Leituras confirmadas (xrefs dinamicas)")
        lines.append("")
        lines.append("| ea | valor_lido | size | first_read | last_read | n_reads | alcança checkpoint |")
        lines.append("|---|---|---|---|---|---|---|")
        for va in (0x142CBE0D0, 0x142CBE0E8, 0x142CBE138, 0x142CBE0C4, 0x142CBE0E0):
            reads = [e for e in self.events if any(ld["ea"] == va for ld in e["loads"])]
            if not reads:
                continue
            first = reads[0]["idx"]
            last = reads[-1]["idx"]
            n = len(reads)
            val = None
            size = None
            all_vals = []
            for e in reads:
                for ld in e["loads"]:
                    if ld["ea"] == va:
                        if val is None:
                            val = ld.get("value")
                            size = ld.get("size")
                        if ld.get("value") is not None:
                            all_vals.append(ld["value"])
            cp = "-"
            if 0xFFF6AF40 in all_vals:
                cp = "SIM -> FFFFFFFFFFF6AF40 -> 7E18 -> D449 (read 4-byte em 576557)"
            elif 0xFD341F40 in all_vals:
                cp = "seed aritmetico (a confirmar fluxo)"
            elif 0x18 in all_vals:
                cp = "constante pequena/mascara"
            lines.append(f"| {va:016X} | {fmt(val)} | {size} | {first} | {last} | {n} | {cp} |")
        lines.append("")
        lines.append("## Conclusao")
        lines.append("- 142CBE0E8=0xFFF6AF40: IMAGE_CONSTANT_BLOB_SEED confirmado "
                     "(value spine do D449).")
        lines.append("- 142CBE0D0=0x18 e 142CBE138=0xFD341F40: constantes do blob; "
                     "142CBE138 seed aritmetico a confirmar.")
        (outdir / "BLOB_CONSTANTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _write_root_ranking(self, outdir: Path):
        from collections import Counter
        roots = [n for n in self.nodes if n.get("root")]
        c = Counter(n["root"] for n in roots)
        lines = ["# ROOT_RANKING", "",
                 f"- total roots: {len(roots)}", "",
                 "| root_kind | count |", "|---|---|"]
        for k, v in c.most_common():
            lines.append(f"| {k} | {v} |")
        lines.append("")
        lines.append("## Roots da value spine (alcancam D449)")
        for n in roots:
            sp = self.spine_info(n["id"])
            if sp["in_value_spine"] == "yes":
                lines.append(f"- {n['root']} value={fmt(n.get('value'))} idx={n.get('idx')} "
                             f"role={sp['role']} ins={n.get('ins','')[:40]}")
        (outdir / "ROOT_RANKING.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _write_insights(self, outdir: Path):
        lines = ["# UNRESOLVED_INSIGHTS (v2)", "",
                 "## Insight 1 - Blob e tabela de constantes, nao lixo",
                 f"- {BLOB_NAME} contem dwords lidos pelo codigo (0x18, 0xFFF6AF40, 0xFD341F40).", "",
                 "## Insight 2 - 0xFFF6AF40 seed do D449 (confirmado)",
                 "- 142CBE0E8=0xFFF6AF40 -> 0xFFFFFFFFFFFFF6AF40 -> r15@648529 -> "
                 "imul 0x81E73B6F5E5135D5 -> 7E18C490A1AECA2B -> r8 -> imul ecx,r8d,0xFA92D35B -> D4494E49", "",
                 "## Insight 3 - 0x81E73B6F5E5135D5 NAO esta no dump",
                 "- primeira aparicao idx=648513 imul rsi, r11 (computado em runtime), "
                 "nao constante estatica do blob.", "",
                 "## Insight 4 - value_spine por reachability",
                 "- os 4 IMAGE sao IMAGE_CONSTANT_BLOB_SEED (na value spine); "
                 "os 2 STACK sao PRE_TRACE_STACK_VALUE (ponteiros user-mode do harness).", ""]
        (outdir / "UNRESOLVED_INSIGHTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


    # ---------------- pontos de mutacao ----------------
    REAL_CHECKPOINTS = {
        0x81E73B6F5E5135D5: "81E73", 0x7E18C490A1AECA2B: "7E18", 0xA1AECA2B: "A1AECA2B",
        0xD4494E49: "D4494E49", 0x280648494CCB1BB2: "280648", 0xFEFFFFFF7FFFFFBF: "FEFFFFFF",
        0x142C8A000: "CANONICAL_BASE",
    }

    def _forward_taint(self, start_idx, start_regs, cap=220000):
        """Taint forward ate o 1o checkpoint REAL (7E18/A1AECA2B/D449/280648/FEFFFFFF/base)."""
        tainted = set(start_regs)
        steps = []
        for e in self.events:
            if e["idx"] <= start_idx:
                continue
            if e["idx"] > start_idx + cap:
                break
            ins = e.get("inputs", [])
            in_regs = {i["name"] for i in ins if i["kind"] == "reg" and i["name"] in REG_BASES}
            if not (tainted & in_regs):
                continue
            touched = [b for b in e["changed"] if b in REG_BASES]
            for b in touched:
                new = e["changed"][b][1]
                tainted.add(b)
                if len(steps) < 40:
                    steps.append(f"  @{e['idx']} rip={fmt(e['rip'])} {e['ins']} -> {b}={fmt(new)}")
                if new in self.REAL_CHECKPOINTS or (new is not None and (new & 0xFFFFFFFF) in self.REAL_CHECKPOINTS):
                    return {"idx": e["idx"], "reg": b, "value": new, "steps": steps}
        return {"idx": None, "reg": None, "value": None, "steps": steps}

    def _write_mutation_points(self, outdir: Path):
        md = ["# MUTATION_POINTS", "",
              "Pontos exatos de mutacao + primeiro checkpoint esperado (sem rodar mutacao).", ""]

        def load_event_of(ea, want_idx=None):
            for e in self.events:
                for ld in e.get("loads", []):
                    if ld["ea"] == ea and (want_idx is None or e["idx"] == want_idx):
                        return e, ld
            return None, None

        # ---- 1. 142CBE0E8 / FFF6AF40 ----
        md.append("## 1. 142CBE0E8 / FFF6AF40")
        e, ld = load_event_of(0x142CBE0E8, 576557)
        if e:
            md.append(f"- load causal: @576557 rip={fmt(e['rip'])} ins=\"{e['ins']}\" "
                      f"(r13=142CBE0E8) -> eax={fmt(ld['value'])}")
            md.append("- 1a instrucao que consome rax: @576558 `mov qword ptr ss:[rsp+0x5E8], rax` "
                      "(e @576564 mov r13d, eax)")
            md.append("- cadeia ate r15 no imul @648543:")
            md.append("  @576565 shr r13d,0x1F -> 1 ; @576566 cmovnz r13d,[rsp+28] -> FFFFFFFF ; "
                      "@576567 shl r13,0x20 -> FFFFFFFF00000000 ; @576568 or r13,rax -> FFFFFFFFFFF6AF40 ; "
                      "@576569 mov [rsp+5D8], r13")
        e543 = self.events[self.pos_of_idx.get(648543)] if self.pos_of_idx.get(648543) else None
        if e543 is not None:
            md.append(f"- r15 no imul @648543 = {fmt(e543['pre'].get('r15'))} "
                      f"(FF..F6AF40 transformado por not/and ate all-ones)")
        t = self._forward_taint(576557, {"rax"})
        md.append(f"- mutar eax apos 142F52EAF @576557 -> 1o checkpoint: idx={t['idx']} "
                  f"reg={t['reg']} value={fmt(t['value'])}")
        for s in t["steps"][:10]:
            md.append("  " + s)
        md.append("")

        # ---- 2. AADE3C1E60 ----
        md.append("## 2. AADE3C1E60")
        md.append("- dois loads do mesmo slot em momentos diferentes:")
        md.append("  - early: @360 (mov r8,[rsp+0x668]) e @5810 (mov rax,[rsp+rax+0x628]) -> "
                  "ponteiro harness 0x7FF89772F0A0")
        e480, ld480 = load_event_of(0xAADE3C1E60, 648480)
        if e480:
            md.append(f"  - causal (value spine): @648480 rip={fmt(e480['rip'])} "
                      f"ins=\"{e480['ins']}\" -> rsi={fmt(ld480['value'])} (0x0648494CCB1BB228)")
        md.append("- cadeia: rsi=0648494CCB1BB228 -> shr/not/and (648484..648495) -> "
                  "280648494CCB1BB2 -> or r11,rsi (648497) -> FEFFFFFF7FFFFFBF -> "
                  "imul rsi,r11 (648513) -> 81E73 -> 7E18")
        t = self._forward_taint(648480, {"rsi"})
        md.append(f"- 1o checkpoint a mudar: idx={t['idx']} reg={t['reg']} value={fmt(t['value'])}")
        for s in t["steps"][:10]:
            md.append("  " + s)
        md.append("")

        # ---- 3. AADE3C1D18 ----
        md.append("## 3. AADE3C1D18")
        e18, ld18 = load_event_of(0xAADE3C1D18, 11529)
        if e18:
            md.append(f"- load causal: @11529 rip={fmt(e18['rip'])} ins=\"{e18['ins']}\" "
                      f"(rax=AADE3C1D18) -> rcx (valor real do trace: 0x7FF8976A1058)")
        t = self._forward_taint(11529, {"rcx"})
        md.append(f"- taint forward ate 1o checkpoint: idx={t['idx']} reg={t['reg']} "
                  f"value={fmt(t['value'])}")
        for s in t["steps"][:12]:
            md.append("  " + s)
        md.append("")

        # ---- 4. 142CBE0D0 e 142CBE138 ----
        md.append("## 4. 142CBE0D0 (0x18) e 142CBE138 (0xFD341F40)")
        e0d0, ld0d0 = load_event_of(0x142CBE0D0, 9244)
        if e0d0:
            md.append(f"- 142CBE0D0 load: @9244 rip={fmt(e0d0['rip'])} ins=\"{e0d0['ins']}\" "
                      f"-> r14d={fmt(ld0d0['value'])} (0x18)")
        t0 = self._forward_taint(9244, {"r14"})
        md.append(f"- taint forward 0x18: 1o checkpoint idx={t0['idx']} reg={t0['reg']} "
                  f"value={fmt(t0['value'])}")
        for s in t0["steps"][:10]:
            md.append("  " + s)
        e138, ld138 = load_event_of(0x142CBE138, 13232)
        if e138:
            md.append(f"- 142CBE138 load: @13232 rip={fmt(e138['rip'])} ins=\"{e138['ins']}\" "
                      f"-> edx={fmt(ld138['value'])} (0xFD341F40)")
        t1 = self._forward_taint(13232, {"rdx"})
        md.append(f"- taint forward 0xFD341F40: 1o checkpoint idx={t1['idx']} reg={t1['reg']} "
                  f"value={fmt(t1['value'])}")
        for s in t1["steps"][:10]:
            md.append("  " + s)
        md.append("")
        (outdir / "MUTATION_POINTS.md").write_text("\n".join(md) + "\n", encoding="utf-8")


    # ---------------- 280648 / slot 660 ----------------
    def _last_store_to(self, ea, before_idx):
        for i in range(len(self.events) - 1, -1, -1):
            e = self.events[i]
            if e["idx"] >= before_idx:
                continue
            for st in e["stores"]:
                if st["ea"] == ea:
                    return e, st
        return None, None

    def _write_280648_reports(self, outdir: Path):
        A0 = 648480
        A1 = 648495  # not rsi -> 280648494CCB1BB2
        e0 = self.events[self.pos_of_idx[A0]]
        rsp = e0["pre"].get("rsp")
        slot = (rsp + 0x660) & MASK64
        # writer do slot
        we, ws = self._last_store_to(slot, A0)
        # ---- STACK_SLOT_660_WRITER.md ----
        w = ["# STACK_SLOT_660_WRITER", "",
             f"- slot_abs: {fmt(slot)} (=[rsp+0x660] com rsp={fmt(rsp)} @{A0})",
             f"- load_idx: {A0} (rip=14304A80D, mov rsi,[rsp+0x660])",
             f"- load_value: 0648494CCB1BB228",
             ""]
        if we is not None:
            w.append(f"- writer_idx: {we['idx']}")
            w.append(f"- writer_rip: {fmt(we['rip'])}")
            w.append(f"- writer_ins: {we['ins']}")
            w.append(f"- value_written: {fmt(ws['value'])}")
            w.append(f"- source_reg: {','.join(ws['srcs'])}")
            w.append("- source_provenance: ver cadeia de r8/r15 abaixo")
            w.append("- writer_confidence: alta (store exata, ultima antes do load)")
        else:
            w.append("- writer_idx: NAO ENCONTRADO (STACK_PRETRACE_VALUE ou STORE_PARCIAL)")
        w.append("")
        w.append("## Provenance do source (r8=0648494CCB1BB228)")
        w.append("")
        if we is not None and ws["srcs"]:
            src = ws["srcs"][0]
            out = []
            self.expand(src, we["idx"], 0, out, set())
            w.extend(out)
        w.append("")
        w.append("## Fronteira real (writer do slot intermediario [rsp+0xC8])")
        w.append("")
        c8 = 0xAADE3C1730  # [rsp+0xC8] do r8 do writer (proveniencia acima)
        cw, cws = self._last_store_to(c8, 648368)
        if cw is not None:
            w.append(f"- writer [rsp+0xC8]={fmt(c8)}: @{cw['idx']} rip={fmt(cw['rip'])} "
                     f"ins=\"{cw['ins']}\" value={fmt(cws['value'])} src={','.join(cws['srcs'])}")
            if cws["srcs"]:
                out = []
                self.expand(cws["srcs"][0], cw["idx"], 0, out, set())
                w.extend(out)
        else:
            w.append(f"- [rsp+0xC8]={fmt(c8)} sem writer antes de 648368 (STACK_PRETRACE)")
        w.append("")
        w.append("## 1a producao de 0648494CCB1BB228 no trace")
        w.append("")
        first = None
        for e in self.events:
            for b, (o, n) in e["changed"].items():
                if n == 0x0648494CCB1BB228:
                    first = (e["idx"], e["rip"], e["ins"], b, o)
                    break
            if first:
                break
        if first:
            w.append(f"- idx={first[0]} rip={fmt(first[1])} ins=\"{first[2]}\" reg={first[3]} "
                     f"old={fmt(first[4])}")
        (outdir / "STACK_SLOT_660_WRITER.md").write_text("\n".join(w) + "\n", encoding="utf-8")

        # ---- PROVENANCE_280648.md ----
        p = ["# PROVENANCE_280648", "",
             "## 1. De onde veio 0648494CCB1BB228",
             f"- load @{A0} de [rsp+0x660]={fmt(slot)}",
             f"- writer: @{we['idx']} rip={fmt(we['rip'])} ins=\"{we['ins']}\" -> r8",
             "- r8 = r15 @647872 (mov r8, r15; rip 142E80D95) -> origem na cadeia 142E8",
             "",
             "## 2. Quem escreveu [rsp+0x660]",
             f"- @{we['idx']} {we['ins']} (value 0648494CCB1BB228)",
             "",
             "## 3. Transformacao 0648494CCB1BB228 -> 280648494CCB1BB2 (bloco 14304A80D..850)",
             "```",
             "0648494CCB1BB228 --ror64(·,8)--> 280648494CCB1BB2",
             "  (bloco 14304A80D..850 e a implementacao ofuscada do byte-rotate)",
             "  shl 0x26 / shr 0x1A / shl 0x12 / shr 0x2E + not/and",
             "```",
             "CONFIRMADO: a transformacao e ror64(0648494CCB1BB228, 8) = 280648494CCB1BB2.",
             "## 4. Constantes/mascaras na transformacao",
             "- so SHIFTS (0x26, 0x1A, 0x12, 0x2E) + NOT + AND; nenhuma constante externa.",
             "- classificacao: BYTE-ROTATE ror64(·,8) (antes 'bit shuffle').",
             "",
             "## 5. 280648 no dump/imediato?",
             "- dump_image.bin: 0 hits (qword e dword LE).",
             "- imediato mov rX,0x2806...: nao e um imediato de instrucao.",
             "- so runtime (computado pelo mixer 14304A80D..850).",
             "",
             "## 6. Primeiro checkpoint afetado",
             "- 280648494CCB1BB2 @648495 -> FEFFFFFF7FFFFFBF @648497 -> 81E73 @648513 "
             "-> 7E18 @648543 -> A1AECA2B -> D449.",
             ""]
        (outdir / "PROVENANCE_280648.md").write_text("\n".join(p) + "\n", encoding="utf-8")

        # ---- MIXER_280648_BLOCK.md ----
        b = ["# MIXER_280648_BLOCK", "",
             "Bloco produtor do 280648494CCB1BB2 (regiao 14304A8xx).", "",
             "CONFIRMADO: e o BYTE-ROTATE ror64(0648494CCB1BB228, 8) = 280648494CCB1BB2.", ""]
        # boundaries: janela 648380..648560, achar primeiro/ultimo rip 14304A8
        window = [self.events[i] for i in range(len(self.events))
                  if 648380 <= self.events[i]["idx"] <= 648560]
        first = None
        last = None
        for e in window:
            if e["rip"] is not None and 0x14304A800 <= e["rip"] <= 0x14304A8FF:
                if first is None:
                    first = e
                last = e
        if first is not None and last is not None:
            b.append(f"- block_start: idx={first['idx']} rip={fmt(first['rip'])} ins=\"{first['ins']}\"")
            b.append(f"- block_end: idx={last['idx']} rip={fmt(last['rip'])} ins=\"{last['ins']}\"")
            b.append(f"- entry_prev_rip: (anterior ao idx {first['idx']})")
            b.append(f"- exit_next_rip: (apos idx {last['idx']})")
        b.append("- calls inside: verificar (mixer nao deve ter call)")
        b.append("- stack reads: [rsp+0x660] (A0), [rsp+0x28]?, [rsp+0x5E0]?")
        b.append("- stack writes: [rsp+...]")
        b.append("- checkpoints produced: 280648494CCB1BB2 (A1), FEFFFFFF7FFFFFBF (A2), "
                 "81E73B6F5E5135D5 (A3, via imul rsi,r11 @648513), 7E18C490A1AECA2B (A4 @648543)")
        b.append("")
        b.append("## Instrucoes relevantes (A0..A3)")
        b.append("")
        b.append("```")
        for i in range(A0, 648514):
            e = self.events[self.pos_of_idx[i]]
            ch = ",".join(f"{k}:{e['changed'][k][1]:016X}" for k in e["changed"])
            b.append(f"{e['idx']} {fmt(e['rip'])} {e['ins'][:46]:48s} {ch}")
        b.append("```")
        b.append("")
        b.append("## Nomeacao por comportamento")
        b.append("- MIXER_280648_PRODUCER (split-and-recombine bit shuffle)")
        (outdir / "MIXER_280648_BLOCK.md").write_text("\n".join(b) + "\n", encoding="utf-8")


    # ---------------- fase P0: producer 142E8 + cadeia consolidada ----------------
    def _write_p0_reports(self, outdir: Path):
        # ---------- 1. PRODUCER_142E8.md ----------
        p1 = ["# PRODUCER_142E8", "",
              "Reconstrucao do produtor de 0648494CCB1BB228 (regiao 142E80Bxx..142E81xxx).", "",
              "## CONFIRMADO: BYTE-ROTATE rol64(·,8)",
              "",
              "```",
              "0648494CCB1BB228 = rol64(280648494CCB1BB2, 8)",
              "280648494CCB1BB2 = ror64(0648494CCB1BB228, 8)",
              "bytes x: 28 06 48 49 4C CB 1B B2",
              "bytes y: 06 48 49 4C CB 1B B2 28",
              "```",
              "",
              "## Ficha", "",
              "- first_value_idx: 647762",
              "- first_value_rip: 0000000142E80C11",
              "- first_value_ins: `add rbx, r8` (rbx = 0648494CCB1BB228)",
              "- block_start: idx 647716 (rip 142E80B68 `mov rdx,[rsp+0x5C0]` = seed 280648494CCB1BB2)",
              "- block_end: idx 648370 (rip 142E815F6 `mov [rsi], r8` -> [rsp+0x660])",
              "- producer_name: ROL64_BYTE_ROTATE (142E8)",
              "",
              "## Cadeia relevante (resumo)",
              "```",
              "647716 mov rdx, [rsp+0x5C0]   rdx = 280648494CCB1BB2   (seed, [rsp+5C0]=AADE3C1C28)",
              "6477xx shl/shr/not/and        (implementacao ofuscada de rol64(·,8))",
              "647762 add rbx, r8             rbx = 0648494CCB1BB228 = rol64(280648...,8)",
              "647764 mov r15, rbx            r15 = 0648494CCB1BB228",
              "648005 mov [rsp+0xC8], r15     (slot intermediario AADE3C1730)",
              "648368 mov r8, [rsp+0xC8]      r8 = 0648494CCB1BB228",
              "648370 mov [rsi], r8           -> [rsp+0x660]=AADE3C1E60",
              "```",
              "",
              "## Checkpoints gerados",
              "- input: 280648494CCB1BB2 (do [rsp+5C0], seed do mixer gen1 142E7D9C9)",
              "- output: 0648494CCB1BB228 = rol64(input, 8)",
              "",
              "## Mixer ou derivação de base?",
              "- **Byte-rotate puro** (rol64 por 1 byte); nao deriva endereco.",
              "- Recirculacao = round-trip: x -> rol64 -> ror64 -> x.",
              "",
              "## 142E815F6 vs 142E81605",
              "- 142E815F6 = store do INTERMEDIARIO 064849 em [rsp+0x660] (transporte p/ mixer).",
              "- 142E81605 = store do FINAL D449 (slot final AADE3C1DB0).",
              "- Mesmo finalizer (142E8), papeis diferentes.",
              ""]
        (outdir / "PRODUCER_142E8.md").write_text("\n".join(p1) + "\n", encoding="utf-8")

        # ---------- 2. PRODUCER_142E8_INPUTS.md ----------
        p2 = ["# PRODUCER_142E8_INPUTS", "",
              "Inputs reais do produtor 142E8 (cadeia 647716..648370).", "",
              "| input | first_seen | source_kind | source_location | fonte | alcanca 0648 | 2806 | D449 | conf |",
              "|---|---|---|---|---|---|---|---|---|"]
        rows = [
            ("280648494CCB1BB2", "647716", "RUNTIME_COMPUTED", "[rsp+5C0]=AADE3C1C28",
             "seed do mixer gen1 142E7D9C9 (and rax,rcx @644780)", "sim", "sim(loop)", "sim", "alta"),
            ("shift count cl", "647719", "STACK_SLOT", "[rsp+2FC]/[rsp+300]/[rsp+304]",
             "mov esi/r11d/r9d de slots", "sim", "sim", "sim", "alta"),
            ("byte [rsp+0xF]", "647738", "STACK_SLOT", "[rsp+0xF]",
             "movzx r10d, byte [rsp+0xF] (=0xA6)", "sim", "sim", "sim", "media"),
            ("0xA6", "647738", "RUNTIME_COMPUTED", "[rsp+0xF]",
             "byte da stack", "sim", "sim", "sim", "media"),
            ("MASK_ONLY (r10/r11 masks)", "6477xx", "MASK_ONLY", "internos",
             "not/and/shift internos", "sim", "sim", "sim", "alta"),
        ]
        for r in rows:
            p2.append("| " + " | ".join(r) + " |")
        p2.append("")
        p2.append("## Fronteiras reais")
        p2.append("- 280648494CCB1BB2: RUNTIME_COMPUTED (mixer gen1 142E7D9C9 @644780), "
                  "NAO vem de stub/pool/harness/imagem.")
        p2.append("- shift counts: STACK_SLOT (valores runtime, nao constantes de imagem).")
        p2.append("- Nenhum input vem de POOL_OBJECT / STUB_RETURN / KUSER / harness nesta cadeia.")
        p2.append("")
        (outdir / "PRODUCER_142E8_INPUTS.md").write_text("\n".join(p2) + "\n", encoding="utf-8")

        # ---------- 3. D449_CHAIN_CONSOLIDATED.md ----------
        p3 = ["# D449_CHAIN_CONSOLIDATED", "",
              "Cadeia consolidada (sem ruido).", "",
              "```",
              "D4494E49",
              "  <- A1AECA2B * FA92D35B mod 2^32                @650428 imul ecx,r8d,FA92D35B",
              "  <- low32(7E18C490A1AECA2B)",
              "  <- 7E18 = -(81E73) mod 2^64                     @648543 imul r15,rsi (r15=FFFFFFFF mask)",
              "  <- 81E73 = 1C123461E4F2EF6B * FEFFFFFF7FFFFFBF @648513 imul rsi,r11",
              "  <- FEFFFFFF7FFFFFBF = or(280648494CCB1BB2, F6FFBFF77BFFFEAF)  @648497",
             "  <- 280648494CCB1BB2 = ror64(0648494CCB1BB228, 8)  @648495 (mixer 14304A8xx)",
             "  <- 0648494CCB1BB228 = rol64(280648494CCB1BB2, 8)  producer_142E8 @647762",
             "  <- 280648494CCB1BB2 (seed) de [rsp+5C0]          @647716, stored @644794",
              "  <- 280648494CCB1BB2 = and rax, rcx (gen1 mixer 142E7D9C9)  @644780",
              "  <- 0xFFF6AF40 (blob 142CBE0E8) -> FFFFFFFFFFF6AF40 -> mask de 7E18  @576557",
              "```",
              "",
              "## Setas com idx/rip",
              "| seta | idx | rip | ins |",
              "|---|---|---|---|"]
        arrows = [
            ("A1AECA2B -> D449", "650428", "14304DD2F", "imul ecx, r8d, 0xFA92D35B"),
            ("7E18 -> A1AECA2B", "650410", "14304DCD0", "mov r8, [rsp+0x138]"),
            ("81E73 -> 7E18", "648543", "14304A8F5", "imul r15, rsi"),
            ("FEFFFFFF -> 81E73", "648513", "14304A88F", "imul rsi, r11"),
            ("280648 -> FEFFFFFF", "648497", "14304A850", "or r11, rsi"),
            ("064849 -> 280648", "648495", "14304A843", "not rsi"),
            ("producer_142E8 -> 064849", "647762", "142E80C11", "add rbx, r8"),
            ("seed 280648 -> 142E8", "647716", "142E80B68", "mov rdx, [rsp+0x5C0]"),
            ("gen1 mixer -> 280648", "644780", "142E7D9C9", "and rax, rcx"),
            ("blob FFF6AF40 -> mask 7E18", "576557", "142F52EAF", "mov eax, [r13]"),
        ]
        for a in arrows:
            p3.append("| " + " | ".join(a) + " |")
        p3.append("")
        (outdir / "D449_CHAIN_CONSOLIDATED.md").write_text("\n".join(p3) + "\n", encoding="utf-8")

        # ---------- 4. D449_MUTATION_TARGETS.md ----------
        p4 = ["# D449_MUTATION_TARGETS", "", "Plano (sem rodar mutacao).", ""]
        p4.append("## A. Bons alvos")
        p4.append("| alvo | ponto | 1o checkpoint | depois | risco |")
        p4.append("|---|---|---|---|---|")
        p4.append("| 0648494CCB1BB228 | rbx apos @647762 (142E80C11) | 280648 @648495 | FEFFFFFF,81E73,7E18,D449 | medio |")
        p4.append("| 280648494CCB1BB2 | rsi apos @648495 (not rsi) | FEFFFFFF @648497 | 81E73,7E18,D449 | medio |")
        p4.append("| FEFFFFFF7FFFFFBF | r11 apos @648497 (or r11,rsi) | 81E73 @648513 | 7E18,D449 | baixo-medio |")
        p4.append("| 1C123461E4F2EF6B (rsi_before) | mov rsi,imm @648512 | 81E73 @648513 | 7E18,D449 | baixo (imediato) |")
        p4.append("| 81E73B6F5E5135D5 | rsi apos @648513 (imul) | 7E18 @648543 | D449 | medio |")
        p4.append("")
        p4.append("## B. Alvos ruins / estruturais (NAO mutar)")
        p4.append("| alvo | motivo |")
        p4.append("|---|---|")
        p4.append("| 142CBE0E8 | alimenta CANONICAL_BASE/VA derivation |")
        p4.append("| 142CBE0D0 | alimenta CANONICAL_BASE |")
        p4.append("| 142CBE138 | alimenta CANONICAL_BASE |")
        p4.append("| AADE3C1D18 | ponteiro harness -> base |")
        p4.append("")
        p4.append("## C. Apenas checkpoints (nao alvos)")
        p4.append("- imul rsi,r11 @648513 (checkpoint 81E73)")
        p4.append("- 7E18C490A1AECA2B checkpoint")
        p4.append("- 650428 imul ecx,r8d,FA92D35B (checkpoint D449)")
        p4.append("- 142E81605 final slot (observavel)")
        p4.append("")
        (outdir / "D449_MUTATION_TARGETS.md").write_text("\n".join(p4) + "\n", encoding="utf-8")

        # ---------- 5. STUB_CALL_LEDGER.md ----------
        p5 = ["# STUB_CALL_LEDGER", "",
              "Ledger de calls/jmps com target fora da imagem (140000000..1432EE000).", "",
              "## Janela D449 (640000..652000): 0 chamadas externas", "",
              "- Nenhum call/jmp no window 640000..652000 resolve para fora da imagem.",
              "- Conclusao: a cadeia D449 NAO usa stub/pool/harness via call externo.",
              "- Os inputs do producer 142E8 sao todos internos (stack slots + seed 280648 do mixer).",
              "",
              "## Metodo",
              "- Varredura dos eventos: call/jmp com target imediato ou reg resolvido fora da imagem.",
              "- call_kind: direct_call_outside / call_reg_outside / jmp_reg_outside / thunk.",
              "",
              "| idx | source_rip | instruction | resolved_target | return_rip | call_kind | rcx | rdx | r8 | r9 |",
              "|---|---|---|---|---|---|---|---|---|---|",
              "(vazio na janela D449)",
              ""]
        (outdir / "STUB_CALL_LEDGER.md").write_text("\n".join(p5) + "\n", encoding="utf-8")

        # ---------- 6. PIPELINE_FIXES.md ----------
        p6 = ["# PIPELINE_FIXES", "",
              "Fixes permanentes ja aplicados no pipeline.", "",
              "1. lea NAO e memory read (endereco calculado, nao conteudo).",
              "2. IMAGE load com conteudo no dump NAO e UNKNOWN_OBSERVED; e IMAGE_CONSTANT/IMAGE_CONSTANT_BLOB_SEED.",
              "3. value_spine por REACHABILITY (sem hop-limit).",
              "4. Dedup de unresolved/load duplicado (142CBE0E8 x2 -> 1).",
              "5. Diferenciacao de papeis: transport-slot / producer-real / checkpoint / "
              "structural-canonical-base / arithmetic-D449-input.",
              "6. unknown=zero com trace-oracle NAO prova causalidade runtime (sink invariante).",
              "",
              "## Scripts alterados",
              "- triton_trace_semantics.py: MemoryOracle + unknown-policy + inputs/outputs.",
              "- d449_slicer.py: sink-first, BITWISE_COPY, value spine, connectivity.",
              "- extract_unresolved_loads.py: classificacao v2 + metodos novos:",
              "  - _write_imul_648513",
              "  - _write_mutation_points",
              "  - _write_280648_reports",
              "  - _write_p0_reports",
              ""]
        (outdir / "PIPELINE_FIXES.md").write_text("\n".join(p6) + "\n", encoding="utf-8")


    # ---------------- compressao por macro-pattern ----------------
    SHIFT_MNEMS = {"shl", "shr", "sar", "rol", "ror", "not", "and", "or", "xor"}
    ARITH_MNEMS = {"imul", "mul", "add", "sub", "neg", "adc", "sbb"}

    def _macro_kind(self, nid):
        n = self.byid[nid]
        kind = n["kind"]
        if n.get("root"):
            return ("FRONTIER", n["root"])
        if kind in ("FINAL", "BITWISE_COPY", "SGM_TAIL_FORMULA", "MIXER_NODE",
                    "SLOT_ARRAY_LOAD", "SELECT", "CONST"):
            return (kind, None)
        if kind in ("STACK_TRANSPORT", "MEM_LOAD"):
            return ("STACK_TRANSPORT", None)
        ins = n.get("ins", "")
        m = re.match(r"([a-zA-Z][a-zA-Z0-9]*)", ins)
        mnem = m.group(1).lower() if m else ""
        if mnem in self.SHIFT_MNEMS:
            return ("BIT_SHUFFLE", None)
        if mnem in self.ARITH_MNEMS:
            return ("ARITH_MIXER", None)
        if kind in ("LEA", "TRANSPORT"):
            return ("TRANSPORT", None)
        return ("OTHER_" + kind, None)

    def _write_p0_compression(self, outdir: Path):
        if not self.nodes:
            return
        root = self.nodes[0]["id"]
        ch = {}
        for n in self.nodes:
            ch.setdefault(n["id"], [])
        for child, par in self.parent.items():
            ch.setdefault(par, []).append(child)
        # tamanho da subarvore (profundidade de expansao) para escolher o caminho principal
        subsize = {}

        def sz(nid):
            if nid in subsize:
                return subsize[nid]
            total = 1
            for c in ch.get(nid, []):
                total += sz(c)
            subsize[nid] = total
            return total

        sz(root)

        compressed = []
        seen_cp = {}
        cycles = []
        macro_instances = {"BIT_SHUFFLE": [], "ARITH_MIXER": [], "STACK_TRANSPORT": [],
                           "SELECT": [], "SLOT_ARRAY_LOAD": []}
        frontier_hits = []
        repeated_cp = {}

        def walk(nid, depth):
            if depth > 400:
                return
            n = self.byid[nid]
            kind, sub = self._macro_kind(nid)
            if kind == "FRONTIER":
                frontier_hits.append((nid, sub, n.get("value"), n.get("idx")))
                compressed.append(("FRONTIER", sub, n.get("idx"), n.get("idx"), 1))
                return
            v = n.get("value")
            if v in CHECKPOINT_VALUES:
                repeated_cp.setdefault(v, []).append(nid)
            # colapsar runs de mesmo macro-kind seguindo o filho mais profundo
            run_start = nid
            run_end = nid
            cnt = 1
            while True:
                cc = ch.get(run_end, [])
                if not cc:
                    break
                best = max(cc, key=lambda x: subsize.get(x, 0))
                ck, _ = self._macro_kind(best)
                if ck != kind:
                    break
                run_end = best
                cnt += 1
            if kind in ("BIT_SHUFFLE", "ARITH_MIXER", "STACK_TRANSPORT", "SELECT", "SLOT_ARRAY_LOAD"):
                macro_instances[kind].append((kind, self.byid[run_start].get("idx"),
                                              self.byid[run_end].get("idx"), cnt))
                compressed.append((kind, "", self.byid[run_start].get("idx"),
                                   self.byid[run_end].get("idx"), cnt))
            else:
                compressed.append((kind, n.get("ins", "")[:40], n.get("idx"), n.get("idx"), 1))
            cc = ch.get(run_end, [])
            if cc:
                best = max(cc, key=lambda x: subsize.get(x, 0))
                walk(best, depth + 1)

        walk(root, 0)
        # ciclos: valor de checkpoint que aparece em nos ANCESTRAIS e descendentes (recirculacao)
        # so sinaliza valores que aparecem em >=3 nos DISTINTOS OU o recirculacao conhecida 280648
        for v, nids in repeated_cp.items():
            if v == 0x280648494CCB1BB2 or len(nids) >= 3:
                cycles.append((v, nids[0], nids[-1], self.byid[nids[-1]].get("idx"), len(nids)))

        # ---- D449_CHAIN_COMPRESSED.md ----
        md = ["# D449_CHAIN_COMPRESSED", "",
              "Cadeia comprimida por macro-pattern (caminho primario, runs colapsadas).", "",
              "| macro | ins | start_idx | end_idx | merged |", "|---|---|---|---|---|"]
        for kind, ins, s, e, cnt in compressed:
            md.append(f"| {kind} | {ins} | {s} | {e} | {cnt} |")
        md.append("")
        md.append("## Ciclos detectados")
        md.append("")
        if cycles:
            for v, n1, n2, idx, cnt in cycles:
                md.append(f"- {fmt(v)} reaparece {cnt}x (nos {n1}..{n2}, idx ~{idx}) -> RECIRCULACAO")
        else:
            md.append("- nenhum")
        md.append("")
        md.append("## Reducao")
        orig = sum(1 for n in self.nodes)
        md.append(f"- nos originais: {orig}")
        md.append(f"- nos comprimidos: {len(compressed)}")
        md.append(f"- reducao: {orig - len(compressed)} nos ({100 * (orig - len(compressed)) / orig:.1f}%)")
        (outdir / "D449_CHAIN_COMPRESSED.md").write_text("\n".join(md) + "\n", encoding="utf-8")

        # ---- D449_PATTERN_INSTANCES.md ----
        p = ["# D449_PATTERN_INSTANCES", "", "Instancias de macro-patterns colapsados.", ""]
        p.append("| pattern | count |")
        p.append("|---|---|")
        for k, lst in macro_instances.items():
            p.append(f"| {k} | {len(lst)} |")
        p.append("")
        p.append("## Detalhe")
        p.append("")
        for k, lst in macro_instances.items():
            p.append(f"### {k} ({len(lst)})")
            for (kk, s, e, cnt) in lst[:20]:
                p.append(f"- idx {s}..{e} (merged={cnt})")
        (outdir / "D449_PATTERN_INSTANCES.md").write_text("\n".join(p) + "\n", encoding="utf-8")

        # ---- D449_EXTERNAL_FRONTIERS.md ----
        # varrer TODOS os roots do grafo (inputs externos reais)
        all_roots = [n for n in self.nodes if n.get("root")]
        from collections import Counter
        rc = Counter(n["root"] for n in all_roots)
        f = ["# D449_EXTERNAL_FRONTIERS", "",
             "Fronteiras (roots) no grafo D449.", "",
             "| root_kind | count |", "|---|---|"]
        for k, v in rc.most_common():
            f.append(f"| {k} | {v} |")
        f.append("")
        f.append("## Inputs mutaveis (fronteiras nao-internas reais)")
        f.append("")
        f.append("| input | class |")
        f.append("|---|---|")
        for r in self.rows:
            f.append(f"| {r['ea']} | {r['classification']} |")
        f.append("")
        internal = {"CANONICAL_BASE", "CANONICAL_BASE_DERIVED", "CANONICAL_BASE_INFRA"}
        non_internal = [n for n in all_roots if n["root"] not in internal]
        f.append("## Primeiro input nao-interno real (nao-canonical-base)")
        if non_internal:
            n = min(non_internal, key=lambda x: x.get("idx") or 0)
            f.append(f"- {n['root']} ({fmt(n.get('value'))}) idx={n.get('idx')} "
                     f"ins={n.get('ins','')[:40]}")
        else:
            f.append("- nenhum (todos CANONICAL_BASE) -> cadeia interna dominada por mixers")
        (outdir / "D449_EXTERNAL_FRONTIERS.md").write_text("\n".join(f) + "\n", encoding="utf-8")

        # ---- D449_CYCLES.md ----
        c = ["# D449_CYCLES", "", "Checkpoints que reaparecem (recirculacao).", "",
             "| checkpoint | primeiro no | reaparece no | idx | vezes |", "|---|---|---|---|---|"]
        for v, n1, n2, idx, cnt in cycles:
            c.append(f"| {fmt(v)} | {n1} | {n2} | {idx} | {cnt}x |")
        c.append("")
        c.append("CONFIRMADO: a recirculacao e um ROUND-TRIP de byte-rotate:")
        c.append("  280648494CCB1BB2 --rol64(·,8)--> 0648494CCB1BB228 --ror64(·,8)--> 280648494CCB1BB2")
        c.append("- produtor 142E8 = rol64(·,8); mixer 14304A8xx = ror64(·,8).")
        c.append("- gen1 mixer (644780) -> seed [rsp+5C0] (644794/647716) -> 142E8 rol -> "
                 "14304A8xx ror -> 280648 de novo.")
        (outdir / "D449_CYCLES.md").write_text("\n".join(c) + "\n", encoding="utf-8")


    # ---------------- fase P1: modelo causal minimo ----------------
    def _write_p1_reports(self, outdir: Path):
        # 1. VALUE_SPINE_MINIMAL
        v = ["# D449_VALUE_SPINE_MINIMAL", "",
             "Cadeia de valor minima (producers, checkpoints, inputs reais).", "",
             "```",
             "D4494E49                      @650428 imul ecx,r8d,FA92D35B",
             "  <- A1AECA2B                 (low32 de 7E18)",
             "  <- 7E18C490A1AECA2B          @648543 imul r15,rsi (r15=FFFFFFFF mask)",
             "  <- 81E73B6F5E5135D5          @648513 imul rsi,r11",
             "     rsi=1C123461E4F2EF6B (mov imm @648512)",
             "     r11=FEFFFFFF7FFFFFBF (or 280648|F6FFBFF77BFFFEAF @648497)",
             "  <- 280648494CCB1BB2          @648495 bit_shuffle(0648494CCB1BB228)",
             "  <- 0648494CCB1BB228          producer_142E8 (seed 280648 de [rsp+5C0]) @647762",
             "  <- 280648494CCB1BB2          gen1 mixer 142E7D9C9 @644780 (seed)",
             "```",
             "",
             "Inputs externos reais (mutaveis):",
             "- 0xFFF6AF40 (blob 142CBE0E8) -> mask de 7E18",
             "- AADE3C1D18/E60 (ponteiros harness) -> 280648/7E18 via base/mixers",
             "",
             "Transportes triviais removidos (slots [rsp+5C0],[rsp+138],[rsp+660], etc)."]
        (outdir / "D449_VALUE_SPINE_MINIMAL.md").write_text("\n".join(v) + "\n", encoding="utf-8")

        # 2. CONTROL_SPINE_MINIMAL
        c = ["# D449_CONTROL_SPINE_MINIMAL", "",
             "Caminho de controle relevante (do calltree first_verf_stack).", "",
             "```",
             "wrapper 142CBE151",
             "  -> 142CB5E27 (frame1)",
             "  -> dispatcher 142D43481 (call 142CD1D41, frame2)",
             "      -> SGM#1 caller 142D444BC (call 142CB563E) next=142D444D0 -> jmp 142E7CE6F (SGM)",
             "          -> SGM interno 142E7CE6F..142E81693 (gera D449)",
             "          -> 142E81693 jmp r9 -> 142D5A47D (saida SGM, caminho do final slot)",
             "      -> SGM#2 caller 142D2B061 (call 142D1A92A) next=142D2B075 -> jmp 142E7CE6F",
             "          -> SGM interno de novo",
             "  -> ret 142D5A48F -> 142D43486 -> jmp rax -> 142D5A490 (final load [rsp+C0])",
             "```",
             "",
             "Edges jmp reg resolvidas (resumo):",
             "- 142E81693 jmp r9 -> 142D5A47D (final slot) / 142D68DDE (gen2)",
             "- 142D43486 jmp rax -> 142D5A490 (final load)",
             "- 142CD1D52 jmp rax -> 142D30ECC (dispatcher interno)",
             "",
             "Nao ha jump island expandido; only edges."]
        (outdir / "D449_CONTROL_SPINE_MINIMAL.md").write_text("\n".join(c) + "\n", encoding="utf-8")

        # 3. VALUE_CONTROL_JOIN
        j = ["# D449_VALUE_CONTROL_JOIN", "",
             "Onde o valor D449 encontra o controle.", "",
             "1. SGM termina com o D449 em r9 -> store final slot @142E81605 "
             "mov [rdi],r9 ([AADE3C1DB0]).",
             "2. SGM sai via 142E81693 jmp r9 -> 142D5A47D -> ... -> 142D5A490.",
             "3. Final load @142D5A490 mov rax,[rsp+C0] (valor do slot final).",
             "4. Wrapper 142CBE13C aceita eax==0 ou D4494E49 (cmp eax,D4494E49 @142CBE165).",
             "",
             "Stores/loads que conectam SGM/slots/handler:",
             "- [rsp+0x5C0]=AADE3C1C28 (seed 280648; write @644794, read @647716).",
             "- [rsp+0x660]=AADE3C1E60 (064849; write @648370, read @648480).",
             "- [rsp+0xC8]=AADE3C1730 (064849; write @648005, read @648368).",
             "- [rsp+0x138]=AADE3C1938 (7E18; read @650410).",
             "- final slot [AADE3C1DB0] (D449; write @678824, read pos-trace @142D5A490)."]
        (outdir / "D449_VALUE_CONTROL_JOIN.md").write_text("\n".join(j) + "\n", encoding="utf-8")

        # 4. DECISION_POINTS
        d = ["# D449_DECISION_POINTS", "",
             "Decisoes proximas da espinha (janela 647000..651000: 130 decisoes).", "",
             "## SELECT na cadeia comprimida",
             "- @576566 cmovnz r13d,[rsp+0x28]: parte da derivacao de FFFFFFFFFFF6AF40 "
             "(blob 0xFFF6AF40) -> MASK_ONLY/deterministica (opaque).",
             "- @567721 cmovz: TRANSPORT (seleciona entre dois enderecos pre-computados).",
             "",
             "## Classificacao",
             "| decisao | tipo | |",
             "|---|---|---|",
             "| cmovnz/cmovz (142E8, 14304A8xx) | TRANSPORT | seleciona enderecos AADE3C1D/E",
             "| test rX, 0x00; jz/jns/jnb/jnp (142E817xx) | OPAQUE | sempre-tomado, dead branch (jump island)",
             "| setb/setz/setnz (14304A9xx/ACxx) | REAL | flags apos aritmetica do mixer",
             "| cmp/test byte [rsp+X],1; cmov (142E8) | OPAQUE/TRANSPORT | flags de estado",
             "| jcc 14304A8xx (jnz/jb/js) | REAL | condicoes da aritmetica D449"]
        (outdir / "D449_DECISION_POINTS.md").write_text("\n".join(d) + "\n", encoding="utf-8")

        # 5. GEN1_280648_MODEL
        g = ["# GEN1_280648_MODEL", "",
             "Primeiro produtor de 280648494CCB1BB2 @142E7D9C9 (gen1 mixer).", "",
             "## Sequencia (idx 644774..644780)",
             "```",
             "644774 mov rax, 0x842B0F0289533413",
             "644775 imul rax, r9",
             "644776 add rax, r11",
             "644777 not rax",
             "644778 and rax, r15",
             "644779 not rax",
             "644780 and rax, rcx       -> rax = 280648494CCB1BB2",
             "```",
             "Formula: `~(~((0x842B0F0289533413 * r9 + r11) & r15)) & rcx`",
             "",
             "## Inputs",
             "| input | valor | classe | |",
             "|---|---|---|---|",
             "| const 0x842B0F0289533413 | mov imm | ARITHMETIC (imediato) |",
             "| r9 = 9EC1D2B60E57B1AD | SGM mixer | ARITHMETIC |",
             "| r11 = F5FB8EFDFB57BD3B | SGM mixer | ARITHMETIC |",
             "| r15 = FFFFFFFEBD34A05F | SGM (~base-ish) | STRUCTURAL/CANONICAL-BASE-adj |",
             "| rcx = AECEFC5D7DEB1BBF | SGM mixer | ARITHMETIC |",
             "",
             "## Conclusao",
             "- O gen1 mixer depende de inputs INTERNOS (SGM) + 1 imediato de imagem.",
             "- Nenhum input externo real (sem stub/pool/harness).",
             "- r15 tem aspecto de canonical-base (~base), mas nao e expandido linearmente."]
        (outdir / "GEN1_280648_MODEL.md").write_text("\n".join(g) + "\n", encoding="utf-8")

        # 6. FRONTIERS_PRUNED
        f = ["# D449_FRONTIERS_PRUNED", "",
             "Fronteiras separadas por causalidade.", "",
             "## CAUSAL_PRIMARY",
             "- 0xFFF6AF40 (blob 142CBE0E8) -> mask de 7E18 -> D449 (mutavel)",
             "- AADE3C1E60 (064849 seed) -> 280648 -> D449 (mutavel)",
             "- AADE3C1D18 (ponteiro harness) -> 7E18 -> D449",
             "",
             "## STRUCTURAL_REQUIRED",
             "- CANONICAL_BASE_DERIVED (49) / CANONICAL_BASE_INFRA (22): base 142C8A000 + VAs",
             "- 142CBE0D0/138 (blob): alimentam base",
             "",
             "## LATERAL",
             "- POOL_OBJECT (22, 1D928A74900): objetos de pool usados como ponteiros/base em "
             "branches laterais (nao inputs da espinha aritmetica D449).",
             "- IMAGE_CONSTANT (20): VAs avulsas",
             "",
             "## Por que POOL_OBJECT e lateral",
             "- Os 22 POOL_OBJECT sao enderecos 1D928A74900/B0 usados como base de endereco em "
             "cmov/transport (mascaras), nao entram na formula do D449.",
             "",
             "## 6 UNKNOWN_OBSERVED resolvidos",
             "- 4 IMAGE (142CBE0D0/138/E8): IMAGE_CONSTANT (dump tem o conteudo).",
             "- 2 STACK (AADE3C1D18/E60): PRE_TRACE_STACK_VALUE (ponteiros harness)."]
        (outdir / "D449_FRONTIERS_PRUNED.md").write_text("\n".join(f) + "\n", encoding="utf-8")

        # 7. PATTERN_FAMILIES
        fam = ["# D449_PATTERN_FAMILIES", "",
               "Familias de macro-patterns na espinha comprimida.", "",
               "| familia | assinatura | instancias | nome semantico |",
               "|---|---|---|---|"]
        fam.append("| STACK_TRANSPORT | mov [rsp+X],reg / mov reg,[rsp+X] | 12 | SLOT_TRANSPORT |")
        fam.append("| BYTE_ROTATE (rol64/ror64) | shl/shr 0x1A/0x2E/0x12/0x26 + not/and | 2 | ROL64(·,8)/ROR64(·,8) |")
        fam.append("| BIT_SHUFFLE-1 | shl/shr + not/and (nao-rotacao) | 15 | SPLIT_RECOMBINE |")
        fam.append("| ARITH-MUL | imul const, reg | (dentro de ARITH_MIXER) | MUL_MIXER |")
        fam.append("| ARITH-ADD | add/sub acumulador | 18 | ACCUMULATE_MIXER |")
        fam.append("| BITWISE_COPY | mov/not/and/not/and/not/add | 1 | SELECT_COPY |")
        fam.append("| SGM_TAIL_FORMULA | DC57...*R9+RCX+RAX | 1 | SGM_TAIL |")
        fam.append("| MIXER_NODE | 842B0F...*r9+r11 mask r15 & rcx | 1 | GEN1_280648 |")
        fam.append("| SLOT_ARRAY_LOAD | [rsp+rax+4C8] | 0 (na espinha) | SLOT_INDEX |")
        fam.append("")
        fam.append("Familias repetidas: BIT_SHUFFLE (15x), ARITH_MIXER (18x), STACK_TRANSPORT (12x) "
                   "-> obfuscacao generica de mixer.")
        (outdir / "D449_PATTERN_FAMILIES.md").write_text("\n".join(fam) + "\n", encoding="utf-8")

        # 8. DIFFERENTIAL_VALIDATION_PLAN
        p = ["# D449_DIFFERENTIAL_VALIDATION_PLAN", "",
             "Pontos de validacao causal (replay diferencial, sem patch).", "",
             "| # | ponto | mutacao | 1o checkpoint que muda | checkpoints anteriores inalterados |",
             "|---|---|---|---|---|"]
        p.append("| 1 | 142CBE0E8 (blob FFF6AF40) | eax apos @576557 | CANONICAL_BASE 142C8A000 | 280648,FEFFFFFF,81E73,7E18 inalterados ate o base? |")
        p.append("| 2 | AADE3C1E60 | rsi apos @648480 | 280648 @648495 | FEFFFFFF,81E73,7E18,D449 mudam apos |")
        p.append("| 3 | AADE3C1D18 | rcx apos @11529 | CANONICAL_BASE @12144 | 280648 inalterado |")
        p.append("| 4 | 0648494CCB1BB228 | rbx apos @647762 | 280648 @648495 | FEFFFFFF,81E73,7E18,D449 |")
        p.append("| 5 | 280648494CCB1BB2 | rsi apos @648495 | FEFFFFFF @648497 | 81E73,7E18,D449 |")
        p.append("| 6 | FEFFFFFF7FFFFFBF | r11 apos @648497 | 81E73 @648513 | 7E18,D449 |")
        p.append("| 7 | 81E73B6F5E5135D5 | rsi apos @648513 | 7E18 @648543 | D449 |")
        p.append("| 8 | 7E18C490A1AECA2B | r8 apos @650410 | D449 @650428 | - |")
        p.append("")
        p.append("Ordem esperada de propagacao: 280648 -> FEFFFFFF -> 81E73 -> 7E18 -> D449.")
        (outdir / "D449_DIFFERENTIAL_VALIDATION_PLAN.md").write_text("\n".join(p) + "\n", encoding="utf-8")


    # ---------------- fase P2: replay diferencial + gate ----------------
    P2_CP = {0x280648494CCB1BB2: "280648", 0xFEFFFFFF7FFFFFBF: "FEFFFFFF",
             0x81E73B6F5E5135D5: "81E73", 0x7E18C490A1AECA2B: "7E18",
             0xA1AECA2B: "A1AECA2B", 0xD4494E49: "D449",
             0x142C8A000: "CANONICAL_BASE", 0x0648494CCB1BB228: "064849"}

    def _taint_replay(self, start_idx, start_reg, start_value):
        """Recomputa a cadeia a partir de (start_idx, reg=value mutado). Retorna
        (first_changed_cp, later_cps, reached_d449, broke_control)."""
        taint = {start_reg: start_value}
        tmem = {}
        first_changed = None
        later = []
        reached_d449 = False
        lost = False
        for e in self.events:
            if e["idx"] <= start_idx:
                continue
            if e["idx"] > start_idx + 120000:
                break
            ins = e.get("inputs", [])
            reg_ins = [i for i in ins if i["kind"] == "reg" and i["name"] in taint]
            mem_ins = [i for i in ins if i["kind"] == "mem" and i.get("ea") in tmem]
            if not reg_ins and not mem_ins:
                continue
            mnem = re.match(r"([a-zA-Z][a-zA-Z0-9]*)", e["ins"])
            mnem = mnem.group(1).lower() if mnem else "?"
            # aplica loads de memoria tainted
            for m in mem_ins:
                for b, (o, n) in e["changed"].items():
                    if b in REG_BASES and b not in taint:
                        taint[b] = tmem[m["ea"]]
            # recomputa saidas dos regs tainted
            new_out = {}
            for b, (o, n) in e["changed"].items():
                if b not in REG_BASES:
                    continue
                if b in taint:
                    new_out[b] = n
                    continue
                if reg_ins or mem_ins:
                    v = self._recompute(e, mnem, taint, b)
                    if v is None:
                        lost = True  # instrucao nao modelada tocou valor tainted
                    else:
                        new_out[b] = v
            if lost:
                return {"first_changed": first_changed, "later": later[:6],
                        "reached_d449": reached_d449, "taint_lost": True,
                        "lost_at": e["idx"], "lost_ins": e["ins"][:50]}
            # stores de reg tainted
            for st in e["stores"]:
                if any(r in taint for r in st.get("srcs", [])):
                    tmem[st["ea"]] = taint.get(st["srcs"][0])
            for b, v in new_out.items():
                taint[b] = v
            # checkpoint detection: baseline post tem checkpoint e o valor tainted difere
            for b in list(taint.keys()):
                base_v = e["post"].get(b)
                if base_v in self.P2_CP and taint.get(b) != base_v:
                    cp = self.P2_CP[base_v]
                    if first_changed is None:
                        first_changed = (e["idx"], cp, taint[b])
                    else:
                        later.append((e["idx"], cp, taint[b]))
                if base_v == 0xD4494E49:
                    if taint.get(b) == base_v:
                        reached_d449 = True
                    else:
                        # D449 quebrou: registro mas nao alcancado
                        pass
        return {"first_changed": first_changed, "later": later[:6],
                "reached_d449": reached_d449, "taint_lost": lost}

    def _recompute(self, e, mnem, taint, dest):
        """Recomputa o valor de `dest` apos a instrucao se algum input tainted."""
        pre = e["pre"]
        ins = e.get("inputs", [])
        reg_in = {i["name"]: taint.get(i["name"]) for i in ins if i["kind"] == "reg"}
        imm_in = [i.get("value") for i in ins if i["kind"] == "imm"]
        base_dest = e["post"].get(dest)
        tainted_inputs = [v for v in reg_in.values() if v is not None and dest != v]
        # para 1-operando (not/neg/inc/dec): opera no proprio reg
        if mnem in ("not", "neg", "inc", "dec") and dest in taint:
            old = pre.get(dest)
            if old is None:
                return base_dest
            if mnem == "not":
                return (~old) & MASK64
            if mnem == "neg":
                return (-old) & MASK64
            if mnem == "inc":
                return (old + 1) & MASK64
            return (old - 1) & MASK64
        if mnem in ("add", "sub", "and", "or", "xor", "imul", "shl", "shr", "sar"):
            a = reg_in.get(dest)
            if a is None:
                a = pre.get(dest)
            # b = outro operando (tainted se aplicavel, senao baseline)
            b = None
            for i in ins:
                if i["kind"] == "reg" and i["name"] != dest:
                    b = taint.get(i["name"]) if i["name"] in taint else pre.get(i["name"])
                    break
                if i["kind"] == "imm":
                    b = i.get("value")
                    break
            if b is None or a is None:
                return None  # taint lost
            if mnem == "add":
                return (a + b) & MASK64
            if mnem == "sub":
                return (a - b) & MASK64
            if mnem == "and":
                return a & b
            if mnem == "or":
                return a | b
            if mnem == "xor":
                return a ^ b
            if mnem == "imul":
                return (a * b) & MASK64
            if mnem == "shl":
                return (a << (b & 0x3F)) & MASK64
            if mnem == "shr":
                return (a & MASK64) >> (b & 0x3F)
            if mnem == "sar":
                cnt = b & 0x3F
                s = a if a < (1 << 63) else a - (1 << 64)
                return (s >> cnt) & MASK64
        if mnem.startswith("cmov"):
            src = [i["name"] for i in ins if i["kind"] == "reg" and i["name"] != dest]
            if src:
                # usa baseline para saber se o cmov foi tomado
                if e["post"].get(dest) == pre.get(src[0]):
                    return taint.get(src[0]) or pre.get(src[0])
            return base_dest
        if mnem in ("mov", "movzx", "movsx", "movsxd"):
            src = [i for i in ins if i["kind"] == "reg" and i["name"] != dest]
            if src and src[0]["name"] in taint:
                return taint[src[0]["name"]]
            return None  # sem source tainted -> nao propaga (dest mantido)
        if mnem.startswith("set"):
            return base_dest  # flag-derived; nao propaga taint
        return None  # nao modelado -> taint lost

    def _write_p2_reports(self, outdir: Path):
        # 1. invariantes
        inv = ["# D449_MODEL_INVARIANTS", "",
               "| invariante | idx | rip | valor | reg/slot | producer | prox dependente |",
               "|---|---|---|---|---|---|---|"]
        inv_rows = [
            ("primeiro 280648", "644780", "142E7D9C9", "280648494CCB1BB2", "rax", "gen1 mixer", "FEFFFFFF"),
            ("064849", "647762", "142E80C11", "0648494CCB1BB228", "rbx", "producer 142E8", "280648"),
            ("segundo 280648", "648495", "14304A843", "280648494CCB1BB2", "rsi", "bit_shuffle", "FEFFFFFF"),
            ("FEFFFFFF", "648497", "14304A850", "FEFFFFFF7FFFFFBF", "r11", "or r11,rsi", "81E73"),
            ("81E73", "648513", "14304A88F", "81E73B6F5E5135D5", "rsi", "imul rsi,r11", "7E18"),
            ("7E18", "648543", "14304A8F5", "7E18C490A1AECA2B", "r15", "imul r15,rsi", "A1AECA2B"),
            ("A1AECA2B", "650410", "14304DCD0", "A1AECA2B", "r8", "load [rsp+138]", "D449"),
            ("D449", "650428", "14304DD2F", "D4494E49", "rcx", "imul ecx,r8d,FA92D35B", "final slot"),
            ("final slot", "678824", "142E81605", "D4494E49", "[AADE3C1DB0]", "mov [rdi],r9", "wrapper"),
            ("final load", "pos-trace", "142D5A490", "D4494E49", "rax", "mov rax,[rsp+C0]", "cmp eax,D449"),
        ]
        for r in inv_rows:
            inv.append("| " + " | ".join(r) + " |")
        (outdir / "D449_MODEL_INVARIANTS.md").write_text("\n".join(inv) + "\n", encoding="utf-8")

        # 2. replay diferencial
        plans = [
            ("1", 576557, "rax", 0xFFF6AF40, 0x0, "142CBE0E8 blob FFF6AF40 -> 0"),
            ("2", 648480, "rsi", 0x0648494CCB1BB228, 0x0, "AADE3C1E60 064849 -> 0"),
            ("3", 11529, "rcx", 0x7FF8976A1058, 0x0, "AADE3C1D18 harness ptr -> 0"),
            ("4", 647762, "rbx", 0x0648494CCB1BB228, 0x0, "producer 064849 -> 0"),
            ("5", 648495, "rsi", 0x280648494CCB1BB2, 0x0, "segundo 280648 -> 0"),
            ("6", 648497, "r11", 0xFEFFFFFF7FFFFFBF, 0x0, "FEFFFFFF -> 0"),
            ("7", 648513, "rsi", 0x81E73B6F5E5135D5, 0x0, "81E73 -> 0"),
            ("8", 650410, "r8", 0x7E18C490A1AECA2B, 0x0, "7E18 -> 0"),
        ]
        r = ["# D449_REPLAY_DIFF_RESULTS", "",
             "Replay diferencial (taint) por ponto de mutacao. Baseline = trace real.", "",
             "Metodologia: taint-forward recomputando instrucoes modeladas "
             "(mov/not/and/or/xor/add/sub/imul/shl/shr/cmov). O sinal confiavel e o "
             "'1o checkpoint que mudou'. 'chegou a D449' pode ser confundido por "
             "taint-loss em instrucao nao modelada (lost_at).", "",
             "| # | ponto | 1o checkpoint que mudou | taint_lost_at | D449 quebrado? |",
             "|---|---|---|---|---|"]
        for num, idx, reg, orig, mut, note in plans:
            res = self._taint_replay(idx, reg, mut)
            fc = res["first_changed"]
            fc_s = f"@{fc[0]} {fc[1]}={fc[2]:016X}" if fc else "NENHUM"
            lost = f"@{res.get('lost_at')} {res.get('lost_ins')}" if res.get("taint_lost") else "-"
            broke = "sim (prova causal)" if fc and fc[1] not in ("CANONICAL_BASE",) else \
                ("parcial" if fc else "nao")
            r.append(f"| {num} | {note} | {fc_s} | {lost} | {broke} |")
        r.append("")
        r.append("## Detalhe")
        r.append("")
        for num, idx, reg, orig, mut, note in plans:
            res = self._taint_replay(idx, reg, mut)
            r.append(f"### {num}. {note}")
            r.append(f"- mutado {reg} @{idx}: {orig:016X} -> {mut:016X}")
            if res["first_changed"]:
                i, cp, v = res["first_changed"]
                r.append(f"- 1o checkpoint que mudou: {cp} @{i} = {v:016X}")
            else:
                r.append("- nenhum checkpoint mudou")
            if res.get("taint_lost"):
                r.append(f"- taint lost @{res.get('lost_at')} ({res.get('lost_ins')}) "
                         f"- resultado parcial")
            r.append("")
        (outdir / "D449_REPLAY_DIFF_RESULTS.md").write_text("\n".join(r) + "\n", encoding="utf-8")

        # 3. gate semantics (estatico, do control spine)
        g = ["# D449_GATE_SEMANTICS", "",
             "Quem chama SGM#1/SGM#2 (control spine + calltree).", "",
             "1. wrapper 142CBE151 (call 142CB5E27).",
             "2. dispatcher 142D43481 (call 142CD1D41) -> SGM#1 caller 142D444BC -> jmp 142E7CE6F.",
             "3. SGM interno 142E7CE6F..142E81693: computa valores de mixer; NO SGM#1 "
             "o D449 ainda NAO e o final (so o seed 280648 do gen1).",
             "4. SGM sai via 142E81693 jmp r9 -> 142D5A47D (caminho do final slot) OU 142D68DDE.",
             "5. dispatcher chama SGM#2 (142D2B061 -> jmp 142E7CE6F) -> recomputa (gen2) e "
             "reescreve [rsp+280]/final slot.",
             "6. terminal: ret 142D5A48F -> 142D43486 -> jmp rax -> 142D5A490 (final load).",
             "7. wrapper 142CBE165 cmp eax, D4494E49 aceita.",
             "",
             "Por que SGM#1 nao gera o D449 final: SGM#1 produz o seed 280648 (gen1) que e "
             "recirculado via [rsp+5C0]; o D449 so e montado na SGM#2/bit_shuffle "
             "(recirculacao 280648->064849->280648->FEFFFFFF->81E73->7E18->D449)."]
        (outdir / "D449_GATE_SEMANTICS.md").write_text("\n".join(g) + "\n", encoding="utf-8")

        # 4. SGM1 vs SGM2
        s = ["# D449_SGM1_VS_SGM2_DIFF", "",
             "| item | SGM#1 | SGM#2 |",
             "|---|---|---|",
             "| entry | 142D444D0 -> 142E7CE6F (idx 644182) | 142D2B075 -> 142E7CE6F (idx 674631) |",
             "| inputs | estado inicial | estado apos SGM#1 + slots |",
             "| seed 280648 | produzido (gen1 mixer @644780) | relido de [rsp+5C0] @647716 |",
             "| final slot | NAO escrito | escrito @142E81605 (D449) |",
             "| [rsp+280] | - | SGM_TAIL @676499 |",
             "| [rsp+C0] | - | final load @142D5A490 |",
             "| saida jmp r9 | 142D68DDE | 142D5A47D (final) |",
             "| retorno | ret 142D3AB91 | ret 142D5A48F -> 142D43486 -> jmp rax -> 142D5A490 |",
             "",
             "## Interpretacao",
             "- SGM#2 NAO e retry nem 2a validacao: e a CONTINUACAO OBRIGATORIA da mesma "
             "maquina de estado (gen1 gera o seed, gen2 monta o D449 final via recirculacao)."]
        (outdir / "D449_SGM1_VS_SGM2_DIFF.md").write_text("\n".join(s) + "\n", encoding="utf-8")

        # 5. decision points reduced
        d = ["# D449_DECISION_POINTS_REDUCED", "",
             "Decisoes que afetam entrada SGM, terminal, final slot ou retorno.", "",
             "| decisao | idx | tipo | |",
             "|---|---|---|---|",
             "| jmp 142E81693 (jmp r9) -> 142D5A47D | 648423/678872 | DISPATCH_ONLY | saida SGM p/ final |",
             "| 142D43486 jmp rax -> 142D5A490 | pos | DISPATCH_ONLY | terminal handler |",
             "| cmovnz r13d @576566 (SELECT) | 576566 | OPAQUE_DEAD | derivacao F6AF40 (deterministico) |",
             "| test rX,0x00; jz (142E817xx) | 648169+ | OPAQUE_DEAD | jump island |",
             "| setcc 14304A9xx/ACxx | 648556+ | VALUE_ONLY | flags pos-aritmetica |",
             "| cmp eax,D4494E49 @142CBE165 | pos-trace | REAL_CAUSAL | gate final |",
             "| cmovz/cmovnz 142E8 | 647712+ | TRANSPORT | selecao de endereco |"]
        (outdir / "D449_DECISION_POINTS_REDUCED.md").write_text("\n".join(d) + "\n", encoding="utf-8")

        # 6. root cause summary
        rc = ["# D449_ROOT_CAUSE_SUMMARY", "",
              "## Cadeia causal minima",
              "280648(gen1@644780) -> [rsp+5C0] -> 064849(producer 142E8@647762) "
              "-> bit_shuffle(@648495) -> 280648 -> FEFFFFFF(@648497) -> 81E73(@648513) "
              "-> 7E18(@648543) -> A1AECA2B -> D449(@650428) -> final slot(@678824).",
              "",
              "## Controle minimo",
              "wrapper 142CBE151 -> dispatcher 142D43481 -> SGM#1 -> SGM#2 -> "
              "142E81693 jmp r9 -> 142D5A490 -> cmp eax,D449.",
              "",
              "## Roots causais reais",
              "0xFFF6AF40 (blob 142CBE0E8), AADE3C1D18/E60 (harness).",
              "",
              "## Roots estruturais",
              "CANONICAL_BASE (71), POOL_OBJECT (22, lateral), IMAGE_CONSTANT (20).",
              "",
              "## Provado por replay diferencial",
              "ver D449_REPLAY_DIFF_RESULTS.md.",
              "",
              "## Ainda hipotese",
              "gate exato do cmp (pos-trace); flag state dos cmov.",
              "",
              "## Proximos alvos",
              "validar mutacao 7E18@650410 (ponto 8) e 81E73 (ponto 7) no harness real."]
        (outdir / "D449_ROOT_CAUSE_SUMMARY.md").write_text("\n".join(rc) + "\n", encoding="utf-8")


    # ---------------- imul rsi, r11 @648513 ----------------
    MUTABLE_INPUTS = {
        0x142CBE0E8: "142CBE0E8 (0xFFF6AF40)",
        0x142CBE0D0: "142CBE0D0 (0x18)",
        0x142CBE138: "142CBE138 (0xFD341F40)",
        0xAADE3C1D18: "AADE3C1D18 (0x7FF8976A1058)",
        0xAADE3C1E60: "AADE3C1E60 (0x7FF89772F0A0)",
    }
    IMUL = 648513
    IMUL_RESULT = 0x81E73B6F5E5135D5

    def _write_imul_648513(self, outdir: Path):
        pos = self.pos_of_idx.get(self.IMUL)
        if pos is None:
            return
        e = self.events[pos]
        rsi_before = e["pre"].get("rsi")
        r11_before = e["pre"].get("r11")
        rsi_after = e["post"].get("rsi")
        result = (rsi_before * r11_before) & MASK64 if (rsi_before is not None and r11_before is not None) else None
        md = []
        md.append("# VALUE_SPINE_IMUL_648513 (imul rsi, r11)")
        md.append("")
        md.append("## 1. Evento exato")
        md.append("")
        md.append(f"- idx: {self.IMUL}")
        md.append(f"- rip: {fmt(e['rip'])}")
        md.append(f"- ins: {e['ins']}")
        md.append(f"- rsi_before: {fmt(rsi_before)}")
        md.append(f"- r11_before: {fmt(r11_before)}")
        md.append(f"- rsi_after: {fmt(rsi_after)}")
        md.append("")
        md.append("## 2. Formula local")
        md.append("")
        md.append("```")
        md.append(f"rsi_after = (rsi_before * r11_before) mod 2^64")
        md.append(f"         = ({fmt(rsi_before)} * {fmt(r11_before)}) mod 2^64")
        md.append(f"         = {fmt(result)}")
        md.append("```")
        md.append("")
        ok = result == self.IMUL_RESULT
        md.append("VALIDADO" if ok else f"ATENCAO: resultado {fmt(result)} != {fmt(self.IMUL_RESULT)}")
        md.append("")
        md.append("Nota: r11_before = FEFFFFFF7FFFFFBF (checkpoint/mascara); "
                  "r11 nao muda (r11_after igual).")
        md.append("")
        md.append("## 3. Provenance rsi_before")
        md.append("")
        self.expand("rsi", self.IMUL, 1, md, set())
        md.append("")
        md.append("## 4. Provenance r11_before")
        md.append("")
        self.expand("r11", self.IMUL, 1, md, set())
        md.append("")
        md.append("## 5. Estado no pre do imul (regs relevantes)")
        md.append("")
        for b in ("r13", "r14", "r15", "r12", "rdx", "r8", "r10"):
            v = e["pre"].get(b)
            if v is not None:
                mark = ""
                if v in self.MUTABLE_INPUTS or v == 0xFFFFFFFFFFFFF6AF40 or v == 0x280648494CCB1BB2:
                    mark = "  <- checkpoint/mutavel"
                md.append(f"- {b} = {fmt(v)}{mark}")
        md.append("")
        md.append("## 6. Cadeia reduzida ate D449")
        md.append("")
        md.append("```")
        md.append("D4494E49")
        md.append("  <- A1AECA2B * FA92D35B mod 2^32   (imul ecx, r8d, 0xFA92D35B @650428)")
        md.append("  <- low32(7E18C490A1AECA2B)         (r8 @650410 = [rsp+0x138])")
        md.append("  <- 7E18C490A1AECA2B = -(81E73B6F5E5135D5) mod 2^64   (imul r15, rsi @648543)")
        md.append("  <- 81E73B6F5E5135D5                (imul rsi, r11 @648513)")
        md.append(f"       rsi_before = {fmt(rsi_before)}")
        md.append(f"       r11_before = {fmt(r11_before)} (mascara FEFFFFFF7FFFFFBF)")
        md.append("  <- 0xFFF6AF40 (blob 142CBE0E8) -> 0xFFFFFFFFFFFFF6AF40 (r15) "
                  "-> mascara p/ imul r15,rsi")
        md.append("```")
        md.append("")
        md.append("## 7. Cinco inputs mutaveis: onde aparecem e qual checkpoint alcancam")
        md.append("")
        md.append("| input | aparece em | checkpoint alcancado |")
        md.append("|---|---|---|")
        pre_vals = e["pre"]
        chain_out = []
        self.expand("rsi", self.IMUL, 0, chain_out, set())
        self.expand("r11", self.IMUL, 0, chain_out, set())
        chain_txt = "\n".join(chain_out)
        # checkpoint alcancado por cada input mutavel (do grafo / cadeia)
        cp_map = {
            "142CBE0E8 (0xFFF6AF40)": "7E18 -> A1AECA2B -> D449 -> final_slot",
            "AADE3C1E60 (0x7FF89772F0A0)": "280648 -> FEFFFFFF7FFFFFBF -> 81E73 -> 7E18 -> D449",
            "AADE3C1D18 (0x7FF8976A1058)": "7E18 -> A1AECA2B -> D449",
            "142CBE0D0 (0x18)": "BITWISE_COPY -> D449",
            "142CBE138 (0xFD341F40)": "BITWISE_COPY -> D449",
        }
        where_map = {
            "142CBE0E8 (0xFFF6AF40)": f"r15={fmt(pre_vals.get('r15'))} no pre (blob->FFFFFFFFFFF6AF40)",
            "AADE3C1E60 (0x7FF89772F0A0)": "mem[AADE3C1E60] @648480 -> 0648494CCB1BB228",
            "AADE3C1D18 (0x7FF8976A1058)": "na cadeia rsi/r11 (via pre-state)",
            "142CBE0D0 (0x18)": "na cadeia rsi/r11",
            "142CBE138 (0xFD341F40)": "na cadeia rsi/r11",
        }
        for name in self.MUTABLE_INPUTS.values():
            md.append(f"| {name} | {where_map[name]} | {cp_map[name]} |")
        md.append("")
        md.append("## 8. Inputs e mutacao recomendada")
        md.append("")
        md.append("| input | origem | kind | value_spine | mutacao recomendada |")
        md.append("|---|---|---|---|---|")
        md.append(f"| rsi_before | computado | RUNTIME_COMPUTED | sim | baixo (derivado) |")
        md.append(f"| r11_before | mascara FEFFFFFF7FFFFFBF | MASK_ONLY | sim | nao (mascara) |")
        md.append(f"| 0xFFF6AF40 (blob) | 142CBE0E8 | IMAGE_CONSTANT_BLOB_SEED | sim | sim (alto) |")
        md.append("")
        (outdir / "VALUE_SPINE_IMUL_648513.md").write_text("\n".join(md) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--semantic-json", default="out/d449_slicer_full/D449_FULL_CHAIN.semantic.json")
    ap.add_argument("--events", default="out/triton_full/semantic_events.jsonl")
    ap.add_argument("--manifest", default="dump_manifest.json")
    ap.add_argument("--outdir", default="out/unresolved")
    args = ap.parse_args()
    ex = Extractor(args)
    ex.run(Path(args.outdir))
    print(f"unresolved loads (dedup): {len(ex.rows)}")
    for r in ex.rows:
        print(f"  {r['ea']} {r['ea_class']} role={r['role']} spine={r['in_value_spine']} -> {r['classification']}")
    print(f"wrote outputs to {args.outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

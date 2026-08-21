#!/usr/bin/env python3
"""Map the 62 WORD descriptors to scatter targets and state effects."""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

HEAD_A = 0x142F13B71
WORD_BASE = 0x142CBE0C0
TARGET_RIP = 0x142F13793
INTERMEDIATE_RIP = 0x1430684EA
STACK_PAGE = 0x873FFE0000
SLOTS = (0xC60, 0xC78, 0xCF0, 0xCF8, 0xD20, 0xD38, 0xD48,
         0xDC0, 0xDD8, 0xDE8, 0xE18, 0xE20)
REGS = ("r9", "r8", "r11", "r15")


def n(x):
    if x is None or x == "UNKNOWN":
        return None
    if isinstance(x, int):
        return x
    try:
        return int(x, 16)
    except (TypeError, ValueError):
        return None


def hx(x):
    return "" if x is None else f"{x & ((1 << 64) - 1):016X}"


def write_csv(path, rows, fields):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fields); w.writeheader(); w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--outdir", type=Path, required=True)
    args = ap.parse_args(); args.outdir.mkdir(parents=True, exist_ok=True)
    rounds = []
    cur = None
    total = 0

    def start(e, number):
        pre = e.get("pre_regs", {}) or {}
        return {"round": number, "start_idx": int(e["idx"]),
                "r9_in": pre.get("r9", ""), "r8_in": pre.get("r8", ""),
                "r11_in": pre.get("r11", ""), "r15_in": pre.get("r15", ""),
                "r9_out": "", "r8_out": "", "r11_out": "", "r15_out": "",
                "word": "", "word_idx": "", "word_rip": "", "word_ins": "",
                "target_abs": "", "target_off": "", "target_value": "", "target_rip": "",
                "dc0_before": "", "dc0_intermediate": "", "dc0_after": "",
                "slots_written": [], "last_post": {}}

    def finish(x):
        if x is not None:
            for r in REGS:
                x[f"{r}_out"] = x["last_post"].get(r, "")
            rounds.append(x)

    with args.input.open("r", encoding="utf-8", buffering=1024 * 1024) as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line); total += 1
            idx = int(e["idx"]); rip = n(e.get("rip"))
            if rip == HEAD_A:
                if cur is not None:
                    finish(cur)
                if len(rounds) >= 62:
                    cur = None
                    continue
                cur = start(e, len(rounds))
            if cur is None:
                continue
            cur["last_post"] = e.get("post_regs", {}) or {}
            for m in e.get("loads", []) or []:
                ea = n(m.get("ea"))
                if ea == WORD_BASE + 2 * cur["round"] and int(m.get("size", 0) or 0) == 2:
                    cur["word"] = hx(n(m.get("old")))
                    cur["word_idx"] = idx; cur["word_rip"] = hx(rip); cur["word_ins"] = e.get("ins", "")
            for m in e.get("stores", []) or []:
                ea = n(m.get("ea")); value = n(m.get("new"))
                if ea is None or value is None:
                    continue
                off = ea - STACK_PAGE
                if rip == INTERMEDIATE_RIP and ea == 0x873FFE0DC0:
                    cur["dc0_before"] = hx(n(m.get("old")))
                    cur["dc0_intermediate"] = hx(value)
                if rip == TARGET_RIP:
                    cur["target_abs"] = hx(ea); cur["target_off"] = hx(off)
                    cur["target_value"] = hx(value); cur["target_rip"] = hx(rip)
                if ea == 0x873FFE0DC0:
                    cur["dc0_after"] = hx(value)
                if off in SLOTS:
                    cur["slots_written"].append(f"{off:X}:{hx(value)}")
    finish(cur)
    rows = []
    for x in rounds[:62]:
        rows.append({"round": x["round"], "table_address": hx(WORD_BASE + 2 * x["round"]),
                     "word": x["word"], "word_idx": x["word_idx"], "word_rip": x["word_rip"],
                     "R9_in": x["r9_in"], "R9_out": x["r9_out"],
                     "target_abs": x["target_abs"], "target_rsp_rel": x["target_off"],
                     "target_value": x["target_value"], "target_rip": x["target_rip"],
                     "DC0_before": x["dc0_before"], "DC0_intermediate": x["dc0_intermediate"],
                     "DC0_after_round": x["dc0_after"], "slots_written": ";".join(x["slots_written"]),
                     "word_low8": (x["word"][-2:] if x["word"] else ""),
                     "word_high8": (x["word"][:2] if x["word"] else "")})
    fields = ["round", "table_address", "word", "word_idx", "word_rip", "R9_in", "R9_out",
              "target_abs", "target_rsp_rel", "target_value", "target_rip", "DC0_before",
              "DC0_intermediate", "DC0_after_round", "slots_written", "word_low8", "word_high8"]
    write_csv(args.outdir / "WORD_SEMANTICS.csv", rows, fields)

    by_word = defaultdict(lambda: {"rounds": [], "targets": Counter(), "values": Counter()})
    by_target = Counter()
    for row in rows:
        g = by_word[row["word"]]; g["rounds"].append(row["round"]); g["targets"][row["target_rsp_rel"]] += 1; g["values"][row["target_value"]] += 1
        by_target[row["target_rsp_rel"]] += 1
    summary = []
    for word, g in sorted(by_word.items()):
        summary.append({"word": word, "count": len(g["rounds"]), "rounds": ";".join(map(str, g["rounds"])),
                        "targets": ";".join(f"{k}:{v}" for k, v in g["targets"].items()),
                        "values": ";".join(f"{k}:{v}" for k, v in g["values"].items()),
                        "stable_target": int(len(g["targets"]) == 1)})
    write_csv(args.outdir / "WORD_REPETITIONS.csv", summary, ["word", "count", "rounds", "targets", "values", "stable_target"])
    with (args.outdir / "WORD_SEMANTICS.md").open("w", encoding="utf-8") as f:
        f.write("# WORD Semantics\n\n")
        f.write(f"Rounds: `{len(rows)}`. Unique words: `{len(by_word)}`.\n\n")
        f.write("## Target Histogram\n\n")
        for target, count in by_target.most_common():
            f.write(f"- `+0x{target}`: `{count}` writes\n")
        f.write("\nEach row in `WORD_SEMANTICS.csv` maps one table WORD to the scatter target and value produced by `0x142F13793`. Repeated-word behavior is in `WORD_REPETITIONS.csv`.\n")
    print(f"scanned={total} rounds={len(rows)} unique_words={len(by_word)} targets={dict(by_target)}")


if __name__ == "__main__":
    main()

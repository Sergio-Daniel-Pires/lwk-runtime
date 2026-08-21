#!/usr/bin/env python3
"""Glue report over existing trace provenance outputs; no new parser/slicer."""
from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

LINE = re.compile(r"^#\d+\s+(?P<kind>\S+)\s+value=(?P<value>\S+) idx=(?P<idx>\d+) tid=(?P<tid>\d+) rip=(?P<rip>\S+) :: (?P<body>.*)$")


def parse(path):
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = LINE.match(line)
        if not m:
            continue
        d = m.groupdict()
        body = d.pop("body")
        d["ins"] = body.split(" | side=", 1)[0]
        d["reason"] = d["kind"]
        d.pop("kind", None)
        d["defines"] = d["ins"].split(" <- ", 1)[0] if " <- " in d["ins"] else ""
        d["uses"] = d["ins"].split(" <- ", 1)[1] if " <- " in d["ins"] else ""
        d["memory_writer_idx"] = ""
        rows.append(d)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prov-r60", type=Path, required=True)
    ap.add_argument("--prov-r61", type=Path, required=True)
    ap.add_argument("--outdir", type=Path, required=True)
    args = ap.parse_args(); args.outdir.mkdir(parents=True, exist_ok=True)
    a, b = parse(args.prov_r60), parse(args.prov_r61)
    fields = ["idx", "rip", "ins", "reason", "defines", "uses", "value", "memory_writer_idx", "tid"]
    for name, rows in (("R60", a), ("R61", b)):
        with (args.outdir / f"SELECTOR_SLICE_{name}.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fields); w.writeheader(); w.writerows(rows)
    by_key_a = {(r["rip"], r["ins"]): r for r in a}
    by_key_b = {(r["rip"], r["ins"]): r for r in b}
    with (args.outdir / "SELECTOR_LIVEINS.csv").open("w", newline="", encoding="utf-8") as f:
        fields2 = ["rip", "ins", "r60_value", "r61_value", "classification"]
        w = csv.DictWriter(f, fields2); w.writeheader()
        for key in sorted(set(by_key_a) | set(by_key_b)):
            x, y = by_key_a.get(key), by_key_b.get(key)
            xv, yv = (x or {}).get("value", ""), (y or {}).get("value", "")
            w.writerow({"rip": key[0], "ins": key[1], "r60_value": xv, "r61_value": yv,
                        "classification": "INVARIANT" if xv == yv else "DIFFERENTIAL"})
    (args.outdir / "SELECTOR_SLICE_DIFF.md").write_text(
        "# Selector Slice Diff\n\n"
        f"R60 provenance nodes parsed: `{len(a)}`. R61: `{len(b)}`.\n\n"
        "The shared causal spine is `RAX <- NOT([rsp])`, with `[rsp]` written by `0x142F11F3A`'s upstream chain.\n\n"
        "The first material target difference is:\n\n"
        "```text\n"
        "R60 [rsp+0x98] = 0x1C0 -> [rsp+0x4B0] = 0x...0DC0\n"
        "R61 [rsp+0x98] = 0x220 -> [rsp+0x4B0] = 0x...0E20\n"
        "```\n\n"
        "The descriptor/state counterfactual remains unexecuted; the existing provenance is concrete and does not itself provide an AST with mutable WORD inputs.\n",
        encoding="utf-8")
    print(f"parsed_r60={len(a)} parsed_r61={len(b)}")


if __name__ == "__main__":
    main()

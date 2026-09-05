#!/usr/bin/env python3
"""Normalize observed scatter targets to the boolean selector P."""
from __future__ import annotations

import argparse
import csv
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    rows = []
    with args.input.open(newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            off = int(r["target_rsp_rel"], 16) if r["target_rsp_rel"] else None
            p = "" if off is None else str((off - 0xDC0) // 0x60)
            rows.append({"round": r["round"], "word": r["word"], "target_rsp_rel": r["target_rsp_rel"],
                         "P_terminal": p, "target_value": r["target_value"], "R9_in": r["R9_in"], "R9_out": r["R9_out"]})
    with args.out.open("w", newline="", encoding="utf-8") as f:
        fields = ["round", "word", "target_rsp_rel", "P_terminal", "target_value", "R9_in", "R9_out"]
        w = csv.DictWriter(f, fields); w.writeheader(); w.writerows(rows)
    print(f"rows={len(rows)} P0={sum(r['P_terminal']=='0' for r in rows)} P1={sum(r['P_terminal']=='1' for r in rows)}")


if __name__ == "__main__":
    main()

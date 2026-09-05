#!/usr/bin/env python3
"""Summarize the existing width-specialization and address-hint evidence."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SPECIALIZATIONS = ROOT / "pseudo-v9-frame3/ir/div_width_specializations.json"
HINTS = ROOT / "pseudo-v9-frame3/ir/address_hints_loaded.json"
OUT_JSON = ROOT / "out/width_hint_audit.json"
OUT_MD = ROOT / "out/width_hint_audit.md"


def main():
    specializations = json.loads(SPECIALIZATIONS.read_text())
    hints = json.loads(HINTS.read_text())
    widths = []
    for item in specializations:
        proof = item["width_specialization"]
        widths.append({
            "rip": item["rip"],
            "decision_class": item["decision_class"],
            "guard": proof["guard_expression"],
            "semantic_equivalence": proof["semantic_equivalence"],
            "reason": proof["reason"],
            "trace_corroborated": item["proof"] == "TRACE_CORROBORATED",
        })
    result = {
        "width_specializations": widths,
        "address_hints": hints,
        "findings": [
            "0x143285748 remains a WIDTH_SPECIALIZATION_CANDIDATE; its guard-to-operands mapping is not proven.",
            "0x143285DC9 and 0x1432867EE have algebraically PROVEN width equivalence.",
            "No address hints are loaded in the existing V9 artifact.",
        ],
    }
    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n")
    lines = ["# Width and Address-Hint Audit", "", "## Width specializations", "",
             "| RIP | class | guard | equivalence |", "|---|---|---|---|"]
    for item in widths:
        lines.append(f"| `{item['rip']}` | `{item['decision_class']}` | `{item['guard']}` | `{item['semantic_equivalence']}` |")
    lines += ["", "## Address hints", "", "`address_hints_loaded.json` is empty.", "",
              "## Findings", "", *[f"- {finding}" for finding in result["findings"]], ""]
    OUT_MD.write_text("\n".join(lines))
    print(f"wrote {OUT_JSON} and {OUT_MD}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Build a detailed inventory of V22 and Phase 1.5-I semantic facts."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


def phase_facts(report: dict) -> list[dict]:
    result = []
    for item in report.get("observations", []):
        origin = item.get("origin")
        stable = item.get("stable_across_hits", False)
        if origin == "STATIC_IMAGE_CANDIDATE" and stable:
            kind, proof, value = "CONST", "STATIC_PROVEN", item.get("value_observed")
        elif origin == "TRACE_ENTRY_STACK":
            kind, proof, value = "INPUT", "TRACE_ONLY", None
        else:
            continue
        result.append({
            "kind": kind,
            "subject": item.get("identity"),
            "value": value,
            "proof": proof,
            "source": "phase15i",
            "rip": item.get("reader_rip"),
            "hits": item.get("reads", 0),
            "metadata": {
                "origin": origin,
                "ea_absolute": item.get("ea_absolute"),
                "value_observed": item.get("value_observed"),
                "stable_across_hits": stable,
            },
        })
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--v23", type=Path, required=True)
    parser.add_argument("--phase15i", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    v23 = json.loads(args.v23.read_text(encoding="utf-8"))
    phase = json.loads(args.phase15i.read_text(encoding="utf-8"))
    v22_facts = list(v23.get("semantic_v23", {}).get("facts", []))
    phase_facts_list = phase_facts(phase)
    facts = v22_facts + phase_facts_list

    values: dict[tuple[str, str], set[str]] = defaultdict(set)
    for fact in facts:
        values[(fact["kind"], fact["subject"])].add(json.dumps(fact.get("value"), sort_keys=True))
    conflicts = [
        {"kind": kind, "subject": subject, "values": sorted(items)}
        for (kind, subject), items in values.items() if len(items) > 1
    ]
    v22_const_facts = sum(1 for fact in v22_facts if fact.get("source") == "steps_full.log")
    v22_derived_targets = len(v22_facts) - v22_const_facts
    summary = {
        "total_facts": len(facts),
        "v22_facts": len(v22_facts),
        "v22_const_fact_index": v22_const_facts,
        "v22_derived_targets": v22_derived_targets,
        "phase15i_facts": len(phase_facts_list),
        "by_kind": dict(Counter(fact["kind"] for fact in facts)),
        "by_proof": dict(Counter(fact["proof"] for fact in facts)),
        "by_source": dict(Counter(fact["source"] for fact in facts)),
        "conflicts": conflicts,
        "v23_report": str(args.v23),
        "phase15i_report": str(args.phase15i),
    }
    output = {"summary": summary, "facts": facts}
    args.out.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    md = [
        "# V23 Detailed Fact Report", "",
        f"- Total facts: **{summary['total_facts']}**",
        f"- V22 ConstFactIndex: **{summary['v22_const_fact_index']}**",
        f"- V22 derived target facts: **{summary['v22_derived_targets']}**",
        f"- Phase 1.5-I additions: **{summary['phase15i_facts']}**",
        f"- Conflicts: **{len(conflicts)}**", "",
        "## Counts", "",
        "| Dimension | Count |", "| --- | ---: |",
    ]
    for label, counts in (("Kind", summary["by_kind"]), ("Proof", summary["by_proof"]), ("Source", summary["by_source"])):
        for key, count in sorted(counts.items()):
            md.append(f"| {label}: `{key}` | {count} |")
    md += ["", "## Policy", "",
           "- V22 facts are observed all-hit constants and remain `report_only`.",
           "- Phase 1.5-I image facts are `STATIC_PROVEN` constants.",
           "- Phase 1.5-I stack facts are `TRACE_ONLY` inputs; their observed values are not promoted.",
           "", "## Facts", "", "| # | Kind | Subject | Value | Proof | Source | Hits |", "| ---: | --- | --- | ---: | --- | --- | ---: |"]
    for number, fact in enumerate(facts, 1):
        value = fact.get("value")
        if isinstance(value, int):
            value_text = f"`0x{value:X}`"
        elif value is None:
            value_text = "`-`"
        else:
            value_text = f"`{value}`"
        md.append(f"| {number} | `{fact['kind']}` | `{fact['subject']}` | {value_text} | `{fact['proof']}` | `{fact['source']}` | {fact.get('hits', 0)} |")
    args.out.with_suffix(".md").write_text("\n".join(md) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

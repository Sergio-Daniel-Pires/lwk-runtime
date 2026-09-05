#!/usr/bin/env python3
"""Emit the compact, evidence-labelled D449 provenance backbone."""

from pathlib import Path

import orjson


NODES = [
    {"id": "d449_gen1_seed", "value": "280648494CCB1BB2", "rip": "0x142E7D9C9", "idx": 644780, "width": 64, "proof": "CORROBORATED"},
    {"id": "rotate_064849", "value": "0648494CCB1BB228", "rip": "0x14304A724", "idx": 647762, "width": 64, "proof": "ALGEBRAIC_PROVEN"},
    {"id": "rotate_280648_rejoin", "value": "280648494CCB1BB2", "rip": "0x14304A8FA", "idx": 648495, "width": 64, "proof": "ALGEBRAIC_PROVEN"},
    {"id": "mba_feffffff", "value": "FEFFFFFF7FFFFFBF", "rip": "0x14304A850", "idx": 648518, "width": 64, "proof": "TRACE_CORROBORATED"},
    {"id": "mul_81e73", "value": "81E73B6F5E5135D5", "rip": "0x14304A88F", "idx": 648534, "width": 64, "proof": "TRACE_CORROBORATED"},
    {"id": "mul_7e18", "value": "7E18C490A1AECA2B", "rip": "0x14304A8FA", "idx": 648564, "width": 64, "proof": "TRACE_CORROBORATED"},
    {"id": "low32_7e18", "value": "A1AECA2B", "rip": "0x14304DD2F", "idx": 650449, "width": 32, "proof": "WIDTH_PROJECTION_OBSERVED"},
    {"id": "d449", "value": "D4494E49", "rip": "0x14304DD2F", "idx": 650449, "width": 32, "proof": "ALGEBRAIC_PROVEN"},
]

EDGES = [
    {"producer": "d449_gen1_seed", "consumer": "rotate_064849", "relation": "rol64(value, 8)", "width": 64, "proof": "ALGEBRAIC_PROVEN"},
    {"producer": "rotate_064849", "consumer": "rotate_280648_rejoin", "relation": "ror64(value, 8)", "width": 64, "proof": "ALGEBRAIC_PROVEN"},
    {"producer": "rotate_280648_rejoin", "consumer": "mba_feffffff", "relation": "MBA input", "width": 64, "proof": "TRACE_CORROBORATED"},
    {"producer": "mba_feffffff", "consumer": "mul_81e73", "relation": "imul rsi,r11", "width": 64, "proof": "TRACE_CORROBORATED"},
    {"producer": "mul_81e73", "consumer": "mul_7e18", "relation": "imul r15,rsi", "width": 64, "proof": "TRACE_CORROBORATED"},
    {"producer": "mul_7e18", "consumer": "low32_7e18", "relation": "low32", "width": 32, "proof": "WIDTH_PROJECTION_OBSERVED"},
    {"producer": "low32_7e18", "consumer": "d449", "relation": "imul ecx,r8d,0xFA92D35B", "width": 32, "proof": "ALGEBRAIC_PROVEN", "constant": "FA92D35B"},
]


def main():
    result = {
        "root": {"id": "d449", "rip": "0x14304DD2F", "idx": 650449, "value": "D4494E49"},
        "nodes": NODES,
        "edges": EDGES,
        "frontier": [
            {"id": "D449_GEN1_SEED", "classification": "STATE_FRONTIER", "proof": "OBSERVED"},
            {"id": "MBA_OTHER_OPERANDS", "classification": "PROVENANCE_NOT_MINIMIZED", "proof": "UNKNOWN"},
        ],
        "scope": "compact proven backbone; non-backbone operands stop at the first unresolved producer frontier",
    }
    output = Path("out/d449_canonical_dag.json")
    output.write_bytes(orjson.dumps(result, option=orjson.OPT_INDENT_2))
    Path("out/d449_canonical_dag.md").write_text(
        "# DAG Canônico Mínimo De D449\n\n"
        "Root: `0xD4494E49` em `0x14304DD2F @ 650449`.\n\n"
        "```text\n"
        "280648494CCB1BB2\n"
        "  -> rol64 -> 0648494CCB1BB228\n"
        "  -> ror64 -> 280648494CCB1BB2\n"
        "  -> MBA -> 81E73B6F5E5135D5\n"
        "  -> imul -> 7E18C490A1AECA2B\n"
        "  -> low32 -> A1AECA2B\n"
        "  -> * FA92D35B -> D4494E49\n"
        "```\n\n"
        "Arestas e fronteiras completas estão em `d449_canonical_dag.json`. "
        "Os demais operandos da MBA param na primeira fronteira de producer não "
        "minimizada; não são expandidos arbitrariamente.\n",
        encoding="utf-8",
    )
    print(f"wrote {output} and out/d449_canonical_dag.md")


if __name__ == "__main__":
    main()

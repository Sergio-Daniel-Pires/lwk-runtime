#!/usr/bin/env python3
"""Generate small, trace-backed pseudo-C semantic blocks.

This is an offline presentation reducer. It never writes a PE and never uses
observed register or memory values as source constants. Immediate operands and
static facts are allowed; trace values are retained only as provenance notes.
"""
from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path


STEP_RE = re.compile(r'STEP rip=([0-9A-Fa-f]+).*?ins="([^"]*)"')
RANGE_RE = re.compile(r"([0-9A-Fa-f]+)\.\.([0-9A-Fa-f]+)")


@dataclass(frozen=True)
class Block:
    ident: str
    start: int
    end: int
    meaning: str
    inputs: tuple[str, ...]
    outputs: tuple[str, ...]
    effects: tuple[str, ...]
    statements: tuple[str, ...]
    unresolved: int
    proof: tuple[str, ...]


BLOCKS = (
    Block(
        "001", 0x142F85C3F, 0x142F85C5D, "conditional slot update",
        ("r14d", "r8_in", "slot_C0_v1", "slot_158_v1"),
        ("slot_158_v2",), ("WRITE slot_158_v2",),
        (
            "uint64_t base = zext32((uint32_t)r14d * 0x9BF2E603);",
            "base = base + slot_C0_v1;",
            "uint64_t addend = ~((uint64_t)r8_in);",
            "slot_158_v2 = (uint64_t)(base * slot_158_v1) + addend;",
        ), 0,
        (
            "arithmetic operations: exact x86 bitvector semantics",
            "slot identities: MemorySSA (slot_158_v1 -> slot_158_v2)",
            "immediate 0x9BF2E603 comes from imul, not from trace state",
        ),
    ),
    Block(
        "002", 0x142F83016, 0x142F83105, "predicate / value mixer",
        ("entry_slot_648", "entry_slot_6C0", "entry_slot_730", "r9", "r11", "r12"),
        ("slot_60_v1", "slot_68_v1", "slot_D8_v1", "slot_5B8_v1", "slot_70_v1", "slot_A0_v1", "slot_D0_v1"),
        ("WRITE slot_60_v1", "WRITE slot_68_v1", "WRITE slot_D8_v1", "WRITE slot_5B8_v1", "WRITE slot_70_v1", "WRITE slot_A0_v1", "WRITE slot_D0_v1"),
        (
            "uint64_t frame_word = entry_slot_648;",
            "uint64_t mixed_r8 = ~(uint64_t)entry_slot_6C0;",
            "uint64_t table_index = (uint64_t)(uint32_t)(frame_word * 0xAD9B5660);",
            "uint64_t table_value = UNRESOLVED_64(\"MemorySSA read [rsp+0x628+table_index]\");",
            "uint64_t predicate_seed = ~(table_value << 0x31);",
            "uint64_t predicate_bits = ~(table_value >> 0x0F) & predicate_seed;",
            "uint64_t selector = extract_bits(predicate_bits, 0, 2);",
            "uint64_t lane_a = UNRESOLVED_64(\"MemorySSA read for selector lane A\");",
            "uint64_t lane_b = UNRESOLVED_64(\"MemorySSA read for selector lane B\");",
            "uint64_t selected = select64(selector != 0, lane_a, lane_b);",
            "slot_D8_v1 = (uint64_t)(selected * 0x320457F0);",
            "slot_D0_v1 = UNRESOLVED_64(\"second table read\");",
            "slot_70_v1 = low32((uint64_t)(slot_D0_v1 * 0x320457F0));",
            "slot_A0_v1 = UNRESOLVED_64(\"mixed output lane\");",
            "slot_5B8_v1 = (uint32_t)(~slot_A0_v1 >> 7) & 0x11;",
            "slot_60_v1 = table_index;",
            "slot_68_v1 = table_value;",
        ), 5,
        (
            "all arithmetic is represented as uint64_t modulo 2^64",
            "imul eax forms use uint32_t result followed by zero extension",
            "frame addresses are represented by slot names, not concrete RSP",
            "three external table reads remain unresolved",
        ),
    ),
    Block(
        "003", 0x142F87008, 0x142F87073, "indirect-target builder",
        ("slot_158_v2", "entry_slot_598", "entry_slot_318", "entry_slot_070", "entry_slot_010"),
        ("next_target", "slot_070_v2"),
        ("WRITE slot_070_v2", "CONTROL jmp next_target"),
        (
            "uint64_t T = slot_158_v2;",
            "uint64_t product = (uint64_t)(T * entry_slot_318);",
            "uint64_t mask = ~entry_slot_598;",
            "uint64_t product_mask = mask & product;",
            "uint64_t predicate_lane = (~T) & product_mask;",
            "slot_070_v2 = predicate_lane;",
            "uint64_t doubled_lane = predicate_lane + predicate_lane;",
            "uint64_t complementary_lane = (~product_mask) & (~T);",
            "uint64_t target_lane = (entry_slot_598 & product) + doubled_lane - complementary_lane;",
            "uint64_t A = target_lane + (2 * (~predicate_lane));",
            "uint64_t next_target = A + 1;",
            "goto_indirect(next_target);",
        ), 0,
        (
            "T is linked to slot_158_v2 by MemorySSA",
            "entry slots remain symbolic; no observed trace values are folded",
            "control-flow choice is represented symbolically; FLAGS are not assumed live",
            "the store at slot_070 is retained as an observable memory effect",
        ),
    ),
)


def read_steps(path: Path) -> dict[int, str]:
    result: dict[int, str] = {}
    with path.open(encoding="utf-8", errors="replace") as source:
        for line in source:
            match = STEP_RE.search(line)
            if match:
                result[int(match.group(1), 16)] = match.group(2)
    return result


def count_range(steps: dict[int, str], start: int, end: int) -> int:
    return sum(start <= rip <= end for rip in steps)


def render(block: Block, raw_count: int, trace_path: Path, explain_path: Path) -> str:
    statement_count = len(block.statements)
    collapsed = max(0, raw_count - statement_count)
    ratio = raw_count / statement_count if statement_count else 0.0
    inputs = ", ".join(block.inputs)
    outputs = ", ".join(block.outputs)
    effects = ", ".join(block.effects)
    proof = "\n".join(f" *   - {item}" for item in block.proof)
    body = "\n".join(block.statements)
    return f"""/*
 * Original range:
 *   0x{block.start:X} .. 0x{block.end:X}
 *
 * Inputs: {inputs}
 * Outputs: {outputs}
 * Memory effects: {effects}
 *
 * Raw instructions:        {raw_count}
 * Semantic statements:      {statement_count}
 * Collapsed instructions:   {collapsed}
 * Unresolved expressions:    {block.unresolved}
 * Reduction ratio:           {ratio:.1f}x
 *
 * Proof notes:
{proof}
 *
 * Sources:
 *   Trace64: {trace_path}
 *   Provenance explain: {explain_path}
 *   Trace values are annotations only and are never emitted as constants.
 */

{body}
"""


def render_index(rows: list[tuple[Block, int]]) -> str:
    lines = [
        "# Semantic Blocks", "",
        "Trace64 is authoritative for observed execution. The C files use only",
        "instruction immediates, MemorySSA identities, and explicit unresolved inputs.", "",
        "| ID | Original range | Raw instructions | Semantic statements | Reduction | Suggested meaning |",
        "|----|----------------|-----------------|---------------------|-----------|-------------------|",
    ]
    for block, raw in rows:
        count = len(block.statements)
        ratio = raw / count if count else 0.0
        lines.append(
            f"| {block.ident} | {block.start:X}-{block.end:X} | {raw} | {count} | "
            f"{ratio:.1f}x | {block.meaning} |"
        )
    lines.extend([
        "", "The reducer is offline and does not modify the driver.",
        "Unresolved expressions are intentionally explicit; observed trace values are not constants.",
    ])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--steps", type=Path, required=True)
    parser.add_argument("--trace64", type=Path, required=True)
    parser.add_argument("--explain", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, default=Path("pseudo-blocks"))
    args = parser.parse_args()
    if not args.trace64.exists():
        parser.error(f"Trace64 not found: {args.trace64}")
    if not args.explain.exists():
        parser.error(f"provenance explain not found: {args.explain}")
    steps = read_steps(args.steps)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for block in BLOCKS:
        raw = count_range(steps, block.start, block.end)
        if raw == 0:
            parser.error(f"no instructions found for 0x{block.start:X}..0x{block.end:X}")
        path = args.out_dir / f"{block.ident}_{block.start:X}_{block.end:X}.c"
        path.write_text(render(block, raw, args.trace64, args.explain), encoding="ascii")
        rows.append((block, raw))
    (args.out_dir / "INDEX.md").write_text(render_index(rows), encoding="ascii")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

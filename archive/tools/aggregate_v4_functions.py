#!/usr/bin/env python3
"""Combine V4 per-frame references into one navigable C translation unit."""
from __future__ import annotations

import argparse
import re
from pathlib import Path


FRAME_RE = re.compile(r"frame=(\d+)")
ENTRY_RE = re.compile(r"entry: (0x[0-9A-Fa-f]+)")


def aggregate(source_dir: Path, output: Path) -> None:
    files = sorted(source_dir.glob("fn_*.c"))
    sections = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        frame = FRAME_RE.search(text)
        entry = ENTRY_RE.search(text)
        function_name = f"v4_reference_frame_{frame.group(1) if frame else path.stem}"
        sections.append((int(frame.group(1)) if frame else 1 << 30, function_name,
                         entry.group(1) if entry else "unknown", path.name, text))
    sections.sort()

    lines = [
        "/*",
        " * V4 end-to-end ground-truth reference unit.",
        " *",
        " * This file aggregates frame/path outputs without merging their",
        " * semantics. Each section remains an independent invocation and",
        " * retains its original provenance comments, metrics, and status.",
        " *",
        " * It is a navigational/audit artifact, not an executable reconstruction.",
        " */",
        "#include <stdint.h>",
        "",
        "/* Per-frame entry points: */",
    ]
    for _, name, entry, _, _ in sections:
        lines.append(f"static void {name}(void); /* entry {entry} */")
    lines.append("")

    for _, name, entry, filename, text in sections:
        lines.extend([f"/* ===== BEGIN {filename} | entry {entry} ===== */",
                      f"static void {name}(void) {{"])
        lines.extend("    " + line if line else "" for line in text.splitlines())
        lines.extend(["}", f"/* ===== END {filename} ===== */", ""])

    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"aggregated {len(sections)} V4 functions into {output}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("source_dir", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    aggregate(args.source_dir, args.output)


if __name__ == "__main__":
    main()

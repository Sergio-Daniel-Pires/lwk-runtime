#!/usr/bin/env python3
"""Scan a dumped image for E000xxxx constants and classify nearby encodings."""
from __future__ import annotations

import argparse
import csv
import struct
from pathlib import Path


def classify(data: bytes, off: int) -> str:
    # These are only byte-level hints; exact instruction boundaries need IDA/Ghidra.
    start = max(0, off - 8)
    before = data[start:off]
    if off >= 1 and data[off - 1] in range(0xB8, 0xC0):
        return "mov reg, imm32"
    if off >= 2 and data[off - 2] == 0xC7:
        return "mov r/m, imm32"
    if off >= 1 and data[off - 1] == 0x3D:
        return "cmp eax, imm32"
    if off >= 2 and data[off - 2] == 0x81:
        return "imm32 arithmetic/compare"
    if off >= 3 and data[off - 3:off] == b"\x41\xB8":
        return "mov r8-r15, imm32"
    if before.endswith(b"\x68"):
        return "push imm32"
    return "raw dword/table/unknown"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="dump_image.bin")
    ap.add_argument("--base", default="0x140000000")
    ap.add_argument("--outdir", default="out/e000_family")
    args = ap.parse_args()

    image = Path(args.image).read_bytes()
    base = int(args.base, 0)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    rows = []
    for off in range(0, max(0, len(image) - 3)):
        value = struct.unpack_from("<I", image, off)[0]
        if (value & 0xFFFF0000) != 0xE0000000:
            continue
        lo = max(0, off - 8)
        hi = min(len(image), off + 12)
        rows.append({
            "value": f"0x{value:08X}",
            "rva": f"0x{off:X}",
            "va": f"0x{base + off:X}",
            "file_offset": f"0x{off:X}",
            "classification": classify(image, off),
            "bytes_before_after": image[lo:hi].hex(" ").upper(),
        })

    csv_path = outdir / "e000_hits.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys() if rows else
                                ["value", "rva", "va", "file_offset", "classification", "bytes_before_after"])
        writer.writeheader()
        writer.writerows(rows)

    counts = {}
    for row in rows:
        counts[row["value"]] = counts.get(row["value"], 0) + 1
    with (outdir / "README.md").open("w", encoding="utf-8") as f:
        f.write("# E000 family scan\n\n")
        f.write(f"Image: `{args.image}`; base: `{args.base}`; hits: `{len(rows)}`.\n\n")
        f.write("## Values\n\n")
        for value, count in sorted(counts.items()):
            f.write(f"- `{value}`: {count} hit(s)\n")
        f.write("\nClassification is byte-level context only; verify hits in a disassembler.\n")
    print(f"wrote {len(rows)} hits to {outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

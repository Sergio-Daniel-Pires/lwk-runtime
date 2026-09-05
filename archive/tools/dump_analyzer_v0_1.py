#!/usr/bin/env python3
"""
dump_analyzer_v0.py

Static dump classifier for trace-guided reverse engineering.

Inputs:
  - dump_manifest.json: memory regions + anchors
  - region dump files, e.g. dump_image.bin, dump_stack.bin

Outputs:
  - anchor_hexdumps.md
  - anchor_classification.md
  - references.csv
  - short_jump_stubs.csv
  - region_summary.md

This is NOT a CPU emulator. It is the first layer for the later trace-guided
memory replay: map dumped regions, classify anchors, find references, and detect
short-jump-skip stubs/blobs.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

DEFAULT_ANCHORS = [
    {"name": "image_base_nominal", "value": "0x140000000", "kind": "image_base"},
    {"name": "image_internal_base", "value": "0x142C8A000", "kind": "image_base_or_table_base"},
    {"name": "va_cb5ef9", "value": "0x142CB5EF9", "kind": "image_va_near_target"},
    {"name": "va_cb5fa0_r15_source", "value": "0x142CB5FA0", "kind": "image_va_r15_source"},
    {"name": "entry_stub_cb_e0c0", "value": "0x142CBE0C0", "kind": "entry_stub"},
    {"name": "entry_real_cb_e13c", "value": "0x142CBE13C", "kind": "entry_real"},
    {"name": "offset_2bef9", "value": "0x2BEF9", "kind": "offset"},
    {"name": "offset_2bfa0", "value": "0x2BFA0", "kind": "offset"},
    {"name": "offset_340c0_entry_stub", "value": "0x340C0", "kind": "offset"},
    {"name": "offset_3413c_entry_real", "value": "0x3413C", "kind": "offset"},
    {"name": "stack_1c28", "value": "0xAADE3C1C28", "kind": "stack_va"},
    {"name": "stack_1d18", "value": "0xAADE3C1D18", "kind": "stack_va"},
    {"name": "stack_1d50_holdout", "value": "0xAADE3C1D50", "kind": "stack_va_holdout"},
    {"name": "stack_1dc0", "value": "0xAADE3C1DC0", "kind": "stack_va"},
    {"name": "stack_1df8", "value": "0xAADE3C1DF8", "kind": "stack_va_input_slot"},
    {"name": "stack_1ef0", "value": "0xAADE3C1EF0", "kind": "stack_va_input_slot"},
    {"name": "mix_280648", "value": "0x280648494CCB1BB2", "kind": "mixer_seed"},
    {"name": "mid_064849", "value": "0x0648494CCB1BB228", "kind": "intermediate"},
    {"name": "r14_final_not_77c2", "value": "0x77C2B62A816CFE8C", "kind": "intermediate"},
    {"name": "magic_d449", "value": "0xD4494E49", "kind": "magic"},
]


def parse_int(x: Any) -> int:
    if isinstance(x, int):
        return x
    s = str(x).strip().replace("_", "")
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def hx(x: int, width: int = 0) -> str:
    if width:
        return f"0x{x:0{width}X}"
    return f"0x{x:X}"


@dataclass
class Region:
    name: str
    base: int
    size: int
    file: Path
    kind: str
    note: str = ""
    data: bytes = b""

    @property
    def end(self) -> int:
        return self.base + self.size

    @property
    def actual_size(self) -> int:
        return len(self.data)

    def contains(self, va: int) -> bool:
        return self.base <= va < self.end

    def file_offset(self, va: int) -> int:
        return va - self.base

    def available(self, va: int, size: int = 1) -> bool:
        off = self.file_offset(va)
        return 0 <= off and off + size <= len(self.data)

    def read(self, va: int, size: int) -> bytes | None:
        off = self.file_offset(va)
        if off < 0 or off >= len(self.data):
            return None
        return self.data[off:min(len(self.data), off + size)]


@dataclass
class Anchor:
    name: str
    value: int
    kind: str
    note: str = ""


def load_manifest(path: Path, use_default_anchors: bool = True) -> tuple[list[Region], list[Anchor], bool]:
    obj = json.loads(path.read_text(encoding="utf-8"))
    base_dir = path.parent
    regions: list[Region] = []
    for r in obj.get("regions", []):
        fp = Path(r["file"])
        if not fp.is_absolute():
            fp = base_dir / fp
        reg = Region(
            name=r["name"],
            base=parse_int(r["base"]),
            size=parse_int(r["size"]),
            file=fp,
            kind=r.get("kind", "unknown"),
            note=r.get("note", ""),
        )
        if fp.exists():
            reg.data = fp.read_bytes()
        regions.append(reg)

    anchors: list[Anchor] = []
    anchor_objs = obj.get("anchors", [])
    used_default_anchors = False
    if not anchor_objs and use_default_anchors:
        anchor_objs = DEFAULT_ANCHORS
        used_default_anchors = True
    for a in anchor_objs:
        anchors.append(Anchor(
            name=a["name"],
            value=parse_int(a["value"]),
            kind=a.get("kind", "unknown"),
            note=a.get("note", ""),
        ))
    return regions, anchors, used_default_anchors


def find_region(regions: Iterable[Region], va: int) -> Region | None:
    for r in regions:
        if r.contains(va):
            return r
    return None


def ascii_preview(bs: bytes) -> str:
    return ''.join(chr(b) if 32 <= b < 127 else '.' for b in bs)


def hexdump_region(reg: Region, center_va: int, before: int, after: int) -> str:
    start_va = max(reg.base, center_va - before)
    end_va = min(reg.base + len(reg.data), center_va + after)
    if start_va >= end_va:
        return "<bytes unavailable>\n"
    out: list[str] = []
    start_off = reg.file_offset(start_va)
    end_off = reg.file_offset(end_va)
    for off in range(start_off, end_off, 16):
        chunk = reg.data[off:min(end_off, off + 16)]
        va = reg.base + off
        hexpart = ' '.join(f"{b:02X}" for b in chunk)
        out.append(f"{va:016X}  {hexpart:<47}  {ascii_preview(chunk)}")
    return '\n'.join(out) + '\n'


def encode_values(value: int) -> list[tuple[str, bytes]]:
    enc: list[tuple[str, bytes]] = []
    if 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        enc.append(("qword_le", struct.pack("<Q", value)))
    if 0 <= value <= 0xFFFFFFFF:
        enc.append(("dword_le", struct.pack("<I", value)))
    return enc

def search_bytes(data: bytes, needle: bytes) -> list[int]:
    hits: list[int] = []
    start = 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            return hits
        hits.append(i)
        start = i + 1


def looks_like_entry(bs: bytes) -> tuple[bool, str]:
    if not bs:
        return False, "no bytes"
    b0 = bs[0]
    # Common plausible x64 entry/prologue/trampoline starters
    if b0 in {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57}:  # push reg
        return True, "push reg"
    if len(bs) >= 4 and bs[0:3] == b"\x48\x83\xEC":
        return True, "sub rsp, imm8"
    if len(bs) >= 4 and bs[0:3] == b"\x48\x81\xEC":
        return True, "sub rsp, imm32"
    if b0 in {0xE9, 0xEB}:  # jump to another trampoline
        return True, "jmp trampoline"
    if len(bs) >= 2 and bs[0] == 0x40 and bs[1] in {0x53, 0x55, 0x56, 0x57}:
        return True, "rex push reg"
    if len(bs) >= 2 and bs[0] == 0x41 and 0x50 <= bs[1] <= 0x57:
        return True, "push r8-r15"
    return False, f"starts {b0:02X}"


def scan_short_jump_stubs(reg: Region, min_skip: int = 0x20) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    data = reg.data
    n = len(data)
    for off in range(0, max(0, n - 2)):
        if data[off] != 0xEB:
            continue
        disp = struct.unpack("b", data[off + 1:off + 2])[0]
        if abs(disp) < min_skip:
            continue
        target_off = off + 2 + disp
        if not (0 <= target_off < n):
            continue
        target_bytes = data[target_off:target_off + 8]
        plausible, reason = looks_like_entry(target_bytes)
        if not plausible:
            continue
        skipped = data[off + 2:target_off] if target_off > off + 2 else b""
        rows.append({
            "stub_va": reg.base + off,
            "jump": f"EB {data[off+1]:02X}",
            "target_va": reg.base + target_off,
            "skip_size": abs(disp),
            "target_bytes": target_bytes.hex(" ").upper(),
            "confidence": "high" if abs(disp) >= 0x40 else "medium",
            "reason": reason,
            "blob_preview": skipped[:16].hex(" ").upper(),
        })
    return rows


def classify_static_bytes(bs: bytes) -> str:
    if not bs:
        return "unavailable"
    zero_ratio = bs.count(0) / len(bs)
    printable = sum(1 for b in bs if 32 <= b < 127) / len(bs)
    int3_ratio = bs.count(0xCC) / len(bs)
    if zero_ratio > 0.75:
        return "mostly_zero_data"
    if printable > 0.60:
        return "ascii_like_data"
    if int3_ratio > 0.25:
        return "padding_or_trap_blob"
    # crude heuristic: many invalid-looking/control bytes is likely blob; actual code also can be mixed.
    if bs[0] in {0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x48,0x40,0x41,0xE8,0xE9,0xEB}:
        return "code_or_stub_candidate"
    return "data_or_obfuscated_blob_candidate"


def write_outputs(regions: list[Region], anchors: list[Anchor], outdir: Path, before: int, after: int, used_default_anchors: bool = False) -> None:
    outdir.mkdir(parents=True, exist_ok=True)

    with (outdir / "run_notes.md").open("w", encoding="utf-8") as f:
        f.write("# Run notes\n\n")
        f.write(f"- regions loaded: `{len(regions)}`\n")
        f.write(f"- anchors loaded: `{len(anchors)}`\n")
        if used_default_anchors:
            f.write("- anchor source: `built-in defaults because manifest had no anchors`\n")
        else:
            f.write("- anchor source: `manifest anchors`\n")
        if not anchors:
            f.write("- warning: no anchors were loaded; anchor reports will be empty.\n")

    # Region summary
    with (outdir / "region_summary.md").open("w", encoding="utf-8") as f:
        f.write("# Region summary\n\n")
        for r in regions:
            f.write(f"## {r.name}\n\n")
            f.write(f"- kind: `{r.kind}`\n")
            f.write(f"- base: `{hx(r.base)}`\n")
            f.write(f"- declared size: `{hx(r.size)}`\n")
            f.write(f"- declared end: `{hx(r.end)}`\n")
            f.write(f"- file: `{r.file}`\n")
            f.write(f"- actual bytes loaded: `{hx(len(r.data))}`\n")
            if len(r.data) != r.size:
                f.write("- warning: actual file size differs from declared size\n")
            if r.note:
                f.write(f"- note: {r.note}\n")
            if r.kind == "pe_image":
                f.write("- importance: loaded driver image; source for code, inline blobs, static tables, constants, and image VAs.\n")
            elif r.kind == "stack":
                f.write("- importance: runtime scratch/transport region; resolve `sXXX` to absolute addresses before assigning meaning.\n")
            else:
                f.write("- importance: unknown/custom region; classify by reads/writes and anchors.\n")
            f.write("\n")

    # Anchor classification and hexdumps
    with (outdir / "anchor_classification.md").open("w", encoding="utf-8") as cls, \
         (outdir / "anchor_hexdumps.md").open("w", encoding="utf-8") as hd:
        cls.write("# Anchor classification\n\n")
        hd.write("# Anchor hexdumps\n\n")
        for a in anchors:
            reg = find_region(regions, a.value)
            cls.write(f"## {a.name}\n\n")
            cls.write(f"- value: `{hx(a.value)}`\n")
            cls.write(f"- kind: `{a.kind}`\n")
            qword_le = struct.pack("<Q", a.value & 0xFFFFFFFFFFFFFFFF).hex(" ").upper() if 0 <= a.value <= 0xFFFFFFFFFFFFFFFF else "n/a"
            cls.write(f"- qword_le: `{qword_le}`\n")
            if a.note:
                cls.write(f"- note: {a.note}\n")
            if reg:
                off = reg.file_offset(a.value)
                avail = reg.available(a.value, 1)
                sample = reg.read(a.value, 64) or b""
                cls.write(f"- region: `{reg.name}`\n")
                cls.write(f"- region kind: `{reg.kind}`\n")
                cls.write(f"- file offset: `{hx(off)}`\n")
                cls.write(f"- bytes available: `{str(avail).lower()}`\n")
                cls.write(f"- static bytes summary: `{classify_static_bytes(sample)}`\n")
                if reg.kind == "pe_image":
                    cls.write("- initial interpretation: image VA/static byte address; verify through trace whether it is RIP, read EA, write EA, or only value.\n")
                elif reg.kind == "stack":
                    cls.write("- initial interpretation: stack absolute address; do not identify by `sXXX` without current RSP.\n")
                hd.write(f"## {a.name} — {hx(a.value)}\n\n")
                hd.write(f"region: `{reg.name}`  file_offset: `{hx(off)}`\n\n")
                hd.write("```text\n")
                hd.write(hexdump_region(reg, a.value, before, after))
                hd.write("```\n\n")
            else:
                cls.write("- region: `<none>`\n")
                cls.write("- bytes available: `false`\n")
                cls.write("- initial interpretation: scalar/offset/immediate unless trace uses it as address.\n")
            cls.write("\n")

    # References
    ref_path = outdir / "references.csv"
    with ref_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["anchor", "value", "encoding", "region", "file_offset", "va", "surrounding_hex", "ascii"])
        for a in anchors:
            for enc_name, needle in encode_values(a.value):
                for reg in regions:
                    if not reg.data:
                        continue
                    for off in search_bytes(reg.data, needle):
                        start = max(0, off - 8)
                        end = min(len(reg.data), off + len(needle) + 8)
                        around = reg.data[start:end]
                        w.writerow([
                            a.name, hx(a.value), enc_name, reg.name, hx(off), hx(reg.base + off),
                            around.hex(" ").upper(), ascii_preview(around)
                        ])

    # Short jump stubs
    sj_path = outdir / "short_jump_stubs.csv"
    with sj_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["region", "stub_va", "jump", "target_va", "skip_size", "target_bytes", "confidence", "reason", "blob_preview"])
        for reg in regions:
            if reg.kind not in {"pe_image", "image", "code", "unknown"}:
                continue
            for row in scan_short_jump_stubs(reg):
                w.writerow([
                    reg.name, hx(row["stub_va"]), row["jump"], hx(row["target_va"]),
                    hx(row["skip_size"]), row["target_bytes"], row["confidence"], row["reason"], row["blob_preview"]
                ])

    # Specific known relation report
    with (outdir / "known_relations.md").open("w", encoding="utf-8") as f:
        f.write("# Known relations checked from anchors\n\n")
        vals = {a.name: a.value for a in anchors}
        # Check all image VAs relative to image_internal_base if present
        base = vals.get("image_internal_base")
        if base is not None:
            f.write(f"## Relative to image_internal_base `{hx(base)}`\n\n")
            for a in anchors:
                if a.value >= base and a.value < base + 0x1000000:
                    f.write(f"- `{a.name}`: `{hx(a.value)}` - `{hx(base)}` = `{hx(a.value - base)}`\n")
            f.write("\n")
        if "va_cb5fa0_r15_source" in vals and base is not None:
            f.write("## r15 source candidate\n\n")
            f.write(f"- `{hx(vals['va_cb5fa0_r15_source'])}` = `{hx(base)}` + `{hx(vals['va_cb5fa0_r15_source'] - base)}`\n")
        if "va_cb5ef9" in vals and "va_cb5fa0_r15_source" in vals:
            f.write(f"- delta `{hx(vals['va_cb5fa0_r15_source'])}` - `{hx(vals['va_cb5ef9'])}` = `{hx(vals['va_cb5fa0_r15_source'] - vals['va_cb5ef9'])}`\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="dump_manifest.json", help="Path to dump manifest JSON")
    ap.add_argument("--outdir", default="out/dump_analysis", help="Output directory")
    ap.add_argument("--before", default="0x40", help="Bytes before anchor in hexdump")
    ap.add_argument("--after", default="0x80", help="Bytes after anchor in hexdump")
    ap.add_argument("--no-default-anchors", action="store_true", help="Do not inject built-in default anchors when manifest has no anchors")
    args = ap.parse_args()

    manifest = Path(args.manifest)
    if not manifest.exists():
        raise SystemExit(f"manifest not found: {manifest}\nCopy dump_manifest.template.json to dump_manifest.json and adjust paths/bases/sizes.")

    regions, anchors, used_default_anchors = load_manifest(manifest, use_default_anchors=not args.no_default_anchors)
    missing = [r.file for r in regions if not r.file.exists()]
    if missing:
        print("WARNING: missing region dump files:")
        for m in missing:
            print(f"  - {m}")
        print("Outputs will still be produced, but missing regions have no bytes.")
    write_outputs(regions, anchors, Path(args.outdir), parse_int(args.before), parse_int(args.after), used_default_anchors=used_default_anchors)
    print(f"wrote outputs to {args.outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

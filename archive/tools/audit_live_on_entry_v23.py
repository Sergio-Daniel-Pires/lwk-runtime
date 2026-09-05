#!/usr/bin/env python3
"""Phase 1.5-I audit for LIVE_ON_ENTRY memory provenance.

This tool does not authorize patches.  It answers where a live-on-entry byte
came from in the complete Trace64 stream and emits conservative classifications:
stable file-backed image reads are CONST facts, while stack reads are INPUT
facts with no promoted value.
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MASK64 = (1 << 64) - 1
REG_RE = re.compile(r"\b(rsp|esp)\b", re.IGNORECASE)


def integer(value: Any) -> int | None:
    if value is None or value == "UNKNOWN":
        return None
    if isinstance(value, int):
        return value & MASK64
    text = str(value).strip().strip('"').replace("0x", "").replace("0X", "")
    if not text or "?" in text:
        return None
    try:
        return int(text, 16) & MASK64
    except ValueError:
        return None


def hx(value: int | None) -> str:
    return "" if value is None else f"{value & MASK64:016X}"


def event_accesses(event: dict) -> list[dict]:
    """Normalize both semantic-events schemas used in this repository."""
    result = []
    for item in event.get("memory", []):
        result.append({
            "address": integer(item.get("ea") or item.get("address")),
            "size": int(item.get("size") or 0),
            "kind": item.get("access", item.get("kind", "unknown")),
            "old": integer(item.get("old")),
            "new": integer(item.get("new")),
        })
    if result:
        return result
    for item in event.get("loads", []):
        result.append({
            "address": integer(item.get("ea")),
            "size": int(item.get("size") or 0),
            "kind": "read",
            "old": integer(item.get("old")),
            "new": None,
        })
    for item in event.get("stores", []):
        result.append({
            "address": integer(item.get("ea")),
            "size": int(item.get("size") or 0),
            "kind": "write",
            "old": integer(item.get("old")),
            "new": integer(item.get("new")),
        })
    return result


@dataclass(frozen=True)
class Writer:
    idx: int
    tid: int
    rip: int
    instruction: str

    def as_dict(self) -> dict:
        return {"idx": self.idx, "tid": self.tid, "rip": hx(self.rip), "instruction": self.instruction}


class TraceIndex:
    def __init__(self, events: list[dict], start_idx: int | None = None):
        self.events = events
        self.start_idx = start_idx
        self.writers: dict[tuple[int, int], list[Writer]] = defaultdict(list)
        self.writer_indices: dict[tuple[int, int], list[int]] = {}
        self.by_reader: dict[tuple[int, int], list[dict]] = defaultdict(list)
        self.reader_events: dict[tuple[int, int], dict] = {}
        self.reader_events_by_rip: dict[int, dict] = {}
        self.first_reads: dict[tuple[int, int, int], int] = {}
        self.frame_boundaries: dict[int, list[dict]] = defaultdict(list)
        self._build()

    @classmethod
    def from_path(cls, path: Path, reader_rips: set[int], target_bytes: set[int],
                  start_idx: int | None = None) -> "TraceIndex":
        """Build a targeted index without retaining the complete JSONL."""
        self = cls.__new__(cls)
        self.events = []
        self.start_idx = start_idx
        self.writers = defaultdict(list)
        self.writer_indices = {}
        self.by_reader = defaultdict(list)
        self.reader_events = {}
        self.reader_events_by_rip = {}
        self.first_reads = {}
        self.frame_boundaries = defaultdict(list)
        previous_rsp: dict[int, int] = {}
        with path.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if not line.strip():
                    continue
                event = json.loads(line)
                if "idx" not in event:
                    continue
                idx = int(event["idx"])
                tid = int(event.get("tid", 0) or 0)
                rip = integer(event.get("rip")) or 0
                ins = event.get("ins", "")
                # Use the post-state so a stack-frame adjustment is attributed
                # to the instruction that changes RSP, not the following read.
                rsp = integer(event.get("post_regs", {}).get("rsp"))
                if rsp is None:
                    rsp = integer(event.get("pre_regs", {}).get("rsp"))
                mnem = str(event.get("mnem", ins.split(None, 1)[0] if ins else "")).lower()
                if rsp is not None and tid in previous_rsp:
                    delta = rsp - previous_rsp[tid]
                    if mnem in {"call", "ret"} or abs(delta) >= 0x40:
                        self.frame_boundaries[tid].append({
                            "idx": idx, "rip": hx(rip), "instruction": ins,
                            "rsp": hx(rsp), "reason": "control-flow" if mnem in {"call", "ret"} else "large-rsp-change",
                        })
                if rsp is not None:
                    previous_rsp[tid] = rsp
                accesses = event_accesses(event)
                if rip in reader_rips:
                    self.reader_events[(idx, rip)] = event
                    self.reader_events_by_rip[rip] = event
                for access in accesses:
                    address = access["address"]
                    size = access["size"]
                    if address is None or size <= 0:
                        continue
                    if access["kind"] in {"read", "readwrite"} and rip in reader_rips:
                        self.first_reads.setdefault((tid, address, size), idx)
                    if access["kind"] in {"write", "readwrite"} and any(address + offset in target_bytes for offset in range(size)):
                        writer = Writer(idx, tid, rip, ins)
                        for offset in range(size):
                            if address + offset in target_bytes:
                                self.writers[(tid, address + offset)].append(writer)
        for key, writers in self.writers.items():
            writers.sort(key=lambda writer: writer.idx)
            self.writer_indices[key] = [writer.idx for writer in writers]
        return self

    def _build(self):
        previous_rsp: dict[int, int] = {}
        for event in self.events:
            tid = int(event.get("tid", 0))
            idx = int(event["idx"])
            rip = integer(event.get("rip")) or 0
            ins = event.get("ins", "")
            # Use the post-state so a stack-frame adjustment is attributed
            # to the instruction that changes RSP, not the following read.
            rsp = integer(event.get("post_regs", {}).get("rsp"))
            if rsp is None:
                rsp = integer(event.get("pre_regs", {}).get("rsp"))
            mnem = str(event.get("mnem", ins.split(None, 1)[0] if ins else "")).lower()
            if rsp is not None and tid in previous_rsp:
                delta = rsp - previous_rsp[tid]
                if mnem in {"call", "ret"} or abs(delta) >= 0x40:
                    self.frame_boundaries[tid].append({
                        "idx": idx, "rip": hx(rip), "instruction": ins,
                        "rsp": hx(rsp), "reason": "control-flow" if mnem in {"call", "ret"} else "large-rsp-change",
                    })
            if rsp is not None:
                previous_rsp[tid] = rsp
            for access in event_accesses(event):
                address = access["address"]
                size = access["size"]
                if address is None or size <= 0:
                    continue
                if access["kind"] in {"read", "readwrite"}:
                    self.first_reads.setdefault((tid, address, size), idx)
                if access["kind"] in {"write", "readwrite"}:
                    writer = Writer(idx, tid, rip, ins)
                    for offset in range(size):
                        self.writers[(tid, address + offset)].append(writer)

        for key, writers in self.writers.items():
            writers.sort(key=lambda writer: writer.idx)
            self.writer_indices[key] = [writer.idx for writer in writers]

    def prior_writers(self, tid: int, address: int, reader_idx: int, size: int) -> list[Writer]:
        per_byte = []
        for offset in range(size):
            writers = self.writers.get((tid, address + offset), [])
            indices = self.writer_indices.get((tid, address + offset), [])
            pos = bisect.bisect_left(indices, reader_idx) - 1
            per_byte.append(writers[pos] if pos >= 0 else None)
        return per_byte

    def first_reader(self, tid: int, address: int, size: int) -> int | None:
        return self.first_reads.get((tid, address, size))


def blocker_key(blocker: dict) -> tuple:
    audit = blocker.get("address_audit") or {}
    accesses = audit.get("observed_accesses") or []
    access = accesses[0] if accesses else {}
    return (
        blocker.get("previous_idx", audit.get("idx")),
        blocker.get("previous_rip", audit.get("rip")),
        access.get("address", audit.get("observed_ea", audit.get("modeled_ea"))),
        access.get("size", audit.get("observed_size", 0)),
    )


def classify_identity(audit: dict, access: dict, image_base: int | None, image_size: int | None) -> tuple[str, str | None]:
    address = access.get("address")
    trace_rsp = audit.get("trace_rsp")
    source = audit.get("source_operand", "")
    offset = None if address is None or trace_rsp is None else address - trace_rsp
    if address is not None and trace_rsp is not None and (
        REG_RE.search(source) or audit.get("ea_cause") == "STACK_CONTEXT_EQUIVALENT" or abs(offset or 0) < 0x10000
    ):
        return "RSP_REL", f"RSP_REL(+0x{offset:X})"
    if address is not None and image_base is not None and image_size is not None and image_base <= address < image_base + image_size:
        return "IMAGE_REL", f"IMAGE_REL(+0x{address - image_base:X})"
    if address is not None:
        return "ABSOLUTE", f"ABSOLUTE(0x{address:X})"
    return "OTHER", None


def load_blockers(paths: list[tuple[str, Path]]) -> tuple[dict[str, list[dict]], dict[str, dict]]:
    by_root = {}
    roots = {}
    for name, path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        roots[name] = data[0] if isinstance(data, list) else data
        by_root[name] = [item for item in roots[name].get("blockers", [])
                         if item.get("cause_class") == "MEMORY_VALUE_PROVENANCE_GAP"]
    return by_root, roots


def image_region(manifest: Path | None) -> tuple[int | None, int | None]:
    if manifest is None:
        return None, None
    data = json.loads(manifest.read_text(encoding="utf-8"))
    for region in data.get("regions", []):
        if region.get("kind") == "pe_image":
            return integer(region.get("base")), integer(region.get("size"))
    return None, None


def audit_blockers(blockers: list[dict], index: TraceIndex, image_base: int | None, image_size: int | None) -> list[dict]:
    result = []
    for blocker in blockers:
        audit = blocker.get("address_audit") or {}
        accesses = audit.get("observed_accesses") or []
        if not accesses:
            continue
        access = accesses[0]
        address = integer(access.get("address"))
        size = int(access.get("size") or audit.get("observed_size") or 0)
        reader_idx = int(audit.get("idx", blocker.get("previous_idx", 0)))
        reader_rip = integer(audit.get("rip", blocker.get("previous_rip"))) or 0
        tid = 0
        record = index.reader_events_by_rip.get(reader_rip)
        trace_reader_idx = reader_idx
        if record is not None:
            tid = int(record.get("tid", 0) or 0)
            trace_reader_idx = int(record["idx"])
        writers = [] if address is None else index.prior_writers(tid, address, trace_reader_idx, size)
        unique = {(writer.idx, writer.rip) for writer in writers if writer is not None}
        identity_kind, identity = classify_identity(audit, access, image_base, image_size)
        all_before_window = [writer for writer in writers if writer is not None and index.start_idx is not None and writer.idx < index.start_idx]
        if all_before_window and len(unique) == 1:
            origin = "WRITER_BEFORE_WINDOW"
        elif unique:
            origin = "WRITER_IN_TRACE"
        elif identity_kind == "RSP_REL":
            origin = "TRACE_ENTRY_STACK"
        elif image_base is not None and address is not None and image_size is not None and image_base <= address < image_base + image_size:
            origin = "STATIC_IMAGE_CANDIDATE"
        else:
            origin = "NO_WRITER_IN_TRACE"
        value = integer(access.get("old"))
        boundaries = [item for item in index.frame_boundaries.get(tid, []) if item["idx"] <= trace_reader_idx]
        first_seen = index.first_reader(tid, address, size) if address is not None else None
        result.append({
            "reader_idx": reader_idx, "reader_rip": hx(reader_rip),
            "trace_reader_idx": trace_reader_idx,
            "instruction": audit.get("instruction", blocker.get("previous_instruction", "")),
            "ea_absolute": hx(address), "ea_semantic": hx(integer(audit.get("modeled_ea"))),
            "identity_kind": identity_kind, "identity": identity, "size": size,
            "value_observed": hx(value), "first_seen_idx": first_seen,
            "reads": 1, "unique_observed_values": [hx(value)] if value is not None else [],
            "memoryssa": "LIVE_ON_ENTRY", "origin": origin,
            "writers": [writer.as_dict() for writer in sorted({writer for writer in writers if writer is not None}, key=lambda item: item.idx)],
            "nearest_frame_boundary": boundaries[-1] if boundaries else None,
        })
    return result


def merge_observations(observations: list[dict], index: TraceIndex) -> list[dict]:
    groups = {}
    for item in observations:
        key = (item["identity_kind"], item["identity"], item["size"])
        if key not in groups:
            groups[key] = dict(item)
            groups[key]["reader_indices"] = [item["reader_idx"]]
            groups[key]["values"] = set(item["unique_observed_values"])
        else:
            group = groups[key]
            group["reader_indices"].append(item["reader_idx"])
            group["values"].update(item["unique_observed_values"])
            group["reads"] += item["reads"]
    for item in groups.values():
        item["reader_indices"] = sorted(set(item["reader_indices"]))
        item["first_seen_idx"] = min(item["reader_indices"])
        item["unique_observed_values"] = sorted(item.pop("values"))
        item["stable_across_hits"] = len(item["unique_observed_values"]) == 1
    return sorted(groups.values(), key=lambda item: item["first_seen_idx"])


def classify_observations(observations: list[dict]) -> list[dict]:
    """Attach conservative semantic facts to audited live-on-entry reads.

    A stable read from a file-backed image address is safe to represent as a
    static constant.  A stack-relative read is only an explicit runtime input;
    its observed value is intentionally not promoted.
    """
    classified = []
    for item in observations:
        item = dict(item)
        stable = bool(item.get("stable_across_hits"))
        if item.get("origin") == "STATIC_IMAGE_CANDIDATE" and stable:
            item.update({
                "classification": "CONST",
                "fact_kind": "CONST",
                "proof": "STATIC_PROVEN",
                "fact_subject": item["identity"],
                "fact_value": item["value_observed"],
            })
        elif item.get("origin") == "TRACE_ENTRY_STACK":
            item.update({
                "classification": "INPUT",
                "fact_kind": "INPUT",
                "proof": "TRACE_ONLY",
                "fact_subject": item["identity"],
                "fact_value": None,
            })
        else:
            item.update({
                "classification": "UNRESOLVED",
                "fact_kind": None,
                "proof": "UNKNOWN",
                "fact_subject": None,
                "fact_value": None,
            })
        classified.append(item)
    return classified


def root_intersection(by_root: dict[str, list[dict]]) -> dict:
    sets = {name: {blocker_key(item) for item in blockers} for name, blockers in by_root.items()}
    common = set.intersection(*sets.values()) if sets else set()
    return {"counts": {name: len(items) for name, items in sets.items()}, "common_count": len(common), "common": [list(item) for item in sorted(common)]}


def markdown(report: dict) -> str:
    lines = ["# Phase 1.5-I Live-on-Entry Origin Audit", "", "LIVE_ON_ENTRY is not TRUE_INPUT: stable image reads become CONST facts; stack reads become INPUT facts without value promotion.", "", f"- blockers: {len(report['observations'])}", f"- common root blockers: {report['root_intersection']['common_count']}", "", "## Origin", ""]
    for key, value in sorted(report["histograms"]["origin"].items()):
        lines.append(f"- `{key}`: {value}")
    lines += ["", "## Identity", ""]
    for key, value in sorted(report["histograms"]["identity"].items()):
        lines.append(f"- `{key}`: {value}")
    lines += ["", "## Blockers", "", "| Reader idx | RIP | Identity | Value | Reads | Stable | Origin |", "| ---: | --- | --- | --- | ---: | --- | --- |"]
    for item in report["observations"]:
        lines.append(f"| {item['first_seen_idx']} | `{item['reader_rip']}` | `{item['identity'] or item['identity_kind']}` | `{item['value_observed']}` | {item['reads']} | {item['stable_across_hits']} | `{item['origin']}` |")
    lines += ["", "## Classification", "", "| Identity | Classification | Proof | Fact |", "| --- | --- | --- | --- |"]
    for item in report["observations"]:
        lines.append(f"| `{item['identity']}` | `{item['classification']}` | `{item['proof']}` | `{item['fact_kind'] or ''}` |")
    lines += ["", "## Inputs", ""]
    for name, subjects in report.get("inputs", {}).items():
        lines.append(f"- `{name}`: " + ", ".join(f"`{subject}`" for subject in subjects))
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trace64", type=Path, required=True)
    parser.add_argument("--root", action="append", required=True, metavar="NAME=JSON")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--start-idx", type=int)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--image-base", type=lambda value: int(value, 0))
    parser.add_argument("--image-size", type=lambda value: int(value, 0))
    args = parser.parse_args()
    roots = []
    for spec in args.root:
        name, separator, path = spec.partition("=")
        if not separator or not name or not path:
            parser.error("--root must be NAME=JSON")
        roots.append((name, Path(path)))
    by_root, root_data = load_blockers(roots)
    all_blockers = [blocker for blockers in by_root.values() for blocker in blockers]
    reader_rips = set()
    target_bytes = set()
    for blocker in all_blockers:
        audit = blocker.get("address_audit") or {}
        accesses = audit.get("observed_accesses") or []
        if not accesses:
            continue
        access = accesses[0]
        reader_rips.add(integer(audit.get("rip", blocker.get("previous_rip"))) or 0)
        address = integer(access.get("address"))
        if address is not None:
            target_bytes.update(address + offset for offset in range(int(access.get("size") or audit.get("observed_size") or 0)))
    index = TraceIndex.from_path(args.trace64, reader_rips, target_bytes, args.start_idx)
    manifest_base, manifest_size = image_region(args.manifest)
    image_base = args.image_base if args.image_base is not None else manifest_base
    image_size = args.image_size if args.image_size is not None else manifest_size
    observations = classify_observations(merge_observations(
        audit_blockers(by_root[roots[0][0]], index, image_base, image_size), index
    ))
    report = {
        "phase": "1.5-I", "live_on_entry_is_true_input": False,
        "observations": observations,
        "histograms": {
            "origin": dict(Counter(item["origin"] for item in observations)),
            "identity": dict(Counter(item["identity_kind"] for item in observations)),
        },
        "root_intersection": root_intersection(by_root),
        "fact_policy": {
            "CONST": "STATIC_IMAGE_CANDIDATE + stable_across_hits",
            "INPUT": "TRACE_ENTRY_STACK; observed value is not promoted",
        },
        "inputs": {name: sorted((data.get("input_histogram") or {}).get("by_subject", {}).keys()) for name, data in root_data.items()},
        "trace_events": "streamed", "indexed_memory_bytes": len(index.writers),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.with_suffix(".json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.out.with_suffix(".md").write_text(markdown(report), encoding="utf-8")


if __name__ == "__main__":
    main()

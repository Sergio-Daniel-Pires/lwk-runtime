#!/usr/bin/env python3
"""Find the first control-stream mismatch between normalized execution traces."""

from __future__ import annotations

import argparse
from collections import deque
import json
from pathlib import Path

try:
    from .trace_common import reader_for
except ImportError:
    from trace_common import reader_for


def key(record, base: int):
    return (record.rip - base, record.opcode[:record.length])


class RecordLimit(Exception):
    pass


class RecordStream:
    def __init__(self, reader, path, max_records, window):
        self.reader = iter(reader(path))
        self.path = path
        self.max_records = max_records
        self.window = window
        self.loaded = 0
        self.buffer = deque()
        self.eof = False

    def ensure(self, offset):
        while len(self.buffer) <= offset and not self.eof:
            if self.loaded >= self.max_records:
                raise RecordLimit(
                    f"record limit reached while reading {self.path}: "
                    f"{self.max_records}")
            try:
                self.buffer.append(next(self.reader))
                self.loaded += 1
            except StopIteration:
                self.eof = True
        return len(self.buffer) > offset

    def get(self, offset):
        return self.buffer[offset] if self.ensure(offset) else None

    def consume(self, count):
        for _ in range(min(count, len(self.buffer))):
            self.buffer.popleft()


def find_anchor(left, right, base_left, base_right, lookahead, length):
    right_keys = {}
    for j in range(lookahead):
        item = right.get(j)
        if item is None:
            break
        right_keys.setdefault(key(item, base_right), []).append(j)
    for i in range(lookahead):
        item = left.get(i)
        if item is None:
            break
        candidates = right_keys.get(key(item, base_left), [])
        for j in candidates:
            matches = True
            for n in range(length):
                left_item = left.get(i + n)
                right_item = right.get(j + n)
                if left_item is None or right_item is None:
                    matches = False
                    break
                if key(left_item, base_left) != key(right_item, base_right):
                    matches = False
                    break
            if matches:
                return i, j
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    parser.add_argument("--left-base", required=True, type=lambda x: int(x, 0))
    parser.add_argument("--right-base", required=True, type=lambda x: int(x, 0))
    parser.add_argument("--anchor-length", type=int, default=8)
    parser.add_argument("--lookahead", type=int, default=4096)
    parser.add_argument("--max-records", type=int, default=200_000)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()

    if args.max_records <= 0:
        parser.error("--max-records must be positive")
    if not 1 <= args.anchor_length <= 64:
        parser.error("--anchor-length must be between 1 and 64")
    if not 1 <= args.lookahead <= 65_536:
        parser.error("--lookahead must be between 1 and 65536")
    try:
        left = RecordStream(reader_for(args.left), args.left,
                            args.max_records, args.lookahead)
        right = RecordStream(reader_for(args.right), args.right,
                             args.max_records, args.lookahead)
    except (MemoryError, ValueError) as error:
        parser.error(str(error))
    left_done = right_done = False
    realignments = 0
    result = {"left_records": None, "right_records": None,
              "realignments": [], "status": "EXACT_MATCH",
              "memory_bound_records_per_side": args.lookahead}
    try:
        while not left_done and not right_done:
            left_item = left.get(0)
            right_item = right.get(0)
            if left_item is None or right_item is None:
                left_done = left_item is None
                right_done = right_item is None
                break
            if key(left_item, args.left_base) == key(right_item, args.right_base):
                left.consume(1)
                right.consume(1)
                continue
            anchor = find_anchor(left, right, args.left_base, args.right_base,
                                 args.lookahead, args.anchor_length)
            if anchor is None:
                result["status"] = "UNALIGNABLE"
                result["first_divergence"] = {
                    "left_seq": left_item.seq, "right_seq": right_item.seq,
                    "left_rva": hex(left_item.rip - args.left_base),
                    "right_rva": hex(right_item.rip - args.right_base),
                }
                break
            skip_left, skip_right = anchor
            result["realignments"].append({"left_skip": skip_left,
                                           "right_skip": skip_right})
            realignments += 1
            left.consume(skip_left)
            right.consume(skip_right)
    except (MemoryError, RecordLimit) as error:
        parser.error(str(error))

    result["left_records"] = left.loaded
    result["right_records"] = right.loaded
    result["realignments_count"] = realignments
    if result["status"] == "EXACT_MATCH" and (left_done != right_done):
        result["status"] = "LEFT_EXHAUSTED" if left_done else "RIGHT_EXHAUSTED"

    if args.json:
        args.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

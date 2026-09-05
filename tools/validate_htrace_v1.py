#!/usr/bin/env python3
"""Validate and decode the compact HyperDbg HTRACE V1 stream."""

import argparse
import json
import struct
from pathlib import Path

HEADER = struct.Struct("<IHHIHHQQIIQQII6Q")
MAGIC = 0x43525448
FULL, DELTA = 1, 2
FULL_BYTES = 200
DELTA_FIXED = 31
MAX_RECORDS = 256
MAX_PAYLOAD = 4095 - HEADER.size
REG_NAMES = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


def fail(message):
    raise ValueError(message)


def decode_record(data, pos, end, previous, sequence):
    if pos >= end:
        fail("truncated record header")
    typ = data[pos]
    if typ == FULL:
        if previous is not None or end - pos < FULL_BYTES:
            fail("FULL is not a complete first record")
        rip, previous_rip = struct.unpack_from("<QQ", data, pos + 4)
        regs = list(struct.unpack_from("<16Q", data, pos + 20))
        raw, logical, dr6, dr7 = struct.unpack_from("<4Q", data, pos + 148)
        core = struct.unpack_from("<I", data, pos + 180)[0]
        opcode = data[pos + 184:pos + 199]
        length = data[pos + 199]
        if length > 15:
            fail("invalid FULL instruction length")
        return pos + FULL_BYTES, {
            "sequence": sequence, "rip": rip, "previous_rip": previous_rip,
            "regs": regs, "raw_rflags": raw, "logical_rflags": logical,
            "dr6": dr6, "dr7": dr7, "core": core, "opcode": opcode,
            "length": length,
        }
    if typ != DELTA or previous is None or end - pos < DELTA_FIXED:
        fail("invalid DELTA placement or truncation")
    _, backend, flags, length, gpr_mask, meta_mask, rip = struct.unpack_from(
        "<BBBBHHQ", data, pos)
    if length > 15 or meta_mask & ~0x1F:
        fail("invalid DELTA metadata")
    cursor = pos + DELTA_FIXED
    opcode = data[pos + 16:pos + 31]
    regs = list(previous["regs"])
    for index in range(16):
        if gpr_mask & (1 << index):
            if cursor + 8 > end:
                fail("truncated DELTA register")
            regs[index] = struct.unpack_from("<Q", data, cursor)[0]
            cursor += 8
    raw, logical, dr6, dr7 = (previous[k] for k in
                               ("raw_rflags", "logical_rflags", "dr6", "dr7"))
    values = [None, None, None, None, previous["core"]]
    for index in range(5):
        if meta_mask & (1 << index):
            size = 4 if index == 4 else 8
            if cursor + size > end:
                fail("truncated DELTA metadata")
            value = int.from_bytes(data[cursor:cursor + size], "little")
            cursor += size
            values[index] = value
    raw = raw if values[0] is None else values[0]
    logical = logical if values[1] is None else values[1]
    dr6 = dr6 if values[2] is None else values[2]
    dr7 = dr7 if values[3] is None else values[3]
    return cursor, {
        "sequence": sequence, "rip": rip, "previous_rip": previous["rip"],
        "regs": regs, "raw_rflags": raw, "logical_rflags": logical,
        "dr6": dr6, "dr7": dr7, "core": values[4], "opcode": opcode,
        "length": length,
    }


def iter_records(path):
    data = Path(path).read_bytes()
    pos = 0
    expected_chunk = expected_sequence = 0
    saw_last = False
    chunks = 0
    while pos < len(data):
        if len(data) - pos < HEADER.size:
            fail("truncated chunk header")
        fields = HEADER.unpack_from(data, pos)
        (magic, version, header_size, payload_size, count, flags,
         chunk_sequence, first_sequence, owner_pid, owner_tid, target_base,
         target_end, stop_reason, reserved, *counters) = fields
        if magic != MAGIC or version != 1 or header_size != HEADER.size:
            fail(f"invalid header at offset {pos}")
        if not 0 < count <= MAX_RECORDS or payload_size > MAX_PAYLOAD:
            fail(f"invalid chunk dimensions {chunk_sequence}")
        if chunk_sequence != expected_chunk or first_sequence != expected_sequence:
            fail(f"sequence gap at chunk {chunk_sequence}")
        if bool(flags & 1) != (chunk_sequence == 0) or flags & ~3:
            fail(f"invalid FIRST/flags at chunk {chunk_sequence}")
        start = pos + header_size
        end = start + payload_size
        if end > len(data):
            fail(f"truncated payload at chunk {chunk_sequence}")
        cursor = start
        previous = None
        for index in range(count):
            cursor, rec = decode_record(data, cursor, end, previous,
                                        expected_sequence + index)
            rec["type"] = FULL if index == 0 else DELTA
            if previous is not None and rec["previous_rip"] != previous["rip"]:
                fail(f"PreviousRip mismatch at sequence {rec['sequence']}")
            rec["tid"] = owner_tid
            rec["pid"] = owner_pid
            rec["target_base"] = target_base
            rec["target_end"] = target_end
            rec["chunk"] = chunk_sequence
            yield rec
            previous = rec
        if cursor != end:
            fail(f"trailing payload bytes at chunk {chunk_sequence}")
        is_last = bool(flags & 2)
        if is_last:
            if saw_last or end != len(data):
                fail("invalid LAST placement")
            saw_last = True
        pos = end
        expected_chunk += 1
        expected_sequence += count
        chunks += 1
    if not saw_last:
        fail("stream has no LAST chunk")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    parser.add_argument("--jsonl", type=Path)
    args = parser.parse_args()
    count = full = delta = 0
    stream = args.jsonl.open("w", encoding="utf-8") if args.jsonl else None
    try:
        for rec in iter_records(args.path):
            count += 1
            if rec["type"] == FULL:
                full += 1
            else:
                delta += 1
            if stream:
                out = dict(rec)
                out["regs"] = dict(zip(REG_NAMES, out["regs"]))
                out["opcode"] = out["opcode"].hex()
                stream.write(json.dumps(out, separators=(",", ":")) + "\n")
    finally:
        if stream:
            stream.close()
    print(f"VALID HTRACE_V1 records={count} full={full} delta={delta}")


if __name__ == "__main__":
    main()

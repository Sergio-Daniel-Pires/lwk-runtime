#!/usr/bin/env python3
"""Raw instruction alignment between x64dbg trace64 and HyperDbg HTRACE."""

import argparse
import json
import struct
from collections import Counter, defaultdict
from pathlib import Path

from validate_htrace_v1 import iter_records

TRACE_REGS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


def trace64_records(path):
    with Path(path).open("rb") as stream:
        if stream.read(4) != b"TRAC":
            raise ValueError("missing trace64 TRAC magic")
        size = struct.unpack("<I", stream.read(4))[0]
        header = json.loads(stream.read(size).decode("utf-8", "replace"))
        if header.get("arch") != "x64" or header.get("compression") not in ("", None):
            raise ValueError("unsupported trace64 header")
        state = []
        tid = 0
        index = 0
        while True:
            raw = stream.read(1)
            if not raw:
                break
            block_type = raw[0]
            if block_type >= 0x80:
                size = struct.unpack("<I", stream.read(4))[0]
                stream.seek(size, 1)
                continue
            if block_type != 0:
                raise ValueError(f"unsupported trace64 block {block_type:#x}")
            rc, mc, packed = struct.unpack("BBB", stream.read(3))
            if packed & 0x80:
                tid = struct.unpack("<I", stream.read(4))[0]
            length = packed & 0x0F
            opcode = stream.read(length)
            relative = list(stream.read(rc))
            positions = []
            last = -1
            for value in relative:
                last = value if last < 0 else last + 1 + value
                positions.append(last)
            values = [struct.unpack("<Q", stream.read(8))[0] for _ in range(rc)]
            if positions:
                if len(state) <= max(positions):
                    state.extend([0] * (max(positions) + 1 - len(state)))
                for position, value in zip(positions, values):
                    state[position] = value
            memory_flags = stream.read(mc)
            addresses = [struct.unpack("<Q", stream.read(8))[0] for _ in range(mc)]
            old_values = [struct.unpack("<Q", stream.read(8))[0] for _ in range(mc)]
            new_values = []
            for flags in memory_flags:
                if not flags & 1:
                    new_values.append(struct.unpack("<Q", stream.read(8))[0])
            # Consume memory data; raw alignment only needs instruction/register state.
            del addresses, old_values, new_values
            regs = {name: state[position] for position, name in enumerate(TRACE_REGS)}
            regs["rip"] = state[16] if len(state) > 16 else 0
            regs["rflags"] = state[17] if len(state) > 17 else 0
            yield {"sequence": index, "tid": tid, "rip": regs["rip"],
                   "opcode": opcode, "length": length, "regs": regs,
                   "rflags": regs["rflags"], "header": header}
            index += 1


def instruction_key(record):
    return record["opcode"][:record["length"]]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("trace64", type=Path)
    parser.add_argument("htrace", type=Path)
    parser.add_argument("--out", type=Path, default=Path("out/trace_alignment_raw.json"))
    args = parser.parse_args()

    lwk_counts = Counter()
    win_counts = Counter()
    win_prefix_counts = Counter()
    lwk_first = {}
    win_first = {}
    lwk_count = win_count = 0
    lwk_header = {}
    for record in trace64_records(args.trace64):
        key = instruction_key(record)
        lwk_counts[key] += 1
        lwk_first.setdefault(key, record)
        lwk_count += 1
        if not lwk_header:
            lwk_header = record["header"]
    for record in iter_records(args.htrace):
        key = record["opcode"][:record["length"]]
        win_counts[key] += 1
        win_first.setdefault(key, record)
        raw_opcode = record["opcode"]
        for size in range(1, len(raw_opcode) + 1):
            win_prefix_counts[raw_opcode[:size]] += 1
        win_count += 1
    shared = []
    for opcode in lwk_counts:
        if opcode not in win_prefix_counts:
            continue
        shared.append((min(lwk_counts[opcode], win_prefix_counts[opcode]), opcode,
                       lwk_counts[opcode], win_prefix_counts[opcode]))
    shared.sort(reverse=True)
    anchors = []
    for shared_count, opcode, opcode_lwk_count, opcode_win_count in shared:
        if shared_count < 1:
            continue
        li = lwk_first[opcode]
        wi = next(record for record in win_first.values()
                  if record["opcode"].startswith(opcode))
        anchors.append({"opcode": opcode.hex(), "count": shared_count,
                        "lwk_count": opcode_lwk_count, "windows_count": opcode_win_count,
                        "lwk_sequence": li["sequence"], "lwk_rip": f"{li['rip']:016X}",
                        "windows_sequence": wi["sequence"],
                        "windows_rip": f"{wi['rip']:016X}"})
        if len(anchors) == 100:
            break
    result = {"trace64_records": lwk_count, "htrace_records": win_count,
              "trace64_header": lwk_header,
              "shared_instruction_keys": len(shared), "anchors": anchors}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"trace64_records={lwk_count} htrace_records={win_count} shared_keys={len(shared)}")
    for anchor in anchors[:20]:
        print("anchor", anchor)


if __name__ == "__main__":
    main()

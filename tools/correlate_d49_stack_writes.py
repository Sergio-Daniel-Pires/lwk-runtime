#!/usr/bin/env python3
"""Correlate D49 root consumers with protected stack writes."""

import argparse
import re


ROOT_RE = re.compile(
    r"\[D49_ROOT\] root=(?P<root>\d+) rip=0x(?P<rip>[0-9A-Fa-f]+).*?"
    r"consumer_seq=(?P<seq>\d+)"
)
ROOT_MEMORY_RE = re.compile(
    r"\[D49_ROOT_MEMORY\] root=(?P<root>\d+) ea=0x(?P<ea>[0-9A-Fa-f]+) "
    r"value=0x(?P<value>[0-9A-Fa-f]+) consumer_seq=(?P<seq>\d+)"
)
ROOT_ACCESS_RE = re.compile(
    r"\[D49_ROOT_ACCESS\] root=(?P<root>\d+) access=(?P<access>\S+)"
)
WRITE_RE = re.compile(
    r"\[STACK_WRITE\] seq=(?P<seq>\d+) rip=0x(?P<rip>[0-9A-Fa-f]+) "
    r"ea=0x(?P<ea>[0-9A-Fa-f]+).*?old=0x(?P<old>[0-9A-Fa-f]+) "
    r"new=0x(?P<new>[0-9A-Fa-f]+) width=(?P<width>\d+) kind=(?P<kind>\S+)"
)


def overlap(write, root_ea, root_width=8):
    root_end = root_ea + root_width
    write_end = write["ea"] + write["width"]
    return write["ea"] < root_end and root_ea < write_end


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("log")
    args = parser.parse_args()

    writes = []
    roots = {}
    with open(args.log, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            match = WRITE_RE.search(line)
            if match:
                event = match.groupdict()
                event.update({
                    key: int(event[key], 16) for key in ("rip", "ea", "old", "new")
                })
                event["seq"] = int(event["seq"])
                event["width"] = int(event["width"])
                writes.append(event)
                continue

            match = ROOT_RE.search(line)
            if match:
                event = match.groupdict()
                roots[int(event["root"])] = {
                    "root": int(event["root"]),
                    "rip": int(event["rip"], 16),
                    "seq": int(event["seq"]),
                }
                continue

            match = ROOT_MEMORY_RE.search(line)
            if match:
                event = match.groupdict()
                root = int(event["root"])
                record = roots.setdefault(root, {"root": root})
                record.update({
                    "ea": int(event["ea"], 16),
                    "value": int(event["value"], 16),
                    "seq": int(event["seq"]),
                })
                continue

            match = ROOT_ACCESS_RE.search(line)
            if match:
                event = match.groupdict()
                roots.setdefault(int(event["root"]), {"root": int(event["root"])})[
                    "access"
                ] = event["access"]

    for root in sorted(roots):
        record = roots[root]
        if "ea" not in record:
            continue
        seq = record["seq"]
        prior = [
            write for write in writes
            if write["seq"] < seq and overlap(write, record["ea"])
        ]
        same = [
            write for write in writes
            if write["seq"] >= seq
            and write.get("rip") == record.get("rip")
            and overlap(write, record["ea"])
        ]
        writer = (prior[-1] if prior else None)
        same_writer = same[0] if same else None
        if record.get("access") == "STORE":
            origin = "ROOT_NOT_MEMORY_CONSUMER"
        elif same_writer:
            origin = "RMW_INPUT" if same_writer["kind"] != "STORE" else "SAME_INSTRUCTION_STORE"
        elif writer:
            origin = "DRIVER_WRITE"
        else:
            origin = "ENTRY_ZERO"

        print(f"ROOT #{root}")
        print(f"  consumer: rip=0x{record.get('rip', 0):016X} seq={seq}")
        print(f"  access: {record.get('access', 'UNKNOWN')}")
        print(f"  ea: 0x{record['ea']:016X} value=0x{record['value']:016X}")
        if writer:
            print("  last_prior_writer: "
                  f"seq={writer['seq']} rip=0x{writer['rip']:016X} "
                  f"ea=0x{writer['ea']:016X} width={writer['width']} "
                  f"old=0x{writer['old']:016X} new=0x{writer['new']:016X}")
        else:
            print("  last_prior_writer: NONE")
        if same_writer:
            print("  same_instruction_write: "
                  f"seq={same_writer['seq']} kind={same_writer['kind']} "
                  f"old=0x{same_writer['old']:016X} "
                  f"new=0x{same_writer['new']:016X}")
        else:
            print("  same_instruction_write: NONE")
        print(f"  origin: {origin}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""System-identify the round's stack-resident state table from concrete stores."""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

MASKS = {8: (1 << 8) - 1, 16: (1 << 16) - 1, 32: (1 << 32) - 1, 64: (1 << 64) - 1}


def hx(value):
    return "" if value is None else f"{value & ((1 << 64) - 1):016X}"


def parse(value):
    if value in (None, "", "UNKNOWN"):
        return None
    return int(str(value), 16)


def relation(values, rounds, width):
    mask = MASKS[width]
    v = [x & mask for x in values]
    if len(set(v)) == 1:
        return "CONST", 1.0, f"{hx(v[0])}"
    deltas = [((v[i + 1] - v[i]) & mask) for i in range(len(v) - 1)]
    if deltas and len(set(deltas)) == 1:
        return "A+round*K", 1.0, f"A={hx(v[0])},K={hx(deltas[0])}"
    xors = [(v[i + 1] ^ v[i]) & mask for i in range(len(v) - 1)]
    if xors and len(set(xors)) == 1:
        return "XOR_DELTA", 1.0, f"K={hx(xors[0])}"
    return "UNCLASSIFIED", 0.0, ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("events_jsonl")
    ap.add_argument("loop_csv")
    ap.add_argument("words_csv")
    ap.add_argument("--out-prefix", default="out/selector_v29/state")
    args = ap.parse_args()

    rounds = list(csv.DictReader(Path(args.loop_csv).open()))
    words = {int(r["round"]): int(r["word"], 16) for r in csv.DictReader(Path(args.words_csv).open())}
    stores = []
    round_index = 0
    base_rsp = {}
    for line in Path(args.events_jsonl).open(encoding="utf-8"):
        event = json.loads(line)
        idx = int(event["idx"])
        while round_index < len(rounds) and idx > int(rounds[round_index]["end_idx"]):
            round_index += 1
        if round_index >= len(rounds) or idx < int(rounds[round_index]["start_idx"]):
            continue
        round_no = int(rounds[round_index]["round"])
        rsp = parse((event.get("pre_regs") or {}).get("rsp"))
        if rsp is None:
            continue
        base_rsp.setdefault(round_no, rsp)
        for store in event.get("stores") or []:
            ea, width, value = parse(store.get("ea")), int(store.get("size", 0) or 0) * 8, parse(store.get("new"))
            if ea is None or value is None or width not in MASKS:
                continue
            # The round-entry RSP is one 0xC00 frame below the stable slot
            # namespace used by LOOP_STATE_TRANSITIONS/WORD_SEMANTICS.
            rel = ea - (base_rsp[round_no] - 0xC00)
            # Keep stack-resident writes; absolute/non-stack writes are still available in raw inventory.
            if -0x1000 <= rel <= 0x2000:
                stores.append({"round": round_no, "idx": idx, "rip": event["rip"], "ins": event.get("ins", ""), "target_offset": f"{rel:+#x}", "width": width, "old": store.get("old", ""), "new": hx(value), "word": f"{words[round_no]:04X}"})

    prefix = Path(args.out_prefix); prefix.parent.mkdir(parents=True, exist_ok=True)
    fields = ["round", "idx", "rip", "ins", "target_offset", "width", "old", "new", "word"]
    with prefix.with_suffix(".stores.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(stores)

    # Last write to each slot in each round is the concrete round output.
    final = {}
    for row in stores:
        final[(row["round"], row["target_offset"], int(row["width"]))] = row
    sequences = defaultdict(list)
    for (round_no, slot, width), row in sorted(final.items()):
        sequences[(slot, width)].append((round_no, int(row["new"], 16)))

    classifications = []
    for (slot, width), seq in sequences.items():
        if len(seq) < 3:
            continue
        seq.sort(); values = [x[1] for x in seq]; rnos = [x[0] for x in seq]
        kind, confidence, params = relation(values, rnos, width)
        classifications.append({"slot": slot, "width": width, "rounds": len(seq), "classification": kind, "confidence": confidence, "parameters": params, "first": hx(values[0]), "last": hx(values[-1])})
    classifications.sort(key=lambda x: (-x["confidence"], x["slot"], x["width"]))
    cfields = ["slot", "width", "rounds", "classification", "confidence", "parameters", "first", "last"]
    with prefix.with_suffix(".classifications.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cfields); w.writeheader(); w.writerows(classifications)

    # Search pairwise same-round relations over final slot values.
    by_slot = {key: dict(seq) for key, seq in sequences.items()}
    slot_kind = {(row["slot"], int(row["width"])): row["classification"] for row in classifications}
    relations = []
    keys = sorted(by_slot)
    for i, left in enumerate(keys):
        if left[1] != 64 or len(by_slot[left]) < 50:
            continue
        if slot_kind.get(left) == "CONST":
            continue
        for right in keys[i + 1:]:
            if right[1] != left[1] or len(by_slot[right]) < 50:
                continue
            if slot_kind.get(right) == "CONST":
                continue
            common = sorted(set(by_slot[left]) & set(by_slot[right]))
            if len(common) < 50:
                continue
            mask = MASKS[64]
            diffs = {((by_slot[left][r] - by_slot[right][r]) & mask) for r in common}
            xors = {(by_slot[left][r] ^ by_slot[right][r]) & mask for r in common}
            if len(diffs) == 1:
                relations.append({"left": left[0], "right": right[0], "relation": "left=right+K", "confidence": len(common) / 62, "parameter": hx(next(iter(diffs))), "rounds": len(common)})
            elif len(xors) == 1:
                relations.append({"left": left[0], "right": right[0], "relation": "left=right^K", "confidence": len(common) / 62, "parameter": hx(next(iter(xors))), "rounds": len(common)})
    rfields = ["left", "right", "relation", "confidence", "parameter", "rounds"]
    with prefix.with_suffix(".relations.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rfields); w.writeheader(); w.writerows(sorted(relations, key=lambda x: (-x["confidence"], x["left"], x["right"])))

    prefix.with_suffix(".summary.txt").write_text(f"stores={len(stores)}\nslots={len(sequences)}\nclassified={sum(x['classification'] != 'UNCLASSIFIED' for x in classifications)}\nrelations={len(relations)}\n", encoding="utf-8")


if __name__ == "__main__":
    main()

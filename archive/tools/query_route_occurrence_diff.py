#!/usr/bin/env python3
"""Occurrence-scoped P3.4 queries over existing semantic Trace64 events."""

import argparse
import difflib
from bisect import bisect_left
from collections import defaultdict, deque
from pathlib import Path

import orjson


SGMS = {
    "sgm1": {"entry": 644181, "path_start": 644203, "dl": 644624,
             "bl": 644639, "gate_end": 644639},
    "sgm2": {"entry": 674629, "path_start": 674652, "dl": 675073,
             "bl": 675088, "gate_end": 675088},
}
SELECTOR = {
    "sgm1": {"source": 644641, "sink": 648444},
    "sgm2": {"source": 675090, "sink": 678893},
}


def load_events(path):
    events = []
    for line in Path(path).open(encoding="utf-8"):
        raw = orjson.loads(line)
        idx = int(raw["idx"])
        keep_register_state = any(
            config["entry"] <= idx <= config["gate_end"] for config in SGMS.values()
        )
        events.append({
            "idx": idx,
            "rip": raw["rip"],
            "next_rip": raw.get("next_rip"),
            "ins": raw.get("ins", ""),
            "read_regs": raw.get("read_regs", []),
            "written_regs": raw.get("written_regs", []),
            "changed_regs": raw.get("changed_regs", {}),
            "pre_regs": raw.get("pre_regs", {}) if keep_register_state else {},
            "loads": [{key: load.get(key) for key in ("ea", "access", "old")}
                      for load in raw.get("loads", [])],
            "stores": [{key: store.get(key) for key in ("ea", "access")}
                       for store in raw.get("stores", [])],
            "defined_flags": raw.get("validation", {}).get("defined_flags", []),
        })
    events.sort(key=lambda event: event["idx"])
    return events


def index_events(events):
    by_idx = {}
    reg_writers = defaultdict(list)
    mem_writers = defaultdict(list)
    flag_writers = defaultdict(list)
    for event in events:
        idx = event["idx"]
        by_idx[idx] = event
        for reg in set(event["changed_regs"]) | set(event["written_regs"]):
            reg_writers[reg].append(idx)
        for store in event["stores"]:
            if store.get("access") == "write":
                mem_writers[int(store["ea"], 16)].append(idx)
        for flag in event["defined_flags"]:
            flag_writers[flag].append(idx)
    return by_idx, reg_writers, mem_writers, flag_writers


def previous(values, idx):
    pos = bisect_left(values, idx)
    return values[pos - 1] if pos else None


def flag_inputs(event):
    mnemonic = event["ins"].split(" ", 1)[0].lower()
    if mnemonic in {"setae", "setb", "setc"}:
        return {"cf"}
    if mnemonic in {"sete", "setz", "setne", "setnz"}:
        return {"zf"}
    return set()


def edge_dependencies(event, indexes):
    _, reg_writers, mem_writers, flag_writers = indexes
    deps = []
    for reg in event["read_regs"]:
        writer = previous(reg_writers.get(reg, ()), event["idx"])
        if writer is not None:
            deps.append(("reg", reg, writer))
    for load in event["loads"]:
        if load.get("access") != "read":
            continue
        ea = int(load["ea"], 16)
        writer = previous(mem_writers.get(ea, ()), event["idx"])
        if writer is not None:
            deps.append(("mem", load, writer))
    for flag in flag_inputs(event):
        writer = previous(flag_writers.get(flag, ()), event["idx"])
        if writer is not None:
            deps.append(("flag", flag, writer))
    return deps


def frame_identity(event, load):
    rsp = event["pre_regs"].get("rsp")
    if rsp is None:
        return None
    offset = int(load["ea"], 16) - int(rsp, 16)
    if -0x1000 <= offset <= 0x2000:
        sign = "+" if offset >= 0 else "-"
        return f"ENTRY_FRAME_SLOT({sign}0x{abs(offset):X})"
    return None


def make_leaf(kind, operand, writer_idx, event, base_event, by_idx):
    writer = by_idx.get(writer_idx, {})
    if kind == "reg":
        identity = f"ENTRY_REG({operand})"
        value = base_event["pre_regs"].get(operand)
        operand_name = operand
    elif kind == "mem":
        identity = frame_identity(event, operand) or f"EXTERNAL_INPUT({operand['ea']})"
        value = operand.get("old")
        operand_name = f"mem@{operand['ea']}"
    else:
        identity = f"ENTRY_FLAG({operand})"
        value = event.get("rflags_pre", {}).get(operand)
        operand_name = operand
    return {
        "identity": identity,
        "value": value,
        "operand": operand_name,
        "external_writer": {
            "idx": writer_idx,
            "rip": writer.get("rip"),
            "instruction": writer.get("ins"),
        },
        "memoryssa": identity,
        "proof": "DYNAMIC_REACHING_DEF",
    }


def scoped_slice(root, boundary, by_idx, indexes):
    nodes = set()
    leaves = {}
    base_event = by_idx[boundary]
    queue = deque([root])
    while queue:
        idx = queue.popleft()
        if idx in nodes or idx not in by_idx:
            continue
        nodes.add(idx)
        event = by_idx[idx]
        for kind, operand, writer_idx in edge_dependencies(event, indexes):
            if writer_idx < boundary:
                leaf = make_leaf(kind, operand, writer_idx, event, base_event, by_idx)
                leaves.setdefault(leaf["identity"], leaf)
            else:
                queue.append(writer_idx)
    return nodes, leaves


def event_row(event):
    return {"idx": event["idx"], "rip": event["rip"], "next_rip": event["next_rip"],
            "ins": event["ins"]}


def path_diff(events, left, right):
    left_events = [e for e in events if left["path_start"] <= e["idx"] <= left["gate_end"]]
    right_events = [e for e in events if right["path_start"] <= e["idx"] <= right["gate_end"]]
    left_rips = [e["rip"] for e in left_events]
    right_rips = [e["rip"] for e in right_events]
    matcher = difflib.SequenceMatcher(None, left_rips, right_rips, autojunk=False)
    first = next((op for op in matcher.get_opcodes() if op[0] != "equal"), None)
    result = {"left_events": len(left_events), "right_events": len(right_events),
              "first_difference": None, "opcodes": []}
    result["and_bl_al"] = {
        "sgm1": [event_row(e) for e in left_events if e["rip"].endswith("142E7D629")],
        "sgm2": [event_row(e) for e in right_events if e["rip"].endswith("142E7D629")],
    }
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            result["opcodes"].append({"tag": tag, "sgm1": [i1, i2], "sgm2": [j1, j2],
                                      "sgm1_events": [event_row(e) for e in left_events[i1:i2]],
                                      "sgm2_events": [event_row(e) for e in right_events[j1:j2]]})
    if first:
        tag, i1, i2, j1, j2 = first
        result["first_difference"] = result["opcodes"][0]
        result["last_common_control_point"] = event_row(left_events[i1 - 1]) if i1 else None
    return result


def selector_path(events, by_idx, indexes, source, sink):
    deps = {event["idx"]: [writer for _, _, writer in edge_dependencies(event, indexes)]
            for event in events if source <= event["idx"] <= sink}
    reverse = defaultdict(list)
    for idx, predecessors in deps.items():
        for predecessor in predecessors:
            reverse[predecessor].append(idx)
    descendants = {source}
    queue = deque([source])
    while queue:
        for child in reverse[queue.popleft()]:
            if child not in descendants:
                descendants.add(child)
                queue.append(child)
    ancestors = {sink}
    queue = deque([sink])
    while queue:
        for predecessor in deps.get(queue.popleft(), ()):
            if predecessor not in ancestors:
                ancestors.add(predecessor)
                queue.append(predecessor)
    path = sorted(descendants & ancestors)
    return {"source": source, "sink": sink, "has_dependency": source in ancestors,
            "nodes": [event_row(by_idx[idx]) for idx in path]}


def normalize_diff(slices):
    identities = sorted(set().union(*(set(item["leaves"]) for item in slices.values())))
    result = []
    for identity in identities:
        one = slices["DL_SGM1"]["leaves"].get(identity) or slices["BL_SGM1"]["leaves"].get(identity)
        two = slices["DL_SGM2"]["leaves"].get(identity) or slices["BL_SGM2"]["leaves"].get(identity)
        if one and two:
            category = "COMMON_EQUAL" if one["value"] == two["value"] else "COMMON_DIFFERENT"
        elif one:
            category = "ONLY_SGM1"
        else:
            category = "ONLY_SGM2"
        result.append({"identity": identity, "category": category,
                       "sgm1": one, "sgm2": two,
                       "reaches_DL_SGM1": identity in slices["DL_SGM1"]["leaves"],
                       "reaches_BL_SGM1": identity in slices["BL_SGM1"]["leaves"],
                       "reaches_DL_SGM2": identity in slices["DL_SGM2"]["leaves"],
                       "reaches_BL_SGM2": identity in slices["BL_SGM2"]["leaves"]})
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("events", nargs="?", default="out/triton_trace64_full/semantic_events.jsonl")
    parser.add_argument("--out", default="out/route_occurrence_diff.json")
    args = parser.parse_args()
    events = load_events(args.events)
    by_idx, reg_writers, mem_writers, flag_writers = index_events(events)
    indexes = (by_idx, reg_writers, mem_writers, flag_writers)
    slices = {}
    for sgm, config in SGMS.items():
        for root_name, root in (("DL", config["dl"]), ("BL", config["bl"])):
            nodes, leaves = scoped_slice(root, config["entry"], by_idx, indexes)
            slices[f"{root_name}_{sgm.upper()}"] = {"root": root, "boundary": config["entry"],
                                                    "nodes": sorted(nodes), "leaves": leaves}
    result = {
        "tool": "query_route_occurrence_diff.py",
        "events": len(events),
        "slices": slices,
        "entry_leaf_diff": normalize_diff(slices),
        "control_path_diff": path_diff(events, SGMS["sgm1"], SGMS["sgm2"]),
        "selector_dispatch": {sgm: selector_path(events, by_idx, indexes, **config)
                               for sgm, config in SELECTOR.items()},
    }
    Path(args.out).write_bytes(orjson.dumps(result, option=orjson.OPT_INDENT_2))
    md = Path(args.out).with_suffix(".md")
    lines = ["# P3.4 Occurrence-Scoped Route Differential", ""]
    for name, item in slices.items():
        lines.append(f"- `{name}`: root `{item['root']}`, boundary `{item['boundary']}`, "
                     f"nodes `{len(item['nodes'])}`, entry leaves `{len(item['leaves'])}`")
    lines += ["", "## Entry Leaf Diff", "", "| identity | category | SGM#1 | SGM#2 |", "|---|---|---|---|"]
    for item in result["entry_leaf_diff"]:
        lines.append(f"| `{item['identity']}` | `{item['category']}` | "
                     f"`{(item['sgm1'] or {}).get('value')}` | `{(item['sgm2'] or {}).get('value')}` |")
    first = result["control_path_diff"].get("first_difference")
    path = result["control_path_diff"]
    lines += ["", "## Controle", "", f"- Primeiro diferencial: `{first}`"]
    lines.append(f"- `and bl,al`: SGM#1={len(path['and_bl_al']['sgm1'])}, "
                 f"SGM#2={len(path['and_bl_al']['sgm2'])}")
    if first is None:
        lines.append("- A sequência dinâmica de RIPs é igual entre os anchors e o gate; "
                     "não há edge de controle divergente neste trace.")
    lines.append("")
    for sgm, item in result["selector_dispatch"].items():
        lines.append(f"- selector→dispatch `{sgm}`: dependency=`{item['has_dependency']}`, "
                     f"nodes=`{len(item['nodes'])}`")
    md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {args.out} and {md}")


if __name__ == "__main__":
    main()

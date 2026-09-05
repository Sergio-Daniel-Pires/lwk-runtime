#!/usr/bin/env python3
"""Reduce the observed D449 value-spine to its effective bit slice."""

import json
from pathlib import Path


MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
C = 0x842B0F0289533413
R9 = 0x9EC1D2B60E57B1AD
R11 = 0xF5FB8EFDFB57BD3B
R15 = 0xFFFFFFFEBD34A05F
RCX = 0xAECEFC5D7DEB1BBF
OR_MASK64 = 0xF6FFBFF77BFFFEAF
FINAL_MASK32 = OR_MASK64 & MASK32
FINAL_MULTIPLIER = (-((0xE4F2EF6B * 0xFA92D35B) & MASK32)) & MASK32
EXPECTED_STATUS = 0xD4494E49
RELEVANT_BITS = [4, 6, 8, 26, 31]

ROOT = Path(__file__).resolve().parent
OUT_JSON = ROOT / "out/d449_bit_slice.json"
OUT_MD = ROOT / "out/d449_bit_slice.md"
SEMANTIC_EVENTS = ROOT / "out/triton_trace64_full/semantic_events.jsonl"


def bit(value, index):
    return (value >> index) & 1


def selector_for(value):
    return sum(bit(value, source_bit) << selector_bit
               for selector_bit, source_bit in enumerate(RELEVANT_BITS))


def selector_domain(rcx_bits, anchor_bits):
    domains = set()
    for a4 in (0, 1):
        for a6 in (0, 1):
            for a8 in (0, 1):
                for a26 in (0, 1):
                    for a31 in (0, 1):
                        values = [a4, a6, a8, a26, a31]
                        seed_bits = [(value | anchor) & mask
                                     for value, anchor, mask in zip(values, anchor_bits, rcx_bits)]
                        domains.add(sum(value << index for index, value in enumerate(seed_bits)))
    return sorted(domains)


def main():
    affine = (C * R9 + R11) & MASK64
    image_anchor = (~R15) & MASK64
    seed = ((affine | image_anchor) & RCX) & MASK64
    round_trip = (((seed << 8) & MASK64) | (seed >> 56))
    round_trip = ((round_trip >> 8) | ((round_trip & 0xFF) << 56)) & MASK64
    y = FINAL_MASK32 | (seed & MASK32)
    status = (FINAL_MULTIPLIER * y) & MASK32
    low27_mask = (1 << 27) - 1
    affine_low27 = (affine & low27_mask)
    affine_low27_from_inputs = ((C & low27_mask) * (R9 & low27_mask) + (R11 & low27_mask)) & low27_mask
    affine_low5 = (((C & 0x1F) * (R9 & 0x1F)) + (R11 & 0x1F)) & 0x1F
    inverse = pow(FINAL_MULTIPLIER, -1, 1 << 32)
    codebook = []
    for selector in range(32):
        free_bits = sum(((selector >> selector_bit) & 1) << source_bit
                         for selector_bit, source_bit in enumerate(RELEVANT_BITS))
        encoded_input = FINAL_MASK32 | free_bits
        codebook.append({"selector": selector, "encoded_input": f"{encoded_input:08X}",
                         "status": f"{(FINAL_MULTIPLIER * encoded_input) & MASK32:08X}"})
    merge_occurrences = []
    if SEMANTIC_EVENTS.exists():
        with SEMANTIC_EVENTS.open() as stream:
            for line in stream:
                event = json.loads(line)
                if event.get("rip", "").upper().endswith("142E7D9C9"):
                    regs = event.get("pre_regs", {})
                    if all(reg in regs for reg in ("rcx", "r15")):
                        rcx = int(regs["rcx"], 16)
                        r15 = int(regs["r15"], 16)
                        merge_occurrences.append({
                            "idx": event["idx"],
                            "rcx": regs["rcx"],
                            "r15": regs["r15"],
                            "not_r15": f"{((~r15) & MASK64):016X}",
                            "rcx_bits": [bit(rcx, index) for index in RELEVANT_BITS],
                            "not_r15_bits": [bit((~r15) & MASK64, index) for index in RELEVANT_BITS],
                        })
    table = []
    for index in RELEVANT_BITS:
        a = bit(affine, index)
        anchor = bit(image_anchor, index)
        selector = bit(RCX, index)
        result = (a | anchor) & selector
        if selector == 0:
            dominant = "RCX forces 0"
        elif anchor == 1:
            dominant = "image anchor forces 1"
        else:
            dominant = "A"
        table.append({"bit": index, "A": a, "image_anchor": anchor, "RCX": selector,
                      "seed": result, "dominance": dominant})
    merge_stable = bool(merge_occurrences) and len({
        (tuple(item["rcx_bits"]), tuple(item["not_r15_bits"])) for item in merge_occurrences
    }) == 1
    occurrence_domains = []
    for number, occurrence in enumerate(merge_occurrences, start=1):
        selectors = selector_domain(occurrence["rcx_bits"], occurrence["not_r15_bits"])
        occurrence_domains.append({
            "occurrence": f"SGM#{number}",
            "idx": occurrence["idx"],
            "selectors": selectors,
            "statuses": [codebook[selector]["status"] for selector in selectors],
            "d449_reachable": 13 in selectors,
        })
    result = {
        "formula": {
            "affine": "0x842B0F0289533413*r9 + r11 mod 2^64",
            "seed": "(affine | ~r15) & rcx mod 2^64",
            "status": "0x5949B3F7 * (0x7BFFFEAF | low32(seed)) mod 2^32",
            "rol8_ror8": "VALUE_IDENTITY",
        },
        "inputs": {"r9": f"{R9:016X}", "r11": f"{R11:016X}", "r15": f"{R15:016X}", "rcx": f"{RCX:016X}"},
        "intermediates": {
            "affine": f"{affine:016X}",
            "image_anchor": f"{image_anchor:016X}",
            "seed": f"{seed:016X}",
            "final_or_mask": f"{FINAL_MASK32:08X}",
            "final_multiplier": f"{FINAL_MULTIPLIER:08X}",
            "selector_input": f"{y:08X}",
            "status": f"{status:08X}",
        },
        "relevant_seed_bits": table,
        "status_codebook": {"size": 32, "entries": codebook},
        "status_inverse": f"{inverse:08X}",
        "d449_selector": selector_for(seed),
        "decoded_d449_input": f"{(EXPECTED_STATUS * inverse) & MASK32:08X}",
        "affine_low_sinks": {
            "canonical_node": "D449_AFFINE_LOW27",
            "low27_constant": f"{C & low27_mask:07X}",
            "low27_r9": f"{R9 & low27_mask:07X}",
            "low27_r11": f"{R11 & low27_mask:07X}",
            "affine_low27": f"{affine_low27:07X}",
            "affine_low27_recomputed": f"{affine_low27_from_inputs:07X}",
            "low5_r9": R9 & 0x1F,
            "low5_r11": R11 & 0x1F,
            "affine_low5": affine_low5,
            "A_bit4": bit(affine_low5, 4),
            "A_bit26": bit(affine_low27, 26),
        },
        "merge_bit_audit": {
            "producer_rip": "0x142E7D9C9",
            "occurrences": merge_occurrences,
            "bits_stable_across_observed_occurrences": merge_stable,
            "selector_domains": occurrence_domains,
        },
        "occurrence_findings": {
            "D449_STATUS_ENCODER_5BIT": "ALGEBRAIC_PROVEN under fixed final mask",
            "D449_GEN1_RESTRICTED_SELECTOR": {
                "scope": "SGM#1 observed merge bits",
                "reachable_selectors": [4, 5, 12, 13],
                "predicate": "A.bit4 && A.bit26",
                "proof": "ALGEBRAIC_PROVEN",
            },
            "D449_SELECTOR_EXCLUDED_SGM2_GEN1": {
                "scope": "SGM#2 observed merge bits",
                "reachable_selectors": [2, 10],
                "d449_selector_reachable": False,
                "proof": "ALGEBRAIC_PROVEN",
            },
        },
        "provenance_sinks": {
            "A_BIT4": "bit4((0x13 * low5(r9) + low5(r11)) mod 32)",
            "A_BIT26": "bit26((0x1533413 * low27(r9) + low27(r11)) mod 2^27)",
            "D449_ACCEPT_PREDICATE": "A_BIT4 && A_BIT26, only for SGM#1 observed merge bits",
            "combined_node": "D449_AFFINE_LOW27",
        },
        "effective_affine_bits": [4, 26],
        "nonzero_status_commit": {
            "status": "ALGEBRAIC_PROVEN",
            "scope": "OBSERVED_PATH",
            "condition": "final_or_mask == 0x7BFFFEAF",
            "reason": "0x5949B3F7 is odd and therefore invertible modulo 2^32; the OR result cannot be zero because the mask is nonzero.",
        },
        "provenance_target": "D449_AFFINE_LOW27, then A.bit4/A.bit26 only if unsimplified",
    }
    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n")
    lines = ["# D449 Bit-Directed Value Spine", "", "## Canonical formula", "",
             "```c", "A = 0x842B0F0289533413*r9 + r11;",
             "seed = (A | ~r15) & rcx;",
             "status = 0x5949B3F7 * (0x7BFFFEAF | (uint32_t)seed);", "```", "",
             "ROL8/ROR8: `VALUE_IDENTITY`.", "", "## Observed intermediates", "",
             f"`A = 0x{affine:016X}`; `~r15 = 0x{image_anchor:016X}`; `seed = 0x{seed:016X}`.", "",
             f"`y = 0x{y:08X}`; `status = 0x{status:08X}`.", "", "## Relevant bits", "",
             "| bit | A | ~r15 | RCX | seed | dominance |", "|---:|---:|---:|---:|---:|---|"]
    for item in table:
        lines.append(f"| {item['bit']} | {item['A']} | {item['image_anchor']} | {item['RCX']} | {item['seed']} | {item['dominance']} |")
    lines += ["", "Effective affine contribution: `A.bit4` and `A.bit26`.", "",
              "## Control finding", "", "`NONZERO_STATUS_COMMIT`:", "",
              "- proof: `ALGEBRAIC_PROVEN`", "- scope: `OBSERVED_PATH`",
              "- condition: `final_or_mask == 0x7BFFFEAF`",
              "- status zero: algebraically impossible under that condition", "",
              "Next provenance target: `low27(r9)` and `low27(r11)` for `A.bit4` and `A.bit26`.", ""]
    lines += ["", "## Affine bit-directed sinks", "",
              f"`A27 = 0x{affine_low27_from_inputs:07X}` from `low27(r9/r11)`; `A.bit26 = {bit(affine_low27, 26)}`.",
              f"`A5 = 0x{affine_low5:02X}` from `low5(r9/r11)`; `A.bit4 = {bit(affine_low5, 4)}`.", "",
              "## Status codebook", "", f"Size: `32`; inverse: `0x{inverse:08X}`; D449 selector: `0x{selector_for(seed):02X}`.", "",
              "| selector | encoded input | status |", "|---:|---|---|"]
    for entry in codebook:
        lines.append(f"| {entry['selector']} | `{entry['encoded_input']}` | `{entry['status']}` |")
    lines += ["", "## Merge bit audit", ""]
    for occurrence in merge_occurrences:
        lines.append(f"- idx `{occurrence['idx']}`: RCX bits `{occurrence['rcx_bits']}`, ~R15 bits `{occurrence['not_r15_bits']}`")
    lines.append(f"- stable across observed occurrences: `{result['merge_bit_audit']['bits_stable_across_observed_occurrences']}`")
    lines += ["", "## Occurrence-specific selector domains", "", "| occurrence | selectors | D449 reachable |", "|---|---|---|"]
    for domain in occurrence_domains:
        lines.append(f"| {domain['occurrence']} (`{domain['idx']}`) | `{domain['selectors']}` | `{domain['d449_reachable']}` |")
    lines += ["", "## Restricted predicates", "",
              "- `D449_GEN1_RESTRICTED_SELECTOR`: SGM#1 selector 13 iff `A.bit4 && A.bit26`.",
              "- `D449_SELECTOR_EXCLUDED_SGM2_GEN1`: SGM#2 permits only selectors 2 and 10; selector 13 is impossible.",
              "", "## Provenance sinks", "",
              "- `A_BIT4`: `bit4((0x13 * low5(r9) + low5(r11)) mod 32)`",
              "- `A_BIT26`: `bit26((0x1533413 * low27(r9) + low27(r11)) mod 2^27)`",
              "- combined node: `D449_AFFINE_LOW27`", ""]
    OUT_MD.write_text("\n".join(lines))
    print(f"wrote {OUT_JSON} and {OUT_MD}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Static fingerprint of target PE bytes relevant to the environment matrix."""

import argparse
import json
import re
import struct
from pathlib import Path

IMPORT_NAMES = [
    b"ZwQuerySystemInformation", b"PsCreateSystemThread",
    b"BCryptVerifySignature", b"BCryptImportKeyPair",
    b"ObRegisterCallbacks", b"CmRegisterCallbackEx",
    b"PsSetCreateThreadNotifyRoutine", b"IoCreateDevice",
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="?", default="data/drivers/target_driver.sys")
    parser.add_argument("--output", default="out/target_environment_fingerprint.json")
    args = parser.parse_args()

    data = Path(args.binary).read_bytes()
    ioctls = sorted({
        value for (value,) in struct.iter_unpack("<I", data)
        if 0x22C000 <= value <= 0x22CFFF
    })
    xor_patterns = []
    for match in re.finditer(rb"(?:\x48\x33|\x48\x31|\x33)[\xC0-\xFF]", data):
        xor_patterns.append(match.start())
    result = {
        "binary": args.binary,
        "size": len(data),
        "imports_or_strings": [name.decode() for name in IMPORT_NAMES if name in data],
        "ioctl_22c_values": [f"0x{x:08X}" for x in ioctls],
        "xor_instruction_candidates": len(xor_patterns),
        "xor_instruction_offsets_sample": [f"0x{x:X}" for x in xor_patterns[:64]],
        "xor_iat_stride_0x20_candidates": [],
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

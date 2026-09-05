#!/usr/bin/env python3
"""Common step records and readers for execution trace formats."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
from typing import Iterator


GPRS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


@dataclass(slots=True)
class StepRecord:
    seq: int
    tid: int
    rip: int
    opcode: bytes
    regs: dict[str, int]
    logical_rflags: int
    raw_rflags: int | None = None
    source: str = ""
    successor_rip: int | None = None
    step_kind: str = ""
    opcode_len: int | None = None
    cpu: int = 0
    metadata: int = 0

    @property
    def length(self) -> int:
        return self.opcode_len if self.opcode_len is not None else len(self.opcode)


def _step_from_htrace(item: dict, source: str) -> StepRecord:
    regs = {name: value for name, value in zip(GPRS, item["regs"])}
    return StepRecord(
        seq=item["sequence"], tid=item["tid"], rip=item["rip"],
        opcode=item["opcode"], regs=regs,
        logical_rflags=item["logical_rflags"],
        raw_rflags=item["raw_rflags"], source=source,
        opcode_len=item["length"],
    )


class HTraceReader:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.header: dict = {}

    def __iter__(self) -> Iterator[StepRecord]:
        try:
            from .validate_htrace_v1 import iter_records
        except ImportError:
            from validate_htrace_v1 import iter_records
        for item in iter_records(self.path):
            self.header.setdefault("target_base", item.get("target_base"))
            yield _step_from_htrace(item, "htrace")


class Trace64Reader:
    """Read x64dbg trace64 records using PRE-state semantics."""

    INDEX = {name: index for index, name in enumerate((*GPRS, "rip", "rflags"))}

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.header: dict = {}

    def __iter__(self) -> Iterator[StepRecord]:
        with self.path.open("rb") as stream:
            if stream.read(4) != b"TRAC":
                raise ValueError("not a trace64 file")
            raw_size = stream.read(4)
            if len(raw_size) != 4:
                raise ValueError("truncated trace64 header")
            size = struct.unpack("<I", raw_size)[0]
            self.header = json.loads(stream.read(size).decode("utf-8", "replace"))
            if str(self.header.get("arch", "")).lower() != "x64":
                raise ValueError("trace64 architecture is not x64")
            state: list[int] = []
            tid = 0
            seq = 0
            while True:
                block = stream.read(1)
                if not block:
                    return
                block_type = block[0]
                if block_type >= 0x80:
                    size = struct.unpack("<I", stream.read(4))[0]
                    stream.seek(size, 1)
                    continue
                if block_type != 0:
                    raise ValueError(f"unsupported trace64 block {block_type:#x}")
                count, memory_count, packed = struct.unpack("BBB", stream.read(3))
                if packed & 0x80:
                    tid = struct.unpack("<I", stream.read(4))[0]
                length = packed & 0x0F
                opcode = stream.read(length)
                positions = list(stream.read(count))
                last = -1
                for index, value in enumerate(positions):
                    last = value if index == 0 else last + 1 + value
                    positions[index] = last
                values = [struct.unpack("<Q", stream.read(8))[0]
                          for _ in range(count)]
                if positions:
                    if len(state) <= max(positions):
                        state.extend([0] * (max(positions) + 1 - len(state)))
                    for position, value in zip(positions, values):
                        state[position] = value
                flags = stream.read(memory_count)
                stream.seek(8 * memory_count * 2, 1)
                stream.seek(8 * sum(not flag & 1 for flag in flags), 1)
                regs = {name: state[index] for name, index in self.INDEX.items()}
                yield StepRecord(seq, tid, regs["rip"], opcode,
                                 {name: regs[name] for name in GPRS},
                                 regs["rflags"], regs["rflags"], "trace64",
                                 opcode_len=length)
                seq += 1


RK_HEADER = struct.Struct("<4sHHIQQQ32sII")
RK_RECORD = struct.Struct("<QIIQ16QQQ B15s B3x")
RK_MAGIC = b"RKTR"
RK_PRE_STATE = 1


class RKTraceReader:
    """Read Runtime Kernel Trace V1 records."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.header: dict = {}

    def __iter__(self) -> Iterator[StepRecord]:
        with self.path.open("rb") as stream:
            probe = stream.read(6)
            if len(probe) != 6:
                raise ValueError("truncated RKTR header")
            if struct.unpack_from("<H", probe, 4)[0] == 2:
                try:
                    from .rktrace_v2 import RKTraceV2Reader
                except ImportError:
                    from rktrace_v2 import RKTraceV2Reader
                reader = RKTraceV2Reader(self.path)
                for record in reader:
                    self.header = reader.header
                    yield record
                return
            stream.seek(0)
            raw = stream.read(RK_HEADER.size)
            if len(raw) != RK_HEADER.size:
                raise ValueError("truncated RKTR header")
            magic, version, arch, header_size, preferred, runtime, image_size, digest, semantics, flags = RK_HEADER.unpack(raw)
            if magic != RK_MAGIC or version != 1 or arch != 0x8664:
                raise ValueError("unsupported RKTR header")
            if header_size != RK_HEADER.size or semantics != RK_PRE_STATE:
                raise ValueError("unsupported RKTR semantics")
            self.header = {
                "version": version, "arch": "x64", "preferred_image_base": preferred,
                "runtime_image_base": runtime, "image_size": image_size,
                "image_sha256": digest.hex(), "record_semantics": "PRE_STATE",
                "flags": flags,
            }
            while True:
                raw = stream.read(RK_RECORD.size)
                if not raw:
                    return
                if len(raw) != RK_RECORD.size:
                    raise ValueError("truncated RKTR record")
                fields = RK_RECORD.unpack(raw)
                seq, tid, record_flags, rip = fields[:4]
                values = fields[4:20]
                logical, raw_flags = fields[20:22]
                length, opcode, kind = fields[22:]
                yield StepRecord(seq, tid, rip, opcode[:length],
                                 dict(zip(GPRS, values)), logical, raw_flags,
                                 "rktrace", step_kind=str(kind), opcode_len=length)


def image_sha256(path: str | Path) -> bytes:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.digest()


def reader_for(path: str | Path):
    suffix = Path(path).suffix.lower()
    if suffix == ".htrace":
        return HTraceReader
    if suffix == ".rktrace":
        return RKTraceReader
    if suffix == ".trace64":
        return Trace64Reader
    raise ValueError(f"unsupported trace suffix: {suffix}")

#!/usr/bin/env python3
"""Lossless RKTRACE V2 codec.

The codec deliberately uses absolute RIP/opcodes and explicit little-endian
serialization.  Blocks always begin with a FULL record, so a damaged block
cannot silently poison the following records.
"""
from __future__ import annotations

from pathlib import Path
import struct
from typing import BinaryIO, Iterable, Iterator

try:
    from .trace_common import GPRS, StepRecord
except ImportError:
    from trace_common import GPRS, StepRecord

MAGIC = b"RKTR"
VERSION = 2
ARCH_X64 = 0x8664
PRE_STATE = 1
FULL_INTERVAL = 1024
FULL = 1
DELTA = 2
HAS_LOGICAL = 1 << 0
HAS_RAW = 1 << 1
HAS_TID = 1 << 2
HAS_CPU = 1 << 3
HAS_KIND = 1 << 4
HAS_METADATA = 1 << 5
FILE_HEADER = struct.Struct("<4sHHIQQQ32sIIII")
BLOCK_HEADER = struct.Struct("<IIQ")
RECORD_HEADER = struct.Struct("<BBH")


def _u8(value: int) -> bytes:
    if not 0 <= value <= 255:
        raise ValueError("value does not fit u8")
    return bytes((value,))


def _common(step: StepRecord, previous: StepRecord | None, full: bool) -> tuple[int, int]:
    mask = 0
    if full or previous is None:
        return 0xFFFF, (HAS_LOGICAL | HAS_RAW | HAS_TID | HAS_CPU |
                        HAS_KIND | HAS_METADATA)
    for index, name in enumerate(GPRS):
        if step.regs[name] != previous.regs[name]:
            mask |= 1 << index
    meta = 0
    if step.logical_rflags != previous.logical_rflags:
        meta |= HAS_LOGICAL
    if step.raw_rflags != previous.raw_rflags:
        meta |= HAS_RAW
    if step.tid != previous.tid:
        meta |= HAS_TID
    if getattr(step, "cpu", 0) != getattr(previous, "cpu", 0):
        meta |= HAS_CPU
    if getattr(step, "step_kind", "") != getattr(previous, "step_kind", ""):
        meta |= HAS_KIND
    if getattr(step, "metadata", 0) != getattr(previous, "metadata", 0):
        meta |= HAS_METADATA
    return mask, meta


def encode_record(step: StepRecord, previous: StepRecord | None, full: bool) -> bytes:
    mask, meta = _common(step, previous, full)
    payload = bytearray(struct.pack("<HHQ", mask, meta, step.rip))
    opcode = bytes(step.opcode[:step.length])
    if len(opcode) > 15:
        raise ValueError("opcode exceeds 15 bytes")
    payload += _u8(len(opcode)) + opcode
    for index, name in enumerate(GPRS):
        if mask & (1 << index):
            payload += struct.pack("<Q", step.regs[name])
    if meta & HAS_LOGICAL:
        payload += struct.pack("<Q", step.logical_rflags)
    if meta & HAS_RAW:
        payload += struct.pack("<Q", step.raw_rflags or 0)
    if meta & HAS_TID:
        payload += struct.pack("<I", step.tid)
    if meta & HAS_CPU:
        payload += struct.pack("<I", getattr(step, "cpu", 0))
    if meta & HAS_KIND:
        kind = int(step.step_kind or 0) if str(step.step_kind).isdigit() else 0
        payload += _u8(kind)
    if meta & HAS_METADATA:
        payload += struct.pack("<I", getattr(step, "metadata", 0))
    size = RECORD_HEADER.size + len(payload)
    if size > 0xFFFF:
        raise ValueError("record exceeds u16 size")
    return RECORD_HEADER.pack(FULL if full else DELTA, 0, size) + payload


def decode_record(raw: bytes, previous: StepRecord | None, sequence: int) -> StepRecord:
    if len(raw) < RECORD_HEADER.size:
        raise ValueError("truncated RKTRACE record header")
    kind, flags, size = RECORD_HEADER.unpack_from(raw)
    if size != len(raw) or kind not in (FULL, DELTA):
        raise ValueError("invalid RKTRACE record size or type")
    if kind == DELTA and previous is None:
        raise ValueError("DELTA without preceding FULL")
    pos = RECORD_HEADER.size
    mask, meta, rip = struct.unpack_from("<HHQ", raw, pos)
    pos += 12
    if kind == FULL and mask != 0xFFFF:
        raise ValueError("FULL does not contain all GPRs")
    if kind == DELTA and previous is None:
        raise ValueError("DELTA without state")
    if pos >= len(raw):
        raise ValueError("missing opcode length")
    opcode_len = raw[pos]
    pos += 1
    if opcode_len > 15 or pos + opcode_len > len(raw):
        raise ValueError("invalid opcode length")
    opcode = raw[pos:pos + opcode_len]
    pos += opcode_len
    regs = {name: 0 for name in GPRS} if kind == FULL else dict(previous.regs)
    for index, name in enumerate(GPRS):
        if mask & (1 << index):
            if pos + 8 > len(raw):
                raise ValueError("truncated GPR payload")
            regs[name] = struct.unpack_from("<Q", raw, pos)[0]
            pos += 8
    logical = 0 if kind == FULL else previous.logical_rflags
    raw_flags = 0 if kind == FULL else (previous.raw_rflags or 0)
    tid = 0 if kind == FULL else previous.tid
    cpu = 0 if kind == FULL else getattr(previous, "cpu", 0)
    step_kind = "" if kind == FULL else previous.step_kind
    metadata = 0 if kind == FULL else getattr(previous, "metadata", 0)
    if meta & HAS_LOGICAL:
        if pos + 8 > len(raw): raise ValueError("truncated logical flags")
        logical = struct.unpack_from("<Q", raw, pos)[0]; pos += 8
    if meta & HAS_RAW:
        if pos + 8 > len(raw): raise ValueError("truncated raw flags")
        raw_flags = struct.unpack_from("<Q", raw, pos)[0]; pos += 8
    if meta & HAS_TID:
        if pos + 4 > len(raw): raise ValueError("truncated tid")
        tid = struct.unpack_from("<I", raw, pos)[0]; pos += 4
    if meta & HAS_CPU:
        if pos + 4 > len(raw): raise ValueError("truncated cpu")
        cpu = struct.unpack_from("<I", raw, pos)[0]; pos += 4
    if meta & HAS_KIND:
        if pos >= len(raw): raise ValueError("truncated step kind")
        step_kind = str(raw[pos]); pos += 1
    if meta & HAS_METADATA:
        if pos + 4 > len(raw): raise ValueError("truncated metadata")
        metadata = struct.unpack_from("<I", raw, pos)[0]; pos += 4
    if pos != len(raw):
        raise ValueError("unexpected bytes at end of record")
    return StepRecord(sequence, tid, rip, opcode, regs, logical, raw_flags,
                      "rktrace", step_kind=step_kind, opcode_len=opcode_len,
                      cpu=cpu, metadata=metadata)


class RKTraceV2Writer:
    def __init__(self, stream: BinaryIO, *, preferred=0, runtime=0, image_size=0,
                 image_sha256=b"", full_interval=FULL_INTERVAL):
        if full_interval < 1:
            raise ValueError("full_interval must be positive")
        digest = image_sha256 or bytes(32)
        if len(digest) != 32:
            raise ValueError("image_sha256 must be 32 bytes")
        self.stream = stream
        self.interval = full_interval
        self.previous: StepRecord | None = None
        self.block: list[bytes] = []
        self.first_sequence = 0
        self.count = 0
        self.records = 0
        self.full_records = 0
        self.delta_records = 0
        stream.write(FILE_HEADER.pack(MAGIC, VERSION, ARCH_X64, FILE_HEADER.size,
                                      preferred, runtime, image_size, digest,
                                      PRE_STATE, full_interval, 0, 0))

    def _finish_block(self) -> None:
        if not self.block:
            return
        payload = b"".join(self.block)
        self.stream.write(BLOCK_HEADER.pack(BLOCK_HEADER.size + len(payload),
                                            self.count, self.first_sequence))
        self.stream.write(payload)
        self.block.clear()
        self.count = 0

    def write(self, step: StepRecord) -> None:
        full = self.previous is None or self.count >= self.interval
        if full:
            self._finish_block()
            self.first_sequence = step.seq
        encoded = encode_record(step, None if full else self.previous, full)
        self.block.append(encoded)
        self.count += 1
        self.records += 1
        self.full_records += full
        self.delta_records += not full
        self.previous = step

    def close(self) -> None:
        self._finish_block()
        self.stream.flush()


class RKTraceV2Reader:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.header: dict = {}

    def __iter__(self) -> Iterator[StepRecord]:
        with self.path.open("rb") as stream:
            raw = stream.read(FILE_HEADER.size)
            if len(raw) != FILE_HEADER.size:
                raise ValueError("truncated RKTRACE V2 header")
            magic, version, arch, header_size, preferred, runtime, image_size, digest, semantics, interval, flags, reserved = FILE_HEADER.unpack(raw)
            if (magic, version, arch, header_size, semantics) != (MAGIC, VERSION, ARCH_X64, FILE_HEADER.size, PRE_STATE):
                raise ValueError("invalid RKTRACE V2 header")
            if not interval:
                raise ValueError("invalid full interval")
            self.header = {"version": version, "arch": "x64", "preferred_image_base": preferred,
                           "runtime_image_base": runtime, "image_size": image_size,
                           "image_sha256": digest.hex(), "record_semantics": "PRE_STATE",
                           "full_interval": interval, "flags": flags}
            expected_sequence = None
            while True:
                block_raw = stream.read(BLOCK_HEADER.size)
                if not block_raw:
                    return
                if len(block_raw) != BLOCK_HEADER.size:
                    raise ValueError("truncated block header")
                block_size, count, first = BLOCK_HEADER.unpack(block_raw)
                if block_size < BLOCK_HEADER.size or not count:
                    raise ValueError("invalid block header")
                payload = stream.read(block_size - BLOCK_HEADER.size)
                if len(payload) != block_size - BLOCK_HEADER.size:
                    raise ValueError("truncated block payload")
                pos = 0
                previous = None
                for index in range(count):
                    if pos + RECORD_HEADER.size > len(payload):
                        raise ValueError("block record count exceeds payload")
                    size = struct.unpack_from("<H", payload, pos + 2)[0]
                    if size < RECORD_HEADER.size or pos + size > len(payload):
                        raise ValueError("invalid record boundary")
                    record = decode_record(payload[pos:pos + size], previous, first + index)
                    if index == 0 and payload[pos] != FULL:
                        raise ValueError("block does not begin with FULL")
                    if expected_sequence is not None and record.seq != expected_sequence:
                        raise ValueError("sequence discontinuity")
                    expected_sequence = record.seq + 1
                    previous = record
                    pos += size
                    yield record
                if pos != len(payload):
                    raise ValueError("block has trailing bytes")

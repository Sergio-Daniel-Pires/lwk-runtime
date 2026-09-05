#!/usr/bin/env python3
import io
import struct
import tempfile
import unittest
from pathlib import Path

from tools.rktrace_v2 import (BLOCK_HEADER, FILE_HEADER, RECORD_HEADER,
                              RKTraceV2Reader, RKTraceV2Writer)
from tools.trace_common import GPRS, StepRecord


def make_step(seq: int) -> StepRecord:
    regs = {name: (seq * 0x1009 + index * 0x11) & ((1 << 64) - 1)
            for index, name in enumerate(GPRS)}
    if seq % 10:
        regs["rax"] ^= seq
    return StepRecord(seq, 100 + seq % 3, 0x140000000 + seq * 7,
                      bytes(((seq + i) & 0xff) for i in range(seq % 15 + 1)),
                      regs, seq % 17, seq % 19, "test",
                      step_kind=str(seq % 4), opcode_len=seq % 15 + 1,
                      cpu=seq % 2, metadata=seq ^ 0x55AA)


def assert_equal_step(test, left, right):
    test.assertEqual(left.seq, right.seq)
    test.assertEqual(left.tid, right.tid)
    test.assertEqual(left.rip, right.rip)
    test.assertEqual(left.regs, right.regs)
    test.assertEqual(left.logical_rflags, right.logical_rflags)
    test.assertEqual(left.raw_rflags, right.raw_rflags)
    test.assertEqual(left.opcode, right.opcode)
    test.assertEqual(left.step_kind, right.step_kind)
    test.assertEqual(left.cpu, right.cpu)
    test.assertEqual(left.metadata, right.metadata)


class RKTraceV2Tests(unittest.TestCase):
    def roundtrip(self, count, interval=1024):
        output = io.BytesIO()
        writer = RKTraceV2Writer(output, full_interval=interval)
        original = [make_step(i) for i in range(count)]
        for step in original:
            writer.write(step)
        writer.close()
        with tempfile.NamedTemporaryFile(suffix=".rktrace", delete=False) as file:
            file.write(output.getvalue())
            path = Path(file.name)
        try:
            decoded = list(RKTraceV2Reader(path))
        finally:
            path.unlink()
        self.assertEqual(len(decoded), count)
        for left, right in zip(original, decoded):
            assert_equal_step(self, left, right)
        return output.getvalue(), writer

    def test_codec_and_boundaries(self):
        data, writer = self.roundtrip(6000, interval=3)
        self.assertEqual(writer.records, 6000)
        self.assertEqual(writer.full_records, 2000)
        self.assertEqual(writer.delta_records, 4000)
        self.assertGreater(len(data), FILE_HEADER.size)

    def test_synthetic_600k(self):
        with tempfile.NamedTemporaryFile(suffix=".rktrace", delete=False) as file:
            path = Path(file.name)
        stream = path.open("wb")
        writer = RKTraceV2Writer(stream)
        for seq in range(600000):
            writer.write(make_step(seq))
        writer.close()
        stream.close()
        decoded = RKTraceV2Reader(path)
        for expected, actual in zip((make_step(i) for i in range(600000)), decoded):
            assert_equal_step(self, expected, actual)
        path.unlink()
        self.assertEqual(writer.records, 600000)
        self.assertEqual(writer.full_records, 586)
        self.assertEqual(writer.delta_records, 599414)

    def test_corruption_is_rejected(self):
        output = io.BytesIO()
        writer = RKTraceV2Writer(output)
        writer.write(make_step(0))
        writer.close()
        data = bytearray(output.getvalue())
        block_offset = FILE_HEADER.size
        record_offset = block_offset + BLOCK_HEADER.size
        data[record_offset] = 2  # DELTA as first record
        with tempfile.NamedTemporaryFile(suffix=".rktrace", delete=False) as file:
            file.write(data)
            path = Path(file.name)
        try:
            with self.assertRaises(ValueError):
                list(RKTraceV2Reader(path))
        finally:
            path.unlink()

    def test_truncation_is_rejected(self):
        output = io.BytesIO()
        writer = RKTraceV2Writer(output)
        writer.write(make_step(0))
        writer.close()
        data = output.getvalue()[:-1]
        with tempfile.NamedTemporaryFile(suffix=".rktrace", delete=False) as file:
            file.write(data)
            path = Path(file.name)
        try:
            with self.assertRaises(ValueError):
                list(RKTraceV2Reader(path))
        finally:
            path.unlink()


if __name__ == "__main__":
    unittest.main()

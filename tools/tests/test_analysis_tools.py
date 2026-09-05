import io
import tempfile
import unittest
from pathlib import Path

from semantic_fact_engine_v23 import FactKind, ProofLevel, SemanticFactEngine
from tools.rktrace_v2 import RKTraceV2Reader, RKTraceV2Writer
from tools.trace_common import GPRS, StepRecord


class AnalysisToolsTests(unittest.TestCase):
    def test_rktrace_roundtrip_preserves_step_state(self):
        output = io.BytesIO()
        writer = RKTraceV2Writer(output, full_interval=3)
        original = []
        for seq in range(12):
            regs = {name: seq * 0x100 + index for index, name in enumerate(GPRS)}
            step = StepRecord(seq, 100, 0x140000000 + seq, b"\x90", regs,
                              seq, seq + 1, "test", step_kind="control",
                              opcode_len=1, cpu=0, metadata=seq)
            original.append(step)
            writer.write(step)
        writer.close()

        with tempfile.NamedTemporaryFile(suffix=".rktrace", delete=False) as stream:
            stream.write(output.getvalue())
            path = Path(stream.name)
        try:
            decoded = list(RKTraceV2Reader(path))
        finally:
            path.unlink()

        self.assertEqual(len(decoded), len(original))
        for expected, actual in zip(original, decoded):
            self.assertEqual(actual.seq, expected.seq)
            self.assertEqual(actual.rip, expected.rip)
            self.assertEqual(actual.regs, expected.regs)
            self.assertEqual(actual.opcode, expected.opcode)
            self.assertEqual(actual.metadata, expected.metadata)

    def test_fact_engine_rejects_unproven_input_as_patch(self):
        engine = SemanticFactEngine()
        engine.add_fact(FactKind.INPUT, "RSP_REL(+0x648)", None,
                        ProofLevel.TRACE_ONLY, "test")
        fact = engine.best(FactKind.INPUT, "RSP_REL(+0x648)")
        self.assertIsNotNone(fact)
        self.assertFalse(engine.can_authorize_patch(fact))

    def test_fact_engine_selects_strongest_nonconflicting_fact(self):
        engine = SemanticFactEngine()
        engine.add_fact(FactKind.TARGET, "rax@0x200", 0x1234,
                        ProofLevel.TRACE_ONLY, "trace")
        engine.add_fact(FactKind.TARGET, "rax@0x200", 0x1234,
                        ProofLevel.ALGEBRAIC_PROVEN, "identity")
        fact = engine.best(FactKind.TARGET, "rax@0x200")
        self.assertEqual(fact.proof, ProofLevel.ALGEBRAIC_PROVEN)
        self.assertTrue(engine.can_authorize_patch(fact))


if __name__ == "__main__":
    unittest.main()

import unittest
from pathlib import Path

from semantic_block_reducer import BLOCKS, count_range, read_steps, render


ROOT = Path(__file__).resolve().parents[1]


class SemanticBlockReducerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.steps = read_steps(ROOT / "steps_full.log")

    def test_required_ranges_have_trace_instructions(self):
        counts = [count_range(self.steps, b.start, b.end) for b in BLOCKS]
        self.assertEqual(counts, [6, 68, 32])

    def test_trace_values_are_not_emitted_as_constants(self):
        block = BLOCKS[0]
        rendered = render(block, 6, Path("trace64"), Path("explain"))
        self.assertIn("0x9BF2E603", rendered)
        self.assertNotIn("142F79E86", rendered)
        self.assertNotIn("observed_value", rendered)

    def test_memory_versions_and_unresolved_are_explicit(self):
        producer = render(BLOCKS[0], 6, Path("trace64"), Path("explain"))
        tail = render(BLOCKS[2], 32, Path("trace64"), Path("explain"))
        self.assertIn("slot_158_v1", producer)
        self.assertIn("slot_158_v2", producer)
        self.assertIn("goto_indirect(next_target)", tail)
        self.assertIn("Trace values are annotations", producer)


if __name__ == "__main__":
    unittest.main()

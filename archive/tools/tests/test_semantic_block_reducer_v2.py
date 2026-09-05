import unittest
from pathlib import Path

from semantic_block_reducer import BLOCKS, count_range, read_steps
from semantic_block_reducer_v2 import (
    build_blocks,
    equivalence_checks,
    SemanticSimplifierV2,
    simplify,
    var,
    imm,
    unary,
    binary,
)


ROOT = Path(__file__).resolve().parents[1]


class SemanticBlockReducerV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        steps = read_steps(ROOT / "steps_full.log")
        cls.raw = {b.ident: count_range(steps, b.start, b.end) for b in BLOCKS}
        cls.blocks = build_blocks(cls.raw)

    def test_targets_meet_v2_statement_budget(self):
        counts = [len(block.statements) for block in self.blocks]
        self.assertEqual(counts, [3, 12, 5])
        self.assertLessEqual(sum(counts), 20)

    def test_simplifier_uses_explicit_bitvector_width(self):
        x = var("x", 8)
        self.assertEqual(simplify(binary("xor", x, x, 8)).value, 0)
        self.assertEqual(simplify(binary("and", x, imm(0, 8), 8)).width, 8)
        self.assertEqual(simplify(binary("add", x, unary("not", x), 8)).value, 0xFF)

    def test_simplifier_reaches_fixed_point(self):
        block = SemanticSimplifierV2().simplify_block(self.blocks[2])
        again = SemanticSimplifierV2().simplify_block(block)
        self.assertEqual([s.expr.key() for s in block.statements],
                         [s.expr.key() for s in again.statements])

    def test_structured_proofs_and_effect_roots(self):
        producer, mixer, tail = self.blocks
        self.assertEqual(producer.statements[-1].target, "slot_158_v2")
        self.assertIn("WRITE slot_070_v2", tail.effects)
        self.assertIn("INDIRECT_TARGET_MBA", tail.statements[1].proof)
        self.assertTrue(any("TABLE_READ_SYMBOLIC" in s.expr.proof for s in mixer.statements))

    def test_offline_equivalence_sanity(self):
        self.assertEqual(equivalence_checks(), {"001": True, "003": True})


if __name__ == "__main__":
    unittest.main()

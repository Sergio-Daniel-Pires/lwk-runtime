import unittest

from semantic_block_reducer_v10 import SemanticIR


class SemanticValueGraphTests(unittest.TestCase):
    def test_commutative_values_are_interned(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        y = ir.input(64, "y")
        self.assertEqual(ir.make("ADD", 64, (x, y)), ir.make("ADD", 64, (y, x)))

    def test_demorgan_forms_share_fingerprint(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        y = ir.input(64, "y")
        direct = ir.make("OR", 64, (x, y))
        not_and = ir.make("NOT", 64, (ir.make("AND", 64, (ir.make("NOT", 64, (x,)), ir.make("NOT", 64, (y,)))),))
        self.assertEqual(ir.fingerprint(direct, semantic=True), ir.fingerprint(not_and, semantic=True))

    def test_fingerprint_ignores_node_ids(self):
        left = SemanticIR()
        lx, ly = left.input(32, "left-x"), left.input(32, "left-y")
        right = SemanticIR()
        rx, ry = right.input(32, "right-x"), right.input(32, "right-y")
        self.assertEqual(left.fingerprint(left.make("XOR", 32, (lx, ly))), right.fingerprint(right.make("XOR", 32, (ry, rx))))


if __name__ == "__main__":
    unittest.main()

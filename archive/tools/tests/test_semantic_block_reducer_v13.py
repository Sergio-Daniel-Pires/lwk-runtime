import unittest

from semantic_block_reducer_v13 import BINARY_OPS, CompactPseudoCPrinter, SemanticIR


class SemanticBlockReducerV13Tests(unittest.TestCase):
    def test_associative_nodes_remain_binary_and_visible(self):
        ir = SemanticIR()
        a, b, c = (ir.input(64, name) for name in ("a", "b", "c"))
        root = ir.make("XOR", 64, (ir.make("XOR", 64, (a, b)), c))
        ir.roots.add(root)
        self.assertEqual(ir.graph_invariant_failures(), [])
        text = CompactPseudoCPrinter(ir).expr(root, 8)
        self.assertTrue(all(name in text for name in ("a", "b", "c")), text)
        self.assertEqual(BINARY_OPS - {"XNOR"}, {
            "ADD", "SUB", "MUL", "AND", "OR", "XOR", "SHL", "LSHR", "ASHR", "ROL", "ROR",
        })

    def test_nary_input_is_grouped_without_losing_operands(self):
        ir = SemanticIR()
        args = [ir.input(64, name) for name in ("a", "b", "c", "d")]
        root = ir.make("OR", 64, args)
        ir.roots.add(root)
        self.assertEqual(ir.graph_invariant_failures(), [])
        text = CompactPseudoCPrinter(ir).expr(root, 20)
        self.assertTrue(all(name in text for name in ("a", "b", "c", "d")), text)


if __name__ == "__main__":
    unittest.main()

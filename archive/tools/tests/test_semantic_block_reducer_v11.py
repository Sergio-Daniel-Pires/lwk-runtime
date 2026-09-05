import unittest

from semantic_block_reducer_v11 import (
    SemanticIR, parse_memory_operand, _lea_address_node_v11,
    _shift_count_nf, semantic_recovery_pipeline,
)


class SemanticBlockReducerV11Tests(unittest.TestCase):
    def test_memory_syntax_is_preserved(self):
        self.assertEqual(parse_memory_operand("gs:[rax+rsi*4-0x18]"), {
            "segment": "GS", "base": "rax", "index": "rsi", "scale": 4,
            "disp": -0x18, "syntax": "gs:[rax+rsi*4-0x18]"})

    def test_rip_lea_uses_architectural_next_rip(self):
        ir = SemanticIR()
        row = {"ins": "lea rax, [rip + 0x20]", "next_rip": "0x1020"}
        node = _lea_address_node_v11(row, ir, 0x1000, 4, 1, None,
                                     lambda name, rip, idx: ir.input(64, name))
        self.assertEqual(ir.nodes[node].op, "ADDR_PC")
        self.assertEqual(ir.nodes[node].metadata["signed_disp"], 0x20)
        self.assertEqual(ir.nodes[ir.nodes[node].args[0]].observed_value, 0x1020)

    def test_unmodelable_lea_is_not_zero_arity_add(self):
        ir = SemanticIR()
        node = _lea_address_node_v11({"ins": "lea rax, [symbol]"}, ir, 1, 1, 1, None,
                                     lambda name, rip, idx: ir.input(64, name))
        self.assertEqual(ir.nodes[node].op, "UNRESOLVED_ADDRESS")

    def test_batch_rewrite_tombstones_and_rebuilds_users(self):
        ir = SemanticIR()
        a = ir.input(1, "a")
        old = ir.make("NOT", 1, (a,))
        user = ir.make("XOR", 1, (old, a))
        ir.roots.add(user)
        replacement = ir.const(1, 1)
        ir.rewrite_batch({old: replacement})
        self.assertEqual(ir.nodes[old].op, "TOMBSTONE")
        self.assertIn(replacement, ir.nodes[user].args)
        ir.assert_consistent()

    def test_shift_count_crosses_safe_mask(self):
        ir = SemanticIR()
        x = ir.input(64, "count")
        masked = ir.make("AND", 64, (x, ir.const(64, 0x3F)))
        wrapped = ir.add("TRUNC32", 32, (masked,))
        self.assertEqual(_shift_count_nf(ir, wrapped, 64), (x, 1, 0))

    def test_candidate_views_and_focus_are_report_surfaces(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        root = ir.add("RETURN", 64, (x,), origin_rips=(0x142D91FC3,))
        ir.roots.add(root)
        meta = semantic_recovery_pipeline(ir)
        self.assertEqual(set(meta["byte_fold_candidate_views"]), {"raw", "normalized", "final"})
        self.assertEqual(meta["focus_0x142D91FC3"][0]["status"], "REPORTED_NO_SEMANTICS_INVENTED")


if __name__ == "__main__":
    unittest.main()

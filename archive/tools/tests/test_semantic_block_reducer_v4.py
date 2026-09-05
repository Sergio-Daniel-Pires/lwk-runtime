import unittest
from pathlib import Path

from semantic_block_reducer_v4 import SemanticIR, lower_rows


ROOT = Path(__file__).resolve().parents[1]


class SemanticBlockReducerV4Tests(unittest.TestCase):
    def test_repeat_fixture_finds_x62_before_lowering(self):
        data = (ROOT / "pseudo-v4-structure/metrics/structure.json").read_text()
        self.assertIn('"repeat_count": 62',
                      (ROOT / "pseudo-v4-structure/ir/repeat_regions.json").read_text())
        self.assertIn('"representative_dynamic_instructions": 8684', data)
        self.assertIn('"total_dynamic_instructions": 538408', data)

    def test_ir_counts_nodes_not_comments(self):
        ir = SemanticIR()
        value = ir.add("INPUT", 64, text="x")
        store = ir.add("STORE", 64, args=(value,), text="store")
        ir.roots.add(store)
        self.assertEqual(len(ir.reachable()), 2)

    def test_validation_does_not_promote_missing_flags(self):
        row = {"idx": 1, "tid": 8936, "rip": "0000000142F83016", "ins": "add rax, rbx",
               "mnem": "add", "pre_regs": {"rsp": "000000873FFE0000"},
               "stores": [], "loads": [], "changed_regs": {"rax": {"old": "0", "new": "1"}}}
        ir, _ = lower_rows([row], 1, 8936)
        add_node = next(node for node in ir.nodes.values() if node.op == "ADD")
        self.assertEqual(add_node.validation, "UNVALIDATED")

    def test_load_is_an_operand_and_jump_does_not_write_rax(self):
        rows = [
            {"idx": 1, "tid": 8936, "rip": "0000000142F83016", "ins": "jmp rax", "mnem": "jmp",
             "inputs": [{"kind": "reg", "name": "rax", "width": 64}], "written_regs": [],
             "stores": [], "loads": [], "pre_regs": {"rsp": "000000873FFE0000"}},
            {"idx": 2, "tid": 8936, "rip": "0000000142F83017", "ins": "add rax, [rsp+0x10]", "mnem": "add",
             "inputs": [{"kind": "reg", "name": "rax", "width": 64},
                        {"kind": "mem", "name": "[rsp+0x10]", "ea": "000000873FFE0010", "width": 64}],
             "written_regs": ["rax"], "stores": [], "loads": [],
             "pre_regs": {"rsp": "000000873FFE0000"}},
        ]
        ir, _ = lower_rows(rows, 1, 8936)
        add_node = next(node for node in ir.nodes.values() if node.op == "ADD")
        self.assertEqual(ir.nodes[add_node.args[0]].op, "INPUT")
        self.assertIn("LOAD", {node.op for node in ir.nodes.values()})

    def test_v4_source_has_no_global_replace(self):
        source = (ROOT / "semantic_block_reducer_v4.py").read_text()
        self.assertNotIn("def _replace", source)
        self.assertNotIn("while changed", source)


if __name__ == "__main__":
    unittest.main()

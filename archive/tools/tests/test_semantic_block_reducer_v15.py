import unittest

from semantic_block_reducer_v15 import MemoryIdentity, SemanticIR, _dispatch_boundary_gap_reports


class SemanticBlockReducerV15Tests(unittest.TestCase):
    def test_semantic_key_keeps_affine_coefficients_distinct(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        two_x = ir.make("MUL", 64, (x, ir.const(64, 2)))
        three_x = ir.make("MUL", 64, (x, ir.const(64, 3)))
        self.assertNotEqual(ir.semantic_key(two_x), ir.semantic_key(three_x))

    def test_semantic_key_keeps_external_reads_and_flag_snapshots_distinct(self):
        ir = SemanticIR()
        a = ir.add("MEM_INPUT", 64, memory_identity=MemoryIdentity("EXTERNAL", address=0x4000, version=1), metadata={"snapshot_id": "a"})
        b = ir.add("MEM_INPUT", 64, memory_identity=MemoryIdentity("EXTERNAL", address=0x4000, version=2), metadata={"snapshot_id": "b"})
        fa = ir.add("UNKNOWN_FLAGS", 1, metadata={"snapshot_id": "fa"})
        fb = ir.add("UNKNOWN_FLAGS", 1, metadata={"snapshot_id": "fb"})
        self.assertNotEqual(ir.semantic_key(a), ir.semantic_key(b))
        self.assertNotEqual(ir.semantic_key(fa), ir.semantic_key(fb))

    def test_dispatch_first_read_includes_entry_row(self):
        ir = SemanticIR()
        ir.source_rows = [
            {"idx": 0, "rip": "0x1000", "next_rip": "0x2000", "mnem": "jmp", "ins": "jmp rax", "read_regs": ["rax"], "written_regs": []},
            {"idx": 1, "rip": "0x2000", "mnem": "push", "ins": "push r15", "read_regs": ["r15"], "written_regs": []},
        ]
        unresolved = ir.add("UNRESOLVED", 64, origin_rips=(0x2000,), origin_indices=((1, 1),))
        ir.roots.add(unresolved)
        reports = _dispatch_boundary_gap_reports(ir)
        self.assertEqual(len(reports), 1)
        first = reports[0]["first_read_before_write_details"]["r15"]
        self.assertEqual(first["index"], 1)
        self.assertFalse(first["written_before"])


if __name__ == "__main__":
    unittest.main()

import unittest

from semantic_block_reducer_v10 import (
    MemoryIdentity,
    SemanticIR,
    FactDB,
    V7Frame,
    lower_rows,
    semantic_recovery_pipeline,
)


class SemanticRecoveryPipelineTests(unittest.TestCase):
    def test_alias_views_width_modulo_and_boolean_domains(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        copied = ir.add("COPY", 64, args=(x,))
        shift_count = ir.const(8, 0x41)
        shift = ir.make("SHL", 32, (x, shift_count))
        bit = ir.add("FLAGS_BITTEST", 1, args=(x, ir.const(8, 2)))
        ir.roots.update((copied, shift, bit))
        report = semantic_recovery_pipeline(ir)
        self.assertTrue(any(x["kind"] == "COPY_ALIAS" for x in report["aliases"]))
        self.assertEqual(ir.nodes[shift].metadata["x86_shift_count"], 1)
        self.assertEqual(ir.nodes[shift].metadata["shift_count_modulo"], 32)
        self.assertEqual(ir.nodes[bit].metadata["boolean_domain"], (0, 1))
        self.assertTrue(ir.nodes[shift_count].metadata["width_aware"])

    def test_demorgan_affine_factorization_and_select(self):
        ir = SemanticIR()
        x, y, p = (ir.input(32, n) for n in ("x", "y", "p"))
        inner = ir.add("AND", 32, args=(ir.add("NOT", 32, args=(x,)), ir.add("NOT", 32, args=(y,))))
        demorgan = ir.add("NOT", 32, args=(inner,))
        known = ir.input(32, "known", proof="STATIC_PROVEN")
        affine = ir.make("ADD", 32, (known, ir.const(32, 3)))
        select = ir.add("CMOVCC", 32, args=(x, y, p))
        ir.roots.update((demorgan, affine, select))
        report = semantic_recovery_pipeline(ir)
        self.assertTrue(ir.nodes[demorgan].metadata["demorgan_normal_form"])
        self.assertTrue(ir.nodes[affine].metadata["affine_or_factorized"])
        self.assertEqual(ir.nodes[select].op, "SELECT")
        self.assertIn("template_fingerprint", report)

    def test_flags_predicate_bundle_and_dead_restore(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        flags = ir.add("FLAGS_LOGIC", 1, args=(x,))
        j1 = ir.add("JCC", 1, args=(flags,))
        j2 = ir.add("JCC", 1, args=(flags,))
        restore = ir.add("RESTORE_FLAGS", 1, args=(flags,))
        ir.roots.update((j1, j2))
        report = semantic_recovery_pipeline(ir)
        self.assertTrue(ir.nodes[flags].metadata["flags_producer"])
        self.assertTrue(any(x["kind"] == "PREDICATE_BUNDLE" for x in report["predicates"]))
        self.assertTrue(ir.nodes[restore].metadata["dead"])

    def test_state_clusters_fanout_fingerprints_and_io(self):
        ir = SemanticIR()
        mem = ir.add("MEM_INPUT", 64, memory_identity=MemoryIdentity("FRAME_LOCAL", 4, 0x20))
        a = ir.make("ADD", 64, (mem, ir.const(64, 1)))
        b = ir.make("XOR", 64, (a, mem))
        ir.roots.add(b)
        report = semantic_recovery_pipeline(ir)
        self.assertEqual(len(report["state_slots"]), 1)
        self.assertGreaterEqual(report["fanout_nodes"], 1)
        self.assertEqual(set(report["fingerprints"]), {"structural_alpha", "semantic_alpha"})
        self.assertIn("inputs", report["io_signature"])
        self.assertEqual(report["graph_cluster_key"], report["template_fingerprint"])

    def test_affine_boolean_and_known_bits_are_graph_transformations(self):
        ir = SemanticIR()
        x = ir.input(32, "x")
        scaled = ir.make("MUL", 32, (x, ir.const(32, 3)))
        affine = ir.make("ADD", 32, (scaled, ir.const(32, 7)))
        bit = ir.add("FLAGS_BITTEST", 1, args=(x, ir.const(8, 2)))
        other = ir.add("SETCC", 1, args=())
        both = ir.make("AND", 1, (bit, other))
        ir.roots.update((affine, both))
        report = semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[affine].op, "AFFINE")
        self.assertEqual(ir.nodes[affine].metadata["terms"][0]["coefficient"], 3)
        self.assertEqual(ir.nodes[affine].metadata["bias"], 7)
        self.assertEqual(ir.nodes[both].op, "AND_BOOL")
        self.assertEqual(ir.nodes[both].domain, (0, 1))
        self.assertTrue(any(node.op == "BOOL" for node in ir.nodes.values()))
        self.assertTrue(report["known_bits"])

    def test_cmov_polarity_and_real_flag_state_edges(self):
        frame = V7Frame(20, 1, 0, 1, 0, 0x2000, 0, 5, 0x2005, "ret")
        rows = [
            {"idx": 0, "tid": 1, "rip": "0x2000", "mnem": "pushfq", "ins": "pushfq",
             "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": []},
            {"idx": 1, "tid": 1, "rip": "0x2001", "mnem": "test", "ins": "test rax, rax",
             "inputs": [{"kind": "reg", "name": "rax", "width": 64}, {"kind": "reg", "name": "rax", "width": 64}],
             "written_regs": [], "read_regs": ["rax"], "loads": [], "stores": []},
            {"idx": 2, "tid": 1, "rip": "0x2002", "mnem": "cmovne", "ins": "cmovne rax, rbx",
             "inputs": [{"kind": "reg", "name": "rax", "width": 64}, {"kind": "reg", "name": "rbx", "width": 64}],
             "written_regs": ["rax"], "read_regs": ["rax", "rbx"], "loads": [], "stores": []},
            {"idx": 3, "tid": 1, "rip": "0x2003", "mnem": "popfq", "ins": "popfq",
             "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": []},
            {"idx": 4, "tid": 1, "rip": "0x2004", "mnem": "ret", "ins": "ret",
             "inputs": [], "written_regs": [], "read_regs": [], "loads": [], "stores": []},
        ]
        ir, _diag, _memssa = lower_rows(rows, frame, FactDB(), [], [])
        select = next(node for node in ir.nodes.values() if node.op == "SELECT")
        self.assertEqual(select.metadata["predicate_polarity"], "true_selects_source")
        self.assertTrue(any(node.op == "SAVE_FLAGS" for node in ir.nodes.values()))
        self.assertTrue(any(node.op == "RESTORE_FLAGS" for node in ir.nodes.values()))

    def test_truncation_barrier_and_common_base_stride_are_preserved(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        low = ir.add("TRUNC32", 32, args=(x,))
        affine = ir.make("ADD", 32, (low, ir.const(32, 1)))
        m1 = ir.add("MEM_INPUT", 32, memory_identity=MemoryIdentity("FRAME_LOCAL", 1, 0x20))
        m2 = ir.add("MEM_INPUT", 32, memory_identity=MemoryIdentity("FRAME_LOCAL", 1, 0x24))
        root = ir.make("XOR", 32, (m1, m2))
        ir.roots.update((affine, root))
        report = semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[affine].op, "AFFINE")
        self.assertTrue(ir.nodes[affine].metadata["trunc_barrier"])
        cluster = next(c for c in report["memory_clusters"] if "FRAME_LOCAL" in c["base"])
        self.assertEqual(cluster["stride"], 4)


if __name__ == "__main__":
    unittest.main()

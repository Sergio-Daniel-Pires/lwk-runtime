import unittest

from semantic_block_reducer_v10 import MemoryIdentity, SemanticIR, CompactPseudoCPrinter, semantic_recovery_pipeline


class SemanticIRTransformationTests(unittest.TestCase):
    def test_affine_is_width_aware_and_stops_at_truncation(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        low = ir.add("TRUNC32", 32, args=(x,))
        value = ir.make("ADD", 32, (ir.make("MUL", 32, (low, ir.const(32, 5))), ir.const(32, 9)))
        semantic_recovery_pipeline(ir)
        node = ir.nodes[value]
        self.assertEqual(node.op, "AFFINE")
        self.assertTrue(node.metadata["width_aware"])
        self.assertTrue(node.metadata["trunc_barrier"])
        self.assertEqual(node.metadata["modulus"], 1 << 32)

    def test_boolean_domain_and_operators(self):
        ir = SemanticIR()
        left = ir.input(1, "left")
        right = ir.input(1, "right")
        value = ir.make("AND", 1, (left, right))
        semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[value].op, "AND_BOOL")
        self.assertEqual(ir.nodes[value].domain, (0, 1))
        self.assertEqual(ir.nodes[value].metadata["boolean_domain"], (0, 1))

    def test_save_restore_flags_are_state_edges(self):
        ir = SemanticIR()
        flags = ir.add("FLAGS_LOGIC", 1)
        save = ir.add("PUSHFQ", 1, args=(flags,))
        restore = ir.add("POPFQ", 1)
        ir.roots.update((save, restore))
        semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[save].op, "SAVE_FLAGS")
        self.assertEqual(ir.nodes[restore].op, "RESTORE_FLAGS")
        self.assertEqual(ir.nodes[restore].args, (save,))
        self.assertTrue(ir.nodes[restore].metadata["dead"])

    def test_cmov_is_select_with_polarity(self):
        ir = SemanticIR()
        false_value = ir.input(32, "false")
        true_value = ir.input(32, "true")
        predicate = ir.add("SETCC", 1)
        value = ir.add("CMOVCC", 32, args=(false_value, true_value, predicate))
        semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[value].op, "SELECT")
        self.assertEqual(ir.nodes[value].args, (false_value, true_value, predicate))
        self.assertEqual(ir.nodes[value].metadata["predicate_polarity"], "true_selects_source")

    def test_packed_views_and_shift_masks_are_grouped(self):
        ir = SemanticIR()
        word = ir.input(32, "word")
        low = ir.add("TRUNC8", 8, args=(word,))
        shift = ir.make("LSHR", 32, (word, ir.const(32, 8)))
        field = ir.make("AND", 32, (shift, ir.const(32, 0xF)))
        ir.roots.update((low, field))
        report = semantic_recovery_pipeline(ir)
        self.assertTrue(ir.nodes[low].metadata["packed_value_view"])
        self.assertTrue(ir.nodes[field].metadata["packed_field_view"])
        self.assertTrue(any("SHIFT_MASK" in group["view_kinds"] for group in report["packed_groups"]))

    def test_known_bits_and_finite_domains_are_recorded(self):
        ir = SemanticIR()
        value = ir.make("XOR", 8, (ir.const(8, 0x0F), ir.const(8, 0xF0)))
        ir.roots.add(value)
        report = semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[value].domain, (0xFF,))
        self.assertIn(str(value), report["known_bits"])
        self.assertEqual(report["known_bits"][str(value)]["known_one"], 0xFF)

    def test_common_base_memory_cluster_and_predicate_bundle(self):
        ir = SemanticIR()
        first = ir.add("MEM_INPUT", 32, memory_identity=MemoryIdentity("FRAME_LOCAL", 7, 0x20))
        second = ir.add("MEM_INPUT", 32, memory_identity=MemoryIdentity("FRAME_LOCAL", 7, 0x24))
        flag = ir.add("FLAGS_LOGIC", 1, args=(first,))
        one = ir.add("JCC", 1, args=(flag,))
        two = ir.add("JCC", 1, args=(flag,))
        ir.roots.update((first, second, one, two))
        report = semantic_recovery_pipeline(ir)
        cluster = next(row for row in report["memory_clusters"] if row["kind"] == "FRAME_LOCAL")
        self.assertEqual(cluster["stride"], 4)
        self.assertTrue(any(row["kind"] == "PREDICATE_BUNDLE" for row in report["predicates"]))

    def test_structural_semantic_fingerprints_and_template_key(self):
        ir = SemanticIR()
        x = ir.input(32, "x")
        y = ir.input(32, "y")
        ir.roots.add(ir.make("XOR", 32, (x, y)))
        report = semantic_recovery_pipeline(ir)
        self.assertEqual(set(report["fingerprints"]), {"structural_alpha", "semantic_alpha"})
        self.assertEqual(report["template_fingerprint"], report["graph_cluster_key"])

    def test_boolean_normal_form_absorption_xnor_and_complement_xor(self):
        ir = SemanticIR()
        x = ir.input(8, "x")
        y = ir.input(8, "y")
        self.assertEqual(ir.nodes[ir.make("OR", 8, (x, ir.make("AND", 8, (x, y))))].op, "INPUT")
        self.assertEqual(ir.nodes[ir.make("XOR", 8, (x, ir.const(8, 0xFF)))].op, "NOT")
        value = ir.make("NOT", 8, (ir.make("XOR", 8, (x, y)),))
        self.assertEqual(ir.nodes[value].op, "XNOR")

    def test_affine_complement_cancellation_and_rotate_normalization(self):
        ir = SemanticIR()
        x = ir.input(8, "x")
        nx = ir.make("NOT", 8, (x,))
        left = ir.make("MUL", 8, (ir.const(8, 5), x))
        right = ir.make("MUL", 8, (ir.const(8, 5), nx))
        value = ir.make("ADD", 8, (left, right))
        semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[value].op, "CONST")
        self.assertEqual(ir.nodes[value].observed_value, (-5) & 0xFF)
        nested = ir.make("ROL", 8, (ir.make("ROL", 8, (x, ir.const(8, 9))), ir.const(8, 7)))
        self.assertEqual(ir.const_value(ir.nodes[nested].args[1]), 0)

    def test_low8_xor_and_gap_reports(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        y = ir.input(64, "y")
        low_x = ir.make("TRUNC8", 8, (x,))
        low_y = ir.make("TRUNC8", 8, (y,))
        value = ir.add("WRITE_LOW8", 64, args=(x, ir.make("XOR", 8, (low_x, low_y))))
        ir.roots.add(value)
        report = semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[value].op, "XOR")
        self.assertTrue(report["candidate_mining"]["recomputed_after_canonicalization"])

    def test_dynamic_affine_rotate_preserves_coefficient_and_modulo(self):
        ir = SemanticIR()
        value = ir.input(32, "value")
        count = ir.input(32, "count")
        left_count = ir.make("ADD", 32, (ir.make("MUL", 32, (ir.const(32, 3), count)), ir.const(32, 5)))
        right_count = ir.make("ADD", 32, (ir.make("MUL", 32, (ir.const(32, 29), count)), ir.const(32, 0x1B)))
        left = ir.make("SHL", 32, (value, left_count))
        right = ir.make("LSHR", 32, (value, right_count))
        root = ir.make("OR", 32, (left, right))
        semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[root].op, "ROL")
        count_node = ir.nodes[ir.nodes[root].args[1]]
        self.assertEqual(count_node.op, "AFFINE")
        self.assertEqual(count_node.metadata["terms"][0]["coefficient"], 3)
        self.assertEqual(count_node.metadata["bias"], 5)

    def test_dynamic_xor_rotate_requires_nonzero_count_proof(self):
        ir = SemanticIR()
        value = ir.input(32, "value")
        count = ir.input(32, "count")
        inv = ir.make("SUB", 32, (ir.const(32, 32), count))
        root = ir.make("XOR", 32, (ir.make("SHL", 32, (value, count)), ir.make("LSHR", 32, (value, inv))))
        semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[root].op, "XOR")

    def test_relation_recovery_accepts_noninvertible_power_of_two_coefficients(self):
        ir = SemanticIR()
        x = ir.input(8, "x")
        first = ir.make("MUL", 8, (ir.const(8, 2), x))
        second = ir.make("MUL", 8, (ir.const(8, 6), x))
        ir.roots.update((first, second))
        report = semantic_recovery_pipeline(ir)
        self.assertTrue(any(row.get("relation") == "V2=K*V1+C" and row["coefficient"] == 3
                            for row in report["affine_relations"]))

    def test_printer_cutoff_is_stable_and_byte_chain_is_serial(self):
        ir = SemanticIR()
        source = ir.input(64, "source")
        current = source
        for _ in range(4):
            current = ir.add("TRUNC8", 8, args=(current,))
        ir.roots.add(current)
        report = semantic_recovery_pipeline(ir)
        self.assertTrue(report["byte_fold_chain_candidates"])
        self.assertEqual(CompactPseudoCPrinter(ir).expr(current, 0), f"v_{current}")
        self.assertNotIn("op_value", CompactPseudoCPrinter(ir).expr(current, 0))


if __name__ == "__main__":
    unittest.main()

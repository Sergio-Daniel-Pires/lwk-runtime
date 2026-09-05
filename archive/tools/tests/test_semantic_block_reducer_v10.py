import unittest

from semantic_block_reducer_v10 import (
    RECOVERY_LEVELS,
    STOP_AFTER,
    SemanticIR,
    MemoryIdentity,
    compact_semantic_row,
    CompactPseudoCPrinter,
    semantic_recovery_pipeline,
)


class SemanticBlockReducerV10Tests(unittest.TestCase):
    def test_rewrite_reindexes_and_counts_root_replacement(self):
        ir = SemanticIR()
        source = ir.input(64, "source")
        alias = ir.add("ZEXT", 64, (source,))
        ir.roots.add(alias)
        self.assertEqual(ir.replace_uses(alias, source), 1)
        self.assertEqual(ir.roots, {source})
        self.assertEqual(ir.replace_uses(alias, source), 0)

    def test_one_operand_mul_is_unsigned_pair_and_imul_stays_modular_mul(self):
        facts = __import__("semantic_block_reducer_v10").FactDB()
        frame = __import__("semantic_block_reducer_v10").V7Frame(1, 1, 0, 1, 0, 0x1000, 0, 3)
        rows = [
            {"idx": 0, "tid": 1, "rip": "0x1000", "mnem": "mul", "ins": "mul rcx",
             "inputs": [{"kind": "reg", "name": "rcx", "width": 64}],
             "written_regs": ["rax", "rdx"], "read_regs": ["rax", "rcx"], "loads": [], "stores": []},
            {"idx": 1, "tid": 1, "rip": "0x1001", "mnem": "ret", "ins": "ret",
             "written_regs": [], "read_regs": [], "inputs": [], "loads": [], "stores": []},
        ]
        lowered, _, _ = __import__("semantic_block_reducer_v10").lower_rows(
            rows, frame, facts, [], [], recovery_level="canonical")
        low = next(n for n in lowered.nodes.values() if n.op == "UMUL_LOW")
        high = next(n for n in lowered.nodes.values() if n.op == "UMUL_HIGH")
        self.assertEqual(low.metadata["pair_id"], high.metadata["pair_id"])
        self.assertEqual(low.metadata["pair_nodes"], [low.id, high.id])

        ir = SemanticIR()
        x = ir.input(32, "x")
        self.assertEqual(ir.make("MUL", 32, (x, ir.const(32, 3))),
                         ir.make("MUL", 32, (ir.const(32, 3), x)))

    def test_memory_identity_metadata_and_pointer_cast_are_preserved(self):
        ir = SemanticIR()
        address = ir.add("ADDR_FRAME", 64, memory_identity=MemoryIdentity("FRAME_LOCAL", 1, 8))
        integer_use = ir.make("XOR", 64, (address, ir.const(64, 1)))
        self.assertIn("PTR_TO_INT", {ir.nodes[arg].op for arg in ir.nodes[integer_use].args})

        row = {"inputs": [{"kind": "mem", "ea": "0x4000", "size": 8, "width": 64,
                            "segment": "gs", "offset": 0x18, "base": "gs"}],
               "loads": [], "pre_regs": {}}
        from semantic_block_reducer_v10 import MemorySSA
        memssa = MemorySSA(ir, 1)
        node = memssa.load(row, row["inputs"][0], 64, 0, 0x1000, 1, None)
        self.assertEqual(ir.nodes[node].metadata["segment"], "gs")

    def test_bool_flag_consumers_are_rewired_to_predicate(self):
        ir = SemanticIR()
        value = ir.input(64, "value")
        flags = ir.add("FLAGS_BITTEST", 1, (value, ir.const(8, 2)))
        wrapped = ir.add("BOOL", 1, (flags,))
        consumer = ir.add("XOR", 1, (wrapped, ir.input(1, "other")))
        ir.roots.add(consumer)
        semantic_recovery_pipeline(ir)
        self.assertEqual(ir.nodes[consumer].args[0], ir.nodes[flags].metadata["predicate_node"])

    def test_manual_state_semantics_are_structural_and_proof_aware(self):
        # These are the four manually recovered sites.  The test deliberately
        # varies only the SemIR shape, so the reducer cannot key on a RIP.
        cases = ((0x142CF4066, "bt"), (0x142D2B638, "test_bit"),
                 (0x142CFADD6, "test_zero"), (0x142D469EC, "cmp_zero"))
        for rip, form in cases:
            ir = SemanticIR()
            if form == "bt":
                value = ir.input(64, "state", proof="TRACE_CORROBORATED")
                flags = ir.add("FLAGS_BITTEST", 1, (value, ir.const(8, 3)),
                               origin_rips=(rip,), text="bt state, 3")
            elif form == "test_bit":
                value = ir.input(64, "state", proof="TRACE_CORROBORATED")
                masked = ir.make("AND", 64, (value, ir.const(64, 1 << 3)))
                flags = ir.add("FLAGS", 1, (masked, ir.const(64, 0)),
                               origin_rips=(rip,), text="test state, 8")
            else:
                value = ir.input(64, "state", proof="TRACE_CORROBORATED")
                flags = ir.add("FLAGS", 1, (value, value), origin_rips=(rip,),
                               text=f"{form} state, state")
            jcc = ir.add("JCC", 1, (flags,), origin_rips=(rip + 1,), text="jne 0x10")
            ir.roots.add(jcc)
            meta = semantic_recovery_pipeline(ir)
            kinds = {item["kind"] for item in meta["state_predicates"]}
            self.assertIn("BIT_TEST_PREDICATE" if form in {"bt", "test_bit"} else "ZERO_TEST_PREDICATE", kinds)
            self.assertTrue(all(item["proof"] == "TRACE_CORROBORATED" for item in meta["state_predicates"]))

    def test_trace_proven_frame_slot_bit_is_preserved_as_bit_test(self):
        ir = SemanticIR()
        frame_c0 = ir.const(64, 0x18, proof="STATIC_PROVEN")
        ir.nodes[frame_c0].text = "FRAME[C0]"
        flags = ir.add("FLAGS_BITTEST", 1, (frame_c0, ir.const(8, 3)),
                       proof="STATIC_PROVEN", metadata={"frame_slot": "C0"})
        branch = ir.add("JCC", 1, (flags,), text="jne 0x20")
        ir.roots.add(branch)
        meta = semantic_recovery_pipeline(ir)
        pred = next(x for x in meta["state_predicates"] if x["kind"] == "BIT_TEST_PREDICATE")
        self.assertEqual(pred["bit"], 3)
        self.assertEqual(ir.const_value(pred["inputs"][0]), 0x18)
        self.assertIn("BIT_TEST", CompactPseudoCPrinter(ir).expr(pred["node"]))

    def test_stage_options_are_explicit_and_defaultable(self):
        self.assertEqual(RECOVERY_LEVELS, ("none", "canonical", "predicates", "templates", "full"))
        self.assertEqual(STOP_AFTER, ("rows", "lower", "canonical", "predicates", "templates", "render"))

    def test_interned_provenance_is_bounded_without_losing_node_identity(self):
        ir = SemanticIR()
        left = ir.input(64, "left")
        right = ir.input(64, "right")
        for index in range(100):
            ir.make("XOR", 64, (left, right), origin_rips=(0x1000 + index,),
                    origin_indices=((7, index),))
        node = ir.nodes[next(iter(ir._value_cache.values()))]
        self.assertLessEqual(len(node.origin_rips), 8)
        self.assertLessEqual(len(node.origin_indices), 8)
        summary = node.metadata["provenance_origin_rips_summary"]
        self.assertEqual(summary["count"], 100)
        self.assertLessEqual(len(summary["sample"]), 8)

    def test_compact_row_preserves_lowering_inputs_and_drops_snapshots(self):
        row = {
            "idx": 7,
            "tid": 9,
            "rip": "0x1000",
            "ins": "mov rax, [rsp+8]",
            "mnem": "mov",
            "inputs": [{"kind": "mem", "ea": "0x2008", "width": 64, "size": 8, "snapshot": {"huge": True}}],
            "loads": [{"ea": "0x2008", "size": 8, "value": "1", "provenance": [1, 2, 3]}],
            "stores": [],
            "written_regs": ["rax"],
            "read_regs": [],
            "changed_regs": {"rax": {"old": "0", "new": "1"}},
            "pre_regs": {"rsp": "0x2000", "rax": "0", "snapshot": "drop"},
            "validation": {"registers_ok": True, "stores_ok": True, "flags_ok": True, "trace": "drop"},
            "raw": "drop",
            "register_snapshot": {"all": "drop"},
        }

        compact = compact_semantic_row(row)
        self.assertEqual(compact["inputs"], [{"kind": "mem", "ea": "0x2008", "width": 64, "size": 8}])
        self.assertEqual(compact["loads"], [{"ea": "0x2008", "size": 8, "value": "1"}])
        self.assertEqual(compact["pre_regs"], {"rsp": "0x2000"})
        self.assertEqual(compact["validation"], {"registers_ok": True, "stores_ok": True, "flags_ok": True})
        self.assertNotIn("raw", compact)
        self.assertNotIn("register_snapshot", compact)

    def test_compact_printer_names_expensive_shared_values(self):
        ir = SemanticIR()
        x = ir.input(64, "x")
        y = ir.input(64, "y")
        value = ir.make("XOR", 64, (ir.make("ADD", 64, (ir.make("MUL", 64, (ir.make("XOR", 64, (x, y)), y)), ir.const(64, 7))), ir.const(64, 9)))
        ir.roots.add(ir.add("RETURN", 64, args=(value,)))
        ir.roots.add(ir.add("RETURN", 64, args=(value,)))
        printer = CompactPseudoCPrinter(ir)
        self.assertIn(value, printer.shared_value_names)
        text = printer.expr(value)
        self.assertEqual(text, printer.shared_value_names[value])

    def test_small_boolean_has_exact_truth_table_fingerprint(self):
        ir = SemanticIR()
        a = ir.input(1, "a")
        b = ir.input(1, "b")
        root = ir.make("XOR", 1, (a, b))
        meta = semantic_recovery_pipeline(ir)
        self.assertTrue(ir.nodes[root].metadata.get("truth_table_fingerprint"))
        self.assertEqual(ir.nodes[root].metadata["truth_table_bits"], 0b0110)
        self.assertTrue(meta["boolean_truth_tables"])

    def test_bitselect_canonicalizes_or_and_demorgan_and_proven_xor(self):
        for combine in ("OR", "XOR"):
            ir = SemanticIR()
            p, a, b = (ir.input(64, x) for x in ("p", "a", "b"))
            np = ir.make("NOT", 64, (p,))
            left = ir.make("AND", 64, (p, a))
            right = ir.make("AND", 64, (np, b))
            root = ir.make(combine, 64, (left, right))
            self.assertEqual(ir.nodes[root].op, "BITSELECT")
            self.assertEqual(ir.nodes[root].metadata["selector_polarity"], "positive_true")
            if combine == "XOR":
                self.assertEqual(ir.nodes[root].metadata["exclusivity_proof"], "complementary_selector_terms")

        ir = SemanticIR()
        p, a, b = (ir.input(64, x) for x in ("p", "a", "b"))
        expr = ir.make("NOT", 64, (
            ir.make("AND", 64, (
                ir.make("OR", 64, (ir.make("NOT", 64, (p,)), ir.make("NOT", 64, (a,)))),
                ir.make("OR", 64, (p, ir.make("NOT", 64, (b,)))),
            )),
        ))
        self.assertEqual(ir.nodes[expr].op, "BITSELECT")

    def test_xor_without_complementary_selector_is_not_rewritten(self):
        ir = SemanticIR()
        p, q, a, b = (ir.input(64, x) for x in ("p", "q", "a", "b"))
        root = ir.make("XOR", 64, (ir.make("AND", 64, (p, a)), ir.make("AND", 64, (q, b))))
        self.assertEqual(ir.nodes[root].op, "XOR")

    def test_zero_arity_report_keeps_full_consumers_and_source_context(self):
        ir = SemanticIR()
        ir.source_rows = [
            {"idx": 9, "tid": 1, "rip": "0x1000", "ins": "mov rax, rbx", "mnem": "mov"},
            {"idx": 10, "tid": 1, "rip": "0x1001", "ins": "lea rax, [rip+1]", "mnem": "lea", "read_regs": [], "written_regs": ["rax"]},
            {"idx": 11, "tid": 1, "rip": "0x1002", "ins": "test rax, rax", "mnem": "test"},
        ]
        gap = ir.add("ADD", 64, origin_rips=(0x1001,), origin_indices=((1, 10),), text="lea rax, [rip+1]",
                      metadata={"read_regs": [], "writes": []})
        for _ in range(9):
            ir.roots.add(ir.add("RETURN", 64, (gap,)))
        meta = semantic_recovery_pipeline(ir)
        report = meta["zero_arity_gaps"][0]
        self.assertEqual(len(report["consumers"]), 9)
        self.assertEqual(report["source_row"]["idx"], 10)
        self.assertEqual(report["previous_row"]["idx"], 9)
        self.assertEqual(report["next_row"]["idx"], 11)

    def test_zero_arity_report_deduplicates_logical_source_rip(self):
        ir = SemanticIR()
        ir.source_rows = [{"idx": i, "tid": 1, "rip": hex(0x2000 + i), "ins": "lea rax, [rip+1]", "mnem": "lea"} for i in range(3)]
        gaps = [ir.add("ADD", 64, origin_rips=(0x2001,), origin_indices=((1, 1),), text="lea rax, [rip+1]") for _ in range(2)]
        for node in gaps:
            ir.roots.add(ir.add("RETURN", 64, (node,)))
        meta = semantic_recovery_pipeline(ir)
        self.assertEqual(len(meta["zero_arity_gaps"]), 1)
        report = meta["zero_arity_gaps"][0]
        self.assertEqual(report["occurrence_count"], 2)
        self.assertLessEqual(len(report["consumer_samples"]), 16)
        self.assertIn("source_row", report)

    def test_state_analyzer_candidate_is_neutral_and_exposes_packed_views(self):
        ir = SemanticIR()
        hub = ir.input(64, "state")
        ir.make("TRUNC32", 32, (hub,))
        selects = []
        for index in range(8):
            pred = ir.input(1, f"pred{index}")
            value = ir.make("SELECT", 64, (hub, hub, pred), metadata={"predicate_polarity": "true_selects_source"})
            selects.append(value)
        for index, value in enumerate(selects[:2]):
            mem = ir.add("MEMDEF", 64, (value,), memory_identity=MemoryIdentity("FRAME_LOCAL", 3, index))
            ir.roots.add(mem)
        meta = semantic_recovery_pipeline(ir)
        self.assertEqual(len(meta["state_analyzer_candidates"]), 1)
        candidate = meta["state_analyzer_candidates"][0]
        self.assertEqual(candidate["counts"]["selects"], 8)
        self.assertEqual(len(candidate["select_consumers"]), 8)
        self.assertLessEqual(max(map(len, candidate["samples"].values())), 16)
        self.assertTrue(candidate["fingerprints"]["selects"])


if __name__ == "__main__":
    unittest.main()

import unittest
from pathlib import Path

from trace_provenance_v4_1 import Constness, Provenance, audit_address_operand, load_trace64_ea_audit


class ConstnessTests(unittest.TestCase):
    def test_address_audit_handles_forms_and_signed_displacements(self):
        step = type("Step", (), {"regs": {
            "rax": 0x1000, "rcx": 3, "rsp": 0xFFFFFFFFFFFFFFF0,
        }})()

        self.assertEqual(audit_address_operand("[rax]", step)["modeled_ea"], 0x1000)
        self.assertEqual(audit_address_operand("[rax+0x20]", step)["modeled_ea"], 0x1020)
        self.assertEqual(audit_address_operand("[rax-0x20]", step)["modeled_ea"], 0xFE0)
        self.assertEqual(audit_address_operand("[rax+rcx*4+0x30]", step)["modeled_ea"], 0x103C)
        self.assertEqual(audit_address_operand("[rsp+0x30]", step)["modeled_ea"], 0x20)

    def test_register_alias_reads_use_bit_offsets(self):
        prov = Provenance()
        prov.reg_value["rax"] = 0x1122334455667788
        origin = prov.const(prov.reg_value["rax"], None)
        prov.reg_origin["rax"] = origin

        self.assertEqual(prov.read_reg("al", None)[0], 0x88)
        self.assertEqual(prov.read_reg("ah", None)[0], 0x77)
        self.assertEqual(prov.read_reg("ax", None)[0], 0x7788)
        self.assertEqual(prov.read_reg("eax", None)[0], 0x55667788)

    def test_partial_writes_preserve_parent_and_provenance(self):
        prov = Provenance()
        old_value = 0x1122334455667788
        prov.reg_value["rax"] = old_value
        old_node = prov.const(old_value, None)
        prov.reg_origin["rax"] = old_node
        step = type("Step", (), {"ins": "mov ah, 0x12", "idx": 1, "rip": 0x200})()

        source = prov.const(0x12, step)
        prov.write_reg("ah", 0x12, source, step)

        self.assertEqual(prov.reg_value["rax"], 0x1122334455661288)
        self.assertEqual(prov.nodes[prov.reg_origin["rax"]].kind, "PARTIAL_WRITE")
        self.assertEqual(prov.nodes[prov.reg_origin["rax"]].deps, [old_node, source])

    def test_eax_write_zero_extends_parent(self):
        prov = Provenance()
        prov.reg_value["rax"] = 0xFFFFFFFFFFFFFFFF
        old_node = prov.const(prov.reg_value["rax"], None)
        prov.reg_origin["rax"] = old_node
        step = type("Step", (), {"ins": "mov eax, 1", "idx": 1, "rip": 0x200})()
        source = prov.const(1, step)

        prov.write_reg("eax", 1, source, step)

        self.assertEqual(prov.reg_value["rax"], 1)
        self.assertEqual(prov.reg_origin["rax"], source)

    def test_movzx_from_ah_uses_extracted_value(self):
        prov = Provenance()
        prov.reg_value["rax"] = 0x1122334455667788
        prov.reg_origin["rax"] = prov.const(prov.reg_value["rax"], None)
        step = type("Step", (), {"ins": "movzx ecx, ah", "idx": 1, "rip": 0x200})()

        prov.process_instruction(step)

        self.assertEqual(prov.reg_value["rcx"], 0x77)

    def test_immediate_lea_has_explicit_constant_dependency(self):
        prov = Provenance()
        step = type("Step", (), {"ins": "lea rcx, [0x1000]", "idx": 1, "rip": 0x200})()
        prov.process_instruction(step)
        root = prov.origin_for_reg("rcx")

        proof = prov.classify_constness(root)

        self.assertEqual(proof.status, Constness.CONSTANT)
        self.assertEqual(proof.value, 0x1000)
        self.assertTrue(proof.constant_closed)
        self.assertEqual(proof.blockers, [])

    def test_all_constant_leaves_are_constant_closed(self):
        prov = Provenance()
        left = prov.const(0x10, None)
        right = prov.const(0x20, None)
        root = prov.new_node("ADD", "add", None, 0x30, [left, right])

        proof = prov.classify_constness(root)

        self.assertEqual(proof.status, Constness.CONSTANT)
        self.assertEqual(proof.value, 0x30)
        self.assertTrue(proof.constant_closed)
        self.assertEqual(len(proof.inputs), 0)
        self.assertEqual(len(proof.unknowns), 0)

    def test_input_leaf_is_not_claimed_constant(self):
        prov = Provenance()
        input_node = prov.new_node("INPUT_REG", "rax input", None, 7, [])
        root = prov.new_node("XOR", "xor", None, 0, [input_node, input_node])

        proof = prov.classify_constness(root)

        self.assertEqual(proof.status, Constness.INPUT_DEPENDENT)
        self.assertIsNone(proof.value)
        self.assertFalse(proof.constant_closed)
        self.assertEqual(proof.inputs, [input_node])
        self.assertEqual(proof.input_sensitivity["syntactic_inputs"], 1)
        self.assertEqual(proof.input_sensitivity["cancelled_inputs"], [])
        self.assertEqual(proof.input_sensitivity["status"], "UNPROVEN")

    def test_observed_leaf_is_a_proof_blocker(self):
        prov = Provenance()
        observed = prov.new_node(
            "OBSERVED_REG_CHANGE", "rcx observed change", None, 1, []
        )
        root = prov.new_node("MOV", "mov", None, 1, [observed])

        proof = prov.classify_constness(root)

        self.assertEqual(proof.status, Constness.UNKNOWN)
        self.assertEqual(proof.unknowns, [observed])
        self.assertIn("unknown/observed", proof.reason)
        self.assertEqual(len(proof.blockers), 1)
        self.assertEqual(proof.blockers[0].node, observed)
        self.assertEqual(proof.blockers[0].first_consumer, root)
        self.assertEqual(proof.blockers[0].consumer_count, 1)

    def test_register_audit_normalizes_rsp_relative_values(self):
        prov = Provenance()
        sample = {
            "idx": 10, "rip": 0x300, "instruction": "mov r9, r11",
            "model_before": 0, "trace_before": 0,
            "model_after": 0xAADE3C1CF0, "trace_after": 0x873FFE0C00,
            "after_match": False, "before_match": True,
            "origin_before": None, "origin_after": None,
        }
        rsp = {
            "idx": 10, "rip": 0x300, "instruction": "mov r9, r11",
            "model_before": 0, "trace_before": 0,
            "model_after": 0xAADE3C1728, "trace_after": 0x873FFE0638,
            "after_match": False, "before_match": True,
            "origin_before": None, "origin_after": None,
        }
        prov.trace_register_audit["r9"].append(sample)
        prov.trace_register_audit["rsp"].append(rsp)

        audit = prov.audit_register_divergence("r9", 0x400)

        self.assertFalse(audit["comparison"]["absolute_match"])
        self.assertTrue(audit["comparison"]["relative_match"])
        self.assertEqual(audit["comparison"]["classification"], "STACK_RELATIVE_EQUIVALENT")

    def test_trace_flags_select_observed_cmov_path(self):
        prov = Provenance()
        prov.reg_value.update({"rsi": 1, "rcx": 2})
        prov.reg_origin["rsi"] = prov.const(1, None)
        prov.reg_origin["rcx"] = prov.const(2, None)
        prov.trace64_current_record = {
            "rflags_pre": 0x202,
            "flags_pre": {"zf": 0},
        }
        step = type("Step", (), {"ins": "cmovnz rsi, rcx", "idx": 1, "rip": 0x300})()

        prov.process_instruction(step)

        self.assertEqual(prov.reg_value["rsi"], 2)
        node = prov.nodes[prov.reg_origin["rsi"]]
        self.assertEqual(node.kind, "CMOVNZ")
        self.assertEqual(node.metadata["predicate_source"], "TRACE64")
        self.assertEqual(node.metadata["predicate_proof"], "TRACE_ONLY")
        self.assertEqual(node.metadata["scope"], "OBSERVED_PATH")

    def test_memory_audit_matches_rsp_relative_identity(self):
        index = load_trace64_ea_audit(
            Path("out/triton_trace64_full/semantic_events.jsonl"), max_idx=8771
        )
        record = index[(0x142F840BC, "cmovnersi,qwordptr[rsp+0x88]")][0]
        prov = Provenance()
        prov.trace64_current_record = record
        step = type("Step", (), {
            "regs": {"rsp": 0xAADE3C16C8},
            "tid": None,
        })()

        audit = prov.trace_memory_access(0xAADE3C1750, step)

        self.assertIsNotNone(audit)
        self.assertEqual(audit["provenance"]["status"], "UNIQUE_REACHING_DEF")


if __name__ == "__main__":
    unittest.main()

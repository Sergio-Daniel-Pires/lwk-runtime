import unittest

from audit_live_on_entry_v23 import TraceIndex, audit_blockers, classify_observations, merge_observations


def event(idx, rip, *, rsp=0x1000, post_rsp=None, memory=None, ins="mov rax, [rsp+8]", tid=0):
    return {
        "idx": idx, "tid": tid, "rip": f"{rip:X}", "ins": ins,
        "pre_regs": {"rsp": f"{rsp:X}"},
        "post_regs": {"rsp": f"{(rsp if post_rsp is None else post_rsp):X}"},
        "memory": memory or [],
    }


class LiveOnEntryAuditTests(unittest.TestCase):
    def test_writer_before_window_is_not_true_input(self):
        events = [
            event(1, 0x100, memory=[{"ea": "1008", "size": 8, "access": "write", "new": "1234"}], ins="mov [rsp+8], rax"),
            event(10, 0x200, memory=[{"ea": "1008", "size": 8, "access": "read", "old": "1234"}]),
        ]
        audit = {
            "idx": 10, "rip": 0x200, "instruction": "mov rax, [rsp+8]",
            "modeled_ea": 0x2008, "trace_rsp": 0x1000,
            "observed_accesses": [{"address": 0x1008, "size": 8, "kind": "read", "old": 0x1234}],
            "source_operand": "qword ptr [rsp+8]",
        }
        item = audit_blockers([{"cause_class": "MEMORY_VALUE_PROVENANCE_GAP", "address_audit": audit}], TraceIndex(events, start_idx=5), None, None)[0]
        self.assertEqual(item["origin"], "WRITER_BEFORE_WINDOW")
        self.assertEqual(item["identity"], "RSP_REL(+0x8)")
        self.assertEqual(item["memoryssa"], "LIVE_ON_ENTRY")

    def test_no_writer_global_memory_is_not_stack_input(self):
        events = [event(10, 0x200, rsp=0x1000, memory=[{"ea": "900000", "size": 8, "access": "read", "old": "AB"}], ins="mov rax, [rcx]")]
        audit = {
            "idx": 10, "rip": 0x200, "instruction": "mov rax, [rcx]",
            "modeled_ea": 0x900000, "trace_rsp": 0x1000,
            "observed_accesses": [{"address": 0x900000, "size": 8, "kind": "read", "old": 0xAB}],
            "source_operand": "qword ptr [rcx]",
        }
        item = audit_blockers([{"cause_class": "MEMORY_VALUE_PROVENANCE_GAP", "address_audit": audit}], TraceIndex(events), None, None)[0]
        self.assertEqual(item["origin"], "NO_WRITER_IN_TRACE")
        self.assertEqual(item["identity_kind"], "ABSOLUTE")

    def test_repeated_identity_reports_stability(self):
        events = [
            event(10, 0x200, memory=[{"ea": "1008", "size": 8, "access": "read", "old": "AB"}]),
            event(20, 0x200, memory=[{"ea": "1008", "size": 8, "access": "read", "old": "AB"}]),
        ]
        audits = [{
            "idx": idx, "rip": 0x200, "instruction": "mov rax, [rsp+8]",
            "modeled_ea": 0x2008, "trace_rsp": 0x1000,
            "observed_accesses": [{"address": 0x1008, "size": 8, "kind": "read", "old": 0xAB}],
            "source_operand": "qword ptr [rsp+8]",
        } for idx in (10, 20)]
        items = audit_blockers([{"cause_class": "MEMORY_VALUE_PROVENANCE_GAP", "address_audit": audit} for audit in audits], TraceIndex(events), None, None)
        merged = merge_observations(items, TraceIndex(events))
        self.assertEqual(len(merged), 1)
        self.assertTrue(merged[0]["stable_across_hits"])
        self.assertEqual(merged[0]["reads"], 2)

    def test_frame_boundary_is_recorded_on_rsp_adjustment(self):
        events = [
            event(0, 0x80, rsp=0x1800, ins="nop"),
            event(1, 0x100, rsp=0x1800, post_rsp=0x1000, ins="sub rsp, 0x800"),
            event(2, 0x200, rsp=0x1000, post_rsp=0x1000,
                  memory=[{"ea": "1648", "size": 8, "access": "read", "old": "AB"}]),
        ]
        boundaries = TraceIndex(events).frame_boundaries[0]
        self.assertEqual(boundaries[-1]["idx"], 1)

    def test_static_image_observation_becomes_const_fact(self):
        item = classify_observations([{
            "origin": "STATIC_IMAGE_CANDIDATE",
            "identity": "IMAGE_REL(+0x10)",
            "value_observed": "000000000000000F",
            "stable_across_hits": True,
        }])[0]
        self.assertEqual(item["classification"], "CONST")
        self.assertEqual(item["proof"], "STATIC_PROVEN")
        self.assertEqual(item["fact_value"], "000000000000000F")

    def test_stack_observation_becomes_input_not_const(self):
        item = classify_observations([{
            "origin": "TRACE_ENTRY_STACK",
            "identity": "RSP_REL(+0x648)",
            "value_observed": "00007FF7059F8970",
            "stable_across_hits": True,
        }])[0]
        self.assertEqual(item["classification"], "INPUT")
        self.assertEqual(item["fact_kind"], "INPUT")
        self.assertIsNone(item["fact_value"])


if __name__ == "__main__":
    unittest.main()

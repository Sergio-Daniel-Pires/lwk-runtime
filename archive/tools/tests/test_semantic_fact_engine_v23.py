import unittest

from semantic_fact_engine_v23 import (
    FactKind,
    IndirectTargetResolver,
    ProofLevel,
    ResolvedTarget,
    SemanticFactEngine,
)


class SemanticFactEngineTests(unittest.TestCase):
    def test_phase15i_imports_const_and_stack_input(self):
        engine = SemanticFactEngine()
        imported = engine.ingest_phase15i_report({"observations": [
            {"fact_kind": "CONST", "fact_subject": "IMAGE_REL(+0x10)",
             "fact_value": "000000000000000F", "reader_rip": "0000000140000100",
             "reads": 1, "origin": "STATIC_IMAGE_CANDIDATE", "ea_absolute": "140000010"},
            {"fact_kind": "INPUT", "fact_subject": "RSP_REL(+0x648)",
             "value_observed": "00007FF7059F8970", "reads": 1,
             "origin": "TRACE_ENTRY_STACK"},
        ]})
        self.assertEqual(imported, 2)
        self.assertEqual(engine.best(FactKind.CONST, "IMAGE_REL(+0x10)").value, 0xF)
        self.assertIsNone(engine.best(FactKind.INPUT, "RSP_REL(+0x648)").value)
        facts = engine.facts_snapshot()
        self.assertEqual({fact["kind"] for fact in facts}, {"CONST", "INPUT"})

    def test_phase15i_imports_legacy_report_shape(self):
        engine = SemanticFactEngine()
        imported = engine.ingest_phase15i_report({"observations": [
            {"origin": "STATIC_IMAGE_CANDIDATE", "identity": "IMAGE_REL(+0x10)",
             "value_observed": "000000000000000F", "stable_across_hits": True},
            {"origin": "TRACE_ENTRY_STACK", "identity": "RSP_REL(+0x648)",
             "value_observed": "00007FF7059F8970"},
        ]})
        self.assertEqual(imported, 2)
        self.assertEqual(engine.best(FactKind.CONST, "IMAGE_REL(+0x10)").value, 0xF)
        self.assertIsNone(engine.best(FactKind.INPUT, "RSP_REL(+0x648)").value)
    def test_input_fact_is_not_patch_authorized(self):
        engine = SemanticFactEngine()
        engine.add_fact(FactKind.INPUT, "RSP_REL(+0x648)", None,
                        ProofLevel.TRACE_ONLY, "phase15i")
        self.assertIsNotNone(engine.best(FactKind.INPUT, "RSP_REL(+0x648)"))
        self.assertFalse(engine.can_authorize_patch(
            engine.best(FactKind.INPUT, "RSP_REL(+0x648)")))
    def test_conflicting_values_are_not_selected(self):
        engine = SemanticFactEngine()
        engine.add_fact(FactKind.CONST, "rax@0x100", 1,
                        ProofLevel.TRACE_ONLY, "trace-a")
        engine.add_fact(FactKind.CONST, "rax@0x100", 2,
                        ProofLevel.STATIC_PROVEN, "static-b")

        self.assertIsNone(engine.best(FactKind.CONST, "rax@0x100"))
        self.assertEqual(len(engine.conflicts()), 1)
        self.assertFalse(engine.can_authorize_patch(None))

    def test_strongest_nonconflicting_fact_is_selected(self):
        engine = SemanticFactEngine()
        engine.add_fact(FactKind.TARGET, "rax@0x200", 0x1234,
                        ProofLevel.TRACE_ONLY, "trace")
        engine.add_fact(FactKind.TARGET, "rax@0x200", 0x1234,
                        ProofLevel.ALGEBRAIC_PROVEN, "identity")

        fact = engine.best(FactKind.TARGET, "rax@0x200")
        self.assertEqual(fact.proof, ProofLevel.ALGEBRAIC_PROVEN)
        self.assertTrue(engine.can_authorize_patch(fact))

    def test_resolver_uses_cascade_order(self):
        engine = SemanticFactEngine()
        resolver = IndirectTargetResolver(engine)
        target = resolver.resolve(
            0x300,
            subject="rax@0x300",
            expression=lambda: ResolvedTarget(
                0x300, 0x400, "rax = base + disp", "wrong", ProofLevel.STATIC_PROVEN
            ),
            dynamic=lambda: ResolvedTarget(
                0x300, 0x500, "next-rip", "wrong", ProofLevel.TRACE_ONLY, 4
            ),
        )

        self.assertEqual(target.target, 0x400)
        self.assertEqual(target.method, "expression")

    def test_trace_only_target_never_authorizes_patch(self):
        engine = SemanticFactEngine()
        engine.add_fact(FactKind.TARGET, "rax@0x400", 0x500,
                        ProofLevel.TRACE_CORROBORATED, "trace", hits=8)
        target = IndirectTargetResolver(engine).resolve(
            0x400, subject="rax@0x400"
        )

        self.assertEqual(target.target, 0x500)
        self.assertFalse(engine.can_authorize_patch(
            engine.best(FactKind.TARGET, "rax@0x400")
        ))


if __name__ == "__main__":
    unittest.main()

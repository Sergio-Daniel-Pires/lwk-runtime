import unittest

from trace_provenance_v5_trace64 import Prov, cmov_predicate


class Trace64MemorySemanticsTests(unittest.TestCase):
    def test_cmov_condition_uses_x86_flag_polarity(self):
        self.assertFalse(cmov_predicate("cmovne", {"zf": 1}))
        self.assertTrue(cmov_predicate("cmovne", {"zf": 0}))
        self.assertTrue(cmov_predicate("cmove", {"zf": 1}))

    def test_pure_store_old_data_is_not_an_external_input(self):
        prov = Prov()
        prov.apply_event({
            "idx": 1,
            "tid": 7,
            "rip": "0000000143284AEC",
            "ins": "mov qword ptr [rsp+0x68], rbp",
            "mnem": "mov",
            "pre_regs": {"rbp": "0000000000000042", "rsp": "0000000000001000"},
            "inputs": [{"kind": "reg", "name": "rbp"}],
            "read_regs": ["rbp"],
            "memory": [{
                "ea": "0000000000001068",
                "size": 8,
                "access": "write",
                "old": "0000000000000006",
            }],
            "stores": [{
                "ea": "0000000000001068",
                "size": 8,
                "new": "0000000000000042",
            }],
        })

        self.assertFalse(any(node.kind == "EXTERNAL_MEM_INPUT"
                             for node in prov.nodes))
        self.assertEqual(sum(node.kind == "MEM_WRITE" for node in prov.nodes), 1)
        self.assertIn("STORE_SOURCE rbp", next(
            node.text for node in prov.nodes if node.kind == "MEM_WRITE"))

    def test_bit_and_flag_producers_are_ssa_nodes(self):
        prov = Prov()
        base = {
            "tid": 7,
            "pre_regs": {"r15": "0000000000000001", "rdx": "0"},
            "flags_pre": {"cf": 0, "pf": 0, "af": 0, "zf": 0, "sf": 0, "of": 0},
            "rflags_pre": "0000000000000002",
        }
        bt = dict(base, idx=1, rip="100", ins="bt r15, 0x0", mnem="bt",
                  inputs=[{"kind": "reg", "name": "r15"}, {"kind": "imm", "value": "0"}],
                  read_regs=["r15"], written_regs=[],
                  flags_post={"cf": 1, "pf": 0, "af": 0, "zf": 0, "sf": 0, "of": 0},
                  rflags_post="0000000000000003", post_regs=base["pre_regs"], changed_regs={})
        prov.apply_event(bt)
        setae = dict(base, idx=2, rip="101", ins="setae dl", mnem="setae",
                     inputs=[], read_regs=[], written_regs=[], flags_post=bt["flags_post"],
                     rflags_post=bt["rflags_post"], post_regs=base["pre_regs"],
                     changed_regs={"rdx": {"new": "0"}})
        prov.apply_event(setae)
        cf_nodes = [n for n in prov.nodes if n.kind == "FLAG_WRITE" and n.text.startswith("CF")]
        self.assertTrue(any("bit(r15, 0x0)" in n.text for n in cf_nodes))
        self.assertIsNotNone(prov.flag_node(setae, "cf"))


if __name__ == "__main__":
    unittest.main()

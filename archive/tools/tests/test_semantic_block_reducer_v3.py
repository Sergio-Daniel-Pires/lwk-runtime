import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "pseudo-v3"


class SemanticBlockReducerV3Tests(unittest.TestCase):
    def test_scale_batch_and_boundaries_are_reported(self):
        index = (OUT / "INDEX.md").read_text(encoding="utf-8")
        self.assertIn("Trace instructions: 678955", index)
        self.assertIn("Status: `REGION_PATH_CLOSED`", index)
        self.assertIn("Dynamic blocks: `81`", index)
        self.assertIn("opaque_helpers | 0", index)

    def test_helpers_are_explicit_and_selector_is_expanded(self):
        helpers = (OUT / "semantic_helpers.h").read_text(encoding="utf-8")
        self.assertIn("inv_extract2", helpers)
        self.assertIn("(~(x >> n)) & 3", helpers)
        source = next(OUT.glob("region_*.c")).read_text(encoding="utf-8")
        self.assertIn("selector = inv_extract2(table_value, 15)", source)
        self.assertNotIn("predicate_mix(", source)
        self.assertNotIn("indirect_target_anchor(", source)
        self.assertNotIn("target_store_value(", source)


if __name__ == "__main__":
    unittest.main()

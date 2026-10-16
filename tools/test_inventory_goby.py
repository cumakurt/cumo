"""Consistency checks for the inert catalog, source mapping and preservation."""
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class InventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = json.loads((ROOT / "cumo/docs/reference/goby-windows-inventory.json").read_text())
        cls.catalog = json.loads((ROOT / "cumo/resources/goby-windows-rules.json").read_text())

    def test_every_supplied_external_example_has_one_source_record(self):
        actual = {str(x.relative_to(ROOT)) for x in (ROOT / "goby/golib/exploits").rglob("*")
                  if x.is_file() and x.suffix in (".go", ".json", ".poc")}
        recorded = [x["source"] for x in self.inventory["examples"] if x["kind"] != "engine_json"]
        self.assertEqual(actual, set(recorded))
        self.assertEqual(len(actual), len(recorded))

    def test_embedded_json_byte_ranges_and_all_catalog_correspondences(self):
        data = (ROOT / "goby/golib/goby-cmd.exe").read_bytes()
        self.assertEqual(self.catalog["count"], len(self.catalog["rules"]))
        for row in self.inventory["examples"]:
            if row["kind"] == "engine_json":
                raw = data[row["native_byte_offset"]:row["native_byte_offset"] + row["bytes"]]
                self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(json.loads(raw), self.catalog["rules"][row["catalog_index"]])
            if "catalog_index" in row:
                self.assertEqual(row["name"], self.catalog["rules"][row["catalog_index"]].get("Name", ""))

    def test_safe_subset_ids_exist_and_never_claim_original_execution(self):
        rules = json.loads((ROOT / "cumo/resources/exposure-rules.json").read_text())
        ids = {r["id"] for r in rules}
        for row in self.inventory["examples"]:
            self.assertFalse(row["execution_verified"])
            self.assertTrue(set(row["cumo_rule_ids"]) <= ids)
            if row["cumo_rule_ids"]:
                self.assertIn("SAFE_SUBSET_NOT_ORIGINAL_POC_PARITY", row["reason_codes"])
            if row["kind"] == "opaque_poc":
                self.assertEqual("opaque_not_portable", row["status"])
                self.assertNotIn("catalog_index", row)

    def test_source_distribution_matches_recorded_sha256_manifest(self):
        manifest = json.loads((ROOT / "cumo/docs/reference/goby-windows-manifest.json").read_text())
        actual = {str(p.relative_to(ROOT)) for p in (ROOT / "goby").rglob("*") if p.is_file()}
        self.assertEqual(actual, {x["path"] for x in manifest["files"]})
        for row in manifest["files"]:
            data = (ROOT / row["path"]).read_bytes()
            self.assertEqual(len(data), row["bytes"])
            self.assertEqual(hashlib.sha256(data).hexdigest(), row["sha256"])

    def test_typed_phase_statuses_match_actual_preflight_evidence(self):
        coverage = json.loads((ROOT / "cumo/docs/reference/rust-phase-coverage.json").read_text())
        phases = {row["catalog_index"]: row for row in coverage["rules"]}
        self.assertEqual(len(phases), self.catalog["count"])
        for row in self.inventory["examples"]:
            if "catalog_index" not in row:
                continue
            phase = phases[row["catalog_index"]]
            self.assertEqual(phase["id"], row["rust_rule_id"])
            for name in ("scan", "exploit"):
                problems = phase[name + "_problems"]
                self.assertEqual(problems, row["rust_" + name + "_problems"])
                self.assertEqual(bool(problems), row["rust_" + name + "_status"] == "unsupported_with_reasons")


if __name__ == "__main__":
    unittest.main()

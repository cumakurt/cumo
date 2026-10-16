import json
import unittest
from pathlib import Path

import inventory_go_callbacks as callbacks

ROOT = Path(__file__).resolve().parents[2]


class CallbackInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((ROOT / "cumo/docs/reference/goby-go-callback-analysis.json").read_text())
        cls.overlays = json.loads((ROOT / "cumo/resources/goby-go-callback-overrides.json").read_text())

    def test_all_go_sources_have_individual_phase_decisions(self):
        sources = {str(x.relative_to(ROOT)) for x in (ROOT / "goby/golib/exploits/user").glob("*.go")}
        self.assertEqual(sources, {r["source"] for r in self.report["examples"]})
        for row in self.report["examples"]:
            self.assertEqual({"scan", "exploit"}, set(row["phases"]))
            if row["native_scan_required"]:
                self.assertTrue(row.get("scan_steps") or row["scan_problems"])
            if row["native_exploit_required"]:
                self.assertTrue(row["exploit_problems"])

    def test_actual_callback_replaces_metadata_placeholder_without_losing_markers(self):
        row = next(r for r in self.report["examples"] if r["source"].endswith("ACTI_camera_images_File_read.go"))
        step = self.overlays[str(row["catalog_index"])]["scan_steps"][1]
        self.assertEqual("/images/../../../../../../../../etc/passwd", step["Request"]["uri"])
        self.assertEqual("GET", step["Request"]["method"])
        self.assertFalse(step["Request"]["follow_redirect"])
        self.assertEqual([("$code", "200"), ("$body", "root")],
                         [(c["variable"], c["value"]) for c in step["ResponseTest"]["checks"]])

    def test_no_status_constraint_is_invented_for_original_body_only_callback(self):
        row = next(r for r in self.report["examples"] if r["source"].endswith("ShiziyuCms_ApiController.class.php_SQL_injection.go"))
        checks = row["scan_steps"][1]["ResponseTest"]["checks"]
        self.assertEqual(1, len(checks))
        self.assertEqual("$body", checks[0]["variable"])

    def test_dynamic_callbacks_and_broken_sources_never_become_fixed_http_plans(self):
        for filename in ["showDocGo.go", "Tongda_OA_api.ali.php_RCE.go", "Panabit_Panalog_cmdhandle.php_backstage_RCE.go"]:
            row = next(r for r in self.report["examples"] if r["source"].endswith(filename))
            self.assertNotIn("scan_steps", row)
            self.assertTrue(row["scan_problems"])
        broken = next(r for r in self.report["examples"] if r["source"].endswith("Apache Solr Log4j JNDI RCE.go"))
        self.assertIsNone(broken["catalog_index"])

    def test_callback_boundary_parser_ignores_payload_braces_and_comments(self):
        source = 'func(exp *jsonvul.JsonVul) bool { data := "} {"; /* } */ if ok { return true }; return false },\n'
        body = callbacks.callback(source, "exp")
        self.assertTrue(body.endswith("return false "))
        self.assertIn('data := "} {"', body)


if __name__ == "__main__":
    unittest.main()

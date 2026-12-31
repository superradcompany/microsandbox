"""Regression checks for public operation identifiers."""

import importlib.util
import json
from pathlib import Path
import unittest

MODULE_PATH = Path(__file__).with_name("sync-docs-openapi.py")
SPEC = importlib.util.spec_from_file_location("sync_docs_openapi", MODULE_PATH)
sync = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync)


class OperationIdTests(unittest.TestCase):
    def test_resource_ids_are_stable_across_audiences(self):
        for prefix in ("/v1", "/v1/orgs/{slug}"):
            paths = {
                f"{prefix}/sandboxes/{{sandbox_id}}/volumes": {
                    "get": {"operationId": "list_volumes"}
                },
                f"{prefix}/volumes": {"get": {"operationId": "list_volumes"}},
                f"{prefix}/snapshots": {"get": {"operationId": "list"}},
                f"{prefix}/volumes/{{id}}/files": {"get": {"operationId": "list"}},
            }
            sync.qualify_operation_ids(paths)
            ids = [op["operationId"] for ops in paths.values() for op in ops.values()]
            self.assertEqual(ids, ["list_sandbox_volumes", "list_volumes",
                                   "list_snapshots", "list_directory_contents"])
            sync.qualify_operation_ids(paths)
            self.assertEqual(ids, [op["operationId"] for ops in paths.values()
                                   for op in ops.values()])

    def test_unknown_collisions_fail(self):
        with self.assertRaisesRegex(SystemExit, "duplicate operationId.*shared"):
            sync.qualify_operation_ids({
                "/v1/a": {"get": {"operationId": "shared"}},
                "/v1/b": {"get": {"operationId": "shared"}},
            })

    def test_missing_id_fails(self):
        with self.assertRaisesRegex(SystemExit, "missing operationId"):
            sync.qualify_operation_ids({"/v1/a": {"get": {}}})

    def test_checked_in_references_have_unique_ids(self):
        for name in ("openapi.json", "openapi.personal.json"):
            spec = json.loads((sync.REPO / "docs/api-reference" / name).read_text())
            ids = [op["operationId"] for ops in spec["paths"].values()
                   for op in ops.values()]
            self.assertEqual(len(ids), len(set(ids)), name)

    def test_enrich_seo_metadata_disambiguates_audiences(self):
        org_paths = {
            "/v1/events": {
                "get": {"summary": "List audit events", "description": ""}
            }
        }
        personal_paths = {
            "/v1/orgs/{slug}/events": {
                "get": {"summary": "List audit events", "description": ""}
            }
        }
        sync.enrich_seo_metadata(org_paths, "organization")
        sync.enrich_seo_metadata(personal_paths, "personal")

        org_meta = org_paths["/v1/events"]["get"]["x-mint"]["metadata"]
        personal_meta = personal_paths["/v1/orgs/{slug}/events"]["get"]["x-mint"]["metadata"]
        self.assertNotEqual(org_meta["og:title"], personal_meta["og:title"])
        self.assertNotEqual(org_meta["description"], personal_meta["description"])
        self.assertLessEqual(len(org_meta["og:title"]), 60)
        self.assertLessEqual(len(personal_meta["og:title"]), 60)
        self.assertGreaterEqual(len(org_meta["description"]), 70)
        self.assertLessEqual(len(org_meta["description"]), 160)

    def test_checked_in_references_have_complete_unique_seo_metadata(self):
        seen_titles = {}
        seen_descriptions = {}
        for name in ("openapi.json", "openapi.personal.json"):
            spec = json.loads((sync.REPO / "docs/api-reference" / name).read_text())
            for path, ops in spec["paths"].items():
                for method, op in ops.items():
                    if not isinstance(op, dict):
                        continue
                    route = f"{name}:{method.upper()} {path}"
                    self.assertTrue((op.get("description") or "").strip(), f"missing description on {route}")
                    meta = op.get("x-mint", {}).get("metadata", {})
                    title = meta.get("og:title", "")
                    desc = meta.get("description", "")
                    self.assertTrue(title, f"missing og:title on {route}")
                    self.assertLessEqual(len(title), 60, f"title too long ({len(title)}) on {route}: {title}")
                    self.assertGreaterEqual(len(desc), 70, f"meta desc too short ({len(desc)}) on {route}: {desc}")
                    self.assertLessEqual(len(desc), 160, f"meta desc too long ({len(desc)}) on {route}: {desc}")
                    self.assertNotIn(title, seen_titles, f"duplicate title {title!r} on {route} and {seen_titles.get(title)}")
                    self.assertNotIn(desc, seen_descriptions, f"duplicate desc {desc!r} on {route} and {seen_descriptions.get(desc)}")
                    seen_titles[title] = route
                    seen_descriptions[desc] = route


if __name__ == "__main__":
    unittest.main()

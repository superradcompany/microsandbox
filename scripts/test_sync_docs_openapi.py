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
            },
            "/v1/orgs/{slug}/sandboxes/{sandbox_id}": {
                "get": {"summary": "Get a sandbox", "description": ""}
            },
        }
        personal_paths = {
            "/v1/orgs/{slug}/events": {
                "get": {"summary": "List audit events", "description": ""}
            },
            "/v1/users/me": {
                "delete": {
                    "summary": "Delete your account",
                    "description": "Requires password or TOTP confirmation. Blocked if sole owner.",
                }
            },
            "/v1/orgs/{slug}/alerts": {
                "get": {
                    "summary": "Read low-credit alert thresholds and notification preferences",
                    "description": "",
                }
            },
        }
        sync.enrich_seo_metadata(org_paths, "organization")
        sync.enrich_seo_metadata(personal_paths, "personal")

        org_op = org_paths["/v1/events"]["get"]
        sandbox_op = org_paths["/v1/orgs/{slug}/sandboxes/{sandbox_id}"]["get"]
        personal_op = personal_paths["/v1/orgs/{slug}/events"]["get"]
        delete_op = personal_paths["/v1/users/me"]["delete"]
        long_op = personal_paths["/v1/orgs/{slug}/alerts"]["get"]

        self.assertNotEqual(
            org_op["x-mint"]["metadata"]["og:title"],
            personal_op["x-mint"]["metadata"]["og:title"],
        )
        self.assertNotEqual(org_op["description"], personal_op["description"])
        self.assertLessEqual(len(org_op["x-mint"]["metadata"]["og:title"]), 60)
        self.assertLessEqual(len(personal_op["x-mint"]["metadata"]["og:title"]), 60)
        self.assertIn("Microsandbox Cloud API.", org_op["description"])
        self.assertIn("Microsandbox Personal API.", personal_op["description"])
        # Raw OpenAPI `{param}` braces must not leak into MDX-rendered descriptions.
        self.assertNotIn("{", sandbox_op["description"])
        self.assertNotIn("}", sandbox_op["description"])
        # Session-authenticated endpoints must not be mislabeled as PAT-only.
        self.assertIn("Requires password or TOTP confirmation.", delete_op["description"])
        self.assertNotIn("personal access token", delete_op["description"].lower())
        self.assertNotIn("description", delete_op["x-mint"]["metadata"])
        # Trimmed fallback titles must not end on a dangling conjunction/preposition.
        long_title = long_op["x-mint"]["metadata"]["og:title"]
        self.assertLessEqual(len(long_title), 60)
        self.assertFalse(long_title.endswith(" and (Personal API)"))

        # Idempotent across repeated runs.
        snapshot = json.dumps(personal_paths, sort_keys=True)
        sync.enrich_seo_metadata(personal_paths, "personal")
        self.assertEqual(snapshot, json.dumps(personal_paths, sort_keys=True))

        # Missing summaries must fail instead of interpolating raw `{param}` paths.
        with self.assertRaisesRegex(SystemExit, "missing summary"):
            sync.enrich_seo_metadata({"/v1/orgs/{slug}/foo": {"get": {}}}, "personal")

    def test_checked_in_references_have_complete_unique_seo_metadata(self):
        seen_titles = {}
        seen_descriptions = {}
        for name, expected_api in (
            ("openapi.json", "Microsandbox Cloud API."),
            ("openapi.personal.json", "Microsandbox Personal API."),
        ):
            spec = json.loads((sync.REPO / "docs/api-reference" / name).read_text())
            for path, ops in spec["paths"].items():
                for method, op in ops.items():
                    if not isinstance(op, dict):
                        continue
                    route = f"{name}:{method.upper()} {path}"
                    desc = (op.get("description") or "").strip()
                    self.assertTrue(desc, f"missing description on {route}")
                    self.assertTrue(
                        desc.endswith(expected_api),
                        f"description missing API scope on {route}: {desc}",
                    )
                    # Unescaped `{param}` outside code spans gets stripped by Mintlify MDX.
                    self.assertNotRegex(
                        desc,
                        r"/\{[^}]+\}",
                        f"raw OpenAPI path placeholder in description on {route}: {desc}",
                    )
                    meta = op.get("x-mint", {}).get("metadata", {})
                    title = meta.get("og:title", "")
                    self.assertTrue(title, f"missing og:title on {route}")
                    self.assertLessEqual(len(title), 60, f"title too long ({len(title)}) on {route}: {title}")
                    self.assertNotIn("description", meta, f"unexpected x-mint description override on {route}")
                    self.assertNotIn(title, seen_titles, f"duplicate title {title!r} on {route} and {seen_titles.get(title)}")
                    self.assertNotIn(desc, seen_descriptions, f"duplicate desc on {route} and {seen_descriptions.get(desc)}")
                    seen_titles[title] = route
                    seen_descriptions[desc] = route


if __name__ == "__main__":
    unittest.main()
